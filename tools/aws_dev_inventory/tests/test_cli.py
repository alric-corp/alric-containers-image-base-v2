"""The command line: arguments, preconditions, exit status, and the evidence written to --out."""

import contextlib
import hashlib
import io
import json
import os
import pathlib
import stat
import subprocess
import tempfile
import unittest
from unittest import mock

import botocore.exceptions

from tools.aws_dev_inventory import ACCOUNT, ACCOUNT_MARKER, OPERATOR_ROLE
from tools.aws_dev_inventory import __main__ as cli
from tools.aws_dev_inventory import phases
from tools.aws_dev_inventory.tests.world import (CALLER, PLANTED, SYNTHETIC_TABLE, Answer, Clock, Sandbox, World,
                                                full_inline)


class CliTests(unittest.TestCase):

    def setUp(self):
        self.sandbox = Sandbox(self)
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.base = pathlib.Path(directory.name)
        self.out = self.base / 'evidence'

    def run_cli(self, argv, world=None, *, environ=None, clean=True, table=None, captured=None):
        stdout, stderr = io.StringIO(), io.StringIO()
        world = world or World()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = cli.main(argv, environ={} if environ is None else environ,
                            session_factory=self.sandbox.session_factory(world, captured),
                            state=lambda root: ('a' * 40, clean), clock=Clock(), table_path=table)
        return code, stdout.getvalue(), stderr.getvalue(), world

    def args(self, phase='inventory', *extra):
        return [phase, '--profile', 'owner', '--expected-arn', CALLER, '--out', str(self.out), *extra]

    # Arguments and preconditions -------------------------------------------------------------
    def test_usage_errors_write_nothing_and_read_nothing(self):
        cases = [
            ['inventory', '--profile', 'default', '--expected-arn', CALLER, '--out', str(self.out)],
            ['inventory', '--profile', ' ', '--expected-arn', CALLER, '--out', str(self.out)],
            ['inventory', '--profile', 'p', '--expected-arn', 'arn:aws:iam::111122223333:user/x', '--out', str(self.out)],
            self.args('role', '--principal', f'arn:aws:iam::{ACCOUNT}:user/u'),
            self.args('role', '--accepted-trust', f'x={"a" * 64}'),
            self.args('inventory', '--expected-trust-sha256', 'a' * 64),
            self.args('role', '--expected-inline-sha256', 'ABC'),
            self.args('readback', '--accepted-trust', 'x=1'),
            self.args('inventory', '--principal', 'arn:aws:iam::111122223333:user/u'),
            self.args('inventory', '--principal', f'arn:aws:iam::{ACCOUNT}:group/g'),
            ['delete'],
        ]
        for argv in cases:
            code, _, _, world = self.run_cli(argv)
            self.assertEqual(code, 2, argv)
            self.assertEqual(world.calls, [])
            self.assertFalse(self.out.exists())

    def test_refused_environment_out_and_dirty_worktree_write_nothing(self):
        code, _, err, world = self.run_cli(self.args(), environ={'AWS_ENDPOINT_URL_IAM': 'x'})
        self.assertEqual((code, world.calls), (3, []))
        self.assertIn('AWS_ENDPOINT_URL_IAM', err)
        code, _, _, world = self.run_cli(self.args(), clean=False)
        self.assertEqual((code, world.calls), (3, []))
        self.out.mkdir()
        code, _, _, world = self.run_cli(self.args())
        self.assertEqual((code, world.calls), (3, []))
        inside = self.base / 'repo'
        (inside / '.git').mkdir(parents=True)
        code, _, _, world = self.run_cli(['inventory', '--profile', 'owner', '--expected-arn', CALLER,
                                          '--out', str(inside / 'a' / 'b')])
        self.assertEqual((code, world.calls), (3, []))
        broken = self.base / 'broken.json'
        broken.write_text('{"schema": "x"}')
        self.out.rmdir()
        code, _, _, world = self.run_cli(self.args(), table=broken)
        self.assertEqual((code, world.calls), (3, []))

    def test_the_out_directory_of_the_run_is_never_inside_the_repository(self):
        with self.assertRaises(cli.PreconditionError):
            cli.check_out(str(cli.ROOT / '_out' / 'ki09'))

    # Runs ------------------------------------------------------------------------------------
    def test_an_inventory_run_writes_the_evidence_and_its_sha256sums(self):
        code, out, _, _ = self.run_cli(self.args())
        self.assertEqual(code, 1)  # the empty table: NO_GO
        files = sorted(p.name for p in self.out.iterdir())
        self.assertEqual(files, ['SHA256SUMS', 'inventory.json'])
        body = (self.out / 'inventory.json').read_bytes()
        self.assertEqual((self.out / 'SHA256SUMS').read_text(), f'{hashlib.sha256(body).hexdigest()}  inventory.json\n')
        self.assertEqual(stat.S_IMODE((self.out / 'inventory.json').stat().st_mode), 0o600)
        document = json.loads(body)
        self.assertEqual((document['phase'], document['verdict'], document['sha']), ('inventory', 'NO_GO', 'a' * 40))
        self.assertEqual(document['account'], ACCOUNT_MARKER)
        self.assertEqual(document['identity_arn'], CALLER.replace(ACCOUNT, ACCOUNT_MARKER))
        self.assertEqual(len(document['rounds']), 2)
        self.assertEqual(document['requirements_table']['rows'], 0)
        self.assertEqual(set(document['summary']['not_proven']), {'I-04-operator', 'I-06-operator', 'I-07'})
        for check in document['checks']:
            self.assertTrue({'id', 'origin', 'command', 'expected', 'observed', 'result', 'detail'} <= set(check))
        for reading in document['readings']:
            self.assertEqual(len(reading['rounds']), 2)
            for round_ in reading['rounds']:
                self.assertRegex(round_['sha256'], r'^[0-9a-f]{64}$')
                self.assertTrue(round_['started_at'].endswith('Z') and round_['attempts'])
        self.assertIn('NO_GO', out)

    def test_no_planted_marker_account_number_or_document_content_reaches_a_file(self):
        world = World(applied=True)
        world.roles[OPERATOR_ROLE]['inline'] = {OPERATOR_ROLE: dict(full_inline(), Id=PLANTED)}
        world.roles[OPERATOR_ROLE]['trust'] = dict(world.roles[OPERATOR_ROLE]['trust'], Id=PLANTED)
        for phase in ('inventory', 'readback', 'role'):
            out = self.base / phase
            code, _, _, _ = self.run_cli([phase, '--profile', 'owner', '--expected-arn', CALLER, '--out', str(out)],
                                         world=world, table=SYNTHETIC_TABLE)
            self.assertIn(code, (0, 1), phase)
            for path in out.iterdir():
                data = path.read_bytes()
                for forbidden in (PLANTED.encode(), ACCOUNT.encode(), b'AROA', b'AIDA', b'AKID', b'synthetic-secret',
                                  b'synthetic-session-token', b'sts:AssumeRoleWithWebIdentity', b'"Statement"',
                                  b'REQ-'):
                    self.assertNotIn(forbidden, data, (phase, path.name, forbidden))

    def test_a_role_run_with_the_synthetic_table_passes(self):
        world = World()
        world.roles[OPERATOR_ROLE]['inline'] = {OPERATOR_ROLE: full_inline()}
        code, out, _, _ = self.run_cli(self.args('role'), world=world, table=SYNTHETIC_TABLE)
        self.assertEqual(code, 0, out)
        document = json.loads((self.out / 'role.json').read_bytes())
        self.assertEqual(document['verdict'], 'PASS')
        self.assertEqual(document['hash_representation'], 'cl10-4.10-v1')

    def test_the_readback_evidence_lists_what_it_does_not_prove(self):
        code, _, _, _ = self.run_cli(self.args('readback'), world=World(applied=True))
        document = json.loads((self.out / 'readback.json').read_bytes())
        self.assertEqual(len(document['summary']['not_proven_by_this_phase']), 3)

    def test_stops_have_their_own_exit_status_and_still_write_the_evidence(self):
        world = World()
        world.account = '111122223333'
        code, _, _, _ = self.run_cli(self.args(), world=world)
        self.assertEqual(code, 4)
        document = json.loads((self.out / 'inventory.json').read_bytes())
        self.assertEqual((document['stopped']['reason'], document['verdict']), ('identity', 'NO_GO'))
        cases = ((botocore.exceptions.NoCredentialsError(), 5), (Answer('ExpiredToken'), 5),
                 (botocore.exceptions.ParamValidationError(report='x'), 6))
        for n, (fault, expected) in enumerate(cases):
            world = World()
            world.fault('iam', 'GetRole', fault)
            out = self.base / f'stop-{n}'
            code, _, _, _ = self.run_cli(['inventory', '--profile', 'owner', '--expected-arn', CALLER, '--out', str(out)],
                                         world=world)
            self.assertEqual(code, expected)
            self.assertTrue((out / 'inventory.json').exists())

    def test_an_operation_outside_the_closed_list_is_an_internal_defect_with_zero_sends(self):
        reduced = {phase: set(ops) for phase, ops in phases.ALLOWED.items()}
        reduced['inventory'].discard(('glue', 'GetDatabase'))
        world = World()
        with mock.patch.dict(phases.ALLOWED, reduced):
            code, _, _, _ = self.run_cli(self.args(), world=world)
        self.assertEqual(code, 70)
        self.assertNotIn('GetDatabase', {op for _, op, _ in world.calls})
        document = json.loads((self.out / 'inventory.json').read_bytes())
        self.assertEqual(document['stopped']['reason'], 'internal-defect')

    def test_a_missing_profile_is_a_configuration_stop(self):
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr), contextlib.redirect_stdout(io.StringIO()):
            code = cli.main(self.args(), environ={}, state=lambda root: ('a' * 40, True), clock=Clock(),
                            session_factory=lambda guard, profile: (_ for _ in ()).throw(
                                botocore.exceptions.ProfileNotFound(profile=profile)))
        self.assertEqual(code, 5)
        self.assertFalse(self.out.exists())


class RepositoryStateTests(unittest.TestCase):

    def test_head_and_cleanliness_of_a_worktree(self):
        with tempfile.TemporaryDirectory() as name:
            root = pathlib.Path(name)
            env = {'PATH': os.environ.get('PATH', '/usr/bin:/bin'), 'HOME': name, 'GIT_CONFIG_NOSYSTEM': '1'}
            git = lambda *a: subprocess.run(['git', '-C', name, *a], check=True, capture_output=True, env=env)
            git('init', '-q')
            (root / 'f').write_text('x')
            git('add', 'f')
            git('-c', 'user.name=t', '-c', 'user.email=t@example.invalid', 'commit', '-q', '-m', 'c')
            head, clean = cli.repository_state(root)
            self.assertRegex(head, r'^[0-9a-f]{40}$')
            self.assertTrue(clean)
            (root / 'g').write_text('y')
            self.assertFalse(cli.repository_state(root)[1])
        with tempfile.TemporaryDirectory() as name:
            with self.assertRaises(cli.PreconditionError):
                cli.repository_state(pathlib.Path(name))


if __name__ == '__main__':
    unittest.main()
