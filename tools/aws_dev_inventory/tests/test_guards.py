"""The guards of authorization, absence and shape, the destination of the evidence, defects, the invocation.

* Access denied (CL-10 §9.1): a finding, never an absence, kept apart from the divergences; a denied
  read never leaves its line ``PASS`` or ``OBSERVED`` and never lets the phase be ``GO``/``PASS``,
  even in a line that does not block. The one exception is the contract's: a ``403`` on a V1
  bucket name in I-02 is registered without blocking.
* A document of an unexpected shape is unreadable (``NOT_PROVEN``), never a crash.
* ``--out`` is checked at its effective destination; an unexpected error ends with 70.
"""

import contextlib
import copy
import io
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import botocore.exceptions

from tools.aws_dev_inventory import (ACCOUNT, OPERATOR_ROLE, RECORDS_BUCKET, STATE_BUCKET, V1_BUCKETS_USE1,
                                     V1_ROLES)
from tools.aws_dev_inventory import __main__ as cli
from tools.aws_dev_inventory import evidence, phases
from tools.aws_dev_inventory.canonical import document_sha256
from tools.aws_dev_inventory.phases import FAIL, NOT_PROVEN, OBSERVED, PASS, load_checks, verdict
from tools.aws_dev_inventory.tests.world import (CALLER, PLANTED, ROOT, Answer, Clock, Sandbox, World, b1_trust,
                                                full_inline, make_checkout, run_phase)

PRINCIPAL = f'arn:aws:iam::{ACCOUNT}:user/kiro-base'
DENIED = Answer('AccessDenied', 403)
DENIED_JSON = Answer('AccessDeniedException', 400)


def go_world():
    """A clean account in which the inventory is GO under the synthetic table with a declared principal."""
    world = World()
    world.roles[OPERATOR_ROLE]['inline'] = {OPERATOR_ROLE: full_inline()}
    return world


def applied_world():
    world = World(applied=True)
    world.roles[OPERATOR_ROLE]['inline'] = {OPERATOR_ROLE: full_inline()}
    return world


class AccessDeniedTests(unittest.TestCase):

    def inventory(self, world):
        outcome, lines, _ = run_phase(self, 'inventory', world, synthetic=True, principals=(PRINCIPAL,))
        checks, _ = load_checks()
        return verdict('inventory', outcome.lines, checks), lines

    def readback(self, world):
        outcome, lines, _ = run_phase(self, 'readback', world, synthetic=True,
                                      accepted_trusts={OPERATOR_ROLE: document_sha256(b1_trust())})
        checks, _ = load_checks()
        return verdict('readback', outcome.lines, checks), lines

    def assert_denial(self, line, result=FAIL):
        self.assertEqual(line.result, result, line.detail)
        self.assertTrue(line.denied, line.id)
        self.assertFalse(line.divergent, line.id)
        self.assertFalse(line.absence_confirmed, line.id)

    def test_the_control_worlds_are_go_and_pass(self):
        self.assertEqual(self.inventory(go_world())[0], 'GO')
        self.assertEqual(self.readback(applied_world())[0], 'PASS')

    def test_a_denied_read_in_a_line_that_does_not_block_still_prevents_go(self):
        cases = (('I-08', 's3control', 'GetPublicAccessBlock', DENIED),
                 ('I-09', 'cloudtrail', 'DescribeTrails', DENIED_JSON),
                 ('I-09', 'cloudtrail', 'ListEventDataStores', DENIED_JSON),
                 ('I-09', 'cloudtrail', 'GetEventSelectors', DENIED_JSON),
                 ('I-10', 'glue', 'GetDatabase', DENIED_JSON),
                 ('I-10', 'athena', 'GetWorkGroup', DENIED_JSON))
        checks, _ = load_checks()
        for line, client, operation, answer in cases:
            self.assertFalse(checks[line]['blocking'])
            world = go_world()
            world.fault(client, operation, copy.copy(answer), copy.copy(answer))
            result, lines = self.inventory(world)
            self.assertEqual(result, 'NO_GO', (line, operation))
            self.assert_denial(lines[line])

    def test_the_registrations_of_i05_denied_or_not_concluded_never_pass(self):
        for operation in ('GetRegistryScanningConfiguration', 'GetRegistryPolicy'):
            world = go_world()
            world.fault('ecr', operation, copy.copy(DENIED_JSON), copy.copy(DENIED_JSON))
            result, lines = self.inventory(world)
            self.assertEqual(result, 'NO_GO', operation)
            self.assert_denial(lines['I-05'])
        world = go_world()
        failure = botocore.exceptions.EndpointConnectionError(endpoint_url='https://api.ecr.us-east-1.amazonaws.com')
        world.fault('ecr', 'GetRegistryScanningConfiguration', *(copy.copy(failure) for _ in range(4)))
        result, lines = self.inventory(world)
        self.assertEqual((result, lines['I-05'].result), ('NO_GO', NOT_PROVEN))
        self.assertIn('not registered', lines['I-05'].detail)

    def test_a_403_on_a_v1_bucket_name_is_registered_and_keeps_go(self):
        world = go_world()
        world.third_party.add(V1_BUCKETS_USE1[0])
        result, lines = self.inventory(world)
        self.assertEqual(result, 'GO')
        self.assertEqual(lines['I-02'].result, PASS)
        self.assertEqual(lines['I-02'].registered_denials, [f'I-02:{V1_BUCKETS_USE1[0]}'])
        self.assertEqual(lines['I-02'].denied, [])

    def test_a_denied_list_of_buckets_is_a_finding_not_a_registration(self):
        world = go_world()
        world.fault('s3', 'ListBuckets', copy.copy(DENIED), copy.copy(DENIED))
        result, lines = self.inventory(world)
        self.assertEqual(result, 'NO_GO')
        self.assert_denial(lines['I-02'])
        self.assertEqual(lines['I-02'].denied, ['I-02:list'])

    def test_a_403_that_carries_the_not_found_code_is_never_an_absence(self):
        world = go_world()
        world.fault('iam', 'GetRole', Answer('NoSuchEntity', 403), Answer('NoSuchEntity', 403),
                    when=lambda params: params['RoleName'] == V1_ROLES[0])
        result, lines = self.inventory(world)
        self.assertEqual(result, 'NO_GO')
        self.assert_denial(lines['I-04'])
        self.assertEqual(lines['I-04'].denied, [f'I-04:{V1_ROLES[0]}'])

    def test_denied_reads_are_kept_apart_from_divergences(self):
        world = go_world()
        world.buckets[RECORDS_BUCKET] = {}
        world.third_party.add(STATE_BUCKET)
        line = self.inventory(world)[1]['I-01']
        self.assertEqual((line.result, line.divergent, line.denied), (FAIL, True, [f'I-01:{STATE_BUCKET}']))
        world = go_world()
        world.third_party.add(STATE_BUCKET)
        line = self.inventory(world)[1]['I-01']
        self.assertEqual((line.result, line.divergent, line.denied), (FAIL, False, [f'I-01:{STATE_BUCKET}']))

    def test_a_line_the_table_approves_is_not_proven_when_a_read_it_uses_was_denied(self):
        # I-06-operator takes its rows from the operator's reads, which pass; it also uses ListRoles.
        world = go_world()
        world.fault('iam', 'ListRoles', copy.copy(DENIED), copy.copy(DENIED))
        result, lines = self.inventory(world)
        self.assertEqual(result, 'NO_GO')
        self.assertTrue(all(row['result'] == PASS for row in lines['I-06-operator'].requirement_rows))
        self.assert_denial(lines['I-06-operator'], NOT_PROVEN)
        self.assertEqual(lines['I-06-operator'].denied, ['I-04-list'])
        self.assert_denial(lines['I-06'])
        self.assert_denial(lines['I-04-list'])

    def test_in_the_readback_a_denied_read_is_a_finding_apart_from_divergence(self):
        world = applied_world()
        world.fault('s3', 'GetBucketTagging', copy.copy(DENIED), copy.copy(DENIED),
                    when=lambda params: params['Bucket'] == RECORDS_BUCKET)
        result, lines = self.readback(world)
        self.assertEqual(result, 'FAIL')
        self.assert_denial(lines['R-01-tags'])
        self.assertEqual(lines['R-01-tags'].denied, [f'R-01-tags:{RECORDS_BUCKET}'])
        world = applied_world()
        world.buckets[RECORDS_BUCKET]['tags']['Purpose'] = 'other'
        line = self.readback(world)[1]['R-01-tags']
        self.assertEqual((line.result, line.divergent, line.denied), (FAIL, True, []))

    def test_in_the_role_phase_a_denied_read_fails_the_verdict_and_names_its_line(self):
        world = go_world()
        world.fault('iam', 'ListAttachedRolePolicies', copy.copy(DENIED), copy.copy(DENIED))
        outcome, lines, _ = run_phase(self, 'role', world, synthetic=True)
        checks, _ = load_checks()
        self.assertEqual(verdict('role', outcome.lines, checks), 'FAIL')
        self.assertEqual(lines['ROLE-REQ'].result, NOT_PROVEN)
        self.assertEqual(lines['ROLE-REQ'].denied, [f'role:{OPERATOR_ROLE}:ListAttachedRolePolicies'])
        self.assertEqual((lines['ROLE-HASH-TRUST'].result, lines['ROLE-HASH-TRUST'].denied), (OBSERVED, []))

    def test_every_fail_is_a_divergence_or_a_denial(self):
        worlds = [go_world(), World(applied=True)]
        worlds[0].third_party.add(STATE_BUCKET)
        worlds[0].fault('glue', 'GetDatabase', copy.copy(DENIED_JSON), copy.copy(DENIED_JSON))
        for world in worlds:
            for phase in ('inventory', 'readback', 'role'):
                world_copy = copy.deepcopy(world)
                _, lines, _ = run_phase(self, phase, world_copy, synthetic=True, principals=(PRINCIPAL,)) \
                    if phase == 'inventory' else run_phase(self, phase, world_copy, synthetic=True)
                for line in lines.values():
                    if line.result == FAIL:
                        self.assertTrue(line.divergent or line.denied, (phase, line.id, line.detail))


class ShapeTests(unittest.TestCase):

    MALFORMED = {
        'trust Condition a list': ('trust', lambda d: d['Statement'][0].update(
            Condition=[d['Statement'][0]['Condition']]), 'statement 1: Condition has an unexpected shape'),
        'trust Principal a list': ('trust', lambda d: d['Statement'][0].update(Principal=['*']),
                                   'statement 1: Principal has an unexpected shape'),
        'inline Action an object': ('inline', lambda d: d['Statement'][1].update(Action={'not': 'a list'}),
                                    'statement 2: Action is neither text nor a list of text'),
        'inline Resource a number': ('inline', lambda d: d['Statement'][0].update(Resource=7),
                                     'statement 1: Resource is neither text nor a list of text'),
        'inline Effect a list': ('inline', lambda d: d['Statement'][0].update(Effect=['Allow']),
                                 'statement 1: Effect is not text'),
        'inline Condition a text': ('inline', lambda d: d['Statement'][0].update(Condition='x'),
                                    'statement 1: Condition has an unexpected shape'),
        'inline Statement a text': ('inline', lambda d: d.update(Statement='x'),
                                    'Statement is neither an object nor a list of objects'),
    }

    def test_role_documents_of_an_unexpected_shape_are_not_proven_never_a_crash(self):
        for label, (which, mutate, problem) in self.MALFORMED.items():
            world = go_world()
            record = world.roles[OPERATOR_ROLE]
            document = copy.deepcopy(record['trust'] if which == 'trust' else record['inline'][OPERATOR_ROLE])
            mutate(document)
            if which == 'trust':
                record['trust'] = document
            else:
                record['inline'][OPERATOR_ROLE] = document
            outcome, lines, _ = run_phase(self, 'role', world, synthetic=True)
            line = lines['ROLE-REQ']
            self.assertEqual(line.result, NOT_PROVEN, label)
            label_text = 'trust' if which == 'trust' else 'inline policy'
            unreadable = [r for r in line.requirement_rows if r['detail'] == f'{label_text} unreadable: {problem}']
            self.assertTrue(unreadable, (label, [r['detail'] for r in line.requirement_rows]))
            self.assertTrue(all(r['result'] == NOT_PROVEN for r in unreadable), label)

    def test_an_unreadable_trust_of_another_role_of_the_provider_is_not_proven(self):
        trust = copy.deepcopy(b1_trust())
        trust['Statement'][0]['Condition'] = [trust['Statement'][0]['Condition']]
        world = World()
        world.extra_listed_roles['other-github-role'] = trust
        lines = run_phase(self, 'inventory', world, accepted_trusts={'other-github-role': document_sha256(trust)})[1]
        self.assertEqual(lines['I-06'].result, NOT_PROVEN)
        self.assertIn('other-github-role: trust unreadable (statement 1: Condition has an unexpected shape)',
                      lines['I-06'].detail)
        lines = run_phase(self, 'inventory', world)[1]
        self.assertEqual((lines['I-06'].result, lines['I-06'].divergent), (FAIL, True))  # and no decision of the owner

    def test_a_bucket_policy_of_an_unexpected_shape_is_not_comparable(self):
        world = applied_world()
        policy = json.loads(world.buckets[RECORDS_BUCKET]['policy'])
        policy['Statement'][0]['Principal'] = ['*']
        world.buckets[RECORDS_BUCKET]['policy'] = json.dumps(policy)
        lines = run_phase(self, 'readback', world, accepted_trusts={OPERATOR_ROLE: document_sha256(b1_trust())})[1]
        line = lines['R-01-policy']
        self.assertEqual((line.result, line.divergent), (FAIL, True))
        self.assertIn('not comparable with the fixture (§4.1): statement 1: Principal has an unexpected shape',
                      line.detail)

    def test_a_trust_whose_statement_is_one_object_counts_one_statement(self):
        trust = copy.deepcopy(b1_trust())
        trust['Statement'] = trust['Statement'][0]
        world = World()
        world.roles[OPERATOR_ROLE]['trust'] = trust
        lines = run_phase(self, 'role', world)[1]
        self.assertEqual(lines['ROLE-REQ'].observed['trust_statements'], 1)


class CliTests(unittest.TestCase):

    def setUp(self):
        self.sandbox = Sandbox(self)
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.base = pathlib.Path(directory.name)

    def run_cli(self, out, world=None, phase='inventory'):
        stdout, stderr = io.StringIO(), io.StringIO()
        world = world or World()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = cli.main([phase, '--profile', 'owner', '--expected-arn', CALLER, '--out', str(out)], environ={},
                            session_factory=self.sandbox.session_factory(world), state=lambda root: ('a' * 40, True),
                            clock=Clock())
        return code, stdout.getvalue(), stderr.getvalue(), world

    def test_out_through_a_symbolic_link_into_a_git_worktree_is_refused_before_any_call(self):
        repo = self.base / 'repo'
        (repo / '.git').mkdir(parents=True)
        (repo / 'inner').mkdir()
        (self.base / 'to-inner').symlink_to(repo / 'inner')
        (self.base / 'to-repo').symlink_to(repo)
        for out in (self.base / 'to-inner' / 'report', self.base / 'to-repo' / 'report',
                    self.base / 'to-inner' / 'a' / 'b'):
            code, _, err, world = self.run_cli(out)
            self.assertEqual((code, world.calls), (3, []), out)
            self.assertIn('inside a Git worktree', err)
        self.assertEqual(sorted(p.name for p in repo.rglob('*') if p.name != '.git'), ['inner'])

    def test_out_through_a_symbolic_link_outside_any_worktree_goes_to_its_destination(self):
        (self.base / 'plain').mkdir()
        (self.base / 'to-plain').symlink_to(self.base / 'plain')
        code, out, _, _ = self.run_cli(self.base / 'to-plain' / 'report')
        self.assertEqual(code, 1)  # the empty table: NO_GO, with the evidence written
        self.assertTrue((self.base / 'plain' / 'report' / 'inventory.json').exists())
        self.assertIn(os.path.realpath(self.base / 'plain' / 'report'), out)

    def test_an_unexpected_error_ends_with_70_naming_only_its_class_and_place(self):
        for target, name in ((phases, 'evaluate_inventory'), (evidence, 'build')):
            out = self.base / f'out-{name}'
            with mock.patch.object(target, name, side_effect=KeyError(PLANTED)):
                code, stdout, stderr, _ = self.run_cli(out)
            self.assertEqual(code, 70, name)
            self.assertIn('internal defect (KeyError at ', stderr)
            self.assertNotIn(PLANTED, stdout + stderr)
            self.assertFalse((out / 'inventory.json').exists())

    def test_the_summary_keeps_the_four_groups_apart_and_states_its_limits(self):
        world = World()
        world.buckets[RECORDS_BUCKET] = {}
        world.fault('glue', 'GetDatabase', copy.copy(DENIED_JSON), copy.copy(DENIED_JSON))
        out = self.base / 'evidence'
        code, _, _, _ = self.run_cli(out, world)
        self.assertEqual(code, 1)
        document = json.loads((out / 'inventory.json').read_text(encoding='utf-8'))
        summary = document['summary']
        self.assertEqual(summary['divergences'], ['I-01', 'I-02'])  # the V2 bucket exists and is listed
        self.assertEqual(summary['access_denied'], [{'line': 'I-10', 'result': 'FAIL', 'reads': ['I-10:glue']}])
        self.assertEqual(set(summary['pending_amendment']), {'I-04-operator', 'I-06-operator', 'I-07'})
        self.assertEqual(set(summary['not_proven_reasons'].values()), {'pending-amendment'})
        self.assertIn('I-03-absent', summary['absences_confirmed'])
        self.assertIn('I-05', summary['as_expected'])
        self.assertEqual(set(summary['observed']), {'I-04-list', 'I-08', 'I-09'})
        self.assertEqual(summary['facts']['readings'], len(document['readings']))
        self.assertEqual(sum(summary['facts']['outcomes_round_1'].values()), len(document['readings']))
        self.assertTrue(any('do not exclude a change' in limit for limit in document['limits']))
        for check in document['checks']:
            self.assertIn(check['result'], ('PASS', 'FAIL', 'OBSERVED', 'NOT_PROVEN'))


class InvocationTests(unittest.TestCase):
    """The supported recipe (F4): PYTHONPATH=<absolute root> python -P -m ..., from a clean checkout."""

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.base = pathlib.Path(directory.name)
        self.checkout = make_checkout(self.base)

    def run_module(self, *args, pythonpath=None, literal=False):
        env = {'PATH': os.environ.get('PATH', '/usr/bin:/bin'), 'HOME': str(self.base)}
        if not literal:
            env['PYTHONPATH'] = str(self.checkout) if pythonpath is None else pythonpath
        return subprocess.run([sys.executable, '-P', '-m', 'tools.aws_dev_inventory', *args], cwd=self.checkout,
                              env=env, capture_output=True, text=True, timeout=120)

    def usage_error(self, **kwargs):
        out = self.base / 'out'
        done = self.run_module('inventory', '--profile', 'default', '--expected-arn', CALLER, '--out', str(out),
                               **kwargs)
        self.assertFalse(out.exists())
        return done

    def test_the_exact_recipe_from_a_clean_checkout_runs(self):
        done = self.run_module('--help')
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn('python -P -m tools.aws_dev_inventory', done.stdout)
        done = self.usage_error()
        self.assertEqual(done.returncode, 2, done.stderr)  # past the recipe check: the usage error is the tool's
        self.assertIn('usage error', done.stderr)

    def test_the_literal_form_without_pythonpath_is_not_supported_and_ends_before_the_tool(self):
        done = self.run_module('--help', literal=True)
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("No module named 'tools'", done.stderr)

    def test_a_pythonpath_that_is_not_one_absolute_root_is_refused_with_3_before_anything_is_read(self):
        other = make_checkout(self.base, 'other')
        for value in ('.', f'{self.checkout}{os.pathsep}{other}', f'{self.checkout}{os.pathsep}'):
            done = self.usage_error(pythonpath=value)  # a usage error would show that the tool went on
            self.assertEqual(done.returncode, 3, (value, done.stderr))
            self.assertIn('refused: PYTHONPATH', done.stderr)
        done = self.run_module('--help', pythonpath='.')
        self.assertEqual(done.returncode, 3, done.stderr)
        self.assertNotIn('usage:', done.stdout)

    def test_the_check_in_process_refuses_relative_other_worktree_and_not_a_worktree(self):
        other = make_checkout(self.base, 'other')
        outside = self.base / 'plain'
        outside.mkdir()
        root = self.checkout
        for environ, tool_root in (({}, root), ({'PYTHONPATH': ''}, root), ({'PYTHONPATH': 'checkout'}, root),
                                   ({'PYTHONPATH': str(other)}, root), ({'PYTHONPATH': str(root / 'tools')}, root),
                                   ({'PYTHONPATH': str(root)}, outside), ({'PYTHONPATH': str(root)}, root / 'tools'), ({'PYTHONPATH': str(outside)}, outside)):
            with self.assertRaises(cli.PreconditionError, msg=(environ, tool_root)):
                cli.check_invocation(environ, tool_root)
        cli.check_invocation({'PYTHONPATH': str(root)}, root)
        link = self.base / 'link'
        link.symlink_to(root)
        cli.check_invocation({'PYTHONPATH': str(link)}, root)  # resolved, it is the root

    def test_main_enforces_the_recipe_before_parsing_or_reading(self):
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            code = cli.main(['--help'], environ={'PYTHONPATH': 'relative'}, root=self.checkout, enforce_recipe=True)
        self.assertEqual(code, 3)
        self.assertIn('refused: PYTHONPATH', stderr.getvalue())


if __name__ == '__main__':
    unittest.main()
