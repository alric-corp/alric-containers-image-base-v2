"""The initial HOM bootstrap. ZIPs in these offline tests contain no operational tfplan or credentials."""
import base64
import copy
import hashlib
import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
import warnings
import zipfile
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from tests.unit.catalog import test_infra_parity as parity

V = parity.VERIFIER
INFRA = parity.INFRA
spec = importlib.util.spec_from_file_location('saved_plan_test_subject', INFRA / 'tools/verify_saved_bootstrap.py')
S = importlib.util.module_from_spec(spec)
spec.loader.exec_module(S)
P = S.PROVIDER
OUTPUT = S.OUTPUT


def evidence():
    plan = parity.synthetic_plan('bootstrap-hom')
    policy = json.loads((INFRA / S.ROOT / 'tests/expected/state-bucket-policy.json').read_bytes())
    transport, = [s for s in policy['Statement'] if s['Sid'] == 'DenyInsecureTransport']
    arn = next(a for a in transport['Resource'] if not a.endswith('/*'))
    bucket = arn.split(':::')[1]
    account = bucket.split('-')[0]
    value = {'name': bucket, 'arn': arn}
    out = {'sensitive': False, 'type': ['object', {'name': 'string', 'arn': 'string'}], 'value': value}
    attrs = {'account_id': account}
    identity = {'mode': 'data', 'type': 'aws_caller_identity', 'name': 'current'}
    previous = {'terraform_version': S.VERSION, 'version': 4, 'serial': 0, 'lineage': '',
                'check_results': None, 'resources': [], 'outputs': {}}
    refreshed = dict(previous, resources=[dict(identity, provider=f'provider["{P}"]', instances=[{'attributes': attrs}])],
                     outputs={OUTPUT: out})
    plan['prior_state'] = {'values': {'outputs': {OUTPUT: out}, 'root_module': {'resources': [
        dict(identity, address=S.IDENTITY, provider_name=P, values=attrs)]}}}
    plan['output_changes'][OUTPUT].update(after=value, before_sensitive=False, after_sensitive=False)
    plan['planned_values'] = {'outputs': {OUTPUT: out}}
    for c in plan['resource_changes']:
        c['change']['before'] = None
    parity.change_of(plan, S.BUCKET)['change']['after']['bucket'] = bucket
    # Round-trip each document independently, as a real renderer and the ZIP reader do.
    return json.loads(json.dumps([plan, previous, refreshed, policy]))


def files(previous, refreshed):
    entries = {name: file.read_bytes() for name, file in S.sources(INFRA).items()}
    entries.update({'tfconfig/m-/backend_override.tf': b'terraform { backend "local" {} }',
                    'tfconfig/modules.json': json.dumps([{'Key': '', 'Dir': '.'},
                        {'Key': 'state_bucket', 'Source': '../modules/s3-bucket', 'Dir': '../modules/s3-bucket'}]),
                    'tfplan': b'unit-test placeholder', 'tfstate-prev': json.dumps(previous),
                    'tfstate': json.dumps(refreshed)})
    return entries


def envelope(entries):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, 'w') as archive:
        for name, contents in entries.items():
            archive.writestr(name, contents)
    return buffer.getvalue()


class SavedBootstrapTests(unittest.TestCase):
    def test_saved_mode_uses_the_previous_snapshot_and_rechecks_every_original_guard(self):
        plan, prev, current, _ = evidence()
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'bootstrap.tfplan'
            data = envelope(files(prev, current))
            path.write_bytes(data)
            digest = hashlib.sha256(data).hexdigest()
            with patch.object(S, 'render', return_value=plan) as show:
                result = S.verify(path, digest, INFRA, V.loads, V._json_equal, V._verify)
                self.assertEqual((result['result'], result['plan_sha256'], len(result['checks'])), ('PASS', digest, 17))
                show.assert_called_once_with(data, INFRA, V.loads)
                self.assertEqual(parity.failed_checks(V.verify(S.ROOT, plan)), ['output state_bucket'])
                control = parity.change_of(plan, 'module.state_bucket.aws_s3_bucket_policy.this')
                control['change']['after']['policy'] = '{}'
                result = S.verify(path, digest, INFRA, V.loads, V._json_equal, V._verify)
                self.assertIn('policy module.state_bucket.aws_s3_bucket_policy.this', parity.failed_checks(result))

    def test_refuses_prior_state_ambiguity_incomplete_changes_and_conflicting_values(self):
        plan, previous, refreshed, policy = evidence()
        cases = (
            (0, ('resource_changes',), plan['resource_changes'][1:]),
            (0, ('resource_changes', 0, 'change', 'actions'), ['update']),
            (0, ('resource_changes', 0, 'change', 'before'), {}),
            (0, ('resource_changes', 0, 'previous_address'), 'module.other.this'),
            (0, ('resource_changes', 0, 'change', 'importing'), {}),
            (0, ('resource_changes', 0, 'change', 'importing'), {'id': 'existing'}),
            (1, ('outputs',), refreshed['outputs']), (1, ('resources',), refreshed['resources']),
            (1, ('version',), 3), (1, ('serial',), False), (1, ('lineage',), 'previous'),
            (2, ('resources', 0, 'provider'), 'wrong'), (2, ('resources', 0, 'instances'), []),
            (2, ('outputs', OUTPUT, 'sensitive'), True),
            (0, ('output_changes', OUTPUT, 'after_unknown'), True),
            (0, ('output_changes', OUTPUT, 'before'), {}),
            (0, ('output_changes', OUTPUT, 'after_sensitive'), True),
            (0, ('output_changes', OUTPUT, 'after', 'arn'), 'other'),
            (0, ('planned_values', 'outputs', OUTPUT, 'value', 'name'), 'other'),
            (0, ('prior_state', 'values', 'outputs', OUTPUT, 'value', 'name'), 'other'),
            (0, ('prior_state', 'values', 'root_module', 'resources', 0, 'values'), {'account_id': 'other'}),
            (0, ('format_version',), '1.3'), (0, ('action_invocations',), [{}]),
        )
        for document, path, value in cases:
            with self.subTest(path=path, value=value):
                docs = copy.deepcopy([plan, previous, refreshed])
                target = docs[document]
                for key in path[:-1]:
                    target = target[key]
                target[path[-1]] = value
                with self.assertRaises(S.SavedPlanError):
                    S.initial_outputs(*docs, policy, V._json_equal)

    def test_archive_binds_root_module_overrides_lock_and_exact_member_set(self):
        _, prev, current, _ = evidence()
        original = files(prev, current)
        for name, content in (('tfconfig/m-/main.tf', b'# foreign root'), ('tfconfig/m-state_bucket/main.tf', b'# other'),
                              ('.terraform.lock.hcl', b'unknown'), ('tfconfig/modules.json', b'[]'),
                              ('tfconfig/m-/backend_override.tf', b'terraform { backend "local" { path = "other" } }'),
                              ('tfconfig/m-/new.tf.json', b'{}'), ('tfstate-prev', b'{"serial":0,"serial":0}')):
            with self.subTest(name=name), self.assertRaises(ValueError):
                S.archive_states(envelope({**original, name: content}), INFRA, V.loads)
        for missing in ('tfstate-prev', 'tfplan', 'tfconfig/m-/outputs.tf'):
            with self.subTest(missing=missing), self.assertRaises(S.SavedPlanError):
                S.archive_states(envelope({k: v for k, v in original.items() if k != missing}), INFRA, V.loads)
        duplicate = io.BytesIO(envelope(original))
        with warnings.catch_warnings(), zipfile.ZipFile(duplicate, 'a') as z:
            warnings.simplefilter('ignore', UserWarning)
            z.writestr('tfstate-prev', original['tfstate-prev'])
        with self.assertRaisesRegex(S.SavedPlanError, 'ambiguous'):
            S.archive_states(duplicate.getvalue(), INFRA, V.loads)
        with patch.object(S, 'MAX_SIZE', 10), self.assertRaises(S.SavedPlanError):
            S.archive_states(envelope(original), INFRA, V.loads)
        with tempfile.TemporaryDirectory() as temp:
            local = Path(temp)
            for src in S.sources(INFRA).values():
                dst = local / src.relative_to(INFRA)
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(src, dst)
            for extra in (local / S.ROOT / 'new.tf', local / 'modules/s3-bucket' / 'new.tf.json'):
                extra.write_text('{}')
                with self.assertRaises(S.SavedPlanError):
                    S.archive_states(envelope(original), local, V.loads)
                extra.unlink()

    def test_digest_is_required_before_render_and_rechecked_after_verification(self):
        plan, prev, current, _ = evidence()
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'private-operation'
            data = envelope(files(prev, current))
            path.write_bytes(data)
            digest = hashlib.sha256(data).hexdigest()
            with patch.object(S, 'render') as show:
                for wrong in (None, '', '0' * 64, digest.upper()):
                    with self.assertRaises(S.SavedPlanError):
                        S.verify(path, wrong, INFRA, V.loads, V._json_equal, V._verify)
                show.assert_not_called()

            def replace_source(snapshot, infra, loads):
                self.assertEqual(snapshot, data)
                path.write_bytes(b'different')
                return plan

            with patch.object(S, 'render', replace_source), self.assertRaisesRegex(S.SavedPlanError, 'changed'):
                S.verify(path, digest, INFRA, V.loads, V._json_equal, V._verify)

    def test_mode_rejects_other_roots_mixed_inputs_and_incomplete_export_as_json(self):
        for root in ('dev', 'hom', 'bootstrap'):
            with redirect_stdout(io.StringIO()) as buf:
                self.assertEqual(V.main(['--root', root, '--saved-plan', 'secret', '--expected-sha256', '0' * 64]), 1)
            self.assertNotIn('secret', buf.getvalue())
        for args in (['--plan-json', 'p', '--saved-plan', 'q'], ['--plan-json', 'p', '--expected-sha256', '0' * 64]):
            with redirect_stdout(io.StringIO()):
                self.assertEqual(V.main(['--root', S.ROOT, *args]), 1)
        with tempfile.TemporaryDirectory() as folder:
            script = Path(folder) / 'infra/tools/verify_plan.py'
            script.parent.mkdir(parents=True)
            shutil.copyfile(INFRA / 'tools/verify_plan.py', script)
            cmd = [sys.executable, '-I', '-B', str(script), '--root', S.ROOT, '--saved-plan', 'private']
            proc = subprocess.run(cmd, capture_output=True, check=False)
            self.assertEqual((proc.returncode, json.loads(proc.stdout)['result'], proc.stderr), (1, 'FAIL', b''))
            self.assertNotIn(b'private', proc.stdout)

    def test_provider_copy_is_bound_to_the_reviewed_lock_and_show_has_no_ambient_settings(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            platform = 'linux_amd64'
            package = root / 'provider'
            package.mkdir()
            files = {'LICENSE.txt': b'license', 'terraform-provider-aws_v6.70.0_x5': b'offline fixture'}
            for name, content in files.items():
                (package / name).write_bytes(content)
            lines = ''.join(hashlib.sha256(files[name]).hexdigest() + '  ' + name + '\n' for name in sorted(files))
            pin = base64.b64encode(hashlib.sha256(lines.encode('ascii')).digest())
            lock = b'  "h1:' + pin + b'",\n'
            S.install_schema_provider(root / 'good', package, platform, lock)
            copied = root / 'good/.terraform/providers' / P / S.PROVIDER_VERSION / platform
            self.assertEqual((copied / 'terraform-provider-aws_v6.70.0_x5').read_bytes(), b'offline fixture')
            (package / 'terraform-provider-aws_v6.70.0_x5').write_bytes(b'different')
            with self.assertRaisesRegex(S.SavedPlanError, 'lock'):
                S.install_schema_provider(root / 'bad', package, platform, lock)
            fake = subprocess.CompletedProcess([], 0, b'{"format_version":"1.2"}', b'')
            with patch.dict(os.environ, {'TF_CLI_CONFIG_FILE': 'untrusted', 'AWS_PROFILE': 'owner'}), \
                    patch.object(subprocess, 'run', return_value=fake) as run:
                self.assertEqual(S.terraform_json(['/reviewed/terraform', 'version', '-json'], root, V.loads),
                                 {'format_version': '1.2'})
                env = run.call_args.kwargs['env']
                self.assertEqual(set(env), {'HOME', 'TF_IN_AUTOMATION', 'PATH', 'CHECKPOINT_DISABLE', 'AWS_EC2_METADATA_DISABLED'})
                self.assertEqual(env['HOME'], str(root))
                self.assertNotIn('shell', run.call_args.kwargs)

    def test_no_unpinned_executable_version_or_foreign_provider_is_executed_for_show(self):
        bad_versions = ({'terraform_version': '1.16.0', 'platform': 'linux_amd64'},
                        {'terraform_version': S.VERSION, 'platform': '../other'})
        for version in bad_versions:
            with patch.object(S.shutil, 'which', return_value='/trusted/terraform'), \
                    patch.object(S, 'terraform_json', return_value=version) as cli, \
                    patch.object(S, 'install_schema_provider') as install:
                with self.assertRaises(S.SavedPlanError):
                    S.render(b'input', INFRA, V.loads)
                self.assertEqual(cli.call_count, 1)
                install.assert_not_called()
        with patch.object(S.shutil, 'which', return_value='./terraform'), patch.object(S, 'terraform_json') as cli:
            with self.assertRaises(S.SavedPlanError):
                S.render(b'input', INFRA, V.loads)
            cli.assert_not_called()
