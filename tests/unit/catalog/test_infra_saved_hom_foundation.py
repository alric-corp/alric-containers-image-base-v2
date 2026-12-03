"""Offline counterexamples for the initial 45-resource HOM saved plan."""
import copy
import hashlib
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from tests.unit.catalog import test_infra_parity as parity
from tests.unit.catalog import test_infra_saved_bootstrap as bootstrap

INFRA = parity.INFRA
V = parity.VERIFIER
SHARED = bootstrap.S
spec = importlib.util.spec_from_file_location('saved_hom_test_subject', INFRA / 'tools/verify_saved_hom_foundation.py')
HOM = importlib.util.module_from_spec(spec)
spec.loader.exec_module(HOM)
ECR = 'module.conformance_repository.aws_ecr_repository.this'


def synthetic():
    plan = parity.synthetic_plan('hom')
    previous = {'version': 4, 'terraform_version': '1.15.8', 'serial': 0, 'lineage': '',
                'check_results': None, 'resources': [], 'outputs': {}}
    expected = HOM.expected_outputs(INFRA, V.loads, SHARED.require)
    attrs = {'account_id': HOM.ACCOUNT, 'id': HOM.ACCOUNT, 'user_id': 'fixture',
             'arn': f'arn:aws:iam::{HOM.ACCOUNT}:user/fixture'}
    instance = {'attributes': attrs, 'schema_version': 0, 'identity_schema_version': 0, 'sensitive_attributes': []}
    identity = {'mode': 'data', 'name': 'current', 'type': 'aws_caller_identity'}
    outputs = {name: {'value': value, 'type': HOM.output_type(value)} for name, value in expected.items()}
    refreshed = dict(previous, outputs=outputs, resources=[
        dict(identity, provider=f'provider["{SHARED.PROVIDER}"]', instances=[instance])])
    rendered = {name: dict(output, sensitive=False) for name, output in outputs.items()}
    plan['prior_state'] = {'format_version': '1.0', 'terraform_version': '1.15.8', 'values': {
        'outputs': rendered, 'root_module': {'resources': [dict(identity, address=SHARED.IDENTITY, values=attrs,
           schema_version=0, sensitive_values={}, provider_name=SHARED.PROVIDER)]}}}
    for name, change in plan['output_changes'].items():
        change.update(after=expected[name], before_sensitive=False, after_sensitive=False)
    calls = {k: {'expressions': {'kms_key_id': {'constant_value': None},
                                  'encryption_type': {'constant_value': 'AES256'}}}
             for k in ('image_base_repository', 'conformance_repository')}
    plan['configuration'] = {'root_module': {'module_calls': calls}}
    modules = {}
    for item in plan['resource_changes']:
        module = item['module_address']
        change = item['change']
        change['after']['region'] = HOM.REGION
        change['after_unknown'] = {}
        if item['type'].startswith('aws_s3_'):
            key = module.removeprefix('module.').removesuffix('_bucket')
            change['after']['bucket'] = HOM.BUCKETS[key]
        if item['type'] == 'aws_ecr_repository':
            name = HOM.CONFORMANCE_ECR if item['address'] == ECR else 'image-base-' + module.split('"')[1]
            change['after'].update(name=name, region=HOM.REGION, encryption_configuration=[{'encryption_type': 'AES256'}])
            change['after_unknown'] = {'encryption_configuration': [{'kms_key': True}]}
        resources = modules.setdefault(module, [])
        resources.append({**{key: item[key] for key in ('address', 'type', 'name', 'mode', 'provider_name')},
                          'values': change['after']})
    plan['planned_values'] = {'outputs': rendered, 'root_module': {
        'child_modules': [{'address': module, 'resources': resources} for module, resources in modules.items()]}}
    # Encode documents independently, like terraform show and the two state ZIP members.
    return json.loads(json.dumps([plan, previous, refreshed]))


def archive_files(previous, refreshed):
    entries = {'.terraform.lock.hcl': (INFRA / 'hom/.terraform.lock.hcl').read_bytes(),
               'tfstate-prev': json.dumps(previous), 'tfstate': json.dumps(refreshed),
               'tfplan': b'unit-test placeholder'}
    manifest = [{'Key': '', 'Dir': '.'}]
    for key, name in [('', None), *HOM.MODULES.items()]:
        path = INFRA / 'hom'
        if name:
            path = INFRA / 'modules' / name
            source = '../modules/' + name
            manifest.append({'Key': key, 'Source': source, 'Dir': source})
        for source_file in path.glob('*.tf'):
            entries[f'tfconfig/m-{key}/{source_file.name}'] = source_file.read_bytes()
    entries['tfconfig/modules.json'] = json.dumps(manifest)
    return entries


class SavedHomFoundationTests(unittest.TestCase):
    def setUp(self):
        self.plan, self.previous, self.refreshed = synthetic()
        self.outputs = HOM.expected_outputs(INFRA, V.loads, SHARED.require)
        self.inventory = V.expected_addresses('hom')

    def snapshots(self):
        HOM.check_snapshots(self.plan, self.previous, self.refreshed, self.outputs, V._json_equal, SHARED)

    def resources(self):
        HOM.check_resources(self.plan, self.inventory, self.outputs['repositories'], V._json_equal, SHARED)

    def test_exact_binary_dispatches_empty_previous_snapshot_and_uses_hom_provider_lock(self):
        self.snapshots()
        self.resources()
        data = bootstrap.envelope(archive_files(self.previous, self.refreshed))
        digest = hashlib.sha256(data).hexdigest()
        callback = Mock(return_value={'checks': []})
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'unit.tfplan'
            path.write_bytes(data)
            with patch.object(SHARED, 'render', return_value=self.plan) as render:
                with self.assertRaises(SHARED.SavedPlanError):
                    HOM.verify(path, '0' * 64, INFRA, V.loads, V._json_equal, callback, SHARED)
                render.assert_not_called()
                receipt = HOM.verify(path, digest, INFRA, V.loads, V._json_equal, callback, SHARED)
            self.assertEqual(receipt['plan_sha256'], digest)
            render.assert_called_once_with(data, INFRA, V.loads, root='hom')
            callback.assert_called_once_with('hom', self.plan, '<saved-plan>', {})
            with patch.object(SHARED, 'render', return_value=self.plan):
                def swap(*args):
                    path.write_bytes(b'swapped')
                    return {}
                callback.side_effect = swap
                with self.assertRaisesRegex(SHARED.SavedPlanError, 'changed'):
                    HOM.verify(path, digest, INFRA, V.loads, V._json_equal, callback, SHARED)

    def test_combined_verifier_preserves_security_policy_and_plain_json_refusals(self):
        data = bootstrap.envelope(archive_files(self.previous, self.refreshed))
        digest = hashlib.sha256(data).hexdigest()
        with tempfile.TemporaryDirectory() as directory, patch.object(SHARED, 'render', return_value=self.plan):
            path = Path(directory) / 'unit.tfplan'
            path.write_bytes(data)
            def verify():
                return HOM.verify(path, digest, INFRA, V.loads, V._json_equal, V._verify, SHARED)
            result = verify()
            self.assertEqual((result['result'], len(result['checks'])), ('PASS', 95))
            failures = parity.failed_checks(V.verify('hom', self.plan))
            self.assertEqual(sum(name.startswith('output ') for name in failures), 10)
            self.assertEqual(sum(name.startswith('ecr_repository ') for name in failures), 25)
            policy_address = 'module.conformance_repository.aws_ecr_lifecycle_policy.this[0]'
            policy = parity.change_of(self.plan, policy_address)['change']['after']
            projected = next(r['values'] for m in self.plan['planned_values']['root_module']['child_modules']
                             for r in m['resources'] if r['address'] == policy_address)
            with patch.dict(policy, policy='{}'), patch.dict(projected, policy='{}'):
                self.assertIn('policy ' + policy_address, parity.failed_checks(verify()))
            mask = parity.change_of(self.plan, ECR)['change']['after_unknown']
            with patch.dict(mask, force_delete=True):
                self.assertIn('ecr_repository ' + ECR, parity.failed_checks(verify()))

    def test_archive_requires_all_reviewed_sources_and_rejects_overrides_or_extra_json(self):
        files = archive_files(self.previous, self.refreshed)
        for name in ('tfconfig/m-/backend.tf', 'tfconfig/m-/review_override.tf',
                     'tfconfig/m-image_base_repository/main.tf', '.terraform.lock.hcl',
                     'tfconfig/m-conformance_repository/vendor.tf.json', 'tfconfig/modules.json',
                     'tfconfig/m-/policies/ecr-lifecycle-conformance.json'):
            with self.subTest(name=name), self.assertRaises(SHARED.SavedPlanError):
                data = bootstrap.envelope(dict(files, **{name: '[]'}))
                HOM.archive_states(data, INFRA, V.loads, SHARED)

    def test_previous_snapshot_and_refreshed_identity_must_be_exact(self):
        for state, key, alternate in (
                (self.previous, 'serial', False), (self.previous, 'lineage', 'prior'),
                (self.previous, 'resources', self.refreshed['resources']), (self.previous, 'outputs', {'legacy': {}}),
                (self.refreshed, 'resources', []), (self.refreshed['resources'][0], 'module', 'module.other'),
                (self.refreshed['resources'][0]['instances'][0]['attributes'], 'id', '111111111111'),
                (self.plan['prior_state']['values']['root_module']['resources'][0], 'sensitive_values', True)):
            with self.subTest(key=key), patch.dict(state, {key: alternate}), self.assertRaises(SHARED.SavedPlanError):
                self.snapshots()

    def test_external_catalog_and_all_output_projections_are_bound(self):
        for name in self.outputs:
            for source in (self.refreshed['outputs'], self.plan['prior_state']['values']['outputs'],
                           self.plan['planned_values']['outputs'], self.plan['output_changes']):
                original = source[name]
                key = 'after' if 'actions' in original else 'value'
                with self.subTest(name=name, key=key), patch.dict(original, {key: 'changed'}):
                    with self.assertRaises(SHARED.SavedPlanError):
                        self.snapshots()
        for field, bad in (('after_unknown', {}), ('after_sensitive', True), ('before', 'old'), ('actions', ['no-op'])):
            with patch.dict(self.plan['output_changes']['region'], {field: bad}), self.assertRaises(SHARED.SavedPlanError):
                self.snapshots()
        forged = copy.deepcopy(self.outputs['repository_arns'])
        forged['nodejs26'] = 'foreign'
        for source in (self.refreshed['outputs'], self.plan['prior_state']['values']['outputs'],
                       self.plan['planned_values']['outputs']):
            source['repository_arns']['value'] = forged
        self.plan['output_changes']['repository_arns']['after'] = forged
        with self.assertRaises(SHARED.SavedPlanError):
            self.snapshots()

    def test_only_exact_ecr_computed_leaf_and_reviewed_constants_are_accepted(self):
        item = parity.change_of(self.plan, ECR)
        mask = item['change']['after_unknown']
        for value in (True, [], [{}], [{'kms_key': 1}], [{'kms_key': True, 'encryption_type': True}],
                      [{'kms_key': True}, {'kms_key': True}]):
            with self.subTest(mask=value), patch.dict(mask, {'encryption_configuration': value}):
                with self.assertRaises(SHARED.SavedPlanError):
                    self.resources()
        for key in ('image_base_repository', 'conformance_repository'):
            expr = self.plan['configuration']['root_module']['module_calls'][key]['expressions']
            for field, value in (('kms_key_id', {'references': ['var.key']}), ('encryption_type', {'constant_value': 'KMS'})):
                with patch.dict(expr, {field: value}), self.assertRaises(SHARED.SavedPlanError):
                    self.resources()
        values = next(r for module in self.plan['planned_values']['root_module']['child_modules']
                      for r in module['resources'] if r['address'] == ECR)['values']
        for field, value in (('encryption_configuration', [{'encryption_type': 'AES256', 'kms_key': 'arn'}]),
                             ('encryption_configuration', [{'encryption_type': 'KMS'}]), ('name', 'other'),
                             ('region', 'us-east-1')):
            with patch.dict(values, {field: value}), patch.dict(item['change']['after'], {field: value}):
                with self.assertRaises(SHARED.SavedPlanError):
                    self.resources()

    def test_reviewed_bucket_and_policy_are_known_for_their_own_module(self):
        address = 'module.records_bucket.aws_s3_bucket_policy.this'
        item = parity.change_of(self.plan, address)
        values = next(r for module in self.plan['planned_values']['root_module']['child_modules']
                      for r in module['resources'] if r['address'] == address)['values']
        for key in ('region', 'bucket', 'policy'):
            with patch.dict(item['change']['after_unknown'], {key: True}), self.assertRaises(SHARED.SavedPlanError):
                self.resources()
        with patch.dict(values, bucket='other'), patch.dict(item['change']['after'], bucket='other'):
            with self.assertRaises(SHARED.SavedPlanError):
                self.resources()

    def test_noninitial_incomplete_or_contradictory_resources_are_refused(self):
        item = parity.change_of(self.plan, ECR)
        for target, key, value in (
                (self.plan, 'deferred_changes', [{}]), (self.plan, 'resource_changes', self.plan['resource_changes'][1:]),
                (item, 'previous_address', 'old'), (item, 'importing', {}), (item['change'], 'before', {}),
                (item['change'], 'actions', ['no-op']), (item['change'], 'after', {'name': 'divergent'}),
                (self.plan['planned_values']['root_module'], 'resources', [])):
            with self.subTest(key=key), patch.dict(target, {key: value}), self.assertRaises(SHARED.SavedPlanError):
                self.resources()
