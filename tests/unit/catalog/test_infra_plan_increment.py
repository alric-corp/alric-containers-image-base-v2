"""The verifier of the plan that adds the six ECR repositories of the D11 catalog (tools/infra_plan/verify_plan_increment.py).

The accepted input is a real plan: tests/fixtures/infra/plan-increment-d11.json is the output of ``terraform show -json``
(Terraform 1.15.8, hashicorp/aws 6.70.0) of ``infra/dev`` after D11, planned against a prior state holding the eighteen
units of before (``-refresh=false``, an offline rehearsal with fictitious credentials and no AWS call; the prior state is
a stand-in built from the plan of the old catalog, and a plan of it against the old catalog reports no changes). It is
trimmed to the keys the verifier reads. Every refusal is that same plan with one change, so each test names the
mechanism that must catch it. Nothing here needs Terraform, a network or a credential.
"""
import copy
import importlib.util
import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
INFRA = ROOT / 'infra'
FIXTURE = ROOT / 'tests' / 'fixtures' / 'infra' / 'plan-increment-d11.json'
CREATED_FILE = ROOT / 'tools' / 'infra_plan' / 'plan-increment-d11.txt'
NEW_UNITS = ('go1-27', 'nodejs26', 'python3-15')
NEW = tuple(f'{unit}{suffix}' for unit in NEW_UNITS for suffix in ('', '-dev'))
EXISTING_REPO = 'module.image_base_repository["go1-26"].aws_ecr_repository.this'
EXISTING_LIFECYCLE = 'module.image_base_repository["go1-26"].aws_ecr_lifecycle_policy.this'
NEW_REPO = 'module.image_base_repository["go1-27"].aws_ecr_repository.this'
NEW_LIFECYCLE = 'module.image_base_repository["go1-27"].aws_ecr_lifecycle_policy.this'
BUCKET = 'module.records_bucket.aws_s3_bucket.this'


def _load_module():
    spec = importlib.util.spec_from_file_location('infra_tools_verify_plan_increment',
                                                  ROOT / 'tools' / 'infra_plan' / 'verify_plan_increment.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


V = _load_module()
REAL = json.loads(FIXTURE.read_text(encoding='utf-8'))
CREATED = V.read_created(CREATED_FILE)


def change_of(plan, address):
    return next(change for change in plan['resource_changes'] if change['address'] == address)


def failed(document):
    return sorted(check['check'] for check in document['checks'] if check['result'] == 'FAIL')


class Base(unittest.TestCase):
    def plan(self):
        return copy.deepcopy(REAL)

    def run_verifier(self, plan, created=None):
        return V.verify(plan, CREATED if created is None else created, 'plan.json')

    def assertRefused(self, plan, *checks, created=None):
        document = self.run_verifier(plan, created)
        self.assertEqual(document['result'], 'FAIL')
        for check in checks:
            self.assertIn(check, failed(document), failed(document))
        return document


class RealPlanTests(Base):
    def test_the_real_plan_passes_every_check(self):
        document = self.run_verifier(self.plan())
        self.assertEqual(document['result'], 'PASS', [check for check in document['checks'] if check['result'] != 'PASS'])
        self.assertEqual(failed(document), [])

    def test_the_real_plan_creates_twelve_addresses_and_leaves_the_other_fifty_seven_as_they_are(self):
        actions = {}
        for change in REAL['resource_changes']:
            actions.setdefault(tuple(change['change']['actions']), []).append(change['address'])
        self.assertEqual(sorted(actions), [('create',), ('no-op',)])
        self.assertEqual(sorted(actions[('create',)]), sorted(CREATED))
        self.assertEqual((len(actions[('create',)]), len(actions[('no-op',)])), (12, 57))
        self.assertEqual({name: change['actions'] for name, change in REAL['output_changes'].items()},
                         {'buckets': ['no-op'], 'repositories': ['update']})

    def test_terraform_fills_the_prior_state_output_with_the_new_value_so_it_cannot_bind_before(self):
        # The reason this verifier binds the old output to the repositories of the prior state instead (module doc).
        held = REAL['prior_state']['values']['outputs']['repositories']['value']['image_base']
        before = REAL['output_changes']['repositories']['before']['image_base']
        self.assertEqual((len(held), len(before)), (24, 18))

    def test_the_output_names_addresses_and_counts_and_never_a_value_of_the_plan(self):
        document = self.run_verifier(self.plan())
        text = json.dumps(document)
        self.assertNotIn('arn:', text)
        self.assertNotIn('distroless-v2-records', text)
        self.assertEqual(document['expected_created'], sorted(CREATED))

    def test_the_list_is_six_repositories_and_their_lifecycle_policies_of_the_three_new_units(self):
        self.assertEqual(len(CREATED), 12)
        self.assertEqual(V.increment_artifacts(CREATED), sorted(NEW))
        catalog = json.loads((INFRA / 'catalog' / 'artifacts.json').read_text(encoding='utf-8'))
        self.assertTrue(set(NEW) <= set(catalog))
        self.assertTrue(set(CREATED) <= set(V.increment_contract(CREATED)))
        planned = [change['address'] for change in REAL['resource_changes'] if change['mode'] == 'managed']
        self.assertCountEqual(planned, V.increment_contract(CREATED))
        current = [address + '[0]' if address.endswith('.aws_ecr_lifecycle_policy.this') else address
                   for address in planned]
        self.assertCountEqual(current, V.vp.expected_addresses('dev'))


class LifecycleAddressLayoutTests(Base):
    def indexed_plan(self):
        # Project the real D11 fixture to the state after the ECR module's count migration.
        plan = self.plan()
        prior = V.vp._state_resources(plan['prior_state']['values']['root_module'])
        for resource in [*prior, *plan['resource_changes']]:
            if resource['type'] == 'aws_ecr_lifecycle_policy':
                resource['address'] += '[0]'
                resource['index'] = 0
        return plan

    def indexed_created(self):
        return [address + '[0]' if address.endswith('.aws_ecr_lifecycle_policy.this') else address
                for address in CREATED]

    def test_the_manifest_pins_the_layout_for_the_entire_plan_and_prior_state(self):
        indexed = self.indexed_plan()
        created = self.indexed_created()
        self.assertEqual(self.run_verifier(indexed, created)['result'], 'PASS')
        self.assertRefused(indexed, 'prior_state_is_the_catalog_before', 'managed_address_set', created=CREATED)
        self.assertRefused(self.plan(), 'prior_state_is_the_catalog_before', 'managed_address_set', created=created)

        prior = V.vp._state_resources(indexed['prior_state']['values']['root_module'])
        policy = next(r for r in prior if r['address'] == EXISTING_LIFECYCLE + '[0]')
        policy['address'] = EXISTING_LIFECYCLE
        self.assertRefused(indexed, 'prior_state_is_the_catalog_before', created=created)

    def test_every_indexed_address_and_action_remains_exact(self):
        created = self.indexed_created()
        expected = NEW_LIFECYCLE + '[0]'
        for wrong in (NEW_LIFECYCLE, NEW_LIFECYCLE + '[1]', EXISTING_LIFECYCLE + '[0]',
                      NEW_LIFECYCLE.replace('go1-27', 'python3-16') + '[0]'):
            with self.subTest(address=wrong):
                plan = self.indexed_plan()
                change_of(plan, expected)['address'] = wrong
                self.assertRefused(plan, 'managed_address_set', 'creations_are_exactly_the_list', created=created)
        plan = self.indexed_plan()
        plan['resource_changes'].remove(change_of(plan, expected))
        self.assertRefused(plan, 'managed_address_set', 'creations_are_exactly_the_list', created=created)
        plan = self.indexed_plan()
        change_of(plan, expected)['previous_address'] = NEW_LIFECYCLE
        self.assertRefused(plan, f'action {expected}', created=created)
        plan = self.indexed_plan()
        change_of(plan, expected)['change']['actions'] = ['delete', 'create']
        self.assertRefused(plan, f'action {expected}', 'no_update_delete_replace', created=created)

    def test_creation_manifest_refuses_mixed_layouts_and_aliases_of_the_same_policy(self):
        with tempfile.TemporaryDirectory() as folder:
            manifest = Path(folder) / 'created.txt'
            indexed = self.indexed_created()
            manifest.write_text('\n'.join(indexed) + '\n', encoding='ascii')
            self.assertEqual(V.read_created(manifest), indexed)
            mixed = [NEW_LIFECYCLE + '[0]' if address == NEW_LIFECYCLE else address for address in CREATED]
            for invalid in (mixed, [*CREATED, NEW_LIFECYCLE + '[0]']):
                manifest.write_text('\n'.join(invalid) + '\n', encoding='ascii')
                with self.assertRaises(V.VerificationError):
                    V.read_created(manifest)


class ActionRefusalTests(Base):
    def set_actions(self, address, actions, **extra):
        plan = self.plan()
        change = change_of(plan, address)
        change['change']['actions'] = actions
        change.update(extra)
        return plan

    def test_an_update_of_an_existing_repository_is_refused(self):
        self.assertRefused(self.set_actions(EXISTING_REPO, ['update']), f'action {EXISTING_REPO}', 'no_update_delete_replace')

    def test_a_destruction_of_an_existing_repository_is_refused(self):
        self.assertRefused(self.set_actions(EXISTING_REPO, ['delete']), f'action {EXISTING_REPO}', 'no_update_delete_replace')

    def test_a_replacement_in_either_order_is_refused(self):
        for actions in (['delete', 'create'], ['create', 'delete']):
            with self.subTest(actions=actions):
                self.assertRefused(self.set_actions(EXISTING_REPO, actions, action_reason='replace_because_cannot_update'),
                                   f'action {EXISTING_REPO}', 'no_update_delete_replace')

    def test_a_replacement_of_a_new_repository_is_refused_too(self):
        self.assertRefused(self.set_actions(NEW_REPO, ['delete', 'create']), f'action {NEW_REPO}', 'no_update_delete_replace')

    def test_a_forget_of_an_existing_lifecycle_policy_is_refused(self):
        self.assertRefused(self.set_actions(EXISTING_LIFECYCLE, ['forget']), f'action {EXISTING_LIFECYCLE}')

    def test_a_creation_of_an_address_that_already_exists_is_refused(self):
        self.assertRefused(self.set_actions(EXISTING_REPO, ['create']), f'action {EXISTING_REPO}',
                           'creations_are_exactly_the_list')

    def test_a_new_repository_left_out_of_the_plan_as_no_op_is_refused(self):
        self.assertRefused(self.set_actions(NEW_REPO, ['no-op']), f'action {NEW_REPO}', 'creations_are_exactly_the_list')

    def test_a_managed_read_is_refused_and_so_is_a_data_source_that_is_not_the_identity(self):
        self.assertRefused(self.set_actions(BUCKET, ['read']), f'action {BUCKET}')
        plan = self.plan()
        plan['resource_changes'].append({'address': 'data.aws_ecr_repository.other', 'mode': 'data', 'type': 'aws_ecr_repository',
                                         'name': 'other', 'provider_name': V.vp.PROVIDER,
                                         'change': {'actions': ['read'], 'before': None, 'after': {}}})
        self.assertRefused(plan, 'data_source data.aws_ecr_repository.other')

    def test_an_address_outside_the_contract_is_refused_whatever_its_action(self):
        for actions in (['create'], ['no-op']):
            with self.subTest(actions=actions):
                plan = self.plan()
                extra = copy.deepcopy(change_of(plan, NEW_REPO))
                extra['address'] = 'module.image_base_repository["python3-16"].aws_ecr_repository.this'
                extra['change']['actions'] = actions
                plan['resource_changes'].append(extra)
                self.assertRefused(plan, 'managed_address_set')

    def test_an_iam_resource_is_refused(self):
        plan = self.plan()
        extra = copy.deepcopy(change_of(plan, NEW_REPO))
        extra['address'] = 'aws_iam_role.operator'
        plan['resource_changes'].append(extra)
        self.assertRefused(plan, 'managed_address_set', 'no_iam_resources')

    def test_a_managed_change_that_is_not_in_managed_mode_is_refused(self):
        self.assertRefused(self.set_actions(EXISTING_REPO, ['no-op'], mode='ephemeral'), f'action {EXISTING_REPO}')

    def test_an_import_a_moved_address_and_a_foreign_provider_are_refused(self):
        plan = self.plan()
        change_of(plan, NEW_REPO)['change']['importing'] = {'id': 'x'}
        self.assertRefused(plan, f'action {NEW_REPO}')
        plan = self.plan()
        change_of(plan, EXISTING_REPO)['previous_address'] = 'module.old.aws_ecr_repository.this'
        self.assertRefused(plan, f'action {EXISTING_REPO}')
        plan = self.plan()
        change_of(plan, NEW_REPO)['provider_name'] = 'registry.terraform.io/other/aws'
        self.assertRefused(plan, f'action {NEW_REPO}')

    def test_the_caller_identity_read_is_the_only_data_source_allowed(self):
        plan = self.plan()
        identity = [c for c in plan['resource_changes'] if c['mode'] == 'data']
        for change in identity:
            self.assertEqual((change['address'], change['change']['actions']), (V.vp.CALLER_IDENTITY, ['read']))


class PlanShapeRefusalTests(Base):
    def test_a_plan_that_is_not_complete_or_has_errored_or_drifted_is_refused(self):
        for key, value, check in (('complete', False, 'plan_is_complete'), ('errored', True, 'plan_is_complete'),
                                  ('resource_drift', [{'address': EXISTING_REPO}], 'no_resource_drift')):
            with self.subTest(key=key):
                plan = self.plan()
                plan[key] = value
                self.assertRefused(plan, check)

    def test_a_plan_that_is_not_applyable_is_refused(self):
        plan = self.plan()
        plan['applyable'] = False
        self.assertRefused(plan, 'applyable_with_creations')

    def test_a_prerelease_or_a_missing_terraform_version_is_refused(self):
        for version in ('1.15.0-beta1', None, '2.0.0', '1.10.9'):
            with self.subTest(version=version):
                plan = self.plan()
                plan['terraform_version'] = version
                self.assertRefused(plan, 'terraform_version')

    def test_a_plan_without_a_prior_state_is_not_an_increment(self):
        plan = self.plan()
        del plan['prior_state']
        self.assertRefused(plan, 'plan_structure')

    def test_a_prior_state_with_a_missing_or_an_extra_address_is_refused(self):
        plan = self.plan()
        resources = plan['prior_state']['values']['root_module']['child_modules']
        victim = next(m for m in resources if m['address'] == 'module.image_base_repository["go1-26"]')
        victim['resources'] = [r for r in victim['resources'] if r['type'] != 'aws_ecr_lifecycle_policy']
        self.assertRefused(plan, 'prior_state_is_the_catalog_before')
        plan = self.plan()
        resources = plan['prior_state']['values']['root_module']['child_modules']
        extra = copy.deepcopy(next(m for m in resources if m['address'] == 'module.image_base_repository["go1-26"]'))
        extra['address'] = 'module.image_base_repository["go1-27"]'
        for resource in extra['resources']:
            resource['address'] = resource['address'].replace('go1-26', 'go1-27')
        resources.append(extra)
        self.assertRefused(plan, 'prior_state_is_the_catalog_before')

    def test_a_duplicated_address_and_a_missing_address_are_refused(self):
        plan = self.plan()
        plan['resource_changes'].append(copy.deepcopy(change_of(plan, EXISTING_REPO)))
        self.assertRefused(plan, 'managed_address_set')
        plan = self.plan()
        plan['resource_changes'] = [c for c in plan['resource_changes'] if c['address'] != EXISTING_REPO]
        self.assertRefused(plan, 'managed_address_set')

    def test_a_malformed_resource_changes_is_a_refusal_not_a_crash(self):
        plan = self.plan()
        plan['resource_changes'] = {'x': 1}
        self.assertRefused(plan, 'plan_structure')
        self.assertEqual(self.run_verifier([])['result'], 'FAIL')


class NewRepositoryRefusalTests(Base):
    def mutate(self, address, function):
        plan = self.plan()
        function(change_of(plan, address)['change'])
        return plan

    def test_a_new_repository_that_departs_from_the_contract_settings_is_refused(self):
        cases = {
            'mutable tags': lambda c: c['after'].update(image_tag_mutability='MUTABLE'),
            'no exclusion': lambda c: c['after'].update(image_tag_mutability_exclusion_filter=[]),
            'other exclusion': lambda c: c['after'].update(
                image_tag_mutability_exclusion_filter=[{'filter': 'latest', 'filter_type': 'WILDCARD'}]),
            'kms': lambda c: c['after'].update(encryption_configuration=[{'encryption_type': 'KMS'}]),
            'no scan': lambda c: c['after'].update(image_scanning_configuration=[{'scan_on_push': False}]),
            'force delete': lambda c: c['after'].update(force_delete=True),
            'wrong name': lambda c: c['after'].update(name='image-base-go1-28'),
            'wrong artifact tag': lambda c: c['after']['tags'].update(Artifact='go1-26'),
            'extra tag': lambda c: c['after']['tags'].update(Owner='x'),
            'name unknown': lambda c: c['after_unknown'].update(name=True),
            'sensitive': lambda c: c.update(after_sensitive={'name': True}),
        }
        for label, function in cases.items():
            with self.subTest(case=label):
                self.assertRefused(self.mutate(NEW_REPO, function), f'settings {NEW_REPO}')

    def test_a_new_lifecycle_policy_that_differs_from_the_image_base_policy_is_refused(self):
        def alter(change):
            policy = json.loads(change['after']['policy'])
            policy['rules'][0]['selection']['countNumber'] += 1
            change['after']['policy'] = json.dumps(policy)
        self.assertRefused(self.mutate(NEW_LIFECYCLE, alter), f'lifecycle {NEW_LIFECYCLE}')
        self.assertRefused(self.mutate(NEW_LIFECYCLE, lambda c: c['after'].update(policy='not json')),
                           f'lifecycle {NEW_LIFECYCLE}')


class OutputRefusalTests(Base):
    def edit(self, function):
        plan = self.plan()
        function(plan['output_changes']['repositories'])
        return plan

    def test_the_buckets_output_may_not_change(self):
        plan = self.plan()
        plan['output_changes']['buckets']['actions'] = ['update']
        self.assertRefused(plan, 'output buckets')

    def test_the_repositories_output_may_only_gain_the_new_entries(self):
        cases = {
            'an entry removed': lambda o: o['after']['image_base'].pop('go1-26'),
            'an entry renamed': lambda o: o['after']['image_base'].update({'go1-26': 'image-base-other'}),
            'an extra entry': lambda o: o['after']['image_base'].update({'java99': 'image-base-java99'}),
            'a new entry misnamed': lambda o: o['after']['image_base'].update({'go1-27': 'image-base-go1-26'}),
            'a new entry left out': lambda o: o['after']['image_base'].pop('python3-15-dev'),
            'conformance changed': lambda o: o['after'].update(conformance='other'),
            'before without an entry the prior state holds': lambda o: o['before']['image_base'].pop('go1-25'),
            'before with an entry the prior state lacks': lambda o: o['before']['image_base'].update(
                {'go1-27': 'image-base-go1-27'}),
            'an entry dropped from before and after alike': lambda o: (o['before']['image_base'].pop('go1-25'),
                                                                       o['after']['image_base'].pop('go1-25')),
            'an entry renamed in before and after alike': lambda o: (
                o['before']['image_base'].update({'go1-25': 'image-base-other'}),
                o['after']['image_base'].update({'go1-25': 'image-base-other'})),
            'an entry in before and after alike that the prior state does not hold': lambda o: (
                o['before']['image_base'].update({'java99': 'image-base-java99'}),
                o['after']['image_base'].update({'java99': 'image-base-java99'})),
            'unknown part': lambda o: o.update(after_unknown={'image_base': True}),
            'sensitive part': lambda o: o.update(after_sensitive=True),
            'not an update': lambda o: o.update(actions=['no-op']),
            'a delete': lambda o: o.update(actions=['delete']),
        }
        for label, function in cases.items():
            with self.subTest(case=label):
                self.assertRefused(self.edit(function), 'output repositories')

    def test_an_output_outside_the_contract_and_an_absent_repositories_output_are_refused(self):
        plan = self.plan()
        plan['output_changes']['roles'] = {'actions': ['delete'], 'before': {}, 'after': None, 'after_unknown': False,
                                           'before_sensitive': False, 'after_sensitive': False}
        self.assertRefused(plan, 'outputs_are_the_contract_ones')
        plan = self.plan()
        del plan['output_changes']['repositories']
        self.assertRefused(plan, 'output repositories', 'outputs_are_the_contract_ones')


class ListAndCommandLineTests(Base):
    def run_main(self, *arguments):
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            code = V.main(list(arguments))
        return code, json.loads(buffer.getvalue())

    def test_the_command_line_passes_the_real_plan_and_prints_the_hash_of_the_file(self):
        code, document = self.run_main('--plan-json', str(FIXTURE))
        self.assertEqual((code, document['result'], document['plan_json']), (0, 'PASS', FIXTURE.name))
        import hashlib
        self.assertEqual(document['plan_json_sha256'], hashlib.sha256(FIXTURE.read_bytes()).hexdigest())

    def test_an_unreadable_a_duplicated_key_and_a_missing_file_are_refusals_with_exit_one(self):
        with tempfile.TemporaryDirectory() as folder:
            bad = Path(folder) / 'bad.json'
            for label, content in (('not json', '{'), ('duplicated key', '{"a": 1, "a": 2}'), ('a list', '[]')):
                with self.subTest(case=label):
                    bad.write_text(content, encoding='utf-8')
                    code, document = self.run_main('--plan-json', str(bad))
                    self.assertEqual((code, document['result']), (1, 'FAIL'))
        code, document = self.run_main('--plan-json', str(FIXTURE.with_name('absent.json')))
        self.assertEqual((code, document['result']), (1, 'FAIL'))
        code, document = self.run_main()
        self.assertEqual((code, document['result']), (1, 'FAIL'))

    def test_a_list_of_created_addresses_that_leaves_the_contract_or_is_incomplete_is_a_refusal(self):
        with tempfile.TemporaryDirectory() as folder:
            created = Path(folder) / 'created.txt'
            cases = {
                'empty': '',
                'a blank line': NEW_REPO + '\n\n' + NEW_LIFECYCLE + '\n',
                'a repeated address': (NEW_REPO + '\n') * 2,
                'an address outside the contract': 'module.image_base_repository["python3-16"].aws_ecr_repository.this\n',
                'a repository without its lifecycle': NEW_REPO + '\n',
                'a bucket': BUCKET + '\n',
            }
            for label, content in cases.items():
                with self.subTest(case=label):
                    created.write_text(content, encoding='ascii')
                    code, document = self.run_main('--plan-json', str(FIXTURE), '--created', str(created))
                    self.assertEqual((code, document['result']), (1, 'FAIL'))

    def test_read_created_itself_refuses_a_list_outside_the_contract_or_malformed_or_half_an_artifact(self):
        outside = ('module.image_base_repository["python3-16"].aws_ecr_repository.this\n'
                   'module.image_base_repository["python3-16"].aws_ecr_lifecycle_policy.this\n')
        cases = {
            'empty': '',
            'a blank line': NEW_REPO + '\n\n' + NEW_LIFECYCLE + '\n',
            'a repeated address': NEW_REPO + '\n' + NEW_REPO + '\n' + NEW_LIFECYCLE + '\n',
            'a complete pair outside the contract': outside,
            'a repository without its lifecycle': NEW_REPO + '\n',
            'a lifecycle without its repository': NEW_LIFECYCLE + '\n',
            'a bucket': BUCKET + '\n',
        }
        with tempfile.TemporaryDirectory() as folder:
            created = Path(folder) / 'created.txt'
            for label, content in cases.items():
                with self.subTest(case=label):
                    created.write_text(content, encoding='ascii')
                    with self.assertRaises(V.VerificationError):
                        V.read_created(created)
            created.write_text(NEW_REPO + '\n' + NEW_LIFECYCLE + '\n', encoding='ascii')
            self.assertEqual(V.read_created(created), [NEW_REPO, NEW_LIFECYCLE])

    def test_a_smaller_list_refuses_the_real_plan_because_it_creates_more_than_the_list(self):
        smaller = [address for address in CREATED if 'python3-15' not in address]
        document = self.run_verifier(self.plan(), smaller)
        self.assertEqual(document['result'], 'FAIL')
        self.assertIn('creations_are_exactly_the_list', failed(document))


if __name__ == '__main__':
    unittest.main()
