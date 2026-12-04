"""Offline tests of the raw plan verifier of the ECR increment (tools/infra_plan/verify_plan_raw.py, issue 236 phase 2).

The accepted input is the real plan of tests/fixtures/infra/plan-increment-d11.json (output of ``terraform show -json``,
singleton layout, six repositories and their lifecycle policies of go1-27, nodejs26 and python3-15 with the ``-dev``
images) and the observation that the catalog minus those six artifacts gives. Every refusal is that same plan or
observation with one change. The last class mutates the source of the verifier in memory: each guard has a mutant that
a scenario must catch, and the unmutated verifier must pass all scenarios. No Terraform, network, credential or clock.
"""
import copy
import importlib.util
import io
import itertools
import json
import sys
import tempfile
import types
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from distroless_factory.catalog.units import catalog_artifacts

ROOT = Path(__file__).resolve().parents[3]
SOURCE = ROOT / 'tools' / 'infra_plan' / 'verify_plan_raw.py'
FIXTURE = ROOT / 'tests' / 'fixtures' / 'infra' / 'plan-increment-d11.json'
NEW = tuple(f'{unit}{suffix}' for unit in ('go1-27', 'nodejs26', 'python3-15') for suffix in ('', '-dev'))
BEFORE = tuple(a for a in catalog_artifacts() if a not in NEW)
REPO, LIFE = 'aws_ecr_repository', 'aws_ecr_lifecycle_policy'
EXISTING = 'module.image_base_repository["go1-26"].aws_ecr_repository.this'
CREATED = 'module.image_base_repository["go1-27"].aws_ecr_repository.this'
IDENTITY = 'data.aws_caller_identity.current'
_COUNTER = itertools.count()
REAL = json.loads(FIXTURE.read_text(encoding='utf-8'))


def load(source=None):
    name = f'verify_plan_raw_under_test_{next(_COUNTER)}'
    module = types.ModuleType(name)
    module.__file__ = str(SOURCE)
    sys.modules[name] = module
    text = SOURCE.read_text(encoding='utf-8') if source is None else source
    exec(compile(text, str(SOURCE), 'exec'), module.__dict__)
    return module


V = load()


def observe(artifacts, policies=None):
    policies = artifacts if policies is None else policies
    return ([{'type': REPO, 'name': f'image-base-{a}'} for a in artifacts]
            + [{'type': LIFE, 'name': f'image-base-{a}'} for a in policies])


def plan():
    return copy.deepcopy(REAL)


def change(p, address):
    return next(c for c in p['resource_changes'] if c['address'] == address)


def failed(document):
    return sorted(c['check'] for c in document['checks'] if c['result'] == 'FAIL')


def data_read(address):
    return {'address': address, 'mode': 'data', 'type': 'aws_caller_identity', 'name': 'current',
            'provider_name': V.vp.PROVIDER, 'change': {'actions': ['read'], 'before': None, 'after': {}}}


def run(m, p=None, observed=None, layout='singleton'):
    return m.verify(plan() if p is None else p, observe(BEFORE) if observed is None else observed, layout)


class Accepts(unittest.TestCase):
    def test_the_real_plan_is_go_and_names_the_recomputed_increment(self):
        document = run(V)
        self.assertEqual((document['decision'], failed(document)), ('GO', []))
        self.assertEqual(len(document['expected_created']), 12)

    def test_the_identity_read_is_allowed(self):
        p = plan()
        p['resource_changes'].append(data_read(IDENTITY))
        self.assertEqual(run(V, p)['decision'], 'GO')


class Refuses(unittest.TestCase):
    def hold(self, document, *checks):
        self.assertEqual(document['decision'], 'HOLD')
        for check in checks:
            self.assertIn(check, failed(document))

    def test_update_delete_forget_and_replace_of_an_existing_repository(self):
        for actions in (['update'], ['delete'], ['forget'], ['delete', 'create'], ['create', 'delete']):
            with self.subTest(actions=actions):
                p = plan()
                change(p, EXISTING)['change']['actions'] = actions
                self.hold(run(V, p), 'managed_changes_are_the_increment')

    def test_update_of_a_new_repository_and_an_unexpected_create(self):
        p = plan()
        change(p, CREATED)['change']['actions'] = ['update']
        self.hold(run(V, p), 'managed_changes_are_the_increment')
        p = plan()
        change(p, EXISTING)['change']['actions'] = ['create']
        self.hold(run(V, p), 'managed_changes_are_the_increment')

    def test_explicit_iam_by_type_even_with_a_harmless_address(self):
        p = plan()
        other = copy.deepcopy(change(p, 'module.records_bucket.aws_s3_bucket.this'))
        other['address'], other['type'] = 'module.x.aws_s3_bucket.that', 'aws_iam_role'
        p['resource_changes'].append(other)
        self.hold(run(V, p), 'no_explicit_iam_or_registry_resource')

    def test_registry_and_repository_policy_types_and_iam_addresses(self):
        for kind, address in (('aws_ecr_registry_policy', 'module.x.p.this'), ('aws_ecr_repository_policy', 'module.x.q.this'),
                              ('aws_s3_bucket', 'module.x.aws_iam_role.this')):
            with self.subTest(kind=kind):
                p = plan()
                other = copy.deepcopy(change(p, 'module.records_bucket.aws_s3_bucket.this'))
                other['address'], other['type'] = address, kind
                p['resource_changes'].append(other)
                self.hold(run(V, p), 'no_explicit_iam_or_registry_resource')

    def test_a_repeated_address_is_a_hold_even_when_both_copies_are_create(self):
        p = plan()
        p['resource_changes'].append(copy.deepcopy(change(p, CREATED)))
        self.hold(run(V, p), 'no_repeated_address')

    def test_importing_in_either_place(self):
        p = plan()
        change(p, CREATED)['change']['importing'] = {'id': 'x'}
        self.hold(run(V, p), 'no_importing')
        p = plan()
        change(p, EXISTING)['importing'] = {'id': 'x'}
        self.hold(run(V, p), 'no_importing')

    def test_a_data_read_other_than_the_identity_is_a_hold(self):
        p = plan()
        p['resource_changes'].append(data_read('data.aws_iam_policy_document.x'))
        self.hold(run(V, p), 'data_source_reads_are_the_identity_only')

    def test_a_moved_address_is_a_hold(self):
        p = plan()
        change(p, EXISTING)['previous_address'] = 'module.old.aws_ecr_repository.this'
        self.hold(run(V, p), 'managed_changes_are_the_increment')

    def test_a_creation_whose_type_or_provider_disagrees_with_its_address_is_a_hold(self):
        for field, value in (('type', 'aws_s3_bucket'), ('type', 'aws_ecr_lifecycle_policy'), ('type', None),
                             ('provider_name', 'registry.terraform.io/other/aws'), ('provider_name', None),
                             ('name', 'other'), ('mode', 'data')):
            with self.subTest(field=field, value=value):
                p = plan()
                change(p, CREATED)[field] = value
                self.hold(run(V, p), 'type_and_provider_match_the_address')

    def test_the_identity_read_with_another_type_provider_or_mode_is_a_hold(self):
        for field, value in (('type', 'aws_s3_bucket'), ('provider_name', 'registry.terraform.io/other/aws'),
                             ('mode', 'managed')):
            with self.subTest(field=field):
                p = plan()
                read = data_read(IDENTITY)
                read[field] = value
                p['resource_changes'].append(read)
                self.hold(run(V, p), 'type_and_provider_match_the_address')

    def test_a_read_of_the_identity_with_previous_address_is_a_hold(self):
        p = plan()
        read = data_read(IDENTITY)
        read['previous_address'] = 'data.aws_caller_identity.old'
        p['resource_changes'].append(read)
        self.hold(run(V, p), 'no_moved_address')

    def test_previous_address_on_a_creation_is_a_hold_with_the_move_check(self):
        p = plan()
        change(p, CREATED)['previous_address'] = 'module.old.aws_ecr_repository.this'
        self.hold(run(V, p), 'no_moved_address', 'managed_changes_are_the_increment')

    def test_prior_state_that_does_not_match_the_observation(self):
        p = plan()
        for module in p['prior_state']['values']['root_module']['child_modules']:
            for resource in module.get('resources', []):
                if resource['address'] == EXISTING:
                    resource['values']['name'] = 'image-base-other'
        self.hold(run(V, p), 'prior_state_is_the_observation')

    def test_an_observation_that_is_not_the_prior_state(self):
        document = run(V, observed=observe(BEFORE[:-1]))
        self.hold(document, 'prior_state_is_the_observation')

    def test_a_bad_observation_is_a_hold_not_a_crash(self):
        for observed in ([{'type': 'aws_iam_role', 'name': 'image-base-go1-26'}], [{'type': REPO, 'name': 'image-base-x'}],
                         observe(BEFORE) + observe(BEFORE), 'x', 3, [{'type': LIFE, 'name': 'image-base-go1-26'}]):
            with self.subTest(observed=observed):
                document = run(V, observed=observed)
                self.assertEqual((document['decision'], failed(document)), ('HOLD', ['increment_from_catalog']))

    def test_nothing_to_create_and_policy_only_increments_are_a_hold(self):
        document = run(V, observed=observe(catalog_artifacts()))
        self.assertIn('nothing to create', document['checks'][0]['detail'])
        document = run(V, observed=observe(BEFORE + NEW, policies=BEFORE + NEW[1:]))
        self.assertIn('policy-only', document['checks'][0]['detail'])

    def test_the_wrong_layout_is_a_hold(self):
        self.assertEqual(run(V, layout='indexed')['decision'], 'HOLD')

    def test_a_plan_that_is_not_an_object_is_a_hold(self):
        self.assertEqual(run(V, p=[])['decision'], 'HOLD')


class CommandLine(unittest.TestCase):
    def run_main(self, m, p, observed, *extra):
        with tempfile.TemporaryDirectory() as directory:
            plan_file, seen_file = Path(directory, 'plan.json'), Path(directory, 'seen.json')
            plan_file.write_text(json.dumps(p), encoding='utf-8')
            seen_file.write_text(json.dumps(observed), encoding='utf-8')
            out = io.StringIO()
            with redirect_stdout(out):
                code = m.main(['--plan-json', str(plan_file), '--observed', str(seen_file), '--layout', 'singleton', *extra])
        return code, json.loads(out.getvalue())

    def test_exit_zero_and_hashes_on_go_and_one_on_hold(self):
        code, document = self.run_main(V, plan(), observe(BEFORE))
        self.assertEqual((code, document['decision']), (0, 'GO'))
        self.assertEqual(len(document['plan_json_sha256']), 64)
        self.assertEqual(len(document['observed_sha256']), 64)
        p = plan()
        change(p, EXISTING)['change']['actions'] = ['delete']
        self.assertEqual(self.run_main(V, p, observe(BEFORE))[0], 1)

    def test_a_missing_file_and_a_duplicated_key_are_a_hold_with_exit_one(self):
        out = io.StringIO()
        with redirect_stdout(out):
            code = V.main(['--plan-json', '/nonexistent/plan.json', '--observed', '/nonexistent/seen.json'])
        self.assertEqual((code, json.loads(out.getvalue())['decision']), (1, 'HOLD'))
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, 'p.json').write_text('{"a": 1, "a": 2}', encoding='utf-8')
            Path(directory, 's.json').write_text('[]', encoding='utf-8')
            with redirect_stdout(io.StringIO()):
                self.assertEqual(V.main(['--plan-json', str(Path(directory, 'p.json')),
                                         '--observed', str(Path(directory, 's.json'))]), 1)

    def test_the_output_never_carries_an_account_or_a_bucket(self):
        _, document = self.run_main(V, plan(), observe(BEFORE))
        text = json.dumps(document)
        self.assertNotIn('arn:', text)


def probe(m):
    def decision(p=None, observed=None, layout='singleton'):
        try:
            return run(m, p, observed, layout)
        except Exception:
            return {'decision': 'CRASH', 'checks': []}

    def with_change(address, function):
        p = plan()
        function(change(p, address))
        return p

    def duplicate():
        p = plan()
        p['resource_changes'].append(copy.deepcopy(change(p, CREATED)))
        return p

    def importing():
        return with_change(CREATED, lambda c: c['change'].__setitem__('importing', {'id': 'x'}))

    def iam():
        p = plan()
        other = copy.deepcopy(change(p, 'module.records_bucket.aws_s3_bucket.this'))
        other['address'], other['type'] = 'module.x.aws_s3_bucket.that', 'aws_iam_role'
        p['resource_changes'].append(other)
        return p

    def other_read():
        p = plan()
        p['resource_changes'].append(data_read('data.aws_iam_policy_document.x'))
        return p

    def wrong_name():
        p = plan()
        for module in p['prior_state']['values']['root_module']['child_modules']:
            for resource in module.get('resources', []):
                if resource['address'] == EXISTING:
                    resource['values']['name'] = 'image-base-other'
        return p

    def cli_exit():
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, 'p.json').write_text(json.dumps(with_change(EXISTING, lambda c: c['change'].__setitem__('actions', ['delete']))))
            Path(directory, 's.json').write_text(json.dumps(observe(BEFORE)))
            with redirect_stdout(io.StringIO()):
                return m.main(['--plan-json', str(Path(directory, 'p.json')), '--observed', str(Path(directory, 's.json')),
                               '--layout', 'singleton'])

    def mismatched_type():
        return with_change(CREATED, lambda c: c.__setitem__('type', 'aws_s3_bucket'))

    def mismatched_provider():
        return with_change(CREATED, lambda c: c.__setitem__('provider_name', 'registry.terraform.io/other/aws'))

    def read_with_type():
        p = plan()
        read = data_read(IDENTITY)
        read['type'] = 'aws_s3_bucket'
        p['resource_changes'].append(read)
        return p

    def read_with_move():
        p = plan()
        read = data_read(IDENTITY)
        read['previous_address'] = 'data.aws_caller_identity.old'
        p['resource_changes'].append(read)
        return p

    def detail(document):
        return document['checks'][0].get('detail', '')

    return {
        'real_plan_go': lambda: decision()['decision'] == 'GO',
        'update_hold': lambda: decision(with_change(EXISTING, lambda c: c['change'].__setitem__('actions', ['update'])))['decision'] == 'HOLD',
        'update_check_named': lambda: 'managed_changes_are_the_increment' in failed(
            decision(with_change(EXISTING, lambda c: c['change'].__setitem__('actions', ['update'])))),
        'repeated_named': lambda: 'no_repeated_address' in failed(decision(duplicate())),
        'importing_named': lambda: 'no_importing' in failed(decision(importing())),
        'iam_type_named': lambda: 'no_explicit_iam_or_registry_resource' in failed(decision(iam())),
        'type_named': lambda: 'type_and_provider_match_the_address' in failed(decision(mismatched_type())),
        'provider_named': lambda: 'type_and_provider_match_the_address' in failed(decision(mismatched_provider())),
        'read_type_hold': lambda: decision(read_with_type())['decision'] == 'HOLD',
        'read_move_hold': lambda: decision(read_with_move())['decision'] == 'HOLD',
        'other_read_named': lambda: 'data_source_reads_are_the_identity_only' in failed(decision(other_read())),
        'prior_name_named': lambda: 'prior_state_is_the_observation' in failed(decision(wrong_name())),
        'policy_only_named': lambda: 'policy-only' in detail(decision(observed=observe(BEFORE + NEW, policies=BEFORE + NEW[1:]))),
        'nothing_to_create_named': lambda: 'nothing to create' in detail(decision(observed=observe(catalog_artifacts()))),
        'bad_observation_type': lambda: decision(observed='x')['decision'] == 'HOLD',
        'bad_observation_content': lambda: decision(observed=[{'type': REPO, 'name': 'image-base-x'}])['decision'] == 'HOLD',
        'cli_exit_one_on_hold': lambda: cli_exit() == 1,
    }


def run_probe(m):
    result = []
    for name, check in probe(m).items():
        try:
            ok = check() is not False
        except Exception:
            ok = False
        if not ok:
            result.append(name)
    return result


MUTANTS = (
    ('R01 repeated address not looked for', 'repeated = sorted({address for address in addresses if addresses.count(address) > 1})',
     'repeated = []', 'repeated_named'),
    ('R02 importing not looked for', "if change.get('importing') is not None or change['change'].get('importing') is not None)",
     'if False)', 'importing_named'),
    ('R03 IAM type not looked for', "IAM_TYPE = re.compile(r'^aws_iam_|", "IAM_TYPE = re.compile(r'^zzz_|", 'iam_type_named'),
    ('R04 managed changes not checked', 'inc.check_plan_changes(increment, managed)', 'None', 'update_check_named'),
    ('R05 any data read allowed', 'and not vp._data_check(change)[0])', 'and False)', 'other_read_named'),
    ('R06 prior state not bound', 'set(names) == observed_repos and not wrong', 'True', 'prior_name_named'),
    ('R07 unpaired increment accepted', 'if unpaired:', 'if False:', 'policy_only_named'),
    ('R08 empty increment accepted', 'if not increment.creations:', 'if False:', 'nothing_to_create_named'),
    ('R09 decision always GO', "'GO' if report.document()['result'] == 'PASS' else 'HOLD'", "'GO'", 'update_hold'),
    ('R10 type error not caught', 'except (TypeError, ValueError) as error:', 'except ValueError as error:', 'bad_observation_type'),
    ('R11 raw checks skipped', 'if isinstance(plan, dict):', 'if False:', 'repeated_named'),
    ('R12 exit code always zero', "return 0 if document['decision'] == 'GO' else 1", 'return 0', 'cli_exit_one_on_hold'),
    ('R14 type not compared', "change.get('type') == found.group(2) and", 'True and', 'type_named'),
    ('R15 provider not compared', "and change.get('provider_name') == vp.PROVIDER)", ')', 'provider_named'),
    ('R16 move not looked for in data reads', "if change.get('previous_address') is not None)", 'if False)', 'read_move_hold'),
    ('R17 identity check dropped', 'for change in changes if not _identity_agrees(change))', 'for change in changes if False)', 'read_type_hold'),
    ('R13 bad observation accepted', "except inc.IncrementRefused as error:\n        document['checks']",
     "except ZeroDivisionError as error:\n        document['checks']", 'bad_observation_content'),
)


class GuardMutants(unittest.TestCase):
    def test_unmutated_module_passes_every_scenario(self):
        self.assertEqual(run_probe(V), [])

    def test_every_mutant_is_killed_by_its_scenario(self):
        source = SOURCE.read_text(encoding='utf-8')
        for label, old, new, scenario in MUTANTS:
            with self.subTest(mutant=label):
                self.assertEqual(source.count(old), 1, 'the mutated text must appear exactly once in the module')
                self.assertIn(scenario, run_probe(load(source.replace(old, new))))

    def test_every_scenario_is_used_by_some_mutant_or_is_a_positive_control(self):
        self.assertEqual(set(probe(V)) - {m[3] for m in MUTANTS} - {'real_plan_go'}, set())


if __name__ == '__main__':
    unittest.main()
