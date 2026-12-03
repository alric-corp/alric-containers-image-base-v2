"""Offline tests of the deterministic ECR increment (tools/infra_plan/ecr_catalog_increment.py, issue 236 phase 1).

The observation of existing resources is built in memory; no Terraform, network, credential or clock is used and no
test is skipped. The parity cases use the real catalog (12 units, 24 images) and the six repositories of D11 (issue
211). The last class mutates the source of the module in memory: every guard has a mutant that the scenarios of
``probe`` must catch, and the unmutated module must pass all of them.
"""
import importlib.util
import itertools
import sys
import tempfile
import types
import unittest
from pathlib import Path

from distroless_factory.catalog.units import canonical_units, catalog_artifacts

ROOT = Path(__file__).resolve().parents[3]
SOURCE = ROOT / 'tools' / 'infra_plan' / 'ecr_catalog_increment.py'
D11_MANIFEST = ROOT / 'tools' / 'infra_plan' / 'plan-increment-d11.txt'
NEW_UNITS = ('go1-27', 'nodejs26', 'python3-15')
NEW = tuple(f'{unit}{suffix}' for unit in NEW_UNITS for suffix in ('', '-dev'))
REPO, LIFE = 'aws_ecr_repository', 'aws_ecr_lifecycle_policy'
_COUNTER = itertools.count()


def load(source=None):
    """Import the module from the file, or from mutated source text, under a unique name."""
    name = f'ecr_catalog_increment_under_test_{next(_COUNTER)}'
    module = types.ModuleType(name)
    module.__file__ = str(SOURCE)
    sys.modules[name] = module
    text = SOURCE.read_text(encoding='utf-8') if source is None else source
    exec(compile(text, str(SOURCE), 'exec'), module.__dict__)
    return module


def observe(artifacts, policies=None):
    """Observation of existing resources: a repository for each artifact and, by default, its policy."""
    policies = artifacts if policies is None else policies
    return ([{'type': REPO, 'name': f'image-base-{a}'} for a in artifacts]
            + [{'type': LIFE, 'name': f'image-base-{a}'} for a in policies])


def repo_addr(artifact):
    return f'module.image_base_repository["{artifact}"].aws_ecr_repository.this'


def life_addr(artifact, suffix='[0]'):
    return f'module.image_base_repository["{artifact}"].aws_ecr_lifecycle_policy.this{suffix}'


def plan_of(increment, extra=()):
    """The resource_changes of a plan that creates the increment and leaves two existing resources alone."""
    changes = [{'address': a, 'actions': ['create']} for a in increment.addresses]
    changes += [{'address': repo_addr('go1-26'), 'actions': ['no-op']},
                {'address': 'module.records_bucket.aws_s3_bucket.this', 'actions': ['no-op']}]
    replaced = {c.get('address') for c in extra if isinstance(c, dict)}
    return [c for c in changes if c['address'] not in replaced] + list(extra)


M = load()
BEFORE = tuple(a for a in catalog_artifacts() if a not in NEW)


def codes(error):
    return sorted(issue.code for issue in error.exception.issues)


class ParityWithCatalog(unittest.TestCase):
    def test_catalog_is_12_units_and_24_images(self):
        self.assertEqual((len(canonical_units()), len(catalog_artifacts())), (12, 24))

    def test_full_registry_needs_nothing(self):
        increment = M.compute_increment(observe(catalog_artifacts()))
        self.assertEqual((increment.creations, increment.manifest, increment.artifacts), ((), '', ()))

    def test_empty_registry_creates_every_catalog_artifact_twice(self):
        increment = M.compute_increment([])
        self.assertEqual(len(increment.creations), 48)
        self.assertEqual(increment.artifacts, catalog_artifacts())

    def test_six_absent_repositories_of_issue_211_singleton_layout_equals_the_d11_manifest(self):
        increment = M.compute_increment(observe(BEFORE), layout='singleton')
        self.assertEqual(increment.artifacts, NEW)
        self.assertEqual(len(increment.creations), 12)
        self.assertEqual(increment.manifest, D11_MANIFEST.read_text(encoding='ascii'))

    def test_six_absent_repositories_indexed_layout_is_accepted_by_the_d17_reader(self):
        increment = M.compute_increment(observe(BEFORE))
        self.assertEqual(increment.artifacts, NEW)
        self.assertIn(life_addr('go1-27'), increment.addresses)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'created.txt'
            path.write_text(increment.manifest, encoding='ascii')
            self.assertEqual(M.d17.read_created(path), list(increment.addresses))

    def test_singleton_manifest_is_accepted_by_the_d17_reader(self):
        increment = M.compute_increment(observe(BEFORE), layout='singleton')
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'created.txt'
            path.write_text(increment.manifest, encoding='ascii')
            self.assertEqual(M.d17.read_created(path), list(increment.addresses))

    def test_every_unit_alone_missing_gives_exactly_its_members(self):
        for unit in canonical_units():
            with self.subTest(unit=unit.unit_id):
                rest = tuple(a for a in catalog_artifacts() if a not in unit.members)
                self.assertEqual(M.compute_increment(observe(rest)).artifacts, unit.members)


class MissingAndNames(unittest.TestCase):
    def test_missing_repositories_are_identified_in_catalog_order(self):
        increment = M.compute_increment(observe(tuple(a for a in catalog_artifacts() if a not in ('java25', 'dotnet10-dev'))))
        self.assertEqual(increment.artifacts, ('dotnet10-dev', 'java25'))

    def test_names_come_from_the_catalog_only(self):
        for creation in M.compute_increment([]).creations:
            self.assertIn(creation.artifact, catalog_artifacts())
            self.assertIn(f'["{creation.artifact}"]', creation.address)

    def test_only_repository_and_lifecycle_policy_are_created(self):
        self.assertEqual({c.resource_type for c in M.compute_increment([]).creations}, {REPO, LIFE})

    def test_repository_without_policy_creates_only_the_policy(self):
        increment = M.compute_increment(observe(catalog_artifacts(), policies=tuple(a for a in catalog_artifacts() if a != 'java21')))
        self.assertEqual(increment.addresses, (life_addr('java21'),))

    def test_unknown_catalog_name_is_refused(self):
        for name in ('image-base-go1-24', 'image-base-', 'image-base-go1-26-dev-x', 'distroless-v2-conformance', 'go1-26'):
            with self.subTest(name=name), self.assertRaises(M.IncrementRefused) as error:
                M.compute_increment([{'type': REPO, 'name': name}])
            self.assertEqual(codes(error), ['OUT_OF_CATALOG'])

    def test_observation_has_no_free_name_input(self):
        with self.assertRaises(TypeError):
            M.compute_increment(['image-base-go1-26'][0].upper())
        with self.assertRaises(TypeError):
            M.compute_increment({'repositories': []})

    def test_unknown_layout_is_refused(self):
        with self.assertRaises(ValueError):
            M.compute_increment([], layout='other')


class ObservationRefusals(unittest.TestCase):
    def refused(self, observed, *expected):
        with self.assertRaises(M.IncrementRefused) as error:
            M.compute_increment(observed)
        self.assertEqual(codes(error), sorted(expected))

    def test_resource_of_another_type_is_out_of_scope(self):
        for kind in ('aws_iam_role', 'aws_ecr_registry_policy', 'aws_ecr_repository_policy', 'aws_s3_bucket', 'x'):
            with self.subTest(kind=kind):
                self.refused([{'type': kind, 'name': 'image-base-go1-26'}], 'OUT_OF_SCOPE_RESOURCE')

    def test_malformed_entries_are_refused(self):
        for entry in ('x', None, {}, {'type': REPO}, {'type': REPO, 'name': ''}, {'type': REPO, 'name': 'a', 'extra': 1},
                      {'type': 1, 'name': 'a'}):
            with self.subTest(entry=entry):
                self.refused([entry], 'INVALID_OBSERVATION')

    def test_repeated_entry_is_refused(self):
        self.refused(observe(('go1-26',)) + [{'type': REPO, 'name': 'image-base-go1-26'}], 'DUPLICATE_OBSERVATION')

    def test_policy_without_repository_is_refused(self):
        self.refused([{'type': LIFE, 'name': 'image-base-go1-26'}], 'ORPHAN_LIFECYCLE')

    def test_every_issue_is_reported_not_only_the_first(self):
        self.refused([{'type': 'aws_iam_role', 'name': 'x'}, {'type': REPO, 'name': 'nope'}, 3,
                      {'type': LIFE, 'name': 'image-base-go1-26'}],
                     'INVALID_OBSERVATION', 'OUT_OF_CATALOG', 'OUT_OF_SCOPE_RESOURCE', 'ORPHAN_LIFECYCLE')

    def test_nothing_is_created_when_refused(self):
        with self.assertRaises(M.IncrementRefused):
            M.compute_increment(observe(BEFORE) + [{'type': 'aws_iam_role', 'name': 'x'}])


class Determinism(unittest.TestCase):
    def test_same_input_same_output(self):
        self.assertEqual(M.compute_increment(observe(BEFORE)), M.compute_increment(observe(BEFORE)))

    def test_order_of_the_observation_does_not_matter(self):
        forward = observe(BEFORE)
        self.assertEqual(M.compute_increment(forward), M.compute_increment(list(reversed(forward))))
        self.assertEqual(M.compute_increment(forward), M.compute_increment(tuple(forward)))

    def test_output_order_is_the_catalog_order_with_repository_first(self):
        creations = M.compute_increment([]).creations
        self.assertEqual([c.artifact for c in creations[::2]], list(catalog_artifacts()))
        self.assertEqual([c.resource_type for c in creations[:2]], [REPO, LIFE])

    def test_manifest_is_sorted_ascii_one_per_line(self):
        manifest = M.compute_increment(observe(BEFORE)).manifest
        self.assertEqual(manifest.splitlines(), sorted(manifest.splitlines()))
        self.assertTrue(manifest.endswith('\n') and manifest.isascii())

    def test_input_is_not_changed(self):
        observed = observe(BEFORE)
        copy = [dict(entry) for entry in observed]
        M.compute_increment(observed)
        self.assertEqual(observed, copy)


class PlanChanges(unittest.TestCase):
    def setUp(self):
        self.increment = M.compute_increment(observe(BEFORE))

    def refused(self, changes, *expected):
        with self.assertRaises(M.IncrementRefused) as error:
            M.check_plan_changes(self.increment, changes)
        self.assertEqual(codes(error), sorted(expected))

    def test_create_of_exactly_the_increment_passes(self):
        self.assertIsNone(M.check_plan_changes(self.increment, plan_of(self.increment)))

    def test_empty_increment_with_only_no_ops_passes(self):
        full = M.compute_increment(observe(catalog_artifacts()))
        self.assertIsNone(M.check_plan_changes(full, plan_of(full)))

    def test_update_delete_forget_read_are_refused(self):
        for action in ('update', 'delete', 'forget', 'read'):
            with self.subTest(action=action):
                self.refused(plan_of(self.increment, [{'address': repo_addr('go1-26'), 'actions': [action]}]), action.upper())

    def test_replace_is_refused_in_both_orders(self):
        for actions in (['delete', 'create'], ['create', 'delete']):
            with self.subTest(actions=actions):
                self.refused(plan_of(self.increment, [{'address': repo_addr('go1-26'), 'actions': actions}]), 'REPLACE')

    def test_update_of_an_address_of_the_increment_is_refused(self):
        changes = [c for c in plan_of(self.increment) if c['address'] != repo_addr('go1-27')]
        self.refused(changes + [{'address': repo_addr('go1-27'), 'actions': ['update']}], 'UPDATE')

    def test_moved_address_is_refused(self):
        moved = {'address': repo_addr('go1-26'), 'actions': ['no-op'], 'previous_address': repo_addr('go1-25')}
        self.refused(plan_of(self.increment, [moved]), 'MOVE')

    def test_creation_outside_the_increment_is_refused(self):
        self.refused(plan_of(self.increment, [{'address': repo_addr('go1-25'), 'actions': ['create']}]), 'UNEXPECTED_CREATE')

    def test_change_outside_the_two_types_is_refused(self):
        for address in ('module.records_bucket.aws_s3_bucket_policy.this', 'aws_iam_role.x',
                        'module.image_base_repository["go1-26"].aws_ecr_repository_policy.this'):
            for action in ('create', 'update', 'delete'):
                with self.subTest(address=address, action=action):
                    self.refused(plan_of(self.increment, [{'address': address, 'actions': [action]}]), 'OUT_OF_SCOPE_CHANGE')

    def test_missing_creation_is_refused_when_left_as_is_or_not_mentioned(self):
        left = [c for c in plan_of(self.increment) if c['address'] != repo_addr('go1-27')]
        self.refused(left, 'MISSING_CREATE')
        self.refused(left + [{'address': repo_addr('go1-27'), 'actions': ['no-op']}], 'MISSING_CREATE')

    def test_other_layout_is_refused(self):
        changes = [c for c in plan_of(self.increment) if c['address'] != life_addr('go1-27')]
        self.refused(changes + [{'address': life_addr('go1-27', ''), 'actions': ['create']}], 'LAYOUT', 'MISSING_CREATE')

    def test_malformed_changes_are_refused(self):
        for change in ('x', {}, {'address': 'a'}, {'address': 'a', 'actions': []}, {'address': 'a', 'actions': 'create'}):
            with self.subTest(change=change):
                self.refused(plan_of(self.increment, [change]), 'INVALID_CHANGE')

    def test_unknown_action_is_refused(self):
        self.refused(plan_of(self.increment, [{'address': repo_addr('go1-26'), 'actions': ['other']}]), 'UNKNOWN_ACTION')

    def test_a_repeated_address_is_refused_even_when_both_are_create(self):
        self.refused(plan_of(self.increment) + [{'address': repo_addr('go1-27'), 'actions': ['create']}], 'DUPLICATE_CHANGE')

    def test_a_received_increment_is_not_trusted(self):
        good = self.increment.creations[0]
        for creation in (M.Creation('go1-24', REPO, repo_addr('go1-24')), M.Creation('go1-27', LIFE, repo_addr('go1-27')),
                         M.Creation('go1-27', 'aws_iam_role', 'aws_iam_role.x'), good, 'x'):
            with self.subTest(creation=creation):
                with self.assertRaises(M.IncrementRefused) as error:
                    M.check_plan_changes(M.Increment('indexed', self.increment.creations + (creation,)), plan_of(self.increment))
                self.assertEqual(codes(error), ['INVALID_INCREMENT'])
        for bad in ('x', M.Increment('other', ()), M.Increment('indexed', [])):
            with self.subTest(bad=bad):
                with self.assertRaises(M.IncrementRefused):
                    M.check_plan_changes(bad, plan_of(self.increment))

    def test_all_issues_are_reported(self):
        self.refused(plan_of(self.increment, [{'address': repo_addr('go1-26'), 'actions': ['delete']},
                                              {'address': 'aws_iam_role.x', 'actions': ['create']}]),
                     'DELETE', 'OUT_OF_SCOPE_CHANGE')


def probe(m):
    """Scenarios that each guard of the module must satisfy; a scenario fails by assertion or by exception."""
    inc = m.compute_increment(observe(BEFORE))
    full = m.compute_increment(observe(catalog_artifacts()))

    def refuses(call, *expected):
        try:
            call()
        except m.IncrementRefused as error:
            return sorted(i.code for i in error.issues) == sorted(expected)
        return False

    def plan(*extra):
        return lambda: m.check_plan_changes(inc, plan_of(inc, extra))

    class Narrow:  # the contract of infra/dev without one address, to prove the contract guard is read
        increment_contract = staticmethod(lambda created: [a for a in created if 'go1-27-dev' not in a])
        REPOSITORY, LIFECYCLE = m.d17.REPOSITORY, m.d17.LIFECYCLE

    def contract_guard():
        original = m.d17
        m.d17 = Narrow
        try:
            return refuses(lambda: m.compute_increment(observe(BEFORE)), 'OUTSIDE_INFRA_CONTRACT', 'OUTSIDE_INFRA_CONTRACT')
        finally:
            m.d17 = original

    def received(creations):
        return lambda: m.check_plan_changes(m.Increment('indexed', creations), plan_of(inc))

    def received_contract_guard():
        original = m.d17
        m.d17 = Narrow
        try:
            return refuses(received(inc.creations), 'INVALID_INCREMENT', 'INVALID_INCREMENT')
        finally:
            m.d17 = original

    unreadable = [{'type': REPO, 'name': 'image-base-go1-26'}]
    update = {'address': repo_addr('go1-26'), 'actions': ['update']}
    return {name: check for name, check in {
        'missing_repository_found': lambda: inc.artifacts == NEW and len(inc.creations) == 12,
        'missing_policy_found': lambda: any(c.address == life_addr('go1-26') for c in m.compute_increment(unreadable).creations),
        'nothing_missing': lambda: full.creations == (),
        'catalog_order': lambda: [c.artifact for c in m.compute_increment([]).creations[::2]] == list(catalog_artifacts()),
        'repository_before_policy': lambda: [c.resource_type for c in inc.creations[:2]] == [REPO, LIFE],
        'sorted_manifest': lambda: inc.manifest.splitlines() == sorted(inc.manifest.splitlines()) and inc.manifest != '',
        'layout_indexed': lambda: life_addr('go1-27') in inc.addresses,
        'layout_singleton': lambda: life_addr('go1-27', '') in m.compute_increment(observe(BEFORE), 'singleton').addresses,
        'layout_value_checked': lambda: refuses_value(m),
        'type_out_of_scope': lambda: refuses(lambda: m.compute_increment([{'type': 'aws_iam_role', 'name': 'image-base-go1-26'}]),
                                             'OUT_OF_SCOPE_RESOURCE'),
        'name_out_of_catalog': lambda: refuses(lambda: m.compute_increment([{'type': REPO, 'name': 'image-base-go1-24'}]),
                                               'OUT_OF_CATALOG'),
        'prefix_required': lambda: refuses(lambda: m.compute_increment([{'type': REPO, 'name': 'distroless-go1-26'}]),
                                           'OUT_OF_CATALOG'),
        'malformed_entry': lambda: refuses(lambda: m.compute_increment(
            [{'type': REPO, 'name': 'image-base-go1-26', 'extra': 'x'}]), 'INVALID_OBSERVATION'),
        'duplicate_entry': lambda: refuses(lambda: m.compute_increment(observe(('go1-26',)) + observe(('go1-26',), ())),
                                           'DUPLICATE_OBSERVATION'),
        'orphan_policy': lambda: refuses(lambda: m.compute_increment([{'type': LIFE, 'name': 'image-base-go1-26'}]),
                                         'ORPHAN_LIFECYCLE'),
        'infra_contract_read': contract_guard,
        'valid_plan_passes': lambda: m.check_plan_changes(inc, plan_of(inc)) is None,
        'update_refused': lambda: refuses(plan(update), 'UPDATE'),
        'delete_refused': lambda: refuses(plan({'address': repo_addr('go1-26'), 'actions': ['delete']}), 'DELETE'),
        'replace_refused': lambda: refuses(plan({'address': repo_addr('go1-26'), 'actions': ['delete', 'create']}), 'REPLACE'),
        'move_refused': lambda: refuses(plan({'address': repo_addr('go1-26'), 'actions': ['no-op'], 'previous_address': 'x'}),
                                        'MOVE'),
        'unexpected_create_refused': lambda: refuses(plan({'address': repo_addr('go1-25'), 'actions': ['create']}),
                                                     'UNEXPECTED_CREATE'),
        'out_of_scope_change_refused': lambda: refuses(plan({'address': 'aws_iam_role.x', 'actions': ['create']}),
                                                       'OUT_OF_SCOPE_CHANGE'),
        'missing_create_noop_refused': lambda: refuses(
            lambda: m.check_plan_changes(inc, [c for c in plan_of(inc) if c['address'] != repo_addr('go1-27')]
                                         + [{'address': repo_addr('go1-27'), 'actions': ['no-op']}]), 'MISSING_CREATE'),
        'missing_create_absent_refused': lambda: refuses(
            lambda: m.check_plan_changes(inc, [c for c in plan_of(inc) if c['address'] != repo_addr('go1-27')]),
            'MISSING_CREATE'),
        'layout_mismatch_refused': lambda: refuses(
            lambda: m.check_plan_changes(inc, [c for c in plan_of(inc) if c['address'] != life_addr('go1-27')]
                                         + [{'address': life_addr('go1-27', ''), 'actions': ['create']}]),
            'LAYOUT', 'MISSING_CREATE'),
        'duplicate_change_refused': lambda: refuses(
            lambda: m.check_plan_changes(inc, plan_of(inc) + [{'address': repo_addr('go1-27'), 'actions': ['create']}]),
            'DUPLICATE_CHANGE'),
        'foreign_creation_refused': lambda: refuses(received(inc.creations + (m.Creation('go1-27', LIFE, repo_addr('go1-27')),)),
                                                    'INVALID_INCREMENT'),
        'received_contract_guard': received_contract_guard,
        'repeated_creation_refused': lambda: refuses(received(inc.creations + inc.creations[:1]), 'INVALID_INCREMENT'),
        'invalid_change_refused': lambda: refuses(plan({'address': 'a'}), 'INVALID_CHANGE'),
    }.items()}


def refuses_value(m):
    try:
        m.compute_increment([], layout='other')
    except ValueError:
        return True
    return False


def run_probe(m):
    """Names of the scenarios that fail."""
    failed = []
    for name, check in probe(m).items():
        try:
            ok = check() is not False
        except Exception:  # a crash is a failed scenario, which is how a mutant dies
            ok = False
        if not ok:
            failed.append(name)
    return failed


# (id, text in the module, replacement, scenario that must fail)
MUTANTS = (
    ('M01 type guard removed', 'if kind not in ADMITTED_TYPES:', 'if False:', 'type_out_of_scope'),
    ('M02 name guard removed', 'if artifact is None:', 'if False:', 'name_out_of_catalog'),
    ('M03 prefix not required', 'if not name.startswith(NAME_PREFIX):', 'if False:', 'prefix_required'),
    ('M04 duplicate guard removed', 'if artifact in found[kind]:', 'if False:', 'duplicate_entry'),
    ('M05 orphan guard removed', 'sorted(found[LIFECYCLE_TYPE] - found[REPOSITORY_TYPE])', '[]', 'orphan_policy'),
    ('M06 malformed entry accepted', "set(entry) == {'type', 'name'}", 'True', 'malformed_entry'),
    ('M07 missing repository ignored', 'if artifact not in repositories:', 'if False:', 'missing_repository_found'),
    ('M08 missing policy ignored', 'if artifact not in policies:', 'if False:', 'missing_policy_found'),
    ('M09 reverse catalog order', 'for artifact in catalog_artifacts():', 'for artifact in sorted(catalog_artifacts(), reverse=True):',
     'catalog_order'),
    ('M10 contract guard removed', 'if outside:', 'if False:', 'infra_contract_read'),
    ('M11 manifest not sorted', 'return tuple(sorted(creation.address for creation in self.creations))',
     'return tuple(creation.address for creation in self.creations)', 'sorted_manifest'),
    ('M12 layout value unchecked', 'if layout not in LAYOUTS:', 'if False:', 'layout_value_checked'),
    ('M13 indexed layout lost', "if resource_type == LIFECYCLE_TYPE and layout == 'indexed' else base",
     'if False else base', 'layout_indexed'),
    ('M14 move guard removed', "if change.get('previous_address') is not None:", 'if False:', 'move_refused'),
    ('M15 out-of-scope change allowed', "if actions != ['no-op']:", 'if False:', 'out_of_scope_change_refused'),
    ('M16 unexpected create allowed', 'if address in expected:\n                created.add(address)',
     'if True:\n                created.add(address)', 'unexpected_create_refused'),
    ('M17 no-op of a needed creation accepted', "elif actions == ['no-op']:\n            if address in expected:",
     "elif actions == ['no-op']:\n            if False:", 'missing_create_noop_refused'),
    ('M18 replace guard removed', 'elif len(actions) > 1:', 'elif False:', 'replace_refused'),
    ('M19 update guard removed', 'elif actions[0] in _FORBIDDEN_ACTIONS:', 'elif False:', 'update_refused'),
    ('M20 unmentioned creation ignored', 'for address in sorted(expected - created):', 'for address in []:',
     'missing_create_absent_refused'),
    ('M21 layout mismatch ignored', "if address == exact else ('LAYOUT', match[1])", 'if True else (None, None)',
     'layout_mismatch_refused'),
    ('M22 invalid change ignored', 'if not (isinstance(address, str)', 'if False and (isinstance(address, str)', 'invalid_change_refused'),
    ('M24 repeated address accepted', 'if address in listed:', 'if False:', 'duplicate_change_refused'),
    ('M25 received creation not validated', 'if not valid or creation.address in seen:', 'if False:', 'foreign_creation_refused'),
    ('M26 repeated creation accepted', 'if not valid or creation.address in seen:', 'if not valid:', 'repeated_creation_refused'),
    ('M27 received contract guard removed', 'sorted(seen - set(d17.increment_contract(sorted(seen)))) if seen else []', '[]',
     'received_contract_guard'),
    ('M23 delete code lost', "issues.append(Issue(actions[0].upper(), address,", "issues.append(Issue('X', address,", 'delete_refused'),
)


class GuardMutants(unittest.TestCase):
    def test_unmutated_module_passes_every_scenario(self):
        self.assertEqual(run_probe(M), [])

    def test_mutant_table_has_unique_ids_and_known_scenarios(self):
        self.assertEqual(len({m[0] for m in MUTANTS}), len(MUTANTS))
        self.assertTrue({m[3] for m in MUTANTS} <= set(probe(M)))

    def test_every_mutant_is_killed_by_its_scenario(self):
        source = SOURCE.read_text(encoding='utf-8')
        for label, old, new, scenario in MUTANTS:
            with self.subTest(mutant=label):
                self.assertEqual(source.count(old), 1, 'the mutated text must appear exactly once in the module')
                self.assertIn(scenario, run_probe(load(source.replace(old, new))))

    def test_every_scenario_is_used_by_some_mutant_or_is_a_positive_control(self):
        positive = {'nothing_missing', 'valid_plan_passes', 'layout_singleton', 'repository_before_policy'}
        self.assertEqual(set(probe(M)) - {m[3] for m in MUTANTS} - positive, set())


if __name__ == '__main__':
    unittest.main()
