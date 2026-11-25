"""Contraprovas do consumidor do contrato ``factory-recipe-generator-d19-v3`` (#218, corte 2): fixtures do esquema.

Não roda o gerador: monta, neste arquivo, um contrato que segue o esquema documentado pela OP 3 em
``docs/engineering/gerador-deterministico-receitas.md`` (#257, ``4299a684``) e muta um campo por caso. A
comparação usa só ``artifacts[].sha256`` e ``release_lock``, nunca ``provenance_sha256``.
"""
import copy
import hashlib
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'pipeline' / 'scripts'))
import mechanical_update_contract as contract_mod  # noqa: E402
import mechanical_update_eligibility as elig  # noqa: E402

POLICY = json.loads((ROOT / 'pipeline/mechanical-update/D19.json').read_bytes())
SPEC = POLICY['contract']
TRUST = 'b' * 40
VERSION = '1.2.4'


def h(label):
    return hashlib.sha256(label.encode()).hexdigest()


def contract(unit='nodejs24', version=VERSION):
    major = SPEC['units'][unit]
    recipe, pins = f'recipe of {unit} {version}\n', f'pins of {unit} {version}\n'
    release_dir = SPEC['release_dir'].replace('{major}', major).replace('{version}', version)
    arch = lambda name, melange: {'melange_arch': melange, 'platform': 'linux', 'tarball_name': f'node-{name}.tar.xz',
                                  'download_url': f'https://example/{name}', 'tarball_sha256': h('t' + name), 'binary_sha256': h('b' + name)}
    lock = {'apko_yaml_sha256': {}, 'architectures': {'amd64': arch('amd64', 'x86_64'), 'arm64': arch('arm64', 'aarch64')},
            'coverage_assessment_sha256': h('cov'), 'epoch': 0, 'family': 'nodejs', 'generator_version': '2.0.0',
            'manifest_sha256': h('manifest'), 'melange_yaml_sha256': h(recipe), 'package_name': 'a-package',
            'pins_sha256': h(pins), 'schema_version': 3, 'signer_fingerprint': 'A' * 40,
            'template_identity': 'templates-1', 'trust_commit': TRUST, 'unit': unit, 'upstream_version': version,
            'lock_sha256': h('lock'), 'pins_text': pins}
    gates = {**{g: 'PASS' for g in contract_mod.PASS_GATES}, **{g: 'DECLARED' for g in contract_mod.DECLARED_GATES},
             **{g: 'REQUIRED_DOWNSTREAM' for g in contract_mod.DOWNSTREAM}}
    return {'schema_version': 3, 'contract': 'factory-recipe-generator-d19-v3', 'generator_version': '2.0.0', 'family': 'nodejs',
            'unit': unit, 'upstream_version': version, 'd21_window_independent': True, 'trust_commit': TRUST,
            'trust_binding': 'CALLER_ASSERTED', 'candidate_tree_checked': True,
            'eligibility': {'status': 'ELIGIBLE', 'eligible': True, 'reason_code': 'ELIGIBLE', 'detail': '', 'hold_required': False,
                            'refused': False, 'gates': gates,
                            'gates_verified': {g: v == 'PASS' for g, v in gates.items()},
                            'downstream_gates_required': sorted(g for g, v in gates.items() if v == 'REQUIRED_DOWNSTREAM')},
            'template_identity': 'templates-1',
            'artifacts': [{'path': SPEC['recipe'].replace('{major}', major), 'kind': 'melange_recipe', 'sha256': h(recipe),
                           'bytes': len(recipe), 'content': recipe},
                          {'path': release_dir + 'PINS', 'kind': 'release_pins', 'sha256': h(pins), 'bytes': len(pins), 'content': pins}],
            'release_lock': lock, 'provenance_report': {'provenance_sha256': h('environment-dependent')},
            'pins_verification': {'passed': True, 'code': 'PASS', 'output': 'RESULT PASS'}}


def check(c, trust=TRUST):
    return contract_mod.check(contract_mod.parse(json.dumps(c).encode()), spec=SPEC, trust_commit=trust)


class ContractTests(unittest.TestCase):
    def hold(self, c, code, trust=TRUST):
        with self.assertRaises(elig.Hold) as caught:
            check(c, trust)
        self.assertEqual(caught.exception.code, code)

    def case(self, change, code, **kwargs):
        c = contract(**kwargs)
        change(c)
        self.hold(c, code)

    def test_a_contract_of_the_schema_gives_the_exact_files_the_pr_must_have(self):
        for unit, major in (('nodejs24', '24'), ('nodejs22', '22')):
            with self.subTest(unit=unit):
                checked = check(contract(unit))
                d = f'pipeline/release/nodejs{major}/v{VERSION}/'
                self.assertEqual(sorted(checked['files']), sorted([f'pipeline/melange/image-base-nodejs-{major}.yaml', d + 'PINS',
                                                                  d + 'SHASUMS256.txt', d + 'SHASUMS256.txt.sig']))
                self.assertEqual(checked['files'][d + 'SHASUMS256.txt'], h('manifest'))
                self.assertIsNone(checked['files'][d + 'SHASUMS256.txt.sig'])  # candidate data, no hash in the contract
                self.assertEqual((checked['unit'], checked['version'], checked['lock_sha256']), (unit, VERSION, h('lock')))

    def test_the_evidence_comes_from_the_lock_and_the_generator_gates(self):
        c = contract()
        evidence = contract_mod.evidence_from(c, check(c))
        self.assertEqual(evidence['tarball_sha256'], {'x86_64': h('tamd64'), 'aarch64': h('tarm64')})
        self.assertEqual(evidence['binary_sha256'], {'x86_64': h('bamd64'), 'aarch64': h('barm64')})
        self.assertEqual(evidence['version'], VERSION)
        self.assertEqual(evidence['signature'], {'verified': True, 'checksums_sha256': h('manifest')})
        self.assertEqual(evidence['embedded_components'], {'changed': True, 'coverage': {'result': 'COVERED', 'assessment_sha256': h('cov')}})
        self.assertEqual(evidence['cve'], {'regression_check': 'DONE', 'regressions': []})
        self.assertEqual(set(evidence), {'version', 'tarball_sha256', 'binary_sha256', 'signature', 'embedded_components', 'cve'})

    def test_the_evidence_never_claims_what_a_gate_did_not_verify(self):
        for gate, path in (('SIGNATURE', ('signature', 'verified')), ('D41_EVIDENCE', ('embedded_components', 'coverage', 'result')),
                           ('D46_NON_REGRESSION', ('cve', 'regression_check'))):
            with self.subTest(gate=gate):
                c = contract()
                checked = check(c)
                c['eligibility']['gates'][gate] = 'REQUIRED_DOWNSTREAM'  # not reachable through check(), but the builder must not trust it
                value = contract_mod.evidence_from(c, checked)
                for key in path:
                    value = value[key]
                self.assertIn(value, (False, 'ABSENT'))
        c = contract()
        checked = check(c)
        for bad in (None, 'x', 7, 'F' * 64):
            checked['coverage_assessment_sha256'] = bad
            with self.assertRaises(elig.Hold):
                contract_mod.evidence_from(c, checked)

    def test_the_consumer_does_not_depend_on_the_signature_fields_the_generator_changed(self):
        with_old = contract()
        with_old['release_lock']['signature_sha256'] = h('old signature field')
        with_old['provenance_report'] = {'signature_sha256': h('old'), 'provenance_sha256': h('p')}
        with_new = contract()
        with_new['provenance_report'] = {'signature_receipt_sha256': h('new'), 'provenance_sha256': h('q')}
        self.assertEqual(check(with_old), check(with_new))
        self.assertEqual(check(contract()), check(with_new))

    def test_the_comparison_never_uses_the_environment_dependent_provenance_hash(self):
        a, b = contract(), contract()
        b['provenance_report'] = {'provenance_sha256': h('another environment'), 'gnupg': '2.4.8'}
        self.assertEqual(check(a), check(b))

    def test_the_schema_is_closed_and_strict(self):
        for raw in (b'\xff', b'{', b'[]', b'{}', json.dumps({**contract(), 'extra': 1}).encode()):
            with self.subTest(raw=raw[:20]):
                with self.assertRaises(elig.Hold):
                    contract_mod.parse(raw)
        c = contract()
        del c['pins_verification']
        with self.assertRaises(elig.Hold):
            contract_mod.parse(json.dumps(c).encode())
        dup = json.dumps(contract()).replace('"unit": "nodejs24"', '"unit": "nodejs24", "unit": "nodejs22"', 1).encode()
        with self.assertRaises(elig.Hold):
            contract_mod.parse(dup)

    def test_another_contract_or_generator_version_is_not_accepted(self):
        for change in (lambda c: c.update(contract='factory-recipe-generator-d19-v1'), lambda c: c.update(contract='factory-recipe-generator-d19-v2'),
                       lambda c: c.update(schema_version=1), lambda c: c.update(schema_version=2), lambda c: c.update(schema_version=3.0),
                       lambda c: c.update(schema_version=True), lambda c: c.update(generator_version='1.2.0'), lambda c: c.update(generator_version='1.1.0'),
                       lambda c: c.update(generator_version='1.0.0')):
            with self.subTest():
                self.case(change, 'CONTRACT_VERSION_NOT_ACCEPTED')

    def test_the_contract_must_be_for_the_trust_commit_observed_on_the_api(self):
        self.case(lambda c: c.update(trust_commit='c' * 40), 'TRUST_COMMIT_MISMATCH')
        for trust in ('c' * 40, 'short', None, '', 'B' * 40):
            with self.subTest(trust=trust):
                self.hold(contract(), 'TRUST_COMMIT_MISMATCH', trust)

    def test_the_trust_commit_must_be_a_full_lowercase_sha_even_when_both_sides_agree(self):
        for bad in ('short', 'B' * 40, 'g' * 40, ''):
            with self.subTest(bad=bad):
                c = contract()
                c['trust_commit'] = bad
                c['release_lock']['trust_commit'] = bad
                self.hold(c, 'TRUST_COMMIT_MISMATCH', bad)

    def test_a_contract_that_is_not_eligible_or_not_checked_is_refused(self):
        for status, code in (('HOLD', 'GENERATOR_NOT_ELIGIBLE'), ('REFUSED', 'GENERATOR_NOT_ELIGIBLE')):
            self.case(lambda c, s=status: c['eligibility'].update(status=s), code)
        self.case(lambda c: c['eligibility'].update(eligible=False), 'GENERATOR_NOT_ELIGIBLE')
        self.case(lambda c: c['eligibility'].update(eligible='true'), 'GENERATOR_NOT_ELIGIBLE')
        self.case(lambda c: c['eligibility'].update(reason_code='D46_EVIDENCE_ABSENT'), 'GENERATOR_NOT_ELIGIBLE')
        self.case(lambda c: c.update(candidate_tree_checked=False), 'CONTRACT_NOT_CHECKED')
        self.case(lambda c: c.update(d21_window_independent=False), 'CONTRACT_NOT_CHECKED')
        self.case(lambda c: c['eligibility'].pop('gates'), 'CONTRACT_INVALID')

    def test_the_trust_root_and_the_generator_code_are_declared_never_verified(self):
        """v3: the generator does not attest its own trust root or code; claiming PASS or a verified flag is refused."""
        for gate in sorted(contract_mod.DECLARED_GATES):
            with self.subTest(gate=gate, change='PASS'):
                self.case(lambda c, g=gate: (c['eligibility']['gates'].update({g: 'PASS'}), c['eligibility']['gates_verified'].update({g: True})), 'GATES_INCOHERENT')
            with self.subTest(gate=gate, change='verified flag'):
                self.case(lambda c, g=gate: c['eligibility']['gates_verified'].update({g: True}), 'GATES_INCOHERENT')
            with self.subTest(gate=gate, change='other state'):
                self.case(lambda c, g=gate: c['eligibility']['gates'].update({g: 'REQUIRED_DOWNSTREAM'}), 'GATES_INCOHERENT')

    def test_the_trust_binding_is_a_downstream_gate_this_wrapper_satisfies(self):
        self.assertIn('TRUST_BINDING', contract_mod.DOWNSTREAM)
        self.case(lambda c: c['eligibility']['gates'].pop('TRUST_BINDING'), 'GATES_INCOHERENT')
        self.case(lambda c: c['eligibility']['gates'].update(TRUST_BINDING='PASS'), 'GATES_INCOHERENT')
        self.case(lambda c: c['eligibility']['gates_verified'].update(TRUST_BINDING=True), 'GATES_INCOHERENT')
        self.case(lambda c: c['eligibility']['downstream_gates_required'].remove('TRUST_BINDING'), 'DOWNSTREAM_GATES_CHANGED')
        for value in ('PASS', 'VERIFIED', '', None, 7):
            with self.subTest(trust_binding=value):
                self.case(lambda c, v=value: c.update(trust_binding=v), 'CONTRACT_INVALID')

    def test_the_eligibility_flags_of_the_real_output_are_required_and_must_be_clean(self):
        for key in ('detail', 'hold_required', 'refused'):
            with self.subTest(missing=key):
                self.case(lambda c, k=key: c['eligibility'].pop(k), 'CONTRACT_INVALID')
        for key, value in (('hold_required', True), ('refused', True), ('hold_required', 'false'), ('refused', None), ('detail', None)):
            with self.subTest(key=key, value=value):
                self.case(lambda c, k=key, v=value: c['eligibility'].update({k: v}), 'CONTRACT_INVALID')

    def test_the_apko_pair_of_an_active_route_is_accepted_and_nothing_else_of_that_kind(self):
        def with_apko(c, names=('nodejs24.yaml', 'nodejs24-dev.yaml')):
            for name in names:
                content = f'apko {name}\n'
                c['artifacts'].append({'path': SPEC['frameworks_dir'] + name, 'kind': 'apko_config', 'sha256': h(content),
                                       'bytes': len(content), 'content': content})
        c = contract()
        with_apko(c)
        checked = check(c)
        self.assertEqual(sorted(checked['apko']), [SPEC['frameworks_dir'] + 'nodejs24-dev.yaml', SPEC['frameworks_dir'] + 'nodejs24.yaml'])
        self.assertTrue(set(checked['apko']) <= set(checked['files']))
        self.case(lambda c: with_apko(c, ('nodejs24.yaml',)), 'ARTIFACT_PATH_NOT_ALLOWED')
        self.case(lambda c: with_apko(c, ('nodejs24.yaml', 'nodejs22.yaml')), 'ARTIFACT_PATH_NOT_ALLOWED')
        self.case(lambda c: with_apko(c, ('other.yaml', 'other-dev.yaml')), 'ARTIFACT_PATH_NOT_ALLOWED')
        self.assertEqual(check(contract())['apko'], {})

    def test_the_gates_must_close_and_the_downstream_ones_stay_pending(self):
        self.case(lambda c: c['eligibility']['gates'].update(SIGNATURE='HOLD'), 'GATES_INCOHERENT')
        self.case(lambda c: (c['eligibility']['gates'].update(SIGNATURE='HOLD'), c['eligibility']['gates_verified'].update(SIGNATURE=False)),
                  'GATES_INCOHERENT')
        self.case(lambda c: c['eligibility']['gates_verified'].pop('SIGNATURE'), 'GATES_INCOHERENT')
        self.case(lambda c: c['eligibility']['gates_verified'].update(EXTRA=False), 'GATES_INCOHERENT')
        self.case(lambda c: c['eligibility']['gates_verified'].update(TRUST=True), 'GATES_INCOHERENT')
        self.case(lambda c: c['eligibility']['gates_verified'].update(SIGNATURE=False), 'GATES_INCOHERENT')
        self.case(lambda c: c['eligibility']['gates'].update(SCAN='PASS'), 'GATES_INCOHERENT')
        self.case(lambda c: c['eligibility']['gates'].update(EXTRA='PASS'), 'GATES_INCOHERENT')
        for gate in sorted(contract_mod.PASS_GATES | contract_mod.DOWNSTREAM):
            with self.subTest(missing=gate):
                def drop(c, gate=gate):
                    del c['eligibility']['gates'][gate]
                    del c['eligibility']['gates_verified'][gate]
                self.case(drop, 'GATES_INCOHERENT')
        for gates, verified in (([], {}), (None, None), ('x', 'x')):
            self.case(lambda c, g=gates, v=verified: c['eligibility'].update(gates=g, gates_verified=v), 'GATES_INCOHERENT')
        self.case(lambda c: c['eligibility'].update(gates_verified=None), 'GATES_INCOHERENT')
        self.case(lambda c: (c['eligibility']['gates'].update(EXTRA='HOLD'), c['eligibility']['gates_verified'].update(EXTRA=False)),
                  'GATES_INCOHERENT')
        self.case(lambda c: (c['eligibility']['gates'].update(SCAN='PASS'), c['eligibility']['gates_verified'].update(SCAN=True)),
                  'GATES_INCOHERENT')
        self.case(lambda c: c['eligibility'].update(downstream_gates_required=['A', 'B', 'C', 'D', 'E']), 'DOWNSTREAM_GATES_CHANGED')
        self.case(lambda c: c['eligibility'].update(downstream_gates_required={g: 1 for g in contract_mod.DOWNSTREAM}), 'DOWNSTREAM_GATES_CHANGED')
        self.case(lambda c: c['eligibility'].update(downstream_gates_required=['TRUST']), 'DOWNSTREAM_GATES_CHANGED')
        self.case(lambda c: c['eligibility'].update(downstream_gates_required=[]), 'DOWNSTREAM_GATES_CHANGED')
        self.case(lambda c: c['eligibility'].update(downstream_gates_required=['TRUST', 'SCAN', 'D41_VERDICT', 'BINARY_HASHES', 'BUILD_FETCH', 'TRUST']),
                  'DOWNSTREAM_GATES_CHANGED')

        def promote(c):
            """A contract that declares a downstream gate as passed cannot make the PR eligible for promotion."""
            c['eligibility']['gates']['TRUST'] = 'PASS'
            c['eligibility']['gates_verified']['TRUST'] = True
            c['eligibility']['downstream_gates_required'].remove('TRUST')
        self.case(promote, 'GATES_INCOHERENT')

    def test_another_unit_or_family_is_not_accepted(self):
        self.case(lambda c: c.update(unit='go1-26'), 'UNIT_NOT_ACCEPTED')
        self.case(lambda c: c.update(family='java'), 'UNIT_NOT_ACCEPTED')
        self.case(lambda c: c.update(upstream_version='1.2'), 'CONTRACT_INVALID')
        self.case(lambda c: c.update(upstream_version=None), 'CONTRACT_INVALID')

    def test_the_lock_must_describe_this_unit_version_base_and_generator(self):
        for key, value in (('trust_commit', 'c' * 40), ('unit', 'nodejs22'), ('upstream_version', '1.2.5'), ('family', 'java'),
                           ('generator_version', '1.0.0'), ('template_identity', 'other')):
            with self.subTest(key=key):
                self.case(lambda c, k=key, v=value: c['release_lock'].update({k: v}), 'LOCK_MISMATCH')
        for key in ('lock_sha256', 'manifest_sha256', 'pins_sha256', 'melange_yaml_sha256'):
            with self.subTest(key=key):
                self.case(lambda c, k=key: c['release_lock'].update({k: 'zz'}), 'CONTRACT_INVALID')
        for key in sorted(contract_mod.LOCK_REQUIRED):
            with self.subTest(missing=key):
                self.case(lambda c, k=key: c['release_lock'].pop(k), 'CONTRACT_INVALID')
        self.case(lambda c: c['release_lock'].update(architectures=['amd64', 'arm64']), 'CONTRACT_INVALID')
        self.case(lambda c: c['release_lock']['architectures'].update(riscv64=dict(c['release_lock']['architectures']['arm64'])), 'CONTRACT_INVALID')
        self.case(lambda c: c['release_lock']['architectures'].pop('arm64'), 'CONTRACT_INVALID')
        self.case(lambda c: c['release_lock']['architectures']['arm64'].update(melange_arch='x86_64'), 'CONTRACT_INVALID')
        self.case(lambda c: c['release_lock']['architectures']['arm64'].update(binary_sha256='x'), 'CONTRACT_INVALID')
        self.case(lambda c: c['release_lock']['architectures']['arm64'].update(extra=1), 'CONTRACT_INVALID')

    def test_every_artifact_is_its_own_content_and_in_the_exact_paths(self):
        self.case(lambda c: c['artifacts'][0].update(content='tampered\n'), 'ARTIFACT_HASH_MISMATCH')
        self.case(lambda c: c['artifacts'][0].update(sha256=h('other')), 'ARTIFACT_HASH_MISMATCH')
        self.case(lambda c: c['artifacts'][0].update(bytes=3), 'ARTIFACT_HASH_MISMATCH')
        self.case(lambda c: c['artifacts'][1].update(path=c['artifacts'][0]['path']), 'ARTIFACT_HASH_MISMATCH')
        self.case(lambda c: c['artifacts'][0].update(content=None), 'ARTIFACT_HASH_MISMATCH')
        self.case(lambda c: c['artifacts'][0].update(path=None), 'ARTIFACT_HASH_MISMATCH')
        self.case(lambda c: c['artifacts'].clear(), 'CONTRACT_INVALID')
        self.case(lambda c: c['artifacts'][0].update(extra=1), 'CONTRACT_INVALID')

    def test_the_allowlist_of_artifacts_is_exact_whatever_the_generator_says(self):
        """Nothing but the recipe and the PINS of this version: not coverage, keys, verifier, templates or code."""
        for path in ('.github/workflows/ci.yml', 'pipeline/release/nodejs24/coverage/assessment.json', 'pipeline/release/nodejs24/keys/PINNED',
                     'pipeline/release/nodejs24/verify-release.sh', 'pipeline/recipe_generator/origins.json',
                     'pipeline/release/nodejs22/v1.2.4/PINS', 'pipeline/release/nodejs24/v1.2.3/PINS', 'pipeline/melange/other.yaml',
                     'pipeline/release/nodejs24/v1.2.4/../v9/PINS'):
            with self.subTest(path=path):
                def move(c, path=path):
                    c['artifacts'][1]['path'] = path
                self.case(move, 'ARTIFACT_PATH_NOT_ALLOWED')
        for kind in ('coverage_assessment', 'workflow', 'template'):
            with self.subTest(kind=kind):
                def extra(c, kind=kind):
                    content = 'x\n'
                    c['artifacts'].append({'path': 'pipeline/frameworks/nodejs24.yaml', 'kind': kind, 'sha256': h(content),
                                           'bytes': len(content), 'content': content})
                self.case(extra, 'ARTIFACT_KIND_NOT_ALLOWED')

        def second_recipe(c):
            content = 'x\n'
            c['artifacts'].append({'path': 'pipeline/melange/image-base-nodejs-22.yaml', 'kind': 'melange_recipe', 'sha256': h(content),
                                   'bytes': len(content), 'content': content})
        self.case(second_recipe, 'ARTIFACT_PATH_NOT_ALLOWED')

    def test_the_lock_must_pin_the_same_bytes_as_the_artifacts(self):
        self.case(lambda c: c['release_lock'].update(melange_yaml_sha256=h('another recipe')), 'LOCK_MISMATCH')
        self.case(lambda c: c['release_lock'].update(pins_sha256=h('another pins')), 'LOCK_MISMATCH')

    def test_the_contract_is_not_changed_by_being_checked(self):
        c = contract()
        before = copy.deepcopy(c)
        check(c)
        self.assertEqual(c, before)



class RealGeneratorOutputTests(unittest.TestCase):
    """P2-1 of 7163328180: the fixtures come from the generator module of this repository, not from a hand-written dict.

    The payload is built by ``prepare_mechanical_pr_contract`` itself, from the module's own dataclasses (the lock,
    the provenance report and the eligibility result); only the result of ``evaluate_release`` is supplied, because
    a real one needs gpg, a trust commit and D46 evidence. What the generator of the develop emits today is the
    v2 contract (1.2.0, ``trust_binding``, ``GENERATOR_CODE``, ``apko_config``); this consumer accepts only v3, so
    it must refuse it, and it must accept the same payload once the documented v2 to v3 change is applied (decision
    7158208433: name and schema, ``TRUST_ROOT`` and ``GENERATOR_CODE`` DECLARED, ``TRUST_BINDING`` downstream, and
    generator 2.0.0). When the v3 generator (#291) is integrated, the change below becomes the identity and drops.
    """

    def build(self, unit='nodejs24', route_active=False):
        from unittest import mock
        from types import SimpleNamespace
        sys.path.insert(0, str(ROOT))
        from pipeline.recipe_generator import cli, models
        major = SPEC['units'][unit]
        recipe, pins = f'recipe {unit}\n', f'pins {unit}\n'
        pass_gates = {g: 'PASS' for g in models.ELIGIBILITY_GATES}
        gates = {**pass_gates, **{g: 'REQUIRED_DOWNSTREAM' for g in models.DOWNSTREAM_GATES}}
        eligibility = models.EligibilityResult(
            eligible=True, status='ELIGIBLE', refused=False, hold_required=False, reason_code='ELIGIBLE', detail='',
            gates_verified={**{g: True for g in pass_gates}, **{g: False for g in models.DOWNSTREAM_GATES}}, gates=gates,
            downstream_gates_required=tuple(sorted(models.DOWNSTREAM_GATES)))
        arch = lambda melange, name: {'melange_arch': melange, 'platform': 'linux', 'tarball_name': f'node-{name}.tar.xz',
                                      'download_url': f'https://nodejs.org/dist/{name}', 'tarball_sha256': h('t' + name), 'binary_sha256': h('b' + name)}
        apko = {f'{unit}.yaml': 'apko run\n', f'{unit}-dev.yaml': 'apko dev\n'} if route_active else {}
        lock = models.ReleaseLock(
            schema_version=2, generator_version=models.GENERATOR_VERSION, family='nodejs', unit=unit, package_name='image-base-nodejs-' + major,
            upstream_version=VERSION, epoch=0, template_identity='templates-1', trust_commit=TRUST, signer_fingerprint='A' * 40,
            manifest_sha256=h('manifest'), coverage_assessment_sha256=h('cov'),
            architectures={'amd64': arch('x86_64', 'amd64'), 'arm64': arch('aarch64', 'arm64')}, melange_yaml_sha256=h(recipe),
            apko_yaml_sha256={k: h(v) for k, v in apko.items()}, pins_text=pins, pins_sha256=h(pins), lock_sha256=h('lock'))
        provenance = models.ProvenanceReport(
            schema_version=2, generator_version=models.GENERATOR_VERSION, family='nodejs', unit=unit, upstream_version=VERSION,
            origin_identity={}, trust_root={}, template_identity='templates-1', verified_signer='A' * 40, signature_verifier={},
            manifest_sha256=h('manifest'), signature_receipt_sha256=h('receipt'), coverage_assessment_sha256=h('cov'),
            architectures_verified=('amd64', 'arm64'), hash_sources={}, acquisition={}, d21_window_independent=True, gates=gates,
            output_hashes={}, provenance_sha256=h('environment'))
        result = models.GenerationResult(eligibility=eligibility, melange_recipe_yaml=recipe, melange_recipe_bytes=recipe.encode(),
                                         yaml_sha256=h(recipe), apko_configs=apko, apko_sha256={k: h(v) for k, v in apko.items()},
                                         release_lock=lock, provenance_report=provenance)
        definition = {'family': 'nodejs', 'unit': unit, 'upstream_version': VERSION, 'route_active': route_active}
        stub_pins = SimpleNamespace(passed=True, code='PASS', output='RESULT PASS')
        with mock.patch.object(cli, 'evaluate_release', return_value=result), mock.patch.object(cli, 'verify_recipe_pins', return_value=stub_pins):
            payload = cli.prepare_mechanical_pr_contract(definition, trust=SimpleNamespace(trust_commit=TRUST), candidate_root=Path('.'))
        payload['trust_commit'] = TRUST  # the real call takes it from a TrustPolicy; the stub trust is not one
        return json.loads(json.dumps(payload))

    def to_v3(self, payload):
        """The documented v2 to v3 change; it becomes the identity when the generator of #291 is on the develop."""
        payload = json.loads(json.dumps(payload))
        payload.update(contract='factory-recipe-generator-d19-v3', schema_version=3, generator_version='2.0.0')
        payload['release_lock'].update(schema_version=3, generator_version='2.0.0')
        gates, verified = payload['eligibility']['gates'], payload['eligibility']['gates_verified']
        for gate in ('TRUST_ROOT', 'GENERATOR_CODE'):
            gates[gate], verified[gate] = 'DECLARED', False
        gates['TRUST_BINDING'], verified['TRUST_BINDING'] = 'REQUIRED_DOWNSTREAM', False
        payload['eligibility']['downstream_gates_required'] = sorted(payload['eligibility']['downstream_gates_required'] + ['TRUST_BINDING'])
        return payload

    def test_the_payload_the_module_emits_today_is_the_v2_contract_and_the_consumer_refuses_it(self):
        for unit, active in (('nodejs24', False), ('nodejs22', True)):
            with self.subTest(unit=unit):
                payload = self.build(unit, active)
                self.assertEqual((payload['contract'], payload['schema_version'], payload['generator_version']),
                                 ('factory-recipe-generator-d19-v2', 2, '1.2.0'))
                self.assertIn('trust_binding', payload)
                self.assertEqual(set(payload['eligibility']), contract_mod.ELIGIBILITY_KEYS)
                with self.assertRaises(elig.Hold) as caught:
                    contract_mod.check(contract_mod.parse(json.dumps(payload).encode()), spec=SPEC, trust_commit=TRUST)
                self.assertEqual(caught.exception.code, 'CONTRACT_VERSION_NOT_ACCEPTED')

    def test_the_real_shape_with_the_documented_v3_change_is_accepted_with_the_apko_pair_of_an_active_route(self):
        for unit, active in (('nodejs24', False), ('nodejs22', True)):
            with self.subTest(unit=unit):
                payload = self.to_v3(self.build(unit, active))
                self.assertEqual(set(payload), contract_mod.TOP_KEYS)
                self.assertEqual(set(payload['release_lock']) >= contract_mod.LOCK_REQUIRED, True)
                checked = contract_mod.check(contract_mod.parse(json.dumps(payload).encode()), spec=SPEC, trust_commit=TRUST)
                self.assertEqual(sorted(checked['apko']) != [], active)
                self.assertEqual(checked['unit'], unit)

    def test_the_real_output_also_carries_fields_the_consumer_does_not_read(self):
        payload = self.to_v3(self.build())
        self.assertIn('signature_receipt_sha256', payload['provenance_report'])
        self.assertNotIn('signature_sha256', payload['release_lock'])
        contract_mod.check(contract_mod.parse(json.dumps(payload).encode()), spec=SPEC, trust_commit=TRUST)


if __name__ == '__main__':
    unittest.main()
