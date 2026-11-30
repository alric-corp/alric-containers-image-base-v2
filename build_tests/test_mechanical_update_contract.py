"""Contraprovas do consumidor do contrato ``factory-recipe-generator-d19-v3`` (#218, corte 2): fixtures do esquema.

Não roda o gerador: monta, neste arquivo, um contrato que segue o esquema documentado pela OP 3 em
``docs/engineering/gerador-deterministico-receitas.md`` (#257, ``4299a684``) e muta um campo por caso. A
comparação usa só ``artifacts[].sha256`` e ``release_lock``, nunca ``provenance_sha256``.
"""
import base64
import copy
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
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
             **{g: 'REQUIRED_DOWNSTREAM' for g in contract_mod.DOWNSTREAM}, **contract_mod.INFORMATIONAL}
    artifacts = [{'path': SPEC['recipe'].replace('{major}', major), 'kind': 'melange_recipe', 'sha256': h(recipe),
                  'bytes': len(recipe), 'content': recipe},
                 {'path': release_dir + 'PINS', 'kind': 'release_pins', 'sha256': h(pins), 'bytes': len(pins), 'content': pins}]
    if unit in SPEC['route_active_units']:  # the generator emits the apko pair of a route-active unit
        for name in (unit + '.yaml', unit + '-dev.yaml'):
            content = f'apko {name}\n'
            artifacts.append({'path': SPEC['frameworks_dir'] + name, 'kind': 'apko_config', 'sha256': h(content),
                              'bytes': len(content), 'content': content})
            lock['apko_yaml_sha256'][name] = h(content)
    return {'schema_version': 3, 'contract': 'factory-recipe-generator-d19-v3', 'generator_version': '2.0.0', 'family': 'nodejs',
            'unit': unit, 'upstream_version': version, 'd21_window_independent': True, 'trust_commit': TRUST,
            'trust_binding': 'CALLER_ASSERTED', 'candidate_tree_checked': True,
            'eligibility': {'status': 'ELIGIBLE', 'eligible': True, 'reason_code': 'ELIGIBLE', 'detail': '', 'hold_required': False,
                            'refused': False, 'gates': gates,
                            'gates_verified': {g: v == 'PASS' for g, v in gates.items()},
                            'downstream_gates_required': sorted(g for g, v in gates.items() if v == 'REQUIRED_DOWNSTREAM')},
            'template_identity': 'templates-1',
            'artifacts': artifacts,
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
                pair = [f'pipeline/frameworks/{unit}.yaml', f'pipeline/frameworks/{unit}-dev.yaml'] if unit in SPEC['route_active_units'] else []
                self.assertEqual(sorted(checked['files']), sorted([f'pipeline/melange/image-base-nodejs-{major}.yaml', d + 'PINS',
                                                                  d + 'SHASUMS256.txt', d + 'SHASUMS256.txt.sig'] + pair))
                self.assertEqual(checked['files'][d + 'SHASUMS256.txt'], h('manifest'))
                self.assertIsNone(checked['files'][d + 'SHASUMS256.txt.sig'])  # candidate data, no hash in the contract
                self.assertEqual((checked['unit'], checked['version'], checked['lock_sha256']), (unit, VERSION, h('lock')))

    def test_acquisition_path_is_informational_and_only_not_observed(self):
        """Coordination decision on #218 (review 2 of #291): ACQUISITION_PATH is informational, never approved."""
        self.assertEqual(contract_mod.INFORMATIONAL, {'ACQUISITION_PATH': 'NOT_OBSERVED'})
        self.assertNotIn('ACQUISITION_PATH', contract_mod.PASS_GATES | contract_mod.DOWNSTREAM | contract_mod.DECLARED_GATES)
        for state in ('RECORDED_BY_COLLECTOR', 'PASS', 'DECLARED', 'REQUIRED_DOWNSTREAM', 'HOLD', 'not_observed', '', None):
            with self.subTest(state=state):
                self.case(lambda c, st=state: c['eligibility']['gates'].update(ACQUISITION_PATH=st), 'GATES_INCOHERENT')
        for verified in (True, 1, None):
            with self.subTest(verified=verified):
                self.case(lambda c, v=verified: c['eligibility']['gates_verified'].update(ACQUISITION_PATH=v), 'GATES_INCOHERENT')

    def test_the_downstream_gates_are_the_exact_list_without_a_repeat_or_a_stranger(self):
        """A gap of the first review: a list with a gate twice has the right set and the wrong length."""
        names = sorted(contract_mod.DOWNSTREAM)
        for label, listed in (('a gate twice', names + [names[0]]), ('a gate twice and one missing', [names[0]] * len(names)),
                              ('a gate missing', names[1:]), ('a stranger and all of them', names + ['EXTRA']),
                              ('a stranger instead of one', names[1:] + ['EXTRA']), ('empty', []), ('a mapping', {n: 1 for n in names}),
                              ('a string', 'SCAN'), ('None', None)):
            with self.subTest(case=label):
                self.case(lambda c, l=listed: c['eligibility'].update(downstream_gates_required=l), 'DOWNSTREAM_GATES_CHANGED')
        checked = check(contract())
        self.assertEqual(checked['unit'], 'nodejs24')

    def test_a_gate_the_schema_does_not_know_is_refused_alone_and_among_valid_ones(self):
        """The superset: every known gate in its right state, plus one more."""
        for name, state in (('EXTRA', 'PASS'), ('EXTRA', 'REQUIRED_DOWNSTREAM'), ('EXTRA', 'DECLARED'), ('EXTRA', 'NOT_OBSERVED'),
                            ('ACQUISITION_PATH2', 'NOT_OBSERVED'), ('', 'PASS'), ('trust_binding', 'REQUIRED_DOWNSTREAM')):
            for verified in (True, False):
                with self.subTest(gate=name, state=state, verified=verified):
                    def add(c, n=name, st=state, v=verified):
                        c['eligibility']['gates'][n] = st
                        c['eligibility']['gates_verified'][n] = v
                    self.case(add, 'GATES_INCOHERENT')
        for known in sorted(contract_mod.PASS_GATES | contract_mod.DECLARED_GATES | contract_mod.DOWNSTREAM):
            with self.subTest(gate_only_in_gates=known):  # present in one of the two mappings and absent from the other
                self.case(lambda c, k=known: c['eligibility']['gates_verified'].pop(k), 'GATES_INCOHERENT')

    def test_a_version_with_a_leading_zero_is_refused_by_the_consumer_itself(self):
        for bad in ('1.2.04', '01.2.3', '1.02.3', '1.2.', '1.2', 'v1.2.3', '1.2.3-rc1', '١.٢.٣', '1.2.3\n'):
            with self.subTest(version=bad):
                def change(c, v=bad):
                    c['upstream_version'] = c['release_lock']['upstream_version'] = v
                self.case(change, 'CONTRACT_INVALID')
        self.assertEqual(check(contract('nodejs24', '1.20.30'))['version'], '1.20.30')
        self.assertEqual(check(contract('nodejs24', '0.0.1'))['version'], '0.0.1')

    def test_the_informational_gate_never_satisfies_another_gate(self):
        for gate in sorted(contract_mod.PASS_GATES | contract_mod.DOWNSTREAM):
            with self.subTest(gate=gate):
                self.case(lambda c, g=gate: c['eligibility']['gates'].update({g: 'NOT_OBSERVED'}), 'GATES_INCOHERENT')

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

    def test_the_apko_pair_belongs_to_a_route_active_unit_exactly(self):
        """nodejs22 is route-active in the policy: its contract carries its pair and nothing else; nodejs24 carries none."""
        def with_apko(c, names, unit='nodejs22'):
            c['artifacts'] = [a for a in c['artifacts'] if a['kind'] != 'apko_config']
            for name in names:
                content = f'apko {name}\n'
                c['artifacts'].append({'path': SPEC['frameworks_dir'] + name, 'kind': 'apko_config', 'sha256': h(content),
                                       'bytes': len(content), 'content': content})
        checked = check(contract('nodejs22'))
        self.assertEqual(sorted(checked['apko']), [SPEC['frameworks_dir'] + 'nodejs22-dev.yaml', SPEC['frameworks_dir'] + 'nodejs22.yaml'])
        self.assertTrue(set(checked['apko']) <= set(checked['files']))
        self.assertEqual(check(contract('nodejs24'))['apko'], {})
        for label, names in (('one of the pair', ('nodejs22.yaml',)), ('the pair of another unit', ('nodejs22.yaml', 'nodejs24.yaml')),
                             ('another name', ('other.yaml', 'other-dev.yaml')), ('none', ())):
            with self.subTest(case=label):
                self.case(lambda c, n=names: with_apko(c, n), 'ARTIFACT_PATH_NOT_ALLOWED', unit='nodejs22')
        for label, names in (('its own pair', ('nodejs24.yaml', 'nodejs24-dev.yaml')), ('one file', ('nodejs24.yaml',))):
            with self.subTest(case='nodejs24 with ' + label):
                self.case(lambda c, n=names: with_apko(c, n), 'ARTIFACT_PATH_NOT_ALLOWED', unit='nodejs24')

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
        for gate in sorted(contract_mod.PASS_GATES | contract_mod.DOWNSTREAM | set(contract_mod.INFORMATIONAL)):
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
    """The fixtures come from the generator of this repository (the v3 generator of #291 and #296 is on the develop).

    Two layers. The hermetic one builds the payload with ``prepare_mechanical_pr_contract`` itself from the module's
    own dataclasses and the real gate sets; only the result of ``evaluate_release`` is supplied, because a real one
    needs gpg. The gnupg one (``requires_gnupg``: skipped here when gpg is absent, always run in CI) takes the REAL
    contract of ``prepare_mechanical_pr_contract`` for nodejs24 and nodejs22 from a trust commit made of this
    checkout, with TEST-ONLY D46 evidence to reach ELIGIBLE, as the generator's own contract tests do. Either way the
    consumer must accept it, including the informational ``ACQUISITION_PATH`` gate the generator emits as
    NOT_OBSERVED (``renderer.py``), which a contract derived by hand from v2 did not carry.
    """

    def build(self, unit='nodejs24', route_active=False):
        from unittest import mock
        from types import SimpleNamespace
        sys.path.insert(0, str(ROOT))
        from pipeline.recipe_generator import cli, models
        major = SPEC['units'][unit]
        recipe, pins = f'recipe {unit}\n', f'pins {unit}\n'
        pass_gates = {g: 'PASS' for g in models.ELIGIBILITY_GATES if g not in models.DECLARED_GATES}
        gates = {**pass_gates, **{g: 'DECLARED' for g in models.DECLARED_GATES}, 'ACQUISITION_PATH': models.GATE_NOT_OBSERVED,
                 **{g: 'REQUIRED_DOWNSTREAM' for g in models.DOWNSTREAM_GATES}}
        eligibility = models.EligibilityResult(
            eligible=True, status='ELIGIBLE', refused=False, hold_required=False, reason_code='ELIGIBLE', detail='',
            gates_verified={g: g in pass_gates for g in gates}, gates=gates,
            downstream_gates_required=tuple(sorted(models.DOWNSTREAM_GATES)))
        arch = lambda melange, name: {'melange_arch': melange, 'platform': 'linux', 'tarball_name': f'node-{name}.tar.xz',
                                      'download_url': f'https://nodejs.org/dist/{name}', 'tarball_sha256': h('t' + name), 'binary_sha256': h('b' + name)}
        apko = {f'{unit}.yaml': 'apko run\n', f'{unit}-dev.yaml': 'apko dev\n'} if route_active else {}
        lock = models.ReleaseLock(
            schema_version=3, generator_version=models.GENERATOR_VERSION, family='nodejs', unit=unit,
            package_name='image-base-nodejs-' + major, upstream_version=VERSION, epoch=0, template_identity='templates-1',
            trust_commit=TRUST, signer_fingerprint='A' * 40, manifest_sha256=h('manifest'), coverage_assessment_sha256=h('cov'),
            architectures={'amd64': arch('x86_64', 'amd64'), 'arm64': arch('aarch64', 'arm64')}, melange_yaml_sha256=h(recipe),
            apko_yaml_sha256={k: h(v) for k, v in apko.items()}, pins_text=pins, pins_sha256=h(pins), lock_sha256=h('lock'))
        provenance = models.ProvenanceReport(
            schema_version=3, generator_version=models.GENERATOR_VERSION, family='nodejs', unit=unit,
            upstream_version=VERSION, origin_identity={}, trust_root={}, template_identity='templates-1', verified_signer='A' * 40,
            signature_verifier={}, manifest_sha256=h('manifest'), signature_receipt_sha256=h('receipt'),
            coverage_assessment_sha256=h('cov'), architectures_verified=('amd64', 'arm64'), hash_sources={}, acquisition={},
            d21_window_independent=True, gates=gates, output_hashes={}, provenance_sha256=h('environment'))
        result = models.GenerationResult(eligibility=eligibility, melange_recipe_yaml=recipe, melange_recipe_bytes=recipe.encode(),
                                         yaml_sha256=h(recipe), apko_configs=apko, apko_sha256={k: h(v) for k, v in apko.items()},
                                         release_lock=lock, provenance_report=provenance)
        definition = {'family': 'nodejs', 'unit': unit, 'upstream_version': VERSION, 'route_active': route_active}
        stub_pins = SimpleNamespace(passed=True, code='PASS', output='RESULT PASS')
        with mock.patch.object(cli, 'evaluate_release', return_value=result), mock.patch.object(cli, 'verify_recipe_pins', return_value=stub_pins):
            payload = cli.prepare_mechanical_pr_contract(definition, trust=SimpleNamespace(trust_commit=TRUST), candidate_root=Path('.'))
        payload['trust_commit'] = TRUST  # the real call takes it from a TrustPolicy; the stub trust is not one
        return json.loads(json.dumps(payload))

    def accepted(self, payload):
        return contract_mod.check(contract_mod.parse(json.dumps(payload).encode()), spec=SPEC, trust_commit=payload['trust_commit'])

    def test_the_payload_the_module_emits_is_the_v3_contract_and_the_consumer_accepts_it(self):
        for unit, active in (('nodejs24', False), ('nodejs22', True)):
            with self.subTest(unit=unit):
                payload = self.build(unit, active)
                self.assertEqual((payload['contract'], payload['schema_version'], payload['generator_version']),
                                 ('factory-recipe-generator-d19-v3', 3, '2.0.0'))
                self.assertEqual(set(payload), contract_mod.TOP_KEYS)
                self.assertEqual(set(payload['eligibility']), contract_mod.ELIGIBILITY_KEYS)
                self.assertEqual(payload['eligibility']['gates']['ACQUISITION_PATH'], 'NOT_OBSERVED')
                self.assertTrue(set(payload['release_lock']) >= contract_mod.LOCK_REQUIRED)
                checked = self.accepted(payload)
                self.assertEqual(bool(checked['apko']), active)
                self.assertEqual(checked['unit'], unit)

    def test_the_real_output_also_carries_fields_the_consumer_does_not_read(self):
        payload = self.build()
        self.assertIn('signature_receipt_sha256', payload['provenance_report'])
        self.accepted(payload)

    def test_the_same_real_payload_is_refused_when_the_acquisition_gate_says_anything_else(self):
        payload = self.build()
        for state in ('RECORDED_BY_COLLECTOR', 'PASS'):
            with self.subTest(state=state):
                changed = json.loads(json.dumps(payload))
                changed['eligibility']['gates']['ACQUISITION_PATH'] = state
                with self.assertRaises(elig.Hold) as caught:
                    self.accepted(changed)
                self.assertEqual(caught.exception.code, 'GATES_INCOHERENT')


HAVE_GNUPG = all(shutil.which(tool) for tool in ('bash', 'gpg', 'gpgv', 'sha256sum'))
requires_gnupg = unittest.skipUnless(HAVE_GNUPG or os.environ.get('CI') == 'true',
                                     'GnuPG (gpg and gpgv) is not installed here; CI runs these tests')


def _trust_commit(tmp, unit, extra):
    env = {k: v for k, v in os.environ.items() if not k.startswith('GIT_')}
    env.update({'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': os.devnull, 'GIT_AUTHOR_NAME': 't', 'GIT_AUTHOR_EMAIL': 't@example.invalid',
                'GIT_COMMITTER_NAME': 't', 'GIT_COMMITTER_EMAIL': 't@example.invalid'})
    for top in ('pipeline/recipe_generator', f'pipeline/release/{unit}'):
        for path in sorted((ROOT / top).rglob('*')):
            if path.is_file() and '__pycache__' not in path.parts and path.suffix != '.pyc':
                target = tmp / path.relative_to(ROOT)
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(path.read_bytes())
                shutil.copymode(path, target)
    for rel, data in extra.items():
        (tmp / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp / rel).write_bytes(data)
    for args in (['init', '-q'], ['add', '-A'], ['commit', '-q', '--no-gpg-sign', '-m', 'trust']):
        subprocess.run(['git', '-C', str(tmp), *args], env=env, check=True, capture_output=True)
    commit = subprocess.run(['git', '-C', str(tmp), 'rev-parse', 'HEAD'], env=env, check=True, capture_output=True, text=True).stdout.strip()
    return commit


def _test_only_d46(unit, version, package_version):
    binaries = {}
    pins = ROOT / 'pipeline' / 'release' / unit / f'v{version}' / 'PINS'
    for line in pins.read_text(encoding='utf-8').splitlines():
        fields = line.split()
        if fields and fields[0] == 'binary':
            binaries[{'x86_64': 'amd64', 'aarch64': 'arm64'}[fields[1]]] = fields[2]
    apk = {arch: {'checksum': 'Q1' + base64.b64encode(hashlib.sha1(f'test-{unit}'.encode()).digest()).decode(),
                  'index_sha256': hashlib.sha256(arch.encode()).hexdigest()} for arch in ('x86_64', 'aarch64')}
    return (json.dumps({
        'schema_version': 2, 'unit': unit, 'upstream_version': version, 'subjects': binaries,
        'algorithm': {'name': 'd46_non_regression', 'version': 'test'},
        'sources_manifest_sha256': hashlib.sha256(b'test sources manifest').hexdigest(),
        'baseline': {'packages': [{'name': unit.replace('nodejs', 'nodejs-'), 'version': package_version,
                                   'origin': unit.replace('nodejs', 'nodejs-'), 'apkindex': apk}],
                     'fixed_cves': [], 'empty_reason': 'TEST-ONLY: no Wolfi fix is asserted in this fixture'},
        'candidate_fixed_cves': [], 'unfixed_known_cves': [],
    }, indent=2, sort_keys=True) + '\n').encode()


class TheRealContractOfTheGeneratorIsAccepted(unittest.TestCase):
    """The contract the generator CLI emits for the two Node units, from a trust commit made of this checkout."""

    @requires_gnupg
    def test_nodejs24_and_nodejs22(self):
        sys.path.insert(0, str(ROOT))
        from pipeline.recipe_generator import load_trust_policy, prepare_mechanical_pr_contract, resolve_node_release_from_evidence
        cases = (('nodejs24', '24.22.3', '24.22.3-r2', False), ('nodejs22', '22.23.5', '22.23.5-r0', True))
        for unit, version, package_version, active in cases:
            with self.subTest(unit=unit), tempfile.TemporaryDirectory(prefix='real-contract-') as tmp:
                repo = Path(tmp)
                rel = f'pipeline/release/{unit}/coverage/non-regression.json'
                commit = _trust_commit(repo, unit, {rel: _test_only_d46(unit, version, package_version)})
                trust = load_trust_policy(git_dir=repo, trust_commit=commit, unit=unit)
                definition = resolve_node_release_from_evidence(repo_root=repo, trust=trust, unit=unit, version=version, route_active=active)
                payload = json.loads(json.dumps(prepare_mechanical_pr_contract(definition, trust=trust, candidate_root=repo)))
                self.assertEqual(payload['contract'], 'factory-recipe-generator-d19-v3')
                self.assertEqual(payload['eligibility']['gates']['ACQUISITION_PATH'], 'NOT_OBSERVED')
                checked = contract_mod.check(contract_mod.parse(json.dumps(payload).encode()), spec=SPEC, trust_commit=commit)
                self.assertEqual((checked['unit'], checked['version']), (unit, version))
                self.assertEqual(bool(checked['apko']), active)


if __name__ == '__main__':
    unittest.main()
