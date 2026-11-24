"""Contraprovas do consumidor do contrato ``factory-recipe-generator-d19-v2`` (#218, corte 2): fixtures do esquema.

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
            'coverage_assessment_sha256': h('cov'), 'epoch': 0, 'family': 'nodejs', 'generator_version': '1.1.0',
            'manifest_sha256': h('manifest'), 'melange_yaml_sha256': h(recipe), 'package_name': 'a-package',
            'pins_sha256': h(pins), 'schema_version': 2, 'signer_fingerprint': 'A' * 40,
            'template_identity': 'templates-1', 'trust_commit': TRUST, 'unit': unit, 'upstream_version': version,
            'lock_sha256': h('lock'), 'pins_text': pins}
    gates = {**{g: 'PASS' for g in contract_mod.PASS_GATES}, **{g: 'REQUIRED_DOWNSTREAM' for g in contract_mod.DOWNSTREAM}}
    return {'schema_version': 2, 'contract': 'factory-recipe-generator-d19-v2', 'generator_version': '1.1.0', 'family': 'nodejs',
            'unit': unit, 'upstream_version': version, 'd21_window_independent': True, 'trust_commit': TRUST,
            'candidate_tree_checked': True,
            'eligibility': {'status': 'ELIGIBLE', 'eligible': True, 'reason_code': 'ELIGIBLE', 'gates': gates,
                            'gates_verified': {g: v == 'PASS' for g, v in gates.items()},
                            'downstream_gates_required': sorted(g for g, v in gates.items() if v != 'PASS')},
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
        for change in (lambda c: c.update(contract='factory-recipe-generator-d19-v1'), lambda c: c.update(schema_version=1),
                       lambda c: c.update(schema_version=True), lambda c: c.update(generator_version='1.2.0'),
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
                  'DOWNSTREAM_GATES_CHANGED')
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
        self.case(promote, 'DOWNSTREAM_GATES_CHANGED')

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
        for kind in ('apko_config', 'coverage_assessment', 'workflow', 'template'):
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


if __name__ == '__main__':
    unittest.main()
