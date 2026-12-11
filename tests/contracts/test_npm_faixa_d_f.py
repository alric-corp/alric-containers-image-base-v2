"""D-F of the CL-15 contract (#23): the upstream npm of the Node ``-dev`` builders is in ``>=12.2.3 <13``.

Decided by OD-R143 section 6.1 (#36/7607991283); reservation #23/7608059441; allowlist checked in #23/7622354733. It is the F1 option
of the contract: a contract test reads the npm that the build really installed and fails outside the range. It does not pin anything
and it does not change ``pipeline/frameworks/**``. It does not accept the CL-15.

What it reads, per unit with a Node ``-dev`` builder (the ``pipeline/frameworks/nodejs*-dev.yaml`` that list ``npm``):

* the baseline entry of the unit in ``pipeline/cycle-baselines.json`` and the SBOM artifact of its build,
  ``build_tests/baseline_real/<unit>/sbom.zip``, accepted only when its SHA-256 is the ``sbom.sha256`` of the entry;
* in the SBOM of the ``-dev`` member, for both architectures: the **upstream npm** actually installed (the component
  ``pkg:npm/npm@<version>``), the Wolfi package ``npm-12`` (its ``-rN`` is provenance and never enters the range) and the Wolfi
  ``nodejs-<major>`` of the same builder;
* ``engines.node`` of that npm, from ``tests/fixtures/npm/npm-12.2.3.registry.json`` (the bytes of the public registry), accepted
  only when its SHA-256 is the one of ``npm-12.2.3.origem.json``. The test does not write the value it validates.

A unit with no baseline is ``SEM_BASELINE``, never ``PASS``. The test does not read the clock: the age of a baseline
(``max_age_days``) is a rule of the cycle that loads it and not of this contract.

shortcut: the registry document is the npm upstream's declaration, not a ``package.json`` read inside the Wolfi APK; and the SBOM
is the one of the baseline build, not of a build of today. Upgrade when an APK read exists.
"""
import hashlib
import io
import json
import re
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
RANGE = '>=12.2.3 <13'
FRAMEWORKS = ROOT / 'pipeline' / 'frameworks'
BASELINES = ROOT / 'pipeline' / 'cycle-baselines.json'
BASELINE_REAL = ROOT / 'build_tests' / 'baseline_real'
EVIDENCE = ROOT / 'tests' / 'fixtures' / 'npm'
ARCHS = ('x86_64', 'aarch64')

PASS, SEM_BASELINE, REFUSED = 'PASS', 'SEM_BASELINE', 'REFUSED'


# --- the minimal semver evaluator (the standard library has none) -------------------------------------------------------------

_NUM = r'(?:0|[1-9][0-9]*)'
_VERSION = re.compile(rf'({_NUM})\.({_NUM})\.({_NUM})')
_PARTIAL = re.compile(rf'({_NUM})(?:\.({_NUM})(?:\.({_NUM}))?)?')


def parse_version(text):
    """``(major, minor, patch)`` of a plain ``X.Y.Z``; a prerelease, a build or anything else is refused."""
    found = _VERSION.fullmatch(text) if isinstance(text, str) else None
    if found is None:
        raise ValueError(f'not a plain version: {text!r}')
    return tuple(int(part) for part in found.groups())


def _partial(text):
    found = _PARTIAL.fullmatch(text)
    if found is None:
        raise ValueError(f'not a version of a comparator: {text!r}')
    return tuple(int(part) if part is not None else 0 for part in found.groups())


def _comparator(token):
    """The list of ``(operator, version)`` that one comparator means."""
    if token.startswith('^'):
        low = _partial(token[1:])
        if low[0] > 0:
            high = (low[0] + 1, 0, 0)
        elif low[1] > 0:
            high = (0, low[1] + 1, 0)
        else:
            high = (0, 0, low[2] + 1)
        return [('>=', low), ('<', high)]
    for operator in ('>=', '<=', '>', '<', '='):
        if token.startswith(operator):
            return [(operator, _partial(token[len(operator):]))]
    return [('=', _partial(token))]


def satisfies(version, expression):
    """Whether ``version`` satisfies a range made of ``||`` alternatives of space separated ``^ >= <= > < =`` comparators."""
    candidate = parse_version(version)
    alternatives = [part.split() for part in expression.split('||')]
    if not alternatives or any(not part for part in alternatives):
        raise ValueError(f'empty alternative in {expression!r}')
    checks = {'>=': lambda a, b: a >= b, '<=': lambda a, b: a <= b, '>': lambda a, b: a > b, '<': lambda a, b: a < b,
              '=': lambda a, b: a == b}
    return any(all(checks[op](candidate, bound) for token in tokens for op, bound in _comparator(token))
               for tokens in alternatives)


# --- what the evidence says ---------------------------------------------------------------------------------------------------

def upstream_of(apk_version):
    """``(upstream, revision)`` of a Wolfi version ``<upstream>-r<N>``; the revision is provenance only."""
    found = re.fullmatch(r'(.+)-r([0-9]+)', apk_version)
    if found is None:
        raise ValueError(f'not a Wolfi version: {apk_version!r}')
    return found.group(1), 'r' + found.group(2)


def sbom_facts(document, major):
    """From the SPDX of one architecture: the npm components, the ``npm-12`` revisions and the ``nodejs-<major>`` versions."""
    components, npm_apk, node_apk = set(), set(), set()
    for package in document.get('packages', []):
        purls = [ref.get('referenceLocator', '') for ref in package.get('externalRefs', [])]
        name, version = package.get('name'), package.get('versionInfo')
        if name == 'npm' and f'pkg:npm/npm@{version}' in purls:
            components.add(version)
        if name == 'npm-12' and version:
            npm_apk.add(version)
        if name == f'nodejs-{major}' and version:
            node_apk.add(version)
    return components, npm_apk, node_apk


def read_sbom(zip_bytes, unit, arch):
    with zipfile.ZipFile(io.BytesIO(zip_bytes)) as archive:
        return json.loads(archive.read(f'{unit}-dev.oci/sbom/sbom-{arch}.spdx.json'))


def judge(unit, entry, zip_bytes, registry_bytes, origin):
    """The result of a unit: ``state`` (PASS, SEM_BASELINE, REFUSED), the values and the source of each one."""
    result = {'unit': unit, 'state': None, 'reason': None, 'sources': {}}

    def refuse(reason):
        result.update(state=REFUSED, reason=reason)
        return result

    if entry is None:
        result.update(state=SEM_BASELINE, reason='no entry in pipeline/cycle-baselines.json')
        return result
    major = unit.removeprefix('nodejs')
    if hashlib.sha256(zip_bytes).hexdigest() != entry['sbom']['sha256']:
        return refuse('the SBOM artifact is not the one the baseline entry names (sha256)')
    result['sources']['sbom'] = f'build_tests/baseline_real/{unit}/sbom.zip (sha256 = pipeline/cycle-baselines.json {unit}.sbom.sha256)'
    seen = {}
    for arch in ARCHS:
        try:
            facts = sbom_facts(read_sbom(zip_bytes, unit, arch), major)
        except (KeyError, ValueError, zipfile.BadZipFile) as error:
            return refuse(f'the SBOM of {unit}-dev {arch} is not readable: {error}')
        seen[arch] = facts
    if seen[ARCHS[0]] != seen[ARCHS[1]]:
        return refuse('the two architectures disagree')
    components, npm_apk, node_apk = seen[ARCHS[0]]
    if len(components) != 1:
        return refuse('no single upstream npm component (pkg:npm/npm@<version>) in the SBOM: a package name alone is not accepted')
    if len(npm_apk) != 1 or len(node_apk) != 1:
        return refuse('the Wolfi npm-12 or nodejs package of the builder is not exactly one version')
    (npm,), (npm_wolfi,), (node_wolfi,) = components, npm_apk, node_apk
    try:
        apk_upstream, revision = upstream_of(npm_wolfi)
        node, node_revision = upstream_of(node_wolfi)
        parse_version(npm), parse_version(node)
    except ValueError as error:
        return refuse(str(error))
    if apk_upstream != npm:
        return refuse('the upstream of the Wolfi npm-12 and the installed npm component differ')
    result.update(npm_upstream=npm, npm_wolfi_revision=revision, node_upstream=node, node_wolfi_revision=node_revision)
    result['sources'].update(
        npm_upstream=f'{unit}-dev.oci/sbom/sbom-<arch>.spdx.json: component pkg:npm/npm@{npm}',
        npm_wolfi_revision=f'{unit}-dev.oci/sbom/sbom-<arch>.spdx.json: package npm-12 {npm_wolfi} (provenance only)',
        node_upstream=f'{unit}-dev.oci/sbom/sbom-<arch>.spdx.json: package nodejs-{major} {node_wolfi}')
    if not satisfies(npm, RANGE):
        return refuse(f'npm {npm} is outside {RANGE}')
    if hashlib.sha256(registry_bytes).hexdigest() != origin.get('sha256') or len(registry_bytes) != origin.get('bytes'):
        return refuse('the registry evidence is not the bytes its origin file names')
    document = json.loads(registry_bytes)
    if document.get('name') != 'npm' or document.get('version') != npm:
        return refuse(f'there is no engines evidence for npm {npm}')
    engines = (document.get('engines') or {}).get('node')
    if not isinstance(engines, str):
        return refuse('the registry document has no engines.node')
    result['engines_node'] = engines
    result['sources']['engines_node'] = f'tests/fixtures/npm/npm-{npm}.registry.json (sha256 in npm-{npm}.origem.json, {origin.get("source_url")})'
    try:
        compatible = satisfies(node, engines)
    except ValueError as error:
        return refuse(f'engines.node is not readable: {error}')
    if not compatible:
        return refuse(f'node {node} does not satisfy engines.node {engines}')
    result.update(state=PASS, reason=None)
    return result


# --- the repository -----------------------------------------------------------------------------------------------------------

def node_dev_units():
    """The units whose ``-dev`` definition lists ``npm`` (read from the definitions, not from a list written here)."""
    units = []
    for path in sorted(FRAMEWORKS.glob('nodejs*-dev.yaml')):
        if re.search(r'(?m)^\s*-\s+npm\s*$', path.read_text(encoding='utf-8')):
            units.append(path.name.removesuffix('-dev.yaml'))
    return units


def load_baselines():
    return {item['unit']: item for item in json.loads(BASELINES.read_text(encoding='utf-8'))['baselines']}


def repository_result(unit):
    registry = (EVIDENCE / 'npm-12.2.3.registry.json').read_bytes()
    origin = json.loads((EVIDENCE / 'npm-12.2.3.origem.json').read_text(encoding='utf-8'))
    zip_path = BASELINE_REAL / unit / 'sbom.zip'
    return judge(unit, load_baselines().get(unit), zip_path.read_bytes() if zip_path.exists() else b'', registry, origin)


# --- fixtures of the counter-proofs -------------------------------------------------------------------------------------------

def sbom(major, npm='12.2.3', npm_apk='12.2.3-r2', node_apk='26.14.0-r0', component=True):
    packages = [{'name': f'nodejs-{major}', 'versionInfo': node_apk, 'externalRefs': []},
                {'name': 'npm-12', 'versionInfo': npm_apk, 'externalRefs': []}]
    if component:
        packages.append({'name': 'npm', 'versionInfo': npm,
                         'externalRefs': [{'referenceType': 'purl', 'referenceLocator': f'pkg:npm/npm@{npm}'}]})
    return {'packages': packages}


def make_zip(unit, documents):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, 'w') as archive:
        for arch, document in documents.items():
            archive.writestr(f'{unit}-dev.oci/sbom/sbom-{arch}.spdx.json', json.dumps(document))
    return buffer.getvalue()


def registry(version='12.2.3', engines='^22.22.2 || ^24.15.0 || >=26.0.0'):
    return json.dumps({'name': 'npm', 'version': version, 'engines': {'node': engines}}).encode()


def origin_of(data):
    return {'source_url': 'https://registry.npmjs.org/npm/x', 'sha256': hashlib.sha256(data).hexdigest(), 'bytes': len(data)}


def case(unit='nodejs26', documents=None, registry_bytes=None, entry_sha=None, **sbom_args):
    major = unit.removeprefix('nodejs')
    document = sbom(major, **sbom_args)
    zipped = make_zip(unit, documents or {arch: document for arch in ARCHS})
    data = registry_bytes if registry_bytes is not None else registry()
    entry = {'sbom': {'sha256': entry_sha or hashlib.sha256(zipped).hexdigest()}}
    return judge(unit, entry, zipped, data, origin_of(data))


class SemverEvaluatorTests(unittest.TestCase):
    def test_range_of_the_decision_at_its_limits(self):
        for version, expected in (('12.2.2', False), ('12.2.3', True), ('12.2.4', True), ('12.99.99', True), ('13.0.0', False),
                                  ('11.21.3', False), ('12.0.0', False)):
            self.assertEqual(satisfies(version, RANGE), expected, version)

    def test_caret(self):
        self.assertTrue(satisfies('22.22.2', '^22.22.2'))
        self.assertTrue(satisfies('22.99.0', '^22.22.2'))
        self.assertFalse(satisfies('22.22.1', '^22.22.2'))
        self.assertFalse(satisfies('23.0.0', '^22.22.2'))
        self.assertTrue(satisfies('0.3.9', '^0.3.1'))
        self.assertFalse(satisfies('0.4.0', '^0.3.1'))
        self.assertTrue(satisfies('0.0.3', '^0.0.3'))
        self.assertFalse(satisfies('0.0.4', '^0.0.3'))

    def test_or_takes_any_alternative(self):
        expression = '^22.22.2 || ^24.15.0 || >=26.0.0'
        for version, expected in (('22.23.5', True), ('23.5.0', False), ('24.14.9', False), ('24.15.0', True), ('24.22.3', True),
                                  ('25.9.0', False), ('26.0.0', True), ('26.14.0', True), ('30.0.0', True)):
            self.assertEqual(satisfies(version, expression), expected, version)

    def test_comparators_and_exact_limit(self):
        self.assertTrue(satisfies('1.2.3', '>=1.2.3'))
        self.assertFalse(satisfies('1.2.2', '>=1.2.3'))
        self.assertFalse(satisfies('1.2.3', '>1.2.3'))
        self.assertTrue(satisfies('1.2.3', '<=1.2.3'))
        self.assertFalse(satisfies('1.2.3', '<1.2.3'))
        self.assertTrue(satisfies('1.2.3', '1.2.3'))
        self.assertTrue(satisfies('1.2.3', '=1.2.3'))
        self.assertFalse(satisfies('1.2.4', '1.2.3'))
        self.assertTrue(satisfies('12.99.99', '<13'))
        self.assertFalse(satisfies('13.0.0', '<13'))

    def test_a_malformed_input_is_refused_and_never_satisfied(self):
        for version in ('12.2', '12.2.3-r2', '12.2.3-rc.1', 'v12.2.3', '', None):
            with self.assertRaises(ValueError, msg=repr(version)):
                satisfies(version, RANGE)
        for expression in ('', '||', '>=12.2.3 ||', '>=x.y.z', '~12.2.3'):
            with self.assertRaises(ValueError, msg=expression):
                satisfies('12.2.3', expression)

    def test_apk_versions_split_upstream_from_revision(self):
        self.assertEqual(upstream_of('12.2.3-r2'), ('12.2.3', 'r2'))
        self.assertEqual(upstream_of('26.14.0-r0'), ('26.14.0', 'r0'))
        for text in ('12.2.3', '12.2.3-rc1', ''):
            with self.assertRaises(ValueError):
                upstream_of(text)


class RepositoryResultTests(unittest.TestCase):
    def test_the_node_dev_units_are_read_from_the_definitions(self):
        self.assertEqual(node_dev_units(), ['nodejs22', 'nodejs24', 'nodejs26'])

    def test_each_unit_has_a_result_with_the_source_of_every_value(self):
        for unit in node_dev_units():
            result = repository_result(unit)
            self.assertIn(result['state'], (PASS, SEM_BASELINE), (unit, result))
            if result['state'] == PASS:
                for field in ('npm_upstream', 'npm_wolfi_revision', 'node_upstream', 'engines_node'):
                    self.assertTrue(result[field] and result['sources'][field], (unit, field))

    def test_nodejs24_and_nodejs26_pass_with_upstream_and_revision_apart(self):
        expected = {'nodejs24': ('12.2.3', 'r0', '24.22.3'), 'nodejs26': ('12.2.3', 'r2', '26.14.0')}
        for unit, (npm, revision, node) in expected.items():
            result = repository_result(unit)
            self.assertEqual(result['state'], PASS, result)
            self.assertEqual((result['npm_upstream'], result['npm_wolfi_revision'], result['node_upstream']), (npm, revision, node))
            self.assertTrue(satisfies(result['npm_upstream'], RANGE))
            self.assertTrue(satisfies(result['node_upstream'], result['engines_node']))

    def test_nodejs22_dev_is_sem_baseline_never_pass(self):
        self.assertNotIn('nodejs22', load_baselines())
        result = repository_result('nodejs22')
        self.assertEqual(result['state'], SEM_BASELINE, result)
        self.assertNotIn('npm_upstream', result)

    def test_the_registry_evidence_matches_its_origin_file(self):
        data = (EVIDENCE / 'npm-12.2.3.registry.json').read_bytes()
        origin = json.loads((EVIDENCE / 'npm-12.2.3.origem.json').read_text(encoding='utf-8'))
        self.assertEqual(origin['sha256'], hashlib.sha256(data).hexdigest())
        self.assertEqual(origin['bytes'], len(data))
        self.assertTrue(origin['source_url'].startswith('https://registry.npmjs.org/npm/'))
        self.assertRegex(origin['retrieved_at'], r'^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$')


class CounterProofTests(unittest.TestCase):
    def test_the_synthetic_case_passes(self):
        result = case()
        self.assertEqual(result['state'], PASS, result)
        self.assertEqual((result['npm_upstream'], result['npm_wolfi_revision']), ('12.2.3', 'r2'))

    def test_the_wolfi_revision_never_enters_the_range(self):
        for revision in ('12.2.3-r0', '12.2.3-r9'):
            self.assertEqual(case(npm_apk=revision)['state'], PASS, revision)

    def test_out_of_range_is_refused(self):
        for version, state in (('12.2.2', REFUSED), ('13.0.0', REFUSED), ('12.99.99', None)):
            result = case(npm=version, npm_apk=f'{version}-r0', registry_bytes=registry(version))
            if state is None:
                self.assertEqual(result['state'], PASS, result)
            else:
                self.assertEqual(result['state'], state, result)
                self.assertIn('outside', result['reason'])

    def test_the_limit_12_2_3_passes(self):
        self.assertEqual(case(npm='12.2.3')['state'], PASS)

    def test_incompatible_engines_is_refused(self):
        result = case(registry_bytes=registry(engines='^20.17.0'))
        self.assertEqual((result['state'], 'does not satisfy' in result['reason']), (REFUSED, True), result)
        result = case(node_apk='24.14.0-r0', unit='nodejs24')
        self.assertEqual(result['state'], REFUSED, result)

    def test_a_package_name_alone_is_refused(self):
        result = case(component=False)
        self.assertEqual(result['state'], REFUSED, result)
        self.assertIn('package name alone', result['reason'])

    def test_a_version_without_engines_evidence_is_refused(self):
        result = case(npm='12.2.4', npm_apk='12.2.4-r0')
        self.assertEqual(result['state'], REFUSED, result)
        self.assertIn('no engines evidence', result['reason'])

    def test_a_sbom_with_another_hash_is_refused(self):
        result = case(entry_sha='0' * 64)
        self.assertEqual(result['state'], REFUSED, result)
        self.assertIn('sha256', result['reason'])

    def test_an_origin_with_another_hash_is_refused(self):
        data = registry()
        zipped = make_zip('nodejs26', {arch: sbom('26') for arch in ARCHS})
        entry = {'sbom': {'sha256': hashlib.sha256(zipped).hexdigest()}}
        origin = origin_of(data)
        for field, value in (('sha256', '1' * 64), ('bytes', len(data) + 1)):
            result = judge('nodejs26', entry, zipped, data, {**origin, field: value})
            self.assertEqual(result['state'], REFUSED, (field, result))
            self.assertIn('origin', result['reason'])
        result = judge('nodejs26', entry, zipped, data + b' ', origin)
        self.assertEqual(result['state'], REFUSED, result)

    def test_the_upstream_must_match_the_apk(self):
        result = case(npm='12.2.3', npm_apk='12.3.0-r0')
        self.assertEqual(result['state'], REFUSED, result)

    def test_architectures_that_disagree_are_refused(self):
        result = case(documents={'x86_64': sbom('26'), 'aarch64': sbom('26', npm='12.2.4', npm_apk='12.2.4-r0')})
        self.assertEqual(result['state'], REFUSED, result)
        self.assertIn('disagree', result['reason'])

    def test_a_unit_without_entry_is_sem_baseline_whatever_else_is_true(self):
        zipped = make_zip('nodejs22', {arch: sbom('22', node_apk='22.23.5-r0') for arch in ARCHS})
        data = registry()
        result = judge('nodejs22', None, zipped, data, origin_of(data))
        self.assertEqual(result['state'], SEM_BASELINE, result)

    def test_an_unreadable_sbom_is_refused(self):
        zipped = make_zip('nodejs26', {'x86_64': sbom('26')})
        data = registry()
        entry = {'sbom': {'sha256': hashlib.sha256(zipped).hexdigest()}}
        self.assertEqual(judge('nodejs26', entry, zipped, data, origin_of(data))['state'], REFUSED)


if __name__ == '__main__':
    unittest.main()
