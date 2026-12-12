"""D-F of the CL-15 contract (#23): the upstream npm of the Node ``-dev`` builders is in ``>=12.2.3 <13``.

Decided by OD-R143 section 6.1 (#36/7607991283); reservation #23/7608059441; allowlist checked in #23/7622354733. It is the F1 option
of the contract: a contract test reads the npm that the build really installed and fails outside the range. It does not pin anything
and it does not change ``pipeline/frameworks/**``. It does not accept the CL-15.

What it reads, per unit with a Node ``-dev`` builder (the ``pipeline/frameworks/nodejs*-dev.yaml`` that list ``npm``):

* the baseline entry of the unit in ``pipeline/cycle-baselines.json`` and the SBOM artifact of its build,
  ``build_tests/baseline_real/<unit>/sbom.zip``, accepted only when its SHA-256 is the ``sbom.sha256`` of the entry;
* in the SBOM of the ``-dev`` member, for both architectures: the **upstream npm** actually installed (the component
  ``pkg:npm/npm@<version>``), the Wolfi package ``npm-12`` (its ``-rN`` is provenance and never enters the range) and the Node
  package that the ``-dev`` definition itself declares (``nodejs-<N>`` of Wolfi or ``image-base-nodejs-<N>`` of the official
  route);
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
# A partial version (``26``, ``26.1``) means "0" in the missing parts only for ``>=`` and ``<`` (npm semver: ``>=26`` is
# ``>=26.0.0`` and ``<13`` is ``<13.0.0``). For ``>``, ``<=``, ``=``, a bare version and ``^`` npm widens the missing parts
# (``>26`` is ``>=27.0.0``), so this evaluator refuses a partial there instead of guessing.
_PADDED = ('>=', '<')
_OPERATORS = ('>=', '<=', '>', '<', '=', '^')


def parse_version(text):
    """``(major, minor, patch)`` of a plain ``X.Y.Z``; a prerelease, a build or anything else is refused."""
    found = _VERSION.fullmatch(text) if isinstance(text, str) else None
    if found is None:
        raise ValueError(f'not a plain version: {text!r}')
    return tuple(int(part) for part in found.groups())


def _comparator(token):
    """The list of ``(operator, version)`` that one comparator means; anything outside the admitted subset is refused."""
    operator = next((op for op in _OPERATORS if token.startswith(op)), '')
    rest = token[len(operator):]
    if operator in _PADDED:
        found = _PARTIAL.fullmatch(rest)
        if found is None:
            raise ValueError(f'not a comparator of the admitted subset: {token!r}')
        return [(operator, tuple(int(part) if part is not None else 0 for part in found.groups()))]
    bound = parse_version(rest) if _VERSION.fullmatch(rest) else None
    if bound is None:
        raise ValueError(f'not a comparator of the admitted subset: {token!r}')
    if operator == '^':
        if bound[0] > 0:
            high = (bound[0] + 1, 0, 0)
        elif bound[1] > 0:
            high = (0, bound[1] + 1, 0)
        else:
            high = (0, 0, bound[2] + 1)
        return [('>=', bound), ('<', high)]
    return [(operator or '=', bound)]


def parse_range(expression):
    """The whole range, every alternative and every comparator, parsed before anything is evaluated."""
    if not isinstance(expression, str):
        raise ValueError(f'not a range: {expression!r}')
    alternatives = [part.split() for part in expression.split('||')]
    if any(not part for part in alternatives):
        raise ValueError(f'empty alternative in {expression!r}')
    return [[pair for token in tokens for pair in _comparator(token)] for tokens in alternatives]


_CHECKS = {'>=': lambda a, b: a >= b, '<=': lambda a, b: a <= b, '>': lambda a, b: a > b, '<': lambda a, b: a < b,
           '=': lambda a, b: a == b}


def satisfies(version, expression):
    """Whether ``version`` satisfies a range of ``||`` alternatives of space separated ``^ >= <= > < =`` comparators."""
    candidate = parse_version(version)
    parsed = parse_range(expression)          # an unreadable term anywhere refuses the whole range, even after a match
    return any(all(_CHECKS[op](candidate, bound) for op, bound in pairs) for pairs in parsed)


# --- what the evidence says ---------------------------------------------------------------------------------------------------

def upstream_of(apk_version):
    """``(upstream, revision)`` of a Wolfi version ``<upstream>-r<N>``; the revision is provenance only."""
    found = re.fullmatch(r'(.+)-r([0-9]+)', apk_version)
    if found is None:
        raise ValueError(f'not a Wolfi version: {apk_version!r}')
    return found.group(1), 'r' + found.group(2)


def sbom_facts(document, node_package):
    """From the SPDX of one architecture: the npm components, the ``npm-12`` versions and the versions of ``node_package``."""
    components, npm_apk, node_apk = set(), set(), set()
    for package in document.get('packages', []):
        purls = [ref.get('referenceLocator', '') for ref in package.get('externalRefs', [])]
        name, version = package.get('name'), package.get('versionInfo')
        if name == 'npm' and f'pkg:npm/npm@{version}' in purls:
            components.add(version)
        if name == 'npm-12' and version:
            npm_apk.add(version)
        if name == node_package and version:
            node_apk.add(version)
    return components, npm_apk, node_apk


def read_sbom(zip_bytes, unit, arch):
    with zipfile.ZipFile(io.BytesIO(zip_bytes)) as archive:
        return json.loads(archive.read(f'{unit}-dev.oci/sbom/sbom-{arch}.spdx.json'))


def judge_architecture(unit, arch, facts, node_package, registry_bytes, origin):
    """The verdict of one architecture: ``(None, values)`` when the builder of that architecture satisfies the contract with its
    own evidence, else ``(reason, values)``. The Wolfi revision is returned as provenance and never enters a condition."""
    components, npm_apk, node_apk = facts
    values = {}
    if len(components) != 1:
        return (f'{arch}: no single upstream npm component (pkg:npm/npm@<version>) in the SBOM: a package name alone is not '
                'accepted'), values
    if len(npm_apk) != 1 or len(node_apk) != 1:
        return f'{arch}: the Wolfi npm-12 or the {node_package} of the builder is not exactly one version', values
    (npm,), (npm_wolfi,), (node_wolfi,) = components, npm_apk, node_apk
    try:
        apk_upstream, revision = upstream_of(npm_wolfi)
        node, node_revision = upstream_of(node_wolfi)
        parse_version(npm), parse_version(node)
    except ValueError as error:
        return f'{arch}: {error}', values
    values.update(npm_upstream=npm, npm_wolfi=npm_wolfi, npm_wolfi_revision=revision, node_upstream=node, node_wolfi=node_wolfi,
                  node_wolfi_revision=node_revision)
    if apk_upstream != npm:
        return f'{arch}: the upstream of the Wolfi npm-12 and the installed npm component differ', values
    if not satisfies(npm, RANGE):
        return f'{arch}: npm {npm} is outside {RANGE}', values
    if hashlib.sha256(registry_bytes).hexdigest() != origin.get('sha256') or len(registry_bytes) != origin.get('bytes'):
        return f'{arch}: the registry evidence is not the bytes its origin file names', values
    try:
        document = json.loads(registry_bytes)
    except ValueError as error:
        return f'{arch}: the registry evidence is not readable: {error}', values
    if not isinstance(document, dict) or document.get('name') != 'npm' or document.get('version') != npm:
        return f'{arch}: there is no engines evidence for npm {npm}', values
    engines = (document.get('engines') or {}).get('node')
    if not isinstance(engines, str):
        return f'{arch}: the registry document has no engines.node', values
    values['engines_node'] = engines
    try:
        compatible = satisfies(node, engines)
    except ValueError as error:
        return f'{arch}: engines.node is not readable: {error}', values
    if not compatible:
        return f'{arch}: node {node} does not satisfy engines.node {engines}', values
    return None, values


def judge(unit, node_package, entry, zip_bytes, registry_bytes, origin):
    """The result of a unit: ``state`` (PASS, SEM_BASELINE, REFUSED), the values and the source of each one.

    ``node_package`` is the Node package the ``-dev`` definition of the unit declares (``nodejs-24`` of Wolfi or
    ``image-base-nodejs-22`` of the official route); the Node of the builder is that package in the SBOM, nothing else.

    Each architecture is judged on its own evidence (npm upstream in the range, its Node satisfying the ``engines.node`` of
    that npm). The unit passes when every architecture passes and they agree on the semantic values (npm upstream, Node
    upstream, ``engines.node``); the Wolfi revisions are kept per architecture as provenance and may differ (OD-R143 6.2)."""
    result = {'unit': unit, 'state': None, 'reason': None, 'sources': {}, 'architectures': {}}

    def refuse(reason):
        result.update(state=REFUSED, reason=reason)
        return result

    if entry is None:
        result.update(state=SEM_BASELINE, reason='no entry in pipeline/cycle-baselines.json')
        return result
    if hashlib.sha256(zip_bytes).hexdigest() != entry['sbom']['sha256']:
        return refuse('the SBOM artifact is not the one the baseline entry names (sha256)')
    result['sources']['sbom'] = f'build_tests/baseline_real/{unit}/sbom.zip (sha256 = pipeline/cycle-baselines.json {unit}.sbom.sha256)'
    for arch in ARCHS:
        try:
            facts = sbom_facts(read_sbom(zip_bytes, unit, arch), node_package)
        except (KeyError, ValueError, zipfile.BadZipFile) as error:
            return refuse(f'the SBOM of {unit}-dev {arch} is not readable: {error}')
        reason, values = judge_architecture(unit, arch, facts, node_package, registry_bytes, origin)
        result['architectures'][arch] = values
        if reason is not None:
            return refuse(reason)
    semantic = {key: {result['architectures'][arch][key] for arch in ARCHS} for key in ('npm_upstream', 'node_upstream', 'engines_node')}
    divergent = sorted(key for key, found in semantic.items() if len(found) != 1)
    if divergent:
        return refuse(f'the architectures disagree on {", ".join(divergent)}')
    npm, node, engines = (next(iter(semantic[key])) for key in ('npm_upstream', 'node_upstream', 'engines_node'))
    result.update(npm_upstream=npm, node_upstream=node, engines_node=engines,
                  npm_wolfi_revision={arch: result['architectures'][arch]['npm_wolfi_revision'] for arch in ARCHS},
                  node_wolfi_revision={arch: result['architectures'][arch]['node_wolfi_revision'] for arch in ARCHS})
    result['sources'].update(
        npm_upstream=f'{unit}-dev.oci/sbom/sbom-<arch>.spdx.json, each architecture: component pkg:npm/npm@{npm}',
        npm_wolfi_revision=f'{unit}-dev.oci/sbom/sbom-<arch>.spdx.json, each architecture: package npm-12 (provenance only)',
        node_upstream=f'{unit}-dev.oci/sbom/sbom-<arch>.spdx.json, each architecture: package {node_package} '
                      f'(declared by pipeline/frameworks/{unit}-dev.yaml)',
        engines_node=f'tests/fixtures/npm/npm-{npm}.registry.json (sha256 in npm-{npm}.origem.json, {origin.get("source_url")})')
    result.update(state=PASS, reason=None)
    return result


# --- the repository -----------------------------------------------------------------------------------------------------------

def dev_packages(text):
    """The items of ``contents.packages`` of an apko definition (comments and blank lines skipped)."""
    block = re.search(r'(?ms)^contents:\n  packages:\n(.*?)(?=^\S|\Z)', text)
    return re.findall(r'(?m)^\s+-\s+(\S+)\s*$', block.group(1)) if block else []


def node_package_of(packages):
    """The one Node package of a builder (``nodejs-<N>`` or ``image-base-nodejs-<N>``); anything else is refused."""
    found = [name for name in packages if re.fullmatch(r'(?:image-base-)?nodejs-[0-9]+', name)]
    if len(found) != 1:
        raise ValueError(f'not exactly one Node package in {packages}')
    return found[0]


def node_dev_units():
    """``{unit: Node package}`` of the units whose ``-dev`` definition lists ``npm`` (read from the definitions)."""
    units = {}
    for path in sorted(FRAMEWORKS.glob('nodejs*-dev.yaml')):
        packages = dev_packages(path.read_text(encoding='utf-8'))
        if 'npm' in packages:
            units[path.name.removesuffix('-dev.yaml')] = node_package_of(packages)
    return units


def load_baselines():
    return {item['unit']: item for item in json.loads(BASELINES.read_text(encoding='utf-8'))['baselines']}


def repository_result(unit):
    registry = (EVIDENCE / 'npm-12.2.3.registry.json').read_bytes()
    origin = json.loads((EVIDENCE / 'npm-12.2.3.origem.json').read_text(encoding='utf-8'))
    zip_path = BASELINE_REAL / unit / 'sbom.zip'
    return judge(unit, node_dev_units()[unit], load_baselines().get(unit), zip_path.read_bytes() if zip_path.exists() else b'',
                 registry, origin)


# --- fixtures of the counter-proofs -------------------------------------------------------------------------------------------

def sbom(node_package='nodejs-26', npm='12.2.3', npm_apk='12.2.3-r2', node_apk='26.14.0-r0', component=True):
    packages = [{'name': node_package, 'versionInfo': node_apk, 'externalRefs': []},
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


def case(unit='nodejs26', node_package=None, documents=None, registry_bytes=None, entry_sha=None, **sbom_args):
    declared = node_package or f'nodejs-{unit.removeprefix("nodejs")}'
    sbom_args.setdefault('node_package', declared)
    document = sbom(**sbom_args)
    zipped = make_zip(unit, documents or {arch: document for arch in ARCHS})
    data = registry_bytes if registry_bytes is not None else registry()
    entry = {'sbom': {'sha256': entry_sha or hashlib.sha256(zipped).hexdigest()}}
    return judge(unit, declared, entry, zipped, data, origin_of(data))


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
        for expression in ('', '||', '>=12.2.3 ||', '>=x.y.z', '~12.2.3', '>= 12.2.3', None):
            with self.assertRaises(ValueError, msg=expression):
                satisfies('12.2.3', expression)

    def test_the_whole_range_is_read_before_any_alternative_is_evaluated(self):
        # Codex C, #23/7622672165 P2 2: a matching first alternative must not hide an unreadable later one
        for expression in ('>=26.0.0 || INVALID', '^22.22.2 || >=26.0.0 || ~24', 'INVALID || >=26.0.0'):
            with self.assertRaises(ValueError, msg=expression):
                satisfies('26.14.0', expression)

    def test_a_partial_version_is_padded_only_where_npm_pads_it_and_refused_elsewhere(self):
        # Codex C, #23/7622672165 P2 2: npm reads >26 as >=27.0.0, so a padded >26.0.0 would accept 26.1.0; refused here
        for expression in ('>26', '>26.1', '<=26', '=26', '26', '^26', '^26.1'):
            with self.assertRaises(ValueError, msg=expression):
                satisfies('26.1.0', expression)
        self.assertTrue(satisfies('26.0.0', '>=26'))
        self.assertFalse(satisfies('25.99.99', '>=26'))
        self.assertTrue(satisfies('26.1.0', '>=26.1'))
        self.assertFalse(satisfies('26.0.9', '>=26.1'))
        self.assertTrue(satisfies('12.99.99', '<13'))
        self.assertFalse(satisfies('13.0.0', '<13'))
        self.assertFalse(satisfies('13.0.0', '<13.0'))

    def test_apk_versions_split_upstream_from_revision(self):
        self.assertEqual(upstream_of('12.2.3-r2'), ('12.2.3', 'r2'))
        self.assertEqual(upstream_of('26.14.0-r0'), ('26.14.0', 'r0'))
        for text in ('12.2.3', '12.2.3-rc1', ''):
            with self.assertRaises(ValueError):
                upstream_of(text)


class RepositoryResultTests(unittest.TestCase):
    def test_the_node_dev_units_are_exactly_the_three_node_lines(self):
        # P3-1 of OP 2 (#23/7633087937): a -dev that loses npm must not silently leave the contract
        self.assertEqual(set(node_dev_units()), {'nodejs22', 'nodejs24', 'nodejs26'})

    def test_the_node_dev_units_and_their_node_package_are_read_from_the_definitions(self):
        units = node_dev_units()
        self.assertTrue(units)
        for unit, package in units.items():
            definition = (FRAMEWORKS / f'{unit}-dev.yaml').read_text(encoding='utf-8')
            self.assertIn(package, dev_packages(definition))
            self.assertIn('npm', dev_packages(definition))
        self.assertIn('nodejs22', units)

    def test_the_node_package_of_a_builder_is_exactly_one(self):
        self.assertEqual(node_package_of(['image-base-nodejs-22', 'npm', 'busybox']), 'image-base-nodejs-22')
        self.assertEqual(node_package_of(['nodejs-24', 'npm', 'busybox']), 'nodejs-24')
        for packages in (['npm', 'busybox'], ['nodejs-24', 'image-base-nodejs-24', 'npm'], ['nodejs', 'npm']):
            with self.assertRaises(ValueError, msg=packages):
                node_package_of(packages)

    def test_each_unit_has_a_result_with_the_source_of_every_value(self):
        for unit in node_dev_units():
            result = repository_result(unit)
            self.assertIn(result['state'], (PASS, SEM_BASELINE), (unit, result))
            if result['state'] == PASS:
                for field in ('npm_upstream', 'npm_wolfi_revision', 'node_upstream', 'engines_node'):
                    self.assertTrue(result[field] and result['sources'][field], (unit, field))

    def test_every_unit_with_a_baseline_passes_and_agrees_with_the_baseline_it_read(self):
        # Codex C, #23/7622672165 P2 1: no revision nor Node is written here; the values are compared to the sources read
        baselines, units = load_baselines(), node_dev_units()
        with_baseline = [unit for unit in units if unit in baselines]
        self.assertTrue(with_baseline)
        for unit in with_baseline:
            result = repository_result(unit)
            self.assertEqual(result['state'], PASS, result)
            listed = {(item['package'], item['arch']): item['version'] for item in baselines[unit]['sbom']['packages']}
            for arch in ARCHS:
                self.assertEqual(listed[('npm-12', arch)], f"{result['npm_upstream']}-{result['npm_wolfi_revision'][arch]}", unit)
                if (units[unit], arch) in listed:      # the baseline lists only Wolfi packages (cycle_baseline.py)
                    self.assertEqual(listed[(units[unit], arch)],
                                     f"{result['node_upstream']}-{result['node_wolfi_revision'][arch]}")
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
    def test_the_two_baselines_of_the_reading_as_fixed_input(self):
        # The values of the baselines read in #23/7598225562, kept here as a fixed input and not as a rule of the live tree
        for unit, npm_apk, node_apk in (('nodejs24', '12.2.3-r0', '24.22.3-r2'), ('nodejs26', '12.2.3-r2', '26.14.0-r0')):
            result = case(unit=unit, npm_apk=npm_apk, node_apk=node_apk)
            self.assertEqual(result['state'], PASS, result)
            revision = npm_apk.rsplit('-', 1)[1]
            self.assertEqual((result['npm_upstream'], result['npm_wolfi_revision'], result['node_upstream']),
                             ('12.2.3', {arch: revision for arch in ARCHS}, node_apk.rsplit('-', 1)[0]))

    def test_a_newer_revision_and_node_inside_the_contract_pass(self):
        # the probe of Codex C: npm-12 12.2.3-r5 with Node 24.23.0-r0 in nodejs24-dev
        result = case(unit='nodejs24', npm_apk='12.2.3-r5', node_apk='24.23.0-r0')
        self.assertEqual((result['state'], result['npm_wolfi_revision'], result['node_upstream']),
                         (PASS, {arch: 'r5' for arch in ARCHS}, '24.23.0'), result)

    def test_an_unreadable_engines_alternative_is_refused_even_after_a_match(self):
        result = case(registry_bytes=registry(engines='>=26.0.0 || INVALID'))
        self.assertEqual(result['state'], REFUSED, result)
        self.assertIn('engines.node is not readable', result['reason'])
        result = case(registry_bytes=registry(engines='>26'))
        self.assertEqual(result['state'], REFUSED, result)

    def test_the_node_package_declared_by_the_builder_is_the_one_judged(self):
        # #23/7622997180: a future baseline of nodejs22-dev carries image-base-nodejs-22 of the official route
        official = case(unit='nodejs22', node_package='image-base-nodejs-22', node_apk='22.23.5-r0')
        self.assertEqual((official['state'], official['node_upstream']), (PASS, '22.23.5'), official)
        documents = {arch: sbom(node_package='nodejs-22', node_apk='22.23.5-r0') for arch in ARCHS}
        wolfi_only = case(unit='nodejs22', node_package='image-base-nodejs-22', documents=documents)
        self.assertEqual(wolfi_only['state'], REFUSED, wolfi_only)
        self.assertIn('image-base-nodejs-22', wolfi_only['reason'])

    def test_the_synthetic_case_passes(self):
        result = case()
        self.assertEqual(result['state'], PASS, result)
        self.assertEqual((result['npm_upstream'], result['npm_wolfi_revision']), ('12.2.3', {arch: 'r2' for arch in ARCHS}))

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
        zipped = make_zip('nodejs26', {arch: sbom() for arch in ARCHS})
        entry = {'sbom': {'sha256': hashlib.sha256(zipped).hexdigest()}}
        origin = origin_of(data)
        for field, value in (('sha256', '1' * 64), ('bytes', len(data) + 1)):
            result = judge('nodejs26', 'nodejs-26', entry, zipped, data, {**origin, field: value})
            self.assertEqual(result['state'], REFUSED, (field, result))
            self.assertIn('origin', result['reason'])
        result = judge('nodejs26', 'nodejs-26', entry, zipped, data + b' ', origin)
        self.assertEqual(result['state'], REFUSED, result)

    def test_the_upstream_must_match_the_apk(self):
        result = case(npm='12.2.3', npm_apk='12.3.0-r0')
        self.assertEqual(result['state'], REFUSED, result)

    def test_architectures_that_differ_only_by_the_wolfi_revision_pass(self):
        # Codex C, #23/7633408313: r2 on x86_64 and r5 on aarch64, both authentic and compatible, is provenance only
        documents = {'x86_64': sbom(npm_apk='12.2.3-r2', node_apk='26.14.0-r0'),
                     'aarch64': sbom(npm_apk='12.2.3-r5', node_apk='26.14.0-r1')}
        result = case(documents=documents)
        self.assertEqual(result['state'], PASS, result)
        self.assertEqual(result['npm_wolfi_revision'], {'x86_64': 'r2', 'aarch64': 'r5'})
        self.assertEqual(result['node_wolfi_revision'], {'x86_64': 'r0', 'aarch64': 'r1'})
        self.assertEqual((result['architectures']['x86_64']['npm_wolfi'], result['architectures']['aarch64']['npm_wolfi']),
                         ('12.2.3-r2', '12.2.3-r5'))

    def test_architectures_that_disagree_on_a_semantic_value_are_refused(self):
        # npm upstream differs: the second one has no engines evidence, so it is refused on its own architecture
        result = case(documents={'x86_64': sbom(), 'aarch64': sbom(npm='12.2.4', npm_apk='12.2.4-r0')})
        self.assertEqual(result['state'], REFUSED, result)
        self.assertIn('aarch64', result['reason'])
        # Node upstream differs while both are compatible: the units are not the same builder, refused
        result = case(documents={'x86_64': sbom(node_apk='26.14.0-r0'), 'aarch64': sbom(node_apk='26.15.0-r0')})
        self.assertEqual(result['state'], REFUSED, result)
        self.assertIn('disagree on node_upstream', result['reason'])

    def test_each_architecture_is_judged_on_its_own_evidence(self):
        # one architecture compatible and the other not: refused, naming the architecture
        result = case(unit='nodejs24', documents={'x86_64': sbom(node_package='nodejs-24', node_apk='24.22.3-r2'),
                                                   'aarch64': sbom(node_package='nodejs-24', node_apk='24.14.0-r0')})
        self.assertEqual(result['state'], REFUSED, result)
        self.assertIn('aarch64: node 24.14.0 does not satisfy', result['reason'])
        # a package name alone on one architecture only: refused for that architecture
        result = case(documents={'x86_64': sbom(), 'aarch64': sbom(component=False)})
        self.assertEqual(result['state'], REFUSED, result)
        self.assertIn('aarch64: no single upstream npm component', result['reason'])
        # an unreadable revision on one architecture: refused
        result = case(documents={'x86_64': sbom(), 'aarch64': sbom(npm_apk='12.2.3')})
        self.assertEqual(result['state'], REFUSED, result)
        self.assertIn('aarch64: not a Wolfi version', result['reason'])

    def test_unreadable_registry_evidence_is_refused(self):
        data = b'{not json'
        zipped = make_zip('nodejs26', {arch: sbom() for arch in ARCHS})
        entry = {'sbom': {'sha256': hashlib.sha256(zipped).hexdigest()}}
        result = judge('nodejs26', 'nodejs-26', entry, zipped, data, origin_of(data))
        self.assertEqual(result['state'], REFUSED, result)
        self.assertIn('not readable', result['reason'])

    def test_a_unit_without_entry_is_sem_baseline_whatever_else_is_true(self):
        zipped = make_zip('nodejs22', {arch: sbom(node_package='image-base-nodejs-22', node_apk='22.23.5-r0') for arch in ARCHS})
        data = registry()
        result = judge('nodejs22', 'image-base-nodejs-22', None, zipped, data, origin_of(data))
        self.assertEqual(result['state'], SEM_BASELINE, result)

    def test_an_unreadable_sbom_is_refused(self):
        zipped = make_zip('nodejs26', {'x86_64': sbom()})
        data = registry()
        entry = {'sbom': {'sha256': hashlib.sha256(zipped).hexdigest()}}
        self.assertEqual(judge('nodejs26', 'nodejs-26', entry, zipped, data, origin_of(data))['state'], REFUSED)


if __name__ == '__main__':
    unittest.main()
