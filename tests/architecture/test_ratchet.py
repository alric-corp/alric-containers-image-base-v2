"""Ratchet of the architecture review KI-43 (#115, slice F1): today's debts, frozen so they only shrink.

The review of 79872ae2 (#115, 7006899168, section 4) found boundary debts that test_boundaries.py does not
see. Each one is frozen here, so a change may remove a debt but never add one. The debt has two parts
(OWNER_DECISION 04 on #115, alternative (a)): the debt of 79872ae2, and the debt that deliveries integrated
after it brought, measured again on develop 5a24cfc0 and listed with the integration that brought each
entry (the ``ADDED_*`` tables). A violation that is in neither part fails:

- A2: the layers inside lifecycle point inward, identity < model < (ports, rules) < usecases.
- A1: no module imports, or reaches through a module alias, a private name (``_x``) of another module of
  the package. The code that runs outside the package (pipeline/, hosted/ and tools/, test code excluded)
  neither.
- A3: the top-level modules (cli, composition and the three small ones) add no file or process effect and
  no standard-library name.
- A4: no file of pipeline/, hosted/, build_tests/ or tools/ reaches a driver or the composition root.
- A6: importing any module of a pure capability has no external effect, with the list of modules taken
  from the tree, so a new module is probed without editing test_domain_import.py.

How it holds, and what it does not cover:
- Modules are parsed, never imported, except by the probe of A6, which is the probe of
  test_domain_import.py run in a fresh interpreter. The helpers of test_boundaries.py are reused as they
  are; neither file changes.
- A frozen entry names who and what, never a line, so an edit elsewhere in a file does not move it.
- The check is one way: an entry that is not frozen fails; a frozen entry that disappears does not. The
  slice that pays a debt removes its entry here. Until then a paid debt can come back unseen.
- Only names written in the source are seen: ``importlib``, ``__import__`` with a computed name, and the
  Python embedded in .github/workflows are outside every check here. A6 sees only import-time effects
  of the events its probe lists (socket, subprocess, file writes, environment...).
"""
import ast
from collections import Counter
from pathlib import Path
import unittest

from tests.architecture.test_boundaries import PACKAGE, ROOT, SOURCE, dotted, imported_names, modules
from tests.architecture.test_domain_import import probe

# Code outside the package that A4 reads entirely and A1 reads without its test code.
OUTSIDE = ('pipeline', 'hosted', 'build_tests', 'tools')
OUTSIDE_TEST_CODE = ('build_tests',)
# A2: the rank of each lifecycle module; an import must go to a lower rank (ports and rules share one).
LIFECYCLE_RANKS = {'identity': 0, 'model': 1, 'ports': 2, 'rules': 2, 'usecases': 3,
                   'approval_policy': 2, 'hom_promotion': 3, 'hom_retention': 4}
# A3: calls that write, delete or spawn, by the text of the called name.
EFFECT_CALLS = frozenset({
    'os.chmod', 'os.chown', 'os.fdopen', 'os.fork', 'os.kill', 'os.link', 'os.makedirs', 'os.mkdir',
    'os.open', 'os.popen', 'os.posix_spawn', 'os.putenv', 'os.remove', 'os.removedirs', 'os.rename',
    'os.renames', 'os.replace', 'os.rmdir', 'os.symlink', 'os.system', 'os.truncate', 'os.unlink',
    'os.unsetenv', 'os.write',
})
EFFECT_MODULES = frozenset({'shutil', 'tempfile', 'subprocess', 'socket', 'urllib', 'http'})
EFFECT_METHODS = frozenset({
    'write_text', 'write_bytes', 'mkdir', 'unlink', 'rmdir', 'symlink_to', 'hardlink_to', 'touch', 'chmod',
})
PURE = ('catalog', 'lifecycle', 'adapters')

# The develop commit the second part of the debt was measured on. An entry from a later base needs its own decision.
MEASURED_ON = '5a24cfc042e728ed38f8698df04e696e542f8f0b'

# --- the debts of 79872ae2, frozen ------------------------------------------------------------------------

# A1: (who, owner module of the private name, the name). Who is a module of the package or a path; both
# modules are written here without the package prefix. 50 on 79872ae2.
_JSON_RECORDS = ('_decode _dump _identity _object _parse_release _release_payload _require _text '
                 '_reject_constant _unique_object _validate_strings')
_HEALTH = '_dump _reject_constant _unique_object _validate_strings'
BASE_PRIVATE_NAMES = (
        ('adapters.health_capture', 'adapters.json_records',
         '_parse_release _reject_constant _unique_object _validate_strings'),
        ('adapters.health_classification', 'adapters.json_records',
         '_dump _parse_release _reject_constant _unique_object _validate_strings'),
        ('adapters.health_contract', 'adapters.json_records', _HEALTH),
        ('adapters.health_delivery', 'adapters.json_records', _HEALTH),
        ('adapters.receipt_codec', 'adapters.json_records', _JSON_RECORDS),
        ('adapters.release_codec', 'adapters.json_records',
         '_decode _dump _identity _object _parse_release _release_payload _require _text'),
        ('adapters.release_codec', 'adapters.receipt_codec', '_instant _parse_instant'),
        ('adapters.state_codec', 'adapters.json_records',
         '_decode _dump _identity _object _parse_release _release_payload _require _text'),
        ('pipeline/scripts/cycle_observer.py', 'adapters.health_actions', '_following _json'),
        ('pipeline/scripts/independent_read_dev.py', 'adapters.json_records', '_reject_constant _unique_object'),
)
# A1, the debt added after 79872ae2: (who, owner, names, integration that brought it, what the name is).
# Measured on MEASURED_ON; each entry is a private name reached across a module, to be made public by F7.
ADDED_PRIVATE_NAMES = (
    ('adapters.hom_records', 'adapters.s3_releases', '_Call _record_key', '#254 (HOM promotion)',
     'S3 call record and record-key builder of the DEV release adapter, reused by the HOM records adapter'),
    ('pipeline/hom/approval_runs.py', 'adapters.receipt_codec', '_instant', '#254 (HOM promotion)',
     'timestamp parser of the receipt codec'),
    ('pipeline/hom/approval_runs.py', 'cli', '_approval_evidence', '#254 (HOM promotion)',
     'approval evidence helper of the command line'),
    ('pipeline/hom/retention.py', 'adapters.s3_receipts', '_Call', '#286 (HOM retention)',
     'S3 call record of the receipt adapter'),
    ('pipeline/hom/runtime.py', 'adapters.s3_receipts', '_record_key', '#286 (HOM retention)',
     'record-key builder of the receipt adapter'),
    ('pipeline/hom/runtime.py', 'adapters.s3_releases', '_record_key', '#286 (HOM retention)',
     'record-key builder of the release adapter'),
    ('pipeline/hom/runtime.py', 'composition', '_Drivers _default_verifier', '#254 (HOM promotion)',
     'driver bundle and default verifier of the composition root'),
    ('pipeline/hom/storage.py', 'adapters.s3_receipts', '_Call', '#254 (HOM promotion)',
     'S3 call record of the receipt adapter'),
    ('pipeline/scripts/cycle_hom.py', 'adapters.receipt_codec', '_parse_instant', '#367 (DEV to HOM cycle)',
     'timestamp parser of the receipt codec'),
    ('pipeline/scripts/health_collect_sources.py', 'cli', '_gates', '#338 (OIDC registry readback)',
     'gate list helper of the command line'),
    ('pipeline/scripts/promote_hom.py', 'composition', '_policies_root', '#254 (HOM promotion)',
     'policy directory resolver of the composition root'),
)
PRIVATE_NAMES = frozenset(
    (who if who.endswith('.py') else f'{PACKAGE}.{who}', f'{PACKAGE}.{owner}', name)
    for who, owner, names, *_ in BASE_PRIVATE_NAMES + ADDED_PRIVATE_NAMES for name in names.split())
# A3: per top-level module, the effect calls and how many times each is written. 8 on 79872ae2, all in the
# views of the verifier's OCI layouts, which the slice F4 of the review would move to a driver.
ENTRY_EFFECTS = {
    'composition': {"open('w')": 2, 'os.makedirs': 1, 'os.open': 1, 'os.remove': 1, 'os.symlink': 1,
                    'shutil.rmtree': 1, 'tempfile.mkdtemp': 1},
}
# A3: per top-level module, the standard-library names it imports (``x`` or ``x.y`` for ``from x import y``).
ENTRY_STDLIB = {
    'cli': frozenset('argparse datetime.datetime datetime.timezone hashlib json re sys traceback '
                     'types.SimpleNamespace'.split()),
    'composition': frozenset(
        'collections.abc.Callable collections.abc.Mapping dataclasses.dataclass datetime.datetime '
        'datetime.timezone enum.StrEnum hashlib json os re shutil stat tempfile tomllib typing.Protocol'.split()),
}
# A2: lifecycle modules added after 79872ae2 declare their rank, as test_lifecycle_layers_point_inward asks.
# This is a declaration, not a debt: each one imports only lower ranks (approval_policy: identity, model;
# hom_promotion: identity, model, rules; hom_retention: hom_promotion). #251 brought approval_policy,
# #254 hom_promotion, #286 hom_retention.
# A3 (stdlib), added after 79872ae2: cli imports ``types.SimpleNamespace``, brought by #251 (approval by
# policy) and written once in cli.py to hand the verifier log a plan; a debt of F7 (the plan wants a type).
# A4: (path, module) of each driver or composition module reached from outside the package; the module is
# written without the package prefix. 9 files, 24 pairs on 79872ae2.
_READER_ROOT = 'composition drivers drivers.ecr drivers.policy_files drivers.s3 drivers.sts'
BASE_OUTSIDE_DRIVERS = (
        ('build_tests/test_cycle_observer.py', 'composition drivers drivers.ecr drivers.s3 drivers.sts'),
        ('build_tests/test_independent_read_dev.py', 'composition'),
        ('hosted/ecr_conformance/run_conformance.py', 'drivers.ecr drivers.s3'),
        ('hosted/ecr_conformance/tests/test_boundary.py', 'drivers.ecr'),
        ('hosted/s3_conformance/runner.py', 'drivers.s3'),
        ('pipeline/scripts/cycle_observer.py', _READER_ROOT),
        ('pipeline/scripts/health_collect_sources.py', 'composition'),
        ('pipeline/scripts/independent_read_dev.py', _READER_ROOT),
        ('pipeline/scripts/prefetch_candidate.py', 'drivers.ecr'),
)
# A4, the debt added after 79872ae2: (path, modules, integration that brought it). Measured on MEASURED_ON.
# Each file reads a driver or the composition root directly instead of the composition the package gives it;
# the way out is F7. 12 files, 38 pairs.
_SMOKE_ROOT = 'composition drivers drivers.ecr drivers.policy_files drivers.s3 drivers.sts'
_DEV_CHAIN = 'drivers drivers.ecr drivers.s3 drivers.sts'
ADDED_OUTSIDE_DRIVERS = (
    ('build_tests/test_consumer_smoke_dev.py', 'composition drivers drivers.ecr drivers.s3 drivers.sts',
     '#226 (consumer smoke DEV, #210)'),
    ('build_tests/test_consumer_verify_dev.py', 'drivers', '#381 (consumer verify test)'),
    ('build_tests/test_hom_retention.py', 'drivers drivers.ecr drivers.s3', '#286 (HOM retention)'),
    ('build_tests/test_promote_hom.py', 'composition', '#254 (HOM promotion)'),
    ('pipeline/hom/hom_approval.py', 'composition drivers.clock', '#254 (HOM promotion)'),
    ('pipeline/hom/recovery_dispatch.py', 'composition drivers.clock drivers.policy_files',
     '#305 (HOM recovery dispatch)'),
    ('pipeline/hom/runtime.py', 'composition drivers drivers.ecr drivers.s3 drivers.s3_configuration drivers.sts',
     '#254 (HOM promotion)'),
    ('pipeline/scripts/consumer_smoke_dev.py', _SMOKE_ROOT, '#226 (consumer smoke DEV, #210)'),
    ('pipeline/scripts/consumer_verify_dev.py', _DEV_CHAIN, '#376 (consumer verify mode)'),
    ('pipeline/scripts/promote_hom.py', 'composition drivers.clock drivers.policy_files', '#254 (HOM promotion)'),
    ('pipeline/scripts/self_healing_detection_inputs.py', 'drivers.verifier_tools', '#340 (hosted detector, #215)'),
    ('pipeline/scripts/verifier_conformance_entry.py', 'composition drivers drivers.verifier_tools',
     '#35 (M3-11 conformance entry)'),
)
OUTSIDE_DRIVERS = frozenset(
    (path, f'{PACKAGE}.{module}') for path, modules_, *_ in BASE_OUTSIDE_DRIVERS + ADDED_OUTSIDE_DRIVERS
    for module in modules_.split())


# --- the scanners -----------------------------------------------------------------------------------------

def known_modules():
    return {dotted(parts) for _, parts in modules()}


def owner(name, known):
    """(module, rest): the longest known module that prefixes ``name``, and the attribute path after it."""
    segments = name.split('.')
    for size in range(len(segments), 0, -1):
        candidate = '.'.join(segments[:size])
        if candidate in known:
            return candidate, tuple(segments[size:])
    return None, tuple(segments)


def chain(node):
    """``a.b.c`` for an attribute chain rooted at a plain name, else None."""
    names = []
    while isinstance(node, ast.Attribute):
        names.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        return '.'.join([node.id, *reversed(names)])
    return None


def references(tree, imported, known):
    """Every (module, rest) of the package one source reaches: by import, and by an attribute chain on a
    name an import of the package bound. ``imported`` is the absolute names its imports give."""
    found = set()
    for name in imported:
        if name.split('.')[0] == PACKAGE:
            found.add(owner(name, known))
    bound = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.split('.')[0] == PACKAGE:
                    bound[alias.asname or alias.name.split('.')[0]] = alias.name if alias.asname else PACKAGE
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level \
                and node.module.split('.')[0] == PACKAGE:
            for alias in node.names:
                bound[alias.asname or alias.name] = f'{node.module}.{alias.name}'
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute):
            text = chain(node)
            if text and text.split('.')[0] in bound:
                root, _, rest = text.partition('.')
                found.add(owner(f'{bound[root]}.{rest}', known))
    return {(module, tuple(rest)) for module, rest in found if module}


def absolute_imports(tree):
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            yield from (alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            yield node.module
            yield from (f'{node.module}.{alias.name}' for alias in node.names)


def private_names(who, refs):
    return {(who, module, rest[0]) for module, rest in refs
            if module != who and rest and rest[0].startswith('_') and not rest[0].startswith('__')}


def effects(tree):
    """Counter of the effect calls written in one module (A3)."""
    found = Counter()
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = chain(node.func) or ''
        if name in EFFECT_CALLS or name.split('.')[0] in EFFECT_MODULES and '.' in name:
            found[name] += 1
        elif name == 'open':
            mode = node.args[1] if len(node.args) > 1 else next(
                (item.value for item in node.keywords if item.arg == 'mode'), None)
            if mode is not None:
                if not isinstance(mode, ast.Constant):
                    found['open(mode=?)'] += 1
                elif any(flag in str(mode.value) for flag in 'wax+'):
                    found[f'open({mode.value!r})'] += 1
        elif isinstance(node.func, ast.Attribute) and node.func.attr in EFFECT_METHODS:
            found[f'.{node.func.attr}()'] += 1
    return found


def stdlib_names(tree):
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names |= {alias.name for alias in node.names if alias.name.split('.')[0] != PACKAGE}
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level \
                and node.module.split('.')[0] != PACKAGE:
            names |= {f'{node.module}.{alias.name}' for alias in node.names}
    return names


def outside_files():
    for top in OUTSIDE:
        for path in sorted((ROOT / top).rglob('*.py')):
            yield path, path.relative_to(ROOT).as_posix()


def test_code(relative):
    parts = relative.split('/')
    return parts[0] in OUTSIDE_TEST_CODE or 'tests' in parts[:-1] or parts[-1].startswith('test_')


def found_private_names():
    known = known_modules()
    found = set()
    for path, parts in modules():
        module = dotted(parts)
        found |= private_names(module, references(ast.parse(path.read_text()),
                                                  set(imported_names(path, parts)), known))
    for path, relative in outside_files():
        if not test_code(relative):
            tree = ast.parse(path.read_text())
            found |= private_names(relative, references(tree, set(absolute_imports(tree)), known))
    return found


def driver_pairs(relative, tree, known):
    """The (path, module) pairs of one outside source that reach a driver or the composition root."""
    pairs = set()
    for module, _ in references(tree, set(absolute_imports(tree)), known):
        segments = module.split('.')
        if len(segments) > 1 and segments[1] in ('drivers', 'composition'):
            pairs.add((relative, module))
    return pairs


def found_outside_drivers():
    known = known_modules()
    found = set()
    for path, relative in outside_files():
        found |= driver_pairs(relative, ast.parse(path.read_text()), known)
    return found


def not_inward(module, name):
    """True when ``module`` of lifecycle imports ``name`` and the import does not go to a lower rank."""
    segments = name.split('.')
    if segments[:2] != [PACKAGE, 'lifecycle'] or len(segments) < 3 or segments[2] == module:
        return False
    return not LIFECYCLE_RANKS.get(segments[2], 99) < LIFECYCLE_RANKS.get(module, -1)


def top_level_trees():
    return {parts[0]: ast.parse(path.read_text()) for path, parts in modules() if len(parts) == 1}


def pure_module_names():
    return sorted(dotted(parts) for _, parts in modules() if parts[0] in PURE)


class RatchetTests(unittest.TestCase):
    def test_lifecycle_layers_point_inward(self):
        """A2: an import inside lifecycle goes to a lower rank; a new module declares its rank first."""
        for path, parts in modules():
            if parts[0] != 'lifecycle' or parts[-1] == '__init__':
                continue
            module = parts[1]
            with self.subTest(module=dotted(parts)):
                self.assertIn(module, LIFECYCLE_RANKS, 'declare the rank of the new lifecycle module first')
            for name in imported_names(path, parts):
                with self.subTest(module=dotted(parts), imports=name):
                    self.assertFalse(not_inward(module, name), 'an import goes to the same or a higher rank')

    def test_no_new_private_name_crosses_a_module(self):
        """A1: a private name of one module is used by another only as on 79872ae2."""
        self.assertEqual(sorted(found_private_names() - PRIVATE_NAMES), [],
                         'make the name public in its module instead')

    def test_no_new_effect_in_the_top_level_modules(self):
        """A3: no top-level module writes, deletes or spawns more than on 79872ae2; effects go to drivers."""
        for module, tree in top_level_trees().items():
            frozen = ENTRY_EFFECTS.get(module, {})
            for name, count in effects(tree).items():
                with self.subTest(module=module, call=name):
                    self.assertLessEqual(count, frozen.get(name, 0), 'put the effect in a granted driver')

    def test_no_new_standard_library_name_in_the_top_level_modules(self):
        """A3: a top-level module imports no standard-library name it did not import on 79872ae2."""
        for module, tree in top_level_trees().items():
            with self.subTest(module=module):
                self.assertEqual(sorted(stdlib_names(tree) - ENTRY_STDLIB.get(module, frozenset())), [])

    def test_no_new_driver_or_composition_reached_from_outside(self):
        """A4: pipeline/, hosted/, build_tests/ and tools/ reach drivers and the composition only as on
        79872ae2; a new reader goes through the composition the package gives it."""
        self.assertEqual(sorted(found_outside_drivers() - OUTSIDE_DRIVERS), [])

    def test_importing_every_pure_module_has_no_external_effect(self):
        """A6: the probe of test_domain_import.py over every module of catalog, lifecycle and adapters."""
        names = pure_module_names()
        self.assertGreater(len(names), 30)
        report, package_parent = probe(*names)
        self.assertTrue(report['origin'].startswith(package_parent), report['origin'])
        self.assertEqual(report['effects'], [])


class ScannerTests(unittest.TestCase):
    """The scanners on the forms a debt can take, so a ratchet that sees nothing is not mistaken for one
    that holds."""

    KNOWN = frozenset({f'{PACKAGE}.adapters.json_records', f'{PACKAGE}.drivers.s3', f'{PACKAGE}.drivers',
                       f'{PACKAGE}.composition', f'{PACKAGE}.lifecycle.model', PACKAGE})

    def refs(self, source, who=f'{PACKAGE}.lifecycle.model'):
        tree = ast.parse(source)
        return references(tree, set(absolute_imports(tree)), self.KNOWN), who

    def test_private_names_in_every_form(self):
        forms = (
            f'from {PACKAGE}.adapters.json_records import _dump',
            f'import {PACKAGE}.adapters.json_records as records\nrecords._dump',
            f'from {PACKAGE}.adapters import json_records\njson_records._dump',
            f'import {PACKAGE}.adapters.json_records\n{PACKAGE}.adapters.json_records._dump',
        )
        for source in forms:
            with self.subTest(source=source):
                refs, who = self.refs(source)
                self.assertEqual(private_names(who, refs), {(who, f'{PACKAGE}.adapters.json_records', '_dump')})
        for source in (f'from {PACKAGE}.adapters.json_records import dump', f'import {PACKAGE}.adapters.json_records',
                       'from json import _default_decoder'):
            with self.subTest(source=source):
                refs, who = self.refs(source)
                self.assertEqual(private_names(who, refs), set())

    def test_drivers_in_every_form(self):
        for source in (f'from {PACKAGE}.drivers import s3', f'from {PACKAGE} import drivers',
                       f'import {PACKAGE}\n{PACKAGE}.drivers.s3.S3Transport',
                       f'from {PACKAGE}.composition import compose'):
            with self.subTest(source=source):
                refs, _ = self.refs(source)
                self.assertTrue({module for module, _ in refs} & {f'{PACKAGE}.drivers.s3', f'{PACKAGE}.drivers',
                                                                  f'{PACKAGE}.composition'})

    def test_effects_in_every_form(self):
        cases = {
            "open(p, 'w')": "open('w')", "open(p, mode='a')": "open('a')", 'open(p, mode)': 'open(mode=?)',
            'os.remove(p)': 'os.remove', 'shutil.rmtree(p)': 'shutil.rmtree',
            'Path(p).write_text(t)': '.write_text()',
            'subprocess.run(c)': 'subprocess.run',
        }
        for source, expected in cases.items():
            with self.subTest(source=source):
                self.assertEqual(effects(ast.parse(source)), Counter({expected: 1}))
        for source in ('open(p)', "open(p, 'rb')", 'os.path.join(a, b)', 'text.replace(a, b)'):
            with self.subTest(source=source):
                self.assertEqual(effects(ast.parse(source)), Counter())

    def test_standard_library_names_in_every_form(self):
        self.assertEqual(stdlib_names(ast.parse(f'import os\nfrom os import remove\nfrom {PACKAGE} import cli')),
                         {'os', 'os.remove'})


class DebtRegisterTests(unittest.TestCase):
    """The frozen debt as a register, and the counter-proofs: a violation that is in neither part of the debt
    is not frozen, so the rule that compares the tree with the register fails on it."""

    def test_every_added_entry_names_its_integration_and_is_not_a_base_debt(self):
        base = {(who if who.endswith('.py') else f'{PACKAGE}.{who}', f'{PACKAGE}.{o}', name)
                for who, o, names in BASE_PRIVATE_NAMES for name in names.split()}
        for who, source, names, integration, role in ADDED_PRIVATE_NAMES:
            with self.subTest(who=who, owner=source):
                self.assertRegex(integration, r'^#\d+ \(')
                self.assertTrue(names.split() and role)
                self.assertFalse({(who if who.endswith('.py') else f'{PACKAGE}.{who}', f'{PACKAGE}.{source}', name)
                                  for name in names.split()} & base)
        base_pairs = {(path, f'{PACKAGE}.{module}') for path, modules_ in BASE_OUTSIDE_DRIVERS
                      for module in modules_.split()}
        for path, modules_, integration in ADDED_OUTSIDE_DRIVERS:
            with self.subTest(path=path):
                self.assertRegex(integration, r'^#\d+ \(')
                self.assertFalse({(path, f'{PACKAGE}.{module}') for module in modules_.split()} & base_pairs)
        self.assertEqual(len(MEASURED_ON), 40)

    def test_a_new_private_name_is_not_frozen(self):
        known = known_modules()
        for who, source in (('pipeline/scripts/new_reader.py', f'from {PACKAGE}.adapters.json_records import _fresh'),
                            ('pipeline/hom/runtime.py', f'from {PACKAGE}.composition import _fresh_private'),
                            ('pipeline/scripts/promote_hom.py', f'from {PACKAGE}.cli import _gates')):
            tree = ast.parse(source)
            found = private_names(who, references(tree, set(absolute_imports(tree)), known))
            with self.subTest(who=who):
                self.assertTrue(found)
                self.assertTrue(found - PRIVATE_NAMES)

    def test_a_new_driver_or_composition_pair_is_not_frozen(self):
        known = known_modules()
        for path, source in (('pipeline/scripts/new_reader.py', f'from {PACKAGE}.drivers import s3'),
                             ('pipeline/scripts/consumer_verify_dev.py', f'from {PACKAGE} import composition'),
                             ('build_tests/test_new_reader.py', f'import {PACKAGE}.drivers.ecr')):
            tree = ast.parse(source)
            pairs = {(path, module) for module, _ in references(tree, set(absolute_imports(tree)), known)}
            with self.subTest(path=path):
                self.assertTrue(pairs)
                self.assertTrue(pairs - OUTSIDE_DRIVERS)
        self.assertIn(('pipeline/scripts/consumer_verify_dev.py', f'{PACKAGE}.drivers.sts'), OUTSIDE_DRIVERS)

    def test_a_new_effect_or_standard_library_name_is_not_frozen(self):
        self.assertGreater(effects(ast.parse('os.remove(p)\nos.remove(q)\nopen(p, "w")'))['os.remove'],
                           ENTRY_EFFECTS['composition']['os.remove'])
        self.assertNotIn('os.remove', ENTRY_EFFECTS.get('cli', {}))
        self.assertTrue(stdlib_names(ast.parse('import socket\nfrom os import remove')) - ENTRY_STDLIB['cli'])

    def test_the_scanners_see_the_composition_and_the_test_code(self):
        known = known_modules()
        tree = ast.parse(f'from {PACKAGE} import composition\nfrom {PACKAGE}.drivers import s3')
        self.assertEqual({module for _, module in driver_pairs('pipeline/x.py', tree, known)},
                         {f'{PACKAGE}.composition', f'{PACKAGE}.drivers', f'{PACKAGE}.drivers.s3'})
        self.assertTrue(test_code('build_tests/test_x.py'))
        self.assertTrue(test_code('hosted/s3_conformance/tests/test_x.py'))
        self.assertFalse(test_code('pipeline/scripts/consumer_smoke_dev.py'))

    def test_a_lifecycle_import_to_the_same_or_a_higher_rank_is_not_inward(self):
        self.assertTrue(not_inward('rules', f'{PACKAGE}.lifecycle.ports'))
        self.assertTrue(not_inward('model', f'{PACKAGE}.lifecycle.usecases.Run'))
        self.assertTrue(not_inward('hom_retention', f'{PACKAGE}.lifecycle.new_unranked'))
        self.assertFalse(not_inward('hom_retention', f'{PACKAGE}.lifecycle.hom_promotion.require'))
        self.assertFalse(not_inward('usecases', f'{PACKAGE}.lifecycle.model.Gate'))

    def test_a_lifecycle_module_without_a_rank_is_not_declared(self):
        self.assertNotIn('new_policy', LIFECYCLE_RANKS)
        for module in ('approval_policy', 'hom_promotion', 'hom_retention'):
            self.assertIn(module, LIFECYCLE_RANKS)


if __name__ == '__main__':
    unittest.main()
