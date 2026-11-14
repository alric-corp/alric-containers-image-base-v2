"""Architecture boundaries of the package, checked on the source tree.

Modules are parsed, never imported. A new capability, or a new standard-library
module for a pure capability, needs an explicit entry here, reviewed by the
integrator (docs/engineering/acordo-de-trabalho.md).
"""
import ast
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / 'src' / 'distroless_factory'
PACKAGE = 'distroless_factory'

# Standard-library modules every pure capability may import: no I/O, processes,
# environment, clock or network.
PURE_STDLIB = frozenset({
    'collections', 'dataclasses', 'enum', 'functools', 'itertools', 're', 'typing',
})
# Each pure capability: (other capabilities it may import, extra pure stdlib modules).
PURE_CAPABILITIES = {
    'adapters': (frozenset({'lifecycle'}), frozenset({'datetime', 'hashlib', 'json'})),
    'catalog': (frozenset(), frozenset()),
    'lifecycle': (frozenset({'catalog'}), frozenset({'datetime'})),
}
# Non-pure capabilities: the concrete I/O behind the adapters' transports and the Clock
# port (D-A10; CL-08, CL-09, CL-11, CL-13). Each: the capabilities it may import. Its
# modules import PURE_STDLIB and only what DRIVER_MODULES grants each one.
DRIVER_CAPABILITIES = {
    'drivers': frozenset({'adapters', 'lifecycle'}),
}
# Grants per driver module: (standard-library modules by exact dotted name, third-party
# top-level packages, all from the optional extra ``aws``). A module without an entry
# gets neither. Each new grant is an integrator change; none widens another module's.
DRIVER_MODULES = {
    'distroless_factory.drivers.s3': (                      # CL-11, S3 transport
        frozenset({'base64', 'hashlib', 'threading', 'urllib.parse'}),
        frozenset({'boto3', 'botocore', 'urllib3'})),
    'distroless_factory.drivers.s3_configuration': (        # CL-09, bucket gate reads
        frozenset({'threading'}), frozenset({'boto3', 'botocore', 'urllib3'})),
    'distroless_factory.drivers.sts': (                     # CL-09, identity preflight
        frozenset(), frozenset({'boto3', 'botocore', 'urllib3'})),
    'distroless_factory.drivers.ecr': (                     # CL-13, ECR transport
        frozenset({'json'}), frozenset({'boto3', 'botocore', 'urllib3'})),
    'distroless_factory.drivers.policy_files': (            # CL-08, policy file reader
        frozenset({'hashlib', 'os', 'pathlib', 'stat'}), frozenset()),
    'distroless_factory.drivers.clock': (                   # CL-08, system clock
        frozenset({'datetime'}), frozenset()),
    'distroless_factory.drivers.verifier_tools': (          # CL-14, pinned tool processes (KI-20)
        frozenset({'os', 'pathlib', 'subprocess', 'tempfile'}), frozenset()),
    'distroless_factory.drivers.github_health_delivery': (  # KI-34, GitHub read-side driver
        frozenset({'datetime', 'hashlib', 'json', 'urllib.parse'}), frozenset()),
}
# Clock reads; time reaches the domain only as a value or through the Clock port.
CLOCK_READS = frozenset({'now', 'utcnow', 'today'})
# The only module that may read the clock: the system clock behind the Clock port.
CLOCK_READERS = frozenset({'distroless_factory.drivers.clock'})
# Top-level modules outside any capability; only these may touch the process.
# ``composition`` is the composition root (CL-09); only ``cli`` imports it.
ENTRYPOINTS = frozenset({'__init__', '__main__', '_build_info', 'cli', 'composition'})
FORBIDDEN_BUILTINS = frozenset({
    'open', 'print', 'input', 'exec', 'eval', 'compile', '__import__', 'breakpoint',
})


def modules():
    """(path, parts) of every module, parts relative to the package root."""
    for path in sorted(SOURCE.rglob('*.py')):
        yield path, path.relative_to(SOURCE).with_suffix('').parts


def dotted(parts):
    names = parts[:-1] if parts[-1] == '__init__' else parts
    return '.'.join((PACKAGE, *names))


def driver_module(parts):
    """A module of a capability with concrete I/O (D-A10)."""
    return len(parts) > 1 and parts[0] in DRIVER_CAPABILITIES


def imported_names(path, parts):
    """Absolute names one module imports, with relative imports resolved."""
    module = dotted(parts)
    package = module if parts[-1] == '__init__' else module.rpartition('.')[0]
    for node in ast.walk(ast.parse(path.read_text(), filename=str(path))):
        if isinstance(node, ast.Import):
            yield from (alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                base = '.'.join(package.split('.')[:len(package.split('.')) - node.level + 1])
                target = f'{base}.{node.module}' if node.module else base
            else:
                target = node.module
            yield target
            if target.split('.')[0] == PACKAGE:
                yield from (f'{target}.{alias.name}' for alias in node.names)


def called_builtins(path):
    tree = ast.parse(path.read_text(), filename=str(path))
    return {node.func.id for node in ast.walk(tree)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)}


def clock_reads(path):
    """Calls such as ``datetime.now()``, however the datetime names were imported."""
    tree = ast.parse(path.read_text(), filename=str(path))
    names = {'datetime', 'date'}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names |= {alias.asname or alias.name for alias in node.names if alias.name == 'datetime'}
        elif isinstance(node, ast.ImportFrom) and node.module == 'datetime':
            names |= {alias.asname or alias.name for alias in node.names}
    found = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
                and node.func.attr in CLOCK_READS:
            root = node.func.value
            while isinstance(root, ast.Attribute):
                root = root.value
            if isinstance(root, ast.Name) and root.id in names:
                found.append(ast.unparse(node.func))
    return found


class BoundaryTests(unittest.TestCase):
    def test_source_tree_is_present(self):
        self.assertTrue((SOURCE / 'catalog' / 'model.py').is_file(), SOURCE)

    def test_every_module_belongs_to_a_declared_layer(self):
        for path, parts in modules():
            with self.subTest(module=dotted(parts)):
                if len(parts) == 1:
                    self.assertIn(parts[0], ENTRYPOINTS)
                else:
                    self.assertIn(parts[0], PURE_CAPABILITIES.keys() | DRIVER_CAPABILITIES.keys(),
                                  'declare the capability and its boundary in this test first')

    def test_runtime_imports_only_the_standard_library_and_this_package(self):
        # Third-party packages enter only through a driver module granted them; they come
        # from the optional extra ``aws`` in pyproject.toml (CL-11).
        for path, parts in modules():
            granted = DRIVER_MODULES.get(dotted(parts), (frozenset(), frozenset()))[1] \
                if driver_module(parts) else frozenset()
            for name in imported_names(path, parts):
                with self.subTest(module=dotted(parts), imports=name):
                    top = name.split('.')[0]
                    self.assertTrue(top == PACKAGE or top in sys.stdlib_module_names or top in granted,
                                    'the core has no runtime dependency; only a granted driver uses the aws extra')

    def test_pure_capabilities_import_only_pure_modules(self):
        for path, parts in modules():
            if len(parts) == 1 or driver_module(parts):
                continue
            capability = parts[0]
            others, extra = PURE_CAPABILITIES.get(capability, (frozenset(), frozenset()))
            for name in imported_names(path, parts):
                with self.subTest(module=dotted(parts), imports=name):
                    segments = name.split('.')
                    if segments[0] == PACKAGE:
                        self.assertGreater(len(segments), 1, 'import a capability, not the package root')
                        self.assertIn(segments[1], {capability} | others)
                    else:
                        self.assertIn(segments[0], PURE_STDLIB | extra)

    def test_driver_modules_import_only_what_they_are_granted(self):
        # A driver uses the capabilities whose transports or ports it implements, PURE_STDLIB
        # and its own grants; never catalog, the command line, the composition root or tests.
        for path, parts in modules():
            if not driver_module(parts):
                continue
            capability = parts[0]
            stdlib, third_party = DRIVER_MODULES.get(dotted(parts), (frozenset(), frozenset()))
            for name in imported_names(path, parts):
                with self.subTest(module=dotted(parts), imports=name):
                    segments = name.split('.')
                    if segments[0] == PACKAGE:
                        self.assertGreater(len(segments), 1, 'import a capability, not the package root')
                        self.assertIn(segments[1], {capability} | DRIVER_CAPABILITIES[capability])
                    elif segments[0] not in third_party:
                        self.assertTrue(segments[0] in PURE_STDLIB or name in stdlib,
                                        'grant the standard-library module to this driver module first')

    def test_driver_grants_name_driver_modules(self):
        for name in DRIVER_MODULES.keys() | CLOCK_READERS:
            with self.subTest(module=name):
                segments = name.split('.')
                self.assertEqual(segments[0], PACKAGE)
                self.assertGreater(len(segments), 2)
                self.assertIn(segments[1], DRIVER_CAPABILITIES)

    def test_only_the_composition_root_and_the_drivers_import_the_drivers(self):
        # D-A10 and CL-09: pure capabilities and the command line reach boto3 only through
        # the composition root, which imports the drivers lazily inside compose.
        for path, parts in modules():
            if parts == ('composition',) or driver_module(parts):
                continue
            for name in imported_names(path, parts):
                with self.subTest(module=dotted(parts), imports=name):
                    segments = name.split('.')
                    self.assertFalse(segments[0] == PACKAGE and len(segments) > 1
                                     and segments[1] in DRIVER_CAPABILITIES)

    def test_capabilities_call_no_process_builtins(self):
        # Every capability module, driver modules included: the file reader of CL-08 uses
        # os.open, never the open builtin.
        for path, parts in modules():
            if len(parts) > 1:
                with self.subTest(module=dotted(parts)):
                    self.assertFalse(called_builtins(path) & FORBIDDEN_BUILTINS)

    def test_only_the_system_clock_reads_the_clock(self):
        for path, parts in modules():
            if len(parts) > 1 and dotted(parts) not in CLOCK_READERS:
                with self.subTest(module=dotted(parts)):
                    self.assertEqual(clock_reads(path), [])

    def test_lifecycle_rules_never_reach_the_ports(self):
        # Rules take values already read and return decisions; use cases call ports.
        ports = f'{PACKAGE}.lifecycle.ports'
        for path, parts in modules():
            if parts[:2] == ('lifecycle', 'rules'):
                for name in imported_names(path, parts):
                    with self.subTest(module=dotted(parts), imports=name):
                        self.assertFalse(name == ports or name.startswith(ports + '.'))

    def test_lifecycle_rules_never_import_the_use_cases(self):
        # The use cases orchestrate the rules; the rules never depend on them (CL-05A §9).
        usecases = f'{PACKAGE}.lifecycle.usecases'
        for path, parts in modules():
            if parts[:2] == ('lifecycle', 'rules'):
                for name in imported_names(path, parts):
                    with self.subTest(module=dotted(parts), imports=name):
                        self.assertFalse(name == usecases or name.startswith(usecases + '.'))

    def test_only_the_command_line_imports_the_composition_root(self):
        for path, parts in modules():
            if parts == ('cli',):
                continue
            for name in imported_names(path, parts):
                with self.subTest(module=dotted(parts), imports=name):
                    self.assertFalse(name == f'{PACKAGE}.composition'
                                     or name.startswith(f'{PACKAGE}.composition.'))

    def test_only_the_module_entrypoint_imports_the_command_line(self):
        for path, parts in modules():
            if parts == ('__main__',):
                continue
            for name in imported_names(path, parts):
                with self.subTest(module=dotted(parts), imports=name):
                    self.assertFalse(name == f'{PACKAGE}.cli' or name.startswith(f'{PACKAGE}.cli.'))


if __name__ == '__main__':
    unittest.main()
