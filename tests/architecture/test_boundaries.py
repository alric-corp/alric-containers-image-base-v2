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
    'adapters': (frozenset({'lifecycle'}), frozenset({'datetime', 'json'})),
    'catalog': (frozenset(), frozenset()),
    'lifecycle': (frozenset({'catalog'}), frozenset({'datetime'})),
}
# Clock reads; time reaches the domain only as a value or through the Clock port.
CLOCK_READS = frozenset({'now', 'utcnow', 'today'})
# Top-level modules outside any capability; only these may touch the process.
ENTRYPOINTS = frozenset({'__init__', '__main__', 'cli'})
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
                    self.assertIn(parts[0], PURE_CAPABILITIES,
                                  'declare the capability and its boundary in this test first')

    def test_runtime_imports_only_the_standard_library_and_this_package(self):
        for path, parts in modules():
            for name in imported_names(path, parts):
                with self.subTest(module=dotted(parts), imports=name):
                    top = name.split('.')[0]
                    self.assertTrue(top == PACKAGE or top in sys.stdlib_module_names,
                                    'runtime dependencies are declared empty in pyproject.toml')

    def test_pure_capabilities_import_only_pure_modules(self):
        for path, parts in modules():
            if len(parts) == 1:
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

    def test_pure_capabilities_call_no_process_builtins(self):
        for path, parts in modules():
            if len(parts) > 1:
                with self.subTest(module=dotted(parts)):
                    self.assertFalse(called_builtins(path) & FORBIDDEN_BUILTINS)

    def test_pure_capabilities_never_read_the_clock(self):
        for path, parts in modules():
            if len(parts) > 1:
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

    def test_only_the_module_entrypoint_imports_the_command_line(self):
        for path, parts in modules():
            if parts == ('__main__',):
                continue
            for name in imported_names(path, parts):
                with self.subTest(module=dotted(parts), imports=name):
                    self.assertFalse(name == f'{PACKAGE}.cli' or name.startswith(f'{PACKAGE}.cli.'))


if __name__ == '__main__':
    unittest.main()
