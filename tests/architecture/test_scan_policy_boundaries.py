"""The scan judge and the APK index stay pure (CL-14 §9.3, #111). Parsed, never imported.

``apk_index`` is a leaf: standard library only. ``scan_policy`` may import only ``apk_index``, the
verifier's data types and the domain model. Neither reads the clock, opens a file, runs a process
or reaches the network: the instant and the evidence come injected.
"""
import ast
from pathlib import Path
import unittest

ADAPTERS = Path(__file__).resolve().parents[2] / 'src' / 'distroless_factory' / 'adapters'
ALLOWED = {
    'apk_index.py': {'dataclasses', 'datetime', 're'},
    'scan_policy.py': {'collections.abc', 'dataclasses', 'datetime', 'enum', 're',
                       'distroless_factory.adapters.apk_index', 'distroless_factory.adapters.verifier',
                       'distroless_factory.adapters.verifier_report',
                       'distroless_factory.lifecycle.model'},
}
FORBIDDEN_CALLS = {'open', 'print', 'eval', 'exec', 'compile', '__import__', 'input'}
CLOCK_READS = {'now', 'utcnow', 'today', 'time', 'monotonic'}


def imports(tree):
    found = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            found.add(node.module)
    return found


class ScanPolicyBoundaryTests(unittest.TestCase):
    def test_each_module_imports_only_what_it_is_granted(self):
        for name, allowed in ALLOWED.items():
            with self.subTest(module=name):
                self.assertLessEqual(imports(ast.parse((ADAPTERS / name).read_text(encoding='utf-8'))), allowed)

    def test_no_clock_read_no_file_no_process(self):
        for name in ALLOWED:
            tree = ast.parse((ADAPTERS / name).read_text(encoding='utf-8'))
            calls = [node.func for node in ast.walk(tree) if isinstance(node, ast.Call)]
            builtins = {func.id for func in calls if isinstance(func, ast.Name)}   # re.compile is not compile()
            methods = {func.attr for func in calls if isinstance(func, ast.Attribute)}
            with self.subTest(module=name):
                self.assertFalse(builtins & FORBIDDEN_CALLS)
                self.assertFalse((builtins | methods) & CLOCK_READS)


if __name__ == '__main__':
    unittest.main()
