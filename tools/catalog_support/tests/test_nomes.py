"""The state names collide with no name of the model, the docs, the verifier, the review
protocol, the KI-12 D-2 candidates or the V1; and the README documents every name."""
import ast
import os
import re
import unittest

from tools.catalog_support import schema as s

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
README = os.path.join(ROOT, 'tools', 'catalog_support', 'README.md')

# Names that live outside this repository's base, each with its source.
OUTSIDE = {
    # CL-16 review verdicts: RESULTS in tools/projects_sync/markers.py at a84519d.
    'PASS', 'BLOCKED',
    # CL-14 increment 1 (not in the base): gates, statuses and errors of the verifier.
    'PASSED', 'FAILED', 'MISSING_FILE', 'QUARANTINED', 'TRUST', 'SCAN', 'INDETERMINATE', 'ACCESSDENIED',
    # KI-12 PR-03 and PR-04: candidates of the D-2 decision, which this slice does not take.
    'FIX_AVAILABLE_UPSTREAM', 'FIX_AVAILABLE_VENDOR', 'FIX_NOT_KNOWN', 'FIX_STATUS_UNCERTAIN',
    'NOT_AFFECTED_VERIFIED', 'LIBERADA', 'LIBERADA_COM_EXCECAO', 'RETIDA', 'RECUSADA',
    # V1 catalog support (historical reference only, nothing copied).
    'SUPPORTED', 'UPSTREAM_EOL', 'AWAITING_OWNER_APPROVAL',
}


def model_values():
    """Every member name and string value of every Enum under src/, read as syntax (no import)."""
    values = set()
    for folder, _, files in os.walk(os.path.join(ROOT, 'src')):
        for name in files:
            if not name.endswith('.py'):
                continue
            with open(os.path.join(folder, name), encoding='utf-8') as handle:
                tree = ast.parse(handle.read())
            for node in ast.walk(tree):
                if not isinstance(node, ast.ClassDef):
                    continue
                bases = {getattr(b, 'id', getattr(b, 'attr', '')) for b in node.bases}
                if not bases & {'Enum', 'StrEnum', 'IntEnum'}:
                    continue
                for item in node.body:
                    if isinstance(item, ast.Assign):
                        values.update(t.id for t in item.targets if isinstance(t, ast.Name))
                        if isinstance(item.value, ast.Constant) and isinstance(item.value.value, str):
                            values.add(item.value.value.upper())
    return values


def documented_tokens():
    """Upper-case names in backticks in docs/ and the root README.md."""
    tokens = set()
    paths = [os.path.join(ROOT, 'README.md')]
    for folder, _, files in os.walk(os.path.join(ROOT, 'docs')):
        paths += [os.path.join(folder, n) for n in files if n.endswith('.md')]
    for path in paths:
        with open(path, encoding='utf-8') as handle:
            tokens.update(re.findall(r'`([A-ZÀ-Ý][A-ZÀ-Ý_]{2,})`', handle.read()))
    return tokens


class NamesTest(unittest.TestCase):
    def test_the_model_is_found(self):
        self.assertIn('BLOCKED', model_values())
        self.assertIn('QUARANTINED', model_values())
        self.assertIn('PASSED', model_values())

    def test_no_state_collides(self):
        sources = {'modelo': model_values(), 'documentos': documented_tokens(), 'fora da base': OUTSIDE}
        for state in s.ALL_STATES:
            for label, names in sources.items():
                with self.subTest(state=state, source=label):
                    self.assertNotIn(state, names)

    def test_the_states_are_distinct_ascii_names(self):
        self.assertEqual(len(s.ALL_STATES), 10)
        for state in s.ALL_STATES:
            self.assertRegex(state, r'\A[A-Z]+(_[A-Z]+)*\Z')

    def test_the_readme_documents_every_name(self):
        with open(README, encoding='utf-8') as handle:
            text = handle.read()
        names = (list(s.ALL_STATES) + list(s.CHANNELS) + list(s.KINDS) + list(s.FAILURES) + list(s.ARCHITECTURES)
                 + [k.positive for k in s.KINDS.values()] + [k.negative for k in s.KINDS.values()]
                 + sorted(s.TOP_FIELDS | s.UNIT_FIELDS | s.REVIEW_FIELDS | s.DECISION_FIELDS | s.EVIDENCE_BASE)
                 + ['repository', 'package', 'version', 'declared_end', 'references', 'architectures'])
        for name in names:
            with self.subTest(name=name):
                self.assertIn(f'`{name}`', text)


if __name__ == '__main__':
    unittest.main()
