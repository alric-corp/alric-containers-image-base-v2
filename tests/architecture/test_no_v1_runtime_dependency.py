"""No V1 runtime dependency (KI-22 / #37, criterion 1: "nenhum import runtime da V1").

The V1 repositories (``alric-containers-image-base``, ``alric-containers-reusable-workflows``) are
provenance only. This test reads the V2 tree as text and syntax trees (nothing is imported, run or
fetched) and fails on:

- ``import``: an import of the V1 packages (``scripts``, ``scripts.pipeline.*``) or of a module named
  after a V1 repository;
- ``dynamic-import``: ``importlib.import_module``, ``__import__``, ``runpy`` or
  ``spec_from_file_location`` with a V1 module or path;
- ``process``: a process launch (``subprocess``, ``os.system``, ``os.popen``, ``os.exec*``,
  ``os.spawn*``) whose arguments carry a V1 repository, commit or path (for example ``git show 87e59b4:x``);
- ``path``: a path, file read, ``sys.path`` entry or ``/`` join built from a V1 repository, commit or path;
- ``include``: an ``include:`` of a build definition that leaves ``pipeline/``;
- ``literal``: any other string literal or non-comment line (workflow, requirements, TOML) that names a
  V1 repository or commit. Only this class has an allowlist, ``HISTORICAL_REFERENCES``: each entry is a
  file whose literal is provenance or a recorded identity, with the reason. A stale entry fails too.

A mention in a comment, a docstring, Markdown or a recorded JSON fixture is text, not a dependency, and is
out of scope. Reference in prose is classified in the delivery report, not here.

shortcut: purely lexical (no data flow); upgrade to an audit-hook probe if a runtime loader of V1 data
appears. Known lexical false negatives, each registered by the R124 review (P3-1) and none present in the tree:
a bare module (``import_module('scripts')``, ``__import__('scripts')``); parts given separately
(``Path('..') / 'scripts' / 'pipeline'``, ``os.path.join('scripts', 'pipeline')``); a name split by
concatenation or an f-string; upper case (``ALRIC-CONTAINERS-IMAGE-BASE``); ``importlib.util.find_spec``;
``getattr(importlib, 'import_module')``; ``include:`` quoted, indented or in a list; a relative import
(harmless: it stays inside the V2 tree); the V1 repositories ``alric-containers-docs-external`` and
``alric-containers-troubleshooting``, which are not in V1_REPOSITORY. The synthetic tests are not mutated
by the tree mutants (see the report); one scanner-class mutant is run apart.
"""
import ast
import functools
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[2]
SELF = 'tests/architecture/test_no_v1_runtime_dependency.py'
PY_ROOTS = ('src', 'pipeline', 'hosted', 'tests', 'build_tests', 'tools', 'infra')
TEXT_SUFFIXES = frozenset({'.yml', '.yaml', '.sh', '.toml', '.txt', '.json', '.cfg', '.tf', '.hcl'})
TEXT_ROOTS = ('.github/workflows', 'pipeline', 'infra')
TEXT_FILES = ('pyproject.toml', 'setup.py')
SKIP_PARTS = frozenset({'__pycache__', 'd46-sources'})   # d46-sources: recorded third-party CVE records

V1_REPOSITORY = re.compile(r'alric[-_]containers[-_](?:image[-_]base(?![-_]v2)|reusable[-_]workflows)')
V1_COMMIT = re.compile(r'\b(?:87e59b4|922b20e)')
V1_PATH = re.compile(r'(?:^|[\s/\\])scripts[/\\]pipeline(?:[/\\]|$)')
V1_MODULE = re.compile(r'^scripts(?:\.pipeline)?(?:\.|$)')   # an import of the V1 package
V1_DOTTED = re.compile(r'^scripts\.pipeline(?:\.|$)')      # the same, as a string given to a loader

PROCESS_CALLS = re.compile(r'^(?:subprocess\.\w+|os\.(?:system|popen|exec\w*|spawn\w*|posix_spawn\w*)|'
                           r'Popen|check_output|check_call|run)$')
DYNAMIC_CALLS = frozenset({'import_module', '__import__', 'run_module', 'run_path', 'spec_from_file_location',
                           'load_source'})
PATH_CALLS = frozenset({'open', 'Path', 'PurePath', 'PosixPath', 'join', 'joinpath', 'read_text', 'read_bytes',
                        'listdir', 'scandir', 'walk', 'glob', 'rglob', 'iterdir', 'copy', 'copytree', 'copyfile',
                        'insert', 'append', 'chdir', 'with_name', 'resolve', 'exists', 'is_file', 'is_dir'})

# Historical references that are string literals or non-comment lines, by file, with the reason.
# Provenance and recorded V1 identities only; none of these is read, imported or executed.
HISTORICAL_REFERENCES = {
    'tests/contracts/test_fixture_integrity.py':
        'provenance: the V1 commit the recorded fixtures were taken from',
    'tests/contracts/test_scenario_catalog.py':
        'provenance: the recorded scenario sources end in @87e59b4',
    'tests/unit/lifecycle/test_identity.py':
        'recorded V1 producer identity used as a test value of ProducerIdentity',
    'tests/unit/lifecycle/test_model.py':
        'recorded V1 producer identity used as a test value of ProducerIdentity',
    'tests/unit/catalog/test_infra_parity.py':
        'deny-list de identificadores V1 que a infra não pode conter (V1_IDENTIFIERS), não é dependência',
    'tools/aws_dev_inventory/__init__.py':
        'nome do bucket V1 sondado só para provar ausência (HeadBucket somente leitura)',
}


def _constants(node):
    """The str constants of a subtree (f-string text parts included)."""
    return [child.value for child in ast.walk(node) if isinstance(child, ast.Constant) and isinstance(child.value, str)]


def _dotted(func):
    parts = []
    while isinstance(func, ast.Attribute):
        parts.append(func.attr)
        func = func.value
    if isinstance(func, ast.Name):
        parts.append(func.id)
    return '.'.join(reversed(parts))


def _is_v1_token(text):
    return bool(V1_REPOSITORY.search(text) or V1_COMMIT.search(text) or V1_PATH.search(text))


def _docstrings(tree):
    found = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)) and node.body:
            first = node.body[0]
            if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant) \
                    and isinstance(first.value.value, str):
                found.add(id(first.value))
    return found


def scan_python(source, name='<memory>'):
    """The findings ``(name, line, kind, detail)`` of one Python source."""
    tree = ast.parse(source)
    findings, flagged = [], set()
    docstrings = _docstrings(tree)

    def add(node, kind, detail):
        findings.append((name, node.lineno, kind, detail))
        flagged.update(id(child) for child in ast.walk(node))

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if V1_MODULE.match(alias.name) or V1_REPOSITORY.search(alias.name):
                    add(node, 'import', alias.name)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            if V1_MODULE.match(node.module) or V1_REPOSITORY.search(node.module):
                add(node, 'import', node.module)
        elif isinstance(node, ast.Call):
            dotted = _dotted(node.func)
            last = dotted.rsplit('.', 1)[-1]
            tokens = [text for text in _constants(node) if _is_v1_token(text) or V1_DOTTED.match(text)]
            if not tokens:
                continue
            if last in DYNAMIC_CALLS:
                add(node, 'dynamic-import', tokens[0])
            elif PROCESS_CALLS.match(dotted):
                add(node, 'process', tokens[0])
            elif last in PATH_CALLS:
                add(node, 'path', tokens[0])
        elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
            tokens = [text for text in _constants(node) if _is_v1_token(text)]
            if tokens:
                add(node, 'path', tokens[0])
    for node in ast.walk(tree):
        if id(node) in flagged or id(node) in docstrings:
            continue
        if isinstance(node, ast.Constant) and isinstance(node.value, str) \
                and (V1_REPOSITORY.search(node.value) or V1_COMMIT.search(node.value)
                     or V1_PATH.search(node.value) or V1_DOTTED.match(node.value)):
            findings.append((name, node.lineno, 'literal', node.value[:60]))
    return findings


def scan_text(text, name='<memory>'):
    """The findings of a non-Python file: V1 names on non-comment lines, and ``include:`` that leave ``pipeline/``."""
    findings = []
    for number, line in enumerate(text.splitlines(), 1):
        code = line.split(' #', 1)[0]
        if code.lstrip().startswith('#'):
            continue
        if V1_REPOSITORY.search(code) or V1_COMMIT.search(code) or V1_PATH.search(code):
            findings.append((name, number, 'literal', code.strip()[:60]))
        match = re.match(r'^include:\s*(\S+)', code)
        if match:
            target = match.group(1)
            if target.startswith(('/', '~')) or '..' in Path(target).parts or '://' in target:
                findings.append((name, number, 'include', target))
    return findings


def python_files():
    for top in PY_ROOTS:
        for path in sorted((ROOT / top).rglob('*.py')):
            if not SKIP_PARTS.intersection(path.parts):
                yield path
    for name in TEXT_FILES:
        if name.endswith('.py'):
            yield ROOT / name


def text_files():
    for top in TEXT_ROOTS:
        for path in sorted((ROOT / top).rglob('*')):
            if path.is_file() and path.suffix in TEXT_SUFFIXES and not SKIP_PARTS.intersection(path.parts):
                yield path
    for name in TEXT_FILES:
        if not name.endswith('.py'):
            yield ROOT / name


@functools.lru_cache(maxsize=1)
def scan_tree():
    findings = []
    for path in python_files():
        rel = path.relative_to(ROOT).as_posix()
        if rel != SELF:
            findings += scan_python(path.read_text(encoding='utf-8'), rel)
    for path in text_files():
        findings += scan_text(path.read_text(encoding='utf-8'), path.relative_to(ROOT).as_posix())
    return tuple(findings)


class ScannerTests(unittest.TestCase):
    """Each kind is detected on a synthetic source, and a V2 look-alike is not."""

    def kinds(self, source):
        return sorted({kind for _, _, kind, _ in scan_python(source)})

    def test_forbidden_imports(self):
        for source in ('import scripts', 'import scripts.pipeline.artifacts.oci_artifact',
                       'from scripts.pipeline.governance import wolfi_trust', 'from scripts import pipeline',
                       'import alric_containers_image_base', 'from alric_containers_reusable_workflows import x'):
            with self.subTest(source=source):
                self.assertEqual(self.kinds(source), ['import'])

    def test_dynamic_imports(self):
        for source in ("import importlib\nimportlib.import_module('scripts.pipeline.catalog')",
                       "__import__('scripts.pipeline.release')",
                       "import runpy\nrunpy.run_path('../alric-containers-image-base/scripts/x.py')",
                       "import importlib.util\nimportlib.util.spec_from_file_location('m', 'scripts/pipeline/x.py')"):
            with self.subTest(source=source):
                self.assertEqual(self.kinds(source), ['dynamic-import'])

    def test_processes(self):
        for source in ("import subprocess\nsubprocess.run(['git', 'show', '87e59b4:frameworks/go1-26.yaml'])",
                       "import subprocess\nsubprocess.check_output(['git', '-C', 'alric-containers-image-base', 'log'])",
                       "import os\nos.system('python scripts/pipeline/x.py')",
                       "import os\nos.popen(f'cat ../alric-containers-reusable-workflows/{name}')"):
            with self.subTest(source=source):
                self.assertEqual(self.kinds(source), ['process'])

    def test_paths_and_reads(self):
        for source in ("open('../alric-containers-image-base/frameworks/go1-26.yaml')",
                       "from pathlib import Path\nPath('..') / 'alric-containers-image-base' / 'x'",
                       "from pathlib import Path\nPath('x').read_text() if Path('scripts/pipeline/y.py') else 0",
                       "import sys\nsys.path.insert(0, '../alric-containers-image-base')",
                       "import os\nos.path.join(root, 'alric-containers-reusable-workflows', 'a')"):
            with self.subTest(source=source):
                self.assertEqual(self.kinds(source), ['path'])

    def test_a_loose_v1_path_or_module_literal_is_a_finding(self):
        for source in ("_P = 'scripts/pipeline/catalog.py'\nopen(_P)",
                       "import importlib\n_M = 'scripts.pipeline.catalog'\nimportlib.import_module(_M)"):
            with self.subTest(source=source):
                self.assertEqual(self.kinds(source), ['literal'])

    def test_a_literal_is_allowlistable_only_as_literal(self):
        self.assertEqual(self.kinds("ID = 'alric-corp/alric-containers-image-base'"), ['literal'])
        self.assertEqual(self.kinds("SHA = '87e59b4f2b5a5a55fa3d23da1cfcd76ab516ee0f'"), ['literal'])

    def test_v2_names_comments_and_docstrings_are_not_findings(self):
        source = ('"""Taken from alric-containers-image-base at 87e59b4."""\n'
                  '# alric-containers-image-base and scripts/pipeline/x.py are only provenance\n'
                  "REPOSITORY = 'alric-corp/alric-containers-image-base-v2'\n"
                  "import subprocess\nsubprocess.run(['git', 'show', 'HEAD:pipeline/frameworks/go1-26.yaml'])\n"
                  "from pathlib import Path\nPath('pipeline/scripts/oci_artifact.py').read_text()\n"
                  'def f():\n    """alric-containers-reusable-workflows"""\n')
        self.assertEqual(scan_python(source), [])

    def test_text_findings(self):
        self.assertEqual(scan_text('    uses: alric-corp/alric-containers-reusable-workflows/.github/workflows/x.yml@v1'
                                   )[0][2], 'literal')
        self.assertEqual(scan_text('      - run: git clone https://github.com/alric-corp/alric-containers-image-base')[0][2],
                         'literal')
        self.assertEqual({kind for _, _, kind, _ in scan_text('include: ../../alric-containers-image-base/x.yaml')},
                         {'literal', 'include'})
        self.assertIn('include', {kind for _, _, kind, _ in scan_text('include: ../x/runtime.yaml')})
        self.assertIn('include', {kind for _, _, kind, _ in scan_text('include: /etc/runtime.yaml')})
        self.assertEqual(scan_text('# uses: alric-corp/alric-containers-reusable-workflows\n'
                                   'include: distroless/runtime.yaml\n'
                                   '  repository: alric-corp/alric-containers-image-base-v2  # V2\n'
                                   '  step: x # alric-containers-image-base\n'), [])


class TreeTests(unittest.TestCase):
    def test_the_tree_has_no_forbidden_v1_dependency(self):
        findings = [item for item in scan_tree() if item[2] != 'literal']
        self.assertEqual(findings, [], 'V1 runtime dependency (import, process, path or include)')

    def test_every_v1_literal_is_an_allowlisted_historical_reference(self):
        unlisted = [item for item in scan_tree() if item[2] == 'literal' and item[0] not in HISTORICAL_REFERENCES]
        self.assertEqual(unlisted, [], 'V1 name outside HISTORICAL_REFERENCES; add it only with a reason')

    def test_the_allowlist_has_no_stale_entry(self):
        seen = {item[0] for item in scan_tree() if item[2] == 'literal'}
        for path, reason in HISTORICAL_REFERENCES.items():
            with self.subTest(path=path):
                self.assertTrue((ROOT / path).is_file(), path)
                self.assertTrue(reason)
                self.assertIn(path, seen, 'no V1 literal left in the file: remove the entry')

    def test_the_scan_reads_the_expected_trees(self):
        names = {path.relative_to(ROOT).as_posix() for path in python_files()}
        for expected in ('src/distroless_factory/cli.py', 'pipeline/scripts/scan_counts.py',
                         'hosted/s3_conformance/runner.py', 'build_tests/test_scan_counts.py', 'setup.py'):
            self.assertIn(expected, names)
        self.assertTrue(any(name.startswith('tests/unit/') for name in names))
        self.assertIn('tools/aws_dev_inventory/__init__.py', names)
        self.assertTrue(any(name.startswith('infra/') for name in names))
        texts = {path.relative_to(ROOT).as_posix() for path in text_files()}
        self.assertIn('.github/workflows/ci.yml', texts)
        self.assertIn('pipeline/frameworks/go1-26.yaml', texts)
        self.assertIn('pyproject.toml', texts)
        self.assertTrue(any(name.startswith('infra/') and name.endswith('.tf') for name in texts))


if __name__ == '__main__':
    unittest.main()
