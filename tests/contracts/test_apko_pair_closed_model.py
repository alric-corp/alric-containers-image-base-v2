"""The apko pair of a route-active unit is a closed model (#218, corte 2c).

The mechanical update (D19) may rewrite the two apko definitions of a unit whose official route is in use
(``contract.route_active_units`` of ``pipeline/mechanical-update/D19.json``). The generator rewrites them, but the
file in the repository is also read by every human pull request, and nothing in the CI said what the file may contain.
Here each file of the pair must be, line for line, a closed model: blank lines and full-line comments are free, and
every other line is exactly one line of the model. So no new key can enter: a new ``environment`` variable, an
``entrypoint``, ``accounts``, ``repositories``, an extra package, another include, a second block, a tag, an anchor.

The model of the run variant is the runtime include, the package of the unit's route and the ``NODE_OPTIONS`` that
keeps the image's CA bundle; the -dev variant adds ``npm`` and ``busybox`` to the packages and nothing else.
"""
import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
POLICY = json.loads((ROOT / 'pipeline/mechanical-update/D19.json').read_text(encoding='utf-8'))
FRAMEWORKS = ROOT / 'pipeline' / 'frameworks'
FOREIGN = re.compile('[\r\x0b\x0c\x1c\x1d\x1e\x85  \t]')


def model(unit, dev):
    major = unit.removeprefix('nodejs')
    packages = [f'image-base-nodejs-{major}'] + (['npm', 'busybox'] if dev else [])
    return ['include: distroless/runtime.yaml', 'contents:', '  packages:', *[f'    - {p}' for p in packages],
            'environment:', '  NODE_OPTIONS: --use-openssl-ca']


def problems(text, unit, dev):
    """The reasons a definition is not the closed model of its variant; empty when it is."""
    if FOREIGN.search(text):
        return ['a line terminator or a tab that the model does not have']
    kept = [line for line in text.split('\n') if line.strip() and not line.lstrip().startswith('#')]
    wanted = model(unit, dev)
    if kept == wanted:
        return []
    out = []
    for line in kept:
        if line not in wanted:
            out.append(f'a line that is not in the model: {line!r}')
    for line in wanted:
        if line not in kept:
            out.append(f'a line of the model is missing: {line!r}')
    return out or ['the lines of the model are repeated or out of order']


class AttackTests(unittest.TestCase):
    def real(self, dev=False):
        return (FRAMEWORKS / ('nodejs22-dev.yaml' if dev else 'nodejs22.yaml')).read_text(encoding='utf-8')

    def test_the_real_files_are_the_model_and_comments_are_free(self):
        for dev in (False, True):
            self.assertEqual(problems(self.real(dev), 'nodejs22', dev), [])
        self.assertEqual(problems('# c\n' + self.real() + '\n   # another\n\n', 'nodejs22', False), [])

    def test_a_new_key_or_block_does_not_enter(self):
        base = self.real()
        for label, extra in (('environment variable', '  EXTRA: 1\n'), ('entrypoint', 'entrypoint:\n  command: /bin/sh\n'),
                             ('accounts', 'accounts:\n  users:\n    - username: x\n'), ('repositories', 'contents:\n  repositories:\n    - https://x\n'),
                             ('a package', '    - curl\n'), ('another include', 'include: other.yaml\n'), ('a tag', 'x: !!str y\n'),
                             ('an anchor', 'y: &a 1\n'), ('an alias', 'z: *a\n'), ('a second block', 'archs:\n  - amd64\n'),
                             ('a trailing comment', None), ('a tab', '\t# t\n'), ('a carriage return', '# c\r\n')):
            with self.subTest(case=label):
                text = base.replace('NODE_OPTIONS: --use-openssl-ca', 'NODE_OPTIONS: --use-openssl-ca # note') if extra is None else base + extra
                self.assertTrue(problems(text, 'nodejs22', False))

    def test_a_changed_value_or_a_missing_line_or_the_other_variant_is_refused(self):
        base = self.real()
        for old, new in (('--use-openssl-ca', '--use-bundled-ca'), ('image-base-nodejs-22', 'nodejs-22'), ('distroless/runtime.yaml', 'distroless/java.yaml'),
                         ('environment:\n', ''), ('  packages:\n', ''), ('    - image-base-nodejs-22\n', '    - image-base-nodejs-24\n')):
            with self.subTest(old=old):
                self.assertTrue(problems(base.replace(old, new, 1), 'nodejs22', False))
        self.assertTrue(problems(self.real(True), 'nodejs22', False))   # the dev file is not the run model
        self.assertTrue(problems(self.real(False), 'nodejs22', True))
        self.assertTrue(problems(base + 'contents:\n  packages:\n', 'nodejs22', False))  # repeated model lines


class RealPairTests(unittest.TestCase):
    def test_each_route_active_unit_has_its_pair_as_the_closed_model(self):
        units = POLICY['contract']['route_active_units']
        self.assertTrue(units)
        for unit in units:
            for dev in (False, True):
                path = FRAMEWORKS / (f'{unit}-dev.yaml' if dev else f'{unit}.yaml')
                with self.subTest(file=path.name):
                    self.assertEqual(problems(path.read_text(encoding='utf-8'), unit, dev), [])


if __name__ == '__main__':
    unittest.main()
