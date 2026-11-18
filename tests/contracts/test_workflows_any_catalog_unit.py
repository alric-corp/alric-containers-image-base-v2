"""The four DEV workflows of the chain accept any unit of the catalog and write none (KI-21, #123).

build-scan-publish-dev, sign-dev, release-register-dev and approve-dev take the unit, or the member
digests, from the dispatch and ask the installed CLI for the members through
pipeline/scripts/catalog_unit.py. These checks derive every name from ``canonical_units()`` and
``catalog_artifacts()``, with no number of units or members written, and confirm that:

- no workflow of the four has a unit or an image of the catalog in any line, and promote-dev has
  none in a line of code;
- the dispatch inputs are the ones of the design, and reach a shell only through ``env:``;
- the CLI is installed and the unit resolved before the first step that builds, requests a token
  or reaches AWS;
- the steps that resolve the unit, run here with bash against the real CLI, give the members of
  every unit of the catalog and stop on a dispatch that is not exactly one unit;
- the same steps, over a stand-in CLI held to the real one, take a unit of one member and a unit
  of three: the catalog decides the number of members, and no step assumes it;
- the steps that check the dispatch inputs, the step that keeps the digests the register job
  confirmed and the step that calls ``approve``, run with bash, pass a well-formed dispatch of any
  unit and stop on the rest; the call of ``approve`` is then given to the real CLI.

No workflow runs here: setup-python, the install of the CLI on the runner, the effective
permissions and AWS stay unproven. No network, no AWS. Standard library only.
"""
from contextlib import redirect_stderr, redirect_stdout
import inspect
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

from distroless_factory.catalog.units import canonical_units, catalog_artifacts
from distroless_factory.cli import main as cli_main
from tests.contracts.test_catalog_units_matrix import Destination, cells
from tests.contracts.test_promote_dev_workflow import load

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / '.github' / 'workflows'
FOUR = ('build-scan-publish-dev.yml', 'sign-dev.yml', 'release-register-dev.yml', 'approve-dev.yml')
TEXTS = {name: (WORKFLOWS / name).read_text(encoding='utf-8') for name in FOUR + ('promote-dev.yml',)}
DOCS = {name: load(TEXTS[name]) for name in FOUR}
INSTALL = 'Install the pinned CLI (CL-17 §5)'
# job -> the step that resolves the unit, or the digests, from the catalog of the installed CLI
RESOLVE = {
    ('build-scan-publish-dev.yml', 'build-scan'): 'Resolve the unit from the catalog and check its build definitions',
    ('sign-dev.yml', 'sign'): 'Resolve the unit from the catalog and check the dispatched digests',
    ('release-register-dev.yml', 'register-release'): 'Resolve the unit from the catalog and check the evidence files',
    ('approve-dev.yml', 'approve-dev'): 'Check the dispatched digests against the catalog of the installed CLI',
}
INPUTS = {
    # F-2A (#177): ``units`` is the form of a batch of two or more units.
    'build-scan-publish-dev.yml': {'sha', 'unit', 'units', 'window', 'publish'},
    'sign-dev.yml': {'sha', 'unit', 'units', 'digests', 'build_run'},
    # F-1 (#117): ``units`` and ``signatures`` are the form of a release of two or more units.
    'release-register-dev.yml': {'sha', 'unit', 'units', 'release', 'source_run', 'source_attempt', 'build_evidence',
                                 'scan_evidence', 'signature', 'signatures'},
    'approve-dev.yml': {'sha', 'release', 'digests'},
}
UNITS = [(unit.unit_id, unit.members) for unit in canonical_units()]
OUTSIDE = 'ruby3-4'                                        # a well-formed name the catalog does not have
PAIR = next(unit for unit in UNITS if len(unit[1]) > 1)
OTHER = next(unit for unit in UNITS if unit != PAIR)
# A catalog no release has, with units of one, two and three members. The real catalog decides how
# many members its units have; these show that no step of the workflows assumes that number.
SYNTHETIC = [(OUTSIDE, (OUTSIDE,)), ('rust1-90', ('rust1-90', 'rust1-90-dev')),
             ('zig0-15', ('zig0-15', 'zig0-15-dev', 'zig0-15-debug'))]


def stand_in_answer(catalog, arguments):
    """What a CLI whose catalog is ``catalog`` answers to ``units list`` and ``units validate``.

    Returns (exit code, document). It is a model of the two answers pipeline/scripts/catalog_unit.py
    reads, with the rules of validate_selection: an empty selection, a name given twice, a name the
    catalog does not have and a unit selected in part are refused, and an accepted selection comes
    back as whole units in catalog order. ``AnyNumberOfMembersTests`` holds it to the real CLI on
    the real catalog. It gives ``unit_id`` and ``members`` of a unit and no other field, and has
    no INVALID_NAME (an empty name), which catalog_unit.py never sends.
    """
    catalog = [(unit, tuple(members)) for unit, members in catalog]
    arguments = list(arguments)
    if len(arguments) < 4 or arguments[0] != 'units' or arguments[-2:] != ['--format', 'json']:
        return 64, {}
    command, names = arguments[1], arguments[2:-2]

    def entries(units):
        return [{'unit_id': unit, 'members': list(members)} for unit, members in units]
    if command == 'list' and not names:
        return 0, {'schema_version': 1, 'units': entries(catalog)}
    if command != 'validate':
        return 64, {}
    known = {name for _, members in catalog for name in members}
    chosen = [(unit, members) for unit, members in catalog if set(members) & set(names)]
    issues = [('EMPTY_SELECTION', '')] if not names else []
    issues += [('DUPLICATE_NAME', name) for name in dict.fromkeys(names) if names.count(name) > 1]
    issues += [('UNKNOWN_NAME', name) for name in dict.fromkeys(names) if name not in known]
    issues += [('INCOMPLETE_UNIT', unit) for unit, members in chosen if not set(members) <= set(names)]
    if issues:
        return 1, {'schema_version': 1, 'valid': False,
                   'issues': [{'code': code, 'subject': subject} for code, subject in issues]}
    return 0, {'schema_version': 1, 'valid': True, 'units': entries(chosen),
               'artifacts': [name for _, members in chosen for name in members]}


# The same function as a program: <python> stand-in.py <catalog.json> units ... --format json
STAND_IN = ('import json\nimport sys\n\n\n' + inspect.getsource(stand_in_answer) + '\n\n'
            'code, document = stand_in_answer(json.load(open(sys.argv[1], encoding="utf-8")), sys.argv[2:])\n'
            'print(json.dumps(document))\nsys.exit(code)\n')


def steps(workflow, job):
    return DOCS[workflow]['jobs'][job]['steps']


def step(workflow, job, name):
    found = [item for item in steps(workflow, job) if item['name'] == name]
    if len(found) != 1:
        raise AssertionError(f'{workflow}: expected exactly one step {name!r} in {job}, found {len(found)}')
    return found[0]


def names_of(text):
    """The catalog names a text has, in any of the ways a workflow would write one.

    A unit id is the name of its runtime image. A name counts after a prefix such as ``image-base-``
    and before a suffix such as ``.oci`` or ``-digest``, and also with ``_`` in place of ``-`` and
    in upper case, as the name of an input or of an environment variable would have it.
    """
    found = set()
    for name in catalog_artifacts():
        for written in {name, name.replace('-', '_'), name.replace('-', '_').upper()}:
            if re.search(rf'(?<![A-Za-z0-9]){re.escape(written)}(?![A-Za-z0-9])', text):
                found.add(name)
    return sorted(found)


def code_lines(text):
    return '\n'.join(line for line in text.split('\n') if not line.lstrip().startswith('#'))


def digest(number):
    return 'sha256:' + format(number, '064x')


def text_of(members, first=1):
    return ' '.join(f'{name}={digest(first + index)}' for index, name in enumerate(members))


class NoUnitWrittenTests(unittest.TestCase):
    def test_the_detector_finds_a_unit_or_an_image_written_in_a_text(self):
        self.assertTrue(UNITS)
        for unit, members in UNITS:
            for name in members:
                with self.subTest(name=name):
                    under = name.replace('-', '_')
                    for text in (f'      - run: build image-base-{name} here', f"UNIT_FRAMEWORKS: '{name}'",
                                 f'            pipeline/{name}.oci/', f'      {name}-digest: x',
                                 f'      {under}_digest:', f'      {under.upper()}_DIGEST: x',
                                 f'probe_repo {name} "$D"'):
                        self.assertIn(name, names_of(text), text)
        self.assertEqual(names_of(f'{OUTSIDE} units members digests image-base- .oci python3 -I -B setup-python'), [])

    def test_no_unit_and_no_image_of_the_catalog_is_written_in_the_four_workflows(self):
        for name in FOUR:
            with self.subTest(workflow=name):
                self.assertEqual(names_of(TEXTS[name]), [])

    def test_promote_dev_has_no_unit_and_no_image_in_a_line_of_code(self):
        self.assertEqual(names_of(code_lines(TEXTS['promote-dev.yml'])), [])

    def test_no_list_of_members_survives_under_another_name(self):
        for name in FOUR:
            with self.subTest(workflow=name):
                self.assertNotIn('UNIT_FRAMEWORKS', TEXTS[name])
                # The names the two aliases of the first unit had, which no catalog name gives.
                self.assertNotRegex(TEXTS[name], r'(?i)(?<![a-z])go[-_](dev[-_])?digest')


class DispatchInputsTests(unittest.TestCase):
    def test_the_inputs_are_the_ones_of_the_design(self):
        for name, expected in INPUTS.items():
            with self.subTest(workflow=name):
                self.assertEqual(set(DOCS[name]['on']['workflow_dispatch']['inputs']), expected)

    def test_no_input_reaches_a_shell_except_through_env(self):
        for name in FOUR:
            for job, body in DOCS[name]['jobs'].items():
                for item in body['steps']:
                    with self.subTest(workflow=name, job=job, step=item['name']):
                        self.assertNotIn('${{', item.get('run', ''))

    def test_every_input_is_an_env_value_or_an_action_input_and_nothing_else(self):
        for name in FOUR:
            used = re.findall(r'^(.*)\$\{\{ inputs\.([a-z_]+) \}\}', TEXTS[name], re.M)
            self.assertEqual({item for _, item in used}, INPUTS[name], name)
            for before, item in used:
                with self.subTest(workflow=name, input=item):
                    self.assertRegex(before, r'^(run-name: .*|\s+[A-Z_]+: |\s+(ref|run-id): |\s+if: )$')


class DispatchInputChecksRunTests(unittest.TestCase):
    """The first step of each job, run with bash: only the shape of the dispatch is judged there."""

    SHA = 'a' * 40
    GOOD = {'GITHUB_EVENT_NAME': 'workflow_dispatch', 'GITHUB_REF': 'refs/heads/develop', 'GITHUB_SHA': SHA,
            'DISPATCH_SHA': SHA, 'WINDOW': 'dev-v2-j3-20261111', 'BUILD_RUN': '42346308351',
            'DISPATCH_RELEASE': 'r42346308351-a1', 'SOURCE_RUN': '42346308351', 'SOURCE_ATTEMPT': '1',
            'BUILD_EVIDENCE': 'build-ref', 'SCAN_EVIDENCE': 'scan-ref', 'SIGNATURE': 'sig-ref'}
    WITH_UNIT = [key for key in RESOLVE if 'unit' in INPUTS[key[0]]]
    WITH_DIGESTS = [key for key in RESOLVE if 'digests' in INPUTS[key[0]]]

    # The step of the register job ends with ``grep -qE '^[!-~]{1,512}$'`` over each evidence
    # reference, a line this item does not touch. GNU grep, the one of the runner, takes that
    # repetition count; BSD grep stops at 255 and fails the call. This stand-in answers that one
    # form of call with the same rule (a line of standard input matches), so the step runs the
    # same on both. What it does not show: the grep of the runner itself.
    GREP = ('import re\nimport sys\n'
            'if len(sys.argv) != 3 or sys.argv[1] != "-qE":\n    sys.exit(2)\n'
            'lines = sys.stdin.read().split("\\n")\n'
            'sys.exit(0 if any(re.search(sys.argv[2], line) for line in lines) else 1)\n')

    def check(self, workflow, job, **changed):
        script = step(workflow, job, 'Check the dispatch inputs')['run']
        runner = Runner(self)
        tools = Path(runner.directory.name) / 'tools'
        tools.mkdir()
        (tools / 'grep.py').write_text(self.GREP, encoding='utf-8')
        (tools / 'grep').write_text(f'#!/bin/sh\nexec "{sys.executable}" -I -B "{tools / "grep.py"}" "$@"\n',
                                    encoding='utf-8')
        (tools / 'grep').chmod(0o755)
        code, out, _ = runner.run(script, PATH=f'{tools}:{Path(sys.executable).parent}:/usr/bin:/bin',
                                  **{**self.GOOD, **changed})
        return code, out

    def test_the_evidence_references_of_the_register_job_are_still_judged(self):
        # The stand-in grep above is not a way around that check: a blank or a control character stops it.
        unit, members = PAIR
        for bad in ('', 'two words', 'tab\there', 'caf\u00e9'):
            with self.subTest(reference=bad):
                code, out = self.check('release-register-dev.yml', 'register-release', DISPATCH_UNIT=unit,
                                       DISPATCH_DIGESTS=text_of(members), BUILD_EVIDENCE=bad)
                self.assertEqual(code, 1)
                self.assertRegex(out, '::error::(a verifiable evidence reference is empty|an evidence reference is not)')

    def test_a_well_formed_dispatch_of_any_unit_passes_the_first_step_of_every_job(self):
        self.assertEqual((len(self.WITH_UNIT), len(self.WITH_DIGESTS)), (3, 2))
        for unit, members in UNITS + SYNTHETIC:
            for workflow, job in RESOLVE:
                for blank in (' ', '   '):
                    with self.subTest(workflow=workflow, unit=unit, blank=blank):
                        self.assertEqual(self.check(workflow, job, DISPATCH_UNIT=unit,
                                                    DISPATCH_DIGESTS=text_of(members).replace(' ', blank)),
                                         (0, 'inputs accepted\n'))

    def test_a_unit_that_is_not_one_name_stops_the_first_step(self):
        unit, members = PAIR
        for workflow, job in self.WITH_UNIT:
            for bad in ('', ' ', f'{unit} {OTHER[0]}', f'{unit},{OTHER[0]}', unit.upper(), f'{unit};id', f'$({unit})',
                        f'-{unit}', f'{unit}\n{OTHER[0]}', f'{unit}/..', 'a' * 64):
                with self.subTest(workflow=workflow, unit=bad):
                    code, out = self.check(workflow, job, DISPATCH_UNIT=bad, DISPATCH_DIGESTS=text_of(members))
                    self.assertEqual(code, 1)
                    self.assertIn('::error::unit must be one unit id', out)
                    self.assertNotIn('inputs accepted', out)

    def test_digests_that_are_not_pairs_separated_by_spaces_stop_the_first_step(self):
        unit, members = PAIR
        name, good = members[0], digest(1)
        for workflow, job in self.WITH_DIGESTS:
            for bad in ('', ' ', name, good, f'{name}=', f'{name}=sha256:abc', f'{name}={good.upper()}',
                        f'{name}=sha256:' + 'F' * 64, f'{name}={good}0', f'{name.upper()}={good}',
                        f'{name}={good},{members[-1]}={good}', f'{name}={good}\n{members[-1]}={good}',
                        f'{name}={good}\t{members[-1]}={good}', f' {name}={good}', f'{name}={good} ',
                        f'{name}={good};id', f'$(id)={good}', f'{name}={good} {members[-1]}', f'"{name}={good}"'):
                with self.subTest(workflow=workflow, digests=bad):
                    code, out = self.check(workflow, job, DISPATCH_UNIT=unit, DISPATCH_DIGESTS=bad)
                    self.assertEqual(code, 1)
                    self.assertIn('::error::digests must be NAME=sha256:<64 hex> pairs separated by spaces', out)
                    self.assertNotIn('inputs accepted', out)

    def test_a_sha_that_is_not_the_head_of_the_dispatched_branch_stops_the_first_step(self):
        unit, members = PAIR
        for workflow, job in RESOLVE:
            for name, changed, reason in (('another commit', {'GITHUB_SHA': 'b' * 40}, 'sha is not the head'),
                                          ('a short sha', {'DISPATCH_SHA': 'a' * 39}, 'sha must be 40'),
                                          ('an upper-case sha', {'DISPATCH_SHA': 'A' * 40}, 'sha must be 40')):
                with self.subTest(workflow=workflow, sha=name):
                    code, out = self.check(workflow, job, DISPATCH_UNIT=unit, DISPATCH_DIGESTS=text_of(members), **changed)
                    self.assertEqual(code, 1)
                    self.assertIn(f'::error::{reason}', out)


class ResolvedBeforeAnythingElseTests(unittest.TestCase):
    SENSITIVE = (r'aws-actions/configure-aws-credentials', r'oidc_token\.py" "\$base', r'(?<![-\w])aws (sts|ecr) ',
                 r'docker (run|create)', r'apko build', r'/cosign" ', r'(?<![-\w/.])trivy ', r'publish_ecr\.py',
                 r'node_gate\.py" (build|scan)', r'verify_digests\.py" \\?\s', r'distroless-factory" (approve|register-release)')

    def sensitive(self, item):
        text = f"{item.get('uses', '')}\n{item.get('run', '')}"
        return [pattern for pattern in self.SENSITIVE if re.search(pattern, text)]

    def test_the_detector_knows_the_steps_that_build_ask_for_a_token_or_reach_aws(self):
        found = {(name, job): [item['name'] for item in steps(name, job) if self.sensitive(item)]
                 for name, job in RESOLVE}
        for key, items in found.items():
            with self.subTest(job=key):
                self.assertTrue(items)
        self.assertIn('Configure AWS credentials by OIDC (external operator role)', found['sign-dev.yml', 'sign'])
        self.assertIn('Build each image to a multi-arch OCI layout',
                      found['build-scan-publish-dev.yml', 'build-scan'])
        self.assertIn('Build the upstream runtime package when selected',
                      found['build-scan-publish-dev.yml', 'build-scan'])
        self.assertIn('Check the upstream runtime identity and vulnerabilities',
                      found['build-scan-publish-dev.yml', 'build-scan'])
        self.assertIn('Register the approval create-once and read it back', found['approve-dev.yml', 'approve-dev'])
        self.assertIn('Confirm the member digests against the evidence and the DEV ECR',
                      found['release-register-dev.yml', 'register-release'])

    def test_the_cli_is_installed_and_the_unit_resolved_before_any_such_step(self):
        for (name, job), resolve in RESOLVE.items():
            with self.subTest(workflow=name, job=job):
                names = [item['name'] for item in steps(name, job)]
                self.assertEqual((names.count(INSTALL), names.count(resolve)), (1, 1))
                self.assertLess(names.index(INSTALL), names.index(resolve))
                before = steps(name, job)[:names.index(resolve) + 1]
                self.assertEqual([item['name'] for item in before if self.sensitive(item)], [])

    def test_the_install_is_the_pinned_wheel_with_the_hash_locked_tooling(self):
        for name, job in RESOLVE:
            with self.subTest(workflow=name):
                script = step(name, job, INSTALL)['run']
                self.assertIn('--require-hashes --only-binary :all: --no-deps', script)
                self.assertIn('-r "$GITHUB_WORKSPACE/pipeline/requirements/build-tooling.txt"', script)
                self.assertIn('DISTROLESS_FACTORY_BUILD_MODE=pinned DISTROLESS_FACTORY_REVISION="$DISPATCH_SHA"', script)
                self.assertIn('--no-index --no-deps "$wheel"', script)

    def test_the_commit_of_the_cli_is_the_head_of_the_dispatched_branch(self):
        for name, job in RESOLVE:
            with self.subTest(workflow=name):
                check = step(name, job, 'Check the dispatch inputs')['run']
                self.assertIn('[ "$DISPATCH_SHA" = "$GITHUB_SHA" ]', check)
                self.assertEqual(step(name, job, 'Check out the authorized commit')['with']['ref'],
                                 '${{ inputs.sha }}')
                self.assertIn('[ "$(git -C "$GITHUB_WORKSPACE" rev-parse HEAD)" = "$DISPATCH_SHA" ]',
                              step(name, job, 'Confirm the checked-out commit')['run'])

    def test_every_step_that_reads_the_members_comes_after_the_one_that_resolves_them(self):
        for (name, job), resolve in RESOLVE.items():
            names = [item['name'] for item in steps(name, job)]
            readers = [item['name'] for item in steps(name, job)
                       if re.search(r'unit/(members|digests|confirmed)', item.get('run', ''))]
            with self.subTest(workflow=name):
                self.assertEqual(readers[0], resolve)
                self.assertGreater(len(readers), 1)
                self.assertTrue(all(names.index(reader) >= names.index(resolve) for reader in readers))

    def test_the_sign_wrapper_installs_the_cli_before_the_artifact_of_the_build_run_arrives(self):
        names = [item['name'] for item in steps('sign-dev.yml', 'sign')]
        self.assertLess(names.index(RESOLVE['sign-dev.yml', 'sign']), names.index('Download the SBOM from the build run'))

    def test_a_member_loop_never_shares_standard_input_with_what_it_runs(self):
        # The list is read into an array first: a command inside the loop (cosign, apko, curl) that
        # read standard input would take a line of the list and leave a member out without an error.
        found = 0
        for name, job in RESOLVE:
            for item in steps(name, job) + (steps(name, 'publish') if 'publish' in DOCS[name]['jobs'] else []):
                script = item.get('run', '')
                loops = re.findall(r'while IFS=[^\n]*read -r[^\n]*\n(.*?)\n[ \t]*done\b', script, re.S)
                found += len(loops)
                for loop in loops:
                    with self.subTest(workflow=name, step=item['name']):
                        self.assertNotRegex(loop, r'cosign|apko|curl|docker|python3|publish_ecr|aws |trivy|'
                                                  r'sign_one|verify_one|probe_repo|probe_subject')
                        # A loop over the list only fills an array, checks a line or prints it.
                        for line in loop.split('\n'):
                            self.assertRegex(line.strip(), r'^(\w+\+=\(.*\)|\[ -n "\$pair" \] \|\| continue|'
                                             r'\[\[ "\$pair" =~ .* \]\] \\|\|\| \{ echo "::error::.*; exit 1; \}|'
                                             r'echo "\$\{member\} digest \$\{digest\}")$')
        self.assertGreater(found, len(RESOLVE))     # every workflow has such loops; the check is not vacuous


class Runner:
    """A step script run with bash as the runner would, over a temporary runner directory."""

    def __init__(self, case, catalog=None):
        # The installed CLI is the real one of this interpreter, or the stand-in over ``catalog``.
        self.directory = tempfile.TemporaryDirectory()
        case.addCleanup(self.directory.cleanup)
        self.temp = Path(self.directory.name) / 'runner-temp'
        self.base = self.temp / 'factory-v2'
        (self.base / 'venv' / 'bin').mkdir(parents=True)
        cli = self.base / 'venv' / 'bin' / 'distroless-factory'
        if catalog is None:
            cli.write_text(f'#!/bin/sh\nexec "{sys.executable}" -m distroless_factory "$@"\n', encoding='utf-8')
        else:
            program, listing = Path(self.directory.name) / 'stand-in.py', Path(self.directory.name) / 'catalog.json'
            program.write_text(STAND_IN, encoding='utf-8')
            listing.write_text(json.dumps(catalog), encoding='utf-8')
            cli.write_text(f'#!/bin/sh\nexec "{sys.executable}" -I -B "{program}" "{listing}" "$@"\n', encoding='utf-8')
        cli.chmod(0o755)
        self.summary = Path(self.directory.name) / 'summary'
        self.output = Path(self.directory.name) / 'output'
        self.workspace = ROOT

    def run(self, script, cwd=None, **env):
        self.summary.write_text('', encoding='utf-8')
        self.output.write_text('', encoding='utf-8')
        environment = {'PATH': f'{Path(sys.executable).parent}:/usr/bin:/bin', 'RUNNER_TEMP': str(self.temp),
                       'GITHUB_WORKSPACE': str(self.workspace), 'GITHUB_STEP_SUMMARY': str(self.summary),
                       'GITHUB_OUTPUT': str(self.output), 'LANG': 'C.UTF-8', **env}
        if 'PYTHONPATH' in os.environ:
            environment['PYTHONPATH'] = os.environ['PYTHONPATH']
        done = subprocess.run(['bash', '-c', script], cwd=cwd or self.directory.name, env=environment,
                              capture_output=True, text=True, timeout=120, check=False)
        return done.returncode, done.stdout, done.stderr

    def lines(self, name):
        path = self.base / 'unit' / name
        return path.read_text(encoding='utf-8').splitlines() if path.exists() else None

    def outputs(self):
        """The multi-line outputs of the step, as GITHUB_OUTPUT gives them: name<<DELIMITER ... DELIMITER."""
        found, text = {}, self.output.read_text(encoding='utf-8')
        for name, delimiter, body in re.findall(r'^([a-z_]+)<<([A-Z]+)\n(.*?)^\2\n', text, re.M | re.S):
            found[name] = body.splitlines()
        return found


STAGED = ('sbom/sbom-index.spdx.json', 'sbom/sbom-x86_64.spdx.json', 'validated-index.json', 'index.json',
          'blobs/sha256/layer')


def check_staging(case, members):
    """Run the staging step of the build job over what ``members`` built and check the two folders."""
    script = step('build-scan-publish-dev.yml', 'build-scan', 'Stage the artifacts of the members')['run']
    runner = Runner(case)
    pipeline = Path(runner.directory.name) / 'pipeline'
    (runner.base / 'unit').mkdir()
    (runner.base / 'unit' / 'members').write_text(''.join(f'{name}\n' for name in members), encoding='utf-8')
    for name in members:
        for relative in STAGED:
            path = pipeline / f'{name}.oci' / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(f'{name} {relative}', encoding='utf-8')
    (pipeline / 'upload-sbom').mkdir()
    (pipeline / 'upload-sbom' / 'left-over').write_text('of another run', encoding='utf-8')
    code, out, err = runner.run(script, cwd=pipeline)
    case.assertEqual((code, err), (0, ''), out)
    found = {folder: sorted(str(path.relative_to(pipeline / folder))
                            for path in (pipeline / folder).rglob('*') if path.is_file())
             for folder in ('upload-sbom', 'upload-layouts')}
    case.assertEqual(found['upload-sbom'], sorted(f'{name}.oci/{relative}' for name in members
                                                 for relative in STAGED[:3]))
    case.assertEqual(found['upload-layouts'], sorted(f'{name}.oci/{relative}' for name in members
                                                    for relative in STAGED))
    case.assertEqual(sorted(path.name for path in pipeline.iterdir()), ['upload-layouts', 'upload-sbom'])
    case.assertEqual((pipeline / 'upload-layouts' / f'{members[0]}.oci' / 'index.json').read_text(),
                     f'{members[0]} index.json')
    # The root of each artifact is its staged folder: one <member>.oci/ per member and nothing else.
    for folder in ('upload-sbom', 'upload-layouts'):
        case.assertEqual(sorted(path.name for path in (pipeline / folder).iterdir()),
                         sorted(f'{name}.oci' for name in members))


class ResolveStepsRunTests(unittest.TestCase):
    """The steps that resolve the unit, run with bash against the real CLI, for the whole catalog."""

    def script(self, workflow, job):
        return step(workflow, job, RESOLVE[workflow, job])['run']

    def test_the_build_job_resolves_every_unit_of_the_catalog(self):
        script = self.script('build-scan-publish-dev.yml', 'build-scan')
        for unit, members in UNITS:
            with self.subTest(unit=unit):
                runner = Runner(self)
                code, out, err = runner.run(script, DISPATCH_UNIT=unit)
                self.assertEqual((code, err), (0, ''), out)
                self.assertEqual(runner.lines('members'), list(members))
                self.assertEqual(runner.outputs(), {})
                self.assertEqual(runner.summary.read_text(encoding='utf-8'), f'unit {unit}: {" ".join(members)}\n')

    def test_the_build_job_stages_one_folder_per_artifact_with_a_level_per_member(self):
        # Each artifact has <member>.oci/ at its root: the layout the sign and the publish jobs
        # read. The SBOMs are copied and the layouts are moved.
        self.assertTrue(UNITS)
        for unit, members in UNITS:
            with self.subTest(unit=unit):
                check_staging(self, members)

    def test_the_staging_step_stops_without_members_or_without_what_a_member_built(self):
        script = step('build-scan-publish-dev.yml', 'build-scan', 'Stage the artifacts of the members')['run']
        unit, members = PAIR
        for name, listed, built in (('no member listed', [], members), ('a member that was not built', members, members[:-1])):
            with self.subTest(case=name):
                runner = Runner(self)
                pipeline = Path(runner.directory.name) / 'pipeline'
                (runner.base / 'unit').mkdir()
                (runner.base / 'unit' / 'members').write_text(''.join(f'{item}\n' for item in listed), encoding='utf-8')
                for item in built:
                    (pipeline / f'{item}.oci' / 'sbom').mkdir(parents=True)
                    (pipeline / f'{item}.oci' / 'validated-index.json').write_text('{}', encoding='utf-8')
                pipeline.mkdir(exist_ok=True)
                code, _, _ = runner.run(script, cwd=pipeline)
                self.assertNotEqual(code, 0)

    def test_the_build_job_refuses_a_member_without_a_build_definition_before_building(self):
        script = self.script('build-scan-publish-dev.yml', 'build-scan')
        unit, members = PAIR
        for absent in members:
            with self.subTest(absent=absent):
                runner = Runner(self)
                runner.workspace = Path(runner.directory.name) / 'workspace'
                shutil.copytree(ROOT / 'pipeline' / 'frameworks', runner.workspace / 'pipeline' / 'frameworks')
                shutil.copytree(ROOT / 'pipeline' / 'scripts', runner.workspace / 'pipeline' / 'scripts')
                (runner.workspace / 'pipeline' / 'frameworks' / f'{absent}.yaml').unlink()
                code, out, _ = runner.run(script, DISPATCH_UNIT=unit)
                self.assertEqual(code, 1)
                self.assertIn(f'::error::the member {absent} has no pipeline/frameworks/{absent}.yaml', out)
                self.assertEqual(runner.outputs(), {})

    def test_every_job_refuses_a_dispatch_that_is_not_one_unit_of_the_catalog(self):
        unit, members = PAIR
        bad = {'a name outside the catalog': OUTSIDE, 'a member': members[-1], 'two units': f'{unit} {OTHER[0]}',
               'no name': '', 'a command': f'{unit};id', 'a substitution': f'$({unit})', 'a line break': f'{unit}\n{unit}'}
        for workflow, job in (('build-scan-publish-dev.yml', 'build-scan'), ('sign-dev.yml', 'sign'),
                              ('release-register-dev.yml', 'register-release')):
            for name, value in bad.items():
                with self.subTest(workflow=workflow, unit=name):
                    runner = Runner(self)
                    (runner.base / 'evidence').mkdir()
                    code, out, _ = runner.run(self.script(workflow, job), DISPATCH_UNIT=value,
                                              DISPATCH_DIGESTS=text_of(members))
                    self.assertEqual(code, 1)
                    self.assertIn('::error::the dispatched unit is not one unit of the catalog of the installed CLI', out)
                    self.assertFalse(runner.lines('members'))
                    self.assertEqual(runner.outputs(), {})

    def test_the_sign_job_gives_the_digest_of_every_member_in_catalog_order(self):
        script = self.script('sign-dev.yml', 'sign')
        for unit, members in UNITS:
            given = [f'{name}={digest(index + 1)}' for index, name in enumerate(members)]
            with self.subTest(unit=unit):
                runner = Runner(self)
                code, out, err = runner.run(script, DISPATCH_UNIT=unit, DISPATCH_DIGESTS=' '.join(reversed(given)))
                self.assertEqual((code, err), (0, ''), out)
                self.assertEqual((runner.lines('members'), runner.lines('digests')), (list(members), given))

    def test_the_sign_job_refuses_digests_that_are_not_exactly_the_members_of_the_unit(self):
        script = self.script('sign-dev.yml', 'sign')
        unit, members = PAIR
        bad = {'a member less': text_of(members[:-1]), 'a name of another unit': text_of(members + OTHER[1][:1]),
               'a name outside the catalog': text_of(members + (OUTSIDE,)),
               'a name twice': f'{text_of(members)} {members[0]}={digest(9)}',
               'a malformed digest': f'{text_of(members[1:])} {members[0]}=sha256:abc',
               'a pair without a digest': f'{text_of(members[1:])} {members[0]}',
               'the members of another unit': text_of(OTHER[1]), 'nothing': ''}
        for name, text in bad.items():
            with self.subTest(digests=name):
                runner = Runner(self)
                code, out, _ = runner.run(script, DISPATCH_UNIT=unit, DISPATCH_DIGESTS=text)
                self.assertEqual(code, 1)
                self.assertIn('::error::the dispatched digests are not exactly the member digests of the unit', out)
                self.assertFalse(runner.lines('digests'))

    def test_the_approve_job_takes_the_unit_from_the_names_of_the_digests(self):
        script = self.script('approve-dev.yml', 'approve-dev')
        for unit, members in UNITS:
            given = [f'{name}={digest(index + 1)}' for index, name in enumerate(members)]
            with self.subTest(unit=unit):
                runner = Runner(self)
                code, out, err = runner.run(script, DISPATCH_DIGESTS=' '.join(reversed(given)))
                self.assertEqual((code, err), (0, ''), out)
                self.assertEqual(runner.lines('digests'), given)

    def test_the_approve_job_refuses_digests_that_are_not_the_members_of_one_unit(self):
        # The id of this test is kept; the rule is now "of whole units", one or several.
        # F-1 (#117, CL-12 recorte DEV §4.4): the members of two whole units are no longer refused
        # here (the next test); a unit named in part still is, alone or next to a whole unit.
        script = self.script('approve-dev.yml', 'approve-dev')
        members = PAIR[1]
        bad = {'a member less': text_of(members[:-1]),
               'a name outside the catalog': text_of(members + (OUTSIDE,)),
               'a name twice': f'{text_of(members)} {members[0]}={digest(9)}',
               'a malformed digest': f'{text_of(members[1:])} {members[0]}=sha256:abc', 'nothing': ''}
        if len(OTHER[1]) > 1:
            bad['a whole unit and a part of another'] = text_of(members + OTHER[1][:-1])
        for name, text in bad.items():
            with self.subTest(digests=name):
                runner = Runner(self)
                code, out, _ = runner.run(script, DISPATCH_DIGESTS=text)
                self.assertEqual(code, 1)
                self.assertIn('::error::the dispatched digests are not exactly the member digests of whole units', out)
                self.assertFalse(runner.lines('digests'))

    def test_the_approve_job_takes_several_whole_units_from_the_names(self):
        script = self.script('approve-dev.yml', 'approve-dev')
        for name, chosen in (('two units', [PAIR, OTHER]), ('three units', UNITS[:3]), ('the whole catalog', UNITS)):
            chosen = [item for item in UNITS if item in chosen]             # catalog order
            members = [member for _, names in chosen for member in names]
            given = [f'{member}={digest(index + 1)}' for index, member in enumerate(members)]
            with self.subTest(units=name):
                runner = Runner(self)
                code, out, err = runner.run(script, DISPATCH_DIGESTS=' '.join(reversed(given)))
                self.assertEqual((code, err), (0, ''), out)
                self.assertEqual(runner.lines('digests'), given)
                self.assertIn(f'member digests accepted for {len(given)} member(s)', out)

    def test_the_register_job_wants_exactly_one_evidence_file_per_member(self):
        script = self.script('release-register-dev.yml', 'register-release')
        for unit, members in UNITS:
            with self.subTest(unit=unit, evidence='one file per member'):
                runner = self.evidence([f'{name}.json' for name in members])
                code, out, err = runner.run(script, DISPATCH_UNIT=unit)
                self.assertEqual((code, err), (0, ''), out)
                self.assertEqual(runner.lines('members'), list(members))
        unit, members = PAIR
        every = [f'{name}.json' for name in members]
        bad = {'a member less': every[:-1], 'only the last member': every[-1:], 'no file': [],
               'a file of another unit': every + [f'{OTHER[1][0]}.json'], 'a file outside the catalog': every + ['other.json'],
               'a file in a folder': every + ['folder/x.json'], 'a member under another name': every[:-1] + [f'{members[-1]}.txt']}
        for name, files in bad.items():
            with self.subTest(evidence=name):
                runner = self.evidence(files)
                code, out, _ = runner.run(script, DISPATCH_UNIT=unit)
                self.assertEqual(code, 1)
                self.assertIn('::error::the publish evidence does not have exactly one file per member of the unit', out)

    def evidence(self, files):
        runner = Runner(self)
        for name in files:
            path = runner.base / 'evidence' / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text('{}', encoding='utf-8')
        (runner.base / 'evidence').mkdir(exist_ok=True)
        return runner


class AnyNumberOfMembersTests(unittest.TestCase):
    """The same steps over a stand-in CLI whose catalog has units of one, two and three members."""

    def script(self, workflow, job):
        return step(workflow, job, RESOLVE[workflow, job])['run']

    def building(self, definitions):
        """A runner whose workspace has the scripts of the repository and these build definitions."""
        runner = Runner(self, SYNTHETIC)
        runner.workspace = Path(runner.directory.name) / 'workspace'
        shutil.copytree(ROOT / 'pipeline' / 'scripts', runner.workspace / 'pipeline' / 'scripts')
        (runner.workspace / 'pipeline' / 'frameworks').mkdir()
        for name in definitions:
            (runner.workspace / 'pipeline' / 'frameworks' / f'{name}.yaml').write_text('', encoding='utf-8')
        return runner

    def test_the_synthetic_catalog_has_other_sizes_and_no_name_of_the_real_one(self):
        self.assertEqual(sorted(len(members) for _, members in SYNTHETIC), [1, 2, 3])
        names = {name for unit, members in SYNTHETIC for name in (unit,) + members}
        self.assertEqual(names & set(catalog_artifacts()), set())
        self.assertEqual(names_of(' '.join(sorted(names))), [])

    def test_the_stand_in_answers_as_the_real_cli_on_the_real_catalog(self):
        def real(arguments):
            out = io.StringIO()
            with redirect_stdout(out), redirect_stderr(io.StringIO()):
                code = cli_main(list(arguments))
            return code, json.loads(out.getvalue())

        def essentials(answer):
            code, document = answer
            return (code, document.get('schema_version'), document.get('valid'),
                    [(item['unit_id'], tuple(item['members'])) for item in document.get('units', [])],
                    document.get('artifacts'),
                    [(issue['code'], issue['subject']) for issue in document.get('issues', [])])
        unit, members = PAIR
        selections = [list(names) for _, names in UNITS] + [list(reversed(names)) for _, names in UNITS]
        selections += [[name] for _, names in UNITS for name in names]
        selections += [list(members + OTHER[1]), list(OTHER[1] + members), list(catalog_artifacts()), [],
                       [OUTSIDE], list(members) + [OUTSIDE], [OUTSIDE, members[0], OTHER[1][-1]],
                       list(members) + [members[0]], [members[-1], members[-1]], [OUTSIDE, OUTSIDE, unit]]
        accepted = refused = 0
        for names in selections:
            with self.subTest(validate=names):
                arguments = ['units', 'validate', *names, '--format', 'json']
                expected = essentials(real(arguments))
                self.assertEqual(essentials(stand_in_answer(UNITS, arguments)), expected)
                accepted, refused = accepted + (expected[0] == 0), refused + (expected[0] != 0)
        self.assertTrue(accepted and refused)
        listing = ['units', 'list', '--format', 'json']
        self.assertEqual(essentials(stand_in_answer(UNITS, listing)), essentials(real(listing)))
        # And as the program the steps run: the same answer through the stand-in executable.
        runner = Runner(self, UNITS)
        done = subprocess.run([str(runner.base / 'venv' / 'bin' / 'distroless-factory'), 'units', 'validate',
                               *reversed(members), '--format', 'json'], capture_output=True, text=True, check=False)
        self.assertEqual(essentials((done.returncode, json.loads(done.stdout))),
                         essentials(real(['units', 'validate', *members, '--format', 'json'])))

    def test_the_build_job_resolves_a_unit_of_any_number_of_members(self):
        script = self.script('build-scan-publish-dev.yml', 'build-scan')
        for unit, members in SYNTHETIC:
            with self.subTest(unit=unit, members=len(members)):
                runner = self.building(members)
                code, out, err = runner.run(script, DISPATCH_UNIT=unit)
                self.assertEqual((code, err), (0, ''), out)
                self.assertEqual(runner.lines('members'), list(members))
            for absent in members:
                with self.subTest(unit=unit, without_the_definition_of=absent):
                    runner = self.building([name for name in members if name != absent])
                    code, out, _ = runner.run(script, DISPATCH_UNIT=unit)
                    self.assertEqual(code, 1)
                    self.assertIn(f'::error::the member {absent} has no pipeline/frameworks/{absent}.yaml', out)

    def test_the_sign_job_wants_the_digest_of_each_member_of_a_unit_of_any_size(self):
        script = self.script('sign-dev.yml', 'sign')
        for unit, members in SYNTHETIC:
            given = [f'{name}={digest(index + 1)}' for index, name in enumerate(members)]
            with self.subTest(unit=unit, members=len(members)):
                runner = Runner(self, SYNTHETIC)
                code, out, err = runner.run(script, DISPATCH_UNIT=unit, DISPATCH_DIGESTS=' '.join(reversed(given)))
                self.assertEqual((code, err), (0, ''), out)
                self.assertEqual((runner.lines('members'), runner.lines('digests')), (list(members), given))
            other = next(names for name, names in SYNTHETIC if name != unit)
            bad = {'a member less': ' '.join(given[:-1]),
                   'a member of another unit more': f'{" ".join(given)} {other[0]}={digest(9)}'}
            for name, text in bad.items():
                with self.subTest(unit=unit, digests=name):
                    runner = Runner(self, SYNTHETIC)
                    code, out, _ = runner.run(script, DISPATCH_UNIT=unit, DISPATCH_DIGESTS=text)
                    self.assertEqual(code, 1)
                    self.assertIn('::error::the dispatched digests are not exactly the member digests of the unit', out)
                    self.assertFalse(runner.lines('digests'))

    def test_the_approve_job_takes_a_unit_of_any_size_from_the_names(self):
        script = self.script('approve-dev.yml', 'approve-dev')
        for unit, members in SYNTHETIC:
            given = [f'{name}={digest(index + 1)}' for index, name in enumerate(members)]
            with self.subTest(unit=unit, members=len(members)):
                runner = Runner(self, SYNTHETIC)
                code, out, err = runner.run(script, DISPATCH_DIGESTS=' '.join(reversed(given)))
                self.assertEqual((code, err), (0, ''), out)
                self.assertEqual(runner.lines('digests'), given)
            other = next(names for name, names in SYNTHETIC if name != unit)
            # F-1 (#117): the members of two whole units are taken, in catalog order.
            with self.subTest(unit=unit, digests='the members of two units'):
                both = dict(pair.split('=') for pair in given + text_of(other, first=7).split())
                runner = Runner(self, SYNTHETIC)
                code, out, err = runner.run(script, DISPATCH_DIGESTS=' '.join(f'{name}={value}'
                                                                             for name, value in both.items()))
                self.assertEqual((code, err), (0, ''), out)
                self.assertEqual(runner.lines('digests'), [f'{name}={both[name]}' for _, names in SYNTHETIC
                                                           for name in names if name in both])
            bad = {}
            if len(members) > 1:
                bad['a member less'] = ' '.join(given[:-1])
            if len(other) > 1:
                bad['a whole unit and a part of another'] = f'{" ".join(given)} {text_of(other[:-1], first=7)}'
            for name, text in bad.items():
                with self.subTest(unit=unit, digests=name):
                    runner = Runner(self, SYNTHETIC)
                    code, out, _ = runner.run(script, DISPATCH_DIGESTS=text)
                    self.assertEqual(code, 1)
                    self.assertIn('::error::the dispatched digests are not exactly the member digests of whole units', out)
                    self.assertFalse(runner.lines('digests'))

    def test_the_register_job_wants_one_evidence_file_per_member_of_a_unit_of_any_size(self):
        script = self.script('release-register-dev.yml', 'register-release')
        for unit, members in SYNTHETIC:
            every = [f'{name}.json' for name in members]
            other = next(names for name, names in SYNTHETIC if name != unit)
            cases = {'one file per member': (every, 0), 'a member less': (every[:-1], 1),
                     'a file of another unit more': (every + [f'{other[0]}.json'], 1)}
            for name, (files, expected) in cases.items():
                with self.subTest(unit=unit, members=len(members), evidence=name):
                    runner = Runner(self, SYNTHETIC)
                    (runner.base / 'evidence').mkdir()
                    for file in files:
                        (runner.base / 'evidence' / file).write_text('{}', encoding='utf-8')
                    code, out, err = runner.run(script, DISPATCH_UNIT=unit)
                    self.assertEqual(code, expected, out + err)
                    if expected:
                        self.assertIn('::error::the publish evidence does not have exactly one file per member', out)
                    else:
                        self.assertEqual(runner.lines('members'), list(members))

    def test_the_staged_folders_keep_a_level_per_member_for_any_number_of_members(self):
        # A list of upload paths would give the artifact of a unit of one member another root:
        # the staged folder has <member>.oci/ at its root for one member as for three.
        for unit, members in SYNTHETIC:
            with self.subTest(unit=unit, members=len(members)):
                check_staging(self, members)

    def test_the_publish_step_publishes_any_number_of_members(self):
        for unit, members in SYNTHETIC:
            pairs = [(name, digest(index + 1)) for index, name in enumerate(members)]
            with self.subTest(unit=unit, members=len(members)):
                code, _, calls, summary = run_publish(self, ''.join(f'{name}={value}\n' for name, value in pairs))
                self.assertEqual(code, 0)
                self.assertEqual(calls, [f'-B scripts/publish_ecr.py 000000000000 us-east-1 image-base-{name} '
                                         f'{name}.oci {value} reports/publish/{name}.json' for name, value in pairs])
                self.assertEqual(len(summary), len(members))


def run_publish(case, digests):
    """The publish step of the build workflow, run with bash and a stand-in for python3."""
    script = step('build-scan-publish-dev.yml', 'publish',
                  'Publish each image by digest and read it back (signed ECR API)')['run']
    directory = tempfile.TemporaryDirectory()
    case.addCleanup(directory.cleanup)
    root = Path(directory.name)
    (root / 'bin').mkdir()
    (root / 'pipeline').mkdir()
    fake = root / 'bin' / 'python3'
    fake.write_text('#!/bin/sh\nprintf \'%s\\n\' "$*" >> "$CALLS"\n', encoding='utf-8')
    fake.chmod(0o755)
    calls, summary = root / 'calls', root / 'summary'
    calls.write_text('', encoding='utf-8')
    summary.write_text('', encoding='utf-8')
    done = subprocess.run(['bash', '-c', script], cwd=root / 'pipeline', capture_output=True, text=True, timeout=60,
                          env={'PATH': f'{root / "bin"}:/usr/bin:/bin', 'REGISTRY_ID': '000000000000',
                               'UNIT_DIGESTS': digests, 'CALLS': str(calls), 'GITHUB_STEP_SUMMARY': str(summary)})
    return done.returncode, done.stdout, calls.read_text().splitlines(), summary.read_text().splitlines()


class PublishStepRunTests(unittest.TestCase):
    """The publish step of the build workflow over the units of the catalog and over bad lines."""

    def run_step(self, digests):
        return run_publish(self, digests)

    def test_one_publication_per_member_with_the_repository_and_the_layout_of_its_name(self):
        for unit, members in UNITS:
            pairs = [(name, digest(index + 1)) for index, name in enumerate(members)]
            with self.subTest(unit=unit):
                code, _, calls, summary = self.run_step(''.join(f'{name}={value}\n' for name, value in pairs))
                self.assertEqual(code, 0)
                self.assertEqual(calls, [f'-B scripts/publish_ecr.py 000000000000 us-east-1 image-base-{name} '
                                         f'{name}.oci {value} reports/publish/{name}.json' for name, value in pairs])
                self.assertEqual(summary, [f'image-base-{name}: published and read back {value}'
                                           for name, value in pairs])

    def test_a_line_that_is_not_member_and_digest_publishes_nothing(self):
        name, good = PAIR[1][0], digest(1)
        for label, text in (('no line', ''), ('blank lines only', '\n\n'), ('a malformed digest', f'{name}=sha256:abc\n'),
                            ('a command', f'{name}={good};id\n'), ('a path', f'../{name}={good}\n'),
                            ('a good line and a bad one', f'{name}={good}\nx y\n')):
            with self.subTest(digests=label):
                code, out, calls, summary = self.run_step(text)
                self.assertEqual(code, 1)
                self.assertIn('::error::', out)
                self.assertEqual((calls, summary), ([], []))

    def test_the_digests_come_from_the_build_job_in_one_output(self):
        document = DOCS['build-scan-publish-dev.yml']
        self.assertEqual(document['jobs']['build-scan']['outputs'], {'digests': '${{ steps.digests.outputs.digests }}'})
        self.assertEqual(document['jobs']['publish']['env'], {'UNIT_DIGESTS': '${{ needs.build-scan.outputs.digests }}'})
        record = step('build-scan-publish-dev.yml', 'build-scan', 'Record each index digest')
        self.assertEqual(record['id'], 'digests')
        self.assertIn('echo "digests<<DIGESTS" >> "$GITHUB_OUTPUT"', record['run'])
        self.assertIn('echo "${framework}=${digest}" >> "$GITHUB_OUTPUT"', record['run'])

    def test_the_uploads_take_the_staged_folders_and_keep_their_names(self):
        build = {item['name']: item for item in steps('build-scan-publish-dev.yml', 'build-scan')}
        names = list(build)
        expected = {'Preserve the SBOMs and the build inputs': ('sbom-and-build-inputs-${{ github.run_attempt }}',
                                                               'pipeline/upload-sbom/'),
                    'Preserve the OCI layouts for the publish job': ('oci-layouts-${{ github.run_attempt }}',
                                                                    'pipeline/upload-layouts/')}
        for name, (artifact, path) in expected.items():
            with self.subTest(step=name):
                self.assertEqual((build[name]['with']['name'], build[name]['with']['path']), (artifact, path))
                self.assertLess(names.index('Stage the artifacts of the members'), names.index(name))
        self.assertLess(names.index('Record each index digest'), names.index('Stage the artifacts of the members'))
        self.assertEqual(build['Stage the artifacts of the members']['working-directory'], 'pipeline')
        # The publish job still extracts the layouts into pipeline/, where <member>.oci/ is read.
        download = step('build-scan-publish-dev.yml', 'publish', 'Download the OCI layouts from the build job')
        self.assertEqual(download['with'], {'name': 'oci-layouts-${{ github.run_attempt }}', 'path': 'pipeline'})


def token_stub(folder):
    """The OIDC token step of a job, as a file that writes a token where it is told."""
    folder.mkdir(parents=True)
    (folder / 'oidc_token.py').write_text('import sys\nopen(sys.argv[1], "w").write("token")\n', encoding='utf-8')


def recorder(path, calls, answer, code):
    """An executable that records its arguments, one per line, prints ``answer`` and exits ``code``."""
    path.write_text(f'#!/bin/sh\nprintf \'%s\\n\' "$@" > "{calls}"\ncat <<\'ANSWER\'\n{answer}ANSWER\nexit {code}\n',
                    encoding='utf-8')
    path.chmod(0o755)


class RegisterConfirmationRunTests(unittest.TestCase):
    """The step that confirms the member digests, run with bash; the reader of the ECR is a stand-in."""

    STEP = 'Confirm the member digests against the evidence and the DEV ECR'

    def confirm(self, members, answered, code=0):
        runner = Runner(self)
        token_stub(runner.base / 'identity' / 'register')
        (runner.base / 'unit').mkdir()
        (runner.base / 'unit' / 'members').write_text(''.join(f'{name}\n' for name in members), encoding='utf-8')
        calls = Path(runner.directory.name) / 'calls'
        recorder(runner.base / 'venv' / 'bin' / 'python', calls, ''.join(f'{line}\n' for line in answered), code)
        code, out, _ = runner.run(step('release-register-dev.yml', 'register-release', self.STEP)['run'],
                                  FACTORY_V2_DEV_ACCOUNT='000000000000')
        self.assertFalse((runner.base / 'identity' / 'register' / 'oidc-token').exists())
        return runner, code, out, calls.read_text(encoding='utf-8').splitlines()

    def test_the_lines_confirmed_for_the_members_of_any_unit_are_kept_for_the_record(self):
        for unit, members in UNITS + SYNTHETIC:
            answered = [f'{name}={digest(index + 1)}' for index, name in enumerate(members)]
            with self.subTest(unit=unit, members=len(members)):
                runner, code, out, calls = self.confirm(members, answered)
                self.assertEqual(code, 0, out)
                self.assertEqual(runner.lines('confirmed'), answered)
                self.assertEqual(calls, [str(runner.base / 'identity' / 'register' / 'verify_digests.py'), '000000000000',
                                         'us-east-1', 'image-base-', str(runner.base / 'evidence'), *members])

    def test_lines_that_are_not_one_per_member_in_catalog_order_stop_the_job(self):
        for unit, members in UNITS[:1] + SYNTHETIC:
            good = [f'{name}={digest(index + 1)}' for index, name in enumerate(members)]
            cases = {'no line': [], 'a line less': good[:-1], 'a line more': good + [f'other={digest(9)}'],
                     'a line twice': good + good[-1:], 'another name': good[:-1] + [f'other={digest(9)}']}
            if len(members) > 1:
                cases['another order'] = list(reversed(good))
            for name, answered in cases.items():
                with self.subTest(unit=unit, members=len(members), answered=name):
                    _, code, out, _ = self.confirm(members, answered)
                    self.assertEqual(code, 1)
                    self.assertIn('::error::a member digest was not confirmed', out)

    def test_a_confirmed_line_that_is_not_a_digest_stops_the_job(self):
        for unit, members in UNITS[:1] + SYNTHETIC:
            good = [f'{name}={digest(index + 1)}' for index, name in enumerate(members)]
            for name, last in (('an upper-case digest', f'{members[-1]}={digest(1).upper()}'),
                               ('a short digest', f'{members[-1]}=sha256:abc'), ('no digest', f'{members[-1]}='),
                               ('a second value', f'{members[-1]}={digest(1)}={digest(2)}')):
                with self.subTest(unit=unit, members=len(members), line=name):
                    _, code, out, _ = self.confirm(members, good[:-1] + [last])
                    self.assertEqual(code, 1)
                    self.assertIn('::error::a confirmed line is not MEMBER=sha256:<64 hex>', out)

    def test_a_failed_cross_check_stops_the_job_with_its_exit_code(self):
        unit, members = PAIR
        runner, code, out, _ = self.confirm(members, [f'{name}={digest(1)}' for name in members], code=3)
        self.assertEqual(code, 3)
        self.assertIn('::error::the digest cross-check failed with exit 3', out)
        self.assertIsNone(runner.lines('confirmed'))


class ApproveCallTests(unittest.TestCase):
    """The step that calls ``approve``, run with bash; its call is then given to the real CLI."""

    STEP = 'Register the approval create-once and read it back'
    RELEASE_SHA256 = 'c' * 64

    def write(self, pairs, release='r42346308351-a1', code=0):
        runner = Runner(self)
        token_stub(runner.base / 'identity' / 'approve')
        for folder in ('run', 'unit', 'config'):
            (runner.base / folder).mkdir()
        (runner.base / 'unit' / 'digests').write_text(''.join(f'{name}={value}\n' for name, value in pairs),
                                                      encoding='utf-8')
        calls = Path(runner.directory.name) / 'calls'
        answer = json.dumps({'write': {'read_back': {'release_sha256': self.RELEASE_SHA256}}}) + '\n'
        recorder(runner.base / 'venv' / 'bin' / 'distroless-factory', calls, answer, code)
        code, out, _ = runner.run(step('approve-dev.yml', 'approve-dev', self.STEP)['run'], DISPATCH_RELEASE=release,
                                  TRIGGERING_ACTOR='owner', ACTOR_ID='1', APPROVED_AT='2026-10-19T11:00:00Z')
        self.assertFalse((runner.base / 'identity' / 'approve' / 'oidc-token').exists())
        argv = calls.read_text(encoding='utf-8').splitlines() if calls.exists() else None
        return runner, code, out, argv

    def test_the_approval_gives_one_member_digest_per_pair_and_never_an_alias(self):
        script = step('approve-dev.yml', 'approve-dev', self.STEP)['run']
        self.assertIn('member_digests+=(--member-digest "$pair")', script)
        self.assertIn('"${member_digests[@]}"', script)
        self.assertNotRegex(TEXTS['approve-dev.yml'], r'--go-(dev-)?digest')

    def test_the_call_has_one_member_digest_per_member_whatever_their_number(self):
        for unit, members in UNITS + SYNTHETIC:
            pairs = [(name, digest(index + 1)) for index, name in enumerate(members)]
            with self.subTest(unit=unit, members=len(members)):
                runner, code, out, argv = self.write(pairs)
                self.assertEqual(code, 0, out)
                self.assertEqual(argv, ['approve', '--config', str(runner.base / 'config' / 'dev.toml'), '--env', 'DEV',
                                        '--release', 'r42346308351-a1', '--approver', 'owner:1',
                                        '--approved-at', '2026-10-19T11:00:00Z']
                                 + [item for name, value in pairs for item in ('--member-digest', f'{name}={value}')])
                summary = runner.summary.read_text(encoding='utf-8').splitlines()
                self.assertEqual(summary[1:], ['approval of r42346308351-a1 by owner (actor id 1)']
                                 + [f'{name} digest {value}' for name, value in pairs]
                                 + [f'release bytes sha256 {self.RELEASE_SHA256}'])

    def test_the_real_cli_takes_the_call_and_approves_the_registered_release_of_every_unit(self):
        # The doubles are the ones of the matrix: the writer of the CLI over the model bucket.
        approved = 0
        for unit, run, members in cells():
            with self.subTest(unit=unit.unit_id):
                _, code, out, argv = self.write(members, release=f'r{run}-a1')
                self.assertEqual(code, 0, out)
                destination = Destination()
                self.assertEqual(destination.register(run, members)[0], 0)
                code, report = destination.writer(argv)
                self.assertEqual((code, report['write']['outcome']), (0, 'CREATED'), report['write']['detail'])
                self.assertEqual(list(report['write']['read_back']['digests'].items()), members)
                self.assertEqual(len(destination.approvals()), 1)
                approved += 1
        self.assertEqual(approved, len(UNITS))

    def test_a_refused_approval_stops_the_job_with_the_exit_code_of_the_cli(self):
        pairs = [(name, digest(index + 1)) for index, name in enumerate(PAIR[1])]
        runner, code, out, argv = self.write(pairs, code=2)
        self.assertEqual(code, 2)
        self.assertIn('::error::approve ended with exit 2', out)
        self.assertNotIn('approval registered and read back', out)
        self.assertEqual((runner.base / 'run' / 'approve.exit').read_text(encoding='utf-8'), '2\n')

    def test_no_pair_means_no_call(self):
        _, code, out, argv = self.write([])
        self.assertEqual((code, argv), (1, None))
        self.assertIn('::error::no member digest to approve', out)


if __name__ == '__main__':
    unittest.main()
