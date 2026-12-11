"""build-scan-publish-dev builds, scans and publishes a batch of two or more units (R2 F-2A, #177).

Source: docs/engineering/build-scan-publish-dev-roteiro.md §7 and the request of #177 with its
addendum (a batch is published by digest; ``publish=true`` is not refused).

The steps of the workflow are read from the YAML and run here with bash, with the shell line of a
hosted runner (``-e -o pipefail``), over a temporary runner directory. What they confirm:

- the dispatch has ``units`` beside ``unit``, never both, and the first step judges only its shape;
- the members of a batch are the ones of every unit named, from the catalog of the installed CLI,
  in catalog order whatever the order given, and a selection that is not two or more whole units
  stops before anything is built;
- one unit runs as it did on the base: every step the batch did not need has the bytes of the
  base, the scan of one unit is called without the batch mode and a finding fails the job;
- in a batch every member is scanned in the batch mode, a finding is evidence, and a scan error
  or an incomplete evidence fails the job, decided by exit codes only;
- the batch is one run: one release id, one commit, and nothing derived per member;
- the build job asks for no token, reaches no AWS and writes nothing that says an image was
  published; the publish job is the one of the base and publishes every member of every unit,
  with one evidence file per member.

What stands in for what, all written in this file (no fixture file):

- ``scan_counts.py`` and ``scan_batch_summary.py`` are stand-ins that follow the interface of the
  request: exit codes and files. The real scripts are another delivery of the same item; what
  Trivy reports, and how a finding is told from an error, is proven there, not here.
- ``oci_artifact.py``, ``apko`` and ``publish_ecr.py`` are stand-ins that record their calls.
- every digest, run id and commit is a synthetic value.

No workflow runs here, no image is built, nothing is scanned and nothing is published: the
hosted runner, Trivy, apko, the OIDC token, the effective permissions and ECR stay unproven.
No network, no AWS. Standard library only.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import unittest

from tests.contracts import test_workflows_any_catalog_unit as chain

WORKFLOW = 'build-scan-publish-dev.yml'
BUILD, PUBLISH = 'build-scan', 'publish'
DOC = chain.DOCS[WORKFLOW]
TEXT = chain.TEXTS[WORKFLOW]
CHECK = 'Check the dispatch inputs'
RESOLVE = chain.RESOLVE[WORKFLOW, BUILD]
BUILD_STEP = 'Build each image to a multi-arch OCI layout'
SCAN_ONE = 'Scan each image, preserve the JSON and the severity counts'
SCAN_BATCH = 'Scan each image of the batch, a finding is evidence and an error fails the job'
DIGESTS = 'Record each index digest'
PUBLISH_STEP = 'Publish each image by digest and read it back (signed ECR API)'
UNITS = chain.UNITS
SHA = 'c' * 40
WINDOW = 'dev-v2-fixture-window'
# What only a publication can say. No file, output or summary of the build job may have them.
OF_THE_PUBLICATION = ('published_digest', 'read_back_matches', 'image_tag_sent', 'signature', 'receipt')

# SHA-256 of each step of the base 844b9159ba9bb77079b2c4c836e71d06f5fd9759, as the reader of
# these tests gives it (json.dumps of the step, keys sorted), with the #234 Python isolation
# change for the pinned CLI installation and the publish job. A step named here must still be that.
OF_THE_BASE = {
    (BUILD, 'Check out the authorized commit'): '5a2c232dd674d41b9be21053d65837149457311aca1f0618a87563e4b69d7ecc',
    (BUILD, 'Confirm the checked-out commit'): 'b6b164e00621cdb7e9b25157c031108fbf4433cf46fc560388ad42b8fe305b11',
    (BUILD, 'Set up Python'): '976bf2abaf277bc48951f75710b9ac4f8bda34e5081ba5ee52256b339ef2816c',
    (BUILD, 'Install the pinned CLI (CL-17 §5)'): 'c9871a925262bce7885e2b1982c54de89e1b81c7635eb19e92ab64be38871e15',
    (BUILD, 'Set up QEMU for arm64'): '00be380013a8d1706717747f8c6ad60e4321f75cd00a3762763e47adeffdb943',
    (BUILD, 'Record the melange version'): '1afb7e23cd4783bf71aba85281f9c0112feb39361bc3e6d3aebb1481345ccbd9',
    (BUILD, 'Generate an ephemeral melange signing key'):
        'd1a2ed3a1670319ce55383d34a889d8ce3c2a40df8569b70aa5c8b273c410fd6',
    (BUILD, 'Build the reviewed CA anchors package (amd64 + arm64)'):
        '1e461c2daf32b4f3c142d19feb6f2d64c2d6256c31b49979aa5ef63874133465',
    (BUILD, 'Install the pinned apko'): '69d9a3de3fceabce2eca6ad3e5214ec6a000c9b1b52a1a9bd67d3141fccb1b46',
    (BUILD, 'Install the pinned Trivy'): 'bb356ea1576f0cb77bb01602ab15ca98e4dde89eda1f3bcc46f20d9fc5285e16',
    (BUILD, 'Record the Trivy version'): '42138f5764db7a17a37661c1a39e64192d90b8f5e11df666d903d161d8668447',
    (BUILD, DIGESTS): 'bd43d0104bced482a8c098b0030e814d0278b9348554de4068f69f7e9509cd21',
    (BUILD, 'Preserve the SBOMs and the build inputs'):
        '7e488e7d5087673926cb4227db8aa66b6bd2b08322e81e8f57b7f3c72028191c',
    (BUILD, 'Preserve the scan evidence'): '098a9ea00be33777bbe809bd6d427bfe21e20bebe6a242918c4b36aeefe0705f',
    (BUILD, 'Preserve the OCI layouts for the publish job'):
        '5856d409a0b03144fc34e6001cdef9893f2e312f791bf2fb7be0dbcf790c446f',
}
# The scan step of one unit on the base (it had no ``if``), and the whole publish job on the base.
SCAN_ONE_OF_THE_BASE = 'bdfa82ac46429eb691629309f2876bf6dfe3387f33e6aba82f1ddcf5c4df3633'
PUBLISH_JOB_OF_THE_BASE = '81aaf2d543f7e8d9bbc0ebf10e5fcdc719f59644eaf5bfbbdee8451d88272fec'
# The build job of the base but for its steps: name, runner, time limit, permissions, outputs, env.
BUILD_JOB_HEAD_OF_THE_BASE = 'e61e0340c5887c6b25574f5431e26b5fd4593e977c2ccad01e684752ac7f058c'
# The two steps the lock of apko (#30) changed: the build, which locks once per member and builds with that file, and the
# staging, which also copies the lock and its binding. Pinned by the test of the lock, not by the base.
STAGE_STEP = 'Stage the artifacts of the members'
STEPS_THE_BATCH_CHANGED = (CHECK, RESOLVE, SCAN_ONE, SCAN_BATCH, BUILD_STEP, STAGE_STEP)
OF_THE_LOCKS = {BUILD_STEP: '5256303dd40c5e0077ae50411ed5d662ed6c5f334753bde2a4d8a1207be7d72a', STAGE_STEP: '36b531c3b3629a4d602386141d3672f3a1fd0f1cd34b31d183a4f8ac05d5e4b9'}

# --- stand-ins, as programs --------------------------------------------------------------------
# scan_counts.py OCI_LAYOUT [REPORTS_DIR] [--batch], by the interface of the request. The scenario
# says, per member, CLEAN, FINDINGS or ERROR. Without --batch: exit 0 when clean, 1 otherwise, and
# no new field. With --batch: exit 0 when both platforms were scanned, with or without a finding,
# 3 on an error, and the two new fields. ``exit`` forces an exit code; ``files`` False writes
# nothing; ``say`` is printed, to show that no text decides anything.
SCAN_COUNTS = r'''
import hashlib
import json
import os
import sys
from pathlib import Path

arguments = sys.argv[1:]
with open(os.environ['CALLS'], 'a', encoding='utf-8') as calls:
    calls.write('scan_counts ' + json.dumps(arguments) + '\n')
batch = '--batch' in arguments
positional = [item for item in arguments if item != '--batch']
member = positional[0][:-len('.oci')]
reports = Path(positional[1] if len(positional) > 1 else 'reports')
plan = json.load(open(os.environ['SCENARIO'], encoding='utf-8'))['members'][member]
state = plan['state']
if plan.get('say'):
    print(plan['say'])
    print(plan['say'], file=sys.stderr)
if plan.get('files', True):
    reports.mkdir(parents=True, exist_ok=True)
    for arch in ('amd64', 'arm64'):
        found = 3 if state == 'FINDINGS' else 0
        evidence = {'platform': 'linux/' + arch, 'layout': positional[0],
                    'index_digest': 'sha256:' + hashlib.sha256(member.encode()).hexdigest(),
                    'manifest_digest': 'sha256:' + hashlib.sha256((member + arch).encode()).hexdigest()}
        if state == 'ERROR':
            evidence['error'] = 'fixture: the scanner did not run'
        else:
            evidence.update({'exit_code': 1 if found else 0, 'scanned_architecture': arch,
                             'counts': {'CRITICAL': 0, 'HIGH': found, 'MEDIUM': 0, 'LOW': 0, 'UNKNOWN': 0}})
            (reports / ('trivy-' + arch + '.json')).write_text('{"Results": []}\n', encoding='utf-8')
        if batch:
            evidence['classification'] = state
            evidence['finding_counts'] = {'vulnerabilities': found, 'secrets': 0}
        (reports / ('evidence-' + arch + '.json')).write_text(json.dumps(evidence, indent=2) + '\n', encoding='utf-8')
if 'exit' in plan:
    sys.exit(plan['exit'])
sys.exit((0 if state in ('CLEAN', 'FINDINGS') else 3) if batch else (0 if state == 'CLEAN' else 1))
'''

# scan_batch_summary.py REPORTS_DIR MEMBERS_FILE OUT_JSON --release-id ... --units ..., by the
# interface of the request: OUT_JSON is written in every case; exit 0 when every member of the
# members file has the evidence of both platforms, classified and not ERROR; 3 otherwise.
# ``summary_exit`` of the scenario forces an exit code.
SCAN_BATCH_SUMMARY = r'''
import json
import os
import sys
from pathlib import Path

arguments = sys.argv[1:]
with open(os.environ['CALLS'], 'a', encoding='utf-8') as calls:
    calls.write('scan_batch_summary ' + json.dumps(arguments) + '\n')
reports, members_file, out = Path(arguments[0]), Path(arguments[1]), Path(arguments[2])
options = dict(zip(arguments[3::2], arguments[4::2]))
complete = True
for member in members_file.read_text(encoding='utf-8').split():
    for arch in ('amd64', 'arm64'):
        try:
            evidence = json.loads((reports / member / ('evidence-' + arch + '.json')).read_text(encoding='utf-8'))
        except (OSError, ValueError):
            evidence = {}
        complete = complete and evidence.get('classification') in ('CLEAN', 'FINDINGS')
out.write_text(json.dumps({'schema_version': 1, 'release_id': options['--release-id'], 'complete': complete}) + '\n',
               encoding='utf-8')
scenario = json.load(open(os.environ['SCENARIO'], encoding='utf-8'))
sys.exit(scenario.get('summary_exit', 0 if complete else 3))
'''

# oci_artifact.py prepare|verify LAYOUT: records the call; verify prints a digest of the name.
# FAIL names one "<command> <layout>" that ends with exit 1.
OCI_ARTIFACT = r'''
import hashlib
import os
import sys

with open(os.environ['CALLS'], 'a', encoding='utf-8') as calls:
    calls.write('oci_artifact ' + ' '.join(sys.argv[1:]) + '\n')
if ' '.join(sys.argv[1:]) == os.environ.get('FAIL', ''):
    sys.exit(1)
if sys.argv[1] == 'verify':
    print('sha256:' + hashlib.sha256(sys.argv[2].encode()).hexdigest())
'''

# apko: records the call. ``lock`` writes the file of --output from the build definition it was given (the lock the
# build then consumes); FAIL_LOCK and FAIL_BUILD name the build definition whose lock, or whose build, ends with exit 1.
# A build with --lockfile records the SHA-256 of the file it was given, from inside the build.
APKO = '''#!/bin/sh
printf 'apko %s\\n' "$*" >> "$CALLS"
command="$1"
for argument in "$@"; do
  [ "$command" = lock ] && [ "$argument" = "${FAIL_LOCK:-}" ] && exit 1
  [ "$command" = build ] && [ "$argument" = "${FAIL_BUILD:-}" ] && exit 1
  [ "$previous" = --output ] && output="$argument"
  [ "$previous" = --lockfile ] && lockfile="$argument"
  previous="$argument"
done
if [ "$command" = lock ]; then
  printf 'locked %s\\n' "$argument" > "$output"
elif [ -n "${lockfile:-}" ]; then
  printf 'apko-consumed %s\\n' "$(python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$lockfile")" >> "$CALLS"
fi
exit 0
'''

# apko_lock_binding.py sha256 FILE | bind --layout L ...: records the call; sha256 prints the hash of the file; FAIL
# names one "bind <layout>" that ends with exit 1.
LOCK_BINDING = r'''
import hashlib
import os
import sys

with open(os.environ['CALLS'], 'a', encoding='utf-8') as calls:
    calls.write('apko_lock_binding ' + ' '.join(sys.argv[1:]) + '\n')
if sys.argv[1] == 'sha256':
    print(hashlib.sha256(open(sys.argv[2], 'rb').read()).hexdigest())
    sys.exit(0)
layout = sys.argv[sys.argv.index('--layout') + 1]
if 'bind ' + layout == os.environ.get('FAIL', ''):
    sys.exit(1)
'''

# python3 of the publish step, standing for scripts/publish_ecr.py: records the call, writes the
# evidence file it was given, and ends with exit 1, writing nothing, for FAIL_REPOSITORY.
PUBLISH_ECR = '''#!/bin/sh
printf '%s\\n' "$*" >> "$CALLS"
[ "$5" = "${FAIL_REPOSITORY:-}" ] && exit 1
printf '{"fixture": true, "repository": "%s"}\\n' "$5" > "$8"
exit 0
'''


def sha256(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=True).encode()).hexdigest()


def step(job, name):
    return chain.step(WORKFLOW, job, name)


def members_of(units):
    return [name for _, members in units for name in members]


def text_of(units):
    return ' '.join(unit for unit, _ in units)


def index_digest(member):
    return 'sha256:' + hashlib.sha256(member.encode()).hexdigest()


class Hosted(chain.Runner):
    """The runner directory of the chain tests, with the shell line of a hosted runner.

    GitHub runs a ``run`` step with ``bash --noprofile --norc -e -o pipefail``; the new steps are
    run that way. ``pipeline`` is a folder that stands for pipeline/ of the checkout, with the
    stand-ins of this file as its scripts, and python3 is this interpreter.
    """

    def __init__(self, case, catalog=None):
        super().__init__(case, catalog)
        root = Path(self.directory.name)
        self.pipeline = root / 'pipeline'
        self.tools = root / 'tools'
        (self.pipeline / 'scripts').mkdir(parents=True)
        self.tools.mkdir()
        python = self.tools / 'python3'
        python.write_text(f'#!/bin/sh\nexec "{sys.executable}" "$@"\n', encoding='utf-8')
        python.chmod(0o755)
        for name, source in (('scan_counts.py', SCAN_COUNTS), ('scan_batch_summary.py', SCAN_BATCH_SUMMARY),
                             ('oci_artifact.py', OCI_ARTIFACT), ('apko_lock_binding.py', LOCK_BINDING)):
            (self.pipeline / 'scripts' / name).write_text(source, encoding='utf-8')
        apko = root / 'apko'
        apko.write_text(APKO, encoding='utf-8')
        apko.chmod(0o755)
        self.calls = root / 'calls'
        self.scenario = root / 'scenario.json'

    def members(self, names):
        (self.base / 'unit').mkdir(exist_ok=True)
        (self.base / 'unit' / 'members').write_text(''.join(f'{name}\n' for name in names), encoding='utf-8')

    def hosted(self, script, cwd=None, **env):
        self.summary.write_text('', encoding='utf-8')
        self.output.write_text('', encoding='utf-8')
        self.calls.write_text('', encoding='utf-8')
        environment = {'PATH': f'{self.tools}:/usr/bin:/bin', 'RUNNER_TEMP': str(self.temp),
                       'GITHUB_WORKSPACE': str(self.workspace), 'GITHUB_STEP_SUMMARY': str(self.summary),
                       'GITHUB_OUTPUT': str(self.output), 'LANG': 'C.UTF-8', 'CALLS': str(self.calls),
                       'SCENARIO': str(self.scenario), **env}
        if 'PYTHONPATH' in os.environ:                    # as the chain runner: where the real CLI is read from
            environment['PYTHONPATH'] = os.environ['PYTHONPATH']
        done = subprocess.run(['bash', '--noprofile', '--norc', '-e', '-o', 'pipefail', '-c', script],
                              cwd=cwd or self.pipeline, env=environment, capture_output=True, text=True,
                              timeout=120, check=False)
        return done.returncode, done.stdout, done.stderr

    def called(self):
        return self.calls.read_text(encoding='utf-8').splitlines()

    def scan(self, name, states, **env):
        """Run a scan step over the members of ``states`` (member -> state, or a whole plan)."""
        plans = {member: plan if isinstance(plan, dict) else {'state': plan} for member, plan in states.items()}
        scenario = {'members': plans}
        if 'summary_exit' in env:
            scenario['summary_exit'] = env.pop('summary_exit')
        self.scenario.write_text(json.dumps(scenario), encoding='utf-8')
        self.members(list(states))
        good = {'GITHUB_RUN_ID': '9001', 'GITHUB_RUN_ATTEMPT': '2', 'DISPATCH_SHA': SHA, 'WINDOW': WINDOW,
                'PUBLISH': 'false', 'DISPATCH_UNITS': 'unit-a unit-b', 'DISPATCH_UNIT': ''}
        return self.hosted(step(BUILD, name)['run'], **{**good, **env})

    def written(self):
        """Every file under pipeline/reports, as relative path -> text."""
        reports = self.pipeline / 'reports'
        return {str(path.relative_to(reports)): path.read_text(encoding='utf-8')
                for path in sorted(reports.rglob('*')) if path.is_file()}


def summary_call(runner, release='r9001-a2', publish='false', units='unit-a unit-b'):
    return 'scan_batch_summary ' + json.dumps(
        ['reports', str(runner.base / 'unit' / 'members'), 'reports/batch-summary.json', '--release-id', release,
         '--sha', SHA, '--window', WINDOW, '--publish', publish, '--units', units])


def scan_calls(members, batch=True):
    return ['scan_counts ' + json.dumps([f'{name}.oci', f'reports/{name}'] + (['--batch'] if batch else []))
            for name in members]


class DispatchFormTests(unittest.TestCase):
    """The inputs of the dispatch and the first step: only the shape is judged there."""

    GOOD = {'GITHUB_EVENT_NAME': 'workflow_dispatch', 'GITHUB_SHA': SHA, 'DISPATCH_SHA': SHA, 'WINDOW': WINDOW,
            'DISPATCH_UNIT': ''}

    def check(self, **changed):
        runner = Hosted(self)
        code, out, _ = runner.hosted(step(BUILD, CHECK)['run'], **{**self.GOOD, **changed})
        return code, out

    def test_the_inputs_have_units_beside_unit_and_neither_is_required(self):
        inputs = DOC['on']['workflow_dispatch']['inputs']
        self.assertEqual(list(inputs), ['sha', 'unit', 'units', 'window', 'publish'])
        for name in ('unit', 'units'):
            with self.subTest(input=name):
                self.assertEqual((inputs[name]['required'], inputs[name]['type']), (False, 'string'))
                self.assertNotIn('default', inputs[name])
        # The other three are the ones of the base.
        self.assertEqual({name: {key: value for key, value in inputs[name].items() if key != 'description'}
                          for name in ('sha', 'window', 'publish')},
                         {'sha': {'required': True, 'type': 'string'}, 'window': {'required': True, 'type': 'string'},
                          'publish': {'required': False, 'type': 'boolean', 'default': False}})

    def test_the_title_and_the_job_environment_carry_the_selection(self):
        # Exactly one of the two is given: with one unit the title is the one of the base.
        self.assertEqual(DOC['run-name'],
                         'build-scan-publish DEV ${{ inputs.unit }}${{ inputs.units }} window ${{ inputs.window }}')
        self.assertEqual(DOC['jobs'][BUILD]['env'], {'DISPATCH_SHA': '${{ inputs.sha }}',
                                                     'DISPATCH_UNIT': '${{ inputs.unit }}',
                                                     'DISPATCH_UNITS': '${{ inputs.units }}'})

    def test_a_well_formed_dispatch_of_two_or_more_units_passes_the_first_step(self):
        every = text_of(UNITS)
        for name, units in (('two units', text_of(UNITS[:2])), ('the whole catalog', every),
                            ('another order', text_of(UNITS[:3][::-1])), ('several spaces', every.replace(' ', '   ')),
                            ('names the catalog may not have', 'unit-a unit-b')):
            with self.subTest(dispatch=name):
                self.assertEqual(self.check(DISPATCH_UNITS=units), (0, 'inputs accepted\n'))

    def test_the_two_forms_are_never_combined_and_one_of_them_is_required(self):
        one, two = UNITS[0][0], text_of(UNITS[:2])
        for name, changed, reason in (
                ('unit and units', {'DISPATCH_UNIT': one, 'DISPATCH_UNITS': two},
                 'units is the form of two or more units: unit must be empty'),
                ('a blank unit and units', {'DISPATCH_UNIT': ' ', 'DISPATCH_UNITS': two},
                 'units is the form of two or more units: unit must be empty'),
                ('neither', {'DISPATCH_UNIT': '', 'DISPATCH_UNITS': ''}, 'unit must be one unit id'),
                ('neither, units not even set', {'DISPATCH_UNIT': ''}, 'unit must be one unit id')):
            with self.subTest(dispatch=name):
                code, out = self.check(**changed)
                self.assertEqual(code, 1, out)
                self.assertEqual(out, f'::error::{reason}' + ('' if 'empty' in reason else ', ^[a-z0-9][a-z0-9-]{0,62}$')
                                 + '\n')

    def test_units_that_are_not_two_or_more_names_separated_by_spaces_stop_the_first_step(self):
        one, other = UNITS[0][0], UNITS[1][0]
        for bad in (one, f'{one},{other}', f'{one}\t{other}', f'{one}\n{other}', f' {one} {other}', f'{one} {other} ',
                    '   ', f'{one.upper()} {other}', f'{one} {other};id', f'$({one}) {other}', f'{one} -{other}',
                    f'{one} {other}/..', f'{one} ' + 'a' * 64, f'"{one} {other}"', f'{one}  ,{other}'):
            with self.subTest(units=bad):
                code, out = self.check(DISPATCH_UNITS=bad)
                self.assertEqual((code, out), (1, '::error::units must be two or more unit ids separated by spaces\n'))

    def test_the_other_checks_of_the_first_step_still_judge_a_batch(self):
        two = text_of(UNITS[:2])
        for name, changed, reason in (('another event', {'GITHUB_EVENT_NAME': 'push'}, 'only a manual dispatch'),
                                      ('a window that is not one', {'WINDOW': 'A window'}, 'window does not match'),
                                      ('a short sha', {'DISPATCH_SHA': 'c' * 39}, 'sha must be 40'),
                                      ('another commit', {'GITHUB_SHA': 'd' * 40}, 'sha is not the head')):
            with self.subTest(dispatch=name):
                code, out = self.check(DISPATCH_UNITS=two, **changed)
                self.assertEqual(code, 1)
                self.assertIn(f'::error::{reason}', out)
                self.assertNotIn('inputs accepted', out)

    def test_publish_is_not_judged_by_the_first_step_and_a_batch_may_be_published(self):
        # Addendum of #177: the publication of a batch is in scope. The first step reads no
        # publish value, so it accepts a batch the same with true as with false.
        script = step(BUILD, CHECK)['run']
        self.assertNotRegex(script, r'(?i)publish')
        two = text_of(UNITS[:2])
        for value in ('true', 'false'):
            with self.subTest(publish=value):
                self.assertEqual(self.check(DISPATCH_UNITS=two, PUBLISH=value), (0, 'inputs accepted\n'))
        self.assertEqual((DOC['jobs'][PUBLISH]['if'], DOC['jobs'][PUBLISH]['needs']), ('${{ inputs.publish }}', BUILD))


class SelectionTests(unittest.TestCase):
    """The step that resolves the selection, run against the real CLI and against a stand-in."""

    REFUSED = '::error::the dispatched units are not two or more units of the catalog of the installed CLI'

    def resolve(self, runner, **env):
        return runner.hosted(step(BUILD, RESOLVE)['run'], cwd=runner.directory.name,
                             PATH=f'{Path(sys.executable).parent}:/usr/bin:/bin', **{'DISPATCH_UNIT': '', **env})

    def outputs(self, runner):
        return runner.output.read_text(encoding='utf-8')

    def test_the_members_of_every_unit_named_come_from_the_catalog_in_catalog_order(self):
        cases = [(f'{first[0]} and {second[0]}', [first, second], False) for first, second in zip(UNITS, UNITS[1:])]
        cases += [('the whole catalog', UNITS, False), ('the whole catalog, backwards', UNITS, True),
                  ('the first and the last, backwards', [UNITS[0], UNITS[-1]], True)]
        self.assertGreater(len(cases), 3)
        for name, units, backwards in cases:
            with self.subTest(units=name):
                given = text_of(units[::-1] if backwards else units)
                runner = Hosted(self)
                code, out, err = self.resolve(runner, DISPATCH_UNITS=given)
                self.assertEqual((code, err), (0, ''), out)
                # Catalog order, whatever the order given: what is built never depends on it.
                self.assertEqual(runner.lines('members'), members_of(units))
                self.assertEqual(self.outputs(runner), 'batch=true\n')
                self.assertEqual(runner.summary.read_text(encoding='utf-8'),
                                 f'units {given}: {" ".join(members_of(units))}\n')

    def test_one_unit_is_not_a_batch(self):
        for unit, members in UNITS:
            with self.subTest(unit=unit):
                runner = Hosted(self)
                code, out, err = self.resolve(runner, DISPATCH_UNIT=unit)
                self.assertEqual((code, err), (0, ''), out)
                self.assertEqual(runner.lines('members'), list(members))
                self.assertEqual(self.outputs(runner), 'batch=false\n')
                self.assertEqual(runner.summary.read_text(encoding='utf-8'), f'unit {unit}: {" ".join(members)}\n')

    def test_a_selection_that_is_not_two_or_more_whole_units_stops_before_any_build(self):
        (one, members), (other, _) = chain.PAIR, chain.OTHER
        bad = {'a unit the catalog does not have': f'{one} {chain.OUTSIDE}', 'a member named as a unit': f'{one} {members[-1]}',
               'only members': ' '.join(members), 'a unit twice': f'{one} {one}', 'a unit twice among others': f'{one} {other} {one}',
               'one unit named as units': one, 'a command': f'{one} {other};id', 'a path': f'{one} ../{other}',
               'an upper-case name': f'{one} {other.upper()}'}
        for name, value in bad.items():
            with self.subTest(units=name):
                runner = Hosted(self)
                code, out, _ = self.resolve(runner, DISPATCH_UNITS=value)
                self.assertEqual((code, out), (1, self.REFUSED + '\n'))
                # Nothing to build from: no member, no output that says batch, no summary.
                self.assertFalse(runner.lines('members'))
                self.assertEqual((self.outputs(runner), runner.summary.read_text(encoding='utf-8')), ('', ''))

    def test_no_selection_is_refused_as_no_unit(self):
        runner = Hosted(self)
        code, out, _ = self.resolve(runner, DISPATCH_UNITS='')
        self.assertEqual((code, out), (1, '::error::the dispatched unit is not one unit of the catalog of the installed CLI\n'))
        self.assertEqual(self.outputs(runner), '')

    def test_a_member_of_any_unit_without_a_build_definition_stops_the_job(self):
        units = [chain.PAIR, chain.OTHER] if UNITS.index(chain.PAIR) < UNITS.index(chain.OTHER) else [chain.OTHER, chain.PAIR]
        for absent in members_of(units):
            with self.subTest(absent=absent):
                runner = Hosted(self)
                runner.workspace = Path(runner.directory.name) / 'workspace'
                shutil.copytree(chain.ROOT / 'pipeline' / 'frameworks', runner.workspace / 'pipeline' / 'frameworks')
                shutil.copytree(chain.ROOT / 'pipeline' / 'scripts', runner.workspace / 'pipeline' / 'scripts')
                (runner.workspace / 'pipeline' / 'frameworks' / f'{absent}.yaml').unlink()
                code, out, _ = self.resolve(runner, DISPATCH_UNITS=text_of(units))
                self.assertEqual(code, 1)
                self.assertIn(f'::error::the member {absent} has no pipeline/frameworks/{absent}.yaml', out)
                self.assertEqual(self.outputs(runner), '')

    def test_a_batch_takes_units_of_any_number_of_members(self):
        # A catalog no release has, with units of one, two and three members: the catalog of the
        # installed CLI decides the members, and no step assumes how many a unit has.
        for units in (chain.SYNTHETIC, chain.SYNTHETIC[:2], chain.SYNTHETIC[1:], [chain.SYNTHETIC[0], chain.SYNTHETIC[2]]):
            with self.subTest(units=text_of(units)):
                runner = Hosted(self, chain.SYNTHETIC)
                runner.workspace = Path(runner.directory.name) / 'workspace'
                shutil.copytree(chain.ROOT / 'pipeline' / 'scripts', runner.workspace / 'pipeline' / 'scripts')
                (runner.workspace / 'pipeline' / 'frameworks').mkdir()
                for name in members_of(chain.SYNTHETIC):
                    (runner.workspace / 'pipeline' / 'frameworks' / f'{name}.yaml').write_text('', encoding='utf-8')
                code, out, err = self.resolve(runner, DISPATCH_UNITS=text_of(units[::-1]))
                self.assertEqual((code, err), (0, ''), out)
                self.assertEqual(runner.lines('members'), members_of(units))
                self.assertEqual(self.outputs(runner), 'batch=true\n')

    def test_the_members_come_from_the_helper_the_register_uses_and_from_nothing_else(self):
        script = step(BUILD, RESOLVE)['run']
        self.assertEqual(step(BUILD, RESOLVE)['id'], 'selection')
        called = re.findall(r'catalog_unit\.py" ([a-z-]+) \\\n\s+"\$base/venv/bin/distroless-factory" "\$(\w+)"', script)
        self.assertEqual(called, [('members', 'DISPATCH_UNIT'), ('members-of-units', 'DISPATCH_UNITS')])
        self.assertEqual(script.count('> "$base/unit/members"'), 2)
        # The same mode of the same helper as the register wrapper; no list and no unit is written.
        self.assertIn('catalog_unit.py" members-of-units', chain.TEXTS['release-register-dev.yml'])
        self.assertEqual(chain.names_of(chain.code_lines(TEXT)), [])
        # The only thing that says batch is this step, after the helper accepted the selection.
        self.assertEqual(re.findall(r'^\s*(batch=\w+|echo "batch=\$\{batch\}" >> "\$GITHUB_OUTPUT")$', script, re.M),
                         ['batch=false', 'batch=true', 'echo "batch=${batch}" >> "$GITHUB_OUTPUT"'])


UPSTREAM_BUILD = 'Build the upstream runtime package when selected'
UPSTREAM_SCAN = 'Check the upstream runtime identity and vulnerabilities'
UPSTREAM_STEPS = (UPSTREAM_BUILD, UPSTREAM_SCAN)


class OneUnitIsUnchangedTests(unittest.TestCase):
    """The regression: with one unit the workflow has the steps, the scan and the gate of the base."""

    def test_every_step_the_batch_did_not_need_has_the_bytes_of_the_base(self):
        names = [item['name'] for item in chain.steps(WORKFLOW, BUILD)]
        self.assertEqual(sorted(names), sorted([name for _, name in OF_THE_BASE] + list(STEPS_THE_BATCH_CHANGED) + list(UPSTREAM_STEPS)))
        for (job, name), expected in OF_THE_BASE.items():
            with self.subTest(job=job, step=name):
                self.assertEqual(sha256(step(job, name)), expected)

    def test_the_two_steps_of_the_lock_are_exactly_these(self):
        for name, expected in OF_THE_LOCKS.items():
            with self.subTest(step=name):
                self.assertEqual(sha256(step(BUILD, name)), expected)

    def test_the_steps_are_the_ones_of_the_base_in_the_same_order_with_one_more(self):
        names = [item['name'] for item in chain.steps(WORKFLOW, BUILD)]
        self.assertEqual(names.index(SCAN_BATCH), names.index(SCAN_ONE) + 1)
        self.assertEqual([name for name in names if name not in (SCAN_BATCH, *UPSTREAM_STEPS)],
                         [CHECK, 'Check out the authorized commit', 'Confirm the checked-out commit', 'Set up Python',
                          'Install the pinned CLI (CL-17 §5)', RESOLVE, 'Set up QEMU for arm64',
                          'Record the melange version', 'Generate an ephemeral melange signing key',
                          'Build the reviewed CA anchors package (amd64 + arm64)', 'Install the pinned apko', BUILD_STEP,
                          'Install the pinned Trivy', 'Record the Trivy version', SCAN_ONE, DIGESTS,
                          'Stage the artifacts of the members', 'Preserve the SBOMs and the build inputs',
                          'Preserve the scan evidence', 'Preserve the OCI layouts for the publish job'])

    def test_the_scan_of_one_unit_is_the_step_of_the_base_but_for_its_condition(self):
        scan = dict(step(BUILD, SCAN_ONE))
        self.assertEqual(scan.pop('if'), "${{ steps.selection.outputs.batch != 'true' }}")
        self.assertEqual(sha256(scan), SCAN_ONE_OF_THE_BASE)

    def test_the_build_job_is_the_one_of_the_base_but_for_the_units_of_the_dispatch(self):
        head = {key: value for key, value in DOC['jobs'][BUILD].items() if key != 'steps'}
        head['env'] = {key: value for key, value in head['env'].items() if key != 'DISPATCH_UNITS'}
        self.assertEqual(sha256(head), BUILD_JOB_HEAD_OF_THE_BASE)
        self.assertEqual(sorted(DOC['jobs']), [BUILD, PUBLISH])

    def test_exactly_one_of_the_two_scan_steps_runs_whatever_the_selection_said(self):
        # The two conditions read the same output and are the negation of each other, so the scan
        # is never skipped and never run twice; anything but the text true is the scan of one unit,
        # the one where a finding fails the job.
        one, batch = step(BUILD, SCAN_ONE)['if'], step(BUILD, SCAN_BATCH)['if']
        self.assertEqual((one, batch), ("${{ steps.selection.outputs.batch != 'true' }}",
                                        "${{ steps.selection.outputs.batch == 'true' }}"))
        conditions = [item['if'] for item in chain.steps(WORKFLOW, BUILD) if 'if' in item]
        self.assertEqual(sorted(conditions), sorted([one, batch, '${{ !cancelled() }}']))
        self.assertNotIn('continue-on-error', TEXT)

    def test_one_unit_is_scanned_without_the_batch_mode_and_a_finding_fails_the_job(self):
        members = list(chain.PAIR[1])
        for name, states, code in (('clean', ['CLEAN', 'CLEAN'], 0), ('a finding in the first', ['FINDINGS', 'CLEAN'], 1),
                                   ('a finding in the last', ['CLEAN', 'FINDINGS'], 1), ('an error', ['CLEAN', 'ERROR'], 1)):
            with self.subTest(scan=name):
                runner = Hosted(self)
                found = runner.scan(SCAN_ONE, dict(zip(members, states)), DISPATCH_UNIT=chain.PAIR[0], DISPATCH_UNITS='')
                self.assertEqual(found[0], code, found)
                # Every member is scanned, never in the batch mode, and no summary of a batch is asked.
                self.assertEqual(runner.called(), scan_calls(members, batch=False))
                self.assertEqual(sorted(runner.written()),
                                 sorted(f'{member}/{kind}-{arch}.json' for member, state in zip(members, states)
                                        for arch in ('amd64', 'arm64')
                                        for kind in (('evidence',) if state == 'ERROR' else ('evidence', 'trivy'))))
                self.assertNotIn('classification', ''.join(runner.written().values()))
                self.assertEqual(runner.summary.read_text(encoding='utf-8'), '')
                if code:
                    self.assertIn('::error::Trivy reported findings or failed; see the evidence artifact', found[1])


UPSTREAM_GATE = r'''
import argparse
import json
import os
from pathlib import Path
import sys

parser = argparse.ArgumentParser()
parser.add_argument('command', choices=('build', 'scan'))
parser.add_argument('--members', required=True)
parser.add_argument('--reports', required=True)
parser.add_argument('--source-revision')
args = parser.parse_args()
if args.command == 'scan' and not args.source_revision:
    sys.exit(2)
members = Path(args.members).read_text(encoding='utf-8').splitlines()
if not members:
    sys.exit(2)
with open(os.environ['CALLS'], 'a', encoding='utf-8') as calls:
    calls.write('upstream ' + args.command + '\n')
reports = Path(args.reports)
reports.mkdir(parents=True)
(reports / 'decision.json').write_text(json.dumps({'fixture': True, 'members': members}), encoding='utf-8')
sys.exit(int(os.environ.get('UPSTREAM_EXIT', '0')))
'''
# The .NET route A helper has the same command interface; its stand-in records "dotnet <command>".
DOTNET_GATE = UPSTREAM_GATE.replace("'upstream '", "'dotnet '").replace('UPSTREAM_EXIT', 'DOTNET_EXIT')


# The reason the real gate gives for each assessment input of the retention test: the assessment itself, never an earlier
# step (the selection or the release of the recipe, which the test gives from the checkout).
RETAINED = {'missing': 'assessment ausente, não regular ou excessivo',
            'invalid-claim': 'schema de cobertura inválido ou campos não reconhecidos'}


class UpstreamGateSequenceTests(unittest.TestCase):
    """Run the actual shell steps: a complementary gate error cannot reach the digest output.

    The helper here is a stand-in for its command interface; executable analysis belongs to
    the helper's own tests. These cases verify the workflow's ordering and shell error handling.
    """

    def runner(self):
        runner = Hosted(self)
        runner.members(('nodejs22', 'nodejs22-dev'))
        runner.workspace = Path(runner.directory.name)
        (runner.pipeline / 'scripts' / 'node_gate.py').write_text(UPSTREAM_GATE, encoding='utf-8')
        (runner.pipeline / 'scripts' / 'dotnet_gate.py').write_text(DOTNET_GATE, encoding='utf-8')
        return runner

    def test_the_source_check_precedes_image_build_and_the_gate_precedes_digest_recording(self):
        names = [item['name'] for item in chain.steps(WORKFLOW, BUILD)]
        self.assertLess(names.index('Build the reviewed CA anchors package (amd64 + arm64)'), names.index(UPSTREAM_BUILD))
        self.assertLess(names.index(UPSTREAM_BUILD), names.index(BUILD_STEP))
        self.assertLess(names.index(SCAN_ONE), names.index(UPSTREAM_SCAN))
        self.assertLess(names.index(SCAN_BATCH), names.index(UPSTREAM_SCAN))
        self.assertLess(names.index(UPSTREAM_SCAN), names.index(DIGESTS))
        for name, command, reports in ((UPSTREAM_BUILD, 'build', 'node-source'),
                                       (UPSTREAM_SCAN, 'scan', 'node-complement')):
            with self.subTest(step=name):
                item = step(BUILD, name)
                self.assertNotIn('if', item)
                self.assertNotIn('continue-on-error', item)
                self.assertIn('node_gate.py" ' + command, item['run'])
                self.assertIn('--members "$RUNNER_TEMP/factory-v2/unit/members"', item['run'])
                self.assertIn('--reports "$GITHUB_WORKSPACE/pipeline/reports/' + reports + '"', item['run'])
                if command == 'scan':
                    self.assertIn('--source-revision "$DISPATCH_SHA"', item['run'])
        # The .NET route A check runs in the same step, after the Node one and before any image.
        run = step(BUILD, UPSTREAM_BUILD)['run']
        dotnet = run.index('dotnet_gate.py" build')
        self.assertLess(run.index('node_gate.py" build'), dotnet)
        self.assertEqual(run[dotnet:].split('\n')[1:4], [
            '  --members "$RUNNER_TEMP/factory-v2/unit/members" \\',
            '  --reports "$GITHUB_WORKSPACE/pipeline/reports/dotnet-source" \\',
            '  --source-revision "$DISPATCH_SHA"'])

    def test_a_failed_dotnet_check_stops_before_any_image_build(self):
        script = step(BUILD, UPSTREAM_BUILD)['run'] + '\n' + step(BUILD, BUILD_STEP)['run']
        for code in (0, 1, 2):
            with self.subTest(dotnet_exit=code):
                runner = self.runner()
                result = runner.hosted(script, UPSTREAM_EXIT='0', DOTNET_EXIT=str(code), DISPATCH_SHA=SHA,
                                         GITHUB_RUN_ID='9001', GITHUB_RUN_ATTEMPT='1')
                self.assertEqual(result[0], code, result)
                self.assertEqual(runner.called()[:2], ['upstream build', 'dotnet build'])
                self.assertEqual(any(call.startswith('apko ') for call in runner.called()), code == 0)
                if code:
                    self.assertEqual(runner.called(), ['upstream build', 'dotnet build'])

    def test_a_failed_source_check_stops_before_any_image_build(self):
        script = step(BUILD, UPSTREAM_BUILD)['run'] + '\n' + step(BUILD, BUILD_STEP)['run']
        for code in (0, 1, 2):
            with self.subTest(helper_exit=code):
                runner = self.runner()
                result = runner.hosted(script, UPSTREAM_EXIT=str(code), DISPATCH_SHA=SHA,
                                         GITHUB_RUN_ID='9001', GITHUB_RUN_ATTEMPT='1')
                self.assertEqual(result[0], code, result)
                self.assertEqual(runner.called()[0], 'upstream build')
                self.assertEqual(any(call.startswith('apko ') for call in runner.called()), code == 0)
                if code:
                    self.assertEqual(runner.called(), ['upstream build'])

    def test_a_failed_gate_keeps_its_evidence_and_never_records_a_digest(self):
        script = step(BUILD, UPSTREAM_SCAN)['run'] + '\n' + step(BUILD, DIGESTS)['run']
        for code in (0, 1, 2):
            with self.subTest(helper_exit=code):
                runner = self.runner()
                result = runner.hosted(script, UPSTREAM_EXIT=str(code), DISPATCH_SHA=SHA,
                                         GITHUB_RUN_ID='9001', GITHUB_RUN_ATTEMPT='1')
                self.assertEqual(result[0], code, result)
                self.assertEqual(runner.called()[0], 'upstream scan')
                self.assertIn('node-complement/decision.json', runner.written())
                self.assertEqual(bool(runner.outputs().get('digests')), code == 0)
                if code:
                    self.assertEqual(runner.called(), ['upstream scan'])
                    self.assertEqual(runner.summary.read_text(encoding='utf-8'), '')

    def test_real_main_retains_absent_or_invalid_assessment_before_digest_and_publication(self):
        """Actual gate/main and Bash; only origin and publisher transports are doubles.

        This does not run GitHub Actions, Docker, a scanner, GPG or AWS. Source revision
        is an actual temporary Git commit, never an assessment self-approval string.
        """
        gate_source = (chain.ROOT / 'pipeline/scripts/node_gate.py').read_bytes()
        publish_name = 'Publish each image by digest and read it back (signed ECR API)'
        script = (step(BUILD, UPSTREAM_SCAN)['run'] + '\n' + step(BUILD, DIGESTS)['run'] + '\n'
                  + step(BUILD, 'Stage the artifacts of the members')['run'] + '\n'
                  + step(PUBLISH, publish_name)['run'])
        for case in ('missing', 'invalid-claim'):
            with self.subTest(input=case):
                runner = Hosted(self)
                runner.workspace = Path(runner.directory.name)
                runner.members(('nodejs22', 'nodejs22-dev'))
                (runner.pipeline / 'scripts/node_gate.py').write_bytes(gate_source)
                # What the gate reads before the assessment, byte for byte from the checkout: the selection of the units
                # on the route (route_select and its declaration, D42; the #31 gate cut) and the release the recipe names.
                # Without them the gate stops before the assessment, and the retention below would not be what fails.
                recipe = (chain.ROOT / 'pipeline/melange/image-base-nodejs-22.yaml').read_text(encoding='utf-8')
                version = re.search(r'^  version: "([0-9.]+)"', recipe, re.M).group(1)
                for relative in ('pipeline/scripts/route_select.py', 'pipeline/route-origins.json',
                                 'pipeline/frameworks/nodejs22.yaml', 'pipeline/frameworks/nodejs22-dev.yaml',
                                 'pipeline/melange/image-base-nodejs-22.yaml', f'pipeline/release/nodejs22/v{version}/PINS'):
                    target = runner.workspace / relative
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes((chain.ROOT / relative).read_bytes())
                source = runner.pipeline / 'release/nodejs22/coverage/assessment.json'
                source.parent.mkdir(parents=True)
                if case == 'invalid-claim':
                    source.write_text(json.dumps({'schema_version': 1, 'approved': True, 'result': 'SATISFIED'}))
                def git(*args):
                    process = subprocess.run(['git', '-C', str(runner.workspace), '-c', 'user.name=coverage-fixture',
                                              '-c', 'user.email=fixture@invalid', '-c', 'commit.gpgsign=false',
                                              '-c', 'core.hooksPath=/dev/null', *args],
                                             capture_output=True, text=True, check=False)
                    self.assertEqual(process.returncode, 0, process.stderr)
                    return process.stdout.strip()
                git('init', '-q')
                git('add', 'pipeline/scripts/node_gate.py')
                if case == 'invalid-claim': git('add', 'pipeline/release/nodejs22/coverage/assessment.json')
                git('commit', '-q', '-m', 'test: explicit coverage input fixture')
                revision = git('rev-parse', 'HEAD')
                origin = runner.tools / 'bash'
                origin.write_text('#!/bin/sh\ncase "$1" in */verify-release.sh) '
                                  'printf "fixture origin transport\\n"; exit 0;; esac\nexec /bin/bash "$@"\n')
                origin.chmod(0o755)
                for command in ('cp', 'mv'):
                    transport = runner.tools / command
                    transport.write_text('#!/bin/sh\nprintf "stage ' + command + ' %s\\n" "$*" >> "$CALLS"\nexit 0\n')
                    transport.chmod(0o755)
                python = runner.tools / 'python3'
                python.write_text('#!/bin/sh\ncase "$*" in *scripts/publish_ecr.py*) '
                                  'printf "publication transport\\n" >> "$CALLS"; exit 0;; esac\n'
                                  + f'exec "{sys.executable}" "$@"\n')
                python.chmod(0o755)
                code, out, err = runner.hosted(script, DISPATCH_SHA=revision,
                                               REGISTRY_ID='000000000000', UNIT_DIGESTS='nodejs22=sha256:' + 'a' * 64)
                self.assertEqual(code, 1, (out, err))
                decision = json.loads((runner.pipeline / 'reports/node-complement/decision.json').read_text())
                self.assertEqual(decision['result'], 'INDETERMINATE', decision)
                self.assertEqual(decision['reason'], RETAINED[case], decision)
                self.assertEqual(runner.called(), [])  # no digest reader, cp/mv staging or publication transport
                self.assertFalse(runner.output.read_text().strip())
                self.assertFalse((runner.pipeline / 'reports/publish').exists())
                self.assertFalse((runner.pipeline / 'upload-sbom').exists())
                self.assertFalse((runner.pipeline / 'upload-layouts').exists())
                self.assertEqual((runner.pipeline / 'scripts/node_gate.py').read_bytes(), gate_source)


class BatchScanTests(unittest.TestCase):
    """The scan step of a batch, run over stand-ins: only exit codes decide, and every member is scanned."""

    MEMBERS = ['alpha', 'alpha-dev', 'beta', 'gamma', 'gamma-dev', 'gamma-debug']

    def clean(self, **changed):
        return {**{member: 'CLEAN' for member in self.MEMBERS}, **changed}

    def test_every_member_is_scanned_in_the_batch_mode_and_the_summary_is_asked_once(self):
        runner = Hosted(self)
        code, out, err = runner.scan(SCAN_BATCH, self.clean())
        self.assertEqual((code, err), (0, ''), out)
        self.assertEqual(runner.called(), scan_calls(self.MEMBERS) + [summary_call(runner)])
        self.assertEqual(sorted(runner.written()),
                         sorted(['batch-summary.json'] + [f'{member}/{kind}-{arch}.json' for member in self.MEMBERS
                                                         for kind in ('evidence', 'trivy') for arch in ('amd64', 'arm64')]))
        self.assertEqual(out, 'batch r9001-a2: the scan evidence of 6 members is complete; findings, if any, are evidence\n')

    def test_a_finding_in_any_member_does_not_fail_the_job(self):
        for found in (self.MEMBERS[:1], self.MEMBERS[-1:], self.MEMBERS[1:4], self.MEMBERS):
            with self.subTest(findings_in=found):
                runner = Hosted(self)
                code, out, err = runner.scan(SCAN_BATCH, self.clean(**{member: 'FINDINGS' for member in found}))
                self.assertEqual((code, err), (0, ''), out)
                self.assertNotIn('::error::', out)
                self.assertEqual(runner.called(), scan_calls(self.MEMBERS) + [summary_call(runner)])

    def test_a_scan_error_in_any_member_fails_the_job_after_every_member_was_scanned(self):
        for failed in ([self.MEMBERS[0]], [self.MEMBERS[2]], [self.MEMBERS[-1]], self.MEMBERS[::2]):
            with self.subTest(errors_in=failed):
                runner = Hosted(self)
                states = self.clean(**{member: 'ERROR' for member in failed}, **{self.MEMBERS[1]: 'FINDINGS'})
                code, out, _ = runner.scan(SCAN_BATCH, states)
                self.assertEqual(code, 1, out)
                # Not stopped at the first error: the evidence of every member exists and the summary ran.
                self.assertEqual(runner.called(), scan_calls(self.MEMBERS) + [summary_call(runner)])
                self.assertEqual({name.split('/')[0] for name in runner.written()} - {'batch-summary.json'}, set(self.MEMBERS))
                for member in self.MEMBERS:
                    line = f'::error::the scan of {member} ended with exit 3: a scan error, not a finding\n'
                    self.assertEqual(line in out, member in failed)
                self.assertIn(f'::error::the scan of {len(failed)} member(s) of the batch ended in error', out)
                self.assertNotIn('is complete', out)

    def test_any_exit_code_of_the_scan_but_zero_is_an_error(self):
        # 1 is the code of a finding without the batch mode, and of a fatal Trivy; 2 is a usage
        # error; in a batch none of them is a finding. A forced 0 is the only one that passes.
        for forced in (1, 2, 3, 4, 70, 126, 130, 137, 255):
            with self.subTest(exit=forced):
                runner = Hosted(self)
                code, out, _ = runner.scan(SCAN_BATCH, self.clean(beta={'state': 'FINDINGS', 'exit': forced}), summary_exit=0)
                self.assertEqual(code, 1, out)
                self.assertIn(f'::error::the scan of beta ended with exit {forced}: a scan error, not a finding', out)
                self.assertEqual(runner.called(), scan_calls(self.MEMBERS) + [summary_call(runner)])
        runner = Hosted(self)
        self.assertEqual(runner.scan(SCAN_BATCH, self.clean(beta={'state': 'FINDINGS', 'exit': 0}))[0], 0)

    def test_an_evidence_the_summary_does_not_accept_fails_the_job_by_its_exit_code(self):
        # The scans all ended with 0, and the summary says the evidence is not complete (3) or
        # was called wrongly (2): the job fails. A member whose scan wrote nothing is such a case.
        for name, states, forced in (('exit 3', self.clean(), 3), ('exit 2', self.clean(), 2), ('exit 1', self.clean(), 1),
                                     ('a member without evidence', self.clean(beta={'state': 'CLEAN', 'files': False}), None),
                                     ('a member classified as an error by the files',
                                      self.clean(gamma={'state': 'ERROR', 'exit': 0}), None)):
            with self.subTest(summary=name):
                runner = Hosted(self)
                extra = {} if forced is None else {'summary_exit': forced}
                code, out, _ = runner.scan(SCAN_BATCH, states, **extra)
                self.assertEqual(code, 1, out)
                self.assertIn(f'::error::the batch summary ended with exit {3 if forced is None else forced}: '
                              'the scan evidence is not complete', out)
                self.assertNotIn('is complete;', out)
                self.assertIn('batch-summary.json', runner.written())

    def test_the_text_of_a_log_decides_nothing(self):
        alarming = 'FATAL ERROR: scan failed, exit 3, vulnerabilities found'
        runner = Hosted(self)
        code, out, _ = runner.scan(SCAN_BATCH, self.clean(alpha={'state': 'CLEAN', 'say': alarming}))
        self.assertEqual(code, 0, out)
        calm = '0 vulnerabilities, scan clean, exit 0'
        runner = Hosted(self)
        code, out, _ = runner.scan(SCAN_BATCH, self.clean(alpha={'state': 'ERROR', 'say': calm}))
        self.assertEqual(code, 1, out)
        script = step(BUILD, SCAN_BATCH)['run']
        self.assertNotRegex(script, r'grep|\$\(python3 -B scripts/scan|2>&1|tee ')

    def test_the_job_summary_has_the_inputs_as_received_and_what_the_scan_found(self):
        runner = Hosted(self)
        units = 'unit-b   unit-a'                              # as received: not sorted, not normalized
        states = self.clean(**{'alpha-dev': 'FINDINGS'})
        code, out, _ = runner.scan(SCAN_BATCH, states, DISPATCH_UNITS=units, PUBLISH='true', GITHUB_RUN_ID='777',
                                   GITHUB_RUN_ATTEMPT='3')
        self.assertEqual(code, 0, out)
        self.assertEqual(runner.called()[-1], summary_call(runner, release='r777-a3', publish='true', units=units))
        lines = runner.summary.read_text(encoding='utf-8').splitlines()
        self.assertEqual(lines[:10], ['### Batch r777-a3', '', '- release: r777-a3', f'- sha: {SHA}',
                                      f'- units, as received: {units}', f'- window: {WINDOW}',
                                      '- publish, as received: true', '- members with a scan error: 0',
                                      '- exit of the batch summary: 0', ''])
        self.assertEqual(lines[10], '| member | platform | index digest | classification | CRITICAL | HIGH | MEDIUM | '
                                    'LOW | UNKNOWN | vulnerabilities | secrets |')
        self.assertEqual(lines[11], '|' + ' --- |' * 11)
        rows = lines[12:]
        self.assertEqual(rows, [f'| {member} | linux/{arch} | {index_digest(member)} | {state} | 0 | {high} | 0 | 0 | 0 '
                                f'| {high} | 0 |'
                                for member, state in states.items() for arch in ('amd64', 'arm64')
                                for high in (3 if state == 'FINDINGS' else 0,)])

    def test_the_table_marks_what_the_evidence_does_not_say_and_decides_nothing(self):
        runner = Hosted(self)
        states = self.clean(alpha={'state': 'ERROR'}, beta={'state': 'CLEAN', 'files': False})
        code, out, _ = runner.scan(SCAN_BATCH, states)
        self.assertEqual(code, 1, out)
        rows = runner.summary.read_text(encoding='utf-8').splitlines()[12:]
        self.assertEqual(rows[:2], [f'| alpha | linux/{arch} | {index_digest("alpha")} | ERROR | ? | ? | ? | ? | ? | 0 | 0 |'
                                    for arch in ('amd64', 'arm64')])
        self.assertIn('| beta | no evidence file | ? | ? | ? | ? | ? | ? | ? | ? | ? |', rows)
        self.assertIn('- members with a scan error: 1', runner.summary.read_text(encoding='utf-8'))
        # A value that is not what its column holds is shown as ?, never copied into the summary.
        runner = Hosted(self)
        runner.scan(SCAN_BATCH, self.clean())
        evidence = runner.pipeline / 'reports' / 'alpha' / 'evidence-amd64.json'
        evidence.write_text(json.dumps({'platform': '<b>x</b>', 'index_digest': 'sha256:abc | injected |',
                                        'classification': True, 'counts': {'HIGH': '7 |'}, 'finding_counts': []}),
                            encoding='utf-8')
        (runner.pipeline / 'reports' / 'alpha' / 'evidence-arm64.json').write_text('not json', encoding='utf-8')
        table = step(BUILD, SCAN_BATCH)['run'].split("<<'PY' || table=$?\n")[1].split('\nPY\n')[0]
        done = subprocess.run([sys.executable, '-I', '-B', '-', str(runner.base / 'unit' / 'members'), 'reports'],
                              input=table, cwd=runner.pipeline, capture_output=True, text=True, timeout=60, check=False)
        self.assertEqual((done.returncode, done.stderr), (0, ''))
        self.assertEqual(done.stdout.splitlines()[2:4], ['| alpha | ? | ? | ? | ? | ? | ? | ? | ? | ? | ? |'] * 2)

    def test_one_run_is_one_release_and_nothing_is_derived_per_member(self):
        runner = Hosted(self)
        code, out, _ = runner.scan(SCAN_BATCH, self.clean(), GITHUB_RUN_ID='123456', GITHUB_RUN_ATTEMPT='4')
        self.assertEqual(code, 0, out)
        calls = runner.called()
        # The id is r<run_id>-a<run_attempt> of the run, given once, with the one commit of the dispatch.
        self.assertEqual([call for call in calls if 'r123456-a4' in call], [summary_call(runner, release='r123456-a4')])
        self.assertEqual([call for call in calls if SHA in call], [summary_call(runner, release='r123456-a4')])
        script = step(BUILD, SCAN_BATCH)['run']
        self.assertEqual(re.findall(r'^release=.*$', script, re.M), ['release="r${GITHUB_RUN_ID}-a${GITHUB_RUN_ATTEMPT}"'])
        self.assertEqual(script.count('--release-id "$release" --sha "$DISPATCH_SHA"'), 1)
        # No step of the workflow computes a stamp, a date or an id of its own.
        for item in chain.steps(WORKFLOW, BUILD) + chain.steps(WORKFLOW, PUBLISH):
            with self.subTest(step=item['name']):
                self.assertNotRegex(item.get('run', ''), r'\bdate\b|run_started_at|\buuid|RANDOM|stamp')

    def test_the_batch_scan_reads_the_members_of_the_selection_and_keeps_the_evidence_upload(self):
        scan = step(BUILD, SCAN_BATCH)
        self.assertEqual({key: value for key, value in scan.items() if key != 'run'},
                         {'name': SCAN_BATCH, 'if': "${{ steps.selection.outputs.batch == 'true' }}", 'timeout-minutes': 15,
                          'working-directory': 'pipeline',
                          'env': {'WINDOW': '${{ inputs.window }}', 'PUBLISH': '${{ inputs.publish }}'}})
        self.assertEqual(scan['run'].count('"$RUNNER_TEMP/factory-v2/unit/members"'), 3)
        # A batch with no member is refused by the step itself.
        runner = Hosted(self)
        code, out, _ = runner.scan(SCAN_BATCH, {})
        self.assertEqual((code, out, runner.called()), (1, '::error::the batch has no member\n', []))
        # The evidence artifact is the one of the base (pinned above): uploaded even after a failure,
        # with pipeline/reports/ whole, where the summary of the batch is one more file.
        upload = step(BUILD, 'Preserve the scan evidence')
        self.assertEqual(upload['if'], '${{ !cancelled() }}')
        self.assertIn('pipeline/reports/\n', upload['with']['path'])
        self.assertIn(' reports/batch-summary.json ', scan['run'])


class NothingOfThePublicationInTheBuildJobTests(unittest.TestCase):
    """The build job has no AWS and never says an image was published; the artifacts keep their names."""

    def test_the_build_job_asks_for_no_token_and_reaches_no_aws(self):
        job = DOC['jobs'][BUILD]
        self.assertEqual(job['permissions'], {'contents': 'read'})
        self.assertEqual(DOC['permissions'], {'contents': 'read'})
        for item in job['steps']:
            with self.subTest(step=item['name']):
                text = json.dumps(item)
                self.assertNotRegex(text, r'id-token|configure-aws-credentials|aws-actions|\baws \w|publish_ecr|boto3|'
                                          r'ROLE_ARN|FACTORY_V2_DEV_ACCOUNT|\bsecrets\.|\bvars\.')
        # The only job with a token is the publish job, and only its own steps reach AWS.
        self.assertEqual(DOC['jobs'][PUBLISH]['permissions'], {'contents': 'read', 'id-token': 'write'})
        self.assertEqual(chain.code_lines(TEXT).count('id-token'), 1)
        self.assertEqual(chain.code_lines(TEXT).count('aws-actions/configure-aws-credentials@'), 1)

    def test_no_step_of_the_build_job_writes_what_only_a_publication_can_say(self):
        for item in DOC['jobs'][BUILD]['steps']:
            for word in OF_THE_PUBLICATION:
                with self.subTest(step=item['name'], word=word):
                    self.assertNotIn(word, json.dumps(item).lower())
        self.assertNotIn('reports/publish', json.dumps(DOC['jobs'][BUILD]))

    def test_a_batch_run_leaves_nothing_of_a_publication_in_its_files_or_in_its_summary(self):
        members = BatchScanTests.MEMBERS
        for publish in ('true', 'false'):
            with self.subTest(publish=publish):
                runner = Hosted(self)
                states = {member: 'FINDINGS' if index % 2 else 'CLEAN' for index, member in enumerate(members)}
                code, out, err = runner.scan(SCAN_BATCH, states, PUBLISH=publish)
                self.assertEqual(code, 0, out)
                written = runner.written()
                self.assertEqual([name for name in written if 'publish' in name], [])
                self.assertFalse((runner.pipeline / 'reports' / 'publish').exists())
                everything = (''.join(written.values()) + runner.summary.read_text(encoding='utf-8') + out + err
                              + runner.output.read_text(encoding='utf-8')).lower()
                for word in OF_THE_PUBLICATION:
                    self.assertNotIn(word, everything)
                # The value of the dispatch is in the summary as an input, and says nothing was published.
                self.assertIn(f'- publish, as received: {publish}\n', runner.summary.read_text(encoding='utf-8'))

    def test_the_artifacts_keep_their_names_and_the_batch_adds_none(self):
        uploads = {(job, item['with']['name']): item['with']['path'] for job in (BUILD, PUBLISH)
                   for item in chain.steps(WORKFLOW, job) if 'upload-artifact@' in item.get('uses', '')}
        self.assertEqual(uploads, {
            (BUILD, 'sbom-and-build-inputs-${{ github.run_attempt }}'): 'pipeline/upload-sbom/',
            (BUILD, 'scan-evidence-${{ github.run_attempt }}'):
                'pipeline/reports/\npipeline/reports-version.txt\npipeline/melange/melange-version.txt\n',
            (BUILD, 'oci-layouts-${{ github.run_attempt }}'): 'pipeline/upload-layouts/',
            (PUBLISH, 'dev-publish-preflight-r${{ github.run_id }}-a${{ github.run_attempt }}'):
                '${{ runner.temp }}/dev-publish-preflight/reports/',
            (PUBLISH, 'publish-evidence-${{ github.run_attempt }}'): 'pipeline/reports/publish/'})


class BatchBuildTests(unittest.TestCase):
    """The build, the digests and the staging over the members of several units, with stand-ins."""

    UNITS = UNITS[:3]

    def build(self, members, **env):
        runner = Hosted(self)
        runner.members(members)
        env = {'GITHUB_RUN_ID': '9001', 'GITHUB_RUN_ATTEMPT': '2', 'DISPATCH_SHA': SHA, **env}
        return runner, runner.hosted(step(BUILD, BUILD_STEP)['run'], **env)

    def test_every_member_of_every_unit_is_locked_once_built_with_that_lock_prepared_and_bound(self):
        members = members_of(self.UNITS)
        runner, (code, out, err) = self.build(members)
        self.assertEqual((code, err), (0, ''), out)
        expected = []
        for name in members:
            lock = f'{name}.oci/apko.lock.json'
            digest = hashlib.sha256(f'locked frameworks/{name}.yaml\n'.encode()).hexdigest()
            expected += [f'apko lock --arch x86_64,aarch64 --repository-append melange/packages --keyring-append '
                         f'melange/melange.rsa.pub --output {lock} frameworks/{name}.yaml',
                         f'apko_lock_binding sha256 {lock}',
                         f'apko build --arch x86_64,aarch64 --sbom-path {name}.oci/sbom --repository-append '
                         f'melange/packages --keyring-append melange/melange.rsa.pub --lockfile {lock} '
                         f'frameworks/{name}.yaml localhost/image-base-{name} {name}.oci',
                         f'apko-consumed {digest}', f'oci_artifact prepare {name}.oci',
                         f'apko_lock_binding bind --layout {name}.oci --member {name} --lock-sha256 {digest} '
                         f'--run 9001 --attempt 2 --sha {SHA}']
        self.assertEqual(runner.called(), expected)
        self.assertEqual(sorted(path.name for path in runner.pipeline.glob('*.oci')), sorted(f'{name}.oci' for name in members))

    def test_the_lock_is_taken_once_per_member_and_the_build_consumes_the_bytes_the_binding_pins(self):
        members = members_of(self.UNITS)
        runner, (code, out, err) = self.build(members)
        self.assertEqual((code, err), (0, ''), out)
        calls = runner.called()
        for name in members:
            lock = runner.pipeline / f'{name}.oci' / 'apko.lock.json'
            digest = hashlib.sha256(lock.read_bytes()).hexdigest()
            self.assertEqual(len([c for c in calls if c.startswith('apko lock') and f'frameworks/{name}.yaml' in c]), 1)
            self.assertIn(f'apko-consumed {digest}', calls)
            self.assertTrue(any(c.startswith(f'apko_lock_binding bind --layout {name}.oci') and f'--lock-sha256 {digest} ' in c
                                for c in calls))
            self.assertLess(calls.index(f'apko-consumed {digest}'), calls.index(f'oci_artifact prepare {name}.oci'))

    def test_a_failure_of_any_member_fails_the_whole_batch_and_builds_nothing_after_it(self):
        # No build isolation inside a batch (roteiro §7 item 3): the job stops at the member that failed.
        members = members_of(self.UNITS)
        for position, failed in enumerate(members):
            for name, env, built_through in (('the lock', {'FAIL_LOCK': f'frameworks/{failed}.yaml'}, position),
                                             ('the build', {'FAIL_BUILD': f'frameworks/{failed}.yaml'}, position + 1),
                                             ('the layout', {'FAIL': f'prepare {failed}.oci'}, position + 1),
                                             ('the binding', {'FAIL': f'bind {failed}.oci'}, position + 1)):
                with self.subTest(failed=failed, at=name):
                    runner, (code, out, _) = self.build(members, **env)
                    self.assertNotEqual(code, 0)
                    built = [call.split()[-1] for call in runner.called() if call.startswith('apko build')]
                    self.assertEqual(built, [f'{item}.oci' for item in members[:built_through]])

    def test_the_digest_of_every_member_is_recorded_in_one_output_in_catalog_order(self):
        members = members_of(self.UNITS)
        runner = Hosted(self)
        runner.members(members)
        code, out, err = runner.hosted(step(BUILD, DIGESTS)['run'])
        self.assertEqual((code, err), (0, ''), out)
        self.assertEqual(runner.called(), [f'oci_artifact verify {name}.oci' for name in members])
        lines = [f'{name}={index_digest(name + ".oci")}' for name in members]
        self.assertEqual(runner.outputs(), {'digests': lines})
        self.assertEqual(runner.summary.read_text(encoding='utf-8').splitlines(),
                         [f'{name} index {index_digest(name + ".oci")}' for name in members])
        # A member whose layout does not verify fails the job: nothing reaches the publish job.
        runner = Hosted(self)
        runner.members(members)
        self.assertNotEqual(runner.hosted(step(BUILD, DIGESTS)['run'], FAIL=f'verify {members[2]}.oci')[0], 0)
        self.assertNotIn('\nDIGESTS\n', runner.output.read_text(encoding='utf-8'))

    def test_the_artifacts_of_a_batch_have_one_level_per_member_of_every_unit(self):
        chain.check_staging(self, members_of(self.UNITS))
        chain.check_staging(self, members_of(UNITS))


class BatchPublishTests(unittest.TestCase):
    """Addendum of #177: the publish job publishes every member of a batch, with one evidence file each."""

    def publish(self, members, **env):
        runner = Hosted(self)
        python = runner.tools / 'python3'
        python.write_text(PUBLISH_ECR, encoding='utf-8')
        pairs = [(name, index_digest(name)) for name in members]
        found = runner.hosted(step(PUBLISH, PUBLISH_STEP)['run'], REGISTRY_ID='000000000000',
                              UNIT_DIGESTS=''.join(f'{name}={value}\n' for name, value in pairs), **env)
        folder = runner.pipeline / 'reports' / 'publish'
        files = sorted(path.name for path in folder.iterdir()) if folder.exists() else []
        return runner, found, pairs, files

    def test_the_publish_job_is_the_one_of_the_base(self):
        # It already published one image per line of the build job; a batch only gives it more
        # lines. Nothing of it changed: the condition, the token, the group of the destination,
        # the steps, the script it calls and the evidence it keeps.
        job = DOC['jobs'][PUBLISH]
        preflight = {'Check the DEV records bucket before publishing', 'Preserve the DEV preflight receipt and report',
                     'Confirm the retained receipt for this DEV publisher'}
        original_steps = [item for item in job['steps'] if item['name'] not in preflight]
        self.assertEqual(sha256({**job, 'steps': original_steps}), PUBLISH_JOB_OF_THE_BASE)
        self.assertEqual((job['if'], job['needs'], job['concurrency']),
                         ('${{ inputs.publish }}', BUILD, {'group': 'factory-v2-destination-DEV', 'cancel-in-progress': False}))
        self.assertEqual(job['env'], {'UNIT_DIGESTS': '${{ needs.build-scan.outputs.digests }}'})

    def test_every_member_of_every_unit_is_published_by_digest_with_its_own_evidence_file(self):
        for units in (UNITS[:2], UNITS[:3][::-1], UNITS, chain.SYNTHETIC):
            members = members_of(units)
            with self.subTest(units=text_of(units)):
                runner, (code, out, err), pairs, files = self.publish(members)
                self.assertEqual((code, err), (0, ''), out)
                # Six arguments and no more: the account, the region, the repository of the member,
                # its layout, its digest and its evidence file. No tag is ever given.
                self.assertEqual(runner.called(), [f'-B scripts/publish_ecr.py 000000000000 us-east-1 image-base-{name} '
                                                   f'{name}.oci {value} reports/publish/{name}.json' for name, value in pairs])
                self.assertEqual(files, sorted(f'{name}.json' for name in members))
                self.assertEqual(runner.summary.read_text(encoding='utf-8').splitlines(),
                                 [f'image-base-{name}: published and read back {value}' for name, value in pairs])

    def test_a_failed_publication_stops_before_the_next_member_and_keeps_the_evidence_already_written(self):
        members = members_of(UNITS[:2])
        for position, failed in enumerate(members):
            with self.subTest(failed=failed):
                runner, (code, out, _), pairs, files = self.publish(members, FAIL_REPOSITORY=f'image-base-{failed}')
                self.assertEqual(code, 1, out)
                # Nothing is written after a failure: the members after it are not attempted.
                self.assertEqual(len(runner.called()), position + 1)
                self.assertEqual(files, sorted(f'{name}.json' for name in members[:position]))
                self.assertEqual(runner.summary.read_text(encoding='utf-8').splitlines(),
                                 [f'image-base-{name}: published and read back {value}' for name, value in pairs[:position]])

    def test_the_evidence_of_the_publication_is_kept_even_after_a_failure_and_only_by_the_publish_job(self):
        upload = step(PUBLISH, 'Preserve the publish and read-back evidence')
        self.assertEqual((upload['if'], upload['with']['name'], upload['with']['path'], upload['with']['if-no-files-found']),
                         ('${{ !cancelled() }}', 'publish-evidence-${{ github.run_attempt }}', 'pipeline/reports/publish/',
                          'error'))
        writers = [(job, item['name']) for job in (BUILD, PUBLISH) for item in chain.steps(WORKFLOW, job)
                   if re.search(r'reports/publish(?:/|\s|$)', item.get('run', ''))]
        self.assertEqual(writers, [(PUBLISH, PUBLISH_STEP)])


if __name__ == '__main__':
    unittest.main()
