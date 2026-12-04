"""D8 (#210): the consumer smoke workflow, closed, and its shell blocks run over local stand-ins.

The workflow never runs here. These tests read ``.github/workflows/consumer-smoke-dev.yml`` with the YAML
subset reader of the contract tests and hold:

- the trigger (manual only), the five inputs, the permissions of each job, the group of the workflow (its
  own, never cancelled in progress, every pending run kept by ``queue: max``) and the matrix of two native
  platforms that never cancels itself;
- a closed list of steps per job; the steps shared with independent-read-dev are byte-identical to it,
  and every other shell block is admitted by its SHA-256, so a new command fails closed until reviewed;
- the account, the role and the bucket come only from ``vars.*`` (D33, which revoked the secrets of D15), only in
  the configuration and sanitizer steps, and no ``secrets.*`` is read;
- the actions are pinned by full SHA; no unit or image of the catalog is written;
- the Docker commands are only pull, image inspect, build, run, login and logout: no push, tag, delete or
  manifest command, and the registry password reaches ``docker login`` by a pipe, never by argv;
- the shell blocks, run with bash against stand-ins of ``docker``, the CLI venv and ``oidc_token.py``, refuse
  a dispatch that is not exactly the authorized head, a reference without the digest, a smoke without its
  two bases, and keep the token and the registry login off the disk whatever happens.

What it does not cover: the hosted runners and their Docker, GitHub's handling of concurrency, of the
matrix and of the artifacts, what the runner prints of the variables, IAM and AWS. No network, no AWS, no
real token, no dispatch. Standard library, bash and git only.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest

from distroless_factory.catalog.units import canonical_units, catalog_artifacts
from tests.contracts.test_promote_dev_workflow import PINS, load

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / '.github/workflows/consumer-smoke-dev.yml'
TEXT = WORKFLOW.read_text(encoding='utf-8')
DOC = load(TEXT)
SMOKE = DOC['jobs']['smoke']
SUMMARY = DOC['jobs']['summary']
VERIFY = DOC['jobs']['verify']
MODEL = load((ROOT / '.github/workflows/independent-read-dev.yml').read_text(encoding='utf-8'))
MODEL_STEPS = {step['name']: step for step in MODEL['jobs']['independent-read-dev']['steps']}
ALL_PINS = {**PINS, 'actions/download-artifact': 'd3f86a106a0bac45b974a628896c90dbdf5c8093'}
INPUTS = ('sha', 'window', 'config_sha256', 'release', 'unit')
# #55 (reservation #36/7416186407 item 2): one optional input; empty is the D8 smoke, the DEV cycle never sends it.
MODE = {'description': 'Empty for the D8 smoke; verify runs only the consumer verification (KI-40)',
        'required': False, 'type': 'string', 'default': ''}
JOBS = ('smoke', 'summary', 'verify')
JOB_CONDITIONS = {'smoke': "inputs.mode != 'verify'", 'summary': "always() && inputs.mode != 'verify'",
                  'verify': "inputs.mode == 'verify'"}
GROUP = 'factory-v2-consumer-smoke-DEV'
IDENTIFIERS = ('FACTORY_V2_DEV_ACCOUNT', 'FACTORY_V2_DEV_OPERATOR_ROLE_ARN', 'FACTORY_V2_DEV_RECORDS_BUCKET')
# The two steps that receive them (D33): GitHub prints their env header unmasked, so no other step may.
IDENTIFIER_STEPS = ('Prepare the configuration, the profiles and the helpers (shared with promote-dev)',
                    'Prepare the configuration, the profiles and the helpers of the verification (shared with promote-dev)',
                    'Sanitize the reports')
SHARED = ('Check out the authorized commit', 'Confirm the checked-out commit', 'Set up Python',
          'Extract the shared steps of promote-dev.yml', 'Install the pinned CLI (shared with promote-dev)',
          'Read back the CLI identity (shared with promote-dev)', 'Install the pinned AWS SDK (shared with promote-dev)')
SMOKE_STEPS = (
    'Check the dispatch inputs', 'Check out the authorized commit', 'Confirm the checked-out commit', 'Set up Python',
    'Extract the shared steps of promote-dev.yml', 'Install the pinned CLI (shared with promote-dev)',
    'Read back the CLI identity (shared with promote-dev)', 'Install the pinned AWS SDK (shared with promote-dev)',
    'Prepare the configuration, the profiles and the helpers (shared with promote-dev)',
    'Resolve the unit from the catalog of the installed CLI', 'Find the smoke the unit declares',
    'Resolve the members by digest and log in to the registry', 'Pull the bases by index digest and build the smoke',
    'Run the smoke without network', 'Log out of the registry and remove its configuration',
    'Write the report of this platform', 'Sanitize the reports', 'Upload the sanitized reports (retention RD-09)')
SUMMARY_STEPS = ('Check the dispatch inputs', 'Check out the authorized commit', 'Confirm the checked-out commit',
                 'Set up Python', 'Download the reports of this run', 'Summarize the platforms',
                 'Upload the summary (retention RD-09)')
VERIFY_STEPS = (
    'Check the dispatch inputs of the verification', 'Check out the authorized commit', 'Confirm the checked-out commit',
    'Set up Python', 'Extract the shared steps of promote-dev.yml', 'Install the pinned CLI (shared with promote-dev)',
    'Read back the CLI identity (shared with promote-dev)', 'Install the pinned AWS SDK (shared with promote-dev)',
    'Prepare the configuration, the profiles and the helpers of the verification (shared with promote-dev)',
    'Resolve the unit from the catalog of the installed CLI', 'Install the pinned cosign and verify its checksum',
    'Resolve the members by digest in a restricted session and log in to the registry', 'Verify the release as the consumer',
    'Log out of the registry and remove its configuration', 'Keep the resolution with the receipt', 'Sanitize the reports',
    'Upload the receipt of the verification (retention RD-09)')
# The one step allowed to reach the network directly: the download of the signer's cosign, checked by its SHA-256.
COSIGN_INSTALL = 'Install the pinned cosign and verify its checksum'
ALWAYS = {('smoke', 'Log out of the registry and remove its configuration'), ('smoke', 'Write the report of this platform'),
          ('smoke', 'Sanitize the reports'), ('smoke', 'Upload the sanitized reports (retention RD-09)'),
          ('summary', 'Summarize the platforms'), ('summary', 'Upload the summary (retention RD-09)'),
          ('verify', 'Log out of the registry and remove its configuration'), ('verify', 'Keep the resolution with the receipt'),
          ('verify', 'Sanitize the reports'), ('verify', 'Upload the receipt of the verification (retention RD-09)')}
# The reviewed shell blocks of this workflow, by SHA-256 of the run text. A changed block fails closed here.
BLOCKS = {
    'Check the dispatch inputs': '7338329f73318682db4c7015cc44abd98d4217e0a01855e5a7f598eb9643b9fe',
    'Prepare the configuration, the profiles and the helpers (shared with promote-dev)': 'cb3826b6d9911f18dc86b7e72a52df95ee02762173bf05d2636a9514ac0b7ea5',
    'Resolve the unit from the catalog of the installed CLI': '090dd319466fb227df62bad61f36452d7c3ad59065d1001d2cf07d0343a407f0',
    'Find the smoke the unit declares': 'b99f3e1e25402212c3f27fb457a5acfc81be9fc6c04b2682516291bfb8e2d68f',
    'Resolve the members by digest and log in to the registry': '3906821a2d4591e35f7a4c2ac605b48579f4c0fdad4338c8fdaa8661be971baf',
    'Pull the bases by index digest and build the smoke': '319763fcc6da89969bd473455772895b9c63220573f66b575364e49eb508aed4',
    'Run the smoke without network': '7765a1fde9074c193239fd16ef03b49b91c95f094347c0618807e0918ae7ed85',
    'Log out of the registry and remove its configuration': '35d96b7cd4045d2cdc0f7851551db0835ec016280e89b9a4045bc865f0aa1858',
    'Write the report of this platform': 'f89e79897d111bb2715a3cd74f0460c084565afd148ace473d464a0ab6f93f48',
    'Sanitize the reports': '5a6977fd6fa0147103bfcf9708d4e0c2b5a7999a544e9a0eed08df83f42523e1',
    'Summarize the platforms': 'b283312c475a28d1a3e827baa97de0b924581d423c9a0a9104334482b912cde2',
    # #55: the blocks of the job verify
    'Check the dispatch inputs of the verification': '9f6d0c5fb1ba237c056a94ec4307a3bd139bfac89eb110e529719e7c77778f5e',
    'Prepare the configuration, the profiles and the helpers of the verification (shared with promote-dev)': 'd8ea82800a14fdc8512153992ecd35a73d25803e7edb0b5e200c6fa129341c08',
    'Install the pinned cosign and verify its checksum': '1d08883d4cade46f43fddc286c4d10b9a223727722e1029f92cdd26a411e8aaf',
    'Resolve the members by digest in a restricted session and log in to the registry': 'a334e41f41c647bfae488db08bdd3962d8fab6f07ca7da941cab9bdd5e81e1ed',
    'Verify the release as the consumer': '1e9321dc027a168bea4e7e7db54f117cbdc411b47b55c915fad982bca7d89c92',
    'Keep the resolution with the receipt': '7dcb0d92ceaa62686950f8be40bd9d4e9c744c0ec072304904d613ba583e5005',
}
DOCKER_COMMANDS = {'pull', 'image', 'build', 'run', 'login', 'logout'}


def step(job, name):
    found = [s for s in DOC['jobs'][job]['steps'] if s.get('name') == name]
    if len(found) != 1:
        raise AssertionError(f'{job}: expected one step named {name!r}, found {len(found)}')
    return found[0]


def _code(text):
    return '\n'.join(line for line in text.splitlines() if not line.lstrip().startswith('#'))


def workflow_problems(text):
    """Everything that keeps a text of the workflow from the closed contract; [] for the reviewed one."""
    try:
        doc = load(text)
    except (ValueError, KeyError) as error:
        return [f'unreadable workflow: {error}']
    problems = []
    code = _code(text)
    if list(doc.get('on', {})) != ['workflow_dispatch']:
        problems.append('manual dispatch is the only trigger')
    inputs = doc.get('on', {}).get('workflow_dispatch', {}).get('inputs', {}) if isinstance(doc.get('on'), dict) else {}
    if tuple(inputs) != INPUTS + ('mode',) or inputs.get('mode') != MODE \
            or any(inputs[name] != {'description': inputs[name].get('description'), 'required': True,
                                    'type': 'string', 'default': ''} for name in INPUTS if name in inputs):
        problems.append('the inputs are sha, window, config_sha256, release and unit, required strings, and the '
                        'optional mode, empty by default')
    if doc.get('permissions') != {'contents': 'read'}:
        problems.append('the workflow permissions are contents: read')
    # queue: max (GitHub docs): up to 100 pending runs wait instead of the default single pending run that a
    # newer run replaces; with cancel-in-progress: false no run of the group is cancelled by another.
    if doc.get('concurrency') != {'group': GROUP, 'cancel-in-progress': False, 'queue': 'max'}:
        problems.append('the workflow has its own group, never cancelled in progress, every pending run kept')
    jobs = doc.get('jobs', {})
    if tuple(jobs) != JOBS:
        return problems + ['the jobs are smoke, summary and verify']
    smoke, summary, verify = jobs['smoke'], jobs['summary'], jobs['verify']
    for name, condition in JOB_CONDITIONS.items():
        if jobs[name].get('if') != condition:
            problems.append(f'{name}: the mode selects the jobs ({condition})')
    if verify.get('permissions') != {'contents': 'read', 'id-token': 'write'} or verify.get('runs-on') != 'ubuntu-24.04' \
            or 'needs' in verify or 'strategy' in verify or 'concurrency' in verify:
        problems.append('the verify job reads contents and obtains the OIDC token, on ubuntu-24.04, alone')
    if smoke.get('permissions') != {'contents': 'read', 'id-token': 'write'}:
        problems.append('the smoke job reads contents and obtains the OIDC token, nothing else')
    if summary.get('permissions') != {'contents': 'read'}:
        problems.append('the summary job reads contents, nothing else')
    if 'concurrency' in smoke or 'concurrency' in summary:
        problems.append('no job has a group of its own: the workflow group serializes the whole run')
    strategy = smoke.get('strategy', {})
    if strategy.get('fail-fast') is not False:
        problems.append('a failure on one platform never cancels the other (fail-fast: false)')
    include = strategy.get('matrix', {}).get('include') if isinstance(strategy.get('matrix'), dict) else None
    if include != [{'platform': 'linux/amd64', 'arch': 'amd64', 'runner': 'ubuntu-24.04'},
                   {'platform': 'linux/arm64', 'arch': 'arm64', 'runner': 'ubuntu-24.04-arm'}] \
            or set(strategy.get('matrix', {})) != {'include'}:
        problems.append('the matrix is linux/amd64 on ubuntu-24.04 and linux/arm64 on ubuntu-24.04-arm, native')
    if smoke.get('runs-on') != '${{ matrix.runner }}':
        problems.append('each platform runs on its own runner')
    if summary.get('needs') != 'smoke':
        problems.append('the summary needs the smoke and runs always')
    platforms = summary.get('env', {}).get('SMOKE_PLATFORMS', '').split()
    if include and platforms != [item.get('platform') for item in include]:
        problems.append('the summary expects exactly the platforms of the matrix')
    for job, names in (('smoke', SMOKE_STEPS), ('summary', SUMMARY_STEPS), ('verify', VERIFY_STEPS)):
        steps = jobs[job].get('steps', [])
        if tuple(s.get('name') for s in steps) != names:
            problems.append(f'{job}: a step outside the closed list')
            continue
        for s in steps:
            name = s.get('name')
            if s.get('continue-on-error') or s.get('if') not in (None, 'always()') \
                    or (s.get('if') == 'always()') != ((job, name) in ALWAYS):
                problems.append(f'{job}: {name}: conditional or suppressed execution not admitted')
            if name in SHARED and s != MODEL_STEPS.get(name):
                problems.append(f'{job}: {name}: shared step differs from independent-read-dev')
            elif name in BLOCKS and hashlib.sha256(s.get('run', '').encode()).hexdigest() != BLOCKS[name]:
                problems.append(f'{job}: {name}: shell block outside the reviewed list')
            if 'uses' in s:
                action, _, revision = s['uses'].partition('@')
                if ALL_PINS.get(action) != revision:
                    problems.append(f'{job}: {name}: action outside the pinned list')
    if re.search(r'\bsecrets\.', code):
        problems.append('a secret is read; account, role and bucket come from the repository variables (D33)')
    variables = re.findall(r'\bvars\.([A-Za-z0-9_]+)', code)
    if set(variables) - set(IDENTIFIERS) or re.search(r'github\.token|GITHUB_TOKEN', code):
        problems.append('a variable or token other than the three identifiers of D33')
    for job_name, job in jobs.items():
        if set(job.get('env', {})) & set(IDENTIFIERS) or 'vars.' in json.dumps(job.get('env', {})):
            problems.append(f'{job_name}: the identifiers reach every step of the job (job env)')
        for s in job.get('steps', []):
            env = s.get('env', {})
            if s.get('name') in IDENTIFIER_STEPS:
                if {k: v for k, v in env.items() if k in IDENTIFIERS} != {n: '${{ vars.%s }}' % n for n in IDENTIFIERS}:
                    problems.append(f'{job_name}: {s.get("name")}: the three identifiers come from vars')
            elif set(env) & set(IDENTIFIERS) or 'vars.' in json.dumps(s):
                problems.append(f'{job_name}: {s.get("name")}: an identifier reaches a step that does not need it')
    for command in re.findall(r'\bdocker\s+([a-z-]+)', code):
        if command not in DOCKER_COMMANDS:
            problems.append(f'docker {command} is not a command of the smoke')
    if re.search(r'\bdocker\s+image\s+(?!inspect\b)', code) or re.search(r'\b(buildx|imagetools|manifest)\b', code):
        problems.append('a docker command that writes or lists images is not admitted')
    if re.search(r'--password(?!-stdin)\b|\bdocker\s+login\b[^\n|]*\s-p\s', code):
        problems.append('a password on a command line')
    shell = '\n'.join(_code(s.get('run', '')) for job in jobs.values() for s in job.get('steps', [])
                      if s.get('name') != COSIGN_INSTALL)
    if re.search(r'(?m)^\s*(aws|curl|wget)\s', shell):
        problems.append('a command that reaches AWS or the network directly')
    for name in sorted({unit.unit_id for unit in canonical_units()} | set(catalog_artifacts())):
        if re.search(rf'(?<![a-z0-9-]){re.escape(name)}(?![a-z0-9-])', code):
            problems.append(f'{name}: a unit or an image of the catalog is written; the CLI decides them')
    return problems


class WorkflowContractTests(unittest.TestCase):
    def test_the_reviewed_workflow_holds_the_closed_contract(self):
        self.assertEqual(workflow_problems(TEXT), [])

    def test_every_reviewed_block_is_pinned(self):
        for job in JOBS:
            for s in DOC['jobs'][job]['steps']:
                if 'run' in s and s['name'] not in SHARED:
                    with self.subTest(job=job, step=s['name']):
                        self.assertIn(s['name'], BLOCKS)
                        self.assertEqual(hashlib.sha256(s['run'].encode()).hexdigest(), BLOCKS[s['name']])

    def test_the_two_guards_of_the_inputs_are_the_same_block(self):
        self.assertEqual(step('smoke', 'Check the dispatch inputs'), step('summary', 'Check the dispatch inputs'))

    def test_the_timeout_of_each_job_covers_its_steps(self):
        for job in JOBS:
            with self.subTest(job=job):
                steps = DOC['jobs'][job]['steps']
                self.assertTrue(all(isinstance(s.get('timeout-minutes'), int) for s in steps))
                self.assertGreaterEqual(DOC['jobs'][job]['timeout-minutes'], sum(s['timeout-minutes'] for s in steps))

    def test_no_unit_or_image_of_the_catalog_is_written(self):
        names = {unit.unit_id for unit in canonical_units()} | set(catalog_artifacts())
        for name in sorted(names):
            with self.subTest(name=name):
                self.assertNotRegex(TEXT, rf'(?<![a-z0-9-]){re.escape(name)}(?![a-z0-9-])')

    def test_the_identifiers_come_only_from_variables_and_only_where_needed(self):
        # Counter-proof 1 of #210 as D33 left it (D15 revoked): account, role and bucket only from vars.*, only in
        # the two steps that need them, and no secrets.*. The values appear unmasked in the env header of those
        # two steps; that exposure is declared, not prevented.
        self.assertNotRegex(TEXT, r'\bsecrets\.')
        for job in JOBS:
            for s in DOC['jobs'][job]['steps']:
                env = s.get('env', {})
                with self.subTest(job=job, step=s['name']):
                    if s['name'] in IDENTIFIER_STEPS:
                        self.assertEqual({k: v for k, v in env.items() if k in IDENTIFIERS},
                                         {name: '${{ vars.%s }}' % name for name in IDENTIFIERS})
                    else:
                        self.assertFalse(set(env) & set(IDENTIFIERS))
                        self.assertNotIn('vars.', json.dumps(s))
            self.assertFalse(set(DOC['jobs'][job].get('env', {})) & set(IDENTIFIERS))

    def test_the_identifiers_come_only_from_secrets_and_only_where_needed(self):
        """The id of 02236ee1 is kept, so no test id is removed. D33 revoked the secrets of D15, so this test now holds
        the revocation itself: no step, job or expression reads a secret. Where the variables go is the test above."""
        self.assertEqual(re.findall(r'secrets\.[A-Za-z0-9_]+', _code(TEXT)), [])
        for job in JOBS:
            self.assertNotIn('secrets.', json.dumps(DOC['jobs'][job].get('env', {})))
            for s in DOC['jobs'][job]['steps']:
                with self.subTest(job=job, step=s['name']):
                    self.assertNotIn('secrets.', json.dumps(s))

    def test_each_mutant_of_a_guard_is_refused(self):
        smoke_concurrency = 'concurrency:\n  group: factory-v2-consumer-smoke-DEV\n  cancel-in-progress: false\n  queue: max\n'
        mutants = {
            'reads a secret': TEXT.replace('${{ vars.FACTORY_V2_DEV_ACCOUNT }}', '${{ secrets.FACTORY_V2_DEV_ACCOUNT }}', 1),
            'an identifier in another step': TEXT.replace(
                '        env:\n          DOCKER_CONFIG: ${{ runner.temp }}/factory-v2/docker-config\n        run: |\n'
                '          set -euo pipefail\n          base="$RUNNER_TEMP/factory-v2"\n          label=1-inspect\n',
                '        env:\n          DOCKER_CONFIG: ${{ runner.temp }}/factory-v2/docker-config\n'
                '          FACTORY_V2_DEV_ACCOUNT: ${{ vars.FACTORY_V2_DEV_ACCOUNT }}\n        run: |\n'
                '          set -euo pipefail\n          base="$RUNNER_TEMP/factory-v2"\n          label=1-inspect\n'),
            'identifiers in the job env': TEXT.replace('      FACTORY_PUBLIC_VERSION: 0.1.0.dev0\n',
                                                       '      FACTORY_PUBLIC_VERSION: 0.1.0.dev0\n'
                                                       '      FACTORY_V2_DEV_ACCOUNT: ${{ vars.FACTORY_V2_DEV_ACCOUNT }}\n'),
            'contents write': TEXT.replace('    permissions:\n      contents: read\n      id-token: write\n',
                                           '    permissions:\n      contents: write\n      id-token: write\n'),
            'cancellation on': TEXT.replace('cancel-in-progress: false', 'cancel-in-progress: true'),
            'one pending run': TEXT.replace('  queue: max\n', ''),
            'a single queue': TEXT.replace('  queue: max\n', '  queue: single\n'),
            'destination group': TEXT.replace('group: ' + GROUP, 'group: factory-v2-destination-DEV'),
            'no group': TEXT.replace(smoke_concurrency, ''),
            'fail fast': TEXT.replace('fail-fast: false', 'fail-fast: true'),
            'summary only on success': TEXT.replace("    needs: smoke\n    # always(): the summary runs when a platform "
                                                    "failed or never ran, and then it fails too; never in mode verify.\n"
                                                    "    if: always() && inputs.mode != 'verify'\n",
                                                    "    needs: smoke\n    if: inputs.mode != 'verify'\n"),
            'report hidden on failure': TEXT.replace("        # always(): a failed platform keeps its report; the step fails "
                                                     "unless the result is PASSED.\n        if: always()\n", ''),
            'one platform': TEXT.replace('          - platform: linux/arm64\n            arch: arm64\n'
                                         '            runner: ubuntu-24.04-arm\n', ''),
            'emulated arm64': TEXT.replace('runner: ubuntu-24.04-arm', 'runner: ubuntu-24.04'),
            'a push': TEXT.replace('            docker image inspect "$reference"',
                                   '            docker push "$reference"\n            docker image inspect "$reference"'),
            'a tag': TEXT.replace('            docker image inspect "$reference"',
                                  '            docker tag "$reference" synthetic:latest\n            docker image inspect "$reference"'),
            'a password in argv': TEXT.replace('docker login --username AWS --password-stdin "$host"',
                                               'docker login --username AWS --password "$(cat)" "$host"'),
            'a schedule': TEXT.replace("on:\n", "on:\n  schedule:\n    - cron: '0 6 * * *'\n", 1),
            'an unpinned action': TEXT.replace('actions/download-artifact@d3f86a106a0bac45b974a628896c90dbdf5c8093',
                                               'actions/download-artifact@v4'),
            'a github token': TEXT.replace('          GITHUB_WORKFLOW_REF: ${{ github.workflow_ref }}\n',
                                           '          GITHUB_WORKFLOW_REF: ${{ github.workflow_ref }}\n'
                                           '          GITHUB_TOKEN: ${{ github.token }}\n', 1),
            'a pull by tag': TEXT.replace(r'@sha256:[0-9a-f]{64}$ ]] || fail "the reference', r'[@:].+$ ]] || fail "the reference'),
            'a unit in the YAML': TEXT.replace('SMOKE_UNIT: ${{ inputs.unit }}', 'SMOKE_UNIT: ' + canonical_units()[0].unit_id, 1),
        }
        for name, mutant in mutants.items():
            with self.subTest(mutant=name):
                self.assertNotEqual(mutant, TEXT)
                self.assertTrue(workflow_problems(mutant), name)


GOOD = dict(GITHUB_EVENT_NAME='workflow_dispatch', GITHUB_REPOSITORY='alric-corp/alric-containers-image-base-v2',
            GITHUB_REF='refs/heads/develop', GITHUB_SHA='c' * 40,
            GITHUB_WORKFLOW_REF='alric-corp/alric-containers-image-base-v2/.github/workflows/consumer-smoke-dev.yml'
                                '@refs/heads/develop',
            DISPATCH_SHA='c' * 40, DISPATCH_WINDOW='synthetic-window', DISPATCH_CONFIG_SHA256='d' * 64,
            SMOKE_RELEASE='r100-a2', SMOKE_UNIT='synthetic1-0', SMOKE_PLATFORM='linux/amd64', SMOKE_ARCH='amd64',
            PATH='/usr/bin:/bin', GITHUB_RUN_ID='300', GITHUB_RUN_ATTEMPT='1')


def bash(script, environ, cwd=None, stdin=None):
    return subprocess.run(['bash', '--noprofile', '--norc', '-eo', 'pipefail', '-c', script], env=environ,
                          capture_output=True, text=True, cwd=cwd, input=stdin)


class InputGuardTests(unittest.TestCase):
    """Counter-proof 3 of #210 and the edges of each input, before any checkout or token."""

    def run_guard(self, **changes):
        return bash(step('smoke', 'Check the dispatch inputs')['run'], {**GOOD, **changes})

    def test_an_exact_dispatch_of_any_unit_name_is_accepted(self):
        for unit in [unit.unit_id for unit in canonical_units()] + ['synthetic1-0']:
            with self.subTest(unit=unit):
                done = self.run_guard(SMOKE_UNIT=unit)
                self.assertEqual(done.returncode, 0, done.stdout + done.stderr)

    def test_a_dispatch_that_is_not_the_authorized_head_or_emitter_is_refused(self):
        for change in (dict(DISPATCH_SHA='b' * 40), dict(DISPATCH_SHA='C' * 40, GITHUB_SHA='C' * 40),
                       dict(DISPATCH_SHA='c' * 39), dict(DISPATCH_SHA=''), dict(GITHUB_EVENT_NAME='push'),
                       dict(GITHUB_REF='refs/heads/main'), dict(GITHUB_REPOSITORY='synthetic/fork'),
                       dict(GITHUB_WORKFLOW_REF='alric-corp/alric-containers-image-base-v2/.github/workflows/'
                                                'independent-read-dev.yml@refs/heads/develop')):
            with self.subTest(change=change):
                self.assertNotEqual(self.run_guard(**change).returncode, 0)

    def test_inputs_out_of_form_are_refused(self):
        for change in (dict(DISPATCH_WINDOW='w'), dict(DISPATCH_WINDOW='Window-1'), dict(DISPATCH_WINDOW='x; exit 0'),
                       dict(DISPATCH_CONFIG_SHA256='D' * 64), dict(DISPATCH_CONFIG_SHA256='d' * 63),
                       dict(DISPATCH_CONFIG_SHA256=''), dict(SMOKE_RELEASE='r0-a1'), dict(SMOKE_RELEASE='r1'),
                       dict(SMOKE_RELEASE='r1-a1 '), dict(SMOKE_UNIT=''), dict(SMOKE_UNIT='Go1-26'),
                       dict(SMOKE_UNIT='a b'), dict(SMOKE_UNIT='unit; exit 0'), dict(SMOKE_UNIT='-x')):
            with self.subTest(change=change):
                self.assertNotEqual(self.run_guard(**change).returncode, 0)


class CheckoutTests(unittest.TestCase):
    """Counter-proof 3 of #210 after the checkout: HEAD is the input sha, detached and clean."""

    def setUp(self):
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        self.repo = Path(holder.name)
        environ = {'PATH': '/usr/bin:/bin', 'HOME': str(self.repo), 'GIT_CONFIG_NOSYSTEM': '1'}
        for command in (['init', '-q'], ['-c', 'user.name=synthetic', '-c', 'user.email=synthetic@invalid',
                                         'commit', '-q', '--allow-empty', '-m', 'one'],
                        ['-c', 'user.name=synthetic', '-c', 'user.email=synthetic@invalid',
                         'commit', '-q', '--allow-empty', '-m', 'two']):
            subprocess.run(['git', '-C', str(self.repo), *command], check=True, env=environ, capture_output=True)
        self.head = subprocess.run(['git', '-C', str(self.repo), 'rev-parse', 'HEAD'], check=True, capture_output=True,
                                   text=True, env=environ).stdout.strip()
        self.parent = subprocess.run(['git', '-C', str(self.repo), 'rev-parse', 'HEAD~1'], check=True,
                                     capture_output=True, text=True, env=environ).stdout.strip()
        subprocess.run(['git', '-C', str(self.repo), 'checkout', '-q', '--detach', self.head], check=True, env=environ)
        self.environ = {**GOOD, 'GITHUB_WORKSPACE': str(self.repo), 'HOME': str(self.repo), 'GIT_CONFIG_NOSYSTEM': '1'}

    def confirm(self, **changes):
        return bash(step('smoke', 'Confirm the checked-out commit')['run'], {**self.environ, **changes})

    def test_the_authorized_detached_clean_head_is_confirmed(self):
        self.assertEqual(self.confirm(DISPATCH_SHA=self.head).returncode, 0)

    def test_another_commit_a_branch_or_a_dirty_tree_is_refused(self):
        self.assertNotEqual(self.confirm(DISPATCH_SHA=self.parent).returncode, 0)
        subprocess.run(['git', '-C', str(self.repo), 'checkout', '-q', '-B', 'develop'], check=True,
                       env={'PATH': '/usr/bin:/bin', 'HOME': str(self.repo)})
        self.assertNotEqual(self.confirm(DISPATCH_SHA=self.head).returncode, 0)
        subprocess.run(['git', '-C', str(self.repo), 'checkout', '-q', '--detach', self.head], check=True,
                       env={'PATH': '/usr/bin:/bin', 'HOME': str(self.repo)})
        (self.repo / 'stray').write_text('x')
        self.assertNotEqual(self.confirm(DISPATCH_SHA=self.head).returncode, 0)


# A stand-in of docker: records each call (argv and what came on stdin for login) and answers like docker.
DOCKER = r'''#!/usr/bin/env python3
import json, os, pathlib, sys
log = pathlib.Path(os.environ['STAND_IN_LOG'])
argv = sys.argv[1:]
entry = {'argv': argv}
if argv[:1] == ['login']:
    entry['stdin'] = sys.stdin.read()
    if not entry['stdin']:
        print('Error: password is empty', file=sys.stderr)
        with log.open('a') as handle:
            handle.write(json.dumps(entry) + '\n')
        sys.exit(1)
with log.open('a') as handle:
    handle.write(json.dumps(entry) + '\n')
if argv[:2] == ['image', 'inspect']:
    reference = argv[2]
    platform = os.environ.get('STAND_IN_PLATFORM', 'linux/amd64').split('/')
    print(json.dumps([{'Id': 'sha256:' + 'f' * 64, 'RepoDigests': [reference], 'Os': platform[0],
                       'Architecture': platform[1]}]))
elif argv[:1] == ['build']:
    iid = argv[argv.index('--iidfile') + 1]
    pathlib.Path(iid).write_text('sha256:' + 'e' * 64)
elif argv[:1] == ['run']:
    print('{"status": "ok", "result": 55}')
    sys.exit(int(os.environ.get('STAND_IN_RUN_EXIT', '0')))
elif argv[:1] == ['logout']:
    config = pathlib.Path(os.environ['DOCKER_CONFIG'])
    (config / 'logged-out').write_text('yes')
sys.exit(int(os.environ.get('STAND_IN_EXIT_' + argv[0].upper(), '0')))
'''

# A stand-in of the reader in the CLI venv: records each call and answers like it.
READER = r'''import json, os, pathlib, sys
base = pathlib.Path(__file__).parent.parent
command = sys.argv[1]
with (base / 'run' / 'calls.jsonl').open('a') as handle:
    token = base / 'identity' / '1-inspect' / 'oidc-token'
    handle.write(json.dumps({'argv': sys.argv[1:], 'env': dict(os.environ),
                             'token': token.read_text() if token.exists() else None}) + '\n')
code = int((base / 'run' / ('exit-' + command)).read_text()) if (base / 'run' / ('exit-' + command)).exists() else 0
if code:
    sys.exit(code)
if command == 'registry-host':
    print('123456789012.dkr.ecr.us-east-1.amazonaws.com')
elif command == 'smoke-dir':
    print('synthetic')
elif command == 'resolve':
    out = pathlib.Path(sys.argv[sys.argv.index('--out') + 1])
    (out / 'private').mkdir(parents=True, exist_ok=True)
    (out / 'resolution.json').write_text('{}')
    sys.stdout.write('synthetic-registry-password')
'''


class ShellBlockTests(unittest.TestCase):
    """The run blocks of the smoke job, with bash, over stand-ins in a temporary RUNNER_TEMP."""

    def setUp(self):
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        self.root = Path(holder.name)
        self.base = self.root / 'factory-v2'
        for folder in ('bin', 'run', 'venv/bin', 'identity/1-inspect', 'config', 'smoke/private', 'smoke/facts', 'tools'):
            (self.base / folder).mkdir(parents=True)
        (self.base / 'bin/oidc_token.py').write_text('import pathlib,sys\npathlib.Path(sys.argv[1]).write_text("synthetic-oidc-token")\n')
        (self.base / 'bin/consumer_smoke_dev.py').write_text(READER)
        wrapper = self.base / 'venv/bin/python'
        wrapper.write_text(f'#!/bin/sh\nexec "{sys.executable}" "$@"\n')
        wrapper.chmod(0o755)
        docker = self.base / 'tools/docker'
        docker.write_text(DOCKER.replace('#!/usr/bin/env python3', f'#!{sys.executable}'))
        docker.chmod(0o755)
        python3 = self.base / 'tools/python3'     # the python3 of setup-python, here the interpreter of the tests
        python3.write_text(f'#!/bin/sh\nexec "{sys.executable}" "$@"\n')
        python3.chmod(0o755)
        (self.base / 'smoke/members').write_text('synthetic1-0\nsynthetic1-0-dev\n')
        (self.base / 'smoke/directory').write_text('synthetic\n')
        (self.base / 'smoke/private/registry').write_text('123456789012.dkr.ecr.us-east-1.amazonaws.com\n')
        self.log = self.root / 'docker.jsonl'
        self.environ = {**GOOD, 'RUNNER_TEMP': str(self.root), 'GITHUB_WORKSPACE': str(ROOT),
                        'PATH': f'{self.base / "tools"}:/usr/bin:/bin', 'STAND_IN_LOG': str(self.log),
                        'DOCKER_CONFIG': str(self.base / 'docker-config'),
                        'AWS_ACCESS_KEY_ID': 'must-not-reach-the-reader', 'PYTHONPATH': 'must-not-reach-the-reader',
                        'GITHUB_STEP_SUMMARY': str(self.root / 'summary.md')}

    def run_step(self, name, **changes):
        return bash(step('smoke', name)['run'], {**self.environ, **changes})

    def docker_calls(self):
        return [json.loads(line) for line in self.log.read_text().splitlines()] if self.log.exists() else []

    def reader_calls(self):
        path = self.base / 'run/calls.jsonl'
        return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []

    def images(self, *lines):
        (self.base / 'smoke/private/images.tsv').write_text(''.join(line + '\n' for line in lines))

    def test_resolution_hands_the_password_to_docker_login_by_stdin_and_removes_the_token(self):
        # Counter-proof 10 of #210: no token or password on any command line.
        done = self.run_step('Resolve the members by digest and log in to the registry')
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        calls = self.reader_calls()
        self.assertEqual([call['argv'][0] for call in calls], ['registry-host', 'resolve'])
        self.assertIsNone(calls[0]['token'])                           # the configuration is checked before the token
        self.assertEqual(calls[1]['token'], 'synthetic-oidc-token')
        resolve = calls[1]['argv']
        self.assertEqual(resolve[resolve.index('--members') + 1].split(), ['synthetic1-0', 'synthetic1-0-dev'])
        self.assertIn('--registry-password', resolve)
        for call in calls:
            self.assertNotIn('AWS_ACCESS_KEY_ID', call['env'])
            self.assertNotIn('PYTHONPATH', call['env'])
        login = self.docker_calls()
        self.assertEqual(login, [{'argv': ['login', '--username', 'AWS', '--password-stdin',
                                           '123456789012.dkr.ecr.us-east-1.amazonaws.com'],
                                  'stdin': 'synthetic-registry-password'}])
        everything = json.dumps(calls) + json.dumps([call['argv'] for call in login])
        self.assertNotIn('synthetic-registry-password', json.dumps([c['argv'] for c in calls]) + json.dumps(login[0]['argv']))
        self.assertNotIn('synthetic-oidc-token', json.dumps([c['argv'] for c in calls]))
        self.assertIn('synthetic-oidc-token', everything)               # the stand-in did read the token file
        self.assertFalse((self.base / 'identity/1-inspect/oidc-token').exists())

    def test_a_refused_configuration_stops_before_the_token(self):
        (self.base / 'run/exit-registry-host').write_text('2')
        done = self.run_step('Resolve the members by digest and log in to the registry')
        self.assertNotEqual(done.returncode, 0)
        self.assertEqual([call['argv'][0] for call in self.reader_calls()], ['registry-host'])
        self.assertFalse((self.base / 'identity/1-inspect/oidc-token').exists())
        self.assertEqual(self.docker_calls(), [])

    def test_a_refused_resolution_fails_the_step_and_never_logs_in(self):
        (self.base / 'run/exit-resolve').write_text('1')
        done = self.run_step('Resolve the members by digest and log in to the registry')
        self.assertNotEqual(done.returncode, 0)
        self.assertFalse((self.base / 'identity/1-inspect/oidc-token').exists())
        self.assertTrue(all(call.get('stdin') == '' for call in self.docker_calls()))

    def test_the_bases_are_pulled_by_digest_and_the_smoke_is_built_from_them_without_network(self):
        runtime = '123456789012.dkr.ecr.us-east-1.amazonaws.com/image-base-synthetic1-0@sha256:' + '1' * 64
        dev = '123456789012.dkr.ecr.us-east-1.amazonaws.com/image-base-synthetic1-0-dev@sha256:' + '2' * 64
        self.images(f'RUNTIME_IMAGE\tsynthetic1-0\t{runtime}', f'DEV_IMAGE\tsynthetic1-0-dev\t{dev}')
        done = self.run_step('Pull the bases by index digest and build the smoke')
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        calls = [call['argv'] for call in self.docker_calls()]
        self.assertEqual(calls[:4], [['pull', '--platform', 'linux/amd64', runtime], ['image', 'inspect', runtime],
                                     ['pull', '--platform', 'linux/amd64', dev], ['image', 'inspect', dev]])
        self.assertEqual(calls[4], ['build', '--no-cache', '--platform', 'linux/amd64', '--network', 'none', '--iidfile',
                                    str(self.base / 'smoke/facts/consumer.iid'), '--build-arg', f'RUNTIME_IMAGE={runtime}',
                                    '--build-arg', f'DEV_IMAGE={dev}', '--build-arg', 'SMOKE_UNIT=synthetic1-0',
                                    f'{ROOT}/tools/smoke/synthetic'])
        self.assertEqual(len(calls), 5)
        self.assertTrue((self.base / 'smoke/facts/inspect-synthetic1-0.json').exists())

    def test_a_reference_without_the_digest_or_a_smoke_without_its_two_bases_never_reaches_docker(self):
        host = '123456789012.dkr.ecr.us-east-1.amazonaws.com'
        good_dev = f'DEV_IMAGE\tsynthetic1-0-dev\t{host}/image-base-synthetic1-0-dev@sha256:' + '2' * 64
        cases = {
            'a tag': (f'RUNTIME_IMAGE\tsynthetic1-0\t{host}/image-base-synthetic1-0:stable', good_dev),
            'a short digest': (f'RUNTIME_IMAGE\tsynthetic1-0\t{host}/image-base-synthetic1-0@sha256:' + '1' * 63, good_dev),
            'an uppercase digest': (f'RUNTIME_IMAGE\tsynthetic1-0\t{host}/image-base-synthetic1-0@sha256:' + 'A' * 64,
                                    good_dev),
            'a tag and a digest': (f'RUNTIME_IMAGE\tsynthetic1-0\t{host}/image-base-synthetic1-0:stable@sha256:' + '1' * 64,
                                   good_dev),
            'another build argument': (f'BASE_IMAGE\tsynthetic1-0\t{host}/image-base-synthetic1-0@sha256:' + '1' * 64,
                                       good_dev),
            'two runtimes': (f'RUNTIME_IMAGE\tsynthetic1-0\t{host}/image-base-synthetic1-0@sha256:' + '1' * 64,
                             f'RUNTIME_IMAGE\tsynthetic1-0-dev\t{host}/image-base-synthetic1-0-dev@sha256:' + '2' * 64),
            'no dev image': (f'RUNTIME_IMAGE\tsynthetic1-0\t{host}/image-base-synthetic1-0@sha256:' + '1' * 64,),
            'nothing': (),
        }
        for case, lines in cases.items():
            with self.subTest(case=case):
                if self.log.exists():
                    self.log.unlink()
                self.images(*lines)
                done = self.run_step('Pull the bases by index digest and build the smoke')
                self.assertNotEqual(done.returncode, 0)
                calls = [call['argv'][0] for call in self.docker_calls()]
                self.assertNotIn('build', calls)
                if case not in ('two runtimes', 'no dev image', 'nothing'):
                    self.assertEqual(calls, [])

    def test_a_smoke_directory_that_is_not_a_plain_name_is_refused(self):
        self.images()
        for directory in ('../go1-26', 'a/b', ''):
            with self.subTest(directory=directory):
                (self.base / 'smoke/directory').write_text(directory + '\n')
                self.assertNotEqual(self.run_step('Pull the bases by index digest and build the smoke').returncode, 0)
                self.assertEqual(self.docker_calls(), [])

    def test_the_smoke_runs_isolated_and_its_exit_code_is_kept(self):
        (self.base / 'smoke/facts/consumer.iid').write_text('sha256:' + 'e' * 64)
        for code in ('0', '1', '137'):
            with self.subTest(code=code):
                if self.log.exists():
                    self.log.unlink()
                done = self.run_step('Run the smoke without network', STAND_IN_RUN_EXIT=code)
                self.assertEqual(done.returncode == 0, code == '0')
                self.assertEqual((self.base / 'smoke/facts/app.exit-code').read_text(), code + '\n')
                self.assertEqual(self.docker_calls()[0]['argv'],
                                 ['run', '--rm', '--pull=never', '--platform', 'linux/amd64', '--network', 'none',
                                  '--read-only', '--user', '10000:10000', '--cap-drop', 'ALL', '--security-opt',
                                  'no-new-privileges:true', 'sha256:' + 'e' * 64])

    def test_a_consumer_image_that_is_not_a_digest_never_runs(self):
        for iid in ('', 'latest', 'sha256:' + 'E' * 64):
            with self.subTest(iid=iid):
                (self.base / 'smoke/facts/consumer.iid').write_text(iid)
                self.assertNotEqual(self.run_step('Run the smoke without network').returncode, 0)
                self.assertEqual(self.docker_calls(), [])

    def test_the_registry_login_leaves_the_disk_whatever_happened(self):
        config = self.base / 'docker-config'
        config.mkdir()
        (config / 'config.json').write_text('{"auths": {"synthetic": {"auth": "synthetic"}}}')
        done = self.run_step('Log out of the registry and remove its configuration', STAND_IN_EXIT_LOGOUT='1')
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertFalse(config.exists())
        self.assertEqual([call['argv'] for call in self.docker_calls()],
                         [['logout', '123456789012.dkr.ecr.us-east-1.amazonaws.com']])
        self.assertEqual(self.run_step('Log out of the registry and remove its configuration').returncode, 0)

    def test_the_report_step_writes_the_report_of_this_platform_even_after_a_failure(self):
        # Counter-proof 7 of #210, on the step: a failed platform still has its report, and the step fails.
        done = self.run_step('Write the report of this platform',
                             SMOKE_STEPS='smoke-dir=success resolve=failure pull-build=skipped run=skipped')
        self.assertNotEqual(done.returncode, 0)
        report = json.loads((self.base / 'reports/consumer-smoke-amd64.json').read_text())
        self.assertEqual(report['result'], 'FAILED')
        self.assertIn('the step resolve ended failure', report['reasons'])
        self.assertEqual(report['run'], 'r300-a1')
        self.assertIn('linux/amd64: FAILED', (self.root / 'summary.md').read_text())

    def test_the_sanitizer_removes_identifiers_or_publishes_nothing(self):
        reports = self.base / 'reports'
        reports.mkdir()
        account, role = '123456789012', 'synthetic-role'
        (reports / 'consumer-smoke-amd64.json').write_text(json.dumps({
            'a': f'{account}.dkr.ecr.us-east-1.amazonaws.com/image-base-x@sha256:' + '1' * 64,
            'b': f'arn:aws:iam::{account}:role/{role}', 'c': 'synthetic-bucket', 'd': account}))
        secrets = dict(FACTORY_V2_DEV_ACCOUNT=account, FACTORY_V2_DEV_OPERATOR_ROLE_ARN=f'arn:aws:iam::{account}:role/{role}',
                       FACTORY_V2_DEV_RECORDS_BUCKET='synthetic-bucket')
        done = self.run_step('Sanitize the reports', **secrets)
        self.assertEqual(done.returncode, 0, done.stderr)
        published = (self.base / 'public/consumer-smoke-amd64.json').read_text()
        for identifier in (account, role, 'synthetic-bucket', 'arn:aws', '.dkr.ecr.'):
            self.assertNotIn(identifier, published)
        shutil.rmtree(self.base / 'public')
        missing = self.run_step('Sanitize the reports', **{**secrets, 'FACTORY_V2_DEV_RECORDS_BUCKET': ''})
        self.assertNotEqual(missing.returncode, 0)
        self.assertEqual(list((self.base / 'public').iterdir()), [])


class GoSmokeTests(unittest.TestCase):
    """tools/smoke/go1-26 serves every Go unit on both platforms: the unit and the architecture come from the build.

    These are static checks of the text; the behaviour was reproduced with Docker and the Go images of the
    Factory (package of #210): go1-26 and go1-25 on native arm64, and the architecture check on emulated
    amd64. No Go toolchain runs here.
    """

    FOLDER = ROOT / 'tools/smoke/go1-26'

    def setUp(self):
        self.dockerfile = (self.FOLDER / 'Dockerfile').read_text(encoding='utf-8')
        self.main = (self.FOLDER / 'main.go').read_text(encoding='utf-8')

    def test_the_architecture_and_the_unit_come_from_the_build(self):
        code = _code(self.dockerfile)
        self.assertEqual(re.findall(r'(?m)^ARG (\S+)$', code), ['DEV_IMAGE', 'RUNTIME_IMAGE', 'SMOKE_UNIT', 'TARGETARCH'])
        self.assertIn('GOARCH=${TARGETARCH}', code)
        self.assertIn('GOFLAGS=-ldflags=-X=main.build=${SMOKE_UNIT}/${TARGETARCH}', code)
        self.assertNotRegex(code, r'\b(amd64|arm64|go1\.[0-9]+|go1-[0-9]+)\b')

    def test_the_program_checks_what_the_build_asked_for_and_names_no_version(self):
        self.assertIn('var build string', self.main)
        self.assertIn('runtime.GOARCH != arch', self.main)
        self.assertIn('version == family || strings.HasPrefix(version, family+".")', self.main)
        self.assertIn('strings.CutPrefix(unit, "go1-")', self.main)
        self.assertNotRegex(self.main, r'"go1\.[0-9]+|GOARCH != "(amd64|arm64)"')
        # Only the two platforms of the smoke are accepted as the architecture of the build.
        self.assertIn('(arch != "amd64" && arch != "arm64")', self.main)

    def test_the_workflow_passes_the_unit_to_the_build(self):
        build = step('smoke', 'Pull the bases by index digest and build the smoke')['run']
        self.assertIn('--build-arg "SMOKE_UNIT=${SMOKE_UNIT}"', build)


class SmokeDeclarationTests(unittest.TestCase):
    """D24 (#210, Q5 (a)): every directory of tools/smoke declares the units it serves, in a file of its own.

    The workflow finds the smoke of a unit only through these declarations (pipeline/scripts/consumer_smoke_dev.py,
    smoke-dir), so a unit no file declares fails closed. The behaviour of the Python and Go smokes was reproduced
    with Docker and the images of the Factory (package of #210); here only the text is read.
    """

    SMOKES = ROOT / 'tools/smoke'
    # The brief of D8 (item 6) asks for the eight stable units. nodejs22 is the ninth unit of the catalog and has
    # no smoke here: its consumption is the route of #124 outside this item, and the smoke-dir step refuses it.
    WITHOUT_SMOKE = {'nodejs22'}

    @classmethod
    def setUpClass(cls):
        import importlib.util
        spec = importlib.util.spec_from_file_location('consumer_smoke_dev_contract', ROOT / 'pipeline/scripts/consumer_smoke_dev.py')
        cls.reader = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.reader)
        cls.units = tuple(unit.unit_id for unit in canonical_units())
        cls.found = cls.reader.declarations(cls.SMOKES, cls.units)

    def test_every_smoke_directory_declares_its_units(self):
        folders = sorted(path.name for path in self.SMOKES.iterdir() if path.is_dir())
        self.assertEqual(sorted(self.found), folders)

    def test_the_declarations_cover_the_stable_units_and_each_unit_once(self):
        declared = [unit for units in self.found.values() for unit in units]
        self.assertEqual(len(declared), len(set(declared)))
        self.assertEqual(set(self.units) - set(declared), self.WITHOUT_SMOKE)
        for unit in set(self.units) - self.WITHOUT_SMOKE:
            with self.subTest(unit=unit):
                self.assertIn(unit, self.found[self.reader.smoke_directory(self.SMOKES, unit, self.units)])
        for unit in self.WITHOUT_SMOKE:
            with self.assertRaisesRegex(self.reader.Refused, f'{unit} has no smoke; the smokes cover: '):
                self.reader.smoke_directory(self.SMOKES, unit, self.units)

    def test_every_smoke_is_built_from_the_dev_and_the_runtime_image(self):
        for folder in self.found:
            with self.subTest(folder=folder):
                code = _code((self.SMOKES / folder / 'Dockerfile').read_text(encoding='utf-8'))
                self.assertEqual(re.findall(r'(?m)^ARG (DEV_IMAGE|RUNTIME_IMAGE)$', code)[:2], ['DEV_IMAGE', 'RUNTIME_IMAGE'])
                self.assertRegex(code, r'(?m)^FROM \$\{DEV_IMAGE\} AS \w+$')
                self.assertRegex(code, r'(?m)^FROM \$\{RUNTIME_IMAGE\}$')
                self.assertRegex(code, r'(?m)^USER 10000:10000$')

    def test_the_go_smoke_serves_only_go_units(self):
        self.assertTrue(self.found['go1-26'])
        for unit in self.found['go1-26']:
            self.assertRegex(unit, r'^go1-[0-9]+$')

    def test_each_python_smoke_runs_the_interpreter_and_the_version_of_its_own_unit(self):
        pythons = {folder: units for folder, units in self.found.items() if folder.startswith('python3-')}
        self.assertEqual(sorted(pythons), ['python3-13', 'python3-14', 'python3-15'])
        for folder, units in pythons.items():
            minor = folder.split('-')[1]
            with self.subTest(folder=folder):
                self.assertEqual(units, (folder,))
                dockerfile = (self.SMOKES / folder / 'Dockerfile').read_text(encoding='utf-8')
                self.assertEqual(set(re.findall(r'/usr/bin/python3\.[0-9]+', dockerfile)), {f'/usr/bin/python3.{minor}'})
                app = (self.SMOKES / folder / 'app.py').read_text(encoding='utf-8')
                self.assertIn(f'assert sys.version_info[:2] == (3, {minor}), sys.version', app)
                self.assertIn('ENTRYPOINT ["/usr/bin/python3.%s", "/app/app.pyc"]' % minor, dockerfile)

    def test_the_python3_13_consumer_is_the_one_of_the_guide_byte_for_byte(self):
        app = (self.SMOKES / 'python3-13/app.py').read_bytes()
        self.assertEqual(hashlib.sha256(app).hexdigest(), '7d1e820e874804f56bf49b541fad0eaf0ce43124a9a80d1044a72233c92b445f')
        guide = (ROOT / 'docs/engineering/consumo-python-dev-roteiro.md').read_text(encoding='utf-8')
        self.assertIn('7d1e820e874804f56bf49b541fad0eaf0ce43124a9a80d1044a72233c92b445f', guide)


class SummaryStepTests(unittest.TestCase):
    def test_the_summary_step_fails_when_a_platform_has_no_report(self):
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        root = Path(holder.name)
        downloaded = root / 'factory-v2/downloaded/factory-v2-dev-consumer-smoke-platform-amd64-r300-a1'
        downloaded.mkdir(parents=True)
        identity = dict(run='r300-a1', sha='c' * 40, window='synthetic-window', config_sha256='d' * 64,
                        release='r100-a2', unit='synthetic1-0')
        (downloaded / 'consumer-smoke-amd64.json').write_text(json.dumps(
            dict(record='consumer-smoke-dev', **identity, platform='linux/amd64', result='PASSED', members=[])))
        environ = {**GOOD, 'RUNNER_TEMP': str(root), 'GITHUB_WORKSPACE': str(ROOT),
                   'SMOKE_PLATFORMS': SUMMARY['env']['SMOKE_PLATFORMS'], 'GITHUB_STEP_SUMMARY': str(root / 'summary.md')}
        done = bash(step('summary', 'Summarize the platforms')['run'], environ)
        self.assertNotEqual(done.returncode, 0)
        summary = json.loads((root / 'factory-v2/public/consumer-smoke-summary.json').read_text())
        self.assertEqual(summary['platforms'], {'linux/amd64': 'PASSED', 'linux/arm64': 'MISSING'})
        arm = root / 'factory-v2/downloaded/factory-v2-dev-consumer-smoke-platform-arm64-r300-a1'
        arm.mkdir()
        (arm / 'consumer-smoke-arm64.json').write_text(json.dumps(
            dict(record='consumer-smoke-dev', **identity, platform='linux/arm64', result='PASSED', members=[])))
        done = bash(step('summary', 'Summarize the platforms')['run'], environ)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)


if __name__ == '__main__':
    unittest.main()


# --- #55: the job verify (mode verify) -------------------------------------------------------------------------

# A stand-in of consumer_verify_dev.py in the CLI venv: records each call and answers like it.
VERIFIER = r'''import json, os, pathlib, sys
base = pathlib.Path(__file__).parent.parent
command = sys.argv[1]
with (base / 'run' / 'verify-calls.jsonl').open('a') as handle:
    token = base / 'identity' / '1-inspect' / 'oidc-token'
    handle.write(json.dumps({'argv': sys.argv[1:], 'env': dict(os.environ),
                             'token': token.read_text() if token.exists() else None}) + '\n')
code = int((base / 'run' / ('exit-' + command)).read_text()) if (base / 'run' / ('exit-' + command)).exists() else 0
if command == 'session-resolve' and not code:
    out = pathlib.Path(sys.argv[sys.argv.index('--out') + 1])
    (out / 'private').mkdir(parents=True, exist_ok=True)
    (out / 'verify-resolution.json').write_text('{}')
    sys.stdout.write('synthetic-registry-password')
if command == 'verify':
    out = pathlib.Path(sys.argv[sys.argv.index('--out') + 1])
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text('{"result": "VERIFICADO"}')
sys.exit(code)
'''


def _module(name, path):
    import importlib.util
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class VerifyJobTests(unittest.TestCase):
    """The job of mode verify: closed like the smoke, isolated by the mode, narrowed by its session policy."""

    def test_each_mutant_of_the_verify_job_is_refused(self):
        mutants = {
            'verify without the mode': TEXT.replace("    if: inputs.mode == 'verify'\n", ''),
            'smoke also in mode verify': TEXT.replace("    if: inputs.mode != 'verify'\n    runs-on: ${{ matrix.runner }}\n",
                                                      '    runs-on: ${{ matrix.runner }}\n'),
            'verify may write': TEXT.replace("  verify:\n    name: Consumer verification (mode verify)\n"
                                             "    if: inputs.mode == 'verify'\n    runs-on: ubuntu-24.04\n"
                                             "    timeout-minutes: 160\n    permissions:\n      contents: read\n",
                                             "  verify:\n    name: Consumer verification (mode verify)\n"
                                             "    if: inputs.mode == 'verify'\n    runs-on: ubuntu-24.04\n"
                                             "    timeout-minutes: 160\n    permissions:\n      contents: write\n"),
            'cosign without its checksum': TEXT.replace(
                '          echo "${sha}  $base/cosign/cosign-linux-amd64" | sha256sum -c -\n', ''),
            'a download in another step': TEXT.replace(
                '          [ -f "$base/reports/consumer-verify.json" ] || echo',
                '          curl -fsSL https://example.invalid/x\n          [ -f "$base/reports/consumer-verify.json" ] || echo'),
            'the mode required': TEXT.replace("      mode:\n        description: Empty for the D8 smoke; verify runs only "
                                              "the consumer verification (KI-40)\n        required: false\n",
                                              "      mode:\n        description: Empty for the D8 smoke; verify runs only "
                                              "the consumer verification (KI-40)\n        required: true\n"),
            'a sign in the verify job': TEXT.replace('            --config-sha256 "$DISPATCH_CONFIG_SHA256" | tee -a',
                                                     '            --config-sha256 "$DISPATCH_CONFIG_SHA256"\n'
                                                     '          "$base/bin/cosign" sign x | tee -a'),
        }
        for label, mutant in mutants.items():
            with self.subTest(mutant=label):
                self.assertNotEqual(mutant, TEXT)
                self.assertNotEqual(workflow_problems(mutant), [])

    def test_the_session_policy_stays_inside_the_consumer_smoke_line_of_the_matrix(self):
        module = _module('consumer_verify_dev_contract', ROOT / 'pipeline/scripts/consumer_verify_dev.py')
        matrix = json.loads((ROOT / 'pipeline/identity/matriz-identidades-autonomia.json').read_text(encoding='utf-8'))
        line = next(item for item in matrix['functions'] if item['id'] == 'consumer_smoke')
        declared = {action for actions in line['needs'].values() for action in actions}

        class Configuration:
            account, region = '123456789012', 'us-east-1'

            class records:
                bucket = 'synthetic-records'

            class registry:
                repository_prefix = 'image-base-'

        policy = module.session_policy(Configuration, ('synthetic1-0', 'synthetic1-0-dev'))
        self.assertTrue(set(module.policy_actions(policy)) <= declared, set(module.policy_actions(policy)) - declared)
        members = next(s for s in policy['Statement'] if s['Sid'] == 'MemberRepositories')
        self.assertEqual(members['Resource'], [
            'arn:aws:ecr:us-east-1:123456789012:repository/image-base-synthetic1-0',
            'arn:aws:ecr:us-east-1:123456789012:repository/image-base-synthetic1-0-dev'])
        self.assertTrue(all(s['Effect'] == 'Allow' and '*' not in ''.join(s['Action']) for s in policy['Statement']))
        self.assertEqual(module.SESSION_SECONDS, 900)

    def test_the_verify_step_runs_the_module_alone_with_the_login_of_the_job(self):
        run = step('verify', 'Verify the release as the consumer')['run']
        self.assertIn('env -i PATH=/usr/bin:/bin HOME="$base/run" LANG=C.UTF-8 DOCKER_CONFIG="$DOCKER_CONFIG"', run)
        self.assertIn('--quarantine "$GITHUB_WORKSPACE/policies/quarantine.json"', run)
        self.assertEqual(step('verify', 'Verify the release as the consumer')['env'],
                         {'DOCKER_CONFIG': '${{ runner.temp }}/factory-v2/docker-config'})
        self.assertEqual(step('verify', 'Log out of the registry and remove its configuration'),
                         step('smoke', 'Log out of the registry and remove its configuration'))
        self.assertEqual(step('verify', 'Sanitize the reports'), step('smoke', 'Sanitize the reports'))
        upload = step('verify', 'Upload the receipt of the verification (retention RD-09)')['with']
        self.assertEqual(upload['name'], 'factory-v2-dev-consumer-verify-r${{ github.run_id }}-a${{ github.run_attempt }}')
        self.assertEqual((upload['retention-days'], upload['if-no-files-found']), (90, 'error'))


class VerifyShellBlockTests(unittest.TestCase):
    """The run blocks of the job verify, with bash, over the stand-ins of the smoke's tests (not its tests again)."""

    reader_calls = ShellBlockTests.reader_calls
    docker_calls = ShellBlockTests.docker_calls

    def setUp(self):
        ShellBlockTests.setUp(self)
        (self.base / 'bin/consumer_verify_dev.py').write_text(VERIFIER)

    def verify_calls(self):
        path = self.base / 'run/verify-calls.jsonl'
        return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []

    def run_verify(self, name, **changes):
        return bash(step('verify', name)['run'], {**self.environ, 'DISPATCH_MODE': 'verify', **changes})

    def test_the_restricted_session_hands_the_password_by_stdin_and_removes_the_token(self):
        done = self.run_verify('Resolve the members by digest in a restricted session and log in to the registry')
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertEqual([call['argv'][0] for call in self.reader_calls()], ['registry-host'])
        calls = self.verify_calls()
        self.assertEqual([call['argv'][0] for call in calls], ['session-resolve'])
        argv = calls[0]['argv']
        self.assertEqual(argv[argv.index('--token-file') + 1], str(self.base / 'identity/1-inspect/oidc-token'))
        self.assertEqual(calls[0]['token'], 'synthetic-oidc-token')
        self.assertIn('--registry-password', argv)
        self.assertNotIn('synthetic-oidc-token', json.dumps(argv))
        self.assertFalse({'AWS_ACCESS_KEY_ID', 'PYTHONPATH', 'AWS_CONFIG_FILE'} & set(calls[0]['env']))
        self.assertEqual(self.docker_calls(), [{'argv': ['login', '--username', 'AWS', '--password-stdin',
                                                         '123456789012.dkr.ecr.us-east-1.amazonaws.com'],
                                                'stdin': 'synthetic-registry-password'}])
        self.assertFalse((self.base / 'identity/1-inspect/oidc-token').exists())

    def test_a_refused_session_never_logs_in_and_removes_the_token(self):
        (self.base / 'run/exit-session-resolve').write_text('1')
        done = self.run_verify('Resolve the members by digest in a restricted session and log in to the registry')
        self.assertNotEqual(done.returncode, 0)
        self.assertFalse((self.base / 'identity/1-inspect/oidc-token').exists())
        self.assertTrue(all(call.get('stdin') == '' for call in self.docker_calls()))

    def test_the_verification_result_is_the_result_of_the_step(self):
        for code in ('0', '1'):
            with self.subTest(code=code):
                (self.base / 'run/exit-verify').write_text(code)
                done = self.run_verify('Verify the release as the consumer')
                self.assertEqual(done.returncode != 0, code != '0', done.stderr)
                call = self.verify_calls()[-1]
                self.assertEqual(call['argv'][0], 'verify')
                self.assertEqual(call['env'].get('DOCKER_CONFIG'), str(self.base / 'docker-config'))
                self.assertFalse({'AWS_ACCESS_KEY_ID', 'PYTHONPATH'} & set(call['env']))

    def test_a_wrong_cosign_checksum_stops_before_the_install(self):
        curl = self.base / 'tools/curl'
        curl.write_text('#!/bin/sh\nwhile [ $# -gt 0 ]; do [ "$1" = --output ] && { echo fake > "$2"; }; shift; done\n')
        curl.chmod(0o755)
        done = self.run_verify(COSIGN_INSTALL)
        self.assertNotEqual(done.returncode, 0)
        self.assertFalse((self.base / 'bin/cosign').exists())

    def test_the_guard_of_the_verification_refuses_another_mode(self):
        for mode in ('', 'smoke', 'verify '):
            with self.subTest(mode=mode):
                self.assertNotEqual(self.run_verify('Check the dispatch inputs of the verification', DISPATCH_MODE=mode)
                                    .returncode, 0)
        self.assertEqual(self.run_verify('Check the dispatch inputs of the verification').returncode, 0)
