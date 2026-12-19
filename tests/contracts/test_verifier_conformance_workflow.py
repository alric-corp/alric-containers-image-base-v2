"""Contract of .github/workflows/verifier-conformance-dev.yml (M3-11, #35; admission #35/7646754674).

The workflow is the protected entry of the verifier conformance: manual, DEV only, read only. This test reads it as
text and as YAML (the subset reader of the other workflow contracts) and holds the requirements of the admission, each
with its counterproof: ``problems`` judges a workflow text, the real one has none, and every mutant below (a write
released, a credential inherited by the tools, another ref reaching the assume-role, a pin changed in one place, ...)
has at least one. No AWS, no token, no dispatch and no network is used.

1. the run is bound to the SHA, the identity and the exact digests (the inputs are checked in the first step, and each
   AWS step passes them to the entry, whose binding is proved in tests/unit/test_verifier_conformance_entry.py);
2. the AWS steps are the three of the entry (ready, prefetch, verify), each with its own session of the existing role;
3. nothing writes: no AWS or registry command, no CLI command that writes, and no step outside the closed list;
4. cosign and Trivy are pinned in the workflow with the literal SHA-256 of each binary, equal to the package's; the
   environment of every process that has a credential is rebuilt (``env -i``); the isolation of the network is proved
   before the verify step; the pre-fetch is its own step and process, run as the runner and never as root;
5. the job that assumes the DEV role runs on develop only (the job condition and the first step, before any token);
6. no IAM, variable, secret or Environment is new: only the ones promote-dev.yml and independent-read-dev.yml use.
"""
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

from distroless_factory.drivers import verifier_tools
from tests.contracts.test_promote_dev_workflow import load

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / '.github/workflows/verifier-conformance-dev.yml'
TEXT = WORKFLOW.read_text(encoding='utf-8')
NAME = 'verifier-conformance-dev.yml'
JOB = 'verifier-conformance-dev'
NAMES = (
    'Check the dispatch inputs', 'Check out the authorized commit', 'Confirm the checked-out commit', 'Set up Python',
    'Extract the shared steps of promote-dev.yml', 'Install the pinned CLI (shared with promote-dev)',
    'Read back the CLI identity (shared with promote-dev)', 'Install the pinned AWS SDK (shared with promote-dev)',
    'Prepare the configuration, the profiles and the helpers (shared with promote-dev)',
    'Option B - pin the tools (SHA-256 literal) and install them (shared with promote-dev)',
    'Option B - prove the no-network namespace (shared with promote-dev)',
    'Step 1 of 3 - ready (bind the Release to the inputs)', 'Step 2 of 3 - pre-fetch the layout of every member by digest',
    'Step 3 of 3 - verify TRUST and SCAN on every member digest', 'Verdict', 'Sanitize the reports',
    'Upload the sanitized receipt (retention RD-09)')
AWS_STEPS = {'Step 1 of 3 - ready (bind the Release to the inputs)': ('ready', 'c1-ready'),
             'Step 2 of 3 - pre-fetch the layout of every member by digest': ('prefetch', 'c2-prefetch'),
             'Step 3 of 3 - verify TRUST and SCAN on every member digest': ('verify', 'c3-verify')}
INPUTS = ('sha', 'window', 'config_sha256', 'release', 'source_sha', 'units', 'digests')
# The only secrets and variables this workflow may read: the ones of the existing DEV configuration and option B.
SECRETS = {'DEV_CONFIG_ACCOUNT', 'DEV_CONFIG_ROLE', 'DEV_CONFIG_BUCKET'}
VARIABLES = {'FACTORY_V2_DEV_ACCOUNT', 'FACTORY_V2_DEV_OPERATOR_ROLE_ARN', 'FACTORY_V2_DEV_RECORDS_BUCKET',
             'FACTORY_V2_DEV_OPTION_B'}
ACTIONS = {'actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1', 'actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0',
           'actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9'}
# What would write, or reach a registry or the AWS CLI directly, in a run block. The entry and the shared steps are
# the only programs that talk to AWS; nothing here is a command of its own.
WRITES = re.compile(r'(?-i:(?<![\w:/.-])aws\s+[a-z0-9-])|\bdocker\b|\bcrane\b|\bskopeo\b|\boras\b|\bcosign\s+(sign|attest|copy)|\bgh\s+(api|workflow|run)\b'
                    r'|distroless-factory\s+(promote|plan|reconcile|approve|record|release)|--mode\s+repair|\bput[-_]|\bPutObject\b'
                    r'|\bPutImage\b|\bgit\s+(push|commit)|curl[^\n]*(-X|--request)\s*(POST|PUT|DELETE|PATCH)|\bterraform\b',
                    re.IGNORECASE)


def code(run):
    """A run block without its comment lines: what a comment says about sudo or aws is not a command."""
    return '\n'.join(line for line in run.split('\n') if not line.lstrip().startswith('#'))


def steps_of(doc):
    return doc['jobs'][JOB]['steps']


def step_named(doc, name):
    return next(item for item in steps_of(doc) if item['name'] == name)


def problems(text):
    """What is wrong with ``text`` as this workflow; the real workflow has none."""
    try:
        doc = load(text)
    except (ValueError, KeyError):
        return ['unreadable workflow']
    found = []
    if list(doc.get('on', {})) != ['workflow_dispatch']:
        found.append('manual trigger required: workflow_dispatch is the only trigger')
    if list(doc['on'].get('workflow_dispatch', {}).get('inputs', {})) != list(INPUTS):
        found.append('the inputs are not the closed list')
    if doc.get('permissions') != {'contents': 'read'} or list(doc.get('jobs', {})) != [JOB]:
        return found + ['one job and contents: read at the top']
    job = doc['jobs'][JOB]
    if job.get('permissions') != {'contents': 'read', 'id-token': 'write'}:
        found.append('the job permissions are not contents: read and id-token: write')
    # 5. develop only: the job condition and the first step, before any token.
    if job.get('if') != "${{ github.event_name == 'workflow_dispatch' && github.ref == 'refs/heads/develop' }}":
        found.append('the job that assumes the role is not conditioned on workflow_dispatch and refs/heads/develop')
    if 'environment' in job or 'services' in job or 'container' in job or 'strategy' in job:
        found.append('no Environment, service, container or matrix is admitted')
    if (job.get('concurrency') or {}).get('group') != 'factory-v2-destination-DEV' or \
            (job.get('concurrency') or {}).get('cancel-in-progress') is not False:
        found.append('the destination group of DEV, never cancelled, is required')
    steps = job['steps']
    if tuple(item['name'] for item in steps) != NAMES:
        return found + ['the steps are not the closed list, in order']
    first = steps[0]['run']
    if '[ "$GITHUB_REF" = refs/heads/develop ]' not in first or '[ "$GITHUB_EVENT_NAME" = workflow_dispatch ]' not in first \
            or '"$GITHUB_REPOSITORY/.github/workflows/' + NAME + '@refs/heads/develop"' not in first:
        found.append('the first step does not refuse another ref, event or workflow')
    if '[ "$OPTION_B" = true ]' not in first:
        found.append('option B is not required by the first step')
    token_steps = [item['name'] for item in steps if 'oidc_token.py' in item.get('run', '')]
    if token_steps != list(AWS_STEPS):
        found.append('the steps that obtain a token are not the three of the entry')
    for item in steps:
        run = item.get('run', '')
        if WRITES.search(code(run)):
            found.append(f'{item["name"]}: a command that could write or reach AWS directly')
        if 'uses' in item and item['uses'].split(' ')[0] not in ACTIONS:
            found.append(f'{item["name"]}: an action that is not in the list')
        if 'if' in item and item['name'] not in ('Sanitize the reports', 'Upload the sanitized receipt (retention RD-09)'):
            found.append(f'{item["name"]}: a condition that can skip it')
    # 2 and 4. the three steps that reach AWS.
    for name, (command, label) in AWS_STEPS.items():
        run = step_named(doc, name)['run']
        if f'label={label}' not in run or f'verifier_conformance_entry.py" {command}' not in run:
            found.append(f'{name}: not the {command} of the entry with its own session')
        if 'env -i PATH=/usr/bin:/bin' not in run or 'AWS_SHARED_CREDENTIALS_FILE="$base/identity/$label/no-credentials"' not in run:
            found.append(f'{name}: the environment is not rebuilt without credentials')
        if "trap 'rm -f -- \"$base/identity/$label/oidc-token\"' EXIT" not in run or run.count('rm -f -- "$base/identity/$label/oidc-token"') < 2:
            found.append(f'{name}: the token is not removed on every exit')
        if 'sudo' in code(run) or '--out' not in run and command == 'ready':
            found.append(f'{name}: runs as root, or writes no report')
        for option in ('--config-sha256 "$DISPATCH_CONFIG_SHA256"', '--sha "$DISPATCH_SHA"', '--digests "$DISPATCH_DIGESTS"',
                       '--source-sha "$DISPATCH_SOURCE_SHA"', '--units "$DISPATCH_UNITS"', '--release "$DISPATCH_RELEASE"'):
            if option not in run:
                found.append(f'{name}: does not bind {option.split()[0]}')
    prefetch = step_named(doc, 'Step 2 of 3 - pre-fetch the layout of every member by digest')['run']
    if 'AWS_PROFILE=factory-v2-dev-operator' not in prefetch or 'umask 022' not in prefetch:
        found.append('the pre-fetch has no profile or no read modes for the tools')
    if 'AWS_PROFILE' in step_named(doc, 'Step 3 of 3 - verify TRUST and SCAN on every member digest')['run']:
        found.append('the verify step must not hand a profile to a child')
    names = [item['name'] for item in steps]
    if not names.index('Option B - prove the no-network namespace (shared with promote-dev)') < \
            names.index('Step 3 of 3 - verify TRUST and SCAN on every member digest'):
        found.append('the isolation is not proved before the verify step')
    if 'tee "$base/reports/network-isolation.txt"' not in step_named(
            doc, 'Option B - prove the no-network namespace (shared with promote-dev)')['run']:
        found.append('the proof of the isolation is not kept')
    # 4. the pins, literal, equal to the package's; the shared step runs only after the check.
    tools = step_named(doc, 'Option B - pin the tools (SHA-256 literal) and install them (shared with promote-dev)')
    expected = {'PINNED_COSIGN': verifier_tools.COSIGN_PIN, 'PINNED_COSIGN_SHA256': verifier_tools.COSIGN_SHA256,
                'PINNED_TRIVY': verifier_tools.TRIVY_PIN, 'PINNED_TRIVY_SHA256': verifier_tools.TRIVY_SHA256}
    if {key: str(value) for key, value in (tools.get('env') or {}).items()} != expected:
        found.append('the literal pins of the workflow are not the pins of the package')
    run = tools['run']
    if '"$installed" = "${PINNED_COSIGN} ${PINNED_COSIGN_SHA256} ${PINNED_TRIVY} ${PINNED_TRIVY_SHA256}"' not in run or \
            run.index('PINNED_COSIGN_SHA256}') > run.index('verifier-tools.sh'):
        found.append('the pins are not compared before the tools are installed')
    # 6. nothing new: secrets, variables, inputs, actions.
    if set(re.findall(r'secrets\.([A-Z0-9_]+)', text)) - SECRETS:
        found.append('a secret that is not one of the existing DEV configuration')
    if set(re.findall(r'vars\.([A-Z0-9_]+)', text)) - VARIABLES:
        found.append('a variable that is not one of the existing ones')
    if re.search(r'\bGITHUB_ENV\b|\bGITHUB_OUTPUT\b|workflow_call|workflow_run|pull_request|schedule:|\bpush:', text.replace(
            '# ', '#')) and re.search(r'^\s*(workflow_call|workflow_run|pull_request|schedule|push):', text, re.M):
        found.append('another trigger')
    upload = steps[-1]
    if (upload.get('with') or {}).get('retention-days') != 90 or not str((upload.get('with') or {}).get('name', '')).startswith(
            'factory-v2-dev-verifier-conformance-receipt-r'):
        found.append('the receipt artifact is not the declared one')
    if sum(len(item['name']) and int(item.get('timeout-minutes', 0)) for item in steps) > int(job['timeout-minutes']):
        found.append('the job limit is below the sum of the step limits')
    if any('timeout-minutes' not in item for item in steps):
        found.append('a step has no limit')
    return found


# --- the logic that decides green or red, executed ---------------------------------------------------------------------
# The Verdict and the sanitizer are Python programs inside run blocks; the green or red of the job is the status they exit
# with, and the steps that record the status of a command are shell. ``logic_problems`` runs the first two on made-up
# reports and reads the others, so a change of any rule is a problem here (OP 2 on #35/7665746150, Codex A on #35/7665810004).
ACCOUNT, ROLE, BUCKET = '123456789012', 'arn:aws:iam::123456789012:role/some-role', 'some-records-bucket'
RUN = {'DISPATCH_SHA': 'a' * 40, 'DISPATCH_CONFIG_SHA256': 'b' * 64, 'DISPATCH_RELEASE': 'r9-a1',
       'DISPATCH_SOURCE_SHA': 'c' * 40, 'DISPATCH_WINDOW': 'dev-window-1', 'DISPATCH_UNITS': 'go1-26 python3-14',
       'DISPATCH_DIGESTS': 'go1-26=sha256:' + '1' * 64 + ' go1-26-dev=sha256:' + '2' * 64 + ' python3-14=sha256:' + '3' * 64,
       'GITHUB_RUN_ID': '77', 'GITHUB_RUN_ATTEMPT': '1'}
IDENTIFIERS = {'FACTORY_V2_DEV_ACCOUNT': ACCOUNT, 'FACTORY_V2_DEV_OPERATOR_ROLE_ARN': ROLE,
               'FACTORY_V2_DEV_RECORDS_BUCKET': BUCKET}
STEP_NAMES = {'ready': 'Step 1 of 3 - ready (bind the Release to the inputs)',
              'prefetch': 'Step 2 of 3 - pre-fetch the layout of every member by digest',
              'verify': 'Step 3 of 3 - verify TRUST and SCAN on every member digest'}


def embedded(run):
    """The program of the first PY here-document of a run block."""
    start = run.index("<<'PY'")
    start = run.index('\n', start) + 1
    return run[start:run.index('\nPY\n', start) + 1]


def good_receipt():
    members = [{'artifact': pair.split('=')[0], 'digest': pair.split('=')[1],
                'gates': {'SCAN': 'PASSED', 'TRUST': 'PASSED'}, 'evidence': 'OBSERVED',
                'observations': {'E1': True, 'E2': True, 'E3': True, 'E4': True, 'E5': True, 'E6': True,
                                 'runs': {'cosign': 1, 'trivy': 2}}}
               for pair in RUN['DISPATCH_DIGESTS'].split(' ')]
    return {'record': 'verifier-conformance-receipt', 'schema_version': 1, 'sha': RUN['DISPATCH_SHA'],
            'config_sha256': RUN['DISPATCH_CONFIG_SHA256'], 'release': RUN['DISPATCH_RELEASE'],
            'source_sha': RUN['DISPATCH_SOURCE_SHA'], 'window': RUN['DISPATCH_WINDOW'], 'op_id': 'op-promote-r77-a1',
            'units': ['go1-26', 'python3-14'], 'members': members, 'verdict': 'CONFORM'}


def run_python(program, argv, env, cwd):
    clean = {'PATH': os.environ.get('PATH', '/usr/bin:/bin'), **env}
    done = subprocess.run([sys.executable, '-I', '-', *argv], input=program, capture_output=True, text=True, env=clean,
                          cwd=cwd, timeout=60, check=False)
    return done.returncode, done.stdout + done.stderr


def verdict_code(program, receipt=None, code='0', raw=None):
    """The exit status of the Verdict program over a made-up reports folder (None: the file is absent)."""
    return verdict_run(program, receipt, code, raw)[0]


def verdict_run(program, receipt=None, code='0', raw=None):
    """(exit status, stdout and stderr) of the Verdict program over a made-up reports folder."""
    with tempfile.TemporaryDirectory() as folder:
        reports = Path(folder)
        if code is not None:
            (reports / 'c3-verify.exit').write_text(code + '\n')
        if raw is not None:
            (reports / 'receipt.json').write_text(raw, encoding='utf-8')
        elif receipt is not None:
            (reports / 'receipt.json').write_text(json.dumps(receipt), encoding='utf-8')
        return run_python(program, [str(reports)], RUN, folder)


def sanitize_outcome(program, files, env):
    """(exit status, {name: text}) of the sanitizer over made-up reports."""
    with tempfile.TemporaryDirectory() as folder:
        source, target = Path(folder) / 'reports', Path(folder) / 'public'
        source.mkdir()
        target.mkdir()
        for name, text in files.items():
            (source / name).write_text(text, encoding='utf-8')
        status, _ = run_python(program, [str(source), str(target)], env, folder)
        return status, {path.name: path.read_text(encoding='utf-8') for path in target.iterdir()}


def logic_problems(text):
    """What is wrong with the rules that decide green or red in ``text``; the real workflow has none."""
    doc = load(text)
    found = []
    verdict = embedded(step_named(doc, 'Verdict')['run'])
    good = good_receipt()
    first = good['members'][0]
    rest = good['members'][1:]

    def broken(**changes):
        receipt = json.loads(json.dumps(good))
        receipt.update(changes)
        return receipt
    if verdict_code(verdict, good) != 0:
        found.append('the receipt of this run, CONFORM with exit 0, does not pass the Verdict')
    cases = {
        'a verdict that is not CONFORM': dict(receipt=broken(verdict='NOT_CONFORM')),
        'a verdict NOT_CONCLUDED': dict(receipt=broken(verdict='NOT_CONCLUDED')),
        'an exit status that is not 0': dict(receipt=good, code='3'),
        'an exit status not recorded': dict(receipt=good, code=None),
        'an exit status that is not a number': dict(receipt=good, code='x'),
        'no receipt': dict(receipt=None),
        'a receipt that is not JSON': dict(raw='{'),
        'a receipt that is not an object': dict(raw='[]'),
        'a receipt of another sha': dict(receipt=broken(sha='d' * 40)),
        'a receipt of another release': dict(receipt=broken(release='r8-a1')),
        'a receipt of another configuration': dict(receipt=broken(config_sha256='e' * 64)),
        'a receipt of another source commit': dict(receipt=broken(source_sha='f' * 40)),
        'a receipt of another window': dict(receipt=broken(window='other-window')),
        'a receipt of another operation': dict(receipt=broken(op_id='op-promote-r78-a1')),
        'a receipt of other units': dict(receipt=broken(units=['go1-26'])),
        'a receipt with no member': dict(receipt=broken(members=[])),
        'a receipt with the members missing': dict(receipt=broken(members=good['members'][:1])),
        'a receipt with an extra member': dict(receipt=broken(members=good['members'] + [dict(first, artifact='extra')])),
        'a receipt with a repeated member': dict(receipt=broken(members=good['members'] + [good['members'][1]])),
        'a receipt with another digest': dict(receipt=broken(members=[dict(first, digest='sha256:' + '9' * 64)] + rest)),
        'a member with a gate FAILED': dict(receipt=broken(
            members=[dict(first, gates={'SCAN': 'FAILED', 'TRUST': 'PASSED'})] + rest)),
        'a member with a gate absent': dict(receipt=broken(
            members=[dict(first, gates={'SCAN': 'PASSED', 'TRUST': None})] + rest)),
        'a member with the gates in conflict': dict(receipt=broken(
            members=[dict(first, gates={'SCAN': 'CONFLICT', 'TRUST': 'PASSED'})] + rest)),
        'a member whose evidence was not observed': dict(receipt=broken(
            members=[dict(first, evidence='NOT_OBSERVED')] + rest)),
        'a member with no observations': dict(receipt=broken(
            members=[{key: value for key, value in first.items() if key != 'observations'}] + rest)),
        'a member with a run of no tool': dict(receipt=broken(members=[dict(first, observations=dict(
            first['observations'], runs={'cosign': 0, 'trivy': 1}))] + rest)),
        'a member with a run of the other tool absent': dict(receipt=broken(members=[dict(first, observations=dict(
            first['observations'], runs={'cosign': 1}))] + rest)),
    }
    for proof in ('E1', 'E2', 'E3', 'E4', 'E5', 'E6'):
        cases[f'a member whose {proof} was not observed'] = dict(receipt=broken(members=[dict(first, observations=dict(
            first['observations'], **{proof: False}))] + rest))
    for name, arguments in cases.items():
        if verdict_code(verdict, **arguments) == 0:
            found.append(f'the Verdict passes {name}')
    # a value that is not in its closed list is refused BEFORE the summary and never reproduced in stdout or stderr: both
    # are published before the sanitizer (Codex A on #35/7677272017)
    marker = 'RAW-MARKER-9f3a'
    invalid = {
        'a gate field that is not valid': broken(members=[dict(first, gates={'SCAN': marker, 'TRUST': 'PASSED'})] + rest),
        'a gate that is not a text': broken(members=[dict(first, gates={'SCAN': [marker], 'TRUST': 'PASSED'})] + rest),
        'a gate name that is not valid': broken(members=[dict(first, gates={'SCAN': 'PASSED', marker: 'PASSED'})] + rest),
        'an evidence field that is not valid': broken(members=[dict(first, evidence=marker)] + rest),
        'a verdict that is not valid': broken(verdict=marker),
        'a verdict that is not a text': broken(verdict=[marker]),
    }
    for name, receipt in invalid.items():
        status, output = verdict_run(verdict, receipt)
        if status == 0:
            found.append(f'the Verdict passes {name}')
        if marker in output:
            found.append(f'the Verdict reproduces {name} in stdout or stderr')
    # the sanitizer replaces what it knows, refuses what it cannot be sure of, and publishes nothing otherwise
    sanitize = embedded(step_named(doc, 'Sanitize the reports')['run'])
    status, out = sanitize_outcome(
        sanitize, {'a.txt': f'role {ROLE} in {ACCOUNT} bucket {BUCKET} and arn:aws:s3:::other-bucket/key'}, IDENTIFIERS)
    if status != 0 or any(item in out.get('a.txt', 'x') for item in (ACCOUNT, BUCKET, 'some-role', 'arn:aws')):
        found.append('the sanitizer does not replace the identifiers of the account')
    status, out = sanitize_outcome(sanitize, {'a.txt': 'a bare arn:aws" is left'}, IDENTIFIERS)
    if status == 0 or out:
        found.append('the sanitizer publishes a text where an identifier remains')
    status, out = sanitize_outcome(sanitize, {'a.txt': 'nothing here'}, {})
    if status == 0 or out:
        found.append('the sanitizer publishes without knowing the identifiers to remove')
    # the steps that record the status of a command, and the steps that always run
    for key in ('ready', 'prefetch'):
        run = step_named(doc, STEP_NAMES[key])['run']
        if '|| rc=$?' not in run or 'echo "$rc" > "$base/reports/$label.exit"' not in run or not re.search(
                r'\[ "\$rc" = 0 \] \|\| \{[^\n]*; exit 1; \}', run):
            found.append(f'the {key} step does not fail the job on a status other than 0')
    run = step_named(doc, STEP_NAMES['verify'])['run']
    if '|| rc=$?' not in run or 'echo "$rc" > "$base/reports/$label.exit"' not in run or 'label=c3-verify' not in run:
        found.append('the verify step does not record its exit status where the Verdict reads it')
    for name in ('Sanitize the reports', 'Upload the sanitized receipt (retention RD-09)'):
        if step_named(doc, name).get('if') != 'always()':
            found.append(f'{name} does not run when the job is red')
    if re.search(r'stderr\.txt"[^\n]*GITHUB_STEP_SUMMARY|cat [^\n]*stderr',
                 '\n'.join(code(item.get('run', '')) for item in steps_of(doc))):
        found.append('a step publishes the raw stderr of the entry')
    return found


class RealWorkflow(unittest.TestCase):
    def test_the_workflow_has_no_problem(self):
        self.assertEqual(problems(TEXT), [])

    def test_the_trigger_is_the_manual_dispatch_alone_with_the_closed_inputs(self):
        doc = load(TEXT)
        self.assertEqual(list(doc['on']), ['workflow_dispatch'])
        self.assertEqual(list(doc['on']['workflow_dispatch']['inputs']), list(INPUTS))
        self.assertEqual(doc['name'], 'Factory - Conformidade do verificador DEV (manual)')

    def test_the_job_that_assumes_the_role_runs_on_develop_only_and_before_any_token(self):
        doc = load(TEXT)
        job = doc['jobs'][JOB]
        self.assertIn("github.ref == 'refs/heads/develop'", job['if'])
        names = [item['name'] for item in job['steps']]
        first_token = min(names.index(name) for name in AWS_STEPS)
        self.assertEqual(names.index('Check the dispatch inputs'), 0)
        self.assertLess(names.index('Check the dispatch inputs'), first_token)
        self.assertEqual([item['name'] for item in job['steps'] if 'id-token' in str(item)], [])
        self.assertEqual(len(doc['jobs']), 1)

    def test_the_pins_are_literal_in_the_workflow_and_are_the_ones_of_the_package(self):
        for value in (verifier_tools.COSIGN_SHA256, verifier_tools.TRIVY_SHA256, verifier_tools.COSIGN_PIN,
                      verifier_tools.TRIVY_PIN):
            self.assertEqual(TEXT.count(value), 1, value)

    def test_the_script_the_workflow_installs_exists_and_nothing_else_of_the_repository_is_run(self):
        installed = re.findall(r'install -m 0644 "\$GITHUB_WORKSPACE/(pipeline/scripts/[a-z_]+\.py)"', TEXT)
        self.assertEqual(sorted(installed), ['pipeline/scripts/health_collect_guard.py',
                                             'pipeline/scripts/prefetch_candidate.py',
                                             'pipeline/scripts/verifier_conformance_entry.py'])
        for path in installed:
            self.assertTrue((ROOT / path).is_file(), path)

    def test_the_retention_policy_declares_the_receipt(self):
        policy = json.loads((ROOT / '.github/artifact-retention.json').read_text(encoding='utf-8'))
        entry = [item for item in policy['artifacts'] if item['workflow'] == NAME]
        self.assertEqual(entry, [{'workflow': NAME, 'name_prefix': 'factory-v2-dev-verifier-conformance-receipt-r',
                                  'retention_days': 90, 'basis': 'RD-09'}])

    def test_the_workflow_the_script_and_the_two_tests_are_protected_and_have_a_code_owner(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location('identity_gate', ROOT / 'pipeline/scripts/identity_gate.py')
        gate = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(gate)
        owners = (ROOT / '.github/CODEOWNERS').read_text(encoding='utf-8')
        mine = ('.github/workflows/' + NAME, 'pipeline/scripts/verifier_conformance_entry.py',
                'tests/unit/test_verifier_conformance_entry.py', 'tests/contracts/test_verifier_conformance_workflow.py')
        for path in mine:
            self.assertTrue(gate.is_protected(path), path)
        for path in mine[2:]:
            self.assertIn(path, gate.PROTECTED_FILES)
            self.assertIn(f'/{path}  @alric-corp/factory-code-owners\n', owners)
        # and only those two files were added to the list of exact files.
        self.assertNotIn('tests/unit/test_verifier_conformance', ' '.join(gate.PROTECTED_PREFIXES))


class Mutants(unittest.TestCase):
    """Each mutant is a workflow this contract must refuse; each rule has one."""

    def mutate(self, old, new, count=1):
        self.assertEqual(TEXT.count(old), count, old)
        return TEXT.replace(old, new)

    def refused(self, text, fragment=''):
        found = problems(text)
        self.assertTrue(found, 'the mutant was accepted')
        self.assertTrue(any(fragment in item for item in found), found)

    def test_another_ref_reaching_the_assume_role(self):
        self.refused(self.mutate("github.ref == 'refs/heads/develop' }}", "github.ref != '' }}"), 'conditioned')
        self.refused(self.mutate('    if: ${{ github.event_name == \'workflow_dispatch\' && github.ref == \'refs/heads/develop\' }}\n', ''),
                     'conditioned')
        self.refused(self.mutate('[ "$GITHUB_REF" = refs/heads/develop ] || fail "develop required"', 'true'), 'first step')

    def test_a_write_released(self):
        for text in (self.mutate('echo "inputs accepted"', 'aws s3 cp x s3://b/k'),
                     self.mutate('echo "inputs accepted"', 'docker push r/i@sha256:0'),
                     self.mutate('echo "inputs accepted"', 'cosign sign x'),
                     self.mutate('echo "inputs accepted"', 'distroless-factory promote --release r1-a1'),
                     self.mutate('echo "inputs accepted"', 'gh api repos/x/y -X POST'),
                     self.mutate('echo "verify ended with exit status ${rc}"', 'aws ecr put-image')):
            self.refused(text, 'write')

    def test_the_guarded_step_replaced_by_another_command(self):
        self.refused(self.mutate('verifier_conformance_entry.py" prefetch', 'prefetch_candidate.py" prefetch'), 'prefetch')

    def test_a_credential_inherited_by_the_tools_or_the_steps(self):
        parts = TEXT.split('env -i PATH=/usr/bin:/bin')
        self.assertEqual(len(parts), 5)   # the pin check and the three steps that reach AWS
        for number in (2, 3, 4):
            mutant = 'env -i PATH=/usr/bin:/bin'.join(parts[:number]) + 'env PATH=/usr/bin:/bin' + \
                'env -i PATH=/usr/bin:/bin'.join(parts[number:])
            self.refused(mutant, 'environment')
        self.refused(self.mutate('AWS_SHARED_CREDENTIALS_FILE="$base/identity/$label/no-credentials"',
                                 'AWS_SHARED_CREDENTIALS_FILE="$HOME/.aws/credentials"', 3), 'environment')
        self.refused(self.mutate('            "$base/venv/bin/python" -I "$base/bin/verifier_conformance_entry.py" verify',
                                 '            AWS_PROFILE=factory-v2-dev-operator "$base/venv/bin/python" -I "$base/bin/verifier_conformance_entry.py" verify'),
                     'profile')

    def test_the_prefetch_run_as_root_or_the_token_left_on_disk(self):
        self.refused(self.mutate('          umask 022\n', '          umask 022\n          sudo true\n'), 'root')
        self.refused(self.mutate("          trap 'rm -f -- \"$base/identity/$label/oidc-token\"' EXIT\n          python3 -I \"$base/bin/oidc_token.py\" \"$base/identity/$label/oidc-token\"\n          cd \"$base/run\"\n          rc=0\n          env -i PATH=/usr/bin:/bin HOME=\"$base/identity/$label\" LANG=C.UTF-8 \\\n            AWS_CONFIG_FILE=\"$base/identity/$label/aws-config\" \\\n            AWS_SHARED_CREDENTIALS_FILE=\"$base/identity/$label/no-credentials\" \\\n            AWS_PROFILE=factory-v2-dev-operator",
                                 "          python3 -I \"$base/bin/oidc_token.py\" \"$base/identity/$label/oidc-token\"\n          cd \"$base/run\"\n          rc=0\n          env -i PATH=/usr/bin:/bin HOME=\"$base/identity/$label\" LANG=C.UTF-8 \\\n            AWS_CONFIG_FILE=\"$base/identity/$label/aws-config\" \\\n            AWS_SHARED_CREDENTIALS_FILE=\"$base/identity/$label/no-credentials\" \\\n            AWS_PROFILE=factory-v2-dev-operator"),
                     'token')

    def test_a_pin_changed_in_one_place_only(self):
        self.refused(self.mutate(verifier_tools.TRIVY_SHA256, '0' * 64), 'pins')
        self.refused(self.mutate(verifier_tools.COSIGN_SHA256, '0' * 64), 'pins')
        self.refused(self.mutate('PINNED_TRIVY: ' + verifier_tools.TRIVY_PIN, 'PINNED_TRIVY: 0.0.1'), 'pins')

    def test_the_isolation_not_proved_or_not_kept(self):
        self.refused(self.mutate(' | tee "$base/reports/network-isolation.txt"', ''), 'isolation')

    def test_a_binding_dropped(self):
        for option in ('--digests "$DISPATCH_DIGESTS" ', '--sha "$DISPATCH_SHA" ', '--config-sha256 "$DISPATCH_CONFIG_SHA256" '):
            self.refused(TEXT.replace(option, '', 1), 'bind')

    def test_something_new(self):
        self.refused(self.mutate('${{ secrets.DEV_CONFIG_ACCOUNT }}', '${{ secrets.NEW_SECRET }}'), 'secret')
        self.refused(self.mutate('vars.FACTORY_V2_DEV_OPTION_B', 'vars.NEW_VARIABLE'), 'variable')
        self.refused(self.mutate('    concurrency:\n', '    environment: dev\n    concurrency:\n'), 'Environment')
        self.refused(self.mutate('on:\n  workflow_dispatch:', 'on:\n  push:\n    branches: [develop]\n  workflow_dispatch:'))
        self.refused(self.mutate('retention-days: 90', 'retention-days: 30'), 'receipt')

    def test_a_step_that_can_be_skipped_or_a_new_step(self):
        self.refused(self.mutate('      - name: Verdict\n        timeout-minutes: 5\n',
                                 "      - name: Verdict\n        if: ${{ false }}\n        timeout-minutes: 5\n"), 'skip')
        self.refused(self.mutate('      - name: Verdict\n', '      - name: Extra\n        run: echo x\n        timeout-minutes: 1\n      - name: Verdict\n'),
                     'closed list')


class LogicMutants(unittest.TestCase):
    """The rules that decide green or red: the real workflow has no problem and each mutant has one."""

    def test_the_real_workflow_has_no_logic_problem(self):
        self.assertEqual(logic_problems(TEXT), [])

    def refused(self, old, new, fragment, count=1):
        self.assertEqual(TEXT.count(old), count, old)
        found = logic_problems(TEXT.replace(old, new))
        self.assertTrue(any(fragment in item for item in found), (old, found))

    def test_the_verdict_mutants(self):
        gates = "if member['gates'] != {'SCAN': 'PASSED', 'TRUST': 'PASSED'} or member['evidence'] != 'OBSERVED':"
        verdict = "if (code, receipt.get('verdict')) != (0, 'CONFORM'):"
        for old, new, fragment in (
                (verdict, 'if False:', 'Verdict passes'),
                (verdict, "if receipt.get('verdict') != 'CONFORM':", 'exit status'),
                (verdict, 'if code != 0:', 'NOT_'),
                ('if receipt.get(key) != value:', 'if False:', 'another'),
                ("if {name: item.get('digest') for name, item in found.items()} != digests:", 'if False:', 'member'),
                ("or member['artifact'] in found:", 'or False:', 'repeated'),
                (gates, "if member['gates'] != {'SCAN': 'PASSED', 'TRUST': 'PASSED'}:", 'evidence'),
                (gates, "if member['evidence'] != 'OBSERVED':", 'gate'),
                ("any(seen.get(proof) is not True for proof in ('E1', 'E2', 'E3', 'E4', 'E5', 'E6'))", 'False', 'observed'),
                ("any(type(runs.get(tool)) is not int or runs[tool] < 1 for tool in ('cosign', 'trivy')):", 'False:', 'run'),
                ("for proof in ('E1', 'E2', 'E3', 'E4', 'E5', 'E6')) \\\n", "for proof in ('E1', 'E2', 'E3', 'E4', 'E5')) \\\n", 'E6'),
                ("code = int((reports / 'c3-verify.exit').read_text().strip())", 'code = 0', 'exit status'),
        ):
            with self.subTest(old=old[:50], new=new[:30]):
                self.refused(old, new, fragment)

    def test_an_empty_receipt_needs_both_of_its_guards_removed_to_pass(self):
        # the two guards overlap on purpose (no member, and not exactly the members of the dispatch): each alone is an
        # equivalent mutant, so the mutant removes both.
        text = TEXT.replace('if not isinstance(members, list) or not members:', 'if not isinstance(members, list):')
        self.assertEqual(logic_problems(text), [])
        text = text.replace("if {name: item.get('digest') for name, item in found.items()} != digests:", 'if False:')
        self.assertTrue(any('no member' in item for item in logic_problems(text)))

    def test_the_verdict_mutants_of_the_closed_values(self):
        for old, new, fragment in (
                ("if receipt.get('verdict') not in ('CONFORM', 'NOT_CONFORM', 'NOT_CONCLUDED'):", 'if False:', 'reproduces'),
                ("or any(value not in GATE_VALUES for value in gates.values()) \\\n", "\\\n", 'reproduces'),
                ("or member.get('evidence') not in ('OBSERVED', 'NOT_OBSERVED'):", ':', 'reproduces'),
        ):
            with self.subTest(old=old[:50]):
                self.refused(old, new, fragment)

    def test_the_steps_that_record_a_status_and_the_steps_that_always_run(self):
        ok = '[ "$rc" = 0 ] || {'
        self.assertEqual(TEXT.count(ok), 2)
        first = TEXT.index(ok)
        second = TEXT.index(ok, first + 1)
        for position, key in ((first, 'ready'), (second, 'prefetch')):
            mutant = TEXT[:position] + '[ "$rc" = 0 ] || true; { :' + TEXT[position + len('[ "$rc" = 0 ] || {'):]
            self.assertTrue(any(key in item for item in logic_problems(mutant)), key)
        self.refused('          echo "$rc" > "$base/reports/$label.exit"\n          echo "verify ended',
                     '          echo "verify ended', 'verify step', count=1)
        self.refused("        if: always()\n        timeout-minutes: 5\n        env:\n          # The shared sanitizer",
                     "        if: success()\n        timeout-minutes: 5\n        env:\n          # The shared sanitizer",
                     'Sanitize the reports does not run')
        self.refused("        if: always()\n        timeout-minutes: 10\n", "        if: success()\n        timeout-minutes: 10\n",
                     'Upload the sanitized receipt')

    def test_the_sanitizer_mutants(self):
        refusal = "if any(literal in text for literal, _ in literals) or 'arn:aws' in text:"
        self.refused(refusal, 'if False:', 'identifier remains')
        self.refused("              for literal, placeholder in literals:\n                  text = text.replace(literal, placeholder)\n",
                     '', 'does not replace')

    def test_the_raw_diagnostic_is_not_published(self):
        old = '          tee -a "$GITHUB_STEP_SUMMARY" < "$base/reports/$label.stdout.txt"\n'
        self.assertEqual(TEXT.count(old), 2)
        mutant = TEXT.replace(old, '          cat "$base/reports/$label.stdout.txt" "$base/reports/$label.stderr.txt" | tee -a "$GITHUB_STEP_SUMMARY"\n')
        self.assertTrue(any('raw stderr' in item for item in logic_problems(mutant)))


if __name__ == '__main__':
    unittest.main()
