"""Static checks of the approval by policy wrapper, DEV (D20, D51; #219; CL-12 recorte DEV §3.1).

The workflow never runs here. These checks read approve-policy-dev.yml as text and as a document,
and run the programs it embeds (the extractor of the shared steps, the adapter of the pre-fetch and
the judge of the reports) on synthetic inputs. What they hold: no person and no actor is part of the
path; a dispatch is the only trigger; the only environment is DEV; the one command that can write
runs once, after the evidence, the first invocation, the judge of its report and the pre-fetch, and
only when the first invocation ended ready; a first report that is not of this run stops the job
before the write; a report that is not an approval written by this run ends the job red. No network,
no AWS.
"""
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

from tests.contracts.test_promote_dev_workflow import load

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / '.github' / 'workflows'
TEXT = (WORKFLOWS / 'approve-policy-dev.yml').read_text(encoding='utf-8')
DOC = load(TEXT)
JOB = DOC['jobs']['approve-policy-dev']
STEPS = JOB['steps']
PROMOTE_TEXT = (WORKFLOWS / 'promote-dev.yml').read_text(encoding='utf-8')
PROMOTE_STEPS = load(PROMOTE_TEXT)['jobs']['promote-dev']['steps']
INSPECT_STEPS = load((WORKFLOWS / 'inspect-dev.yml').read_text(encoding='utf-8'))['jobs']['inspect-dev']['steps']
GROUP = 'factory-v2-destination-DEV'
INPUTS = {'sha', 'release', 'units', 'smoke_runs', 'window', 'config_sha256'}
ORDER = [
    'Record the start of the run', 'Check the inputs', 'Check out the authorized commit',
    'Confirm the checked-out commit', 'Set up Python', 'Extract the shared steps of promote-dev.yml',
    'Install the pinned CLI (shared with promote-dev)', 'Read back the CLI identity (shared with promote-dev)',
    'Install the pinned AWS SDK (shared with promote-dev)',
    'Prepare the configuration, the profiles and the helpers (shared with promote-dev)',
    'S3 records preflight (CL-09 §10.3, item 2)',
    'Option B - install the verifier tools (shared with promote-dev)',
    'Option B - prove the no-network namespace (shared with promote-dev)',
    "Read this run's start time (the approval instant)", 'Collect the evidence of the release from GitHub',
    'Invocation 1 of 2 - approve-by-policy --before-verifier',
    'Check the first report against this run (before the verifier and the write)',
    'Give the digests of the release to the shared pre-fetch step',
    'Option B - pre-fetch the layouts of the release (shared with promote-dev)',
    'Invocation 2 of 2 - approve-by-policy (the only write)', 'Verdict', 'Sanitize the reports',
    'Upload the sanitized reports (retention RD-09)',
]
SHARED = {
    'install-cli': 'Install the pinned CLI (KI-16, slice 2)',
    'read-back': 'Read back the CLI identity (CL-17 §3.2.8)',
    'install-sdk': 'Install the pinned AWS SDK into the CLI venv',
    'prepare': 'Prepare the configuration and the profiles',
    'verifier-tools': 'Option B - install the pinned cosign and Trivy, the Trivy DB and the trusted root',
    'no-network': 'Option B - prove the no-network namespace has only loopback and no route',
    'prefetch': "Option B - pre-fetch each candidate's OCI layout by digest",
}
SHA = 'c' * 40
CONFIG = 'f' * 64
RELEASE = 'r100-a1'
OP = 'op-promote-r900-a1'
VERSION = f'0.1.0.dev0+g{SHA}'
READY, WRITE = 'Invocation 1 of 2 - approve-by-policy --before-verifier', 'Invocation 2 of 2 - approve-by-policy (the only write)'
JUDGE = 'Check the first report against this run (before the verifier and the write)'
ADAPTER, PREFETCH = ('Give the digests of the release to the shared pre-fetch step',
                     'Option B - pre-fetch the layouts of the release (shared with promote-dev)')
EVIDENCE_KEPT = ('Sanitize the reports', 'Upload the sanitized reports (retention RD-09)')


def step(name, steps=STEPS):
    found = [item for item in steps if item['name'] == name]
    if len(found) != 1:
        raise AssertionError(f'expected exactly one step {name!r}, found {len(found)}')
    return found[0]


def code(text):
    """The lines of a run block that are not comments."""
    return '\n'.join(line for line in text.splitlines() if not line.strip().startswith('#'))


def embedded(name):
    """The Python program a step feeds to ``python3 -I -`` through a here-document."""
    found = re.findall(r"<<'PY'[^\n]*\n(.*?)\nPY(?:\n|$)", step(name)['run'], re.S)
    if len(found) != 1:
        raise AssertionError(f'{name!r} embeds {len(found)} programs')
    return found[0] + '\n'


def invocation(name):
    """The command line of the CLI in a step, from the program to the redirection of its report."""
    found = re.findall(r'"\$base/venv/bin/distroless-factory" (approve-by-policy [^>]*)> "\$base/reports/\$label\.json"',
                       step(name)['run'])
    if len(found) != 1:
        raise AssertionError(f'{name!r} has {len(found)} invocations of approve-by-policy')
    return ' '.join(found[0].replace('\\\n', ' ').split())


def run_program(program, *args):
    return subprocess.run([sys.executable, '-I', '-', *map(str, args)], input=program, capture_output=True,
                          text=True, timeout=60)


class TriggerTests(unittest.TestCase):
    def test_a_dispatch_is_the_only_trigger_with_no_call_and_no_schedule(self):
        # As every other workflow that assumes the role: the chain starts it by a dispatch.
        self.assertEqual(list(DOC['on']), ['workflow_dispatch'])
        self.assertNotRegex(TEXT, r'(?m)^\s*(schedule|push|pull_request|pull_request_target|workflow_run|workflow_call):')

    def test_the_dispatch_takes_these_required_inputs_and_none_is_an_approver_or_an_instant(self):
        inputs = DOC['on']['workflow_dispatch']['inputs']
        self.assertEqual(set(inputs), INPUTS)
        self.assertTrue(all(item['required'] in (True, 'true') and item['type'] == 'string' and item.get('default') == ''
                            for item in inputs.values()))

    def test_one_job_in_the_write_group_of_dev_that_is_never_cancelled(self):
        self.assertEqual(list(DOC['jobs']), ['approve-policy-dev'])
        self.assertEqual(JOB['concurrency']['group'], GROUP)
        self.assertIn(JOB['concurrency']['cancel-in-progress'], (False, 'false'))
        self.assertEqual(DOC['permissions'], {'contents': 'read'})
        self.assertEqual(JOB['permissions'], {'contents': 'read', 'id-token': 'write', 'actions': 'read'})

    def test_the_steps_are_these_in_this_order(self):
        self.assertEqual([item['name'] for item in STEPS], ORDER)

    def test_the_job_limit_is_not_less_than_the_sum_of_its_steps(self):
        self.assertTrue(all('timeout-minutes' in item for item in STEPS))
        total = sum(int(item['timeout-minutes']) for item in STEPS)
        self.assertGreaterEqual(int(JOB['timeout-minutes']), total)
        # 252 until #237 added the S3 records preflight step (3 minutes).
        self.assertEqual(int(JOB['timeout-minutes']), 255)


class NoPersonTests(unittest.TestCase):
    """D51, P4 (b): the authorization is the gates. Nothing here reads who started the run."""

    def test_no_actor_owner_identity_or_environment_reviewer_is_part_of_the_path(self):
        body = code(TEXT)
        for text in ('github.actor', 'github.triggering_actor', 'FACTORY_V2_OWNER', 'TRIGGERING_ACTOR', 'ACTOR_ID',
                     '--approver'):
            with self.subTest(text=text):
                self.assertNotIn(text, body)
        self.assertNotIn('environment', JOB)

    def test_the_event_that_started_the_run_is_not_a_condition(self):
        self.assertNotRegex(code(TEXT), r'GITHUB_EVENT_NAME"? *(=|!=)')
        self.assertNotIn('github.event_name', code(TEXT))

    def test_the_approval_instant_is_the_start_of_this_run_never_an_input(self):
        script = step("Read this run's start time (the approval instant)")['run']
        self.assertIn('actions/runs/${GITHUB_RUN_ID}/attempts/${GITHUB_RUN_ATTEMPT}', script)
        self.assertIn("--jq '.run_started_at'", script)
        self.assertIn('echo "APPROVED_AT=${started}" >> "$GITHUB_ENV"', script)
        self.assertEqual(len(re.findall(r'--approved-at "\$APPROVED_AT"', TEXT)), 2)


class OnlyDevTests(unittest.TestCase):
    def test_every_invocation_names_dev_and_no_code_line_names_hom(self):
        self.assertEqual(set(re.findall(r'--env ([A-Za-z]+)', TEXT)), {'DEV'})
        self.assertNotRegex(code(TEXT), r'\bHOM\b')
        self.assertEqual(set(re.findall(r'FACTORY_V2_([A-Z]+)_', code(TEXT))), {'DEV'})

    def test_the_header_says_dev_alone_and_that_nothing_here_writes_for_hom(self):
        self.assertIn('It exists for DEV alone', TEXT)
        self.assertIn('nothing here writes for HOM', TEXT)


class WriteTests(unittest.TestCase):
    def test_the_command_that_can_write_runs_once_and_only_after_a_ready_first_invocation(self):
        users = [item['name'] for item in STEPS if 'distroless-factory" approve-by-policy' in item.get('run', '')]
        self.assertEqual(users, [READY, WRITE])
        common = ('approve-by-policy --config "$base/config/dev.toml" --env DEV --op-id "$op_id" '
                  '--release "$DISPATCH_RELEASE" --approved-at "$APPROVED_AT" --evidence "$base/reports/evidence.json"')
        self.assertEqual(invocation(READY), common + ' --before-verifier')
        self.assertEqual(invocation(WRITE), common)
        self.assertEqual(step(WRITE)['if'], "${{ steps.ready.outputs.decision == 'READY_FOR_VERIFIER' }}")
        self.assertEqual(step(READY)['id'], 'ready')
        self.assertNotIn('if', step(READY))

    def test_no_other_command_of_the_cli_and_no_other_writer_is_called(self):
        commands = set(re.findall(r'distroless-factory" ([a-z-]+)', TEXT))
        self.assertEqual(commands, {'approve-by-policy', 'units'})
        body = code(TEXT)
        for text in (' promote ', ' approve --', 'register-release', 'reconcile', 'aws s3', 'aws ecr', 'docker push',
                     'cosign sign', 'gh workflow run', 'gh pr ', 'git push'):
            with self.subTest(text=text):
                self.assertNotIn(text, body)

    def test_a_first_invocation_that_is_not_ready_or_already_approved_stops_the_job(self):
        script = step(READY)['run']
        self.assertIn('[ "$rc" = 0 ] || {', script)
        self.assertIn('case "$decision" in READY_FOR_VERIFIER|ALREADY_APPROVED) ;;', script)
        self.assertIn('echo "decision=${decision}" >> "$GITHUB_OUTPUT"', script)

    def test_both_invocations_use_their_own_profile_the_same_operation_and_the_same_evidence(self):
        for name, label in ((READY, 'p1-ready'), (WRITE, 'p2-approve')):
            script = step(name)['run']
            with self.subTest(step=name):
                self.assertIn(f'label={label}', script)
                self.assertIn('op_id="op-promote-r${GITHUB_RUN_ID}-a${GITHUB_RUN_ATTEMPT}"', script)
                self.assertIn('--evidence "$base/reports/evidence.json"', script)
                self.assertIn('--release "$DISPATCH_RELEASE"', script)
                self.assertIn('env -i PATH=/usr/bin:/bin HOME="$base/identity/$label" LANG=C.UTF-8', script)
                self.assertLess(script.index("trap 'rm -f -- \"$base/identity/$label/oidc-token\"' EXIT"),
                                script.index('python3 -I "$base/bin/oidc_token.py"'))

    def test_the_pre_fetch_runs_only_between_a_ready_first_invocation_and_the_write(self):
        condition = "${{ steps.ready.outputs.decision == 'READY_FOR_VERIFIER' && vars.FACTORY_V2_DEV_OPTION_B == 'true' }}"
        for name in (ADAPTER, PREFETCH):
            self.assertEqual(step(name)['if'], condition)

    def test_the_first_report_is_judged_right_after_the_first_invocation_and_before_the_write(self):
        names = [item['name'] for item in STEPS]
        self.assertEqual(names.index(JUDGE), names.index(READY) + 1)
        for later in (ADAPTER, PREFETCH, WRITE, 'Verdict'):
            with self.subTest(later=later):
                self.assertLess(names.index(JUDGE), names.index(later))
        # It always runs after a first invocation that ended well, and its failure stops the job.
        self.assertNotIn('if', step(JUDGE))

    def test_a_failed_step_stops_everything_but_the_keeping_of_the_evidence(self):
        # A condition without a status function only holds after success: no step but the two that
        # keep the evidence names one, and no step goes on after an error.
        for item in STEPS:
            with self.subTest(step=item['name']):
                self.assertNotIn('continue-on-error', item)
                if item['name'] not in EVIDENCE_KEPT:
                    self.assertNotRegex(str(item.get('if', '')), r'always\(|failure\(|cancelled\(|success\(')
        self.assertNotIn('continue-on-error', JOB)

    def test_the_verdict_runs_the_judge_the_first_check_wrote_with_the_same_arguments(self):
        call = r'python3 -I "\$base/bin/approval_judge\.py" ([a-z]+) (.*?) \| tee -a "\$GITHUB_STEP_SUMMARY"'
        first, verdict = re.findall(call, step(JUDGE)['run'], re.S), re.findall(call, step('Verdict')['run'], re.S)
        self.assertEqual(([mode for mode, _ in first], [mode for mode, _ in verdict]), (['first'], ['verdict']))
        self.assertEqual(first[0][1], verdict[0][1])
        self.assertEqual(' '.join(first[0][1].replace('\\\n', ' ').split()),
                         '"$base/reports" "$DISPATCH_SHA" "$DISPATCH_CONFIG_SHA256" "$DISPATCH_RELEASE" '
                         '"op-promote-r${GITHUB_RUN_ID}-a${GITHUB_RUN_ATTEMPT}" "${FACTORY_PUBLIC_VERSION}+g${DISPATCH_SHA}" '
                         '"$GITHUB_WORKSPACE/policies"')
        # Written once, never over an existing file, and run by these two steps alone.
        script = step(JUDGE)['run']
        self.assertLess(script.index('set -C\n'), script.index('cat > "$base/bin/approval_judge.py" <<\'PY\'\n'))
        self.assertEqual(TEXT.count('approval_judge.py'), 3)
        self.assertNotIn("<<'PY'", step('Verdict')['run'])
        # The status of the judge is the status of the step: the pipe to the summary does not hide it.
        for name in (JUDGE, 'Verdict'):
            with self.subTest(step=name):
                self.assertIn('set -euo pipefail\n', code(step(name)['run']))

    def test_the_verdict_runs_only_when_nothing_failed_and_the_evidence_is_always_uploaded(self):
        self.assertNotIn('if', step('Verdict'))
        for name in ('Sanitize the reports', 'Upload the sanitized reports (retention RD-09)'):
            self.assertEqual(step(name)['if'], 'always()')
        upload = step('Upload the sanitized reports (retention RD-09)')
        self.assertEqual(upload['with']['name'],
                         'factory-v2-dev-approve-policy-reports-r${{ github.run_id }}-a${{ github.run_attempt }}')
        self.assertEqual(upload['with']['path'], '${{ runner.temp }}/factory-v2/public/')
        self.assertEqual(str(upload['with']['retention-days']), '90')


class EvidenceStepTests(unittest.TestCase):
    SCRIPT = step('Collect the evidence of the release from GitHub')['run']

    def test_it_only_reads_github_by_the_exact_run_and_attempt(self):
        body = code(self.SCRIPT)
        calls = re.findall(r'\bgh ([a-z]+ [a-z]+|api)\b', body)
        self.assertEqual(sorted(set(calls)), ['api', 'run download'])
        self.assertNotRegex(body, r'gh api[^\n]*(-X|--method|-f |-F |--field|--input)')
        self.assertEqual(len(re.findall(r'gh api "repos/\$\{GITHUB_REPOSITORY\}/actions/runs/\$\{[a-z_]+\}/attempts/\$\{[a-z_]+\}"',
                                        body)), 2)
        self.assertNotIn('oidc_token', body)
        self.assertEqual(step('Collect the evidence of the release from GitHub')['env'], {'GH_TOKEN': '${{ github.token }}'})

    def test_the_build_run_is_the_one_the_release_id_names(self):
        self.assertIn('[[ "$DISPATCH_RELEASE" =~ ^r([0-9]+)-a([0-9]+)$ ]]', self.SCRIPT)
        self.assertIn('source_run="${BASH_REMATCH[1]}"; source_attempt="${BASH_REMATCH[2]}"', self.SCRIPT)
        self.assertIn('--name "scan-evidence-${source_attempt}"', self.SCRIPT)

    def test_the_artifacts_of_the_smoke_are_the_ones_of_the_run_named_for_each_unit(self):
        self.assertIn('--name "factory-v2-dev-consumer-smoke-summary-r${run_id}-a${attempt}"', self.SCRIPT)
        self.assertIn('--pattern "factory-v2-dev-consumer-smoke-platform-*-r${run_id}-a${attempt}"', self.SCRIPT)
        smoke = (WORKFLOWS / 'consumer-smoke-dev.yml').read_text(encoding='utf-8')
        self.assertIn('name: factory-v2-dev-consumer-smoke-summary-r${{ github.run_id }}-a${{ github.run_attempt }}', smoke)
        self.assertIn('name: factory-v2-dev-consumer-smoke-platform-${{ matrix.arch }}-r${{ github.run_id }}-a${{ github.run_attempt }}',
                      smoke)

    def test_the_document_is_written_by_the_evidence_script_from_the_units_of_the_installed_cli(self):
        self.assertIn('"$base/venv/bin/distroless-factory" units list --format json > "$evidence/units.json"', self.SCRIPT)
        self.assertIn('python3 -I "$GITHUB_WORKSPACE/pipeline/scripts/approval_evidence_dev.py"', self.SCRIPT)
        for argument in ('--repository "$GITHUB_REPOSITORY"', '--release "$DISPATCH_RELEASE"', '--units "$DISPATCH_UNITS"',
                         '--build-run "$evidence/build-run.json"', '--reports "$evidence/build/reports"',
                         '--smoke-root "$evidence/smoke"', '--out "$base/reports/evidence.json"'):
            with self.subTest(argument=argument):
                self.assertIn(argument, self.SCRIPT)
        self.assertTrue((ROOT / 'pipeline/scripts/approval_evidence_dev.py').is_file())

    def test_the_inputs_are_checked_before_anything_is_checked_out(self):
        script = step('Check the inputs')['run']
        for text in ('[ "$GITHUB_REF" = refs/heads/develop ]', '[ "$DISPATCH_SHA" = "$GITHUB_SHA" ]',
                     '[[ "$DISPATCH_RELEASE" =~ ^${short}$ ]]', '[[ "$DISPATCH_UNITS" =~ ^${unit}(\\ ${unit})*$ ]]',
                     '[[ "$DISPATCH_SMOKE_RUNS" =~ ^${unit}=${short}(\\ ${unit}=${short})*$ ]]',
                     '[[ "$DISPATCH_CONFIG_SHA256" =~ ^[0-9a-f]{64}$ ]]'):
            with self.subTest(text=text):
                self.assertIn(text, script)
        self.assertLess(ORDER.index('Check the inputs'), ORDER.index('Check out the authorized commit'))


class SharedStepsTests(unittest.TestCase):
    """Nothing is copied from promote-dev.yml: the extractor is run here on the real file."""

    PROGRAM = embedded('Extract the shared steps of promote-dev.yml')

    def extract(self, text=None):
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        source = Path(holder.name) / 'promote-dev.yml'
        source.write_text(PROMOTE_TEXT if text is None else text, encoding='utf-8')
        out = Path(holder.name) / 'shared'
        out.mkdir()
        return run_program(self.PROGRAM, source, out), out

    def test_the_names_it_looks_for_are_the_ones_listed_here(self):
        self.assertEqual(dict(re.findall(r"^    '([a-z-]+)': [\"'](.+?)[\"'],$", self.PROGRAM, re.M)), SHARED)

    def test_each_extract_is_the_run_block_of_that_step_of_promote_dev(self):
        done, out = self.extract()
        self.assertEqual(done.returncode, 0, done.stderr)
        for file, name in SHARED.items():
            with self.subTest(step=name):
                text = (out / f'{file}.sh').read_text(encoding='utf-8')
                self.assertEqual(text.rstrip('\n'), step(name, PROMOTE_STEPS)['run'].rstrip('\n'))
                self.assertIn(f'shared step {name!r}: sha256 {hashlib.sha256(text.encode()).hexdigest()}', done.stdout)

    def test_the_literal_env_of_a_step_is_extracted_and_an_expression_never_is(self):
        _, out = self.extract()
        self.assertEqual((out / 'verifier-tools.env').read_text(encoding='utf-8'),
                         'TRIVY_DB_REPOSITORY=ghcr.io/aquasecurity/trivy-db:2\n'
                         'TRIVY_JAVA_DB_REPOSITORY=ghcr.io/aquasecurity/trivy-java-db:1\n')
        literal = {key: value for key, value in step(SHARED['verifier-tools'], PROMOTE_STEPS)['env'].items()
                   if '${{' not in str(value)}
        self.assertEqual(literal, {'TRIVY_DB_REPOSITORY': 'ghcr.io/aquasecurity/trivy-db:2',
                                   'TRIVY_JAVA_DB_REPOSITORY': 'ghcr.io/aquasecurity/trivy-java-db:1'})
        for file in ('install-cli', 'read-back', 'install-sdk', 'prepare', 'no-network', 'prefetch'):
            with self.subTest(file=file):
                self.assertEqual((out / f'{file}.env').read_text(encoding='utf-8'), '')

    def test_the_expressions_the_shared_steps_need_are_given_by_the_steps_that_run_them(self):
        masked = {
            'FACTORY_V2_DEV_ACCOUNT': '${{ secrets.DEV_CONFIG_ACCOUNT }}',
            'FACTORY_V2_DEV_OPERATOR_ROLE_ARN': '${{ secrets.DEV_CONFIG_ROLE }}',
            'FACTORY_V2_DEV_RECORDS_BUCKET': '${{ secrets.DEV_CONFIG_BUCKET }}',
        }
        pairs = (('prepare', 'Prepare the configuration, the profiles and the helpers (shared with promote-dev)',
                  tuple(masked)),
                 ('prefetch', 'Option B - pre-fetch the layouts of the release (shared with promote-dev)',
                  ('FACTORY_V2_DEV_ACCOUNT',)))
        for file, mine, inputs in pairs:
            shared = step(SHARED[file], PROMOTE_STEPS)
            theirs = {key: value for key, value in shared.get('env', {}).items()
                      if '${{' in str(value)}
            with self.subTest(file=file):
                self.assertEqual(theirs, {key: masked[key] for key in inputs})
                self.assertEqual(step(mine)['env'], {key: '${{ vars.' + key + ' }}' for key in inputs})
                self.assertNotIn('DEV_CONFIG_MATCHES', shared['run'])

    def test_a_missing_or_repeated_step_fails_the_extraction(self):
        name = SHARED['prefetch']
        missing = PROMOTE_TEXT.replace(f'      - name: {name}\n', '      - name: renamed\n', 1)
        twice = PROMOTE_TEXT + f'      - name: {name}\n        run: |\n          true\n'
        for label, text in (('missing', missing), ('repeated', twice)):
            with self.subTest(case=label):
                done, _ = self.extract(text)
                self.assertNotEqual(done.returncode, 0)
                self.assertIn(f'steps named {name!r}', done.stderr)

    def test_every_extract_is_run_by_exactly_one_step_as_it_is(self):
        ran = re.findall(r'bash --noprofile --norc -eo pipefail "\$(?:RUNNER_TEMP/factory-v2|base)/shared/([a-z-]+)\.sh"', TEXT)
        self.assertEqual(sorted(ran), sorted(SHARED))
        self.assertIn('set -a; . "$base/shared/verifier-tools.env"; set +a', TEXT)

    def test_the_option_b_steps_have_the_condition_they_have_in_promote_dev(self):
        condition = "${{ vars.FACTORY_V2_DEV_OPTION_B == 'true' }}"
        for file, mine in (('verifier-tools', 'Option B - install the verifier tools (shared with promote-dev)'),
                           ('no-network', 'Option B - prove the no-network namespace (shared with promote-dev)')):
            with self.subTest(file=file):
                self.assertEqual(step(SHARED[file], PROMOTE_STEPS)['if'], condition)
                self.assertEqual(step(mine)['if'], condition)
        self.assertEqual(step(SHARED['prefetch'], PROMOTE_STEPS)['if'], condition)


class PrefetchAdapterTests(unittest.TestCase):
    PROGRAM = embedded('Give the digests of the release to the shared pre-fetch step')

    def adapt(self, ready):
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        source, target = Path(holder.name) / 'p1-ready.json', Path(holder.name) / '2-plan.json'
        source.write_text(json.dumps(ready), encoding='utf-8')
        return run_program(self.PROGRAM, source, target), target

    def test_the_file_has_the_images_of_the_release_in_the_form_the_shared_pre_fetch_reads(self):
        digests = {'go1-26': 'sha256:' + '1' * 64, 'go1-26-dev': 'sha256:' + '2' * 64}
        done, target = self.adapt({'release': {'digests': digests}})
        self.assertEqual(done.returncode, 0, done.stderr)
        document = json.loads(target.read_text(encoding='utf-8'))
        self.assertEqual(document, {'plan': {'release': {'images': [
            {'artifact': name, 'digest': digest} for name, digest in digests.items()]}}})
        # The reader of the shared step, taken from promote-dev.yml, accepts it and prints the same pairs.
        shared = step(SHARED['prefetch'], PROMOTE_STEPS)['run']
        reader = re.search(r"python3 -I -c '\n(.*?)\n' \"\$base/reports/2-plan\.json\"", shared, re.S).group(1)
        read = subprocess.run([sys.executable, '-I', '-c', reader, str(target)], capture_output=True, text=True, timeout=60)
        self.assertEqual((read.returncode, read.stdout.splitlines()),
                         (0, [f'{name} {digest}' for name, digest in digests.items()]))

    def test_no_digest_or_an_existing_file_fails(self):
        for ready in ({}, {'release': None}, {'release': {'digests': {}}}):
            with self.subTest(ready=ready):
                done, target = self.adapt(ready)
                self.assertNotEqual(done.returncode, 0)
                self.assertFalse(target.exists())
        done, target = self.adapt({'release': {'digests': {'a': 'sha256:' + '1' * 64}}})
        again = run_program(self.PROGRAM, target.parent / 'p1-ready.json', target)
        self.assertNotEqual(again.returncode, 0)


class JudgeCase(unittest.TestCase):
    """Synthetic reports for the judge of the reports, the one program of the steps JUDGE and Verdict."""

    PROGRAM = embedded(JUDGE)
    DIGESTS = {'go1-26': 'sha256:' + '1' * 64, 'go1-26-dev': 'sha256:' + '2' * 64}

    def setUp(self):
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        self.root = Path(holder.name)
        self.reports = self.root / 'reports'
        self.reports.mkdir()
        (self.root / 'policies/promotion').mkdir(parents=True)
        (self.root / 'policies/producers.json').write_text('{"p": 1}\n')
        (self.root / 'policies/promotion/DEV.json').write_text('{"d": 1}\n')
        self.policies = [{'path': path, 'sha256': hashlib.sha256((self.root / 'policies' / path).read_bytes()).hexdigest()}
                         for path in ('producers.json', 'promotion/DEV.json')]

    def report(self, decision, code=0, **changes):
        approver = f'policy:approval-DEV-1@{SHA}'
        value = {
            'record': 'approval-policy-report', 'schema_version': 1, 'command': 'approve-by-policy', 'environment': 'DEV',
            'op_id': OP, 'exit_code': code, 'decision': decision, 'policy': {'id': 'approval-DEV-1'},
            'release': {'release_id': RELEASE, 'digests': dict(self.DIGESTS), 'release_sha256': 'e' * 64},
            'refusals': [], 'verifier': None, 'write': None,
            'provenance': {'config_sha256': CONFIG, 'policies': self.policies,
                           'executor': {'revision': SHA, 'version': VERSION}},
        }
        if decision == 'APPROVED':
            value['verifier'] = [{'artifact': name, 'gate': gate, 'digest': digest, 'status': 'PASSED'}
                                 for name, digest in self.DIGESTS.items() for gate in ('TRUST', 'SCAN')]
            value['write'] = {'outcome': 'CREATED', 'read_back': {'approver': approver}}
        if decision == 'ALREADY_APPROVED':
            value['write'] = {'outcome': None, 'read_back': {'approver': 'owner-login:1'}}
        value.update(changes)
        return value

    def place(self, label, report, code=None):
        (self.reports / f'{label}.json').write_text(json.dumps(report), encoding='utf-8')
        (self.reports / f'{label}.exit').write_text(f'{report["exit_code"] if code is None else code}\n')

    def judge(self, mode):
        return run_program(self.PROGRAM, mode, self.reports, SHA, CONFIG, RELEASE, OP, VERSION, self.root / 'policies')

    def ready(self, **changes):
        report = self.report('READY_FOR_VERIFIER', **changes)
        report['refusals'] = [{'gate': 'TRUST', 'detail': 'not evaluated'}, {'gate': 'SCAN', 'detail': 'not evaluated'}]
        self.place('p1-ready', report)

    def not_of_this_run(self):
        """One change of a report per fact the judge checks, by the name the judge gives the fact."""
        def provenance(**changes):
            return {'provenance': {'config_sha256': CONFIG, 'policies': self.policies,
                                   'executor': {'revision': SHA, 'version': VERSION}, **changes}}

        return {
            'record': dict(record='operation-report'),
            'command': dict(command='approve'),
            'operation': dict(op_id='op-promote-r1-a1'),
            'release': dict(release={'release_id': 'r99-a1', 'digests': dict(self.DIGESTS), 'release_sha256': 'e' * 64}),
            'revision': provenance(executor={'revision': 'd' * 40, 'version': VERSION}),
            'configuration': provenance(config_sha256='0' * 64),
            'policies': provenance(policies=self.policies[:1]),
            'policy': dict(policy={'id': 'approval-DEV-2'}),
        }


class FirstReportTests(JudgeCase):
    """The judge on the report of the first invocation alone: what stops the job before the only write."""

    def first(self):
        return self.judge('first')

    def test_a_ready_report_of_this_run_passes_and_the_second_report_is_not_read(self):
        self.ready()
        (self.reports / 'p2-approve.json').write_text('not a report')
        done = self.first()
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(done.stdout, f'first invocation for {RELEASE}: READY_FOR_VERIFIER, and the report is of this run\n')

    def test_an_approval_that_already_existed_passes(self):
        self.place('p1-ready', self.report('ALREADY_APPROVED'))
        done = self.first()
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(done.stdout, f'first invocation for {RELEASE}: ALREADY_APPROVED, and the report is of this run\n')

    def test_a_report_that_is_not_of_this_run_stops_and_says_what_differs(self):
        for name, changes in self.not_of_this_run().items():
            for decision in ('READY_FOR_VERIFIER', 'ALREADY_APPROVED'):
                with self.subTest(case=name, decision=decision):
                    self.place('p1-ready', self.report(decision, **changes))
                    done = self.first()
                    self.assertNotEqual(done.returncode, 0)
                    self.assertIn(f'p1-ready: the report is not of this run: {name}', done.stderr)
                    self.assertEqual(done.stdout, '')

    def test_a_file_of_the_policies_directory_that_the_report_does_not_list_stops(self):
        # 2026-11-20: a fifth file under policies/, which the CLI does not read, made every report differ
        # from the directory. The job has to stop on the first report, with nothing written.
        self.ready()
        self.assertEqual(self.first().returncode, 0)
        (self.root / 'policies/identity').mkdir()
        (self.root / 'policies/identity/matrix.json').write_text('{}\n')
        done = self.first()
        self.assertNotEqual(done.returncode, 0)
        self.assertIn('p1-ready: the report is not of this run: policies', done.stderr)

    def test_an_exit_code_that_is_not_the_one_of_the_process_stops(self):
        self.place('p1-ready', self.report('READY_FOR_VERIFIER'), code=3)
        done = self.first()
        self.assertNotEqual(done.returncode, 0)
        self.assertIn('p1-ready: the report is not of this run: exit code', done.stderr)

    def test_a_first_invocation_that_is_not_ready_stops(self):
        written = {'outcome': 'CREATED', 'read_back': {'approver': f'policy:approval-DEV-1@{SHA}'}}
        cases = (self.report('REFUSED', 1), self.report('APPROVED'), self.report(None, 3), self.report(None, 70),
                 self.report('READY_FOR_VERIFIER', 1), self.report('READY_FOR_VERIFIER', write=written),
                 self.report('ALREADY_APPROVED', 3))
        for report in cases:
            with self.subTest(decision=report['decision'], code=report['exit_code']):
                self.place('p1-ready', report)
                done = self.first()
                self.assertNotEqual(done.returncode, 0)
                self.assertIn('the first invocation did not end ready for the verifier', done.stderr)

    def test_a_missing_report_or_exit_status_stops(self):
        self.assertNotEqual(self.first().returncode, 0)
        self.ready()
        (self.reports / 'p1-ready.exit').unlink()
        self.assertNotEqual(self.first().returncode, 0)

    def test_a_mode_that_is_not_one_of_the_two_stops_whatever_the_reports_say(self):
        self.ready()
        self.place('p2-approve', self.report('APPROVED'))
        for mode in ('', 'FIRST', 'final'):
            with self.subTest(mode=mode):
                done = self.judge(mode)
                self.assertNotEqual(done.returncode, 0)
                self.assertIn('unknown mode', done.stderr)


class VerdictTests(JudgeCase):
    """The judge on both reports: green only for an approval of this run, or one that existed."""

    def verdict(self):
        return self.judge('verdict')

    def test_an_approval_written_and_read_back_by_this_run_is_green(self):
        self.ready()
        self.place('p2-approve', self.report('APPROVED'))
        done = self.verdict()
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn(f'approval by policy of {RELEASE}: APPROVED, CREATED, by policy:approval-DEV-1@{SHA}', done.stdout)
        for name, digest in self.DIGESTS.items():
            self.assertIn(f'{name} digest {digest}', done.stdout)

    def test_an_approval_that_already_existed_is_green_in_either_invocation_and_writes_nothing(self):
        self.place('p1-ready', self.report('ALREADY_APPROVED'))
        done = self.verdict()
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn('ALREADY_APPROVED by owner-login:1; nothing written', done.stdout)
        self.ready()
        self.place('p2-approve', self.report('ALREADY_APPROVED'))
        self.assertEqual(self.verdict().returncode, 0)

    def test_a_refusal_a_read_that_did_not_conclude_and_a_defect_are_red_and_name_the_gates(self):
        for decision, code in (('REFUSED', 1), (None, 3), (None, 70), (None, 2)):
            with self.subTest(code=code):
                self.ready()
                report = self.report(decision, code)
                report['refusals'] = [{'gate': 'SCAN', 'detail': 'go1-26: FAILED'}] if decision else []
                self.place('p2-approve', report)
                done = self.verdict()
                self.assertNotEqual(done.returncode, 0)
                self.assertIn('no approval by this run', done.stderr)
                if decision:
                    self.assertIn('- refused, SCAN: go1-26: FAILED', done.stdout)

    def test_a_ready_first_invocation_without_a_second_report_is_red(self):
        self.ready()
        done = self.verdict()
        self.assertNotEqual(done.returncode, 0)
        self.assertIn('the second invocation left no report', done.stderr)

    def test_a_first_invocation_that_is_not_ready_is_red_whatever_the_second_says(self):
        for decision, code in (('REFUSED', 1), ('APPROVED', 0), (None, 3)):
            with self.subTest(decision=decision):
                self.place('p1-ready', self.report(decision, code))
                self.place('p2-approve', self.report('APPROVED'))
                self.assertNotEqual(self.verdict().returncode, 0)

    def test_a_report_that_is_not_of_this_run_is_red_and_says_what_differs(self):
        for name, changes in self.not_of_this_run().items():
            for label in ('p1-ready', 'p2-approve'):
                with self.subTest(case=name, report=label):
                    self.ready(**(changes if label == 'p1-ready' else {}))
                    self.place('p2-approve', self.report('APPROVED', **(changes if label == 'p2-approve' else {})))
                    done = self.verdict()
                    self.assertNotEqual(done.returncode, 0)
                    self.assertIn(f'{label}: the report is not of this run: {name}', done.stderr)

    def test_an_environment_other_than_dev_is_never_green(self):
        self.ready()
        self.place('p2-approve', self.report('APPROVED', environment='HOM'))
        done = self.verdict()
        self.assertNotEqual(done.returncode, 0)
        self.assertIn('p2-approve: the report is not of this run: command', done.stderr)

    def test_an_exit_code_that_is_not_the_one_of_the_process_is_red(self):
        self.ready()
        self.place('p2-approve', self.report('APPROVED'), code=1)
        done = self.verdict()
        self.assertNotEqual(done.returncode, 0)
        self.assertIn('p2-approve: the report is not of this run: exit code', done.stderr)

    def test_an_approved_report_without_every_gate_passed_or_by_another_approver_is_red(self):
        def one_failed(report):
            report['verifier'][0]['status'] = 'FAILED'

        def one_missing(report):
            report['verifier'].pop()

        def other_approver(report):
            report['write']['read_back']['approver'] = 'owner-login:1'

        def other_revision(report):
            report['write']['read_back']['approver'] = 'policy:approval-DEV-1@' + 'd' * 40

        def refusals_left(report):
            report['refusals'] = [{'gate': 'SCAN', 'detail': 'x'}]

        def no_read_back(report):
            report['write'] = {'outcome': 'CREATED', 'read_back': None}

        for change in (one_failed, one_missing, other_approver, other_revision, refusals_left, no_read_back):
            with self.subTest(case=change.__name__):
                self.ready()
                report = self.report('APPROVED')
                change(report)
                self.place('p2-approve', report)
                self.assertNotEqual(self.verdict().returncode, 0)


class JudgeStepsTests(JudgeCase):
    """The two steps of the judge as bash runs them: the status of the judge is the status of the step."""

    def setUp(self):
        super().setUp()
        base = self.root / 'runner/factory-v2'
        (base / 'bin').mkdir(parents=True)
        (base / 'reports').symlink_to(self.reports)
        self.file = base / 'bin/approval_judge.py'
        stubs = self.root / 'stubs'
        stubs.mkdir()
        (stubs / 'python3').write_text(f'#!/bin/sh\nexec "{sys.executable}" "$@"\n')
        (stubs / 'python3').chmod(0o755)
        self.environ = {
            'PATH': f'{stubs}:/usr/bin:/bin', 'RUNNER_TEMP': str(self.root / 'runner'), 'GITHUB_WORKSPACE': str(self.root),
            'GITHUB_STEP_SUMMARY': str(self.root / 'summary'), 'GITHUB_RUN_ID': '900', 'GITHUB_RUN_ATTEMPT': '1',
            'DISPATCH_SHA': SHA, 'DISPATCH_CONFIG_SHA256': CONFIG, 'DISPATCH_RELEASE': RELEASE,
            'FACTORY_PUBLIC_VERSION': '0.1.0.dev0',
        }

    def run_step(self, name):
        # The command line GitHub uses for `shell: bash`.
        return subprocess.run(['bash', '--noprofile', '--norc', '-eo', 'pipefail', '-c', step(name)['run']],
                              env=self.environ, capture_output=True, text=True, timeout=60)

    def test_the_first_check_writes_the_judge_for_its_owner_alone_and_passes_a_report_of_this_run(self):
        self.ready()
        done = self.run_step(JUDGE)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(self.file.read_text(encoding='utf-8'), self.PROGRAM)
        self.assertEqual(self.file.stat().st_mode & 0o777, 0o600)
        line = f'first invocation for {RELEASE}: READY_FOR_VERIFIER, and the report is of this run\n'
        self.assertEqual((done.stdout, (self.root / 'summary').read_text(encoding='utf-8')), (line, line))

    def test_a_first_report_that_is_not_of_this_run_fails_the_step(self):
        self.ready()
        (self.root / 'policies/identity').mkdir()
        (self.root / 'policies/identity/matrix.json').write_text('{}\n')
        done = self.run_step(JUDGE)
        self.assertNotEqual(done.returncode, 0)
        self.assertIn('p1-ready: the report is not of this run: policies', done.stderr)

    def test_the_judge_is_never_written_over_an_existing_file(self):
        self.ready()
        self.file.write_text('print("planted")\n')
        done = self.run_step(JUDGE)
        self.assertNotEqual(done.returncode, 0)
        self.assertEqual((self.file.read_text(), done.stdout), ('print("planted")\n', ''))

    def test_the_verdict_step_runs_that_file_and_fails_when_it_fails(self):
        self.ready()
        missing = self.run_step('Verdict')
        self.assertNotEqual(missing.returncode, 0)
        self.assertEqual(self.run_step(JUDGE).returncode, 0)
        self.place('p2-approve', self.report('APPROVED'))
        done = self.run_step('Verdict')
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn(f'approval by policy of {RELEASE}: APPROVED, CREATED, by policy:approval-DEV-1@{SHA}', done.stdout)
        self.place('p2-approve', self.report('REFUSED', 1))
        refused = self.run_step('Verdict')
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn('no approval by this run', refused.stderr)


class SanitizeTests(unittest.TestCase):
    def test_the_reports_are_sanitized_as_inspect_dev_sanitizes_its_own(self):
        mine, theirs = step('Sanitize the reports'), step('Sanitize the reports', INSPECT_STEPS)
        self.assertEqual(mine['run'], theirs['run'])
        self.assertEqual(mine['env'], theirs['env'])

    def test_only_the_sanitized_copy_is_uploaded(self):
        self.assertEqual(len(re.findall(r'upload-artifact@', TEXT)), 1)
        self.assertNotIn('factory-v2/reports', step('Upload the sanitized reports (retention RD-09)')['with']['path'])


if __name__ == '__main__':
    unittest.main()
