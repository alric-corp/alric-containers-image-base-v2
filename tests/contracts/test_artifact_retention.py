"""RD-09 (owner decision D3 of KI-21): the retention of every workflow artifact is declared in
``.github/artifact-retention.json``, and the workflows follow it.

KI-41 RT-11 and RD-09, option (a) (docs/engineering/proposta-retencao-custo-ki-41.md): a versioned
policy declares the retention of each artifact name prefix, and an offline lint compares the
``retention-days`` of the workflows with it. The repository setting does not change: it is Settings,
the owner's. D3 sets RD-09 to 90 days.

The test reads the policy and every ``.yml`` and ``.yaml`` file under ``.github/workflows``, also in
subdirectories, which GitHub may not run (counting them can only over-count). It fails when:

- the policy is not of its declared form;
- a step that uses ``actions/upload-artifact`` has no ``name`` with a literal prefix before the first
  expression, or no ``retention-days`` of its own, or one other than the entry of its workflow and
  prefix;
- two steps of a workflow share a prefix, a step's prefix is not in the policy, or a policy entry
  matches no step;
- an entry of basis ``RD-09`` is not the decided ``rd09_days``, or an entry of basis ``handoff`` (an artifact one job
  hands to the next, not evidence, as the owner answered Q2 on #87) states no reason. There is no other basis:
  every retention is decided;
- a retention is outside 1..90. The upload accepts 1 to 90, and 0 means the repository default (U01,
  docs/engineering/workflow-promocao-dev-ki-21.md §12, L402). The repository allows 90 at most, read
  on 2026-11-04 (same document, §2.4, L82);
- a workflow still carries the ``PENDING RD-09`` marker;
- a workflow names ``upload-artifact`` in a form the YAML subset of these tests cannot read, or outside
  the ``uses`` of a step (fail-closed).

What it does not cover:
- the repository and organization settings, and the ``expires_at`` of real artifacts: both are
  read-backs by the GitHub API (KI-41 RT-11), and the settings are the owner's;
- logs, whose retention is the repository's;
- an artifact uploaded by an action other than ``actions/upload-artifact``.

Standard library only; no network, no AWS, no git.
"""
import copy
import json
import re
import shutil
import tempfile
import unittest
from pathlib import Path

from tests.contracts.test_promote_dev_workflow import load

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / '.github' / 'workflows'
POLICY = ROOT / '.github' / 'artifact-retention.json'
RECORD = 'artifact-retention-policy'
KEYS = {'record', 'schema_version', 'decision', 'rd09_days', 'artifacts'}
DECIDED = {'workflow', 'name_prefix', 'retention_days', 'basis'}
HANDOFF = DECIDED | {'reason'}
UPLOAD = 'actions/upload-artifact'
MARKER = 'PENDING RD-09'
MIN_DAYS, MAX_DAYS = 1, 90
RD09_DAYS = 90  # owner decision D3 of KI-21 (#36, comment 6729725289)


def _days(value):
    return type(value) is int and MIN_DAYS <= value <= MAX_DAYS


def _text(value):
    return isinstance(value, str) and value != ''


def policy_problems(policy):
    """Everything that keeps the policy from its declared form."""
    if not isinstance(policy, dict) or set(policy) != KEYS:
        return [f'the policy has exactly the keys {sorted(KEYS)}']
    problems = []
    if policy['record'] != RECORD or type(policy['schema_version']) is not int or policy['schema_version'] != 1:
        problems.append(f'the policy is a {RECORD} of schema_version 1')
    if not _text(policy['decision']):
        problems.append('the policy states its decision')
    if not _days(policy['rd09_days']):
        problems.append(f'rd09_days is a whole number of days from {MIN_DAYS} to {MAX_DAYS}')
    entries = policy['artifacts']
    if not isinstance(entries, list) or not entries:
        return problems + ['artifacts is a non-empty list']
    seen = set()
    for index, entry in enumerate(entries):
        where = f'artifacts[{index}]'
        basis = entry.get('basis') if isinstance(entry, dict) else None
        keys = {'RD-09': DECIDED, 'handoff': HANDOFF}.get(basis)
        if keys is None or set(entry) != keys:
            problems.append(f'{where} has the keys of its basis, RD-09 or handoff')
            continue
        workflow, prefix, days = entry['workflow'], entry['name_prefix'], entry['retention_days']
        if not _text(workflow) or not workflow.endswith(('.yml', '.yaml')):
            problems.append(f'{where}: workflow is the path of a workflow file')
        if not _text(prefix) or '${{' in prefix:
            problems.append(f'{where}: name_prefix is the literal start of an artifact name')
        if not _days(days):
            problems.append(f'{where}: retention_days is a whole number of days from {MIN_DAYS} to {MAX_DAYS}')
        elif basis == 'RD-09' and days != policy['rd09_days']:
            problems.append(f'{where}: an RD-09 entry keeps rd09_days')
        if basis == 'handoff' and not _text(entry['reason']):
            problems.append(f'{where}: a handoff entry states its reason')
        if (workflow, prefix) in seen:
            problems.append(f'{where}: {workflow} {prefix!r} is declared twice')
        seen.add((workflow, prefix))
    return problems


def _code(text):
    return '\n'.join(line for line in text.splitlines() if not line.lstrip().startswith('#'))


def _uploading_jobs(text):
    """D36 (#217): a workflow the subset cannot read whole (ci.yml keeps flow lists in its triggers and in the needs of
    the required check) is read job by job: each job that names upload-artifact must load with the subset on its own,
    and nothing outside the jobs may name it. Returns ``{'jobs': ...}`` with those jobs only, or None (fail-closed)."""
    head, separator, body = text.partition('\njobs:\n')
    marks = list(re.finditer(r'^  ([A-Za-z0-9_-]+):$', body, re.MULTILINE))
    if not separator or not marks or body[:marks[0].start()].strip() or 'upload-artifact' in _code(head):
        return None
    jobs = {}
    for index, mark in enumerate(marks):
        block = body[mark.start():(marks[index + 1].start() if index + 1 < len(marks) else len(body))]
        if 'upload-artifact' not in _code(block):
            continue
        try:
            jobs.update(load('jobs:\n' + block)['jobs'])
        except (ValueError, KeyError, TypeError):
            return None
    return {'jobs': jobs}


def upload_steps(directory):
    """([(workflow, job, prefix, retention-days)], problems) over the workflow files of the directory."""
    found, problems = [], []
    for path in sorted(directory.rglob('*')):
        if path.suffix not in ('.yml', '.yaml') or not path.is_file():
            continue
        name = path.relative_to(directory).as_posix()
        text = path.read_text(encoding='utf-8')
        if MARKER in text:
            problems.append(f'{name}: still carries the {MARKER} marker')
        if 'upload-artifact' not in _code(text):
            continue
        try:
            document = load(text)
        except ValueError as error:
            document = _uploading_jobs(text)
            if document is None:
                problems.append(f'{name}: names upload-artifact, but the YAML subset cannot read it ({error})')
                continue
        jobs = document.get('jobs')
        if not isinstance(jobs, dict) or not all(isinstance(job, dict) for job in jobs.values()):
            problems.append(f'{name}: names upload-artifact, but its jobs cannot be read')
            continue
        uploads = 0
        for job_name, job in jobs.items():
            for step in job.get('steps') or []:
                uses = step.get('uses') if isinstance(step, dict) else None
                if not isinstance(uses, str) or not uses.startswith(UPLOAD):
                    continue
                uploads += 1
                given = step.get('with') if isinstance(step.get('with'), dict) else {}
                artifact = given.get('name')
                prefix = artifact.split('${{')[0] if isinstance(artifact, str) else ''
                found.append((name, job_name, prefix, given.get('retention-days')))
        if not uploads:
            problems.append(f'{name}: names upload-artifact outside the uses of a step')
    return found, problems


def retention_problems(directory, policy):
    """Everything that keeps the workflows of the directory from the policy."""
    problems = policy_problems(policy)
    if problems:
        return problems
    steps, problems = upload_steps(directory)
    declared = {(entry['workflow'], entry['name_prefix']): entry['retention_days'] for entry in policy['artifacts']}
    used = {}
    for workflow, job, prefix, days in steps:
        where = f'{workflow}: job {job}'
        if not prefix:
            problems.append(f'{where}: an artifact name with no literal prefix')
            continue
        if (workflow, prefix) in used:
            problems.append(f'{where}: the prefix {prefix!r} is also uploaded by job {used[(workflow, prefix)]}')
            continue
        used[(workflow, prefix)] = job
        if (workflow, prefix) not in declared:
            problems.append(f'{where}: the artifact {prefix!r} is not in the policy')
        elif type(days) is not int:
            problems.append(f'{where}: the artifact {prefix!r} has no retention-days of its own')
        elif days != declared[(workflow, prefix)]:
            problems.append(f'{where}: the artifact {prefix!r} keeps {days} days, '
                            f'the policy says {declared[(workflow, prefix)]}')
    # D36 (#217): a workflow that already failed closed above is not also reported entry by entry.
    unreadable = {problem.split(':', 1)[0] for problem in problems if ': names upload-artifact' in problem}
    problems += [f'{workflow}: the policy names {prefix!r}, but no step uploads it'
                 for workflow, prefix in sorted(set(declared) - set(used)) if workflow not in unreadable]
    return problems


def read_policy(path=POLICY):
    return json.loads(path.read_text(encoding='utf-8'))


class PolicyTests(unittest.TestCase):
    def test_the_policy_states_rd09_as_the_decided_90_days(self):
        policy = read_policy()
        self.assertEqual(policy_problems(policy), [])
        self.assertEqual((policy['record'], policy['schema_version'], policy['rd09_days']), (RECORD, 1, RD09_DAYS))
        decided = [entry for entry in policy['artifacts'] if entry['basis'] == 'RD-09']
        self.assertTrue(decided)
        self.assertEqual({entry['retention_days'] for entry in decided}, {RD09_DAYS})
        # The answer to Q2 on #87: the only other basis is the OCI layouts handed from job to job, kept 1 day.
        others = [(item['workflow'], item['name_prefix'], item['retention_days'], item['basis'])
                  for item in policy['artifacts'] if item['basis'] != 'RD-09']
        self.assertEqual(others, [('build-scan-publish-dev.yml', 'oci-layouts-', 1, 'handoff')])
        declared = {(row['workflow'], row['name_prefix']) for row in decided}
        for prefix in ('cycle-schedule-decision-r', 'cycle-schedule-dispatch-',
                       'cycle-schedule-intent-', 'cycle-schedule-pin-history-v1',
                       'cycle-schedule-pin-requests-r'):
            self.assertIn(('cycle-schedule.yml', prefix), declared)
        hom_reports = {(entry['workflow'], entry['name_prefix']) for entry in decided
                       if entry['workflow'].endswith('-hom.yml')}
        self.assertEqual(hom_reports, {
            ('approve-policy-hom.yml', 'factory-v2-hom-approve-policy-reports-r'),
            ('promote-hom.yml', 'factory-v2-hom-promotion-reports-r'),
            ('recover-hom.yml', 'factory-v2-hom-recovery-plan-r'),
            ('recover-hom.yml', 'factory-v2-hom-recovery-reports-r'),
        })

    def test_dev_build_and_publish_keeps_its_evidence_and_oci_handoff(self):
        entries = {entry['name_prefix']: (entry['basis'], entry['retention_days'])
                   for entry in read_policy()['artifacts'] if entry['workflow'] == 'build-scan-publish-dev.yml'}
        self.assertEqual(entries, {
            'sbom-and-build-inputs-': ('RD-09', RD09_DAYS),
            'scan-evidence-': ('RD-09', RD09_DAYS),
            'oci-layouts-': ('handoff', 1),
            'dev-publish-preflight-r': ('RD-09', RD09_DAYS),
            'publish-evidence-': ('RD-09', RD09_DAYS),
        })

    def test_a_policy_out_of_form_is_refused(self):
        def changed(change):
            policy = copy.deepcopy(read_policy())
            change(policy)
            return policy

        def entry(index, **values):
            return lambda policy: policy['artifacts'][index].update(values)

        first_handoff = next(index for index, item in enumerate(read_policy()['artifacts']) if item['basis'] == 'handoff')
        broken = [
            lambda policy: policy.pop('decision'),
            lambda policy: policy.update(extra=1),
            lambda policy: policy.update(record='other'),
            lambda policy: policy.update(schema_version=True),
            lambda policy: policy.update(schema_version=2),
            lambda policy: policy.update(decision=''),
            lambda policy: policy.update(rd09_days=0),
            lambda policy: policy.update(rd09_days=91),
            lambda policy: policy.update(rd09_days='90'),
            lambda policy: policy.update(rd09_days=True),
            lambda policy: policy.update(artifacts=[]),
            lambda policy: policy.update(artifacts={}),
            entry(0, basis='decided'),
            entry(0, question='issue #87'),
            entry(0, extra=1),
            entry(0, retention_days=30),
            entry(0, retention_days=0),
            entry(0, retention_days=91),
            entry(0, retention_days=90.0),
            entry(0, name_prefix=''),
            entry(0, name_prefix='factory-${{ github.run_id }}'),
            entry(0, workflow='approve-dev'),
            entry(0, workflow=''),
            entry(0, basis='pending'),
            entry(first_handoff, reason=''),
            entry(first_handoff, reason=None),
            entry(first_handoff, question='issue #87'),
            entry(first_handoff, basis='RD-09'),
            lambda policy: policy['artifacts'][first_handoff].pop('reason'),
            # A whole pending entry, of the form the policy had before the owner answered Q2 on #87: no basis
            # but RD-09 and handoff is left, so it is refused.
            lambda policy: policy['artifacts'][first_handoff].update(basis='pending', question='issue #87')
            or policy['artifacts'][first_handoff].pop('reason'),
            lambda policy: policy['artifacts'].append(copy.deepcopy(policy['artifacts'][0])),
            lambda policy: policy['artifacts'].append('approve-dev.yml'),
        ]
        for index, change in enumerate(broken):
            with self.subTest(case=index):
                self.assertTrue(policy_problems(changed(change)))
        self.assertTrue(policy_problems([]))

    def test_the_bounds_hold_where_no_other_rule_sees_them(self):
        # A handoff entry is not compared with rd09_days, and rd09_days moved with every RD-09 entry
        # keeps them equal: only the bounds of 1 to 90 days, as whole numbers, refuse these.
        first_handoff = next(index for index, item in enumerate(read_policy()['artifacts']) if item['basis'] == 'handoff')
        for days in (0, 91, True, 1.5, -1):
            with self.subTest(handoff=days):
                policy = read_policy()
                policy['artifacts'][first_handoff]['retention_days'] = days
                self.assertEqual(policy_problems(policy), [
                    f'artifacts[{first_handoff}]: retention_days is a whole number of days from 1 to 90'])
            with self.subTest(rd09=days):
                policy = read_policy()
                policy['rd09_days'] = days
                for item in policy['artifacts']:
                    if item['basis'] == 'RD-09':
                        item['retention_days'] = days
                problems = policy_problems(policy)
                self.assertIn('rd09_days is a whole number of days from 1 to 90', problems)
                self.assertTrue(all('whole number of days' in problem for problem in problems), problems)
        for days in (1, 90):
            with self.subTest(edge=days):
                policy = read_policy()
                policy['artifacts'][first_handoff]['retention_days'] = days
                self.assertEqual(policy_problems(policy), [])


class WorkflowRetentionTests(unittest.TestCase):
    """Each case changes a copy of the workflows (or of the policy) of this commit and expects only the
    problems its change adds, so a drift of the real files fails the first test alone."""

    def setUp(self):
        self.policy = read_policy()
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        self.copy = Path(holder.name) / 'workflows'
        shutil.copytree(WORKFLOWS, self.copy)
        self.baseline = retention_problems(self.copy, self.policy)

    def edit(self, name, old, new):
        path = self.copy / name
        text = path.read_text(encoding='utf-8')
        self.assertEqual(text.count(old), 1, (name, old))
        path.write_text(text.replace(old, new), encoding='utf-8')

    def problems(self):
        return [problem for problem in retention_problems(self.copy, self.policy) if problem not in self.baseline]

    def test_the_workflows_of_this_commit_follow_the_policy(self):
        self.assertEqual(retention_problems(WORKFLOWS, read_policy()), [])
        steps, _ = upload_steps(WORKFLOWS)
        self.assertEqual(sorted((workflow, prefix) for workflow, _, prefix, _ in steps),
                         sorted((item['workflow'], item['name_prefix']) for item in read_policy()['artifacts']))
        for path in WORKFLOWS.rglob('*.y*ml'):
            self.assertNotIn(MARKER, path.read_text(encoding='utf-8'), path.name)

    def test_a_retention_that_drifts_from_the_policy_fails(self):
        self.edit('promote-dev.yml', '          retention-days: 90\n', '          retention-days: 30\n')
        self.assertEqual(self.problems(), ["promote-dev.yml: job promote-dev: the artifact "
                                           "'factory-v2-dev-promote-reports-r' keeps 30 days, the policy says 90"])

    def test_a_policy_that_drifts_from_the_workflows_fails(self):
        for item in self.policy['artifacts']:
            if item['workflow'] == 'ki11-ecr-model-conformance.yml':
                item.update(basis='handoff', retention_days=30, reason='a synthetic handoff')
        self.assertEqual(self.problems(), ["ki11-ecr-model-conformance.yml: job conformance: the artifact "
                                           "'factory-v2-ki11-ecr-model-conformance-r' keeps 90 days, the policy says 30"])

    def test_an_upload_without_its_own_retention_fails(self):
        self.edit('ki10-ecr-conformance.yml', '          retention-days: 90\n', '')
        self.assertEqual(self.problems(), ["ki10-ecr-conformance.yml: job conformance: the artifact "
                                           "'factory-v2-ki10-ecr-conformance-r' has no retention-days of its own"])

    def test_an_artifact_not_in_the_policy_fails(self):
        self.edit('sign-dev.yml', '          name: signing-evidence-${{ github.run_attempt }}\n',
                  '          name: signed-evidence-${{ github.run_attempt }}\n')
        self.assertEqual(self.problems(), ["sign-dev.yml: job sign: the artifact 'signed-evidence-' is not in the policy",
                                           "sign-dev.yml: the policy names 'signing-evidence-', but no step uploads it"])

    def test_a_workflow_that_disappears_leaves_its_entry_stale(self):
        (self.copy / 'approve-policy-dev.yml').unlink()
        self.assertEqual(self.problems(),
                         ["approve-policy-dev.yml: the policy names 'factory-v2-dev-approve-policy-reports-r', "
                          'but no step uploads it'])

    def test_an_artifact_name_with_no_literal_prefix_fails(self):
        self.edit('release-register-dev.yml',
                  '          name: factory-v2-dev-register-reports-r${{ github.run_id }}-a${{ github.run_attempt }}\n',
                  '          name: ${{ github.run_id }}-a${{ github.run_attempt }}\n')
        self.assertEqual(self.problems(), ['release-register-dev.yml: job register-release: an artifact name with no '
                                           'literal prefix',
                                           "release-register-dev.yml: the policy names "
                                           "'factory-v2-dev-register-reports-r', but no step uploads it"])

    def test_two_steps_with_the_same_prefix_fail(self):
        self.edit('build-scan-publish-dev.yml', '          name: scan-evidence-${{ github.run_attempt }}\n',
                  '          name: sbom-and-build-inputs-${{ github.run_attempt }}\n')
        self.assertEqual(self.problems(), ["build-scan-publish-dev.yml: job build-scan: the prefix "
                                           "'sbom-and-build-inputs-' is also uploaded by job build-scan",
                                           "build-scan-publish-dev.yml: the policy names 'scan-evidence-', "
                                           "but no step uploads it"])

    def test_the_pending_marker_fails_anywhere(self):
        self.edit('ci.yml', 'permissions:\n', '# PENDING RD-09 (#36)\npermissions:\n')
        self.assertEqual(self.problems(), ['ci.yml: still carries the PENDING RD-09 marker'])

    def test_an_upload_the_subset_cannot_read_fails_closed(self):
        self.edit('ci.yml', 'permissions:\n', 'permissions:\n  # an upload: actions/upload-artifact\n')
        self.assertEqual(self.problems(), [])
        self.edit('ci.yml', '  # an upload: actions/upload-artifact\n', '  uses-upload-artifact: none\n')
        problems = self.problems()
        self.assertEqual(len(problems), 1)
        self.assertTrue(problems[0].startswith('ci.yml: names upload-artifact, but the YAML subset cannot read it ('),
                        problems)

    # D36 (#217): ci.yml is outside the subset as a whole; its jobs that upload are read one by one.
    def test_the_route_uploads_of_ci_yml_are_read_job_by_job(self):
        steps, problems = upload_steps(WORKFLOWS)
        self.assertEqual(problems, [])
        self.assertEqual(sorted(step for step in steps if step[0] == 'ci.yml'),
                         [('ci.yml', 'route-build', 'factory-v2-route-ci-leg-', 90),
                          ('ci.yml', 'route-summary', 'factory-v2-route-ci-summary-r', 90)])

    def test_an_upload_job_that_does_not_load_on_its_own_still_fails_closed(self):
        self.edit('ci.yml', '    needs: route-build\n', '    needs: [route-build]\n')
        problems = self.problems()
        self.assertEqual(len(problems), 1, problems)
        self.assertTrue(problems[0].startswith('ci.yml: names upload-artifact, but the YAML subset cannot read it ('), problems)

    def test_upload_artifact_named_outside_the_jobs_still_fails_closed(self):
        self.edit('ci.yml', '\njobs:\n', '\nenv:\n  NOTE: actions/upload-artifact\n\njobs:\n')
        problems = self.problems()
        self.assertEqual(len(problems), 1, problems)
        self.assertTrue(problems[0].startswith('ci.yml: names upload-artifact, but the YAML subset cannot read it ('), problems)

    def test_a_route_upload_without_its_entry_or_with_other_days_is_still_found(self):
        self.edit('ci.yml', '          name: factory-v2-route-ci-leg-${{ matrix.unit }}',
                  '          name: factory-v2-route-ci-other-${{ matrix.unit }}')
        self.assertEqual(self.problems(), ["ci.yml: job route-build: the artifact 'factory-v2-route-ci-other-' is not in the policy",
                                           "ci.yml: the policy names 'factory-v2-route-ci-leg-', but no step uploads it"])

    def test_a_route_upload_with_other_days_is_found(self):
        path = self.copy / 'ci.yml'
        text = path.read_text(encoding='utf-8')
        start = text.index('\n  route-summary:\n')
        path.write_text(text[:start] + text[start:].replace('retention-days: 90', 'retention-days: 30'), encoding='utf-8')
        self.assertEqual(self.problems(), ["ci.yml: job route-summary: the artifact 'factory-v2-route-ci-summary-r' keeps 30 "
                                           "days, the policy says 90"])

    def test_an_upload_named_outside_a_step_fails_closed(self):
        (self.copy / 'note.yml').write_text('permissions:\n  contents: read\njobs:\n  note:\n    steps:\n'
                                            '      - run: echo actions/upload-artifact\n', encoding='utf-8')
        (self.copy / 'odd.yml').write_text('jobs:\n  odd: text\nuses: actions/upload-artifact\n', encoding='utf-8')
        self.assertEqual(self.problems(), ['note.yml: names upload-artifact outside the uses of a step',
                                           'odd.yml: names upload-artifact, but its jobs cannot be read'])

    def test_an_upload_in_a_subdirectory_or_a_yaml_file_counts(self):
        (self.copy / 'nested').mkdir()
        shutil.copy(self.copy / 'promote-dev.yml', self.copy / 'nested' / 'copy.yml')
        shutil.copy(self.copy / 'ki08-s3-conformance.yml', self.copy / 'other.yaml')
        self.assertEqual(self.problems(), ["nested/copy.yml: job promote-dev: the artifact "
                                           "'factory-v2-dev-promote-reports-r' is not in the policy",
                                           "other.yaml: job conformance: the artifact "
                                           "'factory-v2-ki08-s3-conformance-r' is not in the policy"])

    def test_downloads_comments_and_other_files_are_not_uploads(self):
        (self.copy / 'notes.txt').write_text('uses: actions/upload-artifact\nPENDING RD-09\n', encoding='utf-8')
        (self.copy / 'folder.yml').mkdir()
        self.assertEqual(self.problems(), [])
        steps, _ = upload_steps(self.copy)
        self.assertNotIn('oci-layouts-', [prefix for workflow, job, prefix, _ in steps if job == 'publish'])

    def test_a_broken_policy_is_reported_before_the_workflows(self):
        self.policy['rd09_days'] = 30
        problems = self.problems()
        self.assertTrue(problems)
        self.assertTrue(all(re.match(r'artifacts\[\d+\]: an RD-09 entry keeps rd09_days$', item) for item in problems),
                        problems)


if __name__ == '__main__':
    unittest.main()
