"""Contract of the jobs of the alternative routes in ``.github/workflows/ci.yml`` (D36, #217).

The three jobs after the required aggregator (``route-plan``, ``route-build``, ``route-summary``) build and check the
alternative routes with ``pipeline/scripts/route_ci_build.py`` (its behaviour: build_tests/test_route_ci_build.py).
What keeps them safe and honest is read here from the text, and every rule has a text mutant it must reject:

- they stay outside the required check: the aggregator needs only the shard jobs (test_ci_shards.py pins it), and no
  shard job needs a route job;
- no token, secret, OIDC, AWS, registry login, push or signature, no job-level permissions (the workflow's
  ``contents: read`` holds), no other trigger, nothing that lets a step fail quietly;
- every action is one of five, pinned by the SHA of a commit; the melange and apko images are the digests of
  build-scan-publish-dev.yml and the QEMU action is its pin (D36: the same toolset as the real builds);
- the legs run on the native runners the script maps (x86_64 on ubuntu-24.04, aarch64 on ubuntu-24.04-arm), from the
  plan's matrix, with fail-fast off, and run the script once with exactly the arguments of a leg (no option to skip a
  stage exists);
- each leg uploads its report with ``if: always()`` and the summary judges every planned leg with ``if: always()``,
  after only route-build (a scalar, so the retention lint reads the job), recomputing the plan;
- every checkout keeps no credential and every setup-python is '3.15'.

The workflow is read as text (its flow sequences are outside the YAML subset of the other contract tests).
Standard library only; nothing runs.
"""
import importlib.util
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / '.github' / 'workflows'
TEXT = (WORKFLOWS / 'ci.yml').read_text(encoding='utf-8')
BUILD = (WORKFLOWS / 'build-scan-publish-dev.yml').read_text(encoding='utf-8')
_spec = importlib.util.spec_from_file_location('route_ci_build_for_contract', ROOT / 'pipeline' / 'scripts' / 'route_ci_build.py')
route_ci_build = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(route_ci_build)

ROUTE_JOBS = ('route-plan', 'route-build', 'route-summary')
SHARD_JOBS = ('light', 'unit', 'build', 'tests')
JOB_KEY = re.compile(r'^  ([A-Za-z0-9_-]+):$', re.MULTILINE)
CHECKOUT = 'actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1'
SETUP_PYTHON = 'actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0'
UPLOAD = 'actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9'
DOWNLOAD = 'actions/download-artifact@d3f86a106a0bac45b974a628896c90dbdf5c8093'
QEMU = 'docker/setup-qemu-action@1f40c72289eff860ee54a304f1438e3cff362e0a'
ACTIONS = {CHECKOUT, SETUP_PYTHON, UPLOAD, DOWNLOAD, QEMU}
FORBIDDEN = ('id-token', 'secrets.', 'github.token', 'GITHUB_TOKEN', 'permissions:', 'pull_request_target',
             'workflow_dispatch', 'workflow_run', 'schedule:', 'continue-on-error', 'aws', 'AWS', 'oidc', 'docker login',
             'docker push', 'cosign sign', 'skip')
LEG_LIMITS = (60, 150)
SMALL_LIMITS = (1, 15)
LEG_COMMAND = ('python -I pipeline/scripts/route_ci_build.py leg --root "$GITHUB_WORKSPACE" --unit "$ROUTE_UNIT" \\\n'
               '            --arch "$ROUTE_ARCH" --apko "$RUNNER_TEMP/apko" --work "$RUNNER_TEMP/route-ci-work" \\\n'
               '            --report "$RUNNER_TEMP/route-ci-report"\n')
PLAN_COMMAND = ('python -I pipeline/scripts/route_ci_build.py plan --root "$GITHUB_WORKSPACE" --event "$EVENT_NAME" \\\n'
                '            --changed "$RUNNER_TEMP/route-ci-changed" --output "$GITHUB_OUTPUT"\n')
SUMMARY_COMMAND = ('python -I pipeline/scripts/route_ci_build.py summary --root "$GITHUB_WORKSPACE" --event "$EVENT_NAME" \\\n'
                   '            --changed "$RUNNER_TEMP/route-ci-changed" --needs-env NEEDS --reports "$RUNNER_TEMP/route-ci-reports" \\\n'
                   '            --out "$RUNNER_TEMP/route-ci-summary/summary.json" --step-summary "$GITHUB_STEP_SUMMARY"\n')
CHANGED = ('          if [ "$EVENT_NAME" = pull_request ]; then\n'
           '            git diff --name-only HEAD^1 HEAD > "$RUNNER_TEMP/route-ci-changed"\n'
           '          else\n'
           '            : > "$RUNNER_TEMP/route-ci-changed"\n'
           '          fi\n')
CONDITIONS = {
    'route-plan': [],
    'route-build': ["    if: needs.route-plan.outputs.any == 'true'", '        if: always()'],
    'route-summary': ['    if: always()', '        if: always()', '        if: always()'],
}


def jobs_of(text):
    body = text.split('\njobs:\n', 1)[1]
    marks = list(JOB_KEY.finditer(body))
    return {mark.group(1): body[mark.start():(marks[i + 1].start() if i + 1 < len(marks) else len(body))]
            for i, mark in enumerate(marks)}


def _env(text, name):
    return re.findall(rf'^\s+{name}: (\S+)$', text, re.MULTILINE)


def _keeps(block, line):
    return len(re.findall('^' + re.escape(line.rstrip('\n')) + '$', block, re.MULTILINE)) == 1


def _limit(block):
    return re.findall(r'^    timeout-minutes: (\S+)$', block, re.MULTILINE)


def route_problems(text, build_text=BUILD):
    """Every rule of the route jobs, read from the text of ci.yml. An empty list means it keeps them all."""
    try:
        jobs = jobs_of(text)
    except IndexError:
        return ['the workflow has no jobs']
    if tuple(jobs) != SHARD_JOBS + ROUTE_JOBS:
        return [f'the jobs are {list(jobs)}, expected the shard jobs and then {list(ROUTE_JOBS)}']
    problems = []
    route_text = ''.join(jobs[job] for job in ROUTE_JOBS)
    route_code = '\n'.join(line for line in route_text.splitlines() if not line.lstrip().startswith('#'))
    # Outside the required check, and nothing privileged.
    for job in SHARD_JOBS:
        if re.search(r'route-(plan|build|summary)', jobs[job]):
            problems.append(f'the shard job {job} names a route job')
    for word in FORBIDDEN:
        if word in route_code:
            problems.append(f'a route job mentions {word}')
    # Five actions, pinned; the toolset of the build workflow.
    used = re.findall(r'uses: (\S+)', route_text)
    if set(used) != ACTIONS:
        problems.append(f'the route jobs use exactly the five pinned actions, found {sorted(set(used))}')
    for reference in used:
        if not re.fullmatch(r'[\w.-]+/[\w.-]+@[0-9a-f]{40}', reference):
            problems.append(f'{reference} is not pinned by the SHA of a commit')
    for name in ('MELANGE_IMAGE', 'APKO_IMAGE'):
        ours, theirs = _env(jobs['route-build'], name), _env(build_text, name)
        if len(ours) != 1 or len(theirs) != 1 or ours != theirs:
            problems.append(f'{name} of route-build is the digest of build-scan-publish-dev.yml')
    if QEMU not in build_text or f'uses: {QEMU} # v4\n        with:\n          platforms: arm64\n' not in jobs['route-build']:
        problems.append('route-build sets up QEMU with the pinned action of the build workflow')
    if route_text.count(f'uses: {CHECKOUT}') != 3 or route_text.count('persist-credentials: false') != 3:
        problems.append('each route job checks out once, without persisting credentials')
    if re.findall(r'python-version: (.+)', route_text) != ["'3.15'"] * 3 or route_text.count(f'uses: {SETUP_PYTHON}') != 3:
        problems.append("each route job sets up Python '3.15'")
    # Conditions: only these.
    for job, wanted in CONDITIONS.items():
        found = re.findall(r'^\s+(?:- )?if:.*$', jobs[job], re.MULTILINE)
        if [line.replace('- ', '') for line in found] != wanted:
            problems.append(f'the conditions of {job} are {wanted}, found {found}')
    # Time limits: one per job.
    for job in ROUTE_JOBS:
        found = _limit(jobs[job])
        low, high = LEG_LIMITS if job == 'route-build' else SMALL_LIMITS
        if len(found) != 1 or not re.fullmatch(r'[1-9][0-9]*', found[0]) or not low <= int(found[0]) <= high:
            problems.append(f'job {job} has one time limit between {low} and {high} minutes, found {found}')
    if len(re.findall(r'timeout-minutes:', route_text)) != 3:
        problems.append('no time limit besides the one of each route job')
    # The plan.
    plan = jobs['route-plan']
    if ('    outputs:\n      matrix: ${{ steps.plan.outputs.matrix }}\n      any: ${{ steps.plan.outputs.any }}\n' not in plan
            or '        id: plan\n' not in plan):
        problems.append('route-plan publishes the matrix and whether it has legs')
    for job in ('route-plan', 'route-summary'):
        block = jobs[job]
        if block.count(CHANGED) != 1 or 'EVENT_NAME: ${{ github.event_name }}' not in block or '          fetch-depth: 2\n' not in block:
            problems.append(f'{job} plans from the change of the merge commit of a pull request, or every route on push')
    if plan.count(PLAN_COMMAND) != 1:
        problems.append('route-plan runs the plan once, isolated, with its arguments')
    # The legs.
    build = jobs['route-build']
    for line in ('    needs: route-plan\n', '    runs-on: ${{ matrix.runner }}\n', '      fail-fast: false\n',
                 '      matrix: ${{ fromJSON(needs.route-plan.outputs.matrix) }}\n',
                 '      ROUTE_UNIT: ${{ matrix.unit }}\n', '      ROUTE_ARCH: ${{ matrix.arch }}\n'):
        if not _keeps(build, line):
            problems.append(f'route-build keeps {line.strip()}')
    if build.count(LEG_COMMAND) != 1 or len(re.findall(r'route_ci_build\.py', build)) != 1:
        problems.append('route-build runs one leg, isolated, with exactly the arguments of a leg')
    upload = ('      - name: Upload the report and the logs of the leg (retention RD-09)\n        if: always()\n'
              f'        uses: {UPLOAD} # v7.0.2\n        with:\n'
              '          name: factory-v2-route-ci-leg-${{ matrix.unit }}-${{ matrix.arch }}-r${{ github.run_id }}-a${{ github.run_attempt }}\n'
              '          path: ${{ runner.temp }}/route-ci-report\n          retention-days: 90\n          if-no-files-found: error\n')
    if upload not in build:
        problems.append('every leg uploads its report and logs, always, under its name of the run')
    # The summary.
    summary = jobs['route-summary']
    for line in ('    needs: route-build\n', '    if: always()\n', '          NEEDS: ${{ toJSON(needs) }}\n',
                 '          pattern: factory-v2-route-ci-leg-*-r${{ github.run_id }}-a${{ github.run_attempt }}\n'):
        if not _keeps(summary, line):
            problems.append(f'route-summary keeps {line.strip()}')
    if summary.count(SUMMARY_COMMAND) != 1 or len(re.findall(r'route_ci_build\.py', summary)) != 1:
        problems.append('route-summary judges once, isolated, recomputing the plan')
    if ('          name: factory-v2-route-ci-summary-r${{ github.run_id }}-a${{ github.run_attempt }}\n' not in summary
            or summary.count('          if-no-files-found: error\n') != 1):
        problems.append('route-summary uploads the summary of the run')
    for line in re.findall(r'^\s+(\S.*route_ci_build\.py.*)$', route_text, re.MULTILINE):
        if not line.startswith('python -I pipeline/scripts/route_ci_build.py ') and not line.startswith('#'):
            problems.append(f'the script is run isolated: {line}')
    return problems


class RouteJobTests(unittest.TestCase):
    def test_the_route_jobs_keep_every_rule(self):
        self.assertEqual(route_problems(TEXT), [])

    def test_the_runners_of_the_script_are_the_native_ones(self):
        self.assertEqual({arch: spec['runner'] for arch, spec in route_ci_build.ARCHES.items()},
                         {'x86_64': 'ubuntu-24.04', 'aarch64': 'ubuntu-24.04-arm'})
        self.assertEqual({arch: spec['platform'] for arch, spec in route_ci_build.ARCHES.items()},
                         {'x86_64': 'linux/amd64', 'aarch64': 'linux/arm64'})

    def test_the_aggregator_does_not_need_a_route_job(self):
        self.assertIn('  tests:\n    name: Suite and architecture tests (Python 3.15)\n    needs: [light, unit, build]\n', TEXT)


class RouteJobMutantTests(unittest.TestCase):
    """Each rule of ``route_problems`` rejects a text mutant of the real workflow."""

    def mutate(self, old, new, count=1, text=TEXT):
        # Only the route jobs change (the shard jobs before them have their own contract and mutants).
        head, start, routes = text.partition('\n  route-plan:\n')
        if old.startswith('    needs: [light, unit, build]'):
            self.assertEqual(text.count(old), count, old)
            return text.replace(old, new)
        self.assertEqual(routes.count(old), count, old)
        return head + start + routes.replace(old, new)

    def assertRejects(self, text, fragment, build_text=BUILD):
        problems = route_problems(text, build_text)
        self.assertTrue(any(fragment in problem for problem in problems), (fragment, problems))

    def test_a_route_job_in_the_required_check_or_a_missing_job_is_rejected(self):
        self.assertRejects(self.mutate('    needs: [light, unit, build]\n', '    needs: [light, unit, build, route-summary]\n'),
                           'the shard job tests names a route job')
        self.assertRejects(self.mutate('\n  route-summary:\n', '\n  route-other:\n'), 'expected the shard jobs')

    def test_a_token_a_secret_a_permission_or_a_bypass_is_rejected(self):
        for word, fragment in (('    permissions:\n      id-token: write\n', 'id-token'),
                               ('    permissions:\n      contents: write\n', 'permissions:'),
                               ('    env:\n      X: ${{ secrets.X }}\n', 'secrets.'),
                               ('    continue-on-error: true\n', 'continue-on-error')):
            with self.subTest(fragment=fragment):
                self.assertRejects(self.mutate('    timeout-minutes: 120\n', '    timeout-minutes: 120\n' + word), fragment)
        self.assertRejects(self.mutate('--report "$RUNNER_TEMP/route-ci-report"\n',
                                       '--report "$RUNNER_TEMP/route-ci-report" --skip smoke\n'), 'skip')
        self.assertRejects(self.mutate('      - name: Record the melange version\n',
                                       '      - name: Push\n        run: docker push x\n\n      - name: Record the melange version\n'),
                           'docker push')

    def test_another_action_or_a_tag_is_rejected(self):
        self.assertRejects(self.mutate(f'uses: {QEMU} # v4', 'uses: docker/setup-qemu-action@v4'), 'not pinned')
        self.assertRejects(self.mutate(f'uses: {DOWNLOAD}', 'uses: actions/download-artifact@' + 'e' * 40),
                           'the five pinned actions')

    def test_another_melange_apko_or_qemu_than_the_build_workflow_is_rejected(self):
        self.assertRejects(self.mutate('MELANGE_IMAGE: cgr.dev/chainguard/melange@sha256:15dd',
                                       'MELANGE_IMAGE: cgr.dev/chainguard/melange@sha256:25dd'), 'MELANGE_IMAGE')
        self.assertRejects(self.mutate('APKO_IMAGE: cgr.dev/chainguard/apko@sha256:7fcd', 'APKO_IMAGE: cgr.dev/chainguard/apko@sha256:8fcd'),
                           'APKO_IMAGE')
        self.assertRejects(TEXT, 'MELANGE_IMAGE', BUILD.replace('melange@sha256:15dd', 'melange@sha256:35dd'))
        self.assertRejects(self.mutate('          platforms: arm64\n', '          platforms: all\n'), 'QEMU')

    def test_a_credential_kept_or_another_python_is_rejected(self):
        self.assertRejects(self.mutate('          persist-credentials: false\n          fetch-depth: 2\n',
                                       '          fetch-depth: 2\n', 2), 'without persisting credentials')
        self.assertRejects(self.mutate("python-version: '3.15'", "python-version: '3.14'", 3), "Python '3.15'")

    def test_a_condition_more_or_less_is_rejected(self):
        self.assertRejects(self.mutate("    if: needs.route-plan.outputs.any == 'true'\n", ''), 'the conditions of route-build')
        self.assertRejects(self.mutate('    needs: route-build\n    if: always()\n', '    needs: route-build\n'),
                           'the conditions of route-summary')
        self.assertRejects(self.mutate('      - name: Upload the report and the logs of the leg (retention RD-09)\n        if: always()\n',
                                       '      - name: Upload the report and the logs of the leg (retention RD-09)\n'),
                           'the conditions of route-build')

    def test_a_limit_missing_too_high_or_extra_is_rejected(self):
        self.assertRejects(self.mutate('    timeout-minutes: 120\n', '    timeout-minutes: 600\n'), 'between 60 and 150')
        self.assertRejects(self.mutate('    timeout-minutes: 120\n', ''), 'between 60 and 150')
        self.assertRejects(self.mutate('      - name: Record the melange version\n',
                                       '      - name: Record the melange version\n        timeout-minutes: 999\n'),
                           'no time limit besides')

    def test_a_plan_from_another_change_or_without_its_outputs_is_rejected(self):
        self.assertRejects(self.mutate('git diff --name-only HEAD^1 HEAD', 'git diff --name-only HEAD~5 HEAD', 2),
                           'plans from the change')
        self.assertRejects(self.mutate('      any: ${{ steps.plan.outputs.any }}\n', ''), 'publishes the matrix')
        self.assertRejects(self.mutate('--output "$GITHUB_OUTPUT"\n', '--output "$GITHUB_OUTPUT" --event push\n'),
                           'runs the plan once')

    def test_a_leg_off_its_runner_matrix_or_arguments_is_rejected(self):
        self.assertRejects(self.mutate('    runs-on: ${{ matrix.runner }}\n', '    runs-on: ubuntu-24.04\n'), 'matrix.runner')
        self.assertRejects(self.mutate('      fail-fast: false\n', '      fail-fast: true\n'), 'fail-fast: false')
        self.assertRejects(self.mutate('--unit "$ROUTE_UNIT"', '--unit go1-26'), 'exactly the arguments of a leg')
        self.assertRejects(self.mutate('      - name: Record the melange version\n',
                                       '      - name: Again\n        run: python -I pipeline/scripts/route_ci_build.py leg\n\n'
                                       '      - name: Record the melange version\n'), 'one leg')

    def test_a_leg_that_uploads_only_on_success_or_under_another_name_is_rejected(self):
        self.assertRejects(self.mutate('          if-no-files-found: error\n', '          if-no-files-found: ignore\n', 2),
                           'every leg uploads')
        self.assertRejects(self.mutate('route-ci-leg-${{ matrix.unit }}-${{ matrix.arch }}-r${{ github.run_id }}',
                                       'route-ci-leg-${{ matrix.unit }}-r${{ github.run_id }}'), 'every leg uploads')

    def test_a_summary_that_trusts_another_job_or_another_run_is_rejected(self):
        self.assertRejects(self.mutate('    needs: route-build\n', '    needs: route-plan\n'), 'needs: route-build')
        self.assertRejects(self.mutate('-r${{ github.run_id }}-a${{ github.run_attempt }}\n          path: ${{ runner.temp }}/route-ci-reports',
                                       '-r*\n          path: ${{ runner.temp }}/route-ci-reports'), 'pattern')
        self.assertRejects(self.mutate('--needs-env NEEDS --reports', '--reports'), 'judges once')
        self.assertRejects(self.mutate('          name: factory-v2-route-ci-summary-r${{ github.run_id }}',
                                       '          name: summary-r${{ github.run_id }}'), 'uploads the summary')

    def test_a_script_run_outside_isolation_is_rejected(self):
        self.assertRejects(self.mutate('python -I pipeline/scripts/route_ci_build.py plan', 'python pipeline/scripts/route_ci_build.py plan'),
                           'isolated')


if __name__ == '__main__':
    unittest.main()
