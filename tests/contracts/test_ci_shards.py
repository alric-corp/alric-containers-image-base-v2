"""Contract of the sharded CI (D59 section 10): ``.github/workflows/ci.yml`` and ``pipeline/scripts/ci_shard.py``.

The required check "Suite and architecture tests (Python 3.15)" is an aggregator job over parallel shard jobs.
What keeps that safe is tested here, by mechanism:

- the partition is deterministic, covers every module once, and the plan fails when a module cannot be
  imported, an id repeats, a shard is empty, or the suites are not an exact partition of what discovery lists;
- a shard decides from the counters of the ``unittest.TestResult`` and leaves its receipt only after an accepted
  result; the aggregator fails for a failed, cancelled, skipped or absent job, for a missing, repeated or
  unexpected receipt, and for a shard that ran other ids than the plan assigned (fewer, more or different);
- the workflow keeps the exact check name on the aggregator, with ``if: always()`` and every shard in ``needs``,
  keeps ``shard`` matrices, outputs and ``--shard`` arguments equal to the script's table, and has no other
  ``if:`` and no ``continue-on-error``. The text of the workflow is checked by ``ci_problems`` and every rule
  has a text mutant that it must reject.

The workflow is read as text (its flow sequences are outside the YAML subset of the other contract tests).
The end-to-end cases run the real script in subprocesses over a small synthetic tree. Standard library only.
"""
import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / '.github' / 'workflows' / 'ci.yml'
SCRIPT = ROOT / 'pipeline' / 'scripts' / 'ci_shard.py'
FULL_TEXT = WORKFLOW.read_text(encoding='utf-8')
# D36 (#217): the jobs of the alternative routes come after the aggregator, outside the required check, with their
# own contract (tests/contracts/test_route_ci_job.py). This contract reads the workflow up to the first of them.
ROUTE_JOBS = ('route-plan', 'route-build', 'route-summary')
ROUTE_START = '\n  route-plan:\n'
TEXT = FULL_TEXT.split(ROUTE_START, 1)[0]

_spec = importlib.util.spec_from_file_location('ci_shard_under_test', SCRIPT)
ci_shard = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ci_shard)

CHECK_NAME = 'Suite and architecture tests (Python 3.15)'
AGGREGATOR = 'tests'
JOBS = ('light', 'unit', 'build', AGGREGATOR)
TEST_JOBS = ('light', 'unit', 'build')
JOB_KEY = re.compile(r'^  ([A-Za-z0-9_-]+):$', re.MULTILINE)
CHECKOUT = 'actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1'
SETUP_PYTHON = 'actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0'
# Test jobs keep the range of tests/contracts/test_ci_timeout.py; the aggregator only reads JSON.
TEST_LIMITS = (20, 30)
AGGREGATOR_LIMITS = (1, 10)


def jobs_of(text):
    """The job blocks of a workflow text, ``{job id: text}``, in file order."""
    body = text.split('\njobs:\n', 1)[1]
    marks = list(JOB_KEY.finditer(body))
    return {mark.group(1): body[mark.start():(marks[i + 1].start() if i + 1 < len(marks) else len(body))]
            for i, mark in enumerate(marks)}


def _limits(block):
    return re.findall(r'^    timeout-minutes: (\S+)$', block, re.MULTILINE)


def _list(value):
    return [item.strip() for item in value.strip('[] ').split(',') if item.strip()]


def ci_problems(text):
    """Every rule the sharded workflow must keep, read from its text. An empty list means it keeps them all."""
    problems = []
    try:
        jobs = jobs_of(text)
    except IndexError:
        return ['the workflow has no jobs']
    if tuple(jobs) != JOBS:
        return [f'the jobs are {list(jobs)}, expected {list(JOBS)}']
    # Triggers, permissions and secrets: unchanged from the single job.
    if "  push:\n    branches: [develop]\n  pull_request:\n    branches: [develop]\n" not in text:
        problems.append('the triggers are push and pull_request on develop')
    if '\npermissions:\n  contents: read\n' not in text:
        problems.append('the workflow permissions are contents: read')
    for forbidden in ('id-token', 'secrets.', 'pull_request_target', 'workflow_run', 'workflow_dispatch', 'schedule:'):
        if forbidden in text:
            problems.append(f'the workflow must not mention {forbidden}')
    # Nothing that lets a step or a job fail quietly, and no condition except the one of the aggregator.
    if 'continue-on-error' in text:
        problems.append('continue-on-error lets a job fail quietly')
    conditions = re.findall(r'^\s*(?:-\s+)?if:\s*(.*)$', text, re.MULTILINE)
    if conditions != ['always()']:
        problems.append(f'the only condition is `if: always()` on the aggregator, found {conditions}')
    # The aggregator: the exact check name, always, after every shard job.
    block = jobs[AGGREGATOR]
    names = re.findall(r'^    name: (.+)$', text, re.MULTILINE)
    if names.count(CHECK_NAME) != 1 or [name for name in names if 'Suite and architecture' in name] != [CHECK_NAME]:
        problems.append(f'exactly one job is named {CHECK_NAME!r}')
    if f'\n    name: {CHECK_NAME}\n' not in block:
        problems.append('the aggregator carries the name of the required check')
    if '\n    if: always()\n' not in block:
        problems.append('the aggregator runs with `if: always()`, so a failed or cancelled shard cannot skip it')
    needs = re.findall(r'^    needs: (.+)$', block, re.MULTILINE)
    if len(needs) != 1 or sorted(_list(needs[0])) != sorted(ci_shard.REQUIRED_JOBS) or len(_list(needs[0])) != len(ci_shard.REQUIRED_JOBS):
        problems.append(f'the aggregator needs exactly {list(ci_shard.REQUIRED_JOBS)}, found {needs}')
    if set(ci_shard.REQUIRED_JOBS) != set(TEST_JOBS):
        problems.append('REQUIRED_JOBS are the test jobs of the workflow')
    steps = re.findall(r'^      - name: (.+)$', block, re.MULTILINE)
    commands = re.findall(r'ci_shard\.py needs --needs-env NEEDS|ci_shard\.py verify --needs-env NEEDS', block)
    if commands != ['ci_shard.py needs --needs-env NEEDS', 'ci_shard.py verify --needs-env NEEDS']:
        problems.append(f'the aggregator runs `needs` and then `verify`, found {commands}')
    if len(re.findall(r'NEEDS: \$\{\{ toJSON\(needs\) \}\}', block)) != 2:
        problems.append('both aggregator steps read toJSON(needs)')
    if len(steps) != 4:
        problems.append(f'the aggregator has four steps (checkout, python, needs, verify), found {len(steps)}')
    # Time limits: one per job; the test jobs keep the range of test_ci_timeout.py.
    for job, block_text in jobs.items():
        found = _limits(block_text)
        low, high = AGGREGATOR_LIMITS if job == AGGREGATOR else TEST_LIMITS
        if len(found) != 1 or not re.fullmatch(r'[1-9][0-9]*', found[0]) or not low <= int(found[0]) <= high:
            problems.append(f'job {job} has one time limit between {low} and {high} minutes, found {found}')
    if len(re.findall(r'^\s*timeout-minutes:', text, re.MULTILINE)) != len(JOBS):
        problems.append('no time limit besides the one of each job')
    # Python 3.15 only, and every checkout without credentials.
    if set(re.findall(r'^\s+python-version: (.+?)\s*$', text, re.MULTILINE)) != {"'3.15'"}:
        problems.append("every setup-python is '3.15'")
    if re.findall(r'uses: (\S+)', text).count(SETUP_PYTHON) != len(JOBS) or sorted(set(re.findall(r'uses: (\S+)', text))) != sorted({CHECKOUT, SETUP_PYTHON}):
        problems.append('each job sets up Python with the pinned action and no other action is used')
    if text.count(f'uses: {CHECKOUT}') != len(JOBS) or text.count('persist-credentials: false') != len(JOBS):
        problems.append('each job checks out without persisting credentials')
    # Shard suites: each one is run once, by the script, isolated, with its receipt published after it.
    for suite, spec in ci_shard.SUITES.items():
        runs = re.findall(rf'ci_shard\.py"? run \\\n\s+--root "\$GITHUB_WORKSPACE" --suite {suite} --shard (.+?) --result', text)
        count = spec['shards']
        expected = ['${{ matrix.shard }}/%d' % count] if count > 1 else ['1/1']
        if runs != expected:
            problems.append(f'suite {suite} runs once as shard {expected[0]}, found {runs}')
    if len(re.findall(r' run \\\n\s+--root', text)) != len(ci_shard.SUITES):
        problems.append('one run step per suite')
    if len(re.findall(r'ci_shard\.py" emit --result "\$receipt" --output "\$GITHUB_OUTPUT"', text)) != len(ci_shard.SUITES):
        problems.append('every run step publishes its receipt with `emit`')
    for line in re.findall(r'^\s+(\S.*ci_shard\.py.*)$', text, re.MULTILINE):
        if not re.match(r'(?:run: )?(?:python -I|"\$RUNNER_TEMP/build-tests-venv/bin/python" -I -B) ', line) and 'name:' not in line and '#' not in line:
            problems.append(f'the script is run isolated: {line}')
    # light: the plan, the architecture and the hosted suites, with the outputs the aggregator reads.
    light = jobs['light']
    if len(re.findall(r'ci_shard\.py" plan\b', light)) != 1 or '--output "$GITHUB_OUTPUT"' not in light:
        problems.append('light plans the shards once and writes the plan as its output')
    if not re.search(r'^    outputs:\n      plan: \$\{\{ steps\.plan\.outputs\.plan \}\}\n', light, re.MULTILINE):
        problems.append('light publishes the plan')
    order = [name for name in re.findall(r'^      - name: (.+)$', light, re.MULTILINE)]
    wanted = ['Plan the shards (every id, discovered and not run)', 'Run tests/architecture on its own',
              'Run hosted/ecr_conformance/tests on its own', 'Run hosted/ecr_model_conformance/tests on its own']
    if [name for name in order if name in wanted] != wanted:
        problems.append(f'light plans, then runs architecture and the hosted suites in that order, found {order}')
    for suite, spec in ci_shard.SUITES.items():
        if spec['shards'] != 1:
            continue
        key = ci_shard.output_key(suite, 1)
        if f'      {key}: ${{{{ steps.{suite}.outputs.{key} }}}}\n' not in light or f'        id: {suite}\n' not in light:
            problems.append(f'light publishes the receipt of {suite} as the output {key}')
    # unit and build: the matrix, the name, the outputs and the arguments follow the script's table.
    for job, suite in (('unit', 'unit'), ('build', 'build')):
        shards = ci_shard.SUITES[suite]['shards']
        block = jobs[job]
        if f'\n      fail-fast: false\n      matrix:\n        shard: [{", ".join(str(i) for i in range(1, shards + 1))}]\n' not in block:
            problems.append(f'job {job} has a matrix of exactly the {shards} shards of {suite}, with fail-fast off')
        if not re.search(rf'^    name: .+, shard \$\{{\{{ matrix\.shard \}}\}} of {shards}$', block, re.MULTILINE):
            problems.append(f'the name of job {job} says "of {shards}"')
        for index in range(1, shards + 1):
            key = ci_shard.output_key(suite, index)
            if f'      {key}: ${{{{ steps.shard.outputs.{key} }}}}\n' not in block:
                problems.append(f'job {job} publishes the output {key}')
        if len(re.findall(r'^      (?:unit|build)_[0-9]+:', block, re.MULTILINE)) != shards:
            problems.append(f'job {job} publishes exactly {shards} outputs')
        if '        id: shard\n' not in block:
            problems.append(f'the run step of job {job} has the id shard')
    if 'DISTROLESS_FACTORY_BUILD_MODE: pinned' not in jobs['build'] or 'test "$(git rev-parse HEAD)" = "$GITHUB_SHA"' not in jobs['build']:
        problems.append('the build job keeps the pinned install and the check of the checked-out commit')
    if 'REVISION != os.environ[\'GITHUB_SHA\']' not in jobs['build']:
        problems.append('the build job checks that the pinned package carries the checkout SHA')
    return problems


class WorkflowTests(unittest.TestCase):
    def test_the_workflow_keeps_every_rule(self):
        self.assertEqual(ci_problems(TEXT), [])

    def test_the_required_check_is_one_job_with_its_exact_name_and_the_branch_protection_names_it(self):
        self.assertEqual(re.findall(r'^    name: (Suite and architecture tests .*)$', TEXT, re.MULTILINE), [CHECK_NAME])
        self.assertIn(f'  {AGGREGATOR}:\n    name: {CHECK_NAME}\n    needs: [light, unit, build]\n    if: always()\n', TEXT)

    def test_the_jobs_of_the_workflow_and_the_jobs_the_aggregator_needs(self):
        self.assertEqual(tuple(jobs_of(TEXT)), JOBS)
        self.assertEqual(ci_shard.REQUIRED_JOBS, TEST_JOBS)

    def test_the_route_jobs_of_d36_come_after_the_aggregator_and_nothing_else_does(self):
        # The text this contract reads is the whole workflow up to the route jobs, and those are the only jobs after it.
        self.assertEqual(tuple(jobs_of(FULL_TEXT)), JOBS + ROUTE_JOBS)
        self.assertEqual(FULL_TEXT.count(ROUTE_START), 1)
        self.assertTrue(FULL_TEXT.startswith(TEXT + ROUTE_START))
        self.assertNotIn('route', TEXT)

    def test_the_hosted_packages_with_tests_are_the_hosted_suites(self):
        packages = sorted(path.parent.parent.name + '/' + path.parent.name for path in (ROOT / 'hosted').glob('*/tests') if path.is_dir())
        starts = sorted(spec['start'].rsplit('/', 1)[0] for spec in ci_shard.UNIVERSES.values() if spec['start'].startswith('hosted/'))
        self.assertEqual(packages, starts)

    def test_every_universe_is_covered_by_the_suites_and_the_architecture_is_not_run_twice(self):
        for name, spec in ci_shard.UNIVERSES.items():
            with self.subTest(universe=name):
                suites = [suite for suite, value in ci_shard.SUITES.items() if value['universe'] == name]
                self.assertTrue(suites)
                for suite in suites:
                    self.assertEqual(ci_shard.SUITES[suite]['start'].split('/')[0], spec['start'].split('/')[0])
        # `unit` leaves the architecture package to its own suite and runs nothing else of it.
        self.assertEqual(ci_shard.SUITES['unit']['exclude'], ('tests.architecture.',))
        self.assertEqual(ci_shard.SUITES['architecture']['include'], ('tests.architecture.',))
        self.assertEqual((ci_shard.SUITES['architecture']['shards'], ci_shard.SUITES['unit']['shards']), (1, 3))

    def test_the_old_acceptance_rule_is_the_one_of_the_script(self):
        # The counters of the TestResult decide; each one of them rejects.
        base = dict(testsRun=3, failures=0, errors=0, skipped=0, expectedFailures=0, unexpectedSuccesses=0)
        self.assertTrue(ci_shard.accepted(base))
        self.assertFalse(ci_shard.accepted(dict(base, testsRun=0)))
        for name in ('failures', 'errors', 'skipped', 'expectedFailures', 'unexpectedSuccesses'):
            with self.subTest(counter=name):
                self.assertFalse(ci_shard.accepted(dict(base, **{name: 1})))


class WorkflowMutantTests(unittest.TestCase):
    """Each rule of ``ci_problems`` rejects a text mutant of the real workflow."""

    def mutate(self, old, new, count=1):
        self.assertEqual(TEXT.count(old), count, old)
        return TEXT.replace(old, new)

    def assertRejects(self, text, fragment):
        problems = ci_problems(text)
        self.assertTrue(any(fragment in problem for problem in problems), (fragment, problems))

    def test_the_aggregator_without_always_is_rejected(self):
        self.assertRejects(self.mutate('    if: always()\n', ''), '`if: always()`')
        self.assertRejects(self.mutate('    if: always()\n', '    if: success()\n'), 'if: always()')
        self.assertRejects(self.mutate('    if: always()\n', '    if: ${{ !cancelled() }}\n'), 'if: always()')
        self.assertRejects(self.mutate('    if: always()\n', '    if: always() && github.event_name == \'push\'\n'), 'if: always()')

    def test_a_condition_or_a_quiet_failure_anywhere_else_is_rejected(self):
        self.assertRejects(self.mutate('    timeout-minutes: 5\n', '    timeout-minutes: 5\n    continue-on-error: true\n'), 'continue-on-error')
        self.assertRejects(self.mutate('  build:\n    name:', "  build:\n    if: github.event_name == 'push'\n    name:"), 'only condition')
        self.assertRejects(self.mutate('      - name: Show the interpreter\n        run: |\n          python -I -VV\n          python -I -m pip --version\n',
                                       '      - name: Show the interpreter\n        if: always()\n        run: |\n          python -I -VV\n          python -I -m pip --version\n', 3), 'only condition')

    def test_a_renamed_or_duplicated_check_name_is_rejected(self):
        self.assertRejects(self.mutate(f'    name: {CHECK_NAME}\n', '    name: Suite and architecture tests (Python 3.14)\n'), 'exactly one job is named')
        self.assertRejects(self.mutate('    name: Tests, shard ${{ matrix.shard }} of 3\n', f'    name: {CHECK_NAME}\n'), 'exactly one job is named')
        self.assertRejects(self.mutate(f'    name: {CHECK_NAME}\n', '    name: ${{ matrix.name }}\n'), 'exactly one job is named')

    def test_a_shard_job_missing_from_needs_is_rejected(self):
        for dropped in ('light', 'unit', 'build'):
            kept = ', '.join(job for job in ('light', 'unit', 'build') if job != dropped)
            self.assertRejects(self.mutate('    needs: [light, unit, build]\n', f'    needs: [{kept}]\n'), 'needs exactly')
        self.assertRejects(self.mutate('    needs: [light, unit, build]\n', '    needs: [light, unit, build, tests]\n'), 'needs exactly')
        self.assertRejects(self.mutate('    needs: [light, unit, build]\n', ''), 'needs exactly')

    def test_the_aggregator_steps_must_read_the_needs_and_run_in_order(self):
        text = self.mutate('        run: python -I pipeline/scripts/ci_shard.py needs --needs-env NEEDS\n', '        run: echo skipped\n')
        self.assertRejects(text, '`needs` and then `verify`')
        text = self.mutate('        run: python -I pipeline/scripts/ci_shard.py verify --needs-env NEEDS\n', '        run: echo skipped\n')
        self.assertRejects(text, '`needs` and then `verify`')
        text = self.mutate('          NEEDS: ${{ toJSON(needs) }}\n', '          NEEDS: ${{ toJSON(needs.build) }}\n', 2)
        self.assertRejects(text, 'toJSON(needs)')
        text = self.mutate('      - name: Check that every shard job succeeded\n        env:\n          NEEDS: ${{ toJSON(needs) }}\n        run: python -I pipeline/scripts/ci_shard.py needs --needs-env NEEDS\n\n', '')
        self.assertRejects(text, 'aggregator')

    def test_a_matrix_that_loses_a_shard_is_rejected(self):
        unit, build = '        shard: [1, 2, 3]\n    # Each leg', '        shard: [1, 2, 3]\n    outputs:\n      build_1'
        self.assertRejects(self.mutate(unit, '        shard: [1, 2]\n    # Each leg'), 'job unit has a matrix of exactly the 3 shards')
        self.assertRejects(self.mutate(build, '        shard: [1, 2]\n    outputs:\n      build_1'), 'job build has a matrix of exactly the 3 shards')
        self.assertRejects(self.mutate(build, '        shard: [1]\n    outputs:\n      build_1'), 'job build has a matrix of exactly the 3 shards')
        self.assertRejects(self.mutate(unit, '        shard: [1, 2, 3, 4]\n    # Each leg'), 'job unit has a matrix of exactly the 3 shards')
        self.assertRejects(self.mutate('      fail-fast: false\n', '      fail-fast: true\n', 2), 'fail-fast off')

    def test_an_argument_or_an_output_out_of_step_with_the_table_is_rejected(self):
        self.assertRejects(self.mutate('--suite unit --shard ${{ matrix.shard }}/3', '--suite unit --shard ${{ matrix.shard }}/2'), 'suite unit runs once')
        self.assertRejects(self.mutate('--suite build --shard ${{ matrix.shard }}/3', '--suite build --shard 1/3'), 'suite build runs once')
        self.assertRejects(self.mutate('      unit_3: ${{ steps.shard.outputs.unit_3 }}\n', ''), 'output unit_3')
        self.assertRejects(self.mutate('      build_3: ${{ steps.shard.outputs.build_3 }}\n', ''), 'output build_3')
        self.assertRejects(self.mutate('      unit_3: ${{ steps.shard.outputs.unit_3 }}\n', '      unit_3: ${{ steps.shard.outputs.unit_2 }}\n'), 'output unit_3')
        self.assertRejects(self.mutate('    name: Tests, shard ${{ matrix.shard }} of 3\n', '    name: Tests, shard ${{ matrix.shard }} of 4\n'), 'says "of 3"')
        self.assertRejects(self.mutate('      architecture_1: ${{ steps.architecture.outputs.architecture_1 }}\n', ''), 'architecture_1')
        self.assertRejects(self.mutate('      plan: ${{ steps.plan.outputs.plan }}\n', ''), 'publishes the plan')

    def test_a_suite_that_is_dropped_or_not_published_is_rejected(self):
        for suite in ('architecture', 'hosted_ecr', 'hosted_model'):
            marker = f'--suite {suite} --shard 1/1'
            self.assertIn(marker, TEXT)
            self.assertRejects(TEXT.replace(marker, f'--suite {suite}_other --shard 1/1'), f'suite {suite} runs once')
        for suite in ('architecture', 'hosted_ecr', 'hosted_model'):
            text = re.sub(rf'(--suite {suite} --shard 1/1 --result "\$receipt"\n)\s+python -I "\$GITHUB_WORKSPACE/pipeline/scripts/ci_shard\.py" emit [^\n]*\n', r'\1', TEXT)
            self.assertNotEqual(text, TEXT)
            self.assertRejects(text, 'emit')
        self.assertRejects(re.sub(r'      - name: Plan the shards.*?\n\n', '', TEXT, flags=re.S), 'plans the shards once')

    def test_a_limit_that_is_missing_too_high_or_too_low_is_rejected(self):
        self.assertRejects(self.mutate('    timeout-minutes: 20\n', '    timeout-minutes: 60\n', 3), 'time limit')
        self.assertRejects(self.mutate('    timeout-minutes: 20\n', '    timeout-minutes: 10\n', 3), 'time limit')
        self.assertRejects(self.mutate('    timeout-minutes: 5\n', '    timeout-minutes: 30\n'), 'time limit')
        self.assertRejects(self.mutate('    timeout-minutes: 5\n', ''), 'time limit')
        self.assertRejects(self.mutate('    timeout-minutes: 5\n', '    timeout-minutes: ${{ vars.LIMIT }}\n'), 'time limit')
        self.assertRejects(self.mutate('    timeout-minutes: 20\n', '    timeout-minutes: 20\n    timeout-minutes: 90\n', 3), 'time limit')

    def test_another_python_or_a_persisted_credential_is_rejected(self):
        self.assertRejects(TEXT.replace("python-version: '3.15'", "python-version: '3.12'"), "'3.15'")
        self.assertRejects(self.mutate('          persist-credentials: false\n', '', 4), 'persisting credentials')
        self.assertRejects(self.mutate('uses: actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0', 'uses: actions/setup-python@v7', 4), 'pinned action')

    def test_a_secret_a_token_or_an_untrusted_trigger_is_rejected(self):
        self.assertRejects(self.mutate('permissions:\n  contents: read\n', 'permissions:\n  contents: read\n  id-token: write\n'), 'id-token')
        self.assertRejects(self.mutate('permissions:\n  contents: read\n', 'permissions:\n  contents: write\n'), 'contents: read')
        self.assertRejects(self.mutate('  pull_request:\n    branches: [develop]\n', '  pull_request_target:\n    branches: [develop]\n'), 'pull_request_target')
        self.assertRejects(self.mutate('  push:\n    branches: [develop]\n', '  push:\n    branches: [develop, main]\n'), 'triggers')
        self.assertRejects(self.mutate('          BUILD_TESTS_COMMIT: ${{ github.sha }}\n', '          BUILD_TESTS_COMMIT: ${{ secrets.TOKEN }}\n'), 'secrets.')

    def test_a_script_run_outside_isolation_or_a_build_job_without_the_pin_is_rejected(self):
        self.assertRejects(self.mutate('          python -I "$GITHUB_WORKSPACE/pipeline/scripts/ci_shard.py" run \\\n            --root "$GITHUB_WORKSPACE" --suite unit',
                                       '          python "$GITHUB_WORKSPACE/pipeline/scripts/ci_shard.py" run \\\n            --root "$GITHUB_WORKSPACE" --suite unit'), 'isolated')
        self.assertRejects(self.mutate('          DISTROLESS_FACTORY_BUILD_MODE: pinned\n', '          DISTROLESS_FACTORY_BUILD_MODE: dev\n'), 'pinned install')
        self.assertRejects(self.mutate('          test "$(git rev-parse HEAD)" = "$GITHUB_SHA"\n', '          true\n'), 'checked-out commit')

    def test_a_missing_or_extra_job_is_rejected(self):
        self.assertEqual(ci_problems(re.sub(r'\n  unit:\n.*?(?=\n  build:\n)', '', TEXT, flags=re.S))[0][:12], 'the jobs are')
        self.assertEqual(ci_problems(TEXT + '\n  extra:\n    runs-on: ubuntu-24.04\n')[0][:12], 'the jobs are')


class AcceptedRuleTests(unittest.TestCase):
    def test_nothing_accepts_a_result_without_the_receipt_fields(self):
        receipt = dict(suite='unit', shard=1, shards=3, counts=dict(testsRun=2, failures=0, errors=0, skipped=0, expectedFailures=0,
                                                                   unexpectedSuccesses=0), count=2, sha256='a' * 64)
        self.assertEqual(ci_shard._receipt_problems(receipt, 'r'), [])
        for field in receipt:
            with self.subTest(missing=field):
                self.assertNotEqual(ci_shard._receipt_problems({k: v for k, v in receipt.items() if k != field}, 'r'), [])
        for change in (dict(suite='other'), dict(shard=0), dict(shard=4), dict(shard=True), dict(shards=2), dict(count=3),
                       dict(sha256='a' * 63), dict(sha256=1), dict(counts=dict(receipt['counts'], skipped=1)),
                       dict(counts=dict(receipt['counts'], testsRun=0), count=0), dict(extra=1)):
            with self.subTest(change=change):
                self.assertNotEqual(ci_shard._receipt_problems(dict(receipt, **change), 'r'), [])


class PartitionTests(unittest.TestCase):
    def test_assign_is_deterministic_and_places_every_module_once(self):
        weights = {f'm{i}': (i * 7) % 11 + 1 for i in range(40)}
        first = ci_shard.assign(weights, 3)
        self.assertEqual(first, ci_shard.assign(dict(reversed(list(weights.items()))), 3))
        self.assertEqual(set(first), set(weights))
        self.assertEqual(set(first.values()), {1, 2, 3})
        loads = [sum(weights[m] for m, s in first.items() if s == shard) for shard in (1, 2, 3)]
        self.assertLessEqual(max(loads) - min(loads), max(weights.values()))

    def test_assign_puts_the_heaviest_first_and_breaks_ties_by_name(self):
        self.assertEqual(ci_shard.assign({'b': 5, 'a': 5, 'c': 1}, 2), {'a': 1, 'b': 2, 'c': 1})
        self.assertEqual(ci_shard.assign({'only': 3}, 1), {'only': 1})

    def test_assign_refuses_a_count_that_is_not_a_positive_integer(self):
        for count in (0, -1, True, 1.5, '2', None):
            with self.subTest(count=count):
                with self.assertRaises(ci_shard.ShardError):
                    ci_shard.assign({'a': 1}, count)

    def test_a_new_module_does_not_move_the_ones_that_are_heavier(self):
        weights = {f'm{i}': 100 - i for i in range(12)}
        before = ci_shard.assign(weights, 3)
        after = ci_shard.assign(dict(weights, extra=1), 3)
        self.assertTrue(all(after[m] == before[m] for m in weights))

    def test_a_measured_slow_module_is_placed_alone_and_an_unmeasured_one_costs_ten_milliseconds_a_test(self):
        self.assertEqual(ci_shard.assign({'a': 86000, 'b': 68000, 'c': 20, 'd': 10}, 2), {'a': 1, 'b': 2, 'c': 2, 'd': 2})
        self.assertEqual(ci_shard.weight_of('a.module.that.is.not.listed', 7), 70)
        self.assertEqual(ci_shard.weight_of('test_build_identity', 1), round(ci_shard.WEIGHT_SECONDS['test_build_identity'] * 1000))

    def test_every_measured_module_is_a_file_of_the_tree(self):
        for module in ci_shard.WEIGHT_SECONDS:
            with self.subTest(module=module):
                path = ROOT.joinpath(*module.split('.')).with_suffix('.py') if module.startswith('tests.') \
                    else ROOT / 'build_tests' / f'{module}.py'
                self.assertTrue(path.is_file(), path)
        self.assertTrue(all(isinstance(seconds, (int, float)) and seconds >= 2 for seconds in ci_shard.WEIGHT_SECONDS.values()))

    def test_the_digest_depends_on_the_set_of_ids_and_not_on_their_order(self):
        self.assertEqual(ci_shard.digest(['b', 'a']), ci_shard.digest(['a', 'b']))
        self.assertNotEqual(ci_shard.digest(['a', 'b']), ci_shard.digest(['a']))
        self.assertNotEqual(ci_shard.digest(['a', 'b']), ci_shard.digest(['a', 'c']))
        self.assertNotEqual(ci_shard.digest(['ab']), ci_shard.digest(['a', 'b']))


def synthetic_plan():
    """A plan and the receipts that match it, for every suite of the table."""
    shards, universes, receipts = {}, {name: 0 for name in ci_shard.UNIVERSES}, {}
    for suite, spec in ci_shard.SUITES.items():
        for index in range(1, spec['shards'] + 1):
            count = 10 * index + len(suite)
            sha = ci_shard.digest([f'{suite}.{index}.{n}' for n in range(count)])
            key = ci_shard.output_key(suite, index)
            shards[key] = dict(suite=suite, shard=index, shards=spec['shards'], count=count, sha256=sha)
            universes[spec['universe']] += count
            receipts[key] = dict(suite=suite, shard=index, shards=spec['shards'], count=count, sha256=sha,
                                 counts=dict(testsRun=count, failures=0, errors=0, skipped=0, expectedFailures=0,
                                             unexpectedSuccesses=0))
    plan = {'universes': {name: dict(count=count, sha256=ci_shard.digest([name])) for name, count in universes.items()}, 'shards': shards}
    return plan, receipts


def needs_for(plan, receipts, results=None):
    """The ``needs`` context the aggregator would see."""
    light = {'plan': json.dumps(plan)}
    outputs = {'light': light, 'unit': {}, 'build': {}}
    for key, receipt in receipts.items():
        job = 'light' if ci_shard.SUITES[receipt['suite']]['shards'] == 1 else receipt['suite']
        outputs[job][key] = json.dumps(receipt)
    # A matrix leg declares every output of its job and sets only its own: the others are empty strings.
    for job, suite in (('unit', 'unit'), ('build', 'build')):
        for index in range(1, ci_shard.SUITES[suite]['shards'] + 1):
            outputs[job].setdefault(ci_shard.output_key(suite, index), '')
    results = results or {}
    return {job: {'result': results.get(job, 'success'), 'outputs': outputs[job]} for job in ci_shard.REQUIRED_JOBS}


class AggregatorTests(unittest.TestCase):
    def verdict(self, needs):
        try:
            ci_shard.check_needs(needs)
            plan, receipts = ci_shard.collect(needs)
            return ci_shard.check_receipts(plan, receipts)
        except ci_shard.ShardError as exc:
            return [str(exc)]

    def test_the_matching_receipts_pass(self):
        plan, receipts = synthetic_plan()
        self.assertEqual(self.verdict(needs_for(plan, receipts)), [])

    def test_a_job_that_did_not_succeed_fails_whatever_it_published(self):
        plan, receipts = synthetic_plan()
        for job in ci_shard.REQUIRED_JOBS:
            for result in ('failure', 'cancelled', 'skipped', '', None, 'Success', 'neutral'):
                with self.subTest(job=job, result=result):
                    needs = needs_for(plan, receipts, {job: result})
                    self.assertNotEqual(self.verdict(needs), [])

    def test_an_absent_job_or_an_unexpected_job_fails(self):
        plan, receipts = synthetic_plan()
        for job in ci_shard.REQUIRED_JOBS:
            with self.subTest(absent=job):
                needs = needs_for(plan, receipts)
                del needs[job]
                self.assertIn('absent', ' '.join(self.verdict(needs)))
        needs = needs_for(plan, receipts)
        needs['another'] = {'result': 'success', 'outputs': {}}
        self.assertIn('unexpected jobs', ' '.join(self.verdict(needs)))
        for bad in (None, [], 'success', {'light': 'success'}):
            with self.subTest(needs=bad):
                self.assertNotEqual(self.verdict(bad), [])

    def test_a_missing_receipt_fails_for_every_shard(self):
        plan, receipts = synthetic_plan()
        for key in receipts:
            with self.subTest(missing=key):
                fewer = {k: v for k, v in receipts.items() if k != key}
                problems = self.verdict(needs_for(plan, fewer))
                self.assertTrue(any(problem.startswith('no receipt for') for problem in problems), problems)

    def test_a_shard_that_ran_other_ids_than_planned_fails(self):
        plan, receipts = synthetic_plan()
        for key, receipt in receipts.items():
            with self.subTest(key=key):
                for change in (dict(count=receipt['count'] + 1, counts=dict(receipt['counts'], testsRun=receipt['count'] + 1)),
                               dict(sha256=ci_shard.digest(['other']))):
                    problems = self.verdict(needs_for(plan, dict(receipts, **{key: dict(receipt, **change)})))
                    self.assertTrue(any('ran other ids than planned' in problem for problem in problems), problems)

    def test_a_receipt_that_is_rejected_or_misplaced_or_unexpected_fails(self):
        plan, receipts = synthetic_plan()
        key = 'unit_2'
        bad = dict(receipts[key], counts=dict(receipts[key]['counts'], skipped=1))
        self.assertTrue(any('counters not accepted' in p for p in self.verdict(needs_for(plan, dict(receipts, **{key: bad})))))
        moved = dict(receipts, unit_1=receipts['unit_2'])
        self.assertTrue(any('the receipt is of unit_2' in p for p in self.verdict(needs_for(plan, moved))))
        extra = dict(receipts, unit_4=dict(receipts['unit_3'], shard=3))
        self.assertTrue(any('does not expect' in p for p in self.verdict(needs_for(plan, extra))))

    def test_an_output_published_by_two_jobs_or_not_json_fails(self):
        plan, receipts = synthetic_plan()
        needs = needs_for(plan, receipts)
        needs['build']['outputs']['unit_1'] = needs['unit']['outputs']['unit_1']
        self.assertIn('published twice', ' '.join(self.verdict(needs)))
        needs = needs_for(plan, receipts)
        needs['unit']['outputs']['unit_1'] = '{not json'
        self.assertIn('is not JSON', ' '.join(self.verdict(needs)))
        needs = needs_for(plan, receipts)
        del needs['light']['outputs']['plan']
        self.assertIn('published no plan', ' '.join(self.verdict(needs)))

    def test_a_plan_that_is_not_of_its_form_fails(self):
        plan, receipts = synthetic_plan()
        for name, broken in {
            'extra key': dict(plan, extra=1),
            'a shard dropped': dict(plan, shards={k: v for k, v in plan['shards'].items() if k != 'build_3'}),
            'a universe dropped': dict(plan, universes={k: v for k, v in plan['universes'].items() if k != 'tests'}),
            'a count that does not add up': dict(plan, universes=dict(plan['universes'], tests=dict(plan['universes']['tests'], count=1))),
            'an empty shard': dict(plan, shards=dict(plan['shards'], unit_1=dict(plan['shards']['unit_1'], count=0))),
            'a wrong table': dict(plan, shards=dict(plan['shards'], unit_1=dict(plan['shards']['unit_1'], shards=2))),
        }.items():
            with self.subTest(plan=name):
                self.assertNotEqual(ci_shard.check_receipts(broken, receipts), [])

    def test_the_counts_of_the_shards_of_a_universe_must_add_up_to_what_discovery_lists(self):
        plan, receipts = synthetic_plan()
        plan['universes']['tests']['count'] += 1
        self.assertTrue(any('assigns' in problem for problem in ci_shard.check_receipts(plan, receipts)))


SYNTHETIC = {
    'tests/__init__.py': '',
    'tests/architecture/__init__.py': '',
    'tests/architecture/test_arch.py': 'import unittest\nclass A(unittest.TestCase):\n    def test_a(self):\n        pass\n',
    'tests/test_m1.py': 'import unittest\nclass M(unittest.TestCase):\n    def test_1(self):\n        pass\n    def test_2(self):\n        pass\n    def test_3(self):\n        pass\n',
    'tests/test_m2.py': 'import unittest\nclass M(unittest.TestCase):\n    def test_1(self):\n        pass\n    def test_2(self):\n        pass\n',
    'tests/test_m3.py': 'import unittest\nclass M(unittest.TestCase):\n    def test_1(self):\n        pass\n',
    'build_tests/test_b1.py': 'import unittest\nclass B(unittest.TestCase):\n    def test_1(self):\n        pass\n    def test_2(self):\n        pass\n',
    'build_tests/test_b2.py': 'import unittest\nclass B(unittest.TestCase):\n    def test_1(self):\n        pass\n',
    'build_tests/test_b3.py': 'import unittest\nclass B(unittest.TestCase):\n    def test_1(self):\n        pass\n',
    'hosted/__init__.py': '',
    'hosted/ecr_conformance/__init__.py': '',
    'hosted/ecr_conformance/tests/__init__.py': '',
    'hosted/ecr_conformance/tests/test_e.py': 'import unittest\nclass E(unittest.TestCase):\n    def test_1(self):\n        pass\n',
    'hosted/ecr_model_conformance/__init__.py': '',
    'hosted/ecr_model_conformance/tests/__init__.py': '',
    'hosted/ecr_model_conformance/tests/test_g.py': 'import unittest\nclass G(unittest.TestCase):\n    def test_1(self):\n        pass\n',
}


def write_tree(root, overrides=None):
    for name, content in dict(SYNTHETIC, **(overrides or {})).items():
        path = Path(root) / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding='utf-8')


def script(*args, cwd, env=None):
    return subprocess.run([sys.executable, '-I', str(SCRIPT), *args], cwd=cwd, capture_output=True, text=True,
                          env=dict(os.environ, **(env or {})), timeout=120)


def read_outputs(path):
    """What a job step would leave in GITHUB_OUTPUT: ``name=value`` lines."""
    found = {}
    for line in Path(path).read_text(encoding='utf-8').splitlines():
        name, _, value = line.partition('=')
        found[name] = value
    return found


class EndToEndTests(unittest.TestCase):
    """The real script, in subprocesses, over a small tree: plan, every shard, emit, and the aggregator."""

    @classmethod
    def setUpClass(cls):
        cls.holder = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.holder.cleanup)
        cls.work = Path(cls.holder.name)
        cls.root = cls.work / 'tree'
        write_tree(cls.root)
        cls.plan_out = cls.work / 'plan.out'
        done = script('plan', '--root', str(cls.root), '--output', str(cls.plan_out), cwd=cls.work)
        assert done.returncode == 0, done.stdout + done.stderr
        cls.plan = json.loads(read_outputs(cls.plan_out)['plan'])
        cls.outputs = {}
        for suite, spec in ci_shard.SUITES.items():
            for index in range(1, spec['shards'] + 1):
                receipt, out = cls.work / f'{suite}-{index}.json', cls.work / f'{suite}-{index}.out'
                done = script('run', '--root', str(cls.root), '--suite', suite, '--shard', f'{index}/{spec["shards"]}',
                              '--result', str(receipt), cwd=cls.work)
                assert done.returncode == 0, done.stdout + done.stderr
                done = script('emit', '--result', str(receipt), '--output', str(out), cwd=cls.work)
                assert done.returncode == 0, done.stdout + done.stderr
                cls.outputs.update(read_outputs(out))

    def needs(self, drop=(), change=None):
        plan = self.plan
        receipts = {key: json.loads(value) for key, value in self.outputs.items() if key not in drop}
        for key, fields in (change or {}).items():
            receipts[key] = dict(receipts[key], **fields)
        return needs_for(plan, receipts)

    def aggregate(self, needs):
        return script('verify', '--needs-env', 'NEEDS', cwd=self.work, env={'NEEDS': json.dumps(needs)})

    def test_the_plan_names_every_shard_and_each_receipt_matches_it(self):
        self.assertEqual(set(self.plan['shards']), set(self.outputs))
        for key, value in self.outputs.items():
            receipt = json.loads(value)
            planned = self.plan['shards'][key]
            self.assertEqual((receipt['count'], receipt['sha256']), (planned['count'], planned['sha256']), key)
        self.assertEqual({name: spec['count'] for name, spec in self.plan['universes'].items()},
                         {'tests': 7, 'build_tests': 4, 'hosted_ecr': 1, 'hosted_model': 1})

    def test_the_aggregator_accepts_the_shards_that_ran_what_the_plan_assigned(self):
        done = self.aggregate(self.needs())
        self.assertEqual((done.returncode, done.stderr), (0, ''), done.stdout)
        self.assertIn('each executed once', done.stdout)

    def test_the_aggregator_rejects_a_shard_that_is_absent_cancelled_or_skipped(self):
        for job in ci_shard.REQUIRED_JOBS:
            for result in ('failure', 'cancelled', 'skipped'):
                with self.subTest(job=job, result=result):
                    needs = self.needs()
                    needs[job]['result'] = result
                    done = self.aggregate(needs)
                    self.assertEqual(done.returncode, 1, done.stdout)
                    self.assertIn(f'{job}: {result}', done.stdout)
            with self.subTest(job=job, result='absent'):
                needs = self.needs()
                del needs[job]
                self.assertEqual(self.aggregate(needs).returncode, 1)

    def test_the_needs_step_alone_rejects_a_shard_that_did_not_succeed(self):
        good = script('needs', '--needs-env', 'NEEDS', cwd=self.work, env={'NEEDS': json.dumps(self.needs())})
        self.assertEqual(good.returncode, 0, good.stdout)
        needs = self.needs()
        needs['unit']['result'] = 'cancelled'
        bad = script('needs', '--needs-env', 'NEEDS', cwd=self.work, env={'NEEDS': json.dumps(needs)})
        self.assertEqual(bad.returncode, 1)
        for text in ('', 'not json', 'null'):
            with self.subTest(text=text):
                self.assertEqual(script('needs', '--needs-env', 'NEEDS', cwd=self.work, env={'NEEDS': text}).returncode, 1)
        self.assertEqual(script('needs', '--needs-env', 'NOT_SET', cwd=self.work).returncode, 1)

    def test_the_aggregator_rejects_a_missing_or_altered_receipt(self):
        for key in self.outputs:
            with self.subTest(missing=key):
                done = self.aggregate(self.needs(drop=(key,)))
                self.assertEqual(done.returncode, 1)
                self.assertIn('no receipt for', done.stdout)
        done = self.aggregate(self.needs(change={'unit_1': {'sha256': ci_shard.digest(['other'])}}))
        self.assertEqual(done.returncode, 1)
        self.assertIn('ran other ids than planned', done.stdout)

    def test_a_tree_that_changed_after_the_plan_is_caught_by_the_ids(self):
        # The shard of the changed tree runs a module the plan did not know: its receipt is not the planned one.
        changed = self.work / 'changed'
        write_tree(changed, {'tests/test_m3.py': SYNTHETIC['tests/test_m3.py'] + '    def test_2(self):\n        pass\n'})
        receipts = {}
        for index in (1, 2, 3):
            receipt, out = self.work / f'late-{index}.json', self.work / f'late-{index}.out'
            self.assertEqual(script('run', '--root', str(changed), '--suite', 'unit', '--shard', f'{index}/3',
                                    '--result', str(receipt), cwd=self.work).returncode, 0)
            self.assertEqual(script('emit', '--result', str(receipt), '--output', str(out), cwd=self.work).returncode, 0)
            receipts.update(read_outputs(out))
        needs = self.needs()
        for key, value in receipts.items():
            needs['unit']['outputs'][key] = value
        done = self.aggregate(needs)
        self.assertEqual(done.returncode, 1, done.stdout)
        self.assertIn('ran other ids than planned', done.stdout)


class ShardRunTests(unittest.TestCase):
    """What the shard does with a result, and what the plan does with a tree it cannot trust."""

    def setUp(self):
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        self.work = Path(holder.name)
        self.root = self.work / 'tree'

    def test_a_failure_an_error_a_skip_and_the_other_counters_fail_and_leave_no_receipt(self):
        cases = {
            'failure': 'self.fail("x")',
            'error': 'raise RuntimeError("x")',
            'skip': 'self.skipTest("x")',
            'expected failure': None,
            'unexpected success': None,
        }
        for name, body in cases.items():
            with self.subTest(case=name):
                if name == 'expected failure':
                    code = 'import unittest\nclass M(unittest.TestCase):\n    @unittest.expectedFailure\n    def test_1(self):\n        self.fail("x")\n'
                elif name == 'unexpected success':
                    code = 'import unittest\nclass M(unittest.TestCase):\n    @unittest.expectedFailure\n    def test_1(self):\n        pass\n'
                else:
                    code = f'import unittest\nclass M(unittest.TestCase):\n    def test_1(self):\n        {body}\n'
                for shard in (1, 2, 3):
                    shard_dir = self.work / f'{name.replace(" ", "-")}-{shard}'
                    shard_dir.mkdir(exist_ok=True)
                    write_tree(self.root, {'tests/test_m1.py': code, 'tests/test_m2.py': code, 'tests/test_m3.py': code})
                    receipt = shard_dir / 'receipt.json'
                    done = script('run', '--root', str(self.root), '--suite', 'unit', '--shard', f'{shard}/3', '--result', str(receipt), cwd=self.work)
                    self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
                    self.assertIn('rejected', done.stdout)
                    self.assertFalse(receipt.exists())

    def test_an_interpreter_that_ends_with_status_zero_leaves_no_receipt(self):
        code = 'import os\nimport unittest\nclass M(unittest.TestCase):\n    def test_1(self):\n        os._exit(0)\n'
        for shard in (1, 2, 3):
            write_tree(self.root, {'tests/test_m1.py': code, 'tests/test_m2.py': code, 'tests/test_m3.py': code})
            receipt = self.work / f'exit-{shard}.json'
            done = script('run', '--root', str(self.root), '--suite', 'unit', '--shard', f'{shard}/3', '--result', str(receipt), cwd=self.work)
            self.assertEqual(done.returncode, 0)  # the very case the receipt exists for
            self.assertFalse(receipt.exists())
            emit = script('emit', '--result', str(receipt), '--output', str(self.work / 'out'), cwd=self.work)
            self.assertEqual(emit.returncode, 1)
            self.assertIn('ended without an accepted result', emit.stdout)
            self.assertFalse((self.work / 'out').exists())

    def test_a_system_exit_out_of_a_fixture_fails(self):
        code = 'import sys\nimport unittest\ndef setUpModule():\n    sys.exit(0)\nclass M(unittest.TestCase):\n    def test_1(self):\n        pass\n'
        write_tree(self.root, {'tests/test_m1.py': code, 'tests/test_m2.py': code, 'tests/test_m3.py': code})
        for shard in (1, 2, 3):
            receipt = self.work / f'fixture-{shard}.json'
            done = script('run', '--root', str(self.root), '--suite', 'unit', '--shard', f'{shard}/3', '--result', str(receipt), cwd=self.work)
            self.assertEqual(done.returncode, 1, done.stdout)
            self.assertIn('the unittest run did not complete', done.stdout)
            self.assertFalse(receipt.exists())

    def test_emit_refuses_a_receipt_that_is_not_an_accepted_one(self):
        good = dict(suite='unit', shard=1, shards=3, count=2, sha256='a' * 64,
                    counts=dict(testsRun=2, failures=0, errors=0, skipped=0, expectedFailures=0, unexpectedSuccesses=0))
        out = self.work / 'out'
        for name, document in {'skipped': dict(good, counts=dict(good['counts'], skipped=1)), 'unknown suite': dict(good, suite='x'),
                               'shard out of the table': dict(good, shard=9), 'extra key': dict(good, more=1)}.items():
            with self.subTest(receipt=name):
                path = self.work / 'receipt.json'
                path.write_text(json.dumps(document), encoding='utf-8')
                done = script('emit', '--result', str(path), '--output', str(out), cwd=self.work)
                self.assertEqual(done.returncode, 1, done.stdout)
                self.assertFalse(out.exists())
        path = self.work / 'receipt.json'
        path.write_text(json.dumps(good), encoding='utf-8')
        self.assertEqual(script('emit', '--result', str(path), '--output', str(out), cwd=self.work).returncode, 0)
        self.assertEqual(read_outputs(out), {'unit_1': json.dumps(good, separators=(',', ':'))})
        path.write_text('{not json', encoding='utf-8')
        self.assertEqual(script('emit', '--result', str(path), '--output', str(out), cwd=self.work).returncode, 1)

    def test_the_shard_argument_must_fit_the_table(self):
        write_tree(self.root)
        for argument in ('1/2', '0/3', '4/3', '3', 'a/b', '1/3/3', ''):
            with self.subTest(shard=argument):
                done = script('run', '--root', str(self.root), '--suite', 'unit', '--shard', argument, '--result', str(self.work / 'r.json'), cwd=self.work)
                self.assertEqual(done.returncode, 1)
                self.assertIn('--shard', done.stdout)

    def test_a_module_that_cannot_be_imported_fails_the_plan_and_the_shard(self):
        write_tree(self.root, {'tests/test_broken.py': 'raise RuntimeError("cannot import")\n'})
        plan = script('plan', '--root', str(self.root), '--output', str(self.work / 'plan.out'), cwd=self.work)
        self.assertEqual(plan.returncode, 1)
        self.assertIn('could not be imported', plan.stdout)
        self.assertFalse((self.work / 'plan.out').exists())
        done = script('run', '--root', str(self.root), '--suite', 'unit', '--shard', '1/3', '--result', str(self.work / 'r.json'), cwd=self.work)
        self.assertEqual(done.returncode, 1)
        self.assertIn('could not be imported', done.stdout)

    def test_a_universe_with_too_few_modules_for_its_shards_fails_the_plan(self):
        write_tree(self.root)
        (self.root / 'tests' / 'test_m3.py').unlink()
        plan = script('plan', '--root', str(self.root), '--output', str(self.work / 'plan.out'), cwd=self.work)
        self.assertEqual(plan.returncode, 1)
        self.assertIn('shard without tests', plan.stdout)

    def plan_with(self, patch):
        """The ``plan`` command over the tree, after ``patch`` changed the table of the script (in a subprocess)."""
        code = ('import importlib.util, sys\n'
                'spec = importlib.util.spec_from_file_location("ci_shard_patched", sys.argv[1])\n'
                'm = importlib.util.module_from_spec(spec)\n'
                'spec.loader.exec_module(m)\n' + patch + '\nsys.exit(m.main(sys.argv[2:]))\n')
        return subprocess.run([sys.executable, '-I', '-c', code, str(SCRIPT), 'plan', '--root', str(self.root),
                               '--output', str(self.work / 'plan.out')], cwd=self.work, capture_output=True, text=True, timeout=120)

    def test_suites_that_overlap_or_leave_a_module_out_are_not_a_partition(self):
        write_tree(self.root, {'tests/test_m4.py': SYNTHETIC['tests/test_m3.py']})
        done = self.plan_with("m.SUITES['unit']['exclude'] = ()")
        self.assertEqual(done.returncode, 1, done.stdout)
        self.assertIn('not an exact partition', done.stdout)
        self.assertIn('extra or repeated tests.architecture.test_arch', done.stdout)
        done = self.plan_with("m.SUITES['unit']['include'] = ('tests.test_m1.', 'tests.test_m2.', 'tests.test_m3.')")
        self.assertEqual(done.returncode, 1, done.stdout)
        self.assertIn('not an exact partition', done.stdout)
        self.assertIn('missing tests.test_m4.M.test_1', done.stdout)
        self.assertFalse((self.work / 'plan.out').exists())
        self.assertEqual(self.plan_with('pass').returncode, 0)

    def test_an_id_that_discovery_lists_twice_fails_the_plan(self):
        write_tree(self.root, {'tests/test_dup.py': 'import unittest\nclass D(unittest.TestCase):\n    def test_1(self):\n        pass\n'
                                                    'def load_tests(loader, tests, pattern):\n    suite = unittest.TestSuite()\n'
                                                    '    suite.addTests(tests)\n    suite.addTests(tests)\n    return suite\n'})
        done = script('plan', '--root', str(self.root), '--output', str(self.work / 'plan.out'), cwd=self.work)
        self.assertEqual(done.returncode, 1, done.stdout)
        self.assertIn('lists an id twice: tests.test_dup.D.test_1', done.stdout)

    def test_a_test_that_is_never_started_fails_the_shard_even_when_the_counters_are_clean(self):
        silent = ('import unittest\nclass Normal(unittest.TestCase):\n    def test_a(self):\n        pass\n'
                  'class Silent(unittest.TestCase):\n    def run(self, result=None):\n        return None\n    def test_s(self):\n        pass\n')
        write_tree(self.root, {'tests/test_m1.py': silent})
        receipt = self.work / 'silent.json'
        done = script('run', '--root', str(self.root), '--suite', 'unit', '--shard', '1/3', '--result', str(receipt), cwd=self.work)
        self.assertEqual(done.returncode, 1, done.stdout)
        self.assertIn('ran other ids than the plan: missing tests.test_m1.Silent.test_s', done.stdout)
        self.assertFalse(receipt.exists())

    def test_an_empty_universe_fails_the_plan(self):
        write_tree(self.root, {'hosted/ecr_conformance/tests/test_e.py': 'x = 1\n'})
        plan = script('plan', '--root', str(self.root), '--output', str(self.work / 'plan.out'), cwd=self.work)
        self.assertEqual(plan.returncode, 1)
        self.assertIn('lists no test', plan.stdout)

    def test_the_architecture_package_is_run_by_its_own_suite_only(self):
        write_tree(self.root)
        plan = script('plan', '--root', str(self.root), '--output', str(self.work / 'plan.out'), cwd=self.work)
        self.assertEqual(plan.returncode, 0, plan.stdout)
        document = json.loads(read_outputs(self.work / 'plan.out')['plan'])
        self.assertEqual(document['shards']['architecture_1']['count'], 1)
        self.assertEqual(sum(document['shards'][f'unit_{i}']['count'] for i in (1, 2, 3)), 6)
        self.assertEqual(document['universes']['tests']['count'], 7)


class RealTreeTests(unittest.TestCase):
    """The plan of the real repository: every universe is split into non-empty shards that cover it exactly."""

    def test_the_real_tree_plans_into_the_tables_shards(self):
        with tempfile.TemporaryDirectory() as holder:
            out = Path(holder) / 'plan.out'
            done = script('plan', '--root', str(ROOT), '--output', str(out), cwd=holder)
            self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
            plan = json.loads(read_outputs(out)['plan'])
        self.assertEqual(ci_shard.plan_problems(plan), [])
        self.assertEqual(set(plan['shards']), {ci_shard.output_key(s, i) for s, spec in ci_shard.SUITES.items()
                                                for i in range(1, spec['shards'] + 1)})
        for universe, spec in plan['universes'].items():
            with self.subTest(universe=universe):
                counted = sum(value['count'] for value in plan['shards'].values()
                              if ci_shard.SUITES[value['suite']]['universe'] == universe)
                self.assertEqual(counted, spec['count'])

    def test_the_weights_predict_shards_within_five_percent_of_each_other(self):
        code = ('import importlib.util, json, sys\n'
                'spec = importlib.util.spec_from_file_location("ci_shard_real", sys.argv[1])\n'
                'm = importlib.util.module_from_spec(spec)\n'
                'spec.loader.exec_module(m)\n'
                'print(json.dumps({name: m.predicted_seconds(m.suite_tests(sys.argv[2], name), m.SUITES[name]["shards"]) '
                'for name in ("unit", "build")}))\n')
        done = subprocess.run([sys.executable, '-I', '-c', code, str(SCRIPT), str(ROOT)], capture_output=True, text=True, timeout=120)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        for suite, loads in json.loads(done.stdout).items():
            with self.subTest(suite=suite):
                self.assertEqual(len(loads), ci_shard.SUITES[suite]['shards'])
                self.assertLessEqual(max(loads), min(loads) * 1.05, loads)


if __name__ == '__main__':
    unittest.main()
