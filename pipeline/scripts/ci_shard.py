#!/usr/bin/env python3
"""Deterministic test shards for ``.github/workflows/ci.yml``, with an id-equality gate.

The required check of ``develop`` used to be one job that ran every suite in sequence. It is now an
aggregator over parallel shard jobs, and this script is the one place that decides what each shard
runs and whether the shards together ran exactly what discovery lists. Standard library only, so it
runs under the setup Python and under the pinned build-tests venv (``python -I -B``).

Subcommands:

``plan``    Discovers every suite without running a test, splits each suite into its shards and writes
            the plan as a job output: for each universe (what ``unittest discover`` lists) and for each
            shard, the number of ids and the SHA-256 of the sorted ids. It fails when a module cannot
            be imported, when an id repeats, when a shard is empty, or when the suites of a universe
            are not an exact partition of it.
``run``     Runs one shard. The decision is taken from the counters of the ``unittest.TestResult``,
            never from the text of the log: a failure, an error, a skip, an expected failure, an
            unexpected success or a run without tests fails. The receipt (counters, number of ids and
            SHA-256 of the ids that were actually started) is written only after an accepted result,
            so an interpreter that ends with status 0 before that point (``os._exit(0)`` in a test)
            leaves no receipt.
``emit``    Copies the receipt of ``run`` to a job output, and fails when there is no receipt.
``needs``   Runs first in the aggregator job: the result part of ``verify`` alone, so that a failed
            shard fails the job before anything else is read.
``verify``  Runs in the aggregator job over ``toJSON(needs)``. Fails unless every required job ended in
            ``success`` (a failed, cancelled, skipped or absent job is a failure), the receipt of every
            shard of every suite is present and equals what the plan assigned to it (suite, shard,
            count and digest of ids), and the shards of each universe add up to its discovered ids.
            A shard that ran fewer, more or other ids than planned, a missing receipt, a repeated or
            unexpected receipt all fail.

The partition is by test module: the modules of a suite are placed, heaviest first (by number of
tests, then by name), on the lightest shard so far. It depends only on the tree, so every job of one
run computes the same partition. ``SUITES`` is the single source of the shard counts: the workflow
matrices are checked against it by ``tests/contracts/test_ci_shards.py``.

``tests/architecture`` is a suite of its own, as the workflow ran it on its own before, and the
``unit`` suite excludes it. The old workflow ran those ids twice (inside the full suite and alone);
here each id of the ``tests`` universe runs once.
"""
import argparse
import hashlib
import json
import os
import sys
import time
import unittest

# The universes: what the old single job discovered, by the same ``discover -s <start> -t <top>``.
# Paths are relative to the workspace root. ``sys_path`` lists the directories that go on ``sys.path``
# first: the build tests import ``tests.*`` fixtures from the checkout while production stays installed.
UNIVERSES = {
    'tests': {'start': 'tests', 'top': '.', 'sys_path': ()},
    'build_tests': {'start': 'build_tests', 'top': 'build_tests', 'sys_path': ('.',)},
    'hosted_ecr': {'start': 'hosted/ecr_conformance/tests', 'top': '.', 'sys_path': ()},
    'hosted_model': {'start': 'hosted/ecr_model_conformance/tests', 'top': '.', 'sys_path': ()},
}

# The suites a job runs. ``include`` and ``exclude`` are prefixes of the test id; ``shards`` is how
# many jobs split the suite; ``verbosity`` is that of the TextTestRunner (the build tests were run -v).
SUITES = {
    'unit': {'universe': 'tests', 'start': 'tests', 'include': (), 'exclude': ('tests.architecture.',),
             'shards': 3, 'verbosity': 1},
    'architecture': {'universe': 'tests', 'start': 'tests/architecture', 'include': ('tests.architecture.',),
                     'exclude': (), 'shards': 1, 'verbosity': 1},
    'build': {'universe': 'build_tests', 'start': 'build_tests', 'include': (), 'exclude': (),
              'shards': 2, 'verbosity': 2},
    'hosted_ecr': {'universe': 'hosted_ecr', 'start': 'hosted/ecr_conformance/tests', 'include': (),
                   'exclude': (), 'shards': 1, 'verbosity': 1},
    'hosted_model': {'universe': 'hosted_model', 'start': 'hosted/ecr_model_conformance/tests', 'include': (),
                     'exclude': (), 'shards': 1, 'verbosity': 1},
}

# The jobs the aggregator waits for: the job ids of ci.yml, checked against its ``needs`` by the contract.
REQUIRED_JOBS = ('light', 'unit', 'build')

COUNTER_NAMES = ('testsRun', 'failures', 'errors', 'skipped', 'expectedFailures', 'unexpectedSuccesses')
RECEIPT_KEYS = {'suite', 'shard', 'shards', 'counts', 'count', 'sha256'}
PLAN_KEYS = {'universes', 'shards'}
SHARD_KEYS = {'suite', 'shard', 'shards', 'count', 'sha256'}
SHOWN = 10  # names listed in a mismatch message


class ShardError(Exception):
    """A reason to fail the job; the message is the whole diagnostic."""


def output_key(suite, shard):
    """The name of the job output that carries the receipt of one shard."""
    return f'{suite}_{shard}'


def digest(ids):
    """The SHA-256 of the sorted ids, one per line."""
    return hashlib.sha256('\n'.join(sorted(ids)).encode('utf-8')).hexdigest()


def summary(ids):
    return {'count': len(ids), 'sha256': digest(ids)}


# ----------------------------------------------------------------------------- discovery

def _flatten(suite):
    for test in suite:
        if isinstance(test, unittest.TestSuite):
            yield from _flatten(test)
        else:
            yield test


def discover(root, start, top, sys_path=()):
    """Every test of one ``discover -s start -t top``, as a list of test cases, never run.

    An import error is a ``_FailedTest`` in the suite; here it is an error, because a test that cannot
    be imported is a test that would not run.
    """
    for entry in reversed(sys_path):
        directory = os.path.normpath(os.path.join(root, entry))
        if directory not in sys.path:
            sys.path.insert(0, directory)
    loader = unittest.TestLoader()
    tests = list(_flatten(loader.discover(os.path.join(root, start), top_level_dir=os.path.join(root, top))))
    broken = sorted(test.id() for test in tests if type(test).__name__ == '_FailedTest')
    if broken:
        raise ShardError(f'{len(broken)} test module(s) could not be imported under {start}: '
                         + ', '.join(broken[:SHOWN]))
    return tests


def universe_tests(root, name):
    spec = UNIVERSES[name]
    return discover(root, spec['start'], spec['top'], spec['sys_path'])


def suite_tests(root, name):
    """The tests of one suite before it is split in shards, in discovery order."""
    spec = SUITES[name]
    universe = UNIVERSES[spec['universe']]
    tests = discover(root, spec['start'], universe['top'], universe['sys_path'])
    return [test for test in tests if _belongs(test.id(), spec)]


def _belongs(test_id, spec):
    if spec['include'] and not any(test_id.startswith(prefix) for prefix in spec['include']):
        return False
    return not any(test_id.startswith(prefix) for prefix in spec['exclude'])


def module_of(test):
    return type(test).__module__


# ----------------------------------------------------------------------------- partition

def assign(weights, count):
    """Place each module on a shard: heaviest first, ties by name, onto the lightest shard so far.

    ``weights`` maps a module name to its number of tests. The result maps each module to a shard in
    ``1..count``. It depends on nothing but its arguments.
    """
    if type(count) is not int or count < 1:
        raise ShardError(f'a shard count is a positive integer, not {count!r}')
    loads = [0] * count
    placed = {}
    for module, weight in sorted(weights.items(), key=lambda item: (-item[1], item[0])):
        index = min(range(count), key=lambda i: (loads[i], i))
        loads[index] += weight
        placed[module] = index + 1
    return placed


def split(tests, count):
    """The tests of each shard, ``{1: [...], ..., count: [...]}``, in the order of ``tests``."""
    weights = {}
    for test in tests:
        weights[module_of(test)] = weights.get(module_of(test), 0) + 1
    placed = assign(weights, count)
    shards = {index: [] for index in range(1, count + 1)}
    for test in tests:
        shards[placed[module_of(test)]].append(test)
    return shards


def _ids(tests):
    return [test.id() for test in tests]


def _duplicates(ids):
    seen, repeated = set(), set()
    for item in ids:
        (repeated if item in seen else seen).add(item)
    return sorted(repeated)


def _sample(items):
    items = sorted(items)
    return ', '.join(items[:SHOWN]) + (f' (and {len(items) - SHOWN} more)' if len(items) > SHOWN else '')


# ----------------------------------------------------------------------------- plan

def build_plan(root):
    """The compact plan: per universe and per shard, the number of ids and the digest of the ids.

    Every check that needs the ids themselves happens here, where they exist: no repeated id, no empty
    shard, and the shards of each universe are an exact partition of what discovery lists.
    """
    universes, shards, covered = {}, {}, {name: [] for name in UNIVERSES}
    for name in UNIVERSES:
        ids = _ids(universe_tests(root, name))
        repeated = _duplicates(ids)
        if repeated:
            raise ShardError(f'universe {name} lists an id twice: {_sample(repeated)}')
        if not ids:
            raise ShardError(f'universe {name} lists no test')
        universes[name] = ids
    for name, spec in SUITES.items():
        for index, tests in split(suite_tests(root, name), spec['shards']).items():
            if not tests:
                raise ShardError(f'suite {name} has a shard without tests')
            ids = _ids(tests)
            covered[spec['universe']].extend(ids)
            shards[output_key(name, index)] = dict(suite=name, shard=index, shards=spec['shards'], **summary(ids))
    for name, ids in universes.items():
        if sorted(covered[name]) != sorted(ids):
            raise ShardError(f'the suites of universe {name} are not an exact partition of it: missing '
                             f'{_sample(set(ids) - set(covered[name])) or "none"}; extra or repeated '
                             f'{_sample(set(covered[name]) - set(ids)) or _sample(_duplicates(covered[name])) or "none"}')
    return {'universes': {name: summary(ids) for name, ids in universes.items()}, 'shards': shards}


def _expected_keys():
    return {output_key(name, index) for name, spec in SUITES.items() for index in range(1, spec['shards'] + 1)}


def _summary_ok(value):
    return (isinstance(value, dict) and type(value.get('count')) is int and value['count'] > 0
            and isinstance(value.get('sha256'), str) and len(value['sha256']) == 64)


def plan_problems(plan):
    """Everything that keeps the compact plan from its declared form and from SUITES."""
    if not isinstance(plan, dict) or set(plan) != PLAN_KEYS:
        return ['the plan is not of its declared form']
    universes, shards = plan['universes'], plan['shards']
    if (not isinstance(universes, dict) or set(universes) != set(UNIVERSES)
            or not all(_summary_ok(value) and set(value) == {'count', 'sha256'} for value in universes.values())):
        return ['the plan does not carry the count and digest of every universe']
    if not isinstance(shards, dict) or set(shards) != _expected_keys():
        return [f'the plan does not carry exactly the shards {sorted(_expected_keys())}']
    problems = []
    totals = {name: 0 for name in UNIVERSES}
    for key, value in shards.items():
        suite, _, index = key.rpartition('_')
        spec = SUITES[suite]
        if (not _summary_ok(value) or set(value) != SHARD_KEYS or value['suite'] != suite
                or value['shard'] != int(index) or value['shards'] != spec['shards']):
            problems.append(f'the plan entry {key} is not of its declared form')
        else:
            totals[spec['universe']] += value['count']
    for name, total in totals.items():
        if not problems and total != universes[name]['count']:
            problems.append(f'the plan assigns {total} ids to universe {name}, which discovers {universes[name]["count"]}')
    return problems


# ----------------------------------------------------------------------------- run

class _RecordingResult(unittest.TextTestResult):
    """Records the id of every test that starts, and the seconds each module spent."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.started = []
        self.seconds = {}
        self._begun = None

    def startTest(self, test):
        self.started.append(test.id())
        self._begun = time.monotonic()
        super().startTest(test)

    def stopTest(self, test):
        super().stopTest(test)
        module = module_of(test)
        self.seconds[module] = self.seconds.get(module, 0.0) + time.monotonic() - self._begun


def counters(result):
    return {
        'testsRun': result.testsRun,
        'failures': len(result.failures),
        'errors': len(result.errors),
        'skipped': len(result.skipped),
        'expectedFailures': len(result.expectedFailures),
        'unexpectedSuccesses': len(result.unexpectedSuccesses),
    }


def accepted(counts):
    return counts['testsRun'] != 0 and not any(counts[name] for name in COUNTER_NAMES[1:])


def run_shard(root, suite, shard, receipt):
    spec = SUITES[suite]
    count = spec['shards']
    tests = split(suite_tests(root, suite), count)[shard]
    if not tests:
        raise ShardError(f'shard {shard}/{count} of {suite} has no test')
    expected = _ids(tests)
    label = f'{suite} {shard}/{count}'
    print(f'shard {label}: {len({module_of(test) for test in tests})} modules, {len(expected)} tests', flush=True)
    runner = unittest.TextTestRunner(resultclass=_RecordingResult, verbosity=spec['verbosity'])
    try:
        result = runner.run(unittest.TestSuite(tests))
    except BaseException as exc:  # SystemExit or KeyboardInterrupt out of a fixture
        raise ShardError(f'the unittest run did not complete: {exc!r}') from exc
    slowest = sorted(result.seconds.items(), key=lambda item: -item[1])[:SHOWN]
    print(f'slowest modules of {label}: ' + ', '.join(f'{name} {seconds:.1f}s' for name, seconds in slowest), flush=True)
    counts = counters(result)
    text = ', '.join(f'{name}={value}' for name, value in counts.items())
    if not accepted(counts):
        raise ShardError(f'unittest result rejected for {label}: {text}')
    if sorted(result.started) != sorted(expected):
        raise ShardError(f'shard {label} ran other ids than the plan: missing '
                         f'{_sample(set(expected) - set(result.started)) or "none"}; extra or repeated '
                         f'{_sample(set(result.started) - set(expected)) or _sample(_duplicates(result.started)) or "none"}')
    print(f'unittest result accepted for {label}: {text}; {len(expected)} ids, sha256 {digest(expected)}', flush=True)
    # Written only after an accepted result.
    with open(receipt, 'x', encoding='utf-8') as handle:
        json.dump(dict(suite=suite, shard=shard, shards=count, counts=counts, **summary(result.started)), handle)


def emit(receipt, output):
    """Append the receipt of ``run`` to the job outputs file; no receipt is a failed shard."""
    try:
        with open(receipt, encoding='utf-8') as handle:
            document = json.load(handle)
    except (OSError, ValueError) as exc:
        raise ShardError(f'the shard ended without an accepted result ({exc.__class__.__name__})') from exc
    problems = _receipt_problems(document, 'receipt')
    if problems:
        raise ShardError('; '.join(problems))
    with open(output, 'a', encoding='utf-8') as handle:
        handle.write(f'{output_key(document["suite"], document["shard"])}={json.dumps(document, separators=(",", ":"))}\n')


# ----------------------------------------------------------------------------- verify

def check_needs(needs, required=REQUIRED_JOBS):
    """Every required job must be present with the result ``success``; anything else is a failure."""
    if not isinstance(needs, dict):
        raise ShardError('the needs context is not an object')
    problems = []
    for job in required:
        entry = needs.get(job)
        result = entry.get('result') if isinstance(entry, dict) else None
        if result != 'success':
            problems.append(f'{job}: {result if isinstance(result, str) else "absent"}')
    extra = sorted(set(needs) - set(required))
    if extra:
        problems.append(f'unexpected jobs in needs: {", ".join(extra)}')
    if problems:
        raise ShardError('a shard job did not end in success (' + '; '.join(problems) + ')')


def _receipt_problems(receipt, name):
    if not isinstance(receipt, dict) or set(receipt) != RECEIPT_KEYS:
        return [f'{name}: a receipt has exactly the keys {sorted(RECEIPT_KEYS)}']
    problems = []
    suite, shard, shards = receipt['suite'], receipt['shard'], receipt['shards']
    if suite not in SUITES:
        return [f'{name}: unknown suite {suite!r}']
    if type(shard) is not int or type(shards) is not int or shards != SUITES[suite]['shards'] or not 1 <= shard <= shards:
        problems.append(f'{name}: shard {shard!r} of {shards!r} does not fit the {SUITES[suite]["shards"]} shards of {suite}')
    counts = receipt['counts']
    if (not isinstance(counts, dict) or set(counts) != set(COUNTER_NAMES)
            or any(type(value) is not int for value in counts.values()) or not accepted(counts)):
        problems.append(f'{name}: counters not accepted: {counts!r}')
    elif counts['testsRun'] != receipt['count']:
        problems.append(f'{name}: testsRun {counts["testsRun"]} is not the {receipt["count"]} ids')
    if not _summary_ok({'count': receipt['count'], 'sha256': receipt['sha256']}):
        problems.append(f'{name}: count and digest of the ids are not of their declared form')
    return problems


def check_receipts(plan, receipts):
    """``receipts`` maps an output name to the receipt it holds. Returns the list of problems."""
    declared = plan_problems(plan)
    if declared:
        return declared
    problems, valid = [], {}
    for key, receipt in sorted(receipts.items()):
        issues = _receipt_problems(receipt, key)
        problems.extend(issues)
        if key not in plan['shards']:
            problems.append(f'{key}: a receipt that the plan does not expect')
        elif not issues and output_key(receipt['suite'], receipt['shard']) != key:
            problems.append(f'{key}: the receipt is of {output_key(receipt["suite"], receipt["shard"])}')
        elif not issues:
            valid[key] = receipt
    executed = {name: 0 for name in UNIVERSES}
    for key, planned in plan['shards'].items():
        label = f'{planned["suite"]} shard {planned["shard"]}/{planned["shards"]}'
        if key not in receipts:
            problems.append(f'no receipt for {label}')
        elif key in valid:
            receipt = valid[key]
            for field in ('count', 'sha256'):
                if receipt[field] != planned[field]:
                    problems.append(f'{label} ran other ids than planned: {field} {receipt[field]} instead of {planned[field]}')
                    break
            else:
                executed[SUITES[planned['suite']]['universe']] += receipt['count']
    for name, spec in plan['universes'].items():
        if executed[name] != spec['count']:
            problems.append(f'universe {name}: {executed[name]} ids executed by accepted shards for {spec["count"]} discovered')
    return problems


def _load_json(text, what):
    try:
        return json.loads(text)
    except (TypeError, ValueError) as exc:
        raise ShardError(f'{what} is not JSON: {exc}') from exc


def _load_needs(text):
    return _load_json(text, 'the needs context')


def collect(needs):
    """The plan and the receipts, read from the outputs of the required jobs of ``needs``."""
    light = needs['light'].get('outputs')
    if not isinstance(light, dict) or not isinstance(light.get('plan'), str):
        raise ShardError('the light job published no plan')
    plan = _load_json(light['plan'], 'the plan')
    receipts = {}
    for job in REQUIRED_JOBS:
        outputs = needs[job].get('outputs')
        for key, value in (outputs.items() if isinstance(outputs, dict) else ()):
            # A matrix leg declares the outputs of every leg and sets its own; the empty ones are the others'.
            if key == 'plan' or value == '':
                continue
            if key in receipts:
                raise ShardError(f'the output {key} is published twice')
            receipts[key] = _load_json(value, f'the output {key}')
    return plan, receipts


def verify(needs_text):
    needs = _load_needs(needs_text)
    check_needs(needs)
    plan, receipts = collect(needs)
    problems = check_receipts(plan, receipts)
    if problems:
        raise ShardError('the shards do not add up to the discovered tests:\n  ' + '\n  '.join(problems))
    total = sum(spec['count'] for spec in plan['universes'].values())
    print(f'all {len(receipts)} shard receipts match the plan: {total} ids, each executed once', flush=True)
    for key, planned in sorted(plan['shards'].items()):
        print(f'  {key}: {planned["count"]} ids, sha256 {planned["sha256"][:12]}', flush=True)


# ----------------------------------------------------------------------------- command line

def _parse_shard(text, suite):
    try:
        index, count = (int(part) for part in text.split('/'))
    except ValueError:
        raise ShardError(f'--shard is <index>/<count>, not {text!r}') from None
    if count != SUITES[suite]['shards'] or not 1 <= index <= count:
        raise ShardError(f'--shard {text} does not fit the {SUITES[suite]["shards"]} shard(s) of {suite}')
    return index


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    commands = parser.add_subparsers(dest='command', required=True)
    plan = commands.add_parser('plan')
    plan.add_argument('--root', required=True)
    plan.add_argument('--output', required=True, help='the job outputs file; receives plan=<json>')
    run = commands.add_parser('run')
    run.add_argument('--root', required=True)
    run.add_argument('--suite', required=True, choices=sorted(SUITES))
    run.add_argument('--shard', required=True)
    run.add_argument('--receipt', required=True)
    out = commands.add_parser('emit')
    out.add_argument('--receipt', required=True)
    out.add_argument('--output', required=True, help='the job outputs file; receives <suite>_<shard>=<json>')
    gate = commands.add_parser('needs')
    gate.add_argument('--needs-env', required=True, help='the environment variable that holds toJSON(needs)')
    check = commands.add_parser('verify')
    check.add_argument('--needs-env', required=True, help='the environment variable that holds toJSON(needs)')
    args = parser.parse_args(argv)
    try:
        if args.command == 'plan':
            document = build_plan(os.path.abspath(args.root))
            with open(args.output, 'a', encoding='utf-8') as handle:
                handle.write(f'plan={json.dumps(document, separators=(",", ":"))}\n')
            print('plan: ' + ', '.join(f'{name} {spec["count"]}' for name, spec in document['universes'].items()), flush=True)
            for key, planned in document['shards'].items():
                print(f'  {key}: {planned["count"]} ids, sha256 {planned["sha256"][:12]}', flush=True)
        elif args.command == 'run':
            run_shard(os.path.abspath(args.root), args.suite, _parse_shard(args.shard, args.suite), args.receipt)
        elif args.command == 'emit':
            emit(args.receipt, args.output)
        elif args.command == 'needs':
            check_needs(_load_needs(os.environ.get(args.needs_env)))
            print(f'every required job ended in success: {", ".join(REQUIRED_JOBS)}', flush=True)
        else:
            verify(os.environ.get(args.needs_env))
    except ShardError as exc:
        print(f'::error::{exc}', flush=True)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
