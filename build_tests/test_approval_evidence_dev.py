"""Approval by policy, DEV (#219): the evidence script, offline, over files written here.

Every run id, digest and commit below is SYNTHETIC. The script reads files and writes one document;
these tests write the files the workflow would have downloaded and read the document back. What is
not proven here: the downloads themselves, the Actions API and the hosted runs. The last class ties
the route gate table of the script to the gates the build workflow runs and to the reader of the CLI.
"""
import copy
import importlib.util
import io
import json
from pathlib import Path
import re
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'pipeline/scripts/approval_evidence_dev.py'
SPEC = importlib.util.spec_from_file_location('approval_evidence_dev', SCRIPT)
script = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(script)

REPOSITORY = 'example-org/example-repo'
SHA = 'a' * 40
RELEASE = 'r100-a1'
PLATFORMS = ('linux/amd64', 'linux/arm64')
UNITS = {'schema_version': 1, 'units': [
    {'unit_id': 'dotnet10', 'runtime': 'dotnet10', 'dev': 'dotnet10-dev', 'members': ['dotnet10', 'dotnet10-dev']},
    {'unit_id': 'go1-26', 'runtime': 'go1-26', 'dev': 'go1-26-dev', 'members': ['go1-26', 'go1-26-dev']},
    {'unit_id': 'nodejs22', 'runtime': 'nodejs22', 'dev': 'nodejs22-dev', 'members': ['nodejs22', 'nodejs22-dev']},
]}
MEMBERS = {item['unit_id']: item['members'] for item in UNITS['units']}


def digest(number):
    return f'sha256:{number:064x}'


def run_object(workflow, run_id, attempt='1', conclusion='success', **changes):
    value = {'id': int(run_id), 'run_attempt': int(attempt), 'path': workflow, 'head_branch': 'develop',
             'status': 'completed', 'conclusion': conclusion, 'head_sha': SHA, 'event': 'workflow_dispatch',
             'repository': {'full_name': REPOSITORY}}
    value.update(changes)
    return value


class Tree:
    """The files of one collection, in a temporary directory, as the workflow would leave them."""

    def __init__(self, directory, units=('go1-26',)):
        self.root = Path(directory)
        self.units = units
        self.smoke_runs = {unit: str(300 + index) for index, unit in enumerate(units)}
        self.write('units.json', UNITS)
        self.write('build-run.json', run_object(script.BUILD_WORKFLOW, '100'))
        (self.root / 'reports').mkdir()
        for unit in units:
            self.smoke(unit)
        self.decision('dotnet-source', {'result': 'PASS_BUILD', 'members': ['dotnet10', 'dotnet10-dev']})
        self.decision('node-source', {'result': 'PASS_BUILD'})
        self.decision('node-complement', {'result': 'PASS', 'images': {'nodejs22': [], 'nodejs22-dev': []}})

    def write(self, relative, value):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(value if isinstance(value, str) else json.dumps(value), encoding='utf-8')
        return path

    def decision(self, folder, value):
        return self.write(f'reports/{folder}/decision.json', value)

    def smoke(self, unit, *, result='PASSED', conclusion='success', platforms=None, digests=None, changes=None):
        run = self.smoke_runs[unit]
        identity = f'r{run}-a1'
        platforms = {name: 'PASSED' for name in PLATFORMS} if platforms is None else platforms
        self.write(f'smoke/{unit}/run.json', run_object(script.SMOKE_WORKFLOW, run, conclusion=conclusion))
        summary = {'record': 'consumer-smoke-dev-summary', 'schema_version': 1, 'environment': 'DEV', 'run': identity,
                   'sha': SHA, 'window': 'dev-2026102401', 'config_sha256': 'f' * 64, 'release': RELEASE, 'unit': unit,
                   'platforms': platforms, 'result': result, 'reasons': []}
        summary.update(changes or {})
        self.write(f'smoke/{unit}/summary/consumer-smoke-summary.json', summary)
        for platform in PLATFORMS:
            self.report(unit, platform, digests=digests)

    def report(self, unit, platform, *, digests=None, name=None, **changes):
        run = self.smoke_runs[unit]
        consumed = {member: digest(10 + position) for position, member in enumerate(MEMBERS[unit])} \
            if digests is None else digests
        arch = platform.rpartition('/')[2]
        report = {'record': 'consumer-smoke-dev', 'schema_version': 1, 'run': f'r{run}-a1', 'release': RELEASE,
                  'unit': unit, 'platform': platform, 'result': 'PASSED',
                  'members': [{'artifact': member, 'index_digest': value} for member, value in consumed.items()]}
        report.update(changes)
        return self.write(f'smoke/{unit}/platforms/{name or arch}/consumer-smoke-{arch}.json', report)

    def argv(self, **changes):
        values = {'repository': REPOSITORY, 'release': RELEASE, 'units': ' '.join(self.units),
                  'units-document': str(self.root / 'units.json'), 'build-run': str(self.root / 'build-run.json'),
                  'reports': str(self.root / 'reports'), 'smoke-root': str(self.root / 'smoke'),
                  'out': str(self.root / 'out' / 'evidence.json')}
        smoke = changes.pop('smoke', [f'{unit}=r{run}-a1' for unit, run in self.smoke_runs.items()])
        values.update(changes)
        argv = [item for key, value in values.items() if value is not None for item in (f'--{key}', value)]
        return argv + [item for pair in smoke for item in ('--smoke', pair)]

    def collect(self, **changes):
        out, err = io.StringIO(), io.StringIO()
        code = script.main(self.argv(**changes), out, err)
        path = self.root / 'out' / 'evidence.json'
        return code, json.loads(path.read_text(encoding='utf-8')) if path.is_file() else None, out.getvalue(), err.getvalue()


class Case(unittest.TestCase):
    def tree(self, units=('go1-26',)):
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        return Tree(holder.name, units)

    def refused(self, tree, text, **changes):
        code, document, _, err = tree.collect(**changes)
        self.assertEqual((code, document), (1, None))
        self.assertIn(text, err)


class DocumentTests(Case):
    def test_a_wolfi_unit_needs_no_coverage_and_its_smoke_is_read_with_the_digests_consumed(self):
        tree = self.tree()
        code, document, out, err = tree.collect()
        self.assertEqual((code, err), (0, ''))
        self.assertEqual(set(document), {'record', 'schema_version', 'release', 'source_sha', 'source_run',
                                         'source_attempt', 'coverage', 'smoke', 'sources'})
        self.assertEqual((document['record'], document['schema_version'], document['release'], document['source_sha'],
                          document['source_run'], document['source_attempt']),
                         ('approval-evidence', 1, RELEASE, SHA, '100', '1'))
        self.assertEqual(document['coverage'],
                         [{'unit': 'go1-26', 'required': False, 'gate': None, 'result': None, 'members': []}])
        self.assertEqual(document['smoke'], [{
            'unit': 'go1-26', 'release': RELEASE, 'result': 'PASSED', 'run': '300', 'attempt': '1',
            'platforms': {'linux/amd64': 'PASSED', 'linux/arm64': 'PASSED'},
            'digests': {'go1-26': digest(10), 'go1-26-dev': digest(11)}}])
        self.assertIn('coverage go1-26: not required', out)
        self.assertIn('consumer smoke go1-26: PASSED', out)

    def test_the_document_names_no_account_role_bucket_or_local_path(self):
        tree = self.tree(('go1-26', 'dotnet10'))
        text = json.dumps(tree.collect()[1])
        self.assertNotIn(str(tree.root), text)
        for pattern in (r'[0-9]{12}(?![0-9a-f])', r'arn:aws', r'amazonaws'):
            self.assertIsNone(re.search(r'(?<![0-9a-f])' + pattern, text), pattern)

    def test_the_sources_carry_the_sha256_of_every_file_read(self):
        tree = self.tree(('dotnet10',))
        sources = tree.collect()[1]['sources']
        self.assertEqual(set(sources), {'units_document_sha256', 'build_run_sha256', 'coverage', 'smoke'})
        self.assertEqual(set(sources['coverage']['dotnet10']), {'dotnet-source/decision.json'})
        self.assertEqual(set(sources['smoke']['dotnet10']), {'run', 'summary', 'reports'})
        self.assertEqual(set(sources['smoke']['dotnet10']['reports']), set(PLATFORMS))

    def test_an_existing_output_is_never_overwritten(self):
        tree = self.tree()
        tree.write('out/evidence.json', 'previous')
        err = io.StringIO()
        self.assertEqual(script.main(tree.argv(), io.StringIO(), err), 1)
        self.assertIn('the output file already exists', err.getvalue())
        self.assertEqual((tree.root / 'out/evidence.json').read_text(), 'previous')


class BuildRunTests(Case):
    def test_a_build_run_that_is_not_the_one_of_the_release_writes_no_document(self):
        cases = {
            'another workflow': dict(path='.github/workflows/ci.yml'),
            'another repository': dict(repository={'full_name': 'other/repo'}),
            'another branch': dict(head_branch='feature'),
            'another run': dict(id=101),
            'another attempt': dict(run_attempt=2),
            'not completed': dict(status='in_progress'),
            'failed': dict(conclusion='failure'),
            'cancelled': dict(conclusion='cancelled'),
            'no head_sha': dict(head_sha=None),
            'short head_sha': dict(head_sha='abc'),
        }
        for name, changes in cases.items():
            with self.subTest(case=name):
                tree = self.tree()
                tree.write('build-run.json', run_object(script.BUILD_WORKFLOW, '100', **changes))
                self.refused(tree, 'the build run')

    def test_an_absent_or_unreadable_build_run_or_units_document_writes_no_document(self):
        for relative, what in (('build-run.json', 'the build run'), ('units.json', 'the units document')):
            for content in (None, '[', '[]'):
                with self.subTest(file=relative, content=content):
                    tree = self.tree()
                    if content is None:
                        (tree.root / relative).unlink()
                    else:
                        tree.write(relative, content)
                    self.refused(tree, what)


class InvocationTests(Case):
    def test_units_and_smoke_pairs_must_agree_and_be_of_the_catalog(self):
        tree = self.tree()
        self.refused(tree, 'not units of the catalog', units='ruby3-4', smoke=['ruby3-4=r300-a1'])
        self.refused(tree, 'not exactly the units', smoke=[])
        self.refused(tree, 'not exactly the units', smoke=['go1-26=r300-a1', 'dotnet10=r301-a1'])
        self.refused(tree, 'not one <unit>=r<run>-a<attempt> per unit', smoke=['go1-26=r300-a1', 'go1-26=r301-a1'])
        self.refused(tree, 'not one <unit>=r<run>-a<attempt> per unit', smoke=['go1-26=300'])
        self.refused(tree, '--units is not a list of distinct unit ids', units='go1-26 go1-26')
        self.refused(tree, '--release is not r<run>-a<attempt>', release='latest')
        self.refused(tree, '--repository is not owner/name', repository='not a repository')

    def test_a_missing_argument_is_usage(self):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch('sys.stderr', io.StringIO()):
            self.assertEqual(script.main(['--release', RELEASE], out, err), 2)
        self.assertIn('usage', err.getvalue())


class CoverageTests(Case):
    def statement(self, tree, unit):
        code, document, _, _ = tree.collect()
        self.assertEqual(code, 0)
        return next(item for item in document['coverage'] if item['unit'] == unit)

    def test_a_route_unit_passes_only_with_every_decision_of_its_gate_accepted(self):
        for unit, gate in (('dotnet10', 'dotnet_gate'), ('nodejs22', 'node_gate')):
            with self.subTest(unit=unit):
                self.assertEqual(self.statement(self.tree((unit,)), unit),
                                 {'unit': unit, 'required': True, 'gate': gate, 'result': 'PASSED',
                                  'members': sorted(MEMBERS[unit])})

    def test_a_decision_missing_unreadable_or_not_accepted_is_written_as_found(self):
        cases = {
            'missing': (lambda tree: (tree.root / 'reports/dotnet-source/decision.json').unlink(),
                        'dotnet-source/decision.json: MISSING', []),
            'unreadable': (lambda tree: tree.decision('dotnet-source', '{'),
                           'dotnet-source/decision.json: UNREADABLE', []),
            'rejected': (lambda tree: tree.decision('dotnet-source', {'result': 'REJECT', 'members': ['dotnet10', 'dotnet10-dev']}),
                         'dotnet-source/decision.json: REJECT', ['dotnet10', 'dotnet10-dev']),
            'no result': (lambda tree: tree.decision('dotnet-source', {'members': ['dotnet10']}),
                          'dotnet-source/decision.json: None', ['dotnet10']),
            'a list': (lambda tree: tree.decision('dotnet-source', '[]'), 'dotnet-source/decision.json: UNREADABLE', []),
        }
        for name, (change, result, members) in cases.items():
            with self.subTest(case=name):
                tree = self.tree(('dotnet10',))
                change(tree)
                self.assertEqual(self.statement(tree, 'dotnet10'),
                                 {'unit': 'dotnet10', 'required': True, 'gate': 'dotnet_gate', 'result': result,
                                  'members': members})

    def test_the_node_gate_needs_both_of_its_decisions(self):
        tree = self.tree(('nodejs22',))
        tree.decision('node-complement', {'result': 'INDETERMINATE', 'images': {'nodejs22': []}})
        self.assertEqual(self.statement(tree, 'nodejs22'),
                         {'unit': 'nodejs22', 'required': True, 'gate': 'node_gate',
                          'result': 'node-complement/decision.json: INDETERMINATE', 'members': ['nodejs22']})
        tree = self.tree(('nodejs22',))
        (tree.root / 'reports/node-source/decision.json').unlink()
        self.assertEqual(self.statement(tree, 'nodejs22')['result'], 'node-source/decision.json: MISSING')

    def test_no_reports_directory_leaves_a_route_unit_missing_and_a_wolfi_unit_as_it_was(self):
        tree = self.tree(('dotnet10', 'go1-26'))
        code, document, _, _ = tree.collect(reports=None)
        self.assertEqual(code, 0)
        self.assertEqual([item['result'] for item in document['coverage']], ['dotnet-source/decision.json: MISSING', None])

    def test_a_decision_that_is_a_link_is_not_read(self):
        tree = self.tree(('dotnet10',))
        target = tree.write('elsewhere.json', {'result': 'PASS_BUILD', 'members': ['dotnet10', 'dotnet10-dev']})
        path = tree.root / 'reports/dotnet-source/decision.json'
        path.unlink()
        path.symlink_to(target)
        self.assertEqual(self.statement(tree, 'dotnet10')['result'], 'dotnet-source/decision.json: MISSING')


class SmokeTests(Case):
    def summary(self, tree, unit='go1-26'):
        code, document, _, _ = tree.collect()
        self.assertEqual(code, 0)
        return next(item for item in document['smoke'] if item['unit'] == unit)

    def test_a_smoke_run_that_is_not_the_one_named_writes_no_document(self):
        cases = {'another workflow': dict(path=script.BUILD_WORKFLOW), 'another repository': dict(repository={'full_name': 'o/r'}),
                 'another branch': dict(head_branch='main'), 'another run': dict(id=999), 'another attempt': dict(run_attempt=2),
                 'in progress': dict(status='in_progress'), 'cancelled': dict(conclusion='cancelled')}
        for name, changes in cases.items():
            with self.subTest(case=name):
                tree = self.tree()
                tree.write('smoke/go1-26/run.json', run_object(script.SMOKE_WORKFLOW, '300', **changes))
                self.refused(tree, 'go1-26: the consumer smoke run')

    def test_a_summary_of_another_run_unit_or_record_writes_no_document(self):
        for changes in (dict(run='r301-a1'), dict(unit='python3-14'), dict(record='consumer-smoke-dev'),
                        dict(schema_version=2), dict(environment='HOM'), dict(platforms=['linux/amd64']),
                        dict(release=None)):
            with self.subTest(changes=changes):
                tree = self.tree()
                tree.smoke('go1-26', changes=changes)
                self.refused(tree, 'go1-26: the summary')

    def test_a_failed_summary_is_written_as_failed(self):
        tree = self.tree()
        tree.smoke('go1-26', result='FAILED', conclusion='failure',
                   platforms={'linux/amd64': 'PASSED', 'linux/arm64': 'FAILED'})
        found = self.summary(tree)
        self.assertEqual((found['result'], found['platforms']['linux/arm64']), ('FAILED', 'FAILED'))

    def test_a_run_and_a_summary_that_disagree_are_inconsistent(self):
        for result, conclusion in (('PASSED', 'failure'), ('FAILED', 'success')):
            with self.subTest(result=result):
                tree = self.tree()
                tree.smoke('go1-26', result=result, conclusion=conclusion)
                self.assertEqual(self.summary(tree)['result'],
                                 f'INCONSISTENT: the run is {conclusion} and the summary is {result}')

    def test_no_digest_is_taken_unless_every_platform_consumed_the_same_members_and_digests(self):
        def one_report_missing(tree):
            (tree.root / 'smoke/go1-26/platforms/arm64/consumer-smoke-arm64.json').unlink()

        def diverged(tree):
            tree.report('go1-26', 'linux/arm64', digests={'go1-26': digest(10), 'go1-26-dev': digest(99)})

        def twice(tree):
            tree.report('go1-26', 'linux/arm64', name='again')

        def other_run(tree):
            tree.report('go1-26', 'linux/arm64', run='r999-a1')

        def other_release(tree):
            tree.report('go1-26', 'linux/arm64', release='r7-a1')

        def member_missing(tree):
            for platform in PLATFORMS:
                tree.report('go1-26', platform, digests={'go1-26': digest(10)})

        def not_a_digest(tree):
            for platform in PLATFORMS:
                tree.report('go1-26', platform, digests={'go1-26': digest(10), 'go1-26-dev': 'latest'})

        def not_reports(tree):
            for platform in PLATFORMS:
                tree.report('go1-26', platform, record='something-else')

        for change in (one_report_missing, diverged, twice, other_run, other_release, member_missing, not_a_digest,
                       not_reports):
            with self.subTest(case=change.__name__):
                tree = self.tree()
                change(tree)
                self.assertEqual(self.summary(tree)['digests'], {})


class ContractTests(unittest.TestCase):
    """The table of route gates against the build workflow, and the document against the CLI reader."""

    WORKFLOW = (ROOT / '.github/workflows/build-scan-publish-dev.yml').read_text(encoding='utf-8')

    def test_every_gate_script_the_build_workflow_runs_is_in_the_table(self):
        run = set(re.findall(r'pipeline/scripts/([a-z0-9_]+_gate)\.py', self.WORKFLOW))
        self.assertTrue(run)
        self.assertEqual(run, {gate['gate'] for gate in script.COVERAGE_GATES})

    def test_the_decision_folders_of_the_table_are_the_reports_folders_of_the_workflow(self):
        for gate in script.COVERAGE_GATES:
            folders = set(re.findall(
                r'scripts/' + gate['gate'] + r'\.py" \w+ \\\n(?:.*\\\n)*?\s+--reports "\$GITHUB_WORKSPACE/pipeline/reports/([a-z-]+)"',
                self.WORKFLOW))
            with self.subTest(gate=gate['gate']):
                self.assertEqual(folders, {name.split('/')[0] for name, _ in gate['decisions']})
                self.assertTrue(all(name.endswith('/decision.json') for name, _ in gate['decisions']))

    @staticmethod
    def claimed(table=None, node_units=None):
        """(the members of the table, the members each gate script claims). The node gate claims the members of the Node
        units the canonical declaration puts on the route (node_gate.route_units, #31 gate cut), so a unit that switches
        (step 2) must enter the table; the dotnet gate claims its MEMBERS."""
        dotnet = (ROOT / 'pipeline/scripts/dotnet_gate.py').read_text(encoding='utf-8')
        listed = re.search(r"^MEMBERS = \{([^}]*)\}", dotnet, re.MULTILINE).group(1)
        spec = importlib.util.spec_from_file_location('node_gate_of_the_table', ROOT / 'pipeline/scripts/node_gate.py')
        node = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(node)
        catalog = [member for unit in node.UNIT_LINES for member in (unit, unit + '-dev')]
        units = node.route_units(catalog) if node_units is None else node_units
        found = {'dotnet_gate': set(re.findall(r"'([a-z0-9-]+)':", listed)),
                 'node_gate': {member for unit in units for member in (unit, unit + '-dev')}}
        rows = script.COVERAGE_GATES if table is None else table
        return {row['gate']: set(row['members']) for row in rows}, found

    def test_the_members_of_the_table_are_the_ones_the_gate_scripts_claim(self):
        table, found = self.claimed()
        self.assertEqual(found['node_gate'], {'nodejs22', 'nodejs22-dev'})      # today only nodejs22 is on the route
        self.assertEqual(table, found)

    def test_a_table_that_differs_from_what_the_gates_claim_in_any_direction_is_caught(self):
        node_row = next(row for row in script.COVERAGE_GATES if row['gate'] == 'node_gate')
        def table_with(members):
            return [dict(row, members=members) if row is node_row else row for row in script.COVERAGE_GATES]
        cases = {'a member more': (table_with(node_row['members'] + ('nodejs24',)), None),
                 'a member less': (table_with(node_row['members'][:1]), None),
                 'nodejs24 on the route, not in the table': (None, ['nodejs22', 'nodejs24'])}
        for name, (table, units) in cases.items():
            with self.subTest(name):
                claimed_table, found = self.claimed(table, units)
                self.assertNotEqual(claimed_table, found)

    def test_the_results_the_table_accepts_are_the_ones_the_gates_exit_zero_with(self):
        node = (ROOT / 'pipeline/scripts/node_gate.py').read_text(encoding='utf-8')
        dotnet = (ROOT / 'pipeline/scripts/dotnet_gate.py').read_text(encoding='utf-8')
        self.assertIn("return 0 if decision['result'] in ('PASS_BUILD', 'PASS') else 1", node)
        self.assertIn("return 0 if decision['result'] == 'PASS_BUILD' else 1", dotnet)
        accepted = {gate['gate']: {result for _, results in gate['decisions'] for result in results}
                    for gate in script.COVERAGE_GATES}
        self.assertEqual(accepted, {'node_gate': {'PASS_BUILD', 'PASS'}, 'dotnet_gate': {'PASS_BUILD'}})

    def test_the_scan_evidence_artifact_carries_the_reports_folder(self):
        self.assertRegex(self.WORKFLOW, r'name: scan-evidence-\$\{\{ github\.run_attempt \}\}\n\s+path: \|\n\s+pipeline/reports/\n')

    def test_the_cli_reader_accepts_the_document_and_reads_the_same_facts(self):
        from distroless_factory import cli
        with tempfile.TemporaryDirectory() as directory:
            tree = Tree(directory, ('dotnet10', 'go1-26'))
            code, document, _, _ = tree.collect()
            self.assertEqual(code, 0)
            evidence, parsed = cli._approval_evidence((tree.root / 'out/evidence.json').read_bytes())
        self.assertEqual(parsed, document)
        self.assertEqual((str(evidence.release_id), evidence.source_sha, evidence.source_run, evidence.source_attempt),
                         (RELEASE, SHA, '100', '1'))
        self.assertEqual([(str(item.unit), item.required, item.gate, item.result) for item in evidence.coverage],
                         [('dotnet10', True, 'dotnet_gate', 'PASSED'), ('go1-26', False, None, None)])
        self.assertEqual([(str(item.unit), item.result, dict(item.platforms)) for item in evidence.smoke],
                         [(unit, 'PASSED', {name: 'PASSED' for name in PLATFORMS}) for unit in ('dotnet10', 'go1-26')])

    def test_the_keys_of_the_document_are_the_ones_the_cli_requires(self):
        from distroless_factory import cli
        with tempfile.TemporaryDirectory() as directory:
            document = Tree(directory, ('dotnet10',)).collect()[1]
        self.assertEqual(set(document), cli._EVIDENCE_KEYS)
        self.assertEqual(set(document['coverage'][0]), cli._COVERAGE_KEYS)
        self.assertEqual(set(document['smoke'][0]), cli._SMOKE_KEYS)
        self.assertEqual((document['record'], document['schema_version']),
                         (cli.EVIDENCE_RECORD, cli.EVIDENCE_SCHEMA_VERSION))
        changed = copy.deepcopy(document)
        changed['smoke'][0]['extra'] = 1
        with self.assertRaises(ValueError):
            cli._approval_evidence(json.dumps(changed).encode())


if __name__ == '__main__':
    unittest.main()
