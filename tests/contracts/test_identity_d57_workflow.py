"""Contract of the read-only D57 dispatcher and its hosted receipt summary."""
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from textwrap import dedent
import unittest


ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / '.github/workflows/hom-d57-readback.yml'
READER = 'pipeline/scripts/identity_d57_receipt.py'
PIN = 'pipeline/identity/d57-readback.json'
DEVELOP = 'refs/remotes/origin/develop'
CHECKOUT = 'actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1'
SETUP_PYTHON = 'actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0'


class WorkflowContractTests(unittest.TestCase):
    def setUp(self):
        self.workflow = WORKFLOW.read_text(encoding='utf-8')

    def test_only_manual_dispatch_on_the_official_protected_develop(self):
        self.assertRegex(self.workflow, r'(?m)^on:\n  workflow_dispatch: null\n\npermissions:\n')
        self.assertEqual(re.findall(r'(?m)^  ([a-z0-9_-]+):\s*$', self.workflow.split('jobs:\n', 1)[1]),
                         ['readback'])
        self.assertEqual(re.findall(r'(?m)^    if: (.+)$', self.workflow), [
            "${{ github.repository == 'alric-corp/alric-containers-image-base-v2' && "
            "github.ref == 'refs/heads/develop' && github.ref_protected }}",
        ])

    def test_only_contents_and_issues_read_then_the_runner_token(self):
        self.assertRegex(self.workflow, r'(?m)^permissions:\n  contents: read\n\njobs:\n')
        self.assertEqual(re.findall(r'(?m)^\s+permissions:\n((?:      [\w-]+: [\w-]+\n)+)', self.workflow),
                         ['      contents: read\n      issues: read\n'])
        self.assertNotRegex(self.workflow, r'(?m)^\s*(?:environment|token|id-token):')
        self.assertNotIn('secrets.', self.workflow)
        self.assertEqual(re.findall(r'(?m)^          GITHUB_TOKEN: (.+)$', self.workflow), ['${{ github.token }}'])
        self.assertEqual(self.workflow.count('GITHUB_TOKEN:'), 1)

    def test_actions_are_pinned_and_checkout_preserves_no_credentials(self):
        self.assertEqual(re.findall(r'(?m)^\s+uses: (\S+)', self.workflow), [CHECKOUT, SETUP_PYTHON])
        self.assertIn('          ref: refs/heads/develop\n          persist-credentials: false\n', self.workflow)
        self.assertIn('          D57_PYTHON: ${{ steps.setup-python.outputs.python-path }}\n', self.workflow)
        self.assertEqual(self.workflow.count('        run: |\n'), 1)


class ReadbackStepTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        directory = Path(temporary.name)
        self.repository = directory / 'base'
        self.repository.mkdir()
        for path in (READER, PIN):
            (self.repository / path).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / READER, self.repository / READER)
        (self.repository / PIN).write_text('{"authorization":null}\n', encoding='utf-8')
        self.shell = dedent(WORKFLOW.read_text(encoding='utf-8').split('        run: |\n', 1)[1])
        self.git_env = {
            'PATH': os.environ['PATH'],
            'GIT_CONFIG_NOSYSTEM': '1',
            'GIT_CONFIG_GLOBAL': os.devnull,
        }
        self.git('init', '-q')
        self.git('add', READER, PIN)
        self.git('commit', '-qm', 'Protected base fixture')
        self.base = self.git('rev-parse', 'HEAD')
        self.git('update-ref', DEVELOP, self.base)
        self.summary = directory / 'summary.md'
        self.arguments = directory / 'reader-arguments.txt'
        self.branch_queries = directory / 'branch-queries.txt'
        binary_dir = directory / 'bin'
        binary_dir.mkdir()
        self.stub = binary_dir / 'reader'
        self.stub.write_text('#!/bin/bash\nprintf "%s\\n" "$@" > "$PROBE_ARGS"\n'
                             'printf "%s" "$PROBE_RESULT"\nexit "$PROBE_STATUS"\n', encoding='utf-8')
        self.stub.chmod(0o700)
        gh = binary_dir / 'gh'
        gh.write_text(dedent("""\
            #!/bin/bash
            set -eu
            if [[ -e "$PROBE_QUERIES" ]]; then
              sha="$PROBE_AFTER"
            else
              sha="$PROBE_BEFORE"
            fi
            echo "$*" >> "$PROBE_QUERIES"
            [[ -n "$sha" ]] || exit 1
            printf "%s\\n" "$sha"
            """), encoding='utf-8')
        gh.chmod(0o700)
        self.step_path = os.pathsep.join((str(binary_dir), self.git_env['PATH']))

    def git(self, *args):
        return subprocess.check_output(
            ['git', '-c', 'user.name=D57 test', '-c', 'user.email=d57@example.invalid', *args],
            cwd=self.repository, env=self.git_env, text=True, stderr=subprocess.PIPE,
        ).strip()

    def execute(self, expected_code, report, *, sha=None, reader=None, reader_status=None,
                before=None, after=None):
        variables = {
            **self.git_env,
            'PATH': self.step_path,
            'GITHUB_SHA': self.base if sha is None else sha,
            'GITHUB_WORKSPACE': str(self.repository),
            'GITHUB_RUN_ID': '12001',
            'GITHUB_RUN_ATTEMPT': '3',
            'GITHUB_STEP_SUMMARY': str(self.summary),
            'D57_PYTHON': str(reader or self.stub),
            'PROBE_ARGS': str(self.arguments),
            'PROBE_RESULT': json.dumps(report) if report is not None else '',
            'PROBE_STATUS': str(expected_code if reader_status is None else reader_status),
            'PROBE_QUERIES': str(self.branch_queries),
            'PROBE_BEFORE': self.base if before is None else before,
            'PROBE_AFTER': self.base if after is None else after,
        }
        result = subprocess.run(['bash', '-c', self.shell], cwd=self.repository, env=variables,
                                capture_output=True, text=True, check=False)
        self.assertEqual(result.returncode, expected_code, result.stderr)
        summary = self.summary.read_text(encoding='utf-8')
        self.assertEqual(result.stdout, summary)
        self.assertIn('Run 12001, tentativa 3', summary)
        self.assertIn(f'Base {variables["GITHUB_SHA"]}', summary)
        return json.loads(summary.split('~~~json\n', 1)[1].split('\n~~~', 1)[0])

    def test_pass_preserves_the_reader_binding_and_attempt(self):
        proof = {'result': 'PASS', 'base_sha': self.base, 'read_back': {'issue_comment': 1000000}}
        self.assertEqual(self.execute(0, proof), proof)
        self.assertEqual(self.arguments.read_text(encoding='utf-8').splitlines(), [
            '-I', '-B', str(self.repository / READER), '--base-sha', self.base,
        ])
        query = ('api --hostname github.com --method GET '
                 'repos/alric-corp/alric-containers-image-base-v2/branches/develop '
                 '--jq select(.name == "develop" and .protected == true) | .commit.sha')
        self.assertEqual(self.branch_queries.read_text(encoding='utf-8').splitlines(), [query, query])

    def test_wrong_dispatch_sha_holds_without_invoking_the_reader(self):
        self.assertEqual(self.execute(1, None, sha='1' * 40), {
            'result': 'HOLD', 'reason': 'DISPATCH_BASE_MISMATCH',
        })
        self.assertFalse(self.arguments.exists())

    def test_advanced_develop_holds_without_invoking_the_reader(self):
        advanced = self.git('commit-tree', 'HEAD^{tree}', '-p', 'HEAD', '-m', 'Advance develop')
        self.git('update-ref', DEVELOP, advanced)
        self.assertEqual(self.execute(1, None), {'result': 'HOLD', 'reason': 'DISPATCH_BASE_MISMATCH'})
        self.assertFalse(self.arguments.exists())

    def test_empty_pin_runs_the_integrated_reader_and_remains_hold(self):
        self.assertEqual(self.execute(1, None, reader=sys.executable), {
            'result': 'HOLD', 'reason': 'NO_D57_AUTHORIZATION',
        })

    def test_live_develop_advanced_after_checkout_holds_before_the_reader(self):
        self.assertEqual(self.execute(1, None, before='1' * 40), {
            'result': 'HOLD', 'reason': 'DISPATCH_BASE_MISMATCH',
        })
        self.assertFalse(self.arguments.exists())

    def test_unavailable_branch_check_holds_before_the_reader(self):
        self.assertEqual(self.execute(1, None, before=''), {
            'result': 'HOLD', 'reason': 'DISPATCH_BASE_MISMATCH',
        })
        self.assertFalse(self.arguments.exists())

    def test_develop_moving_during_readback_overrides_reader_pass(self):
        report = {'result': 'PASS', 'base_sha': self.base}
        self.assertEqual(self.execute(1, report, reader_status=0, after='1' * 40), {
            'result': 'HOLD', 'reason': 'DEVELOP_CHANGED_DURING_READBACK',
        })
        self.assertTrue(self.arguments.exists())

    def test_unavailable_receipt_keeps_the_reader_failure(self):
        hold = {'result': 'HOLD', 'reason': 'COMMENT_UNAVAILABLE'}
        self.assertEqual(self.execute(1, hold), hold)

    def test_reader_with_no_output_holds(self):
        self.assertEqual(self.execute(1, None, reader_status=0), {'result': 'HOLD', 'reason': 'READER_NO_RESULT'})


if __name__ == '__main__':
    unittest.main()
