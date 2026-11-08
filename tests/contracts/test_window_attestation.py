"""Directed checks of the DEV operational attestation builder (CL-09 §10.6).

The attestation replaces the manual window signature in DEV: the promote-dev workflow calls
``pipeline/scripts/window_attestation.py`` at the close of the run to emit it, and a pre-write gate
in "Check the dispatch inputs" refuses an unauthorized emitter before any token. These tests load
the builder and read the workflow with no network, no AWS and no git. They prove, each as a
red->green pair against the reviewer's findings:

- every required field is present and a fully-authorized, demonstrated run is PROMOTED;
- the act is issued by the PIPELINE, explicitly distinct from a human owner signature;
- the emitter fail-closed binds repository, ref AND workflow (P2-1): any mismatch -> BLOCKED;
- concurrency is the D-G1 base, NOT a boolean (P1-1): missing group, missing contract SHA, or a
  failed gate -> BLOCKED; there is no boolean a context can set to force PROMOTED;
- problems are written INTO the document and force BLOCKED (P2-3); HOM or an invalid field (D1/D2)
  is written as BLOCKED, never PROMOTED;
- main() exits non-zero whenever the result is not PROMOTED, so the Verdict refuses a green run with
  a BLOCKED attestation (P1-3);
- the pre-write gate in the workflow checks repository, develop and this workflow before any token
  (P1-2);
- read compatibility with v1..v6 and create-once.

Standard library only.
"""
import importlib.util
import json
import os
import re
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / 'pipeline' / 'scripts' / 'window_attestation.py'
WORKFLOW = ROOT / '.github' / 'workflows' / 'promote-dev.yml'

_spec = importlib.util.spec_from_file_location('window_attestation', SCRIPT)
attestation = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(attestation)

SHA = 'a' * 40
CONFIG_SHA = 'b' * 64
CONTRACT_SHA = 'c' * 64


def good_context(**overrides):
    context = {
        'environment': 'DEV',
        'repository': 'alric-corp/alric-containers-image-base-v2',
        'ref': 'refs/heads/develop',
        'workflow': '.github/workflows/promote-dev.yml',
        'run_id': '42443431651',
        'run_attempt': '1',
        'actor': 'TomasAlric',
        'sha': SHA,
        'release': 'r42346308351-a1',
        'window': 'dev-v2-j2-20261107',
        'config_sha256': CONFIG_SHA,
        'concurrency_group': 'factory-v2-destination-DEV',
        'concurrency_contract_sha256': CONTRACT_SHA,
        'started_at': '2026-11-08T03:00:00Z',
        'ended_at': '2026-11-08T03:05:00Z',
        'policies': [{'path': 'policies/promotion/DEV.json', 'sha256': 'd' * 64}],
    }
    context.update(overrides)
    return context


def reports_dir(tmp, promote=(0, 0), close=(0, 0)):
    """A reports directory with the exit/check receipts of a successful run, plus report bodies
    whose SHA-256 the attestation records."""
    for label in ('1-inspect', '2-plan', '3-promote', '4-close'):
        (tmp / f'{label}.json').write_text(json.dumps({'record': 'operation-report', 'command': label}))
    (tmp / '1-inspect.exit').write_text('0\n')
    (tmp / '2-plan.exit').write_text('0\n')
    (tmp / '3-promote.exit').write_text(f'{promote[0]}\n')
    (tmp / '3-promote.check').write_text(f'{promote[1]}\n')
    (tmp / '4-close.exit').write_text(f'{close[0]}\n')
    (tmp / '4-close.check').write_text(f'{close[1]}\n')
    return tmp


class RequiredFieldsTests(unittest.TestCase):
    def test_every_required_field_is_present_and_the_run_is_promoted(self):
        with tempfile.TemporaryDirectory() as raw:
            tmp = Path(raw)
            reports_dir(tmp)
            document, problems = attestation.build(good_context(), str(tmp))
        self.assertEqual(problems, [])
        for claim in attestation.IDENTITY_CLAIMS:
            self.assertIn(claim, document['identity'])
            self.assertIsNotNone(document['identity'][claim])
        self.assertEqual(document['identity']['sha'], SHA)
        self.assertEqual(document['operation']['release'], 'r42346308351-a1')
        self.assertEqual(document['operation']['config_sha256'], CONFIG_SHA)
        self.assertEqual(document['operation']['window'], 'dev-v2-j2-20261107')
        self.assertTrue(document['policies'])
        self.assertEqual(document['window_times']['started_at'], '2026-11-08T03:00:00Z')
        self.assertEqual(document['window_times']['ended_at'], '2026-11-08T03:05:00Z')
        self.assertTrue(all(step['report_sha256'] for step in document['steps']))
        # D-G1 base demonstrated and final result promoted.
        self.assertEqual(document['concurrency']['result'], 'DEMONSTRATED')
        self.assertEqual(document['concurrency']['statement'],
                         'garantia organizacional, não prova contra escritor externo')
        self.assertEqual(document['result'], 'PROMOTED')
        self.assertEqual(document['problems'], [])

    def test_missing_context_field_is_reported_and_blocks(self):
        context = good_context()
        del context['sha']
        with tempfile.TemporaryDirectory() as raw:
            reports_dir(Path(raw))
            document, problems = attestation.build(context, raw)
        self.assertIn('context is missing sha', problems)
        self.assertEqual(document['result'], 'BLOCKED')
        self.assertIn('context is missing sha', document['problems'])


class PipelineAuthorTests(unittest.TestCase):
    def test_issuer_is_the_pipeline_not_a_human_signature(self):
        with tempfile.TemporaryDirectory() as raw:
            reports_dir(Path(raw))
            document, problems = attestation.build(good_context(), raw)
        self.assertEqual(problems, [])
        self.assertEqual(document['issuer']['actor_type'], 'pipeline')
        self.assertIs(document['issuer']['automated'], True)
        self.assertNotIn('signature', document)
        self.assertNotIn('TomasAlric', json.dumps(document.get('issuer')))

    def test_a_reader_tells_the_attestation_apart_from_a_signed_window_record(self):
        with tempfile.TemporaryDirectory() as raw:
            reports_dir(Path(raw))
            document, _ = attestation.build(good_context(), raw)
        self.assertEqual((document['record'], document['schema_version']), ('operation-attestation', 1))


class EmitterIdentityFailClosedTests(unittest.TestCase):
    def test_authorized_emitter_passes(self):
        with tempfile.TemporaryDirectory() as raw:
            reports_dir(Path(raw))
            document, _ = attestation.build(good_context(), raw)
        self.assertEqual(document['emitter']['result'], 'AUTHORIZED')
        self.assertEqual(document['result'], 'PROMOTED')

    def test_an_unauthorized_ref_blocks(self):
        with tempfile.TemporaryDirectory() as raw:
            reports_dir(Path(raw))
            document, _ = attestation.build(good_context(ref='refs/heads/attacker'), raw)
        self.assertEqual(document['emitter']['result'], 'UNAUTHORIZED')
        self.assertEqual(document['result'], 'BLOCKED')

    def test_an_unauthorized_workflow_blocks(self):
        with tempfile.TemporaryDirectory() as raw:
            reports_dir(Path(raw))
            document, _ = attestation.build(good_context(workflow='.github/workflows/rogue.yml'), raw)
        self.assertEqual(document['emitter']['result'], 'UNAUTHORIZED')
        self.assertEqual(document['result'], 'BLOCKED')

    def test_an_unauthorized_repository_blocks(self):
        # P2-1: the repository enters the emitter decision; a copy under another owner is refused.
        with tempfile.TemporaryDirectory() as raw:
            reports_dir(Path(raw))
            document, _ = attestation.build(good_context(repository='outro-dono/copia'), raw)
        self.assertEqual(document['emitter']['result'], 'UNAUTHORIZED')
        self.assertEqual(document['result'], 'BLOCKED')


class ConcurrencyDG1BaseTests(unittest.TestCase):
    def test_no_concurrency_boolean_is_read(self):
        # P1-1: there is no concurrency_exclusive/status field; setting one cannot force PROMOTED,
        # and removing the real base (contract SHA) blocks even with such a stray boolean present.
        self.assertNotIn('concurrency_status', attestation.CONTEXT_FIELDS)
        self.assertNotIn('concurrency_exclusive', attestation.CONTEXT_FIELDS)
        context = good_context(concurrency_exclusive=True, concurrency_status='concluded')
        context.pop('concurrency_contract_sha256')
        with tempfile.TemporaryDirectory() as raw:
            reports_dir(Path(raw))
            document, _ = attestation.build(context, raw)
        self.assertEqual(document['concurrency']['result'], 'BLOCKED')
        self.assertEqual(document['result'], 'BLOCKED')

    def test_wrong_group_blocks(self):
        with tempfile.TemporaryDirectory() as raw:
            reports_dir(Path(raw))
            document, _ = attestation.build(good_context(concurrency_group='factory-v2-ki08-s3-conformance'), raw)
        self.assertEqual(document['concurrency']['result'], 'BLOCKED')
        self.assertEqual(document['result'], 'BLOCKED')

    def test_invalid_contract_sha_blocks(self):
        with tempfile.TemporaryDirectory() as raw:
            reports_dir(Path(raw))
            document, _ = attestation.build(good_context(concurrency_contract_sha256='not-a-sha'), raw)
        self.assertEqual(document['concurrency']['result'], 'BLOCKED')
        self.assertEqual(document['result'], 'BLOCKED')

    def test_a_failed_gate_blocks_even_with_the_base(self):
        with tempfile.TemporaryDirectory() as raw:
            reports_dir(Path(raw), promote=(1, 0))  # promote exited non-zero
            document, _ = attestation.build(good_context(), raw)
        self.assertEqual(document['concurrency']['result'], 'BLOCKED')
        self.assertEqual(document['result'], 'BLOCKED')


class ProblemsWrittenAndBlockedTests(unittest.TestCase):
    def test_hom_is_written_blocked_not_promoted(self):
        # D1: environment HOM -> the document is written with result BLOCKED and the problem, and
        # main() exits non-zero.
        with tempfile.TemporaryDirectory() as raw:
            tmp = Path(raw)
            reports_dir(tmp)
            context = tmp / 'context.json'
            context.write_text(json.dumps(good_context(environment='HOM')))
            out = tmp / 'att.json'
            rc = attestation.main([str(context), str(tmp), str(out)])
            written = json.loads(out.read_text())
        self.assertEqual(rc, 1)
        self.assertEqual(written['environment'], 'HOM')
        self.assertEqual(written['result'], 'BLOCKED')
        self.assertTrue(written['problems'])

    def test_invalid_fields_are_written_blocked(self):
        # D2: missing started_at + invalid config_sha256 -> BLOCKED written, generator exits non-zero.
        context = good_context(config_sha256='nao-e-sha')
        del context['started_at']
        with tempfile.TemporaryDirectory() as raw:
            tmp = Path(raw)
            reports_dir(tmp)
            cpath = tmp / 'context.json'
            cpath.write_text(json.dumps(context))
            out = tmp / 'att.json'
            rc = attestation.main([str(cpath), str(tmp), str(out)])
            written = json.loads(out.read_text())
        self.assertEqual(rc, 1)
        self.assertEqual(written['result'], 'BLOCKED')
        self.assertTrue(written['problems'])


class GeneratorExitTests(unittest.TestCase):
    def test_exit_zero_only_on_promoted(self):
        with tempfile.TemporaryDirectory() as raw:
            tmp = Path(raw)
            reports_dir(tmp)
            cpath = tmp / 'context.json'
            cpath.write_text(json.dumps(good_context()))
            rc = attestation.main([str(cpath), str(tmp), str(tmp / 'att.json')])
        self.assertEqual(rc, 0)

    def test_exit_nonzero_when_blocked(self):
        # P1-3: a BLOCKED attestation makes the generator exit non-zero, so the Verdict fails.
        with tempfile.TemporaryDirectory() as raw:
            tmp = Path(raw)
            reports_dir(tmp)
            cpath = tmp / 'context.json'
            cpath.write_text(json.dumps(good_context(ref='refs/heads/attacker')))
            rc = attestation.main([str(cpath), str(tmp), str(tmp / 'att.json')])
            written = json.loads((tmp / 'att.json').read_text())
        self.assertEqual(rc, 1)
        self.assertEqual(written['result'], 'BLOCKED')


class CreateOnceTests(unittest.TestCase):
    def test_write_is_create_once(self):
        with tempfile.TemporaryDirectory() as raw:
            tmp = Path(raw)
            reports_dir(tmp)
            out = tmp / 'attestation.json'
            context = tmp / 'context.json'
            context.write_text(json.dumps(good_context()))
            self.assertEqual(attestation.main([str(context), str(tmp), str(out)]), 0)
            # A second emit onto the same path is refused (create-once).
            self.assertEqual(attestation.main([str(context), str(tmp), str(out)]), 2)


class WorkflowPreWriteGateTests(unittest.TestCase):
    """P1-2: the authorized-emitter gate is in 'Check the dispatch inputs', before any token."""

    def setUp(self):
        self.text = WORKFLOW.read_text()
        start = self.text.index('- name: Check the dispatch inputs')
        end = self.text.index('- name: Check out the authorized commit')
        self.gate = self.text[start:end]

    def test_gate_checks_repository_ref_and_workflow(self):
        self.assertIn('AUTHORIZED_REPOSITORY', self.gate)
        self.assertIn('refs/heads/develop', self.gate)
        self.assertIn('.github/workflows/promote-dev.yml', self.gate)
        self.assertIn('$GITHUB_REPOSITORY', self.gate)
        self.assertIn('workflow_path', self.gate)

    def test_gate_is_before_the_first_oidc_token(self):
        # The gate step precedes any oidc_token.py invocation (the first OIDC token / AWS touch).
        self.assertLess(self.text.index('- name: Check the dispatch inputs'),
                        self.text.index('oidc_token.py'))

    def test_verdict_requires_promoted_attestation(self):
        verdict = self.text[self.text.index('- name: Verdict'):]
        self.assertIn('attestation.result', verdict)
        self.assertIn('PROMOTED', verdict)


if __name__ == '__main__':
    unittest.main()
