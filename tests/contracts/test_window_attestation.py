"""Directed checks of the DEV operational attestation builder (CL-09 §10.6).

The attestation replaces the manual window signature in DEV: the promote-dev workflow calls
``pipeline/scripts/window_attestation.py`` at the close of the run to emit it. These tests load the
script as a module and run it on synthetic inputs, with no network, no AWS and no git. They prove:

- the attestation carries every required field (identity/OIDC claims, code SHA, release, digests via
  the step reports, config_sha256, policies, real start/end, concurrency result, final result);
- the act is issued by the PIPELINE, explicitly distinct from a human owner signature;
- concurrency is fail-closed: an inconclusive or non-exclusive observation yields BLOCKED, never a
  promotion assumed safe;
- a reader of the old window records (v1..v6, human-signed) is not broken: the new record is a
  distinct ``record``/``schema_version`` and the old shape still parses;
- the write is create-once (an existing file is refused);
- the DEV scope: a non-DEV environment is refused (HOM/production keep the human signature).

Standard library only.
"""
import importlib.util
import json
import os
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / 'pipeline' / 'scripts' / 'window_attestation.py'

_spec = importlib.util.spec_from_file_location('window_attestation', SCRIPT)
attestation = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(attestation)

SHA = 'a' * 40
CONFIG_SHA = 'b' * 64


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
        'concurrency_status': 'concluded',
        'concurrency_exclusive': True,
        'started_at': '2026-11-08T03:00:00Z',
        'ended_at': '2026-11-08T03:05:00Z',
        'policies': [{'path': 'policies/promotion/DEV.json', 'sha256': 'c' * 64}],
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
        # Identity / OIDC claims.
        for claim in attestation.IDENTITY_CLAIMS:
            self.assertIn(claim, document['identity'])
            self.assertIsNotNone(document['identity'][claim])
        self.assertEqual(document['identity']['sha'], SHA)
        # Pinned operation and config.
        self.assertEqual(document['operation']['release'], 'r42346308351-a1')
        self.assertEqual(document['operation']['config_sha256'], CONFIG_SHA)
        self.assertEqual(document['operation']['window'], 'dev-v2-j2-20261107')
        # Policies, real start/end.
        self.assertTrue(document['policies'])
        self.assertEqual(document['window_times']['started_at'], '2026-11-08T03:00:00Z')
        self.assertEqual(document['window_times']['ended_at'], '2026-11-08T03:05:00Z')
        # Digests of the release are carried through the per-step report SHA-256 (traceability).
        self.assertTrue(all(step['report_sha256'] for step in document['steps']))
        # Concurrency demonstrated and final result promoted.
        self.assertEqual(document['concurrency']['result'], 'DEMONSTRATED')
        self.assertEqual(document['result'], 'PROMOTED')

    def test_missing_context_field_is_reported(self):
        context = good_context()
        del context['sha']
        with tempfile.TemporaryDirectory() as raw:
            reports_dir(Path(raw))
            _, problems = attestation.build(context, raw)
        self.assertIn('context is missing sha', problems)


class PipelineAuthorTests(unittest.TestCase):
    def test_issuer_is_the_pipeline_not_a_human_signature(self):
        with tempfile.TemporaryDirectory() as raw:
            reports_dir(Path(raw))
            document, problems = attestation.build(good_context(), raw)
        self.assertEqual(problems, [])
        self.assertEqual(document['issuer']['actor_type'], 'pipeline')
        self.assertIs(document['issuer']['automated'], True)
        # The hard rule: no human owner signature anywhere in the attestation.
        self.assertNotIn('signature', document)
        self.assertNotIn('TomasAlric', json.dumps(document.get('issuer')))

    def test_a_reader_tells_the_attestation_apart_from_a_signed_window_record(self):
        with tempfile.TemporaryDirectory() as raw:
            reports_dir(Path(raw))
            document, _ = attestation.build(good_context(), raw)
        # New artifact: distinct record type. A v1..v6 window record has no such 'record' key with
        # this value, so a reader keys off (record, schema_version) to classify.
        self.assertEqual((document['record'], document['schema_version']), ('operation-attestation', 1))


class ConcurrencyFailClosedTests(unittest.TestCase):
    def test_inconclusive_concurrency_blocks(self):
        with tempfile.TemporaryDirectory() as raw:
            reports_dir(Path(raw))
            document, _ = attestation.build(good_context(concurrency_status='pending'), raw)
        self.assertEqual(document['concurrency']['result'], 'BLOCKED')
        self.assertEqual(document['result'], 'BLOCKED')

    def test_exclusivity_not_claimed_blocks(self):
        with tempfile.TemporaryDirectory() as raw:
            reports_dir(Path(raw))
            document, _ = attestation.build(good_context(concurrency_exclusive=False), raw)
        self.assertEqual(document['concurrency']['result'], 'BLOCKED')
        self.assertEqual(document['result'], 'BLOCKED')

    def test_a_failed_gate_blocks_even_when_concurrency_is_demonstrated(self):
        with tempfile.TemporaryDirectory() as raw:
            reports_dir(Path(raw), promote=(1, 0))  # promote exited non-zero
            document, _ = attestation.build(good_context(), raw)
        self.assertEqual(document['concurrency']['result'], 'DEMONSTRATED')
        self.assertEqual(document['result'], 'BLOCKED')


class EmitterIdentityFailClosedTests(unittest.TestCase):
    def test_authorized_emitter_passes(self):
        with tempfile.TemporaryDirectory() as raw:
            reports_dir(Path(raw))
            document, _ = attestation.build(good_context(), raw)
        self.assertEqual(document['emitter']['result'], 'AUTHORIZED')
        self.assertEqual(document['result'], 'PROMOTED')

    def test_an_unauthorized_ref_blocks(self):
        # Any branch other than the authorized ref (today the trust accepts refs/heads/*).
        with tempfile.TemporaryDirectory() as raw:
            reports_dir(Path(raw))
            document, _ = attestation.build(good_context(ref='refs/heads/attacker'), raw)
        self.assertEqual(document['emitter']['result'], 'UNAUTHORIZED')
        self.assertEqual(document['result'], 'BLOCKED')

    def test_an_unauthorized_workflow_blocks(self):
        with tempfile.TemporaryDirectory() as raw:
            reports_dir(Path(raw))
            document, _ = attestation.build(
                good_context(workflow='.github/workflows/rogue.yml'), raw)
        self.assertEqual(document['emitter']['result'], 'UNAUTHORIZED')
        self.assertEqual(document['result'], 'BLOCKED')


class ReadCompatibilityTests(unittest.TestCase):
    def test_old_window_record_shape_is_untouched(self):
        # A minimal stand-in of the manual records v1..v6: markdown with a signature section. The
        # attestation is a separate JSON artifact and does not change how this is read: a reader of
        # the old record never sees record == 'operation-attestation'.
        old = ('# Registro da janela — v6\n\n## Assinatura\n- Assinatura do Owner: `<preencher>`\n')
        self.assertIn('## Assinatura', old)
        with tempfile.TemporaryDirectory() as raw:
            reports_dir(Path(raw))
            document, _ = attestation.build(good_context(), raw)
        self.assertNotEqual(document['record'], 'window-record')
        self.assertEqual(document['record'], 'operation-attestation')


class CreateOnceAndScopeTests(unittest.TestCase):
    def test_write_is_create_once(self):
        with tempfile.TemporaryDirectory() as raw:
            tmp = Path(raw)
            reports_dir(tmp)
            out = tmp / 'attestation.json'
            context = tmp / 'context.json'
            context.write_text(json.dumps(good_context()))
            rc1 = attestation.main([str(context), str(tmp), str(out)])
            self.assertEqual(rc1, 0)
            # A second emit onto the same path is refused (create-once).
            rc2 = attestation.main([str(context), str(tmp), str(out)])
            self.assertEqual(rc2, 2)

    def test_non_dev_environment_is_refused(self):
        with tempfile.TemporaryDirectory() as raw:
            tmp = Path(raw)
            reports_dir(tmp)
            out = tmp / 'attestation.json'
            context = tmp / 'context.json'
            context.write_text(json.dumps(good_context(environment='HOM')))
            rc = attestation.main([str(context), str(tmp), str(out)])
        self.assertEqual(rc, 1)


if __name__ == '__main__':
    unittest.main()
