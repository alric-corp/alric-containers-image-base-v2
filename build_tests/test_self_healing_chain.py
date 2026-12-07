"""The protected read-only consumer from detector and D36 ZIPs through the D19 handoff."""

import base64
from datetime import timedelta
import io
import json
from pathlib import Path
import unittest
from unittest import mock
import zipfile

from build_tests import test_mechanical_update_eligibility as d19
from build_tests import test_self_healing_route_inputs as fixtures


AGORA, NOW, RUN, UNIT, REVISION = (
    fixtures.AGORA, fixtures.NOW, fixtures.RUN, fixtures.UNIT, fixtures.REVISION
)
link, rd = fixtures.link, fixtures.rd
publication = link._sibling('resumo_diario_publicacao', 'resumo_diario_publicacao.py')
detector = link._detector()
DETECTION_RUN, DETECTION_ATTEMPT = 1234, 2
REPOSITORY_ID = 5678
REPO = {'full_name': detector.REPOSITORY, 'id': REPOSITORY_ID}
DETECTION_NAME = f'{publication.DETECTION_ARTIFACT}{DETECTION_RUN}-a{DETECTION_ATTEMPT}'


def run_row(run, attempt, workflow, event, begin, end):
    return {'id': run, 'run_attempt': attempt, 'path': f'.github/workflows/{workflow}',
            'head_sha': REVISION, 'head_branch': 'develop', 'event': event, 'status': 'completed',
            'conclusion': 'success', 'repository': REPO, 'head_repository': REPO,
            'run_started_at': detector.stamp(begin), 'updated_at': detector.stamp(end)}


def fake_archive(members):
    output = io.BytesIO()
    with zipfile.ZipFile(output, 'w') as archive:
        for name, content in members.items():
            archive.writestr(name, content)
    return output.getvalue()


def artifact_of(run, name, identifier, raw):
    return {'id': identifier, 'name': name, 'expired': False,
            'size_in_bytes': len(raw), 'digest': 'sha256:' + fixtures.sha(raw),
            'created_at': run['updated_at'],
            'workflow_run': {'id': run['id'], 'head_branch': run['head_branch'], 'head_sha': run['head_sha'],
                             'repository_id': REPOSITORY_ID, 'head_repository_id': REPOSITORY_ID}}


class HostedChainTests(fixtures.Link):
    def setUp(self):
        super().setUp()
        fixtures.fx.write(self.root, {'pipeline/route-origins.json':
                                      '{"schema_version":1,"units":{"nodejs22":{"origin":"rota-alternativa",'
                                      '"packages":["image-base-nodejs-22"]}}}'})
        self.build()
        self.det_run = run_row(DETECTION_RUN, DETECTION_ATTEMPT, publication.DETECTION_WORKFLOW,
                               'workflow_dispatch', AGORA - timedelta(minutes=1), AGORA + timedelta(minutes=1))
        self.d36_run = run_row(RUN['id'], RUN['attempt'], 'ci.yml', 'push',
                               RUN['completed_at'] - timedelta(minutes=1), RUN['completed_at'])
        self.github = mock.Mock(spec=['json', 'pages', 'download', 'transport'])
        self.github.json.side_effect = self.api
        self.github.pages.return_value = []
        self.github.download.side_effect = self.download_pinned
        self.archives = {}
        self.rows = {}
        self.github_evidence = detector.GitHubEvidence(
            detector.ProducerIdentity(detector.REPOSITORY, REPOSITORY_ID, 123), 'test')
        self.github_evidence.listing = mock.Mock(spec=['get'])
        self.github_evidence.listing.get.side_effect = self.listing
        self.github_evidence.download = mock.Mock(side_effect=lambda key, size: self.archives[key])
        self.stage_d36()

    def api(self, method, path, query=None, **options):
        self.assertEqual(method, 'GET')
        if path == '':
            return dict(REPO, owner={'id': 123})
        if path == '/git/ref/heads/develop':
            return {'ref': 'refs/heads/develop', 'object': {'sha': REVISION}}
        if path == '/actions/workflows/ci.yml/runs':
            self.assertEqual(query, {'head_sha': REVISION, 'branch': 'develop', 'event': 'push', 'per_page': 2})
            return {'total_count': 1, 'workflow_runs': [self.d36_run]}
        if path == '/contents/pipeline/route-origins.json':
            self.assertEqual(query, {'ref': REVISION})
            raw = (self.root / 'pipeline/route-origins.json').read_bytes()
            return {'path': 'pipeline/route-origins.json', 'type': 'file', 'encoding': 'base64',
                    'content': base64.encodebytes(raw).decode(), 'size': len(raw)}
        for row in (self.det_run, self.d36_run):
            if path in (f'/actions/runs/{row["id"]}', f'/actions/runs/{row["id"]}/attempts/{row["run_attempt"]}'):
                return row
            if path == f'/actions/runs/{row["id"]}/artifacts':
                return self.listing(f'{detector.REPO_API}/runs/{row["id"]}/artifacts', query)[1]
        self.fail(path)

    def download_pinned(self, path):
        self.assertEqual(path, '/actions/artifacts/1000/zip')
        return self.archives[1000]

    def listing(self, path, query):
        for run, rows in self.rows.items():
            if path == f'{detector.REPO_API}/runs/{run}/artifacts':
                self.assertEqual(query, {'per_page': 100})
                return 200, {'total_count': len(rows), 'artifacts': rows}
        self.fail(path)

    def upload(self, run, name, members, identifier):
        raw = fake_archive(members)
        meta = artifact_of(run, name, identifier, raw)
        rows = self.rows.setdefault(run['id'], [])
        rows[:] = [row for row in rows if row['id'] != identifier] + [meta]
        self.archives[identifier] = raw
        return meta

    def stage_d36(self):
        for identifier, (name, members) in enumerate(link._artifact_members(UNIT, RUN).items(), start=2000):
            self.upload(self.d36_run, name, {member: (self.evidence / name / member).read_bytes()
                                            for member in members}, identifier)

    def document(self, unit, *, observed=AGORA - timedelta(hours=1)):
        document = fixtures.report_of(unit)
        read = {'observada_em': detector.stamp(observed), 'membro': 'independent-read.json', 'sha': REVISION,
                'zip': {'id': 401, 'digest': 'sha256:' + 'a' * 64}, 'sha256': '1' * 64}
        promotion = {'operacao': 'op-promote-r20-a1', 'membro': '3-promote.json', 'sha': REVISION,
                     'zip': {'id': 402, 'digest': 'sha256:' + 'b' * 64}, 'sha256': '2' * 64}
        document['disponibilidade'] = {
            'estado': 'PARCIAL', 'run': str(DETECTION_RUN), 'tentativa': str(DETECTION_ATTEMPT),
            'source_sha': REVISION, 'monitor': 'INDISPONIVEL', 'unidades': {},
            'evidencias': [{'unidade': unit['unidade'], 'release': unit['release'],
                            'leitura': read, 'promocao': promotion,
                            'registro_da_release_sha256': '3' * 64}],
        }
        return document

    def pin_detection(self, document=None, raw=None):
        if document is not None or raw is not None:
            meta = self.upload(self.det_run, DETECTION_NAME,
                               {publication.DETECTION_MEMBER: raw if raw is not None else fixtures.raw_of(document)},
                               1000)
            self.pin = meta['digest']

    def plan(self, document=None, *, digest=None, raw=None):
        self.pin_detection(document, raw)
        capture = dict(publication.reference(self.det_run), artifact_id=1000, zip_digest=digest or self.pin,
                       estado='PARCIAL')
        history = publication.read_state(self.github.pages.return_value)
        with mock.patch.object(detector, 'GitHubEvidence', return_value=self.github_evidence):
            daily = link.plan_daily(self.github, capture, root=self.root, revisao=REVISION, now=NOW, history=history)
        if daily['planos']:
            self.assertEqual(len(daily['planos']), 1)
            return daily['planos'][0]
        return dict(daily, decisao=None, proposta=None, evidencia=link.NO_EVIDENCE)

    def publish_prior(self, unit, first):
        document = fixtures.report_of(unit, agora=first)
        summary = publication.rd.summarize(document, now=detector.stamp(first))
        comment = {'id': 99, 'created_at': detector.stamp(first), 'updated_at': detector.stamp(first),
                   'user': {'login': publication.BOT_LOGIN, 'type': publication.BOT_TYPE},
                   'body': publication.rd.marker(summary)}
        self.github.pages.return_value = [comment]
        return comment

    def test_protected_consumer_returns_a_handoff_for_high_but_d19_still_holds(self):
        plan = self.plan(self.document(fixtures.detect('HIGH')))
        self.assertEqual((plan['estado'], plan['codigo'], plan['evidencia']),
                         (link.HOLD, 'CHANGE_CLASS_NOT_SUPPORTED', link.VALIDATED), plan)
        self.assertEqual((plan['decisao']['decisao'], plan['proposta']['change_class'], plan['proposta']['base_sha']),
                         (rd.TROCAR, 'origin_transition', REVISION))
        self.assertEqual(plan['proveniencia']['detector']['digest'], self.pin)
        self.assertEqual(len(plan['proveniencia']['d36_artifacts']), 3)
        self.assertEqual(self.github_evidence.download.call_count, 4)
        self.github.pages.assert_not_called()
        facts = d19.update()
        facts['proposal']['change_class'] = plan['proposta']['change_class']
        eligibility = d19.decide(facts)
        self.assertEqual(eligibility['decision'], link.HOLD)
        self.assertEqual(eligibility['reasons'][0]['code'], plan['codigo'])

    def test_daily_summary_records_the_plan_without_changing_the_body_or_writing(self):
        self.pin_detection(self.document(fixtures.detect('HIGH')))
        out = Path(self._dir.name)
        args = dict(first_run=True, detection_run=DETECTION_RUN, detection_attempt=DETECTION_ATTEMPT,
                    detection_digest=self.pin, repo_root=self.root)
        cadence = {'estado': 'INDISPONIVEL', 'slot_devido': publication.latest_slot(NOW)}
        with mock.patch.object(detector, 'GitHubEvidence', return_value=self.github_evidence), \
                mock.patch.object(publication, 'read_chain_runs', return_value=[]), \
                mock.patch.object(publication, 'read_schedule', return_value=(cadence, [], [])):
            before = publication.build(self.github, NOW, out_dir=out / 'before', **args)
            after = publication.build(self.github, NOW, out_dir=out / 'after', plan_routes=True, **args)
            self.rows[RUN['id']].pop()
            held = publication.build(self.github, NOW, out_dir=out / 'held', plan_routes=True, **args)
        self.assertEqual(before, after)
        self.assertEqual(after, held)
        self.assertEqual((out / 'before' / 'body.md').read_bytes(), (out / 'after' / 'body.md').read_bytes())
        record = json.loads((out / 'after' / 'record.json').read_bytes())
        candidate = record['plano_rota']['planos'][0]
        self.assertEqual(record['deteccao']['zip_digest'], candidate['proveniencia']['detector']['digest'])
        self.assertEqual((candidate['codigo'], candidate['decisao']['decisao']),
                         ('CHANGE_CLASS_NOT_SUPPORTED', rd.TROCAR))
        refused = json.loads((out / 'held' / 'record.json').read_bytes())['plano_rota']['planos'][0]
        self.assertEqual((refused['estado'], refused['decisao'], refused['proposta']), (link.HOLD, None, None))

    def test_unexpected_planner_exception_preserves_daily_summary(self):
        self.pin_detection(self.document(fixtures.detect('HIGH')))
        out = Path(self._dir.name)
        args = dict(first_run=True, detection_run=DETECTION_RUN, detection_attempt=DETECTION_ATTEMPT,
                    detection_digest=self.pin, repo_root=self.root)
        cadence = {'estado': 'INDISPONIVEL', 'slot_devido': publication.latest_slot(NOW)}
        with mock.patch.object(publication, 'read_chain_runs', return_value=[]), \
                mock.patch.object(publication, 'read_schedule', return_value=(cadence, [], [])):
            baseline = publication.build(self.github, NOW, out_dir=out / 'baseline', **args)
            planner = mock.Mock()
            planner.plan_daily.side_effect = RuntimeError('private planner details')
            with mock.patch.object(publication, '_sibling', return_value=planner):
                result = publication.build(self.github, NOW, out_dir=out / 'planner-error', plan_routes=True, **args)

        planner.plan_daily.assert_called_once()
        self.assertTrue(result['publicar'])
        self.assertEqual(result, baseline)
        for name in ('body.md', 'plan.json'):
            self.assertEqual((out / 'planner-error' / name).read_bytes(), (out / 'baseline' / name).read_bytes())
        record = json.loads((out / 'planner-error' / 'record.json').read_bytes())
        self.assertEqual(record.pop('plano_rota'), {'estado': 'HOLD', 'codigo': 'PLANEJADOR_FALHOU',
                                                   'planos': [], 'razoes': ['RuntimeError']})
        self.assertEqual(record, json.loads((out / 'baseline' / 'record.json').read_bytes()))

    def test_medium_without_a_proven_start_only_warns(self):
        unit = fixtures.detect('MEDIUM', released=None)
        trigger = unit['gatilhos_seletor'][0]
        count = fixtures.ds.contagem(fixtures.ds.CORRECAO_SO_NO_FORNECEDOR,
                                    fixtures.ds.Inicio(None, AGORA - timedelta(hours=100), 'primeira observação'),
                                    AGORA, '72h')
        trigger.update(count)
        plan = self.plan(self.document(unit))
        self.assertEqual(plan['decisao']['motivo'], 'PRAZO_VENCIDO_SEM_INICIO_COMPROVADO', plan)
        self.assertIsNone(plan['proposta'])

    def test_actual_declaration_api_diff_and_image_env_remain_the_inputs_of_the_selector(self):
        self.declare('IMAGE_ENV', 'GOTOOLCHAIN local\n')
        self.build()
        self.stage_d36()
        doc = self.document(fixtures.detect('HIGH'))
        self.assertEqual(self.plan(doc)['decisao']['decisao'], rd.TROCAR)
        self.declare('API_DIFF', 'a.x absent present\n')
        self.build(api=lambda leg: setattr(leg, 'known', {'a.x': ['absent', 'present']}) or 'ok')
        self.stage_d36()
        held = self.plan(doc)
        self.assertEqual((held['estado'], held['decisao']['decisao'], held['codigo']),
                         (link.HOLD, rd.AVISAR, 'ROTA_NAO_VALIDADA'), held)
        self.assertIn('API_DIFF', held['decisao']['detalhe'])

    def test_a_first_detection_begins_d49_at_its_observed_instant(self):
        plan = self.plan(self.document(fixtures.detect('HIGH', fixed='', wolfi='SEM_CORRECAO')))
        clock = plan['proveniencia']['contagem_d49']
        self.assertIsNone(clock['comment'])
        self.assertEqual(clock['desde'], fixtures.ds._iso(AGORA))
        self.assertEqual(plan['decisao']['motivo'], 'SEM_CORRECAO')

    def test_thirty_day_boundary_uses_the_detection_time_and_same_cve_and_unit(self):
        unit = fixtures.detect('HIGH', fixed='', wolfi='SEM_CORRECAO')
        for extra, reason in ((0, 'SEM_CORRECAO'), (1, 'SEM_CORRECAO_ALEM_DE_30_DIAS')):
            with self.subTest(extra=extra):
                self.publish_prior(unit, AGORA - timedelta(days=30, seconds=extra))
                plan = self.plan(self.document(unit))
                self.assertEqual(plan['decisao']['motivo'], reason, plan)
                self.assertEqual(plan['proveniencia']['contagem_d49']['comment'], 99)
        old = AGORA - timedelta(days=60)
        for previous in (dict(unit, unidade='java21'), dict(unit, achados=[dict(unit['achados'][0], id='CVE-2')])):
            self.publish_prior(previous, old)
            plan = self.plan(self.document(unit))
            self.assertEqual(plan['decisao']['motivo'], 'SEM_CORRECAO', plan)
            self.assertEqual(plan['proveniencia']['contagem_d49']['desde'], fixtures.ds._iso(AGORA))

    def test_invalid_d49_marker_refuses_to_invent_a_start(self):
        unit = fixtures.detect('HIGH', fixed='', wolfi='SEM_CORRECAO')
        comment = self.publish_prior(unit, AGORA - timedelta(days=60))
        comment['updated_at'] = detector.stamp(AGORA)
        plan = self.plan(self.document(unit))
        self.assertEqual(plan['estado'], link.HOLD, plan)
        self.assertIsNone(plan['decisao'])
        self.assertIn('D49', plan['razoes'][0])

    def test_downloaded_bytes_must_match_both_actions_and_the_cadence_pin(self):
        doc = self.document(fixtures.detect('HIGH'))
        plan = self.plan(doc, digest='sha256:' + '0' * 64)
        self.assertEqual(plan['estado'], link.HOLD)
        self.assertIn('diverge do pin', plan['razoes'][0])
        # Simulate a corrupted ZIP response with its original metadata and length.
        for artifact in (1000, 2001):
            with self.subTest(artifact=artifact):
                original = self.archives[artifact]
                self.archives[artifact] = b'Z' + original[1:]
                plan = self.plan()
                self.assertIsNone(plan['decisao'])
                self.assertIn('ZIP_DIVERGE_DO_ARTIFACT', plan['razoes'])
                self.archives[artifact] = original

    def test_run_of_a_pr_or_wrong_pin_never_enters_the_plan(self):
        for row in (self.det_run, self.d36_run):
            with self.subTest(row=row['path']):
                original, row['event'] = row['event'], 'pull_request'
                plan = self.plan(self.document(fixtures.detect('HIGH')))
                self.assertEqual((plan['estado'], plan['decisao']), (link.HOLD, None), plan)
                self.assertIn('EXECUCAO_NAO_AUTENTICADA', plan['razoes'])
                row['event'] = original

    def test_missing_zip_stale_read_or_wrong_unit_give_structured_hold(self):
        unit = fixtures.detect('HIGH')
        wrong = self.document(unit)
        wrong['disponibilidade']['evidencias'][0]['unidade'] = 'java21'
        incomplete = self.document(unit)
        incomplete['disponibilidade']['evidencias'][0]['leitura']['zip'].pop('digest')
        for doc in (self.document(unit, observed=NOW - timedelta(days=1, seconds=1)), wrong, incomplete):
            with self.subTest(doc=doc['disponibilidade']):
                plan = self.plan(doc)
                self.assertEqual((plan['estado'], plan['decisao']), (link.HOLD, None), plan)
                self.assertTrue(plan['razoes'])
        plan = self.plan(raw=b'{"unexpected":')
        self.assertEqual(plan['estado'], link.HOLD)
        self.assertIn('JSON estrito', plan['razoes'][0])
        self.rows[RUN['id']].pop()
        plan = self.plan(self.document(unit))
        self.assertEqual((plan['estado'], plan['decisao']), (link.HOLD, None), plan)

    def test_detection_with_indeterminate_unit_never_enqueues_a_trigger(self):
        unit = dict(fixtures.detect('HIGH'), acao='INDETERMINADO')
        held = self.plan(self.document(unit))
        self.assertEqual((held['estado'], held['decisao'], held['proposta']), (link.HOLD, None, None), held)


if __name__ == '__main__':
    unittest.main()
