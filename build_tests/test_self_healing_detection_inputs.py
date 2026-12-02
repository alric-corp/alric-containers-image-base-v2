from copy import deepcopy
from dataclasses import asdict
from datetime import timedelta
import importlib.util
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch
import warnings
import zipfile


ROOT = Path(__file__).resolve().parents[1]


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / f'pipeline/scripts/{name}.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


inputs = load('self_healing_detection_inputs')
summary = load('resumo_diario')


UNIT = 'nodejs24'
PRODUCER = inputs.ProducerIdentity(inputs.REPOSITORY, 1424800881, 178685987)


def zipped(pairs):
    data = io.BytesIO()
    with zipfile.ZipFile(data, 'w') as archive:
        for name, raw in pairs:
            archive.writestr(name, raw)
    return data.getvalue()


def document(value):
    return json.dumps(value).encode()


def api_attempt(run, workflow, sha, started, completed):
    repo = {'id': PRODUCER.repository_id, 'full_name': PRODUCER.repository, 'owner': {'id': PRODUCER.owner_id}}
    return {'id': run.run, 'run_attempt': run.attempt, 'head_sha': sha, 'head_branch': 'develop',
            'repository': repo, 'head_repository': repo, 'event': 'workflow_dispatch',
            'status': 'completed', 'conclusion': 'success', 'path': '.github/workflows/' + workflow,
            'run_started_at': started, 'updated_at': completed}


def independent_observation():
    """Inert wire documents for the unit tests. The real replay is recorded separately."""
    members = [UNIT, UNIT + '-dev']
    release, op = 'r91-a1', 'op-promote-r92-a1'
    checks = ['release_source_sha', 'release_exact_catalog_units', 'release_source_run_attempt',
              'caller_matches_configured_account_and_role', 'source_github_origin_sha_attempt_workflow',
              'operation_github_origin_sha_attempt_workflow', 'approval_binds_release', 'collection_interval',
              'operation_develop_origin', 'positive_execution_evidence', 'closing_evidence',
              'job_conclusion_matches_attestation', f'receipt_links:{UNIT}', f'event_links:{UNIT}']
    checks += [f'{name}:{member}' for name in ('member_present', 'stable_links', 'promoted_state') for member in members]
    namespace = f'{PRODUCER.repository_id}-{PRODUCER.owner_id}'
    subjects = [f'v2/DEV/{kind}/{namespace}/{release}.json' for kind in ('releases', 'approvals')]
    subjects += [f'v2/DEV/receipts/{UNIT}/{op}.json', f'v2/DEV/evidence/{UNIT}/{op}/COMPLETED.json']
    subjects += [f'v2/DEV/state/{member}.json' for member in members]
    reads = [{'service': 's3', 'operation': 'GetObject', 'result': 'FOUND', 'subject': subject,
              'sha256': inputs.sha256(subject.encode())} for subject in subjects]
    release_members, promoted, build_entries = [], [], []
    for member in members:
        digest = 'sha256:' + inputs.sha256(member.encode())
        platforms = {platform: 'sha256:' + inputs.sha256(f'{member}/{platform}'.encode())
                     for platform, _ in inputs.baseline.PLATFORMS}
        release_members.append({'member': member, 'digest': digest, 'platforms': platforms})
        promoted.append({'member': member, 'candidate_digest': digest, 'stable_digest': digest, 'hold': None})
        sboms = []
        subjects_by_path = {inputs.baseline.INDEX_SBOM: digest}
        subjects_by_path.update({path: platforms[platform] for platform, path in inputs.baseline.PLATFORMS})
        for name, subject in subjects_by_path.items():
            raw = document({'spdxVersion': 'SPDX-2.3', 'name': f'{member}/{name}'})
            build_entries.append((f'{member}.oci/{name}', raw))
            sboms.append({'path': name, 'subject': subject, 'sha256': inputs.sha256(raw)})
        build_entries.append((f'{member}.oci/validated-index.json',
                              document({'digest': digest, 'platforms': platforms, 'sboms': sboms})))
    report = {
        'record': 'independent-promotion-observation-dev', 'schema_version': 1, 'environment': 'DEV',
        'complete': True, 'exit_code': 0, 'account_matches_expected': True, 'units': [UNIT],
        'checks': [{'check': check, 'matches': True} for check in checks],
        'collection': {'complete': True, 'coherent': True}, 'release_id': release, 'source_sha': 'a' * 40,
        'reads': reads, 'members': release_members, 'operation': op, 'operation_sha': 'b' * 40,
        'started_at': '2026-11-19T12:00:00+00:00', 'completed_at': '2026-11-19T12:01:00+00:00',
        'collector': {'run': 'r93-a1', 'sha': 'c' * 40},
        'promotion': {'attestation_result': 'PROMOTED', 'successful': True, 'run_conclusion': 'success',
                      'report_sha256': '9' * 64,
                      'units': [{'unit': UNIT, 'outcome': 'PROMOTED', 'members': promoted}]},
    }
    return report, zipped(build_entries)


class StableAssembly(unittest.TestCase):
    def setUp(self):
        self.read, self.sbom = independent_observation()
        self.reader_run = inputs.ReleaseId.parse(self.read['collector']['run']).build
        self.promotion_run = inputs.OperationId.parse(self.read['operation']).run
        self.build_run = inputs.ReleaseId.parse(self.read['release_id']).build
        self.now = inputs.instant(self.read['completed_at']) + timedelta(hours=1)
        self.promote = {'record': 'operation-report', 'schema_version': 2, 'command': 'promote',
                        'environment': 'DEV', 'outcome': 'DONE', 'exit_code': 0, 'error': None,
                        'op_id': self.read['operation'],
                        'provenance': {'executor': {'revision': self.read['operation_sha']}},
                        'plan': {'release': {
                            'ref': {'release_id': self.read['release_id'], 'producer': asdict(PRODUCER)},
                            'source_sha': self.read['source_sha'], 'units': self.read['units'],
                            'images': [{'artifact': item['member'], 'digest': item['digest'],
                                        'build_tag': f'191126-0041-{self.build_run}'}
                                       for item in self.read['members']],
                        }}}
        self.github = inputs.GitHubEvidence(PRODUCER, 'unused-test-token')
        start = (inputs.instant(self.read['started_at']) - timedelta(seconds=2)).isoformat()
        finish = (inputs.instant(self.read['completed_at']) + timedelta(seconds=2)).isoformat()
        by_run = {
            self.reader_run: api_attempt(self.reader_run, inputs.READ_WORKFLOW, self.read['collector']['sha'], start, finish),
            self.promotion_run: api_attempt(self.promotion_run, 'promote-dev.yml', self.read['operation_sha'], start, finish),
            self.build_run: api_attempt(self.build_run, inputs.actions.BUILD_WORKFLOW, self.read['source_sha'], start, finish),
        }
        self.by_run = by_run
        self.github.get_attempt = Mock(side_effect=lambda path: next(
            item for run, item in by_run.items() if path.endswith(f'/runs/{run.run}/attempts/{run.attempt}')))
        self.artifacts = {}
        self.github.artifact = Mock(side_effect=lambda attempt, name, _limit: (
            self.artifacts[attempt['id']][name], {'id': attempt['id'] + 1, 'nome': name,
                                                 'digest': 'sha256:' + inputs.sha256(self.artifacts[attempt['id']][name])}
        ))
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name)

    def stage(self, *, rebind=True):
        promote_raw = document(self.promote)
        if rebind:
            self.read['promotion']['report_sha256'] = inputs.sha256(promote_raw)
        self.artifacts.update({
            self.reader_run.run: {f'{inputs.READ_ARTIFACT}-{self.reader_run}':
                                  zipped([('independent-read.json', document(self.read))])},
            self.promotion_run.run: {f'{inputs.PROMOTION_ARTIFACT}-{self.promotion_run}':
                                     zipped([('3-promote.json', promote_raw)])},
            self.build_run.run: {f'sbom-and-build-inputs-{self.build_run.attempt}': self.sbom},
        })

    def stage_and_collect(self, *, now=None):
        self.stage()
        return inputs.collect(self.github, f'{UNIT}={self.reader_run}', self.path / 'out', {UNIT, 'python3-14'},
                              self.now if now is None else now)

    def test_binds_the_read_and_both_platform_sboms_of_both_members(self):
        got = self.stage_and_collect()
        self.assertEqual(got['indisponiveis'], {'python3-14': 'SEM_LEITURA_STABLE_ADMITIDA'})
        [unit] = got['unidades']
        self.assertEqual(unit['release'], self.read['release_id'])
        self.assertEqual(unit['procedencia']['leitura']['run'], str(self.reader_run))
        self.assertEqual(unit['procedencia']['promocao']['operacao'], self.read['operation'])
        self.assertEqual(unit['procedencia']['sbom']['run'], str(self.build_run))
        expected = {item['member']: item for item in self.read['members']}
        for member in unit['membros']:
            self.assertEqual(member['digest'], expected[member['membro']]['digest'])
            self.assertEqual(set(member['plataformas']), {'x86_64', 'aarch64'})
            for platform, detail in member['plataformas'].items():
                path = Path(detail['sbom']['arquivo'])
                self.assertEqual(inputs.sha256(path.read_bytes()), detail['sbom']['sha256'])
                oci = 'linux/amd64' if platform == 'x86_64' else 'linux/arm64'
                self.assertEqual(detail['digest_plataforma'], expected[member['membro']]['platforms'][oci])

    def test_stale_or_wrong_attempt_never_reaches_promotion_or_build(self):
        expired = self.stage_and_collect(now=self.now + timedelta(days=1))
        self.assertEqual(expired['indisponiveis'][UNIT], 'LEITURA_STABLE_FORA_DA_JANELA')
        self.assertFalse(expired['unidades'])
        self.assertEqual(self.github.artifact.call_count, 1)
        self.by_run[self.reader_run]['head_branch'] = 'unprotected-experiment'
        with self.assertRaisesRegex(inputs.Unavailable, 'TENTATIVA_NAO_AUTENTICADA'):
            self.github.attempt(self.reader_run, inputs.READ_WORKFLOW)

    def test_refuses_a_promotion_report_other_than_the_one_read(self):
        self.stage(rebind=False)
        with self.assertRaisesRegex(inputs.Unavailable, 'RELATORIO_DA_PROMOCAO_DIVERGENTE'):
            inputs.collect_unit(self.github, UNIT, self.reader_run, self.path, self.now)

    def test_build_tag_is_bound_to_the_same_member_and_release(self):
        self.promote['plan']['release']['images'][0]['build_tag'] = '191126-0041-r12-a1'
        got = self.stage_and_collect()
        self.assertEqual(got['indisponiveis'][UNIT], 'PROMOCAO_DIVERGENTE')
        self.assertFalse(got['unidades'])

    def test_refuses_substituted_platform_sbom_even_with_a_new_zip_digest(self):
        with zipfile.ZipFile(io.BytesIO(self.sbom)) as original:
            pairs = [(name, b'{}' if name == 'nodejs24.oci/sbom/sbom-x86_64.spdx.json'
                      else original.read(name)) for name in original.namelist()]
        self.sbom = zipped(pairs)
        got = self.stage_and_collect()
        self.assertEqual(got['indisponiveis'][UNIT], 'EVIDENCIA_DA_RELEASE_RECUSADA')
        self.assertFalse(got['unidades'])


class ArtifactAdmission(unittest.TestCase):
    def test_requires_exact_zip_digest_and_attempt_interval(self):
        attempt = api_attempt(inputs.ReleaseId.parse('r42-a1').build, inputs.READ_WORKFLOW, 'a' * 40,
                              '2026-12-02T03:10:00Z', '2026-12-02T03:14:00Z')
        artifact = {'name': 'reports-r42-a1', 'id': 127, 'expired': False,
                    'digest': 'sha256:' + inputs.sha256(b'abc'), 'size_in_bytes': 3,
                    'created_at': '2026-12-02T03:13:00Z', 'workflow_run': {
                        'id': 42, 'head_sha': 'a' * 40, 'head_branch': 'develop',
                        'repository_id': PRODUCER.repository_id, 'head_repository_id': PRODUCER.repository_id,
                    }}
        github = inputs.GitHubEvidence(PRODUCER, 'unused-test-token')
        github.listing = Mock()
        github.listing.get.return_value = 200, {'artifacts': [artifact], 'total_count': 1}
        github.download = Mock(return_value=b'abc')
        self.assertEqual(github.artifact(attempt, artifact['name'], 4)[0], b'abc')
        github.download.return_value = b'bad'
        with self.assertRaisesRegex(inputs.Unavailable, 'ZIP_DIVERGE_DO_ARTIFACT'):
            github.artifact(attempt, artifact['name'], 4)
        artifact['created_at'] = '2026-12-02T03:15:00Z'
        with self.assertRaisesRegex(inputs.Unavailable, 'ARTIFACT_NAO_AUTENTICADO'):
            github.artifact(attempt, artifact['name'], 4)
        self.assertEqual(github.download.call_count, 2)

    def test_rejects_ambiguous_zip_and_incomplete_selection(self):
        with warnings.catch_warnings():
            warnings.simplefilter('ignore', UserWarning)
            ambiguous = zipped([('report', b'1'), ('report', b'2')])
        with self.assertRaisesRegex(inputs.Unavailable, 'ZIP_MEMBROS_INVALIDOS'):
            inputs.zip_members(ambiguous, ('report',), 100)
        with self.assertRaisesRegex(inputs.Unavailable, 'SELECAO_INVALIDA'):
            inputs.selection('nodejs24=r1-a1 nodejs24=r2-a1', {'nodejs24', 'python3-14'})


class ScanAndAvailability(unittest.TestCase):
    def test_scan_checks_exact_input_bytes_and_the_wolfi_result(self):
        with tempfile.TemporaryDirectory() as fs:
            folder = Path(fs)
            sbom = folder / 'stable.spdx.json'
            sbom.write_bytes(b'bound-spdx')
            staged = {'unidade': UNIT, 'release': 'r12-a1', 'procedencia': {}, 'membros': [{
                'membro': UNIT, 'digest': 'sha256:' + 'd' * 64, 'tag': '021226-1610-r12-a1',
                'plataformas': {'x86_64': {'sbom': {'arquivo': str(sbom), 'sha256': inputs.sha256(sbom.read_bytes())},
                                          'digest_plataforma': 'sha256:' + 'a' * 64}},
            }]}
            report = {'SchemaVersion': 2, 'Trivy': {'Version': inputs.TRIVY_PIN}, 'ArtifactType': 'spdx',
                      'ArtifactName': str(sbom), 'Metadata': {'OS': {'Family': 'wolfi'}},
                      'Results': [{'Class': 'os-pkgs', 'Type': 'wolfi'}]}

            def scan(args, work):
                self.assertEqual(args[-1], sbom)
                self.assertEqual(args[1], 'sbom')
                self.assertIn('--skip-db-update', args)
                self.assertEqual(work, folder)
                args[-2].write_bytes(document({**report, 'CreatedAt': inputs.now_utc().isoformat()}))

            with patch.object(inputs, 'command', side_effect=scan) as command:
                _, evidence = inputs.scan_unit(staged, folder / 'trivy', folder, folder)
                digest = evidence['membros'][0]['plataformas']['x86_64']['trivy_sha256']
                self.assertEqual(digest, inputs.sha256((folder / f'{UNIT}-x86_64.trivy.json').read_bytes()))
                report['Results'] = []
                with self.assertRaisesRegex(inputs.Unavailable, 'SCAN_SPDX_DIVERGENTE'):
                    inputs.scan_unit(staged, folder / 'trivy', folder, folder)
                changed = deepcopy(staged)
                changed['membros'][0]['plataformas']['x86_64']['sbom']['sha256'] = '0' * 64
                with self.assertRaisesRegex(inputs.Unavailable, 'SBOM_ALTERADO_ANTES_DO_SCAN'):
                    inputs.scan_unit(changed, folder / 'trivy', folder, folder)
                self.assertEqual(command.call_count, 2)

    def test_old_database_is_refused_even_with_a_current_scanner(self):
        now = inputs.now_utc()
        old = {'Version': 2, 'UpdatedAt': (now - timedelta(days=2)).isoformat()}
        with tempfile.TemporaryDirectory() as fs:
            folder = Path(fs)
            (folder / 'db').mkdir()
            (folder / 'db' / 'metadata.json').write_bytes(document(old))
            with patch.object(inputs, 'command', return_value=document(
                    {'Version': inputs.TRIVY_PIN, 'VulnerabilityDB': old})):
                with self.assertRaisesRegex(inputs.Unavailable, 'TRIVY_OU_BANCO_FORA_DO_CONTRATO'):
                    inputs.scanner_database(folder / 'trivy', folder, folder, now)

    def test_summary_treats_missing_units_and_unavailable_capture_as_unknown(self):
        now = inputs.stamp(inputs.now_utc())
        report = {'esquema': 1, 'ferramenta': inputs.TOOL, 'agora': now,
                  'unidades': [{'unidade': UNIT, 'acao': 'SEM_RELEASE_STABLE'}]}
        inputs.apply_availability(report, [], {UNIT: 'SEM_LEITURA_STABLE_ADMITIDA'}, {})
        self.assertEqual(report['resumo'][UNIT], 'INDETERMINADO')
        self.assertEqual(report['disponibilidade']['estado'], 'PARCIAL')
        calculated = summary.summarize(report, now=now)
        self.assertEqual(calculated['unidades'][0]['acao'], 'INDETERMINADO')
        with tempfile.TemporaryDirectory() as fs:
            folder = Path(fs)
            inputs.unavailable(folder, 'SEM_EVIDENCIA_STABLE_AUTENTICADA')
            result = inputs.strict_document((folder / inputs.REPORT).read_bytes())
            self.assertEqual(result['disponibilidade']['estado'], 'INDISPONIVEL')
            with self.assertRaisesRegex(summary.InvalidInput, 'detection: no unit'):
                summary.summarize(result, now=inputs.stamp(inputs.now_utc()))


if __name__ == '__main__':
    unittest.main()
