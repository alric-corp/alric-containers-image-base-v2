from contextlib import nullcontext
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


def independent_observation(*, lock_package_version=None):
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
            sbom = {'spdxVersion': 'SPDX-2.3', 'name': f'{member}/{name}'}
            arch = next((arch for arch, path in inputs.apko.SBOM_OF.items() if path == name), None)
            if lock_package_version and arch:
                sbom['packages'] = [{'externalRefs': [
                    {'referenceLocator': f'pkg:apk/wolfi/{member}@1-r0?arch={arch}'}
                ]}]
            raw = document(sbom)
            build_entries.append((f'{member}.oci/{name}', raw))
            sboms.append({'path': name, 'subject': subject, 'sha256': inputs.sha256(raw)})
        build_entries.append((f'{member}.oci/validated-index.json',
                              document({'digest': digest, 'platforms': platforms, 'sboms': sboms})))
        if lock_package_version:
            packages = [{'name': member, 'version': lock_package_version, 'architecture': arch,
                         'url': f'https://packages.wolfi.dev/os/{arch}/{member}-{lock_package_version}.apk'}
                        for arch in inputs.PLATFORMS]
            lock = document({'version': 'v1', 'contents': {'packages': packages}})
            binding = {
                'record': 'apko-lock-binding', 'schema_version': 1, 'run': '91', 'attempt': '1', 'sha': 'a' * 40,
                'member': member, 'index_digest': digest, 'platforms': platforms,
                'lock': {'path': 'apko.lock.json', 'sha256': inputs.sha256(lock), 'bytes': len(lock), 'version': 'v1',
                         'packages': {arch: 1 for arch in inputs.PLATFORMS}},
            }
            build_entries.extend([(f'{member}.oci/apko.lock.json', lock),
                                  (f'{member}.oci/apko-lock-binding.json', document(binding))])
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
            self.assertTrue(member['lock_apko']['missing'])
            self.assertEqual(inputs.lock_proof(member['lock_apko']),
                             {'estado': 'INDISPONIVEL', 'codigo': 'LOCK_APKO_AUSENTE_NO_BUILD'})
            for platform, detail in member['plataformas'].items():
                path = Path(detail['sbom']['arquivo'])
                self.assertEqual(inputs.sha256(path.read_bytes()), detail['sbom']['sha256'])
                oci = 'linux/amd64' if platform == 'x86_64' else 'linux/arm64'
                self.assertEqual(detail['digest_plataforma'], expected[member['membro']]['platforms'][oci])

    def test_the_collector_writes_the_wolfi_manifest_from_the_original_bound_build_zip(self):
        _, self.sbom = independent_observation(lock_package_version='1-r0')
        self.stage()
        out = self.path / 'out'
        with patch.dict(inputs.os.environ, {'GITHUB_OUTPUT': str(self.path / 'github-output'),
                                            'GITHUB_REPOSITORY_ID': str(PRODUCER.repository_id),
                                            'GITHUB_REPOSITORY_OWNER_ID': str(PRODUCER.owner_id),
                                            'GITHUB_TOKEN': 'test-token'}, clear=True), \
                patch.object(inputs, 'GitHubEvidence', return_value=self.github), \
                patch.object(inputs, 'now_utc', return_value=self.now):
            self.assertEqual(inputs.main(['collect', '--read-runs', f'{UNIT}={self.reader_run}', '--out', str(out)]), 0)
        manifest, parsed = inputs.locks.load(out / inputs.LOCK_MANIFEST)
        staged = inputs.strict_document((out / inputs.STAGED).read_bytes())
        [unit] = staged['unidades']
        self.assertEqual(manifest['locks'], [member['lock_apko'] for member in unit['membros']])
        self.assertEqual([entry['variant'] for entry in parsed], ['prod', 'dev'])
        with zipfile.ZipFile(io.BytesIO(self.sbom)) as original:
            for entry, loaded, observed in zip(manifest['locks'], parsed, self.read['members'], strict=True):
                source = entry['build']
                self.assertEqual((source['run_id'], source['run_attempt'], source['commit']),
                                 (self.build_run.run, self.build_run.attempt, self.read['source_sha']))
                self.assertEqual(source['release'], self.read['release_id'])
                self.assertEqual(source['artifact_digest'], 'sha256:' + inputs.sha256(self.sbom))
                self.assertEqual((source['member'], source['index_digest'], source['platforms']),
                                 (observed['member'], observed['digest'], observed['platforms']))
                self.assertEqual(Path(entry['path']).read_bytes(), original.read(source['lock_member']))
                self.assertEqual(source['binding_sha256'], inputs.sha256(original.read(source['binding_member'])))
                self.assertEqual(loaded['status'], 'read')
                self.assertEqual({package['channel'] for package in loaded['packages']}, {'wolfi'})
                self.assertEqual(inputs.lock_proof(entry), {
                    'estado': 'DISPONIVEL', 'sha256': entry['expected_sha256'], 'membro_zip': source['lock_member'],
                    'vinculo_zip': source['binding_member'], 'vinculo_sha256': source['binding_sha256'],
                })
        Path(manifest['locks'][0]['path']).write_bytes(b'changed')
        self.assertEqual(inputs.lock_proof(manifest['locks'][0]),
                         {'estado': 'INDISPONIVEL', 'codigo': 'LOCK_APKO_ALTERADO_APOS_COLETA'})
        with self.assertRaises(inputs.locks.LockError):
            inputs.locks.load(out / inputs.LOCK_MANIFEST)

    def test_a_partial_pair_or_binding_from_another_member_run_or_platform_never_supplies_a_lock(self):
        _, raw = independent_observation(lock_package_version='1-r0')
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            original = {name: archive.read(name) for name in archive.namelist()}
        binding_name = f'{UNIT}.oci/apko-lock-binding.json'
        lock_name = f'{UNIT}.oci/apko.lock.json'
        for case, update in (
                ('run', {'run': '92'}), ('attempt', {'attempt': '2'}), ('sha', {'sha': 'b' * 40}),
                ('member', {'member': f'{UNIT}-dev'}), ('index', {'index_digest': 'sha256:' + '1' * 64}),
                ('platform', {'platforms': {'linux/amd64': 'sha256:' + '2' * 64}}),
                ('schema', {'schema_version': True}), ('lock-bytes', {}), ('partial', {})):
            with self.subTest(case=case):
                files = dict(original)
                if case == 'partial':
                    del files[binding_name]
                elif case == 'lock-bytes':
                    files[lock_name] += b'\n'
                else:
                    files[binding_name] = document({**json.loads(files[binding_name]), **update})
                self.sbom = zipped(files.items())
                self.stage()
                out = self.path / case
                result = inputs.collect(self.github, f'{UNIT}={self.reader_run}', out, {UNIT}, self.now)
                self.assertEqual(result['indisponiveis'], {})
                [unit] = result['unidades']
                prod, dev = unit['membros']
                self.assertEqual(inputs.lock_proof(prod['lock_apko']), {
                    'estado': 'INDISPONIVEL', 'codigo': 'VINCULO_LOCK_APKO_INCOMPLETO' if case == 'partial'
                    else 'VINCULO_LOCK_APKO_DIVERGENTE',
                })
                self.assertFalse((out / UNIT / f'{UNIT}.apko.lock.json').exists())
                self.assertEqual(inputs.lock_proof(dev['lock_apko'])['estado'], 'DISPONIVEL')
                self.assertTrue(Path(prod['plataformas']['x86_64']['sbom']['arquivo']).is_file())

    def test_a_correctly_bound_lock_disagreeing_with_the_spdx_is_unavailable(self):
        _, self.sbom = independent_observation(lock_package_version='2-r0')
        got = self.stage_and_collect()
        [unit] = got['unidades']
        for member in unit['membros']:
            self.assertEqual(inputs.lock_proof(member['lock_apko']),
                             {'estado': 'INDISPONIVEL', 'codigo': 'LOCK_APKO_DIVERGE_DO_SPDX'})
            self.assertTrue(Path(member['plataformas']['aarch64']['sbom']['arquivo']).is_file())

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


    def stage_for_monitor(self, *, with_locks=True):
        if with_locks:
            _, self.sbom = independent_observation(lock_package_version='1-r0')
        staged = self.stage_and_collect()
        stable = (self.path / 'out').resolve()
        inputs.write_json(stable / inputs.STAGED, staged)
        inputs.write_json(stable / inputs.LOCK_MANIFEST, inputs.lock_manifest(staged))
        return stable, staged

    def wolfi_commands(self, manifest, *, collect=0, verdict='SEM_ACHADO', change=None):
        def run(work, timeout, command, *args):
            def option(name):
                return args[args.index(name) + 1]

            if command == 'coletar':
                self.assertEqual(args, ('--saida', str(work / 'coleta-wolfi'), '--descobrir', '--indice', '--arvore'))
                self.assertEqual(timeout, inputs.MONITOR_COLLECT_TIMEOUT)
                return collect
            self.assertEqual(command, 'verificar')
            self.assertEqual((timeout, option('--locks'), option('--coleta')),
                             (inputs.MONITOR_VERIFY_TIMEOUT, str(manifest), str(work / 'coleta-wolfi')))
            key = ROOT / inputs.captura.CHAVE_FIXADA
            self.assertEqual((option('--chave'), option('--chave-sha256')),
                             (str(key), inputs.sha256(key.read_bytes())))
            _, loaded = inputs.locks.load(manifest)
            rows = [{key: lock[key] for key in ('image', 'variant', 'build', 'status',
                                               'sha256' if lock['status'] == 'read' else 'reason')} for lock in loaded]
            stamp = inputs.stamp(self.now)
            report = {'schema': 1, 'tool': 'tools/wolfi_monitor', 'generated_at': stamp,
                      'source_window': {'observed_start': stamp, 'observed_end': stamp, 'declared': []},
                      'lock_manifest': {'sha256': inputs.sha256(manifest.read_bytes()), 'locks': len(rows),
                                        'read': sum(row['status'] == 'read' for row in rows)},
                      'verdict': {'overall': verdict, 'withdrawal': 'SEM_ACHADO', 'mapping': verdict},
                      'withdrawal': {'per_lock': rows}, 'mapping': {'rows': []}}
            if change:
                change(report)
            out = Path(option('--saida'))
            out.mkdir()
            inputs.write_json(out / inputs.MONITOR_REPORT, report)
            return inputs.wolfi_report.EXIT[verdict]
        return run

    def test_monitor_does_not_fetch_public_sources_without_a_valid_lock(self):
        stable, staged = self.stage_for_monitor(with_locks=False)
        with patch.object(inputs, 'monitor_command') as run:
            path, proof = inputs.produce_monitor(stable, staged, self.path, self.path / inputs.MONITOR_DIRECTORY)
        run.assert_not_called()
        self.assertIsNone(path)
        self.assertEqual(proof, {'estado': 'INDISPONIVEL', 'codigo': 'MONITOR_SEM_LOCK_APKO_ADMITIDO'})

    def test_rejects_a_changed_lock_or_manifest_before_any_monitor_command(self):
        stable, staged = self.stage_for_monitor()
        manifest = stable / inputs.LOCK_MANIFEST
        lock = Path(staged['unidades'][0]['membros'][0]['lock_apko']['path'])
        for file, change, code in (
            (lock, b'changed', 'MONITOR_LOCK_DIVERGENTE'),
            (manifest, b'{"schema": 1, "locks": []}', 'MONITOR_MANIFESTO_LOCK_DIVERGENTE'),
        ):
            with self.subTest(file=file.name), patch.object(inputs, 'monitor_command') as run:
                original = file.read_bytes()
                file.write_bytes(change)
                path, proof = inputs.produce_monitor(stable, staged, self.path, self.path / inputs.MONITOR_DIRECTORY)
                file.write_bytes(original)
                self.assertIsNone(path)
                self.assertEqual(proof['codigo'], code)
                run.assert_not_called()

    def test_refuses_a_report_with_other_lock_bytes_or_a_stale_timestamp(self):
        stable, staged = self.stage_for_monitor()
        manifest = stable / inputs.LOCK_MANIFEST
        for expected, change in (
            ('MONITOR_VINCULO_LOCK_DIVERGENTE', lambda report: report['lock_manifest'].update(sha256='0' * 64)),
            ('MONITOR_VINCULO_LOCK_DIVERGENTE', lambda report: report['withdrawal']['per_lock'][0].update(sha256='0' * 64)),
            ('MONITOR_RELATORIO_OBSOLETO',
             lambda report: report.update(generated_at=inputs.stamp(self.now - timedelta(days=2)))),
        ):
            with self.subTest(expected=expected), tempfile.TemporaryDirectory(dir=self.path) as folder:
                out = Path(folder) / inputs.MONITOR_DIRECTORY
                with patch.object(inputs, 'now_utc', return_value=self.now), \
                        patch.object(inputs, 'monitor_command', side_effect=self.wolfi_commands(manifest, change=change)):
                    path, proof = inputs.produce_monitor(stable, staged, Path(folder), out)
                self.assertIsNone(path)
                self.assertEqual(proof['codigo'], expected)
                self.assertFalse(out.exists())

    def test_failed_public_reads_leave_a_report_for_audit_and_do_not_feed_the_detector(self):
        stable, staged = self.stage_for_monitor()
        out = self.path / inputs.MONITOR_DIRECTORY
        commands = self.wolfi_commands(stable / inputs.LOCK_MANIFEST, collect=11, verdict='INCONCLUSIVO')
        with patch.object(inputs, 'monitor_command', side_effect=commands), patch.object(inputs, 'now_utc', return_value=self.now):
            path, proof = inputs.produce_monitor(stable, staged, self.path, out)
        self.assertIsNone(path)
        self.assertEqual((proof['estado'], proof['codigo'], proof['coleta_status']),
                         ('INDISPONIVEL', 'MONITOR_FONTES_INDISPONIVEIS', 11))
        self.assertEqual(proof['relatorio']['sha256'], inputs.sha256((out / inputs.MONITOR_REPORT).read_bytes()))
        self.assertEqual(proof, inputs.strict_document((out / inputs.MONITOR_PROVENANCE).read_bytes()))
        detection = {'unidades': [{'unidade': UNIT, 'acao': 'NENHUMA'}]}
        inputs.apply_availability(detection, [], {}, {}, monitor=proof)
        availability = detection['disponibilidade']
        self.assertEqual((availability['estado'], availability['monitor'], availability['codigo_monitor']),
                         ('PARCIAL', 'INDISPONIVEL', 'MONITOR_FONTES_INDISPONIVEIS'))
        self.assertEqual(detection['resumo'][UNIT], 'NENHUMA')

    def test_a_verification_timeout_keeps_the_monitor_unavailable(self):
        stable, staged = self.stage_for_monitor()
        out = self.path / inputs.MONITOR_DIRECTORY
        timed_out = inputs.subprocess.TimeoutExpired('verificar', inputs.MONITOR_VERIFY_TIMEOUT)
        with patch.object(inputs, 'now_utc', return_value=self.now), \
                patch.object(inputs, 'monitor_command', side_effect=[0, timed_out]) as run:
            path, proof = inputs.produce_monitor(stable, staged, self.path, out)
        self.assertEqual(run.call_args.args[:3], (self.path, inputs.MONITOR_VERIFY_TIMEOUT, 'verificar'))
        self.assertIsNone(path)
        self.assertEqual(proof, {'estado': 'INDISPONIVEL', 'codigo': 'MONITOR_PRAZO_EXCEDIDO'})
        self.assertFalse(out.exists())

    def test_native_wolfi_verifier_reads_the_bound_locks_and_reports_the_missing_sources(self):
        stable, staged = self.stage_for_monitor()
        [unit] = staged['unidades']
        unit['procedencia']['leitura']['observada_em'] = inputs.stamp(inputs.now_utc() - timedelta(minutes=1))
        out = self.path / inputs.MONITOR_DIRECTORY
        verify = inputs.monitor_command
        fetch = inputs.wolfi_report.fetch
        url = 'https://github.com/user-attachments/files/34030887/wolfi-withdrawn-packages-20261111.txt'
        response = Mock(status=200, headers={}, geturl=Mock(return_value=url), read=Mock(return_value=b'other-1-r0.apk\n'))
        opener = Mock(open=Mock(return_value=nullcontext(response)))

        def run(work, timeout, command, *args):
            if command == 'verificar':
                return verify(work, timeout, command, *args)
            collector = fetch.Collector(args[args.index('--saida') + 1], opener_factory=lambda _redirects: opener)
            collector.get('sample-list', 'withdrawal_list', url)
            collector.save()
            return 0

        with patch.object(inputs, 'monitor_command', side_effect=run):
            path, proof = inputs.produce_monitor(stable, staged, self.path, out)
        self.assertEqual(path, out / inputs.MONITOR_REPORT)
        self.assertEqual((proof['estado'], proof['apko_locks']['read'], proof['veredito']['mapping']),
                         ('PARCIAL', 2, 'INCONCLUSIVO'))
        self.assertEqual(proof['relatorio']['sha256'], inputs.sha256(path.read_bytes()))
        request, = opener.open.call_args.args
        self.assertEqual((request.get_method(), request.full_url), ('GET', url))

    def test_detector_consumes_the_hosted_report_and_emits_the_same_sha256(self):
        stable, staged = self.stage_for_monitor()
        out = self.path / 'detection'
        detected = {'unidades': [{'unidade': UNIT, 'acao': 'NENHUMA'}]}
        [unit] = staged['unidades']
        monitor_path = self.path / inputs.MONITOR_DIRECTORY / inputs.MONITOR_REPORT
        commands = self.wolfi_commands(stable / inputs.LOCK_MANIFEST)

        def capture(_prepared, capture, _root, *, monitor):
            self.assertEqual(Path(monitor), monitor_path)
            digest = inputs.sha256(monitor_path.read_bytes())
            detected['fontes'] = {'monitor': {'sha256': digest, 'gerado_em': inputs.stamp(self.now)}}
            return 0

        def detect(argv):
            result = Path(argv[argv.index('--saida') + 1])
            result.mkdir()
            inputs.write_json(result / inputs.REPORT, detected)
            return 0

        with patch.object(inputs, 'now_utc', return_value=self.now), \
                patch.object(inputs, 'monitor_command', side_effect=commands), \
                patch.object(inputs, 'scanner_database', return_value={}), \
                patch.object(inputs, 'scan_unit', return_value=(unit, unit['procedencia'])), \
                patch.object(inputs.captura, 'capturar', side_effect=capture), \
                patch.object(inputs.detecta_diaria, 'main', side_effect=detect), \
                patch.dict(inputs.os.environ, {'GITHUB_RUN_ID': '123', 'GITHUB_RUN_ATTEMPT': '2',
                                               'GITHUB_SHA': 'a' * 40}, clear=True):
            inputs.detect(stable, self.path / 'trivy', self.path, out)
        result = inputs.strict_document((out / inputs.REPORT).read_bytes())
        self.assertEqual(list(out.iterdir()), [out / inputs.REPORT])
        available = result['disponibilidade']
        self.assertEqual(available['monitor'], 'DISPONIVEL')
        proof = inputs.strict_document((monitor_path.parent / inputs.MONITOR_PROVENANCE).read_bytes())
        self.assertEqual((proof['run'], proof['tentativa'], proof['source_sha']), ('123', '2', 'a' * 40))
        self.assertEqual(available['evidencia_monitor'], proof)
        self.assertEqual(result['fontes']['monitor']['sha256'], proof['relatorio']['sha256'])
        self.assertEqual(proof['apko_locks']['read'], 2)


class Listing:
    """The run listing of one workflow, as the API pages it; ``fail`` answers 500."""

    def __init__(self, rows, fail=False):
        self.rows, self.fail, self.asked = rows, fail, []

    def get(self, path, query):
        self.asked.append((path, dict(query)))
        if self.fail:
            return 500, {}
        page, size = query['page'], query['per_page']
        return 200, {'total_count': len(self.rows), 'workflow_runs': self.rows[(page - 1) * size:page * size]}


class AutomaticSelection(StableAssembly):
    """``stable_reads=auto`` (#215, scheduled link): the newest authenticated read of each unit inside the window."""

    def row(self, run, created):
        return {'id': run.run, 'run_attempt': run.attempt, 'created_at': created}

    def add_read(self, run, *, completed=None, unit=UNIT):
        read = deepcopy(self.read)
        read['units'] = [unit]
        if completed:
            read['completed_at'] = completed
        self.by_run[run] = api_attempt(run, inputs.READ_WORKFLOW, self.read['collector']['sha'],
                                       self.by_run[self.reader_run]['run_started_at'], self.by_run[self.reader_run]['updated_at'])
        self.artifacts[run.run] = {f'{inputs.READ_ARTIFACT}-{run}': zipped([('independent-read.json', document(read))])}

    def collect(self, rows, **kw):
        self.stage()
        self.github.listing = Listing(rows, **kw)
        return inputs.collect(self.github, inputs.AUTO, self.path / 'out', {UNIT, 'python3-14'}, self.now)

    def test_the_newest_authenticated_read_of_each_unit_is_collected(self):
        result = self.collect([self.row(self.reader_run, '2026-11-19T11:59:00Z')])
        self.assertEqual([item['unidade'] for item in result['unidades']], [UNIT])
        self.assertEqual(result['indisponiveis'], {'python3-14': 'SEM_LEITURA_STABLE_ADMITIDA'})
        self.assertEqual((result['selecao'], result['candidatas']),
                         ('AUTOMATICA', [{'run': str(self.reader_run), 'unidade': UNIT, 'escolhida': True}]))
        path, query = self.github.listing.asked[0]
        self.assertEqual(path, f'{inputs.REPO_API}/workflows/{inputs.READ_WORKFLOW}/runs')
        self.assertEqual({k: query[k] for k in ('branch', 'event', 'status')},
                         {'branch': 'develop', 'event': 'workflow_dispatch', 'status': 'success'})
        self.assertEqual(query['created'], '>=' + inputs.stamp(self.now - inputs.AUTO_LOOKBACK))

    def test_an_older_read_of_the_same_unit_is_never_the_one_chosen(self):
        older = inputs.ReleaseId.parse('r80-a1').build
        self.stage()
        self.add_read(older)
        result = self.collect([self.row(older, '2026-11-19T11:00:00Z'), self.row(self.reader_run, '2026-11-19T11:59:00Z')])
        self.assertEqual([(c['run'], c['escolhida']) for c in result['candidatas']],
                         [(str(self.reader_run), True), (str(older), False)])
        self.assertEqual(result['unidades'][0]['procedencia']['leitura']['run'], str(self.reader_run))

    def test_a_read_outside_the_window_or_of_another_unit_is_not_chosen(self):
        self.stage()
        self.read['completed_at'] = (self.now - timedelta(hours=25)).isoformat()
        self.stage(rebind=False)
        result = self.collect([self.row(self.reader_run, '2026-11-18T11:00:00Z')])
        self.assertEqual((result['unidades'], result['indisponiveis'][UNIT]), ([], 'SEM_LEITURA_STABLE_ADMITIDA'))
        other = inputs.ReleaseId.parse('r81-a1').build
        self.add_read(other, unit='java99')
        self.github.listing = Listing([self.row(other, '2026-11-19T11:59:00Z')])
        result = inputs.collect(self.github, inputs.AUTO, self.path / 'out2', {UNIT}, self.now)
        self.assertEqual((result['unidades'], result['candidatas']),
                         ([], [{'run': str(other), 'unidade': 'java99', 'escolhida': False}]))

    def test_one_unreadable_candidate_makes_the_selection_unavailable(self):
        broken = inputs.ReleaseId.parse('r82-a1').build
        self.stage()
        self.by_run[broken] = api_attempt(broken, inputs.READ_WORKFLOW, 'c' * 40, '2026-11-19T11:00:00+00:00',
                                          '2026-11-19T11:01:00+00:00')
        self.artifacts[broken.run] = {}            # its report is absent: its unit cannot be known
        result = self.collect([self.row(broken, '2026-11-19T12:30:00Z'), self.row(self.reader_run, '2026-11-19T11:59:00Z')])
        self.assertEqual((result['unidades'], result['codigo']), ([], 'SELECAO_AUTOMATICA_INCOMPLETA'))
        # a report that names two units, and an attempt that does not authenticate, are unreadable candidates too
        self.add_read(broken)
        two = deepcopy(self.read)
        two['units'] = [UNIT, 'python3-14']
        self.artifacts[broken.run] = {f'{inputs.READ_ARTIFACT}-{broken}': zipped([('independent-read.json', document(two))])}
        self.github.listing = Listing([self.row(broken, '2026-11-19T12:30:00Z'), self.row(self.reader_run, '2026-11-19T11:59:00Z')])
        result = inputs.collect(self.github, inputs.AUTO, self.path / 'two', {UNIT, 'python3-14'}, self.now)
        self.assertEqual((result['unidades'], result['codigo']), ([], 'SELECAO_AUTOMATICA_INCOMPLETA'))
        self.add_read(broken)
        self.by_run[broken] = dict(self.by_run[broken], head_branch='other')
        result = inputs.collect(self.github, inputs.AUTO, self.path / 'branch', {UNIT, 'python3-14'}, self.now)
        self.assertEqual((result['unidades'], result['codigo']), ([], 'SELECAO_AUTOMATICA_INCOMPLETA'))

    def test_an_unread_or_oversized_listing_selects_nothing(self):
        result = self.collect([], fail=True)
        self.assertEqual((result['unidades'], result['codigo']), ([], 'SELECAO_AUTOMATICA_ILEGIVEL'))
        rows = [self.row(inputs.ReleaseId.parse(f'r{100 + n}-a1').build, '2026-11-19T11:00:00Z')
                for n in range(inputs.AUTO_MAX_CANDIDATES + 1)]
        self.github.listing = Listing(rows)
        result = inputs.collect(self.github, inputs.AUTO, self.path / 'out3', {UNIT}, self.now)
        self.assertEqual(result['codigo'], 'SELECAO_AUTOMATICA_EXCEDIDA')

    def test_a_named_selection_is_unchanged(self):
        result = self.stage_and_collect()
        self.assertEqual((result['selecao'], 'candidatas' in result), ('NOMEADA', False))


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
    def test_monitor_process_gets_no_github_or_aws_authority(self):
        path = ROOT / 'pipeline'
        with patch.dict(inputs.os.environ, {'GITHUB_TOKEN': 'ignored', 'AWS_SESSION_TOKEN': 'ignored'}, clear=True), \
                patch.object(inputs.subprocess, 'run', return_value=Mock(returncode=11)) as run:
            self.assertEqual(inputs.monitor_command(path, 10, 'coletar'), 11)
        args, = run.call_args.args
        self.assertEqual(args[1:], ['-Es', '-B', '-m', 'tools.wolfi_monitor', 'coletar'])
        self.assertEqual(run.call_args.kwargs['cwd'], ROOT)
        self.assertEqual(run.call_args.kwargs['timeout'], 10)
        self.assertEqual(run.call_args.kwargs['env'], {'PATH': inputs.os.defpath, 'HOME': str(path), 'TZ': 'UTC'})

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

    def test_the_monitor_is_unavailable_by_an_explicit_code_never_by_omission(self):
        now = inputs.stamp(inputs.now_utc())
        report = {'esquema': 1, 'ferramenta': inputs.TOOL, 'agora': now,
                  'unidades': [{'unidade': UNIT, 'acao': 'NENHUMA'}], 'fontes': {}}
        inputs.apply_availability(report, [], {}, {}, 'AUTOMATICA')
        avail = report['disponibilidade']
        self.assertEqual((avail['estado'], avail['monitor'], avail['codigo_monitor'], avail['selecao']),
                         ('PARCIAL', 'INDISPONIVEL', 'MONITOR_SEM_AVALIACAO', 'AUTOMATICA'))
        self.assertEqual(report['resumo'][UNIT], 'NENHUMA')
        inputs.apply_availability(report, [], {}, {}, monitor={'estado': 'DISPONIVEL'})
        self.assertEqual((report['disponibilidade']['estado'], report['disponibilidade']['monitor']), ('DISPONIVEL', 'DISPONIVEL'))
        self.assertNotIn('codigo_monitor', report['disponibilidade'])
        self.assertNotIn('selecao', report['disponibilidade'])
        with tempfile.TemporaryDirectory() as fs:
            inputs.unavailable(Path(fs), 'SELECAO_AUTOMATICA_INCOMPLETA', None, 'AUTOMATICA')
            avail = inputs.strict_document((Path(fs) / inputs.REPORT).read_bytes())['disponibilidade']
            self.assertEqual((avail['codigo'], avail['monitor'], avail['codigo_monitor'], avail['selecao']),
                             ('SELECAO_AUTOMATICA_INCOMPLETA', 'INDISPONIVEL', 'MONITOR_SEM_AVALIACAO', 'AUTOMATICA'))

    def test_daily_summary_accepts_an_admitted_monitor_with_an_inconclusive_result(self):
        publication = load('resumo_diario_publicacao')
        now = inputs.now_utc()
        sha = 'a' * 40
        run = {'id': 123, 'run_attempt': 2, 'head_sha': sha, 'conclusion': 'success',
               'run_started_at': inputs.stamp(now - timedelta(minutes=5)), 'updated_at': inputs.stamp(now)}
        detection = {'esquema': 1, 'ferramenta': inputs.TOOL, 'agora': inputs.stamp(now),
                     'unidades': [{'unidade': UNIT, 'acao': 'NENHUMA'}]}
        proof = {'estado': 'PARCIAL', 'codigo': 'MONITOR_RESULTADO_INCONCLUSIVO', 'relatorio': {'sha256': 'b' * 64}}
        with patch.dict(inputs.os.environ, {'GITHUB_RUN_ID': '123', 'GITHUB_RUN_ATTEMPT': '2',
                                           'GITHUB_SHA': sha}, clear=True):
            inputs.apply_availability(detection, [], {}, {}, monitor=proof)
        admitted = publication.detection_availability(detection, run, now)
        self.assertEqual((admitted['estado'], admitted['monitor']), ('PARCIAL', 'DISPONIVEL'))
        self.assertEqual(detection['disponibilidade']['evidencia_monitor'], proof)
        self.assertEqual(detection['resumo'][UNIT], 'NENHUMA')

    def test_monitor_availability_preserves_unit_decisions_and_summary_counts(self):
        now = inputs.now_utc()
        yesterday = inputs.stamp(now - timedelta(days=1))
        missing_unit = 'go1-26'
        previous = {'registro': summary.RECORD, 'esquema': summary.SCHEMA, 'agora': yesterday,
                    'deteccao_agora': yesterday, 'contagens': [
                        {'unidade': unit, 'achado': 'CVE-2026-10000',
                         'desde': inputs.stamp(now - timedelta(days=35)), 'confirmado_em': yesterday,
                         'estado': 'CONFIRMADA', 'indeterminado_desde': None, 'motivo': None}
                        for unit in (UNIT, missing_unit)]}
        partial = {'estado': 'PARCIAL', 'codigo': 'MONITOR_RESULTADO_INCONCLUSIVO',
                   'relatorio': {'sha256': 'b' * 64}}
        unavailable = {'estado': 'INDISPONIVEL', 'codigo': 'MONITOR_FONTES_INDISPONIVEIS'}
        for monitor in (partial, unavailable):
            with self.subTest(monitor=monitor['estado']):
                detection = {'esquema': 1, 'ferramenta': inputs.TOOL, 'agora': inputs.stamp(now),
                             'unidades': [{'unidade': unit, 'acao': 'NENHUMA'} for unit in (UNIT, missing_unit)]}
                inputs.apply_availability(detection, [], {missing_unit: 'SEM_LEITURA_STABLE_ADMITIDA'}, {},
                                          monitor=monitor)
                calculated = summary.summarize(detection, now=inputs.stamp(now), previous=previous)

                self.assertEqual(detection['disponibilidade']['estado'], 'PARCIAL')
                self.assertEqual(detection['resumo'], {UNIT: 'NENHUMA', missing_unit: 'INDETERMINADO'})
                self.assertEqual([(row['unidade'], row['motivo']) for row in calculated['contagens']],
                                 [(missing_unit, 'UNIDADE_INCONCLUSIVA')])
                self.assertEqual([notice['unidade'] for notice in calculated['avisos']], [missing_unit])


if __name__ == '__main__':
    unittest.main()
