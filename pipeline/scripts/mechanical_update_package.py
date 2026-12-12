#!/usr/bin/env python3
"""O construtor do pacote do abridor (#218): do contrato do gerador e da pasta produzida, o pacote fechado do job ``open``.

Roda no job ``produce`` (só leitura, sem credencial de escrita), depois dos passos do código protegido que adquirem e
montam o material do release (``release_evidence.py``) e rodam o gerador v3 sobre ele. Este módulo não os executa: lê
o JSON do contrato e a pasta que o produtor montou, confere os dois entre si e escreve o pacote que o abridor
(``mechanical_update_open``) valida de novo contra a política.

O que confere, e o que é HOLD:

- o contrato passa em ``mechanical_update_contract.check`` para o SHA base observado (a base protegida);
- os arquivos do pacote são exatamente os do contrato: a receita, os três da pasta de release e o par apko de uma unidade
  de rota ativa; os bytes de cada artefato do contrato (``artifacts[].content``) e do manifesto são os que o contrato fixa;
- o ``PINS`` que o produtor montou é, byte a byte, o artefato ``release_pins`` do contrato; o manifesto da pasta produzida
  tem o SHA-256 que o ``release_lock`` fixa; a assinatura é a da pasta produzida, que nenhum hash do contrato prende;
- a pasta produzida não tem outro arquivo de release além dos três.

Os arquivos da candidata nunca entram: a pasta produzida vem do produtor protegido. Saída: o pacote em JSON e o seu SHA-256.

O modo ``origin-from-summary`` relê o recibo D49 e prepara o pacote de troca com sua procedência em HOLD.
"""
import argparse
import base64
from datetime import datetime, timezone
import json
import os
import re
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

import mechanical_update_contract as contract_mod
from mechanical_update_eligibility import Hold, SHA1, load_policy, sha256
import mechanical_update_coverage as cov
from mechanical_update_open import MAX_BYTES, PACKAGE_KEYS, validate_coverage_package

RELEASE_NAMES = ('PINS', 'SHASUMS256.txt', 'SHASUMS256.txt.sig')
ORIGIN_TRANSITION = 'origin_transition'
ORIGIN_DECLARATION = 'pipeline/route-origins.json'
DETECTOR_PIN_KEYS = {'run', 'tentativa', 'id', 'nome', 'digest', 'source_sha'}


def package_sha256(package):
    return sha256(json.dumps(package, sort_keys=True, separators=(',', ':')).encode('utf-8'))


def read_regular(path):
    """The bytes of a regular file, never through a link; None when it is not one."""
    target = Path(path)
    if target.is_symlink() or not target.is_file():
        return None
    return target.read_bytes()


def build_package(contract_raw, produced_dir, policy_raw, base_sha, *, reader=read_regular, observed_path='NOT_OBSERVED'):
    """The closed package for one contract and one produced folder; a ``Hold`` for anything that does not agree."""
    policy = load_policy(policy_raw)
    spec = policy['contract']
    contract = contract_mod.parse(contract_raw)
    checked = contract_mod.check(contract, spec=spec, trust_commit=base_sha, observed_path=observed_path)
    unit, version, release_dir = checked['unit'], checked['version'], checked['release_dir']
    produced = Path(produced_dir) / f'v{version}'
    names = {p.name for p in produced.iterdir()} if produced.is_dir() and not produced.is_symlink() else set()
    if names != set(RELEASE_NAMES):
        raise Hold('PRODUCED_FOLDER_NOT_THE_RELEASE', f'{produced.name}: {sorted(names)}')
    files = {}
    for art in contract['artifacts']:
        files[art['path']] = art['content'].encode('utf-8')
    for name in RELEASE_NAMES:
        data = reader(produced / name)
        if data is None:
            raise Hold('PRODUCED_FILE_UNREADABLE', name)
        path = release_dir + name
        if name == 'PINS':
            if files.get(path) != data:
                raise Hold('PINS_NOT_THE_CONTRACT', 'o PINS do produtor não é o artefato release_pins do contrato')
        else:
            if path in files:
                raise Hold('PRODUCED_FILE_NOT_THE_CONTRACT', name)
            files[path] = data
    if set(files) != set(checked['files']):
        raise Hold('PACKAGE_FILES_NOT_THE_CONTRACT', 'os arquivos reunidos não são os do contrato')
    for path, wanted in checked['files'].items():
        if wanted is not None and sha256(files[path]) != wanted:
            raise Hold('PACKAGE_FILE_NOT_THE_CONTRACT', path)
    package = {'unit': unit, 'version': version, 'base_sha': base_sha,
               'files': [{'path': p, 'sha256': sha256(d), 'content_b64': base64.b64encode(d).decode('ascii')}
                         for p, d in sorted(files.items())]}
    if set(package) != PACKAGE_KEYS or any(len(d) == 0 or len(d) > min(MAX_BYTES, policy['max_file_bytes']) for d in files.values()):
        raise Hold('PACKAGE_TOO_LARGE', 'um arquivo vazio ou maior que o limite')
    return package


def build_coverage_package(capture_dir, unit, version, base_sha, policy_raw, capture):
    """The closed package of the class coverage_evidence: the ``proposta/`` of the AUTHENTICATED capture (``mechanical_update_capture.load``), copied as published.

    Nothing is recomputed here: the verify job recomputes every file offline from that same capture and refuses any difference, so this copy adds no trust. The
    package is validated again by the opener against the policy and the closed paths of the class."""
    policy = load_policy(policy_raw)
    if not isinstance(base_sha, str) or len(base_sha) != 40:
        raise Hold('PACKAGE_INVALID', 'commit base fora do formato')
    root = Path(capture_dir) / 'proposta'
    if root.is_symlink() or not root.is_dir():
        raise Hold('CAPTURE_NOT_UNPACKED', 'proposta')
    files = {}
    for path in sorted(root.rglob('*')):
        if path.is_symlink() or (not path.is_file() and not path.is_dir()):
            raise Hold('FILE_NOT_PLAIN', path.relative_to(root).as_posix())
        if path.is_file():
            files[path.relative_to(root).as_posix()] = path.read_bytes()
    package = {'class': cov.CLASS, 'unit': unit, 'version': version, 'base_sha': base_sha, 'capture': cov.check_identity(capture),
               'files': [{'path': p, 'sha256': sha256(d), 'content_b64': base64.b64encode(d).decode('ascii')} for p, d in sorted(files.items())]}
    validate_coverage_package(package, policy)
    return package


def build_origin_transition_package(trusted_dir, policy_raw, base_sha, unit, detector_pin, github, now):
    """Reproduz o plano autenticado e os bytes que a D36 usou para a rota. Prepara dados em HOLD."""
    policy = load_policy(policy_raw)
    spec = policy['contract']
    if (not isinstance(unit, str) or re.fullmatch(r'nodejs[0-9]{2}', unit) is None
            or spec['family'] != 'nodejs' or spec['frameworks_dir'] != 'pipeline/frameworks/'
            or unit not in spec['units'] or unit in spec['route_active_units']):
        raise Hold('ORIGIN_UNIT_OUTSIDE_POLICY', 'a política não admite a unidade como origem a trocar')
    if not isinstance(base_sha, str) or SHA1.fullmatch(base_sha) is None:
        raise Hold('ORIGIN_BASE_INVALID', 'base protegida fora do formato')
    if not isinstance(detector_pin, dict) or set(detector_pin) != DETECTOR_PIN_KEYS or detector_pin['source_sha'] != base_sha:
        raise Hold('ORIGIN_DETECTOR_PIN_INVALID', 'pin do detector ou vínculo à base divergente')
    with tempfile.TemporaryDirectory(prefix='origin-transition-') as temporary:
        directory = Path(temporary)
        archive = directory / 'protected.tar'
        root = directory / 'protected'
        root.mkdir()
        try:
            subprocess.run(['git', '-C', str(trusted_dir), 'archive', '--format=tar', '-o', str(archive), base_sha],
                           capture_output=True, timeout=120, check=True, env=cov.minimal_env())
            with tarfile.open(archive) as snapshot:
                snapshot.extractall(root, filter='data')
        except (OSError, subprocess.SubprocessError, tarfile.TarError) as error:
            raise Hold('ORIGIN_PROTECTED_TREE_UNREADABLE', type(error).__name__) from None
        return _prepare_origin_transition(root, policy, base_sha, unit, detector_pin, github, now)


def _prepare_origin_transition(root, policy, base_sha, unit, detector_pin, github, now):
    import route_ci_build as d36
    import route_select as selector
    import self_healing_route_inputs as planner

    for script in (d36, selector, planner):
        loaded = Path(script.__file__)
        expected = read_regular(root / 'pipeline' / 'scripts' / loaded.name)
        if not expected or read_regular(loaded) != expected:
            raise Hold('ORIGIN_CODE_NOT_THE_BASE', loaded.name)
    capture = {'run': detector_pin['run'], 'tentativa': detector_pin['tentativa'], 'source_sha': detector_pin['source_sha'],
               'artifact_id': detector_pin['id'], 'zip_digest': detector_pin['digest']}
    # TROCAR vem de um gatilho D21-R1, sem usar a contagem de SEM_CORRECAO da D49.
    daily = planner.plan_daily(github, capture, root=root, revisao=base_sha, now=now, history=(None, None, ()))
    matches = [row for row in daily['planos'] if row.get('unidade') == unit]
    if len(matches) != 1:
        raise Hold('ORIGIN_PLAN_UNAVAILABLE', 'a releitura não retornou um plano único para a unidade')
    plan = matches[0]
    proposal, decision, proof = plan.get('proposta'), plan.get('decisao'), plan['proveniencia']
    if (plan.get('evidencia') != 'VALIDATED' or not isinstance(decision, dict) or decision.get('decisao') != 'TROCAR'
            or not isinstance(proposal, dict) or proposal != {
                'change_class': ORIGIN_TRANSITION, 'unidade': unit, 'base_sha': base_sha,
                'origem': selector.WOLFI, 'destino': selector.ROTA, 'origens_sha256': proof.get('origens_sha256'),
            } or proof.get('detector') != detector_pin or proof.get('revisao') != base_sha):
        raise Hold('ORIGIN_SWITCH_NOT_PROVED', 'a releitura autenticada não confirmou TROCAR para a mesma origem e base')

    declaration = selector.read_declaration(root / ORIGIN_DECLARATION)
    if sha256(declaration) != proposal['origens_sha256']:
        raise Hold('ORIGIN_DECLARATION_DIVERGED', 'a declaração do checkout diverge do plano')
    declared = selector.parse_declaration(declaration)
    if declared.get(unit, (selector.WOLFI,))[0] != selector.WOLFI:
        raise Hold('ORIGIN_ALREADY_CHANGED', 'a declaração já colocou a unidade fora do Wolfi')

    files, packages = {}, set()
    # stage_route e route_config só leem. São os mesmos métodos que precedem o build D36.
    work = root.parent / 'leg'
    leg = d36.Leg(root, unit, next(iter(d36.ARCHES)), None, work, work, None, None, env={})
    try:
        leg.stage_route()
        if leg.facts['inputs_sha256'] != proof.get('inputs_sha256'):
            raise Hold('ORIGIN_D36_INPUTS_DIVERGED', 'os arquivos protegidos divergem dos inputs julgados pela D36')
        for member in (unit, unit + '-dev'):
            path = f'{policy["contract"]["frameworks_dir"]}{member}.yaml'
            before = read_regular(root / path)
            if not before:
                raise Hold('ORIGIN_PAIR_UNREADABLE', path)
            text, replaced = leg.route_config(member)
            files[path] = (before, text.encode('utf-8'))
            packages.update(leg.route['swaps'][name] for name in replaced)
    except d36.Failure as error:
        raise Hold('ORIGIN_D36_INPUTS_UNREADABLE', error.kind) from None
    if not packages:
        raise Hold('ORIGIN_PAIR_HAS_NO_SWAP', unit)
    gated = set().union(*(gated for _, _, gated in selector.GATES))
    if not packages <= gated:
        raise Hold('ORIGIN_DESTINATION_GATE_MISSING', 'pacote de rota sem gate: ' + ', '.join(sorted(packages - gated)))

    updated = selector.strict_json(declaration)
    updated['units'][unit] = {'origin': selector.ROTA, 'packages': sorted(packages)}
    target = (json.dumps(updated, ensure_ascii=False, indent=2) + '\n').encode('utf-8')
    selector.parse_declaration(target)
    files[ORIGIN_DECLARATION] = (declaration, target)
    if any(not data or len(data) > min(MAX_BYTES, policy['max_file_bytes'])
           for pair in files.values() for data in pair):
        raise Hold('PACKAGE_TOO_LARGE', 'arquivo da troca vazio ou acima do limite')

    changed = sorted(path for path, (before, after) in files.items() if before != after)
    if len(changed) > policy['max_files']:
        raise Hold('ORIGIN_DIFF_OUTSIDE_POLICY', 'o diff excede o limite da política')
    return {'class': ORIGIN_TRANSITION, 'state': 'HOLD', 'unit': unit, 'base_sha': base_sha,
            'origin': selector.WOLFI, 'destination': selector.ROTA, 'origins_sha256': sha256(declaration),
            'detector': detector_pin, 'd36': _d36_evidence(proof, base_sha), 'changed': changed,
            'files': [{'path': path, 'before_sha256': sha256(before), 'sha256': sha256(after),
                       'content_b64': base64.b64encode(after).decode('ascii')}
                      for path, (before, after) in sorted(files.items())]}


def _d36_evidence(proof, base_sha):
    return {'run': proof['run_id'], 'attempt': proof['attempt'], 'source_sha': base_sha,
            'summary_sha256': proof['summary_sha256'], 'inputs_sha256': proof['inputs_sha256'],
            'artifacts': proof['d36_artifacts']}


def _read_d49_record(github, base_sha, run_id, attempt, artifact_id, zip_digest):
    import resumo_diario_publicacao as summary

    if (not all(type(value) is int and value > 0 for value in (run_id, attempt, artifact_id))
            or not isinstance(zip_digest, str) or not summary.ZIP_DIGEST.fullmatch(zip_digest)):
        raise Hold('D49_SUMMARY_PIN_INVALID', 'run, tentativa, ID ou SHA-256 do ZIP inválido')
    workflow, events, source = 'resumo-diario.yml', ('workflow_dispatch',), 'D49'
    try:
        row = summary.factory_run(github.json('GET', f'/actions/runs/{run_id}'), workflow, events, source)
        if row['id'] != run_id or row['head_sha'] != base_sha:
            raise Hold('D49_RUN_NOT_THE_BASE', 'o resumo não corresponde ao run fixado e à base protegida')
        run = summary.read_attempt(github, row, workflow, events, source, attempt)
        if (run.get('status'), run.get('conclusion')) != ('completed', 'success'):
            raise Hold('D49_RUN_NOT_SUCCESSFUL', 'a tentativa fixada do resumo não concluiu com sucesso')
        record, proof = summary.attempt_document(github, run, 'resumo-diario-record-r', 'record.json', source)
    except summary.ReadFailed as error:
        raise Hold('D49_SUMMARY_UNREADABLE', error.code) from None
    except RecursionError:
        raise Hold('D49_SUMMARY_UNREADABLE', 'JSON_ILEGIVEL') from None
    if (proof['artifact_id'], proof['zip_digest']) != (artifact_id, zip_digest):
        raise Hold('D49_SUMMARY_PIN_MISMATCH', 'o ZIP autenticado não corresponde ao pin solicitado')
    return record, proof


def build_origin_transition_from_summary(trusted_dir, base_sha, unit, github, now, *,
                                         run_id, attempt, artifact_id, zip_digest):
    """Confronta um TROCAR da D49 com o replay D36 já usado pelo verificador do pacote."""
    from resumo_diario_publicacao import DETECTION_ARTIFACT, ZIP_DIGEST

    if not isinstance(base_sha, str) or SHA1.fullmatch(base_sha) is None:
        raise Hold('ORIGIN_BASE_INVALID', 'base protegida fora do formato')
    record, summary_proof = _read_d49_record(github, base_sha, run_id, attempt, artifact_id, zip_digest)
    daily = record.get('plano_rota') if isinstance(record, dict) else None
    plans = daily.get('planos') if isinstance(daily, dict) else None
    if not isinstance(plans, list) or not all(isinstance(row, dict) and isinstance(row.get('unidade'), str) for row in plans):
        raise Hold('D49_PLAN_UNAVAILABLE', 'o recibo não contém os planos da D49')
    matches = [row for row in plans if row['unidade'] == unit]
    if len(matches) != 1:
        raise Hold('D49_PLAN_NOT_UNIQUE', 'o recibo não contém um plano único para a unidade')
    plan = matches[0]
    decision, proposal, proof = plan.get('decisao'), plan.get('proposta'), plan.get('proveniencia')
    if ((daily.get('estado'), daily.get('codigo')) != ('HOLD', 'PLANOS_EM_HOLD')
            or plan.get('registro') != 'self-healing-route-plan/v1'
            or plan.get('evidencia') != 'VALIDATED' or plan.get('estado') != 'HOLD'
            or plan.get('codigo') != 'CHANGE_CLASS_NOT_SUPPORTED'
            or not isinstance(decision, dict) or decision.get('decisao') != 'TROCAR'
            or not isinstance(proposal, dict) or proposal.get('change_class') != ORIGIN_TRANSITION
            or proposal.get('base_sha') != base_sha
            or not isinstance(proof, dict) or proof.get('revisao') != base_sha):
        raise Hold('D49_SWITCH_NOT_PROVED', 'o plano da unidade não fixa TROCAR na mesma base protegida')
    capture, detector = record.get('deteccao'), proof.get('detector')
    if (not isinstance(capture, dict) or capture.get('estado') not in ('DISPONIVEL', 'PARCIAL')
            or capture.get('source_sha') != base_sha or not isinstance(detector, dict)):
        raise Hold('D49_DETECTOR_PIN_MISMATCH', 'o recibo não tem uma captura admitida')
    run, number, identifier, digest = (capture.get(key) for key in ('run', 'tentativa', 'artifact_id', 'zip_digest'))
    if (not all(type(value) is int and value > 0 for value in (run, number, identifier))
            or not isinstance(digest, str) or not ZIP_DIGEST.fullmatch(digest)):
        raise Hold('D49_DETECTOR_PIN_MISMATCH', 'a captura do recibo não tem um pin válido')
    expected = {'run': run, 'tentativa': number, 'source_sha': base_sha, 'id': identifier,
                'nome': f'{DETECTION_ARTIFACT}{run}-a{number}', 'digest': digest}
    if package_sha256(detector) != package_sha256(expected):
        raise Hold('D49_DETECTOR_PIN_MISMATCH', 'o plano não usa o pin da captura no recibo')
    try:
        d36 = _d36_evidence(proof, base_sha)
    except KeyError:
        raise Hold('D49_D36_PIN_MISMATCH', 'o plano não contém os vínculos D36') from None
    try:
        policy = subprocess.run(['git', '-C', str(trusted_dir), 'show', f'{base_sha}:pipeline/mechanical-update/D19.json'],
                                capture_output=True, check=True, timeout=30, env=cov.minimal_env()).stdout
    except (OSError, subprocess.SubprocessError) as error:
        raise Hold('D49_POLICY_UNREADABLE', type(error).__name__) from None
    package = build_origin_transition_package(trusted_dir, policy, base_sha, unit, detector, github, now)
    expected_proposal = {'change_class': ORIGIN_TRANSITION, 'unidade': unit, 'base_sha': base_sha,
                         'origem': package['origin'], 'destino': package['destination'],
                         'origens_sha256': package['origins_sha256']}
    if (package_sha256(proposal) != package_sha256(expected_proposal)
            or proof.get('origens_sha256') != package['origins_sha256']
            or (decision.get('unidade'), decision.get('origem_atual'), decision.get('origem_destino'))
            != (unit, package['origin'], package['destination'])):
        raise Hold('D49_SWITCH_MISMATCH', 'a proposta do resumo diverge da troca reproduzida')
    if package_sha256(d36) != package_sha256(package['d36']):
        raise Hold('D49_D36_PIN_MISMATCH', 'os vínculos D36 divergem do pacote reproduzido')
    return {'result': 'HOLD', 'code': 'CHANGE_CLASS_NOT_SUPPORTED', 'summary': summary_proof,
            'package_sha256': package_sha256(package), 'package': package}


def _origin_from_summary_cli(argv):
    import resumo_diario_publicacao as summary

    parser = argparse.ArgumentParser(prog='mechanical_update_package.py origin-from-summary')
    parser.add_argument('--trusted-dir', type=Path, required=True)
    parser.add_argument('--base-sha', required=True)
    parser.add_argument('--unit', required=True)
    parser.add_argument('--summary-run', type=int, required=True)
    parser.add_argument('--summary-attempt', type=int, required=True)
    parser.add_argument('--summary-artifact-id', type=int, required=True)
    parser.add_argument('--summary-zip-digest', required=True, help='sha256:<digest do ZIP>')
    args = parser.parse_args(argv)
    try:
        out = build_origin_transition_from_summary(
            args.trusted_dir, args.base_sha, args.unit, summary._github(), datetime.now(timezone.utc),
            run_id=args.summary_run, attempt=args.summary_attempt, artifact_id=args.summary_artifact_id,
            zip_digest=args.summary_zip_digest)
    except Hold as hold:
        out = {'result': 'HOLD', 'code': hold.code, 'detail': hold.detail}
    except summary.Refused:
        out = {'result': 'HOLD', 'code': 'D49_GITHUB_UNAVAILABLE'}
    except Exception as error:  # falha fechada na fronteira da CLI
        out = {'result': 'HOLD', 'code': 'UNEXPECTED_STATE', 'detail': type(error).__name__}
    print(json.dumps(out, sort_keys=True))
    return 2


def main(argv=None, *, environ=None):
    argv = sys.argv[1:] if argv is None else argv
    if argv and argv[0] == 'origin-from-summary':
        return _origin_from_summary_cli(argv[1:])
    parser = argparse.ArgumentParser()
    parser.add_argument('--contract', type=Path, required=True)
    parser.add_argument('--produced', type=Path, required=True)
    parser.add_argument('--policy', type=Path, required=True)
    parser.add_argument('--base-sha', required=True)
    parser.add_argument('--out-dir', type=Path, required=True)
    args = parser.parse_args(argv)
    out = {'result': 'HOLD', 'reasons': []}
    try:
        package = build_package(args.contract.read_bytes(), args.produced, args.policy.read_bytes(), args.base_sha)
        digest = package_sha256(package)
        args.out_dir.mkdir(parents=True, exist_ok=True)
        (args.out_dir / 'package.json').write_text(json.dumps(package, sort_keys=True) + '\n', encoding='utf-8')
        (args.out_dir / 'package.sha256').write_text(digest + '\n', encoding='utf-8')
        out = {'result': 'PACKAGE', 'reasons': [], 'unit': package['unit'], 'version': package['version'], 'package_sha256': digest,
               'files': [f['path'] for f in package['files']]}
    except Hold as hold:
        out['reasons'].append({'code': hold.code, 'detail': hold.detail})
    except (OSError, ValueError) as exc:
        out['reasons'].append({'code': 'INPUT_UNREADABLE', 'detail': type(exc).__name__})
    except Exception as exc:  # fail closed
        out['reasons'].append({'code': 'UNEXPECTED_STATE', 'detail': type(exc).__name__})
    print(json.dumps(out, sort_keys=True))
    return 0 if out['result'] == 'PACKAGE' else 2


if __name__ == '__main__':
    sys.exit(main())
