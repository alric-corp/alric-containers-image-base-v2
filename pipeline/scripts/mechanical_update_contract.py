#!/usr/bin/env python3
"""Consome o contrato ``factory-recipe-generator-d19-v3`` do gerador (#255) para o PR mecânico (#218, corte 2).

O gerador (``pipeline/recipe_generator``, da OP 3) produz, a partir de um commit de confiança e da árvore
candidata, os arquivos exatos de uma atualização. Este módulo não o executa nem o reimplementa: lê o JSON que
ele imprime, confere o formato fechado e devolve o que o verificador precisa, sem importar nada do gerador.

O que este módulo garante: o contrato é do esquema 3, de uma versão do gerador que a política aceita, diz
``ELIGIBLE`` com todos os gates do gerador em ``PASS``, foi produzido para o commit de confiança que o chamador
observou na API (a base protegida), e cada ``artifacts[].sha256`` é o SHA-256 do próprio ``content``. Devolve o
conjunto exato de caminhos e SHA-256 que o PR deve ter: os artefatos e o manifesto (``release_lock``). A assinatura
entra por caminho exato e sem hash (``None``): o gerador a verificou na própria árvore que o job lhe deu. A comparação usa só ``artifacts[].sha256`` e ``release_lock``, nunca o
``provenance_sha256`` (ele inclui as versões do GnuPG do ambiente).

O que não garante: que o gerador rodou a partir do código confiável (é do workflow), que a assinatura é válida (é
do gerador) e que os gates a jusante passaram: ``downstream_gates_required`` segue pendente (TRUST, SCAN,
``D41_VERDICT``, ``BINARY_HASHES``, ``BUILD_FETCH``) e ``ELIGIBLE`` não os cumpre.
"""
import hashlib
import re

from mechanical_update_eligibility import VERSION, Hold, strict_json

CONTRACT = 'factory-recipe-generator-d19-v3'
SHA256 = re.compile(r'[0-9a-f]{64}')
SHA1 = re.compile(r'[0-9a-f]{40}')
TOP_KEYS = {'schema_version', 'contract', 'generator_version', 'family', 'unit', 'upstream_version',
            'd21_window_independent', 'trust_commit', 'trust_binding', 'candidate_tree_checked', 'eligibility', 'template_identity',
            'artifacts', 'release_lock', 'provenance_report', 'pins_verification'}
ELIGIBILITY_KEYS = {'status', 'eligible', 'reason_code', 'gates', 'gates_verified', 'downstream_gates_required', 'detail',
                    'hold_required', 'refused'}
ARTIFACT_KEYS = {'path', 'kind', 'sha256', 'bytes', 'content'}
# The fields of the lock this consumer reads. The lock may carry others (the generator changed its signature
# fields without changing the contract name or schema), so the lock is a required subset, not a closed set, and
# nothing here depends on a signature field of the lock or of the provenance report.
LOCK_REQUIRED = {'architectures', 'family', 'generator_version', 'manifest_sha256', 'melange_yaml_sha256', 'pins_sha256',
                 'template_identity', 'trust_commit', 'unit', 'upstream_version', 'lock_sha256'}
ARCH_KEYS = {'melange_arch', 'platform', 'tarball_name', 'download_url', 'tarball_sha256', 'binary_sha256'}
# v3 (decision 7158208433): the generator no longer claims to have verified its own trust root or its own code. Those
# two gates are only DECLARED (checked against the trust commit the caller named, never counted as verified), and
# TRUST_BINDING is a downstream gate that THIS wrapper satisfies: it authenticates the trust commit as the protected
# base observed on the API (``trust_commit == base``) before a contract is accepted at all.
DOWNSTREAM = {'BINARY_HASHES', 'BUILD_FETCH', 'D41_VERDICT', 'SCAN', 'TRUST', 'TRUST_BINDING'}
DECLARED_GATES = {'TRUST_ROOT', 'GENERATOR_CODE'}
# The gates the generator itself verifies (docs of #255, section 3.1). All must be PASS for ELIGIBLE.
PASS_GATES = {'CANDIDATE_TREE', 'ORIGIN_URLS', 'ARCHITECTURES', 'DEPENDENCIES', 'SIGNATURE', 'CHECKSUMS', 'TEMPLATES',
              'PINS_CHECK', 'D41_EVIDENCE', 'D46_NON_REGRESSION'}
# Informational, never counted as approved and never satisfying another gate: what a collector observed of the
# download path. The generator run by the verifier passes no acquisition records, so its contract is always NOT_OBSERVED
# (the default of ``check``). The ``produce`` job runs the generator with the records its own protected collector wrote
# (``release_evidence.py montar``) and asks ``check`` for RECORDED_BY_COLLECTOR, which the generator emits only when all
# four artifact URLs have a record; a partial record is NOT_OBSERVED and is refused there. Never any other state, and the
# gate stays unverified in both: it is a record, not an approval.
INFORMATIONAL = {'ACQUISITION_PATH': 'NOT_OBSERVED'}
OBSERVED_PATH_STATES = ('NOT_OBSERVED', 'RECORDED_BY_COLLECTOR')
TRUST_BINDING = 'CALLER_ASSERTED'
KINDS_ALLOWED = {'melange_recipe', 'release_pins', 'apko_config'}


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def parse(raw):
    contract = strict_json(raw, 'contrato')
    if not isinstance(contract, dict) or set(contract) != TOP_KEYS:
        raise Hold('CONTRACT_INVALID', 'o contrato não tem os campos exatos do esquema 3')
    return contract


def check(contract, *, spec, trust_commit, observed_path='NOT_OBSERVED'):
    """Validate the contract for one unit against the policy ``spec`` and the trust commit observed on the API."""
    if (contract['contract'] != CONTRACT or contract['schema_version'] != 3 or type(contract['schema_version']) is not int
            or contract['generator_version'] not in spec['generator_versions']):
        raise Hold('CONTRACT_VERSION_NOT_ACCEPTED', f'{contract["contract"]} {contract["schema_version"]} {contract["generator_version"]}')
    if not isinstance(trust_commit, str) or not SHA1.fullmatch(trust_commit) or contract['trust_commit'] != trust_commit:
        raise Hold('TRUST_COMMIT_MISMATCH', 'o contrato não foi produzido para a base protegida observada')
    if contract['trust_binding'] != TRUST_BINDING:
        raise Hold('CONTRACT_INVALID', 'trust_binding não é CALLER_ASSERTED')
    if contract['candidate_tree_checked'] is not True or contract['d21_window_independent'] is not True:
        raise Hold('CONTRACT_NOT_CHECKED', 'árvore candidata não conferida ou janela D21 não independente')
    unit = contract['unit']
    if unit not in spec['units'] or contract['family'] != spec['family']:
        raise Hold('UNIT_NOT_ACCEPTED', str(unit))
    version = contract['upstream_version']
    if not isinstance(version, str) or not VERSION.fullmatch(version):
        raise Hold('CONTRACT_INVALID', 'versão fora do formato')
    el = contract['eligibility']
    if not isinstance(el, dict) or set(el) != ELIGIBILITY_KEYS:
        raise Hold('CONTRACT_INVALID', 'eligibility fora do esquema')
    if el['status'] != 'ELIGIBLE' or el['eligible'] is not True or el['reason_code'] != 'ELIGIBLE':
        raise Hold('GENERATOR_NOT_ELIGIBLE', f'{el.get("status")} {el.get("reason_code")}')
    if el['hold_required'] is not False or el['refused'] is not False or not isinstance(el['detail'], str):
        raise Hold('CONTRACT_INVALID', 'eligibility.hold_required, refused ou detail fora do esquema')
    gates, verified = el['gates'], el['gates_verified']
    if (not isinstance(gates, dict) or not isinstance(verified, dict) or set(gates) != set(verified)
            or set(gates) != PASS_GATES | DECLARED_GATES | DOWNSTREAM | set(INFORMATIONAL)):
        raise Hold('GATES_INCOHERENT', 'os gates do gerador não são o conjunto exato do esquema 3')
    if observed_path not in OBSERVED_PATH_STATES:
        raise Hold('GATES_INCOHERENT', f'estado de caminho de aquisição não previsto: {observed_path!r}')
    for gate, state in gates.items():
        expected = ('PASS' if gate in PASS_GATES else 'DECLARED' if gate in DECLARED_GATES
                    else observed_path if gate in INFORMATIONAL else 'REQUIRED_DOWNSTREAM')
        if state != expected or verified[gate] is not (gate in PASS_GATES):
            raise Hold('GATES_INCOHERENT', f'{gate}: {state}, verificado {verified[gate]!r}; esperado {expected}')
    pending = el['downstream_gates_required']
    if not isinstance(pending, list) or set(pending) != DOWNSTREAM or len(pending) != len(DOWNSTREAM):
        raise Hold('DOWNSTREAM_GATES_CHANGED', 'os gates a jusante exigidos não são os esperados (inclui TRUST_BINDING)')
    lock = contract['release_lock']
    if not isinstance(lock, dict) or not LOCK_REQUIRED <= set(lock):
        raise Hold('CONTRACT_INVALID', 'release_lock fora do esquema')
    for key in ('lock_sha256', 'manifest_sha256', 'pins_sha256', 'melange_yaml_sha256'):
        if not isinstance(lock[key], str) or not SHA256.fullmatch(lock[key]):
            raise Hold('CONTRACT_INVALID', f'release_lock.{key}')
    if (lock['trust_commit'] != trust_commit or lock['unit'] != unit or lock['upstream_version'] != version
            or lock['family'] != contract['family'] or lock['generator_version'] != contract['generator_version']
            or lock['template_identity'] != contract['template_identity']):
        raise Hold('LOCK_MISMATCH', 'o release_lock descreve outra unidade, versão, base ou gerador')
    archs = lock['architectures']
    if not isinstance(archs, dict) or set(archs) != {'amd64', 'arm64'}:
        raise Hold('CONTRACT_INVALID', 'release_lock.architectures')
    for arch in archs.values():
        if (not isinstance(arch, dict) or set(arch) != ARCH_KEYS
                or not all(isinstance(arch[k], str) and SHA256.fullmatch(arch[k]) for k in ('tarball_sha256', 'binary_sha256'))):
            raise Hold('CONTRACT_INVALID', 'release_lock.architectures')
    if {a['melange_arch'] for a in archs.values()} != {'x86_64', 'aarch64'}:
        raise Hold('CONTRACT_INVALID', 'arquiteturas do lock repetidas ou ausentes')
    artifacts = contract['artifacts']
    if not isinstance(artifacts, list) or not artifacts:
        raise Hold('CONTRACT_INVALID', 'artifacts vazio')
    files = {}
    for art in artifacts:
        if not isinstance(art, dict) or set(art) != ARTIFACT_KEYS:
            raise Hold('CONTRACT_INVALID', 'artefato fora do esquema')
        if art['kind'] not in KINDS_ALLOWED:
            raise Hold('ARTIFACT_KIND_NOT_ALLOWED', str(art['kind']))
        content = art['content']
        if (not isinstance(content, str) or not isinstance(art['path'], str) or art['path'] in files
                or sha256(content.encode('utf-8')) != art['sha256'] or art['bytes'] != len(content.encode('utf-8'))):
            raise Hold('ARTIFACT_HASH_MISMATCH', str(art['path']))
        files[art['path']] = (art['kind'], art['sha256'])
    apko = {p: sha for p, (kind, sha) in files.items() if kind == 'apko_config'}
    wanted = {spec['frameworks_dir'] + name for name in (unit + '.yaml', unit + '-dev.yaml')}
    active = unit in spec['route_active_units']
    # the pair of a route-active unit is exactly the two files of the unit; any other unit has none
    if set(apko) != (wanted if active else set()):
        raise Hold('ARTIFACT_PATH_NOT_ALLOWED', 'as configurações apko não são o par exato de uma unidade de rota ativa')
    recipe_paths = [p for p, (kind, _) in files.items() if kind == 'melange_recipe']
    pins_paths = [p for p, (kind, _) in files.items() if kind == 'release_pins']
    major = spec['units'][unit]
    release_dir = spec['release_dir'].replace('{major}', major).replace('{version}', version)
    if recipe_paths != [spec['recipe'].replace('{major}', major)] or pins_paths != [release_dir + 'PINS']:
        raise Hold('ARTIFACT_PATH_NOT_ALLOWED', 'os caminhos não são os padrões exatos da política')
    if files[recipe_paths[0]][1] != lock['melange_yaml_sha256'] or files[pins_paths[0]][1] != lock['pins_sha256']:
        raise Hold('LOCK_MISMATCH', 'o release_lock não fixa os mesmos bytes dos artefatos')
    expected = {path: sha for path, (_, sha) in files.items()}
    expected[release_dir + 'SHASUMS256.txt'] = lock['manifest_sha256']
    # The signature file is candidate data. Its bytes are not pinned by the contract: the generator verified the
    # signature over the manifest in the very tree the verify job gives it, so the file must be exactly there, added.
    expected[release_dir + 'SHASUMS256.txt.sig'] = None
    return {'unit': unit, 'version': version, 'files': expected, 'apko': apko, 'lock_sha256': lock['lock_sha256'],
            'recipe': recipe_paths[0], 'release_dir': release_dir, 'architectures': archs,
            'coverage_assessment_sha256': lock.get('coverage_assessment_sha256'), 'manifest_sha256': lock['manifest_sha256']}


def evidence_from(contract, checked):
    """The origin evidence the verifier compares the PR with, taken from the lock and the gates of the generator.

    ``signature.verified`` is the generator's SIGNATURE gate, and the checksums are the manifest the lock pins.
    ``embedded_components.coverage.result`` is ``COVERED`` only when the generator's D41_EVIDENCE gate passed: it
    means "the approved assessment is bound to these binaries", not the D41 verdict, which stays downstream
    (D41_VERDICT). ``cve.regression_check`` is ``DONE`` only when D46_NON_REGRESSION passed.
    """
    gates = contract['eligibility']['gates']
    archs = {a['melange_arch']: a for a in checked['architectures'].values()}
    assessment = checked['coverage_assessment_sha256']
    if not isinstance(assessment, str) or not SHA256.fullmatch(assessment):
        raise Hold('CONTRACT_INVALID', 'release_lock.coverage_assessment_sha256')
    return {'version': checked['version'],
            'tarball_sha256': {k: archs[k]['tarball_sha256'] for k in ('x86_64', 'aarch64')},
            'binary_sha256': {k: archs[k]['binary_sha256'] for k in ('x86_64', 'aarch64')},
            'signature': {'verified': gates['SIGNATURE'] == 'PASS', 'checksums_sha256': checked['manifest_sha256']},
            'embedded_components': {'changed': True, 'coverage': {
                'result': 'COVERED' if gates['D41_EVIDENCE'] == 'PASS' else 'ABSENT', 'assessment_sha256': assessment}},
            'cve': {'regression_check': 'DONE' if gates['D46_NON_REGRESSION'] == 'PASS' else 'ABSENT', 'regressions': []}}
