#!/usr/bin/env python3
"""Verificador independente da elegibilidade de um PR mecânico (#218, D19-R1).

Decide, só com dados, se um PR é uma atualização estritamente mecânica da rota A: ELIGIBLE ou HOLD.
Não faz rede, não executa conteúdo do PR e não lê label, título, corpo nem autor. Falha fechada: qualquer
dado ausente, de tipo inesperado ou ambíguo, e qualquer exceção, resulta em HOLD com o motivo.

Quem chama (o workflow verificador do corte 2) entrega:

- a política, lida da ``develop`` (nunca do head do PR), e o SHA-256 dos bytes lidos;
- ``facts``: o PR (head, base, repositórios, estado), os arquivos alterados com o conteúdo antes e depois,
  os check runs do head, o SHA vigente da ``develop`` e a ``evidence`` de origem, que o verificador montou
  lendo o arquivo oficial de checksums e a assinatura do fornecedor. O gerador do PR não fornece nenhum
  desses dados: o PR é conferido contra a evidência, não contra o que ele mesmo declara.

O que a garantia cobre: o PR só troca, em arquivos da allowlist, linhas das espécies permitidas; cada linha
alterada mantém a estrutura (só versão e hashes mudam); a versão nova é maior e vem da evidência; os hashes
do tarball e do binário, por arquitetura, são exatamente os da evidência; as origens são os hosts da política;
o check obrigatório passou no head; head e base são os vigentes. O que não cobre: a verdade da evidência (o
corte 2 a produz com ``verify-release.sh``), a ausência de CVE (D46 e D41 entram como campos obrigatórios da
evidência, não são calculados aqui) e o que acontece depois do merge.
"""
import base64
import binascii
import hashlib
import json
import re
from urllib.parse import urlsplit

HEX64 = re.compile(r'[0-9a-f]{64}')
# no leading zero: 1.2.04 is not a version the vendor publishes, and it must not compare as 1.2.4
NUMBER = r'(?:0|[1-9][0-9]*)'
VERSION = re.compile(NUMBER + r'\.' + NUMBER + r'\.' + NUMBER)
KINDS = {
    'version': re.compile(r'  version: "(?P<v>' + NUMBER + r'\.' + NUMBER + r'\.' + NUMBER + ')"'),
    'epoch': re.compile(r'  epoch: [0-9]+'),
    'url': re.compile(r'  url: (?P<u>https://[^\s"\'#]+)'),
    'uri': re.compile(r'      uri: (?P<u>https://[^\s"\'#]+)'),
    'sha256': re.compile(r'      expected-sha256: (?P<h>[0-9a-f]{64})'),
    'binary': re.compile(r'        (?P<a>x86_64|aarch64)\) expected=(?P<h>[0-9a-f]{64}) ;;'),
    'comment': re.compile(r'\s*#.*'),
}
ARCH_OF_URI = (('-linux-x64.tar.xz', 'x86_64'), ('-linux-arm64.tar.xz', 'aarch64'))
# The prefixes a policy must always forbid, whatever else it lists: the workflows, the verifier and the executor, the
# identity matrix, the policy itself, the release folders and the tests. A policy that drops one is not a policy.
FORBIDDEN_FLOOR = {'.github/', 'infra/', 'policies/', 'pipeline/identity/', 'pipeline/mechanical-update/', 'pipeline/scripts/',
                   'pipeline/release/', 'tests/', 'build_tests/'}
POLICY_KEYS = {'marker', 'schema_version', 'base_ref', 'required_checks', 'required_checks_app', 'authors',
               'max_files', 'max_commits', 'max_file_bytes', 'forbidden_prefixes', 'contract', 'paths'}
CHANGE_CLASS = 'version_update'
COVERAGE_FACT_KEYS = {'pr', 'commit_details', 'checks', 'proposal', 'coverage'}
# CR, VT, FF, FS, GS, RS, NEL, LS and PS also end a line for str.splitlines and for some YAML readers.
FOREIGN_TERMINATORS = re.compile('[\r\x0b\x0c\x1c\x1d\x1e\x85\u2028\u2029]')
SHA1 = re.compile(r'[0-9a-f]{40}')
RECIPE_ENTRY = {'path', 'status', 'mode_before', 'mode_after', 'binary', 'truncated', 'before', 'after', 'before_blob', 'after_blob'}
RELEASE_ENTRY = {'path', 'status', 'mode_before', 'mode_after', 'after_b64', 'after_blob'}
RELEASE_NAMES = ('PINS', 'SHASUMS256.txt', 'SHASUMS256.txt.sig')


class Hold(Exception):
    def __init__(self, code, detail=''):
        super().__init__(code)
        self.code, self.detail = code, detail


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def blob_oid(text):
    """The git object id of a file with these exact bytes (what the tree of the PR names)."""
    data = text.encode('utf-8')
    return hashlib.sha1(b'blob %d\0' % len(data) + data).hexdigest()


def lines_of(text, what):
    """The lines of a file, split on LF only; any other line terminator is refused, so no byte hides."""
    if FOREIGN_TERMINATORS.search(text):
        raise Hold('LINE_TERMINATOR_NOT_ALLOWED', what)
    return text.split('\n')


def strict_json(raw, what):
    def unique(pairs):
        out = {}
        for key, value in pairs:
            if key in out:
                raise Hold('POLICY_INVALID' if what == 'política' else 'FACTS_INVALID', f'chave duplicada {key}')
            out[key] = value
        return out
    try:
        return json.loads(raw.decode('utf-8'), object_pairs_hook=unique,
                          parse_constant=lambda v: (_ for _ in ()).throw(Hold('FACTS_INVALID', v)))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise Hold('POLICY_INVALID' if what == 'política' else 'FACTS_INVALID', f'{what} ilegível: {exc}') from exc


def load_policy(raw):
    policy = strict_json(raw, 'política')
    ok = (isinstance(policy, dict) and set(policy) == POLICY_KEYS and policy['marker'] == 'mechanical-update-d19'
          and policy['schema_version'] == 1 and type(policy['schema_version']) is int
          and policy['base_ref'] == 'develop' and isinstance(policy['required_checks'], list)
          and policy['required_checks'] and all(isinstance(c, str) and c for c in policy['required_checks'])
          and all(type(policy[k]) is int and policy[k] > 0 for k in ('max_files', 'max_commits', 'max_file_bytes'))
          and isinstance(policy['required_checks_app'], str) and policy['required_checks_app']
          and isinstance(policy['authors'], list) and all(type(a) is int and a > 0 for a in policy['authors'])
          and isinstance(policy['forbidden_prefixes'], list)
          and all(isinstance(p, str) and p.endswith('/') for p in policy['forbidden_prefixes'])
          and FORBIDDEN_FLOOR <= set(policy['forbidden_prefixes']) and isinstance(policy['paths'], dict)
          and policy['paths'])
    if not ok:
        raise Hold('POLICY_INVALID', 'política fora do contrato')
    spec = policy['contract']
    if (not isinstance(spec, dict) or set(spec) != {'name', 'generator_versions', 'family', 'units', 'route_active_units', 'recipe', 'release_dir',
                                                  'frameworks_dir'}
            or spec['name'] != 'factory-recipe-generator-d19-v3' or not isinstance(spec['generator_versions'], list)
            or not spec['generator_versions'] or not all(isinstance(v, str) and VERSION.fullmatch(v) for v in spec['generator_versions'])
            or not isinstance(spec['family'], str) or not isinstance(spec['units'], dict) or not spec['units']
            or not all(isinstance(u, str) and isinstance(m, str) and m.isdigit() for u, m in spec['units'].items())
            or not isinstance(spec['route_active_units'], list) or not all(isinstance(u, str) for u in spec['route_active_units'])
            or len(set(spec['route_active_units'])) != len(spec['route_active_units'])
            or not set(spec['route_active_units']) <= set(spec['units'])
            or spec['recipe'].count('{major}') != 1 or spec['release_dir'].count('{major}') != 1
            or spec['release_dir'].count('{version}') != 1 or not spec['release_dir'].endswith('/')
            or not isinstance(spec['frameworks_dir'], str) or not spec['frameworks_dir'].endswith('/')
            or any(spec[k].startswith(p) for k in ('recipe', 'release_dir') for p in policy['forbidden_prefixes'] if p != 'pipeline/release/')):
        raise Hold('POLICY_INVALID', 'contrato do gerador fora do contrato da política')
    expanded = {}
    for template, rule in policy['paths'].items():
        if (not isinstance(rule, dict) or set(rule) != {'units', 'parser', 'hosts', 'kinds'}
                or rule['parser'] != 'node-melange' or not set(rule['kinds']) <= set(KINDS)
                or not rule['hosts'] or not isinstance(rule['units'], dict) or not rule['units']
                or template.count('{major}') != 1 or '..' in template or template.startswith('/') or '\\' in template):
            raise Hold('POLICY_INVALID', f'caminho {template!r} fora do contrato')
        for unit, major in rule['units'].items():
            path = template.replace('{major}', str(major))
            if (not isinstance(unit, str) or not isinstance(major, str) or not re.fullmatch(r'[0-9]+', major)
                    or path in expanded or any(path.startswith(p) for p in policy['forbidden_prefixes'])):
                raise Hold('POLICY_INVALID', f'unidade {unit!r} de {template!r} fora do contrato')
            expanded[path] = {'unit': unit, 'parser': rule['parser'], 'hosts': rule['hosts'], 'kinds': rule['kinds']}
    policy['paths'] = expanded
    return policy


def version_tuple(text):
    if not isinstance(text, str) or not VERSION.fullmatch(text):
        raise Hold('VERSION_INVALID', repr(text))
    return tuple(int(part) for part in text.split('.'))


def host_ok(url, hosts):
    parts = urlsplit(url)
    if (parts.scheme != 'https' or parts.hostname not in hosts or parts.username or parts.password
            or parts.port or parts.query or parts.fragment):
        raise Hold('ORIGIN_NOT_ALLOWED', url)


def pins(text):
    """The version and the hashes of a node melange recipe, read in the one form the recipes use."""
    found = {'version': [], 'tarball': {}, 'binary': {}}
    arch = None
    for line in lines_of(text, 'recipe'):
        if (m := KINDS['version'].fullmatch(line)):
            found['version'].append(m['v'])
        elif (m := KINDS['uri'].fullmatch(line)):
            arch = next((a for suffix, a in ARCH_OF_URI if m['u'].endswith(suffix)), None)
        elif (m := KINDS['sha256'].fullmatch(line)):
            if arch in found['tarball']:
                raise Hold('PINS_UNREADABLE', 'expected-sha256 repetido para a mesma arquitetura')
            found['tarball'][arch], arch = m['h'], None
        elif (m := KINDS['binary'].fullmatch(line)):
            if m['a'] in found['binary']:
                raise Hold('PINS_UNREADABLE', 'hash do binário repetido')
            found['binary'][m['a']] = m['h']
    if len(found['version']) != 1 or set(found['tarball']) != {'x86_64', 'aarch64'} or set(found['binary']) != {'x86_64', 'aarch64'}:
        raise Hold('PINS_UNREADABLE', 'a receita não tem exatamente uma versão e os hashes das duas arquiteturas')
    return found


def normalize(line, version):
    return HEX64.sub('{H}', line.replace(version, '{V}'))


def check_file(policy, entry, proposal):
    path = entry['path']
    rule = policy['paths'][path]
    if entry['status'] != 'modified' or entry['mode_before'] != '100644' or entry['mode_after'] != '100644':
        raise Hold('FILE_NOT_MODIFIED_IN_PLACE', f'{path}: {entry["status"]}')
    if entry['binary'] is not False or entry['truncated'] is not False:
        raise Hold('FILE_NOT_TEXT_OR_TRUNCATED', path)
    before, after = entry['before'], entry['after']
    for text, oid in ((before, entry['before_blob']), (after, entry['after_blob'])):
        if not (isinstance(text, str) and blob_oid(text) == oid):
            raise Hold('BLOB_MISMATCH', f'{path}: o conteúdo não é o objeto do repositório')
    if max(len(before.encode('utf-8')), len(after.encode('utf-8'))) > policy['max_file_bytes']:
        raise Hold('FILE_TOO_LARGE', path)
    old, new = proposal['old_version'], proposal['new_version']
    old_lines, new_lines = lines_of(before, path), lines_of(after, path)
    if len(old_lines) != len(new_lines):
        raise Hold('LINE_COUNT_CHANGED', path)
    changed = 0
    for number, (a, b) in enumerate(zip(old_lines, new_lines), 1):
        if a == b:
            continue
        changed += 1
        kind = next((k for k in rule['kinds'] if KINDS[k].fullmatch(a)), None)
        if kind is None or not KINDS[kind].fullmatch(b):
            raise Hold('LINE_KIND_NOT_ALLOWED', f'{path}:{number}')
        if normalize(a, old) != normalize(b, new):
            raise Hold('LINE_STRUCTURE_CHANGED', f'{path}:{number}')
        if kind in ('url', 'uri'):
            host_ok(KINDS[kind].fullmatch(b)['u'], rule['hosts'])
    if not changed:
        raise Hold('FILE_UNCHANGED', path)
    return pins(after)


def release_paths(policy, proposal):
    """The exact files of the release folder of the new version a mechanical update may add."""
    spec = policy['contract']
    major = spec['units'].get(proposal['unit'])
    if major is None:
        raise Hold('UNIT_MISMATCH', f'{proposal["unit"]} não é uma unidade do contrato do gerador')
    folder = spec['release_dir'].replace('{major}', major).replace('{version}', proposal['new_version'])
    return {folder + name for name in RELEASE_NAMES}


def route_active(policy, unit):
    """Whether the policy lists the unit as one whose official route is in use (the generator then emits its apko pair)."""
    return unit in policy['contract']['route_active_units']


def apko_paths(policy, proposal):
    """The two apko configurations of the unit, only when the policy says its route is active; otherwise none."""
    spec = policy['contract']
    if not route_active(policy, proposal['unit']):
        return set()
    return {spec['frameworks_dir'] + proposal['unit'] + suffix for suffix in ('.yaml', '-dev.yaml')}


def check_release_file(policy, entry, expected, *, rewritable=False):
    """A file the PR adds to the release folder: its bytes must be the ones the contract pins (a signature has no pin)."""
    path = entry['path']
    ok = (entry['status'] == 'added' and entry['mode_before'] is None) or (
        rewritable and entry['status'] == 'modified' and entry['mode_before'] == '100644')
    if not ok or entry['mode_after'] != '100644':
        raise Hold('FILE_NOT_ADDED_AS_REGULAR', path)
    try:
        data = base64.b64decode(entry['after_b64'], validate=True) if isinstance(entry['after_b64'], str) else None
    except (binascii.Error, ValueError):
        data = None
    if data is None or not data or len(data) > policy['max_file_bytes']:
        raise Hold('FILE_TOO_LARGE', path)
    if hashlib.sha1(b'blob %d\0' % len(data) + data).hexdigest() != entry['after_blob']:
        raise Hold('BLOB_MISMATCH', f'{path}: o conteúdo não é o objeto do repositório')
    if expected is not None and sha256(data) != expected:
        raise Hold('RELEASE_FILE_NOT_THE_CONTRACT', path)


def check_evidence(evidence, proposal):
    ok = (isinstance(evidence, dict) and set(evidence) == {'version', 'tarball_sha256', 'binary_sha256', 'signature',
                                                          'embedded_components', 'cve'}
          and evidence['version'] == proposal['new_version'])
    if not ok:
        raise Hold('EVIDENCE_INVALID', 'evidência de origem fora do contrato ou de outra versão')
    for key in ('tarball_sha256', 'binary_sha256'):
        value = evidence[key]
        if (not isinstance(value, dict) or set(value) != {'x86_64', 'aarch64'}
                or not all(isinstance(h, str) and HEX64.fullmatch(h) for h in value.values())):
            raise Hold('EVIDENCE_INVALID', key)
    sig = evidence['signature']
    if not isinstance(sig, dict) or set(sig) != {'verified', 'checksums_sha256'} or sig['verified'] is not True \
            or not (isinstance(sig['checksums_sha256'], str) and HEX64.fullmatch(sig['checksums_sha256'])):
        raise Hold('SIGNATURE_NOT_VERIFIED', 'assinatura ou arquivo de checksums oficial não comprovado')
    emb = evidence['embedded_components']
    if not isinstance(emb, dict) or set(emb) != {'changed', 'coverage'} or type(emb['changed']) is not bool:
        raise Hold('COVERAGE_UNKNOWN', 'D41: componentes embutidos sem estado conhecido')
    if emb['changed'] and not (isinstance(emb['coverage'], dict) and emb['coverage'].get('result') == 'COVERED'
                               and isinstance(emb['coverage'].get('assessment_sha256'), str)
                               and HEX64.fullmatch(emb['coverage']['assessment_sha256'])):
        raise Hold('COVERAGE_MISSING', 'D41: componentes embutidos mudaram sem avaliação de cobertura')
    cve = evidence['cve']
    if not isinstance(cve, dict) or set(cve) != {'regression_check', 'regressions'} \
            or cve['regression_check'] != 'DONE' or cve['regressions'] != []:
        raise Hold('CVE_REGRESSION', 'D46: verificação de regressão ausente ou com regressões')


def check_checks(policy, checks, head_sha):
    if not isinstance(checks, list) or not all(isinstance(c, dict) for c in checks):
        raise Hold('CI_INCONCLUSIVE', 'check runs ilegíveis')
    on_head = [c for c in checks if c.get('head_sha') == head_sha]
    if len(on_head) != len(checks):
        raise Hold('CI_INCONCLUSIVE', 'check run de outro SHA')
    for name in policy['required_checks']:
        runs = [c for c in on_head if c.get('name') == name]
        if len(runs) != 1:
            raise Hold('CI_INCONCLUSIVE', f'{name}: {len(runs)} execuções no head')
        if runs[0].get('app_slug') != policy['required_checks_app']:
            raise Hold('CI_INCONCLUSIVE', f'{name}: check de outra identidade ({runs[0].get("app_slug")!r})')
    for c in on_head:
        if c.get('status') != 'completed':
            raise Hold('CI_INCONCLUSIVE', f'{c.get("name")}: {c.get("status")}')
        if c.get('conclusion') != 'success':
            raise Hold('CI_FAILED', f'{c.get("name")}: {c.get("conclusion")}')


COMMIT_KEYS = {'sha', 'author_id', 'committer_id', 'message', 'parents', 'files'}
CO_AUTHOR = re.compile(r'(?im)^\s*co-authored-by\s*:')


def check_commits(policy, details, expected, allowed_paths, head_sha):
    """Every commit of the PR, not only its final diff: a commit added and reverted still goes into the history.

    Each commit is by the automation account (author and committer), has one parent, names no co-author, and touches
    only files the mechanical update may touch. The final diff cannot show a forbidden file that a later commit
    reverted; the commit that added it can."""
    if not isinstance(details, list) or len(details) != expected or not details:
        raise Hold('COMMITS_INCOMPLETE', 'os commits lidos não são os do PR')
    if not isinstance(details[-1], dict) or details[-1].get('sha') != head_sha:
        raise Hold('COMMITS_NOT_THE_HEAD', 'o último commit lido não é o head do PR')
    seen = set()
    for commit in details:
        if not isinstance(commit, dict) or set(commit) != COMMIT_KEYS:
            raise Hold('FACTS_INVALID', 'commit fora do contrato')
        sha = commit['sha']
        if not isinstance(sha, str) or not SHA1.fullmatch(sha) or sha in seen:
            raise Hold('FACTS_INVALID', 'SHA de commit inválido ou repetido')
        seen.add(sha)
        if type(commit['parents']) is not int or commit['parents'] != 1:
            raise Hold('COMMIT_NOT_LINEAR', f'{sha[:12]}: {commit["parents"]!r} pais')
        for key in ('author_id', 'committer_id'):
            if type(commit[key]) is not int or commit[key] not in policy['authors']:
                raise Hold('COMMIT_AUTHOR_NOT_ALLOWED', f'{sha[:12]}: {key}')
        if not isinstance(commit['message'], str) or CO_AUTHOR.search(commit['message']):
            raise Hold('COMMIT_HAS_CO_AUTHOR', sha[:12])
        if (not isinstance(commit['files'], list) or not all(isinstance(f, str) for f in commit['files'])
                or not commit['files'] or not set(commit['files']) <= allowed_paths):
            raise Hold('COMMIT_TOUCHES_OUTSIDE_THE_UPDATE', f'{sha[:12]}: arquivos fora dos que a atualização pode tocar')


def check_pr(policy, pr):
    keys = {'number', 'state', 'draft', 'merged', 'base_ref', 'head_sha', 'base_sha', 'develop_sha',
            'head_repo_id', 'base_repo_id', 'head_ref', 'author_id', 'changed_files', 'commits'}
    if not isinstance(pr, dict) or set(pr) != keys:
        raise Hold('FACTS_INVALID', 'PR fora do contrato')
    sha = re.compile(r'[0-9a-f]{40}')
    if not all(isinstance(pr[k], str) and sha.fullmatch(pr[k]) for k in ('head_sha', 'base_sha', 'develop_sha')) \
            or type(pr['number']) is not int or pr['number'] < 1:
        raise Hold('FACTS_INVALID', 'SHAs ou número do PR')
    if pr['state'] != 'open' or pr['merged'] is not False or pr['draft'] is not False:
        raise Hold('PR_NOT_OPEN', f'state={pr["state"]} draft={pr["draft"]} merged={pr["merged"]}')
    if pr['base_ref'] != policy['base_ref']:
        raise Hold('BASE_REF_DIFFERENT', pr['base_ref'])
    if pr['head_repo_id'] != pr['base_repo_id'] or type(pr['head_repo_id']) is not int:
        raise Hold('HEAD_FROM_ANOTHER_REPOSITORY', 'fork ou repositório desconhecido')
    if pr['base_sha'] != pr['develop_sha']:
        raise Hold('BASE_NOT_CURRENT', 'a base do PR não é a develop vigente')
    if type(pr['author_id']) is not int or pr['author_id'] not in policy['authors']:
        raise Hold('AUTHOR_NOT_ALLOWED', 'o autor do PR não é a identidade de automação da política')
    if type(pr['changed_files']) is not int or type(pr['commits']) is not int or not 1 <= pr['commits'] <= policy['max_commits']:
        raise Hold('FACTS_INVALID', 'contagem de arquivos ou de commits fora do contrato')


# The class coverage_evidence is ON since the Owner's registered act 7 (#36/7371873320), after the corrective, the reviews, the integration and the proof of
# functioning on the hosted runner. This is the class's own switch: the merge switch MECHANICAL_UPDATE_ENABLED is the recipe update's, stays off until its own
# bootstrap and gates (#241), and nothing is opened or merged while it is off. Turning this back to False ends every decision of the class in HOLD CLASS_NOT_ENABLED.
COVERAGE_CLASS_ENABLED = True


def decide_coverage(policy, facts, pr):
    """The class coverage_evidence (#218, act 7/8): eligible only on the bytes the protected code recomputed (mechanical_update_coverage.check).

    The same controls of the recipe update stay (author, commits, checks, the branch of the opener); only the file rules are the class's own."""
    if COVERAGE_CLASS_ENABLED is not True:
        raise Hold('CLASS_NOT_ENABLED', 'a classe coverage_evidence só liga com o ato 7 do Owner registrado')
    import mechanical_update_coverage as cov  # a late import: the module of the class imports the Hold of this one
    proposal = facts['proposal']
    if not isinstance(proposal, dict) or set(proposal) != {'unit', 'old_version', 'new_version', 'change_class'}:
        raise Hold('FACTS_INVALID', 'proposta fora do contrato')
    if proposal['change_class'] != cov.CLASS:
        raise Hold('CHANGE_CLASS_NOT_SUPPORTED', str(proposal['change_class']))
    unit, old, new = proposal['unit'], proposal['old_version'], proposal['new_version']
    if unit not in policy['contract']['units'] or not isinstance(old, str) or not isinstance(new, str):
        raise Hold('UNIT_MISMATCH', f'{unit} não é uma unidade do contrato do gerador')
    detail = facts['coverage']
    if not isinstance(detail, dict) or (detail.get('unit'), detail.get('version'), detail.get('old_version')) != (unit, new, old):
        raise Hold('FACTS_INVALID', 'a proposta e os fatos da classe não são da mesma unidade e versões')
    if not version_tuple(new) > version_tuple(old):
        raise Hold('VERSION_NOT_NEWER', f'{old} -> {new}')
    # the opener creates exactly this branch and no other; a PR from any other head is not its work
    if pr['head_ref'] != cov.head_ref(unit, new):
        raise Hold('HEAD_REF_NOT_THE_OPENER', f'o head do PR é {pr["head_ref"]!r}')
    paths = cov.check(unit, detail)
    if pr['changed_files'] != len(detail['changed']):
        raise Hold('FILES_INCOMPLETE', f'o PR altera {pr["changed_files"]} arquivos e os fatos trazem {len(detail["changed"])}')
    check_commits(policy, facts['commit_details'], pr['commits'], set(paths), pr['head_sha'])
    check_checks(policy, facts['checks'], pr['head_sha'])
    checks = facts['checks']
    return {'decision': 'ELIGIBLE', 'unit': unit, 'old_version': old, 'new_version': new, 'files': paths, 'author_id': pr['author_id'],
            'checks': sorted((c['name'], c['conclusion']) for c in checks),
            'capture': detail['capture']}  # the capture the files were recomputed from, validated by cov.check: the next consumer compares it with the PR


def decide(policy_raw, facts_raw):
    """The decision for one PR. Never raises: every failure is a HOLD with its code."""
    result = {'decision': 'HOLD', 'reasons': [], 'policy_sha256': sha256(policy_raw), 'facts_sha256': sha256(facts_raw)}
    try:
        policy = load_policy(policy_raw)
        facts = strict_json(facts_raw, 'fatos')
        coverage = isinstance(facts, dict) and set(facts) == COVERAGE_FACT_KEYS  # the class coverage_evidence has its own, closed, set of facts
        if not isinstance(facts, dict) or (not coverage and set(facts) != {'pr', 'files', 'commit_details', 'checks', 'proposal', 'evidence',
                                                                           'contract_files', 'contract_optional'}):
            raise Hold('FACTS_INVALID', 'fatos fora do contrato')
        pr = facts['pr']
        check_pr(policy, pr)
        result.update(pr=pr['number'], head_sha=pr['head_sha'], base_sha=pr['base_sha'])
        if coverage:
            result.update(decide_coverage(policy, facts, pr))
            return result
        proposal = facts['proposal']
        if not isinstance(proposal, dict) or set(proposal) != {'unit', 'old_version', 'new_version', 'change_class'}:
            raise Hold('FACTS_INVALID', 'proposta fora do contrato')
        if proposal['change_class'] != CHANGE_CLASS:
            raise Hold('CHANGE_CLASS_NOT_SUPPORTED', str(proposal['change_class']))
        if not version_tuple(proposal['new_version']) > version_tuple(proposal['old_version']):
            raise Hold('VERSION_NOT_NEWER', f'{proposal["old_version"]} -> {proposal["new_version"]}')
        contract_files = facts['contract_files']
        if (not isinstance(contract_files, dict) or not contract_files
                or not all(isinstance(k, str) and (v is None or (isinstance(v, str) and HEX64.fullmatch(v)))
                           for k, v in contract_files.items())):
            raise Hold('FACTS_INVALID', 'contract_files fora do contrato')
        apko = apko_paths(policy, proposal)
        optional = facts['contract_optional']
        if not isinstance(optional, list) or not all(isinstance(p, str) for p in optional) or not set(optional) <= apko:
            raise Hold('FACTS_INVALID', 'contract_optional só pode nomear as configurações apko da unidade')
        allowed_release = release_paths(policy, proposal) | apko
        files = facts['files']
        # the limit is per kind of PR: the recipe and the three release files, plus the apko pair of a route-active unit
        if (not isinstance(files, list) or not files or len(files) > policy['max_files'] + len(apko)
                or not all(isinstance(f, dict) and set(f) in (RECIPE_ENTRY, RELEASE_ENTRY) for f in files)):
            raise Hold('FILES_INVALID', 'lista de arquivos vazia, grande ou fora do contrato')
        if pr['changed_files'] != len(files):
            raise Hold('FILES_INCOMPLETE', f'o PR altera {pr["changed_files"]} arquivos e os fatos trazem {len(files)}')
        paths = [f['path'] for f in files]
        if len(set(paths)) != len(paths):
            raise Hold('FILES_INVALID', 'caminho repetido')
        for path in paths:
            if not isinstance(path, str):
                raise Hold('FORBIDDEN_PATH', str(path))
            if path in allowed_release:
                continue
            if any(path.startswith(p) for p in policy['forbidden_prefixes']):
                raise Hold('FORBIDDEN_PATH', path)
            if path not in policy['paths']:
                raise Hold('OUTSIDE_ALLOWLIST', path)
            if policy['paths'][path]['unit'] != proposal['unit']:
                raise Hold('UNIT_MISMATCH', path)
        if set(paths) - set(contract_files) or not set(contract_files) - set(paths) <= set(optional):
            raise Hold('FILES_NOT_THE_CONTRACT', 'o PR e o contrato do gerador não têm os mesmos arquivos')
        # the opener (#218) creates exactly this branch and no other; a PR from any other head is not its work
        if pr['head_ref'] != f'mechanical/{proposal["unit"]}-{proposal["new_version"]}':
            raise Hold('HEAD_REF_NOT_THE_OPENER', f'o head do PR é {pr["head_ref"]!r}')
        check_commits(policy, facts['commit_details'], pr['commits'],
                      allowed_release | {policy['contract']['recipe'].replace('{major}', policy['contract']['units'][proposal['unit']])}, pr['head_sha'])
        check_evidence(facts['evidence'], proposal)
        for entry in files:
            if entry['path'] in allowed_release:
                check_release_file(policy, entry, contract_files[entry['path']], rewritable=entry['path'] in apko)
                continue
            if set(entry) != RECIPE_ENTRY:
                raise Hold('FILES_INVALID', f'{entry["path"]}: a receita não traz texto antes e depois')
            new_pins = check_file(policy, entry, proposal)
            if new_pins['version'] != [proposal['new_version']] or pins(entry['before'])['version'] != [proposal['old_version']]:
                raise Hold('VERSION_MISMATCH', entry['path'])
            if contract_files[entry['path']] is None or sha256(entry['after'].encode('utf-8')) != contract_files[entry['path']]:
                raise Hold('RECIPE_NOT_THE_CONTRACT', entry['path'])
            if new_pins['tarball'] != facts['evidence']['tarball_sha256'] \
                    or new_pins['binary'] != facts['evidence']['binary_sha256']:
                raise Hold('HASH_MISMATCH', entry['path'])
        check_checks(policy, facts['checks'], pr['head_sha'])
        result.update(decision='ELIGIBLE', unit=proposal['unit'], old_version=proposal['old_version'],
                      new_version=proposal['new_version'], files=sorted(paths),
                      author_id=pr['author_id'], checks=sorted((c['name'], c['conclusion']) for c in facts['checks']))
    except Hold as hold:
        result['reasons'].append({'code': hold.code, 'detail': hold.detail})
    except Exception as exc:  # fail closed on any state the code did not foresee
        result['reasons'].append({'code': 'UNEXPECTED_STATE', 'detail': type(exc).__name__})
    return result
