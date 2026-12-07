#!/usr/bin/env python3
"""O job ``verify`` do PR mecânico (#218, corte 2): coleta os fatos, roda o gerador e decide. Só leitura, sem segredo.

Roda a partir do checkout da ``develop`` no SHA que a API mostrou (código do gerador, política e verificador). A
árvore do PR é lida como **dados**: aqui nada dela é importado nem executado. O token é o de leitura do run
(``contents``, ``pull-requests`` e ``checks`` em leitura); a credencial de merge nunca chega a este job, e
``ReadApi`` recusa o método de merge.

O que faz, nesta ordem, e o que é HOLD:

1. lê o PR e a ponta vigente da ``develop`` pela API; o SHA da base protegida é a base do PR, e é o commit de
   confiança que o gerador recebe (``--trust-commit``);
2. lista os arquivos do PR e, de cada lado, o modo e o conteúdo lidos dos objetos git do repositório;
3. executa o gerador do commit de confiança sobre a árvore candidata, num processo sem token, e lê o contrato
   ``factory-recipe-generator-d19-v3`` com ``mechanical_update_contract``;
4. monta os ``facts`` (a classe de mudança é ``version_update`` porque é a do contrato, não um campo do PR) e chama
   ``mechanical_update_eligibility.decide``;
5. relê o PR no fim: head, base e ``develop`` iguais aos do início, ou HOLD (``MOVED_DURING_VERIFICATION``).

A classe ``coverage_evidence`` (head ``mechanical/<unidade>-coverage-<versão>``, só da rota do binário oficial) tem a sua coleta, ``collect_coverage``:
os arquivos do PR são lidos dos objetos git do head e comparados byte a byte com os que o código protegido recalcula (``mechanical_update_coverage``);
a candidata é dado, e nada do PR roda. Ligada ao ato 7: o ``MECHANICAL_UPDATE_ENABLED`` segue desligado e nada aqui aprova.

Não cobre: a verdade do contrato (é do gerador e da assinatura), o merge (é do job ``merge``) e os gates a jusante.
"""
import argparse
import base64
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

import mechanical_update_contract as contract_mod
import mechanical_update_capture as cap
import mechanical_update_coverage as cov
import mechanical_update_eligibility as elig
from mechanical_update_eligibility import Hold, apko_paths, decide, load_policy, pins, release_paths, route_active, sha256
from mechanical_update_merge import GitHubApi, decision_sha256

PAGE = 100
MAX_FILE_PAGES = 5
GENERATOR_TIMEOUT = 300
UNREADABLE = 'unreadable'


class ReadApi(GitHubApi):
    """Read-only GitHub access for the verify job; there is no way to merge from here."""

    def merge(self, number, sha):
        raise Hold('READ_ONLY_API', 'o job verify não escreve')

    def pull_details(self, number):
        data = self._call(f'pulls/{self._number(number)}')
        return {'number': data['number'], 'state': data['state'], 'draft': data['draft'], 'merged': data['merged'],
                'base_ref': data['base']['ref'], 'head_sha': data['head']['sha'], 'base_sha': data['base']['sha'],
                'head_repo_id': (data['head'].get('repo') or {}).get('id'), 'base_repo_id': data['base']['repo']['id'],
                'head_ref': data['head']['ref'],
                'author_id': (data.get('user') or {}).get('id'), 'changed_files': data['changed_files'],
                'commits': data['commits'], 'body': data.get('body') or ''}

    def workflow_run(self, run_id, attempt):
        """The run of the producer of the capture, in the attempt the caller named (read only)."""
        return self._call(f'actions/runs/{self._number(run_id)}/attempts/{self._number(attempt)}')

    def run_artifacts(self, run_id):
        """The artifacts of that run (one page: the producer publishes one, so more than a page is no capture)."""
        data = self._call(f'actions/runs/{self._number(run_id)}/artifacts?per_page={PAGE}')
        artifacts = data.get('artifacts') if isinstance(data, dict) else None
        if not isinstance(artifacts, list) or data.get('total_count') != len(artifacts):
            raise Hold('CAPTURE_ARTIFACT_NOT_FOUND', 'a lista de artifacts do run não cabe em uma página')
        return artifacts

    def pr_files(self, number):
        files, expected = [], None
        for page in range(1, MAX_FILE_PAGES + 1):
            got = self._call(f'pulls/{self._number(number)}/files?per_page={PAGE}&page={page}')
            files += [{'path': f['filename'], 'status': f['status'], 'previous': f.get('previous_filename')} for f in got]
            if len(got) < PAGE:
                return files
        raise Hold('FILES_INCOMPLETE', 'mais arquivos que o limite de páginas')

    def pr_commits(self, number, expected):
        """Each commit of the PR with its authors, parents, message and files: the history, not only the final diff."""
        listed, details = [], []
        for page in range(1, 3):
            got = self._call(f'pulls/{self._number(number)}/commits?per_page={PAGE}&page={page}')
            listed += got
            if len(got) < PAGE:
                break
        if len(listed) != expected:
            raise Hold('COMMITS_INCOMPLETE', f'{len(listed)} commits lidos, o PR tem {expected}')
        for item in listed:
            commit = self._call(f'commits/{self._sha(item["sha"])}')
            files = commit.get('files') or []
            if len(files) >= 300:
                raise Hold('COMMITS_INCOMPLETE', 'commit com arquivos demais para ser lido por inteiro')
            details.append({'sha': commit['sha'], 'author_id': (commit.get('author') or {}).get('id'),
                            'committer_id': (commit.get('committer') or {}).get('id'),
                            'message': commit['commit']['message'], 'parents': len(commit['parents']),
                            'files': [f['filename'] for f in files]})
        return details

    def entry(self, commit_sha, path):
        """The mode, type and object id of ``path`` at a commit, walking the trees one level at a time."""
        node = self._call(f'git/commits/{self._sha(commit_sha)}')['tree']['sha']
        parts = path.split('/')
        for i, name in enumerate(parts):
            tree = self._call(f'git/trees/{self._sha(node)}')
            if tree.get('truncated'):
                raise Hold('API_INVALID_RESPONSE', 'árvore truncada')
            found = [e for e in tree['tree'] if e['path'] == name]
            if not found:
                return None
            node_entry = found[0]
            if i == len(parts) - 1:
                return {'mode': node_entry['mode'], 'type': node_entry['type'], 'sha': node_entry['sha']}
            if node_entry['type'] != 'tree':
                return None
            node = node_entry['sha']
        return None

    def blob(self, sha):
        data = self._call(f'git/blobs/{self._sha(sha)}')
        if data.get('encoding') != 'base64':
            raise Hold('API_INVALID_RESPONSE', 'blob sem base64')
        return base64.b64decode(data['content'])


def run_generator(trusted_dir, candidate_dir, trust_commit, unit, active=False, runner=subprocess.run):
    """The generator of the trusted checkout on the candidate tree: no token, no network, no candidate code."""
    env = {'PATH': os.environ.get('PATH', '/usr/bin:/bin'), 'PYTHONPATH': str(trusted_dir), 'PYTHONDONTWRITEBYTECODE': '1',
           'HOME': os.environ.get('RUNNER_TEMP', '/tmp'), 'LC_ALL': 'C.UTF-8'}
    argv = [sys.executable, '-B', '-m', 'pipeline.recipe_generator.cli', '--repo-root', str(candidate_dir),
            '--trust-git-dir', str(Path(trusted_dir) / '.git'), '--trust-commit', trust_commit, '--unit', unit,
            '--format', 'contract-json'] + (['--route-active'] if active else [])
    try:
        proc = runner(argv, cwd=str(trusted_dir), capture_output=True, timeout=GENERATOR_TIMEOUT, check=False, env=env)
    except subprocess.TimeoutExpired as exc:
        raise Hold('GENERATOR_TIMEOUT', unit) from exc
    if not proc.stdout:
        raise Hold('GENERATOR_NO_OUTPUT', f'exit {proc.returncode}')
    return proc.stdout


def candidate_head(candidate_dir, runner=subprocess.run):
    """The commit the candidate folder holds: the generator verified THIS tree, so it must be the head read on the API."""
    try:
        proc = runner(['git', '-C', str(candidate_dir), 'rev-parse', 'HEAD'], capture_output=True, timeout=30, check=False,
                      env={'PATH': os.environ.get('PATH', '/usr/bin:/bin'), 'HOME': os.environ.get('RUNNER_TEMP', '/tmp')})
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise Hold('CANDIDATE_HEAD_UNREADABLE', type(exc).__name__) from exc
    head = proc.stdout.decode('utf-8', 'replace').strip() if proc.returncode == 0 else ''
    if not re.fullmatch('[0-9a-f]{40}', head):
        raise Hold('CANDIDATE_HEAD_UNREADABLE', 'a pasta candidate não é um checkout')
    return head


def candidate_file(candidate_dir, path):
    """The bytes of a regular file of the candidate folder, or None; never follows a symlink."""
    target = Path(candidate_dir) / path
    if target.is_symlink() or not target.is_file():
        return None
    return target.read_bytes()


def unit_of(policy, files):
    """The one unit whose recipe the PR changes; no recipe or two different units is not a mechanical update."""
    recipes = {policy['paths'][f['path']]['unit'] for f in files if f['path'] in policy['paths']}
    if len(recipes) != 1:
        raise Hold('UNIT_NOT_ONE', f'{sorted(recipes)}')
    return next(iter(recipes))


def text_or_none(data):
    try:
        return data.decode('utf-8')
    except UnicodeDecodeError:
        return None


COVERAGE_REF = re.compile(r'mechanical/(nodejs[0-9]{2})-coverage-((?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*))')
RELEASE_DIR = re.compile(r'v((?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*))')


def coverage_target(head_ref):
    """(unit, version) when the head is the branch of the coverage_evidence opener, else None (the recipe update keeps its own path)."""
    found = COVERAGE_REF.fullmatch(head_ref) if isinstance(head_ref, str) else None
    return (found.group(1), found.group(2)) if found else None


def approved_version(trusted_dir, unit):
    """The release the protected checkout holds today for the unit (the highest ``v<x.y.z>``): the old version of the class."""
    base = Path(trusted_dir) / 'pipeline' / 'release' / unit
    found = [tuple(int(n) for n in m.group(1).split('.')) for child in (base.iterdir() if base.is_dir() and not base.is_symlink() else [])
             if child.is_dir() and not child.is_symlink() and (m := RELEASE_DIR.fullmatch(child.name))]
    if not found:
        raise Hold('NO_APPROVED_RELEASE', f'{unit}: o checkout protegido não tem release aprovada')
    return '.'.join(str(n) for n in max(found))


def run_recalculation(**kwargs):
    """The chain of the class with the environment of a job that holds no token: PATH, HOME and the locale only."""
    env = {'PATH': os.environ.get('PATH', '/usr/bin:/bin'), 'HOME': kwargs['work_dir'].as_posix(), 'LC_ALL': 'C.UTF-8', 'PYTHONDONTWRITEBYTECODE': '1'}
    return cov.recalculate(env=env, **kwargs)


def capture_loader_for(api, repository, token, run_id, attempt, digest, runner=subprocess.run):
    """The loader of the single capture the dispatch named: authenticated against the run, the attempt, the protected commit and the digest, unpacked and
    linked (``mechanical_update_capture.load``). Any input that is absent or malformed is a Hold when it is called, never a guess."""
    def load(*, unit, version, trusted_sha, work_dir, bound=None):
        """``(root, identity)``: ``bound`` is the identity the PR names; it must be the capture the dispatch named, checked before anything is downloaded."""
        if not all(isinstance(v, str) and v.isascii() and v.isdigit() for v in (run_id, attempt)) or not isinstance(digest, str) or not digest:
            raise Hold('CAPTURE_INPUT_MISSING', 'a classe pede o run, a tentativa e o digest da captura única no despacho')
        named = cov.capture_identity(int(run_id), int(attempt), digest, trusted_sha) if cap.DIGEST.fullmatch(digest) else None
        if named is None or bound != named:
            raise Hold('CAPTURE_NOT_THE_PRS', 'a captura nomeada no despacho não é a que o PR declara (run, tentativa, digest e commit protegido)')
        root, _ = cap.load(api, repository=repository, token=token, run_id=int(run_id), attempt=int(attempt), digest=digest, unit=unit, version=version,
                           trusted_sha=trusted_sha, work_dir=work_dir, runner=runner)
        return root, named
    return load


def collect_coverage(api, number, policy, trusted_dir, candidate_dir, unit, version, start, work_dir, recalculation=run_recalculation,
                     head_reader=candidate_head, file_reader=candidate_file, capture_loader=None):
    """The ``facts`` of the class coverage_evidence: the PR's files from the git objects of the head, the recomputed ones from the chain.

    The chain runs OFFLINE on the single capture ``capture_loader`` authenticates (the run, the attempt, the protected base and the digest the dispatch named):
    the class is checked first, so a class that is off never downloads a gigabyte."""
    if not elig.COVERAGE_CLASS_ENABLED:
        raise Hold('CLASS_NOT_ENABLED', 'a classe coverage_evidence está desligada no código: só o ato 7 registrado do Owner a liga')
    if capture_loader is None:
        raise Hold('CAPTURE_INPUT_MISSING', 'sem a captura única autenticada a classe não é recalculada')
    if head_reader(candidate_dir) != start['head_sha']:
        raise Hold('CANDIDATE_NOT_THE_HEAD', 'a árvore verificada não é o head lido pela API')
    if unit not in policy['contract']['units']:
        raise Hold('UNIT_MISMATCH', f'{unit} não é uma unidade do contrato do gerador')
    develop = api.develop_sha()
    files = api.pr_files(number)
    if not files or len(files) > cov.MAX_FILES:
        raise Hold('FILES_INVALID', f'{len(files)} arquivos (1 a {cov.MAX_FILES})')
    held, total = {}, 0
    for f in files:
        path, status = f['path'], f['status']
        if status not in ('added', 'modified') or not cov.allowed_path(unit, version, path):
            continue  # the decision refuses it by name; nothing outside the closed set is read
        entry = api.entry(start['head_sha'], path)
        if entry is None or entry['type'] != 'blob' or entry['mode'] != '100644':
            raise Hold('FILE_NOT_PLAIN', path)
        data = api.blob(entry['sha'])
        total += len(data)
        if len(data) > cov.MAX_FILE_BYTES or total > cov.MAX_TOTAL_BYTES:
            raise Hold('FILES_TOO_LARGE', 'um arquivo ou o total passa do limite da classe')
        if file_reader(candidate_dir, path) != data:
            raise Hold('CANDIDATE_TREE_DIFFERS', f'{path}: o arquivo da pasta candidate não é o do head')
        held[path] = data
    old = approved_version(trusted_dir, unit)
    bound = cov.parse_binding(start.get('body'))  # the PR names its capture; a PR that does not is never recalculated
    if bound['trusted_sha'] != start['base_sha']:
        raise Hold('CAPTURE_NOT_THE_PRS', 'o commit protegido da captura do PR não é a base do PR')
    capture_dir, identity = capture_loader(unit=unit, version=version, trusted_sha=start['base_sha'], work_dir=Path(work_dir), bound=bound)
    if identity != bound:
        raise Hold('CAPTURE_NOT_THE_PRS', 'a captura autenticada não é a que o PR declara')
    recomputed, chain = recalculation(unit=unit, version=version, trusted_dir=Path(trusted_dir), repo_dir=Path(candidate_dir), work_dir=Path(work_dir),
                                      base_sha=start['base_sha'], capture_dir=capture_dir)
    detail = cov.coverage_facts(unit=unit, version=version, old_version=old, changed=files, pr_files=held, recomputed=recomputed, facts=chain,
                                approved_closures_dir=Path(trusted_dir) / 'pipeline' / 'release' / unit / 'coverage' / 'd41-closure', capture=identity)
    commit_details = api.pr_commits(number, start['commits'])
    end = api.pull_details(number)
    if (end['head_sha'], end['base_sha']) != (start['head_sha'], start['base_sha']) or api.develop_sha() != develop:
        raise Hold('MOVED_DURING_VERIFICATION', 'o head, a base ou a develop mudaram durante a verificação')
    if cov.parse_binding(end.get('body')) != bound:  # the PR still names the capture that was authenticated and recomputed (an edit of the body is a change of the PR)
        raise Hold('MOVED_DURING_VERIFICATION', 'o PR deixou de nomear a captura que foi autenticada')
    pr = {key: start[key] for key in ('number', 'state', 'draft', 'merged', 'base_ref', 'head_sha', 'base_sha', 'head_repo_id', 'base_repo_id',
                                      'head_ref', 'author_id', 'changed_files', 'commits')}
    pr['develop_sha'] = develop
    return {'pr': pr, 'commit_details': commit_details, 'checks': api.check_runs(start['head_sha']), 'coverage': detail,
            'proposal': {'unit': unit, 'old_version': old, 'new_version': version, 'change_class': cov.CLASS}}


def collect(api, number, policy, trusted_dir, candidate_dir, generator=run_generator, head_reader=candidate_head, file_reader=candidate_file,
            recalculation=run_recalculation, work_dir=None, capture_loader=None):
    """The ``facts`` for ``decide``: the PR as the API shows it, the files from git objects, the contract from the generator."""
    start = api.pull_details(number)
    target = coverage_target(start['head_ref'])
    if target:  # the branch of the coverage_evidence opener: its own facts (the recipe update below is untouched)
        return collect_coverage(api, number, policy, trusted_dir, candidate_dir, target[0], target[1], start,
                                work_dir if work_dir is not None else tempfile.mkdtemp(prefix='coverage-'), recalculation, head_reader, file_reader,
                                capture_loader)
    if head_reader(candidate_dir) != start['head_sha']:
        raise Hold('CANDIDATE_NOT_THE_HEAD', 'a árvore verificada pelo gerador não é o head lido pela API')
    develop = api.develop_sha()
    files = api.pr_files(number)
    unit = unit_of(policy, files)
    spec = policy['contract']
    raw_contract = generator(trusted_dir, candidate_dir, start['base_sha'], unit, route_active(policy, unit))
    contract = contract_mod.parse(raw_contract)
    checked = contract_mod.check(contract, spec=spec, trust_commit=start['base_sha'])
    if checked['unit'] != unit:
        raise Hold('UNIT_MISMATCH', 'o contrato é de outra unidade')
    proposal = {'unit': unit, 'old_version': None, 'new_version': checked['version'], 'change_class': 'version_update'}
    apko = apko_paths(policy, proposal)
    allowed_release = release_paths(policy, proposal) | apko
    entries = []
    for f in files:
        path, status = f['path'], f['status']
        head = api.entry(start['head_sha'], path) if status != 'removed' else None
        base = api.entry(start['base_sha'], path) if status in ('modified', 'removed', 'renamed') else None
        if status != 'added' and status != 'modified':
            entries.append({'path': path, 'status': status, 'mode_before': base and base['mode'], 'mode_after': head and head['mode'],
                            'binary': True, 'truncated': False, 'before': None, 'after': None, 'before_blob': '0' * 40, 'after_blob': '0' * 40})
            continue
        if head is None or head['type'] != 'blob':
            entries.append({'path': path, 'status': 'changed', 'mode_before': base and base['mode'], 'mode_after': head and head['mode'],
                            'binary': True, 'truncated': False, 'before': None, 'after': None, 'before_blob': '0' * 40, 'after_blob': '0' * 40})
            continue
        after = api.blob(head['sha'])
        if path in allowed_release:
            if file_reader(candidate_dir, path) != after:
                raise Hold('CANDIDATE_TREE_DIFFERS', f'{path}: o arquivo da pasta candidate não é o do head')
            entries.append({'path': path, 'status': status, 'mode_before': base and base['mode'], 'mode_after': head['mode'],
                            'after_b64': base64.b64encode(after).decode('ascii'), 'after_blob': head['sha']})
            continue
        before = api.blob(base['sha']) if base else b''
        before_text, after_text = text_or_none(before), text_or_none(after)
        entries.append({'path': path, 'status': status, 'mode_before': base and base['mode'], 'mode_after': head['mode'],
                        'binary': before_text is None or after_text is None,
                        'truncated': max(len(before), len(after)) > policy['max_file_bytes'],
                        'before': before_text, 'after': after_text, 'before_blob': base['sha'] if base else '0' * 40,
                        'after_blob': head['sha']})
    optional = []
    for path, wanted in checked['apko'].items():
        if path in {f['path'] for f in files}:
            continue
        found = api.entry(start['head_sha'], path)
        if found is None or found['type'] != 'blob' or sha256(api.blob(found['sha'])) != wanted:
            raise Hold('APKO_NOT_THE_CONTRACT', f'{path}: a configuração do head não é a que o contrato gera')
        optional.append(path)
    recipe_entry = next((e for e in entries if e['path'] == checked['recipe']), None)
    if recipe_entry is None or not isinstance(recipe_entry.get('before'), str):
        raise Hold('RECIPE_NOT_CHANGED', 'o PR não altera a receita do contrato')
    proposal['old_version'] = pins(recipe_entry['before'])['version'][0]
    # read before the closing re-read: the commits are those of the head this verification started from
    commit_details = api.pr_commits(number, start['commits'])
    end = api.pull_details(number)
    if (end['head_sha'], end['base_sha']) != (start['head_sha'], start['base_sha']) or api.develop_sha() != develop:
        raise Hold('MOVED_DURING_VERIFICATION', 'o head, a base ou a develop mudaram durante a verificação')
    pr = {'number': start['number'], 'state': start['state'], 'draft': start['draft'], 'merged': start['merged'],
          'base_ref': start['base_ref'], 'head_sha': start['head_sha'], 'base_sha': start['base_sha'], 'develop_sha': develop,
          'head_repo_id': start['head_repo_id'], 'base_repo_id': start['base_repo_id'], 'head_ref': start['head_ref'],
          'author_id': start['author_id'],
          'changed_files': start['changed_files'], 'commits': start['commits']}
    return {'pr': pr, 'files': entries, 'commit_details': commit_details,
            'checks': api.check_runs(start['head_sha']), 'proposal': proposal,
            'evidence': contract_mod.evidence_from(contract, checked), 'contract_files': checked['files'],
            'contract_optional': sorted(optional)}


EXPECTED = re.compile(r'[0-9a-f]{40}')


def with_expected(decision, expected):
    """The decision with the head the caller expected and the head observed, and a HOLD when they differ (never an ELIGIBLE one that differs)."""
    observed = decision.get('head_sha') if isinstance(decision.get('head_sha'), str) and EXPECTED.fullmatch(decision['head_sha']) else None
    decision = {**decision, 'expected_head_sha': expected, 'observed_head_sha': observed}
    if decision['decision'] == 'ELIGIBLE' and observed != expected:
        return {'decision': 'HOLD', 'policy_sha256': decision['policy_sha256'], 'expected_head_sha': expected, 'observed_head_sha': observed,
                'reasons': [{'code': 'EXPECTED_HEAD_DIVERGED', 'detail': f'expected {expected[:12]}, observed {str(observed)[:12]}'}]}
    return decision


def verify(api, number, policy_raw, trusted_dir, candidate_dir, expected_head_sha, generator=run_generator, head_reader=candidate_head,
           file_reader=candidate_file, recalculation=run_recalculation, work_dir=None, capture_loader=None):
    """The decision for one PR; never raises. A failure while collecting facts is a HOLD with its code.

    ``expected_head_sha`` is the head the caller decided on (40 hex, required): a PR whose head is another is never ELIGIBLE."""
    if not isinstance(expected_head_sha, str) or not EXPECTED.fullmatch(expected_head_sha):
        return {'decision': 'HOLD', 'policy_sha256': sha256(policy_raw), 'expected_head_sha': None, 'observed_head_sha': None,
                'reasons': [{'code': 'EXPECTED_HEAD_INVALID', 'detail': 'the expected head is not a full commit sha'}]}
    try:
        policy = load_policy(policy_raw)
        facts = collect(api, number, policy, trusted_dir, candidate_dir, generator, head_reader, file_reader, recalculation, work_dir, capture_loader)
        return with_expected(decide(policy_raw, json.dumps(facts, sort_keys=True).encode('utf-8')), expected_head_sha)
    except Hold as hold:
        return with_expected({'decision': 'HOLD', 'reasons': [{'code': hold.code, 'detail': hold.detail}], 'policy_sha256': sha256(policy_raw)}, expected_head_sha)
    except Exception as exc:  # fail closed
        return with_expected({'decision': 'HOLD', 'reasons': [{'code': 'UNEXPECTED_STATE', 'detail': type(exc).__name__}],
                              'policy_sha256': sha256(policy_raw)}, expected_head_sha)


def _origin_blob_sha256(api, revision, path):
    entry = api.entry(revision, path)
    if not entry or entry.get('type') != 'blob' or entry.get('mode') != '100644':
        raise Hold('ORIGIN_FILE_NOT_REGULAR', path)
    raw = api.blob(entry['sha'])
    if hashlib.sha1(b'blob %d\0' % len(raw) + raw).hexdigest() != entry['sha']:
        raise Hold('ORIGIN_BLOB_DIVERGED', path)
    return sha256(raw)


def verify_origin_transition(api, number, policy_raw, trusted_dir, expected_head_sha, *,
                             package, expected_package_sha256, github, now, head_reader=candidate_head):
    """Confere a proposta no D19 e o diff pelos objetos Git. A classe continua em HOLD."""
    from mechanical_update_package import ORIGIN_TRANSITION, build_origin_transition_package, package_sha256

    result = {'decision': 'HOLD', 'origin_prepared': False, 'policy_sha256': sha256(policy_raw)}
    try:
        if not isinstance(expected_head_sha, str) or EXPECTED.fullmatch(expected_head_sha) is None:
            raise Hold('EXPECTED_HEAD_INVALID', 'head esperado fora do formato')
        if not isinstance(package, dict) or package.get('class') != ORIGIN_TRANSITION:
            raise Hold('ORIGIN_PACKAGE_INVALID', 'pacote fora da classe origin_transition')
        digest = package_sha256(package)
        if digest != expected_package_sha256:
            raise Hold('PACKAGE_TAMPERED', 'o digest não é o do pacote de preparação')
        policy = load_policy(policy_raw)
        start = api.pull_details(number)
        pr = {key: value for key, value in start.items() if key != 'body'}
        pr['develop_sha'] = api.develop_sha()
        elig.check_pr(policy, pr)
        base, head = pr['base_sha'], pr['head_sha']
        result['head_sha'] = head
        if head != expected_head_sha:
            raise Hold('EXPECTED_HEAD_DIVERGED', 'o PR está em outro head')
        if base != package['base_sha'] or head_reader(trusted_dir) != base:
            raise Hold('ORIGIN_BASE_DIVERGED', 'pacote, PR e checkout protegido precisam da mesma base')

        reproduced = build_origin_transition_package(trusted_dir, policy_raw, base, package['unit'], package['detector'],
                                                     github, now)
        # O digest da representação canônica distingue inteiros, booleanos e valores de ponto flutuante.
        if package_sha256(reproduced) != digest:
            raise Hold('ORIGIN_PACKAGE_NOT_REPRODUCED', 'o pacote diverge da releitura do plano e da D36')
        changed = set(reproduced['changed'])
        listing = api.pr_files(number)
        if (len(listing) != len(changed) or pr['changed_files'] != len(changed)
                or {row['path'] for row in listing} != changed
                or any(row['status'] != 'modified' or row.get('previous') is not None for row in listing)):
            raise Hold('ORIGIN_PR_DIFF_DIVERGED', 'a lista de arquivos do PR não é a troca reproduzida')
        for item in reproduced['files']:
            path = item['path']
            if (_origin_blob_sha256(api, base, path) != item['before_sha256']
                    or _origin_blob_sha256(api, head, path) != item['sha256']):
                raise Hold('ORIGIN_PAIR_BYTES_DIVERGED', path)
        elig.check_commits(policy, api.pr_commits(number, pr['commits']), pr['commits'], changed, head)
        elig.check_checks(policy, api.check_runs(head), head)
        end = api.pull_details(number)
        if ({key: value for key, value in end.items() if key != 'body'}
                != {key: value for key, value in start.items() if key != 'body'} or api.develop_sha() != base):
            raise Hold('MOVED_DURING_VERIFICATION', 'o PR ou a base mudaram durante a releitura')

        result.update(origin_prepared=True, package_sha256=digest, files=sorted(changed))
        raise Hold('CHANGE_CLASS_NOT_SUPPORTED', ORIGIN_TRANSITION)
    except Hold as hold:
        result['reasons'] = [{'code': hold.code, 'detail': hold.detail}]
    except Exception as error:
        result['reasons'] = [{'code': 'UNEXPECTED_STATE', 'detail': type(error).__name__}]
    return with_expected(result, expected_head_sha)


def main(argv=None, *, environ=None, api_factory=ReadApi, generator=run_generator, head_reader=candidate_head, file_reader=candidate_file,
         recalculation=run_recalculation, loader_factory=capture_loader_for):
    environ = os.environ if environ is None else environ
    parser = argparse.ArgumentParser()
    parser.add_argument('--repository', required=True)
    parser.add_argument('--pr', type=int, required=True)
    parser.add_argument('--trusted-dir', type=Path, required=True)
    parser.add_argument('--candidate-dir', type=Path, required=True)
    parser.add_argument('--policy', type=Path, required=True)
    parser.add_argument('--out-dir', type=Path, required=True)
    parser.add_argument('--run-id', required=True)
    parser.add_argument('--run-attempt', required=True)
    parser.add_argument('--workflow-ref', required=True)
    parser.add_argument('--trusted-sha', required=True)
    parser.add_argument('--expected-head-sha', default='')
    parser.add_argument('--capture-run', default='', help='run id of the producer of the single capture (the class coverage_evidence only)')
    parser.add_argument('--capture-attempt', default='', help='attempt of that run')
    parser.add_argument('--capture-digest', default='', help='sha256:<hex> digest of the artifact of the capture')
    parser.add_argument('--work-dir', type=Path, default=None, help='empty folder for the chain of the class coverage_evidence (default: a new temporary one)')
    args = parser.parse_args(argv)
    policy_raw = args.policy.read_bytes()
    try:
        api = api_factory(args.repository, environ.get('GH_TOKEN'))
        loader = loader_factory(api, args.repository, environ.get('GH_TOKEN'), args.capture_run, args.capture_attempt, args.capture_digest)
        decision = verify(api, args.pr, policy_raw, args.trusted_dir, args.candidate_dir, args.expected_head_sha, generator, head_reader, file_reader,
                          recalculation, args.work_dir, loader)
    except Hold as hold:
        decision = with_expected({'decision': 'HOLD', 'reasons': [{'code': hold.code, 'detail': hold.detail}], 'policy_sha256': sha256(policy_raw)},
                                 args.expected_head_sha if EXPECTED.fullmatch(args.expected_head_sha) else None)
    if decision['decision'] == 'ELIGIBLE':
        if decision.get('base_sha') != args.trusted_sha:
            decision = {'decision': 'HOLD', 'reasons': [{'code': 'TRUSTED_CODE_IS_NOT_THE_BASE', 'detail': 'o código que rodou não é o commit base'}],
                        'policy_sha256': sha256(policy_raw), 'expected_head_sha': decision.get('expected_head_sha'), 'observed_head_sha': decision.get('observed_head_sha')}
        else:
            # the decision names the run, the attempt and the workflow that wrote it: the merge job refuses any other
            decision['run'] = {'repository': args.repository, 'run_id': args.run_id, 'run_attempt': args.run_attempt,
                               'workflow_ref': args.workflow_ref, 'trusted_sha': args.trusted_sha}
            # TRUST_BINDING, the downstream gate of the generator contract that this wrapper satisfies: the commit of
            # trust the generator was given is the protected base the API showed, and the code that ran is that commit
            decision['trust_binding'] = {'gate': 'TRUST_BINDING', 'satisfied_by': 'mechanical-update-verify',
                                         'trust_commit': args.trusted_sha, 'base_sha': decision['base_sha']}
    args.out_dir.mkdir(parents=True, exist_ok=True)
    body = json.dumps(decision, sort_keys=True)
    (args.out_dir / 'decision.json').write_text(body + '\n', encoding='utf-8')
    digest = decision_sha256(decision)
    (args.out_dir / 'decision.sha256').write_text(digest + '\n', encoding='utf-8')
    print(body)
    return 0 if decision['decision'] == 'ELIGIBLE' else 2


if __name__ == '__main__':
    sys.exit(main())
