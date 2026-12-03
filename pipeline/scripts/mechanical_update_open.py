#!/usr/bin/env python3
"""O abridor do PR mecânico (#218, D19-R1): abre, na ``develop``, o PR de uma atualização de versão da rota A do Node.

Roda num job próprio (``open``), sem checkout, sem ``git`` e sem executar nada que o PR contenha: recebe um **pacote
fechado** que o job ``produce`` montou com o código protegido (os arquivos exatos que o contrato do gerador nomeia) e o
escreve pela API de dados do Git. Quem julga o PR não muda: o ``verify`` o lê como qualquer outro e recalcula o gerador, de
modo que o abridor não acrescenta confiança; se gerar bytes errados, o verificador recusa.

O que ele faz, nesta ordem, e o que é HOLD (nada visível escrito além de objetos git sem ref):

1. valida o pacote contra a política: a unidade e a versão, o SHA base, e os arquivos, que são exatamente a receita, os três
   da pasta de release da versão nova e, só para uma unidade de rota ativa, os dois do par apko, todos obrigatórios, cada um com
   o SHA-256 declarado; a versão começa pelo major da unidade;
2. confere que a ``develop`` ainda está no SHA base do pacote;
3. cria os blobs e a árvore sobre a base (objetos endereçados por conteúdo: repetir não muda nada);
4. a ref é só ``mechanical/<unidade>-<versão>``. Se ela já existe com o mesmo commit-pai e a mesma árvore, o resultado é o do
   PR existente (idempotente); com outra árvore ou outra base, é HOLD e a ref não é reescrita. Se não existe, cria o commit
   (um pai, sem co-autor, da identidade do token), a ref e o PR, e lê tudo de volta.

Resultados: ``OPENED``, ``EXISTING``, ``NOOP`` (a receita da base já está na versão pedida: nenhum PR; saída 0), ``HOLD`` (2: nada de visível foi escrito) e ``OPEN_INCOMPLETE`` (3: a ref
existe e o PR não; repetir a execução o completa, nunca reescreve a ref).
"""
import argparse
import base64
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

from mechanical_update_eligibility import (VERSION, Hold, apko_paths, load_policy, pins, release_paths, sha256, strict_json,
                                           version_tuple)
from mechanical_update_merge import SHA1, SHA256, TIMEOUT, GitHubApi

PACKAGE_KEYS = {'unit', 'version', 'base_sha', 'files'}
FILE_KEYS = {'path', 'sha256', 'content_b64'}
MAX_BYTES = 256 * 1024
EXIT = {'OPENED': 0, 'EXISTING': 0, 'NOOP': 0, 'HOLD': 2, 'OPEN_INCOMPLETE': 3}
CREDENTIAL_ENV = 'FACTORY_MECHANICAL_UPDATE_PAT'
TRANSIENT = ('API_TIMEOUT', 'API_INVALID_RESPONSE', 'API_SERVER_ERROR', 'API_UNAVAILABLE')
RUN_CONTEXT_KEYS = {'repository', 'run_id', 'run_attempt', 'workflow_ref', 'trusted_sha'}


def branch_of(unit, version):
    return f'mechanical/{unit}-{version}'


def title_of(unit, version):
    return f'chore({unit}): update to {version}'


def message_of(unit, version):
    return (f'{title_of(unit, version)}\n\nMechanical update of the official Node release (D19-R1). The files are the ones of the '
            'contract of the generator, built by the protected code; the verify job judges this pull request like any other.\n')


def body_of(unit, version, base):
    return (f'Mechanical update of `{unit}` to `{version}`, on the base `{base}`.\n\nOpened by the mechanical opener (#218, D19-R1). '
            'Nothing in it is trusted: the verify job recalculates the generator and the executor merges only an ELIGIBLE decision.\n\n'
            'Refs #218.\n')


class OpenApi(GitHubApi):
    """The calls of the opener: the Git data API and the pull request. ``gh api`` with a JSON body from stdin."""

    def _json(self, path, body, method='POST'):
        argv = ['gh', 'api', '--hostname', 'github.com', '-X', method, f'repos/{self.repository}/{path}', '--input', '-']
        env = {**os.environ, 'GH_TOKEN': self.token}
        env.pop('GITHUB_TOKEN', None)
        try:
            proc = self.runner(argv, capture_output=True, timeout=TIMEOUT, check=False, env=env,
                               input=json.dumps(body, sort_keys=True).encode('utf-8'))
        except subprocess.TimeoutExpired as exc:
            raise Hold('API_TIMEOUT', f'{method} {path}') from exc
        except OSError as exc:
            raise Hold('API_UNAVAILABLE', f'{method} {path}: {type(exc).__name__}') from exc
        if proc.returncode != 0:
            stderr = proc.stderr.decode('utf-8', 'replace')
            found = re.search(r'HTTP (\d{3})', stderr)
            status = int(found.group(1)) if found else None
            if status in (403, 429) and re.search(r'rate limit', stderr, re.I):
                code = 'API_RATE_LIMITED'
            elif status in (401, 403):
                code = 'CREDENTIAL_REJECTED'
            elif status is not None and status >= 500:
                code = 'API_SERVER_ERROR'
            else:
                code = 'API_REFUSED'
            hold = Hold(code, f'{method} {path}: {stderr[:200]}')
            hold.http_status = status
            raise hold
        try:
            return json.loads(proc.stdout or b'{}')
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise Hold('API_INVALID_RESPONSE', f'{method} {path}') from exc

    def commit_tree(self, sha):
        data = self._call(f'git/commits/{self._sha(sha)}')
        return {'tree': data['tree']['sha'], 'parents': [p['sha'] for p in data['parents']]}

    def create_blob(self, content_b64):
        return self._json('git/blobs', {'content': content_b64, 'encoding': 'base64'})['sha']

    def create_tree(self, base_commit, entries):
        tree = self.commit_tree(base_commit)['tree']
        return self._json('git/trees', {'base_tree': tree, 'tree': entries})['sha']

    def create_commit(self, message, tree, parent):
        return self._json('git/commits', {'message': message, 'tree': tree, 'parents': [parent]})['sha']

    def file_at(self, sha, path):
        """The text of a file at a commit, through the contents API."""
        data = self._call(f'contents/{path}?ref={self._sha(sha)}')
        if data.get('type') != 'file' or data.get('encoding') != 'base64':
            raise Hold('API_INVALID_RESPONSE', f'{path}: não é um arquivo em base64')
        try:
            return base64.b64decode(data['content']).decode('utf-8')
        except (ValueError, UnicodeDecodeError) as exc:
            raise Hold('API_INVALID_RESPONSE', f'{path}: conteúdo ilegível') from exc

    def get_ref(self, name):
        """The commit of ``refs/heads/<name>``, or None when it does not exist (a 404 is the answer, not a failure)."""
        try:
            data = self._call(f'git/ref/heads/{name}')
        except Hold as hold:
            if getattr(hold, 'http_status', None) == 404:
                return None
            raise
        ref = data['object']
        if ref.get('type') != 'commit':
            raise Hold('API_INVALID_RESPONSE', 'a ref não aponta para um commit')
        return ref['sha']

    def create_ref(self, name, sha):
        return self._json('git/refs', {'ref': f'refs/heads/{name}', 'sha': self._sha(sha)})

    def pulls_for(self, branch):
        """Every pull request, open or closed, whose head is this branch of this repository (at most one is expected)."""
        owner = self.repository.split('/')[0]
        found = self._call(f'pulls?state=all&head={owner}:{branch}&per_page=10')
        return [{'number': p['number'], 'state': p['state'], 'head_sha': p['head']['sha'], 'base_ref': p['base']['ref'],
                 'base_sha': p['base']['sha'], 'draft': p['draft'], 'head_ref': p['head']['ref']} for p in found]

    def create_pull(self, branch, base_ref, title, body):
        data = self._json('pulls', {'title': title, 'head': branch, 'base': base_ref, 'body': body, 'draft': False})
        return {'number': data['number'], 'state': data['state'], 'head_sha': data['head']['sha'], 'base_ref': data['base']['ref'],
                'base_sha': data['base']['sha'], 'head_ref': data['head']['ref'], 'draft': data['draft']}


def strict_package(raw):
    return strict_json(raw, 'pacote')


def validate_package(package, policy):
    """The exact shape of the package and its files against the policy; anything else is not a package of the producer."""
    ok = (isinstance(package, dict) and set(package) == PACKAGE_KEYS and isinstance(package['unit'], str)
          and isinstance(package['version'], str) and VERSION.fullmatch(package['version'])
          and isinstance(package['base_sha'], str) and SHA1.fullmatch(package['base_sha'])
          and isinstance(package['files'], list) and package['files'])
    if not ok:
        raise Hold('PACKAGE_INVALID', 'o pacote não tem o formato exato do job produce')
    spec = policy['contract']
    unit, version = package['unit'], package['version']
    major = spec['units'].get(unit)
    if major is None:
        raise Hold('PACKAGE_OUTSIDE_POLICY', f'unidade {unit}')
    proposal = {'unit': unit, 'new_version': version}
    recipe = spec['recipe'].replace('{major}', major)
    if not version.startswith(f'{major}.'):
        raise Hold('VERSION_NOT_OF_THE_UNIT', f'{version} não pertence à linha {major} de {unit}')
    # the whole set of the unit: the recipe, the release folder and, for an active route, both apko files (bytes equal to the
    # base's are simply absent from the diff of the pull request)
    mandatory = {recipe} | release_paths(policy, proposal) | apko_paths(policy, proposal)
    allowed = mandatory
    seen, files = set(), {}
    for entry in package['files']:
        if not isinstance(entry, dict) or set(entry) != FILE_KEYS or not isinstance(entry['path'], str):
            raise Hold('PACKAGE_INVALID', 'arquivo fora do formato')
        if entry['path'] in seen:
            raise Hold('PACKAGE_INVALID', f'caminho repetido: {entry["path"]}')
        seen.add(entry['path'])
        if entry['path'] not in allowed:
            raise Hold('PACKAGE_OUTSIDE_POLICY', f'caminho fora da atualização: {entry["path"]}')
        if not isinstance(entry['sha256'], str) or not SHA256.fullmatch(entry['sha256']) or not isinstance(entry['content_b64'], str):
            raise Hold('PACKAGE_INVALID', f'{entry["path"]}: hash ou conteúdo fora do formato')
        try:
            data = base64.b64decode(entry['content_b64'], validate=True)
        except ValueError as exc:
            raise Hold('PACKAGE_INVALID', f'{entry["path"]}: base64 inválido') from exc
        if not data or len(data) > min(MAX_BYTES, policy['max_file_bytes']):
            raise Hold('PACKAGE_INVALID', f'{entry["path"]}: tamanho fora do limite')
        if sha256(data) != entry['sha256']:
            raise Hold('PACKAGE_INVALID', f'{entry["path"]}: o SHA-256 não é o do conteúdo')
        files[entry['path']] = entry['content_b64']
    if not mandatory <= seen:
        raise Hold('PACKAGE_OUTSIDE_POLICY', 'faltam arquivos da atualização')
    return unit, version, files


def reconcile_ref(api, out, branch, commit):
    """The answer to the ref creation was lost or refused: read the ref back. The commit there means it was persisted
    (OPEN_INCOMPLETE, repeating completes it); none means nothing visible was written; any other answer is reported as unknown."""
    try:
        found = api.get_ref(branch)
    except Exception:  # an unreadable answer is an unknown state, never a clean HOLD
        out['result'] = 'OPEN_INCOMPLETE'
        out['reasons'].append({'code': 'REF_STATE_UNKNOWN', 'detail': f'{branch}: a releitura da ref também falhou'})
        return
    if found == commit:
        out['result'] = 'OPEN_INCOMPLETE'
    elif found is not None:
        out['result'] = 'OPEN_INCOMPLETE'
        out['reasons'].append({'code': 'REF_STATE_UNKNOWN', 'detail': f'{branch} aponta para outro commit que o criado'})


def execute_open(package, policy_raw, api, *, expected_package_sha256, run_context):
    """OPENED, EXISTING, HOLD or OPEN_INCOMPLETE; never raises."""
    out = {'result': 'HOLD', 'reasons': []}
    ref_written = ref_there = ref_attempted = False  # this run created the ref / it was already there / its creation was sent
    try:
        if not isinstance(expected_package_sha256, str) or not SHA256.fullmatch(expected_package_sha256):
            raise Hold('PACKAGE_INVALID', 'SHA-256 do pacote ausente')
        digest = sha256(json.dumps(package, sort_keys=True, separators=(',', ':')).encode('utf-8')) if isinstance(package, dict) else None
        out['package_sha256'] = digest
        if digest != expected_package_sha256:
            raise Hold('PACKAGE_TAMPERED', 'o pacote não é o que o job produce publicou')
        if not isinstance(run_context, dict) or set(run_context) != RUN_CONTEXT_KEYS:
            raise Hold('RUN_CONTEXT_MISSING', 'o abridor não recebeu o run e o SHA em que o código foi buscado')
        policy = load_policy(policy_raw)
        unit, version, files = validate_package(package, policy)
        base = package['base_sha']
        if run_context['trusted_sha'] != base:
            raise Hold('FETCHED_CODE_IS_NOT_THE_BASE', 'o código foi buscado em outro SHA que a base do pacote')
        if api.develop_sha() != base:
            raise Hold('BASE_CHANGED', 'a develop mudou desde o pacote')
        branch = branch_of(unit, version)
        out.update(unit=unit, version=version, branch=branch, base_sha=base)
        # the version the base already pins decides, not a comparison of generated files with the repository's
        current = pins(api.file_at(base, policy['contract']['recipe'].replace('{major}', policy['contract']['units'][unit])))['version'][0]
        if version_tuple(version) == version_tuple(current):
            out.update(result='NOOP', current_version=current)
            return out
        if version_tuple(version) < version_tuple(current):
            raise Hold('VERSION_NOT_NEWER', f'a base já pina {current}; {version} é um retrocesso')
        if any(p['state'] != 'open' for p in api.pulls_for(branch)):
            raise Hold('PULL_CLOSED_FOR_BRANCH', f'{branch} já teve um PR encerrado; reabrir é decisão humana, não uma repetição')
        entries = [{'path': path, 'mode': '100644', 'type': 'blob', 'sha': api.create_blob(content)}
                   for path, content in sorted(files.items())]
        tree = api.create_tree(base, entries)
        out['tree'] = tree
        existing = api.get_ref(branch)
        if existing is not None:
            found = api.commit_tree(existing)
            if found['tree'] != tree or found['parents'] != [base]:
                raise Hold('BRANCH_EXISTS_DIFFERENTLY', f'{branch} existe com outra árvore ou outra base; a ref não é reescrita')
            commit = existing
            ref_there = True
        else:
            commit = api.create_commit(message_of(unit, version), tree, base)
            out['head_sha'] = commit
            # the first visible write: the base must still be the develop, or nothing visible is written
            if api.develop_sha() != base:
                raise Hold('BASE_CHANGED', 'a develop avançou antes da primeira escrita visível')
            ref_attempted = True  # from here a lost answer may hide a persisted ref
            api.create_ref(branch, commit)
            ref_written = True
            if api.get_ref(branch) != commit:
                raise Hold('OPEN_READBACK_DIFFERS', 'a ref lida de volta não é o commit criado')
        out['head_sha'] = commit
        pulls = api.pulls_for(branch)
        if any(p['state'] != 'open' for p in pulls):
            raise Hold('PULL_CLOSED_FOR_BRANCH', f'{branch} tem um PR encerrado')
        if len(pulls) > 1:
            raise Hold('PULL_AMBIGUOUS', f'{len(pulls)} PRs abertos para {branch}')
        if pulls:
            pull, result = pulls[0], 'EXISTING'
            if pull['head_sha'] != commit or pull['base_ref'] != policy['base_ref'] or pull['draft'] is not False:
                raise Hold('PULL_EXISTS_DIFFERENTLY', f'o PR #{pull["number"]} não é o desta atualização')
        else:
            # the first visible write of a resumed run is this POST: the base must still be the develop's, ref or no ref
            if api.develop_sha() != base:
                raise Hold('BASE_CHANGED', 'a develop avançou antes do PR; a ref existente é preservada e nenhum PR é criado')
            pull, result = api.create_pull(branch, policy['base_ref'], title_of(unit, version), body_of(unit, version, base)), 'OPENED'
            if pull['head_ref'] != branch or pull['head_sha'] != commit or pull['base_ref'] != policy['base_ref'] or pull['draft'] is not False:
                raise Hold('OPEN_READBACK_DIFFERS', 'o PR aberto não tem o head, o ramo e o estado decididos')
        out['pr'] = pull['number']
        if pull['base_sha'] != base or api.develop_sha() != base:
            raise Hold('BASE_ADVANCED_AFTER_WRITE', f'a base do PR #{pull["number"]} não é mais a develop; o resultado não é anunciado')
        out['result'] = result
    except Hold as hold:
        out['reasons'].append({'code': hold.code, 'detail': hold.detail})
        if ref_attempted and not ref_written:
            reconcile_ref(api, out, branch, out.get('head_sha'))
        elif ref_written or 'pr' in out or (ref_there and hold.code in TRANSIENT):
            out['result'] = 'OPEN_INCOMPLETE'
    except Exception as exc:  # fail closed
        out['reasons'].append({'code': 'UNEXPECTED_STATE', 'detail': type(exc).__name__})
        if ref_attempted and not ref_written:
            reconcile_ref(api, out, branch, out.get('head_sha'))
        elif ref_written or 'pr' in out:
            out['result'] = 'OPEN_INCOMPLETE'
    return out


def main(argv=None, *, environ=None, api_factory=OpenApi):
    """The ``open`` job: the package and its SHA-256 come from the produce job, the policy from the protected SHA."""
    environ = os.environ if environ is None else environ
    parser = argparse.ArgumentParser()
    parser.add_argument('--package', type=Path, required=True)
    parser.add_argument('--package-sha256', required=True)
    parser.add_argument('--policy', type=Path, required=True)
    parser.add_argument('--repository', required=True)
    parser.add_argument('--run-id', required=True)
    parser.add_argument('--run-attempt', required=True)
    parser.add_argument('--workflow-ref', required=True)
    parser.add_argument('--trusted-sha', required=True)
    args = parser.parse_args(argv)
    out = {'result': 'HOLD', 'reasons': []}
    try:
        package = strict_package(args.package.read_bytes())
        policy_raw = args.policy.read_bytes()
        api = api_factory(args.repository, environ.get(CREDENTIAL_ENV))
        context = {'repository': args.repository, 'run_id': args.run_id, 'run_attempt': args.run_attempt,
                   'workflow_ref': args.workflow_ref, 'trusted_sha': args.trusted_sha}
        out = execute_open(package, policy_raw, api, expected_package_sha256=args.package_sha256, run_context=context)
    except Hold as hold:
        out['reasons'].append({'code': hold.code, 'detail': hold.detail})
    except (OSError, ValueError) as exc:
        out['reasons'].append({'code': 'INPUT_UNREADABLE', 'detail': type(exc).__name__})
    except Exception as exc:  # fail closed
        out['reasons'].append({'code': 'UNEXPECTED_STATE', 'detail': type(exc).__name__})
    print(json.dumps(out, sort_keys=True))
    return EXIT[out['result']]


if __name__ == '__main__':
    sys.exit(main())
