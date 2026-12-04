#!/usr/bin/env python3
"""Executor de merge do PR mecânico (#218, D19-R1): o único passo que escreve na ``develop``.

Roda num job próprio, sem checkout e sem executar nada do PR: lê dados pela API, confere e mescla. Recebe a
decisão do verificador (``mechanical_update_eligibility.decide``) e a refaz contra o estado vivo antes de
mesclar. Pedido e read-back são coisas diferentes: o merge só vale depois de lido de volta.

Fronteira de autoridade. A decisão é um dado: o executor valida o formato exato dela, confere o SHA-256 que o
job de verificação publicou e só depois olha o PR. Uma decisão forjada, de outro PR, de outra política ou
adulterada vira HOLD antes de qualquer chamada de escrita.

Duas famílias de falha, nunca misturadas:
- **antes de escrever** (nenhum merge foi feito): ``HOLD`` com o motivo; pode ser repetido depois de corrigido;
- **depois de escrever** (a API confirmou o merge, ou não se sabe): ``MERGED_UNVERIFIED`` ou
  ``MERGE_OUTCOME_UNKNOWN``. Nunca se repete o merge; o resultado pede reconciliação, não nova tentativa.

Idempotente: um PR já mesclado no head decidido, com merge commit de pais iguais à base e ao head decididos,
devolve ``ALREADY_MERGED`` e não chama o merge de novo. O merge usa ``sha=<head decidido>``: o GitHub recusa
se o head mudou entre a conferência e o merge. A base não tem parâmetro no PUT: quem a mantém é a proteção da
``develop`` (branch atualizada exigida), que só vale para quem não a contorna; por isso a credencial não pode ser
de administrador e o read-back confere que os pais do merge são exatamente a base e o head decididos. Se a
``develop`` andou na janela, o merge existe e o resultado é ``MERGED_UNVERIFIED``. A API (``Api``) é injetada;
``GitHubApi`` chama ``gh api`` com a credencial dada, e essa credencial nunca chega a código do PR.
"""
import argparse
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

from mechanical_update_eligibility import (VERSION, Hold, apko_paths, check_checks, load_policy, release_paths,
                                           sha256, version_tuple)
import mechanical_update_eligibility as elig

TIMEOUT = 60
MERGEABLE_RETRIES = 3
MERGEABLE_WAIT = 2
SLEEP = time.sleep
PAGE = 100
MAX_PAGES = 20
SHA1 = re.compile(r'[0-9a-f]{40}')
SHA256 = re.compile(r'[0-9a-f]{64}')
DECISION_KEYS = {'decision', 'reasons', 'policy_sha256', 'facts_sha256', 'pr', 'head_sha', 'base_sha', 'unit',
                 'old_version', 'new_version', 'files', 'author_id', 'checks', 'run', 'trust_binding', 'expected_head_sha', 'observed_head_sha'}
COVERAGE_DECISION_KEYS = DECISION_KEYS | {'capture'}  # the decision of the class coverage_evidence names the capture it was recomputed from; no other class has the key
RUN_KEYS = {'repository', 'run_id', 'run_attempt', 'workflow_ref', 'trusted_sha'}
TRUST_BINDING_KEYS = {'gate', 'satisfied_by', 'trust_commit', 'base_sha'}
RUN_CONTEXT_KEYS = {'repository', 'run_id', 'run_attempt', 'workflow_ref', 'trusted_sha'}
HTTP = re.compile(r'HTTP (\d{3})')


class GitHubApi:
    """``gh api`` with an explicit credential. Every call has the same timeout and the verb the endpoint needs."""

    def __init__(self, repository, token, runner=subprocess.run):
        if not isinstance(repository, str) or not re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+', repository):
            raise Hold('API_CONFIGURATION', 'repositório fora do formato dono/nome')
        if not isinstance(token, str) or not token.strip():
            raise Hold('CREDENTIAL_ABSENT', 'a credencial de escrita não foi entregue ao job')
        self.repository, self.token, self.runner = repository, token, runner

    def _call(self, path, *fields, method='GET'):
        argv = ['gh', 'api', '--hostname', 'github.com', '-X', method, f'repos/{self.repository}/{path}']
        for field in fields:
            argv += ['-f', field]
        env = {**os.environ, 'GH_TOKEN': self.token}
        env.pop('GITHUB_TOKEN', None)
        try:
            proc = self.runner(argv, capture_output=True, timeout=TIMEOUT, check=False, env=env)
        except subprocess.TimeoutExpired as exc:
            raise Hold('API_TIMEOUT', f'{method} {path}') from exc
        except OSError as exc:
            raise Hold('API_UNAVAILABLE', f'{method} {path}: {type(exc).__name__}') from exc
        if proc.returncode != 0:
            stderr = proc.stderr.decode('utf-8', 'replace')
            found = HTTP.search(stderr)
            status = int(found.group(1)) if found else None
            if status in (403, 429) and re.search(r'rate limit', stderr, re.I):
                code = 'API_RATE_LIMITED'  # a failure to retry later, never an empty answer and never a bad credential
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

    def pull(self, number):
        data = self._call(f'pulls/{self._number(number)}')
        return {'state': data['state'], 'merged': data['merged'], 'draft': data['draft'],
                'head_sha': data['head']['sha'], 'base_sha': data['base']['sha'], 'base_ref': data['base']['ref'],
                'merge_commit_sha': data.get('merge_commit_sha'), 'mergeable_state': data.get('mergeable_state')}

    def pull_binding(self, number):
        """The head and the branch of the PR and the body that names the capture (read only by the class coverage_evidence)."""
        data = self._call(f'pulls/{self._number(number)}')
        return {'head_sha': data['head']['sha'], 'head_ref': data['head']['ref'], 'body': data.get('body') or ''}

    def compare(self, base, head):
        """How ``head`` stands against ``base``: ahead of it and not behind it means the base is an ancestor of the head."""
        data = self._call(f'compare/{self._sha(base)}...{self._sha(head)}')
        return {'status': data['status'], 'ahead_by': data['ahead_by'], 'behind_by': data['behind_by']}

    def develop_sha(self):
        ref = self._call('git/ref/heads/develop')['object']
        if ref.get('type') != 'commit':
            raise Hold('API_INVALID_RESPONSE', 'a ref da develop não aponta para um commit')
        return ref['sha']

    def check_runs(self, sha):
        runs, total = [], None
        for page in range(1, MAX_PAGES + 1):
            data = self._call(f'commits/{self._sha(sha)}/check-runs?per_page={PAGE}&page={page}')
            got = data['check_runs']
            total = data['total_count'] if total is None else total
            runs += [{'name': r['name'], 'head_sha': r['head_sha'], 'status': r['status'],
                      'conclusion': r['conclusion'], 'app_slug': (r.get('app') or {}).get('slug')} for r in got]
            if len(runs) >= total or not got:
                break
        if len(runs) != total:
            raise Hold('CHECKS_INCOMPLETE', f'{len(runs)} de {total} check runs lidos')
        return runs

    def merge(self, number, sha):
        return self._call(f'pulls/{self._number(number)}/merge', f'sha={self._sha(sha)}', 'merge_method=merge',
                          method='PUT')

    def parents(self, sha):
        return [p['sha'] for p in self._call(f'commits/{self._sha(sha)}')['parents']]

    @staticmethod
    def _number(number):
        if type(number) is not int or number < 1:
            raise Hold('API_CONFIGURATION', 'número de PR inválido')
        return number

    @staticmethod
    def _sha(sha):
        if not isinstance(sha, str) or not SHA1.fullmatch(sha):
            raise Hold('API_CONFIGURATION', 'SHA fora do formato')
        return sha


# ---- the class coverage_evidence --------------------------------------------------------------------------------
# The executor job fetches only this file, the eligibility module, the receipt writer and the policy, each checked against the object of the protected SHA, so the
# few rules of the class it needs live HERE. ``build_tests/test_mechanical_update_merge.py`` pins every one of them to ``mechanical_update_coverage.py``.
COVERAGE_IDENTITY_KEYS = {'run_id', 'attempt', 'digest', 'trusted_sha'}
COVERAGE_BINDING = re.compile(r'Capture: run `([1-9][0-9]{0,18})`, attempt `([1-9][0-9]{0,18})`, protected commit `([0-9a-f]{40})`, ZIP `(sha256:[0-9a-f]{64})`\.')
COVERAGE_RELEASE_FILES = ('PINS', 'SHASUMS256.txt', 'SHASUMS256.txt.sig')
COVERAGE_MAX_FILES = 400
COVERAGE_UNIT = re.compile(r'nodejs[0-9]{2}')


def coverage_identity(identity):
    ok = (isinstance(identity, dict) and set(identity) == COVERAGE_IDENTITY_KEYS and type(identity['run_id']) is int and identity['run_id'] > 0
          and type(identity['attempt']) is int and identity['attempt'] > 0 and isinstance(identity['digest'], str)
          and re.fullmatch('sha256:[0-9a-f]{64}', identity['digest']) is not None and isinstance(identity['trusted_sha'], str)
          and SHA1.fullmatch(identity['trusted_sha']) is not None)
    if not ok:
        raise Hold('CAPTURE_IDENTITY_INVALID', 'a identidade da captura não tem o formato exato')
    return identity


def coverage_binding(body):
    """The identity the body of the PR names in its ONE ``Capture:`` line, or a Hold."""
    lines = [line.rstrip('\r') for line in (body if isinstance(body, str) else '').split('\n') if line.startswith('Capture:')]
    match = COVERAGE_BINDING.fullmatch(lines[0]) if len(lines) == 1 else None
    if match is None:
        raise Hold('CAPTURE_BINDING_MISSING', 'o corpo do PR não nomeia a captura em exatamente uma linha no formato fechado')
    return {'run_id': int(match.group(1)), 'attempt': int(match.group(2)), 'digest': match.group(4), 'trusted_sha': match.group(3)}


def coverage_head_ref(unit, version):
    return f'mechanical/{unit}-coverage-{version}'


def coverage_allowed_path(unit, version, path):
    if not isinstance(unit, str) or not COVERAGE_UNIT.fullmatch(unit) or not VERSION.fullmatch(version) or not isinstance(path, str):
        return False
    base = f'pipeline/release/{unit}/'
    if not path.startswith(base) or '..' in path.split('/') or path != path.strip():
        return False
    rest = path[len(base):]
    patterns = (r'coverage/assessment\.json', r'coverage/non-regression\.json', r'coverage/d41-closure/[0-9a-f]{64}\.json',
                r'coverage/d46-sources/[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*', re.escape(f'v{version}') + r'/(PINS|SHASUMS256\.txt|SHASUMS256\.txt\.sig)')
    return any(re.fullmatch(pattern, rest) for pattern in patterns)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode('utf-8')


def decision_sha256(decision):
    return sha256(canonical(decision))


def validate_decision(decision):
    """The exact shape of an ELIGIBLE decision; anything else is not a decision of the verifier."""
    keys = COVERAGE_DECISION_KEYS if isinstance(decision, dict) and 'capture' in decision else DECISION_KEYS
    ok = (isinstance(decision, dict) and set(decision) == keys and decision['decision'] == 'ELIGIBLE'
          and decision['reasons'] == []
          and all(isinstance(decision[k], str) and SHA256.fullmatch(decision[k]) for k in ('policy_sha256', 'facts_sha256'))
          and all(isinstance(decision[k], str) and SHA1.fullmatch(decision[k]) for k in ('head_sha', 'base_sha'))
          and decision['expected_head_sha'] == decision['observed_head_sha'] == decision['head_sha']
          and type(decision['pr']) is int and decision['pr'] >= 1 and type(decision['author_id']) is int
          and all(isinstance(decision[k], str) and decision[k] for k in ('unit', 'old_version', 'new_version'))
          and isinstance(decision['files'], list) and decision['files'] and all(isinstance(f, str) for f in decision['files'])
          and isinstance(decision['checks'], list) and _valid_run(decision['run']))
    if not ok:
        raise Hold('DECISION_INVALID', 'a decisão não tem o formato exato do verificador')
    binding = decision['trust_binding']
    if (not isinstance(binding, dict) or set(binding) != TRUST_BINDING_KEYS or binding['gate'] != 'TRUST_BINDING'
            or binding['satisfied_by'] != 'mechanical-update-verify'
            or not (binding['trust_commit'] == binding['base_sha'] == decision['base_sha'])):
        raise Hold('TRUST_BINDING_NOT_RECORDED', 'a decisão não registra o commit de confiança como a base protegida')
    if 'capture' in decision and coverage_identity(decision['capture'])['trusted_sha'] != decision['base_sha']:
        raise Hold('DECISION_INVALID', 'a captura da decisão é de outro commit protegido que a base')


def _valid_run(run):
    return (isinstance(run, dict) and set(run) == RUN_KEYS
            and all(isinstance(run[k], str) and run[k] for k in ('repository', 'run_id', 'run_attempt', 'workflow_ref'))
            and run['run_id'].isdigit() and run['run_attempt'].isdigit()
            and isinstance(run['trusted_sha'], str) and SHA1.fullmatch(run['trusted_sha']) is not None)


def check_run(decision, *, repository, run_id, run_attempt, workflow_ref, trusted_sha):
    """The decision must be the one THIS run's verify job wrote, for the trusted code this run is about to run."""
    run = decision['run']
    mine = {'repository': repository, 'run_id': run_id, 'run_attempt': run_attempt, 'workflow_ref': workflow_ref}
    if any(run[k] != v for k, v in mine.items()):
        raise Hold('DECISION_OF_ANOTHER_RUN', 'a decisão não é a do run, da tentativa ou do workflow que a executa')
    if run['trusted_sha'] != decision['base_sha']:
        raise Hold('TRUSTED_CODE_IS_NOT_THE_BASE', 'o código confiável não é o commit base decidido')
    # the SHA this job fetched the executor and the policy at is the one the decision was written for
    if trusted_sha != run['trusted_sha']:
        raise Hold('FETCHED_CODE_IS_NOT_THE_TRUSTED_SHA', 'o executor e a política foram buscados em outro SHA que o da decisão')


def check_decision_against_policy(decision, policy):
    """The executor does not take the verifier's word: the content of the decision must itself fit the policy.

    Unit, files (the recipe and the three release files of the new version, plus the apko pair only for a route-active
    unit), versions, author and checks are read against the policy the executor loaded, so a decision that the
    verifier would have refused cannot be merged by a forged hash that happens to match."""
    spec = policy['contract']
    unit = decision['unit']
    major = spec['units'].get(unit)
    if major is None:
        raise Hold('DECISION_OUTSIDE_POLICY', f'unidade {unit}')
    for key in ('old_version', 'new_version'):
        if not VERSION.fullmatch(decision[key]):
            raise Hold('DECISION_OUTSIDE_POLICY', f'{key} fora do formato')
    if not version_tuple(decision['new_version']) > version_tuple(decision['old_version']):
        raise Hold('DECISION_OUTSIDE_POLICY', 'a versão nova não é maior')
    if 'capture' in decision:  # the class coverage_evidence: its own closed set of paths, never the recipe's
        _check_coverage_files(decision)
        _check_common(decision, policy)
        return
    proposal = {'unit': unit, 'old_version': decision['old_version'], 'new_version': decision['new_version']}
    recipe = spec['recipe'].replace('{major}', major)
    release = release_paths(policy, proposal)
    apko = apko_paths(policy, proposal)
    files = decision['files']
    if files != sorted(set(files)) or not ({recipe} | release) <= set(files) or not set(files) <= {recipe} | release | apko:
        raise Hold('DECISION_OUTSIDE_POLICY', 'os arquivos da decisão não são os da atualização mecânica da unidade')
    if len(files) > policy['max_files'] + len(apko):
        raise Hold('DECISION_OUTSIDE_POLICY', 'arquivos demais')
    _check_common(decision, policy)


def _check_common(decision, policy):
    if decision['author_id'] not in policy['authors']:
        raise Hold('DECISION_OUTSIDE_POLICY', 'autor fora da política')
    checks = decision['checks']
    if (not all(isinstance(c, (list, tuple)) and len(c) == 2 and all(isinstance(x, str) for x in c) for c in checks)
            or any(c[1] != 'success' for c in checks)
            or not set(policy['required_checks']) <= {c[0] for c in checks}):
        raise Hold('DECISION_OUTSIDE_POLICY', 'os checks da decisão não são os exigidos, passados')


def _check_coverage_files(decision):
    """The files of a coverage decision are the closed set of the class and carry what every such PR carries; the class must be on."""
    if elig.COVERAGE_CLASS_ENABLED is not True:
        raise Hold('CLASS_NOT_ENABLED', 'a classe coverage_evidence só liga com o ato 7 do Owner registrado')
    unit, new, files = decision['unit'], decision['new_version'], decision['files']
    base = f'pipeline/release/{unit}/'
    required = {base + 'coverage/assessment.json', base + 'coverage/non-regression.json', *(base + f'v{new}/{name}' for name in COVERAGE_RELEASE_FILES)}
    if (files != sorted(set(files)) or not required <= set(files) or len(files) > COVERAGE_MAX_FILES
            or not all(coverage_allowed_path(unit, new, path) for path in files)):
        raise Hold('DECISION_OUTSIDE_POLICY', 'os arquivos da decisão não são os do conjunto fechado da classe coverage_evidence')


def still_decided(live, policy, head, base):
    """One reading of the PR against the decision: open, not a draft, into the policy's branch, at the decided head and base.

    It is applied to the first reading and to every later one, so a target that was renamed to the same commit, or a PR
    turned into a draft while the state was awaited, is seen by the same rules."""
    if live['state'] != 'open' or live['draft'] is not False or live['base_ref'] != policy['base_ref']:
        raise Hold('PR_NOT_OPEN', f'state={live["state"]} draft={live["draft"]} base={live["base_ref"]}')
    if live['head_sha'] != head:
        raise Hold('HEAD_CHANGED', 'o head mudou desde a decisão')
    if live['base_sha'] != base:
        raise Hold('BASE_CHANGED', 'a base ou a develop mudou desde a decisão')


def _may_have_written(hold):
    """After a failed PUT: could the merge have been done anyway? Only a definite refusal says no.

    A timeout, an unreadable answer, a server error (5xx) or an error with no HTTP status leave it open; a 4xx the
    API answered (401, 403, 404, 405, 409, 422, 429) means it was refused before any write."""
    status = getattr(hold, 'http_status', None)
    return hold.code in ('API_TIMEOUT', 'API_INVALID_RESPONSE', 'API_UNAVAILABLE') or status is None or status >= 500


def execute(decision, policy_raw, api, *, expected_decision_sha256, run_context):
    """MERGED, ALREADY_MERGED, HOLD (nothing written), MERGED_UNVERIFIED or MERGE_OUTCOME_UNKNOWN; never raises."""
    out = {'result': 'HOLD', 'reasons': []}
    written = False
    try:
        if not isinstance(expected_decision_sha256, str) or not SHA256.fullmatch(expected_decision_sha256):
            raise Hold('DECISION_INVALID', 'SHA-256 da decisão ausente')
        out['decision_sha256'] = decision_sha256(decision) if isinstance(decision, (dict, list)) else None
        if out['decision_sha256'] != expected_decision_sha256:
            raise Hold('DECISION_TAMPERED', 'a decisão não é a que o job de verificação publicou')
        validate_decision(decision)
        if not isinstance(run_context, dict) or set(run_context) != RUN_CONTEXT_KEYS:
            raise Hold('RUN_CONTEXT_MISSING', 'o executor não recebeu o run, a tentativa, o workflow e o SHA buscado')
        check_run(decision, **run_context)
        policy = load_policy(policy_raw)
        if decision['policy_sha256'] != sha256(policy_raw):
            raise Hold('POLICY_CHANGED', 'a política vigente não é a da decisão')
        check_decision_against_policy(decision, policy)
        number, head, base = decision['pr'], decision['head_sha'], decision['base_sha']
        out.update(pr=number, head_sha=head, base_sha=base)
        live = api.pull(number)
        if live['merged']:
            if live['head_sha'] != head:
                raise Hold('HEAD_CHANGED', 'PR mesclado em outro head')
            if live['base_ref'] != policy['base_ref']:
                raise Hold('ALREADY_MERGED_DIFFERENTLY', f'o PR foi mesclado em {live["base_ref"]}')
            if sorted(api.parents(live['merge_commit_sha'])) != sorted([base, head]):
                raise Hold('ALREADY_MERGED_DIFFERENTLY', 'o PR foi mesclado sobre outra base')
            out.update(result='ALREADY_MERGED', merge_commit_sha=live['merge_commit_sha'])
            return out
        still_decided(live, policy, head, base)
        if api.develop_sha() != base:
            raise Hold('BASE_CHANGED', 'a base ou a develop mudou desde a decisão')
        for _ in range(MERGEABLE_RETRIES):
            if live['mergeable_state'] not in (None, 'unknown'):
                break
            # GitHub computes the state after a push: unknown is "not yet", read again (bounded) before saying no
            SLEEP(MERGEABLE_WAIT)
            live = api.pull(number)
            if live['merged']:
                raise Hold('HEAD_CHANGED', 'o PR foi mesclado enquanto se esperava o estado de mesclagem')
            still_decided(live, policy, head, base)  # every reading gets the whole validation, not only the SHAs
        if live['mergeable_state'] != 'clean':
            raise Hold('PR_NOT_CLEAN', f'mergeable_state={live["mergeable_state"]!r}: o GitHub não o dá como pronto para mesclar')
        position = api.compare(base, head)
        if position['behind_by'] != 0 or position['status'] not in ('ahead', 'identical'):
            raise Hold('HEAD_NOT_ON_THE_BASE', f'o head está {position["status"]}, {position["behind_by"]} atrás da base decidida')
        check_checks(policy, api.check_runs(head), head)
        if 'capture' in decision:  # the PR names, at the decided head and now, the capture the decision was recomputed from
            bound = api.pull_binding(number)
            if bound['head_sha'] != head:
                raise Hold('HEAD_CHANGED', 'o head mudou desde a decisão')
            if bound['head_ref'] != coverage_head_ref(decision['unit'], decision['new_version']):
                raise Hold('HEAD_REF_NOT_THE_OPENER', 'o PR não é o da branch do abridor da classe')
            if coverage_binding(bound['body']) != decision['capture']:
                raise Hold('CAPTURE_NOT_THE_PRS', 'o PR deixou de nomear a captura da decisão')
        try:
            answer = api.merge(number, head)
        except Hold as hold:
            if not _may_have_written(hold):
                raise  # refused by the API before any write: nothing was written
            # the write may have happened before the answer was lost: read the PR before saying anything
            try:
                after_error = api.pull(number)
            except Exception:
                raise Hold('MERGE_OUTCOME_UNKNOWN', f'{hold.code}; o estado não pôde ser relido') from hold
            if not after_error['merged']:
                raise Hold('MERGE_OUTCOME_UNKNOWN', f'{hold.code}; o PUT pode ter sido aceito e o PR ainda não consta mesclado') from hold
            written = True
            raise Hold('MERGED_UNVERIFIED', f'a resposta se perdeu ({hold.code}) mas o PR consta mesclado') from hold
        written = answer.get('merged') is True
        if not written:
            # a 2xx that does not say "merged: true": the API answered, so the write may have happened
            raise Hold('MERGE_OUTCOME_UNKNOWN', 'a API respondeu 2xx sem confirmar o merge; o PR pode ter sido mesclado')
        if not isinstance(answer.get('sha'), str):
            raise Hold('MERGE_NOT_CONFIRMED', 'a API confirmou o merge sem o commit')
        after = api.pull(number)
        parents = api.parents(answer['sha'])
        if (not after['merged'] or after['merge_commit_sha'] != answer['sha'] or sorted(parents) != sorted([base, head])
                or after['base_ref'] != policy['base_ref']):
            raise Hold('MERGE_READBACK_DIFFERS', 'o merge lido de volta não tem a base e o head decididos')
        out.update(result='MERGED', merge_commit_sha=answer['sha'])
    except Hold as hold:
        out['reasons'].append({'code': hold.code, 'detail': hold.detail})
        if hold.code == 'MERGE_OUTCOME_UNKNOWN':
            out['result'] = 'MERGE_OUTCOME_UNKNOWN'
        elif written:
            out['result'] = 'MERGED_UNVERIFIED'
    except Exception as exc:  # fail closed
        out['reasons'].append({'code': 'UNEXPECTED_STATE', 'detail': type(exc).__name__})
        if written:
            out['result'] = 'MERGED_UNVERIFIED'
    return out


EXIT = {'MERGED': 0, 'ALREADY_MERGED': 0, 'HOLD': 2, 'MERGED_UNVERIFIED': 3, 'MERGE_OUTCOME_UNKNOWN': 4}
CREDENTIAL_ENV = 'FACTORY_MECHANICAL_UPDATE_PAT'


def main(argv=None, *, environ=None, api_factory=GitHubApi):
    """The ``merge`` job: the decision file and its SHA-256 come from the verify job, the policy from the trusted checkout.

    The credential is read from ``FACTORY_MECHANICAL_UPDATE_PAT`` and nowhere else; absent or blank it is a HOLD
    (``CREDENTIAL_ABSENT``) with exit 2, and no other credential is tried. The result is printed as JSON and the
    exit code tells the families apart: 0 merged, 2 nothing written, 3 merged but unverified, 4 outcome unknown.
    """
    environ = os.environ if environ is None else environ
    parser = argparse.ArgumentParser()
    parser.add_argument('--decision', type=Path, required=True)
    parser.add_argument('--decision-sha256', required=True)
    parser.add_argument('--policy', type=Path, required=True)
    parser.add_argument('--repository', required=True)
    parser.add_argument('--run-id', required=True)
    parser.add_argument('--run-attempt', required=True)
    parser.add_argument('--workflow-ref', required=True)
    parser.add_argument('--trusted-sha', required=True)
    args = parser.parse_args(argv)
    out = {'result': 'HOLD', 'reasons': []}
    try:
        decision = strict_decision(args.decision.read_bytes())
        policy_raw = args.policy.read_bytes()
        api = api_factory(args.repository, environ.get(CREDENTIAL_ENV))
        context = {'repository': args.repository, 'run_id': args.run_id, 'run_attempt': args.run_attempt, 'workflow_ref': args.workflow_ref,
                   'trusted_sha': args.trusted_sha}
        out = execute(decision, policy_raw, api, expected_decision_sha256=args.decision_sha256, run_context=context)
    except Hold as hold:
        out['reasons'].append({'code': hold.code, 'detail': hold.detail})
    except (OSError, ValueError) as exc:
        out['reasons'].append({'code': 'INPUT_UNREADABLE', 'detail': type(exc).__name__})
    except Exception as exc:  # fail closed
        out['reasons'].append({'code': 'UNEXPECTED_STATE', 'detail': type(exc).__name__})
    print(json.dumps(out, sort_keys=True))
    return EXIT[out['result']]


def strict_decision(raw):
    """The decision file as the verify job wrote it: UTF-8 JSON with no duplicate key and no non-finite number."""
    from mechanical_update_eligibility import strict_json
    return strict_json(raw, 'decisão')


if __name__ == '__main__':
    sys.exit(main())
