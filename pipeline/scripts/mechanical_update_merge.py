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
from pathlib import Path

from mechanical_update_eligibility import Hold, check_checks, load_policy, sha256

TIMEOUT = 60
PAGE = 100
MAX_PAGES = 20
SHA1 = re.compile(r'[0-9a-f]{40}')
SHA256 = re.compile(r'[0-9a-f]{64}')
DECISION_KEYS = {'decision', 'reasons', 'policy_sha256', 'facts_sha256', 'pr', 'head_sha', 'base_sha', 'unit',
                 'old_version', 'new_version', 'files', 'author_id', 'checks', 'run'}
RUN_KEYS = {'repository', 'run_id', 'run_attempt', 'workflow_ref', 'trusted_sha'}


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
        if proc.returncode != 0:
            stderr = proc.stderr.decode('utf-8', 'replace')
            code = 'CREDENTIAL_REJECTED' if re.search(r'HTTP (401|403)', stderr) else 'API_REFUSED'
            raise Hold(code, f'{method} {path}: {stderr[:200]}')
        try:
            return json.loads(proc.stdout or b'{}')
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise Hold('API_INVALID_RESPONSE', f'{method} {path}') from exc

    def pull(self, number):
        data = self._call(f'pulls/{self._number(number)}')
        return {'state': data['state'], 'merged': data['merged'], 'draft': data['draft'],
                'head_sha': data['head']['sha'], 'base_sha': data['base']['sha'], 'base_ref': data['base']['ref'],
                'merge_commit_sha': data.get('merge_commit_sha')}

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


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode('utf-8')


def decision_sha256(decision):
    return sha256(canonical(decision))


def validate_decision(decision):
    """The exact shape of an ELIGIBLE decision; anything else is not a decision of the verifier."""
    ok = (isinstance(decision, dict) and set(decision) == DECISION_KEYS and decision['decision'] == 'ELIGIBLE'
          and decision['reasons'] == []
          and all(isinstance(decision[k], str) and SHA256.fullmatch(decision[k]) for k in ('policy_sha256', 'facts_sha256'))
          and all(isinstance(decision[k], str) and SHA1.fullmatch(decision[k]) for k in ('head_sha', 'base_sha'))
          and type(decision['pr']) is int and decision['pr'] >= 1 and type(decision['author_id']) is int
          and all(isinstance(decision[k], str) and decision[k] for k in ('unit', 'old_version', 'new_version'))
          and isinstance(decision['files'], list) and decision['files'] and all(isinstance(f, str) for f in decision['files'])
          and isinstance(decision['checks'], list) and _valid_run(decision['run']))
    if not ok:
        raise Hold('DECISION_INVALID', 'a decisão não tem o formato exato do verificador')


def _valid_run(run):
    return (isinstance(run, dict) and set(run) == RUN_KEYS
            and all(isinstance(run[k], str) and run[k] for k in ('repository', 'run_id', 'run_attempt', 'workflow_ref'))
            and run['run_id'].isdigit() and run['run_attempt'].isdigit()
            and isinstance(run['trusted_sha'], str) and SHA1.fullmatch(run['trusted_sha']) is not None)


def check_run(decision, *, repository, run_id, run_attempt, workflow_ref):
    """The decision must be the one THIS run's verify job wrote, for the trusted code this run is about to run."""
    run = decision['run']
    mine = {'repository': repository, 'run_id': run_id, 'run_attempt': run_attempt, 'workflow_ref': workflow_ref}
    if any(run[k] != v for k, v in mine.items()):
        raise Hold('DECISION_OF_ANOTHER_RUN', 'a decisão não é a do run, da tentativa ou do workflow que a executa')
    if run['trusted_sha'] != decision['base_sha']:
        raise Hold('TRUSTED_CODE_IS_NOT_THE_BASE', 'o código confiável não é o commit base decidido')


def execute(decision, policy_raw, api, *, expected_decision_sha256, run_context=None):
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
        if run_context is not None:
            check_run(decision, **run_context)
        policy = load_policy(policy_raw)
        if decision['policy_sha256'] != sha256(policy_raw):
            raise Hold('POLICY_CHANGED', 'a política vigente não é a da decisão')
        number, head, base = decision['pr'], decision['head_sha'], decision['base_sha']
        out.update(pr=number, head_sha=head, base_sha=base)
        live = api.pull(number)
        if live['merged']:
            if live['head_sha'] != head:
                raise Hold('HEAD_CHANGED', 'PR mesclado em outro head')
            if sorted(api.parents(live['merge_commit_sha'])) != sorted([base, head]):
                raise Hold('ALREADY_MERGED_DIFFERENTLY', 'o PR foi mesclado sobre outra base')
            out.update(result='ALREADY_MERGED', merge_commit_sha=live['merge_commit_sha'])
            return out
        if live['state'] != 'open' or live['draft'] is not False or live['base_ref'] != policy['base_ref']:
            raise Hold('PR_NOT_OPEN', f'state={live["state"]} draft={live["draft"]} base={live["base_ref"]}')
        if live['head_sha'] != head:
            raise Hold('HEAD_CHANGED', 'o head mudou desde a decisão')
        if live['base_sha'] != base or api.develop_sha() != base:
            raise Hold('BASE_CHANGED', 'a base ou a develop mudou desde a decisão')
        check_checks(policy, api.check_runs(head), head)
        try:
            answer = api.merge(number, head)
        except Hold as hold:
            # the write may have happened before the answer was lost: read the PR before saying HOLD
            try:
                after_error = api.pull(number)
            except Exception:
                raise Hold('MERGE_OUTCOME_UNKNOWN', f'{hold.code}; o estado não pôde ser relido') from hold
            if not after_error['merged']:
                raise
            written = True
            raise Hold('MERGED_UNVERIFIED', f'a resposta se perdeu ({hold.code}) mas o PR consta mesclado') from hold
        written = answer.get('merged') is True
        if not written or not isinstance(answer.get('sha'), str):
            raise Hold('MERGE_NOT_CONFIRMED', 'a API não confirmou o merge')
        after = api.pull(number)
        parents = api.parents(answer['sha'])
        if not after['merged'] or after['merge_commit_sha'] != answer['sha'] or sorted(parents) != sorted([base, head]):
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
    args = parser.parse_args(argv)
    out = {'result': 'HOLD', 'reasons': []}
    try:
        decision = strict_decision(args.decision.read_bytes())
        policy_raw = args.policy.read_bytes()
        api = api_factory(args.repository, environ.get(CREDENTIAL_ENV))
        context = {'repository': args.repository, 'run_id': args.run_id, 'run_attempt': args.run_attempt, 'workflow_ref': args.workflow_ref}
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
