#!/usr/bin/env python3
"""Executor de merge do PR mecânico (#218, D19-R1): o único passo que escreve na ``develop``.

Roda num job próprio, sem checkout e sem executar nada do PR: lê dados pela API, confere e mescla. Recebe a
decisão do verificador (``mechanical_update_eligibility.decide``) e a refaz contra o estado vivo antes de
mesclar. Pedido e read-back são coisas diferentes: o merge só vale depois de lido de volta.

Falha fechada, sempre com HOLD e o motivo, sem merge:
- decisão que não é ELIGIBLE, ou cujo SHA da política não é o da política lida agora da ``develop``;
- PR que mudou de head ou de base desde a decisão (a decisão antiga nunca vale), ou que não está aberto;
- check obrigatório que não está verde no head vivo;
- resposta da API que não confirma o merge, ou merge cujos pais não são a base e o head decididos.

Idempotente: um PR já mesclado no head decidido devolve ALREADY_MERGED e não chama o merge de novo.
O merge usa ``sha=<head decidido>``: o GitHub recusa se o head mudou entre a conferência e o merge. A API
(``Api``) é injetada; ``GitHubApi`` chama ``gh api`` com o token do job, e esse token nunca chega a código do PR.
Não cobre: o que a proteção da ``develop`` faz com o merge (ela é a barreira final) e a CI de push depois dele.
"""
import json
import subprocess

from mechanical_update_eligibility import Hold, check_checks, load_policy, sha256


class GitHubApi:
    def __init__(self, repository):
        self.repository = repository

    def _call(self, path, *fields, method='GET'):
        argv = ['gh', 'api', '--hostname', 'github.com', '-X', method, f'repos/{self.repository}/{path}']
        for field in fields:
            argv += ['-f', field]
        proc = subprocess.run(argv, capture_output=True, timeout=60)
        if proc.returncode != 0:
            raise Hold('API_REFUSED', f'{method} {path}: {proc.stderr.decode("utf-8", "replace")[:200]}')
        return json.loads(proc.stdout or b'{}')

    def pull(self, number):
        data = self._call(f'pulls/{number}')
        return {'state': data['state'], 'merged': data['merged'], 'draft': data['draft'],
                'head_sha': data['head']['sha'], 'base_sha': data['base']['sha'], 'base_ref': data['base']['ref'],
                'merge_commit_sha': data.get('merge_commit_sha')}

    def develop_sha(self):
        return self._call('git/ref/heads/develop')['object']['sha']

    def check_runs(self, sha):
        runs = self._call(f'commits/{sha}/check-runs?per_page=100')['check_runs']
        return [{'name': r['name'], 'head_sha': r['head_sha'], 'status': r['status'], 'conclusion': r['conclusion']}
                for r in runs]

    def merge(self, number, sha):
        return self._call(f'pulls/{number}/merge', f'sha={sha}', 'merge_method=merge', method='PUT')

    def parents(self, sha):
        return [p['sha'] for p in self._call(f'commits/{sha}')['parents']]


def execute(decision, policy_raw, api):
    """MERGED, ALREADY_MERGED or HOLD for one decision; never raises."""
    out = {'result': 'HOLD', 'reasons': [], 'decision_sha256': sha256(json.dumps(decision, sort_keys=True).encode())}
    try:
        policy = load_policy(policy_raw)
        if not isinstance(decision, dict) or decision.get('decision') != 'ELIGIBLE':
            raise Hold('DECISION_NOT_ELIGIBLE', 'só uma decisão ELIGIBLE chega ao merge')
        if decision.get('policy_sha256') != sha256(policy_raw):
            raise Hold('POLICY_CHANGED', 'a política vigente não é a da decisão')
        number, head, base = decision['pr'], decision['head_sha'], decision['base_sha']
        out.update(pr=number, head_sha=head, base_sha=base)
        live = api.pull(number)
        if live['merged']:
            if live['head_sha'] != head:
                raise Hold('HEAD_CHANGED', 'PR mesclado em outro head')
            out['result'] = 'ALREADY_MERGED'
            out['merge_commit_sha'] = live['merge_commit_sha']
            return out
        if live['state'] != 'open' or live['draft'] is not False or live['base_ref'] != policy['base_ref']:
            raise Hold('PR_NOT_OPEN', f'state={live["state"]} draft={live["draft"]} base={live["base_ref"]}')
        if live['head_sha'] != head:
            raise Hold('HEAD_CHANGED', 'o head mudou desde a decisão')
        if live['base_sha'] != base or api.develop_sha() != base:
            raise Hold('BASE_CHANGED', 'a base ou a develop mudou desde a decisão')
        check_checks(policy, api.check_runs(head), head)
        answer = api.merge(number, head)
        if answer.get('merged') is not True or not isinstance(answer.get('sha'), str):
            raise Hold('MERGE_NOT_CONFIRMED', 'a API não confirmou o merge')
        after = api.pull(number)
        parents = api.parents(answer['sha'])
        if not after['merged'] or after['merge_commit_sha'] != answer['sha'] or sorted(parents) != sorted([base, head]):
            raise Hold('MERGE_READBACK_DIFFERS', 'o merge lido de volta não tem a base e o head decididos')
        out.update(result='MERGED', merge_commit_sha=answer['sha'])
    except Hold as hold:
        out['reasons'].append({'code': hold.code, 'detail': hold.detail})
    except Exception as exc:  # fail closed
        out['reasons'].append({'code': 'UNEXPECTED_STATE', 'detail': type(exc).__name__})
    return out
