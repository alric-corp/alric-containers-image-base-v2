#!/usr/bin/env python3
"""O pedido de atualização de pino que o ciclo agendado publica (#239, 3c-3) lido pelo job ``produce`` do #218.

O ``cycle-schedule.yml`` avalia a ``develop`` e, quando o fornecedor oficial está à frente do pino de uma rota, publica o
artifact ``cycle-schedule-pin-requests-r<run>-a<tentativa>`` com ``pin-update-request.json``. Este módulo lê esse ZIP como
DADO, no job sem credencial de escrita, e devolve o único pedido que o run vai atender:

- o ZIP tem o SHA-256 que o despacho informou (a identidade do ZIP do pedido, separada da do ZIP da decisão), traz exatamente
  um arquivo regular com o nome fixo e cabe no limite;
- o JSON tem o esquema exato do emissor e nomeia este repositório, a decisão (run, tentativa, ID e SHA-256 do ZIP da decisão)
  que o despacho informou e um SHA de ``develop`` de 40 hex;
- a tentativa de avaliação (run e tentativa do despacho) é relida com ``actions:read``: é o ``cycle-schedule.yml`` agendado na
  ``develop`` deste repositório; o SHA dela é o dos dois artifacts (envelope e decisão) e o ``sha`` do envelope;
- o pedido escolhido é o da chave e da unidade informadas, e só o pino do pacote Node da própria rota (``image-base-nodejs-<major>``)
  com versão canônica da linha do major: qualquer outro pacote no pedido, versão de outra linha ou retrocesso é HOLD;
- o pino que o pedido dizia estar em vigor (``pinned``) tem de ser o da receita da base protegida, ou já a versão pedida
  (nesse caso o abridor devolve NOOP sem escrita); qualquer outra versão em vigor é ``REQUEST_STALE``.

Nada do ZIP é executado e nenhum caminho dele é usado para escrever: lê-se um nome fixo, em memória.
"""
import argparse
import hashlib
import io
import json
import sys
import zipfile
from pathlib import Path

from mechanical_update_eligibility import SHA1, VERSION, Hold, load_policy, pins, strict_json, version_tuple
from mechanical_update_merge import SHA256

MEMBER = 'pin-update-request.json'
MAX_ZIP_BYTES = 256 * 1024
MAX_JSON_BYTES = 256 * 1024
RECORD = 'cycle-schedule-pin-requests'
DOC_KEYS = {'schema_version', 'record', 'repository', 'sha', 'decision_run', 'decision_attempt', 'artifact_id', 'artifact_sha256',
            'requests'}
REQUEST_KEYS = {'unit', 'key', 'pins'}
PIN_KEYS = {'package', 'pinned', 'available'}
KEY = SHA256
SCHEDULE_PATH = '.github/workflows/cycle-schedule.yml'


def _same(value, text):
    """An id of the emitter (an int or a decimal string) against the text the dispatch carried."""
    return isinstance(value, (int, str)) and not isinstance(value, bool) and str(value) == text


def check_run_meta(meta, *, repository, run_id, attempt):
    """The evaluation attempt the dispatch names (``GET /actions/runs/{run}/attempts/{attempt}``), as the emitter proves it: this
    repository, that run and attempt, the cycle schedule workflow on the develop and a scheduled event. Returns the SHA it ran at."""
    ok = (isinstance(meta, dict) and _same(meta.get('id'), run_id) and _same(meta.get('run_attempt'), attempt)
          and meta.get('path') == SCHEDULE_PATH and meta.get('event') == 'schedule' and meta.get('head_branch') == 'develop'
          and isinstance(meta.get('head_sha'), str) and SHA1.fullmatch(meta['head_sha'])
          and isinstance(meta.get('repository'), dict) and meta['repository'].get('full_name') == repository)
    if not ok:
        raise Hold('RUN_NOT_THE_SCHEDULE_ATTEMPT', 'o run e a tentativa do despacho não são do cycle-schedule.yml agendado na develop deste repositório')
    return meta['head_sha']


def check_artifact_meta(meta, *, name, run_id, sha256_hex, head_sha, branch='develop'):
    """The listing entry of an artifact (``GET /actions/artifacts/{id}``) against what the dispatch said: the name the
    emitter gives it for this run and attempt, not expired, produced by that run on the develop at the SHA of the proven attempt,
    and the digest of its ZIP."""
    ok = (isinstance(meta, dict) and meta.get('name') == name and meta.get('expired') is False and meta.get('digest') == f'sha256:{sha256_hex}'
          and isinstance(meta.get('workflow_run'), dict) and _same(meta['workflow_run'].get('id'), run_id)
          and meta['workflow_run'].get('head_branch') == branch and meta['workflow_run'].get('head_sha') == head_sha)
    if not ok:
        raise Hold('ARTIFACT_NOT_THE_ONE_NAMED', f'{name}: nome, run, ramo, validade ou digest diferem do despacho')


def read_zip(zip_bytes, expected_sha256):
    """The request document of the ZIP the dispatch named, or a Hold."""
    if not isinstance(expected_sha256, str) or not SHA256.fullmatch(expected_sha256):
        raise Hold('REQUEST_ZIP_DIGEST_MISSING', 'o SHA-256 do ZIP do pedido não veio no despacho')
    if not isinstance(zip_bytes, bytes) or not zip_bytes or len(zip_bytes) > MAX_ZIP_BYTES:
        raise Hold('REQUEST_ZIP_INVALID', 'o ZIP do pedido está vazio ou acima do limite')
    if hashlib.sha256(zip_bytes).hexdigest() != expected_sha256:
        raise Hold('REQUEST_ZIP_TAMPERED', 'o ZIP baixado não é o que o despacho nomeou')
    try:
        with zipfile.ZipFile(io.BytesIO(zip_bytes)) as archive:
            infos = archive.infolist()
            if len(infos) != 1 or infos[0].filename != MEMBER or infos[0].is_dir() or infos[0].file_size > MAX_JSON_BYTES:
                raise Hold('REQUEST_ZIP_INVALID', f'o ZIP não tem exatamente {MEMBER}')
            if (infos[0].external_attr >> 28) not in (0, 8):  # a regular file (or an unset mode), never a link
                raise Hold('REQUEST_ZIP_INVALID', f'{MEMBER} não é um arquivo regular')
            raw = archive.read(infos[0])
    except zipfile.BadZipFile as exc:
        raise Hold('REQUEST_ZIP_INVALID', 'o ZIP do pedido não abre') from exc
    if len(raw) > MAX_JSON_BYTES:
        raise Hold('REQUEST_ZIP_INVALID', 'o JSON do pedido passa do limite')
    return strict_json(raw, 'pedido')


def select_request(doc, *, repository, decision_run, decision_attempt, decision_artifact_id, decision_artifact_sha256, unit, key, policy_raw,
                   current_version, run_head_sha):
    """The one request this run serves, validated against the dispatch and the policy; ``current_version`` is what the
    recipe of the protected base pins today. Returns the plan: unit, key, version, pinned."""
    policy = load_policy(policy_raw)
    spec = policy['contract']
    ok = (isinstance(doc, dict) and set(doc) == DOC_KEYS and doc['schema_version'] == 1 and type(doc['schema_version']) is int
          and doc['record'] == RECORD and doc['repository'] == repository and isinstance(doc['sha'], str) and SHA1.fullmatch(doc['sha'])
          and isinstance(doc['artifact_sha256'], str) and isinstance(doc['requests'], list) and doc['requests'])
    if not ok:
        raise Hold('REQUEST_INVALID', 'o pedido não tem o esquema do emissor ou é de outro repositório')
    if doc['sha'] != run_head_sha:
        raise Hold('REQUEST_NOT_OF_THE_ATTEMPT', 'o SHA do envelope não é o SHA da tentativa de avaliação do despacho')
    if not (_same(doc['decision_run'], decision_run) and _same(doc['decision_attempt'], decision_attempt)
            and _same(doc['artifact_id'], decision_artifact_id) and doc['artifact_sha256'] == decision_artifact_sha256):
        raise Hold('REQUEST_NOT_OF_THE_DECISION', 'o pedido não nomeia a decisão (run, tentativa, ID e SHA-256 do ZIP) do despacho')
    if unit not in spec['units'] or not isinstance(key, str) or not KEY.fullmatch(key):
        raise Hold('REQUEST_OUTSIDE_POLICY', f'unidade ou chave fora da política: {unit!r}')
    chosen = [r for r in doc['requests'] if isinstance(r, dict) and r.get('key') == key]
    if len(chosen) != 1:
        raise Hold('REQUEST_NOT_FOUND', f'{len(chosen)} pedidos com a chave {key}')
    request = chosen[0]
    if set(request) != REQUEST_KEYS or request['unit'] != unit or not isinstance(request['pins'], list) or not request['pins']:
        raise Hold('REQUEST_INVALID', 'o pedido escolhido não é da unidade informada ou não tem pinos')
    major = spec['units'][unit]
    package = f'image-base-nodejs-{major}'
    for pin in request['pins']:
        if not isinstance(pin, dict) or set(pin) != PIN_KEYS or not all(isinstance(pin[k], str) for k in PIN_KEYS):
            raise Hold('REQUEST_INVALID', 'um pino do pedido fora do esquema')
    if [p['package'] for p in request['pins']] != [package]:
        raise Hold('REQUEST_OUTSIDE_POLICY', f'o pedido não é só do pacote {package}')
    pin = request['pins'][0]
    available, pinned = pin['available'], pin['pinned']
    if not VERSION.fullmatch(available) or not available.startswith(f'{major}.') or not VERSION.fullmatch(pinned):
        raise Hold('REQUEST_OUTSIDE_POLICY', 'versão pedida fora do formato ou de outra linha do Node')
    if version_tuple(available) <= version_tuple(pinned):
        raise Hold('REQUEST_OUTSIDE_POLICY', 'o pedido não é de uma versão mais nova que o pino')
    if current_version not in (pinned, available):
        raise Hold('REQUEST_STALE', f'a base protegida pina {current_version}; o pedido partia de {pinned}')
    return {'unit': unit, 'key': key, 'version': available, 'pinned': pinned, 'request_sha': doc['sha']}


def current_pin(policy_raw, unit, recipe_text):
    """The version the recipe of the protected base pins, read with the same reader the opener uses."""
    return pins(recipe_text)['version'][0]


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument('--zip', type=Path, required=True)
    parser.add_argument('--zip-sha256', required=True)
    parser.add_argument('--policy', type=Path, required=True)
    parser.add_argument('--recipe', type=Path, required=True, help='the recipe of the unit read from the protected checkout')
    parser.add_argument('--repository', required=True)
    parser.add_argument('--decision-run', required=True)
    parser.add_argument('--decision-attempt', required=True)
    parser.add_argument('--decision-artifact-id', required=True)
    parser.add_argument('--decision-artifact-sha256', required=True)
    parser.add_argument('--unit', required=True)
    parser.add_argument('--key', required=True)
    parser.add_argument('--run-meta', type=Path, required=True, help='GET /actions/runs/{run}/attempts/{attempt} of the evaluation')
    parser.add_argument('--request-artifact-meta', type=Path, required=True, help='GET /actions/artifacts/{id} of the request ZIP')
    parser.add_argument('--decision-artifact-meta', type=Path, required=True, help='GET /actions/artifacts/{id} of the decision ZIP')
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args(argv)
    out = {'result': 'HOLD', 'reasons': []}
    try:
        run, attempt = args.decision_run, args.decision_attempt
        head_sha = check_run_meta(json.loads(args.run_meta.read_text(encoding='utf-8')), repository=args.repository, run_id=run, attempt=attempt)
        check_artifact_meta(json.loads(args.request_artifact_meta.read_text(encoding='utf-8')), name=f'cycle-schedule-pin-requests-r{run}-a{attempt}',
                            run_id=run, sha256_hex=args.zip_sha256, head_sha=head_sha)
        check_artifact_meta(json.loads(args.decision_artifact_meta.read_text(encoding='utf-8')), name=f'cycle-schedule-decision-r{run}-a{attempt}',
                            run_id=run, sha256_hex=args.decision_artifact_sha256, head_sha=head_sha)
        doc = read_zip(args.zip.read_bytes(), args.zip_sha256)
        policy_raw = args.policy.read_bytes()
        plan = select_request(doc, repository=args.repository, decision_run=args.decision_run, decision_attempt=args.decision_attempt,
                              decision_artifact_id=args.decision_artifact_id, decision_artifact_sha256=args.decision_artifact_sha256,
                              unit=args.unit, key=args.key, policy_raw=policy_raw,
                              current_version=current_pin(policy_raw, args.unit, args.recipe.read_text(encoding='utf-8')), run_head_sha=head_sha)
        args.out.write_text(json.dumps(plan, sort_keys=True) + '\n', encoding='utf-8')
        out = {'result': 'REQUEST', 'reasons': [], **plan}
    except Hold as hold:
        out['reasons'].append({'code': hold.code, 'detail': hold.detail})
    except (OSError, ValueError) as exc:
        out['reasons'].append({'code': 'INPUT_UNREADABLE', 'detail': type(exc).__name__})
    except Exception as exc:  # fail closed
        out['reasons'].append({'code': 'UNEXPECTED_STATE', 'detail': type(exc).__name__})
    print(json.dumps(out, sort_keys=True))
    return 0 if out['result'] == 'REQUEST' else 2


if __name__ == '__main__':
    sys.exit(main())
