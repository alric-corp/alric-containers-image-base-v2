"""Preflight automático de conformidade do S3 de registros (#237), só de leitura e fail-closed.

Função pura sobre uma porta injetável: nada de boto3, rede, relógio ou ambiente aqui. A decisão é
PASS somente quando TODAS as conferências passam; qualquer outra coisa (versionamento `Suspended`
ou nunca habilitado, bucket ausente, leitura negada, tempo esgotado, resposta inconclusiva, política
sem um guarda exigido, ciclo de vida com expiração, versionamento recente demais) é HOLD.

Contrato de origem: CL-10 §4.3 (política do bucket de registros, D-A5), CL-09 §6.5 e §10.3 item 2
(15 minutos depois de habilitar o versionamento; pesquisa infra S3-06 e SRV-01), CL-09 §6.1
(`records-bucket-versioning`). Ambiente: só DEV; qualquer outro ambiente é HOLD (HOM e recovery têm
requisitos próprios, ainda sem contrato aqui).

O que NÃO cobre (garantias nomeiam o mecanismo e o limite):
- Não simula IAM: a permissão efetiva é a de cada leitura ter sido concedida (um 403 vira HOLD). Não
  prova que as ações de ESCRITA estejam concedidas ou negadas.
- A política é conferida por conteúdo (Deny com ações, recursos e condições exatos); não avalia o
  efeito combinado com outras políticas, SCP ou ACL, e quem pode editar a política pode retirá-los.
- O instante de habilitação do versionamento NÃO é lido do S3 (a API não o expõe): vem do registro da
  janela, injetado; ausente ou futuro vira HOLD. Não mede propagação real, só o prazo contratado.
- Uma foto: leituras em instantes distintos, sem atomicidade; escrita concorrente de um administrador
  entre a leitura e a primeira escrita da janela não é detectada.
- Nenhuma chamada é feita aqui; a porta real (outro item) é quem usa `ExpectedBucketOwner` e o
  cliente guardado da CL-11. Esta função só confere o que a porta devolve.
"""
import hashlib
import json
from datetime import datetime, timedelta, timezone

PASS = 'PASS'
HOLD = 'HOLD'

# Ações IAM de leitura que o preflight chama, uma por método da porta. A #234 as inclui na matriz de
# leitura; um teste de consistência entre as duas listas é item de integração posterior.
READ_ACTIONS = {
    'head_bucket': 's3:ListBucket',  # HeadBucket exige s3:ListBucket (identidade e existência)
    'get_bucket_versioning': 's3:GetBucketVersioning',
    'get_bucket_lifecycle': 's3:GetBucketLifecycleConfiguration',
    'get_bucket_policy': 's3:GetBucketPolicy',
}
MIN_VERSIONING_AGE = timedelta(minutes=15)
SUPPORTED_ENVIRONMENTS = frozenset({'DEV'})
_RECORD_PREFIXES = ('receipts', 'evidence', 'releases', 'approvals')


class BucketAbsent(Exception):
    """A porta levanta quando o bucket não existe (404/NoSuchBucket)."""


class ReadAccessDenied(Exception):
    """A porta levanta em 401/403 (inclui dono esperado divergente)."""


class ReadTimeout(Exception):
    """A porta levanta quando a leitura esgota o tempo ou a resposta se perde."""


class PreflightHold(Exception):
    """Levantada por `require_pass`: o orquestrador não pode fazer a primeira escrita."""

    def __init__(self, report):
        super().__init__(f'S3 records preflight HOLD: {report.holds}')
        self.report = report


class Target:
    """O que se espera: bucket (nunca vai para a evidência), região e ambiente."""

    def __init__(self, bucket, region, environment):
        self.bucket = bucket
        self.region = region
        self.environment = environment


class Report:
    def __init__(self, checks):
        self.checks = tuple(checks)
        self.decision = PASS if self.checks and all(c['outcome'] == PASS for c in self.checks) else HOLD
        self.holds = tuple(c['check'] for c in self.checks if c['outcome'] != PASS)
        self.evidence = {'decision': self.decision, 'checks': list(self.checks)}
        raw = json.dumps(self.evidence, sort_keys=True, separators=(',', ':'), ensure_ascii=True)
        self.evidence_sha256 = hashlib.sha256(raw.encode('utf-8')).hexdigest()


def _check(name, outcome, reason, action=None):
    return {'check': name, 'action': action, 'outcome': outcome, 'reason': reason}


def _read(name, method, port):
    """(valor, None) ou (None, check HOLD). Qualquer exceção desconhecida é inconclusiva."""
    action = READ_ACTIONS[method]
    try:
        return getattr(port, method)(), None
    except BucketAbsent:
        return None, _check(name, HOLD, 'ABSENT', action)
    except ReadAccessDenied:
        return None, _check(name, HOLD, 'ACCESS_DENIED', action)
    except (ReadTimeout, TimeoutError):
        return None, _check(name, HOLD, 'TIMEOUT', action)
    except Exception:  # fail-closed: não se classifica o que não se entende
        return None, _check(name, HOLD, 'INCONCLUSIVE', action)


def _identity(port, target):
    head, hold = _read('bucket-identity', 'head_bucket', port)
    action = READ_ACTIONS['head_bucket']
    if hold:
        return hold
    if not isinstance(head, dict) or not isinstance(head.get('BucketRegion'), str):
        return _check('bucket-identity', HOLD, 'INCONCLUSIVE', action)
    if head['BucketRegion'] != target.region:
        return _check('bucket-identity', HOLD, 'MISMATCH', action)
    return _check('bucket-identity', PASS, 'OK', action)


def _versioning(port):
    got, hold = _read('versioning-enabled', 'get_bucket_versioning', port)
    action = READ_ACTIONS['get_bucket_versioning']
    if hold:
        return hold
    if not isinstance(got, dict):
        return _check('versioning-enabled', HOLD, 'INCONCLUSIVE', action)
    status = got.get('Status')
    if status is None:
        return _check('versioning-enabled', HOLD, 'NEVER_ENABLED', action)
    if status == 'Suspended':
        return _check('versioning-enabled', HOLD, 'SUSPENDED', action)
    if status == 'Enabled':
        return _check('versioning-enabled', PASS, 'OK', action)
    return _check('versioning-enabled', HOLD, 'INCONCLUSIVE', action)


def _retention(port):
    """D-A5: nenhuma expiração sob v2/. Ausência de configuração (None) é o estado esperado."""
    got, hold = _read('retention-no-expiration', 'get_bucket_lifecycle', port)
    action = READ_ACTIONS['get_bucket_lifecycle']
    if hold:
        return hold
    if got is None:
        return _check('retention-no-expiration', PASS, 'OK', action)
    rules = got.get('Rules') if isinstance(got, dict) else None
    if not isinstance(rules, list) or not all(isinstance(r, dict) for r in rules):
        return _check('retention-no-expiration', HOLD, 'INCONCLUSIVE', action)
    for rule in rules:
        if rule.get('Status') != 'Disabled' and ('Expiration' in rule or 'NoncurrentVersionExpiration' in rule):
            return _check('retention-no-expiration', HOLD, 'EXPIRATION_RULE', action)
    return _check('retention-no-expiration', PASS, 'OK', action)


def _expected_guards(bucket):
    """(nome, Action, Resource, Condition) exatos de CL-10 §4.3 exigidos do bucket de registros."""
    arn = f'arn:aws:s3:::{bucket}'
    records = sorted(f'{arn}/v2/*/{p}/*' for p in _RECORD_PREFIXES)
    return (
        ('transport', ['s3:*'], sorted([arn, f'{arn}/*']), {'Bool': {'aws:SecureTransport': 'false'}}),
        ('unconditional-write', ['s3:PutObject'], records, {'Null': {'s3:if-none-match': 'true'}}),
        ('other-condition-write', ['s3:PutObject'], records,
         {'Null': {'s3:if-none-match': 'false'}, 'StringNotEquals': {'s3:if-none-match': '*'}}),
        ('deletion', ['s3:DeleteObject', 's3:DeleteObjectVersion'], [f'{arn}/v2/*'], None),
        ('versioning-change', ['s3:PutBucketVersioning'], [arn], None),
        ('lifecycle-change', ['s3:PutLifecycleConfiguration'], [arn], None),
    )


def _as_list(value):
    return [value] if isinstance(value, str) else value


def _has_guard(statements, actions, resources, condition):
    for st in statements:
        if not isinstance(st, dict) or st.get('Effect') != 'Deny' or st.get('Principal') != '*':
            continue
        got_actions, got_resources = _as_list(st.get('Action')), _as_list(st.get('Resource'))
        if not isinstance(got_actions, list) or not isinstance(got_resources, list):
            continue
        if sorted(got_actions) == sorted(actions) and sorted(got_resources) == resources \
                and st.get('Condition') == condition and 'NotAction' not in st and 'NotResource' not in st:
            return True
    return False


def _integrity(port, target):
    got, hold = _read('integrity-guards', 'get_bucket_policy', port)
    action = READ_ACTIONS['get_bucket_policy']
    if hold:
        return hold
    if got is None:  # NoSuchBucketPolicy: nenhum guarda instalado
        return _check('integrity-guards', HOLD, 'GUARD_MISSING', action)
    try:
        statements = json.loads(got)['Statement'] if isinstance(got, str) else None
    except (ValueError, KeyError, TypeError):
        statements = None
    if not isinstance(statements, list):
        return _check('integrity-guards', HOLD, 'INCONCLUSIVE', action)
    for name, actions, resources, condition in _expected_guards(target.bucket):
        if not _has_guard(statements, actions, resources, condition):
            return _check('integrity-guards', HOLD, 'GUARD_MISSING', action)
    return _check('integrity-guards', PASS, 'OK', action)


def _aware(value):
    return isinstance(value, datetime) and value.tzinfo is not None and value.utcoffset() is not None


def _propagation(now, enabled_at):
    if not _aware(now) or not _aware(enabled_at):
        return _check('versioning-age-15min', HOLD, 'INCONCLUSIVE')
    age = now.astimezone(timezone.utc) - enabled_at.astimezone(timezone.utc)
    if age < MIN_VERSIONING_AGE:  # inclui instante no futuro (age negativa)
        return _check('versioning-age-15min', HOLD, 'TOO_RECENT')
    return _check('versioning-age-15min', PASS, 'OK')


def run_preflight(port, target, *, now, versioning_enabled_at):
    """Confere o bucket de registros e devolve `Report` (decision PASS ou HOLD). Não escreve.

    `port` oferece head_bucket(), get_bucket_versioning(), get_bucket_lifecycle() (None se não há
    configuração) e get_bucket_policy() (texto JSON, ou None se não há política).
    """
    if target.environment not in SUPPORTED_ENVIRONMENTS:
        return Report([_check('environment', HOLD, 'UNSUPPORTED_ENVIRONMENT')])
    identity = _identity(port, target)
    if identity['outcome'] != PASS:  # não se lê mais nada de um bucket que não é o esperado
        return Report([identity])
    return Report([identity, _versioning(port), _retention(port), _integrity(port, target),
                   _propagation(now, versioning_enabled_at)])


def require_pass(port, target, *, now, versioning_enabled_at):
    """Interface do orquestrador: chamar antes da primeira escrita relevante; HOLD levanta."""
    report = run_preflight(port, target, now=now, versioning_enabled_at=versioning_enabled_at)
    if report.decision != PASS:
        raise PreflightHold(report)
    return report
