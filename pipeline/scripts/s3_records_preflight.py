"""Preflight automático de conformidade do S3 de registros (#237), só de leitura e fail-closed.

`run_preflight` é uma função pura sobre uma porta injetável: nada de boto3, rede, relógio ou ambiente
nela. A porta real e a linha de comando ficam na seção final deste arquivo (boto3 só é importado lá,
dentro de `main`). A decisão é PASS somente quando TODAS as conferências passam; qualquer outra coisa (versionamento `Suspended`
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
- `run_preflight` não faz chamada alguma; só confere o que a porta devolve. A porta real
  (`S3Port`) usa `ExpectedBucketOwner` e um cliente com guarda `before-call` que recusa qualquer
  operação fora das quatro leituras; a guarda cobre o processo, não um cliente criado por fora.
"""
import argparse
import hashlib
import json
import os
import re
import sys
import tomllib
from datetime import datetime, timedelta, timezone

PASS = 'PASS'
HOLD = 'HOLD'

# Ações IAM de leitura que o preflight chama, uma por método da porta. A #234 as inclui na matriz de
# leitura; um teste de consistência entre as duas listas é item de integração posterior. O nome IAM
# da leitura de lifecycle é `s3:GetLifecycleConfiguration` (a API é GetBucketLifecycleConfiguration; a
# CL-10 §4.7 e a F46 usam o nome IAM); `s3:GetBucketLifecycleConfiguration` não é uma ação IAM.
READ_ACTIONS = {
    'head_bucket': 's3:ListBucket',  # HeadBucket exige s3:ListBucket (identidade e existência)
    'get_bucket_versioning': 's3:GetBucketVersioning',
    'get_bucket_lifecycle': 's3:GetLifecycleConfiguration',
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


# --- a porta real e a linha de comando (#237, ligação às escritas) -------------------------------------

REGION = 'us-east-1'
EXIT_PASS, EXIT_HOLD, EXIT_USAGE, EXIT_GUARD = 0, 1, 2, 3
# O que o cliente guardado pode chamar: as quatro leituras do preflight e a troca do token OIDC pelo
# provedor de credenciais do perfil web identity. Nada mais é assinado nem enviado.
READ_OPERATIONS = {
    's3': frozenset({'HeadBucket', 'GetBucketVersioning', 'GetBucketLifecycleConfiguration', 'GetBucketPolicy'}),
    'sts': frozenset({'AssumeRoleWithWebIdentity'}),
}
_ACCOUNT = re.compile(r'[0-9]{12}')
_BUCKET = re.compile(r'[a-z0-9][a-z0-9-]{1,61}[a-z0-9]')
_PROFILE = re.compile(r'[A-Za-z0-9][A-Za-z0-9_-]{0,63}')
_INSTANT = re.compile(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z')
_DENIED = frozenset({'AccessDenied', 'AccessDeniedException', 'Forbidden', '403', '401', 'Unauthorized',
                     'UnauthorizedOperation', 'InvalidAccessKeyId', 'SignatureDoesNotMatch', 'ExpiredToken'})
_ABSENT_BUCKET = frozenset({'NoSuchBucket', '404', 'NotFound'})
_TIMEOUT_TYPES = frozenset({'ConnectTimeoutError', 'ReadTimeoutError', 'EndpointConnectionError',
                            'ConnectionClosedError', 'TimeoutError'})
_TIMEOUT_CODES = frozenset({'RequestTimeout', '504'})


class WriteRefused(Exception):
    """Uma operação AWS fora de READ_OPERATIONS foi tentada; não foi assinada nem enviada."""


class Guard:
    """Lista fechada de leituras; o que o manipulador viu e o que recusou, em ordem."""

    def __init__(self, allowed=READ_OPERATIONS):
        self.allowed = {service: frozenset(names) for service, names in allowed.items()}
        self.seen, self.refused = [], []

    def check(self, model=None, **_):
        service = getattr(getattr(model, 'service_model', None), 'service_name', None)
        operation = getattr(model, 'name', None)
        if not (isinstance(service, str) and isinstance(operation, str)):
            self.refused.append(('?', '?'))
            raise WriteRefused('uma chamada AWS cujo serviço ou operação não se lê é recusada')
        if operation not in self.allowed.get(service, frozenset()):
            self.refused.append((service, operation))
            raise WriteRefused(f'{service} {operation} não é leitura do preflight')
        self.seen.append((service, operation))

    def attach(self, client):
        client.meta.events.register_first('before-call', self.check, unique_id='s3-records-preflight-guard')
        return client


def install(guard):
    """Instala a guarda no processo inteiro (inclui o provedor de credenciais); falha fechada."""
    import botocore.session
    original = getattr(botocore.session.Session, 'create_client', None)
    if not callable(original):
        raise RuntimeError('botocore.session.Session.create_client ausente; a guarda não pode ser instalada')

    def create_client(self, *args, **kwargs):
        return guard.attach(original(self, *args, **kwargs))

    botocore.session.Session.create_client = create_client


def _code(error):
    response = getattr(error, 'response', None)
    detail = response.get('Error') if isinstance(response, dict) else None
    code = detail.get('Code') if isinstance(detail, dict) else None
    meta = response.get('ResponseMetadata') if isinstance(response, dict) else None
    status = meta.get('HTTPStatusCode') if isinstance(meta, dict) else None
    return (str(code) if code is not None else None), (status if isinstance(status, int) else None)


def _translate(error, absent=frozenset()):
    """Traduz um erro do cliente para as exceções da porta; `None` quando o código é uma ausência esperada.

    Devolve (kind, exception): kind é 'absent' (a leitura devolve None), ou 'raise' com a exceção da porta.
    Uma exceção que não se entende volta como está: `_read` a trata como INCONCLUSIVE.
    """
    code, status = _code(error)
    if code in absent:
        return 'absent', None
    if code in _ABSENT_BUCKET or (code is None and status == 404):
        return 'raise', BucketAbsent()
    if code in _DENIED or status in (401, 403):
        return 'raise', ReadAccessDenied()
    if type(error).__name__ in _TIMEOUT_TYPES or code in _TIMEOUT_CODES or status == 504:
        return 'raise', ReadTimeout()
    return 'raise', error


class S3Port:
    """A porta de leitura sobre um cliente S3 (boto3, ou um de teste), sempre com `ExpectedBucketOwner`."""

    def __init__(self, client, bucket, account):
        self.client, self.bucket, self.owner = client, bucket, account

    def _call(self, name, absent=frozenset(), **extra):
        try:
            return getattr(self.client, name)(Bucket=self.bucket, ExpectedBucketOwner=self.owner, **extra)
        except WriteRefused:
            raise
        except Exception as error:  # noqa: BLE001 -- traduzida; o que não se entende volta como está
            kind, translated = _translate(error, absent)
            if kind == 'absent':
                return None
            raise translated from None

    def head_bucket(self):
        response = self._call('head_bucket')
        if not isinstance(response, dict):
            return response
        headers = (response.get('ResponseMetadata') or {}).get('HTTPHeaders') or {}
        return {'BucketRegion': response.get('BucketRegion') or headers.get('x-amz-bucket-region')}

    def get_bucket_versioning(self):
        return self._call('get_bucket_versioning')

    def get_bucket_lifecycle(self):
        return self._call('get_bucket_lifecycle_configuration', absent=frozenset({'NoSuchLifecycleConfiguration'}))

    def get_bucket_policy(self):
        response = self._call('get_bucket_policy', absent=frozenset({'NoSuchBucketPolicy'}))
        return response.get('Policy') if isinstance(response, dict) else response


def read_foundation(path):
    """O instante de habilitação do versionamento registrado no arquivo, ou None (nunca inventado).

    O arquivo é versionado no repositório e revisado como código. Ausente, ilegível, fora da forma, com
    ambiente diferente de DEV ou com o campo vazio: None, e a conferência de 15 minutos dá HOLD.
    """
    try:
        with open(path, 'rb') as handle:
            document = json.load(handle)
    except (OSError, ValueError):
        return None
    if not isinstance(document, dict) or document.get('schema_version') != 1 or document.get('environment') != 'DEV':
        return None
    value = document.get('versioning_enabled_at')
    if not isinstance(value, str) or not _INSTANT.fullmatch(value):
        return None
    try:
        return datetime.strptime(value, '%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def read_target(path, environment):
    """(conta, bucket, perfil) do ambiente no arquivo de configuração operacional, ou None se fora da forma."""
    try:
        with open(path, 'rb') as handle:
            document = tomllib.load(handle)
        section = document['environments'][environment]
        account, profile, bucket = section['account'], section['profile'], section['records']['bucket']
        region = section['region']
    except (OSError, ValueError, KeyError, TypeError):
        return None
    if not (isinstance(account, str) and _ACCOUNT.fullmatch(account) and isinstance(profile, str)
            and _PROFILE.fullmatch(profile) and isinstance(bucket, str) and _BUCKET.fullmatch(bucket)
            and '--' not in bucket and region == REGION):
        return None
    return account, bucket, profile


def _boto3_client(profile):
    import boto3
    from botocore.config import Config
    session = boto3.session.Session(profile_name=profile, region_name=REGION)
    config = Config(region_name=REGION, connect_timeout=5, read_timeout=10, retries={'max_attempts': 2, 'mode': 'standard'})
    return session.client('s3', config=config)


def _report_text(report, now):
    document = dict(report.evidence, schema_version=1, environment='DEV', region=REGION,
                    checked_at=now.astimezone(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
                    holds=list(report.holds), evidence_sha256=report.evidence_sha256)
    return json.dumps(document, indent=2, sort_keys=True) + '\n'


def main(argv, environ=os.environ, client=None, now=None, guard=None):
    """Roda o preflight do bucket de registros DEV e grava o relatório. Sai 0 só em PASS.

    Uso (pelos workflows de escrita, com o SDK travado por hash do job):
      s3_records_preflight.py --config dev.toml --foundation arquivo.json --out DIR [--env DEV]
    O perfil, a conta e o bucket vêm do arquivo de configuração do próprio workflow; nada deles é
    escrito no relatório nem no log. Saídas: 0 PASS, 1 HOLD, 2 uso ou configuração fora da forma,
    3 a guarda recusou uma operação (um defeito, nunca um resultado).
    """
    parser = argparse.ArgumentParser(prog='s3_records_preflight.py')
    for name in ('--config', '--foundation', '--out'):
        parser.add_argument(name, required=True)
    parser.add_argument('--env', default='DEV')
    try:
        args = parser.parse_args(argv)
    except SystemExit:
        return EXIT_USAGE
    target = read_target(args.config, args.env) if args.env == 'DEV' else None
    if target is None:
        print('::error::o arquivo de configuração não traz um ambiente DEV, uma conta, um perfil e um bucket na forma esperada')
        return EXIT_USAGE
    return check_target(*target, args.foundation, args.out, client=client, now=now, guard=guard)


def check_target(account, bucket, profile, foundation, out, *, client=None, now=None, guard=None):
    """Run the shared guarded DEV check with the writer's credentials and retain its sanitized report."""
    guard = guard or Guard()
    when = now or datetime.now(timezone.utc)
    try:
        if client is None:
            install(guard)
            client = _boto3_client(profile)
        port = S3Port(client, bucket, account)
        report = run_preflight(port, Target(bucket, REGION, 'DEV'), now=when,
                               versioning_enabled_at=read_foundation(foundation))
    except Exception as error:  # noqa: BLE001 -- fechado: só o tipo, nunca o texto (pode trazer um identificador)
        print(f'::error::o preflight não rodou ({type(error).__name__})')
        return EXIT_GUARD if guard.refused else EXIT_HOLD
    text = _report_text(report, when)
    if bucket in text or account in text or 'arn:aws' in text:
        print('::error::um identificador restou no relatório; nada é gravado')
        return EXIT_HOLD
    os.makedirs(out, exist_ok=True)
    with open(os.path.join(out, 's3-records-preflight.json'), 'w', encoding='utf-8') as handle:
        handle.write(text)
    print(f"s3 records preflight: {report.decision}, holds {','.join(report.holds) or '-'}, "
          f'evidence_sha256 {report.evidence_sha256}')
    if guard.refused:
        return EXIT_GUARD
    return EXIT_PASS if report.decision == PASS else EXIT_HOLD


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
