# Preflight automático do S3 de registros (#237)

Documento curto de `pipeline/scripts/s3_records_preflight.py`. Não é contrato (o contrato é a CL-09 §10.3 item 2, emendada em 2026-11-24 pela #237) e não autoriza AWS, schedule, HOM ou mudança de permissões. Fontes: CL-10 §4.3 (política do bucket de registros, D-A5), CL-09 §6.1, §6.5 e §10.3 item 2, CL-11 (cliente guardado de uma tentativa).

## O que confere

Função `run_preflight(port, target, now=, versioning_enabled_at=)`, pura sobre uma porta injetável de leitura. A decisão é `PASS` só se as cinco conferências passam; todo o resto é `HOLD` (fail-closed). Ambiente diferente de `DEV` é `HOLD` sem nenhuma leitura.

| Conferência | Leitura da porta | `PASS` quando | `HOLD` quando |
|---|---|---|---|
| `bucket-identity` | `head_bucket` | responde com a região esperada | ausente, negado, tempo esgotado, resposta sem região, região diferente |
| `versioning-enabled` | `get_bucket_versioning` | `Status` é `Enabled` | `Suspended`, nunca habilitado (sem `Status`), valor desconhecido, resposta que não é objeto, ausente, negado, tempo esgotado |
| `retention-no-expiration` | `get_bucket_lifecycle` | sem configuração, ou nenhuma regra ativa com `Expiration` ou `NoncurrentVersionExpiration` (D-A5) | regra ativa de expiração, forma inesperada, negado, tempo esgotado |
| `integrity-guards` | `get_bucket_policy` | a política tem os seis `Deny` da CL-10 §4.3, reconhecidos por conteúdo (efeito, principal, ações, recursos e condição exatos; o `Sid` não conta): transporte seguro, escrita sem `If-None-Match`, escrita com `If-None-Match` diferente de `*`, exclusão de objeto e versão em `v2/*`, mudança de versionamento, mudança de ciclo de vida | sem política, qualquer guarda faltando ou diferente, `NotAction`/`NotResource`, texto que não é uma política, negado, tempo esgotado |
| `versioning-age-15min` | nenhuma (relógio e registro injetados) | o versionamento foi habilitado há pelo menos 15 minutos | menos de 15 minutos, instante no futuro, instante ausente ou sem fuso |

Se a identidade falha, nada mais é lido: um bucket que não é o esperado não é consultado. As demais falhas não interrompem a coleta, e o relatório lista todos os `HOLD`.

## Saída

`Report` com `decision`, `holds` (nomes das conferências em `HOLD`), `checks` (nome, ação IAM de leitura, resultado e motivo) e `evidence_sha256` (SHA-256 do JSON canônico da evidência). A evidência não leva nome de bucket, ARN, conta nem role.

## Interface para o orquestrador

`require_pass(port, target, now=, versioning_enabled_at=)` devolve o `Report` em `PASS` e levanta `PreflightHold` (com o relatório) em `HOLD`. O orquestrador da #179 chama antes da primeira escrita do ciclo e grava o relatório; esse uso é item posterior e este arquivo não edita o orquestrador, o `drivers/s3.py` nem arquivos da #239.

## Porta real e linha de comando

`S3Port` implementa a porta sobre um cliente S3: `ExpectedBucketOwner` em toda leitura; 404 e `NoSuchBucket` viram `BucketAbsent`, 401/403 e credencial vencida viram `ReadAccessDenied`, `RequestTimeout`, 504 e os tipos de tempo esgotado do botocore viram `ReadTimeout`, `NoSuchLifecycleConfiguration` e `NoSuchBucketPolicy` viram `None`; o que não se entende volta como está e o `_read` o trata como `INCONCLUSIVE`. O cliente de produção tem uma guarda `before-call` (instalada no `Session.create_client`, antes de qualquer cliente) que recusa tudo fora de `HeadBucket`, `GetBucketVersioning`, `GetBucketLifecycleConfiguration`, `GetBucketPolicy` e `AssumeRoleWithWebIdentity`.

`main` (`--config`, `--foundation`, `--out`, `--env DEV`) lê a conta, o bucket e o perfil do `dev.toml` do próprio workflow, o instante de habilitação do versionamento de `pipeline/s3-records-foundation-dev.json` (campo vazio, ausente ou fora da forma: `None`, e a conferência de 15 minutos dá `HOLD`; o valor nunca é inferido) e grava `s3-records-preflight.json`. Saídas: 0 `PASS`, 1 `HOLD`, 2 configuração fora da forma, 3 a guarda recusou uma operação (um defeito, nunca um resultado). Os três workflows que escrevem registros no DEV (`release-register-dev`, `approve-policy-dev`, `promote-dev`) o rodam num passo próprio antes de qualquer outra chamada AWS e param o job em qualquer saída diferente de 0.

## Ações de leitura que o preflight chama (declaradas para a matriz da #234)

| Método da porta | Ação S3 | Chamada |
|---|---|---|
| `head_bucket` | `s3:ListBucket` | `HeadBucket` |
| `get_bucket_versioning` | `s3:GetBucketVersioning` | `GetBucketVersioning` |
| `get_bucket_lifecycle` | `s3:GetLifecycleConfiguration` | `GetBucketLifecycleConfiguration` |
| `get_bucket_policy` | `s3:GetBucketPolicy` | `GetBucketPolicy` |

**O nome da ação.** O nome IAM da leitura de lifecycle é `s3:GetLifecycleConfiguration`; `s3:GetBucketLifecycleConfiguration` é o nome da API e não é uma ação IAM (a CL-10 §4.7 e a F46 usam o nome IAM, e a primeira versão deste documento usava o da API). A classe de produção da CL-10 §4.7 concede à role `s3:ListBucket`, `s3:GetBucketVersioning` e `s3:GetBucketPolicy` no bucket de registros; se ela concede `s3:GetLifecycleConfiguration` é a lacuna G-6 da #234, que a Prova A hospedada (#207) mede (permitida com configuração, permitida sem configuração, ou negada). Com a ação ausente a leitura de retenção devolve 403 e o preflight dá `HOLD` (`ACCESS_DENIED`), de propósito: não há `PASS` sem a conferência de retenção, e ligar o preflight às escritas sem a ação pararia a cadeia DEV. A alteração de IAM, se for preciso, é do Worker G e do Owner; este arquivo não a escreve.

## O que não cobre

- Não simula IAM. A permissão é a de cada leitura ter sido concedida; um 403 é `HOLD`. Não prova nada sobre as permissões de escrita.
- A política é conferida por conteúdo, não por efeito combinado com outras políticas, SCP ou ACL; quem altera a política pode retirar os guardas (CL-10 §3.5). Object Lock não é conferido (adiado em DEV, D-A5).
- O instante de habilitação do versionamento não é lido do S3, porque a API não o expõe. Vem de `pipeline/s3-records-foundation-dev.json`, revisado como código e preenchido com evidência (o evento `PutBucketVersioning` do CloudTrail lido pela Prova A, ou a resposta do Owner). Mede o prazo contratado, não a propagação real.
- É uma foto, não um bloqueio: leituras em instantes distintos e sem atomicidade. Uma alteração feita entre a leitura e a primeira escrita não é detectada; a serialização do DEV (CL-09 §10.6) não exclui escritores externos.
- HOM e recovery estão fora: têm requisitos próprios, ainda sem contrato para este preflight.

## Emenda da CL-09 §10.3 item 2 (aplicada em 2026-11-24)

O texto da emenda está na CL-09 §10.3; o item 2 passou de "o versionamento foi habilitado há pelo menos 15 minutos" (conferido por pessoa) para o `PASS` deste preflight, com as ações de leitura e a identidade declaradas ali.

## Testes

`build_tests/test_s3_records_preflight.py` (a decisão) e `build_tests/test_s3_records_preflight_port.py` (a porta real, a guarda, os arquivos de entrada e o `main`, com cliente de teste) e `tests/contracts/test_s3_records_preflight_wiring.py` (o passo nos três workflows): offline, com porta de teste, `unittest`, Python 3.12 e 3.15, sem skip. Cobre `Enabled`, `Suspended`, nunca habilitado, bucket ausente, `AccessDenied`, tempo esgotado e resposta inconclusiva em cada leitura, cada guarda faltando ou alterado, o limite exato de 15 minutos e a ausência de nome de bucket na evidência.
