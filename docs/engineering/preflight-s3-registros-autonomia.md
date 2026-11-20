# Preflight automático do S3 de registros (#237)

Documento curto da fatia `pipeline/scripts/s3_records_preflight.py`. Não é contrato, não edita a CL-09 nem a CL-10 e não autoriza AWS, schedule, HOM ou mudança de permissões. Fontes: CL-10 §4.3 (política do bucket de registros, D-A5), CL-09 §6.1, §6.5 e §10.3 item 2, CL-11 (cliente guardado de uma tentativa).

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

`require_pass(port, target, now=, versioning_enabled_at=)` devolve o `Report` em `PASS` e levanta `PreflightHold` (com o relatório) em `HOLD`. O orquestrador da #179 chama antes da primeira escrita do ciclo e grava o relatório; esse uso é item posterior e este arquivo não edita o orquestrador, o `drivers/s3.py` nem arquivos da #239. A porta real (cliente S3 guardado, `ExpectedBucketOwner`, tradução de 404 para `BucketAbsent`, de 401/403 para `ReadAccessDenied`, de perda de resposta e tempo para `ReadTimeout`, de `NoSuchLifecycleConfiguration` e `NoSuchBucketPolicy` para `None`) também é item posterior.

## Ações de leitura que o preflight chama (declaradas para a matriz da #234)

| Método da porta | Ação S3 | Chamada |
|---|---|---|
| `head_bucket` | `s3:ListBucket` | `HeadBucket` |
| `get_bucket_versioning` | `s3:GetBucketVersioning` | `GetBucketVersioning` |
| `get_bucket_lifecycle` | `s3:GetBucketLifecycleConfiguration` | `GetBucketLifecycleConfiguration` |
| `get_bucket_policy` | `s3:GetBucketPolicy` | `GetBucketPolicy` |

**Lacuna a decidir fora desta fatia.** A classe de produção da CL-10 §4.7 concede à role `s3:ListBucket`, `s3:GetBucketVersioning` e `s3:GetBucketPolicy` no bucket de registros, mas **não** `s3:GetBucketLifecycleConfiguration`. Com a role como está, a leitura de retenção devolve 403 e o preflight dá `HOLD` (`ACCESS_DENIED`), de propósito: não há `PASS` sem a conferência de retenção. Para o `PASS` ser possível, o Owner decide entre (a) emenda da CL-10 §4.7 incluindo a ação, ou (b) dispensar a leitura de lifecycle e confiar só no `Deny` de `PutLifecycleConfiguration` (que não prova que não havia regra anterior). Esta fatia implementa a leitura e não escolhe.

## O que não cobre

- Não simula IAM. A permissão é a de cada leitura ter sido concedida; um 403 é `HOLD`. Não prova nada sobre as permissões de escrita.
- A política é conferida por conteúdo, não por efeito combinado com outras políticas, SCP ou ACL; quem altera a política pode retirar os guardas (CL-10 §3.5). Object Lock não é conferido (adiado em DEV, D-A5).
- O instante de habilitação do versionamento não é lido do S3, porque a API não o expõe. Vem do registro da janela. Mede o prazo contratado, não a propagação real.
- É uma foto, não um bloqueio: leituras em instantes distintos e sem atomicidade. Uma alteração feita entre a leitura e a primeira escrita não é detectada; a serialização do DEV (CL-09 §10.6) não exclui escritores externos.
- HOM e recovery estão fora: têm requisitos próprios, ainda sem contrato para este preflight.

## Proposta de emenda da CL-09 §10.3 item 2 (sem editar o contrato)

Texto atual: "O versionamento do bucket de registros foi habilitado há pelo menos 15 minutos". Proposta de redação, para o integrador decidir:

> 2. O preflight automático do bucket de registros (`s3_records_preflight`) devolveu `PASS` antes da primeira escrita da janela: bucket e região esperados, versionamento `Enabled` habilitado há pelo menos 15 minutos (instante vindo do registro da janela), nenhuma regra de expiração, e os seis guardas da política da CL-10 §4.3. Qualquer outro resultado, inclusive leitura negada, tempo esgotado ou resposta inconclusiva, é `NO_GO`. O relatório do preflight, com o seu SHA-256, entra no registro da janela.

## Testes

`build_tests/test_s3_records_preflight.py`: offline, com porta de teste, `unittest`, Python 3.12 e 3.15, sem skip. Cobre `Enabled`, `Suspended`, nunca habilitado, bucket ausente, `AccessDenied`, tempo esgotado e resposta inconclusiva em cada leitura, cada guarda faltando ou alterado, o limite exato de 15 minutos e a ausência de nome de bucket na evidência.
