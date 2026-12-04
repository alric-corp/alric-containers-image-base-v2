# Provisionamento de ECR por política: fase 1, incremento determinístico

A #236 (D52 seção 3) entrega o cálculo do incremento na fase 1 e o verificador do plano bruto na fase 2.
A opção 1a(a) usa a role DEV existente. A emenda 1b separa o Apply por subject OIDC protegido e conserva
a autoridade vigente da publicação. O ato 1c cobre o delta IAM e o primeiro apply por hash. A conclusão
exige read-back independente.
[Decisão 1a(a)](https://github.com/alric-corp/alric-containers-image-base-v2/issues/36#issuecomment-7415138151) ·
[Emenda da CL-10](emenda-cl-10-provisionamento-ecr.md).

## Política

Somente criação de repositório ECR e da política de ciclo dele, com nome derivado do catálogo autorizado
(`distroless_factory.catalog.units`: 12 unidades, 24 imagens). Zero update, zero delete, zero replace, zero move.
Qualquer coisa fora desse recorte é recusa (HOLD), com todas as causas listadas.

## Entrada e saída

| Item | Forma |
|---|---|
| Catálogo | `catalog_artifacts()`, única fonte de nomes. Não existe entrada de nome livre. |
| Observação | lista de `{"type", "name"}`, com `type` em `aws_ecr_repository` ou `aws_ecr_lifecycle_policy` e `name` igual a `image-base-<artefato>`. É dado de entrada, produzido por quem lê o registro. O módulo não chama AWS. |
| Layout | `indexed` (padrão, política de ciclo em `[0]`, como `infra/dev` hoje) ou `singleton` (antes da adoção de `count` no módulo ECR). |
| `compute_increment` | devolve `Increment`: criações em ordem do catálogo, repositório antes da política, e `manifest` no formato do `--created` do verificador D17. |
| `check_plan_changes` | recebe o incremento e a lista `resource_changes` de um plano e recusa o que não for exatamente o `create` do incremento. |

## Recusas

Observação: tipo de recurso fora dos dois admitidos (`OUT_OF_SCOPE_RESOURCE`), nome fora de
`image-base-<artefato do catálogo>` (`OUT_OF_CATALOG`), entrada malformada (`INVALID_OBSERVATION`), entrada repetida
(`DUPLICATE_OBSERVATION`), política de ciclo sem repositório (`ORPHAN_LIFECYCLE`) e endereço fora de
`infra/dev/tests/expected/plan-addresses.txt` (`OUTSIDE_INFRA_CONTRACT`, o catálogo adiante da IaC).

Plano: `UPDATE`, `DELETE`, `FORGET`, `READ`, `REPLACE` (qualquer ordem de delete e create), `MOVE`
(`previous_address`), `UNEXPECTED_CREATE`, `OUT_OF_SCOPE_CHANGE` (qualquer ação que não seja `no-op` fora dos dois
tipos), `LAYOUT`, `MISSING_CREATE` (criação do incremento ausente ou deixada como `no-op`), `UNKNOWN_ACTION` e
`INVALID_CHANGE`.

## Determinismo

Mesma entrada, mesma saída. A ordem da observação não altera o resultado, a ordem de saída é a do catálogo e o
`manifest` é ordenado, ASCII, uma linha por endereço. O módulo não lê relógio, ambiente nem rede, e não altera a
entrada.

## Reaproveitamento

O módulo lê, sem alterar, `tools/infra_plan/verify_plan_increment.py` (padrões de endereço e `increment_contract`,
que escolhe o layout e confere o contrato de `plan-addresses.txt`). O `manifest` é aceito por `read_created` desse
verificador nos dois layouts, e o caso das seis ausências da #211 (go1-27, nodejs26 e python3-15, com `-dev`) no
layout `singleton` reproduz byte a byte `plan-increment-d11.txt`.

## Limites conhecidos

- O cálculo confere o conjunto desejado e as ações. As propriedades de cada recurso (tags, criptografia, documento de
  ciclo) continuam com o verificador de plano da D17 e com o da fase 2.
- A observação precisa vir filtrada pelo prefixo `image-base-`. Um repositório de outra família na mesma lista é
  recusado como fora do catálogo, em vez de ignorado.
- Repositório existente sem política de ciclo gera só a criação da política, que é um `create` admitido.
- O módulo não prova que a observação é fiel ao registro: a leitura, a identidade que a faz e a ligação ao plano são
  da fase 2.

## Testes

`tests/unit/catalog/test_ecr_catalog_increment.py`: paridade com o catálogo vigente, identificação das ausências,
nomes só do catálogo, recusas da observação e do plano, determinismo e 23 mutantes dos guardas aplicados em memória
sobre o código-fonte do módulo, cada um com o cenário que deve falhar. Roda em Python 3.12 e 3.15 sem skips e sem
Terraform, rede ou credencial.

## Fase 2: verificador do plano bruto

`tools/infra_plan/verify_plan_raw.py --plan-json <plano> --observed <observação> [--layout indexed|singleton]`
recalcula o incremento (`compute_increment`) e decide GO (saída 0) ou HOLD (saída 1) sobre o JSON de
`terraform show -json`. Reaproveita `verify_plan_increment.verify` (D17, 94/94 no plano real) e, por ele,
`infra/tools/verify_plan.py` (fundação HOM, 95/95), sem alterá-los. Acrescenta: endereço repetido em
`resource_changes` (qualquer modo), `importing` em qualquer lugar, recurso IAM ou de registro por tipo além do
endereço, `check_plan_changes` sobre as mudanças gerenciadas, e o vínculo do estado anterior (nomes dos repositórios)
com a observação.

Decisão sobre `read` de data source: a camada de `check_plan_changes`, que só vê mudanças gerenciadas, recusa `read`
(P3-3 da fase 1). A camada do plano bruto segue o `_data_check` de `infra/tools/verify_plan.py` (CL-10 §6.9): só a
leitura de `data.aws_caller_identity.current` passa, e qualquer outro `read` é HOLD.

Fase 1, P3 fechados: endereço repetido vira `DUPLICATE_CHANGE`; `check_plan_changes` valida o `Increment` recebido
(`INVALID_INCREMENT`: criação fora do catálogo, de tipo ou endereço inconsistente, repetida ou fora do contrato).

Limite: incremento só de política de ciclo é HOLD (o D17 exige o par). Não prova a fidelidade da observação ao
registro. Testes: `tests/unit/catalog/test_verify_plan_raw.py` (plano real D11 e 13 mutantes) e os 27 mutantes de
`test_ecr_catalog_increment.py`.
