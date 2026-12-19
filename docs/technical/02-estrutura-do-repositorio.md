# 2. Estrutura do repositório

Árvore lida do commit de base deste guia. Cada linha diz o que o diretório contém, se uma
pessoa o edita à mão, se é gerado e se pertence ao runtime da Factory (o pacote instalado
`distroless_factory`).

**Estado desta capacidade:** implementado e integrado (a árvore é o próprio repositório).
Evidência: `git ls-tree` do commit de base; as pastas citadas existem nele.

Legenda da coluna **Natureza**: *edita* (mantido à mão), *gerado* (produzido por ferramenta
e não versionado ou só conferido), *evidência* (registro que não se reescreve), *fora do
runtime* (não entra na wheel).

## 2.1 Raiz

| Caminho | O que é | Natureza |
| --- | --- | --- |
| `README.md` | Descrição do repositório e ponto de entrada. Aponta para este guia e para o [guia de produto](../product/README.md) | edita |
| `pyproject.toml`, `setup.py` | Metadados do pacote, extra opcional `aws` com pinos exatos, hook de build que grava a revisão (`+g<SHA>`) na wheel | edita |
| `AGENTS.md`, `CONTRIBUTING.md`, `CONTRIBUTORS.md` | Regras permanentes de quem altera o repositório e convenção de commits | edita |
| `src/distroless_factory/` | O pacote Python; ver capítulo 1 | edita, runtime |
| `tests/` | Suíte descoberta pelo CI (unidade, contratos, arquitetura, modelos de referência, fixtures) | edita, fora do runtime |
| `build_tests/` | Testes dos scripts de `pipeline/scripts/` que não fazem parte do pacote; fora do CI e rodados à mão | edita, fora do runtime |
| `hosted/` | Runners da conformidade hospedada (S3, ECR, modelo ECR); só rodam pelos workflows `ki08`, `ki10` e `ki11` | edita, fora do runtime |
| `pipeline/` | Definições de build das imagens e scripts do build, scan e publicação | edita, fora do runtime |
| `policies/` | Políticas lidas pela CLI: produtores aceitos, promoção por ambiente e quarentena | edita |
| `infra/` | Terraform da fundação DEV e da fundação HOM, e o catálogo de artefatos que os alimenta | edita, fora do runtime |
| `tools/` | Ferramentas do mantenedor que não são o pacote (inventário AWS do owner, monitor Wolfi, suporte do catálogo, sincronização do Project) | edita, fora do runtime |
| `docs/` | `product/` (guia de produto), `technical/` (este guia), `engineering/` (contratos, roteiros, decisões), `adr/` | edita |
| `handoff/` | Evidências de entrega por tarefa, citadas por SHA completo. Não é fonte de status | evidência |
| `.github/workflows/` | Todos os workflows do repositório (29 arquivos na leitura da `develop` `dc9bfeea`); ver capítulo 3 | edita |
| `.github/CODEOWNERS` | Responsáveis por caminho | edita |
| `.github/artifact-retention.json` | Política declarada de retenção dos artifacts (90 dias, 1 dia para os layouts de passagem) | edita |

Arquivos que **nunca** entram no Git (`.gitignore`): `__pycache__/`, `.venv/`, `build/`,
`dist/`, `*.egg-info/`, `_out/`, `.out/`, `.kiro/settings/` e `*.log`. Em `infra/` também
ficam fora estados, planos, `*.tfvars` e `*_override.tf` (`infra/.gitignore`).

## 2.2 `src/distroless_factory/`

| Caminho | Conteúdo |
| --- | --- |
| `catalog/` | `model.py` (tipos), `units.py` (as doze unidades e `validate_selection`) |
| `lifecycle/` | `identity.py`, `model.py`, `ports.py`, `rules.py`, `usecases.py` |
| `adapters/` | Codecs e políticas puras: `release_codec.py`, `receipt_codec.py`, `state_codec.py`, `policy_codec.py`, `json_records.py`; registros S3 (`s3_releases.py`, `s3_receipts.py`, `s3_states.py`); registro de imagens (`ecr_registry.py`, `ecr_index.py`); verificador e gates (`verifier.py`, `verifier_report.py`, `verifier_evidence.py`, `dev_verifier.py`, `trust_policy.py`, `scan_policy.py`); destino (`destination.py`); políticas em arquivo (`file_policies.py`); saúde (`health_capture.py`, `health_collection.py`, `health_classification.py`, `health_actions.py`, `health_contract.py`, `health_delivery.py`) |
| `drivers/` | `s3.py`, `s3_configuration.py`, `sts.py`, `ecr.py`, `policy_files.py`, `clock.py`, `verifier_tools.py`, `github_health_delivery.py` |
| `composition.py` | Configuração, preflight de identidade e escolha dos drivers |
| `cli.py`, `__main__.py` | Linha de comando |
| `_build_info.py` | Versão pública e revisão; a wheel pinada grava o SHA aqui (`setup.py`) |

## 2.3 `pipeline/`

| Caminho | Conteúdo | Natureza |
| --- | --- | --- |
| `frameworks/<artefato>.yaml` | Uma definição apko por artefato, 18 arquivos (`<unidade>.yaml` e `<unidade>-dev.yaml`) | edita |
| `distroless/` | Inclusões comuns: `image-base.yaml` (repositório Wolfi, chave, pacotes-base, certificados, `/app` com uid 10000, variáveis de CA, arquiteturas), `runtime.yaml` (usuário `appuser`), `java.yaml` | edita |
| `melange/` | Receita do pacote `image-base-ca-certificates` e as âncoras de CA revisadas (`certificates/`), a chave pública do Wolfi (`keys/`) | edita |
| `requirements/` | `build-tooling.txt` e `aws-sdk.txt`, com versão exata e hash de cada wheel | edita |
| `scripts/` | Scripts chamados pelos workflows; ver capítulo 4 | edita |
| `hom/` | Moldes dos três workflows de HOM (`approve-policy-hom.yml`, `promote-hom.yml`, `recover-hom.yml`), os módulos Python que eles chamam e `foundation.sha256`, o hash do inventário observado da fundação HOM. Os três moldes estão instalados como workflows em `.github/workflows/` (PR #357) | edita |
| `cycle-baselines.json`, `cycle-schedule-structural.json` | Baseline por evidência de cada unidade e dados estruturais do avaliador do ciclo; ver capítulo 3.13 e a seção 8.5 | edita |
| `mechanical-update/`, `recipe_generator/` | Política da atualização mecânica (`D19.json`) e o gerador de receitas da rota A; ver capítulos 3.15, 3.16 e 6 | edita |
| `route-origins.json`, `route-origins-evidence.json`, `reevaluation.json` | Origem declarada de cada rota de build, a evidência das decisões e a lista de reavaliações | edita |
| `release/<unidade>/` | Pinos (`PINS`), conferência dos pinos da receita (`check-recipe-pins.sh`) e dados de cobertura de cada unidade | edita |
| `s3-records-foundation-dev.json` | Registro de quando o versionamento do bucket de registros de DEV foi habilitado | evidência |
| `identity/` | Matriz de identidades da role única (`matriz-identidades-autonomia.json`), lida pelo `scripts/identity_policy_check.py`; fica fora de `policies/` de propósito (§2.4) | edita |
| `PROCEDENCIA.md` | De onde cada insumo copiado da V1 veio, com SHA-256 | evidência |

Os subdiretórios `<membro>.oci/`, `reports/` e `upload-*` que o build cria dentro de
`pipeline/` existem só no runner e nunca entram no Git.

## 2.4 `policies/`

| Arquivo | Conteúdo |
| --- | --- |
| `producers.json` | Produtores aceitos (repositório e identificadores numéricos) |
| `promotion/DEV.json` | Política de promoção de DEV: habilitada, as onze unidades do catálogo com seus membros (a `go1-25`, de retirada declarada, está fora), `soak_hours` 0 |
| `promotion/HOM.json` | Política de HOM: **habilitada** para `dotnet10` (`dotnet10` e `dotnet10-dev`, desde o #450) e `nodejs24` (`nodejs24` e `nodejs24-dev`), `soak_hours` 0 (o HOM não tem piso de soak desde a D51; antes era 6) |
| `quarantine.json` | Digests de índice em quarentena; a lista está vazia |

A CLI lê esses arquivos pelo `drivers/policy_files.py` e registra o SHA-256 de cada um
(`PolicyDigest`, em `composition.py`), que depois aparece nos relatórios.

A pasta contém **só** esses quatro arquivos. Os workflows de promoção e de inspeção comparam a
pasta inteira com o `provenance.policies` do relatório, então um quinto arquivo para toda
promoção real; o teste `tests/contracts/test_policies_directory_closed.py` prende o conjunto.

## 2.5 `infra/`

| Caminho | Conteúdo |
| --- | --- |
| `bootstrap/` | Estado do Terraform e seus controles |
| `dev/` | Buckets de registros e de conformidade, um repositório ECR por artefato e o repositório de conformidade, com a lifecycle policy de cada um (`policies/`) |
| `bootstrap-hom/`, `hom/` | Estado e fundação da HOM, em roots próprios (com testes de Terraform). A fundação HOM está provisionada; o apply é do owner |
| `modules/ecr-repository`, `modules/s3-bucket` | Módulos reutilizados |
| `catalog/artifacts.json` | Lista dos 24 artefatos; `infra/dev` a lê com `jsondecode` e o teste de paridade a compara com o catálogo do pacote |
| `tools/verify_plan.py` | Confere o JSON de um plano salvo contra o contrato |

O contrato é [`docs/engineering/contrato-ambiente-aws-cl-10.md`](../engineering/contrato-ambiente-aws-cl-10.md).
A role de pipeline não é recurso deste Terraform; ela é criada e mantida fora dele (ver
[`infra/README.md`](../../infra/README.md)). `terraform apply` é sempre ato do owner.

## 2.6 `tests/`

| Caminho | Conteúdo |
| --- | --- |
| `architecture/` | Fronteiras do pacote e importação sem efeito do domínio (capítulo 1) |
| `contracts/` | Testes de contrato: cada workflow (`test_*_workflow.py`), retenção de artifacts, inventário de workflows com `id-token: write`, unidades do catálogo, definições de build, política de promoção, atestado da janela |
| `unit/` | Testes por camada: `lifecycle/`, `adapters/`, `drivers/`, `catalog/`, `hosted/` e os testes da CLI e da composição |
| `reference_s3/`, `reference_ecr/` | Modelos de referência offline do S3 e do ECR, que servem de oráculo dos adapters |
| `fixtures/` | Relatórios da CLI, configuração de exemplo, cenários de saúde, política de scan, fixtures da V1 com procedência |

## 2.7 `tools/` e `hosted/`

| Caminho | Para que serve | Roda onde |
| --- | --- | --- |
| `tools/aws_dev_inventory/` | Inventário e releitura somente de leitura da fundação DEV, com a identidade do próprio owner | À mão, pelo owner |
| `tools/wolfi_monitor/` | Cruza os avisos de retirada de pacotes do Wolfi com os locks das imagens; ver o [`RUNBOOK.md`](../../tools/wolfi_monitor/RUNBOOK.md) | À mão; nada o agenda |
| `tools/catalog_support/` | Schema e validador do arquivo de suporte do catálogo (canais de suporte e de correção por unidade); ver o [`README.md`](../../tools/catalog_support/README.md) | À mão |
| `tools/projects_sync/` | Planejador em modo de simulação que reconcilia o Project do GitHub e valida marcadores de handoff | À mão |
| `hosted/s3_conformance/`, `hosted/ecr_conformance/`, `hosted/ecr_model_conformance/` | Runners de conformidade contra S3 e ECR reais | Só pelos workflows de conformidade |

## 2.8 O que se pode descartar, o que não

- **Pode ser apagado a qualquer hora** (reconstruível): `__pycache__/`, `.venv/`, `build/`,
  `dist/`, `*.egg-info/`, `.terraform/`.
- **Não pertence ao runtime**: `tests/`, `build_tests/`, `hosted/`, `pipeline/`, `infra/`,
  `tools/`, `docs/`, `handoff/` e `.github/`. A wheel só carrega `src/distroless_factory`
  (`[tool.setuptools.packages.find] where = ["src"]`).
- **Não se reescreve**: `handoff/`, `pipeline/PROCEDENCIA.md`, as fixtures com procedência e
  os registros de decisão em `docs/engineering/`. Mudança funcional aceita atualiza a seção
  afetada de `docs/technical/`; o histórico fica onde está.
- **Nunca no Git**: credenciais, tokens, estados do Terraform e saídas de execução local.
