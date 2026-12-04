# Guia técnico e manual de manutenção da Factory V2

Este guia é para quem **mantém e opera** a Factory V2 e não participou das conversas que a
construíram: desenvolvedores que alteram o pacote `distroless_factory`, e operadores que
disparam, acompanham e diagnosticam os workflows de DEV. Está em português; o código, as
mensagens de erro e os identificadores continuam em inglês.

Cada afirmação foi conferida no código, nos YAMLs ou nos testes do commit de base deste
guia, e cita o arquivo ou o teste que a sustenta. O que não foi possível conferir está dito
como tal. Quando o texto e o código divergirem, **vale o código**, e o texto deve ser
corrigido no mesmo PR que mudou o comportamento.

Este guia **não** substitui os contratos (`docs/engineering/contrato-*.md`), os ADRs
(`docs/adr/`) nem os roteiros já revisados. Ele os referencia. A documentação de produto
(o que a Factory entrega a quem consome as imagens e o que já foi provado) está no
[guia de produto](../product/README.md), e o [README do repositório](../../README.md) aponta para os dois guias.

**Leitura em 2026-12-03.** Os capítulos 2, 3, 6, 8 e 9 e este README foram reconferidos contra a `develop`
no commit `322a6de9`. Os capítulos 1, 4, 5 e 7 não foram reabertos nessa revisão.

## Capítulos

| # | Capítulo | Para que serve |
| --- | --- | --- |
| 1 | [Arquitetura](01-arquitetura.md) | Camadas do pacote, sentido das dependências, testes de fronteira, comandos e códigos de saída da CLI |
| 2 | [Estrutura do repositório](02-estrutura-do-repositorio.md) | Cada diretório relevante: o que é, se se edita, se entra no runtime |
| 3 | [Workflows](03-workflows.md) | Os 29 arquivos de `.github/workflows/`, todos com linha na tabela 3.1 (`independent-read-dev.yml` e `aws-readonly-proof.yml` só têm a linha): propósito, gatilho, inputs, permissões, OIDC, artifacts, leitura e escrita, diagnóstico |
| 4 | [Pipeline e scripts](04-pipeline-e-scripts.md) | Definições de imagem (apko e melange), scripts de `pipeline/scripts/` e o papel de cada um |
| 5 | [Adicionar e atualizar uma unidade](05-adicionar-e-atualizar-unidade.md) | Passos, arquivos, testes e resultado esperado, com um experimento que mede o alcance |
| 6 | [Atualizar os componentes da Factory](06-atualizar-componentes.md) | Onde cada ferramenta e dependência está fixada, como provar uma troca e onde entra a atualização mecânica |
| 7 | [CVEs e segredos](07-cves-e-seguranca.md) | Os gates reais de scan e de confiança, o que bloqueia e o caso `nodejs22` |
| 8 | [Cadeia DEV](08-cadeia-dev.md) | Procedimento numerado do build ao `stable`, com `gh`, resultado esperado e falhas comuns |
| 9 | [Testes, CI e ambiente](09-testes-e-ci.md) | `ci.yml`, as suítes, como ler um CI vermelho e como o trabalho em paralelo se organiza |

## Como ler os estados

Cada capacidade carrega um destes quatro estados, com a evidência citada. O estado é o **mais
alto** que a evidência alcança.

| Estado | O que significa | O que **não** significa |
| --- | --- | --- |
| **Implementado e integrado** | O código ou o arquivo está no `develop` e tem teste na suíte do CI | Não prova comportamento contra a AWS ou o GitHub reais |
| **Validado offline** | Exercitado só contra modelo de referência, dublê, fixture ou teste de contrato | Não prova o serviço real |
| **Demonstrado no DEV** | Houve execução real num ambiente DEV, com run e evidência citados neste repositório | Não é HOM nem produção; vale para a unidade e a plataforma citadas |
| **Planejado** | Não há código integrado, ou só há contrato e decisão | Nada neste guia pode descrever o planejado como pronto |

## Mapa de capacidades

| Capacidade | Estado | Evidência |
| --- | --- | --- |
| Catálogo de doze unidades, 24 artefatos, seleção atômica | Implementado e integrado | `src/distroless_factory/catalog/units.py`; `tests/unit/catalog/`; [ADR-0003](../adr/0003-catalogo-de-nove-unidades-de-dois-membros.md); [ADR-0004](../adr/0004-catalogo-de-doze-unidades-de-dois-membros.md) |
| Fronteiras de arquitetura testadas | Implementado e integrado | `tests/architecture/`, passo próprio no `ci.yml` |
| CLI: `units`, `plan`, `promote`, `reconcile`, `register-release`, `approve-by-policy` | Implementado e integrado | `src/distroless_factory/cli.py`; `tests/unit/test_cli*.py` |
| Casos de uso e regras do ciclo de vida | Validado offline | `tests/unit/lifecycle/`; `tests/contracts/test_catalog_units_matrix.py` (cada unidade até `PROMOTED` sobre dublês) |
| Adapters S3 (Release, aprovação, recibos, estados) e ECR | Validado offline; conformidade hospedada por workflow dedicado | `tests/reference_s3/`, `tests/reference_ecr/`; `ki08`, `ki10`, `ki11` (capítulo 3.9). As execuções hospedadas não estão registradas neste repositório |
| Build, scan e publicação por digest | Demonstrado no DEV | [`build-scan-publish-dev-roteiro.md`](../engineering/build-scan-publish-dev-roteiro.md); [`consumo-python-dev-roteiro.md`](../engineering/consumo-python-dev-roteiro.md) (run da `python3-13`) |
| Assinatura keyless e attestations | Demonstrado no DEV | mesmo roteiro de consumo (run de `sign-dev.yml`); [`gates-trust-scan-go1-26.md`](../engineering/gates-trust-scan-go1-26.md) |
| Gates `TRUST` e `SCAN` na promoção | Demonstrado no DEV | `adapters/trust_policy.py`, `adapters/scan_policy.py`; promoção da `python3-13` |
| Registro da Release de **uma** unidade | Demonstrado no DEV | roteiro de consumo (run de `release-register-dev.yml`) |
| Registro da Release de **várias** unidades | Validado offline | cabeçalho de `release-register-dev.yml`; `tests/contracts/test_release_register_workflow.py` |
| Aprovação e promoção a `stable` de uma unidade | Demonstrado no DEV | roteiro de consumo (runs de `approve-dev.yml`, aprovação dada pelo Owner, retirada em 2026-11-23, e de `promote-dev.yml`) |
| Consumer smoke e aprovação por política de uma unidade | Demonstrado no DEV | prova da #219 (relatório 7081030965): runs de `consumer-smoke-dev.yml` e de `approve-policy-dev.yml` da `go1-26`; capítulo 8, passos 6 e 7 |
| Consumo da imagem promovida | Demonstrado no DEV, só `linux/arm64` | roteiro de consumo, seção 4 |
| Leitura independente (`inspect-dev`) e coleta de saúde (`health-collect-dev`) | Implementado e integrado | `tests/contracts/test_inspect_dev_workflow.py`, `test_health_collect_dev_workflow.py`, `test_health_collect_guard.py` |
| Retenção declarada dos artifacts | Implementado e integrado | `.github/artifact-retention.json`; `tests/contracts/test_artifact_retention.py` |
| Fundação AWS de DEV em Terraform | Validado offline (gate do CL-10 §7.1); aplicação é do owner | `infra/`; `tests/unit/catalog/test_infra_parity.py` |
| Monitor de retirada de pacotes do Wolfi | Implementado e integrado como ferramenta manual | `tools/wolfi_monitor/RUNBOOK.md` |
| Build de várias unidades num só run (`units`) | Implementado e integrado (#177); sem run hospedado lido neste guia | `build-scan-publish-dev-roteiro.md`, seção 7; `build-scan-publish-dev.yml` |
| Avaliador agendado do ciclo (`cycle-schedule.yml`, `schedule` duas vezes por dia) | Implementado e integrado; avalia, registra e, com `CYCLE_DEV_SCHEDULE_ENABLED=true` (ligada em 2026-12-03T08:29:20Z), o job `dispatch` despacha o ciclo elegível | `cycle-schedule.yml` é o único workflow com `schedule`; `tests/contracts/test_cycle_schedule_workflow.py`; capítulo 3.13; #179, comentário 7372355683 |
| Disparo automático de ciclos | Demonstrado só até o `HOLD`: o evento `schedule` `47116615496` despachou um ciclo (`47116874152`, `go1-26`) que parou antes do registro (`DEVELOP_MOVED_CONSUMED`); nenhum ciclo agendado chegou à promoção | #179, comentário 7380229789; capítulo 9.5 |
| Rebuild periódico | Planejado | capítulo 9.5 |
| Primeira execução completa do ciclo DEV (`cycle-dev.yml`) e prova D54 | **Demonstrado no DEV**: run `47062837709` (`nodejs24`, D54 de 03/12), todos os estágios em success, com promoção e leitura independente | #179, comentários 7372105461 e 7372109268; capítulo 3.12 |
| Fundação HOM | Provisionada (lida): o inventário observado está fixado em `pipeline/hom/foundation.sha256` (PR #353, integrado) | `infra/hom/`; `pipeline/hom/foundation.sha256`; o apply é do owner |
| Read-back D57 da HOM (`hom-d57-readback.yml`) | Demonstrado hospedado: PASS no run 47057470873, tentativa 1, sobre a `develop` `47d1eb63` (registro no #41, comentário 7370954461) | capítulo 3.21; o resultado cobre a leitura do recibo de identidade da HOM, não uma promoção |
| Instalação dos três workflows de HOM (`approve-policy-hom.yml`, `promote-hom.yml`, `recover-hom.yml`) | Implementado e integrado (PR #357), com os moldes mantidos em `pipeline/hom/`. Primeira promoção HOM hospedada aceita (#42) | capítulo 3.23; `tests/contracts/test_identity_matrix_workflow_binding.py` |
| Promoção HOM | Demonstrado hospedado, uma promoção aceita: `promote-hom.yml` `47150577464` (`nodejs24`, `PROMOTED`; aceite no #42, comentário 7399010511). O elo automático do resultado DEV para a HOM está implementado e desligado (#367; `CYCLE_HOM_ENABLED` ausente), sem run automático (#240) | `policies/promotion/HOM.json`: `enabled: true`, só `nodejs24` |
| `recover` | Planejado | `cli.py`; CL-05A §8 |
| Exceção, allowlist e VEX de CVE | Planejado | não existe no código; capítulo 7 |
| Atualização mecânica de uma receita da rota A (`mechanical-update.yml` e `mechanical-update-open.yml`) | Implementado e integrado; manual, com merge e abertura de PR desligados por padrão. Sem run hospedado lido neste guia | capítulos 3.15 e 3.16; capítulo 6 |
| Atualização automática geral de dependências | Planejado | não há `dependabot.yml` nem Renovate; capítulo 6 |
| Nome visível padronizado dos workflows (`Factory - ...`) | Implementado e integrado para 23 dos 29 workflows; os seis que ainda têm o nome antigo em inglês são `build-scan-publish-dev`, `consumer-smoke-dev`, `cycle-observe-dev`, `independent-read-dev`, `promote-dev` e `sign-dev` | `name:` dos YAMLs na `develop` `dc9bfeea`; capítulo 3.1. O renome é frente de workflow, não destes textos |
| Lock de versões de pacote das imagens | Planejado | não há `apko.lock.json` em `pipeline/`; capítulo 4.1 |

Os workflows de conformidade, de inspeção e de saúde têm contrato testado no repositório;
este guia não cita uma execução hospedada deles porque este repositório não a registra.

**Fora do escopo deste guia.** O custo financeiro das execuções (FinOps) não é requisito da Factory
por decisão do Owner de 2026-12-03; os limites técnicos de tentativas, duração e concorrência dos workflows
continuam descritos no capítulo 3. A validação de consumo por quem usa a imagem está na
[jornada do consumidor](../engineering/jornada-consumidor-v2.md).

## Começar a trabalhar

```sh
git clone https://github.com/alric-corp/alric-containers-image-base-v2.git
cd alric-containers-image-base-v2
python3.15 -m venv .venv
.venv/bin/python -m pip install '.[aws]'                   # instalação normal, como no CI
.venv/bin/python -m unittest discover -s tests -t .       # suíte completa
.venv/bin/distroless-factory --version
.venv/bin/distroless-factory units list --format json
```

Resultado esperado: a suíte termina em `OK`, e `units list` mostra as doze unidades. Reinstale
depois de editar `src/`. Mais regras (branch, worktree, stage, commit e revisão) estão na
seção 9.6.

## Regras deste guia

- **Sem credencial.** Nenhum exemplo contém token, chave, conta, role ou bucket. Onde um valor
  de configuração é necessário, aparece um marcador entre `<>`.
- **Sem comando destrutivo como atalho.** Um passo que escreve na AWS diz isso, diz quem
  pode fazê-lo e o que ele deixa para trás.
- **Falha é fechada.** Quando a evidência de que algo funcionou não existe, a resposta
  correta é parar e perguntar, não repetir.
- **O histórico não está aqui.** Decisões e registros históricos ficam em `docs/engineering/`,
  `docs/adr/` e `handoff/`. Este guia descreve o estado do código e como operá-lo.

## Fontes de contrato e de decisão

[Acordo de trabalho](../engineering/acordo-de-trabalho.md) · [Arquitetura V2](../engineering/arquitetura-v2.md) ·
[ADR-0002](../adr/0002-arquitetura-v2.md) · [CL-09 composição e CLI](../engineering/contrato-composicao-cli-cl-09.md) ·
[CL-10 ambiente AWS](../engineering/contrato-ambiente-aws-cl-10.md) · [CL-12 registros de Release](../engineering/registros-release-cl-12-recorte-dev.md) ·
[CL-13 registro ECR](../engineering/contrato-registry-ecr-cl-13.md) · [CL-14 verificador](../engineering/contrato-verificador-artefatos-cl-14.md) ·
[Roadmap](../engineering/roadmap-v2.md) · [Saúde operacional](../engineering/saude-operacional-ki-33.md)
