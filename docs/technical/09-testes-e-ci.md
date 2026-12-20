# 9. Testes, CI e ambiente de desenvolvimento

**Estado desta capacidade:** implementado e integrado. Evidência: `.github/workflows/ci.yml`
e o `develop`, onde o job agregador é a verificação exigida de um PR. Resultados medidos para este
guia, no commit de base, em Python 3.15 (seção 9.3); a divisão em shards e a medição de tempo
(D59 §10) estão na seção 9.7.

## 9.1 O que o CI faz

`ci.yml` (nome visível `Factory - CI (automático)`) tem quatro jobs de teste. Três rodam testes em paralelo e o
quarto, `Suite and architecture tests (Python 3.15)`, é a **verificação exigida** da `develop` (a proteção da
branch não mudou) e só confere os outros. Depois deles vêm os três jobs das rotas alternativas (D36), fora da
verificação exigida (seção 9.9):

| Job | O que faz | Limite |
| --- | --- | --- |
| `light` (`Shard plan, architecture and hosted suites`) | descobre todos os ids sem executar e publica o plano; roda `tests/architecture`, `hosted/ecr_conformance/tests` e `hosted/ecr_model_conformance/tests` | 20 min |
| `unit` (`Tests, shard N of 3`) | a suíte `tests/` sem `tests/architecture`, dividida por módulo em 3 shards | 20 min cada |
| `build` (`build_tests, shard N of 3`) | `build_tests/`, dividido por módulo em 3 shards, na instalação fixada | 20 min cada |
| `tests` (`Suite and architecture tests (Python 3.15)`) | roda depois de todos, com `if: always()`; falha se qualquer job anterior não terminou em `success` ou se os ids executados não forem exatamente os descobertos | 5 min |

| Item | Valor |
| --- | --- |
| Gatilhos | `push` e `pull_request` em `develop`. O `ci.yml` não tem `workflow_dispatch`, `schedule`, `pull_request_target` nem `workflow_run` (o `pull_request_target` do `identity-gate.yml` é outro workflow; seção 3.22) |
| Permissões | `contents: read`. Sem OIDC, sem AWS, sem segredo |
| Ambiente | `ubuntu-24.04`, Python `3.15`; limites por job (a faixa de 20 a 30 minutos dos jobs de teste e o nome do check são contrato de `tests/contracts/test_ci_timeout.py`; o resto, de `tests/contracts/test_ci_shards.py`) |
| Instalação | `python -m pip install '.[aws]'`, instalação **normal** (não editável); o `build` usa o venv de pacote fixado |
| Conferência | de um diretório fora do checkout, `distroless_factory` tem de vir do `site-packages` e não de `src/` |

**Os passos de teste** rodam de `$RUNNER_TEMP`, fora da árvore de origem, por
`pipeline/scripts/ci_shard.py run`, que roda o mesmo `unittest discover -s <início> -t <topo>` de antes, só
com os módulos do shard:

1. `light`: `tests/architecture` sozinho; `hosted/ecr_conformance/tests`; `hosted/ecr_model_conformance/tests`;
2. `unit`: `tests/` sem `tests/architecture`, em 3 shards (os 17 testes da arquitetura rodavam duas vezes antes,
   dentro da suíte completa e sozinhos; agora rodam uma vez, no `light`);
3. `build`: `build_tests/`, em 3 shards.

Cada shard decide pelos **contadores** do `unittest.TestResult`, não pelo texto do log. Ele
falha se `testsRun` for 0, ou se `failures`, `errors`, `skipped`, `expectedFailures` ou
`unexpectedSuccesses` for maior que 0. O recibo (contadores, número de ids e SHA-256 dos ids que
começaram) só é gravado depois de aceitar o resultado e é publicado como **saída do job** pelo
passo `emit`; sem o recibo (um `os._exit(0)` ou um `sys.exit(0)` num teste), o passo falha. O agregador lê
`toJSON(needs)`, confere o resultado de cada job e compara o recibo de cada shard com o plano feito pela
descoberta: ids faltando, a mais, diferentes, um recibo ausente, repetido ou inesperado falham. O texto
completo da regra de aceite está em [`docs/engineering/ci-v2.md`](../engineering/ci-v2.md) e em
`pipeline/scripts/ci_shard.py`.

**O que o CI não roda.** `hosted/s3_conformance` (não tem pasta de testes própria; os testes
offline dele estão em `tests/unit/hosted/`), `tools/*/tests/`,
`infra/*/tests/` (Terraform) e qualquer workflow de DEV. Os cheques de `terraform fmt`,
`init`, `validate` e `test` são o gate offline do CL-10 §7.1, rodados por quem altera
`infra/`.

## 9.2 As suítes

| Suíte | Onde | Como rodar | CI |
| --- | --- | --- | --- |
| Completa | `tests/` (arquitetura, contratos, unidade, modelos de referência) | `python -m unittest discover -s tests -t .` | sim (jobs `unit`, 3 partes, e `light`, a arquitetura) |
| Arquitetura | `tests/architecture/` | `python -m unittest discover -s tests/architecture -t .` | sim (job `light`; os `unit` a excluem, e cada id roda uma vez) |
| Conformidade ECR (offline) | `hosted/ecr_conformance/tests/` | `python -m unittest discover -s hosted/ecr_conformance/tests -t .` | sim |
| Conformidade do modelo ECR (offline) | `hosted/ecr_model_conformance/tests/` | idem | sim |
| Scripts de build | `build_tests/` | `python -I -B -m unittest discover -s build_tests -t build_tests -v` | sim (job `build`, no pacote fixado) |
| Ferramentas | `tools/aws_dev_inventory/tests`, `tools/catalog_support/tests`, `tools/projects_sync/tests`, `tools/wolfi_monitor/tests` | `python -m unittest discover -s <pasta> -t .`; só `tools/projects_sync/tests` usa `-t tools`, porque o pacote importa como `projects_sync` (com `-t .` a descoberta falha com erro de importação) | não |
| Terraform | `infra/bootstrap/tests`, `infra/dev/tests` | `terraform test` (provider simulado, `command = plan`) | não |

**Contratos por workflow.** Cada workflow tem um teste de contrato em `tests/contracts/`,
que lê o YAML (subconjunto próprio, sem rede) e confere entradas, permissões, ordem dos
passos, uso do token e artifacts. Os de propósito geral:

| Teste | Garante |
| --- | --- |
| `test_workflow_inventory.py` | Cada job com `id-token: write` está no inventário da CL-09 §10.6; os escritores de DEV estão todos no grupo de concorrência |
| `test_artifact_retention.py` | A retenção de cada artifact segue `.github/artifact-retention.json` (1 a 90 dias) |
| `test_workflow_dependencies.py` | Todo `pip install` em job com OIDC é `--no-index` ou `--require-hashes --only-binary :all: --no-deps` com arquivo versionado; todo passo que grava token tem `trap` de remoção |
| `test_workflows_any_catalog_unit.py` | Nenhum workflow fixa unidade ou membro; cada unidade do catálogo resolve |
| `test_pipeline_frameworks.py` | As 18 definições de build e as regras de `include` e de pacotes |
| `test_dev_promotion_policy.py`, `test_catalog_units_matrix.py` | A política de DEV cobre o catálogo; cada unidade vai de Release registrada a `PROMOTED` sobre dublês |

**Modelos de referência.** `tests/reference_s3/` e `tests/reference_ecr/` são modelos
offline do S3 e do ECR; os adapters são testados contra eles. O modelo é premissa
documentada, não prova de serviço. Um adapter só é validado contra o serviço real pelos
workflows de conformidade (capítulo 3, seção 3.9).

## 9.3 Resultados medidos para este guia

Python 3.15, commit de base, pacote instalado de forma não editável num venv novo:

| Execução | Resultado |
| --- | --- |
| `tests/` completo (sem o pacote instalado, com `PYTHONPATH` para `src/`) | 3053 testes, 3 falhas, todas de workflow (ver abaixo) |
| `tests/architecture` | 15 testes, OK |
| `hosted/ecr_conformance/tests` | 215 testes, OK |
| `hosted/ecr_model_conformance/tests` | 135 testes, OK |
| `build_tests/` | 59 testes; o módulo `test_build_identity` exige as variáveis `BUILD_TESTS_REPOSITORY`, `BUILD_TESTS_COMMIT` e `BUILD_TESTS_WHEELS` (ver o docstring dele), então falha no `setUpModule` sem elas |

As três falhas da suíte completa sem pacote instalado (`test_inspect_dev_workflow` duas vezes
e `test_promote_dev_workflow...test_x4_...`) aparecem porque esses testes rodam o código dos
passos num subprocesso com `python -I`, que não vê o `src/` do `PYTHONPATH`. **Instale o
pacote antes de rodar a suíte** (seção 5.3), como o CI faz.

## 9.4 Como ler um CI vermelho

1. `gh pr checks <número>` ou `gh run view <id> --log-failed`. O check exigido é o do agregador: se ele
   está vermelho, `gh run view <id>` mostra qual job de teste falhou; a mensagem do agregador diz o job e
   o resultado (`unit: failure`, `build: cancelled`, `light: absent`) ou o shard cujo recibo não bate com o
   plano (`ran other ids than planned`, `no receipt for ...`).
2. No job que falhou, o passo diz a suíte. A linha `::error::unittest result rejected for <suíte> <n>/<total>`
   traz os contadores, e a linha `seconds of <suíte> <n>/<total>` traz o tempo de cada módulo lento.
3. Para um contador `skipped` ou `expectedFailures`: o repositório não aceita teste pulado.
   Remova o `skip`, não o contador.
4. Reproduza local como o CI: pacote instalado não editável, `cd` para fora do checkout, e o mesmo
   comando do shard: `python -I <checkout>/pipeline/scripts/ci_shard.py run --root <checkout> --suite <suíte>
   --shard <n>/<total> --result <arquivo novo>`. Sem `--shard` fora da tabela do script (`SUITES`).
5. Teste de contrato de workflow vermelho depois de editar um YAML: o teste aponta qual regra
   quebrou (ordem dos passos, permissão, retenção, inventário). Corrija o YAML ou, se a regra
   mudou por decisão, o contrato e o teste **juntos** e com revisão.

## 9.5 Operação agendada

**Só um workflow tem o gatilho `schedule`: o avaliador `cycle-schedule.yml`** (capítulo 3, seção 3.13), que roda
de duas em duas horas (dois crons, `17 */2 * * *` e `32 */2 * * *`: slots nos minutos 17 das horas pares UTC, com o `:32` como segunda oportunidade do mesmo slot). O job `evaluate` lê o GitHub, decide por unidade se um ciclo é necessário e
grava o registro da decisão. O job `dispatch` despacha o ciclo DEV elegível quando a variável `CYCLE_DEV_SCHEDULE_ENABLED`
é `true` (ligada em 2026-12-03T08:29:20Z, #179, comentário 7372355683). O avaliador não tem OIDC nem AWS; o ciclo
despachado usa os gates dos próprios workflows. O teste
`tests/contracts/test_cycle_schedule_workflow.py` confere os `on:` de todos os workflows.

Prova real lida: o primeiro evento agendado depois da ativação, run `47116615496`, despachou um único ciclo
(`47116874152`, `go1-26`), que parou em `HOLD` antes do registro (`DEVELOP_MOVED_CONSUMED`) porque a `develop` avançou
durante o ciclo (#179, comentário 7380229789). A primeira execução completa do ciclo DEV foi um despacho manual, run
`47062837709` (#179, comentário 7372105461). **Ainda não está comprovado** um ciclo agendado que chegue à promoção e à
leitura independente. Continuam **planejados** o rebuild periódico e a execução automática do monitor de pacotes do
Wolfi, da coleta de saúde e da detecção; nenhum trecho deste guia pode afirmar que isso roda sozinho.

```mermaid
flowchart LR
    M["workflow_dispatch<br/>(manual)"] --> W["workflows da cadeia DEV"]
    S["schedule<br/>cycle-schedule.yml"] --> E["avalia e registra a decisão"]
    E -->|"dispatch, com CYCLE_DEV_SCHEDULE_ENABLED=true"| C["cycle-dev.yml"]
    C --> W
    W --> R["relatórios e artifacts<br/>(90 dias)"]
    R --> H["leitura humana ou coleta de saúde manual"]
```

*Legenda.* Linha cheia existe hoje. O `schedule` existe só no avaliador; a seta dele para a cadeia passa pelo job
`dispatch` e pelo `cycle-dev.yml`, e só existe com a variável ligada.

## 9.6 Ambiente de desenvolvimento e manutenção por vários autores

Estas regras vêm de [`AGENTS.md`](../../AGENTS.md), de [`CONTRIBUTING.md`](../../CONTRIBUTING.md)
e do [acordo de trabalho](../engineering/acordo-de-trabalho.md), que prevalecem sobre este
resumo. Quem mantém a V2 não precisa conhecer a história de cada contribuição para segui-las.

- **Uma branch e uma worktree por tarefa.** A branch sai do SHA-base indicado na tarefa, com
  o nome que a tarefa indica (o padrão em uso é `v2-<número>/<autor>-<assunto>`). Antes de
  escrever, confira o diretório, a raiz do Git, a branch, o `HEAD` e o `git status`.
  Divergência: pare e caracterize, sem `checkout`, `reset`, `rebase`, `stash` ou `clean`
  para compensar.
- **Sem `rebase` e sem `force`.** Branches e commits anteriores se preservam.
- **Um escritor por arquivo.** Cada autor escreve só na própria worktree e nos caminhos da
  lista autorizada da tarefa.
- **Stage explícito.** `git add <caminho>`, nunca `git add -A` ou `git add .`. Nunca vão ao
  commit `_out/`, `.venv/`, `__pycache__/`, diretórios locais de ferramentas e logs (a lista está no `.gitignore`).
- **Commits.** Conventional Commits em inglês, corpo que explica o porquê, trailer
  `Co-Authored-By` próprio de cada autor.
- **Revisão independente.** Ninguém revisa o que implementou. Operações sensíveis (S3, ECR,
  identidade, estados, IAM, Terraform) pedem revisão dupla e independente.
- **Integração.** O checkout principal fica em `develop` e avança por
  `git merge --ff-only` até um SHA aceito. Só o integrador faz merge, de entrega liberada, e
  a evidência de que um commit está integrado é o SHA completo com
  `git merge-base --is-ancestor`, não o fato de aparecer num tip de branch.
- **Limites AWS.** Sem autorização específica do owner: nenhuma chamada AWS, push, PR ou
  merge remoto, e `~/.aws/` não se altera. O `terraform apply` é do owner.
- **Evidência e limpeza.** `handoff/` guarda evidências por tarefa e **não** é fonte de
  status. Uma worktree só sai pelo mecanismo do Git, sem `--force`, depois de conferir que
  o conteúdo único e as evidências estão preservados. Acervos protegidos, V1, dados não
  versionados e stashes não são descartados por inferência.
- **Documentação.** Em português; código, docstrings e mensagens de erro em inglês.
  `docs/engineering/` e `docs/adr/` seguem como fonte de contrato e de decisão; este guia
  as referencia e não as copia.

## 9.7 Divisão em shards e medição de tempo (D59 §10)

**Regra de partição.** `pipeline/scripts/ci_shard.py` descobre os testes sem executar, agrupa por **módulo** e
põe cada módulo, do mais caro ao mais barato, no shard mais leve até ali. O custo de um módulo é o tempo
medido (`WEIGHT_SECONDS`, só para os de 2 s ou mais) ou 10 ms por teste. A tabela decide só o equilíbrio: se
ficar velha, os shards ficam desiguais, e nunca um teste deixa de rodar, porque o plano e o agregador comparam
**ids** (número e SHA-256 dos ids de cada shard), não segundos. Todo job do mesmo run calcula a mesma partição.
O número de shards de cada suíte também vem do script (`SUITES`); o contrato confere a matriz do `ci.yml`
contra ele.

**Como religar os pesos.** Cada shard imprime `seconds of <suíte> <n>/<total>: total ...; modules of 1 s or
more: ...`. Some os módulos que levam 2 s ou mais de dois ou três runs, atualize `WEIGHT_SECONDS` e confira com
`python -I pipeline/scripts/ci_shard.py plan --root <checkout> --output <arquivo novo>`, que imprime os segundos
previstos por shard (o contrato exige no máximo 5% de diferença entre eles). Um módulo novo e lento pode ficar
fora da tabela sem risco; só desequilibra.

**Garantia de ids.** O job `light` descobre os ids de `tests/`, `build_tests/` e das duas suítes `hosted`,
confere que não há id repetido, que nenhum módulo falhou ao importar, que nenhum shard ficou vazio e que as
suítes de cada universo são uma partição exata dele. Cada shard publica o que realmente rodou. O agregador
falha para shard ausente, cancelado, pulado ou com id a mais, a menos ou diferente do plano. Contra a base
(`develop` em `6c50dbe9`): 3.763 ids de `tests/` + 56 novos do contrato dos shards, 1.928 de `build_tests/`,
215 e 135 das suítes `hosted`; 0 ids perdidos, 0 repetidos. Os 17 testes de `tests/architecture` rodavam duas
vezes e agora rodam uma.

**Medição.** Duração do check obrigatório (`Suite and architecture tests (Python 3.15)`), minutos faturáveis
(soma dos jobs, arredondando cada job para cima), no mesmo runner `ubuntu-24.04` de dois vCPU:

| | Antes (job único) | Depois (shards) |
| --- | --- | --- |
| 20 runs de 23 e 24/11, árvore da época | parede 560 a 975 s (mediana 809 s, desvio 130 s); 10 a 17 min faturáveis (média 13,2) | |
| 5 runs na `develop` de 25/11, árvore atual | parede 612 a 918 s (mediana 746 s); 11 a 16 min faturáveis (mediana 13) | |
| Runs do PR #278, configuração final (`unit` 3, `build` 3, pesos religados) | | cinco runs: parede 153, 176, 177, 187 e 206 s (mediana 177 s; duas tentativas do mesmo commit entre eles); 19 min faturáveis em quatro e 22 em um (mediana 19) |
| Run do PR #278, `unit` 3 e `build` 2, depois da fusão da `develop` e antes de religar os pesos | | parede 246 s; 21 min faturáveis |
| Run do PR #278 de 24/11, `unit` 3 e `build` 2, árvore da época | | parede 204 s; 19 min faturáveis |

A parede cai cerca de 76% (mediana 746 s para 177 s) e os minutos faturáveis sobem cerca de 46%
(mediana 13 para 19): cada job paga a instalação (cerca de 30 s) e arredonda para cima. A escolha (3 + 3) vem destes números: com 2 + 2 a estimativa
(tempo medido por módulo mais 30 s de preparo por job, arredondado por job) é de cerca de 17 minutos e 4 minutos de
parede; com 4 + 3, mais de 22 minutos para menos de 2 minutos e meio. Estimativas, não runs. O tempo de teste somado quase não mudou (cerca de 830 s antes, de 830 a 880 s
agora); o ganho é só o paralelismo. A cobertura de linhas não é medida (o repositório não tem ferramenta de
cobertura): a garantia de cobertura é o conjunto de ids, idêntico ao da base mais os testes novos.
**Estabilidade:** dos nove runs do PR (45399499978, 45400479111, 45401622466, 45685378198, as duas tentativas
de 45686710273, 45688356065, 45689144977 e 45718055233), oito passaram e o primeiro ficou vermelho de propósito do código: um teste existente proíbe o
argumento `--receipt` em qualquer workflow, o shard `unit` 2 falhou e o agregador ficou vermelho com `unit:
failure`, a prova real do fail-closed. A duração de um mesmo módulo varia até 40% de um run para outro
(`test_build_identity` de 86 a 123 s), por isso o tempo de cada shard varia de 95 a 190 s.

## 9.8 Testes, recusas e recuperação dos workflows de ciclo, detecção e identidade

Cada workflow das seções 3.12 a 3.22 tem teste de contrato offline em `tests/contracts/`, que lê o YAML. As regras de
cada recusa estão nos scripts de `pipeline/scripts/`, testados em `build_tests/` (que o CI roda no job `build`, no pacote
fixado).

| Workflow | Teste de contrato | Testes do script |
| --- | --- | --- |
| `consumer-smoke-dev.yml` | `test_consumer_smoke_dev_workflow.py` | `build_tests/test_consumer_smoke_dev.py` |
| `cycle-dev.yml` | `test_cycle_dev_workflow.py` | `build_tests/test_cycle_orchestrator.py`, `test_cycle_actions_adapter.py` e `test_cycle_retry_policy.py` |
| `cycle-schedule.yml` | `test_cycle_schedule_workflow.py` | `build_tests/test_cycle_schedule.py`, `test_cycle_necessity.py` e `test_cycle_baseline.py` |
| `cycle-observe-dev.yml` | `test_cycle_observe_dev_workflow.py` | `build_tests/test_cycle_observer.py` |
| `cycle-facts.yml` | `test_cycle_facts_workflow.py` | `build_tests/test_cycle_facts.py` |
| `self-healing-detection-dev.yml` | `test_self_healing_detection_workflow.py` | `build_tests/test_self_healing_detection_inputs.py` |
| `hom-d57-readback.yml` | `test_identity_d57_workflow.py` | `build_tests/test_identity_d57_receipt.py` |
| `identity-gate.yml` | `test_identity_gate_workflow.py` | `build_tests/test_identity_gate.py` |
| `mechanical-update*.yml` | `test_mechanical_update_*_workflow.py` | `build_tests/test_mechanical_update_*.py` |

**Recusas.** A regra comum é falhar fechado: entrada fora do formato, ref ou SHA diferentes do despachado, ou evidência
ausente terminam o run antes de qualquer escrita. O ciclo registra `HOLD` e não repete nem pula passos; a retomada é
explícita (`resume_run`, seção 3.12). O job `evaluate` do avaliador não tem caminho mutável; o job `dispatch` só
despacha, com a variável ligada.

**Recuperação.** O reparo de uma operação de promoção é `reconcile --mode repair` e `promote --resume`, no alcance dos
runbooks; nenhum workflow roda `reconcile --mode repair`. `recover` não existe (capítulo 8).

**O que o CI não prova.** Estes testes provam o contrato e a lógica offline. Eles não provam uma execução hospedada; a
primeira execução completa do ciclo DEV foi provada pelo run `47062837709`, fora do CI.

## 9.9 Build e verificação das rotas alternativas (D36, #217)

**O que faz.** Os jobs `route-plan`, `route-build` e `route-summary` do `ci.yml` constroem e verificam as rotas
alternativas mesmo quando nenhuma imagem as usa. Assim, uma rota fica pronta para a troca que a D21-R1 pede. O
script é `pipeline/scripts/route_ci_build.py`.

**Quais rotas.** Uma rota é uma receita `pipeline/melange/image-base-<família>-<n>[-<n>].yaml` de família conhecida
(go, java, nodejs, python), com `pipeline/release/<unidade>/check-recipe-pins.sh`:
- a unidade é a família seguida dos números (Go 1.26 é `go1-26`; Python 3.13 é `python3-13`);
- uma rota nova de família conhecida entra sem mudar o job.

**Rotas em uso** (#217/7471599173, corte 1 de #217/7471730903). As unidades que `pipeline/route-origins.json` já declara na rota
também têm pernas, por `discover_in_use`, quando o nome é de família conhecida e um smoke as declara. Hoje nenhuma tem: o `nodejs22` espera o smoke, e o `dotnet10` é de uma família que o job ainda não tem.
- **Os mesmos estágios, ao contrário.** A imagem da unidade como está, com o pacote da rota, é conferida contra a referência: a imagem com os pacotes do Wolfi que a rota substituiu.
- **A referência.** É o framework com cada pacote da rota de volta ao pacote do Wolfi (a versão exata vai junto). Quando há `IMAGE_ENV`, as variáveis dele saem da referência.
- **Só a origem efetiva `rota-alternativa` faz uma rota em uso** (#217/7474689073). A declaração é lida pelo parser canônico da D42 (`route_select.load_declaration`), e o que ele recusa o job recusa (CONTRACT). Uma unidade declarada `wolfi` é igual a uma ausente: segue rota alternativa, com as pernas no sentido de sempre, e nunca tem perna reversa. Por isso uma mudança em `pipeline/scripts/route_select.py` toca todas as rotas.
- **Âncoras, receita e frameworks** faltando falham fechado, como numa rota alternativa.
- **Sem smoke declarado**, a unidade não entra no plano até um smoke a declarar (#217/7472482699). É o caso do `nodejs22`, cuja exclusão é da D8, no aceite B4 do Owner. Uma perna rodada mesmo assim falha no `smoke` (CONTRACT). A unidade fica ligada a todas as pastas de smoke, de modo que a mudança que a declara a traz ao plano.
- **`discover` não lista rota em uso.** Por isso `route_readiness`, que o seletor lê, responde `NO_EVIDENCE` para ela mesmo com as pernas aprovadas (#217/7471787107).
- **O corte 2 lê essas pernas.** `route_readiness(..., in_use=True)` lê de `discover_in_use`, com o mesmo vínculo à run, ao resumo, à idade e aos `inputs_sha256`. Só a visão de certificação passa `in_use=True`, e um teste fixa isso.
  - **A direção conta.** Um relatório de perna vale só para a direção pedida: uma perna reversa nunca é evidência de troca, e uma perna de rota alternativa nunca é comparação de rota em uso.
  - **A direção é `true` ou `false`.** Um relatório anterior às rotas em uso, sem `in_use`, é de rota alternativa. Qualquer outro valor (`"true"`, `1`, `1.0`, `null`) não declara direção e não é evidência em nenhum dos dois sentidos (#217/7490539779).
  - **Sem smoke,** uma rota em uso responde `NO_EVIDENCE`, com o motivo.

**Quando roda.**
- No `push` da `develop`, todas as rotas.
- No PR, as rotas que a mudança toca: a receita, as âncoras em `pipeline/release/<unidade>/`, os frameworks da
  unidade e os includes do apko que eles alcançam, e o smoke da unidade.
- Todas, quando muda um arquivo comum: o `ci.yml`, o script, o pacote de CA, `pipeline/melange/certificates/`,
  `pipeline/melange/keys/` ou `pipeline/route-origins.json`.
- Sem rota tocada, a matriz fica vazia e o resumo passa.

**Um par (unidade, arquitetura) por runner nativo**: `ubuntu-24.04` para x86_64 e `ubuntu-24.04-arm` para aarch64,
como o consumer smoke da D8. Os pins são os mesmos do `build-scan-publish-dev.yml`, conferidos pelo contrato:
- os digests do melange e do apko;
- a action de QEMU, que nenhum estágio usa, porque cada par roda na sua arquitetura.

Os estágios, nesta ordem. A primeira falha para o par e recebe uma classe:

| Estágio | O que confere | Falha |
| --- | --- | --- |
| `route` | a receita, a pasta de release (`PINS`), os frameworks, o smoke e os pacotes que a receita constrói | CONTRACT |
| `pins` | `check-recipe-pins.sh RECEITA RELEASE` | CONTRACT |
| `sources` | baixa as fontes da arquitetura para o cache do melange, pelo hash; para Java e Node, também os tarballs do `PINS` | rede ou 5xx: INFRA; 4xx ou hash errado: CONTRACT |
| `provenance` | Java: `verify-release.sh` (GnuPG, chave da Adoptium); Node: `verify-release.sh` e `derive-binary-hash.sh`; Python: o cosign do `TOOL` e `verify-release.sh` (Sigstore); Go: o `PINS` do go.dev, que não publica assinatura | CONTRACT; ferramenta ausente ou TUF fora do ar: INFRA |
| `packages` | melange com chave efêmera: o pacote de CA e a receita, na arquitetura do par | RECIPE; Wolfi fora do ar ou sinal de rede no log: INFRA |
| `images` | apko `lock` e `build` da imagem atual e da variante de rota de `<unidade>` e `<unidade>-dev`, com o pacote do Wolfi trocado pelo da rota (`go-1.N`, `openjdk-N[-jre]`, `nodejs-N`, `python-3.N`) | CONTRACT; Wolfi fora do ar: INFRA |
| `absence` | N24-R1 (#217): só roda nos membros que trocam um pacote do Wolfi. **Fornecedor único:** lê a base APK instalada do tar da imagem de rota. Cada nome que o pacote do Wolfi trocado fornecia na imagem de referência (o próprio, `cmd:` e virtuais) só pode ter como fornecedor o pacote da rota, mesmo um fornecedor transitivo. **Ausência:** o `APKINDEX` autêntico do Wolfi, verificado pela chave fixada em `pipeline/melange/keys/`, mais os corpos do primeiro lock (conferidos pelos checksums dele) e o repositório do melange compõem a imagem de novo, sem o repositório público. O lock tem de ter os mesmos pacotes (nome, versão, arquitetura, checksum de controle e de dados; só a `url` não conta). A árvore de arquivos tem de ser igual (caminho, tipo, modo, SHA-256), e a única diferença é `etc/apk/repositories`. O digest do manifesto não é o critério | CONTRACT: segundo fornecedor, pacote público no lock, índice com assinatura inválida ou alterado, arquivo a mais no espelho, corpo ausente, lock ou arquivo diferente; rede, ou índice do Wolfi que mudou desde o primeiro lock: INFRA |
| `parity` | `Entrypoint`, `Cmd`, `WorkingDir` e `User` iguais; o `Env` da rota é o da imagem atual mais exatamente as variáveis do `IMAGE_ENV` (uma variável que a imagem atual já define é diferença); a imagem de rota tem o pacote da rota na versão da receita e não tem o do Wolfi; nenhum executável da imagem atual (diretórios do `PATH` e `JAVA_HOME/bin`) falta; o arquivo de configuração que o toolchain lê sozinho tem as mesmas linhas (no Go, `/usr/lib/go/go.env`: `GOTOOLCHAIN`, `GOAMD64`, `GOARM64`); ausente dos dois lados só vale num membro sem o toolchain, e um lado ilegível (link, outro tipo, acima de 64 KiB) ou ausente de um lado só é diferença | CONTRACT |
| `trust` | Node e Python: handshake com um servidor local cujo certificado uma CA descartável, gerada no runner, assinou, em cada cenário (o bundle da imagem com a CA acrescentada; só o store do OpenSSL; no Node, só `NODE_EXTRA_CA_CERTS`); Java: as impressões SHA-256 de todo o `cacerts`, pelo `keytool`; Go: não se aplica (o toolchain não traz store). Só é veredito `TRUSTED` ou `REFUSED` com um código de emissor não confiável (X509_V_ERR 2, 18, 19, 20, 21 ou 27: por nome no Node, por número no Python); qualquer outra saída é indeterminada, ainda que igual nos dois lados. O controle tem de confiar na CA acrescentada ao próprio bundle e recusar o mesmo certificado no cenário `no-ca`, sem CA em nenhum store. O vetor da rota tem de ser igual ao da imagem atual | CONTRACT; controle indeterminado, que não distingue confiança de recusa ou cuja sonda não roda: INFRA; indeterminado só na rota: CONTRACT, porque a rota não é certificada |
| `api` | a API pública da imagem atual existe na rota com o mesmo valor: Python, os nomes de `ssl`, `hashlib` e `socket` com o valor dos `bool` e `int`, e `hashlib.algorithms_available`; Node, `builtinModules`, `getHashes`, `getCiphers` e `getCurves`; Java, `--list-modules` e os provedores de segurança; Go, `go list std`. O que só a rota tem fica registrado. Cada falta ou mudança de cada membro (runtime e `-dev`, um por um) tem de estar no `API_DIFF`, e cada linha do `API_DIFF` tem de ser observada em algum membro | CONTRACT; a sonda não roda na imagem atual: INFRA |
| `smoke` | o `tools/smoke/<dir>` da unidade, construído com as imagens de rota locais e rodado sem rede, com raiz só de leitura, `10000:10000` e sem capabilities | só na rota: CONTRACT; também nas imagens atuais: INFRA |

**Declarações da titular das rotas** (`pipeline/release/<unidade>/`, #217/7442635758 e 7442864199), lidas de forma fechada:
- `IMAGE_ENV`, uma linha `NOME valor` por variável: as variáveis de imagem que a troca exige. A variante de rota as recebe no `environment`;
- `API_DIFF`, uma linha `atributo rota wolfi`: a API medida que a rota não tem ou muda (`absent`/`present` para nome ausente).

Um link, outro tipo, uma linha fora do formato ou um nome repetido é CONTRACT.

**Prontidão.** Cada par publica também `route-ci-readiness-<unidade>-<arch>.json`, determinístico (sem tempos), e o SHA-256 dele vai no relatório. Ele diz:
- `build` (`packages`, `images`, `absence`), `provenance` (`pins`, `sources`, `provenance`) e `compatibility` (`parity`, `trust`, `api`, `smoke`): cada um `PASS`, `FAIL` ou `NOT_RUN`;
- `known_differences`, as diferenças de API declaradas e observadas, e `image_env`, as variáveis aplicadas;
- o veredito:
  - `VALIDATED`: tudo passou e não há diferença conhecida. É a rota pronta para uso, sujeita aos gates da promoção;
  - `DELIVERED_NOT_VALIDATED`: tudo passou, mas há diferença de API declarada. A rota foi entregue e não é validada;
  - `FAILED`: com a classe da primeira falha.

O resumo dá o veredito por unidade e por família, que é o do par menos pronto, e recusa um relatório cujo veredito não decorre dos estágios. Cada arquivo tem de estar no artifact do próprio par (`factory-v2-route-ci-leg-<unidade>-<arch>-r<run>-a<tentativa>`), e o relatório tem de dizer a unidade, a arquitetura, a família e a plataforma do par planejado. Um relatório que não é objeto JSON, ou cujos campos lidos (`result`, `class`, `failed_stage` e o resultado e o detalhe de cada estágio) fogem da forma, falha a perna como INFRA, e o resumo continua sendo escrito.

**A prontidão como evidência do seletor (#216).** A D36 é a única definição de rota validada (#216/7453397427). Cada push na `develop` roda todas as rotas. O arquivo de prontidão de cada perna guarda `inputs_sha256`, o SHA-256 dos bytes de cada entrada da rota. As entradas são exatamente o que replaneja a unidade (`route_paths`, a mesma definição de `affected`): receita, frameworks, `pipeline/release/<unidade>/`, a pasta do smoke e os arquivos compartilhados. Um arquivo nomeado que não existe entra como ausente, e um link falha.

`route_readiness(evidence, root, unit, run, *, max_age, now)` lê os artifacts de uma run e devolve `VALIDATED`, `DELIVERED_NOT_VALIDATED`, `FAILED` ou `NO_EVIDENCE`. `validated` só é verdadeiro com todas estas condições:
- a run é um push de `ci.yml` na `develop`;
- as duas pernas estão ligadas a essa run e tentativa e são julgadas como no resumo (`judge_leg`);
- o resumo da run concorda;
- as entradas têm hoje os bytes da run.

A idade é do chamador: `max_age` não tem padrão. A evidência traz o fim da run e os pacotes do Wolfi comparados: o lock da imagem atual e as versões dos pacotes trocados. O `IMAGE_ENV` provado pela D36 conta como configuração validada. O `API_DIFF` dá `DELIVERED_NOT_VALIDATED` e não autoriza troca.

**A visão de certificação das rotas (#217).** `pipeline/scripts/route_certification.py` dá uma resposta por unidade de rota, de todas as famílias, sem leitura própria: só chama os leitores que já decidem.
- **As rotas alternativas da D36:** `route_readiness`, sobre os artifacts de uma run e a run autenticada pelo chamador. Sem run, cada unidade sai `NO_EVIDENCE`.
- **As rotas já em uso** (as unidades de `pipeline/route-origins.json` em `rota-alternativa`): `cycle_schedule.load_origins_evidence` e `evidence_summary`, chamados como em `_selection_origins`.
  - Um problema do arquivo é o `Stop` do leitor, como está; um problema de uma unidade é o HOLD dela, com o código do leitor.
  - "Certificada" tem um sentido só: `VALIDATED` pela D36. Uma rota em uso ainda não tem prova equivalente e **nunca** sai certificada aqui:
    - com a evidência íntegra e uma release real, sai `REAL_RELEASE_CERTIFICATION_INCOMPLETE`;
    - sem release real, sai `NO_REAL_RELEASE`;
    - com a evidência em HOLD, sai `EVIDENCE_HOLD`.
    Cada uma lista as provas que faltam: o SCAN que enxergue a carga da rota, a promoção HOM e a comparação de paridade e de API com o Wolfi.
  - A coluna "D36 comparison" é a resposta de `route_readiness(..., in_use=True)` sobre a mesma run das rotas alternativas. Sem perna (sem smoke declarado, ou família que o job não tem) ou sem run, ela sai `NO_EVIDENCE`, com o motivo.
  - Uma comparação `VALIDATED` tira da lista de faltas só a de paridade e API contra o Wolfi. O SCAN do payload da rota e a promoção HOM continuam faltando, e a rota em uso continua sem certificado.

Cada parte diz o que não prova: TRUST, SCAN e consumer smoke da promoção; o que o próprio leitor da evidência não confere; e o SCAN, que não enxerga a carga de uma rota da Fábrica. A visão escreve só os arquivos pedidos, não acessa a rede e não decide nada.

```sh
python3 -I pipeline/scripts/route_certification.py --root . \
  --evidence <pasta dos artifacts> --run <json da run pela API> --max-age-hours <horas|none> \
  --out view.json --markdown view.md
```

**Evidência.** Cada par publica `route-ci-<unidade>-<arch>.json` (estágios, classe, fontes, APKs, locks, paridade e
saída do smoke) e os logs de cada comando. O artifact é `factory-v2-route-ci-leg-…-r<run>-a<tentativa>`.

**O resumo.**
- Recalcula o plano pelo mesmo commit e evento.
- Falha se o plano falhar, se o job de build não terminar em `success`, ou se algum par não deixou um relatório
  aprovado deste commit, run e tentativa, com os oito estágios pelo nome e na ordem.
- Publica a tabela por família no resumo do run e no artifact `factory-v2-route-ci-summary-r<run>-a<tentativa>`.
- Retenção: RD-09, 90 dias.

**O que o job não faz.**
- Não publica, não assina, não empurra e não promove imagem.
- Não usa AWS, token nem segredo; tem só `contents: read`.
- Não muda framework do repositório nem a origem de imagem stable. As imagens de rota existem só no runner.
- TRUST, SCAN e o consumer smoke da promoção continuam nos workflows de promoção.
- O script não tem opção para pular estágio.
- O check fica fora da verificação exigida. Torná-lo exigido é decisão do Owner.

**Contratos:**
- `tests/contracts/test_route_ci_job.py`: o texto dos três jobs, com um mutante por regra;
- `build_tests/test_route_ci_build.py`: o comportamento do script, com servidor HTTP local, subprocessos reais e
  arquivos `docker save` sintéticos;
- `test_ci_shards.py`, `test_ci_timeout.py` e `test_workflow_dependencies.py`: leem o `ci.yml` até o primeiro job de rota;
- `test_artifact_retention.py`: lê, um a um, os jobs que enviam artifact quando o arquivo inteiro está fora do
  subconjunto de YAML.
