# FinOps da autonomia: medição, preflight de orçamento e alertas

Documento curto da #238. Descreve o núcleo offline de `pipeline/scripts/finops_usage_report.py` e
`pipeline/scripts/finops_budget_preflight.py`. Não altera workflow, Billing, Settings nem AWS, e
**não redefine limites de retry, duração ou concorrência**: esses limites pertencem à #235
(`docs/engineering/contrato-retry-remediate-lease-autonomia.md`) e chegam por parâmetro, sem valor
padrão neste código. Os nomes são os canônicos de `pipeline/scripts/cycle_limits_contract.py`:
`max_attempts`, `max_duration_seconds` (**segundos**) e `max_concurrent_jobs` (jobs simultâneos).
`max_concurrency` é recusado por ambíguo, e `max_job_duration_minutes` só entra por
`from_finops_minutes`, que converte minutos em segundos. Limite ausente, zero, negativo, não inteiro,
booleano, texto ou acima de 3000 s é `ENTRADA_INVALIDA` (HOLD) no preflight e erro no relatório.

## 1. O que a medição é, e o que não é

Cada número do relatório traz o rótulo de origem. Medir tempo de job não é cobrança.

| Origem | Significado | Mecanismo | O que não cobre |
|---|---|---|---|
| `MEDIDO_API_RUNS` | contagem de runs e jobs, segundos entre `started_at` e `completed_at` | resposta da API de runs e jobs | job incompleto ou com horário inválido (listado em `jobs_not_counted`, relatório `complete: false`) |
| `ESTIMADO` | minutos arredondados para cima por job e custo `minutos × tarifa` | regra de arredondamento por job e tarifa passada pelo chamador | multiplicadores de outros sistemas, runners maiores, cota incluída, outros repositórios |
| `COBRANCA_REAL` | valores de uma leitura de cobrança injetada (`gross_usd` e `scope`) | leitura feita por quem tem permissão de organização, fora deste código | o recorte (`scope`) é declarado pelo chamador; não é verificado aqui |
| `ATRIBUIDO` | ciclo e unidade de uma linha | mapa explícito por run, ou padrão com grupo `unit` aplicado ao nome do job | nome fora do padrão vira `NAO_ATRIBUIDO` |
| `NAO_MEDIDO` | arquitetura sem job lido (arm64 antes do #210) ou minutos sem tarifa | ausência explícita | o número não é zero: é desconhecido |
| `POLITICA_DOCUMENTADA` | minutos faturáveis decididos pela política oficial do GitHub (seção 10), segundo o tipo de runner e a visibilidade declarada | regra da documentação, não leitura de cobrança | não é custo observado |
| `DECLARADO_PELO_CHAMADOR` | visibilidade do repositório (`public`, `private` ou `internal`) | entrada do chamador; o código não a infere | não é verificada aqui |

Estimativa não é apresentada como cobrança. Quando há leitura de cobrança, ela é a base dos alertas e o
relatório traz a reconciliação (cobrança contra estimativa) com o escopo declarado. Sem ela, a base dos
alertas é a estimativa do repositório, rotulada `ESTIMADO`.

## 2. Coleta a partir dos runs reais dos workflows existentes

A fonte de evidência é a API de Actions do próprio repositório, sobre os workflows que já existem
(ciclo, build, promoção, consumer smoke), sem criar fonte nova:

* `GET /repos/{repo}/actions/runs` (filtro `created`, paginado);
* `GET /repos/{repo}/actions/runs/{id}/jobs?filter=all`, para incluir as tentativas anteriores, que
  também consumiram minutos.

`collect(fetch, repository=..., per_page=..., max_pages=...)` recebe o transporte injetado
`fetch(path, params)`. Nenhuma chamada de rede existe no módulo. A coleta não afirma completude que não
tem: corte pelo limite de páginas, total divergente, resposta inválida, run de outro repositório e run
repetido entre páginas (a lista pode andar durante a leitura) viram `problems` e `complete: false`, e
nesse caso cada número é um limite inferior.

## 3. Como o relatório será gerado dentro de um workflow futuro

Fora desta entrega (nenhum workflow é editado aqui; a integração é do item da #179). O desenho:

1. Um job novo no fim do ciclo, na identidade que a Factory já usa (a única role OIDC existente) **sem
   usar AWS para isso**: a leitura é só da API de Actions com `GITHUB_TOKEN` e permissão `actions: read`.
   O relatório não precisa de credencial de nuvem.
2. O job passa ao módulo um `fetch` que chama a API do repositório corrente e `created` da janela do
   ciclo. O mapa `attribution` (run id para ciclo e unidade) vem das entradas do próprio ciclo; sem ele,
   `unit_pattern` extrai a unidade do nome do job de matriz.
3. `build_report` devolve um JSON determinístico (`finops_usage_report.py INPUT PARAMS`), anexado como
   artefato do ciclo. Consumo por workflow, ciclo, unidade e arquitetura sai das mesmas linhas.
4. Antes de abrir uma operação, o orquestrador chama `evaluate` do preflight com o consumo mais recente,
   o horário da leitura e o plano. `PASS` deixa seguir; `HOLD` espera uma pessoa. Não há parâmetro que
   converta HOLD em PASS.
5. A leitura de cobrança da organização exige permissão de organização e é pedida ao Owner; sem ela, o
   relatório usa só `ESTIMADO` e diz isso.

## 4. Limiares e alertas

`alerts` calcula o percentual do orçamento e marca os limiares alcançados (`>=`). Os limiares padrão são
50, 75 e 90 e são configuráveis. O orçamento é parâmetro obrigatório (sem valor padrão) e não é uma
restrição de arquitetura: nenhum teste, scan ou gate é reduzido por ele.

## 5. Preflight: PASS ou HOLD

`evaluate` devolve `decision` (`PASS` ou `HOLD`), `state` (`KNOWN` ou `UNKNOWN`) e os códigos de motivo.

* HOLD conhecido: projeção (minutos planejados × tentativas × tarifa) estritamente acima do percentual
  de retenção do orçamento; tentativas, duração (minutos planejados × 60 contra `max_duration_seconds`) ou concorrência planejadas
  acima dos limites recebidos.
* HOLD `UNKNOWN`: consumo ausente ou ilegível, leitura mais velha que o máximo, leitura no futuro ou sem
  fuso, arquitetura sem tarifa e **teto atingido**. No teto a plataforma deixa de iniciar jobs; uma
  leitura nesse momento não prova o que ocorreu, então o estado é desconhecido.
* Entrada inválida é HOLD (`ENTRADA_INVALIDA`), nunca exceção que um chamador possa ignorar.

## 6. Anomalia e redundância

* Consumo anormal: run acima de `fator × mediana` dos outros runs do mesmo workflow, com mínimo de runs
  de base. Fator e mínimo são parâmetros. Também é anomalia a tentativa, a duração de job (segundos contra `max_duration_seconds`) ou a
  concorrência (`max_concurrent_jobs`) acima dos limites recebidos da #235 (a concorrência é o pico de jobs sobrepostos).
* Redundância: **candidatas**, não veredito. Mesmo workflow, commit e evento repetido depois de um sucesso
  (`SUCESSO_DUPLICADO`) e run cancelado que consumiu minutos (`CANCELADA_COM_CONSUMO`) contam como
  redundantes; falha antes do primeiro sucesso é `RETRY_ANTES_DO_SUCESSO` e não conta. Uma execução
  agendada repetida sobre o mesmo commit aparece como candidata e cabe a uma pessoa julgar.

## 7. Estimativa da primeira execução e da operação recorrente

As tarifas não estão no código. Com as tarifas do chamador, a primeira execução é a soma dos minutos
medidos do ciclo piloto (`by_workflow_cycle_unit`) e a recorrente é essa soma vezes os ciclos por mês,
ambas `ESTIMADO`. arm64 fica `NAO_MEDIDO` até existir job lido (depende do #210). Os números de
Actions por unidade que constam do relatório r200 são estimativas do relatório, não medição deste código.

## 8. O que a medição não cobre

* Outros repositórios, armazenamento, cota incluída, multiplicadores e runners maiores.
* A diferença entre o tempo do job e o tempo faturado: desde a seção 10 o relatório a separa em três conceitos, mas só decide os
  minutos faturáveis pela política documentada e só informa custo se uma leitura de cobrança for injetada.
* Runs fora da janela `created` lida e jobs ainda em execução (contados como incompletos).
* A cobrança real: só entra se alguém com permissão a ler e injetar, com o escopo declarado.

## 9. Ligação ao runner do ciclo (Worker D, #238, 2026-11-24; D60 §8, 2026-11-25)

Os dois módulos acima continuam sendo a fonte da conta. O runner do ciclo (`pipeline/scripts/cycle_runner.py`) os chama por
`pipeline/scripts/cycle_finops.py`, sem editar workflow, Billing nem Settings. **Decisão do Owner, D60 §8 (#36, 7151423243):**
"Definir como destino inicial: Registro do ciclo. Anotações do GitHub Actions. Consolidação no resumo diário da #220. Alertas em
50%, 75% e 90%. Política padrão: report. Não bloquear remediações necessárias apenas por estimativa financeira. Preservar limites
técnicos e gates obrigatórios. Não inventar budget_usd ou tarifas. Utilizar os dados reais de consumo para propor valores de
orçamento posteriormente. Não criar permissões de organização, integrações externas ou novas credenciais."

### 9.1 Medição por ciclo (sempre)

No fim de toda execução do runner (ciclo, retomada, HOLD ou conclusão) o consumo do ciclo é lido por GET e guardado em
`finops.measurement` do `cycle-record`: para cada run dos estágios (as tentativas que falharam e as execuções anteriores do
ciclo incluídas), `GET /actions/runs/{id}/jobs?filter=all`. Segundos medidos (`MEDIDO_API_RUNS`), minutos arredondados por job
(`ESTIMADO`), por workflow, unidade, arquitetura (amd64 e arm64 pelos rótulos do runner) e run, o pico de jobs simultâneos e as
arquiteturas sem job lido. Nenhum valor em dinheiro é produzido (não há tarifa no código). A execução do próprio runner está em
andamento quando ele mede: o job dela não terminou, então ela é **nomeada e deixada de fora** (`RUN_IN_PROGRESS_NOT_COUNTED`) e o
relatório diz `complete: false`; job que não terminou, tempo inválido ou run ilegível têm o mesmo efeito, e cada número é um limite
inferior. Uma medição que falha nunca muda o resultado do ciclo. Linha de base real: o ciclo completo de python3-13 de 2026-11-23
mediu 1306 s e 27 min estimados em 11 jobs (um em runner arm64), 13 min deles do job do próprio ciclo; com ela se propõe o orçamento
depois, não antes.

### 9.2 Verificação antes de cada dispatch (com `--finops-params`)

O arquivo JSON de parâmetros só exige `limits` (nomes canônicos da #235: `max_attempts`, `max_duration_seconds`, `max_concurrent_jobs`;
são também os limites do ciclo). Nada que seja dinheiro tem valor padrão. O **bloco financeiro** (`budget_usd`, `hold_percent`,
`rates`, `max_age_seconds` e `planned_jobs`) é tudo ou nada; sem ele **não há estimativa financeira e nada pode bloquear por
dinheiro**, e só os limites técnicos são verificados (tentativas, duração planejada se `planned_jobs` for dado, concorrência). Com ele,
`finops_budget_preflight.evaluate` roda, e uma arquitetura planejada sem tarifa é recusada antes de o ciclo começar. Opcionais:
`consumed` e `observed_at` (a leitura do consumo do mês; juntos, com o bloco), `alert_percents` (50, 75, 90 por padrão),
`alert_destination` (`log` por padrão) e `on_threshold` (`report` por padrão).

| Motivo | Padrão (`on_threshold: report`) | `on_threshold: hold` |
|---|---|---|
| tentativas, duração ou concorrência acima do limite da #235; entrada inválida (com o motivo guardado) | HOLD `BUDGET_HOLD` | HOLD |
| teto atingido lido de **cobrança real** (`COBRANCA_REAL`; a plataforma deixa de iniciar jobs) | HOLD | HOLD |
| teto atingido lido de uma **estimativa** | só reporta | HOLD |
| projeção acima do limiar (`ACIMA_DO_LIMIAR`) | **só reporta** | HOLD |
| consumo ausente, leitura velha, no futuro ou sem horário | **só reporta** | HOLD |

Nenhum HOLD vem de estimativa financeira por padrão (D60 §8), e uma atualização necessária não é bloqueada por ela. O critério da #238
"o preflight bloqueia o início do ciclo acima do limiar" só vale com `on_threshold: hold`, que é decisão do Owner e vem desligada. O HOLD
é o fim do despacho, nunca um desvio: nenhum gate, scan ou teste é tocado, e nenhum parâmetro converte a recusa de outro gate em passe.
Valores absurdos (um `budget_usd` como `1e-999999`) são recusados na carga ou viram HOLD `ENTRADA_INVALIDA`, nunca uma exceção. O
registro guarda só percentuais, nunca valores em dinheiro.

### 9.3 Alerta: destino e formato

Os destinos iniciais são os da D60 §8: o **registro do ciclo** (`finops.alert`) e as **anotações do Actions** (`alert_destination: log`,
o padrão, que também deixa o registro); a consolidação no **resumo diário da #220** lê o registro. Não há integração externa, segredo
nem permissão nova. O nível é o maior limiar alcançado pela leitura do consumo; a anotação é `::notice::` no primeiro nível e
`::warning::` acima dele (nunca `::error::`: o alerta não é falha do run), sem valor em dinheiro, e é dita **uma vez por nível por
ciclo**, não por execução: os níveis que as execuções anteriores do ciclo já emitiram vêm do registro delas (`emitted_levels`).

Campo `finops.alert` do `cycle-record` (a leitura do resumo diário; `null` sem bloco financeiro ou sem leitura do consumo):

```json
{"schema": 1, "level": 75, "percent_of_budget": {"value": "80.0", "origin": "COBRANCA_REAL"},
 "thresholds": [{"percent": 50, "reached": true}, {"percent": 75, "reached": true}, {"percent": 90, "reached": false}],
 "basis_origin": "COBRANCA_REAL", "observed_at": "2026-11-24T12:00:00Z", "destination": "log", "emitted_levels": [75]}
```

`level` é `null` abaixo do primeiro limiar. O consumo do mês é **entrada** (`consumed`): a leitura exige permissão de organização que o
runner não tem, e nenhuma permissão é criada.

### 9.4 O que falta e de quem é

- **OP 1:** passar `--finops-params` ao runner no `cycle-dev.yml` e decidir de onde vem o arquivo e a leitura do consumo do mês que
  alimenta `consumed` e `observed_at`; ligar a leitura do `finops.alert` no resumo diário (#220, Worker B).
- **Owner:** orçamento e tarifas, quando propostos a partir dos dados reais de consumo (o código não tem nenhum), `on_threshold`
  e a leitura de cobrança da organização.
- Estimativa para o Owner configurar o Billing: a medição real acima (27 min estimados por ciclo de uma unidade, 11 jobs) é o dado de
  entrada; multiplicada pelos ciclos por mês e pelas tarifas dele, dá a operação recorrente (`ESTIMADO`).

## 10. Tempo técnico, minutos faturáveis e custo observado (#238, fatia C1, 2026-12-02)

Decisão do Owner: três conceitos que nunca se misturam, cada um com origem e, quando falta informação, **`INDISPONIVEL` com código**.
Campo financeiro ausente não é ausência de custo nem de alerta, e nenhum zero é inventado. O bloco novo se chama
`billing_concepts`, é **aditivo** em `finops.measurement` (`cycle_finops.measure`) e em `build_report`; nenhuma chave anterior muda,
e `finops.alert` mantém o formato da seção 9.3. O nome evita a palavra "cost" porque o registro do ciclo não guarda valores em dinheiro.

| Conceito | Campo | Origem | Quando não existe |
|---|---|---|---|
| Tempo técnico de execução | `technical_seconds` (`value`, `partial`) | `MEDIDO_API_RUNS`; `partial: true` se a leitura é incompleta (limite inferior) | nunca é política nem cobrança |
| Minutos arredondados | `rounded_minutes` | `ESTIMADO`: arredondamento por job, qualquer runner e repositório | é o insumo, não a decisão de cobrança |
| Minutos faturáveis | `billable_minutes` (`status`, `value`, `origin`, `codes`, `unavailable_rounded_minutes`) | `POLITICA_DOCUMENTADA`, por tipo de runner e visibilidade | `INDISPONIVEL`, `value: null` e o código |
| Custo observado | `observed_charge` (`status`, `value`, `origin`, `scope`) | só de leitura de cobrança injetada (`COBRANCA_REAL`, com escopo) | `INDISPONIVEL`, `value: null`, `CUSTO_OBSERVADO_AUSENTE` |

### 10.1 Política de gratuidade aplicada (fonte lida)

Fonte: [GitHub Actions billing](https://docs.github.com/en/billing/concepts/product-billing/github-actions), página oficial lida em 2026-12-02. Resumo
em palavras próprias: runners padrão hospedados pelo GitHub são gratuitos em repositórios públicos e não consomem a cota incluída;
runners maiores são cobrados também em repositório público; runners próprios (self-hosted) não são cobrados pelo GitHub; em
repositório privado ou interno os runners padrão consomem a cota incluída do plano e, depois dela, são cobrados por minuto. As
tarifas por minuto da página (por exemplo, Linux x64 de 2 núcleos e Linux arm64) **não** estão no código: o chamador as passa, como
na seção 1.

O código decide por job, com o rótulo do runner e a visibilidade declarada:

| Runner do job | Repositório `public` | `private` ou `internal` | visibilidade ausente |
|---|---|---|---|
| padrão hospedado (`ubuntu-latest`, `ubuntu-24.04`, `ubuntu-24.04-arm`, `windows-latest`, `macos-latest` e versões numeradas, rótulo único e exato) | 0 minutos faturáveis, por política | minutos arredondados do job | `INDISPONIVEL` (`VISIBILIDADE_DESCONHECIDA`) |
| qualquer outro rótulo (runner maior, nome customizado, vários rótulos), sem rótulo ou `self-hosted` | `INDISPONIVEL` (`RUNNER_NAO_CLASSIFICADO`) | `INDISPONIVEL` (`RUNNER_NAO_CLASSIFICADO`) | `INDISPONIVEL` |

O tipo de runner (`standard_hosted`, `self_hosted`, `unclassified`) é preservado em `by_runner_kind`, com jobs, segundos, minutos
arredondados e faturáveis por tipo. Um runner maior ou desconhecido **nunca** é tratado como gratuito, porque a documentação o
cobra mesmo em repositório público e o rótulo sozinho não permite distingui-lo de forma segura.

`billable_minutes.status`: `DETERMINADO` (todos os jobs classificados e leitura completa), `PARCIAL` (limite inferior: leitura
incompleta, com o código `MEDICAO_INCOMPLETA`, ou parte dos jobs indisponível, com `unavailable_rounded_minutes`) e `INDISPONIVEL`
(nenhum job classificável, ou nenhum job lido com a leitura incompleta, `SEM_JOB_LIDO`). Gratuito por política **não** é custo observado
de zero: `observed_charge` continua `INDISPONIVEL` até alguém com permissão de organização ler a cobrança e injetá-la.

### 10.2 A medição parcial da D54

O ciclo D54 (registro `46795777125/a1`, unidade nodejs24) mediu **418 s em 8 jobs de 5 runs** (387 s em x64 e 31 s em arm64, 11 min
arredondados), com `complete: false` porque o run do próprio ciclo estava em andamento. Esses números são **medição parcial**, não
cobrança comprovada e não total do ciclo. A fixture `build_tests/fixtures/finops_measurement_d54_46795777125_a1.json` guarda só a
seção `finops` do registro (sem conta, role, bucket ou ARN), com o SHA-256 do ZIP de origem; os testes reconstroem os oito jobs e
conferem que o módulo reproduz cada soma e que as chaves antigas não mudaram. Sem a visibilidade declarada, a D54 tem minutos
faturáveis `INDISPONIVEL`.

### 10.3 Alerta: disponibilidade e idempotência

`cycle_finops.alert_status(params)` diz por que `finops.alert` é `null`, com código: `PARAMETROS_AUSENTES`,
`BLOCO_FINANCEIRO_AUSENTE`, `LEITURA_DE_CONSUMO_AUSENTE` (estado `INDISPONIVEL`) ou `DISPONIVEL`. Um `null` é **sem dado**, não
"sem alerta"; quem consome (o resumo diário da #220) deve ler o código. Os níveis (50, 75 e 90 por padrão) e a regra de uma
emissão por nível por ciclo (`Alerts.consider`, `emitted_levels`) são os da seção 9.3 e não mudaram; testes cobrem leituras repetidas
e a retomada com os níveis já emitidos.

### 10.4 O que falta e de quem é

- **OP 1:** passar `visibility` (e, se houver, a leitura de cobrança) a `cycle_finops.measure` no `cycle_runner.py` (fora desta
  fatia, é do #338) e decidir o conteúdo de `pipeline/cycle-finops.json`, que ativa o alerta e **não** entra nesta fatia. Sem a
  passagem, o registro do ciclo mostra `billable_minutes` `INDISPONIVEL` (`VISIBILIDADE_DESCONHECIDA`), nunca zero. A leitura de
  `alert_status` no resumo diário é do item da #220.
- **Owner:** a visibilidade do repositório no momento da medição (a DEC-07 fixa privado; uma publicação exige decisão nova), a
  leitura de cobrança da organização e as tarifas. Este item não altera Billing, orçamento, limites financeiros nem destinatários de alerta.
- **Não verificado:** a cobrança real do mês, o rótulo de runners maiores do repositório (nenhum aparece nos runs lidos) e a
  distinção, só por rótulo, entre um runner maior e um nome customizado.
