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
* A diferença entre o tempo do job e o tempo faturado além do arredondamento por job.
* Runs fora da janela `created` lida e jobs ainda em execução (contados como incompletos).
* A cobrança real: só entra se alguém com permissão a ler e injetar, com o escopo declarado.
