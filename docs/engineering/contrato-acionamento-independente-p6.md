# P6 Etapa I — contrato do acionamento independente

Refs #179, Refs #52, Refs #36. Escopo offline ratificado na OD-R140 e
delimitado pela OP 1 na [conferência da allowlist](https://github.com/alric-corp/alric-containers-image-base-v2/issues/179#issuecomment-7598339494).
O modelo em `pipeline/scripts/cycle_schedule_fallback.py` recebe fatos já
verificados, usa um diário em memória e devolve recibos. A Etapa II exige
decisão própria para serviço, identidade, orçamento e implantação. Os dois
crons nativos permanecem em vigor.

## Identidade e tempo

- O destino fixo é o avaliador `.github/workflows/cycle-schedule.yml` deste
  repositório em `refs/heads/develop`. Uma entrega identifica o SHA completo
  da base protegida e traz os hashes SHA-256 do identificador do recurso e
  da correlação de origem. A admissão futura terá de autenticar essa origem
  e o SHA antes de traduzir os fatos para este contrato. Um hash por si só
  não autentica um emissor.
- O horário nominal é dado pelo relógio de origem, em segundos inteiros
  desde o epoch UTC. `HH:32Z` nas horas pares pertence ao slot `HH:17Z`.
  `slot_of` reaproveita as funções e o cron de `cycle_schedule`. A chave é
  `(repository, slot UTC)`. O código fixa o repositório e indexa o slot
  com o mesmo identificador e nome de admissão dos dois crons. Mudança de
  SHA, reentrega ou mudança de dia não redefine a chave.
- A janela offline da segunda oportunidade vai de `HH:32Z` inclusive a
  `HH:47Z` exclusive, derivada da tolerância já usada pelo cron. A chegada
  nunca muda o horário nominal. Entrega vencida fica em HOLD. Só uma
  leitura completa do slot iniciada a partir de `HH:47Z` pode indicar
  `CRON_AUSENTE`. O início é o fim da observação menos sua duração
  agregada, incluindo releitura. Uma coleta iniciada antes da tolerância
  mantém HOLD. Uma entrega tardia não abre fila de compensação.

## Decisão e reconciliação

`Ledger.decide(nominal_at, now, snapshot, delivery=..., enabled=...)` recebe
o instante explicitamente. A fase que obtém e autentica a observação deve
provar a paginação completa do avaliador e a coerência de todos os recibos
do slot. Ausência de linha em listagem parcial ou uma resposta 429/5xx sem
recuperação não prova ausência do cron. Uma observação registra o slot, o
instante em que terminou, o SHA protegido lido, o hash da evidência, a
situação do cron, do escritor, do orçamento e os contadores agregados.
O módulo não abre arquivos, não consulta a rede e não executa um ciclo.

| Fato | Resultado offline |
| --- | --- |
| Leitura indisponível, ambígua, obsoleta ou divergente | `HOLD` com causa distinta |
| Escritor ativo, HOLD, efeito desconhecido ou admissão nativa pendente | `HOLD` |
| Admissão nativa comprovada, inclusive falha depois de admissão ou `NOTHING_TO_DO` | `DUPLICATE`; a mesma chave continua consumida |
| Recusa nativa com prova anterior à admissão | Pode usar a segunda oportunidade, observados os demais limites |
| Entrega válida, janela aberta, SHA coincidente, base lida desde a chegada, escritor livre e orçamento disponível | `INTENT_RECORDED` somente com `enabled=True`; o valor padrão é desligado |
| A mesma entrega reaparece depois da intenção ou a resposta se perde | `HOLD / RECONCILE_INTENT`. Mudança da correlação, origem ou SHA dá `INTENT_CONFLICT` |
| O receptor admitiu, identificou duplicidade, recusou antes de efeito ou encerrou | `RECONCILED` após read-back definitivo vinculado à intenção |
| Read-back ausente, adulterado ou em conflito com o definitivo | `HOLD`; o original fica preservado |

A exclusão local cobre a consulta da intenção e sua criação indivisível.
A primeira observação de uma entrega habilitada consome a oportunidade
local, inclusive se terminar em HOLD. Uma releitura completa cabe dentro
dessa observação e dos mesmos limites. Uma entrega repetida não ganha uma
nova observação. Uma admissão nativa conhecida permanece registrada no
diário mesmo se uma consulta posterior deixar de listá-la.

`Ledger.reconcile(nominal_at, now, read_back)` registra uma única conclusão
por intenção. Ela vincula o SHA-256 da intenção, o SHA da base, o run e a
tentativa inicial, o estado e o hash da evidência. Uma releitura com o
mesmo conteúdo conserva o primeiro recibo. Uma resposta desconhecida,
um resultado sem prova ou mesmo uma recusa definitiva não liberam uma
segunda emissão. A reconciliação por leitura pode terminar depois da
janela e com o fallback desligado.

O diário é exclusivamente local ao objeto `Ledger`. A integração futura
precisa demonstrar intenção persistente create-once, leitura completa e
coordenação no grupo protegido `factory-v2-cycle-schedule`, com
`cancel-in-progress: false`, e a mesma admissão por slot para as duas
origens. O emissor não decide se o slot foi efetivamente admitido.
`INTENT_RECORDED` é um resultado de teste do modelo, sem autoridade de
escrita nem prova de exclusão entre processos ou serviços. A Etapa II
terá de substituir a segunda oportunidade nativa se a externa for
ativada, sem criar uma terceira, e usar a seleção legítima do avaliador
protegido. O evento externo preserva sua origem real e não satisfaz
critérios que pedem um `event=schedule` nativo.

## Limites e observabilidade

- 12 slots lógicos por dia. Uma observação externa por slot, com até uma
  releitura dentro dessa observação. O máximo futuro é de um POST do
  emissor por slot, limitado a 360 oportunidades em 30 dias ou 372 em
  31 dias. O modelo emite zero POSTs. Os limites nativos de uma unidade
  ativa e 12 ciclos em 24 h permanecem os da D58/D60.
- A observação aceita até 400 leituras e precisa terminar antes de 600 s.
  Os contadores incluem a releitura. O tempo transcorrido desde a
  observação também conta para a decisão. Orçamento financeiro ausente
  ou esgotado mantém HOLD. A fotografia usa o veredito do budget
  protegido, sem configurar valor monetário ou orçamento novo nesta
  etapa.
- O recibo JSON tem `schema_version=1`, `kind=cycle-schedule-fallback`,
  `mode=OFFLINE`, destino, slot, horário nominal, chegada, atraso, SHA,
  correlação, estado e código. Quando disponíveis, inclui hash da
  observação, estado da leitura, estado do cron e do escritor, orçamento,
  motivo do emissor, contadores, hash da intenção e resultado de
  read-back. Horários do recibo usam UTC com sufixo `Z`. O hash da intenção
  usa JSON compacto de campos ordenados codificado em UTF-8.
- A leitura distingue emissor sem heartbeat, heartbeat sem emissão,
  emissão observada e emissor indeterminado. Registra separadamente
  cron ausente, recusa anterior à admissão, falha depois de admitir,
  admissão pendente e catálogo sem ação. Informação incompleta fica
  indeterminada. O recibo não contém credenciais ou dados da sessão.

## Provas locais

Na raiz, com Python 3.12 e 3.15:

```sh
PYTHONPATH="$PWD/src" python -B -m unittest discover -s build_tests -t build_tests -p test_cycle_schedule_fallback.py
```

Os casos exercitam a equivalência dos 12 slots com o cron nativo,
virada do dia, tempo nominal malformado, entrega tardia, origem e SHA
divergentes, orçamento e deadline, leituras incompletas, escritor
concorrente, cron anterior ou posterior à intenção, reentregas
concorrentes, resposta perdida, recusa do receptor, read-back tardio e
tentativa de substituir a conclusão. A prova de exclusão no destino e do
transporte real pertence à Etapa II.
