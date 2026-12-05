# Resumo diário do self-healing e os avisos ao Owner (#220, item f da #214)

Este documento descreve o resumo diário da D21 em DEV: a regra da contagem dos 30 dias, onde o estado da contagem
vive, de onde o resumo lê, o workflow que o publica e o que ainda não está ligado. Decisões que o definem: D21 (#214,
"sem correção em lugar nenhum, a Factory mantém o stable, registra e me avisa se passar de 30 dias"), D21-R1 (#214, a
emenda por severidade, que não muda o aviso dos 30 dias) e D49 (#220: só depois de passar de 30 dias, aviso repetido todo
dia enquanto a condição vale, publicação por um workflow próprio só com `workflow_dispatch` que comenta na #214).

## 1. O que o resumo publica

Um comentário por dia na #214 com: a tabela das unidades (origem, ação, estado, prazo), a contagem dos 30 dias de cada
achado sem correção em lugar nenhum e os avisos ao Owner. O aviso sai somente em três casos, e com nenhum deles o texto
diz "Nenhum aviso":

| Caso | Quando |
| --- | --- |
| `FALHA` | HOLD da avaliação com motivo por unidade, gate reprovado ou cadeia parada no dia (run de `cycle-dev.yml` que terminou em `failure` ou `timed_out` nas últimas 24 h) |
| `LEITURA` | leitura necessária indisponível ou parcial, HOLD global da avaliação ou ausência observada do slot devido |
| `SEM_CORRECAO_ALEM_DE_30_DIAS` | um achado sem correção em lugar nenhum com **mais** de 30 dias contados (30 dias exatos não avisam; um segundo depois avisam) |

O resumo também consolida, só como relato, o **consumo** dos ciclos do dia (D60 §8, #238): o alerta de FinOps que o ciclo grava no
registro (seção 4). Ele não é aviso: a regra de quando o Owner é avisado é a da D21 e da D49, e nada aqui a amplia.

Os dois módulos: `pipeline/scripts/resumo_diario.py` é puro (dados entram, dados saem; sem arquivo, relógio, rede ou AWS) e
`pipeline/scripts/resumo_diario_publicacao.py` faz as leituras e a publicação.

## 2. A contagem dos 30 dias em estado indeterminado

O defeito do parecer de revisão (P3-1): um dia `INDETERMINADO` da #215 tirava o achado da contagem, e a próxima prova
recomeçava do zero, o que adiava o aviso da D21 por uma falha de leitura. A regra agora:

Cada achado sem correção tem duas marcas: `desde` (instante de detecção do primeiro run que provou `REGISTRAR`, limite
inferior: o achado pode ser mais antigo que o primeiro resumo que o viu) e `confirmado_em` (instante de detecção do último
run que provou). Os dias contados são `confirmado_em - desde`.

| O que a detecção do dia mostra | O que acontece com a contagem |
| --- | --- |
| o achado é `REGISTRAR` | `desde` fica, `confirmado_em` vai para esta detecção |
| o achado é `RELEASE_NOVA` ou `ROTA_ALTERNATIVA` em todas as instâncias | a contagem termina; se o achado voltar, recomeça |
| o achado sumiu e a leitura da unidade é conclusiva | a contagem termina |
| o achado, ou a unidade, é `INDETERMINADO`; ação ou severidade que o módulo não conhece; unidade sem release stable; unidade fora do documento; gatilho desconhecido; `acoes` com parte indeterminada | **a contagem fica retida**: nenhuma marca anda (não zera e não avança), o estado é `INDETERMINADA` com o motivo |
| não há detecção (produtor ausente, artifact expirado, documento recusado) | todas as contagens ficam retidas (`DETECCAO_INDISPONIVEL`), a detecção mais recente conhecida é mantida, a leitura que falhou é um aviso |

Um mesmo achado em várias instâncias (membros e arquiteturas) vale pela instância que prova mais: `REGISTRAR` vence
`INDETERMINADO`, que vence "correção provada". Uma ação de achado que não prova correção (`SAIDA`, `NENHUMA`,
`SEM_RELEASE_STABLE`) não encerra a contagem. Um achado indeterminado que não tinha contagem não abre nenhuma (nada foi
provado). Uma contagem retida que já passou dos 30 dias **continua avisando**: esses dias foram provados antes do buraco.

Quando uma detecção posterior prova `REGISTRAR` de novo, os dias do buraco entram na conta (um achado sem correção nos dois
extremos); o que isso não cobre é uma correção anunciada e retirada dentro do buraco. Mecanismos e testes:
`build_tests/test_resumo_diario.py`, classe `IndeterminateCountTests`; 33 mutantes dessa regra e do marcador morreram.

## 3. Onde o estado da contagem vive, de forma durável

**No comentário publicado na #214.** A primeira linha do corpo é um marcador HTML
`<!-- factory-distroless:resumo-diario:v2 sha256=<64 hex> state=<JSON canônico> -->` com as marcas de cada contagem e os
instantes, sem nada derivado. Comentários de issue não expiram; artifacts do GitHub expiram e **não** são a memória
(o artifact de cada run é só diagnóstico, 90 dias, `.github/artifact-retention.json`).

- **Leitura de volta.** O run lê os comentários da #214 (paginados, do mais novo ao mais antigo) e toma o primeiro
  comentário do bot das Actions (login e tipo conferidos) cujo marcador verifica: SHA-256 igual, JSON estrito e na forma
  canônica exata (uma chave repetida ou outra grafia é recusada mesmo com o hash recalculado) e comentário não editado
  depois de postado (a última atualização até 60 s depois da criação não conta como edição; mais tarde, conta). Marcador inválido mais novo é pulado e vira aviso `ESTADO / MARCADOR_INVALIDO`.
- **Estado perdido nunca é "sem contagens".** Sem nenhum estado válido, o run recusa (saída 4), salvo o despacho com
  `first_run=true`, que só vale quando não existe nenhum marcador na #214, nem quebrado.
- **Concorrência.** Antes de postar, o passo de publicação lê os comentários de novo: se apareceu marcador mais novo desde a
  montagem, não posta (saída 5). Depois de postar, lê o comentário pelo id e compara os bytes (saída 6 se diferirem).
- **Tamanho.** Um corpo com mais de 60.000 bytes (o comentário aceita 65.536 caracteres) é recusado na montagem, antes de qualquer POST.
- **A mesma detecção não é publicada duas vezes** (`DETECCAO_JA_PUBLICADA`, nada é postado).

O que isto não cobre: quem tem permissão de administrar o repositório pode editar um comentário do bot e recalcular o hash;
a defesa é o campo de edição do comentário (rejeitado) e a leitura humana do histórico, não uma assinatura.

## 4. De onde o resumo lê

- **Detecção da #215.** O workflow `self-healing-detection-dev.yml` publica `self-healing-detection-r<run>-a<tentativa>`
  com o membro `deteccao.json`. O resumo toma a tentativa concluída mais recente em `develop` ou o run indicado em
  `detection_run`. Confere o workflow, repositório de origem, SHA, intervalo da tentativa, nome, id, tamanho e digest ZIP
  registrados no GitHub. O token fica na API e o download do ZIP usa seu endereço HTTPS sem token.
- **Disponibilidade.** O corpo confere `run`, `tentativa` e `source_sha` de `disponibilidade` com o GitHub.
  `DISPONIVEL` permite a contagem normal. `PARCIAL` identifica as unidades indeterminadas e retém as respectivas contagens,
  com aviso da lacuna. `INDISPONIVEL` carrega a causa e retém toda a contagem. Idade superior a 24 h, falta de artifact ou
  divergência de metadados são indisponibilidade. Uma falha do run mais recente prevalece sobre o resultado de um run anterior.
  O comentário cita o run, a tentativa e o ZIP se autenticado.
- **Formato da detecção.** Lido o integrado (esquema 1). Valores que a regra não conhece (ação, severidade
  `CRITICAL|HIGH|MEDIUM|LOW`, `regra` e `prazo_72h` do gatilho) viram `INDETERMINADO` e entram em `indeterminacoes` da linha da
  unidade; os campos novos da D21-R1 (fonte, instante verificável, estado da janela) são ignorados até existirem, e quando
  existirem com valor desconhecido o tratamento é o mesmo. Estrutura quebrada (o documento não é objeto, instante inválido) é
  recusada e vira `DETECCAO_RECUSADA`, com a contagem retida.
- **Severidade e regra do gatilho (contrato do `tools/wolfi_monitor/DETECTOR.md`, seção 3).** A `severidade` do achado é a do feed
  e é informativa: **`null` em todo achado de subpacote que veio do secdb da origem**; a política lê `severidade_politica`
  (`CRITICAL|HIGH|MEDIUM|LOW` ou `INDETERMINADA`). `null` é "não informada", não desconhecida: **desconhecido é só um valor não nulo fora do
  vocabulário do seu campo** (`severidade`, `severidade_politica`, `categoria_severidade`: `GRAVE|LEVE|INDETERMINADA`). A ação do achado vem do
  detector como está; o resumo não lê a severidade para decidir a contagem. O gatilho `imediata` (CRITICAL ou HIGH, e receita removida) **não tem
  janela de 72 h**: está vencido desde o início (`ACAO_IMEDIATA_VENCIDA`, célula "imediato desde <início>"; sem início ou com o estado
  indeterminado pelo detector, `ACAO_IMEDIATA_INDETERMINADA`); `72h` segue como era. Tipo errado (`acoes`, `fornecedor`, `receitas`, `regra`,
  `esquema` booleano) é `InvalidInput`. Os testes usam a forma **real** da saída do detector de 25/11 (fixture aparada, valores reais, SHA-256 da
  saída inteira no docstring).
- **Falhas da cadeia.** Os runs de `cycle-dev.yml` com `failure` ou `timed_out` nas últimas 24 h; uma falha por unidade do título
  do run. Listagem que pode não alcançar o início da janela (página cheia toda dentro dela) é `LISTAGEM_INCOMPLETA`, nunca "sem
  falha". Não cobre: gate rodado à mão fora de um ciclo; o estágio dentro do registro do ciclo (só "a cadeia parou" é lido).
- **Avaliação do cron DEV.** O resumo confere o artifact `cycle-schedule-decision-r<run>-a1` e seu membro
  `cycle-schedule-decision.json` de cada evento `schedule` de `cycle-schedule.yml` iniciado nas últimas 24 h. O recibo
  do avaliador informa o slot nominal e o atraso de início. O último slot devido é calculado com os horários e o limite
  de 1.800 s do avaliador. Com lista completa e sem avaliação desse slot, o resumo declara `CRON_AUSENTE`. Uma tentativa
  em andamento fica `AGUARDANDO_DECISAO` e uma leitura incompleta fica `INDISPONIVEL`. A tabela conserva avaliações
  confirmadas de outros slots, inclusive uma chegada atrasada com `HOLD`. `HOLD` indica falha anterior a qualquer
  despacho. O atraso observado por si só fica informativo. A avaliação manual e a repetição humana de um run não
  preenchem um slot de cron.
- **Consumo dos ciclos (D60 §8, #238).** Para os runs de `cycle-dev.yml` concluídos nas últimas 24 h (os 10 mais novos), o resumo lê o
  artifact `cycle-dev-record-r<run>-a<tentativa>` (a tentativa mais recente; só o membro `cycle-record.json`) e, dele, só o campo
  `finops.alert`, na forma que o runner do ciclo grava (esquema 1: `level`, `observed_at`, `basis_origin`; o formato é do PR #282 e do
  guia `docs/engineering/finops-autonomia.md`, 9.3, do Worker D). Sai uma linha por unidade do título do run: nível (50, 75 ou 90 por
  padrão; qualquer inteiro de 1 a 100), data da leitura e a base (`COBRANCA_REAL` ou `ESTIMADO`). Nada em dinheiro, nenhum orçamento,
  nenhuma tarifa. **Tudo o que o registro não diz exatamente vira `SEM_DADO` ("sem dado de consumo") com o motivo, nunca zero e nunca um
  nível**: registro ausente ou expirado, campo `alert` ausente ou nulo (o runner o deixa nulo sem bloco financeiro ou sem leitura do
  consumo), esquema desconhecido, nível, instante ou base fora da forma, unidades do registro diferentes das do título. Um nível `null`
  com o alerta válido é "abaixo do primeiro limiar" (leitura feita). O consumo não é estado (não vai no marcador) e não gera aviso. Uma
  resposta de limite de uso interrompe a leitura dos registros seguintes (`LIMITE_DE_USO`), sem nova requisição e sem repetição. Sem
  permissão, integração externa ou credencial novas: o mesmo `actions: read` que já lê os runs. **Dependência:** enquanto o campo
  `finops.alert` não existir nos registros integrados (o #282 está em corretivo), todas as linhas saem `CAMPO_AUSENTE`.
- **Origem por unidade.** `route_select.classify` chamado por unidade, com os dois membros, contra a declaração opcional
  (`--origins`). Unidade que o seletor recusa aparece como `NAO_INFORMADA` e fica no registro do run; a recusa é bloqueio
  estrutural conhecido (`pipeline/cycle-schedule-structural.json`), não aviso.

## 5. O workflow `resumo-diario.yml`

Só `workflow_dispatch` (D49, P3 a), na `develop`, do `sha` que o run executa. Sem AWS, sem OIDC, sem role, sem segredo e sem
variável do repositório. Permissões: topo `contents: read`; o único job `actions: read` (runs e artifact da detecção),
`contents: read` (checkout) e `issues: write` (o comentário). Um job só, porque dois pediriam uma quarta ação e um artifact
entre jobs para um POST; o token vai só para os dois passos que chamam o GitHub: `build` (só GET) e `publish` (relê, posta, lê
de volta), os dois rodando o script do commit conferido, isolados (`-I -B`). O passo `publish` só roda quando o `build`
diz `publicar=true`. O texto publicado nunca traz conta, ARN, role, bucket, login ou caminho: texto livre é cortado, posto em
code span e trocado por um aviso fixo quando casa o padrão proibido, e o corpo inteiro é recusado se o casar.

| Saída | Significado |
| --- | --- |
| 0 | feito (inclui "nada novo para publicar") |
| 2 | entrada ou guarda recusados (inclui `first_run` com marcador existente) |
| 3 | leitura que não pode ser adivinhada falhou (os comentários) |
| 4 | nenhum estado válido e não é a primeira execução |
| 5 | existe estado mais novo que o lido pela montagem |
| 6 | a leitura de volta difere do corpo postado |

## 6. Cadência do resumo

D49 definiu o dispatch e deixou o agendamento ao #179. O `resumo-diario.yml` continua sem `schedule`: o único workflow com
`schedule` é o `cycle-schedule.yml`, e é ele que despacha o resumo, pelo job `self-healing` (#215; reserva 7415305859,
aprovação 7421230200; seção 3.13 do guia). Cada slot da cadência de 2 h dá no máximo um passo, mesmo com as duas oportunidades
de gatilho (`:17` e `:32`, #179/7429412689): só o run admitido ao slot dá o passo. A detecção vem a partir do slot das 08:17Z
(05:17 em São Paulo), e o resumo num slot seguinte, depois de a detecção do dia concluir, em geral o das 10:17Z.
O resumo despachado assim recebe:

- `sha`: o do run do agendador, que tem de ser a cabeça da `develop` no envio;
- `first_run`: sempre `false`;
- `detection_run`: o id do run da detecção que a intenção do dia nomeou;
- `detection_attempt`: `1`, a tentativa que o elo autenticou, consumida mesmo que exista uma tentativa corrente posterior;
- `detection_digest`: o digest do artifact dessa tentativa (vazio se ela não deixou artifact). Um artifact ausente ou outro recusa
  o build, sem publicar;
- `intent`: o token da intenção, que só entra no título do run.

Com os três inputs do elo vazios, o workflow é o de antes, byte a byte, como prova o contrato. A variável `SELF_HEALING_SCHEDULE_ENABLED` nasce
desligada. O despacho manual (seção 7) continua igual.

## 7. Primeira execução real (da coordenação)

Após a integração, usar o SHA de `develop` e o run de detecção admitido. O estado `INDISPONIVEL` é publicável mesmo
sem captura fresca. Usar `first_run=true` enquanto a #214 estiver sem marcador. Conferir o id e o SHA-256 do corpo
relido, a identidade das capturas e da avaliação, e os avisos. Despachos seguintes seguem com `first_run=false`.

## 8. Limites da prova

- A montagem por GET foi conferida com a API real. A fixture `resumo_diario_receipts_20261202.json` deriva somente os campos
  usados dos ZIPs originais e conserva seus digests para conferência. A prova de publicação usa a releitura do comentário da #214.
- A detecção em si (#215) e o seletor (#216): consumidos, não reimplementados.
- Marcador reescrito por administrador com hash recalculado (seção 3).
- O aviso ao Owner aparece na seção de avisos do comentário na #214. O resultado do workflow registra a montagem e a publicação.
