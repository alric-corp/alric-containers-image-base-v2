# Aceite da demonstração DEV com isolamento por unidade (KI-06)

| Informação | Valor |
| --- | --- |
| Data | 2026-10-23 |
| Tarefa | KI-06 (quadro V2-00), só offline |
| Base de verificação | `45f6dd3` (CO-03, `S3UnitStates`), na branch `v2-02/kiro-co03-acceptance`. É base de revisão e de testes, não integração nem aceite da CO-03 na branch do integrador |
| Meta | [`roadmap-v2.md`](roadmap-v2.md) §5, M2-02: "uma release com múltiplas unidades em que uma falha local do Python não impede a promoção elegível do Go 1.26 em DEV, com todos os gates exigidos, recibos, evidências e recuperação de falhas tratados corretamente" |
| Contratos | [CL-05A](contrato-casos-de-uso-cl-05.md) §4 e §5; [G2](contrato-evidencias-g2.md) §4, §5.1, §5.2 e §8.1; [CL-07](contrato-adapters-s3-cl-07.md) §A |
| Testes | [`tests/contracts/test_dev_isolation_acceptance.py`](../../tests/contracts/test_dev_isolation_acceptance.py) |
| Estado | Matriz offline verde sobre os dois adapters S3 e o modelo KI-04. **Não** é a demonstração pelo CLI (M2-01 não existe) nem conformidade AWS (M3) |

Este documento fixa o que a demonstração DEV precisa mostrar e onde isso já está provado. Não cria contrato: cada resultado esperado vem das seções citadas, e uma divergência entre este texto e elas se resolve a favor delas.

## 1. Contexto: V1 aposentada e KI-05 suspenso

O owner concluiu a destruição da V1 em DEV e HOM em 2026-10-23: repositórios ECR, imagens, buckets e históricos. Por isso a coleta AWS do KI-05 está suspensa, e a reformulação dele e do caminho AWS pertence ao owner e ao integrador. Nada aqui depende de dados da V1, nenhuma fixture apresentada como captura real foi criada, e a CL-07 §B (`ReleaseRecords`) continua fora. A demonstração offline usa releases sintéticas dos fakes.

## 2. Pré-condições e entradas

**Arranjo comum** (`arrange` no módulo de testes):
- ambiente DEV; política habilitada para as unidades `go1-26`, `python3-13` e `python3-14`, com o soak mínimo de DEV;
- `r99-a1` corrente nos três (estado, watermark e stable), `r100-a1` publicada e aprovada em DEV há 7 horas, produtor `factory/v1` dos fakes;
- contexto do executor válido: `op-promote-r200-a1`, DEV, gates globais aprovados; o reparo usa o contexto `op-promote-r900-a1`;
- portas: `UnitStates` = `S3UnitStates` e `TerminalReceipts` = `S3TerminalReceipts`, os dois sobre **o mesmo** `FakeBucket(page_size=1)`, pela ponte revisada (`ModelTransport`); registry, verificador, relógio, políticas e registros de release são os fakes da aplicação. O estado anterior (`r99`) é gravado pela própria porta S3 antes do cenário.

**Por que três unidades.** A ordem canônica é `go1-26` (2), `python3-13` (7), `python3-14` (8). O Go sempre roda antes do Python: o sucesso dele vem antes da falha e não mostra que a tentativa continuou. A injeção cai em `python3-13`, e `python3-14` é a **testemunha**: só ela distingue a falha local, que isola a unidade e deixa a tentativa seguir, do erro de porta, que encerra a tentativa (CL-05A §5.1). Com a release `(GO, PY)` de `usecase_fakes`, as duas situações deixariam o Go promovido e o Python não promovido.

**Entradas:** `plan_promotion(ports, DEV, op)`; `execute_promotion(ports, plan, context)`; `reconcile_operation(ports, DEV, op_id=..., mode=INSPECT | REPAIR, context=...)`.

**Método.** Cada cenário roda duas vezes, com os fakes da aplicação (o oráculo já aceito da CL-05B e do G2) e com os adapters S3, e exige:
- as mesmas chamadas de porta, com os mesmos argumentos e na mesma ordem;
- o mesmo relatório; quando há erro de porta, o texto do erro só precisa existir, porque a redação do adapter difere da do fake;
- os mesmos registros lidos pelas portas: os 18 estados DEV, os recibos, as evidências e o stable;
- na reconciliação, as mesmas classes, vereditos, `repaired` e `unconfirmed`.

Os efeitos de armazenamento são observados só por operações públicas do modelo: as chamadas da ponte, registradas em ordem junto com as demais chamadas de porta, e a listagem pública de versões por chave. Nenhum teste lê `FakeBucket.versions` nem ordena pelo texto do `versionId`.

## 3. Resultado esperado em sucesso (D-01)

- Relatório: `CONCLUDED`, sem causa, as três unidades `PROMOTED`, `aggregate_ready` verdadeiro.
- Por unidade, na ordem do CL-05A §4: o hold `WRITE_IN_PROGRESS` de cada membro, antes da primeira escrita no registry; `write_stable` de cada membro; o read-back de cada membro antes do recibo; o recibo (`create`), o evento (`record`) e só então os estados finais. Uma unidade termina antes de a próxima começar.
- Cada chave `v2/DEV/state/<artefato>.json` tem três versões: `r99`, o hold e o estado final.
- Contagens da execução (seção 6): 12 escritas de estado, 3 `create` e 3 `record` no adapter; os mesmos números de `put` e `put_if_absent` no transporte; 12, 3 e 3 versões aceitas.
- `INSPECT`: `COMPLETE` com veredito `CONSISTENT` nas três, sem escrita; `REPAIR`: nenhuma escrita.
- Os fakes de estados, recibos e eventos do mundo S3 ficam intocados: todo efeito dessas portas está no bucket.

## 4. Matriz de injeções

"Local" é a falha local comprovada do CL-05A §5.1: um `GateResult` `FAILED` confirmado ou um read-back confirmado divergente. "Porta" é um `PortError` que encerra a tentativa. Salvo indicação, a injeção cai em `python3-13`, e o Go termina `PROMOTED` com recibo, evento e estados finais.

| # | Injeção | Tipo | Tentativa | `python3-13` | Testemunha `python3-14` | Holds e registros | Reconciliação | Cenários | Já coberto (fakes; CO-03) | Teste KI-06 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| D-01 | nenhuma | — | `CONCLUDED` | `PROMOTED` | `PROMOTED` | 3 recibos e 3 eventos; estados finais | `COMPLETE`×3; `REPAIR` sem escrita | LC-11, A2-11, A2-17 | `test_lc_11_…`, `test_a2_11_…`, `test_a2_17_…`; CO-03 com `(GO, PY)` | `test_success_promotes_every_unit_in_the_effect_order_of_cl05a_4` |
| D-02 | `TRUST` reprovado | local | `CONCLUDED` | `REFUSED` em `GATES`, motivo `TRUST python3-13: …`, nenhum efeito | `PROMOTED` | nada gravado para `python3-13` | `NOT_STARTED`, `ABSENT` | LC-18, LC-29, A2-11, A2-13 | `test_lc_18_…`, `test_a2_13_…`; CO-03 com `TRUST` em `python3-14` | `test_lc_18_a2_11_python_gate_failure_is_local_and_the_attempt_continues` |
| D-03 | `SCAN` reprovado | local | `CONCLUDED` | `REFUSED` em `GATES`, motivo `SCAN python3-13: …` | `PROMOTED` | idem | idem | LC-29, A2-11 | `test_lc_29_…`, `test_a2_11_…` | idem |
| D-04 | gate global reprovado | local, da release | `CONCLUDED` | `REFUSED` (as três), `Global gates failed (A2-13).` | `REFUSED` | nenhuma escrita no bucket nem no registry | — | A2-13 | `test_a2_13_…` | `test_a2_13_global_gate_failure_refuses_every_unit_without_a_write` |
| D-05 | `write_stable` sem efeito: retorna, e o stable fica em `r99` | local | `CONCLUDED` | `FAILED(READ_BACK)` com recibo `FAILED`; hold conservador `INCOMPLETE_OPERATION`; sem evento (G2 §4.1) | `PROMOTED` | estados: hold e hold conservador | `FAILED`, `ABSENT`; `REPAIR` sem escrita | LC-12, A2-07, LC-48 | `test_lc_12_…`, `test_a2_17_…`; CO-03 em `python3-14` | `test_lc_12_python_stable_write_without_effect_fails_locally_and_the_attempt_continues` |
| D-06 | `read_stable` indeterminado nas 3 tentativas | porta | `ENDED(PORT_ERROR)` | `UNRESOLVED(READ_BACK)`, sem recibo, `stable:python3-13` e `stable:python3-13-dev` desconhecidos, hold `WRITE_IN_PROGRESS` nos dois membros | `NOT_STARTED`, nada escrito | 3 releituras, nenhuma reescrita | `INCOMPLETE`, `ABSENT`; `REPAIR` sem escrita | LC-32, LC-35, A2-07 | `test_lc_32_…`, `test_lc_35_…`; CO-03 em `python3-14`, sem conferir a tentativa | `test_lc_32_lc_35_indeterminate_python_read_back_ends_the_attempt` |
| D-07 | `create` perde a resposta **antes** do efeito | porta | `ENDED(PORT_ERROR)` | `PROMOTED` em `EVIDENCE`: releitura vazia, segundo `create` do mesmo objeto; holds `WRITE_IN_PROGRESS` mantidos; sem evento | `NOT_STARTED` | 1 versão de recibo | `INSPECT`: `PROMOTED_INCOMPLETE`, `ABSENT`; 1º `REPAIR`: só o evento (G2.2A), holds byte a byte iguais; 2º: estados finais (G2.2B), `COMPLETE`; 3º: nada | A2-08, A2-09 | `test_a2_08_…`, `test_a2_09_…` (fakes) | `test_a2_08_a2_09_lost_create_response_is_reread_and_created_at_most_once_more` |
| D-08 | `create` perde a resposta **depois** do efeito | porta | `ENDED(PORT_ERROR)` | `PROMOTED` em `EVIDENCE`: a releitura acha o recibo idêntico; nenhum segundo `create` | `NOT_STARTED` | 1 versão de recibo | como D-07 | A2-08 | `test_a2_08_…` | idem |
| D-09 | `record` perde a resposta antes do efeito | porta | `ENDED(PORT_ERROR)` | `UNRESOLVED(EVIDENCE)`, recibo `PROMOTED`, `event` desconhecido; re-hold do par `INCOMPLETE_OPERATION` (LC-34); `record` nunca repetido | `NOT_STARTED` | sem versão de evento | como D-07 | LC-34 | `test_lc_34_…`; CO-03 no Go | `test_lc_34_lost_event_response_holds_python_again_and_record_is_never_repeated` |
| D-10 | `record` perde a resposta depois do efeito | porta | `ENDED(PORT_ERROR)` | como D-09 | `NOT_STARTED` | 1 versão de evento | `INSPECT`: `PROMOTED_INCOMPLETE`, `CONSISTENT`; 1º `REPAIR`: estados finais, `COMPLETE`; 2º: nada | LC-34 | idem | idem |
| D-11 | 403 no `PutObject` do hold de `python3-13` | porta | `ENDED(PORT_ERROR)` | `UNRESOLVED(HOLDS)`, `hold:python3-13` desconhecido, `write_accepted=False` no motivo | `NOT_STARTED` | só a versão `r99`; nenhum `write_stable` | `NOT_STARTED` nos dois modos, sem escrita | A2-05 | `test_a2_05_…` (Indeterminate) | `test_a2_05_denied_hold_write_never_reaches_the_registry` |
| D-12 | 403 no hold de `go1-26-dev` (primeira unidade) | porta | `ENDED(PORT_ERROR)` | `NOT_STARTED`; o Go fica `UNRESOLVED(HOLDS)` com `hold:go1-26` confirmado | `NOT_STARTED` | nenhuma escrita no registry em toda a release | Go `INCOMPLETE`, sem escrita | A2-05 | idem | idem |
| D-13 | `PutObject` do estado final aceito; o `GetObject` de confirmação responde 403 | porta | `ENDED(PORT_ERROR)` | `UNRESOLVED(EVIDENCE)`, recibo e evento gravados, `state:python3-13` desconhecido, `write_accepted=True` no motivo; hold conservador gravado depois do final aceito | `NOT_STARTED` | estados: hold, final, hold conservador (`python3-13-dev`: hold e hold conservador) | `INSPECT`: `PROMOTED_INCOMPLETE`, `CONSISTENT`; 1º `REPAIR`: um `PUT` por membro, `COMPLETE`; 2º: nada | LC-34 | `test_lc_34_…` (403 antes do efeito, fakes) | `test_lc_34_denied_confirmation_of_an_accepted_state_write_is_indeterminate` |
| D-14 | duas operações: A perde o evento do Go; B, um rerun com `op_id` novo, encontra o Go em `UNIT_HELD`, promove o Python e tem o estado final negado | porta, nas duas execuções | `ENDED` nas duas | — (release `(GO, PY)`) | — | A: recibo do Go, holds conservadores; B: recibo e evento do Python, hold conservador | um `REPAIR` sem `op_id` grava só o evento de A e os estados de B; o Go fica `PROMOTED_INCOMPLETE` com `repaired=('event',)`; o seguinte finaliza o Go; o terceiro não escreve | G2 §5.2, critério 4; rerun do CL-05A §5.2 | `test_a_unit_whose_event_this_call_writes_keeps_its_holds`, `test_units_of_one_call_take_their_own_paths_without_a_batch_barrier` (fakes) | `test_g2_2a_and_g2_2b_repair_two_operations_in_one_invocation_without_finalizing_the_event_unit` |

## 5. Falha local e erro de porta

- **Local (D-02 a D-05):** a tentativa termina `CONCLUDED`, sem causa, e a testemunha é promovida depois da falha. `aggregate_ready` fica falso.
- **Porta (D-06 a D-13):** a tentativa termina `ENDED(PORT_ERROR)`; a testemunha fica `NOT_STARTED`, sem nenhuma escrita no bucket nem no registry. A unidade em curso ainda firma o que puder (read-back, recibo, re-hold conservador), e o desconhecido fica no relatório e nos holds, nunca num terceiro estado terminal.
- O Go promovido em D-06 a D-13 é efeito da ordem canônica, não prova de continuidade. Os testes não exigem continuidade depois de nenhum `PortError`.

## 6. Contagens: adapter, transporte e efeitos aceitos

Contadas só na chamada de `execute_promotion` e só para a unidade indicada. "Adapter" é o número de chamadas `UnitStates.write`, `TerminalReceipts.create` e `TerminalReceipts.record`; "transporte", as operações `put` (estados) e `put_if_absent` (recibos, eventos) que chegaram à ponte; "aceitos", as versões novas na listagem pública.

| # | Unidade | Adapter (write, create, record) | Transporte (put, put_if_absent recibo, put_if_absent evento) | Aceitos (estado, recibo, evento) |
| --- | --- | --- | --- | --- |
| D-01 | as três | 12, 3, 3 | 12, 3, 3 | 12, 3, 3 |
| D-02, D-03 | `python3-13` | 0, 0, 0 | 0, 0, 0 | 0, 0, 0 |
| D-05 | `python3-13` | 4, 1, 0 | 4, 1, 0 | 4, 1, 0 |
| D-06 | `python3-13` | 2, 0, 0 | 2, 0, 0 | 2, 0, 0 |
| D-07 | `python3-13` | 2, **2**, 0 | 2, **2**, 0 | 2, **1**, 0 |
| D-08 | `python3-13` | 2, 1, 0 | 2, 1, 0 | 2, 1, 0 |
| D-09 | `python3-13` | 4, 1, **1** | 4, 1, 1 | 4, 1, **0** |
| D-10 | `python3-13` | 4, 1, 1 | 4, 1, 1 | 4, 1, 1 |
| D-13 | `python3-13` | 5, 1, 1 | 5, 1, 1 | 5, 1, 1 |

- **Três níveis de tentativa (G2 §8.1, item 6):** uma requisição por chamada do transporte; no máximo uma escrita condicional por `create`; no máximo duas chamadas a `create` pelo caso de uso, a segunda só depois de ausência confirmada (A2-09). Em D-07, a chave do recibo recebe 6 enumerações, 2 `put_if_absent` e 1 leitura por `versionId`; em D-08, 4, 1 e 1. O `TerminalReceipts.read` do Python ocorre 3 vezes em DEV (admissão do `op_id`, antes do `create`, releitura) e 1 em HOM (admissão).
- **`record` não herda o A2-09:** em D-09 e D-10, uma chamada e um `put_if_absent`, com ou sem efeito.
- **Uma chamada aceita não é um efeito confirmado:** em D-13, a terceira escrita de estado foi aceita e não confirmada; o relatório a deixa em `unknown`, e o hold conservador vem depois.

## 7. Separação entre G2.2A e G2.2B

- Na invocação em que o G2.2A grava o evento, a mesma unidade nunca recebe estado final: em D-07 e D-09, a listagem de cada chave de estado e o corpo corrente ficam iguais byte a byte, e a única escrita é o `put_if_absent` do evento.
- Só a invocação seguinte, que lê o evento `CONSISTENT` na entrada, grava os estados finais, um `PUT` por membro em hold; a próxima não escreve nada.
- Unidades de operações diferentes seguem caminhos diferentes na mesma invocação, sem barreira de lote (D-14).
- `INSPECT` nunca escreve: em todos os cenários, nenhuma operação de escrita chega à ponte, e a listagem completa do bucket é a mesma antes e depois.

## 8. Execução

```sh
.venv/bin/python -m unittest tests.contracts.test_dev_isolation_acceptance -v
```

O módulo importa só módulos que existem na base (`adapters.s3_states`, `adapters.s3_receipts`, a ponte e o modelo KI-04): nenhum skip por ausência.

## 9. Fora desta entrega e lacunas para o M3

O verde desta matriz prova os casos de uso sobre o modelo de referência. Não prova:

| Lacuna | O que só o real cobre | Onde |
| --- | --- | --- |
| Registry | `write_stable` e `read_stable` no ECR: índice, referrers, tag mutável, escrita sem efeito e read-back ambíguo reais | M1-06, KI-07 |
| Verificador | cosign, atestações SPDX e provenance, Trivy, quarentena e o atraso do scan (LC-18) com ferramentas pinadas | M1-07 |
| S3 hospedado | PUT condicional sobre marcador, 409 real, paginação real de `ListObjectVersions`, 403 sem `s3:ListBucketVersions`, resposta perdida e throttling reais, leitura corrente logo depois de um `PutObject` sem condição | M3-05 |
| Infraestrutura | versionamento `Enabled`, política D8h (Deny de exclusão em `v2/*`; Deny de `PutObject` sem `If-None-Match` em recibos e evidências, nunca em `v2/*/state/*`), IAM por prefixo (D8i), KMS | M3-02, M3-03 |
| Transporte real | tradução de erros, timeouts e tentativas declaradas (D8j) | M1-08 |
| Exclusão de escritores | a trava do destino (G1), lease e fencing: nenhum fake os demonstra | M2-08 |
| Executor e CLI | `plan`, `promote` e `reconcile` pelo CLI; hoje o CLI só tem `units` | M2-01, M2-02 |
| Composição | `PolicyProvider` por arquivos, `Clock` do sistema e `compose(config)` | M1-04, M1-05, M1-09 |
| Registros de release | `ReleaseRecords` real; com a V1 aposentada, a fonte das releases da demonstração AWS precisa ser redefinida | KI-05 reformulado, CL-07 §B |
