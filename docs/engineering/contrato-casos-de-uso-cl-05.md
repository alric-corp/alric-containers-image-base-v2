# Contrato dos casos de uso do lifecycle (CL-05A)

| Informação | Valor |
| --- | --- |
| Data | 2026-10-19 |
| Tarefa | CL-05A, contrato de projeto. A implementação é a CL-05B |
| Responsável | Claude (fundação e integração) |
| SHA-base | `5c97091`; interfaces da CL-04 em `872d626` |
| Regras puras | CO-02 do Codex, ainda não integrada: `6edef84` foi bloqueado na revisão, e a correção está em andamento. Os nomes de função citados são os da entrega; a CL-05B usa os do SHA integrado |
| Fontes | ADR-0010, ADR-0011 e anexo A.1–A.5 da V1 em `87e59b4`; `lifecycle.py` da V1 em `87e59b4`; [`contrato-lifecycle-co-02.md`](contrato-lifecycle-co-02.md); [`catalogo-cenarios-falha.md`](catalogo-cenarios-falha.md) |

Este documento propõe um contrato. Nada aqui está implementado, e nenhum cenário é dado como coberto. A ordem de efeitos do §4 é uma proposta a confrontar com o ADR-0011 A.3, não uma afirmação sobre o código.

## 1. Responsabilidade dos casos de uso

Os casos de uso orquestram:
- leem os fatos pelas portas;
- entregam esses fatos às regras;
- executam, na ordem do §4, os efeitos que as regras propõem.

Não decidem elegibilidade, holds, recibos nem escopo, que são das regras (CO-02). Não fazem I/O fora das portas, e o tempo vem só de `Clock`.

| Caso de uso | Faz | Nunca faz |
| --- | --- | --- |
| `PlanPromotion` | lê candidatos, policy, produtores, quarentena, aprovações, estados, stable e histórico de recibos; avalia; seleciona; detecta ambiguidade; produz um plano | escrever; rodar trust e scan, que ficam na execução, sob a trava, para não decidir com resultado velho (LC-18) |
| `ExecutePromotion` | exige exclusão; replaneja sob a trava e recusa plano obsoleto; roda os gates; executa a sequência do §4; devolve um relatório | afirmar atomicidade entre S3 e ECR; tratar `Indeterminate` como resultado; criar operação sobre parte da release |
| `PlanRecovery` | valida motivo, autoridade (agregado v1 ou recibos v2), conteúdo, artefatos e gates; define o escopo | executar recovery (§10, R2); autorizar recovery parcial em HOM |
| `ReconcileOperation` | classifica cada unidade de uma operação; no modo reparo, só completa o que um recibo `PROMOTED` já decidiu | criar ou alterar recibo; liberar hold sem `PROMOTED`; escrever no registry |

## 2. Entradas e saídas propostas

Os tipos de entrada e saída são criados na CL-05B, no módulo dos casos de uso e nunca em `model.py`. As composições abaixo usam só tipos da CL-04.

**`PlanPromotion`**
- **Entrada:**
  - `environment`;
  - `op_id`: `OperationId` com ação `promote` e o run operacional;
  - `requested: ReleaseRef | None`;
  - `resume: bool`, aceito só com `requested` e só em disparo manual. Quem atesta a origem do disparo é o ponto de entrada (LC-41).
- **Saída:**
  - `status`: `EXECUTABLE`, `NOTHING_TO_DO`, `BLOCKED`, `DISABLED` ou `AMBIGUOUS`;
  - `now` e todas as `EligibilityDecision` depois de `select`;
  - quando `EXECUTABLE`, também: a `Release`, a `Operation(op_id, environment, release.ref, release.units)`, as decisões por unidade e as unidades localmente elegíveis, antes dos gates.
- **Erros:**
  - qualquer erro de porta interrompe sem plano (`AccessDenied`, `Indeterminate`, `RecordIntegrityError`; LC-20, LC-28);
  - entrada inválida levanta `ValueError`;
  - com a policy desligada, o plano termina em `DISABLED` sem ler registros (LC-42).

**`ExecutePromotion`**
- **Entrada:** o plano `EXECUTABLE` e a atestação de exclusão do destino (G1) para o mesmo `environment` e `op_id`.
- **Pré-condições, todas verificadas sob a trava:**
  - a atestação existe e é coerente com o plano;
  - o `op_id` não tem holds nem recibos. Se tiver, a execução é recusada e o caso vai para a reconciliação;
  - o replanejamento é idêntico ao plano no vencedor, nas unidades, nas decisões e nos motivos. Se não for, o resultado é `STALE`, sem efeitos.
- **Saída:**
  - por unidade, um destes estados: `PROMOTED` (recibo confirmado e estados finais), `FAILED(fase)`, `BLOCKED(motivos)`, `NOT_STARTED` ou `NEEDS_RECONCILIATION`;
  - os holds deixados;
  - `aggregate_ready`;
  - uma visão para a saúde operacional, que só conta `PROMOTED` confirmado (LC-29).
- **Erros:**
  - antes do primeiro efeito durável, um erro de porta propaga, sem nada a reconciliar;
  - depois desse ponto, o caso de uso primeiro tenta o passo conservador do §5.1 e só então devolve `NEEDS_RECONCILIATION`.

**`PlanRecovery`**
- **Entrada:**
  - `environment`;
  - `release: ReleaseRef` explícita;
  - `reason` não vazio (LC-39);
  - `op_id` com ação `recover`;
  - a versão: `v1` histórica ou `v2`;
  - `source_op: OperationId | None`, obrigatório quando o histórico v2 tem mais de uma operação.
- **Saída:**
  - `VALID` ou `REFUSED`, com os motivos;
  - o alvo: `V1PromotionReceipt` ou um `TerminalReceipt` por unidade;
  - o `GateResult` de cada membro, no destino;
  - o escopo, que é a release inteira;
  - a `Operation(op_id, environment, release, release.units, reason)`.
  - `VALID` não autoriza a execução (R2).
- **Erros:** os mesmos de `PlanPromotion`.

**`ReconcileOperation`**
- **Entrada:**
  - `environment`;
  - `op_id`, ou nada: nesse caso, descobre as operações pelos `Hold.operation` dos 16 artefatos;
  - o modo: `inspect` (padrão, sem escrita) ou `repair`, que exige atestação de exclusão.
- **Saída:**
  - por operação e unidade, uma classe do §5.2 e o reparo permitido;
  - nenhuma conclusão quando uma leitura é `Indeterminate`.

## 3. Interfaces CL-04 reutilizadas

| Caso de uso | Portas | Regras da CO-02 |
| --- | --- | --- |
| `PlanPromotion` | `Clock.now`; `PolicyProvider.promotion`, `accepted_producers`, `quarantined`; `ReleaseRecords.release_ids`, `release`, `approval`; `UnitStates.read`; `ImageRegistry.read_stable`; `TerminalReceipts.history` | `evaluate`, `evaluate_units`, `select` |
| `ExecutePromotion` | as do plano e mais `ArtifactVerifier.verify`; `ImageRegistry.copy_image` (HOM) e `write_stable`; `UnitStates.write`; `TerminalReceipts.read`, `create` e `record` | as do plano e mais `execution_units`, `next_phase`, `holds_for`, `states_after_failure`, `receipt_from_read_back`, `receipt_for_failure`, `states_after_success`, `aggregate_ready` |
| `PlanRecovery` | `Clock.now`; `PolicyProvider.accepted_producers`, `quarantined`; `ReleaseRecords.release`, `v1_promotion`; `TerminalReceipts.history`; `ArtifactVerifier.verify`; `UnitStates.read`; `ImageRegistry.read_stable` | `recovery_target` |
| `ReconcileOperation` | `UnitStates.read` e, no reparo, `write`; `ImageRegistry.read_stable`; `TerminalReceipts.read`, `history` e, no reparo, `record`; `ReleaseRecords.release`; `Clock.now` | `states_after_success`, `states_after_failure`, `aggregate_ready` |

- **Modelos e identidades:** os do §2 do contrato da CO-02, sem acréscimos.
- **Erros de porta:** `AccessDenied`, `RecordConflict`, `RecordIntegrityError`, `Indeterminate` e `CreateOutcome`. `ProducerOrderUndefined` não chega ao caso de uso, porque as regras o convertem em `PRODUCER_ORDER_UNDEFINED`.
- **Lacunas encontradas:** estão no §10 (G1–G6). Nenhuma interface foi alterada.

## 4. Sequência de efeitos

A seção crítica inteira, do replanejamento ao último estado, corre dentro da trava global do destino, DEV ou HOM. Não há paralelismo físico: as unidades seguem a ordem canônica, uma de cada vez. Nenhum lease ou fencing novo é introduzido.

| # | Fase | Efeito e porta | Confirmado quando | Regra |
| --- | --- | --- | --- | --- |
| 0 | — | replanejar sob a trava e comparar com o plano | o plano é idêntico | `evaluate`, `evaluate_units`, `select` |
| 1 | `GATES` | `verify` de todo membro de toda unidade da release; em HOM, na origem DEV | há um `GateResult` por gate e membro, nenhum `Indeterminate` | `execution_units` |
| 1b | `COPY` (só HOM) | `copy_image` de DEV para HOM de toda imagem; depois `verify` no destino | a cópia termina sem erro e os gates do destino passam no mesmo digest | — |
| 2 | `HOLDS` | `UnitStates.write` do hold de cada membro | todas as escritas retornaram | `holds_for` |
| 3 | `REGISTRY_WRITE` | `write_stable` de cada membro | nunca pelo retorno da chamada; só pelo passo 4 | — |
| 4 | `READ_BACK` | `read_stable` de cada membro | o digest é igual ao do candidato em todos os membros | `receipt_from_read_back` |
| 5 | `RECEIPT` | `TerminalReceipts.read`; se o recibo estiver ausente, `create` | `CREATED`, `ALREADY_PRESENT` ou leitura de um recibo idêntico | `receipt_from_read_back(existing=…)`, `receipt_for_failure` |
| 6 | `EVIDENCE` | `record` do evento derivado do recibo | `CREATED` ou `ALREADY_PRESENT` | `DerivedEvidence.agrees_with` |
| 7 | `EVIDENCE` | `UnitStates.write` dos estados finais | todas as escritas retornaram | `states_after_success` |

- **Avanço:** só com confirmação, por `next_phase(confirmed=True)`. Um passo não confirmado fica na mesma fase e nunca é refeito às cegas.
- **Escopo em DEV:** as fases 2 a 7 correm por unidade, e uma unidade termina antes de a próxima começar. A falha de uma unidade não interrompe as seguintes (A2-11).
- **Escopo em HOM, com uma barreira por fase sobre a release inteira:**
  - todos os holds antes da primeira escrita;
  - todos os read-backs antes de qualquer recibo;
  - `PROMOTED` só se todas as unidades confirmarem;
  - estados finais só depois de todos os `PROMOTED` confirmados.
  - Qualquer falha vale para todas as unidades (INV6).
- **Evidência determinística:**
  - o evento terminal deriva do recibo: `kind = receipt.evidence`, as mesmas chaves e `recorded_at = receipt.completed_at`;
  - assim, uma regravação é idêntica e o create-once a aceita (ADR-0011 D-PERSISTENCE);
  - `STARTED` não é emitido na CL-05B, porque o hold com `operation` já marca o início de forma durável (G2).
- **Confronto com o ADR-0011 A.3:**
  - as fases 2 a 6 são a sequência do ADR: hold, ECR, read-back, recibo e evidências;
  - os gates e a cópia antes dos holds e os estados finais no fim seguem a V1 (`promote_hom` e `publish_states` em `87e59b4`);
  - S3 e ECR não formam transação: uma interrupção pode ocorrer entre quaisquer duas fases, e o que fica é o descrito no §5.

## 5. Matriz de falhas e reconciliação

### 5.1 Na execução

A matriz vale para a unidade em DEV e para todas as unidades em HOM. "Holds conservadores" significa gravar `states_after_failure` em todos os membros, com melhor esforço.

| Onde | Falha | O que fica | Recibo | Estado |
| --- | --- | --- | --- | --- |
| antes do passo 1 | erro de porta, atestação ausente, plano obsoleto, `op_id` já usado | nada muda | nenhum | `BLOCKED` ou aborto |
| `GATES` | `Indeterminate` em qualquer `verify` | nada muda | nenhum. A operação inteira aborta, porque não há falha local comprovada | aborto |
| `GATES` | `GateResult` `FAILED` confirmado | nada muda | `FAILED(GATES)` | `FAILED` |
| `COPY` | erro confirmado, ou gate `FAILED` no destino | o stable continua intacto | `FAILED(COPY)` em todas as unidades | `FAILED` |
| `COPY` | `Indeterminate` | o stable continua intacto; uma cópia parcial não causa dano | nenhum | aborto |
| `HOLDS` | um hold falha ou fica indeterminado (A2-05) | parte dos membros pode ficar em hold; o stable continua intacto; nenhuma escrita no registry | `FAILED(HOLDS)`, com melhor esforço | `FAILED` |
| `REGISTRY_WRITE` | erro em qualquer escrita, inclusive depois da primeira (LC-10, A2-06) | o stable pode ter mudado; holds conservadores | `FAILED(REGISTRY_WRITE)` | `FAILED` |
| `READ_BACK` | digest divergente ou ausência confirmada (LC-12) | holds conservadores | `FAILED(READ_BACK)` | `FAILED` |
| `READ_BACK` | `Indeterminate` persistente depois de releituras limitadas (LC-32, LC-35) | holds conservadores; nunca é lido como "sem stable" | `FAILED(READ_BACK)`, com detalhe "indeterminado" | `FAILED` |
| `RECEIPT` | `RecordConflict` | holds mantidos | o recibo existente prevalece; um `FAILED` nunca vira `PROMOTED` (A2-20) | `NEEDS_RECONCILIATION` |
| `RECEIPT` | `Indeterminate` ou `AccessDenied` (A2-08) | holds `WRITE_IN_PROGRESS` mantidos | relê. Se o recibo for idêntico, segue; se a ausência for confirmada, faz um novo `create` idêntico; se não, o resultado é desconhecido | `NEEDS_RECONCILIATION` |
| `EVIDENCE` | `record` falha ou conflita | re-hold do par (LC-34) | `PROMOTED` permanece | `NEEDS_RECONCILIATION` |
| estados finais | escrita parcial | holds conservadores (LC-34) | `PROMOTED` permanece | `NEEDS_RECONCILIATION` |

- **Nenhum `FAILED` depois de `RECEIPT`:** o modelo só aceita fases anteriores ao recibo.
- **`FAILED` é definitivo para (release, unidade, ambiente):** uma nova tentativa só vem por release nova ou por recovery (D-FAILED).
- **Erros de porta:** `Indeterminate` nunca vira sucesso, falha ou ausência sem releitura, e `AccessDenied` nunca é ausência.
- **Retry interno:** é a repetição limitada de um passo dentro da mesma execução, com o mesmo `op_id`, e só regrava conteúdo idêntico. O recibo existente é lido e passado como `existing`.
- **Rerun:** o novo attempt gera um `op_id` novo. Ele encontra `UNIT_HELD` ou o `FAILED` anterior e não reabre nada. Só um `resume` explícito ou um recovery seguem a partir daí.

### 5.2 Na reconciliação

| Classe | Fatos | Reparo permitido (`repair`) |
| --- | --- | --- |
| `COMPLETE` | `PROMOTED`, evidência concordante, estados finais e stable igual ao digest | nenhum |
| `PROMOTED_INCOMPLETE` | `PROMOTED`, mas com evidência ausente ou estados ainda em hold | gravar a evidência determinística; gravar `states_after_success` só se o `read_stable` atual confirmar os digests. Em HOM, só quando todas as unidades tiverem `PROMOTED` da mesma operação |
| `FAILED` | `FAILED` confirmado | re-hold conservador se o hold sumiu; o resto é recovery |
| `INCOMPLETE` | holds da operação e ausência de recibo confirmada | nenhum. O stable pode estar parcial. Cabe a uma pessoa decidir entre `resume` com release explícita e recovery |
| `NOT_STARTED` | nenhum hold da operação e nenhum recibo | nenhum |
| `INDETERMINATE` | alguma leitura `Indeterminate` ou `AccessDenied` | nenhum; repetir depois |
| `CONFLICT` | recibos contraditórios no histórico, evidência discordante ou `RecordIntegrityError` | nenhum; parar |
| `V1_HOLD` | hold sem `operation`, gravado pela V1 | nenhum; fora do escopo v2 |

- **O que a reconciliação nunca faz:** criar recibo de outra operação, liberar hold sem o `PROMOTED` da própria operação ou escrever no registry.
- **Limite enquanto não existir a porta G2:**
  - no reparo, `ALREADY_PRESENT` prova que a evidência concordante existe, mas não exclui um evento contraditório de outro tipo;
  - no modo `inspect`, a evidência fica "não verificada";
  - nos dois casos, `COMPLETE` não pode ser afirmado.

## 6. Escopo global × isolamento local

A autorização vale para a release inteira. O isolamento vem depois dela e só para falha local comprovada.

| Condição | DEV | HOM |
| --- | --- | --- |
| `POLICY_DISABLED`, `PRODUCER_NOT_ACCEPTED`, `NOT_REQUESTED`, `OUTSIDE_POLICY_SCOPE`, `APPROVAL_MISSING`; soak (`WAITING`) | release | release |
| erro de porta, registro inválido, `Indeterminate` em gate, ambiguidade de produtores, exclusão ausente, plano obsoleto | release | release |
| `UNIT_HELD`, `WATERMARK_AHEAD`, `PRODUCER_ORDER_UNDEFINED`, `STABLE_DIVERGED` ou `QUARANTINED` numa unidade | unidade (depende de R1) | release |
| `GateResult` `FAILED` confirmado num membro | unidade | release |
| `FAILED` anterior para (release, unidade) | unidade | release |
| falha de efeito nas fases 2 a 7 | unidade | release |

1. A `Operation` de promoção cobre sempre `release.units`, também em DEV. O caso de uso nunca cria operação sobre um subconjunto. O isolamento aparece só no conjunto que `execution_units` propõe executar, que fica contido nas unidades da operação.
2. Uma unidade nunca se divide: os membros passam juntos por cada fase, e a falha de um falha a unidade inteira (LC-10).
3. Uma release com unidade isolada em DEV não tem sucesso agregado: `aggregate_ready(DEV)` é falso. A aprovação HOM exige a release inteira confirmada em DEV, então essa release não chega a HOM.
4. HOM não tem promoção parcial. Uma operação HOM sobre um subconjunto é recusada antes dos gates.
5. Em HOM, o recovery cobre a release inteira:
   - v1, pelo agregado;
   - v2, com `PROMOTED` de todas as unidades na mesma operação.
   O recovery individual v2 pode ser validado (`recovery_target`), mas não é executável sem contrato operacional próprio (R2).

**Esclarecimento ao contrato da CO-02.** Esse contrato não é alterado enquanto o Codex corrige a implementação. Ali, "nenhuma release dividida" (§6.3) significa que a policy e as entradas nunca recortam a release. O isolamento DEV de falha local comprovada, depois da autorização global, é permitido e não divide a release (A2-13; ADR-0011 A.5 F3).

## 7. Ambiguidade entre produtores

1. Os candidatos são listados por produtor aceito, e toda referência é uma `ReleaseRef` qualificada pelo produtor.
2. `select` deixa no máximo um vencedor por ambiente e produtor.
3. Mais de um vencedor no mesmo ambiente, de produtores diferentes, resulta em `AMBIGUOUS`:
   - o plano lista os vencedores e não é executável;
   - não há desempate por primeiro, último, data ou nome de repositório;
   - a ordem da saída de `select` serve só para apresentação.
4. Um `requested` explícito restringe a avaliação a uma release, e as demais ficam `NOT_REQUESTED`. Sobra no máximo um vencedor. Isso é uma escolha humana registrada, não uma ordenação, e continua sujeita aos watermarks.
5. Estado, hold ou watermark de outro produtor nunca são comparados: as regras devolvem `PRODUCER_ORDER_UNDEFINED`. Por isso, a primeira promoção de uma release V2 sobre um stable da V1 fica bloqueada até haver contrato de ordenação (T3, D5), que é tema do cutover.
6. A ambiguidade é global: bloqueia o ambiente inteiro naquela execução.

## 8. Rastreabilidade do KI-02

Cada cenário aparece em um único grupo. "Fakes" significa teste de caso de uso na CL-05B, com portas em memória e falhas injetadas. Nenhum cenário está implementado.

- **PlanPromotion, com fakes:** `LC-01`, `LC-06`, `LC-08`, `LC-20`, `LC-24`, `LC-27`, `LC-28`, `LC-30`, `LC-31`, `LC-41`, `LC-42`, `LC-45`, `LC-46`, `LC-47`, `LC-49`, `G01-02`.
- **ExecutePromotion, com fakes:** `LC-10`, `LC-11`, `LC-12`, `LC-14`, `LC-18`, `LC-29`, `LC-32`, `LC-34`, `LC-35`, `LC-48`, `A2-05`, `A2-06`, `A2-07`, `A2-11`, `A2-13`, `A2-17`.
- **PlanRecovery, com fakes:** `LC-15`, `LC-37`, `LC-38`, `LC-39`, `A2-15`, `A2-16`.
- **ReconcileOperation, com fakes:** `LC-33`, `LC-36`, `A2-08`, `A2-09`, `A2-20`.
- **Só regras, cobertos pela CO-02:** `LC-02`, `LC-04`, `LC-05`, `LC-09`, `LC-13`, `LC-40`, `LC-43`, `A2-12`.
- **Contrato de adaptador S3, ECR ou verificador, numa etapa posterior:** `LC-16`, `LC-21`, `LC-22`, `LC-23`, `LC-25`, `LC-26`, `A2-03`, `A2-04`, `A2-14`.
- **Produção de aprovação, fora dos quatro casos de uso:** `LC-03`, `LC-17`, `LC-19`, `LC-50`.
- **Cutover, lease e runbook (V2-03, OPEN):** `LC-44`, `A2-10`, `A2-18`, `A2-19`, `G01-01`, `G01-03`.
- **Já cobertos pela V2-00 ou pela CL-04:** `LC-07`, `A2-01`, `A2-02`.

| Prioridade da tarefa | Cenários | Caso de uso |
| --- | --- | --- |
| policy fora do escopo | `LC-08`, `LC-47`, `LC-49` | PlanPromotion |
| falha global × local | `A2-13`, `A2-11`, `LC-48` | ExecutePromotion |
| segundo hold não persistido | `A2-05` | ExecutePromotion |
| primeira escrita ECR falha | `A2-06`, `LC-10` | ExecutePromotion |
| read-back divergente | `LC-12`, `LC-32`, `A2-07` | ExecutePromotion |
| persistência do recibo indeterminada | `A2-08` | ReconcileOperation |
| evidência derivada ausente | `LC-34`, `A2-09` | ExecutePromotion, ReconcileOperation |
| retry interno × rerun | `A2-09`, `A2-20` | ReconcileOperation |
| dois terminais contraditórios | `A2-20` | ReconcileOperation |
| recovery v1 e v2 | `A2-15`, `A2-16`, `LC-15`, `LC-37` | PlanRecovery |
| ambiguidade entre produtores | sem ID (N1) | PlanPromotion |
| promoção parcial HOM sem autoridade | `LC-47`, `A2-13`, `A2-17` | PlanPromotion, ExecutePromotion |

Cenários que ainda não têm ID no KI-02 (pedido ao Kiro para catalogar):
- **N1:** dois vencedores de produtores diferentes resultam em `AMBIGUOUS`, sem efeito.
- **N2:** uma execução sem atestação de exclusão é recusada, sem efeito.
- **N3:** um plano obsoleto, cujo vencedor mudou entre o plano e a execução, é recusado, sem efeito.
- **N4:** um `op_id` reutilizado é recusado e encaminhado à reconciliação.

## 9. Critérios de aceite da CL-05B

1. A CL-05B parte do SHA de integração que já tem a CO-02 corrigida e as dependências do §10 marcadas como pré-requisito.
2. Caminhos de escrita:
   - `src/distroless_factory/lifecycle/usecases.py`, ou um pacote com esse nome;
   - `tests/unit/lifecycle/test_usecases*.py` e os fakes em `tests/unit/lifecycle/`.
   - `identity`, `model`, `ports` e `rules` não mudam; qualquer mudança neles é pedido ao responsável.
3. Os casos de uso importam portas, regras, modelos e identidades, sem I/O, ambiente ou relógio direto. `tests/architecture` continua verde e passa a proibir que `rules` importe os casos de uso.
4. Os fakes implementam os `Protocol` (verificado com `isinstance`), injetam cada erro de porta por chamada e mantêm um registro das chamadas.
5. O registro de chamadas prova que:
   - nada é escrito sem atestação;
   - nada é escrito antes dos gates;
   - nenhum `write_stable` vem antes de todos os holds da unidade (DEV) ou da release (HOM);
   - nenhum `PROMOTED` sai sem read-back de todos os membros;
   - nenhum estado final é gravado sem recibo confirmado e evidência concordante;
   - em LC-42, nenhum registro é lido.
6. Os testes provam que:
   - a operação DEV cobre a release inteira;
   - HOM é tudo ou nada;
   - ambiguidade, plano obsoleto e `op_id` reutilizado não produzem efeito;
   - `Indeterminate` nunca vira ausência;
   - o retry interno regrava só bytes idênticos;
   - o rerun não reabre `FAILED`.
7. Cada cenário dos quatro grupos com fakes do §8 tem um teste com o ID no nome. Um teste de rastreabilidade confere os grupos contra `catalog.json`, como faz `test_co02_contract.py`.
8. Os casos de uso não reimplementam regras: elegibilidade, holds, recibos e escopo vêm só das funções da CO-02. Isso é conferido na revisão do integrador.
9. A suíte fica verde em 3.12 e na versão mais nova disponível, com 0 skips e sem dependências novas.

## 10. Dependências não resolvidas

| ID | Pendência | Responsável | O que bloqueia |
| --- | --- | --- | --- |
| CO-02 | Integrar as regras corrigidas. O commit `e1e6027` já está na branch do Codex, mas não foi liberado nem revisado | Codex, depois o integrador | CL-05B |
| R1 | Criar uma regra pura de seleção DEV com isolamento. Hoje, `evaluate` bloqueia a release inteira por um hold ou watermark local, então `select` nunca a escolhe. O isolamento de LC-45 e LC-46 fica inalcançável pelo plano, e o caso de uso não pode montar essa decisão sozinho. Sem R1, a CL-05B continua segura: o bloqueio local de elegibilidade vira bloqueio da release, como na V1, e só as falhas de gate e de efeito ficam isoladas | Codex | isolamento DEV de holds e watermarks |
| R2 | Criar uma regra e um contrato operacional para executar recovery: `execution_units` recusa a ação `recover` | Codex e owner | execução de recovery |
| G1 | Definir o tipo da atestação de exclusão. A trava do Actions não pode ser consultada, e o G01-03 mostra que há escritores fora dela | integrador e owner | ExecutePromotion e reparo |
| G2 | Ler evidência derivada em `TerminalReceipts` | integrador | detectar evidência contraditória; emitir `STARTED` |
| G3 | Persistir o agregado v2: `aggregate_ready` decide, mas nada é gravado | owner, que define quem consome | sinal de release completa |
| G4 | Copiar o registro da release no destino HOM: a V1 grava o manifesto no store HOM, e `ReleaseRecords` é só leitura | owner e adaptador S3 | HOM; LC-25, LC-36 |
| G5 | Definir como `ArtifactVerifier.verify` informa imagem ausente: `FAILED` confirmado ou `Indeterminate` | integrador (docstring) | LC-38 |
| G6 | Definir a origem do digest do manifesto para o recovery v1: `recovery_target` o exige, mas nenhuma porta o devolve | integrador | recovery v1 |
| D-FAILED | Decidir se um `FAILED` anterior a `REGISTRY_WRITE` torna a release definitivamente não promovível naquela unidade e ambiente | owner | política de nova tentativa |
| D-BOOT | Tratar o stable existente sem estado gravado, que hoje gera `STABLE_DIVERGED` | owner (cutover V2-03) | primeira promoção |
| T3/D5 | Definir a ordenação entre produtores | owner | cutover |
| A.4 | Definir lease e fencing | owner | paralelismo |
| APR | Produzir `Approval` para DEV e HOM; a de HOM exige `aggregate_ready(DEV)` | a definir | candidatos reais |
| KI | Catalogar os cenários N1–N4 | Kiro | rastreabilidade |
