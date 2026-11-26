# Contrato dos casos de uso do lifecycle (CL-05A)

| Informação | Valor |
| --- | --- |
| Data | 2026-10-19, consolidado depois da revisão cruzada; estado atualizado depois da integração da CO-02 e do suplemento N1–N4 |
| Tarefa | CL-05A, contrato de projeto. A implementação é a CL-05B, autorizada pelo owner em 2026-10-19 só para o primeiro incremento (§9); o I1 foi aprovado tecnicamente no escopo local simulado em `aba2095`. Em 2026-10-20 o owner autorizou o G2.1, a leitura de evidência na reconciliação DEV ([contrato G2](contrato-evidencias-g2.md)) |
| Responsável | fundação: Claude (histórico); integração: Kiro Crew (acordo §13, owner 2026-10-24) |
| Base | `c32ec9e`; interfaces da CL-04 congeladas em `872d626`; versão anterior deste documento em `fda8d76` |
| Regras puras | CO-02 integrada: entrega `4269409`, merge `ac55cc4`, com B e R1 corrigidos (§2). Os nomes de função citados são os do `4269409`; `next_phase`, `holds_for` e `states_after_failure` recebem `release` só por nome ([`contrato-lifecycle-co-02.md`](contrato-lifecycle-co-02.md) §9) |
| Fontes | ADR-0010, ADR-0011 e anexo A.1–A.5 da V1 em `87e59b4`; `lifecycle.py` da V1 em `87e59b4`; [`contrato-lifecycle-co-02.md`](contrato-lifecycle-co-02.md); [`catalogo-cenarios-falha.md`](catalogo-cenarios-falha.md); [`cenarios-adicionais-cl-05b.md`](cenarios-adicionais-cl-05b.md) (N1–N4, `0d33729`); revisão cruzada do Codex e do Kiro, tratada como proposta |
| Estado | **PARCIAL.** O primeiro incremento (§9) tem escopo próprio e usa só contratos estabelecidos e baselines. O contrato completo ainda depende das decisões do §7, das mudanças de interface do §6 e das capacidades adiadas do §8. Código verde em ambiente local não comprova a operação hospedada |

Só o primeiro incremento (§9) está implementado, na CL-05B, sobre portas em memória; nenhum outro cenário é dado como coberto. Cada regra leva uma marca:
- **[E]** contrato estabelecido, com a fonte;
- **[C]** esclarecimento compatível: define o comportamento dos casos de uso sem mudar interface nem regra;
- **[P]** alteração comportamental proposta, que exige decisão;
- **[A]** capacidade adiada;
- **[I1]** limite do primeiro incremento da CL-05B.

## 1. Contratos estabelecidos

| Contrato [E] | Fonte |
| --- | --- |
| Os casos de uso só orquestram: leem pelas portas, entregam os fatos às regras e executam os efeitos propostos. Elegibilidade, holds, recibos e escopo são das regras | CO-02 §4–5 |
| Uma chamada de porta termina de quatro formas: resultado confirmado (`None` é ausência confirmada); `AccessDenied`, que nunca é ausência; `RecordConflict` ou `RecordIntegrityError`, que param tudo; `Indeterminate`, que é desconhecido | CL-04, `ports.py` |
| A policy autoriza a release inteira. Uma unidade fora dela bloqueia todas, e uma falha global também | owner; LC-08, LC-47, A2-13 |
| Depois da autorização global, uma falha local comprovada em DEV bloqueia só aquela unidade, e a release fica sem sucesso agregado. O isolamento não autoriza operação DEV sobre um subconjunto escolhido pelo chamador | owner; ADR-0011 A.5 F3 e INV2 |
| HOM é global: nenhuma promoção parcial | ADR-0011 INV6 |
| Trava global por destino, em DEV e em HOM. Sem paralelismo físico e sem lease ou fencing novo | ADR-0011 D-LEASE; A.4 OPEN |
| Gates antes de qualquer escrita. Depois: hold → escrita ECR → read-back → recibo create-once → evidência derivada. S3 e ECR não formam transação, e o `put-image` não tem CAS | ADR-0011 INV3, A.3, A.4 |
| `op_id` = ação + run operacional + attempt. Rerun e recovery geram `op_id` novo; o retry interno usa o mesmo `op_id` e só regrava conteúdo idêntico | D-IDENTITY, D-PERSISTENCE |
| Um recibo terminal create-once por (ambiente, unidade, operação), `PROMOTED` ou `FAILED`. Um `FAILED` nunca é reaberto. A evidência derivada nunca decide | D-TERMINAL |
| O agregado v1 é autoritativo para o recovery v1. O agregado v2 é tudo ou nada | D-TERMINAL |
| Watermark monotônico. Nenhuma ordem entre produtores: estado de outro produtor produz `PRODUCER_ORDER_UNDEFINED` | INV5; CO-02 §3; T3 |
| Mais de um vencedor de produtores diferentes é ambiguidade explícita: nenhuma promoção e nenhum desempate | owner |
| O recovery individual v2 exige contrato operacional próprio. `recovery_target` só valida | owner; `4269409` |
| Stable existente sem estado confiável produz `STABLE_DIVERGED`. Nenhum bootstrap ou adoção silenciosa | owner (D-BOOT); `evaluate` |

## 2. Coerência com a CO-02

| Contrato | Na CO-02 integrada (`4269409`) | Correção | Na CL-05B |
| --- | --- | --- | --- |
| Escopo completo da operação de promoção | atendido: toda API que recebe a operação recusa `PROMOTE` sobre parte da release, em DEV e em HOM (B, fechado em `4269409`) | — | o caso de uso cria sempre `Operation(op_id, environment, release.ref, release.units)` |
| Autorização global da release | atendida: com policy incompleta, nenhum caminho executa unidade alguma | — | usada como está |
| Isolamento local DEV no conjunto executável | atendido: `execution_units` isola a falha local comprovada dentro da operação completa (A2-13, LC-48) | — | usado como está |
| Seleção capaz de alcançar esse isolamento | atendida: em DEV, `evaluate` mantém a release selecionável quando há unidade elegível e nenhum bloqueio global (R1, fechado em `1883a6f`) | — | consome a regra corrigida; nunca deriva a elegibilidade da release das decisões por unidade |
| HOM global na transição | atendido | — | usado como está |

A classificação abaixo ficou estabelecida [E] com a correção do R1. A última linha é esclarecimento [C] dos casos de uso.

| Condição | DEV | HOM |
| --- | --- | --- |
| `POLICY_DISABLED`, `PRODUCER_NOT_ACCEPTED`, `NOT_REQUESTED`, `OUTSIDE_POLICY_SCOPE`, `APPROVAL_MISSING`; soak (`WAITING`); gate global reprovado; ambiguidade de produtores | release | release |
| `UNIT_HELD`, `WATERMARK_AHEAD`, `QUARANTINED`, `STABLE_DIVERGED` ou `PRODUCER_ORDER_UNDEFINED` numa unidade | unidade | release |
| `GateResult` `FAILED` confirmado num membro; `FAILED` anterior da unidade; falha comprovada nas fases 2 a 7 | unidade | release |
| erro de porta, registro inválido, plano obsoleto, contexto do executor incoerente | tentativa inteira | tentativa inteira |

No contrato da CO-02, "nenhuma release dividida" (§6.3) significa que a policy, as entradas e o chamador nunca recortam a release. O isolamento DEV do conjunto executável não divide a release. G1–G6, D-FAILED, FAILED(HOLDS), FAILED(GATES), D-BOOT e R2 não são bloqueios retroativos da CO-02. Se D-FAILED for aprovada, vira pedido novo de mudança de regra, não defeito.

## 3. Casos de uso

| Caso de uso | Faz | Nunca faz | Incremento |
| --- | --- | --- | --- |
| `PlanPromotion` | lê candidatos, policy, produtores, quarentena, aprovações, estados, stable e histórico de recibos; avalia; seleciona; detecta ambiguidade; produz um plano | escrever; rodar trust e scan, que ficam na execução, sob a trava (LC-18) | I1, DEV e HOM |
| `ExecutePromotion` | confere o contexto do executor; replaneja sob a trava e recusa plano obsoleto; roda os gates; executa a sequência do §4; devolve um relatório | afirmar atomicidade entre S3 e ECR; tratar `Indeterminate` como resultado; criar operação sobre parte da release; persistir agregado | I1 só DEV; HOM [A] |
| `PlanRecovery` | valida motivo, autoridade (agregado v1 ou recibos v2), conteúdo, artefatos e gates; o escopo é a release inteira | executar recovery (R2); autorizar recovery parcial em HOM | [A] |
| `ReconcileOperation` | classifica cada unidade de uma operação; no I1, repara só o hold conservador de um `FAILED` (§5.3, restrição do I1); no G2.1, lê também a evidência derivada e pode classificar `COMPLETE` (§5.3); no G2.2A, o `repair` grava o evento terminal ausente de um `PROMOTED` ([contrato G2](contrato-evidencias-g2.md) §5.1); no G2.2B, finaliza os estados de membros ainda em hold próprio elegível ([contrato G2](contrato-evidencias-g2.md) §5.2) | criar ou alterar recibo; liberar hold fora do G2.2B; gravar evento fora do G2.2A; escrever no registry; declarar concluída uma interrupção cuja autoridade falta | I1, G2.1, G2.2A e G2.2B, DEV |

As entradas e saídas abaixo são tipos do módulo dos casos de uso, criados na CL-05B. Nunca entram em `model.py`, e nenhum novo `TerminalStatus` é criado [C].

**`PlanPromotion`**
- **Entrada:** `environment`; `op_id` com ação `promote`; `requested: ReleaseRef | None`; `resume: bool`, aceito só com `requested` e em disparo manual, que o ponto de entrada atesta (LC-41).
- **Saída:**
  - `status`: `EXECUTABLE`, `NOTHING_TO_DO`, `BLOCKED`, `DISABLED` ou `AMBIGUOUS`;
  - `now` e todas as decisões depois de `select`;
  - quando `EXECUTABLE`, também a `Release`, a `Operation` completa, as decisões por unidade e o histórico de recibos das unidades da release. O histórico é validado no plano, e o lido sob a trava é o que as regras recebem na execução (`execution_units`, `previous_receipts`).
- **Erros:** um erro de porta interrompe sem plano (LC-20, LC-28). O mesmo vale para um histórico de recibos inválido: um registro de outra unidade ou ambiente, ou dois recibos diferentes na mesma chave create-once. Com a policy desligada, termina em `DISABLED` sem ler registros (LC-42).
- **Ambiguidade:**
  - candidatos listados por produtor aceito, sempre como `ReleaseRef`;
  - `select` deixa no máximo um vencedor por produtor; dois ou mais vencedores de produtores diferentes dão `AMBIGUOUS` para o ambiente inteiro, sem desempate, e a ordem da saída de `select` é só apresentação;
  - um `requested` explícito restringe a avaliação a uma release; é escolha humana registrada, não ordenação, e continua sujeita aos watermarks.

**`ExecutePromotion`**
- **Entrada:** o plano `EXECUTABLE` e o contexto do executor (G1): `environment`, `op_id` e o resultado confirmado dos gates globais.
- **Pré-condições, verificadas sob a trava:**
  - o contexto coincide com o plano;
  - o `op_id` não tem holds nem recibos em nenhum ambiente suportado (DEV e HOM), porque o ambiente faz parte da identidade congelada; se tiver, a execução é recusada e o caso vai para a reconciliação. Uma leitura que não conclui encerra a tentativa e nunca vale como ausência. Detectar um vínculo que já existe não é reserva atômica do `op_id` nem prova contra escritores concorrentes (G1);
  - o replanejamento é idêntico ao plano no vencedor, nas unidades, nas decisões e nos motivos; se não for, o resultado é `STALE`, sem efeito.
- **Saída:**
  - `tentativa`: `CONCLUÍDA` ou `ENCERRADA(causa)`;
  - por unidade, um `resultado` (`PROMOTED`, `FAILED(fase)`, `RECUSADA(motivos)`, `NÃO_INICIADA` ou `NÃO_RESOLVIDA`) e o conhecimento dos `efeitos` (nenhum, confirmados ou desconhecidos);
  - os holds deixados;
  - `aggregate_ready`, calculado e não persistido (G3);
  - a visão de saúde, que só conta `PROMOTED` confirmado (LC-29).
- **Gates globais [C]:** `global_gates_passed` resume as verificações da release que não pertencem a uma imagem. Na V1, é a validação do destino (`validate_destination`: conta AWS e repositórios ECR do ambiente). Nenhuma porta da CL-04 a expõe: ela é contrato dos adaptadores do ambiente, e o executor entrega o resultado confirmado. Valor ausente ou não booleano aborta; falso bloqueia a release inteira (A2-13).

**`PlanRecovery` [A]**
- **Entrada:** `environment`; `release` explícita; `reason` não vazio (LC-39); `op_id` com ação `recover`; a versão, v1 histórica ou v2; `source_op`, obrigatório quando o histórico v2 tem mais de uma operação.
- **Saída:** `VALID` ou `REFUSED`, com os motivos; o alvo (`V1PromotionReceipt` ou um `TerminalReceipt` por unidade); o `GateResult` de cada membro no destino; a `Operation` da release inteira. `VALID` não autoriza execução (R2).

**`ReconcileOperation`**
- **Entrada:** `environment`; `op_id`, ou nada, e então as operações são descobertas pelos `Hold.operation` dos 24 artefatos; o modo, `inspect` (padrão) ou `repair`, que exige o mesmo contexto do executor de `ExecutePromotion`.
- **Saída:** por operação e unidade, uma classe do §5.3 e o reparo feito, ou o que falta para concluir.

| Caso de uso | Portas da CL-04 | Regras da CO-02 |
| --- | --- | --- |
| `PlanPromotion` | `Clock.now`; `PolicyProvider.promotion`, `accepted_producers`, `quarantined`; `ReleaseRecords.release_ids`, `release`, `approval`; `UnitStates.read`; `ImageRegistry.read_stable`; `TerminalReceipts.history` | `evaluate`, `evaluate_units`, `select` |
| `ExecutePromotion` DEV | as do plano e mais `ArtifactVerifier.verify`; `ImageRegistry.write_stable`; `UnitStates.write`; `TerminalReceipts.read`, `create`, `record` | as do plano e mais `execution_units`, `next_phase`, `holds_for`, `states_after_failure`, `receipt_from_read_back`, `receipt_for_failure`, `states_after_success`, `aggregate_ready` |
| `ReconcileOperation` | `UnitStates.read` e, no reparo de um `FAILED` e no G2.2B, `write`; `ImageRegistry.read_stable`; `TerminalReceipts.read`, `history` e, no G2.1, `evidence`; `ReleaseRecords.release`; `Clock.now`. No I1 e no G2.1, nunca `record`; no G2.2A, `record` só para o evento terminal ausente de um `PROMOTED` (§5.3) | `states_after_failure` e, só no G2.2B, `states_after_success`, que calcula os estados finais propostos; a autorização para gravá-los é do caso de uso (§5.3) |
| `PlanRecovery` [A] | `Clock.now`; `PolicyProvider.accepted_producers`, `quarantined`; `ReleaseRecords.release`, `v1_promotion`; `TerminalReceipts.history`; `ArtifactVerifier.verify`; `UnitStates.read`; `ImageRegistry.read_stable` | `recovery_target` |

`ProducerOrderUndefined` não chega aos casos de uso: as regras o convertem em `PRODUCER_ORDER_UNDEFINED`. Um `UnitStates.read` que devolve `None` vira `ArtifactState(environment, artifact)` vazio; um erro nunca vira esse vazio [C].

## 4. Sequência de efeitos e admissão

Toda a seção crítica, do replanejamento ao último estado, corre dentro da trava global do destino [E].

| # | Fase | Efeito e porta | Durável | Confirmado quando | Regra |
| --- | --- | --- | --- | --- | --- |
| 0 | — | replanejar e comparar com o plano | não | o plano é idêntico | `evaluate`, `evaluate_units`, `select` |
| 1 | `GATES` | `verify` de todo membro de toda unidade da release (HOM: na origem DEV) | não | um `GateResult` por gate e membro | `execution_units` |
| 1b | `COPY`, HOM [A] | `copy_image` de toda imagem; `verify` no destino; cópia do registro original (G4) | sim, sem autoridade: imagens por digest e registro create-once | cópia sem erro e gates do destino aprovados no mesmo digest | — |
| 2 | `HOLDS` | `UnitStates.write` do hold de cada membro | sim: admite a unidade | todas as escritas retornaram | `holds_for` |
| 3 | `REGISTRY_WRITE` | `write_stable` de cada membro | sim | nunca pelo retorno; só pelo passo 4 | — |
| 4 | `READ_BACK` | `read_stable` de cada membro | não | o digest é o do candidato em todos os membros | `receipt_from_read_back` |
| 5 | `RECEIPT` | `TerminalReceipts.read`; com ausência confirmada, `create` | sim | `CREATED`, `ALREADY_PRESENT` ou leitura de um recibo idêntico | `receipt_from_read_back(existing=…)`, `receipt_for_failure` |
| 6 | `EVIDENCE` | `record` do evento derivado | sim | `CREATED` ou `ALREADY_PRESENT` | `DerivedEvidence.agrees_with` |
| 7 | `EVIDENCE` | `UnitStates.write` dos estados finais | sim | todas as escritas retornaram | `states_after_success` |

- **Admissão [C]:** uma unidade entra na operação com o primeiro hold gravado com `operation = op_id`. Antes disso, nada durável existe para ela: recusa por gate, plano obsoleto ou ambiguidade aparecem só no relatório. Depois disso, ela termina com recibo ou com holds que a reconciliação encontra.
- **Avanço:** só com `next_phase(confirmed=True)`. Um passo não confirmado fica na mesma fase e nunca é refeito às cegas.
- **DEV:** as fases 2 a 7 correm por unidade, na ordem canônica; uma unidade termina antes de a próxima começar. Falha local comprovada não interrompe as seguintes (A2-11); erro de porta encerra a tentativa (§5.1).
- **HOM [A]:** barreira por fase sobre a release inteira. Todos os holds antes da primeira escrita, todos os read-backs antes de qualquer recibo e estados finais só depois de todos os `PROMOTED`. Qualquer falha vale para todas as unidades.
- **Evidência determinística:** `kind = receipt.evidence`, as mesmas chaves do recibo e `recorded_at = receipt.completed_at`. Uma regravação é idêntica, e o create-once a aceita. `STARTED` não é emitido: o hold com `operation` já marca o início de forma durável.
- **Confronto com o ADR-0011 A.3:** as fases 2 a 6 são a sequência do ADR. Os gates e a cópia antes dos holds, e os estados finais no fim, seguem a V1 (`promote_hom` e `publish_states` em `87e59b4`). Uma interrupção pode ocorrer entre quaisquer duas fases, e o que fica é o descrito no §5.

## 5. Falhas, indeterminação e reconciliação

### 5.1 Princípios [C]

- **Conhecimento:** um recibo registra só o que foi confirmado.
  - `PROMOTED` exige read-back igual ao candidato em todos os membros.
  - `FAILED` exige unidade admitida e read-back confirmado mostrando que o stable de algum membro não aponta para o candidato.
  - Sem confirmação, não há recibo. Timeout ou leitura inconclusiva nunca viram resultado confirmado.
- **Tentativa × efeitos:** o fim da tentativa não diz nada sobre os efeitos.
  - `Indeterminate`, `AccessDenied`, `RecordConflict` ou `RecordIntegrityError` encerram a tentativa.
  - A unidade em curso ainda pode passar por read-back e recibo para firmar o conhecimento; nenhuma outra unidade começa.
  - O desconhecido fica no relatório e nos holds, nunca num terceiro `TerminalStatus`.
- **Falha local comprovada (DEV):** é um `GateResult` `FAILED` confirmado ou um read-back confirmado divergente. Só ela isola a unidade e deixa a tentativa seguir; no read-back, só depois de confirmados os holds conservadores da unidade.
- **Releituras limitadas:** dentro da tentativa, servem para ler, nunca para reescrever às cegas.
- **Holds conservadores:** `states_after_failure` em todos os membros, uma tentativa por membro, sem repetição. Uma escrita que falha é erro de porta: fica no relatório, encerra a tentativa, e nenhuma outra unidade começa. O recibo já confirmado permanece, e nenhum outro é criado. Um hold não confirmado pode ou não ter sido gravado, e o relatório não afirma nenhum dos dois. Se a escrita não teve efeito, os holds `WRITE_IN_PROGRESS` da fase 2 continuam bloqueando.

### 5.2 Matriz de execução, baseline do I1

| Onde | Evento | Efeito durável que fica | Recibo | Unidade | Tentativa |
| --- | --- | --- | --- | --- | --- |
| antes do passo 1 | erro de porta, contexto incoerente, plano obsoleto, `op_id` já usado | nenhum | nenhum | todas `NÃO_INICIADA` | encerrada |
| `GATES` | `Indeterminate` ou `AccessDenied` em `verify` | nenhum | nenhum | todas `NÃO_INICIADA` | encerrada |
| `GATES` | `GateResult` `FAILED` confirmado, inclusive imagem ausente (G5) | nenhum | nenhum (P3) | `RECUSADA` | DEV segue; HOM recusa todas |
| `COPY` [A] | erro ou gate do destino reprovado | imagens copiadas por digest, sem autoridade; stable intacto | nenhum (P3) | todas `RECUSADA` | encerrada |
| `HOLDS` | escrita de hold com erro (A2-05) | holds já gravados; nenhuma escrita no registry | nenhum (P2) | `NÃO_RESOLVIDA` | encerrada |
| `REGISTRY_WRITE` | `write_stable` com erro | o stable pode ter mudado; holds mantidos | read-back divergente confirmado: `FAILED(REGISTRY_WRITE)` e holds conservadores (LC-10, A2-06); read-back igual: segue para `RECEIPT`; read-back indeterminado: nenhum | `FAILED`, `PROMOTED` ou `NÃO_RESOLVIDA` | encerrada |
| `READ_BACK` | digest divergente ou ausência confirmada (LC-12) | holds conservadores | `FAILED(READ_BACK)` | `FAILED` | DEV segue se os holds conservadores confirmarem, senão encerrada; HOM encerrada |
| `READ_BACK` | `Indeterminate` depois de releituras limitadas (LC-32, LC-35, A2-07) | holds mantidos; nunca lido como "sem stable" | nenhum | `NÃO_RESOLVIDA`, com read-back falho no relatório | encerrada |
| `RECEIPT` | `create` com `Indeterminate` ou `AccessDenied` (A2-08) | holds mantidos | relê: recibo idêntico, segue; ausência confirmada, novo `create` do mesmo objeto (A2-09); nada confirmado, nenhum conhecido | `NÃO_RESOLVIDA` se não confirmar | encerrada |
| `RECEIPT` | `RecordConflict` | holds mantidos | prevalece o existente; um `FAILED` nunca vira `PROMOTED` (A2-20) | `NÃO_RESOLVIDA` | encerrada |
| `EVIDENCE` | `record` com erro ou conflito | re-hold do par (LC-34) | `PROMOTED` permanece | `NÃO_RESOLVIDA` | encerrada |
| estados finais | escrita parcial | holds conservadores (LC-34) | `PROMOTED` permanece | `NÃO_RESOLVIDA` | encerrada |

- **Sem `FAILED` depois de `RECEIPT`** [E]: o modelo só aceita fases anteriores ao recibo.
- **Operação nova depois de `FAILED`:** vale o baseline da CO-02 integrada, em que `execution_units` exclui a unidade daquela release e daquele ambiente, até a decisão P1.
- **Retry interno:** é a repetição limitada de um passo na mesma execução, com o mesmo `op_id` e o mesmo objeto proposto, inclusive `completed_at`.
- **Rerun:** gera `op_id` novo, encontra `UNIT_HELD` ou o `FAILED` anterior e não reabre nada.

### 5.3 Reconciliação [C]

| Modo | O que faz |
| --- | --- |
| Só inspeciona (`inspect`, padrão) | lê e classifica cada (operação, unidade); não escreve |
| Repara (`repair`), com a restrição do I1 | com `FAILED` confirmado: re-hold conservador dos membros cujo hold sumiu, uma tentativa por membro, com cada falha reportada. Não refaz o hold se o estado avançou para uma release posterior ou de outro produtor. No G2.1, só com veredito de evidência `CONSISTENT` ou `ABSENT` daquela unidade. No G2.2A e no G2.2B, não roda depois de uma parada da invocação ([contrato G2](contrato-evidencias-g2.md) §5.1 e §5.2), e o relatório informa a proteção adiada. Com `PROMOTED`: no I1 e no G2.1, nada é escrito; no G2.2A, só o evento terminal ausente, sob as pré-condições do [contrato G2](contrato-evidencias-g2.md) §5.1, sem liberar hold; no G2.2B, os estados finais dos membros ainda em hold próprio elegível, só com evento `CONSISTENT` lido na entrada e nunca na invocação que gravou o evento da unidade ([contrato G2](contrato-evidencias-g2.md) §5.2). Mais nada |
| Não consegue concluir | relata a classe e o que falta, sem escrever |

| Classe | Fatos | Conclusão |
| --- | --- | --- |
| `COMPLETE` | só no G2.1: `PROMOTED`, estados finais sem hold, stable igual ao digest, nenhum watermark além da release e evento derivado consistente com o recibo | classificação daquela leitura; nada é escrito, e nenhuma autoridade nova é criada |
| `PROMOTED_UNVERIFIED` | `PROMOTED`, estados finais sem hold e stable igual ao digest. No I1, os eventos não eram lidos; no G2.1, o evento foi lido e está ausente, ou um watermark avançou além da release | não conclui; nada é escrito |
| `PROMOTED_INCOMPLETE` | `PROMOTED` com estados ainda em hold da operação | holds mantidos, com o motivo no relatório. No G2.2A, o `repair` pode gravar o evento ausente, sem liberar hold. No G2.2B, com evento `CONSISTENT` lido na entrada e as condições do [contrato G2](contrato-evidencias-g2.md) §5.2, o `repair` grava os estados finais e remove só os holds próprios elegíveis; a unidade fica `COMPLETE` só com todos os membros confirmados finais |
| `FAILED` | `FAILED` confirmado | não conclui: nova tentativa depende de P1, e recovery é [A] |
| `INCOMPLETE` | holds da operação e ausência de recibo confirmada | não conclui: falta a autoridade. A reconciliação não cria o recibo da operação original. Só uma operação nova explícita (`resume` com release explícita, em disparo manual) ou um recovery a reconstroem |
| `NOT_STARTED` | nenhum hold da operação e nenhum recibo | nada a fazer |
| `INDETERMINATE` | alguma leitura `Indeterminate` ou `AccessDenied`, inclusive a da evidência no G2.1; no G2.2B, também estados que mudaram antes da primeira escrita ou uma confirmação que mostra outro estado | não conclui; repetir depois |
| `CONFLICT` | recibos contraditórios, evento discordante do recibo, evento terminal sem recibo ou `RecordIntegrityError` | parar |
| `V1_HOLD` | hold sem `operation`, gravado pela V1 | fora do escopo v2 |

**Restrição do I1 (2026-10-19, depois da revisão independente).** Esta tabela permitia que o `repair` gravasse o evento determinístico e `states_after_success` com o `PROMOTED` da própria operação, o stable atual confirmado e holds da operação. Isso estava em tensão com o limite do suplemento N1–N4 e dos pedidos do owner: nenhum hold liberado com base em evidência não lida e conferida. O texto anterior não era inequívoco. O owner fixou, como restrição explícita do incremento: **sem G2, o `repair` de `PROMOTED_INCOMPLETE` não remove holds**. Ele não chama `states_after_success`, não grava evento e devolve `PROMOTED_INCOMPLETE` com o motivo. O recibo `PROMOTED` e o stable correto não comprovam, sozinhos, que o conjunto de evidências, que o I1 não lê, está completo e consistente. `PROMOTED_UNVERIFIED` continua sendo só classificação, sem escrita. A restrição não alcança a finalização normal do `ExecutePromotion`, que grava e confirma o próprio recibo e evento (§4, fases 5 a 7), nem a proteção conservadora de um `FAILED`.

**No G2.1 (2026-10-20)**, a restrição continua. A reconciliação lê a evidência, mas a leitura não autoriza escrita: o `repair` não remove holds nem grava evento, e o re-hold de um `FAILED` não roda diante de evidência contraditória, ilegível ou não lida ([contrato G2](contrato-evidencias-g2.md) §5). No G2.2A, o `repair` passa a gravar o evento terminal ausente de um `PROMOTED`, sob as pré-condições do [contrato G2](contrato-evidencias-g2.md) §5.1, e continua sem remover holds. No G2.2B (2026-10-21), a restrição deixa de valer só no escopo do [contrato G2](contrato-evidencias-g2.md) §5.2: em DEV, com evento `CONSISTENT` lido na entrada, o `repair` grava os estados finais que `states_after_success` calcula e remove apenas holds próprios `WRITE_IN_PROGRESS` ou `INCOMPLETE_OPERATION` da operação para a release.

**Evidência do recibo (2026-11-11, #141).** Além da classe, a reconciliação diz, para cada (operação, unidade), o que estabeleceu sobre o recibo terminal: `READ`, `ABSENT`, `UNREADABLE`, `DIVERGENT` ou `CONTRADICTORY`, com o registro só em `READ`. Os fatos de cada estado estão na [CL-09](contrato-composicao-cli-cl-09.md) §9.5. Ela vem das leituras que a reconciliação já faz, nos dois modos: nenhuma leitura ou escrita a mais, e nenhuma classe, reparo ou parada muda. No grupo sem operação (`V1_HOLD` e estado ilegível na descoberta) não há chave de recibo a ler, e a evidência não existe. A CLI só a publica sob pedido, com `reconcile --receipts` (CL-09 §7.1).

Uma interrupção só é dada como resolvida quando a autoridade existe e os metadados derivados dela foram gravados. Em HOM, `PROMOTED` em parte das unidades nunca é resolvido pela reconciliação [A].

## 6. Lacunas G1–G6

**G1. Exclusão de escritores [C]**
- **Responsável:** o executor confiável, isto é, o ponto de entrada da V2, não o caso de uso. Do replanejamento ao último estado, ele garante que nenhum outro escritor altera estados, stable ou recibos do ambiente:
  - roda dentro da trava global do destino, com a identidade de execução da V2;
  - os escritores da V1 estão suspensos;
  - nenhuma outra credencial de escrita está em uso.
  A trava do Actions não exclui escritores fora dela (G01-03); essa parte da garantia é organizacional, não técnica.
- **Vínculo:** o executor entrega o ambiente e o `op_id` derivado do próprio run e attempt (D-IDENTITY). O caso de uso confere só a coerência com o plano. Nenhum tipo, documento ou booleano é tratado como prova de exclusão.
- **Validade:** a garantia vale para a seção crítica inteira. O caso de uso não detecta a perda da trava, porque não há lease nem fencing (A.4). Um run cancelado no meio deixa holds, que a reconciliação encontra.
- **I1:** precondição documentada de `ExecutePromotion` e do `repair`, com testes só sobre fakes. Nenhuma execução real antes de a V2-03 definir a exclusão operacional.
- **Interface:** nenhuma mudança.

**G2. Leitura de evidência**
- **Menor solução, autorizada em 2026-10-20 (D1):** um método de leitura na porta que já grava a evidência, `TerminalReceipts.evidence(environment, unit, op_id)`. Ele devolve todos os eventos derivados de (ambiente, unidade, `op_id`), de todos os tipos:
  - tupla vazia é ausência confirmada;
  - a listagem é completa ou `Indeterminate`;
  - `AccessDenied` nunca é ausência;
  - registro ilegível é `RecordIntegrityError`;
  - evento que não concorda com o recibo leva a reconciliação a `CONFLICT`.
- `ALREADY_PRESENT` em `record` prova só que aquela chave tem conteúdo idêntico. Não prova a ausência de um evento contraditório em outra chave.
- **I1:** sem leitura. `ExecutePromotion` usa só o evento que gravou. A reconciliação para em `PROMOTED_UNVERIFIED`, e não remove holds nem grava evento (§5.3).
- **G2.1:** a reconciliação DEV lê e classifica a evidência, com `COMPLETE` e um veredito por unidade, sem escrita nova; `PlanPromotion` e `ExecutePromotion` não mudam. Implementado localmente em `17c7477`, sobre portas em memória. Semântica, decisões e testes no [contrato G2](contrato-evidencias-g2.md).
- **G2.2A:** o `repair` grava o evento terminal determinístico ausente de um recibo `PROMOTED`, numa única chamada seguida de releitura completa, sem liberar holds ([contrato G2](contrato-evidencias-g2.md) §5.1).
- **G2.2B:** o `repair` grava os estados finais de uma unidade com evento `CONSISTENT` na entrada e remove só holds próprios elegíveis, com releitura antes da escrita e confirmação de cada membro ([contrato G2](contrato-evidencias-g2.md) §5.2).
- **Interface:** sim, um método em `TerminalReceipts`, autorizado (D1).

**G3. Agregado v2**
- `aggregate_ready` é decisão pura. Publicar o agregado é efeito durável create-once, com consumidor definido: a aprovação HOM exige a release inteira em DEV.
- **I1:** o relatório traz `aggregate_ready` calculado. Nada é persistido, e nenhum agregado persistido é prometido.
- **Interface:** sim, uma escrita create-once numa porta de registros existente, depois que o owner definir consumidor e formato.

**G4. Registro da release em HOM**
- A V1 copia o `releases/<rid>/manifest.json` aprovado em DEV para o store HOM, create-once, depois da verificação no destino e antes dos holds. O recovery v1 relê essa cópia. O `Release` da CL-04 não tem todos os campos desse documento (estado, carimbos, resultados de consumidores, read-back DEV) e não pode regenerá-lo.
- **Menor solução:**
  - copiar o documento original verificado por conteúdo, sem reserializar a partir do `Release`;
  - confirmar por releitura no destino, com o mesmo digest canônico;
  - cópia idêntica já existente é `ALREADY_PRESENT`; divergente é `RecordConflict` (LC-25).
- **I1:** fora; a execução HOM é [A].
- **Interface:** sim. `ReleaseRecords` é só leitura e não recebe ambiente; precisa de uma cópia de registro entre ambientes nessa mesma porta.

**G5. Imagem ausente [C]**
- **Semântica de `verify`:**
  - ausência confirmada da imagem no ambiente: `FAILED` em cada gate, com detalhe que declara a ausência e que nenhuma verificação rodou. Nunca `PASSED`;
  - erro de acesso: `AccessDenied`;
  - disponibilidade indeterminada: `Indeterminate`.
- O relatório reproduz o detalhe e nunca afirma scan executado. Em DEV, a ausência confirmada é falha local comprovada; em HOM e no recovery, recusa tudo (LC-38).
- **I1:** os fakes seguem essa semântica.
- **Interface:** só a docstring de `ArtifactVerifier.verify`, sem mudar a assinatura.

**G6. Digest do manifesto v1**
- `recovery_target` exige o digest canônico do manifesto. Na V1, ele é o sha256 do JSON canônico do documento completo lido do store HOM, comparado no mesmo run com `promoted/<rid>.json`.
- **Menor solução:** o adaptador calcula o digest sobre o documento original completo, na mesma leitura imutável que produz o `Release` da validação, vinculado à `ReleaseRef`. Nunca a partir do `Release`, nunca de outra leitura.
- **I1:** fora; o `PlanRecovery` é [A].
- **Interface:** sim. `ReleaseRecords.release` devolve só o `Release`; a mesma leitura precisa devolver o digest do documento lido. G4 e G6 cabem numa única mudança em `ReleaseRecords`.

## 7. Propostas que exigem decisão [P]

Nenhuma delas vale no I1. O I1 usa o baseline de cada uma.

**P1. D-FAILED: o resultado terminal encerra a operação, não a release**
- **Baseline (CO-02 integrada):** depois de um `FAILED`, `execution_units` exclui a unidade de qualquer operação nova daquela release e daquele ambiente. Na prática, é um veto até um recovery ou uma release nova.
- **Proposta:** `FAILED` encerra só a operação. Uma operação nova sobre a mesma (release, unidade, ambiente) exige:
  - `op_id` novo, em disparo manual com release explícita, como o `resume` (LC-41);
  - motivo registrado;
  - a sequência completa: gates, holds, escrita, read-back e recibo.
  Os holds da operação que falhou só são superados pelo `resume` explícito. A execução agendada continua excluindo a unidade, e nada é reexecutado automaticamente.
- **Vinculação do `resume` aos holds que ele supera (preparação offline, 2026-11-11, #145).** Não decide P1 e não vale na operação: nenhum argumento da CLI e nenhum workflow a passam, e o `resume` pelo workflow continua não liberado.
  - **O que é.** Uma lista opcional de quem chama o plano: para cada hold que o `resume` pode superar, a unidade, a operação do hold e o `record_sha256` declarado do recibo `FAILED` dessa operação.
  - **A regra.** Com a lista, um hold só é superado se as três coisas valem: o par (unidade, operação) está na lista; o recibo dessa operação naquela unidade, no histórico que o plano já lê, é um `FAILED` com o `record_sha256` declarado; e a `pending` do hold é a release desse recibo. Qualquer outro hold dá o `UNIT_HELD` de sempre: de outra operação, da V1 (sem operação), pausa `POST_RECOVERY`, operação com recibo `PROMOTED`, recibo ausente ou com outro digest.
  - **Bordas.** Lista vazia não supera nada. Sem a lista, o `resume` é o de hoje e supera todo hold, de qualquer proprietário; o risco que isso mantém está no §9. A lista sem `resume` é entrada inválida, e não existe coringa.
  - **O que não muda.** `failed_before` em `execution_units`, os motivos de bloqueio (nenhum `BlockReason` novo), as leituras do plano e os relatórios.
  - **O digest.** A conta do `record_sha256` é a do relatório da CLI, sobre o recibo que o plano leu. Quem chama entrega a função, porque esta camada não importa o codec.
- **Consequências:**
  - muda `failed_before` em `execution_units`: é pedido novo ao Codex;
  - pede um cenário novo no KI-02;
  - acrescenta ao ADR-0011 D-TERMINAL um caminho explícito além do recovery.
  Sem a proposta, um `AccessDenied` passageiro na escrita do stable, seguido de read-back divergente, veta a unidade naquela release.
- **Decide:** owner.

**P2. `FAILED(HOLDS)` no A2-05**
- **Baseline:** o sentido literal do A2-05: holds mantidos, unidade não autorizada, sem recibo. A unidade fica `NÃO_RESOLVIDA`, e a reconciliação a classifica como `INCOMPLETE`.
- **Proposta:** gravar `FAILED(HOLDS)`. A operação nunca chamou `write_stable` para a unidade, então "não promovida" é conhecido.
- **Consequências:**
  - muda o resultado esperado do A2-05;
  - com o baseline de P1, vira veto da release naquela unidade;
  - depende de gravar um recibo justamente quando o store está falhando;
  - troca `INCOMPLETE` por `FAILED` na reconciliação.
- **Decide:** owner, com o Kiro atualizando o catálogo.

**P3. `FAILED(GATES)` e `FAILED(COPY)`**
- **Baseline:** recusa por gate, ou falha de cópia em HOM, é decisão, não efeito. A unidade não é admitida, nada é gravado, e a recusa aparece só no relatório e na visão de saúde (LC-29).
- **Proposta:** persistir um recibo `FAILED(GATES)` ou `FAILED(COPY)` como trilha de auditoria.
- **Consequências:** três coisas passam a se misturar:
  - a recusa por gate, que é regra;
  - a admissão, hoje no primeiro hold;
  - a escrita de auditoria, que é efeito durável.
  Persistir o recibo cria efeito antes da admissão, e com o baseline de P1 vetaria a release.
- **Decide:** owner.

Não há proposta de terceiro `TerminalStatus` nem de conversão de timeout em `FAILED`.

## 8. Capacidades adiadas [A]

| Capacidade | Depende de | Responsável |
| --- | --- | --- |
| `ExecutePromotion` HOM: cópia, barreira por fase, registro HOM | G3, G4, produção de aprovação | owner e integrador |
| `PlanRecovery` e execução de recovery | R2, G4, G5, G6 | Codex, owner e integrador |
| Agregado v2 persistido | G3 | owner |
| Liberação de holds fora do G2.2B e emissão de `STARTED`. A leitura de evidência e `COMPLETE` vieram no G2.1, a gravação do evento ausente no G2.2A e, no G2.2B, a finalização dos estados em DEV com holds próprios elegíveis | G2 | owner e integrador |
| Nova tentativa depois de `FAILED` | P1 | owner, depois Codex |
| Adoção de stable existente sem estado (bootstrap) | operação explícita própria (D-BOOT), no cutover | owner |
| Ordem entre produtores | T3 e D5 | owner |
| Exclusão operacional real, lease e fencing | G1 operacional; A.4 | owner (V2-03) |
| Produção de `Approval` para DEV e HOM | a aprovação HOM exige a release inteira em DEV | a definir |
| Validação real do destino (gates globais) | contrato dos adaptadores | integrador (V2-02) |
| Qualquer execução real na AWS | tudo acima e o cutover | owner |

## 9. Primeiro incremento da CL-05B [I1]

**Escopo:** `PlanPromotion` em DEV e HOM, só leitura; `ExecutePromotion` só em DEV; `ReconcileOperation` em DEV, com `inspect` e `repair` limitado ao hold conservador de um `FAILED` (§5.3).

**Fora:** execução HOM, recovery, agregado persistido, leitura de evidência, nova tentativa depois de `FAILED`, adoção de stable, AWS.

**Pré-requisitos, todos cumpridos em 2026-10-19:**
- CO-02 integrada com B e R1 corrigidos (`ac55cc4`);
- autorização do owner para a CL-05B, limitada a este incremento;
- IDs N1–N4, definidos pelo Kiro e incorporados ao `catalog.json` pelo integrador (§10).

**Limites:**
- nenhum recibo antes da admissão;
- nenhum `FAILED(HOLDS)`, `FAILED(GATES)` ou `FAILED(COPY)`;
- nenhum `Indeterminate` convertido em resultado;
- baseline de D-FAILED;
- `STABLE_DIVERGED` mantido;
- `aggregate_ready` só calculado;
- reconciliação até `PROMOTED_UNVERIFIED`; sem G2, o `repair` não remove holds nem grava evento;
- nenhuma mudança em `identity`, `model`, `ports` ou `rules`.

Depois do I1, o G2.1 acrescenta um método a `ports` (D1) e leva a reconciliação até `COMPLETE`, sem escrita nova ([contrato G2](contrato-evidencias-g2.md) §6). O G2.2A permite ao `repair` gravar o evento terminal ausente, sem liberar holds ([contrato G2](contrato-evidencias-g2.md) §5.1). O G2.2B permite ao `repair` finalizar os estados de membros em hold próprio elegível, em DEV ([contrato G2](contrato-evidencias-g2.md) §5.2).

**Situação:** implementado localmente em `src/distroless_factory/lifecycle/usecases.py`, com os fakes e os testes registrados no quadro. Em 2026-10-19 recebeu a correção da revisão independente: hold conservador que falha (§5.1), `op_id` vinculado em outro ambiente (§3), histórico no plano (§3) e a restrição do `repair` (§5.3). Os limites acima continuam valendo, e os testes sobre portas em memória não provam o comportamento real de S3, ECR ou do verificador.

**Encerramento técnico local (2026-10-19):** o I1 foi revisado e aprovado tecnicamente no escopo local simulado, sobre o SHA exato `aba20954ae8272253f72cb22ade4f6c1c75feff7`. As revisões, os resultados e a base de evidência estão no quadro. A aprovação vale para os comportamentos revisados e:
- não comprova conformidade com S3, ECR ou AWS e não autoriza a entrada em operação;
- não inclui G2, execução HOM, recovery operacional, bootstrap, publicação do agregado, adaptadores reais e cutover, que continuam fora do incremento (§8);
- não aprova as escolhas ainda propostas, listadas no quadro;
- não muda nenhuma regra deste contrato.

Uma unidade com `PROMOTED` confirmado e holds da operação não fica necessariamente bloqueada até G2:
- **Reconciliação:** sem G2, o `repair` não a libera (§5.3).
- **Execução normal:** a finalização do `ExecutePromotion`, que grava e confirma o próprio recibo e evento, é outro caminho.
- **`resume` manual com `op_id` novo (LC-41):** um disparo manual com `requested` explícito pode promovê-la por uma operação nova. Isso foi observado só numa sondagem do autor; ainda precisa de teste permanente e de conferência independente, e não está aprovado.
- **`resume` vinculado (2026-11-11, #145; preparação, sem quem o chame):** quando o plano traz a vinculação do §7 (P1), o replanejamento compara também o histórico de recibos das unidades e os holds que o plano supera (artefato, causa, operação e `pending`). Uma diferença dá `STALE_PLAN`, sem escrita. Sem a vinculação, o replanejamento compara o que sempre comparou, e o `resume` de hoje não muda. O que isso não cobre: depois do replanejamento nada é comparado de novo, e um escritor fora da serialização do destino não é barrado; não há trava, lease nem fencing.
- **`resume` sem a vinculação: o risco de troca de proprietário continua (decisão do owner de 2026-11-11, no #145).** Esse caminho fica como está, com as mesmas saídas, os mesmos planos e os mesmos efeitos. Ele supera todo hold das unidades que promove, de qualquer proprietário. E o replanejamento dele não acusa o hold que muda entre o plano e o replanejamento: passa a outra operação com a mesma `pending`, nos dois membros ou num só; vira pausa `POST_RECOVERY`; vira hold da V1; a `pending` vira a de uma release mais antiga; ou um hold entra ou some num membro sem mudar nenhuma decisão. Também não acusa o recibo de outra operação que entra no histórico, nem o recibo `FAILED` regravado. Em todos esses casos a execução conclui e escreve por cima. A remoção de um hold só já dava `STALE_PLAN` quando deixa sem explicação um stable divergente: aí a decisão da unidade muda, e o replanejamento sempre comparou as decisões. `tests/unit/lifecycle/test_resume_hold_binding.py` fixa esses resultados sobre portas em memória, para que não mudem sem decisão. O `resume` pelo workflow continua não liberado (§7, P1).
- **Operação anterior:** o sucesso da operação nova não repara a evidência histórica da anterior.
- **Depois de `FAILED`:** nenhuma extensão da política está autorizada (P1).

**Critérios de aceite:**
1. Partir do SHA de integração com a CO-02 corrigida.
2. Escrever só em `src/distroless_factory/lifecycle/usecases.py` (ou num pacote com esse nome), `tests/unit/lifecycle/test_usecases*.py` e os fakes em `tests/unit/lifecycle/`.
3. Os casos de uso importam portas, regras, modelos e identidades, sem I/O, ambiente ou relógio direto. `tests/architecture` continua verde e passa a proibir que `rules` importe os casos de uso.
4. Os fakes implementam os `Protocol` (verificado com `isinstance`), injetam cada erro de porta por chamada e mantêm um registro das chamadas.
5. O registro de chamadas prova que:
   - nada é escrito antes dos gates nem antes de conferir o contexto;
   - nenhum `write_stable` vem antes de todos os holds da unidade;
   - nenhum `PROMOTED` sai sem read-back de todos os membros;
   - nenhum recibo é gravado antes da admissão ou a partir de `Indeterminate`;
   - nenhum estado final é gravado sem recibo confirmado e evento concordante;
   - depois de um erro de porta, nenhuma outra unidade começa;
   - em LC-42, nenhum registro é lido.
6. Os testes provam que:
   - a operação DEV cobre a release inteira;
   - a falha local comprovada isola só a unidade, e a falha global bloqueia todas;
   - ambiguidade, plano obsoleto, `op_id` reutilizado e contexto incoerente não produzem efeito;
   - `Indeterminate` nunca vira ausência nem resultado terminal;
   - o retry interno regrava só bytes idênticos;
   - o rerun não reabre `FAILED`.
7. Cada cenário dos grupos I1 do §10 tem um teste com o ID no nome. Um teste de rastreabilidade confere os grupos do §10 contra `catalog.json`, como faz `test_co02_contract.py`.
8. Os casos de uso não reimplementam regras: elegibilidade, holds, recibos e escopo vêm só das funções da CO-02. O integrador confere na revisão.
9. A suíte fica verde em 3.12 e na versão mais nova disponível, com 0 skips e sem dependências novas.

## 10. Rastreabilidade do KI-02

Cada cenário aparece em um único grupo. "I1" é teste de caso de uso com portas em memória e falhas injetadas: os 39 cenários dos grupos I1 têm teste em `tests/unit/lifecycle/test_usecases.py`, conferido por `test_usecases_contract.py`. Os demais grupos não são implementados pelos casos de uso.

- **I1, PlanPromotion:** `LC-01`, `LC-06`, `LC-08`, `LC-20`, `LC-24`, `LC-27`, `LC-28`, `LC-30`, `LC-31`, `LC-41`, `LC-42`, `LC-45`, `LC-46`, `LC-47`, `LC-49`, `G01-02`, `N1`.
- **I1, ExecutePromotion em DEV:** `LC-10`, `LC-11`, `LC-12`, `LC-18`, `LC-29`, `LC-32`, `LC-34`, `LC-35`, `LC-48`, `A2-05`, `A2-06`, `A2-07`, `A2-11`, `A2-13`, `A2-17`, `N2`, `N3`, `N4`.
- **I1, ReconcileOperation:** `LC-33`, `A2-08`, `A2-09`, `A2-20`.
- **Adiado, execução HOM:** `LC-14`, `LC-36`.
- **Adiado, PlanRecovery:** `LC-15`, `LC-37`, `LC-38`, `LC-39`, `A2-15`, `A2-16`.
- **Só regras, cobertos pela CO-02:** `LC-02`, `LC-04`, `LC-05`, `LC-09`, `LC-13`, `LC-40`, `LC-43`, `A2-12`.
- **Contrato de adaptador S3, ECR ou verificador:** `LC-16`, `LC-21`, `LC-22`, `LC-23`, `LC-25`, `LC-26`, `A2-03`, `A2-04`, `A2-14`.
- **Produção de aprovação, fora dos quatro casos de uso:** `LC-03`, `LC-17`, `LC-19`, `LC-50`.
- **Cutover, lease e runbook (V2-03, OPEN):** `LC-44`, `A2-10`, `A2-18`, `A2-19`, `G01-01`, `G01-03`.
- **Já cobertos pela V2-00 ou pela CL-04:** `LC-07`, `A2-01`, `A2-02`.

| Prioridade | Cenários | Onde |
| --- | --- | --- |
| policy fora do escopo | `LC-08`, `LC-47`, `LC-49` | I1, PlanPromotion |
| falha global × local | `A2-13`, `A2-11`, `LC-48` | I1, ExecutePromotion |
| segundo hold não persistido | `A2-05` | I1, ExecutePromotion (baseline sem recibo) |
| primeira escrita ECR falha | `A2-06`, `LC-10` | I1, ExecutePromotion |
| read-back divergente ou indeterminado | `LC-12`, `LC-32`, `A2-07` | I1, ExecutePromotion |
| persistência do recibo indeterminada | `A2-08` | I1, ReconcileOperation |
| evidência derivada ausente | `LC-34`, `A2-09` | I1 |
| retry interno × rerun; terminais contraditórios | `A2-09`, `A2-20` | I1, ReconcileOperation |
| recovery v1 e v2 | `A2-15`, `A2-16`, `LC-15`, `LC-37` | adiado |
| promoção parcial HOM sem autoridade | `LC-47`, `A2-13`, `A2-17` | I1 |
| ambiguidade entre produtores | N1 | I1, PlanPromotion |

`N1`–`N4` são os cenários novos da V2. O Kiro os definiu em [`cenarios-adicionais-cl-05b.md`](cenarios-adicionais-cl-05b.md), e o integrador os incorporou ao `catalog.json` sem renumerar o histórico. N4a e N4b são variantes do `N4`, não IDs.

| Conjunto | Cenários | No I1 |
| --- | --- | --- |
| KI-02 | 73 | 35: PlanPromotion 16, ExecutePromotion 15, ReconcileOperation 4 |
| Suplemento CL-05B | 4 | 4: PlanPromotion `N1`; ExecutePromotion `N2`, `N3`, `N4` |
| Total do catálogo | 77 | 39 |

A classificação da CO-02 continua relativa aos 73 do KI-02: 43 atribuídos às regras, 3 já cobertos e 27 fora. Um registro no catálogo não é um teste executado.
