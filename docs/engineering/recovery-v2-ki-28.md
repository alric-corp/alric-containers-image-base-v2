<!-- factory-distroless:v1 doc=recovery-v2-ki-28 task=KI-28 -->
# Recovery da própria V2 — análise offline (KI-28)

Análise documental e offline do recovery da própria V2: alvo, motivo, autoridade
e tratamento de `FAILED`, com as escolhas **P1, P2 e P3** levadas ao owner (DEC-17).
Nada aqui é implementado, validado ou executado. A análise não escolhe pelo
owner, não autoriza execução nem AWS, e não altera contrato, regra, roadmap,
`src/`, `tests/`, `policies/`, `infra/`, `.github/` nem campo do Project.

**Convenção de estado.** `[C]` fato já contratado na base; `[P]` proposta que
exige decisão; `[A]` capacidade adiada; `[OWNER]` decisão nominal do owner;
pendência nominal = ponto deixado por nomear de propósito, fora do escopo desta
entrega.

**Base.** `83b0be2fb352175082756dbd8e08008e26e3ab03`, a ponta da correção da
KI-25 (#40). As citações resolvem por objeto Git nesse SHA.

**Emenda de 2026-11-24 (HOM).** O §9 novo acrescenta a janela de retenção de HOM (três
releases por repositório, RD-06(b)) e os requisitos de retenção que o recovery exige
(RD-02(b), prazo de 90 dias aprovado pelo Owner em 2026-11-24, D59, com a expiração fail-closed até os mecanismos estarem provados). Onde o texto abaixo supõe que o
recibo existe para sempre, está **superado por §9**; o texto anterior fica como escrito. A
**janela de execução** do recovery (identidade, role, janela e executor) continua
pendência nominal (§5.2) e **não** muda: este documento nunca disse que fixaria a janela
de retenção (essa frase é da KI-41, RT-16 e RD-06).

## 1. Alvo, motivo e autoridade do recovery

A pergunta do §2 do Issue #43 — "quais políticas de `FAILED` e autoridade de alvo
V2 regem o recovery e que emendas G4/G6 são necessárias" — se decompõe em três
eixos, cada um ancorado na base.

### 1.1 Alvo: o que um recovery da própria V2 recupera `[C]`

A V2 não tem uma V1 para onde voltar; o rollback dela é por recovery da própria
V2 (roadmap R6, M4-06: "rollback por recovery da própria V2 (não existe V1 para
onde voltar)"). O alvo de um recovery é uma **release inteira** num **ambiente**,
nunca um subconjunto escolhido pelo chamador:

- `PlanRecovery` tem por escopo a release inteira e **nunca** autoriza recovery
  parcial em HOM (CL-05A §3, tabela de casos de uso, linha `PlanRecovery`).
- A restrição de escopo das três assinaturas da CO-02 §9 mantém, para `RECOVER`
  em DEV, "unidades completas contidas em `release.units`", e a nova assinatura
  "não autoriza execução de recovery nem muda sua granularidade" (CO-02 §9,
  regra 2, linha `RECOVER`).

O **alvo canônico** de cada unidade vem de `recovery_target(unit, environment,
receipts, v1_promotions)` (CO-02 §5, assinatura; CL-05A §3, portas de
`PlanRecovery`): **v1 pelo agregado** (`V1PromotionReceipt`, o `promoted/<rid>.json`
autoritativo, CO-02 §1 "Agregado `promoted/<rid>.json` autoritativo para recovery
v1") e **v2 por recibo `PROMOTED`** por unidade. `recovery_target` **só valida**,
nunca executa (CL-05A §1, "O recovery individual v2 exige contrato operacional
próprio. `recovery_target` só valida"; §3, saída de `PlanRecovery`).

### 1.2 Motivo: `reason` obrigatório `[C]`

`PlanRecovery` recebe `reason` **não vazio** (CL-05A §3, entrada de
`PlanRecovery`, "`reason` não vazio (LC-39)"). O cenário **LC-39** ("Recovery
requires an operational reason", `catalogo-cenarios-falha.md`) é o oráculo: sem
motivo operacional registrado, o plano é `REFUSED`. O motivo é **requisição**,
não **read-back** (lição 5): registrar o motivo não prova nenhum efeito sobre o
estado; só condiciona a validade do plano.

### 1.3 Autoridade: de onde vem o direito de recuperar `[C]`

`PlanRecovery` "valida motivo, autoridade (agregado v1 ou recibos v2), conteúdo,
artefatos e gates" (CL-05A §3, coluna "Faz"). A autoridade é dupla e por versão:

- **v1 histórico (A2-15).** "Recovery histórico v1 … baseado no agregado v1;
  preservado" (`catalogo-cenarios-falha.md`, A2-15). O árbitro é o
  `V1PromotionReceipt` agregado.
- **v2 individual (A2-16).** "Recovery individual v2 … exige recibo terminal por
  unit válido + trust/scan/read-back" (`catalogo-cenarios-falha.md`, A2-16). O
  árbitro é um recibo terminal `PROMOTED` por unidade, não o agregado.

Dois oráculos de borda fixam o que **não** é autoridade (lição 3, exemplo não é
limite):

- **LC-37** — "Receipt bound to other content is not a recovery target": um recibo
  que aponta para outro conteúdo não serve de alvo; a vinculação conteúdo↔recibo
  é verificada, não presumida.
- **LC-15** — "Recovery requires successful prior hom promotion": o recovery em
  HOM exige uma promoção HOM anterior bem-sucedida; sem ela, não há alvo.

A **identidade, a role, a janela e o executor** de um recovery futuro ficam como
**pendência nominal**, fora desta entrega: a correção da KI-31 (#46) representa a
capacidade `RECOVER` como **indisponível** na matriz de identidades. Este
documento não os define e não promove nenhuma referência histórica a autoridade
executável.

### 1.4 Vínculo de ambiente do alvo e da autoridade `[C]`/`[P]`

Toda leitura que sustenta o alvo diz **a qual ambiente se liga e como isso é
verificado** (lição 8). O `op_id` carrega o ambiente como parte da identidade
congelada: `ExecutePromotion` recusa um `op_id` com holds ou recibos "em nenhum
ambiente suportado (DEV e HOM), porque o ambiente faz parte da identidade
congelada" (CL-05A §3). A autoridade v1/v2 e o `recovery_target` são lidos **do
ambiente de destino do recovery**, e a leitura G6 que resolve o documento do alvo
traz o **ambiente efetivo** no resultado e é conferida contra o pedido
(interface G4/G6 da KI-25, §4.3.1, consumida sem redefinir — ver §4). A ausência
confirmada **daquele ambiente** nunca é lida como ausência de outro (lição 7,
todas as formas contratadas de ausência).

## 2. Critério 1 — P1, P2 e P3

Cada proposta abaixo traz **baseline**, **proposta registrada**, **efeito na
regra, no recibo e na reconciliação** e a **decisão do owner ainda necessária**.
Nenhuma vale no I1, que usa o baseline de cada uma (CL-05A §7, cabeçalho; §9,
"baseline de D-FAILED"). A fonte é a CL-05A §7, com os efeitos lidos da §5.2 e da
§5.3. A decisão é **DEC-17** (`backlog-v2-20261031T0338Z/DEC-17`, "P1–P3:
políticas de `FAILED` (recovery)"), que **continua pendente com o owner**.

### 2.1 P1 — D-FAILED: o resultado terminal encerra a operação, não a release

- **Baseline (CO-02 integrada) `[C]`.** Depois de um `FAILED`, `execution_units`
  exclui a unidade de **qualquer operação nova** daquela release e daquele
  ambiente — "na prática, é um veto até um recovery ou uma release nova" (CL-05A
  §7, P1, baseline; §5.2, "Operação nova depois de `FAILED`: … `execution_units`
  exclui a unidade daquela release e daquele ambiente, até a decisão P1").
- **Proposta registrada `[P]`.** `FAILED` encerra **só a operação**. Uma operação
  nova sobre a mesma `(release, unidade, ambiente)` exige: `op_id` novo, em
  disparo manual com release explícita, como o `resume` (LC-41); motivo
  registrado; e a sequência completa (gates, holds, escrita, read-back, recibo).
  Os holds da operação que falhou só são superados pelo `resume` explícito; a
  execução agendada continua excluindo a unidade, e nada é reexecutado
  automaticamente (CL-05A §7, P1, proposta).
- **Efeito na regra.** Muda `failed_before` em `execution_units` — "é pedido novo
  ao Codex" (CL-05A §7, P1, consequências). Acrescenta ao ADR-0011 D-TERMINAL um
  caminho explícito além do recovery.
- **Efeito no recibo.** Nenhum recibo novo é criado pela mudança: o `FAILED`
  continua create-once e nunca é reaberto (CO-02 §1, D-TERMINAL; §6, invariante
  "uma operação com `FAILED` nunca é reaberta como sucesso: rerun e recovery usam
  `op_id` novo"). A proposta abre **outra** operação, com recibo próprio.
- **Efeito na reconciliação.** O `FAILED` segue classificado como `FAILED`, que
  "não conclui: nova tentativa depende de P1, e recovery é [A]" (CL-05A §5.3,
  classe `FAILED`). Com a proposta, a nova tentativa manual passa a ser um
  caminho explícito; sem ela, só um recovery ou uma release nova.
- **Relação com o recovery.** Esta é a fronteira entre **nova tentativa após
  `FAILED`** (P1) e **recovery** (R2/R4): ambos geram `op_id` novo, mas o recovery
  valida autoridade por `recovery_target` e re-scan/trust, enquanto a nova
  tentativa de P1 refaz a sequência de promoção. "Aprovar nova tentativa depois
  de FAILED" está **fora do escopo** desta entrega (Issue #43 §5; pedido, "Fora
  do escopo").
- **Oráculo de borda (lição 3).** Um `AccessDenied` passageiro na escrita do
  stable, seguido de read-back divergente, hoje veta a unidade naquela release
  (CL-05A §7, P1); a borda a testar é o `FAILED` por efeito transitório vs. por
  defeito durável.
- **Decisão do owner ainda necessária.** Aprovar ou recusar P1. **Decide: owner**
  (DEC-17). Pendente.

- **Emenda de 2026-11-24.** O veto e a não reutilização do `op_id` acima dependem de o
  recibo existir no histórico. Com expiração dos recibos de HOM, isso passa a exigir
  durabilidade fora da janela de retenção (requisito R-1, CL-10 §14.4; §9.2 deste documento): **superado
  por §9.2** onde se supõe que o recibo nunca some. A decisão P1 segue pendente.

### 2.2 P2 — `FAILED(HOLDS)` no A2-05

- **Baseline `[C]`.** O sentido literal do A2-05: holds mantidos, unidade não
  autorizada, **sem recibo**; a unidade fica `NÃO_RESOLVIDA`, e a reconciliação a
  classifica como `INCOMPLETE` (CL-05A §7, P2, baseline; §5.2, linha `HOLDS`,
  "nenhum (P2)"; §5.3, classe `INCOMPLETE`).
- **Proposta registrada `[P]`.** Gravar `FAILED(HOLDS)`: a operação nunca chamou
  `write_stable` para a unidade, então "não promovida" é conhecido (CL-05A §7,
  P2, proposta).
- **Efeito na regra.** Muda o resultado esperado do A2-05. Com o baseline de P1,
  "vira veto da release naquela unidade" (CL-05A §7, P2, consequências) — logo P2
  **pressupõe** uma posição sobre P1 (lição 1): sob o baseline de P1, `FAILED(HOLDS)`
  veta; sob a proposta de P1, a unidade pode ser retentada por operação nova
  manual.
- **Efeito no recibo.** Cria um recibo terminal `FAILED(HOLDS)` "justamente quando
  o store está falhando" (CL-05A §7, P2, consequências) — a garantia de que o
  recibo é durável depende do mesmo store que falhou (lição 4, o mecanismo e o
  que ele não cobre).
- **Efeito na reconciliação.** Troca `INCOMPLETE` por `FAILED` na reconciliação
  (CL-05A §7, P2): a unidade deixa de ser "falta autoridade" e passa a ser "falha
  confirmada". O Kiro atualiza o catálogo (CL-05A §7, "Decide: owner, com o Kiro
  atualizando o catálogo").
- **Decisão do owner ainda necessária.** Aprovar ou recusar `FAILED(HOLDS)`, e,
  se aprovada, a posição sobre P1 que ela pressupõe. **Decide: owner** (DEC-17).
  Pendente.

### 2.3 P3 — `FAILED(GATES)` e `FAILED(COPY)`

- **Baseline `[C]`.** Recusa por gate, ou falha de cópia em HOM, é **decisão, não
  efeito**: a unidade não é admitida, nada é gravado, e a recusa aparece só no
  relatório e na visão de saúde (LC-29) (CL-05A §7, P3, baseline; §5.2, linhas
  `GATES`/`COPY`, "nenhum (P3)"; §5.1, admissão no primeiro hold).
- **Proposta registrada `[P]`.** Persistir um recibo `FAILED(GATES)` ou
  `FAILED(COPY)` como **trilha de auditoria** (CL-05A §7, P3, proposta).
- **Efeito na regra.** Três coisas passam a se misturar: a recusa por gate (regra),
  a admissão (hoje no primeiro hold) e a escrita de auditoria (efeito durável).
  "Persistir o recibo cria efeito **antes** da admissão" (CL-05A §7, P3,
  consequências), o que inverte a regra de admissão da §5.1.
- **Efeito no recibo.** Introduz recibos terminais `FAILED(GATES)`/`FAILED(COPY)`
  para unidades **nunca admitidas** — hoje não há nenhum recibo nesse caminho
  (§5.2, "nenhum (P3)").
- **Efeito na reconciliação.** Unidades que hoje aparecem só no relatório
  passariam a ter recibo terminal; com o baseline de P1, "vetaria a release"
  (CL-05A §7, P3) — P3 também **pressupõe** uma posição sobre P1 (lição 1).
- **Cobertura (lição 7).** `GATES` cobre todos os destinos; `COPY` só existe em
  HOM (`[A]`, §5.2, linha `COPY`; §4, fase 1b). A borda a considerar é a imagem
  ausente (G5): ausência confirmada é `FAILED` em cada gate (CL-05A §6, G5), e em
  HOM/recovery recusa tudo (LC-38, "Expired bytes invalid trust or new
  vulnerability block recovery").
- **Decisão do owner ainda necessária.** Aprovar ou recusar os recibos de
  auditoria, e a posição sobre admissão/P1 que isso pressupõe. **Decide: owner**
  (DEC-17). Pendente.

### 2.4 Síntese de P1–P3

| Proposta | Baseline `[C]` | Proposta `[P]` | Efeito regra | Efeito recibo | Efeito reconciliação | Pressupõe | Decide |
| --- | --- | --- | --- | --- | --- | --- | --- |
| P1 D-FAILED | `FAILED` veta a unidade na release (`execution_units`) | `FAILED` encerra só a operação; nova tentativa manual com `op_id` novo + motivo | muda `failed_before`; pedido novo ao Codex; ADR-0011 D-TERMINAL | `FAILED` segue create-once; nova operação tem recibo próprio | `FAILED` segue "não conclui"; nova tentativa vira caminho explícito | — | owner (DEC-17) |
| P2 `FAILED(HOLDS)` | holds mantidos, sem recibo, `INCOMPLETE` | gravar `FAILED(HOLDS)` no A2-05 | muda resultado do A2-05 | cria recibo com o store falhando | `INCOMPLETE` → `FAILED` | posição sobre P1 | owner (DEC-17) + Kiro atualiza catálogo |
| P3 `FAILED(GATES/COPY)` | recusa é decisão, não efeito; só relatório | persistir recibo de auditoria | efeito antes da admissão; mistura regra+admissão+auditoria | cria recibo p/ unidade nunca admitida | unidade do relatório passa a ter recibo | posição sobre P1; `COPY` só em HOM `[A]` | owner (DEC-17) |

## 3. Critério 2 — Alvo V2, `reason`, `source_op`, re-scan/trust, escopo integral e hold pós-recovery

Cada item tem critério e fonte explícitos. Nada é dado como implementado.

### 3.1 Alvo V2 `[C]`

O alvo de um recovery v2 é o **recibo terminal `PROMOTED` por unidade** do
ambiente de destino (A2-16; CO-02 §5, `recovery_target` "v2 por recibo PROMOTED").
O recibo tem de estar **vinculado ao conteúdo** recuperado: LC-37 recusa um recibo
ligado a outro conteúdo. O alvo v1 é o agregado `V1PromotionReceipt` (A2-15; CO-02
§1). **Critério:** `recovery_target` devolve o alvo certo por versão e recusa o
recibo descasado do conteúdo. **Fonte:** CO-02 §1/§5; CL-05A §3; A2-15/A2-16/LC-37.

### 3.2 `reason` `[C]`

Motivo operacional não vazio, condição de validade do plano (LC-39). **Critério:**
plano sem `reason` é `REFUSED`. **Fonte:** CL-05A §3, entrada de `PlanRecovery`;
LC-39.

### 3.3 `source_op` `[C]`

`source_op` é **obrigatório quando o histórico v2 tem mais de uma operação**
(CL-05A §3, entrada de `PlanRecovery`): distingue de qual operação terminal o alvo
é lido quando a unidade tem mais de um recibo no histórico (lição 6, janela e
concorrência: operações distintas no mesmo histórico). **Critério:** com histórico
v2 de >1 operação, a ausência de `source_op` recusa o plano; com uma só operação,
`source_op` é dispensável. **Fonte:** CL-05A §3.

**Emenda de 2026-11-24.** A distinção entre operações por `source_op` lê o histórico da
unidade; com expiração, o histórico deixa de conter as operações fora da janela de retenção e o
estado intermediário da expiração não pode tornar a unidade ilegível (§9.2).

### 3.4 Re-scan e trust `[C]`

O recovery v2 "exige recibo terminal por unit válido **+ trust/scan/read-back**"
(A2-16). O re-scan e o trust válidos são exigência do R4 (roadmap, "re-scan e
trust válidos"). A borda: **bytes expirados, trust inválido ou nova
vulnerabilidade bloqueiam o recovery** (LC-38). **Critério:** recovery com trust
inválido, scan expirado ou nova vulnerabilidade é bloqueado; a verificação é
read-back, não só requisição (lição 5). **Fonte:** A2-16; LC-38; roadmap R4.

### 3.5 Escopo integral `[C]`

"Escopo integral" é obrigação do **futuro `PlanRecovery` e do contrato operacional
de execução**, não dos helpers puros atuais da CO-02 §9. Quatro coisas distintas,
cada uma com sua fonte:

- **(a) Requisito de release inteira do `PlanRecovery`** `[A]`. O futuro
  `PlanRecovery` tem por escopo a release inteira (CL-05A §3, "o escopo é a release
  inteira"). Esse requisito pertence ao caso de uso adiado e ao contrato
  operacional de execução, ainda não escritos; não é hoje exercido por nenhuma
  função pura. É aí que a verificação de escopo integral de um recovery será
  imposta (§5.1, item 1; §6.3, pré-condições).
- **(b) Helpers DEV aceitam subconjuntos completos** `[C]`. Em DEV, a CO-02 §9,
  regra 2, **permite** `RECOVER` sobre "unidades completas contidas em
  `release.units`", e o aceite da §9 exige que os três helpers (`holds_for`,
  `states_after_failure`, `next_phase`) **continuem aceitando** esse caso. Com a
  release `(GO, PY)` e um `RECOVER` DEV sobre `(GO,)`, os três aceitam o contexto
  e `next_phase` chega a `REGISTRY_WRITE` — resultado puro, sem escrita nem
  autorização operacional. Os helpers validam o contexto de um subconjunto
  completo; eles **não** recusam um recovery por subconjunto escolhido pelo
  chamador, e **não** implementam a verificação de release inteira do item (a).
- **(c) HOM recusa escopo parcial** `[C]`. Em HOM, com qualquer ação,
  `operation.units == release.units`: escopo parcial é recusado pelas três funções
  (CO-02 §9, regra 2, HOM; §1, "HOM é global: nenhuma promoção parcial", ADR-0011
  INV6; CL-05A §3, "nunca autoriza recovery parcial em HOM").
- **(d) `execution_units` ainda recusa `RECOVER`** `[C]`. `execution_units`
  continua recusando `RECOVER` como capacidade, inclusive sem reduzir o escopo
  (CO-02 §9, regra 2, "`execution_units` continua recusando `RECOVER`"; CL-05A §3).
  Essa recusa de capacidade **não** é a verificação de release inteira do item (a):
  ela nega a execução de recovery, não valida a granularidade de um subconjunto.

**Critério:** o documento separa o requisito de release inteira (futuro
planejamento/contrato operacional) da granularidade que os helpers puros de hoje
aceitam (subconjunto completo em DEV), recusam (parcial em HOM) ou não exercem
(`execution_units` nega `RECOVER`). A verificação de escopo integral de um recovery
é obrigação do futuro `PlanRecovery` e do contrato operacional, não dos helpers
atuais (lição 4: o mecanismo e o que ele não cobre). **Fonte:** CL-05A §1/§3; CO-02
§9, regra 2; caracterizado pelos testes `TransitionContextTests`
(`test_dev_recovery_helpers_validate_complete_subsets_without_granting_execution`,
`test_hom_recovery_helpers_still_reject_partial_scope`,
`test_dev_recovery_helpers_reject_units_outside_release`).

### 3.6 Hold pós-recovery `[C]`

Um recovery bem-sucedido **mantém o pause pós-recovery** (LC-40, "Successful
recovery keeps the post recovery pause"; roadmap R4, "hold pós-recovery"; CL-05A
§10, LC-40 em "Só regras, cobertos pela CO-02"). **Critério:** depois de um
recovery válido, o hold pós-recovery permanece; o recovery não libera a unidade
para operação automática. **Fonte:** LC-40; roadmap R4.

### 3.7 Vínculo de ambiente de cada leitura/escrita (lição 8) `[C]`

| Leitura/escrita | Ambiente a que se liga | Como é verificado | Fonte |
| --- | --- | --- | --- |
| `recovery_target` (alvo) | ambiente do recovery (`environment` de entrada) | o `op_id` congela o ambiente; o alvo é lido do ambiente de destino | CL-05A §3; CO-02 §5 |
| leitura G6 do documento do alvo | ambiente efetivo devolvido no resultado | o consumidor confere o ambiente efetivo contra o pedido | KI-25 §4.3.1 (consumida) |
| gates no destino (`GateResult` por membro) | ambiente de destino do recovery | resultado confirmado por membro; ausência = `FAILED` (G5) | CL-05A §3/§6 G5; LC-38 |
| hold pós-recovery | ambiente do recovery | o hold fica no ambiente de destino | LC-40 |

## 4. Consumo da interface G4/G6 da KI-25 (sem redefinir)

A interface G4 e G6 está **definida só** no documento da KI-25
([`extensao-hom-ki-25.md`](extensao-hom-ki-25.md), §4.3), e esta análise a
**consome como contrato fixo**, sem um segundo escritor (Issue #43 §6, "uma
proposta consolidada, sem dois escritores do contrato"; pedido, "consumir a
interface G4/G6 da §4.3 da KI-25 sem redefini-la"). O recovery depende de G4 e G6
(CL-05A §8, "`PlanRecovery` e execução de recovery … R2, G4, G5, G6"; roadmap R4):

- **G6 (digest do documento do alvo).** O `recovery_target` histórico exige o
  **digest canônico do manifesto** lido do store do ambiente de destino (CL-05A
  §6, G6). A leitura G6 da KI-25 §4.3.1 devolve `(Release, digest, ambiente)` ou a
  ausência confirmada **daquele ambiente**, com o digest calculado sobre o
  documento original completo, nunca a partir do `Release` nem de outra leitura.
  O recovery **consome** essa leitura para obter o digest do alvo e o ambiente
  efetivo; não a redefine. A forma concreta do vínculo de ambiente — argumento
  por chamada (a) ou instância vinculada (b) — fica `[OWNER]`/integrador na KI-25,
  e esta entrega não a escolhe.
- **G4 (cópia de registro entre ambientes).** A cópia de registro em HOM é
  create-once e associa a cópia à `ReleaseRef` e ao documento verificado por
  conteúdo (KI-25 §4.3.2). O recovery HOM depende dessa cópia existir; esta
  entrega a **referencia** como pré-condição (`[A]`, HOM), sem reimplementá-la.
- **Oráculos da KI-25.** Os dois oráculos documentais da KI-25 §4.3.3 (DEV
  presente / HOM ausente; dois ambientes divergentes) sustentam, para o recovery,
  que o alvo lido de um ambiente nunca é confundido com o de outro (LC-37 e a
  ausência por ambiente). Esta entrega os cita, não os redefine.

Se o aceite do owner mudar a interface G4/G6 da KI-25, a KI-28 se ajusta num
commit novo (pedido, "Base").

## 5. Critério 3 — Proposta revisável e lista de decisões (sem converter pendências em aceite)

### 5.1 Proposta revisável

Recorte revisável para o desenho do recovery da V2, todo `[P]`/`[A]`, condicionado
às decisões abaixo:

1. **Contrato de recovery operacional próprio** `[A]`. `recovery_target` só valida;
   a execução de recovery exige contrato operacional próprio (CL-05A §1; §8,
   "`PlanRecovery` e execução de recovery … R2, G4, G5, G6; Codex, owner e
   integrador"). O recorte seguinte é esse contrato, não esta análise.
2. **Autoridade por versão** `[C]` consolidada: v1 pelo agregado (A2-15), v2 por
   recibo `PROMOTED` por unidade com trust/scan/read-back (A2-16), recibo descasado
   do conteúdo recusado (LC-37), promoção HOM anterior exigida (LC-15).
3. **Motivo e identidade do `op_id`** `[C]`: `reason` não vazio (LC-39),
   `source_op` quando o histórico v2 tem >1 operação, `op_id` novo por recovery
   (CO-02 §1). A **identidade, role, janela e executor** do recovery ficam
   **pendência nominal** (KI-31 representa `RECOVER` indisponível).
4. **Re-scan/trust e bloqueios** `[C]`: LC-38 bloqueia por bytes expirados, trust
   inválido ou nova vulnerabilidade.
5. **Escopo integral e hold pós-recovery**: a verificação de release inteira é
   obrigação do futuro `PlanRecovery`/contrato operacional `[A]` (§3.5, item (a)),
   não dos helpers puros atuais, que em DEV aceitam subconjuntos completos e em HOM
   recusam escopo parcial `[C]` (CL-05A §1/§3; CO-02 §9, regra 2; §3.5); hold
   pós-recovery mantido `[C]` (LC-40).
6. **Políticas de `FAILED`** `[P]`: P1, P2 e P3, **todas pendentes** com o owner
   (DEC-17), cada uma dizendo o que pressupõe (§2.4).

Nenhum item acima é aceite: são o alvo do próximo recorte, a ser revisado pelo
Codex e decidido pelo owner.

### 5.2 Lista de decisões do owner (pendentes)

| ID | Decisão | Estado | Fonte |
| --- | --- | --- | --- |
| P1 | D-FAILED: `FAILED` encerra a operação, não a release | pendente (DEC-17) | CL-05A §7; DEC-17 |
| P2 | `FAILED(HOLDS)` no A2-05 | pendente (DEC-17); pressupõe P1 | CL-05A §7; DEC-17 |
| P3 | `FAILED(GATES)`/`FAILED(COPY)` como auditoria | pendente (DEC-17); pressupõe P1 | CL-05A §7; DEC-17 |
| — | Forma do vínculo de ambiente da interface G6 (a) por chamada vs. (b) instância | pendente (`[OWNER]`/integrador, na KI-25) | KI-25 §4.3.1 |
| — | Revisor humano em HOM (D8/DEC-16), pré-condição de HOM/recovery | pendente | KI-25 §4.1/§4.2; roadmap R3 |
| — | Identidade, role, janela e executor do recovery | pendência nominal (fora desta entrega; KI-31 = `RECOVER` indisponível) | Issue #43; pedido |
| RD-06(b) | Janela de **retenção** de HOM: três releases por repositório (distinta da janela de **execução** do recovery, da linha de identidade, role, janela e executor acima, que segue pendência nominal) | **decidida** pelo Owner em 2026-11-24 `[OWNER]`, confirmada na D59 | #41, 7122082119; #36, 7131656216; §9.1 |
| RD-02(b) | Prazo de 90 dias dos registros S3 de HOM | **aprovado pelo Owner em 2026-11-24 (D59)** `[OWNER]`; expiração fail-closed até os mecanismos do §9 estarem provados | #41, 7122082119; #36, 7131656216; §9.1 |

Converter qualquer linha acima em aceite **não** é objeto desta análise (Issue #43
§7, critério 3; §10, "Aceite de uma futura entrega não foi concedido"). A DEC-17
continua do owner.

## 6. Entregáveis do §9 — nota de decisão, impacto/cenários e brief RECOVERY-EXEC

### 6.1 Nota de decisão

O recovery da própria V2 recupera uma **release inteira** num ambiente, por
autoridade dupla (agregado v1 / recibo `PROMOTED` v2), com `reason` obrigatório,
`source_op` quando há ambiguidade de histórico, re-scan/trust válidos e hold
pós-recovery. Três políticas de `FAILED` (P1, P2, P3) governam o que acontece
**antes** do recovery — se e como uma unidade pode ser retentada ou auditada após
`FAILED` — e **continuam pendentes com o owner** (DEC-17), cada uma dizendo o que
pressupõe das outras. A interface G4/G6 vem da KI-25, consumida sem redefinir. A
identidade, role, janela e executor do recovery ficam pendência nominal; a KI-31
representa `RECOVER` como indisponível. Nada é executado; `recovery_target` só
valida. **Recomendação:** decidir P1–P3 junto com o desenho do recovery (etapa
"depois"; DEC-17 não bloqueia AWS-1/AWS-2), por ser a fronteira entre nova
tentativa após `FAILED` e recovery.

### 6.2 Tabela de impacto e de cenários

**Impacto por decisão:**

| Decisão | Impacto em regra | Impacto em recibo | Impacto em reconciliação | Pedido novo |
| --- | --- | --- | --- | --- |
| P1 | `execution_units`/`failed_before` | nova operação, recibo próprio | `FAILED` ganha caminho de nova tentativa | Codex (regra) + ADR-0011 |
| P2 | resultado do A2-05 | recibo `FAILED(HOLDS)` com store falhando | `INCOMPLETE` → `FAILED` | Kiro (catálogo) |
| P3 | admissão (efeito antes do hold) | recibo p/ unidade nunca admitida | unidade do relatório passa a ter recibo | — |

**Cenários de recovery (CL-05A §10, "Adiado, PlanRecovery"; CO-02 §5,
"Recovery"):**

| Cenário | O que fixa | Fonte |
| --- | --- | --- |
| LC-15 | recovery exige promoção HOM anterior bem-sucedida | catálogo; CL-05A §10 |
| LC-37 | recibo ligado a outro conteúdo não é alvo | catálogo; CO-02 §5 |
| LC-38 | bytes expirados / trust inválido / nova vulnerabilidade bloqueiam | catálogo; roadmap R4 |
| LC-39 | recovery exige motivo operacional | catálogo; CL-05A §3 |
| LC-40 | recovery bem-sucedido mantém o pause pós-recovery | catálogo; roadmap R4 |
| A2-15 | recovery histórico v1 pelo agregado | catálogo; CO-02 §5 |
| A2-16 | recovery individual v2 por recibo terminal + trust/scan/read-back | catálogo; A.3 |

Todos os cenários estão em estado **proposto/adiado** na base (sufixo `@87e59b4`
no catálogo; grupo "Adiado, PlanRecovery" / "Recovery (CO-02)"); nenhum é dado
como implementado ou validado.

### 6.3 Proposta de brief RECOVERY-EXEC `[P]`

Proposta de brief para o recorte de **execução** do recovery (contrato operacional
próprio), a ser decidido e despachado depois — **não** autoriza nada agora:

- **Objetivo.** Definir o contrato operacional de execução do recovery da V2
  (`PlanRecovery` + execução), consumindo `recovery_target`, a interface G4/G6 da
  KI-25 e as políticas de `FAILED` já decididas.
- **Pré-condições.** P1–P3 decididas (DEC-17); G4/G6 aceitas (KI-25); revisor
  humano em HOM definido (D8/DEC-16); identidade, role, janela e executor do
  recovery nomeados (hoje pendência nominal; KI-31 = `RECOVER` indisponível);
  R2/R3 (roadmap M2-06 antes de M2-07).
- **Escopo.** `PlanRecovery` validando autoridade/motivo/conteúdo/artefatos/gates
  (CL-05A §3); execução com re-scan e trust válidos, motivo registrado e hold
  pós-recovery (roadmap R4). A verificação de **release inteira** é obrigação deste
  futuro `PlanRecovery` e do contrato operacional (§3.5, item (a)), não dos helpers
  puros atuais da CO-02 §9, que em DEV aceitam subconjuntos completos (§3.5, item
  (b)); HOM recusa escopo parcial e `execution_units` recusa `RECOVER` como
  capacidade (§3.5, itens (c) e (d)).
- **Fora de escopo.** Retorno à V1; aprovar nova tentativa após `FAILED` por
  inferência; persistir recibos por inferência; qualquer AWS; redefinir a
  interface G4/G6; definir nesta análise a identidade/role/janela/executor.
- **Verificação.** Oráculos LC-15/37/38/39, A2-15/16, LC-40 sobre fakes/dublês,
  offline; requisição distinta de read-back; vínculo de ambiente de cada leitura.
- **Aceite.** Revisão independente do Codex no SHA exato e aceite do owner; DEC-17
  continua do owner.

## 7. Fora de escopo (confirmado)

Retorno à V1; aprovar nova tentativa depois de `FAILED`; persistir novos recibos
por inferência; executar recovery ou AWS; redefinir a interface G4/G6 da KI-25;
definir identidade, role, janela ou executor do recovery; mudar contratos, os
arquivos centrais, o roadmap, o `AGENTS.md`, o acordo, `src/`, `tests/`,
`policies/`, `infra/` ou `.github/`; push, PR, merge e mudança de Settings ou de
campos do Project (Issue #43 §5; pedido, "Fora do escopo").

## 8. Rastreabilidade

| Afirmação | Fonte na base `83b0be2` |
| --- | --- |
| `PlanRecovery` escopo da release inteira; nunca parcial em HOM | `contrato-casos-de-uso-cl-05.md` §3 |
| `PlanRecovery` entrada/saída; `reason` não vazio; `source_op` | `contrato-casos-de-uso-cl-05.md` §3 |
| `recovery_target` v1 agregado / v2 recibo; só valida | `contrato-lifecycle-co-02.md` §5; `contrato-casos-de-uso-cl-05.md` §1/§3 |
| `RECOVER` em DEV: `execution_units` recusa; granularidade inalterada | `contrato-lifecycle-co-02.md` §9, regra 2 |
| P1/P2/P3: baseline, proposta, consequências | `contrato-casos-de-uso-cl-05.md` §7 |
| Efeitos de `FAILED`/`HOLDS`/`GATES`/`COPY` na matriz | `contrato-casos-de-uso-cl-05.md` §5.2 |
| Classes de reconciliação (`FAILED`, `INCOMPLETE`) | `contrato-casos-de-uso-cl-05.md` §5.3 |
| G4/G5/G6, digest do manifesto, recovery_target | `contrato-casos-de-uso-cl-05.md` §6 |
| Interface G4/G6 consumida | `extensao-hom-ki-25.md` §4.3 |
| LC-15/37/38/39, A2-15/16, LC-40 | `catalogo-cenarios-falha.md` |
| R4 recovery; M2-06→M2-07; P1–P3 | `roadmap-v2.md` |
| DEC-17 P1–P3 pendente | `backlog-v2-20261031T0338Z/DEC-17` |
| Janela de retenção de HOM, retenção de registros S3 e closure ECR (emenda 2026-11-24) | `contrato-ambiente-aws-cl-10.md` §14; `contrato-registry-ecr-cl-13.md` §15; #41, comentário 7122082119 |

## 9. Emenda de 2026-11-24 — retenção da fundação HOM e o que o recovery exige dela

Esta seção **acrescenta**. Nenhum texto anterior foi apagado. As marcas são as do início do documento: `[OWNER]` decisão nominal do Owner; `[P]` proposta; `[A]` adiado. Continua sendo análise e contrato de requisito: **não implementa, não executa, não autoriza AWS** e não escolhe o mecanismo, que é da implementação (a infraestrutura na #41, a promoção e o recovery na #42).

**Fonte.** Decisões do Owner de 2026-11-24 (RD-02(b), RD-06(b), RD-07(a)), transcritas pela coordenação na #41, comentário 7122082119, que mantém a RD-08(a) de 2026-11-23 (7113629036); pontos de emenda do Codex, 7123062986 e 7123063019. O detalhe de S3 está na CL-10 §14 e o de ECR na CL-13 §15; este §9 diz o que o **recovery** exige deles.

### 9.1 A janela de retenção de HOM `[OWNER]`

Há duas janelas distintas, e este §9 trata só da primeira. A **janela de retenção** (decidida, RD-06(b)) é de **três releases por repositório**: a que tem a tag `stable` e as duas promovidas com sucesso imediatamente anteriores. Ela **supera** as frases da KI-41 (RT-16 e RD-06) que deixavam a janela de retenção para a KI-28 fixar; este documento nunca disse isso. A **janela de execução** do recovery (identidade, role, janela e executor) continua **pendência nominal** (§5.2; KI-31 mantém `RECOVER` indisponível) e não é fixada aqui. A garantia do Owner é "recovery dentro da janela de retenção aprovada": fora da janela de retenção, o recovery é **recusado com causa nomeada**, nunca reconstruído em silêncio (LC-38 já bloqueia bytes expirados).

O prazo de **90 dias** dos registros S3 foi **aprovado pelo Owner em 2026-11-24 (D59)** `[OWNER]`, que também confirmou a RD-02(b), a RD-06(b), a RD-07(a) e a RD-08(a). A expiração continua **fail-closed**: nenhuma expiração é habilitada até os mecanismos que preservam `op_id`, veto `FAILED`, registros das releases retidas e closure OCI (§9.2 a §9.4) existirem e estarem provados. A janela de retenção de três releases vale como requisito sem depender do prazo.

### 9.2 `op_id` e veto `FAILED` têm de ser duráveis `[OWNER]` (requisito) / mecanismo em aberto

O §2.1 e o §3.3 descrevem o veto `FAILED` e o `op_id` como efeito de o recibo existir no histórico (CL-05A §7, P1; CO-02 §1). Com expiração, isso deixa de bastar. **Superado por este §9.2 onde o texto supõe que o recibo existe para sempre.** Requisito, igual ao R-1 e ao R-2 da CL-10 §14.4:

1. um `op_id` já usado **não pode ser aceito de novo** depois de o recibo expirar;
2. um `FAILED` expirado **continua vetando** a release (a P1 segue pendente com o Owner, DEC-17: o requisito vale para a baseline de hoje e para a proposta);
3. o estado intermediário da expiração (marcador, versão não corrente) **não pode** tornar a unidade ilegível nem virar "ausência aceita".

**Mecanismo a definir pela implementação, com o requisito acima.** Enquanto não estiver provado, nenhum recibo é autorizado a expirar.

### 9.3 Registros que o recovery lê antes de expirar `[OWNER]` (requisito)

Para cada release da janela de retenção, o recovery de HOM passa a exigir (requisito desta emenda, não descrição do que `recovery_target` lê hoje), no mínimo, o recibo `PROMOTED` de cada unidade (A2-16), o registro da release, a aprovação, o plano de cópia e as evidências obrigatórias. O registro da release (`v2/HOM/releases/`) fica fora da lifecycle (CL-10 §14.3). Idade isolada não os preserva. Vale o **sinal de elegibilidade** da CL-10 §14.5: gravado e lido de volta, só depois de a release sair da janela de retenção das três; **sinal ausente, ilegível ou inconsistente é fail-closed e nada expira**. O recovery lê o mesmo sinal e **recusa** o alvo cujos registros obrigatórios faltem, com causa nomeada.

Ficam fora da lifecycle, e portanto sempre disponíveis ao recovery: `v2/HOM/state/` (estado corrente e `promotion-lock.json`) e o bucket do Terraform State.

### 9.4 Closure ECR de cada release da janela de retenção `[OWNER]` (requisito)

O recovery de uma release lê a closure **inteira**: índice multi-arquitetura, filhos `amd64` e `arm64`, assinaturas, SBOM, attestations e todos os referrers (CL-13 §15.4, C-2). Closure incompleta, marca ausente ou inconsistente: o recovery é recusado e a closure é tratada como retida (C-7). A tag `stable` continua a única autoridade da release ativa; a marca de retenção não é autoridade (C-5).

### 9.5 Aceitação do recovery

1. Dentro da janela de retenção: recovery da **segunda e da terceira** release, com recibo, aprovação, plano de cópia, evidências e closure completos, tem o plano aceito.
2. Fora da janela de retenção (a quarta): o plano é recusado com causa nomeada, sem escrita.
3. Sinal de elegibilidade ausente ou corrompido: nada expirou, e o plano de uma release da janela de retenção continua possível; se um registro obrigatório faltar, o plano é recusado.
4. Um recibo expirado e coberto pelo §9.2 **não reabre** o `op_id` nem a release `FAILED`.
5. Mutante: remover o registro durável, o sinal ou a leitura da closure completa faz o teste falhar.

### 9.6 O que não muda

`PlanRecovery` continua com escopo de release inteira e HOM nunca aceita escopo parcial (§3.5). P1, P2 e P3 continuam pendentes com o Owner (DEC-17). Identidade, role, janela de execução e executor do recovery continuam pendência nominal (KI-31 mantém `RECOVER` indisponível). Nenhuma permissão muda e nenhuma operação AWS é autorizada.

### 9.7 Conflitos reconciliados

- **KI-28 × RD-06(b):** sem conflito. A janela de retenção (decidida) é distinta da janela de execução do recovery (pendência nominal, §5.2). A frase "até a KI-28 fixar a janela" é da KI-41, não deste documento.
- **KI-28 × RD-02(b):** o veto e o `op_id` deixam de depender só de o recibo existir (§9.2).
- **D4 e CL-12:** sem conflito (CL-10 §14.10).
