# Cenários adicionais da CL-05B — N1–N4 (suplemento ao KI-02)

| Informação | Valor |
| --- | --- |
| Data | 2026-10-19 |
| Frente | V2-00, Kiro (contratos e cenários) |
| Referência | CL-05A consolidado em `3673ebc:docs/engineering/contrato-casos-de-uso-cl-05.md` (revisão cruzada); versão anterior em `fda8d76` |
| Alinhamento | Primeiro incremento **I1** (§9 do CL-05A): `PlanPromotion` DEV+HOM só leitura; `ExecutePromotion` só DEV; `ReconcileOperation` DEV com `inspect`/`repair` de metadados |
| Fontes de contrato | CL-05A §3 (casos de uso), §4 (sequência e admissão), §5 (falhas, indeterminação, reconciliação), §6 (lacunas G1–G6), §7 (propostas P1–P3), §9 (I1), §10 (rastreabilidade) |
| Estado | **PROPOSTA.** Nada implementado. N1, N2, N3, N4 são identificadores **provisórios** do suplemento; N4a/N4b são **variantes** de N4, não IDs adicionais |

Este documento registra os quatro cenários que o §10 do CL-05A pede ao Kiro para catalogar, já alinhados ao que o incremento I1 estabelece e ao que ele adia. **Não** altera `catalog.json`, os 73 cenários existentes, suas classificações ou seus testes de rastreabilidade — a incorporação coordenada é do integrador. "Teste com fake" significa teste de caso de uso com portas em memória e falhas injetadas, verificado pelo **registro de chamadas**; nenhum caso de uso existe ainda, então nada aqui é implementado.

## Convenções

- **Campos congelados pela identidade da operação** (CL-05A §1 D-IDENTITY, §3, §4): `op_id` = ação + run operacional + attempt; e a `Operation(op_id, environment, release.ref, release.units)`. São imutáveis para um `op_id`.
- **Campos derivados/recalculados** (CL-05A §3 `PlanPromotion`, §4 fase 0): as `EligibilityDecision` por unidade e seus **motivos**, mais o vencedor de `select`. São recomputados sobre o estado atual sob a trava e podem mudar legitimamente entre plano e replano — inclusive por efeito da própria operação.
- **Autoridade canônica** (CL-05A §1 D-TERMINAL, §4 fase 5): um recibo terminal create-once por (ambiente, unidade, operação). A evidência derivada **nunca decide**.
- **Admissão** (CL-05A §4): uma unidade entra na operação com o **primeiro hold gravado com `operation = op_id`**. Antes disso nada durável existe; recusas aparecem só no relatório.
- **Limite I1 para evidência (G2 adiado):** sem o método de leitura de evidência (CL-05A §6 G2), a reconciliação para em `PROMOTED_UNVERIFIED`; `COMPLETE` **nunca** é afirmado e nenhum hold é liberado com base em evidência não conferida.

---

## N1 — Ambiguidade entre produtores

- **Caso de uso / incremento:** `PlanPromotion`, I1 (DEV e HOM, só leitura).
- **Pré-condições:** policy habilitada; ≥2 produtores aceitos em `PolicyProvider.accepted_producers`; os candidatos são listados por produtor, cada um como `ReleaseRef` qualificada; para o mesmo `environment`, `select` deixa no máximo um vencedor por produtor e resultam **≥2 vencedores de produtores diferentes**; sem `requested`; watermarks não desempatam.
- **Ação:** `PlanPromotion` lê fatos pelas portas e chama `evaluate`/`evaluate_units`/`select`. Nenhuma falha injetada — a condição é a coexistência de vencedores de produtores distintos.
- **Resultado esperado:** `status = AMBIGUOUS` para o ambiente inteiro; o plano lista os vencedores e **não é executável**; sem desempate por primeiro/último/data/repositório; a ordem de saída de `select` é só apresentação (CL-05A §3 `PlanPromotion`, "Ambiguidade").
- **Chamadas permitidas:** `Clock.now`; `PolicyProvider.promotion`/`accepted_producers`/`quarantined`; `ReleaseRecords.release_ids`/`release`/`approval`; `UnitStates.read`; `ImageRegistry.read_stable`; `TerminalReceipts.history`; regras `evaluate`/`evaluate_units`/`select`.
- **Chamadas proibidas:** qualquer escrita — `UnitStates.write`, `ImageRegistry.write_stable`/`copy_image`, `TerminalReceipts.create`/`record`; qualquer escolha implícita de vencedor.
- **Evidência observável no teste:** o registro de chamadas mostra **zero** escritas; a saída traz ≥2 vencedores de produtores distintos e `status=AMBIGUOUS`; **nenhuma** `Operation` é emitida (não há plano executável).
- **Interfaces necessárias:** nenhuma nova. `PlanPromotion` já define `AMBIGUOUS` e as regras da CO-02 produzem ≤1 vencedor por produtor.
- **Limite do I1:** depende apenas de CO-02 integrada; não toca nenhuma capacidade adiada. Cobre a ambiguidade já apontada no §10 do CL-05A sem ID.

---

## N2 — Execução cujo contexto do executor não coincide (G1 como responsabilidade do executor confiável)

- **Caso de uso / incremento:** `ExecutePromotion`, I1 (só DEV).
- **Pré-condições:** existe um plano `EXECUTABLE`; o **contexto do executor (G1)** — `environment`, `op_id` e o resultado **confirmado** dos gates globais (`global_gates_passed`) — está **ausente, não booliano, ou incoerente** com o plano. A verificação ocorre sob a trava (CL-05A §3 `ExecutePromotion`, §4 fase 0, §6 G1).
- **Ação:** chamar `ExecutePromotion` com contexto que não coincide com o plano, ou com `global_gates_passed` ausente/não booleano/falso.
- **Resultado esperado:** execução recusada **antes do passo 1 (GATES)**; tentativa `ENCERRADA(causa)`, todas as unidades `NÃO_INICIADA`, **sem efeito** (CL-05A §5.2, linha "antes do passo 1"). `global_gates_passed` falso bloqueia a release inteira (A2-13); ausente/não booleano aborta.
- **Chamadas permitidas:** o replanejamento de leitura sob a trava (as portas de leitura de `PlanPromotion`) e a conferência de coerência do contexto. Nada mais.
- **Chamadas proibidas:** `ArtifactVerifier.verify`, `ImageRegistry.write_stable`/`copy_image`, `UnitStates.write`, `TerminalReceipts.create`/`record` — nenhuma.
- **Evidência observável no teste:** o registro de chamadas prova **nenhuma** escrita e **nenhum** gate executado; o relatório traz a causa (contexto ausente/incoerente ou gate global não confirmado).
- **Limitação preservada (G1 não resolvido):** a verificação é de **coerência** do contexto com o plano — nunca prova de que a exclusão real de escritores foi aplicada. G1 é **responsabilidade do executor confiável** (o ponto de entrada da V2), não do caso de uso: ele roda sob a trava global com a identidade de execução da V2, com os escritores da V1 suspensos e sem outra credencial de escrita em uso. A trava do Actions **não** exclui escritores fora dela (G01-03); essa parte da garantia é organizacional, não técnica. Nenhum tipo, documento ou booleano é tratado como prova de exclusão. O teste com fake **valida só coerência e recusa** e **não** comprova exclusão AWS real.
- **Interfaces necessárias:** nenhuma mudança de assinatura. O contrato de G1 (contexto do executor, incl. `global_gates_passed` como resultado confirmado dos adaptadores do ambiente) permanece pendência aberta do §6/§8.
- **Limite do I1:** precondição documentada de `ExecutePromotion` e do `repair`, testada **só sobre fakes**; nenhuma execução real antes de a V2-03 definir a exclusão operacional.

---

## N3 — Plano obsoleto (replano divergente sob a trava)

- **Caso de uso / incremento:** `ExecutePromotion`, I1 (só DEV).
- **Pré-condições:** plano `EXECUTABLE` emitido; entre o plano e a execução, o estado mudou de forma a alterar o replanejamento sob a trava (novo candidato, mudança de aprovação, quarentena, watermark).
- **Ação:** ao executar, o replanejamento sob a trava (§4 fase 0) **não é idêntico** ao plano.
- **Resultado esperado:** resultado `STALE`, **sem efeito** (CL-05A §3 `ExecutePromotion`; §5.2 "antes do passo 1: plano obsoleto"). Não promove o plano velho nem promove automaticamente o novo vencedor.
- **Campos comparados plano × replano (conforme o contrato, §3/§4 fase 0):** o replano é idêntico ao plano em
  1. **vencedor** (a `Release`/`ReleaseRef` selecionada, qualificada pelo produtor);
  2. **unidades** (`release.units` da `Operation`);
  3. **decisões por unidade** (`EligibilityDecision`);
  4. **motivos** de cada decisão.
  Diferença em **qualquer um** ⇒ `STALE`. A ordem de apresentação de `select` **não** entra. Não há novo modelo de plano nem campos adicionais.
- **Distinção de N4:** esta comparação é sobre os campos **derivados/recalculados** (vencedor, decisões, motivos) sob o estado atual. É diferente da **identidade permanente da operação** de N4 (`op_id` + `release.ref` + `release.units` congelados). Um replano pode divergir legitimamente nas decisões/motivos — inclusive por efeito da própria operação — sem que isso seja reutilização indevida de `op_id`.
- **Chamadas permitidas:** o replanejamento de leitura sob a trava. Nada durável.
- **Chamadas proibidas:** gates, `copy_image`, holds, `write_stable`, recibo, estado.
- **Evidência observável no teste:** o registro de chamadas prova replanejamento + **zero** escritas; a saída `STALE` carrega o diff plano×replano (em vencedor/unidades/decisões/motivos) como justificativa.
- **Interfaces necessárias:** nenhuma nova; `ExecutePromotion` já contratualiza o replano-sob-trava e o `STALE`.
- **Limite do I1:** depende apenas de CO-02 integrada.

---

## N4 — `op_id` reutilizado

N4 separa **o que a identidade da operação congela** do **que é recalculado**, e distingue reutilização indevida de operação legítima ainda incompleta. Um hold criado **pela própria operação** pode mudar a elegibilidade no replano; isso **não** comprova reutilização indevida do `op_id`.

**Campos congelados (imutáveis para o `op_id`):** a ação, o run operacional e o attempt que compõem o `op_id`; e `(environment, release.ref, release.units)` da `Operation`. **Campos derivados (recalculados):** as decisões de elegibilidade e seus motivos, que mudam com o estado atual — incluindo o estado que a própria operação já escreveu.

### N4a — repetição com conteúdo imutável confirmado idêntico (reconhecimento idempotente)

- **Caso de uso / incremento:** `ExecutePromotion`, I1 (só DEV); fronteira do recibo create-once (§4 fase 5) e da evidência derivada (§4 fase 6).
- **Camada à qual N4a se aplica:** **somente** registros imutáveis create-once (recibo terminal canônico; evento derivado). **Não** se aplica a holds e estados mutáveis (`UnitStates`), que não usam create-once.
- **Pré-condições:** uma mesma execução, sob a mesma trava, com o mesmo `op_id`, repete um passo create-once; o objeto proposto é **idêntico byte a byte**, inclusive `completed_at` (retry interno — §5.2 "retry interno").
- **Ação:** repetir `TerminalReceipts.create`/`record` com o mesmo objeto.
- **Resultado esperado:** reconhecimento idempotente — `ALREADY_PRESENT`, ou leitura de um recibo idêntico, é aceito e a execução segue sem criar nada novo. O recibo existente é lido e passado como `existing`.
- **Regra de refino (imutável × mutável):** bytes idênticos a um **estado antigo** **não** autorizam replay sobre um **estado corrente diferente**. Escrita em `UnitStates` (holds/estados finais) nunca é blind-write por igualdade a um snapshot histórico: só ocorre re-derivada do recibo canônico **e** confirmada contra a leitura atual (ex.: `states_after_success` apenas se o `read_stable` atual confirmar os digests e os holds forem da própria operação — §5.3).
- **Limite de confirmação (G2 adiado):** `ALREADY_PRESENT` prova **apenas** que aquela chave tem conteúdo idêntico; **não** prova a ausência de um evento contraditório em outra chave. Sem G2 não se lê o conjunto de eventos, então `COMPLETE` não é afirmado e nenhum hold é liberado por evidência não conferida.
- **Chamadas permitidas:** `TerminalReceipts.read`/`create`/`record` só com objeto idêntico; `UnitStates.write` só com re-derivação confirmada.
- **Chamadas proibidas:** `create`/`record` de conteúdo divergente; `UnitStates.write` cego por igualdade a snapshot antigo; liberar hold sem `PROMOTED` da própria operação.
- **Evidência observável no teste:** o registro mostra `create`→`ALREADY_PRESENT` (ou `read` idêntico) com os bytes regravados iguais; e que toda escrita em `UnitStates` foi precedida de leitura do estado atual e consistente.

### N4b — identidade/conteúdo divergente × operação legítima ainda incompleta

- **Caso de uso / incremento:** `ExecutePromotion` (admissão sob a trava) → `ReconcileOperation`, I1 (DEV).
- **Pré-condições:** sob a trava, o `op_id` já possui holds e/ou recibo.
- **Distinção obrigatória:**
  - **(i) Operação legítima ainda incompleta:** os holds/recibo existentes pertencem à **mesma operação** — a identidade **congelada** coincide: mesmo `op_id`, mesma `release.ref`, mesmas `release.units`. É o caminho normal interrompido. A **mera existência de hold não prova uso indevido**, mesmo que a elegibilidade recalculada tenha mudado por efeito da própria operação. Vai à reconciliação como `INCOMPLETE`/`PROMOTED_INCOMPLETE`/`PROMOTED_UNVERIFIED` (§5.3), sem recusa "por abuso".
  - **(ii) Reutilização indevida:** a identidade **congelada** diverge — o `op_id` é reusado com `release.ref` ou `release.units` (ou ação/run/attempt) diferentes dos que os holds/recibo atestam. Aí a execução é **recusada** na admissão e encaminhada à reconciliação, **sem efeito**.
- **Critério de decisão (congelado × derivado):** a recusa olha a **identidade imutável** `(op_id, environment, release.ref, release.units)`, **não** as decisões/motivos recalculados. Decisões diferentes sobre o mesmo alvo congelado = (i) incompleta legítima; alvo congelado diferente = (ii) reuso indevido.
- **Resultado esperado:** (i) classificação de reconciliação sem conclusão forçada e sem escrita de promoção; (ii) recusa + roteamento à reconciliação, sem efeito; nunca sobrescreve o terminal; um `FAILED` nunca vira `PROMOTED`.
- **Chamadas permitidas:** leituras de admissão/classificação; no `repair`, só o permitido pelo §5.3 (metadados derivados de um `PROMOTED`/`FAILED` da própria operação).
- **Chamadas proibidas:** criar recibo de outra operação; liberar hold sem o `PROMOTED` da própria operação; `write_stable`; declarar concluída uma interrupção cuja autoridade falta.
- **Evidência observável no teste:** o registro distingue os dois ramos pela comparação da identidade congelada e prova que, em ambos, **nenhuma** escrita de promoção ocorre antes da classificação.
- **Interfaces necessárias:** nenhuma nova para a mecânica; a detecção robusta de **evento contraditório** depende de G2 (adiado). No I1, a reconciliação para em `PROMOTED_UNVERIFIED`.
- **Limite do I1:** sem G2, não se afirma `COMPLETE` nem se conclui interrupção por evidência; a reclassificação de `INCOMPLETE` depende de operação nova explícita (`resume`) ou recovery (adiado).

---

## Conferência de A2-20 (referência cruzada, não um N; não altero sua classificação)

O §10 do CL-05A mantém `A2-20` em "I1, ReconcileOperation". Conferindo sua definição à luz do contrato consolidado, A2-20 **não** é só "dois terminais contraditórios já persistidos": é a **tentativa de registrar um resultado divergente na mesma autoridade canônica**, resolvida em três casos pela porta `TerminalReceipts`:

- **Conteúdo confirmado idêntico → reconhecimento idempotente:** `create` devolve `ALREADY_PRESENT` ou a releitura traz o mesmo objeto; a execução segue. É o mesmo princípio de N4a.
- **Conteúdo divergente → conflito:** `create` de um recibo diferente do já decidido retorna `RecordConflict`; o terminal existente prevalece e um `FAILED` nunca vira `PROMOTED`. Classe `CONFLICT` na reconciliação (§5.3).
- **Conteúdo ainda não confirmado → indeterminação:** `Indeterminate`/`AccessDenied` encerram a tentativa; sem releitura confirmada não há resultado. Nunca vira sucesso, falha ou ausência (§5.1).

Distinção recibo × evento derivado: a contradição que A2-20 impede é no **recibo terminal canônico** (a autoridade). Divergência em **evento derivado** não decide nada — é evidência subordinada ao recibo, e no I1 sequer é lida (G2 adiado): `ALREADY_PRESENT` em `record` prova só aquela chave, não a ausência de um evento contraditório em outra. Esta é uma correção à minha caracterização anterior ("dois terminais já persistidos coexistindo"), alinhada ao §1 D-TERMINAL e ao §5 do CL-05A. **Não** proponho mudar a classificação de A2-20 no `catalog.json` — isso é incorporação do integrador.

---

## Diferenças em relação à proposta anterior (sobre `fda8d76`)

| Ponto | Antes (`fda8d76`, minhas propostas) | Agora (`3673ebc`, I1) |
| --- | --- | --- |
| Reconciliação | permitia afirmar `COMPLETE` e liberar holds com `ALREADY_PRESENT` | **I1 adia G2:** para em `PROMOTED_UNVERIFIED`; `COMPLETE` nunca afirmado; nenhum hold liberado por evidência não conferida |
| N2 | "atestação de exclusão" verificada quanto à coerência | **contexto do executor (G1)** — `environment`, `op_id`, `global_gates_passed` confirmado — como responsabilidade do **executor confiável**; fake só valida coerência/recusa, não exclusão AWS real |
| A2-20 | "dois terminais contraditórios já persistidos" | **tentativa de resultado divergente na mesma autoridade canônica**, com split idêntico/divergente/indeterminado e recibo ≠ evento derivado |
| N4 | distinção identidade × hold presente | separa **campos congelados** (`op_id`+`release.ref`+`release.units`) de **derivados** (decisões/motivos); hold da própria operação pode mudar elegibilidade e **não** prova reuso indevido |
| Retry | retry de etapa citado | recibo idêntico **não** autoriza repetir o caminho completo de efeitos; estado mutável não usa create-once e não recebe replay cego de snapshot antigo |
| N3 | "vencedor/decisões mudaram" | campos exatos do contrato: **vencedor, unidades, decisões, motivos**; explicitamente distinto da identidade permanente de N4 |

## Pendências concretas (do §6/§7/§8 do CL-05A; não resolvidas aqui)

- **CO-02** integrada com as correções **B** (escopo da operação de promoção) e **R1** (seleção DEV com isolamento) — pré-requisito do I1.
- **G1** — exclusão operacional real (lease/fencing, A.4); no I1 só precondição sobre fakes. Preservado como responsabilidade do executor confiável.
- **G2** — leitura de evidência em `TerminalReceipts`; sem ela, reconciliação para em `PROMOTED_UNVERIFIED`, sem `COMPLETE`, sem emissão de `STARTED`.
- **P1 (D-FAILED)**, **P2 (`FAILED(HOLDS)`)**, **P3 (`FAILED(GATES)`/`FAILED(COPY)`)** — decisões do owner; I1 usa o baseline de cada uma.
- **IDs definitivos de N1–N4** no KI-02 e sua incorporação coordenada ao `catalog.json` e ao teste de rastreabilidade — do integrador. Enquanto não houver ID, estes testes existem sem ID e ficam fora do teste de rastreabilidade (CL-05A §9).
