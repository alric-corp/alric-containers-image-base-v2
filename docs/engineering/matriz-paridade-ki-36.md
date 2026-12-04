# Matriz de paridade dos cenários de falha da V2 (KI-36)

| Informação | Valor |
| --- | --- |
| Data | 2026-11-02 |
| Estado | **PROPOSTA para revisão.** Rastreia os 77 cenários do catálogo e propõe o plano de execução real. Não muda o catálogo, não dá PASS a nenhum cenário, não executa nada no ambiente real e não decide nenhuma DEC |
| Task | KI-36, Issue [#51](https://github.com/alric-corp/alric-containers-image-base-v2/issues/51); roadmap R1 e M4-05 |
| Base | `66c57a7e1cae62dac6327dbd1b247fc4311b4028`, o `develop` local desde 2026-11-02, depois do aceite do critério 4 da KI-07 |
| Autoria | Claude Code, pelo [IMPLEMENTATION_REQUEST](https://github.com/alric-corp/alric-containers-image-base-v2/issues/51#issuecomment-6585488411) de 2026-11-02 |
| Revisão | Codex, REVIEW_RESULT no SHA exato; aceite e decisões são do owner |
| Escopo de arquivos | só este documento, novo. O catálogo tem só o integrador como escritor; o que parecer necessário nele está no §9 como emenda proposta |
| Preenchimento | KI-37 ([#52](https://github.com/alric-corp/alric-containers-image-base-v2/issues/52)), em 2026-12-04: o §11 registra, por cenário, a prova hospedada que já existe. Os §0 a §10 ficam como estavam |

## 0. Como ler

### 0.1 O que a matriz é

A matriz rastreia cada cenário do [catálogo](catalogo-cenarios-falha.md) {CAT:8} {CATJ:15}. Para cada um ela diz:

- o comportamento, com o texto do próprio catálogo;
- o estágio, que é o grupo do §10 da [CL-05A](contrato-casos-de-uso-cl-05.md) {CL05:377};
- a prova offline que existe na base;
- a prova que ainda precisa ocorrer no ambiente real;
- a tarefa que a produz;
- a lacuna.

**A contagem não é percentagem de conclusão.** As contagens do §2 contam cenários. Elas não somam testes, grupos ou execuções de natureza diferente, e nenhuma delas diz quanto da V2 está pronto.

**Nenhum cenário recebe PASS aqui.** "Coberto offline" quer dizer só isto:

- um teste da base reivindica o cenário pelo nome, com a mesma regra de `test_usecases_contract.py` {TUC:54};
- o teste está verde na execução de controle do autor;
- o resultado do incremento que o contém foi aceito no escopo que o quadro registra.

Não quer dizer conformidade com S3, ECR, verificador ou AWS. O aceite da KI-06 {KI06:112} e o modelo ECR {ECRM:265} dizem o mesmo dos próprios testes.

### 0.2 Situação offline

| Situação | Significado |
| --- | --- |
| coberto | há teste na base que reivindica o cenário pelo nome, ou, no grupo da V2-00 e da CL-04, o teste que a CL-05A §10 atribui ao grupo {CL05:388}; o resultado aceito é citado na linha |
| parcial | só a regra pura tem teste com o ID; o caso de uso do estágio não existe |
| sem prova | nenhum teste reivindica o cenário. Testes relacionados, quando há, aparecem na linha e não contam |

### 0.3 Prova no ambiente real

Cada código diz o que falta além da prova offline. Um cenário pode ter mais de um.

| Código | Prova exigida | Onde se produz |
| --- | --- | --- |
| `OFF` | nenhuma prova hospedada própria: a prova offline fecha o cenário, porque ele é uma decisão sobre fatos lidos pelas portas. A semântica real dessas portas é provada nos cenários `S3` e `ECR` e nos contratos dos adapters | E0 |
| `S3` | hipótese hospedada do S3 que o cenário usa | KI-08 ([#19](https://github.com/alric-corp/alric-containers-image-base-v2/issues/19)), M3-05 {RM:101} |
| `ECR` | hipótese hospedada do ECR, do modelo ou do adapter | KI-11 fase 1 ([#9](https://github.com/alric-corp/alric-containers-image-base-v2/issues/9)) e KI-10 ([#21](https://github.com/alric-corp/alric-containers-image-base-v2/issues/21)), M3-09 {RM:105} |
| `VER` | verificador real: cosign, atestações, scan e quarentena | M1-07 {RM:73} |
| `APR` | produção da `Approval` | M2-10 {RM:90}, pela DEC-15 |
| `R2` | demonstração DEV real | M3-06 {RM:102}, que é a R2 {RM:19} |
| `HOM` | adiado: execução HOM | KI-25 ([#40](https://github.com/alric-corp/alric-containers-image-base-v2/issues/40)), M2-06 {RM:86} e M3-13 {RM:109} |
| `REC` | adiado: recovery | KI-28 ([#43](https://github.com/alric-corp/alric-containers-image-base-v2/issues/43)), M2-07 {RM:87} |
| `CUT` | adiado: exclusão real de escritores, lease e fencing | V2-03; CL-05A §8 {CL05:308} |
| `NA?` | não aplicabilidade proposta, com justificativa; só vale depois da decisão do owner (§8) | decisão do owner |

### 0.4 Citações

Uma citação tem a forma `{ALIAS:linhas}`. O alias aponta para um arquivo no objeto Git da base, então o conteúdo citado não muda. Um teste é citado como `arquivo::Classe.método` na base.

| Alias | Objeto |
| --- | --- |
| `CAT` | `V2@66c57a7:docs/engineering/catalogo-cenarios-falha.md` |
| `CATJ` | `V2@66c57a7:tests/fixtures/scenarios/catalog.json` |
| `CL05` | `V2@66c57a7:docs/engineering/contrato-casos-de-uso-cl-05.md` |
| `CO02` | `V2@66c57a7:docs/engineering/contrato-lifecycle-co-02.md` |
| `RM` | `V2@66c57a7:docs/engineering/roadmap-v2.md` |
| `QV` | `V2@66c57a7:docs/engineering/tarefas-v2-00.md` |
| `KI06` | `V2@66c57a7:docs/engineering/aceite-demonstracao-dev.md` |
| `ECRM` | `V2@66c57a7:docs/engineering/modelo-referencia-ecr-premissas.md` |
| `S3M` | `V2@66c57a7:docs/engineering/modelo-referencia-s3-premissas.md` |
| `CL10` | `V2@66c57a7:docs/engineering/contrato-ambiente-aws-cl-10.md` |
| `CL07` | `V2@66c57a7:docs/engineering/contrato-adapters-s3-cl-07.md` |
| `CL13` | `V2@66c57a7:docs/engineering/contrato-registry-ecr-cl-13.md` |
| `G2` | `V2@66c57a7:docs/engineering/contrato-evidencias-g2.md` |
| `TUC` | `V2@66c57a7:tests/unit/lifecycle/test_usecases_contract.py` |

### 0.5 Fontes fora do Git

- **Issues** lidos por GET em 2026-11-02 às 19:42Z: o #51 e as dependências de consulta do §6 dele, KI-08 (#19), KI-10 (#21), KI-11 (#9), KI-25 (#40) e KI-28 (#43). As capturas estão no pacote (§10).
- **DEC:** as do levantamento `backlog-v2-20261031T0338Z`, arquivo `decisoes-pendentes.md`. O `SHA256SUMS` do pacote, `51e0c3e360773788f33c3e7084651de683fd2d427e660802e3fb35cdc9895121`, confere em todas as entradas. Uma decisão nova só entra quando nenhuma DEC a cobre, marcada como proposta (§8).

## 1. Escopo

**Dentro**, pelo #51 §4 e pelo pedido:

- reconciliar os 77 cenários com a CL-05A §10, a G2 e os resultados aceitos, preservando os casos concluídos;
- separar, por cenário, prova offline, hipótese hospedada S3 ou ECR, HOM e recovery adiados, e não aplicabilidade justificada;
- entregar a matriz, a lista de faltas e o plano PARIDADE-EXEC.

**Fora:**

- reexecutar a auditoria da V1;
- somar contagens heterogêneas;
- afirmar que um fake ou um modelo comprova a AWS;
- tornar obrigatório um cenário externo;
- mudar o catálogo, contratos, o roadmap, o quadro, `src/`, `tests/`, `policies/` ou `.github/`;
- AWS, push, PR, merge e mudança de configuração do GitHub ou de campos do Project.

## 2. Reconciliação das contagens

Cada contagem abaixo conta cenários do catálogo, salvo quando diz outra coisa. Pela lição 3, as contagens saem do script do pacote (§10), que lê o catálogo e os testes da base. Os casos de borda ficam explícitos:

- um cenário reivindicado por mais de um arquivo conta uma vez em cada arquivo;
- um cenário sem teste conta como "sem prova";
- os testes do grupo V2-00 e CL-04 não levam o ID no nome;
- um teste relacionado que não reivindica o cenário não conta.

**Catálogo.** São 77: 50 de lifecycle, 20 da matriz A.2, 3 do G01 e 4 do suplemento da CL-05B {CAT:8}. O `catalog.json` declara o mesmo total {CATJ:15}, e a matriz do §3 tem uma linha por cenário. O catálogo não inventa cenário para fechar contagem {CAT:34}, e esta matriz também não.

**Estágios da CL-05A §10.** Cada cenário está num único grupo {CL05:377}, e a matriz usa o mesmo grupo:

| Estágio | Cenários |
| --- | --- |
| I1, PlanPromotion | 17 |
| I1, ExecutePromotion em DEV | 18 |
| I1, ReconcileOperation | 4 |
| adiado, execução HOM | 2 |
| adiado, PlanRecovery | 6 |
| só regras (CO-02) | 8 |
| adapter S3, ECR ou verificador | 9 |
| produção de aprovação | 4 |
| cutover, lease e runbook | 6 |
| V2-00 ou CL-04 | 3 |

**Situação offline:** 50 cobertos, 5 parciais e 22 sem prova. Os três valores se excluem, e cada cenário tem um.

**Testes que reivindicam cenários pelo nome**, na base. Aqui a unidade é o cenário reivindicado por arquivo, não o teste:

- `test_rules.py`: 43, os três grupos da CO-02 {CO02:77-79};
- `test_usecases.py`: 39, os grupos I1 {CL05:410};
- `test_dev_isolation_acceptance.py`: 10, da KI-06.

Um cenário pode estar em mais de um arquivo; por isso esses números não se somam.

**Prova no ambiente real.** 22 cenários são só `OFF`; 53 têm ao menos um código além de `OFF` e `NA?`; e 2 têm só `NA?`. A soma dá 77. Por código, cada cenário conta uma vez em cada código que tem: `S3` 12, `ECR` 15, `VER` 8, `APR` 5, `R2` 7, `HOM` 6, `REC` 8, `CUT` 6 e `NA?` 3. Esses números não se somam.

**G2.** O contrato da G2 cita o `A2-20` {G2:8}, o `LC-34` {G2:266} e o `A2-09` {G2:676}. O G2.1, o G2.2A e o G2.2B foram aceitos tecnicamente no escopo local simulado {QV:28}. A G2 não forma grupo próprio no §10, e a matriz registra esses cenários no estágio I1 do §10, com a G2 no contrato (§3).

**Controle do autor.** A suíte da base passa com 752 testes, OK e 0 skips em 3.12.13 e 3.15.0. Os 274 testes dos módulos citados passam em 3.12.13. É controle: nenhum teste lê este documento.

## 3. Matriz cenário → contrato → evidência → ambiente → tarefa

**Contrato de cada estágio.** A coluna "Estágio" fixa o contrato da linha:

| Estágio | Contrato | Evidência offline aceita |
| --- | --- | --- |
| I1, PlanPromotion; I1, ExecutePromotion em DEV; I1, ReconcileOperation | CL-05A §9 e CO-02; G2 na reconciliação | CL-05B {QV:27}, CO-02 {QV:24}, G2 {QV:28}, KI-06 {QV:33} |
| só regras (CO-02) | CO-02 §5 {CO02:77} | CO-02 {QV:24} |
| adiado, execução HOM | KI-25, a definir; CL-05A §8 | nenhuma |
| adiado, PlanRecovery | KI-28, a definir; CL-05A §7 e §8 | só a regra, CO-02 {QV:24} |
| adapter S3, ECR ou verificador | CL-06 e CL-07 (S3), CL-13 (ECR), CL-14 (verificador) | nenhuma que reivindique o cenário |
| produção de aprovação | CL-12, a definir; DEC-15 | nenhuma |
| cutover, lease e runbook | ADR-0011 A.4, OPEN {CAT:143} | nenhuma |
| V2-00 ou CL-04 | CO-01 e CL-04 | CO-01 {QV:18}, CL-04 {QV:25} |

**Colunas.** "Prova offline na base" cita os arquivos de teste e o resultado aceito de cada um; a lista completa de métodos por cenário está no pacote (§10). "Prova no ambiente real" usa os códigos do §0.3. "Tarefa" nomeia quem produz a prova que falta. "Lacuna" diz o que falta, ou "nenhuma no escopo offline".

### 3.1 Lifecycle (50)

| ID | Comportamento (catálogo) | Estágio (CL-05A §10) | Prova offline na base | Prova no ambiente real | Tarefa | Lacuna |
| --- | --- | --- | --- | --- | --- | --- |
| `LC-01` | A is selected while newer B has not completed its own soak | I1, PlanPromotion | coberto: `test_rules.py`, `test_usecases.py`; CO-02 integrada (`ac55cc4`); I1 aprovado tecnicamente no escopo local simulado (`aba2095`) | `OFF` | CO-02, CL-05B | nenhuma no escopo offline; decisão pura sobre fatos lidos pelas portas |
| `LC-02` | Soak begins at dev approval and cannot be shortened | só regras (CO-02) | coberto: `test_rules.py`; CO-02 integrada (`ac55cc4`) | `OFF` | CO-02 | nenhuma no escopo offline; o relógio vem da porta (CL-08) |
| `LC-03` | Unapproved or incomplete consumer results never authorize | produção de aprovação | sem prova | `APR` | M2-10; CL-12 | não há produtor de `Approval` nem teste com o ID; depende da DEC-15 |
| `LC-04` | Partial pair wrong source and ambiguous identity are rejected | só regras (CO-02) | coberto: `test_rules.py`; CO-02 integrada (`ac55cc4`) | `OFF` | CO-02 | nenhuma no escopo offline |
| `LC-05` | Recovery hold and monotonic high watermark | só regras (CO-02) | coberto: `test_rules.py`; CO-02 integrada (`ac55cc4`) | `OFF` | CO-02 | nenhuma no escopo offline |
| `LC-06` | Already promoted is an idempotent skip | I1, PlanPromotion | coberto: `test_rules.py`, `test_usecases.py`; CO-02 integrada (`ac55cc4`); I1 aprovado tecnicamente no escopo local simulado (`aba2095`) | `OFF` | CO-02, CL-05B | nenhuma no escopo offline; as leituras de `stable` e do estado são cobertas por LC-31 e LC-35 |
| `LC-07` | Release units cover node companions and full catalog | V2-00 ou CL-04 | coberto: `test_release_units_contract.py`, sem o ID no nome; CO-01 integrada (`ad945be`) | `OFF` | CO-01 | nenhuma no escopo offline; o teste não leva o ID no nome |
| `LC-08` | Target policy never splits or promotes unlisted frameworks | I1, PlanPromotion | coberto: `test_rules.py`, `test_usecases.py`; CO-02 integrada (`ac55cc4`); I1 aprovado tecnicamente no escopo local simulado (`aba2095`) | `OFF` | CO-02, CL-05B | nenhuma no escopo offline; decisão sobre a policy registrada |
| `LC-09` | Dev soak begins at validation and preserves monotonicity | só regras (CO-02) | coberto: `test_rules.py`; CO-02 integrada (`ac55cc4`) | `OFF` | CO-02 | nenhuma no escopo offline |
| `LC-10` | Second tag failure leaves all members held without success receipt | I1, ExecutePromotion em DEV | coberto: `test_rules.py`, `test_usecases.py`; CO-02 integrada (`ac55cc4`); I1 aprovado tecnicamente no escopo local simulado (`aba2095`) | `OFF`, `ECR` | CO-02, CL-05B; KI-10 | a falha da segunda escrita de tag vem de fake; o mapeamento das respostas de erro reais do `put-image` para as portas depende do adapter ECR |
| `LC-11` | All holds are durable before first write | I1, ExecutePromotion em DEV | coberto: `test_rules.py`, `test_usecases.py`; CO-02 integrada (`ac55cc4`); I1 aprovado tecnicamente no escopo local simulado (`aba2095`) | `OFF`, `S3`, `R2` | CO-02, CL-05B; KI-08; M3-06 | a ordem hold → escrita está provada no registro de chamadas; a durabilidade real dos holds antes do primeiro `PutImage` não foi observada |
| `LC-12` | Final readback failure never marks promoted | I1, ExecutePromotion em DEV | coberto: `test_dev_isolation_acceptance.py`, `test_rules.py`, `test_usecases.py`; KI-06 integrada (`f4cb616`); CO-02 integrada (`ac55cc4`); I1 aprovado tecnicamente no escopo local simulado (`aba2095`) | `OFF`, `ECR` | CO-02, CL-05B, KI-06; KI-10 | o read-back divergente vem de fake e do modelo; o read-back real do `stable` depende do adapter ECR |
| `LC-13` | Recovery keeps holds and preserves newest seen release | só regras (CO-02) | coberto: `test_rules.py`; CO-02 integrada (`ac55cc4`) | `OFF`, `REC` | CO-02; KI-28 | a regra está provada; o uso dela por um recovery real depende do M2-07 |
| `LC-14` | Copy trust and scan failures cannot move any stable tag | adiado, execução HOM | sem prova | `HOM`, `ECR`, `VER` | KI-25, M2-06, M3-13; M1-07 | não há caso de uso HOM nem teste com o ID; a cópia e o verificador reais também faltam |
| `LC-15` | Recovery requires successful prior hom promotion | adiado, PlanRecovery | parcial: `test_rules.py`; CO-02 integrada (`ac55cc4`) | `REC` | CO-02; KI-28, M2-07 | só a regra `recovery_target` tem teste; o `PlanRecovery` não existe e depende da DEC-17 |
| `LC-16` | Stable write uses exact original manifest and checks remote digest | adapter S3, ECR ou verificador | sem prova | `ECR` | CO-08; KI-10, KI-11 | não há adapter ECR (CO-08 não iniciada) nem teste com o ID; o modelo do KI-07 tem as primitivas de escrita do índice |
| `LC-17` | Dev validation persists identity and resumes after soak without rebuild | produção de aprovação | sem prova | `APR`, `R2` | M2-10; CL-12; M3-06 | não há produtor de `Approval` nem teste com o ID; depende da DEC-15 |
| `LC-18` | Dev delayed scan or trust failure cannot write stable | I1, ExecutePromotion em DEV | coberto: `test_dev_isolation_acceptance.py`, `test_usecases.py`; KI-06 integrada (`f4cb616`); I1 aprovado tecnicamente no escopo local simulado (`aba2095`) | `OFF`, `VER` | CL-05B, KI-06; M1-07 | o scan atrasado e a falha de trust vêm de fake; o atraso real do scan é do verificador (CL-14) |
| `LC-19` | Failed dev approval persistence is reported and retried by exact identity | produção de aprovação | sem prova | `APR`, `S3` | M2-10; CL-12; KI-08 | não há produtor de `Approval` nem teste com o ID; a persistência é um registro create-once (CL-12) |
| `LC-20` | Optional access denied is not treated as no release | I1, PlanPromotion | coberto: `test_usecases.py`; I1 aprovado tecnicamente no escopo local simulado (`aba2095`) | `OFF`, `S3` | CL-05B; KI-08 | a recusa de `AccessDenied` como ausência está provada sobre portas em memória e o modelo S3; o 403 real e a distinção 403 × 404 pela permissão de listagem não foram observados |
| `LC-21` | Changed immutable record is rejected | adapter S3, ECR ou verificador | sem prova; relacionados sem o ID: `test_conflicting_create_preserves_original`, `test_distinct_valid_unicode_conflicts_and_identical_content_remains_idempotent` | `S3` | CL-06, CO-03; KI-08 | não há teste com o ID; os testes de conflito do adapter de recibos são relacionados e não reivindicam o cenário |
| `LC-22` | Spdx requires verified original predicate and exact subject | adapter S3, ECR ou verificador | sem prova | `VER` | CL-14, M1-07 | não há verificador real nem teste com o ID |
| `LC-23` | Copy includes referrers and legacy attachments without build | adapter S3, ECR ou verificador | sem prova | `ECR`, `HOM` | CO-08, KI-25, M2-06 | não há cópia entre contas nem teste com o ID; o modelo do KI-07 cobre referrers (E-27 a E-29) |
| `LC-24` | Missing dev approval is rejected before any copy | I1, PlanPromotion | coberto: `test_rules.py`, `test_usecases.py`; CO-02 integrada (`ac55cc4`); I1 aprovado tecnicamente no escopo local simulado (`aba2095`) | `OFF`, `APR` | CO-02, CL-05B; M2-10 | a aprovação vem de fake; quem a produz depende da DEC-15 |
| `LC-25` | Divergent hom manifest for the same release is rejected | adapter S3, ECR ou verificador | sem prova | `ECR`, `HOM` | CO-08, KI-25, M2-06 | não há adapter ECR nem HOM, e não há teste com o ID |
| `LC-26` | Target tag resolving to another digest blocks the release | adapter S3, ECR ou verificador | sem prova | `ECR` | CO-08; KI-10 | não há adapter ECR nem teste com o ID |
| `LC-27` | Quarantined digest is rejected before copy | I1, PlanPromotion | coberto: `test_rules.py`, `test_usecases.py`; CO-02 integrada (`ac55cc4`); I1 aprovado tecnicamente no escopo local simulado (`aba2095`) | `OFF`, `VER` | CO-02, CL-05B; M1-07 | a lista de quarentena vem de fake; a fonte real é do verificador (CL-14) |
| `LC-28` | One corrupted dev record stops selection instead of splitting | I1, PlanPromotion | coberto: `test_rules.py`, `test_usecases.py`; CO-02 integrada (`ac55cc4`); I1 aprovado tecnicamente no escopo local simulado (`aba2095`) | `OFF` | CO-02, CL-05B | nenhuma no escopo offline; o registro inválido vira `RecordIntegrityError` pelo codec, sem serviço |
| `LC-29` | Failed gate never reports promotion to operational health | I1, ExecutePromotion em DEV | coberto: `test_usecases.py`; I1 aprovado tecnicamente no escopo local simulado (`aba2095`) | `OFF`, `VER` | CL-05B; M1-07 | o gate reprovado vem de fake; o relatório de saúde operacional da V2 ainda não existe (M4) |
| `LC-30` | Explicit rerun of a completed promotion is refused without copy | I1, PlanPromotion | coberto: `test_rules.py`, `test_usecases.py`; CO-02 integrada (`ac55cc4`); I1 aprovado tecnicamente no escopo local simulado (`aba2095`) | `OFF` | CO-02, CL-05B | nenhuma no escopo offline |
| `LC-31` | Stable changed outside the factory blocks before holds and writes | I1, PlanPromotion | coberto: `test_rules.py`, `test_usecases.py`; CO-02 integrada (`ac55cc4`); I1 aprovado tecnicamente no escopo local simulado (`aba2095`) | `OFF`, `ECR` | CO-02, CL-05B; KI-11, KI-10 | o `stable` alterado fora da fábrica vem de fake; a leitura real do digest de `stable` depende do adapter ECR (CO-08, não iniciada) |
| `LC-32` | Persistent ambiguous readback keeps every member held | I1, ExecutePromotion em DEV | coberto: `test_dev_isolation_acceptance.py`, `test_rules.py`, `test_usecases.py`; KI-06 integrada (`f4cb616`); CO-02 integrada (`ac55cc4`); I1 aprovado tecnicamente no escopo local simulado (`aba2095`) | `OFF`, `ECR` | CO-02, CL-05B, KI-06; KI-10, KI-11 | o read-back indeterminado vem de fake; as respostas reais de throttling e de erro do ECR não foram observadas |
| `LC-33` | Abrupt interruption after one member leaves holds and no pass | I1, ReconcileOperation | coberto: `test_rules.py`, `test_usecases.py`; CO-02 integrada (`ac55cc4`); I1 aprovado tecnicamente no escopo local simulado (`aba2095`) | `OFF`, `S3` | CO-02, CL-05B, G2; KI-08 | a interrupção é simulada; uma interrupção real do runner não foi exercida |
| `LC-34` | Metadata failure after the tag writes re holds the pair | I1, ExecutePromotion em DEV | coberto: `test_dev_isolation_acceptance.py`, `test_rules.py`, `test_usecases.py`; KI-06 integrada (`f4cb616`); CO-02 integrada (`ac55cc4`); I1 aprovado tecnicamente no escopo local simulado (`aba2095`) | `OFF`, `S3` | CO-02, CL-05B, KI-06; KI-08 | a perda da resposta do evento está provada sobre o modelo S3; a resposta perdida real e o 403 real no `GetObject` de confirmação não foram observados |
| `LC-35` | Readback failures are never treated as no stable | I1, ExecutePromotion em DEV | coberto: `test_dev_isolation_acceptance.py`, `test_rules.py`, `test_usecases.py`; KI-06 integrada (`f4cb616`); CO-02 integrada (`ac55cc4`); I1 aprovado tecnicamente no escopo local simulado (`aba2095`) | `OFF`, `ECR` | CO-02, CL-05B, KI-06; KI-10, KI-11 | a ausência confirmada e as falhas do read-back vêm de fake e do modelo, e não há adapter ECR (CO-08); nenhuma resposta real foi observada: nem `ImageNotFoundException`, que é ausência, nem `RepositoryNotFoundException`, 403, throttling e resposta ilegível, que não são |
| `LC-36` | Interruption between manifest and writes completes exactly once | adiado, execução HOM | sem prova | `HOM`, `ECR` | KI-25, M2-06, M3-13 | não há caso de uso HOM nem teste com o ID |
| `LC-37` | Receipt bound to other content is not a recovery target | adiado, PlanRecovery | parcial: `test_rules.py`; CO-02 integrada (`ac55cc4`) | `REC` | CO-02; KI-28, M2-07 | só a regra tem teste; o `PlanRecovery` não existe |
| `LC-38` | Expired bytes invalid trust or new vulnerability block recovery | adiado, PlanRecovery | sem prova | `REC`, `VER` | KI-28, M2-07; M1-07 | não há teste com o ID; o recovery e o verificador real não existem, e a vulnerabilidade nova depende da DEC-23 |
| `LC-39` | Recovery requires an operational reason | adiado, PlanRecovery | parcial: `test_rules.py`; CO-02 integrada (`ac55cc4`) | `REC` | CO-02; KI-28, M2-07 | só a regra tem teste; o motivo operacional faz parte das escolhas P1–P3 (DEC-17) |
| `LC-40` | Successful recovery keeps the post recovery pause | só regras (CO-02) | coberto: `test_rules.py`; CO-02 integrada (`ac55cc4`) | `OFF`, `REC` | CO-02; KI-28 | a regra está provada; a pausa depois de um recovery real depende do M2-07 |
| `LC-41` | Resume requires an explicit manual dispatch | I1, PlanPromotion | coberto: `test_rules.py`, `test_usecases.py`; CO-02 integrada (`ac55cc4`); I1 aprovado tecnicamente no escopo local simulado (`aba2095`) | `OFF` | CO-02, CL-05B | o `resume` manual com `op_id` novo foi observado só numa sondagem do autor e ainda precisa de teste permanente e de conferência independente (CL-05A §9) |
| `LC-42` | Disabled hom promotion exits without touching the store | I1, PlanPromotion | coberto: `test_rules.py`, `test_usecases.py`; CO-02 integrada (`ac55cc4`); I1 aprovado tecnicamente no escopo local simulado (`aba2095`) | `OFF` | CO-02, CL-05B | nenhuma no escopo offline; o caso de uso não lê nenhum registro |
| `LC-43` | Release identity must be exact | só regras (CO-02) | coberto: `test_rules.py`; CO-02 integrada (`ac55cc4`) | `OFF` | CO-02 | nenhuma no escopo offline |
| `LC-44` | Every scenario cited by the hosted runbook exists | cutover, lease e runbook | sem prova | `OFF` | M3-10; owner | o runbook hospedado da V1 não existe na V2; o equivalente seria o roteiro do PARIDADE-EXEC e o preflight da demonstração |
| `LC-45` | A held unit blocks an unrelated unit of the same manifest | I1, PlanPromotion | coberto: `test_rules.py`, `test_usecases.py`; CO-02 integrada (`ac55cc4`); I1 aprovado tecnicamente no escopo local simulado (`aba2095`) | `OFF` | CO-02, CL-05B | nenhuma no escopo offline |
| `LC-46` | A newer watermark on one unit blocks the whole manifest | I1, PlanPromotion | coberto: `test_rules.py`, `test_usecases.py`; CO-02 integrada (`ac55cc4`); I1 aprovado tecnicamente no escopo local simulado (`aba2095`) | `OFF` | CO-02, CL-05B | nenhuma no escopo offline |
| `LC-47` | A one unit scope never splits a multi unit manifest | I1, PlanPromotion | coberto: `test_rules.py`, `test_usecases.py`; CO-02 integrada (`ac55cc4`); I1 aprovado tecnicamente no escopo local simulado (`aba2095`) | `OFF` | CO-02, CL-05B | nenhuma no escopo offline |
| `LC-48` | One unit write failure holds every unit without success receipt | I1, ExecutePromotion em DEV | coberto: `test_rules.py`, `test_usecases.py`; CO-02 integrada (`ac55cc4`); I1 aprovado tecnicamente no escopo local simulado (`aba2095`) | `OFF`, `R2` | CO-02, CL-05B; M3-06 | o isolamento está provado offline; a R2 o exige no ambiente real |
| `LC-49` | A missing unit fails the batch while a complete unit subset is valid v1 | I1, PlanPromotion | coberto: `test_rules.py`, `test_usecases.py`; CO-02 integrada (`ac55cc4`); I1 aprovado tecnicamente no escopo local simulado (`aba2095`) | `OFF` | CO-02, CL-05B | nenhuma no escopo offline; o "subconjunto válido v1" da V1 é lido na V2 como policy fora do escopo |
| `LC-50` | Publication is isolated per leg but dev approval needs every leg | produção de aprovação | sem prova | `APR` | M2-10; CL-12 | não há produtor de `Approval` nem teste com o ID |

### 3.2 Matriz A.2 do ADR-0011 (20)

| ID | Comportamento (catálogo) | Estágio (CL-05A §10) | Prova offline na base | Prova no ambiente real | Tarefa | Lacuna |
| --- | --- | --- | --- | --- | --- | --- |
| `A2-01` | Identidade composta e não-colisão entre operações | V2-00 ou CL-04 | coberto: `test_identity.py`, sem o ID no nome; CL-04 integrada (`872d626`) | `OFF`, `R2` | CL-04; M3-10 | a derivação do `op_id` está provada offline; o run e o attempt reais vêm do runner |
| `A2-02` | Membership exato das 9 units | V2-00 ou CL-04 | coberto: `test_release_units_contract.py`, `test_units_exhaustive.py`, sem o ID no nome; CO-01 integrada (`ad945be`) | `OFF` | CO-01 | nenhuma no escopo offline; o teste não leva o ID no nome |
| `A2-03` | Equivalência de manifestos v1 | adapter S3, ECR ou verificador | sem prova | `NA?` | owner | o layout de manifestos v1 é da V1, aposentada (DEC-36), e a CL-07 §B está obsoleta |
| `A2-04` | Sidecar v2 ausente/incompleto/inválido/corrompido | adapter S3, ECR ou verificador | sem prova | `NA?` | owner | o sidecar v2 sobre manifesto v1 pressupõe o layout da V1 (DEC-36, CL-07 §B obsoleta) |
| `A2-05` | Falha ao persistir o 2º hold de um par | I1, ExecutePromotion em DEV | coberto: `test_dev_isolation_acceptance.py`, `test_rules.py`, `test_usecases.py`; KI-06 integrada (`f4cb616`); CO-02 integrada (`ac55cc4`); I1 aprovado tecnicamente no escopo local simulado (`aba2095`) | `OFF`, `S3` | CO-02, CL-05B, KI-06; KI-08 | o 403 no `PutObject` do hold está provado sobre o modelo S3; o 403 real não foi observado |
| `A2-06` | Falha após a 1ª escrita ECR | I1, ExecutePromotion em DEV | coberto: `test_rules.py`, `test_usecases.py`; CO-02 integrada (`ac55cc4`); I1 aprovado tecnicamente no escopo local simulado (`aba2095`) | `OFF`, `ECR` | CO-02, CL-05B; KI-10 | a falha depois da primeira escrita ECR vem de fake; o `put-image` não tem CAS (CL-05A §1) |
| `A2-07` | Falha durante read-back | I1, ExecutePromotion em DEV | coberto: `test_rules.py`, `test_usecases.py`; CO-02 integrada (`ac55cc4`); I1 aprovado tecnicamente no escopo local simulado (`aba2095`) | `OFF`, `ECR` | CO-02, CL-05B; KI-10 | a falha no read-back vem de fake; o read-back real depende do adapter ECR |
| `A2-08` | Falha de persistência do recibo | I1, ReconcileOperation | coberto: `test_dev_isolation_acceptance.py`, `test_rules.py`, `test_usecases.py`; KI-06 integrada (`f4cb616`); CO-02 integrada (`ac55cc4`); I1 aprovado tecnicamente no escopo local simulado (`aba2095`) | `OFF`, `S3` | CO-02, CL-05B, G2, KI-06; KI-08 | a persistência indeterminada do recibo está provada sobre o modelo S3; a resposta perdida real não foi observada |
| `A2-09` | Retry interno da mesma tentativa após interrupção | I1, ReconcileOperation | coberto: `test_dev_isolation_acceptance.py`, `test_rules.py`, `test_usecases.py`; KI-06 integrada (`f4cb616`); CO-02 integrada (`ac55cc4`); I1 aprovado tecnicamente no escopo local simulado (`aba2095`) | `OFF`, `S3` | CO-02, CL-05B, G2, KI-06; KI-08 | o retry interno está provado sobre o modelo S3; o 412 real com conteúdo idêntico e com conteúdo divergente não foi observado |
| `A2-10` | Execuções concorrentes sobre a mesma unit | cutover, lease e runbook | sem prova | `CUT` | V2-03 | a serialização global DEV real não existe; lease e fencing estão OPEN (A.4) |
| `A2-11` | Units independentes: isolamento de falha × execução concorrente | I1, ExecutePromotion em DEV | coberto: `test_dev_isolation_acceptance.py`, `test_usecases.py`; KI-06 integrada (`f4cb616`); I1 aprovado tecnicamente no escopo local simulado (`aba2095`) | `OFF`, `R2` | CL-05B, KI-06; M3-06 | o isolamento sob a trava global está provado offline; a R2 o define como resultado do ambiente real |
| `A2-12` | High-watermark monotônico | só regras (CO-02) | coberto: `test_rules.py`; CO-02 integrada (`ac55cc4`) | `OFF` | CO-02 | nenhuma no escopo offline |
| `A2-13` | Gate global reprovado × gate local reprovado | I1, ExecutePromotion em DEV | coberto: `test_dev_isolation_acceptance.py`, `test_rules.py`, `test_usecases.py`; KI-06 integrada (`f4cb616`); CO-02 integrada (`ac55cc4`); I1 aprovado tecnicamente no escopo local simulado (`aba2095`) | `OFF`, `VER` | CO-02, CL-05B, KI-06; M2-09, M1-07 | o resultado dos gates globais vem de fake; a validação real do destino é do contrato dos adaptadores (CL-05A §8) |
| `A2-14` | Preservação cosign/SLSA/SPDX/digests | adapter S3, ECR ou verificador | sem prova | `VER`, `ECR`, `HOM` | CL-14, CO-08, KI-25 | não há verificador, cópia nem teste com o ID |
| `A2-15` | Recovery histórico v1 | adiado, PlanRecovery | parcial: `test_rules.py`; CO-02 integrada (`ac55cc4`) | `REC`, `NA?` | CO-02; KI-28; owner | só a regra do agregado v1 tem teste; não há agregado v1 a ler na V2 (DEC-36) |
| `A2-16` | Recovery individual v2 | adiado, PlanRecovery | parcial: `test_rules.py`; CO-02 integrada (`ac55cc4`) | `REC` | CO-02; KI-28, M2-07 | só a regra tem teste; o `PlanRecovery` não existe |
| `A2-17` | Autoridade do agregado | I1, ExecutePromotion em DEV | coberto: `test_rules.py`, `test_usecases.py`; CO-02 integrada (`ac55cc4`); I1 aprovado tecnicamente no escopo local simulado (`aba2095`) | `OFF`, `HOM` | CO-02, CL-05B; M2-06 | em DEV o `aggregate_ready` só é calculado; o agregado v2 persistido depende do G3 (CL-05A §8) |
| `A2-18` | Cutover lock global → lock por unit | cutover, lease e runbook | sem prova | `CUT` | V2-03 | não há lock por unidade; a transição depende do A.4 |
| `A2-19` | Expiração de TTL em operação em andamento + retomada de escritor obsoleto (S3 e ECR) | cutover, lease e runbook | sem prova | `CUT`, `S3`, `ECR` | V2-03; KI-08, KI-10 | não há lease, fencing nem serialização real do `put-image`; o ECR não tem fencing |
| `A2-20` | Dois resultados terminais contraditórios sob o mesmo `op_id` | I1, ReconcileOperation | coberto: `test_rules.py`, `test_usecases.py`; CO-02 integrada (`ac55cc4`); I1 aprovado tecnicamente no escopo local simulado (`aba2095`) | `OFF`, `S3` | CO-02, CL-05B, G2; KI-08 | a recusa por create-once está provada sobre portas em memória; o `If-None-Match` real não foi observado |

### 3.3 Procedimento G01 (3)

| ID | Comportamento (catálogo) | Estágio (CL-05A §10) | Prova offline na base | Prova no ambiente real | Tarefa | Lacuna |
| --- | --- | --- | --- | --- | --- | --- |
| `G01-01` | Read-only preflight with 20 checks and conditions C1-C5 before any replay | cutover, lease e runbook | sem prova | `CUT`, `R2` | M3-10, KI-09; V2-03 | não há preflight da V2 implementado; o inventário de só leitura do KI-09 é o mais próximo |
| `G01-02` | Selection replay under a 0-external-call lock reproduces the intended selection | I1, PlanPromotion | coberto: `test_usecases.py`; I1 aprovado tecnicamente no escopo local simulado (`aba2095`) | `OFF` | CL-05B | nenhuma no escopo offline; o replay é a própria execução sem chamadas externas |
| `G01-03` | Writer exclusivity is NOT technically guaranteed (writers exist outside the lock, incl. an admin role) | cutover, lease e runbook | sem prova | `CUT` | V2-03 | achado de desenho: a trava global não exclui todos os escritores (G1) |

### 3.4 Suplemento CL-05B (4)

| ID | Comportamento (catálogo) | Estágio (CL-05A §10) | Prova offline na base | Prova no ambiente real | Tarefa | Lacuna |
| --- | --- | --- | --- | --- | --- | --- |
| `N1` | Dois vencedores de produtores aceitos diferentes | I1, PlanPromotion | coberto: `test_usecases.py`; I1 aprovado tecnicamente no escopo local simulado (`aba2095`) | `OFF` | CL-05B | nenhuma no escopo offline; a política de produtores aceitos só tem a V2 (DEC-04), então o caso não ocorre em DEV sem mudança dessa política |
| `N2` | Contexto do executor ausente, incoerente com o plano ou com resultado dos gates globais não booleano | I1, ExecutePromotion em DEV | coberto: `test_usecases.py`; I1 aprovado tecnicamente no escopo local simulado (`aba2095`) | `OFF`, `R2` | CL-05B; M3-10, M3-06 | o contexto do executor vem de fake; o contexto real do runner é do contrato da demonstração (M3-10) |
| `N3` | Replano sob a trava diferente do plano | I1, ExecutePromotion em DEV | coberto: `test_usecases.py`; I1 aprovado tecnicamente no escopo local simulado (`aba2095`) | `OFF`, `CUT` | CL-05B; V2-03 | o replano sob a trava usa uma trava em memória; a trava real por destino é a lacuna G1 |
| `N4` | `op_id` que já tem holds ou recibos (variantes N4a e N4b) | I1, ExecutePromotion em DEV | coberto: `test_usecases.py`; I1 aprovado tecnicamente no escopo local simulado (`aba2095`) | `OFF`, `S3` | CL-05B; KI-08 | os holds e recibos existentes vêm do modelo S3; a leitura real deles depende do KI-08 |

## 4. Critério 1: comportamento, estágio, tarefa ou prova e lacuna

Cada uma das 77 linhas do §3 tem os quatro elementos:

- **comportamento:** o texto do catálogo, sem reescrita;
- **estágio:** o grupo da CL-05A §10, conferido contra o contrato;
- **tarefa ou prova:** a prova offline citada e a tarefa da prova que falta;
- **lacuna:** explícita, inclusive quando é "nenhuma no escopo offline".

A contagem do catálogo não é percentagem de conclusão, como diz o §0.1. Os 50 cobertos não são uma fração de conclusão: o que eles provam vale só para o escopo offline do incremento que os aceitou.

## 5. Critério 2: M4-05, R1 e nenhum PASS inferido

### 5.1 R1 e M4-05 são coisas diferentes

| | R1 | M4-05 |
| --- | --- | --- |
| O que é | paridade de comportamento: os cenários herdados passam na V2, offline {RM:18} | paridade (R1) e aceite hospedado dos cenários marcados {RM:119} |
| Prova | suíte verde com a rastreabilidade do catálogo completa | execução hospedada |
| Depende de | nada hospedado | M3-06, a demonstração DEV real |
| Etapa | — | depois |

**R1 não está cumprido na base.** A suíte está verde, mas 22 cenários não têm prova offline, e 5 só têm a da regra. Os 50 cobertos cumprem a condição offline só para si mesmos.

**M4-05 precisa de uma lista de cenários marcados, que nenhuma fonte fixa.** A proposta é a decisão D-KI36-2 (§8): marcar os 53 cenários que têm código além de `OFF` e `NA?`. Os 22 só `OFF` não teriam aceite hospedado próprio, pela razão do §0.3. Uma execução hospedada que passe por eles, como a R2, não conta como prova deles.

### 5.2 CL-05A parcial e cenários adiados

- **A CL-05A está PARCIAL** {CL05:11}. Só o primeiro incremento está implementado, sobre portas em memória, e nenhum outro cenário é dado como coberto {CL05:13}.
- **Os 39 cenários do I1** estão cobertos offline. O resultado que os sustenta foi aprovado tecnicamente no escopo local simulado {QV:27}, sem conformidade AWS nem autorização de operação.
- **Os adiados não recebem PASS:**
  - os 2 de HOM e o LC-38 de recovery estão sem prova;
  - os outros 5 de recovery são parciais, porque só a regra `recovery_target` tem teste.
- **Os grupos fora dos casos de uso** (adapter, aprovação e cutover) têm 19 cenários, todos sem prova. Os testes relacionados do LC-21 não o reivindicam e não contam.
- **O LC-41 está coberto, com lacuna:** o `resume` manual com `op_id` novo foi observado só numa sondagem e ainda precisa de teste permanente e de conferência independente {CL05:347}.

## 6. Lista de faltas

| ID | Falta | Cenários | Quem resolve |
| --- | --- | --- | --- |
| FA-01 | sem prova offline por falta de adapter ECR (CO-08 não iniciada {QV:45}) | `LC-16`, `LC-26` | CO-08, depois KI-10 |
| FA-02 | sem prova offline por falta de verificador real | `LC-22` | CL-14, M1-07 |
| FA-03 | sem prova offline por falta de produtor de `Approval` | `LC-03`, `LC-17`, `LC-19`, `LC-50` | DEC-15, M2-10 |
| FA-04 | sem prova offline por falta de execução HOM ou de cópia entre contas | `LC-14`, `LC-23`, `LC-25`, `LC-36`, `A2-14` | KI-25, M2-06 |
| FA-05 | sem prova offline por falta de recovery | `LC-38` | DEC-17, KI-28, M2-07 |
| FA-06 | sem prova offline por falta de exclusão real de escritores, lease e fencing | `A2-10`, `A2-18`, `A2-19`, `G01-01`, `G01-03` | V2-03, A.4 |
| FA-07 | sem teste com o ID, apesar de testes relacionados no adapter S3 de recibos | `LC-21` | integrador, com um teste novo |
| FA-08 | sem equivalente na V2: o runbook hospedado da V1 | `LC-44` | D-KI36-3 |
| FA-09 | sem objeto na V2: layout v1 de manifestos e sidecar | `A2-03`, `A2-04` | D-KI36-1 |
| FA-10 | parcial: só a regra de recovery tem teste | `LC-15`, `LC-37`, `LC-39`, `A2-15`, `A2-16` | KI-28, M2-07 |
| FA-11 | hipótese hospedada do S3 não observada; o KI-08 não rodou | os 12 com `S3` | DEC-11, DEC-12, KI-08 |
| FA-12 | hipótese hospedada do ECR não observada; a fase 1 da KI-11 está bloqueada pela DEC-29 e pela fundação DEV, e a KI-10 depende da CO-08 | os 15 com `ECR` | DEC-29, DEC-12, CO-08, KI-11, KI-10 |
| FA-13 | verificador real ausente | os 8 com `VER` | CL-14, M1-07, M3-11 |
| FA-14 | demonstração DEV real não executada | os 7 com `R2` | M3-06 |
| FA-15 | teste permanente do `resume` manual com `op_id` novo | `LC-41` | CL-05B, revisão independente |
| FA-16 | registro desatualizado: o quadro diz que a KI-07 não está integrada {QV:46}, mas a base é o merge dela | — | integrador (§9, EC-04) |
| FA-17 | dado do catálogo desatualizado: o `v2_target_step` dos cenários não acompanha os grupos da CL-05A §10 | 77 | integrador (§9, EC-01) |

**Estado das dependências no instante da leitura**, sem efeito sobre a matriz:

- **KI-11:** a fase 0 está aceita em `c7a96f9`, fora do `develop`. A fase 1 foi bloqueada pelo owner pela DEC-29 e pela fundação DEV.
- **KI-25:** o pedido a dava em correção. A correção `83b0be2` recebeu REVIEW_RESULT PASS às 19:20Z de 2026-11-02, sem aceite do owner. HOM continua adiado.
- **KI-28:** sem entrega.
- **KI-08 e KI-10:** sem execução.

Nenhum cenário que dependa delas recebe PASS.

## 7. Plano PARIDADE-EXEC

### 7.1 Fases

Cada fase só começa com os pré-requisitos cumpridos e a autorização própria do owner. A ordem segue o caminho crítico do roadmap: AWS-1 antes de AWS-2, e HOM e recovery depois.

| Fase | O que roda | Pré-requisitos | Ambiente e vínculo | Quem |
| --- | --- | --- | --- | --- |
| E0 | os testes citados, no SHA de integração, e os testes novos dos cenários sem prova | nenhum hospedado | offline, sem rede nem AWS | autor de cada tarefa; integrador |
| E1 | conformidade hospedada do S3: transporte e os dois adapters | DEC-11, DEC-12 (apply da fundação, M3-02), identidades (M3-03), janela autorizada | DEV, bucket de conformidade sob `runs/<janela>/`; identidade conferida no início da sessão {CL10:1293} | Kiro (KI-08, M3-05) |
| E2 | conformidade hospedada do ECR: modelo do KI-07 e adapter da CO-08 | DEC-29 e DEC-12 para a KI-11; CO-08 entregue para a KI-10 | DEV, repositório de conformidade; mesma conferência de identidade | Kiro (KI-11 fase 1, KI-10) |
| E3 | verificador real sobre uma imagem da V2 | CL-14, M1-07, M3-11, DEC-23, DEC-35 | DEV, imagem da V2 no ECR DEV | Claude e Codex (M1-07), Claude e Kiro (M3-11) |
| E4 | produção da `Approval` | DEC-15 e o contrato do produtor (CL-12) | DEV | owner e Claude (M2-10); o produtor sai da DEC-15 |
| E5 | demonstração DEV real (R2) | E1 a E4, build da V2 (M2-03), preflight (M3-10), produtores (M3-08) | DEV, pelo runner do GitHub Actions; leitura independente do Kiro (M3-12) | Claude e Kiro |
| E6 | execução HOM (R3) | aceite da KI-25, M2-06, M3-13, DEC-16 | HOM, conta e região da extensão HOM da CL-10 | Claude e Codex |
| E7 | recovery (R4) | DEC-17, KI-28, M2-07 | DEV e HOM, conforme o desenho aprovado | owner, Claude e Codex |
| E8 | exclusão real de escritores, lease e fencing | decisão do A.4, G1 operacional (V2-03) | DEV e HOM | owner |
| D | decisão do owner, sem execução | — | — | owner |

**Alternativas pendentes**, pela lição 1:

- **E4 pressupõe uma opção da DEC-15.** Com (a), o contrato de runtime no build, a R2 roda sem humano no laço. Com (b), os consumidores, ou (c), o operador, entram atores e janelas, e os cenários `APR` ganham essa dependência.
- **E7 pressupõe as escolhas P1–P3 da DEC-17.** Os critérios de recovery mudam com elas.
- **E8 pressupõe a escolha do A.4.** Sem ela, só a serialização pode ser provada (A2-19).
- **E1 e E2 não pressupõem opção de retenção nem de KMS.** Rodam nos recursos de conformidade, que a CL-10 define à parte.

### 7.2 Regras comuns de encerramento

Valem para toda prova no ambiente real. Cada uma aplica uma lição do owner.

1. **A prova offline continua exigida.** Um resultado hospedado não substitui o teste com o ID, e um cenário `OFF` não ganha prova por aparecer numa execução hospedada.
2. **Semântica de serviço vem de documentação oficial ou de observação** (lição 2). Uma divergência entre o modelo e o serviço volta como emenda do modelo ou do contrato, nunca como ajuste do teste para passar.
3. **Toda garantia diz o mecanismo e o que ele não cobre** (lição 4). O relatório separa observado, conforme, inconclusivo e não executado, como pede o KI-08.
4. **Requisição e read-back são coisas diferentes** (lição 5):
   - a escrita registra a requisição e a resposta;
   - a confirmação é uma leitura separada, como o `read_stable` depois do `write_stable`, ou a releitura do recibo depois do `create`;
   - uma resposta aceita sem releitura não fecha cenário.
5. **Tempo e concorrência** (lição 6):
   - cada janela tem início e fim registrados;
   - uma leitura vale para o que viu entre o próprio início e o próprio fim;
   - nos cenários de corrida e de interrupção (`LC-33`, `LC-36`, `A2-10`, `A2-19`), o registro mostra a intercalação, inclusive com escritas legítimas da própria operação.
6. **Cobertura** (lição 7):
   - cada cenário diz em que destino roda: S3 ou ECR, DEV, HOM ou recovery;
   - os cenários de ausência (`LC-20`, `LC-35`) cobrem todas as formas contratadas {CL05:25}, e cada forma conserva a sua classe. Só a forma contratada de ausência produz ausência: o 404 `NoSuchKey` no S3 {CL07:109} e o `StorageError(400, ImageNotFoundException)` no ECR {CL13:379}. `AccessDenied`, `RecordConflict`, `RecordIntegrityError` e `Indeterminate` nunca viram ausência. Um critério de encerramento recusa tanto "todo erro é ausência" quanto "nenhuma resposta pode ser ausência";
   - no S3, o 404 depende da permissão de listagem {S3M:40};
   - no ECR, os erros do modelo vão de E-01 a E-04 ({ECRM:206}).
7. **Vínculo de ambiente** (lição 8). Toda leitura e toda escrita dizem a conta, a região e o recurso. A sessão começa pela conferência de identidade, e uma conta ou um ARN divergente encerra a sessão sem outra chamada {CL10:1293}. Um resultado de um ambiente nunca fecha cenário de outro.
8. **Escopo:** uma prova hospedada não reabre uma entrega aceita. Ela fecha a lacuna do cenário ou registra uma divergência para o owner.

### 7.3 Critério de encerramento por cenário

`E0` sozinho quer dizer: o teste citado continua verde, sem skip, no SHA de integração, em 3.12 e na versão mais nova, com a rastreabilidade da CL-05A §10 e da CO-02 conferida.

| ID | Fase | Critério de encerramento |
| --- | --- | --- |
| `LC-01` | E0 | E0: o teste citado continua verde, sem skip, no SHA de integração, com a rastreabilidade conferida |
| `LC-02` | E0 | E0: o teste citado continua verde, sem skip, no SHA de integração, com a rastreabilidade conferida |
| `LC-03` | E4 | E4: teste com o ID no produtor escolhido; resultado incompleto ou não aprovado nunca autoriza |
| `LC-04` | E0 | E0: o teste citado continua verde, sem skip, no SHA de integração, com a rastreabilidade conferida |
| `LC-05` | E0 | E0: o teste citado continua verde, sem skip, no SHA de integração, com a rastreabilidade conferida |
| `LC-06` | E0 | E0: o teste citado continua verde, sem skip, no SHA de integração, com a rastreabilidade conferida |
| `LC-07` | E0 | E0: o teste citado continua verde, sem skip, no SHA de integração, com a rastreabilidade conferida |
| `LC-08` | E0 | E0: o teste citado continua verde, sem skip, no SHA de integração, com a rastreabilidade conferida |
| `LC-09` | E0 | E0: o teste citado continua verde, sem skip, no SHA de integração, com a rastreabilidade conferida |
| `LC-10` | E0, E2 | E0 e, no E2, o KI-10 classifica como conforme o mapeamento de erro do `put-image` observado no repositório de conformidade |
| `LC-11` | E0, E1, E5 | E0, E1 e, no E5, o histórico de versões do S3 e o evento `PutImage` mostram todos os holds confirmados antes da primeira escrita ECR |
| `LC-12` | E0, E2 | E0 e, no E2, um read-back real diferente do candidato nunca produz `PROMOTED` |
| `LC-13` | E0, E7 | E0 para a regra; E7 quando o recovery a usar |
| `LC-14` | E6 | E6: teste com o ID no caso de uso HOM e, na R3, falha real de cópia, trust ou scan sem mover nenhum `stable` |
| `LC-15` | E7 | E7: teste com o ID no caso de uso de recovery e execução controlada (R4) |
| `LC-16` | E2 | E2: teste com o ID no adapter ECR e, no KI-10, a escrita do índice original com o digest remoto conferido por leitura separada |
| `LC-17` | E4, E5 | E4 e, no E5, a identidade validada persiste e a retomada depois do soak não refaz o build |
| `LC-18` | E0, E3 | E0 e, no E3, um resultado real de trust ou scan reprovado, inclusive atrasado, não escreve `stable` |
| `LC-19` | E4, E1 | E4 e E1: falha de persistência da aprovação relatada e repetida pela identidade exata |
| `LC-20` | E0, E1 | E0 e, no E1, o KI-08 classifica como conforme cada forma contratada de ausência e de recusa (ausência confirmada, 403, marcador corrente) no bucket de conformidade |
| `LC-21` | E0, E1 | E0 com um teste com o ID e, no E1, o KI-08 observa a recusa da reescrita divergente |
| `LC-22` | E3 | E3: teste com o ID e verificação real do predicado SPDX original e do sujeito exato de uma imagem da V2 |
| `LC-23` | E2, E6 | E2 e E6: teste com o ID e cópia real com referrers e anexos, sem build |
| `LC-24` | E0, E4 | E0 e, no E4, o produtor escolhido na DEC-15 grava a `Approval` e um teste com o ID mostra a recusa sem ela antes de qualquer cópia |
| `LC-25` | E2, E6 | E2 e E6: teste com o ID e, na R3, um manifesto HOM divergente para a mesma release é recusado |
| `LC-26` | E2 | E2: teste com o ID e, no KI-10, uma tag de destino que resolve para outro digest bloqueia a release |
| `LC-27` | E0, E3 | E0 e, no E3, o verificador real entrega a quarentena e o plano recusa o digest antes da cópia |
| `LC-28` | E0 | E0: o teste citado continua verde, sem skip, no SHA de integração, com a rastreabilidade conferida |
| `LC-29` | E0, E3 | E0 e, no E3, um gate real reprovado não aparece como promoção em nenhuma saída de saúde operacional da V2 |
| `LC-30` | E0 | E0: o teste citado continua verde, sem skip, no SHA de integração, com a rastreabilidade conferida |
| `LC-31` | E0, E2 | E0 e, no E2, o KI-10 lê pelo adapter um `stable` movido fora da fábrica no repositório de conformidade e o plano recusa antes de holds e escritas |
| `LC-32` | E0, E2 | E0 e, no E2, a resposta indeterminada real do read-back mantém o hold de todos os membros |
| `LC-33` | E0, E1 | E0 e, no E1, a reconciliação sobre os registros reais deixa holds e nenhum resultado de sucesso |
| `LC-34` | E0, E1 | E0 e, no E1, o KI-08 classifica como conforme a escrita condicional do evento e a releitura depois de resposta perdida |
| `LC-35` | E0, E2 | E0 e, no E2, pelo adapter da CO-08 no KI-10, cada resposta real do read-back fica na sua classe da CL-13: só `StorageError(400, ImageNotFoundException)` produz `StableObservation(..., None)` {CL13:379}; `RepositoryNotFoundException` e throttling são `Indeterminate`, 401 e 403 são `AccessDenied` {CL13:391} {CL13:405-406}, e a resposta que reprova as conferências tem a classe que a CL-13 dá a ela {CL13:356-371}. Controle positivo: a ausência confirmada. Controles negativos: repositório ausente, acesso negado, throttling e resposta ilegível. Na confirmação da promoção, a ausência não produz `PROMOTED` (`A2-07`). As premissas da ausência confirmada seguem pendentes de validação hospedada {CL13:380-386} |
| `LC-36` | E6 | E6: teste com o ID e, na R3, a interrupção entre manifesto e escritas completa uma única vez, com início e fim registrados |
| `LC-37` | E7 | E7: teste com o ID no caso de uso de recovery e execução controlada (R4) |
| `LC-38` | E7 | E7: teste com o ID e, na R4, bytes expirados, trust inválido ou vulnerabilidade nova bloqueiam o recovery real |
| `LC-39` | E7 | E7: teste com o ID no caso de uso de recovery e execução controlada (R4) |
| `LC-40` | E0, E7 | E0 para a regra; E7 quando o recovery a usar |
| `LC-41` | E0 | E0, depois de um teste permanente do `resume` com `op_id` novo, conferido por revisão independente |
| `LC-42` | E0 | E0: o teste citado continua verde, sem skip, no SHA de integração, com a rastreabilidade conferida |
| `LC-43` | E0 | E0: o teste citado continua verde, sem skip, no SHA de integração, com a rastreabilidade conferida |
| `LC-44` | E0, D | D: decisão D-KI36-3 do owner sobre a releitura; depois, E0 com um teste que confere cada ID citado pelo roteiro contra o `catalog.json` |
| `LC-45` | E0 | E0: o teste citado continua verde, sem skip, no SHA de integração, com a rastreabilidade conferida |
| `LC-46` | E0 | E0: o teste citado continua verde, sem skip, no SHA de integração, com a rastreabilidade conferida |
| `LC-47` | E0 | E0: o teste citado continua verde, sem skip, no SHA de integração, com a rastreabilidade conferida |
| `LC-48` | E0, E5 | E0 e, no E5, a falha local da unidade Python fica isolada, sem recibo de sucesso para ela, e os registros reais o mostram |
| `LC-49` | E0 | E0: o teste citado continua verde, sem skip, no SHA de integração, com a rastreabilidade conferida |
| `LC-50` | E4 | E4: teste com o ID; a publicação é isolada por perna e a aprovação DEV exige todas |
| `A2-01` | E0, E5 | E0 e, no E5, o `op_id` registrado corresponde ao run e ao attempt reais do workflow |
| `A2-02` | E0 | E0: o teste citado continua verde, sem skip, no SHA de integração, com a rastreabilidade conferida |
| `A2-03` | D | D: decisão D-KI36-1 do owner e emenda do catálogo pelo integrador; se recusada, contrato e teste próprios |
| `A2-04` | D | D: decisão D-KI36-1 do owner e emenda do catálogo pelo integrador; se recusada, contrato e teste próprios |
| `A2-05` | E0, E1 | E0: a falha ou a indeterminação do segundo hold termina a tentativa na fase `HOLDS`, sem escrita no ECR e sem recibo de sucesso, com o primeiro hold confirmado preservado; a recusa sem efeito (`AccessDenied`, `write_accepted=False`) e o resultado indeterminado antes e depois do efeito ficam distintos, e o hold não confirmado nunca é dado como ausente; o controle com os dois holds confirmados segue para o ECR. E1: na janela e no escopo do KI-08 {CL10:664}, o `put` sem condição do estado e a releitura dele, com a classificação da recusa e da resposta perdida desse `put` {CL07:122-130}. O `If-None-Match` vale só para recibos e evidências {CL07:62} {CL10:302-310} e não fecha a A2-05 |
| `A2-06` | E0, E2 | E0 e, no E2, o KI-10 classifica a falha observada depois de uma escrita aceita, com os holds mantidos |
| `A2-07` | E0, E2 | E0 e, no E2, a falha real do read-back nunca produz `PROMOTED` |
| `A2-08` | E0, E1 | E0 e, no E1, o KI-08 classifica como conforme o `create` condicional com resposta perdida antes e depois do efeito |
| `A2-09` | E0, E1 | E0 e, no E1, o KI-08 observa o 412 real e a releitura que separa conteúdo idêntico de divergente |
| `A2-10` | E8 | E8: dois disparos concorrentes reais sobre a mesma unidade nunca ficam juntos na seção crítica, com início e fim de cada um registrados |
| `A2-11` | E0, E5 | E0 e, no E5, a R2: Python com falha local isolada e Go 1.26 promovido, com recibos, evidências e estados lidos de volta |
| `A2-12` | E0 | E0: o teste citado continua verde, sem skip, no SHA de integração, com a rastreabilidade conferida |
| `A2-13` | E0, E3 | E0 e, no E3, um gate global real reprovado recusa todas as unidades sem escrita |
| `A2-14` | E3, E6 | E3 e E6: teste com o ID e, na R3, assinaturas, atestações e digests intactos depois da cópia, sem rebuild |
| `A2-15` | E7, D | E7 para a regra; a parte hospedada fecha pela decisão D-KI36-1 do owner |
| `A2-16` | E7 | E7: teste com o ID no caso de uso de recovery e execução controlada (R4), com trust, scan e read-back reais |
| `A2-17` | E0, E6 | E0 e, no E6, o agregado v2 só é gravado depois de re-comprovar todas as unidades |
| `A2-18` | E8 | E8: a transição não abre janela desprotegida, e o rollback é seguro |
| `A2-19` | E8 | E8: a corrida reproduzida durante a chamada ECR real, com o escritor obsoleto recusado pelo fencing escolhido ou impedido pela serialização |
| `A2-20` | E0, E1 | E0 e, no E1, a reescrita divergente do terminal é recusada pelo serviço e o terminal original fica |
| `G01-01` | E5, E8 | E5: o preflight GO/NO_GO roda antes de qualquer escrita da janela, e o registro mostra zero escritas até a autorização |
| `G01-02` | E0 | E0: o teste citado continua verde, sem skip, no SHA de integração, com a rastreabilidade conferida |
| `G01-03` | E8 | E8: a escolha do A.4 pelo owner e a prova do A2-19; até lá, o achado continua aberto |
| `N1` | E0 | E0: o teste citado continua verde, sem skip, no SHA de integração, com a rastreabilidade conferida |
| `N2` | E0, E5 | E0 e, no E5, o preflight do runner recusa contexto ausente ou incoerente antes dos gates |
| `N3` | E0, E8 | E0 e, no E8, o replano sob a trava real diferente do plano termina em `STALE` sem efeito |
| `N4` | E0, E1 | E0 e, no E1, o KI-08 classifica como conforme a leitura de holds e recibos existentes por `op_id` |

## 8. Decisões do owner

**Reutilizadas do levantamento** (§0.5), sem decisão nesta entrega:

| DEC | O que decide | Fases |
| --- | --- | --- |
| DEC-11 | principal da conformance, identidades e texto de autorização do KI-08 | E1 |
| DEC-12 | apply da fundação DEV com o perfil do owner | E1, E2 |
| DEC-15 | quem produz a `Approval` DEV, opções (a), (b) e (c) | E4, E5 |
| DEC-16 | revisor humano em HOM (D8) | E6 |
| DEC-17 | políticas P1–P3 de `FAILED` (recovery) | E7 |
| DEC-23 | exceções de vulnerabilidade e VEX antes da CL-14 | E3, E7 (`LC-38`) |
| DEC-29 | KI-11 fase 1; o owner a ligou também à fundação DEV em 2026-11-02 (#9) | E2 |
| DEC-35 | instância Sigstore e atestações com o repositório privado | E3 |
| DEC-08 | push, workflows no remoto e publicação do histórico | E5 e seguintes |

**Já tomadas, usadas como fato:**

- **DEC-04:** os produtores aceitos são só a V2. Por isso o `N1` não ocorre em DEV sem mudança dessa política.
- **DEC-36:** a V1 foi aposentada na AWS, e nada é adotado, migrado ou lido dela.

**Novas, propostas porque nenhuma DEC as cobre:**

| ID | Pergunta | Opções | Recomendação | Bloqueia |
| --- | --- | --- | --- | --- |
| D-KI36-1 | Os cenários que dependem do layout de registros da V1 se aplicam à V2? São o `A2-03`, o `A2-04` e a parte hospedada do `A2-15` | (a) não aplicáveis na V2, pela DEC-36 e pela CL-07 §B obsoleta {QV:30}; a regra do agregado v1 da CO-02 continua testada offline; (b) manter como requisito, com contrato e teste próprios para um layout v1 que a V2 não tem | (a) | EC-02; fase D |
| D-KI36-2 | Quais cenários são "marcados" para o aceite hospedado da M4-05? | (a) os 53 com código além de `OFF` e `NA?`; (b) só os 7 da R2 e os de HOM e recovery; (c) outra lista do owner | (a). Cada um tem uma hipótese de serviço ou uma capacidade que o offline não prova | o escopo da M4-05 |
| D-KI36-3 | Como ler o `LC-44` na V2, já que o runbook hospedado da V1 não existe? | (a) cada ID citado pelo roteiro de execução real da V2 (PARIDADE-EXEC e o preflight da M3-10) existe no `catalog.json`, conferido offline; (b) não aplicável | (a) | EC-03 |

## 9. Emendas propostas ao catálogo

O catálogo e o `catalog.json` têm só o integrador como escritor. Nada abaixo foi feito.

| ID | Onde | O que muda | Condição |
| --- | --- | --- | --- |
| EC-01 | `catalog.json` e o catálogo | o `v2_target_step` passa a nomear o grupo da CL-05A §10 de cada cenário. Os IDs e as fontes não mudam, e o `test_scenario_catalog.py` continua igual | nenhuma decisão; revisão do integrador |
| EC-02 | `A2-03`, `A2-04` e `A2-15` | registro da não aplicabilidade na V2, com a decisão citada | D-KI36-1 (a) |
| EC-03 | `LC-44` | a leitura V2 do cenário, com a fonte do roteiro | D-KI36-3 (a) |
| EC-04 | quadro `tarefas-v2-00.md`, linha da KI-07 | registrar o merge da KI-07 em `66c57a7`. O quadro é arquivo central, e a mudança não é do catálogo | integrador |

## 10. Fontes e evidências

- **Objetos Git:** os do §0.4, lidos na base por `git show`.
- **Pacote da entrega:** `_out/claude/ki36-matriz-paridade/`, fora do repositório. Ele contém:
  - o registro de início e os handoffs;
  - as capturas do #51 e das dependências, lidas por GET;
  - `matriz_dados.py`, que lê o catálogo e os testes da base, junta a classificação de cada cenário e gera as duas tabelas por cenário deste documento;
  - a lista completa dos testes que reivindicam cada cenário, por método;
  - o verificador deste documento, as contraprovas e os logs da execução de controle.
- **Pacote da correção do F1 e do F2:** `_out/claude/ki36-correcao-f1-f2/`, fora do repositório, sobre o parecer do Codex de 2026-11-02. Ele contém as reproduções offline dos dois achados e dos critérios corrigidos, o verificador, as contraprovas e os handoffs.
- **O que não houve:**
  - nenhuma chamada AWS, nenhuma execução hospedada e nenhuma escrita remota além da publicação dos handoffs no #51;
  - nenhuma mudança no catálogo, em contratos, no quadro, em `src/` ou em `tests/`.

## 11. Preenchimento da KI-37 com as provas hospedadas existentes

Esta seção foi acrescentada pela KI-37 ([#52](https://github.com/alric-corp/alric-containers-image-base-v2/issues/52)), parte documental, sobre a `develop` `8c4cb77613cbd95f36dd30655d523ca8a9675ccf`. Ela não altera os §0 a §10, não dá PASS a nenhum cenário, não executa nada e não decide nenhuma DEC. O fechamento de cada cenário continua sendo da revisão independente e do aceite do Owner. O relatório de método, a lista da D51 §9 da [#240](https://github.com/alric-corp/alric-containers-image-base-v2/issues/240) e a proposta de ensaios estão em [matriz-paridade-ki-37-provas-existentes.md](matriz-paridade-ki-37-provas-existentes.md).

### 11.1 Escala e regras

| Estado | Significado |
| --- | --- |
| `CR` | comprovado em execução real: a execução hospedada exibiu o comportamento que o critério de encerramento do §7.3 pede, lido em artefato ou em registro publicado |
| `CR parcial` | uma parte do critério foi exibida em execução real; a coluna "Falta" diz qual |
| `TC` | só teste de código: há teste que reivindica o cenário (herdado do §3) e nenhuma prova hospedada própria |
| `TC parcial` | só a regra pura tem teste (herdado do §3) e nenhuma prova hospedada própria |
| `ND` | não demonstrado: sem teste com o ID (herdado do §3) e sem prova hospedada |

Regras aplicadas:

- Ausência de leitura não é prova. Um cenário sem registro encontrado fica `TC` ou `ND`, nunca `CR`.
- Um resultado positivo hospedado não prova a recusa do cenário negativo. O caminho positivo aparece na coluna de evidência, e o estado não sobe.
- `INCONCLUSIVO` e `NÃO EXECUTADO` nas janelas de conformidade não contam como prova.
- Nenhuma prova hospedada foi simulada, e nenhum ensaio foi disparado por esta entrega.
- O estado offline (`TC`, `TC parcial`, `ND`) vem da coluna "Prova offline na base" do §3, de 2026-11-02. Ele não foi derivado de novo nesta entrega.

### 11.2 Fontes hospedadas

Todas as linhas foram relidas por GET da API do GitHub em 2026-12-04. O SHA-256 dos ZIPs vem do campo `digest` da API de artefatos. Para os ZIPs marcados com `*`, o ZIP foi também baixado e o SHA-256 recalculado coincidiu.

| Sigla | O que é | Run e artefato | SHA-256 do ZIP | Registro |
| --- | --- | --- | --- | --- |
| `D54` | primeira DEV completa de `nodejs24`, `r47062944127-a1`, `develop` `47d1eb63`. Avaliação `47062616557/a1` e ciclo `47062837709/a1` por `workflow_dispatch`. Build `47062944127`, assinatura `47063289584`, registro `47063643874`, smoke `47063850198`, aprovação `47064043200`, promoção `47064466464`, leitura independente `47064897770`, todos `success` | [promoção `47064466464/a1`](https://github.com/alric-corp/alric-containers-image-base-v2/actions/runs/47064466464), ZIP 15698422403* | `0d4c443704d7c8049e365737b81a7a372ead5e25740690325400f896c15f1782` | [#179/7372105461](https://github.com/alric-corp/alric-containers-image-base-v2/issues/179#issuecomment-7372105461), [#179/7372109268](https://github.com/alric-corp/alric-containers-image-base-v2/issues/179#issuecomment-7372109268) |
| `D54-L` | leitura independente DEV da mesma release, 22 de 22 checagens | [`47064897770/a1`](https://github.com/alric-corp/alric-containers-image-base-v2/actions/runs/47064897770), ZIP 15697973238 | `811bec0778508d5661edefba714282b87be34751edb5eaab37df8011c6726616` | #179/7372109268 |
| `D54-A` | aprovação por política da mesma release | [`47064043200/a1`](https://github.com/alric-corp/alric-containers-image-base-v2/actions/runs/47064043200), ZIP 15698436924 | `87040c6d42c4fb9b2daab471f355a6cdfcdb095c13436ea32b8d97677205035f` | #179/7372109268 |
| `HOM` | primeira promoção HOM, `develop` `94cf467e`, `PROMOTED`, leitura em job separado | [`47150577464/a1`](https://github.com/alric-corp/alric-containers-image-base-v2/actions/runs/47150577464), ZIP 15749992745* | `1697e27dfb641b9570766125320cf33f1a6d49e3c1a4585647931e1ae2bba42b` | [#42/7385219260](https://github.com/alric-corp/alric-containers-image-base-v2/issues/42#issuecomment-7385219260), [#42/7398736205](https://github.com/alric-corp/alric-containers-image-base-v2/issues/42#issuecomment-7398736205) |
| `HOM-F` | primeira janela HOM: HOLD por `TypeError`, nada gravado, sem artefato | [`47115967293/a1`](https://github.com/alric-corp/alric-containers-image-base-v2/actions/runs/47115967293), `failure` | não há | #42/7398736205 |
| `ENC` | encerramento governado `CLOSED_AFTER_DEVELOP_MOVED` da `go1-26`, `develop` `188b02c9`, `workflow_dispatch` de leitura | [`47257725340/a1`](https://github.com/alric-corp/alric-containers-image-base-v2/actions/runs/47257725340), ZIP 15804541891 | `a904832ddc235e4d84e2e6780ae9f2f988951ec025b45faf25dadc4d99d5bd86` | [#235/7399897036](https://github.com/alric-corp/alric-containers-image-base-v2/issues/235#issuecomment-7399897036), [#179/7399911317](https://github.com/alric-corp/alric-containers-image-base-v2/issues/179#issuecomment-7399911317) |
| `LOTE` | lote #215 de 04/12: coleta do catálogo `47261123210/a1`, seis leituras independentes, detector `47261307224/a1`, resumo `47261559830/a1` | [coleta `47261123210/a1`](https://github.com/alric-corp/alric-containers-image-base-v2/actions/runs/47261123210), ZIP 15806118672 | `6e6ebb3774900fe3f1de528ea3515782dd620d22b2eb7ba0b24027cc17d4217e` | [#215/7400475763](https://github.com/alric-corp/alric-containers-image-base-v2/issues/215#issuecomment-7400475763) |
| `CRON` | avaliação por `schedule` atrasada 82.357 s, veredito global HOLD, zero filhos, `develop` `94cf467e`, run `failure` pelo HOLD | [`47214362618/a1`](https://github.com/alric-corp/alric-containers-image-base-v2/actions/runs/47214362618), ZIP 15777532113 | `34790d0b0ae323060de65ea128a17716650479ffe4a480441c3223d6e82a3db0` | [#179/7398862193](https://github.com/alric-corp/alric-containers-image-base-v2/issues/179#issuecomment-7398862193) |
| `FILHO` | primeiro `event=schedule` real (pai `47116615496/a1`, ZIP 15726851563, SHA-256 `0ea7af4e17d4ea1f1d3bf60e2001b435b1e973b5d2c0a25590d780bb7d5aec87`) e seu único filho `47116874152/a1`, parado em `register` por `DEVELOP_MOVED_CONSUMED` | [filho `47116874152/a1`](https://github.com/alric-corp/alric-containers-image-base-v2/actions/runs/47116874152), ZIP 15724483484 | `3a3f0280744263e3577fe3ee04a3af44ed0321c37b022dfb5dbccb7ec1bbce7b` | [#179/7380029492](https://github.com/alric-corp/alric-containers-image-base-v2/issues/179#issuecomment-7380029492) |
| `K08` | janela de conformidade S3, `dev-v2-ki08-20261109`, `develop` `011df7c0`: 15 `PASS`, 1 `OBSERVADO` (H-11), 1 `NAO_EXECUTADO` (H-17), 22 de 22 hipóteses confirmadas | [`42694019658/a1`](https://github.com/alric-corp/alric-containers-image-base-v2/actions/runs/42694019658), ZIP 13707892673* | `551446fd3b46b473a9488c6c17a1cbbf04673e0c17fe346f9c26f25b28448fde` | [análise #72/6750905696](https://github.com/alric-corp/alric-containers-image-base-v2/issues/72#issuecomment-6750905696), [decisão #72/6756279721](https://github.com/alric-corp/alric-containers-image-base-v2/issues/72#issuecomment-6756279721) |
| `K10` | janela de conformidade ECR, `dev-v2-ki10-20261109`, `develop` `011df7c0`: 9 conformes, 3 inconclusivos (K-06, K-07, K-08), 1 divergente (K-18), 3 observados, 2 não executados. Para o corte atual o próprio registro diz que todos os cenários estão NÃO EXECUTADOS | [`42735858377/a1`](https://github.com/alric-corp/alric-containers-image-base-v2/actions/runs/42735858377), ZIP 13726109878 | `4ac9f8e1fa8f81b59eed213e079e0c3d868a32033772a978f861032d0b92264f` | [#21/6972665674](https://github.com/alric-corp/alric-containers-image-base-v2/issues/21#issuecomment-6972665674), [análise #73/6756424682](https://github.com/alric-corp/alric-containers-image-base-v2/issues/73#issuecomment-6756424682) |
| `K11` | janela de conformidade do modelo ECR, fase 1, `dev-v2-ki11-20261109`, `develop` `011df7c0`: 49 conformes, 24 não executados, 0 divergentes | [`42560833865/a1`](https://github.com/alric-corp/alric-containers-image-base-v2/actions/runs/42560833865), ZIP 13649676100 | `e41a2acc1ec34d46b82402a3a802e35175c1a2023502e600cd90c7ea61f562f6` | [análise #9/6732215882](https://github.com/alric-corp/alric-containers-image-base-v2/issues/9#issuecomment-6732215882) |

### 11.3 Contagem por estado

Cada cenário tem um estado. A soma é 77.

| Estado | Cenários |
| --- | --- |
| `CR` | 4 (`A2-01`, `LC-20`, `A2-09`, `A2-20`), todos com ressalva de SHA na coluna "Falta" |
| `CR parcial` | 15 |
| `TC` | 36 |
| `TC parcial` | 5 |
| `ND` | 17 |

Nenhum cenário de cutover (`CUT`), de recovery (`REC`) nem de HOM negativo tem prova hospedada. `CR` e `CR parcial` não somam "cenários fechados": cada um só cobre o que a coluna "Falta" não lista.

### 11.4 Cenário a cenário

| ID | Estado | Evidência hospedada existente | Falta |
| --- | --- | --- | --- |
| `LC-01` | TC | nenhuma prova hospedada própria | nada hospedado exigido pelo §7.3 (só E0) |
| `LC-02` | TC | nenhuma prova hospedada própria | nada hospedado exigido pelo §7.3 (só E0) |
| `LC-03` | ND | só o caminho positivo: `47064043200/a1` `APPROVED/CREATED` | resultado incompleto ou não aprovado nunca autorizando (E4) |
| `LC-04` | TC | nenhuma prova hospedada própria | nada hospedado exigido pelo §7.3 (só E0) |
| `LC-05` | CR parcial | D54: o plano real do `promote` `47064466464/a1` tem 11 de 21 decisões `BLOCKED` com `WATERMARK_AHEAD` (ZIP 15698422403) | parte de recovery do cenário (E7); a monotonicidade na escrita |
| `LC-06` | TC | nenhuma prova hospedada própria | nada hospedado exigido pelo §7.3 (só E0) |
| `LC-07` | TC | nenhuma prova hospedada própria | nada hospedado exigido pelo §7.3 (só E0) |
| `LC-08` | TC | nenhuma prova hospedada própria | nada hospedado exigido pelo §7.3 (só E0) |
| `LC-09` | TC | nenhuma prova hospedada própria | nada hospedado exigido pelo §7.3 (só E0) |
| `LC-10` | CR parcial | K10: K-09 OBSERVADO (`ImageTagAlreadyExistsException`), K-10 CONFORME (bytes de B com digest de A recusados) | E2 do `put-image` com o adaptador atual; segunda tag falhando com holds mantidos |
| `LC-11` | CR parcial | D54: o relatório do `promote` lista `hold:nodejs24`, `hold:nodejs24-dev` antes de `stable:*` e `receipt` em `confirmed` (ZIP 15698422403). K08: H-02 e H-14 PASS (criação e releitura de registros) | E5: histórico de versões do S3 e evento `PutImage` com carimbo de tempo. A ordem na lista não é carimbo |
| `LC-12` | TC | D54 e HOM só mostram o caminho positivo (`effects=CONFIRMED`, `stable` relido). K10: K-06 e K-08 INCONCLUSIVO | read-back real diferente do candidato nunca produzindo `PROMOTED` (E2) |
| `LC-13` | TC | `recover-hom.yml` está instalado na `develop` e não tem nenhuma execução (GET em 04/12) | execução controlada de recovery (E7, R4); #44 aberta |
| `LC-14` | ND | HOM `47150577464/a1` é positivo (`PROMOTED`); HOM `47115967293/a1` falhou por `TypeError` e não gravou (#42/7398736205), o que não é recusa por política de cópia, trust ou scan | falha real de cópia, trust ou scan sem mover `stable` |
| `LC-15` | TC parcial | `recover-hom.yml` está instalado na `develop` e não tem nenhuma execução (GET em 04/12) | execução controlada de recovery (E7, R4); #44 aberta |
| `LC-16` | CR parcial | K10: K-05, K-10 e K-11 CONFORME (bytes exatos por digest, recusa de divergente, LF preservado) | teste com o ID no adaptador; K-06 a K-08 INCONCLUSIVO; `ecr_index.py` e `ecr_registry.py` mudaram depois de `011df7c0` |
| `LC-17` | ND | nenhuma retomada depois de soak observada | identidade validada persistindo e retomada sem refazer o build (E4, E5) |
| `LC-18` | TC | D54: gates TRUST e SCAN `PASSED` na chamada real do verificador (positivo) | resultado real reprovado, inclusive atrasado, sem escrever `stable` (E3) |
| `LC-19` | ND | K08: H-02 (`ALREADY_PRESENT`) e H-06 (escrita sem condição recusada, 403) | falha de persistência da aprovação relatada e repetida (E4); E1 só parcial |
| `LC-20` | CR | K08 `42694019658/a1`: H-12 (ausência confirmada, `None`), H-13 (403 `AccessDenied`) e H-08 (marcador corrente, 404) PASS (artefato 13707892673; análise #72/6750905696) | K08 sobre `011df7c0`; o adaptador de recibos mudou depois (`s3_receipts.py`); só valida o critério E1 |
| `LC-21` | CR parcial | K08: H-03 PASS (412 `PreconditionFailed`, uma única versão) | teste com o ID no adaptador (E0); K08 sobre `011df7c0`; o adaptador de recibos mudou depois (`s3_receipts.py`) |
| `LC-22` | ND | D54: TRUST `PASSED` com cosign `v3.1.3`; SBOM autenticado no artefato 15698485747 (conteúdo não lido nesta entrega) | teste com o ID e verificação real do predicado SPDX original e do sujeito exato (E3) |
| `LC-23` | CR parcial | HOM `47150577464/a1`: cópia entre contas sem build; o leitor comparou manifestos, blobs e referrers (#42/7385219260; ZIP 15749992745) | teste com o ID; anexos legados; E2 no ECR de conformidade |
| `LC-24` | CR parcial | D54: 1 decisão `APPROVAL_MISSING` no plano real do `promote` (ZIP 15698422403); aprovação por política `47064043200/a1` positiva | recusa antes de qualquer cópia em HOM; produtor definitivo da `Approval` (E4) |
| `LC-25` | ND | HOM só positivo; o original create-once ficou com bytes iguais aos de DEV | manifesto HOM divergente para a mesma release sendo recusado |
| `LC-26` | ND | K10: K-08 INCONCLUSIVO (80 leituras viram B, uma não concluiu) | tag de destino resolvendo para outro digest bloqueando a release (E2) |
| `LC-27` | TC | D54: verificador real devolveu `PASSED`; nenhum digest em quarentena foi apresentado | quarentena real recusando antes da cópia (E3) |
| `LC-28` | TC | nenhuma prova hospedada própria | nada hospedado exigido pelo §7.3 (só E0) |
| `LC-29` | TC | D54: gates `PASSED` (positivo) | gate reprovado real e saída de saúde sem promoção (E3) |
| `LC-30` | TC | nenhuma prova hospedada própria | nada hospedado exigido pelo §7.3 (só E0) |
| `LC-31` | TC | K10: K-06 INCONCLUSIVO; sem leitura de `stable` movido fora da fábrica | plano recusando antes de holds e escritas, em ECR real (E2) |
| `LC-32` | TC | K10: K-06 teve 3 leituras que não concluíram; o Owner aceitou a classificação "falha do harness" (#21/6972665674). Não é prova de hold mantido | resposta indeterminada real mantendo todos os holds (E2) |
| `LC-33` | TC | sem reconciliação sobre registros reais interrompidos | E1: reconciliação real deixando holds e nenhum sucesso |
| `LC-34` | CR parcial | K08: H-02, H-04 e H-14 PASS (escrita condicional e releitura) | resposta perdida (U-02, NAO_EXERCITADO) |
| `LC-35` | CR parcial | K10: K-03 e K-13 CONFORME (ausência confirmada), K-04 CONFORME (`RepositoryNotFoundException`) | throttling, 401 e 403 (K-16 NÃO EXECUTADO) e resposta ilegível; código ECR mudou depois de `011df7c0` |
| `LC-36` | ND | sem interrupção real na cópia HOM | interrupção entre manifesto e escritas concluindo uma única vez |
| `LC-37` | TC parcial | `recover-hom.yml` está instalado na `develop` e não tem nenhuma execução (GET em 04/12) | execução controlada de recovery (E7, R4); #44 aberta |
| `LC-38` | ND | `recover-hom.yml` está instalado na `develop` e não tem nenhuma execução (GET em 04/12) | execução controlada de recovery (E7, R4); #44 aberta |
| `LC-39` | TC parcial | `recover-hom.yml` está instalado na `develop` e não tem nenhuma execução (GET em 04/12) | execução controlada de recovery (E7, R4); #44 aberta |
| `LC-40` | TC | `recover-hom.yml` está instalado na `develop` e não tem nenhuma execução (GET em 04/12) | execução controlada de recovery (E7, R4); #44 aberta |
| `LC-41` | TC | nenhuma prova hospedada própria | nada hospedado exigido pelo §7.3 (só E0) |
| `LC-42` | TC | nenhuma prova hospedada própria | nada hospedado exigido pelo §7.3 (só E0) |
| `LC-43` | TC | nenhuma prova hospedada própria | nada hospedado exigido pelo §7.3 (só E0) |
| `LC-44` | ND | decisão D-KI36-3 não localizada em #51 nesta leitura | decisão do Owner e teste que confere cada ID do roteiro |
| `LC-45` | TC | nenhuma prova hospedada própria | nada hospedado exigido pelo §7.3 (só E0) |
| `LC-46` | TC | nenhuma prova hospedada própria | nada hospedado exigido pelo §7.3 (só E0) |
| `LC-47` | TC | nenhuma prova hospedada própria | nada hospedado exigido pelo §7.3 (só E0) |
| `LC-48` | TC | a `go1-26` parou em `register` por `DEVELOP_MOVED_CONSUMED` (filho `47116874152/a1`); é outra causa, não falha local isolada de uma unidade | R2: falha local isolada de uma unidade e outra promovida |
| `LC-49` | TC | nenhuma prova hospedada própria | nada hospedado exigido pelo §7.3 (só E0) |
| `LC-50` | ND | D54 aprovou os dois membros de `nodejs24` juntos (positivo) | isolamento por perna e aprovação exigindo todas (E4) |
| `A2-01` | CR | D54: `op-promote-r47064466464-a1` = run 47064466464, tentativa 1 (`context.json`, ZIP 15698422403). HOM: `op-promote-r47150577464-a1` = run 47150577464, tentativa 1 | a não-colisão entre operações concorrentes não foi medida |
| `A2-02` | TC | nenhuma prova hospedada própria | nada hospedado exigido pelo §7.3 (só E0) |
| `A2-03` | ND | decisão D-KI36-1 não localizada em #51 nesta leitura | decisão do Owner (não aplicável na V2 ou contrato próprio) |
| `A2-04` | ND | decisão D-KI36-1 não localizada em #51 nesta leitura | decisão do Owner |
| `A2-05` | CR parcial | K08: H-06 PASS (`put` sem condição em recibos e evidências recusado com 403; controle de estado aceito), H-14 PASS | resposta perdida do `put` (U-02); E0 já coberto |
| `A2-06` | TC | K10 não observou falha depois de escrita aceita | E2: falha real pós-escrita com holds mantidos |
| `A2-07` | TC | K10: K-06 INCONCLUSIVO; D54 e HOM só positivos | falha real de read-back nunca produzindo `PROMOTED` |
| `A2-08` | CR parcial | K08: H-02, H-03 e H-04 PASS (`create` condicional) | resposta perdida antes e depois do efeito (U-02, NAO_EXERCITADO) |
| `A2-09` | CR | K08: H-03 (412 real, versão original preservada) e H-04 (mesmos bytes `ALREADY_PRESENT`, outros bytes `RecordConflict`) PASS | K08 sobre `011df7c0`; o adaptador de recibos mudou depois (`s3_receipts.py`); só valida o critério E1 |
| `A2-10` | ND | nenhuma prova de exclusão de escritores, lease ou fencing | V2-03 e escolha do A.4 pelo Owner (E8) |
| `A2-11` | TC | idem LC-48; D54 e HOM promoveram só `nodejs24` | R2: unidades independentes sob falha e concorrência |
| `A2-12` | CR parcial | D54: mesmo plano, 11 decisões `WATERMARK_AHEAD` (ZIP 15698422403) | prova de que a marca nunca regride numa escrita; só a decisão do plano foi observada |
| `A2-13` | TC | D54: gates `PASSED` (positivo) | gate global real reprovado recusando todas as unidades (E3) |
| `A2-14` | CR parcial | HOM `47150577464/a1`: digests preservados, TRUST e SCAN por membro, bytes do registro original iguais (#42/7385219260, #42/7398736205) | leitura explícita de assinatura, SLSA e SPDX nos referrers do destino; teste com o ID |
| `A2-15` | TC parcial | `recover-hom.yml` está instalado na `develop` e não tem nenhuma execução (GET em 04/12) | execução controlada de recovery (E7, R4); #44 aberta |
| `A2-16` | TC parcial | `recover-hom.yml` está instalado na `develop` e não tem nenhuma execução (GET em 04/12) | execução controlada de recovery (E7, R4); #44 aberta |
| `A2-17` | TC | D54: `aggregate_ready=true` no relatório do `promote` (positivo) | recusa do agregado quando uma unidade não é re-comprovada (E6) |
| `A2-18` | ND | nenhuma prova de exclusão de escritores, lease ou fencing | V2-03 e escolha do A.4 pelo Owner (E8) |
| `A2-19` | ND | nenhuma prova de exclusão de escritores, lease ou fencing | V2-03 e escolha do A.4 pelo Owner (E8) |
| `A2-20` | CR | K08: H-03 PASS (reescrita divergente recusada, terminal original preservado) | K08 sobre `011df7c0`; o adaptador de recibos mudou depois (`s3_receipts.py`); só valida o critério E1 |
| `G01-01` | CR parcial | D54: `s3-records-preflight` do `promote` com 5 verificações PASS às 08:13:04Z, antes do início do `promote` às 08:14:32Z (ZIP 15698422403) | não são os 20 checks do G01 nem as condições C1 a C5; zero escritas até a autorização não foi conferido. A nota do §3.3 ("não há preflight da V2") está desatualizada |
| `G01-02` | TC | nenhuma prova hospedada própria | nada hospedado exigido pelo §7.3 (só E0) |
| `G01-03` | ND | nenhuma prova de exclusão de escritores, lease ou fencing | V2-03 e escolha do A.4 pelo Owner (E8) |
| `N1` | TC | nenhuma prova hospedada própria | nada hospedado exigido pelo §7.3 (só E0) |
| `N2` | TC | D54: preflight de identidade `MATCH` (positivo) | contexto ausente ou incoerente sendo recusado antes dos gates (E5) |
| `N3` | TC | D54: o relatório traz `execution.replan` com `EXECUTABLE` (positivo) | replan sob trava diferente terminando em `STALE` (E8) |
| `N4` | CR parcial | K08: H-07 PASS (`history` com três recibos, paginação com `max_keys=1`) e H-02 | variantes N4a e N4b por `op_id` com holds reais |

### 11.5 Limites desta seção

- **SHA das janelas.** `K08`, `K10` e `K11` rodaram em `011df7c0`, que é ancestral da `develop` `8c4cb776`. Desde então mudaram `s3_receipts.py` (+94 linhas), `s3_releases.py`, `ecr_index.py`, `ecr_registry.py` e a harness `hosted/ecr_conformance/`. O driver S3, `s3_states.py` e `hosted/s3_conformance/` não mudaram. Os `CR` de S3 valem para o SHA da janela. Para o código atual do adaptador de recibos e do adaptador ECR, a conformidade não foi medida.
- **Mapeamento das hipóteses para os critérios do §7.3.** A relação entre as hipóteses `H-xx` e `K-xx` e os critérios E1 e E2 é leitura desta entrega, feita sobre o texto dos critérios e sobre os relatórios das janelas. Nenhum relatório de janela cita o ID do cenário. A revisão independente deve conferi-la.
- **Janelas sintéticas.** `K08` e `K10` usam registros e repositórios sintéticos de conformidade. Elas provam a hipótese de serviço. Elas não provam que um ciclo real de promoção passou pelo mesmo caminho.
- **Leituras de artefato.** Os ZIPs de `D54` (promoção), `HOM` e `K08` foram abertos. Os demais foram lidos pelo registro publicado e pelo `digest` da API, sem abrir o conteúdo. Os logs dos runs não foram lidos.
- **Estado offline.** Herdado do §3 (base `66c57a7`, 2026-11-02). Os testes que reivindicam cada cenário na `develop` atual não foram re-derivados.
- **Decisões D-KI36-1 a D-KI36-3.** Não encontrei registro de decisão nos comentários da #51. Não pesquisei outras Issues.

### 11.6 Atualização de 04/12 (rodada 113)

Depois da base `8c4cb776`, a `develop` `b31cfa206f89cf229db31d219604d6237243b8ff` trouxe o elo automático DEV → HOM (PR #367), desligado, e houve o primeiro ciclo DEV iniciado por `schedule` (`47326424705/a1`, ciclo `47326670728/a1`, leitura independente `47328429528/a1`, todos `success`). Os fatos, os runs e o que não se prova estão no §4.6 de [matriz-paridade-ki-37-provas-existentes.md](matriz-paridade-ki-37-provas-existentes.md). Esses fatos movem a lista da D51 §9, não os estados do §11.4: a contagem do §11.3 não foi re-derivada e continua a de `8c4cb776`.

### 11.7 Atualização de 04/12 (rodada 114)

Sobre a `develop` `707d3a6b77786184d555f191675090b1dd5bb85e`, entraram os recibos concluídos depois de 15:40Z: as cadeias DEV manuais de `java25` (`47377566788/a1`) e `go1-27` (`47405217805/a1`), a cadência de 2 h do #377, o primeiro slot de 20:17Z sem evento `schedule` e o ato 7 do #218 (`HOLD D46_NOT_PASSED`). Os fatos, os runs e o que não se prova estão no §4.7 de [matriz-paridade-ki-37-provas-existentes.md](matriz-paridade-ki-37-provas-existentes.md). Nenhum estado do §11.4 muda e a contagem do §11.3 continua a de `8c4cb776`: não foi re-derivada. O `recover-hom.yml` segue sem execução.
