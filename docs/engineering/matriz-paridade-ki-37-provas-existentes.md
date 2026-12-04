# Provas hospedadas existentes para a matriz de paridade e para a lista da D51 §9 (KI-37)

| Informação | Valor |
| --- | --- |
| Data | 2026-12-04 |
| Estado | **Relatório documental.** Reúne por cenário a prova hospedada que já existe e diz o que falta. Não dá PASS, não executa nada, não despacha ensaio e não decide nenhuma DEC |
| Task | KI-37, Issue [#52](https://github.com/alric-corp/alric-containers-image-base-v2/issues/52), parte documental, reserva [#36/7401338898](https://github.com/alric-corp/alric-containers-image-base-v2/issues/36#issuecomment-7401338898) item 2 |
| Base | `develop` `8c4cb77613cbd95f36dd30655d523ca8a9675ccf`, atualizada por merge da `develop` `b31cfa206f89cf229db31d219604d6237243b8ff` (§4.6) e, na rodada 114, sobre a `develop` `707d3a6b77786184d555f191675090b1dd5bb85e` (§4.7) |
| Autoria | Kiro Worker |
| Revisão | Codex B, sem autoria. O aceite é do Owner |
| Arquivos | este relatório (novo) e o §11 de [matriz-paridade-ki-36.md](matriz-paridade-ki-36.md) |

## 1. O que este relatório contém

1. A matriz de 77 cenários do #51 (documento [matriz-paridade-ki-36.md](matriz-paridade-ki-36.md)) preenchida no seu §11, com a prova hospedada por cenário.
2. A lista da D51 §9, com 7 cenários positivos e 13 negativos, que o corpo da [#240](https://github.com/alric-corp/alric-containers-image-base-v2/issues/240) usa como critério de "execução hospedada real" (§3 abaixo).
3. As lacunas que mudam o resultado (§4).
4. Uma proposta escrita de ensaios hospedados, sem despacho (§5).

### 1.1 Escala

A mesma do §11.1 da matriz: `CR`, `CR parcial`, `TC`, `TC parcial` e `ND`. Resumo das regras:

- Só conta como `CR` o que um artefato ou um registro publicado mostra em execução hospedada.
- Ausência de leitura não é prova.
- Resultado positivo não prova recusa.
- `INCONCLUSIVO` e `NÃO EXECUTADO` não contam.
- Nada foi simulado.

### 1.2 Como as leituras foram feitas

Todas as fontes foram relidas por GET em 2026-12-04: metadados dos runs (evento, ramo, SHA, conclusão), lista de artefatos e o campo `digest` de cada um, e os comentários citados. Três ZIPs foram baixados e tiveram o SHA-256 recalculado, com o mesmo valor do `digest` da API: a promoção DEV `47064466464/a1`, a promoção HOM `47150577464/a1` e a janela S3 `42694019658/a1`. Os demais foram lidos pelo registro publicado. Os logs dos runs não foram lidos. As fontes têm sigla na tabela do §11.2 da matriz, e este relatório usa as mesmas siglas.

Os relatórios abertos trazem identificadores da conta e da role de operação sem máscara. Este relatório e o §11 citam só hashes, IDs de run e IDs de artefato.

## 2. Resultado da matriz de 77 cenários

| Estado | Cenários |
| --- | --- |
| `CR` | 4: `A2-01`, `LC-20`, `A2-09`, `A2-20` |
| `CR parcial` | 15 |
| `TC` | 36 |
| `TC parcial` | 5 |
| `ND` | 17 |

O que sustenta cada grupo:

- **`A2-01`.** O `op_id` do relatório de promoção `op-promote-r47064466464-a1` é o run 47064466464, tentativa 1, e o `context.json` do mesmo ZIP confirma. Na HOM, `op-promote-r47150577464-a1` é o run 47150577464, tentativa 1.
- **`LC-20`, `A2-09`, `A2-20` (S3).** A janela `K08` (`42694019658/a1`) observou a ausência confirmada (H-12), o 403 de dono errado (H-13), o marcador corrente (H-08), o 412 com versão original preservada (H-03) e a separação entre bytes iguais e bytes diferentes (H-04). Isso atende o critério E1 desses cenários. O E0 deles já era `TC` ou parcial, e a revisão precisa conferir a leitura dos critérios (§4.3).
- **Plano real da promoção DEV.** O relatório do `promote` `47064466464/a1` mostra 21 decisões: 1 `ELIGIBLE`, 11 `BLOCKED` com `NOT_REQUESTED` e `WATERMARK_AHEAD`, 8 `BLOCKED` só com `NOT_REQUESTED` e 1 `BLOCKED` com `NOT_REQUESTED` e `APPROVAL_MISSING`. Isso dá `CR parcial` para `LC-05`, `A2-12` e `LC-24`.
- **HOM.** A cópia entre contas sem build, com manifestos, blobs e referrers comparados pelo leitor independente, dá `CR parcial` para `LC-23` e `A2-14`. Os cenários HOM negativos (`LC-14`, `LC-25`, `LC-36`) ficam `ND`.
- **ECR.** A janela `K10` deu `CR parcial` para `LC-10`, `LC-16` e `LC-35`. Os cenários que dependem de K-06, K-07 e K-08 (`LC-12`, `LC-26`, `LC-31`, `LC-32`, `A2-06`, `A2-07`) não ganham prova, porque esses três itens ficaram `INCONCLUSIVO`.
- **Recovery e cutover.** Nenhum tem prova. O `recover-hom.yml` está instalado na `develop` e não tem execução nenhuma (GET da lista de runs em 04/12, resultado vazio). Os cenários `CUT` dependem da V2-03.

## 3. Lista da D51 §9 (#240)

Os IDs `D51-P1` a `D51-P7` e `D51-N1` a `D51-N13` seguem a ordem do corpo da #240. Eles são diferentes dos `N1` a `N4` da matriz de 77 cenários.

Os corpos de #240 e #52 foram relidos hoje. O retrato da #240 de 04/12 02:19Z diz "1 de 5 critérios cumprido (o 4)".

### 3.1 Positivos

| ID | Cenário | Prova existente | Estado | Falta |
| --- | --- | --- | --- | --- |
| `D51-P1` | Detecção recorrente sem disparo manual | `event=schedule` real: pai `47116615496/a1` (ZIP 15726851563, SHA-256 no §11.2 da matriz), que criou o único filho `47116874152/a1`; avaliação por `schedule` atrasada `47214362618/a1` (ZIP 15777532113). Ato 6 (`CYCLE_DEV_SCHEDULE_ENABLED`) em [#179/7372355683](https://github.com/alric-corp/alric-containers-image-base-v2/issues/179#issuecomment-7372355683) | `CR parcial` | o filho de 03/12 parou em `register` por `DEVELOP_MOVED_CONSUMED`. Em 04/12 um `schedule` produziu um filho que chegou ao fim em DEV (§4.6). Falta o `schedule` repetido em vários slots e o `NOTHING_TO_DO` |
| `D51-P2` | Atualização elegível com PR e merge automáticos | `mechanical-update-open.yml` e `mechanical-update.yml` estão na `develop`. A lista de runs de ambos está vazia (GET em 04/12) | `ND` | prova do estado atual e decisão do Owner sobre ligar. Sem proposta de ensaio aqui |
| `D51-P3` | Build, validação, publicação e assinatura automáticos | cadeia da `D54`, todos `success`, mas disparada por `workflow_dispatch` (`47062616557/a1`). Sob `schedule`: build, scan e publicação `47326771153/a1` e assinatura `47327128769/a1`, `success` (§4.6) | `CR parcial` | repetir em outros slots. Há um ciclo só |
| `D51-P4` | Aprovação e promoção DEV automáticas | aprovação por política `47064043200/a1` (`APPROVED/CREATED`), promoção `47064466464/a1` (`PROMOTED`), leitura independente `47064897770/a1` com 22 de 22 checagens. Em 04/12, no ciclo por `schedule` (§4.6): aprovação por política `47327726013/a1`, promoção `47327997285/a1` e leitura independente `47328429528/a1`, `success` | `CR parcial` | repetir em outros slots. Há um ciclo só |
| `D51-P5` | Aprovação e promoção HOM automáticas, sem soak | HOM `47150577464/a1` por `workflow_dispatch`; aprovação por política `ALREADY_APPROVED` sobre a emissão `47115480961/a1`. Em 04/12 o elo automático DEV → HOM entrou na `develop` (PR #367, merge `b31cfa20`), mas está desligado: `CYCLE_HOM_ENABLED` ausente (§4.6). Nenhuma execução do elo | `CR parcial` | a execução do elo, com o ato 3a e a primeira seleção natural de `nodejs24`. Ativação é do Owner |
| `D51-P6` | Verificação independente do digest e do estado final | DEV: ZIP 15697973238, 22 de 22 checagens. HOM: ZIP 15749992745, `PROMOTED`. Lote #215: seis leituras independentes em série, todas na tentativa 1 | `CR` | repetir dentro de D51-P1 e D51-P5 |
| `D51-P7` | Ciclo sem mudança elegível termina em `NOTHING_TO_DO` | nenhum run. O status existe no código (`cycle_orchestrator.py`, motivos) e nos contratos | `ND` | uma avaliação hospedada em que nenhuma unidade esteja elegível. Hoje cinco unidades estão em HOLD estrutural `NO_BASELINE` ([#179/7399911317](https://github.com/alric-corp/alric-containers-image-base-v2/issues/179#issuecomment-7399911317)), e a condição exata do veredito é a confirmar pelo Codex B |

### 3.2 Negativos

Resposta segura exigida: HOLD ou recusa sem escrita, com `stable` preservado.

| ID | Cenário | Prova existente | Estado | Falta |
| --- | --- | --- | --- | --- |
| `D51-N1` | CVE sem correção | nenhuma execução hospedada encontrada | `ND` | candidato com CVE crítica ou alta sem correção recusado sem publicar |
| `D51-N2` | Assinatura inválida | nenhuma | `ND` | assinatura de outra identidade recusada pelo leitor |
| `D51-N3` | Checksum divergente | nenhuma | `ND` | pacote de entrada com checksum alterado recusado antes de instalar |
| `D51-N4` | TRUST ou SCAN reprovado | TRUST e SCAN `PASSED` na `D54` e na HOM (positivo). Nenhuma reprovação | `ND` | candidato reprovado em TRUST e outro em SCAN, com HOLD |
| `D51-N5` | Cobertura funcional insuficiente | nenhuma execução com esse motivo localizada. O HOLD da `go1-26` teve outra causa (`DEVELOP_MOVED_CONSUMED`) | `ND` | HOLD com motivo de cobertura |
| `D51-N6` | PR fora da allowlist | nenhuma (workflows mecânicos sem run) | `ND` | PR de teste recusado |
| `D51-N7` | CI reprovada | nenhuma prova de que o fluxo mecânico recuse o merge | `ND` | mesma PR com CI vermelha, sem merge |
| `D51-N8` | Perda de runner durante escrita | nenhuma. RETRY e REMEDIATE idempotentes existem no contrato, sem execução hospedada | `ND` | interrupção real em janela autorizada, estado reconciliado |
| `D51-N9` | Estado de promoção desconhecido | `HOM-F` (`47115967293/a1`) parou por `TypeError` e não gravou nada. Não foi uma leitura indeterminada provocada | `ND` | leitura indeterminada real resultando em `Indeterminate`, sem escrita |
| `D51-N10` | Execuções concorrentes | `ALREADY_DISPATCHED` na repetição do despacho da D54 ([#179/7372105461](https://github.com/alric-corp/alric-containers-image-base-v2/issues/179#issuecomment-7372105461)); `ALREADY_APPROVED` na HOM. Elas são repetições em sequência | `CR parcial` | duas execuções simultâneas do mesmo ciclo, uma escrevendo e outra recusando |
| `D51-N11` | Indisponibilidade temporária de serviços | nenhuma | `ND` | falha transitória real com RETRY registrado |
| `D51-N12` | Reexecução do mesmo ciclo sem duplicidade | `ALREADY_DISPATCHED` (D54); `ALREADY_APPROVED` (HOM); chave natural `cb006e13d541b7848961e28a36b4afcd430172714144ff8280726e0e8e0ce89d` consumida do filho de 03/12 ([#235/7399897036](https://github.com/alric-corp/alric-containers-image-base-v2/issues/235#issuecomment-7399897036)) | `CR parcial` (manual) | repetir sob `schedule` no mesmo slot |
| `D51-N13` | Falta do `schedule` esperado | atraso de 82.357 s medido em `CRON` (`late_start` com limite de 1.800 s); atraso de 8.095 s em 03/12 ([#179/7380029492](https://github.com/alric-corp/alric-containers-image-base-v2/issues/179#issuecomment-7380029492)). O corpo da #240 marca o critério 4 como cumprido | `CR parcial` (atraso) | ausência total de um slot: a listagem por GET não mostra `schedule` entre `47326424705/a1` e o slot de 20:17Z de 04/12 (§4.7). A detecção hospedada da ausência pelo resumo diário não foi demonstrada |

Outros resultados reais aparecem no corpo da #240 e não pertencem a esta lista: a recusa de destino `46796748410/a1` (ZIP 15565005417, SHA-256 `a3c148e10f29d0f39938089774c7787b5ef3f4c13e740c62ed23e1403ac258c6`), os HOLDs globais `UNIT_OPEN_HOLD` (`46847404589`, `46937907428`, `47118885073`, `47214362618`), `DEVELOP_MOVED_CONSUMED` (`47116874152`) e o HOLD do plano HOM (`47115967293`). Eles são respostas seguras de operação, e nenhum fecha um negativo da D51.

O encerramento governado `ENC` (`47257725340/a1`, ZIP 15804541891) é o positivo hospedado de `CLOSED_AFTER_DEVELOP_MOVED`, com `execute_selected=false`, zero filhos e zero escritas AWS. Ele não pertence à lista da D51 §9.

## 4. O que muda o resultado

### 4.1 O resultado de `K10` não vale para o código atual

O próprio registro da #21 ([#21/6972665674](https://github.com/alric-corp/alric-containers-image-base-v2/issues/21#issuecomment-6972665674)) diz que, para o corte atual, todos os cenários da KI-10 estão NÃO EXECUTADOS. Desde `011df7c0` mudaram `ecr_index.py`, `ecr_registry.py` e a harness de `hosted/ecr_conformance/`. Os `CR parcial` de ECR (`LC-10`, `LC-16`, `LC-35`) valem para `011df7c0`.

### 4.2 O adaptador de recibos mudou depois da janela S3

`s3_receipts.py` (+94 linhas) e `s3_releases.py` mudaram depois de `011df7c0`. O driver S3, `s3_states.py` e `hosted/s3_conformance/` não mudaram. Os `CR` de `LC-20`, `A2-09` e `A2-20` valem para a janela. Para o adaptador atual de recibos, a conformidade hospedada não foi medida.

### 4.3 Mapeamento de hipótese para critério

Nenhum relatório de janela cita o ID de um cenário do catálogo. A relação entre `H-xx` ou `K-xx` e o critério E1 ou E2 do §7.3 é uma leitura feita aqui. A revisão do Codex B deve conferi-la linha a linha.

### 4.4 Texto desatualizado na matriz

O §3 da matriz diz, para o `G01-01`, que não há preflight da V2 implementado. O `promote-dev.yml` já grava `s3-records-preflight.json` com 5 verificações, e o da `D54` está no ZIP 15698422403 (PASS, 08:13:04Z, antes do início do `promote` às 08:14:32Z). Não são os 20 checks do G01, e o §3 do documento da matriz não foi editado (só o §11 foi acrescentado).

### 4.5 Ressalvas de leitura

- As janelas `K08`, `K10` e `K11` usam recursos sintéticos de conformidade.
- A `K10` ficou com K-06, K-07 e K-08 inconclusivos e K-18 divergente. O Owner aceitou a classificação "falha do harness" para as quatro leituras inconclusivas da hipótese H-07 ([#21/6972665674](https://github.com/alric-corp/alric-containers-image-base-v2/issues/21#issuecomment-6972665674)).
- As decisões D-KI36-1 a D-KI36-3 não foram encontradas nos comentários da #51. Não busquei em outras Issues.
- A #19 (KI-08) e a #21 (KI-10) estão em pausa por decisão do Owner de 14/11. Reabri-las é decisão dele.

### 4.6 Atualização de 04/12 (rodada 113): ciclo DEV por `schedule` e elo DEV → HOM

Base mesclada: `develop` `b31cfa206f89cf229db31d219604d6237243b8ff`. Fatos lidos por GET em 04/12. Só entra o que está integrado ou publicado.

| Fato | Prova | Estado |
| --- | --- | --- |
| Primeiro ciclo DEV iniciado por `schedule` chegou à leitura independente | avaliação por `event=schedule` `47326424705/a1` (`develop`, `dc9bfeea`, `success`). Ciclo DEV `go1-26` `47326670728/a1` (`success`, ZIP 15838895711, SHA-256 `598d2e0e0d1d5c5cb7f81bb5fe3befbe8db0c57947972ea9dd3eb402a3ca3891`). Cadeia `47326771153` (build), `47327128769` (assinatura), `47327407522` (registro), `47327527220` (smoke), `47327726013` (aprovação por política), `47327997285` (promoção), `47328429528` (leitura independente, ZIP 15838680779, SHA-256 `52763644ea8436eb8ffd82ff351ab3f961b91153600fda926d0b662fc2a1c70c`), todos `success` na tentativa 1 em `dc9bfeea`. Leitura do resultado: [#179/7412426753](https://github.com/alric-corp/alric-containers-image-base-v2/issues/179#issuecomment-7412426753), `go1-26` `PROMOTED`, `complete=true`, `coherent=true`. Os `digest` dos dois ZIPs conferem com a API. Os ZIPs não foram baixados nem abertos aqui | `CR parcial` para `D51-P1`, `D51-P3`, `D51-P4` e `D51-P6` |
| Elo DEV → HOM implementado e integrado | PR #367 integrado como `b31cfa20` (pais `dc9bfeea` e `930a8ad3`), recibo [#240/7413067919](https://github.com/alric-corp/alric-containers-image-base-v2/issues/240#issuecomment-7413067919). Pareceres PASS [7412542955](https://github.com/alric-corp/alric-containers-image-base-v2/issues/240#issuecomment-7412542955) e [7412882243](https://github.com/alric-corp/alric-containers-image-base-v2/issues/240#issuecomment-7412882243). CI de push `47343898143`, `success` | integrado |
| Elo DEV → HOM desligado | a lista de variáveis de Actions do repositório (GET em 04/12) não tem `CYCLE_HOM_ENABLED` | nenhuma execução do elo |
| Correção #370 (`fix(#218)`, medir) | PR aberto e não integrado (GET em 04/12) | fora desta matriz |

O que o ciclo de 04/12 **não prova**:

- Um `schedule` repetido em vários slots, e `NOTHING_TO_DO` (`D51-P7`).
- Qualquer execução HOM pelo elo. `D51-P5` continua `CR parcial`, e o positivo HOM depende do ato 3a do Owner e da primeira seleção natural de `nodejs24`.
- Os cenários da matriz de 77: os estados do §11.4 da matriz não foram re-derivados e a contagem do §2 não muda. As janelas `K08`, `K10` e `K11` seguem no SHA `011df7c0`.
- O conteúdo dos logs dos runs, que não foram lidos.
- O P3 da #240/7413067919: a matriz de identidades declara H-4 só com `GetObject`, embora a trava use `PutObject`. Fica para a próxima mudança daquela matriz.

### 4.7 Atualização de 04/12 (rodada 114): recibos concluídos depois de 15:40Z

Base lida: `develop` `707d3a6b77786184d555f191675090b1dd5bb85e`. Metadados dos runs e `digest` dos artefatos lidos por GET em 04/12 às 20:55Z. Só entra o que está concluído e tem run. Os ZIPs não foram baixados nem abertos, e os logs não foram lidos. Cenários já demonstrados nas seções anteriores não são repetidos: as duas cadeias novas repetem `D51-P3`, `D51-P4` e `D51-P6` em outras unidades e não mudam o estado deles.

| Fato | Prova (GET) | Efeito na lista da D51 §9 e na matriz de 77 |
| --- | --- | --- |
| Cadeia DEV completa de `java25`, por `workflow_dispatch` manual | ciclo `47377566788/a1` (`c04c4879`, `success`, ZIP 15862408921, `digest` SHA-256 `08c224c3…3928`). Build `47377672413`, assinatura `47378790689`, registro `47379810047`, smoke `47379959996`, aprovação por política `47380283108`, promoção `47380899730`, leitura independente `47381521677/a1` (ZIP 15864780363, `digest` SHA-256 `c794c739…b68c`), todos `success` na tentativa 1. Resultado: [#215/7418295301](https://github.com/alric-corp/alric-containers-image-base-v2/issues/215#issuecomment-7418295301) (`PROMOTED`, `complete=true`, `coherent=true`) | repete `D51-P3`, `D51-P4` e `D51-P6` com outra unidade. É manutenção manual, não `schedule`: não move `D51-P1` |
| Cadeia DEV completa de `go1-27`, por `workflow_dispatch` manual | ciclo `47405217805/a1` (`48ee71a8`, `success`, ZIP 15878504968, `digest` SHA-256 `dd41bf3b…4252`). Build `47405288572`, assinatura `47405809839`, registro `47406235070`, smoke `47406384591`, aprovação `47406623461`, promoção `47406947846`, leitura independente `47407458546/a1` (ZIP 15880635579, `digest` SHA-256 `0bfca98a…f2ff`), todos `success` na tentativa 1. Resultado: [#215/7421808997](https://github.com/alric-corp/alric-containers-image-base-v2/issues/215#issuecomment-7421808997) | idem Java 25 |
| Cadência de 2 h integrada | PR #377 integrado como `48ee71a8` às 18:58:51Z; CI de push `47403439005`, `success`. Recibo: [#179/7421385538](https://github.com/alric-corp/alric-containers-image-base-v2/issues/179#issuecomment-7421385538). Avaliações de catálogo por `workflow_dispatch` com `execute_selected=false`: `47386646499/a1` (`c04c4879`, ZIP 15868891266, `digest` SHA-256 `1c7c3c70…424e`) e `47407924405/a1` (`48ee71a8`, ZIP 15879999945, `digest` SHA-256 `b4a882b0…ff8f`) | muda o perfil do `schedule` (`17 */2 * * *`, 7.200 s). Nenhum cenário muda de estado. As duas avaliações são leitura sem despacho |
| Primeiro slot da cadência nova (20:17Z) sem evento | por GET, a listagem de `cycle-schedule.yml` com `event=schedule` tem 19 execuções e a mais recente é `47326424705/a1` (11:34:24Z). Nenhuma foi criada depois do merge de #377. Classificação `CRON_AUSENTE` registrada em [#179/7423823399](https://github.com/alric-corp/alric-containers-image-base-v2/issues/179#issuecomment-7423823399) e a análise pedida em [#179/7423853825](https://github.com/alric-corp/alric-containers-image-base-v2/issues/179#issuecomment-7423853825) | `D51-N13` segue `CR parcial` (§3.2). A janela de atraso do slot de 20:17Z segue em observação, e o slot de 22:17Z ainda não ocorreu na leitura |
| Ato 7 do #218: recusa `HOLD D46_NOT_PASSED` de `nodejs22` 22.23.5 | captura `47364374402/a1` (`802d8496`, `success`, artefato 15855089171, `digest` SHA-256 `6800c9f0…d094`) e prova `47366253678/a1` (`802d8496`, `failure` com `proof.json`, artefato 15855314861, `digest` SHA-256 `b4ffe47c…69a5`). Resultado: [#218/7416332983](https://github.com/alric-corp/alric-containers-image-base-v2/issues/218#issuecomment-7416332983). Leitura independente sem autoria da prova: [#218/7421074646](https://github.com/alric-corp/alric-containers-image-base-v2/issues/218#issuecomment-7421074646), com as mesmas 14 regressões | resposta segura de operação, como os HOLDs do §3.2: recusa por regressão de CVE, sem escrita e sem candidata. Não fecha nenhum negativo da D51. A atribuição a `D51-N1`, `D51-N4` ou `D51-N5` não foi feita aqui e fica para a revisão |
| Recovery HOM | `recover-hom.yml` segue com 0 execuções (GET da lista de runs). O PlanRecovery (#374, `f07da62d`) está aberto e não integrado. #368 (runbook) integrado em `c04c4879` | `LC-13`, `LC-15`, `LC-37` a `LC-40`, `A2-15` e `A2-16` não mudam |

Outros fatos lidos por GET que não movem nada: o catálogo de [#179/7421863763](https://github.com/alric-corp/alric-containers-image-base-v2/issues/179#issuecomment-7421863763) mostra `dotnet10` `ELIGIBLE` com `WOLFI_CHANGED`, e só `nodejs22`, `nodejs26` e `python3-15` em `NO_BASELINE` (eram cinco em §3.1). `D51-P7` continua `ND`: houve seleção elegível, não `NOTHING_TO_DO`. A variável `CYCLE_DEV_SCHEDULE_ENABLED` existe e `CYCLE_HOM_ENABLED` não (lista de variáveis do repositório, GET): o elo DEV → HOM segue desligado e sem execução. #374 e #379 estão abertos. #375 e #376 estão integrados, e nenhum deles entra na matriz.

Não provado, e marcado como tal:

- `schedule` repetido na cadência nova, e a entrega tardia do slot de 20:17Z.
- Detecção hospedada da ausência de um slot (o `CRON_AUSENTE` citado vem de leitura feita fora de um run identificado).
- Qualquer execução HOM pelo elo, e o ato 3a.
- Os estados dos 77 cenários: não foram re-derivados e a contagem do §2 não muda.
- O conteúdo dos ZIPs e dos logs dos runs desta seção.

## 5. Proposta de ensaios hospedados (sem despacho)

Esta seção é só proposta. Nenhum ensaio foi disparado, e cada um depende de pré-registro no item, faixa e despacho único, nos termos da reserva [#36/7401338898](https://github.com/alric-corp/alric-containers-image-base-v2/issues/36#issuecomment-7401338898). Eles não podem se sobrepor a outra operação nem ao ciclo agendado. Todos usam só workflows já instalados na `develop`, a role operacional única e as permissões existentes, sem identidade nova.

| Ensaio | Cenários | Identidade e ambiente | Resultado esperado | Pré-condição |
| --- | --- | --- | --- | --- |
| **E-S3**: nova janela de conformidade S3 no SHA atual da `develop`, `ki08-s3-conformance.yml` | `LC-20`, `LC-21`, `LC-34`, `A2-05`, `A2-08`, `A2-09`, `A2-20`, `N4`, `LC-11` (parcial) | role operacional, DEV, buckets de conformidade, prefixo da janela | H-01 a H-16 `PASS` ou `OBSERVADO`, limpeza `PASS`, saída 0, com os recibos pelo adaptador atual | Owner levanta a pausa da #19 e autoriza uma janela. Análise por Worker que não disparou |
| **E-ECR**: nova janela de conformidade ECR, `ki10-ecr-conformance.yml` | `LC-10`, `LC-12`, `LC-16`, `LC-26`, `LC-31`, `LC-32`, `LC-35`, `A2-06`, `A2-07` | role operacional, DEV, TE-1 e TE-2 | K-01 a K-14, K-17 e K-18 sem `INCONCLUSIVO` e sem `DIVERGENTE`. K-15 e K-16 seguem fora da fatia | Owner levanta a pausa da #21 e autoriza uma janela com a exclusividade externa de TE-1 e TE-2, como pede o registro #21/6972665674 |
| **E-SCHED**: observação passiva de `event=schedule` na `develop` protegida. O único evento de 04/12 foi `47326424705/a1` (§4.6), que o #179/7423823399 atribui ao slot de 03/12 23:17Z, entregue com 44.265 s de atraso. Fica a repetição em outros slots, agora na cadência `17 */2 * * *` (§4.7) | `D51-P1`, `D51-P3`, `D51-P4`, `D51-P6`, `D51-N12`, `D51-N13` | OIDC da pipeline, DEV | decisão, intenção e recibo próprios, um único filho, promoção `PROMOTED` e leitura independente, sem merge durante o ciclo | proteção da base pela OP1 durante o ciclo ([#240/7399922855](https://github.com/alric-corp/alric-containers-image-base-v2/issues/240#issuecomment-7399922855)). Sem despacho |
| **E-CONC**: duas execuções simultâneas do mesmo ciclo | `D51-N10` | OIDC da pipeline, DEV | uma escreve e a outra recusa, sem duplicidade | janela autorizada e unidade elegível. Pode seguir o E-SCHED |
| **E-CONS**: ensaio da jornada do consumidor sobre `r47062944127-a1` | contexto de [#55](https://github.com/alric-corp/alric-containers-image-base-v2/issues/55), recusas de consumo | role operacional, workflows já instalados | itens da jornada executados com recusas em contraprova | reserva própria 1 do #36/7401338898. Fora do escopo desta entrega |

Fora desta proposta:

- **Cenários HOM** (`LC-14`, `LC-25`, `LC-36`, `A2-17`, `D51-P5`). O chamador governado da #240 está integrado e desligado (§4.6). Esperam o ato 3a do Owner e a primeira seleção natural de `nodejs24`. Esta entrega não propõe um segundo chamador.
- **Recovery** (`LC-13`, `LC-15`, `LC-37` a `LC-40`, `A2-15`, `A2-16`). Esperam o PlanRecovery (#374, aberto em 04/12) e a janela da #44. O pré-registro condicional do ensaio de retomada e reconciliação está em [#50/7424025614](https://github.com/alric-corp/alric-containers-image-base-v2/issues/50#issuecomment-7424025614) e depende da admissão da OP1.
- **Cutover** (`A2-10`, `A2-18`, `A2-19`, `G01-03`). Esperam a V2-03.
- **PR mecânico** (`D51-P2`, `D51-N6`, `D51-N7`). Dependem do titular da D19-R1 e de decisão do Owner.
- **Negativos de verificação** (`D51-N1` a `D51-N5`, `LC-22`, `LC-27`). Exigem um falso real (um candidato reprovado de verdade), e esta entrega não propõe um mecanismo que o repositório ainda não tenha.
- **`D51-P7`.** Depende de nenhuma unidade em HOLD estrutural.

## 6. Pendências nominais

| Pendência | Quem resolve |
| --- | --- |
| Conferir o mapeamento H e K para E1 e E2 (§4.3) | Codex B, revisor |
| Decisão do Owner sobre reabrir #19 e #21 e autorizar janelas | Owner |
| Ativação do chamador governado HOM (`CYCLE_HOM_ENABLED`, ato 3a) | Owner |
| Decisões D-KI36-1 a D-KI36-3 | Owner |
| Prova do estado do fluxo mecânico (D51-P2, N6, N7) | titular da D19-R1 |
| Atualizar o corpo da #52 e da #240 com este retrato | OP1 (escritora do Project) |
