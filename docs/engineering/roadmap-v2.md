# Roadmap único da Factory Distroless V2

| Informação | Valor |
| --- | --- |
| Data | 2026-10-23 |
| Estado | PROPOSTO ao owner. Substitui a sequência aberta de tarefas pequenas por quatro marcos com definição objetiva de pronto |
| Base | `v2-00/claude-foundation` em ``bd3c260`` (CL-06 integrada) |
| Forma de trabalho | Claude: integrador e contratos compartilhados. Codex: implementação de componentes e testes. Kiro: testes adversariais, conformidade, revisão independente e leitura AWS. **Um gate de aceite por capacidade:** defeito material bloqueia; observação editorial ou melhoria não bloqueante vai para o backlog (§7), sem nova rodada. O rigor de revisão dupla fica para as operações sensíveis: S3, ECR, identidade e estados |
| Quadro operacional | [`tarefas-v2-00.md`](tarefas-v2-00.md) (tarefas, SHAs, aceite); este documento tem só capacidades, dependências e critérios |

## 1. Definição de pronto da V2

A V2 está **pronta para substituir a V1** quando todos os critérios abaixo tiverem evidência registrada. Nenhum é "quase".

| # | Critério | Evidência exigida |
| --- | --- | --- |
| R1 | **Paridade de comportamento.** Os 50 cenários de lifecycle (P), os 20 da matriz A.2 e os 3 do G01 passam na V2, offline, sobre o modelo S3 e os fakes | suíte verde com a rastreabilidade do [`catalogo-cenarios-falha.md`](catalogo-cenarios-falha.md) completa (hoje: 77 cenários registrados; cobertura por etapa na CL-05A §10) |
| R2 | **Promoção DEV por unidade, real.** A demonstração da meta imediata (§4) executada com S3 e ECR reais em ambiente controlado: Go 1.26 promovido, Python com falha local isolada, recibos, evidências e estados gravados e confirmados por leitura independente do Kiro | relatório da execução + leitura AWS independente, no quadro |
| R3 | **HOM.** `PlanPromotion` e `ExecutePromotion` HOM com cópia por digest, barreira por fase, registro HOM (G3/G4) e o revisor humano conforme a decisão D8 | execução controlada em HOM + evidência |
| R4 | **Recovery.** `PlanRecovery` e execução, com re-scan e trust válidos, motivo registrado e hold pós-recovery (R2, G5, G6, P1–P3 decididas) | execução controlada + evidência |
| R5 | **Build e gates.** Uma release V2 construída por unidade, assinada, atestada, escaneada e publicada no ECR DEV com registro create-once, pelos workflows V2 ou pelo executor compartilhado (D4) | run verde + registro de release lido pela V2 |
| R6 | **Operação.** Workflows V2 com dispatch e cron, trava por destino, kill switches, saúde e alertas, runbooks (`resume`, `recover`, `reconcile`); V1 desligada de forma reversível; cutover executado em janela exclusiva com rollback testado | runbook executado + checklist de cutover assinado pelo owner |
| R7 | **Governança.** ADR-0001 (adota 0010/0011), `CONTRIBUTING.md`, proteção de branch, identidade de execução própria (nova trust OIDC para o `repository_id` da V2), histórico publicado no remoto | PR mergeado em `main` com CI verde |

Fora da definição de pronto, por decisão separada: paralelismo físico por unidade (ADR-0011, OPEN), SBOM Analytics e HGC-04 (D12), site de documentação, dívidas herdadas listadas no inventário §15.

## 2. Onde estamos (2026-10-23)

| Capacidade | Situação | Evidência |
| --- | --- | --- |
| Fundação Python, arquitetura, CLI (`units list/validate`) | concluída localmente | CL-01..CL-03; 13 testes de CLI, 9 de fronteiras |
| Catálogo de 9 unidades e 16 artefatos | concluído | CO-01, KI-01; 65.536 subconjuntos iguais à V1 |
| Regras de seleção, elegibilidade e isolamento DEV | concluídas | CO-02 (`4269409`); contrato CO-02 §9 |
| Casos de uso DEV (plan, execute, reconcile) sobre portas simuladas | validados | CL-05B I1, G2.1, G2.2A, G2.2B; 282 testes de lifecycle |
| Modelo S3 de referência (offline, só testes) | integrado e revisado | KI-04 (`d88d390`); 65 testes |
| **Adapter S3 de recibos e evidências (`TerminalReceipts`)** | **integrada** | CL-06 (`720374e`, merge `bd3c260`); 85 testes de adapter; suíte `524 testes` |
| Contrato do adapter de estados (`UnitStates`) | contratado | CL-07 §A; implementação CO-03 (Codex) em andamento |
| Demais adapters, transporte real, executor, build, gates, publicação, HOM, recovery, workflows, AWS, cutover | não iniciados | §3 |

"Concluído" é escopo local validado: nada foi publicado no remoto, homologado na AWS nem autorizado a operar.

## 3. Marcos e capacidades

Cada linha tem um responsável por papel, uma dependência explícita e um critério de pronto verificável. IDs estáveis: `M1-xx` persistência, `M2-xx` execução, `M3-xx` AWS, `M4-xx` operação. A coluna "Meta" diz o que a demonstração DEV (§4) precisa: `offline`, `aws` ou `depois`.

### M1 — Persistência e adapters

| ID | Capacidade | Existe hoje | Falta | Depende de | Papel | Meta | Pronto quando |
| --- | --- | --- | --- | --- | --- | --- | --- |
| M1-01 | `TerminalReceipts` S3 | `adapters/s3_receipts.py` + codec, CL-06 | — | — | — | offline | integrada (`bd3c260`) |
| M1-02 | `UnitStates` S3 | contrato CL-07 §A | implementação e testes | M1-01 | Codex (CO-03) | offline | gate §A.9 |
| M1-03 | `ReleaseRecords` S3, só leitura sobre o layout da V1 | esboço CL-07 §B; fake | fixtures reais (KI-05), contrato fechado, implementação | KI-05, CL-07 §B | Kiro → Claude → Codex (CO-04) | aws | lê as releases reais da V1 em modo sombra |
| M1-04 | `PolicyProvider` por arquivos (`promote-*.json`, `signing-identities.json`, `promotion-quarantine.json`) | fake; formatos no inventário §5 | contrato (CL-08) + adapter | — | Claude → Codex | offline | policies reais da V1 lidas sem mudar o formato |
| M1-05 | `Clock` do sistema | fake | adapter trivial na camada de composição | — | Codex (com M1-09) | offline | relógio injetado, nunca lido no domínio |
| M1-06 | `ImageRegistry` ECR (`read_stable`, `write_stable` por índice, `copy_image` com referrers) | fake; semântica no inventário §4 | modelo de referência ECR (Kiro), contrato, adapter | KI-07 | Kiro → Claude → Codex | aws | gates e read-back reais em DEV |
| M1-07 | `ArtifactVerifier` (cosign verify, attestations, Trivy, quarentena) | fake; G5 | contrato + adapter por subprocesso de ferramentas pinadas | M1-04, D5 | Claude → Codex | aws | verificação real de uma imagem V1 em DEV |
| M1-08 | Transporte S3 real | nenhum | SDK ou CLI (D8j, dependência registrada), tradução de erros, timeouts, paginação, política de tentativas declarada | D8g–D8j, M3-02 | Claude (contrato) → Codex | aws | conformidade hospedada (M3-05) |
| M1-09 | Composição das portas por configuração (`LifecyclePorts` a partir de config: bucket, região, registry, policies, produtores aceitos, modo sombra/isolado/titular) | nenhum | contrato CL-09 + implementação | M1-02, M1-04, M1-05 | Claude → Codex | offline | `compose(config)` testado com portas offline e reais |

### M2 — Factory executável de ponta a ponta

| ID | Capacidade | Existe hoje | Falta | Depende de | Papel | Meta | Pronto quando |
| --- | --- | --- | --- | --- | --- | --- | --- |
| M2-01 | Executor e CLI de operações (`plan`, `promote`, `reconcile`; `op_id` do run e attempt; relatório JSON; códigos de saída; pré-condição G1 = trava por destino) | casos de uso; CLI só de catálogo | contrato CL-09 + implementação | M1-09 | Claude → Codex | offline | `distroless-factory promote --env DEV` executa o caso de uso real |
| M2-02 | **Demonstração DEV offline** (§4) | testes LC-48, A2-11, A2-13 sobre fakes | aceite escrito (KI-06), execução pelo CLI sobre o modelo S3 e portas simuladas de registry/verifier | M1-02, M2-01, KI-06 | Kiro (aceite) + Claude (execução) | offline | gate KI-06 verde |
| M2-03 | Build por unidade (apko/melange, lock, SBOMs) | nada na V2; V1 usa o executor compartilhado | decisão D4; adaptadores de caminhos públicos ou release do executor | D4 | Owner → Claude → Codex | depois | uma release V2 construída |
| M2-04 | Gates de segurança antes da publicação (assinatura keyless, attestations SPDX + provenance, scan bloqueante, validação do destino) | nada | reuso do executor (D4) ou implementação própria | M2-03, D5 | Codex + Kiro | depois | run verde com evidência |
| M2-05 | Publicação e registro de release (manifesto v2 ou sidecar aditivo; create-once; `Approval` DEV) | nada | contrato do registro (CL-10) + implementação | M1-03, M2-04 | Claude → Codex | depois | release lida por `ReleaseRecords` |
| M2-06 | Execução HOM (cópia, barreira por fase, registro HOM; G3, G4) | `plan_promotion` HOM | mudança de porta (G4/G6) + caso de uso | M1-03, M1-06, D8 | Claude → Codex | depois | R3 |
| M2-07 | Recovery (`PlanRecovery` e execução; R2, G5, G6; P1–P3) | regras parciais | decisões P1–P3 + caso de uso | M2-06 | Owner → Claude → Codex | depois | R4 |
| M2-08 | Travas globais e exclusão de escritores (concurrency group por destino; lease e fencing OPEN) | pré-condição documentada (G1) | desenho operacional (V2-03) | M4-01 | Owner + Claude | aws | G1 operacional registrado |

### M3 — Validação integrada na AWS

| ID | Capacidade | Existe hoje | Falta | Depende de | Papel | Meta | Pronto quando |
| --- | --- | --- | --- | --- | --- | --- | --- |
| M3-01 | Identidade para execuções controladas (perfil nomeado local; depois trust OIDC para o `repository_id` da V2) | nenhuma role confia na V2 (T8) | decisão D6; trust nova fora do Terraform da V1 | Owner | Owner + Kiro | aws | `sts get-caller-identity` da identidade V2 registrada |
| M3-02 | Local dos registros v2 (`v2/` nos buckets da V1 ou buckets próprios), versionamento `Enabled`, política: Deny de `PutObject` sem `If-None-Match` em `v2/*/receipts/*` e `v2/*/evidence/*`, **não** em `v2/*/state/*`; Deny de exclusão em `v2/*` | nada | D8g, D8h; Terraform próprio da V2 | M3-01 | Owner + Kiro (verificação) | aws | política lida e testada (M3-05) |
| M3-03 | Permissões IAM (`s3:PutObject`, `GetObject`, `GetObjectVersion`, `ListBucketVersions` por prefixo; `ecr:*` mínimos; leitura do outro ambiente para a admissão) | nada | D8i | M3-01 | Owner + Kiro | aws | matriz de permissões verificada por leitura |
| M3-04 | Imagens disponíveis para a demonstração (build tags da release mais recente no ECR DEV; **expiram em 7 dias**; V1 suspensa desde 2026-10-18) | tags `stable` persistem | decisão: rodar o build da V1 uma vez (reversível) ou esperar M2-03 | KI-05 | Owner | aws | release com build tags vivas identificada |
| M3-05 | Conformidade hospedada do transporte (412 sobre marcador, 409, paginação real, 403, resposta perdida, throttling) | modelo offline | testes hospedados em prefixo descartável | M1-08, M3-02, M3-03 | Kiro | aws | relatório de conformidade |
| M3-06 | **Demonstração DEV na AWS** (§4) = R2 | — | tudo acima | M1-06, M1-07, M3-04, M3-05 | Claude + Kiro | aws | R2 |
| M3-07 | Modo sombra: a seleção da V2 reproduz cada `completed.json` histórico da V1 | nada | M1-03 + script de replay | M1-03, M3-01 | Kiro | depois | diff vazio sobre o histórico |
| M3-08 | Raízes de confiança (identidades de assinatura V1 histórica + V2; D5) | `signing-identities.json` da V1 | lista de produtores aceitos nas policies V2 | D5 | Owner → Claude | aws | verificador aceita as duas identidades |

### M4 — Operação e transição

| ID | Capacidade | Existe hoje | Falta | Depende de | Papel | Meta | Pronto quando |
| --- | --- | --- | --- | --- | --- | --- | --- |
| M4-01 | Workflows V2 (build, dev-stable, promote-hom, recover, health) com dispatch; cron só depois que os crons da V1 continuarem desligados (T2) | 21 workflows V1 desligados | redesenho enxuto | M2-01, M2-03 | Claude → Codex | depois | runs verdes por dispatch |
| M4-02 | Settings: proteção de branch, required checks, revisor HOM (D8), Environments | nada | decisão do owner | D8 | Owner | depois | registrado em `docs/` |
| M4-03 | Saúde e alertas (redesenho de `stable_age_hours`; acoplamento policy ↔ workflows declarado, T7) | V1: job falhando desde 2026-10-08 | métricas novas | M4-01 | Claude → Codex | depois | job de saúde verde |
| M4-04 | Runbooks e automação de operação (`resume`, `recover`, `reconcile`, bootstrap D-BOOT) | G01 na V1 | runbooks V2 | M2-01, M2-07 | Claude + Kiro | depois | runbook executado em ambiente controlado |
| M4-05 | Checklist de paridade (R1) e aceite hospedado | catálogo de 77 cenários | execução hospedada dos cenários marcados | M3-06 | Kiro | depois | R1 |
| M4-06 | Plano de cutover com janela exclusiva e rollback (`gh workflow enable` por id) | suspensão parcial registrada | plano + ensaio | tudo | Owner + Claude | depois | R6 |
| M4-07 | Publicação do histórico (push, PRs, `main`), convenção de commits (D10), visibilidade (repos públicos expõem ids de conta) | nada no remoto | autorização do owner | D10 | Owner | depois | R7 |
| M4-08 | Documentação para consumidores (contrato de verificação, tags, composição) | V1 `docs/` | transplante seletivo | M2-05 | Claude | depois | docs publicadas |
| M4-09 | Dívidas herdadas que não entram em silêncio (Dependabot do site, `main` do executor sem proteção, piso de Python, HGC-04, Athena) | inventário §15 | decisões | D12 | Owner | depois | cada item decidido |

## 4. Meta imediata: demonstração DEV com isolamento por unidade

**Enunciado (owner, 2026-10-23):** uma release com múltiplas unidades em que uma falha local do Python não impede a promoção elegível do Go 1.26 em DEV, com todos os gates exigidos, recibos, evidências e recuperação de falhas tratados corretamente. Primeiro de ponta a ponta em ambiente controlado; depois com os serviços reais da AWS. Paralelismo físico por unidade fica fora.

**O que já está provado sobre fakes:** `test_lc_45_local_hold_isolates_its_unit_in_dev_and_blocks_hom`, `test_lc_46_...`, `test_a2_11_local_failure_is_isolated_and_units_run_one_after_another`, `test_a2_13_global_failure_refuses_every_unit_local_failure_only_its_own`, LC-48 e os testes do G2 sobre reconciliação e reparo (`tests/unit/lifecycle/`). O que falta é **persistência real-shaped, execução por um executor e o aceite escrito**.

**Caminho crítico offline (M2-02):**

| Ordem | Capacidade | Pronto quando |
| --- | --- | --- |
| 1 | M1-01 CL-06 | integrada (`bd3c260`) |
| 2 | M1-02 CO-03 `UnitStates` | gate §A.9 da CL-07 |
| 3 | KI-06 aceite da demonstração + testes adversariais sobre os adapters S3 | documento e testes integrados |
| 4 | M1-04 + M1-05 + M1-09 composição (CL-08/CL-09) | `compose(config)` offline |
| 5 | M2-01 CLI `plan`/`promote`/`reconcile` | comando executa o caso de uso real sobre o modelo S3 |
| 6 | M2-02 execução do aceite KI-06 pelo CLI | gate verde, relatório no quadro |

**Caminho crítico na AWS (M3-06):** M1-08 transporte real → M3-01/02/03 identidade, local e permissões → KI-05 (release store e ECR como estão) → M1-03 `ReleaseRecords` → M1-06 ECR + M1-07 verificador → M3-04 imagens vivas → M3-05 conformidade → M3-06 demonstração = R2.

## 5. Próximas duas semanas, por frente

| Frente | Agora | Depois | Depois |
| --- | --- | --- | --- |
| Claude | integrar CL-06 (feito); CL-07 §A (feito); CL-08 `PolicyProvider`+`Clock` | CL-09 composição + CLI do executor; fechar CL-07 §B com o KI-05 | integrar CO-03/CO-04/CO-05; contrato do transporte real; M3 com o owner |
| Codex | CO-03 `UnitStates` | CO-05 `PolicyProvider` por arquivos + `Clock` | CO-06 executor/CLI; CO-04 `ReleaseRecords` |
| Kiro | KI-05 release store e ECR da V1 como estão (leitura AWS); KI-06 aceite da demonstração + testes adversariais | KI-07 modelo de referência ECR | KI-08 plano de conformidade hospedada (M3-05) |
| Owner | perfil AWS para o Kiro; D4, D5, D6; dependência do transporte real (D8j) | D7, D8, D10; M3-04 (build tags) | push e PR; cutover |

## 6. Decisões do owner que bloqueiam

| Decisão | Bloqueia | Precisa estar fechada antes de |
| --- | --- | --- |
| D4 executor compartilhado (adaptadores de caminhos públicos ou release novo) | M2-03, M2-04 | M2-03 |
| D5 lista de produtores aceitos (V1 histórica + V2) | M1-04, M1-07, M3-08 | CL-08 |
| D6 credenciais do modo sombra e das execuções controladas (perfil nomeado × trust nova) | KI-05, M3-01 | KI-05 (perfil) e M1-08 (trust) |
| D7 ADR-0001 da V2 | R7 | primeiro PR |
| D8 revisor humano em HOM | M2-06, M4-02 | M2-06 |
| D8g–D8j local, imutabilidade, IAM, transporte real | M1-08, M3-02, M3-03 | M1-08 |
| D10 convenção de commits e autoria | M4-07 | push |
| D12 HGC-04 e Athena | M4-09 | cutover |
| P1–P3 políticas de `FAILED` | M2-07 | M2-07 |
| Dependência de runtime para o transporte real (boto3 × CLI) | M1-08 | M1-08 |
| M3-04 build tags expiradas (rodar o build da V1 uma vez ou esperar M2-03) | M3-06 | M3-04 |
| Autorização de push, PR e publicação do histórico | R7 | a combinar |

## 7. Backlog não bloqueante

Observações editoriais, lacunas de teste com implementação correta e melhorias registradas nas revisões. Entram num incremento futuro sem reabrir o aceite. Cada item cita a origem.

| ID | Item | Origem |
| --- | --- | --- |
| B-CL06-1 | Enumeração de versões sem teto de páginas além da detecção de ciclo: um transporte que responde páginas truncadas com marcadores sempre novos é seguido indefinidamente (conforme o contrato, item 4; a validação hospedada decide se um teto declarado é necessário) | revisão CL-06, lente chaves/enumeração (KE-01) |
| B-CL06-2 | Os testes do adapter não afirmam a ordem de leitura por chave em `history`/`evidence` (implementação correta) | revisão CL-06 (KE-02) |
| B-CL06-3 | Vínculo chave × conteúdo não testado na dimensão da unidade, nem o prefixo de evidência armazenado como chave (implementação correta) | revisão CL-06 (KE-03) |
| B-CL06-4 | Observações das lentes restantes da revisão pós-integração (codec, create-once e matriz, testes e aceite, integração com casos de uso, mutantes), a anexar quando concluírem | revisão CL-06 |
| B-OPEN-1 | `resume` manual com `op_id` novo sobre os holds de uma operação `PROMOTED` incompleta (sondagem do autor, sem teste permanente) | G2 §9 |
| B-OPEN-2 | erro na leitura de `stable` junto com recibo divergente da release fica `INDETERMINATE` | G2.1 precedence |
| B-OPEN-3 | perda do relatório depois de uma porta que viola o tipo | CL-05B I1 |
| B-OPEN-4 | D5 classe da operação legitimamente superada | G2 §8 |
| B-OPEN-5 | `aggregate_ready` confia na procedência dos recibos (recibos não carregam as unidades da operação) | CO-02 integração |
| B-OPEN-6 | KI-04: `page_size` inválido (≤ 0) com `max_keys=None` deixou de recusar | d88d390 |

## 8. Riscos

| Risco | Efeito | Mitigação |
| --- | --- | --- |
| Build tags da V1 expiram (7 dias) com a V1 suspensa | sem imagem com tag imutável para a demonstração na AWS | M3-04: decidir cedo; `stable` persiste e serve para `read_stable` |
| Nenhuma role confia no repositório V2 (T8) | leitura e escrita AWS só por perfil local | D6 agora; trust OIDC antes de M4 |
| Exclusividade de escritores não é técnica (G01) | duas Factories escrevendo | V1 permanece desligada; cutover só com janela exclusiva (M4-06) |
| Rodadas de revisão por detalhe editorial | coordenação cara, pouco produto | gate único por capacidade; backlog §7 |
| Contratos grandes no caminho crítico (CL-08, CL-09) | Codex ocioso | contratos curtos e decisivos; Codex começa pela CO-03 enquanto os próximos são escritos |
