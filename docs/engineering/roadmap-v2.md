# Roadmap único da Factory Distroless V2

| Informação | Valor |
| --- | --- |
| Data | 2026-10-23 |
| Estado | PROPOSTO ao owner. Substitui a sequência aberta de tarefas pequenas por quatro marcos com definição objetiva de pronto. Refinado em 2026-10-23 com a análise de lacunas (cinco leituras independentes e uma crítica de completude sobre a V1 em `87e59b4`, os contratos da V2 e o estado da AWS registrado; material em `_out/claude/roadmap-gap-analysis-2026-10-23/`, fora do repositório) |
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
| M2-08 | Travas globais e exclusão de escritores (concurrency group por destino; lease e fencing OPEN) | pré-condição documentada (G1) | desenho operacional (V2-03); na execução controlada, a convenção de invocação única (M3-10) | M4-01 | Owner + Claude | aws | G1 operacional registrado |
| M2-09 | Gates globais do destino: produção de `global_gates_passed` (conta do STS igual à configurada; repositórios ECR pré-provisionados validados, como `validate_destination` da V1) | só o booleano no `ExecutorContext`; fake | contrato com fake (offline) e implementação real (aws); `False` recusa todas as unidades sem escrita (A2-13); não booleano encerra como contexto inválido (N2) | M1-09, M1-06 | Claude → Codex | offline (fake), aws (real) | A2-13 e N2 reproduzidos pelo executor; na AWS, conta e repositórios reais validados |
| M2-10 | Produção de `Approval` DEV e HOM (quem aprova uma release para o soak: na V1, `candidate.json` `DEV_VALIDATED` com resultados dos consumidores, e `manifest.json` `DEV_STABLE`) | fake; leitura via M1-03 | decisão do owner sobre quem produz a aprovação na V2 (build, consumidores, operação) e o registro create-once | M1-03, M2-05 | Owner → Claude | aws (leitura da V1), depois (produção V2) | aprovação lida pelo `ReleaseRecords` real; produção V2 contratada |
| M2-11 | Procedência da execução no relatório e nas evidências: operador, identidade AWS usada (ARN, nunca segredo), versão e SHA do executor, modo, argumentos, carimbos UTC, chave de correlação com a trilha de auditoria (M3-12) | nada | esquema do relatório na CL-09 | M2-01 | Claude | offline | relatório JSON com os campos de procedência; decisão do owner sobre o que entra no recibo persistido |

### M3 — Validação integrada na AWS

| ID | Capacidade | Existe hoje | Falta | Depende de | Papel | Meta | Pronto quando |
| --- | --- | --- | --- | --- | --- | --- | --- |
| M3-01 | Identidade para execuções controladas (perfil nomeado local; depois trust OIDC para o `repository_id` da V2) | nenhuma role confia na V2 (T8) | decisão D6; trust nova fora do Terraform da V1 | Owner | Owner + Kiro | aws | `sts get-caller-identity` da identidade V2 registrada |
| M3-02 | Local dos registros v2 (`v2/` nos buckets da V1 ou buckets próprios), versionamento `Enabled`, política: Deny de `PutObject` sem `If-None-Match` em `v2/*/receipts/*` e `v2/*/evidence/*`, **não** em `v2/*/state/*`; Deny de exclusão em `v2/*` | nada | D8g, D8h; Terraform próprio da V2 | M3-01 | Owner + Kiro (verificação) | aws | política lida e testada (M3-05) |
| M3-03 | Permissões IAM (`s3:PutObject`, `GetObject`, `GetObjectVersion`, `ListBucketVersions` por prefixo; `ecr:*` mínimos; leitura do outro ambiente para a admissão) | nada | D8i | M3-01 | Owner + Kiro | aws | matriz de permissões verificada por leitura |
| M3-04 | **Fonte do candidato para a demonstração na AWS.** Não existe release da V1 cujas unidades tenham bytes vivos: a V1 só publicava o par `go1-26` diariamente (última publicação em 2026-10-18T08:09Z, run 39110372592; build tags expiram ≈ 2026-10-25, mais até 24 h), e as unidades Python foram construídas pela última vez em 2026-10-04 pela certificação de catálogo descontinuada, da qual só os digests `stable` persistem | tags `stable` persistem; candidatos expirando | decisão do owner entre: (A) uma execução única e reversível do `catalog-certification.yml` da V1 (release com 16 artefatos assinados e atestados; a policy V2 da demonstração precisa listar todas as unidades da release, porque a V2 nunca recorta uma release); (B) a cadeia de build da V2 (M2-03, não alcançável em dias); (C) um registro sintético sobre digests copiados, em que a falha do Python vira recusa de gate (G5, A2-13) | KI-05 | Owner | aws | release com todas as unidades vivas identificada e a unidade Python da demonstração escolhida |
| M3-05 | Conformidade hospedada do transporte (412 sobre marcador, 409, paginação real, 403, resposta perdida, throttling) | modelo offline | testes hospedados em prefixo descartável | M1-08, M3-02, M3-03 | Kiro | aws | relatório de conformidade |
| M3-06 | **Demonstração DEV na AWS** (§4) = R2 | — | tudo acima | M1-06, M1-07, M3-04, M3-05 | Claude + Kiro | aws | R2 |
| M3-07 | Modo sombra: a seleção da V2 reproduz cada `completed.json` histórico da V1 | nada | M1-03 + um leitor só de leitura do `state/<fw>.json` da V1 fora da porta `UnitStates` (que nunca lê a V1, CL-07 §A.2), para holds e watermarks do replay e do preflight do cutover + script de replay | M1-03, M3-01 | Kiro | depois | diff vazio sobre o histórico |
| M3-08 | Raízes de confiança e produtores aceitos (D5): V1 histórica `alric-corp/alric-containers-image-base` (`repository_id` 1360616627, `owner_id` 178685987) e V2 `alric-corp/alric-containers-image-base-v2` (`repository_id` 1424800881, `owner_id` 178685987; ids lidos na API do GitHub em 2026-10-23) | `signing-identities.json` da V1 | lista de produtores aceitos nas policies V2; identidade de assinatura da V2 | D5 | Owner → Claude | aws | verificador aceita as duas identidades; policy de produtores registrada |
| M3-09 | Infraestrutura como código da V2: raiz Terraform própria, backend de estado e chave próprios, identidade de plan/apply (as roles de infra da V1 confiam só no `repository_id` 1360616627), HCL do bucket ou prefixo `v2/` (M3-02), repositórios ECR próprios se o modo for paralelo isolado | nada; a infra da V1 não muda na construção inicial | decisão do owner sobre onde fica a IaC e a autorização de apply (acordo §11) | M3-01 | Claude + Kiro (leitura de volta) | aws | plan revisado e apply autorizado, com leitura de volta registrada |
| M3-10 | **Contrato do ambiente controlado** da primeira execução real: modo (recomendado **paralelo isolado**, com bucket ou prefixo e repositórios próprios da V2 e cópia dos candidatos com referrers), porque evita o D-BOOT (`STABLE_DIVERGED` em estado ausente com `stable` existente), evita a perda irreversível do digest `stable` anterior da V1 em DEV (o ciclo de vida do ECR expira o digest antigo em ≈ 24 h depois que `stable` se move) e não altera a infra da V1; perfil nomeado; invocação única sem cron; preflight GO/NO_GO; o que o acordo §11 libera para aquela janela | nada | documento + preflight | M3-01, M3-02, M3-04 | Claude + Kiro | aws | documento aprovado pelo owner e preflight executado |
| M3-11 | Segredos e tokens por modo, sem armazenar nada: token do GitHub com leitura de attestations no repositório do assinante (verificador), token do ECR obtido do perfil nomeado e passado às ferramentas por stdin (12 h), raiz TUF do Sigstore inicializada offline | V1 usa `github.token` nos workflows | plano por modo | M1-07, M3-01 | Claude + Kiro | aws | verificação real de uma imagem com cosign, sem segredo em argumento, log ou arquivo |
| M3-12 | Trilha de auditoria das escritas e exclusões em `v2/*` e no ECR: o histórico de versões do S3 é a evidência das escritas (a listagem de versões), e o `Event history` do CloudTrail cobre só eventos de gerenciamento (ECR `PutImage`, IAM), não os eventos de dados do S3; decisão entre eventos de dados numa trail (custo), access logging do S3 ou o protocolo de leitura independente por versão | nada | decisão do owner + protocolo de leitura independente do Kiro (R2) | M3-02 | Owner + Kiro | aws | protocolo registrado e usado no aceite de M3-06 |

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
| M4-10 | Retenção e custo: `v2/*/receipts` e `evidence` só crescem (unidades × (1 recibo + N eventos) por operação); versões de `state` ilimitadas; expiração ou não de versões não correntes; retenção de candidatos e referrers V2 no ECR (os referrers expiram ≈ 24 h depois do sujeito); artifacts do Actions | ADR-0005 (7 dias) e `ecr-retention.md` da V1 | política declarada por ambiente | M3-02, M3-09 | Claude → Owner | depois | política registrada e aplicada na IaC |
| M4-11 | Empacotamento e release da própria CLI: regra de versão por integração, `--version` com versão e SHA do Git, instalação no runner a partir do checkout no SHA pinado (sem índice), entrada no inventário de pins, e a regra de que toda execução hospedada ou controlada roda um SHA registrado | `0.1.0.dev0` | regra + implementação | M2-01 | Claude | depois | release da CLI reproduzível e registrada |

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

**Caminho crítico na AWS (M3-06):** D5 e D6 (produtores aceitos; identidade) → M3-04 fonte do candidato (decisão com prazo: os candidatos `go1-26` expiram ≈ 2026-10-25) → M3-10 contrato do ambiente controlado (modo, recomendado paralelo isolado) → M3-09 IaC da V2 + M3-02/03 local e permissões → M1-08 transporte real → KI-05 (release store e ECR como estão) → M1-03 `ReleaseRecords` → M1-06 ECR + M1-07 verificador + M3-11 tokens → M2-09 gates globais reais → M3-05 conformidade → M3-06 demonstração, com a leitura independente de M3-12 = R2.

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
| M3-04 fonte do candidato (A execução única da certificação da V1; B build V2; C registro sintético) e a unidade Python da demonstração | M3-06 | ≈ 2026-10-25, antes de os candidatos `go1-26` expirarem |
| M3-10 modo da primeira execução real (paralelo isolado recomendado; titular aceita a irreversibilidade do `stable` anterior) | M3-06, M3-09 | M3-09 |
| M3-09 local da IaC da V2 e autorização de apply | M3-02, M3-03 | M3-02 |
| M3-12 trilha de auditoria (eventos de dados do S3 × leitura independente por versão) | R2 | M3-06 |
| M2-10 quem produz a `Approval` na V2 | M2-05 | M2-05 |
| M4-10 retenção e custo por ambiente | M4-06 | cutover |
| Autorização de push, PR e publicação do histórico | R7 | a combinar |

## 7. Backlog não bloqueante

Observações editoriais, lacunas de teste com implementação correta e melhorias registradas nas revisões. Entram num incremento futuro sem reabrir o aceite. Cada item cita a origem.

| ID | Item | Origem |
| --- | --- | --- |
| B-CL06-1 | Enumeração de versões sem teto de páginas além da detecção de ciclo: um transporte que responde páginas truncadas com marcadores sempre novos é seguido indefinidamente (conforme o contrato, item 4; a validação hospedada decide se um teto declarado é necessário) | revisão CL-06, lente chaves/enumeração (KE-01) |
| B-CL06-2 | **Endurecimento dos testes da CL-06** (implementação correta em todos os casos, verificada por sondas e por mutantes sobreviventes; entrega pequena do Codex depois da CO-03): ordem de leitura por chave e primeiro erro em `history`/`evidence` (KE-02, MP-05; o modelo já lista em ordem, por isso o mutante sobrevive); vínculo chave × conteúdo por `read`/`history`/`evidence`, inclusive na dimensão da unidade, e o prefixo de evidência armazenado como chave (KE-03, MP-02, único cenário de `read` do item 10 exercitado só por `create`/`record`); política de histórico (versão `null`, várias versões, marcador) por `read` e `evidence` (MP-03); falha numa página posterior da enumeração de chave exata em `read` e na inspeção prévia, sem resultado parcial (MP-04); 404 `NoSuchBucket` na listagem em `history`/`evidence` e na inspeção prévia (MP-06); entrada fora do prefixo com chave `v2/` bem formada (MP-01); `ResponseLost` depois da escrita aceita e depois do 412, 403 na leitura de comparação, id de versão só com espaços (COM-02); `ResponseLost` e 4xx/3xx não classificados na listagem e na leitura (TA-02); chaves fora de ordem com separadores canônicos (CODEC-02). Os testes assassinos e as sondas das lentes ficam em `_out/claude/review-cl06-2026-10-23/` | revisão CL-06 (6 lentes, 18 observações, nenhuma material) |
| B-CL06-3 | Editorial: três testes usam o atributo privado `_mock_wraps` do `Mock` da stdlib (COM-01, TA-01); a mensagem de uma escrita recusada diz `write_accepted=unknown` também no 409 e no 403, em que o contrato afirma que a escrita não foi aplicada (COM-03, PUI-01); o codec classifica corpo que não é `bytes` como `RecordIntegrityError`, enquanto o adapter já o trata antes como `Indeterminate`, caminho inalcançável pela porta (CODEC-03) | revisão CL-06 |
| B-OPEN-1 | `resume` manual com `op_id` novo sobre os holds de uma operação `PROMOTED` incompleta (sondagem do autor, sem teste permanente) | G2 §9 |
| B-OPEN-2 | erro na leitura de `stable` junto com recibo divergente da release fica `INDETERMINATE` | G2.1 precedence |
| B-OPEN-3 | perda do relatório depois de uma porta que viola o tipo | CL-05B I1 |
| B-OPEN-4 | D5 classe da operação legitimamente superada | G2 §8 |
| B-OPEN-5 | `aggregate_ready` confia na procedência dos recibos (recibos não carregam as unidades da operação) | CO-02 integração |
| B-OPEN-6 | KI-04: `page_size` inválido (≤ 0) com `max_keys=None` deixou de recusar | d88d390 |

## 8. Riscos

| Risco | Efeito | Mitigação |
| --- | --- | --- |
| Build tags da V1 expiram (7 dias) com a V1 suspensa; só o par `go1-26` tem candidatos recentes, e esses expiram ≈ 2026-10-25 | sem release multi-unidade com bytes vivos para a demonstração na AWS | M3-04: decidir a fonte do candidato antes do prazo; `stable` persiste e serve para `read_stable` |
| Escrita da V2 no `stable` DEV da V1 (modo titular) | o digest `stable` anterior perde a única tag que o protegia e expira em ≈ 24 h: sem alvo de rollback | M3-10: primeira execução real em modo paralelo isolado, ou re-tag imutável do digest anterior antes de escrever |
| Nenhuma role confia no repositório V2 (T8) | leitura e escrita AWS só por perfil local | D6 agora; trust OIDC antes de M4 |
| Exclusividade de escritores não é técnica (G01) | duas Factories escrevendo | V1 permanece desligada; cutover só com janela exclusiva (M4-06) |
| Rodadas de revisão por detalhe editorial | coordenação cara, pouco produto | gate único por capacidade; backlog §7 |
| Contratos grandes no caminho crítico (CL-08, CL-09) | Codex ocioso | contratos curtos e decisivos; Codex começa pela CO-03 enquanto os próximos são escritos |
