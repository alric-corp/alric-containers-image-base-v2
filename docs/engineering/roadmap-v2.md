# Roadmap único da Factory Distroless V2

| Informação | Valor |
| --- | --- |
| Data | 2026-10-23; estado e revisão atualizados em 2026-10-24 |
| Estado | PROPOSTO ao owner. Reescrito em 2026-10-23 depois da aposentadoria da V1 na AWS: a fase offline fecha com o que já está integrado, e a próxima é de **testes reais num ambiente AWS da V2 construído do zero**. Substitui as versões publicadas em `0e11fb6` e `c3ad055` |
| Base | consolidação `885841d989a0c50f1fe78d465885755fccfb2ea6`, sobre `30235dddb4be64682fad9c87d4f8176e09c02db6`; correção dos achados recuperados da revisão nesta entrega, em `v2-03/codex-aws-review-fixes`. A branch do Claude permanece preservada; não se declara merge nem implementação da CO-06 |
| Decisão do owner (2026-10-23) | A V1 foi uma prova de conceito que cumpriu seu papel. Todos os seus recursos AWS foram destruídos em DEV e HOM (repositórios ECR, imagens, buckets e históricos). O workflow de certificação FULL do catálogo não existe mais: a V2 segue o modelo por release unit. A V2 constrói o próprio ambiente do zero, com as lições aprendidas |
| Forma de trabalho | Nesta rodada sem Claude, o Conductor coordena e o Kiro Crew integra localmente (acordo §13, owner 2026-10-24); Kiro também é implementador. CO-06: Terraform pelo Kiro e driver S3 pelo Kiro (decisão C1 do owner de 2026-10-26, que passou o driver do Codex ao Kiro), com revisão independente do Codex por componente. **Um gate por capacidade:** defeito material bloqueia; editorial/melhoria vai ao backlog (§8). Nenhum autor aceita sozinho sua própria entrega sensível |
| Quadro operacional | [`tarefas-v2-00.md`](tarefas-v2-00.md) (tarefas, SHAs, aceite); este documento tem capacidades, dependências e critérios |

## 1. Definição de pronto da V2

A V2 está **pronta para operar como a Factory Distroless** quando todos os critérios abaixo tiverem evidência registrada. Nenhum é "quase".

| # | Critério | Evidência exigida |
| --- | --- | --- |
| R1 | **Paridade de comportamento.** Os 50 cenários de lifecycle (P), os 20 da matriz A.2 e os 3 do G01 passam na V2, offline, como requisitos herdados da V1 | suíte verde com a rastreabilidade do [`catalogo-cenarios-falha.md`](catalogo-cenarios-falha.md) completa (77 cenários registrados; cobertura por etapa na CL-05A §10) |
| R2 | **Promoção DEV por unidade, real.** Uma release com várias unidades, construída pela V2, no ambiente DEV da V2: falha local da unidade Python isolada, Go 1.26 promovido, recibos, evidências e estados gravados no bucket real e confirmados por leitura independente do Kiro | relatório da execução pela CLI + leitura AWS independente, no quadro |
| R3 | **HOM.** Ambiente HOM da V2 criado pela IaC da V2; `PlanPromotion` e `ExecutePromotion` HOM com cópia por digest entre contas, barreira por fase, registro HOM (G3, G4) e o revisor humano conforme a D8 | execução controlada em HOM + evidência |
| R4 | **Recovery.** `PlanRecovery` e execução, com re-scan e trust válidos, motivo registrado e hold pós-recovery (R2, G5, G6, P1–P3 decididas) | execução controlada + evidência |
| R5 | **Build e gates por unidade.** Uma release da V2 construída por unidade, assinada com a identidade do workflow da V2, atestada (SPDX e provenance), escaneada e publicada no ECR da V2, com registro de release create-once | run verde + registro de release lido pela V2 |
| R6 | **Operação.** Workflows da V2 com dispatch e cron, identidade OIDC do repositório da V2, trava por destino, kill switches, saúde e alertas com dono e prazo, runbooks (`resume`, `recover`, `reconcile`); entrada em operação com os consumidores apontando para o ECR da V2 e rollback por recovery | runbook executado + checklist de entrada em operação assinado pelo owner |
| R7 | **Governança.** ADR-0001 (adota 0010 e 0011 como requisitos), `CONTRIBUTING.md`, proteção de branch, infraestrutura da V2 em IaC e IAM documentado/versionado no repositório da V2; a role operator é provisionada por chamado/CLI, com uma inline e read-back independente, histórico publicado no remoto | PR mergeado em `main` com CI verde |

Fora da definição de pronto, por decisão separada: paralelismo físico por unidade (ADR-0011, OPEN), SBOM Analytics e HGC-04 (D12; o bucket de analytics da V1 foi destruído), site de documentação.

## 2. Onde estamos (2026-10-24)

| Capacidade | Situação | Evidência |
| --- | --- | --- |
| Fundação Python, arquitetura, CLI (`units list/validate`) | concluída localmente | CL-01 a CL-03 |
| Catálogo de 9 unidades e 16 artefatos (18 desde a decisão do owner de 2026-11-10, #122) | concluído | CO-01, KI-01 |
| Regras de seleção, elegibilidade e isolamento DEV | concluídas | CO-02 (`4269409`) |
| Casos de uso DEV (plan, execute, reconcile) | validados sobre portas simuladas | CL-05B I1, G2.1, G2.2A, G2.2B |
| Modelo S3 de referência (offline, só testes) | integrado | KI-04 (`d88d390`) |
| Adapter S3 de recibos e evidências (`TerminalReceipts`) | integrado | CL-06 (`720374e`, merge `bd3c260`) |
| Adapter S3 de estados (`UnitStates`) | integrado | CO-03 (`45f6dd3`, merge `c69d75f`), revisão do Kiro PASS |
| Aceite offline da demonstração DEV | integrado | KI-06 (`9555323`, merge `f4cb616`): matriz D-01 a D-14 sobre os dois adapters S3 |
| Reforço de testes dos adapters | integrado | `031dd77`, merge `bd0a24d` |
| Suíte | verde em `885841d` | 636 testes, 0 falhas e 0 skips, 3.12 e 3.15, pela fonte e instalada fora da raiz; 634 na base `30235dd` e 632 em `bd0a24d`. A correção documental preserva esses testes |
| Recursos AWS da V2 | operator externa criada; fundação não aplicada | `arn:aws:iam::123456789012:role/factory-distroless-pipeline-role`, inline homônima única e zero managed, 3600 s, tags Manual; trust GitHub OIDC com IDs fixos e qualquer branch; quatro ações ECR em `arn:aws:ecr:us-east-1:123456789012:repository/image-base-*`, por pedido do owner em 2026-10-24, validadas e confirmadas por releitura do Codex. O nome anterior foi removido. KI-09 e 6 + 57 recursos da fundação continuam pendentes; não há demonstração hospedada |
| Contratos CL-08, CL-09, CL-10, CL-11 e CL-13 | consolidados nesta entrega offline | fonte: rascunhos arquivados pelo integrador e decisões de alinhamento; confirmações do owner no §7, nenhum aceite hospedado |
| KI-07, modelo ECR | entregue, não integrado nem liberado por esta consolidação | `3eccc6268b086d919ba0f1acb20aa1fcde946c8b`; CL-13 ajustada ao modelo pelas decisões F1–F9 do integrador, sem refazer o modelo |
| Transporte real, políticas (loader), composição e CLI de operação, registros de release, ECR, verificador, build por unidade, workflows, HOM, recovery | implementação não iniciada | §4; os quatro arquivos de políticas são propostas versionadas, sem execução autorizada |

"Concluído" nos componentes é escopo local validado: o histórico V2 não foi publicado e não há conformidade hospedada. A existência/configuração da operator foi confirmada por leitura IAM; isso não comprova seu uso por uma pipeline.

## 3. Princípios da fase AWS

1. **A V2 é dona de tudo o que usa.** Os recursos S3/ECR e a role de conformidade nascem da IaC do repositório da V2; a role operator, por decisão do owner, nasce por chamado/CLI com uma única inline normativa e nenhuma managed policy. Nada é adotado, migrado ou lido da V1. O Git da V1 continua só como referência de código, políticas, padrões de Terraform e definições de imagem (`frameworks/`, `distroless/`, `melange/`).
2. **Contas por ambiente.** DEV na conta 712107929769, região us-east-1; HOM na conta 248908662184, região sa-east-1, depois. A fase começa só por DEV.
3. **Identidade mínima e explícita.** O owner aplica o Terraform com o próprio perfil nomeado. Os agentes usam perfis de leitura ou de conformidade, com sessão por tarefa, dentro das janelas autorizadas. A operator aceita somente OIDC de jobs do repositório V2 em `refs/heads/*`, com IDs fixos; não aceita o `AssumeRole` de um principal local. Toda sessão começa conferindo conta e ARN. A exceção expressa de credenciais administrativas do Codex cobriu os pedidos de preparo/manutenção IAM e leituras, não apply, conformidade, promoção ou HOM (acordo §11).
4. **Imutabilidade na infraestrutura, não só no código.** A política do bucket de registros recusa `PutObject` sem `If-None-Match` em recibos e evidências e recusa exclusões em `v2/*`; os estados continuam mutáveis por desenho.
5. **Uma requisição por chamada do transporte.** As tentativas automáticas do SDK ficam desligadas; repetir é decisão do caso de uso (A2-09), nunca do transporte.
6. **Testes hospedados fora da suíte.** A suíte `tests/` nunca acessa a AWS. Os testes reais rodam por opt-in explícito, num bucket de conformidade descartável, e produzem relatório próprio.
7. **Lições da V1 aplicadas.** Build tags que expiraram com a pipeline pausada (retenção decidida explicitamente); exclusão de escritores só organizacional (janela com sessão nomeada e invocação única até haver trava técnica); uma trust OIDC antiga e larga esquecida na conta (inventário antes do primeiro apply; a única trust de operação V2 aprovada usa IDs fixos e curinga somente na branch, sem autorizar outras trusts genéricas); IAM e Settings sem contrato no repositório (na V2, IaC mais fixtures normativos e read-back da role operator externa); alerta de saúde falhando por prazo vencido sem dono (alertas com dono e prazo).

## 4. Marcos e capacidades

IDs estáveis: `M1-xx` persistência, `M2-xx` execução, `M3-xx` AWS, `M4-xx` operação. A coluna "Etapa" diz onde cada item entra no caminho crítico (§5): `AWS-1` (S3 real), `AWS-2` (demonstração DEV real) ou `depois`.

### M1 — Persistência e adapters

| ID | Capacidade | Existe hoje | Falta | Depende de | Papel | Etapa | Pronto quando |
| --- | --- | --- | --- | --- | --- | --- | --- |
| M1-01 | `TerminalReceipts` sobre S3 (adapter) | CL-06 | — | — | — | feito | integrado (`bd3c260`) |
| M1-02 | `UnitStates` sobre S3 (adapter) | CO-03 | — | — | — | feito | integrado (`c69d75f`) |
| M1-03 | `ReleaseRecords` com registros nativos da V2: release e aprovação gravadas create-once pela própria V2 e lidas pelo lifecycle (substitui a CL-07 §B, obsoleta) | fake | contrato CL-12 (layout `v2/`, produtor no conteúdo e na chave, aprovação DEV), adapter sobre o transporte S3, escritor na publicação | M1-08, M2-05, M2-10 | Claude (contrato) → Kiro (impl), rev. Codex | AWS-2 | release e aprovação gravadas pela publicação e lidas pelo `plan` na AWS |
| M1-04 | `PolicyProvider` por arquivos da V2 (`policies/`), formato próprio, produtores aceitos = só a V2 | fake | CL-08 → CO-05 | M1-08 (capacidade `drivers/`) | Claude (contrato) → Kiro (impl), rev. Codex | AWS-2 | políticas da demonstração lidas e validadas antes de qualquer porta |
| M1-05 | `Clock` do sistema e relógio fixo | fake | na CL-08 | — | Kiro (CO-05), rev. Codex | AWS-2 | relógio injetado, nunca lido nas capacidades puras |
| M1-06 | `ImageRegistry` sobre o ECR (`read_stable`, `write_stable` com o índice original, `copy_image` depois) | fake; preparação do KI-07 (matriz E-01 a E-39, 17 hipóteses, 23 perguntas) | modelo de referência ECR (KI-07), contrato CL-13, adapter e transporte | M1-08 (boto3), M3-02 (repositórios) | Kiro (prep) → Claude (contrato) → Kiro (impl), rev. Codex | AWS-2 | `read_stable` e `write_stable` reais no ECR DEV da V2, com read-back |
| M1-07 | `ArtifactVerifier` (cosign, attestations SPDX e provenance, Trivy, quarentena) | fake; G5 | contrato CL-14 + adapter por ferramentas pinadas | M2-04, M1-04, M3-11 | Claude (contrato) → Kiro (impl), rev. Codex | AWS-2 | verificação real de uma imagem da V2 |
| M1-08 | Transporte S3 real (boto3) para os dois adapters | — | CL-11 → CO-06 | D8j (dependência), decidida pelo owner em 2026-10-26 (#12 §10) | Claude (contrato) → Kiro (impl), rev. Codex | AWS-1 | conformidade hospedada (M3-05) |
| M1-09 | Composição das portas por configuração (`LifecyclePorts` a partir de um arquivo de configuração: conta, região, bucket, prefixo, registry, políticas, relógio) | — | CL-09 → CO-07 | M1-04, M1-08 | Claude (contrato) → Kiro (impl), rev. Codex | AWS-2 | `compose(config)` testado com portas offline e reais |

### M2 — Factory executável de ponta a ponta

| ID | Capacidade | Existe hoje | Falta | Depende de | Papel | Etapa | Pronto quando |
| --- | --- | --- | --- | --- | --- | --- | --- |
| M2-01 | Executor e CLI de operação (`plan`, `promote`, `reconcile`): `op_id` explícito em testes locais e derivado do run no Actions; execução AWS da operator no runner OIDC; relatório JSON; códigos de saída | CLI só de catálogo | CL-09 → CO-07 | M1-09 | Claude (contrato) → Kiro (impl), rev. Codex | AWS-2 | `distroless-factory promote --env DEV` executa o caso de uso real na AWS |
| M2-02 | Demonstração DEV offline pela CLI | KI-06 integrada sobre os dois adapters S3 | a mesma matriz pela CLI, com a composição offline injetada nos testes | M2-01 | Kiro | AWS-2 | matriz D-01 a D-14 verde pela CLI |
| M2-03 | Build por unidade (apko, melange, lock, SBOMs) com as definições de imagem transplantadas do Git da V1 | nada na V2 | decisão D4 (executor compartilhado, que lê caminhos públicos do consumidor, ou workflows próprios); transplante das definições; build por unidade | D4, M3-02, M4-01 | Owner → Claude (contrato) → Kiro (impl), rev. Codex | AWS-2 | par `go1-26` e uma unidade Python construídos pela V2 e publicados no ECR DEV da V2 |
| M2-04 | Gates antes da publicação: assinatura keyless com a identidade do workflow da V2, attestations SPDX e provenance, scan bloqueante, validação do destino | nada | contrato + implementação | M2-03 | Kiro (impl), rev. Codex | AWS-2 | run verde com evidência |
| M2-05 | Publicação e registro de release (create-once, CL-12) | nada | contrato + implementação | M1-03, M2-04 | Claude (contrato) → Kiro (impl), rev. Codex | AWS-2 | release lida pelo `ReleaseRecords` real |
| M2-06 | Execução HOM (cópia DEV → HOM entre contas, barreira por fase, registro HOM; G3, G4) | `plan_promotion` HOM | ambiente HOM da V2 (M3-13), mudança de porta G4/G6, caso de uso | M3-13, D8 | Claude (contrato) → Kiro (impl), rev. Codex | depois | R3 |
| M2-07 | Recovery (`PlanRecovery` e execução; R2, G5, G6; P1–P3) | regras parciais | decisões P1–P3 + caso de uso | M2-06 | Owner → Claude (contrato) → Kiro (impl), rev. Codex | depois | R4 |
| M2-08 | Exclusão de escritores (G1): na execução AWS, janela com sessão nomeada e invocação única no Actions, com concurrency group por destino; lease e fencing seguem OPEN | pré-condição documentada | desenho operacional | M4-01 | Owner + Claude | AWS-2 | G1 operacional registrado para a janela |
| M2-09 | Gates globais do destino (`global_gates_passed`): conta do STS igual à configurada; bucket de registros com versionamento `Enabled` e a política esperada; repositórios ECR existentes com a mutabilidade esperada | só o booleano no `ExecutorContext` | contrato na CL-09 (e na CL-13 para o ECR) | M1-08, M1-06 | Claude (contrato) → Kiro (impl), rev. Codex | AWS-2 | A2-13 e N2 reproduzidos pela CLI na AWS |
| M2-10 | Produção da `Approval` DEV e HOM na V2 (quem aprova: contrato de runtime por unidade no build, consumidores ou operador) | fake | decisão do owner + CL-12 | M2-03, M1-03 | Owner → Claude | AWS-2 | aprovação DEV gravada create-once e lida |
| M2-11 | Procedência da execução no relatório: operador, identidade AWS (ARN, nunca segredo), versão e SHA do executor, argumentos, carimbos UTC, SHA-256 das políticas | nada | esquema do relatório na CL-09 | M2-01 | Claude | AWS-2 | relatório JSON com os campos de procedência |

### M3 — Validação integrada na AWS, ambiente da V2 do zero

| ID | Capacidade | Existe hoje | Falta | Depende de | Papel | Etapa | Pronto quando |
| --- | --- | --- | --- | --- | --- | --- | --- |
| M3-01 | **Inventário de ambiente limpo**, só leitura, antes do primeiro apply: nomes livres; roles e trusts remanescentes, inclusive trusts de `token.actions.githubusercontent.com` não aprovadas (a operator V2 é comparada integralmente com a trust registrada) e a `github-actions-pipeline` que confiava em `repo:AlricDev/*` com `IAMFullAccess`; buckets e repositórios da V1; backend do Terraform da V1; bucket de analytics; trails | — | perfil de leitura indicado pelo owner | Owner | Kiro (KI-09) | AWS-1 | relatório sem colisão nem trust pendurada, ou decisão do owner sobre cada achado |
| M3-02 | **Fundação DEV em Terraform** (CL-10): backend de estado; bucket de registros; buckets de conformidade; 18 repositórios `image-base-<artefato>` e um de conformidade; role `distroless-v2-dev-conformance`; operator externa com uma inline | — | CL-10 → Terraform Kiro → revisão Codex → gate CO-06 com driver → apply owner → read-back com conferência independente | M3-01 | Kiro → Codex → Owner | AWS-1 | cada recurso/política conferido; leitura coletada pelo autor não substitui a conferência independente |
| M3-03 | Identidade e janelas: perfis de leitura/conformance para agentes e perfil de web identity no runner da operator, com sessão nomeada; autorização escrita do owner por janela; conferência da identidade no início de cada sessão | — | texto de autorização (CL-10, CL-11) | M3-02 | Owner | AWS-1 | janela autorizada registrada no quadro |
| M3-04 | Fonte das imagens: a própria V2 (M2-03); não existe fonte na V1 | — | — | M2-03 | — | AWS-2 | imagens da V2 no ECR DEV da V2 |
| M3-05 | **Conformidade hospedada do S3**: os dois adapters sobre o transporte boto3 no bucket de conformidade (create condicional e 412, PUT condicional sobre marcador corrente, recusa do PUT sem condição pela política, paginação real de versões, marcadores, versão `null`, 403 de permissão ausente, releitura dos estados) | modelo offline | CL-11 → KI-08 | M1-08, M3-02, M3-03 | Kiro | AWS-1 | relatório hospedado com cada hipótese do KI-03 e do KI-04 classificada |
| M3-06 | **Demonstração DEV na AWS** = R2 | — | todo o AWS-2 | §5 | Claude + Kiro | AWS-2 | R2 |
| M3-07 | Modo sombra | — | **DESCONTINUADO**: não há histórico da V1 a reproduzir | — | — | — | — |
| M3-08 | Produtores aceitos = só a V2: `alric-corp/alric-containers-image-base-v2`, `repository_id` 1424800881, `owner_id` 178685987 (API do GitHub, 2026-10-23) | — | D5 confirmada pelo owner em 2026-10-26, opção A (#12 §10) | — | Owner | AWS-2 | política de produtores registrada (CL-08) |
| M3-09 | Conformidade hospedada do ECR, com imagens de teste no repositório de conformidade | preparação do KI-07 | contrato CL-13 + suíte hospedada | M1-06, M3-02 | Kiro | AWS-2 | relatório hospedado do ECR |
| M3-10 | Contrato da demonstração no runner GitHub Actions: janela, workflow/SHA registrados, invocação única, preflight GO/NO_GO, o que o §11 do acordo libera | — | na CL-09 | M3-03 | Claude + Kiro | AWS-2 | preflight executado antes da demonstração |
| M3-11 | Segredos e tokens por modo, sem armazenar nada: token do GitHub com leitura de attestations, token do ECR por stdin, raiz TUF do Sigstore | — | plano na CL-14 | M1-07 | Claude + Kiro | AWS-2 | verificação real sem segredo em argumento, log ou arquivo |
| M3-12 | Trilha de auditoria: o histórico de versões do S3 é a evidência das escritas; o `Event history` do CloudTrail cobre eventos de gerenciamento (IAM, ECR `PutImage`), não os eventos de dados do S3; eventos de dados por decisão do owner | — | decisão do owner (CL-10) | M3-02 | Owner + Kiro | AWS-2 | protocolo de leitura independente usado no aceite de M3-06 |
| M3-13 | Ambiente HOM da V2 (conta 248908662184, sa-east-1), pela mesma IaC | — | extensão da CL-10 | M2-06 | Claude (contrato) → Kiro (impl), rev. Codex | depois | read-back do HOM |

### M4 — Operação e entrada em operação

| ID | Capacidade | Existe hoje | Falta | Depende de | Papel | Etapa | Pronto quando |
| --- | --- | --- | --- | --- | --- | --- | --- |
| M4-01 | Workflows da V2 com OIDC e concurrency por destino; cron só depois dos runs manuais | operator DEV criada, sem workflows publicados | workflow DEV usa a operator existente com perfil de web identity; build/publicação tem permissões adicionais ainda não concedidas e contrato próprio | M2-01, M2-03, M4-07 | Claude (contrato) → Kiro (impl), rev. Codex | AWS-2 (promote DEV e build) e depois | runs verdes por dispatch no SHA autorizado; sem ampliar a trust para Environment por inferência |
| M4-02 | Settings: proteção de branch, required checks, Environments, revisor HOM (D8) | nada | decisão do owner | D8 | Owner | depois | registrado em `docs/` |
| M4-03 | Saúde e alertas com dono e prazo | nada | métricas da V2 | M4-01 | Claude (contrato) → Kiro (impl), rev. Codex | depois | job de saúde verde |
| M4-04 | Runbooks (`resume`, `recover`, `reconcile`) | — | runbooks da V2 | M2-01, M2-07 | Claude + Kiro | depois | runbook executado em ambiente controlado |
| M4-05 | Paridade (R1) e aceite hospedado dos cenários marcados | catálogo de 77 cenários | execução hospedada | M3-06 | Kiro | depois | R1 |
| M4-06 | **Entrada em operação**: consumidores apontam para o ECR da V2; contrato de verificação do consumidor republicado; rollback por recovery da própria V2 (não existe V1 para onde voltar) | — | plano e ensaio | M2-07, M4-01 | Owner + Claude | depois | R6 |
| M4-07 | Publicação do histórico (push, PRs, `main`), convenção de commits (D10) | nada no remoto | autorização do owner | D10 | Owner | AWS-2 (antes do M4-01) | R7 |
| M4-08 | Documentação para consumidores (verificação, tags, composição) | `docs/` da V1 | transplante seletivo | M2-05 | Claude | depois | docs publicadas |
| M4-09 | Itens herdados ainda abertos: D12 (SBOM Analytics e HGC-04 na V2 ou não); `main` do executor compartilhado sem proteção; alertas do Dependabot do site | inventário §15 | decisões | D12 | Owner | depois | cada item decidido |
| M4-10 | Retenção e custo: recibos e evidências só crescem; versões de estado ilimitadas; retenção das build tags e dos referrers no ECR; artifacts do Actions | — | política declarada por ambiente | M3-02 | Claude → Owner | depois | política aplicada na IaC |
| M4-11 | Empacotamento da CLI: versão por integração, `--version` com o SHA do Git, instalação no runner a partir do SHA pinado | `0.1.0.dev0` | regra + implementação; instalação pinada entra antes da demonstração Actions | M2-01 | Claude (contrato) → Kiro (impl), rev. Codex | AWS-2 | release da CLI reproduzível |

## 5. Caminho crítico até a demonstração real

A fase offline da persistência terminou com a KI-06. A meta imediata do owner continua a mesma (uma release com várias unidades em que uma falha local do Python não impede a promoção elegível do Go 1.26 em DEV, com gates, recibos, evidências e recuperação tratados corretamente), agora sobre recursos reais da V2. Ela chega em duas etapas.

**AWS-1 — S3 real (os primeiros testes reais; não depende de imagens).**

| Ordem | Item | Pronto quando |
| --- | --- | --- |
| 1 | CL-10 e CL-11 publicadas pelo Conductor (coordenação) nesta rodada | base completa congelada nos briefs; Claude preservado |
| 2 | M3-01 inventário de ambiente limpo (Kiro, só leitura) | relatório entregue ao owner |
| 3 | CO-06: Terraform pelo Kiro e driver S3 pelo Kiro, com testes offline (driver passado ao Kiro pela decisão C1 do owner de 2026-10-26) | ambas as entregas e revisão independente do Codex; D8j decidida pelo owner em 2026-10-26 (#12 §10), sem bloqueio pendente |
| 4 | revisão independente Terraform pelo Codex e driver pelo Codex, gate único; depois apply pelo owner | read-back distingue 57 recursos DEV, 6 bootstrap e operator externa; recursos Terraform coletados pelo autor exigem conferência do outro agente |
| 5 | M3-05 conformidade hospedada do S3 (Kiro), na janela autorizada | relatório hospedado; os dois adapters funcionam no bucket real e a política recusa o PUT sem condição |

**AWS-2 — demonstração DEV real (= R2).**

| Ordem | Item | Pronto quando |
| --- | --- | --- |
| 1 | CO-05 políticas e relógio (CL-08) | políticas da demonstração validadas |
| 2 | CO-07 composição e CLI (CL-09), com a demonstração offline pela CLI (M2-02) | KI-06 verde pela CLI |
| 3 | KI-07 entregue em `3eccc62` → integração liberada → CO-08 (CL-13) → M3-09 | read/write de `stable` reais no ECR de conformidade; nunca usar o ARN ausente para escrita |
| 4 | D4 → M2-03 build por unidade → M2-04 gates → M2-05 publicação (CL-12) → M2-10 aprovação | par `go1-26` e uma unidade Python da V2 no ECR DEV, com release e aprovação registradas |
| 5 | CL-14 verificador real (M1-07, M3-11) | verificação real de uma imagem da V2 |
| 6 | M2-09 gates globais e M3-10 preflight | GO registrado |
| 6a | D10/push e M4-07: publicar o código V2 no SHA autorizado; fatia M4-01 do workflow DEV e M4-11 da instalação da CLI | job por dispatch, `id-token: write`, CLI pinada, perfil nomeado de web identity (CL-09), concurrency por destino e janela autorizada; código local sozinho não assume a operator |
| 7 | M3-06 demonstração pela CLI no runner GitHub Actions, com leitura independente do Kiro (M3-12) | R2 |

## 6. Próximas frentes

| Frente | Agora | Em seguida | Depois |
| --- | --- | --- | --- |
| Claude | fora desta rodada, worktree/branch preservadas | recebe a base publicada e os relatórios na retomada | contratos futuros conforme nova atribuição do owner |
| Codex | revisar o Terraform/22 mutantes do Kiro; leitura AWS preliminar no escopo já autorizado | revisar o driver S3 do Kiro; revisão independente no gate da CO-06 (driver implementado pelo Kiro pela decisão C1 do owner de 2026-10-26) | CO-05 → CO-07 → CO-08, conforme dependências |
| Kiro | implementar os 48 caminhos Terraform CL-10 em branch nova da base publicada; preservar KI-07 | implementar o driver S3 (D8j decidida pelo owner em 2026-10-26, #12 §10); KI-09 conforme identidade/janela e conferência cruzada (driver passado ao Kiro pela decisão C1 do owner de 2026-10-26, com revisão do Codex) | KI-08 → M2-02 → KI-10, conforme bases e autorização própria |
| Owner | D8j e D5 confirmadas pelo owner em 2026-10-26, a D5 na opção A (#12 §10); Python/soak antes da política operacional | controles da fundação, perfil de leitura, principals da conformance e apply | janelas S3/ECR, D4, aprovação DEV e push; a trust OIDC da operator já foi escolhida e aplicada |

## 7. Decisões do owner que bloqueiam

| Decisão | Bloqueia | Precisa estar fechada antes de |
| --- | --- | --- |
| Identidade/executor do inventário KI-09 | M3-01 | o primeiro apply; o uso administrativo pelo Codex foi autorizado para o preparo atual, não delega automaticamente esse perfil ao Kiro |
| Principal da conformance e identidade/executor das janelas | CL-10 P-1, M3-03 | apply/conformidade; a operator já tem principal OIDC, IDs fixos e `refs/heads/*` escolhidos pelo owner. O nome do workflow, SHA e janela da demonstração ainda precisam ser registrados |
| Apply da fundação DEV, com o perfil do owner (CL-10) | M3-02 | AWS-1, passo 4 |
| Janela de conformidade hospedada: quem, com a role de conformidade, em quais buckets e prefixos (CL-11) | M3-05 | AWS-1, passo 5 |
| D8j: boto3 como dependência opcional (`aws`); o núcleo continua sem dependência. Decidida pelo owner em 2026-10-26 (#12 §10); deixa de bloquear | M1-08, driver S3 da CO-06 | antes de implementar o driver; Terraform offline pode avançar |
| D5: só a V2 como produtor aceito, confirmada pelo owner em 2026-10-26, opção A (#12 §10) | M1-04, M1-07 | início CO-05, como CL-08 §14; criação da role para o repositório não confirma a política de produtores por inferência |
| Política DEV: `python3-14` e soak 0 (ampliada em 2026-11-10 para as nove unidades do catálogo, #122) | conteúdo inicial de promoção | antes da demonstração/política operacional; não são gate novo para implementar o loader da CO-05. Soak permanece mecanismo de espera; não descobre consumidores nem retira quarentena automaticamente |
| Controles da fundação: retenção P-3, Object Lock, KMS, eventos de dados P-6, provider P-7, proteções extras P-5 e namespace P-8 | M3-02, M4-10 | apply; as recomendações da CL-10 continuam propostas até confirmação. Nenhum trecho de decisão ausente é presumido |
| D4: build por unidade no executor compartilhado ou em workflows próprios | M2-03 | AWS-2, passo 4 |
| M2-10: quem produz a aprovação DEV | M2-05 | AWS-2, passo 4 |
| Push, PRs e publicação do histórico (D10) | M4-01, M4-07, M3-06 | workflows DEV, inclusive a demonstração, e build; não autorizados pela criação da role |
| D8 revisor humano em HOM | M2-06, M4-02 | HOM |
| P1–P3 políticas de `FAILED` | M2-07 | recovery |
| D12 SBOM Analytics e HGC-04 | M4-09 | entrada em operação |
| Remoção de trusts ou recursos remanescentes que o KI-09 encontrar | M3-02 | o primeiro apply; não remover o provedor GitHub OIDC existente, dependência expressa da operator V2, como se fosse resíduo da V1 |

## 8. Backlog não bloqueante

| ID | Item | Origem | Situação |
| --- | --- | --- | --- |
| B-CL06-1 | Enumeração de versões sem teto de páginas além da detecção de ciclo (conforme o contrato) | revisão CL-06 (KE-01) | aberto; a conformidade hospedada (KI-08) decide se um teto declarado é necessário |
| B-CL06-2 | Endurecimento dos testes da CL-06 | revisão CL-06 | **fechado** em `5c7fc88` e `031dd77` (merge `bd0a24d`) |
| B-CL06-3 | Editorial: o atributo privado `_mock_wraps` do `Mock` agora aparece em cinco testes (três da CL-06, dois da CO-03); `write_accepted=unknown` também no 409 e no 403 recusados, em que o contrato afirma que a escrita não foi aplicada; o codec classifica corpo que não é `bytes` como `RecordIntegrityError`, enquanto o adapter já o trata antes como `Indeterminate` | revisão CL-06; CO-03 | aberto |
| KI-CO03-OBS-1, OBS-2 | Errata do vetor S3 e da contagem de testes na CL-07 | revisão CO-03 | **fechadas** em `86d5bc2` |
| KI-CO03-OBS-3 | Rótulo do caso de read-back indeterminado nos testes da CO-03 | revisão CO-03 | **fechada** em `5c7fc88` |
| B-OPEN-1 | `resume` manual com `op_id` novo sobre os holds de uma operação `PROMOTED` incompleta | G2 §9 | aberto |
| B-OPEN-2 | Erro na leitura de `stable` junto com recibo divergente da release fica `INDETERMINATE` | G2.1 | aberto |
| B-OPEN-3 | Perda do relatório depois de uma porta que viola o tipo | CL-05B I1 | aberto |
| B-OPEN-4 | D5 classe da operação legitimamente superada | G2 §8 | aberto |
| B-OPEN-5 | `aggregate_ready` confia na procedência dos recibos | CO-02 | aberto |
| B-OPEN-6 | KI-04: `page_size` inválido com `max_keys=None` deixou de recusar | `d88d390` | aberto |
| B-KI07-1 | Premissas E-10/E-11: no reenvio de digest já existente, ausência de filhos/camadas é cenário do dublê; o modelo valida referências de digest novo | pré-checagem `3eccc62`, decisão F6 | editorial, sem nova rodada do modelo |

## 9. Riscos

| Risco | Efeito | Mitigação |
| --- | --- | --- |
| O ambiente do zero depende do owner para o bootstrap (apply, perfis, janelas) | agentes parados à espera | contratos com comandos exatos e texto de autorização pronto; AWS-1 não depende de imagens nem de workflows |
| Uma trust OIDC larga e antiga ainda viva na conta DEV (a `github-actions-pipeline` que confiava em `repo:AlricDev/*`) | um repositório de fora assume uma role com poderes de IAM | KI-09 antes do primeiro apply; a remoção é decisão do owner; a trust aprovada da V2 fixa nomes/IDs e usa curinga somente na branch; outras trusts dependem de decisão |
| Escrita acidental fora da janela ou no recurso errado | dados de teste em registros, ou exclusões | roles de escopo mínimo, prefixo `runs/<janela>/` nos testes, Deny de exclusão em `v2/*`, sessão nomeada |
| Decisões de build (D4) atrasam a demonstração real | R2 adiado | o AWS-1 avança sem imagens; o ECR é testado com imagens de teste no repositório de conformidade |
| Exclusividade de escritores só organizacional (lição do G01) | dois escritores no mesmo destino | invocação única por janela; concurrency por destino quando houver workflows |
| Jobs em qualquer branch podem solicitar a operator | o owner aprovou IDs fixos e refs/heads/*; a trust não identifica um workflow específico nem o código efetivamente executado | registrar workflow, SHA e janela; governança/revisão de workflows na M4-02. Não afirmar proteção técnica por branch que a trust não oferece |
| Custos de versões, imagens e eventos de dados | crescimento sem limite | M4-10; eventos de dados só por decisão |
| Rodadas de revisão por detalhe editorial | coordenação cara | gate único por capacidade; backlog §8 |
