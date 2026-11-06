# Inventário de contratos da V1 (insumo da V2-00)

| Informação | Valor |
| --- | --- |
| Data | 2026-10-18 |
| Base lida | `alric-corp/alric-containers-image-base`, `develop` em `8f21ca4` (leitura via objetos git, não da working tree) |
| Também lido | `alric-corp/alric-containers-reusable-workflows` em `922b20e` (checkout local); `G01-RECOVERY-PROCEDURE.md` (workspace) |
| Finalidade | Listar tudo que a V1 expõe para fora dela ou que outro componente consome, para que a V2 classifique cada item antes de escrever código. O plano V2 exige essa classificação: **P** preservar tal qual · **C** substituir com compatibilidade (adapter ou contrato versionado) · **A** alterar deliberadamente (com registro de decisão) · **D** descontinuar |
| Coluna "Proposta" | Minha recomendação. A coluna **Decisão** fica para o owner |

> **Estado em 2026-10-23: V1 aposentada na AWS.** O owner destruiu todos os recursos AWS da V1, em DEV e HOM: repositórios ECR, imagens (com assinaturas, atestações e referrers), buckets do release store e seus históricos. O que este inventário descreve como recurso vivo deixou de existir, e ele passa a valer só como referência de requisitos, semântica e lições, lida no Git da V1. Nenhum dado, imagem ou registro da V1 é lido, migrado ou adotado pela V2, que constrói o próprio ambiente do zero.
>
> | Trecho | Situação |
> | --- | --- |
> | §1 contas, regiões, buckets e roles; §2 objetos e históricos do release store | buckets e históricos destruídos; as contas continuam e recebem o ambiente da V2 (CL-10) |
> | §4 os 32 repositórios `image-base-<framework>`, o `stable`, as assinaturas, atestações e referrers, a mutabilidade e a lifecycle aplicadas | destruídos; nomes, semântica de escrita e políticas seguem como convenção e lição do código da V1 |
> | §4 e T1: aceitar a identidade de assinatura da V1 durante a transição | sem objeto: não resta artefato da V1 a verificar; a V2 aceita só o próprio produtor (D5, roadmap) |
> | §10 e T2: alvos mutáveis da V1 e os crons que os escrevem | os alvos não existem; os workflows da V1 seguem desabilitados e não devem ser reativados |
> | §10.1: certificação FULL do catálogo | o workflow não existe mais; a V2 segue o modelo por unidade |
> | §1, §11 e T8: roles e trusts da V1, o backend do Terraform da V1 e o bucket de analytics | presumidos destruídos com o resto; confirmados por leitura no inventário de ambiente limpo (KI-09) antes do primeiro apply da V2 |
> | §14: saúde operacional da V1 | mede recursos destruídos |

Convenção: o que está marcado **(fato)** foi lido no código ou na configuração. O que vem de sessões anteriores e pode ter mudado está marcado **(verificar)**.

---

## 1. Identidade do produto e configuração (`policies/pipeline/config.json`)

| Item | Valor na V1 (fato) | Por que importa para a V2 | Proposta | Decisão |
| --- | --- | --- | --- | --- |
| `repository` | `alric-corp/alric-containers-image-base` | Gravado em **todo manifesto** (`manifest['repository']`) e exigido igual na validação (`release_manifest.validate`). Um manifesto produzido por outro repositório é recusado | **A** com compat: V2 aceita produtores históricos listados; ver armadilha T1 | |
| `branch` | `develop`, **hard-coded** em `configuration()` (`require(cfg['branch'] == 'develop')`) | Guardas `github.ref == refs/heads/develop` em todos os jobs privilegiados | **A**: V2 decide seu modelo de branch; não herdar a constante | |
| `subject_prefix` | `repo:alric-corp@178685987/alric-containers-image-base@1360616627` | Subject OIDC imutável (IDs de org e repo) nas trusts IAM e nas identidades de assinatura | **A** obrigatório: o repo V2 tem outro ID; exige nova trust IAM (ação externa) | |
| DEV | conta `712107929769`, `us-east-1`, bucket `712107929769-image-base-releases-dev`; role legada `alric-image-base-factory-dev`; role operacional efetiva `itau-github-repo-factory-distroless-v1` (`factory.operational_role_name`) | Recursos compartilhados com a V1 em operação | **P** até o cutover; V2 só lê (modo sombra) | |
| HOM | conta `248908662184`, `sa-east-1`, bucket `248908662184-image-base-releases-hom`, role `alric-image-base-factory-hom` | Idem; a role HOM lê `releases/*` do bucket DEV | **P** até o cutover | |
| `infra` | `plan_enabled: false`; roles `alric-github-repo-1360616627-infra-{plan,apply}`; backend `712107929769-alric-containers-image-base-tfstate` (`us-east-2`, key `alric-containers-image-base/terraform.tfstate`) | Terraform da V1 continua dono da infra | **P**: o plano V2 diz "não alterar infra da V1 na construção inicial" | |
| `analytics.bucket` | `distroless-sbom-analytics` | Bucket próprio com Deny de PUT incondicional (`infra/s3/main.tf`) | **P** | |
| Regra de validação | `configuration()` recusa chaves desconhecidas, exige contas e buckets distintos, roles distintas | Schema fechado | **C**: V2 tem config própria; adapter lê a da V1 enquanto houver leitura de registros V1 | |

## 2. Release Store (S3) — layout de chaves e semântica

Bucket policy (`infra/lifecycle/main.tf`, fato): `TLSOnly`; **`ImmutableReleaseRecords`: Deny `s3:PutObject` sem header `If-None-Match` em `releases/*`, `promoted/*`, `events/*`**; versionamento `Enabled`; a role HOM tem `ListBucket` e `GetObject releases/*` no bucket DEV. `state/*` **não** está coberto pelo Deny (é mutável por desenho).

| Chave | Quem escreve | Semântica (fato) | Proposta | Decisão |
| --- | --- | --- | --- | --- |
| `releases/<rid>/candidate.json` | `approve-dev` (DEV) | Create-once; estado `DEV_VALIDATED`; identidade + `consumer_results` | **P** (leitura) · **C** (escrita v2) | |
| `releases/<rid>/manifest.json` | `complete_dev` (DEV, `DEV_STABLE`); `promote_hom` copia no bucket HOM antes de escrever `stable` | Create-once; único registro que torna a release visível à seleção HOM; conteúdo divergente recusado (`Store.put` relê e exige igualdade) | **P** (leitura e recovery v1) · **C** (escrita) | |
| `state/<framework>.json` | `publish_states` | **Mutável**: `release_id`, `digest`, `high_watermark [run, attempt]`, `hold`, `reason`, `pending_release`, `event_key`, `updated_at` | **P** semântica (watermark monotônico, hold) · formato pode ganhar campos | |
| `events/r<run>-a<attempt>/started.json` · `completed.json` · `failed.json` | `publish_states` | Create-once; recibo de nível manifesto; `attempt` faz parte da chave | **C**: ADR-0011 torna-os evidência derivada; recibo terminal por unidade é a autoridade v2 | |
| `promoted/<rid>.json` | `publish_states` em HOM, não-recovery | `{manifest_digest, digests}`; alvo de `recover-hom` | **P**: autoritativo para recovery v1 (ADR-0011 D-TERMINAL) | |
| `releases/<rid>/evidence/hgc04/v1/{commit.json, payload/<sha256>.zip}` | `evidence_custody` (`TEST_ONLY`, não integrado a workflow) | Protocolo offline de custódia; `EvidenceStore.create_once` com comparação de bytes | **C** ou **D**: decidir se HGC-04 entra na V2 ou fica como pesquisa | |
| Prefixo de lease (`leases/<unit_id>.json`) | ninguém | Proposto no anexo A.4 do ADR-0011; **OPEN**; `Store.put` não tem `If-Match` | Não existe; só com decisão própria | |

## 3. Schemas de documento e identificadores

| Elemento | Definição (fato) | Proposta | Decisão |
| --- | --- | --- | --- |
| `release_id` | `r<RUN_ID>-a<ATTEMPT>` (`RELEASE_ID` regex; inteiros positivos) | **P**; ver T3 sobre IDs de run de outro repositório | |
| build tag | `DDMMAA-HHMM-r<run>-a<attempt>` (imutável no ECR); deve amarrar run e attempt exatos | **P** | |
| `op_id` (v2) | `op-<action>-r<run>-a<attempt>` (ADR-0011 D-IDENTITY; disjunto de `release_id` e da build tag) | Novo na V2 | |
| Manifesto v1 | `schema_version=1`, `release_id`, `run_id`, `attempt`, `source_sha` (40 hex), `repository`, `branch`, `source_registry`, `units` (lista de listas, ordem canônica), `images{fw: digest, platforms{linux/amd64, linux/arm64}, tag, sboms[3]{subject, predicate_digest}}`, `state`, `dev_validated_at`, `dev_stable_at`, `dev_readback`, `consumer_results{<runtime>-<arch>}` | **P** para leitura; escrita v2 só com `schema_version` novo ou sidecar aditivo (`/units/<unit_id>/`) | |
| Checksum canônico | `json.dumps(sort_keys, separators=(',',':'), allow_nan=False)` → `sha256:` | **P**: muda isso e todo `manifest_digest` histórico deixa de bater | |
| Plataformas | exatamente `linux/amd64` + `linux/arm64`; 3 SBOMs por imagem (índice + 2 plataformas) | **P** até decisão de catálogo | |
| `release-outcome.json` | `status ∈ {WAITING, SKIPPED, PASS, FAIL}` (+ `phase` em falha de persistência); recibo em voo `IN_PROGRESS` | **C**: consumidores em §9 | |
| Inventário de consumers | `scope=release`, `candidates{fw: repository, digest, image_ref, immutable_tag, platforms}` | **C** | |

## 4. Registry (ECR)

| Item | Valor (fato) | Proposta | Decisão |
| --- | --- | --- | --- |
| Repositórios | `image-base-<framework>` para os 16 artifacts, em DEV e em HOM (Terraform `infra/ecr`) | **P** | |
| Mutabilidade | `IMMUTABLE_WITH_EXCLUSION`, exclusão `stable` (wildcard) | **P** | |
| Lifecycle efetiva | `infra/ecr/policies/ecr-lifecycle-7-days.json`: protege `stable`, expira build tags após 7 dias. `policies/operations/ecr-lifecycle.json` é **histórico, não aplicado** | **P**; limpar o arquivo histórico na V2 | |
| Pull policy | `infra/ecr/policies/ecr-repository-org-pull.json` | **P** | |
| Escrita de `stable` | `put-image` com manifesto do índice; tolera `ImageAlreadyExistsException`; **sem CAS/If-Match**; read-back obrigatório; `read_index` do `:stable` após escrever | **P** semântica; a V2 não pode prometer mais que isso | |
| Assinaturas e attestations | cosign + provenance SLSA sobre o **digest do índice**; attestations SPDX por plataforma; referrers e anexos legados copiados na promoção (`release_trust.copy_image`) | **P** | |
| Identidade do assinante | `build-base-images.yml` do repositório (nome do arquivo é contrato); `policies/release/signing-identities.json` com `repository_id`, `owner_id`, `previous_names` | **A** obrigatório: V2 assina com outra identidade; verificador precisa aceitar as duas durante a transição | |
| Quarentena | `policies/release/promotion-quarantine.json` por repositório e digest (motivo, autor, data) | **P** | |

## 5. Políticas (entradas revisadas)

| Arquivo | Consumidor V1 | Conteúdo (fato) | Proposta | Decisão |
| --- | --- | --- | --- | --- |
| `pipeline/config.json` | workflows, `configuration.py` | §1 | **C** | |
| `pipeline/promote-dev.json` | `lifecycle`, `configuration` | `enabled: true`, `[go1-26, go1-26-dev]`, `soak_hours: 0` | **P** formato (schema 1) | |
| `pipeline/promote-hom.json` | idem | `enabled: true` (PR #149), mesmo par, `soak_hours: 6`; mínimo 6 h imposto no código | **P** formato | |
| `release/promotion-quarantine.json` | `find_promotion_candidate` | §4 | **P** | |
| `release/signing-identities.json` | `verify_promotion` | §4 | **A** (nova identidade) | |
| `operations/health.json` | `operational_health`, `default_batch` (lint) | donos, canal (`external_destination: null`), thresholds, **`schedules` 1:1 com os crons dos workflows** (lint exige), `retention_days` por prefixo de artifact (lint compara com `retention-days` reais), `exceptions` com ADR, `execution_scope` com `review_by` | **C**: V2 precisa do mesmo acoplamento policy↔workflows ou de um desenho novo declarado | |
| `operations/alerting.json` | `alert_events` | G05: severidades por métrica, payload máximo, entrega, `status: PROPOSED_AWAITING_OWNER_APPROVAL` | **C** | |
| `governance/reusable-workflows.json` | `workflow_dependencies` (lint) | origem aprovada `alric-corp/alric-containers-reusable-workflows`; SHA fica literal nos callers | **P** | |
| `governance/catalog-support.json` | teste de consistência | status de suporte por variante, `review_by 2026-11-13` | **P** | |
| `governance/develop-protection.json`, `CODEOWNERS.template` | `repository_protection` | perfil LAB aceito (0 aprovações, checks `Unit & integration tests` e `Repository & workflow lint`), perfil corporativo proposto | **A**: V2 define sua proteção; nomes de checks são contrato de Settings | |
| `analytics/{s3,athena}.json`, `aws/*.json` | analytics, IAM | configuração de analytics; trusts/inline policies desejadas | **P** | |

## 6. Catálogo e composição (contrato Apko com o executor compartilhado)

Caminhos **públicos** porque o executor compartilhado faz checkout do commit do consumidor e lê daí (fato, `validate-apko-images.yml` e `test-runtime-images.yml`):

| Caminho | Lido por | Proposta | Decisão |
| --- | --- | --- | --- |
| `frameworks/*.yaml` (16) | executor (`frameworks/`), `publication_contract`, `promotion_units`, lints | **C**: se a V2 mover para `images/`, precisa de adaptador ou de release novo do executor (T5) | |
| `distroless/` | includes dos `frameworks/*.yaml` | **C** idem | |
| `melange/` (receita de certificados; `keys/` com chave Wolfi pública e pin) | executor (`melange/`), `wolfi_trust` | **C** idem | |
| `tests/runtime/` (probes e projetos mínimos) | executor via `runtime_images.project()` | **C** idem | |
| `.github/scripts/{validate_inputs,oci_artifact,scan_images,tool_versions,report_unfixed_cves,runtime_images}.py` | executor (CLI + código de saída); `runtime_images` exporta `runtime`, `supported`, `project`; `validate_inputs` exporta `validate` | **C**: são adaptadores por definição; a V2 reimplementa o alvo e mantém os nomes | |

## 7. Executor compartilhado (`alric-containers-reusable-workflows`)

| Item | Valor (fato) | Observação |
| --- | --- | --- |
| Pin nos callers | `fd44ef512cf2e3ef9c65d0c005a9aa878ee26a69` (`repository-architecture.md`, `dev-stable.yml`, `promote-stable.yml`, `recover-stable.yml`) | `.github/scripts/README.md` cita `0459275b…`: **doc desatualizado na V1** |
| `validate-apko-images.yml` inputs | `frameworks` (obrigatório), `melange-config` (default `bundle-pem-test.yaml`), `locked-build` (default `false`; V1 passa `true`) | contrato `workflow_call` |
| `test-runtime-images.yml` inputs | `framework` (obrigatório), `artifact-run-id` | idem |
| Artifacts que o executor sobe | `melange-repo`, `build-scans-*`, `sbom-*`, `runtime-*` (30 d), `validated-oci-*` (3 d) | nomes compartilhados dentro do run: **uma** chamada de validação por run |
| `actions/setup-trivy` | composite usada por `dev-stable`, `promote-stable`, `recover-stable`, lint de alinhamento com Dependabot | |
| Critério de extração | "pelo menos dois consumidores reais com o mesmo contrato" (`repository-architecture.md`) | a V2 não deve mover regra de negócio para o executor |

## 8. Handoff build → release (contrato interno da V1)

`build-base-images.yml` sobe `publication-<framework>-<attempt>` (30 d) com: `image.oci/validated-index.json`, `published.digest`, `published-index.json`, `publication-evidence.json`, `candidate-identity.json`, `runtime-gate-result.json`, `runtime-artifacts.json`, `runtime-jobs.json`, `sbom-publication.json`, `image.oci/sbom/`, `image.oci/apko.lock.json`, `image.oci/build-inputs.json`, `ecr-repository-validation.json`, `skopeo-version.txt`, `tool-versions.json`. `from_publications()` lê o subconjunto e exige: revisão igual em `build-inputs`, `candidate-identity` com run/attempt/sha/digest, `runtime-gate-result` com `publication_contract(framework, frameworks)`, SBOMs com sha256 igual ao escaneado e attestations confirmadas. `dev-stable.yml` é chamado por `workflow_call` pelo build com `frameworks`.

Proposta: **C**. A V2 pode redefinir esse handoff (é interno), mas se a V2 for aprovar builds da V1 durante a transição precisa ler este formato.

## 9. Saídas em `reports/` consumidas por outros componentes

| Arquivo | Produtor | Consumidor (fato) | Proposta | Decisão |
| --- | --- | --- | --- | --- |
| `reports/release/release-outcome.json` | `lifecycle` | artifacts `release-*`, `recovery-*`; leitura humana e runbooks | **C** | |
| `reports/release/release-manifest.json`, `validated-candidate.json` | `lifecycle` | `evidence_custody.py:579` (origem HGC-04) | **C** | |
| `reports/release/health/promotion-batch.json` | `lifecycle.health_evidence` | `operational_health.py:103`; artifact `promotion-batch-*` | **C** | |
| `reports/release/health/promotion-<fw>-<attempt>/promotion-evidence.json` | `lifecycle.health_evidence` | `operational_health.py:116`, `pipeline_summary.py:175`, `verify_promotion_pairs.py:43` | **C** | |
| `reports/pipeline-summary.json` | `pipeline_summary` | artifact `pipeline-summary-*` | **C** | |
| `reports/health/*` | `pin_inventory`, `operational_health`, `alert_events` | artifact `pipeline-health-*`; falha do job é o canal de alerta oficial | **C** | |

Prefixos de artifact e retenção são verificados pelo lint contra `health.json` (`publication-`, `promotion-`, `pipeline-summary-`, `pipeline-health-`, `image-trust-`, `app-certification-`, `release-`, `recovery-`, `sbom-analytics-s3-`, `sbom-athena-`, `infra-*`).

## 10. Workflows, agendamento, concorrência e Settings

| Item | Valor (fato) | Proposta | Decisão |
| --- | --- | --- | --- |
| Workflows | 19 arquivos, 2.635 linhas YAML | V2 redesenha | `catalog-certification.yml`: **D** (owner, 2026-10-18; ver §10.1) |
| Crons | `23 3 * * *` build diário (`workflow.yml`); `7 * * * *` DEV (`dev-stable.yml`); `17 * * * *` HOM (`promote-stable.yml`); `40 5 * * *` saúde (`pipeline-health.yml`). Declarados 1:1 em `health.json.schedules` | **A**: qualquer cron da V2 que escreva em DEV/HOM só pode nascer **depois** de desligar o da V1 (T2) | |
| Concorrência | `factory-build-publish-<repo>`, `stable-mutation-DEV-<repo>`, `stable-mutation-HOM-<repo>` (todos `cancel-in-progress: false`), `distroless-sbom-analytics`, `image-base-infra-state` | **P** semântica: lock global por destino é a arquitetura de transição aprovada (ADR-0011 D-LEASE) | |
| Guarda de branch | `github.ref == 'refs/heads/develop'` em todo job privilegiado | **A** | |
| Environments | `DEV`, `HOM`; **HOM exige revisor humano** (Settings lidos em 2026-10-17, `docs/README.md`) | Decisão de Settings, fora do código: o plano V2 ("automação como comportamento normal") precisa de decisão explícita do owner aqui | |
| Required checks | nomes exibidos `Unit & integration tests`, `Repository & workflow lint` (IDs `test`, `lint-workflows`) | **A**: V2 define os seus e alinha Settings | |
| Kill switches e entradas manuais | `enabled` nas policies; `--resume` só com `workflow_dispatch` e release explícita; `recover-hom` exige `reason`; `soak-hours` manual nunca abaixo da policy | **P** | |
| Permissões | `contents: read` por padrão; `id-token: write` só nos jobs que assumem role; actions pinadas por SHA completo | **P** | |

### 10.1 `catalog-certification.yml` — decisão do owner (2026-10-18)

Lido em `87e59b4` (idêntico em `8f21ca4`). É um `workflow_dispatch` sem entradas que chama `build-base-images.yml` com os 16 artifacts fixos, no slot `factory-build-publish-<repo>`. Foi criado só como mecanismo temporário de validação durante a construção e a homologação inicial. Não tem controle próprio: todos os gates vêm do workflow reutilizado, que o fluxo normal (`workflow.yml`) também chama.

| Item | Classificação | Decisão |
| --- | --- | --- |
| `catalog-certification.yml` (certificação FULL do catálogo por dispatch manual) | **D** | **D — Descontinuar** (owner, 2026-10-18). A V2 não cria esse workflow nem um dispatch exclusivo para certificação FULL. O workflow da V1 fica preservado e suspenso |

Os controles que ele reutilizava são classificados separadamente. Diretriz do owner: os gates necessários entram nos fluxos operacionais normais, respeitando o escopo e os contratos de cada release unit. A ausência de certificação FULL independente não dispensa nenhuma validação de segurança.

| Controle (V1, `87e59b4`) | Onde está | Proposta | Decisão |
| --- | --- | --- | --- |
| Validação das entradas antes de operações privilegiadas | `build-base-images.yml`, jobs `plan` e `build-push` (`validate_inputs`) | **P** | |
| Confiança Wolfi: chave revisada e keyrings locais | `validate-base-images.yml`, job `wolfi-trust` | **P** (§12) | |
| Regressão de confiança da imagem | `validate-base-images.yml` → `image-trust.yml` | **P** | |
| Build Apko com lock, receita melange de CA, scans e SBOMs | `validate-base-images.yml` → executor `validate-apko-images.yml@fd44ef5` (`locked-build: true`) | **C** (T5, D4) | |
| Contrato funcional de runtime por framework | `build-base-images.yml`, job `runtime-contract` → `test-runtime-images.yml` | **P** semântica · **C** forma | |
| Autorização da publicação pelo contrato funcional atual e amarração do digest do par runtime/dev | `build-push`: "Authorize publication…", "Download current validated counterpart…" | **P**, por release unit | |
| Integridade do artifact e plataformas `linux/amd64` + `linux/arm64` | `build-push`: "Verify artifact integrity and platforms" | **P** (§3) | |
| Validação do repositório ECR pré-provisionado | `build-push`: "Validate pre-provisioned ECR repository" | **P** (§12) | |
| Publicação multi-arch, assinatura cosign keyless, attestations SPDX (índice + 2 plataformas), provenance SLSA | `build-push` | **P** semântica; identidade do assinante **A** (§4, T1) | |
| Identidade exata do candidato e evidência de publicação (`publication-*`) | `build-push`: "Record exact candidate identity", "Preserve publication evidence" | **C** (§8) | |
| Slot de publicação compartilhado, sem cancelamento | `concurrency: factory-build-publish-<repo>` | **P** semântica (§10) | |
| Encadeamento para DEV stable | `build-base-images.yml`, job `dev-stable` | Lifecycle (§2, §10), não certificação | |
| Resumo por framework | `build-base-images.yml`, job `summary` | **C** | |

## 11. Identidade de execução (OIDC/IAM)

| Item | Valor (fato) | Impacto V2 |
| --- | --- | --- |
| DEV | role central `itau-github-repo-factory-distroless-v1` desde 2026-10-10; também usada por `Infra - Apply` | Trust amarra subject imutável do repo V1 + Environment |
| HOM | `alric-image-base-factory-hom`; lê catálogo e manifestos DEV, escreve só nos próprios recursos; não cria repositórios nem apaga releases | idem |
| Infra | roles plan/apply distintas; `plan_enabled: false` em PR | |
| Política desejada | `policies/aws/github-actions-image-base-trust.json`, `factory-distroless-v1.*.json` | |
| **Consequência** | O repositório V2 tem `repository_id` novo: **nenhuma role atual confia nele.** Qualquer leitura da V2 contra S3/ECR exige nova trust (ação IAM fora do repositório, contraria "não alterar infra V1" se feita no Terraform da V1). Modo sombra local com perfil nomeado é a alternativa sem IAM | |

## 12. Supply chain e verificação do consumidor

| Item | Valor (fato) | Proposta |
| --- | --- | --- |
| `docs/consumer-verification-contract.md` | Contrato público de consumo: três identidades (`stable` conveniência mutável; build tag imutável; digest do índice = unidade de assinatura e provenance); fluxo de verificação por índice | **P**: contrato com consumidores externos; mudar exige versão nova do documento |
| Gates antes de qualquer escrita | trust (cosign/provenance) + scan Trivy bloqueante + validação do destino (`sts get-caller-identity`, `describe-repositories`) | **P** |
| Chave Wolfi | pin público em `melange/keys/`; `wolfi_trust` lint; apko une chaves descobertas (defesa em profundidade, não exclusividade) | **P** |
| Provenance de attestations | `attestations: read/write` nos jobs; `GH_TOKEN` para verificar | **P** |

## 13. SBOM Analytics

| Item | Valor (fato) | Proposta |
| --- | --- | --- |
| Núcleo | `analytics/normalize` e afins: projeção offline dos 3 SPDX por imagem em dois datasets Parquet; sem autoridade de release ou custódia | **C**: transplantar com adapter em vez de reescrever (4.901 linhas + 7.091 de testes, domínio já isolado: depende só de `artifacts` e de leituras de `release_manifest`/`verify_publication`) |
| Schema | `schemas/sbom-analytics/v1.json` (`normalizer_version 1.0.0`, tabela `observations`…) | **P** |
| Bucket | `distroless-sbom-analytics`, Deny de PUT sem `If-None-Match` em snapshots (`infra/s3/main.tf`) | **P** |
| Athena/Glue | workgroup e database históricos existem, sem uso operacional; rodada `sbom-analytics-v1-r1` encerrada | **D** ou **P**: decisão do owner |
| Workflows | `sbom-analytics-s3.yml`, `sbom-analytics-athena.yml`: só `workflow_dispatch`, escopo DEV, `requirements-sbom-analytics.txt` (PyArrow) | **C** |

## 14. Saúde operacional e alertas

| Item | Valor (fato) | Observação |
| --- | --- | --- |
| `pipeline-health.yml` (diário) | `pin_inventory check` → `operational_health report` (lê a API do GitHub via `gh api`: runs, artifacts, filas) → `alert_events emit` (sem entrega externa) → falha se limiar violado | Canal oficial = falha do job (decisão do owner 2026-10-02) |
| Estado conhecido | job falhando diariamente desde 2026-10-08 por `review_by` vencido em `execution_scope` **(verificar)** | Dívida herdada: a V2 não deve carregar o alerta sem decidir o `review_by` |
| `stable_age_hours` | mede HOM e o fluxo anterior, não o DEV atual (`operational-alerting-contract.md`) | semântica a redesenhar na V2 |

## 15. Governança, decisões e documentação

| Item | Valor (fato) | Proposta |
| --- | --- | --- |
| ADRs vigentes | 0002 Sigstore (PROPOSED, decisão externa), 0003 workflows federados, 0004 V1 Go 1.26, **0005 stable/lifecycle 7 d (Aceito)**, 0008 modelo LAB golden path, **0010 membership 9 units (Proposto, D1 aprovado)**, **0011 contrato de lifecycle (Proposto, D1+D2 aprovados, `IMPLEMENTATION_AUTHORIZED: NO`, paralelismo OPEN)** | **P** como **requisitos** da V2; a V2 precisa de um ADR próprio dizendo isso (T6) |
| Convenção ADR | `docs/adr/NNNN-titulo.md`, título `# ADR-NNNN — …`, linha na tabela do README, Consequências obrigatórias; `health.json.exceptions` referencia ADR por caminho | **P** (reaproveitar) |
| RFC-013 | descrição da plataforma (60 KB) | referência |
| Docs | 151 arquivos em `docs/`; canônicos: `repository-architecture.md`, `dev-hom-promotion.md` (inclui registro do incidente de 2026-10-01), `dev-hom-hosted-acceptance.md` (G07, não executado), `consumer-verification-contract.md`, `image-composition.md`, `catalog-support.md`, `ecr-retention.md`, `corporate-production-readiness.md`, `policies/README.md`, `policies/pipeline/README.md` | `docs/user` e `docs/engineering` da V2 começam destes |
| Site Docusaurus | `docs/alric-users-doc-containers`; `as-is.md` (auditoria em curso, commit `8f21ca4`) | fora do núcleo |
| Idioma | docs em português; código, docstrings e mensagens de erro em inglês | **P** |
| Dívidas conhecidas **(verificar)** | `main` do executor compartilhado sem proteção; 144 alertas Dependabot npm no site; guia (PR #147) com IDs internos e conta ECR errada; `CONTRIBUTING.md` diz Python 3.9+ mas PyArrow 26 quebrou 3.9 e o CI usa 3.12 | não herdar silenciosamente |

## 16. Cenários de falha codificados (a transportar, não a copiar)

**Testes de lifecycle (50 cenários, fato).** Seleção: A elegível enquanto B ainda em soak; soak começa na aprovação DEV e não encurta; consumers incompletos nunca autorizam; par parcial, origem errada e identidade ambígua rejeitados; hold de recovery e watermark monotônico; já promovido = skip idempotente; policy nunca recorta manifesto. Escrita: segunda tag falha → todos em hold, sem recibo PASS; holds duráveis antes da primeira escrita; read-back final falho nunca marca promovido; falha de trust/scan/cópia não move nenhuma tag; `stable` alterado fora da Factory bloqueia antes de holds; read-back ambíguo persistente mantém holds; interrupção após um membro deixa holds e sem PASS; falha de metadados após as tags re-segura o par; `AccessDenied` nunca é tratado como "sem stable"; interrupção entre manifesto e escritas completa exatamente uma vez. Recovery: exige promoção HOM anterior bem-sucedida, recibo amarrado ao conteúdo, motivo operacional, re-scan/trust válidos; mantém pausa pós-recovery; `--resume` só por dispatch manual. Granularidade (`test_release_granularity.py`): unit em hold bloqueia unit não relacionada do mesmo manifesto; watermark mais novo em uma unit bloqueia o manifesto inteiro; escopo de uma unit nunca divide manifesto multi-unit. **`test_every_scenario_cited_by_the_hosted_runbook_exists`** amarra testes ao runbook G07.

**Matriz offline do ADR-0011 (anexo A.2, 20 cenários):** identidade composta e não-colisão de `op_id`; membership 9; equivalência v1; sidecar v2 inválido bloqueia; falhas em cada ponto da sequência hold → ECR → read-back → recibo → derivados; retry interno idempotente × rerun = nova operação; concorrência na mesma unit (serialização global na transição); watermark; gate global × local; preservação cosign/SLSA/SPDX; recovery v1 e v2; autoridade do agregado; cutover de lock; expiração de lease com escritor obsoleto (S3 e ECR em voo); dois terminais contraditórios sob o mesmo `op_id`.

**Procedimento G01 (recuperação DEV de 2026-10-15):** preflight somente leitura com 20 checagens, condições C1–C5, replay da seleção com trava de 0 chamadas externas; constatação de que **a exclusividade de escritores não é garantida tecnicamente** (há escritores fora do lock, inclusive role administrativa). Este achado é requisito para o desenho de cutover da V2.

**Modelo de referência S3 (`tests/unit/pipeline/release/s3_reference_model.py`):** 412/409/404/403, delete markers, versionamento `null`, metadados, paginação, 8 escritores concorrentes. Proposta: transplantar para `tests/contracts` da V2 na V2-00.

## 17. Tamanho da V1 (para dimensionar a V2)

| Domínio | Código (linhas) | Testes unitários (linhas) |
| --- | --- | --- |
| analytics | 4.901 (17 módulos) | 7.091 |
| release | 3.365 (18) | 4.222 |
| operations | 2.180 (6) | 1.677 |
| governance | 1.712 (9) | 3.471 |
| runtime | 993 (5) | 1.243 |
| consumer_apps | 844 (4) | 810 |
| catalog | 411 (3) | 844 |
| artifacts | 333 (5) | 309 |
| **Total** | **14.739** | **19.667** + 1.420 integração + 2.101 infra |
| Workflows | 2.635 linhas YAML (19 arquivos) | |
| Terraform | `infra/{ecr,iam,lifecycle,s3}` + testes `.tftest.hcl` | |

---

## Armadilhas de compatibilidade (transversais)

| # | Armadilha | Evidência | O que a V2 precisa decidir |
| --- | --- | --- | --- |
| **T1** | **Identidade do produtor.** Manifestos gravam `repository`; `validate()` exige igualdade com a config; trusts e assinaturas amarram o `repository_id` 1360616627 | `release_manifest.validate`, `config.json`, `signing-identities.json` | V2 trata produtor como **lista de identidades aceitas** (V1 histórica + V2), nos moldes de `previous_names`; nunca reassinar artifacts da V1 |
| **T2** | **Dois escritores.** `stable` em 32 repositórios ECR e `state/<fw>.json` em dois buckets são alvos mutáveis únicos; três crons da V1 escrevem neles | §10 | Regra de escritor único: desligar os crons da V1 **antes** da primeira escrita da V2; antes disso, **modo sombra** (V2 lê, decide, compara com os recibos da V1, não escreve) |
| **T3** | **IDs de run por repositório.** `release_id` e `high_watermark` usam `GITHUB_RUN_ID` do repositório V2 | `ordering()` | IDs de run do GitHub são uma sequência global, não por repositório; ainda assim a V2 deve **verificar** essa premissa antes de comparar watermarks de produtores diferentes |
| **T4** | **Controles em Settings.** Revisor humano no Environment HOM; required checks por nome | `docs/README.md` (leitura 2026-10-17) | "Automação normal" é decisão do owner em Settings, não do código |
| **T5** | **Caminhos públicos do executor.** `frameworks/`, `distroless/`, `melange/`, `tests/runtime/`, `.github/scripts/*.py` são lidos pelo executor pinado | §6–§7 | Mover para `images/` exige adaptadores no repo V2 **ou** release novo do executor (outro repositório, SHA pinado) |
| **T6** | **Gate dos ADRs.** 0010 e 0011 estão Proposto com implementação não autorizada, no repositório V1 | `docs/adr/0011…` | ADR-0001 da V2: adota 0010/0011 como requisitos, autoriza implementação **no escopo V2**, V1 inalterada |
| **T7** | **Acoplamento policy ↔ workflows.** Crons e retenções precisam bater 1:1 com `health.json` | §5, §9 | Reproduzir o lint ou substituir por desenho declarado |
| **T8** | **Identidade de execução.** Nenhuma role AWS confia no repo V2 | §11 | Leitura em modo sombra via perfil nomeado local **ou** nova trust (ação IAM externa) |
| **T9** | **Piso de Python.** CI 3.12; `CONTRIBUTING` 3.9+ (quebrado) | §15 | V2 nasce em 3.12 |

---

## Lacunas de cobertura apontadas pelo levantamento de 2026-10-31

Este inventário foi escrito contra o `develop` da V1 em `8f21ca4` (ver cabeçalho). O
levantamento de 2026-10-31, que leu a V1 em `87e59b4` (PR #152, posterior a `8f21ca4`),
produziu três resumos e registrou entradas de lacunas, divergências documentais e
limites de observação ainda ausentes ou incompletos neste documento. São 47 entradas
de origem, com sobreposições; a contagem não representa 47 capacidades distintas nem
47 implementações novas. A contagem por resumo é:

| Resumo | Áreas | Lacunas de cobertura | SHA-256 do resumo |
| --- | --- | ---: | --- |
| Grupo A — build, catálogo/identidade/release units, SBOM/assinatura/proveniência | 1, 2, 3 | 17 | `01fad1b97fadc71e48de88893a5796431f6e4472252a15d6781861fa970279cf` |
| Grupo B — vulnerabilidades, lifecycle, operação | 4, 5, 9 | 16 | `3fc41fc56168b440f26a1893d2e9d467866a9da99f33d2ea7e22432b71d9440d` |
| Grupo C — infra, CI/CD, testes, consumidores, multiagente, SBOM analytics | 6, 7, 8, 10, 11 | 14 | `1ca08d2c901ee0a2246dd1403a26bf927049d30ef630863bf446e51b779d54de` |

### Origens e alcance desta incorporação

As sínteses abaixo incorporam o conteúdo das entradas usando a matriz congelada da
revisão da IN-12, parte 1: `inventory-review/gap-matrix.json`, SHA-256
`bf43dd6a7508493ca8aae6c425429d2fc49e2446bbcc1c7b5efbae136cf30656`, identificada no
[parecer #22/6649031810](https://github.com/alric-corp/alric-containers-image-base-v2/issues/22#issuecomment-6649031810)
e no [pedido corretivo #22/6677933714](https://github.com/alric-corp/alric-containers-image-base-v2/issues/22#issuecomment-6677933714).
Essa fonte é derivada dos JSON originais, com conteúdo, linha e hash de cada origem;
esta correção não refez o levantamento da V1. A base relatada é
`87e59b4f2b5a5a55fa3d23da1cfcd76ab516ee0f`. Os três JSON originais são:

| Prefixo de origem | JSON do levantamento | SHA-256 do JSON |
| --- | --- | --- |
| A | `v1-inventory-A-build-catalog-supplychain.json` | `6204f7df08ff6e5c7ba429646c515a9f1fb59b9ca38fcfcfe0e39437f9d49b75` |
| B | `v1-inventory-B-vulns-lifecycle-operation.json` | `39742ca8f46de154219785781c34e4de43d1d8ce84771d8e4c902beb04a7242b` |
| C | `v1-inventory-C-infra-cicd-tests-consumers-analytics.json` | `178cf3eebc5b1c52dc7d1657ab30321301c5ae272a6ec00d650806deb5945c58` |

`A-01:3641`, por exemplo, identifica a primeira entrada A e a linha 3641 do JSON A
pinado acima; não é linha da árvore V2. Origens na mesma linha abaixo são agrupamentos
de observações relacionadas, sem presumir equivalência de todo o seu alcance. Todas
as 17 A, 16 B e 14 C têm destino explícito. As tabelas anteriores permanecem como
retrato da base do cabeçalho; as diferenças posteriores estão registradas neste delta.

### Sínteses rastreáveis e tratamento ainda pendente

Cada fato nesta tabela é **relatado pelo levantamento na base da V1**, não uma
verificação do ambiente vivo nem um requisito novo da V2. A incorporação documental
não decide adoção: o tratamento indicado continua pendente, sem nova classificação
P/C/A/D, prioridade ou atribuição de implementação.

| Origens e linhas nos JSON | Fato relatado e limitação | Tratamento na V2 |
| --- | --- | --- |
| A-01:3641; C-01:1715 | O único commit entre `8f21ca4` e `87e59b4` (PR #152) removeu o portal `docs/alric-users-doc-containers` (107 arquivos) e apontou para repositório privado; workflows, scripts, policies e imagens não mudaram. O §15 e os números do portal são anteriores a essa remoção; C conta 45 arquivos em `docs/` nessa base. | Pendente: tratamento do portal externo; os números antigos ficam datados, sem inferir alertas atuais do portal removido. |
| A-02:3645 | `certificados.sh` usa lockfile SHA-256, metadata e validação de formato/validade; `prepare_anchors.py` separa uma CA por arquivo e perfis public/corporate/test. O manifesto tem perfil public e zero âncoras; `certificados.sha256` pina fixture MOCK, não um bundle corporativo real. | Pendente: classificação da cadeia de CAs e de seus insumos; a fixture não comprova certificados reais. |
| A-03:3649; C-07:1721 | Há pins Apko/Melange por digest, Skopeo v1.22.3-immutable por digest, cosign-installer v4.1.2, setup-oras v2.0.2, attest-build-provenance v4, QEMU/binfmt e actionlint. C relata 22 pins distintos e seus consumidores, além do pin do executor; A inclui `pin_inventory`, Renovate e Dependabot. | Pendente: classificar pins e governança de atualização; esta síntese não os atualiza nem certifica. |
| A-04:3653 | `build_image.py` faz `apko lock` e `build --lockfile`, usa data do commit, `--vcs=false`, annotations de versão/licença e `build-inputs.json` com hashes de lock/configuração; permite replay por `LOCKFILE`. O lock não garante retenção dos APKs no Wolfi. | Pendente: tratamento de lock/replay e da disponibilidade dos insumos. |
| A-05:3657 | A composição assume uid/gid 10000 (appuser/spring), `/app`, `SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`, tzdata, runtime sem wolfi-base/shell, BusyBox só em `-dev`, origin budget 10 (11 camadas) e amd64+arm64 declaradas uma vez. | Pendente: classificação desse contrato de runtime; nenhuma composição é alterada aqui. |
| A-06:3661 | `release_trust.verify_image`, chamado em approve-dev, complete_dev, promote-hom e recover-hom, verifica três SPDX (índice e plataformas) com `cosign verify-attestation`, workflow SHA e comparação do predicate digest ao manifesto. O ADR-0002:207–209 ainda diz não haver gate SBOM. | Pendente: tratamento do gate e da divergência documental; a menção não comprova execução hospedada. |
| A-07:3665; B-05:1239; C-03:1717 | `promote-hom.json` tem `enabled: true` (PR #149, 2026-10-17), enquanto README, `dev-hom-promotion`, `dev-hom-hosted-acceptance`, `ecr-retention` e o README das policies ainda dizem false em trechos citados pelas fontes. Só `docs/README.md` tem o teste de alinhamento com a policy. | Pendente: tratamento da divergência nas fontes; a policy histórica não autoriza promoção V2. |
| A-08:3669 | `wolfi-signing-key.md:41–63` reconfirma Apko v1.4.6 em execução; `image-composition.md:34` ainda cita v1.2.43. | Pendente: conciliação documental de versões; a captura não é verificação da ferramenta atual. |
| A-09:3673 | `config_errors` restringe repositórios ao canal Wolfi e recusa repositórios alternativos, baseimage e includes externos a `distroless/`; `insecure_fallback_errors` procura flags de bypass e keyring remoto. `lock_observation` distingue PINNED_ONLY/UNEXPECTED, mas não alimenta gate; o health compara a chave remota como same/divergent/unavailable. | Pendente: tratamento de cada controle e de seus limites; observação de lock não equivale a gate. |
| A-10:3677 | `trust_plan` colapsa pares compilados no runtime e mantém Node/Python independentes (11 fixtures para 16 imagens). `certificate_contract.py` constrói temporários com a mesma receita e CA efêmera nas duas arquiteturas; o publicador exige `TRUST_RESULT=success`. | Pendente: classificação do gate de trust; fixtures não certificam o ambiente real. |
| A-11:3681; B-01:1235 | O scan usa Trivy `--ignore-unfixed`, severidades CRITICAL a LOW, `--scanners vuln,secret` e `--exit-code 1`, com classificação de saídas e falha fechada por arquitetura. `report_unfixed_cves.py` é informativo e não bloqueia; são caminhos distintos. | Pendente: decisão própria de política da V2; nenhuma opção sobre CVEs é escolhida aqui. |
| A-12:3685 | `tool_versions.py` grava versões efetivas de aws/gh/cosign/python3 e digest do Skopeo em `tool-versions.json` no artifact `publication-*`. | Pendente: tratamento dessa evidência por etapa; pin e versão observada não são a mesma prova. |
| A-13:3689 | `find_promotion_candidate`, `promotion_batch`, `verify_stable` e `verify_promotion_pairs` formam engine legado por repositório ECR, testado mas não invocado por workflow (ADR-0011 F1/F2); há `MINIMUM_SOAK_HOURS=6` duplicado em código. | Pendente: tratamento do engine e da quarentena; teste não prova uso no workflow. |
| A-14:3693 | `configuration.verify_execution_identity` compara seis contextos nativos com repository/subject_prefix/branch e recusa pull_request. As trusts desejadas vinculam IDs do owner/repositório e branch develop ou Environment. | Pendente: classificação dos vínculos de identidade; configuração desejada não é trust real conferida. |
| A-15:3697 | `corporate-file-manifest.md` distingue Copy/Do not copy, mas omite ADR-0008/0010/0011 e catalog-certification, app-certification e dev-stable na base lida. | Pendente: tratamento do manifesto de porte; nenhuma allowlist corporativa é atualizada aqui. |
| A-16:3701; B-10:1244 | DEV tem lifecycle por idade; HOM não tem expiração por idade. As fontes relatam expiração de referrers com o subject (A detalha até 24 h depois) e ausência de rollback DEV. | Pendente: tratamento de retenção/soak/recovery; não se adota retenção nem rollback por esta nota. |
| A-17:3705; C-11:1725 | `.github/scripts/README.md` cita executor `0459275b`, mas os callers usam `fd44ef5`; TODO do fluxo e `workflow-identity-portability.md:50` ainda citam setup-trivy `eea2d2f`. C também aponta README com “17 combinações” e docs/CONTRIBUTING com PyArrow 21.0.0 versus pin 26.0.0. O §7 já registrava parte do drift, e T9 só o piso Python. | Pendente: conciliação das referências adicionais; não se trata cada menção como capacidade nova. |
| B-02:1236 | `lifecycle.py` importa apenas o scan; não produz o relatório de CVEs sem correção em promoção/recovery hospedados DEV/HOM. A chamada está em `promotion_batch.py`, não invocado pelo workflow. | Pendente: tratamento da lacuna de visibilidade hospedada, separado da existência do relatório informativo. |
| B-03:1237 | O pin do Trivy está no composite setup-trivy do executor `fd44ef5`. O README:565 atribui `TRIVY_VERSION` ao Renovate, mas a fonte não encontrou esse pin fora de testes nem pin da base de vulnerabilidades. | Pendente: tratamento de pin, atualização e drift documental; não se infere pin de DB. |
| B-04:1238 | Não foram encontrados exceção por CVE, VEX ou `.trivyignore`; `exceptions` é por framework e quarentena é por digest. | Pendente: classificação da ausência e dos mecanismos existentes; nenhuma exceção nova é aprovada. |
| B-06:1240 | JSON de `docs/evidence/dev-hom-bootstrap/`, datados de 2026-09-30, registram branch main, promoção HOM false e role DEV legada, divergindo da base posterior. | Pendente: indexar a evidência como histórica ao usá-la; não a converter em estado atual do ambiente. |
| B-07:1241 | `execution_scope.review_by=2026-09-30` causa `execution_scope_review` no health; o ADR-0008 não renova o prazo. `queue_delay_p90_seconds` e `update_pr_stale_days` estão declaradas, mas sem uso. | Pendente: tratamento da falha e das métricas; a causa relatada é de código/configuração naquela base. |
| B-08:1242 | `alert_delivery.py` implementa adapter github-issues, estados de lifecycle, regras de ACK e 15 testes; `alerting.json` mantém `adapters.github-issues.enabled=false`. | Pendente: classificação da entrega de alertas; implementação e testes não significam adapter habilitado. |
| B-09:1243 | Dependabot atualiza pip/actions semanalmente, com grupo reusable; Renovate é POC self-hosted, só por dispatch e limitada a Skopeo. Não há gerenciador de pacotes Wolfi nessa automação. | Pendente: tratamento da automação de atualização; sobrepõe a governança de pins de A-03. |
| B-11:1245 | O canal Wolfi não oferece, no desenho lido, mirror, retenção de APKs ou tratamento de retirada; `MIRROR-ARTIFACTORY.md` é proposta e distingue mirror de version pinning. | Pendente: estratégia de disponibilidade; complementa o limite de replay de A-04 sem escolher mirror. |
| B-12:1246; C-10:1724 | `catalog-support.json` distingue patch upstream de pacote publicado no Wolfi: Go 1.25 está UPSTREAM_EOL, com decisão pendente, e Node 22 um patch atrás. C registra avisos de migração de 2026-09-09/10 como comunicação a consumidores. | Pendente: tratamento do suporte/depreciação e da comunicação; não decidir Go 1.25 por esta síntese. |
| B-13:1247 | Os 50 cenários de lifecycle são 23+21+6 nos três módulos citados; os 20 do anexo A.2 do ADR-0011 não têm testes. A fonte conta 90 testes auxiliares, 23 do leitor health e 298 em `tests/unit/pipeline/release`. | Pendente: tratamento da cobertura; contagens de subconjuntos não são somadas como testes únicos. |
| B-14:1248 | `m11-m04-operational-health.md:193–194` e ADR-0005:70 ainda citam `STABLE_PROMOTION_AUTHORIZED`, aposentada em favor de `promote-hom.json.enabled`. | Pendente: conciliação do controle descrito; nenhuma chave operacional é alterada. |
| B-15:1249 | O levantamento relata registros do owner de 2026-10-02 sobre baseline FULL permanente de 16 imagens, PAT para leitura de pins entre repositórios e run do Actions como canal de alerta, em divergência com `execution_scope` LAB. | Pendente: conciliação dos registros históricos; não transportar essas decisões da V1 para a V2 por inferência. |
| B-16:1250 | A proxy `stable_age` do health observa o batch HOM e o fluxo legado, não os jobs approve/promote de `dev-stable.yml`. | Pendente: tratamento da métrica; ela não comprova idade do stable DEV por esse caminho. |
| C-02:1716 | O §10 cita revisor HOM exigido em leitura de Settings de 2026-10-17; o perfil LAB em `develop-protection.json`, com leitura de 2026-10-13, registra required_reviewers false e MATCH. São retratos datados divergentes, não revalidados pelo levantamento. | Pendente: conciliar a evidência específica antes de afirmar o controle vigente; não escolher nem alterar Settings. |
| C-04:1718 | A fonte registra bootstrap fechado em falha de `backend.py`, modos verify_state/verify_plan, provas de read-back, guardas de buckets aposentados e 145 testes de infra só nos workflows de infra. Registra TF 1.15.8, módulo ECR 3.2.0, provider lockfile 6.64.0 e backend us-east-2 com recusa de criação em us-east-1. | Pendente: classificação dos gates e do seu alcance; não se afirma cobertura pelo CI geral. |
| C-05:1719 | `infra/lifecycle/main.tf` define roles DEV/HOM, buckets de release e ECR HOM sem lifecycle por idade; `configure_github.py`, `verify_bootstrap.py` e as evidências dev-hom-bootstrap compõem o bootstrap além da bucket policy já citada no §2. | Pendente: tratamento do bootstrap e da evidência histórica de B-06; nenhuma infraestrutura é operada aqui. |
| C-06:1720 | Há lint de hardening de workflows (inclusive limites de permissões aninhadas), `pin_inventory` lint/check/trust, `workflow_dependencies`, `repository_protection` lint/verify MATCH/DRIFT e perfis fechados em falha de `pr_execution_scope`, com gate sempre reportado. | Pendente: classificar as verificações e sua cobertura; mencionar ferramenta não comprova todas as suas asserções. |
| C-08:1722 | A fonte descreve discovery unittest com `-t .`, conjuntos de 88/8/10 módulos e 1224/64/145 funções de teste, infra fora do gate CI, distinção hosted/offline e ausência de pytest/ferramenta de mutação. São medidas dos conjuntos da fonte, diferentes dos totais de linhas do §17. | Pendente: tratamento da estrutura/cobertura e explicitação do método ao reutilizar contagens. |
| C-09:1723 | `examples/audited-consumer` tem níveis simplified/full-policy, lock, códigos de diagnóstico e 22 testes de integração. `verify-image.sh` tem códigos de saída e contrato `report-dir`; `consumer_apps` tem schema de inventário, regex de immutable_tag, 18 execuções e session policy só de leitura. | Pendente: classificação dos contratos do consumidor; execuções e testes são universos distintos. |
| C-12:1726 | Critérios de CONTRIBUTING, seções do template de PR, convenção de ADR e protocolo histórico TODO de um milestone por sessão não estavam cobertos no inventário. | Pendente: tratamento das convenções aplicáveis à V2; protocolo histórico não se torna regra vigente. |
| C-13:1727 | Analytics verifica identidade nativa com `--authorized-event`, usa sparse checkout com isolamento de fixtures, session policies construídas em código (até 2048 caracteres), protocolo de rodada/journal/resume e orçamento de 18 statements. O §13 não detalhava esses controles. | Pendente: classificação dos controles e limites de analytics; nenhuma permissão é criada. |
| C-14:1728 | Diferenças de contagem incluem analytics 4901 com `__init__`/4900 sem ele, linhas de testes 7091 versus 6903 dos módulos + 187 de suporte = 7090, release 3365/3368 e catálogo 411/305. A fonte as qualifica como diferença de método, não defeito. | Pendente: explicitar base e método ao reutilizar medidas; não corrigir número por comparação de universos distintos. |

Estas sínteses registram o conteúdo associado a F1; os tratamentos da V2 acima
continuam pendentes. As colunas **Proposta** e **Decisão** das tabelas
anteriores não mudam, e nenhuma implementação da V1 é adotada por esta síntese.
