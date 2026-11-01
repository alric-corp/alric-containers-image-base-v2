# Proposta KI-41 — retenção e custo da V2 por ambiente e classe de evidência (M4-10)

| Informação | Valor |
| --- | --- |
| Data | 2026-11-01 |
| Estado | **PROPOSTA para revisão.** Não aplica configuração, não escolhe prazos nem custos, não apaga registros e não habilita lifecycle, Object Lock ou KMS. Nenhuma decisão do owner é presumida |
| Task | KI-41, Issue #56; cobre a M4-10 inteira do roadmap |
| Base | `8ed37a731d9bf4257699c621891573ee7b99d45c`, a integração da IN-11 etapa 3: PASS do Codex, aceite técnico do owner às 21:19Z de 2026-11-01 e `develop` local desde 21:21Z. O `origin/develop` continua em `c9111d9`, que ainda não tem o roadmap reescrito, a CL-10, a CL-11 e a CL-13; a base os traz pela linha AWS (`721b892`) |
| Autoria | Claude Code, designado implementador desta rodada pelo owner em 2026-11-01. Às 21:11Z o Issue #56 não tinha IMPLEMENTATION_REQUEST; a base e a branch foram escolhidas pelo implementador e aguardam confirmação do Conductor |
| Revisão | Codex, REVIEW_RESULT no SHA exato; aceite e decisões são do owner |
| Escopo de arquivos | só este documento, novo. Nenhum contrato, política, Terraform ou código muda |

## 0. Como ler

### 0.1 Quatro tipos de afirmação

As afirmações se dividem em quatro tipos, marcados nas tabelas e nas fichas:

- **[REQ]** requisito existente. Está num contrato, no roadmap, numa decisão registrada ou no código da base, e vem com citação.
- **[PROP]** proposta deste documento. Não está decidida.
- **[PREM]** premissa. É uma hipótese que alguém ainda precisa confirmar; a seção 11 diz quem.
- **[ND]** dado não disponível. Esta entrega não tem a fonte; a seção 12 diz quem a fornece.

**Valores.** Nenhum prazo, contagem ou preço novo aparece aqui. Um valor que depende do owner é escrito como `⟨RD-05⟩`, por exemplo, e aponta para a decisão da seção 9. Números presentes vêm de fonte citada: contratos, código, Git da V1, executor compartilhado, leitura do GitHub ou modelo local da AWS CLI.

### 0.2 Citações

Uma citação tem a forma `{ALIAS:linhas}`. O alias aponta para um objeto Git fixo, então o conteúdo citado não muda. As evidências fora do Git ficam no pacote da entrega (seção 13) e são citadas por nome de arquivo.

| Alias | Objeto |
| --- | --- |
| `RM` | `V2@8ed37a7:docs/engineering/roadmap-v2.md` |
| `CL-07` | `V2@8ed37a7:docs/engineering/contrato-adapters-s3-cl-07.md` |
| `CL-09` | `V2@8ed37a7:docs/engineering/contrato-composicao-cli-cl-09.md` |
| `CL-10` | `V2@8ed37a7:docs/engineering/contrato-ambiente-aws-cl-10.md` |
| `CL-11` | `V2@8ed37a7:docs/engineering/contrato-transporte-s3-cl-11.md` |
| `CL-13` | `V2@8ed37a7:docs/engineering/contrato-registry-ecr-cl-13.md` |
| `G2` | `V2@8ed37a7:docs/engineering/contrato-evidencias-g2.md` |
| `KI-03` | `V2@8ed37a7:docs/engineering/modelo-referencia-s3-premissas.md` |
| `D4` | `V2@8ed37a7:docs/engineering/decisao-d4-build-por-unidade.md` |
| `AC` | `V2@8ed37a7:docs/engineering/acordo-de-trabalho.md` |
| `RULES` | `V2@8ed37a7:src/distroless_factory/lifecycle/rules.py` |
| `UC` | `V2@8ed37a7:src/distroless_factory/lifecycle/usecases.py` |
| `MODEL` | `V2@8ed37a7:src/distroless_factory/lifecycle/model.py` |
| `S3R` | `V2@8ed37a7:src/distroless_factory/adapters/s3_receipts.py` |
| `TF-VAR` | `V2@f7e4975:infra/modules/s3-bucket/variables.tf` (Terraform da CO-06, branch `v2-07/kiro-co06-verify-plan-fix`, ainda não integrado) |
| `TF-MAIN` | `V2@f7e4975:infra/modules/s3-bucket/main.tf` |
| `TF-S3` | `V2@f7e4975:infra/dev/tests/s3.tftest.hcl` |
| `TF-BOOT` | `V2@f7e4975:infra/bootstrap/tests/bootstrap.tftest.hcl` |
| `V1-ECR` | `V1@87e59b4:docs/ecr-retention.md` |
| `V1-HEALTH` | `V1@87e59b4:policies/operations/health.json` |
| `V1-OPS` | `V1@87e59b4:docs/m11-m04-operational-health.md` |
| `EX-VAL` | `EXEC@fd44ef5:.github/workflows/validate-apko-images.yml` (executor compartilhado, o pin citado pela D4) |
| `EX-RT` | `EXEC@fd44ef5:.github/workflows/test-runtime-images.yml` |

## 1. Escopo

**Classes analisadas** [REQ, Issue #56 §4]:

- **C1:** recibos e evidências create-once;
- **C2:** versões correntes e não correntes de estado, no bucket de registros e no bucket de estado do Terraform;
- **C3:** candidatos no ECR;
- **C4:** sujeitos e referrers no ECR;
- **C5:** artifacts do GitHub Actions.

**Ambientes.**

- DEV: conta 712107929769, us-east-1.
- HOM: conta 248908662184, sa-east-1, ainda sem contrato de recursos {RM:109}.
- O ambiente corporativo fica fora. Na V1 ele "não [foi] homologado", e as janelas dependiam dos owners de Cloud, Produto e Auditoria {V1-ECR:70}.

**Fora de escopo** [REQ, Issue #56 §5]:

- escolher prazos ou custos;
- apagar registros;
- habilitar lifecycle, Object Lock ou KMS agora;
- prometer recovery com alvo já expirado.

**APKs** ficam na DEC-24 e na KI-17. A seção 6.4 só registra onde as duas decisões se tocam.

## 2. Estado de partida

**Nada foi aplicado.** A fundação DEV não foi aplicada até a data da base: o roadmap registra "fundação não aplicada" {RM:42}. Esta entrega não consultou a AWS. As linhas abaixo descrevem o que os contratos exigem, não um read-back.

| Ambiente | Recurso | Versionamento | Lifecycle | Proteções | Fonte |
| --- | --- | --- | --- | --- | --- |
| DEV | bucket de estado `712107929769-distroless-v2-tfstate` | `Enabled` | nenhuma | `DenyVersioningChange`, `DenyLifecycleConfiguration`; sem Deny de escrita ou exclusão, porque o Terraform regrava o estado e apaga o `.tflock` | {CL-10:103-107}, {CL-10:261-287} |
| DEV | bucket de registros `712107929769-distroless-v2-records-dev` | `Enabled` | nenhuma (D-A5) | Deny de escrita sem `If-None-Match` em recibos e evidências; Deny de exclusão em `v2/*`; `DenyVersioningChange`; `DenyLifecycleConfiguration` | {CL-10:124-135}, {CL-10:328-337} |
| DEV | dois buckets de conformidade | um `Enabled`, um nunca versionado | `DISPOSABLE_1_DAY` | exclusões permitidas aos testes | {CL-10:126-140}, {CL-10:400} |
| DEV | 16 repositórios `image-base-<artefato>` | — | proposta P-3: protege `stable` e mantém as builds mais recentes por contagem, sem regra `untagged` ou `any` | `IMMUTABLE_WITH_EXCLUSION` só para `stable`; `AES256`; `prevent_destroy` | {CL-10:1549-1596}, {CL-10:1663} |
| DEV | repositório `distroless-v2-conformance` | — | tudo expira um dia depois do push | idem | {CL-10:1598-1623} |
| DEV | GitHub Actions | — | retenção do repositório: 90 dias, máximo 90; organização: 90, máximo 400; zero artifacts; zero caches; nenhum workflow da V2 publicado (só o dinâmico do Dependabot) | — | `github/actions-retention-repo.json`, `github/actions-retention-org.json`, `github/actions-artifacts.json`, `github/actions-cache-usage.json`, `github/actions-workflows.json` |
| HOM | nenhum recurso contratado | — | — | — | {RM:109}, {CL-10:1635} |

## 3. Requisitos existentes que limitam qualquer política

Estes requisitos já valem. Uma proposta que contrarie algum deles precisa de emenda do contrato correspondente, e a emenda é decisão do owner.

| ID | Requisito [REQ] | Fonte |
| --- | --- | --- |
| RQ-01 | **Nenhuma expiração sob `v2/` em DEV (D-A5).** A política do bucket de registros recusa `PutLifecycleConfiguration` e qualquer exclusão de objeto ou versão em `v2/*`. "Retenção dos registros (`v2/`) e das versões de estado: nenhuma expiração (D-A5)", com destino M4-10 | {CL-10:333-335}, {CL-10:1643} |
| RQ-02 | **Leitura de recibos e evidências.** Por chave, exatamente uma versão, de `versionId` diferente de `"null"`, e nenhum marcador de exclusão. Mais de uma versão, um marcador ou uma versão `null` é `RecordIntegrityError`. Versão enumerada que some na leitura também é `RecordIntegrityError`. Ausência só depois de uma enumeração completa vazia | {G2:618-620} |
| RQ-03 | **D8h, ainda pendente**, pede: política que recusa escrita sem `If-None-Match` e exclusões sob `v2/*`; versionamento nunca suspenso; "Object Lock e retenção"; "ciclo de vida sem expiração de versões"; registro das exclusões permanentes | {G2:719} |
| RQ-04 | **Estado mutável.** O estado é mutável, e o último escritor vence. "A procedência fica no histórico de versões da chave e nos recibos". O `GetObject` da versão corrente dá 404 tanto para a chave nunca gravada quanto para a corrente que é marcador, e o adapter devolve `None`. Um estado ausente leva o lifecycle a recusar a adoção de um `stable` sem estado | {CL-07:18}, {CL-07:79}, {CL-07:114} |
| RQ-05 | **Trilha de auditoria (M3-12).** "O histórico de versões do S3 é a evidência das escritas". O `Event history` do CloudTrail cobre eventos de gerenciamento, não os eventos de dados do S3. Eventos de dados só por decisão (P-6) | {RM:108}, {CL-10:1637}, {CL-10:1666} |
| RQ-06 | **Os recibos são entrada das regras.** Um recibo `FAILED` da mesma release, unidade e ambiente veta nova execução da unidade. Um recibo do mesmo `op_id` também a impede. O alvo de recovery exige um recibo `PROMOTED` da release | {RULES:293-310}, {RULES:479-484} |
| RQ-07 | **Cada plano lê o histórico inteiro.** O plano lê o histórico completo de recibos de cada unidade da release. O `history` enumera o prefixo da unidade e faz um `GetObject` por versão. A admissão lê recibos de todos os ambientes | {UC:251-268}, {S3R:290-293}, {UC:405} |
| RQ-08 | **Contagem de recibos e evidências por operação.** Há um recibo terminal por (ambiente, unidade, `op_id`) e no máximo uma evidência por `EvidenceKind` (`STARTED`, `COMPLETED`, `FAILED`) sob `v2/<ENV>/evidence/<unit>/<op_id>/`. Registros e estados têm menos de 1 KB (vetores de 284 a 537 bytes) | {G2:577-584}, {MODEL:356-361}, {CL-11:293} |
| RQ-09 | **ECR, proposta P-3 da CL-10.** Pendente do owner. Protege `stable` e conta builds, nunca dias. É a lição L1 da V1: build tags expiraram com o pipeline parado. Não tem regra `untagged`, `any` ou `transition` | {CL-10:67}, {CL-10:1590-1596}, {RM:57} |
| RQ-10 | **Disponibilidade e arquivamento.** O candidato precisa continuar presente até `write_stable` e o read-back (P-RET). A contagem não garante isso se o candidato ficar atrás de muitas imagens mais novas. Nenhum arquivamento em `image-base-*` (P-ARC); um `stable` `ARCHIVED` é `RecordIntegrityError` | {CL-13:341}, {CL-13:343}, {CL-13:399} |
| RQ-11 | **Referrers e assinaturas.** Quando um índice expira, os artefatos que o referenciam expiram em até 24 horas. Não está verificado se uma regra `untagged` seleciona referrers de sujeito vivo. Tags de fallback `sha256-<digest>.sig`/`.att` nunca expiram pela regra de build. O modo de armazenamento de assinatura da V2 não está verificado e "é decidido antes de qualquer regra nova (CL-13, M4-10)" | {CL-10:1592-1593}, {CL-10:1812-1815} |
| RQ-12 | **Não é WORM.** Uma lifecycle do S3 não usa `DeleteObject` e ignora Deny de política. O root sempre pode alterar ou apagar a política do bucket: "Isto não é WORM". Object Lock fica adiado; "rever para HOM (M3-13)" | {CL-10:246-247}, {CL-10:644}, {CL-10:1639} |
| RQ-13 | **Criptografia.** SSE-S3 nos buckets e `AES256` no ECR. A criptografia de um repositório ECR não muda depois de criado; mudar exige substituir o repositório, o que `prevent_destroy` recusa. KMS fica adiado | {CL-10:1547}, {CL-10:1638}, {CL-10:1809} |
| RQ-14 | **Custos registrados.** Eventos de dados do S3: "cerca de US$ 0,10 por 100 mil eventos mais armazenamento" (P-6). Arquivamento no ECR: "custo mínimo de 90 dias" (O-3). São valores registrados nos contratos; esta entrega não os conferiu na fonte de preços | {CL-10:1666}, {CL-13:846} |
| RQ-15 | **Fronteiras de M4-10.** "Alarmes de orçamento e custo" ficam com a M4-10. A CL-10 §1.3 tira da IaC as configurações de nível de conta que lista; um alarme de orçamento não está na lista, e incluí-lo na IaC seria emenda. Persistência de relatórios (bucket, artifacts) é da M4-01 e da M4-03. O arquivo de token OIDC nunca vai para logs ou artifacts | {CL-10:1642}, {CL-10:39-47}, {CL-09:1035}, {CL-09:169} |
| RQ-16 | **Lição da V1 sobre artifacts.** Artifacts do Actions "não são backup e não prolongam a disponibilidade no ECR". A V1 declarava a retenção por prefixo numa política lida por um lint: 30 dias para evidências de produto, 1 para o plano binário, 5 para as evidências de infra | {V1-ECR:55}, {V1-HEALTH:49-64} |
| RQ-17 | **Executor compartilhado (D4, opção A, ainda proposta).** O executor sobe artifacts com retenção própria: `validated-oci-<framework>`, 3 dias; `sbom-*` (com `apko.lock.json`), `build-scans-*`, `runtime-*` e `melange-*`, 30 dias. Mudar o executor exige autorização do owner | {D4:12}, {EX-VAL:1610}, {EX-VAL:1568}, {EX-VAL:1599}, {EX-RT:111}, {EX-VAL:744}, {AC:153} |
| RQ-18 | **Mudanças de configuração.** Nenhuma alteração de retenção sem autorização específica do owner. Contratos `contrato-*.md` pertencem ao integrador | {AC:153}, {AC:38} |

## 4. Tabela de retenção por classe e ambiente

### 4.1 Resumo

| ID | Amb. | Classe | Objeto | Regra proposta, resumida | Decisão |
| --- | --- | --- | --- | --- | --- |
| RT-01 | DEV | C1 | recibos terminais | sem expiração; manter RQ-01 | RD-01 |
| RT-02 | DEV | C1 | evidências derivadas | sem expiração; manter RQ-01 | RD-01 |
| RT-03 | DEV | C2 | estado V2, versão corrente | nunca expira | RD-01 |
| RT-04 | DEV | C2 | estado V2, versões não correntes | reter todas até a KI-32 fixar a fonte de auditoria | RD-03 |
| RT-05 | DEV | C2 | estado Terraform `*.tfstate` | reter todas as versões | RD-04 |
| RT-06 | DEV | C2 | `*.tflock` e marcadores | opção de higiene por chave exata | RD-04 |
| RT-07 | DEV | C3 | candidatos com build tag | contagem da P-3, com critério de dimensionamento | RD-05 |
| RT-08 | DEV | C4 | `stable` corrente e anterior | regra 1 da P-3; anterior protegido só pela contagem | RD-05 |
| RT-09 | DEV | C4 | filhos de plataforma sem tag | nenhuma regra até prova hospedada | RD-11 |
| RT-10 | DEV | C4 | referrers e tags de fallback | nenhuma regra até a CL-14 decidir o modo de assinatura | RD-11 |
| RT-11 | DEV | C5 | artifacts e logs próprios da V2 | política declarada por prefixo, com lint | RD-09 |
| RT-12 | DEV | C5 | artifacts do executor compartilhado | aceitar a retenção do executor ou pedir mudança | RD-10 |
| RT-13 | DEV | — | recursos de conformidade | sem mudança | — |
| RT-14 | HOM | C1 | recibos e evidências | sem expiração; Object Lock decidido antes da criação | RD-02, RD-07 |
| RT-15 | HOM | C2 | estado V2 e Terraform HOM | corrente nunca expira; não correntes como em DEV | RD-03, RD-04 |
| RT-16 | HOM | C3 | índices copiados por digest | sem lifecycle até o recovery fixar a janela | RD-06 |
| RT-17 | HOM | C4 | sujeitos e referrers copiados | nenhuma regra `untagged`; referrers seguem o sujeito | RD-06, RD-11 |
| RT-18 | HOM | C5 | artifacts dos workflows HOM | mesma política declarada do RT-11 | RD-09 |

### 4.2 Fichas

Cada ficha tem os mesmos campos. Os campos de efeito seguem o critério 1 do Issue #56: recovery, auditoria e custo. Os termos de custo `CF-xx` estão na seção 5.

#### RT-01 — DEV, C1, recibos terminais `v2/DEV/receipts/<unit>/<op_id>.json`

- **Finalidade:** resultado autoritativo de cada unidade numa operação; veto de reexecução após `FAILED`; alvo de recovery; idempotência create-once (RQ-06).
- **Requisito existente:** RQ-01, RQ-02, RQ-03, RQ-06, RQ-07, RQ-08.
- **Regra proposta:** [PROP] declarar como política de DEV a ausência de expiração que a D-A5 já impõe; nenhuma regra de lifecycle no bucket de registros; manter `DenyRecordDeletion` e `DenyLifecycleConfiguration`.
- **Efeito em recovery:** preservado. Expirar um recibo `PROMOTED` tiraria o alvo do `recovery_target` (RQ-06). Expirar um `FAILED` levantaria o veto e reabriria a execução da mesma release.
- **Efeito em auditoria:** preservado. Um marcador criado por expiração quebraria a leitura com `RecordIntegrityError` (RQ-02). A remoção completa viraria ausência indistinguível de "nunca gravado" ({G2:97}).
- **Efeito em custo:** CF-01 no armazenamento, limitado por objeto, e CF-02 nas requisições por plano, que crescem com o histórico. Retenção não resolve CF-02 sem mudar a semântica (seção 5.4).
- **Decisão:** RD-01.
- **Teste e read-back:** offline, o TF-S1 já exige "nenhuma regra de lifecycle no bucket de registros" ({CL-10:1058}) e a política igual ao fixture; o Terraform da CO-06 já o implementa ({TF-S3:86-87}). Read-back R-01: lifecycle `NoSuchLifecycleConfiguration` e política canônica igual ({CL-10:1437-1438}).

#### RT-02 — DEV, C1, evidências derivadas `v2/DEV/evidence/<unit>/<op_id>/<KIND>.json`

- **Finalidade:** eventos de auditoria `STARTED`, `COMPLETED` e `FAILED`. Não decidem o resultado ({MODEL:356-361}), mas a reconciliação os lê ({UC:996}).
- **Requisito existente:** RQ-01, RQ-02, RQ-03, RQ-08.
- **Regra proposta:** [PROP] a mesma do RT-01.
- **Efeito em recovery:** preservado. A reconciliação compara recibo, histórico e evidência ({UC:961-962}, {UC:996}). Com a evidência expirada, a classificação muda: o marcador dá `RecordIntegrityError`, e a remoção completa parece evento ausente.
- **Efeito em auditoria:** preservado. A evidência é a trilha derivada de cada operação.
- **Efeito em custo:** CF-01, com no máximo três chaves por (unidade, `op_id`) (RQ-08).
- **Decisão:** RD-01.
- **Teste e read-back:** os mesmos do RT-01.

#### RT-03 — DEV, C2, estado V2, versão corrente `v2/DEV/state/<artifact>.json`

- **Finalidade:** estado autoritativo do artefato: release e digest correntes, hold e watermark.
- **Requisito existente:** RQ-01, RQ-04.
- **Regra proposta:** [PROP] a versão corrente nunca expira, em nenhum ambiente. A recomendação não depende de prazo.
- **Efeito em recovery:** preservado. Uma expiração da corrente criaria um marcador ({CL-10:1794}). O adapter leria `None`, e o lifecycle recusaria a adoção do `stable` (RQ-04). A unidade ficaria bloqueada, e o hold registrado se perderia.
- **Efeito em auditoria:** a procedência do estado está nas versões e nos recibos (RQ-04).
- **Efeito em custo:** CF-03, um objeto corrente por artefato e ambiente.
- **Decisão:** RD-01.
- **Teste e read-back:** os mesmos do RT-01. Se alguma regra for criada no bucket (RT-04, opção b), o teste exige que nenhuma regra tenha bloco `expiration` sobre `v2/`.

#### RT-04 — DEV, C2, estado V2, versões não correntes

- **Finalidade:**
  - procedência das escritas do estado (RQ-04);
  - evidência das escritas para a M3-12 (RQ-05);
  - restauração manual de um documento de estado anterior.
- **Requisito existente:** RQ-01, RQ-03, RQ-04, RQ-05, RQ-12.
- **Regra proposta:** [PROP] reter todas as versões não correntes em DEV até a KI-32 decidir qual fonte de auditoria das escritas basta. Alternativa para o owner: uma regra só no prefixo exato `v2/DEV/state/`, com `NoncurrentVersionExpiration` de `⟨RD-03⟩` dias e/ou `NewerNoncurrentVersions` de `⟨RD-03⟩`. O modelo da AWS CLI limita esse campo, como mostra `fontes/modelos-aws-locais.json`. A regra não teria bloco `expiration`.
- **Efeito em recovery:** com retenção total, qualquer versão anterior continua legível por `versionId`. Com a alternativa, um estado anterior à janela não pode ser restaurado do S3.
- **Efeito em auditoria:** com a alternativa, o histórico de versões deixa de provar escritas antigas. A M3-12 perde a fonte, salvo se eventos de dados (P-6) ou outra fonte da KI-32 a substituírem.
- **Efeito em custo:** CF-03; cresce uma versão a cada escrita de estado.
- **Decisão:** RD-03.
- **Teste e read-back:**
  - retenção total: TF-S1 e R-01 sem mudança;
  - alternativa: o TF-S1 passa a exigir uma única regra, filtro com prefixo exatamente `v2/DEV/state/`, só `noncurrent_version_expiration`;
  - o verificador de plano recusa qualquer prefixo que seja prefixo de `v2/DEV/receipts/` ou de `v2/DEV/evidence/`;
  - o read-back R-01 compara a lifecycle devolvida com essa regra.

#### RT-05 — DEV, C2, estado do Terraform `bootstrap/terraform.tfstate` e `dev/terraform.tfstate`

- **Finalidade:** estado da fundação. As versões não correntes são o caminho de restauração de um estado corrompido e o histórico dos applies.
- **Requisito existente:** versionamento `Enabled`, sem lifecycle, `DenyLifecycleConfiguration` ({CL-10:103-107}, {CL-10:261-287}). O Terraform grava o estado sem condição ({CL-10:286}, {CL-10:1795}). As chaves estão em {CL-10:829-848}.
- **Regra proposta:** [PROP] reter todas as versões de `*.tfstate` em DEV.
- **Efeito em recovery:** preservado. Toda versão anterior do estado continua restaurável.
- **Efeito em auditoria:** preservado. Cada apply que muda o estado deixa uma versão.
- **Efeito em custo:** CF-04. O tamanho do estado é dado não disponível (ND-03).
- **Decisão:** RD-04.
- **Teste e read-back:** TF-B1 já exige "nenhuma regra de lifecycle" ({CL-10:1056}), e o Terraform da CO-06 o implementa ({TF-BOOT:72}); R-01 lifecycle; R-04 confere uma versão corrente por chave ({CL-10:1445}).

#### RT-06 — DEV, C2, `*.tflock` e marcadores de exclusão no bucket de estado

- **Finalidade:** o lock do backend é transitório. Depois de liberado, não tem uso operacional.
- **Requisito existente:** o Terraform apaga o `.tflock` a cada operação ({CL-10:286}); o R-04 exige "nenhum `.tflock` corrente" ({CL-10:1445}).
- **Regra proposta:** [PROP] opção de higiene, sem recomendação de adoção imediata. Seria uma regra por chave exata do lock: `dev/terraform.tfstate.tflock` e `bootstrap/terraform.tfstate.tflock`. Ela teria `NoncurrentVersionExpiration` de `⟨RD-04⟩` dias e uma segunda regra com `ExpiredObjectDeleteMarker`. O filtro por prefixo não seleciona sufixo, então o prefixo `dev/terraform.tfstate` também casaria o lock: por isso a regra usa a chave inteira.
- **Efeito em recovery:** nenhum sobre o estado, se o filtro for a chave exata do lock.
- **Efeito em auditoria:** perde-se a trilha de quando cada lock existiu. Essa trilha não é exigida por nenhum contrato.
- **Efeito em custo:** CF-04, com versões e marcadores a cada operação (PR-01).
- **Decisão:** RD-04.
- **Teste e read-back:**
  - TF-B1 passa a exigir as regras exatas;
  - o verificador recusa um filtro que não termine em `.tflock`;
  - antes, a P-5 precisa retirar ou contornar o `DenyLifecycleConfiguration` do bucket de estado (EM-03).

#### RT-07 — DEV, C3, candidatos com build tag `DDMMAA-HHMM-r<run>-a<attempt>`

- **Finalidade:**
  - fonte da promoção, que precisa existir até `write_stable` e o read-back (RQ-10);
  - janela de soak;
  - margem de recovery em DEV.
- **Requisito existente:** RQ-09, RQ-10.
- **Regra proposta:** [PROP] esta entrega não escolhe a contagem. Ela propõe o critério de dimensionamento da seção 5.4 para confirmar ou trocar a contagem da P-3: a contagem deve cobrir as builds do mesmo repositório entre a criação do candidato e o fim do soak, mais a margem de recovery desejada. Nenhuma regra por idade, `untagged`, `any` ou `transition`.
- **Efeito em recovery:** em DEV, a janela de recovery para um `stable` anterior é a própria contagem ({CL-10:1595}). Em dias, ela depende da frequência de build (ND-04).
- **Efeito em auditoria:** de um candidato promovido, o digest continua no recibo `PROMOTED` depois da expiração dos bytes ({MODEL:369-370}); a auditoria do registro sobrevive, a verificação dos bytes não. De um candidato não promovido, o registro de release da CL-12 (M1-03) ainda não existe.
- **Efeito em custo:** CF-05, proporcional à contagem e ao tamanho das imagens (ND-05).
- **Decisão:** RD-05, que é a própria P-3 ({CL-10:1663}).
- **Teste e read-back:**
  - TF-E1 compara a lifecycle com o arquivo e recusa regra `untagged` ou `any` ({CL-10:1061});
  - R-02 compara a lifecycle de cada repositório ({CL-10:1441});
  - os estudos de lifecycle (preview) não estão concedidos ({CL-10:1623}) e exigiriam emenda.

#### RT-08 — DEV, C4, sujeito `stable` corrente e o `stable` anterior

- **Finalidade:** a imagem consumida; o alvo imediato de volta em DEV.
- **Requisito existente:** a regra 1 da P-3 protege a imagem com `stable` mesmo que ela também tenha build tag ({CL-10:1590}). O anterior fica protegido só pela contagem ({CL-10:1595}).
- **Regra proposta:** [PROP] manter a regra de proteção de `stable` tal como a P-3, sem tag nova de proteção. Uma tag adicional exigiria `PutImage` de tag nova e mudaria a CL-13 e a D4.
- **Efeito em recovery:** o corrente nunca expira. O anterior vale como no RT-07.
- **Efeito em auditoria:** como no RT-07.
- **Efeito em custo:** CF-05.
- **Decisão:** RD-05.
- **Teste e read-back:** os mesmos do RT-07.

#### RT-09 — DEV, C4, filhos de plataforma sem tag

- **Finalidade:** os manifestos amd64 e arm64 de um índice.
- **Requisito existente:** uma imagem referenciada por uma lista de manifestos não expira antes dela ({CL-10:1812}). Não há regra `untagged` (RQ-09).
- **Regra proposta:** [PROP] nenhuma regra `untagged` antes de um caso hospedado no repositório de conformidade. O caso deve mostrar, sem ambiguidade, quais itens sem tag a regra seleciona quando há referrers de sujeito vivo (RQ-11). A proposta de caso fica para a M3-09 ou o KI-10, por emenda da CL-13 (EM-06).
- **Efeito em recovery:** nenhum. Filhos órfãos não formam imagem utilizável ({V1-ECR:53}).
- **Efeito em auditoria:** nenhum.
- **Efeito em custo:** CF-06. Na V1, depois que o índice expirava, os filhos sem tag permaneciam, porque nenhuma regra os selecionava ({V1-ECR:53}). Na V2, sem regra `untagged`, o mesmo acúmulo é provável (PR-02).
- **Decisão:** RD-11.
- **Teste e read-back:** caso hospedado novo antes de qualquer regra; depois, o TF-E1 e o R-02 com a regra escolhida.

#### RT-10 — DEV, C4, referrers (assinaturas, attestations) e tags de fallback

- **Finalidade:** verificação pelos consumidores e procedência do índice.
- **Requisito existente:** RQ-11. Referrers expiram em até 24 horas depois do sujeito. Tags `.sig`/`.att` de fallback não casam a regra de build e nunca expiram.
- **Regra proposta:** [PROP] nenhuma regra sobre referrers ou tags de fallback até a CL-14 decidir o modo de armazenamento das assinaturas.
  - Com Referrers API, o referrer segue o sujeito, e nenhuma regra própria é necessária.
  - Com tags de fallback, é preciso uma regra que não alcance sujeito vivo. Essa regra fica para depois da decisão.
- **Efeito em recovery:** a verificação de confiança, ainda a contratar na CL-14, depende dos referrers; um sujeito retido sem eles não poderia ser verificado. Nenhuma regra pode expirar referrers antes do sujeito (critério 2 do Issue #56).
- **Efeito em auditoria:** as attestations são a prova de procedência. Seguem o sujeito.
- **Efeito em custo:** CF-06. Tags de fallback acumulam sem limite (RQ-11).
- **Decisão:** RD-11.
- **Teste e read-back:** o caso hospedado do RT-09, estendido a referrers, e o TF-E1 sem regra nova.

#### RT-11 — DEV, C5, artifacts e logs próprios da V2

- **Finalidade:** diagnóstico e evidência transitória de runs: relatórios da CLI, resumos e planos.
- **Requisito existente:** RQ-15 e RQ-16. Hoje há zero artifacts e nenhum workflow da V2 publicado. A retenção do repositório é de 90 dias, máximo 90 (seção 2).
- **Regra proposta:** [PROP] a V2 declara, numa política versionada, a retenção de cada prefixo de artifact que seus workflows sobem, `⟨RD-09⟩` dias por prefixo. Um lint offline confere `retention-days` dos workflows contra a política, como o V1-B-27. Regras:
  - nada que a auditoria exija além da retenção do artifact fica só no artifact; vai para os registros create-once;
  - nenhum token ou credencial em artifact (RQ-15).
- **Efeito em recovery:** nenhum. Artifacts não são backup (RQ-16).
- **Efeito em auditoria:** limitado à janela do artifact. A prova durável é o registro S3.
- **Efeito em custo:** CF-07.
- **Decisão:** RD-09.
- **Teste e read-back:**
  - lint offline política × workflows na entrega da M4-01 que criar o primeiro upload;
  - read-back pela API do GitHub: `GET /repos/{owner}/{repo}/actions/permissions/artifact-and-log-retention` e o campo `expires_at` de cada artifact.

#### RT-12 — DEV, C5, artifacts do executor compartilhado

- **Finalidade:** OCI validado para a publicação sem rebuild (`validated-oci-*`); SBOM, locks, scans, runtime e Melange.
- **Requisito existente:** RQ-17. A D4 está pendente.
- **Regra proposta:** [PROP] se a D4 adotar a opção A, registrar a retenção do executor como dado de entrada. A V2 não a controla. O `validated-oci-*` limita a janela de publicação sem rebuild. Alternativa: pedir mudança no executor, fora da V2 e com autorização do owner (RQ-17).
- **Efeito em recovery:** depois que o `validated-oci-*` expira, publicar o mesmo candidato exige rebuild. Na V1, "uma reexecução completa produz digests novos" ({V1-OPS:369-372}).
- **Efeito em auditoria:** o `apko.lock.json` está no `sbom-*` (RQ-17). Se a DEC-24 escolher "checksums + rebuild", o lock precisa ser copiado para um registro durável antes do fim da janela (seção 6.4).
- **Efeito em custo:** CF-07, pelo armazenamento de artifacts da organização (ND-06).
- **Decisão:** RD-10.
- **Teste e read-back:** conferir, na entrega da D4, o pin do executor e as linhas `retention-days` citadas; read-back do `expires_at`.

#### RT-13 — DEV, —, recursos de conformidade (dois buckets e um repositório)

- **Finalidade:** testes hospedados descartáveis.
- **Requisito existente:** `DISPOSABLE_1_DAY` nos buckets e expiração de um dia no repositório ({CL-10:136-140}, {CL-10:1598-1623}). A janela termina com uma escolha entre apagar e esperar a lifecycle ({CL-11:691}).
- **Regra proposta:** [PROP] sem mudança. Esses recursos não guardam evidência de produção.
- **Efeito em recovery:** nenhum.
- **Efeito em auditoria:** os relatórios hospedados guardam o que a janela provou. Os objetos não.
- **Efeito em custo:** desprezível por desenho; vida de 1 a 2 dias ({CL-10:140}).
- **Decisão:** nenhuma nova.
- **Teste e read-back:** os do contrato: TF-S1, TF-E1 e R-01.

#### RT-14 — HOM, C1, recibos e evidências

- **Finalidade:** as mesmas do RT-01 e do RT-02. Em HOM, o recovery é o único rollback, porque a V1 não existe mais ({RM:120}).
- **Requisito existente:** RQ-02, RQ-06 e RQ-07 valem para qualquer ambiente. Não há recurso HOM contratado. A D-A5 manda "rever para HOM" o Object Lock (RQ-12).
- **Regra proposta:** [PROP] sem expiração, como em DEV, e o Object Lock decidido antes de a KI-26 criar o bucket HOM (RD-07). O modelo da AWS CLI diz que o Object Lock pode ser ligado também num bucket existente (`fontes/modelos-aws-locais.json`). O comportamento combinado com a escrita condicional e com a regra RQ-02 não está verificado (PR-03).
- **Efeito em recovery:** preservado. Qualquer expiração removeria alvos de recovery HOM.
- **Efeito em auditoria:** preservado. Só o Object Lock, se provado, elevaria a proteção além de "Deny retirável por administrador".
- **Efeito em custo:** CF-01 e CF-02 em HOM.
- **Decisão:** RD-02 e RD-07.
- **Teste e read-back:**
  - os do RT-01 na extensão HOM da CL-10;
  - com Object Lock, read-back `GetObjectLockConfiguration` igual ao decidido;
  - teste hospedado da interação com `If-None-Match` e com a regra RQ-02 antes do aceite.

#### RT-15 — HOM, C2, estado V2 e estado do Terraform HOM

- **Finalidade:** as do RT-03 ao RT-06, no ambiente HOM.
- **Requisito existente:** RQ-04 e RQ-05. O backend HOM ainda não existe (KI-26).
- **Regra proposta:** [PROP] versão corrente do estado nunca expira. Versões não correntes e estado do Terraform seguem a decisão de DEV, decididas por ambiente (RD-03, RD-04).
- **Efeito em recovery:** como em DEV.
- **Efeito em auditoria:** como em DEV.
- **Efeito em custo:** CF-03 e CF-04 em HOM.
- **Decisão:** RD-03 e RD-04.
- **Teste e read-back:** os do RT-03 ao RT-06 na extensão HOM.

#### RT-16 — HOM, C3, índices copiados por digest

- **Finalidade:** em HOM, a release chega por cópia de digest (extensão HOM da CL-13, {CL-13:57}). As imagens ficam disponíveis para consumo e são os alvos de recovery.
- **Requisito existente:** a V1 não tinha lifecycle por idade em HOM ({V1-ECR:61}). O `recovery_target` valida o recibo, não a presença dos bytes (RQ-06). Na V2, um índice ausente cai na recusa já contratada do `write_stable`, sem novo `PutImage` ({CL-13:343}).
- **Regra proposta:** [PROP] nenhuma lifecycle nos repositórios HOM até a KI-28 fixar a janela de recovery. Motivo: uma regra por contagem não enxerga os recibos `PROMOTED` e pode expirar um alvo válido. Uma proteção por tag mudaria a CL-13 e a D4 e não existe hoje.
- **Efeito em recovery:** preservado. Todo alvo `PROMOTED` mantém os bytes.
- **Efeito em auditoria:** preservado.
- **Efeito em custo:** CF-05 em HOM, sem limite: cresce com cada promoção (ND-05).
- **Decisão:** RD-06.
- **Teste e read-back:** na extensão HOM, um TF-E1 HOM que exija ausência de lifecycle, ou a regra decidida, e o R-02 HOM.

#### RT-17 — HOM, C4, sujeitos e referrers copiados

- **Finalidade:** prova de assinatura e procedência em HOM.
- **Requisito existente:** RQ-11. A cópia com referrers fica para a extensão HOM da CL-13 ({CL-13:57}).
- **Regra proposta:** [PROP] nenhuma regra `untagged` em HOM. Os referrers seguem o sujeito. Com o RT-16 sem lifecycle, nada expira.
- **Efeito em recovery:** preservado.
- **Efeito em auditoria:** preservado.
- **Efeito em custo:** CF-06 em HOM.
- **Decisão:** RD-06 e RD-11.
- **Teste e read-back:** os do RT-16.

#### RT-18 — HOM, C5, artifacts dos workflows HOM

- **Finalidade:** as do RT-11 para os workflows de promoção e recovery HOM (M2-06, M4-01), ainda não definidos.
- **Requisito existente:** RQ-15 e RQ-16.
- **Regra proposta:** [PROP] a mesma política declarada do RT-11. Os prefixos HOM entram nela com `⟨RD-09⟩` dias cada.
- **Efeito em recovery:** nenhum.
- **Efeito em auditoria:** limitado à janela do artifact.
- **Efeito em custo:** CF-07.
- **Decisão:** RD-09.
- **Teste e read-back:** os do RT-11.

## 5. Modelo de custo, sem preços

### 5.1 O que esta entrega não fez

Nenhum preço foi consultado ou presumido (ND-01). Os termos abaixo dizem o que cresce, com que variável e com que limite contratual. O custo em moeda sai da multiplicação pelos preços vigentes na data da decisão, feita pelo owner. A única cifra registrada nos contratos está em RQ-14.

### 5.2 Variáveis

| Símbolo | Significado | Fonte ou situação |
| --- | --- | --- |
| `n_op(E)` | operações por período no ambiente E | ND-04 |
| `u` | unidades executadas por operação | até as 9 unidades canônicas da base |
| `V_u(E)` | recibos acumulados da unidade u em E | só cresce (RQ-01) |
| `w` | escritas de estado por artefato e operação | ND-02; medir no KI-08 ou na R2 |
| `b_r` | builds por período no repositório r | ND-04 |
| `s_img` | bytes de um índice, com filhos e referrers | ND-05; nenhuma imagem da V2 existe |
| `N_P3` | contagem de builds da P-3 | `⟨RD-05⟩` |
| `s_tf` | bytes de um estado do Terraform | ND-03 |
| `a_p`, `t_p` | bytes e retenção do artifact de prefixo p | ND-06 e `⟨RD-09⟩` |

### 5.3 Termos

| Termo | O que cresce | Forma | Limite contratual |
| --- | --- | --- | --- |
| CF-01 | objetos de recibo e evidência | recibos `u` por operação; evidências até `3u` por operação (RQ-08) | menos de 1 KB por objeto (RQ-08); sem limite de quantidade |
| CF-02 | requisições por plano | por unidade u da release: `ceil(V_u / 1000)` `ListObjectVersions` mais `V_u` `GetObject` (RQ-07; até 1000 entradas por página, {G2:700}) | nenhum: cresce linearmente com o histórico |
| CF-03 | versões de estado | uma versão por escrita: `w` por artefato e operação | menos de 1 KB por versão; sem limite de quantidade enquanto o RT-04 retiver tudo |
| CF-04 | estado do Terraform | uma versão de `*.tfstate` por apply que muda o estado; versões de `.tflock` e marcadores por operação com lock (PR-01) | `s_tf` por versão, sem limite de quantidade |
| CF-05 | imagens com build tag e `stable` | DEV: no máximo `N_P3` imagens com build tag por repositório, mais `stable`; HOM: um índice por artefato promovido, sem limite (RT-16) | `s_img` não tem limite contratual |
| CF-06 | filhos órfãos e tags de fallback | por índice expirado e por assinatura em fallback (RT-09, RT-10) | nenhum |
| CF-07 | artifacts do Actions | `a_p × t_p` somado pelos prefixos | retenção máxima atual do repositório de 90 dias (seção 2) |
| CF-08 | eventos de dados do S3, se a P-6 os ligar | escritas e exclusões dos termos CF-01 a CF-03 | cifra registrada em RQ-14 |

### 5.4 Leituras do modelo

**O crescimento de CF-02 vem do desenho dos recibos.** O plano lê todo o histórico de cada unidade (RQ-07), e expirar recibos mudaria as regras (RQ-06). Por isso CF-02 não se resolve por retenção. Um mecanismo que limite o histórico lido, como índice ou compactação, seria mudança da CL-05A e da G2, fora desta entrega. O teto de páginas da enumeração é o B-CL06-1, tratado pela KI-42 e pelo KI-08. Esta entrega só registra o vínculo.

**O dimensionamento da contagem da P-3** (RT-07) segue esta condição:

```text
N_P3 ≥ b_r × (T_fila + T_soak + T_recovery)
```

- `T_fila`: tempo entre a build e o plano.
- `T_soak`: soak do destino. A proposta DEV é soak 0, ainda pendente de confirmação ({CL-10:1672}).
- `T_recovery`: margem de volta desejada em DEV.

Sem `b_r` (ND-04), a janela em dias não pode ser calculada. A contagem protege contra a lição L1, mas não garante a P-RET se `b_r` crescer (RQ-10).

**Os registros ocupam pouco.** O armazenamento dos registros tem limite por objeto. O das imagens não tem limite contratual e só pode ser estimado depois da primeira build da V2 (ND-05).

## 6. Compatibilidade, o que não é WORM e decisões separadas

### 6.1 Combinações incompatíveis sem decisão

São proibidas sem decisão expressa do owner e emenda do contrato citado (critério 2 do Issue #56):

1. qualquer regra `untagged` ou `any` em `image-base-*` antes do caso hospedado do RT-09 (RQ-11);
2. qualquer regra por idade sobre imagens com build tag (RQ-09, lição L1);
3. qualquer regra que alcance tags de fallback antes da decisão do modo de assinatura (RT-10);
4. qualquer `transition` para arquivamento em `image-base-*` (P-ARC, RQ-10);
5. qualquer lifecycle cujo filtro alcance `v2/<ENV>/receipts/` ou `v2/<ENV>/evidence/` (RQ-01, RQ-02, RQ-06);
6. qualquer expiração da versão corrente de `v2/<ENV>/state/` (RQ-04);
7. uma lifecycle em HOM que possa expirar um índice com recibo `PROMOTED` (RT-16).

### 6.2 O que este documento não afirma

Nenhuma configuração descrita aqui é WORM. Os Deny de política podem ser retirados por quem tem `s3:PutBucketPolicy`, e o root sempre tem esse acesso; uma lifecycle ignora Deny (RQ-12). O Object Lock não está configurado e não tem prova hospedada nesta fase. Um registro imutável não é chamado de WORM sem essa prova. "Imutável" aqui quer dizer só que a política recusa sobrescrita e exclusão às identidades que não podem alterá-la.

### 6.3 Decisões existentes que esta proposta não reabre

Esta proposta só aponta onde estas decisões tocam a retenção:

- P-3, P-5 e P-6 da CL-10;
- DEC-13 e DEC-14 do levantamento;
- O-2, O-3 e P-ARC da CL-13.

### 6.4 APKs (DEC-24) e retenção de registros

A retenção de APKs não substitui a retenção dos registros da V2 (Issue #56 §3). O ponto de contato é a janela do `apko.lock.json`, que hoje só existe no artifact `sbom-*` do executor (RQ-17).

- Se a DEC-24 escolher "só checksums + rebuild", o lock precisa ser copiado para um registro durável da V2 antes do fim dessa janela. A KI-17 implementa o que for decidido.
- Se escolher cópia por imagem ou espelho, o lugar e a retenção são da própria DEC-24.

Esta entrega não propõe o desenho.

## 7. Propostas de emenda, não aplicadas

As emendas da CL-10 são do integrador, dono dos `contrato-*.md` (RQ-18). O Terraform é da entrega de aplicação (seção 10). Nenhuma emenda está feita.

| ID | Onde | O que muda | Quando |
| --- | --- | --- | --- |
| EM-01 | CL-10 §11, linhas "Retenção dos registros" e "Alarmes de orçamento e custo" | trocar o destino "M4-10" pela decisão registrada (RD-01 a RD-04 e RD-12) | depois das decisões |
| EM-02 | CL-10 §3.3, §4.3, §6.4 e TF-S1; `modules/s3-bucket` | só se o RD-03 escolher a alternativa: valor novo de `lifecycle_profile` ({TF-VAR:40-48}) com a regra exata do RT-04; o `count` atual só conhece `DISPOSABLE_1_DAY` ({TF-MAIN:57-82}). A política do bucket de registros perde o `DenyLifecycleConfiguration` ou ganha um procedimento de troca em dois applies, porque a política tem `depends_on` sobre a lifecycle ({CL-10:909}), e o Deny instalado recusaria a mudança da lifecycle ({CL-10:335}) | antes do apply da mudança |
| EM-03 | CL-10 §3.2, §4.2 e TF-B1 | só se o RD-04 escolher a regra do `.tflock`: valor novo de `lifecycle_profile` para o bucket de estado, e a mesma questão do `DenyLifecycleConfiguration` | idem |
| EM-04 | CL-10 §10.4 e `infra/dev/policies/ecr-lifecycle-image-base.json` | só o `countNumber` da regra 2, se o RD-05 trocar a contagem da P-3 | antes do apply da fundação |
| EM-05 | política versionada de artifacts e lint da V2 | arquivo novo e lint, com a M4-01 | primeiro workflow que sobe artifact |
| EM-06 | CL-13 §11, casos hospedados | caso novo no repositório de conformidade: seleção de uma regra `untagged` com referrers de sujeito vivo, e expiração de referrers e filhos depois do sujeito | antes de qualquer regra `untagged` |
| EM-07 | extensão HOM da CL-10 (M3-13, KI-26) | KMS do ECR HOM decidido antes da criação dos repositórios (RD-08), porque a criptografia não muda depois (RQ-13); Object Lock do bucket de registros HOM decidido antes da criação (RD-07); lifecycle HOM conforme o RD-06 | antes do plano HOM |

## 8. Testes e read-back para a aplicação futura

O conjunto mínimo, por tipo de recurso, para a entrega que aplicar as decisões:

- **S3, offline.** TF-S1 e TF-B1 com as regras decididas ou com a ausência de regra. O verificador de plano compara a lifecycle planejada com o fixture ({CL-10:1002}) e recusa, em código:
  - filtro vazio ou prefixo `v2/` no bucket de registros;
  - bloco `expiration` sobre `v2/<ENV>/state/`;
  - qualquer regra que alcance recibos ou evidências.
- **S3, read-back** pelo KI-09 ({CL-10:1393}): R-01 lifecycle, policy, versioning e objectlock com os valores decididos; R-04 sem `.tflock` corrente.
- **ECR, offline e read-back.** TF-E1 e R-02 com a lifecycle decidida. Antes de qualquer regra nova sobre itens sem tag, o caso hospedado da EM-06.
- **Actions.** Lint offline política × `retention-days`; read-back da configuração do repositório e do `expires_at` pela API do GitHub.
- **Comportamento da lifecycle no tempo.** A expiração do S3 é assíncrona e arredonda para a meia-noite UTC seguinte ({CL-10:1794}). Uma prova hospedada de regra nova usa o bucket de conformidade, que já tem lifecycle de um dia, e leva dias. Ela precisa de janela autorizada pelo owner.

## 9. Decisões do owner

Nenhuma está tomada. Cada uma diz a pergunta, as opções, a recomendação deste documento, o que bloqueia e de onde vem.

#### RD-01 — Recibos, evidências e estado corrente em DEV

- **Pergunta:** a política declarada de DEV mantém sem expiração recibos, evidências e a versão corrente do estado?
- **Opções:**
  - (a) sim, a D-A5 como política;
  - (b) expiração `⟨RD-01⟩`, com emenda da G2 §8.1 item 4, das regras de veto e recovery, da D-A5 e da P-5.
- **Recomendação:** (a). As regras dependem do histórico (RQ-06), e o armazenamento tem limite por objeto (CF-01).
- **Bloqueia:** EM-01; nada no caminho crítico.
- **Origem:** DEC-13, D-A5 e P-5 (CL-10), D8h (G2).

#### RD-02 — Recibos e evidências em HOM

- **Pergunta:** HOM segue o RD-01?
- **Opções:**
  - (a) sim;
  - (b) prazo `⟨RD-02⟩`, com as mesmas emendas do RD-01 (b).
- **Recomendação:** (a). O recovery HOM é o único rollback ({RM:120}).
- **Bloqueia:** extensão HOM da CL-10 (KI-26).
- **Origem:** DEC-13; M3-13.

#### RD-03 — Versões não correntes do estado V2, por ambiente

- **Pergunta:** quantas versões não correntes de `v2/<ENV>/state/` reter?
- **Opções:**
  - (a) todas;
  - (b) `NewerNoncurrentVersions` e/ou `NoncurrentDays` de `⟨RD-03⟩`, só no prefixo exato. O modelo local da AWS CLI admite até 100 versões não correntes retidas por regra (`fontes/modelos-aws-locais.json`).
- **Recomendação:** (a) em DEV e HOM até a KI-32 fixar a fonte de auditoria das escritas. Reavaliar (b) só se essa fonte não depender do histórico de versões.
- **Bloqueia:** EM-02.
- **Origem:** DEC-13; M3-12; P-6.

#### RD-04 — Estado do Terraform e `.tflock`, por ambiente

- **Pergunta:** reter todas as versões do bucket de estado?
- **Opções:**
  - (a) reter tudo;
  - (b) regra de higiene só no `.tflock`, com `⟨RD-04⟩` dias;
  - (c) também `*.tfstate` não correntes, com `⟨RD-04⟩`.
- **Recomendação:** (a). A (b) é aceitável se o owner quiser higiene, com o filtro de chave exata. A (c) reduz a profundidade de restauração do estado.
- **Bloqueia:** EM-03.
- **Origem:** DEC-13; P-5.

#### RD-05 — Contagem de builds nos `image-base-*` DEV

- **Pergunta:** confirmar a contagem proposta na P-3 ou trocá-la?
- **Opções:**
  - (a) a contagem da P-3;
  - (b) outra contagem `⟨RD-05⟩`, dimensionada pela seção 5.4;
  - (c) nenhuma regra em DEV até a medição de `b_r` e `s_img`.
- **Recomendação:** nenhuma escolha de valor aqui. A decisão deve usar o critério da seção 5.4 assim que `b_r` for conhecido. A (c) adia o limite de custo, mas nunca expira um candidato.
- **Bloqueia:** apply da fundação (P-3) e EM-04.
- **Origem:** P-3 (CL-10), O-2 (CL-13), DEC-13.

#### RD-06 — Lifecycle dos repositórios HOM

- **Pergunta:** que retenção HOM nos repositórios ECR?
- **Opções:**
  - (a) nenhuma lifecycle até a KI-28 fixar a janela de recovery;
  - (b) contagem `⟨RD-06⟩`, com o risco de expirar um alvo `PROMOTED`;
  - (c) proteção por tag de promoção, que exige mudar a CL-13 e a D4.
- **Recomendação:** (a).
- **Bloqueia:** EM-07; KI-26.
- **Origem:** DEC-13; M3-13; KI-28.

#### RD-07 — Object Lock

- **Pergunta:** adotar Object Lock no bucket de registros, e em qual ambiente?
- **Opções:**
  - (a) não, mantendo os Deny de política, que não são WORM;
  - (b) modo `GOVERNANCE`, com retenção padrão de `⟨RD-07⟩`;
  - (c) modo `COMPLIANCE`, com `⟨RD-07⟩`.
- **Recomendação:** (a) em DEV. Em HOM, decidir antes da criação do bucket e só depois de um teste hospedado da interação com a escrita condicional, a regra RQ-02 e o estado mutável (PR-03). Uma retenção padrão do bucket alcançaria também as versões de estado (PR-04).
- **Bloqueia:** EM-07.
- **Origem:** DEC-13, DEC-14, D8h; D-A5 ("rever para HOM").

#### RD-08 — KMS

- **Pergunta:** trocar SSE-S3 e `AES256` por KMS?
- **Opções:**
  - (a) manter em DEV e HOM;
  - (b) KMS em HOM, com chave e permissões próprias (D8i).
- **Recomendação:** (a) em DEV, onde a troca no ECR exigiria substituir repositórios (RQ-13). Em HOM, decidir antes da criação dos repositórios. O custo é dado não disponível (ND-01).
- **Bloqueia:** EM-07.
- **Origem:** DEC-13; roadmap §7.

#### RD-09 — Artifacts e logs próprios da V2

- **Pergunta:** que retenção por prefixo, e se a configuração do repositório muda?
- **Opções:**
  - (a) política declarada com `⟨RD-09⟩` dias por prefixo e lint, mantendo a configuração do repositório;
  - (b) a mesma política e uma configuração de repositório de `⟨RD-09⟩` dias.
- **Recomendação:** (a) com a M4-01. A configuração do repositório é Settings, decisão do owner (M4-02).
- **Bloqueia:** EM-05.
- **Origem:** DEC-13 (V1-B-27); RQ-16.

#### RD-10 — Artifacts do executor compartilhado

- **Pergunta:** a V2 aceita a retenção do executor?
- **Opções:**
  - (a) aceitar e registrar;
  - (b) pedir mudança no executor, fora da V2.
- **Recomendação:** (a) enquanto a D4 for A. A DEC-24 decide se o lock precisa ir para um registro durável (seção 6.4).
- **Bloqueia:** nada antes da D4.
- **Origem:** D4; DEC-24.

#### RD-11 — Filhos sem tag, referrers e tags de fallback

- **Pergunta:** quando criar regra para itens sem tag ou tags de fallback?
- **Opções:**
  - (a) nenhuma até o caso hospedado da EM-06 e a decisão de assinatura da CL-14;
  - (b) regra `⟨RD-11⟩` antes disso.
- **Recomendação:** (a). A (b) viola a seção 6.1, itens 1 e 3.
- **Bloqueia:** EM-06.
- **Origem:** CL-10 §10.4; CL-13; CL-14.

#### RD-12 — Alarme de orçamento e custo

- **Pergunta:** criar alarme de custo, com que limiar, canal e dono?
- **Opções:**
  - (a) nenhum agora;
  - (b) alarme com limiar `⟨RD-12⟩` e canal `⟨RD-12⟩`, de nível de conta, criado pelo owner fora da IaC da V2 ou trazido para ela por emenda da CL-10 (RQ-15).
- **Recomendação:** decidir com a KI-33, que define dono e prazo de alertas. O filtro por tag de custo depende de configuração de faturamento da conta (PR-05).
- **Bloqueia:** EM-01.
- **Origem:** CL-10 §11 (M4-10); KI-33.

## 10. Próximo recorte revisável

**KI-41-APL, nome provisório.** O Conductor atribui ID, base e branch.

- **Pré-requisitos:**
  1. a CO-06-R integra o Terraform DEV com o gate conjunto da CL-10 §13.4;
  2. o owner registra RD-01, RD-03, RD-04, RD-05 e RD-11.
- **Conteúdo:**
  - EM-01, pelo integrador;
  - EM-02 a EM-04, só se as opções (b) ou (c) forem escolhidas;
  - os testes e read-backs da seção 8.

  Se o owner escolher as opções recomendadas, a IaC da CO-06 já implementa a política. Os testes já exigem ausência de lifecycle nos buckets de registros e de estado ({TF-S3:86-87}, {TF-BOOT:72}), e o R-01 já espera `NoSuchLifecycleConfiguration` ({CL-10:1437-1438}). A entrega se reduz a registrar as decisões na CL-10 e confirmar a P-3.
- **Não duplica:**
  - a CO-06, que cria a fundação;
  - a KI-26, que estende para HOM e recebe a EM-07;
  - a KI-32, que escolhe a fonte de auditoria;
  - a KI-28, que fixa a janela de recovery;
  - a M4-01, que leva a EM-05 com o primeiro workflow.
- **Aceite:** revisão do Codex no SHA exato, apply pelo owner e read-back pelo KI-09 com conferência independente.

## 11. Premissas

| ID | Premissa [PREM] | Quem confirma |
| --- | --- | --- |
| PR-01 | Num bucket versionado, cada exclusão do `.tflock` pelo Terraform deixa a versão do lock como não corrente e um marcador corrente. Fonte: um DELETE sem `versionId` insere marcador ({KI-03:33}) e o Terraform apaga o lock a cada operação ({CL-10:286}) | conformidade hospedada ou read-back do bucket de estado depois do primeiro apply (KI-09) |
| PR-02 | Na V2, como na V1, filhos sem tag de um índice expirado permanecem sem regra que os selecione | caso hospedado da EM-06 |
| PR-03 | O Object Lock convive com o `If-None-Match` obrigatório e com a regra "uma versão, nenhum marcador" da G2 | teste hospedado antes do RD-07 |
| PR-04 | Uma retenção padrão de Object Lock alcança cada nova versão de estado e impede expirar versões não correntes durante o prazo | documentação AWS e teste hospedado, antes do RD-07 |
| PR-05 | Um alarme filtrado por tag `Repository` exige ativar a tag de alocação de custo no faturamento da conta | owner, na decisão do RD-12 |

## 12. Dados não disponíveis

| ID | Dado [ND] | Quem fornece |
| --- | --- | --- |
| ND-01 | preços vigentes de S3, ECR, KMS, CloudTrail e armazenamento de artifacts | owner ou financeiro, nas páginas oficiais na data da decisão |
| ND-02 | escritas de estado por artefato e operação (`w`) | medição no KI-08 ou na demonstração R2 |
| ND-03 | tamanho do estado do Terraform (`s_tf`) | read-back depois do primeiro apply |
| ND-04 | frequência de operações e de builds por repositório (`n_op`, `b_r`) | M4-01 e a decisão de cron; primeiras semanas de operação |
| ND-05 | tamanho das imagens da V2 com filhos e referrers (`s_img`) | primeira build da V2 (M2-03), por `DescribeImages` na janela autorizada |
| ND-06 | cota e consumo de armazenamento de artifacts do plano da organização | owner, no faturamento do GitHub |
| ND-07 | requisitos corporativos, legais ou de auditoria de prazo mínimo de retenção de evidências | owner, Auditoria, Jurídico e AppSec |

## 13. Fontes e evidências

- **Objetos Git:** os do §0.2. A V2 foi lida por `git show` nos SHAs fixos. A V1 foi lida em `87e59b4`. O executor foi lido em `fd44ef512cf2e3ef9c65d0c005a9aa878ee26a69`.
- **Pacote da entrega:** `_out/claude/ki41-retencao-custo-20261101T2112Z/`, fora do repositório. Ele contém:
  - a captura dos Issues #56, #59, #30, #43, #47, #11, #41, #48, #53, #28 e #60;
  - as leituras do GitHub da seção 2;
  - `fontes/modelos-aws-locais.json`, extraído offline dos modelos da AWS CLI 2.34.41, com o SHA-256 de cada modelo;
  - `fontes/levantamento-trechos.json`: DEC-13, DEC-24 e as capacidades V1-A-21, V1-B-27 e V1-C-10 do levantamento `backlog-v2-20261031T0338Z`, cujo SHA256SUMS confere nas 129 entradas;
  - o verificador deste documento e suas contraprovas.
- **O que não houve:** nenhuma chamada AWS, nenhum preço consultado e nenhuma escrita remota.
