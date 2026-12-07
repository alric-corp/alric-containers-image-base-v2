# Contrato CL-10 — ambiente AWS da V2 do zero (DEV)

| Informação | Valor |
| --- | --- |
| Data | 2026-10-23; permissões da operator atualizadas por decisão do owner em 2026-10-24; emenda da role única de pipeline e adendos de TE-3 e da cronologia da E-9 por decisões do owner de 2026-11-04 (Issue #20, comentários 6631481817, 6637974319, 6638963888, 6641290984 e 6642542265; pedidos 6641291702 e 6642542961); reconciliação da role única com a inline final gravada pelo owner em 2026-11-09 (read-back no #20, comentário 6731211911) |
| Estado | **CONSOLIDADO para publicação offline**, com a triagem da revisão de `885841d` e as decisões posteriores do owner sobre nome, trust e permissões por prefixo da operator. CO-06 não iniciada. Não autoriza apply, conformidade hospedada ou execução AWS geral; a exceção de credenciais é delimitada no §5.2 |
| Base | `bd0a24d` (`v2-00/claude-foundation`) para código, portas, adapters e testes; documentos de engenharia lidos em `0f433f3`, que desde `bd0a24d` só muda `README.md` e `docs/` (roadmap reescrito, D4 proposta, CL-07 §B obsoleta); `30235dd` (integrador) acrescenta a camada `drivers`, o extra `aws` e os padrões do Terraform no `.gitignore` da raiz, sem mudar nada que este contrato usa. V1 lida só por objetos Git em `87e59b4` |
| Regras herdadas | [acordo](acordo-de-trabalho.md) §2 (escritor único), §7 (nada temporário em commit), §8 (testes sem rede nem AWS), §11 (limites e fase AWS); [G2](contrato-evidencias-g2.md) §8.1, itens 3 (chaves) e 9 (D8g a D8j); [CL-07](contrato-adapters-s3-cl-07.md) §A.2 e §A.4 (estado mutável; 404 `NoSuchKey` é ausência); CL-11 (`contrato-transporte-s3-cl-11.md`: transporte boto3 e KI-08, que usam os nomes e as permissões daqui); [roadmap](roadmap-v2.md) §3, §7, M3-01, M3-02, M3-03, M3-12, M3-13 e M4-10. O que este documento não diz vale como lá |
| Decisões aplicadas | Alinhamentos A, E, G7 e G8 de 2026-10-23; operator externa com uma inline; nome `factory-distroless-pipeline-role`, trust OIDC com IDs fixos e somente `refs/heads/*` variável, e permissões ECR limitadas ao prefixo `image-base-*` da conta/região DEV, decididos pelo owner e executados depois de `885841d`. Outras decisões do §12 continuam pendentes; nenhum trecho colado ausente foi presumido. **Emenda de 2026-11-04 (owner, #20):** uma única role de pipeline em DEV, a operator externa da E-9 com os requisitos ampliados, assumida por GitHub OIDC, com uma inline e nenhuma managed policy, criada e mantida pelo owner fora do Terraform e do repositório; o Terraform deixa de criar roles IAM; o contrato define requisitos e não o documento (§4.6 a §4.9); a conferência é um read-back do owner (§9.3). A emenda só vale como texto depois de aceita; não autoriza AWS, criação ou mudança de role, apply, workflow nem Settings. **Reconciliação de 2026-11-09 (owner):** a inline final que o owner gravou em 2026-11-09 vira a tabela de requisitos por classe de recurso dos §4.7 e §4.8, com os `Sid` do read-back ([F57]) e uma exceção nomeada, a X-1 (token do registry em `Resource: "*"`); os JSONs da role saem do repositório; a saída `roles` sai do Terraform e o verificador do plano passa a conferir as saídas da raiz (§6.9). A reconciliação não autoriza AWS, `plan` nem `apply`: aplicar a remoção da saída é decisão do owner |
| Responsáveis | nesta rodada sem Claude: coordenação pelo Conductor e integração local pelo Kiro Crew (acordo §1/§13, owner 2026-10-24). Kiro implementa Terraform, testes offline e verificador de plano nos 38 caminhos da CO-06 (§13.1, depois da emenda de 2026-11-04); Codex revisa essa parte e seus mutantes. O driver S3 é implementado pelo Kiro e revisado pelo Codex (CL-11; decisão C1 do owner de 2026-10-26, que substitui a atribuição anterior do driver ao Codex com revisão do Kiro). Inventário/read-back seguem a KI-09 e a identidade autorizada; coleta de infraestrutura pelo próprio autor precisa de conferência independente do Codex. Identidades, perfis, decisões do §12 e apply: owner |
| Gate de aceite | um só, na integração da CO-06 (§13.4), com a revisão independente por componente no SHA exato (Terraform pelo Codex, driver S3 pelo Codex), porque S3, ECR e identidade são operações sensíveis (acordo §1). Defeito material bloqueia; observação editorial vai para o backlog do roadmap §8, sem nova rodada. O apply e o read-back têm critérios próprios (§13.5) |
| Evidência | Anexo B é histórico e não valida o delta atual. A role operator foi preparada, ajustada e relida em AWS por pedidos específicos do owner, fora da IaC (§5.2.1); os registros locais do Codex comprovam sua configuração, não a assunção real por um workflow. A consolidação offline não autoriza Terraform, conformidade hospedada ou novo gate de implementação |
| Emenda 2026-11-24 (HOM) | Seção **§14** nova e notas "superado por §14" nos §11 e §12, a partir das decisões do Owner RD-02(b), RD-06(b), RD-07(a) e RD-08(a) (#41, comentário 7122082119) e dos pontos de emenda do Codex (7123062986, 7123063019). Só HOM e só texto: acrescenta, não apaga, não cria recurso nem muda permissão. O prazo de 90 dias foi **aprovado pelo Owner em 2026-11-24 (D59)** (#36, comentário 7131656216, item 4), e a expiração continua fail-closed até os mecanismos R-1 a R-3 e C-1 a C-8 existirem e estarem provados. Os fixtures e a tabela de requisitos do §4, que são de DEV, não mudam |
| Emenda 2026-12-06 (A3, #218) | Decisão definitiva A3 do Owner: a credencial de merge fica só no Secrets Manager e é lida pelos dois workflows de atualização mecânica pela role única e pelo OIDC existentes, sem Environment e sem role isolada. **Exceção a PR-7 e ao RG-3, só texto:** a role única passa a poder ter, na mesma inline e no mesmo desenho de requisito por classe, a classe **S-1**: `secretsmanager:GetSecretValue` em **um único** segredo (o da credencial de merge), sem outra ação do serviço, sem escrita, sem listagem, sem `Resource` curinga e sem outro segredo. A matriz de identidades modela a classe (`rules.secret_read_exempt_actions`) e sinaliza o uso fora da função `auto_merge` (o verificador não prova que o segredo é um só). A emenda não cria recurso, não altera a inline gravada e não autoriza `terraform apply` nem mudança de IAM: a mudança na role é do Owner, com read-back dele (§4.10). Limite: a trust não distingue workflow, então qualquer job que assuma a role poderia ler o mesmo segredo (lacuna G-9 da matriz); o que o sinaliza é a matriz e o verificador, não o IAM. |

Consolidação preparada pelo Codex na branch própria `v2-03/codex-aws-contract-alignment`, a pedido do owner durante a pausa do integrador, a partir dos rascunhos arquivados de 2026-10-23. Não modifica a branch do Claude nem inicia implementação. As pendências explícitas do owner continuam abertas; os dois trechos colados não transmitidos não são tratados como decisões. Referências à publicação pelo integrador descrevem o gate futuro, não uma integração já realizada.

Fontes: cada fato externo cita uma linha do Anexo A (`[Fn]`) e o grau de confiança: **VERIFICADO** (lido na fonte oficial ou observado localmente), **PROVÁVEL** (decorre das fontes, sem observação direta) ou **NÃO VERIFICADO** (vai para o KI-08, o KI-09 ou o KI-07). Fontes da V1 têm a forma `V1@87e59b4:<caminho>:<linhas>`, lidas com `git show`; fontes da V2, `V2@bd0a24d:<caminho>:<linhas>`.

Objetivo: a primeira fundação AWS da V2 em DEV, criada do zero, com recursos S3/ECR na IaC e uma única role de pipeline externa (a operator da E-9), descrita por requisitos e conferida por read-back do owner, em que os dois adapters S3 já integrados (CL-06 e CL-07 §A) possam rodar sobre o transporte real (CL-11) e ser testados de verdade (KI-08), com a imutabilidade de recibos e evidências imposta pela infraestrutura e não só pelo código.

## 1. Contexto

### 1.1 V1 aposentada e ambiente limpo [D-A1, D-A2, D-A3]

- O owner destruiu todos os recursos AWS da V1, em DEV e HOM: repositórios ECR e imagens, buckets e históricos. A V1 foi uma prova de conceito que cumpriu o papel. O Git da V1 continua como referência só de leitura de código, políticas, padrões de Terraform e definições de imagem.
- A V2 constrói o próprio ambiente do zero e é dona de tudo o que usa. Nenhum dado, imagem, registro, role, trust ou estado da V1 é lido, migrado, importado ou adotado.
- Roles e trusts da V1, o bucket de estado do Terraform da V1 (`712107929769-alric-containers-image-base-tfstate`, us-east-2) e o bucket de analytics (`distroless-sbom-analytics`) são presumidos destruídos e são conferidos por leitura no KI-09 (§9.2) antes de qualquer apply.
- Este lote cobre só DEV: conta `712107929769`, região `us-east-1`. HOM (`248908662184`, `sa-east-1`) fica para a M3-13.
- D5, unidade Python e soak DEV, **confirmados pelo owner em 2026-10-26** (opção A, [#12 §10](https://github.com/alric-corp/alric-containers-image-base-v2/issues/12)): aceitar somente `alric-corp/alric-containers-image-base-v2`, `repository_id` 1424800881, `owner_id` 178685987; unidade Python `python3-14`; soak DEV 0. A frase anterior, que dava a D5 como recomendação pendente, descrevia o retrato de 2026-10-23. A política DEV foi ampliada depois (nove unidades em 2026-11-10, #122; doze em 2026-11-19, D11, #211; ver a CL-08), fora deste contrato. O catálogo de 18 artefatos não define essa seleção. Nenhum identificador da V1 aparece na IaC (§7.3).

### 1.2 O que este contrato cria

| Root | Recursos | Recursos gerenciados no plano |
| --- | --- | --- |
| `infra/bootstrap` | bucket de estado do Terraform e os seus controles | 6 |
| `infra/dev` | bucket de registros; dois buckets de conformidade; 24 repositórios `image-base-<artefato>` e o repositório `distroless-v2-conformance`, cada um com a sua lifecycle policy; nenhuma role IAM: a role única de pipeline (a operator da E-9) não é recurso gerido | 69 |

Cada root lê também `data.aws_caller_identity.current`, que só serve de guarda de conta (§6.5).

### 1.3 O que nunca toca

- Nenhum recurso da V1, mesmo que o KI-09 o encontre vivo: a IaC da V2 não o importa, adota, altera nem apaga. A remoção é decisão do owner (§12, P-10).
- A conta HOM.
- Configurações de nível de conta ou de registry: o bloqueio de acesso público da conta, a configuração de scanning do registry, a política do registry, replicação, pull-through cache, templates de criação de repositório e trails do CloudTrail. O KI-09 só lê essas configurações (§9).
- O provedor OIDC do GitHub da conta: a IaC não o cria nem o gerencia; ele é precondição da trust da E-9 enquanto a role existe (§1.4, E-7; cronologia em §5.2.1). Não o remover enquanto essa dependência existir.
- As identidades do owner e dos agentes e a role única `factory-distroless-pipeline-role`: não são recursos desta IaC, e a IaC não tem variável de principais confiáveis nem cria role IAM. A role única tem ARN nominal literal e preparação IAM externa, feita e mantida pelo owner (§1.4, E-9).
- Nenhum objeto: a IaC não grava registros, estados nem imagens.
- Nenhum nome fora do §3.

### 1.4 Precondições externas (fora da IaC da V2)

| ID | Precondição | Dono | Conferida por |
| --- | --- | --- | --- |
| E-1 | perfil nomeado do owner para o apply, que não é `default` | owner | o próprio owner, no início da sessão (§8.2) |
| E-2 | identidade de leitura do KI-09, indicada pelo owner com as ações do §9.5, distinta do perfil de apply e da role única. A autorização administrativa do Codex não é herdada pelo Kiro nem transforma consultas preliminares do implementador em aceite independente do KI-09 | owner (P-9) | Kiro, I-00 (§9.2); o inventário anterior ao apply e o read-back posterior à role única usam a identidade do owner (§9.5) |
| E-3 | **sem objeto** (emenda da role única, 2026-11-04): não há role de conformidade nem principais IAM confiáveis na IaC. Registro histórico: a precondição listava usuários ou roles IAM exatos para a trust da conformance, com base em [F28]. A role única usa exclusivamente a trust OIDC do §4.6 | — | — |
| E-4 | bloqueio de acesso público no nível da conta | owner | Kiro, leitura (§9.2, I-08) |
| E-5 | configurações do registry ECR (scanning, política, replicação, pull-through cache, templates) | owner (P-4) | Kiro, leitura (§9.2, I-05) |
| E-6 | trails e event data stores do CloudTrail | owner (P-6) | Kiro, leitura (§9.2, I-09) |
| E-7 | provedor preexistente `arn:aws:iam::712107929769:oidc-provider/token.actions.githubusercontent.com`, com `sts.amazonaws.com` em `ClientIDList`; dependência obrigatória da operator, não gerido nem modificado pela IaC | owner (P-10) | Kiro, leitura e comparação (§9.2, I-06) |
| E-8 | qualquer recurso remanescente da V1 | owner (P-10) | Kiro, leitura (§9.2) |
| E-9 | **a role única de pipeline** (decisão do owner de 2026-11-04): a role externa `arn:aws:iam::123456789012:role/factory-distroless-pipeline-role`, recriada na execução B1 em 2026-11-04 e destinada aos workflows da V2 em DEV (promoção, conformidades hospedadas e os posteriores), com os requisitos dos §4.6 a §4.9: trust por GitHub OIDC, path `/`, duração 3600, sem permissions boundary, uma única inline e nenhuma managed policy. Criada e mantida pelo owner, fora do Terraform e do repositório; nenhum JSON de trust ou de permissões é versionado. A cronologia e os limites da evidência de configuração estão em §5.2.1; não constituem prova de assunção OIDC real |

## 2. Lições da V1 aplicadas

| # | Lição | Fonte na V1 | Aplicação nesta CL-10 |
| --- | --- | --- | --- |
| L1 | Build tags expiraram com a pipeline pausada: a única regra de expiração era por idade (7 dias) sobre `tagPatternList ["*"]`, e só `stable` ficava protegida. O teste unitário da V1 fixava essa regra | `V1@87e59b4:infra/ecr/policies/ecr-lifecycle-7-days.json:1-27`; `V1@87e59b4:infra/tests/test_ecr_catalog.py:48-60` | retenção contada em builds, nunca em dias; nenhuma regra `untagged` ou `any` nos `image-base-*`; teste que fixa a política escolhida (§10, P-3) |
| L2 | A exclusão de escritores era só organizacional: escritores externos ficavam fora do lock por role e região | `V1@87e59b4:docs/adr/0005-stable-lifecycle-realinhamento-rfc013.md:87-92`; `V1@87e59b4:docs/adr/0011-release-unit-lifecycle-contract.md:37-43` | **reclassificada pela emenda de 2026-11-04**: com uma role só, a separação entre a escrita de produção e a de conformidade não é feita por identidades distintas; é feita por classes de recurso e prefixos dentro da mesma role (§4.9), e nenhuma credencial isola um workflow de outro (§4.6). Isso não exclui administradores nem estabelece G1 tecnicamente; cada janela nomeia um escritor e uma sessão (§5.1). G1 continua OPEN (M2-08) |
| L3 | IAM e Settings fora do repositório: role central provisionada à mão, política gerenciada editada por passo de operador | `V1@87e59b4:infra/iam/README.md:72-80,88-98`; `V1@87e59b4:infra/s3/permissions.md:1-12` | **reclassificada**: a role única é do owner, fora da IaC, com uma inline e nenhum managed attachment, descrita por requisitos (§4.6 a §4.9) e conferida por read-back do owner (§9.3), sem JSON de trust ou de permissões no repositório; nenhuma dependência de política IAM não identificada (§1.4, E-9) |
| L4 | O job de saúde falhou todos os dias depois de um `review_by` vencido | `V1@87e59b4:policies/operations/health.json:66-75`; `V1@87e59b4:scripts/pipeline/operations/operational_health.py:506-516` | nenhum teste nem verificação da IaC depende da data corrente (§7.3) |
| L5 | Uma trust OIDC larga e esquecida (`github-actions-pipeline`, `repo:AlricDev/*`, `IAMFullAccess`) ficou na conta DEV, fora do código | `V2@0f433f3:docs/engineering/roadmap-v2.md:199` (risco registrado); não está no Git da V1 (`git grep` em `87e59b4` sem ocorrência). NÃO VERIFICADO na conta | o KI-09 procura qualquer trust de `token.actions.githubusercontent.com` e qualquer `AlricDev` antes do apply (§9.2, I-06); a trust operator tem IDs exatos e um único curinga autorizado na branch; nenhuma ampliação implícita a outras identidades (§4.6) |
| L6 | O backend da V1 evitou `us-east-1` porque ali o `CreateBucket` responde 200 para um bucket que o próprio dono já tem | `V1@87e59b4:infra/backend.py:8-9,140-144`; `V1@87e59b4:infra/iam/README.md:66-70` | D-A4 mantém `us-east-1`; o HeadBucket com dono esperado logo antes do apply (KI-09 e owner), o precheck do provider e a regra de nunca adotar fecham o risco (§3.5, §8); namespace account-regional fica como opção (P-8) |
| L7 | Um run hospedado falhou porque o lock file não tinha o checksum Linux | `V1@87e59b4:infra/rehearsal-evidence.md:35-39` | lock com `linux_amd64` e `darwin_arm64`, hashes fixados e testados (§6.7) |
| L8 | A role de dados da V1 não tinha permissões de versão | `V1@87e59b4:policies/aws/factory-distroless-v1.inline-policy.json:166-186` | `s3:ListBucketVersions`, `s3:GetObjectVersion` e `s3:ListBucket` concedidos; sem `s3:ListBucket`, o primeiro `read` de um estado seria 403 e não ausência (§4.7, [F12]) |
| L9 | A ação inválida `ecr:ListImageReferrers` ficou em dois lugares | `V1@87e59b4:infra/lifecycle/main.tf:39-40`; `V1@87e59b4:infra/ecr/policies/ecr-repository-org-pull.json:28-36`; `V1@87e59b4:infra/iam/README.md:105-107` | uma lista de ações por classe de recurso (§4.7 a §4.9), sem teste offline de documento IAM; `ecr:ListImageReferrers` não é ação IAM e não entra na inline ([F35]; §12, P-13) |
| L10 | O Deny de escrita incondicional do release store só cobria a ausência do cabeçalho; o bucket de analytics também recusava um valor diferente de `*` | `V1@87e59b4:infra/lifecycle/main.tf:78-80`; `V1@87e59b4:infra/s3/main.tf:18-40` | os dois Deny, ausência e valor diferente de `*` (§4.5) |
| L11 | Perfis padrão no código (`default`, `revolution-dev`) | `V1@87e59b4:infra/lifecycle/main.tf:14-21` | nenhum perfil no código; `allowed_account_ids` no provider e no backend; guarda de conta testável (§6.2, §6.5); owner com perfil nomeado explícito (§8.2) |
| L12 | Sessões de 3 horas | `V1@87e59b4:infra/lifecycle/main.tf:108,115` | `max_session_duration = 3600` como requisito da role única do owner (§5.6) |
| L13 | Plano binário salvo com SHA-256, apply do plano exato e plano final sem mudanças | `V1@87e59b4:infra/rehearsal-evidence.md:41-49`; `V1@87e59b4:infra/README.md:76-86` | §8 e `infra/tools/verify_plan.py` (§6.9) |
| L14 | Read-back independente com esperado, observado e resultado; ausência provada por código de erro; paginação completa; `NOT_PROVEN` explícito | `V1@87e59b4:infra/readback.py:1-180`; `V1@87e59b4:infra/s3/readback.py:1-163`; `V1@87e59b4:infra/s3/README.md:88-116` | formato do KI-09 (§9.4) |
| L15 | Módulo de terceiros (`terraform-aws-modules/ecr` 3.2.0) e restrições `>=` no provider | `V1@87e59b4:infra/ecr/main.tf:3-6`; `V1@87e59b4:infra/ecr/versions.tf:1-10` | recursos nativos e provider exato (§6.2) |
| L16 | Política de pull da organização nos repositórios | `V1@87e59b4:infra/ecr/policies/ecr-repository-org-pull.json:1-39` | nenhuma política de repositório em DEV (§10) |

## 3. Inventário exato dos recursos

### 3.1 Convenções [D-A2, D-A4, D-A8]

- Conta `712107929769`, região `us-east-1`, partição `aws`. Nenhum recurso tem o argumento `region` por recurso: vale a região do provider.
- Os nomes físicos são exatamente os da D-A4. Os ARNs usados em políticas são montados a partir desses nomes, como texto literal, para serem conhecidos no plano (com provider simulado, ARNs computados são desconhecidos no plano, [F21] VERIFICADO): `arn:aws:s3:::<bucket>`, `arn:aws:ecr:us-east-1:712107929769:repository/<nome>`, `arn:aws:iam::712107929769:role/<nome>`.
- Os 24 artefatos vêm só de `infra/catalog/artifacts.json` (§6.6), lido com `jsondecode(file(...))`.
- Tags pelo argumento `tags` de cada recurso, nunca por `default_tags` do provider: os testes conferem o valor configurado, e `tags_all` é desconhecido no plano simulado ([F21], VERIFICADO). Base `T`: `ManagedBy = "Terraform"`, `Repository = "alric-corp/alric-containers-image-base-v2"`, `Root = "infra/bootstrap"` ou `"infra/dev"`, `Environment = "DEV"`. Cada recurso acrescenta `Purpose`; os `image-base-*` acrescentam também `Artifact = "<artefato>"`.
- `lifecycle { prevent_destroy = true }` em todo bucket e em todo repositório ECR. `force_destroy = false` nos buckets e `force_delete = false` nos repositórios.
- Nenhum `bucket_namespace` é configurado: vale o padrão `global` da D-A4 ([F22], VERIFICADO no esquema do provider 6.70.0). Nenhum `expected_bucket_owner` nos recursos S3: o argumento está depreciado no 6.70.0 ([F22], VERIFICADO).

### 3.2 Root `infra/bootstrap`

| Tipo | Endereço Terraform | Nome físico | Onde | Configuração |
| --- | --- | --- | --- | --- |
| `data aws_caller_identity` | `data.aws_caller_identity.current` | — | root | `postcondition`: `self.account_id == "712107929769"` |
| `aws_s3_bucket` | `module.state_bucket.aws_s3_bucket.this` | `712107929769-distroless-v2-tfstate` | `modules/s3-bucket` | `force_destroy = false`, `object_lock_enabled = false`, `prevent_destroy`, tags `T` + `Purpose = "terraform-state"` |
| `aws_s3_bucket_ownership_controls` | `module.state_bucket.aws_s3_bucket_ownership_controls.this` | o bucket acima | `modules/s3-bucket` | `object_ownership = "BucketOwnerEnforced"` |
| `aws_s3_bucket_public_access_block` | `module.state_bucket.aws_s3_bucket_public_access_block.this` | idem | `modules/s3-bucket` | os quatro bloqueios `true` |
| `aws_s3_bucket_server_side_encryption_configuration` | `module.state_bucket.aws_s3_bucket_server_side_encryption_configuration.this` | idem | `modules/s3-bucket` | `sse_algorithm = "AES256"`, `bucket_key_enabled = false`, `blocked_encryption_types = ["SSE-C"]` |
| `aws_s3_bucket_versioning` | `module.state_bucket.aws_s3_bucket_versioning.this[0]` | idem | `modules/s3-bucket` | `status = "Enabled"` |
| `aws_s3_bucket_policy` | `module.state_bucket.aws_s3_bucket_policy.this` | idem | `modules/s3-bucket` | documento do §4.2, aplicado depois de todos os controles (`depends_on`) |

Sem lifecycle, sem Object Lock, sem replicação, sem logging. O estado deste root fica em `bootstrap/terraform.tfstate` dentro do próprio bucket, depois da migração (§8.4).

Endereços gerenciados, exatamente o conteúdo de `infra/bootstrap/tests/expected/plan-addresses.txt`:

```text
module.state_bucket.aws_s3_bucket.this
module.state_bucket.aws_s3_bucket_ownership_controls.this
module.state_bucket.aws_s3_bucket_policy.this
module.state_bucket.aws_s3_bucket_public_access_block.this
module.state_bucket.aws_s3_bucket_server_side_encryption_configuration.this
module.state_bucket.aws_s3_bucket_versioning.this[0]
```

### 3.3 Root `infra/dev`

Buckets (três chamadas de `modules/s3-bucket`):

| Chamada | Nome físico | Versionamento | Lifecycle | Política | Tags extras |
| --- | --- | --- | --- | --- | --- |
| `module.records_bucket` | `712107929769-distroless-v2-records-dev` | `Enabled` | nenhuma regra (D-A5) | §4.3 | `Purpose = "records"` |
| `module.conformance_bucket` | `712107929769-distroless-v2-conformance-dev` | `Enabled` | `DISPOSABLE_1_DAY` (abaixo) | §4.4 | `Purpose = "conformance"` |
| `module.conformance_unversioned_bucket` | `712107929769-distroless-v2-conformance-unversioned-dev` | nunca configurado: nenhum `aws_s3_bucket_versioning` | `DISPOSABLE_1_DAY` | §4.4 | `Purpose = "conformance-unversioned"` |

Cada chamada cria os mesmos recursos do §3.2 (bucket, ownership, public access block, criptografia e política, com os mesmos valores), mais:

| Recurso | `records_bucket` | `conformance_bucket` | `conformance_unversioned_bucket` |
| --- | --- | --- | --- |
| `aws_s3_bucket_versioning.this[0]` | sim, `Enabled` | sim, `Enabled` | **não existe** |
| `aws_s3_bucket_lifecycle_configuration.this[0]` | **não existe** | regras A e B | regra A' |

- Regra A, `id = "expire-after-1-day"`, `status = "Enabled"`, `filter {}` (o bucket inteiro): `expiration { days = 1 }`, `noncurrent_version_expiration { noncurrent_days = 1 }`, `abort_incomplete_multipart_upload { days_after_initiation = 1 }`.
- Regra B, `id = "remove-expired-delete-markers"`, `status = "Enabled"`, `filter {}`: `expiration { expired_object_delete_marker = true }`. Fica separada porque uma regra não aceita `Days` e `ExpiredObjectDeleteMarker` juntos ([F18], VERIFICADO).
- Regra A', só no bucket nunca versionado: a regra A sem `noncurrent_version_expiration`.
- A lifecycle do bucket versionado depende do versionamento (`depends_on`), como pede a documentação do provider ([F22], VERIFICADO). Idades são arredondadas para a meia-noite UTC seguinte, então um objeto de teste vive de 1 a 2 dias ([F18], VERIFICADO).

Repositórios (chamadas de `modules/ecr-repository`):

| Chamada | Nome físico | Recursos | Lifecycle policy | Tags extras |
| --- | --- | --- | --- | --- |
| `module.image_base_repository["<artefato>"]`, `for_each = toset(local.artifacts)`, 24 instâncias | `image-base-<artefato>` | `aws_ecr_repository.this`, `aws_ecr_lifecycle_policy.this` | `infra/dev/policies/ecr-lifecycle-image-base.json` (§10) | `Purpose = "image-base"`, `Artifact = "<artefato>"` |
| `module.conformance_repository` | `distroless-v2-conformance` | idem | `infra/dev/policies/ecr-lifecycle-conformance.json` (§10) | `Purpose = "conformance"` |

Configuração de todo repositório, fixa no módulo: `image_tag_mutability = "IMMUTABLE_WITH_EXCLUSION"`, exatamente um `image_tag_mutability_exclusion_filter { filter = "stable", filter_type = "WILDCARD" }`, `encryption_configuration { encryption_type = "AES256" }`, `image_scanning_configuration { scan_on_push = true }`, `force_delete = false`, `prevent_destroy`. A lifecycle policy usa `repository = aws_ecr_repository.this.name`. Nenhuma `aws_ecr_repository_policy`.

Role IAM: **nenhuma**. Desde a emenda de 2026-11-04 o Terraform deixa de criar roles IAM: não há `modules/iam-role`, `module.conformance_role`, `aws_iam_role*` nem `aws_iam_role_policies_exclusive` neste root. Registro histórico: a versão anterior criava a role `distroless-v2-dev-conformance` (4 recursos, trust e inline do antigo §4.6 e §4.8); essa premissa foi retirada.

**Role única de pipeline (externa):** `arn:aws:iam::123456789012:role/factory-distroless-pipeline-role` é um ARN nominal literal, a operator da E-9. Não há `module.operator_role`, recurso IAM, import ou data source IAM para ela. O owner a cria e mantém fora da IaC e do repositório: path `/`, duração máxima 3600, sem boundary neste lote, exatamente uma inline com o nome da role, zero políticas gerenciadas. O conteúdo dessa inline e da trust é definido **por requisitos** (§4.6 a §4.9), não por documento: nenhum JSON de trust ou de permissões é versionado, nem como fixture. O Terraform não promete detectar ou corrigir seu drift; a conferência é o read-back do owner (§9.3). Tags externas: `Repository = "alric-corp/alric-containers-image-base-v2"`, `Environment = "DEV"`, `Purpose = "operator"`, `ManagedBy = "Manual"`; sem `Root` Terraform. As tags não são requisito da trust nem das permissões.

O root também tem `data.aws_caller_identity.current`, com a mesma `postcondition` do §3.2.

Total do plano: 6 + 7 + 6 recursos de buckets, 48 dos `image-base-*` e 2 do repositório de conformidade, ou seja, **69** recursos gerenciados (57 até a D11 do owner, de 2026-11-19, no #211, que acrescentou os 12 de `go1-27`, `nodejs26` e `python3-15`, cada um com o `-dev`; 53 até a decisão do owner de 2026-11-10, que acrescentou os 4 de `python3-13-dev` e `python3-14-dev`; antes, 57 até a emenda, que tirou os 4 da role de conformidade). Derivação: 19 + 48 + 2 = 69, igual ao número de linhas da lista abaixo; a fatia de implementação a confirma pelo plano. Endereços exatos, o conteúdo de `infra/dev/tests/expected/plan-addresses.txt` (§6.9):

```text
module.conformance_bucket.aws_s3_bucket.this
module.conformance_bucket.aws_s3_bucket_lifecycle_configuration.this[0]
module.conformance_bucket.aws_s3_bucket_ownership_controls.this
module.conformance_bucket.aws_s3_bucket_policy.this
module.conformance_bucket.aws_s3_bucket_public_access_block.this
module.conformance_bucket.aws_s3_bucket_server_side_encryption_configuration.this
module.conformance_bucket.aws_s3_bucket_versioning.this[0]
module.conformance_repository.aws_ecr_lifecycle_policy.this
module.conformance_repository.aws_ecr_repository.this
module.conformance_unversioned_bucket.aws_s3_bucket.this
module.conformance_unversioned_bucket.aws_s3_bucket_lifecycle_configuration.this[0]
module.conformance_unversioned_bucket.aws_s3_bucket_ownership_controls.this
module.conformance_unversioned_bucket.aws_s3_bucket_policy.this
module.conformance_unversioned_bucket.aws_s3_bucket_public_access_block.this
module.conformance_unversioned_bucket.aws_s3_bucket_server_side_encryption_configuration.this
module.image_base_repository["dotnet10"].aws_ecr_lifecycle_policy.this
module.image_base_repository["dotnet10"].aws_ecr_repository.this
module.image_base_repository["dotnet10-dev"].aws_ecr_lifecycle_policy.this
module.image_base_repository["dotnet10-dev"].aws_ecr_repository.this
module.image_base_repository["go1-25"].aws_ecr_lifecycle_policy.this
module.image_base_repository["go1-25"].aws_ecr_repository.this
module.image_base_repository["go1-25-dev"].aws_ecr_lifecycle_policy.this
module.image_base_repository["go1-25-dev"].aws_ecr_repository.this
module.image_base_repository["go1-26"].aws_ecr_lifecycle_policy.this
module.image_base_repository["go1-26"].aws_ecr_repository.this
module.image_base_repository["go1-26-dev"].aws_ecr_lifecycle_policy.this
module.image_base_repository["go1-26-dev"].aws_ecr_repository.this
module.image_base_repository["go1-27"].aws_ecr_lifecycle_policy.this
module.image_base_repository["go1-27"].aws_ecr_repository.this
module.image_base_repository["go1-27-dev"].aws_ecr_lifecycle_policy.this
module.image_base_repository["go1-27-dev"].aws_ecr_repository.this
module.image_base_repository["java21"].aws_ecr_lifecycle_policy.this
module.image_base_repository["java21"].aws_ecr_repository.this
module.image_base_repository["java21-dev"].aws_ecr_lifecycle_policy.this
module.image_base_repository["java21-dev"].aws_ecr_repository.this
module.image_base_repository["java25"].aws_ecr_lifecycle_policy.this
module.image_base_repository["java25"].aws_ecr_repository.this
module.image_base_repository["java25-dev"].aws_ecr_lifecycle_policy.this
module.image_base_repository["java25-dev"].aws_ecr_repository.this
module.image_base_repository["nodejs22"].aws_ecr_lifecycle_policy.this
module.image_base_repository["nodejs22"].aws_ecr_repository.this
module.image_base_repository["nodejs22-dev"].aws_ecr_lifecycle_policy.this
module.image_base_repository["nodejs22-dev"].aws_ecr_repository.this
module.image_base_repository["nodejs24"].aws_ecr_lifecycle_policy.this
module.image_base_repository["nodejs24"].aws_ecr_repository.this
module.image_base_repository["nodejs24-dev"].aws_ecr_lifecycle_policy.this
module.image_base_repository["nodejs24-dev"].aws_ecr_repository.this
module.image_base_repository["nodejs26"].aws_ecr_lifecycle_policy.this
module.image_base_repository["nodejs26"].aws_ecr_repository.this
module.image_base_repository["nodejs26-dev"].aws_ecr_lifecycle_policy.this
module.image_base_repository["nodejs26-dev"].aws_ecr_repository.this
module.image_base_repository["python3-13"].aws_ecr_lifecycle_policy.this
module.image_base_repository["python3-13"].aws_ecr_repository.this
module.image_base_repository["python3-13-dev"].aws_ecr_lifecycle_policy.this
module.image_base_repository["python3-13-dev"].aws_ecr_repository.this
module.image_base_repository["python3-14"].aws_ecr_lifecycle_policy.this
module.image_base_repository["python3-14"].aws_ecr_repository.this
module.image_base_repository["python3-14-dev"].aws_ecr_lifecycle_policy.this
module.image_base_repository["python3-14-dev"].aws_ecr_repository.this
module.image_base_repository["python3-15"].aws_ecr_lifecycle_policy.this
module.image_base_repository["python3-15"].aws_ecr_repository.this
module.image_base_repository["python3-15-dev"].aws_ecr_lifecycle_policy.this
module.image_base_repository["python3-15-dev"].aws_ecr_repository.this
module.records_bucket.aws_s3_bucket.this
module.records_bucket.aws_s3_bucket_ownership_controls.this
module.records_bucket.aws_s3_bucket_policy.this
module.records_bucket.aws_s3_bucket_public_access_block.this
module.records_bucket.aws_s3_bucket_server_side_encryption_configuration.this
module.records_bucket.aws_s3_bucket_versioning.this[0]
```

### 3.4 Saídas

| Root | Saída | Valor |
| --- | --- | --- |
| `bootstrap` | `state_bucket` | `{ name = "712107929769-distroless-v2-tfstate", arn = "arn:aws:s3:::712107929769-distroless-v2-tfstate" }` |
| `dev` | `buckets` | `{ records, conformance, conformance_unversioned }`, os três nomes |
| `dev` | `repositories` | `{ image_base = { <artefato> = "image-base-<artefato>" }, conformance = "distroless-v2-conformance" }` |

São os nomes que a composição (CL-09) e o KI-08 (CL-11) usam. A saída `roles` deixa de existir: não há role gerida, e o ARN da role única é o literal da E-9 (§1.4), que nenhuma saída do Terraform devolve nem valida. Nenhuma saída é sensível.

### 3.5 Fatos de plataforma que o inventário respeita

| Fato | Fonte | Consequência aqui |
| --- | --- | --- |
| Depois de habilitado, o versionamento nunca volta a "nunca habilitado"; só pode ser suspenso | [F9] VERIFICADO | o bucket nunca versionado não tem recurso de versionamento, e a política dele recusa `s3:PutBucketVersioning` (§4.4) |
| Destruir um `aws_s3_bucket_versioning` suspende o versionamento; `Disabled` só serve para criar ou importar | [F11] VERIFICADO | o verificador de plano recusa qualquer ação que não seja `create` ou `no-op` (§6.9); as políticas recusam `s3:PutBucketVersioning` depois da criação |
| Depois do primeiro `Enabled`, a mudança leva até 15 minutos para se propagar, e leituras podem dar 404 `NoSuchKey` nesse intervalo | [F10] VERIFICADO | 15 minutos de espera antes da migração do estado e antes de qualquer escrita de teste (§8.4, §8.6) |
| Em `us-east-1`, `CreateBucket` responde 200 para um bucket que o próprio dono já tem; nomes globais podem ser recriados por outra conta; o provider 6.70.0 procura o bucket antes de criar, sem atomicidade | [F16] VERIFICADO | HeadBucket com `--expected-bucket-owner` logo antes de cada apply, 404 obrigatório (§8.3, §8.5, §9.2); um nome existente nunca é adotado |
| Bucket novo já nasce com `BucketOwnerEnforced`, SSE-S3 e SSE-C bloqueado, e com o bloqueio de acesso público ligado | [F15]: os três primeiros VERIFICADOS (SSE-C bloqueado desde abril de 2026); o bloqueio de acesso público, PROVÁVEL | os quatro controles são declarados mesmo assim, para que plano, testes e read-back tenham valor esperado explícito |
| A criptografia de um repositório ECR não muda depois de criado | [F33] VERIFICADO | `AES256` desde a criação; mudar exigiria substituir o repositório, o que `prevent_destroy` impede |
| Uma lifecycle do S3 não usa `DeleteObject` e ignora Deny de política | [F7] VERIFICADO | nenhuma lifecycle no bucket de registros, e a política dele recusa `s3:PutLifecycleConfiguration` (§4.3) |
| O root da conta sempre pode ler, gravar e apagar a política de um bucket | [F8] VERIFICADO | os Deny restringem a role única, que não pode mudar a política do bucket (nenhum Allow de `s3:PutBucketPolicy` ou `s3:DeleteBucketPolicy`, nem por curinga: DEC-14(a), §4.4 e §4.9). Qualquer principal com `s3:PutBucketPolicy`/`s3:DeleteBucketPolicy`, inclusive administradores, pode retirar esses Deny; o root sempre preserva esse acesso. Isto não é WORM; Object Lock fica adiado (§11) |
| Sem `s3:ListBucket`, `GetObject` de chave ausente responde 403, não 404 | [F12] VERIFICADO | `s3:ListBucket` na role única, em toda classe com leitura (§4.7 a §4.9) |

## 4. Políticas exatas e permissões

### 4.1 Regras comuns

- **Conteúdo exato.** Cada documento de **bucket** abaixo (§4.2 a §4.5) é exato no conteúdo: Sids, ordem dos statements, ações, recursos e condições. O Terraform gera esses documentos com `jsonencode` sobre `locals` montados de nomes literais (§6.5). A role única **não** tem documento versionado: a trust e a inline dela são definidas por requisitos (§4.6 a §4.9), criadas e mantidas pelo owner, e conferidas por read-back (§9.3). Nenhum JSON de trust ou de permissões de role entra no repositório, em fixture ou na evidência. `data "aws_iam_policy_document"` não é usado: com provider simulado, o atributo `json` dele é um texto aleatório ([F21], VERIFICADO).
- **Listas.** `Action` e `Resource` são listas nas políticas de bucket. `Principal` é `"*"` nos buckets. Os testes dos fixtures de bucket comparam a forma publicada com `jsondecode`, sensível à ordem das listas; só a comparação de respostas AWS admite as equivalências abaixo.
- **Fixtures.** Cada documento de bucket também é um arquivo de teste, no caminho indicado em cada bloco, gravado como `json.dumps(documento, indent=2) + "\n"` (ASCII, sem chave repetida). Os blocos abaixo usam outra quebra de linha só para leitura; o conteúdo é o mesmo.
- **Comparação com a AWS.** O que a AWS devolve, no read-back (§9.3) ou num plano depois do apply (§6.9), é comparado de forma canônica: um escalar vale como lista de um item; a ordem de `Action`, `NotAction`, `Resource`, `NotResource`, dos identificadores em `Principal` e dos valores de cada chave de `Condition` não importa; statements são casados pelo `Sid`, que não pode faltar ou se repetir. A canonicalização não descarta campos, operadores, condições ou statements adicionais: qualquer conteúdo extra reprova. Para a role única, a comparação é a do §4.10 (requisitos, não documento).
- **Tamanhos.** O limite de política de bucket é 20 KB; de políticas inline somadas por role, 10.240 caracteres; de trust, 2.048 por padrão, ajustável até 8.192 ([F27], VERIFICADO). A CO-06 mede as políticas de bucket finais e informa os tamanhos no relatório. O tamanho da inline da role única é limite do owner: o read-back a registra como parte da evidência (§9.3) e a reprova se passar de 10.240 caracteres.
- **Ações.** Todo nome de ação foi conferido nos dados do gerador de políticas da AWS ([F35], VERIFICADO); `ecr:ListImageReferrers` não existe como ação IAM. A operação de API `ListImageReferrers` é autorizada por `ecr:BatchGetImage`, entre outras ações, e essa ação já consta na TE-3; não se acrescenta permissão por inferência (§4.8; decisão do owner #20, comentário 6641290984).

### 4.2 Bucket de estado `712107929769-distroless-v2-tfstate`

Fixture: `infra/bootstrap/tests/expected/state-bucket-policy.json`.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "DenyInsecureTransport", "Effect": "Deny", "Principal": "*", "Action": ["s3:*"],
      "Resource": ["arn:aws:s3:::712107929769-distroless-v2-tfstate", "arn:aws:s3:::712107929769-distroless-v2-tfstate/*"],
      "Condition": {"Bool": {"aws:SecureTransport": "false"}}
    },
    {
      "Sid": "DenyVersioningChange", "Effect": "Deny", "Principal": "*", "Action": ["s3:PutBucketVersioning"],
      "Resource": ["arn:aws:s3:::712107929769-distroless-v2-tfstate"]
    },
    {
      "Sid": "DenyLifecycleConfiguration", "Effect": "Deny", "Principal": "*", "Action": ["s3:PutLifecycleConfiguration"],
      "Resource": ["arn:aws:s3:::712107929769-distroless-v2-tfstate"]
    }
  ]
}
```

- O bucket de estado **não** tem Deny de escrita condicional: o Terraform grava o estado sem `If-None-Match` e apaga o arquivo `.tflock` a cada operação ([F19], VERIFICADO no código do Terraform v1.15.8 citado pela pesquisa). Também não tem Deny de exclusão, pela mesma razão.
- A role única não tem nenhuma permissão neste bucket (proibição conferida no read-back, §4.9 e §9.3). Só o owner, com o perfil de apply, e a identidade de leitura do KI-09 o acessam.

### 4.3 Bucket de registros `712107929769-distroless-v2-records-dev` [D-A5]

Fixture: `infra/dev/tests/expected/records-bucket-policy.json`.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "DenyInsecureTransport", "Effect": "Deny", "Principal": "*", "Action": ["s3:*"],
      "Resource": ["arn:aws:s3:::712107929769-distroless-v2-records-dev", "arn:aws:s3:::712107929769-distroless-v2-records-dev/*"],
      "Condition": {"Bool": {"aws:SecureTransport": "false"}}
    },
    {
      "Sid": "DenyUnconditionalRecordWrite", "Effect": "Deny", "Principal": "*", "Action": ["s3:PutObject"],
      "Resource": ["arn:aws:s3:::712107929769-distroless-v2-records-dev/v2/*/receipts/*", "arn:aws:s3:::712107929769-distroless-v2-records-dev/v2/*/evidence/*",
                   "arn:aws:s3:::712107929769-distroless-v2-records-dev/v2/*/releases/*", "arn:aws:s3:::712107929769-distroless-v2-records-dev/v2/*/approvals/*"],
      "Condition": {"Null": {"s3:if-none-match": "true"}}
    },
    {
      "Sid": "DenyRecordWriteWithOtherCondition", "Effect": "Deny", "Principal": "*", "Action": ["s3:PutObject"],
      "Resource": ["arn:aws:s3:::712107929769-distroless-v2-records-dev/v2/*/receipts/*", "arn:aws:s3:::712107929769-distroless-v2-records-dev/v2/*/evidence/*",
                   "arn:aws:s3:::712107929769-distroless-v2-records-dev/v2/*/releases/*", "arn:aws:s3:::712107929769-distroless-v2-records-dev/v2/*/approvals/*"],
      "Condition": {"Null": {"s3:if-none-match": "false"}, "StringNotEquals": {"s3:if-none-match": "*"}}
    },
    {
      "Sid": "DenyRecordDeletion", "Effect": "Deny", "Principal": "*", "Action": ["s3:DeleteObject", "s3:DeleteObjectVersion"],
      "Resource": ["arn:aws:s3:::712107929769-distroless-v2-records-dev/v2/*"]
    },
    {
      "Sid": "DenyVersioningChange", "Effect": "Deny", "Principal": "*", "Action": ["s3:PutBucketVersioning"],
      "Resource": ["arn:aws:s3:::712107929769-distroless-v2-records-dev"]
    },
    {
      "Sid": "DenyLifecycleConfiguration", "Effect": "Deny", "Principal": "*", "Action": ["s3:PutLifecycleConfiguration"],
      "Resource": ["arn:aws:s3:::712107929769-distroless-v2-records-dev"]
    }
  ]
}
```

| Statement | O que recusa | Origem |
| --- | --- | --- |
| `DenyInsecureTransport` | qualquer requisição sem TLS | D-A5; exemplo da AWS [F5] |
| `DenyUnconditionalRecordWrite` | `PutObject` sem `If-None-Match` em recibos, evidências, releases e aprovações | D-A5; forma do §4.5; `releases/` e `approvals/` pelo recorte DEV da CL-12, aplicados em 2026-11-07 |
| `DenyRecordWriteWithOtherCondition` | `PutObject` com `If-None-Match` diferente de `*` nesses prefixos | lição L10; [P-5] |
| `DenyRecordDeletion` | `DeleteObject` e `DeleteObjectVersion` em `v2/*`, para todo principal; `DeleteObjects` exige `s3:DeleteObject` por chave e também é recusado ([F6], VERIFICADO) | D-A5 |
| `DenyVersioningChange` | `PutBucketVersioning`: o versionamento nunca é suspenso (G2 §8.1, item 9, D8h) | [P-5] |
| `DenyLifecycleConfiguration` | `PutLifecycleConfiguration`: nenhuma expiração sob `v2/` (D-A5) pode ser criada enquanto o Deny estiver instalado ([F7], VERIFICADO); um administrador com poder de alterar/apagar a política pode retirá-lo (§3.5) | [P-5] |

`v2/*/state/*` é mutável por desenho e **não** está nos dois Deny de escrita condicional (CL-07 §A.2), mas está no Deny de exclusão. Sem Object Lock em DEV (D-A5). Eventos de dados do S3 desligados (D-A5, P-6).

### 4.4 Buckets de conformidade [D-A6]

Fixture do bucket versionado: `infra/dev/tests/expected/conformance-bucket-policy.json`.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "DenyInsecureTransport", "Effect": "Deny", "Principal": "*", "Action": ["s3:*"],
      "Resource": ["arn:aws:s3:::712107929769-distroless-v2-conformance-dev", "arn:aws:s3:::712107929769-distroless-v2-conformance-dev/*"],
      "Condition": {"Bool": {"aws:SecureTransport": "false"}}
    },
    {
      "Sid": "DenyUnconditionalRecordWrite", "Effect": "Deny", "Principal": "*", "Action": ["s3:PutObject"],
      "Resource": ["arn:aws:s3:::712107929769-distroless-v2-conformance-dev/runs/*/v2/*/receipts/*", "arn:aws:s3:::712107929769-distroless-v2-conformance-dev/runs/*/v2/*/evidence/*"],
      "Condition": {"Null": {"s3:if-none-match": "true"}}
    },
    {
      "Sid": "DenyRecordWriteWithOtherCondition", "Effect": "Deny", "Principal": "*", "Action": ["s3:PutObject"],
      "Resource": ["arn:aws:s3:::712107929769-distroless-v2-conformance-dev/runs/*/v2/*/receipts/*", "arn:aws:s3:::712107929769-distroless-v2-conformance-dev/runs/*/v2/*/evidence/*"],
      "Condition": {"Null": {"s3:if-none-match": "false"}, "StringNotEquals": {"s3:if-none-match": "*"}}
    },
    {
      "Sid": "DenyVersioningChange", "Effect": "Deny", "Principal": "*", "Action": ["s3:PutBucketVersioning"],
      "Resource": ["arn:aws:s3:::712107929769-distroless-v2-conformance-dev"]
    }
  ]
}
```

Fixture do bucket nunca versionado: `infra/dev/tests/expected/conformance-unversioned-bucket-policy.json`.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "DenyInsecureTransport", "Effect": "Deny", "Principal": "*", "Action": ["s3:*"],
      "Resource": ["arn:aws:s3:::712107929769-distroless-v2-conformance-unversioned-dev", "arn:aws:s3:::712107929769-distroless-v2-conformance-unversioned-dev/*"],
      "Condition": {"Bool": {"aws:SecureTransport": "false"}}
    },
    {
      "Sid": "DenyUnconditionalRecordWrite", "Effect": "Deny", "Principal": "*", "Action": ["s3:PutObject"],
      "Resource": ["arn:aws:s3:::712107929769-distroless-v2-conformance-unversioned-dev/runs/*/v2/*/receipts/*", "arn:aws:s3:::712107929769-distroless-v2-conformance-unversioned-dev/runs/*/v2/*/evidence/*"],
      "Condition": {"Null": {"s3:if-none-match": "true"}}
    },
    {
      "Sid": "DenyRecordWriteWithOtherCondition", "Effect": "Deny", "Principal": "*", "Action": ["s3:PutObject"],
      "Resource": ["arn:aws:s3:::712107929769-distroless-v2-conformance-unversioned-dev/runs/*/v2/*/receipts/*", "arn:aws:s3:::712107929769-distroless-v2-conformance-unversioned-dev/runs/*/v2/*/evidence/*"],
      "Condition": {"Null": {"s3:if-none-match": "false"}, "StringNotEquals": {"s3:if-none-match": "*"}}
    },
    {
      "Sid": "DenyVersioningChange", "Effect": "Deny", "Principal": "*", "Action": ["s3:PutBucketVersioning"],
      "Resource": ["arn:aws:s3:::712107929769-distroless-v2-conformance-unversioned-dev"]
    }
  ]
}
```

- O Deny de escrita condicional fica espelhado sob `runs/*/v2/*/receipts/*` e `runs/*/v2/*/evidence/*`, para que o KI-08 observe a própria política (D-A6). O prefixo de base dos testes hospedados é `runs/<janela>/` (CL-11 §4.2 e §9.4); como `*` abrange `/` ([F3]), os dois Deny valem para qualquer janela sob `runs/`.
- Exclusões são permitidas (os testes criam marcadores), e as lifecycles do §3.3 limpam tudo em 1 a 2 dias.
- `DenyVersioningChange` nos dois buckets de conformidade é proposta deste contrato [P-5]: no versionado, impede a suspensão; no nunca versionado, impede um versionamento irreversível ([F9], VERIFICADO).

### 4.5 A condição de escrita condicional

- As chaves de condição são `s3:if-none-match` e `s3:if-match`. A documentação usa `s3:ObjectCreationOperation` **para isentar** `CreateMultipartUpload`, `UploadPart` e `UploadPartCopy`, que não aceitam cabeçalhos condicionais; com a política que impõe a escrita condicional, `CopyObject` sem o cabeçalho recebe 403 e com o cabeçalho, 501 ([F1], VERIFICADO, lido nesta redação).
- `Null` com `"true"` casa quando a chave não existe no contexto da requisição; com `"false"`, quando existe ([F4], VERIFICADO).
- A AWS documenta só o valor `*` para `If-None-Match` ([F2], VERIFICADO); o que o S3 faz com outro valor não está documentado (NÃO VERIFICADO). Por isso o segundo Deny recusa um valor presente diferente de `*`; `StringNotEquals` compara sem curinga.
- **Escolha [D-A5]: `Null` sem `s3:ObjectCreationOperation`.** Mais estrita que o exemplo 2 da AWS: também recusa o início de multipart e a cópia nesses prefixos. O transporte da V2 só usa `PutObject` simples (CL-11), e os registros têm menos de 1 KB. A forma com `Bool s3:ObjectCreationOperation = "true"` (a do bucket de analytics da V1) só seria necessária para permitir multipart, o que este contrato não quer.
- Efeito esperado nos prefixos protegidos, a confirmar no KI-08: `PutObject` sem cabeçalho, 403 por Deny explícito; com `*`, a política deixa passar e o S3 decide (200 ou 412); com outro valor, 403; `CreateMultipartUpload` e `CopyObject`, 403. É PROVÁVEL pelas fontes acima e precisa de observação hospedada.
- `*` num ARN de recurso casa qualquer sequência, inclusive `/` ([F3], VERIFICADO): `v2/*/receipts/*` cobre `v2/DEV/receipts/go1-26/op-promote-r200-a1.json`. Nenhuma chave de estado (`v2/<ENV>/state/<artefato>.json`) contém `/receipts/`, `/evidence/`, `/releases/` ou `/approvals/`; o teste Python prova isso para os 18 artefatos, as 9 unidades e os dois ambientes (§7.3).

### 4.6 Trust da role única (requisitos) [D-A7]

A role única (E-9) é assumida só por GitHub OIDC. Esta seção define **requisitos**, não um documento: o owner escreve e mantém a trust fora do repositório (§1.4, E-9), e nenhum JSON de trust é versionado, nem como fixture. Cada requisito diz o que ele cobre e o que **não** cobre, e como o read-back o confere (§9.3, mapa em §4.10).

**Registro histórico (retirado pela emenda de 2026-11-04).** A versão anterior definia duas trusts distintas: uma da role de conformidade gerida pelo Terraform, para principais IAM exatos com `sts:RoleSessionName` `kiro-*` (variável `trusted_principal_arns`, fixture fictício com `test-kiro-agent`, P-1 e P-2), e a da operator. A da conformidade deixou de existir com a role dela; ficou só a da operator, agora única.

| ID | Requisito da trust | Cobre | Não cobre |
| --- | --- | --- | --- |
| T-R1 | só a ação `sts:AssumeRoleWithWebIdentity`; nenhuma outra ação de assunção (`sts:AssumeRole`, `sts:TagSession`, `sts:SetSourceIdentity`) | que nenhum principal IAM local nem `source_profile` assume a role | o que um administrador da conta pode fazer com a própria autoridade IAM |
| T-R2 | um único principal federado: o provedor OIDC `token.actions.githubusercontent.com` preexistente da conta DEV (E-7) | que o emissor é o do GitHub e o provedor é o declarado | a existência, os thumbprints ou o `ClientIDList` do provedor, que são do I-06 (§9.2) |
| T-R3 | condição de audience: o valor `sts.amazonaws.com`, por igualdade exata | que o token foi emitido para o STS | a identidade do chamador, que vem do `sub` |
| T-R4 | condição de `sub`: os nomes e os IDs imutáveis do owner e do repositório (`alric-corp@178685987`, `alric-containers-image-base-v2@1424800881`) e o prefixo `ref:refs/heads/`, com **um único `*`**, depois de `refs/heads/` (decisão de permitir qualquer branch). Sem curinga nos IDs, no nome da organização ou no do repositório | que só jobs do repositório com esses IDs, numa branch, obtêm credenciais | tags, pull requests e contextos `environment:*`, que não são subjects da trust; o que protege a branch; quem pode criar uma branch |
| T-R5 | nenhuma condição de nome de sessão, de `job_workflow_ref`, de GitHub Environment nem de outra claim | que a trust é a da DEC-37, no formato padrão imutável (`use_default=true`, `use_immutable_subject=true`, relido pelo Codex) | **qualquer distinção de workflow**: a trust não sabe qual workflow pede a role |
| T-R6 | nenhuma chave de claim não contratada para satisfazer um teste | que a trust não ganha restrição implícita | — |

Limites que a emenda declara, porque o texto não os pode esconder:

1. **A trust não distingue o workflow.** Com o template padrão do subject, qualquer job do repositório que rode numa branch e tenha `id-token: write` pode assumir a role, e a obtém com **todas as classes de permissão** do §4.7 a §4.9 (promoção, registro de release e aprovação, publicação, assinatura com o token da X-1, conformidades e teste ECR). Uma restrição adicional entre workflows exigiria mudar o template do subject nas Settings do repositório ou uma claim a mais; isso é decisão futura do owner e **não** está nesta emenda (§12, P-14).
2. **O nome da sessão não é controle.** É rótulo de auditoria, escolhido pelo job (2 a 64 caracteres), e vai para `provenance.operator`. Nenhuma trust o impõe: a convenção `<frente>-<tarefa>` do §5.3 é só convenção.
3. **O que a trust não prova.** Ela não prova proteção de branch, revisão, janela operacional, exclusão de escritores nem isolamento entre workflows. Controles do workflow e a invocação única continuam na CL-09, M2-08 e M4-01, antes de uma janela operacional.
4. **Renomear ou transferir** a organização ou o repositório pode mudar o subject e exige atualização explícita, pelo owner, e novo read-back.
5. **Assunção real.** O read-back confere o texto da trust; ele não exercita a assunção. Nenhum workflow foi criado ou disparado por esta emenda. Um workflow disparado só por `workflow_dispatch` precisa estar na branch padrão (`develop`) para poder ser disparado ([Manually running a workflow](https://docs.github.com/en/actions/how-tos/manage-workflow-runs/manually-run-a-workflow)); a trust aceita o job de qualquer branch, e a escolha de onde cada workflow roda é da tarefa dele.
6. **Semântica da trust.** O formato imutável do `sub` e as chaves `aud` e `sub` do emissor do GitHub vêm da documentação do GitHub sobre OIDC ([F48], VERIFICADO); `sts:RoleSessionName` ser escolhido pelo chamador, de 2 a 64 caracteres, vem de [F26]. O que o IAM faz ao avaliar `StringLike` e `StringEquals` nessas chaves não foi reproduzido nesta emenda: é o que o read-back não prova (§4.10) e o que a primeira assunção real exercita.
7. Nenhum acesso IAM local é acrescentado para permitir demonstração fora do GitHub. A decisão do subject e a autorização de credenciais não autorizam novas escritas de dados, workflow, push ou janela.

Conferência do owner: T-R1 a T-R6 leem-se em `GetRole`, no campo da trust da role; o §4.10 diz o que é aprovação, falha e inconclusivo.

### 4.7 Permissões da role única: requisitos gerais, classe de produção e exceção X-1 [D-A4]

A role única (E-9) tem **uma só** política inline, de nome igual ao da role, criada e mantida pelo owner; nunca por Terraform, nunca como managed policy. Nenhum JSON de trust ou de permissões é versionado, nem como fixture: os antigos `operator-permission-policy.json`, `operator-trust-policy.json` e `conformance-permission-policy.json` deixam de existir (os dois primeiros saíram na reconciliação de 2026-11-09). A inline é definida por **requisitos**, em quatro grupos: os gerais (abaixo), a classe de produção (esta seção), a exceção nomeada X-1 (esta seção) e as classes de teste (§4.8). A matriz do §4.9 reúne as classes e as proibições, e o §4.10 diz como o read-back confere cada uma.

**Origem da tabela (reconciliação de 2026-11-09).** O owner gravou a inline final em 2026-11-09, e o read-back do #20 (comentário 6731211911, [F57]) listou 12 statements, cada um com o seu `Sid` e a sua classe de recurso. A tabela abaixo e a do §4.8 têm uma linha por classe e `Sid`: os `Sid` e as classes são os do read-back; as ações e os recursos de cada linha vêm das fontes do cenário que a usa (coluna Fonte). O read-back publica `Sid` e classes, não ARNs; a tabela usa só os nomes que este contrato já define (§3) e os prefixos que os adapters gravam. Um recurso pode aparecer em mais de uma linha (por exemplo `image-base-*`, em três `Sid` de P-4): o conjunto exigido nesse recurso é a união das linhas da classe.

**Registro histórico.** A emenda de 2026-11-04 dava à produção só P-1 a P-4, com P-3 em três espaços e P-4 com quatro ações, e proibia o token do registry (PR-7 anterior). Até ela havia duas roles, a operator (esta inline, do §4.7 anterior) e a conformance (§4.8 anterior). O ponto de partida das classes abaixo é a união das ações que o contrato dava a cada uma, mais o que a CL-11 e a CL-13 exigem, sem ação nova de iniciativa do autor. As ações novas que as decisões do owner pedem estão marcadas na §4.8; a decisão posterior sobre as 11 ações de TE-3 e a criação sem tags consta em §12 (P-13 e P-15, decididos).

**Requisitos gerais (RG).**

| ID | Requisito | Cobre | Não cobre |
| --- | --- | --- | --- |
| RG-1 | path `/`; duração máxima de sessão 3600 s; nenhuma permissions boundary; as tags do §3.3 não são requisito | que a invocação de até 1 hora termina antes do fim da sessão (CL-09 §10.2) e que a CL-09 recusa ARN com caminho | a duração pedida por quem assume, que vem de quem chama |
| RG-2 | exatamente uma política inline, com o nome da role, e nenhuma managed policy anexada | que as permissões estão num só lugar | políticas de recurso (bucket) e SCP/RCP da organização, que não são lidos |
| RG-3 | todo statement tem `Sid` único e `Effect` `Allow`; `Action` é uma lista de nomes completos, sem curinga (`*`, `s3:*`, `ecr:Put*`) e sem `NotAction`; `Resource` é uma lista de ARNs explícitos, sem `NotResource` e sem o ARN `*`, **salvo a exceção X-1** (abaixo): um statement, uma ação, `ecr:GetAuthorizationToken`, em `*` | que a lista de ações é a da matriz, sem expansão por curinga, e que só a ação sem tipo de recurso recebe `*` | o que o IAM resolve por padrões de recurso com `*` no fim, que as classes da matriz usam de propósito (prefixo `image-base-*`; `runs/*`); o alcance do token da X-1, descrito na própria exceção |
| RG-4 | Nos ARNs ECR, partição `aws`, conta DEV `712107929769` e região `us-east-1`; nenhum ARN ECR de HOM (`248908662184`, `sa-east-1`), de outra conta, região ou partição. Nos ARNs S3, partição `aws` e nomes exatos de bucket e chave/prefixo desta matriz; os campos de conta e região ficam vazios conforme o formato do ARN S3. O único recurso que não é ARN é o `*` da exceção nomeada X-1 (abaixo), num statement só, reconhecido pelo conteúdo: `Effect` `Allow`, a ação única `ecr:GetAuthorizationToken` e o recurso único `*`. O nome do `Sid` não é exigido, e o `Sid` continua obrigatório e único, pela RG-3: como no predicado das classes e da X-1 do §4.10, um `Sid` com outro nome não muda a classe, mas o read-back registra a diferença. Qualquer outro `*` como recurso reprova a RG-4, inclusive o de um segundo statement com o token e o de um statement que junte o token a outra ação ou a outro recurso. Um ARN com `*` no fim, como os padrões de recurso da RG-3 (`image-base-*`; `runs/*`), continua ARN e segue as regras acima. | vínculo ECR com DEV e ausência de destino HOM/recuperação; vínculo S3 conferido pelas leituras de recurso §9.3 R-01, com `ExpectedBucketOwner` da conta DEV e `BucketRegion` `us-east-1` | as quatro leituras de IAM não provam proprietário nem região dos buckets S3; a confirmação desses atributos depende das leituras de recurso §9.3 |
| RG-5 | nenhuma `Condition`, em particular nenhuma `aws:RequestedRegion` | o H-16 da CL-11 (erro de região do S3, nunca um 403 desta política) | — |
| RG-6 | tamanho total da inline até 10.240 caracteres, sem contar espaço em branco ([F27]) | a quota do IAM | — |
| RG-7 | `sts:GetCallerIdentity` é a primeira chamada de toda sessão e não precisa de permissão ([F29]) | a identidade efetiva do job | — |

**Classe de produção.** Quatro classes de recurso e seis `Sid`. P-1, P-2 e a parte de leitura e `PutImage` de P-4 vêm da antiga operator; os espaços `releases/` e `approvals/` de P-3, o envio e a leitura de camadas de P-4 e a exceção X-1 vêm da decisão do owner de 2026-11-09 (§12, P-16).

| ID | Sid (read-back) | Recurso | Ações (exatas) | Cenários (consumidores) | Fonte |
| --- | --- | --- | --- | --- | --- |
| P-1 | `RecordsBucket` | o bucket de registros `arn:aws:s3:::712107929769-distroless-v2-records-dev` (nível do bucket) | `s3:GetBucketPolicy`, `s3:GetBucketVersioning`, `s3:GetLifecycleConfiguration`, `s3:ListBucket`, `s3:ListBucketVersions` | promoção (CLI `plan`, `promote`, `repair`, `inspect`), saúde, leitura independente, preflight de retenção do S3 de registros (#237), gates globais da M2-09; registro de release e aprovação (enumeração de versões) | §4.7 anterior; CL-09 §6.1; `registros-release-cl-12-recorte-dev.md` §1 |
| P-2 | `RecordsRead` | `arn:aws:s3:::712107929769-distroless-v2-records-dev/v2/*` | `s3:GetObject`, `s3:GetObjectVersion` | idem; a admissão lê `v2/HOM/*` do bucket DEV, onde só aparece como ausência ([F50]); a releitura dos registros de release e aprovação | idem |
| P-3 | `RecordsWrite` | `arn:aws:s3:::712107929769-distroless-v2-records-dev/v2/DEV/receipts/*`, `arn:aws:s3:::712107929769-distroless-v2-records-dev/v2/DEV/evidence/*`, `arn:aws:s3:::712107929769-distroless-v2-records-dev/v2/DEV/state/*`, `arn:aws:s3:::712107929769-distroless-v2-records-dev/v2/DEV/releases/*`, `arn:aws:s3:::712107929769-distroless-v2-records-dev/v2/DEV/approvals/*` | `s3:PutObject` | promoção e `repair`: recibos e evidências create-once pelo Deny do §4.3, estado mutável (CL-07 §A.2); registro de release e aprovação, create-once pelo mesmo Deny | idem; `src/distroless_factory/adapters/s3_releases.py` (layout `v2/<ENV>/releases/…` e `v2/<ENV>/approvals/…`) |
| P-4 | `ImageBaseRepositories` | `arn:aws:ecr:us-east-1:712107929769:repository/image-base-*` | `ecr:BatchGetImage`, `ecr:DescribeImages`, `ecr:DescribeRepositories`, `ecr:PutImage` | promoção (inclusive a pré-busca do candidato: manifestos e referrers por digest), gates, saúde e leitura independente (API assinada, CL-13); build e publicação (`PutImage` por digest e read-back); assinatura (manifestos e referrers) | §4.7 anterior; CL-13 P-IAM; `pipeline/scripts/publish_ecr.py`; `gates-trust-scan-go1-26.md` |
| P-4 | `ImageBasePublishLayers` | `arn:aws:ecr:us-east-1:712107929769:repository/image-base-*` | `ecr:BatchCheckLayerAvailability`, `ecr:CompleteLayerUpload`, `ecr:InitiateLayerUpload`, `ecr:UploadLayerPart` | build e publicação (envio das camadas pela API assinada); assinatura (o cosign envia assinaturas e atestações como camadas) | decisão de 2026-11-09; `build-scan-publish-dev-roteiro.md` (job `publish`); `gates-trust-scan-go1-26.md` |
| P-4 | `SignVerifyReadLayers` | `arn:aws:ecr:us-east-1:712107929769:repository/image-base-*` | `ecr:GetDownloadUrlForLayer` | assinatura e verificação (o cosign lê blobs pela API HTTP do registry); promoção: a pré-busca do candidato (opção B do `promote-dev`) baixa as camadas por digest pela API assinada | decisão de 2026-11-09; `gates-trust-scan-go1-26.md`; `pipeline/scripts/prefetch_candidate.py` |

Notas da classe de produção:

- `s3:ListBucket` no bucket inteiro, sem `s3:prefix`: é o que faz `GetObject` de chave ausente responder 404 `NoSuchKey` (CL-07 §A.4); sem ele a ausência é 403 ([F12], VERIFICADO; [F14], NÃO VERIFICADO para uma concessão por prefixo).
- `s3:GetObjectVersion` serve a `get_version` (recibos, evidências, releases e aprovações), `s3:GetObject` a `get` (estados) e `s3:ListBucketVersions` à enumeração ([F12], [F13]).
- Escrita só nos cinco espaços DEV de P-3. Uma chave fora deles, mesmo sob `v2/`, é recusada por falta de permissão [P-5]. Recibos, evidências, releases e aprovações são create-once pelo Deny do §4.3; o estado é mutável.
- `s3:GetBucketVersioning` e `s3:GetBucketPolicy` são **leituras** e continuam, porque os gates da M2-09 as usam; a proibição de "configuração de bucket" (§4.9, PR-3) é de **escrita**.
- ECR: `DescribeRepositories` usa `repositoryNames` explícitos; a enumeração global não é concedida, nem `ListImages`. A promoção, os gates e a publicação (`publish_ecr.py`) usam só a API assinada, sem token do registry nem `docker login`: a publicação envia as camadas com `ImageBasePublishLayers` e grava os manifestos com `PutImage`, por digest; a pré-busca da promoção (`prefetch_candidate.py`) lê as camadas com `GetDownloadUrlForLayer`, pela mesma API. Só a assinatura e a verificação (cosign) falam com a API HTTP do registry, e por isso só elas usam o token da X-1. O verificador real da CL-14 pode pedir extensão por emenda (P-3 da CL-14), sem concessão antecipada aqui.
- O prefixo `image-base-*` é o limite: qualquer repositório atual ou futuro com esse prefixo, na conta e região DEV, recebe as nove ações dos três `Sid` de P-4, inclusive nomes com `/` depois do prefixo ([F3]). O catálogo valida a seleção da aplicação; a IaC cria os repositórios contratados.
- **O que o envio de camadas não cobre.** Com `ImageBasePublishLayers` e `PutImage`, qualquer job que assuma a role (§4.6, limite 1) pode gravar um manifesto novo, por digest, em qualquer `image-base-*`. A IAM não distingue o workflow de publicação: o que limita a publicação é o `IMMUTABLE_WITH_EXCLUSION` das tags (§10.1) e o `publish_ecr.py`, que grava só por digest e sem tag. Isso não é controle de identidade.
- A classe de produção **nunca** tem: exclusão de objeto ou imagem, `ecr:CreateRepository` (os `image-base-*` vêm da IaC), mudança de configuração, nem as ações do §4.9, PR-1 a PR-11.
- Sem `aws:RequestedRegion` (RG-5): os ARNs do ECR já fixam `us-east-1`, e um bucket existe numa região só.

**Exceção X-1 (à RG-3 e à RG-4).** Uma linha só, fora das classes de recurso, porque a ação não tem recurso:

| ID | Sid (read-back) | Recurso | Ações (exatas) | Cenários (consumidores) | Fonte |
| --- | --- | --- | --- | --- | --- |
| X-1 | `SignVerifyAuthToken` | `*` | `ecr:GetAuthorizationToken` | assinatura e verificação: o helper `ecr-login` do cosign v3.1.3, alcançado com `--k8s-keychain`, troca a sessão OIDC pelo token do registry | decisão de 2026-11-09; `gates-trust-scan-go1-26.md`; `.github/workflows/sign-dev.yml` |

- **Por que existe.** `ecr:GetAuthorizationToken` não tem tipo de recurso na Service Authorization Reference do ECR ([F60], VERIFICADO): a AWS só o concede com `Resource: "*"`. Sem o token, o cosign recebe 401 do registry; a publicação não precisa dele.
- **Mecanismo.** Um statement só (`SignVerifyAuthToken`), com uma ação só e o recurso `*`. Nenhuma outra ação aparece com `*`, e `ecr:GetAuthorizationToken` não aparece em outro statement (predicado RG-3 do §4.10).
- **O que cobre.** Obter o token do registry para a API HTTP do registry (manifestos, referrers e blobs), com o escopo de permissões da role: "An authorization token's permission scope matches that of the IAM principal used to retrieve the authentication token" ([F58], VERIFICADO).
- **O que não cobre.**
  1. Não fica presa a uma classe nem a um workflow. Qualquer job que assuma a role (§4.6, limite 1) pode pedir o token.
  2. Não confina o token à assinatura. Com ele, as ações que P-4, TE-1 e TE-3 já concedem também ficam usáveis pela API HTTP do registry (por exemplo, um `docker push` em TE-1). Que cada chamada com o token é avaliada contra as ações por ARN desta tabela é PROVÁVEL por [F58], não observado. Nenhuma classe de teste tem `GetDownloadUrlForLayer`.
  3. Dura mais que a sessão. O token vale 12 horas ([F58], VERIFICADO); a sessão da role, 1 hora (RG-1). A documentação não diz que o token expira com a sessão (NÃO VERIFICADO). Um token vazado pode valer depois do fim do job. Por isso o `sign-dev` não grava o token em disco (sem `docker login` e sem `cosign login`, `DOCKER_CONFIG` vazio, cache nulo do `ecr-login` com `AWS_ECR_DISABLE_CACHE=true`) e o mascara no log. Esses são controles do workflow, não da IAM.
  4. Não muda a API assinada. A publicação (`publish_ecr.py`) e o adapter da CL-13 continuam sem token.

### 4.8 Permissões da role única: classes de teste [D-A4, D-A6]

Cinco classes de **recursos de teste** e cinco `Sid`, na mesma inline (RG-2); `Ki10ConformanceRead` serve a duas classes, TE-1 e TE-2, com as mesmas três leituras. O destrutivo (exclusão de objeto, de versão, de imagem e de repositório) só existe aqui, nunca na classe de produção (§4.7), e só nos recursos listados.

| ID | Sid (read-back) | Recurso | Ações (exatas) | Consumidores | Fonte |
| --- | --- | --- | --- | --- | --- |
| TS-1 | `ConformanceTestBuckets` | os dois buckets de conformidade, `arn:aws:s3:::712107929769-distroless-v2-conformance-dev` e `arn:aws:s3:::712107929769-distroless-v2-conformance-unversioned-dev` (nível do bucket) | `s3:GetBucketPolicy`, `s3:GetBucketVersioning`, `s3:ListBucket`, `s3:ListBucketVersions` | KI-08 (preflight, H-11, H-16) | §4.8 anterior; CL-11 §9.5 |
| TS-2 | `ConformanceTestObjects` | `arn:aws:s3:::712107929769-distroless-v2-conformance-dev/runs/*`, `arn:aws:s3:::712107929769-distroless-v2-conformance-unversioned-dev/runs/*` | `s3:DeleteObject`, `s3:DeleteObjectVersion`, `s3:GetObject`, `s3:GetObjectVersion`, `s3:PutObject` | KI-08 (escritas do driver e do observador; limpeza por `VersionId`, salvo `--keep-objects`) | idem |
| TE-1 | `Ki10ConformanceRead` | o repositório de conformidade `arn:aws:ecr:us-east-1:712107929769:repository/distroless-v2-conformance` | `ecr:BatchGetImage`, `ecr:DescribeImages`, `ecr:DescribeRepositories` | KI-10 (leituras e releitura da K-18) | §4.8 anterior; CL-13 §11.1 e §13.2 |
| TE-1 | `Ki10ConformanceWrite` | `arn:aws:ecr:us-east-1:712107929769:repository/distroless-v2-conformance` (só ele) | `ecr:BatchCheckLayerAvailability`, `ecr:BatchDeleteImage`, `ecr:CompleteLayerUpload`, `ecr:InitiateLayerUpload`, `ecr:PutImage`, `ecr:UploadLayerPart` | KI-10 (envio pela API assinada, sem token; K-18 limpa com `BatchDeleteImage`) | idem; CL-13 §11 |
| TE-2 | `Ki10ConformanceRead` | o nome reservado ausente `arn:aws:ecr:us-east-1:712107929769:repository/distroless-v2-conformance-absent` (nunca criado) | **somente** `ecr:BatchGetImage`, `ecr:DescribeImages`, `ecr:DescribeRepositories` | KI-10 (K-04, H-31) | idem |
| TE-3 | `Ki11TestRepositories` | repositórios de teste da fase 1 da KI-11, no **prefixo de teste** `arn:aws:ecr:us-east-1:712107929769:repository/distroless-v2-ki11-test-*`, criados sem tags e apagados pelo harness | `ecr:BatchCheckLayerAvailability`, `ecr:BatchDeleteImage`, `ecr:BatchGetImage`, `ecr:CompleteLayerUpload`, `ecr:CreateRepository`, `ecr:DeleteRepository`, `ecr:DescribeImages`, `ecr:DescribeRepositories`, `ecr:InitiateLayerUpload`, `ecr:PutImage`, `ecr:UploadLayerPart` (exatamente onze) | KI-11 fase 1 (`TeardownLedger` apaga e relê com `DescribeImages` e `DescribeRepositories`) | OWNER_DECISION 6641290984 e IMPLEMENTATION_REQUEST 6641291702; matriz `controls.PHASE1_IAM_ACTIONS` da base `5e50bca`, reconciliada para 11 ações pela decisão; o read-back de 2026-11-09 descreve as ações deste `Sid` por categoria (criar, apagar, publicar, descrever, camadas), e o predicado do §4.10 confere as 11 |

**TE-3: exatamente 11 ações IAM válidas; decisão concluída.** A classe contém as onze ações listadas na tabela, todas presentes na Service Authorization Reference do ECR v1.5 (arquivo `ecr.json`, SHA-256 `41982d1fe99f591ec84d090110c4f594ba3327f28607b684be51a50721329702`): `ecr:BatchCheckLayerAvailability`, `ecr:BatchDeleteImage`, `ecr:BatchGetImage`, `ecr:CompleteLayerUpload`, `ecr:CreateRepository`, `ecr:DeleteRepository`, `ecr:DescribeImages`, `ecr:DescribeRepositories`, `ecr:InitiateLayerUpload`, `ecr:PutImage` e `ecr:UploadLayerPart`. `ecr:ListImageReferrers` não existe como ação IAM e não entra na classe. A operação de API `ListImageReferrers` permanece no escopo da KI-11 e é autorizada por `ecr:BatchGetImage`, que já está na classe; `ecr:BatchImportUpstreamImage` não é adicionada. Esta escolha foi decidida pelo owner (#20, comentário 6641290984) e especificada para a emenda no pedido 6641291702. Não é uma pendência nem impede declarar a classe documental concluída.

**TE-3: `ecr:CreateRepository` por prefixo, sem tags.** O tipo de recurso de `ecr:CreateRepository` é `repository` (Service Authorization Reference, v1.5), então o ARN com prefixo é válido e nenhuma classe `Resource: *` é necessária. A mesma fonte mostra que a operação `CreateRepository` pode ser autorizada por `ecr:TagResource` quando aplicável. A decisão do owner exige criar os repositórios de teste sem tags; portanto `ecr:TagResource` não entra na classe (decisão #20, comentário 6641290984; §12, P-15 decidido). Nenhuma permissão adicional é inferida.

**Requisitos do prefixo de teste (PT).** O prefixo é `distroless-v2-ki11-test-`, o da inline de 2026-11-09 ([F57]). O workflow da KI-11 recebe o prefixo pela variável de repositório `FACTORY_V2_DEV_ECR_TEST_PREFIX`, configuração do owner, que precisa ter esse valor para que os nomes do harness caiam em TE-3; o valor da variável não é lido por este contrato. Os requisitos são sobre o padrão do ARN e valem para qualquer valor; o atual os atende (um único `*`, no fim; não é prefixo de `image-base-` nem o contrário; `distroless-v2-conformance` e `distroless-v2-conformance-absent` não começam por ele):

| ID | Requisito | Por quê |
| --- | --- | --- |
| PT-1 | o padrão de recurso de TE-3 é `<p>*`, com um único `*`, no fim, e `<p>` não vazio; sem outro curinga (`?`, `*` no meio) | com outro formato a cobertura não se decide por prefixo |
| PT-2 | nenhum nome que comece por `image-base-` casa o padrão: `<p>` não é prefixo de `image-base-` **e** `image-base-` não é prefixo de `<p>` | `ecr:DeleteRepository` e `ecr:BatchDeleteImage` não podem alcançar a produção |
| PT-3 | o nome `distroless-v2-conformance` não começa por `<p>` | o repositório que o Terraform cria e protege (`prevent_destroy`) não é do harness |
| PT-4 | o nome `distroless-v2-conformance-absent` não começa por `<p>` | com `ecr:CreateRepository` ali, a sonda K-04/H-31 deixaria de provar a ausência |

Bordas, para teste de quem escrever o read-back: `<p>` = `i` ou `image-` reprova por PT-2 (é prefixo de `image-base-`); `<p>` = `image-base-x` reprova por PT-2 (`image-base-` é prefixo dele); `<p>` = `distroless-v2-conformance` e `distroless-v2-conformance-` reprovam por PT-3 e PT-4; `<p>` = `distroless-v2-conformance-t-` passa; `<p>` com `*` no meio reprova por PT-1. Um nome de teste que o harness gere deve começar por `<p>`; o contrato não conhece essa regra; conhece o valor atual de `<p>`, e o read-back lê o padrão como está na inline. PT-2 a PT-4 valem em todo recurso que mencione o prefixo, inclusive nas ações de leitura de TE-3.

Notas das classes de teste:

- TE-2: `DescribeImages` e `BatchGetImage` servem à K-04 da CL-13 e `DescribeRepositories` a confirmar o destino ausente. A IaC nunca cria esse nome; a KI-09 confirma a ausência antes e depois do apply. Nenhuma escrita, upload, exclusão ou alteração de lifecycle é concedida nele (alinhamento G8, para observar `RepositoryNotFoundException` e não falta de permissão).
- TS-2: os objetos de teste ficam **só** sob `runs/`. Exclusões são permitidas, porque os testes criam marcadores e apagam versões (pesquisa GET-05).
- TS-1: `s3:ListBucket` e `s3:ListBucketVersions` sem `s3:prefix`: uma listagem fora de `runs/` responde 200, em geral vazia, porque só `runs/` recebe escritas.
- A negação de permissão observável do H-11 da CL-11 é a leitura ou a escrita de objeto **fora de `runs/`** nos buckets de conformidade. Com a role única, "qualquer acesso ao bucket de registros" **deixa de ser negado**, porque a classe de produção o alcança; o H-11 não pode mais usá-lo como alvo.
- ECR de teste: nenhuma classe de teste tem `GetDownloadUrlForLayer`, `ListImages` nem operações de lifecycle. O token do registry não é ação de classe de teste: é a exceção X-1 (§4.7), da role inteira, e o seu alcance nos repositórios de teste está nos limites dela. `ecr:SetRepositoryPolicy` e `ecr:UpdateImageStorageClass` (as `WITHHELD_ACTIONS` da fase 1) **ficam fora**; `UpdateImageStorageClass` para a K-15 da KI-10 exige decisão do owner (CL-13 O-3) e emenda própria.
- K-16 (política de sessão que nega `ecr:DescribeImages`) não é ação da inline; ela depende do modo de assunção, ver §11 e §12 (P-17).
- Sem `aws:RequestedRegion` (RG-5).
- **Evidências da fase 1 da KI-11:** vão como artifact do workflow, nunca para o bucket de registros. Por isso nenhuma ação S3 entra na role para elas, e a pendência de destino deixou de existir (6638963888).

### 4.9 Matriz por classe de recurso e proibições da role única

A matriz tem **uma coluna de role**, porque há uma role só. O que separa produção, teste S3 e teste ECR são as classes de recurso e os prefixos; não há mais identidades distintas para a escrita de produção e a de conformidade (§2, L2).

| Recurso | Role única (classe) | Qualquer principal (Deny das políticas de bucket) |
| --- | --- | --- |
| bucket de estado | — (PR-1) | TLS obrigatório; nada de `PutBucketVersioning` nem `PutLifecycleConfiguration` |
| bucket de registros (configuração) | produção P-1: `ListBucket`, `ListBucketVersions`, `GetBucketVersioning`, `GetBucketPolicy` | TLS; nada de `PutBucketVersioning` nem `PutLifecycleConfiguration` |
| registros: `v2/DEV/receipts/*`, `v2/DEV/evidence/*`, `v2/DEV/releases/*`, `v2/DEV/approvals/*` | produção P-2 e P-3: `GetObject`, `GetObjectVersion`, `PutObject` | `PutObject` só com `If-None-Match: *`; nada de exclusão |
| registros: `v2/DEV/state/*` | produção P-2 e P-3: `GetObject`, `GetObjectVersion`, `PutObject` sem condição | nada de exclusão |
| registros: o resto de `v2/` | produção P-2: `GetObject`, `GetObjectVersion` | nada de exclusão |
| registros: fora de `v2/` | — | TLS |
| buckets de conformidade (configuração) | teste S3 TS-1: `ListBucket`, `ListBucketVersions`, `GetBucketVersioning`, `GetBucketPolicy` | TLS; nada de `PutBucketVersioning` |
| conformidade: `runs/*/v2/*/receipts/*`, `runs/*/v2/*/evidence/*` | teste S3 TS-2: `GetObject`, `GetObjectVersion`, `PutObject`, `DeleteObject`, `DeleteObjectVersion` | `PutObject` só com `If-None-Match: *` |
| conformidade: o resto de `runs/` | teste S3 TS-2: as mesmas cinco ações, `PutObject` sem condição | TLS |
| conformidade: fora de `runs/` | — (PR-6) | TLS |
| 18 `image-base-*` | produção P-4: `BatchGetImage`, `DescribeImages`, `DescribeRepositories`, `PutImage`; envio de camadas (`BatchCheckLayerAvailability`, `InitiateLayerUpload`, `UploadLayerPart`, `CompleteLayerUpload`); leitura de camadas (`GetDownloadUrlForLayer`) | — |
| `distroless-v2-conformance` | teste ECR TE-1: as nove ações do §4.8 | — |
| `distroless-v2-conformance-absent` (não criado) | teste ECR TE-2: `BatchGetImage`, `DescribeImages`, `DescribeRepositories` | — |
| repositórios do prefixo de teste `distroless-v2-ki11-test-*` (KI-11 fase 1) | teste ECR TE-3: as onze ações IAM válidas do §4.8; a operação API `ListImageReferrers` é autorizada por `BatchGetImage`, conforme P-13 decidido | — |
| token do registry (ação sem recurso) | exceção X-1: `ecr:GetAuthorizationToken` em `*` | — |
| IAM, STS (além da assunção), KMS, qualquer outro serviço | — (PR-7) | — |

**Proibições (PR).** Valem para a role única inteira, e cada uma tem sua leitura no §4.10. Valem **também** para qualquer ação que não esteja nas tabelas das classes: o conjunto de ações da inline é exatamente a união das classes e da exceção X-1 (RG-3), e uma ação fora dele reprova mesmo que não esteja nesta lista.

| ID | Proibição | Fonte |
| --- | --- | --- |
| PR-1 | nenhuma ação no bucket de estado do Terraform | §4.2; CL-11 |
| PR-2 | no bucket de registros: nenhuma exclusão (`s3:DeleteObject`, `s3:DeleteObjectVersion`); nenhum `s3:PutObject` em `v2/HOM/*`, nem fora dos cinco espaços DEV de P-3 | §4.3; CL-09 §6.1; CL-11 |
| PR-3 | **nenhuma ação de escrita de configuração de bucket**, em nenhum bucket: política (**inclusive `s3:PutBucketPolicy` e `s3:DeleteBucketPolicy`, nem por curinga: DEC-14(a)**), versionamento, lifecycle, criptografia, bloqueio de acesso público e propriedade. A proibição é de **escrita**: as leituras `s3:GetBucketVersioning` e `s3:GetBucketPolicy` continuam, onde as classes P-1 e TS-1 as dão | DEC-14(a) (#5); decisão do owner de 2026-11-04 |
| PR-4 | nos `image-base-*`: nenhum `ecr:BatchDeleteImage`, `ecr:DeleteRepository`, `ecr:CreateRepository`, `ecr:UpdateImageStorageClass`, `ecr:PutImageTagMutability`, `ecr:PutLifecyclePolicy`; os repositórios vêm da IaC | §4.7; CL-13 P-ARC e P-IAM |
| PR-5 | no nome reservado ausente: nenhuma ação além das três leituras de TE-2; o nome nunca é criado | §4.8; CL-13 §11 |
| PR-6 | nos buckets de conformidade, objetos só sob `runs/` | §4.8; CL-11 H-11 |
| PR-7 | nenhuma ação de IAM, KMS ou de STS além da assunção por web identity; `ecr:GetAuthorizationToken` só pela exceção X-1 (um statement, uma ação, `Resource: "*"`) | §4.7; decisão do owner de 2026-11-09 |
| PR-8 | **ações destrutivas só nos recursos de teste, por prefixo**: `s3:DeleteObject` e `s3:DeleteObjectVersion` só em `…/runs/*` dos buckets de conformidade; `ecr:BatchDeleteImage` só em TE-1 e TE-3; `ecr:DeleteRepository` só em TE-3. Nunca na classe de produção, nunca em TE-2, e `ecr:DeleteRepository` nunca no repositório de conformidade (o Terraform o protege) | decisão do owner de 2026-11-04 |
| PR-9 | o prefixo de teste cobre nenhum `image-base-*`, nem o repositório de conformidade, nem o nome ausente: PT-1 a PT-4 do §4.8 | OWNER_DECISION 6638963888 |
| PR-10 | nenhuma ação S3 por causa da evidência da KI-11, que vai como artifact do workflow, nunca para o bucket de registros | OWNER_DECISION 6638963888 |
| PR-11 | `ecr:SetRepositoryPolicy` e `ecr:UpdateImageStorageClass` ficam fora (as `WITHHELD_ACTIONS` da fase 1 e a K-15, que dependem do owner) | CL-13 O-3; `controls.WITHHELD_ACTIONS` de `5e50bca` |

Consequência de uma role só: a proibição PR-2 (exclusão no bucket de registros) e a permissão TS-2 (exclusão nos de conformidade) convivem na mesma inline, separadas **só** pelo recurso. Uma credencial que tem as duas não prova isolamento entre elas além do que o texto do IAM mostra (§4.10, limites).

O owner, fora desta matriz, administra a conta. Os Deny instalados também se aplicam a administradores; porém qualquer identidade com `s3:PutBucketPolicy`/`s3:DeleteBucketPolicy` pode retirá-los, e o root sempre preserva esse acesso ([F8]). A fundação não é WORM e não promete impedir sua alteração por credenciais administrativas, inclusive as usadas na exceção do §5.2. Não se acrescenta uma nova política de blindagem por essa observação.

### 4.10 Conferência por read-back: leituras, critérios e representação do hash

O read-back é feito **pelo owner**, com a identidade dele, não pela role (a role não tem ações de IAM e não lê a si mesma), antes de cada janela e depois de qualquer mudança na role (esperar 15 min de consistência, §8.6). Esta seção diz, para cada requisito e proibição, qual leitura o confere. Quatro leituras, só leitura: `iam:GetRole`, `iam:ListRolePolicies`, `iam:GetRolePolicy` e `iam:ListAttachedRolePolicies`.

| Leitura | O que devolve e o que se usa |
| --- | --- |
| `GetRole` | `Path`, `MaxSessionDuration`, `PermissionsBoundary`, `Arn` e `AssumeRolePolicyDocument` (a trust, codificada na URL: decodificar antes de ler) |
| `ListRolePolicies` | os nomes das inlines; seguir a paginação até `IsTruncated` falso |
| `GetRolePolicy` | `PolicyDocument` da inline pelo nome (decodificar) |
| `ListAttachedRolePolicies` | as managed policies anexadas; seguir a paginação |

**Mapa requisito → leitura → resultado.** Em todas as linhas, *aprovação* é: a leitura retorna 200, o documento é interpretável e o predicado vale; *falha* é: o predicado é violado em qualquer ponto; *inconclusivo* é qualquer outra coisa (erro de leitura, `AccessDenied`, limite de taxa, paginação incompleta, documento ilegível, identidade ou conta que não é a esperada, hashes de início e fim diferentes na janela). Uma linha inconclusiva **nunca** conta como aprovação.

| Requisito ou proibição | Leitura que confere | Predicado de aprovação |
| --- | --- | --- |
| T-R1 a T-R6 (trust) | `GetRole`: `AssumeRolePolicyDocument` | só `sts:AssumeRoleWithWebIdentity`; um principal federado, o provedor do GitHub (E-7); audience exata; `sub` com os IDs e um único `*` depois de `refs/heads/`; nenhuma outra condição, ação, principal ou statement |
| RG-1 | `GetRole`: `Path`, `MaxSessionDuration`, `PermissionsBoundary` | `/`; 3600; ausente |
| RG-2 | `ListRolePolicies` e `ListAttachedRolePolicies` | uma inline, de nome igual ao da role; zero managed |
| RG-3 | `GetRolePolicy`: `PolicyDocument` | `Sid` únicos; só `Allow`; sem curinga em ação; sem `NotAction`, `NotResource` ou `Principal`; `Resource` `*` só no statement da X-1, que tem só `ecr:GetAuthorizationToken`, e essa ação em nenhum outro statement |
| RG-4 | `GetRolePolicy`: `PolicyDocument`; leituras de recurso §9.3 R-01 | ECR: ARN na partição `aws`, conta `712107929769` e região `us-east-1`. S3: ARN na partição `aws` e nome exato de bucket/chave/prefixo da matriz, sem exigir conta/região nos campos vazios do ARN. Fora dos ARNs, só o `*` da exceção nomeada X-1, num statement só, reconhecido pelo conteúdo: `Allow`, a ação única `ecr:GetAuthorizationToken` e o recurso único `*`, sem exigir o nome do `Sid` (o `Sid` continua obrigatório e único, pela RG-3; como no predicado das classes e da X-1, abaixo, o read-back registra a diferença). Qualquer outro `*` como recurso reprova, inclusive o de um segundo statement com o token e o de um statement que junte o token a outra ação ou a outro recurso. Um ARN com `*` no fim continua ARN e segue as regras de ECR e S3 acima. As leituras R-01 de cada bucket, com `ExpectedBucketOwner=712107929769`, confirmam o proprietário e `BucketRegion=us-east-1`; sem essa confirmação o vínculo S3 não aprova |
| RG-5 a RG-6 | `GetRolePolicy`: `PolicyDocument` | sem `Condition`; tamanho até 10.240 caracteres |
| P-1 a P-4, X-1, TS-1, TS-2, TE-1 a TE-3 | `GetRolePolicy` | para cada recurso, o conjunto de ações é **exatamente** a união das linhas da classe (nenhuma a mais, nenhuma a menos); a ausência de uma ação exigida também reprova. Os `Sid` da tabela identificam os statements lidos em 2026-11-09: um `Sid` com outro nome não muda a classe, mas o read-back registra a diferença |
| PR-1 a PR-7, PR-10, PR-11 | `GetRolePolicy` | nenhum statement com a ação ou o recurso proibido |
| PR-8 | `GetRolePolicy` | cada ação destrutiva só nos recursos de teste, por prefixo; nenhuma na classe de produção, em TE-2 nem em recurso `*` |
| PR-9, PT-1 a PT-4 | `GetRolePolicy`: os padrões de recurso de TE-3 | o padrão `<p>*` atende a PT-1 a PT-4 pelas bordas do §4.8 |
| DEC-14(a) | `GetRolePolicy` | nenhum Allow de `s3:PutBucketPolicy` ou `s3:DeleteBucketPolicy`, literal ou por curinga; as únicas ações de política de bucket são `s3:GetBucketPolicy` |

**Representação exata usada no SHA-256.** O hash identifica o documento lido, para provar que não mudou entre duas leituras; a evidência **não** guarda o conteúdo. Para cada documento (a trust, a inline), depois de decodificar: (1) um escalar de `Action`, `Resource` ou `Principal` vira lista de um item; (2) cada lista é ordenada em ordem lexicográfica de bytes UTF-8 e sem duplicata; (3) os statements são ordenados pelo `Sid`; (4) as chaves de objeto, em ordem lexicográfica; (5) o JSON é serializado compacto, sem espaço e sem quebra de linha, em UTF-8 e sem BOM, e a serialização é feita de modo que não haja escape de caracteres ASCII; (6) o SHA-256 dessa sequência de bytes, em hexadecimal minúsculo de 64 caracteres. A evidência registra: os dois hashes (trust e inline), o instante e a janela da leitura (início e fim), o resultado por requisito (aprovação, falha ou inconclusivo) e o identificador do requisito. Não registra o JSON, os nomes de ação nem os ARNs lidos. A evidência fica fora do repositório.

**Início, fim e janela.** O read-back de **início** antecede a primeira operação da janela; o de **fim** segue a última. Hashes iguais significam somente que os documentos canônicos observados têm a mesma representação nos dois instantes; não excluem uma mudança intermediária, inclusive revertida, nem provam invariância durante o intervalo. Uma escrita legítima do owner na role **dentro** da janela torna o resultado inconclusivo (o owner registra a razão), e não aprovação. A leitura confere o **estado** da role no instante da leitura, não o que cada operação fez dentro da janela.

**Vínculo com o ambiente.** Antes da primeira leitura, o owner registra `sts:GetCallerIdentity` da identidade dele; a conta tem de ser a de DEV (RG-4) e o ARN da role lida, o da E-9. Conta ou ARN diferente: inconclusivo, sem ler mais nada. As leituras de IAM não têm região. O vínculo do **destino** (DEV; HOM e recuperação ficam fora) é o RG-4, lido no documento: nenhum ARN de outra conta ou região.

**Formas de ausência cobertas.** Ausência de objeto no bucket de registros (`NoSuchKey`) depende de P-1 (`s3:ListBucket`); ausência do nome reservado (`RepositoryNotFoundException`) depende de TE-2; ausência de um repositório de teste depende de TE-3 (`ecr:DescribeRepositories`). Sem essas ações, a ausência aparece como 403, e o read-back reprova a classe que a deveria ter.

**Limites da evidência.** O read-back confere o **texto** da trust e da inline e a lista de anexos. Ele **não** é controle das permissões efetivas: não lê SCP, RCP, políticas de recurso, session policies nem permissions boundary além do campo da role; não prova que nenhuma outra identidade da conta tem os mesmos poderes; não prova o isolamento entre workflows (§4.6, limite 1); não exercita a assunção; e não vale para um instante posterior à leitura. Um PASS é do requisito lido, não da segurança da conta.

## 5. Identidade e sessões [D-A7, D-A12, D-A13]


### 5.1 Quem faz o quê, com qual identidade e qual autorização

| # | Passo | Executor | Identidade AWS | Autorização necessária | Escrita AWS |
| --- | --- | --- | --- | --- | --- |
| 1 | publicar a CL-10 e a CL-11 num SHA de base | Conductor (coordenação) | nenhuma | delegação do owner; acordo §1/§13 | nenhuma |
| 2 | implementar a CO-06 (parte Terraform), com o gate offline do §7.1 | Kiro | nenhuma: o gate roda sem credencial | delegação desta rodada; 38 caminhos §13.1 | nenhuma |
| 3 | revisão independente do Terraform no SHA exato, com as mutações do §7.5 | Codex | nenhuma | parte do gate da CO-06; driver revisado pelo Codex na CL-11 | nenhuma |
| 4 | gate único e integração da CO-06 (§13.4) | Kiro Crew, após as duas revisões independentes | nenhuma | acordo §6/§13, sem autoaprovação do driver | nenhuma |
| 5 | conferir a role única já preparada (E-9) e seus requisitos ampliados; preparar identidade de leitura do KI-09 (E-2) e perfis | owner; o preparo anterior da operator pelo Codex já foi executado na exceção §5.2 | identidades declaradas e conferidas; sem perfil administrativo herdado pelo Kiro | decisões específicas do owner; perfis permanecem do owner | a role fica fora da IaC; nenhuma nova escrita implicitamente autorizada |
| 6 | inventário de ambiente limpo (§9.2) | **owner** (decisão de 2026-11-04: o inventário anterior ao apply usa a identidade do owner, não a role única) | identidade do owner, conferida em I-00; nunca a role única | AUT-1 | nenhuma: só leitura |
| 7 | decidir cada achado do inventário e as pendências do §12 que bloqueiam o apply | owner | perfil nomeado do owner, se decidir remover algo | — | só as remoções que o owner decidir, fora da IaC da V2 |
| 8 | apply do `infra/bootstrap` e migração do estado (§8.3, §8.4) | owner | perfil nomeado do owner (E-1) | AUT-2 | cria o bucket de estado; grava o estado |
| 9 | plano do `infra/dev`, verificador e revisão do plano (§8.5) | owner e Codex nesta rodada | owner: perfil nomeado (o plano só lê, além do lock do estado); Codex: nenhuma, revisa o JSON independente do autor Terraform | AUT-3 | só o objeto `.tflock` do estado |
| 10 | apply do `infra/dev` (§8.5) | owner | perfil nomeado do owner | AUT-3 | cria os 57 recursos (os 12 da D11, depois, num apply próprio: decisão D17, #211) |
| 11 | read-back (§9.3) | **owner**, com a identidade dele; Codex confere independentemente o relatório | identidade do owner (a role única não tem ações de IAM); conferência do relatório sem credencial | AUT-4 | nenhuma |
| 12 | (sem objeto) a prova da trust T-1 a T-4 pela identidade base do Kiro e a role de conformidade foi retirada; T-3 (`AssumeRole` local recusado) segue no §5.5 | — | — | — | — |
| 13 | conformidades hospedadas (KI-08, KI-10, KI-11 fase 1) como **jobs do GitHub Actions por `workflow_dispatch`, um workflow por conformidade**, que assumem a role única por OIDC; cada workflow vem da tarefa dele (§11, §12) | job do workflow, depois da emenda aceita e da janela da tarefa (CL-11 §11.2) | a role única, por web identity | janela da tarefa | só nos recursos de teste das classes do §4.8 |

Textos de autorização, prontos para o owner registrar no quadro:

- **AUT-1:** "Autorizo, entre `<início>` e `<fim>` (UTC), só os comandos de leitura do §9.2 da CL-10, com a minha identidade (perfil `<perfil>`, ARN esperado `<ARN>`), e a conferência independente do relatório. Nenhuma escrita AWS."
- **AUT-2:** "Aplico eu mesmo o `infra/bootstrap` no SHA `<sha>`, com o meu perfil nomeado `<perfil>`, pelo procedimento do §8.3 e §8.4 da CL-10."
- **AUT-3:** "Aplico eu mesmo o `infra/dev` no SHA `<sha>`, com o meu perfil nomeado, pelo §8.5 da CL-10, depois da revisão independente do plano pelo Codex nesta rodada. O `infra/dev` não tem variável de entrada."
- **AUT-4:** "Faço eu mesmo, com a minha identidade, as quatro leituras de IAM do §4.10 e as leituras do §9.3 da CL-10, antes da janela, e registro o resultado e os SHA-256 do §4.10, sem guardar o conteúdo dos documentos. Nenhuma escrita AWS."

A exceção do §5.2 vale somente nos seus limites expressos. Continuam proibidos apply e qualquer escrita AWS (dados, IAM ou configuração) pelos agentes, salvo as ações específicas expressamente autorizadas pelo owner; a autorização de credenciais não é autorização operacional geral. A role única e seu read-back são do owner, sem recurso Terraform.

### 5.2 Owner e exceção delimitada de credenciais

- O owner aplica com seu próprio perfil nomeado, nunca `default` nem uma role da V2. A regra geral continua: agentes não usam o perfil de apply do owner. O Terraform não guarda perfil/credencial; seus comandos usam o ambiente limpo do §8.2, e as guardas de conta/backend permanecem.
- **Exceção expressa do owner ao Codex.** O uso das credenciais administrativas locais, passado explicitamente como `--profile default`, foi autorizado para inventário/preparo IAM no escopo desta solução. STS confirmou a conta `712107929769` e o ARN `arn:aws:iam::712107929769:user/Tomas-Instructor`. Essa autorização de credenciais persiste nos seus limites; não é herdada pelo Kiro, não define automaticamente o executor/identidade da AUT-1/AUT-4 e não transforma consultas preliminares do implementador em revisão independente do KI-09.
- A exceção não autoriza Terraform plan/apply real pelos agentes, hosted tests, promoção, HOM, mudanças em outras roles ou configuração geral da conta, nem alteração de `~/.aws/`. Operações IAM só abrangem as ações específicas que o owner autorizou para a operator: criação e inline, troca do nome com remoção da role anterior, atualizações de trust e, por pedido específico de 2026-10-24, substituição dos 16 ARNs ECR pelo único ARN `image-base-*` do §4.7, preservando ações e statements S3. Não há autorização automática para a próxima operação apenas porque a credencial permite executá-la.
- `allowed_account_ids = ["712107929769"]` no provider/backend e a postcondition de `aws_caller_identity` recusam outra conta. Toda sessão registra perfil, conta e ARN antes das demais chamadas. Nenhuma autorização é obtida de rótulo de sessão, nome de perfil ou condição da própria trust.

### 5.2.1 Preparo manual da operator: estado executado e regra para mudanças

O owner escolheu o GitHub Actions da V2, sem principal IAM local, e posteriormente definiu o nome `factory-distroless-pipeline-role` e somente a branch como variável. A trust exigida continua sendo a do §4.6. A E-9 e sua configuração foram lidas em operações de read-back registradas nos históricos indicados abaixo; isso não prova assunção OIDC real. A role anterior `distroless-v2-dev-operator` e sua inline foram removidas na troca autorizada de 2026-10-24. A E-9 foi removida em 2026-10-27 e recriada em 2026-11-04, conforme a cronologia abaixo. Não recriar a role anterior nem adotar a operator no Terraform.

O preparo externo da role única é do owner e fora do repositório: `CreateRole` com `Path=/`, `MaxSessionDuration=3600`, sem boundary (RG-1), e `PutRolePolicy` com o nome da role e o conteúdo que atende aos requisitos dos §4.7 e §4.8, sem managed policies ou `PassRole`. Registro histórico: antes da emenda, o conteúdo era o JSON do §4.7 anterior. Mudanças e troca de nome foram ações explícitas do owner, não compensação automática de falha. Qualquer mudança futura na trust, permissões ou identidade segue decisão explícita e **novo read-back** (§4.10); role preexistente inesperada interrompe o preparo. Uma criação sem inline confirmada é preparo incompleto, sem apagar ou compensar automaticamente. A trust é documento separado da única policy inline de permissões.

Em 2026-10-24, por novo pedido específico do owner, o Codex substituiu os 16 ARNs ECR pelo ARN com prefixo do §4.7 usando `PutRolePolicy`. O Access Analyzer retornou zero findings; 80 decisões do simulador IAM foram conferidas (12 concessões esperadas e 68 recusas por ausência de concessão), incluindo novos frameworks runtime/dev, outros prefixos/contas/regiões e ações não autorizadas. A releitura da inline confirmou o documento proposto e a preservação dos três statements S3 e das quatro ações ECR. Isso valida a configuração da policy; não demonstra assunção OIDC nem operação S3/ECR real.

**Cronologia factual complementar — fonte histórica, não prova de assunção OIDC.** A OWNER_DECISION de 2026-11-04, #20 comentário 6642542265, cita o relatório operacional cujo SHA-256 é `f5b961cc17afc9335228a331d1b9bebfb0a56727579ba5d56d22db7c84b5b093`. Os fatos e horários UTC abaixo são os registrados nessa fonte; não afirmam que a role foi assumida por OIDC, exercitada por workflow ou que suas permissões efetivas foram provadas.

| Data (UTC) | Fato de configuração registrado | Eventos |
| --- | --- | --- |
| 2026-10-24 | Troca da operator anterior pela E-9 `factory-distroless-pipeline-role` | 03:21:29Z `CreateRole` e 03:22:53Z `PutRolePolicy` de `distroless-v2-dev-operator`; 03:38:49Z `CreateRole` e 03:38:50Z `PutRolePolicy` da E-9; 03:39:56Z `DeleteRolePolicy` e 03:39:57Z `DeleteRole` da role anterior; 04:12:06Z e 04:18:24Z `UpdateAssumeRolePolicy`, e 04:57:25Z `PutRolePolicy` da E-9 |
| 2026-10-26 | Atualização da inline da E-9 | 03:49:39Z `PutRolePolicy` |
| 2026-10-27 | Criação da role `alric-github-repo-factory-distroless-v2`, com a mesma trust da E-9 e uma inline diferente da aprovada | 03:21:06Z `CreateRole` e 03:21:07Z `PutRolePolicy` |
| 2026-10-27 | Remoção da E-9 | 16:00:38Z `DeleteRolePolicy` e 16:00:39Z `DeleteRole` |
| 2026-11-04 | Execução B1: remoção da role `alric-github-repo-factory-distroless-v2` e recriação da E-9 com a trust do §4.6 e a inline inicial do §4.7 | 20:47:44Z `DeleteRolePolicy` e 20:47:56Z `DeleteRole` da role `alric-github-repo-factory-distroless-v2`; 20:48:10Z `CreateRole` e 20:48:22Z `PutRolePolicy` da E-9. O relatório atribui as quatro escritas à identidade do owner, cada uma executada uma vez e sem erro |

Segundo o mesmo relatório, os read-backs R1 (20:49:09Z–20:49:17Z) e R2 (20:58:56Z–20:59:04Z) registraram 10/10 verificações de configuração cada. São evidências de configuração reportadas pelo operador, não prova de assunção OIDC, permissões efetivas, nem revisão independente. A E-9 esteve ausente da AWS entre 2026-10-27T16:00:39Z e 2026-11-04T20:48:10Z; a role `alric-github-repo-factory-distroless-v2` existiu entre 2026-10-27T03:21:06Z e 2026-11-04T20:47:56Z. O conteúdo da inline de 2026-10-26 não está caracterizado aqui. Nenhum RoleId, documento de trust ou policy, saída bruta ou caminho local é publicado. Esta cronologia não altera os requisitos nem os pareceres anteriores e não autoriza nova operação AWS.

Depois dessa cronologia, o owner gravou a inline de 2026-11-07 (registro de release e aprovação, e a assinatura da `go1-26`) e a inline final de 2026-11-09. O read-back desta última ([F57]: 12 statements, uma inline, nenhuma managed, trust igual) é a base das tabelas dos §4.7 e §4.8. Ele registra configuração, não assunção OIDC nem permissões efetivas.

Esta CL registra os fatos autorizados e não determina a repetição de suas operações AWS. O inventário e o read-back do owner continuam necessários antes do apply. A autorização de usar credenciais locais não libera fluxo local de `AssumeRole` para a role única: ela aceita exclusivamente `AssumeRoleWithWebIdentity` no contexto GitHub contratado.

### 5.3 Perfis dos agentes

- O owner cria os perfis em `~/.aws/config`; os agentes nunca alteram `~/.aws/` (acordo §11). **Não há perfil de agente para a role única**: ela é assumida só por web identity, dentro de um job do GitHub, nunca por `source_profile` com IAM local. O exemplo de perfil `distroless-v2-dev-conformance-kiro` (com `source_profile` e `role_session_name = kiro-ki08`) foi retirado com a role de conformidade.
- Os perfis que restam são os do owner (apply e read-back) e o de leitura do KI-09 (E-2). Nenhum deles assume a role única.
- Convenção do nome da sessão do job: `<frente>-<tarefa>` em minúsculas, com sufixo opcional. É **só convenção**: nenhuma trust impõe nome de sessão (§4.6, T-R5); o nome é rótulo escolhido pelo job, vai para `provenance.operator` (CL-09), não concede autoridade nem exclusão de escritores e, com uma role só, é o **único** distintivo entre execuções.
- O perfil de leitura do KI-09 (E-2) não assume nenhuma role desta fundação.

### 5.4 Conferência de identidade no início de cada sessão

```sh
aws sts get-caller-identity --profile "$PROFILE" --output json --no-cli-pager
```

| Perfil | `Account` | `Arn` esperado |
| --- | --- | --- |
| owner | `712107929769` | o ARN declarado pelo owner, diferente da role única |
| leitura do KI-09 | `712107929769` | o ARN de leitura declarado pelo owner na AUT-1 |
| role única (job GitHub, workflow de promoção ou de conformidade) | `123456789012` | `arn:aws:sts::123456789012:assumed-role/factory-distroless-pipeline-role/<nome da sessão do workflow>`; nenhuma assunção IAM local |

`GetCallerIdentity` não precisa de permissão e funciona até sob Deny explícito ([F29], VERIFICADO). Qualquer divergência de conta ou ARN encerra a sessão sem outra chamada.

### 5.5 Prova da trust: o que sobrou

A prova T-1 a T-4 da primeira janela do KI-08 foi retirada em parte: T-1 (sessão positiva pelo perfil de conformidade), T-2 (nome de sessão recusado pela trust da conformidade) e T-4 (duração acima do máximo, pelo perfil da conformidade) tinham como objeto a role de conformidade e a identidade base do Kiro, e não existem mais. Uma prova **positiva** da assunção só existe dentro de um job do GitHub: ela é parte da primeira execução de cada workflow, não um passo local. O que continua aplicável é T-3:

| Caso | Comando | Esperado |
| --- | --- | --- |
| T-3 a role única não aceita IAM local | `aws sts assume-role --role-arn arn:aws:iam::123456789012:role/factory-distroless-pipeline-role --role-session-name <nome> --duration-seconds 900 --profile <perfil de um principal IAM local> --query AssumedRoleUser.Arn --output text --no-cli-pager` | saída 254, `AccessDenied`: a trust não admite `sts:AssumeRole`, independentemente do principal IAM ou nome de sessão |

O T-3 é uma prova negativa do **comportamento**; o texto da trust (T-R1) é conferido pelo read-back (§4.10). `--query AssumedRoleUser.Arn` garante que nenhuma credencial seja impressa, mesmo se o caso tiver sucesso inesperado. Códigos de saída da CLI: 254 é erro devolvido pelo serviço, 255 é falha geral ([F40], VERIFICADO). Repetir uma vez depois de alguns minutos antes de declarar defeito, com o IAM propagado ([F30], VERIFICADO).

### 5.6 MFA, duração e limites

- A duração máxima de sessão da role única é **3600 s**, o menor valor que o IAM aceita, e é requisito do owner (RG-1), não recurso Terraform; a CL-09 deriva dela o limite da invocação. Encadear roles limita a sessão a 1 hora de qualquer forma ([F32], VERIFICADO).
- MFA não é exigido ([P-2], sem objeto: a role de conformidade com principais IAM deixou de existir): `aws:MultiFactorAuthPresent` não existe para identidades federadas, e exigir MFA na trust quebraria sessões não interativas ([F31], VERIFICADO).
- `sts:SourceIdentity` não é exigido.
- Uma falha de renovação de credencial aparece como erro do STS, não do S3; o transporte (CL-11) a propaga como defeito.

## 6. Layout do Terraform [D-A8]

### 6.1 Árvore

```text
infra/
  .gitignore
  README.md
  catalog/artifacts.json
  modules/
    s3-bucket/       versions.tf  variables.tf  main.tf  outputs.tf
    ecr-repository/  versions.tf  variables.tf  main.tf  outputs.tf
  bootstrap/
    versions.tf  providers.tf  backend.tf  main.tf  outputs.tf  .terraform.lock.hcl
    tests/bootstrap.tftest.hcl
    tests/expected/state-bucket-policy.json
    tests/expected/plan-addresses.txt
  dev/
    versions.tf  providers.tf  backend.tf  variables.tf  locals.tf  main.tf  outputs.tf  .terraform.lock.hcl
    policies/ecr-lifecycle-image-base.json
    policies/ecr-lifecycle-conformance.json
    tests/s3.tftest.hcl  tests/ecr.tftest.hcl  tests/guards.tftest.hcl
    tests/expected/records-bucket-policy.json
    tests/expected/conformance-bucket-policy.json
    tests/expected/conformance-unversioned-bucket-policy.json
    tests/expected/plan-addresses.txt
  tools/verify_plan.py
```

Nenhum código Python de runtime fica sob `infra/`; `verify_plan.py` é ferramenta do operador, só biblioteca padrão. Desde a emenda de 2026-11-04 a árvore não tem módulo, teste nem fixture de IAM: a role única é do owner, fora do Terraform e do repositório, e nenhum JSON de trust ou de policy é versionado (§4.1).

### 6.2 Versões, provider e backend (texto exato)

`infra/bootstrap/versions.tf` e `infra/dev/versions.tf`:

```hcl
terraform {
  required_version = ">= 1.11.0, < 2.0.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "6.70.0"
    }
  }
}
```

`versions.tf` de cada módulo (sem restrição de versão: a do root vale sozinha, e o lock fica igual ao de referência, §6.7):

```hcl
# The roots pin the provider exactly (6.70.0); a module only names its source.
terraform {
  required_version = ">= 1.11.0, < 2.0.0"

  required_providers {
    aws = {
      source = "hashicorp/aws"
    }
  }
}
```

`infra/bootstrap/providers.tf` e `infra/dev/providers.tf`:

```hcl
# Credentials come only from the environment of the owner's shell (AWS_PROFILE set
# to the owner's named profile); no profile, key or role appears in code.
provider "aws" {
  region              = "us-east-1"
  allowed_account_ids = ["712107929769"]
}
```

`infra/bootstrap/backend.tf`:

```hcl
# First apply: local state through an uncommitted backend_override.tf (CL-10
# section 8). Afterwards the state lives in the bucket that this root creates.
terraform {
  backend "s3" {
    bucket              = "712107929769-distroless-v2-tfstate"
    key                 = "bootstrap/terraform.tfstate"
    region              = "us-east-1"
    use_lockfile        = true
    encrypt             = true
    allowed_account_ids = ["712107929769"]
  }
}
```

`infra/dev/backend.tf`:

```hcl
terraform {
  backend "s3" {
    bucket              = "712107929769-distroless-v2-tfstate"
    key                 = "dev/terraform.tfstate"
    region              = "us-east-1"
    use_lockfile        = true
    encrypt             = true
    allowed_account_ids = ["712107929769"]
  }
}
```

- `required_version = ">= 1.11.0, < 2.0.0"` mantém a D-A8 (Terraform >= 1.10) e sobe o piso para a versão em que o lock nativo do S3 ficou disponível de forma geral e o DynamoDB foi depreciado ([F19], VERIFICADO) [P-7]. O Terraform local é 1.15.8.
- `use_lockfile = true` e nenhum `dynamodb_table` (depreciado) ([F19], VERIFICADO). Nenhuma credencial, perfil ou role em backend nem provider.
- `allowed_account_ids` no backend e no provider. O ID da conta já faz parte dos nomes da D-A4, então uma configuração parcial do backend não o esconderia.

### 6.3 Sem variável de entrada

Desde a emenda de 2026-11-04 o `infra/dev` **não tem variável** `trusted_principal_arns` nem outra: sem role de conformidade não há principal IAM a confiar, e a role única é do owner, fora do Terraform. O arquivo `infra/dev/variables.tf` não existe, e o plano e o apply do `dev` não usam `-var-file` (§8.5). O texto da variável e suas validações (`trusted_principal_arns.conformance`, a lista sem repetição, o formato de ARN de usuário ou role da conta DEV e a exclusão das roles `distroless-v2-*`, `aws-reserved` e da operator) foram **retirados**; a proibição de que principal IAM local assuma a role única agora é requisito de trust (§4.6, T-R1) e prova T-3 (§5.5).

- O ARN da role única é literal nominal nos documentos do §4 e a existência dela é comprovada pelo KI-09 (read-back do §4.10), não pelo plano.

### 6.4 Módulos

`modules/s3-bucket`:

| Entrada | Tipo | Validação |
| --- | --- | --- |
| `name` | `string` | 3 a 63 caracteres `[a-z0-9-]`, começa e termina com letra ou dígito, sem `--`, sem prefixo `xn--`, `sthree-` ou `amzn-s3-demo-`, sem sufixo `-s3alias` |
| `versioning` | `string` | `Enabled` ou `NeverEnabled` |
| `policy` | `string` | JSON cujo primeiro statement tem `Sid = "DenyInsecureTransport"` |
| `lifecycle_profile` | `string` | `NONE` ou `DISPOSABLE_1_DAY` |
| `tags` | `map(string)` | — |

Recursos: os do §3.2 e §3.3, com `aws_s3_bucket_versioning.this` em `count = var.versioning == "Enabled" ? 1 : 0` e `aws_s3_bucket_lifecycle_configuration.this` em `count = var.lifecycle_profile == "DISPOSABLE_1_DAY" ? 1 : 0` (regras A e B com versionamento, regra A' sem). Todo controle usa `bucket = aws_s3_bucket.this.bucket` (o nome configurado, conhecido no plano; o `id` é desconhecido sob mock, [F21] VERIFICADO). A política tem `depends_on` sobre ownership, public access block, criptografia, versionamento e lifecycle.

Saídas: `name`; `arn` (`"arn:aws:s3:::${aws_s3_bucket.this.bucket}"`); `settings`, um objeto com exatamente estes atributos, lidos dos recursos: `force_destroy`, `object_lock_enabled`, `tags`, `control_buckets` (conjunto dos `bucket` de todos os controles), `object_ownership`, `public_access_block` (os quatro booleanos por nome), `encryption` (`sse_algorithm`, `bucket_key_enabled`, `blocked_encryption_types`), `versioning_status` (`null` sem versionamento), `policy` e `lifecycle_rules` (lista de objetos `id`, `status`, `filters`, `expiration_days`, `expired_object_delete_marker`, `noncurrent_days`, `abort_incomplete_upload_days`, `transitions`, cada um projetado da regra; nunca a regra inteira, que traria o atributo depreciado `prefix`).

`modules/ecr-repository`:

| Entrada | Tipo | Validação |
| --- | --- | --- |
| `name` | `string` | 2 a 256 caracteres e o padrão de nomes do ECR ([F47], VERIFICADO) |
| `lifecycle_policy` | `string` | JSON com a chave `rules` |
| `tags` | `map(string)` | — |

Recursos: `aws_ecr_repository.this` e `aws_ecr_lifecycle_policy.this`, com os valores fixos do §3.3. Saídas: `name`; `repository_url`; `settings` com `image_tag_mutability`, `exclusion_filters` (lista de `{ filter, filter_type }`), `encryption_types` (lista), `scan_on_push`, `force_delete`, `tags`, `lifecycle_repository` e `lifecycle_policy`.

As saídas `settings` existem para os testes: as asserções de um `run` só alcançam o root e as saídas dos módulos, não os recursos internos de um módulo chamado.

### 6.5 Root `dev`: locais e chamadas

- `locals.tf` define: `account_id = "712107929769"`, `region = "us-east-1"`, `artifacts = jsondecode(file("${path.module}/../catalog/artifacts.json"))`, os nomes da D-A4 e o nome reservado ausente do G8, os ARNs do §3.1, `image_base_repository_arns` (na ordem de `local.artifacts`), as tags base e os documentos dos recursos geridos do §4 como objetos HCL; não há documento, fixture ou recurso de IAM. Os statements repetidos (TLS, Deny condicionais, `DenyVersioningChange`) podem ser montados uma vez e reutilizados, desde que o documento final seja o do §4.
- `main.tf` tem `data "aws_caller_identity" "current"` com uma `postcondition` no bloco `lifecycle` (`condition = self.account_id == local.account_id`; `error_message = "The credentials do not belong to the DEV account 712107929769."`) e as cinco chamadas de módulo do §3.3, com `policy = jsonencode(...)` e `lifecycle_policy = file("${path.module}/policies/<arquivo>.json")`.
- O `infra/bootstrap/main.tf` segue a mesma forma: os locais do bucket de estado, a mesma `postcondition` e `module "state_bucket"` com `versioning = "Enabled"` e `lifecycle_profile = "NONE"`.

### 6.6 Catálogo e paridade

`infra/catalog/artifacts.json`, texto exato (24 nomes, na ordem de `catalog_artifacts()`, formatado com `json.dumps(lista, indent=2) + "\n"`):

```json
[
  "dotnet10",
  "dotnet10-dev",
  "go1-25",
  "go1-25-dev",
  "go1-26",
  "go1-26-dev",
  "go1-27",
  "go1-27-dev",
  "java21",
  "java21-dev",
  "java25",
  "java25-dev",
  "nodejs22",
  "nodejs22-dev",
  "nodejs24",
  "nodejs24-dev",
  "nodejs26",
  "nodejs26-dev",
  "python3-13",
  "python3-13-dev",
  "python3-14",
  "python3-14-dev",
  "python3-15",
  "python3-15-dev"
]
```

É a única fonte dos 24 nomes na IaC (D-A8). O teste Python compara a lista, na ordem, com `distroless_factory.catalog.units.catalog_artifacts()` ([F49], VERIFICADO em `bd0a24d`); acrescentar uma unidade ao catálogo sem atualizar o arquivo quebra a suíte. Entre o #132 e a D17 (#211), um auxiliar do mesmo nome no fim do módulo de teste fazia PY-01 e PY-02 compararem o arquivo com ele mesmo; a D17 corrigiu.

### 6.7 Lock file

- Gerado em cada root com `terraform -chdir=infra/<root> providers lock -platform=linux_amd64 -platform=darwin_arm64`, que baixa os pacotes do `registry.terraform.io`.
- Precisa conter `version = "6.70.0"`, `constraints = "6.70.0"` e os dois hashes `h1:`: `h1:HCr4MYgxlkFBOAeWKOoktNNzZaQX8ZZY4YTxmL/1V/Y=` (`linux_amd64`) e `h1:L+05gOXA+kdYTtayIw0WxdaTp3JryZCMZpfrJVhoJA0=` (`darwin_arm64`), além dos 16 `zh:` ([F23], VERIFICADO). Os locks de referência dos dois roots são iguais ao da pesquisa, com SHA-256 `d95c35df805040cd46ce41781b48f83e8d782b77bb4236ef0499ce2a2fd63a6b`, e a CO-06 deve chegar ao mesmo arquivo (PROVÁVEL: o conteúdo depende só da versão, da restrição e das plataformas).
- Os módulos não declaram versão do provider: a restrição exata fica só nos roots, e o lock registra uma restrição só.
- O pin 6.70.0 é de 2026-10-21 ([F23]); escolher uma versão mais antiga é decisão do owner (P-7) e exige refazer o gate e os locks.

### 6.8 `.gitignore` e `README.md`

`infra/.gitignore`, texto exato:

```text
# Terraform working files never enter the repository (CL-10 section 6).
.terraform/
*.tfstate
*.tfstate.*
*.tfplan
*.tfplan.json
*_override.tf
*_override.tf.json
*.tfvars
*.tfvars.json
crash.log
crash.*.log
```

`.terraform.lock.hcl` continua versionado. O `.gitignore` da raiz é do integrador (acordo §2): os padrões do Terraform já estão nele desde `30235dd` (§13.2); o `infra/.gitignore` os repete e acrescenta `*.tfvars`, para que `infra/` se proteja sozinho.

`infra/README.md`, em português, curto: o que cada root cria, o gate offline do §7.1, o aviso de que nenhum estado, plano, `*.tfvars` ou `*_override.tf` entra no Git e de que nenhum `terraform plan` com credenciais nem `apply` acontece fora do procedimento do owner (§8), e um link para este contrato. Não repete o procedimento.

### 6.9 Verificador de plano `infra/tools/verify_plan.py`

Uso: `python3 -I -B infra/tools/verify_plan.py --root {bootstrap,dev} --plan-json <saída de terraform show -json>`. Só biblioteca padrão, Python >= 3.12, sem rede, sem AWS e sem ler credencial; código e mensagens em inglês. Lê o JSON do plano, `infra/<root>/tests/expected/plan-addresses.txt`, os fixtures do §4 e as duas lifecycles do §10, sempre a partir do próprio caminho, e confere as saídas da raiz contra o §3.4. Imprime um único documento JSON (`root`, `plan_json`, `result`, `checks`; cada check com `check`, `result` `PASS` ou `FAIL` e `detail`) e sai com 0 só se todo check passar; com 1 em qualquer outro caso, inclusive JSON ilegível ou com chave repetida.

| Check | Regra |
| --- | --- |
| `terraform_version` | `>= 1.11.0` e `< 2.0.0` |
| `format_version` | começa com `1.` |
| `plan_is_complete` | `complete` é `true` e `errored` é `false` |
| `no_resource_drift` | `resource_drift` ausente ou vazio |
| `prior_state_within_contract` | os endereços gerenciados de `prior_state` estão contidos em `plan-addresses.txt` |
| `action <endereço>` | modo `managed`; `["create"]` se o endereço não está no estado anterior, `["no-op"]` se está; `provider_name` igual a `registry.terraform.io/hashicorp/aws`; nenhum `importing` nem `previous_address` |
| `data_source <endereço>` | só `data.aws_caller_identity.current`, com `["read"]`, se aparecer |
| `address_set` | os endereços gerenciados de `resource_changes` são exatamente os de `plan-addresses.txt` |
| `output <nome>` | saída do §3.4: `["create"]` se o estado anterior não a tem, `["no-op"]` se tem; saída fora do §3.4: só `["delete"]`, e só se o estado anterior a tem (a antiga `roles` do `dev`); o único `["update"]` aceito é o da saída `repositories` do `dev` que só ganha entradas (#132, abaixo); qualquer outra ação, inclusive outro `update`, reprova |
| `output_set` | as saídas depois do plano (as de `output_changes` sem `delete`) são exatamente as do §3.4: `state_bucket` no `bootstrap`; `buckets` e `repositories` no `dev` |
| `applyable_matches_changes` | `applyable` é `true` quando há pelo menos uma ação de recurso **ou** de saída da raiz diferente de `no-op`, e `false` quando todas são `no-op` ([F59]) |
| `policy <endereço>` | o `policy` planejado de cada política de bucket e lifecycle do ECR é igual ao fixture ou ao arquivo do §10; políticas de bucket comparadas na forma canônica do §4.1, lifecycles como JSON |

- `plan-addresses.txt`: um endereço por linha, em ordem de bytes (`LC_ALL=C sort`), 6 linhas no `bootstrap` e 69 no `dev`, exatamente os endereços do §3.2 e do §3.3 (os do `dev` com `module.image_base_repository["<artefato>"]` para cada um dos 24).
- O verificador não atesta trust, permissões, existência ou ausência de drift da role única: isso é do read-back do owner (§4.10). Qualquer recurso `aws_iam_*`, `module.conformance_role` ou `module.operator_role` é endereço fora da lista e reprova. O check `trust <endereço>` da versão anterior foi retirado.
- Aceita o plano novo (tudo `create`), o retomado depois de uma falha parcial (`create` para o que falta, `no-op` para o que já existe) e o estável (tudo `no-op`); recusa qualquer `update`, `delete`, substituição, importação ou endereço fora da lista.
- Aceita também o primeiro plano do `dev` depois da reconciliação de 2026-11-09: 53 `no-op`, a saída `roles` que o estado ainda guarda com `delete`, `buckets` e `repositories` com `no-op`, e `applyable: true`. É o único efeito esperado da remoção (nenhum recurso muda), e aplicá-lo só reescreve as saídas no estado; a decisão é do owner. Uma saída do contrato com `update` reprova mesmo num plano retomado: falha fechada, e o owner investiga. A única exceção (#132, emenda de 2026-11-11) é a saída `repositories` do `dev` que o estado anterior já tem, quando o mesmo plano cria repositórios `image-base-*`: passa só se `before` for o valor que o estado guarda (não sensível), `after` mantiver cada entrada de `before` e o `conformance` sem mudança, ganhar exatamente uma entrada `<artefato> = "image-base-<artefato>"` por `module.image_base_repository["<artefato>"].aws_ecr_repository.this` em `["create"]` no plano, e nenhuma parte for desconhecida (`after_unknown`) ou sensível. Entrada removida, renomeada ou substituída, chave nova, entrada sem criação ou criação sem entrada reprovam. A regra é só da saída: as ações de recurso continuam como acima, e um `update` de recurso existente reprova. Não muda o procedimento do §8, que continua exigindo `PASS`.
- Forma do JSON observada no Terraform 1.15.8, offline, com recursos internos: `format_version` `1.2`; `applyable`, `complete` e `errored` presentes; um plano estável traz `applyable: false`, entradas `no-op` em `resource_changes` e `prior_state` com os endereços aplicados ([F43], VERIFICADO). Por isso o verificador compara `applyable` com a existência de mudanças, em vez de exigir `true`. Uma mudança de saída da raiz conta como mudança: no Terraform 1.15.8, `ChangesSrc.Empty` considera a ação de cada saída da raiz, `applyable` é a negação disso, e `-detailed-exitcode` devolve 2 nesse caso ([F59], VERIFICADO no código-fonte; não reproduzido com um plano).

#### Primeiro plano do backend HOM

No Terraform 1.15.8, o primeiro plano do root `bootstrap-hom` pode incluir a saída `state_bucket` em `prior_state` após o refresh de `data.aws_caller_identity.current`. No plano observado na #41, a saída tem ação `create`. Para verificar se ela já existia no início, é preciso ler o snapshot da execução anterior (`tfstate-prev`) no mesmo binário. O Terraform grava separadamente o estado após o refresh em `tfstate`. [Formato gravado pelo Terraform 1.15.8](https://github.com/hashicorp/terraform/blob/v1.15.8/internal/plans/planfile/writer.go)

O ponto de entrada continua em `infra/tools/verify_plan.py`. A extensão HOM da #41 acrescenta o auxiliar `infra/tools/verify_saved_bootstrap.py` ao pacote do operador. O modo `--root bootstrap-hom --saved-plan <arquivo> --expected-sha256 <digest>` verifica esse primeiro plano. O digest vem do registro de revisão do binário. O verificador confere o SHA-256 dos bytes privados, deles lê os snapshots e deles deriva o JSON com `terraform show -json`. O modo aceita Terraform 1.15.8, formato público 1.2 e snapshots internos v4, com uma única entrada de cada um de `tfplan`, `tfstate-prev` e `tfstate`. Qualquer ambiguidade reprova o plano. O modo `--plan-json` continua julgando a entrada pelo estado representado no JSON.

Para reconhecer uma primeira criação de `state_bucket`, o verificador exige todas as condições abaixo.

1. O estado anterior tem serial zero, linhagem vazia, zero recursos e zero saídas. O estado após o refresh conserva o serial e a linhagem e contém apenas a leitura raiz `data.aws_caller_identity.current` da conta HOM e a saída `state_bucket`. O estado publicado por `terraform show` corrobora essa leitura e essa saída. Em state v4, a ausência do atributo `sensitive` na saída tem valor falso.
2. O conjunto de recursos gerenciados coincide com os seis endereços de `infra/bootstrap-hom/tests/expected/plan-addresses.txt`. Cada um tem ação `create` e `before: null`. Alteração, destruição, substituição, importação, movimentação, endereço repetido ou estado gerenciado anterior reprovam o plano.
3. A única mudança de saída é a criação de `state_bucket`, com `before: null` e valores integralmente conhecidos e não sensíveis. O nome do bucket na criação do recurso deve coincidir com o inventário HOM. A partir desse nome, o verificador forma `arn:aws:s3:::<nome>` e confere o par nome/ARN em `output_changes`, em `planned_values` e nas representações interna e pública do estado após o refresh. O atributo `arn` calculado pelo provider pode estar desconhecido no plano do recurso.
4. O verificador aplica os demais checks do §6.9, inclusive os de integridade do plano, drift, endereços, ações, política do bucket e ausência de IAM. Somente o check de criação de `state_bucket` admite a evidência complementar do estado anterior. Falha de leitura, renderização, vínculo do digest ou qualquer outro check produz `FAIL` e código de saída 1.

#### Primeira fundação de dados HOM com RD-02 e RD-06 fechados

**Proposta para ratificação específica do Owner na #41.** O primeiro plano de `infra/hom` usa o backend S3 já conferido, o Terraform 1.15.8 e o provider AWS 6.70.0 do lock revisado. O modo suplementar é `--root hom --saved-plan <binário> --expected-sha256 <SHA-256>`. O operador parte do root inicializado e preserva o binário e o relatório em área privada. A aceitação do mecanismo e a autorização do hash do plano são atos distintos.

1. O verificador lê o binário cujo digest foi revisado. Confere os arquivos de configuração e a seleção de módulos da exportação revisada, o lock e a igualdade entre catálogo, recursos e policies projetadas. O estado anterior está vazio, com serial zero e lineage vazio. Após o refresh existe apenas a identidade raiz da conta HOM e o conjunto exato das dez saídas. Cada saída tem o tipo e o valor esperados e coincide no snapshot atualizado, no JSON renderizado e na projeção planejada. Cada mudança de saída é uma criação conhecida, com `before: null` e sem dados sensíveis.
2. Os 45 recursos gerenciados de `hom/tests/expected/foundation-plan-addresses.txt` têm ação única de criação. Drift, movimento, importação, estado gerenciado anterior e qualquer ação adicional reprovam. Os seletores de expiração de registros e de imagens de release ficam ausentes. As três lifecycles descartáveis apontam exclusivamente aos recursos de conformidade. O modo JSON independente continua com as regras gerais do §6.9.
3. Nos 25 ECR a criptografia planejada deve ser `AES256`. Para essa configuração o provider pode deixar apenas a folha opcional `kms_key` computada mesmo com entrada nula nos módulos revisados. Nesse caso, a projeção conhecida tem exatamente um bloco com `encryption_type: AES256`, e sua máscara de valores desconhecidos é exatamente `[{"kms_key":true}]`. Tipo de criptografia desconhecido, outra folha desconhecida no bloco, chave concreta, configuração KMS ou marca sensível reprovam. O recibo indica a leitura pendente. Depois da aplicação autorizada, a leitura independente dos 25 repositórios deve confirmar `encryptionConfiguration` igual a `{"encryptionType":"AES256"}`, conferindo ARN e região para cada um.
4. O Owner confirma a sessão administrativa temporária, conta, região, chave de backend `hom/terraform.tfstate` e bloqueio do estado antes da geração do plano. Usa o root e lock revisados, os endpoints da conta HOM e o comando normal de plan, sem override nem `-target`. Registra a geração e o hash e confere os mesmos bytes antes do apply. O verificador consegue reproduzir a forma do plano também com serviços simulados. A origem AWS da execução, a autorização administrativa e a existência das configurações após o apply exigem os respectivos recibos reais.

## 7. Testes offline

Os testes e contagens abaixo são requisitos da entrega futura. Evidência histórica do Anexo B não equivale a execução desta versão alinhada. Os 2 runs de bootstrap permanecem; no `dev` ficam os runs de S3, ECR e guardas e **saem** os de IAM (TF-I1 a TF-I10), que não têm mais objeto. O autor informa a contagem real e qualquer teste adicional.

### 7.1 Gate offline

Nenhum comando abaixo lê credencial, acessa a AWS ou depende da data corrente. A rede só é usada pelo `init`, para baixar `hashicorp/aws` 6.70.0 do `registry.terraform.io`, conferido contra o lock por `-lockfile=readonly` ([F20], VERIFICADO).

```sh
W=/Users/USER/Desktop/distroless-solution/worktrees-v2/kiro-contracts   # implementação Terraform da CO-06 nesta rodada
terraform fmt -check -recursive "$W/infra"
for ROOT in bootstrap dev; do
  terraform -chdir="$W/infra/$ROOT" init -backend=false -input=false -lockfile=readonly
  terraform -chdir="$W/infra/$ROOT" validate
  terraform -chdir="$W/infra/$ROOT" test
done
"$W/.venv/bin/python" -m unittest discover -s "$W/tests" -t "$W"
```

- Ambiente neutro, em que a referência passou (Anexo B): `env -i HOME=<diretório de trabalho> PATH=<com o terraform> AWS_CONFIG_FILE=/dev/null AWS_SHARED_CREDENTIALS_FILE=/dev/null AWS_EC2_METADATA_DISABLED=true CHECKPOINT_DISABLE=1 TF_CLI_CONFIG_FILE=/dev/null` ([F55], [F56]). No macOS, `TMPDIR` fica no diretório temporário padrão do usuário: um caminho longo quebrou o handshake do plugin do provider na pesquisa (PROVÁVEL: limite de tamanho do caminho de socket Unix; [F52]).
- `terraform test` não usa o backend: com `mock_provider` e `command = plan`, nenhum run inicializa o S3 nem configura o provider de verdade ([F21], VERIFICADO; a referência passou sem nenhuma credencial).
- tflint não é usado nem exigido (D-A8). A suíte Python roda em 3.12 e 3.15, editável e instalada fora da raiz, como todo gate da V2 (acordo §8).

### 7.2 Testes do Terraform

Regras de todo `*.tftest.hcl`:

- O primeiro bloco é `mock_provider "aws"` com `mock_data "aws_caller_identity" { defaults = { account_id = "712107929769" } }`. Nenhum bloco `provider`, nenhum `command = apply`; todo `run` declara `command = plan`. Sem isso, um `terraform test` com credenciais criaria infraestrutura real ([F21], VERIFICADO): é a razão do teste PY-06.
- Asserções só sobre valores configurados: nomes, `tags` (nunca `tags_all`), documentos de política com `jsondecode(...) == jsondecode(file(...))`, e as saídas `settings` dos módulos (§6.4). Atributos computados (ARNs, `repository_url`) são desconhecidos no plano simulado ([F21], VERIFICADO).
- Sem principais de teste: o `dev` não tem variável (§6.3) nem recurso IAM, e nenhum fixture de role é versionado.

| ID | Arquivo e run | Asserções |
| --- | --- | --- |
| TF-B1 | `bootstrap/tests/bootstrap.tftest.hcl`, `state_bucket_matches_the_contract` | nome e ARN do bucket de estado; todo controle aponta para o bucket; `force_destroy` e `object_lock_enabled` falsos; versionamento `Enabled`; os quatro bloqueios de acesso público; `BucketOwnerEnforced`; `AES256`, `bucket_key_enabled = false` e `["SSE-C"]`; política igual a `state-bucket-policy.json`; nenhuma regra de lifecycle; tags exatas |
| TF-B2 | idem, `refuses_another_account` | `override_data` com a conta `248908662184` em `data.aws_caller_identity.current`; `expect_failures = [data.aws_caller_identity.current]` |
| TF-S1 | `dev/tests/s3.tftest.hcl`, `buckets_match_the_contract` | os três nomes da D-A4; controles no bucket certo; proteções, ownership, bloqueios e criptografia como no TF-B1; versionamento `Enabled`, `Enabled` e ausente (nulo) no nunca versionado; cada política igual ao fixture; nenhuma regra de lifecycle no bucket de registros; regras A e B exatas no de conformidade e A' no nunca versionado (ids, `status`, filtro único, `days`, `noncurrent_days`, `expired_object_delete_marker`, `days_after_initiation`, nenhuma transição); tags com `Repository` da V2 |
| TF-S2 | idem, `bucket_module_refuses_a_policy_without_tls_first` | `module { source = "../modules/s3-bucket" }` com uma política sem `DenyInsecureTransport` primeiro; `expect_failures = [var.policy]` |
| TF-S3 | idem, `bucket_module_refuses_other_versioning_states` | `versioning = "Suspended"`; `expect_failures = [var.versioning]` |
| TF-E1 | `dev/tests/ecr.tftest.hcl`, `repositories_match_the_contract` | 24 instâncias, chaves iguais a `artifacts.json`; nomes `image-base-<artefato>` e `distroless-v2-conformance`; nos 25: `IMMUTABLE_WITH_EXCLUSION`, exatamente `[{filter = "stable", filter_type = "WILDCARD"}]`, `["AES256"]`, `scan_on_push`, `force_delete = false`, lifecycle no próprio repositório; lifecycle dos `image-base-*` igual a `ecr-lifecycle-image-base.json` e a do de conformidade igual a `ecr-lifecycle-conformance.json`; nenhuma regra `untagged` ou `any` nos `image-base-*`; tags com `Artifact` |
| TF-E2 | idem, `repository_module_refuses_an_invalid_name` | `name = "Image_Base"`; `expect_failures = [var.name]` |
| TF-I1 a TF-I10 | (retirados) `dev/tests/iam.tftest.hcl` e os runs `roles_match_the_contract`, `refuses_*` | **Sem objeto** desde a emenda de 2026-11-04: não há recurso nem variável de IAM. A trust e as permissões da role única são conferidas pelo read-back do owner (§4.10), não por teste offline |
| TF-G1 | `dev/tests/guards.tftest.hcl`, `accepts_the_dev_account` | a identidade simulada é a conta DEV |
| TF-G2 | idem, `refuses_the_hom_account` | como o TF-B2, no `dev` |
| TF-G3 | idem, `outputs_name_the_resources` | as saídas do §3.4: três buckets e 24 repositórios mais o de conformidade; nenhuma saída de role |

Total mínimo: 2 runs no `bootstrap` e 8 no `dev` (TF-S1 a TF-S3, TF-E1, TF-E2, TF-G1 a TF-G3; o número exato é o da contagem real do autor, que não pode remover nem enfraquecer estes). A CO-06 pode acrescentar runs.

### 7.3 Teste Python `tests/unit/catalog/test_infra_parity.py`

Um módulo só, sob `tests/unit/catalog/` (o `__init__.py` já existe). Só biblioteca padrão e o pacote; lê arquivos de `infra/` e as tabelas de requisitos dos §4.7 e §4.8 deste contrato, e nunca executa o Terraform, abre conexão, lê credencial, usa a data corrente ou pula teste. Importa `catalog_artifacts` e `canonical_units` (`distroless_factory.catalog.units`), `BuildTag` e `OperationId` (`distroless_factory.lifecycle.identity`), `Environment` e `EvidenceKind` (`distroless_factory.lifecycle.model`), e carrega `infra/tools/verify_plan.py` com `importlib.util.spec_from_file_location`. Todo JSON de `infra/` é lido com recusa de chave repetida.

| ID | Classe | Verificação |
| --- | --- | --- |
| PY-01 | `CatalogParityTests` | `infra/catalog/artifacts.json` é igual, na ordem, a `list(catalog_artifacts())` ([F49]) |
| PY-02 | idem | o arquivo é exatamente `json.dumps(lista, indent=2) + "\n"` |
| PY-03 | idem | todo `.json` de `infra/` está nesse formato canônico e não repete chave |
| PY-04 | idem | os 25 nomes de repositório seguem o padrão do ECR e têm de 2 a 256 caracteres ([F47]) |
| PY-05 | idem | `dev/tests/expected/plan-addresses.txt` tem 69 linhas em ordem, e as do ECR são exatamente as dos 24 artefatos; PY-01 e PY-02 comparam `artifacts.json` com o catálogo do pacote (D17, #211) |
| PY-06 | `OfflineTestHygieneTests` | todo `*.tftest.hcl` tem `mock_provider "aws"`, nenhum bloco `provider`, nenhum `command = apply`, e um `command = plan` por `run` |
| PY-07 | idem | nenhum `.tf` ou `.tftest.hcl` contém `profile`, `access_key`, `secret_key`, `token`, `shared_credentials_files`, `shared_config_files`, `skip_credentials_validation`, `skip_requesting_account_id` nem bloco `assume_role` ou `assume_role_with_web_identity` |
| PY-08 | idem | os dois `versions.tf` dos roots têm `required_version = ">= 1.11.0, < 2.0.0"`, `hashicorp/aws` e `version = "6.70.0"`; os dois locks têm `6.70.0` e os dois `h1:` do §6.7 |
| PY-09 | idem | os módulos `s3-bucket` e `ecr-repository` têm exatamente um `prevent_destroy = true` e nenhum `false` |
| PY-10 | idem | `infra/.gitignore` cobre `.terraform/`, `*.tfstate`, `*.tfstate.*`, `*.tfplan`, `*.tfplan.json`, `*_override.tf`, `*_override.tf.json`, `*.tfvars` e `*.tfvars.json` |
| PY-11 | idem | nenhum arquivo de `infra/` contém identificador da V1: `1360616627`, `alric-containers-image-base-tfstate`, `image-base-releases`, `distroless-sbom-analytics`, `alric-distroless-sbom`, `factory-distroless-pipeline-role-v1`, `alric-image-base-factory`, `alric-github-repo`, `github-actions-pipeline`, `AlricDev`, `factory-distroless-v1` |
| PY-12 | `PolicyDocumentTests` | as quatro políticas de bucket só têm `Deny` com `Principal: "*"`, versão `2012-10-17`, e começam por `DenyInsecureTransport` com `{"Bool": {"aws:SecureTransport": "false"}}` |
| PY-13 | idem | nos três buckets do `dev`, os dois Deny de escrita condicional têm as condições do §4.5 e os mesmos `Resource`, que cobrem toda chave de recibo e de evidência e nenhuma chave de estado, para os dois ambientes, as 12 unidades e os 24 artefatos; nos de conformidade, sob dois prefixos `runs/<id>/` de exemplo. O teste reproduz a semântica do `*` do IAM, que abrange `/` ([F3]) |
| PY-14 | idem | `DenyRecordDeletion` cobre toda chave lógica sob `v2/`; `DenyLifecycleConfiguration` e `DenyVersioningChange` com as ações exatas |
| PY-15 a PY-18 | (retirados) | **Sem objeto** desde a emenda de 2026-11-04: não há fixture de trust nem de policy de IAM no repositório (§4.1), então nenhum teste lê documentos de role. As regras que PY-15 a PY-18 verificavam (ações exatas, `RecordsWrite`, `ImageBaseRepositories`, trust) passam a ser requisitos conferidos pelo read-back do owner (§4.10), sem teste offline e sem JSON versionado. Offline, a tabela por classe dos §4.7 e §4.8 substitui os JSONs (PY-26 a PY-29) |
| PY-26 | `RoleRequirementTests` | nenhum documento nem código de role em `infra/`: nenhum JSON com `Allow`, principal federado ou ação `sts:`; nenhum `modules/iam-role`, `dev/variables.tf`, `aws_iam_*`, `operator_role` nem o nome da role em HCL; cada caso tem a sua contraprova numa cópia de `infra/` |
| PY-27 | idem | as saídas declaradas de cada root são exatamente as do §3.4; contraprova: a saída `roles` de volta |
| PY-28 | idem | as linhas das tabelas dos §4.7 e §4.8 (classe, `Sid`, recursos e ações) são iguais à transcrição do teste; contraprovas no texto: ação a mais, `Sid` trocado, linha a menos |
| PY-29 | idem | a tabela cumpre RG-3 (só a X-1 em `*`), RG-4, PR-1 a PR-4, PR-7, PR-8, PR-11 e PT-1 a PT-4; P-3 cobre toda chave DEV de recibo, evidência, estado, release e aprovação, e nenhuma de HOM ou de outro espaço; P-4 cobre os 24 `image-base-*` e nenhum outro repositório; cada propriedade tem um mutante que a reprova |
| PY-19 | `EcrLifecycleTests` | as duas lifecycles respeitam as regras documentadas do ECR: prioridades únicas e crescentes, ação `expire`, `countNumber` inteiro positivo, `tagPatternList` xor `tagPrefixList` em regra `tagged`, no máximo 4 curingas por padrão, `countUnit` só com `sinceImagePushed`, regra `any` só na maior prioridade ([F36]) |
| PY-20 | idem | `image-base`: a regra 1 é exatamente a proteção de `stable` (§10.4) e a 2 é `tagged` com `imageCountMoreThan` |
| PY-21 | idem | o padrão da regra 2 casa as build tags reais (`str(BuildTag.parse(...))`, por exemplo `231026-1405-r18765432101-a1` e `010126-0000-r1-a12`) e não casa `stable`, `sha256-<64 hex>`, `sha256-<64 hex>.sig`, `sha256-<64 hex>.att` nem `latest` ([F51]) |
| PY-22 | idem | o repositório de conformidade expira tudo depois de 1 dia (`any`, `sinceImagePushed`, `days`, 1) |
| PY-23 | `PlanVerifierTests` | planos sintéticos montados dos arquivos do contrato passam, nos dois roots, nas formas nova, retomada e estável (esta com `applyable: false`), e o plano reconciliado do `dev` (estável, `roles` com `delete` e `applyable: true`) |
| PY-24 | idem | cada desvio reprova: `update`; `no-op` sem estado anterior; `create` sobre estado anterior; estado anterior estranho; substituição; endereço a mais ou a menos; outro provider; importação; plano com erro ou incompleto; mudanças com `applyable: false` e plano estável com `applyable: true`; Terraform 1.10.5; drift; política de bucket gerida alterada; qualquer endereço `aws_iam_*`, `module.conformance_role` ou `module.operator_role` no plano; saída fora do §3.4 criada, mantida ou alterada; saída do contrato apagada, alterada, ausente ou criada sobre o estado; `output_changes` ilegível; mudança só de saída com `applyable: false` |
| PY-25 | idem | (retirado) a equivalência de política IAM (escalar por lista, ordem das ações) deixou de ter objeto: não há política IAM no repositório; vale a canonização do §4.10 só no read-back do owner |

São 27 testes com objeto (PY-15 a PY-18 e PY-25 foram retirados; PY-26 a PY-29 vieram com a reconciliação de 2026-11-09); PY-23 e PY-24 usam `subTest` por caso. A CO-06 pode reorganizar nomes e classes, desde que cada ID tenha um teste identificável.

### 7.4 O que os testes offline não provam

| Lacuna | Quem fecha |
| --- | --- |
| que a AWS aceita cada argumento no apply (por exemplo `blocked_encryption_types`, o filtro de exclusão do ECR, as políticas) | o apply do owner (§8) e o read-back (§9.3) |
| a avaliação real das políticas: Deny de escrita sem condição, Deny de exclusão, Deny de TLS, 404 com `s3:ListBucket` | KI-08 (CL-11 §9.6) |
| a propagação do versionamento e do IAM | a espera de 15 minutos (§8.4, §8.6) e a repetição única do §5.5 |
| que o plano real tem exatamente os 6 e os 53 `create`, e o plano seguinte nenhuma mudança | o verificador (§6.9) e `plan -detailed-exitcode` (§8.5) |
| que os nomes estão livres | I-01 a I-04 (§9.2) e o HeadBucket do owner logo antes de cada apply (§8.3, §8.5) |
| a trust, as permissões e os anexos da role única (texto, não comportamento), e a recusa de IAM local | o read-back do owner (§4.10) e a prova T-3 (§5.5); nenhum teste offline |
| o hash `h1:` de `linux_amd64` em uso real | um `init` futuro num runner Linux (M4-01); hoje só a presença no lock |

### 7.5 Mutações mínimas

Cada mutação é um defeito deliberado, aplicado a uma cópia da entrega; o gate do §7.1 precisa falhar em cada uma. Nesta rodada, o Codex as executa na revisão independente do Terraform; Kiro, autor dessa parte, também deve exercitá-las na própria validação, sem tomar isso como revisão independente. A referência anterior detectou a lista original (Anexo B); as realocações de M07, M08 e M21 e o delta atual precisam ser executados pela CO-06/KI-09, sem inferir PASS histórico. A emenda de 2026-11-04 retirou as mutações sem objeto (M06, M07, M08, M09, M21 e M22, que tinham a role ou os fixtures de IAM como alvo): o texto da role única é conferido só pelo read-back do owner (§4.10).

| ID | Mutação | Detectada por |
| --- | --- | --- |
| M01 | `DenyRecordDeletion` sem `s3:DeleteObjectVersion` | TF-S1 |
| M02 | Deny de escrita sem condição com a chave `s3:if-match` | TF-S1 |
| M03 | Deny de escrita condicional ampliado para `v2/*` (atingiria os estados) | TF-S1 |
| M04 | `image_tag_mutability = "MUTABLE"` | TF-E1 |
| M05 | filtro de exclusão `stable*` | TF-E1 |
| M06 | (retirada: sem objeto, §4.10) | — |
| M07 | (retirada: sem objeto, §4.10) | — |
| M08 | (retirada: sem objeto, §4.10) | — |
| M09 | (retirada: sem objeto, §4.10) | — |
| M10 | bucket nunca versionado com versionamento `Enabled` | TF-S1 |
| M11 | bucket de registros com a lifecycle de 1 dia | TF-S1 |
| M12 | `artifacts.json` sem `python3-14` | TF-E1 e PY-02 |
| M13 | regra 2 do `image-base` trocada pela da V1 (`sinceImagePushed`, 7 dias) | PY-20 |
| M14 | um `run` sem `command = plan` | PY-06 |
| M15 | `profile = "default"` no provider | PY-07 |
| M16 | guarda de conta trocada por `self.account_id != ""` | TF-G2 |
| M17 | `prevent_destroy = false` no módulo de bucket | PY-09 |
| M18 | verificador aceita `update` | PY-24 |
| M19 | `DenyLifecycleConfiguration` do bucket de estado com a ação `s3:PutBucketLifecycle` | TF-B1 |
| M20 | `blocked_encryption_types = []` | TF-S1 |
| M21 | (retirada: sem objeto, §4.10) | — |
| M22 | (retirada: sem objeto, §4.10) | — |
| M23 | `operator-trust-policy.json` de volta em `infra/dev/tests/expected/` | PY-26 e PY-03 |
| M24 | saída `roles` de volta no `dev` | PY-27 |
| M25 | `ecr:GetAuthorizationToken` com recurso `image-base-*`, ou outra ação em `*`, na tabela do §4.7 | PY-28 e PY-29 |
| M26 | `s3:PutObject` em todo `v2/DEV/*` na linha P-3 | PY-28 e PY-29 |
| M27 | verificador que ignora `output_changes` | PY-24 |

Uma mutação desta lista que passa no gate é defeito material da CO-06 (§13.4): os testes do §7.2 e do §7.3 são a única barreira antes do apply do owner, e a mutação representa uma configuração que o apply aceitaria em silêncio. Lacunas de teste fora desta lista seguem o acordo §1: com implementação correta, vão para o backlog.

## 8. Procedimento de apply do owner

Executor: só o owner, com o próprio perfil nomeado (D-A7, D-A12). A exceção §5.2 não cobre o apply deste capítulo; nenhum agente executa seus comandos Terraform; a revisão independente do JSON do plano cabe ao Codex nesta rodada (passo 9 do §5.1). Os comandos usam caminhos absolutos e funcionam em zsh e em bash.

### 8.1 Pré-condições

1. A CO-06 integrada pelo integrador vigente (Kiro Crew, acordo §13), no SHA completo `<sha>` registrado no quadro, com o gate do §13.4 aprovado. Nesta rodada a base é publicada na branch de trabalho da CO-06; não se exige nem se altera a branch do Claude.
2. O relatório do inventário (§9.2) com veredito GO, ou uma decisão do owner registrada para cada achado que bloqueia.
3. As decisões do §12 marcadas "antes do apply" fechadas: P-3, P-5, P-7, P-8 e P-10 (P-1, P-2 e P-9 foram fechadas ou perderam o objeto, §12).
4. A role única E-9 existe e o read-back do §4.10 foi feito pelo owner (I-07). Nenhum principal é criado ou escolhido por inferência.
5. Terraform `>= 1.11.0, < 2.0.0` (local: 1.15.8), AWS CLI v2 e `python3` `>= 3.12` instalados.

### 8.2 Ambiente do owner

```sh
OWNER_PROFILE='<perfil nomeado do owner>'          # nunca "default"
V2_SHA='<SHA integrado da CO-06>'
REPO=/Users/USER/Desktop/distroless-solution/worktrees-v2/codex-domain  # base integrada desta rodada
APPLY_DIR="$HOME/distroless-v2-apply/$(date -u +%Y%m%dT%H%M%SZ)"   # fora de qualquer repositório

# Uma cópia limpa do SHA integrado, sem .git: o apply não escreve em nenhuma worktree.
mkdir -p "$APPLY_DIR/src"
git -C "$REPO" archive "$V2_SHA" infra | tar -x -C "$APPLY_DIR/src"

# Todo comando AWS ou Terraform roda num ambiente limpo, só com o perfil do owner;
# o perfil default é recusado antes de qualquer chamada.
owner() {
  [ -n "$OWNER_PROFILE" ] && [ "$OWNER_PROFILE" != default ] || { echo 'perfil ausente ou default: PARAR' >&2; return 1; }
  env -i HOME="$HOME" PATH="$PATH" AWS_PROFILE="$OWNER_PROFILE" AWS_PAGER= CHECKPOINT_DISABLE=1 "$@"
}

owner aws sts get-caller-identity --output json
```

- Esperado: `Account` igual a `712107929769` e `Arn` igual ao ARN do owner, que nunca é a role única nem `assumed-role/distroless-v2-*`. Qualquer outro resultado encerra a sessão ([F29], VERIFICADO).
- `env -i` descarta as variáveis que mudariam credenciais, endpoints ou argumentos sem aparecer no comando: `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` e `AWS_SESSION_TOKEN`, que na CLI prevalecem sobre o perfil ([F55], VERIFICADO); `AWS_ENDPOINT_URL*`, `AWS_USE_FIPS_ENDPOINT`, `AWS_CA_BUNDLE`, `AWS_MAX_ATTEMPTS`, `AWS_RETRY_MODE` ([F55]); e `TF_VAR_*`, `TF_CLI_ARGS*`, `TF_WORKSPACE` e `TF_DATA_DIR` do Terraform ([F56], VERIFICADO). `AWS_PAGER` vazio desliga o paginador da CLI ([F55]); `CHECKPOINT_DISABLE=1` evita a consulta de versão à HashiCorp ([F56], PROVÁVEL). Um perfil SSO continua funcionando, porque o cache fica em `$HOME/.aws`.
- `git archive` exporta exatamente os arquivos versionados no SHA, inclusive os dois `.terraform.lock.hcl`. Estado local, planos, o arquivo de variáveis e o `backend_override.tf` ficam em `$APPLY_DIR`, fora do Git.

#### Conferência do binário do primeiro bootstrap HOM

Depois da ratificação desta extensão e da integração do verificador, o Owner usa a cópia do código revisado, o Terraform 1.15.8 e o provedor AWS local conferido contra o lock dessa revisão. A configuração embarcada deve corresponder aos arquivos de bootstrap e do módulo S3 dessa revisão e ao único override de backend local vazio. A sessão de planejamento confirma por STS a conta e o ARN do operador HOM. Os arquivos revisados de provider e backend estabelecem a região de HOM. Para esse root, o Owner usa a conta, a região e os nomes de bucket HOM da #41 nas verificações dos §§8.2 e 8.3. O binário do plano, os snapshots, os identificadores AWS e os relatórios completos permanecem em diretório privado.

Com o root `infra/bootstrap-hom` preparado, o Owner fornece o digest de 64 dígitos hexadecimais **já registrado para o plano em revisão**. A verificação local usa os schemas instalados e dispensa sessão AWS.

```sh
cd "$APPLY_DIR/src/infra/bootstrap-hom" || exit 1
python3 -I -B "$APPLY_DIR/src/infra/tools/verify_plan.py" --root bootstrap-hom \
  --saved-plan "$APPLY_DIR/bootstrap-hom.tfplan" --expected-sha256 "$REVIEWED_PLAN_SHA256"
```

O Owner registra o SHA do código, o SHA-256 do binário, os seis endereços com `create`, o resultado de cada check e o código de saída. Para aplicar, obtém a autorização correspondente a esse plano e reconfere o digest do arquivo salvo imediatamente antes da execução. O plano da fundação `infra/hom` segue o seu próprio procedimento e os gates RD-02/RD-06 da #41.

#### Conferência da primeira fundação de dados HOM

Após as decisões da #41 sobre o inventário inicial e o modo suplementar do §6.9, o Owner registra conta, região, identidade temporária, backend e bloqueio do estado. Com a configuração revisada em `infra/hom`, salva o plano e seu SHA-256 em área privada. A conferência usa a mesma exportação, o mesmo arquivo e o digest previamente registrado.

```sh
cd "$APPLY_DIR/src/infra/hom" || exit 1
python3 -I -B "$APPLY_DIR/src/infra/tools/verify_plan.py" --root hom \
  --saved-plan "$APPLY_DIR/hom.tfplan" --expected-sha256 "$REVIEWED_HOM_PLAN_SHA256"
```

Ao pedido de aplicação, juntar o SHA de código, o SHA-256 do binário, as 45 criações, os alvos descartáveis e o relatório completo. Após o aceite desse hash e a aplicação dos mesmos bytes, a leitura independente de S3 e dos 25 ECR da etapa alimenta o inventário real da #41.

### 8.3 Bootstrap com estado local

```sh
B="$APPLY_DIR/src/infra/bootstrap"
owner aws s3api head-bucket --bucket 712107929769-distroless-v2-tfstate \
  --expected-bucket-owner 712107929769 --region us-east-1 --output json; echo "rc=$?"
# Esperado: rc=254 e "(404)". Um 403 ou rc=0: PARAR; o nome nunca é adotado (§3.5).

printf 'terraform {\n  backend "local" {}\n}\n' > "$B/backend_override.tf"
owner terraform -chdir="$B" init -input=false -lockfile=readonly
owner terraform -chdir="$B" plan -input=false -out="$APPLY_DIR/bootstrap.tfplan"
shasum -a 256 "$APPLY_DIR/bootstrap.tfplan" | tee "$APPLY_DIR/bootstrap.tfplan.sha256"
owner terraform -chdir="$B" show -json "$APPLY_DIR/bootstrap.tfplan" > "$APPLY_DIR/bootstrap.tfplan.json"
python3 -I -B "$APPLY_DIR/src/infra/tools/verify_plan.py" --root bootstrap \
  --plan-json "$APPLY_DIR/bootstrap.tfplan.json"; echo "rc=$?"
# Esperado: "result": "PASS", rc=0, 6 creates.
shasum -a 256 -c "$APPLY_DIR/bootstrap.tfplan.sha256"
owner terraform -chdir="$B" apply -input=false "$APPLY_DIR/bootstrap.tfplan"
date -u +%Y-%m-%dT%H:%M:%SZ | tee "$APPLY_DIR/bootstrap-applied-at.txt"
```

- O `backend "local"` de um `*_override.tf` substitui o `backend "s3"` versionado: o `init` configura o backend local sem tocar no S3 ([F20], VERIFICADO; [F45], observado no Terraform 1.15.8).
- O apply usa só o arquivo de plano salvo e conferido; nunca `-auto-approve` sem plano, nunca `-target`.

### 8.4 Migração do estado para o bucket

Pelo menos 15 minutos depois do apply do §8.3, porque o versionamento acabou de ser habilitado e leituras podem dar 404 nesse intervalo ([F10], VERIFICADO):

```sh
rm "$B/backend_override.tf"
owner terraform -chdir="$B" init -migrate-state -lockfile=readonly
# Responder "yes" à cópia do estado local para o backend s3.
owner terraform -chdir="$B" plan -input=false -detailed-exitcode; echo "rc=$?"
# Esperado: rc=0 (nenhuma mudança).
owner terraform -chdir="$B" state list
# Esperado: data.aws_caller_identity.current e os 6 endereços de
# bootstrap/tests/expected/plan-addresses.txt, nada mais.
owner aws s3api list-object-versions --bucket 712107929769-distroless-v2-tfstate \
  --expected-bucket-owner 712107929769 --prefix bootstrap/ --region us-east-1 --output json \
  --query "Versions[].{Key: Key, IsLatest: IsLatest}"
# Esperado: bootstrap/terraform.tfstate com IsLatest true.
rm -f "$B/terraform.tfstate" "$B/terraform.tfstate.backup"
```

- `-migrate-state` copia o estado e pergunta antes; `-force-copy` responderia sim sozinho e não é usado ([F20], VERIFICADO). `plan -detailed-exitcode` sai com 0 sem mudanças, 1 com erro e 2 com mudanças ([F44], VERIFICADO).
- Os arquivos locais só são apagados depois do `plan` com saída 0. Não se sabe se o Terraform os deixa preenchidos depois da migração (NÃO VERIFICADO, [F20]); a regra não depende disso. Nenhuma cópia de segurança fica para trás: o histórico do estado está nas versões do bucket.

### 8.5 Apply do `infra/dev`

```sh
D="$APPLY_DIR/src/infra/dev"

for BUCKET in 712107929769-distroless-v2-records-dev 712107929769-distroless-v2-conformance-dev \
              712107929769-distroless-v2-conformance-unversioned-dev; do
  owner aws s3api head-bucket --bucket "$BUCKET" --expected-bucket-owner 712107929769 \
    --region us-east-1 --output json; echo "$BUCKET rc=$?"
done
# Esperado: rc=254 e "(404)" nos três. Qualquer outro: PARAR.

owner terraform -chdir="$D" init -input=false -lockfile=readonly
owner terraform -chdir="$D" plan -input=false -out="$APPLY_DIR/dev.tfplan"
shasum -a 256 "$APPLY_DIR/dev.tfplan" | tee "$APPLY_DIR/dev.tfplan.sha256"
owner terraform -chdir="$D" show -json "$APPLY_DIR/dev.tfplan" > "$APPLY_DIR/dev.tfplan.json"
python3 -I -B "$APPLY_DIR/src/infra/tools/verify_plan.py" --root dev \
  --plan-json "$APPLY_DIR/dev.tfplan.json" | tee "$APPLY_DIR/dev.verify.json"; echo "rc=$?"
# Esperado: "result": "PASS", rc=0, 53 creates.
```

- Nesta rodada, o owner entrega ao Codex `dev.tfplan.json`, `dev.verify.json` e o SHA-256 do plano. O Codex, sem AWS nessa conferência e independente do autor Terraform, confere o relatório do verificador e o conjunto de 53 endereços, e registra o resultado no quadro. Só então o owner registra a AUT-3 e aplica:

```sh
shasum -a 256 -c "$APPLY_DIR/dev.tfplan.sha256"
owner terraform -chdir="$D" apply -input=false "$APPLY_DIR/dev.tfplan"
date -u +%Y-%m-%dT%H:%M:%SZ | tee "$APPLY_DIR/dev-applied-at.txt"
owner terraform -chdir="$D" plan -input=false -detailed-exitcode; echo "rc=$?"
# Esperado: rc=0.
```

- O HeadBucket logo antes do apply fecha a janela de corrida dos nomes globais em `us-east-1` ([F16], VERIFICADO). Para repositórios, a colisão falha fechada na própria API: `CreateRepository` responde `RepositoryAlreadyExistsException` ([F42], VERIFICADO nos modelos da CLI). Não há role no plano.
- Um `plan` depois do apply com saída 2 não se corrige com outro apply: o owner para, e o Kiro e o integrador classificam a diferença (defeito da CO-06, emenda desta CL-10 ou mudança fora da IaC).

### 8.6 Depois do apply

1. Esperar pelo menos 15 minutos depois do apply do `dev` antes de qualquer escrita de teste (KI-08) ou operação, pela propagação do versionamento ([F10], VERIFICADO); a mesma espera cobre a propagação do IAM na prática, sem garantia documentada de prazo ([F30], VERIFICADO).
2. Read-back do owner (§4.10 e §9.3), com a AUT-4; nesta rodada, a conformidade dos recursos Terraform requer também conferência independente do Codex sobre o relatório. Essa conferência é sem credencial e lê só o relatório coletado pelo owner: não reobserva a AWS, e o que ela confirma é a coerência do relatório com o esperado (§9.3), não o estado atual da conta.
3. O integrador registra no quadro, com os dados do owner e do Kiro: SHA aplicado, horários UTC dos dois applies, SHA-256 dos dois planos, resultado do verificador, resultado do read-back.
4. `$APPLY_DIR` pode ser apagado depois do registro; nada dele entra no Git.

### 8.7 Falha parcial, retomada e proibições

- **Falha parcial:** o estado guarda o que foi criado. O owner refaz `plan -out`, o verificador (que aceita a forma retomada: `create` para o que falta, `no-op` para o que existe) e o apply do novo plano. Nunca `import`, `state rm`, `state mv` ou adoção de um recurso que já existia fora do estado: um recurso estranho com o mesmo nome é colisão e vai para o owner (P-10).
- **Lock preso:** `terraform force-unlock` só pelo owner, depois de confirmar que nenhum outro processo usa o estado.
- **Proibido:** `apply` sem plano salvo e conferido; `-auto-approve` sobre plano não salvo; `-target`; `destroy` (o `prevent_destroy` recusa nos buckets e repositórios); o perfil `default`; versionar estado, plano, variáveis ou override; usar o perfil do owner num agente fora da exceção delimitada do §5.2.

## 9. Inventário de ambiente limpo e read-back (KI-09)

### 9.1 Regras das sessões do Kiro

- Só comandos de leitura (`Get*`, `List*`, `Describe*`, `HeadBucket`), exatamente os deste capítulo, **executados pelo owner, com a identidade dele** (decisão de 2026-11-04), dentro da AUT-1 ou AUT-4. A exceção de credenciais concedida ao Codex não se transfere ao aceite independente; a conferência independente é do relatório, sem credencial. Nenhum `GO` resulta das consultas preliminares do Codex. Nenhuma escrita, nenhum `assume-role` além do previsto no §5.5, nenhuma leitura de objeto de dados nem do estado do Terraform.
- Toda sessão começa pelo I-00 (ou R-00). Conta ou ARN divergente encerra a sessão sem outra chamada.
- `401`/`403` nunca é ausência: só 404 com o código esperado, ou a exceção de "não encontrado" de cada serviço, prova ausência. Um `AccessDenied` é achado, nunca GO.
- Saída 254 da CLI é erro devolvido pelo serviço; 252, comando inválido; 253, configuração ou credencial inválida; 255, erro genérico ([F40], VERIFICADO). Só a 254 com o código esperado conta como resultado; as outras invalidam a verificação, que é repetida uma vez e, se falhar de novo, registrada como `NOT_PROVEN`.
- As saídas brutas ficam fora do Git, em `/Users/USER/Developer/distroless-v2-worktrees/_out/kiro/ki09-<AAAAMMDD>/` (acordo §3 e §7).

```sh
KI09_PROFILE='<perfil de leitura declarado na AUT-1>'
OUT=/Users/USER/Developer/distroless-v2-worktrees/_out/kiro/ki09-<AAAAMMDD>
mkdir -p "$OUT"
ki09() { env -i HOME="$HOME" PATH="$PATH" AWS_PROFILE="$KI09_PROFILE" AWS_REGION=us-east-1 AWS_PAGER= aws "$@"; }
run() { ID="$1"; shift; ki09 "$@" --output json >"$OUT/$ID.out" 2>"$OUT/$ID.err"; echo $? >"$OUT/$ID.rc"; }
```

Nomes usados abaixo:

```sh
# Listas como arrays: "${NOME[@]}" separa os itens igual em bash e em zsh.
V2_BUCKETS=(712107929769-distroless-v2-tfstate 712107929769-distroless-v2-records-dev
            712107929769-distroless-v2-conformance-dev 712107929769-distroless-v2-conformance-unversioned-dev)
V2_REPOS=(image-base-dotnet10 image-base-dotnet10-dev image-base-go1-25 image-base-go1-25-dev
          image-base-go1-26 image-base-go1-26-dev image-base-go1-27 image-base-go1-27-dev
          image-base-java21 image-base-java21-dev image-base-java25 image-base-java25-dev
          image-base-nodejs22 image-base-nodejs22-dev image-base-nodejs24 image-base-nodejs24-dev
          image-base-nodejs26 image-base-nodejs26-dev image-base-python3-13
          image-base-python3-13-dev image-base-python3-14 image-base-python3-14-dev
          image-base-python3-15 image-base-python3-15-dev distroless-v2-conformance)
ABSENT_REPO=distroless-v2-conformance-absent
V2_ROLES=(factory-distroless-pipeline-role)
V1_ROLES=(ROLE-LEGADA-V1 factory-distroless-pipeline-role-v1
          alric-github-repo-1360616627-infra-plan alric-github-repo-1360616627-infra-apply
          alric-github-repo-1360616627 github-actions-pipeline)
V1_BUCKETS_USE1=(712107929769-image-base-releases-dev distroless-sbom-analytics
                 alric-distroless-sbom-712107929769-us-east-1)
```

Os nomes da V1 vêm de `V1@87e59b4:policies/pipeline/config.json:5-32`, `V1@87e59b4:infra/iam/README.md:25,74`, `V1@87e59b4:docs/sbom-analytics-migration.md:31` e `V1@87e59b4:policies/aws/factory-distroless-v1.inline-policy.json:235,249`; a `github-actions-pipeline` vem do risco registrado no roadmap §9 (NÃO VERIFICADO na conta).

### 9.2 Inventário antes do primeiro apply

Executado depois da integração da CO-06 e antes do §8.3, com a AUT-1.

```sh
run I-00 sts get-caller-identity
for B in "${V2_BUCKETS[@]}"; do run "I-01-$B" s3api head-bucket --bucket "$B" --expected-bucket-owner 712107929769; done
run I-02-list s3api list-buckets --query "Buckets[].Name"
for B in "${V1_BUCKETS_USE1[@]}"; do run "I-02-$B" s3api head-bucket --bucket "$B"; done
run I-02-v1-tfstate s3api head-bucket --bucket 712107929769-alric-containers-image-base-tfstate --region us-east-2
run I-03 ecr describe-repositories --query "repositories[].repositoryName"
for R in "${V1_ROLES[@]}"; do run "I-04-$R" iam get-role --role-name "$R" --query "Role.Arn"; done
run I-04-conformance-absent iam get-role --role-name distroless-v2-dev-conformance --query "Role.Arn"
run I-04-role-role iam get-role --role-name factory-distroless-pipeline-role
run I-04-role-inline iam list-role-policies --role-name factory-distroless-pipeline-role
run I-04-role-policy iam get-role-policy --role-name factory-distroless-pipeline-role --policy-name factory-distroless-pipeline-role
run I-04-role-attached iam list-attached-role-policies --role-name factory-distroless-pipeline-role
run I-03-absent ecr describe-repositories --repository-names "$ABSENT_REPO"
run I-04-v1-policy iam get-policy --policy-arn arn:aws:iam::712107929769:policy/alric-github-repo-1360616627-ecr
run I-04-list iam list-roles --query "Roles[].RoleName"
run I-05-scanning ecr get-registry-scanning-configuration
run I-05-policy ecr get-registry-policy
run I-05-registry ecr describe-registry
run I-05-pullthrough ecr describe-pull-through-cache-rules
run I-05-templates ecr describe-repository-creation-templates
run I-06-oidc iam list-open-id-connect-providers
run I-06-github iam get-open-id-connect-provider --open-id-connect-provider-arn arn:aws:iam::712107929769:oidc-provider/token.actions.githubusercontent.com
run I-06-trusts iam list-roles --query "Roles[?contains(to_string(AssumeRolePolicyDocument), 'token.actions.githubusercontent.com') || contains(to_string(AssumeRolePolicyDocument), 'AlricDev')].{RoleName: RoleName, Arn: Arn, Trust: AssumeRolePolicyDocument}"
# para cada role R listada em I-06-trusts:
run "I-06-$R-role" iam get-role --role-name "$R"
run "I-06-$R-attached" iam list-attached-role-policies --role-name "$R"
run "I-06-$R-inline" iam list-role-policies --role-name "$R"
# para cada principal declarado na AUT-1 (usuário U ou role P):
run "I-07-$U" iam get-user --user-name "$U"
run "I-07-$U-attached" iam list-attached-user-policies --user-name "$U"
run "I-07-$U-inline" iam list-user-policies --user-name "$U"
run "I-07-$P" iam get-role --role-name "$P"
run "I-07-$P-attached" iam list-attached-role-policies --role-name "$P"
run "I-07-$P-inline" iam list-role-policies --role-name "$P"
run I-08 s3control get-public-access-block --account-id 712107929769
run I-09-trails cloudtrail describe-trails --include-shadow-trails
run I-09-stores cloudtrail list-event-data-stores
# para cada trail T de I-09-trails:
run "I-09-$T" cloudtrail get-event-selectors --trail-name "$T"
run I-10-glue glue get-database --name sbom_analytics
run I-10-athena athena get-work-group --work-group sbom_analytics
```

| ID | Verificação | Esperado (GO) | Achado que bloqueia o apply |
| --- | --- | --- | --- |
| I-00 | identidade | `Account` `712107929769`; `Arn` igual ao do **owner** declarado na AUT-1, nunca a role única | qualquer divergência |
| I-01 | os 4 nomes de bucket da V2 | `rc=254` e `(404)` em cada um ([F42]: erro sem corpo vira código `404`) | `403` (nome de outra conta ou sem acesso) ou `rc=0` (já existe): nunca adotado ([F16], [F54]) |
| I-02 | buckets da V1 e lista da conta | `list-buckets` sem nenhum nome da V2 nem da V1; `rc=254` com `(404)` nos quatro nomes da V1 | bucket da V1 vivo na conta (D-A1 o presume destruído); um `403` num nome da V1 é registrado como nome tomado por terceiro, sem bloquear |
| I-03 | repositórios ECR em `us-east-1` | nenhum dos 25 nomes da V2 (19 até a D11, #211); os demais, registrados | qualquer `image-base-*` ou `distroless-v2-conformance`: os nomes da V1 eram os mesmos e nunca são adotados |
| I-04 | roles por nome e política da V1 | a role de conformidade extinta: `rc=254` e `NoSuchEntity` (não deve existir; `I-04-conformance-absent`); também nas 6 roles da V1 e na política `alric-github-repo-1360616627-ecr`. **Role única**: presente, ARN nominal exato, path `/`, duração 3600, sem boundary, uma inline de nome igual ao da role, zero managed policies; conferida **por requisito, pelo §4.10** (trust T-R1 a T-R6, classes P, TS, TE e PR). Lista completa registrada | conformance ou V1 presente; role única ausente ou com qualquer requisito do §4.10 em falha ou inconclusivo |
| I-03-absent | nome reservado não criado | `rc=254`, `RepositoryNotFoundException` (HTTP 400); nenhum recurso com esse nome | existe, acesso negado ou ausência não comprovada |
| I-05 | configuração de registry do ECR | registrada: tipo de scanning e regras; política de registry ausente (`RegistryPolicyNotFoundException`, PROVÁVEL); nenhuma regra de replicação, pull-through cache ou template que cubra `image-base` ou `distroless-v2` | template, replicação ou pull-through que cubra esses prefixos (P-4) |
| I-06 | confiança no GitHub e no `AlricDev` | provedor presente com audience `sts.amazonaws.com`; documentos completos de todas as trusts do provedor inventariados. A role única tem o nome/ARN atual e é conferida por requisito (§4.10), com a trust satisfazendo T-R1 a T-R6, inclusive o único curinga autorizado de branch e ambos os IDs fixos. Outras roles desse provedor só entram no conjunto aceito por decisão individual do owner, com nome/ARN, finalidade e trust exata registrados | ausência/erro/contradição na trust da role única (T-R1 a T-R6); role adicional sem decisão; qualquer trust do provedor sem vínculo `sub` aceito (por exemplo só aud, só `job_workflow_ref` ou operador negativo). A comparação integral, não mera busca por `StringLike`, detecta diferenças; nenhuma role é corrigida/removida automaticamente e nenhum caso recebe GO só porque escapou de uma lista de padrões ruins. Menções a `AlricDev` são achados para decisão do owner (P-10) |
| I-07 | identidades do owner e de leitura | a identidade do owner (executora do inventário e do read-back) existe e é só registrada; a identidade de leitura E-2, se houver, não é a role única e não tem política própria além da do §9.5. Os principais IAM de conformance (E-3) **deixaram de existir** com a role de conformidade. O provedor federado é conferido no I-06 | identidade executora inexistente ou igual à role única; a autorização administrativa do Codex não concede principal nem credencial a outro agente |
| I-08 | bloqueio de acesso público da conta | registrado; o recomendado são os quatro `true`; `NoSuchPublicAccessBlockConfiguration` é ausência | não bloqueia: cada bucket tem os próprios bloqueios |
| I-09 | trilhas do CloudTrail | registradas, com os seletores de evento (insumo da P-6) | não bloqueia |
| I-10 | Glue e Athena da V1 | `EntityNotFoundException` e `InvalidRequestException` (não encontrados) | não bloqueia; achado vai ao owner (D12) |

- A busca do I-06 funciona com o documento decodificado ou não: o botocore decodifica os documentos de política do IAM ([F41], VERIFICADO no botocore 1.43.114; PROVÁVEL na cópia embarcada da CLI), e as cadeias procuradas não têm caracteres que a codificação de URL altere.
- **Veredito:** GO quando nenhum achado bloqueia; senão, NO_GO com a lista para o owner, que decide cada um (remover fora da IaC da V2, ou registrar a exceção) antes do §8.3. A IaC da V2 nunca importa nem adota o achado.

### 9.3 Read-back depois do apply

Executado depois do §8.6, item 1, com a AUT-4. Compara cada valor com o esperado, pelas regras do §4.1 para políticas.

```sh
run R-00 sts get-caller-identity
for B in "${V2_BUCKETS[@]}"; do
  run "R-01-$B-head" s3api head-bucket --bucket "$B" --expected-bucket-owner 712107929769
  run "R-01-$B-versioning" s3api get-bucket-versioning --bucket "$B" --expected-bucket-owner 712107929769
  run "R-01-$B-ownership" s3api get-bucket-ownership-controls --bucket "$B" --expected-bucket-owner 712107929769
  run "R-01-$B-pab" s3api get-public-access-block --bucket "$B" --expected-bucket-owner 712107929769
  run "R-01-$B-encryption" s3api get-bucket-encryption --bucket "$B" --expected-bucket-owner 712107929769
  run "R-01-$B-policy" s3api get-bucket-policy --bucket "$B" --expected-bucket-owner 712107929769 --query Policy
  run "R-01-$B-lifecycle" s3api get-bucket-lifecycle-configuration --bucket "$B" --expected-bucket-owner 712107929769
  run "R-01-$B-objectlock" s3api get-object-lock-configuration --bucket "$B" --expected-bucket-owner 712107929769
  run "R-01-$B-tags" s3api get-bucket-tagging --bucket "$B" --expected-bucket-owner 712107929769
done
run R-02-list ecr describe-repositories --query "repositories[].repositoryName"
run R-02-absent ecr describe-repositories --repository-names "$ABSENT_REPO"
run R-02-repos ecr describe-repositories --repository-names "${V2_REPOS[@]}"
for R in "${V2_REPOS[@]}"; do
  run "R-02-$R-lifecycle" ecr get-lifecycle-policy --repository-name "$R" --query lifecyclePolicyText
  run "R-02-$R-policy" ecr get-repository-policy --repository-name "$R"
  run "R-02-$R-tags" ecr list-tags-for-resource --resource-arn "arn:aws:ecr:us-east-1:712107929769:repository/$R"
done
for R in "${V2_ROLES[@]}"; do
  run "R-03-$R-role" iam get-role --role-name "$R"
  run "R-03-$R-inline" iam list-role-policies --role-name "$R"
  run "R-03-$R-policy" iam get-role-policy --role-name "$R" --policy-name "$R"
  run "R-03-$R-attached" iam list-attached-role-policies --role-name "$R"
done
run R-04 s3api list-object-versions --bucket 712107929769-distroless-v2-tfstate --expected-bucket-owner 712107929769 --query "{Versions: Versions[].{Key: Key, IsLatest: IsLatest}, DeleteMarkers: DeleteMarkers[].{Key: Key, IsLatest: IsLatest}}"
run R-05 iam list-roles --query "Roles[?contains(to_string(AssumeRolePolicyDocument), 'token.actions.githubusercontent.com') || contains(to_string(AssumeRolePolicyDocument), 'AlricDev')].{RoleName: RoleName, Arn: Arn, Trust: AssumeRolePolicyDocument}"
run R-05-provider iam get-open-id-connect-provider --open-id-connect-provider-arn arn:aws:iam::712107929769:oidc-provider/token.actions.githubusercontent.com
```

| ID | Verificação | Esperado |
| --- | --- | --- |
| R-00 | identidade | como I-00 |
| R-01 head | os 4 buckets | `rc=0`; `BucketRegion` `us-east-1` |
| R-01 versioning | | `{"Status": "Enabled"}` no de estado, no de registros e no de conformidade, sem `MFADelete`; no nunca versionado, nenhum `Status` ([F17], VERIFICADO: a configuração vem vazia) |
| R-01 ownership | | `Rules` igual a `[{"ObjectOwnership": "BucketOwnerEnforced"}]` |
| R-01 pab | | os quatro campos `true` |
| R-01 encryption | | uma regra: `SSEAlgorithm` `AES256`, sem `KMSMasterKeyID`; `BucketKeyEnabled` `false`; `BlockedEncryptionTypes.EncryptionType` igual a `["SSE-C"]` ([F42]) |
| R-01 policy | | igual, na forma canônica do §4.1, ao fixture do bucket (§4.2 a §4.4) |
| R-01 lifecycle | | estado e registros: `rc=254` e `NoSuchLifecycleConfiguration`; conformidade: regras A e B do §3.3; nunca versionado: regra A'. O filtro de bucket inteiro vale como `{}` ou com `Prefix` vazio (a forma devolvida pelo S3 é NÃO VERIFICADA) |
| R-01 objectlock | | `rc=254` e `ObjectLockConfigurationNotFoundError` |
| R-01 tags | | exatamente as tags do §3.1 com o `Purpose` do bucket |
| R-02 | 25 repositórios | os 25 na lista; em cada um: `registryId` `712107929769`, `imageTagMutability` `IMMUTABLE_WITH_EXCLUSION`, `imageTagMutabilityExclusionFilters` igual a `[{"filterType": "WILDCARD", "filter": "stable"}]`, `scanOnPush` `true`, `encryptionType` `AES256` sem `kmsKey`; a lifecycle igual, como JSON, ao arquivo do §10; `RepositoryPolicyNotFoundException`; tags exatas |
| R-03 | role única (IAM fora da IaC), **read-back do owner** | as quatro leituras do §4.10 sobre `factory-distroless-pipeline-role`, pelo owner, conferidas **por requisito** (T-R1 a T-R6, RG-1 a RG-7, P-1 a P-4, TS, TE, PT, PR, DEC-14(a)) com aprovação, falha ou inconclusivo e o SHA-256 do §4.10; substitui R-03-conformance e R-03-operator, que deixam de existir. Provedor presente/audience correta no R-05; Terraform não garante esses fatos |
| R-02-absent | nome reservado ausente | `RepositoryNotFoundException` 400; nenhum recurso criado com esse nome |
| R-04 | objetos do estado | `bootstrap/terraform.tfstate` e `dev/terraform.tfstate` com uma versão corrente; nenhum `.tflock` corrente (sem lock preso). Não lê o conteúdo do estado |
| R-05 | trusts completas GitHub e menções a `AlricDev` | mesmo conjunto nominal aceito no I-06, cada trust integralmente igual à que foi aceita e registrada, e provider/audience preservados. Uma role adicional ou trust diferente volta ao owner; nenhuma normalização permite ausência de subject ou operador não aprovado |

- O botocore entrega o documento de política do IAM decodificado ([F41]); se vier como texto, o owner o decodifica com `urllib.parse.unquote` antes de comparar.
- **Não provado pelo read-back** (registrado como `NOT_PROVEN`, nunca `PASS`): o efeito de cada Deny e de cada permissão em requisições reais (KI-08); o comportamento do ECR com imagens (M3-09); WORM, que esta fundação não oferece (§3.5); e os limites do §4.10.
- `FAIL` de recurso gerido não se corrige à mão na AWS: owner/integrador decidem entre corrigir a CO-06, emendar a CL-10 e revisar novo plano. Drift da role única requer correção externa pelo owner e novo read-back; nunca adoção ou correção pelo Terraform. Não há normalização automática ou anexação adicional para contornar divergência.

### 9.4 Relatório

- Um JSON por fase (`inventory.json`, `readback.json`), com `phase`, `sha` (o SHA integrado), `identity_arn`, `started_at` e `finished_at` em UTC, `verdict` (`GO`/`NO_GO` ou `PASS`/`FAIL`) e `checks`: cada um com `id`, `origin` (`terraform-bootstrap`, `terraform-dev`, `external-iam` ou `account-inventory`, conforme o objeto), `command`, `expected`, `observed`, `result` (`PASS`, `FAIL`, `OBSERVED` ou `NOT_PROVEN`) e `detail`. O formato segue o read-back da V1 (`V1@87e59b4:infra/s3/readback.py:1-163`; `V1@87e59b4:infra/s3/README.md:88-116`).
- Saneamento: nenhuma credencial, token, request ID, `RoleId` ou `UserId`; ARNs e nomes podem aparecer.
- O resumo saneado entra no repositório pela tarefa KI-09, em `docs/engineering/ambiente-aws-dev-ki09.md`, com o SHA-256 de cada JSON; os JSON e as saídas brutas ficam fora do Git (acordo §7). O relatório do read-back da role única guarda só os hashes e os resultados do §4.10, nunca o conteúdo dos documentos.

### 9.5 Permissões da identidade de leitura (recomendação para a P-9)

Decisão de 2026-11-04: o inventário e o read-back usam a **identidade do owner**; a P-9 fica adaptada a isso. A identidade do E-2 fica fora da IaC da V2, porque o inventário precede o primeiro apply. O bloco abaixo, preservado da versão anterior, é a política recomendada para uma identidade **de leitura** (do owner ou de um leitor que ele designe), só leitura, com as ações dos comandos do §9.2 e do §9.3 (nomes conferidos nos dados do gerador de políticas da AWS, [F35]; mapeamento de operação para ação, [F46]). Ele **não** é a policy da role única e não a descreve:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AccountInventory", "Effect": "Allow",
      "Action": [
        "athena:GetWorkGroup",
        "cloudtrail:DescribeTrails",
        "cloudtrail:GetEventSelectors",
        "cloudtrail:ListEventDataStores",
        "ecr:DescribePullThroughCacheRules",
        "ecr:DescribeRegistry",
        "ecr:DescribeRepositories",
        "ecr:DescribeRepositoryCreationTemplates",
        "ecr:GetLifecyclePolicy",
        "ecr:GetRegistryPolicy",
        "ecr:GetRegistryScanningConfiguration",
        "ecr:GetRepositoryPolicy",
        "ecr:ListTagsForResource",
        "glue:GetDatabase",
        "iam:GetOpenIDConnectProvider",
        "iam:GetPolicy",
        "iam:GetRole",
        "iam:GetRolePolicy",
        "iam:GetUser",
        "iam:ListAttachedRolePolicies",
        "iam:ListAttachedUserPolicies",
        "iam:ListOpenIDConnectProviders",
        "iam:ListRolePolicies",
        "iam:ListRoles",
        "iam:ListUserPolicies",
        "s3:GetAccountPublicAccessBlock",
        "s3:ListAllMyBuckets"
      ],
      "Resource": ["*"]
    },
    {
      "Sid": "NamedBuckets", "Effect": "Allow",
      "Action": [
        "s3:GetBucketObjectLockConfiguration",
        "s3:GetBucketOwnershipControls",
        "s3:GetBucketPolicy",
        "s3:GetBucketPublicAccessBlock",
        "s3:GetBucketTagging",
        "s3:GetBucketVersioning",
        "s3:GetEncryptionConfiguration",
        "s3:GetLifecycleConfiguration",
        "s3:ListBucket",
        "s3:ListBucketVersions"
      ],
      "Resource": [
        "arn:aws:s3:::712107929769-distroless-v2-tfstate",
        "arn:aws:s3:::712107929769-distroless-v2-records-dev",
        "arn:aws:s3:::712107929769-distroless-v2-conformance-dev",
        "arn:aws:s3:::712107929769-distroless-v2-conformance-unversioned-dev",
        "arn:aws:s3:::712107929769-alric-containers-image-base-tfstate",
        "arn:aws:s3:::712107929769-image-base-releases-dev",
        "arn:aws:s3:::distroless-sbom-analytics",
        "arn:aws:s3:::alric-distroless-sbom-712107929769-us-east-1"
      ]
    }
  ]
}
```

- Nenhuma leitura de objeto (`s3:GetObject*`): o KI-09 não lê dados nem o estado do Terraform. A leitura independente dos registros na demonstração (M3-12) pede outra concessão, decidida na CL-09.
- `HeadBucket` exige `s3:ListBucket` no bucket ([F46], VERIFICADO); por isso os oito ARNs, inclusive os da V1, que devem responder 404.
- Depois do primeiro apply, uma emenda desta CL-10 pode trazer uma role de auditoria para o `infra/dev`, no lugar da identidade externa (P-9); a identidade do read-back da role única é a do owner (decisão de 2026-11-04).

## 10. Decisões do ECR

### 10.1 Mutabilidade e exclusão de `stable`

- Os 25 repositórios usam `IMMUTABLE_WITH_EXCLUSION` com exatamente um filtro, `{ filter = "stable", filter_type = "WILDCARD" }`, a regra do ADR-0005 da V1 (`V1@87e59b4:docs/adr/0005-stable-lifecycle-realinhamento-rfc013.md:38-45`). Toda tag, menos `stable`, é imutável: um push que reusa uma tag existente responde `ImageTagAlreadyExistsException`; `stable` pode ser movida pelo `PutImage` do `write_stable` ([F34], VERIFICADO).
- O valor `stable` não tem curinga, então só a tag `stable` exata fica mutável. O provider recusa mais de 2 curingas por filtro; o limite da API não é documentado ([F34]), e este contrato não usa curinga.
- O repositório de conformidade tem a mesma regra, para que os testes hospedados do ECR (M3-09) vejam o comportamento de produção.

### 10.2 Scan

- `image_scanning_configuration { scan_on_push = true }` em cada repositório, paridade com a V1. A configuração de scan por repositório está sendo depreciada em favor da configuração do registry, e o scan básico vem ligado por padrão nos registries privados ([F38], VERIFICADO). Como a configuração do registry é um singleton da conta e da região, a IaC desta fundação não a gerencia; o KI-09 a registra (I-05), e a escolha é do owner (P-4).
- O scan do ECR é informativo. O gate bloqueante de vulnerabilidades é o scanner pinado do pipeline (M2-04). Como uma regra de registry interage com o `scan_on_push` do repositório não é documentado (NÃO VERIFICADO, [F38]).

### 10.3 Criptografia

`encryption_type = "AES256"`, sem KMS, fixo desde a criação: a criptografia de um repositório não muda depois de criado, e o provider marca o bloco como `ForceNew` ([F33], VERIFICADO). Mudar exigiria substituir o repositório, o que `prevent_destroy` e `force_delete = false` recusam. KMS fica adiado (§11).

### 10.4 Lifecycle dos `image-base-*` (P-3)

Arquivo `infra/dev/policies/ecr-lifecycle-image-base.json`, texto exato:

```json
{
  "rules": [
    {
      "rulePriority": 1,
      "description": "Protect the image tagged stable; this rule never expires anything",
      "selection": {
        "tagStatus": "tagged",
        "tagPatternList": [
          "stable"
        ],
        "countType": "imageCountMoreThan",
        "countNumber": 999999
      },
      "action": {
        "type": "expire"
      }
    },
    {
      "rulePriority": 2,
      "description": "Keep the 100 most recent build-tagged images; counted in builds, never in days",
      "selection": {
        "tagStatus": "tagged",
        "tagPatternList": [
          "*-*-r*-a*"
        ],
        "countType": "imageCountMoreThan",
        "countNumber": 100
      },
      "action": {
        "type": "expire"
      }
    }
  ]
}
```

- **Regra 1:** protege a imagem com a tag `stable`, idioma da V1 (`V1@87e59b4:infra/ecr/policies/ecr-lifecycle-7-days.json:3-13`). Uma imagem que casa os requisitos de tag de uma regra não pode ser expirada por uma regra de prioridade menor ([F36], VERIFICADO), então a imagem corrente de `stable` nunca expira, mesmo carregando também a sua build tag.
- **Regra 2:** mantém as 100 imagens mais recentes cujas tags casam `*-*-r*-a*`, a forma das build tags da V2 (`DDMMAA-HHMM-r<run>-a<attempt>`, [F51]); expira as mais antigas. É contada em builds, nunca em dias: com o pipeline parado nada expira, a lição L1. Quatro curingas, o máximo por padrão ([F36]).
- **Sem regra `untagged` e sem regra `any`:** os manifestos filhos de um índice e os referrers (assinaturas, attestations) não têm tag. A documentação não diz se uma regra `untagged` seleciona referrers de um sujeito vivo (NÃO VERIFICADO, [F37]). Quando um índice expira pela regra 2, os artefatos que o referenciam expiram em até 24 horas, e uma imagem referenciada por uma lista de manifestos não expira antes dela ([F36], VERIFICADO).
- **Tags fora do padrão nunca expiram:** `sha256-<digest>.sig` e `.att`, a forma de fallback do cosign quando não há Referrers API, não casam a regra 2 (PY-21) e ficam. O modo de armazenamento de assinatura que a V2 vai usar é NÃO VERIFICADO ([F39]) e é decidido antes de qualquer regra nova (CL-13, M4-10).
- **Candidato aguardando promoção (P-RET da CL-13):** esta contagem não é retenção indefinida: um candidato elegível pode expirar quando houver 100 ou mais imagens elegíveis mais novas no mesmo repositório. A disponibilidade do índice, filhos e evidências exigida pela CL-13 continua uma premissa operacional; P-3 foi confirmada pelo owner em 2026-11-03 (RD-05 (a) da KI-41), e a contagem não decide o soak nem o aceite da demonstração.
- **O `stable` anterior:** depois de uma promoção, a imagem anterior perde `stable` e fica protegida só pela contagem da regra 2: sobrevive enquanto houver menos de 100 builds mais novas no mesmo repositório. É a margem para recovery em DEV.
- Decisão do owner de 2026-11-03 (RD-05 (a) da KI-41, [registro](https://github.com/alric-corp/alric-containers-image-base-v2/issues/56#issuecomment-6610323891)): a contagem de 100 desta seção fica confirmada, sem mudança da política, do `countNumber` nem do arquivo. As alternativas eram (a) nenhuma regra em DEV, guardando tudo até a M4-10, e (b) outra contagem; a recomendação era a contagem de 100, porque nunca expira com o pipeline parado e limita o custo. A decisão vale para os 16 `image-base-*` de DEV; a lifecycle dos repositórios HOM é a RD-06, com a extensão HOM desta CL-10 (KI-26).

### 10.5 Lifecycle do repositório de conformidade

Arquivo `infra/dev/policies/ecr-lifecycle-conformance.json`, texto exato:

```json
{
  "rules": [
    {
      "rulePriority": 1,
      "description": "Disposable test images: expire every image one day after push",
      "selection": {
        "tagStatus": "any",
        "countType": "sinceImagePushed",
        "countUnit": "days",
        "countNumber": 1
      },
      "action": {
        "type": "expire"
      }
    }
  ]
}
```

- Imagens de teste descartáveis: tudo expira um dia depois do push, com ou sem tag. Uma regra `any` precisa ter a maior prioridade ([F36], VERIFICADO); é a única.
- Nesta CL a role única pode apagar as imagens de teste com `ecr:BatchDeleteImage`, só nos repositórios de teste (TE-1 e TE-3, PR-8). Estudos/preview de lifecycle não integram o KI-10 atual e não recebem permissões antecipadas; exigem cenário e emenda explícitos se forem necessários depois.

### 10.6 O que o ECR desta fundação não tem

- Nenhuma política de repositório: o pull na mesma conta não precisa dela, e a política de pull da organização da V1 fica fora (L16; consumidores na M4-06).
- Nenhuma replicação, pull-through cache ou template de criação de repositório geridos aqui; o KI-09 confere que nenhum existente cobre os prefixos da V2 (I-05).
- Nenhuma imagem: a IaC cria repositórios vazios; as imagens vêm do build da V2 (M2-03) e, nos testes, do KI-07 e da M3-09.

## 11. Fora deste contrato

| Item | Situação aqui | Onde fica |
| --- | --- | --- |
| HOM (conta `248908662184`, `sa-east-1`) | nada é criado; a guarda de conta recusa a conta HOM (TF-B2, TF-G2) | M3-13, por extensão desta CL-10 |
| Roles OIDC adicionais (publicação/build, D4/M4-01) | nada é criado por esta IaC. A role única já usa o provedor existente e a trust exata §4.6; a **permissão do build, da publicação e da assinatura** está na role única desde a decisão de 2026-11-09 (P-16; §4.7, P-4 e X-1); uma role de publicação separada continua fora. Não adicionar `repository_id`/`repository_owner_id` como chaves de condição extras não contratadas. A extensão define seus próprios sujeitos/ações antes de criar outra role; não herda a autorização da role única | M4-01 e D4, por extensão desta CL-10 |
| Trilha de auditoria: trail do CloudTrail, eventos de dados do S3, logs de acesso do S3 | desligados (D-A5); a evidência das escritas é o histórico de versões, e o `Event history` cobre só eventos de gerenciamento ([F53], VERIFICADO) | M3-12, decisão P-6 |
| KMS (SSE-KMS nos buckets, `KMS` no ECR) | SSE-S3 e `AES256`. **HOM (emenda 2026-11-24):** o mesmo, sem ramo opcional de KMS (RD-08(a); §14.7) | roadmap §7, "Controles da fundação" |
| Object Lock e WORM | não; as roles desta fatia não podem retirar os Deny, mas administradores com poder sobre a política podem (§3.5) | D-A5; rever para HOM (M3-13). **Superado por §14.7 para HOM (2026-11-24):** o trecho "rever para HOM (M3-13)" deixa de valer; HOM não usa Object Lock, em nenhum modo, nem como trabalho futuro (RD-07(a)) |
| Replicação S3 ou ECR | não | sem item no roadmap; exigiria contrato novo |
| Política de pull da organização e políticas de repositório | não (L16) | M4-06, quando os consumidores apontarem para o ECR da V2 |
| Alarmes de orçamento e custo | não | M4-10 |
| Retenção dos registros (`v2/`) e das versões de estado | nenhuma expiração (D-A5) | DEV: decidida pelo owner em 2026-11-03, na KI-41 ([registro](https://github.com/alric-corp/alric-containers-image-base-v2/issues/56#issuecomment-6610323891)): RD-01 (a), a D-A5 como política, sem expiração de recibos, evidências e versão corrente do estado; RD-03 (a), retenção de todas as versões não correntes de `v2/DEV/state/`; RD-04 (a), retenção de todas as versões e de todos os marcadores de exclusão do bucket de estado do Terraform, inclusive os do `.tflock`. HOM: a RD-02 e o lado HOM da RD-03 e da RD-04 ficam com a extensão HOM desta CL-10 (M3-13, KI-26, EM-07). **HOM (emenda 2026-11-24):** a RD-02(b) revoga a recomendação de manter indefinidamente e decide lifecycle e expiração automática dos registros históricos; o trecho "a RD-02 ... ficam com a extensão HOM" está **superado por §14**. O prazo de 90 dias foi aprovado pelo Owner em 2026-11-24 (D59); fail-closed (nenhuma expiração) até os mecanismos do §14 existirem e estarem provados |
| Exclusão técnica de escritores (lease, fencing) | só organizacional: janela com um escritor e uma sessão nomeada | M2-08, G1 OPEN |
| Uso da role única (demonstração DEV) | role externa OIDC já preparada, assumida por jobs de branch da V2 conforme §4.6; nenhuma janela de dados é aberta por esse fato | CL-09, M3-10 |
| Sonda H-L1 do Deny de exclusão | não usa a classe de produção: executada pelo owner numa janela própria, com identidade que possua Allow de `s3:DeleteObject` para distinguir o Deny explícito da ausência de permissão. Nenhuma exclusão é autorizada por este contrato além das classes de teste do §4.8 | CL-11 §9.6 e OD-7 |
| Role de auditoria do Kiro dentro do `infra/dev` | identidade externa (E-2); o read-back da role única é do owner | emenda desta CL-10 depois do bootstrap (P-9) |
| Conformidade hospedada do ECR | repositório de conformidade pronto; a permissão é a classe TE-1 da role única, via `workflow_dispatch` | CL-13, M3-09, KI-07 |
| Gates globais do destino (`global_gates_passed`) | permissões de leitura na classe de produção (§4.7) | CL-09, M2-09 |
| Registros de release e aprovação da V2 | nenhum espaço de escrita além dos três do §4.7 | CL-12 (M1-03, M2-05), por emenda desta CL-10 |
| Plano e apply no GitHub Actions | o owner aplica localmente | M4-01, com as roles OIDC |
| Namespace de bucket por conta e região (`-an`) | nomes globais da D-A4 | P-8 |
| VPC endpoints, SCPs, limites de permissões nas roles | nenhum | sem item no roadmap |

## 12. Decisões do owner pendentes

"Antes do apply" quer dizer antes do §8.3. As demais têm o padrão recomendado e podem ser decididas depois.

| # | Decisão | Recomendação | Alternativas | Quando |
| --- | --- | --- | --- | --- |
| P-1 | **DECIDIDO** (2026-11-04, 6631481817 e 6637974319): uma única role de pipeline em DEV, a operator existente da E-9, sem role de conformidade; a trust mantém a da DEC-37, sem Environment, declarando que não distingue workflow (§4.6) | registrado; o conteúdo exigido está nos §4.6 a §4.10 | — | decidido; a parte de principais IAM de conformidade perdeu o objeto |
| P-2 | **Sem objeto**: MFA na trust conformance | a role de conformidade com principais IAM deixou de existir; a role única é federada e não impõe MFA ([F31]) | revisão de MFA das identidades do owner | rever para HOM |
| P-3 | Retenção das build tags nos `image-base-*` | a lifecycle do §10.4: protege `stable`, mantém as 100 builds mais recentes, nada `untagged` | nenhuma regra em DEV; outra contagem | antes do apply; **confirmada** pelo owner em 2026-11-03, sem mudança da lifecycle do §10.4 (RD-05 (a) da KI-41, [registro](https://github.com/alric-corp/alric-containers-image-base-v2/issues/56#issuecomment-6610323891)) |
| P-4 | Scan do ECR | `scan_on_push` por repositório; configuração do registry intocada e registrada pelo KI-09 | gerir `aws_ecr_registry_scanning_configuration` (singleton da conta) | depois |
| P-5 | Proteções que este contrato acrescenta à D-A5 e à D-A6 | aceitar: `DenyRecordWriteWithOtherCondition`; `DenyVersioningChange` nos quatro buckets; `DenyLifecycleConfiguration` nos buckets de estado e de registros; escrita do operator só nos cinco espaços de P-3 (§4.7) | remover alguma; cada uma vale enquanto instalada; identidades que podem alterar/apagar a política podem retirá-la, inclusive administradores ([F8]) | antes do apply |
| P-6 | Eventos de dados do S3 e trilhas | desligados agora; decidir antes da demonstração (M3-10) se uma trilha só com eventos de escrita do bucket de registros vale cerca de US$ 0,10 por 100 mil eventos mais armazenamento ([F53]) | ligar já | antes da M3-06 |
| P-7 | Versões | `hashicorp/aws` 6.70.0 (de 2026-10-21) e Terraform `>= 1.11.0, < 2.0.0`, ambos validados pela referência | uma versão mais antiga do provider, depois de refazer o gate e o lock | antes do apply |
| P-8 | Namespace dos buckets | manter os nomes globais da D-A4, com o HeadBucket logo antes de cada apply | namespace por conta e região (`<prefixo>-712107929769-us-east-1-an`), que outra conta nunca recria ([F16]); mudaria a D-A4 e os nomes do §3 | antes do apply |
| P-9 | **DECIDIDO** (2026-11-04, 6637974319): inventário e read-back usam a identidade do owner | o owner executa os comandos do §9 e entrega as saídas e os hashes; o bloco do §9.5 fica como política recomendada de leitura, não da role única | uma role de auditoria depois do bootstrap (emenda futura) | decidido |
| P-10 | Achados do inventário (recursos da V1, `github-actions-pipeline`, provedor OIDC) | decidir nominalmente cada achado da V1 e cada trust adicional, inclusive `github-actions-pipeline`, antes de qualquer remoção fora da IaC da V2; a role única aprovada §4.6 permanece e seu curinga de branch não é um achado. O provedor OIDC permanece como dependência dela. O inventário só reporta, sem remover ou ampliar trust | manter algum recurso, registrado como exceção com dono e prazo | antes do apply |
| P-11 | **DECIDIDO** (owner, 2026-10-26, [#12 §10](https://github.com/alric-corp/alric-containers-image-base-v2/issues/12)): D8j, boto3 como dependência opcional `aws`, boto3/botocore `1.43.114` e urllib3 `2.8.0` | extra opcional, fora do núcleo; fronteiras por módulo do alinhamento A, sem novas permissões aqui | alternativa exigiria realinhar CL-11/CL-13 | decidido; o registro não autoriza janela, push nem operação AWS |
| P-12 | **DECIDIDO** (owner, 2026-10-26, opção A, [#12 §10](https://github.com/alric-corp/alric-containers-image-base-v2/issues/12)): D5, unidade Python e soak DEV | só o produtor V2 de §1.1; unidade Python `python3-14`; soak 0 | — | decidido; a política DEV foi ampliada depois (CL-08); não muda catálogo ou infra vazia |
| P-13 | **DECIDIDO** (OWNER_DECISION #20, comentário 6641290984): `ecr:ListImageReferrers` não é ação IAM; a operação de API permanece no escopo da KI-11 e é autorizada por `ecr:BatchGetImage`, já incluída em TE-3 (Service Authorization Reference ECR v1.5, SHA-256 `41982d1fe99f591ec84d090110c4f594ba3327f28607b684be51a50721329702`) | A classe tem somente as 11 ações IAM válidas; não se adiciona `ecr:BatchImportUpstreamImage` nem outra ação por inferência. Se uma execução demonstrar necessidade adicional, encaminhá-la ao owner para decisão própria | decisão aplicada nesta emenda; alteração do harness/matriz da KI-11 pertence à tarefa autorizada no #9 | decidido |
| P-14 | Restringir um workflow contra outro | a trust não distingue o workflow (§4.6, limite 1): qualquer job de branch com `id-token: write` recebe todas as classes | template de subject diferente do default (Settings do repositório e nova trust), ou Environment (DEC-37 rejeitou); nada disso está nesta emenda | depois |
| P-15 | **DECIDIDO** (OWNER_DECISION #20, comentário 6641290984): os repositórios TE-3 são criados sem tags | `ecr:TagResource` não entra; a decisão não autoriza permissões de tagging | decisão aplicada nesta emenda | decidido |
| P-16 | **DECIDIDO** (2026-11-09, owner; read-back #20, 6731211911): build, publicação e assinatura usam a role única | envio e leitura de camadas em `image-base-*` (P-4) e o token do registry pela exceção X-1 (§4.7) | roles OIDC adicionais (D4) continuam fora; seriam decisão nova | decidido |
| P-17 | K-16: política de sessão que nega `ecr:DescribeImages` sob web identity | não é ação da inline; depende do modo de assunção; sem resposta, fica como lacuna registrada | decidir o mecanismo para a fase 1 da KI-11 | antes da fase 1 da KI-11 |
| RD-02(b), HOM | **DECIDIDA e confirmada na D59 (2026-11-24):** lifecycle e expiração automática dos recibos, evidências, aprovações e planos de cópia de HOM, com 90 dias **aprovados pelo Owner**; a expiração segue fail-closed até os mecanismos R-1 a R-3 e C-1 a C-8 existirem e estarem provados | §14 | — | antes de qualquer apply ou ativação da lifecycle de HOM, a prova dos mecanismos |
| RD-06(b), RD-07(a), RD-08(a), HOM | **DECIDIDAS** (Owner; #41, 7122082119; a RD-08(a), de 2026-11-23, em 7113629036) e **confirmadas na D59 (2026-11-24)**: três releases por repositório ECR (CL-13 §15); Object Lock definitivamente desabilitado; sem KMS (SSE-S3 e `AES256`) | §14.7 e CL-13 §15 | — | decidido |
| D-KI33-5, D-KI38-3 | decisões de outras tarefas citadas pelo pedido | **não alteradas aqui**; ficam para revisão separada do owner | — | por despacho |

## 13. Arquivos e aceite

### 13.1 Arquivos que a CO-06 cria (parte Terraform, lista exata)

Todos novos, atribuídos ao Kiro nesta rodada por decisão do owner (acordo §1). A allowlist passa a ter 38 caminhos (§13.1). Nenhum outro arquivo da parte Terraform; a parte de transporte da CO-06 tem a sua lista na CL-11 §13.2, sem sobreposição.

```text
infra/.gitignore
infra/README.md
infra/catalog/artifacts.json
infra/modules/s3-bucket/versions.tf
infra/modules/s3-bucket/variables.tf
infra/modules/s3-bucket/main.tf
infra/modules/s3-bucket/outputs.tf
infra/modules/ecr-repository/versions.tf
infra/modules/ecr-repository/variables.tf
infra/modules/ecr-repository/main.tf
infra/modules/ecr-repository/outputs.tf
infra/bootstrap/versions.tf
infra/bootstrap/providers.tf
infra/bootstrap/backend.tf
infra/bootstrap/main.tf
infra/bootstrap/outputs.tf
infra/bootstrap/.terraform.lock.hcl
infra/bootstrap/tests/bootstrap.tftest.hcl
infra/bootstrap/tests/expected/state-bucket-policy.json
infra/bootstrap/tests/expected/plan-addresses.txt
infra/dev/versions.tf
infra/dev/providers.tf
infra/dev/backend.tf
infra/dev/locals.tf
infra/dev/main.tf
infra/dev/outputs.tf
infra/dev/.terraform.lock.hcl
infra/dev/policies/ecr-lifecycle-image-base.json
infra/dev/policies/ecr-lifecycle-conformance.json
infra/dev/tests/s3.tftest.hcl
infra/dev/tests/ecr.tftest.hcl
infra/dev/tests/guards.tftest.hcl
infra/dev/tests/expected/records-bucket-policy.json
infra/dev/tests/expected/conformance-bucket-policy.json
infra/dev/tests/expected/conformance-unversioned-bucket-policy.json
infra/dev/tests/expected/plan-addresses.txt
infra/tools/verify_plan.py
tests/unit/catalog/test_infra_parity.py
```

São 38 arquivos: 37 sob `infra/` e o teste Python. A emenda de 2026-11-04 retirou da lista de 48 os 10 caminhos de IAM: os quatro de `infra/modules/iam-role/`, `infra/dev/variables.tf`, `infra/dev/tests/iam.tftest.hcl` e os quatro fixtures de trust e de permissão (`operator-permission-policy.json`, `conformance-permission-policy.json`, `conformance-trust-policy.json`, `operator-trust-policy.json`). Os dois da operator só saíram do repositório na reconciliação de 2026-11-09, com o módulo `iam-role` e o `variables.tf`. Nenhum documento de role é versionado (§4.1). `infra/` não tem código Python de runtime; `verify_plan.py` é ferramenta do operador, fora do pacote e fora do `test_boundaries.py`, que só olha `src/`. O corte exato da fatia de implementação tem lista própria, a ser fechada pelo Conductor.

### 13.2 Arquivos de outros responsáveis

- **Intocados pela CO-06 (parte Terraform):** `src/**`, `pyproject.toml`, `README.md` e `.gitignore` da raiz, `docs/**`, `tests/architecture/**`, `tests/reference_s3/**`, os demais testes, fixtures e `__init__.py`. `tests/unit/catalog/__init__.py` já existe.
- **Integrador, antes da CO-06:** este documento e as entradas da CO-06 e da KI-09 no quadro e no roadmap. Os padrões do Terraform no `.gitignore` da raiz (`.terraform/`, `*.tfstate`, `*.tfstate.*`, `*.tfplan`, `*.tfplan.json`, `*_override.tf`, `*_override.tf.json`, com `.terraform.lock.hcl` versionado) já entraram em `30235dd`.
- **Kiro (KI-09):** `docs/engineering/ambiente-aws-dev-ki09.md`, o resumo saneado do §9.4, em commit próprio depois de cada fase; nada em `infra/`.
- **Owner:** nada no repositório. Identidades, perfis, `$APPLY_DIR`, a role única e o read-back dela ficam fora dele.

### 13.3 Base e ordem

A CO-06 parte do SHA do integrador que publica esta CL-10, a CL-11 e os arquivos centrais da CL-11 §13.1. O Kiro roda o gate do §7.1 na própria worktree, com o ambiente neutro, e entrega pelo relatório do acordo §10, com a saída final do `terraform test` dos dois roots e da suíte Python em 3.12 e 3.15.

### 13.4 Aceite da CO-06 (gate único, na integração)

1. Só os arquivos do §13.1 (e os da CL-11 §13.2, na parte de transporte); nenhum outro muda.
2. Gate offline verde, sem credencial e sem AWS (§7.1): `fmt -check`, `init -backend=false -lockfile=readonly`, `validate` e `test` nos dois roots, com os 2 e os 8 runs do §7.2, todos `pass`; suíte Python completa em 3.12 e 3.15, editável e instalada fora da raiz, 0 falhas e 0 skips; todos os testes do SHA de base continuam descobertos (636 em `885841d`, incluindo a evolução dos testes de fronteira de `30235dd`; a entrega informa contagem real).
3. Endereços exatamente os do §3.2 e do §3.3 (6 e 57), iguais aos dois `plan-addresses.txt`; cada argumento do §3 com o valor do §3; saídas do §3.4.
4. Cada documento do §4 e do §10 igual, em conteúdo, ao texto deste contrato, e cada fixture no formato `json.dumps(documento, indent=2) + "\n"`.
5. Sem variável `trusted_principal_arns` nem arquivo `variables.tf` (§6.3); `versions.tf`, `providers.tf` e `backend.tf` exatamente como no §6.2; os dois locks iguais ao de referência (§6.7).
6. Verificador com os checks e os códigos de saída do §6.9.
7. Cada ID do §7.2 e do §7.3 com o seu teste; as 16 mutações com objeto do §7.5 detectadas (M06, M07, M08, M09, M21 e M22 foram retiradas), conferidas independentemente pelo Codex no SHA exato nesta rodada.
8. Em `infra/`, nenhuma credencial, perfil, bloco `assume_role` no provider, `default_tags`, `data "aws_iam_policy_document"`, bloco inline legado do `aws_s3_bucket`, política gerenciada anexada, `force_destroy = true`, `force_delete = true` nem identificador da V1.
9. Nenhum acesso à AWS durante a CO-06; nenhum apply.
10. Relatório do acordo §10, com as observações não bloqueantes do próprio autor.

**Defeito material** (bloqueia e volta ao implementador Terraform, Kiro nesta rodada, numa branch nova): qualquer diferença observável contra os §3, §4, §6 e §10 (nome, endereço, ação, recurso, condição, principal, padrão de sessão, duração, bloqueio, criptografia, versionamento, lifecycle, mutabilidade, proteção); um `*.tftest.hcl` sem `mock_provider` ou com run fora de `command = plan`; um teste que pula; o verificador aceitar `update`, `delete`, importação, endereço fora da lista ou política diferente, ou recusar um plano estável legítimo; uma mutação do §7.5 não detectada; credencial ou perfil no código.

**Não bloqueia** (backlog do roadmap §8): nomes de testes e classes, comentários, redação do README, testes a mais, refatorações dos módulos que deixam o plano idêntico.

### 13.5 Aceite do apply e do read-back (M3-02)

1. Inventário (§9.2) com GO, ou decisão do owner registrada para cada achado.
2. Verificador `PASS` nos dois planos (6 e 53 `create`), SHA-256 de cada plano registrado e revisão independente do Codex antes da AUT-3 nesta rodada.
3. `plan -detailed-exitcode` com saída 0 depois da migração do bootstrap e depois do apply do `dev`.
4. Read-back (§9.3) `PASS` em todo R-00 a R-05, inclusive o R-03 único da role única (§4.10), com a lista `NOT_PROVEN` explícita.
5. Só então a M3-02 fica concluída e a janela do KI-08 pode ser pedida (CL-11 §11).

Uma falha em qualquer item para o caminho; a correção é da CO-06 (configuração), desta CL-10 (contrato) ou do owner (ambiente), nunca uma mudança não registrada na AWS. A role única segue o chamado/CLI autorizado e read-back do owner, sem importação ou correção pela IaC.

## 14. Emenda HOM de retenção definitiva (2026-11-24)

Esta seção **acrescenta**. Nenhum texto anterior foi apagado: onde uma frase do §11 ou do §12 é superada para HOM, ela continua citada lá com a marca "superado por §14". Para DEV, tudo o que está nos §1 a §13 continua valendo sem mudança.

### 14.1 Escopo e limites

- **Só HOM** (extensão M3-13, KI-26, EM-07 da KI-41). Esta CL-10 continua sendo o contrato de DEV; esta seção é a emenda de HOM que a linha "HOM" do §11 anunciava.
- **Fonte das decisões:** registro da coordenação na #41, comentário 7122082119, que transcreve a decisão literal do Owner de 2026-11-24 (RD-02(b), RD-06(b), RD-07(a)) e mantém a RD-08(a), decidida em 2026-11-23 (7113629036). Os pontos de emenda vêm do handoff do Codex (7123062986) e da evidência de código dele (7123063019), conferidos no código integrado. A **D59** (#36, comentário 7131656216, item 4) confirma as quatro decisões e aprova os 90 dias: "RD-02(b): lifecycle S3 com 90 dias para registros históricos elegíveis à expiração. [...] Preservar evidências das releases retidas, identidade operacional, vetos e estado corrente. A expiração não pode destruir a capacidade de recovery nem permitir reutilização indevida de `op_id`."
- **Não autoriza** `terraform apply`, criação de recurso ou de role, exclusão de imagem, alteração de lifecycle real nem ativação de workflow HOM. Nenhuma permissão muda: PR-3, PR-4 e PR-7 do §4.9 continuam valendo.
- **O contrato fixa requisito, critério de aceitação e o que fica fail-closed. Não escolhe o mecanismo.** Onde o mecanismo é escolha em aberto, o texto diz "mecanismo a definir pela implementação, com o requisito acima". A implementação da infraestrutura é da #41 (PR #258); a da promoção e do recovery, da #42.

### 14.2 O que está decidido e o que continua fail-closed

| Item | Estado em 2026-11-24 | Efeito neste contrato |
| --- | --- | --- |
| RD-02(b), expiração automática dos registros S3 de HOM | **decidida e confirmada na D59: lifecycle S3 de 90 dias para os registros históricos elegíveis à expiração; o prazo de 90 dias está aprovado pelo Owner em 2026-11-24** | o valor pode aparecer em código e teste. A expiração continua **fail-closed: nenhuma expiração é habilitada nem aplicada** até os mecanismos R-1 a R-3 (§14.4 e §14.5) e C-1 a C-8 (CL-13 §15) existirem e estarem provados |
| RD-06(b), três releases no ECR HOM | decidida; confirmada na D59 | CL-13 §15 |
| RD-07(a), Object Lock | decidida: definitivamente desabilitado em HOM; confirmada na D59 | §14.7 |
| RD-08(a), sem KMS | decidida em 2026-11-23 (7113629036) e mantida; confirmada na D59 | §14.7 |

**Garantias exigidas pelo Owner (literais, e critério de aceite de tudo o que segue):** crescimento controlado do armazenamento; recovery dentro da janela de retenção aprovada; nenhuma exclusão de release ativa; nenhuma exclusão de dependências OCI de releases mantidas; nenhuma perda silenciosa de evidências obrigatórias; fail-closed em estado inconclusivo; testes adversariais, lifecycle preview e read-back nas etapas operacionais autorizadas; retenção automática, sem limpeza manual periódica pelo Owner.

### 14.3 Escopo da lifecycle S3 de HOM

| Parte | Regra |
| --- | --- |
| Pode expirar, **só depois do sinal de elegibilidade do §14.5** | recibos terminais `v2/HOM/receipts/`; evidências `v2/HOM/evidence/`, inclusive os planos de cópia; aprovações `v2/HOM/approvals/` |
| **Fora da lifecycle, sem exceção** | `v2/HOM/state/`, com o estado corrente de cada artefato e o `promotion-lock.json`; o bucket separado do Terraform State, com as versões e os marcadores dele |
| **Fora da lifecycle, fail-closed** (a RD-02(b) não os lista, e a D59 manda: "Preservar evidências das releases retidas, identidade operacional, vetos e estado corrente"; o que não está listado não expira) | `v2/HOM/releases/` |
| Versões não correntes e delete markers | a lifecycle do conjunto "pode expirar" cobre a versão corrente, as versões não correntes e os delete markers que sobrarem, porque a expiração só da versão corrente cria um marcador e não reduz armazenamento (F18). A redução efetiva tem de ser demonstrada pelo lifecycle preview e pela releitura da configuração |
| Alcance | a lifecycle alcança o conjunto "pode expirar" e nada além; a forma do filtro (prefixo, tag ou outra) é mecanismo a definir pela implementação. Filtro vazio, prefixo `v2/` ou qualquer filtro que alcance `v2/HOM/state/`, `v2/HOM/releases/` ou o Terraform State é recusado (a KI-41 §8 já pedia essa recusa em código) |

### 14.4 Identidade operacional, veto `FAILED` e o estado intermediário da expiração

**Ponto 1 do Codex, conferido no código.** Os recibos HOM são create-once em `v2/HOM/receipts/<unit>/<op_id>.json`. O `S3TerminalReceipts.history()` enumera as versões do prefixo da unidade e exige uma versão não nula por chave e nenhum delete marker (RQ-02). A regra da promoção lê esse histórico para duas decisões: a não reutilização do `op_id` e o veto `FAILED` da mesma release, unidade e ambiente. Se uma lifecycle remover as versões não correntes e o marcador, o histórico passa a observar **ausência**, `create()` pode aceitar de novo o mesmo `op_id` e o veto `FAILED` some.

**Requisito R-1 (durabilidade).** A não reutilização de um `op_id` e o veto `FAILED` têm de **sobreviver à expiração dos recibos**: ficam duráveis fora da janela de retenção dos recibos, ou o contrato é alterado de forma explícita **antes** de qualquer recibo ser autorizado a expirar. Uma release cujo recibo `FAILED` expirou não pode voltar a ser elegível pela ausência do recibo. **Mecanismo a definir pela implementação** (identidade derivada que não se repete, registro durável de identidade e veto, ou outro), com o requisito acima.

**O R-1 cobre também o plano de cópia e o `op_id` da promoção.** Hoje `Journal.plan` e `Journal.bind` (`pipeline/hom/storage.py`) tratam a chave do plano `v2/HOM/evidence/copy-plans/<op_id>.json` ausente como "sem plano" e aceitam um plano novo para o mesmo `op_id`. Depois de o plano expirar, essa regra reabriria o `op_id`: o requisito vale para o plano, para a evidência e para o recibo.

**Requisito R-2 (estado intermediário).** Ponto adicional, achado na leitura do código integrado: `inspect()` aplica a regra a **toda chave** sob o prefixo da unidade. Durante a expiração de **um** recibo antigo, enquanto existir o delete marker, uma versão não corrente ou os dois, o `history()` da unidade inteira levanta `RecordIntegrityError`. Todo consumidor de `history()` fica fail-closed para **todas** as releases daquela unidade, inclusive as mantidas: o caso de uso que planeja a promoção, um segundo caso de uso do lifecycle (a reconciliação), a coleta de saúde e o observador do ciclo. A leitura de um recibo por chave e o `pipeline/hom` integrado, que lê por chave, não chamam `history()`; o requisito vale para esses consumidores e para o caminho que passar a usar o histórico. A expiração, como ela aparece ao leitor, não pode deixar a unidade ilegível nem fazer um recibo desaparecer sem o veto e a identidade do R-1. **Mecanismo a definir pela implementação:** por exemplo, mudar o leitor para tratar um recibo expirado e já coberto pelo R-1 como esperado (mudança da #42, com emenda da CL-07 e da G2), ou garantir que nenhum estado intermediário seja observável.

**Aceitação (R-1 e R-2).**
1. Teste com a lifecycle simulada até o fim: o mesmo `op_id` de um recibo expirado é **recusado**; um `FAILED` expirado continua vetando a release.
2. Teste de cada estado intermediário (corrente expirada com marcador, marcador com versão não corrente, marcador órfão, chave ausente): o resultado é o previsto, nunca "ausência aceita" e nunca falha da unidade inteira sem causa nomeada.
3. Mutante: remover o registro durável ou o tratamento do estado intermediário faz o teste falhar.
4. Enquanto R-1 e R-2 não estiverem provados, **nenhum recibo é autorizado a expirar** (fail-closed).

### 14.5 Elegibilidade: a idade isolada não protege uma release mantida

Idade, sozinha, não preserva os registros da release que ainda está entre as três recuperáveis (CL-13 §15). **Requisito R-3:**

- Existe um **sinal de elegibilidade** por release e unidade, **gravado e lido de volta** (a prova do que foi gravado) **só depois** de a release sair da janela de retenção das três, e consumido pela lifecycle, pela promoção e pelo recovery. Quem o grava, onde ele vive e como é lido são **mecanismo a definir pela implementação** (a escolha do sinal não é deste contrato; ele não pode estar em `v2/HOM/state/` se isso criar escrita fora das regras do §4.3, e não pode exigir permissão nova nesta etapa).
- **Sinal ausente, ilegível ou inconsistente é fail-closed: nada expira.** O mesmo vale para o par recibo, aprovação, plano de cópia e evidências obrigatórias de uma mesma release: ou todos são elegíveis, ou nenhum.
- O recovery lê o sinal e **recusa** (nunca reconstrói em silêncio) um alvo cujos registros obrigatórios expiraram (KI-28 §9).

- **Recibo `FAILED` de uma release que nunca foi promovida** não tem sinal, porque ela nunca esteve na janela de retenção: esse recibo e os registros dele **ficam sem caminho de expiração** por esta emenda. É deliberado, para o veto não sumir; expirá-los exige decisão própria.

**Aceitação.** Teste com quatro releases ou mais: a mais antiga é elegível e expira; as três mantidas não; sinal apagado ou corrompido de uma release mantida não faz nada expirar; a falha ao escrever o sinal deixa a release mantida.

### 14.6 Autoridade da lifecycle S3 de HOM

O fixture de política de bucket de registros que o contrato descreve (§4.3 para DEV, e o equivalente de HOM) **nega `s3:PutLifecycleConfiguration` a todo principal** (`DenyLifecycleConfiguration`, P-5). Isso é o controle da KI-41 RQ-01 e vale enquanto estiver instalado. Para uma lifecycle de HOM existir, o contrato exige:

1. **Reconciliar a autoridade externa que já existe** para manter a configuração do bucket (o Owner, que aplica o Terraform e a política do bucket com a identidade dele, §8, ou o processo que a CL-10 já reconhece para isso), sem **criar IAM Role, política gerenciada, trust ou qualquer recurso nesta etapa**. A role única do pipeline **continua sem** `s3:PutLifecycleConfiguration` e sem `s3:PutBucketPolicy` (PR-3).
2. **Sem remover o controle de forma ampla.** Nenhuma exclusão do Deny para todos os principais e nenhuma mudança que deixe a lifecycle mutável por qualquer um. A forma da reconciliação (exceção por principal externo nomeado, procedimento de dois passos com a política, ou outra) é **mecanismo a definir pela implementação e pelo Owner**, com este requisito: a lifecycle só pode ser escrita por uma autoridade externa **única, nomeada pelo Owner e verificável por leitura** (quem pode escrever a lifecycle e a política do bucket), e a leitura de volta mostra o conjunto exato do §14.3.
3. **Este contrato não decide nenhuma emenda do `DenyLifecycleConfiguration` de HOM.** O Deny continua instalado e a lifecycle de expiração **não** existe até os mecanismos dos §14.4 e §14.5 e do CL-13 §15 estarem provados (§14.9): fail-closed. Como a autoridade externa passa a escrever a lifecycle sem enfraquecer o controle é decisão do Owner, com a implementação e revisão independente.
4. Os fixtures e as linhas de requisito do §4 desta CL-10 são **DEV** e não mudam aqui. Se a reconciliação exigir linha nova na tabela de permissões ou outro fixture, é pedido ao dono do teste de paridade, não edição desta emenda.
5. **Pin da fundação, com o alcance exato.** O `foundation_preflight` de HOM (`pipeline/hom/storage.py`) compara com o pin da fundação revisado (a) o hash da **política do bucket** (o `DenyLifecycleConfiguration` incluído), da lifecycle, do Object Lock e da criptografia do bucket (`s3_control_hashes`) e (b) em cada repositório ECR a criptografia e a lifecycle (`repository_control_hashes`). Ele roda na promoção e também na **aprovação HOM** (`hom_approval.py`). Portanto, qualquer exceção no Deny da lifecycle, a instalação da lifecycle do bucket ou a de uma lifecycle de repositório muda um hash e exige **novo pin revisado**; sem ele, a promoção e a aprovação HOM recusam. É o comportamento desejado até os mecanismos estarem provados (fail-closed).

### 14.7 Object Lock desabilitado, sem KMS, e o que se preserva

**RD-07(a).** A fundação HOM **não usa S3 Object Lock, nem agora nem futuramente**, salvo nova decisão explícita do Owner. Não há modo GOVERNANCE, não há modo COMPLIANCE e não há "habilitação como trabalho futuro". A linha "Object Lock e WORM" do §11, "rever para HOM (M3-13)", **está superada por esta seção para HOM**. Aceite: nenhum código, variável, ramo ou recurso de HOM que **habilite** ou configure Object Lock (ativação, modo ou retenção); ler a configuração do bucket para provar que está desligado é permitido e exigido (o preflight de HOM já lê a configuração de Object Lock do bucket); o read-back do bucket mostra que o Object Lock não está configurado; pendências cujo único objetivo era uma adoção futura (PR-03 e PR-04 da KI-41) ficam sem objeto. **Mecanismo a definir pela implementação** para recusar uma habilitação acidental.

**RD-08(a).** S3 com SSE-S3 (`AES256`) e ECR com `AES256`. Nenhuma chave KMS, alias, grant, key policy nem dependência IAM de KMS; PR-7 do §4.9 continua valendo. A linha "KMS" do §11 passa a valer também para HOM, sem ramo opcional.

**O que se preserva** e **não** é WORM: versionamento, escrita condicional (create-once e CAS), as políticas Deny que permanecem e os testes desses controles. Esses controles não impedem que uma identidade com poder sobre a política de bucket os retire ([F8]); nenhum documento deve chamá-los de WORM.

### 14.8 ECR de HOM

A retenção das imagens (três releases por repositório, marca de retenção que acompanha a closure inteira, nenhuma regra por contagem de manifests ou por data de push) está no **CL-13 §15**. O §10.4 desta CL-10 (lifecycle das 100 builds) é **de DEV** e não se aplica a HOM.

### 14.9 O que fica fail-closed e o que a emenda não faz

| Situação | Resultado |
| --- | --- |
| Mecanismos R-1 a R-3 ou C-1 a C-8 ausentes ou sem prova (D59) | nenhuma expiração habilitada, nenhum apply, mesmo com os 90 dias aprovados |
| R-1, R-2 ou R-3 sem prova | nenhum recibo, evidência, aprovação ou plano autorizado a expirar |
| Sinal de elegibilidade ausente ou inconsistente | nada expira |
| Estado intermediário da expiração inesperado | a unidade fica recusada com causa nomeada; nunca "ausência aceita" |
| Filtro da lifecycle que alcance `v2/HOM/state/` ou o Terraform State | plano recusado |
| Crescimento sem teto: recibo `FAILED` de release nunca promovida, órfãos de promoção que falhou, filhos da quarta release sem regra ainda | não expiram; dado conhecido e pendência com dono (KI-41 §12, ND-09); esta emenda não propõe regra |
| Qualquer ponto em estado inconclusivo | fail-closed |

A emenda não cria recurso, não muda permissão, não habilita lifecycle e não autoriza operação AWS.

### 14.10 Reconciliação com outros documentos

- **D4 (build por unidade):** sem conflito. A marca de retenção é escrita pela promoção HOM, depois do build; o build por unidade e a publicação em DEV não mudam.
- **CL-12 (registros de release, recorte DEV):** sem conflito. O recorte DEV não trata de retenção; `v2/HOM/releases/` fica fora da lifecycle (§14.3).
- **KI-28 (recovery):** conflito real em **um** ponto, resolvido em KI-28 §9.2: o veto `FAILED` e o `op_id` deixam de depender só de o recibo existir. A janela de retenção (três releases, RD-06(b)) é distinta da janela de execução do recovery, que segue pendência nominal do KI-28 (KI-31); sobre a janela não há conflito com o KI-28.
- **KI-41:** a proposta fica como histórico; as decisões estão no §14 dela e as emendas EM-07 e EM-09 no §7 dela.

## Anexo A. Fontes e estado de verificação

`SCRATCH` = `/Users/USER/Developer/distroless-v2-worktrees/_out/claude/aws-phase-2026-10-23`. `BOTOCORE` = `/Library/Frameworks/Python.framework/Versions/3.15/lib/python3.15/site-packages/botocore` (botocore 1.43.114). `CLI` = `/usr/local/aws-cli/awscli` (AWS CLI 2.34.41; só modelos e tópicos de ajuda lidos como arquivos, nenhuma chamada). Os itens com código da pesquisa (por exemplo SRV-02) foram verificados pelas pesquisas de 2026-10-23 (`SCRATCH/research-infra`, `SCRATCH/research-s3-boto3`); os marcados "nesta redação" foram conferidos na redação anterior, não repetidos nesta consolidação.

| Ref | Fato | Fonte | Estado |
| --- | --- | --- | --- |
| F1 | Chaves `s3:if-none-match` e `s3:if-match`; `s3:ObjectCreationOperation` isenta `CreateMultipartUpload`, `UploadPart` e `UploadPartCopy`; com a escrita condicional imposta, `CopyObject` recebe 403 sem o cabeçalho e 501 com ele | https://docs.aws.amazon.com/AmazonS3/latest/userguide/conditional-writes-enforce.html | VERIFICADO (SRV-02, S3-01) |
| F2 | `If-None-Match` documentado só com `*`; exige SigV4; 412 sobre objeto existente; a primeira escrita que termina vence; 409 em conflito com outra operação | https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutObject.html ; https://docs.aws.amazon.com/AmazonS3/latest/userguide/conditional-writes.html | VERIFICADO (PUT-02, PUT-04); outro valor que não `*`: NÃO VERIFICADO |
| F3 | `*` num ARN de recurso casa qualquer sequência, inclusive `/` | https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_resource.html | VERIFICADO (S3-02) |
| F4 | `Null` com `"true"` casa a chave ausente; com `"false"`, a presente | https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html#Conditions_Null | VERIFICADO (SRV-02) |
| F5 | Deny de TLS do exemplo da AWS, `Bool` `aws:SecureTransport` `"false"` | https://docs.aws.amazon.com/AmazonS3/latest/userguide/example-bucket-policies.html#example-bucket-policies-HTTP-HTTPS | VERIFICADO (SRV-06, S3-13) |
| F6 | `DeleteObjects` exige `s3:DeleteObject` ou `s3:DeleteObjectVersion`, conforme o modo | https://docs.aws.amazon.com/AmazonS3/latest/userguide/using-with-s3-policy-actions.html (cópia em `SCRATCH/draft-cl10/downloads/s3-required-permissions-2026-10-23.md`, linha 166) | VERIFICADO nesta redação |
| F7 | Política de bucket não impede exclusões nem transições de lifecycle; a AWS recomenda negar `s3:PutLifecycleConfiguration` | https://docs.aws.amazon.com/AmazonS3/latest/userguide/bucket-policies.html ; https://docs.aws.amazon.com/AmazonS3/latest/userguide/troubleshoot-lifecycle.html | VERIFICADO (SRV-08; a primeira nesta redação) |
| F8 | O root da conta dona sempre pode ler, gravar e apagar a política do bucket | https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutBucketPolicy.html ; https://docs.aws.amazon.com/AmazonS3/latest/API/API_DeleteBucketPolicy.html | VERIFICADO (SRV-08, S3-10) |
| F9 | Três estados de versionamento; depois de habilitado, nunca volta a "nunca habilitado" | https://docs.aws.amazon.com/AmazonS3/latest/userguide/Versioning.html | VERIFICADO (SRV-03) |
| F10 | Até 15 minutos de propagação depois do primeiro `Enabled`, com 404 `NoSuchKey` intermitente; esperar antes de escrever | https://docs.aws.amazon.com/AmazonS3/latest/userguide/versioning-workflows.html ; https://docs.aws.amazon.com/AmazonS3/latest/userguide/manage-versioning-examples.html | VERIFICADO (SRV-01, S3-06) |
| F11 | Destruir `aws_s3_bucket_versioning` suspende o versionamento; `Disabled` só para criar ou importar | https://raw.githubusercontent.com/hashicorp/terraform-provider-aws/v6.70.0/website/docs/r/s3_bucket_versioning.html.markdown | VERIFICADO (PRV-02) |
| F12 | `GetObject` de chave ausente: 404 só com `s3:ListBucket`, senão 403; com `versionId`, exige `s3:GetObjectVersion` | https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetObject.html | VERIFICADO (GET-01, GET-04, S3-03) |
| F13 | `ListObjectVersions` exige `s3:ListBucketVersions` | https://docs.aws.amazon.com/AmazonS3/latest/API/API_ListObjectVersions.html ; cópia do F6, linha 102 | VERIFICADO (LST-01) |
| F14 | Se `s3:ListBucket` limitado por `s3:prefix` preserva o 404 da chave ausente | nenhuma fonte encontrada | NÃO VERIFICADO (S3-04); o KI-08 observa (CL-11 H-12) |
| F15 | Bucket novo: `BucketOwnerEnforced` e ACLs desligadas; SSE-S3 padrão; SSE-C bloqueado desde abril de 2026; bloqueio de acesso público ligado | https://docs.aws.amazon.com/AmazonS3/latest/userguide/about-object-ownership.html ; https://docs.aws.amazon.com/AmazonS3/latest/userguide/default-bucket-encryption.html ; https://docs.aws.amazon.com/AmazonS3/latest/userguide/default-s3-c-encryption-setting-faq.html ; https://docs.aws.amazon.com/AmazonS3/latest/API/API_CreateBucket.html | VERIFICADO os três primeiros (SRV-05, SRV-04, S3-07); o bloqueio de acesso público, PROVÁVEL (S3-08) |
| F16 | Em `us-east-1`, `CreateBucket` responde 200 para bucket que o próprio dono já tem; nomes globais podem ser recriados por outra conta; o namespace por conta e região não; o provider 6.70.0 procura antes de criar, sem atomicidade | https://docs.aws.amazon.com/AmazonS3/latest/API/API_CreateBucket.html ; https://docs.aws.amazon.com/AmazonS3/latest/userguide/gpbucketnamespaces.html ; https://raw.githubusercontent.com/hashicorp/terraform-provider-aws/v6.70.0/internal/service/s3/bucket.go ; `CLI/botocore/data/s3/2006-03-01/service-2.json` (`BucketAlreadyOwnedByYou`) | VERIFICADO (S3-05, SRV-07; o modelo nesta redação) |
| F17 | `GetBucketVersioning` de bucket nunca versionado devolve a configuração vazia | https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetBucketVersioning.html (exemplo 4) | VERIFICADO nesta redação |
| F18 | Lifecycle: `Days` e `ExpiredObjectDeleteMarker` não cabem na mesma regra; idades arredondadas para a meia-noite UTC seguinte; expiração cria marcador no versionado; filtro vazio vale para o bucket inteiro | https://docs.aws.amazon.com/AmazonS3/latest/userguide/intro-lifecycle-rules.html ; https://docs.aws.amazon.com/AmazonS3/latest/userguide/lifecycle-configuration-examples.html | VERIFICADO (S3-09, SRV-10) |
| F19 | Backend S3 do Terraform: `use_lockfile` e `<key>.tflock`; permissões; `allowed_account_ids`; sem variáveis no bloco; DynamoDB depreciado; lock nativo no 1.10.0, geral no 1.11.0; no 1.15.8 o estado é gravado sem condição e o lock com `IfNoneMatch` | https://developer.hashicorp.com/terraform/language/backend/s3 ; https://raw.githubusercontent.com/hashicorp/terraform/v1.10/CHANGELOG.md ; https://raw.githubusercontent.com/hashicorp/terraform/v1.11/CHANGELOG.md ; https://raw.githubusercontent.com/hashicorp/terraform/v1.15.8/internal/backend/remote-state/s3/client.go | VERIFICADO (TF-01, TF-02, TF-03) |
| F20 | Um `backend` num arquivo de override sempre prevalece sobre o original; `-migrate-state` copia com pergunta; `-force-copy` responde sim; `-reconfigure` não migra; mudar o backend exige um dos dois; `-lockfile=readonly` confere sem alterar o lock | https://developer.hashicorp.com/terraform/language/files/override ; https://developer.hashicorp.com/terraform/cli/commands/init | VERIFICADO nesta redação; o que fica no `terraform.tfstate` local depois da migração, NÃO VERIFICADO (TF-04) |
| F21 | `terraform test`: run padrão é `apply` e cria infraestrutura real; mocks desde 1.7.0; atributos computados desconhecidos no plano; `json` de `aws_iam_policy_document` aleatório sob mock; `tags_all` desconhecido | https://developer.hashicorp.com/terraform/language/tests ; https://developer.hashicorp.com/terraform/language/tests/mocking ; `SCRATCH/research-infra/mocktest/` | VERIFICADO (TF-05, TF-06, TF-07) |
| F22 | Esquema do provider 6.70.0: `bucket_namespace` padrão `global`; `expected_bucket_owner` depreciado; lifecycle depende do versionamento; `allowed_account_ids` no provider | `SCRATCH/research-infra/schema/aws-6.70.0-schema.json` (SHA-256 `64cdc7f4...`); https://raw.githubusercontent.com/hashicorp/terraform-provider-aws/v6.70.0/website/docs/r/s3_bucket_lifecycle_configuration.html.markdown | VERIFICADO (PRV-01 a PRV-05, PRV-09) |
| F23 | `hashicorp/aws` 6.70.0 de 2026-10-21; lock de duas plataformas com os dois `h1:` | https://raw.githubusercontent.com/hashicorp/terraform-provider-aws/v6.70.0/CHANGELOG.md ; `SCRATCH/research-infra/lockprobe/.terraform.lock.hcl` | VERIFICADO (TF-09); SHA-256 `d95c35df...` conferido nesta redação |
| F24 | `aws_iam_role_policies_exclusive` e `aws_iam_role_policy_attachments_exclusive` removem o que não está configurado; lista vazia remove toda política gerenciada; não impedem o acréscimo; reconciliam só no apply; destruí-los não desanexa | https://raw.githubusercontent.com/hashicorp/terraform-provider-aws/v6.70.0/website/docs/r/iam_role_policies_exclusive.html.markdown ; https://raw.githubusercontent.com/hashicorp/terraform-provider-aws/v6.70.0/website/docs/r/iam_role_policy_attachments_exclusive.html.markdown | VERIFICADO (PRV-08; o segundo nesta redação) |
| F25 | ARN de principal vira ID único ao salvar a trust; recriar o principal quebra a trust; curinga parcial não existe; Identity Center pela conta com `aws:PrincipalArn` | https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_principal.html | VERIFICADO (IAM-01) |
| F26 | `sts:RoleSessionName` presente em todo `AssumeRole` e exigível na trust; `RoleSessionName` de 2 a 64 caracteres `[\w+=,.@-]`; o botocore lê `role_session_name` e `duration_seconds` do perfil e, sem nome, usa `botocore-session-<epoch>` | https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_iam-condition-keys.html ; https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRole.html ; `BOTOCORE/credentials.py:816-825,1643-1657` | VERIFICADO (IAM-03, RTY-09; a API nesta redação) |
| F27 | Política de bucket até 20 KB; políticas inline de uma role até 10.240 caracteres somados; trust até 2.048 caracteres por padrão (máximo 8.192); espaço em branco não conta | https://docs.aws.amazon.com/AmazonS3/latest/userguide/add-bucket-policy.html ; https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_iam-quotas.html | VERIFICADO nesta redação |
| F28 | Na mesma conta, a trust que nomeia o principal basta; nenhuma política de identidade é necessária | https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRole.html ; https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic_policy-eval-denyallow.html | VERIFICADO (IAM-02; a API nesta redação) |
| F29 | `GetCallerIdentity` não exige permissão e funciona sob Deny explícito | https://docs.aws.amazon.com/STS/latest/APIReference/API_GetCallerIdentity.html | VERIFICADO (IAM-06) |
| F30 | Mudanças do IAM têm consistência eventual | https://docs.aws.amazon.com/IAM/latest/UserGuide/troubleshoot_general.html#troubleshoot_general_eventual-consistency | VERIFICADO (IAM-07) |
| F31 | `aws:MultiFactorAuthPresent` não existe para chaves de longo prazo nem para identidades federadas | https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html | VERIFICADO (IAM-04) |
| F32 | `MaxSessionDuration` de 3.600 a 43.200; `DurationSeconds` acima do máximo da role falha; encadear roles limita a 1 hora | https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRole.html ; https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_iam-quotas.html | VERIFICADO nesta redação (IAM-05) |
| F33 | A criptografia de um repositório ECR não muda depois de criado; o provider marca `ForceNew` | https://raw.githubusercontent.com/hashicorp/terraform-provider-aws/v6.70.0/internal/service/ecr/repository.go ; https://docs.aws.amazon.com/AmazonECR/latest/userguide/image-tag-mutability.html | VERIFICADO (ECR-02) |
| F34 | `IMMUTABLE_WITH_EXCLUSION`; filtros `WILDCARD` de 1 a 128 caracteres `[0-9a-zA-Z._*-]`; `ImageTagAlreadyExistsException`; o provider limita 2 curingas | `CLI/botocore/data/ecr/2015-09-21/service-2.json` ; https://docs.aws.amazon.com/AmazonECR/latest/userguide/image-tag-mutability.html | VERIFICADO (ECR-01; o modelo nesta redação) |
| F35 | Nomes de ação IAM conferidos nos dados do gerador de políticas (62 nomes na verificação histórica); `ecr:ListImageReferrers` não existe como ação IAM. Na Service Authorization Reference do ECR v1.5, SHA-256 `41982d1fe99f591ec84d090110c4f594ba3327f28607b684be51a50721329702`, a operação API `ListImageReferrers` tem como `AuthorizedActions` `BatchGetImage`, `BatchImportUpstreamImage` e `CreateRepository`; a decisão desta emenda usa somente `BatchGetImage`. A operação `CreateRepository` inclui `TagResource` quando aplicável; os repositórios TE-3 são criados sem tags | https://servicereference.us-east-1.amazonaws.com/v1/ecr/ecr.json; https://docs.aws.amazon.com/AmazonECR/latest/APIReference/API_ListImageReferrers.html | VERIFICADO no arquivo da Service Authorization Reference v1.5 e na API; decisão do owner #20, 6641290984 |
| F36 | Avaliação das lifecycles do ECR: prioridade; tag que casa regra maior não expira por menor; referenciados expiram em até 24 h; lista de manifestos antes dos filhos; até 4 curingas; regra `any` na maior prioridade | https://docs.aws.amazon.com/AmazonECR/latest/userguide/LifecyclePolicies.html ; https://docs.aws.amazon.com/AmazonECR/latest/userguide/lifecycle_policy_parameters.html | VERIFICADO (ECR-03) |
| F37 | Se uma regra `untagged` seleciona referrers de um sujeito vivo | não documentado | NÃO VERIFICADO (ECR-04) |
| F38 | Scan básico ligado por padrão; configuração por repositório depreciada em favor do registry | https://docs.aws.amazon.com/AmazonECR/latest/userguide/image-scanning-basic.html ; https://docs.aws.amazon.com/AmazonECR/latest/userguide/image-scanning.html | VERIFICADO (ECR-06); a interação entre os dois níveis, NÃO VERIFICADA |
| F39 | Modo de armazenamento das assinaturas da V1 (referrers ou tags `.sig`) | `V1@87e59b4:.github/workflows/build-base-images.yml:324-345` | NÃO VERIFICADO (ECR-10) |
| F40 | Códigos de saída da CLI: 252 sintaxe, 253 ambiente ou credencial, 254 erro do serviço, 255 genérico | `CLI/topics/return-codes.rst:34-49` ; https://docs.aws.amazon.com/cli/latest/topic/return-codes.html | VERIFICADO nesta redação (local) |
| F41 | O botocore decodifica os documentos de política do IAM (`json_decode_policies`) | `BOTOCORE/handlers.py:577-600,1539` | VERIFICADO no botocore 1.43.114; na cópia embarcada da CLI, PROVÁVEL |
| F42 | Modelos da CLI 2.34.41: cada operação e parâmetro do §8 e do §9 existe; `HeadBucket` devolve `BucketRegion`; `GetBucketEncryption`, `BlockedEncryptionTypes`; `DescribeRepositories`, os filtros de exclusão; `CreateRole` falha com `EntityAlreadyExists` (409) e `CreateRepository` com `RepositoryAlreadyExistsException`; erro sem corpo vira código igual ao status | `CLI/botocore/data/*/service-2.json` (`SCRATCH/draft-cl10/logs/cli-models-2026-10-23.log`); `BOTOCORE/parsers.py:1426-1451` | VERIFICADO nesta redação (local; ERR-03) |
| F43 | Forma do JSON do plano no Terraform 1.15.8: `format_version` 1.2; `applyable`, `complete` e `errored`; plano estável com `applyable: false`, entradas `no-op` e `prior_state` | `SCRATCH/draft-cl10/logs/probe-plan-json-2026-10-23.log` (recursos internos, sem provider AWS) | VERIFICADO nesta redação (local) |
| F44 | `plan -detailed-exitcode`: 0 sem mudanças, 1 erro, 2 com mudanças; `-out` grava o plano para o `apply` | https://developer.hashicorp.com/terraform/cli/commands/plan | VERIFICADO nesta redação |
| F45 | `backend "local"` em `backend_override.tf` substitui o `backend "s3"` sem tocar no S3; `terraform state list` mostra também os data sources | `SCRATCH/draft-cl10/logs/probe-override-2026-10-23.log` | VERIFICADO nesta redação (local) |
| F46 | Operação do S3 para ação IAM: `HeadBucket` → `s3:ListBucket`; `GetBucketEncryption` → `s3:GetEncryptionConfiguration`; `GetObjectLockConfiguration` → `s3:GetBucketObjectLockConfiguration`; `GetPublicAccessBlock` do bucket → `s3:GetBucketPublicAccessBlock`; lifecycle → `s3:GetLifecycleConfiguration`; `ListBuckets` → `s3:ListAllMyBuckets`; o da conta → `s3:GetAccountPublicAccessBlock` | cópia do F6, linhas 73-105 e 402-405 | VERIFICADO nesta redação; a linha da conta aparece sob um rótulo de operação trocado na página (PROVÁVEL) |
| F47 | Nome de repositório ECR: padrão e 2 a 256 caracteres | https://docs.aws.amazon.com/AmazonECR/latest/APIReference/API_ListImageReferrers.html ; `CLI/botocore/data/ecr/2015-09-21/service-2.json` | VERIFICADO (ECR-09) |
| F48 | Subject imutável do OIDC do GitHub (`repo:OWNER@OWNER-ID/REPO@REPO-ID:...`); o prefixo da V2 foi lido por GET e os IDs ficam vinculados por esse subject, sem chaves de claim adicionais no fixture operator | https://docs.github.com/en/actions/reference/security/oidc ; https://github.blog/changelog/2026-04-23-immutable-subject-claims-for-github-actions-oidc-tokens/ ; https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_iam-condition-keys.html | VERIFICADO (GH-01, GH-02); prefixo V2 e configuração imutável confirmados no registro local autorizado do Codex (§4.6); assunção real NÃO EXERCITADA |
| F49 | `catalog_artifacts()`: 16 nomes, na ordem das unidades | `V2@bd0a24d:src/distroless_factory/catalog/units.py:17-34` | VERIFICADO (executado pelo teste de paridade nesta redação) |
| F50 | A admissão do `ExecutePromotion` lê estados e recibos de todos os ambientes | `V2@bd0a24d:src/distroless_factory/lifecycle/usecases.py:392-405` | VERIFICADO nesta redação |
| F51 | Build tag da V2: `DDMMAA-HHMM-r<run>-a<attempt>` | `V2@bd0a24d:src/distroless_factory/lifecycle/identity.py:29-33,96-114` | VERIFICADO nesta redação |
| F52 | `TMPDIR` longo quebra o handshake do plugin no macOS | `SCRATCH/research-infra/scripts/tf.sh` (histórico da pesquisa) | PROVÁVEL (TF-11) |
| F53 | O CloudTrail não registra eventos de dados por padrão; o `Event history` guarda 90 dias de eventos de gerenciamento; eventos de dados cobrados por 100 mil | https://docs.aws.amazon.com/AmazonS3/latest/userguide/cloudtrail-logging-s3-info.html ; https://docs.aws.amazon.com/awscloudtrail/latest/userguide/view-cloudtrail-events.html ; https://aws.amazon.com/cloudtrail/pricing/ | VERIFICADO (SRV-09, S3-12) |
| F54 | `ExpectedBucketOwner` diferente do dono dá 403; `HeadBucket` exige `s3:ListBucket` e devolve a região | https://docs.aws.amazon.com/AmazonS3/latest/userguide/bucket-owner-condition.html ; https://docs.aws.amazon.com/AmazonS3/latest/API/API_HeadBucket.html | VERIFICADO (SRV-07, S3-11) |
| F55 | Na CLI, variáveis de ambiente prevalecem sobre o perfil (`AWS_ACCESS_KEY_ID` sobrepõe `aws_access_key_id`); `AWS_ENDPOINT_URL*`, `AWS_USE_FIPS_ENDPOINT`, `AWS_CA_BUNDLE`, `AWS_MAX_ATTEMPTS` e `AWS_RETRY_MODE` mudam o comportamento; `AWS_PAGER` vazio desliga o paginador | https://docs.aws.amazon.com/cli/latest/userguide/cli-configure-envvars.html | VERIFICADO nesta redação |
| F56 | Variáveis do Terraform: `TF_VAR_name`, `TF_CLI_ARGS` e `TF_CLI_ARGS_name` (argumentos extras), `TF_DATA_DIR`, `TF_WORKSPACE`, `TF_CLI_CONFIG_FILE`; `CHECKPOINT_DISABLE` desliga a consulta à HashiCorp | https://developer.hashicorp.com/terraform/cli/config/environment-variables ; https://developer.hashicorp.com/terraform/cli/config/config-file | VERIFICADO nesta redação, menos `CHECKPOINT_DISABLE`, que essas páginas não listam (PROVÁVEL; a configuração equivalente é `disable_checkpoint`) |
| F57 | Read-back da role única de 2026-11-09 (03:02:10Z a 03:02:18Z), feito pelo owner com as quatro leituras do §4.10: 12 statements com os `Sid` e as classes das tabelas dos §4.7 e §4.8; uma inline, nenhuma managed; trust igual à de 2026-11-07. Publica `Sid` e classes, sem ARN; as ações de `Ki11TestRepositories` por categoria. Os hashes publicados (inline `0eaa5dbcfa69a4f330c8daef3278bafaf508d781fee1251d6766b56a78b2a84c`, trust `f8deca0f5df62616340691ad3d5abb763096210b1de66324a77edbb291f3aabb`) são de `json.dumps(sort_keys=True, separators=(",", ":"))`, a mesma forma das leituras de 2026-11-07, e não da representação do §4.10 | https://github.com/alric-corp/alric-containers-image-base-v2/issues/20#issuecomment-6731211911 | VERIFICADO (comentário lido; o conteúdo da inline não) |
| F58 | Token do registry do ECR: vale 12 horas; serve a qualquer registry que o principal alcança; o escopo de permissões é o do principal que o pediu. As páginas não dizem se a validade encurta com a sessão assumida | https://docs.aws.amazon.com/AmazonECR/latest/APIReference/API_GetAuthorizationToken.html ; https://docs.aws.amazon.com/AmazonECR/latest/APIReference/API_AuthorizationData.html ; https://docs.aws.amazon.com/AmazonECR/latest/userguide/registry_auth.html | VERIFICADO (12 horas e escopo); NÃO VERIFICADO (relação com a sessão) |
| F59 | Terraform 1.15.8: `ChangesSrc.Empty` é falso se um recurso não é `no-op`, foi movido ou importado, ou se uma saída da raiz não é `no-op`; fora do modo refresh-only, `applyable` é `!Empty()`; `plan -detailed-exitcode` devolve 2 quando o plano não é vazio | https://github.com/hashicorp/terraform/blob/v1.15.8/internal/plans/changes_src.go#L49-L72 ; …/internal/terraform/context_plan.go#L916-L921 ; …/internal/backend/local/backend_plan.go#L148 ; …/internal/command/plan.go#L116-L117 (tag `v1.15.8`, commit `b9e178decf87d274d25ed36bc5a4dbc857e00420`) | VERIFICADO no código-fonte; não reproduzido com um plano |
| F60 | `ecr:GetAuthorizationToken` não tem tipo de recurso (a entrada não tem `Resources`); `ecr:GetDownloadUrlForLayer` e as quatro ações de envio de camadas têm o tipo `repository` | Service Authorization Reference do ECR v1.5, o mesmo arquivo do [F35] (SHA-256 `41982d1fe99f591ec84d090110c4f594ba3327f28607b684be51a50721329702`) | VERIFICADO no arquivo |

## Anexo B. Evidência histórica da redação anterior ao alinhamento

Os números e resultados abaixo pertencem à referência anterior (61 recursos, operator gerida), não à consolidação atual. Não foram repetidos nesta revisão e não demonstram aceite do delta. Tudo em `SCRATCH/draft-cl10/`, fora de qualquer repositório; nada foi escrito em worktree. A referência pode ser lida pelo Codex, pelo Kiro e pelo integrador, só para leitura (acordo §5); ela não entra no repositório, e o texto deste contrato prevalece sobre ela.

| Item | Caminho | O que mostra |
| --- | --- | --- |
| Implementação de referência | `ref/` (os 48 arquivos do §13.1 mais os três `__init__.py` de `tests/`, que já existem na V2) | a redação anterior foi implementada nessa referência; seus fixtures e lifecycles não validam o delta atual |
| Manifesto | `logs/reference-manifest.sha256` | SHA-256 de cada arquivo da referência |
| Gate | `logs/final-gate-2026-10-23.log` | `fmt -check`, `validate`, `test` (2 e 17 runs) e a suíte Python (25 testes, 0 skips) em 3.15.0 e 3.12.13, em ambiente neutro sem credencial |
| Mutações | `logs/mutations-2026-10-23.log`, `scripts/mutations.sh` | as 22 mutações da versão anterior do §7.5, todas detectadas naquela referência |
| Modelos da CLI | `logs/cli-models-2026-10-23.log`, `scripts/check_cli_models.py` | operações, parâmetros, saídas e erros do §8 e do §9 |
| Nomes de ação | `logs/action-names-2026-10-23.log`, `scripts/check_actions.py` | 62 nomes conferidos, `ecr:ListImageReferrers` ausente |
| Sondas do Terraform | `logs/probe-override-2026-10-23.log`, `logs/probe-plan-json-2026-10-23.log` | override do backend, `state list`, forma do JSON do plano |
| Blocos de shell | `shelltest/` | a versão anterior do §9 roda igual em bash e em zsh com um `aws` simulado (144 chamadas idênticas); as versões anteriores do §7 e do §8 passam em `bash -n` e `zsh -n`; a versão anterior do §8 roda igual nos dois shells com `aws`, `terraform` e `git` simulados (19 chamadas) e, com o perfil `default`, recusa todos os 18 comandos AWS e Terraform sem chamar nenhum |
| Ambiente | — | Terraform 1.15.8 `darwin_arm64`; `hashicorp/aws` 6.70.0 já instalado pela pesquisa; Python 3.15.0 e 3.12.13; AWS CLI 2.34.41 só como arquivos |

Desvio registrado: um `terraform version` desta redação rodou sem `CHECKPOINT_DISABLE` e pode ter consultado `checkpoint-api.hashicorp.com`. Nenhuma outra rede além de documentação pública e do `registry.terraform.io`.
