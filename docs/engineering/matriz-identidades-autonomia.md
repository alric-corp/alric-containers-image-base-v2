# Matriz de identidades da Factory autônoma: auditoria da role única (#234)

| Campo | Valor |
| --- | --- |
| Item | #234 (auditoria e adequação da role existente, por D53 do Owner) |
| Autora | Kiro Worker W3 |
| Estado | PROPOSTA para revisão dupla independente; não é aceite, não altera IAM, trust, Terraform, GitHub App nem Environments. Atualizada em 2026-11-24 pelo Worker G (Claude Code) sob a D59 §2: verificador protegido na CI, vínculo dos workflows, bloco da role HOM (D57), reconciliação com a permissão efetiva e G-6 |
| Forma legível por máquina | `pipeline/identity/matriz-identidades-autonomia.json` (até 2026-11-22 ficava em `policies/identity/`; ver a nota abaixo) |
| Verificador | `pipeline/scripts/identity_policy_check.py` (offline) e `build_tests/test_identity_policy_check.py` |
| Evidência | Derivada da CL-10 §4.6 a §4.10, do código e dos workflows da base `ffafa781`. Não houve leitura do IAM vivo nem de AWS: a inline gravada é conferida só pelo read-back do owner (CL-10 §4.10) |

**Nota de 2026-11-22 (corretivo, #234).** A matriz saiu de `policies/identity/` para `pipeline/identity/`, sem mudar um byte. A pasta `policies/` é o conjunto fechado dos quatro arquivos do CL-08: o `promote-dev.yml` e o `inspect-dev.yml` tiram o SHA-256 de todo arquivo dela e exigem que o `provenance.policies` do relatório seja exatamente essa lista, e a CLI só lista os quatro. Com a matriz ali, toda promoção e toda inspeção real paravam no GO/NO_GO 1, sem escrever (relato no #124). O teste `tests/contracts/test_policies_directory_closed.py` passa a prender o conjunto. Com `--base-ref` num commit anterior à mudança, o verificador sai com 2: ele lê a matriz da base só no caminho atual.

**Nota de 2026-11-24 (D59 §2, #234).** O que mudou, em seis pontos. (1) A CI passa a julgar o PR com o **verificador e as regras do commit base** (§8); o passo julga a **matriz, as regras e os workflows** do PR com o verificador da base; **não julga o código do verificador do PR** (uma mudança só em `identity_policy_check.py` passa e só a revisão e a suíte do próprio PR a leem) **nem impede a própria remoção** do passo, e o fechamento é o gate protegido da D60 §5, entrega própria que **não** está neste PR (§13). (2) O vínculo entre workflows, funções e a role é fechado nos dois sentidos (V-11, §8) e conferido por um segundo leitor de YAML (`tests/contracts/test_identity_matrix_workflow_binding.py`). (3) A matriz ganha o **bloco da role HOM** da D57 (`role_hom`, §3.1), sem instalar nenhum workflow HOM. (4) A permissão efetiva e a prova sem credencial pessoal estão descritas no §11. (5) G-6 usa o nome certo da ação IAM, `s3:GetLifecycleConfiguration` (§4). (6) Os critérios do corpo original da #234 que a D53, a D57 e a D59 superaram estão no §12.

Este documento não cita conta, ARN, nome de role ou de bucket. As classes de recurso usam nomes genéricos. Os `Sid` e os IDs de classe (P-1, X-1, TE-3 e outros) são os da CL-10, já públicos no repositório.

## 1. Decisão que governa

A Factory tem **uma role operacional por conta**, externa à IaC, assumida pelas pipelines por GitHub OIDC. D53 do Owner: não criar nem propor novas roles (leitura, escrita, promoção DEV ou HOM, ECR, recuperação). **D57** (#36): a role DEV existente continua como está e HOM tem **uma** role própria, na conta HOM, administrada pelo Owner por sessão temporária do IAM Identity Center. **D59 §2** (#36): "D53 e D57 continuam vigentes. Uma role operacional externa à IaC por conta/ambiente. Não criar novas roles para separar leitura e escrita dentro de uma mesma conta." A #234 audita e adequa as roles existentes e reconcilia a matriz com as permissões efetivas, os controles compensatórios e o isolamento por ambiente. Isso substitui o desenho de várias identidades da reserva original (§12).

## 2. Inventário das permissões atuais (item 1)

Fonte: a tabela de classes da CL-10 §4.7 e §4.8, reconciliada com o read-back do #20 de 2026-11-09. Segundo a CL-10, a role tem uma só inline, sem managed policy, sem `Condition`, sem curinga em `Action`. Isso é requisito da CL-10 e **exige leitura AWS (G-5)** para ser confirmado como fato do recurso vivo.

| Classe | Recurso (genérico) | Ações | Escrita |
| --- | --- | --- | --- |
| P-1 | bucket de registros, nível do bucket | `s3:GetBucketPolicy`, `s3:GetBucketVersioning`, `s3:ListBucket`, `s3:ListBucketVersions` | não |
| P-2 | bucket de registros, prefixo `v2/` | `s3:GetObject`, `s3:GetObjectVersion` | não |
| P-3 | cinco espaços DEV do bucket de registros (receipts, evidence, state, releases, approvals) | `s3:PutObject` | sim (create-once pelo Deny da política do bucket, exceto `state`) |
| P-4a | repositórios `image-base-*` DEV | `ecr:BatchGetImage`, `ecr:DescribeImages`, `ecr:DescribeRepositories`, `ecr:PutImage` | sim (`PutImage`) |
| P-4b | idem | `ecr:BatchCheckLayerAvailability`, `ecr:CompleteLayerUpload`, `ecr:InitiateLayerUpload`, `ecr:UploadLayerPart` | sim |
| P-4c | idem | `ecr:GetDownloadUrlForLayer` | não |
| X-1 | sem tipo de recurso | `ecr:GetAuthorizationToken` | não, mas habilita a API HTTP do registry (CL-10 §4.7, "o que não cobre") |
| TS-1, TS-2 | buckets de conformidade | leituras de configuração; leitura, escrita e exclusão de objetos sob `runs/` | sim, com exclusão |
| TE-1, TE-2 | repositório de conformidade e nome ausente reservado | leituras; envio, `PutImage` e `BatchDeleteImage` só no repositório de conformidade | sim, com exclusão |
| TE-3 | prefixo de repositórios de teste da KI-11 | 11 ações, inclusive `CreateRepository` e `DeleteRepository` | sim, com exclusão |

Proibições que valem para a role inteira (CL-10 §4.9, PR-1 a PR-11): nada no bucket de estado do Terraform, nenhuma exclusão no bucket de registros, nada de IAM, KMS ou outro serviço, nenhum ARN de HOM (RG-4).

## 3. Matriz das operações da Factory (item 2)

Cada função tem as ações exatas que exige e a classe que as concede (campo `needs` do JSON). Resumo:

| Função | Ambiente | Workflow | Exige (classes) | Só leitura |
| --- | --- | --- | --- | --- |
| Detecção | DEV | `cycle-observe-dev`, `health-collect-dev`, `inspect-dev` | P-1, P-2 (leitura), P-4a (leitura) | sim |
| Planejamento | DEV | `cycle-facts` | nenhuma AWS | sim |
| Avaliação do agendamento do ciclo | DEV | `cycle-schedule` | nenhuma AWS; só o `GITHUB_TOKEN` do run (`actions: read`, `contents: read`): lê runs, artifacts e conteúdo, não despacha e não escreve; só o modo de avaliação, por despacho manual e pelo gatilho `schedule` de dois horários por dia (#179, cortes 3c-1 e 3c-2; D58) | sim |
| Resumo diário do self-healing | DEV | `resumo-diario` | nenhuma AWS; só o `GITHUB_TOKEN` do run (`actions: read`, `contents: read`, `issues: write`): lê runs, o artifact da detecção e os comentários e escreve um único comentário no item pai; não despacha e não altera mais nada; só por despacho manual (#220, D49) | sim |
| Orquestração do ciclo | DEV | `cycle-dev` | nenhuma AWS; só o `GITHUB_TOKEN` do run (`actions: write`, `contents: read`) para despachar e ler os workflows da cadeia, que mantêm a role e os gates (#179, corte 1) | sim |
| Criação de PR | DEV | nenhum (credencial do GitHub, fora desta matriz) | nenhuma AWS | sim |
| Verificação independente (PR) | DEV | `ci` | nenhuma AWS | sim |
| Smoke do consumidor por digest | DEV | `consumer-smoke-dev` | P-1 (`ListBucket`), P-2 (`GetObject`, leitura do registro do release), P-4a (leitura), P-4c, X-1 | sim |
| Merge automático | DEV | nenhum | nenhuma AWS; ver §6 | sim |
| Build e publicação | DEV | `build-scan-publish-dev` | P-4a (inclui `PutImage`), P-4b | não |
| Assinatura | DEV | `sign-dev` | P-4a, P-4b, P-4c, X-1 | não |
| Registro de release | DEV | `release-register-dev` | P-1, P-2, P-3 | não |
| Aprovação DEV | DEV | `approve-policy-dev` (por política, #219; o `approve-dev`, aprovador humano, foi retirado na fatia 1b-2 da #219, em 2026-11-23) | P-1, P-2, P-3. A aprovação por política lê também o destino (`GetBucketPolicy`, em P-1) e as imagens, para o plano e para TRUST e SCAN (P-4a só leitura, P-4c) | não |
| Promoção DEV | DEV | `promote-dev` | P-1, P-2, P-3, P-4a, P-4c | não |
| Aprovação HOM | HOM | molde `approve-policy-hom` em `pipeline/hom`, **não instalado** | **PENDENTE (#41)**: role HOM não provisionada; o plano está em `planned_needs` (H-1, H-2, H-3, H-5 mais a leitura de DEV) | não |
| Promoção HOM | HOM | molde `promote-hom` em `pipeline/hom`, **não instalado** | **PENDENTE (#41)**: idem; plano com H-1 a H-6 e a leitura de DEV (o job de cópia lê DEV com a role DEV e escreve em HOM com a role HOM) | não |
| Leitura independente | DEV | `independent-read-dev` | P-1, P-2, P-4a (leitura) | sim |
| Leitura de preflight do S3 de registros (linha da #237) | DEV | consumida pela #237 | P-1 e P-2, só leitura, **mais `s3:GetLifecycleConfiguration` (API `GetBucketLifecycleConfiguration`), necessária e não concedida (G-6)**; sem ela o preflight dá `HOLD` | sim |
| RETRY e REMEDIATE | DEV | nenhum próprio; **carregada por `promote-dev`** (`carried_by`, V-11: as ações dela ficam dentro das de `promote_dev`); só o `--resume` roda no `promote-dev`; `reconcile --mode repair` é CLI sem workflow e roda os gates de destino (`GetBucketPolicy`) | P-1 (inclui `GetBucketPolicy`), P-2, P-3, P-4a | não |
| Testes de conformidade (KI-08, KI-10, KI-11) | DEV | `ki08-…`, `ki10-…`, `ki11-…` | TS, TE | não |
| `terraform plan` e `terraform apply` | DEV | nenhum | **fora da role** (ver §4, G-2) | plan sim, apply não |

A linha de leitura do S3 de registros (`s3_records_preflight_read`) tem um dono, a #234. A #237 a consome por esse nome. Ela exige só ações de leitura; o verificador reprova qualquer ação de escrita nela (V-9). A ação `s3:GetLifecycleConfiguration` (da API `GetBucketLifecycleConfiguration`), que a leitura de retenção da #237 chama, está no campo `not_granted` da linha (e não em `needs`, que só lista o que a inline concede): é necessária e não concedida, e o V-9 exige que uma lacuna a nomeie.

Os `needs` de `consumer_smoke` e `retry_remediate` foram conferidos contra o código e os workflows da develop (`consumer_smoke_dev.py` lê o registro do release só por `GetObject`; o `promote-dev` tem as entradas `plan`, `promote`, `reconcile --mode inspect` e o booleano `resume`, e nenhum passo `--mode repair`).

### 3.1 Bloco da role HOM (D57)

O bloco `role_hom` do JSON declara a role operacional da conta HOM: `count` 1, `environment` HOM, `external_to_iac` verdadeiro, `status` **`NAO_PROVISIONADA`**, trust com os mesmos requisitos T-R1 a T-R5 e seis classes de recurso genéricas (sem conta, ARN, role ou bucket). As classes são **requisitos derivados** de `docs/engineering/promocao-hom-ki-27.md` (tabela "Permissões operacionais HOM") e da D57, não leitura do recurso vivo.

| Classe | Recurso (genérico) | Ações | Escrita |
| --- | --- | --- | --- |
| H-1 | bucket de registros HOM, nível do bucket | `s3:GetBucketPolicy`, `s3:GetBucketVersioning`, `s3:GetLifecycleConfiguration`, `s3:ListBucket`, `s3:ListBucketVersions` | não |
| H-2 | o mesmo bucket, prefixos `v2/HOM/` de releases, approvals, evidence e receipts | `s3:GetObject`, `s3:GetObjectVersion` | não |
| H-3 | os mesmos quatro prefixos | `s3:PutObject` (create-once) | sim |
| H-4 | chaves individuais de estado e a trava do destino | `s3:GetObject`, `s3:PutObject` | sim |
| H-5 | repositórios image-base aprovados em HOM | `ecr:BatchGetImage`, `ecr:DescribeImages`, `ecr:DescribeRepositories`, `ecr:GetLifecyclePolicy` | não |
| H-6 | os mesmos repositórios (cópia) | `ecr:BatchCheckLayerAvailability`, `ecr:CompleteLayerUpload`, `ecr:GetDownloadUrlForLayer`, `ecr:InitiateLayerUpload`, `ecr:PutImage`, `ecr:UploadLayerPart` | sim |

**Como o verificador aceita uma função sem workflow instalado (forma proposta).** As funções `approve_hom` e `promote_hom` mantêm `needs` e `workflows` vazios (a V-8 continua valendo enquanto a role é `NAO_PROVISIONADA`) e declaram o plano em duas seções reservadas: `planned_needs` (classes das duas roles; os jobs de HOM leem DEV com a role DEV, só leitura) e `planned_workflows` (arquivo, gatilhos, `id_token`, `assumes_role`, `installed: false` e o caminho do molde). A V-12 confere o plano como confere `needs` (V-2, V-3, V-4), recusa que um workflow planejado já esteja instalado em `.github/workflows/` enquanto a role não foi lida de volta (é a condição 4 da coordenação, 7091529978) e recusa plano em função de DEV. O teste de contrato lê os moldes de `pipeline/hom` e confere a forma declarada (só `workflow_dispatch`, token e role, sem `environment`).

**Instalação (entrega da coordenação, depois do bootstrap).** Quando a role HOM existir e a leitura de volta da trust e da única inline estiver registrada: (1) mudar `role_hom.status` para `READ_BACK`; (2) mover `planned_needs` para `needs` e `planned_workflows` para `workflows` nas duas funções e acrescentar as duas linhas em `workflows`; (3) copiar os moldes para `.github/workflows/` no mesmo PR. Com `READ_BACK` a V-8 deixa de valer para HOM, V-3 a V-6 passam a valer para os dois workflows e a V-12 recusa qualquer plano que sobrar. **`READ_BACK` só vale com uma referência verificável ao registro da leitura de volta** no próprio bloco: `read_back.issue_comment` (id do comentário, inteiro de pelo menos sete dígitos), `read_back.policy_sha256` e `read_back.trust_sha256` (SHA-256 em minúsculas de 64 caracteres, da inline e da trust canônicas, CL-10 §4.10). Sem ela o estado fica como declarado e não provado: a V-12 reprova e a V-8 continua valendo (as funções HOM seguem sem `needs` nem workflow). Isso não prova que o comentário existe (a leitura é offline); obriga a haver algo a conferir, e o revisor confere. Essa mudança de estado precisa de revisão dupla, porque o verificador da base (V-10) só protege as regras, e a coordenação decide a ordem de integração.

**Isolamento por ambiente (V-12).** Uma classe pertence ao ambiente da role que a declara; uma função de DEV nunca exige classe de HOM; uma função de HOM só lê DEV (nenhuma escrita em classe de DEV). Cada role tem uma só inline e não administra IAM (D57); o IAM, e não o código, impede que um job com a role DEV toque HOM e o contrário (controle C-6). O que o verificador não vê: a trust real de HOM.

## 4. Atual × necessário e lacunas reais (item 3)

Para DEV, toda ação listada em `needs` está concedida por uma classe da inline documentada (V-3 do verificador). **Há uma lacuna de permissão faltante em DEV, G-6**, que o V-3 não apanha porque a ação fica fora de `needs` (campo `not_granted`). O que existe:

| ID | Ambiente | Lacuna | Natureza |
| --- | --- | --- | --- |
| G-1 | HOM | A role HOM própria (D57) ainda não existe. As classes H-1 a H-6 são requisitos derivados de `promocao-hom-ki-27`, não observados. A RG-4 e o §1.3 da CL-10 continuam proibindo ARN de HOM na inline DEV | falta real; bootstrap do Owner sob a #41, com leitura de volta (§3.1) |
| G-2 | DEV | `terraform plan` e `apply` não são executáveis pela role: não há acesso ao estado (PR-1) nem a IAM, e `CreateRepository` não existe na produção | não é defeito: é privilégio mínimo. Permanecem do owner |
| G-3 | DEV | A CL-10 §4.7 atribui o X-1 só à assinatura. O smoke do consumidor também obtém o token | defeito de documentação; a role já concede |
| G-4 | DEV | Qualquer job que assuma a role recebe P-3 e P-4 (escrita) mesmo sendo uma função de leitura | risco, não lacuna: ver §6 |
| G-5 | DEV | A inline viva não foi lida | texto: read-back do Owner (CL-10 §4.10); efeito: observação de workflow hospedado só de leitura (§11) |
| G-6 | DEV | A leitura de retenção do preflight do S3 de registros (#237) chama a API `GetBucketLifecycleConfiguration`, cuja ação IAM é **`s3:GetLifecycleConfiguration`** e que a role não concede (a #237 declara isso para esta matriz). Efeito: `HOLD`, nunca `PASS` | falta real segundo a documentação da inline; **autorizada a resolver pela D59 §2**: primeiro a prova por workflow hospedado só de leitura; se negada, a alteração mínima no bucket de registros, aplicada pelo Owner (§5) |
| G-7 | HOM | O mesmo preflight de retenção em HOM precisa de `s3:GetLifecycleConfiguration` no bucket de registros de HOM | já está em H-1 (requisito da role a provisionar); segue G-1 |
| G-8 | HOM | `promocao-hom-ki-27` lista `s3:GetBucketObjectLockConfiguration` e `s3:GetEncryptionConfiguration` entre as ações do bucket HOM; a D59 §4 decide sem Object Lock (RD-07(a)) e sem KMS (RD-08(a)) | H-1 omite as duas leituras; o Codex (#42) confirma antes do bootstrap se a conferência de ausência ainda as exige |

**Sobre o nome da ação de G-6.** A tabela de operações da Service Authorization Reference do S3 mapeia a operação `GetBucketLifecycleConfiguration` para a ação `s3:GetLifecycleConfiguration`; `s3:GetBucketLifecycleConfiguration` não é ação IAM, e um statement com esse nome não concede nada. Até 2026-11-23 a matriz, os testes dela e o texto deste documento usavam o nome da API como se fosse a ação. A matriz foi corrigida; a tabela `READ_ACTIONS` de `pipeline/scripts/s3_records_preflight.py` e a tabela do guia da #237 ainda usam o nome da API como rótulo (arquivos da #237, fora da reserva desta tarefa), e a comparação delas com a matriz deve passar pelo mapa operação → ação.

## 5. Proposta mínima de ajuste na role existente (item 4)

Apenas proposta. Nada foi alterado.

1. **DEV (G-6): um ajuste mínimo, condicionado à prova (D59 §2).** Primeiro comprovar, por workflow hospedado só de leitura, se a role nega `s3:GetLifecycleConfiguration` no bucket de registros (a prova A da #237 acrescenta essa leitura; a coordenação dispara). Se **negar**, a alteração é uma ação única de leitura, restrita ao bucket de registros de DEV, na role existente: uma declaração nova no mesmo documento da inline única (a CL-10 §4.7 exige uma só inline, então o Owner a acrescenta como statement dessa inline, sem policy gerenciada, sem role e sem recurso IAM novo, D53). O JSON exato e as instruções de aplicação seguem ao Owner **fora do GitHub** (o repositório não versiona documento de permissão da role, CL-10 §4.7). Se **permitir**, a lacuna G-6 se fecha só na matriz (a ação passa de `not_granted` para a classe P-1) e nada muda no IAM. Nenhuma outra ação é proposta para DEV.
2. **HOM (G-1):** a D57 define o desenho: uma role própria na conta HOM, fora da IaC, com o bootstrap do Owner. O bloco `role_hom` (§3.1) registra os requisitos; a conferência dos recursos é da #41 e a cópia, da #42. Esta tarefa não instala workflow HOM nem concede nada.
3. **Texto, não IAM:** emendas à CL-10, em §9 deste documento.

## 6. Trust OIDC e workflows não autorizados (item 5)

**O que a trust exige hoje** (CL-10 §4.6, T-R1 a T-R6): só `sts:AssumeRoleWithWebIdentity`; um provedor federado; audience exata; `sub` com os IDs imutáveis do owner e do repositório e um único `*`, depois de `refs/heads/`; nenhuma condição de nome de sessão, `job_workflow_ref`, environment ou outra claim.

**O que o verificador lê dos workflows da base** (V-5 e V-6, sobre os 15 arquivos presentes; eram 15 até o `approve-policy-dev.yml` da #219, 16 com ele, e voltaram a 15 com a retirada do `approve-dev.yml` na fatia 1b-2 da #219):

- Os 13 workflows que assumem a role têm só o gatilho `workflow_dispatch`. Nenhum declara `environment`, o que manteria o subject do token como a trust espera.
- O único workflow com gatilho de `pull_request` ou `push` é o `ci`, e ele não tem `id-token` nem assume a role. Nenhum usa `pull_request_target`.
- Por isso, um PR comum não obtém credencial AWS: o código do merge automático (testes da CI) roda sem credencial privilegiada. Isso vale para o que a leitura por linha enxerga nos workflows; a razão de fundo é que o `sub` de um PR (`pull_request`) não casa `refs/heads/*`, o que depende da trust viva (G-5), não lida pelo verificador. O verificador reprova o contrário (V-6) e reprova a ampliação das regras pela própria mudança (V-10).

**O que isso não prova (o limite que importa).** A trust aceita o subject de **qualquer branch** (`refs/heads/*`) do repositório. Dois vetores, ambos com a role e **todas** as classes: (a) quem pode criar uma branch e disparar por `workflow_dispatch` um workflow existente a partir dela executa o código **dessa branch**; (b) um `push` em uma branch que traga um workflow **novo ou alterado** (`on: push`, `id-token: write`) assume a role sem passar pela base nem pelo merge, porque a trust não distingue workflow nem gatilho. O verificador lê o texto dos workflows no tree examinado e só reprova o que a mudança declara; não impede que uma branch crie ou altere um workflow e o execute. A trust também não prova proteção de branch, revisão nem janela operacional (CL-10 §4.6, limite 3).

## 7. Risco explícito R-ISOL e controles compensatórios (item 6)

**R-ISOL: isolamento só por verificação de código não vale quando a mesma role permite a operação.** Um verificador, uma revisão ou uma matriz provam o que cada função declara precisar. Não impedem que um job use as ações que a role concede além disso. O verificador mede esse tamanho: por função, quantas ações a role concede além das necessárias (linhas `INFO R-ISOL`). Exemplo da base: a função de detecção, que é só leitura, convive com uma role que concede `ecr:PutImage`, `s3:PutObject` e envio de camadas.

Controles compensatórios. C-2, C-3 e C-5 e a condição de trust de C-1 são propostas e nenhuma é aplicada aqui; C-4 existe só como verificação parcial, descrita na tabela, e não é barreira.

| ID | Controle | Estado na base | Quem decide ou aplica |
| --- | --- | --- | --- |
| C-1 | Condição de trust que fixa `job_workflow_ref` com o ref da branch padrão (ou environment). Com isso um workflow de branch alterada deixa de assumir a role. Com **uma role só** a condição NÃO separa funções entre workflows autorizados: todos os workflows da base continuam com todas as classes (R-ISOL permanece entre eles) | proposto | Owner: Settings (template do `sub`) ou claim adicional; é a P-14 da CL-10. Environment muda o subject e exige trust nova |
| C-2 | Proteção da branch padrão e das branches que assumem a role: sem push direto, CI obrigatória | proposto | Owner, nas Settings |
| C-3 | CODEOWNERS sobre `.github/workflows/`, `pipeline/scripts/`, `pipeline/identity/` e `policies/`. Não existe no repositório. O `pipeline/identity/` entra porque a matriz saiu de `policies/` em 2026-11-22 (P3-4 da segunda revisão do #249, 7132147473): sem ele, o dono das regras do verificador ficaria fora da cobertura | ausente | **pendência de governança, pedido ao Owner**: criar o CODEOWNERS e ligar a revisão de codeowners na proteção da branch é mudança de governança e de Settings; esta tarefa não o faz |
| C-4 | Escopo por job: `id-token: write` só no job que assume a role; workflows privilegiados só por `workflow_dispatch`; nenhum workflow privilegiado em gatilho de PR | **parcial: consistência da árvore examinada; não é barreira.** Desde 2026-11-24 a CI julga a **matriz, as regras e os workflows** do PR com o verificador e as regras do commit base (`--base-ref`, V-10), em um passo logo depois do `setup-python`. **O passo não julga o código do verificador do PR:** uma mudança **só** em `identity_policy_check.py` passa com 0 violações e nada além da revisão e da suíte do próprio PR a lê; na cadeia de dois PRs, o primeiro afrouxa o código e o seguinte, julgado pelo código afrouxado na base nova, passa um enfraquecimento (provado pela segunda revisão do PR #277). **Nem protege contra a própria remoção:** em `pull_request` o GitHub roda o `ci.yml` do próprio PR, e apagar o passo, ou pôr `if:` ou `continue-on-error` nele, escapa. O verificador lê por linha | manter como detecção; o fechamento é o gate protegido da D60 §5 (C-7, §13), **entrega própria, não implementada neste PR**; não conta como fechamento do risco |
| C-7 | Gate independente do PR (menor desenho que fecha o limite do C-4; **não implementado**): ver §13 | proposto | Owner: checks obrigatórios da `develop` e CODEOWNERS; depois entrega própria com revisão dupla |
| C-6 | Isolamento por ambiente por IAM (D57): uma role por conta; a role DEV não tem ARN de HOM (RG-4) e a role HOM não tem ARN de DEV; um job de HOM lê DEV só com a role DEV e escreve em HOM só com a role HOM | decidido (D57); a parte HOM depende do bootstrap e da leitura de volta da trust e da inline HOM | Owner: bootstrap da role HOM sob a #41; nada a aplicar em DEV |
| C-5 | Ruleset de criação de ref: quem pode criar branch com permissão de assumir a role | proposto | Owner, nas Settings |

Ordem recomendada pelo custo e pelo ganho: C-2 e C-5 reduzem quem alcança a role; C-3 faz o workflow alterado passar por revisão obrigatória; C-1 muda a garantia de "por convenção" para "por IAM" para workflows de branch não padrão, mas não isola funções entre workflows autorizados. C-1 e C-3 atacam os vetores descritos em §6; nenhum controle aqui elimina o R-ISOL com uma role só.

## 8. O que o verificador prova e o que não prova

| Regra | Prova | Não prova |
| --- | --- | --- |
| V-1 | a matriz das roles não tem curinga, serviço proibido nem ação destrutiva em classe que **não conste de `rules.destructive_exempt_classes`** (hoje `TE-1w`, `TE-3`, `TS-2`), listada ou não como de produção; o conjunto isento vem **da base** (uma base sem a chave o tem derivado das suas classes de teste) e só `conformance_tests` pode usar essas classes (V-4); há uma role por conta | o texto real da inline (G-5) |
| V-2 | função de leitura não exige ação de escrita | que o código da função só use o que declara |
| V-3 | tudo que cada função exige está concedido por uma classe | uso real em execução |
| V-4 | nenhuma função agrega a escrita de outra (lista de donos por ação) e toda escrita nova tem dono declarado | que a role não conceda a escrita a outros jobs (R-ISOL) |
| V-5 | cada workflow mapeia para uma só função; os workflows em disco são os da matriz; `id-token`, assunção da role e gatilhos coincidem; nenhum declara environment | YAML com âncora ou `include`; o que um workflow reutilizável faz dentro de um workflow declarado com a role (`uses: ./.github/workflows/...` em workflow declarado sem a role é reprovado). `permissions` fora do bloco entendido (`write-all`, mapa em fluxo, na mesma linha ou na seguinte) conta como privilegiado; `id-token` com qualquer valor diferente de `read` e `none` (`write` com aspas, tag `!!str`, âncora, alias ou expressão), espaço antes dos dois pontos, maiúsculas ou o valor na linha seguinte conta como token; `AWS_ROLE_ARN`, `AWS_WEB_IDENTITY_TOKEN_FILE`, `configure-aws-credentials` e `assume-role-with-web-identity` (qualquer caixa) contam como assunção; são lidos os arquivos `.yml` e `.yaml` de `.github/workflows` em qualquer caixa (a leitura é por linha, não é um parser de YAML); os gatilhos aceitam recuo qualquer (o do primeiro filho) e lista sem recuo; `uses:` de workflow reutilizável é visto também em mapa em fluxo |
| V-6 | nenhum gatilho não confiável tem `id-token` ou assume a role; privilegiado só por `workflow_dispatch`; nenhum `pull_request_target` | código de uma branch disparado por `workflow_dispatch` nem workflow novo em `push` de branch (§6) |
| V-7 | a trust declarada atende T-R1 a T-R5 e o R-ISOL tem controles existentes | a trust real (G-5) |
| V-8 | enquanto a role HOM é `NAO_PROVISIONADA`, as funções HOM sem `needs` nem workflow e marcadas pendentes; nenhuma classe de HOM na role DEV | desenho de HOM |
| V-9 | a linha de leitura do S3 existe, é só leitura e é consumida pela #237; cada ação de `not_granted` não é de escrita, não é concedida pela classe e é nomeada por uma lacuna, e cada `missing_actions` de lacuna consta na linha | que a ação realmente falte na role viva (G-5) |
| V-10 | a mudança não enfraquece as regras da base. Na CI o verificador que roda é o **do commit base**, aplicado à árvore do PR com `--base-ref`; as regras aplicadas são **as da base mais o que a mudança acrescenta às listas restritivas** (`effective_rules`): o dono de uma escrita (`exclusive_writes`) vem **só da base**, então uma chave de escrita declarada apenas pelo PR é recusada pela V-4 até que a chave entre numa mudança que não a use (o resultado nunca é mais frouxo que o verificador da base). **Limites do V-10, ditos sem rodeio:** (1) ele julga as regras **na matriz**; o **código** do verificador não é julgado por nada além da revisão e da suíte do próprio PR, então uma cadeia de dois PRs pode afrouxar o código e depois passar um enfraquecimento; (2) o primeiro passo do caminho em dois PRs para uma chave de escrita nova (a chave e os donos, sem uso) é **inerte para o verificador** e só a revisão o vê, sem aviso; (3) alargar o dono de uma chave **existente** não tem caminho sem editar o verificador (V-10 o recusa na matriz). O fechamento é o gate da D60 §5 (§13), que roda os testes de identidade da base contra o verificador do PR | que a base seja a certa; a primeira mudança que altera o próprio verificador é julgada pelo verificador antigo, então precisa passar nas regras antigas |
| V-11 | toda função que exige a role tem workflow que a assume ou um carregador declarado (`carried_by`) cujas ações cobrem as dela, ou um consumidor declarado; função sem `needs` não tem carregador; um workflow que usa ação local (`./`) sem declarar a role é reprovado, e um arquivo de `.github/actions` que assume a role também | o que uma ação local faz dentro de um workflow que declara a role |
| V-12 | o bloco `role_hom` (uma role, externa à IaC, ambiente HOM, estado válido); classe de HOM só na role HOM; função de DEV sem classe de HOM; função de HOM só lê DEV; o plano HOM é conferido como `needs`; com a role `NAO_PROVISIONADA` nenhum workflow planejado está instalado; com `READ_BACK` e referência verificável ao registro da leitura de volta nenhum plano sobra, e `READ_BACK` sem referência é reprovado e não conta como provado | a trust e a inline reais de HOM |
| E-1 a E-5 | (com `--observations`) a matriz concede e a role negou (E-1); a lacuna declarada ausente aparece permitida (E-2); a role permite o que a matriz não concede (E-3); `ERROR` e observações contraditórias são inconclusivos e nunca aprovação (E-4); ação do escopo declarado não observada (E-5). Arquivo vazio, truncado, sem `scope` ou com chave de escopo desconhecida sai com 2 | escritas (não se sondam) e o que estiver fora do escopo declarado |

As regras vêm do **ref da base** (`--base-ref`), nunca da mudança que as altera. Sem `--base-ref` o verificador usa as regras da própria matriz e só serve para desenvolvimento; um teste mostra por que a base é necessária.

**Passo da CI (D59).** O `ci.yml` tem o passo "Judge the identity matrix with the verifier of the base commit", **logo depois do `setup-python`**, antes de qualquer passo que execute Python, `pip` ou script com o checkout como diretório de trabalho (o "Show the interpreter" rodava `python -m pip` ali: com `-m` o diretório atual entra em `sys.path`, e um `pip.py` na raiz do PR rodava antes do gate e podia pôr um `python` falso no `GITHUB_PATH`; achado P1-1 da segunda revisão do PR #277). Antes do gate só rodam ações fixadas por SHA (checkout e `setup-python`); o gate chama o interpretador pelo **caminho absoluto que o `setup-python` informa** (`steps.setup-python.outputs.python-path`, recusado se não for absoluto e executável), com `-I -B` e diretório atual em `$RUNNER_TEMP`, e usa `git -C` para o workspace; o "Show the interpreter" passa a `-I`. Ele lê o commit base (`github.event.pull_request.base.sha` no PR e `github.event.before` no push, falhando fechado se faltar, for zero ou não resolver), busca o objeto por SHA, extrai **só o verificador desse commit** para fora do workspace e o roda com `python -I -B --repo-root "$GITHUB_WORKSPACE" --base-ref <base>`. O teste `build_tests/test_identity_ci_trusted_step.py` **executa o script do próprio passo** (lido do `ci.yml`, sem cópia) num repositório descartável e mostra, num PR que enfraquece verificador e regras no mesmo commit, o verificador do PR aceitando e o do commit base recusando. O teste da própria árvore (`build_tests/test_identity_policy_check.py`) continua rodando, como verificação de desenvolvimento. Limites. (a) O verificador do commit base conhece o esquema da base; uma mudança de esquema (como o bloco `role_hom` deste PR) tem de continuar legível por ele, e a primeira mudança que não for é feita em duas etapas. (b) **O passo não impede a própria remoção** (§13) e **não julga o código do verificador do PR**: ele julga a matriz, as regras e os workflows, não o `ci.yml` nem `identity_policy_check.py`. (c) Em `pull_request` a base é `pull_request.base.sha` do instante do evento; a árvore julgada inclui a `develop` daquele merge, então uma base atrasada só deixa o julgamento mais conservador.

## 9. Proposta de emenda à CL-10 (sem editar a CL-10)

- **§1.3, "O que nunca toca":** acrescentar que a role única é auditada pela matriz de identidades da autonomia, e que a conta HOM só passa a ser coberta por decisão do Owner depois de #41, sem relaxar a RG-4 para DEV.
- **§4.6, limites da trust:** acrescentar o limite 8: "A trust aceita o subject de qualquer branch. Um job disparado por `workflow_dispatch` em uma branch que alterou um workflow existente executa o código dessa branch com todas as classes. Verificação de código não substitui a condição de trust (P-14); os controles C-1 a C-5 da matriz de identidades compensam e não equivalem."
- **§4.7, exceção X-1:** em "Cenários (consumidores)", acrescentar o smoke do consumidor por digest, que obtém o token para puxar o digest. Não muda nenhuma ação.
- **§4.7, classe de produção:** registrar que `promote-dev` e `repair` usam `ecr:PutImage` de P-4a, para o campo de consumidores da linha refletir o código.

## 10. Limites e o que ficou de fora

- Sem AWS: nenhuma leitura da inline, da trust ou do provedor OIDC. A matriz é a documentação, não o recurso. O read-back do owner (CL-10 §4.10) fecha G-5.
- A coluna de ações por função vem da CL-10 e do código da base; não foi observada em execução. Uma função que use uma ação não declarada é reprovada por V-3 só se a matriz for corrigida a partir do código.
- O consumo da CL-10 sobre `promote-dev` e `PutImage` é inferido da família de adapters da CL-13; o `promote-dev` grava no S3 e o adaptador também grava a tag `stable` com `PutImage` (a matriz registra as duas). Os dois pontos precisam de confirmação dos revisores.
- C-3 (CODEOWNERS) e qualquer mudança em Settings, trust e workflows ficam fora da allowlist e da autorização desta tarefa.
- Limitações declaradas do verificador (P3 das revisões C e D, não corrigidas): (a) `detection` une `cycle-observe-dev`, `health-collect-dev` e `inspect-dev` e não declara `s3:GetBucketPolicy`, que o guard de `health-collect` permite; não há granularidade por workflow; (b) a isenção de V-4 para `conformance_tests` existe e agora tem teste, mas continua sendo uma lista fixa no código; (c) a viabilidade de C-1 (a IAM aceitar `job_workflow_ref` como condição de trust deste provedor) **não foi verificada**; (d) a lease do #36 exigirá um espaço de escrita ainda fora da matriz; (e) não foi verificado se o GitHub executa `.YML` em maiúsculas nem aceita tag YAML em `permissions`: o verificador falha fechado nos dois casos; (f) `uses:` de reutilizável dentro de mapa em fluxo multilinha e a assunção por `aws sts assume-role` sem `id-token` não são vistos (esta exige `id-token`, que é detectado); (g) `permissions` em mapa de fluxo conta como privilegiado mesmo com só `read` (falha fechada, sem ocorrência na base).
- Lista de escrita, não de leitura (pendência, 2026-11-25). O verificador reconhece escrita por **prefixos** (`write_action_prefixes`): uma ação de escrita cujo nome não começa por um deles passa por leitura, e esse foi o furo dos nomes `BatchImportUpstreamImage`, `BypassGovernanceRetention` e `ObjectOwnerOverrideToBucketOwner` (agora cobertos por `BatchImport`, `Bypass` e `ObjectOwnerOverride`, mais `Start`, `Restore`, `Replicate` e `Import`). A forma que falha fechada é uma **lista de leitura** (`Get`, `List`, `Describe`, `BatchGet`, `BatchCheck`, `Head`): tudo o que não estivesse nela seria escrita e exigiria dono. Não coube neste corte: a lista de leitura **alarga** o que se aceita como leitura e, como `exclusive_writes`, teria de ser só da base (chave nova, transição em dois PRs). Fica como pendência, com o furo dos prefixos coberto por teste.

## 11. Permissão efetiva: de onde vem e como a coordenação a obtém sem credencial pessoal

A política da role é **externa à IaC** e **não é versionada** (CL-10 §4.7): o repositório não tem o JSON de bootstrap e, por isso, não há arquivo com que comparar a matriz. Existem três níveis de evidência, e a matriz só afirma o que o nível alcança.

| Nível | Fonte | Prova | Limite |
| --- | --- | --- | --- |
| 1. Texto | read-back do Owner com a identidade dele (`GetRole`, `ListRolePolicies`, `GetRolePolicy`, `ListAttachedRolePolicies`; CL-10 §4.10): a role não lê a si mesma (sem IAM) | o texto da trust e da inline; o último foi o do #20, de 2026-11-09 (os `Sid` e as classes da CL-10 §4.7 vêm dele) | não é permissão efetiva: não lê SCP, RCP, política de recurso, session policy nem boundary além do campo da role |
| 2. Efeito, leituras | workflow hospedado **só de leitura** que, com a role, chama cada ação de leitura da matriz e grava `ALLOWED`, `DENIED` ou `ERROR` por ação e classe (a D54 autoriza "consulta das permissões efetivas da própria identidade"; a prova A da #237 é o primeiro caso, para G-6). A coordenação baixa o artifact e roda `identity_policy_check.py --observations <arquivo>` | o que a role de fato permite ou nega, incluindo o que o texto não mostra | só ações de leitura; um `ERROR` é inconclusivo |
| 3. Efeito, escritas | a execução real do workflow dono da escrita (build, promoção, aprovação), já provada nos runs de DEV da #219 e da #124; nenhuma sonda de escrita | a escrita concedida existe | não prova que a escrita seja **negada** a quem não é dono: isso é R-ISOL |

Formato do arquivo de observações: `{"schema": "identity-effective-observations/v1", "role_environment": "DEV", "scope": "full", "observations": [{"action": "s3:ListBucket", "class": "P-1", "result": "ALLOWED"}]}`. O `scope` é obrigatório: `"full"` (toda ação de leitura que a role concede e toda ação que uma lacuna declara ausente) ou a lista das chaves `ação@classe` que a sonda diz cobrir (a prova A da #237, por exemplo, cobre só `s3:GetLifecycleConfiguration@P-1`). A comparação (`reconcile_effective`): E-1 se a matriz concede e a role negou; E-2 se uma lacuna declarada ausente aparece permitida (a matriz está velha); E-3 se a role permite o que a matriz não concede (concessão não declarada); E-4 se o resultado é `ERROR` ou se há observações contraditórias da mesma ação; E-5 se uma ação do escopo declarado não foi observada. **Saída 0 significa que o escopo declarado foi observado e concorda com a matriz**; arquivo vazio, truncado ou sem escopo sai com 2, e sonda parcial sai com 1. Uma ação fora do escopo que a sonda não chamou aparece só como contagem informativa. O arquivo não carrega conta, ARN nem nome de bucket, só ação e classe. Nenhuma sessão de agente usa credencial AWS: a role é assumida pelo workflow por OIDC, e o Owner continua sendo quem lê o texto e quem altera a role.

**Reconciliação em 2026-11-24.** Nível 1: a matriz coincide com a CL-10 §4.7 e §4.8 (sem leitura nova). Nível 2: ainda não há arquivo de observações; o primeiro será o da prova A, que decide G-6. Nível 3: os workflows de escrita de DEV (`build-scan-publish`, `sign`, `release-register`, `approve-policy`, `promote`) já rodaram com a role. Nada na matriz foi promovido de "derivado" para "observado" por este trabalho.

## 12. Critérios do corpo original da #234 que ficam superados

O corpo original pedia identidades separadas, com uma role de leitura. A D53 (uma role), a D57 (uma role por conta) e a D59 §2 ("não criar novas roles para separar leitura e escrita dentro de uma mesma conta") o superaram. Por critério:

| Critério ou escopo original | Situação | Decisão |
| --- | --- | --- |
| Matriz de identidades por função, com ações e classe de recurso, sem conta, ARN, role ou bucket literal | **vigente**; por conta (§3 e §3.1) | D57 |
| "Role de leitura separada para DEV e HOM" | **superado** | D53, D57, D59 §2 |
| Cada workflow mapeado a **uma** identidade e nenhum job de leitura usa a identidade com escrita | **superado** como escrito; vale "cada workflow a uma função e, por conta, uma role" (V-5, V-11); a leitura é imposta por código (V-2) e compensada pelo R-ISOL e pelos controles | D53, D57, D59 §2 |
| Prova offline de que a política da identidade de leitura não contém escrita | **superado** (não há identidade de leitura); no lugar, V-2, o relatório `excess` e a observação do §11 | D59 §2 |
| O PR que altera uma política não pode enfraquecer a própria validação, com teste | **vigente; PARCIAL.** Entregue: o passo da CI julga a **matriz, as regras e os workflows** do PR com o verificador e as regras do commit base (§8). **Não entregue:** o passo não julga o **código** do verificador do PR (cadeia de dois PRs) e não impede que o próprio PR o remova do `ci.yml` (§13); o fechamento é o gate protegido da D60 §5 (C-7), entrega própria | D51 §6, D59 §2 |
| Trust por workflow e por ref, efeito dos Environments no subject | **vigente como documentação** (C-1, V-5 recusa `environment`); a mudança de trust é do Owner | D53 |
| Revisão dupla e independente | **vigente** | AGENTS.md §9 |

## 13. Limite do passo da CI e o menor desenho que o fecha (pedido ao Owner; não implementado)

**Os limites.** Dois, e o segundo foi achado na segunda revisão do PR #277.

1. **O passo é removível pelo próprio PR.** Em um evento `pull_request` o GitHub executa o `ci.yml` **da árvore do próprio PR** (o commit de merge). Um PR que apaga o passo do gate, ou lhe põe `if:` ou `continue-on-error`, o desliga; a suíte, no mesmo PR, pode apagar ou editar os testes de identidade e de inventário, e o check obrigatório (o job da CI) continua com o mesmo nome. A proteção de hoje da `develop` é só esse check obrigatório, sem revisão obrigatória de PR, sem rulesets e sem CODEOWNERS (lida por GET nas revisões do PR #277).
2. **O passo não julga o código do verificador do PR.** Ele roda o verificador **da base** sobre a **matriz, as regras e os workflows** do PR; nada lê o `identity_policy_check.py` do PR. Provado com o script real do passo: (A) um PR que só afrouxa `identity_policy_check.py`, sem tocar matriz, workflows nem testes, passa com 0 violações (a suíte do próprio PR fica vermelha, mas está na mesma árvore e o mesmo PR pode editá-la); (B) o PR seguinte, na base nova, com uma regra removida e um workflow privilegiado em `pull_request`, também passa com 0, e o mesmo PR contra a base sem a mudança sai 1. Consequências, ditas sem rodeio: uma mudança **só no código do verificador** não é julgada por nada além da revisão e da suíte do próprio PR; o primeiro passo do caminho em dois PRs para uma chave de escrita nova (a chave e os donos, sem uso; a V-4 só recusa o uso) é **inerte para o verificador** e só a revisão o vê, sem aviso; alargar o dono de uma chave **existente** não tem caminho sem editar o verificador, que é o ponto cego do item anterior.

Logo, o passo é uma **detecção** sobre a matriz e os workflows, com o `ci.yml` e o verificador protegidos por fora (C-2 e C-3 ligados). O critério 4 da #234 fica **parcial** (§12). **O fechamento é o gate protegido da D60 §5** (#36, 7151423243), **entrega própria e separada, não implementada neste PR**: código executado só da base protegida, nenhuma execução de código candidato, check associado ao SHA certo, proteção contra check homônimo emitido por workflow candidato (o check obrigatório de hoje não fixa o `app_id`), proteção dos workflows, verificadores e políticas de confiança. Para o limite 2 o gate precisa de um requisito a mais, que está aqui para não se perder: **rodar os testes de identidade da base contra o verificador do PR**, com uma lista explícita de ids que a mudança pode alterar; só então uma mudança de código que afrouxa uma regra fica vermelha fora da suíte do próprio PR.

**Menor desenho que fecha (C-7).** Nada disto foi criado nem alterado neste PR:

1. um workflow `identity-gate` em **`pull_request_target`**, cuja definição vem da **base** (o PR não o apaga nem o edita), com `contents: read`, sem `id-token` e sem token de nuvem;
2. o commit do PR entra **só como dados**: `git fetch` do SHA do PR e `git checkout` ou `git worktree` num diretório de dados (alternativa a medir: `git ls-tree` e `git cat-file blob`, sem materializar a árvore), **não `git archive`** (um `export-ignore` esconderia um workflow), **recusando symlink e submódulo** na árvore trazida, sem executar nada dela;
3. roda **só o verificador da base**, por caminho absoluto e com `-I -B`, sobre essa árvore, com `--base-ref` da base, e **roda os testes de identidade da base contra o verificador do PR** (a lacuna do limite 2);
4. a **exceção nominal ao V-6** na matriz: esse workflow tem gatilho `pull_request_target` sem credencial de nuvem (hoje o V-6 reprova `pull_request_target` em qualquer arquivo);
5. o job do gate entra nos **checks obrigatórios da `develop`** (Settings, decisão do Owner), ou num ruleset de workflow obrigatório, se o plano do repositório o oferecer (não verificado), **associado ao `app_id` do GitHub Actions** e com nome que um workflow candidato não possa emitir (check homônimo); medir também se o check de `pull_request_target` anexa ao PR e pode ser obrigatório;
6. **CODEOWNERS** do gate, do verificador e de `pipeline/identity/` (C-3), com a revisão de codeowners exigida.

Sem os itens 5 e 6 o gate seria só mais um workflow que um PR pode contornar; `pull_request_target` sozinho não resolve o problema (D60 §5). O item 4 muda uma regra do verificador e o item 2 é código que lê uma árvore não confiável: a entrega exige revisão dupla. A decisão é do Owner; a implementação é uma entrega própria depois dela.

