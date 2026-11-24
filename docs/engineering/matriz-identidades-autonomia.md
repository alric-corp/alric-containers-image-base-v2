# Matriz de identidades da Factory autônoma: auditoria da role única (#234)

| Campo | Valor |
| --- | --- |
| Item | #234 (auditoria e adequação da role existente, por D53 do Owner) |
| Autora | Kiro Worker W3 |
| Estado | PROPOSTA para revisão dupla independente; não é aceite, não altera IAM, trust, Terraform, GitHub App nem Environments |
| Forma legível por máquina | `pipeline/identity/matriz-identidades-autonomia.json` (até 2026-11-22 ficava em `policies/identity/`; ver a nota abaixo) |
| Verificador | `pipeline/scripts/identity_policy_check.py` (offline) e `build_tests/test_identity_policy_check.py` |
| Evidência | Derivada da CL-10 §4.6 a §4.10, do código e dos workflows da base `ffafa781`. Não houve leitura do IAM vivo nem de AWS: a inline gravada é conferida só pelo read-back do owner (CL-10 §4.10) |

**Nota de 2026-11-22 (corretivo, #234).** A matriz saiu de `policies/identity/` para `pipeline/identity/`, sem mudar um byte. A pasta `policies/` é o conjunto fechado dos quatro arquivos do CL-08: o `promote-dev.yml` e o `inspect-dev.yml` tiram o SHA-256 de todo arquivo dela e exigem que o `provenance.policies` do relatório seja exatamente essa lista, e a CLI só lista os quatro. Com a matriz ali, toda promoção e toda inspeção real paravam no GO/NO_GO 1, sem escrever (relato no #124). O teste `tests/contracts/test_policies_directory_closed.py` passa a prender o conjunto. Com `--base-ref` num commit anterior à mudança, o verificador sai com 2: ele lê a matriz da base só no caminho atual.

Este documento não cita conta, ARN, nome de role ou de bucket. As classes de recurso usam nomes genéricos. Os `Sid` e os IDs de classe (P-1, X-1, TE-3 e outros) são os da CL-10, já públicos no repositório.

## 1. Decisão que governa

A Factory tem **uma** role de IAM, assumida pelas pipelines por GitHub OIDC. D53 do Owner: não criar nem propor novas roles (leitura, escrita, promoção DEV ou HOM, ECR, recuperação). A #234 audita e adequa a role existente. Isso substitui o desenho de várias identidades da reserva original; a decisão está na #36 e na #234.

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
| Aprovação HOM | HOM | nenhum | **PENDENTE (#41)**: sem classe | não |
| Promoção HOM | HOM | nenhum | **PENDENTE (#41)**: sem classe | não |
| Leitura independente | DEV | `independent-read-dev` | P-1, P-2, P-4a (leitura) | sim |
| Leitura de preflight do S3 de registros (linha da #237) | DEV | consumida pela #237 | P-1 e P-2, só leitura, **mais `s3:GetBucketLifecycleConfiguration`, necessária e não concedida (G-6)**; sem ela o preflight dá `HOLD` | sim |
| RETRY e REMEDIATE | DEV | nenhum próprio; só o `--resume` roda no `promote-dev`; `reconcile --mode repair` é CLI sem workflow e roda os gates de destino (`GetBucketPolicy`) | P-1 (inclui `GetBucketPolicy`), P-2, P-3, P-4a | não |
| Testes de conformidade (KI-08, KI-10, KI-11) | DEV | `ki08-…`, `ki10-…`, `ki11-…` | TS, TE | não |
| `terraform plan` e `terraform apply` | DEV | nenhum | **fora da role** (ver §4, G-2) | plan sim, apply não |

A linha de leitura do S3 de registros (`s3_records_preflight_read`) tem um dono, a #234. A #237 a consome por esse nome. Ela exige só ações de leitura; o verificador reprova qualquer ação de escrita nela (V-9). A ação `s3:GetBucketLifecycleConfiguration`, que a leitura de retenção da #237 chama, está no campo `not_granted` da linha (e não em `needs`, que só lista o que a inline concede): é necessária e não concedida, e o V-9 exige que uma lacuna a nomeie.

Os `needs` de `consumer_smoke` e `retry_remediate` foram conferidos contra o código e os workflows da develop (`consumer_smoke_dev.py` lê o registro do release só por `GetObject`; o `promote-dev` tem as entradas `plan`, `promote`, `reconcile --mode inspect` e o booleano `resume`, e nenhum passo `--mode repair`).

## 4. Atual × necessário e lacunas reais (item 3)

Para DEV, toda ação listada em `needs` está concedida por uma classe da inline documentada (V-3 do verificador). **Há uma lacuna de permissão faltante em DEV, G-6**, que o V-3 não apanha porque a ação fica fora de `needs` (campo `not_granted`). O que existe:

| ID | Ambiente | Lacuna | Natureza |
| --- | --- | --- | --- |
| G-1 | HOM | Nenhuma classe HOM. A RG-4 e o §1.3 da CL-10 proíbem ARN de HOM e tocar a conta HOM na inline DEV. As funções de aprovação e promoção HOM não têm base de permissão | falta real, depende de #41 e de decisão do Owner |
| G-2 | DEV | `terraform plan` e `apply` não são executáveis pela role: não há acesso ao estado (PR-1) nem a IAM, e `CreateRepository` não existe na produção | não é defeito: é privilégio mínimo. Permanecem do owner |
| G-3 | DEV | A CL-10 §4.7 atribui o X-1 só à assinatura. O smoke do consumidor também obtém o token | defeito de documentação; a role já concede |
| G-4 | DEV | Qualquer job que assuma a role recebe P-3 e P-4 (escrita) mesmo sendo uma função de leitura | risco, não lacuna: ver §6 |
| G-5 | DEV | A inline viva não foi lida | verificação pendente do owner |
| G-6 | DEV | A leitura de retenção do preflight do S3 de registros (#237) chama `s3:GetBucketLifecycleConfiguration`, que a role não concede (a #237 declara isso para esta matriz). Efeito: `HOLD`, nunca `PASS` | falta real; proposta no §5; pendente de decisão do Owner; **não verificada contra a role viva** (G-5) |
| G-7 | HOM | O mesmo preflight de retenção em HOM precisaria da mesma leitura no bucket de registros de HOM, que não tem classe na role | segue G-1: decisão do Owner depois de #41; nenhuma permissão de HOM é proposta aqui |

## 5. Proposta mínima de ajuste na role existente (item 4)

Apenas proposta. Nada foi alterado.

1. **DEV (G-6): um ajuste mínimo, pendente de decisão do Owner.** Acrescentar a ação de leitura `s3:GetBucketLifecycleConfiguration` ao mesmo `Sid` e ao mesmo bucket da classe P-1 da inline existente. Não se propõe recurso novo, segunda inline, managed policy ou role (D53). A proposta está sujeita à decisão (a) ou (b) registrada pela #237 e **não foi verificada contra a role viva** (G-5, sem leitura AWS): se a inline real já tiver a ação, a lacuna some. Nenhuma outra ação é proposta para DEV.
2. **HOM (G-1):** o ajuste só se define depois de #41. A decisão que o Owner precisa tomar é como a role existente passa a cobrir HOM, mantendo uma só role, uma só inline, e sem relaxar a RG-4 para DEV. Esta tarefa não define esse desenho.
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
| C-3 | CODEOWNERS sobre `.github/workflows/`, `pipeline/scripts/` e `policies/`. Não existe no repositório | ausente | arquivo novo, fora da allowlist desta reserva: precisa de reserva própria |
| C-4 | Escopo por job: `id-token: write` só no job que assume a role; workflows privilegiados só por `workflow_dispatch`; nenhum workflow privilegiado em gatilho de PR | **parcial: consistência da árvore examinada; não é barreira; sem `--base-ref` na CI** (V-5 e V-6 valem para o texto do tree; a CI roda o verificador sem `--base-ref`, então um mesmo PR que altera matriz e workflow passa e V-10 não roda) | manter como detecção; não conta como fechamento do risco |
| C-5 | Ruleset de criação de ref: quem pode criar branch com permissão de assumir a role | proposto | Owner, nas Settings |

Ordem recomendada pelo custo e pelo ganho: C-2 e C-5 reduzem quem alcança a role; C-3 faz o workflow alterado passar por revisão obrigatória; C-1 muda a garantia de "por convenção" para "por IAM" para workflows de branch não padrão, mas não isola funções entre workflows autorizados. C-1 e C-3 atacam os vetores descritos em §6; nenhum controle aqui elimina o R-ISOL com uma role só.

## 8. O que o verificador prova e o que não prova

| Regra | Prova | Não prova |
| --- | --- | --- |
| V-1 | a matriz da role não tem curinga, serviço proibido nem ação destrutiva nas classes de produção; há uma role | o texto real da inline (G-5) |
| V-2 | função de leitura não exige ação de escrita | que o código da função só use o que declara |
| V-3 | tudo que cada função exige está concedido por uma classe | uso real em execução |
| V-4 | nenhuma função agrega a escrita de outra (lista de donos por ação) e toda escrita nova tem dono declarado | que a role não conceda a escrita a outros jobs (R-ISOL) |
| V-5 | cada workflow mapeia para uma só função; os workflows em disco são os da matriz; `id-token`, assunção da role e gatilhos coincidem; nenhum declara environment | YAML com âncora ou `include`; o que um workflow reutilizável faz dentro de um workflow declarado com a role (`uses: ./.github/workflows/...` em workflow declarado sem a role é reprovado). `permissions` fora do bloco entendido (`write-all`, mapa em fluxo, na mesma linha ou na seguinte) conta como privilegiado; `id-token` com qualquer valor diferente de `read` e `none` (`write` com aspas, tag `!!str`, âncora, alias ou expressão), espaço antes dos dois pontos, maiúsculas ou o valor na linha seguinte conta como token; `AWS_ROLE_ARN`, `AWS_WEB_IDENTITY_TOKEN_FILE`, `configure-aws-credentials` e `assume-role-with-web-identity` (qualquer caixa) contam como assunção; são lidos os arquivos `.yml` e `.yaml` de `.github/workflows` em qualquer caixa (a leitura é por linha, não é um parser de YAML); os gatilhos aceitam recuo qualquer (o do primeiro filho) e lista sem recuo; `uses:` de workflow reutilizável é visto também em mapa em fluxo |
| V-6 | nenhum gatilho não confiável tem `id-token` ou assume a role; privilegiado só por `workflow_dispatch`; nenhum `pull_request_target` | código de uma branch disparado por `workflow_dispatch` nem workflow novo em `push` de branch (§6) |
| V-7 | a trust declarada atende T-R1 a T-R5 e o R-ISOL tem controles existentes | a trust real (G-5) |
| V-8 | funções HOM sem classe e marcadas pendentes | desenho de HOM |
| V-9 | a linha de leitura do S3 existe, é só leitura e é consumida pela #237; cada ação de `not_granted` não é de escrita, não é concedida pela classe e é nomeada por uma lacuna, e cada `missing_actions` de lacuna consta na linha | que a ação realmente falte na role viva (G-5) |
| V-10 | a mudança não enfraquece as regras da base | que a base seja a certa |

As regras vêm do **ref da base** (`--base-ref`), nunca da mudança que as altera. Sem `--base-ref` o verificador usa as regras da própria matriz e só serve para desenvolvimento; um teste mostra por que a base é necessária.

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
