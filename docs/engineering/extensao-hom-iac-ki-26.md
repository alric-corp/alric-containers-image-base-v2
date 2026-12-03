# Extensão IaC HOM (KI-26)

Esta entrega prepara a fundação HOM da V2 sem aplicar recursos AWS e sem criar ou gerenciar identidade IAM.

## Isolamento

- Conta: `248908662184`
- Região: `sa-east-1`
- Bootstrap do backend: `infra/bootstrap-hom/` cria o bucket isolado `248908662184-distroless-v2-tfstate`.
- Backend HOM: chave `hom/terraform.tfstate` no bucket acima.
- Catálogo de artefatos: `infra/catalog/artifacts.json`
- A role operacional HOM é externa à IaC, conforme D57 da identidade de pipeline.

## Recursos preparados

- Bucket de registros: `248908662184-distroless-v2-records-hom`
- Buckets de conformidade: `248908662184-distroless-v2-conformance-hom` e `248908662184-distroless-v2-conformance-unversioned-hom`
- Repositórios: `image-base-<artefato>` para os 24 artefatos do catálogo e `distroless-v2-conformance`
- Lifecycle descartável do ECR e dos dois buckets de conformidade
- Prefixos de registros: `v2/HOM/receipts/*`, `v2/HOM/evidence/*`, `v2/HOM/releases/*`, `v2/HOM/approvals/*` e `v2/HOM/evidence/copy-plans/*`

Os recursos usam `prevent_destroy`, `force_destroy=false`, `force_delete=false`, bloqueios de acesso público, BucketOwnerEnforced e políticas TLS/create-once sem exclusão de registros.

## Criptografia aprovada

- **RD-08(a): SSE-S3/AES256, sem KMS.** Os buckets S3 usam criptografia SSE-S3 padrão e bloqueiam SSE-C sem exigir cabeçalho de criptografia explícito nas escritas. Os 24 repositórios image-base e o repositório de conformidade usam `AES256`, sem chave KMS. O root HOM não declara recursos, grants, policies ou permissões KMS.

## Estado das decisões e gates de retenção

- **RD-02(b):** expiração automática dos recibos/evidências HOM aprovada; a D59 confirmou 90 dias contados da aposentadoria. A fundação mantém o perfil de lifecycle do bucket de registros em `NONE`. A elegibilidade precisa preservar `op_id`, veto `FAILED` e os registros necessários às três releases recuperáveis. O gate permanece fechado até o contrato e o mecanismo estarem prontos.
- **RD-06(b):** manter as três últimas releases promovidas por repositório, incluindo stable e duas anteriores, aprovado. O seletor ECR exige a marca de aposentadoria por membro da closure OCI. O gate RD-06 permanece fechado até a prova das três releases completas e dos referrers compartilhados.
- **RD-07(a):** Object Lock definitivamente desabilitado. O root HOM não oferece variável ou gate para habilitá-lo e passa `object_lock_enabled = false` ao módulo compartilhado.
- **RD-08(a):** SSE-S3/AES256, sem KMS, conforme acima.

A etapa inicial de fundação mantém RD-02 e RD-06 em `false`. O plano cria os repositórios de imagem com lifecycle ausente e o bucket de registros com perfil `NONE`. Assim as releases e os históricos podem alimentar a posterior prova de retenção. As regras descartáveis operam exclusivamente nos recursos de conformidade. Os testes com provider mock verificam o plano inicial e recusam a ativação dos gates e dos seletores.

O arquivo `infra/hom/tests/expected/foundation-plan-addresses.txt` fixa os 45 endereços desta etapa. O catálogo completo de 69 em `plan-addresses.txt` inclui também as 24 policies `aws_ecr_lifecycle_policy`, uma por artefato. Uma futura etapa de ativação exige as provas de RD-06 e de CL-13 §15.5, nova revisão do verificador e um plano próprio. Para introduzir lifecycle no bucket de registros também se aplicam RD-02 e a decisão da autoridade de CL-10 §14.6.

O módulo ECR compartilhado mantém as policies DEV existentes; a mudança de endereço do recurso de lifecycle para instância `[0]` é coberta por um bloco `moved` para preservar o estado DEV.

### Seleção de originais históricos no S3

A fundação aplicada usa `records_lifecycle_profile = "NONE"`, com 45 recursos gerenciados e os gates RD-02 e RD-06 fechados. A configuração preparada para `D59-R3-v1` abrange somente `v2/HOM/approvals/`, `v2/HOM/evidence/` e `v2/HOM/receipts/`. Cada regra exige ao mesmo tempo o prefixo e a tag `factory-hom-retire=r3-mature-v1`. Depois que o reconciliador comprova 90 dias completos desde o evento de aposentadoria e marca uma versão exata, o S3 pode expirá-la de forma assíncrona. A configuração usa um dia para expiração da versão corrente e um dia após a passagem a não corrente.

A ativação exige a decisão sobre `DenyLifecycleConfiguration`, a releitura independente da policy do bucket, a prova de maturidade no runtime e a revisão do inventário incluindo `aws_s3_bucket_lifecycle_configuration.mature_historical_records[0]`. O perfil do módulo compartilhado do bucket de registros continua em `NONE` para que haja um único recurso de lifecycle ao ativar os seletores. Só então o Owner pode revisar o plano de ativação e seu digest. Os testes conferem os seletores e a recusa de ativação pelo código da fundação. [Decisão IAM R-3](https://github.com/alric-corp/alric-containers-image-base-v2/issues/36#issuecomment-7286819535)

## Bootstrap do state

O bucket de backend precisa existir antes de inicializar `infra/hom/`. Para bootstrap, use um `backend_override.tf` local e ignorado pelo Git para selecionar backend local em `infra/bootstrap-hom/`; planeje e crie o bucket somente sob o processo de aprovação do owner. Após a criação, aguarde a propagação do versionamento S3 (15 minutos), remova o override local e inicialize novamente com migração para `bootstrap-hom/terraform.tfstate`. O root `infra/hom/` usa então `hom/terraform.tfstate`. Não versionar o override nem estados.

## Verificação

Execute sem credenciais AWS:

```sh
terraform -chdir=infra/bootstrap-hom fmt -check
terraform -chdir=infra/bootstrap-hom init -backend=false -input=false -lockfile=readonly
terraform -chdir=infra/bootstrap-hom validate
terraform -chdir=infra/bootstrap-hom test
terraform -chdir=infra/hom fmt -check
terraform -chdir=infra/hom init -backend=false -input=false -lockfile=readonly
terraform -chdir=infra/hom validate
terraform -chdir=infra/hom test
```


### Plano restrito e leitura após aplicação

A coordenação registra o inventário para a revisão integrada do catálogo. Em cada root, o Owner salva o plano binário com a sessão temporária da conta HOM, exporta o JSON com `terraform show -json` e executa `python3 infra/tools/verify_plan.py --root hom --plan-json <json>` (ou `--root bootstrap-hom` para o backend). Conferir STS, região, backend, endereços e ações do plano antes de calcular o SHA-256 do binário. O hash do arquivo de endereços serve apenas à comparação de inventário. A aplicação usa o binário revisado mediante nova conferência do seu SHA-256. Guardar documentos administrativos e o binário em área privada.

Para a primeira criação dos 45 recursos, o ensaio com Terraform 1.15.8 mostrou que o JSON comum recusa as dez saídas projetadas no refresh e a folha de chave computada nos 25 ECR. A proposta de CL-10 §6.9 confere o SHA-256 do binário, o estado anterior vazio e a configuração do provider. Depois de ratificada especificamente para este root, a rotina administrativa usa `--root hom --saved-plan <binário> --expected-sha256 <digest registrado>` na exportação revisada. O recibo de read-back dos 25 ECR deve confirmar individualmente AES256 e ausência de chave KMS. Os documentos de simulação permanecem identificados pelo ambiente de geração.

O perfil fechado exige ausência de lifecycle no bucket de registros. Para introduzir expiração após autorização, a proposta para o Owner é manter o Deny a todos salvo **um** principal administrativo nomeado, com condição `ArnNotEquals` sobre `aws:PrincipalArn` no Deny de `s3:PutLifecycleConfiguration` do bucket HOM. A role operacional segue fora da exceção. Antes de qualquer apply desse delta, verificar a autoridade efetiva sobre a política do bucket e a lifecycle. Após o apply, outra sessão relê a política, o versionamento, a criptografia, a ausência de Object Lock e as regras S3 e ECR por repositório. Incorporar os hashes lidos ao pin da fundação por revisão independente.

O bootstrap D57 da role usa seu próprio plano, depois que o inventário de dados for ratificado e observado. O processo administrativo verifica STS, provedor OIDC, subject e trust, compara cada par ação/recurso da inline e relê a configuração em sessão separada. A sessão recorrente da pipeline assume a role HOM por OIDC.
