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
- Repositórios: `image-base-<artefato>` para os 18 artefatos do catálogo e `distroless-v2-conformance`
- Políticas de lifecycle ECR existentes no catálogo da V2
- Prefixos de registros: `v2/HOM/receipts/*`, `v2/HOM/evidence/*`, `v2/HOM/releases/*`, `v2/HOM/approvals/*` e `v2/HOM/evidence/copy-plans/*`

Os recursos usam `prevent_destroy`, `force_destroy=false`, `force_delete=false`, bloqueios de acesso público, BucketOwnerEnforced e políticas TLS/create-once sem exclusão de registros.

## Criptografia aprovada

- **RD-08(a): SSE-S3/AES256, sem KMS.** Os buckets S3 usam criptografia SSE-S3 padrão e bloqueiam SSE-C sem exigir cabeçalho de criptografia explícito nas escritas. Os 18 repositórios image-base e o repositório de conformidade usam `AES256`, sem chave KMS. O root HOM não declara recursos, grants, policies ou permissões KMS.

## Estado das decisões e gates de retenção

- **RD-02(b):** expiração automática dos recibos/evidências HOM aprovada; 90 dias ainda é proposta. A elegibilidade precisa preservar `op_id`, veto `FAILED` e os registros necessários às três releases recuperáveis. O gate permanece fechado até o contrato e o mecanismo estarem prontos.
- **RD-06(b):** manter as três últimas releases promovidas por repositório, incluindo stable e duas anteriores, aprovado. A lifecycle segue ausente até a promoção/recovery fornecer uma marca verificável para a closure OCI completa; não usar contagem genérica de manifests.
- **RD-07(a):** Object Lock definitivamente desabilitado. O root HOM não oferece variável ou gate para habilitá-lo e passa `object_lock_enabled = false` ao módulo compartilhado.
- **RD-08(a):** SSE-S3/AES256, sem KMS, conforme acima.

O root HOM mantém gates para retenção S3 e lifecycle ECR que aceitam somente `PENDING` até a configuração segura estar implementada, bloqueando o plan sem opção de configurar uma retenção insegura. O deny de `s3:PutLifecycleConfiguration` também exige reconciliação contratual da autoridade de lifecycle, sem criar IAM nesta entrega. Não executar `terraform apply`, criar IAM ou ativar workflows HOM.

O módulo ECR compartilhado mantém as policies DEV existentes; a mudança de endereço do recurso de lifecycle para instância `[0]` é coberta por um bloco `moved` para preservar o estado DEV.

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
