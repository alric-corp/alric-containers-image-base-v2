# Extensão IaC HOM (KI-26)

Esta entrega prepara a fundação HOM da V2 sem aplicar recursos AWS e sem criar ou gerenciar identidade IAM.

## Isolamento

- Conta: `248908662184`
- Região: `sa-east-1`
- Backend: bucket `248908662184-distroless-v2-tfstate`, chave `hom/terraform.tfstate`
- Catálogo de artefatos: `infra/catalog/artifacts.json`
- A role operacional HOM é externa à IaC, conforme D57 da identidade de pipeline.

## Recursos preparados

- Bucket de registros: `248908662184-distroless-v2-records-hom`
- Buckets de conformidade: `248908662184-distroless-v2-conformance-hom` e `248908662184-distroless-v2-conformance-unversioned-hom`
- Repositórios: `image-base-<artefato>` para os 18 artefatos do catálogo e `distroless-v2-conformance`
- Políticas de lifecycle ECR existentes no catálogo da V2
- Prefixos de registros: `v2/HOM/receipts/*`, `v2/HOM/evidence/*`, `v2/HOM/releases/*`, `v2/HOM/approvals/*` e `v2/HOM/evidence/copy-plans/*`

Os recursos usam `prevent_destroy`, `force_destroy=false`, `force_delete=false`, bloqueios de acesso público, BucketOwnerEnforced e políticas TLS/create-once sem exclusão de registros.

## Decisões pendentes

- **RD-07 — Object Lock:** não habilitado nesta entrega. A variável `object_lock_decision` aceita `PENDING`, `DISABLED` ou `ENABLED`; somente uma decisão explícita do owner pode mudar o plano.
- **RD-08 — criptografia:** o modo do repositório ECR permanece explícito como `PENDING`; a variável `ecr_encryption_decision` aceita `PENDING`, `AES256` ou `KMS`. KMS exige a chave aprovada em `ecr_kms_key_id`.
- **RD-02 e RD-06:** layout e lifecycle seguem as propostas documentadas, mas não são aplicados nem presumidos como decisões do owner.

Nenhum bucket de registros ou repositório ECR deve ser criado até RD-07 e RD-08 serem decididas conforme o processo do owner.

## Verificação

Execute sem credenciais AWS:

```sh
terraform -chdir=infra/hom fmt -check
terraform -chdir=infra/hom init -backend=false -input=false -lockfile=readonly
terraform -chdir=infra/hom validate
terraform -chdir=infra/hom test
```
