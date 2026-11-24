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

## Decisões pendentes

- **RD-02 — retenção de registros:** permanece `PENDING`; nenhum prazo de retenção é presumido.
- **RD-06 — lifecycle image-base ECR:** permanece `PENDING`; lifecycle ausente nos 18 repositórios até a decisão. O provider compartilhado continua suportando os callers DEV que fornecem suas policies.
- **RD-07 — Object Lock:** permanece `PENDING`; o root HOM não habilita Object Lock.

O root HOM bloqueia planos enquanto RD-02, RD-06 ou RD-07 estiverem `PENDING`. Não executar `terraform apply`, criar IAM ou ativar workflows HOM antes das decisões e aprovações requeridas.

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
