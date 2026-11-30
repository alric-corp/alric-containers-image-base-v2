# Infraestrutura da V2 em DEV

IaC da fundação AWS da V2 em DEV: conta `712107929769`, região `us-east-1`. O contrato é a [CL-10](../docs/engineering/contrato-ambiente-aws-cl-10.md), que prevalece sobre este resumo.

## Roots

- `bootstrap/`: o bucket de estado do Terraform, `712107929769-distroless-v2-tfstate`, e os seus controles (6 recursos).
- `dev/`: o bucket de registros, os dois buckets de conformidade, os 24 repositórios `image-base-<artefato>` e o `distroless-v2-conformance`, cada um com a sua lifecycle policy (69 recursos). Nenhum recurso IAM.

A lista de artefatos vem só de `catalog/artifacts.json`, que o teste de paridade compara com o catálogo do pacote. A role única de pipeline `itau-github-repo-factory-distroless-v2` não é recurso, saída nem documento deste diretório: o owner a cria e a mantém fora do Terraform e do repositório, e a CL-10 a define por requisitos por classe de recurso (§4.6 a §4.9), conferidos pelo read-back do owner (§4.10). Nenhum JSON de trust ou de permissões da role é versionado.

## Gate offline

O gate do §7.1 da CL-10 roda sem credencial e sem AWS: `terraform fmt -check -recursive` e, em cada root, `init -backend=false -input=false -lockfile=readonly`, `validate` e `test`, mais a suíte Python, que inclui `tests/unit/catalog/test_infra_parity.py`. Os testes do Terraform usam `mock_provider` e `command = plan`. A rede só é usada pelo `init`, para baixar o `hashicorp/aws` 6.70.0 conferido contra o lock.

`tools/verify_plan.py` confere o JSON de um plano salvo contra o §6.9 do contrato, incluindo policies S3, lifecycle e configuração de segurança ECR. No módulo ECR compartilhado, a transição da policy opcional preserva o endereço anterior por `moved`, sem alterar as chamadas DEV.

## O que não acontece aqui

- Nenhum estado, plano, `*.tfvars` ou `*_override.tf` entra no Git; o `.gitignore` desta pasta os recusa.
- Nenhum `terraform plan` com credenciais e nenhum `apply` acontecem fora do procedimento do owner (§8 da CL-10).

# Infraestrutura da V2 em HOM

O diretório `hom/` estende a fundação HOM em conta `248908662184`, região `sa-east-1`, com backend separado em `hom/terraform.tfstate`. O root `bootstrap-hom/` cria o bucket de state isolado `248908662184-distroless-v2-tfstate`; bootstrap/migração requer backend local temporário em override ignorado pelo Git e aprovação operacional do owner. Os roots criam somente recursos S3/ECR da V2; role operacional, trust e provedor OIDC permanecem externos à IaC.

RD-08(a) está aprovada: S3 usa SSE-S3/AES256 por padrão com SSE-C bloqueado, sem exigir cabeçalho AES256 em cada escrita; os 25 ECR usam `AES256` e `kms_key = null`. O root HOM não contém caminho de recursos, grants, policies ou permissões KMS. RD-07(a) está finalizada: Object Lock permanece desabilitado sem variável ou gate de habilitação no root HOM. RD-02(b) aprovou lifecycle S3 de 90 dias para registros históricos elegíveis, e RD-06(b) aprovou retenção das três últimas releases completas. O bucket de registros HOM permanece sem lifecycle. A idade de criação do registro pode anteceder a aposentadoria por mais de 90 dias. A gravação de um evento no diário preserva esse marco, mas os filtros nativos do S3 não consultam outras chaves. O seletor ECR proposto abrange apenas manifestos com tag `factory-hom-retire-*`, sem contagem genérica de manifests. State, trava de promoção, releases e Terraform State ficam fora dos seletores. A expiração real continua fail-closed até R-1 a R-3 e C-1 a C-8 estarem integrados e provados na promoção/recovery da #42; o root fixa ambos os gates em `false`. A etapa inicial tem 45 recursos, com lifecycle ausente nos 24 repositórios image-base e perfil `NONE` no bucket de registros. Só os recursos de conformidade têm retenção descartável. O verificador compara o plano inicial com `hom/tests/expected/foundation-plan-addresses.txt`. O inventário de 69 em `plan-addresses.txt` inclui as 24 policies previstas para ativação futura após CL-13 §15.5. Nenhum `apply`, recurso IAM ou ativação de workflow HOM é autorizado.
