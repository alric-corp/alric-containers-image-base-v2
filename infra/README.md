# Infraestrutura da V2 em DEV

IaC da fundação AWS da V2 em DEV: conta `712107929769`, região `us-east-1`. O contrato é a [CL-10](../docs/engineering/contrato-ambiente-aws-cl-10.md), que prevalece sobre este resumo.

## Roots

- `bootstrap/`: o bucket de estado do Terraform, `712107929769-distroless-v2-tfstate`, e os seus controles (6 recursos).
- `dev/`: o bucket de registros, os dois buckets de conformidade, os 16 repositórios `image-base-<artefato>` e o `distroless-v2-conformance`, cada um com a sua lifecycle policy, e a role `distroless-v2-dev-conformance` (57 recursos).

A lista de artefatos vem só de `catalog/artifacts.json`, que o teste de paridade compara com o catálogo do pacote. A role operator `itau-github-repo-factory-distroless-v2` não é recurso do Terraform: os dois documentos dela em `dev/tests/expected/` são normativos para a preparação externa e para o read-back.

## Gate offline

O gate do §7.1 da CL-10 roda sem credencial e sem AWS: `terraform fmt -check -recursive` e, em cada root, `init -backend=false -input=false -lockfile=readonly`, `validate` e `test`, mais a suíte Python, que inclui `tests/unit/catalog/test_infra_parity.py`. Os testes do Terraform usam `mock_provider` e `command = plan`. A rede só é usada pelo `init`, para baixar o `hashicorp/aws` 6.70.0 conferido contra o lock.

`tools/verify_plan.py` confere o JSON de um plano salvo contra o §6.9 do contrato.

## O que não acontece aqui

- Nenhum estado, plano, `*.tfvars` ou `*_override.tf` entra no Git; o `.gitignore` desta pasta os recusa.
- Nenhum `terraform plan` com credenciais e nenhum `apply` acontecem fora do procedimento do owner (§8 da CL-10).
