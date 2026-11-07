# Roteiro do executor — build, scan e publicação por digest da unidade `go1-26` (Janela DEV V2 1)

| Informação | Valor |
| --- | --- |
| Janela | `dev-v2-j1-20261107` |
| Unidade | `go1-26` (par `go1-26` + `go1-26-dev`) |
| Workflow | `.github/workflows/build-scan-publish-dev.yml` |
| Base | branch `v2-158/kiro-release-unit-minima` sobre `d113cea7d4a6a6e14bf903538c3ad572ae65abe9` |
| Alvo | conta DEV `712107929769`, região `us-east-1`, role externa `itau-github-repo-factory-distroless-v2` |
| Escrita AWS | só a publicação por digest nos repositórios `image-base-go1-26` e `image-base-go1-26-dev` |

Este workflow faz **build + scan + publicação por digest** e para aí. Não promove, não marca
`stable`, não assina, não emite recibo. Ver "Onde o fluxo para".

## 1. Pré-condições (do executor/owner, antes do dispatch)

1. O arquivo `build-scan-publish-dev.yml` está publicado numa branch `refs/heads/*` do repo V2
   (publicação é do executor único; este autor não faz push).
2. Variáveis do repositório definidas (o GitHub não as mascara; o workflow as mascara no log):
   - `FACTORY_V2_DEV_OPERATOR_ROLE_ARN` = ARN da role externa de pipeline da conta DEV;
   - `FACTORY_V2_DEV_ACCOUNT` = `712107929769`.
3. Os repositórios ECR `image-base-go1-26` e `image-base-go1-26-dev` existem na conta DEV
   (são da **fundação DEV**, não deste recorte; se não existirem, a publicação falha no push —
   não os crie por aqui).
4. A inline da role externa concede as ações ECR da seção 4. **Não presuma**: confira antes.

## 2. Entradas do dispatch

| Entrada | Obrigatória | Valor |
| --- | --- | --- |
| `window` | sim | `dev-v2-j1-20261107` (ou a janela autorizada vigente) |
| `publish` | não (padrão `false`) | `false` = só build+scan; `true` = build+scan e, se limpo, publica por digest |

Primeiro dispatch recomendado: `publish=false`, para ver build+scan reais sem tocar a AWS.
Segundo dispatch: `publish=true`, só depois de o scan sair limpo e a inline estar confirmada.

## 3. Ordem, saídas esperadas e o que ler de volta

Dois jobs. `build-scan` sempre roda (sem AWS); `publish` só com `publish=true` e `build-scan` OK.

### Job `build-scan` (sem AWS, sem token OIDC)

1. **Check the dispatch inputs** — valida evento `workflow_dispatch` e `window`.
2. **Build melange** — `melange keygen` efêmero + build do pacote `image-base-ca-certificates`
   nas duas arquiteturas (`x86_64`, `aarch64`), imagem melange fixada por digest.
3. **apko build** — para `go1-26` e `go1-26-dev`, OCI multi-arch (amd64+arm64) com SBOM; depois
   `oci_artifact.py prepare` embrulha o índice.
4. **Trivy** — versão `v0.72.0` fixada; `scan_counts.py` roda uma varredura por arquitetura,
   grava `reports/<framework>/trivy-<arch>.json` e `evidence-<arch>.json` com os dígitos de
   índice/manifesto, o `exit_code` do Trivy e a contagem por severidade. Um achado **falha o
   job** (visibilidade); isso **não** é o gate SCAN da V2.
5. **Record each index digest** — grava `go1-26=<sha256>` e `go1-26-dev=<sha256>` nas saídas do
   job e no resumo.
6. **Artefatos preservados** do run: `sbom-and-build-inputs-*`, `scan-evidence-*`,
   `oci-layouts-*` (este último com retenção 1 dia, insumo do job de publicação).

**Ler de volta:** o resumo do job mostra os dois dígitos de índice; a evidência de scan traz a
contagem por severidade e o `exit_code` do Trivy por arquitetura.

### Job `publish` (OIDC → ECR DEV; só com `publish=true`)

Grupo de concorrência `factory-v2-destination-DEV` (mesmo literal por destino da KI-30 §8.6).

1. **Download OCI layouts** do job anterior (pelo `run_attempt`).
2. **Install crane** `v0.20.6` e verifica o binário contra o `checksums.txt` da própria release
   (fail-closed: binário que não bate não roda).
3. **Configure AWS credentials** por OIDC, assumindo a role externa de
   `FACTORY_V2_DEV_OPERATOR_ROLE_ARN`, região `us-east-1`. Só a sessão vai ao ambiente do job;
   nenhuma chave estática em disco (cuidado da L-20, #25).
4. **Confirm identity** — `sts get-caller-identity`; a conta observada tem de ser
   `FACTORY_V2_DEV_ACCOUNT`, senão o job falha antes de qualquer escrita. Deriva o registry
   `<conta>.dkr.ecr.us-east-1.amazonaws.com` (mascarado).
5. **crane auth login** no ECR com `aws ecr get-login-password` (token da sessão OIDC).
6. **Publish + read-back por digest** — `crane push <layout> image-base-<framework>` e, em
   seguida, `crane digest image-base-<framework>@<digest esperado>`. A evidência
   `reports/publish/<framework>.json` traz `expected_index_digest`, `pushed_digest`,
   `read_back_digest` e `read_back_matches`. Um read-back que não bate falha o passo.
7. **Artefato** `publish-evidence-*` com os dois JSON de publicação/read-back.

**Ler de volta:** `read_back_matches: true` nos dois arquivos de `publish-evidence-*`, e o resumo
do job com "published and read back <digest>" por imagem.

## 4. Ações ECR que a publicação exige (confirmar na inline aprovada; não presumir)

A publicação por digest com `crane push` + login + read-back usa estas ações IAM do serviço
`ecr` (nomes validados contra a referência de autorização do serviço). Confira que a inline da
role externa as concede para os recursos
`arn:aws:ecr:us-east-1:712107929769:repository/image-base-go1-26` e `…/image-base-go1-26-dev`:

| Ação IAM | Para quê | Fase |
| --- | --- | --- |
| `ecr:GetAuthorizationToken` | `aws ecr get-login-password` / login do crane (recurso `*`) | login |
| `ecr:BatchCheckLayerAvailability` | crane confere quais camadas já existem | push |
| `ecr:InitiateLayerUpload` | início do upload de cada camada nova | push |
| `ecr:UploadLayerPart` | envio das partes da camada | push |
| `ecr:CompleteLayerUpload` | conclusão do upload da camada | push |
| `ecr:PutImage` | gravação do índice e dos manifests por digest | push |
| `ecr:BatchGetImage` | read-back do manifesto por digest | read-back |
| `ecr:GetDownloadUrlForLayer` | crane pode validar camadas ao conferir | push/read-back |

Notas:
- `ecr:GetAuthorizationToken` é autorizada no recurso `*` (não é por repositório).
- Se a inline aprovada **não** tiver alguma dessas ações, a publicação para no passo
  correspondente com o erro da AWS. O workflow foi escrito mesmo assim, como o Conductor pedise:
  ele não desliga nada nem contorna; a falha nomeia a ação que falta.
- Nenhuma ação de criação de repositório é usada: `CreateRepository` **não** entra; os
  repositórios são da fundação.

## 5. Onde o fluxo para (etapas 4 e 6 das oito), e o que cada decisão destrava

| Etapa | Para onde vai | O que falta destravar |
| --- | --- | --- |
| 4 — gate TRUST | não roda | assinatura DEC-35 (`TrustCheck` injetado no verificador) |
| 4 — gate SCAN (veredito) | scan roda e preserva evidência, mas **sem veredito** | política de CVE DEC-23/KI-12 (`ScanJudge` injetado) e o confinamento de processo E5 do driver |
| 6 — plan/promote | não roda | fonte do `Release`/`ReleaseRecords` CL-12 (decisão aberta, `aceite-demonstracao-dev.md §9`) e a instalação pinada da CLI KI-16 (fatia 2) |

Enquanto essas decisões não vierem, a unidade chega de verdade até **construída, varrida e
publicada por digest no ECR DEV**, com read-back — não além. É exatamente o recorte autorizado.

## 6. Limites honrados

- Só `workflow_dispatch`; nada agendado.
- OIDC com a role externa lida de variáveis do repositório; nenhuma chave estática; nenhuma
  credencial persistida em disco.
- Actions fixadas por SHA; imagens apko/melange por digest; Trivy e crane por versão com
  verificação de checksum.
- Artefatos guardados (SBOM, evidência de scan, evidência de publicação/read-back).
- Não toca `infra/`, Terraform, nem o repositório de workflows compartilhados da V1.
- O scan roda de verdade; não há verifier `AlwaysPass`, scan desligado, assinatura, recibo ou
  digest fabricado; a promoção não é simulada.
