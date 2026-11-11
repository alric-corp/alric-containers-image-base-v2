# Roteiro do executor — build, scan e publicação por digest de uma unidade do catálogo (Janela DEV V2 1, feita com a `go1-26`)

| Informação | Valor |
| --- | --- |
| Janela | `dev-v2-j1-20261107` |
| Unidade | a da entrada `unit`, qualquer unidade do catálogo; na janela J1, a `go1-26` (par `go1-26` + `go1-26-dev`) |
| Workflow | `.github/workflows/build-scan-publish-dev.yml` |
| Base | branch `v2-158/kiro-release-unit-minima` sobre `d113cea7d4a6a6e14bf903538c3ad572ae65abe9` |
| Alvo | conta DEV `712107929769`, região `us-east-1`, role externa `itau-github-repo-factory-distroless-v2` |
| Escrita AWS | só a publicação por digest no repositório `image-base-<membro>` de cada membro da unidade; na janela J1, `image-base-go1-26` e `image-base-go1-26-dev` |

Este workflow faz **build + scan + publicação por digest** e para aí. Não promove, não marca
`stable`, não assina, não emite recibo. Ver "Onde o fluxo para".

## 1. Pré-condições (do executor/owner, antes do dispatch)

1. O arquivo `build-scan-publish-dev.yml` está publicado numa branch `refs/heads/*` do repo V2
   (publicação é do executor único; este autor não faz push).
2. Variáveis do repositório definidas (o GitHub não as mascara; o workflow as mascara no log):
   - `FACTORY_V2_DEV_OPERATOR_ROLE_ARN` = ARN da role externa de pipeline da conta DEV;
   - `FACTORY_V2_DEV_ACCOUNT` = `712107929769`.
3. Os repositórios ECR `image-base-<membro>` dos membros da unidade existem na conta DEV
   (são da **fundação DEV**, não deste recorte; se não existirem, a publicação falha no push —
   não os crie por aqui).
4. A inline da role externa concede as ações ECR da seção 4. **Não presuma**: confira antes.

## 2. Entradas do dispatch

| Entrada | Obrigatória | Valor |
| --- | --- | --- |
| `sha` | sim | o SHA completo do head da branch despachada; é a revisão da CLI pinada e do build |
| `unit` | sim | o `unit_id` de uma unidade do catálogo, por exemplo `go1-26`; os membros vêm do catálogo pela CLI instalada, nunca do YAML |
| `window` | sim | `dev-v2-j1-20261107` (ou a janela autorizada vigente) |
| `publish` | não (padrão `false`) | `false` = só build+scan; `true` = build+scan e, se limpo, publica por digest |

Primeiro dispatch recomendado: `publish=false`, para ver build+scan reais sem tocar a AWS.
Segundo dispatch: `publish=true`, só depois de o scan sair limpo e a inline estar confirmada.

## 3. Ordem, saídas esperadas e o que ler de volta

Dois jobs. `build-scan` sempre roda (sem AWS); `publish` só com `publish=true` e `build-scan` OK.

### Job `build-scan` (sem AWS, sem token OIDC)

1. **Check the dispatch inputs** — valida evento `workflow_dispatch`, `window`, `sha` (o head da
   branch despachada) e a forma de `unit`. Depois do checkout nesse commit, **Install the pinned
   CLI** instala a CLI pinada e **Resolve the unit** pede a ela os membros da unidade
   (`pipeline/scripts/catalog_unit.py`): uma unidade que o catálogo não tem, ou um membro sem
   `pipeline/frameworks/<membro>.yaml`, para o job antes de qualquer build.
2. **Build melange** — `melange keygen` efêmero + build do pacote `image-base-ca-certificates`
   nas duas arquiteturas (`x86_64`, `aarch64`), imagem melange fixada por digest.
3. **apko build** — para cada membro da unidade, OCI multi-arch (amd64+arm64) com SBOM; depois
   `oci_artifact.py prepare` embrulha o índice.
4. **Trivy** — versão `v0.76.2` fixada; `scan_counts.py` roda uma varredura por arquitetura,
   grava `reports/<framework>/trivy-<arch>.json` e `evidence-<arch>.json` com os dígitos de
   índice/manifesto, o `exit_code` do Trivy e a contagem por severidade. Um achado **falha o
   job** (visibilidade); isso **não** é o gate SCAN da V2.
5. **Record each index digest** — grava uma linha `<membro>=<sha256>` por membro na saída
   `digests` do job e no resumo.
6. **Artefatos preservados** do run: `sbom-and-build-inputs-*`, `scan-evidence-*`,
   `oci-layouts-*` (este último com retenção 1 dia, insumo do job de publicação).

**Ler de volta:** o resumo do job mostra o dígito de índice de cada membro; a evidência de scan traz a
contagem por severidade e o `exit_code` do Trivy por arquitetura.

### Job `publish` (OIDC → ECR DEV; só com `publish=true`)

Grupo de concorrência `factory-v2-destination-DEV` (mesmo literal por destino da KI-30 §8.6).

A publicação usa a **API assinada do ECR por boto3**, não um cliente de registry. Não há
`docker login` nem `crane auth login` (que gravariam o token do ECR no config do docker do
runner), nem `ecr:GetAuthorizationToken`: a API assinada não precisa do token. A role o tem só
pela exceção X-1 da CL-10 §4.7 (a ação só se concede em `Resource: *`), para a assinatura; a
publicação não o usa. Nenhuma credencial, nem temporária, vai a disco (cuidado da L-20, #25).

1. **Set up Python** 3.12 e **install do SDK** `boto3==1.43.114`, `botocore==1.43.114`,
   `urllib3==2.8.0` (os pinos `[aws]` do `pyproject.toml`).
2. **Download OCI layouts** do job anterior (pelo `run_attempt`), depois da instalação: assim o
   artifact, extraído em `pipeline/`, não troca o arquivo de requisitos que a instalação lê (#94).
3. **Configure AWS credentials** por OIDC, assumindo a role externa de
   `FACTORY_V2_DEV_OPERATOR_ROLE_ARN`, região `us-east-1`. Só a sessão vai ao ambiente do job;
   boto3 assina cada requisição com ela. Nenhuma chave estática, nenhum token de registry.
4. **Confirm identity** — `sts get-caller-identity`; a conta observada tem de ser
   `FACTORY_V2_DEV_ACCOUNT`, senão o job falha antes de qualquer escrita. Exporta
   `REGISTRY_ID` = a conta.
5. **Publish + read-back por digest** — `scripts/publish_ecr.py` para cada imagem, espelhando
   `hosted/ecr_conformance/run_conformance.py:1126-1138`: por blob,
   `BatchCheckLayerAvailability` e, se ausente, `InitiateLayerUpload`, `UploadLayerPart` em
   partes sequenciais de 8 MiB com faixas inclusivas (a cota do ECR limita cada parte a 10 MiB;
   `lastByteReceived` é conferido em cada parte, falha fechada), e `CompleteLayerUpload`; depois
   `PutImage` dos manifestos filhos e do índice, com `imageDigest`
   e **sem `imageTag`** (publicação só por digest, nada escrito em tag mutável num repositório
   `IMMUTABLE_WITH_EXCLUSION`); read-back por `BatchGetImage` pelo digest conferindo o SHA-256
   dos bytes devolvidos, e `DescribeImages`. Falha fechada em qualquer divergência. A evidência
   `reports/publish/<framework>.json` traz `expected_index_digest`, `published_digest`,
   `read_back_digest`, `read_back_matches` e `image_tag_sent: false`.
6. **Artefato** `publish-evidence-*` com um JSON de publicação/read-back por membro.

**Ler de volta:** `read_back_matches: true` e `image_tag_sent: false` em cada arquivo de
`publish-evidence-*`, e o resumo do job com "published and read back <digest>" por imagem.

## 4. Ações ECR que a publicação exige — decisão P-16 do Owner (CL-10 §4.7)

A publicação pela API assinada usa só estas ações IAM do serviço `ecr` (nomes validados contra
a referência de autorização do serviço), **todas por ARN explícito de repositório**, nenhuma em
`Resource: *`. Esta é a decisão P-16 do Owner (CL-10 §4.7): acrescentar estas ações à classe de
produção da inline da role externa, limitadas a estes dois ARNs. O Conductor a leva ao Owner;
este autor não a presume.

Recursos (ARN explícito, sem `*`):

- `arn:aws:ecr:us-east-1:712107929769:repository/image-base-go1-26`
- `arn:aws:ecr:us-east-1:712107929769:repository/image-base-go1-26-dev`

| Ação IAM | Para quê | Fase |
| --- | --- | --- |
| `ecr:BatchCheckLayerAvailability` | conferir quais camadas já existem antes de enviar | upload |
| `ecr:InitiateLayerUpload` | início do upload de cada camada nova | upload |
| `ecr:UploadLayerPart` | envio das partes da camada | upload |
| `ecr:CompleteLayerUpload` | conclusão do upload da camada | upload |
| `ecr:PutImage` | gravação dos manifestos filhos e do índice por digest (sem `imageTag`) | upload |
| `ecr:BatchGetImage` | read-back do manifesto por digest | read-back |
| `ecr:DescribeImages` | read-back: confirmar o digest publicado | read-back |

Notas:
- **Sem `ecr:GetAuthorizationToken`**: a API assinada não precisa dele. A role o tem pela exceção
  X-1 da CL-10 §4.7 (a AWS só o autoriza em `Resource: *`), para a assinatura; a publicação não o
  usa. **Sem `ecr:GetDownloadUrlForLayer`**: a role o tem em `image-base-*` (classe P-4, para a
  assinatura), mas a publicação não lê camadas; só o cliente de registry o usaria.
- Se a inline aprovada **não** conceder alguma dessas ações nos dois ARNs, a publicação para no
  passo correspondente com o erro da AWS nomeando a ação. O workflow foi escrito mesmo assim: ele
  não desliga nada nem contorna.
- Nenhuma ação de criação de repositório: `CreateRepository` **não** entra; os repositórios são
  da fundação DEV.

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
- Actions fixadas por SHA; imagens apko/melange por digest; Trivy por versão; o SDK AWS pelos
  pinos `[aws]` (`boto3`/`botocore`/`urllib3`). A publicação é pela API assinada do ECR, sem
  cliente de registry e sem token em disco.
- Artefatos guardados (SBOM, evidência de scan, evidência de publicação/read-back).
- Não toca `infra/`, Terraform, nem o repositório de workflows compartilhados da V1.
- O scan roda de verdade; não há verifier `AlwaysPass`, scan desligado, assinatura, recibo ou
  digest fabricado; a promoção não é simulada.
