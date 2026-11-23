# 4. Pipeline, definições de imagem e scripts

Este capítulo descreve o que há em `pipeline/`: as definições de build, o que cada script
faz, quem o chama, o que lê e o que escreve. Os scripts não fazem parte do pacote
instalado `distroless_factory`: os workflows os chamam do checkout.

**Estado desta capacidade:** implementado e integrado; o build, o scan e a publicação estão
**demonstrados no DEV** (ver capítulo 8). Os testes de `build_tests/` cobrem os scripts de
build e rodam à mão; os de `tests/contracts/` cobrem a forma dos workflows e das
definições (`test_pipeline_frameworks.py`).

## 4.1 Como uma imagem é definida

```text
pipeline/
├── distroless/image-base.yaml      repositório Wolfi, chave, pacotes-base, certificados, /app (uid 10000), variáveis de CA, amd64+arm64
├── distroless/runtime.yaml         inclui image-base.yaml e declara o usuário appuser (uid/gid 10000)
├── distroless/java.yaml            variante de runtime para as unidades Java
├── frameworks/<artefato>.yaml      uma por artefato: inclui runtime.yaml (ou java.yaml) e lista o pacote de linguagem
└── melange/                        pacote image-base-ca-certificates, âncoras de CA revisadas e a chave pública do Wolfi
```

Exemplo real, `pipeline/frameworks/python3-14.yaml` e `python3-14-dev.yaml`:

```yaml
# python3-14.yaml
include: distroless/runtime.yaml
contents:
  packages:
    - python-3.14
```

```yaml
# python3-14-dev.yaml (comentários omitidos)
include: distroless/runtime.yaml
contents:
  packages:
    - python-3.14
    - py3.14-pip
    - busybox
```

As regras que `tests/contracts/test_pipeline_frameworks.py` confere, sem rede e sem build:
as 18 definições esperadas e nenhuma outra; cada uma tem um `include` para um arquivo que
existe; as variantes Java incluem `distroless/java.yaml` e as demais `distroless/runtime.yaml`;
`busybox` está em toda variante `-dev` e em nenhuma de runtime; runtime e `-dev` de uma
unidade listam o mesmo pacote de linguagem.

**O que o build usa para resolver pacotes.** `image-base.yaml` aponta um único repositório,
`https://packages.wolfi.dev/os`, com a chave `melange/keys/wolfi-signing.rsa.pub`. O build
acrescenta o repositório local do melange (`--repository-append melange/packages`) e a chave
efêmera dele. **Não há lock de versões de pacote** (`apko.lock.json`) em `pipeline/`: a
versão de cada pacote é a que o repositório público tem no momento do build. A procedência
de cada insumo copiado da V1 está em [`pipeline/PROCEDENCIA.md`](../../pipeline/PROCEDENCIA.md).

**Pacote de CA.** `pipeline/melange/image-base-ca-certificates.yaml` empacota as âncoras de
CA revisadas (`pipeline/melange/certificates/`), e o apko as integra ao PEM
(`certificates.providers: custom-ca-certificates`), sem hook nem shell no runtime. O
workflow constrói esse pacote, por arquitetura, com uma chave efêmera, antes de cada build.

## 4.2 Scripts de `pipeline/scripts/`

| Script | Quem chama | Papel | Lê | Escreve |
| --- | --- | --- | --- | --- |
| `catalog_unit.py` | `build`, `sign`, `register`, `consumer-smoke` | Pergunta à CLI instalada (`units list` e `units validate`, em JSON) quais são os membros de uma unidade, confere pares `NOME=sha256:...` contra eles e, no registro, confere as assinaturas por unidade. Nunca importa o catálogo | a CLI instalada | stdout |
| `oci_artifact.py` | `build`, `publish` | `prepare` embrulha o layout OCI multi-arquitetura; `verify` confere o layout e imprime o digest de índice; também gera a vista de uma plataforma para o scan. Cópia da V1 (procedência em `PROCEDENCIA.md`) | o layout `<membro>.oci` | `validated-index.json` no layout |
| `scan_counts.py` | `build` | Roda o Trivy por arquitetura (`amd64`, `arm64`) sobre uma vista de plataforma; guarda o JSON bruto e um `evidence-<arq>.json` com digests de índice e de manifesto, `exit_code`, contagem por severidade e erro. Sai com 1 em qualquer achado ou erro de scan; com `--batch` (lote, #177) um achado sai com 0 e só o erro sai diferente de 0, e `scan_batch_summary.py` confere a evidência de todos os membros. Flags: `--severity CRITICAL,HIGH,MEDIUM,LOW --ignore-unfixed --exit-code 1 --scanners vuln,secret`. Não julga política | o layout | `reports/<membro>/trivy-<arq>.json`, `evidence-<arq>.json` |
| `publish_ecr.py` | `build` (job `publish`) | Publica um layout no ECR por digest pela API assinada (`boto3`): camadas por partes de 8 MiB, manifestos filhos e índice com `PutImage` sem `imageTag`; relê por `BatchGetImage` e `DescribeImages`. Falha fechado. Não faz `docker login` nem pede token de registro | o layout, a conta e o repositório | o ECR; `reports/publish/<membro>.json` |
| `build_provenance.py` | `sign` | Monta o predicado SLSA v0.2 que o `cosign attest --type slsaprovenance` anexa; valida cada campo para que nada sensível (caminho local, credencial) vá a um registro público | o contexto do run | JSON do predicado |
| `prefetch_candidate.py` | `promote` (opção B) | Reúne, por digest, o índice, os manifestos, as camadas e os referrers (assinatura e attestations) num layout OCI local, para que o verificador rode sem rede | o ECR pela API assinada | layout local |
| `window_attestation.py` | `promote` | Monta o atestado operacional de DEV que fecha o run (quem executou, que código e configuração, release e digests, políticas, início e fim, resultado da concorrência, veredito) | os relatórios do run | `attestation.json` |
| `inspect_dev_checks.py` | `inspect` | Leituras independentes de S3 e ECR (`directed`, `general`, `records`). Recusa qualquer operação AWS que não seja a lista de leituras | S3, ECR | registros de checagem |
| `health_collect_guard.py` | `health` | Guarda instalado em cada processo de leitura da coleta antes de a CLI ser importada: recusa, antes da assinatura, toda operação AWS fora da lista medida de leituras | n/a | recusas registradas |
| `health_collect_sources.py` | `health` | Constrói as fontes tipadas do coletor de saúde (`CliSources`, `CatalogSources`) e o veredito da coleta | relatórios do run | relatórios da coleta |

## 4.3 Quem chama o quê (resumo da cadeia)

```mermaid
flowchart LR
    B["build-scan-publish-dev"] --> CU["catalog_unit.py"]
    B --> OA["oci_artifact.py"]
    B --> SC["scan_counts.py"]
    B --> PE["publish_ecr.py"]
    S["sign-dev"] --> CU
    S --> BP["build_provenance.py"]
    R["release-register-dev"] --> CU
    C["consumer-smoke-dev"] --> CU
    P["promote-dev"] --> PF["prefetch_candidate.py"]
    P --> WA["window_attestation.py"]
    I["inspect-dev"] --> IC["inspect_dev_checks.py"]
    H["health-collect-dev"] --> HG["health_collect_guard.py"]
    H --> HS["health_collect_sources.py"]
    I -. extrai passos de .-> P
    H -. extrai passos de .-> P
```

*Legenda.* Linha cheia: o workflow roda o script. Linha pontilhada: `inspect-dev` e
`health-collect-dev` não copiam código do `promote-dev`; eles extraem, do `promote-dev.yml`
do mesmo commit, os passos de instalação da CLI, de leitura da identidade, do SDK e de
preparação da configuração, gravam o SHA-256 de cada extração e rodam os trechos como
estão. Consequência: alterar esses passos do `promote-dev.yml` altera os três workflows.

## 4.4 Requisitos Python pinados dos jobs com OIDC

| Arquivo | Conteúdo | Instalação |
| --- | --- | --- |
| `pipeline/requirements/build-tooling.txt` | `build`, `packaging`, `pyproject_hooks`, `setuptools`, `wheel`, cada um com versão exata e SHA-256 da wheel | `pip install --require-hashes --only-binary :all: --no-deps -r ...` e depois `pip check` |
| `pipeline/requirements/aws-sdk.txt` | `boto3`, `botocore`, `jmespath`, `python-dateutil`, `s3transfer`, `six`, `urllib3`, com versão e SHA-256 | idem |

Os pinos diretos de `boto3`, `botocore` e `urllib3` repetem o extra `aws` de
`pyproject.toml`; `tests/contracts/test_workflow_dependencies.py` os compara. Como atualizar:
capítulo 6.

## 4.5 Como os scripts são testados

- `build_tests/` (`test_scan_counts.py`, `test_publish_ecr.py`, `test_build_provenance.py`,
  `test_build_identity.py`, `test_catalog_unit.py`, `test_prefetch_candidate.py`):
  `python -I -B -m unittest discover -s build_tests -t build_tests -v`, da raiz do
  repositório. **O CI não roda esta pasta**; ela é manual.
- `tests/contracts/`: testam os workflows e os scripts que eles extraem ou chamam
  (`test_promote_dev_workflow.py`, `test_workflows_any_catalog_unit.py`,
  `test_health_collect_guard.py`, `test_health_collect_sources.py`,
  `test_window_attestation.py`, `test_inspect_dev_workflow.py`).
- O build real (apko, melange, Trivy, registro) só é provado pelo run do workflow, não por
  teste local.
