# 3. Catálogo dos workflows

Todos os 29 workflows de `.github/workflows/` têm linha na tabela 3.1, conferida contra a `develop` no commit
`09071073` (29 arquivos, todos com o nome `Factory - `; a #452 renomeou os seis que ainda tinham o nome antigo). Dois só têm a linha, sem seção própria: `independent-read-dev.yml` (F-4, #125) e
`aws-readonly-proof.yml`. Os demais têm seção (3.2 a 3.25). Para cada um: nome visível no GitHub, arquivo, propósito, gatilho, inputs,
permissões, uso de OIDC, concorrência, artifacts, o que lê e o que escreve, e como
diagnosticar uma falha.

Antes de usar este capítulo: o YAML é a fonte. Se o YAML e este texto divergirem, vale o
YAML, e o texto deve ser corrigido no mesmo PR que alterou o workflow.

## 3.1 Visão geral

| Arquivo | Nome visível (`name:`) | Gatilho | Grupo de concorrência | OIDC | Escreve em AWS? |
| --- | --- | --- | --- | --- | --- |
| `ci.yml` | `Factory - CI (automático)` | `push` e `pull_request` em `develop` | nenhum | não | não |
| `build-scan-publish-dev.yml` | `Factory - Build e publicação DEV (manual)` | `workflow_dispatch` | `factory-v2-destination-DEV` (só o job `publish`) | só o job `publish` | ECR (publicação por digest) |
| `sign-dev.yml` | `Factory - Assinatura DEV (manual)` | `workflow_dispatch` | `factory-v2-destination-DEV` | sim (AWS e Sigstore) | ECR (assinaturas e attestations como referrers) |
| `release-register-dev.yml` | `Factory - Registro de release DEV (manual)` | `workflow_dispatch` | `factory-v2-destination-DEV` | sim | S3 (registro da Release) |
| `approve-policy-dev.yml` | `Factory - Aprovação de release DEV por política` | `workflow_dispatch` | `factory-v2-destination-DEV` | sim | S3 (aprovação) |
| `promote-dev.yml` | `Factory - Promoção DEV (manual)` | `workflow_dispatch` | `factory-v2-destination-DEV` | sim | S3 (recibos, estados) e ECR (tag `stable`) |
| `inspect-dev.yml` | `Factory - Inspeção DEV (manual)` | `workflow_dispatch` | `factory-v2-destination-DEV` | sim | não (só leitura) |
| `health-collect-dev.yml` | `Factory - Saúde DEV (manual)` | `workflow_dispatch` | `factory-v2-destination-DEV` | sim | não pelo código; ver 3.9 |
| `ki08-s3-conformance.yml` | `Factory - Conformidade S3 (manual)` | `workflow_dispatch` | `factory-v2-ki08-s3-conformance` | sim | S3 de teste (prefixo da janela) |
| `aws-readonly-proof.yml` | `Factory - Prova AWS somente leitura (manual)` | `workflow_dispatch` | `factory-v2-aws-readonly-proof` | sim | não (só leitura; guarda de operações AWS do código) |
| `ki10-ecr-conformance.yml` | `Factory - Conformidade ECR (manual)` | `workflow_dispatch` | `factory-v2-ki10-ecr-conformance` | sim | ECR de conformidade |
| `ki11-ecr-model-conformance.yml` | `Factory - Conformidade do modelo ECR (manual)` | `workflow_dispatch` | `factory-v2-ki11-ecr-model-conformance` | sim | repositórios ECR de teste sob um prefixo |
| `independent-read-dev.yml` | `Factory - Leitura independente DEV (manual)` | `workflow_dispatch` | `factory-v2-destination-DEV` | sim | não pelo código (leitura independente; o cabeçalho do YAML avisa que a role pode escrever); sem seção própria neste guia |
| `cycle-dev.yml` | `Factory - Ciclo DEV (manual)` | `workflow_dispatch` | `factory-v2-cycle-DEV` (próprio; não é o do destino) | não | não (despacha os workflows da cadeia, que mantêm a role e os gates; com `CYCLE_HOM_ENABLED == 'true'`, o job `hom` despacha também `approve-policy-hom.yml` e `promote-hom.yml`, hoje desligado: seção 3.12) |
| `cycle-schedule.yml` | `Factory - Agendamento do ciclo DEV (avaliacao)` | `workflow_dispatch` e `schedule` (a cada duas horas, nos minutos 17 e 32 UTC: dois crons, um slot por hora par) | `factory-v2-cycle-schedule` (próprio) | não | avaliação por leitura e despacho DEV em job separado, conforme a ativação |
| `resumo-diario.yml` | `Factory - Resumo diario do self-healing (manual)` | `workflow_dispatch` | `factory-v2-resumo-diario` (próprio) | não | não (só lê o GitHub e escreve um comentário na #214; seção 3.14) |
| `mechanical-update.yml` | `Factory - Atualização mecânica (manual)` | `workflow_dispatch` | `factory-v2-mechanical-update` (próprio) | sim (só o job `merge`) | não (job `verify` só leitura; job `merge`, desligado por padrão, lê a PAT do Secrets Manager pela role compartilhada, sem Environment; ver 3.15) |
| `mechanical-update-open.yml` | `Factory - Atualização mecânica (abertura)` | `workflow_dispatch` | `factory-v2-mechanical-update-open` (próprio) | sim (só o job `open`) | não (job `produce` só leitura; job `open`, desligado por padrão, lê a mesma PAT do Secrets Manager pela role compartilhada, sem Environment; job `record` só envia o recibo; ver 3.16) |
| `consumer-smoke-dev.yml` | `Factory - Smoke de consumidor por digest DEV (manual)` | `workflow_dispatch` | `factory-v2-consumer-smoke-DEV` (próprio, `queue: max`) | sim (job `smoke` ou `verify`) | leituras sob guarda, com smoke D8 ou verificação do consumidor (seção 3.17) |
| `cycle-observe-dev.yml` | `Factory - Observação do ciclo DEV (manual)` | `workflow_dispatch` | `factory-v2-destination-DEV` | sim | não pelo código (observação sob guarda; ver 3.18) |
| `cycle-facts.yml` | `Factory - Cycle facts (manual)` | `workflow_dispatch` | nenhum | não | não (só coleta fatos do checkout; ver 3.19) |
| `self-healing-detection-dev.yml` | `Factory - Detecção diária DEV (manual)` | `workflow_dispatch` | nenhum | não | não (`contents: read` e `actions: read`; ver 3.20) |
| `hom-d57-readback.yml` | `Factory - Read-back D57 da HOM` | `workflow_dispatch` | nenhum | não | não (`contents: read` e `issues: read`; ver 3.21) |
| `approve-policy-hom.yml` | `Factory - aprovação HOM por política` | `workflow_dispatch` | `factory-v2-destination-HOM` | sim | S3 de HOM (aprovação, pelo código de `hosted.py`); ver 3.23 |
| `promote-hom.yml` | `Factory - promoção HOM controlada` | `workflow_dispatch` | `factory-v2-destination-HOM` | sim | HOM (cópia, pelo código de `hosted.py`; recursos exatos não relidos); ver 3.23 |
| `recover-hom.yml` | `Factory - recovery HOM controlado` | `workflow_dispatch` | `factory-v2-destination-HOM` | sim | HOM (recuperação, pelo código de `hosted.py`; recursos exatos não relidos); ver 3.23 |
| `coverage-capture.yml` | `Factory - Captura única da cobertura D41/D46` | `workflow_dispatch` | `coverage-capture` (próprio) | não | não (`contents: read`, sem `id-token`, role nem segredo; publica um artifact; ver 3.24) |
| `coverage-capture-proof.yml` | `Factory - Prova de funcionamento do consumidor da cobertura D41/D46` | `workflow_dispatch` | `coverage-capture-proof` (próprio) | não | não (`contents: read` e `actions: read`, sem `id-token`, role nem segredo; publica só o `proof.json`; ver 3.25) |
| `identity-gate.yml` | `Factory - gate de identidade (base protegida)` | `pull_request_target` em `develop` | nenhum | não | não (`checks: write` só para registrar o check; ver 3.22) |

**Nomes visíveis.** O padrão `Factory - <ação e ambiente> (...)` está nos **29 dos 29** workflows (o sufixo
varia: `(manual)`, `(automático)`, `(avaliacao)` ou nenhum, conforme o gatilho). Os nomes da tabela vêm dos YAMLs da
`develop` `09071073`, sem renomear arquivos, jobs ou checks obrigatórios. Os seis que tinham o nome antigo em inglês
(`build-scan-publish-dev.yml`, `consumer-smoke-dev.yml`, `cycle-observe-dev.yml`, `independent-read-dev.yml`,
`promote-dev.yml` e `sign-dev.yml`) foram renomeados pela #452, só na linha `name:`. Ao criar ou renomear um workflow,
atualize esta tabela e o mapa do README técnico.

**Só um workflow tem o gatilho `schedule`: o avaliador `cycle-schedule.yml`** (seção 3.13, corte 3c-2; D58). Ele roda
de duas em duas horas (dois crons, `17 */2 * * *` e `32 */2 * * *`: 24 oportunidades de gatilho para 12 slots); nenhum outro `on:` traz `schedule` (o teste `tests/contracts/test_cycle_schedule_workflow.py`
confere todos). O job `evaluate` só lê e registra; o job `dispatch` despacha o ciclo DEV elegível quando o evento é
`schedule` e a variável `CYCLE_DEV_SCHEDULE_ENABLED` é `true`. A variável foi ligada em 2026-12-03T08:29:20Z (#179,
comentário 7372355683). O primeiro evento agendado depois disso, run `47116615496`, despachou um único ciclo
(`47116874152`, `go1-26`), que parou em `HOLD` antes do registro (`DEVELOP_MOVED_CONSUMED`) porque a `develop` avançou
durante o ciclo (#179, comentário 7380229789). No mesmo `schedule`, o passo `Dispatch mechanical PINs` do job `dispatch`
despacha `mechanical-update-open.yml` para os pedidos de pino; e os passos `Record the mechanical merge intent` e `Dispatch mechanical merge`
(`cycle_runner.py dispatch-pin-merge`) despacham `mechanical-update.yml`, só na tentativa 1 do `schedule` e só com
`MECHANICAL_UPDATE_ENABLED` igual a `true`. Essa segunda variável **não existe** no repositório (GET da lista de variáveis), então o despacho
do merge mecânico está implementado e **desativado**. Para desligar os despachos, a variável
`CYCLE_DEV_SCHEDULE_ENABLED` deixa de valer `true`. Um ciclo agendado que chegue à promoção ainda não está comprovado
(capítulo 9, seção 9.5).

**Propriedades comuns aos workflows de DEV** (conferidas nos YAMLs e nos testes
`tests/contracts/test_*_workflow.py`):

- só `workflow_dispatch`; o primeiro passo confere `GITHUB_EVENT_NAME`;
- `permissions: contents: read` no topo; `id-token: write` só no job que precisa;
- ações fixadas por SHA de commit; imagens de ferramenta por digest;
- `sha` de entrada precisa ser igual ao `GITHUB_SHA` da ref disparada, e o checkout é
  desanexado, limpo e conferido por `git rev-parse HEAD`;
- a CLI é construída em wheel a partir do checkout, com a revisão gravada, e instalada sem
  índice de pacotes (`--no-index --no-deps`); as ferramentas de build vêm de
  `pipeline/requirements/build-tooling.txt` com `--require-hashes`;
- o grupo de concorrência `factory-v2-destination-DEV` serializa os escritores e leitores
  do destino DEV; `cancel-in-progress: false`. Uma execução pendente nova substitui a
  anterior que ainda não começou, então o operador confere por `gh` que a execução
  disparada de fato rodou;
- identificadores de conta, role e bucket vêm de variáveis do repositório
  (`FACTORY_V2_DEV_ACCOUNT`, `FACTORY_V2_DEV_OPERATOR_ROLE_ARN`,
  `FACTORY_V2_DEV_RECORDS_BUCKET`, entre outras). O GitHub não mascara variáveis; os
  workflows registram `::add-mask::` para esses valores antes de usá-los, e os relatórios
  publicados trocam os identificadores por marcadores;
- nos workflows que rodam a CLI com a role de operador (`register`, `approve-policy`, `promote`,
  `inspect`, `health`), o token OIDC é escrito num arquivo privado do job e removido por
  `trap` ao fim de cada passo; `build` e `sign` usam a ação `aws-actions/configure-aws-credentials`.
  Em `inspect` e `health`, cada leitura usa um processo, um perfil e um token novos;
- os artifacts seguem [`.github/artifact-retention.json`](../../.github/artifact-retention.json):
  90 dias, e 1 dia para `oci-layouts-*`, que só passa de um job a outro.

**Estado desta capacidade (todos os workflows):** implementados e integrados; os contratos
de cada um são testados offline em `tests/contracts/`. A execução real no DEV está
demonstrada para a cadeia de build, assinatura, registro, aprovação e promoção (3.2 a 3.6;
ver capítulo 8). Para os demais a execução hospedada não é citada aqui por falta de
evidência no repositório, com uma exceção: o `hom-d57-readback.yml` tem um run hospedado com PASS (seção 3.21).
A primeira execução completa do ciclo DEV (`cycle-dev.yml`, seção 3.12) e a prova D54 estão demonstradas pelo run
`47062837709` (`nodejs24`, D54 de 03/12, todos os estágios em success; #179, comentários 7372105461 e 7372109268).
O primeiro ciclo DEV saudável iniciado por `schedule` é o run `47326670728` (04/12, `go1-26`, `COMPLETE`; seção 3.12).

**Como diagnosticar qualquer falha** (comandos de `gh`; troque `<id>` pelo número do run):

```sh
gh run list --repo alric-corp/alric-containers-image-base-v2 --workflow <arquivo>.yml --limit 5
gh run view <id> --repo alric-corp/alric-containers-image-base-v2          # jobs e passos
gh run view <id> --repo alric-corp/alric-containers-image-base-v2 --log-failed
gh run download <id> --repo alric-corp/alric-containers-image-base-v2 -D <pasta-nova>
```

O passo que falhou diz a causa pelo nome (`Check the dispatch inputs`, `Install the pinned
CLI`, `Resolve the unit...`). As mensagens `::error::` dos passos de guarda são fixas e não
repetem valores de configuração.

## 3.2 `build-scan-publish-dev.yml`: build, scan e publicação por digest

**Propósito.** Constrói os membros de **uma** unidade do catálogo (ou, com `units`, de duas ou mais
unidades num lote; ver os limites), varre cada imagem com o
Trivy pinado e, se `publish=true`, publica cada uma por digest no ECR de DEV, relendo-a por
digest. Para aí: não assina, não registra, não promove, não cria tag.

**Gatilho.** `workflow_dispatch`.

| Input | Obrigatório | Tipo | Regra |
| --- | --- | --- | --- |
| `sha` | sim | string | 40 hex minúsculos, igual ao head da ref disparada |
| `unit` | não (exatamente um de `unit` e `units`) | string | `^[a-z0-9][a-z0-9-]{0,62}$` e uma unidade do catálogo da CLI instalada; vazio quando `units` é dado |
| `units` | não (exatamente um de `unit` e `units`) | string | duas ou mais unidades separadas por espaço (lote); `unit` fica vazio |
| `window` | sim | string | `^[a-z0-9][a-z0-9-]{2,62}$` |
| `publish` | não (padrão `false`) | boolean | `true` roda o job `publish` |

**Permissões.** Topo: `contents: read`. Job `build-scan`: `contents: read`, sem OIDC e
sem AWS. Job `publish`: `contents: read` e `id-token: write`.

**Jobs.**

1. `build-scan` (30 min): confere entradas; checkout do `sha`; instala a CLI pinada;
   `catalog_unit.py members` pergunta à CLI os membros da unidade e confere que cada um tem
   `pipeline/frameworks/<membro>.yaml`; QEMU para arm64; constrói o pacote
   `image-base-ca-certificates` com o melange (por arquitetura, em processos separados);
   `apko build` de cada membro para um layout OCI multi-arquitetura (amd64 e arm64) com
   SBOM; `oci_artifact.py prepare`; instala o Trivy `v0.76.2` pela ação
   `aquasecurity/setup-trivy`; `scan_counts.py` varre cada arquitetura; registra o digest
   de índice de cada membro na saída `digests` (`MEMBRO=sha256:...`, uma linha por membro).
2. `publish` (30 min, só com `publish=true` e `build-scan` concluído): instala o SDK pelos
   pinos de `pipeline/requirements/aws-sdk.txt`; baixa `oci-layouts-<tentativa>`; assume a
   role de operador por OIDC (`aws-actions/configure-aws-credentials`); confere por STS que
   a conta é `FACTORY_V2_DEV_ACCOUNT`; `publish_ecr.py` envia camadas, manifestos e índice
   com `PutImage` **sem `imageTag`**, e relê por `BatchGetImage` e `DescribeImages`.

**Lê.** O catálogo (pela CLI), `pipeline/`, o repositório público do Wolfi
(`packages.wolfi.dev`), as imagens `apko` e `melange` por digest, a base de vulnerabilidades
do Trivy.
**Escreve.** No ECR de DEV, só no job `publish`: um digest por membro, sem tag, no
repositório `image-base-<membro>`.

**Artifacts** (tentativa do run no nome): `sbom-and-build-inputs-<n>` (SBOMs e
`validated-index.json`, 90 dias), `scan-evidence-<n>` (JSON do Trivy por arquitetura,
`evidence-<arq>.json`, versões; 90 dias), `oci-layouts-<n>` (1 dia), `publish-evidence-<n>`
(um JSON por membro com `expected_index_digest`, `published_digest`, `read_back_digest`,
`read_back_matches`, `image_tag_sent`; 90 dias).

**Limites (do código).**
- O workflow não tem guarda de ref. Para a cadeia seguir, o build precisa rodar em
  `develop`: `sign-dev` e `release-register-dev` recusam um run de build de outra branch.
- O scan do job **não é o gate `SCAN` da promoção**. Com `unit`, qualquer achado do Trivy ou
  erro do script (`scan_counts.py` sai com 1) falha o job `build-scan`, e então nada é
  publicado. Com `units` (lote), um achado é evidência e não falha o job; um erro de scan ou
  evidência incompleta falha (`scan_counts.py --batch`, `scan_batch_summary.py`).
  O veredito de política é do verificador na promoção (capítulo 7).
- Uma falha em qualquer membro falha o job inteiro; não há isolamento de build por membro.
- Lote com `units`: um run, um `sha`, um `run_started_at` e um release id `r<run_id>-a<tentativa>`
  para todas as imagens; uma falha de qualquer membro falha o job e nada é publicado
  (`docs/engineering/build-scan-publish-dev-roteiro.md`, seção 7; integrado pela #177). Os
  passos e artifacts acima foram lidos para o caso de uma unidade; este guia não leu run
  hospedado do lote.
- A região do registro está escrita no passo de publicação.

**Falhas comuns.**

| Sintoma (mensagem ou passo) | Causa | O que fazer |
| --- | --- | --- |
| `sha is not the head of the dispatched branch` | `sha` difere do head da ref | Reler o head da ref e disparar de novo com ele |
| `the dispatched unit is not one unit of the catalog of the installed CLI` | `unit` fora do catálogo do commit | `distroless-factory units list --format json` no mesmo SHA |
| `the member X has no pipeline/frameworks/X.yaml` | Falta a definição de build | Capítulo 5 |
| `Build each image ...` falha em `resolving apk packages` / `nothing provides` | Pacote ausente do repositório Wolfi | Capítulo 7 (CVE e disponibilidade); não é falha da Factory |
| `Trivy reported findings or failed; see the evidence artifact` | Achado ou erro do scan | Baixar `scan-evidence-<n>`; ver `exit_code`, `counts` e `error` por arquitetura |
| `the assumed account is not FACTORY_V2_DEV_ACCOUNT` | Role de outra conta ou variável errada | Parar. Não escrever. Chamar quem mantém a configuração |
| `a digest line of the build job is not MEMBER=sha256:<64 hex>` | Saída `digests` malformada | Baixar a evidência de build e reportar |
| Falha em `Publish each image ...` | Falta permissão ECR, repositório ausente ou divergência no read-back | Ler o erro da AWS no log; o `publish_ecr.py` falha fechado e não repete |

## 3.3 `sign-dev.yml`: assinatura keyless e attestations

**Propósito.** Assina, pelo digest de índice já publicado e sem reconstruir, cada imagem da
unidade, e anexa o SBOM SPDX e uma provenance SLSA v0.2 como attestations. Cosign `v3.1.3`,
modo keyless, Fulcio e Rekor públicos; assinaturas e attestations viram manifestos
*referrers* do OCI 1.1, sem escrever tag mutável.

| Input | Obrigatório | Regra |
| --- | --- | --- |
| `sha` | sim | head da ref (que precisa ser `refs/heads/develop`) |
| `unit` | exclusivo com `units` | unidade do catálogo; informe `unit` **ou** `units` |
| `units` | exclusivo com `unit` | duas ou mais unidades inteiras do catálogo, em ordem de catálogo, separadas por espaço |
| `digests` | sim | pares `NOME=sha256:<64 hex>` separados por espaço; têm de ser exatamente os membros da unidade (com `units`, os membros de todas as unidades, em ordem de catálogo) |
| `build_run` | sim | id numérico do run de build |

**Permissões.** `contents: read`, `id-token: write` (Fulcio e AWS), `actions: read` (baixar
artifact de outro run). **Concorrência:** `factory-v2-destination-DEV`.

**Passos principais.** Guarda de entradas (só `develop`); checkout; CLI pinada; resolve a
unidade e confere os digests; **verifica o run de build** (`path` é `build-scan-publish-dev.yml`,
evento `workflow_dispatch`, branch `develop`, conclusão `success`) e lê o `head_sha` dele,
que é o commit de procedência; baixa `sbom-and-build-inputs-1` do run de build; instala o
cosign com verificação de SHA-256; assume a role; confere a conta; **sonda a API de referrers
do ECR** antes de qualquer entrada pública no Rekor; assina e atesta cada imagem; relê
assinaturas e attestations por digest.

**Lê.** O run e o artifact de build, o ECR (referrers). **Escreve.** Referrers no ECR e
entradas **públicas** no Rekor (o certificado carrega os nomes do repositório e do workflow).
**Artifact:** `signing-evidence-<n>` (90 dias).

**Limites.** O nome do artifact do SBOM está escrito como `sbom-and-build-inputs-1`: o
workflow só assina builds cuja tentativa de build foi a primeira. A assinatura é por unidade
e por disparo (um disparo pode cobrir mais de uma unidade inteira com `units`).

**Falhas comuns.**

| Sintoma | Causa | O que fazer |
| --- | --- | --- |
| `dispatch only on refs/heads/develop` | Disparado de outra ref | Disparar de `develop`; uma assinatura de outra ref seria recusada pelo gate `TRUST` e deixaria entrada inútil no Rekor |
| `the dispatched digests are not exactly the member digests of the unit` | Faltam, sobram ou repetem nomes | Montar os pares a partir de `publish-evidence-<n>` |
| `build run branch is X, not develop` / `conclusion is X` | O run de build não serve | Usar um run de build de `develop` concluído com sucesso |
| `the referrers endpoint returned HTTP N ... (expected 200)` | A sonda recusa antes de assinar | Nada foi assinado. Investigar o endpoint e o repositório |
| `index/SBOM binding check failed` | O SBOM não é do índice | Parar e reportar |

## 3.4 `release-register-dev.yml`: registro da Release

**Propósito.** Grava a Release de uma unidade (ou de duas ou mais) com criação única e
relê. O conteúdo vem do **build**, não do commit que disparou o registro: o commit de
origem, os digests e o carimbo da tag de build saem do run de origem lido pela API do
Actions e do ECR.

| Input | Obrigatório | Regra |
| --- | --- | --- |
| `sha` | sim | revisão só da CLI pinada; vale qualquer branch |
| `unit` | só no formato de uma unidade | unidade do catálogo |
| `units` | só no formato de duas ou mais | ids separados por espaço; `unit` e `signature` ficam vazios |
| `release` | sim | `r<source_run>-a<source_attempt>` |
| `source_run`, `source_attempt` | sim | inteiros positivos do run de build |
| `build_evidence`, `scan_evidence` | sim | referência verificável em ASCII imprimível, **sem espaço**, uma linha, 1 a 512 caracteres (`^[!-~]{1,512}$`) |
| `signature` | formato de uma unidade | idem |
| `signatures` | formato de várias | pares `UNIDADE=referência` ou `UNIDADE=null`, ao menos uma referência |

**Permissões.** `contents: read`, `id-token: write`, `actions: read`. **Concorrência:**
`factory-v2-destination-DEV`.

**Etapas na ordem**, cada uma só depois do status da anterior: resolver o run de origem
(precisa ser `build-scan-publish-dev.yml`, em `develop`, `success`, na tentativa informada);
baixar `publish-evidence-<n>` e ler `published_digest` por membro (um arquivo por membro,
nenhum a menos, nenhum a mais); reler cada digest no ECR (existe e os bytes do manifesto
conferem); montar o registro; `distroless-factory register-release`, que grava com criação
única e relê.

**Preflight do S3 de registros (#237).** Depois de preparar a configuração e os perfis e antes de qualquer outra chamada AWS do job, o passo `S3 records preflight (CL-09 §10.3, item 2)` roda `pipeline/scripts/s3_records_preflight.py` (só leitura, fail-closed): bucket e região esperados, versionamento `Enabled`, nenhuma regra ativa de expiração, os seis `Deny` da política e versionamento habilitado há pelo menos 15 minutos (instante em `pipeline/s3-records-foundation-dev.json`, nunca inferido). Qualquer saída diferente de 0 (1 `HOLD`, 2 configuração, 3 guarda) para o job, sem escrita; o relatório `s3-records-preflight.json`, sem identificadores, vai no artefato `register-reports`.

**Escreve.** Só o registro da Release no bucket de registros. **Artifact:**
`factory-v2-dev-register-reports-r<run>-a<tentativa>` (90 dias).

**Estado.** O formato de uma unidade (registro schema 1) é o demonstrado no DEV. O formato
de várias unidades (schema 2) é **validado offline**: o próprio cabeçalho do workflow diz
que é exercitado por testes de contrato e que nenhum build real produz hoje uma Release
assim.

**Falhas comuns.** `release must equal r<source_run>-a<source_attempt>`; `the origin run
path is X, not ...`; `the origin run concluded X, not success`; `an evidence reference is not
single-line printable ASCII` (espaço na referência); evidência com número de arquivos
diferente do número de membros; divergência entre `published_digest` e o ECR (para antes de
escrever).

## 3.5 `approve-policy-dev.yml`: aprovação por política (D20, D51; #219)

**Propósito.** Grava a aprovação de uma Release do DEV sem pessoa e sem conferência de ator: a
autorização são os gates. O contrato é a CL-12 recorte DEV §3.1. É a única via de aprovação no DEV.
A aprovação é da Release, nunca de uma unidade.

**O aprovador humano foi retirado.** O `approve-dev.yml` (aprovação dada pelo Owner, mecanismo A) e o
subcomando `approve` da CLI saíram na fatia 1b-2 da #219, em 2026-11-23. As aprovações que eles
gravaram (aprovador `login:actor_id`) continuam válidas e são lidas como estão (CL-12 recorte DEV §3).
As variáveis `FACTORY_V2_OWNER_ACTOR_ID` e `FACTORY_V2_OWNER_LOGIN` não são mais lidas por nenhum
workflow; apagá-las do repositório é do Owner.

| Input | Obrigatório | Regra |
| --- | --- | --- |
| `sha` | sim | head de `develop` |
| `release` | sim | `r<run>-a<tentativa>` |
| `units` | sim | as unidades da Release, separadas por um espaço |
| `smoke_runs` | sim | um `UNIDADE=r<run>-a<tentativa>` por unidade: o run do `consumer-smoke-dev` |
| `window`, `config_sha256` | sim | os da configuração operacional, como no `promote-dev` |

**Gatilho.** Só `workflow_dispatch`, como em todo workflow que assume a role: a cadeia o inicia por
dispatch, e uma recuperação também. Sem `workflow_call` e sem agendamento. **Permissões.** `contents: read`, `id-token: write` e `actions: read`
(os runs e os artifacts das evidências, e o `run_started_at` deste run, que é o instante da
aprovação). **Concorrência:** `factory-v2-destination-DEV`, sem cancelar run em andamento.

**Ordem, e nada é escrito antes do último passo.**

1. Lê do GitHub, pelo run e pela tentativa exatos, o run de build da Release com o artifact
   `scan-evidence-<tentativa>`, e o run do consumer smoke de cada unidade com o resumo e os
   relatórios por plataforma. O `pipeline/scripts/approval_evidence_dev.py` monta o documento de
   evidências, ou para o job se um run não for o que tem de ser.
2. `approve-by-policy --before-verifier`: relê a Release; se a aprovação já existe, o job termina
   sem escrever; o `plan` tem de bloquear a Release só pela aprovação ausente; os gates do destino
   têm de passar; cobertura e consumer smoke têm de valer para os digests do registro. O relatório
   desta invocação é então conferido contra o run (commit, versão, configuração, arquivos de
   `policies/`, operação e release). Se não confere, o job para aqui, antes da pré-busca, do
   verificador e da escrita.
3. Pré-busca dos layouts desses digests para o verificador (opção B), com o passo do `promote-dev`.
4. `approve-by-policy`: as mesmas conferências de novo, TRUST e SCAN do verificador da CL-14 em
   cada digest de cada membro e, só então, a aprovação, criação única e relida.

**Preflight do S3 de registros (#237).** Depois de preparar a configuração e os perfis e antes de qualquer outra chamada AWS do job, o passo `S3 records preflight (CL-09 §10.3, item 2)` roda `pipeline/scripts/s3_records_preflight.py` (só leitura, fail-closed): bucket e região esperados, versionamento `Enabled`, nenhuma regra ativa de expiração, os seis `Deny` da política e versionamento habilitado há pelo menos 15 minutos (instante em `pipeline/s3-records-foundation-dev.json`, nunca inferido). Qualquer saída diferente de 0 (1 `HOLD`, 2 configuração, 3 guarda) para o job, sem escrita; o relatório `s3-records-preflight.json`, sem identificadores, vai na cópia sanitizada dos relatórios. O passo é do próprio workflow (não é extraído do `promote-dev`).

**Passos compartilhados.** A CLI pinada, o read-back, o SDK, a configuração e os perfis, as
ferramentas do verificador, a prova do namespace sem rede e a pré-busca são extraídos do
`promote-dev.yml` do mesmo commit, pelo nome exato do passo, e rodam como estão.

**Escreve.** Só a aprovação. O aprovador gravado é `policy:approval-DEV-1@<revisão do pacote>`.
**Artifact:** `factory-v2-dev-approve-policy-reports-r<run>-a<tentativa>` (90 dias), só a cópia
sem conta, role e bucket.

**O que não cobre.** Os arquivos lidos são o que o GitHub serviu para aqueles runs. A tabela de
gates de rota está no script de evidências e é amarrada ao workflow de build por um teste de
contrato. Sem a opção B (`FACTORY_V2_DEV_OPTION_B`), o verificador não conclui e nada é aprovado.
O `promote-dev` não muda e confere TRUST e SCAN de novo.

**Falhas comuns.** `approval evidence refused: ...` (um run não é o do workflow, da branch, da
tentativa ou da conclusão esperados); `p1-ready: the report is not of this run: policies` (a pasta
`policies/` do commit tem um arquivo que a CLI não lista, e nada foi escrito); `approve-by-policy --before-verifier ended with exit 1
(REFUSED)` (o relatório lista o gate e o motivo); `no approval by this run` no veredito.

## 3.6 `promote-dev.yml`: promoção em DEV

**Propósito.** Executa, num só job, quatro invocações da CLI, cada uma só depois de ver o
status da anterior: (1) `reconcile --mode inspect` (GO ou NO_GO), (2) `plan` com o `op_id`
da promoção (GO ou NO_GO), (3) `promote` (a única escrita) e (4) `reconcile --mode
inspect` de fechamento. Ao fim emite o **atestado operacional de DEV**
(`pipeline/scripts/window_attestation.py`), que substitui a assinatura manual da janela
(CL-09 §10.6).

| Input | Obrigatório | Regra |
| --- | --- | --- |
| `sha` | sim | head de `develop` |
| `release` | sim | `r<run>-a<tentativa>` ou `<dono>/<nome>@r<run>-a<tentativa>` (a aprovação por política aceita só a primeira forma) |
| `window` | sim | `^[a-z0-9][a-z0-9-]{2,62}$` |
| `config_sha256` | sim | SHA-256 da configuração operacional; o passo de configuração falha com `NO_GO: the configuration is not the one of the window record` se divergir |
| `resume` | não (padrão `false`) | repassa `--resume` ao `plan` e ao `promote` |

**Permissões.** `contents: read`, `id-token: write`. **Timeout** do job: 360 min.
**Concorrência:** `factory-v2-destination-DEV`. **Guarda de emissor (antes de qualquer
token):** repositório, ref `refs/heads/develop` e caminho do workflow vêm do contexto do
runner, não dos inputs.

**Preflight do S3 de registros (#237).** Depois de preparar a configuração e os perfis e antes de qualquer outra chamada AWS do job, o passo `S3 records preflight (CL-09 §10.3, item 2)` roda `pipeline/scripts/s3_records_preflight.py` (só leitura, fail-closed): bucket e região esperados, versionamento `Enabled`, nenhuma regra ativa de expiração, os seis `Deny` da política e versionamento habilitado há pelo menos 15 minutos (instante em `pipeline/s3-records-foundation-dev.json`, nunca inferido). Qualquer saída diferente de 0 (1 `HOLD`, 2 configuração, 3 guarda) para o job, sem escrita; o relatório `s3-records-preflight.json`, sem identificadores, vai no artefato `promote-reports`.

**Opção B (confinamento do verificador).** Quando a variável do repositório
`FACTORY_V2_DEV_OPTION_B` vale `true`, três passos extras rodam: instalar o cosign e o
Trivy pinados (os quatro pinos vêm de `drivers/verifier_tools.py`, na CLI instalada, e cada
SHA-256 é conferido), buscar a base do Trivy, a base Java e a raiz de confiança do Sigstore
fora do confinamento, provar que o namespace sem rede só tem loopback, e pré-buscar o
layout OCI de cada candidato por digest. Sem a variável, o verificador falha fechado
(`Indeterminate`) e nenhum gate conclui `PASSED`.

**Lê.** Registros no S3, o registro ECR, as políticas de `policies/`, os layouts por digest.
**Escreve.** Recibos e estados no bucket de registros e a tag `stable` no ECR, **só** pelo
passo `Promote to DEV`. **Artifact:** `factory-v2-dev-promote-reports-r<run>-a<tentativa>`
(90 dias; só `reports/`, nunca `identity/`).

**Veredito.** O passo `Verdict` falha o job se o `promote` ou a leitura de fechamento
terminarem com status diferente de 0, se algum relatório não for deste run, **ou** se o
atestado não for `PROMOTED`. Um run verde não convive com um atestado `BLOCKED`.

**Falhas comuns.**

| Sintoma | Causa | O que fazer |
| --- | --- | --- |
| `promote-dev runs only from refs/heads/develop` | Ref errada | Disparar de `develop` |
| `NO_GO` nos passos 1 ou 2 | Leitura ou plano não permitem escrever | Baixar o artifact; ler `reports/1-inspect.json` e `2-plan.json`; nada foi escrito |
| `the Trivy Java database is truncated` / `incomplete or damaged` | Download da base Java corrompido | Falha de infraestrutura do passo; ver capítulo 7 |
| `the pre-fetch of <artefato> failed` | Não foi possível reunir o candidato por digest | Conferir se o digest existe e se a assinatura e as attestations existem |
| Atestado `BLOCKED` | Algum gate não passou ou a conferência de emissor falhou | Ler `attestation.json` e o relatório de `promote` (seção `gates`) |
| `--resume needs a manual dispatch (LC-41)` | `--resume` fora de `workflow_dispatch` | Só por dispatch manual |

## 3.7 `inspect-dev.yml`: leitura independente de uma operação

**Propósito.** Só lê. Faz `reconcile --mode inspect --operation <op>` (leitura dirigida),
`reconcile --mode inspect` (geral, por descoberta de holds) e leituras independentes de
S3 (`GetObject`) e ECR (`DescribeImages`, `BatchGetImage`) do recibo, do evento
`COMPLETED`, dos estados dos membros e das tags `stable`
(`pipeline/scripts/inspect_dev_checks.py`, que recusa qualquer outra operação AWS).

Inputs (todos obrigatórios, string): `sha`, `window`, `config_sha256`, `operation`
(`op-promote-r<run>-a<tentativa>`), `release`, `unit`, `runtime_digest`, `dev_digest`,
`receipt_sha256`. **Permissões:** `contents: read`, `id-token: write`. **Timeout:** 210 min.
**Concorrência:** `factory-v2-destination-DEV`. **Ref:** `refs/heads/develop`.

**Artifact:** `factory-v2-dev-inspect-reports-r<run>-a<tentativa>` (90 dias), com cópias
**sanitizadas**: o passo `Sanitize the reports` troca identificadores por marcadores e falha
se restar algum (nada é publicado nesse caso).

**Veredito.** As duas leituras do `inspect` terminam com 0 e as três verificações
(`directed`, `general`, `records`) valem, nessa ordem.

## 3.8 `health-collect-dev.yml`: coleta de saúde, leituras sob guarda

**Propósito.** Coleta manual de saúde de DEV em três leituras, cada uma num processo, com
perfil e token próprios: (1) `plan` e (2) `reconcile --mode inspect`, ambos com a CLI no
mesmo processo sob o guarda `pipeline/scripts/health_collect_guard.py`; (3) o catálogo
lido pelas portas da composição (estados, `stable`, históricos de recibo e, só com o
vencedor do plano, aprovação e política de promoção). Cada leitura é uma fonte tipada do
coletor (`adapters/health_collection.py`; `pipeline/scripts/health_collect_sources.py`).

Inputs (todos obrigatórios, string, padrão vazio que falha na guarda): `sha`, `window`,
`config_sha256`. **Permissões:** `contents: read`, `id-token: write`. **Timeout:** 220 min.
**Concorrência:** `factory-v2-destination-DEV`. **Ref:** `refs/heads/develop`.

**O que o comentário do YAML afirma, e o que isso não é.** A role usada é a **mesma role
única de pipeline** do `promote-dev.yml`, que **pode escrever**. Nada no IAM ou na trust a
torna somente leitura. O comportamento de só leitura é propriedade do código e dos testes:
o guarda, instalado em cada processo de leitura antes de a CLI ser importada, recusa antes
da assinatura toda operação AWS fora da lista medida de leituras.

O passo `Verdict` julga **só a coleta** (cada leitura completou e nenhum guarda recusou uma
operação). Ele não classifica, não julga saúde e não declara coerência. O código de saída
da CLI é um valor registrado da coleta, nunca o resultado de um passo.

**Artifact:** `factory-v2-dev-health-collect-reports-r<run>-a<tentativa>` (90 dias),
sanitizado como o do `inspect-dev`.

## 3.9 Workflows de conformidade (`ki08`, `ki10`, `ki11`)

Os três provam, contra S3 e ECR reais, o que o modelo de referência assume. Rodam só por
`workflow_dispatch`, com a role única de pipeline por OIDC, e só sobre a **janela
autorizada pelo Owner**. A ref precisa ser um branch (`refs/heads/*`; uma tag daria outro
*subject* e a trust da role o recusa). Cada um confere todas as variáveis de configuração
**antes** de pedir o token: valor ausente ou malformado para o job sem token e sem chamada
AWS. O que sai do job é um relatório mascarado; um relatório com resíduo não é gravado.

| Workflow | Runner | Inputs | Escreve em | Timeout | Artifact |
| --- | --- | --- | --- | --- | --- |
| `ki08-s3-conformance.yml` | `hosted/s3_conformance` | `sha`, `window` (`^[a-z0-9][a-z0-9-]{2,38}[a-z0-9]$`), `foundation_applied_at` (UTC `YYYY-MM-DDTHH:MM:SSZ`) | `runs/<janela>/` dos dois buckets de conformidade, limpa em `finally` | 120 min | `factory-v2-ki08-s3-conformance-r<run>-a<tentativa>` |
| `ki10-ecr-conformance.yml` | `hosted/ecr_conformance/run_conformance.py` | `sha`, `window` | só o repositório de conformidade; para leituras, o nome ausente; apaga só as imagens que criou | 90 min | `factory-v2-ki10-ecr-conformance-r<run>-a<tentativa>` |
| `ki11-ecr-model-conformance.yml` | `hosted/ecr_model_conformance/harness.py --backend real` | `sha`, `window` | cria e apaga só repositórios de teste sob o prefixo configurado | 160 min | `factory-v2-ki11-ecr-model-conformance-r<run>-a<tentativa>` |

Variáveis de repositório lidas (nomes): `ki08`: conta, role, bucket de teste, região de
teste e bucket de teste sem versionamento; `ki10`: conta, role, região, repositório de
conformidade e repositório ausente; `ki11`: conta, role, prefixo e região de teste.

**Aviso de exposição conhecido (comentado nos YAMLs).** O GitHub mostra o `env` de um passo
no cabeçalho do passo, antes de as máscaras existirem. No passo `Check the configuration`,
os identificadores de configuração (conta, região, nomes) aparecem no log. Credenciais
nunca.

**Diagnóstico.** `Verdict` é o último passo. Se falhar, baixar o relatório mascarado e ler
os cenários reprovados. Antes de tudo, conferir se a janela está autorizada: um dispatch
sem autorização do Owner não deve ocorrer.

## 3.10 `ci.yml`: suíte e arquitetura

Ver o capítulo 9. Resumo: `push` e `pull_request` em `develop`, `contents: read`, sem OIDC nem segredo,
Python 3.15. Desde a D59 §10 não é mais um job único: são três jobs de teste em paralelo (`light`: plano de
ids, `tests/architecture` e as duas suítes `hosted`; `unit`: `tests/` em 3 shards por módulo; `build`:
`build_tests/` em 2 shards, na instalação fixada, 20 minutos de limite cada) e o job `tests`, **com o nome
exato do check obrigatório** `Suite and architecture tests (Python 3.15)`, que roda depois de todos, com
`if: always()`, e **falha** se qualquer shard não terminou em `success` (falha, cancelamento, pulo ou ausência)
ou se os ids executados não forem exatamente os ids que a descoberta lista, cada um uma vez (5 minutos de
limite). O particionamento e a conferência de ids são do script `pipeline/scripts/ci_shard.py`; o contrato está
em `tests/contracts/test_ci_shards.py` e `tests/contracts/test_ci_timeout.py`. A proteção da `develop` continua
a mesma: exige só o check do agregador.

## 3.11 Mapa de leitura e escrita

| Recurso | Lido por | Escrito por |
| --- | --- | --- |
| Repositório Wolfi público, imagens `apko` e `melange` | `build-scan-publish-dev` | ninguém aqui |
| ECR `image-base-<membro>`: imagem por digest | `build` (read-back), `sign`, `register`, `approve-policy` (verificador), `promote`, `inspect`, `health` | `build` (publish) |
| ECR: referrers (assinatura e attestations) | `sign` (read-back), `approve-policy` e `promote` (verificador) | `sign` |
| ECR: tag `stable` | `promote`, `inspect`, `health` | `promote` |
| S3 de registros: Release | `approve-policy`, `promote`, `inspect`, `health` | `register` |
| S3 de registros: aprovação | `approve-policy`, `promote`, `inspect`, `health` | `approve-policy` |
| S3 de registros: recibos e estados | `approve-policy` (plano), `promote`, `inspect`, `health` | `promote` |
| Rekor público | `approve-policy` e `promote` (verificação) | `sign` |
| Artifacts do GitHub Actions | `sign` e `register` (do run de build), `approve-policy` (do run de build e dos runs do consumer smoke) | todos, ao fim |

O teste `tests/contracts/test_workflow_inventory.py` confere que cada job com
`id-token: write` está listado no inventário da CL-09 §10.6 e que os escritores de DEV estão
no mesmo grupo de concorrência. Um workflow novo com OIDC precisa entrar nesse inventário.

## 3.12 `cycle-dev.yml`: o ciclo DEV em um run (#179, cortes 1, 2, 3a e 3b; #239)

**Propósito.** Despacha, uma vez cada e em ordem, os workflows que já existem e espera o fim de cada um: build, scan e
publicação; assinatura (um run por unidade); registro da Release; consumer smoke (um run por unidade); aprovação por
política; promoção; leitura independente com a operação. Gera sozinho a janela, o `config_sha256` e o id do ciclo e
encadeia `build_run`, `release`, `digests`, `smoke_runs` e `operation` das saídas reais de cada run. Não aprova e não
promove: quem aprova e promove são os workflows que ele dispara, com os gates deles.

**Gatilho.** Só `workflow_dispatch`, em `develop`. Sem `schedule` neste corte.

| Input | Obrigatório | Regra |
| --- | --- | --- |
| `sha` | sim | 40 hex minúsculos, igual à cabeça de `develop` e ao `GITHUB_SHA` do run |
| `units` | sim | uma unidade do catálogo, ou de duas a quatro unidades inteiras separadas por espaço (um lote, uma Release); numa retomada, as unidades do ciclo retomado |
| `resume_run` | não (vazio por padrão) | o run de um ciclo anterior que parou, `<run>` ou `<run>-a<tentativa>`; vazio começa um ciclo novo (ver "Retomada (corte 3b)") |

**Permissões e identidade.** Topo: `contents: read`. Job: `actions: write` (despachar e ler runs e artifacts) e
`contents: read`. Sem `id-token`, sem role, sem AWS. Os workflows despachados não ganham `workflow_call` e continuam só
`workflow_dispatch` (regra V-6 da matriz de identidades). A função `cycle_orchestration` da matriz não precisa de classe
alguma da role.

**Concorrência.** Grupo próprio `factory-v2-cycle-DEV`, `cancel-in-progress: false`, fora do grupo do destino: o
orquestrador espera os runs que despacha sem segurar o grupo deles.

**O que gera.** `window` = `dev-v2-cycle-r<run>` (um ciclo, um id); `config_sha256` = SHA-256 do `dev.toml` que o passo
compartilhado do `promote-dev.yml` do commit escreve para essa janela, com as três variáveis do repositório (o runner as
mascara antes de imprimir qualquer coisa e nunca as grava; o cabeçalho do passo, porém, lista o `env:` antes de qualquer
código e uma variável de repositório não é segredo, então o log mostra as variáveis do repositório: ponto aberto, ver
abaixo); id do ciclo `op-cycle-r<run>-a<tentativa>`, novo a cada tentativa. Com os dois lados gerados no mesmo
ciclo, a igualdade do hash é verificação de integridade e não autorização: a autorização é a política.

**Regras.** O `sha` de cada passo é a cabeça da `develop` naquele instante, e só uma cabeça provada (ver "Continuidade
(corte 3a)"): se a `develop` avançar e o avanço não for provado, o ciclo para com `HOLD` (`DEVELOP_MOVED_*`). Cada passo só sai com as entradas obrigatórias do workflow real e passa pelo adaptador
(`cycle_actions_adapter.py`). A primeira falha, de qualquer run, é `HOLD`: nada depois é despachado, nada é pulado, nada é
repetido. Uma nova tentativa do mesmo run acha o build da primeira pelo título e para com `PRIOR_RUN_EXISTS` antes de
despachar; um ciclo que parou não é re-executado, é retomado (próxima seção).

**Correlação e prazo (corte 2).** O run da resposta do despacho é lido de volta e conferido por caminho, ramo, commit,
evento e título. Um título que ainda não é o renderizado do `run-name` é lido de novo dentro das tentativas do passo
(6 leituras, 10 s entre elas) e nunca é aceito: só diferença de título espera; qualquer outra diferença é recusa na
hora, e um título que não vem é `HOLD` `AMBIGUOUS` com os dois títulos no registro (`expected_title`, `observed_title`).
O prazo do ciclo é conferido antes de cada despacho e ao esperar um run. A falha de transporte ao baixar a evidência é
`HOLD` `ARTIFACT_TRANSPORT`; a listagem do artifact precisa dar o `digest` e o endereço assinado precisa ser do
armazenamento de artifacts, senão é `HOLD`. O runner roda com `python -I -B`.

**Continuidade (corte 3a).** O que as guardas amarram (lido nos workflows e na documentação do GitHub): o
`workflow_dispatch` roda o arquivo do ref informado (ramo ou tag, nunca um SHA solto), e os sete workflows filhos exigem
`sha == GITHUB_SHA`, a cabeça do ref no instante do despacho, e fazem o checkout desse `sha`. Logo não há como fixar o código
do ciclo no SHA antigo: os passos seguintes rodam no código da cabeça atual. `sign-dev`, `consumer-smoke-dev`,
`approve-policy-dev`, `promote-dev` e `independent-read-dev` exigem `refs/heads/develop`; o emissor do atestado fixa o
mesmo ref. `sign`, `release-register` e `approve-policy` leem o `head_sha` do run de build como `source_sha` do release, e a
leitura independente exige o `source_sha` igual ao `head_sha` do build, não ao `sha` do próprio passo. O `promote-dev` põe
no atestado o hash de `docs/engineering/contrato-composicao-cli-cl-09.md`, o `pyproject.toml` lê o `README.md`, e o runner
lê, do seu próprio checkout, o catálogo, os workflows e o `promote-dev.yml` do hash.

A regra: com a cabeça diferente da do passo anterior, o runner só continua se provar por API (`GET compare`, a partir do SHA
em que o ciclo começou) que (1) é avanço simples (`status` `ahead`, `behind_by` 0, base e merge base iguais ao SHA do ciclo;
depois de um primeiro avanço, a última cabeça aceita também é ancestral: sem reescrita); (2) a lista é inteira (a API mostra
no máximo 300 arquivos, então 300 ou mais é `HOLD`; os commits listados são exatamente `total_commits`, o último é a cabeça
nova, no máximo 50); e (3) todo caminho alterado, e o nome antigo de cada renomeação, está na lista fechada de caminhos
inertes: `docs/` (exceto o arquivo do contrato acima) e `AGENTS.md`, `CONTRIBUTING.md` e `CONTRIBUTORS.md` da raiz. Todo o
resto é consumido pela cadeia (workflows, `pipeline/`, `src/`, `policies/`, `tools/`, `infra/`, `hosted/`, os testes,
`README.md`, `pyproject.toml`, `setup.py`) e dá `HOLD`. Como a comparação é sempre com o SHA em que o ciclo começou, todo
passo rodou com os arquivos consumidos iguais aos que o runner leu. No máximo seis cabeças são aceitas por ciclo.

Códigos de `HOLD`: `DEVELOP_MOVED_NOT_READ` (comparação não lida ou de forma inesperada), `_NOT_AHEAD` (não é avanço
simples: reescrita, divergência, volta ao SHA inicial), `_TOO_LARGE` (mais de 50 commits), `_INCOMPLETE` (lista cortada ou que
não bate com o total), `_CONSUMED` (caminho fora da lista inerte; o registro traz até dez) e `_LIMIT` (sétimo avanço). O
registro traz `continuity`: o SHA inicial, o SHA do build e cada avanço aceito (base, cabeça, commits, arquivos, caminhos
inertes, cabeça anterior, estágio e motivo); em `HOLD`, `hold.evidence` traz os dados da comparação. O `source_sha` de um
release já registrado nunca muda: os passos depois do build o nomeiam como `source_sha`, e o adaptador o confere com o run
de build. Um avanço antes do build vale a mesma regra, e o build então é da cabeça nova.

O que não cobre: um push entre a leitura da cabeça e o despacho (o adaptador lê de novo, e os workflows recusam
`sha != GITHUB_SHA`), um consumidor de caminho inerte que a leitura do repositório não achou, e uma resposta maior que o
limite do leitor (4 MB), que é `HOLD` `DEVELOP_MOVED_NOT_READ`. O tempo: a comparação são no máximo duas leituras por avanço
aceito (até seis avanços), dentro do orçamento de 340 minutos, conferido antes de cada despacho.

**Retomada (corte 3b).** `resume_run` faz o run ser a continuação de um ciclo que parou (`HOLD`, falha, cancelado ou
estouro de tempo), a partir do último estágio que o runner **prova de novo**; não é um ciclo novo: mesma janela, mesmas
unidades, mesmo `config_sha256` e mesmo SHA inicial (que segue sendo a referência), com `op_id`, run e tentativa novos,
ligados ao original em `resumed_from` (entrada, run, tentativa, `op_id`, resultado, código do `HOLD`, SHA-256 do registro,
a cadeia de ciclos e o resumo `inherited`/`dispatched`). O título do run diz o que ele retoma (`... resume <run>`).

*O que lê (GET) e prova.* (1) O run anterior (workflow, ramo, evento, título com as unidades e o SHA, conclusão retomável)
e o artifact do registro, com o hash do zip igual ao `digest` da listagem; repositório, workflow, janela, unidades e SHA do
registro têm de ser os desta retomada, o `config_sha256` é recalculado das variáveis, e os estágios do registro têm de ser
um prefixo da cadeia, na ordem. (2) O SHA desta retomada: é o inicial ou um avanço inerte provado dele (a regra do 3a), e a
última cabeça do registro é ancestral dele. (3) Para **cada** estágio da cadeia, os runs com o título dele (uma listagem,
não só o run do registro): tem de ser um só, o do registro, de um SHA que o ciclo aceitou; ele é relido (workflow, ramo,
SHA, evento, título, ids e hora de criação dentro da janela do ciclo) e a chave do passo (`step_sha256`) é **recalculada**
dos valores que a retomada lê (digests do `publish-evidence` do build, release, runs das assinaturas e dos smokes,
operação da promoção) e tem de ser igual à gravada. Só um run `success` que passou em tudo é herdado, e o novo registro
guarda a prova (`proof`). Um estágio gravado como `success` que a leitura contradiz é `HOLD`; o registro nunca é a prova.

*O que decide.* Estágio sem run: é despachado, uma vez, pelo mesmo caminho do ciclo novo (mesmas guardas e adaptador, que
recusa título que já tem run). Run vivo ou não lido: `HOLD`, nunca despacho por cima (`STAGE_IN_FLIGHT`, `STAGE_NOT_READ`).
Run falho: a política da #243 (`cycle_retry_policy`) decide pela causa que a API prova (conclusão do run, dos jobs e dos passos:
`cycle_failure_evidence`), pelo efeito (`classify` do adaptador: `NONE` só com o job de escrita listado e que não começou) e
pelas tentativas (`retried_runs`). `RETRY` (causa transitória, efeito `NONE`) despacha o mesmo passo de novo, em qualquer estágio
menos o `promote`; `REMEDIATE` com `RECONCILE` despacha de novo só `register` e `approve` (create-once: o próprio run relê antes de
escrever); o resto, e toda causa não provada, é `HOLD`: `RETRY_NOT_AUTHORIZED`, `RECONCILE_NOT_AVAILABLE`, `PROMOTE_NOT_REDISPATCHED`,
com a classe, o efeito e o motivo no registro (`decisions`). Nada create-once se repete: o `promote` não é despachado se existir um run com o
título da Release dele (nem uma promoção da mesma Release com outro título ou janela, `PROMOTE_BY_OTHER_PATH`), nem se um
despacho anterior dele ficou sem resposta (`PROMOTE_UNSETTLED`); antes de despachá-lo, a retomada confere que build,
assinaturas, registro, smokes e aprovação estão provados. Um despacho sem resposta que não deixou run só é lido de novo 300 s
depois que o run anterior terminou (`RESUME_DISPATCH_UNSETTLED`); um run sem registro só é adotado se for o único com o
título, do SHA e da janela do ciclo.

*Idempotência.* Retomar duas vezes o mesmo ciclo dá `RESUME_EXISTS` (a primeira retomada, viva ou com registro, é achada pelo
título; retome o último run, não o primeiro); um run de retomada não é re-executado (`RESUME_RERUN`); no máximo
`max_attempts` da política da #243 (3) runs de ciclo por janela, o original incluído (`RESUME_LIMIT`). Um ciclo completo
retomado herda os sete estágios e não despacha nada.

Códigos de `HOLD` da retomada: `RESUME_INPUT`, `_RERUN`, `_EXISTS`, `_LIMIT`, `_PRIOR_NOT_READ`, `_PRIOR_IN_FLIGHT`,
`_PRIOR_IDENTITY`, `_PRIOR_NOT_RESUMABLE`, `_RECORD_MISSING`, `_RECORD_UNREADABLE`, `_RECORD_INVALID`, `_NOT_THE_SAME_CYCLE`,
`_STAGE_DIVERGED`, `_KEY_MISMATCH`, `_DISPATCH_UNSETTLED`, `_RUNS_NOT_READ`, `_PLAN_MISMATCH`; `STAGE_IN_FLIGHT`,
`STAGE_NOT_READ`, `STAGE_RUNS_NOT_READ`, `STAGE_RUN_AMBIGUOUS`, `STAGE_RUN_NOT_ADOPTABLE`, `STAGE_RUN_NOT_OF_THE_CYCLE`,
`RETRY_NOT_AUTHORIZED`, `RECONCILE_NOT_AVAILABLE`, `PROMOTE_NOT_REDISPATCHED`, `BUDGET_HOLD`, `PROMOTE_BY_OTHER_PATH`, `PROMOTE_UNSETTLED`, `PROMOTE_DEPENDENCY_MISSING`.

*O que não cobre.* O destino: a retomada lê runs e a evidência deles, nunca o destino; a leitura independente é o estágio que
o lê. A causa de uma falha (o log). Um run perdido que a listagem já não mostra. O autorizador continua só dizendo sim dentro
de `cycle-dev.yml` em `develop`, para o SHA e o `source_sha` que o estado do runner prova; a retomada não o muda.

**Artifact.** `cycle-dev-record-r<run>-a<tentativa>` (90 dias): `cycle-record.json`, só identificadores (ids e endereços
dos runs, unidades, janela, hash da configuração, a cadeia de SHAs, resultado e, se houve, o `HOLD` com os dados dele). Numa
retomada, cada estágio traz `origin` (`INHERITED` com a prova, `DISPATCHED`, `CARRIED` ou `OBSERVED` quando parou nele).

**O job `hom`: a continuação automática do ciclo na HOM (#367; implementado e desligado).** Depois do job `cycle`
(`needs: cycle`), o job `hom` ("Continue the cycle in HOM") roda só se todas estas condições valem: ref protegida,
tentativa 1, `inputs.decision` não vazio (isto é, o ciclo veio de uma decisão do `cycle-schedule.yml`) e
`vars.CYCLE_HOM_ENABLED == 'true'`. As permissões são `actions: write` e `contents: read`, sem `id-token`; o job tem
limite de 200 minutos e `continue-on-error: true`, porque o resultado DEV já está selado e a HOM registra o próprio
desfecho. Ele instala o núcleo fixado no SHA do run e roda `pipeline/scripts/cycle_hom.py` em três passos: `prepare`
(autentica o resultado DEV e planeja a aprovação HOM), `approve` (despacha `approve-policy-hom.yml` e verifica) e
`promote` (despacha `promote-hom.yml` e autentica a leitura independente). Entre os passos persiste três artifacts,
todos com retenção de 90 dias: a intenção de aprovação (`cycle-hom-approval-intent-r<run>-a<tentativa>`), a intenção de
promoção com o recibo da aprovação (`cycle-hom-promotion-intent-r<run>-a<tentativa>`) e o resultado
(`cycle-hom-result-r<run>-a<tentativa>`, também após falha). **Estado:** a variável `CYCLE_HOM_ENABLED` não existe entre as
19 variáveis do repositório (lidas por GET em 04/12). O job fica pulado. Até essa leitura, nenhum run automático da HOM havia sido executado.
A autonomia da HOM não está comprovada.

**Estado do agendamento (lido por GET em 04/12).** O primeiro ciclo DEV saudável iniciado por `schedule` é o run
`47326670728` do `cycle-dev.yml` (tentativa 1, `success`, sobre a `develop` `dc9bfeea`, unidade `go1-26`, criado em
04/12 às 11:36Z): ele foi despachado pelo run `47326424705` do `cycle-schedule.yml` (evento `schedule`, `success`), e o
`cycle-record.json` do artifact `cycle-dev-record-r47326670728-a1` traz `outcome: COMPLETE` e `hold: null`, com os sete
estágios (build, sign, register, consumer_smoke, approve, promote e independent_read). O ciclo anterior iniciado por
`schedule` (`47116874152`, 03/12) terminou em `failure`. Não prova HOM: esse run é de `dc9bfeea`, anterior ao #367 (`b31cfa20`), e a lista de jobs dele tem só `Run the DEV cycle`.

**O que não faz.** Não escolhe unidades (isso é o seletor da #216), não segue a `develop` além de um avanço que não prova, não
reexecuta um estágio falho (3b: a política não autoriza nenhuma causa hoje), não liga `schedule` (3c), não lê o destino. O adaptador real foi exercitado só contra respostas simuladas até a primeira
execução real (a primeira deu `HOLD` na correlação do build, corrigida no corte 2).

**Ponto aberto: variáveis no log.** `${{ toJSON(vars) }}` no `env:` do passo `Run the cycle` faz o cabeçalho do log listar
todas as variáveis do repositório (conta, role, buckets e outras), porque o valor chega ao job só por expressão e o log
imprime o `env:` antes de qualquer máscara. Nenhum texto deste workflow fecha isso sem alterar a regra V-5 do verificador
de identidade; é item próprio (o repositório é privado e nada disso vai ao registro).

**Diagnóstico.** `gh run view <id> --log-failed` mostra o `HOLD`; o registro do ciclo diz o estágio, o código e o run.

## 3.13 `cycle-schedule.yml`: o avaliador de agendamento do ciclo e o despacho do ciclo elegível (#179, corte 3c-1; #239)

**Propósito.** Decide, para cada unidade do catálogo (ou a lista pedida), se um ciclo é necessário, **antes** de qualquer
coisa o iniciar. É a autoridade de disparo, não uma segunda implementação do ciclo: `cycle-dev.yml` continua dono dos sete
estágios. O job `evaluate` **só avalia**: lê (GET) e grava um registro de decisão. O job `dispatch` (`cycle_runner.py
dispatch-scheduled`) despacha o ciclo `ELIGIBLE` quando o evento é `schedule` e `CYCLE_DEV_SCHEDULE_ENABLED` é `true`,
ou no despacho manual com `execute_selected`; o primeiro despacho agendado real está descrito na seção 3.1. Esta seção
descreve em detalhe o job `evaluate`; os passos do job `dispatch` não foram relidos linha a linha neste guia. Desde o corte 3c-2 o workflow também roda no gatilho `schedule` (dois horários por
dia, seção "O gatilho agendado" abaixo). No `schedule`, o job `evaluate` roda sempre em `evaluate`; o job `dispatch` só roda quando a
variável `CYCLE_DEV_SCHEDULE_ENABLED` do repositório é `true` (o `if` do job e a guarda `Check dispatch authority` repetem a condição). O cron não substitui a detecção de mudança: o cron só chama
esta avaliação.

**Gatilho.** `workflow_dispatch` e `schedule`, os dois só em `develop` (ver "O gatilho agendado"). Os inputs abaixo são do despacho manual; o evento `schedule` não tem inputs.

| Input | Obrigatório | Regra |
| --- | --- | --- |
| `sha` | sim | 40 hex minúsculos, igual à cabeça de `develop` e ao `GITHUB_SHA` do run; se `develop` andou, todas as unidades dão `HOLD` |
| `mode` | sim (padrão `evaluate`) | só `evaluate`; qualquer outro valor é recusado no guarda e no script (saída 2) |
| `units` | não (vazio) | vazio avalia o catálogo todo; ou até 16 unidades separadas por um espaço; texto fora da forma vira `HOLD` `INPUT_INVALID` no registro |
| `expected_interval_minutes` | não (`120`) | intervalo esperado para o diagnóstico de atraso da avaliação manual (5 a 10080) |

**Permissões e identidade.** Topo: `contents: read`. Job `evaluate`: `actions: read` e `contents: read`. Sem `actions: write`, sem
`id-token`, sem role, sem AWS, sem variável do repositório (não usa `vars` nem `toJSON(vars)`: o `env:` do passo
carrega só o `GITHUB_TOKEN`). Com `actions: read` o run lê runs, artifacts e conteúdo e **não pode despachar, escrever nem
cancelar**. O leitor é o `HttpReader` do adaptador (só `get`) e o download de artifact é o do runner do ciclo (só GET);
o módulo não nomeia nenhum transporte que escreve (o teste confere). A função `cycle_schedule_evaluation` da matriz de
identidades não precisa de classe alguma da role. O job `dispatch` é outro: tem `actions: write` e `contents: read`, lê
`vars.CYCLE_DEV_SCHEDULE_ENABLED` e despacha `cycle-dev.yml` e, no `schedule`, `mechanical-update-open.yml`. Grupo de concorrência próprio, sem cancelar em andamento.

**A fonte de "um ciclo é necessário".** O resolvedor do plano (`execution_plan.plan`) pede os fatos `release`, `scan` e
`block`, que só o observador lê, do S3 e do ECR: sem AWS ele dá `INSUFFICIENT_INFORMATION`. O que se lê **sem AWS** e já é a
definição da base de uma unidade no plano: os fatos materiais (`cycle_facts.material_facts`: `source`, `components`,
`reevaluation`) e a política de promoção (`policies/promotion/DEV.json`). O avaliador calcula essa base na cabeça de
`develop` (do checkout) e no commit que o último ciclo `COMPLETE` da unidade construiu (`continuity.build_sha` do registro
`cycle-dev-record-*`; o conteúdo desse commit sai por GET, com o id git de cada arquivo conferido) e as compara: igual,
`NO_CHANGE`; diferente, `ELIGIBLE` com `SOURCE_CHANGED`, `COMPONENTS_CHANGED`, `REEVALUATION_CHANGED` ou `POLICY_CHANGED`.
Sem linha de base, ou qualquer leitura que não se prova, é `HOLD`.

**A linha de base e a sua idade (cortes 3c-1b e 3c-1c).** Os registros `cycle-dev-record-*` ficam 90 dias, e uma unidade que
não muda perde a sua linha de base. **O que a documentação do GitHub diz (fato):** "By default, GitHub stores build logs and
artifacts for 90 days" (artifacts e logs; em organização, "retained for 90 days before they are automatically deleted"); o
esquema REST do artifact tem `expired` (booleano) e `expires_at`, e a página de retenção manda ler `expires_at` para saber a data
em que o artifact "is scheduled to be deleted"; a documentação **não diz** o que o `expired` significa além do esquema, **nem**
se um artifact vencido continua nas listagens (as duas listagens só dizem "Lists all artifacts"); runs de workflow seguem a
retenção da organização a partir de 1º de outubro de 2026 (antes, mais de 400 dias), e "when a workflow run is deleted all
artifacts associated with the run are also deleted". **O que os dados reais mostram:** os artifacts deste repositório vencem 90
dias depois de criados (`expires_at` menos `created_at`) e nenhum dos 206 listados está `expired: true`; os runs de ciclo reais
têm um dia. **O que isso não prova:** que um artifact vencido continue listado com `expired: true` aos 90 dias. Por isso o
avaliador decide só pelo que as listagens provam. Uma unidade sem registro `COMPLETE` legível é `NO_BASELINE` (estrutural), **a
menos que** a listagem de runs de `cycle-dev.yml` tenha um run `COMPLETE`-candidato da unidade (concluído em `success`: um ciclo
que não completou nunca conclui assim) que perdeu o registro: o artifact dele está listado com `expired` **exatamente** `true`,
ou o run tem a idade da retenção (90 dias) e o artifact dele não está listado. Então é `BASELINE_EXPIRED` (estrutural), com a
idade desse run (`baseline_age_days`), `retention_days` e a evidência (`ARTIFACT_EXPIRED_FLAG` ou `RUN_OLDER_THAN_RETENTION`);
nenhum registro é baixado. Um run que nem aparece mais na listagem (a retenção do run também venceu) não é visto, e o estado
honesto é `NO_BASELINE`. Um run mais novo que a retenção sem o artifact, uma resposta de artifacts ilegível, um artifact repetido
ou com `expired` que não é booleano continuam `CYCLE_RECORD_NOT_READ` (indeterminado, run vermelho). Uma linha de base ainda
legível mais velha que `--max-baseline-age-days` (padrão 80, de 1 a 89) é **sinalizada** (`baseline_age_days` e `baseline_aging`
na unidade, `baselines_aging` no veredito, um `::warning::` no log) e a unidade é decidida como sempre; a sinalização não decide
nada. **O que uma unidade sem linha de base pode fazer (por exemplo, virar `ELIGIBLE` para criar a primeira) é decisão do Owner**,
não do script.

**A tabela dos bloqueios estruturais, por par (corte 3c-1c).** `NO_BASELINE`, `BASELINE_EXPIRED` e `ROUTE_GATE_REFUSED` só são
estruturais (verde, sem efeito) para os **pares (unidade, código) conhecidos**, numa tabela fechada, versionada e revisável em PR:
`pipeline/cycle-schedule-structural.json` (fora de `policies/`, que é um conjunto fechado). Hoje: `NO_BASELINE` para go1-27, java25, nodejs22, nodejs26 e python3-15 (conferido por GET: os runs de `cycle-dev.yml` são todos da python3-13), e o par
**permanente** `BASELINE_EXPIRED` para as seis unidades com baseline por evidência (dotnet10, go1-25, go1-26, java21, nodejs24 e python3-14; seus pares `NO_BASELINE` saíram
quando elas ganharam a entrada em `pipeline/cycle-baselines.json`, abaixo). `ROUTE_GATE_REFUSED` de dotnet10 e nodejs22, que a tabela tinha até o run 45338603924, saiu porque a causa foi resolvida
(a declaração de origens abaixo); as duas unidades passam para o bloqueio seguinte, `NO_BASELINE`, e um par da tabela que passou para
outro bloqueio estrutural é informado em `structural_cleared`. Um par fora da tabela (uma unidade nova, ou uma
linha de base que venceu) é `HOLD` indeterminado `STRUCTURAL_PAIR_UNKNOWN`, com o par (`pair_code`): run **vermelho**, para uma
pessoa olhar e, se for o caso, acrescentar o par por PR. Uma tabela ausente, ilegível, com chave duplicada ou fora da forma
fechada (chaves exatas, código da lista fechada, pares únicos e em ordem) é `HOLD` `STRUCTURAL_TABLE_NOT_READ`, e nada é estrutural.
Um par da tabela cuja unidade passou do bloqueio é informado (`structural_cleared`, e um `::notice::` pedindo para tirar o par),
sem erro; os pares de unidades que o run não avaliou ficam à parte (`structural_not_evaluated`). A tabela e o sha256 dela entram no
registro (`structural_table`); um teste fixa o conteúdo e o hash, de modo que qualquer edição da tabela é uma edição revisada.

**A segunda fonte de necessidade (#239, D59 §7; `pipeline/scripts/cycle_necessity.py`).** A base material de uma unidade não vê o
que o mundo mudou sob o mesmo commit (o Wolfi construiu um pacote novo, o fornecedor lançou um runtime novo). Uma unidade com linha de base e
base inalterada é, por isso, comparada também com as **fontes oficiais** (nenhum dado de terceiro, nenhum agregador de ciclo de vida):
(1) **Wolfi**: as versões do SBOM SPDX do build da linha de base (artifact `sbom-and-build-inputs-<tentativa>` do run de build do último
ciclo `COMPLETE`, conferido pelo digest da listagem e com o SBOM de cada membro e arquitetura) contra o `APKINDEX.tar.gz` oficial de
`packages.wolfi.dev` (`x86_64` e `aarch64`), cuja **assinatura é verificada** com a chave pública que o repositório já fixa
(`pipeline/melange/keys/wolfi-signing.rsa.pub`, a mesma de que o melange depende); um índice cujo pacote mais novo tem mais de 7 dias é
recusado (uma assinatura não carrega tempo; um índice antigo reenviado não pode ler como "nada novo"); a ordem das versões é a do apk-tools;
(2) **fornecedor**, para os pacotes da Factory de uma rota: Node, o `SHASUMS256.txt` assinado de `latest-vNN.x` verificado com as chaves fixadas
pelo `verify-release.sh` do repositório; .NET, o `releases.json` oficial do canal lido de **dois canais oficiais que precisam concordar**
(builds.dotnet.microsoft.com e o repositório dotnet/core; o arquivo da Microsoft nomeia uma assinatura PKCS#7 que este módulo **não**
verifica, e o registro diz isso). O pino é a versão da receita melange. Versão disponível maior que a da linha de base é `ELIGIBLE`
com `WOLFI_CHANGED` ou `UPSTREAM_CHANGED` e a evidência (cada leitura com origem, instante UTC e SHA-256); fonte ilegível, sem verificação,
ambígua, que discorda da gêmea, ou pacote que o índice não conhece é `HOLD` indeterminado (`WOLFI_INDEX_NOT_READ`, `WOLFI_SOURCE_AMBIGUOUS`,
`NECESSITY_BASELINE_NOT_READ`, `UPSTREAM_NOT_READ`, `UPSTREAM_SOURCES_DISAGREE`, `UPSTREAM_UNSUPPORTED`), nunca `NO_CHANGE` nem `ELIGIBLE`. Cada
leitura conta no orçamento de 400 requisições e respeita o prazo de 600 s. Uma unidade cuja base mudou já é `ELIGIBLE` e não lê as
oficiais. **Para uma rota**, `UPSTREAM_CHANGED` diz que o pino está atrás do fornecedor: o ciclo constrói o pino, então o pino anda primeiro (a
atualização mecânica); o registro traz o pinado e o disponível. Por isso a linha da unidade traz `action`: `CYCLE` (um ciclo é necessário) ou
`PIN_UPDATE_REQUEST` (só o fornecedor está à frente do pino: nenhum ciclo adianta, ele reconstruiria o mesmo pino a cada janela). Um pedido de
pino **não está em `eligible`**: está em `pin_updates` (unidade, pacotes com pinado e disponível, `dedup_key`), com chave **sem a janela** (a
mesma oferta é o mesmo pedido até o pino andar; outra versão oferecida é outro pedido); uma unidade que precisa de ciclo e também de pino está
nas duas listas. Sob um veredito `HOLD`, `pin_updates` é informação (`pin_updates_not_actionable`), como `eligible`. Um pedido de pino **não gasta o slot de unidade ativa** (`max_active_units`), não vira `BUDGET_ACTIVE_UNITS` e não é `DEFERRED` por um ciclo vivo, para não esfomear o ciclo de outra unidade; os bloqueios da avaliação continuam valendo para ele. Com só pedidos de pino o veredito é `ELIGIBLE` com `eligible` vazio: **nenhum ciclo é necessário** (o texto do veredito e o resumo do run dizem; um valor de veredito próprio fica para o corte 3c-3, que lê as duas listas). O resumo do run mostra a `action` de cada unidade e os pedidos de pino. O pedido não autoriza
a troca de pino: a atualização mecânica e os gates dela decidem. **A janela do índice**: o índice do Wolfi aceito tem o pacote mais novo com
até 7 dias (`index_window_days` na linha e `max_age_days` em cada leitura); o `NO_CHANGE` diz "lido agora" **dentro dessa janela**, e um pacote
que o Wolfi publicou depois do último build do índice não é visto. O que não cobre: dependência nova que não está no SBOM da linha de base,
linha do fornecedor diferente da pinada, vulnerabilidades (é o scan) e a assinatura do arquivo .NET. **Requisito registrado, não implementado
aqui:** o `.p7s` da Microsoft é verificável (CMS com a raiz DigiCert Trusted Root G4, assinante Microsoft Corporation, `OU=.NET Release`, medido
com `openssl` na revisão do #283); o arquivo do repositório `dotnet/core` não leva o campo de assinatura e lê o ramo `main`, então os dois
canais concordam na versão, não nos bytes assinados. Isso basta para o sinal de necessidade; **antes de a #218 agir sobre o .NET** a assinatura
deve ser verificada com a raiz fixada, e uma divergência passageira entre os canais, que hoje dá `HOLD` vermelho, deve ser tratada.

**O baseline por evidência (#239, D59 §7, D60 §10; `pipeline/scripts/cycle_baseline.py`, `cycle_baseline_produce.py`, `pipeline/cycle-baselines.json`).**
O avaliador compara a base do head com a base do **baseline** da unidade, que é o último registro de ciclo `COMPLETE`: um artifact de run, que
expira com a retenção. Uma unidade que nunca teve esse ciclo (ou cujo registro sumiu) é `NO_BASELINE` e o cron não decide nada para ela. Para
essa unidade, e só para ela, o baseline pode ser uma **evidência real** guardada no repositório, uma entrada por unidade, com **três evidências,
todas obrigatórias**: (a) o **registro create-once da release** (o SHA-256 dos bytes que a leitura independente encontrou); (b) a **leitura
independente do destino**: a release, os digests dos membros, exatamente `{unidade, unidade-dev}`, e o `stable` da unidade em DEV, que tem de
ser os mesmos digests; (c) o **SHA-256 do SBOM atestado do build** e o conjunto de pacotes Wolfi dele (com o hash da lista), para o baseline não
depender do artifact que expira. **A regra do baseline não é uma escolha por unidade:** a candidata é a release para a qual o `stable` da unidade
aponta em DEV; faltando qualquer das três evidências, a unidade continua `NO_BASELINE`, e uma tag stable sozinha nunca basta (D59).

O avaliador lê o arquivo do **checkout do commit avaliado** (o `contents: read` que já tem; nenhuma IAM, AWS, segredo ou workflow novos, e **nenhum tipo de requisição novo**: cada unidade que usa evidência gasta cerca de 12 requisições a mais, as da leitura da base no commit do build, dentro das 400 do orçamento),
uma vez, no molde da tabela estrutural. **Falha fechada, por unidade:** arquivo ausente, fora do esquema ou com chave repetida é o `HOLD`
`BASELINE_EVIDENCE_NOT_READ` das unidades que precisam dele; uma entrada fora da forma (membros que não são a unidade e o `-dev`, `stable` diferente
do digest da release, release que não é do run de build, lista de pacotes que não confere com o hash, evidência faltando) é o mesmo `HOLD` só da
unidade dela; uma unidade sem entrada segue `NO_BASELINE`. **Nunca `NO_CHANGE` nem `ELIGIBLE` por evidência malformada.** Uma entrada mais velha que
a idade permitida é `BASELINE_EXPIRED`: a idade permitida é a **menor** entre o `max_age_days` do arquivo e o `max_baseline_age_days` do avaliador (80, no
máximo 89), contada **da leitura independente** (`independent_read.completed_at`), não do build; o registro diz as três (`max_age_days`,
`effective_max_age_days`, `age_counted_from`). Um instante da leitura **além de agora mais um dia** nunca venceria e é `HOLD` da unidade
(`BASELINE_EVIDENCE_NOT_READ`), no avaliador e no produtor. **Um registro de ciclo `COMPLETE` legível sempre vence a
evidência** (as duas nunca se somam), um ciclo em andamento ou aberto em `HOLD` é o estado da unidade, e a evidência só entra no lugar de um
registro que sumiu; quando entra no lugar de um registro expirado, a linha da unidade diz isso (`baseline.replaces`: o código, a execução, a idade e o motivo). O registro do avaliador traz `baselines` (o arquivo, o hash, a idade declarada e o estado de cada entrada: `USED`, `VALID`,
`EXPIRED`, `INVALID`) e, na linha da unidade, `baseline.source: EVIDENCE`. **Não prova** que o registro da release, o destino ou o SBOM sejam,
agora, o que a entrada diz: ela vem dos relatórios de uma leitura independente e do SBOM do build quando foi produzida, e o avaliador não tem AWS.
O produtor `cycle_baseline_produce.py` é **offline** (sem rede nem nuvem): `entry` monta a entrada do relatório da leitura independente
(`independent-read-dev.yml`) e do artifact do SBOM do build, **que tem de ser o do build da release**: o `validated-index.json` de cada membro carrega o digest do
membro e o das plataformas (os mesmos que a leitura independente viu) e o SHA-256 dos três arquivos de SBOM, e o produtor recusa o SBOM em que um deles
não bate (um SBOM de outro build, de outra imagem ou com um pacote editado); o `--sbom-digest` (o digest da listagem do artifact) é obrigatório; e recusa o que não é completo e coerente; `merge` põe a entrada no arquivo, em ordem; `verify` **recalcula** cada entrada do arquivo a partir dos artifacts e falha se uma não for a que o arquivo traz, para que um PR que mude o arquivo possa prová-lo. Hoje o arquivo tem as entradas **reais** de seis unidades: **go1-26** (`r44981190456-a1`), **dotnet10** (`r45119998752-a1`) e **nodejs24** (`r44453233335-a1`),
das provas, e **go1-25** (`r43077803316-a1`), **python3-14** (`r43079769916-a1`) e **java21** (`r43074218085-a1`), da cadeia de 11/11, cada uma de uma leitura
independente em modo de observação (`PROMOTED`) e do SBOM do build da própria release, provadas pelo `verify` e fixadas em teste com os artifacts reais
(`build_tests/baseline_real`); as outras (java25, nodejs22, nodejs26, go1-27 e python3-15) precisam de um ciclo novo (nenhuma tem release promovida). O arquivo **decide elegibilidade como a tabela estrutural**: fica fora da
allowlist da #218, e ele e a tabela são caminhos protegidos do gate (#290).

**A base no commit do baseline, e o documento de pedidos de reavaliação.** A base de uma unidade no commit do baseline inclui o hash dos pedidos de uma
nova avaliação (`pipeline/reevaluation.json`). As releases da cadeia de 11/11 foram construídas **antes** desse arquivo existir: sem tratamento, a base delas
no commit do baseline seria `FACTS_NOT_READ` (`POLICY_ABSENT`), um `HOLD` vermelho por falta de um arquivo que não existia (foi o achado da avaliação real com as
entradas de go1-25, java21 e python3-14). Um 404 desse arquivo num commit de baseline é lido como **nenhum pedido** somente quando o commit é **provado
ancestral** do que introduziu o arquivo (`REEVALUATION_INTRODUCED`, uma requisição de comparação, uma vez por commit); o arquivo do head, a ausência em qualquer outro commit,
um arquivo que existe e não se lê e uma comparação que não se lê continuam estritos (`HOLD`): a resposta tem de ser HTTP 200, tem de ser **sobre os dois commits pedidos** (`base_commit` e `merge_base_commit` são o commit do baseline, e `url` e `html_url`
terminam na comparação pedida) e o corpo tem de concordar com o `status`: só `ahead` (`ahead_by` maior que zero, `behind_by` zero, e o commit do baseline não é o
próprio introdutor) prova um ancestral; `identical` é o próprio introdutor, que **tem** o arquivo, e para qualquer outro commit contradiz o pedido. Uma resposta que
contradiz o pedido ou a si mesma, e uma falha de transporte, são `COMPARISON_NOT_READ`. Entra em `does_not_prove`.

**Quando cada entrada vence, e o que fazer antes.** A idade de uma entrada conta da leitura independente (`independent_read.completed_at`) e o limite
são 80 dias (a menor entre o `max_age_days` do arquivo e o `max_baseline_age_days` do avaliador): a entrada vale até o dia 80 e **no dia 81 é
`BASELINE_EXPIRED`** (`source: EVIDENCE`). Esse vencimento é um **bloqueio estrutural verde**: cada unidade com entrada tem na tabela estrutural o par
**permanente** `BASELINE_EXPIRED`, entregue na mesma mudança da entrada (um teste exige o par para toda unidade do arquivo, e esse par, enquanto a
unidade tem evidência, não é "par velho" em `structural_cleared`). Sem o par, o dia 81 seria o `STRUCTURAL_PAIR_UNKNOWN` vermelho e derrubaria o cron
de todas as unidades. **Dez dias antes** (dia 70) o log traz um `::warning::` verde (`baselines_aging`, com `source: EVIDENCE` e `expires_in_days`): é o dia
de renovar. **O aviso não acaba no dia 81:** em **todo run**, enquanto a entrada continuar vencida, o log traz um `::warning::` verde (a idade e o limite) e o
veredito traz a lista `baselines_expired` (unidade, release, idade e limite); o resumo diário (#220) não lê o veredito do agendamento. O aviso (de vencimento e de antecedência) sai também em um run **vermelho** por outra causa (um ciclo
preso, um CI que não está verde), antes do erro, com o mesmo código de saída; e a lista traz a unidade cuja entrada está vencida **mesmo com um ciclo dela em andamento**
ou com outro `HOLD` (a idade da entrada não é a decisão sobre o ciclo), exceto a unidade que um registro legível decidiu. O par permanente nunca é "par velho"
enquanto a unidade tem entrada no arquivo. **Renovar** é uma **nova leitura independente por D54** (um dispatch único de `independent-read-dev.yml`, em modo de observação, com registro
prévio) mais o produtor offline: enquanto o SBOM do build estiver vivo o produtor usa o artifact; depois que ele expira, usa o **mesmo SBOM**, que é imutável
e está guardado em `build_tests/baseline_real/<unidade>/sbom.zip` (o `sbom.sha256` da entrada não muda). A entrada nova entra por PR revisado, com o relatório
novo nos fixtures e o `verify` passando: **toda** entrada do arquivo exige os fixtures e o `verify` na CI. Se o `stable` da unidade mudou, a entrada nova é da
release nova (o relatório mostra), e o SBOM é o do build dela.

| Unidade | Release | Leitura independente | Avisa a partir de (dia 70) | Vence (primeira avaliação, dia 81) | O SBOM do build expira |
|---|---|---|---|---|---|
| nodejs24 | `r44453233335-a1` | 2026-11-19 03:57Z | 2027-01-28 | 2027-02-08 | 2027-02-17 |
| go1-26 | `r44981190456-a1` | 2026-11-22 15:03Z | 2027-01-31 | 2027-02-11 | 2027-02-20 |
| dotnet10 | `r45119998752-a1` | 2026-11-23 06:09Z | 2027-02-01 | 2027-02-12 | 2027-02-21 |
| go1-25 | `r43077803316-a1` | 2026-11-26 05:33Z | 2027-02-04 | 2027-02-15 | **2027-02-09** |
| java21 | `r43074218085-a1` | 2026-11-26 05:39Z | 2027-02-04 | 2027-02-15 | **2027-02-09** |
| python3-14 | `r43079769916-a1` | 2026-11-26 05:36Z | 2027-02-04 | 2027-02-15 | **2027-02-09** |

O `verify` sobre os artifacts do GitHub só é possível até o SBOM do build expirar (o das três de 11/11 expira antes de elas vencerem, em 2027-02-09); depois a prova
é a dos fixtures, que são os mesmos bytes. **As entradas de go1-25, java21 e python3-14 têm de ser renovadas antes de 2027-02-09**, quando os SBOMs expiram (a de
2027-02-15 ainda valeria): a renovação nasce, então, com a âncora do digest da listagem lido por GET, e não só com os bytes dos fixtures.

**A política na base de uma unidade.** O hash `policy` da base de uma unidade é o da **projeção** da política de promoção sobre ela (os campos
globais `policy`, `schema_version`, `environment`, `enabled`, `soak_hours` e a entrada da própria unidade), e não o do arquivo inteiro: uma unidade
nova que entra em `policies/promotion/DEV.json` (uma família nova do catálogo) não é mais `POLICY_CHANGED` para as outras (o cron 45695432888 deu
python3-13 `ELIGIBLE` por isso). O arquivo continua validado **inteiro** (forma, unidades do catálogo, membros): uma política ilegível ou uma entrada
malformada de outra unidade segue `POLICY_NOT_READ`.

**Retirada declarada (F1 da #31).** A `go1-25` tem retirada declarada pela P2.1 da OD-R140 (#36/7594327722): o suporte do upstream acabou em 2026-08-19 e a saída foi ratificada pelo Owner. Ela sai de
`policies/promotion/DEV.json` (nenhuma promoção a elege), e a base da unidade deixa de ter entrada de política. A unidade **não** sai do catálogo, das receitas, da rota alternativa nem de `infra/catalog/artifacts.json`
(tirá-la desse arquivo faz o plano de IaC destruir os repositórios ECR): isso é a F3, ato do Owner depois da F2.

**O escopo da avaliação (F1 da #31, `SCOPE_VERSION` 1).** O avaliador (`pipeline/scripts/cycle_schedule.py`) e o classificador (`tools/cycle_classifier/classify.py`) carregam a mesma versão
de escopo e a mesma **tabela única de unidades com estado declarado** (`DECLARED_STATES`: unidade, estado e referência da ratificação nos dois; o avaliador guarda também o motivo, que o classificador não carrega), mais a lista de estados que tiram a unidade do conjunto avaliado
(`OUT_OF_SCOPE_STATES`, hoje só `WITHDRAWN`). A regra lê a tabela e não tem caso escrito para uma unidade: o próximo estado declarado é uma linha a mais nos dois lados. Uma unidade cujo estado está fora de
escopo (hoje a `go1-25`) **não é linha da avaliação**: não decide, não entra em nenhuma contagem do veredito, e o par estrutural dela (`pipeline/cycle-schedule-structural.json`, que não muda) deixa de ser listado em
`structural_not_evaluated`. O registro grava o bloco `scope` (`version` e `declared`, cada item com `unit`, `state`, `reference` e `reason`), então a trilha continua dizendo qual unidade ficou de fora e por quê.
Uma unidade **sem** estado declarado mantém as regras de sempre: HOLD, DEFERRED (`SUPPORT_DECISION_PENDING` inclusive) e STRUCTURAL_ONLY continuam impedindo o `NO_CHANGE` global.

O classificador só chama `NO_CHANGE` de `NOTHING_TO_DO` para o catálogo inteiro: as linhas mais as unidades fora de escopo da tabela precisam ser exatamente o catálogo, e o `scope` precisa ter a versão dele e, para cada unidade,
exatamente a unidade, o estado e a referência da tabela dele, além de um motivo que seja texto não vazio (o texto do motivo **não** é conferido pelo classificador). Sem `scope`, vale a avaliação do catálogo inteiro. Outra versão dá `INCONCLUSIVE` com `NO_CHANGE_SCOPE_VERSION_DIFFERS`; outra tabela, `NO_CHANGE_SCOPE_DISAGREES`; uma unidade fora de escopo que também é linha,
`NO_CHANGE_SCOPE_DISAGREES_WITH_ROWS`. Mudar a tabela ou a regra exige mudar a versão nos dois.

**Quem lê a decisão agendada para agir** (a seleção do ciclo, os pedidos de PIN, o job de despacho e a prova HOM de uma decisão agendada, todos por `_selection_context` em `cycle_schedule.py`) aceita as linhas da avaliação mais as unidades fora de escopo
quando juntas são exatamente o catálogo, sem sobreposição, **somente** se o bloco `scope` tiver o mesmo `SCOPE_VERSION` e exatamente a tabela do código (unidade, estado, referência **e motivo**). Sem `scope`, a decisão tem de ser do catálogo inteiro. Qualquer outra
coisa (unidade a mais, unidade sem estado declarado faltando, sobreposição, versão ou tabela diferentes) é recusada, e a recusa vira HOLD `SCHEDULE_DECISION_NOT_ACTIONABLE`, sem despacho. **Isto não cumpre o critério 3 da #240:** `NOTHING_TO_DO` continua exigindo um slot natural, com o recibo
de zero despacho e zero efeito.

**As origens aprovadas do gate de rota (#239, D59 §7).** O gate de rota do #216 (`route_select.classify`) lê uma declaração da origem
do runtime de cada unidade e a confere contra as receitas; sem ela, uma unidade cujas receitas usam pacotes da Factory (uma rota) é
recusada como "declarada wolfi" (`ROUTE_GATE_REFUSED`). A declaração é `pipeline/route-origins.json` (o formato do `route_select`,
fora de `policies/`): hoje `dotnet10` (`factory-aspnet-10`, `factory-dotnet-10-sdk`) e `nodejs22` (`image-base-nodejs-22`), o que a
D42 manda espelhar. O workflow a passa com `--origins "$GITHUB_WORKSPACE/pipeline/route-origins.json"` e o evento `schedule` lê
**exatamente esse arquivo, do próprio commit, e nenhum outro** (o script recusa, com saída 2, outro arquivo, uma cópia dos mesmos
bytes em outro caminho, um link ou a ausência da opção); o arquivo é lido uma vez, e os bytes analisados são os bytes dos quais sai o hash.

**A evidência da origem, o que ela prova e o que não prova.** A declaração sozinha não é aprovação: `pipeline/route-origins-evidence.json`
(esquema 3, ligado à declaração pelo SHA-256 e com o próprio SHA-256 fixado por teste) guarda, por unidade em rota, **só o que não muda com
uma versão**: (a) as **decisões do Owner** que a aprovam, cada uma com o trecho literal (que nomeia a unidade, ou é a D42) e, quando o
registrador publicou, o SHA-256 do texto literal; (b) as **entregas**, com `kind` fechado e ao menos uma `ROUTE_DELIVERY` (dotnet10, a #221 no
`d46c174f`; nodejs22, o PR #201, `7f077ce5`: a `ROUTE_DELIVERY` é o objeto revisado `02e71325` com os cinco commits da rota e o delta da retenção, `d0f0a9ad`, é a `GATE_DELIVERY`); (c) a release real que a rota construiu (os
membros são exatamente `{unidade, unidade-dev}` e a release é do run de build dela) ou o código fechado da ausência (`NO_REAL_RELEASE`, com a
referência do registro; texto livre não vale); (d) a **identidade da origem**: o tipo (`node-signed-manifest` ou `dotnet-official-hashes`),
o fornecedor, os hosts oficiais, as chaves de assinatura que a origem fixa, onde estão os arquivos, e o SHA-256 das **âncoras de confiança** (as chaves `.asc` e
`PINNED`, `verify-release.sh`, `derive-binary-hash.sh` e `check-recipe-pins.sh`), que também não mudam com a versão.

O que uma versão move (a receita, o `PINS`, o `SHASUMS256.txt` e a `.sig` da versão, o `upstream.json`, o framework apko) **não está na evidência
e não tem hash em teste**: o avaliador o lê do checkout e confere a **consistência** (`cycle_origin_links.py`). Node: a versão da receita é a do
diretório do `PINS`; o assinante do `PINS` é uma das chaves fixadas em `PINNED` (comparação de texto; a autenticidade da assinatura é do `verify-release.sh` no build) e as chaves da evidência são exatamente as fixadas, uma âncora por chave; a versão da receita é da major que o nome do pacote diz (a nodejs22 só aceita 22.x, a dotnet10 só 10.x); os dois
hashes de tarball da receita são os do `PINS` e os do `SHASUMS256.txt`; os hashes de `bin/node` que a receita confere são os do `PINS`; a
`.sig` existe; **uma linha repetida** (no manifesto assinado, no `PINS`, nos hashes de binário da receita, nos pacotes ou nos arquivos do `upstream.json`) é `HOLD` da unidade, não vale a primeira nem a última. .NET: cada receita fixa uma versão cujos dois fetches (x86_64 e aarch64) são a URL, em host oficial, e o SHA-512 do mesmo
pacote no `upstream.json`, de mesma versão, com as âncoras dele em hosts oficiais, e o framework apko fixa essa versão. **Uma troca de pino
coerente passa** (a atualização mecânica da #218 edita só a receita e os arquivos da versão nova, e a evidência não entra na allowlist dela); uma
incoerente, ou adulterada, é `HOLD` só daquela unidade (`ROUTE_ORIGIN_NO_EVIDENCE`, com o motivo), e a outra rota segue aprovada. O estado é
`FORM_AND_LOCAL_LINKS` (campo do registro, por unidade e no total; `PARTIAL` quando uma unidade falha; `proves` e `does_not_prove` na
evidência, e `not_verified`). **Não confere**: a assinatura OpenPGP do manifesto do fornecedor (é do gate do build), o fornecedor ao vivo, o
texto das decisões nos comentários (vale por leitura de quem revisa), a existência da release no destino, **nem a não regressão da D46**. A
**aprovação da origem não prova a D46**: a nodejs24 está em `HOLD` por essa classe (#271), e a nodejs22 tem o mesmo desenho sem evidência D46.
**Uma origem declarada não é uma autorização para produzir**: quem decide a produção são os gates do build, da aprovação e da promoção (D41, D46).
Para a nodejs22 a aprovação são as decisões D40, D41 e D42 (D59 §7), a entrega da rota é o PR #201, a origem oficial é a do fornecedor, ligada
por consistência ao `SHASUMS256.txt` e à `.sig` da versão que a receita fixa, e a ausência de release é `NO_REAL_RELEASE`. Problema do arquivo
(ausente, de outra declaração, fora da forma fechada) é `HOLD` `ORIGINS_EVIDENCE_NOT_READ` e nenhuma rota é aprovada. O registro traz a
declaração, o hash e a evidência de cada rota (`origins` e `route.evidence`); as referências a comentários valem por leitura, não por consulta
do avaliador.

**Uma decisão por unidade, quatro valores.** `NO_CHANGE` (nada que a unidade usa mudou desde o último ciclo completo: sem build,
sem promoção; o registro diz o que isso prova e o que não prova); `ELIGIBLE` (com a razão e a chave de deduplicação
`unidade + versão + janela`: a versão é o hash da base na cabeça, a janela é a fatia de `--window-hours` (24) horas UTC);
`DEFERRED` (adiada: há um run vivo, nada se decide e nada começa; ver abaixo); `HOLD` (com código e dados). Saída 0 para o
veredito `ELIGIBLE`, `DEFERRED`, `STRUCTURAL_ONLY` e `NO_CHANGE`, 3 para `HOLD`, 2 para uso errado.

**O ciclo em andamento é adiado, não vermelho (corte 3c-1c).** Com um relógio que começa ciclos, um ciclo vivo é o estado
**normal**. A unidade com um ciclo em andamento (`CYCLE_IN_FLIGHT`) e a que *seria* `ELIGIBLE` enquanto há um run vivo no grupo do
destino (`ACTIVE_RUN`) ficam `DEFERRED`: run **verde**, o registro traz o run, o estado e a idade (`age_minutes`, `limit_minutes`), e
a unidade **nunca** é `ELIGIBLE` (não dispara, não tem razão nem chave de deduplicação; `would_be_eligible_for` guarda o que
seria). Não esconde nada: um run vivo mais velho que `--max-in-flight-minutes` (padrão **680**, de 360 a 1380) é `HOLD`
indeterminado vermelho, `CYCLE_STUCK` (ciclo da unidade) ou `ACTIVE_RUN_STUCK` (run no destino); a idade de um run no destino não
vem da listagem de runs ativos, e é lida por GET do run (`ACTIVE_RUNS_NOT_READ`, vermelho, se não for lida). **Por que 680:** o ciclo
tem o orçamento de 340 minutos (`DEADLINE_MINUTES` do runner) e o job é morto pelo GitHub em 355 (`timeout-minutes` de `cycle-dev.yml`,
que um teste lê). O dobro do orçamento dá folga para a espera na fila, que conta desde a criação do run. As avaliações a cada duas
horas continuam adiando um ciclo em andamento até passar esse limite. O mínimo configurável de 360 minutos cobre o timeout do job.
`UNIT_OPEN_HOLD` continua `HOLD` até uma retomada ou disposição admitida.

**O veredito do run, cinco valores (cortes 3c-1b e 3c-1c).** Um run que fica vermelho todo dia por razões que todos conhecem esconde o
dia em que algo real acontece; por isso o registro e a saída do processo separam as coisas. `ELIGIBLE`: há unidade
`ELIGIBLE` e nada indeterminado; o registro as lista em `eligible` e é nelas que o 3c-3 (job `dispatch`, implementado) age. `DEFERRED`: nenhuma unidade
`ELIGIBLE`, nada indeterminado e ao menos uma unidade adiada por um run vivo (`deferred`); run verde, e não é `NO_CHANGE` nem
`ELIGIBLE`. `STRUCTURAL_ONLY`: nenhuma unidade `ELIGIBLE` ou adiada e todo `HOLD` é um **bloqueio estrutural conhecido**: um par
(unidade, código) da tabela (acima; os códigos são da lista fechada `STRUCTURAL_CODES`: `NO_BASELINE`, `BASELINE_EXPIRED`,
`ROUTE_GATE_REFUSED`); eles são listados em `structural`, só informam e não têm efeito
algum; o run fica **verde** e o registro diz que isso **não** é `NO_CHANGE` (as unidades listadas não foram decididas).
`NO_CHANGE`: toda unidade provada sem mudança; nunca presumido. `HOLD`: qualquer **falha indeterminada** (`indeterminate`):
leitura não provada, resposta ambígua ou truncada, API fora, histórico ambíguo, `develop` movida, CI que não está verde,
orçamento estourado, e o `HOLD` de unidade cujo código não está na lista (ciclo em andamento ou `HOLD` aberto, por exemplo).
Ele vence todos os outros, o `ELIGIBLE` inclusive (que continua nomeado em `eligible`, e **não é acionável**: o registro
traz `eligible_not_actionable` com essas unidades, porque o 3c-3 só age quando a decisão do veredito é `ELIGIBLE`); saída 3, run
vermelho, e o `::error::` nomeia só o que o deixou vermelho. Um código estrutural dentro de uma verificação da avaliação (não de uma
unidade) não é estrutural. O `does_not_prove` do veredito diz que `STRUCTURAL_ONLY` não é `NO_CHANGE` e que um run verde não
é "nada a fazer".

**Verificações da unidade, nesta ordem, cada uma com código próprio.** `UNIT_NOT_IN_CATALOG`; elegibilidade pela política
(`POLICY_DISABLED`, `UNIT_NOT_IN_POLICY`, `POLICY_NOT_READ`); o gate de rota da #216 (`route_select.classify`, chamado como
está: `ROUTE_GATE_REFUSED`; a declaração opcional de origens vem de `--origins`, e sem ela uma unidade de rota alternativa dá
`HOLD`); ciclo em andamento (`CYCLE_IN_FLIGHT`, adiada; `CYCLE_STUCK` se passou do limite); `HOLD` aberto da unidade (`UNIT_OPEN_HOLD`, com a janela, o estágio, o
código e as tentativas usadas; o avaliador **nunca** reexecuta um ciclo parado: RETRY, REMEDIATE e a retomada continuam
da política da #243 e do `resume_run`); leitura dos registros (`CYCLE_HISTORY_NOT_READ`, `CYCLE_HISTORY_AMBIGUOUS`,
`CYCLE_RECORD_NOT_READ`, `CYCLE_RECORD_INVALID`); leitura dos fatos (`FACTS_NOT_READ`) e `NO_BASELINE`; e, para a que seria
`ELIGIBLE`, `KEY_ALREADY_STARTED` (um ciclo da mesma unidade e da mesma versão já começou na janela). Uma resposta de
retomada recusada (`stage: resume`, sem estágios) não conta: nada rodou.

**Verificações da avaliação, que seguram toda unidade `ELIGIBLE` (um `NO_CHANGE` fica `NO_CHANGE`).** A cabeça de `develop`
é a esperada (`DEVELOP_MOVED`, `DEVELOP_NOT_READ`: estas duas encerram a avaliação, tudo é `HOLD`); o CI do push dessa cabeça
está verde (`DEVELOP_CI_ABSENT`, `_RUNNING`, `_NOT_GREEN`, `_NOT_READ`); nenhum run ativo dos workflows que escrevem no destino
nem do ciclo, a mesma noção de destino do runner (`ACTIVE_RUN`: a unidade que seria `ELIGIBLE` fica adiada; `ACTIVE_RUN_STUCK`,
`ACTIVE_RUNS_NOT_READ`, `WORKFLOWS_NOT_READ`: `HOLD`); o orçamento:
unidades por avaliação (`BUDGET_UNITS`, encerra a avaliação), runs de ciclo nas últimas 24 horas (`BUDGET_CYCLE_RUNS`),
requisições GET da API (`BUDGET_REQUESTS`; os downloads de artifact não entram na conta) e unidades que um início posterior pode processar de uma vez, `max_active_units` da #235
(`BUDGET_ACTIVE_UNITS`: as unidades além dos slots ficam `DEFERRED`, verde, e os slots vão para a que esperou mais, a de baseline mais antigo, o nome desempata); o histórico das avaliações (`SCHEDULE_HISTORY_NOT_READ`). Uma falha de execução do próprio avaliador
é `HOLD` `EVALUATION_ERROR`, nunca uma decisão. Os valores dos limites são parâmetros declarados (o Owner os fixa).

**Prazo de relógio (corte 3c-1b).** O passo do workflow tem `timeout-minutes: 15`, e um passo morto por ele não deixa
registro. O script tem o **seu** prazo (`--deadline-seconds`, padrão 600, no máximo 600; o workflow passa 600): passado o prazo
nenhuma leitura, download ou chamada da CLI do catálogo é feita (todas falham na hora, e nenhuma camada que transforma uma
leitura recusada em `HOLD` de unidade consegue escondê-lo), a avaliação termina logo e o registro é gravado com o `HOLD`
`EVALUATION_DEADLINE` (`gates.deadline` traz o prazo e o tempo gasto; a unidade que não foi decidida vira `HOLD`, e um
`NO_CHANGE` ou `ELIGIBLE` decidido por uma avaliação que não terminou não é confiado) e saída 3. Cada leitura tem um **prazo total** (corte 3c-1c): o
`timeout` do cliente HTTP é por operação de soquete (conectar, cada recebimento), então um servidor que manda um byte de vez em
quando manteria uma leitura viva para sempre; uma leitura do leitor tem `READ_SECONDS` (60) no total e um download de artifact
`DOWNLOAD_SECONDS` (120), e nenhuma recebe mais do que sobra do prazo global (`Deadline.allowance`). A leitura que estoura é
abandonada (`ReadTimeout`, a resposta tardia é descartada) e é uma leitura não provada, que as camadas de cima viram `HOLD`; quando foi o
prazo global que a limitou, o registro diz `EVALUATION_DEADLINE`. Só a CLI do catálogo (120 s, um subprocesso) ainda pode estar em
voo no prazo: o prazo mais essa leitura (`OVERSHOOT_SECONDS`) e um minuto para gravar ficam dentro do passo (o teste confere). Uma
decisão cujas leituras todas terminaram vale, mesmo que a última tenha passado do prazo: o prazo só recusa leituras. Na rede
de segurança do topo, um erro que nada tratou é impresso com o traceback (não é engolido), o registro é gravado com `HOLD`
`UNEXPECTED_ERROR` e só o **tipo** do erro, e a saída é 3.

**Atraso.** O registro traz, em `schedule`, quando a última avaliação concluída terminou, `since_last_seconds`,
`late_by_seconds` e `late` contra o intervalo esperado. `failed_since_last_success` conta as falhas consecutivas observadas
dentro do histórico consultado. O registro também traz `trigger` e `missed_slots`.

**Artifact.** `cycle-schedule-decision-r<run>-a<tentativa>` (90 dias): `cycle-schedule-decision.json`, só identificadores
(unidades, hashes, ids de runs, janela, códigos); `writes` diz `performed: false` e `dispatches: 0`.

**O que não cobre.** O upstream do Wolfi (um pacote novo não muda arquivo nenhum aqui: os fatos dizem isso), o estado de
`stable` e do destino (S3 e ECR são do observador), mudanças nos scripts, na CLI e no workflow de build que nenhum fato
hasheia, o catálogo no commit da base (os membros de uma unidade são a unidade e o `-dev`, por construção), as fontes de
suporte e de ciclo de vida, e um push entre as leituras e a decisão. O leitor real foi exercitado só por leitura contra o serviço
real; a prova no GitHub Actions é o passo seguinte.

**O 3c-3, implementado (job `dispatch`).** O 3c-2 ligou o gatilho `schedule` mantendo só `evaluate`. O 3c-3, o caminho mutável, está
implementado no job `dispatch`, separado do `evaluate` e com `actions: write`: ele relê a decisão gravada pelo `evaluate` (artifact
com id e sha256 conferidos), grava a intenção, despacha `cycle-dev.yml` para a unidade `ELIGIBLE` e grava o recibo; a chave de
deduplicação fica no título do ciclo filho e no registro, para que a segunda avaliação a ache (`KEY_ALREADY_STARTED`). **Implementado
não é o mesmo que ativado:** no `schedule`, o `dispatch` só roda com `CYCLE_DEV_SCHEDULE_ENABLED` igual a `true`; no despacho manual,
só com `execute_selected`. Fato lido por GET: a variável existe no repositório e o run agendado 47116615496 gerou o ciclo filho
47116874152 (`go1-26`), que terminou em `HOLD`; o evento agendado seguinte, 47214362618, falhou sem despachar ciclo. A recorrência
completa do relógio, de ponta a ponta, **não está comprovada**. O ajuste do
`DESTINATION_UNKNOWN` logo depois do `promote` entrou no corte 3c-1b (próximo parágrafo).

**O `DESTINATION_UNKNOWN` depois do `promote` (corte 3c-1b, runner).** Fato lido no código e nos dados reais da prova
(ciclo 45293993948): o código do `HOLD` é `UNKNOWN`, **não** `BUSY`; o adaptador só dá `UNKNOWN` quando uma das cinco
listagens de runs ativos não foi lida até o fim (resposta que não é 200, listagem malformada, `total_count` diferente das linhas)
ou um run ativo não diz o seu workflow, e nenhum run vivo estava no grupo do destino (o único run ativo era o próprio ciclo, fora
do grupo). O motivo exato dessa ocorrência não foi guardado (o adaptador descarta o motivo; `evidence: null`) e **não é
recuperável**; a causa é uma **hipótese** (leitura transitória logo depois da transição de status do run que acabava de concluir,
2 s antes). Como mitigação dessa hipótese e para provar ou refutá-la na próxima ocorrência, o runner, quando o adaptador
devolve `DESTINATION_UNKNOWN` ou `DESTINATION_BUSY` (nada foi enviado), espera 10 s e chama o adaptador de novo, no máximo 3 vezes e
dentro do prazo do ciclo; cada chamada lê o grupo outra vez e **só despacha se ele estiver livre**: um run vivo nunca recebe um
despacho por cima. Ainda não livre depois das esperas, o `HOLD` é o mesmo, sem despacho, agora com `evidence.destination`
(esperas e, por leitura, o que cada listagem respondeu: status HTTP, `total_count`, linhas e runs sem workflow, a hora da leitura
(`at`, UTC) e, quando vieram, os números `remaining` e `reset` do limite de taxa dessa resposta, só números: o `RateReader` do runner
guarda os dois cabeçalhos `x-ratelimit-*` sem mudar nada do adaptador); livre depois de uma espera,
o registro traz `destination_waits`. Se a ocorrência seguinte mostrar um run vivo legítimo, ele aparece nessa evidência e o
`HOLD` continua.

**O gatilho agendado (corte 3c-2, D58; segunda oportunidade pela decisão do Owner #179/7429412689).**

| | |
| --- | --- |
| Expressões | `17 */2 * * *` e `32 */2 * * *`, declaradas no workflow e em `SCHEDULE_CRONS` |
| Slot lógico | Minuto 17 das horas pares (`SLOT_CRONS`). O `:32` é a segunda oportunidade do slot da mesma hora |
| Horário em UTC | Slots de 00:17 a 22:17, segundas oportunidades de 00:32 a 22:32 |
| Horário em São Paulo | Slots de 01:17 a 23:17, nas horas ímpares (UTC−3) |
| Quantas por dia | 24 oportunidades de gatilho para 12 slots, com no máximo uma avaliação admitida por slot e intervalo nominal de 120 minutos |

O GitHub agenda o workflow na branch padrão a partir do commit mais recente. O evento pode atrasar ou deixar de ser entregue
sob carga, especialmente no início da hora. Em repositórios públicos, o GitHub desativa o cron após 60 dias sem atividade.
A expressão vem em `github.event.schedule`. O avaliador usa o próprio relógio como início e infere o slot como a ocorrência
anterior mais próxima da expressão. Quando a entrega ultrapassa outra ocorrência da mesma expressão, o evento comprova o
gatilho agendado e o recebimento. A expressão sozinha é insuficiente para identificar a ocorrência original.
[Documentação do evento schedule](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#schedule)

**A admissão do slot (#179/7429412689).** Um run agendado é admitido ao seu slot lógico antes de qualquer leitura do catálogo.
O slot é a ocorrência mais recente da própria expressão até o relógio; no `:32`, menos 15 minutos. O passo
`Admit the run to its slot` (`cycle_schedule.py admit`) lê o próprio run (identidade e `created_at`), os artifacts do
repositório com o nome exato do slot, `cycle-schedule-admission-<AAAAMMDDTHHMMZ>`, com a contagem conferida, e o run dono de cada
admissão encontrada. São três resultados:

- **`ADMITTED`:** o slot está livre. O recibo de admissão sobe com o nome do slot antes da avaliação. O passo da avaliação
  relê esse nome e exige exatamente o próprio artifact, com id e digest iguais. Só então lê o catálogo. Se dois runs lerem o
  slot como livre ao mesmo tempo, cada um vê as duas admissões e os dois param em `HOLD`.
- **`DUPLICATE`:** o slot já foi admitido por outro run concluído ou por uma tentativa anterior do mesmo run. Fica só o recibo
  `cycle-schedule-duplicate-<slot>-r<run>-a<tentativa>`, sem decisão, despacho ou passo de self-healing, e o run fica verde.
- **`HOLD`:** `SCHEDULE_ADMISSION_NOT_READ` (uma leitura não provada, como uma contagem maior que as linhas) ou
  `SCHEDULE_ADMISSION_AMBIGUOUS` (mais de uma admissão, um dono que não é run agendado deste workflow na `develop` ou ainda está
  ativo, um run criado em outro slot que o do relógio). O registro da decisão é um `HOLD` sem catálogo, e o run fica vermelho.
  Nada do slot fica gravado, então a outra oportunidade do mesmo slot ainda pode ser admitida.

**A conciliação com o histórico do slot (#179/7432045159).** A listagem por nome pode responder 0/0 enquanto o run que detém a
admissão já a lista. Por isso, sem admissão listada por nome, a admissão lê cada run `schedule` criado desde o slot pelos
artifacts do próprio run:

- **a admissão do slot listada pelo run:** o slot está consumido (`DUPLICATE`);
- **uma decisão do perfil anterior** (`declared_crons` só com `17 */2 * * *`) que nomeia o slot: consumido. É o caso de
  transição, #179/7431504955, em que um `:17` avaliado pelo workflow anterior deixa decisão e nenhuma admissão;
- **uma decisão das duas oportunidades** que nomeia o slot:
  - se a admissão dela foi `HOLD`, o run parou antes da avaliação e não gravou nada, então o slot continua livre;
  - em qualquer outro caso, sem admissão listada pelo run, o histórico diverge (`HOLD`);
- **nenhuma decisão e nenhuma admissão:** o run só libera o slot se, em todas as tentativas, o passo `Evaluate the schedule`
  ficou `skipped`. Uma avaliação que rodou e cuja decisão não aparece é `HOLD`;
- **um recibo de duplicidade do slot sem nenhuma admissão lida:** `HOLD`;
- **um run do slot ainda ativo, ou uma leitura incompleta:** `HOLD`.

O elo do self-healing prova a própria admissão pela listagem do próprio run, e não pela listagem por nome.

A admissão consome o slot, qualquer que seja o resultado da avaliação: a segunda oportunidade não é retentativa. As leituras da
admissão entram no limite de 400 requisições. O despacho só aceita a decisão admitida do slot (`admission` no registro), e o
despacho manual continua sem slot e sem admissão.

**Limite da inferência do slot.** O `created_at` de um run agendado é o momento da entrega do evento. Uma entrega atrasada mais
de 2 h não se distingue da ocorrência seguinte da mesma expressão: o slot antigo se perde, e o seguinte recebe uma única
avaliação. Um run criado num slot e executado em outro, por ter esperado na fila do grupo de concorrência, é
`SCHEDULE_ADMISSION_AMBIGUOUS`.

**O guarda de origem por evento.** São aceitos o despacho manual e o evento `schedule` das duas expressões vigentes na `develop`.
O evento agendado usa o SHA do gatilho, o modo `evaluate`, todo o catálogo e `expected_interval_minutes=120`. O avaliador
confere esses parâmetros, a declaração de origem e os limites de 12 unidades, 400 requisições, 12 ciclos na janela móvel e
janela natural de 24 h UTC. Se a `develop` avançar antes da leitura, a avaliação registra `HOLD`.

**O registro do gatilho.** `trigger` informa `event`, `cron`, `started_at`, `started_at_source`, `scheduled_slot`,
`start_delay_seconds`, `late_start`, `late_start_limit_seconds` e `declared_crons`. Na segunda oportunidade, `cron` é o
`32 */2 * * *`, `scheduled_slot` é o slot lógico `HH:17` e o atraso conta a partir dele. O resumo valida os recibos anteriores
pelas expressões originais: as de 11:17 e 23:17 UTC, e a `17 */2 * * *` sozinha, de antes da segunda oportunidade, que não tem
admissão. Ele conserva o slot e o atraso registrados e lista à parte os runs duplicados (`duplicatas`), que não contam como
leitura falha. A observação de ausência usa o
último slot vigente após a tolerância de 30 minutos. O despacho manual tem campos de slot nulos. `missed_slots` conta os
slots depois do fim da última avaliação concluída e antes do slot do run agendado. Na avaliação manual, a contagem vai até
o instante da avaliação. O diagnóstico consulta 30 dias, explicitados em `history_since`, para manter a leitura abaixo do
teto de 1.000 resultados por consulta filtrada da API nas 12 avaliações diárias. `NO_RECENT_EVALUATION` informa que não houve
conclusão observada nesse intervalo. Atraso e ausência produzem avisos, sem mudar o veredito. A prova independente do gatilho é
`event=schedule` na API do run.

A chave natural permanece vinculada à unidade, à versão e à janela de 24 h. A vaga única e o limite de idade de 720 minutos
da decisão governada continuam em vigor. O job de avaliação só lê. O despacho usa `actions: write` em job separado, com as
guardas de destino, intenção e deduplicação. A coleta de saúde, o detector e o resumo mantêm suas entradas e grupos de
concorrência.
O job `dispatch` usa as permissões de leitura de PR e checks e encaminha as operações aos workflows próprios.
A via mecânica usa `mechanical-update-open.yml` e `mechanical-update.yml` quando os respectivos gates a admitem.
O custo estimado continua em modo de relato.

**Diagnóstico.** O resumo do run lista cada unidade com a decisão e o código; `cycle-schedule-decision.json` traz os dados.

**O elo do self-healing (#215; reserva 7415305859, aprovação 7421230200).** O job `self-healing` roda depois do job
`dispatch` e dá, em cada slot, no máximo **um** passo da cadeia diária, com a intenção gravada antes do pedido
(`pipeline/scripts/self_healing_schedule.py`).

- **Ativação.** Só roda com `SELF_HEALING_SCHEDULE_ENABLED=true` no `schedule` de qualquer das duas expressões, ou com
  `self_healing_step=true` no despacho manual, que é a prova manual do passo. No `schedule`, o passo só é dado pela tentativa que
  detém a admissão do slot: o elo lê o artifact com o nome do slot na listagem do próprio run e exige que seja deste run, deste
  commit e, pelo documento, desta tentativa. A listagem por nome só serve para recusar um slot com admissão de outro run. Um run duplicado, uma tentativa repetida ou uma admissão em `HOLD` dá `NOTHING_DUE` `SLOT_NAO_ADMITIDO`, sem
  ler a cadeia. Assim, a outra oportunidade de um slot consumido nunca avança de novo um passo do dia. A variável nasce desligada. Quem a liga é o executor de operações, com GET antes e
  depois, depois da integração, da D45 e de uma prova manual.
- **Os dois passos do dia (UTC).**
  - **Detecção:** uma por dia, a partir do slot das 08:17Z. Despacha `self-healing-detection-dev.yml@develop` com
    `stable_reads=auto` (a leitura independente mais nova de cada unidade, autenticada pela própria detecção) e o token da
    intenção no título.
  - **Resumo:** num slot seguinte, com a **tentativa 1** da detecção do dia (a autenticada) terminada, pelo estado terminal
    dela, e nunca pelo de uma tentativa corrente posterior. Despacha `resumo-diario.yml@develop` com o `detection_run`, que é o
    filho que a intenção nomeou e a tentativa 1 autenticou; com `detection_attempt=1`; com o `detection_digest` do artifact
    `self-healing-detection-r<run>-a1`, vazio se a tentativa não deixou artifact; e com `first_run=false`. O resumo consome essa
    tentativa e esse artifact (revisão 7423688078). O fim da cadeia é o comentário do resumo na #214.
  - **Fonte que mudou:** se a tentativa ou o artifact admitidos mudam entre o preparo e o POST, o passo é HOLD
    (`SELF_HEALING_INTENT_DIVERGED`), com recibo `NAO_ENVIADO` e sem pedido.
- **Um passo por dia.**
  - Uma intenção do mesmo dia e passo toma o passo quando tem recibo `ENVIADO`, ou quando pode ter chegado ao serviço
    (`INCERTO`, ou sem recibo); nesse caso o filho é procurado pelo título.
  - Só um recibo `NAO_ENVIADO` libera o passo.
  - Um pedido anterior que não se resolve em exatamente um filho é HOLD (`SELF_HEALING_PRIOR_UNKNOWN`). Nunca há segundo pedido.
- **Exclusão mútua, só pela API de Actions, sem `issues: read`.** Antes da intenção, e de novo imediatamente antes do POST, o
  passo fica `DEFERRED` (verde; o próximo slot decide) em três casos:
  - algum run do repositório está `in_progress`, `queued`, `waiting`, `requested` ou `pending`, fora da CI, do gate de identidade
    e do próprio agendador. Um ciclo que este run despachou conta;
  - a `develop` saiu do SHA do run;
  - uma dessas leituras falhou.
- **Artifacts (90 dias).**
  - `self-healing-intent-<dia>-<passo>-r<run>-a<tentativa>/intent.json`: o pedido inteiro.
  - `self-healing-dispatch-<dia>-<passo>-r<run>-a<tentativa>/receipt.json`: `ENVIADO` com o filho, `NAO_ENVIADO` com o motivo
    (também num HOLD antes do POST), ou `INCERTO`. O pedido só sai depois do upload da intenção.
- **Permissões.** `contents: read` e `actions: write`, com o token só nos passos de preparo e de envio, e o script isolado (`-I`).
- **Monitor do #30.** A detecção ainda não tem relatório do monitor hospedado. A disponibilidade diz isso explicitamente
  (`monitor` `INDISPONIVEL`, `codigo_monitor` `MONITOR_SEM_PRODUTOR`).

## 3.14 `resumo-diario.yml`: o resumo diário do self-healing na #214 (#220; D49)

**Propósito.** Publica um comentário por dia na #214 com a tabela das unidades, a contagem dos 30 dias de cada achado sem
correção em lugar nenhum e os avisos ao Owner (falha, leitura que falhou, achado com mais de 30 dias) e, só como relato, o consumo dos ciclos do dia (o alerta de FinOps do registro do ciclo; D60 §8). Sem falha e sem os 30
dias, o texto diz que não há aviso. A regra, o estado durável e as entradas estão em
`docs/engineering/resumo-diario-self-healing.md`; aqui só o workflow.

**Gatilho.** Só `workflow_dispatch` (D49, P3 a), na `develop`. O agendamento é do #179: o job `self-healing` do
`cycle-schedule.yml` (seção 3.13) o despacha uma vez por dia, depois da detecção. Este workflow não tem `schedule`. O primeiro
passo recusa qualquer outro evento.

| Input | Obrigatório | Regra |
| --- | --- | --- |
| `sha` | sim | 40 hex minúsculos, igual ao `GITHUB_SHA` do run |
| `first_run` | não (`false`) | `true` só para o primeiro resumo, quando não existe marcador de resumo anterior na #214; qualquer outro run recusa começar sem estado válido |
| `detection_run` | não (vazio) | o id de um run do workflow produtor da detecção, no lugar do mais novo com sucesso |
| `intent` | não (vazio) | o token da intenção do elo do #215; só entra no título do run, e nada o lê |
| `detection_attempt` | não (vazio) | só com `detection_run`: a tentativa a consumir no lugar da corrente, a que o elo autenticou (a 1). Uma tentativa corrente posterior, manual, não muda o que é lido |
| `detection_digest` | não (vazio) | só com `detection_attempt`: o digest do artifact dessa tentativa que o elo admitiu. Um artifact ausente ou outro recusa o build (saída 2, nada publicado) |

Com os três inputs do elo vazios, o workflow é o de antes, byte a byte, e o caminho manual lê a tentativa corrente como antes.

**Permissões e identidade.** Topo `contents: read`. Job: `actions: read`, `contents: read` e `issues: write`. Sem `id-token`,
sem role, sem AWS, sem segredo e sem variável do repositório. O token vai só aos passos `build` (só GET) e `publish` (relê os
comentários, posta e lê o comentário de volta); ambos rodam o script do commit conferido, isolado. A função `daily_summary` da
matriz de identidades não precisa de classe alguma da role. Grupo de concorrência próprio, sem cancelar em andamento.

**Artifact.** `resumo-diario-record-r<run>-a<tentativa>` (90 dias): o corpo, `plan.json` e `record.json` do run, só diagnóstico.
O estado da contagem **não** está no artifact: está no marcador do comentário publicado.

**Saídas do script e diagnóstico.** 0 feito (inclui "nada novo"), 2 entrada ou guarda recusados, 3 leitura dos comentários
falhou, 4 nenhum estado válido e não é a primeira execução, 5 existe estado mais novo, 6 a leitura de volta difere. O produtor da
detecção é o `self-healing-detection-dev.yml` (seção 3.20), manual: sem um run dele, o resumo do dia sai como
`DETECCAO_INDISPONIVEL`, com a contagem retida e um aviso de leitura.

## 3.15 `mechanical-update.yml`: atualização mecânica de uma receita da rota A (#218, D19-R1, D19-R2; corte 2)

**Propósito.** Decide e, quando ligado, mescla na `develop` o PR que atualiza só a versão e os hashes oficiais de uma
receita da rota A do Node, sem aprovação humana. Despacho manual de um PR (`pr`); o chamador automático é o job `dispatch` do `cycle-schedule.yml` (seção 3.13), no `schedule`, só com `MECHANICAL_UPDATE_ENABLED`
igual a `true`; essa variável não existe hoje, então a chamada automática está implementada e desativada. Só o job `merge` usa AWS, `id-token` e a role compartilhada, para ler a PAT do Secrets Manager (A3); os jobs `verify` e `record` não usam AWS, `id-token` nem role. Os controles estão em `docs/engineering/integracao-automatica-d19-r1.md`.

**Dois jobs, duas credenciais.**

- `verify` (`contents`, `pull-requests`, `checks` e `actions` em leitura, esta última para a captura da classe `coverage_evidence`; nenhum segredo): lê o SHA da `develop` pela API, faz o
  checkout dele em `trusted/` (o código do gerador, a política e o verificador) e a árvore do PR em `candidate/`, só como
  dado. Nada de `candidate/` é importado, instalado ou executado, e o gerador (#255) roda de `trusted/` num processo sem
  token. O verificador devolve ELIGIBLE ou HOLD. Uma decisão ELIGIBLE nomeia o repositório, o run, a tentativa, o
  workflow e o SHA do código confiável que a escreveram.
- `merge` (`needs: verify`; `contents` em leitura e `id-token: write`): a única action é a de credenciais AWS (fixada por SHA), **não faz checkout e não executa artefato**.
  Toma a decisão da **saída** do job `verify` do mesmo run (uma saída de job não pode vir de outro run) e busca de novo,
  pela API de conteúdo, o executor e a política no SHA protegido, comparando cada arquivo com o id do objeto git. O
  executor recusa decisão de outro run, tentativa, workflow ou repositório, e decisão cujo código confiável não é o commit
  base decidido. O job assume por OIDC a role compartilhada, sem Environment (decisão A3 definitiva), e
  só ele (com o `open`) lê a PAT no Secrets Manager (versão `AWSCURRENT`; o segredo é um JSON com a chave `github_pat`), num passo próprio, entregue só ao ambiente do processo que mescla. O primeiro passo compara a ativação e a ref byte a
  byte (a comparação de expressão do Actions ignora maiúsculas) e os demais só rodam com a saída dele. Ausente, inválida ou expirada,
  a credencial resulta em HOLD; nenhuma outra é tentada.

**Corte 2b (código).** O `verify` lê cada commit do PR e passa `--route-active` ao gerador só para as unidades que a política lista como de rota ativa; a decisão registra o `TRUST_BINDING`. O `merge` passa ao executor o SHA em que buscou o código (`--trusted-sha`), e o executor relê a decisão contra a política, exige `mergeable_state` limpo e o head sobre a base decidida, e trata um PUT que pode ter sido aceito como resultado desconhecido (detalhes em `docs/engineering/integracao-automatica-d19-r1.md`). Os SHAs observados na API são conferidos por `case` e comprimento.

**Desligado por padrão.** O `merge` só roda com a variável de repositório `MECHANICAL_UPDATE_ENABLED` igual a `true`, a
partir da `develop`, e com a decisão ELIGIBLE. A coordenação não a define.

**Artifact.** `factory-v2-mechanical-update-decision-r<run>-a<tentativa>` (90 dias): `decision.json` e `decision.sha256`,
como evidência; o `merge` não o lê.

**Contrato.** `tests/contracts/test_mechanical_update_workflow.py` prende os gatilhos, as permissões, a ausência de
segredo no `verify`, nenhuma action nem checkout nem artefato no `merge`, o uso único da PAT, o pino das ações por SHA e a pasta `candidate`
só como dado.

**Recibo do merge (#218).** Cada run termina com um recibo fechado `mechanical-update-merge` (`pipeline/scripts/mechanical_update_merge_receipt.py`), o artifact
`factory-v2-mechanical-update-merge-receipt-r<run>-a<tentativa>` (`merge-receipt.json`, 90 dias), lido pelo ciclo (#179). Resultados do executor, em texto:
`MERGED` e `ALREADY_MERGED` (`exit` `"0"`, run verde, `merge_commit_sha`), `HOLD` (`"2"`, nada escrito), `MERGED_UNVERIFIED` (`"3"`) e `MERGE_OUTCOME_UNKNOWN` (`"4"`). O
`verify` com decisão `HOLD`, ou o merge não ativado para o ref (`MECHANICAL_UPDATE_DISABLED`), escreve o recibo `HOLD` (selado no artifact da decisão) e termina em
falha; uma resposta do executor ausente depois que ele rodou, ou que discorda da própria saída ou da decisão, é `MERGE_OUTCOME_UNKNOWN`, nunca verde. O job `record`
(`actions: read`, sem secret) é o único passo que envia o prefixo do recibo e termina o run em falha se o recibo não for sucesso. A entrada do workflow continua sendo só `pr`.

**Head esperado (#218).** O `workflow_dispatch` exige `expected_head_sha`, um SHA completo (40 hex minúsculos), em todo despacho, inclusive o manual. O primeiro passo que lê o PR (`head`) encerra o run com HOLD se o head lido for outro, antes de qualquer checkout ou decisão; o `verify` recusa de novo (`EXPECTED_HEAD_DIVERGED`) em vez de produzir decisão elegível, e o executor mantém o PUT condicional ao `sha`, de modo que um head que mude entre a leitura e a escrita não entra. Campo ausente ou fora do formato é `EXPECTED_HEAD_INVALID`. A decisão e o recibo (`schema_version` 2) registram `expected_head_sha` e `observed_head_sha`; o `head_sha` decidido é sempre o esperado, e é `null` na recusa. A base fica apenas registrada.

**Classe `coverage_evidence` (#218, ato 7/8).** Um PR da classe traz a evidência de cobertura D41/D46 de uma release nova do binário oficial do Node e só é elegível se cada arquivo for, byte a byte, o que o código protegido recalcula (`pipeline/scripts/mechanical_update_coverage.py`); nada aceita, e a aceitação automática depende da decisão do Owner. A decisão usa fatos próprios e fechados (`pr`, `commit_details`, `checks`, `proposal` com `change_class` `coverage_evidence`, `coverage`), os mesmos controles da atualização de receita (autor, commits, checks, base atual) e a branch `mechanical/<unidade>-coverage-<versão>`. Escopo: só a rota do binário oficial (`nodejs22`; a `nodejs24` usa o Wolfi e não tem sujeito). Caminhos: conjunto fechado sob `pipeline/release/<unidade>/` (`coverage/assessment.json`, `coverage/non-regression.json`, `coverage/d46-sources/`, `coverage/d41-closure/<sha256>.json` com até 8, `v<versão>/{PINS,SHASUMS256.txt,.sig}`), com limites próprios da classe (400 arquivos, 8 MiB por arquivo, 32 MiB no total; valores para ratificação do Owner). A cadeia de recálculo tem nove passos, cada um com a sua condição; o fechamento (c1) e a prova de fonte (c3) avaliam a candidata pelo contrato do #348 (`--repo` com a árvore do PR como dado, `--version` e `--medicao` com a medição do passo 2, os mesmos três nos dois), e a cadeia recusa com `TOOL_NOT_FOR_CANDIDATE`, antes de qualquer passo de rede, se uma das três ferramentas (D46, c1, c3) não puder avaliar uma candidata. O job confere `gpg` e `gpgv` antes da cadeia. No job `verify` de `mechanical-update.yml` a coleta é `collect_coverage` (`mechanical_update_verify.py`): a branch do abridor escolhe a classe; os arquivos do PR vêm dos objetos git do head (só caminhos do conjunto fechado, com os limites acima, e a pasta `candidate` igual a eles); o job **não captura nada**: o despacho nomeia a captura única que o produtor protegido publicou (`coverage-capture.yml`: `capture_run`, `capture_attempt` e `capture_digest`; o job `verify` tem `actions: read` e só isso a mais), e `mechanical_update_capture.py` a autentica (run deste repositório, `workflow_dispatch` da `develop` no commit de confiança da base do PR, concluído com sucesso, o único artifact `coverage-capture-r<run>-a<tentativa>`, com o digest nomeado e o SHA-256 do zip baixado), a extrai com segurança (sem link, sem nome fora do layout `release/`, `d46/`, `c1/`, `c3/`, `bulk/`, `proposta/` e `MANIFEST.json`) e confere o manifesto (unidade, versão, commit, SHA-256 de cada arquivo, o pacote do cvelistV5 uma só vez em `bulk/` e `shared` ligando-o aos três lugares onde as ferramentas o leem, e os três `coleta.json` apontando para o mesmo pacote, a D46 completa). Daí a cadeia roda **sem rede**: monta a release da captura (`montar`), reproduz o `v<versão>` do PR a partir dela (`verificar`), mede os tarballs da captura, recorta e verifica D46, c1 e c3 dos mesmos bytes, sobre a árvore candidata do produtor (o checkout protegido no commit base mais o `v<versão>` montado, nunca a do PR), e o resultado tem de ser, byte a byte, o `proposta/` publicado e os arquivos do PR (um byte diferente é HOLD; não há equivalência semântica). O PR nomeia a captura em uma só linha do corpo (`Capture: run`, tentativa, commit protegido e digest do ZIP; o abridor a escreve a partir da identidade autenticada, que viaja no pacote); o `verify` a cota com o trio do despacho antes de baixar qualquer coisa (`CAPTURE_NOT_THE_PRS`, ou `CAPTURE_BINDING_MISSING` se o PR não nomeia), e a identidade autenticada entra nos fatos da decisão e no `proof.json`. Todos os caminhos são tornados absolutos antes de mudar o diretório de execução das ferramentas, e o `git archive` do checkout protegido roda com ambiente mínimo (`PATH` e `HOME`), sem credencial. A captura e o PR têm de estar no mesmo commit da `develop`; se ela andou, o `verify` recusa e a captura se refaz. A prova de funcionamento hospedada, sem ligar a classe, é o `coverage-capture-proof.yml` (despacho só da `develop` protegida, `contents: read` e `actions: read`, sem segredo nem identidade): autentica a captura nomeada (`capture_run`, `capture_attempt`, `capture_digest`), roda `mechanical_update_prove.py` e publica só o `proof.json` (`REPRODUCED` com a prévia do gate como ela é, ou um HOLD com o código; sempre `approval` `none`), 90 dias (RD-09). O abridor (`mechanical_update_open.py`, pacote de `mechanical_update_package.build_coverage_package`) copia o `proposta/` autenticado sem recalcular, para a branch `mechanical/<unidade>-coverage-<versão>`, e retira os arquivos do recorte antigo da D46; com a classe desligada ele não abre nada. As ferramentas rodam com ambiente limpo (sem token), numa pasta nova (`--work-dir`, fora da pasta da decisão) e o job tem 90 minutos. Os arquivos de `v<versão>` são só os da versão reproduzida (os de outra versão da unidade recusam com `PATH_NOT_OF_THE_CLASS`); um fechamento herdado que o checkout protegido já tem com os mesmos bytes não precisa estar no PR. A classe nasceu desligada e o ato 7 registrado do Owner (#36/7371873320) a ligou (`COVERAGE_CLASS_ENABLED = True` em `mechanical_update_eligibility.py`; com `False` toda decisão da classe termina em `HOLD CLASS_NOT_ENABLED`). Ela é só o interruptor próprio da classe: o `verify`, o abridor e o executor consultam a constante, e nada é aberto nem mesclado sem `MECHANICAL_UPDATE_ENABLED=true`, que segue desligado até o bootstrap e os gates próprios (#241). A prova hospedada (captura `47364374402/a1` e prova `47366253678/a1`, no mesmo SHA protegido `802d8496`, #218/7416332983) cobre a captura autenticada por run, tentativa, SHA e digest, a reprodução byte a byte (`differences=0`) e a recusa fundamentada da candidata de controle (`nodejs22` `22.23.5`, `HOLD D46_NOT_PASSED` por 14 regressões; o `proof.json` nomeia as 10 primeiras, pelo limite de nomes, e a saída completa do `verificar` nomeia as 14). Ela não é prova positiva: `approval` é `none`, a cadeia para na D46 por desenho, e o caminho positivo (c1, c3, decidir, avaliar) só foi percorrido como diagnóstico offline, com uma cópia descartável sem a trava de regressão e sem aprovar nada. Esse caminho ainda vai ser observado, hospedado, no primeiro candidato real sem regressão. O caminho da atualização de receita não muda.

## 3.16 `mechanical-update-open.yml`: abertura do PR mecânico de um pedido de pino (#218, D19-R1; consumidor do PIN_UPDATE_REQUEST da #239)

Só `workflow_dispatch`, sem `schedule`; só o job `open` tem `id-token` e usa a role compartilhada (a PAT, A3), e os jobs `produce` e `record` não têm `id-token` nem role. O pedido nasce no artifact `cycle-schedule-pin-requests-r<run>-a<tentativa>` publicado pelo `cycle-schedule.yml`; o chamador automático é o passo `Dispatch mechanical PINs` do job `dispatch` do avaliador, só no `schedule` e com `CYCLE_DEV_SCHEDULE_ENABLED=true` (seção 3.13); nenhum run desse despacho foi lido neste guia. Não usa
`workflow_run`, que a matriz de identidades classifica como gatilho não confiável.

**Entradas** (oito, texto): `unit`, `key`, `decision_run`, `decision_attempt`, `decision_artifact_id` e `decision_artifact_sha256` (o ZIP da
**decisão**), `request_artifact_id` e `request_artifact_sha256` (o ZIP do **pedido PIN**). Os dois ZIPs são identidades separadas.

**Jobs.**
- `produce` (`contents: read`, `actions: read`, nenhum secret): checkout confiável da `develop` no SHA que a API mostra; relê a tentativa de avaliação
  (`actions/runs/{run}/attempts/{tentativa}`) e exige que seja o `cycle-schedule.yml` agendado na `develop` deste repositório; o SHA dela é o dos dois
  artifacts (listagem: nome do run e da tentativa, não expirado, run e ramo, digest) e o `sha` do envelope; lê o ZIP PIN como dado
  (`mechanical_update_request.py`); seleciona o pedido da `key`; roda `release_evidence.py adquirir`, `montar` e `verificar --escopo release --json` (só `PASS` e `reproduced`), o gerador v3 com
  `--acquisitions` sobre uma cópia da árvore protegida com a pasta montada, e o construtor do pacote (`mechanical_update_produce.py`). Qualquer recusa
  do gerador (incluindo `CVE_REGRESSION_D46_HOLD`) termina sem pacote. `reproduced` não é aprovação D46. A linha do `verificar --json` é lida inteira
  (só o `detail` é cortado). Uma release já presente na base com os mesmos bytes que o produtor acabou de montar é a igualdade autenticada: a cadeia segue
  e o abridor responde `NOOP`; com outros bytes é `RELEASE_PRESENT_AND_DIFFERENT`. Toda recusa anterior ao `open` (pedido não selecionado, HOLD do
  `produce`, ou `MECHANICAL_UPDATE_DISABLED` quando a variável não é `true` na `develop`) escreve o recibo `HOLD` (`exit` `"2"`, a chave, as duas origens e os
  motivos, por `mechanical_update_receipt.py`), o sela no artifact do `produce` e termina o run em falha.
- `open` (OIDC e a role compartilhada, sem Environment, mesma PAT do merge lida do Secrets Manager (JSON com a chave `github_pat`, `AWSCURRENT`) em um passo; `contents: read` e `id-token: write`): só com `MECHANICAL_UPDATE_ENABLED` igual a `true`, na
  `develop`, com pacote `PRODUCED`. Sem checkout e só com a action de credenciais AWS; busca do SHA confiável o abridor, a elegibilidade, o merge e a política, cada um comparado
  com o `git hash-object`; roda `mechanical_update_open.py`. Resultados: `OPENED`, `EXISTING`, `NOOP` (saída 0, run verde), `HOLD` (2) e `OPEN_INCOMPLETE` (3), vermelhos.
  O recibo vem do mesmo escritor (buscado do SHA confiável): uma resposta ausente depois que o abridor rodou, ou que discorda da própria saída, é
  `OPEN_INCOMPLETE` (3), nunca run verde; um abridor que nem rodou é `HOLD`.
- `record` (sem credencial, `actions: read`; roda depois do `open`, mesmo pulado, salvo cancelamento): envia o recibo como artifact, o do `open` ou o recibo de
  recusa selado pelo `produce`, e termina o run em falha se o recibo não for sucesso. É o único passo que envia o prefixo do recibo.

**Artifacts** (90 dias): `factory-v2-mechanical-update-open-package-r<run>-a<tentativa>` (pacote, recibo do `produce`, evidência da produção) e
`factory-v2-mechanical-update-open-receipt-r<run>-a<tentativa>` (`open-receipt.json`: resultado, `unit`, `key`, `version`, `pr`, `branch`, `head_sha`,
`base_sha`, `package_sha256`, run, tentativa e as identidades dos dois ZIPs). A ligação chave → PR é `key` + `pr` + `branch`; o PR é julgado depois por
`mechanical-update.yml` com o número do recibo.

## 3.17 `consumer-smoke-dev.yml`: consumer smoke por digest (DEV; #210)

**Propósito.** Para **uma** unidade de uma Release já registrada, cada runner nativo (`linux/amd64` em
`ubuntu-24.04` e `linux/arm64` em `ubuntu-24.04-arm`) lê os digests dos membros no registro de criação única da
Release, baixa as duas bases pelo digest do índice, constrói o smoke que a unidade declara em `tools/smoke` e o
executa sem rede, com sistema de arquivos raiz somente leitura, usuário `10000:10000` e sem capabilities. É o
passo 6 da [cadeia DEV](08-cadeia-dev.md), e o resumo que ele produz é lido pela aprovação por política (3.5).

**Gatilho e inputs.** Só `workflow_dispatch`. Cinco inputs de texto, todos obrigatórios: `sha` (cabeça de `develop`
despachada), `window`, `config_sha256`, `release` (`r<run>-a<tentativa>`; os digests vêm do registro da Release,
nunca de um input) e `unit` (uma unidade do catálogo da CLI instalada). O input opcional `mode` fica vazio no smoke D8.
O título do run é `consumer smoke DEV <unidade> <release>`.

**Verificação do consumidor (#55).** Com `mode=verify`, o job `verify` assume a role DEV numa sessão de 900 segundos.
A política da sessão limita as ações S3 ao bucket de registros e as leituras de imagem aos dois repositórios da unidade.
A resolução lê o registro da release e obtém o token do registry. O cosign fixado verifica, para cada um dos dois membros, assinatura, SPDX do índice, provenance e SPDX de amd64 e arm64.
A prova também exercita a recusa por identidade ou sujeito divergente. O artifact
`factory-v2-dev-consumer-verify-r<run>-a<tentativa>` retém `verify-resolution.json` e `consumer-verify.json` por 90 dias.
O resultado é `VERIFICADO`, `RECUSADO` ou `INDETERMINADO`. [Jornada do consumidor](../engineering/jornada-consumidor-v2.md)

**Permissões e identidade.** `contents: read` no topo. O job `smoke` (matriz de duas plataformas, 160 min) pede
`id-token: write` para a identidade OIDC; o job `summary` (50 min) roda sem OIDC e só junta os relatórios. A role da
pipeline **pode escrever**: o workflow não é somente leitura por IAM. O cabeçalho do YAML descreve um guard de
operações AWS (`health_collect_guard`), instalado antes dos clientes AWS, que nega por padrão e só admite a
identidade (STS), a leitura de objeto no S3 e as chamadas de leitura de imagem e de token do ECR. O guard **não**
cobre processos filhos, outros SDKs, HTTP direto à AWS nem a remoção deliberada dos hooks. O daemon do Docker baixa
as imagens com a senha do registro, fora do guard. Nenhum passo faz push, tag ou remoção de imagem; o teste de
contrato lê todos os comandos.

**Concorrência.** Grupo próprio `factory-v2-consumer-smoke-DEV`, com `cancel-in-progress: false` e `queue: max`,
fora do grupo do destino: ele só lê o registro de criação única e digests imutáveis.

**Artifacts** (90 dias, RD-09): `factory-v2-dev-consumer-smoke-platform-<arq>-r<run>-a<tentativa>` (relatório
sanitizado de cada plataforma) e `factory-v2-dev-consumer-smoke-summary-r<run>-a<tentativa>`.

**Limite conhecido.** As variáveis de configuração do ambiente não são mascaradas pelo GitHub nos dois passos que as
usam; o cabeçalho do YAML registra essa exposição.

**Como verificar.** O resumo termina com `consumer smoke: PASSED`. Resumo diferente de `PASSED`, ou relatório de uma
plataforma ausente, impede a aprovação (gate `CONSUMER_SMOKE`, capítulo 8).

## 3.18 `cycle-observe-dev.yml`: observação de um ciclo DEV (#186)

**Propósito.** Observar um ciclo DEV já autorizado **sem escrever registros operacionais**. Uma coleta completa e
coerente **não** significa que o ciclo nem uma promoção terminaram.

**Gatilho e inputs.** Só `workflow_dispatch`. Seis inputs de texto, todos obrigatórios: `sha` (o SHA do observador,
cabeça de `develop` despachada), `window`, `config_sha256`, `release` (identidade do build de origem,
`r<run>-a<tentativa>`), `source_sha` (SHA do build de origem, **distinto** do SHA do observador) e `units` (nomes de
unidades separados por espaço: a seleção exata e completa do ciclo).

**Permissões e identidade.** `contents: read`, `actions: read` (metadados de runs, tentativas, jobs e artifacts) e
`id-token: write`. Como em 3.17, a role pode escrever: o workflow **não é somente leitura por IAM**; um guard de
operações AWS é instalado antes dos clientes e a fachada expõe só leituras, com os mesmos limites do guard. O grupo de
concorrência é `factory-v2-destination-DEV`, que serializa jobs gerenciados (CL-09) e **não** é lock da AWS nem
snapshot atômico. Limite do job: 110 minutos.

**Artifact** (90 dias, RD-09): `factory-v2-dev-cycle-observe-reports-r<run>-a<tentativa>`, com lista fechada
(`cycle-observation.json`, saída e código de saída do observador, `observer.check` e `manifest.json`); nunca
identidade, configuração nem relatórios brutos.

**Quando usar.** Depois de um ciclo DEV (seção 3.12), para registrar o que o ciclo deixou observável.
**Estado:** workflow integrado com contrato testado; este guia não leu run hospedado dele.

## 3.19 `cycle-facts.yml`: fatos de checkout de um ciclo

**Propósito.** Coletar **fatos do checkout** de um commit de `develop` para um ciclo. O produtor versionado define o
esquema e o significado dos fatos. Uma coleta bem-sucedida **não** é elegibilidade, aprovação, build nem release.

**Gatilho e inputs.** Só `workflow_dispatch`, em `develop`: `sha` (SHA completo do commit realmente despachado) e
`unit` (padrão `python3-13`, a unidade piloto adotada). O passo de guarda recusa repositório inesperado, ref diferente
de `develop`, referência de workflow inesperada, SHA diferente do executado e **qualquer unidade que não seja
`python3-13`**.

**Permissões.** `contents: read`; sem OIDC, sem AWS, sem concorrência declarada. Limite: 10 minutos. Saídas do job:
`commit_sha`, `unit` e `facts_sha256`; o último passo relê as saídas e recusa se divergirem dos fatos validados.

**Artifact** (90 dias): `cycle-facts-r<run>-a<tentativa>` com `cycle-facts.json`, `cycle-facts-origin.json` e
`SHA256SUMS`.

**Limite.** A restrição a `python3-13` é do piloto; ampliar a outras unidades exige alterar o guarda e o contrato.

## 3.20 `self-healing-detection-dev.yml`: detecção diária DEV (#215)

**Propósito.** Ler a evidência `stable` admitida de unidades em DEV e emitir a detecção do self-healing. O resumo
diário (seção 3.14) lê o artifact deste workflow (`self-healing-detection-r`); sem ele, o resumo sai como
`DETECCAO_INDISPONIVEL`.

**Gatilho e inputs.** Só `workflow_dispatch`, na `develop` protegida: `sha` (obrigatório, igual ao SHA executado) e
`stable_reads` (opcional; leituras DEV admitidas no formato `unidade=r<run>-a<tentativa>`, separadas por espaço). O
nome diz "diária", mas **nenhum agendamento o dispara**: o gatilho é manual.

**Permissões.** `contents: read` e `actions: read`. Sem OIDC nem escrita em AWS. Limite: 45 minutos. O primeiro passo
recusa repositório, ref, ref protegida ou referência de workflow inesperados. Um passo autentica os relatórios `stable`
e o SPDX com `pipeline/scripts/self_healing_detection_inputs.py collect` antes de gerar a detecção com Trivy; se a
detecção falha, outro passo grava o recibo de evidência indisponível (`unavailable`).

**Artifact** (90 dias): `self-healing-detection-r<run>-a<tentativa>` com `deteccao.json`.

## 3.21 `hom-d57-readback.yml`: read-back do recibo D57 da HOM

**Propósito.** Reler e vincular o recibo D57 depois que o recibo da leitura independente de IAM e a sua autorização
estão na base protegida. Roda `pipeline/scripts/identity_d57_receipt.py` com o SHA da base e imprime o resultado no
resumo do job.

**Gatilho e condição.** `workflow_dispatch` sem inputs. O job só roda no repositório esperado e em
`refs/heads/develop` protegida. O resultado é `HOLD` com motivo quando o SHA executado não é a cabeça viva de
`develop` (`DISPATCH_BASE_MISMATCH`), quando `develop` muda durante a leitura (`DEVELOP_CHANGED_DURING_READBACK`) ou
quando o leitor não devolve resultado (`READER_NO_RESULT`).

**Permissões.** `contents: read` e `issues: read`. Sem OIDC, sem AWS. Limite: 10 minutos. Sem artifact: o resultado
fica no resumo do job.

**Estado.** Houve execução hospedada com PASS: run 47057470873, tentativa 1, sobre a `develop` `47d1eb63`, registrada
no #41 (comentário 7370954461). O PASS é a releitura do recibo de identidade da HOM contra o pin integrado. Ele **não**
é uma promoção HOM nem prova a operação de HOM; a promoção HOM aconteceu depois, no run `promote-hom.yml` `47150577464` (seção 3.23).

## 3.22 `identity-gate.yml`: gate de identidade com base protegida

**Propósito.** Julgar um PR para `develop` sem executar nada que venha dele. O contrato é
[`gate-protegido-identidade-d60.md`](../engineering/gate-protegido-identidade-d60.md).

**Gatilho.** `pull_request_target` em `develop`, tipos `opened`, `reopened`, `synchronize` e `ready_for_review`. A
definição do workflow vem do branch padrão, então o PR não pode editá-la nem removê-la. O código executado é o
checkout da **base**; o PR nunca sofre checkout. `pipeline/scripts/identity_gate.py` lê a árvore do PR como dado
(`git fetch` da referência do PR para um repositório bare vazio, `git ls-tree`, `git cat-file`) e roda só o
verificador da base.

**Permissões.** `contents: read`, `pull-requests: read` e `checks: write`. O `checks: write` existe apenas para gravar
o resultado como check `identity-gate` no SHA da cabeça do PR. Sem segredo, cache nem token de nuvem. O veredito é o
check, não o código de saída do job. Limite: 10 minutos.

**Diferença para os demais.** É o único workflow de entrada automática por evento de PR além do `ci.yml`. Isso o
coloca fora da regra "só `workflow_dispatch`" da seção 3.1; a segurança vem de não executar código do PR.

## 3.23 `approve-policy-hom.yml`, `promote-hom.yml` e `recover-hom.yml`: workflows de HOM (#357)

**Estado.** Os três foram instalados em `.github/workflows/` pelo PR #357, a partir dos moldes de `pipeline/hom/`, e têm
contrato testado offline (`tests/contracts/test_identity_matrix_workflow_binding.py`, `test_artifact_retention.py`
e `test_workflow_dependencies.py`). A política de promoção HOM está habilitada para `dotnet10` e `nodejs24`
(`policies/promotion/HOM.json`: `enabled: true`; a `dotnet10` entrou pelo #450). O run hospedado lido por este guia é o `promote-hom.yml` `47150577464`
(tentativa 1, sobre a `develop` `94cf467e`, success), com leitura independente `PROMOTED` e aceite no #42 (comentário
7399010511). É uma promoção, de uma unidade; não prova recorrência nem operação contínua da HOM.

**Propriedades comuns** (lidas nos YAMLs): só `workflow_dispatch`; `permissions: contents: none` no topo e, em cada job
com OIDC, `contents: read`, `actions: read` e `id-token: write` (o job `admit` não tem `id-token`, veja abaixo); os jobs só rodam no repositório esperado, em `refs/heads/develop`
protegida; grupo de concorrência `factory-v2-destination-HOM`, sem cancelar em andamento; limite de 55 minutos por job com OIDC (7 no `admit`);
artifacts com retenção de 90 dias (RD-09). As contas, as roles e os buckets de DEV e de HOM vêm de variáveis do
repositório, nunca do texto do repositório.

| Workflow | Nome visível | Inputs | O que faz |
| --- | --- | --- | --- |
| `approve-policy-hom.yml` | `Factory - aprovação HOM por política` | `release`, `dev_operations`, `dev_approval_run` e `dev_read_run`; opcionais `caller_intent`, `expected_sha` e `cycle_key` | Job `admit` (sem OIDC) e job `approve` (`pipeline/hom/hosted.py approve`) para a Release, a partir da operação DEV que promoveu todas as unidades |
| `promote-hom.yml` | `Factory - promoção HOM controlada` | `release`, `dev_operations`, `dev_approval_run`, `hom_approval_run` e `window`; opcionais `caller_intent`, `expected_sha` e `cycle_key` | Job `admit` (sem OIDC), job `copy` (`pipeline/hom/hosted.py copy`) e job `read-back` (`hosted.py verify`) |
| `recover-hom.yml` | `Factory - recovery HOM controlado` | `release`, `source_op`, `reason`, `window` e, opcionais, `plan_only` (booleano, padrão `false`; com `true` só consulta o plano e não executa a recovery nem o `read-back`; ver `docs/runbooks/recover-hom.md`, seção 5A) e `recovery_operation` | Job `recover` (`pipeline/hom/hosted.py recover`) e job `read-back` (`hosted.py read-recovery`), sobre uma promoção HOM anterior, com o motivo registrado na janela |

**O que depende de prova real.** A primeira execução DEV completa produz o resultado DEV admissível que a aprovação HOM
exige; ela está demonstrada pelo run `47062837709` (#179, comentário 7372105461). A política HOM está habilitada para `dotnet10` e `nodejs24` (a `dotnet10` desde o #450); para outra
unidade, estes workflows recusam sem promover.

**O job `admit` e os três inputs da via automática (#367).** `approve-policy-hom.yml` e `promote-hom.yml` ganharam
os inputs opcionais `caller_intent` (run, tentativa, id do artifact e digest do ZIP da intenção automática),
`expected_sha` (a cabeça protegida a que o ciclo DEV está ligado) e `cycle_key` (a chave natural da continuação). O job
`admit` roda antes dos jobs com OIDC, com `contents: read` e `actions: read` e **sem `id-token`**, limite de 7 minutos. Ele só
roda quando os três inputs vêm preenchidos, `expected_sha` é o `GITHUB_SHA`, o ator e o ator que disparou são
`github-actions[bot]`, a tentativa é 1 e a ref é a `develop` protegida; instala o núcleo fixado e roda
`pipeline/scripts/cycle_hom.py admit-approve` ou `admit-promote`, que confere a intenção contra o run de origem e exige
`CYCLE_HOM_ENABLED == 'true'`. Os jobs com OIDC só seguem nessa via se `admit` terminou em `success` com `admitted == 'true'`.

**Duas vias de despacho, mutuamente exclusivas** (lidas nas condições `if` dos jobs):
- **Via controlada (manual):** os três inputs vazios, a variável `CYCLE_HOM_ENABLED` **apagada** (o valor da variável tem de
  ser vazio: com `false` a via controlada fica **bloqueada**, porque `false` não é vazio), ator humano e `admit` pulado.
  Remover a variável recupera a via manual.
- **Via automática:** a descrita acima, só com `CYCLE_HOM_ENABLED == 'true'`.

**Estado do elo.** Implementado e **desligado** (#367, `develop` `b31cfa20`, recibo #240/7413067919): a variável não
existe hoje entre as 19 variáveis do repositório (lidas por GET em 04/12), e nenhum run automático da HOM foi executado.
Este guia não declara a autonomia da HOM como comprovada.

## 3.24 `coverage-capture.yml`: a captura única da cobertura D41/D46 (#217, ato 7; opção a) de 7372815564)

**Gatilho e guarda.** Só `workflow_dispatch(unit, version)` na `develop` protegida (`github.ref_protected`), no repositório oficial. As permissões são só `contents: read`: sem `id-token`, sem segredo, sem Environment e sem AWS. O checkout é o do SHA despachado, com `persist-credentials: false`.

**Passos:**
1. Confere `gpg`, `gpgv`, `docker` e `git` pelo nome.
2. Prepara a emulação `arm64` com o `docker/setup-qemu-action` (o mesmo pino do build, com a imagem binfmt fixada pelo digest do índice, sem tag e sem cache), porque o `medir` roda o `bin/node` oficial de `arm64` na imagem de execução e o runner é x64.
3. Baixa a imagem de execução por digest, uma plataforma por vez (o manifesto de `linux/amd64` e o de `linux/arm64`, cada um pelo digest próprio, conforme `node_gate.RAW_RUNTIME_PLATFORMS`) e prova cada uma com `uname -m` dentro dela. Um runner novo não tem a imagem, e foi a falta dela que fechou a tentativa 1 (#218/7402381068; seção 3.25). O `medir` liga de novo cada digest ao índice fixado antes de usá-lo e lê o registry no máximo duas vezes (#370).
4. Valida `unit` (`nodejs22` ou `nodejs24`) e `version` (`x.y.z` canônico), e confere que o `HEAD` do checkout é o `GITHUB_SHA`.
5. Roda `pipeline/scripts/coverage_capture.py capturar` com `env -i`: só `PATH`, `HOME`, `LC_ALL` e `PYTHONDONTWRITEBYTECODE`, sem token.
6. O script, com o código e as chaves do próprio commit (o commit de confiança é o `HEAD`), executa nesta ordem:
   - `adquirir` e `montar` da release assinada;
   - `medir`;
   - a árvore candidata como dado;
   - a c1 primeiro; depois a D46 e a c3, ambas no pacote do cvelistV5 da c1 (os registros CVE 5 da D46 saem desse pacote, não do `cveawg`), uma vez cada;
   - e, sem rede, a `proposta/`: o conjunto fechado da classe `coverage_evidence`.
7. Publica um único artifact, `coverage-capture-r<run>-a<tentativa>`, só se a captura passou.
   - A retenção é de 90 dias, como evidência (RD-09, em `.github/artifact-retention.json`).
   - O conteúdo: `release/`, `d46/`, `c1/`, `c3/`, `proposta/`, `bulk/` e `MANIFEST.json`.
   - O pacote do cvelistV5 vai uma vez só, em `bulk/cvelist-bulk`. O `MANIFEST.json` (`shared`) diz onde cada captura o tinha, e o consumidor o põe de volta nesses caminhos.

**Falha fechada.** Uma captura incompleta da D46, um registro faltando na c1 ou na c3, a c3 noutro pacote, um recorte que não se reproduz, uma composição que muda entre duas execuções, ou um `avaliar` sem proposta: qualquer um termina em `RESULT FAIL <passo>`, sem `MANIFEST.json` e sem artifact.

**Matriz de identidades:** função `planning`, `workflow_dispatch`, sem `id-token` e sem role. Os consumidores são o `mechanical-update.yml` (OP 2), que autentica o run e o artifact e deriva tudo de novo, offline, e a prova da seção 3.25 (`coverage-capture-proof.yml`). **Mesmo commit:** captura e prova têm de rodar no mesmo commit da `develop`, porque a verificação do `MANIFEST.json` exige que o `trusted_sha` dele seja o `GITHUB_SHA` da prova (`check_manifest`); uma captura de um commit anterior não serve a uma prova de um commit novo. A captura e a prova hospedadas ocorreram com `COVERAGE_CLASS_ENABLED=False` (seção 3.25). O ato 7 ativou a classe com a integração do [PR #379](https://github.com/alric-corp/alric-containers-image-base-v2/pull/379).

## 3.25 `coverage-capture-proof.yml`: a prova de funcionamento do consumidor da cobertura D41/D46 (#218)

**Gatilho e guarda.** Só `workflow_dispatch` na `develop` protegida (`github.ref_protected`), no repositório oficial, com cinco inputs obrigatórios: `unit`, `version`, `capture_run`, `capture_attempt` e `capture_digest`. As permissões do job são `contents: read` e `actions: read`: sem `id-token`, sem segredo, sem Environment e sem AWS. Grupo de concorrência `coverage-capture-proof`, sem cancelar em andamento; limite de 90 minutos no job e de 80 no passo da prova.

**Passos.**
1. Checkout do SHA despachado, sem credenciais persistidas, e Python 3.15.
2. Confere `gpg`, `gpgv`, `docker` e `git` pelo nome.
3. Prepara a emulação `arm64` (`docker/setup-qemu-action`, pino do build, binfmt por digest) e baixa a imagem de execução por digest de cada plataforma, provada com `uname -m`, como na seção 3.24: o consumidor roda o mesmo `medir` (#370).
4. Valida os inputs (`unit` `nodejs22` ou `nodejs24`, `version` `x.y.z`, run e tentativa numéricos, digest `sha256:<64 hex>`) e que o `HEAD` é o `GITHUB_SHA`.
5. Roda `pipeline/scripts/mechanical_update_prove.py` com o código do próprio commit. O script autentica a captura nomeada, a extrai e deriva tudo de novo, offline (a seção 3.15 descreve a cadeia).
6. Publica só o `proof.json`, também depois de um HOLD, como `coverage-capture-proof-r<run>-a<tentativa>`, retenção de 90 dias (RD-09, em `.github/artifact-retention.json`). Nunca a captura nem a pasta de trabalho.

**O que não faz.** Segundo o cabeçalho do YAML, não decide nada, não abre PR, não escreve no GitHub e não liga a classe. O resultado é `REPRODUCED` ou um HOLD com o código.

**Mesmo commit.** A prova só aceita uma captura do mesmo commit da `develop` em que ela roda (veja a seção 3.24): o run e o `MANIFEST.json` da captura têm de carregar o `trusted_sha` da prova.

**Prova hospedada de 04/12.** A primeira captura, `47273296481/a1` sobre `dc9bfeea`, falhou em `medir` com saída 125 porque o runner ainda não tinha a imagem de execução fixada. O #370 preparou a emulação `arm64` e a imagem por digest das duas plataformas nos dois workflows, como descrito nas seções 3.24 e 3.25. [Recibo da primeira tentativa](https://github.com/alric-corp/alric-containers-image-base-v2/issues/218#issuecomment-7402381068)

Na `develop` protegida `802d8496`, a captura `47364374402/a1` publicou seu ZIP e a prova `47366253678/a1` o autenticou. O percurso hospedado chegou até a D46: `montar`, `verificar` (zero diferenças), `medir` e recalcular a D46 com os mesmos bytes. A prova terminou com saída 2. O `proof.json` registrou `HOLD D46_NOT_PASSED` e `approval: none`. As 14 regressões justificam a recusa da candidata de controle `nodejs22` `22.23.5`. [Resultado hospedado](https://github.com/alric-corp/alric-containers-image-base-v2/issues/218#issuecomment-7416332983) · [Leitura independente](https://github.com/alric-corp/alric-containers-image-base-v2/issues/218#issuecomment-7421074646)

O percurso posterior à D46 (c1, c3, `decidir` e `avaliar`) foi observado somente no diagnóstico offline. A prova positiva hospedada depende de uma candidata real que passe pela D46.
