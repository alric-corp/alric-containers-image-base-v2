# Contrato de build por unidade e publicação na V2, recorte DEV (CL-15, #23)

| Informação | Valor |
| --- | --- |
| Escopo | Recorte DEV: procedência dos insumos transplantados, independência da V1, paridade entre definições e catálogo, build e validação por run, lote, publicação por digest, assinatura e attestations, retomada de falha parcial, idempotência dos registros, identidade de publicação e fronteiras com CL-10, CL-12, CL-14 e CL-17. Não cobre HOM nem recovery. |
| Autoria | Kiro Worker, por OWNER_DECISION A6 ([#23/7474600710](https://github.com/alric-corp/alric-containers-image-base-v2/issues/23#issuecomment-7474600710)), só para esta entrega. A revisão independente é do Codex. A designação não é aceite antecipado. |
| Base | `develop` em `5a24cfc042e728ed38f8698df04e696e542f8f0b` |
| Decisões que regem | D4 = A, no que a decisão registra (`decisao-d4-build-por-unidade.md` §2 a §3, ver §2 item 1 e §5); D-R2, D-R3 (em parte substituída, §14) e D-R6 do Owner (2026-10-31); DEC-35 (#10/6703600644, item 4); D11 (#211/6998956195); role única (#20/6631481817) e D53 (#36/7045737262). Este contrato não decide nenhuma delas. |
| Precedência | contratos > acordo de trabalho > `AGENTS.md` > brief |
| Contratos vizinhos | CL-10 (identidade e permissões), CL-12 (registros e aprovação), CL-13 (registry ECR), CL-14 (verificação), CL-17 (empacotamento da CLI) |
| Estado | Proposto. Nenhuma decisão do Owner está tomada por este texto: as seis pendências (D-A a D-F) estão no §19. |

## 1. Termos

1. **Membro**: uma definição `pipeline/frameworks/<membro>.yaml`; um artefato do catálogo.
2. **Unidade**: o par runtime e `-dev` do catálogo (`ReleaseUnit`). O catálogo em vigor é o da CLI instalada no commit despachado, `catalog_artifacts()` (`src/distroless_factory/catalog/units.py:33`). O contrato não repete a contagem de unidades nem de artefatos (§7).
3. **Run**: uma execução de `build-scan-publish-dev.yml`. **Tentativa**: o `run_attempt` do run.
4. **Lote**: duas ou mais unidades completas num único run.
5. **Release de build**: `r<run_id>-a<run_attempt>`, igual para todos os membros do run.
6. **Digest de índice**: o `sha256` do índice OCI multiarquitetura de um membro, gravado como `<membro>=<digest>` pelo job de build.
7. **Etapa**: build-scan, publish, sign, register, verificação CL-14. Cada uma é um workflow ou job com run e artefato próprios (§10).

## 2. Princípios e limites do contrato

1. **Três planos, que este contrato não mistura (detalhe no §5).** (a) *Decidido*: D4 = A e D-R6 do Owner. A fonte da D4 (§2 e §3) registra em A a chamada ao executor compartilhado pinado por SHA completo, com a V2 dona de tudo depois do artefato validado, e separa em B o build próprio. A unidade completa por lote e a ausência de lote FULL também vêm daí. (b) *Executado hoje*: o código da V2 constrói e valida com fluxo próprio, sem consumir código, workflow nem executor da V1 (§3, §4 e §5 item 2), o que a D4 descreve na opção B e não na A. (c) *Submetido e pendente*: a substituição da premissa do executor é a decisão D-B (§19), que é do Owner. Este contrato preserva a construção por unidade completa e a independência observada da V1 (§3), e não afirma que D4 = A decidiu o fluxo próprio.
2. Não há transação atômica entre push, assinatura, attestations e registro (D-R2). Cada etapa é observável e termina num estado nomeado (§10).
3. O contrato não cria, altera nem lê IAM, não executa AWS e não decide DEC-09, DEC-22, DEC-30 nem a redação final do critério 7 da #23 (§19).
4. **Mecanismo e limite.** Cada garantia abaixo nomeia o mecanismo (código ou teste) e o que ele não cobre. Onde o mecanismo é só leitura de código, o contrato diz isso e o §17 liga a garantia a um teste.
5. Cada afirmação de código tem caminho e, quando útil, linha. A linha informa; o que vincula é o literal da tabela de âncoras do §18, que o teste `tests/contracts/test_contrato_build_por_unidade_cl_15.py` confere no arquivo real.

## 3. Procedência dos insumos transplantados e independência da V1 (critério 1)

1. **Fonte e lista.** `pipeline/PROCEDENCIA.md` é a lista de transplante. A fonte é `alric-corp/alric-containers-image-base` no commit `87e59b4f2b5a5a55fa3d23da1cfcd76ab516ee0f`. A tabela tem 25 linhas, cada uma com caminho de origem, **OID de blob Git**, SHA-256 de origem, SHA-256 atual e situação. As 4 linhas alteradas depois do transplante (`dotnet10`, `dotnet10-dev`, `nodejs22`, `nodejs22-dev`) estão declaradas como **alterado**, com o commit da alteração.
2. **Mecanismo.** `tests/contracts/test_procedencia_integridade.py` (#421): cada linha idêntica confere SHA-256 e OID; cada alterada cita commit e difere da origem; edição silenciosa de arquivo, de tabela ou declaração removida falham. Não cobre o segundo repositório da V1 (`922b20e31e3722c25e64fc0d51cd2a8949c6a8f4`, só origem dos digests das imagens de ferramenta, sem lista por blob).
3. **Não transplantados.** `tests/runtime/` e `.github/scripts/*.py`, citados na #26, não existem na V2. O contrato registra a ausência e não promete transplante.
4. **Nenhuma dependência de runtime da V1.** Definição e mecanismo: `tests/architecture/test_no_v1_runtime_dependency.py` (#422), análise léxica e de AST de `src/`, `pipeline/` e `tools/`, com allowlist de referências históricas sem entrada obsoleta. Não cobre dependência transitiva de pacote instalado nem caminho da V1 montado por variável.
5. **Referências que não são dependência.** Fixtures e vetores gravados, docstrings, recibos históricos e a palavra "V1" em URL de terceiros são dado ou prosa e só passam pela allowlist, um a um.

## 4. Build por unidade

1. **Entrada.** `workflow_dispatch` apenas, com `sha` (40 hex, igual a `GITHUB_SHA`), `window` e exatamente uma de duas formas: `unit` ou `units` (duas ou mais, separadas por espaço), nunca as duas. `publish` (booleano, padrão `false`) liga o job de publicação. (`.github/workflows/build-scan-publish-dev.yml:50-66`; validação no primeiro passo do job `build-scan`.)
2. **Seleção.** Os membros vêm da CLI instalada, não de lista escrita no workflow: `catalog_unit.py members <unidade>` ou `members-of-units "<unidades>"` (`build-scan-publish-dev.yml:200-205`; `pipeline/scripts/catalog_unit.py:151`). A saída `batch` é verdadeira exatamente quando a seleção resolvida tem duas ou mais unidades. Um membro sem `pipeline/frameworks/<membro>.yaml` para o job antes de qualquer build.
3. **Ordem.** Os membros ficam na ordem do catálogo, qualquer que seja a ordem do despacho.
4. **Build.** Por membro: `apko lock` uma vez (o lock fica no layout e seu SHA-256 é tomado antes do build), `apko build` consumindo esse lock, `oci_artifact.py prepare` e `apko_lock_binding.py bind` (liga membro, lock, run, tentativa e SHA). As imagens de ferramenta (apko, melange) são fixadas por digest no próprio workflow (`:84-85`), o Trivy por versão e as actions por SHA. O pacote de certificados do Melange é construído uma vez por run, por arquitetura, antes do `apko` de qualquer membro (§8).
5. **Job sem AWS.** `build-scan` tem só `contents: read`, sem token OIDC e sem segredo. Produz layouts OCI, SBOMs e evidência do Trivy como artefatos do run (`oci-layouts-<t>`, `sbom-and-build-inputs-<t>`, `scan-evidence-<t>`).
6. **Saída.** Uma linha `MEMBRO=sha256:<64 hex>` por membro, em ordem de catálogo, lida de `oci_artifact.py verify`. É tudo o que o job de publicação recebe do build além dos layouts.
7. **Unidade única e lote.** Unidade única: um achado do scan falha o job. Lote: um achado é evidência e não falha o job (Q-5 b); um erro do scan (Trivy que não rodou, relatório ilegível, arquitetura trocada, evidência incompleta) falha. A distinção usa código de saída e arquivos (`scan_counts.py --batch`, `scan_batch_summary.py`), nunca o log. O veredito de vulnerabilidade é o gate `SCAN` da promoção, não este workflow.
8. **Não cobre:** a corretude do conteúdo das definições (§6); o veredito de vulnerabilidade; a reprodutibilidade bit a bit entre runs (um novo run é outra release e pode ter outro digest).

## 5. Validação por run e o "executor" da V2 (critério 3)

1. **Premissa da #23 e o que cada fonte diz.**
   - *Decidido (D4 = A, D-R6; `decisao-d4-build-por-unidade.md` §2 a §3).* A opção A consome o executor compartilhado no contrato atual, pinado por SHA completo, e a V2 é dona do que vem depois do artefato validado. A opção B, build próprio, é outra opção da mesma fonte. A #23 repete a premissa: "uma chamada de validação por run" ao executor, com pin por SHA completo.
   - *Executado hoje (código).* A V2 não consome esse executor: `build-scan-publish-dev.yml` não tem `uses:` de workflow reutilizável da V1, monta apko e melange por digest e instala a CLI da V2 a partir de um wheel construído do commit despachado, com ferramentas de build travadas por hash (CL-17 §5). O que o código faz corresponde ao fluxo próprio, não ao descrito em A.
   - *Substituição de premissa submetida, PENDENTE (D-B, §19).* Chamar de "executor da V2" o conjunto formado pelo workflow no commit despachado, a CLI da V2 construída desse commit e as imagens de ferramenta por digest é a proposta B1 e **não é definição vigente**: só vale se o Owner a decidir. Até lá o critério 3 da #23 fica parcial (§16). Este contrato descreve o que o código executa e não decide D-A a D-F.
2. **Uma resolução de seleção por run.** O job `build-scan` tem exatamente um passo `id: selection`, e só ele chama `catalog_unit.py`. Seu produto (arquivo de membros e saída `batch`) é a única fonte de membros dos demais passos, que leem esse arquivo e nunca uma lista literal. Mecanismo: teste T-2 (§17). **Não cobre:** os jobs `sign` e `register` refazem a resolução com o catálogo da CLI que eles próprios instalam; é conferência de consistência de outra etapa e não conta como segunda validação do build.
3. **Lote só de unidades completas.** Uma seleção que não seja uma unidade completa, ou duas ou mais unidades completas, para antes de qualquer build. Mecanismo: `build_tests/test_catalog_unit.py` e `tests/contracts/test_build_scan_batch_workflow.py`.
4. **Um run é uma release.** Um lote tem um commit, um `run_started_at` e uma release de build para todos os membros; nada é derivado por membro. Um novo run é outra release, mesmo com o mesmo lote.
5. **Provas hospedadas, citadas e não relidas:** lote, run 43737597701 tentativa 1 (#177, OWNER_DECISION #177/6900115506); unidade única, run 47573988679 tentativa 1 (#36/7446960956).

## 6. Paridade entre definições e catálogo (critério 2)

1. **Regra.** O conjunto de nomes de `pipeline/frameworks/*.yaml` é igual ao conjunto de `catalog_artifacts()`, e cada unidade tem o par runtime e `-dev`.
2. **Mecanismo, em dois testes encadeados.** (a) `tests/unit/catalog/test_infra_parity.py` fixa `infra/catalog/artifacts.json == list(catalog_artifacts())`. (b) `tests/contracts/test_frameworks_catalog_parity.py` (#407, integrado) compara os nomes de `pipeline/frameworks/` com o catálogo nos dois sentidos e falha em definição ausente, extra, de nome ou extensão diferente, oculta ou em subdiretório. A cadeia (a)+(b) fecha por dois testes; o contrato não diz que um só cobre. O critério 2 da #23 está atendido nesse ponto.
3. **Não duplicar.** Este contrato descreve esses testes e não os reescreve. `tests/contracts/test_pipeline_frameworks.py` compara as definições com lista literal própria, que não é o catálogo.
4. **Não cobre:** o conteúdo das definições (pacotes, versões, flags) e o pin do `npm` nos `-dev` de Node (hoje há `npm` na lista de pacotes de `nodejs22-dev`, `nodejs24-dev` e `nodejs26-dev`, sem pin de versão). O texto da #23 pede registrar "pin ou validação": o contrato registra que **nenhum dos dois existe** e deixa a escolha ao Owner (§19, D-F). A faixa da validação foi decidida pela OD-R143 §6.1 (`>=12.2.3 <13`, sobre a versão upstream) e a validação é o teste `tests/contracts/test_npm_faixa_d_f.py` (§19, D-F).

## 7. Composição das unidades (critério 4)

1. O contrato não repete a contagem e não decide a composição. Vale o ADR em vigor, `docs/adr/0004-catalogo-de-doze-unidades-de-dois-membros.md`, e a função `catalog_artifacts()`. O texto da #23 que fixa a contagem de artefatos está superado: o catálogo passou pelo ADR-0003 e depois pelo ADR-0004 (D11, #211/6998956195).
2. Se a D32 (#36/7016539536) for executada, a lista do catálogo muda e este texto não. O rótulo DEC-09 e as DEC-22 e DEC-30 seguem com o Owner (D-D).

## 8. Lote e limites de isolamento do Melange (critério 8)

1. **Limite declarado.** Um lote não isola build por unidade. Uma falha em qualquer etapa compartilhada do Melange, ou em qualquer membro, falha o job `build-scan` e **nada é publicado** (`build-scan-publish-dev.yml:19-26`; `docs/engineering/build-scan-publish-dev-roteiro.md` §7 item 3). O contrato não anuncia isolamento de build por unidade.
2. **Onde o Melange é compartilhado.** (a) O pacote `image-base-ca-certificates` é construído uma vez por run, por arquitetura (`x86_64`, `aarch64`) e em sequência, num contêiner `--privileged` sobre o mesmo diretório de trabalho (`:242-250`), com corrida conhecida do espaço compartilhado evitada por um processo por arquitetura. (b) A chave de assinatura do Melange é efêmera e única do run (`:237`). (c) O repositório local `melange/packages` e o chaveiro são lidos por todos os membros em `apko lock` e `apko build`. (d) Os gates de Node e .NET rodam sobre a mesma lista de membros antes de qualquer imagem.
3. **O que o isolamento não é.** O contêiner `--privileged` é limite de execução dentro do runner efêmero; não isola membros nem unidades. O único isolamento por unidade da cadeia existe na promoção (CL-12 §4.1).
4. **Origem histórica.** O limite foi conferido no executor da V1 em `fd44ef512cf2e3ef9c65d0c005a9aa878ee26a69`. É evidência histórica, não pin; a fonte vigente é o código da V2 acima.
5. **Mecanismo.** `test_a_failure_of_any_member_fails_the_whole_batch_and_builds_nothing_after_it` (`tests/contracts/test_build_scan_batch_workflow.py`) exercita a regra com o workflow simulado. O teste T-3 (§17) fixa a ordem (chave e pacote do Melange antes de `apko`), a ausência de `continue-on-error` no workflow e a dependência `publish` sobre `build-scan`. **Não cobre:** medição real; não há prova hospedada de que "um membro que falha derruba o lote".

## 9. Publicação por digest

1. **Job.** `publish` roda só com `publish=true` e `build-scan` concluído com sucesso (`needs: build-scan`, `if: ${{ inputs.publish }}`, `:539-542`). É o único job do workflow com `id-token: write`. Grupo de concorrência `factory-v2-destination-DEV`, `cancel-in-progress: false`, compartilhado por todo workflow que escreve em DEV (KI-30 §8.6).
2. **Ordem no job**, cada passo só após o sucesso do anterior: checkout; instalação do SDK AWS só por arquivo versionado com hashes (`pipeline/requirements/aws-sdk.txt`); download dos layouts do build, depois da instalação e antes do OIDC; OIDC (§14); conferência da identidade e da conta do registry; preflight do bucket de registros com recibo retido; `publish_ecr.py` por membro; upload da evidência.
3. **Mecanismo de push.** `pipeline/scripts/publish_ecr.py` sobe camadas e configs ausentes, faz `PutImage` de cada manifesto filho e do índice **com `imageDigest` e sem `imageTag`**, e lê de volta por `BatchGetImage` e `DescribeImages` conferindo `sha256(bytes) == digest`. Não chama `GetAuthorizationToken` nem grava token em disco. `ImageAlreadyExistsException` no índice conta como sucesso (`publish_ecr.py:160-166`). Qualquer divergência sai com código 1 sem escrita de tag.
4. **Entrada de cada membro.** Linha `MEMBRO=sha256:<64 hex>` validada de novo pelo job (`^[a-z0-9][a-z0-9-]{0,62}=sha256:[0-9a-f]{64}$`) e lida para um array antes de qualquer publicação. O destino é `image-base-<membro>`.
5. **Evidência.** Um JSON por membro em `reports/publish/<membro>.json`, artefato `publish-evidence-<t>`, retenção de 90 dias (`.github/artifact-retention.json`, fixada por `tests/contracts/test_artifact_retention.py`).
6. **Não cobre:** (a) os membros são publicados **em sequência**; uma falha no meio deixa os já publicados no ECR, por digest e sem tag (§13); (b) o comportamento hospedado de `PutImage` sobre digest já presente está coberto por código e teste offline, não por prova hospedada; (c) nenhuma regra de lifecycle expira imagem sem tag nos repositórios `image-base-*` e nenhum passo da cadeia remove imagem.

## 10. Estados de publicação e o que é observável em cada etapa

Não há estado único gravado para a cadeia inteira. Os estados marcados **(contrato)** são derivados pelo leitor do que a etapa deixa e nenhum arquivo os grava; os marcados **(código)** existem no código.

| Etapa | Mecanismo | Estado observável | Artefato ou registro | Efeito no destino |
| --- | --- | --- | --- | --- |
| Build e scan | job `build-scan` | conclusão do job; saída `digests` (código) | `oci-layouts-<t>`, `scan-evidence-<t>`, `sbom-and-build-inputs-<t>` | nenhum (sem AWS) |
| Publicação | job `publish` | `NOT_PUBLISHED`: só quando a recusa é comprovadamente anterior a qualquer escrita, isto é, o passo `Publish each image by digest and read it back (signed ECR API)` não chegou a rodar (concluído como `skipped` ou ausente, por conclusão de passo na API do Actions). `PARTIALLY_PUBLISHED`: job sem sucesso e ao menos um arquivo de evidência. `EFEITO_INDETERMINADO`: job sem sucesso, o passo de publicação rodou e há zero arquivos de evidência; exige leitura do destino (CL-12) antes de qualquer conclusão. `PUBLISHED`: job com sucesso e exatamente um arquivo por membro da seleção (contrato) | `publish-evidence-<t>/<membro>.json` | imagens por digest, sem tag, em `image-base-<membro>` |
| Assinatura | `sign-dev.yml`, job `sign` | por membro `PENDING`, `SIGNING`, `SIGNED`, `VERIFIED`, `INCOMPLETE`; por unidade `COMPLETE`, `INCOMPLETE`, `NOT_PROCESSED` (código: `pipeline/scripts/sign_selection.py:265-326`) | `signing-evidence-<t>` | referrers OCI no mesmo repositório; entradas públicas no Rekor |
| Registro | `release-register-dev.yml`, `s3_releases.py` | `CREATED` ou `ALREADY_PRESENT` (código: `src/distroless_factory/lifecycle/ports.py:58-59`); conflito recusado como `RecordConflict` | registro de release create-once | um objeto de release, sem sobrescrita |
| Verificação | gate `TRUST` (CL-14) | resultado do gate | relatório do run | só leitura |

1. **Transições da assinatura.** `mark()` só aceita `PENDING→SIGNING→SIGNED→VERIFIED` (`sign_selection.py:269`), confere que a evidência do build não mudou antes de `SIGNED` e `VERIFIED` e que os bundles não mudaram entre assinar e reler. `finish()` roda com `if: ${{ !cancelled() }}` e converte tudo o que não é `PENDING` nem `VERIFIED` em `INCOMPLETE`.
2. **O estado de publicação não prova o conteúdo do ECR.** O arquivo de evidência é gravado depois do read-back. Um membro cujo `PutImage` foi aceito e cujo read-back falhou pode estar no ECR sem arquivo, **inclusive o primeiro membro**: em `pipeline/scripts/publish_ecr.py` a escrita do índice (`publish`, `PutImage` do filho e do índice) precede o `read_back` e a emissão do JSON em `main`. Reproduzido offline com stub: primeiro índice aceito, `BatchGetImage` com zero imagens, código de saída 1 e zero arquivos de evidência (T-5). Zero arquivos, portanto, **não prova ausência de imagem**: com o passo de publicação executado, é `EFEITO_INDETERMINADO`, e `NOT_PUBLISHED` fica reservado ao caso do item 4. `PARTIALLY_PUBLISHED` significa "pode haver mais imagens no ECR do que a evidência diz". A leitura do destino é da etapa independente (CL-12).
3. **Sem transação atômica.** Nenhuma etapa desfaz a anterior. Imagem publicada sem assinatura permanece por digest e sem tag até alguém removê-la por fora.
4. **Quando a ausência é provada.** Só uma fonte prova que nada foi escrito: o passo de publicação não rodou (conclusão de passo). A leitura do índice por digest que responde ausente prova apenas a ausência desse índice naquele instante, e não zero escritas: em `pipeline/scripts/publish_ecr.py` (`publish`) os manifestos filhos são gravados antes do índice, e uma recusa do índice deixa o filho aceito no destino, com código 1 e sem JSON. Uma consulta posterior pode devolver o índice ausente e o filho preservado (T-5). O código de saída 1 do script e o número de arquivos de evidência também não provam. O runner lê conclusões, jobs e passos, nunca logs (§13 item 2), e por isso não distingue, dentro do passo, uma recusa anterior à escrita de uma recusa posterior a ela.

## 11. Assinatura e attestations (DEC-35)

1. **Decisão que rege.** Cosign keyless com o OIDC do GitHub e o Sigstore público, no digest exato do índice publicado, identidade exata sem coringa, SBOM SPDX e provenance ligados ao candidato, versão da ferramenta registrada, promoção impedida quando o `TRUST` não conclui (#10/6703600644 item 4; CL-14). Excluídos pela decisão: Sigstore privado, chave estática e identidade IAM nova.
2. **Mecanismo.** `.github/workflows/sign-dev.yml`, `workflow_dispatch`, um job com `id-token: write` e `actions: read`, cosign `v3.1.3` com SHA-256 literal fixado no workflow (`COSIGN_SHA256`, `:264`). Antes de qualquer entrada pública: verifica que o run de build é `build-scan-publish-dev.yml`, despacho manual na `develop`, concluído com sucesso; liga os artefatos por identidade; valida cada membro contra layout, evidência de publicação e SBOM; e confirma que o endpoint de referrers do ECR responde para cada assunto (`:312`). Só então assina (`:385`).
3. **Produzido por membro.** Uma assinatura no digest do índice, três attestations SPDX (índice, `amd64`, `arm64`) e uma de provenance SLSA no índice: **cinco bundles** (`BUNDLES`, `sign_selection.py:36-38`). A provenance usa o commit e o run **do build**, nunca do run de assinatura.
4. **Armazenamento.** Referrers OCI 1.1 com o formato de bundle do cosign v3; nenhuma tag mutável é escrita. Nova attestation é novo referrer.
5. **Releitura.** No mesmo run, `cosign verify` e `verify-attestation` por tipo e por digest, com a mesma identidade (`:492`). O estado só chega a `VERIFIED` depois.
6. **Os quatro pontos que a CL-14 §8.1 deixou à CL-15 (DEV).** (1) Quem assina e quando: workflow próprio, depois da publicação, sem rebuild; a assinatura não passa para o build. (2) Identidade aceita: a da CL-14 §8.2 (`sign-dev.yml@refs/heads/develop`); outra unidade, workflow ou ref muda a lista dela, não esta seção. (3) Conjunto por membro: três SPDX e uma provenance; outras plataformas mudam o conjunto e exigem emenda. (4) Origem do SBOM e da provenance: o artefato `sbom-and-build-inputs-<t>` do build e `build_provenance.py`.
7. **Não idempotente por desenho.** Não há pré-checagem de "já assinado". Uma segunda execução sobre o mesmo digest cria outros referrers e novas entradas públicas no Rekor, que não podem ser retiradas. A regra de repetição é a decisão D-C: até lá, repetir **não é caminho previsto** e o `cycle_runner` não despacha a assinatura sozinho (§13).
8. **Não cobre:** avaliação de vulnerabilidade (gate `SCAN`); verificação independente (CL-14); attestations pela API do GitHub; Sigstore privado; HOM.

## 12. Registro da release, create-once e verificação

1. **Registro (CL-12).** `.github/workflows/release-register-dev.yml` resolve o run de origem pela API do Actions e exige workflow `build-scan-publish-dev.yml`, branch `develop`, conclusão `success` e a tentativa informada (`the origin run concluded ${conclusion}, not success`), baixa `publish-evidence-<t>`, exige um arquivo por membro das unidades do despacho, relê cada digest no ECR e grava create-once com releitura. Formato, versão e referência de assinatura por unidade são da CL-12, não daqui.
2. **Create-once.** `put_if_absent` com `If-None-Match: *` e releitura dos bytes; conteúdo idêntico devolve `ALREADY_PRESENT`, diferente é recusado como `RecordConflict`; um `412 PreconditionFailed` é seguido de enumeração e comparação (`src/distroless_factory/adapters/s3_releases.py:326-379`). Prova offline: `tests/unit/adapters/test_s3_releases_create_once_matrix.py` (#420). **Não há prova hospedada** de create-once repetido idêntico nem de divergente recusado: ficam abertas na #26 e no critério 3 da #39 (T-7).
3. **Verificação (CL-14).** O verificador, a identidade aceita e a leitura independente são da CL-14. A CL-15 só descreve a etapa que produz o objeto verificado (§11).

## 13. Retomada de falha parcial

Premissa: não há transação atômica (§2). A regra geral é **ler antes de escrever e escrever create-once onde o destino permite**. O `cycle_runner` (`pipeline/scripts/cycle_runner.py`, contrato #235) decide por etapa entre `RETRY`, `REMEDIATE` e `HOLD`.

| Ponto da falha | Estado deixado | Retomada prevista | Mecanismo e limite |
| --- | --- | --- | --- |
| `build-scan` | nada publicado; artefatos de evidência do run | novo despacho; é outra release | `RETRY` só quando o efeito é provadamente `NONE`. Não cobre reprodutibilidade do digest |
| `publish`, no primeiro membro, com o passo executado e zero arquivos de evidência | `EFEITO_INDETERMINADO`: a escrita do índice pode ter sido aceita antes do read-back (§10 item 2) | leitura do destino (CL-12) antes de qualquer outra decisão; depois, novo run completo | `NOT_PUBLISHED` só com o passo não executado (§10 item 4). Não cobre a distinção, sem leitura do ECR, entre recusa antes e depois da escrita (T-5) |
| `publish`, no meio dos membros | `PARTIALLY_PUBLISHED`; membros já publicados ficam no ECR por digest e sem tag; o run não termina em `success`, e o registro recusa esse run | novo run completo. **Reexecutar só os jobs falhos do mesmo run não é caminho contratado** | os dois jobs nomeiam artefatos por `run_attempt`; a conclusão de que o layout da tentativa nova não existiria numa reexecução só dos falhos é **inferida do nome, não executada** (T-5). Digest já presente no índice é sucesso, sem prova hospedada |
| `publish`, em qualquer membro, depois da escrita aceita e antes da evidência | possível imagem no ECR sem arquivo, do primeiro membro em diante (§10 item 2) | novo run; a leitura do destino é da CL-12 | o contrato não afirma ausência de imagem sem evidência |
| `sign`, no meio | membros em `SIGNED`, `VERIFIED` ou `INCOMPLETE`; entradas já públicas no Rekor permanecem | **HOLD**: decisão humana; o runner não redespacha a assinatura | `RECONCILE_BY_RERUN = ('register', 'approve')`: a assinatura não lê antes de escrever e por isso não entra. Repetir cria referrers duplicados (D-C) |
| `register` | nada gravado, ou registro idêntico presente | novo despacho do próprio registro | `REMEDIATE` com `RECONCILE`: lê o que existe e grava create-once |
| `approve` | aprovação existente encerra sem gravar | novo despacho | idem; fora do recorte, citado só pelo limite do runner |
| `TRUST`, `SCAN`, cobertura, smoke, política | recusa de gate = `failure` | nenhuma: nunca redespachado | recusa de gate não é transitória |
| `promote` | fora da CL-15 | nunca redespachado (`NEVER_REDISPATCHED = ('promote',)`) | só a leitura independente decide o que ocorreu |

1. Limites de tentativas e duração são do contrato do #235, não deste.
2. Uma causa que a API não prova não tem código e é `HOLD`. O runner lê conclusões, jobs e passos, nunca logs.
3. **O que este contrato acrescenta:** nomear o estado de cada etapa (§10), declarar que repetir a assinatura e reexecutar só os jobs falhos de publicação não são caminhos previstos, e exigir T-5 e T-6.
4. **Não cobre:** limpeza de imagens publicadas e não registradas; coordenação entre dois runs no mesmo destino (o grupo de concorrência serializa, não deduplica). A regra de publicação parcial é a decisão D-E.

## 14. Identidade de publicação (critério 7, reconciliado com a role única)

1. **O que a #23 pedia.** Identidade de publicação **distinta** da operator, declarada na IaC, com emenda da CL-10 (D-R3, 2026-10-31).
2. **O que foi decidido depois.** #20/6631481817: uma única role de pipeline em DEV, externa à IaC, criada e mantida pelo Owner. D53 (#36/7045737262): é a única role AWS da Factory, e nenhuma role nova sem decisão explícita do Owner. DEC-35 já excluía identidade IAM nova. A IaC não cria role IAM (CL-10).
3. **Texto proposto, que só vale com a decisão D-A:**
   - (a) Esta CL **não cria nem exige identidade AWS nova** e não reintroduz a identidade distinta de D-R3. O que o critério 7 pedia como emenda da CL-10 fica sem objeto por decisão posterior do Owner.
   - (b) Os jobs que escrevem em DEV no escopo desta CL, `publish` de `build-scan-publish-dev.yml` e `sign` de `sign-dev.yml`, assumem a role por GitHub OIDC num único passo `aws-actions/configure-aws-credentials` cada, com `role-to-assume: ${{ vars.FACTORY_V2_DEV_OPERATOR_ROLE_ARN }}` (`build-scan-publish-dev.yml:599-601`; `sign-dev.yml:277-281`). Teste T-8.
   - (c) O job `build-scan` não tem AWS: `permissions: contents: read`, sem `id-token`. A separação de privilégio da cadeia é **por job e por workflow**, não por identidade.
   - (d) A identidade de **assinatura** é outra: a identidade OIDC do GitHub no certificado Fulcio (`sign-dev.yml@refs/heads/develop`), aceita pela CL-14 §8.2. Não é identidade AWS.
   - (e) A conferência de que a role única cobre push, leitura de ECR para o cosign e registro é **read-back do Owner** (CL-10), com a exceção nomeada X-1 (token do registry em `Resource: "*"`) para a assinatura. Este contrato **não lê IAM** e não afirma o conteúdo da inline.
   - (f) **Risco residual (D53):** a role única permite as operações de todos os workflows; quando um código se recusa a uma operação que a role permite, o isolamento é só do código. Mitigações existentes: trust por IDs fixos, grupo de concorrência por destino, `workflow_dispatch` apenas, actions por SHA e releitura da conta antes de escrever. O contrato registra o risco e não o elimina.
   - (g) **Lista de arquivos da implementação** (a parte do critério 7 que continua útil): nenhuma alteração de IaC. Os arquivos desta CL que assumem a role são os dois workflows de (b).
4. **Fora do recorte e fora da cobertura de T-8.** Outros workflows de DEV leem o nome da role de outra fonte (variável de repositório em passos de script, ou o segredo de configuração que `release-register-dev.yml` e `promote-dev.yml` comparam com a variável) e os de HOM têm variável própria. A matriz de identidades (`docs/engineering/matriz-identidades-autonomia.md`, #218 e #234) e o `identity-gate.yml` são a fonte vigente desses workflows. Este contrato não os cobre nem os interpreta contra a D53.
5. **A redação final do critério 7 da #23 e da #39 §4 é do Owner** (D-A). O titular não a fecha.

## 15. Fronteiras entre CL-12, CL-14, CL-15 e CL-10

| Assunto | CL-15 (este) | CL-12 (#24) | CL-14 (#25) | CL-10 |
| --- | --- | --- | --- | --- |
| Procedência, definições, build, scan, lote | **define** | consome o resultado | não | não |
| Push por digest e read-back do ECR | **define** mecanismo e evidência de publicação | define a releitura do destino e a aprovação | não | permissões de ECR |
| Assinatura e attestations | descreve o processo que produz o objeto (§11) | referencia por unidade no registro | **define** a verificação e a identidade aceita | não |
| Registro, create-once, formato | descreve gatilho e ordem (§12) | **define** formato, versão, ausências, aprovação | não | bucket e permissões |
| Estado de cada etapa | nomeia (§10) | estados do registro | resultado do gate | não |
| Identidade AWS | só registra a role única (§14) | referencia a role única | não | **define** requisitos e read-back |
| Retomada | regra por etapa (§13) | reconciliação do registro | reexecutável, só leitura | não |
| Promoção, `stable`, HOM, recovery | não | sim | sim | sim |

Regra de conflito: a CL-15 não redefine o que CL-12, CL-14 ou CL-10 definem. Em dúvida vale a que define (negrito) e a CL-15 recebe emenda de remissão.

## 16. Critérios da #23 contra a `develop`

| # | Estado | Seção | Evidência | Residual |
| --- | --- | --- | --- | --- |
| 1 procedência e V1 | atendido no recorte | §3 | `pipeline/PROCEDENCIA.md`; `tests/contracts/test_procedencia_integridade.py` (#421); `tests/architecture/test_no_v1_runtime_dependency.py` (#422) | dependência transitiva e caminho por variável fora do alcance; segundo repositório da V1 sem lista por blob |
| 2 paridade | atendido | §6 | `tests/contracts/test_frameworks_catalog_parity.py` (#407); `tests/unit/catalog/test_infra_parity.py` | conteúdo das definições; a validação do npm (D-F) é o teste `tests/contracts/test_npm_faixa_d_f.py`, com a `nodejs22-dev` em `SEM_BASELINE` |
| 3 uma validação por run | parcial até o aceite de D-B | §5 | passo `selection`; T-2 | premissa do executor da V1 sem objeto (D-B) |
| 4 estado da DEC-09 | parcial | §7 | ADR-0004; `catalog_artifacts()` | rótulos DEC-09, DEC-22 e DEC-30 (D-D) |
| 5 revisão do Codex | pendente | este arquivo | nenhum REVIEW_RESULT ainda | depende do parecer no SHA exato |
| 6 publicação, assinatura, retomada | parcial | §9 a §13 | `publish_ecr.py`; `sign-dev.yml`; `sign_selection.py`; `cycle_runner.py`; T-5, T-6 | assinatura não idempotente (D-C); publicação parcial (D-E); sem prova hospedada de create-once (T-7) |
| 7 identidade | parcial | §14 | `sign-dev.yml:277-281`; `build-scan-publish-dev.yml:599-601`; T-8 | redação do critério (D-A); read-back do Owner |
| 8 limite do lote | atendido no texto e no teste | §8 | T-3; teste do lote simulado | sem prova hospedada |

## 17. Cenários e testes

Todos em `tests/contracts/test_contrato_build_por_unidade_cl_15.py`, salvo onde outro arquivo é citado. Os testes leem o texto real dos workflows, o código e este contrato, e cada regra tem contraprova (uma mutação do texto que o teste deve rejeitar).

| ID | Cenário | Estado |
| --- | --- | --- |
| P-1 | Paridade definições e catálogo | integrado (#407) |
| S-1, S-2 | Seleção parcial recusada; falha de um membro falha o lote | existem em `tests/contracts/test_build_scan_batch_workflow.py` |
| T-1 | Independência da V1 | integrado (#422) |
| T-2 | Exatamente uma resolução de seleção por run e nenhuma lista literal de membros | este arquivo |
| T-3 | Ordem do Melange antes do `apko`; sem `continue-on-error`; `publish` depende de `build-scan` e só ele tem `id-token` | este arquivo |
| T-4 | Integridade da procedência | integrado (#421) |
| T-5 | Publicação parcial: artefatos por tentativa, um arquivo de evidência por membro, registro só de run em `success`, runner sem reexecução de `publish` nem de `sign`; primeiro índice aceito no stub com read-back vazio deixa código 1 e zero arquivos (efeito indeterminado, não `NOT_PUBLISHED`); recusa anterior à escrita não escreve; estados do §10 | este arquivo (parte offline) |
| T-6 | Repetição da assinatura | só o **estado atual** (sem pré-checagem e fora de `RECONCILE_BY_RERUN`); o teste muda se o Owner decidir D-C diferente de C1 |
| T-7 offline | Create-once repetido e divergente recusado, com stub | integrado (#420) |
| T-7 hospedado | Create-once repetido e divergente recusado em run real | **não executado**; pendente de janela e limite de Actions do Owner; nenhum teste deste arquivo o cobre nem o simula |
| T-8 | Um único passo OIDC por workflow de escrita desta CL, com a variável da role e sem ARN literal | este arquivo |
| C-1 | Ligação contrato e código: âncoras do §18, caminhos citados, estados de assinatura e contagem de bundles, decisões pendentes, ausência de contagem de catálogo | este arquivo |

## 18. Âncoras verificadas contra o código

O teste C-1 confere que cada literal abaixo existe no arquivo indicado. Se o código mudar e a linha desaparecer, o contrato precisa ser emendado.

| Arquivo | Literal |
| --- | --- |
| `.github/workflows/build-scan-publish-dev.yml` | `id: selection` |
| `.github/workflows/build-scan-publish-dev.yml` | `catalog_unit.py" members-of-units` |
| `.github/workflows/build-scan-publish-dev.yml` | `needs: build-scan` |
| `.github/workflows/build-scan-publish-dev.yml` | `name: oci-layouts-${{ github.run_attempt }}` |
| `.github/workflows/build-scan-publish-dev.yml` | `name: publish-evidence-${{ github.run_attempt }}` |
| `.github/workflows/build-scan-publish-dev.yml` | `group: factory-v2-destination-DEV` |
| `.github/workflows/build-scan-publish-dev.yml` | `role-to-assume: ${{ vars.FACTORY_V2_DEV_OPERATOR_ROLE_ARN }}` |
| `.github/workflows/sign-dev.yml` | `COSIGN_VERSION: v3.1.3` |
| `.github/workflows/sign-dev.yml` | `COSIGN_SHA256: 4629c757b7618056f8ddd7e2625ae9fdd94c0372a65049520bc7d9df9efc7f71` |
| `.github/workflows/sign-dev.yml` | `group: factory-v2-destination-DEV` |
| `.github/workflows/sign-dev.yml` | `role-to-assume: ${{ vars.FACTORY_V2_DEV_OPERATOR_ROLE_ARN }}` |
| `.github/workflows/release-register-dev.yml` | `the origin run concluded ${conclusion}, not success` |
| `pipeline/scripts/publish_ecr.py` | `imageTag is NEVER sent` |
| `pipeline/scripts/publish_ecr.py` | `ImageAlreadyExistsException` |
| `pipeline/scripts/sign_selection.py` | `before = {"SIGNING": "PENDING", "SIGNED": "SIGNING", "VERIFIED": "SIGNED"}` |
| `pipeline/scripts/cycle_runner.py` | `RECONCILE_BY_RERUN = ('register', 'approve')` |
| `pipeline/scripts/cycle_runner.py` | `NEVER_REDISPATCHED = ('promote',)` |
| `src/distroless_factory/adapters/s3_releases.py` | `PreconditionFailed` |
| `src/distroless_factory/lifecycle/ports.py` | `ALREADY_PRESENT = 'ALREADY_PRESENT'` |
| `src/distroless_factory/catalog/units.py` | `def catalog_artifacts` |
| `pipeline/PROCEDENCIA.md` | `87e59b4f2b5a5a55fa3d23da1cfcd76ab516ee0f` |

## 19. Decisões do Owner pendentes

Nenhuma está decidida por este contrato. Cada opção diz o que exige. A recomendação do autor é só recomendação.

**D-A. Redação do critério 7 sob a D53. PENDENTE (Owner).**
- A1: fechar o critério 7 e a #39 §4 como sem objeto por decisão posterior (#20, D53), manter a role única e registrar o risco residual. Nenhuma mudança de workflow, IaC ou IAM.
- A2: manter a identidade distinta de publicação. Revoga em parte a D53; exige role nova criada e lida pelo Owner, emenda da CL-10, mudança de `publish` e `sign`, nova trust e novo read-back.
- A3: A1 mais o teste T-8 e um read-back do Owner específico das ações de publicação. Nenhuma role nova.
- Recomendação: A3. T-8 já existe neste contrato e vale com A1 ou A3; com A2 ele muda.

**D-B. O que é o "executor" da V2 (critério 3 e DEC-30). PENDENTE (Owner).**
- B1: o executor é o conjunto do §5 item 1. A chamada ao executor da V1 com pin por SHA deixa de existir e a DEC-30 fica sem objeto. Nenhuma mudança de código.
- B2: exigir o consumo do executor compartilhado da V1 pinado por SHA completo. Reintroduz dependência de runtime da V1 (contradiz o critério 1 e T-1), o SHA completo de `fd44ef5` não está definido e exige reescrever o workflow.
- Recomendação: B1, que é o que o código faz desde o primeiro run hospedado.

**D-C. Repetição da assinatura sobre o mesmo digest. PENDENTE (Owner).**
- C1: manter: repetir não é caminho previsto, a falha parcial é `HOLD` humano. Nenhuma mudança de código.
- C2: pré-checagem de "já assinado" que recusa a repetição. Altera `sign-dev.yml` (reserva, revisão dupla, prova hospedada e consumo de Actions com limite explícito do Owner).
- C3: aceitar a duplicata e registrar. Referrers e entradas públicas extras e permanentes no Rekor; o verificador da CL-14 precisa tolerar vários referrers por digest.
- Recomendação: C1 agora, C2 depois. O teste T-6 fixa C1.

**D-D. Rótulos DEC-09, DEC-22 e DEC-30. PENDENTE (Owner).**
- D1: registrar DEC-09 como substituída pela D11, DEC-30 como sem objeto (com B1) e DEC-22 ligada à D32.
- D2: D1 e mandar executar a D32. Muda catálogo, definições e testes, em outro item.
- D3: manter os três abertos. O contrato continua válido; a #23 §6 segue com três decisões pendentes que não bloqueiam o recorte DEV.
- Recomendação: D1.

**D-E. Regra de publicação parcial e reexecução. PENDENTE (Owner).**
- E1: a retomada é novo run completo; reexecutar só os jobs falhos não é caminho; imagens por digest publicadas e não registradas ficam inertes até remoção externa. Nenhum código novo; custo: imagens órfãs sem regra de expiração.
- E2: E1 mais prova hospedada do caminho de falha parcial. Consome Actions e exige limite por operação e janela do Owner.
- E3: tornar a publicação retomável dentro do run (ler antes de escrever cada membro). Muda workflow e `publish_ecr.py`, com nova revisão e prova hospedada.
- Recomendação: E1. O registro já recusa run sem `success`.

**D-F. Pin ou validação do `npm` nos builders `-dev` de Node (critério da #23 §4). PENDENTE (Owner).**
- F1: registrar "validação": um teste de contrato lê a versão do `npm` resolvida nas definições `-dev` de Node e falha fora de uma faixa decidida pelo Owner.
- F2: registrar "pin": fixar a versão do `npm` nas definições, o que muda `pipeline/frameworks/**` (reserva própria e nova prova de build).
- F3: manter sem pin nem validação e registrar o limite. Nenhuma mudança.
- Recomendação: F1, por não alterar as definições transplantadas.
- Decidido pela OD-R143 §6.1 (#36/7607991283): F1, com a faixa `>=12.2.3 <13` sobre a versão upstream do npm; a revisão Wolfi `-rN` fica só como procedência, sem exigência nominal. A validação é `tests/contracts/test_npm_faixa_d_f.py`, que lê o npm instalado da evidência de cada unidade, confere o `engines.node` guardado com hash e devolve `SEM_BASELINE` para a unidade sem baseline (hoje a `nodejs22-dev`). Isso não declara a CL-15 aceita (OD-R143 §6.5).

A prova hospedada de create-once repetido e de divergente recusado (T-7) segue o caminho da #26 e da #39: janela e limite de Actions registrados pelo Owner. Não é decisão nova.

## 20. Allowlist, rastreabilidade e aceite

1. **Arquivos desta entrega.** Este documento e `tests/contracts/test_contrato_build_por_unidade_cl_15.py`. Sem `.github/**`, IAM, Terraform, AWS, `AGENTS.md` (PR próprio da OP 1) nem segunda implementação do épico #26.
2. **Remissões.** D4, D-R2, D-R6, CL-09, CL-10, CL-12, CL-13, CL-14, CL-17, `build-scan-publish-dev-roteiro.md` §7, ADR-0004, #235.
3. **Aceite.** Revisão independente do Codex, sem autoria do documento, com REVIEW_RESULT no SHA exato (critério 5), e aceite do Owner. O PASS do #407 não é PASS da CL-15.
4. **Não verificado nesta entrega.** Runs hospedados e logs; o conteúdo da role única (IAM não consultado); registro de release de lote em DEV; reexecução só dos jobs falhos (inferida do nome dos artefatos).
