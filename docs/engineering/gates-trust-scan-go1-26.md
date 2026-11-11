# Gates TRUST e SCAN da go1-26 (Janela DEV V2 2)

| Informação | Valor |
| --- | --- |
| Janela | `dev-v2-j2-20261107` |
| Base | `develop` em `56bc7e529275ecaa36d7b820e08a55c6151831bc` |
| Decisões | DEC-23 (política de scan) e DEC-35 (assinatura Cosign keyless), Owner 2026-11-07 |
| Candidato | run 42346308351: `image-base-go1-26` `sha256:f88cbc7c…`, `image-base-go1-26-dev` `sha256:bbfbafce…` (não reconstruir) |

Este documento descreve os gates TRUST e SCAN implementados nesta janela, o que cada um decide e
o que não cobre. Não cria contrato; o delta da CL-14 (incrementos 2 e 3) vai em commit separado.

## SCAN — `DecScanJudge` (DEC-23)

`src/distroless_factory/adapters/scan_policy.py`. É o `ScanJudge` injetado que o
`ArtifactVerifier` chama depois de rodar o Trivy por plataforma, ligado ao digest. O verificador
já provou que o relatório é do Trivy pinado, schema 2, para a referência e a plataforma exatas,
e o transformou em `PlatformScan`; um relatório sem conclusão, ilegível, de outro digest ou sem
metadado obrigatório **nunca chega aqui** — é `Indeterminate` no verificador, nunca PASSED.

Regras (DEC-23, DEV):

- vulnerabilidade **corrigível** CRITICAL ou HIGH → FAILED (corrigível = Trivy preenche
  `FixedVersion`);
- **segredo confirmado** → FAILED;
- MEDIUM/LOW → registrados no detalhe, sem reprovar por severidade;
- vulnerabilidades **sem correção** → registradas explicitamente, sem alegar ausência de CVEs;
- o juízo não se reduz a exit code 0, não fabrica contagens e não é AlwaysPass.

**Premissa de segredo confirmado:** todo achado de segredo que o Trivy pinado reporta
(`PlatformScan.secrets`), isto é, depois das regras embutidas dele. A Fábrica não re-julga o
match e **nunca lê o valor do segredo** (`Match`/`Code` do Trivy não são lidos; só
`RuleID`/`Category`/`Severity`/`Title`). `shortcut: confia nas regras embutidas do Trivy; revisar
se o Owner adicionar allowlist de regras de segredo`.

Extensão mínima do verificador para segredos (`verifier.py`): o scan passa a usar
`--scanners vuln,secret`; o relatório ganha `Results[].Secrets`, lido em `SecretFinding` (sem o
segredo) e exposto em `PlatformScan.secrets`. Nada mais do verificador muda.

## TRUST — `CosignTrustCheck` (DEC-35)

`src/distroless_factory/adapters/trust_policy.py`. É o `TrustCheck` injetado. Verifica, no digest
exato (referência `repositório@sha256:…`, nunca tag):

1. a **assinatura keyless** com `--certificate-identity` igual à identidade exata do workflow de
   assinatura (URL do workflow na ref aceita, sem regex/coringa) e `--certificate-oidc-issuer
   https://token.actions.githubusercontent.com`;
2. as **attestations** no digest do índice: o SBOM SPDX do índice (`spdxjson`) e a provenance
   (`slsaprovenance`);
3. os **SBOMs por arquitetura** (`spdxjson`) cada um no digest do **manifesto** da sua
   plataforma (DEC-23/DEC-35 ponto 4). Como o `IndexObservation` da CL-14 traz as plataformas mas
   **não** os digests dos manifestos, o `CosignTrustCheck` recebe um resolvedor injetado
   `manifest_digests(environment, artifact, digest) -> {plataforma: digest_do_manifesto}` (a mesma
   leitura por digest que o lado da assinatura usou, do `validated-index.json`). Sem o resolvedor,
   os SBOMs por arquitetura não podem ser localizados e o gate **não conclui PASSED**.

Falha ou ausência de qualquer uma → não satisfeito (FAILED), nunca PASSED. O cosign roda pelo
mesmo transporte (`VerifierTools`) do verificador, herdando o confinamento E5/E1 que o transporte
declarar; nenhum segredo vai na linha de comando (CL-14 §5.1).

**Lacuna de porta a registrar (CL-14/CL-13):** o `IndexReader`/`IndexObservation` reporta só as
plataformas, não os digests dos manifestos por plataforma. O `CosignTrustCheck` precisa desses
digests para verificar os SBOMs por arquitetura, por isso o resolvedor é um insumo injetado
separado; a ligação final (como a composição o fornece) é do passo de integração do outro worker.

## Assinatura e attestations — `.github/workflows/sign-dev.yml` (DEC-35)

Workflow `workflow_dispatch` (só em `refs/heads/develop`, a ref que o TrustCheck aceita) que
recebe os dois digests e o run de build, instala o cosign pinado (`v3.1.3`, com o **SHA-256
literal** `4629c757…` do `cosign-linux-amd64` conferido; o checksums da release só pegaria
corrupção de transporte), assume a role externa por OIDC e, sem rebuild, assina cada índice
(keyless, Sigstore público) e anexa: o SBOM do índice e a provenance no digest do índice, e cada
SBOM por arquitetura (`sbom-x86_64`, `sbom-aarch64`) no digest do manifesto da sua plataforma.
Evidência preservada: o **bundle** de cada assinatura e attestation, os logs, a versão do cosign
e a árvore de referrers.

**Vínculo conferido antes de qualquer entrada pública no Rekor:** o workflow lê o
`validated-index.json` do artifact e confirma que o `digest` é o digest de entrada e que o
`sbom-index` descreve `SPDXRef-Package-sha256-<hex do índice>`; se não bater, **para** antes do
primeiro `cosign`. Os digests dos manifestos por arquitetura vêm do `validated-index.json`
(`platforms`), pois o `sbom-index` só lista o índice e os dois manifestos, sem inventário — o
inventário está nos SBOMs por arquitetura.

**COMMIT da provenance = `head_sha` do run de build:** o workflow lê o run de build pela API
(`actions: read`) e confirma workflow `build-scan-publish-dev.yml`, evento `workflow_dispatch`,
branch `develop` e conclusão `success`, falhando fechado; o `COMMIT` da provenance é o `head_sha`
desse run (o build 42346308351 rodou em `56bc7e5`), **não** o `GITHUB_SHA` do run de assinatura.
O `buildType` nomeia o workflow de build real deste repositório, não um repositório inexistente.

**Autenticação no ECR:** o cosign v3.1.3 embute o `amazon-ecr-credential-helper` (`ecr-login`),
mas a keychain **padrão** (`authn.DefaultKeychain`) só lê o Docker config e devolve anônimo — o ECR
responde `401`. O helper `ecr-login` só é alcançado com `--k8s-keychain`, que monta uma
multi-keychain (DefaultKeychain, Google, `ecr-login`, ACR, Alibaba, GitHub) e aí autentica pela
sessão OIDC (`cmd/cosign/cli/options/registry.go`, v3.1.3). Por isso o `sign-dev` passa
`--k8s-keychain` em todo comando do cosign que fala com o registry (passos 11 e 12) e aponta um
`DOCKER_CONFIG` novo e vazio para a DefaultKeychain não achar credencial no runner; **sem
`cosign login`**, sem token no Docker config (cuidado da L-20, #25). `AWS_ECR_DISABLE_CACHE=true`
desliga o cache do `ecr-login` (null cache, ecr-login v0.12.0). As ações IAM que o cosign usa no
ECR — `ecr:GetAuthorizationToken` (token), `ecr:BatchGetImage` (GET de manifest/referrers),
`ecr:BatchCheckLayerAvailability` (HEAD de blob), `ecr:InitiateLayerUpload`/`UploadLayerPart`/
`CompleteLayerUpload` (upload), `ecr:PutImage` (PUT do manifest) e `ecr:GetDownloadUrlForLayer`
(GET de blob) — **estão todas** na inline final que o Owner gravou em 2026-11-09 (read-back no
#20, comentário 6731211911), definida por requisitos na CL-10 §4.7: os `Sid`
`ImageBaseRepositories`, `ImageBasePublishLayers` e `SignVerifyReadLayers` da classe P-4, em todo
`image-base-*`, e o `SignVerifyAuthToken` da exceção X-1 (`ecr:GetAuthorizationToken` em `*`,
porque a ação não tem tipo de recurso). O que o token não cobre está na própria exceção.

**Flags confirmados no binário pinado v3.1.3 (`--help` local, sem contato com registry):**
- `--registry-referrers-mode` existe **só em `sign`** (valores `legacy, oci-1-1`); `attest`,
  `verify` e `verify-attestation` **não** têm esse flag. Por isso o `attest` usa o padrão da v3.
- **não há `--rekor-url` nem `--output-certificate`** na v3.1.3; a assinatura, o certificado e a
  entrada do Rekor ficam no **bundle** (`--bundle`). Não há `COSIGN_EXPERIMENTAL`/
  `--experimental-oci11` para referrers: é o padrão da v3.
- `--type slsaprovenance` mapeia para o predicate type `https://slsa.dev/provenance/v0.2` (por
  isso a provenance é v0.2, coerente com o `verify-attestation --type slsaprovenance` do
  TrustCheck); `spdxjson` é tipo válido.

**Armazenamento e imutabilidade:** o cosign v3 anexa por **referrers OCI 1.1 + novo formato de
bundle, por padrão** — um manifesto separado com descriptor `subject`, por digest próprio, no
mesmo repositório. **Nenhuma tag mutável é escrita** (o `sign` ainda usa
`--registry-referrers-mode oci-1-1` explícito; o `attest` usa o mesmo padrão), então funciona num
repositório `IMMUTABLE_WITH_EXCLUSION` (só `stable` mutável), e um segundo attest é um novo
manifesto de referrer, não a regravação de uma tag `.sig`/`.att`. `premise: o ECR serve a API de
referrers para o cosign v3.1.3; o executor confirma no primeiro run real. Se não servir, o cosign
cairia na tag de referrers, que o repositório imutável recusa — isso é uma parada a reportar, não
uma tag silenciosa.`

**O que fica público no Rekor (para o Owner):** as entradas no Rekor público são permanentes. Cada
`sign` e cada `attest` gravam uma entrada cujo **certificado do Fulcio** fica público e expõe o
repositório, o workflow, o ref, o commit, o run e a visibilidade do repositório; ficam também as
**assinaturas** e os **hashes**. O **conteúdo do predicate não é gravado**: para uma entrada
`dsse` do Rekor, o README do tipo diz que só o hash do payload (o conteúdo coberto pela assinatura
dentro do envelope), o hash do envelope DSSE inteiro (incluindo as assinaturas), as assinaturas e
os materiais de verificação (chaves ou certificados) são armazenados, e que mesmo com
armazenamento de attestation o envelope DSSE inteiro **não** é guardado. O sigstore-go v1.2.2 — que
o cosign v3.1.3 usa (`pkg/sign/transparency.go`) — grava o envelope como entrada `dsse` no Rekor v1
e como `hashedrekord` sobre o PAE no Rekor v2; em nenhum dos dois o SBOM ou o corpo da provenance
ficam legíveis. O que **é** indexado são os digests dos subjects, então dá para pesquisar a entrada
por eles. Por isso a `build_provenance.py` valida cada campo e não leva caminho local nem
credencial, e o SBOM é o do build (sem segredo). O que o Owner deve saber é que o certificado
(repositório, workflow, ref, commit, run e visibilidade), as assinaturas, os hashes e os digests
dos subjects ficam públicos — não o conteúdo do SBOM nem o da provenance.

## Fábrica do verificador DEV — `build_dev_verifier`

`src/distroless_factory/adapters/dev_verifier.py` monta o `ToolsArtifactVerifier` de DEV com o
`DecScanJudge` e o `CosignTrustCheck`, sobre o transporte, índice, pins e diretório de banco
injetados. A ligação final em `composition.py` é um passo pequeno do outro worker, depois da
integração (fora da allowlist desta tarefa).

## Passos de workflow que a verificação precisa (para o roteiro)

- cosign pinado instalado (prefixo de comando do transporte), Trivy pinado instalado;
- o banco de vulnerabilidades do Trivy em `database_directory`, obtido **antes** do run (o scan
  roda com `--skip-db-update`);
- o trusted root do Sigstore disponível ao cosign;
- o confinamento E5/E1 do transporte conforme a decisão do Owner.

## Opção B: leitura offline do cosign v3.1.3 (fonte citada)

A verificação confinada da opção B roda sem rede, sobre um layout OCI local pré-buscado. O que o
cosign v3.1.3 lê offline foi confirmado no código-fonte da tag, não presumido:

- `cosign verify --local-image` e `verify-attestation --local-image` leem um layout de disco. O
  caminho do novo formato de bundle (`--new-bundle-format`, **o padrão na v3.1.3** — a flag está
  marcada deprecated e vira o único formato) é `getLocalBundleDescriptors` em
  `pkg/cosign/verify.go`: exige que o `index.json` tenha um manifesto com a annotation
  `kind=dev.cosignproject.cosign/image` apontando o **digest alvo**, e então varre
  `blobs/sha256/` por manifestos de referrer com `Subject.Digest == alvo` e camadas cujo
  mediaType começa com `application/vnd.dev.sigstore.bundle`.
- Isso casa com o armazenamento do cosign v3 (referrers OCI 1.1 + novo bundle, acima): o layout
  da opção B **não** regrava tags `.sig`/`.att`; ele traz os mesmos manifestos de referrer que o
  ECR serve, por `subject`, e só acrescenta a annotation `kind` que nomeia o alvo. O caminho
  legado (`layout.SignedImageIndex`, com annotations `.../sigs` e `.../atts`) não é usado.
- Por isso a pré-busca (`pipeline/scripts/prefetch_candidate.py`) usa `ListImageReferrers`
  (autorizada por `ecr:BatchGetImage`; no botocore 1.43.114) no digest do índice (assinatura e
  provenance) e no de cada manifesto por plataforma (SBOMs), e grava cada manifesto de referrer e
  seus blobs em `blobs/sha256/`, provando cada objeto por digest e que o referrer aponta de volta
  ao seu subject. Lista vazia nunca vira sucesso: sem bundle no layout, o cosign offline falha
  fechado e o TRUST fica não verificado.

## Opção B: ligação na composição e no workflow

- `composition.py` liga a opção B **só quando os layouts pré-buscados existem** em
  `/opt/factory-v2/layouts/<artifact>/<digest>` no runner: aí monta o
  `NoNetworkNamespaceConfinement` (provado por `preflight`, que roda `ip route show` no namespace
  `--net` e exige tabela de rotas vazia) e **dois** resolvedores, porque Trivy e cosign indexam o
  insumo local de formas diferentes: o do SCAN dá uma view de uma plataforma por `(artifact,
  digest, plataforma)` para `trivy --input`; o do TRUST dá uma view por subject por `(artifact,
  subject_digest)` para `cosign verify --local-image`, com o trusted root em
  `/opt/factory-v2/trusted_root.json` lido por `--trusted-root`. O subject é o digest do índice
  (assinatura, SBOM do índice, provenance) e o digest de cada manifesto por arquitetura (o SBOM
  dele); como o cosign resolve o alvo de um layout local pela annotation
  `kind=dev.cosignproject.cosign/image`, cada subject recebe sua própria view com essa annotation
  e as bundles de referrer daquele subject. Sem o diretório — toda alternativa que não a B — não há
  confinamento nem layout, o `cosign verify` volta à referência remota e ao TUF público, e o
  verificador fica `Indeterminate` (fail-closed). A ligação, portanto, pressupõe a B sem forçá-la.
- **Correção do commit 1 de v2-171:** antes, o `CosignTrustCheck` rodava `cosign verify
  <referência-remota>` **sem** `--local-image` e **sem** `--trusted-root`; sob a opção B (sem rede,
  sem credencial) o cosign não alcançava o registry nem tinha trusted root, então o TRUST nunca
  concluía. Só o scan (Trivy) lia o layout local. Agora o `CosignTrustCheck` recebe o resolvedor de
  view por subject e o caminho do trusted root e roda `--local-image <view> --trusted-root <root>`
  por subject (ou a referência remota quando não há opção B).
- `promote-dev.yml` ganha passos **gated** por `vars.FACTORY_V2_DEV_OPTION_B == 'true'`: instalar
  cosign e Trivy pinados em `/opt/factory-v2/bin` (ambos conferidos contra o SHA-256 literal),
  baixar o banco do Trivy e o trusted root do Sigstore **fora** do confinamento com origem e hash
  registrados, provar o namespace sem rota, e — entre o plan e o promote — rodar a pré-busca por
  imagem (os digests vêm de `release.images` do relatório do plan, CL-09 §9.4). Inertes enquanto a
  variável não for `true`.

### Quatro correções do commit 4 (confirmadas na fonte)

1. **Trusted root precisa de `--with-default-services`.** `cosign trusted-root create` sem flags
   monta um trusted root **vazio** (só o `mediaType`); o TUF público (Fulcio, Rekor, CT log) só
   entra com `--with-default-services` (default `false`, cosign v3.1.3
   `cmd/cosign/cli/options/trustedroot.go`). Sem ele a verificação offline nunca passa. O workflow
   usa o flag e **falha fechado** se o conteúdo não tiver ao menos uma `certificateAuthority`, um
   `tlog` e um `ctlog`, com o sha256 registrado.
2. **O Trivy não lê o caminho com `:` e ignora `--platform` no `--input`.** Na v0.72.0 `--input`
   corta o caminho no primeiro `:`/`@` (`pkg/fanal/image/archive.go`, `tryOCI`), e `getOCIImage`
   pega o primeiro manifesto do índice aninhado sem olhar `--platform`. Por isso a composição
   monta, por plataforma, uma **view de um manifesto só** (como a J1 faz em `scan_counts.py` via
   `oci_artifact.py`), num caminho **sem `:`**, e passa `--input <view>`. O resolvedor `local_layout`
   é por `(artifact, digest, plataforma)`; a `ArtifactName` continua amarrada à referência exata.
3. **O namespace sem rede é bloqueado no runner sem privilégio.** No ubuntu-24.04 hospedado,
   `kernel.apparmor_restrict_unprivileged_userns=1` faz `unshare --net --map-root-user` sem sudo
   falhar com "Operation not permitted" (actions/runner-images#10443, só workaround; o PR que
   mudaria o default foi fechado). O confinamento passa a criar o netns como root e baixar para o
   uid do runner: `sudo unshare --net -- setpriv --reuid=<uid> --regid=<gid> --init-groups -- <ferramenta>`,
   sem tocar no sysctl. O `preflight` exige exit 0, rota vazia, só `lo` e `id -u` dentro ≠ 0, e
   confirma que o uid baixado lê o banco e o trusted root instalados com sudo.
4. **Origem do banco do Trivy.** A v0.72.0 tenta `mirror.gcr.io/aquasec/trivy-db:2` antes de
   `ghcr.io` (`pkg/flag/db_flags.go`). O workflow passa `--db-repository ghcr.io/aquasecurity/trivy-db:2`
   explícito e grava exatamente essa origem, o `metadata.json` (Version, UpdatedAt, NextUpdate,
   DownloadedAt) e o sha256.
5. **Base de índice Java (R96, #124).** O scan roda com `--skip-java-db-update`; sem a base Java no
   cache, uma imagem com `.jar` terminava com exit 1 (run 43024307652, `java25`: INDETERMINATE),
   no 0.72.0 e no 0.76.2 (reproduzido). O workflow baixa `ghcr.io/aquasecurity/trivy-java-db:1`
   com `--download-java-db-only` no mesmo `--cache-dir`, fora do confinamento, e **falha fechado**
   se faltar, se o `metadata.json` for ilegível ou não for `Version 1`, ou se o arquivo não for um
   SQLite inteiro: cabeçalho `SQLite format 3`, tamanho igual a páginas × tamanho de página do
   cabeçalho (pega a base truncada de qualquer tamanho), `PRAGMA quick_check` `ok` (pega o corpo
   zerado ou corrompido) e as tabelas `artifacts` e `indices` presentes. O Trivy **não** falha com a
   base Java truncada ou corrompida (exit 0, sem cobertura de `.jar`; revisão do a228635b): por isso
   o guarda é nosso, e o teste o executa sobre bases pequenas. O sha256 gravado ao baixar é
   conferido de novo, pelo uid baixado, no passo que prova o namespace sem rede; entre esse passo e
   o scan ele não é conferido de novo. Não
   coberto: o verificador em Python não lê o bloco `JavaDB` de `trivy version --format json`.

Endurecimento no mesmo commit: o SHA-256 do tarball do Trivy fixado no workflow (o `checksums.txt`
da mesma release só detecta corrupção); e uma entrada de índice **sem** `platform` falha fechado na
pré-busca, em vez de ser pulada.

Reprodução local (defeito 2): com o Trivy **0.74.0 (darwin)** disponível — não o pin 0.72.0
(linux) —, `--input` sobre o caminho com `sha256:` falha (rc 1), e cada view de uma plataforma
construída por `composition._platform_view` dá `ImageConfig.architecture` correta (amd64 e arm64),
com a `ArtifactName` na referência exata. O comportamento de `--input`/`tryOCI` e da view por
manifesto é da mesma família; a confirmação no pin exato fica no run do executor.

## O que os gates não cobrem

- quarentena, HOM/produção e exceções individuais (DEC-23 é só DEV);
- o confinamento E5/E1 real do processo: decisão aberta do Owner; sem ele o verificador não
  inicia a ferramenta (é `Indeterminate`, nunca PASSED);
- a prova real da assinatura e do scan é o run do executor na AWS, não os testes offline.
