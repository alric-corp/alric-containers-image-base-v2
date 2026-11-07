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
então a keychain padrão autentica no ECR pela sessão OIDC, **sem `cosign login`** e sem token no
Docker config (cuidado da L-20, #25); `AWS_ECR_DISABLE_CACHE=true` desliga o cache. **Mas** o
cosign fala com o ECR pela API HTTP do registry, que exige `ecr:GetAuthorizationToken` (só
`Resource *`, colide com a RG-3) e `ecr:GetDownloadUrlForLayer` para ler os blobs de referrer —
nenhuma na inline instalada. Ver `delta-iam-gates.md`: é decisão de IAM do Owner, e há a
alternativa que preserva a RG-3 (publicar por API assinada, verificar offline na opção B).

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

**O que fica público no Rekor (para o Owner):** as entradas no Rekor público são permanentes.
Cada `sign` grava uma entrada cujo certificado expõe o repositório e o workflow (aceito pelo
Owner ao escolher Sigstore público). Cada `attest` grava a attestation no Rekor como uma entrada
DSSE: **o conteúdo do predicate fica público** — para o SPDX, o SBOM da imagem; para a
provenance, o corpo v0.2 (commit, runs, workflow). Por isso a `build_provenance.py` valida cada
campo e não leva caminho local nem credencial, e o SBOM é o do build (sem segredo). O Owner deve
saber que SBOM e provenance ficam legíveis no Rekor público.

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
- o confinamento E5/E1 do transporte conforme a decisão do Owner (`opcoes-e5-e1.md`).

## O que os gates não cobrem

- quarentena, HOM/produção e exceções individuais (DEC-23 é só DEV);
- o confinamento E5/E1 real do processo: decisão aberta do Owner; sem ele o verificador não
  inicia a ferramenta (é `Indeterminate`, nunca PASSED);
- a prova real da assinatura e do scan é o run do executor na AWS, não os testes offline.
