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
2. as **attestations** SPDX (`spdxjson`) e provenance (`slsaprovenance`), cada uma ligada ao
   mesmo digest.

Falha ou ausência de qualquer uma → não satisfeito (FAILED), nunca PASSED. O cosign roda pelo
mesmo transporte (`VerifierTools`) do verificador, herdando o confinamento E5/E1 que o transporte
declarar; nenhum segredo vai na linha de comando (CL-14 §5.1).

## Assinatura e attestations — `.github/workflows/sign-dev.yml` (DEC-35)

Workflow `workflow_dispatch` que recebe os dois digests e o run de build, instala o cosign pinado
(`v3.1.3`, verificado contra o `cosign_checksums.txt` da release), assume a role externa por OIDC
e, sem rebuild, assina cada digest (keyless, Sigstore público) e anexa as attestations SPDX (o
SBOM do build, do artifact do run) e provenance (`pipeline/scripts/build_provenance.py`, commit +
runs + workflow). Preserva como evidência: certificado, logs de sign/attest, versão do cosign e a
árvore de referrers.

**Armazenamento e imutabilidade:** cosign v3 anexa por **referrers OCI 1.1** — um manifesto
separado com descriptor `subject`, por digest próprio, no mesmo repositório. O workflow força
`--registry-referrers-mode oci-1-1`, então **nenhuma tag mutável é escrita**; funciona num
repositório `IMMUTABLE_WITH_EXCLUSION` (só `stable` mutável), e um segundo attest é um novo
manifesto de referrer, não a regravação de uma tag `.sig`/`.att`. `premise: o ECR serve a API de
referrers para o cosign v3.1.3; o executor confirma no primeiro run real. Se não servir, o cosign
cairia na tag de referrers, que o repositório imutável recusa — isso é uma parada a reportar, não
uma tag silenciosa.`

**Rekor público:** o certificado expõe repositório e workflow, o que o Owner aceitou ao escolher
Sigstore público. A provenance não leva nada sensível (sem caminho local, sem credencial);
`build_provenance.py` valida cada campo.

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
