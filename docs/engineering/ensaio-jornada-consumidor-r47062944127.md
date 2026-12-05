# Ensaio da jornada do consumidor sobre a release r47062944127-a1 (KI-40, #55)

| Campo | Valor |
| --- | --- |
| Estado | Ensaio **offline**, 04/12/2026. Mapeia cada passo e cada recusa de [jornada-consumidor-v2.md](jornada-consumidor-v2.md) (§3 e §4) para a evidência que existe. **Nenhuma execução hospedada foi feita nem despachada para escrevê-lo.** As §§1 a 8 preservam essa leitura de 04/12. A §9 (05/12/2026) registra a prova hospedada feita depois, no modo `verify`. |
| Base | `develop` em `8c4cb77613cbd95f36dd30655d523ca8a9675ccf` (lida por GET em 04/12/2026, 04:38Z). |
| Release | `r47062944127-a1`, `source_sha` `47d1eb6302772059f8d6717ac933dfcf24e4a39b`, unidade `nodejs24` (membros `nodejs24` e `nodejs24-dev`). |
| Identidade da validação | A role operacional da pipeline (D-KI38-2, [#55/7369767325](https://github.com/alric-corp/alric-containers-image-base-v2/issues/55#issuecomment-7369767325)). Sem identidade IAM nova e sem ampliar a trust. |
| Como as fontes foram lidas | Metadados de runs, jobs e artifacts por GET da API do GitHub. Os ZIPs dos artifacts citados foram baixados e seus JSON lidos (SHA-256 abaixo). **Os logs dos runs não foram lidos.** Sem AWS, sem registry, sem despacho. |
| O que não afirma | Que a #55 esteja aceita. O aceite é do Owner. O critério 2 (exemplos com comportamento esperado e recusa, em execução real) estava aberto nesta leitura de 04/12 (§5); a §9 registra a execução hospedada que veio depois e os limites dela. |

## 1. Escala de estados

| Sigla | Significado |
| --- | --- |
| **CR** | Comprovado em execução real hospedada, com o ator e o comportamento que o passo descreve. |
| **CR-i** | Executado de verdade num run hospedado, mas por **outro ator** (o assinador, o smoke de pipeline, o leitor independente), não pelo consumidor da jornada. Prova que o mecanismo funciona sobre esta release. Não prova que o bloco de comandos do consumidor, como está escrito no documento, foi executado. |
| **CT** | Só por teste de código (unittest, com entradas sintéticas ou ferramenta simulada). Nenhum run hospedado exerce o caso. |
| **ND** | Não demonstrado: nem execução real nem teste que cubra o ponto. |

Uma leitura local dos bytes reais de um run (como a da §2.2) não é execução do consumidor nem prova hospedada. Ela só mostra que o leitor do documento funciona sobre bytes reais.

## 2. Evidência existente para a release

### 2.1 Runs e artifacts lidos

| Elemento | Run / artifact | Leitura feita neste ensaio |
| --- | --- | --- |
| Build, scan e publicação | [47062944127/a1](https://github.com/alric-corp/alric-containers-image-base-v2/actions/runs/47062944127), `develop@47d1eb63` | Handoff da D54: [#179/7372105461](https://github.com/alric-corp/alric-containers-image-base-v2/issues/179#issuecomment-7372105461) e conferência da OP1 [#179/7372109268](https://github.com/alric-corp/alric-containers-image-base-v2/issues/179#issuecomment-7372109268). Run não relido. |
| Assinatura e read-back do assinador | [47063289584/a1](https://github.com/alric-corp/alric-containers-image-base-v2/actions/runs/47063289584), `workflow_dispatch`, success. Artifact `signing-evidence-1` 15698735831, ZIP `sha256:c104bc2aae54b107525bb54278ea820ba0402a787b964d10a7c3d7d13eeb8d3e` | ZIP lido. Para cada membro há `read-back-signature.json`, `read-back-spdx-index.json`, `read-back-provenance.json`, `read-back-spdx-amd64.json` e `read-back-spdx-arm64.json`. |
| Smoke do consumidor por digest (D8) | [47063850198/a1](https://github.com/alric-corp/alric-containers-image-base-v2/actions/runs/47063850198), `workflow_dispatch`, success. Jobs `linux/amd64` (runner `ubuntu-24.04`) e `linux/arm64` (runner `ubuntu-24.04-arm`) | Artifacts lidos: resumo 15698722400 (`sha256:7a0d5af47303473c94152566603f683d738194e7224332e7b102d40d11700a9c`), amd64 15698401652 (`sha256:a1b3df5c73946c17ac79f6097c294b43ffe3c8407946de35c4d0697df5bb1825`) e arm64 15699245634 (`sha256:d534aac9d897b542be4050c47927c0e2046d3f66c6b3c6edfb1f89d37d326950`). |
| Aprovação por política | [47064043200/a1](https://github.com/alric-corp/alric-containers-image-base-v2/actions/runs/47064043200) | Citada em #179/7372105461. Não relida. |
| Promoção DEV | [47064466464/a1](https://github.com/alric-corp/alric-containers-image-base-v2/actions/runs/47064466464), `develop@47d1eb63`, success | Metadados lidos. O `promote-dev.yml` instala o cosign fixado e a raiz de confiança antes de promover (passo "Option B"). O resultado da verificação de confiança dentro do run **não foi lido**. |
| Leitura independente DEV | [47064897770/a1](https://github.com/alric-corp/alric-containers-image-base-v2/actions/runs/47064897770), success. ZIP 15697973238 `sha256:811bec0778508d5661edefba714282b87be34751edb5eaab37df8011c6726616` | ZIP lido. `independent-read.json` tem SHA-256 `3a94cef942762f8068076b8772b6bf286146f28d8d37c2c6edd7c3c58db8c5db`: `complete=true`, `exit_code=0`, 22 de 22 checagens com `matches=true`, `signature_verification_performed=false`. |
| Promoção HOM e leitura independente HOM | [47150577464/a1](https://github.com/alric-corp/alric-containers-image-base-v2/actions/runs/47150577464), head `94cf467e`, success. ZIP 15749992745 `sha256:1697e27dfb641b9570766125320cf33f1a6d49e3c1a4585647931e1ae2bba42b` | Lido pelo comentário [#42/7385219260](https://github.com/alric-corp/alric-containers-image-base-v2/issues/42#issuecomment-7385219260) (barreiras TRUST e SCAN, manifestos amd64 e arm64 por membro). ZIP não baixado. |

Digests de índice relidos de `stable` (#179/7372105461): `nodejs24` `sha256:7ced97601fcdb2934fbaaa37a8d52e9c6f85235114c4adecaf29be4020ec25e3`; `nodejs24-dev` `sha256:5f598613365191e3b50e4aac81b55d985268fe3b5ce45b026f0ada7945f70a6f`. Registro da release: SHA-256 `512e71153edf6cccfd22ac08beaa7285f175ec3eab4fb5f93ff034792508f6a5`.

### 2.2 O que os bytes lidos mostram

- **Read-back do assinador.** Os cinco arquivos existem para os dois membros. No de provenance do `nodejs24`: o sujeito é o digest do índice acima, o tipo é `https://slsa.dev/provenance/v0.2`, o `buildType` é o do `build-scan-publish-dev.yml@v1`, o `builder.id` termina em `@47062944127` e o `configSource` aponta para `refs/heads/develop` no commit `47d1eb63…`. No SPDX do índice o sujeito é o mesmo digest. Os arquivos de assinatura e de SBOM trazem referência do registry com a conta: ela não é reproduzida aqui.
- **Leitor do §3.3 sobre bytes reais.** O script do §3.3 do documento, rodado **localmente e offline** sobre `read-back-provenance.json` e `read-back-spdx-index.json` dos dois membros, saiu com 0 e imprimiu `construída por …build-scan-publish-dev.yml@47062944127 no commit 47d1eb6302772059f8d6717ac933dfcf24e4a39b` e `SBOM do índice: https://spdx.dev/Document`. É leitura local, não prova hospedada.
- **Smoke do consumidor (D8).** O resumo traz `result=PASSED`, `linux/amd64=PASSED`, `linux/arm64=PASSED`, `reasons=[]`, `release=r47062944127-a1`, `unit=nodejs24`, `sha=47d1eb63…`. Cada plataforma imprimiu `status ok`, `result 55`, `node_version 24.22.3`, `uid 10000`, `gid 10000` e 118 raízes embutidas, com `platform` `linux/x64` e `linux/arm64`. O `guard` registra só `sts GetCallerIdentity`, `sts AssumeRoleWithWebIdentity`, `s3 GetObject`, `ecr BatchGetImage` e `ecr GetAuthorizationToken`, com `refused` vazio.
- **Leitura independente.** As 22 checagens incluem `release_source_sha`, `release_exact_catalog_units`, `member_present` e `platforms` para os dois membros, `approval_binds_release`, e `receipt_links`, `event_links`, `stable_links` e `promoted_state` por membro. O próprio registro declara `signature_verification_performed=false`: **a leitura independente não verifica assinatura.**

## 3. Passos positivos da jornada

| # | Passo (documento) | Estado | Evidência e limite |
| --- | --- | --- | --- |
| P-1 | §1 Instalar o cosign `v3.1.3` conferido pelo SHA-256 | **CR-i** para o mecanismo, **CT** para o bloco | O `sign-dev.yml` instala o mesmo cosign com o SHA-256 literal fixado e o usa em 47063289584 (versão no artifact 15698735831, `cosign-version.txt`). O bloco `curl`/`sha256sum`/`install` do documento nunca foi executado por um consumidor. `test_the_identity_issuer_and_cosign_are_the_ones_the_repository_signs_with` e `test_a_wrong_checksum_stops_before_the_install` prendem o texto ao código. |
| P-2 | §1 Leitura do registry DEV pela role operacional, sessão OIDC temporária, `DOCKER_CONFIG` isolado | **CR-i** | O smoke 47063850198 obteve a sessão por OIDC com a role operacional, fez o login por stdin num `DOCKER_CONFIG` próprio e o removeu no fim do job (passos "Resolve the members by digest and log in" e "Log out of the registry and remove its configuration", pelo YAML, sem ler o log). `guard.refused` vazio. **Que o cosign leia essa mesma configuração** (documento §1, última frase da leitura do registry) **não foi exercido por nenhum consumidor:** o assinador autentica o cosign por outro caminho (`--k8s-keychain`). **ND** para esse ponto. |
| P-3 | §1 O digest do índice vem do registro, nunca de uma tag | **CR-i** | Registro da release (SHA-256 `512e7115…08f6a5`) e leitura independente 22/22, com `release_source_sha` e `member_present`. Quem leu o registro foi o leitor e o smoke, não o roteiro do consumidor. |
| P-4 | §2 A guarda `digest_ref` | **CT** | `test_the_digest_guard_is_the_reference_rule_of_the_trust_check`. O smoke aplica uma guarda equivalente no YAML ("the reference … is not by digest") e passou no caso positivo. O bloco do consumidor nunca rodou num run. |
| P-5 | §3.1 `cosign verify` do índice, identidade exata de `sign-dev.yml@refs/heads/develop` e emissor GitHub | **CR-i** | Read-back do assinador, mesmo cosign, mesma identidade e emissor, para `nodejs24` e `nodejs24-dev` (`read-back-signature.json`, sujeito igual ao digest do índice). Feito pelo assinador logo depois de assinar, com o login dele. **O comando do consumidor, sozinho e depois, não foi demonstrado.** |
| P-6 | §3.1 `verify-attestation --type spdxjson` do índice | **CR-i** | `read-back-spdx-index.json` dos dois membros, sujeito igual ao digest do índice. Mesmo limite de P-5. |
| P-7 | §3.1 `verify-attestation --type slsaprovenance` do índice | **CR-i** | `read-back-provenance.json` dos dois membros (§2.2). Mesmo limite de P-5. Isto fecha a observação da leitura anterior de que nenhum registro mostrava a provenance: o arquivo existe no artifact do assinador. |
| P-8 | §3.2 Ler o índice com `imagetools inspect --raw`, conferir os bytes contra o digest, achar amd64 e arm64 únicos | **CT** (o script) e **CR-i** (a verificação equivalente) | `test_the_index_reader_checks_the_digest_and_the_two_platforms` roda o script com entradas sintéticas. Em run real, as checagens `platforms:nodejs24` e `platforms:nodejs24-dev` da leitura independente verificam as plataformas por outro código. O script do documento nunca rodou sobre os bytes reais do índice, que não estão no artifact do assinador. |
| P-9 | §3.2 `verify-attestation --type spdxjson` em cada manifesto de plataforma | **CR-i** | `read-back-spdx-amd64.json` e `read-back-spdx-arm64.json` dos dois membros. SBOM autenticado que liga `nodejs-24@24.22.3-r2` aos dois índices e às duas arquiteturas: artifact 15698485747, citado em #179/7372105461. |
| P-10 | §3.2 Qualquer das cinco chamadas com saída diferente de 0 é recusa | **CT** | `test_trust_policy.py` e `test_dev_verifier.py`, com cosign simulado. Nenhum run exerce a recusa. |
| P-11 | §3.3 Ler `builder.id`, o commit do build e o sujeito | **CR-i** (leitura local) | §2.2. O commit lido, `47d1eb63…`, é igual ao `source_sha` da release. |
| P-12 | §5 Pull por digest e execução do consumidor em **amd64** e **arm64** | **CR-i** (smoke D8) | O smoke 47063850198 puxou os dois membros pelo digest do registro em runners nativos amd64 e arm64 e rodou o smoke da unidade sem rede, com sistema de arquivos só de leitura, usuário 10000:10000 e sem capability (descrito no cabeçalho de `consumer_smoke_dev.py`). **A frase do §5 do documento ("a amd64 não foi executada") vale para o roteiro da python3-13, não para esta release.** Não é o roteiro do §5 (`docker run … --cap-drop ALL`), e o smoke não verifica assinatura: o resumo do próprio relatório diz que PASSED não afirma verificação de assinatura. |
| P-13 | §6 HOM não faz parte da identidade de DEV | **CR-i** | A promoção HOM 47150577464 e a leitura independente de HOM não são jornada do consumidor. Servem de contexto: as barreiras TRUST e SCAN do HOM passaram para esta release (#42/7385219260). |

## 4. Recusas da jornada (§4 do documento)

Nenhuma recusa tem execução hospedada como contraprova. Os testes abaixo usam ferramentas simuladas ou entradas sintéticas: provam a lógica do código, não o comportamento do cosign real nem do registry.

| # | Recusa | Estado | Evidência e lacuna |
| --- | --- | --- | --- |
| R-1 | Referência por tag | **CT** | `test_a_reference_not_by_digest_is_refused_before_running`, `test_the_digest_guard_is_the_reference_rule_of_the_trust_check`. Sem contraprova hospedada. |
| R-2 | Assinatura de outra identidade (`build-scan-publish-dev.yml`) | **CT** (o mapeamento do código) | `test_a_failed_signature_is_not_satisfied_and_skips_attestations`. O cosign real rejeitando essa identidade: **ND**. |
| R-3 | Identidade com outra ref | **ND** | Nenhum teste varia a ref da identidade contra um cosign real. O teste de identidade exata (`test_all_verified_is_satisfied_and_uses_exact_identity_issuer_and_digest`) fixa o argumento, não a recusa. |
| R-4 | Outro emissor OIDC | **ND** | Mesmo limite de R-3. |
| R-5 | `--certificate-identity-regexp` proibido | **CT** | `test_a_wildcard_identity_is_rejected_at_construction`. É proibição de projeto: o que falta é só a prova de que nenhum bloco do documento a usa, que o teste do documento cobre. |
| R-6 | Attestation ausente ou de outro tipo (`--type cyclonedx`) | **CT** (a lógica) | `test_a_failed_spdx_attestation_is_not_satisfied`, `test_a_failed_provenance_attestation_is_not_satisfied`. O cosign real sem a attestation: **ND**. |
| R-7 | SBOM de arquitetura procurado no índice | **ND** | Nenhum teste nem run exerce a busca no índice. Os runs reais só mostram o caso positivo (P-9). |
| R-8 | Bytes do índice sem o digest pedido, plataforma faltando ou repetida | **CT** | `test_the_index_reader_checks_the_digest_and_the_two_platforms` roda o script do documento e confere as três recusas com entradas sintéticas. Sem contraprova sobre um índice real adulterado. |
| R-9 | Digest em `policies/quarantine.json` | **CT** | `tests/unit/lifecycle/test_approval_policy.py` (`test_a_unit_outside_the_scope_a_quarantined_digest_and_a_producer_not_accepted_block`, `test_a_quarantined_digest_of_another_release_does_not_block`). É recusa de adoção na aprovação, não verificação do consumidor. A conferência da lista pelo consumidor antes de adotar: **ND**. |
| R-10 | 401, 403, throttling, ferramenta que não termina ou saída que não se interpreta como `Indeterminate` | **CT** | `test_trust_policy.py` (por exemplo `test_x5_every_absent_or_invalid_answer_of_the_manifest_resolver_is_indeterminate`, `test_a_transport_error_is_not_concluded`, `test_a_cosign_timeout_ends_the_call_indeterminate`). Nenhum run real produziu esse resultado. |
| R-11 | `FAILED` contra `Indeterminate` | **CT** | Os mesmos testes distinguem "não satisfeito" de "não concluído". |

## 5. Lacunas, em ordem de peso

1. **O consumidor nunca verificou a release com os comandos do documento.** As cinco verificações (P-5 a P-7, P-9) têm execução real só como read-back do assinador. Nenhum workflow instalado roda `cosign verify` ou `verify-attestation` como consumidor: o smoke D8 e a leitura independente declaram não verificar assinatura.
2. **Nenhuma recusa tem contraprova real** (R-1 a R-11: oito só por teste, R-3, R-4 e R-7 sem teste).
3. O §1 do documento (instalação do cosign por SHA-256 e `DOCKER_CONFIG` compartilhado com o cosign) nunca foi executado como está escrito (P-1, P-2).
4. O resultado da verificação de confiança dentro do `promote-dev.yml` (47064466464) não foi lido neste ensaio. Se registrar a verificação do `TrustCheck` sobre esta release com a role operacional, passa P-5 a P-9 de **CR-i** para uma evidência mais forte, ainda do verificador do pipeline e não do consumidor.
5. Fora da prova: o destino de publicação da jornada, o inventário de consumidores e as dependências de aceite (#24, #25, #35 e #39) são do Owner e de contratos próprios. Este ensaio não os decide.

## 6. O que um ensaio hospedado complementar teria de rodar

Restrições do item: a role operacional da pipeline (D-KI38-2), sem identidade nova e sem ampliar a trust, e só workflows já instalados na `develop`. Cada despacho é `workflow_dispatch` na `develop`, exige `sha` igual ao head despachado, uma janela e o `config_sha256` da configuração DEV dessa janela. A janela e o `config_sha256` são da OP1: este documento não os define.

### 6.1 O que os workflows instalados conseguem

| Workflow | Entradas | O que acrescenta | O que não cobre |
| --- | --- | --- | --- |
| `consumer-smoke-dev.yml` | `sha`, `window`, `config_sha256`, `release=r47062944127-a1`, `unit=nodejs24` | Repete P-2 e P-12 sobre o head atual da `develop`, nos dois runners nativos, com os mesmos digests por membro. Resultado esperado em §7. | Assinatura, SBOM, provenance e toda recusa. O próprio relatório declara que PASSED não afirma verificação de assinatura. |
| `independent-read-dev.yml` | `sha`, `window`, `config_sha256`, `release=r47062944127-a1`, `source_sha=47d1eb6302772059f8d6717ac933dfcf24e4a39b`, `units=nodejs24` e, para a observação da promoção, `operation=op-promote-r47064466464-a1` com `operation_sha=47d1eb6302772059f8d6717ac933dfcf24e4a39b` | Repete P-3 e as 22 checagens, de leitura. | Também não verifica assinatura (`signature_verification_performed=false`). Não acrescenta nada à jornada do consumidor além da releitura. |

### 6.2 O que nenhum workflow instalado consegue

- **P-5, P-6, P-7 e P-9 como consumidor:** `cosign verify` e `verify-attestation` por um ator que não seja o assinador. O único workflow instalado que os roda é o `sign-dev.yml`, que também **assina**: repeti-lo escreveria novas assinaturas e attestations no registry, o que não é ensaio de leitura. O `promote-dev.yml` e o `promote-hom.yml` rodam o `TrustCheck`, mas **promovem**: não são leitura.
- **R-1 a R-11 como contraprova real:** exigem um comando que passe de propósito uma tag, outra identidade, outra ref, outro emissor, um tipo errado ou um índice adulterado, e registre a recusa. Nenhum workflow instalado faz isso.

Para cobrir isso, a jornada precisaria de um workflow novo de verificação do consumidor, somente leitura, rodando com a mesma role operacional. **Leitura de 04/12/2026, anterior à prova da §9.** A reserva #36/7416186407 escolheu outro caminho: um modo opt-in `verify` no próprio `consumer-smoke-dev.yml` (#55), integrado pelo #376 (`707d3a6b`) e admitido pela OP1 como janela (#55/7424489973). Nesta leitura de 04/12 o modo ainda não tinha sido despachado. **Ele foi despachado depois e a execução está na §9.** Sem essa execução, P-5 a P-9 permaneceriam **CR-i** e R-1 a R-11 permaneceriam **CT** ou **ND**.

## 7. Proposta de pré-registro do ensaio hospedado (para a OP1; não despachada)

**Nada foi despachado.** A OP1 decide se há despacho, pré-registra e despacha. O INICIO da #55 leva esta proposta.

| Campo | Proposta |
| --- | --- |
| Faixa | Uma janela única fixada pela OP1, em UTC, com início depois do pré-registro e do GET que confirma que nenhuma outra operação DEV está em curso e que o ciclo agendado não está na faixa. O limite superior por timeout é de 370 minutos de job (2 jobs de 160 e 1 de 50). Nos runs da D54 o smoke levou de 9 a 37 segundos por job (leitura por GET de `started_at` e `completed_at`). |
| Despacho único | **Um** `workflow_dispatch` de `consumer-smoke-dev.yml`. A leitura independente fica fora, porque só repete leitura e não verifica assinatura. Sem repetição automática: uma falha não autoriza novo despacho sem a OP1. |
| Entradas | `sha` = head da `develop` lido por GET no instante do despacho (hoje `8c4cb77613cbd95f36dd30655d523ca8a9675ccf`; a reserva e o PR da #55 o fazem avançar). `window` e `config_sha256` = os da janela que a OP1 autorizar (não inventados aqui). `release` = `r47062944127-a1`. `unit` = `nodejs24`. |
| Resultado esperado | Resumo `consumer-smoke-dev-summary` com `result=PASSED`, `linux/amd64=PASSED`, `linux/arm64=PASSED`, `reasons=[]`, `release=r47062944127-a1`, `unit=nodejs24`. Em cada plataforma: `status ok`, `result 55`, `node_version 24.22.3`, `uid` e `gid` 10000, 118 raízes embutidas, `platform` `linux/x64` e `linux/arm64`, `guard.refused` vazio e só as cinco operações permitidas. Os digests de índice e de plataforma por membro iguais aos da D54 e do HOM (#42/7385219260). Qualquer diferença é achado, não ajuste. |
| O que o resultado prova | Que a release continua puxável por digest e executável nos dois runners nativos com a role operacional, hoje. **Não prova** verificação de assinatura, SBOM nem provenance pelo consumidor, nem nenhuma recusa (§6.2). O relatório da #55 não pode promovê-lo a prova do critério 2. |
| Trava da OP1 | Reserva em torno do despacho: o GET da `develop`, o pré-registro com a faixa, o despacho feito pela OP1, nenhuma sobreposição com outro run DEV nem com o ciclo agendado, e o resultado lido por quem não despachou. Sem a trava da OP1, sem despacho. |
| Consumo | O repositório está público e o orçamento de Actions da organização, lido por GET em 04/12/2026 às 04:38Z, é US$ 60 com `prevent_further_usage=true`. Não conferi se runners padrão de repositório público contam contra esse orçamento. O limite de consumo por operação é decisão do Owner. |
| Alternativa que fecha mais | Um workflow novo de verificação do consumidor (§6.2). Proposta de 04/12/2026. A OP1 escolheu o modo `verify` do mesmo workflow, e o resultado está na §9. |

## 8. Não verificado (leitura de 04/12/2026)

- Os logs de todos os runs citados.
- O ZIP do HOM (15749992745) e o conteúdo dos artifacts de aprovação e de promoção.
- O resultado da verificação de confiança dentro do `promote-dev.yml` (47064466464).
- Os bytes reais do índice por digest (não estão nos artifacts lidos).
- O registry, o IAM e qualquer estado AWS: este ensaio não chamou AWS.
- Se um despacho real do smoke continua passando no head atual: é o que a §7 propõe verificar.

## 9. Atualização de 05/12/2026: prova hospedada do modo `verify`

Esta seção registra o que as fontes abaixo afirmam. **Não foi relida nenhuma execução, nenhum log e nenhum ZIP para escrevê-la.** As leituras de 04/12 das §§1 a 8 não foram alteradas, e o que mudou está só aqui.

### 9.1 Fontes

| Elemento | Referência |
| --- | --- |
| Pré-registro | [#55/7424674774](https://github.com/alric-corp/alric-containers-image-base-v2/issues/55#issuecomment-7424674774): um despacho de `consumer-smoke-dev.yml` com `mode=verify`, `unit=nodejs24`, `release=r47062944127-a1`, na `develop` `0d4e1dc0d0a2409dc7507e2b2d8f91e0dab806a6`. Executor Codex C, leitor independente Codex B. |
| Run | [47428691583/a1](https://github.com/alric-corp/alric-containers-image-base-v2/actions/runs/47428691583), `success` às 21:27:26 UTC. ZIP `15893090134`, SHA-256 `e71a5c6ab6396132cbf31430bd0015bd0dc153f43d925db98649fa0df2866460`. Membros `verify-resolution.json` `256b4920e1df439751ac4ae967911edc27de28d96eb102e938a932090f95a40a` e `consumer-verify.json` `06ac386fcd9fe2578554563e6e890ebee48e54bb8d2559cb15dff0bcf5be049e`. |
| Resultado do executor | [#55/7424726430](https://github.com/alric-corp/alric-containers-image-base-v2/issues/55#issuecomment-7424726430) (SHA-256 do corpo `a8bac8ca883ef7a14591ce6dc4c8944a392531ad8a1bbd62bb87255f324c2c4e`). |
| Leitura independente | [#55/7424740375](https://github.com/alric-corp/alric-containers-image-base-v2/issues/55#issuecomment-7424740375), Codex B (SHA-256 do corpo `5567efc57b998743f89a83037d3321b51aa727a3eb93db26b1dd584885c3fa57`). |

### 9.2 O que as fontes registram

- **Resultado.** O job `verify` produziu `VERIFICADO` para `r47062944127-a1`, unidade `nodejs24`. Os jobs D8 do mesmo workflow ficaram pulados.
- **Sessão.** OIDC DEV de 900 s com a política da unidade, seis permissões de leitura de S3 e ECR, zero recusas do guard. O job removeu o login do registry. O campo `confined=false` registra que as ferramentas de registry rodam fora do guard do SDK.
- **Positivas.** 12 verificações: leitura dos índices, assinatura, SPDX do índice, provenance e SPDX de amd64 e arm64, em cada um dos dois membros (`nodejs24` e `nodejs24-dev`). Os índices coincidem com o pré-registro (`sha256:7ced9760…25e3` e `sha256:5f598613…0a6f`). A identidade de assinatura lida foi a de `sign-dev.yml`.
- **Recusas.** 4 recusas esperadas, duas por membro: identidade divergente no cosign e sujeito de arquitetura divergente. Todas saíram `RECUSADO`. Nenhum digest estava em quarentena.

### 9.3 Efeito sobre as linhas das §§3 e 4

| Linhas | Estado depois da §9 | Limite |
| --- | --- | --- |
| P-5, P-6, P-7 e P-9 | Executadas num run hospedado **como verificação do consumidor**, pelo modo `verify` (somente leitura), e não só como read-back do assinador. | É o código do modo `verify`, com as cinco chamadas do §3 do documento. **Não é o bloco de comandos do documento executado como está escrito**, e não é um consumidor externo. Uma unidade e uma release. |
| P-8 | O leitor de índice do modo `verify` rodou sobre os índices reais e os dois digests coincidem com o pré-registro. | Mesmo limite acima. O script do §3.2 do documento, como escrito, não foi executado. |
| P-1, P-2 e P-4 | **Sem mudança.** | A resolução da sessão e do registry foi do modo `verify`, não do §1 do documento. A instalação do cosign por SHA-256 e o `DOCKER_CONFIG` compartilhado com o cosign continuam sem execução como escritos. |
| Recusas R-1 a R-11 | **Duas famílias de recusa tiveram contraprova real** (identidade divergente e sujeito de arquitetura divergente). | Não atribuí essas 4 recusas a linhas R-n específicas: o ZIP não foi aberto para este texto. Tag, outra ref, outro emissor, tipo de attestation ausente ou errado, índice adulterado, quarentena e as falhas de transporte continuam **CT** ou **ND**, como na §4. |

### 9.4 O que a §9 não afirma

- Aceite da #55 pelo Owner. A leitura independente confirma o resultado do consumidor sob KI-40.
- Adoção por consumidores reais, mais de uma unidade ou release, ou HOM. A identidade aceita continua a de DEV (§6 do documento).
- Que o critério 3 da #55 (o runbook de entrada apontar para a jornada) esteja cumprido. Ele depende do #386.
- Qualquer leitura de logs, de ZIPs ou do registry feita por este texto.
