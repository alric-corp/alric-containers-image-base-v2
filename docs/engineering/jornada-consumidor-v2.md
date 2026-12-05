# Jornada do consumidor V2: obter, fixar por digest e verificar (KI-40, #55)

| Campo | Valor |
| --- | --- |
| Estado | Texto verificável, 01/12/2026. **Não foi executado contra o registry nesta entrega.** A prova numa execução DEV real é a fatia do Codex B. O [ensaio sobre a release r47062944127-a1](ensaio-jornada-consumidor-r47062944127.md) (04/12/2026, offline) mapeia cada passo e recusa para a evidência existente e para as lacunas. |
| Fonte das regras | CL-14 §2 (verificação por digest), §3.3 (quarentena) e §8.2 e §8.3 (identidade e attestations, DEC-35); `sign-dev.yml` (assinatura e read-back); `src/distroless_factory/adapters/trust_policy.py` (o `TrustCheck`); `pipeline/scripts/build_provenance.py` (a provenance) |
| Teste que prende o texto ao código | `build_tests/test_jornada_consumidor.py`. Ele falha se a identidade, o emissor, os tipos, a versão ou o SHA-256 do cosign deixarem de ser os do repositório |
| O que não afirma | Nenhum critério da #55 está atendido por este texto (§7). |

O consumidor pega uma imagem da V2 pelo **digest do índice**. Antes de usá-la, verifica com o cosign a assinatura, os SBOM SPDX e a provenance, sempre por digest, com a identidade de assinatura aceita e o emissor exatos. Uma tag nunca é o pino.

## 1. Pré-condições

- **Ferramentas:**
  - o cosign na versão que assina (`v3.1.3`), conferido pelo SHA-256 antes do uso;
  - um cliente OCI que leia o índice por digest (aqui, `docker buildx imagetools`);
  - `python3`, só para ler JSON.
- **Leitura do registry DEV:** a própria role operacional da pipeline, a role única de pipeline do CL-10 (E-9), numa sessão temporária obtida por OIDC. **Não há identidade IAM adicional só para consumo ou validação, e a trust OIDC não se amplia** (D-KI38-2, identidade decidida pelo Owner em 03/12/2026, [OWNER_DECISION no #55](https://github.com/alric-corp/alric-containers-image-base-v2/issues/55#issuecomment-7369767325)). A autenticação do registry fica fora do repositório, num `DOCKER_CONFIG` isolado e apagado no fim, como no [roteiro da python3-13](consumo-python-dev-roteiro.md) §3. O cosign lê a mesma configuração.
- **O digest do índice** vem de um registro, nunca de uma tag:
  - do registro da release (`images[].digest`, [CL-12 recorte DEV](registros-release-cl-12-recorte-dev.md) §1);
  - ou da evidência de publicação (`expected_index_digest` = `published_digest` = `read_back_digest`).

O binário do cosign que o repositório fixa é o `cosign-linux-amd64` (o mesmo do `sign-dev.yml`):

```sh
set -euo pipefail  # a recusa de qualquer passo encerra a sessão, antes de qualquer instalação
COSIGN_VERSION=v3.1.3
COSIGN_SHA256=4629c757b7618056f8ddd7e2625ae9fdd94c0372a65049520bc7d9df9efc7f71
curl -fsSL -o cosign-linux-amd64 "https://github.com/sigstore/cosign/releases/download/${COSIGN_VERSION}/cosign-linux-amd64"
echo "${COSIGN_SHA256}  cosign-linux-amd64" | sha256sum -c -
install -m 0755 cosign-linux-amd64 ./cosign
COSIGN=./cosign
```

Um checksum diferente encerra o bloco antes do `install`: nenhum binário não conferido é instalado.

Em outra plataforma, use a mesma versão, conferida pelo checksum publicado na release do cosign. **O repositório não fixa esse valor.**

## 2. A referência por digest

A referência é `REPOSITÓRIO@sha256:<64 hex>`. A tag de build e `stable` são informação: `stable` é mutável, e a CL-14 §2.2, item 1, trata uma referência por tag como defeito. A guarda abaixo recusa qualquer outra forma antes de o cosign rodar. É a mesma regra do `TrustCheck` (`_REFERENCE`).

```sh
set -euo pipefail  # a recusa de qualquer passo encerra a sessão
digest_ref() {
  local re='^[^[:space:]]+@sha256:[0-9a-f]{64}$'  # o valor inteiro, numa linha só
  [[ $1 =~ $re ]] || { echo "recusa: '$1' não é REPOSITÓRIO@sha256:<64 hex>" >&2; return 1; }
}
REPO='<uri-do-repositório-ECR>'            # de describe-repositories; nunca deduzido
INDEX_DIGEST='sha256:<64 hex do registro>' # do registro da release ou da evidência de publicação
IMAGE="$REPO@$INDEX_DIGEST"
digest_ref "$IMAGE"
```

## 3. Verificação

**A identidade aceita é exata** (CL-14 §8.2, DEC-35): o workflow `sign-dev.yml` na ref `refs/heads/develop`, com o emissor OIDC do GitHub. Nunca se usa regexp nem coringa.

```sh
COSIGN_IDENTITY='https://github.com/alric-corp/alric-containers-image-base-v2/.github/workflows/sign-dev.yml@refs/heads/develop'
COSIGN_ISSUER='https://token.actions.githubusercontent.com'
```

### 3.1 No digest do índice: a assinatura, o SBOM do índice e a provenance

```sh
"$COSIGN" verify --certificate-identity "$COSIGN_IDENTITY" --certificate-oidc-issuer "$COSIGN_ISSUER" "$IMAGE" > assinatura.json
"$COSIGN" verify-attestation --type spdxjson --certificate-identity "$COSIGN_IDENTITY" --certificate-oidc-issuer "$COSIGN_ISSUER" "$IMAGE" > spdx-indice.json
"$COSIGN" verify-attestation --type slsaprovenance --certificate-identity "$COSIGN_IDENTITY" --certificate-oidc-issuer "$COSIGN_ISSUER" "$IMAGE" > provenance.json
```

### 3.2 No digest do manifesto de cada plataforma: o SBOM da arquitetura

O inventário é por arquitetura. O SBOM de cada uma está no digest do manifesto da plataforma, não no índice (DEC-35, ponto 4). O índice é lido por digest, e os bytes dele precisam ter o próprio digest antes de qualquer uso:

```sh
docker buildx imagetools inspect --raw "$IMAGE" > indice.json
python3 -I - indice.json "$INDEX_DIGEST" > plataformas.txt <<'PY'
import hashlib, json, sys
raw = open(sys.argv[1], 'rb').read()
if 'sha256:' + hashlib.sha256(raw).hexdigest() != sys.argv[2]:
    sys.exit('recusa: os bytes do índice não têm o digest pedido')
found = {}
for m in json.loads(raw)['manifests']:
    p = m.get('platform') or {}
    key = f"{p.get('os')}/{p.get('architecture')}"
    if key in ('linux/amd64', 'linux/arm64'):
        if key in found:
            sys.exit(f'recusa: {key} aparece duas vezes no índice')
        found[key] = m['digest']
if set(found) != {'linux/amd64', 'linux/arm64'}:
    sys.exit(f'recusa: plataformas do índice {sorted(found)}')
print(found['linux/amd64'], found['linux/arm64'])
PY
read -r AMD64_DIGEST ARM64_DIGEST < plataformas.txt
digest_ref "$REPO@$AMD64_DIGEST"
digest_ref "$REPO@$ARM64_DIGEST"
"$COSIGN" verify-attestation --type spdxjson --certificate-identity "$COSIGN_IDENTITY" --certificate-oidc-issuer "$COSIGN_ISSUER" "$REPO@$AMD64_DIGEST" > spdx-amd64.json
"$COSIGN" verify-attestation --type spdxjson --certificate-identity "$COSIGN_IDENTITY" --certificate-oidc-issuer "$COSIGN_ISSUER" "$REPO@$ARM64_DIGEST" > spdx-arm64.json
```

**Uma saída diferente de 0, em qualquer das cinco chamadas, interrompe a adoção:** a imagem não é adotada (§4). O recibo do modo `verify` distingue `RECUSADO` de `INDETERMINADO`, inclusive para falha de transporte e ferramenta ausente (§4). O modo `verify` do `consumer-smoke-dev.yml` (#55) roda estas cinco chamadas e a leitura da §3.3 como consumidor, sobre os digests do registro, com o cosign fixado e uma sessão de leitura restrita, e certifica a recusa no mesmo run trocando só a identidade e o sujeito esperados; o recibo é o artifact `factory-v2-dev-consumer-verify-r<run>-a<tentativa>`. Este é o mesmo conjunto que o `TrustCheck` exige e que o `sign-dev.yml` relê depois de assinar: a assinatura, o SBOM do índice, a provenance e os dois SBOM de arquitetura.

### 3.3 Ler o que foi verificado

O cosign imprime cada attestation verificada como um envelope DSSE por linha. O `payload`, em base64, é a declaração in-toto. Confira o sujeito e os campos que importam ao consumidor:

```sh
python3 -I - provenance.json spdx-indice.json "$INDEX_DIGEST" <<'PY'
import base64, json, sys
def statements(path):
    for line in open(path):
        if line.strip():
            yield json.loads(base64.b64decode(json.loads(line)['payload']))
want = sys.argv[3].split(':', 1)[1]
for s in statements(sys.argv[1]):
    assert any(d.get('digest', {}).get('sha256') == want for d in s['subject']), 'provenance de outro digest'
    assert s['predicateType'] == 'https://slsa.dev/provenance/v0.2', s['predicateType']
    p = s['predicate']
    assert p['buildType'] == 'https://github.com/alric-corp/alric-containers-image-base-v2/.github/workflows/build-scan-publish-dev.yml@v1'
    assert p['invocation']['configSource']['uri'] == 'git+https://github.com/alric-corp/alric-containers-image-base-v2@refs/heads/develop'
    print('construída por', p['builder']['id'], 'no commit', p['invocation']['configSource']['digest']['sha1'])
for s in statements(sys.argv[2]):
    assert any(d.get('digest', {}).get('sha256') == want for d in s['subject']), 'SBOM de outro digest'
    assert 'SPDXRef-Package-sha256-' + want in json.dumps(s['predicate']), 'o SBOM do índice não nomeia o índice'
    print('SBOM do índice:', s['predicateType'])
PY
```

- **`builder.id`** é o workflow de build na run que construiu a imagem.
- **`configSource.digest.sha1`** é o commit do build. É ele que o consumidor registra ao lado do digest. A run de assinatura fica separada, em `invocation.environment`.

## 4. Recusas e como interpretá-las

| Caso | O que acontece | Leitura |
| --- | --- | --- |
| Referência por tag (por exemplo, `…:stable`) | `digest_ref` recusa antes do cosign | Tag é informação e `stable` é mutável. Fixe pelo digest do registro. |
| Assinatura de outra identidade (por exemplo, `build-scan-publish-dev.yml`) | O cosign sai com código diferente de 0, sem nada verificado | Não é a identidade aceita. Não adote. |
| Identidade com outra ref (`@refs/heads/<outra>`) | Saída diferente de 0 | Em DEV, só a assinatura feita a partir de `develop` é aceita. |
| Outro emissor OIDC | Saída diferente de 0 | Só o emissor do GitHub Actions é aceito. |
| `--certificate-identity-regexp` no lugar da identidade exata | **Proibido por esta jornada** (DEC-35, CL-14 §8.2) | Uma regexp aceitaria identidades que ninguém decidiu. Não use. |
| Attestation ausente ou de outro tipo (por exemplo, `--type cyclonedx`) | Saída diferente de 0 | O contrato tem só `spdxjson` e `slsaprovenance`. A ausência é recusa, nunca "sem SBOM, então tudo bem". |
| O SBOM de uma arquitetura procurado no digest do índice | Ele não está lá | Verifique os três: índice, amd64 e arm64 (§3.2). |
| Bytes do índice sem o digest pedido, plataforma faltando ou repetida | O script do §3.2 recusa | O índice lido não é o pedido. Não adote. |
| Digest listado em `policies/quarantine.json` | **O cosign pode passar** | A quarentena prevalece: o digest não é promovido nem adotado (CL-08 §7, CL-14 §3.3). Confira a lista antes de adotar. |
| Rede, permissão (401/403), throttling, ferramenta que não termina ou saída que não se interpreta | Nada concluído | `Indeterminate` ou `AccessDenied`: nunca adote como verificado; repita ou escale (CL-14 §2.3). |

**`FAILED` contra `Indeterminate`** (CL-14 §2.3 e §4.4):
- **`FAILED`:** a verificação concluiu e não foi satisfeita, por exemplo pela assinatura de outra identidade ou pela attestation ausente.
- **`Indeterminate`:** nada foi verificado, por exemplo por falha de rede, por uma ferramenta de outra versão ou por uma entrada ausente.
- **Nos dois casos,** a imagem não é adotada. Só a segunda admite repetir a verificação sem mudar nada.

## 5. Executar o consumidor

Com as cinco verificações em 0, consuma a imagem pelo mesmo digest. O [roteiro da python3-13](consumo-python-dev-roteiro.md) §3 e §4 mostra:
- o pull autenticado e temporário;
- o build do consumidor a partir de `RUNTIME_IMAGE="$REPO@$INDEX_DIGEST"`;
- a execução com `--network none --read-only --cap-drop ALL`.

A evidência de consumo daquele roteiro é só arm64. **A amd64 não foi executada nele.** Para a release `r47062944127-a1`, o smoke de pipeline (D8) rodou em amd64 e arm64 nativos, mas não verifica assinatura nem executa os passos do §3 (ver o [ensaio](ensaio-jornada-consumidor-r47062944127.md)).

## 6. Escopo da identidade

- **A identidade aceita é a de DEV:** `sign-dev.yml` em `develop`.
- **HOM, recovery e outras refs** dependem da CL-15 e continuam pendentes (CL-14 §8.1). A cópia das assinaturas e dos referrers para HOM é lacuna da KI-27.
- **Uma imagem assinada por outro caminho** não passa nesta jornada, e isso é o esperado.

## 7. O que esta jornada não afirma (aceite da #55)

| Critério da #55 | Situação (linhas 1 e 3 em 01/12/2026; linha 2 atualizada em 05/12/2026) |
| --- | --- |
| 1. Pré-condições, referência e passos de verificação conforme o contrato aceito | **O texto está aqui.** O "contrato aceito" depende do fechamento de aceite da #25 (CL-14) e da #35 (KI-20), que o pacote do Owner leva (#36). |
| 2. Exemplos no SHA registrado, com comportamento esperado e recusa | **Não executados na entrega do texto (#376). Executados depois, numa execução DEV hospedada.** O modo `verify` do `consumer-smoke-dev.yml` rodou em `47428691583/a1` (`develop` `0d4e1dc0d0a2409dc7507e2b2d8f91e0dab806a6`, `success` às 21:27:26 UTC) sobre `r47062944127-a1`, unidade `nodejs24`, e terminou `VERIFICADO`: 12 verificações positivas (leitura dos índices, assinatura, SPDX do índice, provenance e SPDX de amd64 e arm64, em cada um dos dois membros) e 4 recusas esperadas, por identidade e por sujeito divergentes em cada membro, todas `RECUSADO`. A sessão de leitura foi a OIDC de 900 s da role operacional, e o campo `confined=false` registra que as ferramentas de registry rodam fora do guard do SDK. Registro: pré-registro [#55/7424674774](https://github.com/alric-corp/alric-containers-image-base-v2/issues/55#issuecomment-7424674774), resultado do executor [#55/7424726430](https://github.com/alric-corp/alric-containers-image-base-v2/issues/55#issuecomment-7424726430) e leitura independente [#55/7424740375](https://github.com/alric-corp/alric-containers-image-base-v2/issues/55#issuecomment-7424740375). **Limites:** uma unidade e uma release; a prova não cobre as demais recusas do §4 (por exemplo tag, outra ref, outro emissor e attestation ausente), a adoção por consumidores reais nem o bloco do §1 (instalação do cosign) como escrito. O [ensaio](ensaio-jornada-consumidor-r47062944127.md) detalha o que tem evidência hospedada e o que continua só em teste ou não demonstrado. |
| 3. Republicação no destino aprovado; o runbook de entrada aponta para a jornada | **O destino é decisão do Owner.** O plano de entrada ([KI-38](plano-entrada-operacao-ki-38.md) §7, A-2 e A-4) já aponta para este texto. |

**Também pendentes:**
- da D-KI38-2: quais consumidores, em que ordem e por qual referência (digest ou `stable`). A identidade da leitura já está decidida: a role operacional da pipeline (§1);
- a DEC-08 (não conferida);
- um esquema de tags e o layout contratual dos registros de release (a CL-12 não tem entrega de contrato);
- o transplante seletivo da documentação da V1, que fica fora deste texto.
