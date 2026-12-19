# Procedência dos insumos de build da unidade `go1-26` (Janela DEV V2 1)

Este diretório `pipeline/` reúne o recorte mínimo de build+scan+publicação da unidade `go1-26`
(par `go1-26` / `go1-26-dev`) autorizado pelo owner para a janela `dev-v2-j1-20261107`. Os
insumos de dados e o utilitário OCI foram **copiados byte a byte da V1 funcional** no transplante,
com a procedência abaixo. Depois do transplante, 4 deles (`dotnet10`, `dotnet10-dev`, `nodejs22`,
`nodejs22-dev`) foram alterados na V2; a tabela os marca como **alterado**, cita o commit e guarda o
SHA-256 da origem e o atual. Os arquivos autorados para a V2 são o workflow, o
script de scan e o teste do delta.

A V1 não foi alterada (só leitura). Nenhum segundo sistema de configuração foi criado: o build
reusa o mesmo fluxo apko/melange da V1.

## Fonte V1

| Repositório V1 | URL | Commit (SHA) |
| --- | --- | --- |
| `alric-containers-image-base` | `https://github.com/alric-corp/alric-containers-image-base` | `87e59b4f2b5a5a55fa3d23da1cfcd76ab516ee0f` |
| `alric-containers-reusable-workflows` | `https://github.com/alric-corp/alric-containers-reusable-workflows` | `922b20e31e3722c25e64fc0d51cd2a8949c6a8f4` |

## Insumos transplantados (de `alric-containers-image-base@87e59b4`)

| Destino na V2 (`pipeline/…`) | Origem V1 | OID do blob Git na origem | SHA-256 da origem | SHA-256 atual no destino | Situação |
| --- | --- | --- | --- | --- | --- |
| `frameworks/go1-26.yaml` | `frameworks/go1-26.yaml` | `aa84ee1a40b07f79a12f6aa7e55456b6b00b202d` | `53ea485963fe75de69e4cd7edd595b0ef39e962026fa2af7b464d9a496a01b74` | `53ea485963fe75de69e4cd7edd595b0ef39e962026fa2af7b464d9a496a01b74` | idêntico |
| `frameworks/go1-26-dev.yaml` | `frameworks/go1-26-dev.yaml` | `a0df712473523ad5277b0c416793295062329217` | `403fbc33154e82627ed1318ca1e12654ba45cfcd47b28a60bb538a873eab222d` | `403fbc33154e82627ed1318ca1e12654ba45cfcd47b28a60bb538a873eab222d` | idêntico |
| `distroless/runtime.yaml` | `distroless/runtime.yaml` | `3476041968450f2d171fea5ea036980bb31b96b9` | `66fdd000b7ad496eed9e068c51367445d2e64765d031c543a166e9d32de3d63c` | `66fdd000b7ad496eed9e068c51367445d2e64765d031c543a166e9d32de3d63c` | idêntico |
| `distroless/image-base.yaml` | `distroless/image-base.yaml` | `d8517a92327770e1b0fa1d79b72cf538bf913ee4` | `4305482ef9888d50e0f30a911d08e4eebe0cedd34f9e45ea8c7a2069fe3c8295` | `4305482ef9888d50e0f30a911d08e4eebe0cedd34f9e45ea8c7a2069fe3c8295` | idêntico |
| `melange/image-base-ca-certificates.yaml` | `melange/image-base-ca-certificates.yaml` | `8840f5394b4876c8b99aa107bc4caa6866753186` | `049954ffb1d51a05a4dbb72fc011958a7e5424f67b0491a6829c8b98c6a50c66` | `049954ffb1d51a05a4dbb72fc011958a7e5424f67b0491a6829c8b98c6a50c66` | idêntico |
| `melange/keys/wolfi-signing.rsa.pub` | `melange/keys/wolfi-signing.rsa.pub` | `d50ff93535cb19aa526243928681865fb540a991` | `f0031424cf46f7db780ce63a45f0fd6aa6f85f601e6bb3b7a91fe3d4d5b7d2cc` | `f0031424cf46f7db780ce63a45f0fd6aa6f85f601e6bb3b7a91fe3d4d5b7d2cc` | idêntico |
| `melange/keys/wolfi-signing-key.json` | `melange/keys/wolfi-signing-key.json` | `d1e49a3f7cb7e93f6759f5a9b72b915c457d0f50` | `8e314ef1fabbd09bf8eb06ca8e7bc08a1e4e8f21763855ef02c961bef363bf93` | `8e314ef1fabbd09bf8eb06ca8e7bc08a1e4e8f21763855ef02c961bef363bf93` | idêntico |
| `melange/certificates/manifest.json` | `melange/certificates/manifest.json` | `9da449294dffb90d7d065fbf985e10836c8480c2` | `bf1593c9175a5c1e031798dc06c279879462033db081f2971c3a63982ef68ead` | `bf1593c9175a5c1e031798dc06c279879462033db081f2971c3a63982ef68ead` | idêntico |
| `melange/certificates/anchors/.gitkeep` | `melange/certificates/anchors/.gitkeep` | `e69de29bb2d1d6434b8b29ae775ad8c2e48c5391` | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` | idêntico |
| `scripts/oci_artifact.py` | `scripts/pipeline/artifacts/oci_artifact.py` | `a8c77a4ea77f85a75a6274afc25587086d63ef66` | `c09aad3760a73cbb8bb32563132901f5c55e9b95e9324a539e959ccde844674f` | `c09aad3760a73cbb8bb32563132901f5c55e9b95e9324a539e959ccde844674f` | idêntico |
| `frameworks/dotnet10.yaml` | `frameworks/dotnet10.yaml` | `2a4d41ed7d98c2e1a748b058f0c9356b1e689c88` | `783cf4bcdf05b09fa74cf9c6588410358ff72afe02f9038cbedaeeb76dd020be` | `2c169e0759e6979da428d66031f0977967a983c57476320ac3b0bb5c92edea49` | **alterado** depois do transplante, no commit `6d71e3e120194c4f0300a4130b796256878ca4f3` |
| `frameworks/dotnet10-dev.yaml` | `frameworks/dotnet10-dev.yaml` | `ef273284896d79584b2828e92d13f37836fbf1f2` | `39b5c6f4c0b40fcd0b4ff4ab43ca4d47b7a4642239d2df7cdd7dbb639c0a1736` | `3d2734f3012b6b78b918d53c0dae41651afd07ed65953e91e2341798760be6e1` | **alterado** depois do transplante, no commit `6d71e3e120194c4f0300a4130b796256878ca4f3` |
| `frameworks/go1-25.yaml` | `frameworks/go1-25.yaml` | `9b05a939089c8eca7e4b06a99438748addfdf31e` | `1af91a2da5b6ec3137aa5e8cec6248b72883d849d3c2c6ebe0105756b6093772` | `1af91a2da5b6ec3137aa5e8cec6248b72883d849d3c2c6ebe0105756b6093772` | idêntico |
| `frameworks/go1-25-dev.yaml` | `frameworks/go1-25-dev.yaml` | `017bf393af5b677334f356672dd8cadaf8bedb0f` | `101ed27fd56865bce73b923fe077d90b14f09bb52d80d2a1f252ab64ba7a30a8` | `101ed27fd56865bce73b923fe077d90b14f09bb52d80d2a1f252ab64ba7a30a8` | idêntico |
| `frameworks/java21.yaml` | `frameworks/java21.yaml` | `3d21464f8787e1d5cffe9fecf74aea11c00fa50b` | `1dc25de7e7018756241614d7f7ac4cd813fd006cfd4c1ba789e9fb1be2e84265` | `1dc25de7e7018756241614d7f7ac4cd813fd006cfd4c1ba789e9fb1be2e84265` | idêntico |
| `frameworks/java21-dev.yaml` | `frameworks/java21-dev.yaml` | `a84e6cd3b4d4dfe1061e6716b43ba57474f82904` | `3950e8a94b594308018b3c7e147d93b2935a0fbfbca4bb6dbe265549ca748ac8` | `3950e8a94b594308018b3c7e147d93b2935a0fbfbca4bb6dbe265549ca748ac8` | idêntico |
| `frameworks/java25.yaml` | `frameworks/java25.yaml` | `9e66fab928531c9d0b0c870f7dab43ed54306f6c` | `0db95a0108559226b1a7420830ffc095f7c43dcd4890f072d6ed1cbfd549a7d7` | `0db95a0108559226b1a7420830ffc095f7c43dcd4890f072d6ed1cbfd549a7d7` | idêntico |
| `frameworks/java25-dev.yaml` | `frameworks/java25-dev.yaml` | `289f20c563e95497057037147906bfbd1376c507` | `95ab03f791995190cef2169fb1b3ab218b2c5986e88c5e663989669e0067268f` | `95ab03f791995190cef2169fb1b3ab218b2c5986e88c5e663989669e0067268f` | idêntico |
| `frameworks/nodejs22.yaml` | `frameworks/nodejs22.yaml` | `1cab089e884abb746de525870234ef379c64251a` | `d20e6275cd7cd83a54aaca32ac0cbf491a58b90392f311250a5c3f54f1082623` | `bb3c7ae7ced87bd32a8142cac76bbff9d8ce4a7b1519a993b774bc794a79bc2f` | **alterado** depois do transplante, no commit `6be840815050e628f2a7ad36556ab6d0f95fa90d` |
| `frameworks/nodejs22-dev.yaml` | `frameworks/nodejs22-dev.yaml` | `1951032fa611511853c6ab3e721499fa950c24a5` | `d8491324eed8206a84fe6dbc7451e1b31eec3cf1d6aa7fa44c5c9993b0f279f0` | `5020805a4e5d0133fbe5f5784089608829ae1777f8c69e940d331257b78b2afc` | **alterado** depois do transplante, no commit `6be840815050e628f2a7ad36556ab6d0f95fa90d` |
| `frameworks/nodejs24.yaml` | `frameworks/nodejs24.yaml` | `59b9dcb60556022dfe3163ae4c2fdafd0d63b2c3` | `0870092c3982d767eea234bfbf1cb54e1cf82f7b0a15a5422902a189c97b8253` | `0870092c3982d767eea234bfbf1cb54e1cf82f7b0a15a5422902a189c97b8253` | idêntico |
| `frameworks/nodejs24-dev.yaml` | `frameworks/nodejs24-dev.yaml` | `e58686b8db6acab579f59f99dcb224dccabbdb07` | `5f663e2c465fc7fd0f5b9d8c247398eb46d40321c064ef0b109cc0e203a2b5e3` | `5f663e2c465fc7fd0f5b9d8c247398eb46d40321c064ef0b109cc0e203a2b5e3` | idêntico |
| `frameworks/python3-13.yaml` | `frameworks/python3-13.yaml` | `44d002b4530442aae804991748942affe8dce5bc` | `40723abae96fab3b6da8844459155ffd1ad870b14574dbefc4a179cfb985a503` | `40723abae96fab3b6da8844459155ffd1ad870b14574dbefc4a179cfb985a503` | idêntico |
| `frameworks/python3-14.yaml` | `frameworks/python3-14.yaml` | `ac9076c3f6c493e14305e27f0377064569ef129c` | `76de6e07507335697b53fdfb76f1b499263c1500bb94d82d0acad9390258be4e` | `76de6e07507335697b53fdfb76f1b499263c1500bb94d82d0acad9390258be4e` | idêntico |
| `distroless/java.yaml` | `distroless/java.yaml` | `ee478ce7f270fd311fa0b0c4a77ee3becbc909db` | `1955285921f050e063026734e65ad086d84006b4babc467e7bab157711665183` | `1955285921f050e063026734e65ad086d84006b4babc467e7bab157711665183` | idêntico |

Observações:

- Leitura da tabela: o SHA-256 da origem é o do blob da V1 em `87e59b4`; o OID do blob Git identifica
  a origem exata na V1 e é reconferido offline contra os bytes de cada arquivo idêntico. Em linha `idêntico`, os dois
  SHA-256 são iguais. Em linha `alterado`, diferem, e o teste `tests/contracts/test_procedencia_integridade.py`
  confere offline o SHA-256 atual e a declaração da alteração. Ao mudar um insumo, atualize a coluna do
  SHA-256 atual e, se ele já era idêntico, marque-o como `alterado` com o commit.
- `scripts/oci_artifact.py` é a **implementação real** de `scripts/pipeline/artifacts/oci_artifact.py`
  (só biblioteca padrão), não o shim de compatibilidade de `.github/scripts/oci_artifact.py`.
- Por que o pacote de CA por melange é necessário para este par: `distroless/image-base.yaml`
  (incluído por `distroless/runtime.yaml`, incluído pelos dois frameworks) exige o pacote
  `image-base-ca-certificates` e o provider `custom-ca-certificates`, ambos produzidos por
  `melange/image-base-ca-certificates.yaml`. Por isso os insumos melange entram.
- `melange/certificates/anchors/` tem só `.gitkeep`: o pacote de CA é válido com a lista de
  âncoras vazia (`manifest.json` com `"certificates": []`), fornecendo `custom-ca-certificates`.
- A chave pública Wolfi (`wolfi-signing.rsa.pub`) e sua política (`wolfi-signing-key.json`,
  `expected_sha256` = `f003…d2cc`) são a superfície de confiança revisada da V1. **Não** foram
  copiados o verificador `scripts/pipeline/governance/wolfi_trust.py` nem o `build_image.py`
  travado da V1: o build desta janela usa o caminho `apko build` direto (não travado), o mesmo
  que a V1 roda quando `locked-build: false`.
- `frameworks/python3-13-dev.yaml` e `frameworks/python3-14-dev.yaml` **não vêm da V1**, que não tem variante
  `-dev` de Python: foram escritas para a V2 (#126) pelo padrão das outras `-dev` — a inclusão da variante `run`
  (`distroless/runtime.yaml`), o pacote da linguagem, o `pip` da mesma versão e `busybox`. O SHA-256 delas é o do
  conteúdo no commit desta entrega.
- `frameworks/go1-27.yaml`, `frameworks/go1-27-dev.yaml`, `frameworks/nodejs26.yaml`, `frameworks/nodejs26-dev.yaml`,
  `frameworks/python3-15.yaml` e `frameworks/python3-15-dev.yaml` **não vêm da V1**: foram escritas para a V2 (D11, #211)
  a partir das receitas da mesma família (`go1-26`, `nodejs24` e `python3-14`), trocando só o pacote da linguagem
  (`go-1.27`, `nodejs-26`, `python-3.15` e `py3.15-pip`) e o nome nos comentários. O SHA-256 delas é o do conteúdo no
  commit desta entrega.

## Arquivos autorados para a V2 (não copiados)

| Arquivo | SHA-256 | O que é |
| --- | --- | --- |
O SHA-256 dos arquivos autorados abaixo é o do conteúdo final (após o rename `build/`→`pipeline/`
e os ajustes de caminho); confira pelo `git show` do commit desta entrega.

| Arquivo | O que é |
| --- | --- |
| `.github/workflows/build-scan-publish-dev.yml` | workflow `workflow_dispatch` de build+scan+publicação por digest |
| `pipeline/scripts/scan_counts.py` | scan Trivy por arquitetura, JSON preservado e contagem por severidade (sem juízo de política) |
| `pipeline/scripts/publish_ecr.py` | publicação por digest pela API assinada do ECR (boto3), read-back com verificação de bytes, sem `imageTag` |
| `build_tests/test_scan_counts.py` | teste do delta de `count_by_severity` (3.12 e 3.15) |
| `build_tests/test_publish_ecr.py` | teste Stubber da publicação: ordem das chamadas, sem `imageTag`, falha fechada (3.12 e 3.15) |

## Ferramentas fixadas (no workflow)

| Ferramenta | Fixação | Fonte V1 |
| --- | --- | --- |
| apko (imagem) | `cgr.dev/chainguard/apko@sha256:1d2d20caf526d0091d66c4c60114be06166b48a0cfa910d4fb8a87e8709ef391` (v1.5.22) | assinatura da Chainguard conferida por igualdade de identidade (`release.yaml` de `chainguard-images/images` na `main`) e emissor (GitHub Actions), a mesma do pin anterior da V1 (v1.4.6); troca P0 #217 (PURL `PQC-*`) |
| melange (imagem) | `cgr.dev/chainguard/melange@sha256:15dd85c0e35c099e4142c463d8479da769f319f01ab0f9e6ff427f79d63091f9` | V1 `validate-apko-images.yml` |
| Trivy | `v0.76.2`, via `aquasecurity/setup-trivy@81e514348e19b6112ce2a7e3ecbafe19c1e1f567` (v0.3.1) | V1 `actions/setup-trivy/action.yml` |
| boto3 / botocore / urllib3 | `1.43.114` / `1.43.114` / `2.8.0` (pinos `[aws]` do `pyproject.toml`) | publicação pela API assinada do ECR, sem cliente de registry |
| actions/checkout | `@3d3c42e5aac5ba805825da76410c181273ba90b1` (v7.0.1) | V2 `ci.yml` |
| actions/setup-python | `@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0` (v7.1.0) | V2 `ci.yml` |
| docker/setup-qemu-action | `@1f40c72289eff860ee54a304f1438e3cff362e0a` (v4) | V1 `validate-apko-images.yml` |
| actions/upload-artifact | `@cf430e030ddbb5b0abf93d22962f4752f3646cd9` (v7.0.2) | KI-21 doc §2.4 |
| actions/download-artifact | `@d3f86a106a0bac45b974a628896c90dbdf5c8093` (v4.3.0) | confirmado por `git/ref/tags/v4.3.0` |
| aws-actions/configure-aws-credentials | `@b47578312673ae6fa5b5096b330d9fbac3d116df` (v4.2.1) | confirmado pela lista de tags do repo da action |
