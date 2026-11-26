# Procedência dos insumos de build da unidade `go1-26` (Janela DEV V2 1)

Este diretório `pipeline/` reúne o recorte mínimo de build+scan+publicação da unidade `go1-26`
(par `go1-26` / `go1-26-dev`) autorizado pelo owner para a janela `dev-v2-j1-20261107`. Os
insumos de dados e o utilitário OCI foram **copiados byte a byte da V1 funcional**, com a
procedência abaixo; nada foi reescrito. Os arquivos autorados para a V2 são o workflow, o
script de scan e o teste do delta.

A V1 não foi alterada (só leitura). Nenhum segundo sistema de configuração foi criado: o build
reusa o mesmo fluxo apko/melange da V1.

## Fonte V1

| Repositório V1 | URL | Commit (SHA) |
| --- | --- | --- |
| `alric-containers-image-base` | `https://github.com/alric-corp/alric-containers-image-base` | `87e59b4f2b5a5a55fa3d23da1cfcd76ab516ee0f` |
| `alric-containers-reusable-workflows` | `https://github.com/alric-corp/alric-containers-reusable-workflows` | `922b20e31e3722c25e64fc0d51cd2a8949c6a8f4` |

## Insumos copiados byte a byte (de `alric-containers-image-base@87e59b4`)

| Destino na V2 (`pipeline/…`) | Origem V1 | SHA-256 (idêntico na origem e no destino) |
| --- | --- | --- |
| `frameworks/go1-26.yaml` | `frameworks/go1-26.yaml` | `53ea485963fe75de69e4cd7edd595b0ef39e962026fa2af7b464d9a496a01b74` |
| `frameworks/go1-26-dev.yaml` | `frameworks/go1-26-dev.yaml` | `403fbc33154e82627ed1318ca1e12654ba45cfcd47b28a60bb538a873eab222d` |
| `distroless/runtime.yaml` | `distroless/runtime.yaml` | `66fdd000b7ad496eed9e068c51367445d2e64765d031c543a166e9d32de3d63c` |
| `distroless/image-base.yaml` | `distroless/image-base.yaml` | `4305482ef9888d50e0f30a911d08e4eebe0cedd34f9e45ea8c7a2069fe3c8295` |
| `melange/image-base-ca-certificates.yaml` | `melange/image-base-ca-certificates.yaml` | `049954ffb1d51a05a4dbb72fc011958a7e5424f67b0491a6829c8b98c6a50c66` |
| `melange/keys/wolfi-signing.rsa.pub` | `melange/keys/wolfi-signing.rsa.pub` | `f0031424cf46f7db780ce63a45f0fd6aa6f85f601e6bb3b7a91fe3d4d5b7d2cc` |
| `melange/keys/wolfi-signing-key.json` | `melange/keys/wolfi-signing-key.json` | `8e314ef1fabbd09bf8eb06ca8e7bc08a1e4e8f21763855ef02c961bef363bf93` |
| `melange/certificates/manifest.json` | `melange/certificates/manifest.json` | `bf1593c9175a5c1e031798dc06c279879462033db081f2971c3a63982ef68ead` |
| `melange/certificates/anchors/.gitkeep` | `melange/certificates/anchors/.gitkeep` | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` (vazio) |
| `scripts/oci_artifact.py` | `scripts/pipeline/artifacts/oci_artifact.py` | `c09aad3760a73cbb8bb32563132901f5c55e9b95e9324a539e959ccde844674f` |
| `frameworks/dotnet10.yaml` | `frameworks/dotnet10.yaml` | `783cf4bcdf05b09fa74cf9c6588410358ff72afe02f9038cbedaeeb76dd020be` |
| `frameworks/dotnet10-dev.yaml` | `frameworks/dotnet10-dev.yaml` | `39b5c6f4c0b40fcd0b4ff4ab43ca4d47b7a4642239d2df7cdd7dbb639c0a1736` |
| `frameworks/go1-25.yaml` | `frameworks/go1-25.yaml` | `1af91a2da5b6ec3137aa5e8cec6248b72883d849d3c2c6ebe0105756b6093772` |
| `frameworks/go1-25-dev.yaml` | `frameworks/go1-25-dev.yaml` | `101ed27fd56865bce73b923fe077d90b14f09bb52d80d2a1f252ab64ba7a30a8` |
| `frameworks/java21.yaml` | `frameworks/java21.yaml` | `1dc25de7e7018756241614d7f7ac4cd813fd006cfd4c1ba789e9fb1be2e84265` |
| `frameworks/java21-dev.yaml` | `frameworks/java21-dev.yaml` | `3950e8a94b594308018b3c7e147d93b2935a0fbfbca4bb6dbe265549ca748ac8` |
| `frameworks/java25.yaml` | `frameworks/java25.yaml` | `0db95a0108559226b1a7420830ffc095f7c43dcd4890f072d6ed1cbfd549a7d7` |
| `frameworks/java25-dev.yaml` | `frameworks/java25-dev.yaml` | `95ab03f791995190cef2169fb1b3ab218b2c5986e88c5e663989669e0067268f` |
| `frameworks/nodejs22.yaml` | `frameworks/nodejs22.yaml` | `d20e6275cd7cd83a54aaca32ac0cbf491a58b90392f311250a5c3f54f1082623` |
| `frameworks/nodejs22-dev.yaml` | `frameworks/nodejs22-dev.yaml` | `d8491324eed8206a84fe6dbc7451e1b31eec3cf1d6aa7fa44c5c9993b0f279f0` |
| `frameworks/nodejs24.yaml` | `frameworks/nodejs24.yaml` | `0870092c3982d767eea234bfbf1cb54e1cf82f7b0a15a5422902a189c97b8253` |
| `frameworks/nodejs24-dev.yaml` | `frameworks/nodejs24-dev.yaml` | `5f663e2c465fc7fd0f5b9d8c247398eb46d40321c064ef0b109cc0e203a2b5e3` |
| `frameworks/python3-13.yaml` | `frameworks/python3-13.yaml` | `40723abae96fab3b6da8844459155ffd1ad870b14574dbefc4a179cfb985a503` |
| `frameworks/python3-14.yaml` | `frameworks/python3-14.yaml` | `76de6e07507335697b53fdfb76f1b499263c1500bb94d82d0acad9390258be4e` |
| `distroless/java.yaml` | `distroless/java.yaml` | `1955285921f050e063026734e65ad086d84006b4babc467e7bab157711665183` |

Observações:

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
| apko (imagem) | `cgr.dev/chainguard/apko@sha256:7fcdcd1ca1fb1e4601fac698458d1b0d6cde7d9e7f0e3cca733aee894889f2e6` | V1 `validate-apko-images.yml` |
| melange (imagem) | `cgr.dev/chainguard/melange@sha256:15dd85c0e35c099e4142c463d8479da769f319f01ab0f9e6ff427f79d63091f9` | V1 `validate-apko-images.yml` |
| Trivy | `v0.76.2`, via `aquasecurity/setup-trivy@81e514348e19b6112ce2a7e3ecbafe19c1e1f567` (v0.3.1) | V1 `actions/setup-trivy/action.yml` |
| boto3 / botocore / urllib3 | `1.43.114` / `1.43.114` / `2.8.0` (pinos `[aws]` do `pyproject.toml`) | publicação pela API assinada do ECR, sem cliente de registry |
| actions/checkout | `@3d3c42e5aac5ba805825da76410c181273ba90b1` (v7.0.1) | V2 `ci.yml` |
| actions/setup-python | `@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0` (v7.1.0) | V2 `ci.yml` |
| docker/setup-qemu-action | `@1f40c72289eff860ee54a304f1438e3cff362e0a` (v4) | V1 `validate-apko-images.yml` |
| actions/upload-artifact | `@cf430e030ddbb5b0abf93d22962f4752f3646cd9` (v7.0.2) | KI-21 doc §2.4 |
| actions/download-artifact | `@d3f86a106a0bac45b974a628896c90dbdf5c8093` (v4.3.0) | confirmado por `git/ref/tags/v4.3.0` |
| aws-actions/configure-aws-credentials | `@b47578312673ae6fa5b5096b330d9fbac3d116df` (v4.2.1) | confirmado pela lista de tags do repo da action |
