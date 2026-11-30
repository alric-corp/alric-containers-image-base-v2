# Origem do Node 22

Chaves, manifests, assinaturas, PINS e dados históricos derivados do laboratório
Claude OP 4, commit `eb9b90d13e597d00adb2716bf9047c7c6e235b89`.
Os arquivos de release e as chaves foram preservados byte a byte.

`verify-release.sh RELEASE_DIR KEYS_DIR` valida assinatura, fingerprint e hashes.
O modo `--latest` aceita somente um assinante do conjunto fixado, descoberto depois
da validação criptográfica; é usado pela captura viva de `node_freshness.py`.
Duplicatas em PINS ou no conjunto de chaves falham fechadas.
`derive-binary-hash.sh` fecha o vínculo tarball assinado → executável pinado.
`check-recipe-pins.sh` confere receita → pins.

Os dados em `coverage/` são evidência histórica: não constituem allowlist nem cobertura
completa. A atualidade complementa os scanners sem atribuir CVEs que não enumeraram.
As chaves fixadas não recebem revogações novas automaticamente; sua atualização requer
revisão dos arquivos e fingerprints.

## Fecho do Wolfi (D46)

A D46 compara a rota com o `nodejs-22` do Wolfi e com os pacotes de sistema que saem da imagem quando a unidade usa o binário oficial. A lista fica em `UNITS["nodejs22"]["closure"]` do `pipeline/scripts/d46_non_regression.py`. Ela foi medida em 2026-11-25, sem build, comparando duas listas de pacotes:
- **Ferramenta:** o `apko show-packages` fixado da CI (o mesmo digest do `build-scan-publish-dev.yml`), com a chave fixada do Wolfi, em x86_64 e aarch64.
- **Base comum:** `ca-certificates-bundle` e `tzdata`.
- **Lado Wolfi:** a base mais o `nodejs-22`.
- **Lado da rota:** a base mais as bibliotecas do `DT_NEEDED` dos dois `bin/node` do `PINS` (glibc, `libstdc++` e `libgcc`).

Saem 15 pacotes, iguais nas duas arquiteturas, e não entra nenhum:
- `nodejs-22`;
- `openssl-3.6-libcrypto`, `openssl-3.6-libssl`, `openssl-4.0-libcrypto`, `openssl-4.0-libssl` e `openssl-provider-legacy-allowed`;
- `libicu78` e `icu78-data-full`;
- `libbrotlicommon1`, `libbrotlidec1` e `libbrotlienc1`;
- `c-ares`, `libnghttp2-14`, `libuv` e `zlib`.

Uma versão nova da unidade, ou uma mudança nas dependências do `nodejs-22`, pede uma medição nova com o mesmo método. A evidência e o resultado estão em `docs/engineering/evidencia-d46-nodejs22.md`.
