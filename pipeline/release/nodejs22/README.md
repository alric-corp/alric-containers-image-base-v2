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
