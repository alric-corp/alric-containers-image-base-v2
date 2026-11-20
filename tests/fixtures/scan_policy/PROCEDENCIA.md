# Procedência das fixtures de scan (DecScanJudge, DEC-23)

Relatórios reais do Trivy v0.72.0 gerados na J1 (run 42346308351), copiados byte a byte do
pacote do executor `/Users/tomasalric/Developer/distroless-v2-worktrees/_out/kiro/dev-v2-j1-executor/f7/build-2/scan-evidence-1/reports/`.
São limpos (sem `Vulnerabilities`, sem `Secrets`) e foram gerados com `--ignore-unfixed`, então
**não** provam o registro de vulnerabilidades sem correção; esse registro vem do scan do
verificador (sem `--ignore-unfixed`). Usados aqui só para exercer o juízo sobre um relatório
real limpo; os casos de borda (CRITICAL corrigível, segredo, MEDIUM/LOW, sem correção, formas
inválidas) são sintéticos e rotulados como tal no teste.

| Fixture | Origem (J1) | SHA-256 |
| --- | --- | --- |
| `j1-go1-26-amd64.json` | `reports/go1-26/trivy-amd64.json` | `ce3ef58f55a940a90783d942f880b7d88d849ef1dbc9b929295eb67be743349f` |
| `j1-go1-26-arm64.json` | `reports/go1-26/trivy-arm64.json` | `155e568c5480bb95ced00327074cc4e730f39bcad1172e8d8e8f564f997526fd` |
| `j1-go1-26-dev-amd64.json` | `reports/go1-26-dev/trivy-amd64.json` | `ee700ab202334803486ceec15d5c764b1f971d4fe3dd48a444730e8e73ee5faf` |
| `j1-go1-26-dev-arm64.json` | `reports/go1-26-dev/trivy-arm64.json` | `aec5cedb94cf051d1393b17f8689d5efd9497c9bee2774211a3bcc36877ed5f0` |

## Incremento 3 da CL-14 (classes do scan e instalabilidade, #111)

Fixtures reais do dia 2026-11-19, todas sem conta, ARN, credencial ou caminho local. Os testes
`tests/unit/adapters/test_apk_index.py` e `test_scan_policy_classes.py` conferem estes SHA-256.

- **Recortes do APKINDEX do Wolfi.** O índice foi lido em 2026-11-19 às 03:42:18Z (x86_64) e às 03:42:24Z (aarch64), de `https://packages.wolfi.dev/os/<arch>/APKINDEX.tar.gz`.
  - Leitura reaproveitada do pacote `d11-catalogo-preparo-op` da sessão Claude OP (#211). O `APKINDEX.tar.gz` de cada arquitetura confere com o manifesto daquele pacote: x86_64 `85e64c725aab11f5f267408438e2a07e2a3b83c676813bdf9905f6ff10ac1792`; aarch64 `3551fa1707767e84f268877d467974a40339acf48713107b0e295b9384aa5b64`.
  - O recorte guarda, byte a byte e na ordem do índice, os registros com `P:dotnet-10` ou `P:nodejs-22`: 43 por arquitetura.
- **Vetores do `go-apk-version`.** É o arquivo `version.data` de `knqyf263/go-apk-version`, no commit `041fdbb8563f839c2d5ed1fd380a697803ecdee1`, o que o `go.mod` do Trivy v0.76.2 fixa. Tem 728 vetores e está copiado sem mudança. A biblioteca é Apache-2.0, Copyright Teppei Fukuda; `src/distroless_factory/adapters/apk_index.py` porta o algoritmo dela.
- **Achados reais.** São os achados CRITICAL e HIGH de três relatórios do Trivy 0.76.2 (scan de SBOM) da reavaliação D7 da Claude sessão 3 (#209), pacote `d7-reavaliacao-cve-stable-s3`.
  - Relatórios de origem, conferidos com o manifesto daquele pacote:
    - `saidas/trivy/dotnet10-x86_64.json`: `b342f6685bc90afc7dc02911b0fb54caafa9095d9d80e9d301cf8fa7987c66c0`;
    - `saidas/trivy/dotnet10-aarch64.json`: `1db3e90359f0437f8bf43743bcc7f26ef6cded46c6a9541bb8ce11532d8fa975`;
    - `saidas/trivy/go1-25-dev-x86_64.json`: `23a8cfd0cbcfb397b5420ffcadf30ad60fedc2050d706b371cdee3cf4ec8894a`.
  - De cada achado ficam só a plataforma, `Target`, `Class`, `Type` e os seis campos que o verificador lê.
  - O `Target` foi reduzido ao nome do arquivo, porque o original trazia o caminho local da sessão de origem.

| Fixture | Origem | SHA-256 |
| --- | --- | --- |
| `apkindex-wolfi-20261119-x86_64.txt` | APKINDEX x86_64, 03:42:18Z, 43 registros | `f3d6a0083e714cb4425928b81c4462141f3453dcc9e24dc4c7262bbb3b4932ec` |
| `apkindex-wolfi-20261119-aarch64.txt` | APKINDEX aarch64, 03:42:24Z, 43 registros | `13ca2db209f0de24b1d7a32b4bb4a6c22938e3a87b061f0959ed3ee47f96a17d` |
| `go-apk-version-041fdbb.data` | `version.data` em `041fdbb` | `7cf88de57b731b9cf6be088c9c38bedd491fdbb8935a5f3cfc5491db8d3b7a76` |
| `achados-reais-20261119.json` | 14 achados: 2 da dotnet10 (`os-pkgs`) e 12 da go1-25-dev (`lang-pkgs`) | `9281463b1333fca01c691bc73c9b452d64a4de60f4564dad079502c4668e95a8` |
