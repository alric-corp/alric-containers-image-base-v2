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
