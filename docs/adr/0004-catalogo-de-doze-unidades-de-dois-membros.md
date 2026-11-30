# ADR-0004 — catálogo de doze unidades de dois membros

| Campo | Valor |
| --- | --- |
| Estado | **Aceito** pelo owner em 2026-11-19 quanto à decisão (D11, OWNER_DECISION `6998956195` no #211). O texto deste ADR é aceito com o SHA do #211 |
| Data | 2026-11-19 |
| Decisores | Owner |
| Autoria deste texto | Claude Code (Claude OP), no #211 (reserva `7007580620`, que vale como pedido pela D22) |
| Contexto factual | `develop` em `79872ae23d6c01f443ab26e2073d68c8067769cf`; APKINDEX do Wolfi lido em 2026-11-19, x86_64 com SHA-256 `85e64c725aab11f5f267408438e2a07e2a3b83c676813bdf9905f6ff10ac1792` e aarch64 com `3551fa1707767e84f268877d467974a40339acf48713107b0e295b9384aa5b64` |
| Substitui | Do [ADR-0003](0003-catalogo-de-nove-unidades-de-dois-membros.md), só os itens 1 e 2 da Decisão: o membership de nove unidades e a lista dos 18 artefatos. O resto do ADR-0003 fica como está, e ele não é editado |

## Contexto

O ADR-0003 registrou nove unidades de dois membros e 18 artefatos. O owner acrescentou três unidades em 2026-11-19. O texto literal é a D11, registrada no #211 (OWNER_DECISION `6998956195`, `body_sha256` `dbb59efa…a6bb`):

> D11 — Catálogo. Autorizo implementar offline a entrada de go1-27, nodejs26 e python3-15, cada uma com -dev, inclusive receitas, catálogo, política DEV, smoke e ADR, pela Claude OP, com revisão de Kiro Worker sem autoria e integração pelo integrador único. A primeira cadeia de cada uma segue a autorização permanente da cadeia DEV. A saída de go1-25 e nodejs22 do catálogo vem como proposta separada, com datas.

As três versões são as correntes de cada família:
- **Go 1.27** saiu em 2026-08-19. Pela política do Go, cada versão maior tem suporte até existirem duas mais novas, então o Go 1.25 perdeu o suporte nessa data.
- **Node.js 26** virou LTS em 2026-10-28; a manutenção começa em 2027-10-20 e o fim é 2029-04-30 (`schedule.json` do nodejs/Release).
- **Python 3.15** saiu em 2026-10-09; o fim é 2031-10.

Os pacotes existem no canal do Wolfi nas duas arquiteturas, com as mesmas versões no dia da leitura: `go-1.27` 1.27.4-r0, `nodejs-26` 26.13.1-r1, `npm` (que resolve para `npm-12` 12.2.3-r0), `python-3.15` 3.15.2_git20261113-r0 e `py3.15-pip` 26.2.2-r3.

## Decisão

1. **O membership da V2 são doze unidades, cada uma com o runtime e o `-dev`.** A ordem canônica é a alfabética dos runtimes: `dotnet10`, `go1-25`, `go1-26`, `go1-27`, `java21`, `java25`, `nodejs22`, `nodejs24`, `nodejs26`, `python3-13`, `python3-14` e `python3-15`.
2. **Os 24 artefatos, na ordem canônica, runtime antes do `-dev`:** `dotnet10`, `dotnet10-dev`, `go1-25`, `go1-25-dev`, `go1-26`, `go1-26-dev`, `go1-27`, `go1-27-dev`, `java21`, `java21-dev`, `java25`, `java25-dev`, `nodejs22`, `nodejs22-dev`, `nodejs24`, `nodejs24-dev`, `nodejs26`, `nodejs26-dev`, `python3-13`, `python3-13-dev`, `python3-14`, `python3-14-dev`, `python3-15` e `python3-15-dev`.
3. **A fonte continua sendo o código.** Valem [`catalog/units.py`](../../src/distroless_factory/catalog/units.py) e [`infra/catalog/artifacts.json`](../../infra/catalog/artifacts.json), na mesma ordem. O teste de paridade da CL-10 (PY-01) volta a compará-los: até a D17 (#211), ele comparava o arquivo com ele mesmo.
4. **As definições de build seguem a família.** Cada uma é a da versão anterior com só o pacote da linguagem trocado:
   - `go1-27`: o runtime não tem pacote do Go; o `-dev` tem `go-1.27` e `busybox`;
   - `nodejs26`: o runtime tem `nodejs-26`; o `-dev`, `nodejs-26`, `npm` e `busybox`;
   - `python3-15`: o runtime tem `python-3.15`; o `-dev`, `python-3.15`, `py3.15-pip` e `busybox`.
5. **O afastamento da V1.** As três unidades não vêm da V1; a fonte é a D11. O oráculo da V1 nos testes diz o mesmo: [`catalog.json`](../../tests/fixtures/v1/release-units/catalog.json) e a entrada `d11` da seção `v2_divergence` de [`PROVENANCE.json`](../../tests/fixtures/v1/release-units/PROVENANCE.json). Os 511 casos e as recusas do oráculo continuam os da V1 e do #122.

## Consequências

- **Repositórios e ordem da integração.** Cada nome novo exige um repositório `image-base-<artefato>` no DEV, que o Terraform de `infra/dev` cria a partir de `artifacts.json`. O check `registry-repositories` da composição confere todos os repositórios do catálogo (CL-09 O-8). Por isso, pela D17 (#211), o executor aplica o plano revisado depois do PASS da revisão, com só as doze criações e o output `repositories` com as seis entradas novas. O read-back vem em seguida, e só então a integração.
- **Primeira cadeia.** A de cada unidade nova segue a autorização permanente da cadeia DEV: uma unidade por vez, parando na primeira falha.
- **Smoke.** Os consumidores por digest das três unidades estão em `tools/smoke/`. A declaração do smoke hospedado (D8) entra depois da integração do #210.
- **Ciclo de vida.** `tools/catalog_support/collect_upstream.py` mapeia as três unidades para os ciclos `go` 1.27, `nodejs` 26 e `python` 3.15.

## O que este ADR não decide

- A saída de `go1-25` e de `nodejs22` do catálogo. É um item próprio, decidido pela D17 (opção (a)): integrado antes de 2027-02-10 e preparado depois da D11.
- O catálogo de HOM, que continua com a política desabilitada.
- A linha deste ADR no [índice](README.md), que, pelas regras do índice, é de quem integra o ADR.
