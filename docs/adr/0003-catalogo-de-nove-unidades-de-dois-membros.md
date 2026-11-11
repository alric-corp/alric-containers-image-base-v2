# ADR-0003 — catálogo de nove unidades de dois membros

| Campo | Valor |
| --- | --- |
| Estado | **Aceito** pelo owner em 2026-11-10 quanto à decisão (ponto 3 da mensagem do foco operacional, OWNER_DECISION `6773150459` no #122). O texto deste ADR é aceito com o SHA do #122 |
| Data | 2026-11-10 |
| Decisores | Owner |
| Autoria deste texto | Claude Code, sessão F, no #122 (adendo 2 ao pedido, `6777500390`) |
| Contexto factual | `develop` em `9eac7d375d15f55f1832e7d39f693cfa35af3033`, recebido na branch do #122; V1 em `87e59b4f2b5a5a55fa3d23da1cfcd76ab516ee0f` |
| Substitui | Do [ADR-0001](0001-v2-adota-adr-0010-e-adr-0011-da-v1.md), só no que toca à composição das unidades: o item 1 da Decisão (linhas 35 a 39), a decisão 5 (linhas 62 a 66) e as linhas da tabela "Estado na V2" sobre o ADR-0010 D1 (linha 135) e o ADR-0010 I2 (linha 137). Linhas do ADR-0001 em `7a36c2000c279f0cd80f73a38046679f2e6709d4` |

## Contexto

O ADR-0001 adotou como requisito da V2 o membership do ADR-0010 da V1: 9 release units, 7 pares runtime/`-dev` e 2 singletons Python, 16 artefatos. Ele também diz como a V2 diverge de um requisito adotado. A decisão 4 exige um ADR novo da V2, que cite o requisito e o substitua expressamente. A decisão 5 diz que, se o membership mudar, a mudança entra por ADR novo.

O owner mudou o membership em 2026-11-10. O texto literal é o ponto 3 da mensagem do foco operacional, registrada inteira no #36 e citada no OWNER_DECISION `6773150459` do #122 (pontos 3 e 9):

> 3. python3-13 e python3-14 passam a ter variante -dev, como as demais. O catálogo fica com nove unidades de dois membros cada, 18 imagens.

Este ADR registra essa decisão.

## Decisão

1. **O membership da V2 são nove unidades, cada uma com o runtime e o `-dev`.** A ordem canônica é `dotnet10`, `go1-25`, `go1-26`, `java21`, `java25`, `nodejs22`, `nodejs24`, `python3-13` e `python3-14`.
2. **Os 18 artefatos, na ordem canônica, runtime antes do `-dev`:** `dotnet10`, `dotnet10-dev`, `go1-25`, `go1-25-dev`, `go1-26`, `go1-26-dev`, `java21`, `java21-dev`, `java25`, `java25-dev`, `nodejs22`, `nodejs22-dev`, `nodejs24`, `nodejs24-dev`, `python3-13`, `python3-13-dev`, `python3-14` e `python3-14-dev`.
3. **A fonte é o código.** Valem [`catalog/units.py`](../../src/distroless_factory/catalog/units.py) (`canonical_units()` e `catalog_artifacts()`) e [`infra/catalog/artifacts.json`](../../infra/catalog/artifacts.json), na mesma ordem. O teste de paridade da CL-10 (PY-01) compara os dois.
4. **O que este ADR substitui do ADR-0001, sem editá-lo:**
   - o item 1 da Decisão, no membership "9 release units (7 pares runtime/`-dev` … e 2 singletons Python)";
   - a decisão 5, no que toca à composição. Ela adotava o membership de 9 units "como está no ADR-0010";
   - a linha da tabela "Estado na V2" sobre o ADR-0010 D1 ("9 units, 16 artifacts"). Na V2 são 9 units e 18 artefatos;
   - a linha sobre o ADR-0010 I2 ("equivalência com o manifesto v1, presente contra uma fixture da V1"). Ela passa a valer com a ressalva do item 5.

   O resto do ADR-0001 fica como está, inclusive I1, I3 e I4 do ADR-0010 e o ADR-0011. O pedido do #122 só acrescentou ao ADR-0001 as notas de contagem das linhas 37-38, 91 e 135. A decisão dele não foi reescrita, e, no que este ADR cobre, vale este ADR.
5. **O afastamento da V1.** A V1 (`87e59b4f2b5a5a55fa3d23da1cfcd76ab516ee0f`) tem 16 artefatos e dois singletons Python, e a V2 passa a ter 18.
   - A equivalência com a V1 vale para os 16 artefatos que a V1 tem e para as regras dela: entrada de nomes distintos do catálogo, par completo e ordem canônica.
   - Para `python3-13-dev` e `python3-14-dev`, a fonte é o owner, não a V1.
   - O oráculo da V1 nos testes diz o mesmo: [`test_units_exhaustive.py`](../../tests/unit/catalog/test_units_exhaustive.py) e a seção `v2_divergence` de [`PROVENANCE.json`](../../tests/fixtures/v1/release-units/PROVENANCE.json).

## O que este ADR não decide

- A DEC-09 do ADR-0001 (a confirmação das 9 units pelo owner) continua com o owner.
- HOM, a promoção e as janelas.
- O conteúdo da política de promoção. Ele é do `policies/promotion/DEV.json` e da decisão do owner que o define (OWNER_DECISION `6775824016` no #122).
- Os repositórios ECR de DEV. Eles são do Terraform de DEV e do apply, que é do executor e segue a regra do owner no #122.

## Consequências

- O catálogo, os dados de infraestrutura, a política DEV, os testes e os textos mudam no #122.
- O caminho de unidade de um membro continua aceito pelo modelo (`ReleaseUnit(runtime)`). Os testes que o cobriam rodam sobre o membership anterior, aplicado como patch só nesses testes.
- Uma seleção com `python3-13` ou `python3-14` sem o `-dev` passa a ser recusada como unidade incompleta.
- A linha deste ADR no índice [`README.md`](README.md) é acrescentada por quem integrar o ADR (regra 2 do índice).

## Alternativas consideradas

| Alternativa | Tratamento |
| --- | --- |
| Manter os dois singletons Python | Não adotada: o owner decidiu o contrário em 2026-11-10 |
| Reescrever o ADR-0001 | Não adotada: as decisões 4 e 5 do ADR-0001 mandam a mudança de membership para um ADR novo, que cita e substitui o requisito |

## Fontes

- OWNER_DECISION `6773150459` no #122 (pontos 3 e 9 do owner) e a mensagem inteira do foco operacional, registrada no #36 (`6773147422`).
- Pedido `6774406621` e adendo 2 (`6777500390`) do #122.
- ADR-0001 em `7a36c2000c279f0cd80f73a38046679f2e6709d4`: o item 1 da Decisão (linhas 35 a 39), as decisões 4 e 5 (linhas 59 a 66) e a tabela "Estado na V2" (linhas 135 e 137).
- V1 em `87e59b4f2b5a5a55fa3d23da1cfcd76ab516ee0f`: o membership de 16 artefatos, pela fixture `tests/fixtures/v1/release-units/` e pelo seu `PROVENANCE.json`.
