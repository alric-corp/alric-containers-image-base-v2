# ADR-0001 — A V2 adota o ADR-0010 e o ADR-0011 da V1 como requisitos

| Informação | Valor |
| --- | --- |
| Estado | **Proposto** — aguarda a revisão independente do Codex e o aceite do owner (roadmap R7) |
| Decisão do owner | DEC-19, opção (a), no [registro do #29](https://github.com/alric-corp/alric-containers-image-base-v2/issues/29#issuecomment-6591821983) |
| Base | `develop` em `573cbfe588f3a16cdc9bbd563435f93f7e711c37` |
| Fonte | V1 em `87e59b4f2b5a5a55fa3d23da1cfcd76ab516ee0f`, lida só pelos objetos Git |
| Origem do gate | [`decisoes-pre-v2-00.md`](../engineering/decisoes-pre-v2-00.md) §2.4 e D7 |
| V1 | **Inalterada.** Este ADR não edita, não aceita e não muda o estado de nenhum documento da V1 |

> **Como ler.** Cada afirmação cai em uma destas classes: **requisito adotado**
> (vem da V1 e vale como requisito da V2), **estado na V2** (com a fonte no objeto
> Git da base e o limite do que prova), **pendência** (falta fazer) ou **decisão
> do owner**. Nada aqui afirma que um requisito foi aceito por revisão independente.

## Estado

Proposto. O owner decidiu escrever este ADR (DEC-19 (a)). O aceite formal é do
owner, depois do PASS do Codex, e muda só a linha de Estado.

## Contexto

O ADR-0010 e o ADR-0011 da V1 definem o membership canônico das release units e o
contrato de lifecycle. Na V1 os dois estão em **Proposto** com
`IMPLEMENTATION_AUTHORIZED: NO` (ADR-0010 linha 5 e ADR-0011 linhas 5 e 16, na
[tabela de fontes](#fontes-citadas-na-v1)). A V2 já tem código que implementa parte
deles (seção "Estado na V2"). Sem uma decisão própria, a V2 implementaria um
contrato que a fonte ainda marca como não autorizado. O gate §2.4 de
`decisoes-pre-v2-00.md` pede esta decisão antes de qualquer outra em `docs/adr/`.

## Decisão

1. A V2 **adota como requisitos** o conteúdo normativo do ADR-0010 e do ADR-0011,
   na versão do SHA acima:
   - **ADR-0010:** a fonte canônica única do membership, de 9 release units (7 pares
     runtime/`-dev`, incluindo `nodejs22` e `nodejs24`, e 2 singletons Python), com
     domínio puro, e as invariantes I1 a I4 (linhas 72 a 103).
   - **ADR-0011:** D-MEMBERSHIP, D-IDENTITY, D-TERMINAL, D-PERSISTENCE e D-LEASE de
     transição (linhas 86 a 137), as invariantes INV1 a INV8 (linhas 141 a 163), o
     limite de atomicidade sobre tags ECR (linhas 169 a 179), a compatibilidade e a
     migração (linhas 183 a 191) e o anexo técnico: estados A.1, matriz de aceite
     A.2, recibos A.3, concorrência A.4 e migração A.5.
2. A **implementação desses requisitos é autorizada no escopo da V2**. Isso levanta
   para a V2 o `IMPLEMENTATION_AUTHORIZED: NO` que o ADR-0011 declara para a V1.
3. A autorização **não** abrange:
   - mudar a V1 ou o estado dos ADRs dela;
   - AWS, apply, dispatch, push, PR ou merge, que seguem o
     [acordo de trabalho](../engineering/acordo-de-trabalho.md) §9 e §11;
   - o que os dois ADRs mantêm `OPEN` ou fora do aceite: `FUTURE_PARALLELISM`,
     `ECR_MUTATION_SAFETY`, o lease por unit (INV8) e o paralelismo DEV. O lock
     global DEV e HOM da transição continua sendo o fallback;
   - Settings, proteção de branch, required checks e fluxo de PR (DEC-31 e DEC-08).
4. **Precedência.** Se a V2 precisar divergir de um requisito adotado, a divergência
   é um ADR novo da V2 que cita o requisito e o substitui expressamente. A V1 não
   é autoridade viva: vale o conteúdo do SHA citado.
5. **Composição das unidades (DEC-09).** Este ADR adota o membership de 9 units
   como está no ADR-0010 e não reabre a decisão. A DEC-09 continua com o owner:
   - se confirmar as 9 units, nada muda aqui;
   - se mudar o membership, este ADR e o código passam por revisão, como o próprio
     ADR-0010 prevê (linhas 216 a 223), e a mudança entra por ADR novo.

## Estado na V2

Fonte de todas as linhas abaixo: o `develop` em `573cbfe`. "Presente" quer dizer
que o código e os testes existem na base, **não** que o requisito passou por
revisão independente nem que o gate de aceite fechou. A tabela não mede
conformidade completa; o limite de cada linha diz o que ela **não** cobre.

| Requisito adotado | Estado na V2 | Fonte na base | Limite |
| --- | --- | --- | --- |
| ADR-0010 D1: 9 units, 16 artifacts, ordem canônica | Presente | [`catalog/units.py`](../../src/distroless_factory/catalog/units.py) linhas 17 a 34; [`test_release_units_contract.py`](../../tests/contracts/test_release_units_contract.py) linhas 60 a 71 | Prova a lista no código, não a confirmação do owner da DEC-09 |
| ADR-0010 I1: cobertura exata e disjunta | Presente | `check_coverage` em `catalog/units.py` linha 37; testes do mesmo arquivo nas linhas 72 a 84 | Cobre o que passa por `check_coverage`; uma receita nova só é pega se o chamador a passar por ele |
| ADR-0010 I2: equivalência com o manifesto v1 | Presente contra uma fixture da V1 | `test_all_511_accepted_selections_match_the_v1_oracle`, linha 86 do mesmo teste: compara membros e ordem das units das 511 seleções | Equivale à fixture `tests/fixtures/v1/release-units/accepted.json`, não ao manifesto vivo da V1 nem aos bytes do manifesto |
| ADR-0010 I3: domínio puro e acíclico | Presente | `PURE_CAPABILITIES` (linha 22) e os testes de fronteira em [`test_boundaries.py`](../../tests/architecture/test_boundaries.py) a partir da linha 149 | Verifica imports; não prova ausência de efeito por outro caminho |
| ADR-0011 D-IDENTITY: `op-<action>-r<run>-a<attempt>` disjunto de `release_id` e de build tag | Presente | [`lifecycle/identity.py`](../../src/distroless_factory/lifecycle/identity.py) linhas 117 a 150; [`test_rules.py`](../../tests/unit/lifecycle/test_rules.py) linha 236 | Cobre a sintaxe e a substituição entre tipos |
| ADR-0011 D-TERMINAL: recibo terminal único e create-once por unit e operação | Presente como porta, modelo e adapters offline | [`lifecycle/ports.py`](../../src/distroless_factory/lifecycle/ports.py) linhas 104 a 130; [`lifecycle/model.py`](../../src/distroless_factory/lifecycle/model.py) linhas 352 e 353; [`aceite-demonstracao-dev.md`](../engineering/aceite-demonstracao-dev.md) linha 11 | Prova o modelo de referência, não S3 real, ECR, IAM nem lock hospedado |
| ADR-0011 INV2: isolamento de falha por unit | Presente offline | [`test_dev_isolation_acceptance.py`](../../tests/contracts/test_dev_isolation_acceptance.py) linhas 1 a 24 | O próprio teste declara que não prova S3, ECR, verificador, IAM, CLI nem lock |
| ADR-0011 D-LEASE de transição: lock global, executor confiável | Presente como premissa documentada | [`lifecycle/usecases.py`](../../src/distroless_factory/lifecycle/usecases.py) linhas 14 a 16 | O código assume o lock e declara que não prova a exclusão de outros escritores |

Recortes que a V2 **ainda não cumpre**, por declaração do código ou pela ausência
do arquivo na base:

- `lifecycle/usecases.py` linhas 18 a 20 declara fora de escopo: execução e cópia
  para HOM, recovery, o agregado v2 persistido e a liberação de holds além dos
  próprios elegíveis. O agregado v2 all-or-nothing de D-TERMINAL, o INV4 e a
  migração A.5 dependem desses recortes.
- Não existe raiz de composição na base (`src/distroless_factory/composition.py`
  está ausente), então nada liga os adapters reais ao CLI.
- Conformidade hospedada (S3, ECR, IAM) não foi demonstrada pela suíte offline.
  Quando for, a evidência é de outro gate.

O ADR-0002 (arquitetura, [CL-18](https://github.com/alric-corp/alric-containers-image-base-v2/issues/62))
é uma decisão de outra linha, **fora do `develop`**, e não é fonte desta tabela.

## Consequências

- A V2 deixa de ter contradição entre o código que implementa recibo por unidade e
  um ADR de origem marcado como não autorizado, só para o escopo da V2.
- Todo requisito dos dois ADRs passa a ter uma classe explícita na V2: cumprido
  com a fonte, pendente ou `OPEN`. O gate de aceite de cada capacidade continua
  sendo o do acordo §1.
- Um requisito adotado que depende de decisão do owner (DEC-09) fica dependente
  dela; este ADR não presume o resultado.
- Se o owner aceitar um ADR da V1 de forma diferente, a V2 continua presa ao SHA
  citado até um ADR novo da V2 mudar isso.
- Não muda o estado de nenhum ADR da V1, nenhuma política, infraestrutura ou gate.

## Alternativas

| Alternativa | Por que não |
| --- | --- |
| Esperar o aceite formal dos dois ADRs na V1 | A V1 está suspensa; o aceite lá não é pré-requisito, e a V2 não pode depender de uma ação na V1 |
| Copiar os dois ADRs para a V2 | Duplica a fonte e cria duas versões que divergem; adotar por SHA mantém uma só |
| Implementar sem ADR | Deixa a contradição do `IMPLEMENTATION_AUTHORIZED: NO` que o gate §2.4 quis evitar |
| Adotar só o ADR-0011 | O ADR-0011 depende do membership do ADR-0010 (linha 8 do ADR-0011) |

## Pendências e decisões do owner

- **DEC-09:** composição das unidades; fora deste ADR.
- **Aceite formal** dos ADRs da V1: fora; segue na V1.
- **Aceite deste ADR:** do owner, depois do PASS do Codex.
- **DEC-31 e DEC-08:** Settings, proteção de branch e fluxo de PR; fora.

## Fontes citadas na V1

Lidas por `git show <SHA>:<caminho>` no repositório da V1, SHA
`87e59b4f2b5a5a55fa3d23da1cfcd76ab516ee0f`:

| Documento | Caminho | Blob |
| --- | --- | --- |
| ADR-0010 | `docs/adr/0010-release-unit-membership-canonica.md` | `9523b42b72573343e2fbe211a6fe694ffcfe1277` |
| ADR-0011 | `docs/adr/0011-release-unit-lifecycle-contract.md` | `840f600d1e020337e65a3d41722511fc417bbc0b` |
| Anexo do ADR-0011 | `docs/adr/annexes/0011-release-unit-lifecycle-annex.md` | `7aa47a000c5759306434522eb82db9ce0b2a63fc` |

As linhas citadas se referem a esses blobs. O anexo é adotado por inteiro; as
seções A.1 a A.5 começam nas linhas 26, 58, 93, 154 e 194.
