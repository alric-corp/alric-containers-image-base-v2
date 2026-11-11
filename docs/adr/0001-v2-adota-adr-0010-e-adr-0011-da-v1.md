# ADR-0001 — A V2 adota o ADR-0010 e o ADR-0011 da V1 como requisitos

| Informação | Valor |
| --- | --- |
| Estado | **Aceito** pelo owner em 2026-11-03, sobre `a99e57fd23dc9fe633e0f3bd252ccf6d87e64473`, depois do PASS do Codex ([OWNER_DECISION no Issue #29](https://github.com/alric-corp/alric-containers-image-base-v2/issues/29#issuecomment-6618579047)). O R7 continua pedindo o PR mergeado em `main` com CI verde |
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

Aceito. O owner decidiu escrever este ADR (DEC-19 (a)). O aceite formal foi do
owner, em 2026-11-03, depois do PASS do Codex, e mudou só o Estado deste ADR.

## Contexto

O ADR-0010 e o ADR-0011 da V1 definem o membership canônico das release units e o
contrato de lifecycle. Na V1 os dois estão **Propostos** (ADR-0010 linha 5 e
ADR-0011 linha 5, na [tabela de fontes](#fontes-citadas-na-v1)). O ADR-0011 declara
a implementação não autorizada, com `IMPLEMENTATION_AUTHORIZED: NO` (ADR-0011
linhas 5 e 16; anexo, linha 5). A V2 já tem código que implementa parte
deles (seção "Estado na V2"). Sem uma decisão própria, a V2 implementaria um
contrato que a fonte ainda marca como não autorizado. O gate §2.4 de
`decisoes-pre-v2-00.md` pede esta decisão antes de qualquer outra em `docs/adr/`.

## Decisão

1. A V2 **adota como requisitos** o conteúdo normativo do ADR-0010 e do ADR-0011,
   na versão do SHA acima:
   - **ADR-0010:** a fonte canônica única do membership, de 9 release units (no SHA, 7 pares
     runtime/`-dev`, incluindo `nodejs22` e `nodejs24`, e 2 singletons Python; na V2, 9 pares desde a decisão do owner de 2026-11-10), com
     domínio puro, e as invariantes I1 a I4 (linhas 72 a 103).
   - **ADR-0011:** D-MEMBERSHIP, D-IDENTITY, D-TERMINAL, D-PERSISTENCE e D-LEASE de
     transição (linhas 86 a 137), as invariantes INV1 a INV8 (linhas 141 a 163), o
     limite de atomicidade sobre tags ECR (linhas 169 a 179), a compatibilidade e a
     migração (linhas 183 a 191) e o anexo técnico: estados A.1, matriz de aceite
     A.2, recibos A.3, concorrência A.4 e migração A.5.

   Em D-PERSISTENCE, em INV7 e em A.1, A.3 e A.5, a adoção cobre as **invariantes
   lógicas**. As **chaves físicas** da V1 são substituídas expressamente pelo layout
   da V2, na seção "Substituição do layout físico da V1" (Decisão 4).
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

## Substituição do layout físico da V1

O ADR-0011 mistura, em D-PERSISTENCE, em INV7 e nos anexos A.1, A.3 e A.5, duas
coisas: **invariantes lógicas** (o que deve valer) e **chaves físicas da V1** (onde
a V1 gravava). Este ADR adota as invariantes lógicas. Para as chaves físicas, ele é
o ADR novo da V2 que a Decisão 4 exige: cita cada cláusula e a **substitui
expressamente** pelo layout da V2. A substituição só vale com o aceite do owner.
Nada muda no runtime, no armazenamento, nas permissões nem nos contratos para o
código corresponder ao texto antigo.

Fonte do layout da V2: os contratos e o código do `develop` em `573cbfe`. O texto
cita chaves lógicas, sem nome de bucket nem ID de conta: o transporte resolve
conta, região e bucket (`contrato-evidencias-g2.md` linha 592). A G2 §8.1 está
implementada no escopo offline, e as decisões D8g a D8j seguem pendentes (mesmo
arquivo, linha 433).

### Cláusulas físicas substituídas

| # | Cláusula física da V1 (`87e59b4`) | Substituição na V2 | Fonte na base `573cbfe` |
| --- | --- | --- | --- |
| 1 | ADR-0011 linhas 124 a 126 (D-PERSISTENCE): caminhos novos sob o segmento `/units/<unit_id>/` | `v2/<ENV>/receipts/<unit>/<op_id>.json` e `v2/<ENV>/evidence/<unit>/<op_id>/<KIND>.json`, com `KIND` em `STARTED`, `COMPLETED` e `FAILED` | G2 §8.1 item 3, `contrato-evidencias-g2.md` linhas 577 a 582 e 587; `adapters/s3_receipts.py` linhas 77 a 100; `EvidenceKind` em `lifecycle/model.py` linhas 356 a 361 |
| 2 | ADR-0011 linhas 124 e 185 a 187 e anexo linhas 33 a 36: chaves da V1 preservadas (`releases/<rid>/{manifest,candidate}.json`, `events/r<run>-a<attempt>/...`, `promoted/<rid>.json`) | Não há chave da V1 a preservar: a V1 foi destruída e nenhum dado dela é lido, migrado ou adotado. O adapter não lê nem grava chave da V1. Os registros de release da V2 ainda não têm contrato (pendente) | CL-10 §1.1, `contrato-ambiente-aws-cl-10.md` linhas 24 e 25; CL-07 §A.2, `contrato-adapters-s3-cl-07.md` linha 61; CL-07 §B, linhas 171 a 173 |
| 3 | ADR-0011 linha 126 e anexo linhas 41 a 47: create-once só sob `releases/*`, `promoted/*` e `events/*` | create-once sob `v2/*/receipts/*` e `v2/*/evidence/*`, imposto pela política do bucket de registros DEV; `v2/*/state/*` mutável por desenho | CL-10 §4.3, linhas 303 a 311 e 337; CL-07 §A.2, linha 62; G2 §8.1 item 3, linha 593 |
| 4 | Anexo linhas 33 a 36 e 45 (`state/<framework>.json`) | `v2/<ENV>/state/<artifact>.json`, um por artefato do catálogo (18 desde a decisão do owner de 2026-11-10; 16 na base `573cbfe`) | CL-07 §A.2, linha 53; `adapters/s3_states.py` linha 33 |
| 5 | Anexo linhas 48 e 99 a 101 (A.1 e A.3): `releases/<rid>/units/<unit_id>/ops/<op_id>/receipt.json` | `v2/<ENV>/receipts/<unit>/<op_id>.json`. A release não está na chave: o `op_id` fixa uma, e produtor e release ficam no conteúdo | G2 §8.1 item 3, linhas 586 e 591; `adapters/s3_receipts.py` linhas 89 a 90 |
| 6 | Anexo linha 49: `events/<op_id>/units/<unit_id>/{started,completed,failed}.json` | `v2/<ENV>/evidence/<unit>/<op_id>/<KIND>.json`. A grafia `completed.json` é `RecordIntegrityError` | G2 §8.1 item 3, linha 587; `adapters/s3_receipts.py` linhas 103 a 120 |
| 7 | Anexo linha 47: recibo agregado `promoted/<rid>.json`, all-or-nothing | A V2 não define chave nem adapter para o agregado v2 persistido: está fora de escopo | `lifecycle/usecases.py` linhas 18 a 20 |
| 8 | Anexo linhas 52 a 54 (INV7): não colisão pelo segmento `/units/<unit_id>/` | Não colisão pelo espaço (`receipts`, `evidence`, `state`) sob `v2/<ENV>/`: nenhuma chave de estado contém `/receipts/` nem `/evidence/`, e o adapter recusa grafia fora do layout | CL-10 §4.3, linha 410; `tests/unit/catalog/test_infra_parity.py`, `test_py13` (linha 504); `adapters/s3_receipts.py` linhas 103 a 120 |
| 9 | Anexo linhas 198 a 200 (A.5 F2): evidência aditiva sem tocar chaves da V1, com leitura que degrada para o agregado da V1 | A V2 não lê o agregado da V1: o estado inicial é a ausência. Não há degradação para caminho da V1 | CL-07 §A.2, linha 61; CL-10 §1.1, linha 25 |

### Invariantes lógicas, mecanismo e limite

Para cada invariante lógica de D-PERSISTENCE e de INV7 que este ADR adota, o
mecanismo que a sustenta na V2 e o que ele **não** cobre:

| Invariante lógica | Mecanismo na V2 | O que não cobre |
| --- | --- | --- |
| Create-once por (ambiente, unidade, operação) em recibos e evidências | `PutObject` com `If-None-Match: *` depois de enumerar a chave, e verificação por `versionId` (G2 §8.1 item 5, linhas 631 a 635); Deny de escrita sem condição no bucket de registros DEV (CL-10 §4.3, linhas 303 a 311) | Exclusão e recriação dependem de controles externos ainda não implementados (D8h, G2 linhas 593 e 641); a política é verificada offline como texto, e a avaliação real é do KI-08 (CL-10 §7.4, linha 1111); não há bucket de registros de HOM (CL-10 linhas 27 e 42) |
| O estado por artefato não é create-once e fica sem CAS | Escrita sem condição, com releitura dos bytes (CL-07 §A.5, linhas 119 a 129); o Deny condicional poupa `v2/*/state/*` (`test_py13`) | Não exclui outro escritor: o executor confiável segura o lock global do destino e nada prova a exclusão (`lifecycle/usecases.py` linhas 14 a 16; G1) |
| Retry interno da mesma tentativa (mesmo `op_id`, só conteúdo idêntico) distinto de nova operação (novo `op_id`) | `OperationId` como `op-<action>-r<run>-a<attempt>` (`lifecycle/identity.py` linhas 117 a 150; `tests/unit/lifecycle/test_identity.py` linhas 100 a 104); reescrita idêntica é `ALREADY_PRESENT` e divergente é `RecordConflict` (G2 §8.1 item 5, linha 635; `lifecycle/ports.py` linhas 107 a 109) | Quem atribui run e tentativa no executor real: não há CLI nem composição na base |
| Reconciliação de registro existente por igualdade de conteúdo; `Store.put(immutable=True)` da V1 não existe na V2 e nenhum documento divergente é aceito (F5) | A comparação de bytes por `versionId` depois do `If-None-Match` recusado com 412 (G2 §8.1 item 5, linha 635) | A comparação é de bytes serializados pelo adapter da V2, não de documentos da V1; um 412 sozinho nunca vale como presença (G2 linha 640) |
| Persistência determinística das evidências | Documento JSON fechado, determinístico e versionado (G2 §8.1 item 2, linha 519) | Prova a forma, não o armazenamento hospedado |
| Falha parcial entre o recibo terminal e as evidências derivadas | Recibo e evidências são chamadas separadas, sem transação; a reconciliação classifica e, em DEV, repara o evento ausente (G2 §8.1, linha 439; `lifecycle/usecases.py` linhas 7 e 8) | Só DEV; HOM e recovery estão fora (`lifecycle/usecases.py` linhas 18 a 20) |
| Vínculo de ambiente de cada leitura e escrita (ligado à chave, não ao segmento `/units/`) | `<ENV>` na chave, conferido contra o ambiente do documento (CL-07 §A.2, linha 59; G2 §8.1 item 3, linha 590); no ECR, a verificação de destino da composição (CL-13 §4.2) | O adapter não sabe a que conta ou bucket o transporte o liga (G2 linha 592): esse vínculo é do transporte e da composição, ainda não integrados; nenhum destino de HOM existe |
| INV7: nenhuma chave nova colide com outra chave da V2 nem com chave da V1 | Espaços disjuntos sob `v2/<ENV>/`, adapter que recusa grafia fora do layout e prefixo `v2/` que não entra nas listagens da V1 (G2 linha 687; `adapters/s3_receipts.py` linhas 103 a 120) | Não impede outro escritor de gravar sob `v2/`: a permissão do operator cobre só os espaços DEV (CL-10 linha 541), e isso é verificado offline (`test_py16`) |

### Alcance de A.1, A.3, A.5 e da compatibilidade e migração

| Parte do ADR-0011 | Vale na V2? | O que a substitui | S3 | ECR (CL-13) | DEV, HOM e recovery | Ainda não implementado |
| --- | --- | --- | --- | --- | --- | --- |
| A.1: estados e matriz de autoridade (recibo é a autoridade, evidência é derivada, estado é mutável) | Sim, na parte lógica: `TerminalStatus` é `PROMOTED` ou `FAILED`, e a evidência nunca decide o resultado (`lifecycle/model.py` linhas 349 a 361) | Chaves: linhas 1 a 6 da tabela de cláusulas | Recibos, evidências e estados em `v2/<ENV>/...` | A matriz não tem linha para tags. A CL-13 lê e move `stable` em DEV, com releitura, sem create-once (`contrato-registry-ecr-cl-13.md` linhas 15 a 31) | DEV: sim, offline. HOM: sem bucket e sem ECR (CL-10 linhas 27 e 42; CL-13 linhas 47 e 63). Recovery: `OperationAction.RECOVER` existe na identidade (`lifecycle/identity.py` linhas 117 a 121), mas nenhum caso de uso o executa | Recibo agregado v2 persistido e visão corrente derivada por unit: sem chave nem adapter na base |
| A.3: recibo terminal canônico por unit e operação | Sim, na parte lógica e na granularidade por unit | `v2/<ENV>/receipts/<unit>/<op_id>.json` (linha 5 da tabela de cláusulas) | Adapter e testes offline sobre um modelo de transporte | Não grava recibo | DEV: sim, offline. HOM e recovery: não | Conformidade hospedada (S3, IAM) e as decisões D8g a D8j |
| A.5 F1: membership como adapter com equivalência com a V1 | Sim | `catalog/units.py` e a fixture da V1 (ver "Estado na V2") | n/a | n/a | n/a | Confirmação do owner na DEC-09 |
| A.5 F2: evidência por unit aditiva sobre as chaves da V1 | Não: não há dado da V1 sobre o qual somar | Espaço novo `v2/<ENV>/evidence/...` sobre ambiente limpo (linhas 2, 6 e 9 da tabela de cláusulas) | Espaço novo | n/a | DEV: sim, offline | O bloqueio de INV4 para operações novas depende dos casos de uso e não é medido aqui |
| A.5 F3: barreira lógica por unit sob o lock global DEV | Sim, como premissa | O executor confiável segura o lock (`lifecycle/usecases.py` linhas 14 a 16) | Estado sem CAS (CL-07 §A.5) | Escrita de tag sem CAS no ECR; `ECR_MUTATION_SAFETY` segue `OPEN` (Decisão 3) | DEV: lock global como premissa. HOM: lock global de HOM não implementado | Mecanismo de serialização ECR e proteção S3 efetiva para remover o lock global |
| §5, linhas 185 a 191: chaves da V1 preservadas e releases históricas não reescritas | Não se aplica como preservação: a V1 foi destruída | Ambiente limpo da V2 (linha 2 da tabela de cláusulas) | n/a | n/a | n/a | Nenhuma fase autoriza dispatch, build nem AWS (Decisão 3) |
| Adoção de `stable` existente sem estado | Operação explícita do cutover (D-BOOT) | CL-07 §A.2, linha 61 | Estado inicial é a ausência | `stable` existente | DEV | Fora de escopo do caso de uso (`lifecycle/usecases.py` linha 20) |

## Estado na V2

Fonte de todas as linhas abaixo: o `develop` em `573cbfe`. "Presente" quer dizer
que o código e os testes existem na base, **não** que o requisito passou por
revisão independente nem que o gate de aceite fechou. A tabela não mede
conformidade completa; o limite de cada linha diz o que ela **não** cobre.

| Requisito adotado | Estado na V2 | Fonte na base | Limite |
| --- | --- | --- | --- |
| ADR-0010 D1: 9 units, 16 artifacts (18 desde a decisão do owner de 2026-11-10), ordem canônica | Presente | [`catalog/units.py`](../../src/distroless_factory/catalog/units.py) linhas 17 a 34; [`test_release_units_contract.py`](../../tests/contracts/test_release_units_contract.py) linhas 60 a 71 | Prova a lista no código, não a confirmação do owner da DEC-09 |
| ADR-0010 I1: cobertura exata e disjunta | Presente | `check_coverage` em `catalog/units.py` linhas 37 a 50, que reporta faltantes, desconhecidos e repetidos; no contrato, [`test_release_units_contract.py`](../../tests/contracts/test_release_units_contract.py) linhas 72 a 80 (aceita o catálogo exato; recusa um artefato a menos e um desconhecido a mais); a repetição é coberta por [`test_units.py`](../../tests/unit/catalog/test_units.py) linhas 89 a 94 | Cobre o que passa por `check_coverage`; uma receita nova só é pega se o chamador a passar por ela. Os testes do arquivo de contrato não cobrem repetição |
| ADR-0010 I2: equivalência com o manifesto v1 | Presente contra uma fixture da V1 | `test_all_511_accepted_selections_match_the_v1_oracle`, linha 86 do mesmo teste: compara membros e ordem das units das 511 seleções | Equivale à fixture `tests/fixtures/v1/release-units/accepted.json`, não ao manifesto vivo da V1 nem aos bytes do manifesto |
| ADR-0010 I3: domínio puro e acíclico | Presente | `PURE_CAPABILITIES` (linha 22) e os testes de fronteira em [`test_boundaries.py`](../../tests/architecture/test_boundaries.py) a partir da linha 149 | Verifica imports; não prova ausência de efeito por outro caminho |
| ADR-0011 D-IDENTITY: `op-<action>-r<run>-a<attempt>` disjunto de `release_id` e de build tag | Presente | [`lifecycle/identity.py`](../../src/distroless_factory/lifecycle/identity.py): `ReleaseId` (linhas 76 a 93), `BuildTag` (linhas 95 a 115), `OperationId` (linhas 124 a 150) e os padrões das linhas 30 a 34; sintaxe e disjunção em [`test_identity.py`](../../tests/unit/lifecycle/test_identity.py) (`DisjointnessTests`, linhas 107 a 125); substituição entre tipos em [`test_rules.py`](../../tests/unit/lifecycle/test_rules.py) linha 236 | Cobre a sintaxe, a disjunção entre os três textos e a recusa de trocar um tipo por outro; não cobre quem atribui run e tentativa no executor real |
| ADR-0011 D-TERMINAL: recibo terminal único e create-once por unit e operação | Presente como porta, modelo e adapters offline | [`lifecycle/ports.py`](../../src/distroless_factory/lifecycle/ports.py) linhas 104 a 130; [`lifecycle/model.py`](../../src/distroless_factory/lifecycle/model.py): o enum `TerminalStatus` (linhas 349 a 353) e `TerminalReceipt` (a partir da linha 364); [`aceite-demonstracao-dev.md`](../engineering/aceite-demonstracao-dev.md) linha 11 | Prova o modelo de referência, não S3 real, ECR, IAM nem lock hospedado |
| ADR-0011 INV2: isolamento de falha por unit | Presente offline | [`test_dev_isolation_acceptance.py`](../../tests/contracts/test_dev_isolation_acceptance.py) linhas 1 a 24 | O próprio teste declara que não prova S3, ECR, verificador, IAM, CLI nem lock |
| ADR-0011 D-LEASE de transição: lock global, executor confiável | Presente como premissa documentada | [`lifecycle/usecases.py`](../../src/distroless_factory/lifecycle/usecases.py) linhas 14 a 16 | O código assume o lock e declara que não prova a exclusão de outros escritores |
| ADR-0011 D-PERSISTENCE, parte lógica (create-once, retry interno distinto de nova operação, reconciliação por igualdade, falha parcial) | Presente offline, com o layout da V2 | G2 §8.1 itens 2, 3 e 5, `contrato-evidencias-g2.md` linhas 519, 577 a 604 e 631 a 641; [`adapters/s3_receipts.py`](../../src/distroless_factory/adapters/s3_receipts.py); [`adapters/s3_states.py`](../../src/distroless_factory/adapters/s3_states.py); [`test_s3_receipts.py`](../../tests/unit/adapters/test_s3_receipts.py) e [`test_s3_states.py`](../../tests/unit/adapters/test_s3_states.py) | Prova o adapter sobre um modelo de transporte, não a conformidade hospedada. Exclusão e recriação dependem da D8h, ainda pendente (G2 linha 641). As chaves físicas da V1 estão substituídas na seção "Substituição do layout físico da V1" |
| ADR-0011 INV7 (anexo A.1), parte lógica: não colisão de chaves | Presente offline, por espaços sob `v2/<ENV>/` | CL-10 §4.3, `contrato-ambiente-aws-cl-10.md` linha 410; [`test_infra_parity.py`](../../tests/unit/catalog/test_infra_parity.py) `test_py13` e `test_py16`; `adapters/s3_receipts.py` linhas 103 a 120 | Verifica o texto das políticas e o layout offline; a avaliação real das políticas é do KI-08 (CL-10 linha 1111). Não impede outro escritor de gravar sob `v2/` |

Recortes que a V2 **ainda não cumpre**, por declaração do código ou pela ausência
do arquivo na base:

- `lifecycle/usecases.py` linhas 18 a 20 declara fora de escopo:
  - execução e cópia para HOM;
  - recovery;
  - o agregado v2 persistido;
  - a liberação de holds além dos próprios elegíveis da G2.2B;
  - uma nova tentativa depois de `FAILED` (P1);
  - `FAILED(HOLDS)` (P2);
  - `FAILED(GATES)` e `FAILED(COPY)` (P3);
  - a adoção de conteúdo `stable` que não tem estado.

  O agregado v2 all-or-nothing de D-TERMINAL, o INV4 e a migração A.5 dependem
  desses recortes.
- Não existe raiz de composição na base (`src/distroless_factory/composition.py`
  está ausente), então nada liga os adapters reais ao CLI.
- Conformidade hospedada (S3, ECR, IAM) não foi demonstrada pela suíte offline.
  Quando for, a evidência é de outro gate.

O ADR-0002 (arquitetura, [CL-18](https://github.com/alric-corp/alric-containers-image-base-v2/issues/62))
é uma decisão de outra linha, que entrou no `develop` depois da base `573cbfe`, e não é fonte desta tabela.

## Consequências

- A V2 deixa de ter contradição entre o código que implementa recibo por unidade e
  um ADR de origem marcado como não autorizado, só para o escopo da V2.
- Os requisitos dos dois ADRs são adotados na íntegra. A seção "Estado na V2"
  apresenta um recorte: cada linha tem uma classe explícita (presente com fonte e
  limite, ou recorte pendente), e o que não aparece nela não está declarado
  cumprido nem dispensado. "Presente" mantém o sentido definido acima. O gate de
  aceite de cada capacidade continua sendo o do acordo §1.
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
- **Aceite deste ADR:** do owner, depois do PASS do Codex. Ele cobre também a
  substituição do layout físico da V1 pelo da V2 (seção "Substituição do layout
  físico da V1").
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
