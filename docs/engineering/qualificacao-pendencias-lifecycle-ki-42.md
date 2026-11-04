# KI-42 — Qualificação das pendências não bloqueantes do lifecycle

| Informação | Valor |
| --- | --- |
| Data | 2026-11-01 |
| Tarefa | KI-42, [Issue #59](https://github.com/alric-corp/alric-containers-image-base-v2/issues/59): dar destino rastreável a B-OPEN-1…6 e B-CL06-1 |
| Autor | Claude Code, implementador desta rodada por instrução direta do owner em 2026-11-01. O Issue não tinha `IMPLEMENTATION_REQUEST`, branch, base nem lista de arquivos; a base e o único arquivo desta entrega foram escolhidos pelo implementador e dependem de confirmação do Conductor |
| Base | `c9111d9c0189676e61e8f89ab1ae8e1b20c12b74` (`develop`). As linhas de código e de teste citadas são desse SHA |
| Fontes só consultadas | linha AWS em `721b8929665ccbe591bfbb03b6893c053cec4636`: roadmap §8, CL-09 (`docs/engineering/contrato-composicao-cli-cl-09.md`) e CL-11 (`docs/engineering/contrato-transporte-s3-cl-11.md`), lidos como objetos Git, sem depender do candidato de integração `8ed37a7`; esses dois arquivos ainda não existem na base. Issues [KI-25 #40](https://github.com/alric-corp/alric-containers-image-base-v2/issues/40) e [KI-08 #19](https://github.com/alric-corp/alric-containers-image-base-v2/issues/19) |
| Método | leitura estática de contratos, código e testes. Nenhum teste foi executado, nenhum código foi alterado e não houve chamada AWS. Onde a afirmação é derivada do código, e não de um teste, o texto diz isso |
| Estado | PROPOSTO para revisão do Codex no SHA exato. Não altera contrato, regra, aceite nem roadmap, e não despacha trabalho |
| Gate | único, como no [roadmap](roadmap-v2.md): lacuna de prova ou melhoria editorial não reabre aceite técnico |
| Correção | 2026-11-02, sobre `4060e7a5d7d689c7c98d848b60801c7f1374d693`: só o F1 do [REVIEW_RESULT do Codex](https://github.com/alric-corp/alric-containers-image-base-v2/issues/59#issuecomment-6564933405). O recorte só de testes da D-KI42-2 passa a valer só para a opção A, e a opção B ganha o recorte R-2B (§6). Mudam só as linhas da D-KI42-2 no §1, no §3.2, no §4, no §5 e no §6, e a lista de recortes do §7. Para isso, a correção usou uma sondagem e um protótipo descartável de B, fora do repositório (§6); o resto do método e do documento não muda. A D-KI42-2 continua aberta, e o runtime não muda |

## 1. Resultado

| Item | Classificação (critério 1) | Comportamento atual | Próxima ação | Quem decide |
| --- | --- | --- | --- | --- |
| B-OPEN-1 | **decisão necessária** | o caminho existe no código como consequência da regra genérica do `resume`; a sondagem não está aprovada | o owner escolhe entre aprovar o caminho (e então um teste normativo) e restringi-lo (e então emenda de contrato) | owner, [D-KI42-1](#5-decisões-do-owner) |
| B-OPEN-2 | **decisão necessária**, só diagnóstica | `INDETERMINATE`, sem escrita, com o veredito mantido e parada dos reparos | confirmar ou inverter a precedência; depois, R-2A, só de testes, com a opção A, ou R-2B, com emenda da G2 §4.4, mudança em `usecases.py` e testes, com a opção B (§6) | owner, D-KI42-2 |
| B-OPEN-3 | **decisão necessária**; o lado da CLI já está na CO-07 (CL-09 §8.5) | o `TypeError` propaga, e o relatório da tentativa se perde; os efeitos duráveis ficam e a reconciliação os encontra | decidir se o caso de uso preserva o relatório parcial diante de um defeito | owner, D-KI42-3 |
| B-OPEN-4 | **decisão necessária** (D5 do G2 §8), sem efeito operacional hoje | `CONFLICT` ou `PROMOTED_UNVERIFIED`, ambos testados, sem escrita e com o mesmo código de saída | manter a D5 pendente, com gatilho explícito | owner, D5 do G2 |
| B-OPEN-5 | **incorporação a entrega identificada**: KI-25 (#40) | `aggregate_ready` só calculado, com os recibos da própria chamada, nunca persistido | pergunta Q-KI42-5 para a tabela G3 da KI-25 | KI-25 e as decisões dela |
| B-OPEN-6 | **evidência já suficiente** para os consumidores do modelo | o modelo não recusa `page_size` ≤ 0, mas a ponte dos adapters recusa, e nenhum teste lista com esse valor | nenhum recorte; ajuste opcional quando o dono do modelo mexer nele | nenhuma |
| B-CL06-1 | **incorporação a entrega identificada**: KI-08 (#19), cenário H-07 e campo `pagination` | enumeração sem teto, com detecção de ciclo, como no contrato | o integrador decide o teto depois do relatório hospedado | integrador (CL-11 §0) |

Recortes realmente faltantes: só os condicionados às decisões D-KI42-1 a D-KI42-3 (§6). Nenhum é pré-requisito de outra entrega em andamento.

## 2. Convenções

- **Classes do critério 1:** evidência já suficiente; teste/prova a planejar; decisão necessária; incorporação a entrega identificada. Cada item recebe uma classe principal. A coluna "comportamento atual" diz o que o código faz hoje.
- **Níveis de evidência:** *teste versionado* (nome e linha no SHA-base); *derivado do código* (leitura estática, não executada nesta entrega); *sondagem* (registrada no [quadro](tarefas-v2-00.md), fora do repositório e não versionada).
- **Numeração do roadmap:** o backlog é o §7 em `c9111d9` e o §8 em `721b892`. O texto das linhas B-OPEN muda pouco entre as duas versões. Este documento cita o §8, como o Issue.
- **Duas "D5" diferentes:** o B-OPEN-4 trata da D5 do [G2](contrato-evidencias-g2.md) §8 (classe da operação legitimamente superada). Não é a D5 da tabela de decisões do roadmap (lista de produtores aceitos, DEC-04 do levantamento).

## 3. Qualificação por observação

### 3.1 B-OPEN-1 — `resume` manual com `op_id` novo sobre os holds de uma operação `PROMOTED` incompleta

**Origem.** [G2](contrato-evidencias-g2.md) §9; [CL-05A](contrato-casos-de-uso-cl-05.md) §9; encerramento do I1 no [quadro](tarefas-v2-00.md).

**Sondagem e contrato aceito (critério 2).**

| | O que diz | Onde |
| --- | --- | --- |
| Contrato aceito, regra genérica | uma unidade em hold só é elegível com `resume` e release explícita (condição necessária) | [CO-02](contrato-lifecycle-co-02.md) §6, critério 3; CL-05A §3 (entrada do `PlanPromotion`, LC-41) |
| Contrato aceito, reconciliação | `INCOMPLETE` (holds sem recibo) só se resolve por operação nova explícita (`resume`) ou por recovery | CL-05A §5.3, tabela de classes |
| Teste versionado da regra genérica | `resume` com release explícita basta para tornar elegível uma unidade em hold de pausa `POST_RECOVERY`; sem release explícita, `ValueError`; com outra release, `NOT_REQUESTED` | `tests/unit/lifecycle/test_rules.py:219`, com o hold definido em `:54` |
| Testes versionados das recusas em volta do caso | plano agendado ou só com `requested` continua bloqueado; o `op_id` original não refaz efeitos; o `resume` ainda exige aprovação; o `resume` não reabre `FAILED` | `test_i1_regression_boundaries.py:202`, `:211`, `:221` e `:153` |
| Sondagem | um disparo manual com `requested` explícito, `resume=True` e `op_id` novo promove a unidade por uma operação nova e libera os holds | quadro, encerramento do I1: "sondagem do autor, fora do repositório e não versionada" |
| Posição explícita dos testes | os testes protegem as recusas "without approving that additional authorization path" | docstring de `test_i1_regression_boundaries.py:1-10` |

**Comportamento observável (derivado do código).**
- `rules.py:117`: com `resume=True`, nenhum hold produz `UNIT_HELD`, qualquer que seja a causa ou a operação. Continuam valendo o pending à frente (`rules.py:123`), o watermark, a aprovação, a política e a quarentena.
- `rules.py:334-340`: `holds_for` troca o hold da operação antiga pelo `WRITE_IN_PROGRESS` da nova, em todos os membros.
- O resultado é um segundo recibo `PROMOTED` para o mesmo (ambiente, unidade, release), com outro `op_id`. Um recovery posterior precisa então do `op_id` explícito, porque a ordem do histórico não é adivinhada (`test_rules.py:1031`).
- O sucesso da operação nova não repara a evidência da anterior (G2 §9; CL-05A §9).

**Contexto que mudou desde a sondagem.** O G2.2B, aceito em `1a78298`, dá ao `repair` um caminho próprio para finalizar os holds de uma operação `PROMOTED` incompleta. Esse caminho vale só em DEV, offline, com evento `CONSISTENT` lido na entrada (G2 §5.2). Em HOM, `PROMOTED` em parte das unidades nunca é resolvido pela reconciliação (CL-05A §5.3). Na linha AWS, a CL-09 §7.5 (`721b892`, L591) diz que a CLI não atesta o tipo de evento. Segundo ela, "B-OPEN-1 e a definição operacional da M4-01 continuam pendentes".

**Lacuna.** O contrato não decide se a regra genérica cobre o caso em que a operação anterior já tem recibo `PROMOTED`. O código não distingue esse caso, e falta teste normativo.

**Classificação: decisão necessária** (D-KI42-1). Não há teste a escrever antes da decisão: um teste do sucesso aprovaria o caminho, e um teste da recusa exigiria mudar o código.

### 3.2 B-OPEN-2 — erro na leitura de `stable` junto com recibo divergente da release fica `INDETERMINATE`

**Origem.** Precedência do G2.1 (G2 §4.4, decisão do owner de 2026-10-20).

**Contrato aplicável.** G2 §4.4:
- a comparação recibo × release vem antes da classe dada por holds próprios;
- só conta como incompatibilidade um recibo e uma release lidos e confirmados;
- erro de leitura "segue a própria linha" e nunca é presumido incompatibilidade;
- "as linhas de `CONFLICT` e `INDETERMINATE` prevalecem sobre as demais".

O contrato não ordena `CONFLICT` por divergência e `INDETERMINATE` por erro numa leitura que não entra na comparação. Na G2.2A, a parada da invocação (G2 §5.1, item B) vale para erro de porta numa leitura necessária ao reparo, e o stable é uma delas. Digest incompatível lido validamente não para (item A).

**Comportamento observável (derivado do código).**
- `usecases.py:982-984`: o stable é lido em `_Reconciliation.unit` antes de `promoted` comparar o recibo com a release (`usecases.py:1042`).
- Um `Indeterminate` ou `AccessDenied` no stable dá `INDETERMINATE`, com o veredito de evidência mantido.
- Um `RecordIntegrityError` no stable dá `CONFLICT`, pela linha da integridade.
- Como o recibo é `PROMOTED`, o método `unreadable` interrompe os reparos seguintes da invocação (`usecases.py:929-934`).
- Nada é escrito.
- Na CLI da linha AWS, `INDETERMINATE` e `CONFLICT` dão o mesmo código 3 (CL-09 §8.4, regra 1).

**Evidência existente.**
- `test_g2_evidence.py:503`: erro no stable com recibo **igual** à release dá `INDETERMINATE` e mantém o veredito.
- `test_g2_evidence.py:561`: recibo divergente com holds próprios e **sem** erro dá `CONFLICT`.
- Nenhum teste combina as duas condições.

**Lacuna.** Só diagnóstica: rótulo e parada. Com a ordem atual, a invocação para os reparos das unidades seguintes. Se a comparação viesse antes, a unidade terminaria em `CONFLICT` sem chegar à leitura do stable, e a invocação não pararia por ela. A invocação seguinte, com o stable legível, já mostra `CONFLICT`.

**Classificação: decisão necessária** (D-KI42-2). Depois dela, o recorte depende da opção (§6): com A, só um teste de caracterização (R-2A); com B, a emenda da G2 §4.4, a mudança em `usecases.py` e os testes (R-2B).

### 3.3 B-OPEN-3 — perda do relatório depois de uma porta que viola o tipo

**Origem.** I1 da CL-05B.

**Contrato aplicável.**
- A matriz de execução da CL-05A §5.2 trata erros de porta e falhas confirmadas. Não tem linha para uma porta que responde com outro tipo.
- Uma porta que devolve outro tipo é defeito. Os contratos dos adapters mandam o defeito propagar sem tradução: G2 §8.1, item 6 (D), e [CL-07](contrato-adapters-s3-cl-07.md) §A.4 e §A.6.
- Na [CO-02](contrato-lifecycle-co-02.md) §9, item 5, tipo errado levanta `TypeError` e nunca há resultado parcial.
- Na linha AWS, a CL-09 §8.5 dá a saída 70 (`DEFECT`), com "os blocos já calculados", `error` e traceback. A §16 da mesma CL devolve "perda do relatório depois de uma porta que viola o tipo" ao B-OPEN-3.

**Comportamento observável (derivado do código).**
- `_typed` levanta `TypeError` (`usecases.py:59-61`), e as respostas das portas passam por ele, por exemplo `_stable`, em `usecases.py:109-110`.
- `execute_promotion` só captura `PortError` e `ValueError` (`usecases.py:461-464`), e `promote`, só `ValueError` (`usecases.py:567-573`). Um `TypeError` em qualquer ponto da execução sai de `execute_promotion` sem `ExecutionReport`, e o relato das unidades já concluídas se perde junto.
- O que já foi gravado fica: holds `WRITE_IN_PROGRESS`, talvez stable, talvez recibo. A reconciliação depois encontra esses fatos duráveis, por exemplo `INCOMPLETE` ou `PROMOTED_INCOMPLETE`.
- Um registro do tipo certo, mas ligado a outro ambiente ou artefato, levanta `ValueError` e tem relatório (`INVALID_RECORD`).

**Evidência existente.**
- Na reconciliação, a propagação é testada: `test_g2_evidence.py:272-274` (evidência devolvida como `list`).
- Na execução, nenhum teste caracteriza a propagação.

**Lacuna.**
1. Decidir se a perda do relatório num defeito é aceita, como semântica de defeito, ou se o caso de uso deve preservar o relatório parcial.
2. Em qualquer dos dois casos, registrar a linha na matriz da CL-05A §5.2.

**Classificação: decisão necessária** (D-KI42-3). O tratamento na CLI já está incorporado à CO-07 pela CL-09 §8.5 e não é refeito aqui.

### 3.4 B-OPEN-4 — D5, classe da operação legitimamente superada

**Origem.** G2 §8, D5 pendente.

**Comportamento observável.**
- `usecases.py:1067-1072`: sem holds próprios, e com estados ou stable que não batem mais com o recibo, a classe é `CONFLICT`. O detalhe diz que a classe da operação superada está pendente.
- `usecases.py:1073-1077`: estados finais com watermark além da release dão `PROMOTED_UNVERIFIED`, nunca `COMPLETE`.
- Teste versionado: `test_g2_evidence.py:321`. Release mais nova como `current` dá `CONFLICT`; watermark mais novo ou de outro produtor dá `PROMOTED_UNVERIFIED`. O veredito `CONSISTENT` é mantido nos dois casos.
- Nenhuma escrita. Pela G2 §5.1, item A, "estado posterior" não para a invocação.
- Na linha AWS, as duas classes dão o código 3 (CL-09 §8.4, regra 1). A O-4 da CL-09 §15 mantém "3 para tudo" até a M4-01.

**Lacuna.** Só a decisão D5. O comportamento interino é conservador e já testado.

**Classificação: decisão necessária** (a D5 existente; nenhuma decisão nova). Hoje a D5 não muda escrita nem código de saída. Passa a importar quando:
- a O-4 adotar um código próprio para `CONFLICT` (M4-01); ou
- HOM e recovery (KI-25, KI-29) precisarem distinguir uma operação superada de uma corrompida.

### 3.5 B-OPEN-5 — `aggregate_ready` confia na procedência dos recibos

**Origem.** Integração da CO-02 (correção B, quadro: operação `PROMOTE` sobre parte da release).

**Comportamento observável.**
- `rules.py:490-518`. Por unidade, a regra confere:
  - recibo `PROMOTED`, com os digests da release;
  - ação `PROMOTE`;
  - nenhum hold;
  - evidência concordante;
  - estados `current` com o digest da release;
  - stable igual ao esperado.
- `TerminalReceipt` não carrega as unidades da operação (`src/distroless_factory/lifecycle/model.py:365-382`). A regra não consegue provar, só pelo recibo, que ele veio de uma operação sobre a release inteira.
- O teste versionado `test_rules.py:1020` aceita recibos de `op_id` diferentes como prova completa e corrente.
- A correção B da CO-02 recusa operação parcial nas sete APIs de operação (quadro, CO-02).
- Na execução, o valor é calculado só com os recibos confirmados na própria chamada (`usecases.py:518-522`) e nunca é persistido (docstring de `ExecutionReport`, `usecases.py:361-362`; CL-05A §6, G3 no I1).
- Testes versionados: `test_rules.py:1005` e `test_usecases.py:565` (A2-17).

**Lacuna.** Não há lacuna no escopo atual, em que o agregado é só calculado. A procedência passa a importar quando um agregado persistido (G3), ou a aprovação HOM, ler recibos duráveis de chamadas anteriores.

**Classificação: incorporação a entrega identificada**, a KI-25 (#40), cujo escopo inclui "agregado". Conforme o §4 do Issue #59, não é duplicada aqui. Pergunta proposta para a tabela G3 da KI-25:

> **Q-KI42-5.** O agregado persistido (G3) pode aceitar recibos de operações distintas, como `test_rules.py:1020`, sem provar o escopo da operação de cada recibo? Se não pode, de onde vem a prova: do recibo com as unidades da operação, o que muda o modelo; de um registro da operação; ou de um agregado gravado só na mesma chamada que confirmou todos os recibos?

### 3.6 B-OPEN-6 — KI-04: `page_size` inválido com `max_keys=None` deixou de recusar

**Origem.** `dc822ff`, integrado em `d88d390`.

**Comportamento observável.**
- Antes de `dc822ff`, `limit = page_size` com `max_keys=None` e `limit < 1` levantava `S3Error(400, "InvalidArgument")`.
- Depois, `tests/reference_s3/model.py:516-520` usa `min(page_size, 1000)` sem limite inferior. Com `page_size` ≤ 0 e prefixo não vazio, a derivação do código dá:
  - `page_size = 0`: `IndexError` em `window[-1]` já na primeira chamada, porque a janela vem vazia e marcada como truncada; nenhuma página é devolvida;
  - `page_size` negativo: páginas incoerentes, a primeira podendo passar de 1.000 entradas, e um `IndexError` mais adiante na continuação.
- Isso contraria a invariante declarada do modelo, "uma página nunca retorna mais de 1.000 entradas" ([premissas](modelo-referencia-s3-premissas.md), KI-04, faixa de `max_keys`). A falha só acontece com uma configuração inválida do dublê, e não com um parâmetro de requisição S3.

**Evidência existente: os consumidores já estão protegidos.**
- A ponte dos adapters recusa `page_size` fora de 1 a 1.000, ou que não seja `int` (`tests/unit/adapters/model_transport.py:14-15`). O teste versionado `test_receipts_port_contract.py:176` cobre `0`, `-1`, `1001`, `False`, `True`, `1.0` e `None`.
- Só esse teste da guarda constrói `FakeBucket` com `page_size` ≤ 0, e apenas para provar que a ponte recusa; nenhuma listagem é feita com ele. Os demais testes usam 1, 2, 3, 1.000 e 1.500, este último no teste do teto.
- Observação adjacente, preexistente desde o KI-04 inicial e não regressão de `d88d390`: `list_objects_v2` (`tests/reference_s3/model.py:380-413`) também não valida `page_size`. Com `0` e chaves presentes, devolve sempre o mesmo token. A ponte não usa `list_objects_v2` (G2 §8.1, item 8).

**Classificação: evidência já suficiente.** Não há consumidor exposto, e nenhum recorte próprio se justifica. Se o dono do modelo (Kiro) mexer em `tests/reference_s3` noutra entrega, ele pode validar `page_size` no construtor do `FakeBucket`, o que cobre as duas listagens, e registrar a pré-condição nas premissas. É melhoria não bloqueante e não reabre o aceite do KI-04.

### 3.7 B-CL06-1 — enumeração de versões sem teto de páginas além da detecção de ciclo

**Origem.** Revisão da CL-06 (KE-01).

**Contrato aplicável.**
- G2 §8.1, item 4: enumeração completa antes de julgar.
- Na linha AWS, a CL-11 §0 diz que o teto é "decidido pelo integrador depois do relatório do KI-08 (§9.9)". O cenário H-07 da CL-11 §9.6 exercita a paginação com `max_keys=1` e cita o B-CL06-1. O relatório da §9.9 tem o campo `pagination`, com páginas e duração de cada enumeração, "insumo do B-CL06-1".

**Comportamento observável.**
- `src/distroless_factory/adapters/s3_receipts.py:158-197`: a enumeração segue páginas truncadas enquanto os marcadores forem novos.
- Um marcador repetido, ou que não avança, dá `Indeterminate`.
- Não há teto de páginas.
- `UnitStates` não enumera versões e não é afetado.

**Classificação: incorporação a entrega identificada**, a KI-08 (#19), critério 2 (H-01 a H-16). A decisão do teto vem depois do relatório hospedado, e não há recorte offline adicional. O Issue #59 (§3) já prevê que o B-CL06-1 "só vira proposta de teto após a conclusão hospedada do KI-08".

## 4. Tabela observação → contrato → evidência → lacuna → próxima ação

| Observação | Contrato | Evidência existente | Lacuna | Próxima ação |
| --- | --- | --- | --- | --- |
| B-OPEN-1 | CO-02 crit. 3; CL-05A §3, §5.3 e §9; G2 §9 | teste da regra genérica (`test_rules.py:219`); testes das recusas (`test_i1_regression_boundaries.py:153`, `:202`, `:211`, `:221`); sondagem não versionada | o contrato não decide o caso com recibo `PROMOTED` anterior | D-KI42-1; depois R-1 ou emenda |
| B-OPEN-2 | G2 §4.4 (precedência) e §5.1 (parada) | `test_g2_evidence.py:503` e `:561`, separados | ordem entre `CONFLICT` por divergência e `INDETERMINATE` por erro no stable | D-KI42-2; depois R-2A ou R-2B |
| B-OPEN-3 | CL-05A §5.2 (só erros de porta); G2 §8.1 item 6; CO-02 §9, item 5 (`TypeError`); CL-09 §8.5 e §16 | propagação testada na reconciliação (`test_g2_evidence.py:272`); na execução, só derivada do código | relatório parcial diante de defeito; linha na matriz §5.2 | D-KI42-3; depois R-3 |
| B-OPEN-4 | G2 §8, D5 pendente; G2 §5.1, item A | `test_g2_evidence.py:321` | a própria D5 | D5 com gatilho (O-4 na M4-01; KI-25, KI-29) |
| B-OPEN-5 | CL-05A §6 (G3); CO-02, correção B | `test_rules.py:1005`, `:1020`; `test_usecases.py:565` | procedência no agregado persistido | Q-KI42-5 na KI-25 (#40) |
| B-OPEN-6 | premissas do KI-04 (página ≤ 1.000; recusa fora da faixa) | guarda da ponte e `test_receipts_port_contract.py:176` | só a validação interna do modelo, sem consumidor | nenhuma; melhoria opcional do dono do modelo |
| B-CL06-1 | G2 §8.1, item 4; CL-11 §0, §9.6 (H-07) e §9.9 | enumeração com detecção de ciclo (`s3_receipts.py:158-197`) e testes da CL-06 | teto, só com dados hospedados | KI-08 (#19); decisão do integrador |

## 5. Decisões do owner

Cada decisão tem opções e uma recomendação do analista. A escolha é do owner, e nenhuma opção é adotada por este documento.

**D-KI42-1 (B-OPEN-1). O `resume` manual com `op_id` novo pode superar os holds de uma operação que já tem recibo `PROMOTED`?**
- **A. Sim, como consequência da regra genérica.** Exige o teste normativo R-1 e conferência independente. Consequências aceitas:
  - segundo recibo `PROMOTED` para a mesma release;
  - recovery posterior com `op_id` explícito;
  - evidência da operação antiga não reparada por essa via.
- **B. Não.** Exige emenda da CL-05A (§3 e §9) que encaminhe o caso ao `repair` do G2.2B em DEV, também da CO-02 se a recusa ficar nas regras, e mudança de código pelo implementador da C1.
- **C. Adiar até a M4-01**, que define a atestação do `resume`. O caminho continua no código, sem aprovação.
- **Recomendação: A.** O teste aceito da LC-41 já torna elegível, com `resume`, uma unidade em hold de pausa `POST_RECOVERY` (`test_rules.py:219`), e o código não distingue causas nem operações (`rules.py:117`). B criaria uma distinção que a regra genérica não faz hoje. O caminho do G2.2B só existe em DEV.

**D-KI42-2 (B-OPEN-2). Com recibo divergente da release e erro na leitura do stable, qual classe prevalece?**
- **A. Confirmar a ordem atual:** `INDETERMINATE`, com parada dos reparos.
- **B. Comparação primeiro:** `CONFLICT`, sem ler o stable e sem parada. Exige mudança em `usecases.py` e uma frase na G2 §4.4. O recorte desta opção é o R-2B (§6), não um teste só.
- **Recomendação: A.** É a ordem mais conservadora para as outras unidades da invocação. O erro de leitura nunca vira conclusão, e a invocação seguinte com o stable legível já mostra `CONFLICT`.

**D-KI42-3 (B-OPEN-3). Diante de um defeito (porta que viola o tipo), o caso de uso preserva o relatório parcial?**
- **A. Não.** O defeito propaga, a CLI dá 70 (CL-09 §8.5), e a reconciliação encontra os efeitos duráveis. A linha entra na matriz da CL-05A §5.2 na próxima sincronização documental.
- **B. Sim.** Mudança no caso de uso, com emenda da CL-05A §5.2 e da CL-09 §8.5, antes da CO-07.
- **Recomendação: A**, até a CO-07 mostrar necessidade concreta. Os adapters são contratados para responder só nos tipos declarados (CL-07 §A.9, crit. 2; G2 §8.1, critérios de aceite da implementação, crit. 3), e o gatilho é um defeito de programação.

A D5 do G2 §8 (B-OPEN-4) continua pendente e não ganha opção nova aqui. Recomenda-se decidi-la antes de adotar a opção (b) da O-4 ou antes do desenho da reconciliação HOM.

## 6. Recortes propostos

Só o que falta de fato. Cada recorte depende da decisão indicada e não é pré-requisito de outra entrega em andamento.

| Recorte | Condição | Conteúdo | Arquivos prováveis | Responsável pela regra C1 |
| --- | --- | --- | --- | --- |
| R-1 | D-KI42-1 = A | teste normativo do `resume` depois de `PROMOTED` incompleto, com as consequências da opção A e a atualização da docstring, que hoje diz não aprovar esse caminho | `tests/unit/lifecycle/test_i1_regression_boundaries.py`, ou arquivo novo em `tests/unit/lifecycle/` | implementador designado pelo Conductor; revisão do Codex |
| R-2A | D-KI42-2 = A | um teste de caracterização da ordem atual: recibo divergente com erro no stable dá `INDETERMINATE`, em `inspect` e em `repair`, inclusive a parada, sem mudança de runtime | `tests/unit/lifecycle/test_g2_evidence.py` | junto com R-1 ou com a próxima entrega de testes do lifecycle; sem recorte próprio |
| R-2B | D-KI42-2 = B | nesta ordem: (1) a emenda da G2 §4.4, com a comparação recibo × release de um `PROMOTED` antes da leitura do stable; (2) a mudança em `usecases.py`, em `_Reconciliation.unit`, antes da leitura do stable (`usecases.py:982-984`); (3) os testes: `CONFLICT` sem ler o stable e sem parada, com os reparos seguintes da invocação mantidos, em `inspect` e em `repair`. Não é um recorte só de testes | `docs/engineering/contrato-evidencias-g2.md`; `src/distroless_factory/lifecycle/usecases.py`; `tests/unit/lifecycle/test_g2_evidence.py` | autor do contrato G2, depois implementador designado pelo Conductor; revisão do Codex |
| R-3 | D-KI42-3 decidida | A: linha na matriz da CL-05A §5.2 e teste de caracterização da propagação na execução. B: mudança no caso de uso e emendas da CL-05A §5.2 e da CL-09 §8.5 | A: CL-05A e `tests/unit/lifecycle/`. B: também `src/distroless_factory/lifecycle/usecases.py` e a CL-09 | A: sincronização documental e testes. B: autor de contrato, depois implementador |

**Próximo recorte revisável.** Depende das duas decisões. Só a opção A da D-KI42-2 admite um recorte só de testes:

| D-KI42-1 | D-KI42-2 | Próximo recorte |
| --- | --- | --- |
| A | A | R-1 com R-2A, numa só entrega de testes, sem mudança de runtime |
| A | B | R-1 sozinho, só de testes, sem mudança de runtime; o R-2B vem em entrega própria, com a emenda antes do código |
| A | ainda aberta | R-1 sozinho; o R-2 espera a D-KI42-2 |
| B | qualquer | a emenda de contrato da D-KI42-1, antes de qualquer código; depois, o R-2A ou o R-2B, pela D-KI42-2 |
| C ou ainda aberta | A | o R-2A sozinho, na próxima entrega de testes do lifecycle |
| C ou ainda aberta | B | o R-2B |
| C ou ainda aberta | ainda aberta | nenhum |

**Por que a opção B não cabe num recorte só de testes** (sondagem desta correção, fora do repositório, não versionada). O arranjo tem `go1-26` com recibo `PROMOTED` divergente da release e erro na leitura do stable, e `python3-14` com recibo `FAILED` cujos holds sumiram. Ele foi rodado sobre `git archive` de `4060e7a`, no CPython 3.12.13 e no 3.15.0, com resultados iguais:
- no código atual, `go1-26` dá `INDETERMINATE` depois de ler o stable, e o `repair` não refaz o hold de `python3-14`, por causa da parada. Um teste que exija o comportamento B falha nesse código;
- num protótipo descartável de B, `go1-26` dá `CONFLICT` sem ler o stable, e o `repair` grava o hold de `python3-14`;
- a suíte da base passa nos 632 testes com e sem o protótipo. Nenhum teste existente fixa essa ordem: com o protótipo, nenhum precisou mudar, e o R-2B acrescenta os seus testes.

## 7. Impactos e limites

- Nenhum contrato, regra, teste, aceite ou roadmap muda com esta entrega. As linhas do backlog continuam abertas até o owner registrar as decisões. Atualizar o roadmap fica para o integrador, depois da integração da etapa 3, para não conflitar com a reescrita do roadmap na linha AWS.
- Não impõe teto de páginas, não autoriza resume depois de `FAILED` (P1 continua no baseline) e não refaz a revisão aceita dos adapters.
- Gate único: nenhuma classificação reabre aceite técnico (I1, G2.1, G2.2A, G2.2B, CL-06, KI-04). R-1, R-2A, R-2B e R-3 seriam entregas novas, cada uma com revisão própria.
- Não substitui a KI-25 nem a KI-08: entrega a elas uma pergunta (Q-KI42-5) e a confirmação de que o cenário H-07 já é o destino do B-CL06-1.
- A leitura é estática. Os comportamentos marcados como "derivado do código" não foram executados, e os testes citados não foram rodados nesta entrega. Os números de linha valem para `c9111d9` e, nas fontes da linha AWS, para `721b892`.
- A atribuição desta entrega ao Claude Code veio de instrução direta do owner, não de um `IMPLEMENTATION_REQUEST` no Issue. A regra C1 (Kiro implementa, Codex revisa) não foi alterada por esta entrega.
