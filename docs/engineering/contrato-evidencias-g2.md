# Contrato mínimo de leitura de evidências derivadas (G2)

| Informação | Valor |
| --- | --- |
| Data | 2026-10-19; decisões do owner registradas em 2026-10-20 (§8) |
| Tarefa | G2: contrato. Em 2026-10-20 o owner autorizou o G2.1 (§6) e depois o G2.2A (§5.1), ambos só offline |
| Base | proposta sobre `23bd308`, com o I1 encerrado no escopo local simulado; G2.1 sobre `1039d7b`, com as nove regressões do I1 (`6a735ce`) integradas; portas da CL-04 em `src/distroless_factory/lifecycle/ports.py`; [CL-05A](contrato-casos-de-uso-cl-05.md) §4, §5.3, §6 (G2) e §8 |
| Fontes | ADR-0011 A.3 e D-TERMINAL; `A2-20` do [catálogo](catalogo-cenarios-falha.md), variante `completed.json` × `failed.json`; [KI-03](modelo-referencia-s3-premissas.md), premissas 1, 2, 3, 5 e 7 |
| Estado | **G2.1 ACEITO** tecnicamente no escopo local simulado em `97dacdb`, sobre portas em memória e sem adapter real; o registro do aceite e da base de verificação está no [quadro](tarefas-v2-00.md). **G2.2A ACEITO** tecnicamente no mesmo escopo em `099a858`, só offline: o `repair` grava o evento terminal ausente (§5.1), com a correção do F1 (pré-condição 5) e a parada explícita da invocação (§5.1), autorizadas pelo owner depois da revisão dirigida de `5128a48`; o registro do aceite também está no quadro. **G2.2B ACEITO** tecnicamente no mesmo escopo em `1a78298`, só em DEV e offline: o `repair` finaliza os estados pendentes e remove só holds próprios elegíveis (§5.2); o registro do aceite também está no quadro. O resto do G2 continua não autorizado |

Marcas: **[E]** estabelecido, com a fonte; **[C]** esclarecimento compatível; **[D]** decisão do owner de 2026-10-20 (§8); **[P]** proposta que exige decisão; **[A]** adiado.

## 1. O que G2 não muda [E]

- O recibo terminal é o único árbitro do resultado de (ambiente, unidade, operação). A evidência derivada nunca decide (D-TERMINAL; `model.py`).
- Ler evidências não autoriza, sozinho, liberar hold nem gravar nada (CL-05A §5.3, restrição do I1).
- Nenhum `TerminalStatus` novo, nenhuma regra da CO-02 alterada, e `record` continua como está.
- Uma chamada de porta continua terminando de quatro formas: resultado confirmado, `AccessDenied`, `RecordConflict` ou `RecordIntegrityError`, e `Indeterminate`.

## 2. Extensão de interface

### 2.1 Porta e assinatura [D1]

A extensão autorizada é exatamente um método de leitura na porta que já grava a evidência (CL-05A §6, G2), com as anotações dos tipos existentes:

```python
class TerminalReceipts(Protocol):
    def evidence(self, environment: Environment, unit: UnitId,
                 op_id: OperationId) -> tuple[DerivedEvidence, ...]:
        """Every derived event stored for (environment, unit, op_id), of every kind (G2).

        Complete or ``Indeterminate``: at most one event per kind, in ``EvidenceKind``
        order, and an empty tuple is confirmed absence. Producer, release and kind never
        filter the read. A record that cannot be read or represented, one that does not
        bind the key it is stored under, or a second record for one key raises
        ``RecordIntegrityError``. Events never decide an outcome.
        """
```

`create`, `read`, `history` e `record` não mudam. Nenhuma outra porta é criada, nenhuma entidade da CL-04 é duplicada, e nenhum modelo ou regra muda. A alteração é da CL-04 (integrador).

### 2.2 Chave e escopo da consulta [C]

Uma evidência é create-once por (ambiente, unidade, `op_id`, tipo). Isso explicita as "mesmas chaves do recibo" do §4 da CL-05A, acrescidas do tipo, como já mostram a variante do `A2-20` (`completed.json` e `failed.json` são chaves distintas) e os fakes do I1.

| Dimensão | Na consulta | Como entra |
| --- | --- | --- |
| ambiente | parâmetro | cada ambiente é um espaço de chaves próprio |
| unidade | parâmetro | — |
| operação | parâmetro `op_id` | ação, run e attempt compõem o `op_id` |
| produtor e release | não | campo de cada registro, comparado ao recibo. Uma release diferente sob a mesma chave é contradição, nunca filtro |
| tipo | não | todos os tipos são devolvidos |

O `op_id` fixa uma única release (identidade congelada). Filtrar por produtor, release ou tipo antes de validar é proibido (D3): esconderia justamente o registro contraditório. O G2.1 lê só DEV.

### 2.3 Resultado completo [C]

Uma chamada que retorna é completa:
- devolve todo registro guardado sob (ambiente, unidade, `op_id`), de cada tipo de `EvidenceKind`, e nenhum outro;
- traz no máximo um registro por tipo, na ordem de `EvidenceKind`;
- a ausência de um tipo na tupla é ausência confirmada desse tipo.

Cada fato tem uma única representação:
- **enumeração ou leitura que não conclui** (paginação interrompida, timeout, throttling ou 5xx depois das tentativas, listagem cuja completude não se prova): `Indeterminate`. Nunca ausência e nunca duplicata;
- **registro lido e inválido** (ilegível, que `DerivedEvidence` não representa, ligado a outra chave, ou segundo registro para a mesma chave): `RecordIntegrityError` (§2.4).

Duplicata é conteúdo guardado, não falha de leitura: duas versões ou dois objetos para a mesma chave, encontrados numa enumeração que concluiu. É `RecordIntegrityError` mesmo com conteúdo igual, porque o create-once foi violado. A mesma entrada repetida pela enumeração continua sendo um só registro.

A completude vale para o fim daquela enumeração. Não forma snapshot com outras chamadas (recibo, histórico, estados e stable), e o fato de a resposta ser uma tupla não promete atomicidade entre registros (§3).

### 2.4 Representações [C]

| Situação | Representação |
| --- | --- |
| ausência confirmada | `()` |
| enumeração ou leitura que não conclui | `Indeterminate`, nunca ausência nem resultado |
| registro ilegível, ou que `DerivedEvidence` não representa (por exemplo, um tipo fora de `EvidenceKind`) | `RecordIntegrityError` |
| registro cuja identidade (ambiente, unidade, `op_id`, tipo) não é a da chave em que está guardado | `RecordIntegrityError` |
| dois registros para a mesma chave | `RecordIntegrityError` |
| registro válido sob a chave, com outro produtor, outra release ou que contradiz o recibo | devolvido; a reconciliação o classifica (§4) |
| acesso negado | `AccessDenied`, nunca ausência |

Nenhum registro encontrado sob a chave é descartado em silêncio: ou é inválido e levanta `RecordIntegrityError`, ou é válido e é devolvido. Nenhum objeto é fabricado para representar um registro que o tipo não comporta (D3).

## 3. Garantias, executor e adapters

- **Sem snapshot transacional.** Recibo, histórico, evidência, estados e stable são lidos em chamadas separadas. A classificação vale para aquele momento:
  - dentro da trava do destino (G1), nenhum outro escritor deveria agir;
  - uma inspeção fora da trava é um relatório pontual;
  - qualquer escrita futura relê tudo sob a trava, imediatamente antes de escrever.
- **Ordem na reconciliação [C]:** estados (varredura), recibo, histórico, evidência e stable. A evidência só é validada contra um recibo já lido.
- **Executor (G1):** o executor confiável roda o reparo dentro da trava, com a identidade de execução da V2 e com permissão de listar e ler o escopo de evidências. Sem permissão de listagem, o S3 responde 403 para uma chave inexistente; isso é `AccessDenied`, nunca ausência (KI-03 §3).
- **Requisitos do adapter real, ainda não demonstrados [A, D8].** O fake não prova nenhum deles. A conformidade é da V2-02 e do KI-04, não deste contrato:
  - um objeto por chave, gravado create-once com `If-None-Match` (KI-03 §1);
  - paginação completa, sem resposta parcial silenciosa (KI-03 §7);
  - 403 nunca é ausência (KI-03 §3);
  - evidência nunca apagada nem sobrescrita. O versionamento `Enabled`, sozinho, não comprova isso nem a completude do histórico: quem tem permissão pode apagar uma versão, e um delete marker esconde a corrente (a premissa sobre o delete marker continua não verificada; KI-03 §2 e §5). Sem essa garantia, um registro apagado é indistinguível de ausência, e "ausência confirmada" significa só "nenhum registro visível naquela enumeração";
  - conteúdo lido, validado e ligado à própria chave;
  - timeout, throttling ou 5xx depois das tentativas viram `Indeterminate`.

## 4. Reconciliação com G2

### 4.1 Vínculo de cada evidência com o recibo [D3]

Para o recibo `R` de (ambiente, unidade, `op_id`) e a tupla `E` de uma leitura que concluiu:
- **[E]** todo registro concorda com `R` (`DerivedEvidence.agrees_with`): mesma unidade, `op_id`, ambiente e release, e tipo `STARTED` ou `R.evidence`. Um registro discordante, de qualquer tipo, é contradição;
- **[D3]** o evento do tipo `R.evidence` é o determinístico do §4 da CL-05A, ou seja, `DerivedEvidence(R.evidence, R.unit, R.op_id, R.environment, R.release, R.completed_at)`. Um evento desse tipo com `recorded_at` diferente de `completed_at` é contradição;
- **[D3]** sem recibo, um evento `COMPLETED` ou `FAILED` viola a ordem do A.3, que grava a evidência depois do recibo. Não comprova conclusão: é contradição, e a classe é `CONFLICT`;
- **[D3]** `STARTED` fica fora do G2.1, e a V2 não o emite (§4 da CL-05A). Com recibo, só precisa concordar, como qualquer registro; concordante, não completa nada. Sem recibo, não é presumido corrupção: não muda a classe dada pelos fatos autoritativos, e o relatório o cita. Nunca autoriza `COMPLETE` nem escrita. Nenhum suporte a `STARTED` (emissão, ordem, carimbo) é criado.

O veredito é um tipo do caso de uso (D4), `EvidenceVerdict` em `usecases.py`, e não uma regra da CO-02:

| Veredito | Quando |
| --- | --- |
| `CONSISTENT` | há recibo; todo registro concorda com ele; o evento do tipo de `R` existe e é o determinístico |
| `ABSENT` | nada contradiz o recibo e não há evento do tipo de `R`; sem recibo, não há evento `COMPLETED` nem `FAILED`. Um `STARTED` não muda isso |
| `CONTRADICTORY` | algum registro discorda do recibo; o evento do tipo de `R` não é o determinístico; ou há evento `COMPLETED` ou `FAILED` sem recibo |
| não estabelecido (`None`) | a leitura não concluiu (`AccessDenied`, `Indeterminate`), levantou `RecordIntegrityError` ou violou o contrato da porta (§4.2); ou a classe já estava decidida por `CONFLICT` ou `INDETERMINATE` antes da leitura |

Só uma leitura que concluiu tem veredito. Sem ele, a classe de erro ou de indeterminação é preservada, e nada é inferido sobre o conteúdo.

No I1, o `ExecutePromotion` não grava evento para um recibo `FAILED`, nem para um `PROMOTED` confirmado depois de um erro de porta (`usecases.py`, `_promote`). Esses recibos terão veredito `ABSENT`, e isso não é anomalia.

### 4.2 Outras operações, unidades e ambientes [C]

- Eventos de outra operação da mesma unidade, ou de outro ambiente, estão sob outras chaves e não entram na consulta.
- Um registro sob a chave que nomeia outra operação, unidade ou ambiente é `RecordIntegrityError` no adapter (§2.4). A reconciliação confere de novo: se uma porta defeituosa o devolver, ou devolver dois registros do mesmo tipo, ele não é julgado como conteúdo, e a classe é `CONFLICT`, sem veredito.
- G2 não detecta o mesmo `op_id` usado em outro ambiente: isso é da admissão do `ExecutePromotion` (C2).

### 4.3 O que a reconciliação confere além da evidência [E, já no I1]

- **Recibo:** confirmado, coerente com o histórico (nunca dois recibos diferentes na mesma chave) e ligado à release e ao ambiente.
- **Stable:** o `read_stable` atual é igual aos digests do recibo em todos os membros.
- **Holds:** só da própria operação (mesmos `operation` e `pending`). Um hold de outra operação, da V1 ou de pausa impede concluir.
- **Estado posterior:** `current` ou watermark numa release posterior, ou de outro produtor, impede concluir e nunca recebe estado antigo.
- **Watermark:** sem regressão (`states_after_success`).
- **Escopo:** ação `promote` e ambiente DEV; no reparo, também o contexto do executor.

### 4.4 Classes no G2.1 [D2]

| Fatos | Classe | Veredito |
| --- | --- | --- |
| `PROMOTED`; estados finais (sem hold, `current` e digest da release); stable igual aos digests; nenhum watermark além da release; veredito `CONSISTENT` | `COMPLETE` (nova) | `CONSISTENT` |
| os mesmos fatos com veredito `ABSENT` | `PROMOTED_UNVERIFIED`, a classe do I1, agora com a evidência lida e ausente | `ABSENT` |
| estados finais e stable iguais, mas watermark numa release posterior ou de outro produtor | `PROMOTED_UNVERIFIED`, como no I1; nunca `COMPLETE` (D5) | o lido |
| `PROMOTED` com holds da operação, e digests do recibo iguais aos da release em cada membro | `PROMOTED_INCOMPLETE`, holds mantidos | o lido |
| `PROMOTED` cujos digests diferem dos da própria release em algum membro, com ou sem holds da operação | `CONFLICT`, holds mantidos; nunca `PROMOTED_INCOMPLETE` nem `COMPLETE` | o lido |
| `FAILED` confirmado | `FAILED` | o lido |
| holds da operação, sem recibo | `INCOMPLETE` | `ABSENT` |
| nenhum hold e nenhum recibo | `NOT_STARTED` | `ABSENT` |
| `PROMOTED` sem holds da operação, com `current` noutra release ou stable diferente do recibo | `CONFLICT`, como no I1 (D5 pendente); nunca `COMPLETE` | o lido |
| veredito `CONTRADICTORY` | `CONFLICT` | `CONTRADICTORY` |
| `RecordIntegrityError` na leitura, ou porta que viola o contrato (§4.2) | `CONFLICT` | não estabelecido |
| `AccessDenied` ou `Indeterminate` na leitura | `INDETERMINATE` | não estabelecido |

**Precedência entre recibo e release [D, 2026-10-20].** A comparação dos digests do recibo `PROMOTED` com os da própria release, membro a membro e como pares (artefato, digest), vem antes da classe dada por holds próprios:
- `PROMOTED_INCOMPLETE` por holds próprios pressupõe que essa comparação não mostrou incompatibilidade;
- uma incompatibilidade confirmada nessa comparação é `CONFLICT`, mesmo com holds próprios, e os holds ficam;
- só conta como incompatibilidade a comparação entre um recibo e uma release lidos e confirmados. Erro de leitura e informação ausente seguem a própria linha (`INDETERMINATE`, ou `CONFLICT` por integridade) e nunca são presumidos incompatibilidade;
- a decisão é só diagnóstica. Não altera o conteúdo nem a autoridade do recibo, não grava nada, não libera hold, não decide D5 e não autoriza reparo. O veredito continua sendo o da evidência contra o recibo, e pode ser `CONSISTENT` ou `ABSENT` numa classe `CONFLICT`.

É uma extensão explícita da precedência diagnóstica, decidida pelo owner depois da revisão dirigida, e não a correção de uma regra que antes estivesse definida.

As linhas de `CONFLICT` e `INDETERMINATE` prevalecem sobre as demais. As classes do I1 são preservadas, e só `COMPLETE` é nova; a alternativa de uma classe nova para a ausência não foi adotada (D2). `COMPLETE` é a classificação daquela observação, sob as premissas do executor (§3). Não é um recibo terminal novo, não cria autoridade, não altera o recibo, não autoriza escrita e não promete que o estado não mudará. O veredito vai no relatório de cada unidade, no campo novo `UnitReconciliation.evidence` (`EvidenceVerdict | None`).

## 5. Reparo [A, D6]

No G2.1, o `repair` continua o do I1: só o re-hold conservador de um `FAILED`. Ele passa a rodar só quando a leitura de evidência daquela unidade concluiu com veredito `CONSISTENT` ou `ABSENT`. Informação contraditória ou ilegível, ou uma leitura que não concluiu, nunca é ignorada para reparar: a classe `CONFLICT` ou `INDETERMINATE` prevalece, e nada é escrito. Isso restringe o reparo; não o amplia. Ficam fora do G2.1:
- gravar o evento determinístico ausente, autorizado depois como G2.2A (§5.1);
- liberar holds, mesmo com veredito `CONSISTENT` (§5.2);
- criar ou alterar recibo pela reconciliação;
- emitir `STARTED`;
- mudar a admissão do `ExecutePromotion` (D7);
- layout de chaves na AWS, IAM, retenção, versionamento ou qualquer infraestrutura (D8);
- execução HOM, recovery operacional, agregado persistido (G3), nova política depois de `FAILED` (P1), bootstrap e qualquer decisão sobre `resume`.

### 5.1 G2.2A: evento terminal ausente [D6a, 2026-10-20]

**Escrita autorizada, só offline:** no `repair` da reconciliação DEV, uma chamada a `TerminalReceipts.record` com o evento terminal de um recibo `PROMOTED` já existente. Nenhuma porta nova e nenhuma assinatura mudam. O evento é o determinístico do §4.1, `DerivedEvidence(COMPLETED, unidade, op_id, ambiente, R.release, R.completed_at)`, com a unidade, o `op_id` e o ambiente da chave consultada, que o recibo precisa vincular. Nunca o instante atual nem o `op_id` do executor do reparo. O evento deriva do recibo existente e não prova que gates, cópia, trust ou scan rodaram de novo.

**Pré-condições, lidas na mesma invocação, antes da escrita:**
1. recibo canônico `PROMOTED`, coerente com o histórico e ligado à chave consultada e à release da operação;
2. digests do recibo iguais aos da release, por par (artefato, digest) (§4.4);
3. stable lido e igual aos digests do recibo em todos os membros;
4. cada membro com hold da própria operação para essa release, ou em estado final dessa release. Um membro sob hold próprio segue o contrato da operação incompleta: os campos que ele guarda da situação anterior não são tomados como estado final;
5. nenhum hold de outra operação, da V1 ou de pausa, e nenhum `current` ou watermark numa release posterior ou de outro produtor. A causa do hold é conferida em todos os membros antes do `record`: um hold `POST_RECOVERY` é pausa mesmo quando nomeia a própria operação e a sua release. A unidade fica sem o evento; hold, causa, recibo, estados, stable e evidências não mudam, e nada autoriza recovery nem `resume` [C, correção do F1 da revisão dirigida de `5128a48`];
6. leitura de evidência concluída com veredito `ABSENT`: nenhum registro contraditório ou inválido, e o evento esperado ausente;
7. contexto do executor válido, o mesmo do `repair` do I1. Ele não prova a exclusão de outros escritores (G1);
8. nenhuma parada antes, na mesma invocação (abaixo).

**Sequência:**
1. os fatos acima;
2. uma chamada create-once a `record`, nunca repetida;
3. uma releitura completa por `evidence`;
4. o julgamento do conjunto relido (§4.1). `CREATED` ou `ALREADY_PRESENT` nunca dispensam a releitura, porque não excluem contradição em outra chave;
5. a classe da §4.4 com o veredito novo: com holds próprios, `PROMOTED_INCOMPLETE`, holds mantidos; com estados finais, `COMPLETE`.

Um evento já presente e idêntico nunca recebe nova escrita: o veredito é `CONSISTENT`, e o reparo não roda.

**Resultados:**

| `record` | Releitura | Relatório | Classe | Reparos seguintes |
| --- | --- | --- | --- | --- |
| `CREATED` | `CONSISTENT` | `event` em `repaired` | a da §4.4 com `CONSISTENT` | continuam |
| `ALREADY_PRESENT` | `CONSISTENT` | nada em `repaired`: a porta reconhece um evento idêntico, e esta chamada não afirma tê-lo criado | a da §4.4 com `CONSISTENT` | continuam |
| `Indeterminate` ou `AccessDenied` | `CONSISTENT` | `event` em `repaired`, confirmado pela releitura; a causa no detalhe | a da §4.4 com `CONSISTENT` | param |
| `Indeterminate` ou `AccessDenied` | `ABSENT` | `event` em `unconfirmed`: o efeito pode ainda ocorrer | a da §4.4 com `ABSENT` | param |
| `CREATED` ou `ALREADY_PRESENT` | `ABSENT`: o evento que a porta confirmou não aparece | `event` em `repaired` se `CREATED` | `CONFLICT` | param |
| qualquer | `CONTRADICTORY`, ou registro fora da chave | como acima | `CONFLICT` | param |
| `RecordConflict` ou `RecordIntegrityError` | qualquer | `event` em `unconfirmed`, salvo se a releitura o mostrar | `CONFLICT` | param |
| qualquer | não conclui | `event` em `repaired` se `CREATED`, em `unconfirmed` se a escrita falhou; a escrita confirmada pela porta não verifica o conjunto | `INDETERMINATE` sem veredito, ou `CONFLICT` se a releitura der `RecordIntegrityError` | param |

**Parada da invocação [D, 2026-10-20, depois da revisão dirigida de `5128a48`].** A matriz abaixo substitui a frase anterior, "qualquer outro resultado interrompe os reparos da invocação". Uma parada impede novas escritas de reparo nas unidades seguintes, de qualquer operação, inclusive o re-hold conservador de `FAILED`. As leituras e as classificações continuam. A matriz foi revisada sobre `099a858` e aceita em 2026-10-21, com as três leituras que o autor submeteu nos itens Alcance de B e Limite de A, só no escopo verificado: o G2.2A em DEV, sobre portas em memória, nos casos exercitados. O aceite não se estende a capacidades futuras, a outros ambientes nem a casos não exercitados ([quadro](tarefas-v2-00.md)).

| Situação da unidade | Escrita | Parada |
| --- | --- | --- |
| **A.** Sem tentativa de escrita e sem erro de porta: evento já consistente; impedimento local confirmado por leitura válida (hold `POST_RECOVERY`, hold de outra operação, da V1 ou de pausa, digest incompatível, evidência contraditória lida validamente, estado posterior, produtor sem ordem estabelecida para aquela unidade); ou unidade fora do reparo de evento (recibo `FAILED`, sem recibo, operação de recovery) | nenhuma | não; cada unidade seguinte só escreve se cumprir as próprias pré-condições |
| **B.** Antes de qualquer `record`, erro de porta (`AccessDenied`, `Indeterminate`, `RecordIntegrityError` ou outro `PortError`) numa leitura necessária ao reparo de evento, ou resposta de leitura contra o contrato da própria porta | nenhuma | sim |
| **C1.** `record` responde `CREATED` ou `ALREADY_PRESENT`, sem exceção, e a releitura completa confirma o evento esperado num conjunto `CONSISTENT` | uma | não |
| **C2.** Qualquer outro resultado depois da tentativa de `record` (tabela acima) | uma, nunca repetida | sim |

- **Alcance de B.** Uma unidade está a caminho do reparo de evento quando o recibo ou o histórico lidos mostram um recibo `PROMOTED` da operação, ou quando o recibo não pôde ser lido. São leituras necessárias ao reparo o recibo, o histórico, os estados dos membros, a evidência e o stable dessa unidade, e a release da operação que tem uma unidade assim. Os erros de leitura de uma unidade com recibo `FAILED` ou sem recibo seguem o I1 e o G2.1: essa unidade não é reparada, e nada mais para. A reconciliação nunca julga como conteúdo, e trata como erro de porta, uma resposta contra o contrato da porta: registro de evidência fora da chave ou segundo registro do mesmo tipo (§4.2); histórico que contradiz o recibo lido; recibo de outro ambiente sob a chave; registro de outra release no lugar da release da operação. A unidade corrente mantém a classe e o detalhe do G2.1, e o erro nunca vira ausência.
- **Limite de A.** Uma classe `CONFLICT` derivada de dados lidos validamente não equivale a uma exceção `RecordConflict` ou `RecordIntegrityError`. No nível da operação, isso inclui holds e recibos que nomeiam releases diferentes, registros da operação fora da sua release e uma release nomeada pela operação cuja ausência foi confirmada: a operação fica em `CONFLICT`, sem reparo, e as demais seguem as próprias pré-condições. Falha de leitura nunca vira impedimento local.
- **Autoria em C1.** `CREATED` confirma a criação segundo a porta, e o evento entra em `repaired`. `ALREADY_PRESENT` confirma só o reconhecimento de um evento idêntico, conforme o contrato da porta: nada entra em `repaired`, e o relatório nunca diz que esta chamada criou o evento. A releitura é obrigatória nos dois casos.
- **Erro em `record` (C2).** A escrita não é repetida. A releitura delimitada roda, o efeito que ela confirmar fica em `repaired` e o erro original no detalhe, e as unidades seguintes não são reparadas, mesmo que a releitura confirme o evento. O mesmo vale quando a releitura não conclui, encontra contradição ou registro inválido, ou não mostra o evento que a porta confirmou.
- **Relato (D).** Os efeitos anteriores ficam no relatório de cada unidade. Uma unidade seguinte que seria reparada diz que os reparos pararam e por quê, com a primeira causa da invocação; o re-hold conservador adiado é informado com os membros que ficaram sem ele. Não há rollback, remoção de evento nem liberação de hold. Um contexto do executor inválido continua impedindo a invocação inteira, antes de qualquer leitura, e não é recusa local.

Nenhuma escrita é repetida às cegas, e nenhuma leitura inconclusiva vira ausência.

**Idempotência:** numa nova invocação, o evento consistente não é regravado, e uma ausência confirmada volta a passar pelas pré-condições. Nenhum estado antigo, stable ou promoção é reescrito.

**Continua proibido:**
- liberar holds ou chamar `states_after_success`;
- escrever stable ou estados;
- criar, substituir ou alterar recibo;
- gravar evento para `FAILED` ou sem recibo;
- HOM, recovery, bootstrap e agregado;
- o sucesso do `resume`, que continua em aberto.

O re-hold de `FAILED` do I1 não ganha permissão nova, e a sua lógica, inclusive a das próprias falhas, continua a do I1: ele só deixa de rodar depois de uma parada da invocação (B ou C2), e o relatório o informa como proteção adiada.

**`inspect`:** continua só leitura, com as classes e os vereditos do G2.1, mesmo diante de um evento ausente reparável.

### 5.2 G2.2B: finalização dos estados [D6b, D, 2026-10-21]

**Decisão do owner (2026-10-21), depois dos pareceres do Codex e do Kiro sobre a proposta de `eb5d9cd`:** implementação autorizada só em DEV, offline e sobre portas simuladas. O `repair` finaliza os estados ainda pendentes de uma promoção já comprovada e remove somente holds próprios explicitamente elegíveis. A D6b fica ampliada só nesse escopo. O G2.2A (§5.1) continua aceito no seu escopo e não muda, e nada aqui decorre do seu aceite.

**Aceite técnico local (2026-10-22):** sobre `1a78298`, com o código e os testes de `a65024c`, depois das revisões do Codex e do Kiro, só no escopo DEV simulado. O aceite não se estende a outros ambientes, a adapters reais nem a casos não exercitados, e não encerra as demais pendências do G2 ([quadro](tarefas-v2-00.md)).

**Responsabilidade.** `states_after_success` só calcula os estados propostos e não muda; as demais regras da CO-02, os modelos e as assinaturas também não. A autorização para gravar é do caso de uso: um helper privado e puro da reconciliação concentra as condições abaixo, conferidas antes de qualquer `UnitStates.write`. Um estado proposto com `hold=None` nunca basta, sozinho, para gravar.

**Admissão.** Tudo é lido na mesma invocação e conferido para a unidade inteira antes da primeira escrita:
1. operação `promote` em DEV, modo `repair`, contexto do executor válido como no I1 e no G2.2A, e nenhuma parada antes na invocação;
2. `Operation(op_id, DEV, release.ref, release.units)`, com o escopo completo da release que a CO-02 exige, mesmo quando só uma unidade é finalizada; o registro da release lido, com a mesma referência de produtor e release;
3. recibo canônico `PROMOTED`, coerente com o histórico e ligado a (DEV, unidade, `op_id`, release);
4. um só digest por membro em release, recibo e stable lido nesta invocação; um estado que já nomeia a release como `current`, com ou sem hold, tem esse mesmo digest;
5. leitura de evidência concluída na entrada, com veredito `CONSISTENT`: o evento determinístico presente, nenhum registro contraditório e nenhum fora da chave. A regra recebe a tupla lida, nunca um evento reconstruído;
6. cada membro em hold tem causa da lista abaixo, `operation` igual ao `op_id` e `pending` igual à release. Os seus outros campos podem ser os da situação anterior e não são tomados como estado final;
7. nenhum `current` ou watermark numa release posterior ou de outro produtor, sem ordem estabelecida;
8. cada membro sem hold já é exatamente o estado final que `states_after_success` propõe para ele, com `current`, digest e watermark. A comparação usa o resultado da regra, calculado antes de qualquer escrita.

Uma condição que falha por fato lido validamente recusa só a unidade, sem escrita e sem compensação: a classe é `PROMOTED_INCOMPLETE`, os holds ficam, e o relatório diz o motivo. Um membro sem hold divergente nunca é corrigido, e o relatório não diz quem o gravou: depois que o hold sai, `ArtifactState` não guarda essa procedência. As outras unidades seguem as próprias condições.

**Causas.** Lista fechada desta entrega, só para operações `promote`:
- `WRITE_IN_PROGRESS`, gravada por `holds_for` na fase 2 da execução;
- `INCOMPLETE_OPERATION`, gravada por `states_after_failure`. O LC-34 é o cenário de referência, sem prova de origem, que o modelo não guarda.

Nunca: `POST_RECOVERY`, hold de outra operação, hold sem o vínculo exigido (como o da V1), `pending` divergente, causa desconhecida ou acrescentada depois. Uma causa nova não entra por omissão, e não há finalização de `recover`.

| Membros da unidade | Resultado |
| --- | --- |
| todos em hold elegível | escreve todos |
| um exatamente final, outro em hold elegível | escreve só o segundo; o final é confirmado e nunca regravado |
| todos finais | nada a finalizar: o caminho do G2.1 e do G2.2A, sem escrita de estado |
| algum sem hold e diferente do final esperado | recusa a unidade, e nenhum membro é escrito |
| hold de causa fora da lista, de outra operação ou com `pending` divergente | recusa a unidade |
| estado posterior ou produtor sem ordem | recusa a unidade; nunca recebe estado antigo |

**Observação da revisão (Codex, `1a78298`).** Na linha "todos finais", a classe vem dos caminhos anteriores ao G2.2B, em que o estado final é o da §4.4: sem hold, `current` e digest da release e nenhum watermark além dela. Com evento `CONSISTENT`, um watermark ausente ou anterior à release ainda pode resultar ali em `COMPLETE` sem escrita. Na composição mista, o item 8 exige o estado final exato. A diferença é preexistente e não foi harmonizada pelo G2.2B. Não autoriza corrigir estados, e não é comportamento novo aprovado nesta entrega.

**Relação com o G2.2A, por unidade.** Uma unidade cuja primeira leitura completa de evidência já é `CONSISTENT` pode ser finalizada. Se o evento está ausente e o G2.2A chama `record` para ela, seus estados não são finalizados nessa invocação, mesmo que a releitura confirme o evento ou que o `record` responda `ALREADY_PRESENT`; uma invocação seguinte relê tudo. Unidades diferentes seguem caminhos diferentes na mesma invocação, cada uma com as próprias condições e sujeita à parada. Não há barreira de lote. `PlanPromotion` e `ExecutePromotion` não mudam, e o reparo não é uma promoção nova.

**Sequência:**
1. as condições de admissão, com `states_after_success` chamada uma vez, para a unidade inteira;
2. releitura de todos os estados da unidade por `UnitStates.read`, imediatamente antes da primeira escrita, comparada com a observação usada para admitir e calcular;
3. para cada membro em hold, na ordem dos membros: um `UnitStates.write` com o estado calculado, um `UnitStates.read` de confirmação e a comparação com o estado esperado. Nada é repetido;
4. um `UnitStates.read` de confirmação de cada membro que já estava final;
5. a classe sobre essa observação, com recibo, stable e evidência lidos na entrada.

A resposta positiva do `write`, sozinha, não prova o estado. A unidade só é `COMPLETE` quando as leituras de confirmação mostram o estado final esperado em todos os membros. Enquanto um membro tiver o hold, a unidade continua em hold (`UnitObservation.held`), e o planejamento e a reconciliação a tratam inteira: um membro liberado não autoriza promover metade do par. Não há atomicidade física entre as escritas, e o par pode ficar parcial entre invocações.

**Releitura antes da escrita.** Se a observação mudou, nada é escrito, a classe é `INDETERMINATE` (observação obsoleta: repetir depois), o veredito fica, e as escritas de reparo seguintes param. A mudança não é chamada de corrupção, o plano não é refeito com os valores novos, e a D5 não é decidida por isso. Um erro nessa leitura também impede a escrita e para. A releitura reduz a distância entre decisão e escrita, mas não cria compare-and-swap, transação entre membros nem fencing: a exclusão de escritores continua precondição do executor (G1), e os fakes não a demonstram.

**Falhas parciais.** Nenhuma escrita é repetida na invocação. Depois de um erro, nenhum outro membro é escrito; a leitura de confirmação do membro em curso e a dos membros que já eram finais ainda rodam, só para firmar o que aconteceu.

| Situação | Membro | Classe | Parada |
| --- | --- | --- | --- |
| erro de porta antes da primeira escrita, inclusive na releitura | nenhuma escrita tentada | `INDETERMINATE`, ou `CONFLICT` para `RecordIntegrityError` | sim |
| observação mudou antes da primeira escrita | nenhuma escrita tentada | `INDETERMINATE` | sim |
| `write` com erro antes do efeito | tentado; a leitura mostra o hold anterior | `PROMOTED_INCOMPLETE` | sim |
| `write` persistiu e perdeu a resposta | confirmado pela leitura, com o erro original no relato | `COMPLETE` se era o último pendente e todos os membros confirmam; senão `PROMOTED_INCOMPLETE` | sim |
| primeiro confirmado, segundo com erro | o primeiro confirmado; o segundo conforme a leitura | `PROMOTED_INCOMPLETE`, ou `COMPLETE` se a leitura mostrar o segundo final | sim |
| `write` sem erro, mas a leitura mostra o hold anterior | tentado, não confirmado | `PROMOTED_INCOMPLETE` | sim |
| leitura de confirmação com outro estado, nem o esperado nem o anterior | não confirmado | `INDETERMINATE` | sim |
| leitura de confirmação que não conclui | não confirmado: o desconhecido continua desconhecido, e o estado anterior não prova o atual | `INDETERMINATE` | sim |
| `RecordConflict` ou `RecordIntegrityError` na escrita ou na confirmação | conforme a leitura | `CONFLICT` | sim |
| todas as escritas sem erro e todos os membros confirmados finais | confirmado | `COMPLETE` | não |

Não há compensação automática: nenhum hold volta ao membro já final, e recibo e evidência não mudam para acomodar a falha. O re-hold do par no LC-34 continua só da execução.

**Relato.** Usa os campos atuais de `UnitReconciliation`, com o rótulo `state:<artefato>`:
- em `repaired`, só quando a leitura de confirmação mostrou o estado final esperado; um erro do `write` fica no detalhe;
- em `unconfirmed`, quando o `write` foi tentado e a leitura não mostrou o estado esperado ou não concluiu;
- um membro não tentado não aparece em nenhum dos dois, e o detalhe o nomeia;
- um membro que já era final também não aparece, e o detalhe diz que foi confirmado e não regravado.

Os efeitos anteriores ficam no relatório de cada unidade quando outra falha depois.

**Parada:**
- uma recusa por fato lido validamente não para;
- um erro de porta ou uma confirmação incompatível, na preparação, na escrita ou na confirmação, para com a primeira causa: nenhum membro seguinte, nenhuma unidade seguinte, nenhum evento do G2.2A e nenhum re-hold de `FAILED` depois disso. Leituras e classes continuam;
- a prioridade diagnóstica de uma unidade depois de uma parada continua pendente, e a ordem atual do relato é mantida.

**Idempotência.** Cada invocação relê todos os fatos, e nenhuma confirmação em memória vale entre invocações. Membros já finais são reconhecidos sem reescrita, só o que continua pendente e elegível é escrito, e nenhum snapshot antigo é reaplicado. O estado proposto depende do recibo, da release e do estado lido, nunca do relógio nem do `op_id` do executor, e a identidade da operação original não muda.

**Regras e portas.**

| Argumento de `states_after_success` | Fato confirmado e origem |
| --- | --- |
| `operation` | `Operation(op_id, DEV, release.ref, release.units)`: a operação reconciliada, nunca o executor |
| `release` | o registro de `ReleaseRecords.release(ref)` lido na invocação, com `ref` igual ao da operação |
| `observation` | `UnitObservation(unit, DEV, estados, stable)`, com os estados lidos na invocação, que a releitura precisa repetir, e o stable de `read_stable` |
| `receipt` | o recibo de `TerminalReceipts.read`, coerente com `history` |
| `evidence` | a tupla devolvida por `TerminalReceipts.evidence` na entrada, julgada `CONSISTENT` |

As portas são todas existentes: `UnitStates.read` e `write`; `TerminalReceipts.read`, `history` e `evidence`; `ImageRegistry.read_stable`; `ReleaseRecords.release`. A finalização nunca chama `record`, `create`, `write_stable`, `copy_image` nem `Clock.now`. Não grava registry, recibo, evento, aprovação nem agregado.

**Interfaces.** Nenhuma mudança em portas, modelos, regras, assinaturas, `ReconcileClass` ou nos campos de `UnitReconciliation`; só o vocabulário dos rótulos ganha `state:<artefato>`. A CL-05A muda nas §3, §5.3, §6 e §8, e numa frase do §9. Os testes que fixavam a restrição no `repair` estão no quadro.

**Fora:**
- AWS e adapters reais, HOM, recovery operacional e finalização de `recover`;
- bootstrap, o agregado, nova promoção ou assinatura e alteração de recibos;
- política nova depois de `FAILED`, o sucesso do `resume` pendente, D5 e D8 em geral;
- a reformulação do relatório para violações de tipo de porta.

Os fakes não comprovam S3, ECR, paginação, IAM, retenção, versionamento nem exclusão operacional, e a leitura não é snapshot.

**Critérios de aceite:**
1. Arquivos e testes registrados no quadro antes do código. `rules.py`, `identity.py`, `model.py`, as portas, `PlanPromotion`, `ExecutePromotion`, a §5.1, o catálogo com os 77 IDs e as nove regressões do I1 ficam inalterados.
2. Cada causa, composição e condição de admissão tem teste, com zero escritas nas recusas.
3. Cada linha da matriz de falhas tem teste que registra ordem, argumentos, leituras e efeitos proibidos, sem `states_after_success` como único oráculo.
4. Uma unidade cujo evento o G2.2A grava só é finalizada numa invocação seguinte. Outra unidade já consistente é finalizada na mesma invocação, respeitando a parada.
5. Idempotência e estado parcial: a segunda invocação não escreve, e depois de uma falha só o membro pendente é escrito.
6. Um par parcialmente final continua em hold no planejamento e na reconciliação.
7. O `inspect` não escreve, e o G2.2A e o re-hold de `FAILED` ficam preservados.
8. Suíte completa em 3.12, recorte em 3.15, pacote instalado fora da raiz sem `PYTHONPATH`, CLI e `git diff --check`, com 0 falhas e 0 skips.

## 6. Primeiro incremento (G2.1) [D1]

**Escopo autorizado em 2026-10-20, só offline:**
- o método da §2.1 na porta;
- os fakes;
- a leitura e a classificação na `ReconcileOperation` em DEV.

`PlanPromotion` e `ExecutePromotion` não mudam. O `repair` não ganha escrita; o re-hold de `FAILED` passa a depender do veredito (§5).

**Arquivos, registrados antes do código:**
- `src/distroless_factory/lifecycle/ports.py`: só o método `TerminalReceipts.evidence` e a sua docstring;
- `src/distroless_factory/lifecycle/usecases.py`: o tipo `EvidenceVerdict`, a classe `ReconcileClass.COMPLETE`, o campo `UnitReconciliation.evidence` e a reconciliação. `plan_promotion` e `execute_promotion` não mudam;
- `tests/unit/lifecycle/usecase_fakes.py`: `Receipts.evidence`, sobre o mesmo armazenamento de `record`, e `World.stray_events`, para guardar conteúdo ilegível, de outra chave ou duplicado;
- `tests/unit/lifecycle/test_g2_evidence.py` (novo): os testes abaixo;
- testes existentes, só onde a expectativa supunha a evidência não lida:
  - `tests/unit/lifecycle/test_ports.py`: a superfície congelada de `TerminalReceipts` ganha `evidence`;
  - `tests/unit/lifecycle/test_usecases.py`, três testes da reconciliação. `test_promoted_unverified_never_claims_complete_without_g2` passa a remover o evento antes de reconciliar e é renomeado para `test_promoted_unverified_never_claims_complete_without_the_event`. Em `test_promoted_receipt_that_no_longer_matches_is_never_concluded`, a unidade intacta passa a `COMPLETE`. `test_contradictory_event_under_another_key_is_neither_excluded_nor_used_to_release` passa a esperar `CONFLICT`;
- este contrato, as referências da CL-05A (§3, §5.3, §6, §8 e §9), o quadro e, depois da validação, o README.

Ficam intocados: `rules.py`, `identity.py`, `model.py`, o catálogo e os 77 IDs, a CLI, o `pyproject.toml`, os workflows, a infraestrutura, as fixtures e `tests/unit/lifecycle/test_i1_regression_boundaries.py`.

**Testes de `test_g2_evidence.py`.** Os de 1 a 4 tratam o fake como implementação da porta: retorno válido e falha do adapter. Os de 5 a 18 tratam a classificação da aplicação. Nos de 5 a 16, a reconciliação roda em `inspect` e em `repair`, com o mesmo resultado nos dois modos, nenhuma chamada de escrita e recibos, eventos, estados e stable inalterados. O oráculo de cada teste é o arranjo, nunca o próprio classificador.

| # | Teste | Esperado |
| --- | --- | --- |
| 1 | `test_read_returns_every_kind_under_the_key_in_kind_order_without_filtering` | todos os tipos guardados sob a chave, na ordem de `EvidenceKind`, inclusive com outra release; nada de outra chave |
| 2 | `test_empty_tuple_is_the_confirmed_absence_of_every_kind` | `()` só quando nada está guardado sob a chave |
| 3 | `test_unreadable_unrepresentable_misbound_or_duplicated_records_raise_integrity_errors` | `RecordIntegrityError` para conteúdo ilegível, tipo fora de `EvidenceKind`, identidade de outra unidade, operação ou ambiente, e segundo registro, igual ou diferente |
| 4 | `test_denied_or_interrupted_reads_raise_per_call` | `AccessDenied` e `Indeterminate` injetados por chamada, com a chamada registrada |
| 5 | `test_consistent_event_with_final_states_and_stable_is_complete` | `COMPLETE` e `CONSISTENT` |
| 6 | `test_absent_event_after_a_complete_read_is_promoted_unverified` | `PROMOTED_UNVERIFIED` e `ABSENT`; nunca `COMPLETE` |
| 7 | `test_terminal_event_of_the_other_kind_contradicts_the_receipt` | `FAILED` com recibo `PROMOTED`, e `COMPLETED` com recibo `FAILED`: `CONFLICT` e `CONTRADICTORY`; um `FAILED` nunca aparece como `PROMOTED` ou `COMPLETE` |
| 8 | `test_event_content_producer_or_release_that_differs_from_the_receipt_contradicts_it` | `recorded_at` diferente, outra release do mesmo produtor e outro produtor: `CONFLICT` e `CONTRADICTORY` |
| 9 | `test_records_under_other_operations_units_or_environments_never_enter_the_verdict` | eventos sob outro `op_id`, outra unidade ou HOM não são lidos e não mudam a classe; as chamadas mostram só as chaves consultadas |
| 10 | `test_unreadable_misbound_or_duplicated_record_is_a_conflict_without_verdict` | a porta levanta `RecordIntegrityError`; a classe é `CONFLICT`, sem veredito |
| 11 | `test_port_that_breaks_the_read_contract_is_never_trusted` | uma porta defeituosa que devolve registro de outra chave ou dois do mesmo tipo dá `CONFLICT`, sem veredito |
| 12 | `test_denied_or_interrupted_evidence_read_is_indeterminate_without_verdict` | `AccessDenied` e `Indeterminate`: `INDETERMINATE`, sem veredito, nunca `ABSENT` |
| 13 | `test_terminal_event_without_a_receipt_breaks_the_order_and_is_a_conflict` | com holds da operação ou sem nada vinculado: `CONFLICT` e `CONTRADICTORY`; nenhum recibo criado |
| 14 | `test_started_without_a_receipt_is_neither_corruption_nor_completion` | sem recibo: `INCOMPLETE` ou `NOT_STARTED`, `ABSENT` e o `STARTED` citado. Com recibo: concordante, nunca completa; de outra release, `CONFLICT` |
| 15 | `test_consistent_evidence_never_completes_a_state_that_moved_past_the_release` | `current` noutra release: `CONFLICT`; watermark posterior ou de outro produtor: `PROMOTED_UNVERIFIED`. Nunca `COMPLETE`, nenhum replay |
| 16 | `test_consistent_evidence_never_releases_the_holds_of_promoted_incomplete` | `PROMOTED_INCOMPLETE` e `CONSISTENT`, holds mantidos |
| 17 | `test_failed_repair_runs_only_on_consistent_or_absent_evidence` | `FAILED` com evento determinístico: `FAILED` e `CONSISTENT`. O re-hold de um membro sem hold acontece com `CONSISTENT` ou `ABSENT` e nunca com `CONTRADICTORY`, `RecordIntegrityError`, `AccessDenied` ou `Indeterminate` |
| 18 | `test_plan_and_execute_never_read_evidence` | nenhuma chamada a `evidence` no plano nem na execução, com sucesso ou com falha |

Esses testes não comprovam S3, ECR, paginação real nem exclusão operacional, e o KI-04 não é iniciado.

**Critérios de aceite:**
1. D1 autorizada antes de tocar `ports.py` (2026-10-20).
2. Exatamente um método novo em `TerminalReceipts`, com a assinatura da §2.1. Nenhuma outra mudança em portas, modelos ou regras; a CO-02 continua intacta, e `tests/architecture` segue verde.
3. Os fakes implementam o `Protocol` (verificado com `isinstance`).
4. A reconciliação lê a evidência só pela porta, para cada (operação, unidade) cuja classe ainda não foi decidida por `CONFLICT` ou `INDETERMINATE`, e classifica exatamente pela §4.4.
5. Nenhuma escrita nova: `inspect` não escreve, e o `repair` continua o do I1, restrito pelo veredito (§5).
6. Os testes de 1 a 18 passam. A suíte completa fica verde em 3.12 e 3.15, com 0 skips, também com o pacote instalado fora da raiz. As nove regressões do I1 e os 77 IDs do catálogo não mudam.
7. A CL-05A e o quadro registram o estado. Nada de AWS nem de adapter real.

## 7. Camadas

| Camada | Responsável | No G2.1 |
| --- | --- | --- |
| Contrato de leitura (porta) | CL-04, integrador | o método e a semântica (§2), autorizados |
| Classificação da reconciliação | CL-05B, integrador | `COMPLETE` e o veredito (§4) |
| Autorização de reparo | owner | nada novo (§5) |
| Conformidade do adapter real | V2-02 e KI-04 | fora; só os requisitos (§3) |

## 8. Decisões

Registradas com o owner em 2026-10-20. A proposta de 2026-10-19 está no histórico do Git (`316df3d`).

- **D1. Decidida.** Autorizado exatamente o método da §2.1 em `TerminalReceipts`, com as anotações dos tipos existentes, e a implementação do G2.1 offline. `create`, `read`, `history` e `record` não mudam; nenhuma outra porta e nenhuma entidade duplicada.
- **D2. Decidida.** As classes do I1 são preservadas, e só `COMPLETE` é acrescentada. `PROMOTED_UNVERIFIED` mantém o nome e passa a cobrir também a evidência lida e ausente. A alternativa, uma classe nova para a ausência, não foi adotada. Nomes: `ReconcileClass.COMPLETE`; `EvidenceVerdict.CONSISTENT`, `ABSENT` e `CONTRADICTORY`; `UnitReconciliation.evidence`, em que `None` é o veredito não estabelecido.
- **D3. Decidida.** O evento esperado precisa do vínculo com o recibo canônico, de `agrees_with` e do conteúdo determinístico, com `recorded_at` igual a `completed_at`. Um evento terminal sem recibo viola a ordem e é `CONFLICT`. Um `STARTED` sem recibo não é presumido corrupção e fica fora do G2.1 (§4.1); isso substitui a recomendação anterior, que o tratava como contradição. Nenhum filtro antes da validação, e nenhum objeto fabricado para um registro que o tipo não representa.
- **D4. Decidida.** O veredito é do caso de uso (`EvidenceVerdict`, com `agrees_with` e a igualdade com o evento determinístico). A CO-02 não muda.
- **D5. Pendente.** Classe de uma operação legitimamente superada. O G2.1 preserva a classe do I1, protege o estado mais novo e nunca declara `COMPLETE` nesse caso.
- **D6. Decidida (2026-10-20 e 2026-10-21).** D6a, gravar o evento terminal ausente: autorizada como G2.2A (§5.1), só offline. D6b, liberar holds: autorizada como G2.2B (§5.2), só em DEV, offline, sobre portas simuladas e para holds próprios elegíveis.
- **D7. Não autorizada.** Qualquer mudança na admissão do `ExecutePromotion`, inclusive recusar um `op_id` que já tenha evidência sem hold nem recibo.
- **D8. Primeiro adapter IMPLEMENTADO e INTEGRADO no escopo offline (2026-10-23, `720374e`, merge `bd3c260`); a especificação da §8.1 vale como contrato; D8g a D8i continuam pendentes e a D8j foi decidida pelo owner em 2026-10-26 (#12 §10).** Layout de chaves na AWS, versionamento, retenção, proibição de apagar evidência, permissões e IAM. São requisitos ainda não demonstrados (§3), não garantias provadas pelo fake. Em 2026-10-22 o owner aprovou a direção de D8a a D8e para a especificação offline e fechou as decisões offline restantes da CL-06 (§8.1, item 11). O KI-04 foi revisado e integrado, o inicial em `3c869be` e a extensão de listagem de versões em `6a1fa16`, o que resolve a D8f; D8g a D8i ficam para a infraestrutura e o transporte real, e a D8j foi decidida pelo owner em 2026-10-26 (#12 §10). Decidem: V2-02 e KI-04, com o owner.

### 8.1 D8: primeiro adapter S3 de `TerminalReceipts` [P, PROPOSED, consolidada offline em 2026-10-22]

**Estado:** IMPLEMENTADA e INTEGRADA no escopo offline (2026-10-23). O owner autorizou a implementação ao Codex sobre a base `1324c54`; a entrega (`9ef5c4b`, adapter; `720374e`, recusa dos pontos de código substitutos, depois da decisão do item 2) foi revisada pelo integrador contra os itens 1 a 11 e integrada por merge local `--no-ff` em `bd3c260`: 524 testes, 0 falhas e 0 skips, em 3.12 e 3.15, editável e instalado fora da raiz. Sob o gate único adotado pelo owner em 2026-10-23, as observações não bloqueantes da revisão vão para o backlog do [`roadmap-v2.md`](roadmap-v2.md) §7. Nada disto aprova um ambiente real: D8g a D8j continuam adiadas (item 9). Histórico da especificação: a proposta é de `8d06689`; em 2026-10-22 o owner aprovou a direção de D8a a D8e para a especificação offline, consolidada aqui (`daa7a79`); depois do parecer do Codex sobre o KI-04, delimitou o dublê roteirizado e a pré-condição dos instantes (`052a017`); depois da verificação das tentativas do caso de uso pelo Codex, fechou as decisões offline restantes: o erro remoto não classificado, as respostas malformadas, a conversão dos instantes, o dublê e a ponte de testes (itens 2, 6 e 8). O KI-04 inicial foi revisado e integrado em `3c869be`; a extensão de enumeração de versões, entregue pelo Kiro em `a15aee4`, teve PASS do Codex nesse SHA exato e foi integrada em `6a1fa16`, o que resolve a D8f (item 8). Com esse parecer, o owner manteve os tipos internos do transporte e fixou as regras de páginas e cursores, a identidade das versões e os testes defensivos do dublê (itens 1, 4 e 8). O limite superior de `max_keys`, observação não bloqueante do parecer, foi corrigido pelo Kiro em delta separado (`dc822ff`), revisado e integrado em `d88d390`, depois da base do handoff, sem mudar a CL-06 (item 8). D8g a D8j ficam adiadas (item 9). O handoff (item 10) está completo. Nada do adapter foi implementado, nenhuma dependência foi acrescentada e a AWS não foi acessada. Nenhum caminho daqui fica aprovado para produção. Portas, modelos, regras, casos de uso, fakes e as seções aceitas deste documento não mudam, e os requisitos do §3 continuam valendo.

**Fora:** G1 (exclusão de escritores, lease e fencing), D5, `resume`, HOM operacional e cutover. Não há transação entre recibos, evidências e estados: são objetos e chamadas separados, na ordem dos casos de uso, e uma interrupção entre eles continua com a reconciliação (§5).

**1. Fatia e transporte [D8a].** Os cinco métodos de `TerminalReceipts` (`create`, `read`, `history`, `record` e `evidence`), entregues juntos, e nenhuma outra porta:
- a porta é um `Protocol` só, e os casos de uso sempre a compõem inteira (`LifecyclePorts`); uma implementação parcial teria de terminar as chamadas que faltam fora das quatro formas do `ports.py`;
- `create` e `record` seguem o mesmo procedimento (item 5); `read`, `history` e `evidence`, a mesma enumeração e a mesma validação (item 4);
- `UnitStates` (mutável e sem CAS, G1), `ReleaseRecords`, `ImageRegistry` e as demais portas ficam fora.

O adapter não usa SDK, rede, credencial nem nome de bucket, mas grava e lê: cada método faz operações de armazenamento por um transporte injetado.

| Método | Escritas | Leituras |
| --- | --- | --- |
| `create`, `record` | no máximo uma, condicional | até duas enumerações da chave e uma leitura por versão |
| `read` | nenhuma | uma enumeração da chave e até uma leitura por versão |
| `history`, `evidence` | nenhuma | uma enumeração do prefixo e uma leitura por versão de cada chave |

Nenhum método apaga, grava sem condição, copia, grava metadados ou repete uma operação. O adapter implementa a porta com as assinaturas dela:

```python
class S3TerminalReceipts:
    """TerminalReceipts over an injected ReceiptTransport (G2 §8.1)."""

    def __init__(self, transport: ReceiptTransport) -> None: ...
    def create(self, receipt: TerminalReceipt) -> CreateOutcome: ...
    def read(self, environment: Environment, unit: UnitId,
             op_id: OperationId) -> TerminalReceipt | None: ...
    def history(self, environment: Environment, unit: UnitId) -> tuple[TerminalReceipt, ...]: ...
    def record(self, evidence: DerivedEvidence) -> CreateOutcome: ...
    def evidence(self, environment: Environment, unit: UnitId,
                 op_id: OperationId) -> tuple[DerivedEvidence, ...]: ...
```

O transporte é interface interna do adapter, não porta do lifecycle. Assinaturas exatas, com nomes que diferem de propósito dos tipos do modelo do KI-04, porque a ponte de testes usa os dois (item 8); o owner manteve esses nomes em 2026-10-22:

```python
@dataclass(frozen=True)
class ListedVersion:
    """One entry of a version listing: a version or a delete marker."""

    key: str                 # logical key (v2/...)
    version_id: str          # opaque and non-empty; "null" is a null version
    is_delete_marker: bool


@dataclass(frozen=True)
class ListingPage:
    """One ListObjectVersions page, as the store served it."""

    entries: tuple[ListedVersion, ...]
    is_truncated: bool
    next_key_marker: str | None          # both set when truncated, both None otherwise
    next_version_id_marker: str | None


class StorageError(Exception):
    """An answer of the store: ``status`` (HTTP), ``code`` (S3) and ``message``."""

    def __init__(self, status: int, code: str, message: str = '') -> None: ...


class ResponseLost(Exception):
    """The request may have reached the store, and no answer came back."""


class ReceiptTransport(Protocol):
    """Storage operations on logical keys (``v2/...``); one request per call, never retried."""

    def put_if_absent(self, key: str, body: bytes) -> str | None:
        """PutObject with ``If-None-Match: *``; the version id the store returned, if any."""

    def list_versions(self, prefix: str, key_marker: str | None,
                      version_id_marker: str | None) -> ListingPage:
        """One ListObjectVersions page under ``prefix``, from the given markers."""

    def get_version(self, key: str, version_id: str) -> bytes:
        """GetObject of exactly ``version_id``: its body."""
```

- **Adapter:** chaves (item 3), serialização e validação (item 2), conferência explícita de cada retorno do transporte, páginas, cursores e política de versões (item 4), procedimento create-once (item 5), tradução para as quatro formas da porta, com a mensagem do item 6, e ordem determinística. Nunca repete nem apaga. De `StorageError` só usa `status` e `code`; `message` e `__cause__` ficam para diagnóstico, e nenhum resultado sai deles.
- **Transporte:** uma requisição por chamada, sem nova tentativa nesta fatia; resolve a chave lógica no local físico (D8g) e devolve chaves lógicas; entrega cada página como o armazenamento respondeu, sem filtrar, juntar páginas nem reordenar; levanta `StorageError` com o status e o código originais, ou `ResponseLost`, e nenhuma outra exceção: outra é defeito (item 6). Não interpreta registros, não tem operação de exclusão e não guarda cópia nem cache de registros.

**2. Serialização [D8b].** Um documento JSON fechado, determinístico e versionado por registro, sem mudar os modelos:

| Campo | JSON | Valor |
| --- | --- | --- |
| `record` | texto | `terminal-receipt` ou `derived-evidence`, conforme o espaço da chave |
| `schema_version` | inteiro | `1` |
| `unit`, `op_id` | texto | `str` da identidade; lidos por `UnitId.parse` e `OperationId.parse` |
| `environment`, `status`, `kind`, `failed_phase` | texto; `null` só em `failed_phase` | valor do enum |
| `release` | objeto | `{"producer": {"owner_id", "repository", "repository_id"}, "release_id"}`; lido por `ProducerIdentity`, `ReleaseId.parse` e `ReleaseRef` |
| `completed_at`, `recorded_at` | texto | instante em UTC, `AAAA-MM-DDTHH:MM:SS.ffffffZ` |
| `digests` | lista de pares `[artefato, digest]` | na ordem dos membros; `[]` em `FAILED` |
| `detail` | texto | `""` em `PROMOTED` |

O recibo tem `record`, `schema_version` e os nove campos de `TerminalReceipt`, e nada mais; o evento, `record`, `schema_version` e os seis campos de `DerivedEvidence`.

- **Codificação:** bytes ASCII, sem BOM e sem espaço nem quebra de linha fora dos textos, inclusive no fim.
- **Ordem e separadores:** as chaves de cada objeto, em qualquer nível, em ordem crescente de código; listas na ordem do modelo; separadores `,` e `:`, sem espaço.
- **Textos:** escapes `\"`, `\\`, `\b`, `\f`, `\n`, `\r` e `\t`; qualquer outro caractere fora de U+0020–U+007E vira `\uXXXX` em hexadecimal minúsculo, com par substituto acima de U+FFFF; `/` não é escapado.
- **Valores escalares Unicode (owner, 2026-10-23):** todo texto do registro, inclusive os nomes de propriedade e os textos aninhados, é formado só por valores escalares Unicode: nenhum ponto de código entre U+D800 e U+DFFF. Um `str` do Python pode conter esses pontos de código, isolados ou em par explícito, e o formato acima daria ao par explícito `'🌍'` os mesmos bytes do escalar `'🌍'`, de modo que a ida e volta não poderia preservar os dois (caracterização do Codex em `9ef5c4b`). Por isso: um texto de entrada com ponto de código substituto é entrada do chamador que não se serializa, `ValueError` antes de qualquer chamada ao transporte (pré-condição da escrita, abaixo); um documento persistido com escape de substituto isolado ou fora de ordem (`\ud800`, `\udc00\ud800`) é `RecordIntegrityError`; um par de escapes válido (`🌍`) é lido como o escalar suplementar que representa, e só esse escalar reserializa nesses bytes. Todo `str` de valores escalares faz ida e volta, sem normalização: `'á'` e `'á'` continuam distintos, com bytes distintos.
- **Inteiros** (`schema_version`, `repository_id` e `owner_id`, os únicos números): decimais, sem sinal, fração, expoente nem zero à esquerda. Booleano não é inteiro.
- **Instantes:** convertidos para UTC, o que preserva o instante e o microssegundo, a precisão do `datetime`: sempre seis casas, `Z` e ano com quatro dígitos. O deslocamento de origem não é guardado; a igualdade do modelo é pelo instante, e nenhuma regra usa o deslocamento.
- **Pré-condição da escrita (owner, 2026-10-22):** cada instante do registro precisa ser representável nesse formato. A serialização confere isso ela mesma e não presume que o modelo já recusou todos os casos. O `_moment` só exige, na construção, um `datetime` com deslocamento definido: não recusa um instante cujo UTC sai dos anos 0001 a 9999, e a conversão para UTC de 0001-01-01T00:00 em +01:00 levanta `OverflowError`. No limite da serialização, esse erro de entrada vira `ValueError`, a convenção dos modelos e das identidades para entrada inválida, com o `OverflowError` em `__cause__`; um deslocamento indefinido no momento da conversão também é `ValueError`, por verificação explícita. Nenhuma outra exceção do `tzinfo` do chamador é capturada (item 6, defeito). Assim `create` e `record` recusam o registro antes de qualquer chamada ao transporte, sem mudar o modelo do domínio. É erro do chamador, não resultado de armazenamento, e fica fora das quatro formas da porta; `ValueError` nunca representa uma recusa remota (item 6). No `ExecutePromotion` aceito, esse `ValueError` não passa pelo A2-09 nem pelo LC-34: o `promote` o trata como qualquer `ValueError` (`INVALID_RECORD`, unidade `UNRESOLVED`). Pela mesma regra (owner, 2026-10-23), cada texto do registro precisa ser formado só por valores escalares Unicode: a serialização confere isso ela mesma, em todos os textos e nomes de propriedade, e recusa a entrada com `ValueError` antes de qualquer chamada ao transporte; o modelo do domínio não muda.
- **Entrada e documento persistido:** as duas pré-condições valem só para a entrada do chamador. Um documento persistido inválido, inclusive com instante fora do formato ou com escape de substituto isolado, é `RecordIntegrityError` na leitura (abaixo), nunca `ValueError`.
- **Campos:** todos obrigatórios, inclusive os de valor vazio (`failed_phase: null`, `digests: []`, `detail: ""`), e nenhum a mais. Nada derivado é gravado: `TerminalReceipt.evidence` é recalculado.
- **Versão:** só `schema_version` 1 é lida. Outro valor é `RecordIntegrityError`, nunca leitura aproximada; uma versão nova é decisão nova.
- **Leitura estrita**, sem normalizar nada para parecer válido. É `RecordIntegrityError`:
  - byte fora do ASCII, BOM, JSON inválido ou espaço fora dos textos;
  - escape de substituto isolado ou fora de ordem em qualquer texto ou nome de propriedade (valores escalares Unicode, acima);
  - nome de propriedade repetido em qualquer objeto (o `json` padrão guardaria o último em silêncio);
  - `NaN`, `Infinity` ou `-Infinity` (o `json` padrão os aceita);
  - campo ausente ou a mais, ou tipo JSON diferente do da tabela;
  - valor fora do vocabulário (`dev` não é `DEV`) ou identidade que não se reconstrói com a mesma grafia;
  - instante fora do formato: sem `Z`, com deslocamento (`+00:00`), com outra precisão ou com data inexistente. Nunca é presumido UTC;
  - invariante do modelo violada, inclusive `ValueError` ou `IdentityError` do construtor;
  - reserialização diferente dos bytes lidos, ou identidade diferente da chave (item 3).
- **Preservação:** para todo registro válido, isto é, que satisfaz as duas pré-condições da escrita (instantes representáveis e textos de valores escalares Unicode), ler o que foi gravado devolve um registro igual ao original, campo a campo; a única mudança de representação é o instante em UTC. Bytes iguais equivalem a registros iguais no modelo. Precisão (revisão de 2026-10-23): a igualdade vale para o instante e para os bytes; um `datetime` cujo deslocamento depende de `fold` (hora local ambígua ou inexistente num `tzinfo` como o `zoneinfo`) serializa o instante UTC correto e reserializa nos mesmos bytes, mas a comparação `==` do próprio Python entre fusos diferentes pode dizer "diferente" nesse caso (PEP 495). O adapter decide `CREATED`, `ALREADY_PRESENT` e `RecordConflict` por bytes, não por essa comparação.
- **Sem padrão formal:** não se declara conformidade com nenhum padrão de canonicalização, como o RFC 8785. A forma é da Factory e fica fixada pelos vetores. Hoje ela coincide com `json.dumps(..., sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False)` do Python; se divergirem, valem os vetores.

**Vetores.** Bytes exatos, sem quebra de linha final, com o produtor sintético dos testes (`factory/v2`, 101, 10). V1 é o recibo `PROMOTED` de `go1-26` em DEV, com `completed_at` 2026-10-19 12:00:00.123456 UTC (504 bytes, SHA-256 `d2fd23840107c32d7612e2cab7faaca8ad2989dcf41074014e0f29a46b7a06e9`):

```text
{"completed_at":"2026-10-19T12:00:00.123456Z","detail":"","digests":[["go1-26","sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"],["go1-26-dev","sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"]],"environment":"DEV","failed_phase":null,"op_id":"op-promote-r200-a1","record":"terminal-receipt","release":{"producer":{"owner_id":10,"repository":"factory/v2","repository_id":101},"release_id":"r100-a1"},"schema_version":1,"status":"PROMOTED","unit":"go1-26"}
```

V2 é o recibo `FAILED` em `READ_BACK` de `python3-13`, com `completed_at` 2026-10-19 09:30 em −03:00, gravado em UTC, e `detail` fora do ASCII (378 bytes, SHA-256 `8025d70f7b8d1cb41fbf24b51455e9fdfca216d60905edd81ff9e68a451240d9`):

```text
{"completed_at":"2026-10-19T12:30:00.000000Z","detail":"digest lido ap\u00f3s a escrita difere","digests":[],"environment":"DEV","failed_phase":"READ_BACK","op_id":"op-promote-r200-a1","record":"terminal-receipt","release":{"producer":{"owner_id":10,"repository":"factory/v2","repository_id":101},"release_id":"r100-a1"},"schema_version":1,"status":"FAILED","unit":"python3-13"}
```

V3 é o evento `COMPLETED` de V1, com `recorded_at` igual a `completed_at` (284 bytes, SHA-256 `bb0a4ebc471cafe8bc467845c4ac3ca06ccb646b322d6c18229d9f69ccf24757`):

```text
{"environment":"DEV","kind":"COMPLETED","op_id":"op-promote-r200-a1","record":"derived-evidence","recorded_at":"2026-10-19T12:00:00.123456Z","release":{"producer":{"owner_id":10,"repository":"factory/v2","repository_id":101},"release_id":"r100-a1"},"schema_version":1,"unit":"go1-26"}
```

O instante de V1 em outro deslocamento produz os mesmos bytes de V1.

**3. Chaves [D8c].** Layout lógico offline proposto, não aprovado para implantação:

```text
v2/<ENV>/receipts/<unit>/<op_id>.json
v2/<ENV>/evidence/<unit>/<op_id>/<KIND>.json
```

Por exemplo, `v2/DEV/receipts/go1-26/op-promote-r200-a1.json` e `v2/DEV/evidence/go1-26/op-promote-r200-a1/COMPLETED.json`.

- **Identidade:** a chave é exatamente a identidade create-once do domínio: (ambiente, unidade, operação) para o recibo e, para o evento, também o tipo (§2.2). Uma dimensão a mais daria duas chaves à mesma identidade; uma a menos fundiria identidades distintas.
- **Grafia canônica:** `<ENV>` é o valor de `Environment` (`DEV`, `HOM`); `<unit>`, o `str` de `UnitId`; `<op_id>`, o `str` de `OperationId`, sem zero à esquerda; `<KIND>`, o valor de `EvidenceKind`. Um segmento só vale se a identidade reconstruída a partir dele tiver a mesma grafia. Outra grafia (`completed.json`, `op-promote-r0200-a1.json`, subpasta, chave terminada em `/`) é `RecordIntegrityError`, nunca ignorada.
- **Limites dos prefixos:** `history` enumera `v2/<ENV>/receipts/<unit>/` e `evidence`, `v2/<ENV>/evidence/<unit>/<op_id>/`, sempre com `/` no fim e sem delimitador, para que nada abaixo deles fique fora da enumeração. `…-a1/` não alcança `…-a10/`.
- **Chave exata:** `read`, `create` e `record` enumeram com a chave completa como prefixo. Nenhuma chave válida prolonga outra, então qualquer outra chave devolvida (`….json.bak`) está fora do layout e é `RecordIntegrityError`, como seria no `history`.
- **Chave × conteúdo:** ambiente, unidade e `op_id` do registro, e o tipo do evento, iguais aos da chave; `record` igual ao espaço (`receipts/` ou `evidence/`). Diferença é `RecordIntegrityError`.
- **Produtor e release:** ficam no conteúdo, validados pelo esquema e pelos construtores do modelo. `read`, `history` e `evidence` não os recebem, e o `op_id` fixa uma release. O adapter não os compara com valor esperado nem filtra por eles: o registro válido de outro produtor ou de outra release é devolvido, e a contradição é da aplicação (§2.2, §2.4).
- **Sem nome de bucket:** o adapter só conhece chaves lógicas que começam com `v2/`. O transporte resolve conta, região, bucket e prefixo de base (D8g) e devolve chaves lógicas. O adapter é o mesmo com um bucket por ambiente ou com um compartilhado, e os testes usam um bucket do modelo para os dois ambientes.
- **Sem proteção herdada:** o layout não herda nenhuma proteção da V1. A política `ImmutableReleaseRecords` ([inventário](inventario-contratos-v1.md) §2) cobre `releases/*`, `promoted/*` e `events/*`, não `v2/*`. Até a D8h, o create-once vem só da escrita condicional e das verificações do adapter, e nada impede apagar ou recriar.
- **Recusados:** operação antes da unidade, que faria `history` varrer todas as operações; release ou produtor na chave, que impediriam `read` e `history` sem varredura; um índice mutável por unidade, que deixaria de ser create-once e poderia divergir dos registros, porque não há transação entre os dois.
- A admissão do `ExecutePromotion`, que procura um `op_id` em todos os ambientes e unidades, faz leituras exatas nas 12 unidades canônicas de cada ambiente.

| Método | Chave ou prefixo | Operações de armazenamento |
| --- | --- | --- |
| `create(receipt)` | chave do recibo | enumeração; se vazia, `PutObject` com `If-None-Match: *` e nova enumeração; `GetObject` por `versionId` (item 5) |
| `read(env, unit, op_id)` | chave do recibo | enumeração; com uma versão, `GetObject` por `versionId` |
| `history(env, unit)` | `v2/<ENV>/receipts/<unit>/` | enumeração até o fim; `GetObject` por `versionId` de cada chave |
| `record(evidence)` | chave do evento | como `create` |
| `evidence(env, unit, op_id)` | `v2/<ENV>/evidence/<unit>/<op_id>/` | como `history`; resultado na ordem de `EvidenceKind` |

**4. Leitura por versões [D8d].** Enumeração é `ListObjectVersions` sobre a chave ou o prefixo:
- **Até o fim:** página a página, por `NextKeyMarker` e `NextVersionIdMarker`, até uma página sem truncamento. Um erro numa página tem o resultado da matriz (item 6), e nada do que já veio é devolvido (KI-03 §7).
- **Páginas e cursores (owner, 2026-10-22):** contrato do transporte interno desta fatia (item 1), conferido de forma explícita a cada retorno, antes de usado. Não descreve toda resposta bruta que um SDK possa produzir: o transporte real converte a resposta do serviço para esse formato, e o que ele não conseguir converter é da D8j.
  - a primeira requisição vai sem marcadores (`None`, `None`); cada seguinte, com exatamente os dois marcadores seguintes da página anterior;
  - a página é um `ListingPage`, e cada entrada, um `ListedVersion`, com os tipos do item 1, chave e `versionId` não vazios;
  - página truncada traz os dois marcadores seguintes, textos não vazios; página final não traz nenhum; qualquer outra combinação é página malformada;
  - `None` é a ausência de marcador. O texto `"null"` é o `versionId` literal da versão nula, um dado de versão: como marcador seguinte, continua a enumeração como qualquer outro; como entrada, a política o recusa (abaixo). Nunca é lido como ausência de paginação nem como fim;
  - o par de marcadores é opaco: além da conferência acima, o adapter não o interpreta, não o monta nem o altera, e só o compara, por igualdade, com os pares já usados;
  - um par de marcadores seguintes já usado na mesma enumeração, inclusive o da própria requisição, é marcador que não avança ou ciclo;
  - cada entrada fica sob o prefixo pedido;
  - a ordem das entradas não é conferida nem usada (ordem do julgamento e do resultado, abaixo).
- **Identidade das versões (owner, 2026-10-22):** uma entrada é o par (chave, `versionId`), com o seu tipo. A mesma entrada repetida conta uma vez (§2.3). O mesmo par descrito como versão e como marcador, na mesma página ou em páginas diferentes, é entrada contraditória: inconsistência da resposta do transporte, não histórico da aplicação. Já duas versões com `versionId` distintos, ou uma versão e um marcador com `versionId` distintos, são fatos válidos do armazenamento, que a política da Factory recusa (abaixo). Uma inconsistência do protocolo não se confunde com um histórico válido que a aplicação não permite.
- **Sem resultado parcial:** a página malformada ou de tipo fora do item 1, o marcador que não avança ou ciclo, a entrada fora do prefixo pedido e a entrada contraditória são `Indeterminate`, nunca resposta parcial, ausência nem fim normal da enumeração. A mensagem identifica a violação do contrato do transporte (item 6).
- **Política da Factory:** por chave, exatamente uma versão, de `versionId` diferente de `"null"`, e nenhum marcador de exclusão. É uma regra da Factory, mais estrita que o S3, que admite várias versões e marcadores por chave e versões `null` em bucket sem versionamento ou suspenso. Sem escolher a corrente nem filtrar, é `RecordIntegrityError`: mais de uma versão, mesmo com conteúdo igual; um marcador, corrente ou não; uma versão `null` (KI-03 §5).
- **Conteúdo:** só por `GetObject` com o `versionId` enumerado, nunca a corrente sem `versionId`. Uma versão enumerada que a leitura não encontra (404 `NoSuchVersion` ou `NoSuchKey`) ou que é marcador (405) é `RecordIntegrityError`: o registro foi visto e sumiu.
- **Ausência** (`None` ou `()`) só depois de uma enumeração completa sem nenhuma entrada sob a chave ou o prefixo.
- **O que a enumeração comprova:** as versões e os marcadores que o armazenamento mostrou em cada página, no momento em que a serviu, e que a política vale para o que foi mostrado.
- **O que não comprova:**
  - que uma versão nunca existiu: uma versão apagada permanentemente, por `versionId` ou por ciclo de vida, sai da listagem sem rastro e não é recuperada por ela (§3, D8h);
  - um snapshot: cada página é uma requisição, e uma escrita entre páginas pode aparecer ou não;
  - que o histórico continue igual depois da chamada, nem quem gravou ou quando.
- **Sem filtro:** todo registro válido é devolvido, de qualquer produtor, release ou tipo, mesmo contradizendo o recibo (§2.2, §4.1). Um tipo fora de `EvidenceKind` é `RecordIntegrityError`, nunca descartado.
- **Ordem do julgamento:** a enumeração termina antes de qualquer julgamento. Depois, todas as chaves são julgadas pela política, em ordem de chave, e só então lidas, na mesma ordem. A primeira falha encerra a chamada com o próprio resultado, e nenhuma tupla parcial é devolvida.
- **Ordem do resultado:** a porta não promete ordem para `history`, e as regras e os casos de uso não dependem dela; o adapter ordena pela chave. `evidence` segue a ordem de `EvidenceKind`, como a porta exige.
- **Sem atributo privado:** a enumeração usa só operações públicas do transporte e, nos testes, do modelo (item 8).

**5. Create-once [D8e].** `create` e `record`, para a chave do registro, depois de serializá-lo (item 2), o que recusa o instante não representável antes de qualquer chamada ao transporte:
1. **Inspeção prévia:** enumeração completa da chave. Histórico fora da política (marcador, mais de uma versão, versão `null`, outra chave) é `RecordIntegrityError`, sem gravar. Uma versão válida vai para a comparação (passo 4), sem gravar. Falha da enumeração tem o resultado da matriz (item 6), sem gravar. Só a enumeração vazia segue para o passo 2.
2. **Escrita:** um `PutObject` com `If-None-Match: *` e os bytes do item 2. Aceita, vai para o passo 3; com 412, para o passo 4. Qualquer outra resposta tem o resultado da matriz, sem leitura.
3. **Verificação:** enumeração completa da chave e leitura por `versionId`. `CREATED` só com exatamente uma versão, não nula, sem marcador, com o `versionId` devolvido pela escrita e os bytes gravados. Qualquer outra situação, inclusive a enumeração vazia (a versão gravada sumiu), é `RecordIntegrityError`. Enumeração ou leitura que não conclui, inclusive com 403, é `Indeterminate`. Nos dois casos, a mensagem diz que a escrita foi aceita e traz o `versionId`.
4. **Comparação:** enumeração completa da chave (nova, depois do 412) e leitura por `versionId`. Uma versão válida com os mesmos bytes é `ALREADY_PRESENT`; com outros bytes, `RecordConflict`. Conteúdo inválido ou ligado a outra chave, ou histórico fora da política, é `RecordIntegrityError`. Depois do 412, a enumeração completa e vazia também é `RecordIntegrityError`: o armazenamento afirmou uma versão viva que não aparece, e a Factory não aceita isso como ausência nem como presença.

- **A inspeção não elimina a corrida** entre verificar e gravar; só evita gravar sobre um histórico que já se vê inválido. O create-once entre escritores vem do `If-None-Match`. Um marcador ou uma versão criados entre a inspeção e a escrita aparecem na verificação ou na comparação, e uma exclusão permanente nesse intervalo continua invisível (item 4).
- **Marcador corrente:** o KI-04 revisado (`cd3664f`, integrado em `3c869be`) modela, e registra como documentado, que o PUT condicional sobre um marcador corrente tem sucesso. A especificação não depende disso: a inspeção recusa o marcador antes de gravar, e a verificação recusa o resultado se ele aparecer depois.
- **Sem compensação:** o adapter nunca apaga, desfaz nem sobrescreve. Uma verificação posterior impede aceitar o registro como válido, mas não diz que a escrita não aconteceu: o objeto gravado fica onde está, e o caso de uso trata o erro.
- **Sem tentativa escondida:** uma requisição por passo. O 412 nunca autoriza `ALREADY_PRESENT` sozinho, e o adapter não usa `versionId` que acompanhe o erro (o 412 do modelo traz um na mensagem, dado que o parecer do Codex classifica como auxiliar). Depois de `Indeterminate` ou `AccessDenied` no `create`, o `ExecutePromotion` segue a sequência aceita: relê e só cria de novo com ausência confirmada (A2-08, A2-09; os três níveis de tentativa estão no item 6).
- **Exclusão e recriação:** impedi-las depende de controles externos ainda não implementados (D8h).

| Resultado | Sobre a escrita | Sobre o conteúdo | Sobre o histórico |
| --- | --- | --- | --- |
| `CREATED` | esta chamada fez uma escrita condicional, aceita, que devolveu um `versionId`, nem `None` nem `"null"` | a versão desse `versionId`, lida de volta, tem exatamente os bytes do registro | na enumeração completa depois da escrita, a chave só tinha essa versão, sem marcador |
| `ALREADY_PRESENT` | esta chamada não gravou: a inspeção achou a versão, ou a escrita recebeu 412. Não diz quem gravou nem quando; pode ter sido uma tentativa anterior da mesma operação, cuja resposta se perdeu (§5.1) | a única versão tem exatamente os bytes do registro | na enumeração completa desta chamada, a chave só tinha essa versão, sem marcador |

Nenhum dos dois afirma que nenhuma versão foi apagada antes, que o histórico continuará assim, nem atomicidade com outro registro. Um `PutObject` aceito não basta para `CREATED`.

**6. Matriz de erros.** Status e código são os da resposta do armazenamento.

| Operação | Condição | Resultado da porta |
| --- | --- | --- |
| enumeração em `read`, `history`, `evidence` ou na inspeção prévia | completa e vazia | ausência confirmada (`None`, `()`); na inspeção, segue para a escrita |
| enumeração depois de escrita aceita ou de 412 | completa e vazia | `RecordIntegrityError` |
| enumeração | versão a mais ou marcador, com `versionId` distintos; versão `null`; chave fora do layout | `RecordIntegrityError`: fato válido do armazenamento que a política recusa (item 4) |
| enumeração | página malformada, marcador que não avança ou ciclo, entrada fora do prefixo, ou o mesmo par como versão e como marcador (item 4) | `Indeterminate`, com a violação identificada; nunca parte do conjunto, ausência nem fim normal |
| leitura por versão | 404 `NoSuchVersion` ou `NoSuchKey`; 405 | `RecordIntegrityError`: a versão enumerada sumiu ou é marcador |
| leitura por versão | bytes inválidos ou ligados a outra chave | `RecordIntegrityError` |
| escrita condicional | 412 `PreconditionFailed` | precondição recusada: comparação (item 5), nunca resultado sozinho |
| comparação | versão válida com os mesmos bytes / com outros bytes | `ALREADY_PRESENT` / `RecordConflict` |
| escrita condicional | 409 (`ConditionalRequestConflict`, `OperationAborted`) | `Indeterminate`, sem leitura: a escrita não foi aplicada, e o resultado da operação concorrente é desconhecido |
| qualquer | 403, de qualquer código | `AccessDenied`, nunca ausência; depois de escrita aceita, `Indeterminate` |
| qualquer | 404 `NoSuchBucket` | `Indeterminate`: o local não existe, o que não é ausência de registro |
| qualquer | 5xx, inclusive 503 `SlowDown`; timeout; `ResponseLost` | `Indeterminate`; numa escrita, o efeito pode ter ocorrido, e o adapter não relê para descobrir |
| qualquer | retorno do transporte fora do item 1, como um tipo incorreto | `Indeterminate`, com a violação identificada e sem interpretar o retorno; numa escrita, o efeito pode ter ocorrido |
| qualquer | falha remota sem linha própria: outro 4xx, 3xx, ou status e código fora das linhas acima | `Indeterminate`, o fallback (abaixo); não diz que a falha é transitória nem se uma escrita teve efeito |
| qualquer | exceção do transporte que não é `StorageError` nem `ResponseLost`; defeito do adapter | nenhum: propaga sem tradução, fora das quatro formas (abaixo) |

- **Relato:** toda mensagem de erro da porta traz o método, a operação de armazenamento, a chave ou o prefixo, o status e o código originais ou a condição do transporte (resposta perdida, ou qual violação do contrato do transporte), e se uma escrita foi aceita. A exceção do transporte vai em `__cause__`. Os casos de uso já levam a mensagem ao relatório (`_describe`).
- **404 não é um fato só:** bucket inexistente é `Indeterminate`; chave ausente só se conclui por enumeração completa, nunca por um 404; versão enumerada que sumiu é `RecordIntegrityError`.
- **Erro remoto não classificado (owner, 2026-10-22; decisão offline desta fatia):** os mapeamentos específicos da matriz continuam valendo. Uma falha remota sem linha própria não vira ausência, conflito de conteúdo nem erro de integridade por conveniência: é `Indeterminate`, o fallback, com o método, a operação, o status e o código, a chave ou o prefixo e a causa (relato, acima). `Indeterminate` não diz que a falha é transitória: uma recusa permanente sem forma própria na porta também termina assim, e não há quinta forma nesta entrega. `ValueError` não disfarça recusa remota: serve só para a entrada do chamador (item 2). A decisão é offline e não aprova tentativa de SDK, de HTTP nem da infraestrutura futura.
- **Tentativas, em três níveis:**
  1. **Operação do transporte:** uma requisição por chamada, sem nova tentativa automática nesta fatia. As tentativas do transporte real são da D8j: declaradas, visíveis no relatório e nunca para 412, 409, 403 ou outro 4xx.
  2. **Chamada `create` ou `record` do adapter:** no máximo uma escrita condicional, e nenhuma operação repetida dentro da chamada (item 5).
  3. **Caso de uso:** pode chamar `create` de novo, pelo A2-09. Verificado pelo Codex em 2026-10-22: depois de `Indeterminate` ou `AccessDenied` no `create`, o `ExecutePromotion` relê; só a ausência confirmada permite a segunda chamada, com o mesmo recibo proposto, e o limite demonstrado é de duas chamadas. O `record` não segue esse caminho: no `ExecutePromotion`, sua falha vai para o LC-34, sem releitura nem segunda chamada, e o reparo do G2.2A grava uma vez e relê o conjunto (§5.1).
- **Tentativa limitada do caso de uso, aceita pelo owner:** a segunda chamada pode vir depois de qualquer `Indeterminate` ou `AccessDenied` no `create`, inclusive de um 4xx ou 3xx não classificado ou de uma resposta malformada, e nada aqui promete que não haverá repetição. Duas chamadas a `create` não são necessariamente dois `PutObject`: a inspeção da segunda pode achar o recibo, ou a escrita receber 412 e ir para a comparação, sem gravar. Nem são duas requisições ao armazenamento no total: cada chamada reúne enumerações, de uma ou mais páginas, leituras por versão e, no máximo, uma escrita. `ports.py` e `usecases.py` não mudam para evitar essa repetição, e mapear o erro desconhecido para `RecordIntegrityError` com esse fim está excluído.
- **Resposta, documento, entrada e defeito (owner, 2026-10-22):**
  - **A. Resposta que não se interpreta:** página malformada, retorno do transporte fora do formato do item 1, marcador que não avança ou ciclo, entrada fora do prefixo ou contraditória (item 4): `Indeterminate`, com a violação do contrato do transporte identificada, nunca conjunto parcial nem ausência. Não é o caso do histórico válido que a política recusa (item 4), nem das sequências que o item 5 já classifica, como o 412 ou a escrita aceita seguidos de enumeração sem a versão: continuam `RecordIntegrityError`.
  - **B. Documento armazenado, lido com sucesso e inválido** (item 2): `RecordIntegrityError`.
  - **C. Entrada do chamador que não se serializa** (item 2): `ValueError`, antes de qualquer chamada ao transporte.
  - **D. Defeito de programação:** uma exceção do próprio adapter, ou do transporte fora de `StorageError` e `ResponseLost`, não vira falha remota: propaga como está, fora das quatro formas, e nunca aparece como confirmação de uma falha da AWS. O adapter só captura essas duas exceções do transporte e, na decodificação, os erros que o item 2 classifica; não usa `except Exception` nem captura ampla de `TypeError`, e a conferência dos retornos do transporte é explícita e localizada (item 4): um retorno de formato inválido é detectado por ela, nunca por captura de exceção.

**7. Compatibilidade com a V1.**
- O adapter não grava, não lê e não reinterpreta os prefixos da V1 (`releases/`, `promoted/`, `events/`, `state/`). Os eventos da V1 em `events/r<run>-a<attempt>/` são de nível de manifesto e nunca contam como evidência v2. `promoted/<rid>.json` continua a autoridade do recovery v1, lida por `ReleaseRecords.v1_promotion`, fora da fatia.
- Nenhum registro histórico é reescrito, e nenhuma migração é pressuposta.
- No código da V1 em `87e59b4`, as listagens do release store usam só prefixos sob `releases/`, então um prefixo `v2/` não entraria nelas. Num bucket da V1, o create-once do lado do servidor dependeria de mudar a infraestrutura da V1 (item 3, D8g e D8h).
- O modo de operação (sombra, paralelo isolado, titular) não é decidido aqui. Em modo sombra, a V2 não grava recibos.

**8. Modelo de teste [D8f].**
- **KI-04 inicial, revisado e integrado:** o Codex aprovou `cd3664f` no escopo entregue, em 2026-10-22. Revisão, separação das primitivas de armazenamento e semântica da escrita condicional: PASS. O dado extra do 412: auxiliar. Enumeração pública de versões: lacuna. Prontidão para o transporte da CL-06: exige extensão. A lacuna é uma capacidade a acrescentar para a CL-06, não reprovação do subconjunto entregue. `cd3664f` foi integrado por merge local em `3c869be`; os testes do adapter usam esse modelo (`tests/reference_s3/model.py`) sem alterá-lo.
- **API pública em `cd3664f`:**
  - `put_object(..., if_none_match=True)` devolve o `versionId` e levanta 412 sobre versão corrente viva;
  - `get_object(key, version_id)` responde 404 `NoSuchVersion` e 405;
  - `delete_object` cria marcador, e `FakeBucket(versioning=...)` dá versões `null`;
  - `list_permission=False` dá 403;
  - `fail(...)` injeta falhas antes do efeito e, nas escritas, depois dele (`WriteResponseLost`).
- **Lacuna do modelo inicial, resolvida pela extensão:** em `cd3664f` não havia enumeração pública de versões e marcadores. `list_objects_v2` mostra só as chaves correntes sem marcador e não é enumeração de versões; `versions` é estado do servidor que o próprio modelo reserva para provar preservação. Sem a extensão, nenhum teste do adapter sobre o modelo exercitaria a política do item 4 nem os passos do item 5, e a integração do modelo inicial não resolvia a D8f.
- **Extensão, revisada e integrada:** o Kiro a entregou em `a15aee4`, um commit sobre `cd3664f` que muda só `tests/reference_s3/model.py`, `tests/reference_s3/test_reference_model.py` e a seção KI-04 de `modelo-referencia-s3-premissas.md`. O Codex a aprovou nesse SHA exato em 2026-10-22: enumeração pública de versões, paginação dentro de uma chave e visibilidade dos marcadores, PASS; nenhuma dependência de atalho só de teste; capacidade do modelo para a CL-06, pronta. Foi integrada por merge local `--no-ff` em `6a1fa16`, com a branch de origem preservada e sem nenhum commit posterior dela. API pública: `FakeBucket.list_object_versions(prefix='', *, max_keys=None, key_marker=None, version_id_marker=None)` devolve uma `VersionPage` (`versions`, `is_truncated`, `next_key_marker`, `next_version_id_marker` e os ecos `key_marker`, `version_id_marker`, `prefix` e `max_keys`) de entradas `VersionEntry` (`key`, `version_id`, `is_delete_marker`, `is_current` e `body`). Sem permissão de listagem, responde 403, nunca página vazia; com marcador que não localiza, 400 `InvalidArgument`, sem reinício; uma falha armada numa página posterior é levantada; a versão `null` é listada. A ordem modelada é uma simplificação documentada, e o `versionId` é opaco.
- **Limite de página (observação não bloqueante do parecer):** na base do handoff (`1324c54`), o modelo publica `max_keys` entre 1 e o `page_size` do `FakeBucket` (padrão 1000, o máximo documentado por página), mas não aplica integralmente o limite superior. A CL-06 não depende disso: a ponte não passa `max_keys`, então cada página tem no máximo `page_size` entradas, e os testes usam `page_size` entre 1 e 1000 e nunca pedem `max_keys` acima do `page_size` nem de 1000. A correção é do Kiro, num delta separado, `dc822ff`, revisado pelo integrador e integrado em `d88d390`, depois dessa base: o modelo passou a recusar com `S3Error(400, "InvalidArgument")`, regra do subconjunto modelado, um `max_keys` explícito fora de 1 a `min(page_size, 1000)`, sem truncar, e `max_keys=None` usa esse teto. Dentro da faixa, as páginas são as mesmas, e a regra acima não muda.
- **Ponte entre o modelo e o transporte (owner, 2026-10-22):** autorizada para a futura implementação dos testes da CL-06; não implementada. Um `ReceiptTransport` de teste sobre um `FakeBucket`, em `tests/` (item 10), que só adapta os dados públicos do modelo aos tipos do transporte; `src` nunca importa `tests.reference_s3`. Usa só três operações públicas do modelo: a escrita condicional, a listagem de versões, que dá os metadados, e a leitura por `versionId`, que dá o corpo. Não usa `FakeBucket.versions`, `VersionEntry.body` no lugar do `GetObject`, o texto da mensagem do 412 nem `WriteResponseLost.applied` para decidir o resultado. Não guarda estado, não repete, não monta enumeração de versões a partir de `list_objects_v2` e não vira outro modelo. Correspondência conferida contra o SHA revisado, integrado em `6a1fa16`:
  - `put_if_absent(key, body)`: `put_object(key, body, if_none_match=True)`, sem metadados; o `versionId` volta como veio, inclusive `None`;
  - `list_versions(prefix, key_marker, version_id_marker)`: `list_object_versions(prefix, key_marker=key_marker, version_id_marker=version_id_marker)`, sem `max_keys`, que vem do `page_size` do `FakeBucket` (limite de página, acima); cada `VersionEntry` vira `ListedVersion(key, version_id, is_delete_marker)`, e a página, `ListingPage(entries, is_truncated, next_key_marker, next_version_id_marker)`; `is_current`, `body` e os ecos ficam de fora;
  - `get_version(key, version_id)`: o `body` de `get_object(key, version_id)`;
  - `S3Error` vira `StorageError(status, code)`, e `WriteResponseLost`, `ResponseLost`, com a exceção do modelo em `__cause__`; nenhuma outra exceção é traduzida.
- **Dublê roteirizado sem estado (owner, 2026-10-22):** autorizado para a futura implementação dos testes da CL-06; não implementado. Um `ReceiptTransport` em `tests/` (item 10) que devolve respostas programadas, em ordem, sem estado nem escrita, e falha o teste numa chamada fora do roteiro. Não é um segundo armazenamento, não substitui o KI-04 nos testes de persistência, não fabrica um histórico válido no lugar do modelo e não entra no runtime: `src` nunca o importa. Os cenários de versões, marcadores e códigos do S3 vêm só do modelo; o dublê fica com as respostas que o modelo não produz, com os resultados da matriz (item 6):
  - violações do contrato do transporte, `Indeterminate`: página truncada sem marcador ou com um só, e página final com marcador; marcador que não avança, ou ciclo de marcadores; entrada fora do prefixo; retorno de tipo inválido, em cada operação do transporte; o mesmo par (chave, `versionId`) como versão e como marcador;
  - a mesma entrada repetida, que conta uma vez (§2.3);
  - sequências defensivas, `RecordIntegrityError` (item 5): 412 seguido de enumeração completa e vazia; escrita aceita seguida de um histórico incompatível com ela que o modelo não produz, como a enumeração sem o `versionId` devolvido. São testes defensivos do mapeamento: não demonstram uma concorrência válida sob o G1 (exclusão de escritores, fora desta fatia), nem que o S3 produza essas sequências.
- Não é aceito um segundo armazenamento que devolva o resultado esperado no lugar do modelo.

**9. Infraestrutura e transporte real [D8g a D8j, adiadas].** Não bloqueiam especificar nem testar o adapter offline. Premissas do adapter offline, que a implantação precisa confirmar:
- versionamento `Enabled`; senão, as versões `null` tornam todo registro inválido;
- `If-None-Match` e `ListObjectVersions` disponíveis e permitidos;
- um transporte que não repete nem filtra e mapeia as chaves lógicas sem perda.

Dependências:
- **D8g, local:** buckets próprios da V2 por ambiente, no modo paralelo isolado, ou o prefixo `v2/` nos buckets da V1, cuja infraestrutura a construção inicial não altera; conta, região e nome. O adapter não muda com a escolha (item 3).
- **D8h, imutabilidade e exclusão:** política que recusa `PutObject` sem `If-None-Match` e qualquer exclusão sob `v2/*`; versionamento `Enabled`, nunca suspenso; Object Lock e retenção; ciclo de vida sem expiração de versões; registro das exclusões permanentes, que a listagem não mostra.
- **D8i, identidade, permissões e criptografia:** uma identidade de execução da V2, que hoje nenhuma role aceita (T8 do [inventário](inventario-contratos-v1.md)); `s3:PutObject`, `s3:GetObjectVersion` e `s3:ListBucketVersions` restritos aos prefixos; leitura do outro ambiente, que a admissão do `ExecutePromotion` faz em todos os ambientes; a chave de criptografia e as permissões sobre ela.
- **D8j, transporte real:** SDK, CLI da AWS como na V1 ou outro, como dependência nova e registrada; tradução dos erros para status e código, e de uma resposta do serviço que não consegue interpretar; timeouts; tamanho de página; política de tentativas declarada (item 6).
- **Validação hospedada:** o PUT condicional sobre marcador, o 409 real, a paginação real de `ListObjectVersions`, IAM, política e criptografia.

**10. Handoff para a implementação, se autorizada.** Base exata para a frente que implementar a CL-06, não um esboço. Está completo: a extensão do KI-04 foi revisada e integrada (item 8), e nenhuma decisão offline da fatia ficou aberta (item 11). A implementação foi autorizada, entregue pelo Codex (`720374e`) e integrada (`bd3c260`) em 2026-10-23, com exatamente os arquivos abaixo.

| Elemento | Onde | Situação |
| --- | --- | --- |
| os cinco métodos de `TerminalReceipts` | item 1 (`S3TerminalReceipts`) | definidos |
| assinaturas do transporte interno: tipos, operações e exceções | item 1 | definidas; nomes mantidos pelo owner |
| serialização e vetores fixos | item 2 | definidos |
| chaves e validação chave × conteúdo | item 3 | definidas; layout lógico, não aprovado para implantação |
| paginação, cursores e identificação de ciclos | item 4 | definidas, como contrato do transporte desta fatia |
| política estrita de histórico e identidade das versões | item 4 | definidas |
| inspeção prévia e verificação posterior à escrita, com os limites | item 5 | definidas |
| matriz de erros e fallback | item 6 | aprovados offline |
| limites de tentativa por camada | item 6 | definidos; a tentativa limitada do caso de uso, aceita |
| ponte sobre o modelo e dublê roteirizado | item 8 | autorizados para os testes; a ponte, conferida contra `a15aee4` e dentro do limite de página |
| arquivos da implementação | abaixo | lista exata |
| bateria comum e cenários | abaixo | definidos |
| critérios de aceite | item 11 | definidos |
| dependências de implantação | item 9 | adiadas: D8g a D8j e a validação hospedada, não demonstradas |

- **Preservado:** `create` e `record` sem tentativa própria; `read`, `history` e `evidence` sem escrita; nenhuma compensação nem exclusão; nenhuma confiança em dado privado do modelo ou do fake; portas e modelos do lifecycle sem mudança; nenhuma dependência de SDK nesta fatia.
- **Modelo:** o KI-04 inicial (`3c869be`) e a extensão de enumeração de versões (`a15aee4`, integrada em `6a1fa16`), usados dentro do limite de página do item 8; a correção do `max_keys` (`dc822ff`, integrada em `d88d390`, depois da base do handoff) não é pré-requisito e não muda as páginas dentro desse limite. Os testes só importam o modelo, sem alterá-lo nem ler estado privado; os arquivos do modelo são do Kiro.
- **Arquivos**, lista exata do que a implementação, quando autorizada, cria ou altera, já registrada no quadro:
  - `src/distroless_factory/adapters/__init__.py`;
  - `src/distroless_factory/adapters/receipt_codec.py`: serialização e validação do item 2;
  - `src/distroless_factory/adapters/s3_receipts.py`: chaves, tipos e interface do transporte e o adapter, com as assinaturas do item 1;
  - `tests/architecture/test_boundaries.py`: só a entrada `'adapters': (frozenset({'lifecycle'}), frozenset({'datetime', 'json'}))` em `PURE_CAPABILITIES`, revisada pelo integrador;
  - em `tests/unit/adapters/`: `__init__.py`, `test_receipt_codec.py`, `test_s3_receipts.py`, `model_transport.py` (a ponte), `scripted_transport.py` (o dublê) e `test_receipts_port_contract.py` (a bateria comum);
  - nenhum outro arquivo: nem `pyproject.toml`, cujo `packages.find` já inclui o subpacote novo, nem o lifecycle, o catálogo, os fakes, o modelo do KI-04, os workflows ou a infraestrutura; o quadro e este documento ficam com o integrador.
- **Bateria comum**, com o fake da aplicação e com o adapter sobre o modelo:
  - `isinstance` da porta;
  - `create` seguido de `read` devolve o mesmo recibo; o mesmo recibo de novo é `ALREADY_PRESENT`; outro na mesma chave é `RecordConflict`;
  - `read` sem registro é `None`;
  - `history` devolve todos os recibos da unidade no ambiente, e só eles, comparados sem ordem;
  - `record` e `evidence` com as mesmas regras; `evidence` na ordem de `EvidenceKind`, e `()` sem eventos;
  - identidades vizinhas não se misturam: outro ambiente, outra unidade, `…-a1` e `…-a10`, outro tipo.
- **Cenários só do adapter**, sem exigir que o fake os represente:
  - `create` e `record`: inspeção com marcador, duas versões, versão `null` ou outra chave, sem gravar; marcador criado entre a inspeção e a escrita, recusado na verificação, sem apagar nada; 412 com os mesmos bytes, com outros e com bytes inválidos; 409; 403; 5xx; outro 4xx, como 400, `Indeterminate` sem leitura; resposta perdida, com e sem efeito; verificação que falha depois da escrita aceita; segunda chamada com o mesmo registro depois de resposta perdida com efeito, que acha a versão e devolve `ALREADY_PRESENT` sem gravar; instante não representável, com `ValueError` e nenhuma chamada ao transporte; no máximo uma escrita por chamada;
  - `read`: ausência só com enumeração completa; 403 na listagem; `NoSuchBucket`; versão que some entre a enumeração e a leitura; 405; bytes inválidos; chave × conteúdo;
  - `history` e `evidence`: paginação com `page_size` pequeno, inclusive versões de uma chave em páginas diferentes e o marcador `"null"` de uma versão nula no fim de uma página, que continua a enumeração e termina em `RecordIntegrityError` pela política; falha numa página posterior; grafia não canônica e subpasta; registros válidos de outro produtor ou release, devolvidos; tipo desconhecido;
  - com o dublê: cada caso do item 8, com o resultado da matriz; nas violações, nenhum conjunto parcial, ausência nem fim normal; as sequências defensivas, identificadas como tais;
  - defeito: uma exceção do transporte fora de `StorageError` e `ResponseLost` propaga sem tradução;
  - mensagens com método, operação, chave, status e código, ou a violação identificada; nenhuma chave fora de `v2/`.
- **Intercalações**, como o marcador entre a inspeção e a escrita: o teste chama a API pública do modelo entre duas operações do transporte; o dublê não as simula.

**11. Decisões.**

| # | Decisão | Onde | Situação |
| --- | --- | --- | --- |
| D8a | fatia e transporte | item 1 | direção aprovada pelo owner em 2026-10-22 |
| D8b | serialização e vetores | item 2 | idem |
| D8c | chaves | item 3 | idem; layout lógico, não aprovado para implantação |
| D8d | leitura por versões | item 4 | idem; o comportamento real, só na validação hospedada |
| D8e | create-once e erros | itens 5 e 6 | idem; o erro não classificado e as respostas malformadas, fechados offline em 2026-10-22 |
| D8f | modelo de teste | item 8 | resolvida: o KI-04 inicial (`3c869be`) e a extensão de enumeração de versões (`a15aee4`, PASS do Codex, merge `6a1fa16`), revisados e integrados; a correção do limite de `max_keys` (`dc822ff`), delta separado e não bloqueante, revisada pelo integrador e integrada em `d88d390` |
| D8g a D8i | local, imutabilidade, acesso e transporte real | item 9 | adiadas para a infraestrutura; decidem o owner e a V2-02. A D8j foi decidida pelo owner em 2026-10-26 (#12 §10) e sai desta linha |

Decididas pelo owner em 2026-10-22, depois dos pareceres do Codex sobre o KI-04, sobre as tentativas do caso de uso e sobre a extensão:
- o KI-04 inicial (`cd3664f`), integrado em `3c869be`, e a extensão (`a15aee4`), com PASS do Codex nesse SHA exato, integrada em `6a1fa16`; a correção do limite de `max_keys` entra por delta separado, com revisão própria (item 8), e entrou assim em `d88d390`;
- o instante não representável, pré-condição da escrita: o `OverflowError` da conversão vira `ValueError` no limite da serialização, antes de qualquer chamada ao transporte (item 2);
- o erro remoto não classificado: `Indeterminate` como fallback, sem quinta forma e sem dizer que a falha é transitória; decisão offline (item 6);
- a tentativa limitada do caso de uso, aceita: até duas chamadas a `create` com o mesmo recibo, a segunda só depois de ausência confirmada; o `record` fora desse caminho (item 6);
- resposta que não se interpreta, documento inválido, entrada do chamador e defeito, separados (item 6);
- o dublê roteirizado sem estado e a ponte sobre a API pública do modelo, autorizados para a futura implementação dos testes; não implementados (item 8);
- os tipos internos `ListedVersion` e `ListingPage`, mantidos (item 1);
- as regras de páginas e cursores, como contrato do transporte interno desta fatia, com `None` como ausência de marcador e `"null"` como `versionId` (item 4);
- a identidade das versões: o mesmo par como versão e como marcador é inconsistência do transporte, `Indeterminate`; versões ou marcadores com `versionId` distintos são histórico válido que a política recusa, `RecordIntegrityError` (item 4);
- as sequências do dublê que o item 5 classifica, como testes defensivos, não como concorrência válida sob o G1 (item 8).

Decidida pelo owner em 2026-10-23, depois da caracterização do Codex em `9ef5c4b` (o formato do item 2 dá os mesmos bytes ao par substituto explícito e ao escalar suplementar) e da correção em `720374e`:
- os textos do registro: só valores escalares Unicode; o ponto de código substituto na entrada é `ValueError` antes de qualquer chamada ao transporte, e, num documento persistido, o escape de substituto isolado é `RecordIntegrityError`; o par de escapes válido é lido como o escalar que representa (item 2). O modelo do domínio e a porta não mudam.

Fechada em 2026-10-23: a implementação foi autorizada, entregue (`720374e`) e integrada (`bd3c260`); os critérios abaixo foram conferidos na integração (o 9 por execução, os demais por leitura do diff e dos testes). A correção do limite superior de `max_keys`, fora da CL-06, foi revisada e integrada em `d88d390` (item 8).

**Critérios de aceite da implementação:**
1. Implementação autorizada, sobre a base que integra o KI-04 inicial (`3c869be`) e a extensão (`a15aee4`, em `6a1fa16`); só os arquivos do item 10, registrados no quadro.
2. `ports.py`, `model.py`, `identity.py`, `rules.py`, `usecases.py`, os fakes, as fixtures e as seções aceitas não mudam. Nenhuma dependência de runtime; `src` não importa `tests`; a entrada nova em `tests/architecture` é revisada pelo integrador.
3. `isinstance(adapter, TerminalReceipts)`, com as assinaturas do item 1, e cada método termina só nas quatro formas da porta, com a mensagem do item 6, salvo o `ValueError` da entrada que não se serializa (item 2) e o defeito, que propaga sem tradução; nenhum `except Exception` nem captura ampla de `TypeError` (item 6).
4. Os vetores do item 2, byte a byte, e o instante de V1 em outro deslocamento com os bytes de V1; ida e volta de `PROMOTED`, de `FAILED` em cada fase permitida e dos três tipos de evento; cada forma inválida do item 2 como `RecordIntegrityError`; o instante não representável e o texto com ponto de código substituto recusados com `ValueError`, sem nenhuma chamada ao transporte; o escape de substituto isolado num documento persistido lido como `RecordIntegrityError`, e o par de escapes válido lido como o escalar.
5. Chaves em correspondência biunívoca com a identidade; grafias não canônicas e chaves fora do layout recusadas; nenhum prefixo da V1 tocado.
6. Cada passo do item 5 e cada linha da matriz do item 6 testados sobre o modelo, pela ponte, ou, nas respostas malformadas, nas violações de protocolo e nas sequências defensivas, identificadas como tais, com o dublê roteirizado (item 8); nenhuma exclusão, nenhuma escrita sem condição e no máximo uma escrita por chamada; escritores concorrentes deixam uma só versão por chave.
7. A política, a identidade das versões, as páginas e os cursores do item 4 testados pela enumeração pública do modelo, dentro do limite de página do item 8, e, nas violações, pelo dublê; o que o modelo não representa fica listado como pendente da validação hospedada, nunca declarado coberto.
8. A bateria comum passa com o fake e com o adapter; os cenários só do adapter não exigem nada do fake.
9. Suíte completa em 3.12 e 3.15, inclusive com o pacote instalado fora da raiz, com 0 falhas e 0 skips.
10. Nada vai para um ambiente real antes de D8g a D8j decididas e validadas.

## 9. Fora do G2

O sucesso de um `resume` manual com `op_id` novo sobre os holds de uma operação `PROMOTED` incompleta é questão separada e continua **em aberto**. Ela tem sondagem do autor, ainda sem teste permanente aprovado. O G2 não a decide: a leitura de evidências poderia, no futuro, informar essa política, mas não a substitui. O sucesso da operação nova não repara a evidência da anterior.
