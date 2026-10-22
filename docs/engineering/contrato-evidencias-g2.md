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
- **D8. Pendente; proposta do primeiro adapter na §8.1 (PROPOSED, 2026-10-22).** Layout de chaves na AWS, versionamento, retenção, proibição de apagar evidência, permissões e IAM. São requisitos ainda não demonstrados (§3), não garantias provadas pelo fake. Decidem: V2-02 e KI-04, com o owner.

### 8.1 D8: primeiro adapter S3 de `TerminalReceipts` [P, PROPOSED, 2026-10-22]

**Estado:** PROPOSED. É uma proposta contratual: nada foi implementado, nenhuma dependência foi acrescentada e a AWS não foi acessada. Nenhum caminho daqui fica aprovado para produção, nem pelas decisões que podem ser tomadas offline. Portas, modelos, regras, casos de uso e as seções aceitas deste documento não mudam, e os requisitos do §3 continuam valendo. O modelo S3 é o do KI-04, que o Kiro implementa na própria worktree; esta proposta só diz o que o adapter precisaria exercitar nele.

**Fora:** G1 (exclusão de escritores, lease e fencing), D5, `resume`, HOM operacional e cutover. Não há transação entre recibos, evidências e estados: são objetos e chamadas separados, na ordem dos casos de uso, e uma interrupção entre eles continua com a reconciliação (§5).

**1. Primeira fatia [D8a].** Os cinco métodos de `TerminalReceipts`, entregues juntos, e nenhuma outra porta:
- a porta é um `Protocol` só, e os casos de uso sempre a compõem inteira (`LifecyclePorts`). Uma implementação parcial teria de terminar as chamadas que faltam fora das quatro formas do `ports.py`;
- `create` e `read` usam a mesma chave e a mesma leitura depois de um 412; `record` e `evidence`, a chave do evento; `history` e `evidence`, a mesma enumeração e a mesma validação. A reconciliação cruza `read`, `history` e `evidence` (§4.3);
- `UnitStates` (mutável e sem CAS, G1), `ReleaseRecords`, `ImageRegistry` e as demais portas ficam fora.

Forma: um adapter sem I/O próprio, sobre um transporte injetado com três operações: escrita condicional com `If-None-Match: *`, leitura por `versionId` e uma página de listagem de versões. O transporte é interface interna do adapter, não porta do lifecycle. A fatia não traz SDK, CLI nem rede; o transporte real é a D8j. O adapter ganha uma entrada própria em `tests/architecture`, revisada pelo integrador, e o domínio nunca o importa.

**2. Serialização [D8b].** Um documento JSON por registro, sem mudar os modelos:

| Campo | Gravado como | Lido por |
| --- | --- | --- |
| `unit`, `op_id` | `str` da identidade | `UnitId.parse`, `OperationId.parse` |
| `environment`, `status`, `kind`, `failed_phase` | valor do enum; `failed_phase` ausente é `null` | o enum |
| `release` | `{"producer": {"repository", "repository_id", "owner_id"}, "release_id"}` | `ProducerIdentity`, `ReleaseId.parse`, `ReleaseRef` |
| `completed_at`, `recorded_at` | instante em UTC, `AAAA-MM-DDTHH:MM:SS.ffffffZ` | `datetime` com `timezone.utc` |
| `digests` | pares `[artefato, digest]`, na ordem dos membros | tupla de tuplas |
| `detail` | texto | texto |

- Mais dois campos: `record` (`terminal-receipt` ou `derived-evidence`) e `schema_version` (1). Nada derivado é gravado: `TerminalReceipt.evidence` é recalculado.
- Bytes canônicos: chaves ordenadas, separadores `,` e `:`, só ASCII (escapes `\u` para o resto), sem `NaN` e sem espaço nem quebra de linha no fim. Qualquer `str` do modelo faz ida e volta.
- Instantes iguais em fusos diferentes já são iguais no modelo (`datetime` compara o instante) e passam a ter os mesmos bytes. O fuso de origem não é guardado; nenhuma regra o usa.
- Na leitura: ASCII estrito; nenhuma chave JSON repetida (o `json` padrão guardaria a última em silêncio); exatamente os campos do esquema; `schema_version` conhecido; construção pelo próprio modelo; reserialização igual aos bytes lidos; identidade igual à da chave. Qualquer falha, inclusive `ValueError` ou `IdentityError` do modelo, é `RecordIntegrityError`.
- Conteúdo igual é byte canônico igual, o que equivale à igualdade do modelo.

**3. Chaves [D8c].** Relativas a uma raiz configurada por ambiente (bucket e prefixo, D8g):

```text
v2/<ENV>/receipts/<unit>/<op_id>.json
v2/<ENV>/evidence/<unit>/<op_id>/<KIND>.json
```

Por exemplo, `v2/DEV/receipts/go1-26/op-promote-r200-a1.json` e `v2/DEV/evidence/go1-26/op-promote-r200-a1/COMPLETED.json`.

- A chave é exatamente a identidade create-once do domínio: (ambiente, unidade, operação) para o recibo e, para o evento, também o tipo (§2.2). Uma dimensão a mais daria duas chaves à mesma identidade; uma a menos fundiria identidades distintas.
- Cada segmento é o `str` canônico da identidade e só vale quando reconstruído igual. Outra grafia sob esses prefixos (`completed.json`, `op-promote-r0200-a1.json`, subpasta, chave terminada em `/`) é registro que o tipo não representa: `RecordIntegrityError`, nunca ignorado.
- Produtor e release ficam no conteúdo, não na chave: `read`, `history` e `evidence` não os recebem, e o `op_id` fixa uma release. Uma release diferente sob a chave é a contradição que a aplicação precisa ver (§2.2). Uma família indexada por release, fora desta fatia, levaria na chave o `repository_id` do produtor e o `release_id`, que só é único por produtor.
- O ambiente vem primeiro, para que local, política e IAM se recortem por ambiente (`v2/HOM/*`). A operação vem depois da unidade, porque `history` é por unidade. A admissão do `ExecutePromotion`, que procura um `op_id` em todos os ambientes e unidades, faz leituras exatas sobre as 9 unidades canônicas.
- Recusados: operação antes da unidade, que faria `history` varrer todas as operações; release ou produtor na chave, que impediriam `read` e `history` sem varredura; um índice mutável por unidade, que deixaria de ser create-once e poderia divergir dos registros, porque não há transação entre os dois.
- Todo prefixo listado termina em `/`: `go1-26/` não alcança outra unidade, e `…-a1/` não alcança `…-a10/`.

| Método | Chave ou prefixo | Operações de armazenamento |
| --- | --- | --- |
| `create(receipt)` | chave do recibo | `PutObject` com `If-None-Match: *`; depois de um 412, a leitura validada da chave e a comparação dos bytes (item 5) |
| `read(env, unit, op_id)` | chave do recibo | `ListObjectVersions` com a chave como prefixo, só a chave exata; com uma versão, `GetObject` por `versionId` |
| `history(env, unit)` | `v2/<ENV>/receipts/<unit>/` | `ListObjectVersions` até o fim; `GetObject` por `versionId` de cada chave |
| `record(evidence)` | chave do evento | como `create` |
| `evidence(env, unit, op_id)` | `v2/<ENV>/evidence/<unit>/<op_id>/` | como `history`; resultado na ordem de `EvidenceKind` |

**4. D8: offline e infraestrutura.** Podem ser decididos offline, nesta proposta, D8a a D8f: fatia, serialização, chaves, leitura, create-once e como os testes exercitam a listagem de versões. Dependem de infraestrutura ou de implantação futura:
- **D8g, local:** buckets próprios da V2 por ambiente, no modo paralelo isolado, ou o prefixo `v2/` nos buckets da V1, cuja infraestrutura a construção inicial não altera; conta, região e nome;
- **D8h, imutabilidade no servidor:** política que recusa `PutObject` sem `If-None-Match` e qualquer exclusão sob `v2/*`; versionamento `Enabled` verificado; Object Lock e retenção; ciclo de vida sem expiração de versões; criptografia;
- **D8i, acesso:** uma identidade de execução da V2, que hoje nenhuma role aceita (T8 do [inventário](inventario-contratos-v1.md)); `s3:PutObject`, `s3:GetObjectVersion` e `s3:ListBucketVersions` restritos aos prefixos; leitura do outro ambiente, que a admissão do `ExecutePromotion` faz em todos os ambientes;
- **D8j, transporte real:** SDK, CLI da AWS como na V1 ou outro. É dependência nova e decisão registrada, com tentativas, timeouts e tamanho de página;
- **validação hospedada** das premissas não verificadas: PUT condicional sobre marcador de exclusão (KI-03 §2), o 409 real (KI-03 §1) e a paginação real de `ListObjectVersions`.

**5. Create-once [D8e].**

| `PutObject` condicional | Leitura e comparação depois do 412 | Resultado |
| --- | --- | --- |
| 200 | — | `CREATED` |
| 412, falha de precondição | uma versão válida, bytes iguais | `ALREADY_PRESENT` |
| 412 | uma versão válida, bytes diferentes | `RecordConflict` |
| 412 | registro inválido, ligado a outra chave, duplicado ou apagado | `RecordIntegrityError` |
| 412 | 403 | `AccessDenied` |
| 412 | leitura que não conclui, ou nenhuma versão visível | `Indeterminate` |
| 409 `ConditionalRequestConflict`, depois das tentativas do transporte | — | `Indeterminate` |
| 403 | — | `AccessDenied` |
| timeout, resposta perdida, 5xx ou throttling, depois das tentativas | — | `Indeterminate` |
| outro 4xx | — | `Indeterminate`, com o status no detalhe |

- Um 412 sozinho não é conflito: só a comparação separa igualdade, divergência e registro inválido.
- O adapter nunca reescreve. As tentativas do mesmo PUT condicional, com os mesmos bytes, são do transporte e não sobrescrevem. Depois de uma resposta perdida, um 412 com bytes iguais é `ALREADY_PRESENT`: a porta reconhece conteúdo idêntico e não afirma tê-lo criado (§5.1). `CREATED` só vem de um 200 da própria chamada.
- A sequência do `ExecutePromotion` não muda: depois de `Indeterminate` ou `AccessDenied` no `create`, ela relê e só cria de novo com ausência confirmada (A2-08, A2-09).

**6. Leitura de evidência e de histórico [D8d].**
- Toda leitura enumera versões, não só a corrente, porque o §2.3 exige ver duas versões sob uma chave e o §3, um registro apagado. A leitura por `versionId` fixa o conteúdo listado.
- A enumeração segue `IsTruncated`, `NextKeyMarker` e `NextVersionIdMarker` até o fim. Erro numa página, marcador ausente com `IsTruncated`, marcador repetido sem avanço ou limite configurado excedido: `Indeterminate`, nunca resposta parcial (KI-03 §7). A mesma entrada repetida conta uma vez (§2.3).
- Por chave, uma versão sem marcador de exclusão é o registro. É `RecordIntegrityError`:
  - mais de uma versão, mesmo com conteúdo igual;
  - um marcador de exclusão, corrente ou não;
  - uma versão `null` (KI-03 §5);
  - uma versão listada que a leitura não encontra (404 ou 405).

  Um apagamento permanente de todas as versões e marcadores continua invisível (§3).
- Ausência (`None` ou `()`) só depois de uma enumeração que concluiu. Sem `s3:ListBucketVersions`, a listagem responde 403, e o resultado é `AccessDenied`, nunca ausência (KI-03 §3).
- Todo registro válido sob a chave é devolvido, de qualquer produtor, release ou tipo, mesmo contradizendo o recibo. O adapter não compara com o recibo nem filtra (§2.2, §4.1). Um tipo fora de `EvidenceKind` é `RecordIntegrityError`, nunca descartado.
- A porta não promete ordem para `history`, e as regras e os casos de uso atuais não dependem dela. O adapter fixa uma ordem reproduzível: ação, run e attempt do `op_id`, numéricos.
- A enumeração não é snapshot: um registro gravado depois dela não aparece, e nada promete atomicidade com recibo, histórico ou estados (§2.3, §3).
- `history` custa uma leitura por recibo. Como cada versão é imutável e fixada, reaproveitar uma leitura por (chave, `versionId`) dentro de uma chamada é seguro; fica para depois, sem mudar a semântica.

**7. Compatibilidade com a V1.**
- O adapter não grava, não lê e não reinterpreta os prefixos da V1 (`releases/`, `promoted/`, `events/`, `state/`). Os eventos da V1 em `events/r<run>-a<attempt>/` são de nível de manifesto e nunca contam como evidência v2. `promoted/<rid>.json` continua a autoridade do recovery v1, lida por `ReleaseRecords.v1_promotion`, fora da fatia.
- Nenhum registro histórico é reescrito, e nenhuma migração é pressuposta.
- No código da V1 em `87e59b4`, as listagens do release store usam só prefixos sob `releases/`, então um prefixo `v2/` não entraria nelas. A política `ImmutableReleaseRecords` da V1 ([inventário](inventario-contratos-v1.md) §2) não cobre `v2/*`: num bucket da V1, o create-once do lado do servidor dependeria de mudar a infraestrutura da V1 (D8g e D8h).
- O modo de operação (sombra, paralelo isolado, titular) não é decidido aqui. Em modo sombra, a V2 não grava recibos.

**8. Testes.** Nenhum teste acessa rede nem AWS, e o modelo não comprova S3 (§3).

| Comportamento | Com o modelo do KI-04 | Só com o adapter real e validação hospedada |
| --- | --- | --- |
| serialização, chaves, ordem e validação | testes puros, com vetores de bytes fixos, sem modelo | — |
| `CREATED`, `ALREADY_PRESENT`, `RecordConflict`, conteúdo inválido sob a chave | sim, com o 412 modelado | a semântica real do `If-None-Match` |
| 409 e escritores concorrentes | como o modelo os representa (409 simplificado, KI-03 §1) | o 409 e a concorrência reais |
| resposta perdida e falha do transporte | sim | timeouts, throttling e erros do transporte escolhido |
| acesso negado e ausência | no que o modelo representar (KI-03 §3) | IAM, política e criptografia reais |
| paginação completa e interrompida, duas versões, marcador, versão `null` | só pela listagem de versões (D8f) | `ListObjectVersions` real |
| PUT condicional sobre marcador de exclusão | não: a premissa não foi verificada (KI-03 §2) | sim |
| política que recusa PUT sem condição e exclusões; versionamento, Object Lock, retenção, ciclo de vida | não | sim |
| leitura do outro ambiente | não | sim |

- O adapter roda a mesma bateria de contrato da porta que o fake (`isinstance`, as quatro saídas, ausência confirmada, create-once), para que os casos de uso não dependam de diferenças entre os dois.
- **D8f:** a listagem de versões e a leitura por `versionId` são exercitadas pelo modelo do KI-04, se ele as expuser. Senão, o owner decide com o Kiro entre ampliar o modelo e um dublê mínimo do transporte nos testes do adapter, sem pretensão de modelar o S3. Até lá, a fatia não declara essa cobertura.
- O adapter não grava metadados de usuário, então as regras de metadados do modelo (KI-03 §6) não entram.
- O desenho do modelo é do Kiro. A fatia só importa o modelo, nunca o altera.

**Decisões necessárias:**

| # | Decisão | Proposta | Decide | Offline |
| --- | --- | --- | --- | --- |
| D8a | primeira fatia | os cinco métodos de `TerminalReceipts` sobre transporte injetado, sem outra porta e sem dependência | owner | sim |
| D8b | serialização | JSON canônico fechado, `schema_version` 1, instantes em UTC | owner e integrador | sim |
| D8c | chaves | as do item 3; produtor e release no conteúdo | owner e integrador | sim |
| D8d | leitura | enumeração de versões e leitura por `versionId`, com as regras do item 6 | owner e integrador | sim; o comportamento real, só na validação hospedada |
| D8e | create-once | a tabela do item 5 | owner e integrador | sim; idem |
| D8f | testes da listagem de versões | pelo modelo do KI-04, se ele a expuser; senão, ampliação do modelo ou dublê do transporte | owner, com o Kiro | sim |
| D8g | local | buckets próprios da V2 por ambiente (recomendado) ou prefixo nos buckets da V1 | owner, V2-02 | não |
| D8h | imutabilidade no servidor | política, versionamento, Object Lock, retenção, ciclo de vida e criptografia | owner, V2-02 | não |
| D8i | acesso | identidade da V2 e permissões mínimas, inclusive a leitura do outro ambiente | owner, V2-02 | não |
| D8j | transporte real | SDK, CLI ou outro; dependência registrada | owner e integrador | não |

**Critérios de aceite da implementação, se autorizada:**
1. D8a a D8f decididas, e arquivos e testes registrados no quadro, antes do código.
2. `ports.py`, `model.py`, `identity.py`, `rules.py`, `usecases.py`, os fakes, as fixtures e as seções aceitas não mudam. Nenhuma dependência de runtime; a entrada nova em `tests/architecture` é revisada pelo integrador.
3. `isinstance(adapter, TerminalReceipts)`, e cada método termina só nas quatro formas da porta.
4. Serialização: ida e volta de `PROMOTED`, de `FAILED` em cada fase permitida e dos três tipos de evento; vetores fixos de bytes; os mesmos bytes para o mesmo instante em fusos diferentes; cada forma inválida do item 2 como `RecordIntegrityError`.
5. Chaves: correspondência biunívoca com a identidade, grafias não canônicas recusadas e nenhum prefixo da V1 tocado.
6. Cada linha da tabela do item 5 testada sobre o modelo do KI-04, e escritores concorrentes deixam uma só versão por chave.
7. Cada regra do item 6 testada no que D8f permitir; o resto listado como pendente da validação hospedada, nunca declarado coberto.
8. A bateria de contrato da porta passa com o fake e com o adapter.
9. Suíte completa em 3.12 e 3.15, inclusive com o pacote instalado fora da raiz, com 0 falhas e 0 skips.
10. Nada vai para um ambiente real antes de D8g a D8j decididas e validadas.

## 9. Fora do G2

O sucesso de um `resume` manual com `op_id` novo sobre os holds de uma operação `PROMOTED` incompleta é questão separada e continua **em aberto**. Ela tem sondagem do autor, ainda sem teste permanente aprovado. O G2 não a decide: a leitura de evidências poderia, no futuro, informar essa política, mas não a substitui. O sucesso da operação nova não repara a evidência da anterior.
