# Contrato mínimo de leitura de evidências derivadas (G2)

| Informação | Valor |
| --- | --- |
| Data | 2026-10-19; decisões do owner registradas em 2026-10-20 (§8) |
| Tarefa | G2: contrato. Em 2026-10-20 o owner autorizou o G2.1 (§6) e depois o G2.2A (§5.1), ambos só offline |
| Base | proposta sobre `23bd308`, com o I1 encerrado no escopo local simulado; G2.1 sobre `1039d7b`, com as nove regressões do I1 (`6a735ce`) integradas; portas da CL-04 em `src/distroless_factory/lifecycle/ports.py`; [CL-05A](contrato-casos-de-uso-cl-05.md) §4, §5.3, §6 (G2) e §8 |
| Fontes | ADR-0011 A.3 e D-TERMINAL; `A2-20` do [catálogo](catalogo-cenarios-falha.md), variante `completed.json` × `failed.json`; [KI-03](modelo-referencia-s3-premissas.md), premissas 1, 2, 3, 5 e 7 |
| Estado | **G2.1 ACEITO** tecnicamente no escopo local simulado em `97dacdb`, sobre portas em memória e sem adapter real; o registro do aceite e da base de verificação está no [quadro](tarefas-v2-00.md). **G2.2A ACEITO** tecnicamente no mesmo escopo em `099a858`, só offline: o `repair` grava o evento terminal ausente (§5.1), com a correção do F1 (pré-condição 5) e a parada explícita da invocação (§5.1), autorizadas pelo owner depois da revisão dirigida de `5128a48`; o registro do aceite também está no quadro. A liberação de holds (§5.2) e o resto do G2 continuam não autorizados |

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

### 5.2 G2.2B: finalização dos estados [D6b, PROPOSED]

**Estado: PROPOSED [P].** Proposta de 2026-10-21, não aprovada nem implementada, que substitui a condição de uma linha antes registrada aqui. A liberação de holds continua não autorizada. O Codex verificará regras e interfaces, e o Kiro preparará os cenários de falha; nenhum dos pareceres foi entregue. Nada aqui decorre do aceite do G2.2A: cada regra é proposta nova, com justificativa própria.

**Base:**
- **Contrato existente:** D6b não autorizada. No caminho de evento (§5.1), liberar holds e chamar `states_after_success` continuam proibidos. Na CL-05A (§3 e §5.3), `PROMOTED_INCOMPLETE` mantém os holds, e a reconciliação nunca chama `states_after_success`.
- **Já implementado:** a execução normal finaliza os próprios estados (CL-05A §4, fase 7), com `states_after_success` sobre os holds `WRITE_IN_PROGRESS` que gravou e o evento que acabou de gravar. A reconciliação classifica `PROMOTED_INCOMPLETE` e grava o evento ausente (G2.2A), sem liberar holds.
- **Proposta nova:** no `repair` DEV, gravar os estados finais de uma unidade com recibo `PROMOTED` da própria operação, evento consistente e holds próprios pendentes, liberando esses holds.
- **Lacunas que impedem implementar:** a regra não confere o hold que remove (abaixo, em "Regras"), e faltam as decisões do owner do fim desta seção. Sem compare-and-swap no `UnitStates.write`, a exclusão de escritores continua do executor (G1).

**Admissão.** Tudo é lido na mesma invocação e conferido para a unidade inteira antes da primeira escrita:
1. operação `promote` em DEV, modo `repair`, contexto do executor válido como no I1 e no G2.2A, e nenhuma parada antes na invocação;
2. recibo canônico `PROMOTED`, coerente com o histórico e ligado a (DEV, unidade, `op_id`, release da operação); registro da release lido, com a mesma referência de produtor e release;
3. um só digest por membro em release, recibo e stable lido nesta invocação. Um estado que já nomeia a release como `current`, final ou em hold, tem esse mesmo digest;
4. leitura de evidência concluída na entrada com veredito `CONSISTENT`: evento determinístico presente, nenhum registro contraditório, nenhum fora da chave. Não serve o `CONSISTENT` da releitura de um `record` desta invocação (abaixo, em "Relação com o G2.2A");
5. cada membro está num hold elegível da operação (tabela) ou já final para a release, isto é, sem hold e com `current` e digest da release. Pelo menos um membro está em hold; sem nenhum, a unidade segue o G2.1 e o G2.2A;
6. nenhum membro em hold de outra operação, da V1 ou de pausa, nem com `pending` diferente da release. Nenhum `current` ou watermark numa release posterior ou de outro produtor;
7. a releitura dos estados de todos os membros, logo antes da primeira escrita, é igual à leitura usada nas condições acima. Os estados vêm da varredura do início da invocação; recibo e release são imutáveis, e stable e evidência já são lidos na vez da unidade.

Uma condição que falha por fato lido validamente recusa só a unidade: nada é escrito, e a classe é a da §4.4.

**Causas elegíveis propostas.** É uma lista de permissão, e uma causa nova nunca entra por omissão. Em todos os casos, `hold.operation` é o `op_id` reconciliado, de ação `promote`, e `hold.pending` é a release da operação.

| Causa | Quem a produz hoje | Sob recibo `PROMOTED` da própria operação | Proposta |
| --- | --- | --- | --- |
| `WRITE_IN_PROGRESS` | `holds_for`, na fase 2 da execução, antes do registry | a execução parou depois do recibo, sem evento ou estados finais (erro de porta ou interrupção) | elegível |
| `INCOMPLETE_OPERATION` | `states_after_failure`: proteção conservadora da execução (LC-34, "Metadata after the stable write is incomplete.", e recibo `FAILED`) e re-hold do `repair` de um `FAILED` | só a do LC-34: falha no evento ou num estado final depois do recibo | elegível (decisão 2) |
| `POST_RECOVERY` | `states_after_success` de uma operação `recover` (LC-40) | pausa depois de recovery, nunca metadado pendente | nunca, de nenhuma operação |

**Composição da unidade:**

| Membros | Proposta |
| --- | --- |
| todos em hold elegível | finaliza todos |
| um final para a release, outro em hold elegível | finaliza só o segundo; o final não é escrito |
| todos finais | nada a finalizar: `COMPLETE` ou G2.2A, como hoje |
| hold próprio de causa não elegível | recusa a unidade, sem escrita e sem parada |
| hold de outra operação ou da V1 | recusa, sem escrita e sem parada |
| estado posterior ou produtor sem ordem estabelecida | recusa, sem escrita e sem parada; nunca recebe estado antigo |

Uma repetição nunca grava sobre estado novo. A escrita usa o estado da releitura da condição 7, só vale para o membro que ela mostra no hold elegível e nunca é repetida na invocação.

**Relação com o G2.2A.** Recomendação: exigir o evento consistente já na entrada. A finalização nunca roda na invocação que gravou o evento da mesma unidade. Nela, a unidade termina como a §5.1 manda, em `PROMOTED_INCOMPLETE` com os holds; a invocação seguinte relê tudo e só então finaliza. Motivos:
- a autoridade para liberar vem de uma leitura completa que a própria invocação não produziu, e não da resposta do `record` nem da releitura feita logo depois dele;
- uma escrita create-once e várias escritas sem compare-and-swap não se misturam na mesma tentativa da unidade, e as duas matrizes de falha ficam separadas;
- a §5.1 aceita não muda.

Entre as etapas nada é herdado: recibo, histórico, release, stable, evidência e estados são relidos e conferidos de novo. A composição na mesma invocação fica descartada: um `record` bem-sucedido passaria a abrir a escrita dos estados, e o resultado aceito da §5.1 mudaria.

**Sequência:**
1. as condições de admissão;
2. uma chamada a `states_after_success`, com a unidade inteira, antes de qualquer escrita;
3. uma escrita por membro que muda, na ordem dos membros, nunca repetida. O membro já final não é escrito. A primeira escrita com erro encerra as escritas da unidade;
4. uma releitura completa dos estados de todos os membros;
5. o julgamento de cada membro (como proposto, como antes ou outro) e a classe da §4.4 sobre essa observação, com recibo, stable e evidência lidos na entrada.

Enquanto um membro tiver o hold, a unidade continua em hold (`UnitObservation.held`), e só a última escrita a libera. Não há atomicidade física entre as escritas.

**Falhas parciais.** O relatório separa cinco coisas:
- **efeito tentado:** um `write` feito, que aparece em `repaired` ou em `unconfirmed` como `state:<artefato>`;
- **efeito confirmado:** o `write` retornou sem erro, ou a releitura mostra o estado proposto (`repaired`); senão, fica em `unconfirmed`;
- **estado observado:** o que a releitura mostra em cada membro, no detalhe;
- **conclusão da unidade:** a classe;
- **parada da invocação:** se as escritas de reparo seguintes ficam impedidas.

| Situação | Tentado | Confirmado | Observado | Unidade | Parada |
| --- | --- | --- | --- | --- | --- |
| erro de porta antes da primeira escrita, inclusive na releitura da condição 7 | nada | — | — | a classe da §4.4 para o erro | sim |
| releitura da condição 7 diferente da leitura usada | nada | — | o estado novo | `CONFLICT`: outro escritor durante a invocação | sim |
| resposta perdida (`Indeterminate` ou `AccessDenied`) na primeira escrita, quando há outra depois | o primeiro membro | só pela releitura | o primeiro como proposto, como antes ou outro; o seguinte, não tentado, em hold | `PROMOTED_INCOMPLETE`, ou `CONFLICT` se outro | sim |
| primeira escrita confirmada, segunda com `Indeterminate` ou `AccessDenied` | os dois | o primeiro; o segundo só pela releitura | o segundo como proposto, como antes ou outro | `COMPLETE` se os dois como propostos; `PROMOTED_INCOMPLETE` se o segundo segue em hold; `CONFLICT` se outro | sim |
| `RecordConflict` ou `RecordIntegrityError` numa escrita | aquela | não, salvo pela releitura | o lido | `CONFLICT` | sim |
| releitura diverge: membro nem como proposto nem como antes, ou escrita que retornou sem o estado proposto | os feitos | os que retornaram | o divergente | `CONFLICT`; nada é reescrito | sim |
| releitura não conclui | os feitos | os que retornaram | não estabelecido | `INDETERMINATE`, ou `CONFLICT` com `RecordIntegrityError` | sim |
| erro depois de todos os estados gravados (resposta perdida na última) | todos | os que retornaram e, pela releitura, o último | todos como propostos | `COMPLETE`, com o erro no detalhe | sim |
| todas as escritas sem erro, releitura com todos como propostos | todos | todos | todos como propostos | `COMPLETE` | não |
| nova invocação diante de unidade parcialmente finalizada | só os membros ainda em hold elegível | — | — | depois de toda a admissão, uma das linhas acima; o membro já final nunca é reescrito | conforme o resultado |

Não há compensação: nem rollback, nem re-hold automático do membro já final, nem nova tentativa. Sob a exclusão de escritores (G1), toda saída parcial deixa cada membro no hold próprio original ou no estado final proposto, e a unidade em hold até o último. Uma compensação, como o re-hold do par que a execução faz no LC-34, seria escrita adicional e exige decisão explícita (decisão 6).

**Parada.** É proposta nova para as escritas de estado, e o aceite da §5.1 não se estende a ela:
- uma recusa por fato lido validamente, inclusive "nada a finalizar", não para;
- um erro de porta, ou uma resposta contra o contrato da porta, numa leitura de unidade cujo recibo é `PROMOTED` ou não pôde ser lido para, mesmo antes de qualquer escrita;
- a invocação só continua quando todas as escritas retornaram sem erro e a releitura mostra todos os membros como propostos. Qualquer outro resultado depois da primeira escrita para;
- uma parada, de qualquer origem, impede as escritas de reparo seguintes da invocação: evento do G2.2A, estados do G2.2B e re-hold de `FAILED`. Leituras e classes continuam, com a primeira causa;
- a prioridade diagnóstica de uma unidade depois de uma parada continua pendente. O G2.2B mantém a ordem atual do relato e não a decide.

**Idempotência.** Cada invocação relê tudo, e um membro só é escrito quando a leitura da mesma invocação o mostra em hold elegível. O membro já final nunca é reescrito. Uma unidade concluída fica `COMPLETE` sem escrita, e uma parcialmente finalizada recebe só os membros que faltam. O estado proposto é determinístico: depende do recibo, da release e do estado lido, nunca do relógio nem do `op_id` do executor.

**Regras e portas reutilizadas.** A finalização usa `states_after_success(operation, release, observation, *, receipt, evidence)` sem duplicar regra:

| Argumento | Fato confirmado e origem |
| --- | --- |
| `operation` | `Operation(op_id, DEV, release.ref, release.units)`: a operação reconciliada, nunca o executor |
| `release` | o registro de `ReleaseRecords.release(ref)` lido na invocação, com `ref` igual ao da operação |
| `observation` | `UnitObservation(unit, DEV, estados, stable)`, com os estados da releitura da condição 7 e o stable de `read_stable` na invocação |
| `receipt` | o recibo de `TerminalReceipts.read`, coerente com `history` |
| `evidence` | a tupla devolvida por `TerminalReceipts.evidence` na entrada, julgada `CONSISTENT`; nenhum evento reconstruído, ao contrário da execução, que passa o que acabou de gravar |

A regra confere o escopo, o stable igual aos digests, o vínculo e o `PROMOTED` do recibo, a concordância e a presença do `COMPLETED`, e o watermark sem regressão. O veredito determinístico continua do caso de uso (D3, D4).

Portas, todas existentes: `UnitStates.read` e `write`; `TerminalReceipts.read`, `history` e `evidence`; `ImageRegistry.read_stable`; `ReleaseRecords.release`. A finalização nunca chama `record`, `create`, `write_stable` nem `Clock.now`.

**Lacuna da regra e menor alteração proposta (CO-02, não feita aqui).** Numa operação `promote`, `states_after_success` remove qualquer hold sem conferir causa, operação ou `pending`, e trata um membro sem hold como recém-promovido. Na execução normal isso basta, porque os holds são os `WRITE_IN_PROGRESS` que ela acabou de gravar; na reconciliação, não.

A proposta é que a regra recuse (`ValueError`) quando algum membro não estiver nem num hold da própria operação para a release, com causa da lista acima, nem já final para a release. Não há argumento novo nem mudança de retorno, e a execução normal continua aceita. A alternativa é conferir só no caso de uso, como a §5.1 faz para o evento (decisão 3). Uma recusa da regra antes da primeira escrita deixa a unidade em `CONFLICT`, sem escrita, e para a invocação.

**Mudanças de interface.** Nenhuma em portas, modelos ou assinaturas. O relatório usa os campos atuais de `UnitReconciliation`, com o rótulo `state:<artefato>`, o mesmo do `UnitReport`.

Na implementação mudam:
- o texto da CL-05A: §3, nas regras e portas da reconciliação, e §5.3, no `repair` e em `PROMOTED_INCOMPLETE`;
- a linha de `PROMOTED_INCOMPLETE` da §4.4 e a D6 da §8 deste documento;
- os testes que fixam a restrição no `repair`, encontrados por leitura:
  - em `test_g2_evidence.py`: `test_consistent_evidence_never_releases_the_holds_of_promoted_incomplete`, o caso de hold próprio de `test_complete_keeps_distinct_member_digests_and_the_other_guards` e a variante `CONSISTENT` de `test_own_holds_on_a_receipt_bound_to_its_release_stay_promoted_incomplete`;
  - em `test_g2_event_repair.py`: o subteste com holds de `test_an_identical_event_already_stored_is_never_written_again` e o de `test_a_second_invocation_is_idempotent`.

Esses testes passam a conferir em `inspect`, e o `repair` ganha teste próprio.

**Critérios de aceite da implementação:**
1. D6b e as decisões abaixo registradas pelo owner antes do código. A alteração da CO-02, se escolhida, é feita e revisada na frente do Codex.
2. Arquivos e testes registrados antes do código. Portas, modelos, `PlanPromotion`, `ExecutePromotion`, a §5.1 e o catálogo com os 77 IDs ficam inalterados, conferido por AST.
3. Cada causa da tabela, cada composição e cada condição de admissão têm teste, em `inspect` e em `repair`, com zero escritas nas recusas.
4. Cada linha da matriz de falhas tem teste que separa tentado, confirmado, observado, classe e parada, e os cenários do Kiro, depois de aprovados, são mapeados para testes.
5. Uma unidade cujo evento o G2.2A gravou numa invocação só é finalizada numa invocação seguinte.
6. Idempotência: a segunda invocação não escreve; a unidade parcialmente finalizada recebe só o membro que falta; o membro final nunca é reescrito.
7. O `inspect` não escreve em nenhum arranjo, e o G2.2B não grava recibo, evento, stable nem registry.
8. A suíte completa fica verde em 3.12 e 3.15, com 0 skips, também com o pacote instalado fora da raiz.

**Fora:**
- AWS e adapters reais, HOM, recovery operacional, bootstrap e o agregado;
- nova promoção ou assinatura, alteração de recibos e política nova depois de `FAILED`;
- o sucesso do `resume` pendente, D5 e D8 em geral, e a reformulação do relatório para violações de tipo de porta.

Os fakes não comprovam S3, ECR, paginação, IAM, retenção, versionamento nem exclusão operacional, e a leitura não é snapshot. Sem compare-and-swap, a releitura da condição 7 estreita a janela de outro escritor, mas não a fecha (G1).

**Decisões do owner:**
1. autorizar a D6b como G2.2B, só em DEV e offline;
2. incluir `INCOMPLETE_OPERATION` do LC-34 entre as causas (recomendado) ou só `WRITE_IN_PROGRESS`;
3. pôr a elegibilidade do hold na CO-02 (recomendado) ou só no caso de uso;
4. exigir o evento consistente na entrada (recomendado) ou permitir a composição com o G2.2A;
5. exigir a releitura antes da escrita, com `CONFLICT` e parada quando ela diverge;
6. nenhuma compensação depois de falha parcial (recomendado) ou um re-hold explícito do par;
7. adotar a parada proposta para as escritas de estado.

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
- **D6. Decidida em parte (2026-10-20).** D6a, gravar o evento terminal ausente: autorizada como G2.2A (§5.1), só offline. D6b, liberar holds: não autorizada (§5.2).
- **D7. Não autorizada.** Qualquer mudança na admissão do `ExecutePromotion`, inclusive recusar um `op_id` que já tenha evidência sem hold nem recibo.
- **D8. Pendente.** Layout de chaves na AWS, versionamento, retenção, proibição de apagar evidência, permissões e IAM. São requisitos ainda não demonstrados (§3), não garantias provadas pelo fake. Decidem: V2-02 e KI-04, com o owner.

## 9. Fora do G2

O sucesso de um `resume` manual com `op_id` novo sobre os holds de uma operação `PROMOTED` incompleta é questão separada e continua **em aberto**. Ela tem sondagem do autor, ainda sem teste permanente aprovado. O G2 não a decide: a leitura de evidências poderia, no futuro, informar essa política, mas não a substitui. O sucesso da operação nova não repara a evidência da anterior.
