# Contrato mínimo de leitura de evidências derivadas (G2)

| Informação | Valor |
| --- | --- |
| Data | 2026-10-19 |
| Tarefa | G2: contrato. A implementação não está autorizada |
| Base | `23bd308`, com o I1 encerrado no escopo local simulado; portas da CL-04 em `src/distroless_factory/lifecycle/ports.py`; [CL-05A](contrato-casos-de-uso-cl-05.md) §4, §5.3, §6 (G2) e §8 |
| Fontes | ADR-0011 A.3 e D-TERMINAL; `A2-20` do [catálogo](catalogo-cenarios-falha.md), variante `completed.json` × `failed.json`; [KI-03](modelo-referencia-s3-premissas.md), premissas 1, 2, 3, 5 e 7 |
| Estado | **PROPOSTA.** Nada aqui está implementado |

Marcas: **[E]** estabelecido, com a fonte; **[C]** esclarecimento compatível; **[P]** proposta que exige decisão (§8); **[A]** adiado.

## 1. O que G2 não muda [E]

- O recibo terminal é o único árbitro do resultado de (ambiente, unidade, operação). A evidência derivada nunca decide (D-TERMINAL; `model.py`).
- Ler evidências não autoriza, sozinho, liberar hold nem gravar nada (CL-05A §5.3, restrição do I1).
- Nenhum `TerminalStatus` novo, nenhuma regra da CO-02 alterada, e `record` continua como está.
- Uma chamada de porta continua terminando de quatro formas: resultado confirmado, `AccessDenied`, `RecordConflict` ou `RecordIntegrityError`, e `Indeterminate`.

## 2. Extensão de interface

### 2.1 Porta e assinatura [P]

A menor extensão é um método de leitura na porta que já grava a evidência (CL-05A §6, G2):

```python
class TerminalReceipts(Protocol):
    def evidence(self, environment: Environment, unit: UnitId,
                 op_id: OperationId) -> tuple[DerivedEvidence, ...]:
        """Every derived event of ``unit`` in one v2 operation, of every kind.

        Complete or ``Indeterminate``: an empty tuple is confirmed absence. A record
        that cannot be read, or that does not bind its own key, raises
        ``RecordIntegrityError``. Events never decide an outcome.
        """
```

Nenhuma outra porta, modelo ou regra muda. A alteração é da CL-04 (integrador) e depende de autorização (D1).

### 2.2 Chave e escopo da consulta [C]

Uma evidência é create-once por (ambiente, unidade, `op_id`, tipo). Isso explicita as "mesmas chaves do recibo" do §4 da CL-05A, acrescidas do tipo, como já mostram a variante do `A2-20` (`completed.json` e `failed.json` são chaves distintas) e os fakes do I1.

| Dimensão | Na consulta | Como entra |
| --- | --- | --- |
| ambiente | parâmetro | cada ambiente é um espaço de chaves próprio |
| unidade | parâmetro | — |
| operação | parâmetro `op_id` | ação, run e attempt compõem o `op_id` |
| produtor e release | não | campo de cada registro, comparado ao recibo. Uma release diferente sob a mesma chave é contradição, nunca filtro |
| tipo | não | todos os tipos são devolvidos |

O `op_id` fixa uma única release (identidade congelada). Filtrar por release ou por tipo esconderia justamente o registro contraditório. O primeiro incremento lê só DEV.

### 2.3 Resultado completo [C]

Uma chamada que retorna é completa:
- devolve todo registro existente sob a chave, de cada tipo de `EvidenceKind`, e nenhum outro;
- traz no máximo um registro por tipo, na ordem de `EvidenceKind`;
- a ausência de um tipo na tupla é ausência confirmada desse tipo.

O adapter só retorna depois de enumerar o espaço de chaves inteiro e de ler e validar cada registro encontrado; caso contrário, levanta `Indeterminate`. A completude vale para o fim daquela enumeração. Não forma snapshot com outras chamadas (recibo, histórico, estados e stable), e o fato de a resposta ser uma tupla não promete atomicidade entre registros (§3).

### 2.4 Representações [C]

| Situação | Representação |
| --- | --- |
| ausência confirmada | `()` |
| conjunto incompleto | nunca devolvido: `Indeterminate` |
| registro ilegível; conteúdo que não corresponde à própria chave; dois registros para a mesma chave; registro fora do espaço de chaves | `RecordIntegrityError` |
| registro válido que contradiz o recibo | devolvido; a reconciliação classifica `CONFLICT` (§4) |
| acesso negado | `AccessDenied`, nunca ausência |
| leitura que não conclui | `Indeterminate`, nunca ausência nem resultado |

O adapter nunca descarta em silêncio um registro de outra operação, unidade, ambiente ou release encontrado sob a chave. Ou levanta `RecordIntegrityError`, ou devolve o registro para que a reconciliação o classifique.

## 3. Garantias, executor e adapters

- **Sem snapshot transacional.** Recibo, histórico, evidência, estados e stable são lidos em chamadas separadas. A classificação vale para aquele momento:
  - dentro da trava do destino (G1), nenhum outro escritor deveria agir;
  - uma inspeção fora da trava é um relatório pontual;
  - qualquer escrita futura relê tudo sob a trava, imediatamente antes de escrever.
- **Ordem na reconciliação [C]:** estados (varredura), recibo, histórico, evidência e stable. A evidência só é validada contra um recibo já lido.
- **Executor (G1):** o executor confiável roda o reparo dentro da trava, com a identidade de execução da V2 e com permissão de listar e ler o escopo de evidências. Sem permissão de listagem, o S3 responde 403 para uma chave inexistente; isso é `AccessDenied`, nunca ausência (KI-03 §3).
- **Premissas do adapter real [A].** A conformidade é da V2-02 e do KI-04, não deste contrato:
  - um objeto por chave, gravado create-once com `If-None-Match` (KI-03 §1);
  - paginação completa, sem resposta parcial silenciosa (KI-03 §7);
  - 403 nunca é ausência (KI-03 §3);
  - versionamento `Enabled` e evidência nunca apagada. Sem isso, um registro apagado é indistinguível de ausência, e "ausência confirmada" passa a significar apenas "nenhuma versão corrente" (KI-03 §2 e §5; a premissa sobre o delete marker continua não verificada);
  - conteúdo lido, validado e ligado à própria chave;
  - timeout, throttling ou 5xx depois das tentativas viram `Indeterminate`.

## 4. Reconciliação com G2

### 4.1 Vínculo de cada evidência com o recibo

Para o recibo `R` de (ambiente, unidade, `op_id`) e a tupla `E` lida:
- **[E]** todo evento concorda com `R` (`DerivedEvidence.agrees_with`): mesma unidade, `op_id`, ambiente e release, e tipo `STARTED` ou `R.evidence`;
- **[P, D3]** o evento do tipo `R.evidence` é o determinístico do §4 da CL-05A, ou seja, `DerivedEvidence(R.evidence, R.unit, R.op_id, R.environment, R.release, R.completed_at)`. Um evento desse tipo com outro `recorded_at` é contradição;
- **[C]** sem recibo, um evento `COMPLETED` ou `FAILED` é contradição, porque o A.3 grava a evidência depois do recibo;
- **[P, D3]** a V2 não emite `STARTED` (§4 da CL-05A). Com recibo, um `STARTED` só conta como concordante, como diz o modelo, e nunca completa nada. Sem recibo, também é contradição.

O veredito é um tipo do caso de uso, não do modelo:

| Veredito | Quando |
| --- | --- |
| `CONSISTENT` | há recibo, todos os eventos concordam, e o determinístico existe |
| `ABSENT` | `E` vazio, ou só um `STARTED` concordante com o recibo |
| `CONTRADICTORY` | algum evento discorda, um evento do tipo de `R` não é o determinístico, ou há evento de qualquer tipo sem recibo |

No I1, o `ExecutePromotion` não grava evento para um recibo `FAILED`, nem para um `PROMOTED` confirmado depois de um erro de porta (`usecases.py`, `_promote`). Esses recibos terão veredito `ABSENT`, e isso não é anomalia.

### 4.2 Outras operações, unidades e ambientes [C]

- Eventos de outra operação da mesma unidade, ou de outro ambiente, estão sob outras chaves e não entram na consulta.
- Um registro devolvido sob a chave que nomeia outra operação, unidade ou ambiente deveria ser barrado pelo adapter como `RecordIntegrityError`. A reconciliação confere de novo e, se ele chegar, classifica `CONFLICT`.
- G2 não detecta o mesmo `op_id` usado em outro ambiente: isso é da admissão do `ExecutePromotion` (C2).

### 4.3 O que a reconciliação confere além da evidência [E, já no I1]

- **Recibo:** confirmado, coerente com o histórico (nunca dois recibos diferentes na mesma chave) e ligado à release e ao ambiente.
- **Stable:** o `read_stable` atual é igual aos digests do recibo em todos os membros.
- **Holds:** só da própria operação (mesmos `operation` e `pending`). Um hold de outra operação, da V1 ou de pausa impede concluir.
- **Estado posterior:** `current` ou watermark numa release posterior, ou de outro produtor, impede concluir e nunca recebe estado antigo.
- **Watermark:** sem regressão (`states_after_success`).
- **Escopo:** ação `promote` e ambiente DEV; no reparo, também o contexto do executor.

### 4.4 Classes no primeiro incremento [P, D2]

| Fatos | Classe | Veredito |
| --- | --- | --- |
| `PROMOTED`, estados finais (sem hold, `current` e digest da release), stable igual aos digests, veredito `CONSISTENT` | `COMPLETE` (nova) | `CONSISTENT` |
| os mesmos fatos com veredito `ABSENT` | `PROMOTED_UNVERIFIED`: evidência lida e ausente | `ABSENT` |
| `PROMOTED` com holds da operação | `PROMOTED_INCOMPLETE`, holds mantidos | o lido, se não for `CONTRADICTORY` |
| `FAILED` confirmado | `FAILED` | o lido, se não for `CONTRADICTORY` |
| holds da operação, sem recibo | `INCOMPLETE` | `ABSENT` |
| nenhum hold e nenhum recibo | `NOT_STARTED` | `ABSENT` |
| veredito `CONTRADICTORY`, ou `RecordIntegrityError` na leitura | `CONFLICT` | — |
| `AccessDenied` ou `Indeterminate` na leitura | `INDETERMINATE` | — |
| estado que avançou além da release | a proposta do I1 segue pendente (D5); nunca `COMPLETE` | o lido |

As linhas de `CONFLICT` e `INDETERMINATE` prevalecem sobre as demais. `COMPLETE` é só classificação: não cria autoridade, não altera o recibo e não autoriza escrita. O veredito vai no relatório de cada unidade (`UnitReconciliation`), num campo novo.

## 5. Reparo: o que fica fora [A]

No primeiro incremento, o `repair` continua o do I1: só o re-hold conservador de um `FAILED`. Ficam fora:
- gravar o evento determinístico ausente;
- liberar holds, mesmo com veredito `CONSISTENT`;
- emitir `STARTED`;
- execução HOM, recovery operacional, agregado persistido (G3), nova política depois de `FAILED` (P1), bootstrap e qualquer decisão sobre `resume`.

Condições propostas para um incremento posterior (D6, não autorizado):
- **gravar o evento ausente:** recibo confirmado, veredito `ABSENT` vindo de uma leitura completa sob a trava, e contexto do executor. Grava-se o evento determinístico, relê-se a evidência e exige-se `CONSISTENT`; `RecordConflict` leva a `CONFLICT`;
- **liberar holds:** veredito `CONSISTENT`, stable confirmado, holds só da operação, nenhum estado que avançou, watermark sem regressão; só então `states_after_success`, com cada escrita confirmada e, em caso de falha, holds mantidos ou conservadores.

## 6. Primeiro incremento (G2.1)

**Escopo:**
- o método da §2.1 na porta;
- os fakes;
- a leitura e a classificação na `ReconcileOperation` em DEV.

`PlanPromotion`, `ExecutePromotion` e as escritas do `repair` não mudam.

**Caminhos de escrita, quando autorizado:** `src/distroless_factory/lifecycle/ports.py` (só o método), `tests/unit/lifecycle/usecase_fakes.py`, `src/distroless_factory/lifecycle/usecases.py` (só a reconciliação), `tests/unit/lifecycle/test_usecases.py`, e para o estado a CL-05A (§5.3, §6, §8 e §9) e o quadro.

**Testes:**

| # | Arranjo | Esperado |
| --- | --- | --- |
| 1 | `PROMOTED`, estados finais, stable igual, evento determinístico | `COMPLETE` e `CONSISTENT`; nenhuma escrita em `inspect` nem em `repair` |
| 2 | os mesmos fatos sem evento | `PROMOTED_UNVERIFIED` e `ABSENT`; nunca `COMPLETE` |
| 3 | evento `FAILED` com recibo `PROMOTED`; `COMPLETED` com outra release; `COMPLETED` com `recorded_at` diferente; `COMPLETED` com recibo `FAILED`; `COMPLETED` sem recibo | `CONFLICT` em todos; recibo intacto |
| 4 | registro sob a chave que nomeia outra operação, unidade ou ambiente; eventos guardados sob outro `op_id` da mesma unidade, ou em HOM com o mesmo `op_id` | o primeiro dá `CONFLICT`; os demais não são lidos e não mudam a classe; o registro de chamadas mostra só a chave consultada |
| 5 | `AccessDenied` na leitura da evidência | `INDETERMINATE`, nunca `ABSENT`; nenhuma escrita |
| 6 | `Indeterminate` na leitura da evidência | `INDETERMINATE`; nenhuma escrita |
| 7 | `RecordIntegrityError` na leitura | `CONFLICT` |
| 8 | evidência `CONSISTENT`, mas o estado avançou para uma release posterior ou um watermark mais novo | nunca `COMPLETE`; nenhuma escrita nem replay; classe conforme D5 |
| 9 | `PROMOTED_INCOMPLETE` com evidência `CONSISTENT` | classe mantida e holds mantidos: a evidência sozinha não autoriza liberar |
| 10 | qualquer caso, nos dois modos | nenhum `create` nem `record`; recibos inalterados; um `FAILED` nunca aparece como `PROMOTED` ou `COMPLETE` |
| 11 | `inspect` em todos os casos acima | o registro de chamadas não tem nenhuma escrita |
| 12 | conformidade do fake | todos os tipos guardados para a chave, na ordem de `EvidenceKind`; `()` sem registro; erro injetável por chamada; nenhum filtro por release ou tipo |

**Critérios de aceite:**
1. D1 autorizada antes de tocar `ports.py`.
2. Exatamente um método novo em `TerminalReceipts`, com a assinatura da §2.1. Nenhuma outra mudança em portas, modelos ou regras; a CO-02 continua intacta, e `tests/architecture` segue verde.
3. Os fakes implementam o `Protocol` (verificado com `isinstance`).
4. A reconciliação lê a evidência só pela porta, para cada (operação, unidade) classificada, e classifica exatamente pela §4.4.
5. Nenhuma escrita nova: `inspect` não escreve, e o `repair` continua o do I1.
6. Os testes 1 a 12 passam. A suíte completa fica verde em 3.12 e 3.15, com 0 skips, também com o pacote instalado fora da raiz.
7. A CL-05A e o quadro registram o estado. Nada de AWS nem de adapter real.

## 7. Camadas

| Camada | Responsável | No G2.1 |
| --- | --- | --- |
| Contrato de leitura (porta) | CL-04, integrador | define o método e a semântica (§2) |
| Classificação da reconciliação | CL-05B, integrador | `COMPLETE` e o veredito (§4) |
| Autorização de reparo | owner | nada novo (§5) |
| Conformidade do adapter real | V2-02 e KI-04 | fora; só as premissas (§3) |

## 8. Decisões pendentes

- **D1.** Autorizar a mudança de interface da CL-04 (o método da §2.1) e a implementação do G2.1. Decide: owner.
- **D2.** Nome das classes. Recomendado: `COMPLETE` nova, e `PROMOTED_UNVERIFIED` passando a significar "evidência lida e ausente". Alternativa: uma classe nova para a ausência, mantendo `PROMOTED_UNVERIFIED` só para o caso sem leitura.
- **D3.** Rigor do vínculo: exigir o evento determinístico, de modo que um `recorded_at` diferente seja contradição, e tratar um `STARTED` sem recibo como contradição. Recomendado: sim para os dois, pelo §4 da CL-05A.
- **D4.** Onde fica o veredito. Recomendado para o G2.1: no caso de uso, usando `agrees_with` e a igualdade com o evento determinístico. Alternativa: uma regra pura nova na CO-02, a cargo do Codex.
- **D5.** Classe da operação legitimamente superada. É a proposta pendente do I1, e o G2.1 não a decide.
- **D6.** Autorização futura para gravar o evento ausente e para liberar holds (condições na §5).
- **D7.** Se a admissão do `ExecutePromotion` deve também recusar um `op_id` que já tenha evidência sem hold nem recibo. Isso altera o I1 e fica fora do G2.1.
- **D8.** Disposição das chaves e premissas do adapter: versionamento, proibição de apagar evidência, permissões. Decidem: V2-02 e KI-04, com o owner.

## 9. Fora do G2

O sucesso de um `resume` manual com `op_id` novo sobre os holds de uma operação `PROMOTED` incompleta é questão separada e continua **em aberto**. Ela tem sondagem do autor, ainda sem teste permanente aprovado. O G2 não a decide: a leitura de evidências poderia, no futuro, informar essa política, mas não a substitui. O sucesso da operação nova não repara a evidência da anterior.
