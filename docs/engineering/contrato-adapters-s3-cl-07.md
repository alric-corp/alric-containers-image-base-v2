# Contrato CL-07 — adapters S3 de `UnitStates` (A) e `ReleaseRecords` (B)

| Informação | Valor |
| --- | --- |
| Data | 2026-10-23 |
| Estado | **A (`UnitStates`): IMPLEMENTADA pela CO-03 (`45f6dd3`) e INTEGRADA (`c69d75f`); reforço de testes integrado (`bd0a24d`).** B (`ReleaseRecords`): OBSOLETA desde 2026-10-23, quando o owner destruiu os recursos AWS da V1 e, com eles, o layout que o esboço lia; a V2 terá registros de release próprios, num contrato da fase AWS |
| Base de implementação | `v2-00/claude-foundation`: o commit que adiciona este documento, filho do merge da CL-06 (`bd3c260`); ver CO-03 no [`tarefas-v2-00.md`](tarefas-v2-00.md) |
| Regras herdadas | [`contrato-evidencias-g2.md`](contrato-evidencias-g2.md) §8.1: item 1 (transporte: uma requisição por chamada, sem tentativa, `StorageError`/`ResponseLost`, nenhuma outra exceção), item 2 (JSON canônico, leitura estrita, textos só de valores escalares Unicode, inteiros), item 6 (matriz, as quatro formas, relato, defeito que propaga) e item 8 (ponte sobre o KI-04, dublê roteirizado). O que este documento não diz, vale como lá |
| Responsáveis | contrato e portas: Claude; implementação e testes: Codex (CO-03); cenários adversariais e aceite: Kiro (KI-06; a KI-05 foi cancelada) |
| Gate de aceite | um só, na integração (§A.9): defeito material bloqueia; observação editorial vai para o backlog |

Objetivo: a segunda porta persistida da V2. Com `S3TerminalReceipts` (CL-06) e `S3UnitStates`, o `ExecutePromotion` DEV e a reconciliação passam a gravar recibos, evidências **e estados** por um transporte de armazenamento, o que fecha a persistência que a demonstração DEV exige (roadmap, M1). `ImageRegistry`, `ArtifactVerifier`, `PolicyProvider` e `Clock` têm contratos próprios, depois.

## A. `S3UnitStates`

### A.1 Porta e fatia

- Porta: `UnitStates.read(environment, artifact) -> ArtifactState | None` e `UnitStates.write(state) -> None` ([`ports.py`](../../src/distroless_factory/lifecycle/ports.py)). Registro **mutável**, último escritor vence, **sem compare-and-swap**; o chamador escreve só dentro da trava global do destino (G1) e grava holds antes de qualquer escrita no registry. Nada aqui é create-once.
- Transporte interno (`Protocol` em `s3_states.py`, não porta do lifecycle), com as exceções já definidas em `s3_receipts.py` (`StorageError`, `ResponseLost`), importadas, não duplicadas:

```python
class StateTransport(Protocol):
    """Storage operations on logical keys (``v2/...``); one request per call, never retried."""

    def put(self, key: str, body: bytes) -> str | None:
        """Unconditional PutObject; the version id the store returned, if any."""

    def get(self, key: str) -> bytes:
        """GetObject of the current version; an absent key is StorageError(404, 'NoSuchKey')."""
```

- O adapter implementa a porta com as assinaturas dela:

```python
class S3UnitStates:
    """UnitStates over an injected StateTransport (CL-07 §A)."""

    def __init__(self, transport: StateTransport) -> None: ...
    def read(self, environment: Environment, artifact: str) -> ArtifactState | None: ...
    def write(self, state: ArtifactState) -> None: ...
```

| Método | Escritas | Leituras |
| --- | --- | --- |
| `read` | nenhuma | uma (`get`) |
| `write` | exatamente uma (`put`, sem condição) | uma releitura (`get`) depois da escrita aceita |

Nenhum método apaga, lista versões, grava metadados, repete uma operação ou lê por `versionId`. Uma releitura divergente não é desfeita: o adapter relata e o caso de uso trata.

### A.2 Chave

```text
v2/<ENV>/state/<artifact>.json
```

Por exemplo, `v2/DEV/state/go1-26.json`.

- `<ENV>` é o valor de `Environment`; `<artifact>` é um nome do catálogo (16 artefatos; `ArtifactState` já recusa outro). Grafia canônica: `read` e `write` montam a chave a partir dos tipos; nenhum segmento é interpretado de volta.
- **Chave × conteúdo:** `environment` e `artifact` do documento iguais aos da chave; diferença é `RecordIntegrityError` na leitura. Na escrita, a chave vem do próprio `state`.
- **Sem nome de bucket:** só chaves lógicas sob `v2/`; o transporte resolve conta, região, bucket e prefixo (D8g).
- **Compatibilidade com a V1 (§8.1, item 7):** o adapter não lê nem grava `state/<fw>.json` da V1. Nenhuma migração é pressuposta: o estado inicial da V2 é a ausência, e adotar um `stable` existente sem estado continua operação explícita do cutover (D-BOOT).
- **Imutabilidade (D8h):** a política que recusa `PutObject` sem `If-None-Match` **não** pode cobrir `v2/*/state/*`, que é mutável por desenho; a exclusão continua proibida, e o versionamento `Enabled` guarda o histórico de cada chave. Layout lógico; não aprovado para implantação.

### A.3 Documento (`schema_version` 1)

Um documento JSON fechado por chave, com as regras do §8.1, item 2 (bytes ASCII, chaves ordenadas em todo nível, separadores `,` e `:`, escapes, textos só de valores escalares Unicode, inteiros sem booleano, leitura estrita com reserialização igual aos bytes lidos). Não há instantes.

| Campo | JSON | Valor |
| --- | --- | --- |
| `record` | texto | `artifact-state` |
| `schema_version` | inteiro | `1` |
| `environment` | texto | valor do enum |
| `artifact` | texto | nome do catálogo |
| `current` | objeto ou `null` | `{"producer": {"owner_id", "repository", "repository_id"}, "release_id"}`, lido por `ProducerIdentity`, `ReleaseId.parse` e `ReleaseRef` |
| `digest` | texto ou `null` | `sha256:` + 64 hex; `null` exatamente quando `current` é `null` (invariante do modelo) |
| `watermark` | objeto ou `null` | a `ReleaseRef` de `Watermark.release`, no mesmo formato de `current` |
| `hold` | objeto ou `null` | `{"cause": valor de HoldCause, "detail": texto, "pending": ref ou null, "operation": str de OperationId ou null}` |

- Oito campos, todos obrigatórios, nenhum a mais. `held` é derivado e não é gravado. Os campos `updated_at`, `event_key` e `reason` do estado da V1 **não** existem aqui: a procedência fica no histórico de versões da chave e nos recibos.
- `hold.pending` e `hold.operation` nulos são válidos (hold gravado pela V1 ou sem operação v2); `detail` é texto não vazio (modelo).
- **Leitura estrita:** cada forma inválida do §8.1, item 2, mais: `digest` sem `current` ou vice-versa, `cause` fora de `HoldCause`, `operation` que `OperationId.parse` recusa, `release_id` fora da grafia canônica, campo a mais ou ausente em qualquer nível. Sempre `RecordIntegrityError`, nunca normalização.
- **Entrada:** `write` recusa com `ValueError`, antes de qualquer chamada ao transporte, um valor que não é `ArtifactState` ou um texto com ponto de código substituto (item 2). O modelo já garante o resto na construção.

**Vetores** (bytes exatos, sem quebra de linha final; produtor sintético `factory/v2`, 101, 10). S1 é o hold de escrita sobre um estado vazio de `go1-26` em DEV (346 bytes, SHA-256 `6b116c4b1b72583ad0dcef9e274ff405b7fbf7d3da656bca3f90b0691918d7b3`):

```text
{"artifact":"go1-26","current":null,"digest":null,"environment":"DEV","hold":{"cause":"WRITE_IN_PROGRESS","detail":"stable write in progress","operation":"op-promote-r200-a1","pending":{"producer":{"owner_id":10,"repository":"factory/v2","repository_id":101},"release_id":"r100-a1"}},"record":"artifact-state","schema_version":1,"watermark":null}
```

S2 é o estado final de `go1-26` em DEV depois da promoção de `r100-a1` (399 bytes, SHA-256 `dcc7b6f3a9ed74332cb0a7307b38d848afb9c670543953b07708794623e83967`):

```text
{"artifact":"go1-26","current":{"producer":{"owner_id":10,"repository":"factory/v2","repository_id":101},"release_id":"r100-a1"},"digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","environment":"DEV","hold":null,"record":"artifact-state","schema_version":1,"watermark":{"producer":{"owner_id":10,"repository":"factory/v2","repository_id":101},"release_id":"r100-a1"}}
```

S3 é `python3-13` em HOM depois de um recovery para `r100-a1`, com watermark em `r150-a2`, hold `POST_RECOVERY` sem release pendente e `detail` fora do ASCII (537 bytes, SHA-256 `4a8da980a80c476d4fc3bf96fade5b1520c4e3cb7e74065cb5d67e09cdf4f7d5`):

```text
{"artifact":"python3-13","current":{"producer":{"owner_id":10,"repository":"factory/v2","repository_id":101},"release_id":"r100-a1"},"digest":"sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","environment":"HOM","hold":{"cause":"POST_RECOVERY","detail":"recovery r100-a1: operador confirmou a regress\u00e3o","operation":"op-recover-r300-a1","pending":null},"record":"artifact-state","schema_version":1,"watermark":{"producer":{"owner_id":10,"repository":"factory/v2","repository_id":101},"release_id":"r150-a2"}}
```

### A.4 Leitura

`read(environment, artifact)`: um `get` da chave.

| Resposta do transporte | Resultado da porta |
| --- | --- |
| bytes | documento decodificado (item 2) e conferido contra a chave; inválido ou ligado a outra chave é `RecordIntegrityError` |
| `StorageError` 404 `NoSuchKey` | `None`: ausência confirmada |
| `StorageError` 403, qualquer código | `AccessDenied`, nunca ausência |
| `StorageError` 404 `NoSuchBucket`; 5xx; outro status ou código; `ResponseLost`; retorno que não é `bytes` | `Indeterminate`, com a condição identificada |
| exceção que não é `StorageError` nem `ResponseLost` | propaga sem tradução (defeito) |

- **Limitação declarada:** o `GetObject` da versão corrente responde 404 `NoSuchKey` tanto para a chave nunca gravada quanto para uma chave cuja versão corrente é um marcador de exclusão (KI-03 §3). O adapter não distingue os dois e devolve `None`. É aceitável porque a exclusão sob `v2/*` é proibida (D8h) e porque um estado ausente leva o lifecycle a recusar a adoção de um `stable` sem estado, nunca a promover. A distinção por listagem de versões fica para a validação hospedada, se D8h não bastar.
- Nunca lê por `versionId`, nunca lista, nunca escolhe entre versões.

### A.5 Escrita

`write(state)`, nesta ordem:

1. **Serialização:** `ValueError` para entrada que não se serializa (A.3), antes de qualquer chamada ao transporte.
2. **Escrita:** um `put` sem condição. Aceita, segue para o passo 3.
   - `StorageError` 403: `AccessDenied` (a escrita não ocorreu).
   - 404 `NoSuchBucket`, 5xx, 3xx, outro 4xx (inclusive 412 e 409, que não têm linha própria numa escrita sem condição), `ResponseLost`, retorno de tipo inválido: `Indeterminate`, "a escrita pode ter ocorrido". Sem releitura dentro da chamada.
3. **Releitura:** um `get` da chave.
   - bytes iguais aos gravados: confirmado; a chamada retorna `None`.
   - bytes diferentes: `RecordIntegrityError`, com `write_accepted=True` e o `versionId` devolvido: outro escritor sobrescreveu o estado depois desta escrita, o que viola a exclusão (G1). Sem compensação: o objeto fica como está, e o caso de uso trata o erro como falha de porta.
   - 404 `NoSuchKey`: `RecordIntegrityError` com `write_accepted=True`: a escrita aceita sumiu.
   - 403, 5xx, `ResponseLost`, tipo inválido: `Indeterminate` com `write_accepted=True`: a escrita foi aceita, mas não foi confirmada por leitura.

- **Idempotência:** reescrever o mesmo estado é uma escrita normal, que cria uma nova versão idêntica; não há inspeção prévia nem comparação antes de gravar. O caso de uso só escreve quando a regra decide.
- **Sem compensação, sem exclusão, no máximo uma escrita por chamada, nenhuma operação repetida.** Depois de `Indeterminate` ou `AccessDenied`, o `ExecutePromotion` já termina a tentativa com a unidade `UNRESOLVED` e holds conservadores (CL-05A §5.2); a reconciliação relê.
- **Relato:** toda mensagem traz o método, a operação (`put`, `get`), a chave, o status e o código ou a condição do transporte, `write_accepted=` e, depois da escrita aceita, `version_id=`; a exceção do transporte vai em `__cause__`.

### A.6 Matriz resumida

| Operação | Condição | Resultado |
| --- | --- | --- |
| `get` em `read` | 404 `NoSuchKey` | `None` |
| `get` em `read` | bytes inválidos; outra chave no conteúdo | `RecordIntegrityError` |
| `get` depois de `put` aceito | 404 `NoSuchKey`; bytes diferentes | `RecordIntegrityError`, `write_accepted=True` |
| `put` | 403 | `AccessDenied` |
| `get` depois de `put` aceito | 403 | `Indeterminate`, `write_accepted=True` |
| `put` ou `get` | 404 `NoSuchBucket`; 5xx; `ResponseLost`; tipo de retorno inválido; status ou código sem linha própria | `Indeterminate` (fallback do §8.1, item 6) |
| qualquer | exceção fora de `StorageError` e `ResponseLost`; defeito do adapter | propaga sem tradução |

### A.7 Testes

- **Ponte** (`tests/unit/adapters/model_transport.py`, Codex): `ModelTransport` passa a implementar também `StateTransport`: `put(key, body)` é `FakeBucket.put_object(key, body)` sem condição, devolvendo o `versionId` como veio; `get(key)` é `FakeBucket.get_object(key).body`, sem `version_id`, com `S3Error` traduzido para `StorageError(status, code)` e `WriteResponseLost` para `ResponseLost`, como já é. Nada do modelo além dessas operações públicas; nenhum estado na ponte.
- **Dublê** (`scripted_transport.py`, Codex): `ScriptedTransport` ganha `put` e `get`, com as mesmas regras (chamada fora do roteiro falha o teste; `assert_finished`).
- **Bateria comum**, com o fake `States` de `tests/unit/lifecycle/usecase_fakes.py` e com `S3UnitStates` sobre o modelo (`tests/unit/adapters/test_states_port_contract.py`): `isinstance` da porta; `read` sem registro é `None`; `write` seguido de `read` devolve um estado igual; duas escritas, a última vence; ambientes e artefatos vizinhos não se misturam; `AccessDenied` e `Indeterminate` injetados em `read` e em `write` nunca viram ausência nem resultado parcial. Nenhum cenário da bateria exige do fake o que só o armazenamento tem.
- **Cenários só do adapter** (`test_s3_states.py`): os vetores S1–S3 byte a byte e a ida e volta de cada um; cada linha de A.4, A.5 e A.6 sobre o modelo (falhas via `FakeBucket.fail`, inclusive `WriteResponseLost` com e sem efeito) ou, nos retornos malformados, com o dublê; releitura divergente, intercalando um `put_object` do modelo entre o `put` e o `get` (a técnica do `Mock(wraps=...)` com `side_effect`, como na CL-06); releitura 404; releitura 403; versionamento `Suspended` e `Disabled` no modelo (a escrita e a releitura funcionam, e o adapter não olha o `versionId`; o requisito `Enabled` é da D8h); chave × conteúdo; documento inválido em cada forma; `ValueError` antes do transporte, com zero chamadas; contagem exata de operações por método; sonda de efeito na importação (`tests/architecture/test_domain_import.probe`); defeito do transporte que propaga.
- **Caso de uso real sobre os dois adapters S3** (`test_s3_states.py` ou módulo próprio em `tests/unit/adapters/`): `World` de `usecase_fakes` com `ports.states = S3UnitStates(ModelTransport(bucket))` e `ports.receipts = S3TerminalReceipts(ModelTransport(bucket))`, mesmo bucket, `page_size=1`; `plan_promotion` e `execute_promotion` DEV de uma release `(GO, PY)` com: sucesso; falha local em `python3-14` (gate `TRUST` reprovado; `write_stable` com `lost_writes`; `read_stable` indeterminado) sem impedir `go1-26` (LC-48, A2-11, A2-13); `reconcile_operation` em `inspect` e `repair` depois de uma resposta perdida. O relatório, os recibos, os eventos e os estados finais devem ser os mesmos obtidos com os fakes, e o histórico de versões de cada chave `v2/DEV/state/*` deve mostrar a ordem de efeitos do CL-05A §4: hold de cada membro antes da primeira escrita no registry; estados finais depois do recibo.

### A.8 Arquivos (lista exata)

- Novos (Codex): `src/distroless_factory/adapters/state_codec.py`, `src/distroless_factory/adapters/s3_states.py`, `src/distroless_factory/adapters/json_records.py` (helpers comuns de serialização e leitura estrita, extraídos de `receipt_codec.py`: `_require`, `_text`, `_identity`, `_release_payload`/`_parse_release`, `_object`, `_validate_strings`, `_dump`, `_decode`, `_unique_object`, `_reject_constant`; os vetores V1–V3 e todos os testes da CL-06 continuam passando sem mudança de bytes); `tests/unit/adapters/test_state_codec.py`, `test_s3_states.py`, `test_states_port_contract.py`.
- Alterados (Codex): `src/distroless_factory/adapters/receipt_codec.py` (só para importar de `json_records.py`), `tests/unit/adapters/model_transport.py` e `scripted_transport.py` (operações `put` e `get`).
- Intocados: `ports.py`, `model.py`, `identity.py`, `rules.py`, `usecases.py`, `usecase_fakes.py`, `pyproject.toml`, `tests/architecture/**` (a entrada `adapters` já permite `lifecycle`, `datetime`, `json`; `re`, `dataclasses` e `typing` estão em `PURE_STDLIB`), `tests/reference_s3/**` (Kiro), `s3_receipts.py` (a não ser para reexportar nada: as exceções são importadas de lá).

### A.9 Aceite (gate único, na integração)

1. Só os arquivos de A.8; nenhuma dependência de runtime; `src` não importa `tests`.
2. `isinstance(adapter, UnitStates)`; cada método termina só nas quatro formas da porta, com o relato de A.5, salvo o `ValueError` de entrada e o defeito que propaga; nenhum `except Exception`.
3. Vetores S1–S3 byte a byte; cada forma inválida de A.3 como `RecordIntegrityError`.
4. Cada linha de A.4, A.5 e A.6 testada sobre o modelo, pela ponte, ou com o dublê nos retornos malformados; no máximo uma escrita por `write`, nenhuma listagem, nenhuma exclusão.
5. Bateria comum nos dois; o caso de uso DEV real sobre os dois adapters S3 com o mesmo resultado dos fakes (A.7).
6. Suíte completa em 3.12 e 3.15, inclusive com o pacote instalado fora da raiz, 0 falhas e 0 skips; os 524 testes da base `0e11fb6`, 99 deles do adapter de recibos da CL-06, continuam descobertos.
7. Relatório do §10 do acordo, com a lista de observações não bloqueantes do próprio autor. Defeito material (comportamento observável contra este contrato ou a porta) bloqueia; o resto vai para o backlog do roadmap sem nova rodada.

## B. `S3ReleaseRecords` — OBSOLETA (V1 aposentada em 2026-10-23)

> **Obsoleta.** Este esboço lia o release store da V1, destruído com os demais recursos AWS da V1 em 2026-10-23. Fica só como histórico. A porta `ReleaseRecords` passa a ler registros de release gravados pela própria V2, definidos num contrato da fase AWS (roadmap M1-03 e M2-05). A CO-04 prevista abaixo não existe.

Porta só de leitura ([`ports.py`](../../src/distroless_factory/lifecycle/ports.py)): `release_ids(producer)`, `release(ref)`, `approval(ref, environment)`, `v1_promotion(ref)`. No modo sombra e no titular, a V2 lê o release store da V1 como está ([inventário](inventario-contratos-v1.md) §2–§3). O contrato só fica fechado depois que o KI-05 trouxer os documentos reais sanitizados, porque o mapeamento abaixo tem premissas a confirmar.

| Método | Chave V1 | Mapeamento proposto | A confirmar no KI-05 |
| --- | --- | --- | --- |
| `release_ids(producer)` | listagem de `releases/` com delimitador `/` | cada prefixo `releases/<rid>/` cujo `manifest.json` ou `candidate.json` declara `repository` igual ao do produtor | custo da listagem (uma leitura por release?); se `candidate.json` sem `manifest.json` conta como release |
| `release(ref)` | `releases/<rid>/manifest.json` (ou `candidate.json` antes do `DEV_STABLE`) | `Release(ref, source_sha, images)`: `images[fw]` → `ImageCandidate(fw, digest, BuildTag.parse(tag))`, na ordem canônica; `units` só confere | qual documento é a fonte em cada estado; `repository_id`/`owner_id` vêm de `policies/release/signing-identities.json`, não do manifesto (T1) |
| `approval(ref, DEV)` | `candidate.json` com `state=DEV_VALIDATED` | `Approval(ref, DEV, dev_validated_at)` | formato do carimbo; `consumer_results` completos como condição |
| `approval(ref, HOM)` | `manifest.json` com `state=DEV_STABLE` | `Approval(ref, HOM, dev_stable_at)` | idem |
| `v1_promotion(ref)` | `promoted/<rid>.json` | `V1PromotionReceipt(manifest_digest, digests)` | checksum canônico do manifesto (inventário §3) |

- Leitura por `GetObject` corrente, imutável pela política `ImmutableReleaseRecords`; 404 `NoSuchKey` é ausência; a matriz do §8.1, item 6, vale no resto. O documento é lido estritamente, mas **não** reserializado para comparar bytes (o formato é da V1, não da Factory V2); o digest canônico do manifesto (G6) é calculado sobre os bytes lidos, na mesma leitura.
- G4 (cópia do registro para HOM) e G6 (digest na mesma leitura) exigem mudança de porta, do integrador, antes da execução HOM; não entram em B.
- Entrega: CO-04, pelo Codex, depois do KI-05 e da versão fechada deste §B.
