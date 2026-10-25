# Revisão das premissas do modelo de referência S3 (KI-03)

| Informação | Valor |
| --- | --- |
| Tarefa | KI-03 (quadro V2-00) — revisão de premissas; **nenhum transplante** |
| Fonte V1 | `tests/unit/pipeline/release/s3_reference_model.py` @ `87e59b4f2b5a5a55fa3d23da1cfcd76ab516ee0f` (lida só por objetos Git) |
| Documentação AWS | S3 User Guide (conditional writes, versionamento, delete markers, ListObjectsV2, metadados) |
| Regra | Nenhuma sondagem por escrita. Um PUT condicional também é escrita; nada foi executado contra a AWS nesta tarefa |

O modelo de referência (`FakeBucket` + `ReferenceTransport`) é **test-only**: não há
SDK, endpoint nem credencial, e o código de produção nunca o importa. Ele declara
os resultados de servidor que importam ao HGC-04 e a *conformidade* que um adaptador
futuro, aprovado à parte, precisaria cumprir. Esta revisão confronta cada premissa
modelada com o comportamento documentado pela AWS, emite um veredito
(**confirmado** / **divergente** / **não verificado**) e registra o que o
transplante (KI-04, bloqueado) precisará mudar.

> Vereditos "não verificado" marcam pontos que a documentação pública da AWS não
> fixa de forma inequívoca **e** que esta tarefa não pode resolver sem uma leitura
> hospedada (proibida nesta rodada) ou uma escrita de sondagem (proibida sempre).
> Registrados como pendência, não como fato.

## 1. PutObject + `If-None-Match: *` — create-once

- **Linha V1:** `put_object(...)` levanta `S3Error(412, 'PreconditionFailed')` quando há versão corrente não-delete-marker e `if_none_match` está presente; `ReferenceTransport.put_if_absent` mapeia 412 → `PreconditionFailed`, 409 → `TransportError` (retryável, "lost race with a delete"), `OSError` → `WriteResponseLost`.
- **AWS documenta:** escrita condicional com o header `If-None-Match: *` só cria o objeto quando a key não existe; caso exista, falha com **412 Precondition Failed**. Escritas condicionais concorrentes para a mesma key podem retornar **409 (ConditionalRequestConflict)**, e o primeiro a concluir vence. ([conditional-writes](https://docs.aws.amazon.com/AmazonS3/latest/userguide/conditional-writes.html))
- **Veredito:** **confirmado** para 412 e para a semântica "primeiro a concluir vence". O mapeamento 409 → retryável é **confirmado** como classe de erro; o *código* exato (`ConditionalRequestConflict`) é da doc AWS, enquanto o modelo o produz apenas como consequência de um delete concorrente (ramo `409`), o que é uma simplificação.
- **Transplante precisa:** o adaptador real não precisa classificar a causa do 409 — a API expõe **409 (`ConditionalRequestConflict`)** sem garantir um discriminador causal entre conflito de escrita condicional e delete concorrente, de modo que inferir a causa a partir do status/código não é sustentado pela fonte. Preserva-se o erro observado e segue-se o contrato aprovado de tradução/tentativas: o G2 vigente (`docs/engineering/contrato-evidencias-g2.md:662`) já trata o 409 contratado como **`Indeterminate`**, sem releitura. O modelo funde ambos os ramos em "retryável". Deve também exigir `s3:PutObject` e, se o bucket impõe `If-None-Match` por policy, tratar o 403 de policy como erro de configuração, não de corrida.

## 2. PutObject sobre um delete marker corrente

- **Linha V1:** `if if_none_match and versions and not versions[-1]['delete_marker']: raise 412` — ou seja, quando a versão corrente **é** um delete marker, a escrita condicional **tem sucesso**.
- **AWS documenta:** com o versionamento ligado, um DELETE sem versionId insere um **delete marker** que vira a versão corrente; a key deixa de "existir" para uma leitura simples. A escrita condicional `If-None-Match: *` considera a ausência de objeto corrente. ([DeleteMarker](https://docs.aws.amazon.com/AmazonS3/latest/userguide/DeleteMarker.html))
- **Veredito:** **não verificado** com precisão. A doc pública afirma que o delete marker torna a key "ausente" para GET, mas **não** declara em texto explícito que `If-None-Match: *` passa a ter sucesso sobre um delete marker corrente. É plausível e consistente, mas é exatamente o tipo de detalhe que só uma leitura hospedada (estado de versão) ou um teste controlado confirmaria — ambos fora desta rodada.
- **Transplante precisa:** marcar esta premissa como a verificar contra o endpoint real antes de depender dela para recovery (um create-once que "revive" sobre delete marker muda a semântica de custódia). Até lá, o adaptador não deve assumir sucesso sobre delete marker.

## 3. GetObject — 404 vs 403

- **Linha V1:** `get_object` levanta `404 NoSuchKey` quando há `list_permission`, senão `403 AccessDenied`; `ReferenceTransport.get` trata `NoSuchKey`/`NoSuchVersion` como `MissingObject` e **403 nunca como ausência**.
- **AWS documenta:** GET a uma key inexistente retorna **404** somente quando o chamador tem `s3:ListBucket`; sem essa permissão, S3 retorna **403** para não revelar a existência. ([GetObject — Permissions](https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetObject.html))
- **Veredito:** **confirmado**. A invariante "403 nunca é ausência" é crítica e está correta: tratar 403 como "sem objeto" seria fail-open.
- **Transplante precisa:** preservar a invariante tal qual; o adaptador deve exigir `s3:ListBucket` nos prefixos lidos para poder distinguir ausência real, ou tratar 403 como erro duro.

## 4. GetObject por versionId que é delete marker → 405

- **Linha V1:** ao pedir um `version_id` cuja entrada é delete marker, `get_object` levanta `405 MethodNotAllowed`; o transporte trata como `TransportError` (não ausência).
- **AWS documenta:** um GET endereçando a versão que é um delete marker retorna **405 Method Not Allowed** (com `x-amz-delete-marker: true`). ([DeleteMarker — behavior](https://docs.aws.amazon.com/AmazonS3/latest/userguide/DeleteMarker.html))
- **Veredito:** **confirmado**.
- **Transplante precisa:** nada a mudar; apenas garantir que 405 não seja reclassificado como ausência.

## 5. Versionamento suspenso/ausente → versão `null`

- **Linha V1:** com `versioning != 'Enabled'`, o version id é `'null'` e o slot `null` é **substituído** (não versionado); `_pinned()` recusa `'null'` como id que não fixa conteúdo (`TransportError`).
- **AWS documenta:** em bucket não-versionado ou com versionamento suspenso, os objetos recebem o version ID `null`, e um novo PUT na mesma key **sobrescreve** a versão `null`. Só com versionamento **Enabled** cada PUT gera um version ID imutável. ([Versioning](https://docs.aws.amazon.com/AmazonS3/latest/userguide/Versioning.html), [suspended versioning](https://docs.aws.amazon.com/AmazonS3/latest/userguide/VersioningSuspendedBehavior.html))
- **Veredito:** **confirmado**. A premissa "`null` nunca fixa conteúdo" está correta e é a base do `_pinned()`.
- **Transplante precisa:** o adaptador deve **exigir** versionamento `Enabled` no bucket de custódia e falhar fechado se receber `null`; a policy de bucket (`ImmutableReleaseRecords`, inventário §2) já impõe `If-None-Match`, mas o versionamento `Enabled` é premissa adicional a verificar na validação do destino.

## 6. Metadados de usuário — chaves minúsculas, US-ASCII, 2 KB

- **Linha V1:** `put_object` armazena as chaves de metadados em minúsculas; `put_if_absent` recusa (`TransportError`) metadados com chave não-minúscula, valor não-ASCII/não-imprimível, ou soma de bytes > `METADATA_BYTES` (2048).
- **AWS documenta:** metadados de usuário são retornados com as chaves em **minúsculas**; o tamanho total dos metadados de usuário é limitado a **2 KB**; valores devem ser US-ASCII para round-trip previsível. ([UserMetadata](https://docs.aws.amazon.com/AmazonS3/latest/userguide/UsingMetadata.html#UserMetadata))
- **Veredito:** **confirmado** para minúsculas e para o limite de 2 KB. O requisito "US-ASCII" é tratado pela AWS como recomendação de interoperabilidade (não-ASCII pode não fazer round-trip); o modelo o eleva a regra dura, o que é mais conservador — **confirmado como escolha conservadora**, não como obrigação literal da AWS.
- **Transplante precisa:** manter a validação conservadora; documentar que o 2 KB é o teto de metadados **de usuário** (não inclui metadados de sistema).

## 7. ListObjectsV2 — paginação de 1.000 keys

- **Linha V1:** `list_objects_v2` devolve no máximo `page_size` (default 1000) keys por página com `IsTruncated` + token; `ReferenceTransport.keys` pagina até `max_keys` (4096) e levanta `TransportError` se exceder o limite (nunca devolve listagem parcial silenciosa).
- **AWS documenta:** ListObjectsV2 retorna **até 1.000 keys** por resposta, com `IsTruncated` e `NextContinuationToken` para as páginas seguintes. ([ListObjectsV2](https://docs.aws.amazon.com/AmazonS3/latest/API/API_ListObjectsV2.html))
- **Veredito:** **confirmado**. O comportamento "não devolver listagem parcial como se fosse completa" é uma invariante do transporte, não da AWS, e está correta.
- **Transplante precisa:** manter o bound e o erro explícito; o `max_keys=4096` é uma escolha do transporte (custódia pequena) — na V2 deve ser dimensionado ao prefixo real ou substituído por paginação completa.

## 8. Fencing de posse (lease) — fora do modelo

- **Linha V1:** o modelo **não** modela lease/fencing; `ReferenceTransport` só oferece `put_if_absent` (create-once), `get` e `keys`. O inventário §2 e o anexo A.4 do ADR-0011 registram que `leases/<unit_id>.json` **não existe** e que `Store.put` não tem `If-Match`.
- **AWS documenta:** S3 oferece escrita condicional por **`If-Match`/`If-None-Match` sobre ETag do objeto**, não um primitivo de posse de geração. CAS no objeto `state/<fw>.json` valida o ETag daquele objeto, não a posse de um lease (objeto distinto) — ponto já marcado **CORRIGIDO/OPEN** no A.2[8].
- **Veredito:** **divergente** em relação a qualquer expectativa de fencing nativo: a AWS não fornece fencing de posse; só CAS por objeto.
- **Transplante precisa:** KI-04 **não** pode introduzir lease/fencing; o fencing efetivo permanece **OPEN** (ADR-0011 A.4). O transplante do modelo deve preservar essa lacuna explicitamente, não mascará-la com um CAS por objeto que não garante posse.

## 9. ECR `put-image` em voo — fora do modelo S3

- **Linha V1:** o modelo S3 não cobre ECR. O A.2[9] e o inventário §4 registram que `aws ecr put-image` não tem CAS/If-Match; só a serialização global protege a escrita de `stable` em voo.
- **Veredito:** **confirmado** como lacuna conhecida (não é premissa do modelo S3; é fronteira adjacente).
- **Transplante precisa:** nenhuma ação no modelo S3; registrado aqui para que KI-04 não presuma simetria entre S3 (create-once disponível) e ECR (sem fencing).

## Resumo dos vereditos

| # | Premissa | Veredito |
| --- | --- | --- |
| 1 | PutObject + `If-None-Match` → 412/409, primeiro vence | confirmado (409 simplificado) |
| 2 | PUT condicional sobre delete marker tem sucesso | **não verificado** |
| 3 | GET 404 só com ListBucket, senão 403; 403 ≠ ausência | confirmado |
| 4 | GET de versionId delete marker → 405 | confirmado |
| 5 | Versionamento suspenso → `null`, substituível; `null` não fixa | confirmado |
| 6 | Metadados minúsculos, US-ASCII, 2 KB | confirmado (ASCII conservador) |
| 7 | ListObjectsV2 ≤ 1.000/página; sem parcial silenciosa | confirmado |
| 8 | Fencing de posse (lease) | **divergente** (AWS sem fencing nativo; OPEN) |
| 9 | ECR `put-image` sem CAS (fronteira) | confirmado (fora do modelo S3) |

## O que KI-04 (transplante, bloqueado) precisará decidir

1. Não classificar a causa do 409 (a API não garante discriminador causal); preservar o erro observado e seguir o contrato aprovado de tradução/tentativas — 409 contratado como `Indeterminate` no G2 (`docs/engineering/contrato-evidencias-g2.md:662`) (premissa 1).
2. Verificar a premissa 2 (sucesso sobre delete marker) contra o endpoint real **antes** de depender dela para recovery — leitura hospedada, com perfil nomeado, fora desta rodada.
3. Exigir versionamento `Enabled` e `s3:ListBucket` na validação do destino (premissas 3 e 5).
4. Preservar a ausência de fencing nativo como **OPEN**, sem substituí-la por CAS por objeto (premissa 8).
5. Não presumir simetria S3/ECR (premissa 9).

Nenhum transplante foi feito. Nenhuma chamada AWS foi executada.

---

# KI-04 — Modelo de referência S3 offline (implementado)

| Informação | Valor |
| --- | --- |
| Tarefa | KI-04 (autorização delimitada do owner, 2026-10-22) — modelo de referência **test-only**, **sem** adapter de produção |
| Branch | `v2-02/kiro-s3-reference-model`, base `aff58e48a5bdb07893bae661e2f3fdb6385ecd77` |
| Caminho do modelo | `tests/reference_s3/model.py` (+ `__init__.py`, `test_reference_model.py`) |
| Código técnico aceito | `1a782986930c2be23796cf6c264e06763c1b9a1e` (G2.2B) |
| Fonte V1 (referência, não transplante) | `tests/unit/pipeline/release/s3_reference_model.py` @ `87e59b4` (lida só por objetos Git) |
| Divergência de quadro | O quadro V2-00 nomeia KI-04 como "Transplante do modelo S3 para `tests/contracts`". A autorização vigente do owner **substitui** esse caminho: modelo **independente** em `tests/reference_s3/`, **sem** transplante cego. O quadro é do integrador; esta diferença fica registrada, não alterada por mim. |

## 1. Subconjunto modelado (owner §5)

Somente o **primitivo de armazenamento**, nada de aplicação:

- objetos por chave com conteúdo explícito e histórico de versões;
- leitura do objeto corrente e leitura por `versionId`;
- escrita condicional de criação (`If-None-Match: *` → 412 quando há versão corrente viva);
- escrita comum (overwrite) de estado mutável, **sem CAS inventado** (não há `If-Match`);
- listagem por prefixo com paginação (`is_truncated` + token), **nunca** parcial silenciosa;
- cenário versionado com delete marker (revival de criação condicional);
- falhas determinísticas **antes** e **depois** do efeito (`fail(..., after=False/True, when, times)`).

## 2. Relação com o modelo V1 (sem alegação não verificada)

O V1 (`FakeBucket` + `ReferenceTransport`) **acopla** servidor e mapeamento de adapter e **importa** `scripts.pipeline.release.evidence_store` (erros de produção V1). O modelo V2 **não** transplanta isso:

- **separa** o primitivo de armazenamento do mapeamento de erros de porta — o V2 só levanta `S3Error`/`WriteResponseLost`; traduzir para `MissingObject`/`AccessDenied`/etc. é trabalho do **futuro adapter**, ausente de propósito;
- **não** importa nenhum módulo de produção (V1 ou V2); sem `scripts.pipeline.*`, sem `sys.path` para a V1;
- a validação de metadados (minúsculas/ASCII/2 KB) do V1 vivia no *transport*; no V2 o primitivo faz **apenas** o lowercase documentado — tamanho/charset é decisão do adapter (um teste prova que o primitivo **não** aplica o teto de 2 KB);
- preserva a lacuna de fencing (premissa 8) **explícita**, sem mascarar com CAS por objeto.

Nenhuma equivalência comportamental com o V1 é alegada além do que os testes do V2 provam diretamente.

## 3. Semântica do delete marker (owner §7)

Um `delete_object` insere um **delete marker** que vira a versão corrente; a chave passa a **ler como ausente** (404) para o GET simples. Uma criação condicional `If-None-Match: *` sobre uma corrente que é delete marker **tem sucesso** — o teste **expõe** isso, sem a regra artificial "chave usada uma vez, proibida para sempre". Distinção registrada e testada:

- **comportamento do armazenamento:** delete marker ⇒ a chave pode ser recriada;
- **propriedade create-once desejada pela aplicação:** NÃO é garantida só pelo armazenamento;
- **controles externos necessários:** policy/versionamento/retenção (não modelados, não autorizados) para preservar create-once ao longo do tempo.

**Atualização da premissa 2:** a página *conditional-writes* (fonte autorizada) afirma textualmente: *"For buckets with versioning enabled, if there's no current object version with the same name, or if the current object version is a delete marker, the write operation succeeds."* Isso **eleva a premissa 2 de "não verificado" (KI-03) para DOCUMENTADO**. Continua pendente de leitura hospedada apenas a *interação com recovery/custódia*, não a mecânica do PUT condicional em si.

## 4. Modelo × adapter (owner §6)

O modelo é o **primitivo**: devolve a resposta do armazenamento. Ele **não**:

- converte uma precondição recusada em `ALREADY_PRESENT` (a aplicação decide; o 412 carrega a identidade da versão corrente para o adapter comparar, se precisar);
- compara conteúdo idêntico (idempotência é contrato da aplicação);
- mapeia `S3Error` para erros de porta;
- conhece recibo, evidência, release ou stable.

Conectar o modelo ao lifecycle e construir o adapter real ficam **fora** desta entrega.

## 5. Origem de cada comportamento (classificação)

| Comportamento | Origem |
| --- | --- |
| 412 em criação condicional sobre versão corrente viva; "primeiro a concluir vence"; 409 em conflito concorrente | **documentado** (conditional-writes) |
| Sucesso de criação condicional sobre delete marker corrente | **documentado** (conditional-writes; era "não verificado" no KI-03) |
| 404 (com ListBucket) × 403 (sem); 403 ≠ ausência; 405 para versionId delete marker | **documentado** (GetObject/DeleteMarker) |
| `null` sob versionamento suspenso/desabilitado, substituível | **documentado** (Versioning) |
| Lowercase de chaves de metadados | **documentado** (UserMetadata) |
| ≤ 1.000 keys por página, `is_truncated` + token | **documentado** (ListObjectsV2) |
| `ListObjectVersions`: parâmetros `prefix`/`max-keys`/`key-marker`/`version-id-marker`, resposta com `IsTruncated`/`NextKeyMarker`/`NextVersionIdMarker`, versões + delete markers, `IsLatest`, permissão `s3:ListBucketVersions`, `null` para pré-versionamento | **documentado** (API_ListObjectVersions / list-obj-version-enabled-bucket) |
| Ordem modelada da enumeração de versões (chave ascendente; por chave, corrente primeiro e depois mais-nova→mais-antiga); erro `400 InvalidArgument` para marcador não interpretável | **simplificação do modelo** (a referência não fixa a ordem byte a byte; o erro é definido pelo modelo, não é redação AWS verificada) |
| Version-id sintético opaco; faltas `after`/`when`/`times`; `WriteResponseLost.applied` como instrumento de teste | **simplificação do modelo** |
| Não aplicar teto de 2 KB / charset no primitivo (decisão de adapter) | **simplificação do modelo** (fronteira §6) |
| Ausência de fencing de posse nativo | **requisito do futuro adapter** / **OPEN** (premissa 8, divergente) |
| Interação delete-marker-revival × custódia de recovery | **hipótese ainda não comprovada** (exige leitura hospedada) |

Nenhuma simplificação foi convertida em garantia AWS.

## 6. Fontes oficiais utilizadas

- [How to prevent object overwrites with conditional writes](https://docs.aws.amazon.com/AmazonS3/latest/userguide/conditional-writes.html) — lida nesta tarefa; confirma 412/409, "primeiro vence", sucesso sobre delete marker, `s3:PutObject`.
- [ListObjectVersions (API reference)](https://docs.aws.amazon.com/AmazonS3/latest/API/API_ListObjectVersions.html) — lida nesta tarefa (CL-06); fixa `prefix`/`max-keys`/`key-marker`/`version-id-marker`, `IsTruncated`/`NextKeyMarker`/`NextVersionIdMarker`, entradas `Version` + `DeleteMarker` com `IsLatest`/`VersionId`, e a permissão `s3:ListBucketVersions`.
- [Listing objects in a versioning-enabled bucket](https://docs.aws.amazon.com/AmazonS3/latest/userguide/list-obj-version-enabled-bucket.html) — lida nesta tarefa (CL-06); ≤ 1.000 versões por página, continuação por `key-marker`+`version-id-marker`, `null` para objetos pré-versionamento.
- [Amazon S3 — Welcome / Consistency model](https://docs.aws.amazon.com/AmazonS3/latest/userguide/Welcome.html#ConsistencyModel) — autorizada pelo owner (base da ausência de snapshot transacional na listagem).
- Páginas já citadas no KI-03 (GetObject, DeleteMarker, Versioning, UserMetadata, ListObjectsV2).

Nenhuma credencial foi usada; nenhuma API AWS foi chamada.

## 7. Testes executados

- Módulo `tests/reference_s3/test_reference_model.py`: **51 testes** — OK em Python **3.12** e **3.15** (27 do KI-04 base, ajustados onde a revisão pediu, + 24 da extensão CL-06).
- Suíte completa (`unittest discover -s tests`, com o pacote em `src`): **411 testes, 0 skips** — OK em **3.12** e **3.15**. A base de 360 testes anteriores ao KI-04 permanece descoberta (nenhum movido, removido ou em skip); o acréscimo é inteiramente em `tests/reference_s3/`.

## 8. Limites

Uma suíte verde prova o comportamento do **modelo implementado**, **não** a conformidade hospedada com a AWS. Fora de escopo e não implementados: ECR, IAM real, multipart, CopyObject, leases, fencing, Object Lock, emulador completo do S3, layout de produção, contas/buckets/ARNs/credenciais reais, e qualquer adapter. Nenhuma policy, versionamento ou retenção foi alterada; o lifecycle, suas portas e seus fakes permanecem intocados.

## 9. Extensão CL-06 — enumeração pública de versões

### 9.1 API pública e tipos

```python
FakeBucket.list_object_versions(
    prefix: str = "",
    *,
    max_keys: int | None = None,         # 1 <= max_keys <= min(page_size,1000); fora da faixa -> S3Error(400); None -> teto
    key_marker: str | None = None,
    version_id_marker: str | None = None,
) -> VersionPage
```

`VersionPage` (frozen dataclass): `versions: tuple[VersionEntry, ...]`, `is_truncated: bool`, `key_marker`, `version_id_marker` (ecoam a entrada), `next_key_marker`, `next_version_id_marker` (continuação, `None` no término), `prefix: str`, `max_keys: int`.

`VersionEntry` (frozen dataclass): `key: str`, `version_id: str` (**opaco**), `is_delete_marker: bool`, `is_current: bool`, `body: bytes | None` (conveniência test-only; `None` em delete marker).

A API existente `list_objects_v2(prefix, token)` **não** foi alterada e seu offset inteiro **não** é reutilizado como protocolo de versões.

### 9.2 Formato de página e continuação

A continuação distingue **chave e versão**: `(key_marker, version_id_marker)` significa "retomar estritamente **após** essa posição `(chave, versão)` na ordem modelada". Com `key_marker` e sem `version_id_marker`, retoma após a **última** versão dessa chave (sentido documentado do marcador de chave puro). Funciona quando uma única chave tem mais versões que uma página: páginas sucessivas trazem o mesmo `next_key_marker` com `next_version_id_marker` avançando. Truncado × término são sempre distinguíveis: término é `is_truncated is False` com ambos os `next_*` `None`.

### 9.3 Dados de versão disponíveis

Chave; versionId opaco; indicação de delete marker; indicação de versão corrente (`is_current`); truncamento (`is_truncated`); continuação (`next_key_marker`/`next_version_id_marker`). Versões correntes **e** não correntes, delete markers **correntes e históricos**, e a versão `null` (bucket não-Enabled) são listados — a `null` é preservada, não recusada por política futura.

### 9.4 Semântica modelada e simplificações

- **Ordem (simplificação):** chaves em ordem lexicográfica ascendente; dentro de uma chave, a versão corrente primeiro e depois mais-nova→mais-antiga. A referência AWS não fixa a ordem byte a byte; os versionIds são tratados como **opacos** e nunca ordenados pelo texto.
- **Faixa de `max_keys` (regra do subconjunto modelado, CL-07):** um `max_keys` explícito precisa ser positivo **e** não pode exceder o teto efetivo `min(page_size, 1000)`; uma página nunca retorna mais de 1.000 entradas (versões e delete markers contados juntos). Um valor explícito fora da faixa é **recusado** com `S3Error(400, "InvalidArgument")` — o pedido **nunca** é truncado silenciosamente para caber. `max_keys=None` usa esse teto como padrão, de modo que mesmo uma configuração inválida de `page_size > 1000` não produz página fora do contrato. Essa recusa é regra do modelo; seu status/mensagem **não** afirma reproduzir a resposta exata do serviço para todo argumento inválido.
- **Sem snapshot (documentado + §8):** sem alterações concorrentes a enumeração completa não omite nem repete uma versão e independe do `max_keys`; com alterações entre páginas o modelo promete apenas o comportamento delimitado que os testes fixam (a mudança é observável em página posterior), sem afirmar conformidade de interleavings não documentados.
- **Falhas (documentado + §5):** sem permissão `s3:ListBucketVersions` → `403 AccessDenied`, nunca página vazia; falha em página posterior é **levantada**, nunca apresentada como término; `Indeterminate` não vira fim normal.
- **Marcador não interpretável (erro do modelo):** um `version_id_marker` que não existe para seu `key_marker` no subconjunto modelado → `S3Error(400, "InvalidArgument")`, **sem reinício silencioso**. É um erro definido pelo modelo, não redação AWS verificada.
- A listagem **expõe os fatos** (versão não nula, presença de marcador) e **não decide** se um histórico é válido para um recibo — isso pertence ao adapter.

### 9.5 Ajustes pontuais da revisão anterior

- **412:** a frase que cita a versão corrente é **diagnóstico auxiliar**, não garantia de `PutObject`. O teste que a tornava obrigatória foi substituído por verificações de `status`/`code` e preservação do objeto; um teste com `S3Error(412, "PreconditionFailed")` **sem** diagnóstico comprova que modelo e leitura pública não dependem de parsing da mensagem.
- **409:** a docstring deixou de generalizar 409 para todo escritor condicional concorrente. Preservados: primeiro PUT condicional aceito, os seguintes recusados por 412, e 409 como condição específica/injetável documentada — sem simulação complexa de concorrência.
- **`WriteResponseLost.applied`:** documentado e testado como instrumento de arranjo/oráculo, **não** como sinal obrigatório para o adapter descobrir se a escrita ocorreu (o caminho de produção é a releitura).
