# KI-11 — Roteiro da conformidade hospedada do modelo ECR (fase 0 e implementação da fase 1)

| Informação | Valor |
| --- | --- |
| Tarefa | KI-11, fase 0 (owner, 2026-10-26 05:37): conformidade hospedada do ECR, sem AWS |
| Modelo sob teste | KI-07, `tests/reference_ecr/model.py` e as premissas `docs/engineering/modelo-referencia-ecr-premissas.md`, em `3eccc6268b086d919ba0f1acb20aa1fcde946c8b` |
| Branch | `v2-10/kiro-ki11-ecr-model-conformance`, worktree `kiro-ki11-ecr-model-conformance`, base `3eccc62` |
| Arquivos | só novos, em `hosted/ecr_model_conformance/` |
| Referência | CL-13 `docs/engineering/contrato-registry-ecr-cl-13.md` em `14ac194fd59ed978b426a9e5947406fa987284ad`, §10 e §11 |
| O que esta fase prova | que todo comportamento e toda hipótese do modelo têm cenário com resultado previsto, e que o resultado contra o **modelo** confere. Nada é provado contra o ECR hospedado |
| Fase 1, implementação | pedido do #9 de 2026-11-04 (`mudanca_de_escopo`): o `RealBackend` com boto3, o caminho `--backend real` do harness, o workflow por `workflow_dispatch` e os testes offline, sobre o `develop` em `5e50bcaf696158527ee57f4a1a2e08f7292d1c37`, sem execução (§7) |

## 0. O que a fase 0 entrega, e o que a fase 1 fará

A **fase 0** (esta entrega, sem AWS, sem rede): listar cada comportamento e cada
hipótese do modelo da KI-07, transformar cada item num cenário com o resultado
previsto, escrever o harness com o modelo como backend e rodar todos os cenários
contra ele, em Python 3.12 e 3.15. O harness também confere a si mesmo (seção 4).

A **fase 1** tem duas partes, pela decisão do owner de 2026-11-04:

- **implementação, sem execução:** o `RealBackend` com boto3 (`real_backend.py`), o
  caminho `--backend real` do harness, o workflow
  `.github/workflows/ki11-ecr-model-conformance.yml`, só por `workflow_dispatch`, que
  assume por GitHub OIDC a role única de pipeline do #20, e os testes offline em
  `tests/`, com stubs do botocore. Nada é executado contra a AWS;
- **execução, depois:** o **mesmo** catálogo de cenários, o **mesmo** gerador de
  imagens e o **mesmo** harness contra o ECR, pelo workflow sobre o `develop`, com a
  autorização detalhada do owner, a policy da role e o read-back dela antes da
  janela (§7.5).

O plano anterior, um workflow disparado por push numa branch de teste cortada de
`7d1a37979a6ec4fd1321f019d926b3c42caa79cb`, deixou de valer: o `develop` já tem a
fase 0 e o modelo. A fase 0 não tinha workflow, branch de teste nem credencial.

## 1. Taxonomia: os IDs são os do modelo

Os cenários usam exatamente os rótulos que o modelo e as premissas já usam. Não há
taxonomia própria:

- **comportamentos `M-01` a `M-50`** (50), cada um com a sua origem no modelo (`D`
  documentado, `S` simplificação, `H-xx` hipótese) e a fonte (API Reference da AWS
  ou OCI, pelos IDs `AWS-*`/`OCI-*`/`COSIGN-*` da seção 9 das premissas);
- **hipóteses `H-01` a `H-29`** (29), das quais **11 são alternáveis** (campos de
  `Hypotheses`): o harness roda as duas (ou mais) leituras de cada uma;
- `H-18` em diante foram introduzidas na própria modelagem; `H-01` a `H-17` vêm da
  preparação do KI-07. Não renumero nada.

**Referência cruzada com a CL-13 §11 (KI-10).** A KI-10 (`K-01` a `K-18`,
`H-30` a `H-35`) é a **conformidade do adapter da CO-08**, depois do apply da
fundação e com a role de conformidade dela — uma tarefa diferente, que continua
como está. Onde um caso `K-xx` ou uma hipótese `H-30..H-35` cobre o **mesmo
comportamento** contra o ECR real, o cenário o cita na coluna "Referência
cruzada". É só citação: a KI-11 não implementa o adapter nem muda a CL-13.

## 2. Arquitetura (por que o núcleo é portátil)

O núcleo é portátil: os cenários, os resultados previstos, o gerador
determinístico de imagens e a interface de backend não dependem do modelo. A fase 1
roda sobre o `develop`, que tem o modelo, mas o caminho `--backend real` do harness
não importa `model_backend`, e a conferência de si mesmo roda com
`model_fields=None` (§7.5).

| Arquivo | Papel | Depende do modelo? |
| --- | --- | --- |
| `hosted/ecr_model_conformance/backend.py` | interface `ConformanceBackend` (as seis operações + o arranjo de teste); o esboço `RealBackend` da fase 0 saiu daqui na implementação da fase 1 | não |
| `hosted/ecr_model_conformance/real_backend.py` | o `RealBackend` da fase 1, com boto3: configuração, identidade, nomes de teste sob o prefixo, tradução de endereços, limpeza e mascaramento (§7) | não (importa botocore só ao criar o cliente e ao chamar) |
| `hosted/ecr_model_conformance/oidc_token.py` | o token OIDC do workflow, pelo mecanismo da KI-21, só stdlib | não |
| `hosted/ecr_model_conformance/tests/` | os testes offline da fase 1; o dublê do cliente usa o modelo por `model_backend` | sim, pelo `model_backend` |
| `hosted/ecr_model_conformance/images.py` | gerador determinístico das imagens A, B, S, L, A-nl, só stdlib | não |
| `hosted/ecr_model_conformance/scenarios.py` | o catálogo: um cenário por `M-xx` e por `H-xx`, com ID, fonte, resultado previsto e `run(backend)` | não |
| `hosted/ecr_model_conformance/harness.py` | roda os cenários, confere a si mesmo, emite resultados e este roteiro | não (importa o modelo só ao rodar) |
| `hosted/ecr_model_conformance/controls.py` | a matriz IAM da fase 1 (F4) e o contrato de limpeza `TeardownLedger` (F5), só stdlib | não |
| `hosted/ecr_model_conformance/model_backend.py` | **o único** módulo que importa `tests.reference_ecr.model` | sim |

Comprovado nesta fase: importar `backend`, `images` e `scenarios` não carrega
`tests.reference_ecr` nem `boto3`; só `model_backend` o faz. Na implementação da
fase 1, um teste prova que `--backend real --check-config` não carrega
`model_backend`, `tests.reference_ecr`, botocore nem boto3.

## 3. As imagens de teste (determinísticas)

Geradas por `images.build_images()`, com bytes fixos e digests calculados (o digest
é o `sha256` do texto UTF-8 exato do manifesto — H-20/M-08). Mesmos bytes em toda
máquina e versão de Python:

| Imagem | Forma | mediaType | Digest |
| --- | --- | --- | --- |
| A | índice OCI sobre dois manifestos OCI (amd64, arm64), cada um com config e uma camada | `application/vnd.oci.image.index.v1+json` | `sha256:4db596911f2b3f712fb187916ee72489892fd240ca0d2fcfa3d720f4681ef7b3` |
| B | igual a A, com outra camada (outro digest) | `application/vnd.oci.image.index.v1+json` | `sha256:4a2cedf9b9bd1d5cdbb10866674380105feab7a4900a5c8af6adcaa79c1f05bb` |
| S | um único manifesto de imagem OCI (o candidato que não é índice) | `application/vnd.oci.image.manifest.v1+json` | `sha256:d794e596fdc2bf4a4a409c84d9a276f575c86969e7340bbb529486e3969da08a` |
| L | lista de manifestos Docker sobre dois manifestos Docker V2 | `application/vnd.docker.distribution.manifest.list.v2+json` | `sha256:2be7712f93937fd03dde6fb19071bfd735a5d0e6d60565cde30f140c5160c840` |
| A-nl | os bytes de A com uma quebra de linha final (texto e digest distintos) | `application/vnd.oci.image.index.v1+json` | `sha256:2cbe424a04fb7f6fe15bde0099004f10011758de6b11deb58caee2a4c0e294c3` |

Na fase 0 o blob é só presença por digest (o modelo não guarda bytes). Na fase 1
o harness envia bytes reais cujos digests são exatamente estes.

## 4. O que o harness confere sobre si mesmo

Antes de rodar, `harness.self_check` **falha em alto e bom som** se:

1. algum comportamento `M-01..M-50` ou hipótese `H-01..H-29` não tiver cenário;
2. algum cenário citar fonte vazia;
3. algum cenário citar um ID fora das faixas `M`/`H` do modelo;
4. o conjunto de hipóteses alternáveis do catálogo divergir do conjunto real de
   campos de `Hypotheses` do modelo (o `model_backend` fornece os nomes reais), ou
   um campo de hipótese alternável do catálogo não existir em `Hypotheses`;
5. o contrato de limpeza (`controls.TeardownLedger`) não reprovar uma limpeza
   incompleta ou indeterminada — a checagem prova, offline, que uma sobra e uma
   releitura indeterminada levantam `CleanupIncomplete` (F5);
6. o oráculo de tradução do `H-04` (`scenarios.h04_translation_ok`) não exigir o
   **tipo efetivo** do conteúdo — a checagem prova, offline, que ele **recusa** um
   manifesto OCI inalterado, o mesmo manifesto acrescido de um LF e um texto que
   não é JSON (todos rotulados por fora como Docker), e **aceita** a tradução
   sintética cujo `mediaType` interno é o tipo pedido (F1-R). O rótulo externo e um
   hash diferente não bastam.

A checagem (4) é o que impede o catálogo de divergir do modelo sem ser pego. Quando
o modelo está ausente (branch da fase 1), (1) a (3), (5) e (6) ainda rodam e (4) é
reportada como "skipped (model absent)", em vez de falhar.

Além da checagem de si mesmo, **cada cenário é decidido por uma expectativa
estruturada** (F1): o `run` do cenário compara o resultado observado com um
resultado esperado declarado e devolve um veredito `PASS`/`FAIL`/`NOT_EXECUTED` —
**nada é decidido pelo texto livre das notas**. Uma divergência é `FAIL` e faz o
processo terminar com saída diferente de zero. Um cenário que **não executa
operação** (uma hipótese alternável num backend que não força a leitura) é
`NOT_EXECUTED`: **não conta como comprovado nem como observado** (F3). Contra o
backend do modelo (fase 0), toda hipótese alternável é forçada, então todo cenário
executa — um `NOT_EXECUTED` aqui reprova a execução; o `NOT_EXECUTED` é o estado
esperado só na fase 1, onde o backend real observa a leitura em vez de forçá-la.

Resultado desta execução (fase 0): **comportamentos 50/50, hipóteses 29/29, 73
cenários (11 hipóteses alternáveis), 0 FAIL, 0 erros, 0 NOT_EXECUTED,
model_cross_check: passed, teardown_contract: passed, h04_oracle: passed**, em
Python 3.12 e 3.15.

## 5. Como rodar (sem rede, sem AWS)

```
PYTHONPATH=src python3.12 -m hosted.ecr_model_conformance.harness
PYTHONPATH=src python3.12 -m hosted.ecr_model_conformance.harness --json
PYTHONPATH=src python3.12 -m hosted.ecr_model_conformance.harness --roteiro
```

Saída não-zero = uma checagem de si mesmo falhou ou um cenário deu erro; a coluna
"Resultado contra o modelo" só é confiável com saída zero.

## 6. Catálogo de cenários

Por cenário: ID, os comportamentos/hipóteses que cobre, a fonte do modelo, a
referência cruzada com a KI-10 (quando há), o resultado previsto, o resultado
observado contra o **modelo** e o que a fase 1 decide. A tabela abaixo é gerada
por `--roteiro`; qualquer edição no catálogo deve ser refletida regerando-a.

<!-- ROTEIRO-TABLE-BEGIN -->
| ID | Cobre | Fonte | Referência cruzada | Resultado previsto | Resultado contra o modelo | Fase 1 |
| --- | --- | --- | --- | --- | --- | --- |
| SC-M01 | M-01 | D / AWS-UG-REG | K-02 (destino na conta real) | RepositoryNotFoundException (400): another region is another registry, never an absent image | [PASS] read in a region with no such repository | confirma/refuta contra o ECR real |
| SC-M02 | M-02 H-15 | H-15 / AWS-PUT, AWS-UG-REG | H-15 irrelevante no K-xx (registryId explícito) | the implicit registryId resolves to the caller's own account; the response equals the explicit-registryId call | [PASS] implicit==explicit registryId: True | confirma/refuta contra o ECR real |
| SC-M03 | M-03 | D (grant as S) / AWS-UG-RPOL, AWS-ERR | K-16 (nega DescribeImages por política de sessão) | without a grant: AccessDeniedException (403); after grant_account: the image is readable from the other account | [PASS] denied=AccessDeniedException, granted ok: True | confirma/refuta contra o ECR real |
| SC-M04 | M-04 | D / operation pages; AWS-UG-RCT | K-04 / H-31 (nome ausente na conta real) | RepositoryNotFoundException on every operation; a push never creates a repository | [PASS] operation on a repository that was never created | confirma/refuta contra o ECR real |
| SC-M05 | M-05 | D / AWS-PUT, AWS-DR | — | the documented name pattern and 2-256 length are enforced by the arrangement; 4/4 malformed names rejected, a valid 2-char name created | [PASS] 4/4 malformed names rejected by arrangement | confirma/refuta contra o ECR real |
| SC-M06 | M-06 | D / AWS-UG-TAG, AWS-TMX | — | MUTABLE/IMMUTABLE/IMMUTABLE_WITH_EXCLUSION/MUTABLE_WITH_EXCLUSION with 1-5 WILDCARD filters; filters only on the *_WITH_EXCLUSION settings | [PASS] 4 mutabilities created; filter-mismatch rejected: 2/2 | confirma/refuta contra o ECR real |
| SC-M07 | M-07 H-27 | H-27 | — | '*' matches any run incl. empty, the rest literal, whole-tag, case-sensitive; 'release-1' matched -> immutable -> ImageTagAlreadyExistsException on a move | [PASS] MUTABLE_WITH_EXCLUSION: a matched tag (release-1) is immutable | confirma/refuta contra o ECR real |
| SC-M08 | M-08 H-20 | D (sha256), H-20 (UTF-8 of the string) / AWS-IDET, OCI-IMG | K-10/K-11 / H-33 (bytes exatos na conta real) | the stored digest is sha256 of the exact manifest text; reserialising the same JSON yields a different image | [PASS] returned digest == sha256(exact text): True | confirma/refuta contra o ECR real |
| SC-M09 | M-09 | D / AWS-PUT | K-10 / H-33 | ImageDigestDoesNotMatchException (400); nothing stored | [PASS] PutImage with a declared digest that is not the computed one | confirma/refuta contra o ECR real |
| SC-M10 | M-10 | D (code H-26) / AWS-PUT | — | InvalidParameterException: imageManifestMediaType is required when the manifest has no mediaType | [PASS] PutImage of a manifest that carries no mediaType, with no override | confirma/refuta contra o ECR real |
| SC-M12 | M-12 H-23 | D; ARCHIVED blob refused is H-23 / AWS-PUT, AWS-BCLA | K-05 (envio de A via upload de camadas) | LayersNotFoundException (400); nothing stored | [PASS] push where config/layer are blobs of another repository | confirma/refuta contra o ECR real |
| SC-M13 | M-13 H-23 | D; any-status child is H-23 / AWS-PUT, AWS-UG-MULTI | — | ReferencedImagesNotFoundException (400); nothing stored | [PASS] index pushed with only one of its two children present | confirma/refuta contra o ECR real |
| SC-M14 | M-14 H-21 | D for OCI, H-21 for ECR / OCI-DIST | — | accepted: a manifest whose subject is absent is stored | [PASS] push a referrer whose subject is not in the repository yet | confirma/refuta contra o ECR real |
| SC-M15 | M-15 | D (code H-26) / AWS-PUT | — | imageManifest 1..4,194,304 and imageTag 1..300; a 301-char tag is InvalidParameterException | [PASS] tag=300 accepted, tag=301 InvalidParameterException: True | confirma/refuta contra o ECR real |
| SC-M16 | M-16 H-26 | H-26 | — | InvalidParameterException | [PASS] PutImage with a non-JSON-object manifest | confirma/refuta contra o ECR real |
| SC-M17 | M-17 | S (ECR accepts schema 1) / AWS-UG-FMT | — | NotModelled: schema 1 and unknown media types are outside the modelled subset | [PASS] PutImage declaring Docker schema-1 media type | confirma/refuta contra o ECR real |
| SC-M18 | M-18 H-23 | D (tag moves); old image kept is H-23 / AWS-UG-TAG | K-08 (stable se move com exclusão) | a mutable tag moves to the new digest; the old image stays, untagged | [PASS] stable moved to B: True; old image kept untagged | confirma/refuta contra o ECR real |
| SC-M19 | M-19 | D (error); no-effect is H-26 / AWS-PUT | — | ImageTagAlreadyExistsException (400); no effect at all | [PASS] push a different image under an existing immutable tag | confirma/refuta contra o ECR real |
| SC-M20 | M-20 | D / AWS-PUT | K-07 (caminho do erro) | ImageAlreadyExistsException (400); nothing changes, and the exception confirms nothing after it | [PASS] re-push the same manifest with the tag already on it | confirma/refuta contra o ECR real |
| SC-M22 | M-22 | D / AWS-UG-RETAG | — | retag adds the new tag; the image carries both tags | [PASS] tags on the image after retag: ['231026-1200-r7-a1', 'stable'] | confirma/refuta contra o ECR real |
| SC-M23 | M-23 | D / AWS-PUT | K-06 (janela de consistência) | PutImage has no precondition/version/CAS parameter; the last writer wins | [PASS] last writer (B) wins: True | confirma/refuta contra o ECR real |
| SC-M24 | M-24 H-24 | D (restore), H-24 (at once) / AWS-UG-ARC | K-15 (arquivar/restaurar na conta real) | a re-push of an archived image restores it; ACTIVE at once in the model | [PASS] re-push restored the archived image to ACTIVE: True | confirma/refuta contra o ECR real |
| SC-M25 | M-25 | D (code H-26) / AWS-DI | K-14 (imageIds com maxResults na conta real) | InvalidParameterException: maxResults/nextToken cannot be combined with imageIds | [PASS] imageIds combined with maxResults | confirma/refuta contra o ECR real |
| SC-M26 | M-26 | D; tagStatus default ANY is S / AWS-DIF | — | the default imageStatus filter is ACTIVE; an archived image is hidden from a plain listing | [PASS] archived image hidden by default, revealed by ANY: True | confirma/refuta contra o ECR real |
| SC-M28 | M-28 H-28 | D (code), H-28 (whole call), S / AWS-DI | K-03 / H-30 (read_stable antes de stable) | ImageNotFoundException (400): an id with no match fails the whole call | [PASS] DescribeImages by a tag that no image carries | confirma/refuta contra o ECR real |
| SC-M29 | M-29 H-13 | H-13 / AWS-DI, AWS-UG-RETAG | K-08 / H-13 | one DescribeImages entry per image, listing every tag (default reading of H-13) | [PASS] one entry carrying all tags: True | confirma/refuta contra o ECR real |
| SC-M30 | M-30 | D / AWS-IDET | K-17 / H-32 (imageStatus presente) | ImageDetail carries digest, tags, manifest media type, status and subjectManifestDigest | [PASS] subjectManifestDigest echoed for a referrer: True | confirma/refuta contra o ECR real |
| SC-M31 | M-31 H-12 | D; exact coverage is H-12 / AWS-BGI | K-13 / H-35, H-12 | images and failures in one response; one answer per DISTINCT requested id, correlated by identifier, order and repeats not guaranteed (1 image, 1 failure) | [PASS] images=['r1'], failures=['absent'] (one answer per distinct id) | confirma/refuta contra o ECR real |
| SC-M32 | M-32 | D (InvalidParameterException), H-26 (conditions) / AWS-IFAIL | — | a malformed imageId (missing digest and tag, a non-sha256 digest, or an over-length tag) fails the whole call with InvalidParameterException | [PASS] outcome: Raised(InvalidParameterException, 400) | confirma/refuta contra o ECR real |
| SC-M33 | M-33 | D / AWS-UG-FMT | K-05 / H-33 (bytes exatos) | a read by digest returns the exact stored text and type; never translated | [PASS] by-digest bytes are the stored text, untranslated: True | confirma/refuta contra o ECR real |
| SC-M34 | M-34 H-05 | D (values), H-05 (indexes) / AWS-BGI | K-05 / H-05, H-32 | without acceptedMediaTypes the stored manifest (index included) is returned; the valid values are the three documented manifest types | [PASS] index returned without acceptedMediaTypes: True | confirma/refuta contra o ECR real |
| SC-M36 | M-36 H-03 H-24 | D (archived not pulled), H-03 (code), H-24 (ACTIVATING) / AWS-UG-ARC | K-15 / H-03 | an image that is not ACTIVE is not returned; ACTIVATING fails with ImageNotFound | [PASS] ACTIVATING image not pullable (ImageNotFound): True | confirma/refuta contra o ECR real |
| SC-M38 | M-38 | D / AWS-LIR, AWS-LIRF | — | subject by digest; 1-50 (default 20); artifactStatus default ACTIVE; up to 5 artifactTypes; empty referrers list here | [PASS] ListImageReferrers for a subject with no referrers yet | confirma/refuta contra o ECR real |
| SC-M39 | M-39 M-40 H-22 | D; artifactType fallback is H-22 / AWS-IREF, OCI-DIST | — | each referrer carries digest, mediaType, size, artifactStatus, artifactType (falling back to the config media type) | [PASS] artifactType falls back to config media type: application/vnd.oci.image.config.v1+json | confirma/refuta contra o ECR real |
| SC-M42 | M-42 | D / OCI-DIST, COSIGN-SIG, AWS-UG-TAG | — | a legacy 'sha256-<hex>.sig' tag is an ordinary (immutable) tag, never a referrer | [PASS] legacy .sig tag is not a referrer: True | confirma/refuta contra o ECR real |
| SC-M43 | M-43 H-16 | D; depth is H-16 / OCI-IMG | — | a referrer can itself have referrers; the model fixes no copy depth | [PASS] a referrer has its own referrer: True | confirma/refuta contra o ECR real |
| SC-M44 | M-44 | D; absent is H-18; malformed is H-26 / AWS-BCLA | — | layers reported AVAILABLE or ARCHIVED, scoped to one repository | [PASS] AVAILABLE/ARCHIVED reported per blob: True | confirma/refuta contra o ECR real |
| SC-M45 | M-45 | D; absent name H-28; cross-account list H-11 / AWS-DR | — | 1-100 names; 1-1000 default 100; no pagination with names; ARN/URI as in the example | [PASS] two named repositories described: 2 | confirma/refuta contra o ECR real |
| SC-M46 | M-46 H-02 | D (opaque, absent at end), H-02 (cursor) / AWS-DI, AWS-LIR, AWS-DR | — | opaque token, absent on the last page; with the state still, no item repeated or dropped and the set is page-size independent | [PASS] all 5 items across 3 pages, no dup/drop: True | confirma/refuta contra o ECR real |
| SC-M47 | M-47 H-26 | H-26, S | — | InvalidParameterException: a token unknown or from another query; the same token may be reused | [PASS] a forged / foreign nextToken | confirma/refuta contra o ECR real |
| SC-M48 | M-48 | D / AWS-ERR, operation pages | — | each error's status is the documented one; ThrottlingException, ImageNotFoundException and RepositoryNotFoundException all share 400 | [PASS] ImageNotFoundException status: 400 (shares 400 with others) | confirma/refuta contra o ECR real |
| SC-M49 | M-49 H-01 | Q-R1 decision; H-01 | K-01 / H-01 (RetryAttempts==0 no driver) | one modelled request per call; the model never retries, so a single ThrottlingException is terminal | [PASS] a single armed ThrottlingException is not retried away | confirma/refuta contra o ECR real |
| SC-M50 | M-50 | D (imageTags without documented order) / AWS-IDET | — | listings follow first-push order; imageTags have NO guaranteed order and are compared as a set | [PASS] tags as a set == {z-tag, a-tag}: True (['z-tag', 'a-tag']) | confirma/refuta contra o ECR real |
| SC-FAULT | M-31 | Q-M2 / E-03, E-04, E-18, E-19 | — | an injected before-effect fault raises and changes nothing; after-effect lost response leaves the write applied (model Q-M2) | [PASS] before-effect fault left stable on A: True | confirma/refuta contra o ECR real |
| SC-H03a | H-03 M-27 | H-03 switchable | K-15 / H-03 | True: ImageNotFoundException for an archived id; False: the entry with its ARCHIVED status | [PASS] H-03a: readings exercised: True=Raised, False=Returned | confirma/refuta contra o ECR real |
| SC-H03b | H-03 | H-03 switchable | K-15 / H-03 | the per-item failure for a non-ACTIVE image: ImageNotFound (default) or ImageInaccessible | [PASS] H-03b: readings exercised: ImageNotFound=Returned, ImageInaccessible=Returned | confirma/refuta contra o ECR real |
| SC-H04 | H-04 M-35 | H-04 switchable | não decidido pela CL-13 (nunca lê por tag) | False (default): no translation, ImageNotFound; True: synthetic bytes whose own (effective) mediaType is the requested DOCKER_MANIFEST_V2 — valid JSON, distinct sha256 from the stored OCI digest; the external label alone does not prove conversion | [PASS] H-04: readings exercised: False=Returned, True=Returned | confirma/refuta contra o ECR real |
| SC-H05 | H-05 | H-05 switchable | K-05 / H-05 | False (default): an index media type in acceptedMediaTypes is InvalidParameterException; True: the index is returned | [PASS] H-05: readings exercised: False=Raised, True=Returned | confirma/refuta contra o ECR real |
| SC-H06 | H-06 M-21 | H-06 switchable | K-09 / H-06 | ImageAlreadyExistsException (default) or ImageTagAlreadyExistsException for an identical push on an immutable tag | [PASS] H-06: readings exercised: ImageAlreadyExistsException=Raised, ImageTagAlreadyExistsException=Raised | confirma/refuta contra o ECR real |
| SC-H10 | H-10 M-41 | H-10 switchable | não decidido pela CL-13 (extensão HOM) | 'list' (default): the referrers naming it, possibly none; 'ImageNotFoundException' / 'InvalidParameterException' raise | [PASS] H-10: readings exercised: list=Returned, ImageNotFoundException=Raised, InvalidParameterException=Raised | confirma/refuta contra o ECR real |
| SC-H11 | H-11 | H-11 switchable | K-16 / H-11 (em parte) | a cross-account call on a non-existent repository: AccessDeniedException (default) or RepositoryNotFoundException | [PASS] H-11: readings exercised: AccessDeniedException=Raised, RepositoryNotFoundException=Raised | confirma/refuta contra o ECR real |
| SC-H13 | H-13 | H-13 switchable | K-08 / H-13 | False (default): one entry per image carrying both tags {r1, stable}; True: one entry per tag (two entries, one tag each, same digest) | [PASS] H-13: readings exercised: False=Returned, True=Returned | confirma/refuta contra o ECR real |
| SC-H18 | H-18 | H-18 switchable | não decidido pela CL-13 (extensão HOM) | 'MissingLayerDigest' (default) failure or an 'UNAVAILABLE' layer entry for a well-formed absent digest | [PASS] H-18: readings exercised: MissingLayerDigest=Returned, UNAVAILABLE=Returned | confirma/refuta contra o ECR real |
| SC-H19 | H-19 M-11 | H-19 switchable | — | 'reject' (default): InvalidParameterException when imageManifestMediaType differs from the manifest mediaType; 'store_declared': the declared type is kept | [PASS] H-19: readings exercised: reject=Raised, store_declared=Returned | confirma/refuta contra o ECR real |
| SC-H25 | H-25 M-37 | H-25 switchable | K-12 / H-05 | the per-item failure when no accepted media type represents the image: ImageNotFound (default) or ImageInaccessible | [PASS] H-25: readings exercised: ImageNotFound=Returned, ImageInaccessible=Returned | confirma/refuta contra o ECR real |
| SC-H-02 | H-02 | H-02 fixed | — | a token resumes strictly after the last item; nothing is a snapshot (shared with SC-M46) | [PASS] all 5 items across 3 pages, no dup/drop: True | confirma/refuta contra o ECR real |
| SC-H-07 | H-07 | H-07 fixed (would need an async engine) | K-06 (janela de consistência na conta real) | read-after-write consistency is immediate in the model; no adapter test may rely on this | [PASS] read-after-write is immediate: True | confirma/refuta contra o ECR real |
| SC-H-08 | H-08 | H-08 fixed | — | '.att'/'.sbom' suffixes are ordinary tags; the model knows no suffix convention | [PASS] a .att suffix is an ordinary tag | confirma/refuta contra o ECR real |
| SC-H-09 | H-09 | H-09 fixed | — | cosign and ORAS versions are outside the model | [PASS] cosign/ORAS versions are outside the model; an ordinary tag here | confirma/refuta contra o ECR real |
| SC-H-12 | H-12 | H-12 fixed | K-13 / H-35 | one BatchGetImage answer per DISTINCT requested id, correlated by identifier; order and repeats are not guaranteed (shared with SC-M31). For one id, images equal in the five M-31 fields that differ only in the tag count as one answer: observed once (run 42735858377), not documented; the model returns one entry per id and does not reproduce that shape | [PASS] images=['r1'], failures=['absent'] (one answer per distinct id) | confirma/refuta contra o ECR real |
| SC-H-14 | H-14 | H-14 fixed | — | the OCI registry HTTP referrers endpoint is outside the model (no registry HTTP API) | [PASS] the registry HTTP referrers endpoint is out of the model | confirma/refuta contra o ECR real |
| SC-H-15 | H-15 | H-15 fixed | — | the default registry with no registryId is the caller's own, in the endpoint's region (shared with SC-M02) | [PASS] implicit==explicit registryId: True | confirma/refuta contra o ECR real |
| SC-H-16 | H-16 | H-16 fixed | — | the attachment graph has no depth limit; a referrer can have referrers (shared with SC-M43) | [PASS] a referrer has its own referrer: True | confirma/refuta contra o ECR real |
| SC-H-17 | H-17 | H-17 fixed | — | pre-OCI-1.1 attachments via the referrers API are outside the model (no fallback index) | [PASS] no fallback index for pre-OCI-1.1 attachments | confirma/refuta contra o ECR real |
| SC-H-20 | H-20 | H-20 fixed | K-11 / H-33 | the digest is sha256 of the UTF-8 encoding of the exact imageManifest string (shared with SC-M08) | [PASS] returned digest == sha256(exact text): True | confirma/refuta contra o ECR real |
| SC-H-21 | H-21 | H-21 fixed | — | a referrer is accepted before its subject exists, as OCI requires (shared with SC-M14) | [PASS] push a referrer whose subject is not in the repository yet | confirma/refuta contra o ECR real |
| SC-H-22 | H-22 | H-22 fixed | — | a referrer with no artifactType reports the config media type (shared with SC-M39) | [PASS] artifactType falls back to config media type: application/vnd.oci.image.config.v1+json | confirma/refuta contra o ECR real |
| SC-H-23 | H-23 | H-23 fixed | — | any child status satisfies an index; an ARCHIVED blob does not satisfy a layer; a tag moved away leaves the old image untagged (shared with SC-M18) | [PASS] stable moved to B: True; old image kept untagged | confirma/refuta contra o ECR real |
| SC-H-24 | H-24 | H-24 fixed | K-15 / H-03 | ACTIVATING is not ACTIVE (hidden from the default listing, not readable); a restore by push is immediate (shared with SC-M24) | [PASS] re-push restored the archived image to ACTIVE: True | confirma/refuta contra o ECR real |
| SC-H-26 | H-26 | H-26 fixed | — | out-of-range/malformed parameters are InvalidParameterException, never ValidationException; order: fault, parameters, repository, operation; an error leaves no effect (shared with SC-M16) | [PASS] H-26 order/codes via a malformed manifest | confirma/refuta contra o ECR real |
| SC-H-27 | H-27 | H-27 fixed | — | '*' matches any run incl. empty; the rest literal; whole-tag; case-sensitive (shared with SC-M07) | [PASS] MUTABLE_WITH_EXCLUSION: a matched tag (release-1) is immutable | confirma/refuta contra o ECR real |
| SC-H-28 | H-28 | H-28 fixed | K-03 / H-30 | one id or name that matches nothing fails the whole call; a disagreeing tag+digest in DescribeImages is ImageNotFoundException (shared with SC-M28) | [PASS] DescribeImages by a tag that no image carries | confirma/refuta contra o ECR real |
| SC-H-29 | H-29 | H-29 fixed | — | a re-push of the SAME digest (exact first-push bytes) declaring a conflicting media type is accepted as ImageAlreadyExistsException (ECR decides 'no change' by the stored bytes, not the declared header); the stored type is kept and no second image is created | [PASS] first push sha256:d794e59… type=application/vnd.oci.image.manifest.v1+json; repush of the SAME bytes with application/vnd.docker.distribution.manifest.v2+json -> Raised(ImageAlreadyExistsException); inventory single image kept: True | confirma/refuta contra o ECR real |
<!-- ROTEIRO-TABLE-END -->

As hipóteses alternáveis (`SC-H03a`, `SC-H03b`, `SC-H04`, `SC-H05`, `SC-H06`,
`SC-H10`, `SC-H11`, `SC-H13`, `SC-H18`, `SC-H19`, `SC-H25`) rodam **as duas (ou
mais) leituras** contra o modelo, porque o modelo pode ser forçado a cada leitura,
e cada leitura é conferida contra o resultado declarado dela (não basta a resposta
ser da classe certa). Contra o ECR real (fase 1) o backend **não força** uma
leitura: ele não pode selecioná-la, então na fase 0, num backend que não força
(como o `RealBackend`), esses cenários ficam **`NOT_EXECUTED`** — **nem comprovados
nem observados** —, e a fase 1 só os cobre por uma observação de chamada efetiva da
leitura que o ECR exibir. O parágrafo da §4 sobre o veredito e o `NOT_EXECUTED`
descreve essa regra.

O `SC-H-29` (hipótese fixa) depende da leitura de **conflito de media type**
(`H-19`, `media_type_conflict`). O estímulo que o cenário exercita é a **segunda
tentativa** do roteiro: reenviar os **bytes exatos** do primeiro push (o mesmo
digest), declarando em `imageManifestMediaType` um tipo **diferente** do `mediaType`
do próprio manifesto. Observado contra o ECR real (run 42345720092, SC-H-29): o ECR
decide "nada mudou" pelos **bytes armazenados**, não pelo cabeçalho declarado, então
aceita o reenvio idêntico como `ImageAlreadyExistsException` (o sentido documentado
desse erro); o tipo armazenado continua o do primeiro push e **nenhuma segunda
imagem** é criada — o cenário confere o `ImageAlreadyExistsException` e o inventário
completo (`describe_images` sem `imageIds`), com uma única imagem. O conflito de
media type (`H-19`) só vale ao **criar uma imagem nova**; num reenvio do mesmo
digest ele não prevalece. O cenário não reserializa o manifesto (reserializar daria
outro digest, que era justamente o defeito corrigido na preparação).

## 7. Fase 1 (só com autorização própria do owner)

Esta seção é o plano; **nada dela é executado ou preparado na fase 0**.

### 7.1 Ações exatas da API do ECR

O backend real traduz cada operação do catálogo numa ação do ECR, assinada por
SigV4, uma requisição por chamada (`Config(retries={'total_max_attempts': 1})`),
sempre com `registryId` explícito:

| Operação do catálogo (método de `ConformanceBackend`) | Ponto no código | Ação IAM do ECR |
| --- | --- | --- |
| `create_repository` | `backend.ConformanceBackend.create_repository`; no modelo em `model_backend.ModelBackend.create_repository`; chamado pelos cenários via `scenarios._mk` e nos cenários de arranjo `SC-M05`/`SC-M06` | `ecr:CreateRepository` |
| `describe_repositories` | `...describe_repositories` | `ecr:DescribeRepositories` |
| `describe_images` | `...describe_images` | `ecr:DescribeImages` |
| `batch_get_image` | `...batch_get_image` | `ecr:BatchGetImage` |
| `put_image` | `...put_image` | `ecr:PutImage` |
| envio dos blobs das imagens de teste (`seed_blobs` na fase 1) | `...seed_blobs` | `ecr:InitiateLayerUpload`, `ecr:UploadLayerPart`, `ecr:CompleteLayerUpload` |
| confirmar blobs | `...batch_check_layer_availability` | `ecr:BatchCheckLayerAvailability` |
| `list_image_referrers` | `...list_image_referrers` (a operação `ListImageReferrers`) | `ecr:BatchGetImage`, a ação da matriz que a autoriza pela Service Authorization Reference da AWS |
| `batch_check_layer_availability` | `...batch_check_layer_availability` | `ecr:BatchCheckLayerAvailability` |
| limpeza das imagens | teardown do harness | `ecr:BatchDeleteImage` |
| limpeza dos repositórios | teardown do harness | `ecr:DeleteRepository` |

O harness **cria e apaga** os repositórios de teste (via `create_repository` e o
teardown), então `ecr:CreateRepository` e `ecr:DeleteRepository` entram na policy
da role. A lista acima é **exata e mínima**: são as 11 ações de
`controls.PHASE1_IAM_ACTIONS`, e a checagem de si mesmo cruza a tabela contra ela.
Pela decisão do owner de 2026-11-04 (alternativa (a)), a matriz não tem uma ação
própria para `ListImageReferrers`: a Service Authorization Reference não lista essa
ação, e autoriza a operação por `ecr:BatchGetImage` (entre outras fora da matriz,
que não entram sem necessidade demonstrada e autorização do owner). O
`real_backend.OPERATION_ACTIONS` liga cada operação à ação da matriz que a autoriza,
e a checagem de si mesmo prova que toda ação ligada está na matriz e que toda ação da
matriz é usada.

Nem todo arranjo que o modelo faz localmente tem equivalente de API, e alguns
arranjos **não são executados** contra o ECR real na fase 1:

- **`grant_account` (cenário `SC-M03`, leitura entre contas) — NÃO executado na
  fase 1.** Mapeá-lo exigiria `ecr:SetRepositoryPolicy`, que **o owner não
  autorizou**; essa ação fica **fora** da policy da role. Por decisão do owner
  (F4), o cenário `SC-M03` tem o arranjo `grant_account` **delimitado como não
  executado** contra o ECR real: o modelo prova a leitura entre contas, mas a
  fase 1 não aplica política de repositório. A leitura hospedada entre contas
  permanece uma **pendência preservada** (`controls.PENDING`): se o aceite
  completo da KI-11 exigir essa operação, ela depende de `ecr:SetRepositoryPolicy`
  e de autorização própria do owner — o critério **não é reduzido**, a pendência
  fica registrada.
- mudar status (`ARCHIVED`/`ACTIVATING`) dependeria de
  `ecr:UpdateImageStorageClass`, **só** com autorização específica do owner (o
  arquivamento, K-15 da CL-13 §11.3); também fora da matriz até então.
- as faltas determinísticas (`fail`/`fail_item`) **não existem** contra o ECR real
  — os cenários de falta (`SC-FAULT` e as respostas perdidas) ficam só no modelo e
  são marcados assim.

As ações retidas e o motivo estão em `controls.WITHHELD_ACTIONS`; as operações sem
ação de API, com a pendência de cada uma, em `controls.NOT_EXECUTED_IN_PHASE1`.

### 7.2 Recursos que a fase 1 cria

- Só repositórios de teste dedicados, **criados e apagados pelo próprio harness**,
  um conjunto novo por cenário, com o nome `<prefixo>r<run>-a<tentativa>-s<NN>-r<NN>`.
  O catálogo continua com os seus próprios nomes; o `RealBackend` os troca pelos nomes
  de teste no pedido e destroca na resposta;
- o **prefixo** e a **região** vêm de variáveis do repositório (§7.5), nunca de
  arquivo versionado. Antes de qualquer chamada, o
  harness recusa um prefixo vazio ou malformado e um prefixo sob o qual caiba um
  repositório da fundação (os `image-base-<artefato>`, o repositório de conformidade
  da CL-10 e o nome ausente reservado); recusa também uma região vazia ou malformada.
  Todo nome enviado é conferido de novo: sob o prefixo, válido para o ECR e nunca da
  fundação. O valor da janela é o da autorização do owner, e o #9 fixa `us-east-1`;
- a **evidência** é só o relatório mascarado, que o workflow sobe como artifact do
  run (adendo do #9 de 2026-11-04): nunca o bucket de registros nem outro destino S3,
  e nenhuma ação AWS entra por causa dela. A action de upload, pinada por SHA, não
  tem entrada de token; o nome do artifact leva o run e a tentativa (os nomes são
  únicos, e um artifact não muda depois de criado); a retenção configurada é de 90
  dias, o máximo da entrada `retention-days` sem mudança nas configurações do
  repositório, pendente da RD-09 como na KI-21;
- nenhuma chamada em repositórios de imagem de produção.

### 7.3 Limpeza

Ao fim de cada execução, o harness **registra** cada repositório e cada imagem de
teste que criou e, no teardown, os apaga: `BatchDeleteImage` das imagens de teste e
`DeleteRepository` dos repositórios de teste.

A limpeza **confere a ausência** do que criou (F5): depois de apagar, o harness
**relê** cada recurso (`DescribeImages`/`DescribeRepositories`) e só considera a
limpeza concluída quando cada recurso é confirmado **ausente**. Uma limpeza
**incompleta** (um recurso que sobrevive à exclusão) ou **indeterminada** (uma
releitura que não confirma a ausência) **reprova a execução**: o teardown levanta
`controls.CleanupIncomplete`, e o harness termina com saída diferente de zero. O
contrato está em `controls.TeardownLedger` e a checagem de si mesmo da fase 0
prova, offline, que uma sobra e uma releitura indeterminada reprovam
(`teardown_contract: passed` no resumo).

Na implementação da fase 1, os ganchos são os do `RealBackend`: `BatchDeleteImage`
por digest e `DeleteRepository` com `force=False`, e a releitura por
`DescribeImages`/`DescribeRepositories`, repetida na janela de 0, 2, 5 e 10 s até a
ausência. **Propriedade (F1).** Só é registrado, e portanto só é apagado, o repositório
cuja `CreateRepository` desta execução teve **resposta de sucesso validada**. Antes
da tradução para os nomes do catálogo, a fase 1 exige HTTP 200, nenhuma repetição
e um objeto `repository` com o `repositoryName` solicitado. Quando a resposta
contém `registryId`, `repositoryArn` ou `repositoryUri`, cada identidade deve
corresponder à conta, região e nome vinculados. Esses campos adicionais são
opcionais na API: sua ausência não comprova a conta ou região; o vínculo também
depende do `registryId` enviado, do cliente regional conferido e da identidade
verificada antes do ECR. HTML, JSON vazio ou nome divergente não confirmam criação.
Mecanismo: a
referência da API diz que a resposta traz "o repositório que foi criado" e que um nome
existente é recusado com `RepositoryAlreadyExistsException`; o cliente não repete a
chamada (`total_max_attempts == 1`, `RetryAttempts` conferido), então um sucesso é
uma criação desta chamada. O token da execução no nome **não** prova autoria. O que
isso não cobre: outro escritor que crie o mesmo nome depois da resposta e antes da
exclusão (o token no nome só torna isso improvável) e o conteúdo do repositório
(quem protege é o `force=False`). Uma criação **sem confirmação utilizável**
(resposta insuficiente, erro conhecido de decodificação/parsing, timeout de leitura,
conexão fechada, 5xx) não prova nada: nenhum `DeleteRepository` é enviado para o
nome, o cenário é `INCONCLUSIVE` e os seguintes não começam. Se a requisição pode ter
chegado ao serviço, o
nome vai ao relatório, pelo apelido do cenário, como **possível sobra**, a limpeza
fica incompleta e a saída é 3: o operador confere e remove à mão, com a autorização
dele. `UnicodeDecodeError` e `ResponseParserError` na chamada ao SDK são tratados
como resposta inutilizável, com `INCONCLUSIVE`; a mensagem ou o corpo recusado não
é copiado para a evidência. `ConnectTimeoutError` e `EndpointConnectionError` do
transporte fixado falham ao estabelecer conexão e não inventam possível sobra.
Validação de parâmetros e ausência de credenciais para assinar, comprovadamente
anteriores ao envio, continuam erros do harness sem possível efeito. Outras
exceções de programação não são convertidas em observação remota: propagam e
continuam `HARNESS_ERROR`. Se interromperem uma tentativa de criação sem
confirmação nem prova de recusa antes do envio, também impedem continuar e deixam
limpeza incompleta/saída 3; a classe do cenário permanece erro do harness.
Uma releitura de existência nunca recupera a autoria do nome incerto.
O relatório separa o que a execução criou e confirmou ausente (`created`,
`created_confirmed_absent`) do que pode ter sobrado (`possible_leftovers`). Uma imagem
é registrada antes do `PutImage`, porque uma resposta perdida pode tê-la gravado, mas
só num repositório que a execução criou. Se um nome de teste já existir, a criação
falha com resposta, a execução para e esse repositório fica como estava. As camadas
não têm ação de exclusão na API: saem com o repositório, e a releitura dele é a
última conferência. Leitura: `DescribeRepositories` sem `repositoryNames`, ou com
`nextToken`/`maxResults`, é recusada antes do envio (sem nomes a API lista todos os
repositórios do registro); as outras leituras exigem o `repositoryName`. Isso é uma
guarda do backend e não substitui a policy da role. A limpeza roda depois de cada cenário; uma
limpeza incompleta para a execução (os cenários seguintes não começam) e a reprova.

Imagens arquivadas (se o K-15 equivalente for autorizado) são cobradas pelo mínimo
de 90 dias — o owner decide na janela se as apaga assim mesmo; enquanto não forem
apagadas, a releitura as trata como recurso ainda presente.

### 7.4 Credenciais, identificadores de configuração e saneamento

Decisão do owner de 2026-11-05 (#9): configuração não é credencial.

- **Credenciais.** O token OIDC e o arquivo dele, as credenciais temporárias da
  sessão, chaves de acesso, session tokens e senhas nunca aparecem em log, relatório,
  artifact ou evidência. O token fica num arquivo privado do job (`umask 077`, criado
  só se não existir), é apagado quando o harness termina e nenhum `secrets.*` é lido.
  Limite: se o passo for morto antes do `rm`, o arquivo fica no disco do runner até a
  VM ser descartada; ele não entra no artifact, que leva só `report/`.
- **Identificadores de configuração.** Conta, região, nome e ARN da role e prefixo são
  configuração. No log do job eles podem aparecer, inclusive no cabeçalho do passo que
  os recebe pelo `env`, e isso não é, por si, vazamento de credencial. Eles não vão
  para secrets por causa do log.
- **`add-mask`.** Continua, como defesa, a partir do passo que o registra. Nem a
  variable nem o `add-mask` ocultam o que o runner já imprimiu, como o cabeçalho do
  próprio passo; este roteiro não promete isso.
- **Saneamento para exportação.** O relatório, o artifact e os handoffs publicados
  mascaram o ID de 12 dígitos da conta e qualquer ARN/URI que o contenha, antes de
  serem gravados ou publicados; o ID da conta aparece, no máximo, como marcador fixo
  (ex.: `************`), e um relatório com resíduo não é gravado.
- **Conferência antes do uso.** Cada valor de configuração é conferido no formato
  antes de qualquer escrita no log, porque um valor com quebra de linha levaria um
  comando de workflow ao log. Isso é proteção contra injeção, não mascaramento.

Na implementação da fase 1, o `real_backend.Masker` troca, nesta ordem, os nomes de
teste pelo apelido do cenário, todo ARN por `arn:***`, a conta configurada e qualquer
número isolado de 12 dígitos por `************`, o nome da role e o da sessão, e todo
nome `image-base-*` por um marcador. O relatório só é gravado se, depois da máscara,
nada disso sobrar; senão, fica só um aviso. No workflow, a conta, o ARN da role, o
nome da role e o prefixo viram máscara do log, como defesa, no passo que lê as
variáveis. O GitHub não mascara variáveis e mostra o `env` de um passo no cabeçalho
dele; esse cabeçalho pode trazer os identificadores, e isso é aceito. Só o passo
"Check the configuration" recebe as variáveis, e os outros as leem de arquivos do job.

### 7.5 Execução da fase 1: workflow por dispatch sobre o `develop`

Este item substitui a branch de teste cortada de `7d1a379` e o disparo por push. A
execução usa o workflow `.github/workflows/ki11-ecr-model-conformance.yml`, só por
`workflow_dispatch`, com as entradas `sha` (o head da branch disparada) e `window` (o
identificador da janela). Ele tem `contents: read` e `id-token: write`, nenhum
Environment (que mudaria o subject do token) e uma `concurrency` própria que não
cancela uma execução em curso. Assume a role única de pipeline do #20 pelo mecanismo
da KI-21: o ARN por variável do repositório, um token OIDC novo num arquivo do job e
um perfil de web identity. Cada valor de configuração é conferido antes de o token
ser pedido.

O harness roda com `--backend real`, sem importar `model_backend`, nesta ordem: a
configuração e a conferência de si mesmo (com `model_fields=None`, a tabela do §7.1
contra `PHASE1_IAM_ACTIONS` e as tabelas da fase 1); um `sts:GetCallerIdentity`, que
não exige permissão e precisa mostrar a conta e a sessão da role configuradas, antes
de qualquer chamada ao ECR; o catálogo, cenário a cenário, cada um com a sua limpeza;
o relatório mascarado. Classes por cenário: `CONFORMS`, `DIVERGES` (o ECR difere do
resultado previsto pelo modelo), `INCONCLUSIVE` (sem resposta, ou com uma resposta que
nada diz do modelo: 401, 403, 5xx, throttling, limites, KMS), `NOT_EXECUTED`,
`NOT_STARTED` e `HARNESS_ERROR`, contados à parte. Um `NOT_EXECUTED` nunca conta como
comprovado, e um id coberto em parte nunca é `CONFORMS`. Saída, pela pior condição: 2
recusa antes do ECR; 3 limpeza incompleta; 4 erro do harness, ou nenhum cenário
executado; 1 divergência (`FAIL`); 5 inconclusivo; 0 só com tudo conforme e toda
limpeza confirmada. Assim, uma execução com inconclusivo e sem pior condição sai com 5;
uma execução sem `FAIL` com `NOT_EXECUTED` e os demais conformes sai com 0, com os
`NOT_EXECUTED` contados à parte; uma execução só com `NOT_EXECUTED` sai com 4. Contra o
modelo, a regra da fase 0 continua: `FAIL` ou `NOT_EXECUTED` reprovam.

Os cenários que usam a outra conta ou a outra região do catálogo, derivados por teste
contra o modelo, são o SC-M01 (outra região), o SC-M03 e o SC-H11 (outra conta); com o
`RealBackend` ficam `NOT_EXECUTED`, e contra o modelo continuam executados.
Não executados na fase 1, com o motivo em `real_backend.PHASE1_NOT_EXECUTED`: SC-M01
(outra região), SC-M02 e SC-H-15 (`registryId` implícito; o backend sempre envia o
explícito), SC-M03 (`grant_account`, F4), SC-M05 (regras de nome sobre nomes sem
prefixo), SC-M17 (prevê `Unsupported`, que fala do modelo e não do ECR), SC-M24,
SC-H-24, SC-M26 e SC-M36 (`set_image_status`), SC-M44 (`set_blob_availability`), SC-M49
e SC-FAULT (faltas injetadas). As 11 hipóteses alternáveis também ficam
`NOT_EXECUTED`, porque o backend real não força leitura. São 24 de 73; os outros 49
rodam. Contra o modelo, atrás de um dublê do cliente, os 49 reproduzem o resultado da
fase 0 (teste offline).

**E-5, `ecr:BatchCheckLayerAvailability@TE-3` (#234).** Depois do `SC-M08` e antes do teardown, a execução hospedada lê
de volta uma camada que o próprio cenário semeou (a de `layers` do manifesto, não a do config), no repositório
temporário do cenário. O resultado fica no campo `te3` da linha do `SC-M08` e em `e5_pairs`, **separado do veredito M/H**: um 403
ou um erro nessa leitura não muda o `SC-M08` nem o `SC-H-20`. Só `OBSERVED` conta: status HTTP exatamente 200, o digest pedido em
`AVAILABLE` e nenhuma falha. Nenhum repositório é criado só para a prova.

O que a execução ainda exige, nenhum item preparado aqui: o workflow no `develop` (a
branch padrão, a única de onde um workflow só de dispatch pode ser disparado); a
autorização detalhada do owner; a policy inline da role única com as 11 ações de
`PHASE1_IAM_ACTIONS` só no prefixo de teste (emenda da CL-10); o read-back da role
antes da janela; e as variáveis `FACTORY_V2_DEV_ACCOUNT`,
`FACTORY_V2_DEV_OPERATOR_ROLE_ARN`, `FACTORY_V2_DEV_ECR_TEST_PREFIX` e
`FACTORY_V2_DEV_ECR_TEST_REGION`, criadas e confirmadas pelo owner. A matriz são as 11 ações de
`PHASE1_IAM_ACTIONS` (§7.1), com `ListImageReferrers` autorizada por `ecr:BatchGetImage`,
pela decisão do owner de 2026-11-04. A criação dos repositórios de teste não leva tags,
porque `ecr:TagResource` não está na matriz.

## 8. Perguntas ao owner (leituras do modelo a confirmar)

Nenhuma leitura do modelo pareceu errada ou ambígua ao escrever os cenários: cada
cenário reproduz o comportamento documentado nas premissas e o resultado observado
confere. Não há, portanto, pergunta aberta sobre o modelo nesta fase. As hipóteses
`H-xx` permanecem **não decididas por natureza** — é exatamente o que a fase 1
resolve contra o ECR real; o modelo não as prova e os cenários não pretendem
prová-las. Se, na revisão do harness pelo Codex (que antecede a fase 1), alguma
leitura for contestada, ela entra aqui como pergunta e o modelo não é alterado.

## 9. O que esta fase não prova

Um catálogo verde prova o comportamento do **modelo**, não o do ECR hospedado.
Ficam sem prova, para a fase 1: cada hipótese `H-xx`, a consistência
leitura-depois-de-escrita, o lifecycle assíncrono, a tradução real de formato, a
transferência real de blobs, a API HTTP do registro, permissões reais de IAM,
políticas de repositório, KMS, scanning e replicação.
