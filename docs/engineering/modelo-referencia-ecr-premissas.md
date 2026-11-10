# KI-07 — Modelo de referência ECR offline

| Informação | Valor |
| --- | --- |
| Tarefa | KI-07, brief `kiro-ki-07-08-09.md` (owner, 2026-10-23): modelo de referência só de testes, independente do adapter, para a porta `ImageRegistry` |
| Branch | `v2-02/kiro-ecr-reference-model`, base `0f433f355ccbe3de71304355aa248ab3fe814ed8` (`v2-00/claude-foundation`) |
| Caminhos | `tests/reference_ecr/model.py`, `tests/reference_ecr/test_reference_model.py`, `tests/reference_ecr/__init__.py` |
| Insumos | a preparação do KI-07 (`_out/kiro/ki07-preparation-9555323/`: casos E-01 a E-39, hipóteses H-01 a H-17, perguntas) e as decisões do brief para Q-T1 a Q-T3, Q-R1 e Q-M1 a Q-M5 |
| Destino | contrato CL-13 (adapter ECR), do integrador. Este documento não é contrato: não define adapter, transporte, `Protocol` nem mapeamento de erros |
| O que prova | só o comportamento modelado. Nenhuma conformidade com o ECR hospedado, que fica com a M3-09 |

## 1. Subconjunto modelado

O modelo imita seis operações da API do ECR, uma requisição modelada por chamada (Q-T1, Q-T3): `DescribeRepositories`, `DescribeImages`, `BatchGetImage`, `PutImage`, `ListImageReferrers` e `BatchCheckLayerAvailability`. Os nomes dos parâmetros e as chaves das respostas são os da API Reference, em camelCase. Por simplificação, uma chave opcional sem valor fica ausente, e `nextToken` não aparece na última página; quem consome deve ler as duas com valor padrão.

| Item da decisão Q-M1 | No modelo |
| --- | --- |
| Registros por (conta, região) | `FakeWorld.registry(conta, região)`; `FakeWorld.client(conta, região)` representa requisições assinadas por uma conta e enviadas ao endpoint de uma região |
| Repositórios com as quatro mutabilidades e filtros `WILDCARD` | `FakeRegistry.create_repository(nome, mutability=..., exclusion_filters=...)` |
| Blobs por repositório, presença por digest | `FakeRegistry.seed_blobs(...)`; `BatchCheckLayerAvailability` os lê |
| Manifestos por digest com os bytes exatos e o tipo declarado | `PutImage` guarda o texto enviado sem reescrevê-lo; `BatchGetImage` por digest devolve esse texto |
| Índice → filhos e manifesto → config e camadas | `ReferencedImagesNotFoundException` e `LayersNotFoundException`, sem efeito |
| Tags → digest | `ImageTagAlreadyExistsException` e `ImageAlreadyExistsException` |
| Referrers por sujeito, com `artifactType` e status | manifestos com `subject`, listados por `ListImageReferrers` |
| Páginas com token opaco e limites documentados | `DescribeImages`, `DescribeRepositories`, `ListImageReferrers` |
| `images` e `failures` por item | `BatchGetImage` (e `layers`/`failures` em `BatchCheckLayerAvailability`) |
| Arquivamento e restauração | `FakeRegistry.set_image_status(...)` e `set_blob_availability(...)`, só de teste, sem motor de lifecycle |
| Tags legadas do cosign | tags comuns, sujeitas à mutabilidade; nunca referrers |
| Conversão de formato na leitura por tag | hipótese H-04, desligada por padrão |
| Fora | motor de lifecycle assíncrono, replicação, pull-through cache, scanning, KMS, templates de criação de repositório e a API HTTP do registro |

## 2. Superfície

### 2.1 Operações (`ECRClient`)

| Operação | Parâmetros | Resposta |
| --- | --- | --- |
| `describe_repositories` | `registryId`, `repositoryNames` (1 a 100), `maxResults` (1 a 1000, padrão 100), `nextToken` | `repositories` com `registryId`, `repositoryName`, `repositoryArn`, `repositoryUri`, `imageTagMutability` e `imageTagMutabilityExclusionFilters` quando há filtros; `nextToken` enquanto houver página |
| `describe_images` | `repositoryName`, `registryId`, `imageIds` (1 a 100), `filter` (`imageStatus`, `tagStatus`), `maxResults` (1 a 1000, padrão 100), `nextToken` | `imageDetails` com `registryId`, `repositoryName`, `imageDigest`, `imageManifestMediaType`, `imageStatus`, `imageTags` quando há tag e `subjectManifestDigest` quando é referrer; `nextToken` |
| `batch_get_image` | `repositoryName`, `imageIds` (1 a 100), `registryId`, `acceptedMediaTypes` (1 a 100) | `images` com `registryId`, `repositoryName`, `imageId`, `imageManifest`, `imageManifestMediaType`; `failures` com `imageId`, `failureCode`, `failureReason` |
| `put_image` | `repositoryName`, `imageManifest` (1 a 4.194.304 caracteres), `registryId`, `imageManifestMediaType`, `imageTag` (1 a 300), `imageDigest` | `image` com `registryId`, `repositoryName`, `imageId`, `imageManifest`, `imageManifestMediaType` |
| `list_image_referrers` | `repositoryName`, `subjectId` (`imageDigest`), `registryId`, `filter` (`artifactStatus`, até 5 `artifactTypes` de 1 a 255 caracteres), `maxResults` (1 a 50, padrão 20), `nextToken` | `referrers` com `digest`, `mediaType`, `size`, `artifactStatus`, `artifactType` e `annotations` quando existem; `nextToken` |
| `batch_check_layer_availability` | `repositoryName`, `layerDigests` (1 a 100, até 1000 caracteres cada), `registryId` | `layers` com `layerDigest` e `layerAvailability`; `failures` com `layerDigest`, `failureCode`, `failureReason` |

Erros saem como `ECRError(code)`. O status HTTP vem da tabela `DOCUMENTED_ERROR_STATUS`, que só tem códigos das seis páginas e dos erros comuns; um código fora dela é recusado na construção. `ResponseLost` representa uma requisição sem resposta, com o campo `applied` só para o arranjo e o oráculo do teste. `NotModelled` marca entrada fora do subconjunto e não afirma nada sobre o ECR.

Ordem das checagens em toda operação (H-26): falta armada, parâmetros (`InvalidParameterException`), repositório (acesso, depois `RepositoryNotFoundException`) e a operação.

### 2.2 Arranjo só de teste

Nenhum destes métodos é operação do ECR. Eles fazem o papel da infraestrutura como código, dos uploads de blob, das políticas de repositório e das ações de arquivamento.

| Método | Faz |
| --- | --- |
| `FakeWorld(hypotheses=Hypotheses(...))` | cria o mundo com as leituras escolhidas para as hipóteses configuráveis (seção 4) |
| `FakeWorld.registry(conta, região)` | o registro, criado vazio no primeiro uso (toda conta tem um registro privado padrão) |
| `FakeWorld.client(conta, região)` | o cliente que chama as seis operações |
| `FakeRegistry.create_repository` | repositório com nome, mutabilidade e filtros validados como na API |
| `FakeRegistry.grant_account` | deixa outra conta usar o repositório, no lugar de uma política de repositório |
| `FakeRegistry.seed_blobs`, `set_blob_availability` | blobs presentes, `AVAILABLE` ou `ARCHIVED` |
| `FakeRegistry.set_image_status` | `ACTIVE`, `ARCHIVED` ou `ACTIVATING`, na hora e sem mexer em tags |
| `FakeWorld.fail`, `FakeWorld.fail_item` | faltas determinísticas (seção 7) |

## 3. Origem de cada comportamento

Origem: **D** documentado (fonte oficial na seção 9), **S** simplificação do modelo, **H** hipótese (seção 4). As classes de teste estão em `tests/reference_ecr/test_reference_model.py`.

| # | Comportamento | Origem | Fonte | Testes |
| --- | --- | --- | --- | --- |
| M-01 | Cada (conta, região) é um registro; outra região é outro registro, com outro conteúdo ou `RepositoryNotFoundException` | D | AWS-UG-REG | `RegistriesAndAddressing` |
| M-02 | `registryId` omitido é o registro da conta que chama, na região do endpoint | H-15 | AWS-PUT ("default registry"), AWS-UG-REG | `test_default_registry_is_the_callers_own` |
| M-03 | Outra conta só alcança um repositório com concessão; sem ela, `AccessDeniedException` (403) | D, com a concessão como S | AWS-UG-RPOL, AWS-ERR | `test_cross_account_call_without_grant_is_access_denied`, `test_granted_account_reaches_the_other_registry` |
| M-04 | Repositório ausente é `RepositoryNotFoundException` em toda operação, nunca "sem imagens"; um push não cria repositório | D | páginas das operações; AWS-UG-RCT (create-on-push exige template) | `test_absent_repository_is_an_error_for_every_operation` |
| M-05 | Nome de repositório: padrão documentado, 2 a 256 caracteres | D | AWS-PUT, AWS-DR | `RepositoryArrangement` |
| M-06 | Mutabilidade `MUTABLE`, `IMMUTABLE`, `IMMUTABLE_WITH_EXCLUSION` (o filtro libera a tag) e `MUTABLE_WITH_EXCLUSION` (o filtro trava a tag), com 1 a 5 filtros `[0-9a-zA-Z._*-]{1,128}` | D | AWS-UG-TAG, AWS-TMX | `TagsAndMutability` |
| M-07 | `*` casa qualquer sequência, inclusive vazia; o resto é literal; casa a tag inteira; diferencia maiúsculas | H-27 | — | `test_wildcard_reading_h27` |
| M-08 | O digest é o sha256 do texto exato enviado; reserializar o mesmo JSON dá outra imagem | D (sha256 do manifesto), H-20 (UTF-8 da string) | AWS-IDET, OCI-IMG | `test_digest_is_the_sha256_of_the_exact_text`, `test_reserialised_manifest_is_another_image` |
| M-09 | `imageDigest` diferente do calculado: `ImageDigestDoesNotMatchException`, sem efeito | D | AWS-PUT | `test_declared_digest_mismatch_is_refused_without_effect` |
| M-10 | Manifesto sem `mediaType` exige `imageManifestMediaType` | D (código: H-26) | AWS-PUT | `test_media_type_is_required_when_the_manifest_has_none` |
| M-11 | `imageManifestMediaType` diferente do `mediaType` do conteúdo | H-19 | — | `test_media_type_conflict_follows_h19` |
| M-12 | Manifesto de imagem exige config e camadas como blobs `AVAILABLE` do mesmo repositório; senão `LayersNotFoundException`, sem efeito | D; blob `ARCHIVED` recusado é H-23 | AWS-PUT, AWS-BCLA | `test_layers_must_be_blobs_of_the_same_repository`, `test_missing_config_blob_is_layers_not_found`, `test_archived_blob_does_not_satisfy_a_layer` |
| M-13 | Índice (OCI ou lista Docker) exige os filhos como imagens do mesmo repositório; senão `ReferencedImagesNotFoundException`, sem efeito | D; filho de qualquer status é H-23 | AWS-PUT, AWS-UG-MULTI | `test_index_needs_its_children_in_the_repository`, `test_a_docker_manifest_list_is_an_index_too` |
| M-14 | Manifesto com `subject` ausente é aceito | D para a OCI, H-21 para o ECR | OCI-DIST | `test_a_referrer_is_accepted_before_its_subject` |
| M-15 | Manifesto de 1 a 4.194.304 caracteres e tag de 1 a 300 | D (código: H-26) | AWS-PUT | `test_manifest_and_tag_length_limits` |
| M-16 | Manifesto que não é objeto JSON é `InvalidParameterException` | H-26 | — | `test_a_manifest_must_be_a_json_object` |
| M-17 | Schema 1 e tipos desconhecidos levantam `NotModelled` | S (o ECR aceita schema 1) | AWS-UG-FMT | `test_schema_1_and_unknown_media_types_are_outside_the_model` |
| M-18 | Tag mutável vai para o novo digest; a imagem antiga continua, sem a tag | D (a tag muda); imagem antiga presente é H-23 | AWS-UG-TAG | `test_mutable_repository_moves_a_tag_and_keeps_the_old_image` |
| M-19 | Tag imutável já existente em outro digest: `ImageTagAlreadyExistsException`, sem efeito nenhum | D (o erro); sem efeito é H-26 | AWS-PUT | `test_immutable_repository_refuses_an_existing_tag_without_effect` |
| M-20 | Nada muda (mesmo digest, tag ausente ou já nele): `ImageAlreadyExistsException`, sem efeito; a exceção não confirma nada depois dela | D | AWS-PUT | `test_identical_push_is_image_already_exists_and_confirms_nothing`, `test_untagged_repush_is_image_already_exists` |
| M-21 | O mesmo caso com a tag imutável | H-06 | AWS-PUT | `test_identical_push_on_an_immutable_tag_follows_h06` |
| M-22 | Retag: `PutImage` do mesmo manifesto com tag nova acrescenta a tag | D | AWS-UG-RETAG | `test_retagging_an_existing_image_adds_a_tag` |
| M-23 | `PutImage` não tem precondição, versão nem CAS: o último escritor vence | D | AWS-PUT | `test_put_image_has_no_precondition_parameter`, `InterleavingsWithoutLocks` |
| M-24 | Novo push de imagem arquivada a restaura; no modelo, `ACTIVE` na hora | D (restaura), H-24 (na hora) | AWS-UG-ARC | `test_repushing_an_archived_image_restores_it` |
| M-25 | `DescribeImages`: 1 a 100 ids; `maxResults` 1 a 1000, padrão 100; paginação proibida com ids | D (código: H-26) | AWS-DI | `DescribeImagesOperation` |
| M-26 | Filtro `imageStatus` padrão `ACTIVE`; `tagStatus` `TAGGED`, `UNTAGGED`, `ANY` | D; `tagStatus` padrão `ANY` e só em listagem é S | AWS-DIF | `test_default_listing_returns_only_active_images`, `test_tag_status_filter` |
| M-27 | Por id, o filtro de status também vale | H-03 | AWS-DIF, AWS-UG-ARC | `test_archived_image_asked_by_id_follows_h03` |
| M-28 | Id sem imagem, ou com tag e digest que não batem, falha a chamada inteira com `ImageNotFoundException`; imagem pedida duas vezes sai uma vez | D (o código), H-28 (a chamada inteira), S (repetição) | AWS-DI | `test_absent_tag_is_image_not_found_exception`, `test_tag_and_digest_that_disagree_is_image_not_found` |
| M-29 | Uma entrada por imagem, com todas as tags | H-13 | AWS-DI (exemplo), AWS-UG-RETAG | `test_by_tag_one_entry_carries_every_tag`, `test_entry_per_tag_reading_h13` |
| M-30 | Campos de `ImageDetail` modelados: digest, tags, tipo do manifesto, status, `subjectManifestDigest` | D | AWS-IDET | `test_a_referrer_is_an_image_with_its_subject` |
| M-31 | `BatchGetImage`: `images` e `failures` na mesma resposta 200; uma resposta por id **distinto** pedido, correlacionada por identificador; ordem e repetições não são garantidas (observado no run 42345720092: `[r1, absent, r1]` devolveu 1 imagem e 1 falha). Para **um** id pedido, duas ou mais imagens iguais em `registryId`, `repositoryName`, `imageId.imageDigest`, `imageManifestMediaType` e `imageManifest`, que só diferem na tag, contam como uma resposta: observado uma vez, não documentado (K-07 da janela DEV de 2026-11-10, run 42735858377: um índice com duas tags, lido por digest, voltou em duas entradas, uma por tag); a referência do `BatchGetImage` não diz quantas entradas uma imagem de várias tags gera. É a W2 da CL-13 (§6.2) e o K-13 do harness; o modelo continua a devolver uma entrada por id | D; a cobertura exata é H-12; observado contra o ECR real | AWS-BGI | `test_well_formed_ids_report_images_and_failures_per_item`, `test_a_repeated_id_is_answered_once_by_identifier` |
| M-32 | Id malformado (sem tag e sem digest, digest não-sha256, ou tag fora de 1 a 300) falha a **chamada inteira** com `InvalidParameterException` (observado no run 42345720092), não como falha por item; os códigos `MissingDigestAndTag`/`InvalidImageDigest`/`InvalidImageTag` continuam na tabela de erros e injetáveis por `fail_item`, mas não são emitidos para a entrada malformada do próprio pedido; um id bem-formado que apenas não encontra imagem segue como falha por item (`ImageNotFound`, `ImageTagDoesNotMatchDigest`) | D (`InvalidParameterException`), H-26 (as condições); observado contra o ECR real | AWS-IFAIL, AWS-BGI | `test_a_malformed_id_fails_the_whole_call`, `test_well_formed_ids_report_images_and_failures_per_item` |
| M-33 | Por digest, o texto armazenado, sem tradução | D | AWS-UG-FMT | `test_by_digest_returns_the_stored_text_and_type`, `test_no_translation_by_digest` |
| M-34 | Sem `acceptedMediaTypes`, o manifesto armazenado de qualquer tipo, índice inclusive; os valores válidos são os três documentados | D (valores), H-05 (índices) | AWS-BGI | `test_an_index_is_returned_without_accepted_media_types`, `test_accepted_media_types_are_the_documented_values_h05` |
| M-35 | Tradução na leitura por tag, só manifesto de imagem, Docker V2 schema 2 ↔ OCI | H-04 (desligada) | AWS-UG-FMT | `test_translation_by_tag_is_off_by_default`, `test_translation_by_tag_reading_h04_returns_other_bytes`, `test_an_index_is_never_translated` |
| M-36 | Imagem que não está `ACTIVE` não é lida por `BatchGetImage` | D (arquivada não é puxada), H-03 (o código), H-24 (`ACTIVATING`) | AWS-UG-ARC | `test_inactive_image_failure_follows_h03`, `test_activating_is_not_yet_pullable` |
| M-37 | Nenhum tipo aceito representa a imagem | H-25 | — | `test_unacceptable_media_type_failure_follows_h25` |
| M-38 | `ListImageReferrers`: sujeito por digest; 1 a 50, padrão 20; `artifactStatus` padrão `ACTIVE`; até 5 `artifactTypes` de 1 a 255 caracteres | D | AWS-LIR, AWS-LIRF | `ListImageReferrersOperation` |
| M-39 | Cada referrer traz `digest`, `mediaType`, `size` (bytes do manifesto), `annotations`, `artifactStatus`, `artifactType` | D | AWS-IREF | `test_referrers_report_digest_type_size_status_and_artifact_type` |
| M-40 | Sem `artifactType`, vale o `mediaType` do config | D para a API OCI, H-22 para o ECR | OCI-DIST | idem |
| M-41 | Sujeito ausente do repositório | H-10 | AWS-LIR | `test_absent_subject_follows_h10` |
| M-42 | Tag legada `sha256-<hex>.sig` é tag comum, imutável num repositório imutável, e nunca referrer | D | OCI-DIST, COSIGN-SIG, AWS-UG-TAG | `test_a_legacy_signature_tag_is_not_a_referrer`, `test_legacy_signature_tag_is_an_ordinary_immutable_tag` |
| M-43 | Um referrer pode ter referrers; o modelo não fixa profundidade de cópia | D (o `subject` aponta qualquer manifesto), H-16 | OCI-IMG | `test_a_referrer_can_have_referrers` |
| M-44 | `BatchCheckLayerAvailability`: 1 a 100 digests de até 1000 caracteres; `AVAILABLE` ou `ARCHIVED`; por repositório | D; ausente é H-18; malformado é H-26 | AWS-BCLA | `BatchCheckLayerAvailabilityOperation` |
| M-45 | `DescribeRepositories`: 1 a 100 nomes; 1 a 1000, padrão 100; sem paginação com nomes; ARN e URI do exemplo | D; um nome ausente falha a chamada (H-28); listar outra conta é `AccessDeniedException` (H-11) | AWS-DR | `DescribeRepositoriesOperation` |
| M-46 | Página: token opaco, ausente no fim; com o estado parado, nenhum item repetido ou omitido, e o conjunto não depende de `maxResults`; nada é snapshot | D (opaco, ausente no fim), H-02 (cursor) | AWS-DI, AWS-LIR, AWS-DR | `test_listing_pages_are_opaque_and_independent_of_the_page_size`, `test_pages_default_to_20_and_stop_at_50` |
| M-47 | Token desconhecido ou de outra consulta é `InvalidParameterException`; o mesmo token pode ser reusado | H-26, S | — | `test_a_token_belongs_to_its_query` |
| M-48 | Código e status de cada erro são os documentados; `ThrottlingException`, `ImageNotFoundException` e `RepositoryNotFoundException` dividem o 400 | D | AWS-ERR e páginas das operações | `test_error_codes_carry_their_documented_status`, `test_throttling_is_a_400_and_the_model_never_retries` |
| M-49 | Uma requisição por chamada; o modelo nunca repete | decisão Q-R1 do brief | — | `test_throttling_is_a_400_and_the_model_never_retries` |
| M-50 | Listagens na ordem do primeiro push; `imageTags` **sem ordem garantida** (a API Reference não documenta ordem; observado no run 42345720092: tags em ordem de push `['z-tag', 'a-tag']`, não lexicográfica); quem consome compara tags como conjunto | D (`imageTags` sem ordem documentada); observado contra o ECR real | AWS-IDET | `test_listing_follows_the_order_of_the_first_push`, `ImageTagsHaveNoGuaranteedOrder` (regressão) |

## 4. Hipóteses

As hipóteses H-01 a H-17 são as da preparação; H-18 em diante surgiram na modelagem. Quando há duas leituras plausíveis, a escolha é um campo de `Hypotheses`, e o teste `HypothesisSwitches.test_defaults` fixa os padrões. Todas ficam para a conformidade hospedada (M3-09).

| # | Tema | Escolha do modelo | Campo de `Hypotheses` e alternativas |
| --- | --- | --- | --- |
| H-01 | Repetição automática e resposta perdida por transporte | o modelo responde uma vez por chamada e nunca repete; a resposta perdida é uma falta injetável | — (Q-R1 decidiu: tentativas do SDK desligadas) |
| H-02 | Snapshot, ordem e duplicatas entre páginas | o token retoma depois do último item devolvido; com o estado parado, nada se repete nem se perde; um item novo aparece numa página seguinte | — |
| H-03 | Imagem arquivada nas leituras | `DescribeImages` por id aplica o filtro de status (sem filtro, `ImageNotFoundException`); `BatchGetImage` responde `ImageNotFound` | `describe_by_id_applies_status_filter` (`False`); `inactive_image_failure` (`ImageInaccessible`) |
| H-04 | Tradução na leitura por tag | desligada | `translate_on_tag_read` (`True`: texto sintético de outro tipo, com outro sha256, e `imageId.imageDigest` igual ao armazenado) |
| H-05 | Índices em `BatchGetImage` | sem `acceptedMediaTypes`, devolve o índice armazenado; tipos de índice em `acceptedMediaTypes` são `InvalidParameterException` | `accepted_media_types_include_indexes` (`True`) |
| H-06 | Push idêntico com tag imutável | `ImageAlreadyExistsException` | `identical_push_on_immutable_tag` (`ImageTagAlreadyExistsException`) |
| H-07 | Consistência leitura-depois-de-escrita | imediata; nenhum teste do adapter deve depender disso | — (exigiria motor assíncrono) |
| H-08 | Sufixos `.att` e `.sbom` | tags comuns; o modelo não conhece sufixos | — |
| H-09 | Versões de cosign e ORAS | fora do modelo | — |
| H-10 | `ListImageReferrers` com sujeito ausente | devolve os referrers que apontam o digest, talvez nenhum | `referrers_of_absent_subject` (`ImageNotFoundException`, `InvalidParameterException`) |
| H-11 | Permissão parcial e outra conta | sem concessão, `AccessDeniedException`; repositório inexistente noutra conta também | `cross_account_absent_repository` (`RepositoryNotFoundException`) |
| H-12 | Cobertura dos ids em lote | uma resposta por id **distinto** pedido, correlacionada por identificador; ordem e repetições não são garantidas (observado contra o ECR real, run 42345720092; a leitura antiga "na ordem, com repetições" foi retirada). Para um id, imagens iguais nos cinco campos de M-31, que só diferem na tag, contam como uma resposta: observado uma vez (run 42735858377), não documentado; o modelo devolve uma entrada por id e não reproduz essa forma | — (resposta malformada fica com o dublê roteirizado) |
| H-13 | Várias entradas por digest em `DescribeImages` | uma entrada por imagem, com todas as tags | `describe_images_entry_per_tag` (`True`: uma entrada por tag) |
| H-14 | Endpoint OCI de referrers | fora (sem API HTTP do registro) | — |
| H-15 | Registro padrão sem `registryId` | o da conta que chama, na região do endpoint | — |
| H-16 | Profundidade do grafo de anexos | sem limite: um referrer pode ter referrers; o modelo não define cópia completa | — |
| H-17 | Anexos anteriores à OCI 1.1 pela API de referrers | fora (sem índice de fallback) | — |
| H-18 | Camada ausente em `BatchCheckLayerAvailability` | falha `MissingLayerDigest` | `absent_layer` (`UNAVAILABLE`) |
| H-19 | `imageManifestMediaType` diferente do `mediaType` do conteúdo, **ao criar uma imagem nova** | `InvalidParameterException` | `media_type_conflict` (`store_declared`) — a checagem só vale para um push novo; num reenvio do mesmo digest vale H-29 |
| H-20 | Bytes do digest | sha256 do UTF-8 da string `imageManifest` | — |
| H-21 | Referrer antes do sujeito no ECR | aceito, como a OCI exige | — |
| H-22 | `artifactType` de referrer sem o campo | o `mediaType` do config, como na API OCI | — |
| H-23 | Status nas referências e tag removida | filho de qualquer status satisfaz o índice; blob `ARCHIVED` não satisfaz a camada; a imagem que perde a última tag continua presente | — |
| H-24 | `ACTIVATING` e restauração | `ACTIVATING` não é `ACTIVE` (fora da listagem padrão, sem leitura); a restauração por push é imediata | — |
| H-25 | Nenhum tipo aceito representa a imagem | falha `ImageNotFound` | `unacceptable_media_type_failure` (`ImageInaccessible`) |
| H-26 | Códigos e ordem de validação | parâmetro fora dos limites ou malformado é `InvalidParameterException`, nunca `ValidationException`; ordem: falta, parâmetros, repositório, operação; um erro não deixa efeito; token desconhecido ou de outra consulta é `InvalidParameterException`; filtros só nos dois modos `*_WITH_EXCLUSION` | — |
| H-27 | Curinga dos filtros | ver M-07 | — |
| H-28 | Chamada com vários ids ou nomes | um id ou nome ausente falha a chamada inteira; tag e digest que não batem em `DescribeImages` é `ImageNotFoundException` | — |
| H-29 | Novo push do **mesmo digest** (bytes idênticos) com outro tipo declarado | o ECR decide "nada mudou" pelos bytes armazenados, não pelo cabeçalho declarado: aceita como `ImageAlreadyExistsException` (observado contra o ECR real, run 42345720092); o tipo gravado no primeiro push fica e nenhuma segunda imagem é criada; o conflito de tipo (H-19) não prevalece sobre um reenvio idêntico | — |

### 4.1 Ajustes pela conformidade hospedada (run 42345720092)

A conformidade hospedada da KI-11 rodou o catálogo contra o Amazon ECR real (run
42345720092, janela `dev-v2-j1-20261107`): 44 CONFORMS, 5 DIVERGES, 24
NOT_EXECUTED. Por decisão do Owner (2026-11-07), o modelo foi **ajustado à
semântica documentada e observada do ECR** nas cinco divergências, em vez de
aceitá-las como exceções. As respostas brutas dos runs anteriores são preservadas
como base de comparação e não são alteradas; os 24 NOT_EXECUTED continuam
NOT_EXECUTED. Cada ajuste tem um teste de regressão dirigido em
`tests/reference_ecr/test_real_divergences.py`, alimentado pela resposta real
gravada (procedência no próprio arquivo), que falha no modelo antigo e passa no
novo.

| Divergência | Antes (modelo) | Depois (documentado + observado) |
| --- | --- | --- |
| SC-M31 / SC-H-12 | uma resposta por id pedido, na ordem, com repetições | correlação por identificador; uma resposta por id **distinto**; ordem e repetições não garantidas (`[r1, absent, r1]` → 1 imagem, 1 falha) |
| SC-M32 | id malformado vira falha por item (`MissingDigestAndTag`/`InvalidImageDigest`/`InvalidImageTag`) | id malformado falha a **chamada inteira** com `InvalidParameterException`; só o miss de um id bem-formado é falha por item |
| SC-M50 | `imageTags` em ordem lexicográfica | `imageTags` **sem ordem garantida** (ECR devolveu ordem de push, não lexicográfica); comparar como conjunto |
| SC-H-29 | reenvio do mesmo digest com tipo declarado em conflito é `InvalidParameterException` (H-19) | é aceito como `ImageAlreadyExistsException` (ECR decide "nada mudou" pelos bytes, não pelo cabeçalho); tipo gravado mantido, sem segunda imagem |

O adapter da promoção (`src/distroless_factory/adapters/ecr_registry.py`) não depende
de nenhuma das garantias retiradas: envia um único id por chamada, compara tags por
pertinência (não por ordem) e já trata `ImageAlreadyExistsException` como "já no
lugar". Por isso `src/` não mudou e os testes que usam o modelo como oráculo
(`tests/unit/adapters/test_ecr_registry.py`) seguem verdes.

## 5. Simplificações

- Só digests sha256.
- Sem schema 1 (`NotModelled`), embora o ECR o aceite.
- Blobs têm só presença e disponibilidade: sem conteúdo, tamanho ou API de upload. A transferência de blobs da cópia (HOM) é extensão da CL-13.
- `ImageDetail` sem tamanho, datas, scan e `artifactMediaType`; `Repository` sem `createdAt`, scan e criptografia.
- A concessão a outra conta cobre todas as operações modeladas, sem documento de política nem lista de ações.
- A tradução por tag, quando ligada, produz um texto sintético. Ela não reproduz a tradução real do ECR.
- Mudança de status imediata, sem lifecycle assíncrono; tokens sem expiração.
- Ordem das listagens pelo primeiro push. As tags (`imageTags`) **não têm ordem garantida**: a API Reference não documenta ordem e o ECR real as devolveu em ordem de push, não lexicográfica (run 42345720092, M-50); a enumeração do modelo segue a ordem de atribuição das tags, que é arbitrária e não um contrato, e quem consome compara como conjunto.
- Chave opcional sem valor fica ausente da resposta, e `nextToken` some na última página.

## 6. Modelo × adapter (Q-M4)

O modelo é a API de armazenamento. Ele não:

- mapeia `ECRError` para `AccessDenied`, `Indeterminate`, `RecordConflict` ou `RecordIntegrityError`, nem decide que um erro é ausência;
- conhece `Environment`, artefato, release, unidade, hold, recibo, quarentena ou política de promoção. Traduzir `Environment` em registro e artefato em repositório é trabalho do adapter;
- trata `stable` de forma especial;
- repete chamadas, espera entre releituras ou confirma uma escrita por conta própria;
- define cópia completa ou idempotente.

O que o modelo deixa observável para os testes da CL-13:

- `ImageAlreadyExistsException` não confirma o estado depois dela (M-20);
- `PutImage` não copia nada (M-12, M-13);
- `ThrottlingException` e `ImageNotFoundException` têm o mesmo status, 400 (M-48);
- por tag, os bytes podem não ser os armazenados, quando H-04 está ligada (M-35);
- um índice presente noutro repositório não traz os referrers (`test_an_index_present_elsewhere_does_not_bring_its_referrers`);
- cada artefato tem o próprio repositório, os próprios blobs e o próprio digest (M-12, `test_each_artifact_keeps_its_own_digest`).

A exclusão de escritores (G1) aparece só como intercalação pela API pública (Q-M5): dois clientes escrevem a mesma tag, e o último vence (`InterleavingsWithoutLocks`).

## 7. Faltas injetáveis (Q-M2)

| Falta | Como |
| --- | --- |
| Antes do efeito, por operação | `fail(operação, ECRError(código))` ou `fail(operação, ResponseLost(applied=False))`; nada muda |
| Depois do efeito | `fail("put_image", after=True)` aplica a escrita e levanta `ResponseLost(applied=True)`; com `error=ECRError(...)`, levanta esse erro depois do efeito. Só `put_image` tem efeito. Uma chamada que termina em erro antes do efeito deixa a falta armada para a próxima escrita efetiva |
| Numa página posterior | `fail(operação, erro, when=lambda request: "nextToken" in request)` |
| Por item num lote | `fail_item("batch_get_image", código_de_ImageFailure)` ou `fail_item("batch_check_layer_availability", código_de_LayerFailure)`, com `when(request, item)` |
| Seleção | `when(request)` recebe os parâmetros da chamada pelos nomes da API e `operation`, `callerAccount`, `region` e o `registryId` resolvido; `times` limita os disparos; as faltas disparam na ordem em que foram armadas |

Respostas malformadas (zero ou várias entradas inesperadas, `imageId` trocado, listas inconsistentes) não saem do modelo. Elas ficam com um dublê roteirizado nos testes do adapter, como na CL-06.

## 8. Cobertura dos casos da preparação

| Caso | No modelo |
| --- | --- |
| E-01, E-02, E-03, E-04 | sim: `ImageNotFoundException` e `ImageNotFound`, `RepositoryNotFoundException`, `AccessDeniedException` injetável, `ThrottlingException` 400 injetável |
| E-05 | sim: status por imagem e referrer, filtros padrão, H-03 |
| E-06, E-07, E-08 | sim: M-33 a M-35, M-10, M-11, M-08, M-09 |
| E-09 | em parte: H-13 produz várias entradas por digest; as demais formas malformadas ficam com o dublê |
| E-10, E-11, E-12, E-13 | sim: M-12, M-13; o índice guarda os digests dos filhos; um repositório por artefato |
| E-14 a E-19 | sim: M-06, M-19 a M-23; faltas antes e depois do efeito |
| E-20 | em parte: divergência por intercalação sim; janela de consistência não (H-07) |
| E-21, E-22 | sim: `InterleavingsWithoutLocks` |
| E-23, E-24, E-25 | sim: M-31, M-32, M-44, M-46; falta em página posterior |
| E-26 | em parte: as primitivas exigem blobs e filhos; transferir blobs fica para a extensão da CL-13 |
| E-27, E-28, E-29 | sim: M-42, M-43 e o teste do índice copiado sem referrers |
| E-30 | em parte: status por referrer sim; lifecycle assíncrono não |
| E-31 | não: sem índice de fallback (H-17) |
| E-32, E-33 | sim: M-42, M-38, M-46 e falta em página posterior |
| E-34 | não: API HTTP do registro fora (H-14) |
| E-35 | sim: H-10 |
| E-36, E-37, E-38, E-39 | sim: M-01 a M-04; o mapeamento de artefato para repositório é do adapter; M-12 por repositório |

## 9. Fontes

Páginas da AWS lidas em 2026-10-23, na preparação e de novo nesta tarefa.

| ID | Fonte |
| --- | --- |
| AWS-PUT | [PutImage](https://docs.aws.amazon.com/AmazonECR/latest/APIReference/API_PutImage.html) |
| AWS-BGI | [BatchGetImage](https://docs.aws.amazon.com/AmazonECR/latest/APIReference/API_BatchGetImage.html) |
| AWS-IFAIL | [ImageFailure](https://docs.aws.amazon.com/AmazonECR/latest/APIReference/API_ImageFailure.html) |
| AWS-DI | [DescribeImages](https://docs.aws.amazon.com/AmazonECR/latest/APIReference/API_DescribeImages.html) |
| AWS-DIF | [DescribeImagesFilter](https://docs.aws.amazon.com/AmazonECR/latest/APIReference/API_DescribeImagesFilter.html) |
| AWS-IDET | [ImageDetail](https://docs.aws.amazon.com/AmazonECR/latest/APIReference/API_ImageDetail.html) |
| AWS-DR | [DescribeRepositories](https://docs.aws.amazon.com/AmazonECR/latest/APIReference/API_DescribeRepositories.html) |
| AWS-LIR | [ListImageReferrers](https://docs.aws.amazon.com/AmazonECR/latest/APIReference/API_ListImageReferrers.html) |
| AWS-LIRF | [ListImageReferrersFilter](https://docs.aws.amazon.com/AmazonECR/latest/APIReference/API_ListImageReferrersFilter.html) |
| AWS-IREF | [ImageReferrer](https://docs.aws.amazon.com/AmazonECR/latest/APIReference/API_ImageReferrer.html) |
| AWS-BCLA | [BatchCheckLayerAvailability](https://docs.aws.amazon.com/AmazonECR/latest/APIReference/API_BatchCheckLayerAvailability.html) |
| AWS-ERR | [Common Error Types](https://docs.aws.amazon.com/AmazonECR/latest/APIReference/CommonErrors.html) |
| AWS-TMX | [ImageTagMutabilityExclusionFilter](https://docs.aws.amazon.com/AmazonECR/latest/APIReference/API_ImageTagMutabilityExclusionFilter.html) |
| AWS-UG-TAG | [Preventing image tags from being overwritten](https://docs.aws.amazon.com/AmazonECR/latest/userguide/image-tag-mutability.html) |
| AWS-UG-FMT | [Container image manifest format support](https://docs.aws.amazon.com/AmazonECR/latest/userguide/image-manifest-formats.html) |
| AWS-UG-ARC | [Archiving an image](https://docs.aws.amazon.com/AmazonECR/latest/userguide/archive-image.html) |
| AWS-UG-REG | [Amazon ECR private registry](https://docs.aws.amazon.com/AmazonECR/latest/userguide/Registries.html) |
| AWS-UG-RPOL | [Private repository policies](https://docs.aws.amazon.com/AmazonECR/latest/userguide/repository-policies.html) |
| AWS-UG-RCT | [Repository creation templates](https://docs.aws.amazon.com/AmazonECR/latest/userguide/repository-creation-templates.html) |
| AWS-UG-RETAG | [Retagging an image](https://docs.aws.amazon.com/AmazonECR/latest/userguide/image-retag.html) |
| AWS-UG-MULTI | [Pushing a multi-architecture image](https://docs.aws.amazon.com/AmazonECR/latest/userguide/docker-push-multi-architecture-image.html) |
| OCI-DIST | [OCI Distribution Spec v1.1.1](https://github.com/opencontainers/distribution-spec/blob/v1.1.1/spec.md) |
| OCI-IMG | [OCI Image Spec v1.1.1](https://github.com/opencontainers/image-spec/tree/v1.1.1) |
| COSIGN-SIG | [cosign SIGNATURE_SPEC.md](https://github.com/sigstore/cosign/blob/main/specs/SIGNATURE_SPEC.md) |

Nenhuma credencial foi usada e nenhuma API da AWS foi chamada.

## 10. Testes

- `tests/reference_ecr/test_reference_model.py`: 116 testes, OK em Python 3.12 e 3.15, sem rede e sem skips.
- Suíte completa (`unittest discover -s tests -t .`): 748 testes, OK em Python 3.12 e 3.15, sem skips. Os 632 testes da base `0f433f3` continuam descobertos com os mesmos ids; os 116 novos estão todos em `tests/reference_ecr/`.
- Mutação, fora da worktree: 35 mutantes do modelo, todos pegos pelo módulo.

## 11. O que o modelo não prova

Uma suíte verde prova o comportamento do modelo implementado, não o do ECR. Ficam sem prova: cada hipótese da seção 4, a consistência leitura-depois-de-escrita, o lifecycle assíncrono, a tradução real de formato, a transferência de blobs, a API HTTP do registro, permissões reais de IAM e políticas de repositório, KMS, scanning e replicação. A conformidade hospedada (M3-09) decide as hipóteses.
