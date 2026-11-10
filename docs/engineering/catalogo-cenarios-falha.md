# Catálogo de cenários de falha — Factory Distroless V2 (KI-02)

| Informação | Valor |
| --- | --- |
| Tarefa | KI-02 (quadro V2-00) |
| V1 de referência | `alric-corp/alric-containers-image-base` @ `87e59b4f2b5a5a55fa3d23da1cfcd76ab516ee0f` (lida só por objetos Git) |
| Fontes | testes de lifecycle da V1, anexo A.2 do ADR-0011, procedimento G01, inventário §16 |
| Total de cenários | **77**: os **73** do KI-02 (50 lifecycle + 20 A.2 offline + 3 G01) e os **4** do suplemento da CL-05B (N1–N4) |
| Dado-fonte | [`../../tests/fixtures/scenarios/catalog.json`](../../tests/fixtures/scenarios/catalog.json) |

Este catálogo **organiza** os cenários para os testes de aceite da V2; não os
implementa. Cada cenário tem um ID estável, uma fonte rastreável (`arquivo::teste@SHA` ou seção de documento), o comportamento da V1 em uma
frase, uma proposta **P/C/A/D** (Preservar / Converter / Adaptar / Decidir) e
a etapa-alvo da V2. Nenhum cenário é sem fonte. O teste de consistência
`tests/contracts/test_scenario_catalog.py` garante IDs únicos, campos
obrigatórios e correspondência entre este documento e o JSON.

## Reconciliação de contagens

- **Lifecycle = 50** (inventário §16, "50 cenários, fato"), decompostos em
  `test_lifecycle.py` (23) +
  `test_lifecycle_acceptance.py` (21) +
  `test_release_granularity.py` (6).
  A contagem bate exatamente com §16; os três arquivos de granularidade são
  contados dentro dos 50, como o inventário os descreve.
- **A.2 offline = 20** (anexo A.2 do ADR-0011, matriz de aceite offline).
- **G01 = 3** cenários derivados do procedimento de recuperação DEV de
  2026-10-15 (preflight read-only; replay sob trava; e o achado de que a
  exclusividade de escritores não é tecnicamente garantida). O G01 é um
  procedimento, não um arquivo de teste; por isso a fonte é a seção §16 do
  inventário e o §4/A.4 do ADR-0011, não um `::teste`.
- Diferença explicada: §16 cita "50 de lifecycle" e "20 do A.2"; os 3 do G01
  são acrescentados porque §16 descreve o G01 como fonte de requisito de
  cutover. Nenhum cenário foi inventado para fechar uma contagem.

## Cenários de lifecycle (50) — comportamento a preservar

| ID | Comportamento da V1 | Fonte (`arquivo::teste@SHA`) | P/C/A/D | Etapa-alvo V2 |
| --- | --- | --- | --- | --- |
| `LC-01` | A is selected while newer B has not completed its own soak | `tests/unit/pipeline/release/test_lifecycle.py::test_A_is_selected_while_newer_B_has_not_completed_its_own_soak@87e59b4` | P | V2-02 (lifecycle/rules acceptance; CO-02 after CL-04 ports) |
| `LC-02` | Soak begins at dev approval and cannot be shortened | `tests/unit/pipeline/release/test_lifecycle.py::test_soak_begins_at_dev_approval_and_cannot_be_shortened@87e59b4` | P | V2-02 (lifecycle/rules acceptance; CO-02 after CL-04 ports) |
| `LC-03` | Unapproved or incomplete consumer results never authorize | `tests/unit/pipeline/release/test_lifecycle.py::test_unapproved_or_incomplete_consumer_results_never_authorize@87e59b4` | P | V2-02 (lifecycle/rules acceptance; CO-02 after CL-04 ports) |
| `LC-04` | Partial pair wrong source and ambiguous identity are rejected | `tests/unit/pipeline/release/test_lifecycle.py::test_partial_pair_wrong_source_and_ambiguous_identity_are_rejected@87e59b4` | P | V2-02 (lifecycle/rules acceptance; CO-02 after CL-04 ports) |
| `LC-05` | Recovery hold and monotonic high watermark | `tests/unit/pipeline/release/test_lifecycle.py::test_recovery_hold_and_monotonic_high_watermark@87e59b4` | P | V2-02 (lifecycle/rules acceptance; CO-02 after CL-04 ports) |
| `LC-06` | Already promoted is an idempotent skip | `tests/unit/pipeline/release/test_lifecycle.py::test_already_promoted_is_an_idempotent_skip@87e59b4` | P | V2-02 (lifecycle/rules acceptance; CO-02 after CL-04 ports) |
| `LC-07` | Release units cover node companions and full catalog | `tests/unit/pipeline/release/test_lifecycle.py::test_release_units_cover_node_companions_and_full_catalog@87e59b4` | P | V2-02 (lifecycle/rules acceptance; CO-02 after CL-04 ports) |
| `LC-08` | Target policy never splits or promotes unlisted frameworks | `tests/unit/pipeline/release/test_lifecycle.py::test_target_policy_never_splits_or_promotes_unlisted_frameworks@87e59b4` | P | V2-02 (lifecycle/rules acceptance; CO-02 after CL-04 ports) |
| `LC-09` | Dev soak begins at validation and preserves monotonicity | `tests/unit/pipeline/release/test_lifecycle.py::test_dev_soak_begins_at_validation_and_preserves_monotonicity@87e59b4` | P | V2-02 (lifecycle/rules acceptance; CO-02 after CL-04 ports) |
| `LC-10` | Second tag failure leaves all members held without success receipt | `tests/unit/pipeline/release/test_lifecycle.py::test_second_tag_failure_leaves_all_members_held_without_success_receipt@87e59b4` | P | V2-02 (lifecycle/rules acceptance; CO-02 after CL-04 ports) |
| `LC-11` | All holds are durable before first write | `tests/unit/pipeline/release/test_lifecycle.py::test_all_holds_are_durable_before_first_write@87e59b4` | P | V2-02 (lifecycle/rules acceptance; CO-02 after CL-04 ports) |
| `LC-12` | Final readback failure never marks promoted | `tests/unit/pipeline/release/test_lifecycle.py::test_final_readback_failure_never_marks_promoted@87e59b4` | P | V2-02 (lifecycle/rules acceptance; CO-02 after CL-04 ports) |
| `LC-13` | Recovery keeps holds and preserves newest seen release | `tests/unit/pipeline/release/test_lifecycle.py::test_recovery_keeps_holds_and_preserves_newest_seen_release@87e59b4` | P | V2-02 (lifecycle/rules acceptance; CO-02 after CL-04 ports) |
| `LC-14` | Copy trust and scan failures cannot move any stable tag | `tests/unit/pipeline/release/test_lifecycle.py::test_copy_trust_and_scan_failures_cannot_move_any_stable_tag@87e59b4` | P | V2-02 (lifecycle/rules acceptance; CO-02 after CL-04 ports) |
| `LC-15` | Recovery requires successful prior hom promotion | `tests/unit/pipeline/release/test_lifecycle.py::test_recovery_requires_successful_prior_hom_promotion@87e59b4` | P | V2-02 (lifecycle/rules acceptance; CO-02 after CL-04 ports) |
| `LC-16` | Stable write uses exact original manifest and checks remote digest | `tests/unit/pipeline/release/test_lifecycle.py::test_stable_write_uses_exact_original_manifest_and_checks_remote_digest@87e59b4` | P | V2-02 (lifecycle/rules acceptance; CO-02 after CL-04 ports) |
| `LC-17` | Dev validation persists identity and resumes after soak without rebuild | `tests/unit/pipeline/release/test_lifecycle.py::test_dev_validation_persists_identity_and_resumes_after_soak_without_rebuild@87e59b4` | P | V2-02 (lifecycle/rules acceptance; CO-02 after CL-04 ports) |
| `LC-18` | Dev delayed scan or trust failure cannot write stable | `tests/unit/pipeline/release/test_lifecycle.py::test_dev_delayed_scan_or_trust_failure_cannot_write_stable@87e59b4` | P | V2-02 (lifecycle/rules acceptance; CO-02 after CL-04 ports) |
| `LC-19` | Failed dev approval persistence is reported and retried by exact identity | `tests/unit/pipeline/release/test_lifecycle.py::test_failed_dev_approval_persistence_is_reported_and_retried_by_exact_identity@87e59b4` | P | V2-02 (lifecycle/rules acceptance; CO-02 after CL-04 ports) |
| `LC-20` | Optional access denied is not treated as no release | `tests/unit/pipeline/release/test_lifecycle.py::test_optional_access_denied_is_not_treated_as_no_release@87e59b4` | P | V2-02 (lifecycle/rules acceptance; CO-02 after CL-04 ports) |
| `LC-21` | Changed immutable record is rejected | `tests/unit/pipeline/release/test_lifecycle.py::test_changed_immutable_record_is_rejected@87e59b4` | P | V2-02 (lifecycle/rules acceptance; CO-02 after CL-04 ports) |
| `LC-22` | Spdx requires verified original predicate and exact subject | `tests/unit/pipeline/release/test_lifecycle.py::test_spdx_requires_verified_original_predicate_and_exact_subject@87e59b4` | P | V2-02 (lifecycle/rules acceptance; CO-02 after CL-04 ports) |
| `LC-23` | Copy includes referrers and legacy attachments without build | `tests/unit/pipeline/release/test_lifecycle.py::test_copy_includes_referrers_and_legacy_attachments_without_build@87e59b4` | P | V2-02 (lifecycle/rules acceptance; CO-02 after CL-04 ports) |
| `LC-24` | Missing dev approval is rejected before any copy | `tests/unit/pipeline/release/test_lifecycle_acceptance.py::test_missing_dev_approval_is_rejected_before_any_copy@87e59b4` | P | V2-02 (lifecycle/rules acceptance; CO-02 after CL-04 ports) |
| `LC-25` | Divergent hom manifest for the same release is rejected | `tests/unit/pipeline/release/test_lifecycle_acceptance.py::test_divergent_hom_manifest_for_the_same_release_is_rejected@87e59b4` | P | V2-02 (lifecycle/rules acceptance; CO-02 after CL-04 ports) |
| `LC-26` | Target tag resolving to another digest blocks the release | `tests/unit/pipeline/release/test_lifecycle_acceptance.py::test_target_tag_resolving_to_another_digest_blocks_the_release@87e59b4` | P | V2-02 (lifecycle/rules acceptance; CO-02 after CL-04 ports) |
| `LC-27` | Quarantined digest is rejected before copy | `tests/unit/pipeline/release/test_lifecycle_acceptance.py::test_quarantined_digest_is_rejected_before_copy@87e59b4` | P | V2-02 (lifecycle/rules acceptance; CO-02 after CL-04 ports) |
| `LC-28` | One corrupted dev record stops selection instead of splitting | `tests/unit/pipeline/release/test_lifecycle_acceptance.py::test_one_corrupted_dev_record_stops_selection_instead_of_splitting@87e59b4` | P | V2-02 (lifecycle/rules acceptance; CO-02 after CL-04 ports) |
| `LC-29` | Failed gate never reports promotion to operational health | `tests/unit/pipeline/release/test_lifecycle_acceptance.py::test_failed_gate_never_reports_promotion_to_operational_health@87e59b4` | P | V2-02 (lifecycle/rules acceptance; CO-02 after CL-04 ports) |
| `LC-30` | Explicit rerun of a completed promotion is refused without copy | `tests/unit/pipeline/release/test_lifecycle_acceptance.py::test_explicit_rerun_of_a_completed_promotion_is_refused_without_copy@87e59b4` | P | V2-02 (lifecycle/rules acceptance; CO-02 after CL-04 ports) |
| `LC-31` | Stable changed outside the factory blocks before holds and writes | `tests/unit/pipeline/release/test_lifecycle_acceptance.py::test_stable_changed_outside_the_factory_blocks_before_holds_and_writes@87e59b4` | P | V2-02 (lifecycle/rules acceptance; CO-02 after CL-04 ports) |
| `LC-32` | Persistent ambiguous readback keeps every member held | `tests/unit/pipeline/release/test_lifecycle_acceptance.py::test_persistent_ambiguous_readback_keeps_every_member_held@87e59b4` | P | V2-02 (lifecycle/rules acceptance; CO-02 after CL-04 ports) |
| `LC-33` | Abrupt interruption after one member leaves holds and no pass | `tests/unit/pipeline/release/test_lifecycle_acceptance.py::test_abrupt_interruption_after_one_member_leaves_holds_and_no_pass@87e59b4` | P | V2-02 (lifecycle/rules acceptance; CO-02 after CL-04 ports) |
| `LC-34` | Metadata failure after the tag writes re holds the pair | `tests/unit/pipeline/release/test_lifecycle_acceptance.py::test_metadata_failure_after_the_tag_writes_re_holds_the_pair@87e59b4` | P | V2-02 (lifecycle/rules acceptance; CO-02 after CL-04 ports) |
| `LC-35` | Readback failures are never treated as no stable | `tests/unit/pipeline/release/test_lifecycle_acceptance.py::test_readback_failures_are_never_treated_as_no_stable@87e59b4` | P | V2-02 (lifecycle/rules acceptance; CO-02 after CL-04 ports) |
| `LC-36` | Interruption between manifest and writes completes exactly once | `tests/unit/pipeline/release/test_lifecycle_acceptance.py::test_interruption_between_manifest_and_writes_completes_exactly_once@87e59b4` | P | V2-02 (lifecycle/rules acceptance; CO-02 after CL-04 ports) |
| `LC-37` | Receipt bound to other content is not a recovery target | `tests/unit/pipeline/release/test_lifecycle_acceptance.py::test_receipt_bound_to_other_content_is_not_a_recovery_target@87e59b4` | P | V2-02 (lifecycle/rules acceptance; CO-02 after CL-04 ports) |
| `LC-38` | Expired bytes invalid trust or new vulnerability block recovery | `tests/unit/pipeline/release/test_lifecycle_acceptance.py::test_expired_bytes_invalid_trust_or_new_vulnerability_block_recovery@87e59b4` | P | V2-02 (lifecycle/rules acceptance; CO-02 after CL-04 ports) |
| `LC-39` | Recovery requires an operational reason | `tests/unit/pipeline/release/test_lifecycle_acceptance.py::test_recovery_requires_an_operational_reason@87e59b4` | P | V2-02 (lifecycle/rules acceptance; CO-02 after CL-04 ports) |
| `LC-40` | Successful recovery keeps the post recovery pause | `tests/unit/pipeline/release/test_lifecycle_acceptance.py::test_successful_recovery_keeps_the_post_recovery_pause@87e59b4` | P | V2-02 (lifecycle/rules acceptance; CO-02 after CL-04 ports) |
| `LC-41` | Resume requires an explicit manual dispatch | `tests/unit/pipeline/release/test_lifecycle_acceptance.py::test_resume_requires_an_explicit_manual_dispatch@87e59b4` | P | V2-02 (lifecycle/rules acceptance; CO-02 after CL-04 ports) |
| `LC-42` | Disabled hom promotion exits without touching the store | `tests/unit/pipeline/release/test_lifecycle_acceptance.py::test_disabled_hom_promotion_exits_without_touching_the_store@87e59b4` | P | V2-02 (lifecycle/rules acceptance; CO-02 after CL-04 ports) |
| `LC-43` | Release identity must be exact | `tests/unit/pipeline/release/test_lifecycle_acceptance.py::test_release_identity_must_be_exact@87e59b4` | P | V2-02 (lifecycle/rules acceptance; CO-02 after CL-04 ports) |
| `LC-44` | Every scenario cited by the hosted runbook exists | `tests/unit/pipeline/release/test_lifecycle_acceptance.py::test_every_scenario_cited_by_the_hosted_runbook_exists@87e59b4` | P | V2-02 (lifecycle/rules acceptance; CO-02 after CL-04 ports) |
| `LC-45` | A held unit blocks an unrelated unit of the same manifest | `tests/unit/pipeline/release/test_release_granularity.py::test_a_held_unit_blocks_an_unrelated_unit_of_the_same_manifest@87e59b4` | P | V2-02 (lifecycle/rules acceptance; CO-02 after CL-04 ports) |
| `LC-46` | A newer watermark on one unit blocks the whole manifest | `tests/unit/pipeline/release/test_release_granularity.py::test_a_newer_watermark_on_one_unit_blocks_the_whole_manifest@87e59b4` | P | V2-02 (lifecycle/rules acceptance; CO-02 after CL-04 ports) |
| `LC-47` | A one unit scope never splits a multi unit manifest | `tests/unit/pipeline/release/test_release_granularity.py::test_a_one_unit_scope_never_splits_a_multi_unit_manifest@87e59b4` | P | V2-02 (lifecycle/rules acceptance; CO-02 after CL-04 ports) |
| `LC-48` | One unit write failure holds every unit without success receipt | `tests/unit/pipeline/release/test_release_granularity.py::test_one_unit_write_failure_holds_every_unit_without_success_receipt@87e59b4` | P | V2-02 (lifecycle/rules acceptance; CO-02 after CL-04 ports) |
| `LC-49` | A missing unit fails the batch while a complete unit subset is valid v1 | `tests/unit/pipeline/release/test_release_granularity.py::test_a_missing_unit_fails_the_batch_while_a_complete_unit_subset_is_valid_v1@87e59b4` | P | V2-02 (lifecycle/rules acceptance; CO-02 after CL-04 ports) |
| `LC-50` | Publication is isolated per leg but dev approval needs every leg | `tests/unit/pipeline/release/test_release_granularity.py::test_publication_is_isolated_per_leg_but_dev_approval_needs_every_leg@87e59b4` | P | V2-02 (lifecycle/rules acceptance; CO-02 after CL-04 ports) |

## Matriz offline A.2 do ADR-0011 (20)

| ID | Cenário (V1) | Invariante | Resultado esperado | P/C/A/D | Etapa-alvo V2 |
| --- | --- | --- | --- | --- | --- |
| `A2-01` | Identidade composta e não-colisão entre operações | INV7/D-IDENTITY | **retry interno da mesma tentativa** (mesmo run+attempt) → **mesmo `op_id`**, só reescreve conteúdo idêntico; **rerun nativo do GitHub (attempt +1)**, **nova promoção** e **recovery** → **`op_id` novo** (o attempt faz parte do `op_id = op-<action>-r<run>-a<attempt>`), chaves distintas; nenhuma sobrescreve registro anterior | C | V2-02/V2-03 (v2 receipts, lease/cutover; several remain OPEN) |
| `A2-02` | Membership exato das 9 units | INV1/ADR-0010 | cobertura exata e disjunta 9 pares (na V1, 7 pares + 2 singletons) | C | V2-02/V2-03 (v2 receipts, lease/cutover; several remain OPEN) |
| `A2-03` | Equivalência de manifestos v1 | INV4 | manifesto v1 lido/recovery OK sem sidecar | C | V2-02/V2-03 (v2 receipts, lease/cutover; several remain OPEN) |
| `A2-04` | Sidecar v2 ausente/incompleto/inválido/corrompido | INV4 | bloqueia cada variante; nunca degrada v1 | C | V2-02/V2-03 (v2 receipts, lease/cutover; several remain OPEN) |
| `A2-05` | Falha ao persistir o 2º hold de um par | A.1/§4 | holds mantidos; unit não autorizada; sem recibo | C | V2-02/V2-03 (v2 receipts, lease/cutover; several remain OPEN) |
| `A2-06` | Falha após a 1ª escrita ECR | §4 | FAILED; ambos re-held; sem promoted/agregado | C | V2-02/V2-03 (v2 receipts, lease/cutover; several remain OPEN) |
| `A2-07` | Falha durante read-back | INV | sem PROMOTED; `read_back_status=failed`; hold | C | V2-02/V2-03 (v2 receipts, lease/cutover; several remain OPEN) |
| `A2-08` | Falha de persistência do recibo | A.3 | sem agregado; holds; fail-closed | C | V2-02/V2-03 (v2 receipts, lease/cutover; several remain OPEN) |
| `A2-09` | Retry **interno da mesma tentativa** após interrupção | A.1/INV7 | mesmo `op_id` (mesmo run+attempt) reescreve só conteúdo idêntico; divergente recusado por create-once | C | V2-02/V2-03 (v2 receipts, lease/cutover; several remain OPEN) |
| `A2-10` | Execuções concorrentes sobre a mesma unit | INV8 | **transição:** serialização global DEV garante nunca dois na seção crítica; lease por unit só garante **após** fencing S3 (A.4) + serialização ECR | C | V2-02/V2-03 (v2 receipts, lease/cutover; several remain OPEN) |
| `A2-11` | Units independentes: isolamento de falha × execução concorrente | INV2 | **transição:** falha isolada logicamente, execução **serializada** pelo lock global (sem concorrência física); **futuro:** concorrência real só após A.4 | C | V2-02/V2-03 (v2 receipts, lease/cutover; several remain OPEN) |
| `A2-12` | High-watermark monotônico | INV5 | job obsoleto não regride stable | C | V2-02/V2-03 (v2 receipts, lease/cutover; several remain OPEN) |
| `A2-13` | Gate global reprovado × gate local reprovado | INV3 | global reprova tudo; local reprova só a unit (alvo) | C | V2-02/V2-03 (v2 receipts, lease/cutover; several remain OPEN) |
| `A2-14` | Preservação cosign/SLSA/SPDX/digests | INV | binding e assinaturas intactos; sem rebuild | C | V2-02/V2-03 (v2 receipts, lease/cutover; several remain OPEN) |
| `A2-15` | Recovery histórico v1 | INV4/`recover_hom` | baseado no agregado v1; preservado | C | V2-02/V2-03 (v2 receipts, lease/cutover; several remain OPEN) |
| `A2-16` | Recovery individual v2 | A.3 | exige recibo terminal por unit válido + trust/scan/read-back | C | V2-02/V2-03 (v2 receipts, lease/cutover; several remain OPEN) |
| `A2-17` | Autoridade do agregado | INV6 | agregado só com re-comprovação simultânea de todas as units | C | V2-02/V2-03 (v2 receipts, lease/cutover; several remain OPEN) |
| `A2-18` | Cutover lock global → lock por unit | INV8 | sem janela de sobreposição desprotegida; rollback seguro | C | V2-02/V2-03 (v2 receipts, lease/cutover; several remain OPEN) |
| `A2-19` | Expiração de TTL em operação em andamento + retomada de escritor obsoleto (S3 e ECR) | INV8/§4 | **(a)** A pausa, lease expira, B toma `generation=11`; A retoma e tenta escrever `state` com `generation=10` → prova de rejeição pelo fencing atômico **escolhido** (A.4) **ou**, na ausência dele, que a serialização impediu B de tomar o lease durante a seção crítica de A; CAS no objeto `state` sozinho **não** satisfaz (não valida posse de geração). **(b)** A perde autoridade com `put-image` ECR **em voo** → ECR sem fencing (fato); exige que nenhum 2º `put-image` da unit inicie concorrentemente (serialização). Aceite reproduz a corrida **durante** a chamada ECR. Fail-closed: holds persistem | C | V2-02/V2-03 (v2 receipts, lease/cutover; several remain OPEN) |
| `A2-20` | Dois resultados terminais contraditórios sob o mesmo `op_id` | INV7/A.3 | Pré: recibo terminal `FAILED` gravado para `(unit_id,op_id)`. Falha injetada: uma **reescrita da mesma operação** (retry interno da mesma tentativa, ou replay da mesma `op_id`) tenta gravar `PROMOTED` → **recusada por create-once** (`--if-none-match '*'`, conteúdo divergente). Único árbitro permanece o recibo terminal. Um **rerun nativo do GitHub (attempt +1)** é um **`op_id` novo** — não reabre o terminal anterior: ao observar `FAILED` na operação anterior, **roteia para recovery** (operação explícita, novo `op_id`), nunca para um sucesso concorrente. Variante: `completed.json` e `failed.json` ambos presentes para o mesmo `op_id` → a visão autoritativa deriva **só** do recibo terminal canônico (duas chaves de auditoria distintas não decidem o terminal) | C | V2-02/V2-03 (v2 receipts, lease/cutover; several remain OPEN) |

## Procedimento G01 — recuperação DEV 2026-10-15 (3)

| ID | Comportamento da V1 | Nota | P/C/A/D | Etapa-alvo V2 |
| --- | --- | --- | --- | --- |
| `G01-01` | Read-only preflight with 20 checks and conditions C1-C5 before any replay | DEV recovery runbook preflight is read-only; 0 external calls until authorized | A | V2-03 (cutover design; writer-exclusivity is a hard requirement) |
| `G01-02` | Selection replay under a 0-external-call lock reproduces the intended selection | Replaying the selection offline yields the same units without touching S3/ECR | C | V2-02 (offline replay harness for lifecycle acceptance) |
| `G01-03` | Writer exclusivity is NOT technically guaranteed (writers exist outside the lock, incl. an admin role) | Finding: the global lock does not fence every writer; this constrains the cutover design | A | V2-03 (lease/fencing decision remains OPEN; A.4 of ADR-0011) |

## Suplemento CL-05B — cenários novos da V2 (4)

Definidos pelo Kiro em [`cenarios-adicionais-cl-05b.md`](cenarios-adicionais-cl-05b.md) (`0d33729`) e incorporados pelo integrador sem renumerar os 73 acima. Não têm origem na V1. N4a e N4b são variantes de `N4`, não IDs. A cobertura por etapa está no §10 da [CL-05A](contrato-casos-de-uso-cl-05.md); um registro aqui não é um teste executado.

| ID | Cenário | Resultado esperado | P/C/A/D/N | Etapa-alvo V2 |
| --- | --- | --- | --- | --- |
| `N1` | Dois vencedores de produtores aceitos diferentes | `AMBIGUOUS` para o ambiente inteiro; sem desempate, sem `Operation`, nenhuma escrita | N | CL-05B I1 (PlanPromotion) |
| `N2` | Contexto do executor ausente, incoerente com o plano ou com resultado dos gates globais não booleano | recusa antes de GATES: tentativa encerrada, unidades não iniciadas, nenhum gate e nenhuma escrita. `global_gates_passed=false` é o `A2-13`, não o N2. Coerência nunca prova exclusão de escritores (G1) | N | CL-05B I1 (ExecutePromotion DEV) |
| `N3` | Replano sob a trava diferente do plano | `STALE` sem efeito quando vencedor, unidades, decisões ou motivos diferem; não promove o plano velho nem o novo vencedor | N | CL-05B I1 (ExecutePromotion DEV) |
| `N4` | `op_id` que já tem holds ou recibos (variantes N4a e N4b) | recusa sem escrita e encaminhamento à reconciliação. A identidade congelada `(op_id, environment, release.ref, release.units)` separa a operação legítima incompleta do reuso indevido, e o caminho de promoção nunca é retomado na mesma invocação | N | CL-05B I1 (ExecutePromotion DEV, depois ReconcileOperation) |

## Legenda P/C/A/D/N

- **P** — Preservar: a V2 reproduz o comportamento da V1 exatamente.
- **C** — Converter: comportamento mantido, mas com schema/identidade v2 (ex.: recibos terminais por unit, sidecar v2).
- **A** — Adaptar: depende de uma decisão de fronteira (Settings, IAM, fencing) que a V2-00 não resolve.
- **D** — Decidir: ponto genuinamente em aberto do owner/integrador.
- **N** — Novo: cenário sem origem na V1, definido pelo contrato da V2. Só o suplemento CL-05B usa esta marca.

> Nota: cenários marcados `A`/`C` que dependem de lease, fencing S3/ECR e cutover permanecem **OPEN** (ADR-0011 A.4, `FUTURE_PARALLELISM: OPEN`). Este catálogo não os fecha; apenas os organiza para as etapas V2-02/V2-03.

