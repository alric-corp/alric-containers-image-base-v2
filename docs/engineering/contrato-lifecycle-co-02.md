# Contrato do lifecycle para a CO-02

| Informação | Valor |
| --- | --- |
| Data | 2026-10-19 |
| Responsável pela CO-02 | Codex (frente Domínio) |
| SHA-base | `872d626cb06ba6839dc73084a63c663159d91cf7` (CL-04: `lifecycle/identity.py`, `model.py`, `ports.py`) |
| Fontes | ADR-0010, ADR-0011 e anexo A.1–A.5 da V1 em `87e59b4`; [`inventario-contratos-v1.md`](inventario-contratos-v1.md); [`catalogo-cenarios-falha.md`](catalogo-cenarios-falha.md) |
| Regras de trabalho | [`acordo-de-trabalho.md`](acordo-de-trabalho.md) |
| Extensão | §9, 2026-10-19: `release` obrigatório em `holds_for`, `states_after_failure` e `next_phase` |

## 1. Como começar

- Worktree: `/Users/tomasalric/Desktop/distroless-solution/worktrees-v2/codex-domain`.
- Branch nova `v2-01/codex-lifecycle-rules`, criada pelo Codex a partir do SHA-base. A branch `v2-00/codex-domain` já foi integrada e não recebe mais commits.
- Caminhos de escrita:
  - `src/distroless_factory/lifecycle/rules.py`, ou um pacote `lifecycle/rules/`;
  - arquivos novos `tests/unit/lifecycle/test_rules*.py`.
- Somente leitura: `lifecycle/identity.py`, `model.py`, `ports.py`, `__init__.py`, `catalog/**` e `tests/architecture/**`. Mudança neles é pedido ao integrador.

## 2. Modelos e interfaces públicos (CL-04)

| Módulo | Conteúdo |
| --- | --- |
| `lifecycle.identity` | `RunAttempt`, `ReleaseId` (run de **build**), `BuildTag`, `OperationAction` (`promote`, `recover`), `OperationId` (run **operacional**, `op-<action>-r<run>-a<attempt>`), `UnitId`, `ProducerIdentity`, `ReleaseRef`; erros `IdentityError` e `ProducerOrderUndefined` |
| `lifecycle.model` | `Environment`, `ImageCandidate`, `Release`, `Approval`, `PromotionPolicy`, `Hold` e `HoldCause`, `Watermark`, `ArtifactState`, `StableObservation`, `UnitObservation`, `Operation`, `OperationPhase` e `FAILABLE_PHASES`, `TerminalStatus`, `TerminalReceipt`, `EvidenceKind`, `DerivedEvidence`, `V1PromotionReceipt`, `Gate`, `GateStatus`, `GateResult`, `Eligibility`, `BlockReason`, `EligibilityDecision` |
| `lifecycle.ports` | `ReleaseRecords`, `UnitStates`, `TerminalReceipts`, `ImageRegistry`, `ArtifactVerifier`, `Clock`, `PolicyProvider`; erros `PortError`, `AccessDenied`, `RecordConflict`, `RecordIntegrityError`, `Indeterminate`; `CreateOutcome` |

Os estados nunca se misturam:
- **elegibilidade** (`Eligibility`, `BlockReason`);
- **andamento** (`OperationPhase`, nunca terminal);
- **segurança** (`Hold`, `Watermark` em `ArtifactState`);
- **resultado terminal autoritativo** (`TerminalReceipt`, só `PROMOTED` ou `FAILED`);
- **evidência derivada** (`DerivedEvidence`, que nunca decide).

## 3. V1 preservado × V2 novo

| Contrato | Origem |
| --- | --- |
| `release_id = r<run>-a<attempt>`; build tag amarra run e attempt exatos | V1, preservado |
| High-watermark monotônico; hold antes de qualquer escrita de registry; read-back obrigatório | V1, preservado |
| Teto de soak de 8.760 h | V1, preservado |
| Nenhum ambiente tem piso de soak: `soak_hours` vai de 0 ao teto em DEV e em HOM. O mínimo de 6 h do HOM, herdado da V1, valeu até a D51 (emenda de 2026-11-21, #233) | V2, D51 |
| `AccessDenied` nunca significa ausência; registro imutável divergente é recusado | V1, preservado |
| Agregado `promoted/<rid>.json` autoritativo para recovery v1 | V1, preservado (`V1PromotionReceipt`) |
| `op_id = op-<action>-r<run>-a<attempt>`; rerun e recovery geram `op_id` novo | V2, ADR-0011 D-IDENTITY |
| Recibo terminal único por unidade e operação, `PROMOTED` ou `FAILED`; `completed` e `failed` derivados | V2, ADR-0011 D-TERMINAL (D2 aprovada) |
| Release qualificada pelo produtor; nenhuma ordem entre produtores | V2, armadilhas T1 e T3 |
| Escopo de policy em unidades inteiras | V2 (a V1 lista frameworks) |
| Causa de hold tipada; recibo `FAILED` informa a fase que falhou | V2 |

## 4. Regras de dependência

- `rules` importa `lifecycle.identity`, `lifecycle.model` e `catalog`; **nunca** `lifecycle.ports` (teste `test_lifecycle_rules_never_reach_the_ports`).
- Sem I/O, ambiente, processos ou relógio. O tempo entra como argumento `now: datetime`, e só casos de uso chamam `Clock`.
- Da biblioteca padrão, só os módulos já liberados para o lifecycle: os puros de `tests/architecture/test_boundaries.py` mais `datetime`.
- Entradas inconsistentes interrompem a decisão com exceção. Nunca dividem uma release nem produzem resultado parcial.

## 5. Responsabilidades da CO-02 e cenários do KI-02

A CO-02 implementa decisões puras: recebe modelos e devolve modelos. As assinaturas abaixo são sugestões, exceto as três fixadas no §9. Nas sugestões, os nomes podem mudar; os tipos de entrada e saída, não.

```python
evaluate(release, approval, observations, policy, producers, quarantined, now,
         *, requested=None, resume=False) -> EligibilityDecision
select(decisions) -> tuple[EligibilityDecision, ...]            # um vencedor por produtor; os demais NOT_SELECTED
holds_for(operation, observation, *, release) -> tuple[ArtifactState, ...]  # antes da primeira escrita de registry (§9)
receipt_from_read_back(operation, release, unit, read_back, now) -> TerminalReceipt
receipt_for_failure(operation, release, unit, phase, detail, now) -> TerminalReceipt
states_after_failure(operation, observation, detail, *, release) -> tuple[ArtifactState, ...]  # §9
next_phase(operation, phase, *, release, confirmed) -> OperationPhase | None                 # §9
states_after_success(operation, release, observation) -> tuple[ArtifactState, ...]
recovery_target(unit, environment, receipts, v1_promotions) -> ...  # v1 pelo agregado; v2 por recibo PROMOTED
```

Classificação de cada cenário do KI-02, cada ID uma única vez:

- **Elegibilidade e seleção (CO-02):** `LC-01`, `LC-02`, `LC-04`, `LC-05`, `LC-06`, `LC-08`, `LC-09`, `LC-24`, `LC-27`, `LC-28`, `LC-30`, `LC-31`, `LC-41`, `LC-42`, `LC-43`, `LC-45`, `LC-46`, `LC-47`, `LC-49`, `A2-12`, `A2-13`.
- **Transições e recibos (CO-02):** `LC-10`, `LC-11`, `LC-12`, `LC-13`, `LC-32`, `LC-33`, `LC-34`, `LC-35`, `LC-40`, `LC-48`, `A2-05`, `A2-06`, `A2-07`, `A2-08`, `A2-09`, `A2-20`.
- **Recovery (CO-02):** `LC-15`, `LC-37`, `LC-39`, `A2-15`, `A2-16`, `A2-17`.
- **Já cobertos pela V2-00 ou pela CL-04:** `LC-07`, `A2-01`, `A2-02`.
- **Fora da CO-02** (adaptadores, orquestração, produção de aprovação, cutover): `LC-03`, `LC-14`, `LC-16`, `LC-17`, `LC-18`, `LC-19`, `LC-20`, `LC-21`, `LC-22`, `LC-23`, `LC-25`, `LC-26`, `LC-29`, `LC-36`, `LC-38`, `LC-44`, `LC-50`, `A2-03`, `A2-04`, `A2-10`, `A2-11`, `A2-14`, `A2-18`, `A2-19`, `G01-01`, `G01-02`, `G01-03`.

## 6. Critérios de aceite da CO-02

1. Escrita só nos caminhos do §1, com commits locais em `v2-01/codex-lifecycle-rules`. `identity`, `model`, `ports` e `tests/architecture` ficam sem alteração.
2. Cada cenário dos três grupos da CO-02 no §5 tem ao menos um teste com o ID no nome (por exemplo `test_lc_45_held_unit_blocks_unrelated_unit`). Um teste de rastreabilidade confere que o conjunto coberto é exatamente o do §5.
3. Invariantes fail-closed provadas por teste:
   - nenhum `PROMOTED` sem read-back igual ao candidato em **todos** os membros;
   - nenhuma release dividida;
   - unidade em hold só é elegível com `resume` e release explícita;
   - watermark de outro produtor produz `BLOCKED` com `PRODUCER_ORDER_UNDEFINED`;
   - uma operação com `FAILED` nunca é reaberta como sucesso: rerun e recovery usam `op_id` novo.
4. Decisões determinísticas: mesma entrada, mesma saída, com os motivos na ordem de `BlockReason`.
5. Suíte completa verde em 3.12 e na versão mais nova disponível, com 0 skips e sem dependências novas.
6. Relatório conforme o §10 do acordo, com SHA final para a integração.
7. `holds_for`, `states_after_failure` e `next_phase` com as assinaturas e verificações do §9.

## 7. Fora da CO-02

- casos de uso que chamam as portas;
- adaptadores S3, ECR, de assinatura e de scan;
- produção de `Approval` (approve-dev e consumer results);
- workflows e qualquer escrita AWS;
- lease e fencing (OPEN, A.4);
- cutover.

## 8. Questões abertas (não bloqueiam a CO-02)

1. **Ordem entre produtores (T3, D5):** sem contrato verificável, o watermark de um artefato da V1 não avança com uma release da V2. Isso bloqueia o cutover (V2-03), não a CO-02.
2. **Layout de chaves com dois produtores:** o A.1 usa só `rid` nas chaves. Se V1 e V2 escreverem no mesmo bucket, o adaptador S3 precisa qualificar o produtor. É decisão do owner antes do modo paralelo isolado.
3. **`repository_id` real da V2:** precisa ser registrado na policy de produtores aceitos antes do modo sombra.

## 9. Extensão de contexto: `release` nos helpers de transição

| Informação | Valor |
| --- | --- |
| Data | 2026-10-19 |
| Motivo | Fechar B: nenhuma regra aceita uma operação `PROMOTE` sobre parte da release. `holds_for`, `states_after_failure` e `next_phase` não recebiam a release e não tinham como conferir o escopo da operação |
| Escopo | Só essas três assinaturas. Modelos e portas da CL-04, tipos de retorno e a API das demais funções não mudam |

Assinaturas definitivas:

```python
def next_phase(operation: Operation, phase: OperationPhase, *,
               release: Release, confirmed: bool) -> OperationPhase | None: ...

def holds_for(operation: Operation, observation: UnitObservation, *,
              release: Release) -> tuple[ArtifactState, ...]: ...

def states_after_failure(operation: Operation, observation: UnitObservation, detail: str, *,
                         release: Release) -> tuple[ArtifactState, ...]: ...
```

Regras:

1. `release` é obrigatório, só por nome e sem valor padrão. Nenhum `release=None`, fallback, leitura de arquivo ou configuração implícita mantém uma chamada sem contexto.
2. As três funções aplicam ao par (`operation`, `release`) a mesma verificação de escopo das funções que já recebem a release (`execution_units`, `receipt_from_read_back`, `receipt_for_failure`, `states_after_success`):
   - `release` é um `Release`, e um erro de porta passado no lugar dele propaga sem mudança;
   - `operation.release == release.ref`;
   - `PROMOTE`, em DEV e em HOM: `operation.units == release.units`. O conjunto executável pode ser reduzido pelas regras DEV (`execution_units`), nunca pelo chamador;
   - HOM, com qualquer ação: `operation.units == release.units`;
   - `RECOVER` em DEV: continua a restrição atual, de unidades completas contidas em `release.units`. A nova assinatura não autoriza execução de recovery nem muda sua granularidade: `execution_units` continua recusando `RECOVER`, e `recovery_target` continua só validando.
3. `holds_for` e `states_after_failure` mantêm a verificação atual da observação: a unidade observada pertence à operação, no mesmo ambiente.
4. `next_phase` mantém a recusa de `COPY` em DEV e a exigência de `confirmed` booleano e confirmado.
5. Uma violação levanta exceção, como no §4: `TypeError` para tipo errado e `ValueError` para escopo inconsistente. Nunca há resultado parcial.
6. Os retornos e o conteúdo proposto não mudam: os holds continuam com `pending = operation.release` e `operation = operation.op_id`.
7. Nenhuma abstração nova de validação, como uma `ValidatedOperation`, entra nesta etapa.

Aceite da extensão, nos três arquivos da CO-02:
- uma operação `PROMOTE` sobre parte da release é recusada pelas três funções, em DEV e em HOM, como já é pelas funções que recebem a release;
- uma `release` cuja `ref` difere de `operation.release` é recusada pelas três;
- uma operação `RECOVER` em DEV sobre unidade completa continua aceita pelas três, com a release correspondente, e continua recusada por `execution_units`.
