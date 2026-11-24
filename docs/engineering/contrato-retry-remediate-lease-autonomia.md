# Contrato: RETRY, REMEDIATE e lease durável com fencing (autonomia, #235)

Estado: **proposta de autoria da Kiro Worker W1, não aceita**. Este documento não edita nenhum contrato existente: a emenda da CL-09 §10.4 e §10.6 está descrita na seção 8 como proposta. O código está em `pipeline/scripts/cycle_retry_policy.py` e `pipeline/scripts/cycle_destination_lease.py`, com testes em `build_tests/`. Tudo é offline: nenhum módulo chama AWS, GitHub, workflow ou orquestrador.

Decisões de origem: D51 §3 e §7, D52 §4 (#36). A decisão do Owner de 2026-11-20 fixa **uma única IAM Role OIDC existente**, e toda operação AWS real roda por GitHub Actions com ela. Este item não cria role, permissão nem prefixo, e não faz chamada AWS.

## 1. Escopo, e o que fica para depois

Entrega: funções puras de decisão e a porta de lease com duplas em memória. **Não entrega:** o adaptador real da porta de lease, a ligação nos workflows, a ligação no orquestrador (#179) e a ligação no CLI. Essas ligações são o item posterior da seção 7, que precisa de reserva própria porque edita `.github/workflows/**`, `cycle_orchestrator.py` e `src/distroless_factory/cli.py`.

## 2. Decisões

| Decisão | Quando | O que o chamador faz | O que a decisão não cobre |
|---|---|---|---|
| `PASS` | O passo teve sucesso **e** o destino foi relido e confere | Segue para o próximo passo | Sucesso sem releitura **não** é `PASS`: vira `REMEDIATE` com ação `RECONCILE` |
| `RETRY` | Causa transitória e efeito `NONE` (a chamada provadamente não escreveu) | Repete a mesma operação, com o **mesmo** `op_id`, depois do backoff | Não vale para escrita de efeito desconhecido ou parcial |
| `REMEDIATE` | Causa conhecida com reparo automático, ou efeito `UNKNOWN`/`PARTIAL` de qualquer causa não permanente | Executa a ação (`RECONCILE`, `REPLAN`, `REPRODUCE_EVIDENCE`), e só então decide a escrita por `decide_write` | Não escreve por si: a escrita passa por `decide_write` |
| `HOLD` | Causa permanente ou desconhecida, limite esgotado, entrada malformada, ou unidade já em HOLD | Para **esta unidade**; as outras seguem (`plan_units`) | O HOLD é pegajoso: o módulo nunca o levanta. Só ação do operador |

Estado desconhecido nunca é sucesso: resultado sem causa, `succeeded` que não seja o booleano `True`, e causa fora das tabelas dão `HOLD`.

### 2.1 Classificação (`classify_failure`)

A classe sai de `(code, effect)`, determinística, com tabelas fechadas:

- **PERMANENT:** `ACCESS_DENIED`, `INTEGRITY_VIOLATION`, `POLICY_REFUSED`, `SCAN_FAILED`, `TRUST_FAILED`, `SIGNATURE_INVALID`, `CONTRACT_VIOLATION`, `LEASE_FENCED`, `OPERATION_REUSED`, `HOLD_PRESENT`. Ganha de qualquer efeito.
- **TRANSIENT:** `THROTTLED`, `TIMEOUT`, `SERVICE_UNAVAILABLE`, `NETWORK`, `RATE_LIMITED`, `RUNNER_LOST`, `HTTP_5XX`. Só é `TRANSIENT` com efeito `NONE`; com efeito `UNKNOWN` ou `PARTIAL` é `REMEDIABLE` (um timeout numa escrita não prova que ela não ocorreu).
- **REMEDIABLE:** `STALE_PLAN` (`REPLAN`), `INTERRUPTED_OPERATION`, `UNCONFIRMED_WRITE`, `STATE_DRIFT` (`RECONCILE`), `EVIDENCE_MISSING` (`REPRODUCE_EVIDENCE`).
- **UNKNOWN:** qualquer outro código, ou entrada que não seja `Failure`. Vira `HOLD`.

Quem chama traduz o que viu (código de saída do CLI, resposta do serviço, estado do run) para `(code, effect)`. Essa tradução é parte da ligação do item posterior; a tabela acima é o vocabulário fechado dela. Um código que a tradução não saiba nomear entra como código novo (HOLD até alguém decidir), nunca como um dos existentes por semelhança.

## 3. Limites compartilhados com a #238 (a #235 é a dona única)

Nomes e tipos, fixos. A #238 só os consome.

| Nome | Tipo | Padrão proposto | Teto (validado) | Observação |
|---|---|---|---|---|
| `max_attempts` | int ≥ 1 | 3 | 10 | Conta a tentativa que falhou. Vale para RETRY e REMEDIATE juntos |
| `max_duration_seconds` | int ≥ 1 | 1800 | 3000 | A sessão da role dura 3600 s e a execução precisa acabar antes dos últimos 10 minutos (CL-09 §10.4) |
| `backoff_base_seconds` | int ≥ 1 | 30 | | Atraso após a 1ª falha; dobra a cada tentativa |
| `backoff_max_seconds` | int ≥ `backoff_base_seconds` | 300 | | Teto do atraso |
| `max_active_units` | int ≥ 1 | 1 | 8 | Unidades em processamento ao mesmo tempo. O padrão 1 acompanha a D-G1 (escritor único por destino) |

Valores padrão e tetos são **proposta da W1**; o Owner os fixa. Booleano, float e texto são recusados. Os tetos são do código; subir um teto é mudança de código revisada.

**Nomes canônicos (D54 §7), definidos em `pipeline/scripts/cycle_limits_contract.py`.** `max_duration_seconds` é sempre em segundos. `max_active_units` conta unidades em processamento (esta seção). `max_concurrent_jobs` conta jobs simultâneos e é o limite que a #238 consome (`finops-autonomia.md`). O nome `max_concurrency` não existe mais: tinha dois sentidos (unidades aqui, jobs na #238) e é recusado, não aceito como alias. `max_job_duration_minutes` (minutos, antigo nome da #238) só entra por `from_finops_minutes`, o adaptador de entrada declarado, que converte com `minutes_to_seconds`. A conversão inversa, `seconds_to_minutes`, recusa segundos que não sejam minutos inteiros em vez de arredondar. Valor ausente, zero, negativo, não inteiro, booleano ou texto levanta `LimitsError`, e quem chama decide HOLD. O teto de 3000 s vale também para o limite que a #238 recebe. Não coberto: a ligação ao orquestrador (#179) e um teto para `max_concurrent_jobs` e `max_attempts` na #238 (nenhum foi decidido).

`backoff_seconds(limits, n) = min(backoff_max, backoff_base × 2^(n-1))`, sem jitter: as execuções são serializadas por destino, então não há manada a espalhar. Antes de um RETRY, se o atraso faz a operação passar de `max_duration_seconds`, a decisão é `HOLD` (`MAX_DURATION_BEFORE_NEXT`), não uma espera inútil.

## 4. Idempotência, revalidação e reconciliação

`op_id` identifica uma escrita lógica e **não muda entre tentativas** dela. `decide_write(request, record, observed)` recebe a escrita (`op_id`, estado de origem `planned_from`, estado alvo `target`), o registro da operação e a leitura **atual** do destino:

| Leitura do destino | Resultado |
|---|---|
| Não lida ou inconclusiva | `HOLD_UNKNOWN`, nenhuma escrita |
| Igual ao alvo | `SKIP_ALREADY_APPLIED`, nenhuma escrita (a reexecução após interrupção não duplica) |
| Igual à origem, e registro ausente ou `STARTED` | `WRITE` |
| Igual à origem, e registro `DONE` | `REFUSE_STALE` (alguém moveu o destino depois do `DONE`) |
| Qualquer outro valor | `REFUSE_STALE`, nenhuma escrita |
| Registro com o mesmo `op_id` e outra origem ou alvo | `REFUSE_REUSED`, nenhuma escrita |

`reconcile` classifica uma operação possivelmente interrompida: `COMPLETED` (grava `DONE`, sem escrita), `NOT_APPLIED` (pode refazer com o mesmo `op_id`), `DIVERGED` e `INDETERMINATE` (HOLD), `NOTHING_PENDING`.

**O que não cobre:** `decide_write` decide sobre **uma** leitura. Um escritor legítimo que mova o destino depois dessa leitura só é barrado pela checagem do próprio destino (token de fencing ou escrita condicional), nunca por esta função (lição 6).

## 5. Lease com fencing

Mecanismo: um registro por destino, com `holder`, `token`, `acquired_at`, `expires_at` e `released`. **Aquisição** é uma criação condicional (nada existe) ou uma substituição condicional (a versão que acabou de ser lida), de modo que, de dois que disputam, um ganha, **se e somente se o armazenamento fizer a condição atômica**. O token vale `anterior + 1`. O registro nunca é apagado (a liberação só o marca), então o token não volta. O relógio é o do armazenamento (`server_time`), não o do titular. Resposta perdida na aquisição é confirmada por releitura (pedido e read-back são coisas diferentes). Registro inválido nunca é sobrescrito.

**O que a lease garante:** no máximo um titular válido por vez, segundo o relógio e a atomicidade do armazenamento, e um token estritamente crescente.

**O que a lease NÃO garante:**

1. **Lease expirada sozinha não exclui ninguém.** A expiração só permite que outro assuma. O titular antigo (processo pausado, runner lento, relógio torto) não sabe que perdeu a posse e pode escrever. A exclusão dele existe **somente** onde o **destino** recusa token menor que o maior já aceito (`FencedDestination`). Teste: `test_expired_lease_alone_does_not_exclude_the_old_writer_but_fencing_does` e, com um destino sem checagem, `test_without_a_token_check_the_expired_writer_does_write`.
2. Uma checagem local "minha lease ainda vale" antes da escrita é dica, não garantia.
3. **Destino sem checagem de token não é protegido.** Hoje não está provado que S3 ou ECR recusem escritas por token. Para os registros S3, a forma de aplicar o fencing no destino (escrita condicional sobre um objeto de cerca, ou chave por token) **depende da semântica de serviço e precisa de documentação oficial ou reprodução** antes de qualquer adaptador (lição 2); este item não a afirma. Para o ECR (`PutImage`), nada no desenho permite carregar o token: o limite continua **aberto** (o veredito `ECR_MUTATION_SAFETY` do desenho anterior), e a serialização global por destino do `concurrency` continua sendo o mecanismo operacional até que se decida o contrário.
4. A lease não prova exclusividade contra escritor externo à pipeline.

Opção do Owner, **não escrita aqui**: onde a lease mora. A única role existente já escreve em espaços S3 determinados; um prefixo novo exigiria mudança de IAM, que é do Owner e está fora deste item. A alternativa sem IAM novo é guardar o registro em um espaço de escrita que a role já tenha, o que o Owner confirma lendo a policy dele. A porta (`LeaseStore`) não conhece chave nem bucket; o nome do destino é validado (`[A-Za-z0-9._-]{1,128}`).

## 6. Isolamento por unidade

`plan_units(decisions, limits, now)` separa as unidades em `done`, `held`, `runnable`, `waiting` (RETRY cujo `not_before` não chegou) e `deferred` (excedem `max_active_units`, ordem por id). Um HOLD não bloqueia as outras unidades. O que ele **não** faz: isolar efeito em recurso compartilhado entre unidades; se duas unidades compartilham um destino, a lease do destino é que as serializa.

## 7. Pontos existentes que vão consumir estes módulos (item posterior, com reserva própria)

Nada abaixo é editado por este item. Cada linha diz onde a ligação entra e o que entra.

| Ponto existente | Uso futuro |
|---|---|
| `pipeline/scripts/cycle_orchestrator.py` (#179) | Chama `decide` e `plan_units` por unidade e etapa; guarda `AttemptState`; aplica `RetryLimits` (os mesmos valores que a #238 lê) |
| `.github/workflows/release-register-dev.yml` e o comando `register-release` do CLI | Escrita create-once: o `op_id` é do registro; `decide_write` antes de repetir; resposta perdida vira `REMEDIATE`/`RECONCILE` (o `register-release` já relê, CL-09 §7) |
| `.github/workflows/promote-dev.yml` e o comando `promote` do CLI | Traduz o código de saída (3, `NOT_CONCLUDED`; 1, `DECLINED`; 70, `DEFECT`, CL-09 §8) e a causa do relatório em `Failure`. `NOT_CONCLUDED` sem causa conhecida é efeito `UNKNOWN`: nunca `RETRY` direto, antes `RECONCILE` |
| `.github/workflows/inspect-dev.yml` e `reconcile --mode inspect` do CLI | É a leitura do `RECONCILE`: fornece a `Observed` que `reconcile` e `decide_write` consomem. Leitura que não conclui vira `INDETERMINATE` |
| `reconcile --mode repair` do CLI | A ação de reparo executada só após `reconcile` classificar `NOT_APPLIED` ou `COMPLETED`; `DIVERGED`/`INDETERMINATE` não reparam |
| grupo `factory-v2-destination-DEV` (`concurrency`, `cancel-in-progress: false`) | Continua. A lease é a camada durável **sobre** ele, não a substitui enquanto o destino não checar token |
| `sign-dev.yml`, `consumer-smoke-dev.yml`, `independent-read-dev.yml` | Leituras e gates: `RETRY` só para causa transitória com efeito `NONE` |

Toda chamada AWS real dessas ligações roda por GitHub Actions com a role única existente. Nenhuma nova identidade é necessária por este desenho.

## 8. Proposta de emenda da CL-09 §10.4 e §10.6 (não aplicada aqui)

- §10.4, primeiro item: trocar "Sem trava, lease nem fencing (ADR-0011 A.4, OPEN)" por: a lease por destino com token de fencing existe como porta e módulo (`cycle_destination_lease.py`), **sem adaptador real**; o fencing só protege destino que recuse token menor; o ECR não tem essa checagem e o limite continua aberto.
- §10.4, quarto item: "os checks do destino não se repetem durante a execução" passa a ser mitigado por `decide_write`, que revalida imediatamente antes de cada escrita, sem fechar a janela entre a releitura e a escrita.
- §10.6, concorrência: a base D-G1 (organizacional) continua; a lease é camada adicional, e **não** converte a garantia em prova de exclusividade.

## 9. As oito lições, aplicadas

1. **Alternativas pendentes:** a lease é escrita para os dois cenários do destino (com e sem checagem de token) e diz o que cada um exige; o local do registro é decisão do Owner e não é pressuposto.
2. **Semântica de serviço:** nenhuma afirmação sobre S3 ou ECR é feita sem fonte; a seção 5 item 3 marca o que precisa de documentação ou reprodução.
3. **Exemplo não é limite:** os testes cobrem as bordas (`now == expires_at`, tentativas e duração no limite, teto de cada limite, tipos booleanos, token zero).
4. **Garantia e mecanismo:** seções 4 e 5 nomeiam o mecanismo e o que não cobrem.
5. **Pedido e read-back:** `PASS` exige releitura; aquisição com resposta perdida é confirmada por releitura.
6. **Tempo e concorrência:** relógio do armazenamento; testes de corrida (8 aquisições, 6 tomadas, escritor antigo contra novo) e de intercalação determinística entre a leitura e a escrita.
7. **Papéis e cobertura:** a classificação e a porta valem para DEV, HOM e recuperação; S3 e ECR estão separados na seção 5 item 3. A ligação a HOM é do item posterior.
8. **Vínculo de ambiente:** o nome do destino carrega o ambiente (`destination` validado e conferido contra o registro lido). A conferência contra a conta e a região reais é do adaptador, que não existe aqui.
