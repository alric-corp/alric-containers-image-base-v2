# Contrato: RETRY, REMEDIATE e lease durável com fencing (autonomia, #235)

Estado: **implementado e integrado no `develop`; aceite do Owner pendente.** O texto nasceu como proposta da Kiro Worker W1 (as seções 10 e 11 vieram em 2026-11-24 do Worker D, Claude Code). A política de decisão e a porta de lease entraram pelo commit `a017603c` (#243); os limites, pelo merge `362ff428` (PR #247); a evidência de causa (`cycle_failure_evidence.py`), a ligação ao runner do ciclo e a emenda da CL-09 §10.4, pelo merge `205d1e27` (PR #282); e o predicado de encerramento do ciclo no runner, pelo merge `188b02c9` (PR #366). Cada atribuição foi conferida por `git merge-base --is-ancestor` e pelo diff do `205d1e27` contra o primeiro pai; a D60 §7 (#36 7151423243) aceitou **temporariamente** a opção A do lease (seção 11), e a CL-09 §10.4 foi emendada nesse sentido (`contrato-composicao-cli-cl-09.md` L1016). Este documento não edita contrato existente. O código está em `pipeline/scripts/cycle_retry_policy.py`, `cycle_destination_lease.py`, `cycle_limits_contract.py` e `cycle_failure_evidence.py`, com testes em `build_tests/`. Os módulos de política e de lease são offline (nenhum chama AWS, GitHub ou workflow); quem fala com o GitHub é o runner (`cycle_runner.py`), na retomada (seção 10).

Âncoras de arquivo e linha desta revisão: leitura do `develop` `11b603ab`; os números de linha valem para esse SHA e mudam com edição posterior dos arquivos citados.

## 0. Situação por camada (separação obrigatória)

Cada linha diz uma coisa só. "Integrado" não é "ativado", e "ativado" não é "comprovado".

| Camada | Situação | Âncora lida |
|---|---|---|
| **Contrato implementado** | Política de decisão `PASS`/`RETRY`/`REMEDIATE`/`HOLD`, tabelas de causa, backoff, `decide_write`, `reconcile`, `plan_units`, limites com tetos e porta de lease com fencing existem como código e teste | `cycle_retry_policy.py` L67 (`RetryLimits`), L90 (`DEFAULT_LIMITS`), L125 (`classify_failure`), L151 (`decide`), L218 (`decide_write`), L244 (`reconcile`), L275 (`plan_units`); `cycle_destination_lease.py` L126 (`LeaseStore`), L145 (`FencedDestination`), L153 (`LeaseManager`); `cycle_limits_contract.py` L31 (teto de 3000 s) |
| **Capacidade integrada** | Só a decisão `decide` e a evidência de causa estão ligadas ao runner, e só na **retomada** (`--from-run`). `plan_units`, `decide_write`, `reconcile` e a lease **não** são chamados por nenhum módulo de produção: não há chamador fora do módulo que os define e dos testes: a busca por `cycle_destination_lease` em `pipeline/`, `src/`, `.github/` e `build_tests/` só acha o próprio módulo, `cycle_retry_policy.py` e o teste dele; `decide_write` é chamado por `reconcile` dentro de `cycle_retry_policy.py` (L252); `plan_units` é usado só em testes (`build_tests/test_cycle_retry_policy.py` L252, `test_cycle_limits_contract.py` L170) e citado num comentário de `cycle_limits_contract.py` L7. Fora do runner, `cycle_schedule.py` só lê `DEFAULT_LIMITS.max_active_units` e `max_attempts` como valor (L867, L1221, L1566, L2360 e L2830), sem decidir nada | `cycle_runner.py` L221-222 (importa a política e `cycle_failure_evidence`), L1569 (`failure_code`), L1766 (`retry.decide`), L1807 (`may_redispatch`), L383-384 (`NEVER_REDISPATCHED`, `RECONCILE_BY_RERUN`) |
| **Capacidade ativada** | **Não ativada como capacidade autônoma.** A retomada com RETRY ou REMEDIATE só roda quando uma pessoa despacha `cycle-dev.yml` com o input `resume_run`. O avaliador do agendamento nunca re-executa um ciclo parado (`UNIT_OPEN_HOLD`). O workflow **não tem parâmetro de execução** para os limites: o runner chama o `run` sem nenhum argumento de limite, e usa `DEFAULT_LIMITS` (3 tentativas, 1800 s, backoff 30 a 300 s, 1 unidade) enquanto `pipeline/cycle-finops.json` não existe; o arquivo não existe no `develop` lido. Sem esse arquivo, o envio do `--finops-params` não acontece | `cycle-dev.yml` L34-35 (input `resume_run`), L160-163 (`--finops-params` só se o arquivo existir), L167-168 (`--from-run`), L172-177 (chamada sem limites); `cycle_runner.py` L1085 (`DEFAULT_LIMITS` quando `limits` é `None`), L4211-4218 (limites só vêm do arquivo de FinOps); `cycle_schedule.py` L63 (`UNIT_OPEN_HOLD`); `cycle-schedule.yml` e `cycle_schedule.py` (nenhum dos dois contém `resume_run` nem `--from-run`, conferido por busca: o dispatch agendado não retoma) |
| **Capacidade operacionalmente comprovada** | **Não verificado nesta revisão.** Nenhuma execução real de RETRY ou REMEDIATE foi lida aqui; a prova existente é de testes offline com respostas construídas (`build_tests/test_cycle_runner.py`, `test_cycle_retry_policy.py`, `test_cycle_failure_evidence.py`, `test_cycle_destination_lease.py`). O texto não afirma prova operacional | seção 10.1, último parágrafo (nenhum run do repositório terminou como `timed_out`) |
| **Aceite pendente** | (a) o aceite do contrato pelo Owner; (b) os padrões e tetos da seção 3, que o Owner fixa; (c) a lease durável com fencing, mantida aberta pela D60 §7 (seção 11.4); (d) a decisão do 3c-3 sobre retomada automática e cancelamento deliberado (seção 10.2); (e) a ativação dos limites como parâmetro de execução. Nada disso é declarado aceito aqui | D60 §7 (#36 7151423243); seção 11.4 |

RETRY e REMEDIATE, portanto, **existem e estão integrados na retomada manual**, mas **não estão ativos** como comportamento do ciclo: faltam os parâmetros de execução nos workflows (limites) e a retomada automática.

Decisões de origem: D51 §3 e §7, D52 §4 (#36). A decisão do Owner de 2026-11-20 fixa **uma única IAM Role OIDC existente**, e toda operação AWS real roda por GitHub Actions com ela. Este item não cria role, permissão nem prefixo, e não faz chamada AWS.

## 1. Escopo, e o que fica para depois

Entrega: funções puras de decisão e a porta de lease com duplas em memória, mais (seção 10) a ligação de `decide` ao runner do ciclo na retomada. **Não entrega:** o adaptador real da porta de lease; a ligação de `plan_units`, `decide_write` e `reconcile` a qualquer chamador; parâmetros de execução dos limites nos workflows; a retomada automática; a ligação no orquestrador (`cycle_orchestrator.py` não importa a política, lido) e no CLI (`src/distroless_factory/cli.py`). Cada ligação que falta é o item posterior da seção 7, que precisa de reserva própria porque edita `.github/workflows/**` ou `src/distroless_factory/cli.py`.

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

| Nome | Tipo | Padrão no código (`cycle_retry_policy.py` L67-75) | Teto (validado, L57-59) | Observação |
|---|---|---|---|---|
| `max_attempts` | int ≥ 1 | 3 | 10 | Conta a tentativa que falhou. Vale para RETRY e REMEDIATE juntos |
| `max_duration_seconds` | int ≥ 1 | 1800 | 3000 | A sessão da role dura 3600 s e a execução precisa acabar antes dos últimos 10 minutos (CL-09 §10.4) |
| `backoff_base_seconds` | int ≥ 1 | 30 | | Atraso após a 1ª falha; dobra a cada tentativa |
| `backoff_max_seconds` | int ≥ `backoff_base_seconds` | 300 | | Teto do atraso |
| `max_active_units` | int ≥ 1 | 1 | 8 | Unidades em processamento ao mesmo tempo. O padrão 1 acompanha a D-G1 (escritor único por destino) |

Os valores padrão e os tetos estão implementados como acima, mas foram escolhidos pela W1 e **seguem sem aceite do Owner**, que os fixa. No ciclo, só `max_attempts` e `max_duration_seconds` chegam ao runner, e só pelo arquivo de parâmetros de FinOps (`cycle_runner.py` L4217-4218); `backoff_*` e `max_active_units` usam o padrão do código, sem parâmetro de execução. Booleano, float e texto são recusados. Os tetos são do código; subir um teto é mudança de código revisada.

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

## 7. Pontos existentes e o que já consome estes módulos

A tabela é o plano original de ligação, lido de novo contra o `develop` `11b603ab`. **Já feito:** a linha do ciclo (`cycle_runner.py`) consome `decide` na retomada, como mostra a seção 10 (o runner substituiu o `cycle_orchestrator.py` como ponto de ligação; o orquestrador não importa a política). **Ainda não feito:** todas as outras linhas, e o uso de `plan_units`, `decide_write` e `reconcile` por qualquer chamador. Cada linha diz onde a ligação entraria e o que entraria; o que falta segue sendo item posterior com reserva própria.

| Ponto existente | Uso futuro |
|---|---|
| `pipeline/scripts/cycle_runner.py` (#179, #239) | **Feito para `decide`** (seção 10): decide por estágio na retomada, guarda as tentativas em `retried_runs` e aplica `RetryLimits`. **Não feito:** `plan_units` por unidade (o runner é um ciclo, uma release) |
| `pipeline/scripts/cycle_orchestrator.py` (#179) | Não importa a política (lido). Continua sendo o ponto onde `plan_units` por unidade entraria, no 3c-3 |
| `.github/workflows/release-register-dev.yml` e o comando `register-release` do CLI | Escrita create-once: o `op_id` é do registro; `decide_write` antes de repetir; resposta perdida vira `REMEDIATE`/`RECONCILE` (o `register-release` já relê, CL-09 §7) |
| `.github/workflows/promote-dev.yml` e o comando `promote` do CLI | Traduz o código de saída (3, `NOT_CONCLUDED`; 1, `DECLINED`; 70, `DEFECT`, CL-09 §8) e a causa do relatório em `Failure`. `NOT_CONCLUDED` sem causa conhecida é efeito `UNKNOWN`: nunca `RETRY` direto, antes `RECONCILE` |
| `.github/workflows/inspect-dev.yml` e `reconcile --mode inspect` do CLI | É a leitura do `RECONCILE`: fornece a `Observed` que `reconcile` e `decide_write` consomem. Leitura que não conclui vira `INDETERMINATE` |
| `reconcile --mode repair` do CLI | A ação de reparo executada só após `reconcile` classificar `NOT_APPLIED` ou `COMPLETED`; `DIVERGED`/`INDETERMINATE` não reparam |
| grupo `factory-v2-destination-DEV` (`concurrency`, `cancel-in-progress: false`) | Continua. A lease é a camada durável **sobre** ele, não a substitui enquanto o destino não checar token |
| `sign-dev.yml`, `consumer-smoke-dev.yml`, `independent-read-dev.yml` | Leituras e gates: `RETRY` só para causa transitória com efeito `NONE` |

Toda chamada AWS real dessas ligações roda por GitHub Actions com a role única existente. Nenhuma nova identidade é necessária por este desenho.

## 8. Emenda da CL-09 §10.4 e §10.6: proposta original e o que foi aplicado

**Aplicado, em outra forma.** A CL-09 recebeu a emenda de 2026-11-25 (`contrato-composicao-cli-cl-09.md` L1016, e a repetição de L1108), que formaliza a opção A da D60 §7 (seção 11 deste documento) e mantém o limite "sem trava, lease nem fencing" como limite declarado. **Não** foi aplicado o texto abaixo, que afirmava a existência de uma lease por destino como módulo: ele fica como registro da proposta original e **não vale** onde diverge da emenda. A emenda aplicada é o que vigora; este documento não a altera.

Proposta original (histórica):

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

## 10. Ligação ao runner do ciclo (Worker D, #235, 2026-11-24)

O runner do ciclo (`pipeline/scripts/cycle_runner.py`, #179 e #239) passou a consumir `cycle_retry_policy` na **retomada** (`--from-run`): uma falha de estágio só é decidida ali. Uma falha no ciclo que está rodando continua HOLD (`RUN_NOT_SUCCESS`); a retomada decide. Nada é criado além do que existe: a decisão é `cycle_retry_policy.decide`, os limites são `cycle_limits_contract`/`RetryLimits`, o despacho é o mesmo de um estágio sem run (mesmas guardas, adaptador, grupo do destino).

### 10.1 A causa vem do que a API prova (`cycle_failure_evidence.py`)

| Entrada (campo estruturado da API) | Código da política | Observação |
|---|---|---|
| conclusão do run ou de um job `timed_out`, com os jobs lidos e nenhum job `failure` | `TIMEOUT` | só é transitório com efeito `NONE`; com efeito `UNKNOWN` a política o trata como `REMEDIABLE` (`RECONCILE`) |
| run `cancelled`, com job de **escrita** `cancelled`, um passo seu `cancelled` e nenhum passo seu `failure` ou `timed_out` | `INTERRUPTED_OPERATION` | a operação começou e não terminou: autoriza só uma reconciliação |
| qualquer outro, inclusive qualquer job `failure` e qualquer run cujos jobs não foram lidos | nenhum | causa desconhecida: HOLD |

Nunca se lê log, anotação nem o nome de um passo para decidir causa (o nome entra no registro como identificador). Um gate que recusa (TRUST, SCAN, cobertura, smoke, política) termina como `failure`, igual a um defeito: **nenhum código, portanto nenhuma reexecução**. Run cancelado antes de qualquer passo não recebe código: alguém pode tê-lo cancelado de propósito. Não coberto: falha de infraestrutura que a API devolve como `failure` simples (perda de conexão do runner) e, por isso, fica em HOLD até a API expô-la em campo estruturado; e o fato de o serviço terminar com `timed_out` um job que estoura o tempo (nenhum run deste repositório terminou assim; os testes usam respostas construídas do formato documentado e jobs reais para os formatos que existem).

### 10.2 Tabela PASS, RETRY, REMEDIATE e HOLD por estágio

O **efeito** vem do adaptador (`classify`) e é `NONE` só com **prova positiva**: a listagem de jobs lida até o fim (a não lida torna a observação inteira `UNKNOWN`), todo job de escrita **listado** e que não começou (`skipped`, cancelado antes do primeiro passo, ou `started_at` nulo), como o `publish` do build pulado; um workflow sem job de escrita, como o smoke, não escreve. Um job de escrita **ausente da listagem** (nome que mudou, job nunca planejado) não prova nada: o efeito é `UNKNOWN` e a decisão é HOLD (revisões 7145246462 e 7145338987 do #282). As **tentativas** são os runs falhados do estágio (os anteriores ficam em `retried_runs` da entrada do estágio no registro; o run em mãos conta).

| Estágio | RETRY (causa transitória, efeito `NONE`) | REMEDIATE com `RECONCILE` (efeito `UNKNOWN`) | Por quê |
|---|---|---|---|
| `build` | novo despacho | HOLD `RECONCILE_NOT_AVAILABLE` | com o `publish` rodado não há leitura que reconcilie |
| `sign` | novo despacho | HOLD `RECONCILE_NOT_AVAILABLE` | assinar de novo não é create-once |
| `register` | novo despacho | **novo despacho** | create-once: o próprio run relê o registro; idêntico dá `ALREADY_PRESENT`, diferente é recusado |
| `consumer_smoke` | novo despacho | HOLD (não escreve: não chega aqui) | leitor |
| `approve` | novo despacho | **novo despacho** | uma aprovação existente termina com `ALREADY_APPROVED`, sem julgar nem escrever |
| `promote` | HOLD `PROMOTE_NOT_REDISPATCHED` | HOLD `PROMOTE_NOT_REDISPATCHED` | só a leitura independente do destino decide o que a promoção fez, e não há leitura de uma promoção que falhou |
| `independent_read` | novo despacho | HOLD (leitor) | leitor |

REMEDIATE com `REPLAN` ou `REPRODUCE_EVIDENCE` é sempre HOLD. A "reconciliação" dos dois estágios create-once é o próprio estágio relendo antes de escrever; o runner julga o resultado como o de qualquer estágio (sucesso, ou HOLD), e o desconhecido continua HOLD. Entre a decisão e o novo despacho há o atraso (backoff) da política, e o ciclo continua sujeito ao orçamento de tempo, à verificação de orçamento (`finops-autonomia.md`, seção 9.2) e ao grupo do destino. O limite `max_attempts` vale duas vezes: por estágio (`MAX_ATTEMPTS`) e, como já era, para as execuções do ciclo numa janela (`RESUME_LIMIT`). `max_duration_seconds` conta desde o início da execução do runner que decide (é o limite de uma execução, como o §3 o define: a sessão da role dura 3600 s); contar desde o início do ciclo faria toda retomada passar dos 1800 s e ser HOLD, o que anularia o item. Um backoff que não cabe nele é HOLD (`MAX_DURATION_BEFORE_NEXT`). O histórico `retried_runs` passa também para a entrada herdada de um estágio, para as retomadas seguintes (revisões do #282, P2-1). Cada decisão, executada ou não, vai para `decisions` do `cycle-record` com causa, base da causa, efeito, classe, resposta da política e o que foi pedido.

**Insumo para o 3c-3 (revisão 2 do #282, P3-2).** Um run cancelado por uma pessoa no meio da escrita é lido como `INTERRUPTED_OPERATION`, e `register` e `approve` são reexecutados (create-once, relem antes de escrever). Hoje isso só acontece numa retomada pedida por alguém; quando o 3c-3 automatizar a retomada, um cancelamento deliberado passará a ser reexecutado sem ninguém pedir: o 3c-3 precisa decidir como distinguir esse cancelamento (a API não diz quem cancelou) antes de ligar a retomada automática.

**Não cobre:** o estado do destino (o runner não o lê; a leitura independente é o estágio que lê), uma causa que a API não dê em campo estruturado, e a seleção automática de unidades (3c-3, da OP 1): o runner é um ciclo, uma release; o HOLD de uma unidade num lote segura o lote, e as unidades independentes só seguem em outro ciclo (teste: o ciclo de `beta` roda enquanto o de `alpha` está em HOLD).

## 11. Lease durável: decisão do Owner (D60 §7) e o que a opção A cobre e não cobre

O texto da #235 pede "lock ou lease durável por destino, com escrita única condicional e validade, e fencing, sem depender só do `concurrency` do GitHub". O Worker D avaliou o código e os workflows em 2026-11-24 e parou o item: o que existe não satisfaz o texto, e satisfazê-lo exige armazenamento próprio. **O Owner decidiu na D60 §7 (#36, 7151423243) aceitar temporariamente a opção A**, literalmente: "Utilizar concurrency existente, leitura do destino, títulos únicos, registros create-once e reconciliação. Manter max_active_units = 1. Não declarar fencing durável ou exclusão contra escritores externos. Formalizar as limitações na CL-09. Reavaliar obrigatoriamente antes de ampliar concorrência ou permitir caminhos de escrita simultâneos. Preservar a pendência residual rastreável." A CL-09 §10.4 e §10.6 foram emendadas nesse sentido.

### 11.1 O que a opção A é (lido no código e nos workflows)

1. Grupo `factory-v2-destination-DEV` (`cancel-in-progress: false`, `queue: single`) com um job de escrita em cada workflow do destino; o ciclo tem o grupo próprio `factory-v2-cycle-DEV`, e o runner nunca despacha em cima dele (`holding_groups`).
2. Antes de cada dispatch o adaptador lê os runs ativos do grupo do destino e só envia com o grupo livre (`FREE`; `BUSY` e `UNKNOWN` são HOLD, após esperas curtas); um run com o título da etapa, ou uma tentativa do mesmo passo no journal, bloqueia o envio (`PRIOR_RUN_EXISTS`, `PRIOR_ATTEMPT_EXISTS`).
3. Registros S3 create-once (`If-None-Match: *`, versionamento, política do bucket que nega escrita incondicional): um segundo escritor com conteúdo diferente é recusado **no destino** (`RecordConflict`), e o idêntico é `ALREADY_PRESENT`.
4. A reconciliação: um estágio que pode ter escrito é lido de novo pelo próprio estágio create-once (seção 10.2), e o desconhecido é HOLD.
5. `max_active_units = 1`.

### 11.2 O que a opção A cobre

A serialização entre escritores **gerenciados pela pipeline** no DEV, com um escritor por vez: o grupo serializa os jobs de escrita, o adaptador não despacha com o grupo ocupado nem repete um título, e os registros create-once recusam, no destino, o segundo escritor de conteúdo diferente. Testes (`build_tests/test_cycle_runner.py`): destino em uso segura a reexecução (`DESTINATION_BUSY`) e ela segue uma vez depois; reexecutar o ciclo não duplica o despacho; a perda do escritor no meio da escrita reconcilia antes de qualquer repetição.

### 11.3 O que a opção A **não** cobre

- **Fencing durável.** Não há token que o destino confira. O ECR (`PutImage`, tags) não carrega token de cerca, e o S3 só protege o que é create-once.
- **Exclusão contra escritores externos** à pipeline (a trust da role e quem pode usá-la ficam por conferir) e contra um escritor que o grupo não serializa.
- **Titular que continua depois de perder o grupo.** O cancelamento de um run libera o grupo, e uma requisição já em voo pode ainda ser aceita pelo destino; o S3 create-once cobre os registros, o ECR não. O limite de tempo do job (360 min no `promote`) limita o run, não a requisição em voo.
- **Validade durável independente do GitHub.** O `concurrency` é o único mecanismo de exclusão; se ele falhar, nada mais exclui.
- A opção A **não é** a "opção sem IAM novo" do texto da #235 (SHA imutável por run, workflows reutilizáveis, HOLD de merge mecânico), que continua não implementada.

### 11.4 Reavaliação obrigatória e pendência residual

**Reavaliar obrigatoriamente antes de ampliar a concorrência** (`max_active_units` acima de 1, ciclos agendados concorrendo com despachos manuais) **ou de permitir caminhos de escrita simultâneos.** Até lá, `max_active_units = 1` não muda. A pendência residual fica rastreável na #235: **lease durável com fencing**, que a D60 §7 manteve aberta. As alternativas para a reavaliação, com os fatos que a revisão corrigiu:

- **B.** Prefixo `v2/DEV/leases/*` create-once, com a mesma role: exige alterar a inline da role e a política do bucket (do Owner; D53: sem role nova) e um job novo de aquisição e liberação (o runner não tem AWS). A política do bucket **nega toda exclusão** em `v2/*` e a configuração de ciclo de vida: um lease create-once **nunca se apaga**, só avança (uma chave por token, liberação como chave nova), e o conjunto de chaves cresce. Um lease renovável (`If-Match`) não cabe nos espaços de hoje, que negam escrita incondicional e com outra condição. A semântica da escrita condicional do S3 precisa ser reproduzida ou documentada antes de qualquer adaptador (lição 2). O fencing seria só onde o destino confere o token (registros S3); o ECR continua sem.
- **C.** Guardar o lease fora do S3 (ref git, variável de repositório): exige `contents: write` ou Settings, fora do escopo e não recomendado.

Nenhum adaptador de lease foi escrito e `cycle_destination_lease.py` não foi editado.
