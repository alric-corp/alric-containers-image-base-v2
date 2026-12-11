# Runbook `recover-hom.yml`: recovery controlado da HOM

| Informação | Valor |
| --- | --- |
| Item | #50 (KI-35), fatia 2, só o texto do runbook |
| Estado | texto para a revisão independente. **Não ensaiado.** Não autoriza comando, janela, despacho nem escrita. Atualizado em 05/12/2026 para o modo `plan_only` (seção 5A) |
| Base lida | `develop` `b4fa317f77b31f21957162f5418a4845f1b7ef19`, que contém o `PlanRecovery` do #374 (`efaeb008715c3bf9512ef668820cf2529f2b13ea`). As seções 1 a 4 e 6 a 10 foram escritas sobre `b31cfa206f89cf229db31d219604d6237243b8ff`; as diferenças que a leitura de 05/12/2026 encontrou nelas estão marcadas **[ATUALIZADO 05/12]** |
| Fontes lidas | `.github/workflows/recover-hom.yml`, `pipeline/hom/hosted.py`, `pipeline/hom/recovery_dispatch.py`, `pipeline/hom/runtime.py` (funções `plan_recovery`, `recover`, `record_failed`, `recovery_admission`, `confirmed_recovery`, `select_historical`), `pipeline/hom/storage.py` (`Journal.exclusive`, `foundation_preflight`), `pipeline/hom/foundation.sha256`, `policies/promotion/HOM.json` |
| Ensaio R4 | o `PlanRecovery` existe (seção 5A). O ensaio espera o alvo V2 histórico distinto e a janela da #44. A seleção do alvo e a autorização também ficam na #44 |
| Fallback | não há. A V2 recupera a si mesma; este runbook não prevê voltar à V1 |

## 0. Como ler

- **Descreve o que o workflow faz de fato.** Cada afirmação vem do código listado acima, na base indicada. Quando o código mudar, vale o código.
- **Não é autorização.** Citar um comando, um input ou uma janela aqui não os autoriza. A execução exige a janela registrada na #44 e a autorização do Owner.
- **Não ensaiado.** Na base não existe nenhuma execução de `recover-hom.yml`, segundo o pacote de preparação R4 na #44 (comentário 7401659301). **[ATUALIZADO 05/12]** A lista de execuções desse workflow, lida por GET em 05/12/2026, estava vazia (0 execuções), inclusive do modo `plan_only`. Nada abaixo foi observado em execução.
- **Marcas.** **[LIDO]** é fato lido no código. **[PENDENTE]** é ponto que depende de entrega ou decisão ainda não feita. Não há outras marcas.

## 1. O que o workflow é

- **Gatilho.** Só `workflow_dispatch` **[LIDO]**. Não há agendamento nem encadeamento automático. **[ATUALIZADO 05/12]** O despacho tem dois modos, escolhidos pelo input booleano `plan_only` (padrão `false`): a consulta do plano, sem executar (seção 5A), e a recovery (seções 4 e 5).
- **Nome visível.** `Factory - recovery HOM controlado` **[LIDO]**.
- **Alvo.** Uma promoção HOM anterior, identificada por `source_op`, de uma release inteira. O workflow não recebe lista de membros nem recupera parte da release **[LIDO]**: `recover` exige que a operação ligue a release inteira (`operation.units == release.units`).
- **Ambiente.** Só HOM. A configuração gerada tem um único ambiente, HOM, região `sa-east-1` **[LIDO]**. DEV não é tocado.
- **Concorrência.** Grupo `factory-v2-destination-HOM`, sem cancelar execução em andamento. Divide o grupo com `approve-policy-hom.yml`, `promote-hom.yml` e os demais workflows de HOM **[LIDO]**.
- **Permissões.** `contents: none` no topo. Cada job pede `contents: read`, `actions: read` e `id-token: write` **[LIDO]**.
- **Limites.** `ubuntu-24.04`, 55 minutos por job **[LIDO]**.

## 2. Inputs

Quatro são obrigatórios (`release`, `source_op`, `reason`, `window`) e dois são opcionais (`plan_only` e `recovery_operation`) **[LIDO]**.

| Input | Obrigatório | Regra de validação lida no código |
| --- | --- | --- |
| `release` | sim | formato `r<número>-a<número>` (`hosted.py`) |
| `source_op` | sim | formato `op-promote-r<número>-a<número>`; é uma única operação (`hosted.py`) |
| `reason` | sim | não pode ser vazio. Na execução de recovery (`recover` e `read-recovery`), precisa ser **igual** ao motivo gravado na janela do pin `recovery_execution` (`recovery_dispatch.py`, `check_window`). No `plan_only` não há pin para comparar: o plano só exige motivo não vazio (seção 5A) |
| `window` | sim | formato `[a-z0-9][a-z0-9-]{2,62}`. Na execução de recovery, **igual** ao nome da janela do pin `recovery_execution`. No `plan_only`, **igual** a `window` da fundação, sem ler `recovery_execution` (`hosted.py`, `recovery_dispatch.py`). Não é uma concessão do despachante: ele só confirma que o nome bate |
| `plan_only` | não | booleano, padrão `false`. Com `true`, o despacho só consulta o plano (seção 5A) e não executa a recovery nem o `read-back` |
| `recovery_operation` | não | operação de recovery anterior, para retomada (seção 8). Sem ele, a operação é `op-recover-r<id do run>-a1`. **Com `plan_only`, precisa estar vazio** (seção 5A) |

Na execução de recovery, o despachante também exige que `release` e `source_op` correspondam à janela do pin. Valores que o operador digitar não ampliam o escopo.

## 3. Pré-condições

Esta tabela vale para a execução de recovery (`recover` e `read-recovery`). No `plan_only`, valem só os itens indicados na seção 5A. Os itens 1 a 10 e a primeira passagem do item 11 rodam no despachante, antes de qualquer escrita. O item 11 repetido e o item 12 rodam depois, **sob a trava exclusiva do diário de HOM**, que é uma escrita, e depois de `record_failed`, que pode gravar registros (seção 4, passo 5). Se uma pré-condição falha, o job termina sem registrar o `recovery_intent`. Isso não significa que nada foi escrito: ver a seção 8.

| # | Pré-condição | Onde é verificada |
| --- | --- | --- |
| 1 | Evento `workflow_dispatch`, repositório `alric-corp/alric-containers-image-base-v2`, `ref` igual a `refs/heads/develop` e protegida; `GITHUB_WORKFLOW_REF` aponta para `recover-hom.yml` na `develop` | `if:` dos jobs; `hosted.py`; `recovery_dispatch.py` |
| 2 | O checkout está no SHA do despacho e a árvore está limpa | `hosted.py` (`dirty or wrong checkout`) |
| 3 | `policies/promotion/HOM.json` tem `enabled: true`. Hoje: `enabled: true`, `dotnet10` e `dotnet10-dev` (desde o #450) e `nodejs24` e `nodejs24-dev`, `soak_hours: 0` | `hosted.py` (`HOLD: HOM policy disabled`); lido na base |
| 4 | O conteúdo da variável da fundação (`FACTORY_V2_HOM_FOUNDATION`) tem SHA-256 igual ao de `pipeline/hom/foundation.sha256` (na base: `03f4731cd82ba1b27c3913708c4312f84d7f2e05af3b9c1c9e3e938a6ddfd44c`) | `hosted.py` (`HOLD: #41 inventory`); `recovery_dispatch.py` (`unratified foundation`) |
| 5 | A fundação contém `recovery_execution` com a janela. **[PENDENTE]** O pacote R4 na #44 informa que a variável ainda não tem essa autoridade (não relido em 05/12/2026). Sem ela, `hosted.py` lê `foundation['recovery_execution']` e, pelo código, o job para antes de instalar ferramentas e de chamar AWS (não observado). **[ATUALIZADO 05/12]** Isto vale para `recover` e `read-recovery`. O `plan_only` não lê `recovery_execution`: usa a janela de `foundation['window']` | `hosted.py`; #44 7401659301 |
| 6 | O pin de `recovery_execution` descreve a mesma `release`, `source_op`, unidade, motivo, workflow (`.github/workflows/recover-hom.yml`) e executor; o instante atual está em `starts_at <= agora < ends_at`; o executor é o `GITHUB_ACTOR` **e** o `GITHUB_TRIGGERING_ACTOR`. **[ATUALIZADO 05/12]** Quando o ID da operação de recovery pertence ao run atual (inclusive na tentativa `a2` do mesmo run, em que a operação padrão continua `op-recover-r<run>-a1`), o pin também traz `plan_sha256`, o SHA-256 de 64 caracteres hexadecimais do plano revisado (seção 5A). Sem ele, o `recover` e o `read-recovery` recusam (`reviewed HOM recovery plan is required`). Numa retomada de operação de outro run, o despachante não faz essa exigência prévia | `recovery_dispatch.py`, `check_window`, `dispatch` |
| 7 | A promoção de origem é uma operação `PROMOTE`; a operação de recovery é `RECOVER` sobre a release inteira; a release tem **uma** unidade (`len(op.units) == 1` e `window['unit']` igual a ela) | `check_window` |
| 8 | Conta, role e bucket de HOM das variáveis do repositório são coerentes entre si e com a configuração gerada | `hosted.py` (`invalid AWS binding`); `recovery_dispatch.py` (`HOM binding differs`) |
| 9 | A release original existe no destino HOM e sua identidade confere | `recovery_dispatch.py` (`missing original HOM release`, `original release identity differs`) |
| 10 | A release está dentro da política ativa de HOM e nenhum digest dela está em quarentena | `check_release_policy` |
| 11 | O pré-voo da fundação passa (repositórios e registros esperados) | `foundation_preflight`, chamada no despachante, de novo no início de `recover` e de novo sob a trava |
| 12 | Sob a trava: a admissão do alvo confere: vínculo da release e dos índices com a promoção original, plano de cópia, release original, evidência histórica selada, recibo `PROMOTED` por unidade, fechamento OCI e, com o perfil de retenção ativo, as marcas de retenção dos manifestos. **[ATUALIZADO 05/12]** Os perfis aceitos pelo pré-voo são `D59-v1` e `D59-R3-v1`. Quando o plano revisado foi comparado sob a trava (diário sem recovery pendente e operação ainda não `recovered`), esta admissão não é refeita sob a trava: vale a do plano (seção 4, passo 5) | `recovery_admission`, `runtime.py` |

Os valores concretos de conta, role e bucket **não** aparecem neste runbook. Eles vêm das variáveis do repositório e não devem ser copiados para texto público.

## 4. Sequência do job `recover`

Ordem lida no código **[LIDO]**. O operador não dispara os passos individualmente; o workflow os encadeia.

1. Checkout do SHA do despacho, sem credenciais persistidas, e Python 3.15.
2. `python3 -I pipeline/hom/hosted.py recover` valida o ambiente, o SHA, a política HOM, o pin da fundação e a janela **antes** de instalar a CLI e de pedir token.
3. Prepara a CLI fixada, o SDK da AWS fixado, cosign, Trivy e a verificação do namespace sem rede, reutilizando os passos de `promote-dev.yml` (`hosted.py` extrai esses passos pelo nome e exige que cada um seja único).
4. Obtém um token OIDC novo e monta o perfil `factory-v2-hom-operator`. Só HOM, região `sa-east-1`.
5. Executa `pipeline/hom/recovery_dispatch.py recover`. Ele:
   - confere a janela e o escopo (seção 3, itens 5 a 7);
   - exige que o escritor esteja protegido na fronteira de envio da AWS e reconfere a janela a cada escrita;
   - adquire a trava exclusiva do diário de HOM para esta operação de recovery (escrita no diário). Tudo o que segue, até o fim, roda sob a trava;
   - relê o diário e recusa se houver outra recovery pendente que não seja esta (`previous HOM recovery is unresolved`) ou se esta operação já for terminal;
   - **[ATUALIZADO 05/12]** antes de adquirir a trava, se o ID da operação pertence ao run atual (inclusive em `a2` do mesmo run), exige o `plan_sha256` no pin (`reviewed HOM recovery plan is required`). Sob a trava, o que decide a comparação é o estado do diário, não o número da tentativa: sem recovery pendente e com a operação ainda não `recovered`, recalcula o plano e compara o SHA-256 dele com o `plan_sha256` do pin. Diferença recusa com `reviewed HOM recovery plan changed`, antes de qualquer escrita no destino. Nessa comparação a falta do `plan_sha256` também recusa;
   - chama `record_failed`, que lê o histórico de recibos das unidades e pode acrescentar ao diário registros `failed` e `failed_recovery` de operações anteriores que falharam;
   - numa retomada (recovery pendente ou já `recovered`), confere que o intent gravado bate com a operação e a linha de base. Se a operação já tem `failed_recovery`, exige que o destino esteja igual à linha de base congelada, grava `recovery_aborted` e para com `failed HOM recovery resolved at the original destination`;
   - numa primeira tentativa, exige destino reconciliado, isto é, nenhum membro em hold (`HOM recovery requires a reconciled destination`);
   - revalida a admissão da recovery e os portões TRUST e SCAN da release. **[ATUALIZADO 05/12]** Quando o plano revisado foi comparado acima (diário sem recovery pendente e operação ainda não `recovered`), esta revalidação não se repete: o código confere que o estado atual de cada artefato no destino tem o mesmo SHA-256 do `stable_before` do plano (`HOM destination differs from the reviewed recovery plan`);
   - se a operação já está `recovered`, reconfirma o resultado (`confirmed_recovery`), executa `select_historical` e retorna os recibos (seção 8);
   - numa primeira tentativa, confere que a operação ainda não tem recibo e grava o `recovery_intent` com o motivo e a linha de base do destino, e só então escreve no destino;
   - executa a recuperação, relê o resultado (`confirmed_recovery`) e grava `recovered` com as chaves dos registros;
   - executa `select_historical`, que pode gravar registros `retire` no diário e, com o perfil `D59-v1`, marcar manifestos no ECR com expiração.
6. Saída do job: `operation`, com o identificador da operação de recovery. Resultado impresso: `RECORDED`.

Qualquer falha impressa pelo despachante sai como `HOLD` com código de saída 2, e o job falha.

## 5. Sequência do job `read-back`

O job `read-back` depende de `recover` e roda numa máquina separada **[LIDO]**.

1. Mesmos portões de protocolo (`hosted.py read-recovery`).
2. Reautentica em HOM e lê, sem escrever (`recovery_dispatch.py read-recovery`):
   - a conclusão da recovery no diário do destino e o vínculo com a `source_op`;
   - a admissão da recovery e os portões da release;
   - os recibos confirmados e o SHA-256 de cada um;
   - o digest de cada imagem;
   - **[ATUALIZADO 05/12]** quando o ID da operação pertence ao run atual (inclusive em `a2` do mesmo run), exige o `plan_sha256` do pin e o inclui no resultado como `authorized_plan_sha256`. Numa retomada de operação de outro run, não o exige nem o inclui.
3. Só aceita o resultado `RECOVERED`. Qualquer outro resultado falha o job.
4. Grava `recovery.json` (registro `hom-recovery-attestation`, esquema 1, com a revisão e o run) e o publica como artifact `factory-v2-hom-recovery-reports-r<run>-a<tentativa>`, retenção de 90 dias, falhando se o arquivo faltar.

O `read-back` é a conferência independente do operador. Um `recover` verde sem `read-back` verde **não** é recovery comprovada.

## 5A. O modo `plan_only`: consultar o plano sem executar

**[ATUALIZADO 05/12]** Lido no workflow instalado e em `hosted.py`, `recovery_dispatch.py` e `runtime.py` (`plan_recovery`) na base `b4fa317f`. O `PlanRecovery` entrou pelo #374 (`efaeb008715c3bf9512ef668820cf2529f2b13ea`). **Não foi executado:** o workflow tem 0 execuções.

**O que é.** Um despacho com `plan_only=true` roda, no job `recover`, o passo `plan` (`hosted.py plan-recovery`) e publica o resultado. Os passos `recover` e o job `read-back` ficam pulados **[LIDO]**. Não há `recovery_intent`, trava de escrita nem escrita no destino: `plan_recovery` observa a admissão sem adquirir a trava de escrita e não altera o estado remoto **[LIDO]**.

**Entradas.** As mesmas quatro obrigatórias (`release`, `source_op`, `reason`, `window`). Diferenças **[LIDO]**:

- `recovery_operation` precisa estar vazio, e a tentativa do run precisa ser a 1. Um plano não retoma operação. Caso contrário o job para com `a recovery plan requires a fresh attempt and cannot resume an operation`.
- A operação do plano é `op-recover-r<run>-a<tentativa>`, derivada do run, e o plano exige que ela seja nova.
- `window` deve ser igual a `window` da fundação (`foundation['window']`), e não à janela de `recovery_execution`. O plano **não** precisa do pin `recovery_execution` nem compara o `reason` com ele. Estas duas conferências (`hosted.py` e `recovery_dispatch.py`) são o pré-despacho do `plan_only`; a igualdade com o pin vale só para a execução de recovery.
- `reason` não pode ser vazio, porque o plano exige motivo (`HOM recovery plan requires a reason and a whole V2 release with a promotion source`).

**Pré-condições.** Valem os portões de protocolo da seção 3, itens 1 a 4, 8, 9, 10 e 11: workflow na `develop` protegida, checkout limpo, política HOM habilitada, SHA-256 da fundação conferido, vínculo de conta, role e bucket, release original em HOM e dentro da política, sem digest em quarentena, e pré-voo da fundação. Os itens 5 e 6 (pin `recovery_execution` e janela) não se aplicam ao plano. Do item 7, o plano exige só a operação `RECOVER` sobre a release inteira de **uma** unidade e a origem `PROMOTE` (`plan_recovery`) **[LIDO]**.

**O que o plano verifica (`plan_recovery`)** **[LIDO]**:

- a operação é `RECOVER` de HOM, sobre a release inteira, com **uma** unidade, e a origem é uma promoção;
- não há recovery pendente nem operação repetida, e a operação ainda não tem recibo;
- nenhum recibo `FAILED` de operação que não seja recovery contra a mesma release (`HOM target has a FAILED veto`);
- o destino atual e a admissão da recovery (alvo histórico completo e com mudança observável, evidência selada, recibos, fechamento OCI e, com perfil de retenção ativo, as marcas de retenção);
- a release original e os portões TRUST e SCAN de cada imagem;
- que o destino não mudou durante a leitura, e que o livro de retenção e a trava não mudaram entre o início e o fim (`HOM recovery ledger or lock changed during planning`).

Se o plano é válido, o conteúdo é o objeto do plano: `schema_version`, `environment`, `release`, `source_op`, `source_sha`, SHA-256 da release, do motivo, do escopo da fundação (sem `recovery_execution`) e da política, o bloco `historical` (SHA-256 do plano de cópia, digests, manifestos, SHA-256 da evidência e recibos), `stable_before` por artefato (release, digest e SHA-256 do estado) e `gates`. O `plan_sha256` é o SHA-256 do objeto canônico do plano.

**Só leitura, por mecanismo.** O processo instala o `health_collect_guard` com a lista `PLAN_READS`: `sts` (`AssumeRoleWithWebIdentity`, `GetCallerIdentity`), `s3` (`HeadBucket`, `GetBucketVersioning`, `GetBucketLifecycleConfiguration`, `GetObjectLockConfiguration`, `GetBucketPolicy`, `GetBucketEncryption`, `GetObject`, `ListObjectVersions`, `HeadObject`) e `ecr` (`DescribeRepositories`, `GetLifecyclePolicy`, `DescribeImages`, `BatchGetImage`, `ListImageReferrers`, `GetDownloadUrlForLayer`). Uma operação fora da lista é recusada antes de assinada e enviada. **O que isto não cobre:** a role operacional de HOM tem permissão de escrita, e a leitura restrita é propriedade deste código e dos testes dele, não do IAM. Cliente criado fora de `Session.create_client`, processo filho e remoção do manipulador não passam pelo guard (ver o cabeçalho de `health_collect_guard.py`). A ferramenta de registry externa não foi lida para este texto.

**Resultado.** `hosted.py` grava `recovery-plan.json` (registro `hom-recovery-plan`, esquema 1, com a revisão, o run, a operação, a release, a `source_op`, a janela e o SHA-256 da fundação) com o resultado `VALID` ou `REFUSED`. O resultado `REFUSED` traz só o motivo, e o job falha (`HOM recovery plan refused; see receipt`). O log do job recebe só o resultado do despachante (sem o envelope de procedência: revisão, run, operação, release, `source_op`, janela e SHA-256 da fundação). O artifact leva o resultado **e** esse envelope, por isso o `recovery-plan.json` é a evidência a conferir. O artifact é `factory-v2-hom-recovery-plan-r<run>-a<tentativa>`, retenção de 90 dias. O passo de envio roda mesmo depois de falha do plano, e falha se o arquivo não existir (`if-no-files-found: error`): uma recusa antes de o relatório ser escrito, por exemplo um portão de protocolo, deixa o job sem artifact **[LIDO]**.

**Como o plano entra na recovery.** O `plan_sha256` revisado vai para o pin `recovery_execution` (campo `plan_sha256`, seção 3, item 6). O `recover` recalcula o plano sob a trava e recusa se o SHA-256 diferir, quando o diário não tem recovery pendente e a operação ainda não está `recovered` (seção 4, passo 5). O pin exige o `plan_sha256` sempre que o ID da operação pertence ao run atual, inclusive em `a2`. Quem o revisa e quem o fixa no pin é decisão da #44, e este runbook não a define **[PENDENTE]**. Um plano `VALID` não autoriza recovery: a janela, o executor e a autorização continuam separados.

**O que o plano não faz.** Não prova que a recovery terá sucesso. Não substitui o `read-back` nem o ensaio R4. Não resume nem reconcilia: o ensaio real de `resume` e `reconcile` (seções 8 e 9) continua condicionado ao R4, sem alvo histórico distinto e sem janela admitida na #44. Não há V1 como fallback.

## 6. O que o operador confere

Em todos os pontos abaixo, a conferência é leitura. Nenhuma conferência desta seção corrige o destino.

| Momento | Conferir | Evidência a anotar na #44 |
| --- | --- | --- |
| Antes do despacho de `plan_only` | pré-condições 1 a 4, 8 a 11 e o recorte do item 7 (seção 5A); `window` igual à da fundação; `reason` não vazio. Não exige o pin `recovery_execution` | números e SHA-256, sem valores de conta, role ou bucket |
| Antes do despacho de recovery | pré-condições 1 a 12 da seção 3, em especial o pin `recovery_execution` (janela e `reason` iguais aos do pin, `plan_sha256` do plano revisado) e o SHA-256 da fundação | números e SHA-256, sem valores de conta, role ou bucket |
| Depois de um `plan_only` | job verde, `recovery-plan.json` (com o envelope de procedência) com `result: VALID`, o `plan_sha256` e o SHA-256 do artifact. Um `REFUSED` é resultado a anotar com o motivo, não erro a contornar | identificador do run, `plan_sha256` e SHA-256 do artifact |
| Depois de `recover` | job verde e `operation` na saída | identificador do run e da operação |
| Depois de `read-back` | job verde e artifact `recovery.json` com `result: RECOVERED`, `source_op` e `operation` esperados, e um recibo por unidade | SHA-256 do `recovery.json` e do artifact |
| Estado final | ver a seção 7 | leitura independente |

## 7. Estado final e hold `POST_RECOVERY`

A verificação de estado do destino (`observe_stable`, `runtime.py`) aceita um membro em hold com causa `POST_RECOVERY`, e a de retenção não o trata como divergência. O pacote R4 na #44 pede que o ensaio confirme esse hold nos dois membros da unidade. Este runbook não prova esse hold: ele **só será confirmado pelo ensaio R4** **[PENDENTE]**. O hold não é liberado pelo workflow e não há passo aqui que o libere.

## 8. Pontos de parada

| Situação | O que o workflow faz | O que o operador faz |
| --- | --- | --- |
| `plan_only` recusado (`REFUSED`) ou com portão de protocolo falho | O job falha. Nada foi escrito no destino. Com `REFUSED`, o `recovery-plan.json` traz o motivo. Antes do relatório, não há artifact | Anotar o motivo na #44. Um novo plano é um novo despacho, na tentativa 1 |
| Falha antes da trava (pré-condições 1 a 11, primeira passagem) | O job falha com `HOLD`. A recovery não escreveu nada | Corrigir a causa na origem do pin ou da política. Um novo despacho exige janela vigente |
| Falha depois da trava e antes do `recovery_intent` (admissão, portões, destino não reconciliado, recovery pendente de outra operação) | O job falha com `HOLD`. A trava foi adquirida e, numa falha `PromotionHold`, devolvida (escrita no diário). Antes da recusa, `record_failed` pode ter gravado `failed` e `failed_recovery`; numa retomada de operação com `failed_recovery`, o código grava `recovery_aborted` antes de recusar. Nenhum `recovery_intent` e nenhuma escrita no destino | Ler o diário antes de tentar de novo. Corrigir a causa na origem. Um novo despacho exige janela vigente |
| Janela fora do intervalo ou com escopo diferente | `outside the recovery execution window` ou `recovery scope differs from the reviewed window` | Não repetir. Pedir uma nova janela na #44 |
| `previous HOM recovery is unresolved` | Para | Diagnosticar a recovery anterior. Não despachar outra |
| Falha depois do `recovery_intent` | O código sinaliza `HOM recovery must reconcile the destination`. O destino pode ter mudado, o hold **não** é liberado e, como o erro não é `PromotionHold`, a trava fica retida para reconciliação (`storage.py`) | Tratar como efeito incerto (seção 9). Não reexecutar sem prova e sem nova janela |
| Recovery já `recovered` | A operação refaz a admissão e os portões, reconfirma os recibos (`confirmed_recovery`) e executa `select_historical`, que pode gravar registros `retire` no diário e, com `D59-v1`, marcar manifestos no ECR com expiração. Não regrava `recovery_intent` nem `recovered` e não repete a escrita no destino, mas **não** é uma leitura pura | Executar o `read-back` e anotar o resultado, ciente de que o diário e o ECR podem ter mudado |
| Operação já terminal (`recovery_aborted`) | Recusa (`HOM recovery operation is already terminal`), sem `record_failed` | Nova operação só com nova janela |

## 9. Retomada de efeito incerto

A retomada reaproveita a **mesma** operação de recovery, informada em `recovery_operation` **[LIDO]**.

O código só aceita a retomada quando a janela do pin traz, em `reconcile`, **todos** estes campos:

- `operation`: igual à operação de recovery;
- `execution`: a execução anterior (`r<run>-a<tentativa>`);
- `writer_quiescent`: `true`;
- `evidence_sha256`: 64 caracteres hexadecimais;
- `revision`: o SHA da `develop` do run anterior.

Além disso, o código consulta a API do GitHub e exige que o run anterior seja do mesmo repositório, no caminho `.github/workflows/recover-hom.yml`, na `develop`, por `workflow_dispatch`, com `status: completed` e com `head_sha` igual à `revision` da janela.

Isso significa:

- **Um job concluído não basta.** O código tem um comentário explícito de que um job do Actions terminado não impede uma requisição atrasada ao ECR. É preciso o recibo administrativo, revisado, de que o escritor anterior cessou.
- **Quem produz essa prova e como** não está definido neste runbook **[PENDENTE]**. A #44 decide.
- **A mesma operação precisa de nova janela vinculada.** Uma nova tentativa sem essa prova é recusada.

## 10. Reparos

Este runbook **não** descreve reparo manual de ECR, de S3, de recibos ou de hold. O workflow não os faz, e nenhuma escrita fora do `recover-hom.yml` é permitida por ele. Qualquer ação fora do workflow depende de decisão do Owner na #44.

## 11. O que este runbook não resolve

- **O `PlanRecovery`** existe desde o #374 (seção 5A). **[ATUALIZADO 05/12]** O que continua pendente é o uso dele: quem revisa o plano, quem fixa o `plan_sha256` no pin e quando **[PENDENTE]**.
- **A janela `recovery_execution`** (identidade, intervalo, executor e motivo) não existe no pin vigente **[PENDENTE]**.
- **O alvo histórico.** O pacote R4 aponta a promoção `r47062944127-a1` como candidata, só depois de uma promoção posterior e distinta deslocar a `stable`. Isto é proposta da #44, não decisão **[PENDENTE]**.
- **O ensaio R4.** **[ATUALIZADO 05/12]** O `PlanRecovery` existe. O ensaio espera o alvo V2 histórico distinto e a janela da #44. Nenhum despacho de `recover-hom.yml`, nem de `plan_only`, foi feito.
- **V1.** Não há V1 como fallback nem como origem de recuperação.
- **Retenção.** Os prazos e a expiração de releases em HOM são tratados na #318 e no contrato de retenção. Este runbook não os descreve. Ele só registra que a admissão confere as marcas de retenção (seção 3, item 12) e que o pré-voo aceita os perfis `D59-v1` e `D59-R3-v1`.

## 12. Riscos conhecidos deste texto

- Não foi relida nenhuma execução real. Os nomes de passos e de campos vêm da leitura do código na base indicada.
- Os itens 9 a 12 da seção 3 foram lidos no código, mas não foram exercitados contra recursos reais.
- A seção 5A e as marcas **[ATUALIZADO 05/12]** vêm da leitura do código na base `b4fa317f`. Nenhum `plan_only` foi executado, e o conteúdo real do `recovery-plan.json` e do artifact não foi observado. Não foram lidos os testes do #374 para este texto.
- A seção 9 descreve a retomada como o código a exige; nenhuma retomada foi observada.
