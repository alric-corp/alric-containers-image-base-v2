# Runbook `recover-hom.yml`: recovery controlado da HOM

| Informação | Valor |
| --- | --- |
| Item | #50 (KI-35), fatia 2, só o texto do runbook |
| Estado | texto para a revisão independente. **Não ensaiado.** Não autoriza comando, janela, despacho nem escrita |
| Base lida | `develop` `b31cfa206f89cf229db31d219604d6237243b8ff` (relida no corretivo do BLOCKED #50/7413380493; os arquivos de recovery não mudaram desde `8c4cb77613cbd95f36dd30655d523ca8a9675ccf`) |
| Fontes lidas | `.github/workflows/recover-hom.yml`, `pipeline/hom/hosted.py`, `pipeline/hom/recovery_dispatch.py`, `pipeline/hom/runtime.py` (funções `recover`, `record_failed`, `recovery_admission`, `confirmed_recovery`, `select_historical`), `pipeline/hom/storage.py` (`Journal.exclusive`), `pipeline/hom/foundation.sha256`, `policies/promotion/HOM.json` |
| Ensaio R4 | espera o `PlanRecovery` e a janela da #44. A seleção do alvo e a autorização também ficam na #44 |
| Fallback | não há. A V2 recupera a si mesma; este runbook não prevê voltar à V1 |

## 0. Como ler

- **Descreve o que o workflow faz de fato.** Cada afirmação vem do código listado acima, na base indicada. Quando o código mudar, vale o código.
- **Não é autorização.** Citar um comando, um input ou uma janela aqui não os autoriza. A execução exige a janela registrada na #44 e a autorização do Owner.
- **Não ensaiado.** Na base não existe nenhuma execução de `recover-hom.yml`, segundo o pacote de preparação R4 na #44 (comentário 7401659301). Nada abaixo foi observado em execução.
- **Marcas.** **[LIDO]** é fato lido no código. **[PENDENTE]** é ponto que depende de entrega ou decisão ainda não feita. Não há outras marcas.

## 1. O que o workflow é

- **Gatilho.** Só `workflow_dispatch` **[LIDO]**. Não há agendamento nem encadeamento automático.
- **Nome visível.** `Factory - recovery HOM controlado` **[LIDO]**.
- **Alvo.** Uma promoção HOM anterior, identificada por `source_op`, de uma release inteira. O workflow não recebe lista de membros nem recupera parte da release **[LIDO]**: `recover` exige que a operação ligue a release inteira (`operation.units == release.units`).
- **Ambiente.** Só HOM. A configuração gerada tem um único ambiente, HOM, região `sa-east-1` **[LIDO]**. DEV não é tocado.
- **Concorrência.** Grupo `factory-v2-destination-HOM`, sem cancelar execução em andamento. Divide o grupo com `approve-policy-hom.yml`, `promote-hom.yml` e os demais workflows de HOM **[LIDO]**.
- **Permissões.** `contents: none` no topo. Cada job pede `contents: read`, `actions: read` e `id-token: write` **[LIDO]**.
- **Limites.** `ubuntu-24.04`, 55 minutos por job **[LIDO]**.

## 2. Inputs

Quatro são obrigatórios (`release`, `source_op`, `reason`, `window`) e um é opcional (`recovery_operation`) **[LIDO]**.

| Input | Obrigatório | Regra de validação lida no código |
| --- | --- | --- |
| `release` | sim | formato `r<número>-a<número>` (`hosted.py`) |
| `source_op` | sim | formato `op-promote-r<número>-a<número>`; é uma única operação (`hosted.py`) |
| `reason` | sim | não pode ser vazio; precisa ser **igual** ao motivo gravado na janela (`recovery_dispatch.py`, `check_window`) |
| `window` | sim | formato `[a-z0-9][a-z0-9-]{2,62}` e **igual** ao nome da janela do pin `recovery_execution` (`hosted.py`). Não é uma concessão do despachante: ele só confirma que o nome bate |
| `recovery_operation` | não | operação de recovery anterior, para retomada (seção 8). Sem ele, a operação é `op-recover-r<id do run>-a1` |

O despachante também exige que `release` e `source_op` correspondam à janela. Valores que o operador digitar não ampliam o escopo.

## 3. Pré-condições

Os itens 1 a 10 e a primeira passagem do item 11 rodam no despachante, antes de qualquer escrita. O item 11 repetido e o item 12 rodam depois, **sob a trava exclusiva do diário de HOM**, que é uma escrita, e depois de `record_failed`, que pode gravar registros (seção 4, passo 5). Se uma pré-condição falha, o job termina sem registrar o `recovery_intent`. Isso não significa que nada foi escrito: ver a seção 8.

| # | Pré-condição | Onde é verificada |
| --- | --- | --- |
| 1 | Evento `workflow_dispatch`, repositório `alric-corp/alric-containers-image-base-v2`, `ref` igual a `refs/heads/develop` e protegida; `GITHUB_WORKFLOW_REF` aponta para `recover-hom.yml` na `develop` | `if:` dos jobs; `hosted.py`; `recovery_dispatch.py` |
| 2 | O checkout está no SHA do despacho e a árvore está limpa | `hosted.py` (`dirty or wrong checkout`) |
| 3 | `policies/promotion/HOM.json` tem `enabled: true`. Hoje: `enabled: true`, só `nodejs24` e `nodejs24-dev`, `soak_hours: 0` | `hosted.py` (`HOLD: HOM policy disabled`); lido na base |
| 4 | O conteúdo da variável da fundação (`FACTORY_V2_HOM_FOUNDATION`) tem SHA-256 igual ao de `pipeline/hom/foundation.sha256` (na base: `03f4731cd82ba1b27c3913708c4312f84d7f2e05af3b9c1c9e3e938a6ddfd44c`) | `hosted.py` (`HOLD: #41 inventory`); `recovery_dispatch.py` (`unratified foundation`) |
| 5 | A fundação contém `recovery_execution` com a janela. **[PENDENTE]** O pacote R4 na #44 informa que a variável ainda não tem essa autoridade. Sem ela, `hosted.py` lê `foundation['recovery_execution']` e, pelo código, o job para antes de instalar ferramentas e de chamar AWS (não observado) | `hosted.py`; #44 7401659301 |
| 6 | O pin de `recovery_execution` descreve a mesma `release`, `source_op`, unidade, motivo, workflow (`.github/workflows/recover-hom.yml`) e executor; o instante atual está em `starts_at <= agora < ends_at`; o executor é o `GITHUB_ACTOR` **e** o `GITHUB_TRIGGERING_ACTOR` | `recovery_dispatch.py`, `check_window` |
| 7 | A promoção de origem é uma operação `PROMOTE`; a operação de recovery é `RECOVER` sobre a release inteira; a release tem **uma** unidade (`len(op.units) == 1` e `window['unit']` igual a ela) | `check_window` |
| 8 | Conta, role e bucket de HOM das variáveis do repositório são coerentes entre si e com a configuração gerada | `hosted.py` (`invalid AWS binding`); `recovery_dispatch.py` (`HOM binding differs`) |
| 9 | A release original existe no destino HOM e sua identidade confere | `recovery_dispatch.py` (`missing original HOM release`, `original release identity differs`) |
| 10 | A release está dentro da política ativa de HOM e nenhum digest dela está em quarentena | `check_release_policy` |
| 11 | O pré-voo da fundação passa (repositórios e registros esperados) | `foundation_preflight`, chamada no despachante, de novo no início de `recover` e de novo sob a trava |
| 12 | Sob a trava: a admissão do alvo confere: vínculo da release e dos índices com a promoção original, plano de cópia, release original, evidência histórica selada, recibo `PROMOTED` por unidade, fechamento OCI e, com o perfil de retenção `D59-v1`, as marcas de retenção dos manifestos | `recovery_admission`, `runtime.py` |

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
   - chama `record_failed`, que lê o histórico de recibos das unidades e pode acrescentar ao diário registros `failed` e `failed_recovery` de operações anteriores que falharam;
   - numa retomada (recovery pendente ou já `recovered`), confere que o intent gravado bate com a operação e a linha de base. Se a operação já tem `failed_recovery`, exige que o destino esteja igual à linha de base congelada, grava `recovery_aborted` e para com `failed HOM recovery resolved at the original destination`;
   - numa primeira tentativa, exige destino reconciliado, isto é, nenhum membro em hold (`HOM recovery requires a reconciled destination`);
   - revalida a admissão da recovery e os portões TRUST e SCAN da release;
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
   - o digest de cada imagem.
3. Só aceita o resultado `RECOVERED`. Qualquer outro resultado falha o job.
4. Grava `recovery.json` (registro `hom-recovery-attestation`, esquema 1, com a revisão e o run) e o publica como artifact `factory-v2-hom-recovery-reports-r<run>-a<tentativa>`, retenção de 90 dias, falhando se o arquivo faltar.

O `read-back` é a conferência independente do operador. Um `recover` verde sem `read-back` verde **não** é recovery comprovada.

## 6. O que o operador confere

Em todos os pontos abaixo, a conferência é leitura. Nenhuma conferência desta seção corrige o destino.

| Momento | Conferir | Evidência a anotar na #44 |
| --- | --- | --- |
| Antes do despacho | pré-condições 1 a 12 da seção 3, em especial o pin `recovery_execution` e o SHA-256 da fundação | números e SHA-256, sem valores de conta, role ou bucket |
| Depois de `recover` | job verde e `operation` na saída | identificador do run e da operação |
| Depois de `read-back` | job verde e artifact `recovery.json` com `result: RECOVERED`, `source_op` e `operation` esperados, e um recibo por unidade | SHA-256 do `recovery.json` e do artifact |
| Estado final | ver a seção 7 | leitura independente |

## 7. Estado final e hold `POST_RECOVERY`

A verificação de estado do destino (`observe_stable`, `runtime.py`) aceita um membro em hold com causa `POST_RECOVERY`, e a de retenção não o trata como divergência. O pacote R4 na #44 pede que o ensaio confirme esse hold nos dois membros da unidade. Este runbook não prova esse hold: ele **só será confirmado pelo ensaio R4** **[PENDENTE]**. O hold não é liberado pelo workflow e não há passo aqui que o libere.

## 8. Pontos de parada

| Situação | O que o workflow faz | O que o operador faz |
| --- | --- | --- |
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

- **O `PlanRecovery`** (um resultado `VALID` ou `REFUSED` consultável antes do `recover`) não existe no workflow instalado: o pré-voo roda dentro da trajetória do escritor. O pacote R4 na #44 registra a lacuna e pede uma reserva para ela **[PENDENTE]**.
- **A janela `recovery_execution`** (identidade, intervalo, executor e motivo) não existe no pin vigente **[PENDENTE]**.
- **O alvo histórico.** O pacote R4 aponta a promoção `r47062944127-a1` como candidata, só depois de uma promoção posterior e distinta deslocar a `stable`. Isto é proposta da #44, não decisão **[PENDENTE]**.
- **O ensaio R4.** Espera o `PlanRecovery` e a janela da #44. Nenhum despacho de `recover-hom.yml` foi feito.
- **V1.** Não há V1 como fallback nem como origem de recuperação.
- **Retenção.** Os prazos e a expiração de releases em HOM são tratados na #318 e no contrato de retenção. Este runbook não os descreve. Ele só registra que a admissão confere as marcas de retenção (seção 3, item 12).

## 12. Riscos conhecidos deste texto

- Não foi relida nenhuma execução real. Os nomes de passos e de campos vêm da leitura do código na base indicada.
- Os itens 9 a 12 da seção 3 foram lidos no código, mas não foram exercitados contra recursos reais.
- A seção 9 descreve a retomada como o código a exige; nenhuma retomada foi observada.
