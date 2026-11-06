# Runbook `resume` em DEV (KI-35, fatia 1)

| Informação | Valor |
| --- | --- |
| Tarefa | KI-35 ([#50](https://github.com/alric-corp/alric-containers-image-base-v2/issues/50)), fatia 1, pela decisão do owner de 2026-11-03: os runbooks `resume` e `reconcile` em texto, sem ensaio e sem `recover` |
| Estado | texto para a revisão do Codex, sessão B, no SHA exato. **Não ensaiado.** Não autoriza nenhum comando, nenhuma janela e nenhuma escrita |
| Base | `34e8d58cb49fb32fadfde65064b03aab0bbe7094` (`develop`) |
| Contrato da CLI | CL-09 na base, blob `a750436581cc7948ca373907761487f0911d0037` |
| Ambiente | só DEV. HOM e `recover` ficam fora (§12) |
| Runbook irmão | [`runbook-reconcile-ki-35.md`](runbook-reconcile-ki-35.md). Os passos de `inspect` deste runbook seguem o `reconcile`, e o diagnóstico sempre vem antes da retomada |
| Autor | Claude Code, sessão I |

Este runbook diz o que o operador de uma janela DEV faz para retomar uma release cuja operação ficou `INCOMPLETE`. Para cada passo, ele dá:
- o preflight e a sequência permitida;
- a saída esperada e o ponto de parada;
- a conferência independente e a evidência a coletar;
- o NO_GO e os pontos que exigem janela nova (#50 §4 e §7, critério 1).

Ele não cria contrato. Cada comando, argumento, código de saída e campo vem da CL-09 na base, e cada regra de plano, execução e classe vem da CL-05A, do G2 e das regras. Quando este texto e essas fontes divergem, valem as fontes.

## 0. Como ler

### 0.1 Todo passo de CLI fica "a ensaiar na fatia 2"

- **A CLI ainda não existe.** Na base, ela só tem `units` {CLI:18-29}. Os módulos da CO-07 não existem {CL09 §12.1:932}. A fatia 1 da CO-07 foi pedida em 2026-11-03 ([#17](https://github.com/alric-corp/alric-containers-image-base-v2/issues/17#issuecomment-6615021906)) e não está integrada.
- **O modo AWS continua recusado mesmo com a CO-07.** Ele só deixa de ser recusado quando a CL-12, a CL-13 e a CL-14 entregarem os backends. Até lá, toda invocação operacional sem injeção sai com 2 no passo 4 da composição {CL09 §4.2:341}, {CL09 §4.2:349}, {CL09 §1:45-53}.
- **Por isso, cada passo que chama a CLI leva a marca "a ensaiar na fatia 2".** O ensaio da fatia 2 confere o comando, os argumentos, os códigos e os campos contra a CLI real (#50 §4 e §6).
- **O §9 da CL-09 pode mudar.** A republicação acrescenta a seção `verifier`, com chave nova e versão de esquema ([#17](https://github.com/alric-corp/alric-containers-image-base-v2/issues/17#issuecomment-6613020435)). Os campos citados aqui são os do §9 no blob da base.
- **A CL-09 da CO-07 tem os mesmos números de linha.** Na base `5e50bca` da CO-07, a CL-09 tem o blob `93de24541f22ca360662b26b1a2597dc196aa687`. Ele só difere em seis linhas de atribuição de papéis, então as seções e as linhas citadas aqui são as mesmas.

### 0.2 Documentar não autoriza

Citar um comando aqui não o autoriza (#50 §5).
- **Janela.** Cada comando roda só numa janela registrada e autorizada pelo owner {CL09 §10.1:834}, {CL09 §10.5:875}.
- **Identidade.** É a da operação 14 da KI-31 {KI31 §7:54}.
- **Protocolo.** A janela segue a KI-30 {KI30 §8:232-306}.
- **Atestação do disparo manual.** O `resume` pede ainda uma condição própria (§5, R-4).

### 0.3 Marcas e fontes

As marcas são as do runbook `reconcile` §0.3: **a ensaiar na fatia 2**, **[DEC]**, **[PROP]** e `{FONTE §seção:linhas}`. As fontes são as do §0.4 dele, mais esta:

| Marca | Caminho | Commit | Blob |
| --- | --- | --- | --- |
| RU | `src/distroless_factory/lifecycle/rules.py` | `34e8d58` | `7a39f2c1c523fed786cef31d1809c554d6a788ee` |

Este runbook usa as marcas CL09, CL05, G2, KI06, CAT, UC, CLI, KI30, KI31, KI32, KI33, KI42 e KI28, com os objetos daquela tabela.

## 1. O que é a retomada

### 1.1 Não é um comando próprio

A retomada é o par `plan` e `promote`, com `--release` explícita e `--resume`. O `--resume` só existe com `--release`, nos dois comandos {CL09 §7.1:556-557}. Faltar `--release` é uso inválido, com saída 2 {CL09 §7.2:566}.

```text
distroless-factory plan    --config <configuração> --env DEV --op-id <OP> --release <REF> --resume --window <janela>
distroless-factory promote --config <configuração> --env DEV --op-id <OP> --release <REF> --resume --window <janela>
```

| Argumento | Regra | Fonte |
| --- | --- | --- |
| `--env` | `DEV` no `promote`. O `plan` aceita `HOM`, mas este runbook usa só `DEV` (§12) | {CL09 §7.1:554} |
| `--op-id` | o `op_id` da operação nova, com ação `promote`. O `plan` do GO/NO_GO usa o mesmo `op_id` do `promote` | {CL09 §7.1:555}, {CL09 §10.3:859} |
| `--release` | `r<run>-a<attempt>` ou `<owner>/<name>@r<run>-a<attempt>`. A CLI resolve a release contra os produtores aceitos e exige exatamente um; senão, saída 2 com `error.kind` `RELEASE` | {CL09 §7.1:556}, {CL09 §7.3:570-573} |
| `--resume` | só com `--release`. Pela LC-41, exige release explícita e autorização manual. No workflow real, a atestação é da M4-01 | {CL09 §7.1:557}, {CAT:80} |
| `--window` | obrigatório no `promote` e opcional no `plan`. Quando dado, igual a `authorized_window` | {CL09 §7.1:558}, {CL09 §3.3:133}, {CL09 §3.3:137} |

O `promote` é comando de escrita. Ele exige `clock = "system"` e `records.base_prefix = ""`, e qualquer violação dá saída 2 antes de qualquer chamada AWS {CL09 §3.3:132-139}.

### 1.2 Para que serve

- **O `INCOMPLETE` precisa de operação nova.** Uma operação com holds e sem recibo fica `INCOMPLETE`, porque falta a autoridade. A reconciliação não cria o recibo da operação original. Só uma operação nova explícita (o `resume`, com release explícita e em disparo manual) ou um recovery a reconstroem {CL05 §5.3:189}, {UC:976-978}.
- **O `repair` não resolve o `INCOMPLETE`.** Ele não grava nada nessa classe {KI06 §4:59}, {CL09 §8.6:671}.

### 1.3 O que o `--resume` muda, e o perigo

- **Nenhum hold dá `UNIT_HELD`.** Com `resume`, nenhum hold produz `UNIT_HELD`, qualquer que seja a causa ou a operação {RU:117}, {KI42 §3.1:54}.
  - O watermark, a aprovação, a política e a quarentena continuam valendo {KI42 §3.1:54}.
- **Os holds trocam de dono.** Na execução, `holds_for` troca, em todos os membros, o hold da operação antiga pelo `WRITE_IN_PROGRESS` da nova {RU:334-340}, {KI42 §3.1:55}.
- **O perigo.** Como o `--resume` passa por cima de qualquer hold, ele superaria também:
  - o hold de uma operação que já tem recibo `PROMOTED`, que é a D-KI42-1;
  - o hold de uma operação ainda em curso;
  - uma pausa pós-recovery.
  Por isso a retomada só se aplica nos casos do §4. Quem limita é este runbook, não o código.
- **A operação antiga não é reparada.** O sucesso da operação nova não repara a evidência da anterior {G2 §9:811}.

## 2. Vínculo de ambiente e identidade

Vale a tabela do runbook `reconcile` §2.1, com o comando, a configuração, o preflight, o bucket, o prefixo e a janela. O preflight roda em cada invocação {CL09 §4.2:338-345}, e o operador confere no relatório:
- `environment` igual a `DEV`;
- `preflight.result` igual a `MATCH`;
- `provenance.config_sha256` e `provenance.policies` iguais aos do registro {CL09 §10.3:859}.

**Específico do `resume`:**
- **A admissão do `op_id` lê todos os ambientes.** Na composição DEV, isso inclui as chaves `v2/HOM/...` **do bucket DEV**: é leitura DEV, não HOM. Um 403 ali encerra a tentativa com `PORT_ERROR` e saída 3 {CL09 §10.4:869}.
  - A admissão contra o HOM real é da M2-06 {CL09 §10.4:869}.
- **O `promote` escreve só em DEV.** Ele grava estados, recibos e eventos em `v2/DEV/*` e o `stable` dos `image-base-*` das unidades da release {CL09 §10.1:844}.
  - O `stable` é uma tag móvel. O vínculo da escrita ECR é o digest {KI32 §3.3:125}.
- **O `inspect` só roda dentro da janela.** Fora dela, a identidade depende da D-KI33-5 e da O-7, abertas. Este runbook não roda leitura fora da janela, e o owner decide **[DEC]** (runbook `reconcile` §2.2) {CL09 §15:1018}, {KI33 §13.2:450}.

## 3. Janela, invocação única e O-1

- **O registro da janela.** Tem os campos do §10.1 da CL-09 {CL09 §10.1:836-846}. A sequência autorizada lista, em ordem:
  - os `inspect` do diagnóstico;
  - o `plan --resume` e o `promote --resume`, os dois com o mesmo `op_id`;
  - os `inspect` posteriores.
  O `promote` "grava estados, recibos e eventos em `v2/DEV/*` e o `stable` dos `image-base-*` das unidades da release" {CL09 §10.1:844}.
- **O registro do `resume` traz mais três coisas** **[PROP]**:
  - a release `REF`;
  - as operações `INCOMPLETE` que a retomada vai superar, cada uma com o seu `op_id`;
  - as unidades esperadas na `Operation` nova.
- **Uma invocação por vez.** O `plan` e o `promote` são invocações separadas, e cada uma começa só depois de observado o código da anterior (X-1 e X-2) {CL09 §10.2:850-851}, {KI30 §8.3:260-261}.

| Passo | O-1 (a) | O-1 (b) | Fonte |
| --- | --- | --- | --- |
| GO/NO_GO | uma vez, antes do `promote` | o mesmo, porque o `promote` é a única escrita | {KI30 §7.3:227} |
| `promote --resume` | a escrita da sequência | a única escrita da janela | {KI30 §7.3:228} |
| `repair` depois do `promote` | só se estiver na sequência; senão, janela nova | sempre janela nova | {KI30 §7.3:229}, {CL09 §10.1:846} |
| encerramento | uma vez | o mesmo | {KI30 §7.3:230} |

A O-1 é do owner **[DEC]** {CL09 §15:1012}.

## 4. Quando a retomada se aplica

As condições vêm do diagnóstico (R-1 e R-2 do §5), lidas só em campos estruturados. Nunca do texto de `detail` {CL09 §8.4:649}.

| Situação nas unidades da release `REF` | O runbook | Quem decide | Fonte |
| --- | --- | --- | --- |
| cada operação com hold em membro de `REF` sai `INCOMPLETE` nessas unidades, e o campo `release` dela é `REF` | segue para o R-3 | — | {CL05 §5.3:189}, {CL09 §9.5:758} |
| alguma dessas operações sai `PROMOTED_INCOMPLETE`, isto é, já tem recibo `PROMOTED` | **para**. É o caso da D-KI42-1, aberta: (A) o `resume` pode superar esses holds; (B) não pode, e o caso vai ao `repair` do G2.2B; (C) adiar até a M4-01. O caminho que vale sob as três é o `repair` em DEV (runbook `reconcile` §5). Depois que ele finalizar a operação `PROMOTED`, a retomada só cobre o que sobrar `INCOMPLETE` | owner (D-KI42-1) **[DEC]** | {KI42 §3.1:61-63}, {KI42 §5:211-218}, {G2 §9:811} |
| alguma unidade de `REF` tem `FAILED` em DEV: classe `FAILED`, ou um recibo de `status` `FAILED` para `REF` em `plan.history` | **para**. A nova tentativa depois de `FAILED` não está autorizada (P1 no baseline): `execution_units` exclui a unidade daquela release e daquele ambiente | owner (P1, DEC-17) **[DEC]** | {CL05 §5.2:171}, {CL05 §7:261-273}, {KI42 §7:263}, {KI28 §2.1:129-139} |
| a operação `INCOMPLETE` é de outra release, isto é, o campo `release` dela não é `REF` | **para [PROP]**. A retomada reconstrói a autoridade da release dessa operação. Promover outra release por cima dos holds dela é outra decisão | owner | {CL05 §5.3:189} |
| o run da operação `INCOMPLETE` não aparece `completed` no GET, lido **antes** do `inspect` | **para**. O hold pode ser de uma escrita em curso (SH-01) | operador; owner se persistir | {KI33 §5.2:198}, {KI33 §6:250} |
| algum membro de `REF` com hold de causa `POST_RECOVERY`, em `plan.observations[].states[].hold.cause` | **para**. É a pausa pós-recovery (LC-40): o recovery não libera a unidade para operação automática. Fica com a fatia 2 e a KI-29 | owner | {CL09 §9.4:744}, {KI28 §3.6:284-288} |
| alguma `CONFLICT`, `V1_HOLD` ou `INDETERMINATE` no diagnóstico | **para** e segue o runbook `reconcile` (§5.2, §7) | owner, ou o operador para o `INDETERMINATE` | {CL05 §5.3:191-193} |
| a unidade sai `COMPLETE`, `PROMOTED_UNVERIFIED` ou `NOT_STARTED`, sem hold da operação | nada a retomar nessa unidade | — | {CL05 §5.3:185-190} |

- **Como encontrar as operações com hold.** São as do `inspect` por descoberta {UC:838-853}. A operação sem hold não aparece ali, mas a retomada só supera holds, então a descoberta cobre o que ela supera.
- **Duas linhas mostram a ordem do contrato:**
  - a do `PROMOTED_INCOMPLETE`: diagnóstico e `repair` primeiro, `resume` depois, só do que sobrar;
  - a do `FAILED`: nenhuma nova tentativa por este runbook.
- **Por que o `FAILED` para, e não só a unidade.** No baseline, o plano exclui a unidade `FAILED`, e o resto da release ainda poderia seguir.
  - **[PROP]** O runbook para a release inteira. O motivo: a proposta P1 pede `reason` registrado {CL05 §7:265}, e a CL-09 não tem argumento de motivo {CL09 §7.1:551-560}. Nenhuma das duas opções da P1 tem caminho pela CLI.
  - O owner pode liberar a retomada das outras unidades, mas isso é decisão dele.

## 5. Sequência permitida

Cada passo começa depois de observado o código do anterior, com X-2 antes de cada disparo {KI30 §8.3:260-261}. No R-6, `…` abrevia `--config <configuração> --env DEV --op-id <op-k> --mode inspect`, e cada invocação leva também `--window <janela>`.

| # | Passo | Comando (a ensaiar na fatia 2) | Ambiente e conferência | Saída esperada | Para quando |
| --- | --- | --- | --- | --- | --- |
| R-0 | GET do status de cada run das operações a superar | — | o GitHub do repositório V2, sem tocar a AWS | `completed` | run em curso (§4) |
| R-1 | `inspect` por descoberta (item 3 do GO/NO_GO) | `reconcile --config <configuração> --env DEV --op-id <op-1> --mode inspect --window <janela>` | DEV pelo §2 | 3, com as operações `INCOMPLETE` listadas no registro (§6) | o §4 |
| R-2 | `inspect` de cada operação a superar | `reconcile --config <configuração> --env DEV --op-id <op-k> --mode inspect --operation <op antiga> --window <janela>` | o mesmo | por unidade de `REF`: `INCOMPLETE` onde a operação antiga tem hold e nenhum recibo; a classe do recibo dela onde ela já tem recibo, como `COMPLETE` na unidade que ela concluiu; `NOT_STARTED` onde ela não tem hold nem recibo {CL05 §5.3:179}, {UC:974-989}. `release` igual a `REF` | o §4 |
| R-3 | `plan --resume` (item 4 do GO/NO_GO) | `plan --config <configuração> --env DEV --op-id <OP> --release <REF> --resume --window <janela>` | o mesmo, e mais os gates, que o `plan` roda com plano `EXECUTABLE` | §6.1 | o §6.1 |
| R-4 | atestação do disparo manual | — | — | ver abaixo | **[DEC]** sem atestação, para |
| R-5 | `promote --resume` | `promote --config <configuração> --env DEV --op-id <OP> --release <REF> --resume --window <janela>` | DEV pelo §2, gates do destino antes da execução | §6.2 | o §6.2 |
| R-6 | `inspect` da operação nova, das antigas e por descoberta (X-3, F-1, F-2) | `reconcile … --operation <OP>`; `reconcile … --operation <op antiga>`; `reconcile …` | o mesmo | §6.3 | o §6.3 |
| R-7 | leitura independente (M3-12) e encerramento F-3 a F-7 | — | a identidade do coletor da KI-32 | §9 | o §9 |

**R-4, a atestação.**
- **O que a CL-09 diz.** A CLI não atesta o tipo de evento, e a trust não autoriza `resume`. A atestação do `resume` em disparo manual é da M4-01, e a B-OPEN-1 continua pendente. A CL-09 também não cria "campo, parâmetro ou gate de atestação nesta fatia nem aprova a execução AWS desse caminho" {CL09 §7.5:591}.
- **O que o runbook faz.** Para no R-4 até que a M4-01 defina a atestação e o registro da janela aponte para ela. O `plan --resume` do R-3 é leitura e pode rodar antes, na janela.
- **Quem decide.** O owner, pela M4-01 **[DEC]**.

**O `promote` faz o próprio plano.** Ele replaneja e executa o mesmo objeto de plano que o relatório mostra {CL09 §7.4:581}. Uma mudança entre o `plan` do R-3 e o `promote` não vira `STALE_PLAN`, porque o replanejamento compara só com o plano da mesma invocação {KI30 §7.1:212}.
- Por isso o operador compara o `plan` do relatório do `promote` com o do R-3: o vencedor, as unidades e as decisões (F-3) {KI30 §8.5:302}.
- Uma diferença é suspeita de escritor estranho (§8).

## 6. Saída esperada

### 6.1 `plan --resume` (R-3)

| Saída e campos | O runbook | Fonte |
| --- | --- | --- |
| 0, com estas condições: `plan.status` `EXECUTABLE`; `plan.requested` igual a `REF`; `plan.resume` `true`; `plan.release.ref` igual a `REF`; `plan.operation.op_id` igual a `OP`; `plan.operation.units` iguais às do registro; `preflight.result` `MATCH`; `gates.passed` `true`; `provenance.config_sha256` e `provenance.policies` iguais aos do registro; nenhum recibo `FAILED` de `REF` em `plan.history` | GO no item 4 | {CL09 §8.2:614}, {CL09 §10.3:859}, {CL09 §9.5:756}, {CL09 §9.4:741}, {CL09 §9.6:765} |
| 1 com `EXECUTABLE` e `gates.passed` `false`; ou `BLOCKED`, `DISABLED` ou `AMBIGUOUS` | NO_GO, sem escrita | {CL09 §8.2:612-618} |
| 0 com `NOTHING_TO_DO` | NO_GO: não há o que retomar, e o diagnóstico é revisto | {CL09 §8.2:615} |
| 3: sem plano (`error.kind` `PLAN`), ou `EXECUTABLE` com `gates.passed` `null` | NO_GO; `inspect` antes de tudo | {CL09 §8.2:614}, {CL09 §8.2:619}, {CL09 §7.4:579} |
| 2: `RELEASE`, `CONFIGURATION` ou `PREFLIGHT` | NO_GO; I-2 | {CL09 §8.5:656-658} |

- **O motivo `STABLE_DIVERGED` no plano.** O `stable` mudou fora da fábrica (LC-31). Ele não é adotado nem corrigido: o runbook para, e o owner decide. A adoção de um `stable` existente é o D-BOOT (§12) {CAT:70}, {KI33 §5.2:208}.

### 6.2 `promote --resume` (R-5)

| `execution` e saída | Significado | Próximo passo | Fonte |
| --- | --- | --- | --- |
| `CONCLUDED`, todas as unidades `PROMOTED`, saída 0 | promovido | R-6 | {CL09 §8.3:627} |
| `CONCLUDED` com alguma `REFUSED` ou `FAILED`, saída 1 | `REFUSED`: a operação nova não gravou nada nessa unidade, porque a recusa vem antes do primeiro hold. Um hold da operação antiga só fica se já existia antes da recusa, e então a unidade continua `INCOMPLETE` na antiga. Sem hold antigo, como na unidade que a antiga já tinha concluído (`COMPLETE` no R-2), a classe dela na antiga não muda. A saída continua 1 também nesse caso. `FAILED`: a operação nova tem recibo `FAILED` e holds conservadores | R-6, com as classes por unidade do §6.3. Depois, o owner decide `REFUSED` e P1 | {CL09 §8.3:628}, {CL05 §4:130}, {CL05 §5.2:163}, {UC:314-317}, {UC:533-538} |
| `ENDED(INVALID_CONTEXT)`, saída 3 | gates `null`, recusa antes de qualquer porta, unidades `NOT_STARTED` | `inspect` antes de tudo; repetir só se a sequência listar | {CL09 §8.3:630}, {CL09 §6.2:473} |
| `ENDED(OPERATION_REUSED)` ou `ENDED(OPERATION_INCOMPLETE)`, saída 3 | o `op_id` já tinha holds ou recibos em algum ambiente (N4) | reconciliação. O `op_id` do `resume` precisa ser novo | {CL09 §8.3:631}, {CAT:133} |
| `ENDED(STALE_PLAN)`, saída 3 | o mundo mudou entre o plano e o replanejamento. Sob o G1, pede investigação | §8, suspeita de escritor estranho | {CL09 §8.3:632} |
| `ENDED(PORT_ERROR)` ou `ENDED(INVALID_RECORD)`, saída 3 | erro de porta ou registro inválido. A unidade em curso pode ter efeitos | interrupção I-3 (§8) | {CL09 §8.3:633}, {CL05 §5.2:155-168} |
| 70 ou 130 | defeito ou sinal | §8 | {CL09 §8.1:604-607} |

### 6.3 Depois do `promote` (R-6)

Estas expectativas derivam do contrato, não de teste. O ensaio da fatia 2 as confere.

- **A operação nova, com saída 0.** `inspect --operation <OP>` dá `COMPLETE` com `CONSISTENT` em cada unidade da release {G2 §4.4:143}, {KI06 §3:45}.
- **As duas operações, por unidade.** A classe é de cada par operação/unidade {CL05 §5.3:179}. Uma operação pode ter concluído uma unidade antes de ser interrompida em outra {CL05 §4:132}, e a retomada não apaga recibo nenhum: o recibo é create-once por ambiente, unidade e operação {CL05 §1:32}. Cada unidade de `REF` segue a linha da sua classe no R-2 e do seu resultado no R-5, em `execution.units[].outcome`:

| Unidade no R-2 (operação antiga) | R-5 (operação nova) | Operação antiga no R-6 | Operação nova no R-6 | Fonte |
| --- | --- | --- | --- | --- |
| `INCOMPLETE`: hold dela, sem recibo | `PROMOTED` | `NOT_STARTED`: o hold foi trocado pelo da nova, e ela continua sem recibo | `COMPLETE` com `CONSISTENT` | {RU:334-340}, {UC:974-980}, {G2 §4.4:143} |
| `INCOMPLETE`: hold dela, sem recibo | `FAILED` | `NOT_STARTED`: o hold foi trocado pelo da nova | `FAILED`, com os holds conservadores da nova | {RU:334-340}, {UC:974-980}, {CL05 §5.2:163} |
| `INCOMPLETE`: hold dela, sem recibo | `REFUSED` | `INCOMPLETE`: nada foi gravado, e o hold dela fica | `NOT_STARTED` | {UC:533-538}, {CL05 §4:130}, {UC:974-978} |
| recibo dela, como `COMPLETE` | `REFUSED` | a mesma classe do R-2: o recibo fica | `NOT_STARTED` | {UC:533-538}, {UC:981-989} |
| `NOT_STARTED`: nem hold nem recibo dela | `PROMOTED` | `NOT_STARTED` | `COMPLETE` com `CONSISTENT` | {UC:974-980} |

- **A saída do `inspect --operation <op antiga>`** segue a CL-09 §8.4 sobre essas unidades: 3 se sobrar `INCOMPLETE`, e 0 com só `COMPLETE` e `NOT_STARTED` {CL09 §8.4:642-645}.
- **Todas `NOT_STARTED`, só num caso.** Quando a operação antiga não tinha recibo nenhum e a nova trocou todos os holds dela, o `inspect --operation <op antiga>` dá `NOT_STARTED` em todas as unidades do catálogo, não só nas de `REF`, com saída 0 {UC:901-903}.
  - Esse `NOT_STARTED` é o mesmo de um `op_id` errado, então a conferência é contra o registro (runbook `reconcile` §1.3).
- **Fora da tabela.** Um evento terminal sem recibo daria `CONFLICT` {G2 §4.1:108}. Uma combinação que a tabela não tem não é prevista aqui: cada classe segue o runbook `reconcile` §5.2.
- **A descoberta, depois de saída 0.** Nenhum hold de `OP` nem da operação antiga {UC:838-853}. Depois de saída 1, ela traz a operação antiga só se alguma unidade `REFUSED` tinha hold dela antes da recusa, e a nova só se alguma unidade saiu `FAILED`, pelos holds conservadores {CL05 §5.2:163}.
- **Saída 1 ou 3 no `promote`.** As classes da operação nova e da antiga seguem o runbook `reconcile` §5.2. Um `repair` só roda se estiver na sequência; senão, janela nova {CL09 §10.1:846}.

## 7. Pontos de parada e quem decide

| Parada | Onde | Quem decide |
| --- | --- | --- |
| `PROMOTED_INCOMPLETE` numa operação a superar (D-KI42-1) | §4 | owner |
| `FAILED` em `REF` (P1, DEC-17) | §4 | owner |
| operação de outra release | §4 | owner |
| run da operação antiga sem `completed` | §4, R-0 | operador; owner se persistir |
| pausa `POST_RECOVERY` | §4 | owner |
| `CONFLICT`, `V1_HOLD` ou `INDETERMINATE` | §4 e runbook `reconcile` | owner, ou o operador para o `INDETERMINATE` |
| NO_GO do R-3 | §6.1 | owner, para um registro novo |
| sem atestação da M4-01 | R-4 | owner |
| `STALE_PLAN`, ou plano do `promote` diferente do R-3 | §5, §6.2 | owner (D-KI30-1) |
| `STABLE_DIVERGED` | §6.1 | owner (D-BOOT) |
| `inspect` fora de janela | §2 | owner (O-7, D-KI33-5) |

## 8. Interrupções

Valem a definição e a tabela do runbook `reconcile` §9 {KI30 §8.4:266-273}. Para o `resume`:
- **Um `promote` interrompido**: 130, `kill`, timeout, 70 no meio, run cancelado depois de começar ou run sem relatório.
  - Os efeitos são desconhecidos. Os holds `WRITE_IN_PROGRESS` da operação nova podem ter ficado, e talvez o `stable`, um recibo ou um evento {CL09 §10.4:868}, {CL05 §5.1:151}.
  - Espera-se o run terminar (GET, `completed`). Depois, `inspect --operation <OP>`, `inspect --operation <op antiga>` e um `inspect` por descoberta {KI30 §8.4:272}.
  - Nada roda fora da sequência. Um `repair` só roda se estiver nela; senão, janela nova.
- **Saída 3** pede `inspect` antes de tudo {CL09 §8.1:603}.
- **Saída 70** pede o registro do defeito com o traceback {CL09 §8.1:604}.
  - Um `TypeError` de porta na execução perde o relatório da tentativa (B-OPEN-3). Os efeitos duráveis ficam, e a reconciliação os encontra {KI42 §3.3:104-107}.
  - A D-KI42-3 está aberta. Em qualquer opção, o runbook não confia no relatório parcial para saber o que foi escrito.
- **Um rerun do workflow** é uma operação nova, com `op_id` novo {CL09 §7.5:589}. Ele encontra `UNIT_HELD` ou o `FAILED` anterior e não reabre nada {CL05 §5.2:173}. Repetir um `resume` interrompido é um `resume` novo, que passa outra vez pelo §4.
- **Suspeita de escritor estranho**: parar; `inspect` com os `op_id` registrados e com cada `op_id` estranho; nenhum reparo. O owner decide a D-KI30-1 {KI30 §8.4:273}, {KI30 §13:421}.
- **Tempo da sessão.** A invocação precisa terminar antes dos últimos 10 minutos da sessão de 3 600 s. O `timeout-minutes` do passo é de no máximo 50 {CL09 §10.4:868}, {KI30 §8.4:291-292}.
- **Holds.** Nenhum hold é removido à mão {KI30 §8.4:281}.

## 9. Conferência independente e evidência

**Por invocação:** o documento JSON da saída padrão e o SHA-256 dele, o código de saída, o run, o attempt, o `op_id` e o nome da sessão {CL09 §9.1:685}, {KI30 §12:403}.

**Depois do `promote`:** o `inspect` e a leitura independente da M3-12, que confere o `record_sha256` de cada recibo contra os bytes do objeto gravado {CL09 §10.3:862}, {CL09 §9.4:747}, {CL09 §9.4:750}.

**O relatório é a requisição, não o read-back.**
- `execution.units[].confirmed` e `receipt` são o que o caso de uso releu, e continuam sendo o log do escritor.
- O sucesso só vale quando um coletor distinto lê os dados {KI32 §4.1:163}, {KI32 §4.2:167}.

| Efeito do `promote` | Resultado da KI-32 | Evidência e vínculo | Fonte |
| --- | --- | --- | --- |
| recibo de cada unidade | R-REC | objeto create-once, chave e `versionId`, e `record_sha256` igual ao SHA-256 dos bytes | {KI32 §3.1:94}, {KI32 §3.3:124}, {CL09 §9.4:750} |
| evento derivado | R-EVI | o mesmo, pela G2 | {KI32 §3.1:94} |
| estados dos membros | R-EST | a lista de versões, com `versionId` e `IsLatest` | {KI32 §3.1:95} |
| `stable` de cada membro | R-ECR-STABLE | o digest para o qual `stable` aponta, nunca a tag | {KI32 §3.1:99}, {KI32 §3.3:125} |

- **Ausência e erro** seguem a tabela por operação e objeto da KI-32 {KI32 §3.5:136-157}.
- **Saneamento.** A saída bruta fica fora do Git. Em Issue, só os SHA-256 e o resultado das comparações {KI32 §3.4:132}.

## 10. Pontos que exigem janela nova

- Um NO_GO no R-3, com registro novo {CL09 §10.3:860}.
- Qualquer `repair` depois do `promote` que não esteja na sequência. Com a O-1 (b), sempre {KI30 §7.3:229}.
- Uma repetição da retomada depois de uma interrupção, com `op_id` novo e o §4 de novo.
- Uma mudança na release `REF`, nas operações a superar ou nas unidades esperadas.
- Uma sessão sem tempo para terminar a invocação antes dos últimos 10 minutos {CL09 §10.4:868}.
- `config_sha256` ou `policies` diferentes do registro {CL09 §10.3:859}.

## 11. Holds e limites

- **A retomada supera holds sem removê-los.** Ela troca o hold da operação antiga pelo da nova, e os estados finais só vêm depois do recibo e do evento {RU:334-340}, {CL05 §4:123-128}.
- **Nenhum hold é removido ou editado à mão** {KI30 §8.4:281}.
- **Em DEV, a tentativa continua só depois de uma falha local comprovada.** Um erro de porta encerra a tentativa, e as unidades seguintes não começam {CL05 §5.1:149}, {CL05 §4:132}.
- **Um hold não confirmado pode ou não ter sido gravado**, e o relatório não afirma nenhum dos dois {CL05 §5.1:151}.
- **Não há atomicidade entre S3 e ECR** {CL05 §3:65}.
- **Garantias provadas só offline.** O que este runbook espera da execução foi provado offline, sobre o modelo, no arranjo da KI-06. O ECR, o S3, o IAM e a exclusão de escritores reais não foram provados {KI06 §9:112-124}, {CL09 §11.4:926}.

## 12. D-BOOT, HOM e `recover`: onde entram

- **D-BOOT.** A retomada nunca adota um `stable` existente sem estado. Essa adoção é a D-BOOT, uma operação explícita própria, do owner, no cutover, e não uma solução automática (#50 §7, critério 3) {CL05 §8:306}. Um `STABLE_DIVERGED` para o runbook (§6.1).
- **HOM.** O `promote` aceita só DEV {CL09 §7.1:554}.
  - A composição, os gates e a admissão do HOM são da M2-06 e da M3-13 {CL09 §16:1030}.
  - Em HOM, um `PROMOTED` em parte das unidades nunca é resolvido pela reconciliação {CL05 §5.3:199}.
  - As identidades HOM são pendência da KI-31 {KI31 §7:56}, e os cenários, da KI-27 (#50 §6).
- **`recover`.** A retomada não é recovery.
  - O recovery valida a autoridade por `recovery_target`, com re-scan e trust, sobre a release inteira. A nova tentativa refaz a sequência de promoção {KI28 §2.1:129-134}.
  - Um `op_id` com ação `recover` é uso inválido na CLI {CL09 §7.1:555}. O comando `recover` é da M2-07 {CL09 §16:1031}.
  - O runbook `recover` é da fatia 2, depois da CO-07 e da KI-29 (#50 §4 e §6).

## 13. Decisões abertas que este runbook não fecha

| Decisão | O que o runbook faz | Decide | Fonte |
| --- | --- | --- | --- |
| D-KI42-1 (B-OPEN-1) | para no caso `PROMOTED_INCOMPLETE`, sob as três opções | owner | {KI42 §5:211-218} |
| M4-01, atestação do `resume` | para no R-4 | owner | {CL09 §7.5:591} |
| P1 (DEC-17), nova tentativa depois de `FAILED` | para (§4) | owner | {CL05 §7:261-273} |
| O-1 | a tabela do §3 | owner | {CL09 §15:1012} |
| O-3, `op_id` local | o registro lista o `OP`; o formato não é fixado aqui | owner | {CL09 §15:1014} |
| O-7 e D-KI33-5 | todo `inspect` roda em janela | owner | {CL09 §15:1018}, {KI33 §13.2:450} |
| O-10, GO/NO_GO pelo `plan` | usa o `plan` com o `op_id` do `promote`, como o §10.3 | integrador | {CL09 §15:1021} |
| D-KI42-3 | não confia no relatório parcial | owner | {KI42 §5:225-228} |
| D-KI30-1 | parar, inspecionar, nenhum reparo | owner | {KI30 §13:421} |
| D5 do G2 | uma operação antiga com recibo `PROMOTED` não é superada por este runbook (§4). Se aparecer `CONFLICT`, vale o runbook `reconcile` §7 | owner | {G2 §8:430} |

## 14. Critério 1 do #50, item por item

| Item | Seção |
| --- | --- |
| preflight | §2, §5 (R-0 a R-3) e runbook `reconcile` §4 |
| sequência permitida | §5 |
| saída esperada: código e campos do relatório | §6 |
| ponto de parada | §4, §7 |
| conferência independente | §9 |
| NO_GO | §6.1 |
| evidência a coletar (KI-32) | §9 |
| pontos que exigem janela nova | §10 |
| holds, interrupções e limites | §8, §11 |
| critério 3: D-BOOT | §12 |
