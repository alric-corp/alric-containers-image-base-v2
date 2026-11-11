# Runbook `reconcile` em DEV (KI-35, fatia 1)

| Informação | Valor |
| --- | --- |
| Tarefa | KI-35 ([#50](https://github.com/alric-corp/alric-containers-image-base-v2/issues/50)), fatia 1, pela decisão do owner de 2026-11-03: os runbooks `resume` e `reconcile` em texto, sem ensaio e sem `recover` |
| Estado | texto para a revisão do Codex, sessão B, no SHA exato. **Não ensaiado.** Não autoriza nenhum comando, nenhuma janela e nenhuma escrita |
| Base | `34e8d58cb49fb32fadfde65064b03aab0bbe7094` (`develop`) |
| Contrato da CLI | CL-09 na base, blob `a750436581cc7948ca373907761487f0911d0037` |
| Ambiente | só DEV. HOM e `recover` ficam fora (§13) |
| Runbook irmão | [`runbook-resume-ki-35.md`](runbook-resume-ki-35.md), para a operação `INCOMPLETE`, que o `reconcile` não resolve |
| Autor | Claude Code, sessão I |

Este runbook diz o que o operador de uma janela DEV faz para diagnosticar e reparar operações de promoção pela CLI. Para cada passo, ele dá:
- o preflight e a sequência permitida;
- a saída esperada e o ponto de parada;
- a conferência independente e a evidência a coletar;
- o NO_GO e os pontos que exigem janela nova (#50 §4 e §7, critério 1).

Ele não cria contrato. Cada comando, argumento, código de saída e campo vem da CL-09 na base, e cada regra de classe e de reparo vem da CL-05A e do G2. Quando este texto e essas fontes divergem, valem as fontes.

## 0. Como ler

### 0.1 Todo passo de CLI fica "a ensaiar na fatia 2"

- **A CLI ainda não existe.** Na base, ela só tem o comando `units` {CLI:18-29}. Os módulos que a CL-09 pede à CO-07 não existem: `composition.py`, `drivers/sts.py`, `drivers/s3_configuration.py` e `adapters/destination.py` {CL09 §12.1:932}. A fatia 1 da CO-07 foi pedida em 2026-11-03 ([#17](https://github.com/alric-corp/alric-containers-image-base-v2/issues/17#issuecomment-6615021906)) e não está integrada.
- **O modo AWS continua recusado mesmo depois da CO-07.** Ele só deixa de ser recusado quando a CL-12, a CL-13 e a CL-14 entregarem os backends de releases, registry e verificador. Até lá, sem injeção, toda invocação operacional termina com saída 2 no passo 4 da composição, sem tocar a AWS {CL09 §4.2:341}, {CL09 §4.2:349}, {CL09 §1:45-53}. Hoje nenhum passo deste runbook roda contra a AWS.
- **Por isso, cada passo que chama a CLI leva a marca "a ensaiar na fatia 2".** O texto cita o contrato. O ensaio da fatia 2, depois da CO-07 e da KI-29, confere o comando, os argumentos, o código de saída e os campos contra a CLI real (#50 §4 e §6).
- **O §9 da CL-09 pode mudar.**
  - A decisão do owner sobre a P-2 da CL-14 (forma 1) acrescenta ao relatório uma seção `verifier`, com chave nova e versão de esquema. Ela entra pela republicação da CL-09 ([#17](https://github.com/alric-corp/alric-containers-image-base-v2/issues/17#issuecomment-6613020435)), que a fatia 2 da CO-07 implementa ([#17](https://github.com/alric-corp/alric-containers-image-base-v2/issues/17#issuecomment-6615021318)).
  - Os campos citados aqui são os do §9 no blob da base. O ensaio da fatia 2 os confere contra o contrato republicado.
  - Este runbook só lê `exit_code`, `outcome`, `environment`, `window`, `configuration`, `preflight`, `provenance`, `gates`, `plan`, `reconciliation` e `error`.
- **A CL-09 da CO-07 tem os mesmos números de linha.** Na base `5e50bca` da fatia 1 da CO-07, a CL-09 tem o blob `93de24541f22ca360662b26b1a2597dc196aa687`. A diferença são seis linhas de atribuição de papéis: L10, L18, L33, L881, L930 e L998. As seções citadas aqui e os números de linha são os mesmos nos dois blobs.

### 0.2 Documentar não autoriza

Citar um comando aqui não o autoriza (#50 §5; {KI33 §11.3:398}).
- **Janela.** Cada comando roda só numa janela registrada e autorizada pelo owner {CL09 §10.1:834}, {CL09 §10.5:875}.
- **Identidade.** É a da operação 14 da KI-31: um job do repositório V2, numa branch admitida por `refs/heads/*`, com a operator externa, por `AssumeRoleWithWebIdentity`, e o perfil nomeado do job {KI31 §7:54}. Nunca uma credencial administrativa local {CL09 §10.1:834}.
- **Protocolo.** A abertura, a execução, a interrupção e o encerramento da janela seguem a KI-30 {KI30 §8:232-306}.

### 0.3 Marcas

| Marca | Sentido |
| --- | --- |
| **a ensaiar na fatia 2** | passo que chama a CLI. Está contratado pela CL-09, mas ainda não há CLI em que ensaiá-lo |
| **[DEC]** | decisão aberta. O runbook diz onde para e quem decide, sem escolher a opção |
| **[PROP]** | leitura deste runbook onde as fontes não dizem. A revisão a confirma ou a recusa |
| `{FONTE §seção:linhas}` | a fonte do §0.4, a seção e as linhas no objeto Git citado |

### 0.4 Fontes

Todas foram lidas por `git show`, sem merge nem cópia. As entregas aceitas fora do `develop` foram lidas no SHA do aceite.

| Marca | Caminho | Commit | Blob |
| --- | --- | --- | --- |
| CL09 | `docs/engineering/contrato-composicao-cli-cl-09.md` | `34e8d58` | `a750436581cc7948ca373907761487f0911d0037` |
| CL05 | `docs/engineering/contrato-casos-de-uso-cl-05.md` (CL-05A) | `34e8d58` | `88617c49de30b530a17999d55890764bba591ff1` |
| G2 | `docs/engineering/contrato-evidencias-g2.md` | `34e8d58` | `b97308027d8b316ba5081a0cd99e0ce1d050f8d9` |
| KI06 | `docs/engineering/aceite-demonstracao-dev.md` | `34e8d58` | `241bb4f2eaedd0d0a6fb291476add1cef35a75a1` |
| CAT | `docs/engineering/catalogo-cenarios-falha.md` | `34e8d58` | `d25d6df9949545ce732d5242063954ce95c1567a` |
| UC | `src/distroless_factory/lifecycle/usecases.py` | `34e8d58` | `4ee54291f62ff02c3a92ed43576a8d7d0280092f` |
| CLI | `src/distroless_factory/cli.py` | `34e8d58` | `99bc18aa1e0ce5437e7dfac8369ad8c0def8daaf` |
| KI30 | `docs/engineering/protocolo-g1-operacional-ki-30.md` | `49fe727` | `da872f5f0dab4c96ef84fc9ea678a68941b7b290` |
| KI31 | `docs/engineering/matriz-identidades-janelas-ki-31.md` | `94578a4` | `65b92886f310fafce50b241db42568a28cdd94a0` |
| KI32 | `docs/engineering/protocolo-evidencia-independente-ki-32.md` | `60499b1` | `5176791dfba5cb87d0668082bb4a56d350fd0760` |
| KI33 | `docs/engineering/saude-operacional-ki-33.md` | `1e018a9` | `71dd7fd137b1a20c6c1df73249801758939c68ea` |
| KI42 | `docs/engineering/qualificacao-pendencias-lifecycle-ki-42.md` | `19f732f` | `b9810a28d1e6a01e3239a76078a19709ee0c2b15` |
| KI28 | `docs/engineering/recovery-v2-ki-28.md` | `47fef00` | `b4ceac0ac491e18e40a61aea268b8d042cac23c9` |

## 1. O que o `reconcile` faz e o que nunca faz

### 1.1 Linha de comando (a ensaiar na fatia 2)

```text
distroless-factory reconcile --config <configuração> --env DEV --op-id <op_id desta invocação> \
    [--mode inspect|repair] [--operation <op_id reconciliado>] [--window <janela>]
```

O nome do programa vem do `prog` da CLI e da CL-09: {CLI:19}, {CL09 §2.4:96}.

| Argumento | Regra | Fonte |
| --- | --- | --- |
| `--config` | obrigatório. A composição o lê uma vez, e o SHA-256 dos bytes vai para `provenance.config_sha256` | {CL09 §7.1:553}, {CL09 §3.1:103} |
| `--env` | obrigatório, e só `DEV`. O caso de uso recusa outro ambiente | {CL09 §7.1:554}, {UC:823} |
| `--op-id` | obrigatório: o `op_id` desta invocação, com ação `promote`. No `repair`, vira `ExecutorContext.op_id`. Nunca é o da operação reconciliada (O-9 (a)). Com ação `recover`, é uso inválido | {CL09 §7.1:555}, {CL09 §15:1020} |
| `--mode` | `inspect`, o padrão, ou `repair` | {CL09 §7.1:559} |
| `--operation` | opcional. Ação `promote`, diferente de `--op-id`. Sem ele, as operações são descobertas pelos holds | {CL09 §7.1:560} |
| `--window` | obrigatório com `repair` e opcional com `inspect`. Quando dado, é igual a `authorized_window` | {CL09 §7.1:558}, {CL09 §3.3:133}, {CL09 §3.3:137} |

Algumas regras dependem só dos argumentos: a presença, os padrões, `--operation` igual a `--op-id` e `--window` ausente no `repair`. Quebrá-las é uso inválido: saída 2, sem relatório e sem chamar a composição {CL09 §7.2:566}.

### 1.2 Os dois modos

| Modo | Lê | Escreve | Gates do destino | Fonte |
| --- | --- | --- | --- | --- |
| `inspect` | os estados dos 18 artefatos, os recibos, o histórico, a evidência, o `stable` e o registro da release | nada | nunca rodam | {CL05 §5.3:179}, {CL09 §6.2:476}, {KI06 §7:100} |
| `repair` | o mesmo | só três coisas: o re-hold conservador de um `FAILED` cujo hold sumiu (I1); o evento terminal ausente de um `PROMOTED` (G2.2A); os estados finais dos membros ainda em hold próprio elegível (G2.2B). Nunca o `stable`, um recibo, o hold de outra operação nem o hold da V1 | rodam antes, e o reparo só roda com `gates.passed` `true` | {CL05 §5.3:180}, {UC:812-816}, {CL09 §10.1:844}, {CL09 §6.2:475}, {CL09 §7.4:583} |

O `repair` é comando de escrita. Ele exige `--window` igual a `authorized_window`, `clock = "system"` e `records.base_prefix = ""`. Qualquer violação é saída 2, antes de qualquer chamada AWS {CL09 §3.3:132-139}.

### 1.3 Descoberta e `--operation`

- **Sem `--operation`**, a CLI reconcilia as operações que têm hold nos 18 artefatos. Um hold sem `operation` vira `V1_HOLD` {UC:838-853}, {CL05 §3:102}.
  - Uma operação sem hold não é descoberta: a concluída, a superada, a `FAILED` cujos holds sumiram ou a que nunca existiu. Ela só aparece com `--operation` {KI30 §8.5:301}.
- **Com `--operation` de uma operação sem hold e sem recibo**, todas as unidades saem `NOT_STARTED`, e a saída é 0, se nenhuma leitura falhar e nenhuma evidência da operação aparecer {UC:901-903}, {UC:943-952}.
  - O resultado é o mesmo para uma operação nunca iniciada, para uma substituída sem recibo e para um `op_id` digitado errado. A saída 0 não prova que a operação existiu.
  - O operador confere o `op_id` contra o registro da janela.
- **Com `--operation` de uma operação superada** a classe é `CONFLICT` {UC:1067-1072}, {G2 §4.4:151}.
  - É a operação cujo recibo `PROMOTED` não bate mais com os estados ou com o `stable`, porque uma operação posterior promoveu outra release.
  - A D5 do G2 está pendente. É o caso do §7.
- **Uma operação de ação `recover`** sai `CONFLICT` quando a descoberta a encontra, porque fica fora do primeiro incremento {UC:899-900}. Pedida com `--operation`, é uso inválido (saída 2) {CL09 §7.1:560}, {CL09 §7.2:566}.

## 2. Vínculo de ambiente e identidade

### 2.1 Como cada leitura e cada escrita se ligam a DEV

| Elo | Como se confere | Onde aparece no relatório | O que não cobre | Fonte |
| --- | --- | --- | --- | --- |
| comando | `--env DEV`, e o caso de uso recusa outro ambiente | `environment`, `provenance.arguments` | — | {CL09 §7.1:554}, {UC:823} |
| configuração | a seção `DEV` tem conta e região iguais às da tabela fixa da composição (O-12). Outra seção dá saída 2 antes de qualquer chamada AWS | `configuration`, `provenance.config_sha256`, comparados com o registro da janela | um arquivo coerente com a tabela, mas com perfil ou bucket errados: isso o preflight e os gates pegam | {CL09 §3.2:113-114}, {CL09 §3.2:128}, {CL09 §10.1:843} |
| identidade | o preflight faz uma `GetCallerIdentity`. `MATCH` exige a conta e o nome da role da configuração. `MISMATCH` ou `NOT_CONCLUDED` dá saída 2, sem porta construída | `preflight.expected`, `preflight.observed`, `provenance.caller_arn`, `provenance.operator` | a exclusão de outros escritores (G1). O nome da sessão é procedência, não autenticação | {CL09 §5.1:403}, {CL09 §5.2:436-443}, {CL09 §5.3:449}, {CL09 §10.1:840} |
| bucket de registros | toda chamada S3 leva `ExpectedBucketOwner` igual à conta, e o endpoint regional é conferido | — | um 403 de dono divergente não se distingue de falta de permissão: os dois são `NOT_CONCLUDED` | {CL09 §6.1:462}, {CL09 §4.3:361-362} |
| prefixo | só se escreve com `base_prefix = ""`. A operator só grava em `v2/DEV/receipts/*`, `v2/DEV/evidence/*` e `v2/DEV/state/*` | — | a política do bucket não é WORM: quem tem `s3:PutBucketPolicy` pode retirar o Deny, e o root sempre tem esse acesso | {CL09 §3.3:135}, {CL09 §6.1:465}, {KI32 §3.1:94} |
| janela | `--window` igual a `authorized_window`. É uma trava contra engano, não autorização | `window` | a exclusão de outros escritores | {CL09 §3.3:133}, {CL09 §10.2:852} |

**Conferência em cada invocação.** O operador compara o relatório com o registro da janela {CL09 §10.3:859}:
- `environment` é `DEV`;
- `preflight.result` é `MATCH`;
- `provenance.config_sha256` e `provenance.policies` são os do registro.

**Leituras fora da CLI.** O status de um run, lido por GET, se liga ao repositório V2 no GitHub, não à AWS, e não lê DEV.

**Saneamento.** O relatório traz a conta e os ARNs em `configuration`, `preflight` e `provenance`. Por isso a saída bruta não vai para o Git nem para um Issue, e se cita só pelo SHA-256 {KI32 §3.4:132}.

### 2.2 Identidade do `inspect` dentro e fora da janela

- **Dentro de uma janela**, toda invocação usa a identidade da operação 14 da KI-31 {KI31 §7:54}, e o preflight a confere em cada invocação.
- **Fora de uma janela**, a identidade de um `inspect` não está definida.
  - A KI-31 só define a janela da CLI {KI31 §7:54}.
  - A CL-09 deixa `--window` opcional no `inspect` pela O-7 (a), com a ressalva de que "as leituras dos agentes continuam exigindo janela por regra organizacional". A O-7 (b) o torna obrigatório. A O-7 está aberta {CL09 §15:1018}.
  - A KI-33 deixa a identidade das leituras na D-KI33-5, também aberta: (a) a operator no próprio job, (b) uma role nova, só de leitura, ou (c) nenhuma leitura AWS {KI33 §10:360-366}, {KI33 §13.2:450}. Com a (a), a credencial pode escrever pelo alcance, e a leitura entra no inventário de escritores da KI-30 {KI33 §10:358}, {KI33 §10:362}.
- **Neste runbook, todo `inspect` roda dentro de uma janela.** Isso vale sob as duas opções da O-7 e sob as três da D-KI33-5.
  - Um `inspect` fora de janela para aqui, e o owner decide a O-7 e a D-KI33-5. **[DEC]**
  - Uma leitura de saúde da KI-34 que aponte para este runbook não o autoriza {KI33 §11.3:398}.

## 3. Janela, invocação única e O-1

### 3.1 O que o registro da janela traz

O registro tem os campos do §10.1 da CL-09 {CL09 §10.1:836-846}:
- o identificador;
- o ambiente, a conta e a região;
- o operador e a sessão;
- o perfil e a role;
- o executor;
- a configuração e as políticas;
- a sequência autorizada, com o `op_id` de cada comando e as escritas permitidas. Para o `repair`, "grava só holds, eventos e estados";
- o início e o fim;
- o que fazer em NO_GO ou interrupção.

Ele traz também o anexo G1 da KI-30, de G-01 a G-14 {KI30 §12:393-406}.

**[PROP]** Para um `reconcile`, a sequência autorizada lista mais três coisas:
- **as operações a reconciliar**, isto é, as pendentes do item 3 do GO/NO_GO. Para cada uma, o registro diz se ela entra por `--operation` ou pela descoberta.
- **N, o número máximo de invocações `repair`**, escolhido pelo owner.
  - A KI-06 mostra até três por operação: o evento, os estados e uma invocação que não escreve nada {KI06 §4:60}. Esse número é um exemplo, não um limite.
  - Cada parada da invocação adia as unidades seguintes para a próxima invocação {G2 §5.1:213}, {UC:860-869}. Assim, o número depende das unidades e das paradas.
  - Chegar a N com escrita ainda pendente pede janela nova (§11).
- **o `op_id` de cada invocação.** Cada um é novo, nunca reutilizado e diferente de toda operação reconciliada. O formato é da O-3 e da M4-01 **[DEC]** {CL09 §15:1014}, {CL09 §7.5:589}.

### 3.2 Invocação única

- **Uma invocação por vez.** Em cada instante, no máximo uma invocação da CLI roda contra o destino. Nenhuma invocação, de nenhum comando, roda em paralelo com uma escrita. Cada escrita começa só depois de observado o código de saída da anterior, pela mesma sessão nomeada {CL09 §10.2:850-851}. A leitura também conta {KI30 §7.3:222}.
- **Antes e depois de cada disparo.** Antes de disparar, o operador confere que nenhum run do grupo do destino está `pending` ou `in_progress`. Depois, confere que o run disparado chegou a rodar (X-2) {KI30 §8.3:261}.
- **Mecanismo e limite.**
  - Não há trava, lease nem fencing, e nada técnico impede outro job admitido pela trust {CL09 §10.4:866}.
  - A exclusão é organizacional, pela declaração A-1 e pelo congelamento A-2 {KI30 §8.2:251-252}.
  - A detecção de outro escritor é só indireta.

### 3.3 O-1 aberta: o runbook vale para as duas leituras

| Passo | O-1 (a): uma invocação por vez, com a sequência do registro | O-1 (b): uma única escrita por janela | Fonte |
| --- | --- | --- | --- |
| GO/NO_GO | uma vez, antes do primeiro `repair` | antes de cada `repair`, cada um na sua janela | {KI30 §7.3:227} |
| `repair` até a confirmação (§5.3) | vários `repair` na mesma janela, até N | um `repair` por janela. A invocação de confirmação é outro `repair`, e portanto outra janela | {KI30 §7.3:228} |
| reparo depois de uma interrupção | dentro da sequência, se estiver registrado; senão, janela nova | sempre janela nova | {KI30 §7.3:229}, {CL09 §10.1:846} |
| encerramento | uma vez, no fim | em cada janela | {KI30 §7.3:230} |
| `inspect` | antes, entre e depois das escritas, um por vez | o mesmo | {CL09 §10.2:850} |

- **[DEC]** A O-1 é do owner {CL09 §15:1012}. Com a (b), o fluxo do D-07 da KI-06 precisa de três janelas {CL09 §15:1012}.
- **[PROP]** Com a (b), "uma única escrita" é lida como um único comando de escrita, mesmo que ele não grave nada, porque a CL-09 conta `reconcile --mode repair` entre os comandos de escrita {CL09 §3.3:132}. Por isso a invocação de confirmação precisa de janela própria.

## 4. Preflight

### 4.1 Antes da janela, fora da CLI

| # | Passo | Ambiente e conferência | Fonte |
| --- | --- | --- | --- |
| RP-1 | Registro da janela completo (§3.1) | documento do owner, que o Conductor anexa | {CL09 §10.3:856}, {KI30 §8.1:240} |
| RP-2 | Pré-requisitos do P-2: o inventário da KI-09 sem trust pendurada, ou a decisão do owner sobre cada achado (DEC-39); a fundação aplicada e lida de volta; a KI-31; a KI-32 | as referências no registro | {KI30 §8.1:241} |
| RP-3 | Workflow no SHA do registro (P-3): um só job com `id-token: write`, com o grupo do destino em nome literal e sem `cancel-in-progress`. O `timeout-minutes` do passo da CLI é de no máximo 50 | o arquivo no SHA | {KI30 §8.1:242}, {KI30 §12:396} |
| RP-4 | Leituras GET logo antes da abertura (P-4): branches, workflows com `id-token`, runs `in_progress` e `queued`, Environments | o GitHub do repositório V2, sem tocar a AWS. São indício, não prova | {KI30 §8.1:243}, {KI30 §8.1:245} |
| RP-5 | Declaração de exclusividade (A-1) e congelamento (A-2) | o registro | {KI30 §8.2:251-252} |
| RP-6 | Versionamento do bucket de registros habilitado há pelo menos 15 minutos | o registro, com o instante da habilitação | {CL09 §10.3:857}, {CL09 §6.5:543} |

### 4.2 Em cada invocação: o preflight da própria CLI

Toda invocação segue a ordem da composição {CL09 §4.2:338-345}:
1. a leitura e a validação da configuração;
2. o ambiente;
3. as restrições do comando;
4. os backends;
5. as políticas;
6. o preflight, com a única rede antes das portas: a `GetCallerIdentity` e as requisições do provedor de credenciais;
7. a montagem das portas.

| Resultado | Saída | O que fazer | Fonte |
| --- | --- | --- | --- |
| `preflight.result` `MATCH` | segue | — | {CL09 §5.2:438} |
| `MISMATCH` ou `NOT_CONCLUDED` | 2, `error.kind` `PREFLIGHT`, sem porta construída | parar. Nada foi lido nem escrito nos registros. Corrige-se e repete-se na mesma janela só se a correção não mudar o registro; senão, NO_GO e registro novo | {CL09 §5.3:449}, {CL09 §8.1:602}, {KI30 §8.4:271} |
| configuração, janela ou restrição do comando | 2, `error.kind` `CONFIGURATION` | o mesmo | {CL09 §8.5:656} |
| credencial que falha ou expira | 70 | interrupção (§9) | {CL09 §4.4:396}, {CL09 §8.5:659} |

### 4.3 GO/NO_GO, antes do primeiro `repair`

| # | Item da CL-09 §10.3 | Num `reconcile` | Fonte |
| --- | --- | --- | --- |
| 1 | registro da janela completo | RP-1 | {CL09 §10.3:856} |
| 2 | versionamento habilitado há pelo menos 15 minutos | RP-6 | {CL09 §10.3:857} |
| 3 | `inspect` com saída 0, ou operações pendentes listadas no registro | numa janela de reparo, as pendentes estão sempre listadas | {CL09 §10.3:858} |
| 4 | `plan` com o `op_id` do `promote`: saída 0, `EXECUTABLE`, vencedor igual ao do registro, `MATCH`, gates `true`, configuração e políticas iguais às do registro | **[PROP] lacuna:** o item só existe para uma janela com `promote`. Uma janela só de `repair` não tem `op_id` de `promote`. Aqui, o item 4 passa a ser: o relatório do `inspect` do item 3 tem `preflight.result` `MATCH` e `provenance.config_sha256` e `provenance.policies` iguais aos do registro. Os gates o próprio `repair` confere antes de escrever: só `true` deixa reparar, e `false` ou `null` saem com 1 ou 3, sem escrita. Quem fecha a lacuna é o owner, com o registro do Conductor | {CL09 §10.3:859}, {CL09 §6.2:475}, {KI30 §8.2:253} |
| 5 | GO só com todos | qualquer divergência é NO_GO, sem escrita, anotada no registro | {CL09 §10.3:860}, {KI30 §8.2:254} |

## 5. Sequência permitida

### 5.1 Passos

Cada passo da tabela roda depois de observado o código de saída do anterior, com X-2 antes de cada disparo (§3.2). Nos comandos, `…` abrevia `--config <configuração> --env DEV`.

| # | Passo | Comando (a ensaiar na fatia 2) | Ambiente e conferência | Saída esperada | Para quando |
| --- | --- | --- | --- | --- | --- |
| C-1 | `inspect` por descoberta | `reconcile --config <configuração> --env DEV --op-id <op-1> --mode inspect --window <janela>` | DEV pelo §2.1; `--window` conferido contra `authorized_window` | 0, 1 ou 3 (§6). `gates` `null`, `reconciliation.mode` `inspect`, `reconciliation.operation` `null` | saída 2, 70 ou 130; classe que manda parar (§5.2) |
| C-2 | `inspect` de cada operação do registro | `reconcile … --op-id <op-k> --mode inspect --operation <op do registro> --window <janela>`, uma por vez | o mesmo | `reconciliation.operation` igual ao pedido; classe por unidade | o mesmo; `NOT_STARTED` em toda unidade de uma operação que o registro diz ter efeitos: conferir o `op_id` (§1.3) |
| C-3 | Classificar | — | — | cada unidade cai numa linha do §5.2 | `CONFLICT`, `V1_HOLD` |
| C-4 | `repair` em sequência até a confirmação | `reconcile … --op-id <op-k> --mode repair [--operation <op>] --window <janela>` | DEV pelo §2.1, e mais `gates.passed` `true` antes de qualquer escrita | a regra do §5.3 | a tabela do §5.3 |
| C-5 | Encerramento | §5.4 | o mesmo | §5.4 | — |

### 5.2 Da classe à ação

O operador lê só campos estruturados: `classification`, `evidence`, `repaired` e `unconfirmed` de cada unidade, e `op_id` e `release` de cada operação. Nunca o texto de `detail`: a CLI não interpreta texto {CL09 §8.4:649}, {CL09 §9.5:758}.

| `classification` | `evidence` | O que um `repair` pode gravar | Ação deste runbook | Quem decide | Fonte |
| --- | --- | --- | --- | --- | --- |
| `COMPLETE` | `CONSISTENT` | nada | nada; conferência independente se a operação é do registro (§10) | — | {G2 §4.4:143}, {CL05 §5.3:185} |
| `NOT_STARTED` | `ABSENT` | nada | nada. Com `--operation`, conferir o `op_id` (§1.3) | — | {CL05 §5.3:190}, {UC:901-903} |
| `PROMOTED_UNVERIFIED` | `ABSENT` | o evento terminal ausente (G2.2A), se as pré-condições valem | `repair` (§5.3) | — | {G2 §4.4:144}, {G2 §5.1:181-189} |
| `PROMOTED_UNVERIFIED` | `CONSISTENT` | nada: o watermark está numa release posterior ou de outro produtor | parar nesta unidade, sem escrita | owner (D5) **[DEC]** | {G2 §4.4:145}, {UC:1073-1077} |
| `PROMOTED_INCOMPLETE` | `ABSENT` | só o evento (G2.2A), com os holds iguais byte a byte | `repair`. Os estados só vêm numa invocação seguinte | — | {G2 §5.1:179-196}, {KI06 §7:97} |
| `PROMOTED_INCOMPLETE` | `CONSISTENT` | os estados finais dos membros em hold próprio elegível (G2.2B) | `repair` | — | {G2 §5.2:252-260}, {G2 §5.2:264-268} |
| `PROMOTED_INCOMPLETE` que continua sem nada escrito depois da invocação de confirmação | — | nada: há impedimento, como hold de outra operação, pausa `POST_RECOVERY`, `stable` que não confirma ou membro divergente | parar nesta unidade. Nunca superar esses holds por `resume`: a D-KI42-1 está aberta (runbook `resume` §4) | owner **[DEC]** | {UC:1091-1107}, {G2 §5.2:262}, {KI42 §5:211-218} |
| `FAILED` | `CONSISTENT` ou `ABSENT` | o re-hold conservador dos membros cujo hold sumiu, nunca de um estado que avançou | o `repair` só refaz o hold que sumiu; não há nova tentativa. Ela depende da P1, e o recovery é da fatia 2 | owner (P1, DEC-17) **[DEC]** | {CL05 §5.3:180}, {CL05 §5.3:188}, {UC:1009-1034}, {KI28 §2.1:139} |
| `INCOMPLETE` | `ABSENT` | nada: falta a autoridade | parar. Só uma operação nova explícita (runbook `resume`) ou um recovery (fatia 2) a resolve | owner, ao autorizar a janela de `resume` | {CL05 §5.3:189}, {UC:976-978} |
| `INDETERMINATE` | sem veredito | nada nesta unidade | não concluir e repetir depois (§5.3). Se persistir, o owner decide (SH-04) | operador; owner se persistir | {CL05 §5.3:191}, {G2 §4.4:154}, {KI33 §5.2:201} |
| `CONFLICT` | qualquer | nada | §7: parar escritas | owner | {CL05 §5.3:192}, {KI33 §5.2:200} |
| `V1_HOLD` | — | nada | parar escritas: alerta crítico SH-02 | owner | {CL05 §5.3:193}, {KI33 §5.2:199} |

### 5.3 O `repair` em sequência até a confirmação

**Regras**
1. **Um `repair` que escreveu nunca sai com 0.** Basta uma unidade com `repaired` ou `unconfirmed` não vazio para a saída ser 3 (regra 2), mesmo que todas as classes sejam `COMPLETE` {CL09 §8.4:643}, {CL09 §8.4:649}. Esse 3 não é falha: diz que falta a confirmação.
2. **A confirmação é a próxima invocação que não encontra nada a escrever** {CL09 §8.4:649}.
   - **[PROP]** Ela é um `repair`. O `inspect` nunca tenta reparar e não mostra "nada a escrever" para a unidade cujo reparo pede outra invocação, como o G2.2B depois do G2.2A {G2 §5.2:281}, {KI06 §7:97-98}.
   - Por isso a invocação de confirmação está na sequência autorizada da janela: com a O-1 (a), dentro de N; com a (b), na sua própria janela (§3.3).
3. **O critério de parada vem só de campos estruturados**: `repaired`, `unconfirmed`, `classification` e `evidence` de cada unidade, e `gates.passed` e `error.kind` do topo. Nunca `detail` {CL09 §8.4:649}.

**Depois do `repair` número k.** As linhas valem nesta ordem, e a primeira que casar decide.

| Relatório | Próximo passo | Fonte |
| --- | --- | --- |
| `error.kind` `GATES` e `gates.passed` `false`, saída 1 | parar, sem nada escrito. Um fato do destino foi confirmado diferente do esperado. O owner decide, com o read-back da KI-09 | {CL09 §6.2:475}, {CL09 §6.4:538}, {CL09 §8.4:647} |
| `error.kind` `GATES` e `gates.passed` `null`, saída 3 | parar, sem nada escrito. `inspect` antes de tudo. Repetir só se a sequência listar a repetição; se persistir, o owner decide | {CL09 §8.1:603}, {CL09 §6.4:538} |
| saída 2: configuração, janela ou preflight | nada foi lido nem escrito (I-2) | {CL09 §8.1:602}, {KI30 §8.4:271} |
| saída 70 ou 130, ou nenhum relatório | interrupção (§9) | {CL09 §8.1:604}, {CL09 §8.1:607} |
| alguma `CONFLICT` | §7: parar escritas, sem `repair` a mais. A saída é 3, e o `inspect` de controle (abaixo) vem antes de qualquer outra coisa, só como leitura (§7.1) | {KI33 §5.2:200}, {CL09 §8.1:603} |
| alguma `V1_HOLD` | parar escritas, sem `repair` a mais; o owner decide. A saída é 3, e o `inspect` de controle vem antes de qualquer outra coisa, só como leitura | {KI33 §5.2:199}, {CL09 §8.1:603} |
| algum `repaired` ou `unconfirmed` não vazio, sem `CONFLICT` nem `V1_HOLD` | a saída é 3, porque um `repair` que escreveu nunca sai com 0. O `inspect` de controle vem antes de qualquer outra coisa, e a tabela dele decide o passo seguinte. Nenhum `repair` sai direto deste relatório | {CL09 §8.4:643}, {CL09 §8.1:603}, {KI30 §8.4:266} |
| `repaired` e `unconfirmed` vazios em todas as unidades | esta é a invocação de confirmação. **Saída 0:** concluído. **Saída 1:** há `FAILED` (§5.2). **Saída 3:** sobrou uma classe da regra 1 sem nada a escrever. O `inspect` de controle vem antes de qualquer outra coisa, e a tabela dele decide | {CL09 §8.4:640-645}, {CL09 §8.1:603} |

**O `inspect` de controle, depois de cada saída 3 do `repair` número k.**
- **Por que vem antes de tudo.** Depois da saída 3, o `inspect` vem antes de qualquer outra coisa {CL09 §8.1:603}. A saída 3 é interrupção, e na interrupção para-se e faz-se o `inspect` {KI30 §8.4:266}. Nem N nem a sequência autorizada dispensam esse diagnóstico. Ele também não substitui a confirmação, que continua sendo um `repair` (regra 2).
- **Onde roda.** Na janela do `repair` k, depois de observado o código dele, com X-2 (§3.2) e as conferências do §2.1. É leitura e está na sequência autorizada, entre as escritas, sob as duas leituras da O-1 (§3.3).
- **Sobre quais operações.** As que o `repair` k reconciliou, como no §9:
  - com `--operation`, o `inspect --operation` dela;
  - sem ele, o `inspect --operation` de cada `reconciliation.operations[].op_id` do relatório do `repair` k, um por vez, e um `inspect` por descoberta, que traz as unidades sem operação;
  - nunca o `op_id` da própria invocação do `repair`. Nada é gravado sob ele, e o `inspect` dele só mostraria `NOT_STARTED` {G2 §5.1:179}, {G2 §5.2:324}, {UC:901-903}.

**Depois do `inspect` de controle.** As linhas valem nesta ordem, e a primeira que casar decide. "Escreveu" quer dizer algum `repaired` ou `unconfirmed` não vazio no relatório do `repair` k.

| Relatórios | Próximo passo | Fonte |
| --- | --- | --- |
| o `inspect` de controle sai com 2, 70 ou 130, ou sem relatório | interrupção (§9): repetir o `inspect` na mesma janela. Nenhum `repair` antes de um `inspect` de controle com relatório | {KI30 §8.4:271}, {CL09 §8.1:604} |
| alguma `CONFLICT` no `inspect` | §7: parar escritas, sem `repair` a mais | {KI33 §5.2:200} |
| alguma `V1_HOLD` no `inspect` | parar escritas, sem `repair` a mais; o owner decide | {KI33 §5.2:199} |
| `NOT_STARTED` em toda unidade de uma operação que o `repair` k reconciliou, e um relatório anterior da sequência mostrou efeito dela: a entrada dela em `reconciliation.operations[]` com `release` preenchido, ou uma unidade dela em `INCOMPLETE`, `COMPLETE`, `FAILED`, `PROMOTED_UNVERIFIED` ou `PROMOTED_INCOMPLETE`. A sequência vai do C-1 a este `inspect`; com a O-1 (b), inclui as janelas anteriores dela | parar: a leitura nova contradiz um efeito já lido. Conferir o `op_id` contra o registro (§1.3). Se ele confere, nenhuma invocação da janela explica isso, porque o recibo é criado uma vez só e o `repair` não apaga recibo nem libera hold de operação sem recibo (§12): é suspeita de escritor estranho (§9), e o owner decide (D-KI30-1). Sem efeito lido antes, a linha não casa, e as seguintes decidem: `NOT_STARTED` é a ausência que o contrato define, mesmo depois de um `INDETERMINATE`, e o `op_id` no relatório não prova efeito, porque o `--operation` aceita uma operação sem hold nem recibo (§1.3). Um efeito que nenhuma leitura mostrou não se distingue dessa ausência pelo relatório; quem o procura é a busca de escritor estranho do encerramento (F-4 a F-6) | {CL09 §9.5:758}, {UC:894-895}, {UC:901-903}, {UC:943-952}, {CL05 §1:32}, {CL05 §5.3:190}, {G2 §5.2:264-268}, {KI30 §8.4:273} |
| o `repair` k escreveu | `repair` número k+1. Com a O-1 (a), na mesma janela, se k for menor que N; se k = N, janela nova (§11). Com a (b), na janela própria, com o GO/NO_GO dela (§3.3) | {CL09 §8.4:649}, {G2 §5.1:230}, {KI30 §7.3:228} |
| o `repair` k não escreveu, e o `inspect` mostra `INDETERMINATE` | nenhum `repair` agora. Um `inspect` coerente se repete mais tarde, e o resultado dele volta a esta tabela. Se o `INDETERMINATE` persistir, o owner decide (SH-04) | {CL05 §5.3:191}, {KI33 §5.2:201} |
| o `repair` k não escreveu e teve `INDETERMINATE`, e o `inspect` não tem mais | a leitura que faltava concluiu. O `repair` número k+1 é a repetição que o contrato pede, com o N e as janelas da linha "o `repair` k escreveu" | {CL05 §5.3:191} |
| o `repair` k não escreveu nem teve `INDETERMINATE` | foi a invocação de confirmação. Nenhum `repair` a mais: o §5.2 decide, unidade por unidade, pelas classes do `inspect`. `INCOMPLETE` vai para o runbook `resume`, e `PROMOTED_UNVERIFIED` ou `PROMOTED_INCOMPLETE` vai para o owner | {CL09 §8.4:649}, {G2 §5.2:262} |

**Por que repetir é seguro e onde isso acaba.**
- Cada invocação relê todos os fatos e só grava sob as pré-condições. O evento consistente não é regravado, e um membro já final é reconhecido sem nova escrita {G2 §5.1:230}, {G2 §5.2:324}.
- Uma escrita nunca é repetida às cegas dentro da invocação {G2 §5.1:228}.
- Isso não dispensa o limite N, nem a parada por `CONFLICT` ou `V1_HOLD`, nem a conferência independente (§10).

**`INDETERMINATE` na sequência.**
- A classe não conclui. A ordem do contrato é repetir depois {CL05 §5.3:191}.
- As causas são várias: uma leitura recusada, uma resposta perdida, a observação que mudou antes da primeira escrita do G2.2B {G2 §5.2:292}. O runbook não as distingue, porque a causa está em `detail`.
- Com algo escrito na mesma invocação, o `inspect` de controle vem primeiro, e a sequência segue depois dele, até N. Sem nada escrito, decide o `inspect` de controle: se ele ainda mostra `INDETERMINATE`, nenhum `repair` agora, e um `inspect` coerente se repete mais tarde; se não mostra mais, o `repair` seguinte é a repetição. Se o `INDETERMINATE` persistir, o owner decide (SH-04) {KI33 §5.2:201}.

### 5.4 Encerramento

| # | Passo | Fonte |
| --- | --- | --- |
| F-1 | `inspect` final por descoberta (a ensaiar na fatia 2), com as operações pendentes listadas | {KI30 §8.5:300}, {CL09 §10.3:858} |
| F-2 | `inspect --operation` (a ensaiar na fatia 2) para cada `op_id` **do registro desta janela**. **[PROP]** O `op_id` de uma janela anterior cuja release foi superada dá `CONFLICT` (§1.3 e §7): ele não entra no F-2. Se entrar, o resultado segue o §7 | {KI30 §8.5:301}, {UC:1067-1072} |
| F-3 | comparar o nome da sessão e o ARN observados com os do registro | {KI30 §8.5:302}, {CL09 §10.1:840} |
| F-4 a F-6 | procurar escritor estranho nos registros e no Event history, pela KI-32 | {KI30 §8.5:303-305} |
| F-7 | fim no registro, com a frase "nenhum escritor estranho conhecido", nunca "exclusão comprovada" | {KI30 §8.5:306} |

## 6. Saída esperada

| Saída | `outcome` | Quando, no `reconcile` | Relatório | O operador | Fonte |
| --- | --- | --- | --- | --- | --- |
| 0 | `DONE` | só `COMPLETE` e `NOT_STARTED`, ou nenhuma operação encontrada; no `repair`, também nada escrito | sim | no `inspect`: nada pendente. No `repair`: a confirmação concluiu | {CL09 §8.4:645} |
| 1 | `DECLINED` | alguma `FAILED`, sem classe da regra 1 e, no `repair`, sem escrita; ou gates `false` | sim | `FAILED`: §5.2. Gates: §5.3 | {CL09 §8.4:644}, {CL09 §8.4:647} |
| 2 | `INVALID_INVOCATION` | uso inválido, sem relatório; configuração, janela ou preflight, com relatório | uso: não; os outros: sim | corrigir; I-2 | {CL09 §8.5:655-658} |
| 3 | `NOT_CONCLUDED` | regra 1, regra 2, `ValueError` do caso de uso (`error.kind` `RECONCILE`) ou gates `null` | sim | `inspect` antes de tudo | {CL09 §8.4:642-643}, {CL09 §8.4:647}, {CL09 §7.4:583}, {CL09 §8.1:603} |
| 70 | `DEFECT` | exceção inesperada, credencial ou guarda do driver | mínimo: os blocos já calculados, `error` com tipo e mensagem; o traceback vai para a saída de erro | §9 | {CL09 §8.5:659} |
| 130 | — | interrupção por sinal | nenhum | §9 | {CL09 §8.1:607} |

- **Saída padrão.** Ela traz exatamente um documento JSON por invocação que passou pelo `argparse` {CL09 §9.1:685}. O resumo na saída de erro não é contrato {CL09 §9.1:686}.
- **Campos lidos em cada invocação.**
  - `exit_code`, `outcome`, `environment`, `window` e `error`.
  - `preflight.result`, `provenance.config_sha256`, `provenance.policies`, `provenance.caller_arn` e `provenance.operator`.
  - `gates.passed`, só no `repair`.
  - `reconciliation.mode`, `reconciliation.operation` e cada unidade de `reconciliation.operations[]` {CL09 §9.2:699-716}, {CL09 §9.3:720-728}, {CL09 §9.5:758}.
- **Referência offline, não limite.** A CL-09 dá os códigos dos cenários da KI-06. No D-07, por exemplo, o `inspect` sai com 3 e os três `repair` em sequência com 3, 3 e 0 {CL09 §8.6:665-677}.
  - Esses códigos saíram do modelo, offline (V-16) {CL09 §13:971}.
  - O S3 e a CLI reais ficam para o ensaio da fatia 2 e para o M3 {CL09 §11.4:926}.
- **O-4.** Até a M4-01, o 3 vale para tudo {CL09 §15:1015}. O runbook decide pela classe, e não só pelo código, então vale também se a O-4 (b) der ao `CONFLICT` um código próprio.

## 7. `CONFLICT`, inclusive o da operação superada

### 7.1 Regra para todo `CONFLICT`

- **Nada é escrito.** O contrato não grava nada na unidade em `CONFLICT` {G2 §5:168}. O runbook acrescenta: nenhum `repair` a mais na janela.
- **A observação é coerente?** Ela é coerente quando todas as leituras da comparação rodam dentro da serialização do destino, sem invocação de escrita entre a primeira e a última {KI33 §6:239-241}.
  - Pela D-KI33-6 (c), é a leitura entre duas invocações de uma janela, depois de observado o código de saída da anterior. Pela (a), é a leitura no grupo de concurrency do destino.
  - Neste runbook, uma invocação dentro da janela é observação coerente quando começa depois de observado o código da anterior, sem outro run do grupo `pending` ou `in_progress` (X-2).
- **Sob observação coerente**, é o SH-03: falha crítica. O owner decide, e a ação é imediata: parar as escritas, parar, nenhum reparo {KI33 §5.2:200}, {KI33 §6:242}.
- **Fora dela**, é INCONCLUSIVO, com a severidade do SH-04, até uma confirmação coerente. Também não há reparo {KI33 §5.2:200}, {KI33 §6:243-245}.
  - A confirmação é um `inspect --operation <op>` novo e coerente, dentro da janela. É leitura, e está na sequência.
- **Mecanismo e limite.** A coerência vem da serialização contratada, não de um snapshot. Ela exclui as escritas dos participantes da janela. Uma escrita de quem não participa ainda pode cair entre as leituras, e é isso que a falha acusa {KI33 §6:251}.
- **O `detail` não é lido** {CL09 §8.4:649}.

### 7.2 A operação superada (D5)

- **O caso.** Uma operação teve recibo `PROMOTED`, e uma operação posterior promoveu outra release. Pedida com `--operation`, a primeira sai `CONFLICT`, porque o recibo não bate mais com os estados ou o `stable` {UC:1067-1072}, {G2 §4.4:151}. A classe da operação legitimamente superada é a D5, pendente {G2 §8:430}, {KI42 §3.4:124-135}.
- **A descoberta não a alcança**, porque ela não tem hold {UC:838-853}. Ela só aparece com `--operation` explícito.
- **O runbook não separa a superada da corrompida.** As duas são `CONFLICT`. Como contexto para o owner, ele coleta os fatos estruturados:
  - o `op_id` e a `release` da operação posterior que tocou a mesma unidade, pelo registro dela ou por um `inspect --operation` dela;
  - o estado corrente, por `plan.observations`, se a sequência tiver um `plan` {CL09 §9.4:744-746}, {CL09 §9.5:756};
  - a evidência da KI-32: as versões das chaves de estado, com `versionId`, e o digest do `stable` {KI32 §3.1:95}, {KI32 §3.3:124-125}.
- **Vale para qualquer resposta da D5.** Nenhum contrato deixa o `reconcile` escrever sobre um estado posterior {G2 §4.3:135}, {G2 §5.1:186}, {G2 §5.2:259}. Seja qual for a classe que a D5 adotar, este passo não escreve nada nessa operação.
  - O que a D5 pode mudar é se o SH-03 dispara.
  - Até lá, a classe é `CONFLICT` e segue o §7.1. A D5 é do owner **[DEC]**.
- **Como evitar provocá-lo.** O F-2 só pede `--operation` para os `op_id` do registro desta janela (§5.4). Um `CONFLICT` vindo de uma operação antiga não é descartado nem reclassificado.

### 7.3 Ordem entre `CONFLICT` e `INDETERMINATE` (D-KI42-2)

Com recibo divergente da release e erro na leitura do `stable`, a classe depende da D-KI42-2, que está aberta {KI42 §5:220-223}:
- **pela A,** é `INDETERMINATE`, e os reparos seguintes da invocação param;
- **pela B,** é `CONFLICT`, sem parada.

Nas duas, a unidade nunca é reparada. As escritas da janela param no máximo na invocação em que o `CONFLICT` aparece: pela B, na mesma; pela A, na seguinte, com o `stable` legível {KI42 §3.2:90}. A ordem de parada dentro da invocação é do contrato e não muda o passo seguinte deste runbook.

## 8. Pontos de parada e quem decide

| Parada | Onde | Quem decide | Fonte |
| --- | --- | --- | --- |
| `inspect` fora de janela | §2.2 | owner (O-7, D-KI33-5) | {CL09 §15:1018}, {KI33 §13.2:450} |
| NO_GO | §4.3 | owner, para um registro novo | {CL09 §10.3:860} |
| saída 2 cuja correção muda o registro | §4.2 | owner | {KI30 §8.4:271} |
| gates `false` ou `null` | §5.3 | owner | {CL09 §6.2:475} |
| `CONFLICT` | §7 | owner (e D5) | {KI33 §5.2:200}, {G2 §8:430} |
| `V1_HOLD` | §5.2 | owner | {KI33 §5.2:199} |
| `INCOMPLETE` | §5.2 | owner, pela janela do `resume` | {CL05 §5.3:189} |
| `FAILED` com nova tentativa pretendida | §5.2 | owner (P1, DEC-17) | {CL05 §7:261-273} |
| `PROMOTED_*` sem nada a escrever na confirmação | §5.2 | owner | {G2 §5.2:262} |
| N alcançado com escrita pendente | §5.3 | owner, para uma janela nova | §3.1 |
| suspeita de escritor estranho | §9 | owner (D-KI30-1) | {KI30 §8.4:273}, {KI30 §13:421} |

## 9. Interrupções

Interrupção é qualquer destas: NO_GO, saída 3 ou 70, run cancelado, timeout, 130, run sem relatório ou suspeita de escritor estranho. Na interrupção, para-se e faz-se o `inspect`; um reparo fora da sequência pede janela nova {KI30 §8.4:266}, {CL09 §10.1:846}.

| Caso | Efeito no destino | O que fazer | Fonte |
| --- | --- | --- | --- |
| run cancelado ainda `pending` | nenhum: o job não começou | anotar. Repetir é um disparo novo, com `op_id` novo | {KI30 §8.4:270} |
| `inspect` interrompido, ou saída 2 de qualquer comando | nenhum: o `inspect` não escreve, e com saída 2 nada foi lido nem escrito | repetir na mesma janela. Se a correção da saída 2 mudar o registro: NO_GO e registro novo | {KI30 §8.4:271}, {CL09 §8.1:602} |
| `repair` interrompido: 130, `kill`, timeout, 70 no meio, run cancelado depois de começar ou run sem relatório | desconhecido: holds e efeitos desconhecidos, talvez sem relatório | esperar o run terminar (GET, estado `completed`). Depois, `inspect --operation` de cada operação que o `repair` reconciliava e um `inspect` por descoberta. Nada fora da sequência | {CL09 §10.4:868}, {KI30 §8.4:272} |
| saída 3 | resultado incompleto ou desconhecido | `inspect` antes de qualquer outra coisa | {CL09 §8.1:603} |
| saída 70 com relatório mínimo | os blocos já calculados | registrar o defeito com o traceback; `inspect`. Não confiar no relatório parcial para saber o que foi escrito (D-KI42-3) | {CL09 §8.1:604}, {CL09 §8.5:659}, {KI42 §5:225-228} |
| suspeita de escritor estranho | desconhecido | parar; `inspect` com o `op_id` registrado e com cada `op_id` estranho encontrado; nenhum reparo. O owner decide (D-KI30-1) | {KI30 §8.4:273}, {KI30 §13:421} |

- **[PROP] As operações a inspecionar depois de um `repair` interrompido.** No I-3 da KI-30, o `inspect` usa "o `op_id` interrompido". O `repair`, porém, grava sob as operações reconciliadas, e nunca sob o `op_id` da própria invocação {G2 §5.1:179}, {G2 §5.2:324}. Por isso o `inspect` depois de um `repair` interrompido usa:
  - o `--operation` que o `repair` recebeu;
  - sem ele, as operações do `inspect` por descoberta anterior.
- **O status do run vem antes do `inspect`.** Um hold visto depois de o run aparecer terminado sobrou dele. Na ordem inversa, o run pode terminar entre as duas leituras, e o hold de uma escrita em curso pareceria abandonado (SH-01) {KI33 §6:250}.
- **Tempo da sessão.** A sessão da operator dura no máximo 3 600 s, e a invocação precisa terminar antes dos últimos 10 minutos dela {CL09 §10.4:868}, {KI30 §8.4:284}. O `timeout-minutes` do passo da CLI é de no máximo 50 {KI30 §8.4:291-292}. Um timeout também é interrupção {KI30 §8.4:294}.
- **Holds.** Nenhum hold é removido nem editado à mão, nem com credencial administrativa {KI30 §8.4:281}. A política do bucket nega exclusões em `v2/*` {KI30 §8.4:280}.

## 10. Conferência independente e evidência

**Por invocação, no pacote da janela (fora do Git):**
- o documento JSON da saída padrão e o SHA-256 dele;
- o código de saída;
- o run, o attempt, o `op_id` e o nome da sessão {KI30 §8.3:260}, {KI30 §12:403}.

**O relatório é a requisição, não o read-back.** O `repaired` sai de uma releitura do próprio caso de uso: a releitura completa da evidência no G2.2A e a leitura de confirmação no G2.2B {G2 §5.1:194}, {G2 §5.2:312}. Mesmo assim, é o log do escritor. Nenhum sucesso vem só dele {KI32 §4.1:163}, {KI32 §4.2:167}.

**Para cada item de `repaired`,** um coletor operacional, distinto do escritor, lê a evidência de dados (R2 e M3-12) {KI32 §3.2:103-118}, {KI32 §6:233}:

| Rótulo em `repaired` | Resultado da KI-32 | Evidência e vínculo | Fonte |
| --- | --- | --- | --- |
| `event` | R-EVI | o objeto create-once em `v2/DEV/evidence/...`: uma versão não nula, zero marcadores, chave e `versionId` | {KI32 §3.1:94}, {KI32 §3.5:143} |
| `state:<artefato>` | R-EST | a lista de versões da chave de estado, com `versionId`, `IsLatest` e marcadores, e o conteúdo da versão corrente pela CL-07 | {KI32 §3.1:95}, {KI32 §3.3:124} |
| `hold:<artefato>`, no re-hold de `FAILED` | R-EST | o mesmo | {KI32 §3.1:95} |

**Ausência e erro** seguem a tabela por operação e objeto. Uma enumeração incompleta, um 403 ou um `Indeterminate` nunca valem como ausência {KI32 §3.5:136-157}.

**O que o `inspect` não muda.** A prova de que o `inspect` não escreve é offline, sobre o modelo {KI06 §7:100}. No S3 real, ela fica para o ensaio da fatia 2: a listagem de versões, antes e depois, não pode mudar.

**Saneamento.** A saída bruta fica fora do Git. Em Issue, só os SHA-256 e o resultado das comparações, sem conta, ARN, nome de role nem de bucket {KI32 §3.4:132}, {CL09 §9.3:730}.

## 11. Pontos que exigem janela nova

- Qualquer reparo fora da sequência autorizada {CL09 §10.1:846}.
- Com a O-1 (b), cada `repair`, inclusive o de confirmação (§3.3).
- N alcançado com algo ainda em `repaired` ou `unconfirmed` (§5.3).
- Depois de um NO_GO, com registro novo {CL09 §10.3:860}.
- Depois de uma interrupção, se o reparo seguinte não estiver na sequência {KI30 §8.4:266}.
- Depois de uma parada por `CONFLICT` ou `V1_HOLD`. As escritas só voltam com a decisão do owner (§7, §8).
- Quando a sessão não tem tempo para mais uma invocação inteira antes dos últimos 10 minutos {CL09 §10.4:868}.
- Quando `config_sha256` ou `policies` diferem do registro {CL09 §10.3:859}.

## 12. Limites do reparo e dos holds

- **O reparo só roda com os gates em `true`, dentro de uma janela e em DEV.** Os gates rodam antes do caso de uso e não se repetem; uma mudança depois deles não é vista {CL09 §6.2:475}, {CL09 §10.4:867}, {CL09 §6.5:544}.
- **Ele escreve só o re-hold de `FAILED`, o evento do G2.2A e os estados do G2.2B** {CL05 §5.3:180}.
- **Nunca escreve** o `stable`, recibo, hold de outra operação, hold da V1, estado de uma release mais antiga sobre uma posterior, nem a finalização de `recover` {G2 §5.1:232-238}, {G2 §5.2:268}, {G2 §5.2:336}.
- **Na invocação em que o G2.2A grava o evento de uma unidade**, essa unidade não recebe estado final. Só a invocação seguinte, que lê o evento `CONSISTENT` na entrada, finaliza {G2 §5.2:281}, {KI06 §7:97-98}.
- **Depois de uma parada da invocação**, as unidades seguintes são lidas e classificadas, mas não reparadas, inclusive o re-hold de `FAILED`, que fica adiado e informado {G2 §5.1:213-226}, {UC:860-869}.
- **O G2.2B só libera holds próprios** `WRITE_IN_PROGRESS` ou `INCOMPLETE_OPERATION` da operação para a release. Nunca `POST_RECOVERY`, hold de outra operação nem `pending` divergente {G2 §5.2:264-268}.
- **Não há atomicidade entre membros.** Um par pode ficar parcialmente final entre invocações, e continua em hold no planejamento e na reconciliação {G2 §5.2:290}.
- **A releitura antes da escrita não é compare-and-swap.** A exclusão de escritores continua sendo precondição do executor (G1) {G2 §5.2:292}, {CL05 §6:203-211}.
- **Garantias provadas só offline.** O que este runbook espera do reparo foi provado offline, sobre portas simuladas, no escopo DEV exercitado. O S3, o ECR, o IAM e a exclusão real não foram provados {G2 §5.2:248}, {G2 §5.2:346}, {KI06 §9:112-124}.

## 13. D-BOOT, HOM e `recover`: onde entram

- **D-BOOT.** Adotar um `stable` existente sem estado é uma operação explícita própria, do owner, no cutover, e não uma solução automática deste runbook (#50 §7, critério 3) {CL05 §8:306}.
  - O `reconcile` não adota nada.
  - Um estado ausente com `stable` presente é sinal crítico de saúde (SC-02), não reparo {KI33 §5.2:204}.
- **HOM.** O `reconcile` aceita só DEV {CL09 §7.1:554}, {UC:823}.
  - A composição, os gates e a admissão do HOM são da M2-06 e da M3-13 {CL09 §16:1030}.
  - As identidades HOM são pendência nominal da KI-31 {KI31 §7:56}, e os cenários HOM, da KI-27 (#50 §6).
- **`recover`.** Um `op_id` com ação `recover` é uso inválido na CLI, e a reconciliação de recovery está adiada {CL09 §7.1:555}, {UC:830}.
  - O recovery e um comando `recover` são da M2-07 {CL09 §16:1031}. A capacidade está na KI-28 e na operação 17 da KI-31 {KI28 §1.1:24-44}, {KI31 §7:57}.
  - O recovery não reaproveita os efeitos do `repair` {KI31 §7:57}.
  - O runbook `recover` é da fatia 2, depois da CO-07 e da KI-29 (#50 §4 e §6).
  - Uma unidade com pausa `POST_RECOVERY` fica fora deste runbook {G2 §5.1:186}, {KI28 §3.6:284-288}.

## 14. Decisões abertas que este runbook não fecha

| Decisão | Opções | O que o runbook faz em cada uma | Decide | Fonte |
| --- | --- | --- | --- | --- |
| O-1 | (a) uma invocação por vez; (b) uma escrita por janela | a tabela do §3.3 | owner | {CL09 §15:1012} |
| O-3 | convenção do `op_id` local | o registro lista o `op_id` de cada invocação; o formato não é fixado aqui | owner | {CL09 §15:1014} |
| O-4 | (a) 3 para tudo; (b) código próprio para `CONFLICT` | decide pela classe, então vale para as duas | integrador | {CL09 §15:1015} |
| O-6 | onde vive a configuração | nas duas, `config_sha256` é comparado com o registro | owner | {CL09 §15:1017} |
| O-7 | `--window` nas leituras | todo `inspect` roda em janela (§2.2) | owner | {CL09 §15:1018} |
| O-9 | identidade de uma invocação de `reconcile` | o registro lista o `op_id`. Com a (b), a CL-09 e a identidade mudam antes, e o ensaio da fatia 2 confere | integrador | {CL09 §15:1020} |
| D-KI33-5 | identidade das leituras AWS | todo `inspect` roda em janela, com a identidade da operação 14 | owner | {KI33 §13.2:450} |
| D-KI33-6 | serialização da leitura | coerente na janela pela (c); com a (a), também no grupo; com a (b), nunca: só INCONCLUSIVO até a confirmação | owner | {KI33 §13.2:451} |
| D5 do G2 | classe da operação superada | §7.2 | owner | {G2 §8:430} |
| D-KI42-1 | `resume` sobre operação `PROMOTED` | o `reconcile` trata `PROMOTED_INCOMPLETE` pelo `repair`, nunca pelo `resume` | owner | {KI42 §5:211-218} |
| D-KI42-2 | `CONFLICT` ou `INDETERMINATE` com erro no `stable` | §7.3 | owner | {KI42 §5:220-223} |
| D-KI42-3 | relatório parcial num defeito | depois de 70, `inspect` antes de tudo, nunca o relatório parcial | owner | {KI42 §5:225-228} |
| D-KI30-1 | resposta a escritor estranho | parar, inspecionar, nenhum reparo, e o owner decide | owner | {KI30 §13:421} |
| P1 (DEC-17) | nova tentativa depois de `FAILED` | nenhuma por este runbook | owner | {CL05 §7:261-273}, {KI28 §2.1:139} |
| M4-01 | workflow, grupo de concurrency, janela no Actions | o runbook usa só o que a CL-09 e a KI-30 já dizem | owner e Conductor | {CL09 §16:1032} |

## 15. Critério 1 do #50, item por item

| Item | Seção |
| --- | --- |
| preflight | §4 |
| sequência permitida | §5 |
| saída esperada: código e campos do relatório | §6, §5.3 |
| ponto de parada | §8, §5.2, §5.3 |
| conferência independente | §10 |
| NO_GO | §4.3 |
| evidência a coletar (KI-32) | §10 |
| pontos que exigem janela nova | §11 |
| holds, interrupções e limites do reparo | §9, §12 |
| critério 3: D-BOOT | §13 |
