# Workflow de promoção DEV por disparo manual (KI-21, fatia 1)

| Informação | Valor |
| --- | --- |
| Task | KI-21, Issue #36, fatia 1 pela decisão do owner de 2026-11-03 (`mudanca_de_escopo`) |
| Base | `34e8d58cb49fb32fadfde65064b03aab0bbe7094`, o `develop` publicado |
| Entrega | `.github/workflows/promote-dev.yml`, este documento e `tests/contracts/test_promote_dev_workflow.py` |
| Autoria e revisão | Claude Code, sessão E; revisão do Codex, sessão D, no SHA exato; aceite do owner |
| Estado | escrito e validado estaticamente; **não executado**: nenhum dispatch, run, push ou chamada AWS |

## 1. Objetivo e limites

O workflow promove uma release para DEV por disparo manual. Um único job assume a role operator externa por OIDC, com o perfil de web identity da CL-09 §3.4, e roda o GO/NO_GO da CL-09 §10.3 antes da única escrita, o `promote`.

Esta fatia não executa nada. O passo "Install the pinned CLI (KI-16, slice 2)" constrói a wheel pinada do commit autorizado e a instala sem índice (CL-17 §5), e o passo seguinte lê a identidade instalada (CL-17 §3.2.8). O primeiro run e a demonstração R2 continuam da fatia 2 (§15). Integrar e publicar o arquivo é decisão do owner: publicado no `develop`, ele pode ser disparado e pode pedir a role operator (§10).

Valem aqui os critérios 1, 2 e 5 do #36, conferidos estaticamente, e, do critério 3, a revisão do Codex e o aceite do owner. O run verde e o R2 (critérios 3 e 4) ficam para a fatia 2.

## 2. Marcas, fontes e leituras

### 2.1 Marcas

- **[REQ]** requisito contratado, com a fonte;
- **[PROP]** proposta deste autor, que só vale depois do aceite;
- **[PREM]** premissa, com o que a confirmaria;
- **[ND]** dado indisponível, com quem o confirma;
- **[DEC]** decisão do owner, existente ou proposta.

### 2.2 Objetos Git citados

Lidos por `git show`, sem merge nem cópia para a branch. O SHA-256 é o dos bytes do blob histórico citado na coluna Objeto. Os blobs da KI-30 e da KI-31 foram depois sanitizados nesta árvore: as cópias sanitizadas de `docs/engineering/protocolo-g1-operacional-ki-30.md` e de `docs/engineering/matriz-identidades-janelas-ki-31.md` têm outros bytes, com SHA-256 `fa45b8edd50678c8c730f460f5df5e1b5b92953daf8d520761537bc40a521d57` e `564033a874209a3db3ad75841c0ee5dff41b1a08198b726e21d8ad17834a28e0`. Esses dois não identificam o blob da tabela.

| Alias | Objeto | Blob | SHA-256 |
| --- | --- | --- | --- |
| CL-09 | `34e8d58:docs/engineering/contrato-composicao-cli-cl-09.md` | `a750436581cc7948ca373907761487f0911d0037` | `ccbdf9fe30cdd757d2dd17a4cd64b5d6346be36d427fba571dc7db83e7d6c763` |
| CL-10 | `34e8d58:docs/engineering/contrato-ambiente-aws-cl-10.md` | `ddc8d29fed106ff88ea087f345524a406017c943` | `03e1fa2df21161de431fe6b4b09038e7f5fdc9ecfb7363ad32e12c015ae58a25` |
| CL-17 | `df2096b:docs/engineering/contrato-empacotamento-cli-cl-17.md` | `7d5f54d86e972a2b3baa32256ec00d13d3c57f8c` | `acc08d5f931fdc5e9a6d838c5c8a3f0e0360fa01fc8b66fc45f42dbb87f40a0a` |
| KI-30 | `49fe727:docs/engineering/protocolo-g1-operacional-ki-30.md` | `da872f5f0dab4c96ef84fc9ea678a68941b7b290` | `443f927b685edf93ecb33d48e7712f19ffd9cc879dfa46930a4d320c51f495c6` |
| KI-31 | `94578a4:docs/engineering/matriz-identidades-janelas-ki-31.md` | `65b92886f310fafce50b241db42568a28cdd94a0` | `586ba6c7fd967d9be71facc68bde34c7bca981ebc7cd069d51d0aa41de56cded` |
| KI-32 | `60499b1:docs/engineering/protocolo-evidencia-independente-ki-32.md` | `5176791dfba5cb87d0668082bb4a56d350fd0760` | `c183ee08748f5ca19d6f85454eb6ccf4231d3b19beb51e8a5017a58f8fbafa97` |
| KI-41 | `95de1fb:docs/engineering/proposta-retencao-custo-ki-41.md` | `e44a5b0901227d98e6c388a073719dfe7cd0da85` | — (só a RD-09 e o RT-11) |

A KI-30, a KI-31, a KI-32, a KI-41 e a CL-17 são entregas aceitas pelo owner, fora do `develop`. A CL-17 foi aceita em `df2096b`, com o PASS do Codex, sessão C, pelo `OWNER_DECISION` de aceite registrado no #61 em 2026-11-03T23:56:38Z (corpo de SHA-256 `c2942b4f7b245d83779ace2329fc5d93c9bab01128778ba9247a4f597c416f12`). O aceite deixa com o owner a parte pública P e o rótulo L do lançamento final, o índice e o mecanismo de geração; a KI-16 sai por pedido próprio no #27.

### 2.3 Documentação oficial consultada

Só GET, em 2026-11-04, entre 00:01 e 00:04 UTC. As cópias e o índice com URL, horário e SHA-256 estão no pacote de evidências da entrega. G03, G06, G07 e G11 têm os mesmos bytes das cópias D05, D04, D02 e D03 da KI-30.

| ID | Fonte | SHA-256 da cópia |
| --- | --- | --- |
| G01 | GitHub Docs, Workflow syntax | `e131a8246d2b2f5a3d9abda8ddf79182c42e956edbfda1fb9d161171506843f1` |
| G02 | GitHub Docs, Contexts reference | `38f777e78d919dfd188751685f03e2694fb080c38ecd5ed46b3662ef823c8144` |
| G03 | GitHub Docs, OpenID Connect reference | `c023c4d4af1e5c74302965ee106c167879e777f3b5ba259506b14dca90cad637` |
| G04 | GitHub Docs, Variables reference | `7f874dc0ec584e3c07838c8b6a85e6db732e6cba34b7c322ceef0544731fdbc2` |
| G05 | GitHub Docs, Workflow commands | `5919527f4ce8f6fe8d3bcfc6d7cbbf48c658a813857fc6ebd8965d6ebe0e159d` |
| G06 | GitHub Docs, Events that trigger workflows | `5a5687c7eda6b1bb4766c8c0121d1823ebafd6083227f93da757e29f1a9be754` |
| G07 | GitHub Docs, Control the concurrency of workflows and jobs | `d85dbb5631a3b2f80f2a68118c1980781ff5f67e844fce2c17302db2d3765c27` |
| G08 | GitHub Docs, Secure use reference | `46385e58650cb066ced1c31c4cfeed1ff97776d9992255fe938d48176b3ba8c1` |
| G09 | GitHub REST, Workflow runs | `db3a79cb07983fa354c6be4717914c684caa30af421e55438cb1135628ed6dc5` |
| G10 | GitHub REST, Workflow jobs | `c36c3faed08e21f6921916724726659aff26f15dc0bfdef7913b74e12ec57e9c` |
| G11 | GitHub Docs, Workflow cancellation | `df0f4a802664d31781132eca2008790b5c1d97421174f1706236a318ccab9a86` |
| G12 | GitHub Docs, Triggering a workflow | `a70ccbb667fefa591a88d79ae679f7abffd51ca0c4d1ed11a6f0506fb048b5f8` |
| G13 | GitHub Docs, Evaluate expressions in workflows and actions | `3d96d115d56cd90d268032cefb32851623c5a38bf57634bf718364b79dca8ba8` |
| G14 | GitHub REST, Workflows (dispatch) | `a694a8f5bff66bea3f79ea86210fd1059760588338ffefa477ab21516573f67f` |
| T01 | `actions/toolkit`, `packages/core/src/oidc-utils.ts` em `0c3a9c332b678ff1e776f93d728a4ad279803abe` | `12b3b8d7fecb2b609895fd3fa2aa73714e70eb421a2db0a933886b419cf3df28` |
| B01 | boto3 1.43.114, `docs/source/guide/configuration.rst` | `8d16d0d47c14634be18e2a9c5cb88f38b53781e41658c435d8fbb70a66f16852` |
| B02 | botocore 1.43.114, `botocore/credentials.py` (os mesmos bytes do wheel pinado) | `38f95561c553c7e76d9da6d23d30a779dcfb0403a254cb98562e92e12cc0b0e8` |
| B03 | botocore 1.43.114, `botocore/utils.py`, lido do wheel pinado | `e9d9182eacf6881499284a357fa1759796d7f57bc32930b691a92ad9915f2530` |
| U01 | `actions/upload-artifact` em `cf430e030ddbb5b0abf93d22962f4752f3646cd9`, `action.yml` | `c5979822866a72362e609844b6ebe77d4b7e759af68cc1c2c425dcf51481fab4` |

### 2.4 Leituras do GitHub (só GET)

- Os três pinos de action resolvem para commits dos repositórios das actions (GET de `git/ref/tags/<tag>` e de `commits/<sha>`, 2026-11-04 entre 00:03 e 00:04 UTC):

| Action | Tag | Commit |
| --- | --- | --- |
| `actions/checkout` | `v7.0.1` | `3d3c42e5aac5ba805825da76410c181273ba90b1` |
| `actions/setup-python` | `v7.1.0` | `6d4fd22b20465ccc0f7354476588e8df7c9ca0e0` |
| `actions/upload-artifact` | `v7.0.2` | `cf430e030ddbb5b0abf93d22962f4752f3646cd9` |

- Os dois primeiros são os pinos do `ci.yml` da base. O terceiro é a última versão publicada.
- A retenção de artifacts e logs do repositório, por `GET /repos/{owner}/{repo}/actions/permissions/artifact-and-log-retention`, em 2026-11-04T00:04:22Z: 90 dias, máximo 90.

## 3. O workflow, passo a passo

Um job, `promote-dev`, em `ubuntu-24.04`. Os passos rodam em sequência, cada um no seu processo (G01, `jobs.<job_id>.steps`). Um passo só começa se os anteriores terminaram com sucesso, pela condição padrão `success()` (G13), salvo o último, que tem `if: always()`.

| # | Passo | Rede | AWS | O que faz |
| --- | --- | --- | --- | --- |
| 1 | Record the start of the run | não | não | registra run, attempt, evento, ref, SHA e `op_id` no log e no resumo do job; é o passo que o X-2 lê (§5.3) |
| 2 | Check the dispatch inputs | não | não | confere o evento `workflow_dispatch`, a ref `refs/heads/*`, o SHA igual ao `GITHUB_SHA` e as formas de `release`, `window`, `config_sha256` e `resume` |
| 3 | Check out the authorized commit | GitHub | não | `actions/checkout` no SHA, `persist-credentials: false` |
| 4 | Confirm the checked-out commit | não | não | `HEAD` igual ao SHA, destacado e limpo (CL-17 §5, passo 2) |
| 5 | Set up Python | GitHub | não | `actions/setup-python`, 3.12 |
| 6 | Install the pinned CLI (KI-16, slice 2) | — | não | constrói a wheel pinada do commit autorizado e a instala sem índice (CL-17 §5, passos 3 e 4; §13) |
| 7 | Read back the CLI identity | não | não | leituras 1 e 2 da CL-17 §3.2.8 |
| 8 | Prepare the configuration and the profiles | não | não | confere as variáveis, registra a máscara delas, escreve a configuração e compara o SHA-256 com o do registro (NO_GO se diferente); escreve um perfil por invocação e os dois auxiliares |
| 9 | GO/NO_GO 1 of 2 | GitHub (token) | sim | `reconcile --mode inspect`; NO_GO se a saída não for 0 ou o relatório não for deste run |
| 10 | GO/NO_GO 2 of 2 | GitHub (token) | sim | `plan` com o `op_id` do `promote`; NO_GO pelo item 4 da CL-09 §10.3 |
| 11 | Promote to DEV | GitHub (token) | **escreve** | `promote`; registra a saída e confere o relatório, sem decidir o job |
| 12 | Closing read | GitHub (token) | sim | `reconcile --mode inspect`, só se o passo 11 terminou |
| 13 | Verdict | não | não | o job falha se o `promote` ou a leitura de encerramento não deram 0, ou se um dos relatórios não é deste run |
| 14 | Upload the reports | GitHub | não | `if: always()`; só `reports/` (§12) |

Cada invocação da CLI (passos 9 a 12) segue a mesma forma:
1. `umask 077`;
2. um token OIDC novo, no arquivo da invocação, com modo `0600` (§7.2);
3. `cd` para um diretório de `RUNNER_TEMP`, fora da raiz do repositório;
4. a CLI com `env -i` e só `PATH`, `HOME`, `LANG`, `AWS_CONFIG_FILE` e `AWS_SHARED_CREDENTIALS_FILE`, com a saída padrão no arquivo do relatório e a saída de erro noutro arquivo;
5. o token apagado logo depois;
6. a saída gravada e o relatório conferido por `check_report.py`.

## 4. Critério 1: o job só assume a operator, e MISMATCH ou NO_GO para antes de qualquer porta

### 4.1 Só a operator, sem credencial estática

- **[REQ]** O job pede `id-token: write`, e é o único job do arquivo. O workflow declara só `contents: read` no topo e no job, e as permissões não citadas ficam `none` (G01, `permissions`).
- O arquivo não lê nenhum `secrets.*`, não usa `GITHUB_TOKEN` nem `aws-actions/configure-aws-credentials` e não define chave de acesso, `source_profile` ou `credential_process`.
- **Mecanismo.** A credencial AWS só nasce na própria CLI. O provider de web identity do botocore pinado lê `role_arn`, `web_identity_token_file` e `role_session_name` do perfil e chama `AssumeRoleWithWebIdentity` (B02, `_assume_role_with_web_identity`). A trust da operator só admite essa chamada (CL-10 §4.6, linhas 412-489).
- **Ambiente vazio.** A CLI roda com `env -i`. Nenhuma variável `AWS_*` do runner chega a ela, nem as duas variáveis de pedido do token. Com perfil explícito, o botocore já desliga o provider de ambiente e as variáveis `AWS_ROLE_ARN`, `AWS_WEB_IDENTITY_TOKEN_FILE` e `AWS_ROLE_SESSION_NAME` do provider de web identity: `disable_env_vars` é verdadeiro quando o perfil foi fixado na sessão (B02, `create_credential_resolver`). O `env -i` não depende de a CO-07 fixar o perfil como a CL-09 §4.4 manda.
- **O que não cobre.** Os passos de action do mesmo job (`checkout`, `setup-python` e `upload-artifact`) rodam com as variáveis de pedido do token no ambiente. Um deles poderia pedir um token (G03, "Methods for requesting the OIDC token"). O controle é o pino por SHA de código revisado, não um isolamento. A alternativa, um job sem `id-token` para as actions, exigiria passar a CLI instalada entre jobs por artifact; não foi adotada.

### 4.2 MISMATCH ou NO_GO param antes de qualquer porta

- **[REQ]** Com `MISMATCH` ou `NOT_CONCLUDED`, a CLI sai com 2, com relatório, sem construir porta (CL-09 §5.2 e §5.3, linhas 434-449).
- **No workflow.** Os passos 9 e 10 chamam `check_report.py` sem `||`. Com `bash -e` (G01, `shell: bash`), um NO_GO (saída 1) encerra o passo. Pela condição padrão, `success()`, os passos 11 a 13 não rodam (G13, "Status check functions").
- **GO, item a item (CL-09 §10.3, linhas 854-862).**

| Item | Quem confere | Como |
| --- | --- | --- |
| 1. registro completo | operador, antes do disparo | o workflow não lê o registro; recebe dele o SHA, a release, a janela e o `config_sha256` |
| 2. versionamento habilitado há 15 minutos | operador, antes do disparo | o gate da CLI vê o versionamento ligado, não há quanto tempo |
| 3. `inspect` com 0 | passo 9 | saída 0; **[PROP]** mais estrito que a CL-09, que aceita pendências listadas no registro: o workflow não as recebe, e qualquer pendência é NO_GO |
| 4. `plan` com o `op_id` do `promote` | passo 10 | saída 0; `plan.status` `EXECUTABLE`; `plan.release` igual à release do registro, lida em `plan.release.ref`, a `ReleaseRef` do `Release` da CL-09 §9.4 (o `release_id` e, na forma longa, o `repository` do produtor; sem `ref` objeto ou sem `producer` objeto, NO_GO); `preflight.result` `MATCH`; `gates.passed` exatamente `true`; `provenance.config_sha256` igual ao do registro; `provenance.policies` igual aos arquivos de `policies/` do commit autorizado |
| 5. GO só com todos | passos 8 a 10 | qualquer divergência para o job sem escrita |

- **Vínculo de cada relatório com o run**, em todos os modos:
  - `record`, `schema_version`, `command`, `environment` `DEV`, `op_id`, `window`;
  - `exit_code` igual à saída do processo;
  - `provenance.operator` igual ao nome de sessão da invocação;
  - `provenance.executor` com o pacote, a versão e a revisão esperados (CL-17, R-b).

- **Coerência do relatório (L01, L01-R01 e §8.4)**, qualquer que seja a saída do processo. Um relatório incoerente é NO_GO nos passos 9 e 10 e "relatório inconsistente" nos passos 11 e 12. Um relatório coerente com código diferente de 0 vale no `promote` e na leitura de encerramento, e o veredito o recusa (passo 13).
  - **Em todos os modos:**
    - as chaves `outcome` e `error` existem (CL-09 §9.2), e, nas leituras, a chave `reconciliation`;
    - `outcome` é o do `exit_code` pela tabela fechada (§8.1): 0 `DONE`, 1 `DECLINED`, 2 `INVALID_INVOCATION`, 3 `NOT_CONCLUDED` e 70 `DEFECT`. Outro código não tem `outcome` coerente;
    - `error` é nulo só com 0, 1 ou 3. Fora disso, é um objeto cujo `kind` admite o código (§8.5, §9.2 e os fluxos do §6.2 e do §7.4):
      - `CONFIGURATION`, `RELEASE` e `PREFLIGHT`, 2;
      - `PLAN`, 3;
      - `GATES`, 1 ou 3;
      - `RECONCILE`, 3;
      - `DEFECT`, 70.
  - **No `plan` e no `promote`, com código diferente de 70** (§8.2):
    - as chaves `plan` e `gates` existem;
    - sem plano, o código é 2 ou 3;
    - no `plan`, um plano `EXECUTABLE` dá 0 com `gates.passed` `true`, 1 com `false` e 3 com `null`;
    - `NOTHING_TO_DO` dá 0, e `BLOCKED`, `DISABLED` e `AMBIGUOUS` dão 1. No `promote`, esses quatro status não têm execução;
    - com um plano `EXECUTABLE`, `gates.passed` é o agregado de `gates.checks` pelo §6.2: sem nenhum check, `null`; algum `FAILED`, `false`; senão algum `NOT_CONCLUDED`, `null`; senão `true`. Cada check é um objeto com `result` `PASSED`, `FAILED` ou `NOT_CONCLUDED`; fora disso não há agregado, e o relatório é recusado.
  - **No `promote` de um plano `EXECUTABLE`, com código diferente de 70:**
    - a chave `execution` existe;
    - o código é o da tabela total do §8.3, pela tentativa, pela causa e pelos desfechos das unidades:
      - `CONCLUDED` sem causa dá 0 com todas as unidades `PROMOTED`, 3 com alguma `UNRESOLVED` ou `NOT_STARTED` e 1 nos demais casos;
      - `ENDED` com causa dá 3;
      - `CONCLUDED` com causa ou `ENDED` sem causa dá 70.

      Fica fora do contrato, e é recusada, uma execução sem unidades ou com uma tentativa, uma causa ou um desfecho que a §8.3 não tem. Uma `Operation` cobre pelo menos uma unidade, e a execução relata cada unidade da release (§9.6);
    - os gates concordam com a execução (§6.2 e §8.3):
      - `gates.passed` é `true`, `false` ou `null`;
      - `null` encerra a tentativa com `INVALID_CONTEXT`, e só `null` faz isso;
      - com `false`, toda unidade é `REFUSED`, ou `NOT_STARTED` quando a tentativa terminou antes dos gates.
  - **Nas leituras (`inspect-go` e `close`), com código diferente de 70 e um bloco `reconciliation` no modo `inspect`** (§8.4): sobre todas as unidades de todas as operações, alguma classe `PROMOTED_UNVERIFIED`, `PROMOTED_INCOMPLETE`, `INCOMPLETE`, `INDETERMINATE`, `CONFLICT` ou `V1_HOLD` dá 3; senão, alguma `FAILED` dá 1; senão (só `COMPLETE` e `NOT_STARTED`, ou nenhuma operação), 0. Uma classe fora dessas nove, ou um bloco fora da forma do §9.5, não dá código e é recusado. A regra 2 do §8.4 é do `repair`, que estas leituras não usam: um bloco de `repair` já é recusado pela conferência de `reconciliation.mode`.
  - **Com 70** (§8.5), `outcome` é `DEFECT` e `error.kind` é `DEFECT`. Os blocos já calculados não são conferidos. `DEFECT` nunca vale como sucesso.

- **O que não cobre.**
  - O GO/NO_GO roda antes do `promote` e não se repete durante ele. Uma escrita estranha entre o `plan` e o `promote` não vira `STALE_PLAN`: o replanejamento compara com o plano da própria invocação (KI-30 §7.1, linhas 210-213).
  - A exclusão nesse intervalo é a do grupo e da declaração da janela (§5).
  - O `promote` refaz o próprio preflight. Um `MISMATCH` nele dá 2, sem porta, e o veredito falha.
  - A coerência confere os campos enumerados acima, não o esquema inteiro do relatório. Fica de fora:
    - `error.type` e `error.detail`;
    - o `kind` do erro segundo o comando;
    - `aggregate_ready`, que não muda o código (§8.3), `promoted` e `replan`;
    - a execução no `plan` e nas leituras, e os gates nas leituras;
    - os gates de um plano que não é `EXECUTABLE`;
    - os nomes, a ordem e a quantidade dos checks (o §6.2 manda rodar todos, nessa ordem): o agregado sai dos resultados presentes no relatório;
    - as outras chaves de cada check (`check`, `detail` e `permission`), e `repaired` e `unconfirmed` das unidades da reconciliação;
    - uma causa ausente, lida como `null`, e uma unidade da execução só com `outcome`;
    - a ligação entre as unidades da execução e as da release (L02).
  - O verificador lê só o relatório: uma operação ou um check que a CLI omitisse não aparece nele.
  - A política do workflow para um `NOTHING_TO_DO` (sucesso, neutro ou falha) não faz parte do L01. Um `promote` coerente com `NOTHING_TO_DO` tem o mesmo resultado de `f99ffde`.

## 5. Critério 2: concurrency por destino, sem cancelamento

### 5.1 O grupo

- **[REQ]** No máximo um job rodando por grupo; outro fica `pending` (G01, `concurrency`; KI-30 C-1).
- **[PROP]** O nome literal é `factory-v2-destination-DEV`, sem `inputs`, `vars` nem `github.workflow`. Fica fixado aqui para todo workflow que escreva em DEV: HOM, `repair` e recovery usam o mesmo literal por destino (KI-30 §8.6, linhas 312-315).
- O grupo vale no nível do job que assume a operator, com `cancel-in-progress: false`. Não há grupo no nível do workflow.

### 5.2 O run pendente cancelado

- **[REQ]** Com `queue: single`, o padrão, um job `pending` é cancelado e substituído quando outro chega ao mesmo grupo (G01, `concurrency`: "single (default)"; KI-30 C-2).
- O arquivo não traz a chave `queue`. O verificador `actionlint` 1.7.12 não a conhece (§17), e o padrão documentado é `single`. Se o GitHub mudar esse padrão, o comportamento muda sem mudança no arquivo; a releitura da G01 antes de cada janela confirma.
- **[PROP]** `queue: max` não foi adotado. Ele deixaria até 100 runs na fila, e cada um começaria sozinho depois do anterior, sem o operador ver a saída de cada um, contra o X-1 da KI-30.
- **Como o workflow trata o cancelamento.** Um job cancelado enquanto `pending` não começa (KI-30, I-1). Nenhum passo roda, nenhum token é pedido e nada chega à AWS. Repetir é um disparo novo, com `op_id` novo (CL-09 §7.5). O workflow não detecta o próprio cancelamento, porque nunca rodou: a conferência é do operador, pelo §5.3.

### 5.3 Conferir, depois do disparo, que o run chegou a rodar (KI-30 X-2)

**[PROP]** Procedimento do operador, só com GET, cada resposta guardada com o instante:

1. **Antes do disparo.** Nenhum run `queued`, `in_progress`, `pending`, `waiting` ou `requested` no repositório inteiro (`GET /repos/{owner}/{repo}/actions/runs?status=<estado>`, G09). O grupo é do repositório e é compartilhado entre workflows (KI-30 C-5 e C-8), então a busca não se limita a este arquivo.
2. **O disparo.** `POST /repos/{owner}/{repo}/actions/workflows/promote-dev.yml/dispatches` devolve `workflow_run_id`, `run_url` e `html_url` (G14). Pela interface, o run aparece com o título `promote DEV <release> window <janela>` (`run-name`).
3. **Depois do disparo.** `GET /repos/{owner}/{repo}/actions/runs/{workflow_run_id}/jobs` (G10). O run chegou a rodar quando o job `Promote DEV` tem `runner_name` preenchido e o passo `Record the start of the run` tem `conclusion` `success`. Um job `cancelled` sem passos e sem runner é o I-1: foi cancelado enquanto esperava e não teve efeito.
4. **Depois do fim.** `status` `completed`. A conclusão do job e o artifact dão o resultado.

O passo 1 é indício, não prova: um disparo entre a leitura e o próprio disparo cria uma entrada nova (KI-30 §8.1, linha 245).

### 5.4 O que o grupo não cobre

- **[REQ]** O grupo só vale para quem o declara (KI-30 C-6). Ficam de fora:
  - um workflow de outra branch, ou este arquivo alterado, que não declare o grupo (E-02);
  - o uso de uma sessão ou de um token já emitidos fora do job (E-04b);
  - credenciais administrativas e as demais entradas do inventário da KI-30 §5.
- Esses casos dependem da declaração e do congelamento da janela (KI-30 A-1 e A-2), não deste arquivo.
- O re-run de um job respeita o grupo? Isso não foi reproduzido: **[ND]** N-01 da KI-30.

## 6. Critério 5: `--resume` só por disparo manual (LC-41)

- **[REQ]** `--resume` só com `--release` (CL-09 §7.1). A atestação do disparo manual é da M4-01, porque a CLI não lê o ambiente (CL-09 §7.5, linha 591).
- **No workflow.**
  - A release é entrada obrigatória e vai sempre explícita em `--release`.
  - `--resume` só entra no `plan` e no `promote`, e só quando `resume` é `true`. Antes, os dois passos conferem de novo que `GITHUB_EVENT_NAME` é `workflow_dispatch`. A mesma conferência que a V1 fazia está no passo 2.
  - O único gatilho do arquivo é `workflow_dispatch`.
  - As duas leituras (`inspect`) nunca recebem `--resume`.
  - O `plan.resume` do relatório precisa ser o pedido.
- **Mecanismo.** O tipo do evento do run.
- **O que não cobre.**
  - `workflow_dispatch` atesta o tipo do evento, não que uma pessoa disparou. Um workflow com `GITHUB_TOKEN` e permissão de Actions também cria um `workflow_dispatch` (G12, "Triggering a workflow from a workflow"), e um token pessoal num script também.
  - Um re-run mantém o evento e as entradas. É um `op_id` novo e é disparado por alguém com acesso de escrita.
  - **[DEC]** proposta D-KI21-5 (§16): recusar `--resume` quando `GITHUB_TRIGGERING_ACTOR` for um bot. Fecharia o caso do `GITHUB_TOKEN`, não o do token pessoal.

## 7. Sessão, token e tempo

### 7.1 Duração efetiva e limites

- **[REQ]** A sessão da operator dura no máximo 3 600 s, e a invocação precisa terminar antes dos últimos 10 minutos (CL-09 §10.4, linha 868; CL-10 linha 739).
- **Duração efetiva: 3 600 s.** O provider de web identity do botocore pinado não envia `DurationSeconds`, com ou sem `duration_seconds` no perfil (KI-30 §8.4, linhas 285-288, casos K-1, K-5 e K-6). O STS usa então o padrão de 3 600 s. Os perfis deste arquivo não têm `duration_seconds`.
- **Início.** A sessão começa na primeira requisição assinada da invocação, a `GetCallerIdentity` do preflight, que dispara a `AssumeRoleWithWebIdentity` (KI-30 §8.4, linha 289). Cada invocação abre a sua sessão, porque cada uma é um processo novo.
- **Limites.**
  - Cada passo de CLI tem `timeout-minutes: 50`, o máximo de ⌊(3 600 − 600) / 60⌋ (KI-30 §8.4, linha 291).
  - O passo começa antes da sessão, então contar a partir dele é conservador.
  - O job tem `timeout-minutes: 300`, acima da soma dos limites dos passos (271), para que o limite do job nunca encerre uma invocação antes do limite do passo.
- **O que não cobre.**
  - Um timeout é interrupção, com efeitos desconhecidos (KI-30 I-3). O limite do passo "mata o processo" (G01, `timeout-minutes` do passo).
  - Se a CLI, filha do shell, recebe o sinal antes da morte não está documentado: **[ND]** N-03 da KI-30.
  - Um limite menor que 50 nas leituras encurtaria a ocupação do grupo. Não foi adotado, porque o tempo de uma leitura sobre muitos objetos é **[ND]** até o primeiro run.

### 7.2 Um token por invocação

- **[REQ]** O arquivo efêmero tem o token OIDC do próprio job, com audience `sts.amazonaws.com`, fica em `RUNNER_TEMP` com modo `0600` e fica fora de logs e artifacts (CL-09 §3.4, linha 169).
- **No workflow.** `oidc_token.py` segue o método documentado (G03, "Methods for requesting the OIDC token") e a mesma forma do `actions/toolkit` (T01):
  - pede o token com `ACTIONS_ID_TOKEN_REQUEST_URL`, `&audience=sts.amazonaws.com` e o portador de `ACTIONS_ID_TOKEN_REQUEST_TOKEN`;
  - lê o campo `value`;
  - registra a máscara do token (G05, `add-mask`), como o `setSecret` do toolkit;
  - grava o token num arquivo novo (`O_EXCL`, `O_NOFOLLOW`, `0600`), dentro de um diretório `0700`;
  - repete o pedido, com um pedido novo, só em falha transitória (HTTP 408, 425, 429, 500, 502, 503 ou 504, erro de rede ou timeout): até 3 pedidos, com pausa de 2 s e de 6 s (ou o `Retry-After` em segundos inteiros, no máximo 10 s). Qualquer outro erro, e a última falha transitória, encerra o passo com a mensagem do tipo e do status HTTP (`HTTPError 503 after 3 attempts`), sem token, URL nem cabeçalho (#138). O que o cliente repete não muda o atestado: o passo continua falhando fechado.
- **Sem quebra de linha final.** O botocore lê o arquivo inteiro e o envia como `WebIdentityToken` (B03, `FileWebIdentityTokenLoader`). Uma quebra de linha iria junto.
- **Por que um token por invocação.** O botocore relê o arquivo a cada busca de credencial: na primeira requisição assinada e em cada renovação (B02, `AssumeRoleWithWebIdentityCredentialFetcher`; B03). Um token pedido uma vez para as quatro invocações poderia vencer antes da terceira. O prazo do token é o `exp` do JWT (G03); o valor não foi lido, **[ND]**, e o desenho não depende dele, desde que seja maior que os segundos entre o pedido e a primeira requisição assinada.
- **Renovação.** Entre 15 e 10 minutos do fim da sessão, o botocore tenta renovar, e uma falha é ignorada (CL-09 §10.4). Com o limite de 50 minutos, a invocação acaba antes da janela em que a falha de renovação se propaga.
- **Descarte.** O token é apagado logo depois da invocação, e o `RUNNER_TEMP` é esvaziado no início e no fim de cada job (G04).
- **O que não cobre.**
  - Um passo morto por timeout não apaga o arquivo; resta o esvaziamento do fim do job.
  - Entre o pedido e o descarte, qualquer processo do job lê o arquivo. Só os passos deste arquivo rodam nesse intervalo.
  - Em runner próprio, um usuário sem permissão de apagar deixaria o arquivo (G04). Este job usa runner hospedado.

## 8. Vínculo de ambiente (lição 8)

Toda leitura e toda escrita se ligam a DEV, e cada vínculo diz como é conferido:

| Leitura ou escrita | Vínculo | Como é conferido |
| --- | --- | --- |
| identidade AWS | conta e role da configuração | preflight `MATCH` (CL-09 §5.2) e `provenance.operator` igual à sessão da invocação |
| conta e região | DEV, `us-east-1` | a tabela fixa (conta, região) da CLI recusa a divergência com saída 2 (CL-09 §3.2, O-12); a região é literal no arquivo |
| bucket de registros | a conta DEV | as chamadas de configuração do bucket levam `ExpectedBucketOwner` igual à conta (CL-09 §4.3); um bucket de outra conta não dá `gates.passed` `true` |
| comandos | `--env DEV` em toda invocação | `environment` e `plan.environment` `DEV` em cada relatório |
| políticas | `policies/` do commit autorizado | `provenance.policies` igual aos SHA-256 dos arquivos do checkout, sem arquivo a mais nem a menos |
| configuração | o registro da janela | SHA-256 da configuração igual ao `config_sha256` do disparo, antes do primeiro token, e de novo em cada relatório |
| executor | o commit autorizado | `GITHUB_SHA`, checkout e `HEAD` iguais ao SHA do disparo; versão e revisão no `--version` e em `executor.revision` (CL-17) |
| run | este run e este attempt | `op_id` e nome de sessão com o run e o attempt; `exit_code` igual à saída do processo |
| escrita | `v2/DEV/*` e o `stable` dos `image-base-*` | a do `promote` (CL-09 §10.1, linha 844); o arquivo não escreve em outro lugar |

A admissão do `op_id` lê também as chaves `v2/HOM/*` **do bucket DEV** (CL-09 §10.4, linha 869). É leitura do bucket DEV, não de HOM.

## 9. Janela e autorização

- **[REQ]** Nenhuma escrita AWS sem autorização específica do owner. Cada janela diz quem executa, com qual identidade, sobre quais recursos e quais escritas (acordo §11). A CL-09 §10 define o registro, a invocação única e o GO/NO_GO; a autorização de cada janela é do owner (CL-09 §10.5).
- **O registro da janela dá ao disparo:**
  - o SHA autorizado (`sha`);
  - a release (`release`);
  - o identificador (`window`, igual a `authorized_window`);
  - o SHA-256 da configuração (`config_sha256`, §11).

  O operador anota no registro o run, o attempt, o `op_id` e o nome de sessão de cada invocação (KI-30 §7.2).

**O protocolo G1 da KI-30, passo a passo:**

| Passo da KI-30 | Neste workflow |
| --- | --- |
| P-3 | um job com `id-token: write` e o grupo literal; `cancel-in-progress` falso; nenhum passo AWS depois da CLI com `always()` ou `cancelled()`: o único `always()` é o upload, que não chama a AWS; nenhum Environment; `timeout-minutes` 50 nos passos da CLI |
| P-4, A-1, A-2 | fora do arquivo: leituras do Conductor, declaração e congelamento pelo owner |
| A-3, A-4 | passos 8 a 10 (§4.2) |
| X-1 | cada invocação começa só depois da saída da anterior, no mesmo job |
| X-2 | §5.3 |
| X-3 | o passo 12 é o `inspect` depois do `promote`; a leitura independente é da KI-32 (abaixo) |
| I-1 a I-4 | §5.2 e §7.1; depois de uma interrupção, o próximo disparo começa por um `inspect`, que dá NO_GO enquanto houver pendência |
| F-1 | o passo 12 |
| F-2 | não coberto (§14) |
| F-3 a F-7 | Conductor, KI-32 e owner |

- **KI-31, operação 14.** A janela da CLI é um job do repositório V2 numa branch `refs/heads/*`, com a operator por web identity. O SHA e o workflow são procedência, não autorização (KI-31, linhas 54 e 62). O nome de sessão proposto aqui é `github-r<run>-a<attempt>-<n>-<comando>` (D-KI21-2, §16).
- **KI-32.**
  - Este workflow é o escritor. Os relatórios e o log dele são o relato do escritor, insumo e não prova: nenhum sucesso deriva só do log do próprio escritor (KI-32, linhas 50, 103 e 163).
  - O `inspect` de encerramento usa a mesma identidade do escritor. Também não é leitura independente.
  - O coletor operacional e o conferente da R2 são papéis distintos, com identidade e janela a autorizar (KI-32, linhas 108-118), e são da fatia 2.
  - As saídas brutas ficam fora do Git, e o que vai a um Issue é citado só por SHA-256, sem caminho, ID de conta, ARN ou nome de role ou bucket (KI-32, linha 132).

## 10. O que a trust permite (CL-10 §4.6)

- **[REQ]** A trust da operator é só GitHub OIDC, `sts:AssumeRoleWithWebIdentity`, audience `sts.amazonaws.com` e `sub` `StringLike` com os IDs fixos do owner e do repositório e `ref:refs/heads/*`.
- Qualquer job cujo contexto OIDC seja uma branch do repositório pode pedir a role, qualquer que seja o arquivo de workflow. A trust não impõe `job_workflow_ref`, Environment nem nome de sessão (CL-10 §4.6, linhas 487-489).
- **Consequências para este arquivo.**
  - Ele não restringe quem pede a role: só se restringe a si mesmo.
  - Um disparo numa tag dá outro `sub` (G03, "Filtering for a specific tag"), e a trust recusa; o passo 2 recusa antes.
  - Um job com Environment também recebe outro `sub` (G03, "Filtering for a specific environment"), e por isso o job não tem Environment.
  - Publicado no `develop`, o arquivo pode ser disparado por quem tem permissão de Actions. O disparo pela interface exige o arquivo na branch padrão; depois do primeiro run, a API dispara em qualquer branch (G06, `workflow_dispatch`).
  - Qualquer branch com outro workflow pede a mesma role: a restrição é organizacional (§5.4).
- **Permissões.** As da única inline da CL-10 §4.7 (linhas 493-546). O `promote` grava estados, recibos e eventos em `v2/DEV/*` e o `stable` dos `image-base-*`.

## 11. Configuração e variáveis do repositório

**Leitura atual do protótipo: três variáveis de repositório**, não de Environment. A D-KI21-1 continua aberta entre (a), repository variables, e (c), arquivo versionado; a resolução do ARN a partir do nome da role também continua com o owner.

| Variável | Conteúdo | Forma conferida |
| --- | --- | --- |
| `FACTORY_V2_DEV_ACCOUNT` | a conta DEV | 12 dígitos |
| `FACTORY_V2_DEV_OPERATOR_ROLE_ARN` | o ARN da role operator externa | ARN de role IAM sem caminho, na conta acima |
| `FACTORY_V2_DEV_RECORDS_BUCKET` | o bucket de registros DEV | a regra de nome da CL-09 §3.2 |

- Criá-las é mudança de Settings: decisão e execução do owner, fora desta fatia. Sem elas, o passo 8 para o job antes do primeiro token.
- O mesmo passo confere as formas da CL-09 §3.2 e a conta do ARN. A CLI valida de novo e compara conta e região com a tabela fixa.
- As variáveis chegam só ao passo 8. Depois de conferir as formas, o passo registra as máscaras da conta, do ARN, do nome da role e do bucket (G05, `add-mask`). Elas atuam a partir do registro, sem ocultar retroativamente o cabeçalho. A conferência do formato vem antes de qualquer escrita no log, por proteção contra injeção: um valor com quebra de linha levaria um comando de workflow ao log; as mensagens de erro não repetem valores.
- **O que não cobre.**
  - O cabeçalho do passo 8 pode mostrar os identificadores de configuração antes da máscara; essa presença, por si, não caracteriza vazamento de credencial.
  - O relatório tem a configuração completa (CL-09 §9.2).
  - A sugestão de usar Secrets para manter esses identificadores fora de todo log foi retirada pelo owner em 2026-11-05, conforme a nota abaixo.

**Retificação documental (owner, 2026-11-05).** A [decisão sobre identificadores e credenciais](https://github.com/alric-corp/alric-containers-image-base-v2/issues/9#issuecomment-6664405295), [aplicada à KI-21](https://github.com/alric-corp/alric-containers-image-base-v2/issues/36#issuecomment-6664411637), distingue conta, região, nome/ARN da role e bucket como configuração. A retirada refere-se à proposta de migrá-los para Secrets por causa do log; não é uma proibição geral do serviço Secrets. O protótipo já lê repository variables, e a recomendação original do autor pela alternativa (a) não é escolha do owner. Esta retificação não implementa outro canal de configuração.

Tokens OIDC e seus arquivos, credenciais temporárias, chaves de acesso, session tokens, senhas e chaves privadas continuam protegidos: nunca aparecem em log, relatório, artifact ou evidência. Relatórios, artifacts e evidências que saem do job, inclusive para compartilhamento externo, continuam sujeitos a saneamento: identificadores viram marcadores fixos, e um relatório com resíduo não é gravado. Esse requisito não autoriza divulgar informação corporativa fora do ambiente permitido. Registrá-lo aqui não demonstra que todos os caminhos do workflow já o satisfazem nem altera a CL-09 ou a O-6.

- **Arquivo da configuração.**
  - **[DEC]** O-6 da CL-09 continua do owner. O arquivo pressupõe a opção (a): a configuração fica fora do repositório, com o digest no registro.
  - A opção (b), um arquivo versionado, poria a conta, o ARN e o bucket no repositório, contra a regra desta fatia, e trocaria o passo 8 por uma leitura do arquivo com o mesmo digest.
- **Os bytes do arquivo** são exatamente os do modelo abaixo, com `${account}`, `${role_arn}` e `${bucket}` trocados pelos valores das variáveis e `${DISPATCH_WINDOW}` pela janela.
  - O arquivo termina com uma quebra de linha depois da última linha. O `policies_dir` é relativo ao arquivo (CL-09 §3.2), e a cópia de `policies/` fica ao lado dele, então os bytes não dependem do caminho do runner.
  - O operador calcula o SHA-256 desses bytes para o registro da janela.
  - Os seis Sids são os statements `Deny` de `infra/dev/tests/expected/records-bucket-policy.json`, na mesma ordem (CL-09 §3.4).
  - O teste da entrega compara este bloco com o do workflow.

<!-- modelo da configuração operacional: os mesmos bytes do workflow -->
```toml
# Factory Distroless V2: operational configuration (CL-09, schema_version 1), promote-dev.yml.
schema_version = 1

[environments.DEV]
account = "${account}"
region = "us-east-1"
profile = "factory-v2-dev-operator"
role_arn = "${role_arn}"
policies_dir = "policies"
clock = "system"
authorized_window = "${DISPATCH_WINDOW}"

[environments.DEV.records]
bucket = "${bucket}"
base_prefix = ""
policy_deny_sids = ["DenyInsecureTransport", "DenyUnconditionalRecordWrite",
                    "DenyRecordWriteWithOtherCondition", "DenyRecordDeletion",
                    "DenyVersioningChange", "DenyLifecycleConfiguration"]

[environments.DEV.registry]
repository_prefix = "image-base-"
```

- **Perfis.** Um perfil por invocação, sempre com o nome `factory-v2-dev-operator`, num arquivo próprio apontado por `AWS_CONFIG_FILE`: `role_arn`, `web_identity_token_file` da invocação, `role_session_name` e `region` (CL-09 §3.4). Nenhum `source_profile`. Os perfis ficam fora da configuração, então o nome de sessão não muda o `config_sha256`.

## 12. Artifacts e logs (RD-09, pendente)

- O passo 14 sobe `reports/` como o artifact `factory-v2-dev-promote-reports-r<run>-a<attempt>`. A pasta tem:
  - o relatório JSON, a saída de erro e o código de saída de cada invocação;
  - o resultado de cada conferência.

  Não sobe `identity/`, onde estão os tokens e os perfis.
- **Prazo: `retention-days: 90`, marcado `PENDING RD-09` no arquivo.** É a retenção atual do repositório (90, máximo 90, §2.4), não uma escolha. O upload aceita de 1 a 90, e 0 é a retenção padrão (U01).
- **RD-09 da KI-41** (RT-11 e RD-09; aberta no #36):

| Opção | O que muda neste arquivo |
| --- | --- |
| (a) política versionada com ⟨RD-09⟩ dias por prefixo, e lint, mantendo a configuração do repositório | `retention-days` passa a ⟨RD-09⟩ para o prefixo `factory-v2-dev-promote-reports-`, e um lint offline compara o arquivo com a política (EM-05) |
| (b) a mesma política e a configuração do repositório em ⟨RD-09⟩ dias | o mesmo valor no arquivo e uma mudança de Settings do owner. Com a configuração abaixo de 90, um `retention-days` maior deixa de valer como escrito: o máximo passa a ser o do repositório (U01) |

- A EM-05 (o arquivo da política e o lint) não é desta fatia: nenhum caminho fora dos três arquivos foi autorizado.
- **Logs.** A retenção é a do repositório; o arquivo não a controla, e a RD-09 também a cobre.
- **O que vai ao log.**
  - O log recebe o resumo de cada conferência: modo, saída, `outcome`, `preflight.result`, `plan.status`, `gates.passed`, SHA-256 do relatório e nomes das conferências que falharam.
  - Não vai ao log o relatório nem a saída de erro da CLI, que pode ter um traceback.
- **Tokens.** O artifact nunca tem token: o relatório não tem token por contrato (CL-09 §9.3), e a pasta enviada não tem os arquivos de token. **[PREM]** Se um defeito da CLI imprimisse uma credencial na saída de erro, o arquivo iria ao artifact sem máscara, porque a máscara vale só para o log.
- **Auditoria.** O que a auditoria exigir além do prazo do artifact vai para os registros create-once, não fica só no artifact (KI-41, RT-11).

## 13. Instalação da CLI (CL-17 e KI-16)

- **Definido sem a KI-16, e presente no arquivo:**
  - o SHA completo por parâmetro explícito (`sha`, CL-17 §5, passo 1);
  - o checkout destacado desse commit, conferido (passo 2);
  - a execução fora da raiz do repositório (passo 4).
  - **Leituras do §3.2.8, contra a requisição `P+g<S>`**, com `P` `0.1.0.dev0` e `S` o SHA:
    - a leitura 1 (a versão instalada, V-a e R-c);
    - a leitura 2 (o `--version`, V-b e R-a para `S2`);
    - a leitura 3 em cada relatório (`executor.revision`, R-b).
- **O que a KI-16 completa (fatia 2):**
  - o build que valida e embute a revisão (§4.1) e a instalação do artefato local em `$RUNNER_TEMP/factory-v2/venv`, sem índice de pacotes para a Factory (§5, passos 3 e 4);
  - a fonte da revisão `S1` nos metadados instalados, para R-a completa;
  - as ferramentas de build pinadas e a origem das dependências do extra `aws`;
  - a forma exata da saída do `--version`. O arquivo espera a forma recomendada `distroless-factory <versão> (git <SHA>)`, que o `--version` da CLI integrada imprime; qualquer outra forma é recusada.
- **Instalação pinada.** O passo 6 faz o build pinado e a instalação local; a recusa do build (CL-17 §4.1) para o job antes de qualquer token.
- **Mecanismo e limite.**
  - O mesmo passo impede que o job peça um token com uma CLI que não é a do commit autorizado.
  - Não impede uma cópia alterada em outra branch (§10).
- Na base, a CLI não tem `plan`, `promote` nem `reconcile`: a CO-07 os traz. Mesmo instalada, a composição recusa o modo AWS até a CL-12, a CL-13 e a CL-14 (CL-09 §4.2, passo 4).

## 14. O que o workflow não cobre

- os itens 1 e 2 do GO/NO_GO (registro completo; 15 minutos de versionamento), que ficam com o operador;
- o `inspect` com `--operation` do F-2 e do I-3, porque a CLI recusa `--operation` igual a `--op-id`, e o `op_id` do run é o do `promote`. Uma nova invocação de leitura, com `op_id` próprio, faz isso. **[DEC]** proposta D-KI21-4 (§16);
- as entradas do inventário da KI-30 fora do grupo (§5.4) e qualquer exclusão técnica de escritores: lease e fencing seguem OPEN (CL-09 §10.4);
- a leitura independente da R2, que é da KI-32 e da fatia 2 (§9);
- as actions do job com as variáveis de pedido do token no ambiente (§4.1);
- o tempo do job em fila, que não conta no limite;
- HOM, recovery, `repair`, cron, build e publicação.

## 15. O que a fatia 2 traz

- a instalação pinada da KI-16 no passo 6, com a leitura `S1`;
- a CO-07 integrada, com `plan`, `promote` e `reconcile`, e os backends da CL-12, da CL-13 e da CL-14;
- as variáveis do §11 criadas pelo owner, e o arquivo publicado por decisão dele;
- a decisão da RD-09, o `retention-days` final e a EM-05;
- o primeiro run numa janela autorizada (critério 3), com o protocolo da KI-30;
- a demonstração R2 (critério 4), com o coletor e o conferente da KI-32;
- as respostas das pendências N-01 e N-03 da KI-30 e a releitura da documentação do §2.3.

## 16. Decisões e propostas

| ID | Pergunta | Opções | Recomendação | Decide |
| --- | --- | --- | --- | --- |
| D-KI21-1 | De onde vêm a conta, o ARN e o bucket | (a) três variáveis de repositório (§11); (c) arquivo versionado (O-6 b) | (a), recomendação original do autor, sem escolha do owner; máscara limitada ao alcance do §11. A alternativa (b) foi retirada pela decisão de 2026-11-05 citada no §11 | owner |
| D-KI21-2 | Forma do nome de sessão | (a) `github-r<run>-a<attempt>-<n>-<comando>`, um por invocação; (b) um nome por run | (a): cada invocação emite uma sessão nova, e o F-6 da KI-30 casa cada `AssumeRoleWithWebIdentity` com uma invocação | owner, com a KI-30 |
| D-KI21-3 | Nome do grupo | o literal `factory-v2-destination-DEV`, e `factory-v2-destination-HOM` depois | fixar e citar nos workflows futuros | owner |
| D-KI21-4 | `inspect` com `--operation` (F-2, I-3) | (a) um modo só de leitura neste arquivo, no mesmo grupo, com `--operation`; (b) um workflow próprio de leitura; (c) fora do Actions, com outra identidade | (a) ou (b), na fatia 2; (c) não tem identidade autorizada para ler pela CLI | owner |
| D-KI21-5 | Atestação do disparo manual | (a) o evento `workflow_dispatch` (o que o arquivo faz); (b) (a) e recusa de `--resume` quando o ator que disparou é um bot | (b) é barata e fecha o caso do `GITHUB_TOKEN`; nenhuma das duas distingue um token pessoal | owner |
| D-KI21-6 | Item 3 do GO/NO_GO | (a) `inspect` com 0, mais estrito (o que o arquivo faz); (b) pendências listadas no registro, recebidas pelo disparo | (a) até haver um caso real de pendência aceita | owner |
| RD-09 | Retenção dos artifacts e logs | §12 | (a) da KI-41 | owner |

## 17. Validação estática

Sem executar o workflow e sem rede, salvo os GET do §2. As saídas reais estão no pacote da entrega.

- **`actionlint` 1.7.12, com `shellcheck` 0.11.0**, nos scripts dos passos: 0 erros. A versão do `actionlint` não conhece a chave `queue` do `concurrency`: com ela, a única mensagem é "unexpected key". Por isso o arquivo usa o padrão documentado (§5.2).
- **Os dois auxiliares Python** extraídos do arquivo compilam em 3.12 e 3.15.
- **O teste `tests/contracts/test_promote_dev_workflow.py`**, só biblioteca padrão:
  - lê o workflow com um leitor do subconjunto de YAML que o arquivo usa, que recusa o que não conhece;
  - confere os critérios 1, 2 e 5, os pinos, a ordem, os limites de tempo, os argumentos de cada invocação e o modelo da configuração;
  - roda `oidc_token.py` e `check_report.py` sobre entradas sintéticas, com um caso por desvio de cada conferência do GO/NO_GO.
- **O mesmo leitor**, comparado com o PyYAML no pacote, dá a mesma estrutura.
- **As contraprovas do pacote** são mutantes do workflow, um por regra, cada um recusado pelo teste.
- **A suíte do repositório:** sem mudança fora do teste novo, em Python 3.12 e 3.15, com instalação editável e normal.
