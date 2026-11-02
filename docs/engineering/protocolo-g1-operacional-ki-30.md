# Protocolo do G1 operacional por destino e janela (KI-30)

| Informação | Valor |
| --- | --- |
| Data | 2026-11-02 |
| Tarefa | KI-30, [Issue #45](https://github.com/alric-corp/alric-containers-image-base-v2/issues/45), entrada da [KI-21](https://github.com/alric-corp/alric-containers-image-base-v2/issues/36) |
| Pedido | [`IMPLEMENTATION_REQUEST`](https://github.com/alric-corp/alric-containers-image-base-v2/issues/45#issuecomment-6565479180) do Kiro Conductor, de 2026-11-01T23:26:44Z; SHA-256 do corpo `c10e447f16dafb5e2936ed4cd462d9503ad38864c64733c32c038a8095105772` |
| Correção | [`IMPLEMENTATION_REQUEST`](https://github.com/alric-corp/alric-containers-image-base-v2/issues/45#issuecomment-6581278571) da correção, de 2026-11-02T15:39:33Z; SHA-256 do corpo `4b047a90ad04504324f6303ab30dda4d15e343a758beba836d91308e08556920`. Corrige o F1 e as observações O1 e O2 do [`REVIEW_RESULT`](https://github.com/alric-corp/alric-containers-image-base-v2/issues/45#issuecomment-6570912072) do Codex sobre `ce50087593aad5e16b780a5fe8d077ef0f936b11`: a E-04 vira E-04a e E-04b (§5.1), com o efeito no §6.2, no A-2, no F-6, no §9, no §12, no §14 e no §15; a duração efetiva da sessão (§8.4, G-04); e a retirada do Deny da D-KI30-1 (§13). As fontes novas estão no §2.2 e no §2.3 |
| Estado | **PROPOSTA documental e offline.** Nada aqui está implementado, habilitado ou validado na AWS ou no GitHub Actions. Nenhuma janela foi aberta. Lease e fencing continuam OPEN |
| Base | `8ed37a731d9bf4257699c621891573ee7b99d45c` (`develop` local, aceite técnico do owner; não está no remoto) |
| Autor | Claude Code. Revisão independente: Codex. Aceite: owner, depois do PASS |
| Arquivo | só este: criado em `ce50087`, alterado só pela correção |

## 1. Objetivo e limites

O G1 exige que nenhum outro escritor altere estados, `stable` ou recibos do destino durante a seção crítica, e diz que a parte fora da trava do Actions é organizacional {CL05:203-208}. Este documento define essa parte: quem pode escrever em cada destino, o que o concurrency do Actions cobre e o que não cobre, a seção crítica, e o protocolo de abertura, interrupção e encerramento de cada janela, com o checklist e a simulação de duas entradas concorrentes pedidos no §9 do #45.

Fora deste documento, pelo pedido e pelo §5 do #45:
- implementar trava, lease, fencing ou workflow; habilitar workflow ou cron; executar qualquer coisa no GitHub Actions ou na AWS;
- definir as identidades e janelas da [KI-31](https://github.com/alric-corp/alric-containers-image-base-v2/issues/46) ou o protocolo de evidência da [KI-32](https://github.com/alric-corp/alric-containers-image-base-v2/issues/47); este documento só diz o que cada uma precisa entregar ao G1;
- mudar contrato, roadmap, acordo, `src/`, `tests/`, `.github/`, trust ou Settings;
- tratar um booleano, um documento ou este protocolo como prova de exclusão {CL05:209}.

## 2. Marcas, fontes e leituras

### 2.1 Marcas

Cada afirmação normativa leva uma marca:
- **[REQ]** requisito contratado, com a fonte;
- **[PROP]** proposta deste autor, que só vale depois do aceite;
- **[PREM]** premissa, com o que a confirmaria;
- **[ND]** dado indisponível, com quem o confirma;
- **[DEC]** decisão do owner: existente (DEC do levantamento ou decisão de contrato), ou nova e marcada como proposta.

### 2.2 Objetos Git citados

`{ALIAS:n}` aponta a linha `n` do objeto abaixo; `{ALIAS:a-b}`, o intervalo.

| Alias | Objeto | Estado declarado |
| --- | --- | --- |
| `CL05` | `8ed37a731d9bf4257699c621891573ee7b99d45c:docs/engineering/contrato-casos-de-uso-cl-05.md` | contrato na base |
| `CL09` | `8ed37a731d9bf4257699c621891573ee7b99d45c:docs/engineering/contrato-composicao-cli-cl-09.md` | contrato na base; CO-07 não integrada |
| `CL10` | `8ed37a731d9bf4257699c621891573ee7b99d45c:docs/engineering/contrato-ambiente-aws-cl-10.md` | contrato na base; fundação DEV não aplicada |
| `RM` | `8ed37a731d9bf4257699c621891573ee7b99d45c:docs/engineering/roadmap-v2.md` | roadmap na base |
| `AC` | `8ed37a731d9bf4257699c621891573ee7b99d45c:docs/engineering/acordo-de-trabalho.md` | acordo na base |
| `UC` | `8ed37a731d9bf4257699c621891573ee7b99d45c:src/distroless_factory/lifecycle/usecases.py` | código na base |
| `ST` | `8ed37a731d9bf4257699c621891573ee7b99d45c:src/distroless_factory/adapters/s3_states.py` | código na base |
| `PY` | `8ed37a731d9bf4257699c621891573ee7b99d45c:pyproject.toml` | pins das dependências na base |
| `LEV` | `decisoes-pendentes.md` do levantamento `backlog-v2-20261031T0338Z`, SHA-256 `92506caf115f95b7ce6e5b63df32ac77462a8a124fc29389f7b5efe4acc6d888` | levantamento entregue; não é objeto Git |

Os links relativos deste documento apontam para arquivos da base: [`contrato-casos-de-uso-cl-05.md`](contrato-casos-de-uso-cl-05.md), [`contrato-composicao-cli-cl-09.md`](contrato-composicao-cli-cl-09.md), [`contrato-ambiente-aws-cl-10.md`](contrato-ambiente-aws-cl-10.md), [`roadmap-v2.md`](roadmap-v2.md) e [`acordo-de-trabalho.md`](acordo-de-trabalho.md).

### 2.3 Documentação oficial consultada

As cópias estão no pacote de evidências da entrega, com o SHA-256 abaixo. Nada foi reproduzido em GitHub Actions ou na AWS: o pedido proíbe executar workflows e chamar a AWS.

| ID | Página | Consulta (UTC) | SHA-256 da cópia |
| --- | --- | --- | --- |
| D01 | <https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax> | 2026-11-02T02:30:35Z | `68e7ff9789d4afd38f900bd6eb5946992ae14532ae0f90cabca0dbfb84d9b6bc` |
| D02 | <https://docs.github.com/en/actions/how-tos/write-workflows/choose-when-workflows-run/control-workflow-concurrency> | 2026-11-02T02:30:35Z | `d85dbb5631a3b2f80f2a68118c1980781ff5f67e844fce2c17302db2d3765c27` |
| D03 | <https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-cancellation> | 2026-11-02T02:30:35Z | `df0f4a802664d31781132eca2008790b5c1d97421174f1706236a318ccab9a86` |
| D04 | <https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows> | 2026-11-02T02:31:25Z | `5a5687c7eda6b1bb4766c8c0121d1823ebafd6083227f93da757e29f1a9be754` |
| D05 | <https://docs.github.com/en/actions/reference/security/oidc> | 2026-11-02T02:30:35Z | `c023c4d4af1e5c74302965ee106c167879e777f3b5ba259506b14dca90cad637` |
| D06 | <https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRoleWithWebIdentity.html> | 2026-11-02T02:31:25Z | `a08888ce4d86adf2afa428d4ed10a04c483bb746d9d0bfb6a2cb2bf14126d27c` |
| D07 | <https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_revoke-sessions.html> | 2026-11-02T02:31:25Z | `3d69bb6c5e56a896b9af1fdabca84cdc3bea22bf4996cd341d7e273e925251a5` |
| D08 | <https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html> | 2026-11-02T02:33:32Z | `5a167ea9a391b2d6def6e10c3f5ae3021eb05549653b0d148632c3fa4274f03d` |
| D09 | <https://docs.aws.amazon.com/awscloudtrail/latest/userguide/view-cloudtrail-events.html> | 2026-11-02T02:33:32Z | `d0b1ba57630c7c7f2757bad8ad3e0f2cf1ae3332439a40a116cb9caa4dc17ec7` |
| D10 | <https://docs.aws.amazon.com/AmazonECR/latest/userguide/LifecyclePolicies.html> | 2026-11-02T02:33:32Z | `b8638874417c53c89191e77081c153bbae148541c1e39f594f7176779a28160d` |
| D11 | <https://docs.aws.amazon.com/awscloudtrail/latest/userguide/logging-data-events-with-cloudtrail.html> | 2026-11-02T02:45:05Z | `b396a444550db04aba6d7f31c571740e16e119643f92f1b8300cbe64c8c64cac` |
| D12 | <https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies.html> | 2026-11-02T19:21:24Z | `fc5ed144e545a819ed2b5fd6b298278f59c95ed6aa2f3e39e6ae05f3cd69a290` |
| D13 | <https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_temp_control-access_disable-perms.html> | 2026-11-02T19:21:25Z | `7acb24a7deec23c455da22beb29af6eb88296c25189a0f79df48e85da5c21544` |
| D14 | <https://docs.aws.amazon.com/STS/latest/APIReference/API_GetCallerIdentity.html> | 2026-11-02T19:24:53Z | `785e3d33d5f3e276ade2758add9fe4fcbf29040a6ea3b407abdfab2e79afe926` |

Na correção, D06 e D07 foram baixadas de novo às 19:21:24Z de 2026-11-02, com os mesmos bytes das cópias acima. O comportamento do botocore pinado {PY:17} vem de uma sonda offline do autor, no pacote: `sondar_credenciais.py`, com identidades sintéticas, respostas em memória e nenhuma rede.

### 2.4 Leituras do GitHub (só GET)

| ID | Leitura | Instante (UTC) | Resultado |
| --- | --- | --- | --- |
| L-01 | `GET /repos/{repo}/actions/workflows` | 2026-11-02T02:33:58Z | um workflow, o `dynamic/dependabot/update-graph` gerido pelo GitHub; nenhum arquivo em `.github/workflows` |
| L-02 | `GET /repos/{repo}/actions/runs` | 2026-11-02T02:33:59Z | um run, desse workflow dinâmico, no `develop`, concluído em 2026-10-31 |
| L-03 | `GET /repos/{repo}/branches` | 2026-11-02T02:33:59Z | uma branch, `develop`, em `c9111d9`, sem proteção |
| L-04 | `GET /repos/{repo}` | 2026-11-02T02:34:00Z | repositório privado; branch padrão `develop` |
| L-05 | `GET /repos/{repo}/actions/permissions` | 2026-11-02T02:34:00Z | Actions habilitado, `allowed_actions` = `all` |
| L-06 | `GET /repos/{repo}/environments` | 2026-11-02T02:34:01Z | 0 Environments |
| L-07 | `GET /user` | 2026-11-02T02:40:41Z | a sessão de leitura autentica como a conta do owner |
| L-08 | `GET /repos/{repo}/collaborators` | 2026-11-02T02:40:42Z | um colaborador, a mesma conta, com papel `admin` |
| L-09 | `GET /repos/{repo}/actions/oidc/customization/sub` | 2026-11-02T02:40:42Z | `use_default` e `use_immutable_subject` verdadeiros; prefixo igual ao da trust {CL10:479} |
| L-10, L-11 | `GET /repos/{repo}/actions/runs?status=in_progress` e `?status=queued` | 2026-11-02T02:40:42Z | 0 e 0 |
| L-12 | `GET /repos/{repo}/rulesets` | 2026-11-02T02:40:43Z | lista vazia |

`{repo}` é `alric-corp/alric-containers-image-base-v2`. Cada leitura descreve o estado naquele instante; nenhuma vale como estado de uma janela futura.

## 3. O que o G1 exige hoje (requisitos contratados)

1. **[REQ]** O responsável é o executor confiável, o ponto de entrada da V2, não o caso de uso. Do replanejamento ao último estado, ele garante que nenhum outro escritor altera estados, `stable` ou recibos do ambiente: roda dentro da trava global do destino, com a identidade de execução da V2; os escritores da V1 estão suspensos; nenhuma outra credencial de escrita está em uso {CL05:203-207}.
2. **[REQ]** A trava do Actions não exclui escritores fora dela; essa parte é organizacional {CL05:208}. Nenhum tipo, documento ou booleano prova exclusão {CL05:209}.
3. **[REQ]** Sem lease nem fencing, o caso de uso não detecta a perda da trava; um run cancelado deixa holds {CL05:210}. Nenhuma execução real antes de a exclusão operacional estar definida {CL05:211}.
4. **[REQ]** Trava global por destino, em DEV e em HOM, sem lease nem fencing novo {CL05:29}. M2-08: janela com sessão nomeada e invocação única no Actions, com concurrency group por destino; pronto quando o "G1 operacional registrado para a janela" {RM:88}. R6 inclui a trava por destino {RM:23}.
5. **[REQ]** A janela é um registro escrito pelo owner, com identificador, ambiente, operador e sessão, perfil e role, executor, configuração, sequência autorizada, início e fim, e a regra de parada {CL09:834-846}.
6. **[REQ]** No máximo uma invocação da CLI por vez contra o destino, e nenhuma em paralelo com uma escrita; cada escrita começa depois de observado o código de saída da anterior, pela mesma sessão nomeada; a conferência de `--window` é trava contra engano, não exclusão {CL09:850-852}.
7. **[REQ]** GO/NO_GO antes da primeira escrita, e `inspect` e leitura independente depois do `promote` {CL09:856-862}. Sem trava técnica, a detecção de outro escritor é só indireta {CL09:866}.
8. **[REQ]** A trust da operator aceita qualquer job de qualquer branch do repositório V2, e dela não se infere exclusão de escritores {CL10:489}. O risco é registrado no roadmap {RM:209}.
9. **[REQ]** O workflow da KI-21 tem concurrency por destino, "sem cancelamento" ([#36, §7, critério 2](https://github.com/alric-corp/alric-containers-image-base-v2/issues/36)).

## 4. Destinos

O G1 protege estados, `stable` e recibos {CL05:204}. A sequência autorizada da janela inclui também os eventos de evidência {CL09:844}. Este documento chama de **conjunto protegido** esses quatro tipos de objeto, num destino.

| Destino | Conta, região | Conjunto protegido | Situação na base |
| --- | --- | --- | --- |
| DEV | `712107929769`, `us-east-1` | `v2/DEV/state/*`, `v2/DEV/receipts/*` e `v2/DEV/evidence/*` no bucket `712107929769-distroless-v2-records-dev`; a tag `stable` dos repositórios `image-base-*` {CL10:516-533} | recursos especificados, não aplicados {RM:42} |
| HOM | `248908662184`, `sa-east-1` | **[ND]** nomes, prefixos e identidades; o ambiente HOM é da M3-13, e a execução HOM, da M2-06 {RM:86} {RM:109} | não existe |
| recovery | o destino que recupera | **[REQ]** o `PlanRecovery` recebe `environment` e trabalha sobre a release inteira {CL05:98}; ele é [A] {CL05:66}, e a CLI recusa `recover` {CL09:555} | não existe |

**[PROP]** Recovery não é um destino próprio. É uma entrada escritora no destino que recupera, e por isso entra no mesmo inventário, na mesma trava e no mesmo protocolo desse destino.

## 5. Inventário das entradas escritoras e das credenciais

### 5.1 DEV

"Pode escrever" diz o que a credencial alcança no conjunto protegido do DEV, não o que um contrato autoriza. "Concurrency" diz se o concurrency group do Actions alcança a entrada.

| ID | Entrada | Identidade | Pode escrever | Concurrency | Situação |
| --- | --- | --- | --- | --- | --- |
| E-01 | job **participante**: o job do workflow DEV da KI-21 cujo arquivo, no SHA executado, declara o grupo do destino | operator `itau-github-repo-factory-distroless-v2` por `AssumeRoleWithWebIdentity` {CL10:461-485} | estados, recibos e eventos em `v2/DEV/*` {CL10:516-521}; `PutImage`, inclusive da tag `stable`, nos `image-base-*` {CL10:524-533} {CL10:1536} | sim | **[ND]** o workflow não existe (L-01) |
| E-02 | qualquer outro job de qualquer branch do repositório V2 que peça o token OIDC e assuma a operator | a mesma operator; o `sub` só difere na branch {CL10:479} | o mesmo que E-01 | **não**, salvo se declarar o mesmo grupo | hoje há só o `develop` e nenhum arquivo de workflow (L-01, L-03). Um push roda os workflows da branch empurrada, inclusive fora da branch padrão (D04, `push`) |
| E-03 | re-run de um run (attempt + 1) | a mesma operator | o mesmo que E-01 | **[ND]** que o re-run respeite o grupo não foi lido na documentação; cada re-run é operação nova {CL09:589} | — |
| E-04a | CLI local com um perfil cuja identidade **diverge** da operator: usuário IAM, root, usuário federado, outra role, outra conta ou `source_profile` | a do perfil | **nada pela CLI**: o preflight dá `MISMATCH` ou `NOT_CONCLUDED`, saída 2, sem porta construída {CL09:439-441} {CL09:449}; o `AssumeRole` de um `source_profile` não é admitido pela trust {CL09:170} {CL10:732} e propaga, saída 70 {CL09:443}. Fora da CLI, a credencial alcança o que a identidade dela alcança, na linha própria (E-05, E-07, E-08 ou E-09) | não se aplica | **[REQ]** recusa da CLI pela identidade observada, não do S3 ou do ECR |
| E-04b | credencial da operator emitida para um job e usada fora dele: as chaves de uma sessão já emitida, em qualquer cliente, inclusive a CLI local com um perfil de chaves estáticas; ou o token OIDC do job, numa `AssumeRoleWithWebIdentity` feita fora do runner | a operator: numa sessão já emitida, os mesmos `Account`, `Arn` e `UserId` do job; numa sessão nova, a mesma conta e a mesma role, com o nome de sessão que quem chama escolher {CL10:706} | o mesmo que E-01, enquanto a sessão valer; pela CLI, o preflight dá `MATCH` {CL09:438} | **não** | **[REQ]+[PROP]** escritor potencial, coberto só pela declaração e pela suspensão organizacionais (A-1, A-2) {CL05:208} |
| E-05 | identidades administrativas do owner: o usuário IAM da exceção do Codex {CL10:678}, o perfil de apply do owner {CL10:53} e o root da conta {CL10:644} | credenciais de longo prazo ou sessões fora da V2 | tudo, inclusive retirar os Deny da política do bucket {CL10:644} {CL10:335} | não | a exceção do Codex não cobre operar S3 ou ECR {AC:157}; usar essas credenciais nesse conjunto é escrita estranha |
| E-06 | mudança IAM na operator (trust, inline, sessões) | a identidade da exceção do Codex, por pedido do owner {CL10:679} | muda quem pode escrever e o que pode | não | ação IAM, nunca diagnóstico |
| E-07 | role de conformidade `distroless-v2-dev-conformance` | sessões `kiro-*` {CL10:431} | **nada** no conjunto protegido: só recursos de conformidade {CL10:628-641} | não se aplica | **[REQ]** não é escritora do DEV |
| E-08 | identidade de leitura da KI-09 | indicada pelo owner (E-2, P-9) {CL10:54} {CL10:1669} | **[ND]** só leitura pela recomendação do §9.5 da CL-10; a identidade ainda não foi definida | não se aplica | DEC-10 aberta {LEV:56} |
| E-09 | escritores da V1 | roles e trusts da V1 | recursos da V1 destruídos {CL10:24}; roles e trusts presumidas destruídas, conferência pela KI-09 {CL10:26} | não | **[ND]** uma trust antiga da V1 que confiava em `repo:AlricDev/*`, com `IAMFullAccess`, está registrada como risco e não verificada na conta {CL10:71} {RM:205}. `IAMFullAccess` permite dar a si mesma acesso de escrita; decisão de remoção na DEC-39 {LEV:70} |
| E-10 | roles futuras de build e publicação (D4, M4-01, KI-15) | **[ND]** não existem {CL10:1636} | **[ND]** se receberem `PutImage` nos `image-base-*`, podem mover `stable`, a única tag mutável {CL10:1536} | **[ND]** | entram neste inventário antes de existirem |
| E-11 | lifecycle do ECR nos `image-base-*` (P-3, pendente) | o próprio serviço | expira imagens de build; a regra 1 protege a imagem com `stable` {CL10:1590}; um candidato ainda não promovido pode expirar {CL10:1594} | não | a ação ocorre "dentro de 24 horas" depois de a imagem cumprir o critério (D10), fora de qualquer janela. Não escreve no conjunto protegido; afeta a disponibilidade do candidato |
| E-12 | lifecycle do S3 no bucket de registros | o próprio serviço | **nada**: nenhuma regra (D-A5), e `PutLifecycleConfiguration` negado enquanto o Deny estiver instalado {CL10:335} | não se aplica | — |
| E-13 | workflow dinâmico do Dependabot (L-01, L-02) | código do GitHub | **[PREM]** nada: é código gerido pelo GitHub, que não pede a role da V2. Confirma: a leitura dos runs e do CloudTrail na primeira janela (§8.5) | não | existe hoje |

**E-04a e E-04b: a CLI recusa pela identidade, não pelo lugar do cliente.**
- **Mecanismo da E-04a.** O preflight compara a identidade que a `GetCallerIdentity` devolve com a operator {CL09:438-441}. A trust da operator só admite `AssumeRoleWithWebIdentity` e recusa `AssumeRole` {CL10:461} {CL10:732}. Os dois juntos impedem que a CLI escreva com uma identidade que não seja a operator, e só isso.
- **O que esse mecanismo não cobre: a E-04b.**
  - Uma sessão já emitida para um job é a operator. A `GetCallerIdentity` devolve a identidade cujas credenciais assinam a chamada (D14), e o lugar do cliente não é entrada da comparação {CL09:438}: no runner e fora dele, o resultado é `MATCH`. Com chaves estáticas no perfil, nada é enviado antes da `GetCallerIdentity` {CL09:396}.
  - Fora da CLI, a política da operator vale qualquer que seja o método da requisição (D12). Nas políticas da CL-10 que valem para a operator, as condições são só TLS e `If-None-Match`, na política do bucket {CL10:300} {CL10:305}, e `aud` e `sub`, na trust {CL10:476-479}. A inline não tem condição {CL10:497-536}, e os repositórios não têm política própria {CL10:149}. Nenhuma delas liga a requisição ao runner.
  - A `AssumeRoleWithWebIdentity` não exige credencial AWS (D06), e a trust confere o `aud` e o `sub` do token, não o lugar de quem chama {CL10:476-479}. Nada na D06 nem na trust liga a chamada ao runner: o token OIDC de um job, apresentado fora dele enquanto vale, satisfaz as mesmas condições. **[ND]** Quanto tempo o token vale (N-11).
  - Quem obtém as credenciais de uma sessão tem o acesso dela pela duração dela (D07): até 3 600 s depois da emissão (§8.4), salvo revogação (D-KI30-1, opção (b)). No DEV, isso é o alcance da E-01, no S3 e no ECR; no HOM, a reavaliação do §5.2.
- **Reprodução, sem AWS.** A sonda do pacote usa o botocore pinado {PY:17}, identidades sintéticas e respostas em memória. O perfil web identity do runner e um perfil com as chaves da mesma sessão produzem a mesma `GetCallerIdentity`, assinada pela mesma chave, a mesma resposta e `MATCH` pela matriz da CL-09. Um usuário IAM dá `MISMATCH`, e um `source_profile` propaga o `AccessDenied` sintético do `AssumeRole`. A matriz foi reimplementada a partir do contrato, porque a CO-07 não está na base. A sonda não é teste de uma CLI AWS existente, nem prova de que alguma sessão tenha sido copiada ou usada.
- **Controle.** Nenhum técnico. A E-04b entra na declaração e na suspensão da janela (A-1, A-2, §12) {CL05:208}. Uma escrita dela intercalada com as da janela é o caso S-3 a S-6 do §10. A detecção é só indireta e não impede: o uso de uma sessão já emitida não emite sessão nova e não aparece no F-6; restam o F-4 e a leitura independente do X-3.

### 5.2 HOM e recovery

- **[ND]** HOM: conta, recursos, role de execução e trust ainda não existem; quem os define é a extensão da CL-10 (M3-13) e a M2-06 {RM:86} {RM:109}. A admissão do DEV lê chaves `v2/HOM/*` do bucket DEV, o que é leitura, não escrita {CL09:869}. HOM é global, sem promoção parcial {CL05:28}.
- **[PROP]** Antes da primeira janela HOM, este inventário é refeito para HOM, com as mesmas colunas, e as linhas E-01 a E-13 são reavaliadas na conta HOM. A D8 (revisor HOM) continua na DEC-16 {LEV:123}.
- **[ND]** Recovery: sem caso de uso, sem comando e sem workflow (§4). As políticas de `FAILED` estão na DEC-17 {LEV:126}.

### 5.3 Quem pode criar uma entrada E-02

- **[REQ]** Qualquer job cujo contexto OIDC seja uma branch do repositório V2 pode pedir a role {CL10:489}.
- Um push executa os workflows da branch empurrada, "inclusive os que não estão na branch padrão" (D04, evento `push`). Um disparo manual exige o arquivo na branch padrão; depois do primeiro run, pode ser feito contra qualquer branch pela API (D04, `workflow_dispatch`).
- Hoje, a única conta com acesso é admin (L-08), e a sessão de leitura autentica com ela (L-07). **[PREM]** Os agentes atuam no GitHub com essa mesma conta. Confirma: o owner, ou a D-IN17-1, proposta na IN-17 e ainda não aceita.
- Não há ruleset nem proteção de branch (L-03, L-12). Settings estão na DEC-31 {LEV:109}. Este documento não escolhe nenhum.

## 6. O que o concurrency do Actions cobre (critério 2)

### 6.1 Fatos da documentação oficial

| # | Fato | Fonte |
| --- | --- | --- |
| C-1 | No máximo um job ou workflow **rodando** por grupo; outro que chega fica `pending` | D01, seção `concurrency` |
| C-2 | Com o padrão `queue: single`, um `pending` existente é **cancelado** e substituído pelo novo | D01; D02 |
| C-3 | `queue: max` admite até 100 `pending`; acima disso, os novos são cancelados. A ordem é FIFO pelo início da espera, "not guaranteed" | D01; D02 |
| C-4 | `cancel-in-progress: true` cancela o que está rodando; `queue: max` com `cancel-in-progress: true` é recusado na validação | D01; D02 |
| C-5 | O grupo é do repositório, e o nome não distingue maiúsculas | D01 |
| C-6 | O padrão do Actions é permitir runs simultâneos; o grupo só vale para quem o declara | D01, "the default behavior" |
| C-7 | A expressão do grupo pode usar `github`, `inputs` e `vars` no workflow, e também `needs`, `strategy` e `matrix` no job | D01 |
| C-8 | Grupos com o mesmo nome em workflows diferentes do repositório se afetam | D01 |
| C-9 | Um job que referencia Environment recebe `sub` com `environment:<nome>`, em vez da branch | D05 |

**Inconsistência da fonte.** O exemplo "Concurrency groups" da D01 e da D02 diz que um run novo cancela o que está rodando, o que só vale com `cancel-in-progress: true`, como no próprio exemplo. Este documento segue a regra geral (C-1, C-2 e C-4). **[ND]** Nenhuma das duas foi reproduzida. Confirma: o ensaio sem AWS do §11, item C-4.

### 6.2 O limite

**[REQ]+[PROP]** O concurrency cobre só os jobs participantes (E-01): os que, no SHA executado, declaram o grupo do destino. Ele não cobre:
- um job de outra branch, ou do mesmo workflow alterado, que não declara o grupo (E-02, C-6): um push roda os workflows da própria branch empurrada (D04);
- um grupo calculado de `inputs` ou `vars` diferentes (C-7);
- nenhuma credencial usada fora de um job participante: E-04a a E-12, inclusive a sessão ou o token da operator emitidos para um job e usados fora dele (E-04b);
- o que ocorre depois que o run sai do grupo: holds deixados por uma interrupção, ações assíncronas do lifecycle do ECR (E-11).

**[REQ]** Para tudo isso, a exclusão é organizacional {CL05:208} {CL10:1644}. A tabela abaixo dá o controle de cada entrada; nenhum desses controles é técnico.

| Entrada | Controle durante a janela | Evidência que o protocolo anexa (§8) |
| --- | --- | --- |
| E-01 | o grupo do destino, sem cancelamento; uma invocação por vez | arquivo do workflow no SHA do registro |
| E-02, E-03 | nenhum push ao repositório e nenhum disparo de workflow fora da sequência registrada | runs e branches antes e depois (GET); eventos `AssumeRoleWithWebIdentity` da operator no intervalo |
| E-04b | nenhuma sessão nem token da operator usados fora do job participante; indício de exposição leva ao I-4 e à D-KI30-1 | F-4; o F-6 vê só a emissão de sessão nova, não o uso de uma já emitida |
| E-05, E-06 | nenhuma escrita S3, ECR ou IAM na conta DEV com essas identidades; nenhum apply | declaração do owner; eventos de gerenciamento do intervalo |
| E-09 | KI-09 sem trust pendurada, ou decisão do owner sobre cada achado (DEC-39) antes da primeira janela | relatório da KI-09 |
| E-10 | não existir, ou estar no inventário com o controle próprio | inventário atualizado |
| E-11 | nenhum; fora do conjunto protegido | — |

## 7. Seção crítica, sessão nomeada e invocação única

### 7.1 Seção crítica

- **[REQ]** Toda a seção crítica, do replanejamento ao último estado, corre dentro da trava do destino {CL05:116}. No código, o `execute_promotion` lê os vínculos do `op_id` em todos os ambientes, replaneja e compara com o plano, antes de qualquer escrita {UC:453-459}. Depois, por unidade, vêm holds, `stable`, read-back, recibo, evento e estados finais {CL05:118-128}.
- **[REQ]** A leitura dos vínculos não é reserva atômica do `op_id` nem prova contra escritores concorrentes {UC:398-399}.
- **[REQ]** O adapter de estados grava sem condição e relê; o último a escrever vence, sob o G1 {ST:1-5} {ST:70}. Na escrita, só uma escrita estranha que caia entre o PUT e a releitura vira `RecordIntegrityError` {ST:112-114}.
- **[REQ]** O `repair` também escreve (holds, eventos e estados) e tem o G1 como precondição {CL05:211} {CL09:844}.
- **[PROP]** O intervalo de exclusividade **da janela** é maior que a seção crítica do caso de uso. Ele vai da primeira leitura do GO/NO_GO até o fim da leitura de encerramento (§8.5), por três motivos:
  1. os checks do destino rodam antes do caso de uso e não se repetem {CL09:867};
  2. o `promote` faz o próprio plano e executa esse mesmo objeto {CL09:581}; uma mudança entre o `plan` do GO/NO_GO e o `promote` não vira `STALE_PLAN`, porque o replanejamento compara só com o plano da mesma invocação {UC:456-459};
  3. a simulação S-6 (§10) mostra uma escrita estranha que só aparece numa leitura posterior, e só se o `op_id` estranho for pedido.

### 7.2 Sessão nomeada

- **[REQ]** O nome da sessão aparece no ARN e no relatório; é procedência, não condição da trust {CL09:840}. A trust da operator não impõe nome de sessão, e o nome não concede autoridade nem exclusão {CL10:706}.
- **[PROP]** O registro da janela anota, para cada invocação, o run, o attempt, o `op_id` e o nome da sessão, e o encerramento confere esse nome contra o ARN observado no relatório. A forma do nome é da KI-21 e da KI-31.

### 7.3 Invocação única

- **[REQ]** Uma invocação por vez, de qualquer comando, contra o destino {CL09:850}. Ler também conta: `plan` e `inspect` não escrevem {UC:186} {CL05:179}, mas não rodam em paralelo com uma escrita.
- **[DEC]** O-1, aberta: (a) uma invocação por vez, com a sequência do registro; (b) uma única escrita por janela {CL09:1012}. O protocolo do §8 vale para as duas: muda só a quantidade de janelas.

| Passo | O-1 = (a) | O-1 = (b) |
| --- | --- | --- |
| GO/NO_GO | uma vez, antes da primeira escrita | antes de cada escrita, porque cada escrita tem a sua janela |
| sequência | várias invocações, uma por vez | uma escrita; `inspect` e `plan` antes e depois |
| reparo depois de uma interrupção | dentro da sequência, se registrado; fora dela, janela nova {CL09:846} | sempre janela nova |
| encerramento (§8.5) | uma vez, no fim | em cada janela |

## 8. Protocolo da janela

Cada passo diz quem o faz e o que fica como evidência. "Owner" decide e autoriza; "Conductor" registra e anexa; "operador" é quem conduz a janela {CL09:840}. Nada abaixo autoriza uma janela: a autorização de cada uma é do owner {CL09:875} {AC:156}.

### 8.1 Preparação

| # | Passo | Quem | Evidência |
| --- | --- | --- | --- |
| P-1 | **[REQ]** Rascunho do registro da janela com os campos do §10.1 da CL-09 {CL09:834-846} e o anexo G1 do §12 | Conductor | rascunho |
| P-2 | **[PROP]** Pré-requisitos fechados: inventário da KI-09 sem trust pendurada, ou decisão do owner sobre cada achado (DEC-39); fundação aplicada e lida de volta (DEC-12); identidades e janelas da KI-31; protocolo de evidência da KI-32 | owner e Conductor | referências |
| P-3 | **[PROP]** Workflow no SHA do registro: um único job pede `id-token: write`, e ele declara o grupo do destino com nome literal, sem `inputs` nem `vars`; `cancel-in-progress` falso; nenhum passo com `always()` ou `cancelled()` que chame a AWS depois da CLI; nenhum Environment no job (C-9); `timeout-minutes` no passo da CLI pelo §8.4 | autor da KI-21, revisão do Codex | arquivo no SHA |
| P-4 | **[PROP]** Leituras GET logo antes da abertura: branches e, em cada uma, os arquivos de workflow que pedem `id-token: write`; runs `in_progress` e `queued` do repositório; Environments; template do `sub` | Conductor | capturas com instante |

As leituras do P-4 são indício, não prova. Um push depois delas cria uma entrada E-02 nova.

### 8.2 Abertura

| # | Passo | Quem | Evidência |
| --- | --- | --- | --- |
| A-1 | **[PROP]** Declaração de exclusividade, escrita pelo owner: o texto do §12, com o destino, o intervalo, as entradas cobertas e as que ficam suspensas | owner | texto assinado no registro |
| A-2 | **[PROP]** Congelamento: nenhum push ao repositório, nenhum disparo fora da sequência, nenhum apply, nenhuma mudança IAM na operator, nenhuma escrita S3 ou ECR na conta DEV com credencial administrativa e nenhum uso de sessão ou token da operator fora do job participante (E-04b), até o encerramento | owner, que avisa as sessões dos agentes pelo Conductor | registro do aviso |
| A-3 | **[REQ]** GO/NO_GO: registro completo; versionamento habilitado há pelo menos 15 minutos; `inspect` com 0 ou pendências listadas; `plan` com o `op_id` do `promote`, saída 0, `EXECUTABLE`, vencedor igual ao do registro, `MATCH`, gates `true`, configuração e políticas iguais às do registro {CL09:856-860} | operador | relatórios |
| A-4 | **[REQ]** NO_GO para tudo, sem escrita, anotado {CL09:860} | operador | registro |

### 8.3 Execução

| # | Passo | Quem | Evidência |
| --- | --- | --- | --- |
| X-1 | **[REQ]** Cada invocação começa só depois de observado o código de saída da anterior {CL09:851} | operador | run, attempt, `op_id`, sessão e código de cada invocação |
| X-2 | **[PROP]** Antes de disparar, conferir que nenhum run do grupo está `pending` ou `in_progress`. Depois, conferir que o run disparado chegou a rodar: com `queue: single`, um `pending` pode ser cancelado por outro disparo (C-2) | operador | estado do run (GET) |
| X-3 | **[REQ]** Depois do `promote`: `inspect` e a leitura independente da M3-12 {CL09:862} | operador; Kiro | relatórios |

### 8.4 Interrupção

Interrupção é qualquer um destes: NO_GO, saída 3 ou 70, run cancelado, timeout, 130, run sem relatório, ou suspeita de escritor estranho. **[REQ]** Na interrupção, para-se; `inspect`; um reparo fora da sequência pede janela nova {CL09:846}.

| Caso | Efeito na AWS | O que fazer |
| --- | --- | --- |
| I-1 run cancelado ainda `pending` | **[PREM]** nenhum: o job não começou (C-1, C-2). Confirma: o histórico do run, sem passo executado | anotar; repetir é um disparo novo, com `op_id` novo {CL09:589} |
| I-2 interrupção de `plan` ou `inspect`; saída 2 de qualquer comando | nenhum: `plan` e `inspect` não escrevem {UC:186} {CL05:179}; com saída 2, nada foi lido nem escrito nos registros {CL09:602} | repetir na mesma janela; se a correção da saída 2 muda o registro, NO_GO e registro novo |
| I-3 interrupção de `promote` ou `repair` | **[REQ]** desconhecido: holds e efeitos desconhecidos, possivelmente sem relatório {CL09:868} | esperar o run terminar (GET, estado `completed`); depois, `inspect` com `--operation` igual ao `op_id` interrompido; nada fora da sequência |
| I-4 suspeita de escritor estranho (§8.5, §10) | desconhecido | parar; `inspect` com o `op_id` registrado e com cada `op_id` estranho encontrado; nenhum reparo; o owner decide (D-KI30-1) |

**Como o Actions cancela (D03).** O servidor reavalia as condições `if`; um job com `always()` continua. Para cada passo, o runner manda `SIGINT` ao processo de entrada do passo, espera 7500 ms, manda `SIGTERM`, espera 2500 ms e mata a árvore de processos. Depois de 5 minutos, o servidor encerra à força o que restar. **[ND]** Se o processo da CLI, filho do shell do passo, recebe o `SIGINT` não está documentado. Nos dois casos o resultado é o do I-3: 130 sem relatório {CL09:607}, ou morte sem relatório.

**Holds.**
- **[REQ]** Uma escrita de hold que falha deixa os holds `WRITE_IN_PROGRESS` bloqueando {CL05:151}. Um rerun encontra `UNIT_HELD` e não reabre nada {CL05:173}.
- **[REQ]** `INCOMPLETE` só se resolve por operação nova explícita ou por recovery {CL05:189}.
- **[REQ]** A política do bucket nega exclusões em `v2/*` {CL10:313-314}.
- **[PROP]** Nenhum hold é removido ou editado à mão, nem com credencial administrativa: isso seria uma escrita E-05 no conjunto protegido.

**Tempo da sessão.**
- **[REQ]** A sessão da operator dura no máximo 3 600 s {CL10:739}, e a invocação precisa terminar antes dos últimos 10 minutos dela {CL09:868}.
- **Duração efetiva: 3 600 s.**
  - Sem `DurationSeconds` na requisição, a sessão do `AssumeRoleWithWebIdentity` dura o padrão do STS, 3 600 s (D06).
  - O provider de web identity do botocore pinado {PY:17} não envia `DurationSeconds`, com ou sem `duration_seconds` no perfil. Ele envia só `RoleArn`, `RoleSessionName` e `WebIdentityToken`: casos K-1, K-5 e K-6 da sonda do pacote, com o controle K-7, em que a mesma captura vê o campo quando ele é enviado.
  - A CL-10 diz que o botocore lê `duration_seconds` em perfis de assume role {CL10:705}. Com o provider de web identity, o campo não controla a duração, e o perfil de exemplo da CL-09 nem o tem {CL09:175-181}.
- **Início da sessão.** A sessão começa na primeira requisição assinada da invocação, a `GetCallerIdentity` do preflight, que dispara a `AssumeRoleWithWebIdentity` {CL09:396}, e não no início do job nem do passo. Por isso, contar o limite a partir do início do passo é conservador.
- O padrão de `timeout-minutes` de um job é 360 (D01).
- **[PROP]** O passo da CLI recebe `timeout-minutes` ≤ ⌊(D − 600) / 60⌋, com D a duração efetiva da sessão, não o campo do perfil.
  - Com o provider pinado, D = 3 600, e o limite é 50.
  - D só seria outra com um provider que enviasse `DurationSeconds`, de 900 a 3 600 (D06, {CL10:739}); com 900, o limite seria 5. Mudar o limite exige reproduzir antes esse envio.
- Um timeout também é interrupção (I-3). Ele limita o tempo em que o grupo fica ocupado; não evita efeitos desconhecidos.

### 8.5 Encerramento

| # | Passo | Quem | Evidência |
| --- | --- | --- | --- |
| F-1 | **[REQ]** `inspect` final, com as operações pendentes listadas {CL09:858} {CL09:862} | operador | relatório |
| F-2 | **[PROP]** `inspect` **com `--operation`** para cada `op_id` do registro. Sem `--operation`, a descoberta é pelos holds {CL05:102}; a simulação mostra que, depois de uma operação concluída, ela não encontra nada (§10) | operador | relatórios |
| F-3 | **[PROP]** Comparar o plano do relatório do `promote` com o `plan` do GO/NO_GO: vencedor, unidades e decisões. Comparar também o nome da sessão e o ARN observados {CL09:840} | Conductor | resultado da comparação |
| F-4 | **[PROP]** Procurar escritor estranho nos registros: listar, com paginação até o fim, as versões de `v2/DEV/receipts/`, `v2/DEV/evidence/` e `v2/DEV/state/` criadas no intervalo. Vazio é resultado válido; um erro não vale como vazio. Cada `op_id` de recibo ou evento precisa estar no registro, e cada versão de estado precisa corresponder a uma escrita que um relatório declara; o que sobra leva ao I-4. Sem relatório (I-3), a comparação dos estados não conclui. A coleta e a independência são da KI-32 | KI-32 | listagem |
| F-5 | **[PROP]** Leituras GET depois do intervalo: runs criados no intervalo e branches. Só os runs do registro, e nenhuma branch nova | Conductor | capturas |
| F-6 | **[PROP]** No `Event history` do CloudTrail, os eventos `AssumeRoleWithWebIdentity` da operator no intervalo, comparados com os runs do registro. O `Event history` guarda 90 dias de eventos de gerenciamento (D09), e as requisições ao STS podem ser vistas nele sem trilha configurada (D08). O CloudTrail registra essas chamadas STS não autenticadas com informação do provedor, mas "algumas" podem não ser registradas (D08). A ausência de um evento não prova ausência de escritor. O uso de uma sessão já emitida (E-04b) não emite sessão nova e não aparece nessa comparação | KI-32 | consulta |
| F-7 | **[REQ]** Fim registrado no registro da janela {CL09:845}. **[PROP]** A frase de encerramento diz "nenhum escritor estranho conhecido", nunca "exclusão comprovada" {CL05:209} | owner | registro |

**[ND]** Os eventos de dados do S3 estão desligados (P-6) {CL10:1666}: uma escrita administrativa direta no bucket não aparece no `Event history`. Ligar eventos de dados é a DEC-13 {LEV:117}, na KI-32. Os eventos de dados do S3 incluem leituras como `GetObject`; só um seletor `readOnly` falso restringe a coleta às escritas (D11). O custo citado na CL-10 é o de uma trilha só com eventos de escrita {CL10:1666}.

### 8.6 Vínculo com a KI-21 e com os workflows futuros

- **[PROP]** A KI-21 é a primeira consumidora. Os itens P-3, X-2 e o `timeout-minutes` do §8.4 são requisitos de revisão do workflow dela, não implementação desta tarefa.
- **[PROP]** Os workflows futuros de HOM, de `repair` e de recovery usam o **mesmo nome literal de grupo por destino** que a KI-21, em qualquer arquivo de workflow (C-5, C-8). Um grupo por destino, não por workflow; nunca `github.workflow` no nome.
- **[PROP]** Uma única regra de nome, por exemplo `factory-v2-destination-DEV` e `factory-v2-destination-HOM`, fixada na KI-21 e citada pelas outras. O exemplo não é obrigação; a obrigação é ser o mesmo literal em todos.
- **[ND]** Usar o mesmo nome de grupo no nível do workflow e no nível do job do mesmo run não está descrito na documentação lida. **[PROP]** O grupo vai só no job que assume a operator.

## 9. Critério 1: destino, escritores, declarante, intervalo, cancelamento e holds

| Item | DEV | HOM | recovery |
| --- | --- | --- | --- |
| Destino | conta `712107929769`, `us-east-1`; conjunto protegido do §4 | **[ND]** M3-13 | o destino recuperado |
| Escritores cobertos pelo grupo | E-01 | **[ND]** | **[ND]** a entrada de recovery, com o mesmo grupo do destino [PROP] |
| Escritores cobertos pela declaração | E-02, E-03, E-04b, E-05, E-06, E-09, E-10 | **[ND]** refazer o §5 para HOM [PROP] | os do destino |
| Fora do conjunto protegido | E-04a, que a CLI recusa pela identidade (fora da CLI, vale a linha da própria identidade), E-07, E-08, E-11, E-12, E-13 | **[ND]** | os do destino |
| Quem declara a exclusividade | **[PROP]** o owner, no registro da janela (A-1, F-7): é quem autoriza a janela {CL09:834} e o único que controla as credenciais E-05 e E-06. O Conductor registra e anexa; nenhum agente declara | igual | igual |
| Intervalo da seção crítica | **[REQ]** do replanejamento ao último estado {CL05:116}; **[PROP]** na janela, da primeira leitura do GO/NO_GO ao fim do F-6 (§7.1) | igual | igual |
| Cancelamento | §8.4: I-1 sem efeito; I-3 com efeitos desconhecidos, `inspect` com `--operation` e reparo só na sequência ou em janela nova | igual | igual |
| Holds | §8.4: ficam e bloqueiam; nunca à mão; resolução pela reconciliação, por operação nova explícita ou por recovery | igual; HOM nunca resolve `PROMOTED` parcial pela reconciliação {CL05:199} | igual |

## 10. Simulação de duas entradas concorrentes

### 10.1 Montagem

- A entrada A é a invocação participante, com o `op_id` `op-promote-r200-a1`. A entrada B é uma segunda entrada no mesmo destino, `op-promote-r201-a1`.
- A release tem três unidades: `go1-26`, `python3-13` e `python3-14`.
- O arranjo é o da KI-06: os casos de uso reais e os dois adapters S3 sobre um único bucket do modelo de referência.
- Um gancho nas escritas de estado de A roda B inteira num ponto escolhido da seção crítica de A.
- A reprodução é do autor e está no pacote de evidências: `simular_concorrencia.py`, sobre `git archive` da base. A saída é igual byte a byte no Python 3.12 e no 3.15.
- Ela não prova nada sobre S3, ECR ou a trava hospedada. Mostra o que o código da base faz quando o G1 falha, sobre o modelo.

### 10.2 Resultado

Os códigos de saída vêm das tabelas da CL-09 {CL09:614-619} {CL09:627-633}.

| Caso | Momento de B | Quem para | Por quê | Saídas A / B | O que fica |
| --- | --- | --- | --- | --- | --- |
| S-1 | depois de A, como o grupo produz | B, sem efeito | o plano de B dá `NOTHING_TO_DO` | 0 / 0 | um recibo `PROMOTED` por unidade, de A |
| S-2 | B planejou antes de A e executa depois do primeiro hold de A | B, sem efeito | o replanejamento de B vê `UNIT_HELD` em `go1-26`: `STALE_PLAN` | 0 / 3 | igual a S-1 |
| S-3 | B planeja e executa depois do primeiro hold de A | **ninguém** | `go1-26` é recusada a B por `UNIT_HELD`, mas em DEV o bloqueio é por unidade {CL05:54}, e B promove as duas unidades Python durante a seção crítica de A | 0 / 1 | dois recibos `PROMOTED` por unidade Python, de A e de B |
| S-4 | B planejou antes e executa inteira antes do primeiro hold de A | **ninguém** | B termina entre o replanejamento de A e a primeira escrita de A; nada diverge | 0 / 0 | dois recibos `PROMOTED` em cada unidade |
| S-5 | B executa depois do hold de A na segunda unidade | **ninguém** | `go1-26` já está corrente, `python3-13` está presa, `python3-14` está livre | 0 / 1 | dois recibos `PROMOTED` em `python3-14` |
| S-6 | surge `r101`; B planeja e executa depois do primeiro hold de A | **ninguém** | B promove as unidades Python para `r101`; depois, A grava `r100` por cima | 0 / 1 | `stable`, estados e watermark das unidades Python voltam de `r101` para `r100`. Os recibos de B dizem `PROMOTED` em `r101` |
| S-7 | escrita estranha no estado de `go1-26` entre o PUT e a releitura de A | A | o adapter vê bytes diferentes e levanta `RecordIntegrityError` {ST:112-114}: `PORT_ERROR` | 3 / — | a escrita estranha apagou o hold de A, e o `inspect` de A dá `NOT_STARTED` em todas as unidades |

O `inspect` depois de cada caso:
- **sem `--operation`**, não encontra operação nenhuma em S-1 a S-7, porque não sobra hold;
- **com `--operation` de B**, dá `CONFLICT` nas unidades Python em S-6 e `COMPLETE` nas unidades que B promoveu em S-3, S-4 e S-5;
- **com `--operation` de A**, dá `COMPLETE` em todas as unidades de S-1 a S-6, inclusive em S-6, e `NOT_STARTED` em S-7.

### 10.3 O que a simulação mostra

1. Com o grupo, B espera e depois não tem o que fazer (S-1). Quem não espera depende do momento: B para em S-2, e A para em S-7. Em S-3 a S-6 ninguém para, e as duas invocações terminam com 0 ou 1.
2. A detecção indireta da CL-09 {CL09:866} existe só em S-2 e S-7. Em S-6, a perda é real: `stable` e watermark regridem, e a regra de watermark monotônico {CL05:34} é violada sem erro.
3. O encerramento precisa procurar `op_id` estranho (F-4) e pedir o `inspect` com `--operation` (F-2). O `inspect` por descoberta não basta.
4. Isso confirma o critério 2: fora do grupo, só a organização impede S-3 a S-7.

## 11. Critério 3: próxima ação do Conductor e do owner

Lease e fencing continuam OPEN {CL09:866} {CL09:1033}; nada abaixo os torna obrigatórios.

**Conductor**
1. Publicar os handoffs desta entrega no #45 e pedir a revisão do Codex no SHA final.
2. Depois do PASS e do aceite do owner, registrar este protocolo como entrada da KI-21 (#36), da KI-31 (#46) e da KI-32 (#47), sem mudar o escopo delas.
3. Para cada janela real:
   - abrir o registro pelo §12, como comentário no Issue da tarefa que executa (a primeira é a KI-21) ou no registro que a KI-31 definir;
   - anexar as evidências de P-4, A-3, X-1 a X-3 e F-1 a F-7 num pacote com `SHA256SUMS`, e citar o SHA-256 no comentário.
4. Pedir à KI-21, na revisão do workflow, os itens P-3, X-2 e o `timeout-minutes` do §8.4, e o ensaio sem AWS do item C-4.
   - **[PROP]** O ensaio C-4 usa dois runs de um workflow sem `id-token`, no mesmo grupo literal, para observar `pending`, a substituição por `queue: single` e a ausência de cancelamento do que está rodando (C-1, C-2 e C-4).
   - Esse ensaio é execução de workflow e exige autorização própria (DEC-08).

**Owner**
1. Aceitar ou recusar este protocolo depois do PASS.
2. Decidir a O-1 {CL09:1012} e a D-KI30-1 (§13) antes da primeira janela.
3. Fechar os pré-requisitos do P-2: DEC-39 {LEV:70}, DEC-12 {LEV:63}, DEC-10 {LEV:56} e DEC-11 {LEV:76}; DEC-08 para qualquer workflow no remoto {LEV:103}.
4. Em cada janela: assinar a declaração A-1, o aviso de congelamento A-2 e o encerramento F-7.

## 12. Checklist da janela (anexo G1 do registro)

O registro da CL-09 §10.1 {CL09:836-846} continua obrigatório. Este anexo acrescenta os itens do G1. Cada linha recebe "sim", "não" ou "não se aplica", com a evidência.

| # | Item | Marca | Evidência |
| --- | --- | --- | --- |
| G-01 | Destino, conta e região iguais aos do §4 | [REQ] | registro |
| G-02 | Nome literal do grupo do destino, igual em todos os workflows que escrevem nele | [PROP] | arquivos no SHA |
| G-03 | Workflow no SHA do registro: um só job com `id-token: write`, com o grupo, sem `cancel-in-progress`, sem Environment e sem passo AWS com `always()` depois da CLI | [PROP] | arquivo no SHA |
| G-04 | `timeout-minutes` do passo da CLI ≤ ⌊(D − 600) / 60⌋, com D a duração efetiva da sessão (§8.4): 50 com o botocore pinado | [PROP] | arquivo no SHA e pin do botocore |
| G-05 | Inventário do §5 revisto para a janela, com cada entrada E-01 a E-13 marcada, a E-04 nas duas linhas | [PROP] | inventário |
| G-06 | KI-09 sem trust pendurada, ou decisão do owner por achado | [PROP] | relatório, DEC-39 |
| G-07 | Leituras P-4 com instante: branches, workflows com `id-token`, runs `in_progress` e `queued`, Environments, `sub` | [PROP] | capturas |
| G-08 | Declaração de exclusividade do owner, com o texto abaixo | [PROP] | registro |
| G-09 | Aviso de congelamento às sessões dos agentes | [PROP] | registro |
| G-10 | GO/NO_GO completo | [REQ] | relatórios |
| G-11 | Por invocação: run, attempt, `op_id`, sessão, código e confirmação de que rodou | [REQ]+[PROP] | registro |
| G-12 | Interrupções classificadas pelo §8.4 | [REQ]+[PROP] | registro |
| G-13 | Encerramento F-1 a F-7 | [REQ]+[PROP] | relatórios e capturas |
| G-14 | Frase de encerramento sem "exclusão comprovada" | [PROP] | registro |

**Texto da declaração (A-1), para o owner preencher:**

> "Declaro que, entre `<início>` e `<fim>` (UTC), no destino `<DEV|HOM>` (conta `<conta>`, região `<região>`), o único escritor autorizado é o job `<job>` do workflow `<caminho>` no SHA `<sha>`, no grupo `<grupo>`, pela sequência `<comandos e op_id>`. Durante esse intervalo, não farei, nem autorizo, push ao repositório, disparo de workflow fora da sequência, apply, mudança IAM na role de execução, nem escrita S3, ECR ou IAM nessa conta com outra credencial, nem uso de sessão ou token da role de execução fora desse job. As entradas `<lista do §5>` ficam suspensas. Esta declaração é organizacional e não prova exclusão."

## 13. Decisões

| Decisão | Estado | Opções | Recomendação do autor | Decide |
| --- | --- | --- | --- | --- |
| O-1, sentido da invocação única {CL09:1012} | aberta | (a) uma por vez; (b) uma escrita por janela | a da CL-09, (a). O protocolo vale para as duas (§7.3) | owner |
| DEC-39, trusts remanescentes {LEV:70} | aberta | (a) remover antes do primeiro apply; (b) depois; (c) manter | não é escolha deste documento; o P-2 precisa da decisão antes da primeira janela | owner |
| DEC-31, Settings {LEV:109} | aberta | as do levantamento e as da IN-17 | nenhuma: Settings não excluem E-02 enquanto a identidade for uma só (§5.3) | owner |
| DEC-13, eventos de dados {LEV:117} | aberta | ligar ou não | na KI-32 | owner |
| DEC-16 e DEC-17, HOM e recovery {LEV:123} {LEV:126} | abertas | — | antes da primeira janela HOM ou de recovery | owner |
| **D-KI30-1, resposta a escritor estranho na janela** | **nova, proposta**: nenhuma DEC cobre | (a) parar, inspecionar e decidir caso a caso, sem mudar a role; (b) revogar as sessões da role de execução anteriores a um instante e retirar o Deny só depois que elas expirarem | (a) por padrão; (b) só com indício de credencial exposta | owner |

**Detalhes da D-KI30-1, opção (b).**
- Revogar acrescenta à role uma política inline nova, que nega tudo às sessões emitidas antes do instante, e invalida todas elas (D07). Isso é escrita IAM, não diagnóstico.
- **Mecanismo e limite.**
  - O Deny nega enquanto está na role: as permissões de uma credencial temporária são avaliadas a cada requisição (D13).
  - Ele não é imediato: uma mudança de política pode levar alguns minutos para valer (D13), e nesse intervalo as sessões continuam valendo.
  - Ele não impede emitir sessões novas depois do instante: a trust continua aceitando qualquer job do repositório {CL10:489}, e um token OIDC ainda válido pode emitir sessão nova, dentro ou fora do runner (E-04b).
- A política nova quebra a regra de uma única inline da operator {CL10:61}. Retirá-la é outra mudança IAM pedida pelo owner {CL10:679}, e só depois que todas as sessões atingidas expirarem: retirado antes, o Deny deixa de negar, e as sessões ainda não expiradas voltam a ter acesso (D13).
  - A role limita cada sessão a 3 600 s {CL10:739}. Uma sessão emitida um instante antes do instante da revogação expira, no máximo, 3 600 s depois dele; uma emitida depois não é atingida. A retirada espera, então, pelo menos 3 600 s depois do instante da revogação.
  - O read-back confere que a política saiu, não que as sessões expiraram. A condição da retirada é de tempo, não de leitura.
- A D-KI30-1 continua proposta: este detalhe não escolhe a opção (b).
- Suspender a trust da role é outra forma, e não é proposta: reabriria a DEC-37 {LEV:23}.

## 14. Premissas e dados indisponíveis

| ID | Marca | Item | Quem confirma |
| --- | --- | --- | --- |
| N-01 | [ND] | o re-run respeita o grupo (E-03) | ensaio C-4 ou documentação |
| N-02 | [ND] | a regra geral C-1/C-2/C-4 contra o exemplo divergente da D01 e da D02 | ensaio C-4 |
| N-03 | [ND] | a CLI recebe o `SIGINT` do cancelamento | ensaio da KI-21 |
| N-04 | [ND] | o mesmo grupo no workflow e no job do mesmo run | documentação ou ensaio |
| N-05 | [PREM] | um run cancelado em `pending` não executa passo (I-1) | histórico do run |
| N-06 | [PREM] | os agentes usam a mesma conta do GitHub (§5.3) | owner; D-IN17-1 |
| N-07 | [PREM] | o workflow dinâmico do Dependabot não pede a role (E-13) | F-5 e F-6 da primeira janela |
| N-08 | [ND] | HOM, recovery e roles de publicação inteiros | M3-13, M2-06, M2-07, M4-01 |
| N-09 | [ND] | estado da trust antiga da V1 na conta (E-09) | KI-09 |
| N-10 | [ND] | identidade de leitura da KI-09 (E-08) | DEC-10 |
| N-11 | [ND] | quanto tempo o token OIDC de um job vale fora do runner (E-04b) | documentação do GitHub ou ensaio da KI-21 |

## 15. O que este documento não afirma

- Que exista trava, workflow, janela, role de HOM ou de publicação.
- Que o concurrency foi observado: só a documentação foi lida.
- Que algum controle desta proposta exclua escritores tecnicamente.
- Que a trust ou o preflight impeçam o uso, fora do job, de uma sessão ou de um token da operator (E-04b).
- Que o campo `duration_seconds` do perfil controle a duração da sessão com o provider pinado.
- Que a simulação valha para S3 ou ECR reais: ela roda sobre o modelo de referência.
