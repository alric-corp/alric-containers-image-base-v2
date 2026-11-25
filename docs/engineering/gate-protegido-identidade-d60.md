# Gate protegido da #234 (D60 §5): avaliação do plano, desenho e mapa repositório × Settings

| Campo | Valor |
| --- | --- |
| Item | #234, autoridade independente (D60 §5, #36, comentário 7151423243) |
| Autora | Worker G (Claude Code) |
| Estado | PROPOSTA para revisão dupla independente. A parte de código entra em duas entregas empilhadas (§5); **nenhum Settings foi alterado** e o gate só tem efeito depois de integrado na `develop` e de o Owner aplicar a lista do §6 |
| Base | sobre o guia `matriz-identidades-autonomia.md` (§8 e §13 dizem o limite que este gate fecha) |

Este documento não cita conta, ARN, role, bucket nem login. A "organização" e o "repositório" são os da Factory.

## 1. O que a D60 §5 exige

Texto literal: "Autorizo implementar o gate protegido, incluindo a avaliação de pull_request_target e CODEOWNERS. Requisitos: Código executado exclusivamente da base protegida. Nenhuma execução de código candidato. Nenhum acesso desnecessário a secrets. Check associado ao SHA correto. Proteção contra check homônimo emitido por workflow candidato. Proteção dos workflows, verificadores e políticas de confiança. Nenhuma aprovação humana recorrente para PR mecânico saudável. Avaliar regras de proteção e rulesets disponíveis no plano GitHub. Entregar as alterações exatas necessárias em Settings ao Owner. Não considerar o problema resolvido apenas por adicionar pull_request_target."

O problema que isso fecha, nas duas formas provadas nas revisões do PR #277: (1) em `pull_request` o GitHub roda o `ci.yml` **do próprio PR**, então o PR apaga o passo que o julga; (2) o passo roda o verificador da base sobre a matriz e os workflows do PR, mas **não julga o código do verificador do PR**.

## 2. Avaliação, só leitura (2026-11-25)

Tudo abaixo vem de `GET` pontual pela API, sem mudar nada, ou da documentação oficial do GitHub (citações curtas, na língua da fonte).

### 2.1 O que existe hoje no repositório e na organização

| Fato | Valor lido |
| --- | --- |
| Plano da organização | `team`, **1 assento ocupado** de 1; repositório privado |
| Rulesets do repositório e da organização | listas **vazias** (as duas respondem 200) |
| Proteção da `develop` | um check obrigatório, "Suite and architecture tests (Python 3.15)", com **`app_id` nulo** (qualquer fonte); `strict` ligado; **sem revisão obrigatória**; **`enforce_admins` desligado**; sem force push nem exclusão |
| CODEOWNERS | **ausente** (`.github/CODEOWNERS` e `CODEOWNERS` dão 404) |
| Actions | permissão padrão do token `read`; `can_approve_pull_request_reviews` falso; ações permitidas `all`; `sha_pinning_required` falso |
| Fonte do check da CI | app GitHub Actions, id `15368` (lido num check run real) |
| Quem abre e quem integra PRs | as sessões usam a conta do Owner, que é administradora (`permissions.admin` verdadeiro) |

### 2.2 O que o plano oferece e o que não oferece

| Capacidade | O que a documentação diz | No plano `team` |
| --- | --- | --- |
| Rulesets de repositório | "for customers on GitHub Team and GitHub Enterprise plans" (About rulesets) | **existe** |
| Rulesets de organização | "For organizations on the GitHub Enterprise plan, you can set up rulesets at the organization level" (About rulesets) | **não existe** |
| Workflow obrigatório por ruleset ("Require workflows to pass before merging") | "Ruleset workflows can be configured at the organization or enterprise level" (Available rules for rulesets, versão Enterprise Cloud); aceita `pull_request`, `pull_request_target` e `merge_group` | **não existe**, porque depende de ruleset de organização. A listagem de rulesets da organização responde 200 e vazia, o que **não prova** que se possa criar um |
| Check obrigatório com fonte | ruleset: "you can select an app as the expected source of status updates"; proteção de branch (API): `checks[].app_id`, "Omit this field to automatically select the GitHub App that has recently provided this check, or any app if it was not set by a GitHub App" e "Pass -1 to explicitly allow any app to set the status" | **existe**, mas a fonte é o **app** (GitHub Actions), **não o workflow nem o caminho**; a mensagem de recusa é "Required status check ... was not set by the expected GitHub App" |
| Check e status com o mesmo nome | "If a check and a commit status have the same name, both must pass when that name is required" (Troubleshooting required status checks) | existe; **dois check runs do mesmo nome e do mesmo app não estão documentados** (ver §3.1) |
| Revisão de code owner obrigatória | `require_code_owner_reviews`: "Blocks merging pull requests until code owners review them" (REST, branch protection); "For code owners to receive review requests, the CODEOWNERS file must be on the base branch of the pull request"; os owners "must have write permissions" (About code owners) | **existe**; o CODEOWNERS que vale é o da **base** |
| Autor aprovando o próprio PR | "Pull request authors cannot approve their own pull requests" (Approving a pull request with required reviews) | **com 1 assento e as sessões na conta do Owner, não há aprovador elegível** (ver §3.3) |
| Evento `pull_request_target` | "This event runs in the context of the default branch of the base repository"; `GITHUB_SHA` é "Last commit on default branch"; "Running untrusted code on the `pull_request_target` trigger may lead to security vulnerabilities ... cache poisoning and granting unintended access to write privileges or secrets" (Events that trigger workflows) | existe |
| Criar check run | "To create a check run, you must use a GitHub App. OAuth apps and authenticated users are not able to create a check suite" (REST, check runs); o token do Actions age como o app GitHub Actions | existe; a permissão `checks: write` é declarada no workflow |

**Consequência direta, do `GITHUB_SHA` do `pull_request_target`:** um job desse evento é registrado no commit **da `develop`**, não no commit da cabeça do PR. **Um job de `pull_request_target`, sozinho, não é um check do PR** e não é o que a proteção da branch espera sobre o SHA do PR. É o que a frase "não considerar o problema resolvido apenas por adicionar `pull_request_target`" quer dizer. O desenho abaixo não depende da resposta empírica: o gate grava o resultado **explicitamente no SHA da cabeça do PR**.

### 2.3 O que não pôde ser confirmado agora

- Um check de `pull_request_target` anexado ao SHA do PR e exigível: **não medido** (um workflow dessa forma só roda depois de integrado na `develop`).
- O comportamento da proteção com dois check runs de mesmo nome e mesmo app, um falho e outro com sucesso (§3.1).
- `require_code_owner_reviews` com **zero** aprovações exigidas (é o que deixaria o PR mecânico sem humano): a documentação consultada não o diz.
- Se o token do Actions grava o check run com o `app_id` 15368 (esperado).

Esses quatro pontos são a **prova de ativação** do §6, feita pela coordenação com um PR de teste depois da integração e dos Settings.

## 3. Os três problemas difíceis

### 3.1 (a) Check homônimo

**Ataque.** Um workflow candidato em `pull_request` roda como o mesmo app (GitHub Actions) e, com `permissions: checks: write`, grava um check run com o nome do gate no SHA do PR. A proteção de branch só enxerga o app; **no plano `team` não há como exigir "este workflow, deste caminho, neste ref"** (isso é o workflow obrigatório por ruleset de organização, Enterprise).

**Mitigações reais, em camadas (nenhuma sozinha fecha):**

1. **Nome próprio.** O check do gate se chama `identity-gate` e **nenhum job de nenhum workflow da base tem esse nome** (um teste de contrato prende isso). Um check com esse nome só pode vir do gate ou de um workflow candidato.
2. **O gate vê o homônimo.** Antes de gravar, o gate lista os check runs do SHA do PR e **falha** se já houver outro com o mesmo nome; e falha sempre que o PR **toca um caminho protegido** (§3.2), que é exatamente o que um workflow candidato que emite o check tem de fazer (criar ou editar um arquivo em `.github/workflows/`).
3. **Fonte fixada no Settings.** O check obrigatório é gravado com `app_id` `15368` (afasta statuses de qualquer outra fonte e apps externos), no lugar do `null` de hoje.
4. **`enforce_admins` ligado.** Sem isso a conta administradora, que é a que as sessões usam, contorna check e revisão (a D60 §3 pede a mesma prova para a PAT).
5. **CODEOWNERS e revisão.** Um workflow que emite o check homônimo é um arquivo de caminho protegido e entra na revisão de code owner.

**Limite declarado (sem esconder).** (i) Se o GitHub considerar o check **mais recente** quando há dois do mesmo nome, um falso `success` gravado **depois** do `failure` do gate vence a camada 2; isso só se mede na prova de ativação. (ii) Se um humano aprovar o PR que traz o workflow falso sem notar, o falso check passa: a revisão de code owner é humana. (iii) **A mitigação completa é o workflow obrigatório por ruleset de organização (Enterprise)**: ele liga o check ao workflow e ao ref, não ao nome. No plano `team` fica como risco residual declarado, e a decisão de mudar de plano é do Owner (§6).

### 3.2 (b) "Nenhuma execução de código candidato" contra "testes de identidade da base contra o verificador do PR"

Rodar o verificador do PR é **executar código candidato**. Isso **não** é feito no contexto `pull_request_target`: ali o token, o cache e os artefatos pertencem à base (o aviso de cache poisoning acima). O requisito anotado no §13 do guia ("rodar os testes de identidade da base contra o verificador do PR") **é substituído** por:

1. **Caminho protegido.** Uma mudança nos arquivos que definem a confiança exige **aprovação válida de code owner**: o verificador e o gate (`pipeline/scripts/identity_policy_check.py`, `pipeline/scripts/identity_gate.py`), a matriz (`pipeline/identity/`), os workflows (`.github/workflows/`), as políticas de confiança (`policies/`), o próprio `CODEOWNERS` e os testes que fixam essas regras (`build_tests/test_identity_*.py`, `tests/contracts/test_identity_*.py`). A lista exata está no código do gate, no `CODEOWNERS` e é igualada por um teste de contrato.
2. **O gate só olha para o conjunto de arquivos e para a aprovação**, com código da base: lê a lista de arquivos do PR e as revisões pela API, e lê a **árvore do PR como dados** (§4). Não roda nada que venha do PR.
3. **PR mecânico saudável não toca esses caminhos** e passa sem humano (a atualização mecânica da #218 mexe em receitas e travas de versão, não em verificador, matriz, workflow, política nem `CODEOWNERS`).
4. A **CI normal** (`pull_request`, token só de leitura, sem segredos) continua rodando a suíte, inclusive os testes de identidade, contra o código do PR; é **detecção** e o PR pode editá-la. O gate **não depende dela**.

### 3.3 O que "aprovação válida" pode ser, e o limite do plano de 1 assento

Para o PR que toca caminho protegido, o gate exige uma revisão **APPROVED** que seja: (a) **na cabeça exata do PR** (`commit_id` igual ao SHA); (b) de alguém **diferente do autor**; (c) de `author_association` `OWNER`, `MEMBER` ou `COLLABORATOR`; (d) não descartada. O gate **não consegue resolver a pertença a um time de code owners** (o token do workflow não lê membros da organização), então **não prova que o aprovador é code owner**: quem impõe a identidade do owner é a revisão nativa de code owner da proteção de branch (S2 do §6). Duas camadas, cada uma com o que consegue provar.

**Limite do plano.** A organização tem **1 assento** e as sessões usam a conta do Owner. Um PR de caminho protegido aberto por ela **não tem aprovador elegível**, porque o autor não aprova o próprio PR. Sem uma segunda conta com permissão de escrita (decisão e custo do Owner), os PRs de caminho protegido só se integram por **quebra de vidro** consciente (o Owner desliga o requisito, integra e volta a ligar, deixando registro). Este documento não decide isso: declara.

## 4. Desenho do gate

`pipeline/scripts/identity_gate.py` (biblioteca padrão) e `.github/workflows/identity-gate.yml`.

**Workflow** (gatilho `pull_request_target` para a `develop`, tipos `opened`, `reopened`, `synchronize`, `ready_for_review`): `permissions` só `contents: read`, `pull-requests: read` e `checks: write` (necessária para gravar o check no SHA do PR; **sem `secrets`**, sem cache, sem `id-token`, sem `actions/checkout` do head, sem `setup-*` que leia arquivo do PR). Os passos: (1) `actions/checkout` fixado por SHA da **base** (a `develop`, o `github.sha` do evento), sem credenciais persistidas; (2) `actions/setup-python` fixado por SHA com `python-version` explícito, sem `cache` nem arquivo de versão, e o caminho absoluto do interpretador pela saída; (3) um passo que chama `"$PYTHON" -I -B pipeline/scripts/identity_gate.py` da base. Concorrência por número de PR (`cancel-in-progress: true`: só o último SHA importa).

**Script, na ordem (qualquer erro é falha fechada e grava `failure` no SHA do evento):**

1. Lê o evento de `GITHUB_EVENT_PATH` (dados, nunca interpolados em shell) e valida o formato do número, dos SHA, do repositório e do login.
2. Relê o PR pela API: o SHA da cabeça tem de ser o do evento (se mudou, grava `failure` para o SHA antigo e sai; o evento do novo SHA virá), o estado `open`, a base a `develop`, e a cabeça **contém a base** (`behind_by` igual a 0, coerente com o `strict` da proteção).
3. **Traz a árvore do PR como dados:** um repositório bare **vazio e separado** do checkout da base; `git fetch --no-tags --depth=1 <url> refs/pull/<n>/head` com o token só no cabeçalho do comando; o commit buscado tem de ter o SHA do evento. Lista a árvore com `git ls-tree -r -z --full-tree`.
4. **Recusa symlink e submódulo:** qualquer entrada de modo `160000` em qualquer lugar, e qualquer `120000` sob `.github/`, `pipeline/`, `policies/` ou nos caminhos lidos, é `failure`. Limites de tamanho e de quantidade dos arquivos lidos.
5. Materializa **só** os arquivos que o verificador lê (a matriz, os workflows de `.github/workflows/` e as ações de `.github/actions/`) num diretório de dados, por `git cat-file blob` (bytes crus: sem filtros, sem atributos, sem `export-ignore`).
6. Roda **só o verificador da base**, por caminho absoluto e `-I -B`, com `--repo-root <dados>` e `--base-matrix <matriz da base>`, num diretório de trabalho vazio e com o ambiente limpo (sem o token). Saída 0 é aprovada; 1 lista violações; 2 é falha.
7. Lista os arquivos do PR (`GET /pulls/<n>/files`, com paginação; mais de 3000 é `failure`) e decide se algum é caminho protegido (inclui o nome anterior em renomeações).
8. Se tocou caminho protegido, exige a aprovação do §3.3 pela API de revisões.
9. Lista os check runs do SHA e falha se houver homônimo (§3.1).
10. Grava o check `identity-gate` **no SHA da cabeça do PR** (`POST /check-runs` com `head_sha` do evento), `success` só se tudo passou, com um resumo sem segredo.

**O veredito é o check, não a saída do job.** O job de `pull_request_target` é registrado no commit da `develop`; se saísse com erro a cada PR bloqueado, deixaria uma falha vermelha lá, sem informação. Por isso o script termina com 0 quando conseguiu gravar o check (sucesso ou falha) e só sai com erro (2 evento ilegível, 3 check não gravado) quando não há veredito: com o check ausente, a proteção da branch continua bloqueando (o check é obrigatório).

**Evento que não chega:** o workflow só dispara para PR com base `develop` e para os quatro tipos acima. Um PR aberto contra outra base e depois **redirecionado** para a `develop` não gera evento até o próximo push (o tipo `edited` não está na lista); como o check é obrigatório, ele fica bloqueado por **ausência**, que é a falha fechada, e um push (ou `reopened`) dispara o gate.

**O que o gate recusa por regra:** workflow com `secrets`, cache, o head do PR ou `refs/pull/` (V-6 do verificador, só da base); qualquer `pull_request_target` fora do arquivo nomeado em `rules.pull_request_target_allowed` (lido só da base); `id-token` e role no gate.

## 5. Mapa exato: o que fica no repositório

| Onde | O quê | Entrega |
| --- | --- | --- |
| `pipeline/scripts/identity_policy_check.py` | exceção nominal ao V-6 (`pull_request_target_allowed`, só da base), `--base-matrix`, isenção de destrutivas por ação, V-4 sem a dispensa ampla, prefixos de escrita | 1 |
| `pipeline/identity/matriz-identidades-autonomia.json` | as regras novas, a função `identity_gate`, depois o workflow | 1 e 2 |
| este documento e o guia | avaliação, desenho, limites, lista do §6 | 1 |
| `pipeline/scripts/identity_gate.py` | o gate (implementado na entrega 2; testes em `build_tests/test_identity_gate.py`) | 2 |
| `.github/workflows/identity-gate.yml` | o workflow | 2 |
| `.github/CODEOWNERS` | os caminhos protegidos | 2 |
| `build_tests/test_identity_gate.py`, `tests/contracts/test_identity_gate_workflow.py` | testes do gate e do workflow, com mutantes | 2 |

**Por que duas entregas empilhadas.** A CI do PR julga com o verificador **da base**. Um PR que traz o workflow `pull_request_target` junto com a exceção ao V-6 seria recusado pelo verificador da base, que ainda não conhece a exceção. É o "primeiro passo inerte" que o guia descreve: a entrega 1 leva a chave (que o verificador da base ignora) e o código do verificador; a entrega 2 leva o workflow, que o verificador da base, já com a chave, aceita. A entrega 2 só tem CI verde depois da integração da 1.

## 6. O que fica em Settings: lista exata ao Owner (nada foi alterado)

Cada item diz **o que mudar**, **por quê** e **o que o gate assume**. O JSON exato da proteção de branch está num arquivo local do pacote, com placeholders, fora do GitHub.

| # | Onde | Mudança | Por quê |
| --- | --- | --- | --- |
| S1 | Proteção da `develop` (ou ruleset de repositório, que o plano oferece) | acrescentar o check obrigatório **`identity-gate`**, com fonte **GitHub Actions** (`app_id` 15368), mantendo "Suite and architecture tests (Python 3.15)"; **trocar o `app_id` nulo desse também por 15368**; manter `strict` | o check do gate no SHA certo, e fonte fixada |
| S2 | Proteção da `develop` | **"Require review from Code Owners"** ligado, com a exigência de aprovações no menor valor que a proteção aceitar (a prova de ativação mede se **zero** deixa o PR mecânico sem humano); **"Dismiss stale pull request approvals when new commits are pushed"** ligado | a identidade do code owner e a aprovação presa à cabeça do PR |
| S3 | Proteção da `develop` | **`enforce_admins` ligado** ("Do not allow bypassing the above settings") | sem isso a conta administradora, que as sessões usam, contorna check e revisão |
| S4 | Organização | **decisão:** uma segunda conta com permissão de escrita para ser code owner e aprovadora (e, se for o caso, o `CODEOWNERS` apontar para um time). Sem ela, PR de caminho protegido só integra por quebra de vidro | o autor não aprova o próprio PR; 1 assento |
| S5 | Repositório, Actions | manter: permissão padrão do token `read`; "Allow GitHub Actions to create and approve pull requests" desligado; **opcional:** `sha_pinning_required` ligado | o gate e a CI já fixam as ações por SHA |
| S6 | Organização (decisão de plano) | **opcional, fecha o §3.1 por completo:** plano Enterprise, ruleset de organização com workflow obrigatório `identity-gate` (repositório, caminho e ref da base) | liga o check ao workflow, não ao nome |

**Prova de ativação (da coordenação, depois da integração das duas entregas e dos Settings):** um PR de teste que mede (1) o check `identity-gate` aparece no SHA da cabeça do PR e bloqueia o merge; (2) um workflow candidato que grava um check homônimo **não** libera o PR (decide o §3.1 (i)); (3) um PR mecânico, sem caminho protegido, passa sem humano (decide o S2 com zero aprovações); (4) um PR que toca caminho protegido fica bloqueado sem aprovação válida; (5) com S3 ligado, a conta administradora **não** integra um PR bloqueado. Sem essas cinco leituras o gate **não** é considerado provado.

## 7. Limites declarados

- **Check homônimo:** sem Enterprise (S6) não há mitigação completa; o que existe está no §3.1 e o resto depende de uma medição.
- **Aprovador:** com 1 assento não há aprovador não-autor; S4 é do Owner.
- **O gate não prova que o aprovador é code owner**; isso é da revisão nativa (S2).
- **O gate é detecção sobre o que ele lê:** o verificador lê por linha (limites do guia §6 e §8) e o gate só enxerga os caminhos e as revisões.
- **A definição do `pull_request_target` vem da `develop`:** o próprio PR que muda o gate **não** é julgado por ele e só vale depois de integrado; a mudança do gate é caminho protegido e exige a revisão dupla da coordenação.
- **Nada disto foi exercitado no GitHub real**: a prova é a de ativação do §6.
