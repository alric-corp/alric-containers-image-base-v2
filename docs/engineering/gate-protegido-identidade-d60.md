# Gate protegido da #234 (D60 §5): avaliação do plano, desenho e mapa repositório × Settings

| Campo | Valor |
| --- | --- |
| Item | #234, autoridade independente (D60 §5, #36, comentário 7151423243) |
| Autora | Worker G (Claude Code) |
| Estado | PROPOSTA para revisão dupla independente. A parte de código entra em duas entregas empilhadas (§5), integradas em sequência imediata; **nenhum Settings foi alterado** e o gate só tem efeito depois de integrado na `develop` e de o Owner aplicar a lista do §6 |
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
| Aprovação do último push | REST, `require_last_push_approval`: "the most recent push must be approved by someone other than the person who pushed it" | **existe**; só tem sentido com a segunda conta (S2) |
| Time de code owners inexistente | "If you specify a user or team that doesn't exist or has insufficient access, a code owner will not be assigned" (About code owners) | o `CODEOWNERS` com time inexistente, invisível ou sem escrita **não atribui ninguém e não bloqueia, sem aviso**; a prova de ativação lê a lista de erros do `CODEOWNERS` |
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

**O que o gate faz e o que não faz.** O gate **não** tenta detectar o homônimo. A checagem anterior ("falha se já existe um check com o meu nome no SHA") foi **retirada**: o check que o próprio gate gravou numa avaliação anterior é um homônimo igual ao forjado, de modo que ela bloqueava toda segunda avaliação do mesmo SHA (`ready_for_review`, `reopened`, "re-run") e fazia o PR de caminho protegido nunca passar. A avaliação do gate é **idempotente**: o mesmo SHA, com a mesma base, dá o mesmo veredito em qualquer evento.

**Mitigações reais, em camadas (nenhuma sozinha fecha):**

1. **Nome próprio.** O check do gate se chama `identity-gate` e **nenhum job nem passo de nenhum workflow da base tem esse nome** (teste de contrato). Um check com esse nome só pode vir do gate ou de um workflow candidato.
2. **Fonte fixada no Settings (S1).** O check obrigatório é gravado com `app_id` `15368`, no lugar do `null` de hoje: afasta statuses e apps externos. **Não** distingue o gate de um workflow candidato (os dois são o app GitHub Actions).
3. **Um workflow candidato que forja o check é um arquivo em `.github/workflows/`**, caminho protegido: exige a revisão nativa de code owner (S2). Nenhum job existente da base tem `checks: write`, então só um workflow **editado pelo PR** consegue forjar.
4. **`enforce_admins` ligado (S3).** Sem isso a conta administradora, que as sessões usam, contorna check e revisão (a D60 §3 pede a mesma prova para a PAT da #218).

**Limites declarados.** (i) A listagem da API devolve "the most recent check runs"; se a proteção de branch também considerar o check **mais recente** quando há dois do mesmo nome e app, um falso `success` gravado depois do veredito do gate o substitui. Isso **não está documentado** e só se mede na prova de ativação; **enquanto não houver a medição, trate "o mais recente vale" como verdadeiro.** (ii) Um humano que aprove o PR que traz o workflow falso sem notar deixa o falso check passar: a camada 3 é humana. (iii) No plano `team` não há workflow obrigatório por ruleset, o que ligaria o check ao workflow e ao ref e não ao nome; a mitigação por esse caminho exige o plano Enterprise (S6). **Alternativa, para o Owner decidir:** um **GitHub App próprio**, com `app_id` diferente de 15368, como **fonte** do check, e o S1 fixando o `app_id` dele; nenhum `GITHUB_TOKEN` de workflow candidato o forja. Tem custo e risco próprios (a chave do app vira um segredo que só a `develop` pode alcançar), e **a D59 §3 decidiu não ter GitHub App para a #218**; por isso é uma opção, não algo que esta entrega proponha ligar. Não está implementada nem avaliada além deste parágrafo.

### 3.2 (b) "Nenhuma execução de código candidato" contra "testes de identidade da base contra o verificador do PR"

Rodar o verificador do PR é **executar código candidato**. Isso **não** é feito no contexto `pull_request_target`: ali o token, o cache e os artefatos pertencem à base (o aviso de cache poisoning acima). O requisito anotado no §13 do guia ("rodar os testes de identidade da base contra o verificador do PR") **é substituído** por:

1. **Caminho protegido.** Uma mudança nos arquivos que definem a confiança exige a **revisão nativa de code owner** (S2) sobre o `CODEOWNERS`: o verificador e o gate (`pipeline/scripts/identity_policy_check.py`, `pipeline/scripts/identity_gate.py`), a matriz (`pipeline/identity/`), os workflows (`.github/workflows/`) e as ações locais (`.github/actions/`), as políticas de confiança (`policies/`), o próprio `CODEOWNERS`, os testes que fixam essas regras (`build_tests/test_identity_*.py`, `tests/contracts/test_identity_*.py`) e **o que os workflows privilegiados (os de `id-token`) executam ou leem do repositório**: todo o `pipeline/scripts/` (os scripts se importam), `pipeline/requirements/`, as receitas e versões de `pipeline/melange/` (inclusive `keys/` e `certificates/`), `pipeline/frameworks/`, `pipeline/release/` (o `node_gate.py` roda os `verify-release.sh` e `check-recipe-pins.sh` de lá), `pipeline/reports/`, `pipeline/upload-layouts/`, `pipeline/upload-sbom/`, `pipeline/reports-version.txt`, os dois documentos de dados do ciclo (`pipeline/cycle-schedule-structural.json`, `pipeline/reevaluation.json`), `hosted/` (a conformância que roda depois de a role ser assumida), `tools/smoke/`, `tools/catalog_support/`, `tools/wolfi_monitor/` e `tests/reference_ecr/` (importados pelos scripts e pela conformância), e a **raiz do projeto** que `python -m build` e `pip install` do checkout executam e leem no mesmo job que tem o token: `setup.py` e `pyproject.toml` (o diretório é a variável `$GITHUB_WORKSPACE`, que a busca por palavras não vê, e por isso o recálculo conta a raiz do projeto quando há `python -m build`, `pip install` ou `pip wheel` sobre `$GITHUB_WORKSPACE` ou `.`). Entram também os dois documentos de origens da rota que o ciclo lê (`pipeline/route-origins.json` e `pipeline/route-origins-evidence.json`) e `tests/architecture/` (alcançado pelo recálculo a partir dos scripts e do pacote que os jobs executam; protegido por decisão da coordenação). Entra também `pipeline/mechanical-update/`: o `D19.json` define o que se integra sem humano (caminhos, `kinds`, `authors`), e um PR que o alargue precisa de code owner. A lista está no código do gate, no `CODEOWNERS`, e um teste de contrato **recalcula** o conjunto a partir dos workflows privilegiados: os caminhos que eles citam (também os relativos, com o `working-directory`, e os módulos de `python -m`), as pastas que leem e o **fecho dos `import` locais e das constantes de caminho** dos scripts; o teste falha se algum arquivo alcançado não for protegido, nem a exceção mecânica (§7), nem declarado no §7.
2. **O gate não julga a aprovação.** Ele lê a **árvore do PR como dados** (§4), roda o verificador **da base** sobre ela e **marca no resumo do check** que o PR toca caminho protegido (e quais), mas **não tenta substituir a revisão**. Quem impõe a aprovação de um code owner é a revisão nativa (S2): o gate não consegue resolver os membros de um time de code owners, não vê a permissão de escrita de um aprovador e não tem gatilho de revisão para reavaliar depois da aprovação (a versão anterior julgava a aprovação e, por isso, um PR de caminho protegido nunca passava).
3. **PR mecânico saudável não toca esses caminhos** e passa sem humano (a atualização mecânica da #218 mexe em receitas e travas de versão, não em verificador, matriz, workflow, política nem `CODEOWNERS`).
4. A **CI normal** (`pull_request`, token só de leitura, sem segredos) continua rodando a suíte, inclusive os testes de identidade, contra o código do PR; é **detecção** e o PR pode editá-la. O gate **não depende dela**.

**Sem S2 o caminho protegido não é imposto por nada além da CI e da revisão voluntária:** o gate passa um PR que só muda o verificador. É assim que o desenho divide o trabalho: o gate prova o que **lê** (a árvore, com o verificador da base) e a revisão de code owner prova o que **só uma pessoa** prova.

### 3.3 O limite do plano de 1 assento

A organização tem **1 assento** e as sessões usam a conta do Owner. Um PR de caminho protegido aberto por ela **não tem aprovador elegível**, porque o autor não aprova o próprio PR. Sem uma segunda conta com permissão de escrita (decisão e custo do Owner), os PRs de caminho protegido só se integram por **quebra de vidro** consciente. Como esses caminhos incluem o verificador, os workflows, a matriz, as políticas e os scripts que os workflows privilegiados chamam, a quebra de vidro **vira rotina** até haver a segunda conta. Um ruleset de repositório (que o plano oferece) com lista de bypass por pull request, em vez de desligar o `enforce_admins`, deixa registro do bypass e é uma alternativa à quebra de vidro; não foi medido. A quebra de vidro **não passa por gate nenhum**: mudar o Settings não é um PR. Por isso cada uma exige **registro obrigatório** na #234 (quem, quando, qual PR, por quê) e a religação imediata.

## 4. Desenho do gate

`pipeline/scripts/identity_gate.py` (biblioteca padrão) e `.github/workflows/identity-gate.yml`.

**Workflow** (gatilho `pull_request_target` para a `develop`, tipos `opened`, `reopened`, `synchronize`, `ready_for_review`): `permissions` só `contents: read`, `pull-requests: read` e `checks: write` (necessária para gravar o check no SHA do PR; **sem `secrets`**, sem cache, sem `id-token`, sem `actions/checkout` do head, sem `setup-*` que leia arquivo do PR). Os passos: (1) `actions/checkout` fixado por SHA da **base** (a `develop`, o `github.sha` do evento), sem credenciais persistidas; (2) `actions/setup-python` fixado por SHA com `python-version` explícito, sem `cache` nem arquivo de versão, e o caminho absoluto do interpretador pela saída; (3) um passo que chama `"$GATE_PYTHON" -I -B "$GITHUB_WORKSPACE/pipeline/scripts/identity_gate.py"` da base. Concorrência por número de PR (`cancel-in-progress: true`: só o último SHA importa). **O conteúdo exato do arquivo é fixado por SHA-256 na chave `rules.pull_request_target_allowed` da base** (§5).

**Script, na ordem (qualquer erro é falha fechada e grava `failure` no SHA do evento):**

1. Lê o evento de `GITHUB_EVENT_PATH` (dados, nunca interpolados em shell) e valida o formato do número, dos SHA, do repositório e do login. O **host da API e o do repositório são constantes do código** (`https://api.github.com` e `https://github.com`): nenhuma variável de ambiente os troca, então uma edição do workflow não manda o token a outro lugar; a branch protegida também é uma constante (`develop`).
2. Relê o PR pela API: o SHA da cabeça tem de ser o do evento (se mudou, grava `failure` para o SHA antigo e sai; o evento do novo SHA virá), o estado `open`, a base a `develop`, e a cabeça **contém a base** (`behind_by` igual a 0, coerente com o `strict` da proteção).
3. **Traz a árvore do PR como dados:** um repositório bare **vazio e separado** do checkout da base; `git fetch --no-tags --depth=1 <url> refs/pull/<n>/head`, com `transfer.fsckObjects` e **o token só na configuração do ambiente daquele único processo** (nunca na linha de comando, nunca nos outros `git`); o commit buscado tem de ter o SHA do evento; todo `git` tem tempo-limite. Lista a árvore com `git ls-tree -r -z --full-tree`.
4. **Recusa symlink e submódulo:** qualquer entrada de modo `160000` em qualquer lugar, e qualquer `120000` cujo **primeiro componente** seja `.github`, `pipeline` ou `policies` (inclusive um symlink com esse nome), é `failure`; também um componente `.git`, um caminho fora do repositório e um modo inesperado. Limites de tamanho e de quantidade dos arquivos lidos.
5. Materializa **só** os arquivos que o verificador lê (a matriz, os workflows de `.github/workflows/` e as ações de `.github/actions/`) num diretório de dados, por `git cat-file --batch` (bytes crus: sem filtros, sem atributos, sem `export-ignore`).
6. Roda **só o verificador da base**, por caminho absoluto e `-I -B`, com `--repo-root <dados>` e `--base-matrix <matriz da base>`, num diretório de trabalho vazio e com o ambiente limpo (sem o token). Saída 0 é aprovada; 1 lista violações; 2 é falha.
7. Lista os arquivos do PR (`GET /pulls/<n>/files`, com paginação; mais de 3000 é `failure`) e **registra no resumo** quais são caminho protegido (inclui o nome anterior em renomeações). Não decide por isso.
8. Relê a cabeça antes de gravar; se mudou, nunca grava sucesso.
9. Grava o check `identity-gate` **no SHA da cabeça do PR** (`POST /check-runs` com `head_sha` do evento), `success` só se o verificador da base aprovou a árvore, com um resumo **sem texto cru do PR**: toda linha impressa ou gravada passa por um filtro que troca quebra de linha, controle e `::` (um nome de arquivo com `::add-mask::` não vira comando do runner) e que troca o caminho temporário do runner por um marcador.

**O veredito é o check, não a saída do job.** O job de `pull_request_target` é registrado no commit da `develop`; se saísse com erro a cada PR bloqueado, deixaria uma falha vermelha lá, sem informação. Por isso o script termina com 0 quando conseguiu gravar o check (sucesso ou falha) e só sai com erro (2 evento ilegível, 3 check não gravado) quando não há veredito: com o check ausente, a proteção da branch continua bloqueando (o check é obrigatório).

**Evento que não chega:** o workflow só dispara para PR com base `develop` e para os quatro tipos acima. Um PR aberto contra outra base e depois **redirecionado** para a `develop` não gera evento até o próximo push (o tipo `edited` não está na lista); como o check é obrigatório, ele fica bloqueado por **ausência**, que é a falha fechada, e um push (ou `reopened`) dispara o gate.

**Idempotência.** O veredito é função do SHA da cabeça e do conteúdo da base na hora; não depende de ter havido avaliação antes. `opened`, `ready_for_review`, `reopened` e o re-run dão o mesmo resultado. Um teste roda o gate contra uma API que **devolve o que ele mesmo gravou** (inclusive os checks anteriores na listagem) e exige o mesmo veredito nos quatro eventos.

**O que o gate recusa por regra:** qualquer `pull_request_target` fora do arquivo nomeado em `rules.pull_request_target_allowed` **e só com o conteúdo cujo SHA-256 a base fixa**; no arquivo fixado, ainda, outros gatilhos, `id-token`, role, `secrets.`, cache, o head do PR e `refs/pull/` (verificador, só da base).

## 5. Mapa exato: o que fica no repositório

| Onde | O quê | Entrega |
| --- | --- | --- |
| `pipeline/scripts/identity_policy_check.py` | exceção nominal ao V-6 com o SHA-256 do conteúdo (`pull_request_target_allowed`, só da base), `--base-matrix`, isenção de destrutivas por ação, V-4 sem a dispensa ampla, prefixos de escrita | 1 |
| `pipeline/identity/matriz-identidades-autonomia.json` | as regras novas (inclui o SHA-256 do `identity-gate.yml`), a função `identity_gate`, depois o workflow | 1 e 2 |
| este documento e o guia | avaliação, desenho, limites, lista do §6 | 1 |
| `pipeline/scripts/identity_gate.py` | o gate (implementado na entrega 2; testes em `build_tests/test_identity_gate.py`) | 2 |
| `.github/workflows/identity-gate.yml` | o workflow | 2 |
| `.github/CODEOWNERS` | os caminhos protegidos | 2 |
| `build_tests/test_identity_gate.py`, `tests/contracts/test_identity_gate_workflow.py` | testes do gate e do workflow, com mutantes | 2 |

**Por que duas entregas empilhadas, e a janela entre elas.** A CI do PR julga com o verificador **da base**. Um PR que traz o workflow `pull_request_target` junto com a exceção ao V-6 seria recusado pelo verificador da base, que ainda não conhece a exceção. É o "primeiro passo inerte" que o guia descreve: a entrega 1 leva a chave com o SHA-256 (que o verificador da base ainda ignora) e o código do verificador; a entrega 2 leva o workflow, que o verificador da base, já com a chave, aceita. A entrega 2 só tem CI verde depois da integração da 1. **Entre a integração da 1 e a da 2 a base já nomeia o `identity-gate.yml`, mas só com o conteúdo fixado**: um PR que traga esse nome com outro conteúdo (por exemplo `contents: write`, o checkout do commit de merge do PR, um cache por chave, `secrets['X']`) é refusado pelo SHA-256 e não por uma lista de trechos; com o conteúdo fixado, ele é o próprio gate revisado. **A coordenação integra a 1 e a 2 em sequência imediata.**

**Mudar o gate leva dois PRs, com o primeiro passo inerte.** O conteúdo do `identity-gate.yml` é parte da regra: qualquer mudança nele (até um espaço ou uma quebra de linha) é outro conteúdo. O caminho é (1) um PR que **acrescenta** o novo SHA-256 à lista da chave e **não** muda o arquivo (o verificador da base aplica só a chave da base, então o PR passa; a CI imprime `INFO inert first step` e só a revisão o vê) e, depois de integrado, (2) um PR que muda o arquivo e **retira** o SHA-256 antigo. Entre os dois a base aceita os dois conteúdos. Mexer na chave e no arquivo no mesmo PR é recusado.

## 6. O que fica em Settings: lista exata ao Owner (nada foi alterado)

Cada item diz **o que mudar**, **por quê** e **o que o gate assume**. O JSON exato da proteção de branch está num arquivo local do pacote, com placeholders, fora do GitHub.

**Ordem de aplicação (importa):** S4, depois S1, a medição, S2, e **S3 por último**. Com 1 assento e as sessões na conta administradora, S3 antes de S4 trava toda a integração: o autor não aprova o próprio PR e, com a revisão de code owner ligada e sem segunda conta, nenhum PR da conta do Owner tem aprovador; sem S3 o administrador ainda integra.

| # | Onde | Mudança | Por quê |
| --- | --- | --- | --- |
| S4 | Organização | **decisão:** uma segunda conta com permissão de escrita para ser code owner e aprovadora, e o time que o `CODEOWNERS` nomeia (`factory-code-owners`), **visível e com escrita** | o autor não aprova o próprio PR; 1 assento. Um time inexistente ou sem escrita é **ignorado em silêncio**: "If you specify a user or team that doesn't exist or has insufficient access, a code owner will not be assigned" (About code owners) |
| S1 | Proteção da `develop` (ou ruleset de repositório, que o plano oferece) | acrescentar o check obrigatório **`identity-gate`**, com fonte **GitHub Actions** (`app_id` 15368), mantendo "Suite and architecture tests (Python 3.15)"; **trocar o `app_id` nulo desse também por 15368**; manter `strict` | o check do gate no SHA certo, e fonte fixada |
| S2 | Proteção da `develop` | **"Require a pull request before merging"** ligado (sem a regra de PR a revisão não vale e o administrador empurra direto); **"Require review from Code Owners"** ligado, com a exigência de aprovações no menor valor que a proteção aceitar (a prova de ativação mede se **zero** deixa o PR mecânico sem humano); **"Dismiss stale pull request approvals when new commits are pushed"** ligado; e, **quando houver a segunda conta**, **"Require approval of the most recent reviewable push"** (o último push tem de ser aprovado por quem não o fez) | a imposição do caminho protegido (§3.2), que o gate não julga |
| S3 | Proteção da `develop` | **`enforce_admins` ligado** ("Do not allow bypassing the above settings"), **por último** | sem isso a conta administradora, que as sessões usam, contorna check e revisão |
| S5 | Repositório, Actions | manter: permissão padrão do token `read`; "Allow GitHub Actions to create and approve pull requests" desligado; **ligar `sha_pinning_required`** e **trocar "all" por uma lista de ações permitidas** (só as que os workflows usam, fixadas por SHA) | o gate e a CI já fixam as ações por SHA; fecha o que um workflow candidato pode usar |
| S6 | Conta da PAT da #218 | a conta da PAT (`FACTORY_MECHANICAL_UPDATE_PAT`) **sem bypass e sem administração** (nem por papel de administrador nem por lista de bypass de ruleset) | com S2 e S3 ligados a PAT é só mais um autor; se for administradora ela contorna tudo (a D60 §3 pede a prova de recusa) |
| S7 | Organização (decisão de plano) | **opcional:** plano Enterprise, ruleset de organização com workflow obrigatório `identity-gate`; **ou** um GitHub App próprio como fonte do check (§3.1, com a ressalva da D59 §3) | liga o check ao workflow, não ao nome |

**Efeito de S3 nas sessões.** Com `enforce_admins` ligado a conta do Owner passa a não poder: empurrar direto na `develop`, integrar com check vermelho ou ausente, integrar um PR empilhado cuja CI não roda, nem passar por cima de uma aprovação exigida. **Cada quebra de vidro** (desligar S3 e S2, integrar, religar) **exige registro** na #234 com quem, quando, qual PR e por quê, porque a mudança de Settings não passa por gate nenhum.

**Prova de ativação (da coordenação, depois da integração das duas entregas e dos Settings), nove leituras com PR descartável.** (1) O check `identity-gate` aparece no SHA da cabeça do PR e bloqueia o merge; (2) um workflow candidato que grava um check homônimo **não** libera o PR (decide o §3.1 (i)); (3) um PR mecânico, sem caminho protegido, passa sem humano (decide o S2 com zero aprovações), **e um PR que toca só `pipeline/melange/image-base-nodejs-22.yaml` ou `-24.yaml` não pede revisão ao time** (prova que a linha sem dono do `CODEOWNERS` tira o dono; um PR que toca também `pipeline/melange/keys/` pede, e um PR que muda `pipeline/mechanical-update/D19.json` pede o time); (4) um PR que toca caminho protegido fica bloqueado **pela revisão nativa** sem aprovação e passa com a aprovação de code owner; um novo push a invalida; (5) com S3 ligado, a conta administradora **não** integra um PR bloqueado; (6) **reavaliar o mesmo SHA depois da aprovação** (`ready_for_review`, `reopened` e re-run) dá o mesmo veredito e o PR integra; (7) **a lista de erros do `CODEOWNERS`** (o endpoint REST de erros) vem vazia, e o time existe, é visível e tem escrita; (8) **um PR da PAT da #218 integra** com S2 e S3 ligadas, sem bypass; (9) um PR aberto como rascunho e marcado `ready_for_review` recebe o check. Sem as nove leituras o gate **não** é considerado provado.

## 7. Limites declarados

- **Check homônimo:** não há mitigação completa no plano `team`; o que existe está no §3.1, o limite "o mais recente vale" é tratado como verdadeiro até a medição, e as saídas (Enterprise ou um App próprio) são decisão do Owner.
- **Aprovador:** com 1 assento não há aprovador não-autor; S4 é do Owner, e até lá a quebra de vidro é rotina.
- **O gate não impõe aprovação**, só a registra no resumo: a imposição do caminho protegido é a revisão nativa de code owner (S2) e depende de o time do `CODEOWNERS` existir e ter escrita.
- **O gate é detecção sobre o que ele lê:** o verificador lê por linha (limites do guia §6 e §8). Um `on` em forma de YAML que o leitor não entende (`on :`, uma lista ou um mapa de fluxo na linha seguinte, um alias, uma âncora, uma tag, um escalar de bloco) **não é lido, e por isso é recusado**: zero gatilhos, ou um `on` por alias, âncora, tag ou escalar de bloco, é violação V-6 em todo workflow (falha fechada), e o SHA-256 do arquivo que a base nomeia (o gate) é conferido **sem depender do que o leitor viu**. Fora do mapa, também são recusados: um valor em fluxo de `on` que não fecha na mesma linha, qualquer chave `?` no bloco `on`, escapes `\x`, `\u` e `\U` dentro de aspas no bloco `on`, e a palavra `pull_request_target` fora de comentário (o que pega a chave com tag ou âncora). O que continua fora é uma forma que ainda esconda o gatilho **sem** nenhuma dessas marcas; quem segura isso é o caminho protegido.
- **A definição do `pull_request_target` vem da `develop`:** o próprio PR que muda o gate **não** é julgado por ele e só vale depois de integrado; o conteúdo do arquivo é fixado por SHA-256 e a mudança leva dois PRs (§5).
- **Fora do caminho protegido, lidos pelos workflows privilegiados, declarados e fixados por teste** (a lista exata do que o teste de contrato do §3.2 aceita fora):
  - `src/distroless_factory/` inteiro: é o pacote que os scripts importam e que roda com a role, mas protegê-lo poria quase todo PR sob revisão de code owner; fica na revisão comum (limite declarado desde o #277);
  - `docs/engineering/contrato-composicao-cli-cl-09.md`: o `promote-dev.yml` só calcula o SHA-256 dele para o registro, não o executa.
- **`tests/architecture/` é protegido por decisão da coordenação, e o motivo verdadeiro é este:** a pasta é alcançada pelo recálculo por **constantes de caminho em docstrings** do pacote que os scripts importam, não porque um job com a role a execute. Fica protegida porque os testes de arquitetura (as fronteiras de importação, o que a camada de domínio pode importar) são postura de segurança, as duas revisões concordaram que a proteção não causa dano e a coordenação decidiu mantê-la. Se o recálculo passar a ignorar docstrings, o prefixo pode sair em uma linha no gate e no `CODEOWNERS`.
- **Exceção mecânica (D60 §5, decisão da coordenação; `MECHANICAL_PATHS` é derivado do `D19.json` em tempo de execução, sem literal no gate):** os arquivos que a atualização mecânica da D19 reescreve ficam **fora** do caminho protegido e do `CODEOWNERS` (linha sem dono, depois das protegidas: a última regra que casa vale). São a expansão por unidade dos `paths` de `pipeline/mechanical-update/D19.json`, hoje exatamente:
  - `pipeline/melange/image-base-nodejs-22.yaml`
  - `pipeline/melange/image-base-nodejs-24.yaml`

  Eles são receitas (dados, `.yaml`) que o build lê; a cobertura deles é o **contrato mecânico da #218** (lista fechada de caminhos, gerador, `TRUST_BINDING` a jusante), não o code owner. Todo o resto de `pipeline/melange/` continua protegido, inclusive `keys/` e `certificates/`. Um teste de contrato equipara `MECHANICAL_PATHS` à expansão do D19 (um caminho novo no D19 falha o teste: tem de ser olhado, e **se ele for executado com a role a entrega para e volta à coordenação**) e prende que cada um não é protegido e que todo outro arquivo da pasta é.
  - **Teto no código:** a derivação do `D19.json` tem um **teto no gate**, que um D19 alargado não move: só pode ficar isento um caminho em `pipeline/melange/`, **de um nível**, terminado em `.yaml`, sem ponto inicial, fora de `keys/` e de `certificates/` (que um nível já exclui) e nunca em `pipeline/mechanical-update/`. **Uma entrada fora do teto anula a exceção inteira** (falha fechada: todo caminho fica protegido), e o resumo do check diz que a exceção ficou **vazia** e por quê (documento ausente, JSON inválido, estrutura inesperada ou o caminho fora do teto), para não sumir em silêncio. Testes com o D19 alargado para o gate, o verificador, a matriz, `setup.py`, `pyproject.toml`, `policies/`, `hosted/`, `keys/`, `certificates/`, o próprio `D19.json` e os workflows.
  - **A exceção é por caminho, não por autor:** um PR **humano** que mude só essas duas receitas também fica sem code owner e sem anotação do gate. É risco aceito pela coordenação.
  - **O contrato da #218 só vale no caminho automático:** a lista fechada, o gerador e o `TRUST_BINDING` julgam o PR mecânico; um PR humano nas mesmas receitas não passa por eles.
  - **As receitas não são só dados:** têm passos de build (`pipeline:`) que o build executa; chamá-las de dados descreve o que o contrato mecânico confere (versão, época, URL, SHA-256), não o que o build faz com elas. A leitura de ativação 3 mede a linha sem dono, e o PR que muda `pipeline/mechanical-update/D19.json` tem de pedir o time.
- **Nada disto foi exercitado no GitHub real**: a prova é a de ativação do §6.
