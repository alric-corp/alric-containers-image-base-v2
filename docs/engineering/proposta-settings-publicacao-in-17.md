# IN-17 — Proposta de Settings e plano de publicação do histórico da V2

| Informação | Valor |
| --- | --- |
| Task | IN-17, Issue [#57](https://github.com/alric-corp/alric-containers-image-base-v2/issues/57): M4-02, M4-07 e R7 do roadmap |
| Pedido | [IMPLEMENTATION_REQUEST](https://github.com/alric-corp/alric-containers-image-base-v2/issues/57#issuecomment-6564956464) do Kiro Conductor, 2026-11-01T22:40:04Z |
| Papéis | Claude Code redige; o Codex revisa de forma independente; o owner decide e aceita |
| Base | `8ed37a731d9bf4257699c621891573ee7b99d45c`, o `develop` local (IN-11 etapa 3) |
| Estado | **PROPOSTA.** Este documento não aplica Settings, não publica histórico e não executa o CI. Cada aplicação depende de uma decisão e de uma autorização próprias do owner |
| Estado do GitHub | 33 leituras GET, de 2026-11-01T22:47:16Z a 22:55:06Z (§2) |

## 0. Fontes e convenções

**Rótulos:**

- **[REQ]** requisito ou decisão já registrados numa fonte citada;
- **[PROP]** proposta deste documento, sem efeito até a decisão do owner;
- **[PREM]** premissa: comportamento esperado da plataforma, ainda não comprovado nesta V2;
- **[ND]** dado não verificado ou indisponível, com quem o confirma;
- **[DEC]** decisão do owner, com o estado atual.

**Como citar:**

- `{ALIAS:n}` e `{ALIAS:n-m}` apontam linhas do objeto da tabela abaixo;
- `L-nn` é uma leitura GET do §2;
- `Dnn` é uma página da documentação do GitHub, salva no pacote de evidências com o SHA-256.

Uma fonte fora da base é só consulta. Citá-la não a integra.

| Alias | Objeto | Estado da fonte |
| --- | --- | --- |
| `RM` | `V2@8ed37a731d9bf4257699c621891573ee7b99d45c:docs/engineering/roadmap-v2.md` | base |
| `DP` | `V2@8ed37a731d9bf4257699c621891573ee7b99d45c:docs/engineering/decisoes-pre-v2-00.md` | base |
| `AC` | `V2@8ed37a731d9bf4257699c621891573ee7b99d45c:docs/engineering/acordo-de-trabalho.md` | base |
| `CL10` | `V2@8ed37a731d9bf4257699c621891573ee7b99d45c:docs/engineering/contrato-ambiente-aws-cl-10.md` | base |
| `CI` | `V2@53573136f97976e01eb8ce6e7b8e577a1053d550:.github/workflows/ci.yml` | IN-13: aceite do owner limitado à entrega local; não integrado |
| `CIDOC` | `V2@53573136f97976e01eb8ce6e7b8e577a1053d550:docs/engineering/ci-v2.md` | IN-13, idem |
| `PH` | `V2@a84519d674b5dd592161dcf0c1332768abf70150:docs/engineering/github-projects/README.md` | CL-16 (G-1): aceito, não integrado |
| `PROT` | `V2@a84519d674b5dd592161dcf0c1332768abf70150:docs/engineering/github-projects/protocolo-handoff.md` | CL-16, idem |
| `AG` | `V2@dca601c2f78183c4fae6f88fc4aa267f8083597d:AGENTS.md` | IN-10 (G-2): aceito, não integrado |
| `AC10` | `V2@dca601c2f78183c4fae6f88fc4aa267f8083597d:docs/engineering/acordo-de-trabalho.md` | IN-10, idem |
| `LEV` | `ARQ@92506caf115f95b7ce6e5b63df32ac77462a8a124fc29389f7b5efe4acc6d888:backlog-v2-20261031T0338Z/decisoes-pendentes.md` | levantamento de 2026-10-31, fora do Git; o prefixo é o SHA-256 do arquivo |

Na base, os mesmos documentos são estes: [roadmap](roadmap-v2.md), [decisões antes da V2-00](decisoes-pre-v2-00.md), [acordo de trabalho](acordo-de-trabalho.md) e [CL-10](contrato-ambiente-aws-cl-10.md).

**Documentação do GitHub consultada.** Cada página foi baixada por GET e tem o SHA-256 registrado. Os trechos usados aqui aparecem literalmente no texto visível da página.

| ID | Página | Instante (UTC) | SHA-256 |
| --- | --- | --- | --- |
| `D01` | <https://docs.github.com/en/actions/reference/workflows-and-actions/deployments-and-environments> | 2026-11-01T22:55:55Z | `43f978e53bc78c6a28ab07956e21299f219d051fb9d75be2155699cd97aa9649` |
| `D02` | <https://docs.github.com/en/actions/reference/security/oidc> | 2026-11-01T22:55:56Z | `3456f8f2725c12b7e70c0b512fc27273e87f477c12b85029522e9b8d9b50d75a` |
| `D03` | <https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-protected-branches/about-protected-branches> | 2026-11-01T22:55:56Z | `fa9dd6d4f3b6d76db74160bcf55abcd34e9af7c40c5b66e5af39e9e74261b9fb` |
| `D04` | <https://docs.github.com/en/get-started/learning-about-github/githubs-plans> | 2026-11-01T22:55:56Z | `56e5b7f690e7d117af68a79be3c4b5bb9eef47e8c4b2558e58c809ddce4e1331` |
| `D05` | <https://docs.github.com/en/actions/how-tos/deploy/configure-and-manage-deployments/manage-environments> | 2026-11-01T22:55:57Z | `97aa90b178f03794c9ca8577a4921b4dbcf0f6b47fa6b2adc448c5061bc5b4b9` |
| `D06` | <https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/configuring-pull-request-merges/about-merge-methods-on-github> | 2026-11-01T22:59:17Z | `4685ac12ac6a19fec825566e7baa829752ea6e33f1f054cae23efdb83a7ae91b` |
| `D07` | <https://docs.github.com/en/pull-requests/collaborating-with-pull-requests/reviewing-changes-in-pull-requests/approving-a-pull-request-with-required-reviews> | 2026-11-01T22:59:29Z | `fea3b661bec2277ea2215af8c43fd96f8cbc446a676b661efe53b3db86fc2616` |
| `D08` | <https://docs.github.com/en/rest/branches/branch-protection> | 2026-11-02T14:39:45Z | `e0ba02b192eb4dda8a8c676d497099ab4140ccdfd32c07902823e30762b4719c` |
| `D09` | <https://docs.github.com/en/pull-requests/how-tos/merge-and-close-pull-requests/troubleshooting-required-status-checks> | 2026-11-02T14:39:45Z | `7cc731d2f58baf48da674f19395fa803538dd7b4296d1d6f3fc4ce6e04c0c78a` |

**Descrição OpenAPI oficial.** `OA` é o arquivo `descriptions/api.github.com/api.github.com.json` do repositório `github/rest-api-description`, no commit `e85aa3d17265bc8a2dd9c1e5357705ee206e9d71`, baixado de <https://raw.githubusercontent.com/github/rest-api-description/e85aa3d17265bc8a2dd9c1e5357705ee206e9d71/descriptions/api.github.com/api.github.com.json> em 2026-11-02T14:39:51Z, com SHA-256 `72e362731e73c6adc9b12a4d18eb7dd8e095400ae55d47daab06c54714331b6d`. Dela vêm os schemas da requisição e da resposta da proteção de branch.

A D08, a D09 e a `OA` entraram na correção do F1 e da O1, pelo [IMPLEMENTATION_REQUEST](https://github.com/alric-corp/alric-containers-image-base-v2/issues/57#issuecomment-6570820971) de 2026-11-02.

## 1. Resumo

**O que a proposta entrega:**

- uma matriz de 13 Settings (ST-01 a ST-13, §4);
- os nomes de checks, separados entre proposta e aprovação (§5);
- a coerência com a trust da operator (§6);
- o plano de publicação em 9 passos (PB-01 a PB-09, §7);
- a execução hospedada do CI (§8);
- as cinco decisões existentes e uma nova proposta (§9);
- a ordem de aplicação (AP-01 a AP-11, §10);
- a lista de evidências de R7 (R7-01 a R7-08, §11).

**Achados que mudam a configuração:**

1. **O plano do GitHub limita os Environments.** O repositório é privado (L-01, DEC-07), e a organização está no plano Team, com um assento (L-19). Nesse plano, um repositório privado tem Environments e deployment branches, mas não tem required reviewers nem wait timer (D01). O revisor humano da D8 não pode ser implementado como regra de Environment sem mudar o plano ou a visibilidade (ST-08, DEC-16). Isso explica o "fato novo" da DEC-16: os Environments da V1 só têm `branch_policy` {LEV:124}, como mostra a L-32.
2. **Uma única identidade no GitHub.** A única conta com acesso ao repositório é `TomasAlric`, com papel admin (L-24). A sessão que fez estas leituras autentica como `TomasAlric` (L-23). Os comentários do Conductor no #57 também têm esse autor (L-25). Por isso:
   - a regra de proteção não vale para administradores por padrão (D03), e sem aplicá-la aos administradores ela não impede nenhum agente (ST-03);
   - o autor de um PR não pode aprová-lo (D07), e uma aprovação obrigatória travaria todo PR (ST-04).
   Separar a identidade dos agentes é uma decisão nova, proposta como D-IN17-1 (§9.6).
3. **O botão de merge não preserva o SHA aceito.** O `develop` avança só por fast-forward até um SHA aceito {AG:47-50}. O merge de um PR pelo botão do GitHub cria um commit de merge novo (D06). No `develop`, a proposta usa o PR como veículo do CI e da leitura, e a chegada é um push fast-forward do SHA aceito (ST-04). A documentação de checks descreve outra rota: um PR atualizado e com os checks aprovados pode ser mergeado localmente e enviado por push à branch protegida (D09). Se essa rota é aceita com PR obrigatório e com as demais regras propostas não foi verificado. Ela fica como hipótese a conferir antes da aplicação, sem ser dada como viável nem como inviável (ND-10).
4. **Environment muda o subject do OIDC.** Um job que referencia um Environment recebe o subject `environment:<nome>` em vez de `ref:refs/heads/<branch>` (D02). A trust da operator aceita só `ref:refs/heads/*` {CL10:479}. Por isso, nenhum Environment vai nos jobs que assumem a operator (ST-07, §6).
5. **O CI não roda em PRs para a `main`.** O `ci.yml` da IN-13 só dispara no `develop` {CI:15-19}, e a `main` não existe (L-06). A evidência de R7 é um "PR mergeado em `main` com CI verde" {RM:24}, que hoje não pode ser produzida. Isso fica como lacuna (R7-08).
6. **A proteção depende do CI já estar no `develop`.** Com o ST-02 e o ST-03, só chega ao `develop` um commit com checks verdes. Enquanto o `develop` publicado não tiver o `ci.yml`, um candidato que também não o tenha não recebe esses checks, porque nenhum workflow roda. Por isso, a proteção só pode ser aplicada depois que a IN-13 estiver integrada e publicada no `develop` (PB-04).
7. **Nenhuma das cinco DEC está decidida.** A DEC-08, a DEC-16, a DEC-19, a DEC-20 e a DEC-31 continuam abertas, conforme o [registro do Conductor](https://github.com/alric-corp/alric-containers-image-base-v2/issues/57#issuecomment-6564957078) de 22:40:07Z. Cada uma recebe opções e recomendação, sem escolha pelo owner.

## 2. Estado atual do GitHub

**Como as leituras foram feitas:**

- só GET, pelo `gh api`, de 2026-11-01T22:47:16Z a 22:55:06Z;
- nenhum cabeçalho HTTP gravado, portanto nenhum request ID;
- nenhuma leitura de secrets, variables, hooks, chaves ou tokens;
- os campos de e-mail foram removidos das capturas, com o filtro registrado no pacote.

Uma leitura recusada fica registrada como recusa, não como ausência.

**Abreviações:**

- `{R}` = `/repos/alric-corp/alric-containers-image-base-v2`;
- `{V1}` = `/repos/alric-corp/alric-containers-image-base`;
- `{ORG}` = `/orgs/alric-corp`.

| Leitura | Endpoint | Instante (UTC) | Resultado | O que mostra |
| --- | --- | --- | --- | --- |
| L-01 | `GET {R}` | 2026-11-01T22:47:16Z | ok | privado; `default_branch` = `develop`; merge commit, squash e rebase permitidos; `delete_branch_on_merge` = false; `id` 1424800881 |
| L-02 | `GET {R}/branches?per_page=100` | 2026-11-01T22:47:16Z | ok | uma branch só, `develop`, em `c9111d9c0189676e61e8f89ab1ae8e1b20c12b74`, `protected` = false |
| L-03 | `GET {R}/git/matching-refs/heads/` | 2026-11-01T22:47:17Z | ok | um ref só, `refs/heads/develop` → `c9111d9` |
| L-04 | `GET {R}/git/matching-refs/tags/` | 2026-11-01T22:47:17Z | ok | nenhuma tag |
| L-05 | `GET {R}/branches/develop/protection` | 2026-11-01T22:47:17Z | erro: `Branch not protected (HTTP 404)` | `develop` sem regra de proteção |
| L-06 | `GET {R}/branches/main/protection` | 2026-11-01T22:47:18Z | erro: `Branch not found (HTTP 404)` | a `main` não existe no remoto |
| L-07 | `GET {R}/rulesets?includes_parents=true` | 2026-11-01T22:47:18Z | ok | nenhum ruleset, nem herdado |
| L-08 | `GET {R}/rules/branches/develop` | 2026-11-01T22:47:19Z | ok | nenhuma regra aplicável ao `develop` |
| L-09 | `GET {R}/rules/branches/main` | 2026-11-01T22:47:19Z | ok | nenhuma regra aplicável a `main` |
| L-10 | `GET {R}/environments` | 2026-11-01T22:47:19Z | ok | 0 Environments |
| L-11 | `GET {R}/actions/permissions` | 2026-11-01T22:47:20Z | ok | Actions habilitado; `allowed_actions` = `all`; `sha_pinning_required` = false |
| L-12 | `GET {R}/actions/permissions/workflow` | 2026-11-01T22:47:20Z | ok | token padrão `read`; `can_approve_pull_request_reviews` = false |
| L-13 | `GET {R}/actions/permissions/access` | 2026-11-01T22:47:20Z | ok | `access_level` = `none` |
| L-14 | `GET {R}/actions/permissions/selected-actions` | 2026-11-01T22:47:21Z | erro: `All actions and workflows are allowed on this repository (Conflict)` | não há lista de ações selecionadas, coerente com a L-11 |
| L-15 | `GET {R}/actions/workflows` | 2026-11-01T22:47:21Z | ok | um workflow dinâmico do GitHub, `Dependency Graph` (`dynamic/dependabot/update-graph`); nenhum em `.github/workflows` |
| L-16 | `GET {R}/actions/runs?per_page=5` | 2026-11-01T22:47:21Z | ok | um run, do workflow dinâmico, em `c7d0687`, de 2026-10-31T02:32:32Z |
| L-17 | `GET {R}/actions/oidc/customization/sub` | 2026-11-01T22:47:22Z | ok | `use_default` = true; `use_immutable_subject` = true; prefixo `repo:alric-corp@178685987/alric-containers-image-base-v2@1424800881` |
| L-18 | `GET {R}/pulls?state=all&per_page=10` | 2026-11-01T22:47:22Z | ok | nenhum PR, aberto ou fechado |
| L-19 | `GET {ORG}` | 2026-11-01T22:47:23Z | ok | plano `team`; `seats` = 1, `filled_seats` = 1 |
| L-20 | `GET {ORG}/actions/permissions` | 2026-11-01T22:47:23Z | ok | todos os repositórios; `allowed_actions` = `all`; `sha_pinning_required` = false |
| L-21 | `GET {ORG}/rulesets` | 2026-11-01T22:47:23Z | ok | nenhum ruleset da organização |
| L-22 | `GET {ORG}/actions/oidc/customization/sub` | 2026-11-01T22:47:24Z | erro: `No Actions OIDC custom sub claim template found for the organization alric-corp (HTTP 404)` | a organização não define template próprio |
| L-23 | `GET /user` | 2026-11-01T22:53:01Z | ok | a sessão autentica como `TomasAlric` |
| L-24 | `GET {R}/collaborators?affiliation=all&per_page=100` | 2026-11-01T22:53:01Z | ok | uma conta só, `TomasAlric`, com `role_name` = `admin` |
| L-25 | `GET {R}/issues/57/comments?per_page=100` | 2026-11-01T22:53:01Z | ok | o pedido e o registro do Conductor têm autor `TomasAlric` |
| L-26 | `GET {R}/actions/permissions/fork-pr-workflows-private-repos` | 2026-11-01T22:53:02Z | ok | workflows de fork desligados; sem segredos nem token de escrita para forks |
| L-27 | `GET {R}/branches/develop` | 2026-11-01T22:53:02Z | ok | `protection.enabled` = false; nenhum required check |
| L-28 | `GET {V1}` | 2026-11-01T22:53:31Z | ok | V1 privada; `default_branch` = `develop` |
| L-29 | `GET {V1}/branches?per_page=100` | 2026-11-01T22:53:32Z | ok | na V1, só o `develop` aparece como protegido |
| L-30 | `GET {V1}/branches/develop/protection` | 2026-11-01T22:53:32Z | ok | perfil da V1: PR obrigatório com 0 aprovações; checks `Unit & integration tests` e `Repository & workflow lint`, com `strict` e a origem fixada no app 15368; `enforce_admins` = false; sem force push nem exclusão; histórico linear não exigido |
| L-31 | `GET {V1}/branches/main/protection` | 2026-11-01T22:53:33Z | erro: `Branch not found (HTTP 404)` | a V1 também não tem `main` |
| L-32 | `GET {V1}/environments` | 2026-11-01T22:53:33Z | ok | `DEV`, `HOM` e `lab-image-base-infra`, cada um só com `branch_policy` |
| L-33 | `GET {R}/issues?state=all&per_page=100` | 2026-11-01T22:55:06Z | ok | os Issues citados abaixo, com o estado: KI-09 #20, CO-06-R #5, IN-14 #29 e IN-15 #32 abertos; IN-10 #10 e CL-16 #6 fechados |

**Fatos derivados:**

- **F-01.** O `develop` local (`8ed37a7`) está 10 commits à frente do remoto (`c9111d9`, L-02), sem nenhum atrás. Conferido com `git rev-list --left-right --count origin/develop...8ed37a7`, que dá `0 10`. O avanço é fast-forward.
- **F-02.** Nenhum dos 10 commits de `c9111d9..8ed37a7` cita `#N`. Por isso, nenhum tem palavra de fechamento seguida de Issue, que fecharia um Issue ao chegar à branch padrão {PH:176-177}.
- **F-03.** Em 2026-10-18, `decisoes-pre-v2-00.md` registrava "`main` em `7d1a379`" {DP:8}. Hoje a `main` não existe (L-06). O `7d1a379` ("Initial commit") é ancestral de `8ed37a7`. **[ND]** Como a `main` deixou de existir não foi verificado. Confirma: o owner ou o Conductor.
- **F-04.** O `develop` remoto não tem a CL-10, que só existe localmente. O roadmap já registra que "o histórico V2 não foi publicado" {RM:47}.
- **F-05.** As entregas aceitas fora do `develop` local não são ancestrais de `8ed37a7`, conferido com `git merge-base --is-ancestor`. São elas:
  - IN-13 `5357313`;
  - CO-06 `b20ef8d`, com aceite limitado;
  - IN-10 `64fe487` e `dca601c`;
  - CL-16 `a84519d`;
  - CL-17 `81eb964`;
  - CL-18 `0edced1`.
- **F-06.** O candidato de integração da IaC, `645757bbb76ea2f35b019518531f7ab41e813385`, também está fora do `develop`. Ele recebeu [REVIEW_RESULT BLOCKED](https://github.com/alric-corp/alric-containers-image-base-v2/issues/5#issuecomment-6564965752) do Codex às 22:40:55Z, pelo PV-2.
- **F-07.** A visibilidade mudou desde a CL-16. O `README.md` do protocolo registra `visibility: PUBLIC` em 2026-10-25 {PH:181}, e hoje o repositório é privado (L-01), pela DEC-07 {LEV:19}. A regra de divulgação da CL-16 continua valendo mesmo assim.

## 3. Restrições que a proposta respeita

- **RS-1. Plano Team, repositório privado.**
  - Required reviewers e wait timer em Environment só existem em repositório público (D01).
  - Deployment branches existem em repositório privado (D01), e Environments também (D05).
  - O plano Team lista "Protected branches" entre os recursos para repositório privado (D04).
  - **[ND]** Rulesets: a disponibilidade em repositório privado no Team não foi confirmada pelas páginas lidas. A L-07 devolveu lista vazia, o que não prova que um ruleset possa ser criado. Confirma: o read-back da primeira aplicação, se o owner escolher ruleset.
- **RS-2. Uma identidade só.**
  - A L-23, a L-24 e a L-25 mostram que todos atuam como `TomasAlric`, admin.
  - Por padrão, a regra de proteção não vale para administradores (D03). Na restrição de quem pode fazer push, quem é admin sempre pode (D03). A D03 também permite aplicar a regra aos administradores, que é o ST-03.
  - O autor de um PR não pode aprová-lo (D07).
  - Qualquer identidade com escrita pode gravar o estado de um status check (D03). Por isso, a origem do check precisa ser fixada no app.
- **RS-3. Trust vigente da operator, sem mudança.**
  - Subject `repo:alric-corp@178685987/alric-containers-image-base-v2@1424800881:ref:refs/heads/*` {CL10:479}, com `use_default` e `use_immutable_subject` {CL10:488}, iguais à L-17.
  - A trust não impõe Environment {CL10:489}, e a M4-01 proíbe ampliá-la para Environment por inferência {RM:115}. A trust é a DEC-37 {LEV:23}, já decidida.
- **RS-4. Integração por SHA aceito.**
  - O `develop` avança só por `git merge --ff-only` até um SHA aceito {AG:47-50}; o checkout principal passou a `develop` {AC10:201-202}.
  - A forma de integração é `merge --no-ff` seguido de fast-forward {PROT:212}, e `INTEGRATED` é ancestralidade {PROT:216}.
  - `squash` e `cherry-pick` só entram com necessidade registrada {AG:60-63}.
- **RS-5. CI da IN-13 como proposta.**
  - Gatilhos só no `develop` {CI:15-19}, permissão `contents: read` {CI:21-22}, sem AWS, OIDC nem segredos {CI:11-12}.
  - Os nomes de job e de check são proposta para a DEC-31 {CI:12} {CIDOC:81}.
- **RS-6. Limites.**
  - Push, PR e merge remoto só com autorização explícita do owner {AC:109} {AG:85-87}.
  - Settings só com autorização específica do owner {AC:153}.
  - A decisão da trust não autoriza workflow, push nem janela {CL10:491}.
  - As exceções de push já usadas valem só para o envio que nomeiam (§7.4).

## 4. Matriz de Settings propostos

**Governança da matriz:**

- As linhas são propostas **[PROP]**. Nenhuma está aprovada.
- A coluna "Decisão" nomeia a decisão que rege a linha. Todas estão abertas, salvo a DEC-37, decidida e mantida, e a D-IN17-1, que é proposta.
- "Aplicação futura" descreve como aplicar depois da decisão, por quem tiver autorização.
- "Read-back" é a leitura GET que confirma a aplicação, feita por um agente diferente de quem aplicou. Segue o critério que o acordo aplica ao read-back de infraestrutura {AC:25}.

| ID | Objeto | Estado atual | Valor proposto | Decisão |
| --- | --- | --- | --- | --- |
| ST-01 | `develop`: regra de proteção, force push e exclusão | sem regra (L-05) | regra clássica; sem force push; sem exclusão; sem histórico linear | DEC-31 |
| ST-02 | `develop`: required status checks | nenhum (L-27) | os dois checks da IN-13, com a origem fixada no GitHub Actions, depois do primeiro run | DEC-31 |
| ST-03 | `develop`: aplicar a regra aos administradores | n/a | aplicar (`enforce_admins`) | DEC-31, com a D-IN17-1 |
| ST-04 | `develop`: PR obrigatório e aprovações | n/a | não exigir PR; 0 aprovações | DEC-31, com a DEC-08 |
| ST-05 | métodos de merge e branch padrão | três métodos; padrão `develop` (L-01) | só merge commit; padrão `develop` | DEC-31 e DEC-20 |
| ST-06 | `main`: criação, ponto inicial e proteção | não existe (L-06) | criar em `7d1a379`; PR obrigatório com 0 aprovações; checks; aplicar aos admins | DEC-08 e DEC-20 |
| ST-07 | Environment para os jobs DEV que assumem a operator | 0 Environments (L-10) | nenhum | DEC-31; a DEC-37 não muda |
| ST-08 | Environment HOM e revisor humano (D8) | 0 Environments (L-10) | nenhum agora; o revisor da D8 fora das regras de Environment | DEC-16 |
| ST-09 | Actions: permissões padrão do `GITHUB_TOKEN` | `read`; sem aprovar PR (L-12) | manter | DEC-31 |
| ST-10 | Actions: ações permitidas e pin por SHA | `all`; sem pin obrigatório (L-11) | `selected`, só ações do GitHub; pin por SHA obrigatório | DEC-31 |
| ST-11 | Actions: forks e acesso de outros repositórios | desligados; `none` (L-26, L-13) | manter | DEC-31 |
| ST-12 | OIDC: template do subject | padrão, imutável (L-17) | manter, sem mudança | DEC-37, decidida |
| ST-13 | fechamento automático e workflows nativos do Project | não legível por GET | confirmar pela interface antes de qualquer PR | DEC-26 |

#### ST-01 — `develop`: regra de proteção, force push e exclusão

- **Fundamento:** R7 exige "proteção de branch" {RM:24}. A M4-02 trata Settings {RM:116}. A DEC-31 registra o `develop` sem proteção {LEV:111}.
- **Estado atual:** sem regra (L-05, L-27).
- **Valor proposto:** **[PROP]** uma regra clássica de proteção no `develop`, com estes valores:
  - `allow_force_pushes` = false;
  - `allow_deletions` = false;
  - `required_linear_history` = false. Um histórico linear recusa commits de merge (D03) e quebraria a integração por `merge --no-ff` {PROT:212};
  - `required_signatures` = false, porque nenhuma assinatura de commit foi decidida;
  - `lock_branch` = false;
  - `required_conversation_resolution` = false.
- **Alternativas:**
  - um ruleset equivalente (DEC-31, opção b {LEV:112}), com a disponibilidade em aberto (RS-1);
  - nada até a M4-01 (DEC-31, opção c).
- **Decisão:** **[DEC]** DEC-31, aberta.
- **Efeito:**
  - por padrão, o GitHub bloqueia force push numa branch protegida (D03);
  - **[ND]** sem ST-03, se isso vale para a identidade admin não foi verificado (§12, ND-07);
  - com a opção c, R7-03 continua como lacuna até a M4-01.
- **Aplicação futura:** `PUT {R}/branches/develop/protection` com os valores acima e os do ST-02 a ST-04, pelo owner ou pelo Conductor com autorização expressa. O corpo segue o exemplo da requisição depois do ST-04. O `required_signatures` não é campo desse corpo, porque tem endpoint próprio (D08).
- **Read-back:**
  - `GET {R}/branches/develop/protection`, conferido na representação da resposta, que não é a do corpo do `PUT`, como no exemplo do read-back depois do ST-04;
  - `GET {R}/branches/develop`, com `protected` = true.

#### ST-02 — `develop`: required status checks

- **Fundamento:**
  - os nomes vêm do `ci.yml` da IN-13 {CI:30} {CI:36}, como proposta para a DEC-31 {CIDOC:81};
  - a forma exibida num run ainda não foi conferida {CIDOC:77-79};
  - qualquer identidade com escrita pode gravar o estado de um check (D03, RS-2).
- **Estado atual:** nenhum required check (L-27).
- **Valor proposto:** **[PROP]**
  - depois do primeiro run hospedado (§8), exigir os dois checks do §5, com os nomes lidos no run, e não só os do texto;
  - a origem fica fixada no app GitHub Actions. Na V1, é o app 15368 (L-30), e o ID na V2 se confirma no read-back;
  - `strict` = true, como na V1 (L-30).
- **Alternativas:**
  - não exigir checks, deixando o CI como sinal;
  - exigir só o check de 3.12;
  - `strict` = false.
- **Decisão:** **[DEC]** DEC-31, aberta. Nenhum check é required antes dela (§5).
- **Efeito:**
  - **[PREM]** um commit chega ao `develop` por push direto só depois de os checks passarem (D03). Para isso, o check precisa ter rodado nesse SHA antes, num PR para o `develop`, porque o `ci.yml` não dispara em outras branches {CI:15-19};
  - sem ST-03, a identidade admin passa por cima da exigência (D03). O check vira só um sinal posterior;
  - com ST-03, enquanto o `develop` publicado não tiver o `ci.yml`, um candidato sem o arquivo não recebe os checks e não chega ao `develop`. Por isso, a aplicação espera a IN-13 no `develop` publicado (PB-04);
  - mudar a matriz de Python no `ci.yml` muda os nomes dos checks. A troca de required check vai na mesma entrega.
- **Aplicação futura:** o campo `required_status_checks` do mesmo `PUT` do ST-01, com `strict`, `contexts` e `checks: [{context, app_id}]`, como no exemplo da requisição depois do ST-04.
- **Read-back:**
  - `GET {R}/branches/develop/protection/required_status_checks`, com os `checks` (`context` e `app_id`) iguais aos aprovados e `strict` = true;
  - `GET {R}/commits/<sha>/check-runs` do primeiro run, com os mesmos nomes.

#### ST-03 — `develop`: aplicar a regra aos administradores

- **Fundamento:**
  - por padrão, a regra não vale para quem é admin (D03), e a única identidade é admin (L-24);
  - a D-IN17-1 trata da separação de identidades (§9.6).
- **Estado atual:** não se aplica, porque não há regra (L-05).
- **Valor proposto:** **[PROP]** `enforce_admins` = true, para que o ST-01 e o ST-02 também valham para a identidade compartilhada.
- **Alternativas:** `enforce_admins` = false, o perfil da V1 (L-30). Com essa opção, a proteção registra uma intenção, mas não impede tecnicamente nenhum agente nem o owner.
- **Decisão:** **[DEC]** DEC-31, aberta. Se a D-IN17-1 separar as identidades, a escolha pode ser revista.
- **Efeito:**
  - **[PREM]** com true, um push que não satisfaz o ST-02 é recusado para todos;
  - uma correção urgente exige desligar a regra, o que é uma mudança de Settings registrável;
  - depois da aplicação, toda publicação no `develop` passa por um PR que rode os checks, qualquer que seja a opção da DEC-08 (§7.3);
  - com false, o ST-02 vira só um sinal.
- **Aplicação futura:** `"enforce_admins": true` no corpo do `PUT` do ST-01.
- **Read-back:** `GET {R}/branches/develop/protection/enforce_admins`, com `enabled` igual ao aprovado.

#### ST-04 — `develop`: PR obrigatório e aprovações

- **Fundamento:**
  - o `develop` avança só por fast-forward até um SHA aceito {AG:47-50};
  - o merge de PR pelo botão do GitHub usa `--no-ff` e cria um commit novo (D06), que não é o SHA aceito;
  - o autor não aprova o próprio PR (D07);
  - a DEC-31, opção a, cita "sem aprovação obrigatória (perfil LAB da V1)" {LEV:112}, e a V1 exige PR com 0 aprovações (L-30).
- **Estado atual:** não se aplica, porque não há regra.
- **Valor proposto:** **[PROP]** não exigir PR no `develop`. No corpo do `PUT`, isso é `required_pull_request_reviews` = `null`, que desabilita o requisito (D08, `OA`). Quando a rota escolhida usar PR (DEC-08, opção c), o PR roda o CI e mostra o diff, e a chegada continua sendo o push fast-forward do SHA aceito.
- **Alternativas:**
  - **(i) PR obrigatório com 0 aprovações**, como na V1. Com o ST-03 ligado, a regra vale também para administradores (D03). As fontes lidas descrevem duas rotas para um SHA chegar ao `develop` nesse caso:
    - pelo botão de merge, o `develop` passaria a ter commits de merge criados pelo GitHub e nunca revisados no SHA exato (D06). Isso contraria {AG:47-50}, e só uma mudança do `AGENTS.md` e do acordo, pelo owner, permitiria essa rota;
    - a documentação de checks descreve também o merge local e o push de um PR atualizado e com os checks aprovados (D09). Pelo Git, o merge local por fast-forward de um PR cuja cabeça é o SHA aceito leva esse mesmo SHA ao `develop`. Isso é propriedade do Git e não mostra que o GitHub aceite o push com PR obrigatório, com o ST-03 e com os checks exigidos. **[ND]** A rota fica como hipótese a conferir antes da aplicação, se o owner considerar esta alternativa, sem ser dada como viável nem como inviável (ND-10);
  - **(ii) PR obrigatório com 1 aprovação ou mais.** É impossível com uma identidade só (D07), salvo com a D-IN17-1.
- **Decisão:** **[DEC]** DEC-31 e DEC-08, abertas.
- **Efeito:** com o valor proposto e o ST-03, o push direto continua possível só para commits com checks verdes (ST-02).
- **Aplicação futura:** `"required_pull_request_reviews": null` no corpo do `PUT` do ST-01. O campo é obrigatório no schema da requisição, e omiti-lo torna o corpo inválido (D08, `OA`).
- **Read-back:** `GET {R}/branches/develop/protection` sem o objeto `required_pull_request_reviews`. Essa é a representação da resposta, não a da requisição: o schema da resposta não declara o campo obrigatório nem anulável (`OA`), então o requisito desabilitado não volta como `null`. Que o GET omita o objeto é premissa (PR-05). Um objeto presente reprova o read-back, mesmo com `required_approving_review_count` = 0, porque isso é a alternativa (i).

#### Requisição e read-back da proteção do `develop` (ST-01 a ST-04)

O ST-01 a ST-04 vão num só `PUT {R}/branches/develop/protection`. A requisição e o read-back têm formas diferentes, e cada uma segue o seu schema na `OA`:

- **Requisição.** O corpo tem quatro campos obrigatórios: `required_status_checks`, `enforce_admins`, `required_pull_request_reviews` e `restrictions`. Cada um aceita `null`, que desabilita o requisito, e nenhum pode ser omitido (D08, `OA`).
- **Read-back.** O `GET` da mesma rota devolve cada booleano do corpo como objeto com `enabled` (`OA`, L-30). O schema da resposta não declara `required_pull_request_reviews` nem `restrictions` obrigatórios ou anuláveis (`OA`). Na L-30, o GET da V1 traz `required_pull_request_reviews` como objeto, porque a V1 exige PR, e não traz `restrictions`.

**Exemplo da requisição.** **[PROP]** Os nomes de check são os candidatos do §5, e o `app_id` 15368 é o da V1 (L-30). O `PUT` real usa os nomes e o `app_id` lidos no PB-03 e aprovados na DEC-31.

```json
{
  "required_status_checks": {
    "strict": true,
    "contexts": [],
    "checks": [
      {"context": "Suite and architecture tests (Python 3.12)", "app_id": 15368},
      {"context": "Suite and architecture tests (Python 3.15)", "app_id": 15368}
    ]
  },
  "enforce_admins": true,
  "required_pull_request_reviews": null,
  "restrictions": null,
  "required_linear_history": false,
  "allow_force_pushes": false,
  "allow_deletions": false,
  "required_conversation_resolution": false,
  "lock_branch": false
}
```

**Exemplo do read-back esperado.** Trecho do `GET {R}/branches/develop/protection` depois desse `PUT`. Os campos `url`, `contexts` e `contexts_url`, e os demais que não aparecem aqui, não são critério. A exceção é a ausência de `required_pull_request_reviews` e de `restrictions`, que é critério (tabela abaixo).

```json
{
  "required_status_checks": {
    "strict": true,
    "checks": [
      {"context": "Suite and architecture tests (Python 3.12)", "app_id": 15368},
      {"context": "Suite and architecture tests (Python 3.15)", "app_id": 15368}
    ]
  },
  "enforce_admins": {"enabled": true},
  "required_linear_history": {"enabled": false},
  "allow_force_pushes": {"enabled": false},
  "allow_deletions": {"enabled": false},
  "required_conversation_resolution": {"enabled": false},
  "lock_branch": {"enabled": false},
  "required_signatures": {"enabled": false}
}
```

| Campo | Corpo do `PUT` | `GET` do read-back |
| --- | --- | --- |
| `required_pull_request_reviews` | `null`, obrigatório | ausente (PR-05); um objeto reprova |
| `restrictions` | `null`, obrigatório: a matriz não propõe restrição de push, e ela não valeria para a identidade admin (RS-2) | ausente, como na L-30; um objeto reprova |
| `enforce_admins` | `true` | `{"enabled": true}` |
| `required_linear_history`, `allow_force_pushes`, `allow_deletions`, `required_conversation_resolution`, `lock_branch` | `false` | `{"enabled": false}` |
| `required_signatures` | não é campo do corpo; tem endpoint próprio (D08) | `{"enabled": false}` |
| `required_status_checks` | `strict`, `contexts` e `checks`. O `contexts` é obrigatório e está marcado como obsoleto (D08, `OA`); vai vazio, e os checks vão em `checks` (PR-06) | `strict` e `checks`; o `contexts`, que na L-30 repete os nomes, não é critério |

#### ST-05 — Métodos de merge e branch padrão

- **Fundamento:**
  - a integração preserva SHAs {PROT:212};
  - `squash` e `cherry-pick` só entram com necessidade registrada {AG:60-63};
  - na branch padrão, o merge de PR vinculado ou o commit com palavra de fechamento fecha o Issue {PH:176}.
- **Estado atual:** merge commit, squash e rebase permitidos; branch padrão `develop`; `delete_branch_on_merge` = false (L-01).
- **Valor proposto:** **[PROP]**
  - `allow_merge_commit` = true;
  - `allow_squash_merge` = false;
  - `allow_rebase_merge` = false;
  - branch padrão continua `develop`;
  - `delete_branch_on_merge` continua false, porque as branches são preservadas.
- **Alternativas:**
  - manter os três métodos, com o risco de um squash ou rebase criar SHAs nunca revisados;
  - passar a branch padrão para `main` depois da criação dela.
- **Decisão:** **[DEC]** DEC-31 para os métodos e DEC-20 para a convenção (D10, {DP:64}), ambas abertas. A lista de opções da DEC-31 no levantamento não nomeia os métodos de merge. Eles entram aqui como item da mesma decisão "Settings da V2" {LEV:109}, sem nome novo.
- **Efeito:**
  - nenhum PR pode ser mergeado por squash ou rebase;
  - com a branch padrão em `develop`, o fechamento automático e o workflow dinâmico de grafo de dependências (L-15, L-16) continuam agindo sobre o `develop`.
- **Aplicação futura:** `PATCH {R}` com os três campos `allow_*`.
- **Read-back:** `GET {R}`, com os campos iguais aos aprovados.

#### ST-06 — `main`: criação, ponto inicial e proteção

- **Fundamento:**
  - R7 exige "PR mergeado em `main` com CI verde" {RM:24};
  - a D10 cita "PRs em `main`" {DP:64};
  - a M4-07 inclui a `main` na publicação {RM:121};
  - a `main` não existe (L-06, F-03).
- **Estado atual:** não existe.
- **Valor proposto:** **[PROP]** criar a `main` em `7d1a37979a6ec4fd1321f019d926b3c42caa79cb` ("Initial commit"), ancestral de todo o histórico (F-03). Assim, o primeiro PR `develop` → `main` traz o histórico inteiro e é o PR de R7 (PB-09). A proteção da `main` tem:
  - PR obrigatório, com 0 aprovações;
  - os mesmos required checks, quando o `ci.yml` cobrir a `main` (R7-08);
  - sem force push e sem exclusão;
  - aplicação aos administradores, como o ST-03;
  - histórico linear não exigido.
- **Alternativas:**
  - **(i)** criar a `main` num SHA aceito do `develop`. Com isso, o PR de R7 é um incremento posterior;
  - **(ii)** não ter `main`. Com essa opção, a evidência de R7 precisaria de emenda do roadmap pelo owner. Ela não é proposta aqui.
- **Decisão:** **[DEC]** DEC-08, que trata da publicação, e DEC-20, que trata de "PRs em `main`". As duas estão abertas.
- **Efeito:**
  - na `main`, o commit de merge criado pelo GitHub com `--no-ff` (D06) é aceitável, porque R7 pede um PR mergeado;
  - o segundo pai desse commit é o SHA aceito do `develop`. Quando a `main` anterior é ancestral desse SHA, a árvore do merge é a mesma dele, pela própria definição do merge no Git;
  - o PR de `main` não deve usar palavra de fechamento {PH:177}.
- **Aplicação futura:**
  - criar o ref, com `POST {R}/git/refs` ou push do SHA;
  - depois, `PUT {R}/branches/main/protection`, com os mesmos quatro campos obrigatórios da requisição do `develop`. A diferença está no `required_pull_request_reviews`, que aqui é um objeto com `required_approving_review_count` = 0: PR obrigatório com 0 aprovações (D08). O `required_status_checks` é `null` enquanto o `ci.yml` não cobrir a `main`.
- **Read-back:**
  - `GET {R}/git/ref/heads/main`, igual ao SHA aprovado;
  - `GET {R}/branches/main/protection`, na representação da resposta: o objeto `required_pull_request_reviews` presente, com `required_approving_review_count` = 0, e os demais campos como no read-back do `develop`. Enquanto o `required_status_checks` for `null` no `PUT`, o GET não traz esse objeto (PR-05).

#### ST-07 — Environment para os jobs DEV que assumem a operator

- **Fundamento:**
  - um job que referencia um Environment recebe o subject `environment:<nome>`, e o formato `ref:refs/heads/<branch>` só vale quando o job não referencia Environment (D02);
  - a trust aceita só `ref:refs/heads/*` {CL10:479} e não inclui contexts `environment:*` {CL10:489};
  - a M4-01 fica "sem ampliar a trust para Environment por inferência" {RM:115}.
- **Estado atual:** 0 Environments (L-10).
- **Valor proposto:** **[PROP]** nenhum Environment nos jobs que assumem a operator.
- **Alternativas:**
  - um Environment DEV com deployment branches, que existem em repositório privado no Team (D01). Isso exige mudar a trust e reabrir a DEC-37, o que não é proposto;
  - um Environment só para variáveis, num job que não assume a operator.
- **Decisão:** **[DEC]** DEC-31, aberta, no item Environments. A DEC-37 continua decidida e não é reaberta.
- **Efeito:** a restrição de branch fica no próprio workflow da M4-01 e na janela autorizada, não no GitHub. A trust aceita qualquer branch {RM:209}.
- **Aplicação futura:** nenhuma.
- **Read-back:**
  - `GET {R}/environments` com `total_count` = 0, ou sem Environment referenciado pelos jobs da operator;
  - a leitura do workflow da M4-01 confirma a ausência de `environment:` nesses jobs.

#### ST-08 — Environment HOM e revisor humano (D8)

- **Fundamento:**
  - a D8 é "manter / remover para automação" {DP:62};
  - a D8 bloqueia M2-06 e M4-02 {RM:178} {RM:86};
  - no Team, um repositório privado não tem required reviewers (D01);
  - os Environments da V1 só têm `branch_policy` (L-32), e a DEC-16 registra esse "fato novo" {LEV:124};
  - com uma identidade só, quem aprova é a mesma conta que disparou o run (RS-2). A opção de impedir a autoaprovação (D01) travaria a aprovação.
- **Estado atual:** 0 Environments, e o HOM da V2 não existe (R3).
- **Valor proposto:** **[PROP]** nenhum Environment HOM agora. O revisor humano da D8, se mantido, fica fora das regras de Environment, como aprovação registrada (§9.2, opção B).
- **Alternativas:** as opções A e C da DEC-16 (§9.2).
- **Decisão:** **[DEC]** DEC-16 (D8), aberta.
- **Efeito:**
  - o desenho HOM (KI-25, #40) não pode supor um required reviewer do GitHub no plano atual;
  - a trust HOM futura não deve supor subject de Environment sem decisão própria.
- **Aplicação futura:** nenhuma nesta fase. Na opção A, criar o Environment `HOM` com reviewers e a proteção contra autoaprovação, depois da mudança de plano e da D-IN17-1.
- **Read-back:** `GET {R}/environments`; na opção A, `GET {R}/environments/HOM`, com `protection_rules` contendo `required_reviewers`.

#### ST-09 — Actions: permissões padrão do `GITHUB_TOKEN`

- **Fundamento:**
  - o CI declara `contents: read` {CI:21-22};
  - os workflows da M4-01 pedem `id-token: write` no próprio job {RM:151}, sem mudar o padrão do repositório.
- **Estado atual:** `read`; `can_approve_pull_request_reviews` = false (L-12).
- **Valor proposto:** **[PROP]** manter os dois valores.
- **Alternativas:** padrão `write`, que não é recomendado e nenhum workflow da V2 pede.
- **Decisão:** **[DEC]** DEC-31, confirmação do estado atual.
- **Efeito:** cada workflow declara as permissões a mais no próprio job.
- **Aplicação futura:** nenhuma, porque já está assim. Uma mudança futura seria `PUT {R}/actions/permissions/workflow`.
- **Read-back:** `GET {R}/actions/permissions/workflow`, igual à L-12.

#### ST-10 — Actions: ações permitidas e pin por SHA

- **Fundamento:**
  - o CI fixa `actions/checkout` e `actions/setup-python` por SHA completo {CI:41} {CI:46};
  - o `ci-v2.md` não aceita referência por tag nem por branch {CIDOC:60};
  - hoje, qualquer ação é aceita e o pin não é obrigatório (L-11, L-20).
- **Estado atual:** `allowed_actions` = `all`; `sha_pinning_required` = false (L-11, L-14).
- **Valor proposto:** **[PROP]**
  - `allowed_actions` = `selected`, com `github_owned_allowed` = true, `verified_allowed` = false e lista de padrões vazia;
  - `sha_pinning_required` = true.
- **Alternativas:**
  - manter `all` com o pin obrigatório;
  - manter tudo como está.
- **Decisão:** **[DEC]** DEC-31, aberta.
- **Efeito:**
  - toda ação nova de terceiros, como as de assinatura e attestation que R5 exige {RM:22}, precisa de mudança de Settings registrada;
  - **[ND]** o efeito sobre o workflow dinâmico de grafo de dependências (L-15) não foi verificado (§12, ND-02).
- **Aplicação futura:**
  - `PUT {R}/actions/permissions`, com `enabled`, `allowed_actions` e `sha_pinning_required`;
  - `PUT {R}/actions/permissions/selected-actions`.
- **Read-back:**
  - `GET {R}/actions/permissions`;
  - `GET {R}/actions/permissions/selected-actions`, que deixa de responder `Conflict` (L-14);
  - o próximo run do CI e o do workflow dinâmico, ambos concluídos.

#### ST-11 — Actions: forks e acesso de outros repositórios

- **Fundamento:** o CI só lê o repositório {CI:11-12}, e nenhuma entrega da V2 pede workflows de fork.
- **Estado atual:** todos os campos de fork false (L-26); `access_level` = `none` (L-13).
- **Valor proposto:** **[PROP]** manter.
- **Alternativas:** liberar forks, sem uso previsto.
- **Decisão:** **[DEC]** DEC-31, confirmação do estado atual.
- **Efeito:** um PR de fork não roda workflow, e outros repositórios não usam os workflows da V2.
- **Aplicação futura:** nenhuma.
- **Read-back:** os mesmos dois GET da L-26 e da L-13.

#### ST-12 — OIDC: template do subject

- **Fundamento:**
  - a trust usa o formato emitido, com `use_default=true` e `use_immutable_subject=true` {CL10:488};
  - renomear ou mudar o template muda o subject e exige atualização explícita {CL10:488}.
- **Estado atual:** igual ao contrato (L-17); a organização não tem template (L-22).
- **Valor proposto:** **[PROP]** manter, sem nenhuma mudança.
- **Alternativas:** nenhuma é proposta. Mudar o template muda o subject e exigiria mudar a trust {CL10:488} (§6).
- **Decisão:** **[DEC]** DEC-37, decidida {LEV:23}, não reaberta.
- **Efeito:** nenhum.
- **Aplicação futura:** nenhuma.
- **Read-back:** `GET {R}/actions/oidc/customization/sub`, igual à L-17, antes de cada janela que use a operator.

#### ST-13 — Fechamento automático e workflows nativos do Project

- **Fundamento:**
  - os seis workflows nativos do Project gravam Status ou fecham Issues e devem estar desativados {PH:163}. Um deles, "Pull request merged", grava Concluído {PH:169};
  - a opção "Auto-close issues with merged linked pull requests" não é exposta pela API {PH:176};
  - commits e PRs citam Issues só com `Refs #N` {PH:177}.
- **Estado atual:**
  - **[ND]** não legível por GET: os workflows do Project só aparecem pela API GraphQL, e a opção de fechamento só pela interface;
  - em 2026-10-31, o workflow Auto-close issue ainda fechava Issues, como registra o [aceite da IN-08](https://github.com/alric-corp/alric-containers-image-base-v2/issues/3#issuecomment-6538012261).
- **Valor proposto:** **[PROP]** antes do primeiro PR, em qualquer passo (PB-02 e PB-05 na opção c da DEC-08, PB-03 na rota H-A, PB-09), o owner confirma pela interface o estado dos workflows nativos e da opção de fechamento. Nenhum PR usa palavra de fechamento.
- **Alternativas:** abrir PRs com os workflows ativos, aceitando a mudança automática de Status.
- **Decisão:** **[DEC]** DEC-26, aberta. A recomendação do levantamento é "desligar os workflows nativos (UI)" {LEV:144-145}.
- **Efeito:** sem a confirmação, um PR vinculado pode mudar Status no Project sem o Conductor.
- **Aplicação futura:** pelo owner, na interface do Project e de Settings → General.
- **Read-back:** a leitura dos workflows do Project, com `enabled: false`, que o protocolo da CL-16 já faz antes de cada escrita {PH:163}.

## 5. Nomes de checks: proposto e aprovado

- **Workflow:** `CI - Test suite` {CI:13}.
- **Job:** `tests`, com o nome `Suite and architecture tests (Python ${{ matrix.python-version }})` {CI:30}.
- **Matriz:** `['3.12', '3.15']` {CI:36}.

O `ci-v2.md` lista os mesmos dois nomes {CIDOC:72-75}.

| Check | Origem no `ci.yml` | Nome proposto | Required aprovado |
| --- | --- | --- | --- |
| `Suite and architecture tests (Python 3.12)` | job `tests`, matriz `3.12` | candidato para a DEC-31 | não: DEC-31 aberta |
| `Suite and architecture tests (Python 3.15)` | job `tests`, matriz `3.15` | candidato para a DEC-31 | não: DEC-31 aberta |

- Na lista de checks de um PR, a forma usual inclui o workflow e o evento. **[ND]** Ela ainda não foi conferida num run {CIDOC:77-79}. A regra de proteção usa o nome do check, sem o prefixo.
- Os nomes do texto viram nomes aprovados só depois de dois passos: o primeiro run hospedado os mostrar (§8) e a DEC-31 os aprovar. Até lá, nenhum é required.
- Uma mudança de nome pedida pela DEC-31 é uma entrega nova do `ci.yml` {CIDOC:81}, fora desta proposta.

## 6. Coerência com a trust vigente da operator

**O que a trust aceita:**

- só jobs do repositório V2 com subject `ref:refs/heads/*`, com os IDs fixos {CL10:479} {CL10:487};
- qualquer branch, qualquer workflow e qualquer nome de sessão {CL10:489} {RM:209}.

**O que esta proposta faz e não faz:**

- **Nenhuma linha muda a trust.** O ST-12 mantém o template do subject. O ST-07 e o ST-08 não põem Environment em job que assume a operator.
- **Nenhuma linha amplia a trust para Environment** {RM:115}. Usar Environment num job da operator recusaria a assunção, porque o subject mudaria (D02). Fazê-la aceitar Environment exigiria reabrir a DEC-37.
- **A proteção de branch não restringe a trust.** Ela controla o que chega ao `develop` e à `main`. Como a trust aceita qualquer branch, um workflow numa branch não protegida continua podendo pedir a operator. O roadmap já registra isso como risco, com mitigação por registro de workflow, SHA e janela {RM:209}. **A proteção não deve ser descrita como controle de acesso à operator.**
- **Publicar não autoriza janela.** Push e criação de workflows não autorizam janela AWS {CL10:491}. O CI da IN-13 não pede `id-token` {CI:11-12}.

## 7. Plano de publicação do histórico e das branches

### 7.1 O que publicar

| Ref | Remoto (L-02, L-03, L-04) | Local | Proposta **[PROP]** |
| --- | --- | --- | --- |
| `develop` | `c9111d9` | `8ed37a7`, 10 à frente (F-01) | publicar por fast-forward, sem force, só SHAs aceitos, na ordem da DEC-32 |
| `main` | não existe | não existe | criar no ponto que a DEC-08 e a DEC-20 decidirem (ST-06) |
| branches de tarefa (`v2-*`) | nenhuma | locais | **não publicar.** O merge `--no-ff` torna os SHAs revisados ancestrais do `develop` {PROT:212}. A exceção é a branch que servir de cabeça de PR (PB-03, rota H-A) |
| tags | nenhuma | — | fora desta proposta, porque as versões são da M4-11 |

### 7.2 Passos

Cada passo separa quatro campos:

- **Proposta:** o que este documento sugere;
- **Decisão:** o que o owner precisa decidir antes;
- **Ação futura:** quem executa, com autorização expressa;
- **Read-back:** a leitura que comprova o resultado.

Os passos seguem a [sequência da DEC-32](https://github.com/alric-corp/alric-containers-image-base-v2/issues/32#issuecomment-6553572200), sem alterá-la:

1. etapa 3 da IN-11;
2. linha da IN-01 e da IN-10 até `64fe487`;
3. cada autoria depois do aceite.

A ordem das demais entregas aceitas continua pendente na DEC-32 {LEV:42-47}.

#### PB-01 — Conferências antes de qualquer publicação

- **Proposta:** antes de cada publicação, uma conferência local, só de leitura, do SHA candidato:
  1. o SHA é o aceito e registrado;
  2. o remoto é ancestral do candidato, ou seja, o avanço é fast-forward;
  3. nenhum commit do intervalo tem palavra de fechamento com `#N`. Para `c9111d9..8ed37a7`, o resultado já é zero (F-02);
  4. uma varredura de credenciais no intervalo;
  5. a suíte no SHA candidato, em 3.12 e 3.15.
- **Decisão:** nenhuma, porque o passo só lê.
- **Ação futura:** o Conductor ou o integrador vigente.
- **Read-back:** um relatório com os SHAs, a saída de `git rev-list --left-right --count`, a busca de palavras de fechamento e os contadores da suíte.

#### PB-02 — Publicar o `develop` de `c9111d9` até `8ed37a7`

- **Proposta:** um push fast-forward, sem force, do `develop` em `8ed37a731d9bf4257699c621891573ee7b99d45c`. São os 10 commits já aceitos da etapa 3.
- **Decisão:** **[DEC]** DEC-08. A forma de cada opção está no §7.3.
- **Ação futura:** o Conductor, com a autorização expressa registrada antes, como nas exceções anteriores. O passo vem antes do PB-04: depois da proteção, `8ed37a7`, que não tem o `ci.yml`, não chegaria mais ao `develop`.
- **Read-back:**
  - `GET {R}/branches/develop`, com o SHA igual a `8ed37a7`;
  - `GET {R}/compare/c9111d9...8ed37a7`, com `ahead_by` = 10 e `behind_by` = 0;
  - o run do workflow dinâmico, se houver (L-15);
  - o read-back é de outro agente, o Codex.

#### PB-03 — Primeiro run hospedado do CI

Os detalhes estão no §8.

- **Proposta:** uma de duas rotas.
  - **Rota H-A.** Push da branch `v2-22/claude-in13-correcao-f1`, em `5357313`, e um PR para o `develop` sem merge. Se o `develop` remoto ainda estiver em `c9111d9`, a árvore testada é a do próprio `5357313` (`66dabcbe1b73029933edfd1d38e7face4a812b87`). Se já estiver em `8ed37a7`, a árvore esperada é a do merge simulado localmente com `git merge-tree` (`f759a32175979bbda772b56ad5075a11283d116e`). A rota não depende da ordem da DEC-32.
  - **Rota H-B.** O integrador vigente integra a IN-13 no `develop` por `merge --no-ff`, e o `develop` é publicado. O push dispara o CI {CI:15-19}, no SHA que passa a ser o `develop`. A posição da IN-13 está na parte pendente da DEC-32: depois dos passos registrados, salvo outra decisão do owner.
- **Decisão:**
  - **[DEC]** DEC-08: a rota H-A publica uma branch de tarefa e abre PR, e a rota H-B faz push do `develop`;
  - na rota H-B, também a ordem pendente da DEC-32.
  - A rota H-A não dispensa a H-B: a IN-13 ainda precisa ser integrada e publicada antes do PB-04.
- **Ação futura:** o Conductor publica, e o Codex lê o run.
- **Read-back:**
  - `GET {R}/actions/runs?head_sha=<sha>`;
  - `GET {R}/commits/<sha>/check-runs`, com os nomes do §5 e `conclusion` = `success`;
  - na rota H-A, `GET {R}/pulls/<n>`, para conferir a árvore do `merge_commit_sha` com o valor esperado.

#### PB-04 — Aplicar a proteção do `develop`

- **Proposta:** aplicar o ST-01 a ST-05 e o ST-09 a ST-11, com os nomes de check lidos no PB-03.
- **Pré-condição:** o `ci.yml` está na ponta publicada do `develop`. Na rota H-B, isso já vale. Na rota H-A, só depois da integração e da publicação da IN-13. Sem isso, nenhum commit novo satisfaz o ST-02 com o ST-03 (PR-04).
- **Decisão:** **[DEC]** DEC-31. Com a opção c ("nada até M4-01"), o passo não acontece, e R7-03 continua como lacuna.
- **Ação futura:** o owner, que é o único admin (L-24), ou o Conductor com autorização expressa. O `PUT` da proteção usa o corpo do exemplo da requisição depois do ST-04.
- **Read-back:** os GET de cada linha da matriz, por outro agente. A proteção é conferida na representação da resposta, como no exemplo do read-back depois do ST-04, e não pelo corpo enviado.

#### PB-05 — Integrações seguintes

- **Proposta:** cada entrega segue o mesmo caminho: integração local `--no-ff` pelo integrador vigente, aceite, PB-01, publicação pela rota decidida e read-back.
  - Pela sequência registrada da DEC-32:
    - a linha IN-01/IN-10 até `64fe487`;
    - a CL-17 `81eb964`;
    - a CL-18 `0edced1`.
  - Pela parte pendente da DEC-32:
    - a CO-06 depois do gate (F-06);
    - a IN-13 `5357313`, quando o PB-03 usar a rota H-A;
    - a CL-16 `a84519d` (IN-15);
    - a IN-10 `dca601c`;
    - as entregas documentais aceitas.
- **Decisão:**
  - **[DEC]** DEC-08, para a rota;
  - DEC-32, para a ordem pendente;
  - DEC-28 e DEC-09, que continuam pendentes no [registro](https://github.com/alric-corp/alric-containers-image-base-v2/issues/32#issuecomment-6553572200).
- **Ação futura:**
  - opção a, antes do PB-04: o push fast-forward de cada SHA aceito. Depois do PB-04 com o ST-03, como na opção c (§7.3);
  - opção b: uma exceção por envio;
  - opção c: um PR para o `develop` como veículo do CI, seguido do push fast-forward do mesmo SHA (ST-04).
- **Read-back:** os mesmos GET do PB-02 e do PB-03, por SHA.

#### PB-06 — ADR-0001 e `CONTRIBUTING.md`

- **Proposta:** a entrega da IN-14 entra pelo PB-05 depois do aceite. A D7 e a V2-00 a põem no "primeiro PR" {DP:61} {DP:82}. Recomendação: ler esse "primeiro PR" como o primeiro PR para a `main`, que é o de R7 (PB-09). Na rota H-A e na opção c da DEC-08 há PRs para o `develop` antes dele. A alternativa é tornar o PR da IN-14 o primeiro PR do repositório, o que põe a IN-14 antes do PB-03.
- **Decisão:** **[DEC]** DEC-19 (D7) e DEC-20 (D10), abertas.
- **Ação futura:** o Conductor despacha a IN-14 (#29), o Codex revisa e o owner aceita.
- **Read-back:**
  - `GET {R}/contents/docs/adr?ref=develop`;
  - `GET {R}/contents/CONTRIBUTING.md?ref=develop`.

#### PB-07 — CI nos PRs para a `main`

- **Proposta:** uma entrega nova do `ci.yml` acrescenta `main` aos gatilhos `pull_request`, e talvez `push`. Hoje o `ci.yml` só dispara no `develop` {CI:15-19}. O arquivo é da IN-13 e não muda nesta entrega.
- **Decisão:** **[DEC]** DEC-20 e DEC-08, para o papel da `main`, e DEC-31, para os nomes.
- **Ação futura:** o Conductor despacha a mudança ao responsável do `ci.yml`, com revisão do Codex.
- **Read-back:** os gatilhos no SHA integrado, e um run de PR para a `main`, no PB-09.

#### PB-08 — Criar e proteger a `main`

- **Proposta:** ST-06.
- **Decisão:** **[DEC]** DEC-08 e DEC-20.
- **Ação futura:** o owner ou o Conductor, com autorização expressa.
- **Read-back:**
  - `GET {R}/git/ref/heads/main`;
  - `GET {R}/branches/main/protection`, na representação da resposta descrita no read-back do ST-06.

#### PB-09 — PR de R7

- **Proposta:** um PR do `develop` para a `main`, com CI verde e mergeado por merge commit (ST-05), sem palavra de fechamento.
- **Decisão:** **[DEC]** a autorização desse PR e do merge, conforme a DEC-08 e a DEC-20.
- **Ação futura:** o Conductor, com autorização expressa do owner.
- **Read-back:**
  - `GET {R}/pulls/<n>`, com `merged` = true e base `main`;
  - `GET {R}/commits/<merge>`, com o segundo pai igual ao SHA aceito do `develop`;
  - a árvore do merge igual à do SHA do `develop`;
  - `GET {R}/commits/<sha>/check-runs`, com os checks verdes;
  - o read-back é do Codex.

### 7.3 Como cada opção da DEC-08 percorre os passos

O plano precisa funcionar com qualquer opção da DEC-08. Em todas, o `develop` só recebe SHAs aceitos por push fast-forward {AG:47-50}. Na opção (c), o PR é o veículo do CI e da leitura, e a chegada continua sendo o push fast-forward, porque o botão de merge criaria outro SHA (ST-04). Nenhuma opção autoriza, sozinha, o PR do PB-09.

| Passo | (a) push a cada integração aceita | (b) envios por exceção | (c) PRs em vez de push direto |
| --- | --- | --- | --- |
| PB-02 | push fast-forward pela regra geral | uma exceção para este envio | PR só como registro, porque `8ed37a7` não tem o `ci.yml` e não roda checks; depois, push fast-forward do mesmo SHA |
| PB-03 | rota H-B | uma exceção para a rota H-A ou para a H-B | rota H-A; depois, a IN-13 entra pelo PB-05 |
| PB-04 | depois da rota H-B | depois da IN-13 publicada | depois da IN-13 publicada |
| PB-05 | antes do PB-04: push fast-forward de cada SHA aceito. Depois do PB-04 com o ST-03: o SHA só recebe checks por um PR, e a opção (a) sozinha não basta | uma exceção por envio; depois do PB-04 com o ST-03, cada exceção inclui o PR | PR para o `develop` (CI), seguido do push fast-forward do mesmo SHA |
| PB-08 e PB-09 | autorização própria: a regra (a) cobre o `develop`, não a `main` nem PRs | uma exceção | autorização do PR de R7 e do merge |

### 7.4 Exceções já usadas não liberam pushes

- **IN-08.** "Fica autorizado um único envio ao remoto", e a decisão "não autoriza outro envio ao remoto" ([OWNER_DECISION da IN-08](https://github.com/alric-corp/alric-containers-image-base-v2/issues/3#issuecomment-6537856387)).
- **IN-09.** "Vale só para esta integração" e "não autoriza a etapa 3, outro envio ao remoto" ([OWNER_DECISION da IN-09](https://github.com/alric-corp/alric-containers-image-base-v2/issues/7#issuecomment-6538032582)).
- **IN-13.** O aceite da entrega local diz "não há autorização de push, ativação remota do workflow, required checks nem branch protection" ([OWNER_DECISION da IN-13](https://github.com/alric-corp/alric-containers-image-base-v2/issues/28#issuecomment-6562285830)).
- **Aceites em geral.** Um aceite não autoriza push {PROT:193}.

Este plano não as estende. **Cada PB que escreve no remoto (PB-02, PB-03, PB-05, PB-08 e PB-09) precisa de uma autorização própria, ou da regra geral que a DEC-08 vier a fixar.**

## 8. Execução hospedada do CI

**Pré-condições:**

| ID | Pré-condição | Estado | Fonte |
| --- | --- | --- | --- |
| HC-1 | DEC-08 decidida para a rota do PB-03 | aberta | [registro do Conductor](https://github.com/alric-corp/alric-containers-image-base-v2/issues/57#issuecomment-6564957078); {CIDOC:8} |
| HC-2 | nenhum required check configurado antes do run. Um check exigido que nunca reporta trava o PR | atendida: nenhum (L-27) | L-27 |
| HC-3 | Actions habilitado, com as duas ações aceitas | atendida, com `all` (L-11). Se o ST-10 vier antes, `actions/*` continua permitido | L-11 |
| HC-4 | token padrão de leitura, e o workflow declara `contents: read` | atendida | L-12; {CI:21-22} |
| HC-5 | o `ci.yml` presente na ref testada | rota H-A: no `5357313`; rota H-B: depois da integração | F-05 |
| HC-6 | minutos do Actions para repositório privado | **[ND]** cobrança não lida; confirma o owner | — |
| HC-7 | runner `ubuntu-24.04` e Python 3.15 disponíveis no `setup-python` | **[ND]** o `ci-v2.md` relata 3.12.16 e 3.15.2 em 2026-11-01 {CIDOC:65}, sem run hospedado {CIDOC:106} | {CIDOC:106} |

**O que o primeiro run verifica:**

- os dois checks com os nomes do §5 e `conclusion` = `success`;
- nos dois passos de teste, a linha `unittest result accepted` {CI:107} com `testsRun` maior que 0 e `failures`, `errors`, `skipped`, `expectedFailures` e `unexpectedSuccesses` iguais a 0;
- o pacote importado da instalação, e não do checkout {CI:58};
- as ações resolvidas nos SHAs fixados;
- **[PREM]** as permissões efetivas do token, que aparecem no log de preparação do job.

**O que o run não verifica:**

- AWS ou OIDC, que o CI não usa {CI:11-12};
- a proteção de branch e os required checks, que só existem depois do PB-04.

**Relação com o critério 3 da IN-13.** O critério 3 é um run verde hospedado, e ele ficou pendente da DEC-08 no [aceite limitado da IN-13](https://github.com/alric-corp/alric-containers-image-base-v2/issues/28#issuecomment-6562285830). O run do PB-03 é a evidência desse critério. Ainda assim:

- julgar se ele basta é do owner, depois do read-back do Codex;
- esta proposta não executa o run nem dá o critério como cumprido;
- os nomes vistos no run alimentam a DEC-31 (§5).

## 9. Decisões do owner

Cada decisão está aberta, salvo indicação. A recomendação é do autor e não substitui a escolha do owner.

### 9.1 DEC-08 — Publicação do histórico, push geral, workflows no remoto e D10

- **Estado:** aberta {LEV:103-107}.
- **Pergunta:** por qual rota o histórico e as integrações seguintes chegam ao remoto, e quem executa?
- **Opções:** as do levantamento {LEV:106}:
  - **(a)** push do `develop` a cada integração aceita, com o CI sem credenciais;
  - **(b)** manter envios por exceção;
  - **(c)** PRs em vez de push direto, o que exige proteção e checks (DEC-31).
- **Interação com esta proposta:**
  - no `develop`, a chegada é sempre o push fast-forward do SHA aceito {AG:47-50}. A opção c usa o PR como veículo do CI antes desse push (ST-04);
  - com o ST-03 ligado, um commit novo só chega ao `develop` com checks verdes, ou seja, depois de um PR. A opção a passa a se comportar como a c.
- **Recomendação:** opção (a) até o PB-04, e opção (c) depois dele. Os limites da (a) são estes:
  - o Conductor executa;
  - só fast-forward, nunca force;
  - só SHAs aceitos;
  - cada envio tem read-back do Codex.

  Com a (a), o PB-03 segue pela rota H-B. Ela testa o SHA que vira o `develop` e já cumpre a pré-condição do PB-04. A rota H-A fica como alternativa, se o owner quiser o run antes dos passos registrados da DEC-32 ou no SHA exato revisado da IN-13.

  Depois do PB-04 com o ST-03, um SHA só chega ao `develop` com checks de um PR. Por isso, a (c) passa a ser necessária. Se o owner preferir ficar só na (a), o ST-03 precisa ser false, e a proteção vira só um sinal. O PR de R7 (PB-09) precisa de autorização própria em qualquer opção (§7.3).
- **Bloqueia:** PB-02, PB-03, PB-05, PB-08, PB-09, R7-07 e R7-08, e a M4-01 {RM:177}.

### 9.2 DEC-16 — D8: revisor humano em HOM

- **Estado:** aberta {LEV:123-124}.
- **Pergunta:** o HOM mantém um revisor humano e, se mantém, onde fica a aprovação?
- **Opções:** a partir de {DP:62} e dos fatos do §3:
  - **A.** Manter o revisor, como Environment `HOM` com required reviewers. Exige uma de duas mudanças, porque o Team não oferece o recurso em repositório privado (D01):
    - o repositório público, o que contraria a DEC-07;
    - outro plano, com custo **[ND]**.
    A opção exige também a D-IN17-1 para que o revisor seja alguém diferente de quem dispara.
  - **B.** Manter o revisor fora das regras de Environment, como aprovação humana registrada antes de cada janela HOM. O formato e o produtor ficam com a CL-12 e a M2-10 {RM:90}, e a autoridade fica com o desenho HOM (KI-25).
  - **C.** Retirar o revisor humano: automação com aprovação create-once produzida pelo fluxo {RM:90}.
- **Recomendação:** B. É a única que mantém um revisor humano real no plano e na visibilidade atuais, sem depender de uma identidade separada no GitHub. Registrar a escolha antes da M2-06 {RM:86} e informar a KI-25.
- **Bloqueia:** ST-08, M2-06 e R3. Não bloqueia o `develop`.

### 9.3 DEC-19 — D7: ADR-0001

- **Estado:** aberta {LEV:132-133}. A entrega é da IN-14 (#29).
- **Pergunta:** o ADR-0001 adota o 0010 e o 0011 como requisitos, e em que PR entra?
- **Opções:**
  - "adotar 0010/0011 como requisitos", com a recomendação "sim, no primeiro PR" {DP:61};
  - o levantamento recomenda aprovar o NOVO-08 depois da etapa 3 {LEV:133}.
- **Recomendação:** decidir na IN-14. Para esta proposta, basta saber qual é o "primeiro PR". A recomendação é o PR de R7 (PB-06, PB-09).
- **Bloqueia:** R7-01.

### 9.4 DEC-20 — D10: `CONTRIBUTING.md`, convenção de commits e PRs em `main`

- **Estado:** aberta {LEV:132-133} {AC:129}. A entrega é da IN-14.
- **Pergunta:** qual convenção vale, e se há PRs em `main`?
- **Opções:**
  - o texto original é "autoria Codex / co-autoria Claude; PRs em `main`" {DP:64};
  - a prática vigente é Conventional Commits em inglês, com o trailer de cada agente e o autor Git do owner {AC:129}.
- **Recomendação:** decidir na IN-14. Esta proposta precisa só de dois itens da D10: se a `main` existe e recebe PRs (ST-06), e qual método de merge vale (ST-05).
- **Bloqueia:** R7-02, ST-05, ST-06, PB-08 e PB-09.

### 9.5 DEC-31 — Settings da V2: proteção do `develop`, required checks e Environments

- **Estado:** aberta {LEV:109-113}.
- **Pergunta:** que matriz de Settings vale?
- **Opções:** as do levantamento {LEV:112}:
  - **(a)** proteção com required check do CI e sem aprovação obrigatória, como o perfil LAB da V1;
  - **(b)** rulesets equivalentes;
  - **(c)** nada até a M4-01.
  O §4 detalha a opção (a) linha a linha.
- **Recomendação:** (a), na forma do §4: ST-01 a ST-05 e ST-07 a ST-11. A aplicação (PB-04) vem depois do primeiro run e depois de a IN-13 estar no `develop` publicado. A diferença para a V1 está no ST-03 e no ST-04: aplicar a regra aos administradores e não exigir PR no `develop`, pelas razões do §3.
- **Bloqueia:** PB-04 e R7-03.

### 9.6 D-IN17-1 — Identidade dos agentes no GitHub (**proposta de decisão nova**)

- **Estado:** **PROPOSTA.** O levantamento foi buscado por "GitHub App", "machine user", "conta de serviço", "identidade no GitHub", "mesma identidade", "enforce_admins" e "bypass", com zero ocorrências. Nenhuma DEC cobre o tema.
- **Pergunta:** os agentes continuam agindo no GitHub com a identidade do owner?
- **Opções:**
  - **A.** Manter a identidade única. Com ela, nenhum controle do GitHub distingue o owner de um agente:
    - aprovação de PR não serve (D07);
    - a proteção vale para todos ou para ninguém (ST-03);
    - o revisor em Environment não distingue pessoas (ST-08).
  - **B.** Um GitHub App para os agentes. O app tem token por instalação, permissões delimitadas e um ator distinto. Custa a custódia da chave do app e uma adaptação das ferramentas e do protocolo da CL-16.
  - **C.** Uma conta de serviço. Ela ocupa um assento, e o plano tem 1 de 1 preenchido (L-19). O custo é **[ND]**.
- **Recomendação:** decidir antes de qualquer controle que dependa de uma aprovação humana no GitHub, como a opção A da DEC-16 ou aprovações no ST-04. A decisão não bloqueia o ST-01 ao ST-03 com 0 aprovações.
- **Bloqueia:** nada no caminho mínimo. Limita o ST-04(ii) e a DEC-16 A.

### 9.7 Decisões relacionadas, não reabertas

- **DEC-07.** Visibilidade privada, decidida {LEV:19}.
- **DEC-37.** Trust da operator, decidida {LEV:23}.
- **DEC-26.** Workflows nativos do Project (ST-13).
- **DEC-32.** Sequência de integração. Os passos 1 a 3 estão registrados, e a ordem do restante continua pendente.
- **DEC-30.** Trata da `main` do executor compartilhado, que é outro repositório e público {LEV:151}. Não é a `main` da V2 e não se confunde com o ST-06.

## 10. Ordem de aplicação e verificação posterior

Cada passo só acontece depois da decisão indicada. Quando a opção escolhida o dispensa, ele é pulado, e a lacuna correspondente do §11 continua aberta.

| Passo | O que | Condição | Responsável autorizado | Evidência esperada | Verificação posterior |
| --- | --- | --- | --- | --- | --- |
| AP-01 | registrar as decisões | — | owner decide; o Conductor registra o `OWNER_DECISION` | `OWNER_DECISION` no Issue de cada decisão, com o registro no Work Ledger | o Conductor confere antes de despachar |
| AP-02 | conferência PB-01 | AP-01 com a DEC-08 decidida | Conductor ou integrador vigente | relatório PB-01 | Codex |
| AP-03 | PB-02, publicar o `develop` | DEC-08 decidida: a, exceção pela b, ou PR como registro pela c (§7.3) | Conductor, com autorização expressa | registro da publicação, com SHA antes e depois | Codex, pelos GET do PB-02 |
| AP-04 | PB-03, primeiro run | DEC-08 e a rota (H-A ou H-B) | Conductor | URL do run e `check-runs` | Codex lê; o owner julga o critério 3 da IN-13 |
| AP-05 | DEC-31: aprovar nomes e matriz | AP-04 verde | owner | `OWNER_DECISION` | — |
| AP-06 | PB-04, aplicar ST-01 a ST-05 e ST-09 a ST-11 | AP-05 e o `ci.yml` na ponta publicada do `develop`; não se aplica com a opção c da DEC-31 | owner, ou Conductor com autorização expressa | respostas dos `PUT`/`PATCH` | Codex, pelos GET da matriz; e o próximo run do CI e do workflow dinâmico |
| AP-07 | PB-05, integrações seguintes | aceite de cada entrega e a rota da DEC-08 | integrador vigente (Kiro Crew) e Conductor | `INTEGRATION_REPORT` por SHA | Codex, por SHA |
| AP-08 | PB-06, IN-14 | DEC-19 e DEC-20 | Conductor despacha; o Codex revisa; o owner aceita | `REVIEW_RESULT` e aceite | GET dos arquivos no `develop` |
| AP-09 | PB-07, `ci.yml` para a `main` | DEC-20 com a `main` mantida | Conductor despacha ao responsável do `ci.yml` | entrega nova revisada | gatilhos no SHA integrado |
| AP-10 | PB-08, `main` | DEC-08 e DEC-20 | owner, ou Conductor com autorização expressa | ref criado e proteção aplicada | Codex, pelos GET do ST-06 |
| AP-11 | PB-09, PR de R7 | AP-06 a AP-10, e R7-04 a R7-06 cumpridos | Conductor, com autorização expressa do owner | PR mergeado, checks verdes | Codex, pelos GET do PB-09; o owner aceita R7 |

**Ordem entre o AP-04 e o AP-06.** O primeiro run acontece antes da proteção, para que os nomes de check venham de um run real (HC-2, §5). O ST-10 entra depois do primeiro run verde. Assim, uma falha de Settings não se mistura com o critério 3.

## 11. R7 — evidências verificáveis

R7 tem estes componentes {RM:24}:

- ADR-0001 e `CONTRIBUTING.md`;
- proteção de branch;
- infraestrutura em IaC;
- IAM documentado e versionado;
- operator provisionada por chamado/CLI, com uma inline e read-back independente;
- histórico publicado.

A evidência é um "PR mergeado em `main` com CI verde". **Nenhum item abaixo está cumprido hoje.**

| Item | Componente | Evidência verificável | Estado atual e fonte | Lacuna | Próxima ação | Tarefa |
| --- | --- | --- | --- | --- | --- | --- |
| R7-01 | ADR-0001 adota 0010 e 0011 | `docs/adr/0001-*.md` na `main` pelo PR de R7, com a adoção como requisito | ausente: a base não tem `docs/adr/` | arquivo e decisão | owner: DEC-19; Conductor: despachar a IN-14 | IN-14 #29 |
| R7-02 | `CONTRIBUTING.md` | arquivo na `main`, com a convenção da D10 | ausente na base | arquivo e decisão | owner: DEC-20; Conductor: IN-14 | IN-14 #29 |
| R7-03 | proteção de branch | GET da proteção do `develop` e da `main` iguais à matriz aprovada, lidos por outro agente | nenhuma regra (L-05, L-06) | decisão e aplicação | owner: DEC-31 e D-IN17-1; Conductor: despachar a aplicação depois do AP-04 | IN-17 (proposta); a aplicação ainda não tem tarefa |
| R7-04 | infraestrutura em IaC | `infra/` integrado no `develop`, com o gate da CO-06 em PASS, e publicado | candidato `645757b`, BLOCKED pelo PV-2 (F-06) | correção ou decisão do PV-2, depois a integração | Conductor: encaminhar o PV-2; owner: decidir se for o caso | CO-06-R #5 |
| R7-05 | IAM documentado e versionado | CL-10 §4.6 e §4.7 {CL10:479} e o fixture `infra/dev/tests/expected/operator-trust-policy.json` no `develop` publicado | CL-10 só no `develop` local (F-04); o fixture está em `645757b` | publicação e integração | Conductor: PB-02 e R7-04 | IN-17 (plano); CO-06-R #5 |
| R7-06 | operator com read-back independente | o read-back I-04-operator e R-03-operator da KI-09 em PASS {CL10:61} | só a releitura do Codex {CL10:490}, que não é independente | executor e identidade da KI-09 | owner: DEC-10 {LEV:56}; Conductor: despachar a KI-09 | KI-09 #20 |
| R7-07 | histórico publicado no remoto | GET do `develop` igual ao SHA aceito, com 0 atrás no compare | remoto em `c9111d9`, local em `8ed37a7` (F-01) | decisão e push | owner: DEC-08; Conductor: PB-02 | IN-17 (plano) |
| R7-08 | PR mergeado em `main` com CI verde | GET do PR, do merge e dos `check-runs` do PB-09 | `main` ausente (L-06); o CI não dispara em `main` {CI:15-19}; nenhum PR (L-18) | `main`, CI na `main` e todos os itens acima | owner: DEC-08 e DEC-20; Conductor: PB-07 e PB-08 | IN-13, com uma entrega nova do `ci.yml`; IN-17 (plano) |

## 12. Premissas e dados não verificados

| ID | Tipo | Conteúdo | Quem confirma, e como |
| --- | --- | --- | --- |
| PR-01 | [PREM] | os check runs de um PR para o `develop` ficam no SHA da cabeça e satisfazem o ST-02 num push fast-forward posterior desse SHA (D03) | read-back do AP-06, no primeiro push depois da proteção |
| PR-02 | [PREM] | com `enforce_admins`, um push sem checks verdes é recusado também para a identidade admin | a primeira publicação depois do AP-06. Não se força um push de teste |
| PR-03 | [PREM] | o log do job mostra as permissões efetivas do token | AP-04 |
| PR-04 | [PREM] | num push com vários commits, a exigência de checks se aplica ao SHA da ponta (D03) | a primeira publicação depois do AP-06 |
| PR-05 | [PREM] | um requisito desabilitado com `null` no corpo do `PUT` não aparece no GET da proteção: o `required_pull_request_reviews` no `develop` e, na `main`, o `required_status_checks` enquanto for `null`. O schema da resposta permite a omissão (`OA`), e a L-30 só mostra o requisito de PR ligado | read-back do AP-06 e do AP-10 |
| PR-06 | [PREM] | com `contexts` vazio e os checks em `checks`, a regra exige os checks de `checks`, cada um com o seu `app_id`. O schema exige o `contexts` e o marca como obsoleto, sem descrever a combinação (D08, `OA`) | read-back do AP-06, com os `checks` iguais aos aprovados |
| ND-01 | [ND] | rulesets em repositório privado no Team (RS-1) | read-back da aplicação, se o owner escolher ruleset |
| ND-02 | [ND] | efeito do ST-10 sobre o workflow dinâmico de grafo de dependências (L-15) | próximo run desse workflow depois do AP-06 |
| ND-03 | [ND] | estado da opção "Auto-close issues with merged linked pull requests" {PH:176} | owner, pela interface |
| ND-04 | [ND] | estado atual dos workflows nativos do Project (DEC-26) | leitura GraphQL do protocolo da CL-16 {PH:163} |
| ND-05 | [ND] | se o GitHub marca como mergeado um PR cuja cabeça chegou à base por push fast-forward | observação no PB-05, com a opção c |
| ND-06 | [ND] | minutos e custo do Actions, e custo de outro plano ou assento (HC-6, DEC-16 A, D-IN17-1 C) | owner |
| ND-07 | [ND] | se o bloqueio de force push e de exclusão vale para a identidade admin sem o ST-03 (D03) | read-back do AP-06. Não se força um push de teste |
| ND-08 | [ND] | como a `main` deixou de existir (F-03) | owner ou Conductor |
| ND-09 | [ND] | forma dos nomes de check exibida num PR {CIDOC:77-79} | AP-04 |
| ND-10 | [ND] | com PR obrigatório no `develop` (ST-04, alternativa i) e o ST-03, se o push de um merge local de PR atualizado e com os checks aprovados (D09) é aceito e leva o SHA aceito ao `develop` | o owner ou o Conductor, antes da aplicação, se o owner considerar essa alternativa: integração local, atualização do PR, reviews e vínculo dos checks ao SHA sob os Settings escolhidos |

## 13. O que esta proposta não faz

- não muda Settings, rulesets, proteções, Environments, permissões, visibilidade nem workflows;
- não faz push, PR ou merge, e não executa o CI no remoto;
- não reabre a IN-08 nem a IN-09, e não muda a trust OIDC;
- não lê secrets, variables, tokens ou credenciais;
- não escreve o ADR-0001 nem o `CONTRIBUTING.md`, que são da IN-14;
- não muda o `ci.yml` nem o `ci-v2.md`, que são da IN-13;
- não define a entrada em operação, que é da KI-38;
- não opera a AWS e não muda campos do Project;
- não escolhe nenhuma opção pelo owner;
- não dá nenhum check como required;
- não descreve a proteção de branch como controle de acesso à operator.
