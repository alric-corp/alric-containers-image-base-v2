# Plano de entrada em operação da V2, com rollback por recovery da própria V2 (KI-38)

| Informação | Valor |
| --- | --- |
| Data | 2026-11-02; atualizado em 2026-12-04 e em 2026-12-05 (rodadas 115 e 116; reserva 5, [#36/7416186407](https://github.com/alric-corp/alric-containers-image-base-v2/issues/36#issuecomment-7416186407), item 3) |
| Tarefa | KI-38, [Issue #53](https://github.com/alric-corp/alric-containers-image-base-v2/issues/53): M4-06 e R6 do roadmap; origem `LOCAL:ENTRADA-DEFINICAO`; entrada da [KI-39](https://github.com/alric-corp/alric-containers-image-base-v2/issues/54) |
| Pedido | [`IMPLEMENTATION_REQUEST`](https://github.com/alric-corp/alric-containers-image-base-v2/issues/53#issuecomment-6591100064) reemitido pelo Kiro Conductor em 2026-11-02T23:26:42Z; SHA-256 do corpo `3e6409eaddddbf7e9130495ac82e77afdbb1fcb1bc02fecf155b597a9e4f9d74`, igual ao do [registro da retomada](https://github.com/alric-corp/alric-containers-image-base-v2/issues/53#issuecomment-6591100523) |
| Estado | **PROPOSTA documental e offline.** Nada aqui foi executado, habilitado, aplicado ou ensaiado. Este documento não registra GO, não aponta consumidores, não habilita workflow nem cron e não escolhe nenhuma opção pelo owner. A atualização de 2026-12-04 só troca fatos e fontes por leituras GET novas (§0.3, L-13 a L-27) e separa quatro estados por critério (§0.1, §3.0). Nenhum gate passa a CUMPRIDO, porque nenhum aceite do owner é citado |
| Base | texto de 2026-11-02 em `573cbfe588f3a16cdc9bbd563435f93f7e711c37`; atualização de 2026-12-04 sobre o `develop` `707d3a6b77786184d555f191675090b1dd5bb85e`; deltas de 2026-12-05 sobre o `develop` `fd9f026769dc54a82a18ec4b946307310ae95e65` (leituras L-28 a L-31); delta da rodada 116 sobre o `develop` `b4fa317f77b31f21957162f5418a4845f1b7ef19` (leitura L-33, só o §0.3, o §2.0 e o §8.5.1). Os aliases do §0.2 seguem apontando para os objetos de 2026-11-02, e cada fato novo cita a leitura L-nn |
| Autor | texto de 2026-11-02: Claude Code, sessão E (PASS [6731375326](https://github.com/alric-corp/alric-containers-image-base-v2/issues/53#issuecomment-6731375326) e aceite [6732202542](https://github.com/alric-corp/alric-containers-image-base-v2/issues/53#issuecomment-6732202542), ponta `58cabfff`). Atualização de 2026-12-04: Kiro Worker. Revisão independente da atualização: Codex A, sem autoria. Aceite: owner, depois do PASS |
| Arquivo | só este, novo |

## 0. Como ler

### 0.1 Marcas

Cada afirmação normativa leva uma marca:

- **[REQ]** requisito contratado ou decisão já registrada, com a fonte;
- **[PROP]** proposta deste autor, sem efeito até o aceite;
- **[PREM]** premissa, com o que a confirmaria;
- **[ND]** dado indisponível, com quem o fornece;
- **[DEC]** decisão do owner: existente (D do `decisoes-pre-v2-00.md`, DEC do levantamento ou decisão de uma entrega aceita) ou nova, marcada como proposta.

Uma afirmação que vem de uma entrega sem aceite do owner (§0.2, estado "proposta") é sempre dita como "a proposta da KI-nn". Ela nunca vira [REQ] aqui, e um gate que dependa dela fica como lacuna.

**Estados de um gate.** **CUMPRIDO** exige a evidência citada e aceita. **LACUNA** é tudo o que não tem essa evidência, inclusive o que tem só uma parte dela. Nenhum gate está CUMPRIDO nesta data. Nenhuma contagem de cartões, Issues ou cenários substitui a evidência de R1 a R7 {RM:14}.

**Quatro estados por critério (acrescentado em 2026-12-04).** Cada critério R1 a R7 é lido em quatro estados separados. Um estado não implica o seguinte:

| Estado | O que afirma | O que não afirma |
| --- | --- | --- |
| **I. Capacidade integrada** | o código, o workflow ou o documento está na `develop`, com PR mergeado e CI verde | que esteja ligado ou que tenha rodado |
| **H. Capacidade habilitada** | a variável, a política ou o ato do owner que a liga existe, lido por GET | que tenha produzido um resultado |
| **P. Prova operacional** | uma execução hospedada real, com run, ZIP e leitura independente citados | que o owner aceitou, ou que cubra todo o texto do critério |
| **A. Aceite (owner)** | decisão do owner que cita o critério e a evidência | nada além do escopo que ela nomeia |

**CUMPRIDO** exige o estado A citado para o critério inteiro. Sem esse aceite, o critério fica em LACUNA, ainda que I, H e P estejam preenchidos. O GO ou NO_GO do owner continua sendo uma decisão separada (F8); este documento não declara GO.

### 0.2 Fontes

`{ALIAS:n}` aponta a linha `n` do objeto abaixo; `{ALIAS:a-b}`, o intervalo. Citar uma fonte fora do `develop` não a integra.

| Alias | Objeto | Estado declarado |
| --- | --- | --- |
| `RM` | `573cbfe588f3a16cdc9bbd563435f93f7e711c37:docs/engineering/roadmap-v2.md` | base |
| `DP` | `573cbfe588f3a16cdc9bbd563435f93f7e711c37:docs/engineering/decisoes-pre-v2-00.md` | base |
| `AC` | `573cbfe588f3a16cdc9bbd563435f93f7e711c37:docs/engineering/acordo-de-trabalho.md` | base |
| `CL05` | `573cbfe588f3a16cdc9bbd563435f93f7e711c37:docs/engineering/contrato-casos-de-uso-cl-05.md` | base; contrato PARCIAL |
| `CO02` | `573cbfe588f3a16cdc9bbd563435f93f7e711c37:docs/engineering/contrato-lifecycle-co-02.md` | base |
| `CL08` | `573cbfe588f3a16cdc9bbd563435f93f7e711c37:docs/engineering/contrato-politicas-relogio-cl-08.md` | base; CO-05 sem entrega |
| `CL09` | `573cbfe588f3a16cdc9bbd563435f93f7e711c37:docs/engineering/contrato-composicao-cli-cl-09.md` | base; CO-07 sem entrega |
| `CL10` | `573cbfe588f3a16cdc9bbd563435f93f7e711c37:docs/engineering/contrato-ambiente-aws-cl-10.md` | base; Terraform integrado pela CO-06, nada aplicado |
| `CAT` | `573cbfe588f3a16cdc9bbd563435f93f7e711c37:docs/engineering/catalogo-cenarios-falha.md` | base |
| `PDEV` | `573cbfe588f3a16cdc9bbd563435f93f7e711c37:policies/promotion/DEV.json` | base |
| `PHOM` | `573cbfe588f3a16cdc9bbd563435f93f7e711c37:policies/promotion/HOM.json` | base |
| `K25` | `83b0be2fb352175082756dbd8e08008e26e3ab03:docs/engineering/extensao-hom-ki-25.md` | aceita pelo owner, fora do `develop` |
| `K30` | `49fe727a98bf4734bac3af6b9a599d0e2907d251:docs/engineering/protocolo-g1-operacional-ki-30.md` | aceita pelo owner, fora do `develop` |
| `K41` | `95de1fb3204a5a0802e445607fe61943477f2f49:docs/engineering/proposta-retencao-custo-ki-41.md` | aceita pelo owner, fora do `develop`; RD-01 a RD-12 abertas |
| `K42` | `19f732f8d3fd5450c8e3074e43fddc7ce143d3c8:docs/engineering/qualificacao-pendencias-lifecycle-ki-42.md` | aceita pelo owner, fora do `develop` |
| `I17` | `3e25802301790d259e1ad19149ebf2f4816053c9:docs/engineering/proposta-settings-publicacao-in-17.md` | aceita pelo owner, fora do `develop` |
| `I18` | `59a16156ef8f61fa4826764729de202d41351b68:docs/engineering/destino-itens-herdados-in-18.md` | aceita pelo owner, fora do `develop` |
| `C14` | `67510989374e7caf75f2a68a739dfddb7d86314a:docs/engineering/contrato-verificador-artefatos-cl-14.md` | incremento 1 aceito pelo owner, fora do `develop`; incrementos 2 e 3 pendentes |
| `K28` | `47fef00e7e08762e99f0cf2659903c9aec77dd9e:docs/engineering/recovery-v2-ki-28.md` | proposta: correção ainda sem revisão; a entrega `e476cd6c5ff9ece1dc74484865dd4e89c5cfde8f` recebeu BLOCKED |
| `K31` | `94578a49d3cfac91ba5a89f38b923984c87ce697:docs/engineering/matriz-identidades-janelas-ki-31.md` | proposta: PASS do Codex, sem aceite do owner |
| `K32` | `19f9b658c2420f95af5c329054f797211333a206:docs/engineering/protocolo-evidencia-independente-ki-32.md` | proposta: correção ainda sem revisão; a entrega `623e284411ef20968ab68e8813aa0cdf4acfb362` recebeu BLOCKED |
| `K33` | `1e018a937ab7afa7e1c28c5488f3d8c0ceaf0397:docs/engineering/saude-operacional-ki-33.md` | proposta: PASS do Codex, sem aceite do owner |
| `K36` | `e86d3a4a0aea4f3e09c1b673d96ff7097ec6b4ec:docs/engineering/matriz-paridade-ki-36.md` | proposta: correção em revisão |
| `LEV` | `LEV:decisoes-pendentes.md`, SHA-256 `92506caf115f95b7ce6e5b63df32ac77462a8a124fc29389f7b5efe4acc6d888` | levantamento `backlog-v2-20261031T0338Z`, fora do Git |
| `LVT` | `LEV:levantamento.md`, SHA-256 `85859aa840c4e5d2f43722949a7b039dc7b74d976cf22cf4762c1a235fbd9919` | levantamento `backlog-v2-20261031T0338Z`, fora do Git |

Na base, os mesmos documentos estão aqui: [roadmap](roadmap-v2.md), [decisões antes da V2-00](decisoes-pre-v2-00.md), [acordo de trabalho](acordo-de-trabalho.md), [CL-05](contrato-casos-de-uso-cl-05.md), [CO-02](contrato-lifecycle-co-02.md), [CL-08](contrato-politicas-relogio-cl-08.md), [CL-09](contrato-composicao-cli-cl-09.md), [CL-10](contrato-ambiente-aws-cl-10.md) e [catálogo de cenários](catalogo-cenarios-falha.md).

**Decisões do owner registradas no GitHub e usadas como fato:**

- a D5 confirmada, opção A, no [#12 §10](https://github.com/alric-corp/alric-containers-image-base-v2/issues/12), embora o roadmap da base ainda a dê como pendente {RM:172}. O registro no roadmap é um recorte da [IN-12](https://github.com/alric-corp/alric-containers-image-base-v2/issues/22), fora do `develop`;
- a [DEC-08](https://github.com/alric-corp/alric-containers-image-base-v2/issues/57#issuecomment-6585409996): opção (a) até a proteção do `develop` e (c) depois, só para o `develop`;
- a [DEC-31](https://github.com/alric-corp/alric-containers-image-base-v2/issues/57#issuecomment-6585411093), opção (a) em princípio, sem aplicação;
- os aceites da [KI-25](https://github.com/alric-corp/alric-containers-image-base-v2/issues/40#issuecomment-6588771362), da [KI-30](https://github.com/alric-corp/alric-containers-image-base-v2/issues/45#issuecomment-6588783794), da [KI-41](https://github.com/alric-corp/alric-containers-image-base-v2/issues/56#issuecomment-6588772373), da [KI-42](https://github.com/alric-corp/alric-containers-image-base-v2/issues/59#issuecomment-6581248897), da [IN-17](https://github.com/alric-corp/alric-containers-image-base-v2/issues/57#issuecomment-6584597869), da [IN-18](https://github.com/alric-corp/alric-containers-image-base-v2/issues/58#issuecomment-6588784295) e do [incremento 1 da CL-14](https://github.com/alric-corp/alric-containers-image-base-v2/issues/25#issuecomment-6588771917);
- o [aceite da integração da CO-06](https://github.com/alric-corp/alric-containers-image-base-v2/issues/5), que não autoriza Terraform apply nem operação AWS.

### 0.3 Leituras do GitHub (só GET)

`{repo}` é `alric-corp/alric-containers-image-base-v2`. Os instantes são de 2026-11-02, em UTC. Cada leitura descreve o repositório naquele instante, conferido pelo `full_name` da resposta, e não vale como estado de um instante futuro.

| ID | Leitura | Instante | Resultado |
| --- | --- | --- | --- |
| L-01 | `GET /repos/{repo}` | 23:28:15Z a 23:28:21Z | repositório privado; branch padrão `develop` |
| L-02 | `GET /repos/{repo}/branches` | 23:28:15Z a 23:28:21Z | uma branch, `develop`, em `573cbfe`, `protected: false` |
| L-03 | `GET /repos/{repo}/branches/develop/protection` | 23:28:15Z a 23:28:21Z | HTTP 404, "Branch not protected" |
| L-04 | `GET /repos/{repo}/rulesets` | 23:28:15Z a 23:28:21Z | lista vazia |
| L-05 | `GET /repos/{repo}/environments` | 23:28:15Z a 23:28:21Z | 0 Environments |
| L-06 | `GET /repos/{repo}/actions/workflows` | 23:28:15Z a 23:28:21Z | um workflow, o dinâmico de grafo de dependências; nenhum workflow da V2 |
| L-07 | `GET /repos/{repo}/actions/runs` | 23:28:15Z a 23:28:21Z | dois runs, ambos desse workflow dinâmico |
| L-08 | `GET /repos/{repo}/git/matching-refs/heads/main` e `.../tags` | 23:28:15Z a 23:28:21Z | nenhuma `main` e nenhuma tag |
| L-09 | `GET /repos/{repo}/pulls?state=all` | 23:28:15Z a 23:28:21Z | nenhum PR |
| L-10 | `GET /repos/{repo}/actions/oidc/customization/sub` | 23:28:15Z a 23:28:21Z | `use_default` e `use_immutable_subject` verdadeiros |
| L-11 | `GET /repos/{repo}/issues?state=all` | 23:28:30Z | estado de cada Issue citado nos §3, §9 e §10 |
| L-12 | `GET` dos comentários de aceite e de decisão citados no §0.2 e do #12 | 23:28:45Z | os registros citados, com o SHA aceito no marcador de cada um |

**Leituras de 2026-12-04 (atualização da reserva 5).** Só GET, sem AWS, sem despacho. Instantes em UTC, de 20:30Z a 21:45Z aproximado, sobre o `develop` `707d3a6b77786184d555f191675090b1dd5bb85e` (que avançou para `0d4e1dc0` durante a leitura, ver L-20). Cada uma vale para aquele instante. Valores de variáveis não são copiados, só a existência ou o estado já registrado em comentário.

| ID | Leitura | Resultado |
| --- | --- | --- |
| L-13 | `GET /repos/{repo}` e `/branches/develop` | repositório público; branch padrão `develop`, `protected: true`, ponta `707d3a6b` |
| L-14 | `GET /branches/develop/protection` | checks obrigatórios `Suite and architecture tests (Python 3.15)` e `identity-gate`, com `strict: true`; `allow_force_pushes` e `allow_deletions` falsos; `required_signatures`, `enforce_admins` e `required_linear_history` falsos; a resposta não traz regra de revisão obrigatória de PR |
| L-15 | `GET /rulesets` e `/rules/branches/develop` | listas vazias |
| L-16 | `GET /git/matching-refs/heads/main` e `/tags`; `GET /branches/main` | nenhuma ref `main` e nenhuma tag. O endpoint `/branches/main` respondeu com a branch `develop` (nome `develop`), e este plano não interpreta o motivo |
| L-17 | `GET /environments` | 1 Environment, `copilot`; nenhum Environment da V2 |
| L-18 | `GET /actions/variables` (nomes) | existem `CYCLE_DEV_SCHEDULE_ENABLED` (valor `true`) e as variáveis DEV de conta, role operacional, bucket de registros e ECR; `CYCLE_HOM_ENABLED` responde 404 (ausente) |
| L-19 | `GET /commits/707d3a6b…/check-runs` | os dez checks de CI em `success` (os dois obrigatórios entre eles); `Run the DEV cycle` sem conclusão |
| L-20 | `GET /pulls/{n}` | #367, #368, #369, #370, #371, #372, #373, #376, #377 e #318 mergeados; #374 (PlanRecovery) e #363 (documentação) abertos naquela leitura (hoje integrados, L-29). Na releitura de 21:42Z aproximado, a `develop` avançou para `0d4e1dc0` (merge do #379, às 21:17:58Z, depois do #381 `b5be085f`, às 21:08:25Z); o #374 estava no head recomposto `61e765bf`, aberto naquela leitura; integrado depois (L-29) |
| L-21 | `GET` de [#36/7415138151](https://github.com/alric-corp/alric-containers-image-base-v2/issues/36#issuecomment-7415138151) e [#36/7416186407](https://github.com/alric-corp/alric-containers-image-base-v2/issues/36#issuecomment-7416186407) | as decisões do owner de 04/12 e as perguntas que seguem abertas (§8.2) |
| L-22 | `GET` dos comentários recentes de #179, #240, #44, #50, #52, #55 e #218 | ciclo `schedule`, elo DEV→HOM, PlanRecovery, runbooks, matriz de paridade, jornada do consumidor e ato 7 (citados onde usados) |
| L-23 | `GET /actions/artifacts/{id}/zip` dos ZIPs `scan-evidence-1` (15837631125), `publish-evidence-1` (15837606555) e `sbom-and-build-inputs-1` (15836999033), todos do run de build `47326771153/a1` (`build-scan-publish-dev.yml`), e do ZIP `signing-evidence-1` (15838015344), que pertence ao run de assinatura `47327128769/a1` (`sign-dev.yml`, `workflow_dispatch`, `success`, SHA `dc9bfeea`). O `units/go1-26.json` do ZIP de assinatura vincula a assinatura ao build `47326771153/a1`. O SHA-256 dos três primeiros confere com o `digest` da API; a leitura de 2026-12-05 mostra que o ZIP de assinatura tem `digest` `sha256:eb94f108…e60b` na API (a leitura de 2026-12-04 não o tinha obtido) | conteúdo aberto e lido (§3.5); a identidade do certificado de assinatura continua não validada |
| L-24 | `GET` do ZIP 15837860608 do run `47327407522/a1` (registro) | `register.json`, `record.json` e preflight S3 lidos (§3.5) |
| L-25 | `GET` de [#20/6731211911](https://github.com/alric-corp/alric-containers-image-base-v2/issues/20#issuecomment-6731211911) e do estado de #20, #65, #41 e #42 | read-back de 2026-11-09 da role única; #20 aberta, #65, #41 e #42 fechadas (§3.7) |
| L-26 | `GET` de #53 e #54 | #53 aberta, com PASS e aceite de 2026-11-09 da ponta `58cabfff`; #54 aberta e sem comentários |
| L-27 | `GET` de [#44/7424669908](https://github.com/alric-corp/alric-containers-image-base-v2/issues/44#issuecomment-7424669908) e dos comentários recentes de #44 | PASS de runtime da Claude A sobre o head recomposto `61e765bf` do #374 (IR 7424424815 e RR 7424426681 do mesmo SHA) |
| L-28 | `GET /actions/variables` (nomes e valores booleanos) e `GET /actions/variables/CYCLE_HOM_ENABLED`, em 2026-12-05T01:36Z | `CYCLE_DEV_SCHEDULE_ENABLED=true`; `SELF_HEALING_SCHEDULE_ENABLED=true`, criada em 2026-12-04T23:20:50Z; `CYCLE_HOM_ENABLED` responde 404 (ausente). As três execuções de `self-healing-detection-dev.yml` listadas (a última `47445527086/a1`) são `workflow_dispatch`; nenhuma foi iniciada por `schedule` |
| L-29 | `GET /pulls/{n}` e `GET /actions/runs?head_sha=` do #374, em 2026-12-05 | #374 mergeado em `efaeb008` às 2026-12-04T23:23:30Z, com CI de push `47446362416` em `success`; #380 mergeado em `ef8bf03b`, #385 em `0548f139`, #363 em `2ef1415f` e #383 em `5e0e6e66`; #382, #384 e #387 abertos |
| L-30 | `GET` de [#55/7424726430](https://github.com/alric-corp/alric-containers-image-base-v2/issues/55#issuecomment-7424726430) e [#55/7424740375](https://github.com/alric-corp/alric-containers-image-base-v2/issues/55#issuecomment-7424740375) | resultado do executor e leitura independente da verificação hospedada do consumidor DEV (§3.0) |
| L-31 | `GET` de [#179/7425509820](https://github.com/alric-corp/alric-containers-image-base-v2/issues/179#issuecomment-7425509820), [#179/7426953413](https://github.com/alric-corp/alric-containers-image-base-v2/issues/179#issuecomment-7426953413), [#179/7429412689](https://github.com/alric-corp/alric-containers-image-base-v2/issues/179#issuecomment-7429412689) e do [ADR-0004](../adr/0004-catalogo-de-doze-unidades-de-dois-membros.md) na `develop` | catálogo de 12 unidades e estados da avaliação de 23:16Z (§3.0); decisão do owner de 05/12 sobre o segundo gatilho do `schedule` |
| L-32 | `GET` de [#236/7420788815](https://github.com/alric-corp/alric-containers-image-base-v2/issues/236#issuecomment-7420788815), [#242/7371197328](https://github.com/alric-corp/alric-containers-image-base-v2/issues/242#issuecomment-7371197328) e `GET /actions/artifacts/15838015344`, `/actions/runs/47327128769`; `git merge-base --is-ancestor` de `f5def3d7` em `707d3a6b` | aceite 1b e merge do #373 (ancestral de `707d3a6b`); read-back B2 de DEV; origem e digest do ZIP de assinatura |
| L-33 | `GET /pulls/386`, `GET /pulls/388`, comentários de #53, #54, #49 e #55, `GET /commits/b4fa317f…/check-runs`, `GET /actions/variables` e `git ls-remote origin develop`, em 2026-12-05T03:57Z | `develop` em `b4fa317f` (merge do #384), com 8 checks em `success` e 1 sem conclusão na leitura. O #386 está aberto no head `6b34763a`, `BEHIND`, `MERGEABLE`. Para esse head histórico, a suíte (shards de testes, `build_tests`, arquitetura e Python 3.15) passou em `success`, e o gate de identidade recusou: o check `145501209855` (`identity-gate`) e o status `60725954389` (`identity-gate/verdict`) estão em `failure`, com a recusa ligada a `behind_by 10` (run `47465495738`, 02:06Z). São resultados distintos: a suíte verde não substitui o gate. Sem resultado do Codex A depois do pedido de releitura focal ([#53/7429880370](https://github.com/alric-corp/alric-containers-image-base-v2/issues/53#issuecomment-7429880370) ; o último parecer é o BLOCKED [#53/7429462542](https://github.com/alric-corp/alric-containers-image-base-v2/issues/53#issuecomment-7429462542), sobre `8e7c769f`). #54 sem comentários. #388 aberto no head `b05a6b5f`, `BEHIND`, com BLOCKED de runtime da Claude A (2 P2, [#49/7431046815](https://github.com/alric-corp/alric-containers-image-base-v2/issues/49#issuecomment-7431046815)) e corretivo pedido ao Kiro em [#49/7431051078](https://github.com/alric-corp/alric-containers-image-base-v2/issues/49#issuecomment-7431051078). #55 aberto, sem comentário depois da leitura independente 7424740375. Variáveis: `CYCLE_DEV_SCHEDULE_ENABLED=true`; o `GET` direto de `SELF_HEALING_SCHEDULE_ENABLED` devolve `true`, embora a listagem de variáveis da mesma leitura não a traga (a divergência não foi explicada); `CYCLE_HOM_ENABLED` responde 404 |

## 1. Objetivo e limites

O objetivo é dar ao owner a sequência, os gates, as evidências e os critérios GO/NO_GO para começar a operar a V2 e apontar consumidores ao ECR dela, com rollback só por recovery da própria V2 (#53 §2). A M4-06 pede três coisas: consumidores no ECR da V2, contrato de verificação do consumidor republicado e rollback por recovery da própria V2 {RM:120}. R6 exige um runbook executado e um checklist de entrada em operação assinado pelo owner {RM:23}.

- **[REQ] Não existe V1 para onde voltar.** O owner destruiu todos os recursos AWS da V1, em DEV e HOM {CL10:24} {RM:8}. A V2 não adota, não migra e não lê nada da V1 (DEC-36 {LEV:22}).
- **[REQ] A V2 só está pronta quando R1 a R7 tiverem evidência registrada**, e nenhum critério é "quase" {RM:14}.
- **[REQ]** A LAC-11 do levantamento registra HOM, recovery (com o rollback pela própria V2), runbooks, saúde, entrada em operação e documentação do consumidor como lacuna sem tarefa, na etapa "depois" {LVT:228}. A KI-38 é a definição da entrada em operação dessa lacuna.

Fora deste documento, pelo pedido e pelo §5 do #53:

- usar a V1 como fallback, apontar consumidores agora, habilitar workflow ou cron, ou decidir exclusões de escopo sem o owner;
- executar o ensaio da KI-39, preencher o checklist, registrar GO ou colher aceite;
- definir Settings, required checks ou a sequência de publicação, que são da [IN-17](https://github.com/alric-corp/alric-containers-image-base-v2/issues/57);
- mudar contrato, roadmap, quadro, acordo, `src/`, `tests/` ou `.github/`.

## 2. Estado de partida

### 2.0 Estado em 2026-12-04

Esta tabela substitui, para os fatos, a de 2026-11-02 do §2.1. Cada linha cita a leitura do §0.3. "Lido" quer dizer lido por GET naquele instante, e não aceito pelo owner.

| Item | Estado em 2026-12-04 | Fonte |
| --- | --- | --- |
| Código e `develop` | ponta `707d3a6b`, publicada; repositório público; CI de push da ponta com os dez checks em `success` | L-13, L-19 |
| Proteção | `develop` protegida: dois checks obrigatórios com `strict`, sem force-push nem deleção; sem rulesets; sem exigência de revisão de PR na resposta | L-14, L-15 |
| `main`, tags | nenhuma ref `main` e nenhuma tag; a branch padrão é `develop` | L-16 |
| Workflows da V2 na `develop` | 29 arquivos de workflow, entre eles ciclo (`cycle-dev`, `cycle-schedule`, `cycle-observe-dev`, `cycle-facts`), `build-scan-publish-dev`, `sign-dev`, `release-register-dev`, `approve-policy-dev`, `promote-dev`, `independent-read-dev`, `inspect-dev`, `consumer-smoke-dev`, `health-collect-dev`, `approve-policy-hom`, `promote-hom`, `recover-hom`, `hom-d57-readback` e o ato 7 (`coverage-capture`, `coverage-capture-proof`) | árvore de `707d3a6b` |
| Ciclo `schedule` em DEV | o primeiro ciclo iniciado por `schedule` chegou à leitura independente `47328429528/a1` (`go1-26` `PROMOTED`, `complete=true`, `coherent=true`), sobre `dc9bfeea` ([#179/7412426753](https://github.com/alric-corp/alric-containers-image-base-v2/issues/179#issuecomment-7412426753), via [#240/7415449579](https://github.com/alric-corp/alric-containers-image-base-v2/issues/240#issuecomment-7415449579)). A cadência passou a duas horas (#377). **O slot das 20:17Z de 04/12 foi `CRON_AUSENTE`**, e o de 04/12 11:17Z também; o das 22:17Z permaneceu com recibo de ausência ([#179/7426953413](https://github.com/alric-corp/alric-containers-image-base-v2/issues/179#issuecomment-7426953413)). Em 05/12 01:35Z o owner autorizou um segundo gatilho por slot (`32 */2 * * *`), ainda sem implementação lida ([#179/7429412689](https://github.com/alric-corp/alric-containers-image-base-v2/issues/179#issuecomment-7429412689)) ([#179/7423823399](https://github.com/alric-corp/alric-containers-image-base-v2/issues/179#issuecomment-7423823399), [#179/7423853825](https://github.com/alric-corp/alric-containers-image-base-v2/issues/179#issuecomment-7423853825)) | L-18, L-22 |
| DEV completa (R2, R5) | cadeia `go1-26`: build/scan/publicação `47326771153/a1`, assinatura `47327128769/a1`, registro `47327407522/a1`, smoke, política, promoção `47327997285/a1` e leitura independente `47328429528/a1`. D54: `promote` `47064466464/a1` | L-22, L-23, L-24 |
| HOM | IaC HOM aplicada e conferida por agente distinto do escritor, com D57 hospedada (#41 fechada, [#41/7380834406](https://github.com/alric-corp/alric-containers-image-base-v2/issues/41#issuecomment-7380834406)); primeira promoção HOM `47150577464/a1` aceita em [#42/7399010511](https://github.com/alric-corp/alric-containers-image-base-v2/issues/42#issuecomment-7399010511) (#42 fechada); retenção HOM preparada no #318, mergeado | L-20, L-25 |
| Elo DEV→HOM | integrado no #367 (merge `b31cfa20`), **desligado**: `CYCLE_HOM_ENABLED` ausente (404 relido em 05/12, L-28) e nenhuma execução do elo, de modo que não há prova de promoção HOM automática nem autonomia declarada. A unidade que o ato 3a autoriza, `nodejs24`, está `DEFERRED` por `BUDGET_ACTIVE_UNITS` na avaliação de 23:16Z (L-31). Ato 3a, autorizado sob condição em [#36/7415138151](https://github.com/alric-corp/alric-containers-image-base-v2/issues/36#issuecomment-7415138151) (§2). As condições "unidade naturalmente elegível" e "pré-registro" não estavam cumpridas na leitura de [#240/7423826368](https://github.com/alric-corp/alric-containers-image-base-v2/issues/240#issuecomment-7423826368) | L-18, L-21 |
| Recovery | `recover-hom.yml` instalado; **zero execuções de recovery** (#44/7401659301 e leituras seguintes). O `PlanRecovery` somente leitura está **integrado na `develop`** pelo #374 (merge `efaeb008`, 2026-12-04T23:23:30Z, CI de push `47446362416` em `success`, L-29), depois de PASS de identidade [#44/7419715270](https://github.com/alric-corp/alric-containers-image-base-v2/issues/44#issuecomment-7419715270) e PASS do delta de testes [#44/7421910682](https://github.com/alric-corp/alric-containers-image-base-v2/issues/44#issuecomment-7421910682) sobre o head anterior `f07da62d`, recomposição pedida em [#44/7419198385](https://github.com/alric-corp/alric-containers-image-base-v2/issues/44#issuecomment-7419198385) e PASS de runtime sobre o head recomposto `61e765bf` em [#44/7424669908](https://github.com/alric-corp/alric-containers-image-base-v2/issues/44#issuecomment-7424669908). Os pareceres de identidade e de testes foram dados sobre o head anterior, e esta atualização não verificou se valem para o head integrado `e90b5919`. A integração não é execução: **continua sem execução de recovery**. O ensaio R4 está autorizado sob condição (PlanRecovery revisado, runbook, alvo histórico V2 válido, janela admitida) em [#36/7415138151](https://github.com/alric-corp/alric-containers-image-base-v2/issues/36#issuecomment-7415138151) (§3) | L-20, L-21, L-22 |
| Runbooks | `resume` e `reconcile` na `develop`; `recover-hom` integrado no #368 (merge `c04c4879`), com a atualização do runbook para o `PlanRecovery`, agora integrado (#374), ainda não lida na `develop` (§14) | L-20, L-22, L-29 |
| Ato 7 (cobertura) | captura `47364374402/a1` e prova `47366253678/a1` com recusa `HOLD D46_NOT_PASSED`, lida por agente sem autoria da prova ([#218/7421074646](https://github.com/alric-corp/alric-containers-image-base-v2/issues/218#issuecomment-7421074646)); o PR de ativação #379 (PASS [#218/7421281608](https://github.com/alric-corp/alric-containers-image-base-v2/issues/218#issuecomment-7421281608)) foi mergeado em `0d4e1dc0` às 21:17:58Z (L-20). Pelo comentário [#218/7421094772](https://github.com/alric-corp/alric-containers-image-base-v2/issues/218#issuecomment-7421094772), ligar a classe não despacha nada sozinho enquanto `MECHANICAL_UPDATE_ENABLED` estiver desligado, e o caminho positivo não foi provado hospedado | L-20, L-22 |
| Matriz de paridade (R1, M4-05) | PR #369 mergeado (merge `8f972d3a`): `matriz-paridade-ki-37-provas-existentes.md`, com `CR` 4, `CR parcial` 15, `TC` 36, `TC parcial` 5 e `ND` 17 sobre os 77 cenários | árvore de `707d3a6b`; L-20 |
| Consumidores | a jornada verificável está em [jornada-consumidor-v2.md](jornada-consumidor-v2.md) e o ensaio offline em [ensaio-jornada-consumidor-r47062944127.md](ensaio-jornada-consumidor-r47062944127.md) (#371). O modo opt-in de verificação no `consumer-smoke-dev.yml` entrou no #376 (merge `707d3a6b`), e o teste da sessão restrita e das duas leituras de plataforma entrou no #381 (merge `b5be085f`, L-20). A execução hospedada do modo `verify` rodou: `47428691583/a1` em `success` às 21:27:26Z, sobre `0d4e1dc0`, com resultado `VERIFICADO` para `r47062944127-a1`, 12 verificações positivas e 4 recusas esperadas ([#55/7424726430](https://github.com/alric-corp/alric-containers-image-base-v2/issues/55#issuecomment-7424726430)), e leitura independente do Codex B ([#55/7424740375](https://github.com/alric-corp/alric-containers-image-base-v2/issues/55#issuecomment-7424740375), L-30). Isso prova o modo `verify` sobre uma release, **não** que um consumidor foi apontado: nenhum consumidor foi apontado, e o aceite do #55 não está lido. Destino da jornada: o próprio repositório, por decisão de [#36/7415138151](https://github.com/alric-corp/alric-containers-image-base-v2/issues/36#issuecomment-7415138151) (§4) | L-20, L-21, L-22, L-30 |
| Catálogo e avaliação (12 e 11 unidades) | o catálogo da V2 tem **12 unidades** de dois membros (24 artefatos), pelo [ADR-0004](../adr/0004-catalogo-de-doze-unidades-de-dois-membros.md) e por `catalog/units.py`. A avaliação `47445350801/a1` de 23:16Z cobriu as 12: `ELIGIBLE` `dotnet10`; `NO_CHANGE` `go1-26`, `go1-27`, `java25`, `nodejs26` e `python3-15`; `DEFERRED` `go1-25`, `java21`, `nodejs24`, `python3-13` e `python3-14`; `HOLD` estrutural `nodejs22` (`NO_BASELINE`). **O número 11 não consta de nenhum comentário lido.** Aqui é só aritmética desta atualização: 12 menos o `nodejs22` em HOLD estrutural são 11 unidades com estado não estrutural. Na leitura de 22:03Z eram dois HOLD (`nodejs22` e `python3-15`), ou seja, 10 | L-31 |
| Detector automático de autocura | o job `self-healing` do `cycle-schedule.yml` (detecção diária e resumo) foi integrado no #380 (merge `ef8bf03b`). A variável `SELF_HEALING_SCHEDULE_ENABLED` vale `true` desde 2026-12-04T23:20:50Z (habilitada). **Prova operacional ausente:** as execuções de detecção lidas são todas `workflow_dispatch`, e nenhuma foi iniciada pelo `schedule`; o cron entrega com atraso e perdeu slots. Aceite do owner: vazio | L-28, L-29 |
| Saúde (#49) | o coletor `health-collect-dev` só coleta. A classificação em três estados e o relatório hospedado estão no PR #388, **aberto e não integrado**: head `b05a6b5f`, BLOCKED de runtime da Claude A com 2 P2 ([#49/7431046815](https://github.com/alric-corp/alric-containers-image-base-v2/issues/49#issuecomment-7431046815)), corretivo pedido ao Kiro. Nenhum workflow de classificação está na `develop`, e nenhuma entrega de alerta existe. A #49 foi retomada pela OP 1 em [#49/7416189170](https://github.com/alric-corp/alric-containers-image-base-v2/issues/49#issuecomment-7416189170); o cron de saúde é do owner | L-22, L-33 |
| Role operacional | uma role única por ambiente (D53); read-back de 2026-11-09 da role de DEV com as inline e trust lidas; a emenda CL-10 ajustada à opção 1a(a) está **aceita (1b)**, com o PR #373 mergeado em `f5def3d7` e o aceite registrado em 2026-12-04T18:41:46Z ([#236/7420788815](https://github.com/alric-corp/alric-containers-image-base-v2/issues/236#issuecomment-7420788815), pela OWNER_DECISION [#36/7415138151](https://github.com/alric-corp/alric-containers-image-base-v2/issues/36#issuecomment-7415138151), §1). O aceite não autoriza IAM, Terraform real, apply nem workflow: o **1c** (mudança da role e primeiro apply) segue em HOLD, condicionado ao plano salvo, ao escopo mínimo e ao hash admitido. O read-back B2 de DEV de 2026-12-03 é leitura parcial vigente ([#242/7371197328](https://github.com/alric-corp/alric-containers-image-base-v2/issues/242#issuecomment-7371197328)), distinta do read-back histórico da #20 | L-21, L-25, L-32 |

### 2.1 Estado em 2026-11-02 (histórico, mantido)

Os fatos abaixo são os do texto original. Não valem como estado atual e ficam só como registro do que mudou.

| Item | Estado em 2026-11-02 | Fonte |
| --- | --- | --- |
| Código e contratos | `develop` local e remoto em `573cbfe`; a CO-06 (Terraform e driver S3) está integrada | L-02; [#12](https://github.com/alric-corp/alric-containers-image-base-v2/issues/12) |
| Recursos AWS da V2 | na data do roadmap, só a role operator externa, com a fundação não aplicada; depois, o aceite da CO-06 não autorizou apply | {RM:42}; [#5](https://github.com/alric-corp/alric-containers-image-base-v2/issues/5) |
| HOM | não existe, e o lote da CL-10 nunca toca a conta HOM | {CL10:27} {CL10:42} |
| Workflows e runs da V2 | nenhum workflow da V2; só o dinâmico do grafo de dependências | L-06, L-07 |
| Proteção, rulesets, Environments | nenhum | L-03, L-04, L-05 |
| `main`, tags e PRs | nenhum | L-08, L-09 |
| Kill switch de promoção | `enabled` verdadeiro em DEV e falso em HOM, com HOM sem unidades | {PDEV:5} {PHOM:5-6} |
| Recovery | `PlanRecovery` é capacidade adiada [A], e a CLI recusa a ação `recover` | {CL05:66} {CL09:555} |
| Consumidores | **[ND]** quais existem, de qual registry consomem hoje e por qual referência. O ECR da V1 não existe mais {CL10:24}. Da validação de consumo, a identidade está decidida: a role operacional da pipeline, sem identidade IAM adicional (D-KI38-2) | owner (D-KI38-2) |

## 3. Gates R1 a R7

Cada gate diz a evidência exigida, o estado atual com a fonte, a situação, o responsável, o ponto de parada, a janela e o resultado esperado do ensaio da KI-39. **Os sete estão em LACUNA.**

### 3.0 Quatro estados por critério (leitura de 2026-12-04)

Texto literal de R1 a R7: [roadmap-v2.md](roadmap-v2.md) §1, preservado sem alteração. As colunas são as do §0.1. A coluna A está vazia em todos os critérios: nenhum aceite do owner cita R1 a R7 por inteiro. Os aceites que existem cobrem entregas parciais (por exemplo [#42/7399010511](https://github.com/alric-corp/alric-containers-image-base-v2/issues/42#issuecomment-7399010511), a primeira promoção HOM) e não substituem o aceite do critério.

| Critério | I. Capacidade integrada | H. Capacidade habilitada | P. Prova operacional | A. Aceite (owner) | Situação |
| --- | --- | --- | --- | --- | --- |
| **R1**, paridade (77 cenários, offline) | matriz KI-36 e relatório de provas hospedadas existentes (#369, merge `8f972d3a`); suíte de 4.187 testes da matriz D45 do #367 em Python 3.15 ([#240/7404031039](https://github.com/alric-corp/alric-containers-image-base-v2/issues/240#issuecomment-7404031039), lida em 2026-12-04; a matriz do #374, de 4.190 testes, vale só para a árvore dela, [#44/7417438954](https://github.com/alric-corp/alric-containers-image-base-v2/issues/44#issuecomment-7417438954)) | não se aplica: R1 é offline | `CR` 4, `CR parcial` 15, `TC` 36, `TC parcial` 5, `ND` 17. A coluna `CR` é prova hospedada e não substitui a rastreabilidade offline | nenhum | LACUNA |
| **R2**, promoção DEV | `promote-dev.yml`, `independent-read-dev.yml`, `cycle-schedule.yml` e o resto da cadeia na `develop` | `CYCLE_DEV_SCHEDULE_ENABLED=true`. O ciclo `schedule` perdeu os slots de 04/12 11:17Z e 20:17Z | uma unidade (`go1-26`) promovida, com leitura independente `47328429528/a1`; promoção DEV D54 `47064466464/a1` (`workflow_dispatch`, `success`, lida em L-22). **Não há** execução hospedada com várias unidades nem com falha isolada da unidade Python | nenhum | LACUNA |
| **R3**, HOM | IaC HOM aplicada (#41 fechada), `promote-hom.yml`, `approve-policy-hom.yml`, elo DEV→HOM (#367) | elo desligado (`CYCLE_HOM_ENABLED` ausente); ato 3a autorizado sob condição, com duas condições ainda abertas na leitura de 20:48Z | uma promoção HOM manual `47150577464/a1` (ZIP 15749992745), lida por agente independente. O elo automático nunca rodou. Cenários HOM negativos `LC-14`, `LC-25`, `LC-36` em `ND` | nenhum para o critério. Existe só o aceite parcial da primeira promoção HOM (#42/7399010511). A D8 segue aberta | LACUNA |
| **R4**, recovery | `recover-hom.yml`, `recovery_dispatch.py` e o runbook (#368) na `develop`. `PlanRecovery` integrado (#374, merge `efaeb008`), sem execução | `recovery_execution` e a janela não existem; ensaio autorizado só sob as condições de [#36/7415138151](https://github.com/alric-corp/alric-containers-image-base-v2/issues/36#issuecomment-7415138151) (§3) | **nenhuma execução** de recovery, nenhum alvo histórico V2 distinto já confirmado | nenhum | LACUNA |
| **R5**, build e gates por unidade | `build-scan-publish-dev.yml`, `sign-dev.yml`, `release-register-dev.yml` e o verificador (CL-14, incremento 1) | os workflows rodam por dispatch ou pelo ciclo; a identidade de assinatura depende da DEC-35, sem registro lido | run `47326771153/a1` e cadeia seguinte, lidos nos ZIPs (§3.5): scan sem achados, SPDX 2.3, provenance SLSA v0.2 do workflow, assinaturas e registro `CREATED` com leitura de volta | nenhum | LACUNA |
| **R6**, operação | workflows de dispatch e cron, trava por destino, kill switches por política, runbooks `resume`, `reconcile` e `recover-hom`, jornada do consumidor | cron DEV ligado; cron HOM e cron de saúde fora, por decisão do owner; nenhum consumidor apontado; modo `verify` provado hospedado em uma release (#55) | ciclo `schedule` até a leitura independente (uma vez); coleta de saúde manual só de leitura; `recover` sem ensaio; o runbook de entrada só existe no ensaio da KI-39 (#54, sem comentários) | nenhum | LACUNA |
| **R7**, governança | ADR-0001 e `CONTRIBUTING.md` na `develop`; IaC e IAM versionados; `develop` protegida (§3.7) | proteção ativa com dois checks obrigatórios; sem ruleset; **nenhuma ref `main`** | PRs mergeados com CI de push verde (por exemplo #376, #369); read-back de 2026-11-09 da role única na #20, que segue aberta | nenhum. A pergunta sobre `main` está aberta (§8.2) | LACUNA |

### GR-1 — R1, paridade de comportamento

| Campo | Conteúdo |
| --- | --- |
| Evidência exigida | **[REQ]** suíte verde com a rastreabilidade completa dos 77 cenários do catálogo, offline {RM:18} |
| Estado atual | **2026-12-04:** ver §3.0. O #369 integrou o relatório de provas hospedadas existentes sobre os 77 cenários (`CR` 4, `CR parcial` 15, `TC` 36, `TC parcial` 5, `ND` 17). Esse relatório não dá PASS de cenário e não substitui a rastreabilidade offline que R1 exige. A contagem de 22 cenários sem prova offline (2026-11-02) não foi relida nesta atualização e continua **não verificada**. **2026-11-02:** a CL-05A está PARCIAL {CL05:11}. A proposta da KI-36 conta 22 cenários sem prova offline e 5 só com a regra, e conclui que R1 não está cumprido {K36:282} |
| Situação | **LACUNA** |
| Responsável | Conductor despacha as provas que faltam; Codex revisa; owner aceita. Definição: [KI-36](https://github.com/alric-corp/alric-containers-image-base-v2/issues/51), proposta em revisão |
| Ponto de parada | um cenário sem prova offline impede o GO {RM:14}. R1 não depende de AWS |
| Janela | nenhuma: R1 é offline {RM:18} |
| Resultado esperado do ensaio | a suíte no SHA do ensaio, verde, com a matriz aceita citada. **[PROP]** O ensaio hospedado não conta como prova offline de nenhum cenário. A paridade hospedada é a M4-05 {RM:119}, da [KI-37](https://github.com/alric-corp/alric-containers-image-base-v2/issues/52), sem entrega |

### GR-2 — R2, promoção DEV por unidade, real

| Campo | Conteúdo |
| --- | --- |
| Evidência exigida | **[REQ]** relatório da execução pela CLI e leitura AWS independente {RM:19}, com GO/NO_GO antes da primeira escrita e `inspect` e leitura independente depois do `promote` {CL09:856-862} |
| Estado atual | **2026-12-04:** há execuções hospedadas reais em DEV (§2.0, §3.0): promoção D54 `47064466464/a1` e o ciclo `schedule` com `go1-26` promovido e lido por leitura independente `47328429528/a1`. Cada uma cobre uma unidade. A cadência de duas horas perdeu os slots de 11:17Z e 20:17Z de 04/12 (L-22). Falta evidência de uma release com várias unidades e da falha local isolada da unidade Python. Se o ciclo automático basta para a redação de R2 é pergunta do owner (§8.2). **2026-11-02:** nenhuma execução. A cadeia AWS-1 e AWS-2 do roadmap {RM:131-152} dependia da CO-05, da CO-07, da CO-08, da KI-08, da KI-09, da KI-10, da KI-20 à KI-24 e da [KI-21](https://github.com/alric-corp/alric-containers-image-base-v2/issues/36), todas com o Issue aberto (L-11) e nenhuma entre as entregas aceitas. O protocolo G1 está aceito {K30:9}. As identidades da KI-31 e a evidência da KI-32 são propostas {K31:54} {K32:6} |
| Situação | **LACUNA** |
| Responsável | owner autoriza a janela e aplica a fundação (DEC-12 {LEV:63-68}); operador da janela; Kiro faz a leitura independente {CL09:862}; Codex revisa |
| Ponto de parada | o NO_GO da CL-09 {CL09:860} e as interrupções do protocolo G1 {K30:266} |
| Janela | registro do owner pela CL-09 §10.1 {CL09:834}, com o anexo G1 {K30:389} |
| Resultado esperado do ensaio | o relatório e a leitura independente de R2 aceitos e citados. **[PROP]** Se o owner autorizar uma promoção DEV no ensaio, ela segue o mesmo protocolo e produz o mesmo par de evidências |

### GR-3 — R3, HOM

| Campo | Conteúdo |
| --- | --- |
| Evidência exigida | **[REQ]** execução controlada em HOM e evidência: ambiente HOM pela IaC da V2, `PlanPromotion` e `ExecutePromotion` HOM com cópia por digest, barreira por fase, registro HOM e revisor humano pela D8 {RM:20} |
| Estado atual | **2026-12-04:** o ambiente HOM existe: a IaC foi aplicada e conferida por agente distinto do escritor, e a D57 hospedada passou ([#41/7380834406](https://github.com/alric-corp/alric-containers-image-base-v2/issues/41#issuecomment-7380834406), #41 fechada). Há uma promoção HOM real, manual, com cópia por digest: `47150577464/a1`, ZIP 15749992745, aceita em [#42/7399010511](https://github.com/alric-corp/alric-containers-image-base-v2/issues/42#issuecomment-7399010511) (#42 fechada). O elo automático DEV→HOM está integrado (#367) e desligado (`CYCLE_HOM_ENABLED` ausente, L-18); o ato 3a está autorizado sob condição e a seleção natural de `nodejs24` ainda não ocorreu. Os cenários HOM negativos `LC-14`, `LC-25` e `LC-36` seguem `ND`. A D8 e a barreira por fase com execução negativa seguem sem prova hospedada lida. **2026-11-02:** a interface G4/G6 está definida e aceita {K25:8-9}. A fase de execução, que junta o apply HOM e a promoção HOM, era adiada e dependia do owner {K25:272-273}. O ambiente HOM não existia {CL10:42}. A política HOM estava desligada {PHOM:5} |
| Situação | **LACUNA** |
| Responsável | [KI-26](https://github.com/alric-corp/alric-containers-image-base-v2/issues/41) (IaC HOM) e [KI-27](https://github.com/alric-corp/alric-containers-image-base-v2/issues/42) (execução HOM), sem entrega aceita; owner decide a D8 {DP:62} (DEC-16 {LEV:123-124}) e as decisões abertas da KI-25 {K25:303-308} |
| Ponto de parada | **[REQ]** HOM é global, sem promoção parcial {CL05:28}; imagem ausente em HOM recusa tudo {CL05:247} |
| Janela | **[ND]** a janela HOM exige refazer para HOM o inventário de escritores do protocolo G1 {K30:154}; a proposta da KI-31 não define a identidade HOM {K31:56} |
| Resultado esperado do ensaio | a evidência de R3 aceita e citada. **[REQ]** O revisor humano por regra de Environment não existe no plano atual do GitHub para repositório privado {I17:79}, e esse é um insumo da DEC-16 |

### GR-4 — R4, recovery

| Campo | Conteúdo |
| --- | --- |
| Evidência exigida | **[REQ]** `PlanRecovery` e execução, com re-scan e trust válidos, motivo registrado e hold pós-recovery, e P1 a P3 decididas; execução controlada e evidência {RM:21} |
| Estado atual | **2026-12-04:** `recover-hom.yml`, `recovery_dispatch.py` e o runbook `recover-hom.md` (#368) estão na `develop`. **Nenhuma execução de recovery.** O `PlanRecovery` somente leitura está integrado na `develop` pelo #374 (merge `efaeb008`, 2026-12-04T23:23:30Z, L-29), com os PASS de identidade e de testes citados no §2.0 e a recomposição sobre a `develop` pedida em [#44/7419198385](https://github.com/alric-corp/alric-containers-image-base-v2/issues/44#issuecomment-7419198385). O ensaio R4 está autorizado sob condição (PlanRecovery revisado, runbook, alvo histórico V2 válido e janela admitida), sem V1 como fallback ([#36/7415138151](https://github.com/alric-corp/alric-containers-image-base-v2/issues/36#issuecomment-7415138151), §3). O alvo histórico candidato é a promoção HOM `47150577464/a1`, e só serve depois de uma promoção posterior distinta; essa condição **não foi lida como cumprida**. DEC-17 e P1 a P3 seguem sem registro lido. **2026-11-02:** `PlanRecovery` [A] {CL05:66}; a CLI recusava `recover` {CL09:555}; recovery fora da CL-09 {CL09:1031}. A definição da KI-28 é proposta sem revisão {K28:26-29}. A [KI-29](https://github.com/alric-corp/alric-containers-image-base-v2/issues/44), de execução, tem o Issue aberto (L-11) e nenhuma entrega aceita |
| Situação | **LACUNA**. O §6 trata do rollback |
| Responsável | KI-28 (definição) e KI-29 (execução); owner decide a DEC-17 {LEV:126-127} |
| Ponto de parada | os oráculos do catálogo: LC-15, LC-37, LC-38, LC-39 e LC-40 {CAT:54} {CAT:76-79} |
| Janela | **[ND]** nenhuma janela de recovery está contratada. A proposta da KI-31 dá a capacidade `RECOVER` como indisponível {K31:57} |
| Resultado esperado do ensaio | um recovery da V2 em execução controlada, com motivo, alvo, re-scan e trust e hold pós-recovery evidenciados e lidos por outro agente (§6.6) |

### GR-5 — R5, build e gates por unidade

| Campo | Conteúdo |
| --- | --- |
| Evidência exigida | **[REQ]** run verde e registro de release lido pela V2: release construída por unidade, assinada com a identidade do workflow da V2, atestada, escaneada e publicada no ECR da V2, com registro create-once {RM:22} |
| Estado atual | **2026-12-04:** a cadeia hospedada existe e foi lida nos ZIPs (§3.5): build e scan sem achados, SPDX 2.3, provenance SLSA v0.2 do workflow de build, assinatura e atestações, e registro de release `CREATED` com leitura de volta. É a release `r47326771153-a1` (`go1-26` e `go1-26-dev`), de uma unidade. Seguem sem leitura: a identidade do certificado de assinatura contra o contrato da CL-14 e a DEC-35. Os Issues #23 (CL-15), #24 (CL-12), #25 (CL-14), #35 (KI-20) e #39 (KI-24) estavam abertos em 2026-12-04 (L-26). Se isso é atraso de reconciliação ou escopo ainda aberto é **não verificado**. **2026-11-02:** só o incremento 1 da CL-14 está aceito, e os incrementos 2 e 3 estão pendentes {C14:5}. A identidade de assinatura aceita depende da DEC-35 {C14:32}. CL-12 e CL-15 não têm contrato aceito, e a KI-20, a KI-22, a KI-23 e a KI-24 têm o Issue aberto (L-11) e nenhuma entrega aceita |
| Situação | **LACUNA** |
| Responsável | contratos CL-12, CL-14 e CL-15; implementação KI-20 a KI-24; owner decide a DEC-35 {LEV:159-163}, a DEC-23 {LEV:89-94} e a DEC-15 {LEV:82-87} |
| Ponto de parada | uma verificação que não conclui nunca é `PASSED` {C14:15} |
| Janela | **[ND]** a identidade e a janela de build e publicação: o workflow de publicação tem permissões ainda não concedidas {RM:115} |
| Resultado esperado do ensaio | o run e o registro de release aceitos e citados, por digest |

#### 3.5 Leitura documental de R5 (ZIPs do run `47326771153/a1`)

Leitura de L-23 e L-24, só GET, sem AWS. Release `r47326771153-a1`, SHA de origem `dc9bfeea98f148b0b3f1987178663c5ec7ec5223`. Há duas origens: os ZIPs de build, scan, SBOM e publicação vêm do run de build `47326771153/a1` (`build-scan-publish-dev.yml`), e o ZIP `signing-evidence-1` vem do run de assinatura `47327128769/a1` (`sign-dev.yml`), ambos `workflow_dispatch`, tentativa 1, `success`. O `units/go1-26.json` do ZIP de assinatura liga o sign ao build. Nenhum valor abaixo é aceite do owner.

| Evidência exigida por R5 | O que o ZIP mostra | Lacuna |
| --- | --- | --- |
| Build por unidade | `sbom-and-build-inputs-1` (run de build) traz, por membro (`go1-26`, `go1-26-dev`), o `validated-index.json` e os SBOM por arquitetura e do índice. `units/go1-26.json` do ZIP de assinatura (run de assinatura `47327128769/a1`) lista o run de build, o SHA e os três artefatos de origem | o conteúdo de `oci-layouts-1` não foi aberto (120 MB) |
| Scan por digest | `scan-evidence-1` traz `evidence-amd64.json` e `evidence-arm64.json` para os dois membros. Os quatro têm `exit_code` 0 e contagem 0 de `CRITICAL`, `HIGH`, `MEDIUM`, `LOW` e `UNKNOWN`. Cada evidência cita o layout, o digest do índice e o digest do manifesto da arquitetura | o relatório Trivy completo foi aberto só por chaves (`Results` presente); as regras de política do scan não foram relidas |
| SPDX | o SBOM do índice é SPDX 2.3, com 3 pacotes. O `read-back-spdx-index.json` do ZIP de assinatura (run `47327128769/a1`) é uma atestação `https://spdx.dev/Document` com o digest `090e9ffc…` como sujeito | a contagem de 3 pacotes é a lida, e este plano não a interpreta |
| Provenance | `read-back-provenance.json` (ZIP de assinatura) é uma atestação `https://slsa.dev/provenance/v0.2` cujo `builder.id` aponta para o `build-scan-publish-dev.yml` da V2 no run `47326771153`, e o `configSource` traz o SHA `dc9bfeea…` | o `buildType` termina em `@v1`; não foi conferido contra o contrato da CL-14 |
| Assinatura | no ZIP `signing-evidence-1` (run de assinatura `47327128769/a1`), `signature.bundle.json` tem `verificationMaterial` com certificado e entrada de log de transparência. `read-back-signature.json` lista as assinaturas por tipo de atestação para o digest do índice. `referrers.txt` mostra os referrers SPDX e SLSA | **a identidade do certificado (assunto e emissor) não foi decodificada nem comparada com a identidade esperada**. A DEC-35 segue sem registro lido |
| Publicação por digest | `publish-evidence-1/go1-26.json`: `expected_index_digest`, `published_digest` e `read_back_digest` iguais a `sha256:090e9ffc…` e `read_back_matches: true` | a leitura é do próprio run, não independente |
| Registro de release create-once | ZIP do run `47327407522/a1`: `register.json` com `outcome: DONE` e `write.outcome: CREATED`, "registered … and read back", `record.json` com os dois digests, e `s3-records-preflight.json` com `decision: PASS` e cinco checks `PASS` | o create-once foi lido como `CREATED` no primeiro registro. **Não há leitura de uma segunda tentativa recusada** neste ZIP |

**Leitura de R5 por estado (§0.1):** I e H preenchidos para a cadeia de uma unidade; P preenchida para essa unidade; A vazio. Os cinco ZIPs lidos tinham `expired: false` e `expires_at` de 2027-03-04, segundo a API.

### GR-6 — R6, operação

| Campo | Conteúdo |
| --- | --- |
| Evidência exigida | **[REQ]** runbook executado e checklist de entrada em operação assinado pelo owner. Componentes: workflows com dispatch e cron, identidade OIDC, trava por destino, kill switches, saúde e alertas com dono e prazo, runbooks `resume`, `recover` e `reconcile`, consumidores no ECR da V2 e rollback por recovery {RM:23} |
| Estado atual | **2026-12-04:** ver §2.0 e §3.0. Workflows de dispatch e cron na `develop`, com o cron DEV ligado e a cadência a perder slots (L-18, L-22). Trava por destino por grupo de concurrency. Kill switch por política e `CYCLE_HOM_ENABLED` ausente. Saúde: a coleta manual só lê, e nenhum workflow classifica ou entrega relatório de saúde; a #49 foi retomada e o cron de saúde é do owner (L-22). Runbooks `resume` e `reconcile` na `develop`, e o `recover-hom` integrado no #368, com a atualização para o `PlanRecovery` (#374 integrado) ainda não lida (§14). Jornada do consumidor na `develop`, modo `verify` integrado (#376) e com uma execução hospedada `VERIFICADO` (`47428691583/a1`, L-30); nenhum consumidor apontado. `SELF_HEALING_SCHEDULE_ENABLED=true` sem execução por `schedule` lida (L-28). Checklist do §8.5 não preenchido, como deve estar. **2026-11-02:** pré-condições do §4, todas em LACUNA. Nenhum workflow da V2 (L-06); trava só organizacional, com lease e fencing OPEN {K30:9}; saúde só proposta {K33:10}; runbooks sem entrega ([KI-35](https://github.com/alric-corp/alric-containers-image-base-v2/issues/50)); consumidores sem jornada ([KI-40](https://github.com/alric-corp/alric-containers-image-base-v2/issues/55)) |
| Situação | **LACUNA** |
| Responsável | KI-21, KI-24, KI-27, KI-29 e [KI-34](https://github.com/alric-corp/alric-containers-image-base-v2/issues/49) (workflows); KI-34 (saúde); KI-35 (runbooks); KI-40 (consumidores); owner assina o checklist do §8.5 |
| Ponto de parada | qualquer pré-condição do §4 em LACUNA impede o GO |
| Janela | a entrada em operação tem janela própria, decidida pelo owner (D-KI38-1) |
| Resultado esperado do ensaio | o runbook executado no ensaio e o checklist do §8.5 preenchido pela KI-39, para o owner assinar ou recusar |

### GR-7 — R7, governança

| Campo | Conteúdo |
| --- | --- |
| Evidência exigida | **[REQ]** PR mergeado em `main` com CI verde, cobrindo ADR-0001, `CONTRIBUTING.md`, proteção de branch, IaC e IAM versionados, operator com read-back independente e histórico publicado {RM:24} |
| Estado atual | **2026-12-04:** ver §3.7. A `develop` está publicada e protegida, com dois checks obrigatórios, e o CI de push roda verde nas integrações. **Segue sem ref `main`** (L-16), e o R7 literal pede "PR mergeado em `main`": a pergunta ao owner está aberta (§8.2). A IN-17 (#57) e a IN-14 (#29) estão fechadas, e a #20 (KI-09) está aberta. **2026-11-02:** a IN-17 lista R7-01 a R7-08 e registrou, na data dela, nenhum item cumprido {I17:870}. Depois dela, a IaC entrou no `develop` e o `develop` foi publicado (L-02). Seguiam ausentes a `main` e o PR (L-08, L-09), a proteção (L-03) e o CI, que não dispara na `main` {I17:86} |
| Situação | **LACUNA** |
| Responsável | IN-17 (plano), IN-13 (CI), [IN-14](https://github.com/alric-corp/alric-containers-image-base-v2/issues/29) (ADR-0001 e `CONTRIBUTING.md`), KI-09 (read-back da operator) {I17:874-881}; a DEC-19 e a DEC-20 estão decididas (§8.2); owner decide a D-IN17-1 |
| Ponto de parada | cada passo que escreve no remoto precisa de autorização própria ou da regra da DEC-08 {I17:710} |
| Janela | nenhuma janela AWS; as autorizações do GitHub são as do plano da IN-17 |
| Resultado esperado do ensaio | o PR de R7 mergeado e os `check-runs` verdes, lidos pelo Codex. Este plano não define nem antecipa os passos da IN-17 |

#### 3.7 Leitura documental de R7 (proteção, checks obrigatórios, read-back da #20)

Só GET, instantes de L-13 a L-16, L-19 e L-25. Tudo vale para aquele instante.

| Item de R7 {RM:24} | Lido | Não lido ou aberto |
| --- | --- | --- |
| ADR-0001 e `CONTRIBUTING.md` | `docs/adr/0001-v2-adota-adr-0010-e-adr-0011-da-v1.md` e `CONTRIBUTING.md` existem na `develop`; #29 (IN-14) fechada | o conteúdo não foi relido nesta atualização |
| Proteção de branch | `develop` com `protected: true`; checks obrigatórios `Suite and architecture tests (Python 3.15)` e `identity-gate`, com `strict`; sem force-push nem deleção; `required_signatures`, `enforce_admins` e `required_linear_history` falsos; sem ruleset; a resposta não traz exigência de revisão de PR | se a proteção cobre o que a IN-17 e a DEC-31 preveem não foi comparado. A [IN-17 (#57)](https://github.com/alric-corp/alric-containers-image-base-v2/issues/57) está fechada, e o plano dela não foi relido |
| CI verde nos PRs mergeados | a ponta `707d3a6b` tem os dez check-runs de CI em `success`; os dois obrigatórios entre eles | não foi relido o histórico de checks de cada PR |
| `main` | nenhuma ref `main` e nenhuma tag (L-16) | o R7 literal exige "PR mergeado em `main`". Pergunta do owner aberta (§8.2) |
| IaC e IAM versionados | `infra/` e `policies/` existem na `develop`; a emenda CL-10 sobre a role única está aceita (1b, [#236/7420788815](https://github.com/alric-corp/alric-containers-image-base-v2/issues/236#issuecomment-7420788815), merge #373 `f5def3d7`), e o 1c segue em HOLD (§2.0) | o conteúdo da IaC e da inline não foi relido |
| Operator com uma inline e read-back independente | read-back de 2026-11-09 na #20 ([#20/6731211911](https://github.com/alric-corp/alric-containers-image-base-v2/issues/20#issuecomment-6731211911)): quatro operações IAM de leitura com a identidade do owner, uma inline, trust igual ao estado D-G1 por SHA-256 canônico, sem política gerenciada anexada. O comentário cita o horário de cada leitura. Leitura parcial mais recente de DEV: B2 de 2026-12-03 ([#242/7371197328](https://github.com/alric-corp/alric-containers-image-base-v2/issues/242#issuecomment-7371197328)), `GetRole`, `ListRolePolicies`, `GetRolePolicy` e `ListAttachedRolePolicies`, uma inline, zero políticas gerenciadas e trust igual ao subject efetivo | **o read-back da #20 é de 2026-11-09 e não foi repetido; o B2 cobre só DEV e é de 2026-12-03.** A #20 está aberta. Se a inline mudou depois (o IAM da DEV foi atualizado e a role HOM foi provisionada depois) não foi lido, e não vale como estado de hoje |
| Histórico publicado | repositório público, `develop` publicada | a limpeza do histórico (sanitização) é outra frente e não foi lida aqui |
| Itens R7-01 a R7-08 da IN-17 | — | **não verificado**: não foram relidos item a item |

### 3.8 Resumo

| Gate | Critério | Situação | Bloqueio principal | Tarefas |
| --- | --- | --- | --- | --- |
| GR-1 | R1 | **LACUNA** | rastreabilidade offline dos 77 cenários; 17 `ND` na matriz hospedada; sem aceite | KI-36, KI-37 (#52) |
| GR-2 | R2 | **LACUNA** | uma unidade por execução; sem release de várias unidades nem falha isolada provadas; slots perdidos; sem aceite | #179, #240, #235 |
| GR-3 | R3 | **LACUNA** | elo DEV→HOM nunca rodou; ato 3a pendente; D8; negativos HOM; sem aceite do critério | #42 (fechada), #240, ato 3a |
| GR-4 | R4 | **LACUNA** | zero execuções; `PlanRecovery` integrado (#374), sem execução; alvo histórico e janela; DEC-17 | #44, #374, #368 |
| GR-5 | R5 | **LACUNA** | identidade de assinatura (DEC-35) não comparada; create-once só lido no primeiro registro; sem aceite | #179, #215, CL-14 |
| GR-6 | R6 | **LACUNA** | saúde sem relatório hospedado; cron HOM e de saúde do owner; consumidores não apontados (modo `verify` com VERIFICADO hospedado, #55/7424726430); runbook de entrada só no ensaio | #49, #50, #55, #54 |
| GR-7 | R7 | **LACUNA** | `main` inexistente (pergunta do owner); read-back da role de 2026-11-09 não repetido; R7-01 a R7-08 não relidos | #20, #57 (fechada), #29 (fechada) |

## 4. Pré-condições consolidadas

As pré-condições de R3 a R7 que não cabem num gate só ficam aqui.

| ID | Pré-condição | Alimenta | Evidência exigida | Estado atual e fonte | Responsável | Ponto de parada | Janela |
| --- | --- | --- | --- | --- | --- | --- | --- |
| PC-01 | Documentação do consumidor e contrato de verificação republicado | R6, M4-06, M4-08 | **[REQ]** docs publicadas {RM:122} e contrato de verificação republicado {RM:120} | KI-40 sem entrega; CL-14 só no incremento 1 {C14:5}; identidade de assinatura pela DEC-35 {C14:32} | KI-40; owner decide a DEC-35 | um exemplo de verificação que não confere com a identidade aceita | nenhuma |
| PC-02 | Saúde e alertas com dono e prazo | R6, M4-03 | **[REQ]** job de saúde verde {RM:117} | proposta da KI-33: resultado em três estados, e saúde não é a conclusão verde de um job {K33:25}; KI-34 sem entrega aceita | KI-34; owner decide a D-KI33-1 a D-KI33-8, propostas {K33:446-453} | pela proposta da KI-33, um resultado INCONCLUSIVO nunca vale como saudável {K33:25} | a da execução que a saúde lê, ou fora dela, pela D-KI33-6, proposta {K33:451} |
| PC-03 | Janelas, identidades e exclusão de escritores | R2 a R6 | **[REQ]** janela registrada pelo owner {CL09:834}; G1 operacional registrado para a janela {RM:88} | protocolo G1 aceito {K30:9}; identidades só propostas {K31:54}; DEC-10, DEC-11, DEC-12 e DEC-39 abertas {K30:384} | owner, Conductor, operador | a declaração de exclusividade é organizacional e não prova exclusão {K30:410} | uma por execução, pela O-1 {CL09:1012} |
| PC-04 | Auditoria e leitura independente | R2 a R4, M3-12 | **[REQ]** protocolo de leitura independente usado no aceite {RM:108} | proposta da KI-32 {K32:6}; eventos de dados do S3 desligados (P-6) {CL10:1666} | KI-32; owner decide a DEC-13 {LEV:117-118} | sem eventos de dados, uma escrita administrativa direta no bucket de registros não aparece no histórico de eventos {K30:308} | a mesma da execução lida |
| PC-05 | Retenção por ambiente | R4, R6, M4-10 | **[REQ]** política aplicada na IaC {RM:124} | proposta aceita, sem nada aplicado {K41:6} {K41:104}; recorte de aplicação sem ID {K41:660} | recorte KI-41-APL, ainda sem tarefa; owner decide a RD-01 a RD-12 | uma opção que expire o alvo de rollback (§6.4) | o apply do owner |
| PC-06 | Kill switch por ambiente | R6 | **[REQ]** o `enabled` da política de promoção é o kill switch: com `false`, a política se desliga e preserva o escopo {CL08:352}, e o plano devolve `DISABLED`, recusa deliberada {CL09:621} | DEV ligado, HOM desligado {PDEV:5} {PHOM:5} | quem integra uma mudança de `policies/`, pela regra de publicação vigente | **[PREM]** desligar só vale para invocações que leiam a política nova. A política é lida antes das portas {RM:70}, então uma invocação em curso não é interrompida. Confirma: os testes da CO-05 | nenhuma janela AWS; o commit passa pela DEC-08 |

**[PROP] O que cada garantia cobre e o que não cobre** (lição 4):

| Garantia | Mecanismo | O que não cobre |
| --- | --- | --- |
| Exclusão de escritores | concurrency por destino mais declaração organizacional {K30:410} | escritores fora do grupo; lease e fencing OPEN {CL09:1033} |
| Kill switch | `enabled` na política, lido pelo plano {CL09:621} | invocação já em curso (PC-06, [PREM]); escrita fora da CLI |
| Rollback | recovery da V2 para um alvo V2 (§6) | indisponibilidade da própria V2 ou da AWS (§6.5) |
| Leitura independente | outro agente relê por versão e digest (proposta da KI-32) | autoria e instante da escrita sem eventos de dados (PC-04) |

## 5. Sequência de preparação e de entrada em operação

Cada fase só começa depois de a anterior ter a evidência de saída aceita, salvo onde o texto diz que ela corre em paralelo. **[REQ]** Nenhuma janela nasce deste plano: a autorização de cada janela é do owner {CL09:875} {AC:156}, e push, PR e merge remotos exigem autorização explícita {AC:109}.

| Fase | O que acontece | Entrada | Saída (evidência) | Para se |
| --- | --- | --- | --- | --- |
| F0 | Decisões que precedem a primeira janela: DEC-39, DEC-10, DEC-12, DEC-11 e DEC-13 (P-6), a O-1 e a D-KI30-1 {K30:383-385} | — | os registros do owner | uma decisão falta: a fase seguinte não começa |
| F1 | AWS-1: inventário KI-09, apply da fundação pelo owner, read-back, conformidade S3 da KI-08 {RM:131-139} | F0 | relatório do inventário, read-back com conferência independente, relatório hospedado | achado do inventário sem decisão, ou read-back divergente |
| F2 | AWS-2 até R2 {RM:141-152}, com R5 na mesma cadeia | F1 | GR-2 e GR-5 | NO_GO {CL09:860} ou interrupção {K30:266} |
| F3 | Governança R7, pelo plano da IN-17, em paralelo a F1 e F2 | DEC-08 decidida | GR-7 | qualquer passo sem autorização própria {I17:710} |
| F4 | HOM: IaC HOM, execução HOM, D8 | F2; D8 | GR-3 | decisão da D8 ausente; NO_GO HOM |
| F5 | Recovery: contrato operacional, P1 a P3, execução controlada em DEV e em HOM | F2 para DEV, F4 para HOM; DEC-17 | GR-4 | alvo ausente ou indeterminado (§6.3) |
| F6 | Operação: saúde por dispatch, runbooks ensaiados, paridade hospedada, docs dos consumidores, retenção aplicada | F2, F4 e F5, cada item na sua dependência | PC-01 a PC-06, GR-1 | saúde INCONCLUSIVA ou em FALHA; runbook sem ensaio |
| F7 | Ensaio da KI-39, pelo brief do §9 | a admissão do §5.2: GR-1 a GR-5 e GR-7 com evidência aceita, os componentes de GR-6 marcados "antes do ensaio" e a autorização do owner | o runbook de entrada executado e o checklist do §8.5 preenchido; GR-6 continua em LACUNA | qualquer ponto de parada do ensaio |
| F8 | GO ou NO_GO do owner, com a assinatura ou a recusa do checklist | F7 | decisão registrada pelo owner; com GO, o checklist assinado | NO_GO: nada muda nos consumidores |
| F9 | Adoção dos consumidores, dispatch em operação e cron eventual (§7) | GO | registros por consumidor e por dispatch: a evidência dos componentes de GR-6 marcados "no GO ou depois" (§5.2) | qualquer gatilho do §5.1 |

**[PROP] O GO não é automático.** Nenhuma fase declara pronto. A F8 só registra o que o owner decide, e nenhuma contagem de fases ou de cartões a substitui.

**[PROP] Tempo e concorrência** (lição 6):

- Cada evidência tem o instante da leitura. Um read-back vale para o que leu entre o início e o fim da leitura, não para depois.
- O GO vale para um SHA, uma configuração e um conjunto de evidências. Qualquer mudança em um deles depois do GO exige nova conferência dos gates atingidos (D-KI38-1).
- Na adoção (F9), uma promoção legítima pode mudar o `stable` entre a leitura que embasou o GO e o primeiro pull do consumidor. Por isso, a janela de adoção congela as promoções no ambiente consumido, como o congelamento do protocolo G1 {K30:252}, ou a adoção é por digest (D-KI38-2).

### 5.1 Condições para prosseguir ou interromper

**Prosseguir** de uma fase a outra exige as evidências de saída da fase aceitas pelo owner, e nenhuma decisão de que a fase seguinte depende em aberto.

**Interromper** é parar, rodar `inspect` e não escrever mais, pela regra da janela {CL09:846}. Interromper nunca é voltar à V1 e nunca muda os consumidores. Gatilhos:

| # | Gatilho | Origem |
| --- | --- | --- |
| I-01 | NO_GO de uma janela | {CL09:860} |
| I-02 | interrupção de `promote` ou `repair`: holds e efeitos desconhecidos | {CL09:868} |
| I-03 | suspeita de escritor estranho; o owner decide pela D-KI30-1 | {K30:421} |
| I-04 | saúde em FALHA ou INCONCLUSIVA no destino | proposta da KI-33 {K33:25} |
| I-05 | alvo de rollback ausente, indeterminado ou com trust ou scan inválidos | §6.3; {CAT:77} |
| I-06 | evidência citada no GO mudada ou expirada | D-KI38-1 |
| I-07 | uma decisão de que a fase depende continua aberta | §8 |

### 5.2 Admissão do ensaio e evidência de GR-6

**[REQ]** R6 exige o runbook executado e o checklist de entrada em operação assinado pelo owner, além dos componentes de operação {RM:23}. Parte dessa evidência só nasce no ensaio e depois dele. Por isso, **[PROP]** o ensaio é admitido pelas condições abaixo, e não por GR-6 cumprido.

| Componente de R6 {RM:23} | Quando surge a evidência | Onde |
| --- | --- | --- |
| workflows com dispatch | antes do ensaio | runs manuais por dispatch, D-1 a D-6 (§7) |
| identidade OIDC e trava por destino | antes do ensaio | as janelas de F1 a F6, com o protocolo G1 (PC-03) |
| kill switches | antes do ensaio | PC-06, CK-13 |
| saúde e alertas com dono e prazo | antes do ensaio | PC-02, CK-09 |
| runbooks `resume`, `recover` e `reconcile` | antes do ensaio | KI-35, com o ensaio próprio da M4-04 {RM:118} |
| rollback por recovery | antes do ensaio | GR-4; o ensaio o repete (§6.6) |
| runbook de entrada executado | no ensaio | F7, CK-06 |
| checklist de entrada em operação preenchido | no ensaio | F7, §8.5 |
| checklist assinado pelo owner | no GO ou depois | F8 |
| consumidores apontando para o ECR da V2 | no GO ou depois | F9, A-3 a A-5 |
| cron | no GO ou depois, se houver | F9, pela D-KI38-3 |

- **Admissão do ensaio:** GR-1 a GR-5 e GR-7 com evidência aceita; os componentes marcados "antes do ensaio" com evidência aceita; as decisões do brief (§9); e a autorização do owner para o ensaio. Cada janela com efeito real precisa da própria autorização {CL09:834}.
- **GR-6 continua em LACUNA durante o ensaio.** O ensaio produz o runbook executado e o checklist preenchido. O checklist não é preenchido antes do ensaio.
- **O GO (F8)** depende de GR-1 a GR-5 e GR-7 cumpridos, dos componentes "antes do ensaio" e da evidência do ensaio. A assinatura do owner é parte do próprio GO.
- **R6 só está cumprido** quando todos os componentes da tabela têm evidência aceita, inclusive os marcados "no GO ou depois". O cron conta, salvo emenda explícita do R6 (§8.4, D-KI38-3). Antes disso, nenhuma fase declara a V2 pronta {RM:14}.

## 6. Rollback por recovery da própria V2

### 6.1 Alvo e autoridade

- **[REQ] Alvo.** O recovery tem por escopo a release inteira num ambiente {CL05:66}. Recebe `environment`, `release` explícita, `reason` não vazio, `op_id` de ação `recover` e, quando o histórico tem mais de uma operação, `source_op` {CL05:98}. Na V2, a autoridade de cada unidade é um recibo terminal `PROMOTED` por unidade {CO02:72}, com trust, scan e read-back {CAT:110}.
- **[REQ] Autoridade de dados.** Um recibo ligado a outro conteúdo não é alvo {CAT:76}. Em HOM, o recovery exige uma promoção HOM anterior bem-sucedida {CAT:54}.
- **O caminho v1 do `PlanRecovery` não serve de alvo.** **[REQ]** O contrato aceita autoridade do agregado v1 ou de recibos v2 {CL05:66}, e o agregado v1 é autoritativo para o recovery v1 {CL05:33}. Mas os registros da V1 não existem mais {CL10:24}, e a V2 não lê nada da V1 (DEC-36 {LEV:22}). **[PROP]** Por isso, este plano usa só o caminho v2. A não aplicabilidade do cenário v1 é a D-KI36-1 da proposta da KI-36 {K36:485}.
- **[PROP] Autoridade de decisão.** O owner decide cada rollback e autoriza a janela dele, como qualquer escrita {CL09:875}. A forma do gatilho em operação é a D-KI38-5.
- **[REQ] Toda execução tem `op_id` novo.** Rerun e recovery geram `op_id` novo {CL05:31}, e um sucesso mantém o hold pós-recovery {CAT:79}.

### 6.2 O que não existe e quem responde

| Lacuna | Estado | Tarefa |
| --- | --- | --- |
| contrato operacional de execução do recovery | **[REQ]** o recovery individual v2 exige contrato operacional próprio, e `recovery_target` só valida {CL05:36} | KI-28, definição, proposta {K28:427-430}; KI-29, execução |
| caso de uso e comando `recover` | `PlanRecovery` [A] {CL05:66}; CLI recusa {CL09:555} | KI-29 |
| políticas de `FAILED` | P1 a P3 pendentes, e bloqueiam o recovery {RM:179}; o baseline vigente veta a unidade depois de um `FAILED` {CL05:262} | owner, DEC-17 {LEV:126-127} |
| identidade, role, janela e executor | pendência nominal na proposta da KI-28 {K28:76-79}; `RECOVER` indisponível na proposta da KI-31 {K31:57} | KI-29, com a KI-31 como entrada; sem tarefa própria para a identidade |
| runbook `recover` ensaiado | **2026-12-04:** o runbook está integrado (#368) e ainda descreve a instalação sem `PlanRecovery` (§14); nenhum ensaio | KI-35 |
| recovery HOM | **2026-12-04:** o ambiente HOM existe (GR-3); nenhuma execução de recovery | KI-27 (fechada), KI-29 |

**Atualização de 2026-12-04 sobre este §6.2.** `recover-hom.yml` e o runbook estão na `develop`, e o `PlanRecovery` somente leitura foi integrado no #374 (merge `efaeb008`, §2.0). Isso muda a coluna "estado" das linhas acima, mas não cria uma execução: nenhum recovery rodou.

**Este plano não descreve um procedimento de recovery como existente.** O passo de rollback do ensaio (§9) só pode ser executado depois da KI-29 aceita, do `PlanRecovery` integrado, de um alvo histórico V2 válido e da janela admitida pelo owner ([#36/7415138151](https://github.com/alric-corp/alric-containers-image-base-v2/issues/36#issuecomment-7415138151), §3).

### 6.3 Ausência, indeterminação e vínculo de ambiente

Lições 7 e 8:

- **[REQ]** O recovery recebe o ambiente na entrada {CL05:98}, e o ambiente faz parte da identidade congelada do `op_id` {CL05:87}. Uma leitura que não conclui nunca vale como ausência {CL05:87}. **[PROP]** A conferência é a do vínculo G6 aceito na KI-25 {K25:8-9}: o ambiente efetivo da leitura é comparado com o pedido.
- **[REQ]** Imagem ausente confirmada no recovery recusa tudo {CL05:247}. Bytes expirados, trust inválido ou vulnerabilidade nova bloqueiam o recovery {CAT:77}.
- **[PROP]** Três situações, nunca confundidas:
  - **alvo ausente**, confirmado por leitura que concluiu: não há rollback para ele;
  - **leitura indeterminada**, com erro ou 403: não conclui nada. Para-se e repete-se a leitura, sem dar o alvo como ausente nem como presente;
  - **alvo presente**: o recovery pode ser planejado, e os gates do destino ainda decidem.
- **[PROP]** S3 e ECR são conferidos separadamente. O recibo vem dos registros S3 do ambiente, e os bytes e as assinaturas vêm do ECR do mesmo ambiente.

### 6.4 Retenção e existência do alvo

Um rollback só existe se o alvo ainda existe. A KI-41 deixou fora de escopo prometer recovery com alvo expirado {K41:98}, e cita a KI-28 como quem fixa a janela de recovery {K41:691}.

Os efeitos abaixo são os que a KI-41 aceita descreve para cada opção; nenhuma opção está escolhida.

| Decisão | Efeito no alvo de rollback |
| --- | --- |
| RD-01 (a) | recibos, evidências e estado corrente sem expiração {K41:530-532}: o recibo do alvo não é expirado por regra |
| RD-01 (b) | a remoção integral tira o veto `FAILED`, o bloqueio de reúso do `op_id` e o alvo de recovery {K41:533} |
| RD-05 (a) ou (b) | pela proposta da KI-32, a retenção por contagem continua nos repositórios DEV, e o `stable` anterior perde a margem de recovery à medida que surgem builds novas {K32:197} |
| RD-05 (c) | nenhuma regra em DEV: nunca expira um candidato {K41:582} |
| RD-11 (a) | nenhuma regra para filhos sem tag e referrers até o caso hospedado {K41:642}: as assinaturas do alvo não são expiradas por regra. A (b) viola a seção 6.1 da KI-41 {K41:644} |

**[PROP]** Para qualquer opção, o gate do rollback é o read-back do recibo e do digest do alvo no instante da decisão, não uma promessa de retenção. Um alvo que expirou é ausente (§6.3).

### 6.5 O que o rollback não cobre

- **[PROP]** O rollback por recovery corrige uma release ruim dentro da V2. Ele não cobre a V2 indisponível: AWS, conta, registry ou credenciais fora do ar. Nesse caso, não há fallback. O consumidor fica com o último digest que já tem. **[ND]** Se os consumidores têm cópia ou cache próprio é dado do owner e dos donos dos consumidores (D-KI38-2).
- **[ND]** O efeito de um recovery sobre a tag `stable`, e portanto sobre um consumidor que segue a tag, depende do contrato operacional que ainda não existe (KI-28, KI-29). Um consumidor que pina por digest não é movido por recovery: o rollback dele é trocar o pin, pela jornada da KI-40 (D-KI38-2).

### 6.6 Prova exigida de R4 antes do GO

- **[REQ]** Um recovery em execução controlada, com motivo, re-scan, trust e hold pós-recovery {RM:21}.
- **[PROP]** Em cada ambiente em que haverá consumidores: DEV, e HOM se o owner incluí-lo (D-KI38-2). A validação usa a role operacional da pipeline, sem identidade IAM adicional e sem ampliar a trust OIDC: a identidade da D-KI38-2 está decidida ([OWNER_DECISION no #55](https://github.com/alric-corp/alric-containers-image-base-v2/issues/55#issuecomment-7369767325)).
- **[PROP]** Lido por outro agente pelo protocolo da M3-12.
- **[PROP]** Inclui um caso de recusa: alvo ausente ou trust inválido, conforme LC-38 {CAT:77}.

## 7. Consumidores, dispatch e cron

São passos planejados. **Nada é habilitado por este documento.** Cada passo diz a autorização que exige.

| # | Passo | Exige | Pressupõe |
| --- | --- | --- | --- |
| A-1 | Inventário dos consumidores: quem, de qual registry e por qual referência hoje | owner e donos dos consumidores | **[ND]** sem tarefa (D-KI38-2; só a identidade está decidida) |
| A-2 | Jornada do consumidor publicada e contrato de verificação republicado. O texto verificável é [jornada-consumidor-v2.md](jornada-consumidor-v2.md); o destino da republicação é do Owner | KI-40 aceita; DEC-35 | PC-01 |
| A-3 | Primeiro consumidor, num ambiente, por digest ou por `stable` | GO (F8), D-KI38-2 (escolha e referência; a identidade está decidida) e janela de adoção (D-KI38-1) | GR-1 a GR-5 e GR-7 cumpridos e os componentes de GR-6 anteriores à adoção (§5.2) |
| A-4 | Verificação pelo consumidor: digest, assinatura, SPDX e provenance pelo contrato aceito, pelos passos de [jornada-consumidor-v2.md](jornada-consumidor-v2.md) §2 a §4 | KI-40, critério 1 | PC-01 |
| A-5 | Demais consumidores, na ordem decidida | D-KI38-2 (ordem; a identidade está decidida) | A-3 sem gatilho do §5.1 |

**Dispatch.** **[REQ]** Os workflows rodam por dispatch no SHA autorizado, e o cron só vem depois dos runs manuais {RM:115}. Cada sessão AWS precisa da janela registrada pelo owner que a autoriza {CL09:834}. **[PROP]** A ordem abaixo segue a cadeia AWS-2 {RM:141-152} e a M4-01 {RM:115}:

| # | Workflow | Tarefa | Autorização exigida |
| --- | --- | --- | --- |
| D-1 | CI, sem AWS | IN-13 | dispara no push do `develop`, pela DEC-08 (a) |
| D-2 | build e publicação DEV | KI-24 | janela do owner; as permissões de publicação, ainda não concedidas {RM:115} |
| D-3 | promoção DEV | KI-21 | janela do owner, com o anexo G1 {K30:389} |
| D-4 | saúde por dispatch | KI-34 | janela do owner se a leitura assumir a operator, pela D-KI33-5, proposta {K33:446-453} |
| D-5 | promoção HOM | KI-27 | janela HOM do owner e a D8 |
| D-6 | recovery | KI-29 | janela do owner por rollback (D-KI38-5) |
| D-7 | cron | — | D-KI38-3 |

**[REQ]** Pelo protocolo G1 aceito, os workflows futuros de HOM, de `repair` e de recovery usam o mesmo nome literal de grupo por destino que a KI-21 {K30:313}.

**Cron.**

- **[REQ]** Nenhum cron sem os runs manuais e sem decisão de operação {RM:115}.
- **[PROP]** Com o modelo atual, cada escrita pela operator depende de uma janela registrada pelo owner {CL09:834}. Um cron que escreva precisa de outro modelo de autorização, por emenda da CL-09 §10, decidida pelo owner. Um cron só de leitura, como a saúde, não escreve. A proposta da KI-33 só o admite depois dos runs manuais e com autorização específica {K33:388}, e, na alternativa (a) da D-KI33-6, põe a leitura no grupo do destino {K33:451}. Os critérios de ativação são a D-KI38-3.

## 8. Responsabilidades, decisões e checklist

### 8.1 Papéis vigentes

| Papel | Quem | O que faz neste plano |
| --- | --- | --- |
| owner | o owner | decide, autoriza cada janela, aplica a IaC, assina ou recusa o checklist, registra GO ou NO_GO |
| Conductor | Kiro Conductor | registra, despacha, publica registros e mantém o Work Ledger |
| revisor e conferente | Codex | revisa no SHA exato e faz o read-back de publicações |
| implementador | o designado pelo Conductor em cada tarefa | entrega os recortes; não aceita a própria entrega |
| operador | quem conduz a janela {CL09:834} | executa a sequência registrada |

### 8.2 Decisões existentes reutilizadas [DEC]

| Decisão | Tema | Estado | Gate |
| --- | --- | --- | --- |
| D8 / DEC-16 | revisor humano em HOM {DP:62} | aberta {LEV:123-124} | GR-3 |
| D10 / DEC-20 | convenção de commits e `CONTRIBUTING.md` {DP:64} | **decidida**, opção (a) ([registro do #29](https://github.com/alric-corp/alric-containers-image-base-v2/issues/29#issuecomment-6591821983), 2026-11-03) | GR-7 |
| D12 / DEC-18 | SBOM Analytics e HGC-04 {DP:66} | aberta {LEV:129-130}; exclusão não aprovada {I18:152} | §8.3 |
| D7 / DEC-19 | ADR-0001 | **decidida**, opção (a) ([registro do #29](https://github.com/alric-corp/alric-containers-image-base-v2/issues/29#issuecomment-6591821983), 2026-11-03) | GR-7 |
| D5 | produtores aceitos | **decidida**, opção A ([#12 §10](https://github.com/alric-corp/alric-containers-image-base-v2/issues/12)); registro no roadmap pendente {RM:172} | GR-2 |
| DEC-08 | publicação do `develop` | **decidida** | GR-7, F3 |
| DEC-31 | Settings | **(a) em princípio**, sem aplicação | GR-7 |
| DEC-10, DEC-11, DEC-12, DEC-39 | inventário, conformance, apply, trusts | abertas {K30:384} | F0, F1 |
| DEC-13 | controles da fundação, P-6 | aberta {LEV:117-118} | PC-04, PC-05 |
| DEC-15 | `Approval` DEV | aberta {LEV:82-87} | GR-5 |
| DEC-17 | P1 a P3 | aberta {LEV:126-127} | GR-4 |
| DEC-23, DEC-35 | exceções de vulnerabilidade; Sigstore | abertas {LEV:89-94} {LEV:159-163} | GR-5, PC-01 |
| DEC-24 | APKs | aberta {LEV:138-139} | §8.3 |
| O-1 | invocação única {CL09:1012} | aberta | PC-03 |
| D-KI30-1 | escritor estranho {K30:421} | aberta | I-03 |
| RD-01 a RD-12 | retenção {K41:6} | abertas | PC-05, §6.4 |
| D-KI42-1 a D-KI42-3 | pendências do lifecycle {K42:19-22} | abertas | GR-1 |
| D-IN17-1 | identidade dos agentes no GitHub {I17:817} | aberta | GR-7 |
| D-KI33-1 a D-KI33-8 | saúde, na proposta da KI-33 {K33:446-453} | propostas, sem aceite | PC-02 |

**Decisões registradas depois de 2026-11-02 e lidas em 2026-12-04.** Só entram as que foram lidas no comentário citado.

| Decisão | Texto lido | Fonte | Gate |
| --- | --- | --- | --- |
| Destino da documentação e da jornada do consumidor | o próprio repositório da Factory; a identidade segue sendo a role operacional da pipeline | [#36/7415138151](https://github.com/alric-corp/alric-containers-image-base-v2/issues/36#issuecomment-7415138151), §4 | PC-01, A-2 |
| Emenda CL-10 do #236 (uma role operacional por ambiente, com segregação por contexto autenticado) | a emenda é aceita depois dos dois pareceres previstos, sem nova consulta; o primeiro apply real segue condicionado ao plano salvo, ao escopo mínimo e ao hash admitido. **Os dois PASS (Claude A [#236/7415762728](https://github.com/alric-corp/alric-containers-image-base-v2/issues/236#issuecomment-7415762728) e Claude C [#236/7420274420](https://github.com/alric-corp/alric-containers-image-base-v2/issues/236#issuecomment-7420274420)) e o aceite 1b ([#236/7420788815](https://github.com/alric-corp/alric-containers-image-base-v2/issues/236#issuecomment-7420788815), 2026-12-04T18:41:46Z, merge #373 `f5def3d7`) constam do recibo de integração.** O 1c (mudança da role e primeiro apply) segue em HOLD | [#36/7415138151](https://github.com/alric-corp/alric-containers-image-base-v2/issues/36#issuecomment-7415138151), §1 | GR-7, PC-03 |
| Ato 3a (elo DEV→HOM) | autorizado sob condição: chamador integrado (cumprida, #367), política aplicável `nodejs24` e `nodejs24-dev`, unidade naturalmente elegível (não cumprida na leitura), pré-registro na #240. A ativação recorrente (3b) depende da prova positiva e do ato 3b | [#36/7415138151](https://github.com/alric-corp/alric-containers-image-base-v2/issues/36#issuecomment-7415138151), §2 | GR-3 |
| Ensaio R4 | autorizado sob condição (PlanRecovery revisado, runbook, alvo histórico V2 válido, janela admitida); sem V1 como fallback | [#36/7415138151](https://github.com/alric-corp/alric-containers-image-base-v2/issues/36#issuecomment-7415138151), §3 | GR-4 |
| Retenção HOM (#318) | lifecycle em `NONE` até as condições reais de maturidade e os atos administrativos específicos; nenhum timestamp alterado | [#36/7415138151](https://github.com/alric-corp/alric-containers-image-base-v2/issues/36#issuecomment-7415138151), §5 | PC-05 |

**Perguntas que seguem abertas** (lidas em [#36/7416186407](https://github.com/alric-corp/alric-containers-image-base-v2/issues/36#issuecomment-7416186407), item 5, e levadas ao owner pela OP 1). Este plano não as responde:

1. **R7 e `main`.** A branch padrão e protegida é `develop` e não existe ref `main` (L-16). R7 diz "PR mergeado em `main`". Aceitar `develop` como a branch de R7, ou criar `main`? As consequências sobre CI e triggers de workflow não foram analisadas.
2. **D8, revisor humano em HOM.** O repositório agora é público, e o plano de 2026-11-02 registrava que a regra de Environment com revisor não existia no plano privado do GitHub {I17:79}. A premissa mudou? Lido em L-17: existe 1 Environment (`copilot`) e nenhum da V2. Pergunta, sem conclusão.
3. **R2.** O ciclo `schedule` de uma unidade por avaliação basta para "release com várias unidades, falha local da unidade Python isolada", ou o owner quer outra evidência?
4. **Cron de saúde.** Continua do owner (D-KI33-6), como o cron HOM (ato 3a).

### 8.3 Itens opcionais e D12

**Nenhuma exclusão é aprovada aqui** (critério 3). **[REQ]** O roadmap põe fora da definição de pronto, "por decisão separada", o paralelismo físico por unidade, o SBOM Analytics e o HGC-04, e o site {RM:26}. A IN-18 lê a exclusão do analytics como condicionada à D12, ainda pendente {I18:152}.

| Item | Decisão | Opções | Efeito no GO |
| --- | --- | --- | --- |
| D12: SBOM Analytics e HGC-04 | DEC-18 {LEV:129-130} | as registradas na IN-18 {I18:82} | **[REQ]** nenhuma opção exige trabalho antes de R6 {I18:105}; mas a decisão vem antes da entrada em operação {RM:180} |
| paralelismo físico por unidade | D-KI38-4, nova | (a) confirmar fora do pronto; (b) exigir antes do GO | (a) nenhum; (b) um gate novo, sem tarefa |
| site de documentação | D-KI38-4, nova; D-IN18-1 trata dos alertas | (a) confirmar fora do pronto; (b) exigir como destino da PC-01 | (a) a PC-01 publica no destino que a KI-40 definir; (b) um gate novo |
| APKs (KI-17) | DEC-24 {LEV:138-139} | as da DEC-24 | o levantamento recomenda decidir antes de operar {LEV:139} |

**Melhoria opcional não vira requisito.** Um item só passa a ser condição do GO por registro do owner.

### 8.4 Decisões novas, propostas [DEC]

Nenhuma DEC do levantamento nem decisão de entrega aceita cobre os temas abaixo. As recomendações são opinião do autor; a escolha é do owner.

| ID | Pergunta | Opções | Recomendação do autor |
| --- | --- | --- | --- |
| D-KI38-1 | Janela e forma do GO da entrada em operação | (a) um GO único para todos os ambientes, sobre o checklist do §8.5, válido para o SHA, a configuração e as evidências citadas; (b) um GO por ambiente, DEV antes de HOM, o que exige emenda do §1 do roadmap {RM:14} | (a): é o que o §1 do roadmap pede |
| D-KI38-2 | Consumidores: quais, em que ordem, de qual ambiente e por qual referência | referência: (a) digest pinado; (b) tag `stable`; (c) por consumidor. Ambiente: DEV, HOM ou ambos | (a): o verificador da V2 trabalha por digest exato, nunca por tag {C14:14}, e uma promoção legítima durante a adoção não move um consumidor pinado. Com (b), a adoção exige congelar as promoções (§5). **Identidade decidida** pelo owner ([OWNER_DECISION no #55](https://github.com/alric-corp/alric-containers-image-base-v2/issues/55#issuecomment-7369767325), registrada em 2026-12-03): a validação de consumo usa a role operacional da pipeline, sem identidade IAM adicional e sem ampliar a trust OIDC. Continuam em aberto quais consumidores, a ordem, o ambiente e a referência |
| D-KI38-3 | Critérios de ativação do cron | (a) nenhum cron por ora: só dispatch em janela. Como adiamento, o componente cron de GR-6 continua em LACUNA; excluir o cron da definição de pronto exige emenda explícita do R6 {RM:23}; (b) cron só de leitura, como a saúde, depois dos runs manuais; (c) cron de escrita, com emenda da CL-09 §10 | **decidida** pelo owner: (a) ([OWNER_DECISION no #53](https://github.com/alric-corp/alric-containers-image-base-v2/issues/53#issuecomment-6725476071), registrada em 2026-11-08). Adiamento: só dispatch em janela; o cron continua no R6 {RM:23}, o componente cron de GR-6 continua em LACUNA (§5.2) e a decisão não habilita agendamento |
| D-KI38-4 | Confirmar as exclusões do §1 do roadmap que não têm DEC: paralelismo físico e site | (a) confirmar fora do pronto; (b) exigir antes do GO | (a), registrada pelo owner, como pede a IN-18 para a D12 |
| D-KI38-5 | Gatilho e autoridade do rollback depois do GO | (a) o owner decide cada rollback e abre a janela; (b) uma autorização prévia do owner para um alvo nomeado e um prazo, com emenda da CL-09 §10 | (a), até a KI-29 aceita |

Como cada regra funciona em cada alternativa (lição 1):

- **D-KI38-1 (a)** cabe no plano como está. **D-KI38-1 (b)** exige a emenda antes do GO de DEV.
- **D-KI38-2 (a)** cabe no plano como está. **D-KI38-2 (b)** exige o congelamento do §5 durante a adoção, e **D-KI38-2 (c)** o exige para os consumidores por tag. Em qualquer delas, a identidade é a decidida: a role operacional da pipeline, sem identidade IAM adicional.
- **D-KI38-3 (a)** é adiamento. O componente cron de GR-6 continua em LACUNA, e R6 não se cumpre enquanto ele estiver aberto (§5.2). Tirar o cron da definição de pronto exige emenda explícita do R6 {RM:23}, pelo integrador, com decisão do owner. Este plano não a propõe nem a escolhe.
- **D-KI38-3 (b)** produz um cron só de leitura. O R6 não diz quais workflows têm cron {RM:23}, então o owner registra, na própria D-KI38-3, se esse cron basta para o componente.
- **D-KI38-3 (c)** e **D-KI38-5 (b)** exigem emenda da CL-09 antes de valer. **D-KI38-5 (a)** cabe no plano como está.
- **D-KI38-4 (a)** cabe no plano como está. **D-KI38-4 (b)** acrescenta um gate novo, ainda sem tarefa (§8.3).

### 8.5 Checklist de evidências (entregável do §9)

Este checklist **não está preenchido**. Quem preenche é a KI-39, no ensaio, e quem assina ou recusa é o owner. Cada linha recebe "sim", "não" ou "não se aplica", com a evidência citada por link, SHA ou SHA-256 de pacote.

| # | Item | Gate | Evidência | Quem fornece | Quem confere |
| --- | --- | --- | --- | --- | --- |
| CK-01 | Suíte verde e matriz de paridade aceita | GR-1 | relatório da suíte no SHA; matriz aceita | implementador | Codex |
| CK-02 | R2: relatório da CLI e leitura independente | GR-2 | relatórios e pacote da janela | operador; Kiro | Codex |
| CK-03 | R3: execução HOM e D8 registrada | GR-3 | relatório HOM; registro da DEC-16 | operador | outro agente |
| CK-04 | R4: recovery controlado, com recusa | GR-4 | relatórios do §6.6 | operador | outro agente |
| CK-05 | R5: run verde e registro de release lido | GR-5 | run e leitura por digest | implementador | Codex |
| CK-06 | R6: runbook executado no ensaio | GR-6 | registro do ensaio | KI-39 | Codex |
| CK-07 | R7: PR mergeado em `main` com CI verde | GR-7 | GET do PR, do merge e dos `check-runs` | Conductor | Codex |
| CK-08 | Documentação do consumidor e contrato republicados | PC-01 | publicação no destino aprovado | KI-40 | Codex |
| CK-09 | Saúde SAUDÁVEL calculada de leituras concluídas | PC-02 | relatório da saúde | KI-34 | Codex |
| CK-10 | Janela de entrada registrada, com o anexo G1 | PC-03 | registro do owner | Conductor | owner |
| CK-11 | Protocolo de leitura independente aplicado | PC-04 | pacote de leitura | Kiro | Codex |
| CK-12 | Retenção aplicada e lida de volta | PC-05 | read-back | owner aplica; KI-09 lê | Codex |
| CK-13 | Kill switch conferido nos dois ambientes | PC-06 | políticas no SHA do GO | Conductor | Codex |
| CK-14 | Alvo de rollback presente por read-back | §6.4 | recibo e digest, com instante | operador | outro agente |
| CK-15 | Decisões do §8.2 a §8.4 que o GO exige, registradas | §8 | registros do owner | Conductor | owner |
| CK-16 | Consumidores, ordem e referência decididos | D-KI38-2 | registro do owner | owner | Conductor |

#### 8.5.1 Provas já lidas por item (2026-12-04, atualizada em 2026-12-05 pela L-33)

Esta tabela **não preenche** o checklist. Ela lista, para cada item, o que já existe por estado do §0.1 (I, H, P) e o que falta. A coluna "sim, não ou não se aplica" continua em branco até o ensaio, e o estado A (aceite do owner) não foi lido para nenhum item.

| # | I. Integrado | H. Habilitado | P. Prova lida | Falta |
| --- | --- | --- | --- | --- |
| CK-01 | matriz KI-36 e relatório do #369 | não se aplica | `CR` 4, `CR parcial` 15, `TC` 36, `TC parcial` 5, `ND` 17; suíte da matriz D45 do #367 (4.187 testes, Python 3.15) | rastreabilidade offline dos 77; aceite da matriz |
| CK-02 | cadeia DEV na `develop` | `CYCLE_DEV_SCHEDULE_ENABLED=true` | `go1-26` por `schedule` até a leitura independente `47328429528/a1`; D54 `47064466464/a1` | várias unidades e falha isolada; slots perdidos de 04/12; aceite |
| CK-03 | #367, `promote-hom.yml`, IaC HOM (#41) | elo desligado; ato 3a sob condição | promoção HOM manual `47150577464/a1` | elo automático; D8; negativos HOM |
| CK-04 | `recover-hom.yml`, runbook (#368); `PlanRecovery` integrado (#374, `efaeb008`) | não | nenhuma | tudo: alvo, janela, recusa e sucesso, leitura por outro agente |
| CK-05 | workflows de build, assinatura e registro | por dispatch e pelo ciclo | run `47326771153/a1` e ZIPs lidos (§3.5) | identidade do certificado; segundo registro recusado; DEC-35 |
| CK-06 | runbooks `resume`, `reconcile`, `recover-hom` | não se aplica | nenhuma (o runbook de entrada só existe no ensaio) | execução no ensaio da KI-39 |
| CK-07 | proteção da `develop`, checks obrigatórios (§3.7) | ativa | CI de push verde na ponta `707d3a6b` | `main` (pergunta do owner); read-back da role repetido |
| CK-08 | jornada e modo `verify` (#371, #376) | opt-in | uma execução hospedada do modo `verify`: `47428691583/a1`, `VERIFICADO` para `r47062944127-a1` (`nodejs24`), com leitura independente ([#55/7424726430](https://github.com/alric-corp/alric-containers-image-base-v2/issues/55#issuecomment-7424726430), [#55/7424740375](https://github.com/alric-corp/alric-containers-image-base-v2/issues/55#issuecomment-7424740375)). Prova parcial: nenhum consumidor foi apontado e o aceite de R6 segue vazio | adoção por consumidores e aceite de R6; #55 segue aberto e sem comentário novo depois de 7424740375 (L-33) |
| CK-09 | coletor de saúde (só leitura); classificação em três estados no #388, **não integrado** (BLOCKED de runtime, 2 P2) | manual; nenhum workflow de classificação habilitado | coleta manual de leitura; o #388 não tem execução hospedada lida | corretivo do #388, integração, relatório hospedado, alerta e entrega (#49); cron de saúde é do owner |
| CK-10 | protocolo G1 aceito (PC-03) | não se aplica | nenhuma janela de entrada registrada; as janelas de 04/12 (por exemplo a do #55) são de provas isoladas | janela de entrada e anexo G1 do owner; DEC-10, DEC-11, DEC-12 e DEC-39 abertas (PC-03) |
| CK-11 | protocolo de leitura independente (KI-32) | não se aplica | leituras independentes por run existem (por exemplo #55/7424740375); eventos de dados do S3 seguem desligados (PC-04) | aplicação no ensaio; DEC-13 |
| CK-12 | retenção HOM preparada no #318, mergeado | não: o apply é do owner | nenhuma | recorte KI-41-APL sem tarefa, apply do owner e read-back (PC-05) |
| CK-13 | política de promoção por ambiente | DEV ligado, HOM por `CYCLE_HOM_ENABLED` ausente | leitura de políticas e variáveis (L-18) | conferência no SHA do GO |
| CK-14 | `PlanRecovery` integrado (#374); runbook (#368) | não | nenhuma: sem alvo histórico V2 distinto confirmado nem execução de recovery | read-back do recibo e do digest do alvo, no instante da decisão (§6.4) |
| CK-15 | decisões D-KI38-1, D-KI38-2 (referência e ordem), D-KI38-4 e D-KI38-5 propostas; D-KI38-3 decidida (a), #53/6725476071 | não se aplica | perguntas abertas do owner: R7 e `main`, D8 em HOM com repositório público, R2 e cron de saúde (#36/7416186407, item 5) | registro das decisões em OWNER_DECISION |
| CK-16 | identidade de validação de consumo decidida (#55/7369767325) | não se aplica | nenhuma | quais consumidores, ordem, ambiente e referência (D-KI38-2) |

Resumo de 2026-12-05 (L-33): o estado A (aceite do owner) segue vazio nos 16 itens; nenhum item tem "sim"; este plano não registra GO. O #386 aguarda o resultado do Codex A sobre `6b34763a`.

## 9. Brief proposto ENTRADA-ENSAIO (KI-39)

**[PROP]** Este brief não despacha o ensaio. Ele diz o que falta para que a KI-39 possa ser despachada.

**Objetivo.** Executar o plano num ensaio autorizado, demonstrar os pontos de parada e o recovery da V2 e colher o checklist do §8.5 para o owner (KI-39 §2 e §7).

**O que falta**, pela lista do §6 da KI-39:

| Dependência | Exigência da KI-39 | Estado em 2026-11-02 |
| --- | --- | --- |
| KI-38 | entrega aceita e base integrada | este documento, em revisão |
| KI-35 | entrega aceita e base integrada | sem entrega |
| KI-34 | entrega aceita e base integrada | sem entrega aceita; a definição da KI-33 é proposta {K33:10} |
| KI-40 | entrega aceita e base integrada | sem entrega |
| KI-37 | entrega aceita e base integrada | sem entrega aceita; a definição da KI-36 é proposta {K36:6} |
| IN-17 | configuração e publicação decididas e evidenciadas | proposta aceita; DEC-08 decidida; DEC-31 em princípio; R7 em LACUNA {I17:870} |
| KI-41 | política e aplicação futura confirmadas | proposta aceita; RD-01 a RD-12 abertas; nada aplicado {K41:104} |
| KI-29 | entrega aceita e base integrada | sem entrega aceita; a definição da KI-28 é proposta {K28:26-29} |

Além da lista, a admissão do ensaio é a do §5.2:

- GR-1 a GR-5 e GR-7 cumpridos;
- os componentes de GR-6 marcados "antes do ensaio";
- as decisões D-KI38-1 a D-KI38-5 registradas;
- a autorização do owner para o ensaio e para cada janela com efeito real.

**GR-6 não entra na admissão:** o ensaio produz parte da evidência dele. O checklist não é preenchido antes do ensaio, e nenhuma autorização de efeito real é dispensada.

**Escopo do ensaio:**

1. Conferir cada linha do checklist contra a evidência aceita.
2. Executar o runbook de entrada, na janela do owner.
3. Demonstrar pelo menos um ponto de parada de cada tipo: NO_GO, interrupção e alvo ausente.
4. Executar um recovery da V2 com recusa e com sucesso (§6.6).
5. Confirmar a verificação pelo consumidor (A-4) com a imagem e o digest da V2.

**Fora:**

- apontar consumidor fora da decisão do owner;
- habilitar cron;
- reativar a V1, que não existe mais;
- trocar o aceite técnico por checklist vazio (KI-39 §5).

**Aceite:** revisão do Codex no SHA exato; GO ou NO_GO só do owner, sem declaração automática de pronto (KI-39 §7). R6 continua exigido por inteiro na conclusão (§5.2).

**Estado das dependências em 2026-12-04** (a coluna "Estado em 2026-11-02" acima é histórica):

| Dependência | Estado lido em 2026-12-04 |
| --- | --- |
| KI-38 | este documento, em atualização e sem parecer da atualização; o texto de 2026-11-02 tem PASS e aceite (§0, cabeçalho) |
| KI-35 (#50) | `resume` e `reconcile` na `develop`; `recover-hom` integrado (#368); atualização para o `PlanRecovery` pendente (§14); Issue aberta |
| KI-34 (#49) | retomada pela OP 1; coleta de saúde só de leitura; sem relatório hospedado; Issue aberta |
| KI-40 (#55) | jornada, ensaio offline (#371) e modo `verify` (#376) integrados; execução hospedada do modo `verify` registrada (`47428691583/a1`, `VERIFICADO`, #55/7424726430) com leitura independente (#55/7424740375); adoção por consumidores e aceite em aberto; Issue aberta |
| KI-37 (#52) | relatório de provas hospedadas existentes integrado (#369); lacunas `ND` e `CR parcial` abertas; Issue aberta |
| IN-17 (#57) | Issue fechada; proteção da `develop` lida (§3.7) |
| KI-41 (#56) | Issue fechada; retenção HOM preparada no #318 (mergeado), lifecycle em `NONE` até maturidade |
| KI-29 (#44) | `PlanRecovery` integrado no #374 (`efaeb008`); nenhuma execução; ensaio autorizado sob condição |

### 9.1 Roteiro do ensaio de entrada (sem despacho)

**Este roteiro não despacha nada e não autoriza nada.** Ele organiza o que a KI-39 precisará para ser despachada. Cada passo com efeito real exige janela própria registrada pelo owner {CL09:834} e o pré-registro no item, e nenhum passo se sobrepõe a um ciclo agendado nem a outra operação (trava da OP 1).

| # | Passo | Pré-requisitos | Janela | Executor | Identidade | Resultado esperado |
| --- | --- | --- | --- | --- | --- | --- |
| E-0 | Admissão (§5.2) | GR-1 a GR-5 e GR-7 com aceite do owner citado; componentes de GR-6 "antes do ensaio"; D-KI38-1 a D-KI38-5 registradas; autorização do owner para o ensaio | nenhuma (leitura) | Conductor confere; Codex A revisa | nenhuma | tabela de admissão com cada gate, o aceite citado e o SHA |
| E-1 | Conferência do checklist (§8.5) contra as provas aceitas | E-0 | nenhuma (leitura) | KI-39 | nenhuma | CK-01 a CK-16 com "sim", "não" ou "não se aplica" e evidência por link, SHA ou SHA-256 |
| E-2 | Leitura de estado antes da janela: `develop`, proteção, variáveis, políticas, catálogo | E-0 | imediatamente antes da janela | Kiro Worker (GET) | token do repositório, só leitura | recibo com o SHA protegido, `config_sha256` e o instante |
| E-3 | Promoção DEV de uma unidade pelo ciclo ou por dispatch único, com G1 | janela do owner registrada com o anexo G1 {K30:389}; sem run operacional ativo | janela do owner, uma por execução (O-1 {CL09:1012}) | operador designado pela OP 1 | role operacional DEV da pipeline (D53), sem identidade nova | relatório da CLI e leitura independente por outro agente (modelo de `47328429528/a1`) |
| E-4 | Verificação pelo consumidor: faixa única de `consumer-smoke-dev.yml` em `mode=verify`, `unit=nodejs24`, `release=r47062944127-a1` | #381 integrado (cumprido, L-20) e faixa registrada pela OP 1 com SHA protegido (**faixa já executada em 2026-12-04, `47428691583/a1`, `VERIFICADO`, com leitura independente: L-30; este passo não se repete para a mesma release**), `window` e `config_sha256` ([#55/7423963696](https://github.com/alric-corp/alric-containers-image-base-v2/issues/55#issuecomment-7423963696)) | faixa única | executor indicado na jornada; releitura por outro agente | sessão OIDC DEV de leitura restrita, sem role nem trust novos | ZIP `factory-v2-dev-consumer-verify-r<run>-a<tentativa>` ligando `verify-resolution.json` a `consumer-verify.json`, lido por outro agente |
| E-5 | Recovery R4: `PlanRecovery` (`VALID` ou `REFUSED`), depois recusa e sucesso | #374 integrado; runbook atualizado (§14); alvo histórico V2 válido e distinto; DEC-17; janela admitida pelo owner | janela própria do owner, uma por rollback (D-KI38-5) | Codex C (plano), operador designado | role operacional HOM existente, sem identidade nova | `plan_sha256` admitido, recibo `RECOVERED`, `recovery.json`, hold pós-recovery e leitura independente HOM; um caso de recusa por alvo ausente (§6.6) |
| E-6 | Elo DEV→HOM (ato 3a), se o owner o incluir no ensaio | `CYCLE_HOM_ENABLED` ligado pelo ato do owner; seleção natural de `nodejs24`; pré-registro na #240 | janela já registrada pela OP 1 | Codex B | role HOM da fundação | prova positiva e prova negativa com o chamador ativo, citadas por run e ZIP |
| E-7 | Pontos de parada (§5.1): ao menos NO_GO, interrupção e alvo ausente | E-3, E-5 | dentro das janelas acima | operador | a mesma | cada ponto registrado com o gatilho, o instante e a leitura posterior |
| E-8 | Fechamento: checklist preenchido para o owner | E-1 a E-7 | nenhuma | KI-39 | nenhuma | checklist entregue; **GO ou NO_GO é só do owner (F8)** |

- **Resultado esperado do conjunto:** o checklist do §8.5 preenchido e as evidências citadas por SHA, run e ZIP. Não é GO.
- **Fora do roteiro:** habilitar cron, apontar consumidor sem decisão do owner, tocar IAM ou Terraform, qualquer operação AWS fora das janelas, e usar a V1 como fallback.
- **E-6 é opcional** e só entra se o owner decidir incluí-lo, porque o ato 3a é dele.

## 10. Lacunas de validação abertas

| ID | Lacuna | Gate | Tarefa |
| --- | --- | --- | --- |
| LV-01 | provas offline dos cenários sem prova | GR-1 | KI-36, proposta; depois as tarefas que ela indicar |
| LV-02 | paridade hospedada (M4-05) | GR-1 | KI-37 |
| LV-03 | AWS-1: inventário, apply, read-back, conformidade S3 | GR-2 | KI-09, KI-08 |
| LV-04 | AWS-2: CLI, ECR, build, gates, publicação, workflow DEV | GR-2, GR-5 | CO-05, CO-07, CO-08, KI-10, KI-20 a KI-24, KI-21 |
| LV-05 | ambiente e execução HOM | GR-3 | KI-26, KI-27 |
| LV-06 | contrato operacional e execução de recovery | GR-4 | KI-28, proposta; KI-29 |
| LV-07 | identidade e janela de recovery | GR-4 | sem tarefa própria; KI-29 com a KI-31 como entrada |
| LV-08 | saúde e alertas | PC-02 | KI-33, proposta; KI-34 |
| LV-09 | runbooks ensaiados | GR-6 | KI-35 |
| LV-10 | documentação do consumidor e contrato republicado | PC-01 | KI-40; CL-14, incrementos 2 e 3 |
| LV-11 | retenção aplicada | PC-05 | sem tarefa: recorte KI-41-APL sem ID {K41:660} |
| LV-12 | protocolo de leitura independente | PC-04 | KI-32, proposta |
| LV-13 | lease e fencing | PC-03 | sem tarefa: OPEN {CL09:1033} |
| LV-14 | inventário dos consumidores | A-1 | sem tarefa (D-KI38-2) |
| LV-15 | `main`, CI na `main` e PR de R7 | GR-7 | IN-17, plano; IN-13 |
| LV-16 | aplicação dos Settings | GR-7 | sem tarefa: a IN-17 registra que a aplicação ainda não tem tarefa {I17:876} |
| LV-17 | D5 registrada no roadmap | GR-2 | IN-12, recorte da D5 |
| LV-18 | kill switch em invocação em curso | PC-06 | **[PREM]**: CO-05 |
| LV-19 | V2 indisponível sem fallback | §6.5 | sem tarefa: limite declarado |

**Atualização de 2026-12-04.** As linhas acima descrevem 2026-11-02. O que mudou, por linha, sem fechar nenhuma:

| Linha | Mudança lida |
| --- | --- |
| LV-02 | a KI-37 (#52) integrou o relatório de provas hospedadas existentes (#369); a execução das lacunas segue aberta |
| LV-03, LV-04 | a fundação DEV e a cadeia de uma unidade existem e foram lidas (§2.0, §3.5); falta a cobertura de várias unidades |
| LV-05 | o HOM existe e há uma promoção HOM real; falta o elo automático e os negativos |
| LV-06, LV-07 | `recover-hom.yml` e o runbook estão na `develop`; o `PlanRecovery` está integrado (#374, `efaeb008`); nenhuma execução |
| LV-08 | só a coleta de saúde existe como workflow; sem relatório hospedado |
| LV-09 | `resume`, `reconcile` e `recover-hom` estão integrados e sem ensaio (§14) |
| LV-10 | a jornada e o modo `verify` estão integrados; destino decidido (§8.2); a execução hospedada do modo `verify` ocorreu (`47428691583/a1`, `VERIFICADO`, L-30) e falta a adoção por consumidores |
| LV-11 | a retenção HOM está preparada no #318 e o lifecycle fica em `NONE` |
| LV-15, LV-16 | a proteção da `develop` está lida (§3.7); `main` segue como pergunta do owner |
| LV-20 (nova) | cadência `schedule` com slots perdidos em 04/12 (11:17Z e 20:17Z); análise pedida ao Codex B em [#179/7423853825](https://github.com/alric-corp/alric-containers-image-base-v2/issues/179#issuecomment-7423853825) |

## 11. Lições do owner

1. **lição 1:** cada decisão nova diz o que cada opção exige (§8.4). O rollback vale para as opções da RD-01, da RD-05 e da RD-11 (§6.4), e a adoção vale para digest ou tag (§6.5, §7).
2. **lição 2:** este plano não introduz semântica nova de serviço. A que usa vem das entregas aceitas que leram a documentação oficial, como os limites do plano do GitHub {I17:79} e o cancelamento no Actions {K30:275}. O que não tem fonte é [ND] ou [PREM] (PC-06, §6.5).
3. **lição 3:** exemplo não é limite. O ensaio com um consumidor não prova os demais, e a adoção é por consumidor (A-5). R4 é exigido em cada ambiente consumido (§6.6). O recovery vale para a release inteira, com todas as unidades dela {CL05:66}.
4. **lição 4:** a tabela do §4 diz o mecanismo e o limite de cada garantia.
5. **lição 5:** registrar o motivo ou pedir uma janela é requisição. A prova é a leitura posterior por outro agente (CK-02, CK-14).
6. **lição 6:** o §5 separa o instante da leitura, a validade do GO e a janela de adoção, com a promoção intercalada.
7. **lição 7:** os papéis do §8.1 são os vigentes. O plano cobre S3 e ECR, DEV, HOM e recovery, e separa ausência de indeterminação (§6.3).
8. **lição 8:** cada leitura e escrita do rollback se liga ao ambiente de entrada (§6.3), e cada leitura do GitHub ao repositório que nomeia (§0.3).

## 12. Premissas e dados indisponíveis

| ID | Marca | Item | Quem confirma |
| --- | --- | --- | --- |
| N-01 | [ND] | consumidores, registry e referência atuais | owner e donos dos consumidores |
| N-02 | [ND] | efeito do recovery sobre o `stable` | KI-28 e KI-29 |
| N-03 | [ND] | identidade, janela e executor de recovery e de HOM | KI-29, KI-26, KI-27 |
| N-04 | [PREM] | o kill switch não interrompe uma invocação em curso | testes da CO-05 |
| N-05 | [ND] | cópia ou cache dos consumidores para a V2 indisponível | owner e donos dos consumidores |
| N-06 | [ND] | o destino aprovado da documentação do consumidor | KI-40; D-KI38-4 |

## 13. O que este documento não afirma

- que algum gate esteja cumprido, ou que a V2 esteja pronta;
- que exista procedimento, comando, workflow ou janela de recovery;
- que algum consumidor tenha sido apontado, consultado ou inventariado;
- que alguma proposta sem aceite (KI-28, KI-31, KI-32, KI-33, KI-36) valha como requisito;
- que a V1 sirva de fallback: ela não existe mais;
- que um cron esteja autorizado ou que o checklist esteja preenchido;
- que alguma exclusão de escopo esteja aprovada;
- que algum critério de R1 a R7 esteja CUMPRIDO: a coluna A (aceite do owner) do §3.0 está vazia;
- que as perguntas abertas do §8.2 (R7 e `main`, D8, R2, cron de saúde) tenham resposta.

## 14. Seção pendente: runbooks da KI-35 (#50)

**Estado desta seção: PENDENTE.** Ela só se completa quando o runbook `recover-hom` for atualizado depois do merge do #374 (já ocorrido, `efaeb008`) e quando os runbooks forem ensaiados. Nada abaixo é prova de ensaio.

| Runbook | Estado lido em 2026-12-04 | O que falta |
| --- | --- | --- |
| `resume` ([runbook-resume-ki-35.md](runbook-resume-ki-35.md)) | na `develop`; aceito em 2026-11-04 segundo a leitura da preparação da r113, que não foi repetida aqui | ensaio hospedado (R6, M4-04) |
| `reconcile` ([runbook-reconcile-ki-35.md](runbook-reconcile-ki-35.md)) | na `develop`, mesma ressalva | ensaio hospedado |
| `recover-hom` (`docs/runbooks/recover-hom.md`) | integrado no #368 (merge `c04c4879`), com o corretivo `502af750` e releitura PASS [#50/7416380893](https://github.com/alric-corp/alric-containers-image-base-v2/issues/50#issuecomment-7416380893). Descreve a instalação sem `PlanRecovery` e registra a lacuna como pendente | atualização focal depois do merge do #374: `plan_only=true`, identificação do ZIP `factory-v2-hom-recovery-plan-r<run>-a<tentativa>`, resultado `VALID` ou `REFUSED` e uso do `plan_sha256` admitido em `recovery_execution`, conforme [#50/7416585959](https://github.com/alric-corp/alric-containers-image-base-v2/issues/50#issuecomment-7416585959) |

Dependências: #374 integrado em 2026-12-04 (§2.0, L-29), alvo V2 histórico distinto, DEC-17 e janela do owner. O arquivo de runbook não faz parte da allowlist desta atualização, e esta seção não o altera.
