# Registros de release DEV e invólucros de gravação (CL-12 recorte DEV)

| Informação | Valor |
| --- | --- |
| Escopo | O recorte DEV da CL-12: os registros create-once de Release e de aprovação sobre as portas e modelos V2, e os invólucros de workflow que os gravam. O contrato CL-12 completo não é deste documento. |
| Base | `ceee979ed85518397260732a5690f1f724317702` (develop) |
| Decisão do Owner | 2026-11-07: implementar o menor caminho DEV para `ReleaseRecords` usando as portas e modelos V2 existentes; registro create-once, relido depois da escrita; aprovação ligada à identidade do Owner e ao identificador exato da release; sem segundo mecanismo de registro; sem mudar a V1. |
| Emenda F-0 (#116), 2026-11-13 | §4: releases com várias unidades, contrato para a F-1 (#117) e a F-2. Base `c0a0bf0a1cd058e235c83775ce5423c9a38f9976`. Decisões: Q-1 B1, Q-3 (b1) e Q-5 (b) (OWNER_DECISION 6771537297, #112); exceção para o desenvolvimento offline da F-0 e da F-1 (OWNER_DECISION 6844154595, #116); escolhas (a-i) e (b1) do Owner em 2026-11-13, em resposta à pergunta 6855989258 (#116). |
| Emenda D51 (#233, Parte B), 2026-11-22 | §3.2: aprovação por política no HOM. Regra, comando e contrato, offline; nenhuma execução HOM existe. Base `15539d753b203f154f1813d333348c9b33ff032e`. Decisões: D51 §4, D55, D56 e D57 (#36); interface pedida pela promoção DEV → HOM (#233, 7082399927). |
| Retirada do mecanismo A (#219, fatia 1b-2), 2026-11-23 | §3: o invólucro e o subcomando da aprovação dada por pessoa foram retirados; o §3 fica como registro do mecanismo retirado. Os registros gravados por ele continuam válidos e legíveis. A aprovação DEV é só por política (§3.1). Base `af0d27f61c5c7af574e8508da9e9bdf86cc895af`. Decisões: D51 P4 (b) e D56 (#36). |

Precedência: contratos > acordo > AGENTS.md > brief. Os §1 a §3 descrevem o que já está
implementado e verificado; cada garantia nomeia o mecanismo e o que ele não cobre. O §3.2 (emenda de
2026-11-22) está implementado e testado offline, e **não** foi verificado em execução real: não existe
execução HOM. O §4 (emenda F-0)
é contrato ainda **não implementado**: cada regra dele separa o que vale na base do que fica
contratado. As duas escolhas que eram do Owner, a convivência dos registros (§4.2) e a assinatura por
unidade (§4.3), foram decididas em 2026-11-13.

**Nota de 2026-11-23 (#219, fatia 1b-2).** O §3 descreve o mecanismo A, que foi retirado: o `approve-dev.yml` e o
subcomando `approve` não existem mais. O texto dele fica como registro e não descreve o que está implementado.
As frases do §4 que falam do `approve` ficam como registro da F-0 e da F-1; as notas datadas dos §4.4, §4.5 e
§4.7 dizem o que vale hoje.

## 1. Os dois registros e o layout

O adapter `S3ReleaseRecords` (`src/distroless_factory/adapters/s3_releases.py`) grava, no bucket
de registros DEV, dois registros create-once (`If-None-Match: *`) relidos depois da escrita:

- **Release**: `v2/<ENV>/releases/<repository_id>-<owner_id>/<release_id>.json`. Carrega o
  `Release` puro (a unidade canônica única no registro de esquema 1, que é o único que a base grava;
  a release com várias unidades segue o §4, emenda F-0; os membros, seus digests, o commit de origem) e a
  proveniência de nível de adapter: `source_run`, `source_attempt` e as referências verificáveis
  de build, scan e assinatura. A referência de assinatura vem do run do sign-dev; sem valor
  inventado, e o registro recusa se faltar alguma referência (lição 5).
- **Aprovação**: `v2/<ENV>/approvals/<repository_id>-<owner_id>/<release_id>.json`. Carrega o
  `Approval` puro (release, ambiente, instante) e a identidade do aprovador que a camada de
  escrita verificou.

O segmento de produtor usa os ids numéricos imutáveis do GitHub (nunca o texto `owner/name`), e
toda leitura e escrita é vinculada ao ambiente que o adapter serve (lição 8). As chaves ficam sob
`v2/<ENV>/*`, dentro do grant do bucket de registros; a política do bucket estende o create-once
(`DenyUnconditionalRecordWrite`, `DenyRecordWriteWithOtherCondition`) a `releases/*` e `approvals/*`
(aplicada em DEV em 2026-11-07). A permissão `RecordsWrite` da inline da role única concede
`s3:PutObject` nos cinco espaços DEV da classe P-3 da CL-10 §4.7, entre eles `v2/DEV/releases/*`
e `v2/DEV/approvals/*`: é o estado que o read-back do owner de 2026-11-09 leu (#20, comentário
6731211911). Escrita em `v2/HOM/*` não é concedida (CL-10 §4.9, PR-2).

**Emenda de 2026-11-22 (#233, Parte B).** A frase acima descreve a role do DEV e continua valendo para
ela. Pela D57, o HOM tem uma role operacional própria, na conta do HOM, e é com ela que a aprovação
HOM por política grava em `v2/HOM/approvals/*` (§3.2). Essa role e os recursos do HOM não são deste
contrato (#41, #42 e D57), e nenhuma escrita em HOM foi feita.

**O que o create-once cobre e o que não cobre.** Mecanismo: `put_if_absent` mais um read-back que
prova os bytes gravados iguais ao pedido; uma segunda gravação de conteúdo diferente é recusada
(`RecordConflict`). Não cobre exclusão de escritores concorrentes fora da garantia do S3: a
imutabilidade vem da condição `If-None-Match` do destino e do versionamento `Enabled`, não de um
lock desta camada.

## 2. Invólucro de gravação do Release (executor)

Workflow `.github/workflows/release-register-dev.yml`, `workflow_dispatch`, disparado pelo
executor. Sem agendamento recorrente. **O conteúdo do Release é vinculado ao build que produziu as
imagens, nunca ao commit que disparou o invólucro** (correção v2-170): o commit de origem, os
digests dos membros e o stamp vêm do run de build de origem, relidos do GitHub e do ECR, não
digitados no dispatch. O dispatch nomeia a unidade (`unit`), e os membros dela vêm do catálogo pela
CLI instalada (`pipeline/scripts/catalog_unit.py`), nunca de uma lista no YAML. Em ordem, uma
invocação por vez:

1. Confere os inputs: o commit do dispatch (= head do branch, só a revisão da CLI pinada), a forma
   da unidade, a release `r<run>-a<attempt>` igual a `r<source_run>-a<source_attempt>`, o run de
   origem e as três referências de evidência single-line ASCII não vazias (recusa se faltar alguma).
2. **Resolve o run de origem pela API de Actions** (`actions: read`): falha fechada a menos que seja
   `build-scan-publish-dev.yml`, na `develop`, com conclusão `success` e na tentativa informada. Lê
   o `head_sha` (o commit de origem do build, que o Release grava como `source_sha`) e o
   `run_started_at` (de onde o stamp deriva).
3. **Baixa o artifact `publish-evidence-<attempt>` do run de origem** e lê `published_digest` por
   repositório: os digests da release vêm do build, não do dispatch. Com a CLI pinada instalada,
   resolve a unidade no catálogo e confere que a evidência tem exatamente um arquivo por membro: um
   faltando ou um a mais para o job antes de qualquer token.
4. **Confere cada digest contra o publish-evidence e o ECR**: `BatchGetImage` por digest confere
   que a imagem existe e que o manifesto retornado tem SHA-256 igual ao `published_digest`. Qualquer
   divergência (evidência × ECR), artifact ausente ou digest fora de forma para o job antes de
   qualquer escrita (lição 5: pedido e read-back são diferentes; lição 2: a prova vem da evidência
   do run, não de suposição).
5. Monta o registro com o commit de origem do build, os digests confirmados e o stamp derivado;
   nenhum campo é inferido nem digitado.
6. `distroless-factory register-release` grava o Release create-once e o relê; o subcomando recusa
   (exit != 0) se o read-back não bater com o registrado.

O commit que disparou o invólucro (`inputs.sha`) é **só a revisão da CLI pinada** (CL-17 §5),
registrado como tal no resumo do run, nunca como commit de origem da release.

**Stamp da build tag (`DDMMAA-HHMM`) — fuso `America/Sao_Paulo`, convenção da V1.** O build de
origem não emite tag nem stamp (em DEV o ECR não grava build tag, P-11 / CL-13 §11.3). A fonte
verificável do run de origem é o `run_started_at` da API de Actions. O invólucro deriva o
`DDMMAA-HHMM` desse instante no fuso **`America/Sao_Paulo`**, a convenção da V1 de onde a V2 herdou o
formato do build tag (V1 `.github/workflows/build-base-images.yml:291`,
`TZ='America/Sao_Paulo' date +%d%m%y-%H%M`; `inventario-contratos-v1.md:59`). O `derive_stamp.py`
converte com `zoneinfo`, então o horário de verão segue o banco de fusos, nunca um `-03` fixo (prova:
`2026-11-07T06:17:03Z` → `071126-0317`, sem horário de verão; `2018-11-07T06:17:03Z` → `071118-0417`,
com horário de verão). Para o run de origem (42346308351, `run_started_at 2026-11-07T06:17:03Z`), o
stamp é `071126-0317`.

O subcomando `register-release` (`src/distroless_factory/cli.py`) monta o adapter de registros
**pela raiz de composição** (`compose`): a linha de comando alcança a AWS só por `compose`, nunca
pelos drivers (fronteira D-A10), e `composition.py` não é alterado. O preflight vincula a escrita ao
ambiente (lição 8): a identidade da sessão precisa ser a role configurada da conta do ambiente, ou a
chamada recusa antes de gravar.

**O que o invólucro não cobre.** Ele não assina, não escaneia e não promove; só grava o registro
de Release depois de reler os digests. A assinatura e o scan vêm dos runs do outro worker
(sign-dev, gates); a promoção é do `promote-dev.yml`.

## 3. Invólucro da aprovação DEV (mecanismo A, decidido pelo Owner em 2026-11-07)

**Mecanismo retirado (2026-11-23, D51 P4 b e D56; #219, fatia 1b-2).** O workflow `approve-dev.yml` e o
subcomando `approve` da CLI foram retirados depois da primeira aprovação por política provada em run real. Este §3
fica como registro do mecanismo retirado: o texto abaixo não foi apagado e descreve o que valia até essa data.
O que continua valendo:

- **Os registros gravados por ele.** Uma aprovação gravada pelo mecanismo A, com `approver` na forma
  `login:actor_id`, continua válida e legível: o esquema do registro (§1) não mudou, e o plano, a promoção e a
  leitura independente leem que a aprovação da release existe, não quem a gravou. A aprovação HOM por política
  recusa uma aprovação do DEV dessa forma (§3.2).
- **A via de escrita.** A aprovação DEV é gravada só por política (§3.1). Nenhum comando da CLI recebe um
  aprovador digitado, e nenhum workflow lê as variáveis `FACTORY_V2_OWNER_ACTOR_ID` e
  `FACTORY_V2_OWNER_LOGIN`; apagá-las do repositório é do Owner.

Workflow `.github/workflows/approve-dev.yml`, `workflow_dispatch`, sem agendamento recorrente. O
Owner escolheu o **mecanismo A, "com manifestação explícita do Owner vinculada à release e aos
digests"** (2026-11-07). Só o Owner dispara, só em `refs/heads/develop`. Em ordem, antes de qualquer
escrita:

1. **Confere o ator contra a identidade do Owner configurada**: `github.actor_id` (o id numérico
   imutável) = `FACTORY_V2_OWNER_ACTOR_ID` e `github.triggering_actor` (o login) =
   `FACTORY_V2_OWNER_LOGIN`, os dois de variáveis de repositório versionadas, nunca fixados no
   código.
2. **Lê o instante da aprovação do próprio run** (`run_started_at` deste run, pela API de Actions),
   não de um input digitado: um `approved_at` livre gravaria um instante passado ou futuro (em DEV o
   soak é 0, mas o valor ficaria errado; em HOM seria um atalho do soak).
3. Instala a CLI pinada (CL-17 §5) e compõe o caminho só de registros. Antes de pedir qualquer
   token, confere os `digests` do dispatch contra o catálogo da CLI instalada: os nomes têm de ser
   exatamente os membros de uma unidade (`pipeline/scripts/catalog_unit.py`).
4. `distroless-factory approve` relê o Release pelo identificador exato e **recusa, antes de
   escrever**, se ele não existir, se não for uma unidade do catálogo, se os membros não forem
   exatamente os que o catálogo dá a essa unidade, ou se algum digest dado, por membro, diferir do
   registrado. Os digests vêm em `--member-digest NOME=sha256:<64 hex>`, um por membro da unidade,
   sem nome faltando, sobrando ou repetido; `--go-digest`/`--go-dev-digest` são apelidos dos dois
   membros da `go1-26` e valem só para essa unidade, até o workflow passar a usar
   `--member-digest`. Só então grava a aprovação create-once, ligada à release e ao aprovador
   (`login:actor_id`), e a relê. O que esta conferência não cobre (lição 4): o catálogo é o do
   binário instalado, e a política de promoção (`policies/promotion/DEV.json`) é outra coisa e não
   é conferida aqui. Na base, uma release com mais de uma unidade é recusada aqui ("an approval
   binds exactly one unit", `src/distroless_factory/cli.py:813-815`); a emenda F-0 substitui essa
   restrição pela regra do §4.4, que a F-1 implementa.

**Vínculo (manifestação explícita, lição 4).** O registro de aprovação mantém os campos da CL-12
(schema inalterado). A evidência do run — step summary e o relatório enviado — registra a release,
o digest de cada membro, o **SHA-256 dos bytes do Release relido**, o actor id e o login do Owner. O digest
e o instante não são mais digitados livremente: os digests são conferidos contra o Release
registrado, e o instante vem do `run_started_at`.

**Só o Owner dispara este workflow.** O que o mecanismo A não cobre (lição 4): o `gh` dos agentes
age como a conta do Owner, então a conferência do ator **não distingue o Owner de um agente** que
aja por essa conta — ela vincula a conta, não a pessoa. É o limite do mecanismo, dito no passo do
workflow e no IMPLEMENTATION_REPORT.

**O que cada alternativa mudaria** (lição 1: nomear o que a decisão pressupõe e o que as outras
exigiriam):

- **Opção B (subject do OIDC)**: a conferência do ator vira a do subject do token OIDC
  (`repo:<owner>/<name>:ref:...`). Também não identifica pessoa, só o repositório e a ref; não
  distingue um disparo do Owner de outro disparo do mesmo repositório.
- **Opção C (environment com revisor obrigatório)**: entra um GitHub Environment com o Owner como
  required reviewer, e a configuração do environment fica com o Owner; a aprovação humana do GitHub
  precede a escrita via OIDC. Pela mesma razão (o `gh` dos agentes age como o Owner), o reviewer de
  environment também não distingue o Owner de um agente da conta.

A escolha entre A, B e C muda a fronteira de confiança da conferência, não o registro em si: o
`approve` da CLI é neutro ao mecanismo e grava a aprovação que recebe, depois de conferir a release,
os membros e os digests. O Owner escolheu A em 2026-11-07; B e C ficam registradas como as
alternativas e o que exigiriam.

### 3.1 Aprovação por política no DEV (emenda D20 e D51, #219, 2026-11-20)

**Decisões do Owner.** D20 (#214, 7010667840): no DEV, quando todos os gates da cadeia passam, a
própria cadeia grava a aprovação, por política. D51 (#36, 7035187448), respostas à #219: P1 (a) o
verificador de TRUST e SCAN roda antes da aprovação; P2 (a) um workflow próprio, chamado pela
cadeia; P3 (a) a cobertura é a das evidências vigentes; P4 (b) no DEV só existe a via por política.

**O que esta emenda entrega e o que fica para a próxima.** Ela acrescenta a via por política. O
mecanismo A do §3 continua no repositório até a primeira aprovação por política provada em run
real; a retirada dele (P4 b) é outra entrega da #219, e até lá as duas vias gravam o mesmo registro
create-once e vale a primeira. Nada desta emenda vale para o HOM (ver "Ambiente", abaixo). Desde a
emenda de 2026-11-22 o HOM tem a própria via, no §3.2; este §3.1 continua descrevendo o DEV, sem mudança.

**Emenda de 2026-11-23 (#219, fatia 1b-2).** A retirada aconteceu: o mecanismo A do §3 não está mais no
repositório, e a via por política é a única que grava a aprovação DEV. O parágrafo acima fica como registro do
que valia até aqui. O comando, a regra e o registro deste §3.1 não mudaram.

**A política.** É dado versionado dentro do pacote, em
`src/distroless_factory/lifecycle/approval_policy.py`: o identificador `approval-DEV-1`, o ambiente
DEV e as plataformas do consumer smoke (`linux/amd64` e `linux/arm64`). Mudar a política é mudar
esse arquivo, com revisão. Ela não fica em `policies/` porque esse diretório é um instantâneo
fechado (CL-08, `POLICY_FILES`), e o `promote-dev.yml` confere que as políticas do relatório são
exatamente os arquivos do diretório: um arquivo a mais reprovaria toda promoção.

**O comando.** `distroless-factory approve-by-policy --config <arquivo> --env DEV --op-id
op-promote-r<run>-a<tentativa> --release <ref> --approved-at <instante> --evidence <arquivo>
[--before-verifier]`. Não recebe aprovador. Em ordem, e nada é escrito antes do último passo:

1. lê o documento de evidências; outro formato é recusado antes de qualquer composição;
2. exige um build pinado do pacote: a revisão nomeia a política aplicada;
3. compõe as portas como o `plan` e exige o preflight de identidade `MATCH`. Como o comando escreve,
   exige também da configuração o que a CL-09 §3.3 exige de um comando que escreve: relógio `system`
   e `base_prefix` vazio;
4. relê o Release pelo identificador exato; sem registro, recusa;
5. se a aprovação já existe, termina com `ALREADY_APPROVED`, sem julgar e sem escrever;
6. lê o `plan` dessa release e os gates do destino;
7. julga tudo o que não precisa do verificador; se algo já recusa, o verificador não roda. Com
   `--before-verifier`, termina aqui com `READY_FOR_VERIFIER` e informa os digests do registro;
8. roda o verificador da CL-14 em cada membro, pela mesma barreira de evidência do `promote`;
9. julga de novo, com os resultados; só uma decisão aprovada grava a aprovação, create-once, e a relê.

**Matriz de gates.** A regra é `approval_policy.decide`, pura, e lista toda recusa, sem parar na primeira.

| Gate | De onde vem o fato | Recusa quando |
| --- | --- | --- |
| `POLICY` | a tabela de políticas do pacote | o ambiente não tem política |
| `PLAN` | `plan_promotion` para a release exata | o motivo de bloqueio não é só `APPROVAL_MISSING`: hold, quarentena, unidade fora da política de promoção, produtor não aceito, watermark à frente, stable divergente, política de promoção desligada |
| `DESTINATION` | os checks do destino da composição (versionamento e política do bucket, repositórios), os mesmos do `promote` | os checks não passaram ou não concluíram |
| `IDENTITY` | o documento de evidências contra o registro | a release, o commit de origem, o run ou a tentativa do build diferem do registro |
| `TRUST`, `SCAN` | `ArtifactVerifier.verify`, por membro | falta resultado, há mais de um, o digest é outro, o status não é `PASSED`, ou há resultado de artefato fora da release |
| `COVERAGE` | a decisão do gate de rota no artifact `scan-evidence-<tentativa>` do run de build | falta a declaração de uma unidade, há mais de uma, a unidade tem gate de rota e a decisão não passou ou não é dos membros exatos da unidade |
| `CONSUMER_SMOKE` | o resumo e os relatórios por plataforma do run do `consumer-smoke-dev` de cada unidade | falta o resumo de uma unidade, é de outra release, não é `PASSED`, as plataformas não são exatamente as da política, alguma não passou, ou os digests consumidos não são os do registro |

Uma unidade que nenhum gate de rota reclama não tem declaração de cobertura própria (P3 a). SCAN
nunca vale no lugar de uma cobertura exigida. Um verificador que não conclui (`Indeterminate`),
ou uma chamada que a barreira de evidência do verificador recusa, termina o comando com saída 3,
sem aprovação.

**O registro.** O mesmo esquema 1 do §1, sem campo novo. `approver` é
`policy:approval-DEV-1@<revisão de 40 hex do pacote>`, no lugar de `login:actor_id`. `approved_at` é
o `run_started_at` do run que aprova, como no §3. O vínculo com os digests continua sendo o do
§4.4: a aprovação nomeia a release, e a release, imutável, nomeia os digests.

**Saídas.** 0: `APPROVED`, `ALREADY_APPROVED` ou, com `--before-verifier`, `READY_FOR_VERIFIER`.
1: recusado por um gate. 2: invocação, configuração, preflight ou documento de evidências.
3: uma leitura ou o verificador não concluiu, ou o read-back não confere. 70: defeito. O relatório
é o registro `approval-policy-report`, esquema 1, com a decisão, toda recusa, os resultados do
verificador, o plano, as evidências com o SHA-256 do documento, e a proveniência.

**O documento de evidências.** Registro `approval-evidence`, esquema 1, escrito por
`pipeline/scripts/approval_evidence_dev.py` a partir de arquivos: `release`, `source_sha`,
`source_run`, `source_attempt`, `coverage` (por unidade: `required`, `gate`, `result`, `members`),
`smoke` (por unidade: `release`, `result`, `platforms`, `digests`, `run`, `attempt`) e `sources`
(o SHA-256 de cada arquivo lido). O script recusa, sem escrever documento, um run que não seja o
do workflow, do repositório, da branch `develop`, do id, da tentativa e da conclusão esperados. O
leitor da CLI é total: chave a mais, chave repetida ou tipo errado recusam o documento inteiro.

**O invólucro.** `.github/workflows/approve-policy-dev.yml`, só por `workflow_dispatch`, no grupo
`factory-v2-destination-DEV`, sem cancelar run em andamento. Não confere ator. Faz duas
invocações: a primeira com `--before-verifier`, a pré-busca dos layouts (opção B), e a segunda,
que é a única escrita. O relatório da primeira invocação é conferido contra o run (commit, versão,
configuração, arquivos de `policies/`, operação e release) antes da pré-busca e da escrita: se não
confere, o job para sem escrever. O veredito roda o mesmo conferidor sobre os dois relatórios e só
fica verde para uma aprovação gravada e relida por este run, ou para uma que já existia.

**Ambiente (lição 8).** O comando só aceita `--env DEV`, a tabela de políticas só tem DEV, e o
adapter de registros é o do ambiente da invocação. O HOM não ganha escritor de aprovação por esta
emenda: a aprovação por política do HOM (D51) é a fatia 2 da #219 e a #233.

**Emenda de 2026-11-22 (#233, Parte B).** As duas primeiras afirmações do parágrafo acima valiam até
aqui. O comando passa a aceitar `--env DEV` e `--env HOM`, e a tabela de políticas tem as duas. Com
`--env DEV` nada muda: a mesma política, o mesmo documento de evidências de esquema 1, o mesmo
relatório de esquema 1, a mesma composição única e o mesmo registro. O que vale para o HOM está no §3.2.

**Tempo e concorrência (lição 6).** O grupo do destino dá um escritor gerenciado por vez. Entre a
leitura da aprovação (passo 5) e a escrita (passo 9), outro escritor pode gravar: o create-once do
S3 recusa a segunda gravação de conteúdo diferente, o comando termina com saída 3 e não há
aprovação parcial. Uma repetição encontra a aprovação e não escreve.

**O que esta camada não cobre (lição 4).**

- Os arquivos de evidência são o que o GitHub serviu para aqueles runs, lidos com o token do
  próprio run; o script confere a identidade dos runs, não o download.
- Quem diz que uma unidade tem gate de rota é a tabela do script de evidências, amarrada por teste
  de contrato aos gates que o workflow de build roda. Ela será trocada pelo gate único da D41.
- A promoção não muda: o `promote` confere TRUST e SCAN de novo, e é ele que decide a escrita do `stable`.
- Sem a opção B, o verificador não conclui e nenhuma aprovação é gravada.

### 3.2 Aprovação por política no HOM (emenda D51, #233 Parte B, 2026-11-22)

**Decisões do Owner.** D51 §4 (#36, 7035187448): no HOM a aprovação humana é substituída por
aprovação automática por política, sem soak; a promoção exige release válida, registrada e aprovada
no DEV, identidade de origem, digests imutáveis, gates aprovados, ausência de bloqueios e as
políticas do HOM. D57 (#36, 7082296280): uma role operacional por conta, a do DEV e a do HOM. A
promoção DEV → HOM (#42) pediu a interface deste parágrafo no #233 (7082399927).

**O que esta emenda entrega e o que não existe.** Entrega a regra, o comando e este contrato,
testados offline. Não existe execução HOM: não há workflow de aprovação HOM nem coletor do documento
de evidências do HOM; a política de promoção do HOM está desligada e sem unidades; a role e os
recursos do HOM são de outras entregas; e o `compose` não compõe o HOM (ver "Parada", no fim). Nada
deste parágrafo foi provado na AWS.

**Ordem na cadeia.** Aprovação DEV, promoção DEV, leitura independente da promoção DEV, **aprovação
HOM**, e só então a cópia e a promoção HOM (#42). A aprovação HOM vem antes da cópia. Nesse instante
o HOM não tem registro nem imagem da release. Três consequências:

- o Release julgado é o **registro original do DEV**, lido no DEV. Nada da release é lido no HOM;
- TRUST e SCAN são conferidos por digest no **registry do DEV**. A cópia é por digest, então o que
  for copiado depois é o que foi conferido;
- nenhum `plan` do HOM enxerga a release. O que bloqueia vem da política de promoção do HOM (gate
  `PLAN`, abaixo).

**A política.** `approval-HOM-1`, no mesmo arquivo do pacote: ambiente HOM, as plataformas do
consumer smoke (`linux/amd64` e `linux/arm64`) e `dev_policies`, a lista das políticas do DEV cuja
aprovação ela aceita (hoje só `approval-DEV-1`). Uma política com `dev_policies` pede a aprovação e a
promoção do DEV; a do DEV tem a lista vazia e não pede. A regra é a mesma `approval_policy.decide`
dos dois ambientes. Esta política não liga nada: quem liga o HOM é `policies/promotion/HOM.json`.

**O comando.** `distroless-factory approve-by-policy --config <arquivo> --env HOM --op-id
op-promote-r<run>-a<tentativa> --release <ref> --approved-at <instante> --evidence <arquivo>
[--before-verifier]`. O arquivo de configuração tem as seções do DEV e do HOM. Em ordem, e nada é
escrito antes do último passo:

1. lê o documento de evidências, de esquema 2; outro formato é recusado antes de qualquer composição;
2. exige um build pinado do pacote;
3. compõe a **origem**, o DEV, como o `plan`, com o preflight de identidade `MATCH` da seção DEV, e
   exige dela relógio `system` e `base_prefix` vazio;
4. lista os registros de release do produtor no DEV e relê o Release pelo identificador exato. A
   listagem é a do `plan`: cada chave tem de ter exatamente uma versão de objeto, ou a leitura não
   conclui. Sem a release na listagem, ou sem registro, recusa;
5. lê no DEV a aprovação do DEV dessa release;
6. calcula o que bloqueia a release pela política de promoção do HOM
   (`approval_policy.precopy_block_reasons`);
7. julga tudo o que não precisa do verificador. Se algo recusa, termina aqui, **sem compor o
   destino**: nenhuma sessão e nenhuma leitura no HOM, nem a da aprovação que já exista lá;
8. compõe o **destino**, o HOM, com o preflight `MATCH` da seção HOM, e exige dele relógio `system`,
   `base_prefix` vazio, o mesmo arquivo de configuração da origem e os mesmos arquivos de política,
   pelo SHA-256 de cada um;
9. se a aprovação HOM já existe, termina com `ALREADY_APPROVED`, sem verificador e sem escrever;
10. roda os checks do destino da composição HOM;
11. com `--before-verifier`, termina com `READY_FOR_VERIFIER` e informa os digests do registro;
12. roda o verificador da composição do DEV em cada membro, com o ambiente DEV;
13. julga de novo, com os resultados. Só uma decisão aprovada grava a aprovação no HOM, create-once,
    e a relê.

**Vínculo de ambiente e de identidade (lição 8; D57).** Cada leitura e a escrita são de um ambiente só.

| O quê | Ambiente | Identidade | Como é conferido |
| --- | --- | --- | --- |
| Documento de evidências | arquivo | nenhuma | leitor total, esquema 2; o SHA-256 do documento vai no relatório. Quem o liga aos runs é quem o coleta |
| Políticas (`promotion/HOM.json`, `producers.json`, `quarantine.json`) | arquivos do checkout | nenhuma | lidos uma vez pela composição da origem; o SHA-256 de cada um vai no relatório; a composição do destino tem de ter os mesmos |
| Listagem e Release (registro original) | DEV | role do DEV | preflight `MATCH` da composição DEV; adapter de registros ligado ao DEV (chaves `v2/DEV/releases/…`); uma versão por chave; `release_sha256` no relatório |
| Aprovação do DEV | DEV | role do DEV | o mesmo adapter, que recusa outro ambiente; o aprovador lido vai no relatório (`origin.approval`) |
| TRUST e SCAN | registry do DEV, por digest | role do DEV | `ArtifactVerifier.verify` com o ambiente DEV; a barreira da CL-09 §9.9 recusa uma chamada de outro ambiente (C-2) e um resultado que não seja da imagem pedida (C-4) |
| Aprovação HOM que já exista | HOM | role do HOM | preflight `MATCH` da composição HOM; adapter de registros ligado ao HOM (chave `v2/HOM/approvals/…`) |
| Checks do destino | HOM | role do HOM | os da composição HOM; os da origem não rodam |
| Escrita e releitura da aprovação | HOM | role do HOM | create-once (`If-None-Match`), releitura por versão dentro do adapter e releitura do registro pelo comando |

O comando não lê nada da release no HOM e não escreve nada no DEV. Um adapter ligado a um ambiente
recusa a chamada do outro (`s3_releases.py`: "this adapter serves …"), e os testes dão a cada
ambiente um mundo próprio, com registros ligados assim.

**Matriz de gates.** A mesma regra do §3.1, com um gate a mais. Toda recusa é listada.

| Gate | De onde vem o fato | Recusa quando |
| --- | --- | --- |
| `POLICY` | a tabela de políticas do pacote | o ambiente não tem política |
| `PLAN` | `approval_policy.precopy_block_reasons`, sobre a política de promoção do HOM, os produtores aceitos e a quarentena, todos dos arquivos de `policies/` | a política de promoção do HOM está desligada (`POLICY_DISABLED`), uma unidade da release está fora dela (`OUTSIDE_POLICY_SCOPE`), um digest da release está em quarentena (`QUARANTINED`) ou o produtor não é aceito (`PRODUCER_NOT_ACCEPTED`) |
| `DESTINATION` | os checks do destino da composição HOM | os checks não passaram ou não concluíram |
| `IDENTITY` | o documento de evidências contra o registro original | a release, o commit de origem, o run ou a tentativa do build diferem do registro |
| `DEV_PROMOTION` | a aprovação do DEV, lida no DEV pelo comando; e a seção `dev_promotion` do documento | ver abaixo |
| `TRUST`, `SCAN` | `ArtifactVerifier.verify` da composição DEV, por membro | falta resultado, há mais de um, o digest é outro, o status não é `PASSED`, ou há resultado de artefato fora da release |
| `COVERAGE` | a declaração por unidade do documento, como no §3.1 | como no §3.1 |
| `CONSUMER_SMOKE` | o resumo por unidade do documento, como no §3.1, nas plataformas da política do HOM | como no §3.1; os digests consumidos têm de ser os do registro original |

O `PLAN` do HOM usa o vocabulário de `BlockReason` e dá os mesmos motivos que `rules.evaluate` dá a
uma release sem aprovação sobre um destino sem estado; um teste prende as duas coisas. Os motivos que
dependem do estado do destino (hold, watermark à frente, stable divergente) **não** são julgados
aqui: quem os julga é a promoção HOM, sobre o estado que ela lê.

`DEV_PROMOTION` recusa quando falta qualquer um destes fatos, cada um com o próprio texto:

- **a aprovação do DEV existe e é de política aceita.** O registro lido no DEV existe, e o
  `approver` dele tem a forma `policy:<id>@<revisão de 40 hex>` com `<id>` em `dev_policies`. Uma
  aprovação do mecanismo A (`login:actor_id`) ou de outra política recusa;
- **há prova da promoção.** A seção `dev_promotion` existe. A aprovação do DEV sozinha nunca basta;
- **a prova é desta release.** O ambiente lido é DEV; a release e o commit de origem são os do
  registro; a operação é de ação `promote`;
- **a leitura concluiu.** O run da leitura concluiu com `success`, a leitura saiu com 0, completa e
  coerente, e achou a aprovação do DEV ligada à release;
- **a release inteira foi promovida.** Cada unidade da release tem exatamente uma entrada, com
  `outcome` `PROMOTED` e `effects` `CONFIRMED`. Uma unidade faltando, repetida, de fora da release,
  recusada ou falhada recusa: a promoção parcial no DEV não aprova o HOM;
- **com os mesmos digests.** Os membros de cada entrada são exatamente os da unidade, e para cada um
  o digest do registro do DEV (`candidate`) e o digest do `stable` do DEV (`stable`) são o digest do
  registro; nenhum membro estava com hold quando foi lido.

Nada da aprovação do DEV é herdado: TRUST, SCAN, cobertura e consumer smoke são julgados de novo,
contra o mesmo registro original.

**O documento de evidências, esquema 2.** Registro `approval-evidence`, `schema_version` 2: as chaves
do esquema 1 (§3.1) mais a seção `dev_promotion`. Uma política que pede a promoção do DEV lê só o
esquema 2, e a do DEV lê só o esquema 1: o documento de um ambiente é recusado inteiro no outro. O
leitor é total, como no §3.1. No esquema 2 ele recusa também um número que o JSON não escreve de
volta (`NaN`, `Infinity`, ponto flutuante fora de faixa), em qualquer parte do documento, porque o
relatório copia seções dele. O documento que o `approval_evidence_dev.py` gera continua aceito no DEV
como é. A seção resume o relatório `independent-promotion-observation-dev`, esquema 1, que o
`independent-read-dev.yml` escreve com a operação de promoção e `observe_promotion`:

| Campo | Forma | De onde vem | A regra exige |
| --- | --- | --- | --- |
| `environment` | `DEV` ou `HOM` | `environment` do relatório | `DEV` |
| `release` | `r<run>-a<tentativa>` | `release_id` | o do registro |
| `source_sha` | texto | `source_sha` | o do registro |
| `operation` | `op-<ação>-r<run>-a<tentativa>` | `operation` | ação `promote` |
| `approval_binds_release` | booleano | a conferência `approval_binds_release` de `checks` | `true` |
| `reading.run`, `reading.attempt` | números em texto | o run e a tentativa da leitura (`collector.run`) | só a forma; são procedência |
| `reading.conclusion` | texto | `conclusion` do run da leitura, na API de Actions | `success` |
| `reading.exit_code` | inteiro | `exit_code` | 0 |
| `reading.complete` | booleano | `collection.complete` | `true` |
| `reading.coherent` | booleano ou `null` | `collection.coherent` | `true` |
| `units[].unit` | unidade do catálogo | `promotion.units[].unit` | as unidades da release, uma entrada cada |
| `units[].outcome` | texto | `promotion.units[].outcome` | `PROMOTED` |
| `units[].effects` | texto | `promotion.units[].effects` | `CONFIRMED` |
| `units[].members.<membro>.candidate` | texto | `candidate_digest` do membro | o digest do registro |
| `units[].members.<membro>.stable` | texto ou `null` | `stable_digest` do membro | o digest do registro |
| `units[].members.<membro>.hold` | texto ou `null` | a causa do `hold` do membro, ou `null` | `null` |

O coletor desse documento não existe e não é desta entrega. O que o contrato pede dele: escrever os
campos como achou, sem reparar; não escrever documento se o relatório não for esse registro e esse
esquema, ou se o run não for o do `independent-read-dev.yml`, deste repositório, na `develop`, com o
id e a tentativa que o documento nomeia; e gravar em `sources` o SHA-256 de cada arquivo lido.

**O relatório, esquema 2.** Registro `approval-policy-report`, `schema_version` 2: o esquema 1 mais
`origin`, com o ambiente de origem, o ARN de quem leu o DEV e a aprovação do DEV lida (`approver` e
`approved_at`, ou `null`); mais `policy.dev_policies`; mais `evidence.dev_promotion`. Em
`provenance`, `caller_arn` é quem a composição do HOM observou, e é `null` enquanto o destino não foi
composto. No bloco `plan`, quando ele existe, `status` e `release_status` são sempre `null`, porque
nenhum `plan` roda, e `reasons` são os motivos do gate `PLAN`. A versão segue só o `--env`, qualquer
que seja o resultado. O relatório do DEV continua o de esquema 1, byte a byte.

**O registro e o que a promoção confere (interface com a #42).** O registro é o `approval` de
esquema 1 do §1, sem campo novo, na chave `v2/HOM/approvals/<repository_id>-<owner_id>/<release_id>.json`
do bucket de registros do HOM, create-once. Ele carrega `release` (`producer.repository`,
`producer.repository_id`, `producer.owner_id` e `release_id`), `environment` `HOM`, `approved_at` (o
`run_started_at` do run que aprova) e `approver`, que é
`policy:approval-HOM-1@<revisão de 40 hex do pacote>`. Os bytes são os da codificação canônica do §4.2
(chaves ordenadas, sem espaço, sem quebra de linha final). Com os valores sintéticos dos testes, que
conferem esta linha contra o que o comando grava:

```json
{"approved_at":"2026-10-19T11:59:00.000000Z","approver":"policy:approval-HOM-1@cccccccccccccccccccccccccccccccccccccccc","environment":"HOM","record":"approval","release":{"producer":{"owner_id":10,"repository":"factory/v1","repository_id":100},"release_id":"r100-a1"},"schema_version":1}
```

Com o registro, a promoção pode conferir, antes de copiar:

- **o emissor.** `approval_policy.parse_policy_approver(approver)` devolve o identificador e a
  revisão, ou `None` para qualquer outro aprovador. O identificador tem de ser o de
  `approval_policy.policy_for(Environment.HOM)` do pacote que a promoção roda;
- **a revisão.** São os 40 hexadecimais do build pinado que gravou. O registro **não** prova que
  essa revisão é da `develop`: decidir quais revisões são confiáveis é de quem lê;
- **a release de origem.** `release` é a referência da release do DEV: com os mesmos ids de produtor
  e o mesmo `release_id`, a chave do registro original é
  `v2/DEV/releases/<repository_id>-<owner_id>/<release_id>.json`, e o registro lido nela tem de ter a
  mesma referência;
- **o ambiente.** `environment` é `HOM`. Uma aprovação do DEV nunca serve de aprovação HOM: são
  chaves, ambientes e políticas diferentes.

O registro **não** carrega os digests nem o SHA-256 do registro original. O vínculo com os digests é
o do §4.4: a aprovação nomeia a release, e a release, create-once, com uma versão só na chave,
nomeia os digests. O relatório do run que aprovou tem `release.release_sha256`, os digests, a
aprovação do DEV lida e o SHA-256 do documento de evidências, mas é artifact do run, não registro.
Se a promoção precisar do SHA-256 do registro original dentro do registro de aprovação, isso é um
campo novo, logo um esquema 2 do `approval` (`release_codec.py`), que esta emenda não cria. Uma
aprovação HOM gravada por outro escritor faz o comando terminar com `ALREADY_APPROVED`, mostrando o
aprovador que achou, sem julgar e sem escrever: recusar um aprovador que não é o da política do HOM
é conferência da promoção.

**Saídas.** As do §3.1. 0: `APPROVED`, `ALREADY_APPROVED` ou `READY_FOR_VERIFIER`. 1: recusado por
um gate. 2: invocação, configuração, preflight de qualquer das duas composições, release sem
registro no DEV ou documento de evidências. 3: uma leitura ou o verificador não concluiu, ou o
read-back não confere. 70: defeito.

**Por que a prova do DEV chega assim.** O comando lê no DEV só o que precisa ser a fonte da verdade
no instante da aprovação: o registro original, que dá os digests; a aprovação do DEV, que diz quem
aprovou; e TRUST e SCAN, por digest. A promoção do DEV (recibos, eventos, estados e `stable` de todas
as unidades) chega pelo documento, resumida da leitura independente que a D51 já exige depois da
promoção e que lê exatamente esses objetos. As alternativas e por que não:

- **o comando ler ele mesmo recibos, eventos, estados e `stable` no DEV.** Repetiria dentro do
  aprovador as conferências da leitura independente e ampliaria o que ele lê com a role do DEV. O
  que ganharia é o estado do DEV no instante da aprovação; o que cobre um digest que deixou de
  servir depois da promoção é a quarentena, que o gate `PLAN` confere;
- **uma composição só, do HOM, lendo o DEV por uma porta ligada ao DEV.** São duas contas e duas
  roles (D57): uma composição tem um preflight e serve um ambiente (CL-09 §5). Duas composições, uma
  depois da outra, mantêm isso;
- **tudo pelo documento, inclusive o Release.** A fonte da verdade dos digests passaria a ser um
  arquivo;
- **duas invocações com um documento de decisão entre elas** (julgar com a role do DEV, gravar com a
  do HOM). Quem grava não julgaria: gravaria pela palavra de um arquivo.

**Tempo e concorrência (lição 6).** A listagem, a leitura do Release, a leitura das duas aprovações e
o verificador são observações em instantes diferentes, não um instantâneo. Entre a leitura da
aprovação HOM (passo 9) e a escrita (passo 13) outro escritor pode gravar: o create-once recusa a
segunda gravação de conteúdo diferente, o comando termina com saída 3 e não há aprovação parcial.
Uma repetição encontra a aprovação e não escreve. No DEV o comando lê só registros create-once e
imagens por digest: uma escrita gerenciada intercalada no DEV não troca o que ele lê, no máximo faz
uma leitura não concluir. O grupo de concorrência do destino HOM é do workflow, que não existe.

**O que não está provado e o que esta camada não cobre (lição 4).**

- Nenhuma execução HOM existe. Tudo aqui roda sobre portas de teste; nada foi lido nem gravado no HOM.
- As duas identidades no mesmo processo (um perfil por ambiente) nunca foram exercitadas.
- O documento de evidências é o que o chamador entrega. O comando confere a forma e os vínculos com
  o registro; não confere o download nem os runs.
- A prova da promoção é o que a leitura achou quando rodou. Um hold posterior no DEV, ou outra
  release promovida por cima, não aparece. Um hold que já existia na leitura a deixa incoerente, e
  ela recusa.
- Uma release cuja promoção no DEV se completou em duas operações (uma parcial e depois o resto) não
  tem uma leitura única com todas as unidades `PROMOTED`: a segunda operação relata a unidade já
  corrente como `REFUSED`. Para essa unidade a leitura confere o estado contra o que a operação tinha
  observado, não contra a release, e o relatório traz só o hash do motivo. A regra recusa essa
  release. Aceitar mais de uma leitura é decisão que esta emenda não toma.
- O comando lê o objeto corrente do registro, não uma versão por id. A listagem exige uma versão por
  chave; listagem e leitura são duas observações.
- A revisão no `approver` da aprovação do DEV não é comparada com nada: basta a forma e a política.
- Os motivos de bloqueio que dependem do estado do HOM não são julgados na aprovação.
- TRUST e SCAN valem para o digest, no instante da aprovação, lido no registry do DEV. A promoção
  HOM tem as próprias conferências, na origem e no destino (#42).
- TRUST e SCAN são os do verificador do DEV: a identidade de assinatura aceita, a política de scan
  (DEC-23, com as exceções do DEV) e o confinamento são os do DEV (CL-14). A CL-14 deixa o
  verificador do HOM pendente (decisão D-1), e a DEC-23 não decide o HOM. Se o HOM vier a ter
  política de scan própria, esta aprovação não a aplica.
- Sem a pré-busca dos layouts (opção B), o verificador não conclui e nenhuma aprovação é gravada,
  como no §3.1.

**Parada: a composição do HOM.** O `compose` recusa uma invocação do HOM por código, não por
configuração: o backend padrão de registry serve só o DEV (CL-13 §1.3;
`src/distroless_factory/composition.py`, passo 4), e sem ele a composição termina em "AWS mode cannot
be composed yet: no backend for registry (CL-13)", antes de qualquer sessão. A aprovação HOM não usa
o registry do HOM, mas só alcança o adapter de registros do HOM pelo `compose`. Enquanto isso não
mudar, com a política de promoção do HOM ligada o comando terminaria com saída 2 no passo 8, sem
escrever. Com ela desligada, que é o estado de hoje, ele recusa no passo 7 e não chega lá. Os dois
comportamentos estão em teste. Dar ao HOM uma composição é de quem tiver a promoção HOM e o
registry do HOM (#42 e a extensão da CL-13), fora desta emenda.

## 4. Releases com várias unidades (emenda F-0, #116, 2026-11-13)

Contrato para a F-1 (#117: registro e aprovação) e para a F-2 (lote de build e assinatura). Nada deste
parágrafo está implementado na base. O recorte DEV do lote (build, scan, publicação e assinatura por
unidade) está em `build-scan-publish-dev-roteiro.md` §7. O resultado da promoção parcial no atestado
(Q-3 (b1)) é da emenda do §10.6 da CL-09, que não está neste documento.

### 4.1 O que vale na base e a lacuna até o R2

- **Uma unidade por release, em toda a cadeia.** `build-scan-publish-dev`, `sign-dev` e
  `release-register-dev` aceitam qualquer unidade do catálogo, mas uma por disparo (entrada `unit`).
  O `approve` aceita qualquer unidade (#129), mas recusa uma release com mais de uma
  (`src/distroless_factory/cli.py:813-815`). O codec grava e lê só registros de uma unidade, com
  `schema_version` 1 (`src/distroless_factory/adapters/release_codec.py:100`, `:112-113`, `:118-119`).
- **Registros já gravados.** Todo registro de release já gravado em DEV é de esquema 1 e de uma
  unidade, porque é a única forma que o codec da base grava. Este contrato não diz quantos são:
  depende das cadeias já executadas.
- **Seleção do plano.** O plano mantém um vencedor elegível por produtor e ambiente
  (`src/distroless_factory/lifecycle/rules.py:236-262`). Com uma release por unidade, uma operação de
  `promote` promove a release de uma unidade só. As outras releases elegíveis do mesmo produtor ficam
  `NOT_SELECTED`, ou `NOT_REQUESTED` quando a release é pinada (`rules.py:118-119`).

**A lacuna.** O R2 pede "uma release com várias unidades": a falha local da Python isolada e a Go
promovida na mesma operação (`docs/engineering/roadmap-v2.md:19`). A cadeia já aceita qualquer unidade,
uma por release, e isso **não satisfaz o R2**. Ela nunca põe duas unidades na mesma release, na mesma
aprovação e na mesma operação. Por isso o isolamento por unidade dentro de uma release, que o
`evaluate` já faz em DEV (`rules.py:198-211`), nunca roda com mais de uma unidade. Para fechar a
lacuna faltam:
- este §4;
- a F-1 (registro e aprovação);
- a F-2 (lote de build e assinatura);
- a F-3 (resultado parcial no atestado).

### 4.2 Forma do registro e regra de versão (L-01)

**Mecanismo comum, que não muda.** Três peças sustentam o registro:
- a codificação canônica (`src/distroless_factory/adapters/json_records.py:72-75`): chaves ordenadas,
  separadores sem espaço, ASCII e nenhuma quebra de linha final;
- a decodificação que exige a ida e volta byte a byte (`json_records.py:90-104`);
- o create-once com comparação de bytes (`src/distroless_factory/adapters/s3_releases.py:312-365`).
  Um documento existente igual é `ALREADY_PRESENT`; um documento diferente é `RecordConflict`.

**Regra de versão (decisão (a-i) do Owner, 2026-11-13).** O número de unidades decide o esquema.
Registros antigos não são convertidos, e não há regra de migração implícita: um registro gravado fica
com os bytes que tem.

| Unidades da release | `schema_version` | Campos de topo | Bytes esperados |
| --- | --- | --- | --- |
| 1 | 1 | `images`, `provenance`, `record`, `ref`, `schema_version`, `source_sha`, `unit` | exatamente os de hoje (§1). Fixados por `FIRST_SHA256` em `tests/contracts/test_release_register_workflow.py:291` e pelos vetores da caracterização monounidade da #117 |
| 2 ou mais | 2 | `images`, `provenance`, `record`, `ref`, `schema_version`, `source_sha`, `units` | a codificação canônica do objeto descrito abaixo |
| 0 | — | — | não existe: uma seleção vazia é recusada antes de virar `Release` (`src/distroless_factory/catalog/units.py:64-67`) |

O esquema 2:
- `units` é a lista dos `unit_id`, na ordem canônica do catálogo (`units.py:17-23`), igual a
  `Release.units` (`src/distroless_factory/lifecycle/model.py:131-134`), com duas ou mais entradas;
- `images` segue a regra do esquema 1: uma imagem por membro de cada unidade, na ordem canônica dos
  artefatos (`model.py:124-126`), todas com o mesmo stamp e a mesma release;
- `provenance` traz `source_run`, `source_attempt`, `build_evidence` e `scan_evidence` como no
  esquema 1, porque um run de build produz um conjunto de artifacts. A referência única `signature`
  dá lugar a `signatures` (§4.3);
- o esquema 2 não tem `unit` nem `signature`.

**A leitura é total.** Cada forma de documento tem um destino:
- esquema 1 com uma unidade igual à cobertura dos membros: lido como hoje;
- esquema 1 com outra unidade ou com mais de uma: recusado, como hoje;
- esquema 2 com menos de duas unidades: recusado. Assim cada `Release` tem uma só representação, e a
  ida e volta byte a byte continua valendo;
- esquema 2 com `units` diferente das unidades cobertas pelos membros, ou fora da ordem canônica:
  recusado;
- esquema 2 com chaves de `signatures` diferentes de `units`, ou com a forma do §4.3 violada: recusado;
- qualquer outro `schema_version`: recusado (`RecordIntegrityError`);
- um conjunto de campos de topo diferente do da tabela, nos dois esquemas: recusado, como o leitor de
  hoje já faz por conjunto fixo (`release_codec.py:41`, `:110`).

**Consequências.**
- **Registro antigo:** continua válido, porque o leitor do esquema 1 não muda.
- **Regravação idêntica de um registro antigo:** uma release de uma unidade volta a ser codificada no
  esquema 1, com os mesmos bytes, e o create-once devolve `ALREADY_PRESENT`.
- **SHA-256 da aprovação:** o `release_sha256` que o `approve` grava na evidência recodifica o registro
  relido (`cli.py:845-846`). Com uma representação por release, ele continua igual ao SHA-256 dos
  bytes guardados.

**Ordem de implantação (lição 6).** O `plan` lê todos os registros do produtor
(`src/distroless_factory/lifecycle/usecases.py:247-250`). Um registro que não decodifica derruba todo
plano, não só o daquela release.
- **Regra:** nenhum registro de esquema 2 é gravado antes de toda leitura do bucket DEV usar uma CLI
  que lê o esquema 2.
- **Mecanismo:** cada workflow instala a CLI pinada no commit do disparo (CL-17 §5), e leitor e
  escritor do esquema 2 entram juntos na F-1. O commit do disparo nem sempre é o head do `develop`:
  - o `approve-dev` exige `refs/heads/develop` (`.github/workflows/approve-dev.yml:125`);
  - o `release-register-dev` aceita qualquer `refs/heads/*` cujo head seja o `sha` do disparo
    (`release-register-dev.yml:123-125`). Só o run de build de origem tem de ser do `develop` (§2,
    passo 2).
- **O que não cobre:** uma CLI anterior à F-1, rodada fora dos workflows ou disparada de uma branch
  antiga, falha fechada no plano inteiro com `RecordIntegrityError`. Um `register-release` disparado
  de uma branch antiga recusa a release de várias unidades na codificação, sem escrever.

**Alternativa (ii), não escolhida.** Na (ii), todo registro novo iria no esquema 2, mesmo com uma
unidade, e o leitor aceitaria os dois esquemas. Fica registrada pelo que exigiria:
1. Uma regra para a regravação de um registro antigo. O escritor codificaria a mesma release no
   esquema 2, com outros bytes, e o create-once daria `RecordConflict` (`s3_releases.py:361-365`). O
   escritor teria de ler antes e repetir o esquema guardado.
2. Um portador que lembre o esquema lido. Sem isso, o `release_sha256` do `approve` deixaria de ser o
   SHA-256 dos bytes guardados para um registro de esquema 1.
3. Duas representações válidas para uma release de uma unidade. Os vetores de hoje seguiriam valendo
   para os registros antigos, mas uma release nova de uma unidade teria outros bytes.

O Owner escolheu a (i).

### 4.3 Referência de assinatura por unidade (L-05)

**Vigente.** O registro tem uma referência `signature`, texto ASCII de uma linha que vem do disparo
do `release-register-dev` (`release_codec.py:91`; `.github/workflows/release-register-dev.yml:29-30`,
`:69-70`).
- O invólucro exige que ela exista e tenha a forma. Ele não confere o run do `sign-dev` que ela nomeia.
- Nenhum leitor do lifecycle usa essa referência. Quem decide a assinatura é o gate `TRUST` da
  promoção, que verifica cada digest no registry (CL-14), não o registro.

**O que a referência afirma, nos dois esquemas.** Afirma o run do `sign-dev` que o executor nomeou,
ao registrar, para aquela unidade. Não afirma que a assinatura existe, que é válida ou que é da
identidade aceita: isso é do `TRUST`, no momento da promoção.

**Esquema 2 (decisão (b1) do Owner, 2026-11-13).** `provenance.signatures` é um objeto com
exatamente uma chave por unidade de `units`. Cada valor é um destes dois:
- **Referência:** o run do `sign-dev` que assinou aquela unidade, com a mesma forma de `signature`
  (`release_codec.py:38`). Duas unidades podem apontar para o mesmo run, se a F-2 assinar várias num
  run só.
- **`null`:** nenhum run de assinatura foi nomeado para aquela unidade ao registrar.
  - O `null` não afirma que a imagem não tem assinatura. Afirma só que o registro não nomeia uma.
  - Uma assinatura posta depois do registro, como na Q-7 (b), não muda o registro, que é
    create-once. O `TRUST` a vê na promoção.
  - O `null` não concede nem tira `TRUST`: a promoção continua sujeita à verificação de confiança
    de cada digest.

**Uma referência vale só para a sua unidade.** A referência de uma unidade não é prova de
assinatura de nenhuma outra, nem quando duas unidades apontam para o mesmo run. Nenhum leitor deriva
de uma referência a assinatura de outra unidade.

**Pelo menos uma referência não nula.** Um `signatures` com todos os valores `null` é recusado na
codificação e na leitura. A razão é manter a regra de hoje: o registro de uma unidade é recusado sem
referência (§1). No lote do R2 a exigência fica assim:
- **sob A-1:** a referência não nula é a da `go1-26`. Se ela também faltar, o registro é recusado;
- **sob A-2:** as duas unidades têm referência.

**Como a regra fica sob cada alternativa da Q-2 (decisão vigente A-1, condicionada aos ensaios E-1 e
E-2).**
- **A-1:** a `go1-26` leva a referência do run que a assinou, e a `python3-14` leva `null`. A omissão
  continua declarada na autorização da janela; o registro não substitui essa declaração.
- **A-2:** as duas unidades levam referência, e nenhum `null` aparece. A regra não muda.
- **Esquema 1:** não muda, e não admite `null`.

**O que não cobre.** O registro não prova que a referência aponta para um run de assinatura
concluído sobre aqueles digests. A F-1 pode acrescentar essa conferência ao invólucro, lendo a
evidência de assinatura do run nomeado. Se não acrescentar, a referência continua sendo um ponteiro
declarado, como é hoje.

**Alternativas não escolhidas para (b).**
- **(b2)** Omitir de `signatures` a unidade não assinada. A ausência fica implícita e se confunde com
  um erro do escritor.
- **(b3)** Manter um `signature` da release inteira e acrescentar a lista das unidades não assinadas.
  A referência única continua sugerindo uma assinatura da release inteira, que é o problema da L-05.
- **(b4)** Recusar registrar uma release com unidade não assinada. Só funciona sob a A-2; sob a A-1,
  que é a decisão vigente, impede o R2.

### 4.4 Aprovação ligada aos digests de todos os membros (L-02)

**Nota de 2026-11-23 (#219, fatia 1b-2).** O mecanismo A foi retirado (§3). Os parágrafos abaixo sobre a regra
do `approve`, o workflow `approve-dev.yml` e o vínculo da conta ficam como registro da F-1. O que vale hoje: o
registro de aprovação é o mesmo (esquema 1, mesmos campos) e a aprovação é da release, sem aprovação parcial. A
via por política (§3.1) liga a aprovação aos digests de todos os membros de outro jeito: TRUST e SCAN são
verificados por membro, no digest do registro, e o consumer smoke de cada unidade tem de ter consumido os digests
do registro. Do "Vínculo" abaixo continua valendo a primeira frase: a aprovação nomeia a release, e a release
nomeia os digests. A evidência do run que ele descreve em seguida é a do mecanismo A; a da via por política é o
relatório `approval-policy-report` (§3.1, "Saídas").

O mecanismo A continua (§3). O registro de aprovação não muda: mesmo esquema 1 e mesmos campos
(`release_codec.py:44`, `:144-154`), para release de uma ou de várias unidades. A aprovação é da
release, não da unidade (`model.py:144-158`). Não existe aprovação parcial.

**Regra do `approve` para uma release de várias unidades (F-1).** Antes de qualquer escrita, o
`approve` relê o Release pelo identificador exato. Ele exige um `--member-digest NOME=sha256:<64 hex>`
para cada membro de cada unidade da release registrada. Os membros esperados vêm do registro relido,
conferido contra o catálogo do binário instalado, nunca do disparo.

Ele recusa com saída 2 (`INVALID_INVOCATION`), sem escrever nada, nestes casos:
- release inexistente;
- release que não é feita de unidades do catálogo;
- membros registrados diferentes dos que o catálogo dá às unidades;
- digest faltando, nome que não é membro ou nome repetido;
- digest diferente do registrado, o que inclui digests trocados entre membros.

`--go-digest`/`--go-dev-digest` continuam valendo só para a release cujas unidades são exatamente
`[go1-26]`.

**Workflow `approve-dev.yml` (F-1).** Hoje o passo 3 confere os nomes do disparo contra os membros de
uma unidade (`.github/workflows/approve-dev.yml:18-19`, `:194`). Com a F-1, ele passa a conferir que
os nomes formam unidades completas do catálogo. O `approve` então confere a igualdade exata com a
release registrada.

**Vínculo.** A aprovação nomeia a release. A release, create-once e imutável, nomeia os digests. A
evidência do run grava o digest de cada membro e o SHA-256 dos bytes do Release relido (§3).

**O que não cobre.**
- O registro de aprovação não carrega os digests: quem tem só a aprovação precisa reler o Release.
- Que o Release não muda depois da aprovação é garantia do create-once (§1), não desta camada.
- O mecanismo A vincula a conta, não a pessoa (§3).

### 4.5 Formas de ausência

| Ausência | Onde é detectada | Efeito | O que não cobre |
| --- | --- | --- | --- |
| Unidade sem assinatura nomeada | registro: `null` em `signatures` (esquema 2); o esquema 1 recusa | o registro é gravado; a promoção decide pelo `TRUST` | a classificação real do cosign sobre um layout sem assinatura (`FAILED` ou indeterminada) não foi reproduzida (L-09, ensaio E-1, aberto). Se for indeterminada, a tentativa termina sem promover nenhuma unidade |
| Unidade sem evidência de publicação | `release-register-dev`, passo 3 (§2): exatamente um arquivo por membro de todas as unidades (`release-register-dev.yml:268-282`) | o job para antes de qualquer token; nenhum registro | — |
| Membro ausente do ECR | `release-register-dev`, passo 4: `BatchGetImage` por digest (`release-register-dev.yml:443-468`) | o job para antes de qualquer escrita; nenhum registro | a ausência depois do registro é da promoção (gates e read-back, CL-05 e CL-14); este contrato não muda a classificação dela |
| Run de build não concluído com `success` | `release-register-dev`, passo 2 (`release-register-dev.yml:157-158`) | nenhum registro, mesmo com membros já publicados | — |
| Registro ausente | `approve`: recusa com saída 2. `plan` com a release pinada: `BLOCKED`, e o `promote` sai com 1 (CL-09 §8.2) | nada é escrito | — |
| Aprovação ausente | `plan`: `APPROVAL_MISSING`, motivo global (`rules.py:27-30`, `:124-125`) que bloqueia a release inteira | nenhuma unidade é promovida | — |
| Unidade da release fora da política | `OUTSIDE_POLICY_SCOPE`, motivo global (`rules.py:122-123`): a política nunca autoriza uma visão aparada da release | a release inteira fica bloqueada | a política de DEV é a de `policies/promotion/DEV.json`, que este contrato não muda |

**Nota de 2026-11-23 (#219, fatia 1b-2).** Na linha "Registro ausente", o `approve` foi retirado (§3). Quem
grava a aprovação hoje, o `approve-by-policy`, também recusa com saída 2 uma release sem registro, sem escrever
(§3.1, passo 4).

### 4.6 HOM, recovery e vínculo de ambiente

- **Só DEV.** HOM não tem escritor de registros (CL-10 §4.9, PR-2). Em HOM a decisão é global: uma
  release de várias unidades nunca ganha seleção parcial (`rules.py:195-197`). Este §4 não muda isso.
  **Emenda de 2026-11-22 (#233, Parte B):** o HOM passa a ter um escritor contratado, o da aprovação
  por política (§3.2), que grava só `v2/HOM/approvals/…`. O registro de Release do HOM e a cópia são da
  promoção DEV → HOM (#42). A decisão global não muda: a aprovação HOM é da release inteira, e a prova
  de uma promoção parcial no DEV a recusa.
- **Recovery:** não muda.
- **Ambiente (lição 8):** toda leitura e escrita deste §4 passa pelo adapter vinculado a DEV (§1), e
  as chaves continuam `v2/DEV/releases/…` e `v2/DEV/approvals/…`. O registro não grava o ambiente: o
  vínculo é a chave e o adapter.

### 4.7 Matriz de compatibilidade

| Caso | Base | Depois da F-1 |
| --- | --- | --- |
| Ler um registro antigo de esquema 1 | lê | lê, sem mudança |
| Regravar idêntico um registro antigo | `ALREADY_PRESENT` | `ALREADY_PRESENT`, com os mesmos bytes; nenhum registro é convertido |
| Gravar uma release nova de uma unidade | esquema 1 | esquema 1, com os bytes de hoje |
| Gravar uma release de duas ou mais unidades | recusada na codificação | esquema 2 |
| Ler um registro de esquema 2 | `RecordIntegrityError`, que derruba todo plano | lê |
| `approve` de uma release de uma unidade | aceita, com os digests da unidade | sem mudança |
| `approve` de uma release de duas ou mais unidades | recusada com saída 2 | aceita, com os digests de todos os membros |
| Registro de aprovação | esquema 1 | esquema 1, sem mudança |

**Nota de 2026-11-23 (#219, fatia 1b-2).** As duas linhas do `approve` ficam como registro da F-1: o subcomando
foi retirado (§3). A aprovação por política (§3.1) aprova uma release de uma ou de várias unidades, inteira. As
outras linhas não mudam, e um registro de aprovação gravado pelo `approve` continua sendo lido como está.

### 4.8 Critérios verificáveis para a F-1 (#117)

1. **Compatibilidade.** Os bytes de hoje de um registro de uma unidade decodificam e recodificam
   idênticos. Isso vale para `FIRST_SHA256` e para os vetores da caracterização monounidade da #117.
   Sobre o modelo S3, a regravação dá `ALREADY_PRESENT`. Nenhum caminho da F-1 grava de novo, com
   outros bytes, um registro existente.
2. **Duas unidades.** Uma release com `go1-26` e `python3-14` (quatro membros) é codificada no
   esquema 2, gravada create-once e relida byte a byte pelo adapter sobre o modelo S3. A segunda
   gravação idêntica dá `ALREADY_PRESENT`; uma divergente dá `RecordConflict`.
3. **Recusas na leitura e na codificação.** Esquema 2 com uma unidade; esquema 1 com duas; `units`
   fora da ordem canônica ou diferente da cobertura dos membros; `signatures` com chave faltando ou
   sobrando, ou com todos os valores nulos; `signature` ou `unit` no esquema 2; `schema_version` 3.
4. **`approve`.** Ele recusa, antes de escrever, cada uma destas bordas:
   - digest faltando;
   - digest sobrando;
   - nome repetido;
   - digests trocados entre membros;
   - um digest divergente;
   - release inexistente;
   - os apelidos da `go1-26` numa release de duas unidades.

   Sobre o modelo, ele grava a aprovação de esquema 1 de uma release de duas unidades, com os quatro
   digests na evidência.
5. **Plano.** `plan_promotion`, sobre `S3ReleaseRecords` e o modelo S3, com os arquivos de
   `policies/`, lê no mesmo plano a release de duas unidades e um registro antigo de esquema 1 do
   mesmo produtor.
6. **Relatório.** O relatório do `register-release` mostra todas as unidades; hoje mostra só a
   primeira (`cli.py:793`).
7. **Mutantes.** Um por regra, cada um morto por um teste:
   - aceitar esquema 2 com uma unidade;
   - aceitar esquema 1 com duas;
   - aceitar chave faltando em `signatures`;
   - aceitar todos os valores nulos;
   - trocar a ordem de `units`;
   - o `approve` aceitar digest faltando.
8. **Nenhum leitor novo da referência.** Nenhum leitor do lifecycle passa a tratar `signatures` como
   prova de assinatura, nem a referência de uma unidade como prova de outra.
