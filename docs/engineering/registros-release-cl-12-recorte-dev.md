# Registros de release DEV e invólucros de gravação (CL-12 recorte DEV)

| Informação | Valor |
| --- | --- |
| Escopo | O recorte DEV da CL-12: os registros create-once de Release e de aprovação sobre as portas e modelos V2, e os invólucros de workflow que os gravam. O contrato CL-12 completo não é deste documento. |
| Base | `ceee979ed85518397260732a5690f1f724317702` (develop) |
| Decisão do Owner | 2026-11-07: implementar o menor caminho DEV para `ReleaseRecords` usando as portas e modelos V2 existentes; registro create-once, relido depois da escrita; aprovação ligada à identidade do Owner e ao identificador exato da release; sem segundo mecanismo de registro; sem mudar a V1. |
| Emenda F-0 (#116), 2026-11-13 | §4: releases com várias unidades, contrato para a F-1 (#117) e a F-2. Base `c0a0bf0a1cd058e235c83775ce5423c9a38f9976`. Decisões: Q-1 B1, Q-3 (b1) e Q-5 (b) (OWNER_DECISION 6771537297, #112); exceção para o desenvolvimento offline da F-0 e da F-1 (OWNER_DECISION 6844154595, #116); escolhas (a-i) e (b1) do Owner em 2026-11-13, em resposta à pergunta 6855989258 (#116). |

Precedência: contratos > acordo > AGENTS.md > brief. Os §1 a §3 descrevem o que já está
implementado e verificado; cada garantia nomeia o mecanismo e o que ele não cobre. O §4 (emenda F-0)
é contrato ainda **não implementado**: cada regra dele separa o que vale na base do que fica
contratado. As duas escolhas que eram do Owner, a convivência dos registros (§4.2) e a assinatura por
unidade (§4.3), foram decididas em 2026-11-13.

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
create-once e vale a primeira. Nada desta emenda vale para o HOM (ver "Ambiente", abaixo).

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

### 4.6 HOM, recovery e vínculo de ambiente

- **Só DEV.** HOM não tem escritor de registros (CL-10 §4.9, PR-2). Em HOM a decisão é global: uma
  release de várias unidades nunca ganha seleção parcial (`rules.py:195-197`). Este §4 não muda isso.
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
