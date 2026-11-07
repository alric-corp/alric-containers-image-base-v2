# Registros de release DEV e invólucros de gravação (CL-12 recorte DEV)

| Informação | Valor |
| --- | --- |
| Escopo | O recorte DEV da CL-12: os registros create-once de Release e de aprovação sobre as portas e modelos V2, e os invólucros de workflow que os gravam. O contrato CL-12 completo não é deste documento. |
| Base | `ceee979ed85518397260732a5690f1f724317702` (develop) |
| Decisão do Owner | 2026-11-07: implementar o menor caminho DEV para `ReleaseRecords` usando as portas e modelos V2 existentes; registro create-once, relido depois da escrita; aprovação ligada à identidade do Owner e ao identificador exato da release; sem segundo mecanismo de registro; sem mudar a V1. |

Precedência: contratos > acordo > AGENTS.md > brief. Este documento descreve o que já está
implementado e verificado nesta branch; cada garantia nomeia o mecanismo e o que ele não cobre.

## 1. Os dois registros e o layout

O adapter `S3ReleaseRecords` (`src/distroless_factory/adapters/s3_releases.py`) grava, no bucket
de registros DEV, dois registros create-once (`If-None-Match: *`) relidos depois da escrita:

- **Release**: `v2/<ENV>/releases/<repository_id>-<owner_id>/<release_id>.json`. Carrega o
  `Release` puro (a unidade canônica única, os membros, seus digests, o commit de origem) e a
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
(aplicada em DEV em 2026-11-07). A permissão `RecordsWrite` da inline da role recebe os dois
prefixos pelo executor/Owner (`delta-iam-release.md`).

**O que o create-once cobre e o que não cobre.** Mecanismo: `put_if_absent` mais um read-back que
prova os bytes gravados iguais ao pedido; uma segunda gravação de conteúdo diferente é recusada
(`RecordConflict`). Não cobre exclusão de escritores concorrentes fora da garantia do S3: a
imutabilidade vem da condição `If-None-Match` do destino e do versionamento `Enabled`, não de um
lock desta camada.

## 2. Invólucro de gravação do Release (executor)

Workflow `.github/workflows/release-register-dev.yml`, `workflow_dispatch`, disparado pelo
executor. Sem agendamento recorrente. Em ordem, uma invocação por vez:

1. Confere os inputs: SHA autorizado (= head do branch), release `r<run>-a<attempt>` igual a
   `r<source_run>-a<source_attempt>`, os dois digests `sha256:<64 hex>`, o stamp `DDMMAA-HHMM` e as
   três referências de evidência single-line ASCII não vazias (recusa se faltar alguma).
2. **Relê no ECR os dois digests dos membros, por digest** (`BatchGetImage`), e confere que o
   manifesto retornado tem SHA-256 igual ao digest pedido. Sem rebuild, sem promoção. Qualquer
   digest ausente ou divergente para o job antes de qualquer escrita (lição 5: ler é diferente de
   gravar).
3. Monta o registro a partir dos inputs e dos digests confirmados; nenhum campo é inferido.
4. `distroless-factory register-release` grava o Release create-once e o relê; o subcomando
   recusa (exit != 0) se o read-back não bater com o registrado.

O subcomando `register-release` (`src/distroless_factory/cli.py`) compõe um caminho **só de
registros**: configuração, ambiente, preflight MATCH e o transporte de registros, reusando as
primitivas de `composition` (`load_configuration`, `judge_identity`, os drivers `sts`/`s3`). Ele
não constrói os backends de registry nem de verificador, que a gravação de registros não usa, e
não altera `composition.py`. O preflight vincula a escrita ao ambiente (lição 8): a identidade da
sessão precisa ser a role configurada da conta do ambiente, ou a chamada recusa antes de gravar.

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
3. Instala a CLI pinada (CL-17 §5) e compõe o caminho só de registros.
4. `distroless-factory approve` relê o Release pelo identificador exato e **recusa, antes de
   escrever**, se ele não existir, se a unidade não for `go1-26`, se os membros não forem
   exatamente `go1-26` e `go1-26-dev`, ou se algum digest diferir dos dois digests digitados
   (`--go-digest`/`--go-dev-digest`). Só então grava a aprovação create-once, ligada à release e ao
   aprovador (`login:actor_id`), e a relê.

**Vínculo (manifestação explícita, lição 4).** O registro de aprovação mantém os campos da CL-12
(schema inalterado). A evidência do run — step summary e o relatório enviado — registra a release,
os dois digests, o **SHA-256 dos bytes do Release relido**, o actor id e o login do Owner. O digest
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
