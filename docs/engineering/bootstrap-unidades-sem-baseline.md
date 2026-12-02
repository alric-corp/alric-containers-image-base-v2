# Bootstrap das cinco unidades sem baseline (`go1-27`, `java25`, `nodejs22`, `nodejs26`, `python3-15`)

| Informação | Valor |
| --- | --- |
| Item | #52 (KI-37), reserva D da OP 1: #36, comentário 7355424600 |
| Base lida | `develop` `adb4b1d221dba73a465bc07c0900551c1c6bc00f`, em 2026-12-02 (releia o head antes de executar: ele anda) |
| Autor | Kiro Worker (branch `v2-436/kiro-bootstrap-unidades-sem-baseline`) |
| Consumidor | Codex B, para execução real, uma unidade por vez |
| O que este texto **não** faz | Não altera catálogo, baselines, workflows ou AWS. Não dispara run. Não decide política nem concede autorização de escrita: a janela e a autorização de cada etapa que escreve vêm da OP 1 e do Owner (#36, #179) |
| Fontes | `src/distroless_factory/catalog/units.py`, `infra/catalog/artifacts.json`, `pipeline/cycle-baselines.json`, `pipeline/cycle-schedule-structural.json`, `pipeline/route-origins.json`, `pipeline/route-origins-evidence.json`, `pipeline/frameworks/`, `tools/smoke/`, `pipeline/scripts/cycle_runner.py`, `pipeline/scripts/cycle_baseline_produce.py`, os workflows de `.github/workflows/`, `docs/technical/03-workflows.md` e `08-cadeia-dev.md`, `docs/engineering/contrato-ambiente-aws-cl-10.md`, e a matriz e as lacunas da leitura r101 (`out-r101-matriz`) |

## 1. O que cada unidade tem e o que falta

Quatro situações diferentes, que não se misturam. Os estados abaixo vêm de arquivos da `develop@adb4b1d2` e de runs
lidos por GET. Onde a coluna diz **não lido**, o estado depende de uma leitura da AWS que este texto não fez: o passo
B1 a faz.

| Unidade | Repositórios ECR (`image-base-X` e `-dev`) | Baseline | Candidata | Capacidade que falta | Bootstrap executável? |
| --- | --- | --- | --- | --- | --- |
| `go1-27` | **Ausentes** (D17; plano integrado na #276, apply nunca feito: #36, comentários 7301289126 e 7333152043) | Ausente | Pacote `go-1.27` no índice do Wolfi (§3, B0). Nenhuma recusa registrada | Nenhuma de código. Falta o ato do Owner (apply dos ECR) | Sim, depois do B2 |
| `nodejs26` | **Ausentes** (idem) | Ausente | `nodejs-26`, `npm` e `busybox` no índice. Nenhuma recusa registrada | Idem | Sim, depois do B2 |
| `python3-15` | **Ausentes** (idem) | Ausente | `python-3.15` e `py3.15-pip` no índice, versão `3.15.2_git20261127-r0` (instantâneo git, não uma tag de release: registre-o no relatório do build) | Idem | Sim, depois do B2 |
| `java25` | Usados na cadeia de 2026-11-11 (build `r43023239543-a1` publicou os dois membros). Existência hoje: **não lido** | Ausente | `openjdk-25` e `openjdk-25-jre` no índice. A release `r43023239543-a1` é o `stable` desde 2026-11-11 por fechamento excepcional do Owner (#124, 6800773562; inspeção 43073412782 `COMPLETE`), sem atestado automático: o `promote` 43024307652 falhou em `Verdict` (banco Java do Trivy) e o 43042729874 terminou com a unidade `PROMOTED` e falhou no `Closing read` ao pedir o token OIDC. Nenhum run de leitura independente dessa release. Em 2026-11-20 ela tinha 1 CRITICAL e 4 HIGH com correção instalável (#124, 7032464166). Estado atual do `stable`: **não lido** | Nenhuma de código | Sim, com release **nova** (B5) e leitura prévia do `stable` (B1). Ver §5.4 |
| `nodejs22` | Existência **não lida**. O único build (run 43084296597, 2026-11-11) parou no scan e não publicou | Ausente | **Recusada.** Os quatro artefatos Node22 seguem `REJECT` (#124, 6966304627). D46 em HOLD por regressões reais (2 regressões e 11 correções sem prova, `evidencia-d46-nodejs22.md`). `pipeline/route-origins-evidence.json` declara `NO_REAL_RELEASE`. **Sem retry e sem exceção de CVE** | **Smoke não existe:** nenhum `tools/smoke/*/units` declara `nodejs22`, e `consumer_smoke_dev.py smoke-dir` recusa com "has no smoke". A rota alternativa (`image-base-nodejs-22`) está declarada em `route-origins.json` | **Não.** Ver §5: o que este texto entrega é a condição de reabertura, não passos de execução |

Leitura das colunas:

- **Repositório ausente** é problema de infraestrutura e vale para o catálogo inteiro, não só para as três unidades
  novas. O gate de destino `registry-repositories` (CL-13, em `src/distroless_factory/composition.py`) confere os 24
  repositórios do catálogo e recusa a aprovação de **qualquer** unidade enquanto um deles não existir. Foi o que
  parou a D54 de `nodejs24` em 2026-12-02: aprovação `REFUSED` na primeira invocação, por seis repositórios
  ausentes (#36, 7333152043). Por isso o B2 é pré-condição das cinco unidades, inclusive `java25`.
- **Baseline ausente** não é defeito. É o estado `NO_BASELINE` de `pipeline/cycle-schedule-structural.json`
  (`docs/technical/03-workflows.md` §3.13). O baseline só nasce da prova (B13) e entra por PR.
- **Candidata recusada** só vale para `nodejs22`. Reabrir é decisão do Owner, não é passo operacional.
- **Capacidade não implementada** nesta base: o smoke de `nodejs22`. Os transversais (HOM, recorrência ligada,
  resumo e detecção hospedados) não bloqueiam o bootstrap DEV e estão em `out-r101-matriz/LACUNAS.md`.

## 2. Regras de execução (valem para todos os passos)

1. **Uma unidade por vez, uma etapa por vez, uma tentativa por etapa.** A primeira falha para a unidade. Falha não
   autoriza repetir: um novo build é outra release (`r<run>-a<n>`), e só com autorização registrada da OP 1 na #36.
   O texto de origem é `08-cadeia-dev.md` §8.1 e o corte 3b do `cycle-dev.yml` (nenhuma causa autoriza reexecutar).
2. **Quem escreve o quê.** Escrita no ECR e no S3 só pelos workflows, com a role de pipeline deles. O executor só
   despacha e lê. O `terraform apply` é do Owner, com perfil nomeado (`AGENTS.md` §10). Ninguém altera IAM.
3. **Sem tentativa de contornar um bloqueio.** Um gate que recusa (scan, destino, trust) é o resultado. Não há
   exceção de CVE, não há rerun cego, não há edição de política (decisões do Owner na #36 e na #124).
4. **O `sha` é o head de `develop` no instante do disparo.** Cada workflow recusa outro valor
   (`sha is not the head of the dispatched branch`). Releia com `gh api` antes de cada dispatch.
5. **Nenhum literal sensível em comentário, relatório ou PR:** nada de conta, role, bucket ou ARN. Cite run, artifact e
   SHA-256.
6. **Todo comando `gh` abaixo usa as variáveis do §3.** Os runs da DEV competem pelo grupo de concorrência do
   destino; não despache outro run de escrita enquanto um está ativo (`gh run list --status in_progress`).

## 3. Variáveis do shell

```sh
REPO=alric-corp/alric-containers-image-base-v2
UNIT=go1-27            # uma das unidades do §1; nunca duas ao mesmo tempo
SHA=$(gh api "repos/${REPO}/branches/develop" --jq .commit.sha)
echo "$SHA"            # 40 hexadecimais; releia antes de cada dispatch
```

A CLI do mesmo commit está instalada conforme `docs/technical/05` e `08-cadeia-dev.md` §8.2 (a
`distroless-factory` do `SHA`). O `python3` dos comandos `python3 -I -B pipeline/scripts/...` tem de ser o do ambiente
em que esse pacote está instalado (o `-I` ignora o diretório corrente e o `PYTHONPATH`): num interpretador sem o
pacote, `consumer_smoke_dev.py` e `cycle_baseline_produce.py` falham com `ModuleNotFoundError`. Confira antes com
`python3 -c "import distroless_factory"`; se falhar, ative o ambiente (venv) com a instalação do `SHA`.

## 4. Procedimento comum (B0 a B15)

Cada passo traz: **ator**, **entrada**, **comando**, **saída esperada** e **parar quando**. Os passos B0 e B1 não
escrevem em lugar nenhum. B2 e B3 são a fase de repositórios (Owner). B5 a B12 são uma única cadeia, despachada por
um único `cycle-dev.yml`. B13 e B14 produzem o baseline fora da AWS.

### B0. Fixar a base e conferir a unidade (executor, sem AWS)

Entrada: `UNIT`, `SHA`.

```sh
distroless-factory units validate "$UNIT" "${UNIT}-dev" --format json
ls pipeline/frameworks/"$UNIT".yaml pipeline/frameworks/"${UNIT}-dev".yaml
python3 -I -B pipeline/scripts/consumer_smoke_dev.py smoke-dir --root tools/smoke --unit "$UNIT"
jq -e --arg u "$UNIT" '[.baselines[].unit] | index($u) == null' pipeline/cycle-baselines.json
jq -e --arg u "$UNIT" '[.pairs[] | select(.unit == $u and .code == "NO_BASELINE")] | length == 1' pipeline/cycle-schedule-structural.json
```

Saída esperada: a unidade e os dois membros no JSON; os dois YAML existem; `smoke-dir` imprime o nome da pasta de
smoke (`go1-27`, `nodejs26`, `python3-15` e `java`, para `java25`); `true` nos dois `jq` (sem baseline e com o par
`NO_BASELINE`).

Pacote no Wolfi (leitura pública, sem credencial; confira o pacote de cada membro, os nomes estão nos YAML):

```sh
curl -sSL -o /tmp/apkindex-$$.tgz https://packages.wolfi.dev/os/x86_64/APKINDEX.tar.gz
tar -xzOf /tmp/apkindex-$$.tgz APKINDEX | awk 'BEGIN{RS="";FS="\n"} {for(i=1;i<=NF;i++){if($i~/^P:/)p=substr($i,3);if($i~/^V:/)v=substr($i,3)} print p, v}' | grep -E "^(<pacote>) " | sort -V | tail -3
```

Saída esperada: cada pacote do membro aparece. Lido em 2026-12-02 (x86_64): `go-1.27 1.27.4-r0`, `nodejs-26 26.14.0-r0`,
`npm 12.0.2-r0`, `python-3.15 3.15.2_git20261127-r0`, `py3.15-pip 26.3-r0`, `openjdk-25` e `openjdk-25-jre`
`25.0.5.1-r3`, `busybox 1.38.0-r4`. O índice de `aarch64` não foi lido: o build usa as duas arquiteturas.

Parar quando: `units validate` recusa (`UNKNOWN_NAME`, `INCOMPLETE_UNIT`); falta YAML; `smoke-dir` recusa (é o caso
de `nodejs22`, ver §5); o baseline já existe (então não é bootstrap); um pacote não aparece no índice (o build
falharia em `nothing provides`).

### B1. Ler o estado do destino (executor, leitura AWS sob guarda)

Ator: executor autorizado. Workflow: `.github/workflows/aws-readonly-proof.yml`. A leitura é só leitura **por código e
por teste**, não por IAM: a role única pode escrever (decisão D-KI33-5 (a)); a guarda do botocore recusa qualquer
operação fora da lista antes de assinar.

```sh
gh workflow run aws-readonly-proof.yml --repo "$REPO" --ref develop \
  -f sha="$SHA" -f proof_start="<UTC YYYY-MM-DDTHH:MM:SSZ>" \
  -f window_start="<UTC>" -f window_end="<UTC>"
# proof_start <= window_start <= window_end, todos no formato acima
gh run list --repo "$REPO" --workflow aws-readonly-proof.yml --branch develop --limit 3 \
  --json databaseId,headSha,status,conclusion,createdAt
gh run watch <databaseId> --repo "$REPO" --exit-status
gh run download <databaseId> --repo "$REPO" -n "factory-v2-aws-readonly-proof-r<databaseId>-a1" -D ./evid-b1
```

Janela: o workflow só exige `proof_start <= window_start <= window_end`, mas lê também CloudTrail, Config e versões de
objetos dentro dela; uma janela curta que termine antes de agora e comece depois de `proof_start` é a escolha
conservadora. Não há regra no repositório que fixe a janela: use os valores de um run anterior de
`aws-readonly-proof.yml` em `success` como precedente (`gh run list --workflow aws-readonly-proof.yml --status success`
e leia as entradas do run) ou os que a OP 1 der, e registre-os. Outra sonda pode falhar fora dessa janela: isso é
resultado, não motivo para ampliar a janela até passar.

Saída esperada: o relatório (`probes`, com `identity_matched: true`) traz a sonda `registry-repositories` com a lista
de nomes `image-base-*` que existem e, por repositório, a sonda `registry-stable:<nome>` com os digests da tag `stable`.

Leia e registre, por unidade:

| Pergunta | Onde se lê | Consequência |
| --- | --- | --- |
| `image-base-<UNIT>` e `image-base-<UNIT>-dev` existem? | `registry-repositories` | Ausentes: B2 é obrigatório antes do B5. Presentes: segue |
| Os seis ausentes do D17 continuam ausentes? | idem | Enquanto algum dos 24 faltar, B10 recusa a aprovação de qualquer unidade |
| `stable` já aponta para algum digest? | `registry-stable:<nome>` | `java25`: se apontar, anote o digest (é o ponto de partida do B11). Unidades novas: deve estar vazio |

Parar quando: `identity_matched` falso, conta ou região inesperada, ou sonda `DENIED` na leitura de ECR. Nenhuma
mudança de IAM por esta via: a OP 1 e o Owner decidem (`AGENTS.md` §10).

### B2. Criar os seis repositórios ECR da DEV (Owner)

Aplica-se a `go1-27`, `nodejs26` e `python3-15`, que dividem **um único** apply (D17: seis repositórios, doze
recursos). Para `java25` e `nodejs22`, só se o B1 mostrar repositório ausente, e então é decisão nova, fora da D17.

Ator: **Owner**, com perfil nomeado e sessão administrativa própria. Autorização existente: a D17 (#211, 7007495389):
só os seis repositórios, plano revisado antes, read-back depois. O executor não roda `terraform plan` nem `apply`.

Passos do Owner (resumo do pacote da #36, 7333152043; o texto vence este resumo):

1. Plano salvo do root `infra/dev` e `terraform show -json <plano>`.
2. Conferir o plano sem credencial e sem rede:

```sh
python3 -I -B tools/infra_plan/verify_plan_increment.py --plan-json <plano.json> [--created <manifesto-revisado>]
```

   O manifesto padrão (`tools/infra_plan/plan-increment-d11.txt`) usa os endereços da política de ciclo de vida
   **sem** `[0]`. O verificador aceita o layout com `[0]` quando o manifesto traz `[0]`, e o layout tem de ser o do
   estado anterior. O `infra/dev/tests/expected/plan-addresses.txt` da `develop` já usa `[0]`. Releia o estado
   antes de escolher o manifesto: não presuma. **Não existe, no repositório, manifesto com `[0]`**: o único é o
   `plan-increment-d11.txt`, sem `[0]`. Se o estado já estiver migrado para `[0]`, o manifesto padrão falha na
   conferência do estado anterior. Nesse caso o Owner (ou quem revisa o plano) produz o `--created` como cópia do
   mesmo arquivo com `[0]` nas seis linhas de política de ciclo de vida (o `read_created` do verificador o aceita);
   isso não exige parada nem decisão nova, mas o manifesto usado é registrado e revisado junto com o plano.
3. Aplicar o plano exato **somente** se o verificador sair com 0 e o plano mostrar exatamente a criação dos doze
   endereços (por repositório, `aws_ecr_repository.this` e `aws_ecr_lifecycle_policy.this`), a mudança só do output
   `repositories` e nenhuma outra alteração, destruição ou substituição.

Saída esperada: o verificador imprime um documento com o resultado de cada checagem e sai com 0; o apply cria doze
recursos.

Parar quando: qualquer endereço fora da lista, `update`, `delete`, `replace`, migração junto, ou o verificador sair
diferente de 0. Nesse caso nada é aplicado e o caso volta ao Owner. Nada é criado à mão fora do Terraform.

### B3. Reler os repositórios depois do apply (executor, leitura AWS sob guarda)

Duas leituras, nesta ordem.

1. Repetir o B1 e conferir que os 24 `image-base-*` existem e que os seis novos não têm `stable`. **Esta leitura é a
   pré-condição do B5** das três unidades novas (é o mesmo gate `registry-repositories` que o B10 aplica).
2. Confirmação adicional, **não** pré-condição do B5: a leitura que o ciclo reconhece como prova do destino inteiro,
   `health-collect-dev.yml` no modo `registry-readback`. Pelo código, o artefato dela fecha o HOLD D17 da `nodejs24`
   (`d17_hold_status`); a aprovação das unidades novas depende do gate lido pelo `approve-policy-dev.yml`, não dela.
   Sem o `config_sha256` ela fica pendente para a OP 1, e isso não trava o B5. O workflow só aceita a janela admitida
   do HOLD D17 e a primeira tentativa:

```sh
gh workflow run health-collect-dev.yml --repo "$REPO" --ref develop \
  -f sha="$SHA" -f window="dev-v2-hold-r46795777125" \
  -f config_sha256="<sha256 da configuração dessa janela, fornecido pela OP 1>" -f mode=registry-readback
```

   O título do run é `DEV registry readback dev-v2-hold-r46795777125`. O `config_sha256` dessa janela não está no
   repositório: vem de quem registrou a janela (OP 1). Sem ele, não execute este item e peça; não invente.

Saída esperada: run em `success` na tentativa 1 e o artifact com `registry-readback.json`. Esse é o artefato que
`cycle_runner.py` (`d17_hold_status`) lê para fechar o HOLD da `nodejs24` (`CLOSED_AFTER_REMEDIATION`).

Parar quando: algum dos 24 repositórios falta (item 1); o run do item 2 não é a tentativa 1. Não repita o run para
"passar". A falta do `config_sha256` só deixa o item 2 pendente para a OP 1.

### B4. Pré-condições de identidade (executor, sem escrita)

Conferir, sem alterar nada:

- as três variáveis de repositório da DEV existem (os workflows falham antes de qualquer token se faltar uma;
  `build-scan-publish-dev-roteiro.md` §1);
- o B1 teve `identity_matched: true`;
- a role de pipeline concede as ações ECR de publicação nos repositórios `image-base-*` (CL-10 §4.7: ARN explícito
  por prefixo, sem `CreateRepository`). **Não presuma:** a primeira publicação de um repositório novo é a prova real
  (B6). Se a publicação falhar nomeando uma ação, é o caso de IAM e para na OP 1 e no Owner.

Parar quando: variável ausente, identidade divergente. Nada de IAM aqui.

### B5. Disparar a cadeia da unidade (executor)

Pré-requisitos: B0, B1 e B4 limpos; para as três unidades novas, B2 e o item 1 do B3 concluídos; autorização de escrita DEV desta
unidade registrada pela OP 1 (#36 ou #179). Um único workflow despacha, em ordem, build, assinatura, registro, smoke,
aprovação, promoção e leitura independente, e gera janela, `config_sha256` e id do ciclo
(`docs/technical/03-workflows.md` §3.12):

```sh
SHA=$(gh api "repos/${REPO}/branches/develop" --jq .commit.sha)
gh workflow run cycle-dev.yml --repo "$REPO" --ref develop -f sha="$SHA" -f units="$UNIT"
sleep 10
gh run list --repo "$REPO" --workflow cycle-dev.yml --branch develop --limit 3 \
  --json databaseId,displayTitle,headSha,status,conclusion,createdAt
```

O título é `cycle DEV <UNIT> at <SHA>`. Anote `CYCLE_RUN=<databaseId>`. Não passe `resume_run` nem `decision`: é um ciclo
novo e manual (o primeiro ciclo de uma unidade sem baseline é, por definição, um disparo manual:
`pipeline/cycle-schedule-structural.json`).

```sh
gh run watch "$CYCLE_RUN" --repo "$REPO" --exit-status
gh run download "$CYCLE_RUN" --repo "$REPO" -n "cycle-dev-record-r${CYCLE_RUN}-a1" -D ./evid-cycle
jq '{outcome, hold, units: .cycle.units}' ./evid-cycle/cycle-record.json
```

Os run ids dos estágios filhos vêm do registro do ciclo (`stages[].run_id`). Defina as variáveis uma vez, antes do B6:

```sh
jq -r '.stages[] | "\(.stage)\t\(.units|join(","))\t\(.run_id)\t\(.conclusion)"' ./evid-cycle/cycle-record.json
rid() { jq -r --arg s "$1" '[.stages[] | select(.stage == $s) | .run_id][0]' ./evid-cycle/cycle-record.json; }
RUN=$(rid build); SIGN_RUN=$(rid sign); REGISTER_RUN=$(rid register); SMOKE_RUN=$(rid consumer_smoke)
APPROVE_RUN=$(rid approve); PROMOTE_RUN=$(rid promote); READ_RUN=$(rid independent_read)
echo "$RUN $SIGN_RUN $REGISTER_RUN $SMOKE_RUN $APPROVE_RUN $PROMOTE_RUN $READ_RUN"
```

Como o ciclo tem uma só unidade, cada estágio tem uma só linha; `null` quer dizer que o estágio não foi despachado
(o ciclo parou antes). Confira cada id pelo título do run (`gh run view <id> --repo "$REPO" --json displayTitle`):

| Variável | Estágio | Título esperado do run |
| --- | --- | --- |
| `RUN` | `build` | `build-scan-publish DEV <UNIT> window dev-v2-cycle-r<CYCLE_RUN>` |
| `SIGN_RUN` | `sign` | `sign DEV <UNIT> build <RUN>` |
| `REGISTER_RUN` | `register` | `register DEV Release r<RUN>-a1` |
| `SMOKE_RUN` | `consumer_smoke` | `consumer smoke DEV <UNIT> r<RUN>-a1` |
| `APPROVE_RUN` | `approve` | `approve DEV Release r<RUN>-a1 by policy` |
| `PROMOTE_RUN` | `promote` | `promote DEV r<RUN>-a1 window <janela do ciclo>` |
| `READ_RUN` | `independent_read` | `independent DEV release r<RUN>-a1` |

Os títulos vêm dos `run-name` dos workflows; não foram vistos num ciclo real desta base. Se o título divergir, pare e
não use o id.

Saída esperada: `outcome` `COMPLETE`. `RUNNING` quer dizer que ainda está em execução. `HOLD` traz o estágio e o
código, e é o fim da unidade.

Parar quando: `HOLD` ou qualquer estágio sem `success`. **Não** use `resume_run` por conta própria: a retomada
(corte 3b) só vale com a causa entendida e autorizada pela OP 1 (`08-cadeia-dev.md` §8.1). O ciclo para na primeira
falha e nada depois é despachado.

Os passos B6 a B12 são o que o ciclo executa. Leia cada um nos artifacts e nos runs filhos, na ordem em que
aparecem, mesmo com o ciclo `COMPLETE`: o `COMPLETE` não prova o conteúdo de cada evidência.

### B6. Build, scan e publicação por digest (workflow `build-scan-publish-dev.yml`)

Entrada: dada pelo ciclo (`unit`, `sha`, janela `dev-v2-cycle-r<CYCLE_RUN>`, `publish=true`). Run filho com título
`build-scan-publish DEV <UNIT> window dev-v2-cycle-r<CYCLE_RUN>`; `RUN` é o `run_id` do estágio `build`, definido no B5.

```sh
gh run download "$RUN" --repo "$REPO" -n publish-evidence-1 -D ./evid-publish
for f in ./evid-publish/*.json; do
  jq -e '.read_back_matches == true and .image_tag_sent == false' "$f" >/dev/null && echo "ok $(basename "$f")"
done
gh run download "$RUN" --repo "$REPO" -n scan-evidence-1 -D ./evid-scan
gh run download "$RUN" --repo "$REPO" -n sbom-and-build-inputs-1 -D ./evid-sbom
```

Saída esperada: jobs `Build and scan the unit` e `Publish the unit by digest to DEV ECR` em `success`; `ok` para os
dois membros; em `scan-evidence-1`, `exit_code` do Trivy por arquitetura e a contagem por severidade. Anote
`published_digest` de cada membro.

Parar quando: o scan acusa achado (o job de build falha e a publicação fica `skipped`, como no run 43084296597 da
`nodejs22`); `nothing provides` no apko (pacote ausente no Wolfi); erro de ação ECR na publicação (B4); divergência de
read-back. Nada publicado se o build falhou. Os membros já publicados antes de uma falha no meio ficam por digest,
sem tag, e não viram release.

### B7. Assinatura (workflow `sign-dev.yml`, um run por unidade)

Entradas dadas pelo ciclo (`digests` do `publish-evidence`, `build_run`). Run filho `sign-dev`, `SIGN_RUN` (B5).

```sh
gh run download "$SIGN_RUN" --repo "$REPO" -n signing-evidence-1 -D ./evid-sign
```

Saída esperada: `success`; o passo `Probe the ECR referrers API ...` passa; `signing-evidence-1` existe.

Parar quando: a sonda de referrers recusa (antes de assinar) ou qualquer falha depois de assinar. Depois de assinar
há entradas públicas no Rekor; não há desfazer, e não se repete.

### B8. Registro da Release (workflow `release-register-dev.yml`)

Release `r${RUN}-a1`, `source_run=$RUN`, `source_attempt=1`, referências de build, scan e assinatura geradas pelo ciclo.
Run filho `REGISTER_RUN` (B5).

```sh
gh run download "$REGISTER_RUN" --repo "$REPO" -n "factory-v2-dev-register-reports-r${REGISTER_RUN}-a1" -D ./evid-register
```

Saída esperada: `success`; artifact `factory-v2-dev-register-reports-r<run>-a<n>` com a Release registrada e relida.
O registro é criação única no S3.

Parar quando: `release` diferente de `r<source_run>-a<source_attempt>`; o build não foi `success`; o número de
arquivos de `publish-evidence-<n>` não bate com os membros.

### B9. Consumer smoke por digest (workflow `consumer-smoke-dev.yml`)

Lê os digests do registro da Release (B8), puxa os dois membros em `linux/amd64` e `linux/arm64` nativos e roda o
smoke que `tools/smoke/<pasta>/units` declara (`go1-27`, `nodejs26`, `python3-15`; `java` para `java25`), sem rede.
Run filho `SMOKE_RUN` (B5).

```sh
gh run download "$SMOKE_RUN" --repo "$REPO" -n "factory-v2-dev-consumer-smoke-summary-r${SMOKE_RUN}-a1" -D ./evid-smoke
```

Saída esperada: `success` nos dois jobs de plataforma e no resumo, que diz `consumer smoke: PASSED`; artifact
`factory-v2-dev-consumer-smoke-summary-r<run>-a<n>`.

Parar quando: o resumo não é `PASSED`, falta o relatório de uma plataforma, ou o smoke da unidade não existe
(`nodejs22`). Sem smoke `PASSED` a aprovação recusa pelo gate `CONSUMER_SMOKE`.

### B10. Aprovação por política (workflow `approve-policy-dev.yml`)

Ninguém aprova à mão: a autorização são os gates (`08-cadeia-dev.md` passo 7). Duas invocações: a primeira só lê
(`READY_FOR_VERIFIER` ou recusa), a segunda escreve a aprovação depois de TRUST e SCAN em cada digest.

```sh
gh run download "$APPROVE_RUN" --repo "$REPO" -n "factory-v2-dev-approve-policy-reports-r${APPROVE_RUN}-a1" -D ./evid-approve
```

Saída esperada: `success` e decisão `APPROVED`; aprovador gravado `policy:approval-DEV-1@<commit do pacote>`.

Parar quando: `approve-by-policy --before-verifier ended with exit 1 (REFUSED)`. O relatório nomeia o gate:

- `DESTINATION` com `registry-repositories` `FAILED`: algum dos 24 repositórios falta. É o caso da D54. Volta ao B2
  e B3. Não é falha da unidade.
- `TRUST` ou `SCAN`: a imagem não passou. É resultado, não é para repetir.
- `CONSUMER_SMOKE`: volta ao B9.

### B11. Promoção a `stable` (workflow `promote-dev.yml`)

Saída esperada: `success`; o passo `Verdict` mostra `exit status 0, report checks 0` para `3-promote` e `4-close`, e
atestado `PROMOTED`.

```sh
gh run download "$PROMOTE_RUN" --repo "$REPO" -D ./evid-promote
find ./evid-promote -name 3-promote.json -exec jq '{outcome, exit_code, plan: .plan.status}' {} +
find ./evid-promote -name attestation.json -exec jq '.result' {} +
```

Saída esperada: `"outcome": "DONE"`, `"exit_code": 0`, `"PROMOTED"`.

Parar quando: `Verdict` com atestado `BLOCKED`; plano `BLOCKED` (`APPROVAL_MISSING`, `STABLE_DIVERGED`,
`WATERMARK_AHEAD`); `Indeterminate` do verificador; falha em `Closing read - reconcile --mode inspect` (a de
2026-11-11 da `java25`). Nunca com `resume=true` por conta própria.

### B12. Leitura independente do destino (workflow `independent-read-dev.yml`)

É o último estágio do ciclo e a única fonte do baseline. Run com título `independent DEV release r${RUN}-a1`
(`READ_RUN`, B5). Baixe o artifact como **zip** (`entry` do B13 exige o zip, e `gh run download` extrai uma pasta);
o id vem da listagem do run, e o SHA-256 do zip tem de ser o `digest` da listagem:

```sh
READ_ART="factory-v2-dev-independent-read-reports-r${READ_RUN}-a1"
READ_ID=$(gh api "repos/${REPO}/actions/runs/${READ_RUN}/artifacts" --jq ".artifacts[] | select(.name==\"${READ_ART}\") | .id")
gh api "repos/${REPO}/actions/artifacts/${READ_ID}/zip" > independent-read-reports.zip
gh api "repos/${REPO}/actions/runs/${READ_RUN}/artifacts" --jq ".artifacts[] | select(.name==\"${READ_ART}\") | .digest"
shasum -a 256 independent-read-reports.zip   # o mesmo valor que o digest acima
mkdir -p evid-read && unzip -o -q independent-read-reports.zip -d evid-read   # para ler o conteúdo
```

Saída esperada: relatório completo e coerente: a release, o commit de origem, os digests dos dois membros, o `stable`
da unidade igual a esses digests, e a leitura do registro create-once da Release (objeto e SHA-256). Os digests de
`published_digest` do B6 têm de ser iguais aos do relatório.

Parar quando: o relatório está incompleto, `stable` difere do digest da release, ou a leitura é de outra release. Sem
leitura válida não há baseline (D59: uma tag `stable` sozinha nunca basta).

A leitura independente já veio no ciclo. Uma leitura extra, fora do ciclo, é um run novo e só com autorização da OP 1.

### B13. Produzir a entrada de baseline, offline (executor, sem rede nem AWS)

Só depois do B12 válido. A ferramenta é `pipeline/scripts/cycle_baseline_produce.py`. O SBOM é o do build **da
mesma release** e o digest dele vem da listagem do artifact. O produtor lê os dois arquivos **como zip**: obtenha os
dois por `gh api .../artifacts/<id>/zip`, não por `gh run download` (que extrai uma pasta). O relatório é o
`independent-read-reports.zip` do B12; o SBOM é o do run `RUN` (B5):

```sh
SBOM_ART=$(gh api "repos/${REPO}/actions/runs/${RUN}/artifacts" --jq '.artifacts[] | select(.name=="sbom-and-build-inputs-1")')
SBOM_ID=$(echo "$SBOM_ART" | jq -r .id)
SBOM_DIGEST=$(echo "$SBOM_ART" | jq -r .digest)
gh api "repos/${REPO}/actions/artifacts/${SBOM_ID}/zip" > sbom.zip
shasum -a 256 sbom.zip   # igual ao SBOM_DIGEST (sem o prefixo sha256:)
python3 -I -B pipeline/scripts/cycle_baseline_produce.py entry --unit "$UNIT" \
  --report independent-read-reports.zip --sbom sbom.zip --sbom-digest "$SBOM_DIGEST" > entry.json
python3 -I -B pipeline/scripts/cycle_baseline_produce.py merge --file pipeline/cycle-baselines.json --entry entry.json
mkdir -p evidence/"$UNIT" && cp independent-read-reports.zip evidence/"$UNIT"/report.zip && cp sbom.zip evidence/"$UNIT"/sbom.zip
jq --arg UNIT "$UNIT" '.baselines |= map(select(.unit==$UNIT))' pipeline/cycle-baselines.json > baseline-one.json
python3 -I -B pipeline/scripts/cycle_baseline_produce.py verify --file baseline-one.json --evidence evidence
```

O `verify` roda sobre um arquivo de uma entrada só (`baseline-one.json`, cópia filtrada, não vai para o PR). O
`verify` do arquivo inteiro recalcula todas as entradas e exige `evidence/<unidade>/` de cada uma; com só a pasta da
unidade nova ele termina em `refused:` (saída 2) por construção, e isso não é defeito da unidade nova. Fato a
registrar para a OP 1: na `develop` `aa291460`, o arquivo tem entrada de `go1-26` e `build_tests/baseline_real/go1-26/`
não existe, então o `verify` do arquivo inteiro também recusa apontando `--evidence build_tests/baseline_real`. Isso
não é motivo de parada da unidade nova.

Saída esperada: `entry` imprime a entrada; `merge` diz `<unit> written`; `verify` diz que as entradas foram provadas
dos artifacts. O produtor recusa, com o motivo e sem escrever, relatório incompleto, release diferente do `stable`,
SBOM que não é o da release, e leitura datada mais de um dia à frente.

Parar quando: qualquer `refused:` (saída 2). Não edite o JSON à mão e não construa a entrada por outro caminho.

### B14. PR do baseline (autor distinto do executor da cadeia; integrador único)

O precedente é o commit `9058d95` (Python 3.13): o PR contém, e só, estes caminhos, com `git add` explícito:

- `pipeline/cycle-baselines.json` (a entrada nova);
- `build_tests/baseline_real/<UNIT>/report.zip` e `sbom.zip` (a evidência retida, para o `verify` poder rodar sem o
  artifact que expira);
- `pipeline/cycle-schedule-structural.json` (sai o par `NO_BASELINE` da unidade e entra o par `BASELINE_EXPIRED`
  dela, que acompanha toda entrada de baseline);
- o teste que fixa a lista (`build_tests/test_cycle_schedule.py`): acrescentar a unidade a `EVIDENCE_UNITS`, a
  `RELEASES` e a `SBOMS`, trocar `StructuralTableTests.HASH` pelo SHA-256 novo da tabela estrutural e atualizar a
  contagem de entradas reais. Leia o diff do precedente (`git show 9058d95 -- build_tests/test_cycle_schedule.py
  pipeline/cycle-schedule-structural.json`) e siga-o; ele tem uma exceção própria para `python3-13` que **não** se
  aplica a uma unidade sem par `NO_BASELINE` a retirar.

Este texto não escreve nenhum deles: o PR é uma entrega separada, com reserva da OP 1 (o arquivo de baselines tem
titular nas reservas da #36). Revisão por Codex e por um Kiro Worker sem autoria, CI verde no head exato, integração
pelo integrador único.

### B15. Confirmar a unidade depois da integração (executor, só avaliação)

```sh
gh workflow run cycle-schedule.yml --repo "$REPO" --ref develop -f sha="$SHA" -f mode=evaluate -f units="$UNIT"
```

`execute_selected` fica `false` (padrão). Saída esperada: a unidade deixa de ser `NO_BASELINE`. O resultado
(`ELIGIBLE`, `NO_CHANGE`, `DEFERRED` por `BUDGET_ACTIVE_UNITS`) vem do avaliador. Parar quando a unidade ainda é
`NO_BASELINE` ou `BASELINE_EVIDENCE_NOT_READ`: a entrada está fora da forma e o PR volta ao autor.

## 5. Por unidade: o que muda no procedimento comum

### 5.1 `go1-27` (repositórios ausentes, baseline ausente)

- Smoke: `tools/smoke/go1-27` (`Dockerfile`, `main.go`, `units` = `go1-27`).
- Receitas: `go1-27.yaml` só inclui `distroless/runtime.yaml`; `go1-27-dev.yaml` traz `go-1.27` e `busybox`.
- Origem: padrão Wolfi (a unidade não está em `pipeline/route-origins.json`).
- B2 e o item 1 do B3 são obrigatórios (a falta do `config_sha256` deixa só o item 2 pendente). Pacote `go-1.27` presente no índice (B0).
- Risco: primeira release da série. Um achado de scan em `go-1.27` para o build; sem exceção de CVE.

### 5.2 `nodejs26` (repositórios ausentes, baseline ausente)

- Smoke: `tools/smoke/nodejs26` (`app.js`, `units` = `nodejs26`).
- Receitas: `nodejs-26` no runtime; `nodejs-26`, `npm` e `busybox` no `-dev`.
- Origem: padrão Wolfi. A rota oficial do Node (D46, HOLD por regressão no zlib embutido) vale para `nodejs24` e
  `nodejs22` e **não** é a desta unidade, que não está em `route-origins.json`.
- B2 e o item 1 do B3 obrigatórios (a falta do `config_sha256` deixa só o item 2 pendente).

### 5.3 `python3-15` (repositórios ausentes, baseline ausente)

- Smoke: `tools/smoke/python3-15` (`app.py`, `units` = `python3-15`).
- Receitas: `python-3.15` no runtime; `python-3.15`, `py3.15-pip` e `busybox` no `-dev`.
- Versão do pacote no índice: `3.15.2_git20261127-r0`, um instantâneo. O relatório do build deve registrar a versão
  efetivamente instalada (SBOM). Se uma regra de versão mínima da unidade recusar, pare.
- B2 e o item 1 do B3 obrigatórios (a falta do `config_sha256` deixa só o item 2 pendente).

### 5.4 `java25` (baseline ausente; build histórico e `promote` falho)

Diferença: não é unidade nova. A release `r43023239543-a1` (build `7ab766b2`, 2026-11-11) é o `stable` por
fechamento excepcional do Owner (#124, 6800773562: "não repetir o promote, não fazer rerun e não executar repair ou
resume"; a decisão vale só para aquela ocorrência). O relatório do segundo `promote` já registra a unidade
`PROMOTED` e `effects=CONFIRMED`; o que falhou foi o `Closing read`, ao pedir o token OIDC (a retentativa do pedido
foi integrada depois, #138). Procedimento:

1. B1 lê se os dois repositórios existem e para onde `stable` aponta hoje (`registry-stable:image-base-java25`).
   Esperado: o digest de `java25` registrado em #124 (`8e475fef…ecfea`); se for outro, pare.
2. **Não retome nem repita a release antiga.** Faça uma release **nova** pelo B5 (outro `r<run>-a1`), a cadeia
   de manutenção que a #124 já apontou como próxima etapa (D7, condição (i), #124 7032464166 e 7032464924: o
   feed tinha CRITICAL e HIGH corrigíveis na release antiga, e um build novo resolve `openjdk-25*` corrigido sem
   mudar receita). A autorização vigente dessa cadeia é a registrada pela OP 1; sem ela, pare no B5. Isso é um
   `promote` adiante: o plano tem de sair `EXECUTABLE`. Se sair `BLOCKED` por `STABLE_DIVERGED` ou
   `WATERMARK_AHEAD`, pare: a relação entre o `stable` excepcional e a release nova é decisão do Owner.
3. Alternativa **mais barata e pior**, só por decisão do Owner: uma leitura independente da release antiga
   (`independent-read-dev.yml` com `operation=op-promote-r43042729874-a1`) geraria um baseline sem build novo; o SBOM
   `sbom-and-build-inputs-1` do build 43023239543 está ativo até 2027-02-09. Mas fixaria como baseline uma release
   com achados corrigíveis conhecidos. Este texto não a recomenda e não a detalha.
4. Smoke: `tools/smoke/java` declara `java21` e `java25`.
5. Receitas: `openjdk-25-jre` (runtime) e `openjdk-25` com `busybox` (`-dev`). Origem padrão Wolfi: `java25` não
   está em `route-origins.json`, apesar de existir `pipeline/release/java25/` (artefatos da rota Temurin, que o
   seletor não usa para esta unidade).
6. B2 só se o B1 mostrar repositório ausente; nesse caso é decisão nova do Owner, fora da D17.

### 5.5 `nodejs22` (candidata recusada; sem retry e sem exceção de CVE)

**Este texto não entrega passos de execução para a `nodejs22`.** O estado, por fato lido:

| Fato | Fonte |
| --- | --- |
| Os quatro artefatos Node22 seguem `REJECT`; nada foi publicado, assinado ou promovido | #124, 6966304627 |
| O único build (run 43084296597) falhou em `Scan each image, preserve the JSON and the severity counts`; a publicação ficou `skipped` | run lido por GET |
| D46: 2 regressões e 11 correções sem prova, HOLD | `docs/engineering/evidencia-d46-nodejs22.md` |
| `NO_REAL_RELEASE`, sem cadeia concluída; rota `rota-alternativa` (`image-base-nodejs-22`) declarada | `pipeline/route-origins-evidence.json`, `pipeline/route-origins.json` |
| Par `NO_BASELINE` na tabela estrutural, com a origem da rota declarada | `pipeline/cycle-schedule-structural.json` |
| **Sem smoke:** `smoke-dir` recusa a unidade | `tools/smoke/*/units`, `consumer_smoke_dev.py` |

Regras:

- **Não despache** `cycle-dev.yml`, `build-scan-publish-dev.yml` nem qualquer workflow de escrita para `nodejs22`.
  Um novo build é outra release e seria um retry de candidata recusada.
- **Não proponha** exceção de CVE, mudança de política de scan ou de trust.
- O que o executor pode fazer: B0 (leitura) e o registro, na #52 e na #240, do motivo `REJECT`/HOLD como recusa
  legítima. Esse registro cumpre o "recebem o motivo" da reserva da OP 1 (#36, 7332881257).

Condições para reabrir, todas **do Owner**, não do executor:

1. Decisão nova do Owner sobre a candidata (nova versão, outra rota ou outro destino), registrada na #124 ou na #36.
2. Fechamento da D46 da unidade (a #217 e os PRs #326, #331 e #333 estavam abertos na leitura r101).
3. Um smoke para a unidade: um diretório em `tools/smoke/` com `units` declarando `nodejs22`, ou a decisão de a
   unidade não ter smoke. Hoje a cadeia chegaria ao B9 e recusaria.
4. Só então B0 a B15 valem para ela, sem tratamento especial.

## 6. Critérios de parada globais

O executor para e reporta (não repete) quando:

1. qualquer estágio termina fora de `success`, ou o registro do ciclo mostra `HOLD`;
2. a aprovação é recusada pelo gate `DESTINATION` (B10): o problema é a infraestrutura, não a unidade;
3. aparece achado de scan, `INDETERMINATE` do verificador ou atestado `BLOCKED`;
4. a identidade lida (B1) não é a esperada, ou o resultado de uma escrita é desconhecido (por exemplo, run que o
   ciclo não consegue correlacionar): isso é problema comum e vale parada global, não só da unidade;
5. um passo exigiria IAM, Terraform fora do B2, exclusão de recurso, exceção de CVE ou mudança de política de scan ou
   de trust;
6. a janela de um passo não foi dada por quem a registrou. A falta do `config_sha256` não é parada: deixa só o item 2
   do B3 pendente para a OP 1.

Cada parada vai para a #179 ou a #36 como fato: run, estágio, código do `HOLD`, artifact e SHA-256. A decisão de
repetir, retomar ou mudar o plano é da OP 1 e do Owner.

## 7. O que este procedimento não prova e o que ficou em aberto

- Os estados "não lido" do §1 (existência de `image-base-java25*`, `image-base-nodejs22*`, `stable` de `java25`) só
  se resolvem no B1.
- O `config_sha256` da janela do B3 (a falta dele deixa só o item 2 do B3 pendente) e a autorização de escrita de cada unidade não estão no repositório.
- O `stable` atual da `java25` e a existência dos repositórios dela não foram relidos: o estado de 2026-11-20 vem
  da #124 (7032464166).
- O índice do Wolfi foi lido só para `x86_64`.
- O smoke de cada unidade nova nunca rodou em run hospedado nesta base: B9 é a primeira prova.
- Nenhum comando deste texto foi executado contra a AWS ou despachado. Os comandos de leitura local do B0 foram
  conferidos contra os scripts; os `gh workflow run` seguem as entradas declaradas nos arquivos `on.workflow_dispatch`
  da base `adb4b1d2`.
- Matriz completa das 12 unidades e lacunas transversais: `out-r101-matriz/MATRIZ.md` e `LACUNAS.md` (leitura em
  `develop@1f1f72e5`; o estado pode ter andado).
