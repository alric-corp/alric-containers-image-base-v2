# 8. Executar a cadeia DEV de uma unidade

Este capítulo é o procedimento operacional da cadeia completa de uma unidade, do build ao
`stable`, com os comandos `gh` que disparam e leem cada workflow, o resultado esperado e as
falhas comuns. Ele **reaproveita por referência** os roteiros já revisados e não os copia:

- [`docs/engineering/build-scan-publish-dev-roteiro.md`](../engineering/build-scan-publish-dev-roteiro.md):
  o build, o scan e a publicação (seções 1 a 6; a seção 7 descreve o lote com várias unidades:
  o build do lote está integrado, e a cadeia de várias unidades num só run segue **planejada**);
- [`docs/engineering/consumo-python-dev-roteiro.md`](../engineering/consumo-python-dev-roteiro.md):
  a cadeia de uma unidade com os runs reais e o consumo da imagem promovida;
- [`docs/engineering/workflow-promocao-dev-ki-21.md`](../engineering/workflow-promocao-dev-ki-21.md):
  o contrato do workflow de promoção;
- [`docs/engineering/runbook-reconcile-ki-35.md`](../engineering/runbook-reconcile-ki-35.md) e
  [`runbook-resume-ki-35.md`](../engineering/runbook-resume-ki-35.md): diagnóstico e retomada.
  São textos escritos antes de a CLI operacional existir; confira cada comando contra
  `distroless-factory <comando> --help` antes de usar.

**Estado desta capacidade.**

| Etapa | Estado | Evidência |
| --- | --- | --- |
| Build, scan e publicação por digest | Demonstrado no DEV | O roteiro de consumo cita o run de build da `python3-13`; `gates-trust-scan-go1-26.md` cita o candidato da `go1-26` |
| Assinatura keyless | Demonstrado no DEV | run de `sign-dev.yml` da `python3-13` no mesmo roteiro |
| Registro da Release (uma unidade) | Demonstrado no DEV | run de `release-register-dev.yml` da `python3-13` |
| Consumer smoke por digest (`linux/amd64` e `linux/arm64`) | Demonstrado no DEV | run 45034790464 de `consumer-smoke-dev.yml` da `go1-26`, citado no relatório da prova da #219 (comentário 7081030965) |
| Aprovação por política | Demonstrado no DEV | run 45035441254 de `approve-policy-dev.yml` da `go1-26`, no mesmo relatório. A aprovação da `python3-13` no roteiro de consumo foi pelo `approve-dev.yml`, retirado em 2026-11-23 (#219, fatia 1b-2) |
| Promoção a `stable` | Demonstrado no DEV | run de `promote-dev.yml` da `python3-13` |
| Consumo da imagem promovida | Demonstrado no DEV, **só `linux/arm64`** | roteiro de consumo, seção 4; amd64 não foi executada |
| Build, scan e publicação de várias unidades num só run (lote, input `units`) | Implementado e integrado no workflow de build (#177); este guia não leu run hospedado | `build-scan-publish-dev-roteiro.md`, seção 7; `build-scan-publish-dev.yml` |
| Cadeia de várias unidades num só run (sign, register, approve, promote em lote) | Planejado | `build-scan-publish-dev-roteiro.md`, seção 7 |
| Avaliador agendado do ciclo (`cycle-schedule.yml`) | Implementado e integrado; avalia, registra e, com `CYCLE_DEV_SCHEDULE_ENABLED=true` (ligada em 2026-12-03T08:29:20Z), despacha o ciclo elegível | capítulo 3.13; é o único workflow com `schedule`; #179, comentário 7372355683 |
| Disparo automático de ciclos | Demonstrado só até o `HOLD`: o evento `schedule` `47116615496` despachou um ciclo (`47116874152`, `go1-26`) que parou antes do registro (`DEVELOP_MOVED_CONSUMED`); nenhum ciclo agendado chegou à promoção | #179, comentário 7380229789; capítulo 9.5 |
| Ciclo DEV em um run (`cycle-dev.yml`) | Implementado e integrado; **primeira execução completa demonstrada** pelo run `47062837709` (`nodejs24`, despacho manual) | capítulo 3.12; seção 8.6; #179, comentários 7372105461 e 7372109268 |
| D54 (`nodejs24`) | **Demonstrada** na D54 de 03/12: release `r47062944127-a1` aprovada, promovida para `stable` e relida por leitura independente (run `47064897770`). A D54 de 02/12 parou na aprovação DEV (seção 8.5) | #179, comentário 7372105461; #36, comentário 7333152043 |
| Fundação HOM e read-back D57 hospedado | Provisionada (lida) e PASS no run 47057470873; não é promoção | capítulo 3.21; `pipeline/hom/foundation.sha256` |
| Promoção HOM | Demonstrado hospedado, uma promoção (`nodejs24`, run 47150577464, aceite no #42); política habilitada para `dotnet10` e `nodejs24` (a `dotnet10` desde o #450) | `policies/promotion/HOM.json`; `pipeline/hom/` |
| `recover` | Planejado | `cli.py` recusa; CL-05A §8 |

As unidades **demonstradas por roteiro** neste capítulo são a `go1-26` (build e gates; e a cadeia
com consumer smoke e aprovação por política, na prova da #219) e a `python3-13` (cadeia completa
e consumo). **Esta frase não é o estado das demais unidades.** A seção 8.5 traz a cobertura por
unidade do catálogo vigente, com a evidência que o repositório guarda para cada uma. Antes da
seção 8.5, este parágrafo dizia que o repositório não trazia evidência de cadeia completa para
as outras unidades; isso ficou superado pelas entradas de `pipeline/cycle-baselines.json`
(substituído por 8.5, histórico preservado aqui).

## 8.1 Regras de operação

- **Uma unidade por vez, uma etapa por vez.** Cada etapa só começa depois de ler o resultado
  da anterior. A primeira falha para a cadeia.
- **Falha não autoriza repetir.** Um novo run de build é **outra release** (`r<run>-a<n>`),
  não uma retomada. Antes de repetir, entenda a causa e tenha autorização da janela.
- **Só o executor autorizado dispara.** A janela, a autorização de escrita na AWS e a
  configuração (`config_sha256`) vêm do owner; este guia não as define.
- **O `sha` do dispatch tem de ser o head da ref no momento do disparo.** Se `develop`
  avançar entre duas etapas, releia o head. Um register com o `sha` antigo é recusado em
  `Check the dispatch inputs`, antes de qualquer escrita, com `sha is not the head of the
  dispatched branch`.
- **Os workflows de DEV são serializados** pelo grupo `factory-v2-destination-DEV`, que
  não congela o head do Git.
- **Nenhum comando abaixo recebe credencial.** Quando um passo precisa de leitura AWS, use o
  perfil de leitura autorizado, nunca uma chave estática.

```mermaid
sequenceDiagram
    autonumber
    participant E as Executor (gh)
    participant B as build-scan-publish-dev
    participant S as sign-dev
    participant R as release-register-dev
    participant C as consumer-smoke-dev
    participant A as approve-policy-dev
    participant P as promote-dev
    participant X as ECR / S3
    E->>B: unit, sha, window, publish=true
    B->>X: publica por digest, sem tag
    B-->>E: publish-evidence, scan-evidence, sbom
    E->>S: unit, digests, build_run
    S->>X: assinatura e attestations (referrers)
    E->>R: release, source_run, evidências
    R->>X: Release (criação única)
    E->>C: unit, release, window, config_sha256
    C->>X: lê o registro e puxa os membros por digest
    C-->>E: resumo e relatório de cada plataforma
    E->>A: release, units, smoke_runs, window, config_sha256
    A->>X: aprovação por política (criação única)
    E->>P: release, window, config_sha256
    P->>X: recibos, estados e tag stable
    P-->>E: relatórios e atestado PROMOTED
```

*Legenda.* Cada seta do executor é um `gh workflow run`. Só o build e o `promote` escrevem
imagem ou tag no ECR; `sign` escreve referrers; `register` e `approve-policy` escrevem registros
no S3; o consumer smoke só lê. Ninguém aprova à mão: a aprovação é da política, pelos gates.

## 8.2 Procedimento

**Pré-requisitos.**
1. A janela e a autorização de escrita estão registradas pelo owner.
2. As variáveis de repositório existem (os workflows falham sem token se faltar uma).
3. Os repositórios ECR `image-base-<membro>` dos dois membros existem (fundação DEV, por
   Terraform do owner).
4. `gh auth status` mostra o acesso de escrita a Actions do repositório.
5. Defina, no seu shell, **valores reais** nos nomes abaixo (nada disto é segredo):

```sh
REPO=alric-corp/alric-containers-image-base-v2
UNIT=python3-14                # a unidade
WINDOW=<janela-autorizada>      # ^[a-z0-9][a-z0-9-]{2,62}$
```

### Passo 1. Fixar o head de `develop`

```sh
SHA=$(gh api "repos/${REPO}/branches/develop" --jq .commit.sha)
echo "$SHA"
```

Resultado esperado: 40 hexadecimais. Releia antes de cada dispatch.

### Passo 2. Conferir a unidade no catálogo desse commit

Com a CLI instalada do mesmo `SHA` (capítulo 5, seção 5.3):

```sh
distroless-factory units validate "$UNIT" "${UNIT}-dev" --format json
```

Resultado esperado: o JSON com a unidade e os dois membros. Recusa
(`UNKNOWN_NAME`, `INCOMPLETE_UNIT`) significa que o commit não tem a unidade. Não prossiga.

### Passo 3. Build, scan e publicação

```sh
gh workflow run build-scan-publish-dev.yml --repo "$REPO" --ref develop \
  -f sha="$SHA" -f unit="$UNIT" -f window="$WINDOW" -f publish=true
sleep 10
gh run list --repo "$REPO" --workflow build-scan-publish-dev.yml --branch develop --limit 3 \
  --json databaseId,headSha,status,conclusion,createdAt
```

Escolha o run cujo `headSha` é o `$SHA` e que acabou de ser criado; `RUN=<databaseId>`.
`gh workflow run` não imprime o id do run.

```sh
gh run watch "$RUN" --repo "$REPO" --exit-status
```

Resultado esperado: os dois jobs `Build and scan the unit` e o de publicação em `success`.
A saída `digests` e o resumo do job trazem `MEMBRO sha256:...` por membro.

**Como verificar** (artifact de evidência de publicação):

```sh
gh run download "$RUN" --repo "$REPO" -n publish-evidence-1 -D ./evid-publish
for f in ./evid-publish/*.json; do
  jq -e '.read_back_matches == true and .image_tag_sent == false' "$f" >/dev/null && echo "ok $(basename "$f")"
done
DIGESTS=$(for f in ./evid-publish/*.json; do printf '%s=%s\n' "$(basename "$f" .json)" "$(jq -r .published_digest "$f")"; done | paste -sd' ' -)
echo "$DIGESTS"
```

Resultado esperado: `ok` para cada um dos dois membros, e `DIGESTS` com
`<unidade>=sha256:... <unidade>-dev=sha256:...`. O número no nome do artifact é a tentativa
(`1` na primeira execução do run).

**Se falhar.** Tabela da seção 3.2. Um achado de scan impede a publicação: capítulo 7. Nada
foi escrito na AWS se o job de build falhou.

### Passo 4. Assinar

```sh
gh workflow run sign-dev.yml --repo "$REPO" --ref develop \
  -f sha="$SHA" -f unit="$UNIT" -f digests="$DIGESTS" -f build_run="$RUN"
```

`$DIGESTS` é a lista do passo 3, com um espaço entre os pares (o `sha` é o head de `develop`
**agora**; releia se mudou). Localize o run e acompanhe como no passo 3
(`--workflow sign-dev.yml`), `SIGN_RUN=<databaseId>`.

Resultado esperado: o run termina em `success`, o passo `Probe the ECR referrers API ...`
passa e `signing-evidence-1` existe:

```sh
gh run download "$SIGN_RUN" --repo "$REPO" -n signing-evidence-1 -D ./evid-sign
```

**Se falhar.** Tabela da seção 3.3. A sonda de referrers recusa **antes** de qualquer
assinatura; as demais falhas depois de assinar deixam entradas públicas no Rekor.

### Passo 5. Registrar a Release

```sh
gh workflow run release-register-dev.yml --repo "$REPO" --ref develop \
  -f sha="$SHA" -f unit="$UNIT" -f release="r${RUN}-a1" -f source_run="$RUN" -f source_attempt=1 \
  -f build_evidence="https://github.com/${REPO}/actions/runs/${RUN}" \
  -f scan_evidence="https://github.com/${REPO}/actions/runs/${RUN}" \
  -f signature="https://github.com/${REPO}/actions/runs/${SIGN_RUN}"
```

As três referências precisam ser **uma linha de ASCII imprimível, sem espaço**
(`^[!-~]{1,512}$`). A `signature` é a referência do run de assinatura; o workflow não prova
que ela é uma assinatura válida: quem decide é o gate `TRUST` da promoção, digest a digest.

Resultado esperado: `success`; o relatório
`factory-v2-dev-register-reports-r<run>-a<n>` traz a Release registrada e relida.

**Se falhar.** Seção 3.4. As causas comuns: `release` diferente de `r<source_run>-a<source_attempt>`;
run de origem fora de `develop` ou sem `success`; número de arquivos em `publish-evidence-<n>`
diferente do número de membros.

### Passo 6. Consumer smoke por digest

```sh
gh workflow run consumer-smoke-dev.yml --repo "$REPO" --ref develop \
  -f sha="$SHA" -f window="$WINDOW" -f config_sha256="<sha256-da-configuracao-autorizada>" \
  -f release="r${RUN}-a1" -f unit="$UNIT"
```

Um disparo por unidade da Release. O workflow lê os digests no registro da Release (passo 5), nunca
num input, puxa os membros por digest em runners nativos de `linux/amd64` e `linux/arm64` e roda o
smoke que a unidade declara em `tools/smoke`, sem rede. Só lê: não escreve registro nem imagem. Tem
grupo de concorrência próprio (`factory-v2-consumer-smoke-DEV`), fora do grupo do destino. Localize o
run como no passo 3 (`--workflow consumer-smoke-dev.yml`; o título é
`consumer smoke DEV <unidade> r<run>-a1`), `SMOKE_RUN=<databaseId>`.

Resultado esperado: `success` nos dois jobs de plataforma e no resumo; o resumo diz
`consumer smoke: PASSED` e o artifact `factory-v2-dev-consumer-smoke-summary-r<run>-a<n>` existe. A
aprovação do passo 7 lê esse resumo e o relatório de cada plataforma pelo run e pela tentativa.

### Passo 7. Aprovar por política

```sh
gh workflow run approve-policy-dev.yml --repo "$REPO" --ref develop \
  -f sha="$SHA" -f release="r${RUN}-a1" -f units="$UNIT" \
  -f smoke_runs="${UNIT}=r${SMOKE_RUN}-a1" -f window="$WINDOW" \
  -f config_sha256="<sha256-da-configuracao-autorizada>"
```

Ninguém aprova à mão e o workflow não confere ator: a autorização são os gates (seção 3.5; CL-12
recorte DEV §3.1). `release` só na forma `r<run>-a<tentativa>`. `units` são as unidades da Release,
separadas por um espaço; `smoke_runs` tem um par `UNIDADE=r<run>-a<tentativa>` por unidade, com o run
e a tentativa do consumer smoke do passo 6. O instante da aprovação é o `run_started_at` do próprio
run, não um input.

Resultado esperado: `success`. A primeira invocação termina com `READY_FOR_VERIFIER` e a segunda,
depois de TRUST e SCAN em cada digest, com `APPROVED`. Se a Release já estava aprovada, a primeira
termina com `ALREADY_APPROVED` e nada é escrito. O relatório
`factory-v2-dev-approve-policy-reports-r<run>-a<n>` traz a decisão e o aprovador gravado,
`policy:approval-DEV-1@<commit do pacote>`. A aprovação é da **Release**, não de uma unidade.

**Se falhar.** Seção 3.5. Uma recusa por gate termina com
`approve-by-policy --before-verifier ended with exit 1 (REFUSED)`, e o relatório nomeia o gate e o
motivo; nada foi escrito.

### Passo 8. Promover

```sh
gh workflow run promote-dev.yml --repo "$REPO" --ref develop \
  -f sha="$SHA" -f release="r${RUN}-a1" -f window="$WINDOW" \
  -f config_sha256="<sha256-da-configuracao-autorizada>" -f resume=false
```

O valor de `config_sha256` vem do executor autorizado; não copie configuração privada.

Resultado esperado: `success`. O passo `Verdict` mostra, para `3-promote` e `4-close`,
`exit status 0, report checks 0`, e `attestation: ... result PROMOTED`.

```sh
gh run download "$PROMOTE_RUN" --repo "$REPO" -D ./evid-promote
find ./evid-promote -name 3-promote.json -exec jq '{outcome, exit_code, plan: .plan.status}' {} +
find ./evid-promote -name attestation.json -exec jq '.result' {} +
```

Resultado esperado: `"outcome": "DONE"`, `"exit_code": 0`, e atestado `"PROMOTED"`.

### Passo 9. Conferir `stable` e, se for o caso, consumir

Conferir `stable` por leitura independente: o workflow `inspect-dev.yml` (seção 3.7) faz as
leituras com os mesmos digests e o `record_sha256` do recibo, ou use o perfil de leitura
autorizado:

```sh
aws --profile "$READ_PROFILE" --region "$READ_REGION" ecr describe-images \
  --repository-name "image-base-${UNIT}" --image-ids imageTag=stable \
  --query 'imageDetails[].imageDigest' --output text
```

Resultado esperado: o digest de índice do membro runtime registrado no passo 3. Para
consumir a imagem: [roteiro de consumo](../engineering/consumo-python-dev-roteiro.md),
seções 3 e 4. **Fixe sempre por digest; `stable` não é o pin de execução.**

## 8.3 Estados e resultados que você vai ler

Do código (`lifecycle/usecases.py`, `lifecycle/model.py`, `cli.py`):

| Onde | Valores | O que significam |
| --- | --- | --- |
| `plan.status` | `EXECUTABLE`, `NOTHING_TO_DO`, `BLOCKED`, `DISABLED` | Há um vencedor; não há nada a fazer (nada bloqueado); o candidato mais novo está bloqueado ou não foi achado; a política está desligada |
| `BlockReason` | `POLICY_DISABLED`, `PRODUCER_NOT_ACCEPTED`, `PRODUCER_ORDER_UNDEFINED`, `NOT_REQUESTED`, `OUTSIDE_POLICY_SCOPE`, `APPROVAL_MISSING`, `QUARANTINED`, `UNIT_HELD`, `WATERMARK_AHEAD`, `STABLE_DIVERGED` | Por que uma Release não pode ser escolhida |
| `UnitOutcome` | `PROMOTED`, `FAILED`, `REFUSED`, `NOT_STARTED`, `UNRESOLVED` | O fim de cada unidade: recibo terminal, não admitida (nada escrito), nunca alcançada, ou admitida sem desfecho confirmado |
| `Attempt` | `CONCLUDED`, `ENDED` | Todas as unidades admitidas chegaram ao fim, ou a execução parou por uma causa |
| `ReconcileClass` | `COMPLETE`, `PROMOTED_UNVERIFIED`, `PROMOTED_INCOMPLETE`, `FAILED`, `INCOMPLETE`, `NOT_STARTED`, `INDETERMINATE`, `CONFLICT`, `V1_HOLD` | Como uma operação aparece à leitura |
| Código de saída | `0` `DONE`, `1` `DECLINED`, `2` `INVALID_INVOCATION`, `3` `NOT_CONCLUDED`, `70` `DEFECT` | Capítulo 1, seção 1.5 |

```mermaid
stateDiagram-v2
    [*] --> Planejada
    Planejada --> NOTHING_TO_DO : nada bloqueado e sem vencedor
    Planejada --> BLOCKED : candidato mais novo bloqueado
    Planejada --> EXECUTABLE : um vencedor
    EXECUTABLE --> PROMOTED : gates TRUST e SCAN passam e a escrita é confirmada
    EXECUTABLE --> FAILED : recibo terminal de falha
    EXECUTABLE --> REFUSED : nao admitida pelas regras, nada escrito
    EXECUTABLE --> UNRESOLVED : admitida, sem desfecho confirmado
    PROMOTED --> [*]
    FAILED --> [*]
```

*Legenda.* Estados de uma unidade numa execução de `promote`. O que fazer com uma unidade
`UNRESOLVED` ou uma operação `INCOMPLETE` (`--resume` do `promote`, `reconcile --mode repair`)
está nos runbooks de `reconcile` e `resume`, e o contrato limita os reparos. Nenhum workflow
roda `reconcile --mode repair`, e o `promote-dev` só passa `--resume` quando o dispatch traz
`resume=true`. A recuperação (`recover`) **não existe**.

## 8.4 Falhas comuns da cadeia

| Sintoma | Onde | Causa provável | Ação |
| --- | --- | --- | --- |
| `sha is not the head of the dispatched branch` | qualquer etapa | `develop` avançou | Reler o head e disparar de novo com ele; não refaça etapas já concluídas |
| `dispatch only on refs/heads/develop` | sign, promote | Disparado de outra branch | Disparar de `develop` |
| `run on refs/heads/develop, not on ...` | approve-policy | Disparado de outra branch | Disparar de `develop` |
| `the dispatched digests are not exactly the member digests of the unit` | sign | Par faltando, sobrando ou repetido | Remontar `DIGESTS` do `publish-evidence-<n>` |
| `the publish-evidence-<n> artifact of run <id> is absent` | register | `source_attempt` errado ou artifact expirado (90 dias) | Conferir tentativa e retenção |
| `the origin run concluded X, not success` | register, sign | O build não terminou em `success` | Corrigir o build; nova release |
| `an evidence reference is not single-line printable ASCII` | register | Espaço ou acento na referência | Usar a URL do run |
| Resumo do consumer smoke diferente de `PASSED` | consumer smoke | A imagem não rodou numa plataforma, ou faltou o relatório de uma | Ler o relatório da plataforma; não aprovar: a aprovação recusaria pelo gate `CONSUMER_SMOKE` |
| `approval evidence refused: ...` | approve-policy | Um run de `smoke_runs`, ou o build da Release, não é o run esperado (workflow, branch, tentativa ou conclusão) | Conferir `smoke_runs` com o run e a tentativa do passo 6 |
| `approve-by-policy --before-verifier ended with exit 1 (REFUSED)` | approve-policy | Um gate recusou (o relatório nomeia o gate e o motivo); nada foi escrito | Corrigir a causa; um digest novo é outra Release |
| `NO_GO: the configuration is not the one of the window record` | promote | `config_sha256` não é o da configuração | Parar; conferir com o executor |
| Plano `BLOCKED` com `APPROVAL_MISSING` | promote | A Release não está aprovada | Passos 6 e 7 |
| Plano `NOTHING_TO_DO` | promote | Nada a promover (por exemplo, `stable` já tem esta Release) | Nenhuma ação; é saída `0` |
| `Verdict` falha com atestado `BLOCKED` | promote | Um gate ou o emissor não passou | Relatório `3-promote.json`, seções `gates` e `verifier` (capítulo 7) |
| `Indeterminate` no verificador | promote | Ferramenta fora do pino, base sem identificação, sem a opção B | Capítulo 6 (pinos) e a variável `FACTORY_V2_DEV_OPTION_B` |
| Falha em `Publish each image ...` no meio da unidade | build | Permissão ECR, repositório ausente ou divergência no read-back | Os membros já publicados ficam no ECR por digest, sem tag; nada vira release |

**Se uma etapa falhar no meio, o que ficou.** Build com falha no `build-scan`: nada foi
publicado. Falha no `publish`: os membros publicados antes ficam por digest sem tag. Depois
do `publish` sem assinatura, registro ou aprovação: as imagens ficam por digest, sem
`stable`, sem estado e sem recibo. Nenhum passo desta cadeia apaga imagem; a lifecycle policy dos
repositórios `image-base-*` não tem regra para imagem sem tag
(`build-scan-publish-dev-roteiro.md`, seção 7, item 6).

## 8.5 Cobertura por unidade do catálogo vigente

Esta seção responde, por família e por unidade, até onde o repositório prova a cadeia DEV. Ela
**não muda o catálogo**, não decide política e não declara a V2 pronta. O estado é o **mais
alto** que a fonte citada alcança (mesma regra do `README.md` deste guia).

**Fontes lidas, com data.**

1. `pipeline/cycle-baselines.json` e `pipeline/cycle-schedule-structural.json`, no commit de
   base desta seção. Cada entrada de baseline guarda, por unidade, a release, a leitura
   independente do destino (release, digests dos membros `{unidade, unidade-dev}` e `stable`
   iguais) e o SBOM do build. A regra está no capítulo 3 (seção "O baseline por evidência").
2. A matriz por unidade da KI-37 (#52, comentário 7032161750), lida em 2026-11-20 sobre um
   catálogo de nove unidades. É **histórica**: foi substituída, para as unidades que têm
   baseline, pelas entradas da fonte 1, que citam releases e leituras mais novas. Ela segue
   válida só como registro do que existia naquela data (runs de assinatura, registro,
   aprovação e promoção por release, e as lacunas de consumer smoke e de independent-read).
   A matriz por cenário da KI-36 (`docs/engineering/matriz-paridade-ki-36.md`) é outra
   visão e não foi substituída.

### Famílias com baseline por evidência

Leitura independente do `stable` em DEV, com os dois membros iguais ao digest da release. A
entrada vale até 80 dias depois da leitura (`max_age_days`; o avaliador pode usar menos).

| Família | Unidade | Release da entrada | Leitura independente (UTC) | Vale até (leitura + 80 dias) | Observação |
| --- | --- | --- | --- | --- | --- |
| dotnet | `dotnet10` | `r45119998752-a1` | 2026-11-23 | 2027-02-11 | Release mais nova que a da matriz de 11-20 (`r43075819645-a1`) |
| go | `go1-25` | `r43077803316-a1` | 2026-11-26 | 2027-02-14 | Mesma release da matriz de 11-20. Linha sem suporte do fornecedor desde 2026-08-19 (fato da #52). **Retirada declarada** (P2.1 da OD-R140, #36/7594327722; F1 da #31): fora de `policies/promotion/DEV.json`, sem novo ciclo nem promoção; a entrada fica como registro, e nada é excluído antes da F3 (ato do Owner) |
| go | `go1-26` | `r44981190456-a1` | 2026-11-22 | 2027-02-10 | Release mais nova que a da matriz de 11-20 (`r43020204883-a1`) |
| java | `java21` | `r43074218085-a1` | 2026-11-26 | 2027-02-14 | Mesma release da matriz de 11-20 |
| nodejs | `nodejs24` | `r44453233335-a1` | 2026-11-19 | 2027-02-07 | Mesma release da matriz de 11-20, que já citava uma leitura independente dela |
| python | `python3-13` | `r45294038230-a1` | 2026-11-24 | 2027-02-12 | Release mais nova que a da matriz de 11-20 (`r44539660562-a1`) |
| python | `python3-14` | `r43079769916-a1` | 2026-11-26 | 2027-02-14 | Mesma release da matriz de 11-20 |

O que a entrada **prova**: no momento da leitura, o destino tinha a release e o `stable` com os
digests dos dois membros. O que **não prova**: que o destino siga assim hoje (o avaliador não
tem AWS), nem assinatura, scan, consumer smoke ou promoção, que vêm dos runs de cada etapa.
Para a cadeia até a promoção por release, vale a matriz da #52 apenas nas releases que ela cita.

**Ressalva sobre a D54 (`nodejs24`).** A D54 de 2026-12-02 (run `46795880386`) publicou e assinou
a release `r46795880386-a1` de `nodejs24`, que parou na aprovação DEV (recusada pelo gate de
destino, #36, comentário 7333152043). Essa release **não é baseline nova**: a entrada de
`nodejs24` da tabela acima segue sendo `r44453233335-a1`, e nenhuma linha desta seção passa a
citar a D54 como baseline.

### Unidades sem baseline (`NO_BASELINE`)

Nenhuma delas tem entrada em `pipeline/cycle-baselines.json`. O avaliador do ciclo não decide
nada para elas, e o primeiro ciclo é um disparo manual até o Owner decidir a política.

| Família | Unidade | Motivo registrado | Cadeia DEV neste repositório |
| --- | --- | --- | --- |
| go | `go1-27` | Unidade nova da D11, sem ciclo | Nenhuma lida. Sem release publicada presumida |
| nodejs | `nodejs26` | Unidade nova da D11, sem ciclo | Nenhuma lida. Sem release publicada presumida |
| python | `python3-15` | Unidade nova da D11, sem ciclo | Nenhuma lida. Sem release publicada presumida |
| java | `java25` | Nenhum ciclo listado | A matriz de 11-20 registra build, assinatura, registro e aprovação em `success`, `promote` em `failure` e `stable` por fechamento excepcional decidido pelo Owner (#124, 6800773562), sem o atestado daquele promote. A exceção vale só para aquela ocorrência |
| nodejs | `nodejs22` | Nenhum ciclo listado; a origem da rota está declarada e aprovada (`pipeline/route-origins.json`) | HOLD formal fora de `stable` (D9, #204, 6998944251). O capítulo 7 trata o caso |

Estas cinco linhas são a lista que a OP 1 consolida para #240 e #54. Aqui ela só diz o estado
lido e não propõe destino: levar uma unidade à fundação (primeira cadeia DEV e baseline) ou
mantê-la com o motivo é decisão do Owner e da OP 1.

### Lacunas que a leitura não fecha

- **Consumer smoke em `linux/amd64` e `linux/arm64`.** A matriz de 11-20 não tinha
  run de consumer smoke para nenhuma release vigente; as provas de consumo anteriores eram de
  releases já substituídas. Depois dela, só consta neste capítulo o run 45034790464 da
  `go1-26` (prova da #219, tabela de estado acima). Este guia não leu outro run de consumer
  smoke, então não declara essa cobertura para as demais unidades.
- **Releases mais novas que a matriz.** Para `dotnet10`, `go1-26` e `python3-13`, a entrada de
  baseline cita release mais nova que a da matriz; os runs de assinatura, registro, aprovação
  e promoção dessas releases não foram relidos para esta seção.
- **Frescor.** Nenhuma das entradas foi relida contra o destino depois da data da tabela.
- **Critérios de aceite.** A #52 (KI-37) tem como critério a prova real de todo cenário
  hospedado ou exclusão aceita pelo Owner, com revisão independente; a #54 (KI-39) depende da
  #52 e do GO ou NO_GO do Owner. Esta seção é insumo de leitura e não cumpre nenhum deles.

## 8.6 Em volta da cadeia: ciclo, observação, detecção e HOM

Além dos workflows de cada passo, o repositório tem os que automatizam ou observam a cadeia. Todos são
manuais, exceto o avaliador agendado, que avalia e, com a variável ligada, despacha o ciclo elegível. A tabela diz o que cada um faz e **qual é o limite do que se
sabe dele**.

| Workflow | O que faz | Escreve? | Estado |
| --- | --- | --- | --- |
| `cycle-schedule.yml` (3.13) | Duas vezes por dia, decide por unidade se um ciclo é necessário, grava o registro da decisão e, com `CYCLE_DEV_SCHEDULE_ENABLED=true`, despacha o ciclo elegível | O registro de decisão e o despacho do ciclo | Implementado e integrado; primeiro despacho agendado `47116615496` → `47116874152`, `HOLD` antes do registro (#179, comentário 7380229789) |
| `cycle-dev.yml` (3.12) | Despacha em ordem build, assinatura, registro, consumer smoke, aprovação por política, promoção e leitura independente; para na primeira falha | Nada diretamente; os workflows despachados escrevem com os próprios gates | Implementado e integrado; **primeira execução completa demonstrada** pelo run `47062837709` (#179, comentário 7372105461) |
| `cycle-observe-dev.yml` (3.18) | Observa um ciclo autorizado, sem gravar registro operacional | Só artifact de evidência | Implementado e integrado; sem run lido aqui |
| `cycle-facts.yml` (3.19) | Coleta fatos do checkout para a unidade piloto `python3-13` | Só artifact | Implementado e integrado |
| `self-healing-detection-dev.yml` (3.20) | Lê a evidência `stable` admitida e emite a detecção | Só artifact | Implementado e integrado; manual |
| `resumo-diario.yml` (3.14) | Publica o resumo diário na #214 | Comentário na #214 | Implementado e integrado; manual |
| `consumer-smoke-dev.yml` (3.17) | Passo 6 desta cadeia | Só artifact | Demonstrado no DEV (`go1-26`, prova da #219) |

**Detecção e decisão.** A decisão de iniciar um ciclo vem do avaliador, que lê baselines por evidência
(`pipeline/cycle-baselines.json`, seção 8.5) e fatos do GitHub. Unidades sem baseline (`NO_BASELINE`) não são decididas
por ele: o primeiro ciclo é manual. **Atualização.** Uma atualização de versão vira uma nova release, construída por
esta cadeia; o caminho mecânico para pinos da rota A está no [capítulo 6](06-atualizar-componentes.md).

**Promoção HOM (estado lido).** A fundação HOM está provisionada, o inventário observado está fixado em
`pipeline/hom/foundation.sha256` e o read-back D57 hospedado terminou em PASS (run 47057470873, tentativa 1). Os três
workflows de HOM (`approve-policy-hom.yml`, `promote-hom.yml` e `recover-hom.yml`, seção 3.23) estão instalados em
`.github/workflows/` desde o PR #357, com os moldes mantidos em `pipeline/hom/`. A política
`policies/promotion/HOM.json` está habilitada para `dotnet10` e `nodejs24` (a `dotnet10` desde o #450), e a promoção HOM exige uma janela operacional com
resultado DEV admissível. Esse resultado existe: a release `r47062944127-a1` do ciclo `47062837709` (#179, comentário
7372105461). A primeira promoção HOM foi executada na janela 2: `promote-hom.yml` `47150577464` (tentativa 1, sobre a `develop`
`94cf467e`), com aprovação por política `47150157652` e leitura independente `PROMOTED`; o aceite está no #42 (comentário
7399010511). **Isso é uma promoção, de uma release de uma unidade:** o elo automático do resultado DEV para a HOM está
implementado (job `hom` do `cycle-dev.yml`, #367, `develop` `b31cfa20`; seção 3.12 do capítulo 3) e **desligado**
(`CYCLE_HOM_ENABLED` ausente), sem run automático; a promoção aceita foi despachada à mão (`workflow_dispatch`), e a
recorrência não foi demonstrada.

**Recusas e recuperação aplicáveis.** Cada workflow recusa antes de escrever quando a entrada, a ref ou o SHA não bate
(seção 8.4). Ao parar, o ciclo registra `HOLD` e não repete nada; a retomada do ciclo parado é
`cycle-dev.yml` com `resume_run` (3.12). O reparo de uma operação de promoção é `reconcile` e `promote --resume`,
dentro do alcance dos runbooks; `recover` não existe.
