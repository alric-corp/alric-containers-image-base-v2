# Saúde operacional da V2: sinais, alertas, donos e prazos (KI-33)

| Informação | Valor |
| --- | --- |
| Data | 2026-11-02 |
| Tarefa | KI-33, [Issue #48](https://github.com/alric-corp/alric-containers-image-base-v2/issues/48), `LOCAL:OPS-SAUDE-DEFINICAO`; entrada da [KI-34](https://github.com/alric-corp/alric-containers-image-base-v2/issues/49) |
| Pedido | [`IMPLEMENTATION_REQUEST`](https://github.com/alric-corp/alric-containers-image-base-v2/issues/48#issuecomment-6570821646) do Kiro Conductor, de 2026-11-02T06:38:55Z; SHA-256 do corpo `7c3b8a80bd45d4a769e9c6a2ca94203a2196f2ce6ca9a9d51ee49df98a31ab83` |
| Correção | [`IMPLEMENTATION_REQUEST`](https://github.com/alric-corp/alric-containers-image-base-v2/issues/48#issuecomment-6584656595) da correção, de 2026-11-02T18:11:34Z; SHA-256 do corpo `0c09b757f5b6f13b1be95cb34c79c63936a8954b2cde9e3566929d3dcf8baaef`. Corrige o F1 e o F2 do [`REVIEW_RESULT`](https://github.com/alric-corp/alric-containers-image-base-v2/issues/48#issuecomment-6581967509) do Codex sobre `1439f8f7fc56d9dc8670ff14cb1e004ae5378101`: o SL-01 passa a ser a idade desde o fim do soak (§5.2, §8, D-KI33-3, D-KI33-7, N-01); os sinais compostos só dão FALHA sob observação coerente (§6, §5.2, §10, D-KI33-6); e os cenários H-4, H-5, I-4, I-5 e I-6 (§7) |
| Segunda correção | [`IMPLEMENTATION_REQUEST`](https://github.com/alric-corp/alric-containers-image-base-v2/issues/48#issuecomment-6588802307) da segunda correção, de 2026-11-02T21:23:19Z; SHA-256 do corpo `06195e54ff85b48219e38f5316f514ac48e50f634c5b83906a1b5008a1f03b0b`. Corrige o F1-R e o F2-R do [`REVIEW_RESULT`](https://github.com/alric-corp/alric-containers-image-base-v2/issues/48#issuecomment-6587323838) do Codex sobre `e1563a7ed188b9136872fde6c97432f197b287aa`: a idade desde o fim do soak e a duração entre observações deixam de ser dadas como limites da espera, com as premissas que garantiriam esses limites (§5.2, §8, D-KI33-7, §15); e o GO/NO_GO confirma só o que `plan` e `inspect` examinam (§6, §15) |
| Estado | **PROPOSTA documental e offline.** Nenhum monitor, alarme, canal, workflow, limiar ou SLA foi criado. Nada aqui está implementado, configurado ou validado na AWS ou no GitHub Actions |
| Base | `8ed37a731d9bf4257699c621891573ee7b99d45c` (`develop` local, aceite técnico do owner; não está no remoto) |
| Autor | Claude Code. Revisão independente: Codex. Aceite: owner, depois do PASS |
| Arquivo | só este: criado em `1439f8f`, alterado só pelas duas correções |

## 1. Objetivo e limites

Este documento define o que significa saúde da Factory V2 e como cada alerta chega a um responsável. Cobre a execução, os estados, os holds e o catálogo com procedência. Para cada sinal, diz a origem, o critério observável, a severidade proposta, o responsável, o prazo e a ação. Os valores que ainda não foram decididos aparecem como decisão nominal do owner.

Pelo pedido e pelo §5 do #48, este documento não:
- cria monitor, alarme, canal, SLA ou limiar obrigatório, nem inventa limiares ou canais;
- exige o monitor Wolfi da KI-17 antes da aprovação da proposta;
- muda contrato, roadmap, acordo, catálogo, `policies/`, `src/`, `tests/` ou `.github/`;
- chama a AWS ou a API do GitHub para escrever, nem executa workflow.

Saúde aqui não é a conclusão verde de um job. É um resultado de três estados, **SAUDÁVEL**, **FALHA** ou **INCONCLUSIVO**, calculado de leituras com classe conhecida (§4). Uma leitura que não conclui nunca vale como "saudável" nem como "ausente".

## 2. Marcas, fontes e leituras

### 2.1 Marcas

Cada afirmação normativa leva uma marca:
- **[REQ]** requisito contratado, com a fonte;
- **[PROP]** proposta deste autor, que só vale depois do aceite;
- **[PREM]** premissa, com o que a confirmaria;
- **[ND]** dado indisponível, com quem o confirma;
- **[DEC]** decisão do owner: existente (DEC do levantamento ou decisão de contrato), ou nova e marcada como proposta (`D-KI33-n`).

### 2.2 Objetos Git citados

`{ALIAS:n}` aponta a linha `n` do objeto abaixo; `{ALIAS:a-b}`, o intervalo.

| Alias | Objeto | Estado declarado |
| --- | --- | --- |
| `RM` | `8ed37a731d9bf4257699c621891573ee7b99d45c:docs/engineering/roadmap-v2.md` | roadmap na base |
| `INV` | `8ed37a731d9bf4257699c621891573ee7b99d45c:docs/engineering/inventario-contratos-v1.md` | inventário na base |
| `PRE` | `8ed37a731d9bf4257699c621891573ee7b99d45c:docs/engineering/decisoes-pre-v2-00.md` | registro na base |
| `CL05` | `8ed37a731d9bf4257699c621891573ee7b99d45c:docs/engineering/contrato-casos-de-uso-cl-05.md` | contrato na base |
| `CL07` | `8ed37a731d9bf4257699c621891573ee7b99d45c:docs/engineering/contrato-adapters-s3-cl-07.md` | contrato na base |
| `CL08` | `8ed37a731d9bf4257699c621891573ee7b99d45c:docs/engineering/contrato-politicas-relogio-cl-08.md` | contrato na base; CO-05 não integrada |
| `CL09` | `8ed37a731d9bf4257699c621891573ee7b99d45c:docs/engineering/contrato-composicao-cli-cl-09.md` | contrato na base; CO-07 não integrada |
| `CL10` | `8ed37a731d9bf4257699c621891573ee7b99d45c:docs/engineering/contrato-ambiente-aws-cl-10.md` | contrato na base; fundação DEV não aplicada |
| `CL11` | `8ed37a731d9bf4257699c621891573ee7b99d45c:docs/engineering/contrato-transporte-s3-cl-11.md` | contrato na base |
| `CL13` | `8ed37a731d9bf4257699c621891573ee7b99d45c:docs/engineering/contrato-registry-ecr-cl-13.md` | contrato na base; CO-08 não integrada |
| `MD` | `8ed37a731d9bf4257699c621891573ee7b99d45c:src/distroless_factory/lifecycle/model.py` | código na base |
| `RU` | `8ed37a731d9bf4257699c621891573ee7b99d45c:src/distroless_factory/lifecycle/rules.py` | código na base |
| `UC` | `8ed37a731d9bf4257699c621891573ee7b99d45c:src/distroless_factory/lifecycle/usecases.py` | código na base |
| `ST` | `8ed37a731d9bf4257699c621891573ee7b99d45c:src/distroless_factory/adapters/s3_states.py` | código na base |
| `RC` | `8ed37a731d9bf4257699c621891573ee7b99d45c:src/distroless_factory/adapters/s3_receipts.py` | código na base |
| `PO` | `8ed37a731d9bf4257699c621891573ee7b99d45c:src/distroless_factory/lifecycle/ports.py` | código na base |
| `V1H` | `alric-corp/alric-containers-image-base@87e59b4f2b5a5a55fa3d23da1cfcd76ab516ee0f:policies/operations/health.json` | V1 aposentada; só referência de lição |
| `V1A` | `alric-corp/alric-containers-image-base@87e59b4f2b5a5a55fa3d23da1cfcd76ab516ee0f:policies/operations/alerting.json` | idem |
| `V1O` | `alric-corp/alric-containers-image-base@87e59b4f2b5a5a55fa3d23da1cfcd76ab516ee0f:scripts/pipeline/operations/operational_health.py` | idem |
| `V1C` | `alric-corp/alric-containers-image-base@87e59b4f2b5a5a55fa3d23da1cfcd76ab516ee0f:docs/operational-alerting-contract.md` | idem |
| `V1D` | `alric-corp/alric-containers-image-base@87e59b4f2b5a5a55fa3d23da1cfcd76ab516ee0f:docs/dev-hom-promotion.md` | idem |
| `V1W` | `alric-corp/alric-containers-image-base@87e59b4f2b5a5a55fa3d23da1cfcd76ab516ee0f:.github/workflows/pipeline-health.yml` | idem |
| `V1E` | `alric-corp/alric-containers-image-base@87e59b4f2b5a5a55fa3d23da1cfcd76ab516ee0f:scripts/pipeline/operations/alert_events.py` | idem |
| `K41` | `e388a65fb2a316dab27d1b784a291ad7d9f44643:docs/engineering/proposta-retencao-custo-ki-41.md` | KI-41, BLOCKED pelo Codex (F3-R) em 2026-11-02; só proposta bloqueada |
| `LEV` | `decisoes-pendentes.md` do levantamento `backlog-v2-20261031T0338Z`, SHA-256 `92506caf115f95b7ce6e5b63df32ac77462a8a124fc29389f7b5efe4acc6d888` | levantamento entregue; não é objeto Git |

Os links relativos apontam para arquivos da base: [`roadmap-v2.md`](roadmap-v2.md), [`contrato-casos-de-uso-cl-05.md`](contrato-casos-de-uso-cl-05.md), [`contrato-composicao-cli-cl-09.md`](contrato-composicao-cli-cl-09.md), [`contrato-ambiente-aws-cl-10.md`](contrato-ambiente-aws-cl-10.md) e [`contrato-registry-ecr-cl-13.md`](contrato-registry-ecr-cl-13.md).

### 2.3 Documentação oficial consultada

As cópias estão no pacote de evidências da entrega, com o SHA-256 abaixo. Nenhuma API foi chamada para escrever, e nada foi reproduzido no GitHub Actions ou na AWS.

| ID | Página | Consulta (UTC) | SHA-256 da cópia |
| --- | --- | --- | --- |
| D01 | <https://docs.github.com/en/rest/actions/workflow-runs> | 2026-11-02T14:44:10Z | `db3a79cb07983fa354c6be4717914c684caa30af421e55438cb1135628ed6dc5` |
| D02 | <https://docs.github.com/en/rest/actions/workflow-jobs> | 2026-11-02T14:44:10Z | `c36c3faed08e21f6921916724726659aff26f15dc0bfdef7913b74e12ec57e9c` |
| D03 | <https://docs.github.com/en/rest/actions/artifacts> | 2026-11-02T14:44:10Z | `89974f5dfbe069b06051178a3fcc6e3333847f8b6ca951b790f166952c84a47f` |
| D04 | <https://docs.github.com/en/rest/actions/workflows> | 2026-11-02T14:44:10Z | `a694a8f5bff66bea3f79ea86210fd1059760588338ffefa477ab21516573f67f` |
| D05 | <https://docs.github.com/en/rest/using-the-rest-api/using-pagination-in-the-rest-api> | 2026-11-02T14:44:10Z | `531f02a4b4b1e6741d99373255b4895d2001fdbce9ebf41278ccbe8af6c53658` |
| D06 | <https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api> | 2026-11-02T14:44:10Z | `3d474f020551d863520a006d85a12a9004f04ff14dfbd15af25331e38a9d562f` |
| D07 | <https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows> | 2026-11-02T14:44:10Z | `5a5687c7eda6b1bb4766c8c0121d1823ebafd6083227f93da757e29f1a9be754` |
| D08 | <https://docs.github.com/en/actions/concepts/workflows-and-actions/notifications-for-workflow-runs> | 2026-11-02T14:44:11Z | `502c253b35ee585bac5182b5437add63da07c11afff447b50a4a64df4d785f6e` |
| D09 | <https://docs.aws.amazon.com/AmazonECR/latest/APIReference/API_DescribeImages.html> | 2026-11-02T14:44:18Z | `bad83f638080d14d2ac2bae4c97d41cdc9b1a5b938b7b2078583ddf929df33d0` |
| D10 | <https://docs.aws.amazon.com/AmazonECR/latest/APIReference/API_ImageDetail.html> | 2026-11-02T14:44:19Z | `ec515c46623e9fbba58999090e4f8ff8f5f2e8e2db2a24108bf310d2df217e59` |
| D11 | <https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetObject.html> | 2026-11-02T14:44:19Z | `a099d0dfcb408f053541f6dd0226af1adc8ff76b053f4f97bd61a1096958a36d` |
| D12 | <https://docs.aws.amazon.com/AmazonS3/latest/API/API_ListObjectVersions.html> | 2026-11-02T14:44:19Z | `27bd3195be2c2918b5ef473b3f1d38ae648c5a15fb666f0b50ae3e75da1913fb` |

### 2.4 Leituras do GitHub (só GET)

| ID | Leitura | Instante (UTC) | Resultado |
| --- | --- | --- | --- |
| L-01 | `GET /repos/{repo}` | 2026-11-02T14:45:53Z | repositório privado; branch padrão `develop` |
| L-02 | `GET /repos/{repo}/actions/workflows` | 2026-11-02T14:45:53Z | um workflow, o `dynamic/dependabot/update-graph` gerido pelo GitHub, `active`; nenhum workflow da V2 |
| L-03 | `GET /repos/{repo}/actions/runs` | 2026-11-02T14:45:53Z | um run, desse workflow dinâmico, de 2026-10-31 |
| L-04 | `GET /repos/{repo}/actions/artifacts` | 2026-11-02T14:45:54Z | zero artifacts |
| L-05 | `GET /repos/{repo}/branches` | 2026-11-02T14:45:54Z | uma branch, `develop`, em `c9111d9` |
| L-06 | Issues #30, #31 e #56, com comentários | 2026-11-02T14:40:31Z | KI-17 e KI-18 sem comentários nem entrega; KI-41 BLOCKED em `e388a65` (F3-R), às 06:40:20Z |
| L-07 | Issues #49 e #50 | 2026-11-02T14:56:18Z | KI-34 depende desta KI-33 e da KI-21; KI-35 trata dos runbooks |
| L-08 | o pedido, o #48 e o parecer da KI-30 | 2026-11-02T14:37:20Z | corpo do pedido com o SHA-256 do cabeçalho; F1 da KI-30, separar emissão de uso da credencial |

## 3. Requisitos contratados e o que a V1 ensinou

### 3.1 Requisitos [REQ]

| # | Requisito | Fonte |
| --- | --- | --- |
| Q-01 | A V2 só está pronta com "saúde e alertas com dono e prazo" | {RM:23} |
| Q-02 | M4-03 fica pronta com o "job de saúde verde", depende da M4-01 e entra na etapa "depois"; o cron só entra depois dos runs manuais | {RM:117}, {RM:115} |
| Q-03 | Lição da V1 a aplicar: "alerta de saúde falhando por prazo vencido sem dono (alertas com dono e prazo)" | {RM:57} |
| Q-04 | As métricas são redesenhadas: `stable_age_hours` "mede o fluxo errado" | {PRE:46}, {INV:212} |
| Q-05 | A visão de saúde só conta `PROMOTED` confirmado | {CL05:94}, {UC:374-375} |
| Q-06 | A recusa por gate não é gravada: aparece só no relatório e na visão de saúde | {CL05:286} |
| Q-07 | `PlanPromotion` nunca escreve; `reconcile --mode inspect` lê, classifica e não escreve | {CL05:64}, {UC:186}, {CL05:179} |
| Q-08 | Uma leitura que não conclui encerra a tentativa e nunca vale como ausência; um erro de porta nunca vira estado vazio | {CL05:87}, {CL05:112} |
| Q-09 | A persistência dos relatórios e a saúde ficam com a M4-01 e a M4-03 | {CL09:1035} |
| Q-10 | Em cada instante, no máximo uma invocação da CLI contra o destino; nenhuma outra roda em paralelo com uma escrita | {CL09:850} |
| Q-11 | A data de uma entrada de política nunca é comparada com o relógio; saúde fica fora do `PolicyProvider` | {CL08:496}, {CL08:877} |
| Q-12 | A trava do Actions não exclui escritores fora dela; a exclusão é organizacional | {CL05:208}, {CL09:866} |

### 3.2 Fatos da V1, só como lição

A V1 foi aposentada; sua saúde "mede recursos destruídos" {INV:21}. Os fatos abaixo vêm do Git da V1 e não são requisitos da V2.

| # | Fato da V1 | Fonte | Lição para a V2 |
| --- | --- | --- | --- |
| V-01 | O canal implementado era o próprio run do job; `external_destination` era `null` | {V1H:8-12}, {V1W:14-17} | a falha de um job não tem destinatário declarado (R-2, §4.3) |
| V-02 | A política tinha dono e escalonamento nominais, mas a entrega não estava ligada a eles | {V1H:3-7}, {V1C:13-15} | dono no arquivo não basta: falta destino com read-back e ACK |
| V-03 | O `execution_scope` tinha `review_by` 2026-09-30; o health alertava todo dia depois da data | {V1H:66-75}, {V1O:506-516} | uma data vencida virou alerta permanente sem quem o tratasse (R-4) |
| V-04 | O ACK era exigido e nunca registrado; o adapter de Issues ficou desligado | {V1A:33-41}, {V1C:15} | um alerta sem ACK lido de volta não prova atendimento |
| V-05 | O proxy de `stable_age_hours` lia a promoção HOM e o fluxo anterior, não o DEV | {V1C:21-24} | o sinal não via o incidente que devia ver |
| V-06 | No incidente DEV, "os workflows ficaram verdes sem mover `stable`" | {V1D:189-193} | run verde não é saúde |
| V-07 | Limiares 30 h de publicação e 48 h de `stable_age`, sem SLA | {V1H:16-17} | valor histórico, só para comparação no §7; não é proposta |

## 4. Ausente, indisponível e indeterminado (critério 2)

### 4.1 Vocabulário

| Classe | Quando | Nunca vale como |
| --- | --- | --- |
| **AUSENTE** | a fonte respondeu, pelo meio documentado, que o objeto não existe, e a precondição desse meio foi cumprida | saúde, se o contrato esperava o objeto |
| **INDISPONÍVEL** | a fonte recusou a leitura: 401, 403, credencial, permissão, limite de taxa | ausência ou saúde |
| **INDETERMINADO** | a resposta não permite concluir: 5xx, resposta perdida, listagem truncada, formato inesperado, `Indeterminate` da porta | ausência ou saúde |
| **CONFLITO** | a resposta é válida, mas contradiz outro registro: `RecordIntegrityError`, recibos contraditórios, `CONFLICT` da reconciliação | alerta comum: é parada |

[PROP] A ausência ainda se divide:
- **ausente esperado:** nada contradiz a ausência. Por exemplo, o estado, o `stable` e o recibo de um artefato que nunca foi promovido;
- **ausente contraditório:** outro registro diz que o objeto devia existir. Por exemplo, estado ausente com recibo `PROMOTED` ou com `stable` presente (SC-02).

[PROP] **INDISPONÍVEL e INDETERMINADO dão INCONCLUSIVO, nunca SAUDÁVEL.** Uma leitura de saúde só é SAUDÁVEL se todas as leituras exigidas concluíram e nenhum sinal deu falha.

### 4.2 Como cada fonte separa as classes

| Fonte e leitura | AUSENTE | INDISPONÍVEL | INDETERMINADO | Fonte da regra |
| --- | --- | --- | --- | --- |
| estado S3, `GetObject` da chave `v2/DEV/state/<artefato>.json` {ST:33} | 404 `NoSuchKey`, só com `s3:ListBucket` concedido; sem ele, o S3 responde 403 | 403, qualquer código | 404 `NoSuchBucket`, 5xx, outro status, resposta perdida | {CL07:109-111}, D11, {CL10:539} |
| recibos e eventos S3, `ListObjectVersions` mais `GetObject` por versão {RC:90}, {RC:94} | listagem completa, até a página final, sem versão | 403 | página truncada sem continuação, marcador inválido, resposta perdida | {CL11:300-301}, D12 |
| `stable` no ECR, `DescribeImages` por tag | só o par `(400, ImageNotFoundException)` | 401 ou 403, qualquer código | `RepositoryNotFoundException`, `ThrottlingException`, zero ou duas entradas, `nextToken` presente | {CL13:379}, {CL13:405-406}, {CL13:391}, {CL13:363-365}, D09 |
| relatório da CLI (JSON) | o run existiu e não há relatório: a invocação terminou por sinal, com efeitos desconhecidos (SA-02) | saída 2 com `preflight.result` `NOT_CONCLUDED` por `StorageError`, por exemplo 403 `ExpiredToken` | saída 3 (`NOT_CONCLUDED`) ou 70 (`DEFECT`) | {CL09:607}, {CL09:441}, {CL09:603-604} |
| runs e artifacts do Actions, API REST | listagem completa e vazia; artifact listado com `expired` verdadeiro, que é ausência esperada depois da retenção | 401, 403 ou limite de taxa | listagem com próxima página não seguida, ou filtrada no teto de 1.000 resultados | D01, D03, D05, D06 |

Três limites declarados:
- **O 404 do estado não distingue a chave nunca gravada da chave apagada.** O S3 responde 404 `NoSuchKey` para as duas, quando a versão corrente é um marcador de exclusão {CL07:114}. Só o confronto com recibo e `stable` (SC-02) revela a segunda.
- **A ausência no ECR depende de premissa da CL-13.** "Nenhuma imagem tem a tag" é o gatilho provável, não documentado {CL13:382}. A saúde herda essa premissa e não a reforça.
- **Os erros da API do GitHub não estão nessas páginas.** As páginas de referência listam só o 200 dos endpoints de leitura (D01, D03). O que 403, 404 e o limite secundário devolvem, em cada um, é [ND] (N-04).

### 4.3 Regra que impede alerta sem dono

| # | Regra [PROP] | Contra o que da V1 |
| --- | --- | --- |
| R-1 | **Sem dono nominal, destino e prazo, o sinal não existe como alerta.** O contrato de saúde que tiver um sinal sem esses três campos é recusado na carga, antes de qualquer leitura. A recusa vai ao dono do próprio contrato, uma vez por versão do contrato, não a cada run | dono declarado sem efeito (V-02) |
| R-2 | **Uma entrega só conta com read-back no destino.** A falha de um job não é entrega: a notificação de um workflow agendado vai a quem criou o workflow, a quem mudou o cron por último ou a quem o reabilitou (D08). Nenhuma dessas regras liga a notificação ao dono do sinal, e a página não diz como as preferências dessa pessoa afetam o caso agendado (N-03) | canal = falha do job (V-01) |
| R-3 | **ACK lido de volta, com prazo e escalonamento.** O ACK é lido no destino, nunca inferido da entrega. Sem ACK no prazo do sinal, o evento escala para o owner. A V1 já tinha essa regra no contrato, mas sem destino ativo (V-04) **O ACK só vale com o evento de aplicação do rótulo e o `actor` autorizado, comparado por `id` numérico (§4.4, A-1 a A-6). O prazo do sinal é o `ack_deadline` do contrato, sem mudança; o §4.4 (P-1 a P-5) separa os prazos que um evento comprova dos que exigem um limiar de tempo ou uma fonte ainda não definidos. O escalonamento não está implementado: um prazo sem prova de vencimento não escala, não vira prazo cumprido e nunca vira sucesso, resolução nem ACK, e o acompanhamento humano continua necessário.** | ACK `NOT_PROVEN` para sempre (V-04) |
| R-4 | **Data de revisão gera um evento por item e por data, com o dono do item.** O `event_id` estável deduplica as ocorrências, como o G05 da V1 fazia com origem, métrica e assunto {V1E:142-145}. A data vencida nunca deixa o job vermelho todo dia sem dono, e nenhuma regra do lifecycle falha por data {CL08:496}. **O `event_id` identifica a ocorrência (inclui a data UTC) e não muda. O `incident_key` identifica a condição (sem data) e correlaciona as ocorrências da mesma condição: uma condição ativa tem um Issue principal, com as ocorrências no histórico deduplicadas por `event_id`. Fechamento, reabertura e ACK seguem o §4.4 e nunca se presumem de um Issue fechado nem do estado atual dos rótulos.** | `review_by` vencido em alerta diário (V-03); um Issue por dia para a mesma falha persistente |
| R-5 | **Um estado conhecido tem dono e motivo.** Kill switch desligado, unidade fora do escopo e quarentena são decisões: aparecem como CONHECIDO, com o dono da decisão, e nunca como alerta por data | — |
| R-6 | **INCONCLUSIVO repetido escala.** Repetido além de `⟨D-KI33-3⟩` leituras ou horas, o INCONCLUSIVO escala ao dono da fonte que não concluiu. Nunca vira SAUDÁVEL por cansaço | proxy cego tratado como verde (V-05) |

### 4.4 Ciclo de vida do incidente, ACK e prazos (R-3, R-4)

**Vocabulário.** *Ocorrência*: um `Event` (um `event_id`). *Incidente*: as ocorrências com o mesmo `incident_key`. *Issue principal*: o Issue do incidente. *Ciclo*: o intervalo em que um ACK pode valer; começa na criação do Issue principal e a cada reabertura após resolução comprovada (C-3). *Leitura*: tudo que o módulo recebe do provedor de evidências injetado; só conta se for concluída, completa e do ambiente do evento. *Responsável autorizado*: o login do `Event.owner`, verificado e resolvido para o `id` numérico (§5 da emenda da R-4, «Identidade do responsável», comentário 6826318724 da #49; não é o §5 deste documento).

**Regra geral (fail-closed), G-1.** Leitura `UNAVAILABLE`, `INDETERMINATE` ou `CONFLICT`, listagem truncada ou com próxima página não seguida, evento do Issue faltando, histórico contraditório, relatório não confirmado ou evidência ausente **não** é entrega, resolução, ACK nem prazo vencido. O resultado é "não provado" e **nenhuma escrita que dependa do que não foi lido**. O estado atual dos rótulos nunca é prova isolada.

**Identidade e histórico**

- **I-1.** `event_id` e `incident_key` como no §2 da emenda da R-4 («`incident_key`», comentário 6826300376 da #49; não é o §2 deste documento); os dois completos (64 hex) ficam em marcador legível por máquina no Issue principal e em cada registro do histórico. O formato é do módulo e fica no seu docstring.
- **I-2 (Issue principal único).** No máximo **um** Issue por `incident_key`, aberto ou fechado, achado pelo rótulo `factory-alert`, estado `all`, listagem completa; o `incident_key` completo no corpo é a prova, não o título. Dois ou mais com o mesmo `incident_key` = **CONFLITO**: nenhuma escrita, nenhum Issue adotado. Zero com listagem incompleta = **não provado ausente**: não cria.
- **I-3 (ocorrência).** Cada `event_id` entra **uma vez** no histórico. Já presente: nenhuma escrita. Histórico incompleto, paginado sem conclusão ou contraditório (por exemplo, o mesmo `event_id` com `incident_key` diferente, ou dois registros de ciclo incompatíveis): nenhuma escrita.
- **I-4 (entrega).** *Entregue* só se o read-back mostra o marcador do `incident_key`, os rótulos esperados e a ocorrência do `event_id`. Pedido de escrita não é entrega (R-2); entrega não implica ACK (R-3).

**Resolução, fechamento, reabertura**

- **C-1 (resolução comprovada).** Para o incidente K, só com uma leitura posterior L tal que: mesmo ambiente de K; mesmo `contract_sha256` do relatório da última ocorrência de K; `L.started_at` **maior** que o `finished_at` desse relatório (ordem pelos relatórios, não por relógio); a confirmação de L é `CONFIRMED` (`confirm_written`, `health_classification.py:603-613`); L é **coerente** (`coherent` verdadeiro); e o resultado de L é SAUDÁVEL (HEALTHY), que só existe sem INCONCLUSIVO e sem FALHA (`health_classification.py:1456-1463`). **Um Issue não é resolvido porque a falha sumiu de um relatório incompleto, não confirmado, incoerente, de outro ambiente ou de outro contrato.** O SM-02 não se resolve por leitura (a versão recusada só é substituída por outra, que tem outro `incident_key`).
- **C-2 (fechar).** O módulo só planeja fechar com C-1 satisfeita **e** registrada no histórico (transição RESOLVIDO, com a referência à leitura L). Sem C-1, nunca planeja fechar.
- **C-3 (reaparecimento após resolução comprovada).** Ocorrência nova de K, com `event_id` fora do histórico e de relatório posterior à transição RESOLVIDO: Issue fechado, reabrir, remover o rótulo de ACK, abrir o **ciclo n+1** e registrar REABERTO e NOVO_CICLO com o estado anterior; Issue aberto, abrir o ciclo n+1 e remover o ACK sem reabrir. Ocorrência de relatório que não é posterior à transição RESOLVIDO: não avaliada (ordem não provada).
- **C-4 (fechado sem prova de resolução, mesmo ciclo — D-F-3, item 3 do OWNER_DECISION 6826128690 da #49).** Issue fechado **sem** transição RESOLVIDO no histórico é "FECHADO SEM PROVA"; não é resolução (G-1) e **não cria incidente novo**. Com a condição ainda presente (ocorrência nova de K, ou ocorrência de K sem leitura L posterior que a resolva): planejar **reabrir no mesmo ciclo**, registrando REABERTO_SEM_PROVA com o estado anterior. O ACK do ciclo **só é preservado** se A-6 provar que ainda vale; senão o estado é `NOT_PROVEN`.
- **C-5.** Nada disso muda o `event_id`: ocorrências em dias UTC diferentes têm `event_id` diferentes e o mesmo `incident_key` (I-3).

**ACK**

- **A-1 (o que prova).** `ACKED` = o rótulo `factory-alert-ack` presente no read-back **e** um evento `labeled` desse rótulo, na linha do tempo completa do Issue, cujo `actor` é o responsável autorizado (por `id` numérico, §5 da emenda da R-4, comentário 6826318724 da #49), com `created_at` **igual ou posterior** ao início do ciclo, e **sem** evento `unlabeled` do mesmo rótulo depois dele. Rótulo presente sem esse evento = `NOT_PROVEN`.
- **A-2 (estados).** `ACKED`; `NOT_ACKED` (rótulo ausente com linha do tempo completa, ou removido depois, com histórico completo); `NOT_PROVEN` (rótulo sem autoria válida, `actor` ausente (`null`), de outro usuário ou automatizado, eventos incompletos, paginados sem conclusão, indisponíveis ou inconsistentes, responsável não verificado).
- **A-3.** O estado do rótulo reconstruído pelos eventos, em ordem, **tem de coincidir** com os rótulos do read-back; divergência = `NOT_PROVEN`.
- **A-4.** ACK de ciclo anterior não vale no ciclo seguinte (C-3 manda removê-lo; enquanto estiver lá, o estado é `NOT_ACKED`).
- **A-5.** Quem aplicou o rótulo é o `actor` do evento, não o autor do Issue, do comentário nem o executor do módulo. Nome nominal, texto de comentário e presença do rótulo nunca provam isoladamente.
- **A-6 (continuidade do ACK na reabertura do mesmo ciclo).** O ACK é preservado só se **todas** valerem: (a) mesmo `incident_key` e mesmo ciclo; (b) o responsável autorizado atual tem o mesmo `id` e o mesmo `contract_sha256` registrados no registro do ciclo em que o ACK foi provado; (c) o evento `labeled` tem `actor` válido e autorizado (A-1); (d) não há evento posterior que o revogue (`unlabeled`, ou NOVO_CICLO). **Se o responsável, a autoridade de reconhecimento ou o contrato mudou, o ACK antigo não se presume válido:** é `NOT_PROVEN` até haver um novo evento `labeled` por um `actor` autorizado, com `created_at` posterior ao registro que declarou a mudança. Histórico incompleto, paginado sem conclusão, inconsistente ou `actor` não comprovado = `NOT_PROVEN`.
- **A-7.** O módulo não aplica o rótulo de ACK por conta própria. Se o ACK é `NOT_PROVEN`, o módulo não remove nem acrescenta o rótulo `factory-alert-ack` (só C-3 o remove); apenas registra o estado e o motivo.

**Preservação do estado anterior**

- **P-6.** Remoção de ACK, resolução e reabertura **preservam** o estado anterior: cada transição é um **novo** registro no histórico (RESOLVIDO, REABERTO, REABERTO_SEM_PROVA, NOVO_CICLO, ACK_REMOVIDO, RESPONSAVEL_ALTERADO) com o estado anterior, o ciclo, o `id` do responsável, o `contract_sha256` e a referência à evidência; nenhum registro anterior é editado ou apagado. A interface do cliente **não tem** operação de editar nem apagar comentário.

**Prazos (R-3; D-F-2, item 2 do OWNER_DECISION 6826128690 da #49)**

- **P-1.** O `ack_deadline` de cada sinal é o do contrato. O módulo não troca, não encurta e não deduz prazo, e não calcula vencimento automático sem evidência temporal suficiente (D-KI33-3 (c)).
- **P-2 (classes).** Os onze valores de `Deadline` (`health_contract.py:54-63`):

| Classe | Valores | Evidência do vencimento |
| --- | --- | --- |
| Verificável por evento, fonte já existente | `before-next-reading`, `coherent-confirmation` | leitura posterior do mesmo ambiente e contrato, relatório `CONFIRMED` (e, no segundo, `coherent` verdadeiro) |
| Verificável por evento, fonte **ainda não definida** | `before-next-write`, `before-next-window`, `before-next-schedule` | o relatório não traz escrita, janela nem agendamento (`health_classification.py:548-565`); no OS-3a só um provedor de teste simula |
| Exige limiar de tempo | `immediate`, `review-cycle`, `no-time-threshold` | **nunca** provado vencido nem cumprido por leitura |
| Não gera evento | `each-reading`, `none-by-date`, `input-defined` | sinais informativos ou pendentes nunca viram evento (`health_classification.py:1470-1471`) |

- **P-3 (veredito do prazo).** O módulo devolve um de três vereditos, nunca um booleano: `VENCIDO_PROVADO`, `CUMPRIDO_PROVADO` ou `NAO_PROVADO_VENCIDO`. Só as duas primeiras classes de P-2 podem dar um dos dois primeiros:
  - `VENCIDO_PROVADO`: existe evidência do evento do prazo **posterior** à ocorrência, uma leitura do ACK **posterior** a essa evidência, concluída e completa, e o ACK é `NOT_ACKED`.
  - `CUMPRIDO_PROVADO`: o ACK é `ACKED` (A-1) e o `created_at` do `labeled` é **anterior** à evidência do evento do prazo.
  - `NAO_PROVADO_VENCIDO`: todo o resto, e **sempre** a classe de limiar e as que não geram evento. **Não é "prazo cumprido" nem "sem urgência".**
- **P-4 (o que o prazo não faz).** Nenhum veredito de prazo torna o incidente SAUDÁVEL, resolvido ou `ACKED`. Um alerta crítico com `immediate` continua crítico: o módulo não rebaixa gravidade e a ação operacional do contrato continua exigida. A ausência de prazo numérico não é ausência de urgência.
- **P-5 (acompanhamento humano e escalonamento).** O resultado traz `acompanhamento_humano` verdadeiro **sempre que a resolução não está comprovada por C-1**, e nos prazos de limiar mesmo com ACK. O **escalonamento não está implementado:** o módulo não aplica `factory-alert-escalated`, não muda assignee e não notifica; o rótulo fica reservado. Implementação e limiares ficam para fatia posterior, com evidência contratualmente válida.

**Limitações desta fatia (registro operacional, D-F-1, item 1 do OWNER_DECISION 6826128690 da #49).** (1) A resolução automática só vale com leitura integral SAUDÁVEL (C-1): uma condição individual pode permanecer aberta enquanto outra condição impedir a saúde global; o fechamento manual é C-4. (2) A resolução por sinal ou fonte é incremento próprio, sem mudar o classificador. (3) Prazos de limiar, escalonamento e as fontes de escrita, janela e agendamento ficam para fatia posterior. (4) O módulo não prova que as evidências vieram do GitHub, só decide sobre o que o provedor injetado devolve.

## 5. Sinais (critério 1)

### 5.1 Como ler a tabela

- **Origem:** a fonte e a leitura. O §9 diz o que se envia e o que se lê de volta em cada uma.
- **Severidade proposta [PROP]:** `crítica` (parar escritas no destino), `alta` (antes da próxima janela), `média` (no ciclo de revisão) e `informativa` (só visível). A tabela final é a `⟨D-KI33-4⟩`.
- **Responsável:** um papel proposto [PROP]; o nome é a `⟨D-KI33-1⟩`. "Operador da janela" é quem a CL-09 §10.1 registra como operador da sessão {CL09:840}.
- **Prazo:** quando o contrato já fixa um evento, o prazo é esse evento. Por exemplo, a próxima escrita no destino exige `inspect` com 0 ou as pendências listadas no registro {CL09:858}. Um prazo em horas é sempre `⟨D-KI33-3⟩`.

### 5.2 Tabela de sinais

| ID | Sinal | Origem | Critério observável | Severidade proposta | Responsável | Prazo | Ação |
| --- | --- | --- | --- | --- | --- | --- | --- |
| SA-01 | Resultado de uma invocação de escrita | relatório JSON do `promote` ou do `repair` {CL09:707-708} | `exit_code` 3 ou 70 | alta | operador da janela; nome `⟨D-KI33-1⟩` | antes da próxima escrita no destino {CL09:858} | `reconcile --mode inspect` antes de tudo {CL09:603-604}; nova janela para qualquer reparo |
| SA-02 | Relatório ausente de um run que existiu | run do Actions e artifacts do run (D01, D03) | run `completed` cujo relatório não aparece na listagem completa dos artifacts do run; um artifact listado com `expired` verdadeiro é o SD-03, não este sinal | alta | dono do workflow; nome `⟨D-KI33-1⟩` | antes da próxima escrita no destino | tratar como invocação interrompida: `inspect` com `--operation` do run |
| SA-03 | Agendamento sem run | lista de runs com `event=schedule` (D01, D07) | nenhum run criado no intervalo `⟨D-KI33-3⟩` depois do horário esperado | média | dono do workflow; nome `⟨D-KI33-1⟩` | `⟨D-KI33-3⟩` | conferir SA-04; o `schedule` pode atrasar ou descartar jobs sob carga (D07) |
| SA-04 | Workflow desabilitado | estado do workflow (D04) | `state` em `disabled_manually`, `disabled_inactivity` ou `disabled_fork` | alta | owner | antes do próximo horário agendado | decidir: reabilitar (quem reabilita passa a receber a notificação, D08) ou registrar como CONHECIDO |
| SA-05 | Job cancelado ou com tempo esgotado | `conclusion` do run e dos jobs (D01, D02) | `cancelled` ou `timed_out` num workflow de escrita | alta | operador da janela; nome `⟨D-KI33-1⟩` | antes da próxima escrita no destino | holds e efeitos desconhecidos {CL09:868}: `inspect` com o `op_id` do run |
| SH-01 | Hold aberto sem invocação em curso | `reconcile --mode inspect` por descoberta {UC:818-819}, cruzado com o status do run do `op_id` (D01) | classe `INCOMPLETE`, `PROMOTED_INCOMPLETE`, `PROMOTED_UNVERIFIED` ou `FAILED` {CL05:186-190} e o run do `op_id` não está `in_progress` | alta | operador da janela; nome `⟨D-KI33-1⟩` | antes da próxima escrita no destino | seguir a classe: `repair` só em janela; `INCOMPLETE` só por operação nova ou recovery {CL05:189} |
| SH-02 | Hold sem operação | inspect | classe `V1_HOLD` {CL05:193} | crítica | owner | imediato: parar escritas | a V2 não adota nada da V1 (DEC-36 {LEV:22}), então um hold sem `operation` não tem origem legítima; investigar o escritor |
| SH-03 | Conflito de registros | inspect; `RecordIntegrityError` em qualquer leitura | classe `CONFLICT` {CL05:192} | crítica; a classe `CONFLICT` só sob observação coerente, e fora dela é INCONCLUSIVO até a confirmação (§6) | owner | imediato: parar escritas; com `CONFLICT` fora da observação coerente, até a confirmação coerente | parar; nenhum reparo |
| SH-04 | Leitura de saúde inconclusiva | qualquer leitura do §4.2 | INDISPONÍVEL ou INDETERMINADO | média; alta se repetido além de `⟨D-KI33-3⟩` (R-6) | dono da fonte que não concluiu; nome `⟨D-KI33-1⟩` | `⟨D-KI33-3⟩` | repetir; com INDISPONÍVEL, conferir identidade e permissão (D-KI33-5) |
| SH-05 | Regressão do estado | estado e histórico de recibos da unidade, numa observação coerente (§6) | estado sem hold cuja `current` precede a release do recibo `PROMOTED` mais novo da unidade | crítica sob observação coerente; fora dela, INCONCLUSIVO até a confirmação (§6) | owner | imediato sob observação coerente: parar escritas; fora dela, até a confirmação coerente | sob observação coerente: escritor estranho provável (G1); `inspect --operation` da operação do recibo; nenhum reparo sem decisão. Fora dela: confirmar antes de concluir (I-5) |
| SC-01 | `stable` diverge do estado | estado e `read_stable` do artefato, numa observação coerente (§6); `STABLE_DIVERGED` no plano {RU:137-138} | estado sem hold e `digest` diferente do `stable` lido | crítica sob observação coerente; fora dela, INCONCLUSIVO até a confirmação (§6) | owner | imediato sob observação coerente: parar escritas; fora dela, até a confirmação coerente | sob observação coerente: um escritor fora da serialização mudou o estado ou o `stable`; a V2 bloqueia, não adota {CL13:387}. Fora dela: confirmar com uma leitura coerente antes de concluir; uma promoção legítima entre as duas leituras dá a mesma divergência (I-4, I-6) |
| SC-02 | Estado ausente contraditório | estado, `stable` e recibos, numa observação coerente (§6) | estado AUSENTE com `stable` presente ou recibo `PROMOTED` da unidade | crítica sob observação coerente; fora dela, INCONCLUSIVO até a confirmação (§6) | owner | imediato sob observação coerente: parar escritas; fora dela, até a confirmação coerente | possível exclusão {CL07:114}; listar as versões da chave numa leitura autorizada |
| SC-03 | `stable` arquivado | `read_stable` | `imageStatus` `ARCHIVED` ou `ACTIVATING` {CL13:370} | crítica | owner | imediato | `RecordIntegrityError`: a V2 exclui arquivamento (P-ARC) {CL13:399-400} |
| SC-04 | Cobertura do catálogo | catálogo de 18 artefatos e política do ambiente | cada artefato classificado como coerente, em hold, ausente esperado ou com sinal; nenhum sem classe | informativa | dono do contrato de saúde; nome `⟨D-KI33-1⟩` | a cada leitura | um artefato sem classe é defeito da leitura, não do destino |
| SL-01 | Release elegível não promovida, pela idade desde o fim do soak | plano `EXECUTABLE`; o fim do soak, `Approval.approved_at` mais o soak da política vigente, pelas portas ou pelo relatório (D-KI33-7) | plano `EXECUTABLE` e `agora - (approved_at + soak) > ⟨D-KI33-3⟩` | média | operador da janela; nome `⟨D-KI33-1⟩` | `⟨D-KI33-3⟩` | conferir por que a release não foi promovida: um impedimento retirado há pouco, como a quarentena do H-4, ou a janela não aberta; registrar o motivo. A idade não é a espera elegível nem um limite dela (§8), e o relatório da CLI não traz nem o fim do soak (N-01, D-KI33-7) |
| SL-02 | Plano bloqueado por fato, não por decisão | `plan.status` `BLOCKED` e os motivos da release mais nova {CL09:756} | motivo `STABLE_DIVERGED`, `WATERMARK_AHEAD` ou `PRODUCER_ORDER_UNDEFINED`; ou `AMBIGUOUS` | alta; crítica com `STABLE_DIVERGED` sob observação coerente, que fora dela é INCONCLUSIVO até a confirmação (§6) | owner | antes da próxima janela | seguir SC-01 ou SH-05; `AMBIGUOUS` não se desempata {CL05:80} |
| SL-03 | Estado conhecido por decisão | plano `DISABLED`; motivos `POLICY_DISABLED`, `APPROVAL_MISSING`, `QUARANTINED`, `OUTSIDE_POLICY_SCOPE` | o motivo é decisão registrada | informativa | dono da decisão; nome `⟨D-KI33-1⟩` | nenhum por data (R-4, R-5) | só visível; `DISABLED` sai com 1 de propósito {CL09:621} |
| SL-04 | Recusa ou falha local de unidade | relatório do `promote` (`execution.units[].outcome`) {CL09:757} | `REFUSED` ou `FAILED` numa unidade | média | dono da unidade; nome `⟨D-KI33-1⟩` | `⟨D-KI33-3⟩` | ler o gate; consumir o estado de suporte da KI-18 e o resultado da KI-17, se adotados (§11.3) |
| SL-05 | Gate do destino reprovado | bloco `gates` do relatório JSON {CL09:712}: o do `plan` da própria leitura (A-4) e, na leitura que segue um `promote` ou um `repair` no mesmo job, o dessa invocação (A-5) {CL09:473-475} | um check com `result` `FAILED` {CL09:486}, num relatório válido e correspondente à invocação (§6); no `plan`, com `EXECUTABLE`, `gates.passed` `false` e saída 1 {CL09:614} | alta (motivo no §6) | owner, pela D-KI33-1 (b) | antes da próxima janela de escrita no destino, sem limiar de tempo (D-KI33-3 (c)) | não abrir janela: o GO/NO_GO dá NO_GO {CL09:859}; o owner confere se a mudança foi dele ou da fundação e corrige a configuração fora da fábrica, que não tem essa permissão {CL09:465}, ou investiga quem a mudou, como no SH-02; um `plan` novo com todos os checks `PASSED` encerra o sinal |
| SM-01 | Leitura de saúde ausente | registro das leituras de saúde, fora do próprio job (D-KI33-8) | nenhuma leitura de saúde concluída em `⟨D-KI33-3⟩` | alta | dono do contrato de saúde; nome `⟨D-KI33-1⟩` | `⟨D-KI33-3⟩` | o job não detecta a própria ausência; quem observa é a `⟨D-KI33-8⟩` |
| SM-02 | Contrato de saúde inválido | carga do contrato | um sinal sem dono, destino ou prazo; severidade ou fonte desconhecida (R-1) | alta | dono do contrato de saúde; nome `⟨D-KI33-1⟩` | antes da próxima leitura | corrigir o contrato; nenhuma leitura roda com contrato inválido |
| SD-01 | Insumo da KI-17 | resultado do monitor Wolfi da KI-17, quando adotado | o resultado marca retirada anunciada ou APK sem cópia retida numa imagem aprovada | `⟨D-KI33-4⟩` | dono do monitor da KI-17; nome `⟨D-KI33-1⟩` | o da KI-17 | consumir; sem o insumo, o sinal fica "não aplicável", nunca falha (§11.3) |
| SD-02 | Insumo da KI-18 | estado de suporte por unidade da KI-18, quando adotado | o estado da unidade promovida não é suportado, ou a evidência datada falta | `⟨D-KI33-4⟩` | o dono do `review_by` da KI-18 | o da KI-18 | consumir; o teste de `review_by` é da KI-18, não deste job (§11.3) |
| SD-03 | Insumo da KI-41 | retenção declarada dos artifacts (RT-11 da KI-41, proposta bloqueada) {K41:310} | relatório de run AUSENTE antes do fim da retenção declarada | `⟨D-KI33-4⟩` | dono da política de retenção; nome `⟨D-KI33-1⟩` | `⟨RD-09⟩` da KI-41 | sem a política, a saúde usa só `expired` e `expires_at` do GitHub (D03) e não infere retenção |

Fora da tabela, de propósito:
- **`stable_age` não é sinal desta proposta (§8).**
- **Custo e orçamento ficam com a M4-10.** "Alarmes de orçamento e custo" são da M4-10 {K41:134}, e a saúde não os duplica.
- **HOM e recovery não têm sinais aqui.** Não existem na base. Os mesmos sinais valem para HOM quando a M2-06 e a M3-13 existirem, com responsáveis próprios `⟨D-KI33-1⟩`.

## 6. Contrato de três estados

[PROP] Cada leitura de saúde produz um resultado por destino:
- **FALHA** se algum sinal da tabela deu falha, local ou crítica;
- **INCONCLUSIVO** se nenhum deu falha e alguma leitura exigida foi INDISPONÍVEL ou INDETERMINADA;
- **SAUDÁVEL** só no resto, com todas as leituras exigidas concluídas.

Uma falha conhecida prevalece sobre uma leitura incompleta, mas o relatório lista as duas. CONHECIDO (SL-03) e "não aplicável" (SD-01 a SD-03 sem insumo) não mudam o resultado e continuam visíveis.

**Observação coerente.** [PROP] Alguns sinais comparam leituras de objetos diferentes. São os **sinais compostos**:
- o SH-05, que compara estado e recibos;
- o SC-01, que compara estado e `stable`;
- o SC-02, que compara estado, `stable` e recibos;
- a classe `CONFLICT` do SH-03, que a reconciliação tira de vários registros {CL05:192};
- o SL-02 com `STABLE_DIVERGED`, que o plano tira da mesma comparação do SC-01 {RU:137-138}.

Essas leituras não são atômicas: são objetos diferentes, no S3 e no ECR. Uma promoção legítima entre duas delas produz uma divergência que nenhum escritor estranho causou (I-4, I-5).
- **Quando é coerente.** Uma observação é coerente quando todas as leituras de uma comparação rodam dentro da serialização do mesmo destino, sem invocação de escrita entre a primeira e a última {CL09:850-851}.
  - Com a D-KI33-6 (a), é a leitura no grupo de concurrency do destino.
  - Com a (c), é a leitura entre duas invocações de uma janela, depois de observado o código de saída da anterior.
- **Sob observação coerente,** a divergência é FALHA com a severidade da tabela. Nenhuma escrita serializada cai entre as leituras, e uma promoção legítima termina coerente ou deixa hold (I-3). A divergência só pode ter vindo de um escritor fora da serialização, estranho ao G1 (F-3, F-4, F-5).
- **Fora dela,** a divergência é INCONCLUSIVO, com a severidade do SH-04, até uma confirmação coerente. Isso vale para a D-KI33-6 (b) e para a leitura do I-3.
  - A confirmação é uma leitura coerente nova. No I-4 e no I-5, ela dá SAUDÁVEL. No I-6, a reescrita externa real continua lá e dá FALHA crítica.
  - A releitura não é um algoritmo de leitura consistente sob concorrência: ela só vale quando é coerente.
  - O GO/NO_GO de toda janela de escrita roda `plan` e `inspect` dentro da serialização, antes da primeira escrita {CL09:856-860}. Ele confirma só o que os critérios dele conferem: a saída do `inspect`, e a saída, o status e o vencedor do `plan`. Não substitui a confirmação dos sinais compostos:
    - as regras do `plan` não recebem os recibos {RU:94-95}, e o `inspect` do GO/NO_GO, sem `--operation`, descobre as operações pelos holds {CL09:560}, {UC:818-819}: sem hold, não lê recibo. No F-4, os dois saem com 0, e o SH-05 é verdadeiro (§7.2, item 1);
    - o `STABLE_DIVERGED` só dá NO_GO quando tira o plano de `EXECUTABLE` ou muda o vencedor, como no F-3. No DEV, ele é motivo local, fora dos motivos globais {RU:27-30}: com outra unidade elegível, a release continua elegível {RU:172-174}, o plano fica `EXECUTABLE`, e o motivo aparece só na decisão da unidade;
    - a confirmação de cada sinal composto roda as comparações do próprio sinal, sob observação coerente.
- **No SH-01,** o status do run do `op_id` é lido antes do `inspect`. Um hold visto depois de o run aparecer terminado sobrou dele. Na ordem inversa, o run pode terminar entre as duas leituras, e o hold de uma escrita em curso pareceria abandonado.
- **Mecanismo e limite.** A coerência vem da serialização contratada {CL09:850}, não de um snapshot dos dois serviços. Ela exclui as escritas dos participantes do grupo ou da janela. Uma escrita de quem não participa continua podendo cair entre as leituras, e é justamente o que a FALHA acusa.

A saúde é leitura. [PROP] O leitor de saúde só chama métodos de leitura: `plan` e `reconcile --mode inspect` pela CLI, ou as leituras das portas. Nunca `promote` nem `repair`. A simulação do §7 mede isso: zero chamadas de escrita e zero versões novas no bucket, em todos os cenários. Isso não muda a natureza da credencial que lê (§10).

**Gates do destino reprovados (SL-05).** [DEC] Regra do owner de 2026-11-03 ([registro](https://github.com/alric-corp/alric-containers-image-base-v2/issues/48#issuecomment-6596210510)): **um gate obrigatório explicitamente reprovado, com evidência válida e correspondente à operação, não pode resultar em SAUDÁVEL.** A lacuna é a do [parecer da KI-34](https://github.com/alric-corp/alric-containers-image-base-v2/issues/49#issuecomment-6595418772), resposta 1: com a regra de `1e018a9`, um `plan` `EXECUTABLE` com um check `FAILED` dava SAUDÁVEL, porque nenhum sinal lia os gates. [PROP] A emenda, pedida no [`IMPLEMENTATION_REQUEST`](https://github.com/alric-corp/alric-containers-image-base-v2/issues/48#issuecomment-6596211317) de SHA-256 `29a36e69516666e836a403a8ff768cb3c76c7d64900989d88798cb46210cf6b5`, aplica a regra como abaixo. A CL-09 e a CL-13 em `7d0d9ae36e5baa086f1e73e1f8e407257a43d989` são os mesmos objetos dos aliases `CL09` e `CL13` (blobs `a750436` e `aa8eaa3`), e as linhas citadas valem nas duas bases.

- **De onde sai.** Do bloco `gates` do relatório da CL-09, `{"passed": true, false ou null, "checks": [{"check", "detail", "permission", "result"}]}`, que é `null` quando os checks não rodaram {CL09:712}.
  - Os checks rodam no `plan` e no `promote` depois de um plano `EXECUTABLE`, no `repair` antes da reconciliação, e nunca no `inspect` {CL09:473-476}.
  - O SL-05 lê o `gates` do `plan` da própria leitura (A-4) e, na leitura que segue um `promote` ou um `repair` no mesmo job (§11.2), o do relatório dessa invocação (A-5).
  - No `plan`, `EXECUTABLE` sai com 0 quando `gates.passed` é `true`, com 1 quando é `false` e com 3 quando é `null` {CL09:614}, e o `outcome` é `DONE`, `DECLINED` ou `NOT_CONCLUDED` {CL09:600-603}. Nenhum outro sinal lia a saída 1 com `EXECUTABLE`: o SA-01 só toma 3 ou 70 de uma escrita, o SL-04 só lê unidades executadas, e o SL-02 só lê `BLOCKED` e `AMBIGUOUS`.
- **Quais gates contam.** Todos os checks do bloco são obrigatórios. Qualquer `FAILED` dá `passed` `false` {CL09:469}, e `false` recusa todas as unidades do `promote` e o reparo {CL09:473}, {CL09:475}. O contrato não tem check opcional, e nenhum check é pulado {CL09:538}.
  - **Contratados em DEV:** `records-bucket-versioning`, `records-bucket-policy` e `registry-repositories` {CL09:455-459}. A composição DEV recusa um backend de registry que não contribua o terceiro {CL09:469}.
  - **Hoje, no código:** nenhum. Nos objetos Git de `7d0d9ae` e do `develop` de 2026-11-03 (`34e8d58`), não existem `composition.py`, `adapters/destination.py` nem `drivers/s3_configuration.py`. Os dois checks do bucket chegam com a CO-07 {CL09:932}.
  - **Com a CO-08:** chega o `registry-repositories`, pela entrada registry da composição, que converte o `RepositoryCheck` de `check_destination` no check da CL-09 {CL13:800}, {CL13:310}.
  - **Depois:** os backends de registros e de verificação podem contribuir checks próprios, na ordem `releases`, `registry`, `verifier` {CL09:469}. Quais serão é [ND] até a CL-12 e a CL-14. Pela regra de agregação, cada um conta como os outros. Até lá, o modo AWS da CLI continua recusado {CL09:18}.
  - **HOM e recovery:** a CL-09 só contrata os checks de DEV {CL09:453}. O SL-05 vale para esses destinos quando os gates deles existirem, como os outros sinais (§5.2).
- **Evidência válida e correspondente.** Um relatório só é evidência do SL-05 se passar nas seis conferências abaixo. Cada uma compara o que a leitura pediu com o que leu de volta.
  1. **Forma:** `record` `operation-report`, `schema_version` 1 ou 2, despachado pela versão, e o `command` esperado {CL09:701-703}; no 2, as chaves do 1 mais `verifier`, na forma do §9.8 da CL-09 em `879b339fef8d1678dca6b4d82dad65305e45eb19` e na coerência mínima com o resto do relatório (§9.10), com `NOT_PROVIDED` recusado; outra versão é recusada; `passed` booleano ou `null`; cada check com as quatro chaves e `result` `PASSED`, `FAILED` ou `NOT_CONCLUDED` {CL09:484-487}; nenhum check repetido; em DEV, os três contratados.
  2. **Agregado:** `passed` é o que a regra do §6.2 da CL-09 dá aos checks {CL09:469}. Esse é o julgamento dos checks, e o código de saída não o refaz. `exit_code` e `outcome` só precisam ser os que o §8 dá a esse `passed` e ao resto do relatório:
     - no `plan`, os do §8.2 {CL09:614}; no `repair`, `error.kind` `GATES`, com saída 1 ou 3 {CL09:475}; no `promote` com `null`, `INVALID_CONTEXT` e saída 3 {CL09:630};
     - no `promote` com `false`, nenhuma unidade é executada {CL09:473}: nenhuma fica `PROMOTED`, `FAILED` ou `UNRESOLVED`. A execução, porém, continua depois dos checks: antes de recusar as unidades, o caso de uso confere o `op_id`, refaz o plano e lê os gates das imagens {UC:452-460}, e uma leitura que falha aí termina a tentativa. O código é o que a tabela do §8.3 dá a essa execução {CL09:625-634}: 1 com todas as unidades `REFUSED` {CL09:628}; 3 com `ENDED` por `OPERATION_INCOMPLETE`, `OPERATION_REUSED`, `STALE_PLAN`, `PORT_ERROR` ou `INVALID_RECORD` {CL09:631-633}; ou 70, com `error.kind` `DEFECT`, quando outra exceção, como a credencial que expira, interrompe a execução, e o relatório traz os blocos já calculados {CL09:659}. `INVALID_CONTEXT` com `false` contradiz o contrato, que só o dá com `null` {CL09:630};
     - nas saídas 3 e 70 do `promote`, os checks concluíram e a execução não. O SL-05 sai dos checks, e a saída é o SA-01 do mesmo relatório (§5.2), listado à parte (B-32, B-35). No `plan` e no `repair`, nada roda depois dos checks com `false` {CL09:474}, {CL09:475}, e as saídas continuam as de cima.
  3. **Mesmo ambiente:** `environment` e `configuration.environment` são o ambiente do destino lido {CL09:704}, {CL09:710}. `preflight.result` é `MATCH`, que confere a conta e a role da sessão contra a configuração {CL09:438}, {CL09:449}. Os checks do bucket levam `ExpectedBucketOwner` com a conta configurada, e o de repositórios, o `registryId` {CL09:457-459}, {CL09:462}.
  4. **Mesmo destino:** `provenance.config_sha256` é o SHA-256 do arquivo de configuração do destino que a leitura passou à CLI {CL09:724}. A conta, a região e o bucket ficam nesse arquivo, não no contrato de saúde (§11.1).
  5. **Mesma invocação:** o relatório é o único documento da saída padrão da invocação {CL09:685}, com o `op_id` pedido em `--op-id` {CL09:705}, e o `exit_code` do documento é o código que o processo devolveu. No relatório de um `promote` ou `repair`, o run do `op_id` é o do workflow de escrita da janela (A-7).
  6. **Atual:** depois da invocação do relatório, nenhuma outra invocação de escrita da fábrica rodou no destino. Toda escrita da fábrica só roda com `passed` `true` {CL09:473}, {CL09:475}, então um `FAILED` anterior a ela foi superado. A ordem vem do job e da serialização (D-KI33-6 (a); {CL09:850-851}), não do relógio: `started_at` e `finished_at` vêm do relógio de parede de cada invocação e só delimitam o intervalo em que os checks rodaram {CL09:728}.
- **Ausência, inconsistência e dados obsoletos.** As bordas do §7.4 reproduzem cada caso.

| Caso | Classe do §4 | SL-05 | Resultado |
| --- | --- | --- | --- |
| plano que não é `EXECUTABLE`, com `gates` `null`: o contrato não roda os checks {CL09:474} | nenhuma: a leitura do gate não é exigida | não aplicável | o dos outros sinais; aqui, SAUDÁVEL não atesta os gates |
| invocação sem plano (saída 3) ou recusada antes dos checks (saída 2), com `gates` `null` | a da leitura do `plan`, que não concluiu: INDISPONÍVEL no preflight não concluído (§4.2); INDETERMINADO na saída 3 e nas outras recusas da saída 2 | não aplicável | INCONCLUSIVO, pelo SH-04 da leitura do `plan` |
| plano `EXECUTABLE` com `gates` `null`, sem nenhum check ou sem um dos três de DEV | INDETERMINADO: o relatório contradiz o contrato {CL09:474}, {CL09:469} | não dispara | INCONCLUSIVO, pelo SH-04, salvo outra falha |
| check `NOT_CONCLUDED` sem nenhum `FAILED` (`passed` `null`, saída 3) | INDETERMINADO: o `detail` é texto {CL09:495}, e a saúde não interpreta texto, então o relatório não separa o 403 do 5xx {CL09:538} | não dispara | INCONCLUSIVO, pelo SH-04, com o check listado, salvo outra falha |
| `result` desconhecido, `passed` que não é booleano nem `null`, ou check repetido | INDETERMINADO: formato inesperado | não dispara | INCONCLUSIVO, salvo outra falha |
| agregado que contradiz os checks (`true` com `FAILED` ou `NOT_CONCLUDED`, `false` sem `FAILED`, `null` com `FAILED` ou só com `PASSED`), ou `exit_code` e `outcome` fora do §8 para o `passed` e o resto do relatório (conferência 2), como `INVALID_CONTEXT`, ou a saída 1 com `ENDED`, num `promote` com `false` | INDETERMINADO: o documento não é o que o contrato produz, e nenhum dos seus valores vale como evidência | não dispara | INCONCLUSIVO, salvo outra falha; nunca SAUDÁVEL |
| `promote` com `false` cuja execução não concluiu depois dos checks: `ENDED` com saída 3, ou saída 70 com `DEFECT` (conferência 2), com as outras conferências cumpridas | nenhuma: os checks concluíram, e a execução, não | um achado por check `FAILED`, como abaixo | FALHA, com o SL-05 e o SA-01 da saída listados à parte |
| relatório de outro ambiente, de outro destino (`config_sha256`) ou sem preflight `MATCH` | INDETERMINADO para este destino | não dispara neste destino | INCONCLUSIVO, salvo outra falha |
| relatório de outra invocação: `op_id`, `command` ou código de saída que não conferem | INDETERMINADO | não dispara | INCONCLUSIVO, salvo outra falha |
| relatório anterior à última escrita da fábrica no destino | INDETERMINADO, se for o único `plan` da leitura; com o `plan` da própria leitura, o antigo não é consumido | não dispara | o do `plan` da leitura; sem ele, INCONCLUSIVO |
| um ou mais checks `FAILED`, com as seis conferências cumpridas | nenhuma: a leitura concluiu | um achado por check `FAILED` e por relatório, com o check como sujeito | FALHA |

- **Relação com os três estados.**
  - **Nunca SAUDÁVEL.** O SL-05 é sinal da tabela: com evidência válida, dá FALHA, e nenhum gate reprovado com evidência válida dá SAUDÁVEL. Uma reprovação também não entra em `known[]` como estado conhecido (R-5): registrar uma decisão não torna a reprovação saudável.
  - **A FALHA prevalece.** O SL-05 depende só do relatório que o traz, e é avaliado à parte das outras leituras. Uma leitura incompleta de outra fonte não o esconde, e ele não a esconde: o resultado é FALHA, e o relatório lista as duas, pela regra do início deste §6. Isso vale também para um check `NOT_CONCLUDED` ao lado de um `FAILED`, que já dá `passed` `false` {CL09:469}.
  - **A leitura não concluída não vira falha.** Um gate não concluído, ou um relatório que não passa nas conferências, é tratado como as outras leituras exigidas: INDETERMINADO, INCONCLUSIVO pelo SH-04, e nunca SL-05 por si.
  - **Não é sinal composto.** Cada check lê uma configuração que nenhuma invocação da fábrica escreve: a role da fábrica não tem `PutBucketVersioning`, `PutBucketPolicy` nem `PutImageTagMutability` {CL09:465}. Uma escrita legítima da fábrica entre duas leituras não produz um `FAILED`, e o SL-05 não precisa de observação coerente. Uma mudança de configuração do owner ou da fundação pode produzir um `FAILED` passageiro, pela consistência eventual {CL09:543}: a leitura dá FALHA, e uma leitura nova, depois da mudança assentada, dá o resultado novo.
- **Severidade, responsável, prazo e ação.** [PROP]
  - **Severidade `alta`,** na escala do §5.1, que a D-KI33-4 (a) adota pela [decisão do owner](https://github.com/alric-corp/alric-containers-image-base-v2/issues/49#issuecomment-6593745697) de seguir as recomendações da D-KI33-1 a D-KI33-8.
    - Não é `crítica`, porque o próprio gate já para as escritas da fábrica no destino: com `false`, o `promote` recusa todas as unidades sem escrita, o reparo não roda {CL09:473}, {CL09:475}, e o GO/NO_GO dá NO_GO {CL09:859}. O F-6 mostra isso no caso de uso real.
    - Não é `média`, porque, enquanto o sinal durar, nenhuma promoção nem reparo roda no destino, e o destino não cumpre a configuração que o contrato exige. A correção precisa vir antes da próxima janela, que é o prazo da `alta`.
    - A severidade não presume escritor estranho. Essa configuração só muda fora da fábrica, e quem administra a conta é o owner {CL10:644}.
  - **Responsável:** o owner, pela D-KI33-1 (b), da mesma decisão.
  - **Prazo:** antes da próxima janela de escrita no destino, sem limiar de tempo, pela D-KI33-3 (c). O SL-05 não é sinal de tempo, e o prazo continua sendo esse evento com qualquer opção da D-KI33-3.
  - **Ação:** a da tabela do §5.2. A janela fica em NO_GO enquanto o sinal durar {CL09:859}. O owner confere se a mudança foi dele ou da fundação e corrige a configuração fora da fábrica, ou investiga quem a mudou. Depois da primeira habilitação do versionamento, a primeira escrita espera 15 minutos {CL09:857}. Um `plan` novo, com todos os checks `PASSED`, encerra o sinal.
- **Alternativas que ainda podem mudar.** A D-KI33-5 passa de (a) para (b) antes de qualquer cron, e a D-KI33-6 (a) volta ao owner antes de qualquer cron, pela mesma decisão.
  - **D-KI33-5 (a), ou (b) pela CLI:** o `plan` da leitura traz os checks, e o SL-05 vale como acima.
  - **D-KI33-5 (b) só pelas portas, ou D-KI33-6 (b):** não há relatório do `plan`. O leitor precisa rodar os checks do §6.1 da CL-09 com as funções puras do adapter de destino {CL09:508-512} e o `check_destination` da CL-13 {CL13:290-291}, com as mesmas regras de forma e de agregado. As três leituras de configuração já estão na lista da role (b) (§10). Sem isso, o SL-05 é "não aplicável", e o relatório de saúde diz que os gates não foram lidos. Como o SL-05 não é composto, a falta de coerência não o afeta.
  - **D-KI33-5 (c):** sem AWS, só os relatórios do `promote` e do `repair` trazem checks, e o SL-05 do `plan` vira [ND], como os sinais do catálogo (§10).
  - **D-KI33-6 (c):** a leitura dentro das janelas roda o `plan` da janela, e o SL-05 vale para ele.
- **O que o SL-05 não cobre.**
  - Com plano que não é `EXECUTABLE`, os checks não rodam {CL09:474}. Uma deriva de configuração num destino sem release elegível só aparece no próximo plano `EXECUTABLE`, e até lá o SAUDÁVEL não atesta os gates. O `promote` dessa release também roda os checks antes de escrever {CL09:473}.
  - Os checks rodam antes do caso de uso e não se repetem durante a execução {CL09:544}, {CL09:867}: uma mudança depois deles não é vista.
  - A presença por Sid é alarme de deriva, não prova do efeito da política {CL09:542}. Um `PASSED` no `records-bucket-policy` não prova a política.
  - O SL-05 não lê a AWS por conta própria: lê o que a CLI relatou, com as conferências acima. Que o relatório descreve o destino real é garantia da CLI e do preflight, não da saúde.
  - A reprodução do §7.4 usa relatórios sintéticos nos campos que o SL-05 lê, porque a base não tem a CLI. Ela prova a regra, não a CLI nem a AWS.

## 7. Cenários saudável, de falha e inconclusivo

### 7.1 Reprodução

[PROP] Os cenários abaixo rodaram offline, com o código da base. O arranjo é o da KI-06: os dois adapters S3 sobre o modelo de referência, com página de tamanho 1.
- **O que roda:** o `plan_promotion`, o `execute_promotion` e o `reconcile_operation` reais. O leitor de saúde é o protótipo descartável desta proposta, que só lê.
- **Interpretadores:** CPython 3.12.13 e 3.15.0, com saídas idênticas byte a byte.
- **Limite:** o arranjo não é S3, ECR, CLI nem GitHub Actions. Os códigos de saída são os que a CL-09 §8.2 e §8.4 dão aos resultados dos casos de uso.
- **A coluna `stable_age`:** é o que um proxy no estilo da V1 diria, com o limiar histórico de 48 h (V-07), só para comparação.
- **Observação:** as leituras são coerentes, salvo no I-3 a I-6, que leem fora da serialização (§6). No I-4 e no I-5, um único escritor legítimo, o `execute_promotion` real, roda entre duas leituras e termina `CONCLUDED`, com `PROMOTED`. As escritas dele não contam como escritas da leitura.

| Caso | O que acontece | `plan` | `inspect` | Sinais | Resultado | `stable_age` do par Go | Proxy da V1 alertaria |
| --- | --- | --- | --- | --- | --- | --- | --- |
| H-1 | r100 promovido nas três unidades; leitura 1 h depois | `NOTHING_TO_DO`, 0 | 0 | nenhum | SAUDÁVEL | 1 h | não |
| H-2 | o mesmo, 10 dias depois, sem release nova | `NOTHING_TO_DO`, 0 | 0 | nenhum | SAUDÁVEL | 241 h | **sim: falso alarme** |
| H-3 | r101 aprovada há 7 h; nenhum `promote` depois | `EXECUTABLE`, 0 | 0 | SL-01: 7 h desde o fim do soak, à espera de `⟨D-KI33-3⟩` | SAUDÁVEL até o limiar | 0 h | não |
| F-1 | scan reprovado só em `python3-13`; Go e `python3-14` promovidos | `EXECUTABLE`, 0 | 0 | SL-04 de `python3-13`, só pelo relatório do `promote` (saída 1) | FALHA local | 0 h | não |
| F-2 | 403 no estado final de `python3-13`; a tentativa termina | `EXECUTABLE`, 0, com `UNIT_HELD` | 3 | SH-01 (`PROMOTED_INCOMPLETE`) | FALHA | 0 h | não |
| F-3 | um escritor estranho volta o `stable` de `go1-26` para r99; leitura coerente | `BLOCKED`, 1, `STABLE_DIVERGED` | 0 | SC-01, SL-02 | FALHA | 0 h | **não: falha não vista** |
| F-4 | um escritor estranho regrava estado, watermark e `stable` do par Go em r99 | `EXECUTABLE`, 0 | 0 | SH-05 nos dois membros | FALHA | 0 h | **não: falha não vista** |
| F-5 | marcador de exclusão no estado de `go1-26` | `BLOCKED`, 1, `STABLE_DIVERGED` | 0 | SC-02, SL-02 | FALHA | 0,5 h | não |
| I-1 | 503 em todo `GetObject` do estado de `python3-14` | sem plano, 3 | 3 (`INDETERMINATE`) | SH-04 | INCONCLUSIVO | 0 h | não |
| I-2 | `AccessDenied` em todo `read_stable` de `go1-26-dev` | sem plano, 3 | **0** | SH-04 | INCONCLUSIVO | 0 h | não |
| I-3 | leitura no meio do `promote`, depois do hold de `python3-13`, fora da serialização; nenhuma comparação diverge | `EXECUTABLE`, 0 | 3 (`INCOMPLETE`) | SH-01: em andamento com o status do run; FALHA sem ele | SAUDÁVEL com o status; FALHA sem ele | — | — |
| H-4 | r100 aprovada há 240 h e em quarentena até agora; a quarentena sai, e a leitura vem logo depois | `EXECUTABLE`, 0 | 0 | SL-01: 240 h desde o fim do soak; a espera elegível foi de 0 h | SAUDÁVEL até o limiar | 0 h | não |
| H-5 | controle: a mesma aprovação de 240 h, sem quarentena | `EXECUTABLE`, 0 | 0 | SL-01: 240 h desde o fim do soak, a mesma leitura do H-4; a espera elegível foi de 240 h | SAUDÁVEL até o limiar | 0 h | não |
| I-4 | o `promote` legítimo de r100 roda entre a leitura do estado e a do `stable` de `go1-26` | `EXECUTABLE`, 0 | 0 | SC-01 a confirmar; SL-01 do plano lido antes da promoção | INCONCLUSIVO; a regra de `1439f8f` dava FALHA crítica; a confirmação coerente dá SAUDÁVEL | 0 h | não |
| I-5 | o `promote` legítimo de r100 roda entre a leitura do `stable` e a dos recibos de `go1-26` | `EXECUTABLE`, 0 | 0 | SH-05 a confirmar; SL-01 do plano lido antes da promoção | INCONCLUSIVO; a regra de `1439f8f` dava FALHA crítica; a confirmação coerente dá SAUDÁVEL | 0 h | não |
| I-6 | o mesmo escritor estranho do F-3, lido fora da serialização | `BLOCKED`, 1, `STABLE_DIVERGED` | 0 | SC-01 e SL-02 a confirmar | INCONCLUSIVO; a confirmação coerente dá FALHA crítica, como o F-3 | 0 h | não |
| F-6 | o arranjo do H-3, com o check `records-bucket-versioning` `FAILED`, detalhe `Suspended`, e os outros dois `PASSED`; `gates.passed` `false` | `EXECUTABLE`, 1 (`DECLINED`) | 0 | SL-05 de `records-bucket-versioning`; SL-01 como no H-3 | FALHA; a regra de `1e018a9` dava SAUDÁVEL | 0 h | não |
| H-6 | controle: o mesmo arranjo, com os três checks `PASSED` e `gates.passed` `true` | `EXECUTABLE`, 0 | 0 | SL-01 como no H-3; nenhum SL-05 | SAUDÁVEL, como no H-3 | 0 h | não |

### 7.2 O que os cenários mostram

1. **Run verde não é saúde.** No F-4, `plan` e `inspect` saem com 0. Só o confronto do estado com o recibo `PROMOTED` mais novo (SH-05) acha a regressão. A descoberta por holds não encontra nada, porque não há hold {UC:818-819}.
2. **A recusa por gate só existe no relatório.** No F-1, a mesma leitura sem o relatório do `promote` dá SAUDÁVEL, como manda {CL05:286}. A saúde precisa consumir os relatórios das invocações (SA-01, SL-04), não só o destino.
3. **`inspect` com 0 não prova leitura completa.** No I-2, o `stable` está ilegível e o `inspect` sai com 0, porque a descoberta sem holds não lê o `stable`. Só o plano e a leitura do catálogo acusam a falta.
4. **Hold aberto precisa do status do run.** O I-3 dá FALHA sem o status do run e "em andamento" com ele. O `op_id` traz o run e o attempt do Actions {CL09:589}, e `GET /actions/runs/{run_id}` devolve o `status` (D01). A leitura do I-3 viola a CL-09 §10.2 de propósito {CL09:850}: por isso a leitura pela CLI entra na serialização do destino (D-KI33-6). O status só serve ao SH-01, lido antes do `inspect` (§6), e não torna coerentes as leituras dos sinais compostos. O I-3 lê depois do hold; a leitura que começa antes da escrita e termina depois dela é o I-4 e o I-5.
5. **Ausência confirmada não é saúde.** No F-5, o 404 do estado apagado é a mesma resposta de um estado nunca gravado {CL07:114}. Só o `stable` presente e o recibo `PROMOTED` o tornam contraditório (SC-02).
6. **Leitura intercalada não é escritor estranho.** No I-4 e no I-5, há um único escritor, legítimo, e a releitura do estado depois da promoção concorda com o `stable`. Mesmo assim, a regra de `1439f8f` dava FALHA crítica, mandava parar escritas e acusava uma mudança fora da fábrica. Com a regra do §6, a leitura fora da serialização dá INCONCLUSIVO, e a confirmação coerente dá SAUDÁVEL. A reescrita externa real continua acusada: FALHA sob observação coerente no F-3 e, no I-6, na confirmação coerente.
7. **A idade desde o fim do soak não é espera elegível.** O H-4 e o H-5 dão a mesma leitura, com 240 h desde o fim do soak nas duas. A espera elegível foi de 0 h no H-4 e de 240 h no H-5, e os dados atuais não distinguem as duas histórias (§8).
8. **Gate reprovado não é saúde.** No F-6, o plano continua `EXECUTABLE`, e o `inspect` sai com 0. O `promote` do mesmo plano, no caso de uso real com `global_gates_passed` falso, recusa as três unidades sem nenhuma escrita, e o GO/NO_GO daria NO_GO {CL09:859}. Pela regra de `1e018a9`, a leitura dava SAUDÁVEL, como o revisor da KI-34 reproduziu no código da fatia 1. Com o SL-05, dá FALHA, e o H-6, que só muda os checks, dá o resultado do H-3. O `repair` recusado pelos gates repete a lacuna (B-31, §7.4): a saída 1 não é sinal do SA-01, e a regra de `1e018a9` dava SAUDÁVEL.

### 7.3 Bordas das listagens

[PROP] A regra de completude de uma listagem do GitHub foi aplicada aos casos de borda documentados. Fatos usados:
- no máximo 100 itens por página (D01);
- o cabeçalho `link` fica omitido quando tudo cabe numa página (D05);
- com os filtros `actor`, `branch`, `check_suite_id`, `created`, `event`, `head_sha` ou `status`, o endpoint devolve até 1.000 resultados (D01).

| Caso | Resultado da regra |
| --- | --- |
| vazia: 0 itens, sem `link`, `total_count` 0 | completa e vazia: para SA-03, é AUSENTE de run, e o sinal decide |
| uma página com 1 item | completa |
| uma página cheia, 100 itens, sem `link` | completa |
| uma página cheia com `rel="next"` não seguido | INDETERMINADO |
| duas páginas, 100 + 1 | completa |
| filtrada, com 1.000 resultados | INDETERMINADO: pode ser o teto |
| sem filtro, com 1.000 resultados | completa |
| `total_count` diferente do que foi lido | INDETERMINADO |

O histórico de recibos do adapter S3 deu o mesmo número de recibos com página de 1, 2 e 1.000 entradas, para 0, 1, 2 e 3 recibos: vazio, página única, página cheia e várias páginas. O estado nunca gravado dá `None` nos dois tamanhos de página. No S3 real, a página tem até 1.000 chaves, e o driver nunca envia `MaxKeys` em produção (D12, {CL11:82}).

### 7.4 Bordas dos gates

[PROP] O F-6, o H-6 e as bordas abaixo rodaram com o arranjo e o protótipo do §7.1, mais a regra do SL-05 (§6), em CPython 3.12.13 e 3.15.0, com saídas idênticas byte a byte.
- **O que é sintético:** a base não tem a CLI nem os checks do destino, porque a CO-07 e a CO-08 não estão integradas. O bloco `gates` e os campos de topo do relatório são montados com as regras da CL-09: a agregação do §6.2 {CL09:469} e os códigos de saída do §8 {CL09:614}, {CL09:628}, {CL09:633}, {CL09:475}, {CL09:659}. É a mesma construção do revisor da KI-34. O protótipo aceito não emite o SA-01: da B-32 à B-36, a reprodução aplica a linha do SA-01 do §5.2, sem mudança, ao relatório do `promote` com saída 3 ou 70.
- **O que é real:** o plano, o `inspect` e o catálogo; no F-6 e na B-30, o `execute_promotion` com `global_gates_passed` falso, que recusa as três unidades com zero escritas e zero versões novas no bucket; e, da B-32 à B-36, o `plan_promotion` e o `execute_promotion` com uma falha injetada numa leitura do `stable`, que terminam sem nenhuma escrita.
- **Os cenários existentes não mudam.** As 23 leituras dos 16 cenários anteriores do §7.1, com as confirmações coerentes e a regra de `1439f8f`, relidas com os três checks `PASSED` nos planos `EXECUTABLE` e com `gates` `null` nos outros, dão os mesmos resultados, sem sinal novo. O protótipo da base, reexecutado, dá a mesma saída da entrega aceita.

| Bordas | O que muda em relação ao F-6 | Regra de `1e018a9` | Com o SL-05 |
| --- | --- | --- | --- |
| B-01, B-02 | só `records-bucket-policy`, ou só `registry-repositories`, `FAILED` | SAUDÁVEL | FALHA, um SL-05 |
| B-03 | `records-bucket-versioning` e `records-bucket-policy` `FAILED` | SAUDÁVEL | FALHA, dois SL-05 |
| B-04 | `records-bucket-versioning` `FAILED` e `registry-repositories` `NOT_CONCLUDED`; `passed` `false` | SAUDÁVEL | FALHA, com o SL-05 e o check não concluído listados |
| B-05 | um quarto check, de outro backend, `FAILED`, com os três de DEV `PASSED` | SAUDÁVEL | FALHA |
| B-06 | só `records-bucket-policy` `NOT_CONCLUDED`; `passed` `null`, saída 3 | SAUDÁVEL | INCONCLUSIVO, sem SL-05 |
| B-07 a B-11 | `gates` `null` com `EXECUTABLE`; nenhum check; um check de DEV a menos; um check repetido; `result` desconhecido | SAUDÁVEL | INCONCLUSIVO (INDETERMINADO) |
| B-12 a B-17 | `passed` `true` com `FAILED`; `false` sem `FAILED`; `null` com `FAILED`; saída 0 com `false`; `passed` em texto; código do processo diferente do documento | SAUDÁVEL | INCONCLUSIVO (INDETERMINADO) |
| B-18 a B-23 | relatório de HOM; `configuration.environment` de HOM; outro `config_sha256`; outro `op_id`; preflight sem `MATCH`; `schema_version` 2 sem a chave `verifier` | SAUDÁVEL | INCONCLUSIVO (INDETERMINADO) |
| B-24 | o único `plan` é anterior à última escrita da fábrica | SAUDÁVEL | INCONCLUSIVO (INDETERMINADO) |
| B-25 | o mesmo relatório antigo, mais o `plan` da leitura com os três `PASSED` | SAUDÁVEL | SAUDÁVEL: o antigo não é consumido |
| B-26 | o owner registra a reprovação em `known[]` | SAUDÁVEL | FALHA |
| B-27 | mais `AccessDenied` no `stable` de `java21`, fora da release | INCONCLUSIVO | FALHA, com o SL-05 e o SH-04 listados |
| B-28, B-29 | `NOTHING_TO_DO`, como no H-1, e `BLOCKED`, como no F-3, com `gates` `null` | SAUDÁVEL e FALHA | os mesmos: SL-05 não aplicável |
| B-30 | leitura no mesmo job, depois de um `promote` com o mesmo `FAILED`: três `REFUSED`, saída 1 | FALHA, pelo SL-04 | FALHA, com o SL-04 e um SL-05 por relatório |
| B-31 | leitura depois de um `repair` recusado pelos gates (saída 1, `error.kind` `GATES`), com o plano `NOTHING_TO_DO` | SAUDÁVEL | FALHA |
| B-32 | leitura depois de um `promote` com o mesmo `FAILED`, interrompido por um `AccessDenied` no `stable` do replanejamento: `ENDED` (`PORT_ERROR`), unidades `NOT_STARTED`, saída 3; só esse relatório traz os checks | FALHA, pelo SA-01 | FALHA, com o SL-05 e o SA-01 listados |
| B-33 | controle: a mesma interrupção, com os três checks `PASSED` | FALHA, pelo SA-01 | FALHA, só pelo SA-01: nenhum SL-05 |
| B-34 | controle: o `AccessDenied` antes do plano; o `promote` sai com 3, sem plano e com `gates` `null` | FALHA, pelo SA-01 | FALHA, só pelo SA-01: SL-05 não aplicável |
| B-35 | o mesmo `FAILED`, e uma exceção que o caso de uso não captura, como a credencial que expira, no replanejamento: saída 70, `DEFECT` | FALHA, pelo SA-01 | FALHA, com o SL-05 e o SA-01 listados |
| B-36 | o relatório da B-32 com saída 1 e `DECLINED`, que o §8.3 não dá a `ENDED` | SAUDÁVEL | INCONCLUSIVO (INDETERMINADO) |

## 8. Por que `stable_age` não prova saúde

[PROP] `stable_age` fica fora da tabela, por quatro razões:

1. **Erra nos dois sentidos.** Com um limiar fixo, ele alarma um destino parado e correto (H-2) e cala diante de um `stable` reescrito há minutos (F-3 a F-5). Na V2, um `stable` antigo é o estado esperado quando nenhuma release nova ficou elegível: o plano diz `NOTHING_TO_DO`.
2. **O ECR não informa quando a tag mudou.** `imagePushedAt` é o momento em que a imagem foi enviada ao repositório (D10), e o transporte da CL-13 nem o copia da resposta {CL13:104-110}. Se um `PutImage` do mesmo manifesto o atualiza é [ND] (N-02). `lastRecordedPullTime` é renovado só "at least once every 24 hours" (D10).
3. **A V2 já registra a última promoção.** O `completed_at` do recibo `PROMOTED` diz quando a fábrica confirmou o read-back {MD:379}. O transporte S3 não usa `LastModified` {CL11:304}, então nem a idade do objeto de estado é lida.
4. **O que importa é o atraso de uma release elegível, e os dados atuais não o medem.** O SL-01 mede outra coisa: a idade desde o fim do soak, `approved_at + soak`, calculada com a aprovação e a política lidas agora, sob a elegibilidade atual.
   - **Por que não é a espera elegível.** O soak conta a partir de `approved_at` {MD:145}, e o fim dele só marca a espera mínima {RU:146-149}. Antes do soak, o lifecycle avalia os outros impedimentos: política, produtor, pedido, escopo, aprovação, quarentena, holds, watermark e `stable` {RU:97-138}. A elegibilidade começa quando o último deles cessa, que pode ser bem depois do fim do soak.
   - **O que a idade é.** A distância entre agora e o fim do soak da aprovação e da política atuais. Não é limite garantido da espera elegível em nenhum dos sentidos. A espera pode ser menor, como no H-4. E pode ser maior: uma release aprovada com soak 0 e elegível há 240 h dá 216 h quando a política passa a soak de 24 h, sem que o plano saia de `EXECUTABLE`.
   - **A premissa de um limite superior.** Se a aprovação e o soak não mudaram desde o início da elegibilidade atual, a idade é limite superior da espera: esse início não vem antes do fim do soak {RU:146-149}. Sem essa premissa, não há garantia. As portas devolvem só a aprovação e a política atuais {PO:77-78}, {PO:201-212}, e a base não registra nem verifica a premissa.
   - **O contraexemplo.** No H-4, uma release aprovada há 240 h e em quarentena até agora dá a mesma leitura que o controle sem quarentena (H-5): 240 h desde o fim do soak nas duas. A espera elegível foi de 0 h numa e de 240 h na outra. Os dados atuais não distinguem as duas histórias.
   - **Por que os dados não bastam.** As portas de política devolvem só o conjunto em quarentena e a política vigente, sem data {PO:201-212}. O plano só traz `ready_at` para `WAITING` {RU:146-149}, e o relatório não traz nem o fim do soak (N-01).
   - **O que a observação dá.** A D-KI33-7 (c) dá só a duração entre a leitura que voltou a ver a release elegível, depois da última que a viu não elegível, e a leitura atual. Não garante que a elegibilidade foi contínua entre duas leituras: uma quarentena que começa e termina entre elas não é vista. Com leituras horárias e uma quarentena de 48 minutos entre as duas últimas, a duração dá 240 h, e a elegibilidade contínua foi de 0,1 h. Por isso a duração não garante limite inferior da espera nem erro máximo.
   - **A premissa de um limite inferior.** Se todo período sem elegibilidade contém ao menos uma leitura e não há lacuna (SM-01), a duração é limite inferior da espera, com erro menor que um intervalo entre leituras. Sem essa premissa, não há garantia. As leituras não verificam a premissa. Verificá-la exige evidência das transições, como um registro datado do início e do fim de cada impedimento, que a base não tem para a quarentena nem para a política.
   - **Para o limiar.** Com a idade desde o fim do soak, um limiar `⟨D-KI33-3⟩` abaixo de 240 h dispara no H-4, logo depois de um bloqueio deliberado. Isso não é atraso do operador, e a ação do SL-01 manda conferir o motivo antes.

## 9. Requisição e read-back por fonte

[PROP] Para cada sinal que depende de uma API, a tabela diz o que se envia, o que se lê de volta e de qual fonte oficial vem cada campo. Os requests do S3 e do ECR já são os contratados pelos adapters. A saúde não cria requisição nova contra a AWS: usa as portas, ou a CLI que as usa.

| # | Sinais | O que se envia | O que se lê de volta | Fonte de cada campo | Bordas |
| --- | --- | --- | --- | --- | --- |
| A-1 | SH-05, SC-01, SC-02, SC-04 | `GetObject`, com `Bucket`, `Key=v2/DEV/state/<artefato>.json` e `ExpectedBucketOwner`, pela porta `UnitStates.read` | corpo: os oito campos do estado (`current`, `digest`, `watermark`, `hold` e o resto); `held` é derivado e não é gravado | erros: D11 e {CL07:109-111}; campos: {MD:236-239}, {MD:196-199} | uma chave por leitura; o 404 não distingue exclusão (§4.2) |
| A-2 | SH-05, SC-02 | `ListObjectVersions` com `Prefix=v2/DEV/receipts/<unidade>/`, sem `MaxKeys`, mais `GetObject` com `VersionId` de cada versão, pela porta `TerminalReceipts.history` | da listagem: `Key`, `VersionId`, `IsTruncated` e os dois `Next*Marker`; do corpo: `status`, `release`, `completed_at` e `digests` do recibo | listagem: D12 e {CL11:300-301}; recibo: {MD:379}, {MD:352-353} | vazia, uma página, página cheia e várias páginas (§7.3) |
| A-3 | SC-01, SC-03 | `DescribeImages` com `registryId`, `repositoryName=image-base-<artefato>` e `imageIds=[{imageTag: stable}]`, sem paginação, pela porta `read_stable` | `imageDetails[]` com `registryId`, `repositoryName`, `imageTags`, `imageDigest` e `imageStatus`; `nextToken` | request: {CL13:351-353}; campos: D09, D10 e {CL13:363-370} | exatamente uma entrada; `nextToken` presente é INDETERMINADO {CL13:363} |
| A-4 | SH-01 a SH-03, SL-01 a SL-03 | a CLI `plan` e `reconcile --mode inspect`, com o perfil e o preflight da CL-09 | o JSON da saída padrão: `exit_code`, `outcome`, `plan.status`, `plan.decisions`, `reconciliation.operations[].units[].classification` e `provenance` | {CL09:685}, {CL09:707-708}, {CL09:756-758} | um só documento por invocação; sem relatório quando a invocação termina por sinal {CL09:607} |
| A-5 | SA-01, SL-04 | nenhum envio: o relatório do `promote` ou do `repair` já existe | `exit_code`, `execution.attempt`, `execution.units[].outcome` e `provenance.caller_arn` | {CL09:707-708}, {CL09:757}, {CL09:726} | o relatório só existe enquanto o artifact existir (SD-03) |
| A-6 | SA-03, SA-05 | `GET /repos/{owner}/{repo}/actions/workflows/{workflow_id}/runs`, com `event`, `branch`, `created`, `per_page=100` e `page` | `total_count`; por run: `id`, `run_attempt`, `event`, `status`, `conclusion`, `head_branch`, `head_sha`, `created_at`, `run_started_at`, `updated_at` e `path`; o cabeçalho `link` | D01, D05 | §7.3; o teto de 1.000 com filtro é INDETERMINADO |
| A-7 | SH-01, SA-02, SA-05 | `GET /repos/{owner}/{repo}/actions/runs/{run_id}` e `…/runs/{run_id}/attempts/{attempt_number}`, com o run e o attempt do `op_id` {CL09:589} | `status`, `conclusion`, `run_attempt`, `path`, `head_sha`, `created_at` e `updated_at` | D01 | o run só vale se `path` for o workflow de escrita e `head_sha` o do registro da janela; um `op_id` local pode coincidir com o id de outro run, porque sua unicidade é organizacional {CL09:870}: nesse caso, INDETERMINADO |
| A-8 | SA-02, SD-03 | `GET /repos/{owner}/{repo}/actions/runs/{run_id}/artifacts`, `per_page=100` | por artifact: `name`, `expired`, `expires_at`, `digest` e `workflow_run` | D03 | um run pode ter mais de uma página de artifacts |
| A-9 | SA-04 | `GET /repos/{owner}/{repo}/actions/workflows` | `path` e `state`, um de `active`, `deleted`, `disabled_fork`, `disabled_inactivity` ou `disabled_manually` | D04 | — |
| A-10 | SA-05 | `GET /repos/{owner}/{repo}/actions/runs/{run_id}/jobs` com `filter=latest` | por job: `status` e `conclusion` | D02 | `filter=all` traz os attempts anteriores |

Mais três pontos:
- **Limite de taxa.** O `GITHUB_TOKEN` tem 1.000 requisições por hora por repositório. Os limites secundários mudam "without notice" (D06). [PROP] A leitura declara um orçamento de requisições, e passar dele é INDETERMINADO, nunca leitura completa. A V1 já fazia assim: com a busca truncada, o nível virava `unknown` e havia um alerta próprio {V1O:467-473}.
- **Permissões do token.** [PREM] A leitura pela API do GitHub precisa de `actions: read` e `contents: read`, como o health da V1 declarava {V1W:26-28}. Confirma-se na KI-34, contra a documentação do `GITHUB_TOKEN`, que este pacote não baixou (N-05).
- **Notificação.** Não é leitura: é o fato do D08 que sustenta a R-2.

## 10. Identidade das leituras na AWS

As leituras A-1 a A-4 precisam de uma credencial AWS. Entre as roles da V2, só a operator lê o bucket de registros e os `image-base-*` {CL10:631-634}, {CL10:639}. O owner administra a conta fora dessa matriz {CL10:644}. A role de conformidade só alcança recursos de conformidade {CL10:68}, e o perfil de leitura da KI-09 não assume role da fundação {CL10:707}.

A lição da KI-30 vale aqui: o leitor não escrever é propriedade do código dele, não do alcance da credencial. Uma credencial que pode escrever continua sendo um escritor potencial, mesmo quando o código só lê.

| Alternativa | Credencial | Pode escrever? | O que exige | Sinais que perde |
| --- | --- | --- | --- | --- |
| (a) operator no próprio job | a da operator, conferida pelo preflight da CL-09 {CL09:438} | **sim, pelo alcance:** `PutObject` em `v2/DEV/*` e `PutImage` nos `image-base-*` {CL10:516-521}, {CL10:529}. A leitura só não escreve porque o código não chama escrita | a leitura pela CLI é uma invocação contra o destino e entra na serialização {CL09:850}; a credencial entra no inventário de escritores do G1 (KI-30) | nenhum |
| (b) role nova, só de leitura | uma role com as leituras da operator e nenhuma escrita: `GetObject`, `GetObjectVersion`, `ListBucket`, `ListBucketVersions`, `GetBucketVersioning`, `GetBucketPolicy`, `DescribeImages`, `BatchGetImage` e `DescribeRepositories`. As três de configuração servem aos checks que o `plan` roda com plano `EXECUTABLE` {CL09:457-459}, {CL09:474} | não, pelo alcance | emenda da CL-10, trust própria e escrita IAM pelo owner. A CLI aceita a role se a configuração a nomear em `role_arn`, e o preflight confere esse nome {CL09:116}, {CL09:438}. Pela CLI, a leitura continua sendo invocação contra o destino {CL09:850} | nenhum, se a leitura for coerente. Pelas portas, fora da CLI e da serialização, nenhuma leitura é coerente: os sinais compostos só dão INCONCLUSIVO até uma confirmação coerente, e o SH-01 depende do status do run, lido antes do `inspect` (§6; I-3 a I-6) |
| (c) sem AWS | nenhuma; só a API do GitHub e os relatórios da CLI | não | nada novo | SH-05 e SC-01 a SC-04 viram [ND]: a saúde volta a ser um proxy de jobs, como na V1 (V-05, V-06) |

[DEC] A escolha é a D-KI33-5. [PROP] Recomendação: **(a) na primeira fatia**, com a leitura dentro do mesmo grupo de concurrency do destino e sem janela de escrita própria; **(b) quando houver cron**, para que um job periódico não carregue credencial de escrita, com a leitura no grupo do destino (D-KI33-6 (a)) para continuar coerente. A (c) só serve se o owner aceitar perder os sinais do catálogo. Cada alternativa tem fatia própria no §12.

[DEC] Decisão do owner de 2026-11-13 (#158): a alternativa (a) vale **só para o primeiro OS-2 manual**, a role única de pipeline, só por `workflow_dispatch`, **sem cron**. A role **pode escrever**: nenhum texto declara proteção IAM somente leitura, e a leitura-só é propriedade do código e dos testes. A recomendação da (b) antes de qualquer cron continua como está, e a D-KI38-3 (critérios de ativação do cron) segue aberta.

## 11. Contrato operacional proposto (critério 3)

### 11.1 Forma do contrato

[PROP] Um arquivo versionado de política, criado pela KI-34 e não por este documento, com:
- `owner`: dono nominal do contrato (D-KI33-1). Recebe SM-01 e SM-02;
- `signals[]`: um item por sinal do §5.2, com `id`, `source`, `criterion`, `severity`, `owner`, `destination`, `ack_deadline` e `action`. Um item sem `owner`, `destination` ou `ack_deadline` invalida o arquivo (R-1);
- `known[]`: estados conhecidos, com dono e motivo, sem data de expiração que alarme (R-4, R-5);
- `inputs`: KI-17, KI-18 e KI-41, cada um com `adopted: true|false` (§11.3);
- `budget`: o orçamento de requisições à API do GitHub (§9);
- nenhuma credencial, ARN de sessão, token ou URL assinada, como os relatórios da CL-09 {CL09:730}.

A saída de cada leitura é um relatório com o resultado de três estados por destino, os sinais com classe e sujeito, as leituras que não concluíram e um evento por sinal, com `event_id` estável (R-4). O relatório é lido de volta antes de o job terminar. Um relatório que não pôde ser gravado é INDETERMINADO, nunca SAUDÁVEL. A entrega correlaciona as ocorrências por `incident_key` (§4.4).

### 11.2 Quando a leitura roda

| Momento | Fonte principal | Restrição |
| --- | --- | --- |
| depois de cada `promote` ou `repair`, no mesmo job | o relatório da invocação (A-5), mais `plan` e `inspect` | dentro da janela e da serialização do destino {CL09:850}; o fim da janela já exige `inspect` |
| por dispatch, fora de janela | A-1 a A-10 | KI-34, critério 1; com a alternativa (a), no grupo de concurrency do destino |
| por cron, depois | idem | só depois dos runs manuais {RM:115} e com autorização específica (KI-34, critério 3) |

### 11.3 Sobreposições resolvidas por consumo

| Insumo | O que a saúde consome | O que a saúde nunca faz | Sem o insumo |
| --- | --- | --- | --- |
| [KI-17](https://github.com/alric-corp/alric-containers-image-base-v2/issues/30), monitor Wolfi; DEC-24 {LEV:138-139} | o resultado da rotina por imagem aprovada: retirada anunciada, origem mudada, APK retido ou não | rodar o monitor, mapear pacote para receita, reter APKs | SD-01 "não aplicável"; a saúde básica não espera (Issue #48 §6) |
| [KI-18](https://github.com/alric-corp/alric-containers-image-base-v2/issues/31), política de suporte; DEC-22 {LEV:96-101} e DEC-23 {LEV:89-94} | o estado de suporte da unidade, com evidência datada e o dono do `review_by` | decidir suporte; testar `review_by`: o teste é da própria KI-18 (critério 2 do #31) | SD-02 "não aplicável" |
| [KI-41](https://github.com/alric-corp/alric-containers-image-base-v2/issues/56), retenção e custo, proposta bloqueada {K41:6} | a retenção declarada dos artifacts (RT-11, `⟨RD-09⟩`), para separar o relatório expirado do perdido {K41:319} | regra de lifecycle, retenção, Object Lock, alarme de orçamento {K41:134} | SD-03 usa só `expired` e `expires_at` (D03), sem inferir política |
| [KI-30](https://github.com/alric-corp/alric-containers-image-base-v2/issues/45), G1 operacional | o inventário de escritores, se a D-KI33-5 for (a) | definir janela, grupo ou exclusão | — |
| [KI-35](https://github.com/alric-corp/alric-containers-image-base-v2/issues/50), runbooks | a coluna "Ação" aponta para o runbook de cada classe, quando existir | autorizar comando ao citá-lo | a ação fica a do contrato citado na tabela |

## 12. Brief de OPS-SAUDE para a KI-34

**Objetivo.** Implementar a leitura de saúde do §5 ao §11, por dispatch, com relatório de três estados e eventos com dono e prazo. É a [KI-34](https://github.com/alric-corp/alric-containers-image-base-v2/issues/49), que depende desta entrega e da [KI-21](https://github.com/alric-corp/alric-containers-image-base-v2/issues/36).

**Antes de começar:**
- as decisões D-KI33-1 a D-KI33-8 fechadas, ou explicitamente adiadas pelo owner;
- a CO-07 (CLI) integrada;
- a fatia de workflow da KI-21;
- DEC-08, para haver workflow no remoto {LEV:103-107}, e DEC-31, para os Settings {LEV:109-113}.

**Recortes:** um por alternativa da D-KI33-5. Cada recorte entrega só a sua.

| Recorte | Com | Conteúdo | Arquivos prováveis |
| --- | --- | --- | --- |
| OS-1 | qualquer alternativa | contrato de saúde e validação R-1; classificação de três estados sobre relatórios da CLI e leituras injetadas; os cenários do §7 como fixtures, inclusive as bordas do §7.3 | arquivo de política novo; módulo novo de leitura pura; testes novos |
| OS-2a | D-KI33-5 = (a) | job por dispatch que roda `plan` e `inspect` com a operator, no grupo de concurrency do destino, e a leitura do catálogo pelas portas; nenhum `promote` ou `repair`. Recorte de 2026-11-13: OS-2a-1 (#158) entrega o job, a guarda de operações AWS e as leituras como fontes tipadas do coletor, sem classificação; o leitor do Actions (A-6 a A-9) é o OS-2a-2 (#159); a composição com o coletor e a classificação ficam para depois | workflow novo, na base da KI-21 |
| OS-2b | D-KI33-5 = (b) | emenda da CL-10 com a role de leitura, escrita IAM pelo owner, depois o job com essa role, pelas portas | contrato CL-10, depois workflow |
| OS-2c | D-KI33-5 = (c) | job só com a API do GitHub e os relatórios; os sinais SH-05 e SC-01 a SC-04 declarados [ND] no relatório | workflow novo |
| OS-3a | D-KI33-2 decidida | módulo puro de entrega, ACK, ciclo de vida do incidente e prova de prazo (R-2, R-3, R-4, §4.4), com provedor de evidências e cliente injetados, só fixtures | `adapters/health_delivery.py` |
| OS-3b | OS-3a aceito e autorização do owner | ligação real ao GitHub (leitura, escrita, token), sem autorização | workflow e cliente real |

**Aceite:**
- o critério 1 da KI-34 vale só com SAUDÁVEL calculado de leituras concluídas, não com a conclusão do job;
- cada cenário de falha e de inconclusivo do §7 emite o sinal e o responsável definidos;
- o SL-05 entra na classificação num passo próprio da KI-34, depois do aceite desta emenda e fora da correção da fatia 1: o F-6, o H-6 e as bordas do §7.4 viram fixtures, e nenhum gate reprovado com evidência válida dá SAUDÁVEL (§6);
- nenhum cron sem autorização específica.

**Fora:** reimplementar a KI-17, criar política de retenção, alarme de custo, recovery e HOM.

## 13. Decisões

### 13.1 Existentes, reutilizadas

| Decisão | Por que importa aqui |
| --- | --- |
| DEC-08, publicação e workflows no remoto {LEV:103-107} | sem workflow no remoto, não há job de saúde |
| DEC-31, Settings da V2 {LEV:109-113} | proteção e Environments mudam quem dispara e quem recebe |
| DEC-13, P-6 eventos de dados do S3 {LEV:117-118} | sem eventos de dados, o escritor estranho do F-4 só aparece pela saúde, não pela trilha {RM:108} |
| DEC-24, APKs (KI-17) {LEV:138-139}; DEC-22 e DEC-23 (KI-18) {LEV:89-101} | insumos condicionais do §11.3 |
| RD-09 da KI-41, retenção dos artifacts {K41:310} | prazo de vida do relatório de saúde e dos relatórios de run; proposta bloqueada |
| O-1 da CL-09, invocação única | a leitura pela CLI conta como invocação {CL09:850} |

### 13.2 Novas, propostas

Nenhuma DEC do levantamento cobre dono, destino, limiar ou identidade da saúde. As decisões abaixo são novas, marcadas como proposta. As recomendações são opinião do autor; a escolha é do owner.

| ID | Decisão | Opções | Recomendação do autor |
| --- | --- | --- | --- |
| D-KI33-1 | Donos nominais: do contrato de saúde, de cada papel do §5.2 e do escalonamento | (a) uma pessoa por papel; (b) o owner para todos até haver equipe; (c) um time do GitHub | (b) agora, com a regra R-1 obrigando o nome em cada sinal |
| D-KI33-2 | Destino dos alertas e forma do ACK | (a) Issue no repositório da V2, com o ACK por rótulo lido de volta, como o adapter desligado da V1 {V1A:38-41}; (b) só a falha do job, como a V1; (c) canal corporativo externo | (a). A (b) não cumpre a R-2 pelo D08. A (c) depende de integração fora do alcance atual |
| D-KI33-3 | Limiares de tempo: idade desde o fim do soak (SL-01), agendamento (SA-03), INCONCLUSIVO repetido (SH-04, R-6) e leitura ausente (SM-01) | (a) múltiplo do intervalo do cron; (b) horas absolutas; (c) nenhum limiar de tempo até haver histórico de runs da V2 | (c) na primeira fatia: os sinais estruturais não precisam de número. Os de tempo ficam visíveis sem alertar |
| D-KI33-4 | Severidades e prazos de atendimento, sem SLA | (a) a escala do §5.1; (b) a escala da V1 {V1A:8-23}; (c) outra | (a) |
| D-KI33-5 | Identidade das leituras AWS da saúde | (a), (b) ou (c) do §10 | (a) na primeira fatia; (b) antes de qualquer cron. Decisão do owner de 2026-11-13: (a), só para o primeiro OS-2 manual, sem cron (§10) |
| D-KI33-6 | Serialização da leitura com as escritas | (a) mesmo grupo de concurrency do destino: a leitura é coerente (§6); (b) só leitura pelas portas, sem CLI, fora do grupo: nenhuma leitura é coerente, e os sinais compostos só dão INCONCLUSIVO até uma confirmação coerente (§6, I-3 a I-6); (c) leitura só dentro das janelas: coerente, mas só quando há janela | (a) |
| D-KI33-7 | Marco do SL-01: o fim do soak ou a primeira leitura que viu a release elegível | (a) emenda da CL-09 para o relatório trazer `approved_at` e soak, ou o `ready_at` também em `ELIGIBLE`: dá o fim do soak com a aprovação e a política atuais, exige mudar o contrato e a CLI, e não dá o início da elegibilidade; (b) o leitor lê aprovação e política pelas portas: dá o mesmo fim do soak sem mudar contrato, exige as leituras da D-KI33-5 (a) ou (b), e não dá o início da elegibilidade; (c) o leitor guarda o primeiro instante em que viu a release elegível e o zera quando a vê não elegível: dá a duração entre observações, sem garantia de continuidade entre duas leituras, de limite ou de erro máximo da espera (§8), e exige histórico das leituras de saúde lido de volta (§11.1), retido (SD-03) e sem lacuna (SM-01); com lacuna, ou na primeira leitura, o marco é INDETERMINADO | (b): não muda contrato nem código do lifecycle. Nenhuma das três mede a espera elegível: a (a) e a (b) dão a idade desde o fim do soak, e a (c), a duração entre observações; nenhuma vira limite garantido sem a premissa do §8 |
| D-KI33-8 | Quem observa a ausência da própria leitura de saúde (SM-01) | (a) conferência periódica do owner, com prazo; (b) um segundo agendamento independente; (c) monitor externo | (a) enquanto não houver cron |

## 14. Dados indisponíveis

| ID | Dado | Quem confirma |
| --- | --- | --- |
| N-01 | O relatório da CLI não traz quando uma release `ELIGIBLE` ficou elegível; o plano só traz `ready_at` em `WAITING` {RU:146-149}. As portas não datam a quarentena nem a política vigente {PO:201-212}, então a espera elegível não sai dos dados atuais (§8) | o owner, pela D-KI33-7 |
| N-02 | Se um `PutImage` de manifesto já existente atualiza `imagePushedAt` | a conformidade hospedada do ECR (M3-09) |
| N-03 | Se a notificação de falha de um workflow agendado chega ao responsável nesta organização privada, além da regra do D08 | o owner, num run controlado da KI-34 |
| N-04 | Os códigos de erro dos endpoints de leitura do Actions (403, 404, limite secundário), que as páginas de referência não listam | a KI-34, por leitura controlada |
| N-05 | As permissões exatas do `GITHUB_TOKEN` para ler runs, jobs e artifacts num repositório privado | a KI-34, contra a documentação do `GITHUB_TOKEN` |
| N-06 | A saída de cada cenário do §7 sobre S3, ECR e CLI reais | a KI-34 e a conformidade hospedada (M3-05, M3-09) |
| N-07 | HOM e recovery: destinos, donos e sinais próprios | M2-06, M2-07 e M3-13 |

## 15. O que este documento não afirma

- Não afirma que algum monitor, alarme, canal, workflow ou limiar exista, nem que a saúde esteja implementada ou validada na AWS ou no GitHub Actions.
- Não afirma que a simulação do §7 prova o S3, o ECR, a CLI ou o Actions: ela prova os casos de uso da base sobre o modelo de referência.
- Não afirma que o SL-01 mede a espera elegível: ele mede a idade desde o fim do soak (§8). Nem essa idade nem a duração entre observações da D-KI33-7 (c) são limites garantidos da espera sem as premissas do §8.
- Não afirma que uma divergência lida fora da serialização venha de um escritor estranho, nem que a releitura seja leitura consistente sob concorrência (§6).
- Não afirma que o GO/NO_GO de uma janela confirme os sinais compostos: ele confirma só o que `plan` e `inspect` examinam (§6).
- Não escolhe dono, destino, limiar, severidade ou identidade: são as D-KI33-1 a D-KI33-8.
- Não trata a ausência de escrita do leitor como garantia da credencial (§10).
- Não resolve a KI-41 bloqueada, nem antecipa a KI-17 ou a KI-18: consome seus resultados quando existirem.
