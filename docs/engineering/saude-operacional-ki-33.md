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
| R-3 | **ACK lido de volta, com prazo e escalonamento.** O ACK é lido no destino, nunca inferido da entrega. Sem ACK no prazo do sinal, o evento escala para o owner. A V1 já tinha essa regra no contrato, mas sem destino ativo (V-04) | ACK `NOT_PROVEN` para sempre (V-04) |
| R-4 | **Data de revisão gera um evento por item e por data, com o dono do item.** O `event_id` estável deduplica as ocorrências, como o G05 da V1 fazia com origem, métrica e assunto {V1E:142-145}. A data vencida nunca deixa o job vermelho todo dia sem dono, e nenhuma regra do lifecycle falha por data {CL08:496} | `review_by` vencido em alerta diário (V-03) |
| R-5 | **Um estado conhecido tem dono e motivo.** Kill switch desligado, unidade fora do escopo e quarentena são decisões: aparecem como CONHECIDO, com o dono da decisão, e nunca como alerta por data | — |
| R-6 | **INCONCLUSIVO repetido escala.** Repetido além de `⟨D-KI33-3⟩` leituras ou horas, o INCONCLUSIVO escala ao dono da fonte que não concluiu. Nunca vira SAUDÁVEL por cansaço | proxy cego tratado como verde (V-05) |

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
| SC-04 | Cobertura do catálogo | catálogo de 16 artefatos e política do ambiente | cada artefato classificado como coerente, em hold, ausente esperado ou com sinal; nenhum sem classe | informativa | dono do contrato de saúde; nome `⟨D-KI33-1⟩` | a cada leitura | um artefato sem classe é defeito da leitura, não do destino |
| SL-01 | Release elegível não promovida, pela idade desde o fim do soak | plano `EXECUTABLE`; o fim do soak, `Approval.approved_at` mais o soak da política vigente, pelas portas ou pelo relatório (D-KI33-7) | plano `EXECUTABLE` e `agora - (approved_at + soak) > ⟨D-KI33-3⟩` | média | operador da janela; nome `⟨D-KI33-1⟩` | `⟨D-KI33-3⟩` | conferir por que a release não foi promovida: um impedimento retirado há pouco, como a quarentena do H-4, ou a janela não aberta; registrar o motivo. A idade não é a espera elegível nem um limite dela (§8), e o relatório da CLI não traz nem o fim do soak (N-01, D-KI33-7) |
| SL-02 | Plano bloqueado por fato, não por decisão | `plan.status` `BLOCKED` e os motivos da release mais nova {CL09:756} | motivo `STABLE_DIVERGED`, `WATERMARK_AHEAD` ou `PRODUCER_ORDER_UNDEFINED`; ou `AMBIGUOUS` | alta; crítica com `STABLE_DIVERGED` sob observação coerente, que fora dela é INCONCLUSIVO até a confirmação (§6) | owner | antes da próxima janela | seguir SC-01 ou SH-05; `AMBIGUOUS` não se desempata {CL05:80} |
| SL-03 | Estado conhecido por decisão | plano `DISABLED`; motivos `POLICY_DISABLED`, `APPROVAL_MISSING`, `QUARANTINED`, `OUTSIDE_POLICY_SCOPE` | o motivo é decisão registrada | informativa | dono da decisão; nome `⟨D-KI33-1⟩` | nenhum por data (R-4, R-5) | só visível; `DISABLED` sai com 1 de propósito {CL09:621} |
| SL-04 | Recusa ou falha local de unidade | relatório do `promote` (`execution.units[].outcome`) {CL09:757} | `REFUSED` ou `FAILED` numa unidade | média | dono da unidade; nome `⟨D-KI33-1⟩` | `⟨D-KI33-3⟩` | ler o gate; consumir o estado de suporte da KI-18 e o resultado da KI-17, se adotados (§11.3) |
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

### 7.2 O que os cenários mostram

1. **Run verde não é saúde.** No F-4, `plan` e `inspect` saem com 0. Só o confronto do estado com o recibo `PROMOTED` mais novo (SH-05) acha a regressão. A descoberta por holds não encontra nada, porque não há hold {UC:818-819}.
2. **A recusa por gate só existe no relatório.** No F-1, a mesma leitura sem o relatório do `promote` dá SAUDÁVEL, como manda {CL05:286}. A saúde precisa consumir os relatórios das invocações (SA-01, SL-04), não só o destino.
3. **`inspect` com 0 não prova leitura completa.** No I-2, o `stable` está ilegível e o `inspect` sai com 0, porque a descoberta sem holds não lê o `stable`. Só o plano e a leitura do catálogo acusam a falta.
4. **Hold aberto precisa do status do run.** O I-3 dá FALHA sem o status do run e "em andamento" com ele. O `op_id` traz o run e o attempt do Actions {CL09:589}, e `GET /actions/runs/{run_id}` devolve o `status` (D01). A leitura do I-3 viola a CL-09 §10.2 de propósito {CL09:850}: por isso a leitura pela CLI entra na serialização do destino (D-KI33-6). O status só serve ao SH-01, lido antes do `inspect` (§6), e não torna coerentes as leituras dos sinais compostos. O I-3 lê depois do hold; a leitura que começa antes da escrita e termina depois dela é o I-4 e o I-5.
5. **Ausência confirmada não é saúde.** No F-5, o 404 do estado apagado é a mesma resposta de um estado nunca gravado {CL07:114}. Só o `stable` presente e o recibo `PROMOTED` o tornam contraditório (SC-02).
6. **Leitura intercalada não é escritor estranho.** No I-4 e no I-5, há um único escritor, legítimo, e a releitura do estado depois da promoção concorda com o `stable`. Mesmo assim, a regra de `1439f8f` dava FALHA crítica, mandava parar escritas e acusava uma mudança fora da fábrica. Com a regra do §6, a leitura fora da serialização dá INCONCLUSIVO, e a confirmação coerente dá SAUDÁVEL. A reescrita externa real continua acusada: FALHA sob observação coerente no F-3 e, no I-6, na confirmação coerente.
7. **A idade desde o fim do soak não é espera elegível.** O H-4 e o H-5 dão a mesma leitura, com 240 h desde o fim do soak nas duas. A espera elegível foi de 0 h no H-4 e de 240 h no H-5, e os dados atuais não distinguem as duas histórias (§8).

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

## 11. Contrato operacional proposto (critério 3)

### 11.1 Forma do contrato

[PROP] Um arquivo versionado de política, criado pela KI-34 e não por este documento, com:
- `owner`: dono nominal do contrato (D-KI33-1). Recebe SM-01 e SM-02;
- `signals[]`: um item por sinal do §5.2, com `id`, `source`, `criterion`, `severity`, `owner`, `destination`, `ack_deadline` e `action`. Um item sem `owner`, `destination` ou `ack_deadline` invalida o arquivo (R-1);
- `known[]`: estados conhecidos, com dono e motivo, sem data de expiração que alarme (R-4, R-5);
- `inputs`: KI-17, KI-18 e KI-41, cada um com `adopted: true|false` (§11.3);
- `budget`: o orçamento de requisições à API do GitHub (§9);
- nenhuma credencial, ARN de sessão, token ou URL assinada, como os relatórios da CL-09 {CL09:730}.

A saída de cada leitura é um relatório com o resultado de três estados por destino, os sinais com classe e sujeito, as leituras que não concluíram e um evento por sinal, com `event_id` estável (R-4). O relatório é lido de volta antes de o job terminar. Um relatório que não pôde ser gravado é INDETERMINADO, nunca SAUDÁVEL.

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
| OS-2a | D-KI33-5 = (a) | job por dispatch que roda `plan` e `inspect` com a operator, no grupo de concurrency do destino, e a leitura do catálogo pelas portas; nenhum `promote` ou `repair` | workflow novo, na base da KI-21 |
| OS-2b | D-KI33-5 = (b) | emenda da CL-10 com a role de leitura, escrita IAM pelo owner, depois o job com essa role, pelas portas | contrato CL-10, depois workflow |
| OS-2c | D-KI33-5 = (c) | job só com a API do GitHub e os relatórios; os sinais SH-05 e SC-01 a SC-04 declarados [ND] no relatório | workflow novo |
| OS-3 | D-KI33-2 decidida | entrega no destino escolhido, com read-back e ACK (R-2, R-3) | adapter do destino |

**Aceite:**
- o critério 1 da KI-34 vale só com SAUDÁVEL calculado de leituras concluídas, não com a conclusão do job;
- cada cenário de falha e de inconclusivo do §7 emite o sinal e o responsável definidos;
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
| D-KI33-5 | Identidade das leituras AWS da saúde | (a), (b) ou (c) do §10 | (a) na primeira fatia; (b) antes de qualquer cron |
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
