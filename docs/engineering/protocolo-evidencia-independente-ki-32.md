# Protocolo KI-32 — evidência e leitura independente das escritas da V2

| Informação | Valor |
| --- | --- |
| Data | 2026-11-02 |
| Estado | **PROTOCOLO documental e offline, para revisão.** Não cria trail nem logging, não habilita serviço, não escolhe custo, retenção nem a opção da DEC-13, não chama a AWS e não duplica a implementação de recibos aceita. Nenhuma decisão do owner é presumida |
| Task | KI-32, Issue #47; pedido `IMPLEMENTATION_REQUEST` de SHA-256 do corpo `daffee740732529210ddae1e29e507eefdcdc355717bee71aad16bcdd5dd3145` |
| Base | `66c57a7e1cae62dac6327dbd1b247fc4311b4028`, o `develop` local desde 2026-11-02, avançado por fast-forward depois do aceite do owner do critério 4 da KI-07. A base não está no remoto; esta entrega não a publica |
| Branch | `v2-64/kiro-ki32-evidencia-independente` |
| Autoria | Kiro Worker, despachado pelo Kiro Conductor por decisão do owner (onda 1 e DEC-41, com a correção registrada no #10, e a decisão de 2026-11-02 de levar a KI-32 a um Kiro Worker depois do PASS da correção da KI-41) |
| Revisão | Codex: `REVIEW_RESULT` no SHA exato, separado do `IMPLEMENTATION_REPORT`; aceite e DEC-13 são do owner |
| Escopo de arquivos | só este documento, novo. Nenhum contrato, política, Terraform ou código muda |

## 0. Como ler

### 0.1 Quatro graus de afirmação

- **[REQ]** requisito ou fato já registrado num contrato, no roadmap, numa decisão do owner ou no código da base, com citação ao objeto Git.
- **[PROP]** proposta citada deste ou de outro documento ainda em revisão. Não está decidida.
- **[PREM]** premissa a confirmar numa entrega hospedada. A seção 7 diz quem.
- **[ND]** dado não disponível nesta fase offline.

Nenhum prazo, preço, serviço de auditoria ou opção da DEC-13 é escolhido aqui. Onde um valor depende do owner, o texto aponta a decisão em aberto e não a resolve (lição 1).

### 0.2 Citações por objeto Git

Uma citação tem a forma `{ALIAS}` ou `{ALIAS §n}`. O alias aponta para um objeto Git fixo; o conteúdo citado não muda. As evidências fora do Git ficam no pacote da entrega (seção 8) e são citadas por nome de arquivo e SHA-256.

| Alias | Objeto Git | Estado |
| --- | --- | --- |
| `CL-10` | `66c57a7e:docs/engineering/contrato-ambiente-aws-cl-10.md` | contrato consolidado na base [REQ] |
| `CL-11` | `66c57a7e:docs/engineering/contrato-transporte-s3-cl-11.md` | contrato na base [REQ] |
| `CL-09` | `66c57a7e:docs/engineering/contrato-composicao-cli-cl-09.md` | contrato na base [REQ] |
| `CL-13` | `66c57a7e:docs/engineering/contrato-registry-ecr-cl-13.md` | contrato na base [REQ] |
| `G2` | `66c57a7e:docs/engineering/contrato-evidencias-g2.md` | contrato na base; D8g a D8j pendentes [REQ] |
| `S3R` | `66c57a7e:src/distroless_factory/adapters/s3_receipts.py` | adapter de recibos integrado offline [REQ] |
| `RM` | `66c57a7e:docs/engineering/roadmap-v2.md` | roadmap na base [REQ] |
| `KI-41` | `95de1fb3204a5a0802e445607fe61943477f2f49:docs/engineering/proposta-retencao-custo-ki-41.md` | proposta de retenção/custo; PASS do Codex nesse SHA, **sem aceite do owner** [PROP] |
| `KI-31` | `5ecfcb473843998e4576b46a5dbe1f8a461239b6:docs/engineering/matriz-identidades-janelas-ki-31.md` | matriz de identidades e janelas; **em revisão** [PROP] |
| `KI-30` | `49fe727a98bf4734bac3af6b9a599d0e2907d251:docs/engineering/protocolo-g1-operacional-ki-30.md` | protocolo G1 operacional; **em revisão** [PROP] |

Dependências de consulta, sem dependência de entrega (§6 do Issue #47): a KI-09 (Issue #20) e a KI-21 (Issue #36) são o read-back de infraestrutura e a leitura independente de R2, entregas distintas que **usarão** este protocolo. A DEC-13 continua pendente do owner.

### 0.3 O que este protocolo é e o que não é

Este documento especifica **como conferir** uma escrita ou exclusão da V2 e a procedência de R2 por evidência independente, sem tratar o histórico de gerenciamento (o Event history do CloudTrail) como log de dados do S3 {Issue #47 §2}. Ele não é uma habilitação: não liga trail nem logging, não escolhe serviço, custo ou retenção, não impõe requisito externo e não repete a implementação de recibos já aceita {Issue #47 §5; pedido §"Fora do escopo"}.

Dois sentidos de "independente" valem no texto, sempre explícitos onde usados:

- **coletor independente** — quem produz a evidência é separado do escritor cujo resultado se confere; um sucesso não pode derivar só do log do próprio escritor (critério 3).
- **conferente independente** — quem lê e compara a evidence é um papel distinto do coletor e do escritor, com identidade e autorização próprias (critério 1; KI-09 §9.1 como forma de referência) {CL-10 §9.1}.

### 0.4 As oito lições do pedido, e onde cada uma é honrada

| # | Lição | Onde este protocolo a aplica |
| --- | --- | --- |
| 1 | Cada regra funciona para cada alternativa de decisão pendente, ou diz qual pressupõe e o que as outras exigem | A matriz da seção 5 e a nota da seção 6 marcam o que vale sob qualquer opção da DEC-13/P-6 e o que depende de uma opção específica; a seção 4.3 distingue os dois |
| 2 | Semântica de serviço vem de documentação oficial ou de reprodução, nunca de suposição | Cada afirmação sobre S3, ECR ou CloudTrail cita o contrato que já a fundou em fonte oficial (CL-10, CL-11, G2) ou a KI-41 pelo SHA; o que não tem fonte é marcado [PREM] ou [ND] |
| 3 | Exemplo não é limite; bordas são testadas | A seção 4 cobre ausência, erro, concorrência e janela como casos de borda, não só o caminho feliz; as quantidades são as da KI-41 citada, não presumidas |
| 4 | Toda garantia diz o mecanismo e o que ele não cobre | A seção 3 lista, por resultado, o mecanismo de evidência e seus limites declarados (política não é WORM; lifecycle ignora Deny; a trust não prova a assunção) |
| 5 | Requisição e read-back são coisas diferentes | A seção 4.2 separa o que a requisição pede do que a leitura independente observa; nenhum sucesso é declarado a partir da intenção de escrever |
| 6 | Tempo e concorrência: início, fim, janela e leituras intercaladas com uma escrita legítima | A seção 4.4 trata o instante da escrita, a janela de leitura, o atraso de lifecycle e a leitura concorrente com uma escrita condicional em curso |
| 7 | Papéis e cobertura atuais: todos os destinos (S3 e ECR; DEV, HOM e recovery) e todas as formas contratadas de ausência | A matriz da seção 5 tem uma linha por resultado em S3 e em ECR, nos ambientes contratados, e a seção 4.5 enumera as formas de ausência |
| 8 | Vínculo de ambiente: toda leitura e toda escrita dizem a qual ambiente se ligam e como isso é verificado | A seção 4.6 fixa o vínculo por conta/região/prefixo e por identidade de sessão, e como o read-back o confere |

## 1. Objetivo e recorte

Especificar a evidência independente suficiente para cada escrita e exclusão da V2 e a procedência de R2, distinguindo o Event history do gerenciamento dos eventos de dados do S3, e listar, sem aprovar, as opções de auditoria que o owner decide na DEC-13 {Issue #47 §2, §7}.

Recorte: documental e offline. O que uma entrega hospedada (KI-08, KI-09, R2/KI-21) precisará observar é descrito como critério de leitura, não como resultado já observado. Nenhuma prova hospedada é produzida aqui {Issue #47 §9; pedido §"Verificações e entrega"}.

## 2. Resultados a conferir

Um "resultado" é cada escrita ou exclusão que a V2 realiza e cuja procedência precisa ser conferível por um terceiro. Os resultados vêm dos contratos da base e das classes da KI-41, citada como proposta.

| R | Resultado | Objeto e vínculo | Fonte |
| --- | --- | --- | --- |
| R-REC | recibo terminal create-once | objeto S3 em `v2/<ENV>/receipts/...`, escrito uma vez com `If-None-Match: *` | {CL-10 §4.3}, {G2 §8.1}, {S3R} |
| R-EVI | evidência derivada create-once | objeto S3 em `v2/<ENV>/evidence/...`, mesma regra condicional | {CL-10 §4.3}, {G2 §8.1} |
| R-EST | versão de estado da unidade | objeto S3 mutável em `v2/<ENV>/state/...`, versionado, sem escrita condicional | {CL-10 §4.3}, {CL-11} |
| R-TF | estado do Terraform | versão de `*.tfstate` no bucket de estado, sem Deny de escrita/exclusão | {CL-10 §4.2} |
| R-DEL | exclusão de registro | tentativa de `DeleteObject`/`DeleteObjectVersion` sob `v2/*`, recusada por Deny | {CL-10 §4.3} |
| R-ECR-IMG | imagem com build tag no ECR | digest `image-base-<artefato>`, mutabilidade `IMMUTABLE_WITH_EXCLUSION` exceto `stable` | {CL-10 §3.3}, {CL-13} |
| R-ECR-STABLE | promoção de `stable` | tag `stable` reatribuída por digest, com margem de recovery do anterior | {CL-10 §3.3}, {KI-41 §5.4} |

As classes de evidência e retenção a que esses resultados pertencem — C1 (recibos/evidências create-once), C2 (versões correntes e não correntes de estado), C3 (candidatos ECR), C4 (sujeitos e referrers ECR) e C5 (artifacts do GitHub Actions) — são as da {KI-41 §1}, citada como proposta, sem adotar prazos nem custos dela.

## 3. Critério 1 — evidência, coletor, conferente, vínculo, saneamento e ausência/erro

Para cada resultado da seção 2, o protocolo nomeia: a **evidência** que o comprova, o **coletor** que a produz, o **conferente** independente que a lê, o **vínculo** por versão ou digest, o **saneamento** aplicado antes de confiar no dado, e o **tratamento de ausência e erro**. O mecanismo de cada garantia é nomeado, com o que ele não cobre (lição 4).

### 3.1 Evidência por resultado

- **R-REC e R-EVI.** Evidência: o próprio objeto create-once, mais o `versionId` que o S3 devolve na escrita e a confirmação de que uma segunda escrita condicional recebe 412/sem efeito. O mecanismo de imutabilidade é o par de Deny de escrita condicional (`DenyUnconditionalRecordWrite` e `DenyRecordWriteWithOtherCondition`) e o Deny de exclusão `DenyRecordDeletion` {CL-10 §4.3}. **O que o mecanismo não cobre:** a política não é WORM; quem tem `s3:PutBucketPolicy` pode retirar o Deny, e o root sempre tem esse acesso; uma lifecycle ignora Deny {CL-10 §3.5; KI-41 §6.2}. Object Lock não está configurado em DEV {CL-10 §4.3}.
- **R-EST.** Evidência: a lista de versões da chave de estado, com a versão corrente e as não correntes, cada uma com `versionId`, `IsLatest` e marcadores de exclusão. O estado é mutável por desenho e não está nos Deny de escrita condicional, mas está no Deny de exclusão {CL-10 §4.3}.
- **R-TF.** Evidência: `list-object-versions` do bucket de estado mostra uma versão corrente de `bootstrap/terraform.tfstate` e `dev/terraform.tfstate` e nenhum `.tflock` corrente; o conteúdo do estado não é lido {CL-10 §9.3, R-04}.
- **R-DEL.** Evidência: a resposta de negação (403 por Deny explícito) a uma tentativa de exclusão, e a permanência do objeto na lista de versões. O mecanismo é `DenyRecordDeletion` sobre `v2/*`, que cobre `DeleteObject`, `DeleteObjectVersion` e `DeleteObjects` por chave {CL-10 §4.3}.
- **R-ECR-IMG.** Evidência: o digest do manifesto e a mutabilidade do repositório (`IMMUTABLE_WITH_EXCLUSION`, exceção só `stable`), lida por `describe-repositories` {CL-10 §9.3, R-02}. **Não cobre:** a lifecycle do ECR pode expirar uma imagem até 24 h depois de atender ao critério, então uma contagem instantânea não é garantia {KI-41 §5.4}.
- **R-ECR-STABLE.** Evidência: o digest a que `stable` aponta e a contagem de builds mais novas que o `stable` anterior, que determina a margem de recovery {KI-41 §5.4}.

### 3.2 Coletor e conferente independentes

O coletor que produz a evidência de uma escrita **não** pode ser o único a atestá-la: nenhum sucesso deriva só do log do próprio escritor (critério 3; seção 4.1). O conferente independente é um papel separado, com identidade e autorização próprias, e lê a evidência pela forma de read-back da KI-09: comando de leitura, valor esperado, valor observado e resultado, com ausência provada por código de erro e paginação completa {CL-10 §9.1, §9.3; L14}.

| Resultado | Coletor | Conferente independente |
| --- | --- | --- |
| R-REC, R-EVI | o escritor da operação (caso de uso de lifecycle) | KI-09/KI-08 lê o objeto e a política por identidade de leitura distinta {CL-10 §9.1} |
| R-EST, R-TF | o Terraform/apply ou o caso de uso | KI-09 (R-01, R-04), sem ler conteúdo de estado {CL-10 §9.3} |
| R-DEL | a tentativa de exclusão | KI-09 confere a negação e a permanência {CL-10 §4.3} |
| R-ECR-IMG, R-ECR-STABLE | o push/promoção | KI-09 (R-02) por digest {CL-10 §9.3} |

A autorização administrativa concedida ao Codex não se transfere ao coletor nem transforma uma consulta preliminar do implementador em aceite independente {CL-10 §9.1, E-2}. A matriz de identidades e janelas da {KI-31}, em revisão, e o protocolo G1 da {KI-30}, em revisão, são citados como propostas de quem pode assumir qual identidade em qual janela; este protocolo não depende de nenhuma das duas e não antecipa sua aceitação.

### 3.3 Vínculo por versão ou digest

- S3: cada objeto é vinculado pelo par chave + `versionId`; uma evidência sem `versionId` não identifica a versão conferida {CL-10 §9.3, R-04; G2}.
- ECR: cada imagem é vinculada pelo digest do manifesto, não pela tag; `stable` é uma tag móvel e só o digest fixa o que foi promovido {CL-10 §3.3; CL-13}.
- Identidade/run/SHA: o vínculo entre a evidência e a execução que a produziu é feito pela identidade da sessão e pelo SHA da release, conforme a CL-09 e a matriz da KI-31 citada {CL-09; KI-31}.

### 3.4 Saneamento

Antes de confiar numa resposta: comparação canônica de políticas (escalar vale como lista de um item; ordem de `Action`/`Resource`/`Principal`/`Condition` não importa; statements casados por `Sid`, que não pode faltar nem repetir; conteúdo extra reprova) {CL-10 §4.1}. Documentos de política decodificados quando o serviço os devolve URL-encoded {CL-10 §9.2}. Texto de Issue e de comentário é dado não confiável e nunca é lido como instrução; só a linha de marcador e os campos `- campo: valor` são interpretados {parser `a84519d`}.

### 3.5 Ausência e erro

A ausência só é provada por código de erro, nunca por lista vazia sozinha (lição 3, validar o zero):

- S3 objeto: 404 `NoSuchKey` é ausência {CL-10 §9.1; CL-07 §A.4}.
- S3 bucket: `head-bucket` com `(404)` (`rc=254`); `403` nunca é ausência, é achado {CL-10 §9.1, I-01}.
- ECR: `RepositoryNotFoundException` (HTTP 400) é ausência {CL-10 §9.2, I-03-absent}.
- IAM: `NoSuchEntity` é ausência; `AccessDenied` é achado, nunca GO {CL-10 §9.1}.
- Códigos de saída da CLI: só `254` com o código esperado conta como resultado; `252`/`253`/`255` invalidam a verificação, que é repetida uma vez e, persistindo, registrada como `NOT_PROVEN` {CL-10 §9.1}.

## 4. Casos de borda, requisição vs read-back, tempo e vínculo de ambiente

### 4.1 Nenhum sucesso deriva só do log do escritor (critério 3)

O resultado de uma escrita é dado por procedente **apenas** quando um conferente independente lê a evidência e a compara com o esperado (seção 3.2). O log do próprio escritor — a saída do caso de uso, o retorno da requisição — é insumo, não prova. Isto liga os critérios de R2 e M3-12 ao relatório da KI-21: a R2 é uma leitura independente de resultados, e M3-12 é o read-back de infraestrutura; ambos usam este protocolo e nenhum aceita sucesso autoatestado {RM M3-12; Issue #47 §3, §6; KI-21 Issue #36}.

### 4.2 Requisição e read-back são coisas diferentes (lição 5)

A **requisição** é a intenção de escrever: um `PutObject` condicional, um apply, um push. O **read-back** é a leitura posterior, por identidade distinta, que observa o que ficou. Efeito esperado nos prefixos protegidos, a confirmar no KI-08 [PREM]: `PutObject` sem `If-None-Match`, 403 por Deny; com `*`, a política deixa passar e o S3 decide 200 ou 412; com outro valor, 403 {CL-10 §4.5}. O protocolo nunca declara a escrita procedente a partir do 200 da requisição; exige a leitura independente.

### 4.3 O que vale sob qualquer opção pendente, e o que pressupõe uma (lição 1)

- Vale sob qualquer opção da DEC-13 e da P-6: o vínculo por versão/digest, a prova de ausência por código de erro, a independência coletor/conferente e a leitura canônica de políticas. Nenhum desses depende de ligar um trail.
- Pressupõe uma opção específica: qualquer afirmação sobre o Event history ou sobre eventos de dados do S3 depende da P-6/DEC-13 e **não** é usada como evidência enquanto não for decidida (seção 4.7).

### 4.4 Tempo, janela e concorrência (lição 6)

- **Início, fim e janela.** Uma escrita tem um instante de criação (o `versionId`), e a janela de leitura do conferente é posterior e distinta; a R2 distingue o instante da escrita da janela em que a lê {KI-31; CL-11 §9.4}.
- **Atraso de lifecycle.** No ECR, a expiração ocorre em até 24 h depois de a imagem atender ao critério; nesse intervalo o repositório guarda as imagens-alvo mais as ainda não processadas, e uma rajada de builds aumenta esse excesso. O protocolo não trata as 24 h como garantia {KI-41 §5.4}.
- **Leitura intercalada com escrita legítima.** Uma enumeração de versões concorrente com uma escrita condicional em curso pode observar a versão anterior; o conferente repete a enumeração completa (paginação por `next_key_marker`/`next_version_id_marker`) antes de concluir ausência {CL-10 §9; G2 §8.1 (ListingPage)}.

### 4.5 Todas as formas contratadas de ausência (lição 7)

As formas são: objeto ausente (`NoSuchKey`), bucket ausente (`head-bucket` 404), repositório ausente (`RepositoryNotFoundException`), role/política ausente (`NoSuchEntity`), configuração de registry ausente (`RegistryPolicyNotFoundException`), bloqueio público ausente (`NoSuchPublicAccessBlockConfiguration`), lifecycle ausente (`NoSuchLifecycleConfiguration`) e Object Lock ausente (`ObjectLockConfigurationNotFoundError`) {CL-10 §9.2, §9.3}. Uma lista vazia sem o código correspondente não prova ausência.

### 4.6 Vínculo de ambiente (lição 8)

Toda leitura e toda escrita se ligam a um ambiente por conta, região, prefixo e identidade de sessão, e isso é verificável:

- DEV: conta `712107929769`, `us-east-1`; HOM: conta `248908662184`, `sa-east-1`, ainda sem recursos contratados {CL-10 §1.1; KI-41 §1}.
- Cada sessão de leitura começa por `sts get-caller-identity` (I-00/R-00); conta ou ARN divergente encerra a sessão {CL-10 §9.1, §9.2}.
- Os prefixos ligam o objeto ao ambiente: `v2/<ENV>/receipts|evidence|state/...` no bucket de registros, `runs/<janela>/v2/<ENV>/...` nos buckets de conformidade {CL-10 §4.3, §4.4}.
- O digest ECR é lido no `registryId` da conta/região esperada {CL-10 §9.3, R-02}.

### 4.7 Recovery como destino contratado

Recovery é uma leitura por versão/digest de um registro anterior, não uma restauração. A margem de recovery do `stable` anterior não é um intervalo de tempo: na promoção seguinte, o anterior perde `stable` e passa a contar todas as builds posteriores; se já forem a contagem-alvo ou mais, é selecionado assim que perde `stable` {KI-41 §5.4}. O protocolo registra o vínculo e deixa a contagem-alvo como decisão do owner (`⟨RD-05⟩` da KI-41), sem escolhê-la.

## 5. Critério 2 — Event history distinguido dos eventos de dados; custo e limite por alternativa, sem aprovar

### 5.1 A distinção

O **Event history** do CloudTrail é o histórico de chamadas de gerenciamento (control plane) e está sempre disponível, sem trail configurado. Os **eventos de dados** do S3 (`PutObject`, `GetObject`, `ListObjectVersions`) **não** aparecem no Event history: exigem um trail ou um event data store com seletores de eventos de dados, que custam por evento {KI-41 §5.3 CF-08, AWS-5, AWS-6}. Tratar o Event history como se registrasse os objetos do S3 é o erro que o Issue #47 §2 proíbe: ele não prova uma escrita de dado.

Hoje os eventos de dados do S3 estão desligados em DEV (D-A5, P-6), e a P-6 cita uma trilha só com eventos de escrita, mas **não a decide** {CL-10 §4.3, §9.2 I-09; KI-41 §5.3}.

### 5.2 Alternativas de auditoria, com custo e limite, sem escolher

| Alternativa | O que cobre | Custo (forma, sem preço) | Limite declarado |
| --- | --- | --- | --- |
| A1. Só versionamento + leitura independente por versão/digest | escritas, exclusões e procedência de R-REC/R-EVI/R-EST/R-ECR, pela evidência da seção 3 | sem custo de auditoria novo; usa o que os contratos já impõem | não registra quem chamou nem quando, fora do `versionId`; não cobre leituras |
| A2. Trail do CloudTrail só com eventos de escrita de dados do S3 | as escritas e exclusões dos termos CF-01 a CF-03 | por evento de escrita registrado; cifra em {KI-41 RQ-14} | não cobre leituras; o trail não impede a escrita, só a registra |
| A3. Trail com eventos de leitura e de escrita | também `ListObjectVersions` e `GetObject` do CF-02, que crescem com o histórico | por evento, leitura e escrita; cresce com o histórico lido {KI-41 §5.4} | o maior volume; nenhuma proteção, só registro |
| A4. Event data store | gerenciamento e, se configurado, eventos de dados | por evento ingerido e por retenção | mesma natureza de registro; a retenção é decisão separada |

Nenhuma alternativa é aprovada aqui. A escolha entre elas, a retenção e o custo são a DEC-13 e a P-6, do owner {Issue #47 §6, §10; CL-10 §4.3}. As quantidades que dimensionam cada alternativa (`n_op`, `V_u`, `P_u`, eventos por operação) são as variáveis da {KI-41 §5.2}, medidas numa entrega hospedada [ND], não presumidas.

### 5.3 Combinações que a auditoria não pode exigir sem emenda

Uma política de auditoria não pode, sem decisão do owner e emenda do contrato citado: alcançar `v2/<ENV>/receipts/` ou `v2/<ENV>/evidence/` com lifecycle; expirar a versão corrente de `v2/<ENV>/state/`; nem transformar o registro de eventos em requisito que apague ou altere um recibo {KI-41 §6.1 (5, 6); CL-10 §4.3}.

## 6. Critério 3 — R2 e M3-12 ligados ao relatório da KI-21

- **R2** é a leitura independente de resultados da operação: usa a evidência e o conferente independentes da seção 3 e a prova de ausência da seção 4.5; nenhum resultado de R2 deriva só do log do escritor (seção 4.1) {Issue #47 §3}.
- **M3-12** é o read-back de infraestrutura (KI-09): usa a forma de leitura com esperado/observado/resultado e a prova de ausência por código de erro {CL-10 §9; RM M3-12}.
- A **KI-21** (Issue #36) é a entrega distinta que produz o relatório de leitura independente de R2 e **usará** este protocolo; a KI-09 (Issue #20) é o read-back de infra. Este documento não executa nenhuma das duas e não antecipa seus resultados {Issue #47 §6}.

### Nota de decisão (entregável do §9)

O owner decide, na DEC-13 e na P-6, **se** liga um trail de eventos de dados do S3 e **qual** alternativa da seção 5.2 adota, com a retenção e o custo. As alternativas estão listadas com cobertura, forma de custo e limite, sem recomendação. Até a decisão, a V2 confere escritas e exclusões por A1 (versionamento + leitura independente), que não depende de nenhuma opção pendente (seção 4.3). A DEC-13 continua do owner; este protocolo não a resolve e não habilita serviço, custo ou retenção {Issue #47 §6, §10}.

## 7. Premissas e dados a confirmar numa entrega hospedada

| ID | Afirmação | Grau | Quem confirma |
| --- | --- | --- | --- |
| PR-1 | efeito 403/412 da escrita condicional nos prefixos protegidos | [PREM] | KI-08 (hospedado) |
| PR-2 | contagem-alvo da P-3 e `B_r` das rajadas de build | [ND] | owner (`⟨RD-05⟩`) e medição |
| PR-3 | volume de eventos por operação que dimensiona A2–A4 | [ND] | medição em KI-08/R2 |
| PR-4 | identidades e janelas de quem assume cada papel | [PROP] | KI-31 (em revisão) e owner |
| PR-5 | protocolo G1 de exclusão de escritores por destino/janela | [PROP] | KI-30 (em revisão) e owner |

## 8. Pacote de evidências

Fora do Git, em `/Users/tomasalric/Developer/distroless-v2-worktrees/_out/kiro/ki32-evidencia-independente/`: `SHA256SUMS`, `IMPLEMENTATION_REPORT.md` (agente Kiro Worker) e `REVIEW_REQUEST.md` ao Codex (solicitante Kiro Conductor), no formato da CL-16, validados pelo parser em `a84519d674b5dd592161dcf0c1332768abf70150`. Os handoffs não contêm caminhos locais, IDs de conta, ARNs nem nomes de roles ou buckets. A suíte não é exigida: nenhum teste lê este arquivo {Issue #47 §9; pedido §"Verificações e entrega"}.

## 9. Matriz resultado → fonte → leitor → conferente (entregável do §9)

| Resultado | Fonte (evidência) | Leitor (coletor) | Conferente independente | Vínculo | Ausência/erro |
| --- | --- | --- | --- | --- | --- |
| R-REC recibo | objeto create-once + `versionId`; 2ª escrita 412 | caso de uso de lifecycle | KI-09/KI-08, identidade de leitura distinta | chave + `versionId` | `NoSuchKey` = ausência; 403 ≠ ausência |
| R-EVI evidência | objeto create-once + `versionId` | caso de uso | KI-09/KI-08 | chave + `versionId` | `NoSuchKey` |
| R-EST estado | lista de versões (corrente + não correntes + marcadores) | apply/caso de uso | KI-09 (R-01), sem ler conteúdo | chave + `versionId`, `IsLatest` | `NoSuchKey`; lista vazia só com código |
| R-TF estado Terraform | versão corrente de `*.tfstate`, sem `.tflock` | Terraform | KI-09 (R-04), sem ler conteúdo | chave + versão corrente | sem lock preso |
| R-DEL exclusão | 403 por Deny + permanência na lista | tentativa de exclusão | KI-09 confere negação e permanência | `v2/*` sob `DenyRecordDeletion` | 403 esperado; objeto permanece |
| R-ECR-IMG imagem | digest + mutabilidade `IMMUTABLE_WITH_EXCLUSION` | push | KI-09 (R-02) por digest | digest no `registryId` DEV | `RepositoryNotFoundException` |
| R-ECR-STABLE `stable` | digest de `stable` + contagem de builds posteriores | promoção | KI-09 (R-02) por digest | digest, não a tag móvel | atraso de lifecycle até 24 h, não garantido |

## 10. Verificações de conformidade desta entrega

- Cada citação resolve no objeto Git citado (CL-10, CL-11, CL-09, CL-13, G2, S3R, RM na base `66c57a7e`; KI-41 em `95de1fb3`; KI-31 em `5ecfcb47`; KI-30 em `49fe727a`).
- KI-41, KI-31 e KI-30 são citadas como propostas pelo SHA, com o estado de cada uma (KI-41 PASS sem aceite; KI-31 e KI-30 em revisão); nenhuma é tratada como decidida.
- Cada critério do §7 tem a sua seção (seção 3 = critério 1; seção 5 = critério 2; seção 6 = critério 3), e os entregáveis do §9 estão nas seções 6 (nota de decisão) e 9 (matriz).
- Nada é dado como implementado ou validado na AWS; nenhum trail ou logging é criado; nenhum serviço, custo, retenção ou opção da DEC-13 é escolhido.
- O `git diff --check` fica limpo e o diff contra o SHA-base tem só este arquivo.
