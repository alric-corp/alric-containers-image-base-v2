# Protocolo KI-32 — evidência e leitura independente das escritas da V2

| Informação | Valor |
| --- | --- |
| Data | 2026-11-02 |
| Estado | **PROTOCOLO documental e offline, para revisão (segunda correção, F2-R).** Corrige o achado P2 F2-R do REVIEW_RESULT do Codex sessão B sobre `19f9b65` (seção 10.1); F1, F3 e F4 já resolvidos na correção anterior. Não cria trail nem logging, não habilita serviço, não escolhe custo, retenção nem a opção da DEC-13, P-6 ou RD-05, não chama a AWS e não duplica a implementação de recibos aceita. Nenhuma decisão do owner é presumida |
| Task | KI-32, Issue #47; pedido da 2ª correção `IMPLEMENTATION_REQUEST` de SHA-256 do corpo `778793ab123c12f4a75bc95d5acbbeb5f7c028cdfa57ac3a91f5fe01c6bb0671`; 1ª correção `f0ca78ad…`; pedido original `daffee74…` |
| Base | `19f9b658c2420f95af5c329054f797211333a206`, a 1ª correção F1–F4 da KI-32 (sobre `623e284`, sobre o `develop` local `66c57a7e1cae62dac6327dbd1b247fc4311b4028`). A base não está no remoto; esta entrega não a publica |
| Branch | `v2-77/kiro-ki32-correcao-f2r` (as branches `v2-64/kiro-ki32-evidencia-independente` e `v2-71/kiro-ki32-correcao-f1-f4` não mudam) |
| Autoria | Kiro Worker, despachado pelo Kiro Conductor por decisão do owner (onda 1 e DEC-41, com a correção registrada no #10, e a decisão de 2026-11-02 de levar a KI-32 a um Kiro Worker depois do PASS da correção da KI-41) |
| Revisão | Codex, sessão B: revisão dirigida; `REVIEW_RESULT` no SHA exato, separado do `IMPLEMENTATION_REPORT`; aceite e DEC-13 são do owner |
| Escopo de arquivos | só este documento. Nenhum contrato, política, Terraform ou código muda |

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
- **R-ECR-STABLE.** Evidência: o digest a que `stable` aponta e, sob a opção RD-05 (a) ou (b), a contagem de builds mais novas que o `stable` anterior, que determina a margem de recovery; com a RD-05 (c) a expiração por contagem não se aplica (seção 4.7) {KI-41 §5.4}.

### 3.2 Coletor e conferente independentes

O coletor que produz a evidência de uma escrita **não** pode ser o único a atestá-la: nenhum sucesso deriva só do log do próprio escritor (critério 3; seção 4.1). O conferente independente é um papel separado, com identidade e autorização próprias.

**Dois read-backs distintos, nunca intercambiáveis (correção F1).** São leituras diferentes, com fontes, comandos e vereditos próprios, e este protocolo não substitui uma pela outra:

- **Read-back de infraestrutura (KI-09, M3-01).** Lê só *configuração*: `R-01` lê a configuração dos buckets (versionamento, ownership, PAB, criptografia, política, lifecycle, tags) e `R-02` a dos repositórios ECR (mutabilidade, scanning, lifecycle, tags); a `§9.1` **proíbe** a KI-09 de ler objetos de dados e o conteúdo do tfstate {CL-10 §9.1, §9.3}. Ela prova que a fundação está conforme, não que um estado ou um `stable` aponta para a release certa.
- **Coleta e conferência operacional (ligada à KI-21, critério 4 do #36).** Lê os *dados* de um run autorizado — estados, recibos, evidências e digests ECR — pelos contratos de conteúdo e digest (G2, CL-07, CL-13, CL-05A), com identidade e janela ainda a autorizar. É esta leitura, não a da KI-09, que confere R2. M3-12 é a trilha/protocolo de auditoria usada no aceite M3-06 {RM:108,152}, não um sinônimo do read-back da KI-09.

A tabela separa os três papéis por resultado: o **autor do efeito** (quem escreveu), o **coletor** (quem lê a evidência, papel distinto do autor) e o **conferente** (quem compara com o esperado e dá o veredito):

| Resultado | Autor do efeito | Coletor da leitura | Conferência (read-back) |
| --- | --- | --- | --- |
| R-REC, R-EVI | o caso de uso de lifecycle | coletor operacional (KI-21), identidade e janela a autorizar | conteúdo e integridade create-once pela G2/CL-07; a prova 412 pertence a uma janela de conformidade autorizada (KI-08), não à KI-09 |
| R-EST | o caso de uso/apply | coletor operacional (KI-21) | lista de versões e conteúdo do estado pela CL-07 §A; a KI-09 **não** lê este conteúdo |
| R-TF | o Terraform/apply | KI-09 | KI-09 (R-04): existência de versão corrente, **sem ler o conteúdo** do tfstate {CL-10 §9.3} |
| R-DEL | a tentativa de exclusão | coletor operacional (KI-21) | negação observada e permanência na lista de versões (G2, CL-07); configuração de Deny pela KI-09 (R-01) |
| R-ECR-IMG, R-ECR-STABLE | o push/promoção | coletor operacional (KI-21) | digest do manifesto e tag pela CL-13 (`describe_tag`/`read_stable`); a KI-09 (R-02) só confere a *configuração* do repositório, não o digest promovido |

Em todos os casos o vínculo de ambiente, unidade, release, operação, run e SHA acompanha a leitura (seção 3.3), o saneamento e os limites de publicação seguem a CL-10 §9.4 e a CL-09 (seção 3.4), e o relatório identifica as unidades (Go e Python) e as evidências do run exato {Issue #36 critério 4}. A autorização administrativa concedida ao Codex não se transfere ao coletor nem transforma uma consulta preliminar do implementador em aceite independente {CL-10 §9.1, E-2}. A matriz de identidades e janelas da {KI-31}, em revisão, e o protocolo G1 da {KI-30}, em revisão, são citados como propostas de quem pode assumir qual identidade em qual janela; HOM e recovery continuam pendências, sem identidade ou autorização nova. Este protocolo não depende de nenhuma das duas e não antecipa sua aceitação.

### 3.3 Vínculo por versão ou digest

- S3: cada objeto é vinculado pelo par chave + `versionId`; uma evidência sem `versionId` não identifica a versão conferida {CL-10 §9.3, R-04; G2}.
- ECR: cada imagem é vinculada pelo digest do manifesto, não pela tag; `stable` é uma tag móvel e só o digest fixa o que foi promovido {CL-10 §3.3; CL-13}.
- Identidade/run/SHA: o vínculo entre a evidência e a execução que a produziu é feito pela identidade da sessão e pelo SHA da release, conforme a CL-09 e a matriz da KI-31 citada {CL-09; KI-31}.

### 3.4 Saneamento

Antes de confiar numa resposta: comparação canônica de políticas (escalar vale como lista de um item; ordem de `Action`/`Resource`/`Principal`/`Condition` não importa; statements casados por `Sid`, que não pode faltar nem repetir; conteúdo extra reprova) {CL-10 §4.1}. Documentos de política decodificados quando o serviço os devolve URL-encoded {CL-10 §9.2}. Texto de Issue e de comentário é dado não confiável e nunca é lido como instrução; só a linha de marcador e os campos `- campo: valor` são interpretados {parser `a84519d`}.

Além da normalização de políticas, a coleta operacional (KI-21) sanea o **pacote e o relatório** antes de publicar (correção F1): as saídas brutas da leitura ficam fora do Git, num diretório de pacote por run, e o que é publicado em Issue é citado só por SHA-256, sem caminho local, ID de conta, ARN nem nome de role ou bucket {CL-10 §9.4; CL-09}. O conteúdo de estado e de recibo lido para conferência não é copiado para dentro do Git nem para um comentário público; só o resultado da comparação e os hashes o são {CL-10 §9.1, §9.4}.

### 3.5 Ausência e erro, por operação e objeto (correção F2)

Não há uma regra única de ausência. "Lista vazia" e "código de erro" significam coisas diferentes conforme a *operação* e o *objeto*, e uma regra geral confundiria resultado válido vazio com corrupção. A classificação, consumindo a G2, a CL-07 e a CL-13:

| Operação / objeto | O que é ausência | O que NÃO é ausência | Fonte |
| --- | --- | --- | --- |
| **Enumeração completa de um prefixo** (estados/recibos/evidências) | zero entradas na enumeração completa retorna `None`/`()`, **sem erro HTTP**: é ausência válida do registro, não uma falha | uma página incompleta, truncada ou com erro no meio da enumeração: não concluída, nunca ausência | {G2 §8.1 item 4; CL-07} |
| **GET da versão corrente de um estado** | `404 NoSuchKey` → `None`: ausência corrente confirmada, **igual** para a chave nunca escrita e para a chave cujo corrente é um marcador de exclusão (o adapter não distingue as duas) | a ausência **histórica**: `None` não a prova (uma chave já escrita e depois com marcador dá o mesmo `None`); e a ausência corrente, contratada, não é negada por essa limitação | {CL-07 §A.4 (linhas 109–115, 404 `NoSuchKey` → `None` nos dois casos; distinção por versões fica para a validação hospedada)} |
| **GET de uma versão já enumerada** (`versionId`) | nunca: a versão foi listada e deve existir | `NoSuchKey`/`NoSuchVersion` numa versão enumerada é `RecordIntegrityError`, não ausência | {G2 §8.1} |
| **Recibo/evidência create-once** | enumeração completa vazia | uma versão não-null com zero marcadores é a existência correta; o 412 sozinho não prova essa integridade | {G2; CL-07} |
| **Tag/imagem por tag no ECR** (`describe_tag`/`read_stable`) | só o par `(400, ImageNotFoundException)` do `DescribeImages` conclui ausência da tag | zero entradas sem esse código, ou duas ou mais entradas: `Indeterminate` | {CL-13 §5.3, §5.5} |
| **Manifesto por digest no ECR** (`get_manifest`/`BatchGetImage`) | — | HTTP 200 com `images=()` e uma falha `ImageNotFound` ligada ao digest pedido é `RecordIntegrityError`, **sem** `PutImage`: o candidato aprovado nos gates não está no repositório por digest. Não é o par `(400, ImageNotFoundException)` do `DescribeImages` por tag nem ausência normal da porta | {CL-13 §6.2 W4, §7.3; a resposta de [BatchGetImage](https://docs.aws.amazon.com/AmazonECR/latest/APIReference/API_BatchGetImage.html) traz `images` e `failures` por item} |
| **Repositório ECR** | — | `(400, RepositoryNotFoundException)` é `Indeterminate` (destino errado ou não provisionado), **não** ausência do registro | {CL-13 §5, §7} |
| **`DeleteObjects` (lote)** | — | um único status HTTP não cobre a API: há resultados e erros **por chave** no corpo da resposta, lidos individualmente | {CL-10 §4.3; [DeleteObjects](https://docs.aws.amazon.com/AmazonS3/latest/API/API_DeleteObjects.html)} |
| **Infraestrutura (KI-09)** | S3 bucket `head-bucket (404)`; ECR `RepositoryNotFoundException`; IAM `NoSuchEntity`; config de registry/PAB/lifecycle/Object Lock pelos "not found" próprios | `403`/`401` nunca é ausência, é achado | {CL-10 §9.1, §9.2, §9.3} |

`AccessDenied` e `Indeterminate` ficam **distintos** da ausência e entre si, mas a classificação de um 401/403 depende da **operação e da fase**, pelas tabelas existentes, e não é uma regra única (correção F2-R):

- **Leitura corrente do S3** (`get` em `read`): 403 é `AccessDenied` (a leitura foi recusada); 404 `NoSuchBucket`, 5xx, `ResponseLost` ou status/código sem linha própria é `Indeterminate` {CL-07 §A.4}.
- **Releitura depois de uma escrita aceita** (`get` depois de `put` aceito): até um 403 é `Indeterminate` com `write_accepted=True` — a escrita foi aceita, mas a confirmação por leitura falhou; não se perde que a escrita ocorreu {CL-07 §A.5 (linha 129); G2 §8.1 item 5, mesma distinção na verificação create-once}.
- **ECR:** 401/403 é `AccessDenied` nas operações da porta {CL-13 §5.3}.
- Um `StorageError(401, 'NotAuthorized')` é um dublê **defensivo** dos testes e fica fora da tabela de leitura do S3; reproduz `Indeterminate`, e não se afirma que tenha ocorrido no S3 real.

Nunca se conclui a partir de uma resposta parcial, e a política create-once é preservada {CL-13 §5.3, §7}. Códigos de saída da CLI: só `254` com o código esperado conta como resultado; `252`/`253`/`255` invalidam a verificação, repetida uma vez e, persistindo, registrada como `NOT_PROVEN` {CL-10 §9.1}.

## 4. Casos de borda, requisição vs read-back, tempo e vínculo de ambiente

### 4.1 Nenhum sucesso deriva só do log do escritor (critério 3)

O resultado de uma escrita é dado por procedente **apenas** quando um conferente independente lê a evidência de **dados** e a compara com o esperado (seção 3.2, read-back operacional ligado à KI-21). O log do próprio escritor — a saída do caso de uso, o retorno da requisição — é insumo, não prova. Uma infraestrutura conforme não basta: a fundação pode estar correta (read-back da KI-09) e, ainda assim, um estado apontar para a release ou o digest errado, ou o `stable` divergir; esse caso só é detectado pela conferência operacional dos dados, não pela KI-09 (correção F1). M3-12 é a trilha/protocolo de auditoria usada no aceite M3-06 {RM:108,152}, não o read-back de infraestrutura; R2 é a leitura independente de resultados da operação (critério 4 do #36). Nenhum dos dois aceita sucesso autoatestado {Issue #47 §3, §6; KI-21 Issue #36}.

### 4.2 Requisição e read-back são coisas diferentes (lição 5)

A **requisição** é a intenção de escrever: um `PutObject` condicional, um apply, um push. O **read-back** é a leitura posterior, por identidade distinta, que observa o que ficou. Efeito esperado nos prefixos protegidos, a confirmar no KI-08 [PREM]: `PutObject` sem `If-None-Match`, 403 por Deny; com `*`, a política deixa passar e o S3 decide 200 ou 412; com outro valor, 403 {CL-10 §4.5}. O protocolo nunca declara a escrita procedente a partir do 200 da requisição; exige a leitura independente.

### 4.3 O que vale sob qualquer opção pendente, e o que pressupõe uma (lição 1)

- Vale sob qualquer opção da DEC-13 e da P-6: o vínculo por versão/digest, a prova de ausência por operação e objeto, a independência coletor/conferente e a leitura canônica de políticas. Nenhum desses depende de ligar um trail.
- **Três coisas distintas sobre o Event history e os eventos de dados (correção F4):** (1) a *disponibilidade* do Event history — ele está sempre ligado, sem trail, e guarda os últimos 90 dias de **eventos de gerenciamento**, sem custo para visualizar {[Event history](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/view-cloudtrail-events.html): "CloudTrail is enabled by default ... access to the CloudTrail event history ... past 90 days of management events ... no CloudTrail charges for viewing"}; (2) a *autorização de consulta* ao Event history, que é uma leitura por conta/região, com um filtro de atributo e um intervalo; (3) a *habilitação de eventos de dados do S3*, que **não** aparecem no Event history e exigem um trail ou event data store, com custo (seção 5.2). O Event history, por si, **nunca** registra uma escrita de objeto do S3 {mesma fonte: "It does not show data events"}. Só a habilitação de eventos de dados (3) é a P-6/DEC-13; (1) e (2) existem sem decisão, mas não provam dado algum do S3.

### 4.4 Versão, instante, intervalo de coleta e prova de exclusão (correção F3)

`versionId`, instante da escrita, intervalo da coleta e exclusão são coisas distintas e não podem ser confundidos:

- **Identidade da versão ≠ relógio.** O `versionId` é uma cadeia opaca, URL-ready, de até 1.024 bytes, gerada só pelo S3 e não editável; **não** é o instante da escrita e não ordena cronologicamente {[versionamento do S3](https://docs.aws.amazon.com/AmazonS3/latest/userguide/versioning-workflows.html): "Version IDs are ... opaque strings ... no more than 1,024 bytes long"}. O instante disponível é o `LastModified`, que a API lista à parte, por entrada {[ListObjectVersions](https://docs.aws.amazon.com/AmazonS3/latest/API/API_ListObjectVersions.html)}.
- **Intervalo de coleta e vínculo ao run.** A leitura do conferente tem um intervalo próprio (início e fim da coleta), posterior e distinto da escrita, vinculado ao run e ao SHA autorizados; a R2 registra esse intervalo, não o confunde com o instante do `LastModified` de cada objeto {Issue #36 critério 4; CL-11 §9.4}.
- **Duas histórias, a mesma enumeração vazia.** Uma chave **nunca escrita** e uma chave cujas versões foram **removidas em definitivo** produzem a mesma enumeração vazia; a listagem, por si, não prova exclusão permanente, autoria, tempo nem snapshot. Com versionamento, um `DELETE` sem `versionId` insere um marcador (a chave existiu); um `DELETE` com `versionId` apaga aquela versão em definitivo e não insere marcador {[versionamento do S3](https://docs.aws.amazon.com/AmazonS3/latest/userguide/versioning-workflows.html); G2 §8.1; KI-41 RQ-02}. Por isso o protocolo distingue três fatos: **tentativa recusada** (403 observado a um `DeleteObject`), **permanência observada** (o objeto ainda listado) e **exclusão permanente histórica** (não reconstruível só da listagem).
- **Sem leitura atômica.** Repetir a enumeração **não** dá snapshot: não há atomicidade entre páginas nem entre S3 e ECR. Uma enumeração concorrente com uma escrita condicional legítima em curso pode observar a versão anterior; o conferente completa a paginação (`next_key_marker`/`next_version_id_marker`) e, quando as fontes escolhidas não provam a conclusão, registra **não comprovado** ou **inconclusivo**, sem exigir que o owner ligue logging para fechar o texto {CL-10 §9; G2 §8.1 (ListingPage)}.
- **Atraso de lifecycle (ECR).** A expiração ocorre em até 24 h depois de a imagem atender ao critério; nesse intervalo o repositório guarda as imagens-alvo mais as ainda não processadas, e uma rajada de builds aumenta esse excesso. O protocolo não trata as 24 h como garantia {KI-41 §5.4}.

### 4.5 Todas as formas contratadas de ausência (lição 7)

A classificação por operação e objeto está na seção 3.5. As formas contratadas, separadas por camada (correção F2):

- **Dados S3:** enumeração completa vazia (`None`/`()`, sem erro HTTP) é ausência válida do registro; o GET corrente `404 NoSuchKey` → `None` é ausência corrente, igual para a chave nunca escrita e para a que tem marcador corrente, sem provar ausência histórica; `NoSuchKey`/`NoSuchVersion` numa versão já enumerada é `RecordIntegrityError`, não ausência {G2 §8.1 item 4; CL-07 §A.4}.
- **ECR:** por tag, `(400, ImageNotFoundException)` do `DescribeImages` é ausência da tag num repositório existente; por digest, HTTP 200 com `images=()` e falha `ImageNotFound` é `RecordIntegrityError` (sem `PutImage`), não ausência; `(400, RepositoryNotFoundException)` é `Indeterminate`, não ausência {CL-13 §5.3, §5.5, §6.2 W4, §7}.
- **Infraestrutura (KI-09):** bucket ausente (`head-bucket` 404), repositório ausente (`RepositoryNotFoundException`), role/política ausente (`NoSuchEntity`), configuração de registry ausente (`RegistryPolicyNotFoundException`), bloqueio público ausente (`NoSuchPublicAccessBlockConfiguration`), lifecycle ausente (`NoSuchLifecycleConfiguration`) e Object Lock ausente (`ObjectLockConfigurationNotFoundError`) {CL-10 §9.2, §9.3}.

`AccessDenied` (401/403) e `Indeterminate` nunca são ausência. Uma lista vazia parcial ou com erro não prova ausência.

### 4.6 Vínculo de ambiente (lição 8)

Toda leitura e toda escrita se ligam a um ambiente por conta, região, prefixo e identidade de sessão, e isso é verificável:

- DEV: conta `712107929769`, `us-east-1`; HOM: conta `248908662184`, `sa-east-1`, ainda sem recursos contratados {CL-10 §1.1; KI-41 §1}.
- Cada sessão de leitura começa por `sts get-caller-identity` (I-00/R-00); conta ou ARN divergente encerra a sessão {CL-10 §9.1, §9.2}.
- Os prefixos ligam o objeto ao ambiente: `v2/<ENV>/receipts|evidence|state/...` no bucket de registros, `runs/<janela>/v2/<ENV>/...` nos buckets de conformidade {CL-10 §4.3, §4.4}.
- O digest ECR é lido no `registryId` da conta/região esperada {CL-10 §9.3, R-02}.

### 4.7 Recovery como destino contratado

Recovery é uma leitura por versão/digest de um registro anterior, não uma restauração. A margem de recovery do `stable` anterior por **contagem de builds** pressupõe a opção RD-05 **(a)** ou **(b)** da KI-41, em que a lifecycle por contagem continua nos `image-base-*`: na promoção seguinte, o anterior perde `stable` e passa a contar todas as builds posteriores; se já forem a contagem-alvo ou mais, é selecionado assim que perde `stable` {KI-41 §5.4}. Com a opção RD-05 **(c)**, que propõe retirar a política dos `image-base-*`, se escolhida e implementada por emenda, essa expiração por contagem **não se aplica**, e a margem passa a depender do que a emenda definir (correção F4). O protocolo registra o vínculo e deixa a contagem-alvo e a opção RD-05 como decisão do owner (`⟨RD-05⟩` da KI-41), sem escolhê-las.

## 5. Critério 2 — Event history distinguido dos eventos de dados; custo e limite por alternativa, sem aprovar

### 5.1 A distinção

O **Event history** do CloudTrail é o histórico de chamadas de **gerenciamento** (control plane), sempre disponível sem trail e sem custo para visualizar, mas limitado aos últimos 90 dias, a uma conta e região e a um filtro de atributo {[Event history](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/view-cloudtrail-events.html)}. Os **eventos de dados** do S3 (`PutObject`, `GetObject`, `ListObjectVersions`) **não** aparecem no Event history {mesma fonte: "It does not show data events"}: exigem um trail ou um event data store com seletores de eventos de dados {[eventos do S3 no CloudTrail](https://docs.aws.amazon.com/AmazonS3/latest/userguide/cloudtrail-logging-s3-info.html); KI-41 §5.3 CF-08}. Tratar o Event history como se registrasse os objetos do S3 é o erro que o Issue #47 §2 proíbe: ele não prova uma escrita de dado. Esta distinção entre gerenciamento e dados do S3 é a mesma do §5.1 original, preservada.

Hoje os eventos de dados do S3 estão desligados em DEV (D-A5, P-6), e a P-6 cita uma trilha só com eventos de escrita, mas **não a decide** {CL-10 §4.3, §9.2 I-09; KI-41 §5.3}.

### 5.2 Alternativas de auditoria, com custo e limite, sem escolher

| Alternativa | O que cobre | Custo (forma, sem preço) | Limite declarado |
| --- | --- | --- | --- |
| A1. Só versionamento + leitura independente por versão/digest | o estado observado das escritas e a permanência/recusa de exclusões de R-REC/R-EVI/R-EST/R-ECR, pela evidência da seção 3 | sem custo de auditoria novo; usa o que os contratos já impõem | não registra quem chamou nem quando; o `versionId` é opaco, não é relógio; não reconstrói exclusão permanente histórica, autoria nem snapshot; não cobre leituras (correção F3) |
| A2. Trail do CloudTrail só com eventos de escrita de dados do S3 | as escritas e exclusões dos termos CF-01 a CF-03 | por evento de escrita registrado; cifra em {KI-41 RQ-14} | não cobre leituras; o trail não impede a escrita, só a registra |
| A3. Trail com eventos de leitura e de escrita | também `ListObjectVersions` e `GetObject` do CF-02, que crescem com o histórico | por evento, leitura e escrita; cresce com o histórico lido {KI-41 §5.4} | o maior volume; nenhuma proteção, só registro |
| A4. Event data store (CloudTrail Lake) | gerenciamento e, se configurado, eventos de dados | **não** é "por evento": custo por **volume de dados ingeridos** (não comprimido), por **retenção** conforme o modo de preço (extensível de 1 ano ou fixo de 7 anos) e por **volume consultado** nas queries {[custos do CloudTrail Lake](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-lake-manage-costs.html)} | mesma natureza de registro; o modo de preço fixa o período de retenção; não impede a escrita (correção F4) |
| A5. Server access logging do S3 | registro de requisições por bucket, entregue ao destino escolhido (CloudWatch Logs ou bucket S3) | sem cobrança de entrega para o destino S3 (paga-se só o armazenamento); taxas de ingestão de vended logs para o CloudWatch Logs {[access logging do S3](https://docs.aws.amazon.com/AmazonS3/latest/userguide/ServerLogs.html)} | **best-effort**: completude e pontualidade não garantidas, registros podem atrasar muito, faltar ou duplicar — não vira prova completa de ausência de chamadas; destino S3 exige mesma conta e região (correção F4, alternativa do §3 do #47) |

Nenhuma alternativa é aprovada aqui. A escolha entre elas, a retenção e o custo são a DEC-13 e a P-6, do owner {Issue #47 §6, §10; CL-10 §4.3}. As quantidades que dimensionam cada alternativa (`n_op`, `V_u`, `P_u`, eventos por operação, e o volume ingerido/consultado da A4) são as variáveis da {KI-41 §5.2}, medidas numa entrega hospedada [ND], não presumidas. A A5 (access logging) é a alternativa registrada no §3 do próprio Issue #47 e estava omitida; nenhum dos logs, de nenhuma alternativa, substitui a leitura independente dos dados da seção 3.

### 5.3 Combinações que a auditoria não pode exigir sem emenda

Uma política de auditoria não pode, sem decisão do owner e emenda do contrato citado: alcançar `v2/<ENV>/receipts/` ou `v2/<ENV>/evidence/` com lifecycle; expirar a versão corrente de `v2/<ENV>/state/`; nem transformar o registro de eventos em requisito que apague ou altere um recibo {KI-41 §6.1 (5, 6); CL-10 §4.3}.

## 6. Critério 3 — R2 e M3-12 ligados ao relatório da KI-21

- **R2** é a leitura independente de *resultados da operação*: usa a coleta e a conferência operacional dos dados da seção 3.2 (estados, recibos, evidências e digests ECR de um run autorizado), a classificação de ausência por operação e objeto da seção 3.5 e os limites de versão/instante/exclusão da seção 4.4; nenhum resultado de R2 deriva só do log do escritor (seção 4.1), e uma infraestrutura conforme com estado ou `stable` errado não o satisfaz {Issue #47 §3; Issue #36 critério 4}.
- **M3-12** é a trilha/protocolo de auditoria usada no aceite M3-06 {RM:108,152}; **não** é o read-back de infraestrutura da KI-09 (correção F1).
- O **read-back de infraestrutura (KI-09, Issue #20)** lê só a *configuração* de buckets e repositórios, pela forma esperado/observado/resultado e prova de ausência por código de erro {CL-10 §9}; é um papel distinto da conferência de R2 e não a substitui.
- A **KI-21** (Issue #36) é a entrega distinta que produz o relatório de leitura independente de R2 e **usará** este protocolo. Este documento não executa nenhuma das entregas e não antecipa seus resultados {Issue #47 §6}.

### Nota de decisão (entregável do §9)

O owner decide, na DEC-13 e na P-6, **se** liga um trail de eventos de dados do S3 e **qual** alternativa da seção 5.2 adota, com a retenção e o custo. As alternativas estão listadas com cobertura, forma de custo e limite, sem recomendação. Até a decisão, a V2 confere escritas e exclusões por A1 (versionamento + leitura independente), que não depende de nenhuma opção pendente (seção 4.3). A DEC-13 continua do owner; este protocolo não a resolve e não habilita serviço, custo ou retenção {Issue #47 §6, §10}.

## 7. Premissas e dados a confirmar numa entrega hospedada

| ID | Afirmação | Grau | Quem confirma |
| --- | --- | --- | --- |
| PR-1 | efeito 403/412 da escrita condicional nos prefixos protegidos | [PREM] | KI-08 (hospedado) |
| PR-2 | contagem-alvo da P-3, `B_r` das rajadas de build e a opção RD-05 (a)/(b)/(c) | [ND] | owner (`⟨RD-05⟩`) e medição |
| PR-3 | volume de dados ingeridos/consultados e eventos por operação que dimensiona A2–A5 | [ND] | medição em KI-08/R2 |
| PR-4 | identidades e janelas de quem assume cada papel | [PROP] | KI-31 (em revisão) e owner |
| PR-5 | protocolo G1 de exclusão de escritores por destino/janela | [PROP] | KI-30 (em revisão) e owner |

## 8. Pacote de evidências

Fora do Git, no pacote da 2ª correção F2-R (`_out/kiro/ki32-correcao-f2r/`): o registro de início, `SHA256SUMS`, `IMPLEMENTATION_REPORT.md` (agente Kiro Worker) e `REVIEW_REQUEST.md` ao Codex (solicitante Kiro Conductor; revisão dirigida da sessão B), no formato da CL-16, validados pelo parser em `a84519d674b5dd592161dcf0c1332768abf70150`. Os handoffs não contêm caminhos locais, IDs de conta, ARNs nem nomes de roles ou buckets. A suíte não é exigida: nenhum teste lê este arquivo {Issue #47 §9; pedido §"Verificações e entrega"}.

## 9. Matriz resultado → fonte → leitor → conferente (entregável do §9)

Os três papéis são distintos (correção F1): o **autor do efeito** escreveu; o **coletor** lê a evidência; o **conferente** compara com o esperado e dá o veredito. A leitura de *dados* (estados, recibos, evidências, digests) é a conferência operacional ligada à KI-21, com identidade e janela a autorizar, e **não** o read-back de infraestrutura da KI-09, que só lê configuração e não lê objetos de dados {CL-10 §9.1; Issue #36 critério 4}.

| Resultado | Fonte (evidência) | Coletor (dados) | Conferência e comparação esperada | Vínculo | Ausência/erro (seção 3.5) |
| --- | --- | --- | --- | --- | --- |
| R-REC recibo | objeto create-once; a prova 412 é de janela de conformidade autorizada (KI-08) | coletor operacional (KI-21) | conteúdo e integridade create-once pela G2/CL-07: uma versão não-null, zero marcadores | chave + `versionId` + run/SHA | lista completa vazia (`None`/`()`) = ausência válida; versão enumerada sumida = `RecordIntegrityError` |
| R-EVI evidência | objeto create-once | coletor operacional (KI-21) | igual a R-REC, pela G2 | chave + `versionId` + run/SHA | igual a R-REC |
| R-EST estado | lista de versões (corrente, não correntes, marcadores) + conteúdo da versão | coletor operacional (KI-21) | CL-07 §A: estado aponta para a release/digest esperados; a KI-09 **não** lê este conteúdo | chave + `versionId`, `IsLatest` + run/SHA | GET corrente `404 NoSuchKey` → `None` (igual para nunca-escrita e marcador corrente, sem provar ausência histórica); GET de versão enumerada `NoSuchKey`/`NoSuchVersion` = `RecordIntegrityError` |
| R-TF estado Terraform | existência de versão corrente de `*.tfstate`, sem `.tflock` | KI-09 (R-04) | versão corrente presente, **sem ler conteúdo** | chave + versão corrente | sem lock preso |
| R-DEL exclusão | negação observada + permanência na lista | coletor operacional (KI-21) | 403 por Deny e objeto ainda listado (G2/CL-07); Deny configurado pela KI-09 (R-01) | `v2/*` sob `DenyRecordDeletion` | tentativa recusada ≠ exclusão permanente histórica (seção 4.4) |
| R-ECR-IMG imagem | digest do manifesto por `describe_tag` (tag) e `get_manifest` (digest) | coletor operacional (KI-21) | CL-13: digest esperado; a KI-09 (R-02) só confere mutabilidade/scanning do repositório | digest no `registryId`/região esperados + run/SHA | por tag: `(400, ImageNotFoundException)` = tag ausente; por digest: 200 com `images=()` + `ImageNotFound` = `RecordIntegrityError`, sem `PutImage`; `RepositoryNotFoundException` = `Indeterminate` |
| R-ECR-STABLE `stable` | digest a que `stable` aponta (`read_stable`) | coletor operacional (KI-21) | CL-13: exatamente uma entrada, digest conferido; a KI-09 não lê o digest promovido | digest, não a tag móvel + run/SHA | tag ausente (`ImageNotFoundException`) ≠ falha por digest (`ImageNotFound` = `RecordIntegrityError`) ≠ repositório ausente (`RepositoryNotFoundException`, `Indeterminate`) |

## 10. Verificações de conformidade desta entrega

- Cada citação resolve no objeto Git citado (CL-10, CL-11, CL-09, CL-13, G2, S3R, RM na base `66c57a7e`; KI-41 em `95de1fb3`; KI-31 em `5ecfcb47`; KI-30 em `49fe727a`).
- KI-41, KI-31 e KI-30 são citadas como propostas pelo SHA, com o estado de cada uma (KI-41 PASS sem aceite; KI-31 e KI-30 em revisão); nenhuma é tratada como decidida.
- Cada critério do §7 tem a sua seção (seção 3 = critério 1; seção 5 = critério 2; seção 6 = critério 3), e os entregáveis do §9 estão nas seções 6 (nota de decisão) e 9 (matriz).
- Nada é dado como implementado ou validado na AWS; nenhum trail, logging ou evento de dados é criado ou habilitado; nenhum serviço, custo, retenção ou opção da DEC-13, P-6 ou RD-05 é escolhido.
- O `git diff --check` fica limpo e o diff contra o SHA-base (`19f9b65`) tem só este arquivo.

### 10.1 Correções dos REVIEW_RESULT do Codex e suas regressões

A 1ª correção (sobre `623e284`, [REVIEW_RESULT](https://github.com/alric-corp/alric-containers-image-base-v2/issues/47#issuecomment-6590024189)) resolveu F1–F4; a 2ª correção (sobre `19f9b65`, [REVIEW_RESULT da sessão B](https://github.com/alric-corp/alric-containers-image-base-v2/issues/47#issuecomment-6592433384)) resolve o F2-R remanescente. As regressões que cada correção deve evitar ficam descritas no documento:

- **F1** (seções 3.2, 3.4, 4.1, 6 e 9): o read-back de infraestrutura da KI-09 (só configuração, sem objetos de dados) é separado da coleta e conferência operacional ligada à KI-21 (dados, por run autorizado). Regressão evitada: infraestrutura conforme com estado ou `stable` errado **não** satisfaz R2; autor do efeito, coletor e conferente ficam separados; o relatório identifica Go/Python e o run exato; M3-12 é a trilha de auditoria, não o read-back da KI-09.
- **F2** (seções 3.5 e 4.5): a ausência é classificada por operação e objeto (enumeração completa vazia; GET corrente; GET de versão enumerada; imagem/tag; repositório; `DeleteObjects` por chave), com `AccessDenied` e `Indeterminate` distintos. Regressão evitada: resultado válido vazio não vira não comprovado, e uma versão enumerada que sumiu é `RecordIntegrityError`, não ausência; tag ausente ≠ repositório ausente.
- **F2-R** (segunda correção, seções 3.5, 4.5 e 9): o GET corrente do S3 dá `None` nas **duas** histórias (chave nunca escrita e chave com marcador corrente), mantendo separada a limitação de ausência histórica {CL-07 §A.4}; acrescentada a linha do `get_manifest`/`BatchGetImage` por digest, em que 200 com `images=()` e falha `ImageNotFound` é `RecordIntegrityError` **sem** `PutImage` {CL-13 §6.2 W4, §7.3}; e `AccessDenied`/`Indeterminate` é vinculado à operação e à fase (leitura corrente vs releitura após escrita aceita, em que até 403 é `Indeterminate` com `write_accepted=True`) {CL-07 §A.4, §A.5}, com o 401 defensivo fora da tabela do S3. Regressão evitada: duas histórias com o mesmo GET corrente; tag ausente vs falha por digest vs repositório ausente; leitura S3 recusada antes e depois de escrita aceita; e os casos de F2 já corrigidos (enumeração vazia, paginação incompleta/erro, versão enumerada sumida, múltiplas versões, marcador, `null`, `DeleteObjects` por chave) preservados.
- **F3** (seções 4.4, 5.2 A1 e nota de decisão): versão, instante, intervalo de coleta e prova de exclusão são separados; `versionId` não é relógio; listagem não reconstrói exclusão permanente, autoria nem snapshot. Regressão evitada: duas histórias com a mesma listagem não recebem conclusões históricas diferentes pela A1; leituras intercaladas não recebem garantia de snapshot.
- **F4** (seções 4.3, 4.7, 5.1 e 5.2): a matriz inclui o access logging do S3 (A5) com seus limites best-effort e forma de custo; a A4 é corrigida pela forma de custo do CloudTrail Lake; a disponibilidade do Event history é separada da autorização de consulta e da habilitação de eventos de dados; o cálculo do ECR é condicionado à opção RD-05 (a)/(b)/(c). Regressão evitada: cada alternativa de auditoria e a RD-05 (a)/(b)/(c) são conferíveis, sem escolher valor ou serviço.
