# Contrato CL-14 — `ArtifactVerifier` (incremento 1 de 3)

| Informação | Valor |
| --- | --- |
| Estado | PROPOSTA do incremento 1, para revisão independente do Codex no SHA exato. Não é aceite. PASS do Codex não é aceite do owner. Os incrementos 2 e 3 estão **pendentes** (§8 e §9) |
| Base | `8ed37a731d9bf4257699c621891573ee7b99d45c` |
| Autoria | GitHub Copilot (Issue #25, pedido do Conductor com o texto aprovado pelo owner, decisão D-R1 de 2026-10-31) |
| Revisão | Codex, no SHA exato desta entrega. O critério 5 vale para cada incremento |
| Cobertura | Critério 2 e a parte do critério 4 indicada no §7. Os critérios 1, 3 e o restante do 4 não são cobertos aqui; o critério 5 é por incremento |
| Fora do Git | Nenhuma decisão do owner foi inventada. Onde a decisão falta, o texto diz **PENDENTE** |

## Resumo normativo

1. Cada imagem é verificada **por digest exato do índice** do candidato (`ImageCandidate.digest`). Nenhuma verificação resolve tag (§2).
2. `verify` devolve exatamente um `GateResult` por gate (`TRUST`, `SCAN`) e por imagem. Verificação que não conclui nunca é `PASSED` (§2.3).
3. Imagem ausente confirmada é `FAILED` com detalhe de ausência, nos dois gates, sem afirmar que houve verificação (§2.4, CL-05 §6 G5).
4. A quarentena (CL-08 §7) impede a **promoção** do digest, por obra do plano e do lock, e o verificador não a atenua. Que ele devolva `FAILED` por quarentena é consequência da opção B, não regra comum. A consulta pelo verificador é **PENDENTE** de decisão; as invariantes valem nas duas opções (§3).
5. Toda verificação registra no relatório as versões do cosign e do Trivy e a identificação da base de vulnerabilidades. Sem esse registro, o gate `SCAN` não pode ser `PASSED` (§4).
6. Nenhum segredo aparece em argumento, log, arquivo ou relatório no acesso ao registro e no scan. A entrega por modo é regra deste incremento só no que protege o segredo; a identidade e os tokens por modo ficam no incremento 2 (§5).

## 1. Escopo e limites

### 1.1 Dentro (incremento 1)

- Verificação por digest exato; relação com os gates `TRUST` e `SCAN` do modelo.
- Consulta à quarentena e destino do que a CL-08 §15 deixou à CL-14.
- Registro de versões de cosign, Trivy e da base de vulnerabilidades no relatório.
- Regra de nenhum segredo em argumento, log ou arquivo no acesso ao registro e no scan (M3-11, parte).

### 1.2 Fora (não decidido nem antecipado aqui)

- **Identidade de assinatura aceita** (emissor e workflow), verificação de attestations SPDX e provenance e tokens por modo dessa verificação: incremento 2, governado pela DEC-35 e pelo insumo da CL-15 (#23).
- **Classificação** de "sem correção", "anunciada não instalável" e "exceção vigente" e o tratamento do scan conforme a política: incremento 3, governado pela KI-12 (#13) e pela DEC-23.
- Política de exceções e VEX; `--ignore-unfixed`; regras de liberação; adoção da política da V1 como política provisória da V2. Nenhuma foi decidida e nenhuma é pressuposta.
- Scanner do executor (opção C); a MAP-01 permanece com o owner.
- Implementação do adapter (KI-20, depois do contrato), empacotamento da CLI (M4-11) e operações AWS.
- Mudança de `ports.py`, `model.py`, política ou código: este documento não altera nenhum.

### 1.3 Contratos herdados, não alterados

| Fonte | O que vale aqui |
| --- | --- |
| `ArtifactVerifier` em `lifecycle/ports.py` | `verify(environment, producer, image) -> tuple[GateResult, ...]`, um resultado por gate da imagem como armazenada no ambiente. Verificação que não conclui levanta `Indeterminate`; falta de permissão é `AccessDenied`, nunca ausência |
| `Gate`, `GateStatus`, `GateResult` em `lifecycle/model.py` | Gates `TRUST` e `SCAN`; status `PASSED` ou `FAILED`; `detail` é texto obrigatório quando `FAILED`; o resultado liga artefato e digest |
| CL-05 §5.2 e §6 (G5) | `Indeterminate` ou `AccessDenied` em `verify` deixa todas as unidades NÃO_INICIADA e encerra a tentativa; `FAILED` confirmado dá RECUSADA sem recibo; em HOM recusa tudo |
| CL-08 §7 e §15 | Quarentena é conjunto global de digests de índice; só o digest do índice conta |
| CL-09 §1, §4 e §9 | Backend `verifier` hoje ausente (recusa); clientes com uma tentativa, timeouts de 10 s e 30 s; o relatório JSON nunca traz credenciais, tokens, configuração bruta, variáveis de ambiente, metadados de resposta, identificadores de requisição, cabeçalhos nem URLs assinadas |
| CL-13 §1.3 | Assinatura, attestations, scan, quarentena e imagem ausente em `verify` pertencem à CL-14; as quatro operações do registry não usam o token do registry |
| LC-18 | Em DEV, scan ou trust atrasado ou falho não pode escrever `stable` |

## 2. Verificação por digest exato

### 2.1 Entrada

A verificação recebe a imagem (`ImageCandidate`: artefato, digest do índice, tag de build) e o ambiente. O objeto verificado é o **índice** cujo digest é o do candidato, lido no registry do ambiente. A tag de build é informação, nunca chave de busca.

### 2.2 Regras

1. Toda consulta ao registry, à assinatura e ao scan usa a referência `repositório@sha256:<64 hex minúsculas>`. Uma referência por tag, em qualquer etapa, é defeito do contrato.
2. O digest que o verificador confere é o que o candidato declara, e o resultado devolvido repete esse digest. Se o registry devolver outro digest para a referência, o resultado é `FAILED` nos dois gates com detalhe de divergência (nunca `PASSED`).
3. A leitura do índice é a mesma que a CL-13 contrata para o digest do índice; o verificador não reimplementa a prova `sha256(bytes) == digest` da CL-13, mas **não declara `PASSED`** sobre bytes cujo digest não confira com o da referência pedida.
4. O resultado de cada gate vale apenas para o digest verificado. Nenhum resultado é reutilizado para outro digest ou outro ambiente.
5. A verificação é leitura. Nenhuma escrita, tag, exclusão ou cópia é feita pelo verificador.

### 2.3 Mapa de resultados

| Situação confirmada ou não | Efeito |
| --- | --- |
| Verificação concluída e satisfeita, por gate | `GateResult(gate, artifact, digest, PASSED)` |
| Verificação concluída e não satisfeita | `GateResult(..., FAILED, detail)` com motivo legível, sem dado sensível (§5) |
| Falha de permissão (401, 403 ou equivalente) | `AccessDenied` (nunca ausência nem `FAILED`) |
| Rede, throttling, 5xx, ferramenta que não termina, saída que não se interpreta, resposta perdida | `Indeterminate` (nunca `PASSED`) |
| Conflito ou integridade do registro | `RecordConflict` ou `RecordIntegrityError`: parar |
| Ferramenta ausente, de versão diferente da pinada ou com base de vulnerabilidades sem identificação (§4) | `Indeterminate`; nunca `PASSED` e nunca `FAILED` por um fato que não foi verificado |

Cada chamada devolve um resultado por gate; não devolve resultado parcial. Se um gate conclui e o outro não, a chamada é `Indeterminate` (a CL-05 §5.2 não aceita cobertura parcial).

### 2.4 Imagem ausente (G5)

Ausência **confirmada** da imagem no ambiente (por leitura que conclui) produz `FAILED` em `TRUST` e em `SCAN`, com detalhe que diz que a imagem está ausente e que nenhuma verificação foi executada. Nunca `PASSED` e nunca a afirmação de que um scan rodou. Erro de acesso é `AccessDenied`; disponibilidade indeterminada é `Indeterminate`. Em HOM e na recuperação isso recusa tudo (LC-38), como na CL-05 §6.

### 2.5 Relação com LC-18

Em DEV, um gate `TRUST` ou `SCAN` que falhou ou que não concluiu impede a escrita de `stable`. Este contrato não cria exceção: não há `PASSED` por atraso, por tempo esgotado nem por ausência de dado.

## 3. Consulta à quarentena

### 3.1 O que vale hoje (CL-08 §7 e §15)

A quarentena é um conjunto global de digests de índice (`sha256:` mais 64 hex minúsculas), mandatório (arquivo ausente é `MISSING_FILE`, nunca quarentena vazia), com instantâneo por invocação. Um digest em quarentena nunca é promovido; `QUARANTINED` é avaliado no plano e de novo sob o lock antes de qualquer escrita. Só o digest do índice conta: digest de manifesto de plataforma ou de referrer em quarentena não bloqueia nada.

### 3.2 O que a CL-08 §15 deixou à CL-14

- Se o verificador também consulta a quarentena.
- O tratamento de digests de manifesto de plataforma e de referrer em quarentena.

### 3.3 Invariantes (valem em qualquer opção)

1. Um digest em quarentena **nunca é promovido**, e o verificador não relaxa o bloqueio `QUARANTINED` do plano e do lock (CL-08 §7.4). Esta invariante trata da promoção, não do resultado do gate: o `PASSED` ou `FAILED` do `verify` só diz o que TRUST e SCAN concluíram sobre o digest. Na opção A, que não entrega a quarentena ao verificador, um digest em quarentena com TRUST e SCAN confirmados recebe `PASSED`, e a unidade é recusada pelo plano e pelo lock (em DEV só ela; em HOM, toda a release). Na opção B, o `FAILED` por quarentena é a consequência da escolha da opção.
2. A fonte da quarentena é uma só, a da CL-08 (`PolicyProvider.quarantined()`). O verificador não mantém lista própria, cache entre invocações ou arquivo próprio.
3. A quarentena é conferida no digest do índice. Esta proposta **não** estende a quarentena a manifestos de plataforma ou a referrers: manter o que a CL-08 §15 definiu.
4. Uma consulta que não conclui é `Indeterminate`, não "sem quarentena".

### 3.4 Opções para a consulta (PENDENTE de decisão do owner)

| Opção | Descrição | Efeito |
| --- | --- | --- |
| A (proposta do autor) | O verificador **não consulta** a quarentena. O plano e o lock, que já a avaliam, são a única barreira | Uma fonte, sem divergência; `verify` não depende de `PolicyProvider` |
| B | O verificador consulta a quarentena e devolve `FAILED` com detalhe de quarentena nos dois gates (o `FAILED` por quarentena só existe nesta opção) | Falha mais cedo e mais legível no relatório; exige que a composição entregue o conjunto ao backend e que o instantâneo seja o mesmo do plano |

A proposta A é do autor e **não é decisão**. Enquanto o owner não registrar a escolha, o contrato fica nas invariantes do §3.3 e a implementação não pode escolher sozinha. Em qualquer caso, os testes de aceitação da quarentena (§6, itens Q) exigem que um digest em quarentena não seja promovido, sem exigir `FAILED` do verificador.

## 4. Registro das versões no relatório (critério 2)

### 4.1 Regra

Cada verificação registra, no relatório do verificador, para cada ferramenta e base usada:

| Campo | Conteúdo |
| --- | --- |
| `cosign.version` | Versão exata do cosign executado |
| `trivy.version` | Versão exata do Trivy executado |
| `vulnerability_db.version` | Versão (e, se a ferramenta a oferece, a data de atualização `UpdatedAt` e a data do download) da base de vulnerabilidades efetivamente consultada |
| `tools.source` | Como a versão foi obtida: lida da própria ferramenta em execução, nunca de configuração ou de texto fixo |

### 4.2 Condições

1. As versões são lidas **da ferramenta em execução** (por exemplo, a saída de versão da ferramenta e a metadata da base), no mesmo processo e antes do resultado do gate. Uma versão copiada de configuração, de variável ou de constante não conta.
2. O registro acompanha **todo** resultado, inclusive `FAILED`. Em `Indeterminate`, o que já foi lido pode ser relatado; o que não foi lido consta como não determinado, nunca vazio nem preenchido por suposição.
3. Se a base de vulnerabilidades não tem versão identificável, o gate `SCAN` não pode ser `PASSED` (§2.3). Esta regra não define frescor máximo da base: política de frescor é PENDENTE do incremento 3 e da DEC-23.
4. As versões de cosign e Trivy devem ser **pinadas** pelo adapter; a versão pinada e a executada são ambas registradas, e diferença entre elas é `Indeterminate`. O mecanismo de pinagem (como e onde) fica para a implementação (KI-20) e para a M4-11; o contrato só exige o registro e a comparação.
5. O registro das versões não contém segredo, caminho do sistema do operador nem identificador privado (§5).

### 4.3 Onde o registro entra no relatório (PENDENTE)

A porta `ArtifactVerifier.verify` devolve só `GateResult`, que não carrega as versões, e o relatório JSON da CL-09 §9 é fechado. Duas formas são possíveis:

| Forma | Descrição | Custo |
| --- | --- | --- |
| 1 (proposta do autor) | Seção própria do relatório, `verifier`, com `tools` e `vulnerability_db` por imagem, alimentada por um canal do backend (por exemplo, um registro que o backend expõe e a composição lê). Exige **emenda da CL-09 §9**, com revisão própria | Mudança de contrato do relatório, nenhuma da porta |
| 2 | Texto no `detail` do `GateResult` | Sem mudança de porta nem de relatório, mas só alcança `FAILED` mais o que o chamador propaga e mistura dado e mensagem. **Não recomendada**: o `GateResult.detail` é um campo comum, vazio por padrão, que só é obrigatório em `FAILED`; o chamador leva ao motivo da recusa apenas o `detail` de gates `FAILED` (`usecases.py:548`), e a CL-09 §9 não serializa o `GateResult` como registro próprio. Por isso o `detail` de um `PASSED` não chega ao relatório |

A escolha e a emenda da CL-09 são **PENDENTES**. Este contrato não altera a CL-09, a porta nem o modelo. Até a decisão, o critério 2 fica coberto no que o contrato exige (§4.1 e §4.2), não na forma de entrega.

## 5. Nenhum segredo em argumento, log ou arquivo (critério 4, parte)

Cobertura deste incremento: o **acesso ao registry e o scan**. A verificação de assinatura e de attestations, e os tokens que ela exige por modo, são do incremento 2.

### 5.1 Regras

1. **Argumento.** Nenhum segredo (token do registry, token do GitHub, credencial AWS, senha) é passado na linha de comando de qualquer processo (inclusive `cosign`, `trivy` e `docker`/`oras` equivalentes). Linha de comando é visível a outros processos e vai para logs.
2. **Entrada.** Quando uma ferramenta exige um segredo, a entrega é por canal que não vira argumento nem arquivo: entrada padrão ou variável de ambiente do processo filho, com o escopo mínimo. A escolha entre elas por ferramenta e por modo é PENDENTE da implementação e da M3-11; o contrato só proíbe argumento e arquivo.
3. **Arquivo.** Nenhum segredo é gravado em disco: nem arquivo de configuração de registry (por exemplo, `config.json` de credenciais do cliente de registry), nem arquivo temporário, nem cache. Se uma ferramenta grava credencial por padrão, o adapter deve neutralizar isso (diretório de configuração isolado, vazio e descartado) ou a ferramenta não é aceita.
4. **Log e relatório.** Nenhum segredo, nem derivado reversível, aparece em log, em mensagem de exceção, em `detail` de `GateResult`, em saída de ferramenta reproduzida ou no relatório. A saída das ferramentas só é reproduzida depois de filtrada, e o que não puder ser filtrado com segurança não é reproduzido.
5. **Armazenamento.** O verificador não guarda segredo entre chamadas. O segredo existe só durante a chamada e é descartado depois, inclusive em falha.
6. **Privilégio.** O verificador usa a identidade que a composição já validou (CL-09 §5). Ele não amplia permissão por conta própria. Se precisar de permissão ECR além das quatro operações ECR da CL-09 §6.1, a extensão pede decisão específica: a CL-09 §6.1 diz que "o que o verificador real precisar entra pela CL-14" e isso é **PENDENTE**, sem concessão antecipada.
7. **Token do registry.** A CL-13 §1.3 e a CL-10 deixam o `GetAuthorizationToken` fora das quatro operações do registry. Se o scan de imagem exigir esse token (leitura de camadas), ele é segredo sob as regras 1 a 5 e entra na lista de permissões **só** por decisão específica (PENDENTE).

### 5.2 Prova exigida

A prova de que a regra vale é a da M3-11: uma verificação real, sem segredo em argumento, log ou arquivo. Ela exige AWS e operação real, ficam **fora** deste incremento e deste contrato (nada é executado aqui). O contrato fixa o que a prova deverá mostrar (§6, itens S).

## 6. Verificações e contraprovas exigidas da implementação

A implementação (KI-20) deve provar, offline e com ferramentas e transporte simulados, o que segue. Este contrato não implementa nenhuma delas.

| Id | Verificação | Contraprova (deve falhar) |
| --- | --- | --- |
| D-1 | Toda referência usada é `repo@sha256:<digest>` do candidato | Referência por tag em qualquer etapa |
| D-2 | Registry devolve outro digest: `FAILED` nos dois gates | `PASSED` com digest divergente |
| D-3 | Um resultado por gate e por imagem; cobertura exata | Gate ausente, duplicado ou parcial |
| D-4 | Imagem ausente confirmada: `FAILED` nos dois gates, detalhe de ausência e de que nada foi verificado | `PASSED`; detalhe que afirma scan executado |
| D-5 | 401 e 403: `AccessDenied`; throttling, 5xx, resposta perdida, saída ilegível: `Indeterminate` | Esses casos como `FAILED` ou `PASSED` |
| D-6 | Ferramenta que não termina ou sai com erro desconhecido: `Indeterminate` | `PASSED` por tempo esgotado |
| Q-1 | Digest em quarentena não é promovido: a unidade é recusada pelo plano e pelo lock em qualquer opção, com o verificador devolvendo `PASSED` (opção A, TRUST e SCAN confirmados) ou `FAILED` por quarentena (opção B). Com todas as unidades em quarentena, o plano bloqueia sem chamar o verificador | Digest em quarentena promovido, ou bloqueio relaxado pelo verificador |
| Q-2 | Digest de manifesto de plataforma ou referrer em quarentena não bloqueia | Bloqueio por digest que não é de índice |
| Q-3 | Falha ao consultar a quarentena (se a consulta existir) é `Indeterminate` | "Sem quarentena" por falha de leitura |
| V-1 | Versões de cosign, Trivy e da base presentes no relatório, lidas da ferramenta | Valor fixo ou vindo de configuração |
| V-2 | Versão executada diferente da pinada: `Indeterminate` | `PASSED` com ferramenta fora do pino |
| V-3 | Base sem versão identificável: `SCAN` nunca `PASSED` | `PASSED` com base sem identificação |
| V-4 | Registro presente também em `FAILED` | Registro só em `PASSED` |
| S-1 | Nenhum processo recebe segredo em argumento | Segredo em `argv` |
| S-2 | Nenhum arquivo contém segredo (inclusive configuração do cliente de registry e temporários) | Credencial gravada em disco |
| S-3 | Nenhum log, exceção, `detail` ou relatório contém segredo, nem com ferramenta que o imprime | Segredo refletido em saída |
| S-4 | Nenhum segredo sobrevive à chamada, nem em falha | Segredo mantido em estado do verificador |

Cada contraprova é um teste que falha se a regra for violada. Mutantes mínimos que a revisão pode exigir: trocar digest por tag; aceitar `PASSED` na ausência; ler a versão de uma constante; passar o token em `argv`.

## 7. Mapa dos critérios de aceite (aceite parcial)

| Critério do Issue #25 | Cobertura | Seções |
| --- | --- | --- |
| 1. Identidade de assinatura (lista aceita só V2, emissor e workflow) | **Não coberto.** Incremento 2, DEC-35 | §8 |
| 2. Versões de cosign, Trivy e da base no relatório do verificador | **Coberto** pela regra de conteúdo e de leitura; a forma de entrega no relatório é PENDENTE (§4.3) | §4, §6 (V-1 a V-4) |
| 3. Status fechado de "sem correção", "anunciada não instalável" e "exceção vigente" | **Não coberto.** Incremento 3, KI-12 e DEC-23 | §9 |
| 4. Nenhum segredo em argumento, log ou arquivo (M3-11) | **Parcial:** acesso ao registry e scan. O restante (assinatura, attestations e tokens por modo) é o incremento 2 | §5, §6 (S-1 a S-4), §8 |
| 5. Revisão independente do Codex PASS | **Por incremento**, no SHA exato; não é dado por este documento | cabeçalho |

O aceite parcial é do owner. Este documento não declara aceite nem PASS.

## 8. Incremento 2 — DECIDIDO (DEC-35, J2)

DEC-35 foi decidida pelo Owner (2026-11-07): Cosign keyless com OIDC do GitHub e Sigstore
público. O incremento 2 está implementado na J2 (`gates-trust-scan-go1-26.md`); o workflow que
assina e atesta é `.github/workflows/sign-dev.yml` (ocupa o papel que a CL-15/#23 previa para
esta unidade). O comportamento decidido:

- **identidade de assinatura aceita:** o `TrustCheck` (`adapters/trust_policy.CosignTrustCheck`)
  verifica com `--certificate-identity` igual à identidade exata do workflow de assinatura (URL
  do workflow na ref aceita) e `--certificate-oidc-issuer https://token.actions.githubusercontent.com`,
  **sem regex ou coringa**. A identidade aceita é lista fechada da V2 (`AcceptedSigner`);
- **attestations SPDX e provenance:** verificadas por `cosign verify-attestation` ligadas ao
  mesmo digest; falha ou ausência nunca conclui PASSED;
- **tokens por modo / instância:** a verificação roda pelo mesmo transporte `VerifierTools`,
  herdando o confinamento E5/E1 que o transporte declarar; nenhum segredo vai em argumento
  (§5.1). O token OIDC do GitHub e o trusted root do Sigstore são insumos do workflow;
- **resto do critério 4:** nenhum segredo em argumento, log, arquivo ou relatório também no
  caminho de assinatura e attestations (o `TrustCheck` não reproduz texto da ferramenta).

## 9. Incremento 3 — DECIDIDO (DEC-23, J2)

DEC-23 foi decidida pelo Owner (2026-11-07). O incremento 3 está implementado na J2 pelo
`ScanJudge` injetado `adapters/scan_policy.DecScanJudge`, sobre o relatório real do Trivy que o
verificador roda por plataforma, ligado ao digest:

- vulnerabilidade **corrigível** (Trivy preenche `FixedVersion`) CRITICAL ou HIGH → FAILED;
- **segredo confirmado** → FAILED. Premissa registrada: segredo confirmado é todo achado que o
  Trivy pinado reporta (`Results[].Secrets`), depois das regras embutidas dele; a Fábrica não
  re-julga o match e nunca lê o valor (`Match`/`Code` não são lidos);
- MEDIUM/LOW → registrados, sem reprovar por severidade neste recorte DEV;
- vulnerabilidades **sem correção** → registradas explicitamente, sem alegar ausência de CVEs;
- relatório sem conclusão, ilegível, de origem/digest incompatível ou sem metadado obrigatório →
  nunca PASSED (decidido no verificador, antes do juízo). Não se reduz a exit code 0, não
  fabrica contagens e não é AlwaysPass.

Delta do verificador (§5/§6, mínimo para segredos): o scan usa `--scanners vuln,secret`; o
relatório ganha `Results[].Secrets`, lido em `SecretFinding` (só `RuleID`/`Category`/`Severity`/
`Title`, nunca o segredo) e exposto em `PlatformScan.secrets`.

Ficam fora e continuam com o owner: política de exceções e VEX, `--ignore-unfixed`, regras de
liberação, adoção de política da V1 e a MAP-01. A política de frescor da base de vulnerabilidades
segue como insumo de workflow (banco obtido antes do run; o scan roda com `--skip-db-update`).
Esta política vale só para DEV e não resolve HOM/produção, quarentena ou exceções individuais.

## 9bis. Confinamento E5/E1 — opção B (pré-busca por digest + ferramenta sem rede)

Este delta registra só o confinamento E5/E1 na forma que o Owner escolher; está implementado para
a **opção B** (`opcoes-e5-e1.md`), e o commit que o traz só entra se o Owner escolher a B. Se o
Owner escolher a C, a pré-busca fica e o confinamento passa a ser o `bwrap`; se escolher a A, este
commit é descartado.

Mecanismo (opção B):

- **Pré-busca por digest**, no mesmo run da verificação, pela API assinada do ECR
  (`ListImageReferrers`, `BatchGetImage` e `GetDownloadUrlForLayer`): índice, manifestos por
  plataforma, suas camadas, **e os referrers** de assinatura/attestation (do índice e de cada
  manifesto por plataforma) são lidos por digest e provados (`sha256(bytes) == digest`) antes de
  entrar no layout OCI local; cada manifesto de referrer é provado a apontar de volta ao seu
  subject. `ListImageReferrers` é autorizada por `ecr:BatchGetImage` (não é uma ação IAM própria) e
  existe no botocore 1.43.114 pinado. Lista vazia de referrers não é erro na pré-busca — é o gate
  TRUST que mantém não verificado um subject sem assinatura (o cosign não acha bundle e falha
  fechado); a pré-busca traz o que existe e nunca transforma lista vazia em layout assinado. O
  artifact do build **não** é a fonte (expira). O banco do Trivy e o trusted root do Sigstore são
  baixados antes, fora do processo confinado, com origem e hash registrados pelo workflow.
- **Formato que o cosign lê offline (confirmado no código-fonte v3.1.3, não presumido)**: com
  `--new-bundle-format` (o padrão na v3.1.3), `verify --local-image` lê o layout por
  `getLocalBundleDescriptors` (`pkg/cosign/verify.go`): exige em `index.json` um manifesto com a
  annotation `kind=dev.cosignproject.cosign/image` nomeando o digest alvo, e varre `blobs/sha256/`
  por manifestos de referrer com `Subject.Digest == alvo` e camadas
  `application/vnd.dev.sigstore.bundle`. A pré-busca grava exatamente isso: os referrers que o ECR
  serve por `subject`, mais a annotation `kind` no alvo. Não usa o caminho legado (tags
  `.sig`/`.att`).
- **Ferramenta sem rede**: `SubprocessVerifierTools` recebe um `NoNetworkNamespaceConfinement` que
  roda o processo num namespace de rede sem rota (só `lo`, sem default route), sobre uma view local.
  O scan usa `trivy image --input <view-de-uma-plataforma>` (sem `--image-src remote`, sem
  `--ignore-unfixed`, para as vulnerabilidades sem correção ficarem no relatório). O
  `CosignTrustCheck` usa `cosign verify/verify-attestation --local-image <view-do-subject>
  --trusted-root <root>`, uma view por subject (digest do índice e de cada manifesto por
  arquitetura), porque o cosign resolve o alvo de um layout pela annotation
  `kind=dev.cosignproject.cosign/image` e uma view só pode ter um alvo. Como o processo não tem
  rede, **não recebe credencial**.
- **Correção do TrustCheck offline (commit 1 de v2-171):** antes o `CosignTrustCheck` rodava
  `cosign verify <referência-remota>` sem `--local-image` e sem `--trusted-root`; sob a opção B o
  cosign não alcançava o registry nem tinha trusted root, então o TRUST **nunca concluía** PASSED
  (só o scan lia o layout local). Agora o TrustCheck recebe um resolvedor de view por subject
  (`local_layout(environment, artifact, subject_digest)`) e o caminho do trusted root, e roda
  `--local-image --trusted-root` por subject; `local_layout` e `trusted_root` entram juntos (ambos
  ou nenhum), e sem eles o TrustCheck mantém a referência remota (as outras alternativas do E5/E1).
- **Correções do commit 4 (fonte citada):** (1) o trusted root é criado com
  `--with-default-services` (sem o flag o `cosign trusted-root create` v3.1.3 grava um root vazio) e
  o workflow falha fechado se faltar CA, tlog ou ctlog; (2) o Trivy v0.72.0 corta o `--input` no
  primeiro `:` e ignora `--platform`, então o resolvedor `local_layout` é por `(artifact, digest,
  plataforma)` e devolve uma view de um manifesto só num caminho sem `:` (como a J1); (3) o netns é
  criado como root e baixado ao uid do runner (`sudo unshare --net -- setpriv --reuid --regid
  --init-groups`), porque o AppArmor do ubuntu-24.04 bloqueia `unshare` sem privilégio, e o
  `preflight` exige exit 0, rota vazia, só `lo` e uid interno ≠ 0; (4) o banco do Trivy é baixado de
  `--db-repository ghcr.io/aquasecurity/trivy-db:2` explícito (o default tenta `mirror.gcr.io`
  antes), com origem, `metadata.json` e sha256 registrados.
- **Ligação na composição**: `composition.py` liga a opção B só quando os layouts pré-buscados
  existem em `/opt/factory-v2/layouts/<artifact>/<digest>`: aí passa o confinamento (provado por
  `NoNetworkNamespaceConfinement.preflight`, que roda `ip route show` no namespace e exige rota
  vazia) e um resolvedor `local_layout` por candidato ao `build_dev_verifier`. Sem o diretório —
  toda alternativa que não a B — nem confinamento nem layout, e o verificador fica `Indeterminate`.
- **Provas declaradas**: com o confinamento, o driver declara `REGISTRY_CONTACT_CONFINED` (E5,
  todo run) e, por o run não ter segredo, `secret_never_written` (E1) é verdadeiro trivialmente.
  Um run que ainda carregasse segredo **não** é admitido (E1 para um segredo retido não é provado
  por um confinamento de rede): o driver não declara E1 para esse caso e o run é recusado antes de
  começar. `proven()` é verdadeiro só depois de o workflow verificar o mecanismo (rota vazia, só
  `lo`); sem verificação, E5 não é reivindicado.

O que o mecanismo **não** cobre: uma ferramenta com capability que crie interface ou rota no
namespace (as pinadas não criam; o runner é sem privilégio); um descendente que sobreviva ao
processo; o host que serviu as camadas **na pré-busca** (passo assinado separado, fora do processo
confinado); e a implementação de `unshare`/kernel. P-3 e P-4 (token do registry no scan) deixam de
se aplicar nesta opção, porque o processo confinado não fala com o registry nem recebe segredo.

## 10. Decisões e pendências do owner

| Id | Pendência | Estado |
| --- | --- | --- |
| P-1 | Consulta à quarentena pelo verificador: opção A ou B (§3.4) | PENDENTE. Opção A é só proposta do autor |
| P-2 | Forma de entrega do registro de versões no relatório e emenda da CL-09 §9 (§4.3) | PENDENTE |
| P-3 | Permissão ECR adicional para o verificador e uso do token do registry no scan (§5.1, itens 6 e 7) | PENDENTE; sem concessão antecipada |
| P-4 | Canal do segredo por ferramenta e por modo (entrada padrão ou ambiente) (§5.1, item 2) | PENDENTE para a implementação e a M3-11 |
| P-5 | DEC-35 (identidade de assinatura, attestations, tokens, CL-15) | DECIDIDA (2026-11-07); incremento 2 implementado na J2 (§8) |
| P-6 | DEC-23 (classificação e política de scan) | DECIDIDA (2026-11-07); incremento 3 implementado na J2 (§9) |
| P-7 | MAP-01 | com o owner; fora deste contrato |

## 11. Referências

- Porta e modelo: `src/distroless_factory/lifecycle/ports.py` (`ArtifactVerifier`) e `src/distroless_factory/lifecycle/model.py` (`Gate`, `GateStatus`, `GateResult`, `ImageCandidate`), na base.
- [CL-05](contrato-casos-de-uso-cl-05.md) §5.2 e §6; [CL-08](contrato-politicas-relogio-cl-08.md) §7 e §15; [CL-09](contrato-composicao-cli-cl-09.md) §1, §4 e §9; [CL-10](contrato-ambiente-aws-cl-10.md) (permissões ECR); [CL-13](contrato-registry-ecr-cl-13.md) §1.3.
- [Catálogo de cenários de falha](catalogo-cenarios-falha.md): LC-18 e LC-38.
- [Roadmap](roadmap-v2.md): M1-07, M2-04, M3-11, M4-11.
- Issue #25 (CL-14), decisão D-R1 do owner de 2026-10-31.
- Linhas ainda não integradas à base, citadas só como contexto e sem depender delas: a linha `64fe48767815449bc79a4f120b5c1ae1c0ce80ff`; a emenda G-2 `dca601c2f78183c4fae6f88fc4aa267f8083597d`; CL-18 `0edced1d6287ffbd79c292dede2941f2ba6cc564` (ADR-0002 **Proposto**, só referência); CL-17 `81eb9645474fbcee74c6669c4ad5e19279035c35` (esquema de versão PENDENTE); G-1 `a84519d674b5dd592161dcf0c1332768abf70150`.
