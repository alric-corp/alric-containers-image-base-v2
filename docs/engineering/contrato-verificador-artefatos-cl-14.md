# Contrato CL-14 — `ArtifactVerifier` (incrementos 1, 2 e 3)

| Informação | Valor |
| --- | --- |
| Estado | **Incremento 1:** aceito pelo owner em `67510989374e7caf75f2a68a739dfddb7d86314a` (#25, 6588771917). **Incremento 2:** em duas partes, cada uma revista no SHA exato. A republicação (`a12e25653c078c47a52965675e12bef5a99bbb30`) foi aceita pelo owner no escopo revisado (#25, 6732200966). A parte que dependia da CL-09 (§4.3 a §4.6), sobre a CL-09 aceita em `879b339fef8d1678dca6b4d82dad65305e45eb19` (#17, 6731578194), é PROPOSTA deste commit; PASS não é aceite do owner. **Incremento 3:** a DEC-23 foi decidida só para DEV; o §9 deste commit substitui o texto da J2, que a decisão D-4 do owner deixara não revisado, e é PROPOSTA (#111): a integração depende da revisão independente e do aceite do Owner da parte de política (D12) |
| Base | `011df7c0ba902780f02eb7bd29963443c00ccaf0` (develop de 2026-11-08), para o código citado. A versão anterior deste arquivo é o blob `e98b52fe77da76643e0823ee4c64d3f530fbf4f1`; a parte da CL-09 aplica-se sobre o blob `0681b126ea9d2b920a3ca41f9cc60a8b72c8c1c6` (`a12e256`). **Incremento 3:** base `79872ae23d6c01f443ab26e2073d68c8067769cf`, citada no §9 |
| Autoria | **Incremento 1:** GitHub Copilot (decisão D-R1 de 2026-10-31). **§8, §9 e §9bis anteriores:** Kiro, na J2 (`9f26889`, `ec0666a`, `0f52397`, `19dd794` e `ec86798`), sem revisão de incremento. **Esta republicação:** Claude Code, sessão D, pelo pedido 6729796064 do #25. **Parte da CL-09:** Claude Code, sessão D, pelo pedido 6732221148 do #25. **Incremento 3:** Claude sessão 6, pela designação 6999672511 do #111 |
| Revisão | Kiro Worker que não implementou: o Codex está indisponível, e o owner designou o substituto (decisão D-2). O critério 5 do #25 vale por incremento, no SHA exato |
| Decisões que regem | **#25:** D-R1; P-1 = A (6610353493); P-2 = forma 1 (6613019891); L-20 em leitura estrita (6614952482 e 6620568022); D-1, D-4, D-5, D-8 e D-9 (6729727988); D-3 (6732207165); aceite de `a12e256` (6732200966); decisões da parte da CL-09 (6732206859). **#10:** DEC-35 e DEC-23 (6703600644); opção B do E5/E1 (6706700756). **#17 (CL-09):** aceite em `879b339` (6731578194, sobre o PASS 6731488885); decisões 6729723431; D-P1, D-P2 e D-P3 (6731215783), com a D-P3 também no digest divergente (6732206239). **#64:** escopo da parte 2 da KI-20 (6731217731 e 6732205940). **Mensagem do owner à sessão D, de 2026-11-08:** D-2. **#111:** D12 (6999671185), a designação 6999672511 e a D23 (7011386740), que responde à Pergunta 7007474157 |
| Cobertura | **Critério 2:** conteúdo (incremento 1 e §4) e forma no relatório, a seção `verifier` da CL-09 (§4.3 a §4.6). **Critério 1 e restante do critério 4:** este incremento, em DEV. **Critério 3:** incremento 3, proposto no §9 |
| Referências a código | `arquivo:linha` no commit `011df7c0`, com `src/distroless_factory/` omitido. Os workflows e `pipeline/` aparecem pelo caminho completo. Onde o código diverge deste texto, o §12 diz qual vence e por qual decisão |
| Fora do Git | Nenhuma decisão do owner foi inventada. Onde a decisão falta, o texto diz **PENDENTE** |

## Resumo normativo

1. Cada imagem é verificada **por digest exato do índice** do candidato (`ImageCandidate.digest`). Nenhuma verificação resolve tag (§2).
2. `verify` devolve exatamente um `GateResult` por gate (`TRUST`, `SCAN`) e por imagem. Verificação que não conclui nunca é `PASSED` (§2.3).
3. Imagem ausente confirmada é `FAILED` com detalhe de ausência, nos dois gates, sem afirmar que houve verificação (§2.4, CL-05 §6 G5).
4. A quarentena (CL-08 §7) impede a **promoção** do digest, por obra do plano e do lock. Pela P-1 = A, o verificador **não consulta** a quarentena (§3.4).
5. Toda verificação registra as versões do cosign e do Trivy e a identificação da base de vulnerabilidades: versão **e** `UpdatedAt` (decisão D-5). Sem a versão do Trivy no pino e a base identificada, `SCAN` não é `PASSED`. Sem a versão do cosign no pino, `TRUST` não é `PASSED` (§4). O registro vai na seção `verifier` do relatório, na forma da CL-09 §9.8, pelo canal de evidência da CL-09 §9.9, com instantes em microssegundos e causa em todo `Indeterminate` (§4.3 a §4.5).
6. Nenhum segredo aparece em argumento, log, arquivo, relatório ou exceção. A L-20, na leitura estrita, é regra do `ArtifactVerifier` (decisão D-8), com as seis evidências do §5.3.
7. `TRUST` só é `PASSED` para a identidade de assinatura aceita: o workflow `sign-dev.yml` na ref `refs/heads/develop`, com o emissor OIDC do GitHub, sem regex nem coringa (§8.2). Exige também as attestations SPDX e provenance no mesmo digest (§8.3).
8. **Classificação do `TRUST`:** não verificado é `FAILED`; não concluído é `Indeterminate` (§8.4).
9. **Em DEV, o confinamento é a opção B** (decisão D-1): pré-busca por digest e ferramentas sem rede e sem credencial. Uma execução que receba segredo é recusada. HOM e recovery decidem quando chegarem (§9bis).
10. Os modos de token não implementados ficam no contrato, marcados como tal (decisão D-9, §8.5).
11. Nenhuma situação de ferramenta, de registry ou de entrada termina na saída 70 da barreira da CL-09: cada uma produz uma evidência que a barreira aceita. A saída 70 fica para defeito de código (§4.6).
12. **Classes do scan em DEV (incremento 3, proposto):** toda vulnerabilidade é `SEM_CORRECAO`, `ANUNCIADA_INSTALAVEL`, `ANUNCIADA_NAO_INSTALAVEL`, `ANUNCIADA_SEM_PROVA` ou `EXCECAO_VIGENTE`, detectada por fonte, data e arquitetura. CRITICAL e HIGH reprovam em `ANUNCIADA_INSTALAVEL` e `ANUNCIADA_SEM_PROVA`; `ANUNCIADA_NAO_INSTALAVEL` reprova salvo exceção vigente do Owner (D23). Evidência ausente nunca relaxa (§9).

## 1. Escopo e limites

### 1.1 Dentro (incrementos 1 e 2)

- **Incremento 1, aceito:**
  - verificação por digest exato e relação com os gates `TRUST` e `SCAN` do modelo;
  - destino do que a CL-08 §15 deixou à CL-14, agora com a P-1 = A (§3.4);
  - conteúdo do registro de versões de cosign, Trivy e da base de vulnerabilidades (§4);
  - nenhum segredo no acesso ao registry e no scan.
- **Incremento 2, esta republicação:**
  - identidade de assinatura aceita (§8.2);
  - attestations SPDX e provenance (§8.3);
  - classificação do `TRUST` (§8.4);
  - tokens por modo da verificação (§8.5);
  - o §5 refeito na leitura estrita da L-20, com as seis evidências (§5.3);
  - confinamento E5/E1 em DEV (§9bis);
  - o `UpdatedAt` obrigatório (§4.2);
  - as divergências entre este texto e o código do develop (§12);
  - os fatos de serviço citados e suas fontes (§13).
- **Incremento 2, parte que dependia da CL-09** (sobre a CL-09 em `879b339`):
  - a forma do registro de versões no relatório e a regra dos instantes (§4.3);
  - a causa de cada `Indeterminate` e a ordem entre ausência e versões (§4.4);
  - o canal de evidência e o `NOT_PROVIDED` (§4.5);
  - o que a barreira da CL-09 confere deste contrato, a cardinalidade e a ordem (§4.6).
- **Incremento 3, proposto** (#111): as classes "sem correção", "anunciada não instalável" e "exceção vigente", como cada uma é detectada e o efeito no veredito do `SCAN` em DEV (§9).

### 1.2 Fora (não decidido nem antecipado aqui)

- **Depende da emenda da CL-09,** no pedido de acompanhamento dela, junto com o "verificador ausente" (#25, 6732206859), sem texto provisório aqui: a conferência do `UpdatedAt` pela barreira (§4.6).
- **Do incremento 3, decidido pela D23 e entregue em outro item:** a produção da observação de instalabilidade (NOVO-11, MAP-01, numa fatia da KI-20 depois do #18 e do #211), a leitura do arquivo de exceções na composição, a seção de scan no relatório (X-16) e o mapeamento de componentes de linguagem pelo SBOM (#215) (§9.1).
- **Mecanismo de confinamento, identidade aceita e tokens em HOM e recovery:** decidem quando chegarem (decisão D-1). Aqui só ficam os requisitos que qualquer alternativa terá de cumprir (§9bis.4).
- **O workflow que assina.** O `sign-dev.yml` em develop é a fonte factual da identidade e das attestations deste incremento, e a CL-15 continua sendo o contrato do build por unidade (decisão D-3, #25 6732207165). A L-20 não se aplica a ele (decisão D-8). O que dependeria da CL-15 (#23) está marcado no §8.1.
- Política de exceções e VEX; `--ignore-unfixed`; regras de liberação; adoção da política da V1 como política provisória da V2. Nenhuma foi decidida e nenhuma é pressuposta.
- Scanner do executor (opção C do scanner); a MAP-01 permanece com o owner.
- Mudança de `ports.py`, `model.py`, workflow ou política: este documento não altera nenhum. O incremento 3 vem com o seu código (`adapters/scan_policy.py`, `adapters/apk_index.py` e a leitura de `Class` e `Type` em `adapters/verifier.py`). Onde o código diverge, a convergência é da parte 2 da KI-20 (#64), conforme o §12.
- O texto da CL-09 que dá o verificador como ausente: pedido próprio da CL-09 (decisão D-7; §12).

### 1.3 Contratos herdados, não alterados

| Fonte | O que vale aqui |
| --- | --- |
| `ArtifactVerifier` em `lifecycle/ports.py` | `verify(environment, producer, image) -> tuple[GateResult, ...]`, um resultado por gate da imagem como armazenada no ambiente. Verificação que não conclui levanta `Indeterminate`; falta de permissão é `AccessDenied`, nunca ausência |
| `Gate`, `GateStatus`, `GateResult` em `lifecycle/model.py` | Gates `TRUST` e `SCAN`; status `PASSED` ou `FAILED`; `detail` é texto obrigatório quando `FAILED`; o resultado liga artefato e digest |
| CL-05 §5.2 e §6 (G5) | `Indeterminate` ou `AccessDenied` em `verify` deixa todas as unidades NÃO_INICIADA e encerra a tentativa; `FAILED` confirmado dá RECUSADA sem recibo; em HOM recusa tudo |
| CL-08 §7 e §15 | Quarentena é conjunto global de digests de índice; só o digest do índice conta |
| CL-09 §1, §4 e §9 | Backend `verifier` hoje ausente (recusa); clientes com uma tentativa, timeouts de 10 s e 30 s; o relatório JSON nunca traz credenciais, tokens, configuração bruta, variáveis de ambiente, metadados de resposta, identificadores de requisição, cabeçalhos nem URLs assinadas. Em `879b339`: a seção `verifier` (§9.8), o canal de evidência e a barreira (§9.9) e o esquema 2 do relatório (§9.10) |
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

### 3.4 Consulta à quarentena: decidida (P-1 = A)

| Opção | Descrição | Estado |
| --- | --- | --- |
| A | O verificador **não consulta** a quarentena. O plano e o lock, que já a avaliam, são a única barreira | **Decidida** pelo owner em 2026-11-03 (#25, 6610353493) |
| B | O verificador consultaria a quarentena e devolveria `FAILED` com detalhe de quarentena nos dois gates | Não escolhida |

Regras que decorrem da A:

1. **O verificador não recebe `PolicyProvider` nem conjunto de quarentena.**
   - Código: o construtor não tem esse parâmetro (`adapters/verifier.py:658-662`), e a docstring declara a P-1 = A (`adapters/verifier.py:33-34`). A composição não o entrega (`composition.py:584-590`).
   - Um digest em quarentena com `TRUST` e `SCAN` confirmados recebe `PASSED`. A unidade é recusada pelo plano e pelo lock (§3.3, item 1).
2. **A Q-1 do §6 vale só na semântica A.**
3. **A Q-3 (falha da consulta à quarentena) não se aplica:** não há consulta. Uma falha de leitura da quarentena no plano é da CL-08, não deste contrato.
4. **O alvo em quarentena na recuperação** é recusado pelo `PlanRecovery`. É uma obrigação da KI-29 e do contrato de recovery (#44), não do verificador.

## 4. Registro das versões no relatório (critério 2)

### 4.1 Regra

Cada verificação registra, no relatório do verificador, para cada ferramenta e base usada:

| Campo | Conteúdo |
| --- | --- |
| `cosign.version` | Versão exata do cosign executado |
| `trivy.version` | Versão exata do Trivy executado |
| `vulnerability_db.version` | Versão da base de vulnerabilidades efetivamente consultada |
| `vulnerability_db.updated_at` | `UpdatedAt` da mesma base, **obrigatório** para `SCAN` `PASSED` (decisão D-5) |
| `vulnerability_db.downloaded_at` | `DownloadedAt`, quando a ferramenta o oferece; nunca inventado |
| `tools.source` | Como a versão foi obtida: lida da própria ferramenta em execução, nunca de configuração ou de texto fixo |

Os nomes da tabela descrevem o conteúdo. Os campos no relatório são os da CL-09 §9.8, pelo mapa do §4.3.

### 4.2 Condições

1. **As versões são lidas da ferramenta em execução,** antes do resultado do gate. Uma versão copiada de configuração, de variável ou de constante não conta.
   - Código: `cosign version --json`, campo `gitVersion` (`adapters/verifier.py:867-874`); `trivy version --format json --cache-dir <diretório da base>`, campos `Version` e `VulnerabilityDB.Version`, `UpdatedAt` e `DownloadedAt` (`adapters/verifier.py:876-895`).
   - **Sob a pré-busca da opção B (§9bis),** a leitura que vale é a da ferramenta sobre o diretório da base que o verificador usa. Nunca vale o registro que o workflow imprime ao baixar a base (`.github/workflows/promote-dev.yml:746-748` e `:771`): esse registro é evidência do workflow, não do verificador.
2. **O registro acompanha todo resultado,** inclusive `FAILED`. Em `Indeterminate`, o que já foi lido pode ser relatado; o que não foi lido consta como não determinado, nunca vazio nem preenchido por suposição.
   - Código: um `VerifierRecord` por chamada, também quando ela falha ou levanta (`adapters/verifier.py:29-31`, `:711-724` e `:543-558`).
3. **A base só está identificada com versão e `UpdatedAt` lidos** (decisão D-5). Sem isso, o `SCAN` nunca é `PASSED`, e a chamada é `Indeterminate` (§2.3).
   - Código: `DatabaseVersion.identified` exige as duas leituras (`adapters/verifier.py:519-520`), e `_require_tools` recusa antes de qualquer gate (`adapters/verifier.py:756-757`).
   - Esta regra não define o frescor máximo da base, que é do incremento 3 e da DEC-23.
4. **Pinos e comparação.** As versões de cosign e Trivy são pinadas; a pinada e a executada são ambas registradas, e a diferença entre elas é `Indeterminate`.
   - Código: `adapters/verifier.py:750-755`.
   - **Fonte única do pino:** o pino que o verificador compara é o mesmo que o workflow confere contra o binário instalado, por SHA-256, antes da execução (`.github/workflows/promote-dev.yml:705-708`, `:723-739`).
   - **Divergência:** o código tem hoje dois literais independentes (`composition.py:65-66` e `.github/workflows/promote-dev.yml:705-706`). Vence este texto (§12, X-4).
   - **Até a convergência,** dois literais diferentes falham fechado, porque a versão executada não confere com o pino do verificador (`adapters/verifier.py:754-755`).
   - **Não cobre:** um binário trocado depois da conferência do workflow e antes da execução. A releitura do Trivy depois do scan só detecta mudança entre as duas leituras (`adapters/verifier.py:63-66` e `:784-790`).
5. **A versão do cosign é obrigatória sempre que `TRUST` é `PASSED`,** inclusive com `SCAN` `FAILED`.
   - Código: as duas ferramentas precisam estar lidas e no pino antes de qualquer gate concluir (`adapters/verifier.py:743` e `:750-755`). Logo, um `TRUST` `PASSED` implica cosign lido e no pino.
   - Na ausência confirmada e no digest divergente, os dois gates são `FAILED` sem exigir versão (`adapters/verifier.py:734-742`, §2.4).
6. **O registro das versões não contém segredo, caminho do sistema do operador nem identificador privado** (§5; `adapters/verifier.py:690-692`).

### 4.3 Onde o registro entra no relatório: P-2 = forma 1, na seção `verifier` da CL-09

O owner escolheu a **forma 1** em 2026-11-03 (#25, 6613019891): uma seção `verifier` no relatório. A forma 2 (texto no `detail` do `GateResult`) não foi escolhida.

A chave, o esquema 2, o vínculo de cada registro com uma chamada, uma imagem e um ambiente e o lugar do `Indeterminate` são da CL-09 em `879b339` (§9.8 e §9.10 dela), e este contrato não os repete. Aqui ficam o que cabe ao verificador:
- como ele preenche cada campo da evidência (este §4.3);
- a causa de cada `Indeterminate` (§4.4);
- como a evidência chega à composição (§4.5);
- o que a barreira da CL-09 confere deste contrato (§4.6).

| Conteúdo (§4.1) | Campo da evidência (CL-09 §9.8) | Regra | Origem em `011df7c0` |
| --- | --- | --- | --- |
| Versão do cosign | `cosign`: `source`, `pinned` e `executed` | `executed` é o `gitVersion` lido. `source` é `RUNNING_TOOL` quando lido e `NOT_DETERMINED` quando não, com `executed` `null`. `pinned` é o pino do verificador, sempre conhecido, também quando a versão não foi lida | `adapters/verifier.py:499-507` e `:867-874` |
| Versão do Trivy | `trivy`: os mesmos campos | Como no cosign, com a leitura feita antes dos scans. A releitura depois dos scans não entra na evidência (§4.4) | `adapters/verifier.py:876-895` e `:784-790` |
| Versão da base | `vulnerability_db.version` e `source` | O número `VulnerabilityDB.Version` como texto; `RUNNING_TOOL` quando lido | `adapters/verifier.py:1013-1016` |
| `UpdatedAt` e `DownloadedAt` | `vulnerability_db.updated_at` e `downloaded_at` | O instante lido, pela regra dos instantes abaixo (decisão D-P1), ou `null` quando não lido. Um metadado lido continua registrado mesmo com a versão não determinada (CL-09 §9.8) | `adapters/verifier.py:1019-1024` |
| Digest da base | `vulnerability_db.digest` | Sempre `null`. O Trivy v0.72.0 não o imprime em `version` (§13, T1), e o SHA-256 que o workflow registra ao baixar a base não é leitura do verificador (§4.2, item 1) | `.github/workflows/promote-dev.yml:746-748` |
| Por que a chamada não concluiu | `cause` | §4.4 | — |
| Ambiente e imagem da chamada | identidade da evidência, conferida e não serializada (CL-09 §9.9, item 3) | O ambiente e a imagem inteira recebidos: artefato, tag de build e digest (§4.5, item 5) | `adapters/verifier.py:542-558` |

**Formato dos valores.**

1. **Texto de versão.** A CL-09 aceita `[A-Za-z0-9._+-]{1,64}`. Uma versão impressa fora desse formato não conta como lida: é saída que não se interpreta (§2.3).
   - Numa ferramenta, a causa é `OUTPUT_UNREADABLE`. Na base, ela fica não identificada.
   - Hoje o leitor aceita versão de qualquer comprimento (`adapters/verifier.py:105` e `:1005-1016`). Uma versão de mais de 64 caracteres terminaria na saída 70 pela C-5 da CL-09 (§12, X-14).
2. **Instantes (decisão D-P1).**
   - Um `UpdatedAt` ou `DownloadedAt` só conta como lido se tiver a forma que o leitor já aceita (`adapters/verifier.py:106`), calendário e fuso válidos e representação em UTC no formato da CL-09 §9.4. O instante zero do Go (`0001-01-01…`) continua não lido (`adapters/verifier.py:1019-1024`).
   - O valor registrado é esse instante em UTC, `AAAA-MM-DDTHH:MM:SS.ffffffZ`, com a fração **truncada** para seis casas, nunca arredondada, e completada com zeros quando tem menos.
   - Exemplos:
     - o `UpdatedAt` da J2, `2026-11-07T12:52:01.765289267Z`, vira `2026-11-07T12:52:01.765289Z` (§13, T5);
     - o `DownloadedAt` da J2, `2026-11-07T14:30:48.557292Z`, fica igual;
     - `2026-11-07T09:52:01.5-03:00` vira `2026-11-07T12:52:01.500000Z`.
   - **Perda declarada:** os nanossegundos não chegam ao relatório, e dois instantes que só diferem abaixo do microssegundo ficam iguais. Nenhuma regra deste contrato compara instantes da base (o frescor é do incremento 3), então a perda não muda resultado.
   - **Instante inválido não é lido.** Sem `UpdatedAt` lido, a base não está identificada (§4.2, item 3), e a causa é `DB_UNIDENTIFIED`. Sem `DownloadedAt` lido, o campo fica `null`, sem efeito na identificação.
   - Hoje o leitor guarda o texto do Trivy como veio: de 0 a 9 casas, com fuso e sem conferir o calendário (`adapters/verifier.py:106` e `:1019-1024`). Sem a normalização, toda execução real terminaria na saída 70 pela C-5 da CL-09, como mostra o valor da J2 (§12, X-13).

### 4.4 Causa do `Indeterminate` e ordem entre ausência e versões (decisões D-P2 e D-P3)

A CL-09 exige `cause` não nulo se, e só se, o `result` é `INDETERMINATE` (C-6 (c) dela). O valor vem do conjunto fechado:
- `INFRASTRUCTURE`;
- `TOOL_ABSENT`;
- `TOOL_VERSION_DIFFERS`;
- `DB_UNIDENTIFIED`;
- `OUTPUT_UNREADABLE`.

Ela só admite versão lida e diferente do pino com `TOOL_VERSION_DIFFERS` (C-6 (d) dela). Uma causa ausente ou incoerente faz a barreira recusar a chamada, com saída 70 no lugar da saída 3.

1. **O verificador grava a causa no ponto em que decide o `Indeterminate`.** É um valor do conjunto fechado, gravado junto do registro da chamada e nunca inferido do texto do motivo. Uma leitura não determinada guarda a classe da falha. Assim a causa de uma ferramenta não determinada é a dessa falha (§12, X-12).
2. **A causa acompanha a exceção levantada, não o `ending` do registro.**
   - Só a chamada que termina em `Indeterminate` tem causa. `AccessDenied`, `RecordConflict`, `RecordIntegrityError`, `ValueError` e `TypeError` não têm.
   - O `ending` `ERROR` cobre dois casos (`adapters/verifier.py:561-569`, `:587-588` e `:642-649`): a exceção inesperada, que sai como `Indeterminate` e tem causa; e o `TypeError`, que sai como ele mesmo e não tem.
3. **Situações e causas.** Na coluna "Base", "firme" é a situação escrita no §2.3, no §4.2 ou no §8.4, e "D-P2" é a situação ambígua, que o owner mandou classificar como `INFRASTRUCTURE`.

| Situação | Causa | Base | Ponto em `011df7c0` |
| --- | --- | --- | --- |
| Rede, throttling, 5xx ou resposta perdida na leitura do índice | `INFRASTRUCTURE` | Firme (§2.3) | `adapters/verifier.py:732-733` |
| Ferramenta que não termina no tempo | `INFRASTRUCTURE` | Firme (§2.3) | `adapters/verifier.py:570-572` e `:832-838` |
| Ferramenta ausente: o transporte a dá como indisponível | `TOOL_ABSENT` | Firme (§2.3) | `adapters/verifier.py:570-572` e `:832-838` |
| Ferramenta que sai com código diferente de zero sem negação documentada, ou que o transporte não consegue rodar | `INFRASTRUCTURE` | Firme (§2.3; §6, D-6) | `adapters/verifier.py:832-838` e `:853-857` |
| Saída que não se interpreta. Na versão: ilegível ou fora do formato, ou saída do `trivy version` ilegível. No índice: sem plataforma, de outra forma, de outro ambiente ou de outro artefato. No relatório do Trivy: ilegível, de outro esquema, de outro artefato ou de outra plataforma | `OUTPUT_UNREADABLE` | Firme (§2.3) | `adapters/verifier.py:1005-1010`, `:883-886`, `:744-745`, `:908-918` e `:1027-1070` |
| Versão lida diferente do pino, inclusive a releitura do Trivy depois dos scans, quando lida e diferente | `TOOL_VERSION_DIFFERS` | Firme (§4.2, item 4) | `adapters/verifier.py:754-755` e `:784-789` |
| Base sem versão ou sem `UpdatedAt` lidos, inclusive com instante inválido (§4.3) | `DB_UNIDENTIFIED` | Firme (§4.2, item 3) | `adapters/verifier.py:756-757` |
| Falha do `TRUST` que o §8.4 classifica como `Indeterminate` | A da linha desta tabela para a mesma situação | Firme (§8.4) | Hoje sai `FAILED` (§12, X-1, X-2 e X-5) |
| Prova de confinamento ou de isolamento não declarada, declarada em outra forma ou não comprovada na conclusão (E5, E1, `isolated_untouched`), inclusive nas leituras de versão | `INFRASTRUCTURE` | D-P2 | `adapters/verifier.py:825-828`, `:832-838`, `:844-852` e `:860-865` |
| Configuração ausente: sem `TrustCheck`, sem `ScanJudge`, resolvedor de layout sem caminho válido ou entrada do `TRUST` ausente (§8.4) | `INFRASTRUCTURE` | D-P2 | `adapters/verifier.py:760-761`, `:767-768` e `:804-807` |
| Credenciais do registry ausentes ou malformadas. Inalcançável sob a opção B (`adapters/verifier.py:773-774`) | `INFRASTRUCTURE` | D-P2 | `adapters/verifier.py:810-815` e `:937-956` |
| Resposta de forma inesperada de código injetado (transporte, check ou juiz), ou falha sem motivo | `INFRASTRUCTURE` | D-P2 | `adapters/verifier.py:841-843` e `:921-928` |
| Código injetado que não concluiu e cuja exceção o verificador não guarda (§5.2, regra 5): `TrustCheck`, `ScanJudge` ou resolvedor de layout | `INFRASTRUCTURE` | D-P2 | `adapters/verifier.py:621-638`, `:762` e `:791` |
| Exceção inesperada, convertida em `Indeterminate` | `INFRASTRUCTURE` | D-P2 | `adapters/verifier.py:642-649` |
| A base mudou durante a chamada, ou a releitura depois dos scans não concluiu | `INFRASTRUCTURE` | D-P2 | `adapters/verifier.py:784-789` |
| Negação documentada numa leitura de versão, que deixa a versão não determinada | `INFRASTRUCTURE` | D-P2 | `adapters/verifier.py:853-856` e `:867-871` |
| Versão impressa igual a um segredo da chamada, que fica retida. Inalcançável sob a opção B | `INFRASTRUCTURE` | D-P2 | `adapters/verifier.py:1008-1009` |

4. **Ordem entre ausência e versões (decisão D-P3; #17, 6731215783 e 6732206239).**
   - O verificador lê o índice **antes** das versões. Três casos terminam a chamada sem nenhuma versão lida: a ausência confirmada (§2.4), o digest divergente (§2.2, regra 2) e a falha da leitura do índice. No registro, as duas ferramentas e a base ficam `NOT_DETERMINED`, com o pino preservado.
   - **Por quê:** com as versões lidas antes, uma imagem ausente com uma ferramenta fora do pino daria `FAILED` com versão divergente. A C-6 (d) da CL-09 recusa isso, com saída 70. Com o índice antes:
     - a ausência sai `FAILED` nos dois gates;
     - a unidade é recusada sem recibo (CL-05 §6);
     - nenhuma ferramenta roda para uma imagem que não está no registry, como diz o §2.4.
   - **Divergência X-10:** hoje as versões são lidas antes do índice (`adapters/verifier.py:730-732`). Vence este texto (§12).
5. **Entre as ferramentas, decide a C-6 (d) da CL-09,** que vale para as duas (decisão do owner, #25 6732206859).
   - Se o registro traz uma versão lida e diferente do pino, a causa é `TOOL_VERSION_DIFFERS`, mesmo que a outra ferramenta não tenha sido determinada. Exemplo: cosign indisponível e Trivy lido fora do pino dão `TOOL_VERSION_DIFFERS`, não `TOOL_ABSENT`.
   - Sem versão divergente, a causa é a da primeira ferramenta não determinada, na ordem cosign, Trivy. Depois vem a base não identificada.
   - **Divergência X-11:** hoje o `_require_tools` confere o cosign inteiro antes do Trivy e levantaria pela ausência do cosign (`adapters/verifier.py:750-757`). Vence este texto (§12).
6. **O que a regra não cobre.**
   - A causa só informa. Qualquer `INDETERMINATE` encerra a tentativa com `PORT_ERROR` e saída 3 (CL-09 §9.8).
   - A barreira confere a presença da causa e a coerência com a versão divergente, mas não se a causa é a certa (§4.6). Uma causa errada mas coerente não é detectada pela composição; a prova é o teste R-3 do §6.

### 4.5 Canal de evidência e `NOT_PROVIDED`

1. **O verificador real entrega o canal.**
   - O verificador da tabela padrão, montado em `composition.py:560-591`, é o backend real da CL-09 §9.9, item 7.
   - Ele entrega `verification_evidence`: a projeção, pelo §4.3 e pelo §4.4, dos registros da mesma instância que a composição põe na porta.
   - **Divergência X-9:** hoje `composition.py:591` devolve o backend sem canal. Com a CL-09 integrada, um `promote` sobre ele termina na saída 2, `CONFIGURATION`, até o canal existir (§12).
2. **Uma evidência por chamada, antes de devolver ou de levantar.** O verificador já grava um registro por chamada, também na falha, antes de levantar (`adapters/verifier.py:711-724`). A evidência `k` é a projeção do registro `k`.
   - **Borda:** um `verify` com argumento de tipo errado levanta `TypeError` antes de gravar registro (`adapters/verifier.py:708-710`). A barreira recusa por falta de evidência (C-1 da CL-09).
   - As duas saídas seriam 70, e o caso de uso nunca chama assim (`lifecycle/usecases.py:530`).
3. **A projeção é função pura do registro.**
   - O mesmo registro dá a mesma evidência em qualquer leitura, sem relógio, sem E/S e sem estado.
   - É isso que mantém as `k − 1` evidências anteriores iguais às já conferidas (C-1 da CL-09).
   - Os registros são imutáveis (`adapters/verifier.py:542-558`), e `records()` devolve uma tupla nova (`adapters/verifier.py:690-692`).
4. **Um verificador por composição.**
   - A numeração dos registros é da instância (`adapters/verifier.py:711`), e a composição cria um verificador por invocação (`composition.py:560-591`).
   - Um verificador reaproveitado entre invocações traz registros a mais, e a barreira recusa (C-1 da CL-09). Isso vale também para os dublês com canal.
5. **A identidade da chamada vai na evidência:** o ambiente e a imagem inteira que o verificador recebeu (CL-09 §9.9, item 3).
   - Hoje o registro guarda o artefato e o digest, mas não a tag de build (`adapters/verifier.py:542-558`; §12, X-12).
6. **Nada além do §4.1.**
   - A evidência não leva o texto do motivo, as plataformas, os achados do scan, a releitura depois dos scans, o `NextUpdate`, caminho local nem segredo.
   - Acrescentar um campo exige nova versão do esquema (CL-09 §9.10).
7. **`NOT_PROVIDED`.**
   - Só o dublê injetado dos testes (§8.5, "Testes offline") pode não ter canal (CL-09 §9.9, item 7).
   - Um relatório com `NOT_PROVIDED` não comprova versões nem base: o critério 2 só se comprova com `channel` `PROVIDED` (§7).

### 4.6 O que a barreira da CL-09 confere deste contrato

| Regra deste contrato | Conferência da barreira (CL-09 §9.9, item 5) | Fora da barreira |
| --- | --- | --- |
| Um resultado por gate e por imagem, `TRUST` e `SCAN`, sem resultado parcial (§2.3) | C-7, sem ordem entre os gates (CL-09 §9.9, item 8) | — |
| O resultado repete o artefato e o digest da chamada (§2.2, regra 2) | C-4 | — |
| Cosign lido e no pino com `TRUST` `PASSED` (§4.2, item 5) | C-6 (a) | Que a versão tenha sido lida da ferramenta em execução (§4.2, item 1) |
| Trivy lido e no pino e base com versão, com `SCAN` `PASSED` (§4.2, itens 3 e 4) | C-6 (b) | O `UpdatedAt` (decisão D-5), que a C-6 (b) não exige: **depende da emenda da CL-09** |
| Não determinado preserva o pino, e a base não tem pino (§4.2, item 2; §4.3) | C-6 (d) e (e) | — |
| Versão divergente só em `Indeterminate` com `TOOL_VERSION_DIFFERS` (§4.2, item 4; §4.4) | C-6 (d) | — |
| Causa em todo `Indeterminate`, e só nele (§4.4) | C-6 (c) | Se a causa é a certa |
| Formato dos valores e identidade da chamada (§4.3; §4.5, item 5) | C-5 | — |
| Uma evidência por chamada, estável (§4.5, itens 2 a 4) | C-1 | Evidência falsa mas coerente (CL-09 §9.9, item 6) |

**Princípio.** Nenhuma situação do §2.3, do §4.2 e do §8.4 termina na saída 70.
- Cada uma produz uma evidência que a barreira aceita, e o caso de uso recebe `FAILED`, `Indeterminate` ou `AccessDenied`.
- A recusa da barreira fica para defeito de código do verificador.
- É isso que as regras dos instantes (D-P1), das causas (D-P2) e da ordem (D-P3) garantem.

**A D-5 na barreira depende da emenda da CL-09.**
- Na CL-09 em `879b339`, uma evidência com `SCAN` `PASSED` e `updated_at` `null` passa pela barreira.
- O owner decidiu que a exigência entra por emenda da CL-09, no pedido de acompanhamento dela, junto com o "verificador ausente" (#25, 6732206859). A emenda toca a C-6 (b) e não precisa de campo novo nem de nova versão do esquema.
- Até a CL-09 emendada, a garantia é só do verificador (`adapters/verifier.py:519-520` e `:756-757`) e do teste V-3. Este contrato não traz texto provisório para a barreira.

**Efeitos durante o `verify`.** A barreira não cobre efeitos do backend durante a chamada e remete à obrigação de leitura do §2.2, item 5 (CL-09 §9.9, item 6). As views locais não contam como efeito nas três condições do §9bis.2, item 4.

## 5. Nenhum segredo em argumento, log ou arquivo (critério 4) e a L-20

### 5.1 Alcance

A L-20, na leitura estrita, é regra do `ArtifactVerifier` (decisão D-8). Ela vale para:
- o adaptador (`adapters/verifier.py`);
- o transporte de processos (`drivers/verifier_tools.py`);
- o `TrustCheck` (`adapters/trust_policy.py`);
- a montagem do verificador na composição (`composition.py:560-651`).

Ela não vale para o workflow de assinatura, que o §8.5 descreve como fato. Também não vale para a pré-busca do workflow, que corre fora do processo do verificador: o vínculo por digest dela é regra do §9bis, mas o trato da credencial dela não é coberto por este contrato (§8.5).

O incremento 1 cobria o acesso ao registry e o scan. Este incremento estende as mesmas regras ao caminho de assinatura e attestations (`cosign verify` e `cosign verify-attestation`).

### 5.2 Regras

1. **Argumento.** Nenhum segredo (token do registry, token do GitHub, credencial AWS, senha) é passado na linha de comando de qualquer processo.
   - Código: os argumentos e os segredos são campos separados de `ToolCall` (`adapters/verifier.py:235-254`), e a linha de comando é só o prefixo pinado mais os argumentos (`drivers/verifier_tools.py:330`).
   - O `TrustCheck` monta `ToolCall` sem segredo (`adapters/trust_policy.py:217-219`).
2. **Entrada.** O único canal de segredo que o código conhece é o ambiente do processo filho, com exatamente as três variáveis da sessão AWS temporária, ou nenhuma. A entrada padrão é `DEVNULL`.
   - Código: `adapters/verifier.py:110-112`, `:162-190` e `:937-956`; `drivers/verifier_tools.py:328-329` e `:338`.
   - Em DEV, sob a opção B, nenhum processo do verificador recebe segredo (§9bis), e uma execução que receba segredo é recusada (decisão D-1, regra 3).
3. **Arquivo, na leitura estrita da L-20.**
   - O diretório isolado `HOME`/`DOCKER_CONFIG` só afasta a configuração do host e nunca recebe segredo.
   - Nenhum segredo é gravado em disco, nem temporariamente: configuração, arquivo temporário ou cache.
   - Não se usa `docker login`, `trivy registry login` ou `cosign login` que persista credencial. Um auxiliar de credencial só serve com o cache em disco desligado.
   - Mecanismo do diretório isolado: selo e comparação de estado antes e depois (`drivers/verifier_tools.py:37-57` e `:322-347`). O que ele não cobre está declarado em `drivers/verifier_tools.py:71-81`: escrita fora do diretório isolado.
   - **Por isso a E1 com segredo nunca é declarada** (`drivers/verifier_tools.py:287-301`), e uma execução com segredo é recusada antes de começar (`adapters/verifier.py:579-584` e `:825-828`; `drivers/verifier_tools.py:313-319`).
4. **`TRIVY_PASSWORD` e `TRIVY_REGISTRY_TOKEN`** (e `TRIVY_USERNAME`) nunca autenticam no ECR. Qualquer nome fora das três variáveis da sessão AWS é recusado (`adapters/verifier.py:36-41` e `:185-187`).
5. **Log, relatório e exceção.** Nenhum segredo, nem derivado reversível, aparece em log, mensagem de exceção, `detail` de `GateResult`, saída de ferramenta reproduzida ou relatório.
   - A CL-09 §9.8 cita esta regra pela numeração anterior à republicação, como "CL-14 §5.1, item 4".
   - Código: o adaptador só reproduz texto próprio (`adapters/verifier.py:45-55`, `:602-604` e `:621-649`), e o `detail` de um gate não aceito é fixo (`adapters/verifier.py:120-123`).
   - O `TrustCheck` devolve só motivos próprios e não reproduz a saída do cosign (`adapters/trust_policy.py:217-233`).
6. **Armazenamento.** O verificador não guarda segredo entre chamadas. O segredo existe só durante a chamada e é descartado depois, inclusive em falha.
   - Código: `adapters/verifier.py:717-718` e `drivers/verifier_tools.py:345`.
   - **Não cobre** o segredo na memória do processo e no ambiente do filho durante a chamada, que é o limite que a decisão do owner declara.
7. **Privilégio.** O verificador usa a identidade que a composição já validou (CL-09 §5) e não amplia permissão.
   - Em DEV, sob a opção B, o processo do verificador não fala com o registry e não recebe credencial. Logo, a P-3 (permissão ECR adicional e token do registry no scan) e a P-4 (canal por ferramenta) **não se aplicam ao verificador**.
   - A pré-busca, que é do workflow e fica fora do verificador, lê com a sessão da role (§9bis.1).
   - Em HOM e recovery, a P-3 e a P-4 ficam **PENDENTES** (decisão D-1).
8. **As flags não provam nada sozinhas.** `--skip-db-update`, `--offline-scan`, `--cache-backend memory` e afins (`adapters/verifier.py:972-975`) são controles. A prova de rede e de disco é a do §5.3.

### 5.3 As seis evidências da L-20

Cada evidência é um requisito separado, com verificação e contraprova próprias no §6 (linhas E-1 a E-6). Uma garantia que não se comprova impede declarar conformidade: o resultado é `Indeterminate`.

| Id | Evidência (L-20) | Mecanismo no código de `011df7c0` | O que não cobre |
| --- | --- | --- | --- |
| E-1 | Ausência de segredo persistido | Sob a opção B, nenhum processo recebe segredo, e `secret_never_written` é verdadeiro porque não havia segredo (`drivers/verifier_tools.py:351-357`). Uma execução com segredo é recusada antes de começar (§5.2, regra 3). O diretório isolado é selado e comparado (`drivers/verifier_tools.py:322-347`) | Escrita fora do diretório isolado por uma execução, que hoje só existiria com segredo, e essa é recusada. Memória do processo pai |
| E-2 | Isolamento do ambiente do processo filho | Ambiente montado do zero, `cwd` isolado, entrada padrão `DEVNULL` (`drivers/verifier_tools.py:328-339`). Dentro do namespace, o ambiente é reconstruído com `env -i` depois do `sudo` (`drivers/verifier_tools.py:159-172`) | Leitura de arquivos legíveis do host pelo processo |
| E-3 | Sem herança indevida de variáveis | Os pares são lidos uma vez e conferidos de novo pela regra do construtor (`adapters/verifier.py:217-232`; `drivers/verifier_tools.py:311`). Nomes reservados (`adapters/verifier.py:113-114`). Subclasse recusada (`adapters/verifier.py:226-227` e `:253-254`; `drivers/verifier_tools.py:304-305`) | Procedência e autorização de uma credencial real |
| E-4 | Proteção de logs, erros e exceções | §5.2, regra 5 | Transporte injetado malicioso; armazenamento fora da chamada |
| E-5 | Sem contato não autorizado com registries externos | Sob a opção B, um namespace de rede sem rota e só com `lo` (`drivers/verifier_tools.py:124-145`), provado por preflight (`drivers/verifier_tools.py:187-233`). A E5 é declarada antes (`drivers/verifier_tools.py:287-301`) e conferida na conclusão (`adapters/verifier.py:850-852`) | Ver §9bis.3. **Divergência X-3:** o driver declara a E5 com o confinamento presente mesmo sem preflight provado. Vence este texto: a E5 só é declarada com o confinamento provado antes da execução |
| E-6 | Falha segura | Toda garantia não comprovada termina em `Indeterminate`, com o motivo (`adapters/verifier.py:817-858`) | **Divergência X-1 e X-2:** o caminho do `TRUST` classifica falha de ferramenta como `FAILED` e não confere as provas na conclusão. Vence este texto (§8.4) |

### 5.4 Prova exigida

A prova de que as regras valem numa execução real é a da M3-11: uma verificação hospedada, em janela própria (critério 4 da #35). Nada é executado aqui.

A execução da J2 (promote-dev 42502944210) foi a primeira prova real da opção B em DEV. Ela teve:
- uma unidade;
- nenhum caminho `FAILED`;
- nenhuma execução com segredo;
- nenhum registro das versões no relatório (§4.5, item 1; §12, X-9).

Ela não substitui a M3-11.

## 6. Verificações e contraprovas exigidas da implementação

A implementação (KI-20) deve provar, offline e com ferramentas e transporte simulados, o que segue. Este contrato não implementa nenhuma delas. **Cada linha é um teste próprio.** Versões, base e `UpdatedAt`, cada evidência da L-20, tokens por modo, classificação do `TRUST`, identidade e attestations não se fundem num teste só.

| Id | Verificação | Contraprova (deve falhar) |
| --- | --- | --- |
| D-1 | Toda referência usada é `repo@sha256:<digest>` do candidato | Referência por tag em qualquer etapa |
| D-2 | Registry devolve outro digest: `FAILED` nos dois gates | `PASSED` com digest divergente |
| D-3 | Um resultado por gate e por imagem; cobertura exata | Gate ausente, duplicado ou parcial |
| D-4 | Imagem ausente confirmada: `FAILED` nos dois gates, detalhe de ausência e de que nada foi verificado | `PASSED`; detalhe que afirma scan executado |
| D-5 | 401 e 403: `AccessDenied`; throttling, 5xx, resposta perdida, saída ilegível: `Indeterminate` | Esses casos como `FAILED` ou `PASSED` |
| D-6 | Ferramenta que não termina ou sai com erro desconhecido: `Indeterminate` | `PASSED` por tempo esgotado |
| Q-1 | P-1 = A. Um digest em quarentena com `TRUST` e `SCAN` confirmados recebe `PASSED` do verificador, e a unidade é recusada pelo plano e pelo lock. Com todas as unidades em quarentena, o plano bloqueia sem chamar o verificador | Digest em quarentena promovido; verificador que recebe ou consulta a quarentena |
| Q-2 | Digest de manifesto de plataforma ou referrer em quarentena não bloqueia | Bloqueio por digest que não é de índice |
| Q-3 | Não se aplica: pela P-1 = A, o verificador não consulta a quarentena (§3.4) | — |
| V-1 | Versões de cosign, Trivy e da base registradas, lidas da ferramenta em execução, e entregues na seção `verifier` da CL-09 com `channel` `PROVIDED` | Valor fixo, vindo de configuração ou do log do workflow |
| V-2 | Versão executada diferente da pinada: `Indeterminate` | `PASSED` com ferramenta fora do pino |
| V-3 | Base sem versão **ou sem `UpdatedAt`**: `SCAN` nunca `PASSED`; a chamada é `Indeterminate` (decisão D-5) | `PASSED` com base sem versão ou sem `UpdatedAt` |
| V-4 | Registro presente também em `FAILED` | Registro só em `PASSED` |
| V-5 | `TRUST` `PASSED` só com cosign lido e no pino, inclusive com `SCAN` `FAILED` | `TRUST` `PASSED` com cosign não lido ou fora do pino |
| V-6 | O pino comparado pelo verificador é o mesmo que o workflow confere contra o binário por SHA-256 | Dois literais de pino que podem divergir sem teste que os ligue |
| R-1 | Projeção campo a campo do §4.3: `source`, `pinned` e `executed` de cada ferramenta, com a leitura do Trivy de antes dos scans; versão, `updated_at` e `downloaded_at` da base, com `digest` `null` | Valor vindo de configuração; `pinned` nulo com o pino conhecido; `digest` preenchido com o registro do workflow |
| R-2 | Instantes (decisão D-P1): os valores da J2 viram microssegundos em UTC por truncamento; o fuso é convertido; a fração curta é completada; instante com calendário ou fuso inválido não é lido, e a base fica não identificada | Arredondamento; fuso preservado; nanossegundos no relatório; instante inválido aceito como lido |
| R-3 | Causa por situação (§4.4): cada linha da tabela, forçada com o transporte e os dublês, dá a causa da tabela, e a evidência passa na barreira da CL-09. Um mutante que apague ou troque a causa de um ponto qualquer morre | Causa inferida do texto do motivo; causa ausente em `Indeterminate`; causa presente fora dele |
| R-4 | Ordem (decisão D-P3): imagem ausente e digest divergente, com ferramenta fora do pino, dão `FAILED` nos dois gates sem leitura de versão, e a barreira aceita. Cosign indisponível com Trivy divergente dá `TOOL_VERSION_DIFFERS` | Saída 70 nesses casos; versão lida antes do índice |
| R-5 | Canal (§4.5): uma evidência por chamada, também em falha; duas leituras do canal dão as mesmas evidências; um verificador por composição; identidade com a tag de build | Evidência a menos ou a mais; projeção que muda entre leituras; registro sem tag de build |
| R-6 | `promote` pela CLI sobre o verificador real com canal: `channel` `PROVIDED`, e cada chamada com cosign e Trivy `RUNNING_TOOL` no pino e a base identificada | Relatório sem `verifier`; `NOT_PROVIDED` com o verificador real |
| R-7 | Texto de versão fora do formato da CL-09 (mais de 64 caracteres) não conta como lido | Saída 70 pela C-5 da CL-09 |
| R-8 | Nenhuma situação do §2.3, do §4.2 e do §8.4 termina na saída 70 (§4.6, princípio) | Recusa da barreira numa situação de ferramenta, de registry ou de entrada |
| S-1 | Nenhum processo recebe segredo em argumento, inclusive cosign no `TRUST` | Segredo em `argv` |
| S-2 | Nenhum arquivo contém segredo (inclusive configuração do cliente de registry, temporários e cache) | Credencial gravada em disco |
| S-3 | Nenhum log, exceção, `detail` ou relatório contém segredo, nem com ferramenta que o imprime, inclusive no caminho de assinatura e attestations | Segredo refletido em saída |
| S-4 | Nenhum segredo sobrevive à chamada, nem em falha | Segredo mantido em estado do verificador |
| E-1 | L-20, ausência de segredo persistido: uma execução com segredo não começa; sem segredo, `secret_never_written` só é verdadeiro porque não havia segredo | Execução com segredo iniciada; `secret_never_written` verdadeiro com segredo |
| E-2 | L-20, ambiente do filho: só `PATH`, `HOME` e `DOCKER_CONFIG` isolados, `AWS_EC2_METADATA_DISABLED` e os segredos da chamada, também dentro do namespace | Variável do processo pai no filho; ambiente perdido ou ampliado pelo `sudo` |
| E-3 | L-20, herança: nomes fora das três variáveis da sessão AWS recusados, inclusive `TRIVY_PASSWORD` e `TRIVY_REGISTRY_TOKEN`; subclasse recusada | Nome proibido ou reservado aceito |
| E-4 | L-20, logs, erros e exceções sem segredo nem derivado, inclusive a saída do cosign no `TRUST` | Texto de ferramenta ou de código injetado reproduzido |
| E-5 | L-20, rede: nenhuma execução começa sem a E5 declarada, e a E5 só é declarada com o confinamento provado antes da execução; a conclusão sem E5 é `Indeterminate` | E5 declarada com preflight falho; execução concluída sem E5 aceita |
| E-6 | L-20, falha segura: toda garantia não comprovada é `Indeterminate`, com o motivo, nos dois gates | Garantia não comprovada como `PASSED` ou como `FAILED` |
| I-1 | `TRUST` exige a identidade aceita exata e o emissor `https://token.actions.githubusercontent.com` | Identidade de outro workflow, de outra ref (tag), de outro repositório ou de outro emissor aceita; uso de regex ou coringa |
| I-2 | A identidade aceita é uma lista fechada, de um item, sem valor vindo da entrada da invocação | Identidade lida de argumento, variável ou configuração não revisada |
| I-3 | Assinatura verificada no digest exato do índice | Assinatura de outro digest ou por tag aceita |
| A-1 | SPDX do índice verificado no digest do índice | `TRUST` `PASSED` sem SPDX do índice |
| A-2 | SPDX de **cada** manifesto por arquitetura, no digest do manifesto | `TRUST` `PASSED` com a SBOM de uma arquitetura ausente |
| A-3 | Provenance (`slsaprovenance`) no digest do índice | `TRUST` `PASSED` sem provenance ou com provenance de outro digest |
| A-4 | Resolvedor de digests por arquitetura ausente, com falha ou com resposta inválida: `Indeterminate` | `PASSED`; ou `FAILED` como se a verificação tivesse rodado |
| T-1 | Cosign concluído com as provas e saída diferente de zero sobre entradas presentes: `TRUST` `FAILED` (não verificado) | `PASSED`; ou `Indeterminate` que esconda um não verificado |
| T-2 | Falha de transporte do cosign (tempo esgotado, ferramenta indisponível, prova não declarada, isolamento não provado): `Indeterminate` | `FAILED` ou `PASSED` |
| T-3 | Conclusão do cosign sem `isolated_untouched` ou sem E5: `Indeterminate`, mesmo com saída zero | `PASSED` |
| T-4 | Trusted root, view local ou layout pré-buscado ausente ou inválido: `Indeterminate` | `FAILED` como se a verificação tivesse rodado; ou `PASSED` |
| T-5 | Vetor misto `TRUST` `PASSED` e `SCAN` `FAILED`: dois resultados, cosign no pino | Vetor misto com cosign não lido |
| C-1 | Opção B em DEV: sem o diretório de layouts, nenhum confinamento e nenhuma execução; resultado `Indeterminate` | Execução sem confinamento |
| C-2 | Opção B: nenhum processo do verificador recebe credencial | Credencial no ambiente de cosign ou Trivy |
| C-3 | Opção B: o scan lê uma view de uma só plataforma, sem `:` no caminho; o `TRUST` lê uma view por subject | View com mais de uma plataforma; caminho com `:` aceito |
| C-4 | Opção B: preflight exige saída zero, tabela de rotas vazia, só `lo` e uid diferente de 0 | Preflight que aceita rota, outra interface, uid 0 ou saída diferente de zero |
| M-1 | Execução que receba segredo (credencial AWS no filho) é recusada em DEV (decisão D-1) | Execução com segredo iniciada |
| M-2 | Modos não implementados (attestations do GitHub, ECR por entrada padrão) não têm caminho de execução | Token do GitHub ou do ECR entregue a cosign ou Trivy |
| K-1 | Sem `FixedVersion`: `SEM_CORRECAO`, registrada, também em CRITICAL (§9.2) | `SEM_CORRECAO` que reprova; detalhe que declara ausência de CVE |
| K-2 | Versão igual ou maior oferecida pela observação vigente da mesma arquitetura: `ANUNCIADA_INSTALAVEL`, que reprova em CRITICAL e HIGH | Reprovação sem a classe; classe decidida sem a observação |
| K-3 | Nenhuma versão igual ou maior: `ANUNCIADA_NAO_INSTALAVEL`, com o efeito de cada alternativa, (a), (b) e (c) (§9.4) | Efeito diferente do vigente sem mudança de código |
| K-4 | Na (c), exceção em vigor do mesmo ambiente, artefato, plataforma, vulnerabilidade e pacote: `EXCECAO_VIGENTE`, registrada | Exceção que cobre `ANUNCIADA_INSTALAVEL` ou `ANUNCIADA_SEM_PROVA` |
| K-5 | Sem fonte de instalabilidade: `ANUNCIADA_SEM_PROVA` com `FONTE_INDISPONIVEL`, que reprova também na (b) | Ausência de fonte lida como não instalável |
| K-6 | Plataforma sem observação da sua arquitetura: `ARQUITETURA_DIVERGENTE`; cada plataforma lê a observação da sua arquitetura | Observação de x86_64 usada para arm64 |
| K-7 | Observação vencida ou futura, ou relógio sem instante UTC: `DATA_VENCIDA` | Observação com mais de 6 horas aceita |
| K-8 | Componente de linguagem, outra distribuição ou pacote que o índice não nomeia: `FORA_DA_FONTE` | `stdlib` do Go procurada no índice APK |
| K-9 | `FixedVersion` em lista ou inválida, ou versão oferecida inválida: `VERSAO_ILEGIVEL` | Lista "a, b" lida como uma versão |
| K-10 | Na (c), sem fonte de exceções: reprova, com `FONTE_INDISPONIVEL` | Ausência de fonte lida como exceção |
| K-11 | Exceção só de outra plataforma: reprova, com `ARQUITETURA_DIVERGENTE` | Exceção de amd64 aplicada a arm64 |
| K-12 | Exceção vencida no instante, ou ainda não vigente: reprova, com `DATA_VENCIDA` | Exceção aceita no instante do fim |
| K-13 | Exceção de outro ambiente, artefato, vulnerabilidade ou pacote: reprova, com `SEM_EXCECAO` | Exceção casada só pela vulnerabilidade |
| K-14 | Composição de DEV (`DecScanJudge()`, sem fonte): veredito igual ao da J2 em 144 combinações | Veredito que muda sem fonte |
| K-15 | Ordem de versões igual à do `go-apk-version` nos 728 vetores da biblioteca | Comparação por texto ou por números soltos |
| K-16 | Arquivo de exceções (D23): lido só com o mesmo ambiente, o esquema 1, as chaves exatas e instantes `Z`; qualquer outra forma é recusada por inteiro | Exceção de outro ambiente lida; documento parcial aceito |

Cada contraprova é um teste que falha se a regra for violada. Mutantes mínimos que a revisão pode exigir:
- trocar digest por tag;
- aceitar `PASSED` na ausência;
- ler a versão de uma constante;
- passar o token em `argv`;
- aceitar base sem `UpdatedAt`;
- aceitar identidade por regex;
- dispensar a SBOM de uma arquitetura;
- classificar falha de transporte do cosign como `FAILED`;
- declarar E5 sem preflight provado;
- arredondar o instante em vez de truncar;
- inferir a causa do texto do motivo;
- ler as versões antes do índice;
- dar `TOOL_ABSENT` com uma versão divergente lida;
- preencher o `digest` da base com o registro do workflow;
- omitir a tag de build da identidade;
- no incremento 3: ler a ausência de fonte como não instalável; usar a observação de outra arquitetura; aceitar observação vencida; procurar componente de linguagem no índice; aceitar lista de versões; aplicar exceção de outra plataforma, vencida ou fora da (c); mudar o efeito vigente; ler exceção de outro ambiente.

## 7. Mapa dos critérios de aceite (aceite parcial)

| Critério do Issue #25 | Cobertura | Seções |
| --- | --- | --- |
| 1. Identidade de assinatura (lista aceita só V2, emissor e workflow) | **Proposto neste incremento**, em DEV. Em HOM e recovery não é coberto (decisão D-1). O que dependeria da CL-15 está no §8.1 | §8.1 a §8.3, §6 (I-1 a I-3, A-1 a A-4) |
| 2. Versões de cosign, Trivy e da base no relatório do verificador | **Coberto** no conteúdo e na leitura (incremento 1, com o `UpdatedAt` obrigatório pela decisão D-5). **Proposto nesta parte** na forma: a seção `verifier` da CL-09, pelo canal de evidência (§4.3 a §4.6). Só um relatório real com `channel` `PROVIDED` comprova; `NOT_PROVIDED` não comprova | §4, §6 (V-1 a V-6, R-1 a R-8) |
| 3. Status fechado de "sem correção", "anunciada não instalável" e "exceção vigente" | **Proposto no incremento 3**, em DEV: uma classe fechada por achado e o efeito no veredito. O registro num relatório é a X-16, que a D23 mandou para a CL-09 e a KI-20 (§9.5). O efeito de `ANUNCIADA_NAO_INSTALAVEL` é o da D23 (§9.4) | §9, §6 (K-1 a K-16) |
| 4. Nenhum segredo em argumento, log ou arquivo (M3-11) | **Incremento 1** para o acesso ao registry e o scan; **proposto neste incremento** para assinatura, attestations e tokens por modo, em DEV. Em HOM e recovery fica PENDENTE. A prova real é a M3-11 (§5.4) | §5, §8.4, §8.5, §9bis, §6 (S, E, T, C, M) |
| 5. Revisão independente com PASS | **Por incremento**, no SHA exato. O revisor deste incremento é um Kiro Worker (decisão D-2). Não é dado por este documento | cabeçalho |

O aceite parcial é do owner. Este documento não declara aceite nem PASS.

## 8. Incremento 2 — identidade, attestations e tokens por modo (DEC-35)

### 8.1 Decisão, fontes e o que dependeria da CL-15

**A DEC-35 do owner** (#10, 6703600644, item 4) diz:
- Cosign keyless, com o OIDC do GitHub e o Sigstore público;
- no digest exato dos índices publicados;
- com o workflow, o emissor e a identidade do assinante exatos, sem coringa;
- com o SBOM SPDX e a provenance ligados ao candidato;
- com a versão da ferramenta registrada;
- e a promoção impedida quando o `TRUST` não concluir ou falhar.

Ela exclui Sigstore privado, chave estática de assinatura e identidade IAM nova. Uma permissão a mais no ECR é apresentada antes, com ação e recurso exatos.

**O workflow que assina é o `.github/workflows/sign-dev.yml` de `011df7c0`**, descrito aqui como fato (decisão D-3, #25 6732207165):
- assina por dispatch manual, só na ref `refs/heads/develop` (`.github/workflows/sign-dev.yml:72-86`);
- tem uma só unidade, a go1-26 (`.github/workflows/sign-dev.yml:24`), e o pino do cosign é `v3.1.3` (`.github/workflows/sign-dev.yml:52`);
- **no digest do índice:** assina e atesta o SPDX do índice e a provenance SLSA v0.2. A provenance é gerada por `pipeline/scripts/build_provenance.py` com o commit e o run do build;
- **no digest de cada manifesto por arquitetura:** atesta o SPDX daquela arquitetura (`.github/workflows/sign-dev.yml:314-331`);
- antes de qualquer entrada pública, confere que o artefato do build nomeia o digest despachado (`.github/workflows/sign-dev.yml:290-310`);
- relê a assinatura e as attestations com a mesma identidade (`.github/workflows/sign-dev.yml:354-370`).

**O que dependeria da CL-15 (#23), que continua aberta** (lição 1). Cada item abaixo é válido só para a go1-26 em DEV e fica PENDENTE para as demais unidades e ambientes:
1. **Quem assina e quando:** hoje é um workflow próprio, depois da publicação e sem rebuild. A CL-15 pode pôr a assinatura no build por unidade.
2. **A identidade aceita:** hoje é o arquivo `sign-dev.yml` na ref `refs/heads/develop`. Outra unidade, outro workflow ou outra ref de release mudam a lista do §8.2.
3. **O conjunto de attestations por unidade:** hoje são três SPDX (índice, amd64 e arm64) e uma provenance. Uma unidade com outras plataformas muda o conjunto.
4. **A origem do SBOM e da provenance:** hoje vêm do artefato do build e de `build_provenance.py`. A CL-15 pode fixar outra.

### 8.2 Identidade de assinatura aceita (critério 1)

1. **A lista aceita é fechada, só da V2, com um item:**
   - identidade (`--certificate-identity`, comparada por igualdade): `https://github.com/alric-corp/alric-containers-image-base-v2/.github/workflows/sign-dev.yml@refs/heads/develop`;
   - emissor (`--certificate-oidc-issuer`): `https://token.actions.githubusercontent.com`.

   Código: `composition.py:80-81`, `adapters/trust_policy.py:40` e `:192`. `--certificate-identity-regexp` nunca é usado (`adapters/trust_policy.py:12-15`).
2. **A lista vive no código,** como constante da composição (`composition.py:80-81`), validada na forma por `AcceptedSigner` (`adapters/trust_policy.py:44-47` e `:51-63`). Não vem de argumento, variável nem configuração da invocação. Mudá-la é mudança de código revisada.
3. **A comparação é exata.** Outra ref (por exemplo, uma tag), outro workflow, outro repositório ou outro emissor não são aceitos.
   - O certificado do Fulcio liga a identidade ao `job_workflow_ref` do token OIDC (§13, S8).
   - O workflow de assinatura recusa ref diferente de `refs/heads/develop` antes de assinar (`.github/workflows/sign-dev.yml:78-80`).
4. **O que não cobre:**
   - um workflow comprometido em `refs/heads/develop` assina de forma válida: identidade não é integridade do build;
   - a confiança no Fulcio, no Rekor e no CT log é a do trusted root público obtido pelo workflow (§9bis.1);
   - o conteúdo da provenance não é conferido contra o Release (§8.3).
5. **HOM e recovery: não coberto.** Pressupõe que a cópia por digest para HOM leve as assinaturas e os referrers, o que é uma lacuna da KI-27 (#42). A identidade aceita em HOM e na recovery (KI-29, #44) decide quando chegarem (decisão D-1).

### 8.3 Attestations SPDX e provenance

1. **O `TRUST` só é satisfeito com, nesta ordem e para a mesma identidade e o mesmo emissor:**
   1. a assinatura no digest do índice;
   2. a attestation `spdxjson` no digest do índice;
   3. a attestation `slsaprovenance` no digest do índice;
   4. a attestation `spdxjson` no digest de **cada** manifesto por arquitetura.

   Código: `adapters/trust_policy.py:42-43` e `:117-148`.
2. **Os digests por arquitetura são uma entrada declarada.** O `IndexObservation` da porta traz as plataformas, mas não os digests dos manifestos (`adapters/verifier.py:305-312`). Por isso eles vêm de um resolvedor injetado (`adapters/trust_policy.py:84-89` e `:150-177`), ligado na composição à leitura do índice por digest (`composition.py:589`).
3. **"Não verificado" é `FAILED`:** ausência ou invalidez de qualquer item do item 1, concluída pelo cosign (§8.4).
4. **"Não concluído" é `Indeterminate`:** resolvedor ausente, com falha ou com resposta inválida, inclusive sem nenhuma plataforma (§8.4).
5. **O que não cobre:** a attestation prova quem assinou o predicado e a que digest ele se liga, não o conteúdo do predicado.
   - O SBOM não é conferido contra a imagem.
   - O commit e o run da provenance não são conferidos contra o Release.
   - Os dois ficam fora deste incremento e não são pressupostos.

### 8.4 Classificação do `TRUST`

| Situação | Resultado | Por quê |
| --- | --- | --- |
| O cosign rodou até o fim, com as provas exigidas (§5.3), sobre entradas presentes (trusted root, view do subject), e saiu com código diferente de zero | `FAILED` (não verificado), com o `detail` fixo do verificador | A verificação concluiu e não foi satisfeita. Offline, sem bundle válido o cosign falha com erro próprio (§13, S1) |
| Falha de transporte: tempo esgotado, ferramenta indisponível, prova não declarada, isolamento não provado | `Indeterminate` | Nada foi verificado (§2.3) |
| Conclusão do cosign sem `isolated_untouched` ou sem `registry_contact_confined` | `Indeterminate`, mesmo com saída zero | Garantia não comprovada (L-20; §5.3, E-6) |
| Trusted root, resolvedor de view, view do subject ou resolvedor de digests por arquitetura ausente ou inválido | `Indeterminate` | Entrada da verificação ausente; nada foi verificado |
| Resposta do transporte de outro tipo | `Indeterminate` | §2.3 |
| Assinatura e as quatro attestations verificadas | `PASSED` | §8.3 |

**Mecanismo exigido.** As execuções do cosign no `TRUST` passam pelas mesmas conferências de antes e de depois das execuções do adaptador (`adapters/verifier.py:817-858`): as provas declaradas antes, e `isolated_untouched` e E5 na conclusão.

**Divergências X-1, X-2 e X-5 (§12).** No código de `011df7c0`, o `TrustCheck` faz duas coisas que este texto proíbe:
- converte toda falha de transporte, resposta inválida e entrada ausente em "não satisfeito", que o adaptador transforma em `FAILED` (`adapters/trust_policy.py:162-177`, `:197` e `:208-233`; `adapters/verifier.py:762-764` e `:931-934`);
- não confere as provas na conclusão (`adapters/trust_policy.py:222-233`).

Vence este texto. A convergência é da parte 2 da KI-20. Hoje, uma falha de ferramenta no `TRUST` dá `FAILED` em vez de `Indeterminate`: a unidade é recusada sem escrita (`lifecycle/usecases.py:524-539`), mas com a classificação errada.

**O que a regra não cobre.** O cosign v3.1.3 não documenta códigos de saída distintos para "assinatura inválida" e "erro interno sobre entradas válidas", e este texto não depende disso. Um erro interno do cosign sobre entradas válidas e presentes fica `FAILED`, que é fail-closed.

### 8.5 Tokens por modo desta verificação

| Modo | Credencial | Canal | Onde existe e quem descarta | O que não cobre | Estado |
| --- | --- | --- | --- | --- | --- |
| Testes offline | Nenhuma real | Dublês identificados, que supõem as provas | — | Dublês não provam E1 nem E5 | Implementado |
| DEV, opção B, processo de cosign e Trivy (decisão D-1) | **Nenhuma** | — | — (`adapters/verifier.py:773-774`; `adapters/trust_policy.py:217-219`) | §9bis.3 | Implementado |
| DEV, opção B, pré-busca (workflow, fora do verificador) | Sessão OIDC da role do workflow | Arquivo de token de web identity no runner, usado pelo SDK da AWS; URLs pré-assinadas de camadas | O passo apaga o arquivo do token no fim (`.github/workflows/promote-dev.yml:857-913`) | Em falha, o token não é apagado (achado ARG-CP-P3-02 do Argon). O trato dessa credencial **não é coberto por este contrato** | Implementado no workflow |
| DEV sem o diretório de layouts | — | — | O driver não declara prova, e nenhuma execução começa (`drivers/verifier_tools.py:298-300`) | — | Implementado (fail-closed) |
| Execução que receba segredo (credenciais AWS no ambiente do filho, canal do incremento 1) | Sessão AWS temporária | Ambiente do filho | O canal existe no código (`adapters/verifier.py:810-815` e `:937-956`), mas uma execução assim é **recusada** antes de começar (§5.2, regra 3; decisão D-1) | — | **Não implementado como modo de execução** (decisão D-9) |
| Attestations pela API do GitHub | Token do GitHub | — | — | A DEC-35 verifica attestations como referrers OCI no ECR | **Não implementado** (decisão D-9) |
| ECR por entrada padrão | Token do registry | Entrada padrão | A entrada padrão é `DEVNULL` (`drivers/verifier_tools.py:338`) | — | **Não implementado** (decisão D-9) |
| Raiz TUF / trusted root | Nenhuma | Arquivo lido pelo cosign com `--trusted-root` (`adapters/trust_policy.py:198`) | Obtido pelo workflow fora do confinamento, com `--with-default-services`, conferido (CA, tlog e ctlog presentes) e com SHA-256 registrado (`.github/workflows/promote-dev.yml:749-772`) | Confia no TUF público no instante da obtenção (§13, S3 e S4) | Implementado |
| HOM e recovery | — | — | — | Não coberto | **PENDENTE** (decisão D-1) |

**A assinatura (`sign-dev.yml`), como fato e fora da L-20** (decisão D-8):
- o token OIDC do GitHub vai ao Fulcio (`.github/workflows/sign-dev.yml:59-61`);
- o cosign autentica no ECR pelo auxiliar `ecr-login` embutido, ativado com `--k8s-keychain`, com `AWS_ECR_DISABLE_CACHE=true` e um `DOCKER_CONFIG` novo e vazio (`.github/workflows/sign-dev.yml:245-266` e `:314-334`; §13, S5 e S6);
- a sonda dos referrers pede um token do registry (`.github/workflows/sign-dev.yml:207`).

### 8.6 O que a assinatura torna público

Pelos fatos do §13:
- **o certificado do Fulcio,** com extensões que dão o repositório, o workflow de assinatura e a sua ref, o commit, o evento e a URI do run (S8);
- **as entradas no Rekor e no CT log.** No tipo `dsse`, o Rekor guarda só os hashes do payload e do envelope, as assinaturas e o material de verificação, e indexa os digests dos subjects para busca (S7). O SBOM e a provenance não ficam públicos no Rekor.

## 9. Incremento 3 — classes dos achados e tratamento do `SCAN` (DEC-23, só DEV)

> **Proposto neste incremento** (#111, designação 6999672511, sob a D12 6999671185). Substitui o §9 escrito na J2, que a decisão D-4 deixou não revisado até aqui. PASS não é aceite. A parte de política foi decidida pela D23, e a integração vem depois do PASS do Kiro Worker e do fim da janela do piloto python3-13 (D12 e D23). As referências a código deste §9 são do commit `79872ae23d6c01f443ab26e2073d68c8067769cf` (base); o código novo é citado pelo nome.

### 9.1 Decisão, alcance e o que este incremento não decide

**A DEC-23 do Owner, só para DEV** (#10, 6703600644, item 4 da mensagem), sem alteração:
- vulnerabilidade corrigível CRITICAL ou HIGH: `FAILED`;
- segredo confirmado: `FAILED`;
- MEDIUM e LOW: registrados, sem reprovar por severidade neste recorte;
- vulnerabilidades sem correção: registradas explicitamente, sem declarar ausência de CVEs;
- scanner sem conclusão, resultado ilegível, origem ou digest incompatível e metadado obrigatório ausente: nunca `PASSED`. Isso é decidido no verificador, antes do juízo (§2.3 e §4).

**Onde vive.** O juízo é o `ScanJudge` injetado no verificador, `adapters/scan_policy.DecScanJudge`. A composição de DEV o monta sem argumento (`adapters/dev_verifier.py:53`): sem fonte de instalabilidade, sem exceção e sem relógio.

**Segredo confirmado** (premissa da J2, mantida): é todo achado de `Results[].Secrets` do Trivy pinado, depois das regras embutidas dele. A Fábrica não rejulga o achado e nunca lê `Match` nem `Code`. O scan usa `--scanners vuln,secret`.

**Decidido pelo Owner na [D23](https://github.com/alric-corp/alric-containers-image-base-v2/issues/111#issuecomment-7011386740)**, sobre a Pergunta 7007474157, com as recomendações da sessão 6:
1. **MAP-01:** opção (a). A observação de instalabilidade é produzida numa fatia da KI-20 (#35), depois do #18 e do #211. Até lá, a composição de DEV não injeta observação.
2. **Efeito de `ANUNCIADA_NAO_INSTALAVEL`:** opção (c), `REPROVA_SALVO_EXCECAO` (§9.4).
3. **Exceções:** em `policies/scan-exceptions/<ambiente>.json`, registradas pelo Conductor a partir de OWNER_DECISION, só para `ANUNCIADA_NAO_INSTALAVEL` (§9.3).
4. **Tempo:** a observação vale por 6 horas, e uma exceção dura no máximo 30 dias.
5. **X-16:** opção (a), uma seção de scan no relatório, com contagem por classe (§9.5).
6. **Componentes de linguagem:** ficam como no §9.6. O mapeamento do achado de linguagem para o APK dono pelo SBOM entra no escopo do #215.

A integração do #111 vem depois do PASS do Kiro Worker e do fim da janela do piloto (D23).

**Continuam fora:** VEX, `--ignore-unfixed`, HOM, produção e recovery, e a adoção da política da V1.

### 9.2 As classes fechadas

Toda vulnerabilidade de todo relatório recebe exatamente uma classe (`FindingClass`). O segredo não é classificado: ele sempre reprova.

| Classe | Condição | Termo da DEC-23 |
| --- | --- | --- |
| `SEM_CORRECAO` | O Trivy não traz `FixedVersion` | "sem correção" |
| `ANUNCIADA_INSTALAVEL` | Há `FixedVersion`, e a observação vigente da mesma arquitetura oferece o pacote numa versão igual ou maior | "corrigível" |
| `ANUNCIADA_NAO_INSTALAVEL` | Há `FixedVersion`, e a observação vigente da mesma arquitetura não oferece versão igual ou maior | "anunciada não instalável" |
| `ANUNCIADA_SEM_PROVA` | Há `FixedVersion`, e a instalabilidade não foi provada, por uma das lacunas do §9.3 | "corrigível", como julgado desde a J2 |
| `EXCECAO_VIGENTE` | Só na alternativa (c): uma `ANUNCIADA_NAO_INSTALAVEL` CRITICAL ou HIGH coberta por exceção do Owner em vigor | "exceção vigente" |

`Status` é registrado, mas a classe depende de `FixedVersion`, como na J2.

### 9.3 Como cada classe é detectada: fonte, data e arquitetura

| Classe | Fonte | Data | Arquitetura |
| --- | --- | --- | --- |
| `SEM_CORRECAO` | O relatório do Trivy pinado sobre a base identificada, com versão e `UpdatedAt` (§4.2, decisão D-5) | O `UpdatedAt` da base, registrado (§4) | A plataforma do relatório, que o verificador confere contra o `ImageConfig` antes do juízo |
| `ANUNCIADA_*` | Uma `InstallabilityObservation` por arquitetura: o índice de pacotes, com origem, distribuição, arquitetura APK, instante, SHA-256 do arquivo e as versões de cada pacote. Ela é injetada; o juízo não lê rede nem arquivo | O instante da observação vale se `0 ≤ agora − observado ≤ 6 horas` (D23) | A arquitetura APK da plataforma: `linux/amd64` dá `x86_64`, e `linux/arm64` ou `linux/arm64/v8` dá `aarch64` |
| `EXCECAO_VIGENTE` | Um `ScanException` do Owner, lido de `policies/scan-exceptions/<ambiente>.json` (D23): ambiente, artefato, plataforma, vulnerabilidade, pacote, início, fim e o id do OWNER_DECISION. Só é lido na alternativa (c) | `início ≤ agora < fim`, com no máximo 30 dias entre os dois (D23) | A plataforma da exceção é igual à do relatório |

**Ausências na fonte do `SEM_CORRECAO`.** Já estavam cobertas e não mudam: base não identificada dá `Indeterminate` (V-3), e relatório de outra plataforma dá `Indeterminate` (§2.3). Com o Trivy 0.76.2, um pacote do sistema do Wolfi nunca dá `SEM_CORRECAO`, porque o detector só lê advisories corrigidas (§13, T7). A classe aparece em componentes de linguagem.

**Instalabilidade, por achado com `FixedVersion`.** As lacunas são conferidas nesta ordem (`InstallabilityGap`), e a primeira que valer decide:
1. `FONTE_INDISPONIVEL`: nenhuma observação foi injetada.
2. `ARQUITETURA_DIVERGENTE`: a plataforma não tem arquitetura APK, ou não há observação da arquitetura dela, mesmo havendo de outra.
3. `DATA_VENCIDA`: a observação está fora da janela, vencida ou futura, ou o relógio não deu um instante UTC.
4. `FORA_DA_FONTE`: o achado não é pacote do sistema da distribuição observada (`Class` diferente de `os-pkgs`, ou `Type` diferente da distribuição), ou o índice não nomeia o pacote.
5. `VERSAO_ILEGIVEL`: a `FixedVersion` ou uma versão oferecida não é uma versão APK única e válida. Uma lista do tipo "1.25.13, 1.26.6" também conta como ilegível.

Sem lacuna, a classe sai da comparação de versões: `ANUNCIADA_INSTALAVEL` se alguma versão oferecida for igual ou maior que a `FixedVersion`, e `ANUNCIADA_NAO_INSTALAVEL` se nenhuma for. A ordem é a do `go-apk-version`, a mesma com que o Trivy pinado decidiu reportar o achado (§13, T8). O nome comparado é o `PkgName` do achado. No Wolfi, um subpacote tem a versão da origem.

**Exceção, na alternativa (c), por achado `ANUNCIADA_NAO_INSTALAVEL` CRITICAL ou HIGH.** As lacunas (`ExceptionGap`) são:
- `FONTE_INDISPONIVEL`: nenhuma exceção foi injetada;
- `SEM_EXCECAO`: nenhuma exceção é do mesmo ambiente, artefato, vulnerabilidade e pacote;
- `ARQUITETURA_DIVERGENTE`: só há exceção de outra plataforma;
- `DATA_VENCIDA`: nenhuma está em vigor no instante.

Com mais de uma em vigor, vale a de menor id de decisão.

**O arquivo de exceções** (D23, item 3) é `policies/scan-exceptions/<ambiente>.json`. O Conductor o escreve a partir de um OWNER_DECISION. A forma é `{"schema": 1, "environment": "<ambiente>", "exceptions": [...]}`, e cada exceção tem exatamente `artifact`, `platform`, `vulnerability_id`, `package`, `valid_from`, `valid_until` e `decision`. Os instantes são escritos `AAAA-MM-DDThh:mm:ssZ`, e `decision` é o id do comentário. O leitor é `scan_exceptions_from_document`, que é puro.
- Um documento de outro ambiente (lição 8), de outro esquema, com chave a mais ou a menos, ou com exceção inválida é recusado por inteiro.
- Quem liga o arquivo trata a recusa como `FONTE_INDISPONIVEL`: nenhuma exceção é lida, e nada relaxa.
- A ligação do arquivo na composição de DEV ainda não existe. Ela vem com a fatia da KI-20 da MAP-01, e até lá vale `FONTE_INDISPONIVEL`.

**O instante** é um por chamada, lido do relógio injetado (CL-08). Só é lido quando há uma fonte. O juízo continua puro: sem I/O, e sem ler o relógio do sistema.

### 9.4 Efeito no veredito de `SCAN` da promoção (DEV)

| Classe | CRITICAL ou HIGH | MEDIUM, LOW e outras |
| --- | --- | --- |
| `ANUNCIADA_INSTALAVEL` | Reprova (DEC-23) | Registra |
| `ANUNCIADA_SEM_PROVA` | Reprova (DEC-23, como julgado desde a J2) | Registra |
| `SEM_CORRECAO` | Registra (DEC-23) | Registra |
| `ANUNCIADA_NAO_INSTALAVEL` | Reprova, salvo exceção vigente (D23: (c) `REPROVA_SALVO_EXCECAO`). As outras alternativas eram (a) `REPROVA`; (b) `REGISTRA`; (c) `REPROVA_SALVO_EXCECAO` | Registra |
| `EXCECAO_VIGENTE` | Registra (só existe na (c)) | — |

Segredo confirmado reprova. Uma tupla de scans vazia ou de outro tipo não satisfaz.

**Em vigor em DEV: (c) `REPROVA_SALVO_EXCECAO`** (`NOT_INSTALLABLE_EFFECT_IN_FORCE`), pela D23. Mudar exige mudança de código revista, e a composição de DEV nunca passa outro valor.

**Como cada alternativa funciona** (lição 1; o código conserva as três):
- **(a)** A classe muda só o texto. O veredito é o da J2.
- **(b)** A `ANUNCIADA_NAO_INSTALAVEL` passa a ser registrada como a `SEM_CORRECAO`.
- **(c)**, a vigente: ela reprova, salvo exceção em vigor. Uma exceção passada com (a) ou (b) é recusada na montagem, e nunca ignorada em silêncio. Sem fonte de exceções, a (c) reprova como a (a).

**Princípio.** Evidência ausente, vencida, de outra arquitetura ou ilegível só remove um relaxamento. Ela nunca reprova um scan que passaria sem ela e nunca encerra a chamada. Nada é `PASSED` por ausência.

**Hoje em DEV**, sem fonte, todo achado com `FixedVersion` é `ANUNCIADA_SEM_PROVA` com `FONTE_INDISPONIVEL`. Assim, o veredito é o da J2 para qualquer relatório; o teste K-14 prova isso em 144 combinações.

### 9.5 Onde a classe é registrada

O detalhe do juízo traz:
- as contagens por severidade e por classe, sempre com as cinco classes;
- o efeito em vigor;
- cada achado que reprova, com a classe e a lacuna.

**Divergência X-16 (§12).** O verificador não reproduz o detalhe do juízo. O `GateResult` de um `SCAN` `FAILED` leva o texto fixo `NOT_ACCEPTED` (`adapters/verifier.py:1027-1030`), e o `VerifierRecord` não guarda achados. Por isso, o "registrar explicitamente" da DEC-23 não chega a nenhum relatório desde a J2, e as classes deste incremento também não. A D23 escolheu a opção (a): uma seção de scan no relatório, com contagem por classe, pela CL-09 (forma do relatório) e pela KI-20. Fica para esse item, não para este incremento.

### 9.6 O que não cobre

- **Componentes de linguagem** (`stdlib` do Go, nuget e npm embutido): o pacote APK dono não está no relatório. Eles ficam `ANUNCIADA_SEM_PROVA` com `FORA_DA_FONTE` e reprovam em qualquer alternativa. É o caso da go1-25-dev (§9.7). O mapeamento pelo SBOM não é feito aqui: pela D23, ele entra no escopo do #215.
- **A observação em si:** autenticidade (assinatura do índice), completude e retenção. Isso é dever de quem a produz (NOVO-11).
- **Tempo** (lição 6): uma correção publicada depois da observação e antes do juízo não é vista. A janela de 6 horas limita esse intervalo.
- **Nome:** um pacote renomeado na versão corrigida aparece como `ANUNCIADA_NAO_INSTALAVEL`. Isso só relaxa na (b) e na (c).
- **Ordem:** a ordem de versões é a do `go-apk-version` (a do Trivy), não a do `apk-tools`.
- **HOM, produção e recovery:** não coberto.

### 9.7 Casos reais de 2026-11-19 (reprodução)

Os achados vêm do Trivy 0.76.2 da reavaliação D7 (#209). O índice do Wolfi é o das 03:42Z, nas duas arquiteturas. Fixtures e SHA-256 estão em `tests/fixtures/scan_policy/PROCEDENCIA.md`.

| Unidade | Achado | Índice | Classe | (a) | (b) | (c) |
| --- | --- | --- | --- | --- | --- | --- |
| dotnet10 | HIGH CVE-2026-114149, `dotnet-10` 10.0.114-r1, corrigido em 10.0.115-r0, `os-pkgs`/`wolfi`, nas duas plataformas | Último `dotnet-10` oferecido: 10.0.114-r1, em x86_64 e aarch64 | `ANUNCIADA_NAO_INSTALAVEL` | `FAILED` | `PASSED` | `FAILED`; `PASSED` só com exceção nas duas plataformas |
| go1-25-dev | 12 HIGH na `stdlib` 1.25.12, `lang-pkgs`/`gobinary`, com listas de versões corrigidas | — | `ANUNCIADA_SEM_PROVA`, `FORA_DA_FONTE` | `FAILED` | `FAILED` | `FAILED` |
| nodejs22 | Achado sintético: `nodejs-22` corrigido em 22.23.5-r0, a versão que o Owner citou | Último `nodejs-22` oferecido: 22.23.2-r1 | `ANUNCIADA_NAO_INSTALAVEL` | `FAILED` | `PASSED` | Como na dotnet10 |

## 9bis. Confinamento E5/E1 — opção B, regra do verificador em DEV (decisão D-1)

**A decisão.** O owner escolheu a opção B em 2026-11-07 (#10, 6706700756) e fixou o alcance em 2026-11-08 (decisão D-1, #25 6729727988):
- a opção B é a regra do verificador **em DEV**;
- HOM e recovery decidem quando chegarem;
- uma execução que receba segredo continua recusada.

As alternativas A (namespace com proxy de allowlist) e C (`bwrap`) **não foram escolhidas para DEV**.

### 9bis.1 Mecanismo

1. **Pré-busca por digest, no mesmo run e antes da verificação.**
   - O passo do workflow (`.github/workflows/promote-dev.yml:857-913`) lê do ECR, pela API assinada (`BatchGetImage`, `ListImageReferrers` e `GetDownloadUrlForLayer`, §13), o índice, os manifestos por plataforma, as suas camadas e os referrers de assinatura e attestation do índice e de cada manifesto.
   - Cada objeto é provado (`sha256(bytes) == digest`) antes de entrar no layout OCI local, e cada referrer é provado a apontar de volta ao seu subject (`pipeline/scripts/prefetch_candidate.py:25-33`, `:71-97` e `:131-152`).
   - O artefato do build **não** é a fonte.
   - Lista vazia de referrers não é erro da pré-busca: é o `TRUST` que mantém não verificado um subject sem assinatura.
2. **Banco do Trivy e trusted root, antes e fora do confinamento,** com origem e hash registrados (`.github/workflows/promote-dev.yml:697-772`):
   - o banco vem de `ghcr.io/aquasecurity/trivy-db:2`, explícito;
   - o trusted root vem de `cosign trusted-root create --with-default-services` (§13, S3 e T2).
3. **Ferramenta sem rede e sem credencial.**
   - Cosign e Trivy rodam num namespace de rede criado como root e baixado ao uid do runner: `sudo unshare --net -- setpriv` (`drivers/verifier_tools.py:109-121` e `:124-145`).
   - Um preflight exige saída zero, tabela de rotas vazia, só `lo` e uid diferente de 0 (`drivers/verifier_tools.py:187-233`). O workflow faz a mesma prova antes (`.github/workflows/promote-dev.yml:775-799`).
   - Nenhum processo do verificador recebe credencial (`adapters/verifier.py:773-774`; `adapters/trust_policy.py:217-219`).
4. **Entradas locais por view.**
   - O scan lê, com `trivy image --input`, uma view de **uma só plataforma**, num caminho sem `:` (`adapters/verifier.py:794-808` e `:959-978`; `composition.py:625-632` e `:693-723`). O Trivy 0.72.0 corta o caminho e lê só o primeiro manifesto (§13, T3).
   - O `TRUST` lê, com `cosign verify --local-image --trusted-root`, uma view **por subject**, cujo índice nomeia o subject com a anotação `kind=dev.cosignproject.cosign/image` (`adapters/trust_policy.py:179-216`; `composition.py:634-649` e `:726-754`; §13, S1).
5. **Ligação na composição.**
   - A opção B liga-se só quando o diretório de layouts pré-buscados existe (`composition.py:600-623`).
   - Sem ele, não há confinamento nem layout: o driver não declara prova, nenhuma execução começa, e o resultado é `Indeterminate` (`drivers/verifier_tools.py:298-300`).
6. **Provas.**
   - Com o confinamento, o driver declara a E5 (`drivers/verifier_tools.py:287-301`) e a reporta na conclusão quando o preflight a provou (`drivers/verifier_tools.py:351-357`).
   - A E1 é verdadeira porque não há segredo. Uma execução que carregasse segredo não é admitida, porque um confinamento de rede não prova a E1 de uma credencial retida (§5.2, regra 3).

### 9bis.2 Regras

1. **A E5 só é declarada quando o confinamento foi provado** pelo preflight, antes da execução.
   - **Divergência X-3:** o código declara a E5 com o confinamento apenas presente (`drivers/verifier_tools.py:298-301`), e a composição passa o resultado do preflight mesmo sem prova (`composition.py:623`). Vence este texto, pela decisão do owner de 2026-11-04 (#35, 6638955271: nenhuma execução começa sem as provas exigidas declaradas antes) e pela L-20 (falha segura).
   - **No código atual,** uma conclusão sem E5 é `Indeterminate` (`adapters/verifier.py:850-852`), e as leituras de versão precedem qualquer gate (`adapters/verifier.py:730-731` e `:750-753`). Logo, sem preflight provado, nenhum gate conclui. Mas um processo chega a rodar.
   - **Com a ordem do §4.4 (decisão D-P3),** a ausência confirmada e o digest divergente concluem `FAILED` sem nenhum processo. Os gates que dependem de ferramenta continuam sem concluir.
2. **Todo byte que a ferramenta lê vem da pré-busca provada por digest.** A view só referencia os blobs pré-buscados por link simbólico e não copia bytes (`composition.py:757-769`).
3. **Ausência de entrada nunca dá `PASSED`.** Diretório de layouts, view, layout do subject, trusted root ou banco ausente dá `Indeterminate` (§8.4).
4. **As views locais que o verificador grava durante o `verify` não contam como efeito do §2.2, item 5** (decisão do owner, #25 6732206859), desde que cumpram as três condições:
   1. **Área própria:** ficam na área temporária do próprio verificador, fora do layout pré-buscado e de qualquer área de outra etapa;
   2. **Sem segredo:** contêm só o `index.json`, o `oci-layout` e o link para os blobs pré-buscados, nunca credencial, token ou outro segredo (§5.2, regra 3);
   3. **Apagadas no fim:** o próprio verificador as remove quando termina de usá-las, no mais tardar ao fim da invocação, também quando a chamada falha.
   - Fora das três condições, vale o §2.2, item 5: a escrita da view é efeito, e a verificação deixa de ser só leitura.
   - A CL-09 em `879b339` não define "efeito": a barreira não cobre efeitos do backend durante a chamada e remete a este item (CL-09 §9.9, item 6). A escrita das views não toca registros, `stable` nem registry, que são o objeto da garantia de zero escrita da CL-09.
   - **Divergência X-15:** no código de `011df7c0`, só a segunda condição vale. As views ficam sob o diretório de layouts que o workflow cria para a pré-busca (`composition.py:630-631` e `:647-648`; `.github/workflows/promote-dev.yml:716-720`), e nada as remove (`composition.py:757-769`). Vence este texto (§12).
   - **Não cobre:** o término abrupto do processo, que deixa as views para trás; e o que outro processo do runner faça na área durante a chamada.

### 9bis.3 O que o mecanismo não cobre

- Uma ferramenta com capability que crie interface ou rota no namespace. As ferramentas pinadas rodam como o uid do runner (`drivers/verifier_tools.py:139-144`).
- Um descendente que sobreviva à ferramenta.
- O host que serviu as camadas **na pré-busca**, que é um passo separado, com credencial e fora do processo confinado.
- A confiança na origem do banco do Trivy e do TUF público no instante da obtenção.
- A implementação de `unshare` e do kernel.
- **Tempo** (lição 6). Os blobs são provados na pré-busca e não são provados de novo na verificação. Uma alteração do layout no runner entre a pré-busca e a execução, no mesmo job, não é detectada pelo verificador. Que o cosign e o Trivy re-hashem o que leem do layout **não foi confirmado** (§13).
- O trato da credencial da pré-busca (§8.5).

### 9bis.4 HOM e recovery: requisitos para qualquer alternativa (lição 1)

O mecanismo em HOM e na recovery decide quando chegarem (decisão D-1). Qualquer alternativa escolhida, seja a B, a A, a C ou outra, terá de:
1. provar a E5 antes de **toda** execução, inclusive as leituras de versão;
2. recusar a execução com segredo, ou provar a E1 por confinamento de sistema de arquivos;
   - a A sozinha não prova a E1;
   - a C (`tmpfs` e binds só de leitura) é a alternativa conhecida que provaria a E1 com segredo, a reproduzir;
3. cumprir as seis evidências do §5.3 e a classificação do §8.4;
4. nomear o que não cobre;
5. dizer a qual ambiente cada leitura se liga e como isso é verificado (lição 8).

A P-3 e a P-4 (§5.2, regra 7) reaparecem em qualquer alternativa em que a ferramenta fale com o registry.

## 10. Decisões e pendências do owner

| Id | Pendência | Estado |
| --- | --- | --- |
| P-1 | Consulta à quarentena pelo verificador (§3.4) | **DECIDIDA: A** (#25, 6610353493) |
| P-2 | Forma de entrega do registro de versões no relatório (§4.3) | **DECIDIDA: forma 1** (#25, 6613019891), na seção `verifier` da CL-09 em `879b339` (§4.3 a §4.6) |
| P-3 | Permissão ECR adicional para o verificador e token do registry no scan (§5.2, regra 7) | Em DEV, **não se aplica ao verificador** (opção B, decisão D-1). Em HOM e recovery, **PENDENTE** |
| P-4 | Canal do segredo por ferramenta e por modo (§5.2, regra 2) | Em DEV, **não se aplica** (nenhum segredo; execução com segredo recusada). Em HOM e recovery, **PENDENTE** |
| P-5 | DEC-35 (identidade, attestations, tokens) | **DECIDIDA** (#10, 6703600644). O incremento 2 é esta republicação, em revisão. O que dependeria da CL-15 (#23), aberta, está no §8.1 |
| P-6 | DEC-23 (classificação e política de scan) | **DECIDIDA só para DEV** (#10, 6703600644). O incremento 3 é o §9, proposto neste commit (#111) |
| P-7 | MAP-01 | **DECIDIDA: (a)** pela D23 (#111, 7011386740): a fatia NOVO-11 entra na KI-20 (#35), depois do #18 e do #211 |
| P-8 | Efeito de `ANUNCIADA_NAO_INSTALAVEL` CRITICAL ou HIGH (§9.4) | **DECIDIDO: (c)**, reprova salvo exceção vigente (D23) |
| P-9 | Exceções: fonte, formato, cobertura e quem registra (§9.3) | **DECIDIDO** (D23): `policies/scan-exceptions/<ambiente>.json`, registradas pelo Conductor a partir de OWNER_DECISION, só para `ANUNCIADA_NAO_INSTALAVEL`. A ligação na composição vem com a fatia da KI-20 |
| P-10 | Idade máxima da observação (6 horas) e vigência máxima de uma exceção (30 dias) | **DECIDIDO** (D23) |
| L-20 | Leitura da regra 3 do §5 | **DECIDIDA: leitura estrita** (#25, 6614952482 e 6620568022). É regra do `ArtifactVerifier`, não da assinatura (decisão D-8) |
| E5/E1 | Mecanismo de confinamento | **DECIDIDO para DEV: opção B** (#10, 6706700756; decisão D-1). HOM e recovery **PENDENTES** |
| D-5 | `UpdatedAt` da base | **DECIDIDO: obrigatório** para `SCAN` `PASSED` (#25, 6729727988) |
| D-9 | Modos de token não implementados | **DECIDIDO:** ficam no contrato, marcados como tal (§8.5) |
| D-P1 | Instantes da base no relatório | **DECIDIDO:** truncados para microssegundos, em UTC (§4.3). #17, 6731215783 |
| D-P2 | Causa das situações ambíguas | **DECIDIDO:** `INFRASTRUCTURE` (§4.4). #17, 6731215783 |
| D-P3 | Ordem entre ausência e versões | **DECIDIDO:** a ausência da imagem antes das versões, com o índice lido primeiro, e o mesmo para o digest divergente (§4.4). #17, 6731215783 e 6732206239 |
| Efeito local | Escrita das views durante o `verify` (§9bis.2, item 4) | **DECIDIDO:** não conta como efeito com as três condições: área temporária própria, sem segredo e apagadas no fim (#25, 6732206859) |
| D-5 na barreira | Conferência do `UpdatedAt` pela barreira da CL-09 (§4.6) | **DECIDIDO:** emenda da CL-09 no pedido de acompanhamento dela, junto com o "verificador ausente" (#25, 6732206859). Até lá, **depende da CL-09 emendada** |
| C-6 (d) | Precedência entre as duas ferramentas (§4.4, item 5) | **DECIDIDO:** a C-6 (d) da CL-09 vale para as duas (#25, 6732206859) |
| X-11 e X-14 | Destino da convergência do código (§12) | **DECIDIDO:** #64, com a sessão A (#25, 6732206859; #64, 6732205940) |
| X-15 | Destino da convergência das views (§12) | **PENDENTE** |
| X-16 | Destino do registro das classes e do detalhe do juízo num relatório (§9.5) | **DECIDIDO: (a)** (D23), uma seção de scan no relatório com contagem por classe, pela CL-09 e pela KI-20 |

## 11. Referências

- **Porta e modelo:** `src/distroless_factory/lifecycle/ports.py` (`ArtifactVerifier`) e `src/distroless_factory/lifecycle/model.py` (`Gate`, `GateStatus`, `GateResult`, `ImageCandidate`), na base.
- **Implementação citada,** em `011df7c0`:
  - `src/distroless_factory/adapters/verifier.py`;
  - `src/distroless_factory/adapters/trust_policy.py`;
  - `src/distroless_factory/adapters/dev_verifier.py`;
  - `src/distroless_factory/drivers/verifier_tools.py`;
  - `src/distroless_factory/composition.py`;
  - `src/distroless_factory/lifecycle/usecases.py`;
  - `pipeline/scripts/prefetch_candidate.py`;
  - `.github/workflows/promote-dev.yml`;
  - `.github/workflows/sign-dev.yml`.
- **Outros contratos:**
  - [CL-05](contrato-casos-de-uso-cl-05.md) §5.2 e §6;
  - [CL-08](contrato-politicas-relogio-cl-08.md) §7 e §15;
  - [CL-09](contrato-composicao-cli-cl-09.md) §1, §4 e §9, em `879b339` (#17): §9.4, §9.8, §9.9 e §9.10;
  - [CL-10](contrato-ambiente-aws-cl-10.md) (permissões ECR);
  - [CL-13](contrato-registry-ecr-cl-13.md) §1.3.
- [Catálogo de cenários de falha](catalogo-cenarios-falha.md): LC-18 e LC-38.
- [Roadmap](roadmap-v2.md): M1-07, M2-04, M3-11, M4-11.
- Issue #25 (CL-14): D-R1 de 2026-10-31 e as decisões listadas no §10. Issue #35 (KI-20) e #64 (parte 2 da KI-20). Issue #17 (CO-07, CL-09).
- **Linhas citadas pelo incremento 1,** hoje integradas à base: a linha `64fe48767815449bc79a4f120b5c1ae1c0ce80ff`; a emenda G-2 `dca601c2f78183c4fae6f88fc4aa267f8083597d`; a CL-18 `0edced1d6287ffbd79c292dede2941f2ba6cc564`; a CL-17 `81eb9645474fbcee74c6669c4ad5e19279035c35`; a G-1 `a84519d674b5dd592161dcf0c1332768abf70150`.

## 12. Divergências entre este texto e o código de `011df7c0`

Pela instrução do owner, onde o código e o texto divergem, este quadro diz qual vence e por qual decisão. A convergência do código é da parte 2 da KI-20 (#64), com pedido próprio. Nada aqui altera código.

| Id | Regra deste texto | Código em `011df7c0` | Vence | Decisão |
| --- | --- | --- | --- | --- |
| X-1 | Falha de transporte do cosign no `TRUST` é `Indeterminate` (§8.4) | Convertida em "não satisfeito" e depois em `FAILED` (`adapters/trust_policy.py:217-233`; `adapters/verifier.py:762-764` e `:931-934`) | Texto | CL-14 §2.3 (incremento 1 aceito); L-20 (6620568022: "classificação apropriada de INDETERMINATE"); #35 6638955271 |
| X-2 | As execuções do cosign no `TRUST` passam pelas conferências de antes e de depois (§8.4) | O `TrustCheck` chama o transporte direto e só olha o código de saída (`adapters/trust_policy.py:222-233`). A guarda de antes do driver vale (`drivers/verifier_tools.py:313-319`); a conferência de depois, não | Texto | L-20, E-6; #35 6638955271 |
| X-3 | A E5 só é declarada com o confinamento provado (§9bis.2, regra 1) | Declarada com o confinamento presente (`drivers/verifier_tools.py:298-301`); a composição não exige prova (`composition.py:623`) | Texto | #35 6638955271; L-20 |
| X-4 | Fonte única do pino, ligada ao binário por hash (§4.2, item 4) | Dois literais independentes (`composition.py:65-66`; `.github/workflows/promote-dev.yml:705-706`) | Texto | Pedido 6729796064 (W-8), despachado pelo owner |
| X-5 | Entrada ausente no `TRUST` (resolvedor, view, trusted root) é `Indeterminate` (§8.4) | Devolvida como "não satisfeito", que dá `FAILED` (`adapters/trust_policy.py:162-177` e `:197-216`) | Texto | Como X-1 |
| X-6 | A base exige versão e `UpdatedAt` (§4.2, item 3) | Igual (`adapters/verifier.py:519-520`). Diverge da redação anterior deste texto ("se a ferramenta a oferece") | Código e texto, agora iguais | D-5 (#25, 6729727988) |
| X-7 | O verificador real está ligado na composição de DEV (§9bis.1, item 5) | `composition.py:51-59` e `:560-591` montam o verificador padrão. A CL-09 do develop ainda o dá como ausente | Código e este texto. A CL-09 se corrige em pedido próprio | D-7 (mensagem do owner à sessão D) |
| X-8 | Docstrings descrevem o estado anterior à opção B | `composition.py:9-11`, `:52-56` e `:563-565`; `drivers/verifier_tools.py:1-86`; `adapters/dev_verifier.py:3-4` e `:13`; `adapters/trust_policy.py:28-30` | Texto. Sem efeito em comportamento | D-1 |
| X-9 | O verificador real entrega o canal de evidência (§4.5, item 1) | `records()` sem leitor (`adapters/verifier.py:690-692`), e `_default_verifier` devolve o backend sem canal (`composition.py:591`) | Texto | P-2 = forma 1; CL-09 §9.9, item 7 |
| X-10 | O índice é lido antes das versões (§4.4, item 4) | As versões são lidas antes do índice (`adapters/verifier.py:730-732`) | Texto | D-P3 |
| X-11 | Com versão divergente lida, a causa é `TOOL_VERSION_DIFFERS` (§4.4, item 5) | O `_require_tools` levanta pela primeira ferramenta não determinada (`adapters/verifier.py:750-757`) | Texto | CL-09 C-6 (d) |
| X-12 | Causa gravada em todo `Indeterminate`, e identidade com a tag de build (§4.4, item 1; §4.5, item 5) | O registro guarda o `ending` e o motivo em texto, e o artefato e o digest sem a tag de build (`adapters/verifier.py:542-558`). A leitura não determinada guarda só texto (`adapters/verifier.py:472-492`) | Texto | D-P2; CL-09 C-5 e C-6 (c) |
| X-13 | Instantes em microssegundos UTC, com calendário válido (§4.3, item 2) | O texto do Trivy é guardado como veio, de 0 a 9 casas e com fuso, sem conferir o calendário (`adapters/verifier.py:106` e `:1019-1024`) | Texto | D-P1 |
| X-14 | Texto de versão com até 64 caracteres (§4.3, item 1) | Sem limite de comprimento (`adapters/verifier.py:105` e `:1005-1016`) | Texto | CL-09 §9.8 (formato) |
| X-15 | Views locais na área temporária do próprio verificador, sem segredo e apagadas no fim (§9bis.2, item 4) | Gravadas sob o diretório de layouts da pré-busca (`composition.py:630-631` e `:647-648`) e nunca removidas (`composition.py:757-769`) | Texto | Decisão do owner (#25, 6732206859) |
| X-16 | O "registrar explicitamente" da DEC-23 e as classes do §9 chegam a um relatório (§9.5) | Em `79872ae2`, o `GateResult` de um `SCAN` `FAILED` leva o texto fixo `NOT_ACCEPTED`, e o `VerifierRecord` não guarda achados (`adapters/verifier.py:1027-1030`). O detalhe do juízo não chega a lugar nenhum | Texto | DEC-23 |

X-9 a X-14 vão para a parte 2 da KI-20 (#64), com a sessão A: X-9, X-10, X-12 e X-13 pelo registro de escopo (6731217731); X-11 e X-14 pela decisão do owner (#25, 6732206859; #64, 6732205940). A #64 entra no mesmo corte da fatia 2 da CO-07, e nenhuma das duas entra sozinha (#17, 6729723431). O destino de X-15 fica **PENDENTE** (§10). A X-16 vem do incremento 3 e foi lida em `79872ae2`. O destino dela foi decidido pela D23: uma seção de scan no relatório, pela CL-09 e pela KI-20 (§10).

## 13. Fatos de serviço citados e fontes

Cada comportamento de ferramenta ou serviço citado neste texto tem fonte oficial no código da versão pinada ou na documentação do fornecedor. Foi lido em 2026-11-09. "Não confirmado" marca o que ficou sem fonte.

| Id | Fato | Fonte |
| --- | --- | --- |
| S1 | Cosign v3.1.3: `verify --local-image` encontra os bundles num layout OCI pela entrada de `index.json` com `kind=dev.cosignproject.cosign/image`, procura em `blobs/sha256` manifestos de referrer com `subject` igual ao alvo e camadas `application/vnd.dev.sigstore.bundle…`, e falha com "no valid bundles found in local layout" sem bundle válido. Sem a anotação, volta em silêncio ao caminho legado. Com `--local-image`, o formato é detectado, não lido do flag | `sigstore/cosign` v3.1.3, `pkg/cosign/verify.go` (`getLocalBundleDescriptors`, L1849-L1921) e `cmd/cosign/cli/verify/verify.go` L151-L156 |
| S2 | Cosign v3.1.3: `--new-bundle-format` tem padrão `true` em `sign`, `attest` e `verify` | `cmd/cosign/cli/options/sign.go` L161, `attest.go` L129, `verify.go` L75, na mesma tag |
| S3 | Cosign v3.1.3: `trusted-root create --with-default-services` (padrão `false`) preenche o root com os serviços do TUF público. Sem ele e sem flags de serviço, as listas ficam vazias | `cmd/cosign/cli/options/trustedroot.go` L61; `cmd/cosign/cli/trustedroot/trustedroot.go` L100-L116 e L288-L291 |
| S4 | Cosign v3.1.3: com `--trusted-root`, o material de confiança vem do arquivo e não é buscado no TUF. "Offline" é leitura do código, não texto da ajuda | `cmd/cosign/cli/options/verify.go` L71-L72 e L44; `cmd/cosign/cli/verify/common.go` L139 e L174-L182 |
| S5 | Cosign v3.1.3: `--k8s-keychain` usa uma cadeia que inclui o auxiliar do ECR embutido. Sem ele, a cadeia padrão lê o `config.json` do Docker (ou `DOCKER_CONFIG`) e, na falta, outros arquivos de autenticação, até cair em anônimo | `cmd/cosign/cli/options/registry.go` L69-L70 e L141-L156; `google/go-containerregistry` v0.21.7, `pkg/authn/keychain.go` L95-L139 |
| S6 | `amazon-ecr-credential-helper` v0.12.0: `AWS_ECR_DISABLE_CACHE` não vazio desliga o cache de credenciais em arquivo. Que isso valha para o auxiliar embutido no cosign é leitura do código, **não confirmada** por reprodução | `awslabs/amazon-ecr-credential-helper` v0.12.0, `README.md` L322 e `ecr-login/cache/build.go` L32-L35 |
| S7 | Rekor, tipo `dsse`: guarda só os hashes do payload e do envelope, as assinaturas e o material de verificação, não o envelope inteiro. Os digests dos subjects são indexados para busca | `sigstore/rekor`, `pkg/types/dsse/README.md` (commit `35c4489a`) |
| S8 | Fulcio, tokens do GitHub Actions: o Build Signer URI vem de `job_workflow_ref`; há extensões para o repositório, o commit, a ref, o evento e a Run Invocation URI. O ID do run só aparece dentro dessa URI | `sigstore/fulcio`, `docs/oid-info.md` (commit `4d394f41`), L124-L222 |
| S9 | `sigstore-go` v1.2.2: envia o envelope DSSE como `dsse` ao Rekor v1 e como `hashedrekord` ao Rekor v2. Que caminhos do cosign v3.1.3 usam esse assinador: **não confirmado** | `sigstore/sigstore-go` v1.2.2, `pkg/sign/transparency.go` L180-L198 e L236-L246 |
| T1 | Trivy v0.72.0: `version --format json` traz `Version` e, só quando a base tem `UpdatedAt`, `NextUpdate` e `Version` não nulos, `VulnerabilityDB` com `Version`, `NextUpdate`, `UpdatedAt` e `DownloadedAt` | `aquasecurity/trivy` v0.72.0, `pkg/commands/app.go`, `pkg/types/version.go`; `trivy-db` `pkg/metadata/metadata.go` |
| T2 | Trivy v0.72.0: o `--db-repository` padrão é `mirror.gcr.io/aquasec/trivy-db:2` e depois `ghcr.io/aquasecurity/trivy-db:2`, em ordem. O seguinte só é tentado em erro transitório ou `BLOB_UNKNOWN` | `pkg/flag/db_flags.go`, `pkg/oci/artifact.go`; `docs/guide/configuration/db.md` |
| T3 | Trivy v0.72.0: o caminho de `--input` é cortado no primeiro `@` e, sem `@`, no primeiro `:`. Num índice, o Trivy lê o primeiro manifesto, e `--platform` não chega ao leitor de layout OCI | `pkg/fanal/image/oci.go` L18-L29 e L52-L81; `pkg/commands/artifact/scanner.go` L59 |
| T4 | Trivy v0.72.0: `--skip-db-update` não atualiza a base; `--offline-scan` não faz requisições para identificar dependências e não afeta a base; `--cache-backend memory` descarta o cache ao fim do processo. Nenhum deles prova ausência de rede ou de escrita | `docs/guide/references/configuration/cli/trivy_image.md`, `docs/guide/configuration/cache.md`, `docs/guide/coverage/language/java.md` |
| T5 | Base `trivy-db:2` usada na J2: `UpdatedAt` com nove casas decimais (`2026-11-07T12:52:01.765289267Z`) e `DownloadedAt` com seis (`2026-11-07T14:30:48.557292Z`) | Reprodução: ensaio de gates da J2, metadado da base, SHA-256 `2a962658a1142d75349633a587ea87f838b73688b69e50d48e27205160a23204` |
| T6 | Trivy v0.76.2 (pin do R96, #124): o SHA-256 `bc0fc726…fdbf` do `trivy_0.76.2_Linux-64bit.tar.gz` coincide com o digest da API de releases, com o `trivy_0.76.2_checksums.txt` e com o arquivo baixado, e o bundle Sigstore verifica (cosign v3.1.3) com a identidade `reusable-release.yaml@refs/tags/v0.76.2` (commit `3f6334d2`). Reproduzido com o binário linux/amd64: as flags do scan (§4) são aceitas; o relatório JSON tem as mesmas chaves (`SchemaVersion` 2, `Metadata`, `Results`) e `version --format json` traz `Version`, `VulnerabilityDB` e `JavaDB` como no 0.72.0. T1 a T4 foram lidos no 0.72.0 e não foram relidos no código do 0.76.2 | Reprodução: pacote `_out/kiro/trivy-0762-javadb` do R96 |
| A1 | ECR: `ListImageReferrers` é autorizada por `ecr:BatchGetImage`; não existe ação IAM própria | ECR API Reference, `API_ListImageReferrers`; Service Authorization Reference, Amazon ECR |
| A2 | ECR: `GetDownloadUrlForLayer` devolve uma URL pré-assinada do S3 para a camada. `ecr:GetAuthorizationToken` não aceita recurso específico (`*`) | ECR API Reference, `API_GetDownloadUrlForLayer`; Service Authorization Reference, Amazon ECR |
| U1 | Ubuntu 24.04: o kernel restringe user namespaces sem privilégio (`kernel.apparmor_restrict_unprivileged_userns`). O perfil padrão nega capabilities dentro do namespace. No runner hospedado, `unshare` sem privilégio falha com "Operation not permitted" (relato, sem documento oficial do runner) | Notas de versão do Ubuntu 24.04; `actions/runner-images` #10443 e #11489 (fechado sem merge) |
| U2 | Runners hospedados do GitHub rodam com `sudo` sem senha | GitHub Docs, "GitHub-hosted runners", Administrative privileges |
| N1 | Que o cosign e o Trivy re-hashem os blobs lidos do layout local (§9bis.3) | **Não confirmado** |
| N2 | Que o cosign distinga, por código de saída, assinatura inválida de erro interno (§8.4) | **Não confirmado**. O texto não depende disso |
| T7 | Trivy v0.76.2, Wolfi (lido em 2026-11-19): as advisories são buscadas pelo nome de origem (`SrcName`, ou o nome do pacote), e só as corrigidas entram. O achado sai quando a versão instalada é menor que a `FixedVersion` pelo `go-apk-version`; uma `FixedVersion` que não se lê não gera achado | `aquasecurity/trivy` v0.76.2, `pkg/detector/ospkg/wolfi/wolfi.go` (`Detect` e `isVulnerable`) |
| T8 | O `go.mod` do Trivy v0.76.2 fixa `knqyf263/go-apk-version` em `v0.0.0-20200609155635-041fdbb8563f`. A porta em `adapters/apk_index.py` reproduz os 728 vetores do `version.data` desse commit | `aquasecurity/trivy` v0.76.2, `go.mod` L65; `knqyf263/go-apk-version` `041fdbb`, `version.go` e `version.data`; reprodução em `tests/unit/adapters/test_apk_index.py` |
| T9 | Trivy v0.76.2: `Result.Class` (`os-pkgs`, `lang-pkgs` e outras) e `Result.Type` são `omitempty` | `pkg/types/report.go` L69-L82 e L159-L161 |
| W1 | Wolfi, 2026-11-19 às 03:42Z: o índice oferece `dotnet-10` até 10.0.114-r1 e `nodejs-22` até 22.23.2-r1, em x86_64 e em aarch64 | Reprodução: recortes do APKINDEX, com SHA-256 em `tests/fixtures/scan_policy/PROCEDENCIA.md` |
