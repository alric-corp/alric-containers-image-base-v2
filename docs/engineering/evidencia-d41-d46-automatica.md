# Evidência D41/D46 produzida e verificada sem aprovação manual por release saudável

Reserva: #255, coordenação 7123193620, §4 (alínea 6), §5 e §6.

Duas partes:
- a investigação, só de leitura, dos 21 componentes `unresolved_v1` da D41 na nodejs22 e na nodejs24, nas duas arquiteturas;
- como a D41 e a D46 passam a ser produzidas e verificadas por código confiável.

Nada aqui altera o `assessment.json`, o `node_gate.py` ou entregas integradas. A implementação fica para reservas próprias.

## 1. D41 na nodejs22 e na nodejs24: plano por componente

As duas avaliações aprovadas são estas:
- `pipeline/release/nodejs22/coverage/assessment.json`, da 22.23.5, rota ativa;
- `pipeline/release/nodejs24/coverage/assessment.json`, da 24.22.3, em prontidão.

Cada uma tem dois sujeitos: os `bin/node` x86_64 (ELF 62) e aarch64 (ELF 183) do `PINS`. Nas duas unidades, o inventário é **igual nas duas arquiteturas**. São 21 componentes por unidade; a 22 tem `cjs_module_lexer` e a 24 tem `merve`.

Contagem das provas nas duas avaliações:

| Prova | Quantas | Tipo |
|---|---|---|
| De componente: 2 unidades × 2 arquiteturas × 21 | 84 | todas `unresolved_v1` |
| Por advisory: 9 por sujeito, nos 4 sujeitos | 36 | 34 `unresolved_v1` (os 8 CVEs de OpenSSL nos 4 sujeitos, e a CVE-2026-27171 na 24) e 2 `zlib_negative_length_signed_shift_v1` (a CVE-2026-27171 na 22, uma por arquitetura) |

### 1.1 O que o gate já faz

**Identidade e extração (todas as linhas da tabela).** `node_gate.load_process` executa o `/usr/bin/node` da imagem verificada (`docker run --network none --read-only --cap-drop ALL --platform linux/<arch>`) e lê `process.versions`, além do SHA-256 de `/proc/self/exe`. Depois, `coverage_subject` recusa um executável ou inventário diferente do sujeito (`INVENTORY_METADATA` fica fora). A extração é determinística para um binário dado, e cada arquitetura é medida no próprio binário.

**Tipos de prova:**

| Tipo | Decide | Limite |
|---|---|---|
| `unresolved_v1` | nada: `INCONCLUSIVE` | só registra a lacuna |
| `primary_json_version_ranges_v1` | um advisory, pela faixa semver do registro CVE 5 autenticado em `CVEProject/cvelistV5` num commit fixo | não prova que não exista outro; recusado para o zlib |
| `zlib_negative_length_signed_shift_v1` | a CVE-2026-27171, pelo corpo das 4 funções das duas cópias | digests por arquitetura só da nodejs22 (`ZLIB_UNCORRECTED`) |
| `d41_closure_v1` (D41 c2) | o componente inteiro, pelo estado da proposta do fechamento D41 (`d41_closure.py decidir --json`; depois da ligação, composta com a prova de fonte da (c3)) | o gate liga a evidência e mapeia o estado; não refaz o fechamento (§1.4) |

**`d41_closure_v1`.** A prova traz só `kind`, `evidence_sha256` e `unit`.

**Onde fica a evidência:** em `d41-closure/<sha256>.json`, ao lado do `assessment.json`, um arquivo por fechamento, com o nome igual ao SHA-256 dos bytes.
- Cada prova acha a evidência pelo digest que nomeia. Assim, os sujeitos que o assessment mantém de uma release anterior continuam com a própria evidência depois de uma avaliação nova.
- Cada arquivo é lido da mesma revisão autorizada (`verify_coverage_revision`), com no máximo 8 fechamentos e sem link no diretório nem no arquivo.

**O gate recusa uma evidência:**
- ausente, ou cujos bytes não têm o SHA-256 do nome;
- de outro esquema, de outro algoritmo ou com `approval` diferente de `none`;
- sem a unidade da prova, ou de uma prova de outra unidade que a avaliada pelo gate;
- de outra release que a do rótulo do sujeito, ou de outra linha que a da unidade. O sujeito sem rótulo também é recusado;
- que não avalie o componente exatamente nessa versão;
- **incoerente:**
  - um advisory malformado, repetido ou com decisão fora de `AFFECTED`, `UNAFFECTED`, `UNDECIDED` e `EXCLUDED`;
  - um estado que contradiz os advisories pela regra do próprio fechamento (`AFFECTED` com algum afetado; senão `INCONCLUSIVE` com algum sem decisão; senão `COMPLETE`, ou `INCONCLUSIVE` por fonte ausente).

  A recusa vem antes de mapear o estado, e a evidência nunca é lida em parte.

**O estado vem da evidência, nunca do assessment:**
- `COMPLETE` não gera achado;
- `AFFECTED` gera um achado por advisory afetado (CVE ou GHSA) e dá `REJECT`;
- `INCONCLUSIVE` dá `INDETERMINATE`.

**A prova zlib por função** continua exigida onde o binário tem as funções conhecidas. O achado do fechamento com o mesmo ID não a substitui: o gate exige o achado da própria prova por função.

**Política** `NODE_BUILD_ANY_VULNERABILITY`: `PASS` só sem achado e sem `INCONCLUSIVE`; qualquer achado dá `REJECT`.

### 1.2 Tabela por componente

Colunas:
- **Componente:** é a chave de `process.versions`, a identidade lida no binário (§1.1, extração determinística por arquitetura).
- **22.23.5 e 24.22.3:** as versões medidas, iguais nas duas arquiteturas.
- **Fonte primária:** quando aparece como "advisories `<org>/<repo>`", é a API `api.github.com/repos/<org>/<repo>/security-advisories`, que as duas avaliações já leram.
  - Na captura das avaliações, 12 dos 17 feeds da classe A vieram **vazios** nas duas unidades. Só têm itens os de `c-ares/c-ares`, `nghttp2/nghttp2`, `simdutf/simdutf`, `nodejs/undici` e `libuv/libuv`.
  - Um feed vazio não fecha o conjunto sozinho: precisa da segunda fonte (§1.3).
- **Prova hoje:** o tipo de prova das avaliações aprovadas.
- **Classe:** dá o critério conclusivo, detalhado no §1.3.
  - **A:** feed de advisories do repositório upstream, com versão semver.
  - **B:** página de vulnerabilidades do fornecedor e registros CNA.
  - **C:** fork ou cópia sem versão comparável com as faixas.

| Componente | 22.23.5 | 24.22.3 | Fonte primária | Prova hoje | Classe | Lacuna |
|---|---|---|---|---|---|---|
| `acorn` | 8.16.0 | 8.18.0 | advisories `acornjs/acorn` | `unresolved_v1` | A | fechamento |
| `ada` | 2.9.2 | 4.0.0 | advisories `ada-url/ada` | `unresolved_v1` | A | fechamento |
| `amaro` | 1.1.8 | 1.1.11 | advisories `nodejs/amaro` | `unresolved_v1` | A | fechamento |
| `ares` (c-ares) | 1.34.9 | 1.34.9 | advisories `c-ares/c-ares` | `unresolved_v1` | A | fechamento |
| `brotli` | 1.1.0 | 1.2.1 | advisories `google/brotli`, blog de vulnerabilidades do Node | `unresolved_v1` | A, com patch do Node | fechamento. Na 22, a faixa da CNA da CVE-2026-111497 (`Google`: 1.1.0 ≤ v < 1.1.1) inclui o rótulo 1.1.0, mas o Node a corrigiu na release de segurança de outubro de 2026 sem mudar o rótulo (a avaliação aprovada leu o commit `0ed4268a` e o blog). Pelo rótulo seria um falso achado: falta a prova de fonte. Na D46 da 22 (`evidencia-d46-nodejs22.md`), essa correção do Wolfi conta pelo índice do Node (entrada 204), não pelo rótulo |
| `cjs_module_lexer` | 2.2.0 | — | advisories `nodejs/cjs-module-lexer` | `unresolved_v1` | A | fechamento |
| `merve` | — | 1.2.2 | advisories `nodejs/merve` | `unresolved_v1` | A | fechamento |
| `icu` | 78.3 | 78.3 | advisories `unicode-org/icu` | `unresolved_v1` | A | fechamento |
| `llhttp` | 9.4.4 | 9.4.4 | advisories `nodejs/llhttp` | `unresolved_v1` | A | fechamento |
| `nbytes` | 0.1.3 | 0.1.4 | advisories `nodejs/nbytes` | `unresolved_v1` | A | fechamento |
| `ncrypto` | 0.0.1 | 0.0.1 | advisories `nodejs/ncrypto` | `unresolved_v1` | A | fechamento |
| `nghttp2` | 1.69.0 | 1.70.0 | advisories `nghttp2/nghttp2`, blog do Node | `unresolved_v1` | A | fechamento. Na 22, a CVE-2026-58055 é **regressão D46**: uma regra de versão da CNA (VulnCheck) põe a 1.69.0 como afetada, e o Wolfi corrigiu. O defeito e o commit de correção são do proxy `nghttpx` (`src/shrpx_*`), não da `libnghttp2` embutida; uma prova de fonte decidida pela regra poderia destravá-la (`evidencia-d46-nodejs22.md` §2) |
| `simdjson` | 4.5.0 | 4.6.11 | advisories `simdjson/simdjson` | `unresolved_v1` | A | fechamento |
| `simdutf` | 6.4.2 | 6.4.0 | advisories `simdutf/simdutf` | `unresolved_v1` | A | fechamento |
| `undici` | 6.29.1 | 7.30.2 | advisories `nodejs/undici` | `unresolved_v1` | A | fechamento |
| `uv` (libuv) | 1.51.0 | 1.52.1 | advisories `libuv/libuv` | `unresolved_v1` | A | fechamento |
| `uvwasi` | 0.0.23 | 0.0.23 | advisories `nodejs/uvwasi` | `unresolved_v1` | A | fechamento |
| `zstd` | 1.5.7 | 1.5.7 | advisories `facebook/zstd` | `unresolved_v1` | A | fechamento |
| `openssl` | 3.5.9 | 3.5.9 | `openssl-library.org/news/vulnerabilities-3.5` e CNA `openssl` por CVE | `unresolved_v1`; 8 advisories `unresolved_v1` | B | fechamento pela página; 8 CVEs afetam a 3.5.9 (correção na 3.5.10): **achado** nas duas unidades. Na D46 da 22 (algoritmo 3), das 39 correções da linha 3.6 do Wolfi, 35 contam pela faixa explícita da linha 3.5 na CNA, e 4 ficam sem prova porque a CNA é silenciosa sobre a 3.5. Mais 2 ficam sem prova por regras da CNA que não se ordenam (`evidencia-d46-nodejs22.md` §2 e §3) |
| `sqlite` | 3.54.1 | 3.54.1 | `www.sqlite.org/cves.html` | `unresolved_v1` | B | fechamento pela página (HTML, sem JSON assinado) |
| `v8` | 12.4.254.21-node.57 | 13.6.233.17-node.63 | blog de vulnerabilidades do Node, `SECURITY.md`, `deps/v8/include` da tag | `unresolved_v1` | C | prova de fonte dos backports do Node; não há faixas semver por CVE |
| `zlib` | 1.3.1-e00f703 | 1.3.2.1-motley-285e94b | CNA (produto `zlib`), `crc32.c` e `gzwrite.c` das duas cópias, correções upstream | `unresolved_v1`; CVE-2026-27171: `zlib_negative_length_signed_shift_v1` (22), `unresolved_v1` (24) | C | prova de fonte por correção e por cópia, no arquivo que a lista de build compila. As listas mudam por arquitetura só nos alvos SIMD (`zlib_adler32_simd` e `zlib_data_chunk_simd` em x64, `zlib_arm_crc32` em arm64); `crc32.c` e `gzwrite.c` estão no alvo comum `zlib` e no `v8_zlib`, nas duas. A prova por corpo de função continua por binário e arquitetura. A CVE-2026-27171 é **achado** (cópia do V8) nas duas unidades, e a CVE-2026-85091 na 24 (D46, `evidencia-d46-nodejs24.md`). Na D46 da 22, a CVE-2026-27171 é regressão nas **duas** cópias (nenhuma tem o guarda), e a CVE-2026-85091 fica sem prova (`evidencia-d46-nodejs22.md`) |

### 1.3 Critério conclusivo, por classe

- **A:** fechamento quando o feed do repositório, capturado com o SHA-256 e sem truncamento (paginação esgotada), mais uma consulta ao `cvelistV5` em commit fixo pelo produto, dão um **conjunto finito**. Cada advisory do conjunto é decidido pela faixa da CNA ou da GHSA. `COMPLETE` sem achado vale `PASS`; um advisory que afeta a versão vale `REJECT`. Conjunto vazio só com as duas fontes lidas.
- **B:** o mesmo, com a página do fornecedor capturada com o SHA-256 e cada CVE decidido pelo registro CNA.
- **Patch do Node sobre a dependência:** quando o Node aplica uma correção sem mudar o rótulo (por exemplo, o brotli da 22 na CVE-2026-111497), a faixa da CNA pelo rótulo não decide. O advisory passa à prova de fonte da classe C. A regra é: um advisory listado numa release de segurança do Node para o componente nunca é decidido só pelo rótulo.
- **C:** para cada advisory do produto upstream, uma prova de fonte no arquivo **compilado** da tag, por cópia e por arquitetura: o trecho anterior ou o posterior à correção do commit referenciado pela CNA. Nenhum dos dois presentes dá `INCONCLUSIVE`. O V8 continua `INCONCLUSIVE` até existir um catálogo de correções por versão do Chromium. Fica proposto como exceção humana explícita, nunca como `PASS`.

**Resultado previsível:** com o fechamento implementado, as duas unidades saem de `INCONCLUSIVE` para **`REJECT`**, pelos 8 CVEs de OpenSSL da 3.5.9 e pela cópia do zlib do V8. Isso é avaliação conclusiva, não `PASS`. A política para advisory baixo sem correção em nenhum dos lados fica com o Owner.

**Resultado medido (D41 c2, 02/12).** Entradas: a avaliação gerada pelo `avaliar` com a proposta real da (c1), ainda sem a ligação da (c3), e os `bin/node` oficiais das releases aprovadas. O próprio `coverage_subject` dá `REJECT` nas duas arquiteturas:
- **22.23.5:** 18 achados, os 17 do fechamento mais a CVE-2026-27171 pelas funções zlib;
- **24.22.3:** 17 achados.

Nas duas: 5 componentes `AFFECTED` (`icu`, `nghttp2`, `openssl`, `simdutf` e `sqlite`), 9 `COMPLETE` e 7 `INCONCLUSIVE`. A 24 é avaliada sem digests de função.

### 1.4 Implementação (fatias da D41)

O plano original tinha dois tipos de prova no gate, um por classe. A implementação separou o fechamento, que precisa de fontes grandes e de rede, do gate, que roda sem rede sobre o checkout de confiança:

1. **(c1) `pipeline/scripts/d41_closure.py`** (#331): o fechamento das classes A e B. Feed e página capturados com SHA-256, o pacote do `cvelistV5` autenticado pela release, a identidade do upstream e a decisão por advisory (`fechamento-d41-node.md`).
2. **(c3) `pipeline/scripts/d41_source_proof.py`** (#333): a prova de fonte por cópia da classe C e dos achados que ela afasta (`prova-fonte-d41-node.md`). A **ligação** compõe os estados dela na proposta do fechamento: o `zlib` sai do `INCONCLUSIVE` constante, e os advisories afastados passam a `UNAFFECTED`.
3. **(c2) `node_gate.py`:**
   - o tipo `d41_closure_v1` (§1.1) liga cada componente à proposta do fechamento, já composta ou não;
   - a nodejs24 é avaliada pelo mesmo tipo, sem os digests de função;
   - o modo `avaliar` gera a avaliação (§2.5).
4. **A recomputação do fechamento** não é do gate. É do job da classe `coverage_evidence`: `d41_closure.py verificar`, com o recorte contra a captura, e o `decidir`, com os mesmos bytes do `d41-closure/<sha256>.json` integrado.
5. **Fora da (c2):** ligar o `scan` aos membros `nodejs24`. Para isso, o `node_freshness` precisa da linha 24, e a evidência de aprovação precisa exigir o `node_gate` da 24. Também pararia os builds DEV da 24 no gate, com `REJECT` até haver release limpa. A decisão é da coordenação.

## 2. Produção e verificação automáticas

A regra é a da #219, "aprovação por política":
- o humano aprova uma vez, por PR revisado, o algoritmo, as fontes e as regras;
- a cada release saudável, a evidência é recalculada a partir de fontes fixadas por hash, e só passa com recálculo idêntico.

### 2.1 Camadas

| Camada | Aprovação | Conteúdo |
|---|---|---|
| Política | PR revisado (estrutural) | o algoritmo e a versão dele (`d46_non_regression.py`, versão 3); a política por unidade (`UNITS`: fechamento, origem do Node, diretório da release e os componentes embutidos, com a largura da linha de release de cada um); as exceções declaradas (`d46-sources/EXCECOES.json`, dois motivos conferidos pela ferramenta); as regras de prova de fonte (`ZLIB_SOURCE_FIXES`, `ZLIB_COPIES`, as linhas fixadas do `GN-scraper`); os hosts oficiais (`SOURCE_HOSTS`); as chaves fixadas; as regras de herança da D41. Nenhuma versão de release fica no código: ela vem do `PINS` |
| Evidência por release | ninguém: o verificador recalcula | as fontes recortadas com URL, instante e SHA-256 de cada original (`ORIGENS.json`, `MANIFEST`); o `non-regression.json` recalculado |
| Exceção | revisão específica (HOLD) | regressão real; decisão `UNDETERMINED`; componente novo; fonte indisponível; mudança de algoritmo ou de fonte |

### 2.2 D46: recálculo determinístico, já implementado aqui

O `d46_non_regression.py` tem seis modos. Só o primeiro usa a rede.
- **`capturar`:** lê as fontes oficiais com o coletor do #215 (`tools/wolfi_monitor/fetch.Collector`: só GET e `https`, cada redirecionamento conferido, início, fim e SHA-256 de cada corpo no `coleta.json`). Para este processo, os hosts são ampliados às fontes oficiais da D46. A versão vem do `PINS` da unidade.
  - **Sem a API REST do GitHub e sem token** (#217/7371342752). Um identificador sem CVE (um GHSA) é procurado primeiro no OSV. Quando o OSV não o tem, o que acontece com os avisos *unreviewed* (espelhos de uma CVE), ele é lido do `github/advisory-database` como arquivo, em `raw.githubusercontent.com`.
    - Todos os arquivos vêm do mesmo commit: o que o feed Atom público do repositório (`github.com/github/advisory-database/commits/main.atom`) dá como cabeça.
    - As CVEs da mesma entrada de `secfixes` só localizam o arquivo: o mês de publicação de cada uma (e o seguinte), em `unreviewed` e em `github-reviewed`.
    - Quem decide a CVE é o `aliases` do próprio registro, cujo `id` tem de ser o do identificador.
    - Nenhum GET vai a `api.github.com`, e o `gh api` autenticado saiu.
    - No ensaio de controle da 22.23.5, a captura antiga fazia 135 GETs REST anônimos, contra o limite de 60 por hora.
  - **Os registros CVE 5 vêm do pacote do cvelistV5 da (c1), não do `cveawg.mitre.org`** (opção b) da OP 1, #217).
    - Antes eram 162 GETs por rodada, e um único timeout derrubava a captura; duas rodadas seguidas caíram assim no ensaio de 03/12.
    - O `capturar` recebe `--cvelist-tag` e `--cvelist-bulk`: a release que a (c1) capturou e a cópia dela do pacote.
    - Captura a resposta da release e a referência da tag (2 GETs, os mesmos da (c1)) e aceita a cópia só com o tamanho e o SHA-256 publicados na release.
    - O recorte autentica o pacote pela regra da própria (c1) (`package_problems`) e tira dele cada registro, com a origem `record of the cvelistV5 package (tag …)`.
    - Um CVE que o recorte precisa e o pacote não tem deixa a captura incompleta (`cves_absent_from_the_package`).
    - Uma captura anterior, com os registros do `cveawg`, deriva como antes.
  - **Captura incompleta é explícita.** O `coleta.json` registra:
    - o estado de cada identificador sem CVE (`resolved`, `not_found`, `not_located`, `transport_failure` ou `ambiguous`), com os resultados de cada leitura;
    - o commit do `advisory-database`;
    - `complete`.
  - Se uma correção fica sem CVE, a captura é salva assim mesmo e termina em `RESULT FAIL incomplete`, com saída 1. Uma recusa 403 ou 429 nunca dá `RESULT PASS`.
  - O `recortar`, e o `verificar --originais`, recusam uma captura que se declara incompleta. Uma captura anterior a esta regra, sem o campo, continua valendo.
- **`recortar`:** confere a captura (corpos, instantes) e a assinatura do APKINDEX contra a chave fixada (reuso do `tools/wolfi_monitor/apkindex` do #215). Depois reduz a captura ao que a decisão usa, com o `ORIGENS.json` e o `MANIFEST`.
- **`recalcular`:** emite o `non-regression.json` no esquema 2 do gerador.
- **`verificar`:** confere as fontes (`MANIFEST`, links, origens oficiais, instantes, cópias inteiras) e compara byte a byte.
  - **Com `--originais`,** o recorte inteiro é derivado de novo da captura preservada, pela mesma derivação do `recortar`: a assinatura dos APKINDEX conferida de novo e cada seleção refeita (as correções da closure, os avisos do Node, os registros, as cópias e o `ORIGENS.json`). A comparação é arquivo a arquivo e também do inventário. Só o `EXCECOES.json` declarado fica fora, com a política própria. Sem `--originais`, a autenticidade das fontes não é provada: um par fontes e evidência forjado e coerente sai `reproduced`.
  - **Com `--json`,** para o verificador da #218, sai uma única linha JSON de chaves ordenadas: `algorithm`, `code`, `differences`, `evidence_sha256`, `regressions`, `result`, `sources_manifest_sha256`, `unfixed_known_cves`, `unit` e `version`.
  - O código de saída é 0 só com `result` `PASS` e `code` `reproduced`, isto é, quando a evidência é exatamente o recálculo das fontes.
  - **`reproduced` não quer dizer "sem regressão".** As listas `regressions` (as decisões `REGRESSION`) e `unfixed_known_cves` vêm junto, e a regressão continua sendo HOLD pelo contrato D46 do gerador.
  - Os outros códigos são `differs`, `evidence-missing`, `sources-missing`, `sources` e `internal`. O `sources` cobre a fonte adulterada, o `MANIFEST` ausente ou divergente, o `ORIGENS`, o recorte que não é o da captura e os dados de release recusados.
- **`decisoes`:** a decisão de cada correção, com a base.
- **`frescor`:** compara a evidência com uma captura mais nova (entradas assinadas do APKINDEX e correções do secdb). Qualquer diferença dá `RESULT STALE`.

**Código e chave vêm do checkout da ferramenta (`TRUST_ROOT`), nunca do `REPO_ROOT`.**
- O `REPO_ROOT` pode ser uma candidata lida como dado: o `PINS` e o `coverage/assessment.json` dela.
- **A leitura da candidata é confinada à raiz** pelo `pipeline/recipe_generator/resolver` do checkout confiável (`candidate_directory` e `read_candidate`).
  - Nenhum componente pode ser link simbólico, e o arquivo final é aberto sem seguir link.
  - A release precisa ser um dos diretórios reais `v<x.y.z>` canônicos da linha da unidade. Uma versão vinda do `ORIGENS.json` que não esteja na enumeração é recusada antes de qualquer leitura.
  - O mesmo vale para `SOURCES_DIR` e `EVIDENCE` dentro do `REPO_ROOT`. O caminho é percorrido componente a componente, como foi escrito, e o confinamento começa no primeiro diretório que é a raiz ou fica dentro dela. A raiz é reconhecida pela identidade (dispositivo e inode), não pelo nome: um link, um bind mount ou uma grafia de outra caixa são a mesma raiz.
    - dali em diante, cada componente é conferido literalmente, antes de qualquer normalização;
    - um `..` é recusado;
    - o último componente nunca é resolvido;
    - o leitor abre exatamente o caminho que o resolver conferiu, nunca a grafia recebida.
  - Um caminho que não entra no `REPO_ROOT` é escolha do chamador.
  - A evidência é aberta sem seguir link e sem bloquear. FIFO, socket ou dispositivo dão recusa com o código `sources` nos dois modos, sem travar o recibo.
  - A evidência nunca é lida através de link.
- O coletor e o leitor de APKINDEX (`tools/wolfi_monitor`) e a chave fixada do Wolfi (`pipeline/melange/keys/`) são sempre os do checkout protegido em que a ferramenta roda.
- Um módulo carregado de fora desse checkout é recusado.
- Uma candidata que traga o próprio `tools/wolfi_monitor` e a própria chave não muda nada: o código dela não roda, e a chave dela não é lida (teste `TrustedCheckoutTests`).

As regras de decisão estão em `evidencia-d46-nodejs24.md`, §3. Desconhecido, ambíguo ou divergente nunca vale como corrigido: vai para `unfixed_known_cves` e vira HOLD. Para outra unidade da família, só muda a política (`UNITS`, regras de fonte), por PR revisado. A versão nunca muda no código.

### 2.3 D41: herança da avaliação aprovada

Quando, para todo componente, a versão (`process.versions`) e o digest da árvore vendorizada (`deps/<componente>` do tarball de fonte assinado no `SHASUMS256.txt`) forem iguais aos da release avaliada, a avaliação é herdada:
- os sujeitos são revinculados aos `bin/node` novos;
- as provas ligadas a um binário, como a do zlib por corpo de função, são refeitas pelo gate sobre o executável novo, e sem correspondência o resultado é INCONCLUSIVE;
- componente com versão ou árvore diferente segue a política da D41 (prova automática onde existir, HOLD no resto).

A herança preserva o estado: a nodejs24 continua INCONCLUSIVE até haver prova de fechamento e o gate único.

**Implementado (#217, fatia (b)), como proposta para revisão:**
- O `release_evidence.py adquirir --source` traz o tarball de fonte assinado, e o `montar` escreve o `source.json` com o digest de cada `deps/<componente>`.
- O `node_gate.py medir` mede o `bin/node` oficial cru em contêiner `--network none --read-only --cap-drop ALL`, conferido contra o `PINS` antes de rodar.
- O `node_gate.py inventario` compara componente a componente com o `assessment.json` aprovado do checkout em que roda, nunca com o da candidata. O resultado é `SAME_RELEASE`, `INHERITABLE` ou `DIFFERS`.
- Com `INHERITABLE`, a saída traz os sujeitos aprovados revinculados aos `bin/node` novos, com `approval: none`.
- O detalhe e os controles estão no `produtor-release-node.md`, §9:
  - a 22.23.5 e a 24.22.3 herdam a própria avaliação;
  - a 22.23.2, contra o aprovado da 22, dá `DIFFERS`, com 7 versões e 2 árvores diferentes. `brotli` e `ncrypto` mudaram a árvore com a mesma versão.

**A proposta nunca é aprovação.** O gerador continua exigindo o `assessment.json` do commit de confiança byte a byte, e o arquivo nunca é editado à mão.

### 2.4 O que cada parte já existente reaproveita

| Necessidade | Mecanismo existente |
|---|---|
| Captura só de leitura, com hosts permitidos, redirecionamento conferido e SHA-256 do corpo | `tools/wolfi_monitor/fetch.py` (#215) |
| APKINDEX assinado contra a chave fixada | `tools/wolfi_monitor/apkindex.read/verify` (#215) e `pipeline/melange/keys/wolfi-signing.rsa.pub` |
| Versão em uso autoritativa (SBOM da release stable) e dono de achado de linguagem | manifesto da `detecta_diaria` e `sbom_dono` (#215) |
| Registro CNA autenticado e faixas semver | `node_gate.primary_version_proof` (`cvelistV5` em commit fixo) |
| Última release assinada do fornecedor | `pipeline/scripts/node_freshness.py` |
| Inventário e esquema de cobertura | `coverage/assessment.json` (#217) e `node_gate.coverage_subject` |
| Decisão D46 e verificação por recálculo | `pipeline/scripts/d46_non_regression.py` (esta entrega) |

Não há detector, seletor, scanner nem autoridade de merge novos. A evidência entra pela classe `coverage_evidence` da #218, só com `pipeline/release/<unidade>/coverage/`, depois do corte 2 dela.

### 2.5 O que falta, cada parte com reserva própria

1. **Job de captura só de leitura** (`coverage-capture.yml` e `pipeline/scripts/coverage_capture.py`; #217/7376027022, opção a) de 7372815564).
   - **Por quê.** Uma recomputação a partir de uma captura nova nunca bate byte a byte com um PR feito de outra captura: cada recorte grava os instantes da própria captura.
   - **Como.** A captura é feita uma única vez, num job protegido na `develop`, só com `contents: read` e sem token para as ferramentas:
     - a release assinada (`adquirir` e `montar`);
     - a medição (`medir`, sem rede);
     - a c1 da candidata primeiro; depois a D46 e a c3, ambas no pacote exato do cvelistV5 da c1 (`--cvelist-tag` com `--cvelist-bulk` ou `--local cvelist-bulk`, a cópia aceita pelo digest publicado na release). Os registros CVE 5 da D46 saem desse pacote, não do `cveawg`.
   - **A `proposta/`.** Sem rede, depois das capturas, o mesmo código deriva os arquivos do PR da classe: o recorte e a evidência D46, verificados de novo contra a captura; o fechamento composto duas vezes com os mesmos bytes; e o assessment do `avaliar`.
   - **O artifact** `coverage-capture-r<run>-a<tentativa>` (90 dias, RD-09) traz `release/`, `d46/`, `c1/`, `c3/`, `proposta/`, `bulk/` (o pacote do cvelistV5, uma vez só) e o `MANIFEST.json`. O manifesto tem o SHA-256 de cada arquivo, o commit de confiança, o pacote e `shared`, que diz onde cada captura tinha o pacote.
   - **Falha.** Qualquer passo que não passe derruba o job sem artifact.
   - **Consumo.** O consumidor da classe autentica o run (run, tentativa, commit e digest do artifact) e deriva tudo de novo, offline, dos mesmos bytes. **Os arquivos de release da candidata já têm produtor:** `pipeline/recipe_generator/release_evidence.py` (reserva 7270287992, `produtor-release-node.md`) adquire, monta e verifica o `PINS`, o manifesto e a assinatura, com os registros de aquisição. Falta encadeá-lo à captura D46 no job do ciclo.
2. **Classe `coverage_evidence`** e o recálculo pelo verificador da #218 (OP 2). Do lado D46, o `verificar --json` e a separação entre código e chave confiáveis e dados da candidata (§2.2) são a interface que o verificador consome. O encadeamento proposto, todo a partir do checkout protegido e com a candidata como dado, é:
   1. o produtor (`release_evidence.py verificar --escopo release --json`) exige `reproduced`;
   2. a D46 (`d46_non_regression.py verificar --json`) exige `reproduced`;
   3. o `evidence_sha256` precisa ser o `non_regression_sha256` que o gerador registra;
   4. o gerador decide o HOLD D46 pelas `unfixed_known_cves`.
3. **Prova de fechamento da D41 e a nodejs24 no gate:** implementadas nas fatias (c1), (c3) e (c2) (§1.4). As avaliações são geradas pelo produtor, nunca escritas à mão:
   ```sh
   node_gate.py avaliar --unit U --medicao medicao.json --fechamento proposta.json \
     --produzido DIR --tarball amd64=... --tarball arm64=... --out NOVO
   ```
   - **Saída:** num diretório novo, fora do checkout, sai o seguinte:
     - `assessment.proposto.json`: os sujeitos das duas arquiteturas, com rótulo da versão, `node_sha256` e inventário medidos, e cada componente com `d41_closure_v1`. Um sujeito do mesmo executável substitui o aprovado; os outros ficam;
     - `d41-closure/`: um `<sha256>.json` com os bytes do fechamento novo. Junto vai a cópia de cada fechamento aprovado que os sujeitos mantidos nomeiam (`carried_closures`). Essa cópia é lida do checkout e conferida pelo digest. Se um deles falta ou difere, o `avaliar` recusa;
     - `proposta-avaliacao.json`: `approval` `none`, as ligações e a prévia do gate.
   - **Como entra:** o assessment proposto e o diretório `d41-closure/` entram juntos, só pela classe `coverage_evidence` (ato 8).
   - **A prévia** é a do próprio `coverage_subject` (conferida nos testes e na avaliação real).
   - **Herança:** a proposta de herança (`INHERITABLE`, §2.3) continua outra coisa, distinta do aceite pelo consumidor.
4. **Esquema D46 por fechamento no gerador:** o #257 já foi integrado e o gerador lê o esquema 2. O consumo real depende da evidência integrada no commit de confiança.
5. **Admissão automática da herança D41.** O inventário (§2.3) produz a proposta, mas uma versão nova só tem evidência D41 admissível sem revisão por versão quando valem as três condições abaixo. **Sem elas, a existência do inventário não torna a Factory autônoma.**
   1. **Uma regra aprovada pelo Owner e codificada no consumidor (#218).** A regra diria que uma proposta `INHERITABLE`, recalculada no job protegido a partir dos artefatos assinados (medição, produtor e fontes), pode entrar como sujeito aprovado sem revisão humana por versão. Hoje, um sujeito novo só entra por PR revisado no `assessment.json`.
   2. **A prova de fechamento da D41 (item 3), integrada.** A herança copia as provas aprovadas. Uma prova `d41_closure_v1` é do fechamento da release aprovada, e o gate a recusa no sujeito religado. Por isso, uma versão nova precisa do próprio fechamento, recalculado no job protegido e julgado pelo `avaliar` (o teste `test_an_inherited_closure_proof_is_not_the_candidates_and_the_gate_refuses_it` fixa isso). Até a evidência gerada entrar pelo ato 8, os 21 componentes das duas unidades seguem `unresolved_v1`. A herança preserva o INCONCLUSIVE, e o gate dá `INDETERMINATE`. Com a evidência atual, o gate dá `REJECT` (§1.3).
   3. **A D46 da mesma versão,** capturada no job protegido com `--originais` e sem regressão. As duas versões de controle estão em HOLD D46 por regressões reais do zlib.
