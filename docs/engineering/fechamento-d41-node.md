# Fechamento D41 por componente, classes A e B (nodejs22 e nodejs24)

| Campo | Valor |
| --- | --- |
| Item | #217, recorte Node, fatia (c1) da D41. É a segunda condição técnica do ato 8 (#36). Coordenação: 7296094120 |
| Ferramenta | `pipeline/scripts/d41_closure.py`; testes em `build_tests/test_d41_closure.py` |
| Saída | **Proposta de prova por componente, nunca o `assessment.json`** (`approval` `none`) |
| Base de regras | `evidencia-d41-d46-automatica.md` §1.3 (critério conclusivo por classe) |
| Fora desta fatia | (c2): os tipos de prova no `node_gate.py`, o gate da 24 e as avaliações geradas pelo produtor, depois do merge do #326. (c3): a prova de fonte por cópia do zlib, em `d41_source_proof.py`. O V8 (classe C) |
| Ligação (c3) → fechamento | `decidir --prova-fonte`: a proposta composta com a prova de fonte, §2.3 |

As duas avaliações aprovadas têm 21 componentes cada, todos `unresolved_v1` (INCONCLUSIVE). A ferramenta fecha, para as classes A e B, o conjunto de advisories conhecidos de cada componente e decide cada advisory. O estado do componente é:
- **`COMPLETE`:** todos os advisories de um conjunto finito estão decididos não afetados. Isso inclui o conjunto vazio, desde que as duas fontes tenham sido lidas;
- **`AFFECTED`:** um advisory alcança a versão embutida;
- **`INCONCLUSIVE`:** falta uma fonte, ela está truncada ou ilegível, ou algum advisory ficou sem regra que o decida.

## 1. Procedimento

| Modo | Rede | O que faz |
| --- | --- | --- |
| `capturar OUT` | só GET | O coletor do #215 traz o feed de advisories de cada repositório da classe A (uma página de 100; página cheia é truncamento possível), a página do fornecedor de cada componente da classe B (OpenSSL e SQLite) e o índice de segurança do Node. Quando o GET de um feed é recusado por outro motivo que o tamanho, uma cópia autenticada e só de leitura (`gh api`) é lida por streaming com o mesmo teto de 64 MiB; acima dele, o feed fica indisponível. Em seguida, o pacote de release do `cvelistV5` da release mais recente (`releases/latest`: a tag é a que a release tem na hora da captura, e outra captura pode trazer outra), lido por streaming até um teto próprio (`CVELIST_MAX_BYTES`, 1,5 GiB). Cada salto passa pelo verificador de redirecionamento do coletor. O SHA-256 é calculado durante a escrita. |
| `recortar CAPTURA OUT` | não | Confere a captura: cada corpo contra o SHA-256, e o pacote por streaming. Autentica o pacote pela resposta da release capturada, nunca por campos copiados na captura (§1, abaixo). Varre o pacote por streaming, com teto para o arquivo interno (1,5 GiB) e para cada registro (64 MiB), e guarda os registros CNA que nomeiam o produto de um componente. Escreve `INDEX.json`, `ORIGENS.json` e `MANIFEST`. |
| `verificar FONTES CAPTURA` | não | Deriva o recorte de novo e compara arquivo a arquivo e o inventário. |
| `decidir FONTES [--json]` | não | Gera a proposta. O resultado da unidade segue `NODE_BUILD_ANY_VULNERABILITY`: `REJECT` com qualquer `AFFECTED`, `PASS` só com todos `COMPLETE`, `INDETERMINATE` no resto. |

**O inventário** e a versão do Node de cada unidade são os do `assessment.json` aprovado e do `PINS` do checkout em que a ferramenta roda. São lidos pelos leitores confinados do `d46_non_regression.py`, nunca de uma candidata.

**O pacote do `cvelistV5` torna o conjunto inutilizável** (`INCONCLUSIVE` em todo componente A ou B, antes da varredura) quando a resposta da release capturada não o autentica:
- não lista exatamente um asset do pacote;
- a URL baixada não é a do asset;
- o tamanho difere do do asset (truncado);
- o asset não publica um `digest` `sha256:<64 hex>`, ou ele difere dos bytes medidos;
- a tag da release não resolve num commit (`object.type` igual a `commit`).

Também fica inutilizável quando não é legível ou passa de um teto.

### 1.1 Decisão de cada advisory, nesta ordem

1. **CVE nomeado por uma release de segurança do Node** (índice `nodejs/security-wg`): decide a faixa `patched` dela (`node_patched` do D46), **nunca o rótulo do componente** (§1.3).
2. **Registro CNA do produto, só pelas entradas com a identidade do upstream.** Um nome de produto sozinho não prova identidade:
   - **upstream:** a entrada nomeia o repositório do upstream, ou um fornecedor dele (por exemplo `OpenSSL`, `Unicode`, `c-ares`);
   - **outro projeto:** toda entrada que nomeia o produto nomeia um repositório próprio, outro que o do upstream (um homônimo provado pela própria entrada). O advisory é `EXCLUDED`, salvo se o feed do repositório ou a página do fornecedor o nomeia.
     - A entrada de outro produto no mesmo registro nunca decide, nem empresta o repositório dela.
     - O fornecedor sozinho não prova nada, mesmo sendo o dono de um repositório que a entrada de outro produto nomeia. Exemplos: `sfackler` e `sfackler/rust-openssl`; `nodejs` e `nodejs/undici` (Codex C, 7355000014).
     - Basta uma entrada do produto sem repositório próprio para o registro ficar com identidade não provada;
   - **identidade não provada:** `n/a`, pacote de distribuição (Red Hat), outro fornecedor sem repositório (a extensão `openssl` do PHP). Não decide: o advisory fica `UNDECIDED`, salvo pelo advisory do repositório (passo 3).

   As entradas do upstream seguem a semântica CVE 5 do D46 (`cna_state`), com um passo conservador a mais: uma regra cujo limite superior ordenável já exclui a versão não se aplica, seja qual for o início dela.
   - Sem regra casada e sem `defaultStatus`, o registro é "silencioso", nunca "não afetado".
   - Uma regra em texto livre, ou com condições de plataforma ou de módulo, é "ambígua": não decide.
3. **CNA silenciosa:** decide o advisory do repositório.
   - Dentro da faixa vulnerável e antes da versão corrigida (`patched_versions`, com um `v` inicial lido), é afetado.
   - Numa versão corrigida da mesma linha, não é.
4. **Registro rejeitado pela CNA:** é `EXCLUDED`. Qualquer outro caso fica `UNDECIDED`.

## 2. Resultado com as fontes de 30/11/2026

- **Pacote `cvelistV5`:** tag `cve_2026-11-30_2300Z`, objeto `6233d6226bc7e051298206d245205cc95c7a5148`, 676.424.176 bytes, SHA-256 `417a76d5daf7e3023b6fef2866851baba2282124697a2d25349959d9a5aec3d9`, igual ao digest publicado. 433.570 registros varridos.
- **Feeds:** 18 da classe A, dos quais 13 vazios.
- **Outras fontes:** as páginas do OpenSSL e do SQLite, e o índice de segurança do Node.

| Componente | Classe | 22.23.5 | nodejs22 | 24.22.3 | nodejs24 |
| --- | --- | --- | --- | --- | --- |
| `acorn` | A | 8.16.0 | `COMPLETE` (0) | 8.18.0 | `COMPLETE` (0) |
| `ada` | A | 2.9.2 | `COMPLETE` (0) | 4.0.0 | `COMPLETE` (0) |
| `amaro` | A | 1.1.8 | `COMPLETE` (0) | 1.1.11 | `COMPLETE` (0) |
| `ares` | A | 1.34.9 | `INCONCLUSIVE` (24): 5 sem decisão | 1.34.9 | `INCONCLUSIVE` (24): 5 sem decisão |
| `brotli` | A | 1.1.0 | `INCONCLUSIVE` (2): 1 sem decisão | 1.2.1 | `INCONCLUSIVE` (2): 1 sem decisão |
| `cjs_module_lexer` | A | 2.2.0 | `COMPLETE` (0) | — | — |
| `icu` | A | 78.3 | `AFFECTED` (2): CVE-2026-137326 | 78.3 | `AFFECTED` (2): CVE-2026-137326 |
| `llhttp` | A | 9.4.4 | `COMPLETE` (0) | 9.4.4 | `COMPLETE` (0) |
| `merve` | A | — | — | 1.2.2 | `COMPLETE` (0) |
| `nbytes` | A | 0.1.3 | `COMPLETE` (0) | 0.1.4 | `COMPLETE` (0) |
| `ncrypto` | A | 0.0.1 | `COMPLETE` (0) | 0.0.1 | `COMPLETE` (0) |
| `nghttp2` | A | 1.69.0 | `AFFECTED` (7): CVE-2026-58055 | 1.70.0 | `AFFECTED` (7): CVE-2026-58055 |
| `openssl` | B | 3.5.9 | `AFFECTED` (319): 13 CVEs | 3.5.9 | `AFFECTED` (319): 13 CVEs |
| `simdjson` | A | 4.5.0 | `INCONCLUSIVE` (1) | 4.6.11 | `INCONCLUSIVE` (1) |
| `simdutf` | A | 6.4.2 | `AFFECTED` (2): GHSA-2hcf-vh97-g9vq | 6.4.0 | `AFFECTED` (2): GHSA-2hcf-vh97-g9vq |
| `sqlite` | B | 3.54.1 | `AFFECTED` (68): CVE-2026-119586 | 3.54.1 | `AFFECTED` (68): CVE-2026-119586 |
| `undici` | A | 6.29.1 | `INCONCLUSIVE` (62): 19 sem decisão | 7.30.2 | `INCONCLUSIVE` (62): 19 sem decisão |
| `uv` | A | 1.51.0 | `COMPLETE` (1) | 1.52.1 | `COMPLETE` (1) |
| `uvwasi` | A | 0.0.23 | `COMPLETE` (0) | 0.0.23 | `COMPLETE` (0) |
| `v8` | C | 12.4.254.21-node.57 | `INCONCLUSIVE` (classe C) | 13.6.233.17-node.63 | `INCONCLUSIVE` (classe C) |
| `zlib` | C | 1.3.1-e00f703 | `INCONCLUSIVE` (classe C) | 1.3.2.1-motley-285e94b | `INCONCLUSIVE` (classe C) |
| `zstd` | A | 1.5.7 | `INCONCLUSIVE` (5): 5 sem decisão | 1.5.7 | `INCONCLUSIVE` (5): 5 sem decisão |

Entre parênteses está o número de advisories do conjunto.

**Resultado das duas unidades: `REJECT`.** São 5 `AFFECTED`, 9 `COMPLETE` e 7 `INCONCLUSIVE`. A D41 deixa de ser só INCONCLUSIVE e passa a ser conclusiva. É o critério funcionando, não um defeito (7296094120).

### 2.1 Leitura dos achados

- **`openssl` 3.5.9:** 13 CVEs afetados pelas regras da própria CNA `openssl`, todos corrigidos numa 3.5 mais nova. O §1.3 já previa o achado, com 8 CVEs na época.
- **`simdutf` (6.4.2 e 6.4.0):** o advisory do repositório, sem CVE, vale para `>= 5.6.4, < 9.2.1`, com correção na 9.2.1. O índice do Node não o nomeia.
- **`icu` 78.3, `nghttp2` 1.69.0 e 1.70.0 e `sqlite` 3.54.1:** afetados por regras de versão da CNA **VulnCheck**. As regras dessa CNA já se mostraram largas demais:
  - a CVE-2026-58055 do nghttp2 é um defeito do proxy `nghttpx`, não da `libnghttp2` embutida (`evidencia-d46-nodejs22.md` §2);
  - os três ficam `AFFECTED` pela regra, que é a leitura conservadora;
  - são candidatos a uma prova de fonte, na (c3), ou a uma exceção declarada e revisada. **Nunca vão para `COMPLETE` sem prova.**
- **Os `INCONCLUSIVE` das classes A e B** vêm de registros antigos que nenhuma regra ordena, e ficam sem decisão:
  - `c-ares` (CNA redhat: `c-ares 1.16.1`);
  - `undici` (CNA openjs: `< 6.24.0; 7.0.0 < 7.24.0`);
  - `zstd` (CNA facebook: `1.4.1..unspecified` e uma regra sem `defaultStatus`);
  - `brotli` (CNA Google sem `defaultStatus`);
  - `simdjson` (CNA CERT-PL com condições de plataforma e módulo).
- **`COMPLETE` com conjunto vazio:** `acorn`, `ada`, `amaro`, `cjs_module_lexer`, `llhttp`, `merve`, `nbytes`, `ncrypto` e `uvwasi`. Têm o feed do repositório lido e vazio, e nenhum registro CNA do produto no pacote.

### 2.2 Efeito da identidade do upstream (corretivo de 02/12)

Com a mesma captura, os estados dos componentes não mudam. Duas decisões de advisory do `openssl` mudam:
- a CVE-2023-53159, do crate Rust `openssl` (fornecedor `sfackler`, sem repositório), passa de `UNAFFECTED` (pelo `defaultStatus` de outro produto) a `UNDECIDED`;
- a CVE-2025-3416 nomeia o repositório `sfackler/rust-openssl` só numa entrada que não é o produto (o pacote `rust-openssl`). A entrada que nomeia o produto é a do pacote `openssl` da Red Hat, sem repositório. Por isso o advisory fica `UNDECIDED` (identidade não provada), e não `EXCLUDED`.

Os registros de distribuição (Red Hat) e os `n/a` já eram `UNDECIDED`. Continuam assim, agora com a base "identidade não provada".

**Segundo corretivo (02/12).** O dono comum de dois produtos do mesmo registro deixou de valer como vínculo. Com a mesma captura, a proposta real é a mesma, byte a byte (`b3f7f929…`), porque nenhum registro real dependia desse vínculo.

### 2.3 Composição com a prova de fonte (c3)

`decidir FONTES --prova-fonte FONTES_C3` compõe o fechamento com a prova de fonte da fatia (c3), do `d41_source_proof.py`.

**Como a prova entra:**
- **Recalculada, nunca lida pronta:** a prova é decidida de novo a partir do recorte da (c3), conferido pelo `MANIFEST` dele antes de qualquer leitura. O código das duas ferramentas e o `SHASUMS256.txt` aprovado vêm do checkout em que o comando roda.
- **Ligada ao sujeito:** cada unidade precisa ter, nos três lados, a mesma release aprovada no checkout: no fechamento, na prova e no checkout. A fonte do Node que a prova leu (`node_source_sha256`) também precisa ser a que o `SHASUMS256.txt` aprovado lista.
- **Mesmo pacote:** a prova precisa citar o mesmo pacote do `cvelistV5` do fechamento, pela tag, pelo SHA-256 e pelo commit, e o pacote precisa ser utilizável dos dois lados.
- **Recusa inteira:** fora disso, o comando dá `RESULT FAIL` e nenhuma proposta. A prova nunca é aplicada pela metade. Os casos são:
  - outra proposta que não a da (c3);
  - outro pacote;
  - outra release;
  - uma unidade ausente;
  - outra fonte do Node.

**O que a prova decide:**
- **`zlib` (classe C):** recebe as decisões por cópia compilada da prova:
  - `AFFECTED` continua `AFFECTED`;
  - `NOT_AFFECTED` vira `UNAFFECTED`;
  - `EXCLUDED` (registro rejeitado pela CNA) continua `EXCLUDED`;
  - qualquer outra decisão fica `UNDECIDED`.

  **Quando a lista entra:** só quando o estado que ela dá, pela regra do §1, é o próprio estado que a prova dá ao zlib. Nunca sai um estado melhor que o da prova.
  - **Prova que não leu a unidade** (lista vazia e `INCONCLUSIVE`): o zlib fica `INCONCLUSIVE`, com o motivo da prova na base. Uma lista vazia que significa "não li" nunca vira `COMPLETE` (Claude A, 7358060221). O mesmo vale para um `INCONCLUSIVE` sobre uma lista que leria `COMPLETE`.
  - **Prova que se contradiz:** um estado que a própria lista não dá (por exemplo, `COMPLETE` com um registro afetado, ou um estado fora de `AFFECTED`, `COMPLETE` e `INCONCLUSIVE`) é recusado inteiro, com `RESULT FAIL`.
  - **Conjunto do zlib:** são todos os registros do pacote do `cvelistV5` que a CNA liga ao zlib (`is_zlib_advisory` da (c3)), sem feed de repositório nem página do fornecedor. Um `COMPLETE` do zlib vale para esse conjunto.
- **Os advisories que a prova decide nos outros componentes** (icu, nghttp2 e sqlite) recebem a decisão dela, pelo mesmo mapa. Os que ela não decide ficam como estavam no fechamento.
- **O estado de cada componente** é recalculado pela regra do §1 quando vem dos próprios advisories. Por isso, a ausência provada de um trecho afasta só o advisory que cita esse trecho, nunca o componente inteiro.
- **Um finding só toca um componente** quando um advisory do fechamento casa com o CVE dele e o estado do componente vem desses advisories. Um componente que o fechamento não leu (`INCONCLUSIVE` sem lista, por fonte não capturada, sem regra ou da classe C) fica como está (Claude A, 7358729144). Nunca sai um estado melhor que o do fechamento ou o da prova.

A saída leva `source_proof`, com:
- o SHA-256 da prova recalculada;
- o `sources_manifest_sha256` dela;
- o pacote;
- por unidade, a release e a fonte do Node ligadas.

**Resultado composto, com as fontes de 30/11/2026:**

| Fonte | Valor |
| --- | --- |
| Pacote `cvelistV5` | tag `cve_2026-11-30_2300Z`, SHA-256 `417a76d5daf7e3023b6fef2866851baba2282124697a2d25349959d9a5aec3d9`, commit `6233d6226bc7e051298206d245205cc95c7a5148` |
| Recorte do fechamento (c1) | `sources_manifest_sha256` `ceb1a45c9a715868f88f6d892a5394259e4ea45b2e92f2860903a000a67b8041` |
| Recorte da prova de fonte (c3) | `sources_manifest_sha256` `3d603d90cb7f3494836307f80169a3dc077db8374d12d35f181fa2a56baef6f7`; prova `06ab1e7a0b91566eaa7d057fc9fd515345b124d98bf5a109a1903122080183af` |
| Proposta composta | `437fee09f240baedd808ac8e98e19634672f0099c73d657fe7b0359eb5cb5efe`; duas execuções dão os mesmos bytes |

**Origem examinada.** As duas unidades usam o binário oficial do nodejs.org, autenticado pelo `SHASUMS256.txt` assinado e fixado no checkout.

| Unidade | Rota examinada | Release | Fonte (`node-v<versão>.tar.xz`) | `bin/node` amd64 | `bin/node` arm64 |
| --- | --- | --- | --- | --- | --- |
| `nodejs22` | oficial: `image-base-nodejs-22`, a rota que as imagens da 22 usam | 22.23.5 | `6cce7c58bf058700c643944903d60a325e8c9ceede1f5c2c088b435f2ada091a` | `2f822d544601dfff107f57d945b649d15c5bf6302595735a6bd9cdc7ee9669bd` | `bb71f797d1b3d156d012c59b152c413cf7d4940156cafcde28f1731201ceaf1c` |
| `nodejs24` | oficial: a rota alternativa de `pipeline/release/nodejs24`, que nenhuma imagem usa | 24.22.3 | `48ca3aa8a9b02133356922ef4fc80200e00598c80a4ef446f7c39a459222593d` | `a7ec1b37e6ff9d187e4198c5b6df9a4eb1c74dd31804fb3bac55cc4ceca1ac01` | `8f9c2a55879e9705cb285b6cdd649d95df642c6720f052cb30f300d2677da99f` |

**A `nodejs24` usa o Wolfi.** As imagens da `nodejs24` usam o `nodejs-24` do Wolfi (`pipeline/frameworks/nodejs24*.yaml`). Por isso, o resultado da 24 vale para o binário oficial, não para essas imagens nem para os digests delas.

**Por unidade e componente.** As colunas 22 e 24 trazem a versão e o estado composto. A coluna "Para reavaliar" diz o que permite uma nova avaliação.

| Componente | `nodejs22` | `nodejs24` | Evidência | Correção necessária | Para reavaliar |
| --- | --- | --- | --- | --- | --- |
| `openssl` | 3.5.9 `AFFECTED` | 3.5.9 `AFFECTED` | 13 CVEs afetados pela regra da CNA `openssl`; 187 sem decisão | OpenSSL ≥ 3.5.10 | Uma release do Node com OpenSSL ≥ 3.5.10 |
| `simdutf` | 6.4.2 `AFFECTED` | 6.4.0 `AFFECTED` | GHSA-2hcf-vh97-g9vq (`>= 5.6.4, < 9.2.1`) | simdutf ≥ 9.2.1 | Uma release do Node com simdutf ≥ 9.2.1 |
| `icu` | 78.3 `AFFECTED` | 78.3 `AFFECTED` | CVE-2026-137326: o código citado está presente em `deps/icu-small` (c3). A CVE-2025-5222 fica sem decisão (identidade não provada) | A correção da CVE-2026-137326 no ICU embutido | Uma release do Node cujo ICU traga a correção |
| `zlib` | 1.3.1-e00f703 `AFFECTED` | 1.3.2.1-motley-285e94b `AFFECTED` | **22:** CVE-2026-27171 sem correção nas duas cópias. **24:** CVE-2026-27171 sem correção em `deps/v8/third_party/zlib`, e CVE-2026-85091 sem correção em `deps/zlib`. Os demais ficam `UNDETERMINED` em ao menos uma cópia | As correções nas duas cópias compiladas (`deps/zlib` e `deps/v8/third_party/zlib`) | Uma release do Node cujas duas cópias tragam as correções |
| `nghttp2` | 1.69.0 `INCONCLUSIVE` | 1.70.0 `INCONCLUSIVE` | CVE-2026-58055 afastada: o código do `nghttpx` está ausente de `deps/nghttp2` (c3). A CVE-2016-1544 fica sem decisão (regra da CNA certcc não ordenável) | Nenhuma de código. Falta decidir a CVE-2016-1544 | Uma regra que a ordene, ou uma exceção revisada |
| `sqlite` | 3.54.1 `INCONCLUSIVE` | 3.54.1 `INCONCLUSIVE` | CVE-2026-119586 afastada: o código citado está ausente de `deps/sqlite` (c3). 58 sem decisão: 45 sem registro CNA, 7 com condição de plataforma (VulnCheck), 5 com identidade não provada | Nenhuma de código. Faltam 58 decisões | Decisão dos 58 por fonte ou regra, ou exceção revisada |
| `ares` | 1.34.9 `INCONCLUSIVE` | 1.34.9 `INCONCLUSIVE` | 5 sem decisão: 3 com identidade não provada e 2 faixas de advisory ilegíveis | Nenhuma de código | Decisão dos 5 |
| `brotli` | 1.1.0 `INCONCLUSIVE` | 1.2.1 `INCONCLUSIVE` | 1 sem decisão: CNA Google sem `defaultStatus` | Nenhuma de código | Decisão do registro |
| `simdjson` | 4.5.0 `INCONCLUSIVE` | 4.6.11 `INCONCLUSIVE` | 1 sem decisão: CNA CERT-PL com condições de plataforma e módulo | Nenhuma de código | Decisão do registro |
| `undici` | 6.29.1 `INCONCLUSIVE` | 7.30.2 `INCONCLUSIVE` | 19 sem decisão: regras não ordenáveis (openjs, GitHub_M) e faixas ilegíveis | Nenhuma de código | Decisão dos 19 |
| `zstd` | 1.5.7 `INCONCLUSIVE` | 1.5.7 `INCONCLUSIVE` | 5 sem decisão: regras da CNA facebook não ordenáveis, ou sem `defaultStatus` | Nenhuma de código | Decisão dos 5 |
| `v8` | 12.4.254.21-node.57 `INCONCLUSIVE` | 13.6.233.17-node.63 `INCONCLUSIVE` | Classe C, sem catálogo de correções por versão do Chromium | Nenhuma de código | Uma regra da classe C para o V8, fora destas fatias |
| `uv` | 1.51.0 `COMPLETE` | 1.52.1 `COMPLETE` | 1 advisory decidido não afetado | — | Uma nova captura |
| `acorn`, `ada`, `amaro`, `cjs_module_lexer` (só 22), `llhttp`, `merve` (só 24), `nbytes`, `ncrypto` e `uvwasi` | `COMPLETE` | `COMPLETE` | Feed do repositório lido e vazio, sem registro CNA do produto | — | Uma nova captura |

**Resultado das duas unidades: `REJECT`.** Cada uma tem 4 `AFFECTED`, 9 `COMPLETE` e 8 `INCONCLUSIVE`. Em relação ao §2:
- **`nghttp2` e `sqlite`:** saem de `AFFECTED` para `INCONCLUSIVE`, não para `COMPLETE`;
- **`zlib`:** sai de `INCONCLUSIVE` para `AFFECTED`;
- **`icu`:** continua `AFFECTED`, agora com o código citado presente.

**No gate (c2),** a avaliação gerada com esta proposta dá `REJECT` nas duas arquiteturas:
- 16 achados na 22.23.5;
- 17 na 24.22.3.

Os achados da CVE-2026-58055 e da CVE-2026-119586 saem. Os componentes delas continuam `INCONCLUSIVE`.

## 3. Para o ato 8 (#36)

**O fechamento torna a D41 conclusiva, e o resultado é `REJECT` nas duas unidades.** Mesmo com a regra do ato 8, uma versão nova só é admissível sem esses achados:
- uma linha 3.5 do OpenSSL mais nova;
- o `simdutf` corrigido;
- o ICU com a correção da CVE-2026-137326, que a prova de fonte achou presente;
- as correções do zlib nas duas cópias compiladas (§2.3);
- as decisões que faltam aos componentes `INCONCLUSIVE`, que a prova de fonte não fecha (§2.3).

## 4. Como reproduzir

```sh
python3 -I -B pipeline/scripts/d41_closure.py capturar /caminho/captura                 # com rede
python3 -I -B pipeline/scripts/d41_closure.py recortar /caminho/captura /caminho/fontes  # sem rede
python3 -I -B pipeline/scripts/d41_closure.py verificar /caminho/fontes /caminho/captura
python3 -I -B pipeline/scripts/d41_closure.py decidir /caminho/fontes --json
python3 -I -B pipeline/scripts/d41_closure.py decidir /caminho/fontes --prova-fonte /caminho/fontes-c3 --json  # composta, §2.3
```

O recorte da (c3) sai do `d41_source_proof.py recortar`, que tem o próprio `verificar`.

Uma nova captura traz um pacote do `cvelistV5` mais novo e feeds atuais, e por isso pode dar outro resultado. Cada proposta vale para as fontes que ela cita: a tag do pacote, o SHA-256 do `MANIFEST` e as instantes no `ORIGENS.json`.

## 5. Uma candidata (fatia c4)

Sem parâmetros, a ferramenta avalia a release aprovada do checkout em que roda, como antes. Os bytes são os mesmos: `b3f7f929…` na (c1), `06ab1e7a…` na (c3) e `437fee09…` na composição.

Para uma candidata, `capturar`, `recortar`, `verificar` e `decidir` recebem os três parâmetros juntos. Faltar um é recusa.

| Parâmetro | O que é |
| --- | --- |
| `--repo REPO` | a árvore da candidata, lida só como dado. Nunca é um link, e nunca é o próprio checkout. Os caminhos dentro dela são lidos componente a componente, sem seguir link (`resolver.candidate_directory`) |
| `--version V` | a release da candidata: um diretório real `v<V>` de `REPO`, cujo `PINS` declara `V` |
| `--medicao M` | a medição do `node_gate.py medir` |

**O inventário é o medido.**
- A medição precisa ser da unidade e da versão, com `pins_sha256` igual ao do `PINS` de `REPO/v<V>`.
- Cada arquitetura é ligada ao tarball oficial da versão, `node-v<V>-linux-<x64|arm64>.tar.xz`. O nome nunca vem da medição. O `PINS` precisa listá-lo, e o sujeito tem de trazer esse nome, o `tarball_sha256` desse `PINS` e o `node_sha256` do executável da arquitetura. Faltar um campo, ou trazer o par da outra arquitetura, é recusa (Codex A, #217/7366255535).
- O `medicao_sha256` é dos bytes lidos. A medição é lida de novo depois de interpretada e, se mudou, é recusada. Nunca é lida por link.
- O assessment da candidata nunca é lido.
- O código e as chaves vêm do checkout (`TRUST_ROOT`).

**Uma candidata se avalia sozinha.** A captura tem só a unidade dela.
- O `INDEX.json` do recorte e a proposta trazem `candidate`, com o `pins_sha256` e o `medicao_sha256`. No modo padrão, nenhum dos dois ganha chave.
- O `decidir` com os parâmetros recusa um recorte que não seja o dessa candidata: da release aprovada, de outra medição ou de outro `PINS`.
- Um recorte de candidata não decide sem a candidata nomeada.
- A composição (`--prova-fonte`) liga a prova à release e à fonte da candidata: o `SHASUMS256.txt` de `REPO/v<V>`, com a assinatura verificada pelas chaves do checkout. Ver `prova-fonte-d41-node.md` §6.
- A proposta da (c3) também traz o `candidate` do seu recorte, e a composição exige que ele seja igual ao da (c1). Com a mesma unidade, versão, fonte, `PINS` e pacote, uma prova cortada sobre outra medição é recusada. Uma prova da release aprovada também é recusada para uma candidata, e vice-versa (Codex A, #217/7366255535).

```sh
python3 -I -B pipeline/scripts/d41_closure.py capturar /caminho/captura --units U --repo REPO --version V --medicao M
python3 -I -B pipeline/scripts/d41_closure.py recortar /caminho/captura /caminho/fontes --repo REPO --version V --medicao M
python3 -I -B pipeline/scripts/d41_closure.py verificar /caminho/fontes /caminho/captura --repo REPO --version V --medicao M
python3 -I -B pipeline/scripts/d41_closure.py decidir /caminho/fontes --prova-fonte /caminho/fontes-c3 --json --repo REPO --version V --medicao M
```

**Controle real em 02/12.** A release aprovada foi dada como candidata, para cada unidade. A árvore é a saída do produtor (`PINS` `a1db00dd…` na 22 e `a24d88f3…` na 24), e a medição é a real.
- O recorte, o `verificar` (`reproduced`) e o `decidir` dão as mesmas decisões, componente a componente, do fechamento aprovado: `REJECT`, com 5 `AFFECTED`, 9 `COMPLETE` e 7 `INCONCLUSIVE`, só com a (c1).
- O resultado é ligado ao `PINS` e à medição da candidata.

Nenhuma candidata real é admitida por isso. A aceitação continua com o consumidor, no ato 7.
