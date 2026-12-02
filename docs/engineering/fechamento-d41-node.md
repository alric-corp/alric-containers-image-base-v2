# Fechamento D41 por componente, classes A e B (nodejs22 e nodejs24)

| Campo | Valor |
| --- | --- |
| Item | #217, recorte Node, fatia (c1) da D41. É a segunda condição técnica do ato 8 (#36). Coordenação: 7296094120 |
| Ferramenta | `pipeline/scripts/d41_closure.py`; testes em `build_tests/test_d41_closure.py` |
| Saída | **Proposta de prova por componente, nunca o `assessment.json`** (`approval` `none`) |
| Base de regras | `evidencia-d41-d46-automatica.md` §1.3 (critério conclusivo por classe) |
| Fora desta fatia | (c2): os tipos de prova no `node_gate.py`, o gate da 24 e as avaliações geradas pelo produtor, depois do merge do #326. (c3): a prova de fonte por cópia do zlib. O V8 (classe C) |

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

## 3. Para o ato 8 (#36)

**O fechamento torna a D41 conclusiva, e o resultado é `REJECT` nas duas unidades.** Mesmo com a regra do ato 8, uma versão nova só é admissível sem esses achados:
- uma linha 3.5 do OpenSSL mais nova;
- o `simdutf` corrigido;
- a resolução dos três achados VulnCheck, por prova de fonte ou por exceção revisada;
- a prova de fonte da classe C.

## 4. Como reproduzir

```sh
python3 -I -B pipeline/scripts/d41_closure.py capturar /caminho/captura                 # com rede
python3 -I -B pipeline/scripts/d41_closure.py recortar /caminho/captura /caminho/fontes  # sem rede
python3 -I -B pipeline/scripts/d41_closure.py verificar /caminho/fontes /caminho/captura
python3 -I -B pipeline/scripts/d41_closure.py decidir /caminho/fontes --json
```

Uma nova captura traz um pacote do `cvelistV5` mais novo e feeds atuais, e por isso pode dar outro resultado. Cada proposta vale para as fontes que ela cita: a tag do pacote, o SHA-256 do `MANIFEST` e as instantes no `ORIGENS.json`.
