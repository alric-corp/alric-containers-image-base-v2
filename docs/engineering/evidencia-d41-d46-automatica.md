# Evidência D41/D46 produzida e verificada sem aprovação manual por release saudável

Reserva: #255, coordenação 7123193620, §4 (alínea 6), §5 e §6.

Duas partes:
- a investigação, só de leitura, dos 21 componentes `unresolved_v1` da D41 na nodejs24;
- como a D41 e a D46 passam a ser produzidas e verificadas por código confiável.

Nada aqui altera o `assessment.json`, o `node_gate.py` ou entregas integradas. A implementação fica para reservas próprias.

## 1. D41 na nodejs24: por que os 21 componentes estão `unresolved_v1`

A avaliação aprovada (`pipeline/release/nodejs24/coverage/assessment.json`, 24.22.3) tem dois sujeitos, os `bin/node` x86_64 e aarch64 do `PINS`, com os mesmos 21 componentes. Os 42 itens têm prova `unresolved_v1`.

O `node_gate.py` conhece três tipos de prova:

| Tipo | O que decide | Limite |
|---|---|---|
| `unresolved_v1` | nada: sempre `INCONCLUSIVE` | registra só a lacuna e as fontes lidas |
| `primary_json_version_ranges_v1` | um advisory: pelas faixas semver da CNA no registro CVE 5 autenticado no `CVEProject/cvelistV5` em commit fixo dá `AFFECTED` ou `NOT_AFFECTED_IN_SOURCE_RANGE` | não prova que **não existe outro** advisory. Recusado para o zlib, porque um rótulo de versão não cobre a cópia do V8 |
| `zlib_negative_length_signed_shift_v1` | a CVE-2026-27171 por corpo de função no executável | os digests das funções são os da nodejs22 (`ZLIB_UNCORRECTED`) |

A política `NODE_BUILD_ANY_VULNERABILITY` dá `PASS` só sem achado e sem `INCONCLUSIVE`. Daí a ordem dos estados:
- **hoje:** `INCONCLUSIVE`, porque nenhum componente tem prova de fechamento;
- **com fechamento provado:** **`REJECT`**, por dois motivos: os 8 CVEs de OpenSSL que afetam a 3.5.9 (corrigidos só na 3.5.10) e a CVE-2026-27171 na cópia do zlib do V8.

Tabela por componente. A versão de todos vem de `process.versions.<chave>`, medida executando cada `bin/node` (avaliação, `review_basis` "origem-e-inventario-24.22.3"). O gate mede de novo na imagem e recusa um inventário diferente (`coverage_subject`).

| Componente | 24.22.3 | Fonte primária de avisos (lida pela avaliação) | Prova que o gate já tem | Lacuna |
|---|---|---|---|---|
| `acorn` | 8.18.0 | GitHub advisories `acornjs/acorn` | faixas CNA por advisory | fechamento: lista finita autenticada dos advisories do projeto |
| `ada` | 4.0.0 | GitHub advisories `ada-url/ada` | faixas CNA por advisory | fechamento |
| `amaro` | 1.1.11 | GitHub advisories `nodejs/amaro` | faixas CNA por advisory | fechamento |
| `ares` (c-ares) | 1.34.9 | GitHub advisories `c-ares/c-ares` | faixas CNA por advisory (alias `c-ares`) | fechamento |
| `brotli` | 1.2.1 | GitHub advisories `google/brotli`, changelog do Node | faixas CNA por advisory | fechamento |
| `icu` | 78.3 | GitHub advisories `unicode-org/icu` | faixas CNA por advisory | fechamento |
| `llhttp` | 9.4.4 | GitHub advisories `nodejs/llhttp`, changelog do Node | faixas CNA por advisory | fechamento |
| `merve` | 1.2.2 | GitHub advisories `nodejs/merve` | faixas CNA por advisory | fechamento |
| `nbytes` | 0.1.4 | GitHub advisories `nodejs/nbytes` | faixas CNA por advisory | fechamento |
| `ncrypto` | 0.0.1 | GitHub advisories `nodejs/ncrypto` | faixas CNA por advisory | fechamento |
| `nghttp2` | 1.70.0 | GitHub advisories `nghttp2/nghttp2`, blog de vulnerabilidades do Node | faixas CNA por advisory | fechamento |
| `openssl` | 3.5.9 | `openssl-library.org/news/vulnerabilities-3.5`, commits de correção, `deps/openssl` da tag | faixas CNA por advisory; 8 advisories registrados | 8 CVEs afetam a 3.5.9 (correção na 3.5.10): achado, não lacuna |
| `simdjson` | 4.6.11 | GitHub advisories `simdjson/simdjson` | faixas CNA por advisory | fechamento |
| `simdutf` | 6.4.0 | GitHub advisories `simdutf/simdutf` | faixas CNA por advisory | fechamento |
| `sqlite` | 3.54.1 | `www.sqlite.org/cves.html`, changelog do Node | faixas CNA por advisory | fechamento; a página do SQLite não é JSON assinado |
| `undici` | 7.30.2 | GitHub advisories `nodejs/undici`, changelog do Node | faixas CNA por advisory | fechamento |
| `uv` (libuv) | 1.52.1 | GitHub advisories `libuv/libuv` | faixas CNA por advisory (alias `libuv`) | fechamento |
| `uvwasi` | 0.0.23 | GitHub advisories `nodejs/uvwasi` | faixas CNA por advisory | fechamento |
| `v8` | 13.6.233.17-node.63 | `deps/v8/include` da tag, `SECURITY.md`, blog de vulnerabilidades do Node | nenhuma por versão: o V8 não publica faixas semver por CVE | prova de fonte (patches do Node sobre o V8) e fechamento |
| `zlib` | 1.3.2.1-motley-285e94b | registro CNA da CVE-2026-27171, `crc32.c` das duas cópias, correção upstream | `zlib_negative_length_signed_shift_v1`, digests da nodejs22 | digests da nodejs24; a CVE-2026-85091 (gzwrite) tem o mesmo problema de cópia |
| `zstd` | 1.5.7 | GitHub advisories `facebook/zstd` | faixas CNA por advisory | fechamento |

**O que falta para uma avaliação conclusiva:**
1. **Prova de fechamento por componente.** Um conjunto finito e autenticado de advisories do componente, por exemplo uma consulta sobre um snapshot do `cvelistV5` fixado por commit, com a regra de correspondência de produto declarada. Cada advisory encontrado é decidido por faixa CNA, e o conjunto vazio fica explícito. Esse tipo de prova não existe no gate.
2. **Provas de fonte** para o que não tem versão comparável: as duas cópias do zlib (o modelo é o do `d46_non_regression.py`: trecho anterior ou posterior à correção, no arquivo compilado) e os patches do Node sobre o V8.
3. **Gate da nodejs24.** O `node_gate.py` é da nodejs22 (`RELEASE = release/nodejs22`, digests de função da 22). O gate único da D41 (3) é da Claude sessão 6, por reserva própria (#217), depois do #216.
4. **Resultado previsível para a 24.22.3:** `REJECT`, pelos achados acima, até haver uma release com OpenSSL ≥ 3.5.10 e o zlib corrigido nas duas cópias, ou uma decisão de política sobre advisory baixo sem correção nos dois lados.

## 2. Produção e verificação automáticas

A regra é a da #219, "aprovação por política":
- o humano aprova uma vez, por PR revisado, o algoritmo, as fontes e as regras;
- a cada release saudável, a evidência é recalculada a partir de fontes fixadas por hash, e só passa com recálculo idêntico.

### 2.1 Camadas

| Camada | Aprovação | Conteúdo |
|---|---|---|
| Política | PR revisado (estrutural) | o algoritmo e a versão dele (`d46_non_regression.py`, versão 1); o fechamento por unidade (`CLOSURE`, `EMBEDDED`); as regras de prova de fonte (`ZLIB_SOURCE_FIXES`); as chaves fixadas; as regras de herança da D41 |
| Evidência por release | ninguém: o verificador recalcula | as fontes recortadas com URL, instante e SHA-256 de cada original (`ORIGENS.json`, `MANIFEST`); o `non-regression.json` recalculado |
| Exceção | revisão específica (HOLD) | regressão real; decisão `UNDETERMINED`; componente novo; fonte indisponível; mudança de algoritmo ou de fonte |

### 2.2 D46: recálculo determinístico, já implementado aqui

O `d46_non_regression.py` tem os três modos.
- **`recortar`:** reduz uma captura completa ao que a decisão usa e confere a assinatura do APKINDEX contra a chave fixada (reuso do `tools/wolfi_monitor/apkindex` do #215).
- **`recalcular`:** emite o `non-regression.json` no esquema 2 do gerador.
- **`verificar`:** confere o `MANIFEST` e compara byte a byte.

Desconhecido nunca vale como corrigido: vai para `unfixed_known_cves` e vira HOLD. Para outra unidade da família, só mudam as constantes de política (fechamento e regras de fonte), por PR revisado.

### 2.3 D41: herança da avaliação aprovada

Quando, para todo componente, a versão (`process.versions`) e o digest da árvore vendorizada (`deps/<componente>` do tarball de fonte assinado no `SHASUMS256.txt`) forem iguais aos da release avaliada, a avaliação é herdada:
- os sujeitos são revinculados aos `bin/node` novos;
- as provas ligadas a um binário, como a do zlib por corpo de função, são refeitas pelo gate sobre o executável novo, e sem correspondência o resultado é INCONCLUSIVE;
- componente com versão ou árvore diferente segue a política da D41 (prova automática onde existir, HOLD no resto).

A herança preserva o estado: a nodejs24 continua INCONCLUSIVE até haver prova de fechamento e o gate único.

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

1. **Job de captura só de leitura**, a partir do commit protegido, que gera o recorte e o `non-regression.json` de cada release candidata. Depende da OP 1 (ciclo D58, só `evaluate`) e não toca em AWS.
2. **Classe `coverage_evidence`** e o recálculo pelo verificador da #218 (OP 2).
3. **Prova de fechamento da D41 e gate da nodejs24** (sessão 6, D41 (3)).
4. **Esquema D46 por fechamento no gerador** (#255, já no esquema 2) e o consumo real, depois da integração do #257.
