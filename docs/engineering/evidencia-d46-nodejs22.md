# Evidência D46 da nodejs22 (22.23.5): **2 regressões e 11 correções sem prova, HOLD**

Reserva: #255, coordenação 7170899667, com a extensão 7171994514 (INICIO 7172004117). Recalculada pelo algoritmo versão `3` na reserva única dos P3, 7178406469. O mecanismo é o do #271, `pipeline/scripts/d46_non_regression.py`, descrito em `evidencia-d46-nodejs24.md` §3; o §3 abaixo diz o que a versão 3 mudou.

Arquivos:
- a evidência, `pipeline/release/nodejs22/coverage/non-regression.json`, no esquema 2 do gerador #255;
- as fontes recortadas, em `pipeline/release/nodejs22/coverage/d46-sources/`;
- a política da unidade, a entrada `nodejs22` em `UNITS` do `d46_non_regression.py`.

## 1. A regra e o fechamento

D46 (OWNER_DECISION 7030960347, leitura ampla confirmada pela D59 §5, 7131656216): a unidade só usa a rota se a versão da rota trouxer todas as correções de CVE que o Wolfi em uso já tem. O "Wolfi em uso" é o `nodejs-22` mais os pacotes de sistema que saem da imagem quando a unidade usa o binário oficial.

A nodejs22 já está na rota oficial (`image-base-nodejs-22`). O lado do Wolfi é o pacote que a rota substitui: o `nodejs-22` do Wolfi e o fechamento dele. O README da unidade não tem a seção "O que muda na imagem". Por isso o fechamento foi **medido** em 2026-11-25, por volta de 19:06Z, com:
- o apko fixado da CI, `cgr.dev/chainguard/apko@sha256:7fcdcd1c…f2e6`, o mesmo do `build-scan-publish-dev.yml`, comando `show-packages`;
- a chave fixada do Wolfi;
- duas configurações sobre a mesma base, `ca-certificates-bundle` e `tzdata`. O `image-base-ca-certificates` é da Factory e fica igual nos dois lados.

As duas configurações:
- **Wolfi:** a base mais o `nodejs-22`.
- **Rota:** a base mais as bibliotecas de que o `bin/node` oficial precisa. Elas foram lidas do `DT_NEEDED` dos dois `bin/node` da 22.23.5, cujos SHA-256 são os do `PINS`: `libc.so.6`, `libm.so.6`, `libdl.so.2`, `libpthread.so.0`, `libstdc++.so.6` e `libgcc_s.so.1`.

Saem 15 pacotes, iguais em x86_64 e aarch64, e não entra nenhum:
- `nodejs-22`;
- `openssl-3.6-libcrypto` e `openssl-3.6-libssl`;
- `openssl-4.0-libcrypto` e `openssl-4.0-libssl`;
- `openssl-provider-legacy-allowed`;
- `libicu78` e `icu78-data-full`;
- `libbrotlicommon1`, `libbrotlidec1` e `libbrotlienc1`;
- `c-ares`, `libnghttp2-14`, `libuv` e `zlib`.

A glibc, a `libstdc++` e a `libgcc` ficam nos dois lados. A lista é a de `UNITS["nodejs22"]["closure"]`.

O método da medição também está no README da unidade (`pipeline/release/nodejs22/README.md`), na seção do fecho.

**Diferenças da 24:** o OpenSSL do `nodejs-22` do Wolfi vem em duas linhas. O `nodejs-22` liga a `libcrypto.so.3` e a `libssl.so.3`, que vêm da 3.6 (origem `openssl`). O `openssl-3.6-libcrypto` e o `openssl-3.6-libssl` dependem do `openssl-4.0-libcrypto`, do `openssl-4.0-libssl` e do `openssl-provider-legacy-allowed` (linhas `D:` do APKINDEX assinado). Por isso a política da 22 (`UNITS["nodejs22"]["embedded"]`) tem as duas origens do OpenSSL, com o mesmo produto da CNA (`OpenSSL`) e a mesma chave do binário (`process.versions.openssl`). Cada unidade declara os componentes dela, e a 24 só tem a origem `openssl-4.0`.

## 2. Resultado

| | |
|---|---|
| Wolfi em uso | `nodejs-22` 22.23.2-r1, `openssl` 3.6.5-r7, `openssl-4.0` 4.0.3-r8, `zlib` 1.4-r0, `brotli` 1.2.1-r4, `c-ares` 1.34.9-r1, `libuv` 1.53.0-r1, `nghttp2` 1.71.0-r2, ICU 78.3-r4 e `openssl-provider-legacy-allowed` 4.1.0-r1 (APKINDEX assinado, x86_64 e aarch64) |
| Rota | Node 22.23.5 oficial: OpenSSL 3.5.9, zlib 1.3.1-e00f703, brotli 1.1.0, c-ares 1.34.9, libuv 1.51.0, nghttp2 1.69.0 e ICU 78.3 |
| Correções do Wolfi (secdb, versão diferente de `0`) | 160 linhas, 141 CVEs |
| Provadas na 22.23.5 oficial | 128 CVEs |
| **Regressão confirmada** | **CVE-2026-27171 e CVE-2026-58055** |
| **Sem prova (nunca contam como corrigidas)** | **11 CVEs** |

As 13 vão para `unfixed_known_cves`, e o gerador dá HOLD. Com o algoritmo 2 eram 48: as 35 que saíram são correções da linha 3.6 do OpenSSL que a CNA descreve também na linha 3.5 (§3).

**A baseline vem do secdb, não da versão do pacote.** Ela traz toda correção que o secdb do Wolfi lista para as origens do fecho. Algumas estão em versões mais novas que o pacote em uso: 7 CVEs do `nodejs-22` estão em 22.23.4-r0 e 22.23.5-r0, e o pacote em uso é 22.23.2-r1. É o lado seguro, porque a rota precisa trazê-las também, e a 22.23.5 oficial traz as 7.

**Regressões:**
- **CVE-2026-27171** (`crc32_combine_gen64` com `len2 < 0`, corrigida no `zlib` 1.3.2-r0). As **duas** cópias da 22.23.5 compilam o `crc32.c` sem o guarda:
  - a `deps/zlib`, com `ZLIB_VERSION` "1.3.1", a que o binário informa;
  - a `deps/v8/third_party/zlib`, com "1.3.0.1-motley".

  A avaliação aprovada da D41 da 22 já registra a condição nas duas cópias (`zlib_negative_length_signed_shift_v1`).
- **CVE-2026-58055** (nghttp2, corrigida no `nghttp2` 1.70.0-r0). Uma regra de versão da CNA (VulnCheck) põe a 1.69.0 embutida como afetada, e o Wolfi já está na 1.71.0. É regressão pela regra da D46.
  - O registro da CNA e o aviso do GitHub (`GHSA-xrr7-82jr-v58x`) descrevem o defeito no proxy `nghttpx`.
  - O commit de correção citado pela CNA (`nghttp2/nghttp2@ab28105c`) só altera arquivos `src/shrpx_*`, que são do `nghttpx`, e não a `libnghttp2` que o Node embute.
  - Isso não muda a decisão, que é da regra. Uma prova de fonte poderia destravar a CVE: o arquivo corrigido fora de toda lista de build da cópia, como o `NOT_COMPILED` do zlib. Essa prova seria uma regra nova, decidida pela ferramenta, nunca uma exceção à mão.

**Sem prova (11):**
- **OpenSSL 3.6, silenciosas sobre a 3.5 (4): CVE-2026-28386, CVE-2026-35188, CVE-2026-42765 e CVE-2026-54876.** O Wolfi corrigiu na linha 3.6. A CNA `openssl` só descreve as linhas 3.6 e 4.0 e põe a 3.5.9 como não afetada só pelo `defaultStatus`. Entre linhas, silêncio nunca vale como corrigido (§3).
  - Três delas (CVE-2026-35188, CVE-2026-42765 e CVE-2026-54876) também foram corrigidas na linha 4.0 do Wolfi, onde a correção está provada pela regra de sempre. Elas aparecem em `candidate_fixed_cves` e em `unfixed_known_cves`, e o gerador as trata como não corrigidas: `unfixed_known_cves` vence.
- **OpenSSL, regras antigas da CNA (2): CVE-2022-3358 e CVE-2022-3602.** O registro escreve a faixa em texto ("Fixed in OpenSSL 3.0.6 (Affected 3.0.0-3.0.5)"), que não se ordena contra a 3.5.9.
- **`nodejs-22` (3):**
  - CVE-2025-23090: o registro da CNA está `REJECTED`;
  - CVE-2024-6923 e CVE-2024-7592: são CVEs do CPython (CNA PSF), listadas no secdb do `nodejs-22`, sem produto Node e fora do índice do Node.

  As três são candidatas ao caminho de exceção (§4). Nenhuma está declarada nesta evidência.
- **zlib (2):**
  - CVE-2026-85091: nenhuma das duas cópias tem o trecho anterior nem o posterior de `madler/zlib@df84af25` no `gzwrite.c`;
  - CVE-2023-45853: como na 24. O `minizip` não é compilado na `deps/zlib`, e o `v8.gyp` tem entradas sem expansão.

**As outras 128 CVEs estão no binário oficial.** Por linha do secdb:
- **Node (25 linhas):** a CNA e o índice `vuln/core` do Node, cruzados. O `nodejs-22` do Wolfi (22.23.2-r1) é mais antigo que a rota, então nenhuma correção dele cai na trava de ordem.
- **OpenSSL 4.0 (43 linhas):** a CNA põe a 3.5.9 como não afetada. A linha é outra e a maior também, então a regra é a de sempre, sem trava.
- **OpenSSL 3.x, linha `openssl` (68 linhas):**
  - 33 correções vieram em releases upstream até a 3.5.9 (de 3.0.7 a 3.5.4), sem trava, com a 3.5.9 não afetada pela CNA;
  - 35 correções vieram na linha 3.6. A CNA `openssl` dá para cada uma a faixa explícita da linha 3.5, "affected 3.5.0 to < 3.5.N", com N entre 5 e 8: 12 com 3.5.5, 7 com 3.5.6, 15 com 3.5.7 e 1 com 3.5.8. A página oficial do OpenSSL para a 3.5 traz as mesmas faixas, como a revisão 7177061056 conferiu.
- **brotli (1 linha):** a CVE-2026-111497, decidida pelo índice do Node (entrada 204, `patched ^22.23.4`), nunca pelo rótulo 1.1.0.
- **c-ares (5), libuv (1) e nghttp2 (2):**
  - pela release upstream `-r0` da mesma linha, já contida na versão embutida, quando a CNA não diz nada;
  - a CVE-2023-44487 do nghttp2, pelo índice do Node (entrada 126, fora da faixa vulnerável).
- **zlib (2 antigas):** a CVE-2018-25032 e a CVE-2022-37434, pela `ZLIB_VERSION` das duas cópias.

Entradas do Wolfi com versão `0` (declaradas "não afetado") não são correções. São 9, por exemplo a CVE-2026-22184 (`zlib`) e a CVE-2023-0466 (`openssl`).

## 3. A trava de ordem por linha de release (algoritmo 3)

As duas revisões do #293 (7177061056 e 7177058971) mediram que a trava do algoritmo 2 comparava só o número maior. Assim, a 3.6 e a 3.5 do OpenSSL contavam como a mesma linha. A coordenação trocou a regra na reserva 7178406469, com as decisões da resposta por mensagem de 26/11:
- **Linha de release:** para o OpenSSL é a maior e a menor (3.5 e 3.6 são duas linhas, cada uma com as suas correções). Para os outros componentes continua sendo a maior. Cada unidade declara isso em `UNITS[unidade]["embedded"]`, campo `line`.
- **Mesma linha:** a trava continua. Uma correção do Wolfi numa versão mais nova que a da rota, na mesma linha, nunca conta.
- **Outra linha da mesma maior** (OpenSSL 3.6 contra 3.5.9): só uma regra explícita da CNA para a linha embutida decide "corrigido". Pode ser uma regra de versão que põe a versão embutida como `unaffected`, ou uma faixa `affected` da linha que termina na versão embutida ou antes. Só o `defaultStatus` não basta: a linha fica indeterminada.
- **Outra maior** (OpenSSL 4.0 contra 3.5.9) e os outros componentes: nada muda.

Nenhuma outra regra da D46 muda (D59 §5).

## 4. O caminho de exceção

Algumas entradas nunca se decidem pelas regras: um registro `REJECTED`, ou uma CVE de outro produto listada no secdb do pacote. Para elas existe um caminho declarado, também decidido na resposta da coordenação de 26/11:
- **O arquivo:** `d46-sources/EXCECOES.json`, coberto pelo `MANIFEST` e revisado por PR. Ele nunca é fonte oficial e não pode aparecer no `ORIGENS.json`.
- **O conteúdo:** cada exceção nomeia uma linha (origem, versão do Wolfi, CVE) e um de dois motivos. A ferramenta confere o motivo contra o registro capturado, nunca contra o texto do arquivo:
  - `cna-rejected`: o registro da CNA está `REJECTED`;
  - `foreign-product`: nenhum produto do registro é componente da unidade (o Node, os componentes embutidos, as chaves do `process.versions`), e o índice do Node não nomeia a CVE.
- **O efeito:** a linha excetuada sai da baseline e aparece no `decisoes` como `EXCEPTED`, com o motivo e o SHA-256 do registro.
- **A falha fechada:** uma exceção que não confere, que repete uma linha, que nomeia uma linha inexistente ou que alcança uma linha `REGRESSION` ou já decidida dá `RESULT FAIL`.

Esta evidência não declara nenhuma exceção. As três candidatas do §2 ficam para um PR próprio, com duas revisões.

## 5. Prova funcional e desbloqueio

O gerador da `develop` (contrato v3) lê `unfixed_known_cves`. Com esta evidência, a árvore real da 22 dá `HOLD CVE_REGRESSION_D46_HOLD` pelas 13 CVEs, sem artefato nem lock. O teste `test_the_real_tree_generates_but_holds_on_the_d46_regression` fixa o código do HOLD.

Para desbloquear, é preciso uma release Node 22.x verificada por uma evidência recalculada para ela. A versão vem do `PINS`, nunca do código. A release precisa:
- trazer o guarda da 1.3.2 em `crc32_combine_gen64` nas duas cópias do zlib, ou deixar de compilar o `crc32.c`;
- embutir um nghttp2 que a CNA não ponha como afetado pela CVE-2026-58055, ou ter uma prova de fonte decidida pela regra (§2);
- ter cada correção hoje sem prova decidida por fonte ou pelo caminho de exceção.

A D46 vale pelo conjunto: enquanto uma CVE ficar sem prova, o resultado é HOLD.

## 6. Como conferir (sem rede)

```sh
python3 -I -B pipeline/scripts/d46_non_regression.py verificar --unit nodejs22 \
  pipeline/release/nodejs22/coverage/d46-sources . pipeline/release/nodejs22/coverage/non-regression.json
python3 -I -B pipeline/scripts/d46_non_regression.py decisoes --unit nodejs22 pipeline/release/nodejs22/coverage/d46-sources .
```

As conferências do `verificar` são as da 24 (`evidencia-d46-nodejs24.md` §6). A captura original, com os dois `APKINDEX.tar.gz`, fica no pacote da OP 3, não no repositório.

## 7. As fontes

São 304 arquivos recortados, mais o `ORIGENS.json` e o `MANIFEST`. O formato é o da 24 (`evidencia-d46-nodejs24.md` §7):
- `wolfi/apkindex-<arch>.txt`: exatamente os 15 pacotes do fechamento, com a assinatura conferida pela chave fixada.
- `wolfi/secdb-closure.json`: os `secfixes` das origens do fechamento. O ICU e o `openssl-provider-legacy-allowed` não têm entrada no secdb.
- `cna/`: 148 registros CVE 5 inteiros.
- `osv/` e `ghsa/`: 20 e 121 registros inteiros. Destes, 63 são cópias declaradas lidas com `gh api` autenticado, só de leitura, porque a API pública do GitHub limitou a taxa.
  - Esta evidência é anterior ao corretivo #217/7371342752.
  - Uma captura nova não usa a API REST do GitHub nem `gh api`. O GHSA que o OSV não tem vem do `advisory-database`, num commit fixado, para a pasta `advisory-database/` (`evidencia-d41-d46-automatica.md` §2.2).
  - Os registros `ghsa/` desta evidência continuam válidos e lidos como antes.
- `nodejs/security-wg-core.json`: as entradas do índice do Node que nomeiam um CVE do fechamento.
- `node-v22.23.5/...`: os 10 arquivos do zlib, do `v8.gyp` e do `GN-scraper.py` da tag.
- `zlib/df84af25….patch`: o commit da correção upstream.

A captura foi feita em 2026-11-25, das 19:07:02Z às 19:11:38Z.

**Frescor:** a mesma regra da 24. Antes de qualquer uso automático, uma captura nova passa pelo `frescor`.

**OSV mutável:** os registros do OSV mudam depois da captura. A revisão 7177058971 refez a captura e achou 18 registros OSV atualizados. A evidência fixa a cópia capturada (SHA-256 no `ORIGENS.json`), e uma captura nova pode dar outro `sources_manifest_sha256` com as mesmas decisões.

## 8. O que não é coberto

- **Versão em uso.** A versão autoritativa do Wolfi viria do SBOM da release em DEV. Aqui ela vem do APKINDEX do instante. O pedido de leitura do SBOM está com a coordenação.
- **Rota ativa.** O HOLD não tira a 22.23.5 da imagem. Ele segura o uso automático da receita gerada (#218). O que fazer com a unidade já na rota é decisão de coordenação.
- **Alcance pela API.** O alcance das funções pela API do Node não foi demonstrado. A D46 conta correções, não alcance.
