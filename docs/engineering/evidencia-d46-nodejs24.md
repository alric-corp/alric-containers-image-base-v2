# Evidência D46 da nodejs24 (24.22.3): **regressão em 2 CVEs, HOLD**

Reserva: #255, coordenação 7123193620, §4. INICIO 7123462627.

Arquivos:
- a evidência, `pipeline/release/nodejs24/coverage/non-regression.json`, no esquema 2 do gerador #255;
- as fontes recortadas, em `pipeline/release/nodejs24/coverage/d46-sources/`;
- o recalculador e verificador, `pipeline/scripts/d46_non_regression.py`.

## 1. A regra

D46 (OWNER_DECISION 7030960347): "Uma unidade só troca para a rota se a versão da rota trouxer todas as correções de CVE que o pacote do Wolfi em uso já tem. Faltando alguma, a troca não acontece e o caso entra no resumo diário com aviso."

**Leitura aplicada: o fechamento.** O "pacote do Wolfi em uso" é o `nodejs-24` mais os pacotes de sistema que a troca tira da imagem (README da unidade, "O que muda na imagem": 13 pacotes). O `node` do Wolfi usa a OpenSSL, o zlib, o ICU, o brotli, o c-ares, o nghttp2 e a libuv do sistema, e o binário oficial embute cópias próprias deles. Uma correção do zlib do Wolfi que a cópia embutida não tem se perde na troca.

A leitura estreita, só a entrada `nodejs-24` do secdb, não enxerga essas correções. Nela, as 15 correções estão na 24.22.3 e a D46 passaria. A escolha entre as duas leituras é do Owner. Esta evidência aplica a que não enfraquece a D46 e registra as duas.

## 2. Resultado

| | |
|---|---|
| Wolfi em uso | `nodejs-24 24.22.3-r2`, `openssl-4.0` 4.0.3-r8, `zlib` 1.4-r0, `brotli` 1.2.1-r4, `c-ares` 1.34.9-r1, `libuv` 1.53.0-r1, `nghttp2` 1.71.0-r2, ICU 79.1-r2 e `openssl-provider-legacy-allowed` 4.1.0-r1 (APKINDEX assinado, x86_64 e aarch64) |
| Correções do Wolfi (secdb, versão diferente de `0`) | 73 CVEs |
| Presentes na 24.22.3 oficial | 71 |
| **Faltando** | **CVE-2026-27171 e CVE-2026-85091** |

| CVE | Corrigida no Wolfi | No binário oficial |
|---|---|---|
| CVE-2026-85091 (`gzwrite` não bloqueante) | `zlib` 1.3.2.1_rc20260601-r0 | A cópia `deps/zlib` (zlib 1.3.2, `09a1572a`) compila o `gzwrite.c` (BUILD.gn) com o código **anterior** a `madler/zlib@df84af25`. A cópia `deps/v8/third_party/zlib` (1.3.0.1) não tem nem o código anterior nem o corrigido (não tem o caminho `again`), e fica indeterminada. |
| CVE-2026-27171 (`crc32_combine_gen64` com `len2 < 0`) | `zlib` 1.3.2-r0 | A cópia `deps/zlib` tem o guarda. A cópia do V8 compila o `crc32.c` (`v8.gyp`) **sem** ele, como a avaliação aprovada da D41 já registra e como a revisão 7033292838 apontou (P3-4). |

As outras 71 correções estão no binário oficial:
- **Node (15):** pela faixa da CNA (`openjs` e `hackerone`) e pelo `nodejs/security-wg` (`patched`).
- **OpenSSL 4.0 (43):** a CNA `openssl` põe a 3.5.9 fora de cada faixa afetada, seja porque a 3.5.9 já tem a correção, seja porque o defeito é só da 4.0.
- **brotli, c-ares, libuv e nghttp2:** pela faixa da CNA, ou porque o Wolfi corrigiu com a release upstream (`-r0`) que a versão embutida já contém.
- **zlib (3 antigas):** pela versão upstream das duas cópias. O `minizip` não é compilado na cópia do V8.

Entradas do Wolfi com versão `0` (declaradas "não afetado") não são correções e ficam fora da baseline. Um exemplo é a CVE-2026-22184 (`untgz`).

**Ressalva:** os 8 CVEs de OpenSSL registrados na avaliação D41 (por exemplo CVE-2026-35190) afetam a 3.5.0–3.5.9 **e** a 4.0.0–4.0.3, e o Wolfi não declara correção. Não são regressão D46, porque nenhum dos dois lados tem a correção, mas são vulnerabilidades conhecidas nos dois.

## 3. Prova funcional

Com esta evidência no commit de confiança, o gerador do PR #257 (head `748bd791`) dá **`HOLD CVE_REGRESSION_D46_HOLD`** exatamente por essas duas CVEs. Todos os outros gates do gerador ficam em PASS, inclusive a identidade da baseline (`D46_BASELINE_UNIDENTIFIED` não dispara). A evidência só é consumida de fato depois da integração do #257.

## 4. Condição de desbloqueio

Uma release Node 24.x com estas duas condições:
- o `deps/zlib` traz `madler/zlib@df84af25`, ou um zlib posterior com essa correção;
- o `deps/v8/third_party/zlib` traz o guarda da 1.3.2 em `crc32_combine_gen64`, ou deixa de compilar o `crc32.c`.

Na captura, a 24.22.3 é a última 24.x (`dist/index.json`, zlib `1.3.2.1-motley`). A outra saída é uma decisão do Owner sobre cópias cujo alcance pela API do Node não foi demonstrado, mas ela muda a D46 e não cabe a esta entrega.

## 5. Como conferir (sem rede)

```sh
python3 -I -B pipeline/scripts/d46_non_regression.py verificar \
  pipeline/release/nodejs24/coverage/d46-sources . pipeline/release/nodejs24/coverage/non-regression.json
python3 -I -B pipeline/scripts/d46_non_regression.py decisoes pipeline/release/nodejs24/coverage/d46-sources .
```

O `verificar` confere cada arquivo das fontes contra o `MANIFEST` (nenhum a mais, a menos ou como symlink), recalcula a evidência e compara byte a byte. O `decisoes` imprime a decisão de cada correção, com a base.

## 6. As fontes

Cada recorte registra, em `d46-sources/ORIGENS.json`, a URL oficial, o instante da captura e o SHA-256 do original:

- `wolfi/apkindex-<arch>.txt`: o bloco mais novo de cada pacote do fechamento. A assinatura do `APKINDEX.tar.gz` foi conferida contra a chave fixada em `pipeline/melange/keys/wolfi-signing.rsa.pub`, com o `tools/wolfi_monitor/apkindex` do #215.
- `wolfi/secdb-closure.json`: os `secfixes` das origens do fechamento (`packages.wolfi.dev/os/security.json`).
- `cna/CVE-*.json`: `cveMetadata` e `containers.cna.affected` do registro CVE 5 (`cveawg.mitre.org`).
- `aliases.json`: identificador → CVE, com a URL e o SHA-256 do registro do GitHub ou do OSV lido.
- `nodejs/security-wg-core.json`: as entradas do índice `vuln/core` que nomeiam um CVE do fechamento.
- `node-v24.22.3/...`: README, BUILD.gn e `v8.gyp`, `gzwrite.c` e `crc32.c` das duas cópias do zlib na tag. Os dois `crc32.c` têm os mesmos SHA-256 que a avaliação D41 aprovada.
- `zlib/df84af25….patch`: o commit da correção upstream.

A captura completa foi feita em 2026-11-24, a partir de 05:33:41Z. O `recortar` a reduz ao que a decisão usa, sem rede.

## 7. O que não é coberto

- **Versão em uso.** A versão autoritativa é a do SBOM da release stable em DEV, que a captura do #215 lê. Aqui ela vem do APKINDEX do instante (a da próxima build). Hoje as duas coincidem no `nodejs-24` (`24.22.3-r2`, mesma do README em 2026-11-19).
- **Inconsistência conhecida do secdb.** A KI-12 (X-08) registra que o secdb dá a CVE-2026-85091 como corrigida em `1.3.2.1_rc20260601-r0`, antes do commit de 16/09. Isso não muda o resultado: o zlib do Wolfi em uso é a 1.4-r0.
- **Alcance pela API.** O alcance das duas funções pela API do Node não foi demonstrado. A D46 conta correções, não alcance.
