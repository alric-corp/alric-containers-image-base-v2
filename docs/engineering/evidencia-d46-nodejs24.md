# Evidência D46 da nodejs24 (24.22.3): **2 regressões e 2 correções sem prova, HOLD**

Reserva: #255, coordenação 7123193620, §4. INICIO 7123462627. Corretivo pedido pela coordenação 7132317879.

Arquivos:
- a evidência, `pipeline/release/nodejs24/coverage/non-regression.json`, no esquema 2 do gerador #255 (algoritmo `d46_non_regression` versão `3`, desde a reserva única dos P3, 7178406469; as decisões da 24 são as mesmas da versão 2, e só o campo `algorithm` mudou);
- as fontes recortadas, em `pipeline/release/nodejs24/coverage/d46-sources/`;
- o capturador, recalculador e verificador, `pipeline/scripts/d46_non_regression.py`.

## 1. A regra

D46 (OWNER_DECISION 7030960347): "Uma unidade só troca para a rota se a versão da rota trouxer todas as correções de CVE que o pacote do Wolfi em uso já tem. Faltando alguma, a troca não acontece e o caso entra no resumo diário com aviso."

**Leitura ampla, confirmada pelo Owner (D59 §5, 7131656216).** O "pacote do Wolfi em uso" é o `nodejs-24` mais os pacotes de sistema que a troca tira da imagem (README da unidade, "O que muda na imagem": 13 pacotes). O `node` do Wolfi usa a OpenSSL, o zlib, o ICU, o brotli, o c-ares, o nghttp2 e a libuv do sistema, e o binário oficial embute cópias próprias deles. Uma correção do zlib do Wolfi que a cópia embutida não tem se perde na troca.

A leitura estreita, só a entrada `nodejs-24` do secdb, daria 15 de 15. Ela fica registrada nos testes, mas não é a regra.

## 2. Resultado

| | |
|---|---|
| Wolfi em uso | `nodejs-24 24.22.3-r2`, `openssl-4.0` 4.0.3-r8, `zlib` 1.4-r0, `brotli` 1.2.1-r4, `c-ares` 1.34.9-r1, `libuv` 1.53.0-r1, `nghttp2` 1.71.0-r2, ICU 79.1-r2 e `openssl-provider-legacy-allowed` 4.1.0-r1 (APKINDEX assinado, x86_64 e aarch64) |
| Correções do Wolfi (secdb, versão diferente de `0`) | 73 CVEs |
| Provadas na 24.22.3 oficial | 69 |
| **Regressão confirmada** | **CVE-2026-27171 e CVE-2026-85091** |
| **Sem prova (nunca contam como corrigidas)** | **CVE-2026-58055 e CVE-2023-45853** |

As quatro vão para `unfixed_known_cves`, e o gerador dá HOLD.

| CVE | Corrigida no Wolfi | No binário oficial |
|---|---|---|
| CVE-2026-85091 (`gzwrite` não bloqueante) | `zlib` 1.3.2.1_rc20260601-r0 | **Regressão.** A cópia `deps/zlib` (`ZLIB_VERSION` "1.3.2.1-motley", a que o binário informa em `process.versions.zlib`, "1.3.2.1-motley-285e94b") compila o `gzwrite.c` com o código **anterior** a `madler/zlib@df84af25`. A cópia `deps/v8/third_party/zlib` ("1.3.0.1-motley") não tem nem o código anterior nem o corrigido (não tem o caminho `again`) e fica indeterminada. |
| CVE-2026-27171 (`crc32_combine_gen64` com `len2 < 0`) | `zlib` 1.3.2-r0 | **Regressão.** A cópia `deps/zlib` tem o guarda. A cópia do V8 compila o `crc32.c` (alvo `v8_zlib` do `v8.gyp`) **sem** ele, como a avaliação aprovada da D41 já registra e como a revisão 7033292838 apontou (P3-4). |
| CVE-2026-58055 (nghttp2) | `nghttp2` 1.70.0-r0 | **Sem prova.** A CNA (VulnCheck) lista `0` a `1.69.0` como afetadas, mas o `defaultStatus` é `affected`: pela semântica CVE 5, a 1.70.0 embutida também é afetada. O Wolfi corrigiu com a release upstream 1.70.0. As fontes divergem, então a correção não conta. O registro da CNA e o aviso do GitHub (`GHSA-xrr7-82jr-v58x`) descrevem o defeito no proxy `nghttpx`, e o commit de correção (`nghttp2/nghttp2@ab28105c`) só altera arquivos `src/shrpx_*`, não a `libnghttp2` embutida. Isso não muda a decisão, que é da regra. |
| CVE-2023-45853 (`minizip`) | `zlib` 1.3.1-r0 | **Sem prova.** O `contrib/minizip/zip.c` não está em nenhuma lista do `deps/zlib/zlib.gyp`, então não é compilado nessa cópia. No `v8.gyp` ele está fora do alvo `v8_zlib`, mas o arquivo tem entradas que a ferramenta não expande (`GN-scraper` sobre o `BUILD.gn` do V8, variáveis de lista), então a ausência não está provada. |

As outras 69 correções estão no binário oficial:
- **Node (15):** cruzamento da CNA com o índice `vuln/core` do `nodejs/security-wg`. Em 14, as duas fontes dizem que a 24.22.3 está corrigida (ou fora da faixa vulnerável). A CVE-2026-123863 não está no índice, e a CNA `openjs` decide sozinha. Uma correção do Wolfi numa versão do Node mais nova que a 24.22.3 nunca conta (trava de ordem).
- **OpenSSL 4.0 (43):** os estados da CNA `openssl` põem a 3.5.9 como não afetada: o defeito já foi corrigido na 3.5.x ou é só da 4.0.
- **brotli (1):** a CVE-2026-111497 foi corrigida pelo Node, sem mudar a versão do brotli embutido. Decide o índice do Node (`patched ^22.23.4 || ^24.22.1 || ^26.12.1`, entrada 204), nunca o rótulo do componente.
- **c-ares (5), libuv (1) e nghttp2 (2):** pela release upstream (`-r0`) da mesma linha que a versão embutida já contém, quando a CNA não diz nada sobre a versão embutida. A exceção é a CVE-2023-44487 do nghttp2, decidida pelo índice do Node (entrada 126: a 24.22.3 fica fora da faixa vulnerável `18.x || 20.x`).
- **zlib (2 antigas):** a CVE-2018-25032 e a CVE-2022-37434, pela versão `ZLIB_VERSION` das duas cópias, com o arquivo da correção nas listas de build.

Entradas do Wolfi com versão `0` (declaradas "não afetado") não são correções e ficam fora da baseline. Um exemplo é a CVE-2026-22184 (`untgz`).

**Ressalva:** os 8 CVEs de OpenSSL registrados na avaliação D41 (por exemplo CVE-2026-35190) afetam a 3.5.0–3.5.9 **e** a 4.0.0–4.0.3, e o Wolfi não declara correção. Não são regressão D46, porque nenhum dos dois lados tem a correção, mas são vulnerabilidades conhecidas nos dois.

## 3. Como cada correção é decidida (algoritmo versão 3)

- **Estados CVE 5** (como `node_gate.primary_version_proof`). Decidem as regras que contêm a versão embutida ou, sem regra, o `defaultStatus`, e todas as entradas do produto precisam concordar. Ficam ambíguos, e nunca dão "corrigida":
  - um estado `unknown`;
  - estados que divergem;
  - uma faixa ou versão que não se ordena (por exemplo, um limite `1.1.1zh` com o mesmo prefixo da versão);
  - um produto sem regras;
  - um produto com condições de plataforma ou de módulo.

  Um "afetado" que só vem do `defaultStatus` não confirma regressão. Ele deixa a correção sem prova.
- **Node.** CNA e índice do Node cruzados: duas fontes que divergem dão "sem prova".
- **Componente corrigido pelo Node.** Quando o índice do Node nomeia a CVE, a faixa `patched` dele decide, não o rótulo do componente. Duas entradas do índice para a mesma CVE não decidem nada: a correção fica sem prova (versão 3).
- **Release upstream (`-r0`).** Vale só quando a CNA não diz nada sobre a versão embutida, as versões se ordenam e são da mesma linha maior.
- **Trava de ordem.** Uma correção do Wolfi que veio numa versão upstream mais nova que a da rota, na mesma linha de release, nunca conta. Na versão 3, a linha do OpenSSL é a maior e a menor (3.5 e 3.6 são linhas diferentes), e a dos outros componentes continua sendo a maior. Entre duas linhas da mesma maior, só uma regra explícita da CNA para a linha embutida decide "corrigido" (`evidencia-d46-nodejs22.md` §3). Na 24 isso não muda nada: o OpenSSL do Wolfi é o 4.0 e o embutido é o 3.5.9.
- **Exceções declaradas** (versão 3): `d46-sources/EXCECOES.json`, com dois motivos que a ferramenta confere contra o registro capturado (`evidencia-d46-nodejs22.md` §4). A 24 não declara nenhuma.
- **Código que não roda** (versão 3): o trecho posterior ao commit de correção só vale onde pode rodar. Depois de um `return`, `goto`, `break` ou `continue` do mesmo bloco, sem rótulo no meio, ou sob `if (0)` ou `while (0)`, ele não prova a correção.
- **zlib, por prova de fonte nas duas cópias.**
  - As listas de build são lidas como estrutura. O `zlib.gyp` e o `v8.gyp` passam por `ast.literal_eval`. As condições do gyp que dependem só de variáveis fixas do arquivo são decididas, e as outras levam todos os ramos possíveis.
  - O `BUILD.gn` é lido pela emulação do `GN-scraper` do Node, fixada às duas linhas do `tools/v8_gypfiles/GN-scraper.py` da tag: se elas mudarem, a cópia fica indeterminada.
  - O C é lido em tokens, sem comentários e sem blocos `#if 0`.
  - "Corrigido" exige o trecho posterior ao commit da correção, ou o guarda em **todas** as definições da função.
  - "Não compilado" exige o arquivo fora de todas as listas do arquivo de build e nenhuma entrada sem expansão.
  - A cópia `deps/zlib` só vale se o binário a informa (`process.versions.zlib` começa pelo `ZLIB_VERSION` do `zlib.h` dela).

## 4. Prova funcional

O gerador do #257, integrado na `develop`, lê `unfixed_known_cves`. Com esta evidência no commit de confiança, o HOLD esperado é `CVE_REGRESSION_D46_HOLD` pelas quatro CVEs. A execução do gerador sobre esta evidência está no IMPLEMENTATION_REPORT do corretivo.

## 5. Condição de desbloqueio

Uma release Node 24.x com as quatro condições abaixo, verificadas por uma evidência recalculada para ela (a versão vem do `PINS` da unidade, nunca do código):
- o `deps/zlib` traz `madler/zlib@df84af25`, ou um zlib posterior com essa correção;
- o `deps/v8/third_party/zlib` traz o guarda da 1.3.2 em `crc32_combine_gen64`, ou deixa de compilar o `crc32.c`;
- a CVE-2026-58055 decidida por fonte que não diverge (por exemplo, o registro da CNA corrigido);
- a ausência do `minizip` no build do V8 provada (expansão das entradas que faltam) ou a cópia com a correção.

Esta evidência não lê o índice de releases do Node e não afirma qual é a 24.x mais nova.

## 6. Como conferir (sem rede)

```sh
python3 -I -B pipeline/scripts/d46_non_regression.py verificar \
  pipeline/release/nodejs24/coverage/d46-sources . pipeline/release/nodejs24/coverage/non-regression.json
python3 -I -B pipeline/scripts/d46_non_regression.py decisoes pipeline/release/nodejs24/coverage/d46-sources .
```

O `verificar` confere, antes de qualquer leitura:
- o diretório das fontes, que precisa ser real, com o `MANIFEST` na raiz e nenhum link em lugar nenhum;
- cada arquivo contra o `MANIFEST`;
- no `ORIGENS.json`, de cada fonte:
  - a origem oficial em `https`;
  - os instantes UTC passados, com o início antes do fim;
  - o SHA-256 do original, igual ao do arquivo quando o recorte é a cópia inteira.

Depois recalcula a evidência e compara byte a byte. Com `--originais CAPTURA`, confere também cada recorte contra o original preservado e verifica de novo a assinatura dos APKINDEX com a chave fixada. A captura original (com os dois `APKINDEX.tar.gz`, cerca de 11 MB cada) fica no pacote da OP 3, não no repositório.

Toda saída termina numa única linha `RESULT PASS`, `RESULT FAIL <motivo>` ou `RESULT STALE`.

## 7. As fontes

Cada recorte registra, em `d46-sources/ORIGENS.json`:
- a URL pedida, a URL final e os redirecionamentos;
- o início e o fim da requisição, registrados pelo coletor do #215 (`tools/wolfi_monitor/fetch.Collector`, só GET e `https`, cada salto conferido);
- o SHA-256 do original.

Os arquivos:
- `wolfi/apkindex-<arch>.txt`: o bloco mais novo de cada pacote do fechamento (ordem de versões do apk), exatamente os 13. A assinatura do `APKINDEX.tar.gz` foi conferida contra `pipeline/melange/keys/wolfi-signing.rsa.pub` com o `tools/wolfi_monitor/apkindex` do #215. O registro dela (assinatura em base64, SHA-256 da parte assinada, chave) fica no `ORIGENS.json`.
- `wolfi/secdb-closure.json`: os `secfixes` das origens do fechamento (`packages.wolfi.dev/os/security.json`). O ICU e o `openssl-provider-legacy-allowed` não têm entrada no secdb, então não trazem correções à baseline.
- `cna/CVE-*.json`: o registro CVE 5 **inteiro** (`cveawg.mitre.org`). Um registro publicado ou atualizado depois da própria captura é recusado.
- `osv/` e `ghsa/`: o registro inteiro de cada identificador sem CVE (OSV, ou o aviso do GitHub). Quando a API pública do GitHub limita a taxa, o capturador grava uma cópia autenticada, só de leitura, como cópia declarada. Um identificador só vira CVE quando os registros apontam exatamente uma.
  - Isso descreve esta evidência, anterior ao corretivo #217/7371342752.
  - Uma captura nova não usa a API REST do GitHub nem cópia autenticada. O registro vem do `advisory-database`, num commit fixado, para `advisory-database/`, e uma captura incompleta termina em `RESULT FAIL incomplete` (`evidencia-d41-d46-automatica.md` §2.2).
- `nodejs/security-wg-core.json`: as entradas do índice `vuln/core` que nomeiam um CVE do fechamento.
- `node-v24.22.3/...`: `zlib.h`, `zlib.gyp`, `BUILD.gn`, `gzwrite.c` e `crc32.c` das duas cópias do zlib, o `v8.gyp` e o `GN-scraper.py` da tag.
- `zlib/df84af25….patch`: o commit da correção upstream.

A captura desta evidência foi feita em 2026-11-25, das 03:14:18Z às 03:16:22Z.

**Frescor.** A evidência vale enquanto as entradas assinadas do APKINDEX (versão e `C:`) e as correções do secdb do fechamento forem as que ela fixa. Antes de qualquer uso automático, uma captura nova passa pelo `frescor`. Se ele der `RESULT STALE`, a evidência é recalculada antes do uso.

## 8. O que não é coberto

- **Versão em uso.** A versão autoritativa é a do SBOM da release stable em DEV. Aqui ela vem do APKINDEX do instante (a da próxima build). O pedido de leitura do SBOM está com a coordenação.
- **Inconsistência conhecida do secdb.** A KI-12 (X-08) registra que o secdb dá a CVE-2026-85091 como corrigida em `1.3.2.1_rc20260601-r0`, antes do commit de 16/09. Isso não muda o resultado: o zlib do Wolfi em uso é a 1.4-r0.
- **Alcance pela API.** O alcance das funções pela API do Node não foi demonstrado. A D46 conta correções, não alcance.
