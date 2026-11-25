# Proveniência das fixtures

Todas as fixtures são trechos de fontes reais. A exceção é o índice assinado, que embrulha o trecho real do APKINDEX e é assinado pelo `openssl`, uma implementação independente de `signature.py`, com uma chave descartável de 2048 bits. Só a metade pública da chave foi guardada. Nenhuma fixture é cópia integral de um pacote da KI-13.

As fontes foram:

- **Coleta por GET:** feita pela própria ferramenta em 2026-11-03, entre 01:58:16Z e 01:58:53Z. Inclui a página de Announcements, os avisos 78775 e 63043, o APKINDEX `x86_64` (SHA-256 `341db026…`), o ramo `main` e a árvore raiz de `wolfi-dev/os` (commit `673b35133fe6958b752910cd551f6f7e3f14057a`).
- **Lista selada de 2026-11-11:** anexo da Discussion #78775, SHA-256 `24ee75e6529aca6f929fbb6d636b97364ee9d3718dce9e49867a465c6ace1d91`. É a mesma lista que a KI-13 cruzou.
- **Lock java21 prod:** primeiro pacote da KI-13 (`sbom-java21-1/apko.lock.json`, SHA-256 `e04b61e9e3375f09718ab2dd5cf7c7417495c455006e0b3cbefe5c58d74386c1`).

| Fixture | Origem |
| --- | --- |
| `lista-amostra.txt` | As 3 primeiras linhas da lista selada e as linhas de `busybox-`, `nodejs-22-22.16.0`, `openjdk-21-jre-`, `openjdk-25-25.0.2` e `openjdk-25-25.0.3`, na ordem original |
| `lock-amostra.json` | O lock java21 prod com o keyring (a chave pública do Wolfi) e só os pacotes `wolfi-baselayout`, `ca-certificates-bundle`, `tzdata`, `openjdk-21-jre` e `image-base-ca-certificates` (local), nas duas arquiteturas |
| `APKINDEX-amostra.txt` | Blocos reais do APKINDEX `x86_64`: as versões travadas no lock, `npm 12.0.2-r0` (origem `npm`), `nodejs-22 22.23.2-r1` e a última versão de `openjdk-21`, `npm-12` (provê `npm`) e `ca-certificates` |
| `APKINDEX-amostra.tar.gz` | Layout do índice do Wolfi: um membro gzip com `.SIGN.RSA256.chave-teste.rsa.pub`, depois o membro assinado com `DESCRIPTION` e o `APKINDEX-amostra.txt`. Assinatura `openssl dgst -sha256 -sign` |
| `assinatura-sha1.bin` | `openssl dgst -sha1 -sign` sobre os mesmos bytes assinados (forma legada `.SIGN.RSA.`) |
| `chave-teste.rsa.pub` | A chave pública da chave descartável |
| `arvore-amostra.json` | Entradas reais da árvore raiz: `openjdk-21.yaml`, `ca-certificates.yaml`, `wolfi-baselayout.yaml`, `tzdata.yaml` e `npm-12.yaml`, mais um diretório e um arquivo oculto. Não há `npm.yaml`, `openjdk-21-jre.yaml` nem `nodejs-22.yaml`, que também não existem na árvore real |
| `ramo-amostra.json` | Os campos usados da resposta de `branches/main` |
| `discussoes-amostra.html` | Os links reais da página de Announcements para os avisos 78775, 78713 e 78666 |
| `discussao-78775-amostra.html`, `discussao-63043-amostra.html` | O `<title>` e os links reais dos anexos de cada aviso. O 63043 mostra que os nomes dos arquivos variam |

O gerador está no pacote de evidências da entrega (`evidencias/scripts/gerar_fixtures.py`). Uma nova geração cria outra chave e outra assinatura; os testes dependem só dos arquivos gravados aqui.

## Fatia 1b: a regra da receita ausente

As fixtures da fatia 1b vêm do adendo da sessão H à execução real, de 2026-11-04. A coleta `coleta-politica` foi feita pela própria ferramenta de `4c71de4`, só com GET, entre 07:19:10Z e 07:19:52Z. Cada corpo usado foi conferido contra o SHA-256 que a coleta registrou.

As fontes foram:

- **APKINDEX:** `x86_64` (SHA-256 `efc63560…`) e `aarch64` (SHA-256 `c9510a87…`).
- **Árvore e ramo:** a árvore raiz `d919784baef03d1a3a0b8649bc2f4f1feea8fbaa` do commit `04cdb791b24aed8a96a52c31ecbce1db77f27021` de `wolfi-dev/os`.
- **Lista selada de 2026-11-11:** SHA-256 `24ee75e6…`.
- **Textos do adendo:** os avisos, extraídos dos corpos lidos, e o FAQ do Wolfi.
- **apk-package(5):** do pacote da correção da fatia 1.
- **Locks:** os da KI-13 para `go1-25` dev, `nodejs22` prod e `nodejs24` prod.

Os textos e o FAQ são inteiros. Os demais arquivos são trechos. Os dois índices assinados embrulham os trechos reais e são assinados pelo `openssl` com outra chave descartável de 2048 bits, da qual só a metade pública foi guardada.

| Fixture | Origem |
| --- | --- |
| `APKINDEX-receita-ausente-x86_64.txt`, `APKINDEX-receita-ausente-aarch64.txt` | Blocos reais do índice da arquitetura, na ordem original. Cobrem quatro grupos: o `go-1.25` em `1.25.12-r0` e `1.25.12-r1`, o `go-1.25-doc` em `1.25.12-r1`, e o `nodejs-22` em `22.23.2-r0` e `22.23.2-r1`; o `nodejs-24` em `24.21.0-r4` (travado) e `24.22.2-r0`, junto com o `ca-certificates-bundle` em `20260909-r2`; o `py3.14-cryptography` em `46.0.7-r3`, o build mais novo da lista de 11/11, de 2026-05-12T13:50:58Z; e o `libcmis` em `0.6.2-r8`, o build seguinte do índice, de 14:15:33Z, fora da lista |
| `APKINDEX-receita-ausente-x86_64.tar.gz`, `APKINDEX-receita-ausente-aarch64.tar.gz` | O layout do índice do Wolfi sobre os trechos acima, com `.SIGN.RSA256.chave-teste-1b.rsa.pub` e assinatura `openssl dgst -sha256 -sign` |
| `chave-teste-1b.rsa.pub` | A chave pública da chave descartável da fatia 1b |
| `arvore-receita-ausente.json` | Entradas reais da árvore `d919784b…`: `go-1.26.yaml`, `go-1.27.yaml`, `nodejs-24.yaml`, `nodejs-26.yaml`, `ca-certificates.yaml`, `py3.14-cryptography.yaml` e `libcmis.yaml`. A árvore real não tem `go-1.25.yaml`, `nodejs-22.yaml`, `go-1.25-doc.yaml` nem `ca-certificates-bundle.yaml`, e o gerador confere isso |
| `ramo-receita-ausente.json` | Os campos usados da resposta de `branches/main` do commit `04cdb791…` |
| `lista-1111-receita-ausente.txt` | As 3 primeiras linhas da lista selada e todas as linhas que começam por `go-1.25-`, `nodejs-22-`, `py3.14-cryptography-46.` e `libcmis-0.6.2`, na ordem original. Nenhuma linha de `libcmis-0.6.2` existe na lista |
| `lock-go1-25-dev-amostra.json`, `lock-nodejs22-amostra.json`, `lock-nodejs24-amostra.json` | Os locks da KI-13 (`sbom-go1-25-dev-1`, `sbom-nodejs22-1` e `sbom-nodejs24-1`) com o keyring e só as entradas do pacote da família e do `ca-certificates-bundle`, nas duas arquiteturas |
| `politica/<número>.txt` | O texto do aviso 78666 e dos 16 avisos mensais (de 63043 a 78775, com a atualização 78713), extraído do corpo lido pelo script `textos_politica.py` do adendo. Cada post da discussão vem depois de `=== corpo ===`, e o primeiro é o aviso. O `textos.json` do adendo dá o SHA-256 do texto sem a quebra de linha final do arquivo |
| `politica/faq-profile-README.json` | O corpo exato da resposta de `repos/wolfi-dev/.github/contents/profile/README.md` (SHA-256 `01e932ea…`). O README vem em base64, no blob git `9cb397127555a69fa9c78b69c1d267a5339bea6c`. O corpo é guardado no lugar do README decodificado, porque este tem espaços no fim de linha |
| `politica/apk-package.5.scd` | `doc/apk-package.5.scd` do apk-tools no commit `84f46aecf4100b943c55eeab327da9ba28aff1d1` (SHA-256 `36d6b46a…`), lido por GET em 2026-11-03 |

Os testes de renomeação com vínculo demonstrado usam registros sintéticos em `test_politica.py`. Esses registros têm os campos dos registros reais de `npm` e `npm-12` de `APKINDEX-amostra.txt`, porque nenhum pacote travado tem hoje esse caso no índice real. O gerador está no pacote de evidências da fatia 1b, em `evidencias/scripts/gerar_fixtures_1b.py`.

## Fixtures do #215 (subpacotes APK, Worker A)

Fontes reais do defeito do #215 (comentário 7032861798), lidas em 2026-11-20 pela sessão que o reportou e conferidas por SHA-256 em `subpacotes-java-amostra.json` (`_procedencia.sha256_dos_originais`): os SBOMs stable de `java21`, `java21-dev`, `java25` e `java25-dev` (builds de 2026-11-11), o Trivy 0.76.2 sobre eles (banco de 2026-11-20T01:04Z), o `APKINDEX.tar.gz` assinado das duas arquiteturas e o `security.json` do Wolfi (06:21Z). `scripts/montar_fixtures_subpacotes.py` do pacote de entrega gera tudo a partir dessas fontes.

| Arquivo | O que é |
| --- | --- |
| `subpacotes-java-amostra.json` | `sbom`: os pacotes com purl apk de cada SBOM, só os campos que o detector lê (`SPDXID`, `name`, `versionInfo`, `externalRefs`); `trivy`: o cabeçalho e as `Vulnerabilities` de cada resultado; `secdb`: só as origens dos APKs, com as correções intactas |
| `APKINDEX-subpacotes-x86_64.tar.gz`, `APKINDEX-subpacotes-aarch64.tar.gz` | Os registros reais do índice (texto e ordem originais) dos APKs de todas as fixtures de SBOM do monitor (as versões instaladas e a mais nova de cada nome), no layout do índice do Wolfi, assinados por `openssl dgst -sha256 -sign` com uma chave descartável de 2048 bits (`.SIGN.RSA256.chave-teste-sub.rsa.pub`) |
| `chave-teste-sub.rsa.pub` | A metade pública da chave descartável |

### Registros CVE do #215 (severidade oficial, D21-R1)

| Arquivo | O que é |
| --- | --- |
| `cve5-amostra.json` | Os **36** registros CVE (CVE JSON 5) dos ids que os achados das outras fixtures citam: os dos relatórios do Trivy de `feed-vigente-amostra.json` e de `subpacotes-java-amostra.json` e os que o secdb de uma origem dá aos subpacotes de cada SBOM das fixtures (o que o detector deriva, no secdb do dia do defeito e no `secdb_vivo`). A primeira versão do arquivo tinha 92, com ids antigos do secdb que nenhum achado usa; `scripts/montar_fixture_cve5.py` do pacote de entrega gera a amostra atual (os registros já lidos ficam como estavam; os lidos em 2026-11-24 e 2026-11-25), por GET na CVE Services API do cve.org. Cada registro está cortado ao que `severidade.ler` lê (`dataType`, `cveMetadata` e, na CNA e em cada container ADP, `providerMetadata` e `metrics`); `fonte` guarda a URL, o instante do GET e o SHA-256 do corpo **inteiro** como servido. Os corpos brutos ficam no pacote de entrega (`scripts/montar_fixture_cve5.py`) |

Os instantes de captura desses registros (24/11) são posteriores aos instantes fixos dos testes antigos (19/11 e 20/11): onde um teste passa pelo carregador, que exige captura dentro de 24 horas, o manifesto do teste coloca o instante dentro da janela do teste; o conteúdo é o lido.

### Acréscimos do corretivo do PR #284

- `subpacotes-java-amostra.json` ganhou os SBOMs e os relatórios do Trivy do `python3-13` e do `python3-13-dev` (o run stable da #209, 2026-11-19) e `secdb_vivo`: as mesmas origens lidas por GET no `security.json` do Wolfi em 2026-11-25 (URL, instante e SHA-256 do corpo inteiro em `_procedencia.secdb_vivo`), o dia das revisões, em que o `libexpat1` do `python3-13` tem correção acima da instalada. O índice assinado foi refeito com os nomes do Python, inclusive `libstdc++` (nova chave descartável, só a metade pública guardada).
- `cve5-amostra.json` agora guarda só os registros que os achados das fixtures leem (36; os já lidos ficam como estavam, os novos foram lidos em 2026-11-25).
