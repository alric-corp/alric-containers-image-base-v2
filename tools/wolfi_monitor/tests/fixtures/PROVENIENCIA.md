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
