# Origem do Java 21 (rota alternativa do java21)

Rota alternativa da D21 (#217): o JDK oficial da Eclipse Temurin (Adoptium), sem modificação, e um JRE gerado dele
pelo `jlink` (D38), em dois APKs da Factory, os dois da receita `pipeline/melange/image-base-java-21.yaml`:
- `image-base-java-21`, o JDK, para o java21-dev;
- `image-base-java-21-jre`, o JRE, para o java21.

Nenhuma imagem usa estes pacotes: `pipeline/frameworks/java21.yaml` e `java21-dev.yaml` continuam com o
`openjdk-21-jre` e o `openjdk-21` do Wolfi, e a troca da unidade é outra decisão.

Versão fixada: Temurin `jdk-21.0.13+9`, GA de 2026-10-22. É a mesma atualização do OpenJDK (21.0.13) do
`openjdk-21 21.0.13.0.3-r0` das imagens stable do java21. No APK, a versão é `21.0.13.0.9`
(feature.interim.update.patch.build), para que `21.0.13.1+2` fique depois de `21.0.13+9`.

## O JRE (D38)

O JRE não é o tarball de JRE da Adoptium. O build roda o `jlink` do JDK oficial, a partir dos `jmods` desse JDK, com
os 50 módulos do `openjdk-21-jre` do Wolfi (o arquivo `release` dele). O teste de contrato compara a lista da receita
com a do Wolfi, e o build confere que o JRE tem exatamente esses módulos.

Opções do `jlink`: só `--no-header-files` e `--no-man-pages`. Nenhum plugin que escreva ou mude outro arquivo
(`--strip-debug`, `--compress`, `--generate-cds-archive`, `--release-info`).

O build confere, arquivo a arquivo e link a link, que tudo o que o `jlink` copiou é byte a byte o do JDK oficial no
mesmo caminho. Só o `lib/modules` é montado; o `jlink` também escreve o `release`, com `JAVA_VERSION` e `MODULES`.
`jre-parity.json` guarda a prova dos APKs montados com o melange fixado em 2026-11-19: os 45 ELF de x86_64 e os 44 de
aarch64 (executáveis e bibliotecas nativas) são os do JDK oficial, o `libjvm.so` e o `bin/java` têm os SHA-256 que o
`PINS` fixa para o JDK, e duas execuções do `jlink` deram os mesmos bytes.

## Âncora de confiança

Fixada aqui, no `PINS`, em `keys/` e em `sig/`. Muda só por PR revisado.

- Metadados oficiais: `https://api.adoptium.net/v3/assets/feature_releases/21/ga`. Cada binário traz
  `package.link`, `package.checksum`, `package.checksum_link` e `package.signature_link`. A página
  `https://adoptium.net/installation/gpg-verification` manda tirar a assinatura desses metadados.
- Segunda leitura do checksum: `<package.link>.sha256.txt` (o `package.checksum_link`).
- Arquivos: `https://github.com/adoptium/temurin21-binaries/releases/download/jdk-21.0.13%2B9/<arquivo>`, o
  `package.link` da API. Só o JDK de cada arquitetura: no 21, os `jmods` vêm dentro dele.
- Chave: `3B04D753C9050D9A5D343F39843C48A565F8F04B`, "Adoptium GPG Key (DEB/RPM Signing Key)", RSA 2048, criada em
  2021-11-16, sem data de validade.
  - A impressão digital está em `https://adoptium.net/installation/gpg-verification`.
  - O arquivo `keys/3B04D753C9050D9A5D343F39843C48A565F8F04B.asc` veio de
    `https://packages.adoptium.net/artifactory/api/gpg/key/public`, a chave que `https://adoptium.net/installation/linux`
    indica. Em 2026-11-19 ele tinha a mesma chave primária e a mesma subchave da cópia de `keyserver.ubuntu.com`,
    o servidor que a página de verificação indica.
  - `keys/PINNED` fixa a impressão digital e o SHA-256 do arquivo.
- Assinaturas: `sig/<arquivo>.sig`, a assinatura OpenPGP destacada de cada tarball (v4, RSA, SHA-512), baixada de
  `package.signature_link`. As linhas `signature` do `PINS` fixam o SHA-256 de cada uma.
- Arquivos internos: as linhas `file` do `PINS` são o SHA-256 de `bin/java`, `bin/javac`, `lib/server/libjvm.so` e
  `lib/modules` de cada JDK conferido. A receita confere esses arquivos de novo no build, junto com o `release`
  (`IMPLEMENTOR` e `JAVA_RUNTIME_VERSION`).

## Como conferir

```sh
mkdir -p /tmp/temurin21 && cd /tmp/temurin21
curl -fsS 'https://api.adoptium.net/v3/assets/feature_releases/21/ga?os=linux&jvm_impl=hotspot&vendor=eclipse' > api.json
for f in OpenJDK21U-jdk_x64_linux_hotspot_21.0.13_9.tar.gz OpenJDK21U-jdk_aarch64_linux_hotspot_21.0.13_9.tar.gz; do
  python3 -c "import json,sys; print([b['package']['checksum'] for r in json.load(open('api.json'))
    for b in r['binaries'] if b['package']['name']=='$f'][0])"
  curl -fsSLO "https://github.com/adoptium/temurin21-binaries/releases/download/jdk-21.0.13%2B9/$f"
  curl -fsSL "https://github.com/adoptium/temurin21-binaries/releases/download/jdk-21.0.13%2B9/$f.sha256.txt"
  sha256sum "$f"
done
cd - && bash verify-release.sh . /tmp/temurin21
bash check-recipe-pins.sh ../../melange/image-base-java-21.yaml .
```

Os três valores de cada tarball têm de ser iguais à linha `tarball` do `PINS`. O `verify-release.sh` precisa do
GnuPG: confere a chave fixada, a assinatura de cada tarball pelo `signer` do `PINS` (gpg e gpgv) e os arquivos
internos. O `check-recipe-pins.sh` amarra a receita ao `PINS` e só lê texto: não baixa nem abre arquivo.

## O que a âncora não cobre

- A chave fixada não recebe revogação nem troca sozinha. Se a Adoptium revogar ou trocar a chave, isso só chega aqui
  por PR revisado.
- O build (o `fetch` do melange) confere só o SHA-256 do `PINS`. A assinatura é conferida pelo `verify-release.sh`
  quando o `PINS` muda (D19), não a cada build.
- O teste de contrato offline calcula a impressão digital do arquivo da chave, lê o emissor de cada `.sig` e confere o
  SHA-256 de cada `.sig` contra o `PINS`, mas não refaz a verificação criptográfica: ela precisa dos tarballs e do
  GnuPG. Uma troca de `.sig` acompanhada da troca da linha `signature` só é pega pelo `verify-release.sh`.
- O `lib/modules` e o `release` do JRE não são arquivos da Adoptium: o `jlink` oficial os escreve no build, sobre os
  `jmods` oficiais. O build não fixa os bytes deles. A prova de paridade (`jre-parity.json`) vale para os APKs daquela
  data; o build refaz a conferência a cada vez.
- A procedência do build da Adoptium (como os binários foram compilados) não é conferida aqui. Os metadados do build
  (`<package.link>.json`) e o SBOM assinado dizem só o que a Adoptium declara.
- Uma release nova ou corrigida não chega aqui sozinha. Em 2026-11-19, a `jdk-21.0.13.1+2` (2026-11-18) só tinha
  binários x64 na API; a rota precisa das duas arquiteturas.

## Cobertura das bibliotecas embutidas (D41)

A Temurin embute freetype, zlib, libjpeg, giflib, libpng e lcms. O scan da imagem lê o banco de pacotes APK e não vê
essas bibliotecas dentro do JDK. A cobertura delas está em `coverage/assessment.json`, no padrão da nodejs22 e da
dotnet10:
- por arquitetura, a versão de cada biblioteca (pelo `legal/` do próprio tarball assinado) e os arquivos ELF que a
  carregam, com SHA-256 e build-id;
- as consultas à NVD por versão e o estado de cada CVE que casou, com o mecanismo;
- a validade: só os bytes exatos. Outra release da Temurin precisa de avaliação nova e revisada antes de o gate
  deixar a unidade passar.

Em 2026-11-19: freetype 2.14.3, zlib 1.3.2, libjpeg 6b (IJG), giflib 6.1.3, libpng 1.6.58 e lcms 2.19.1, iguais nas
duas arquiteturas. Só o libjpeg 6b casou com CVEs, e nenhum se aplica ao produto (o arquivo diz por quê).

**De onde o gate lê a última release da linha 21:** `https://api.adoptium.net/v3/assets/latest/21/hotspot?architecture=<x64|aarch64>&image_type=jdk&os=linux&vendor=eclipse`,
uma leitura por arquitetura. A release nova só conta quando aparece nas duas arquiteturas, com o tarball, o checksum
e a assinatura de cada uma. Em 2026-11-19, o x64 já respondia `jdk-21.0.13.1+2` e o aarch64 ainda `jdk-21.0.13+9`.

## Diferenças em relação ao Wolfi

Conferidas em 2026-11-19 contra `openjdk-21` e `openjdk-21-jre` `21.0.13.0.3-r0` (x86_64 e aarch64), contra os APKs
da rota montados com o melange fixado pelo workflow (x86_64 e aarch64) e em imagens montadas com o apko fixado
(aarch64).

Ficam iguais:
- o `JAVA_HOME`, `/usr/lib/jvm/java-21-openjdk`, e a árvore embaixo dele, com os mesmos modos;
- os dois links do Wolfi (D39): `jre -> .` e `lib/security/cacerts -> /etc/ssl/certs/java/cacerts`;
- no JDK, o que fica fora: `lib/src.zip` (o Wolfi apaga), `man` (no `openjdk-21-doc`) e `jmods` (no
  `openjdk-21-jmods`);
- os módulos: os 69 do JDK e os 50 do JRE, `jdk.random` incluído;
- as variáveis da imagem (`JAVA_HOME`, `PATH`, `SSL_CERT_FILE`), o usuário 10000 e o diretório de trabalho;
- o trust store: pelo link, o `java-cacerts` da imagem (118 certificados em 2026-11-19);
- o consumer smoke do #210 (`tools/smoke/java`) passa nas duas.

Não são iguais:
- **as bibliotecas de imagem e de compressão vêm dentro da Temurin.** O build da Adoptium usa
  `--with-freetype=bundled --with-zlib=bundled` (metadados do build), e a JVM traz `lib/libfreetype.so` e, compiladas
  nas próprias bibliotecas, zlib, libjpeg, giflib, libpng e lcms. O Wolfi usa as do sistema. Uma correção de CVE nessas
  bibliotecas chega pela release da Temurin, não pelo Wolfi; a cobertura delas está em `coverage/` (D41).
- **as imagens perdem os pacotes `giflib`, `libjpeg-turbo` e `liblcms2-2`, e o java21-dev também o `lcms2`**
  (D39): só a JVM do Wolfi os carregava, e a Temurin embute as próprias cópias, avaliadas em `coverage/`. As
  dependências de runtime declaradas são as do Wolfi menos `lcms2`, `giflib` e `libjpeg-turbo`. Os outros pacotes
  e as versões ficam iguais (apko fixado, 2026-11-19, aarch64).
- as dependências ELF: a Temurin pede `libdl.so.2`, `libpthread.so.0` e `librt.so.1` (do `glibc-2.44` da imagem) e
  não pede as bibliotecas de imagem do sistema.
- arquivos a mais: `NOTICE` (só no JDK) e as licenças das bibliotecas embutidas (`legal/java.base/zlib.md` e
  `legal/java.desktop/{freetype,giflib,jpeg,lcms,libpng}.md`).
- **o JRE não tem os arquivos de CDS** do `openjdk-21-jre` (`lib/server/classes.jsa` e `classes_nocoops.jsa`): pela
  D38, o `jlink` só monta o arquivo de módulos. Sem o arquivo padrão, a JVM sobe sem class data sharing, o que deixa
  a partida mais lenta. O plugin `--generate-cds-archive` do `jlink` faria esses dois arquivos; não foi usado.
- o `release` do JRE tem só `JAVA_VERSION` e `MODULES`; o do Wolfi traz também `IMPLEMENTOR`, `JAVA_RUNTIME_VERSION` e
  outros campos.
- a identidade: `java.vendor` "Eclipse Adoptium" em vez de "wolfi", e `java.runtime.version` `21.0.13+9-LTS` em vez
  de `21.0.13.0.3+-wolfi-r0`.
- o build: binários da Adoptium, sem `strip`, sem os patches que a receita do Wolfi aplica (`JDK-8332297.patch` e
  `JDK-8330005.patch`).

A prova de que a imagem mantém caminhos e variáveis é o consumer smoke antes do promote (#210), quando a unidade
trocar de rota.
