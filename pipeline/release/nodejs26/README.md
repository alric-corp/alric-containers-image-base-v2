# Origem do Node 26 (rota alternativa da nodejs26)

Rota alternativa da D21 (#217), no padrão da nodejs22: o binário oficial do nodejs.org, sem modificação,
num APK da Factory (`pipeline/melange/image-base-nodejs-26.yaml`). Nenhuma imagem usa este pacote:
`pipeline/frameworks/nodejs26.yaml` e `nodejs26-dev.yaml` continuam com o `nodejs-26` do Wolfi, e a troca
da unidade é outra decisão.

Versão fixada: a do `PINS` que a receita nomeia (o diretório `v<versão>/`); a atualização de versão entra só por PR
mecânico (D19), que não edita este arquivo. Primeira versão fixada: 26.14.0, a mais nova da linha 26 em
`https://nodejs.org/dist/index.json` (2026-11-30), lida em 2026-12-05. O Wolfi tinha o `nodejs-26 26.14.0-r0`, da mesma versão do Node.

## Âncora de confiança

Fixada aqui, em `keys/` e em `v<versão>/`. Muda só por PR revisado.

- Manifest oficial: `https://nodejs.org/dist/v<versão>/SHASUMS256.txt`, com a assinatura OpenPGP destacada
  `https://nodejs.org/dist/v<versão>/SHASUMS256.txt.sig`. Os dois estão em `v26.14.0/`, byte a byte como
  publicados.
- Chaves: `keys/PINNED` lista a impressão digital primária de cada chave aceita, o SHA-256 do arquivo `.asc`
  e o nome do arquivo. São as oito chaves da seção "Release keys" do `README.md` do nodejs/node na tag
  `v26.14.0`, as mesmas oito da nodejs24. Os arquivos vêm do repositório nodejs/release-keys, diretório `keys/`, commit
  `481637f813e912c4aa3622d7964ab426c97b8e8d`, o mesmo das chaves da nodejs22 e da nodejs24, e o SHA-256 de cada um foi
  conferido de novo em 2026-12-05.
  - A v26.14.0 foi assinada por `5BE8A3F6C8A5C01D106C0AD820B1A390B168D356`, a impressão digital do emissor da
    assinatura destacada. As outras sete ficam fixadas porque o fornecedor as lista como releasers: qualquer uma pode
    assinar a próxima versão.
- `v26.14.0/PINS`: a versão, a chave que assinou, os dois tarballs Linux oficiais (glibc, x64 e arm64) e o
  SHA-256 do `bin/node` de cada um.

## Como conferir

```sh
v=26.14.0
bash verify-release.sh "v$v" keys              # assinatura, chaves fixadas e tarballs do PINS (GnuPG)
d="$(mktemp -d)"
for p in x64 arm64; do
  curl -fsS -o "$d/node-v$v-linux-$p.tar.xz" "https://nodejs.org/dist/v$v/node-v$v-linux-$p.tar.xz"
done
bash derive-binary-hash.sh "v$v" "$d"          # tarball -> bin/node
bash check-recipe-pins.sh ../../melange/image-base-nodejs-26.yaml "v$v"
```

- `verify-release.sh` e `derive-binary-hash.sh` são cópias byte a byte dos de `pipeline/release/nodejs22/`.
  O primeiro precisa de GnuPG e confere a expiração e a revogação da chave que assinou.
- `check-recipe-pins.sh` amarra a receita ao `PINS`. Ele só lê texto: não baixa nem abre arquivo.
- `tests/contracts/test_node_rota_oficial.py` confere, sem rede e sem GnuPG:
  - a receita contra o `PINS`;
  - o `SHASUMS256.txt` contra o `PINS`;
  - a assinatura do manifest contra a chave fixada, com a biblioteca padrão do Python;
  - o hash e a impressão digital de cada chave do `PINNED`;
  - a forma da cobertura e o vínculo dela com os executáveis do `PINS`.

## Cobertura (`coverage/assessment.json`)

O inventário dos componentes embutidos na v26.14.0, no esquema da nodejs22 (D41). Hoje nenhum gate a lê, porque a
unidade não trocou.
- Os sujeitos são os dois `bin/node` do `PINS`. O inventário é o `process.versions` medido executando cada binário
  (arm64 nativo e x64 sob emulação, os dois idênticos), sem os seis metadados que o gate descarta.
- `nghttp3` e `ngtcp2` vêm vazios no `process.versions` (sem QUIC) e ficam fora do inventário. O `node_gate.py`
  atual recusa inventário com valor vazio, então ele não avalia a v26.14.0 sem mudança.
- Os 23 componentes ficam `unresolved_v1`: **a revisão dos advisories deles não foi feita**, e esta avaliação não
  afirma que algum esteja limpo. O resultado do gate seria INCONCLUSIVE, que não publica. A evidência da origem e do
  inventário é o `review_basis` (comentário da #217 citado nele).

## O que a âncora não cobre

- A confiança termina nas chaves fixadas: uma revogação ou expiração publicada depois da leitura não chega
  aqui sozinha. O teste offline não confere expiração nem revogação; o `verify-release.sh` confere o que está
  no arquivo `.asc`.
- Uma assinatura feita por subchave é recusada pelo teste offline. O `verify-release.sh` a aceita se o GnuPG
  a validar.
- Uma versão retirada ou corrigida depois no nodejs.org não chega aqui sozinha.
- O `bin/node` do `PINS` foi derivado dos tarballs conferidos. A receita confere de novo o executável no build.

## Diferenças em relação ao `nodejs-26` do Wolfi

Comparadas em imagens arm64 montadas localmente com o melange e o apko fixados do CI (`MELANGE_IMAGE`, `APKO_IMAGE`), em
2026-12-05, trocando só o pacote.

Ficam iguais:
- o caminho `/usr/bin/node`, com modo 0755. O conteúdo é outro executável: o oficial;
- `provides: nodejs` e `cmd:node`;
- a dependência `ca-certificates-bundle`;
- o usuário 10000, o diretório de trabalho `/app` e o `PATH`.

Não são reproduzidos, como na nodejs22 e na nodejs24:
- os cabeçalhos de `/usr/include/node` (64 arquivos e os diretórios `cppgc` e `libplatform`). Nenhuma das duas imagens tem compilador;
- `/usr/share/doc/node/gdbinit` e `/usr/share/doc/node/lldb_commands.py`.

Acrescentado: `/usr/share/licenses/image-base-nodejs-26/LICENSE`, com os termos das dependências embutidas, e a
biblioteca `libatomic` do Wolfi (`libatomic-16.2.0-r5`), que o melange descobre como dependência de biblioteca
compartilhada do executável oficial e que a imagem do Wolfi não traz.

O executável:
- O oficial embute OpenSSL 3.5.9, ICU 78.3, libuv 1.52.1, nghttp2 1.71.0, c-ares, brotli e zlib. O do Wolfi
  usa as bibliotecas do sistema (OpenSSL 4.0.4, ICU 79.1, libuv 1.53.0, zlib 1.4 e as outras).
- O Wolfi compila com `--openssl-use-def-ca-store`. O oficial usa a lista de CAs embutida no Node, a menos
  que receba `--use-openssl-ca`.

## O que muda na imagem, se a unidade trocar

Medido em 2026-12-05 em imagens arm64 montadas localmente com o melange e o apko fixados, trocando só o pacote e
acrescentando `NODE_OPTIONS=--use-openssl-ca`, como na nodejs22 e na nodejs24 (a imagem x86_64 também foi montada e o
`node` foi executado nela sob emulação: `v26.14.0`, `x64`, `/usr/bin/node`):
- Saem 13 pacotes do Wolfi: `nodejs-26`, `openssl-4.0-libcrypto`, `openssl-4.0-libssl`,
  `openssl-provider-legacy-allowed`, `libicu79`, `icu79-data-full`, `libbrotlicommon1`, `libbrotlidec1`,
  `libbrotlienc1`, `c-ares`, `libnghttp2-14`, `libuv` e `zlib`. Entram 2: `image-base-nodejs-26` e `libatomic`.
- Saem 165 caminhos, entre eles `/etc/ssl/openssl.cnf`, `/etc/ssl/ca.cnf` e `/usr/include/node`. Entram 8: a
  licença, a `libatomic` e os SBOMs dos dois pacotes. Os outros caminhos, o usuário e o diretório de trabalho ficam
  iguais. As variáveis também, mais o `NODE_OPTIONS` acrescentado.
- O consumer smoke de `tools/smoke/nodejs26` (dev prepara o snapshot, runtime executa) passa nas duas montagens, com
  a mesma saída: `{"status":"ok","result":55,"node_version":"26.14.0","platform":"linux/arm64","uid":10000,"gid":10000,"bundled_root_certificates":118}`.
  O `npm` das imagens dev é o mesmo nas duas (12.2.3). Na rota, o mesmo smoke também passou em x86_64 sob
  emulação (`platform: linux/x64`, mesmos números); o Wolfi não foi medido em x86_64.
- Os conjuntos de CAs `bundled`, `system` e `extra` têm as mesmas contagens nas duas montagens (118, 336 e 112).
  **O conjunto `default` muda:** 112 certificados na rota (só o bundle da imagem, porque a flag desliga a lista
  embutida) e 230 no Wolfi (a lista embutida e o bundle). A rota mantém a regra do Wolfi: confiar no bundle da imagem.
  Sem a flag, uma CA retirada do bundle continuaria confiável pela lista embutida até a próxima versão do Node.
- Muda o que depende do OpenSSL e do ICU:
  - `md4` deixa de existir sem `--openssl-legacy-provider`;
  - `ripemd160` passa a existir;
  - há 165 cifras, e não 79.

A API pública que a rota não tem e o Wolfi tem (nove nomes de `crypto.getHashes()`: `md4`, `RSA-MD4`, `md4WithRSAEncryption` e a família `cshake`) está
declarada em `API_DIFF`.

As variáveis de imagem que a troca exige estão declaradas em `IMAGE_ENV` (hoje, só `NODE_OPTIONS=--use-openssl-ca`); a troca de
unidade as aplica e o job da D36 as exercita, e até lá a rota com variável de imagem não é declarada validada.

Esta medição é local, de uma plataforma de cada vez, e não prova a rota "operacionalmente validada" no CI. A prova de
que a imagem mantém caminhos e variáveis é o consumer smoke hospedado antes do promote (#210), quando a unidade
trocar, e a construção da receita no CI é o job da D36. Ele precisa conferir também o conjunto de CAs e o que a
aplicação usa do OpenSSL.
