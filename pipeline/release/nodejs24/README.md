# Origem do Node 24 (rota alternativa da nodejs24)

Rota alternativa da D21 (#217), no padrão da nodejs22: o binário oficial do nodejs.org, sem modificação,
num APK da Factory (`pipeline/melange/image-base-nodejs-24.yaml`). Nenhuma imagem usa este pacote:
`pipeline/frameworks/nodejs24.yaml` e `nodejs24-dev.yaml` continuam com o `nodejs-24` do Wolfi, e a troca
da unidade é outra decisão.

Versão fixada: a do `PINS` que a receita nomeia (o diretório `v<versão>/`); a atualização de versão entra só por PR
mecânico (D19), que não edita este arquivo. Primeira versão fixada: 24.22.3, release de segurança de 2026-11-10 e a mais
nova da linha 24 em `https://nodejs.org/dist/index.json`, lido em 2026-11-19. O Wolfi tinha o `nodejs-24 24.22.3-r2`, da
mesma versão do Node.

## Âncora de confiança

Fixada aqui, em `keys/` e em `v<versão>/`. Muda só por PR revisado.

- Manifest oficial: `https://nodejs.org/dist/v<versão>/SHASUMS256.txt`, com a assinatura OpenPGP destacada
  `https://nodejs.org/dist/v<versão>/SHASUMS256.txt.sig`. Os dois estão em `v24.22.3/`, byte a byte como
  publicados.
- Chaves: `keys/PINNED` lista a impressão digital primária de cada chave aceita, o SHA-256 do arquivo `.asc`
  e o nome do arquivo. São as oito chaves da seção "Release keys" do `README.md` do nodejs/node na tag
  `v24.22.3`. Os arquivos vêm do repositório nodejs/release-keys, diretório `keys/`, commit
  `481637f813e912c4aa3622d7964ab426c97b8e8d`, o mesmo das chaves da nodejs22.
  - A v24.22.3 foi assinada por `5BE8A3F6C8A5C01D106C0AD820B1A390B168D356`.
  - Da v24.17.0 à v24.22.3, a linha 24 foi assinada por `5BE8…D356`, `C82F…B93C` e `DD79…F2B7`. As outras
    cinco ficam fixadas porque o fornecedor as lista como releasers: qualquer uma pode assinar a próxima versão.
- `v24.22.3/PINS`: a versão, a chave que assinou, os dois tarballs Linux oficiais (glibc, x64 e arm64) e o
  SHA-256 do `bin/node` de cada um.

## Como conferir

```sh
v=24.22.3
bash verify-release.sh "v$v" keys              # assinatura, chaves fixadas e tarballs do PINS (GnuPG)
d="$(mktemp -d)"
for p in x64 arm64; do
  curl -fsS -o "$d/node-v$v-linux-$p.tar.xz" "https://nodejs.org/dist/v$v/node-v$v-linux-$p.tar.xz"
done
bash derive-binary-hash.sh "v$v" "$d"          # tarball -> bin/node
bash check-recipe-pins.sh ../../melange/image-base-nodejs-24.yaml "v$v"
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

A avaliação dos componentes embutidos na v24.22.3, no esquema da nodejs22 (D41). É o insumo de cobertura do
gate: hoje nenhum gate a lê, porque a unidade não trocou.
- Os sujeitos são os dois `bin/node` do `PINS`. O inventário é o `process.versions` medido executando cada
  binário, sem os seis metadados que o gate descarta.
- `nghttp3` e `ngtcp2` vêm vazios no `process.versions` (sem QUIC) e ficam fora do inventário. O
  `node_gate.py` atual recusa inventário com valor vazio, então ele não avalia a v24.22.3 sem mudança.
- Os 21 componentes ficam `unresolved_v1`, como na nodejs22. O resultado do gate seria INCONCLUSIVE, que não
  publica.
- Advisories registrados:
  - as oito baixas do OpenSSL 3.5.9, com os arquivos vendorizados idênticos aos da v22.23.5;
  - a CVE-2026-27171 do zlib: a cópia principal tem a correção, e a do V8 não.
- As fontes guardam tamanho e SHA-256 da cópia lida. Só os três arquivos do zlib vão com o conteúdo, de commits
  imutáveis. As três evidências do `review_basis` estão no pacote da entrega do #217.

## O que a âncora não cobre

- A confiança termina nas chaves fixadas: uma revogação ou expiração publicada depois da leitura não chega
  aqui sozinha. O teste offline não confere expiração nem revogação; o `verify-release.sh` confere o que está
  no arquivo `.asc`.
- Uma assinatura feita por subchave é recusada pelo teste offline. O `verify-release.sh` a aceita se o GnuPG
  a validar.
- Uma versão retirada ou corrigida depois no nodejs.org não chega aqui sozinha.
- O `bin/node` do `PINS` foi derivado dos tarballs conferidos. A receita confere de novo o executável no build.

## Diferenças em relação ao `nodejs-24` do Wolfi

Comparadas caminho a caminho com `nodejs-24-24.22.3-r2.apk` (x86_64 e aarch64), em 2026-11-19.

Ficam iguais:
- o caminho `/usr/bin/node`, com modo 0755. O conteúdo é outro executável: o oficial;
- `provides: nodejs` e `cmd:node`;
- a dependência `ca-certificates-bundle`.

Não são reproduzidos, como na nodejs22:
- os 111 caminhos de `/usr/include/node` (cabeçalhos). Nenhuma das duas imagens tem compilador;
- `/usr/share/doc/node/gdbinit` e `/usr/share/doc/node/lldb_commands.py`;
- o diretório vazio `/usr/lib`.

Acrescentado: `/usr/share/licenses/image-base-nodejs-24/LICENSE`, com os termos das dependências embutidas.

O executável:
- O oficial embute OpenSSL 3.5.9, ICU 78.3, libuv 1.52.1, nghttp2 1.70.0, c-ares, brotli e zlib. O do Wolfi
  usa as bibliotecas do sistema (OpenSSL 4.0.3, ICU 79.1 e as outras) e três patches.
- O oficial é ELF `EXEC` (não PIE) e sem funções `_chk` (fortify). O do Wolfi é PIE, com fortify. Os dois
  têm RELRO completo, `BIND_NOW`, pilha não executável e canário. O oficial exige no máximo `GLIBC_2.28`.
- O Wolfi compila com `--openssl-use-def-ca-store`. O oficial usa a lista de CAs embutida no Node, a menos
  que receba `--use-openssl-ca`.

## O que muda na imagem, se a unidade trocar

Medido em 2026-11-19 em imagens arm64 montadas localmente com o apko fixado, trocando só o pacote e
acrescentando `NODE_OPTIONS=--use-openssl-ca`, como na nodejs22:
- Saem 13 pacotes do Wolfi: `nodejs-24`, `openssl-4.0-libcrypto`, `openssl-4.0-libssl`,
  `openssl-provider-legacy-allowed`, `libicu79`, `icu79-data-full`, `libbrotlicommon1`, `libbrotlidec1`,
  `libbrotlienc1`, `c-ares`, `libnghttp2-14`, `libuv` e `zlib`.
- Saem 165 caminhos, entre eles `/etc/ssl/openssl.cnf`, `/etc/ssl/ca.cnf` e `/usr/include/node`. Entram 4:
  a licença e o SBOM do pacote. Os outros caminhos, o usuário e o diretório de trabalho ficam iguais. As
  variáveis também, mais o `NODE_OPTIONS` acrescentado.
- O consumer smoke de `tools/smoke/nodejs24` passa nas duas montagens, com a mesma saída.
- Os conjuntos de CAs `default`, `bundled`, `system` e `extra` têm os mesmos 118 certificados nas duas
  montagens, com e sem a flag. A flag mantém a regra do Wolfi: confiar no bundle da imagem. Sem ela, uma CA
  retirada do bundle continuaria confiável pela lista embutida até a próxima versão do Node.
- Muda o que depende do OpenSSL e do ICU:
  - `md4` deixa de existir sem `--openssl-legacy-provider`;
  - `ripemd160` passa a existir;
  - há 165 cifras, e não 79;
  - a maiúscula de U+1DF95 deixa de ser "SS".

A API pública que a rota não tem e o Wolfi tem (nove nomes de `crypto.getHashes()`: `md4`, `RSA-MD4`, `md4WithRSAEncryption` e a família `cshake`) está
declarada em `API_DIFF`.

As variáveis de imagem que a troca exige estão declaradas em `IMAGE_ENV` (hoje, só `NODE_OPTIONS=--use-openssl-ca`); a troca de
unidade as aplica e o job da D36 as exercita, e até lá a rota com variável de imagem não é declarada validada.

A prova de que a imagem mantém caminhos e variáveis é o consumer smoke antes do promote (#210), quando a
unidade trocar. Ele precisa conferir também o conjunto de CAs e o que a aplicação usa do OpenSSL.
