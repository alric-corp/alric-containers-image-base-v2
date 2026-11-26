# Rota Python 3.13: fonte oficial e Sigstore (#217, D35)

Pacote da Factory `image-base-python-3-13`, feito pela receita `pipeline/melange/image-base-python-3-13.yaml`: o CPython
3.13 compilado do tarball oficial de python.org, com as opções de configuração da receita `python-3.13` do Wolfi, e as
bibliotecas (OpenSSL, libffi, SQLite, zlib, expat, mpdecimal e as outras) dos pacotes do Wolfi. Não é pacote do Wolfi.

**A unidade não troca.** `pipeline/frameworks/python3-13.yaml` e `python3-13-dev.yaml` seguem com o `python-3.13` do Wolfi.
A troca exige o gate único da D41 (4) e o consumer smoke da cadeia (#210); o teste de contrato falha se um framework citar
a rota.

| Arquivo | O que é |
| --- | --- |
| `v3.13.18/PINS` | versão, SHA-256 do tarball, do bundle Sigstore e dos patches do Wolfi que a receita aplica |
| `v3.13.18/Python-3.13.18.tar.xz.sigstore` | o bundle oficial de python.org, byte a byte |
| `SIGNER` | identidade e emissor OIDC do release manager da série 3.13 |
| `TOOL` | o verificador aceito: cosign, fixado por versão e pelo SHA-256 de cada binário Linux |
| `verify-release.sh` | confere o bundle contra `SIGNER`, `TOOL` e `PINS` |
| `check-recipe-pins.sh` | confere a receita contra `PINS` |
| `coverage/` | avaliação de cobertura dos componentes embutidos (D41 (1)) |

## Âncora de confiança

A cadeia, da âncora ao build:

1. **Identidade.** A tabela de https://www.python.org/downloads/metadata/sigstore/ dá, para a 3.13 (PEP 719),
   `thomas@python.org` e o emissor `https://accounts.google.com`. Os dois estão em `SIGNER` e no teste de contrato.
2. **Verificador.** `TOOL` fixa o cosign v3.1.4, o verificador avulso que a mesma página recomenda, pelo SHA-256 de
   `cosign-linux-amd64` e `cosign-linux-arm64`. `verify-release.sh` recusa outro binário.
3. **Assinatura.** `verify-release.sh v3.13.18 <cosign>` passa ao cosign o bundle de `PINS` (conferido pelo SHA-256),
   a identidade e o emissor de `SIGNER` e o digest `sha256:` do tarball de `PINS`. O cosign confere o certificado Fulcio,
   a entrada no Rekor e a assinatura sobre o digest. Sem o terceiro argumento, ele atualiza a raiz de confiança do
   Sigstore pelo TUF, a partir da raiz embutida no binário fixado; com um `trusted_root.json`, roda offline.
4. **Receita.** `check-recipe-pins.sh` exige que a receita busque só o tarball de `PINS`, com o mesmo `expected-sha256`, e
   só os patches de `PINS`, do mesmo commit do `wolfi-dev/os` e com os mesmos hashes. O `fetch` do melange confere os
   hashes de novo no build.

Para conferir, num Linux: `sh verify-release.sh pipeline/release/python3-13/v3.13.18 ./cosign-linux-arm64` (ou `-amd64`)
e `sh check-recipe-pins.sh pipeline/melange/image-base-python-3-13.yaml pipeline/release/python3-13/v3.13.18`. Os dois
imprimem `RESULT PASS` ou `RESULT FAIL <código>: <motivo>`.

## O que a âncora não cobre

- **A conta do release manager.** O Sigstore prova que a conta OIDC assinou aquele digest; não prova a intenção de quem a
  usou. O registro no Rekor permite achar uma assinatura indevida depois, não impede.
- **A tabela de identidades.** Foi lida por HTTPS (PKI da web) em 19/11. Uma troca de release manager ou de emissor muda
  `SIGNER` e o teste num PR revisado; sem isso, a versão nova falha fechada.
- **A raiz do Sigstore.** Online, vem do TUF do Sigstore; offline, do `trusted_root.json` passado, que precisa ter a mesma
  procedência. Sem rede e sem esse arquivo, a verificação falha.
- **Os patches do Wolfi.** Vêm do `wolfi-dev/os` por HTTPS, fixados por commit e SHA-256, sem assinatura própria.
- **O build.** O PGO e o LTO não dão um APK reprodutível bit a bit, e o APK não tem hash fixado. O vínculo vai da fonte
  assinada à receita, não ao binário.
- **As bibliotecas do Wolfi.** Têm a âncora do Wolfi (APKINDEX assinado), não esta.
- **Vulnerabilidades.** A assinatura não diz nada sobre falhas no código; ver a cobertura abaixo.

## Diferenças em relação ao Wolfi

Comparação com a receita `python-3.13` do `wolfi-dev/os` no commit `3c6d2d762066a5534149f1b726054cecf6ca71cf`, a versão
que gerou o `python-3.13 3.13.18_git20261030-r0` da imagem stable de 19/11. As opções de configuração e os pacotes de build
são os mesmos.

- **Fonte.** O Wolfi compila o branch `3.13` no commit `42155a0f`, que é a tag `v3.13.18` mais o commit "Post 3.13.18"
  (só a marca de versão). A rota compila o tarball oficial da 3.13.18: o mesmo código. Quando o branch avançar, o Wolfi
  leva correções ainda sem release; a rota só as recebe com a próxima release oficial.
- **Patches aplicados** (`PINS`): `0001`, `0002`, `0003` e `0005` (commits do CPython para o OpenSSL 4) e `0007` (do
  Wolfi). Sem eles, o `_ssl` não importa contra o `openssl-hardened-4.0` do Wolfi (símbolo `TLSv1_2_method` ausente). Só
  com os quatro primeiros, `ssl.HAS_TLSv1_2` fica `False` e somem as constantes `ssl.PROTOCOL_TLSv1*`. Os experimentos
  estão no pacote de evidências.
- **Patches não aplicados:**
  - `0004` mexe só em testes e no CI do CPython, e o `.github` não existe no tarball;
  - `0006` mexe só em `test_ssl`;
  - `0008` (gh-136929) faz `hashlib.<nome>` não levantar `AttributeError` quando o hash não está disponível;
  - `0009` (gh-110357) tira o log do `hashlib` ao importar sem um hash garantido;
  - `gh-127301` bloqueia o `blake2` e o `hmac` embutidos quando o OpenSSL está em modo FIPS.

  Os três últimos só mudam o comportamento com o OpenSSL em modo FIPS ou sem um hash garantido. A imagem não tem o
  provider FIPS.
- **Passos do Wolfi não reproduzidos:** a remoção da marca `+` da versão (o tarball já traz `3.13.18`), o
  `upstream-tests/python-regrtest` e os testes da receita (pipelines do `wolfi-dev/os` que o melange não tem).
- **Um pacote só.** O conteúdo de `python-3.13` e `python-3.13-base`, que a imagem instala. Ficam de fora o `_tkinter`, o
  `tkinter`, as páginas de manual, os cabeçalhos (menos `pyconfig.h`), o `python3-config` e o `config-3.13-*` (subpacotes
  `-tk`, `-doc`, `-dev` e `-base-dev`).
- **`provides`.** Os do Wolfi (`python3`, `python-3`, `cmd:` e `so:`) e mais `python-3.13-base`, de que o `py3.13-pip-base` e
  o `py3.13-setuptools` dependem pelo nome. Com versão, eles tornam a rota exclusiva com o `python-3.13` do Wolfi.
- **`sys.version`.** Mostra `(main, <data do SOURCE_DATE_EPOCH>)` em vez de `(heads/3.13-dirty:42155a0feac, …)`.

## Paridade com a imagem atual

Medida em imagens montadas com o apko do workflow: o framework da unidade com o `python-3.13` da imagem stable fixado, e
o mesmo framework com a rota. Os resultados estão no pacote de evidências.

- **Caminhos e links:** os 1312 caminhos de `python-3.13` e `python-3.13-base` estão no APK da rota, com o mesmo tipo,
  alvo de link e modo, nas duas arquiteturas.
- **Dependências (`.PKGINFO`):** as mesmas 20, `py3-pip-wheel` e 19 `so:`, nas duas arquiteturas.
- **Interpretador:** o mesmo SOABI (`cpython-313-x86_64-linux-gnu` e `cpython-313-aarch64-linux-gnu`) e os mesmos 106
  módulos nativos, todos importáveis. O mesmo `CONFIG_ARGS`, as mesmas versões de OpenSSL, SQLite, expat, mpdecimal,
  readline e ncurses, e as mesmas variáveis, usuário e diretório de trabalho.
- **`-dev`:** o apko resolve o `py3.13-pip` pela rota, sem trazer o `python-3.13-base` do Wolfi, e o `pip` funciona.
- **Diferenças medidas:** o texto de `sys.version` e a versão do zlib vista na compilação (`ZLIB_VERSION`). O zlib em uso
  é o mesmo.

## Cobertura dos componentes embutidos (D41)

`coverage/assessment.json` e `coverage/embedded-components.tsv` avaliam, para a 3.13.18 e por arquitetura, cada componente
que o SBOM oficial do tarball declara, mais o mimalloc:

- **Trocados pelo do Wolfi:** expat (`--with-system-expat`, e `Modules/expat` removido), mpdecimal
  (`--with-system-libmpdec`) e o pip empacotado (`--without-ensurepip`; o wheel vem do `py3-pip-wheel`). O scanner os vê
  como pacotes do Wolfi.
- **Embutidos:** o libb2 no módulo `_blake2` (`--with-builtin-hashlib-hashes=blake2`), o mimalloc na `libpython3.13.so.1.0`
  e o macholib (Python puro). O scanner não os enumera. Uma correção só chega com uma release nova do CPython.
- **Não compilado:** o HACL*. Essa opção deixa de fora o `_md5`, o `_sha1`, o `_sha2` e o `_sha3`, e o `_blake2` da 3.13 usa
  o libb2.
- **O próprio CPython:** o Trivy do workflow lista o `image-base-python-3-13`, mas o procura pelo nome de origem no secdb do
  Wolfi, onde ele não existe. Na imagem atual, o `python-3.13` tem 113 CVEs registrados nesse secdb. Ou seja, com a rota o
  scanner deixa de cobrir o CPython. A cobertura passa a ser o frescor do fornecedor no gate (abaixo) e os avisos de
  python.org.

A avaliação diz o que está no pacote e quem o enxerga. Não diz se um CVE de um componente é alcançável, nem prova ausência
de falhas. Pela D41 (2) e pela D31, uma versão nova herda a avaliação só se o inventário e as opções decisivas não mudarem.
Até o #218, toda versão nova leva uma avaliação revisada.

## De onde o gate lê a última release da série

As mesmas fontes que o #215 lê para o Python (D41 (3)):

- **Releases:** https://www.python.org/api/v2/downloads/release/?is_published=true. A última da série é o maior N entre
  os nomes `Python 3.13.N` (sem pré-release).
- **Ciclo da série:** https://peps.python.org/api/release-cycle.json, chave `3.13` (`status` e `end_of_life`).
- **Arquivos da release:** `https://www.python.org/api/v2/downloads/release_file/?release=<id>` dá o `sha256_sum` e o
  `sigstore_bundle_file` do `Python-3.13.N.tar.xz`. A identidade que assina não vem dessas fontes: vem de `SIGNER`.

Na leitura de 20/11, a 3.13 está em `security`, com fim em 2029-10. Nessa fase, pelo https://devguide.python.org/versions/,
só saem releases de fonte, que é o que esta rota usa.

## Troca de versão

Mecânica (D19): um diretório `v3.13.N` com o `PINS` e o bundle, a versão e o hash na receita, `verify-release.sh` e
`check-recipe-pins.sh` com `RESULT PASS`, e a avaliação de cobertura da versão nova (D41 (2)). Se os patches do Wolfi
mudarem, `patches-commit` e as linhas `patch` mudam junto com a receita.

## Build

O melange do workflow compila a receita nas duas arquiteturas, com PGO e LTO. Medido em 20/11 num Docker local com 15
CPUs: 7 minutos em arm64 nativo (primeiro build, com o download dos pacotes) e 12 minutos em x86_64 emulado, com builds
em paralelo. O job de CI da D36 precisa desse tempo; o passo atual do workflow para pacotes de rota tem 20 minutos.
