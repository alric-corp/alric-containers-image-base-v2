# Rota Python 3.15: fonte oficial e Sigstore (#217, D35)

Pacote da Factory `image-base-python-3-15`, feito pela receita `pipeline/melange/image-base-python-3-15.yaml`: o CPython
3.15 compilado do tarball oficial de python.org, com as opções de configuração da variante padrão (com GIL) da receita
`python-3.15` do Wolfi, e as bibliotecas (OpenSSL, libffi, SQLite, zlib, zstd, expat, mpdecimal e as outras) dos pacotes
do Wolfi. Não é pacote do Wolfi.

**A unidade não troca.** `pipeline/frameworks/python3-15.yaml` e `python3-15-dev.yaml` seguem com o `python-3.15` do Wolfi.
A troca exige o gate único da D41 (4) e o consumer smoke da cadeia (#210); o teste de contrato falha se um framework citar
a rota.

| Arquivo | O que é |
| --- | --- |
| `v3.15.2/PINS` | versão, SHA-256 do tarball e do bundle Sigstore, e a declaração `no-patches` (nenhum patch do Wolfi se aplica a este tarball) |
| `v3.15.2/Python-3.15.2.tar.xz.sigstore` | o bundle oficial de python.org, byte a byte |
| `SIGNER` | identidade e emissor OIDC do release manager da série 3.15 |
| `TOOL` | o verificador aceito: cosign, fixado por versão e pelo SHA-256 de cada binário Linux |
| `verify-release.sh` | confere o bundle contra `SIGNER`, `TOOL` e `PINS` |
| `check-recipe-pins.sh` | confere a receita contra `PINS` |
| `API_DIFF` | a API de `ssl` que a rota não tem e o Wolfi tem (efeito do `no-patches`), como dado |
| `coverage/` | avaliação de cobertura dos componentes embutidos (D41 (1)) |

## Âncora de confiança

A cadeia, da âncora ao build:

1. **Identidade.** A tabela de https://www.python.org/downloads/metadata/sigstore/ dá, para a 3.15 (PEP 790),
   `hugo@python.org` e o emissor `https://github.com/login/oauth`. Os dois estão em `SIGNER` e no teste de contrato.
2. **Verificador.** `TOOL` fixa o cosign v3.1.4, o verificador avulso que a mesma página recomenda, pelo SHA-256 de
   `cosign-linux-amd64` e `cosign-linux-arm64`. `verify-release.sh` recusa outro binário.
3. **Assinatura.** `verify-release.sh v3.15.2 <cosign>` passa ao cosign o bundle de `PINS` (conferido pelo SHA-256),
   a identidade e o emissor de `SIGNER` e o digest `sha256:` do tarball de `PINS`. O cosign confere o certificado Fulcio,
   a entrada no Rekor e a assinatura sobre o digest. Sem o terceiro argumento, ele atualiza a raiz de confiança do
   Sigstore pelo TUF, a partir da raiz embutida no binário fixado; com um `trusted_root.json`, roda offline.
4. **Receita.** `check-recipe-pins.sh` exige que a receita busque só o tarball de `PINS`, com o mesmo `expected-sha256`, e
   nenhum patch: o `PINS` declara `no-patches` (o `0007` do Wolfi não aplica a este tarball) e a receita não busca nem aplica patch.
   O `fetch` do melange confere o hash do tarball de novo no build.

Para conferir, num Linux: `sh verify-release.sh pipeline/release/python3-15/v3.15.2 ./cosign-linux-arm64` (ou `-amd64`)
e `sh check-recipe-pins.sh pipeline/melange/image-base-python-3-15.yaml pipeline/release/python3-15/v3.15.2`. Os dois
imprimem `RESULT PASS` ou `RESULT FAIL <código>: <motivo>`.

## O que a âncora não cobre

- **A conta do release manager.** O Sigstore prova que a conta OIDC assinou aquele digest; não prova a intenção de quem a
  usou. O registro no Rekor permite achar uma assinatura indevida depois, não impede.
- **A tabela de identidades.** Foi lida por HTTPS (PKI da web) em 05/12. Uma troca de release manager ou de emissor muda
  `SIGNER` e o teste num PR revisado; sem isso, a versão nova falha fechada.
- **A raiz do Sigstore.** Online, vem do TUF do Sigstore; offline, do `trusted_root.json` passado, que precisa ter a mesma
  procedência. Sem rede e sem esse arquivo, a verificação falha.
- **Os patches do Wolfi.** Nenhum é aplicado nesta rota; o `PINS` só declara por que o `0007` fica de fora.
- **O build.** O PGO e o LTO não dão um APK reprodutível bit a bit, e o APK não tem hash fixado. O vínculo vai da fonte
  assinada à receita, não ao binário.
- **As bibliotecas do Wolfi.** Têm a âncora do Wolfi (APKINDEX assinado), não esta.
- **Vulnerabilidades.** A assinatura não diz nada sobre falhas no código; ver a cobertura abaixo.

## Diferenças em relação ao Wolfi

Comparação com a receita `python-3.15` do `wolfi-dev/os` no commit `a96a2bce6b02939c15e79f1ed5487221cd60db60` (a atualização
`python-3.15 3.15.2_git20261204`, 2026-12-04), a versão da imagem stable de 04/12. As opções de configuração são as da variante
padrão (`config-opts-gil` e `config-opts-common`).

- **Fonte.** O Wolfi compila o branch `3.15` no commit `10cfe778`, que é a tag `v3.15.2` mais **399 commits** (de 2026-11-07 a
  2026-12-03), e a rota compila o tarball oficial da 3.15.2. Entre os 399 há correções de falhas, por exemplo gh-160773
  (use-after-free em `OSError.__str__`) e gh-158159 (use-after-free em `asyncio.Task.get_name()`). A lista dos 399 títulos vem de
  `gh api repos/python/cpython/compare/v3.15.2...10cfe778` (não está neste repositório); nenhuma dessas correções está na rota. A rota as recebe com a próxima release
  oficial da 3.15.
- **Patches: nenhum.** O Wolfi aplica `0006`, `0007`, `gh-127301` e `0010`. O 3.15.2 oficial já traz o suporte ao OpenSSL 4
  (`Modules/_ssl_data_40.h`), então os cinco patches de OpenSSL 4 da 3.14 não existem aqui. O `0007` (constantes de protocolo TLS)
  **não aplica** ao tarball: o hunk de `Modules/_ssl.c` falha (`Hunk #1 FAILED at 7122`) e um de `Lib/test/test_ssl.py`, porque o Wolfi
  compila o branch, com commits depois da 3.15.2. A Factory não fabrica patch. O `PINS` declara `no-patches` com essa razão, e o
  verificador recusa um `PINS` sem patches e sem a declaração.
  - **O que isso custa, medido** (declarado como dado em `API_DIFF`; a rota entra como entregue e não validada) (imagens runtime, aarch64): `ssl.HAS_TLSv1_2` é `False` na rota e `True` no Wolfi, e
    `ssl.PROTOCOL_TLSv1`, `PROTOCOL_TLSv1_1` e `PROTOCOL_TLSv1_2` não existem na rota. O que **não** muda: `ssl.create_default_context()` tem
    o mesmo intervalo (TLS 1.2 a 1.3), `minimum_version` e `maximum_version` aceitam `TLSv1_2` e `TLSv1_3`, e um handshake TLS 1.2 real
    com `www.python.org` funcionou na rota. Código que testa `ssl.HAS_TLSv1_2` ou usa `PROTOCOL_TLSv1_2` quebra.
- **Patches não aplicados, e por quê:** `0006` mexe só em `test_ssl`; `gh-127301` e `0010` só mudam o comportamento com o OpenSSL em modo
  FIPS (a imagem não tem o provider FIPS) ou sem um hash garantido.
- **Variantes não construídas:** a sem GIL (`python-3.15t`) e a com JIT (`python-3.15-jit`), que a imagem não instala. Por isso a receita não
  usa o `clang-21`, o `llvm-21` e o `python-3.13` do ambiente do Wolfi.
- **Passos do Wolfi não reproduzidos:** a remoção da marca `+dev` da versão (o tarball já traz `3.15.2`), o `upstream-tests/python-regrtest`
  e os testes da receita.
- **`hashlib.io`, uma ponte desde 2026-12-11 (#217/7623502575).** A Wolfi publicou a `python-3.15 3.15.3_git20261211-r0`, um snapshot do branch
  `3.15` que traz o commit `275c3ab7` do CPython (gh-155419, de 2026-12-04). Ele acrescenta `lazy import io` ao `Lib/hashlib.py`, para o
  `hashlib.file_digest` respeitar a posição atual de um `io.BytesIO`. A 3.15.2 oficial da rota é anterior a ele.
  - **Medido:** nas pernas D36 do push da `909f0350` (run 48799025457), nas duas arquiteturas e nos dois membros, é a única diferença nova
    entre as 639 chaves da sonda de API. O `hashlib.py` dos dois APKs da Wolfi (`3.15.2_git20261204-r0` e `3.15.3_git20261211-r0`) só difere
    por esse commit.
  - **O que muda para quem usa:** `hashlib.io` existe no Wolfi e não na rota. O `hashlib.file_digest` da rota ainda lê um `io.BytesIO` desde
    o início, não da posição atual.
  - **A ponte sai** quando a rota passar a uma 3.15 oficial que tenha o commit, numa admissão própria, ou se a Wolfi voltar atrás. O resto
    desta seção foi medido contra a `3.15.2_git20261204`.
- **Um pacote só.** O conteúdo de `python-3.15`, `python-3.15-runtime` e `python-3.15-base`, que a imagem instala. Ficam de fora o `_tkinter`, o
  `tkinter`, as páginas de manual, os cabeçalhos (menos `pyconfig.h`), o `python3-config` e o `config-3.15-*`.
- **`provides`.** Os do Wolfi (`python3=0`, `python-3=0`, `cmd:` e `so:`) e mais `python-3.15-base` e `python-3.15-runtime`. Com versão, eles tornam a
  rota exclusiva com o `python-3.15` do Wolfi.
- **`sys.version`.** Mostra a data do `SOURCE_DATE_EPOCH` em vez da marca de commit do Wolfi.

## Paridade com a imagem atual

Medida em 2026-12-05 em imagens montadas localmente com o melange e o apko fixados do CI: o framework da unidade (`python3-15` e
`python3-15-dev`) com o `python-3.15` do Wolfi, e o mesmo framework com a rota.

- **Caminhos:** a lista de caminhos da imagem runtime é a mesma nas duas, nas duas arquiteturas (aarch64 e x86_64), menos os SBOMs: o
  Wolfi tem os de `python-3.15`, `python-3.15-base` e `python-3.15-runtime`, e a rota tem o de `image-base-python-3-15`.
- **Interpretador:** o mesmo SOABI (`cpython-315-aarch64-linux-gnu` e `cpython-315-x86_64-linux-gnu`), o mesmo OpenSSL 4.0.4, SQLite 3.54.1, expat
  2.11.0 e libmpdec 4.0.1, os módulos `decimal`, `pyexpat`, `sqlite3`, `zlib`, `ctypes`, `lzma`, `bz2` e `readline` importam, e o `hashlib` dá o mesmo
  resultado.
- **Consumer smoke** de `tools/smoke/python3-15` (dev compila o bytecode, runtime executa): a mesma saída na rota e no Wolfi, em aarch64 e em x86_64
  (x86_64 sob emulação).
- **`-dev`:** o apko resolve o `py3.15-pip` pela rota (`pip 26.3`), e o `pip` funciona.
- **Diferenças medidas:** `ssl.HAS_TLSv1_2` e `PROTOCOL_TLSv1*` (acima), e os 399 commits da fonte.

Esta medição é local e não prova a rota "operacionalmente validada" no CI. O build da receita no CI é o job da D36; o consumer smoke hospedado
(#210) é a prova de caminhos e variáveis antes de uma troca de unidade.

## Cobertura dos componentes embutidos (D41)

`coverage/assessment.json` e `coverage/embedded-components.tsv` avaliam, para a 3.15.2 e por arquitetura, cada componente que o SBOM oficial do tarball
declara, mais o mimalloc:

- **Trocados pelo do Wolfi:** expat (`--with-system-expat`), mpdecimal (`--with-system-libmpdec`) e o pip empacotado (o wheel vem do `py3-pip-wheel`,
  `pip 26.3`).
- **Embutidos:** o HACL* nos módulos `_blake2` e `_hmac`, o mimalloc na `libpython3.15.so.1.0` e o macholib (Python puro). Uma correção só chega com uma
  release nova do CPython.
- **O próprio CPython:** o comportamento do scanner do workflow (Trivy e o secdb do Wolfi) foi medido para a 3.14 e **não foi repetido** para a 3.15;
  o texto da avaliação diz isso. Com a rota, a cobertura de CPython passa a ser o frescor do fornecedor no gate (abaixo) e os avisos de python.org.

A avaliação diz o que está no pacote e quem o enxerga. Não diz se um CVE de um componente é alcançável, nem prova ausência de falhas. Pela D41 (2) e pela
D31, uma versão nova herda a avaliação só se o inventário e as opções decisivas não mudarem.

## De onde o gate lê a última release da série

As mesmas fontes que o #215 lê para o Python (D41 (3)):

- **Releases:** https://www.python.org/api/v2/downloads/release/?is_published=true. A última da série é o maior N entre
  os nomes `Python 3.15.N` (sem pré-release).
- **Ciclo da série:** https://peps.python.org/api/release-cycle.json, chave `3.15` (`status` e `end_of_life`).
- **Arquivos da release:** `https://www.python.org/api/v2/downloads/release_file/?release=<id>` dá o `sha256_sum` e o
  `sigstore_bundle_file` do `Python-3.15.N.tar.xz`. A identidade que assina não vem dessas fontes: vem de `SIGNER`.

Na leitura de 05/12, a 3.15 está em `bugfix`, com fim em 2031-10 (`first_release` 2026-10-09).

## Troca de versão

Mecânica (D19): um diretório `v3.15.N` com o `PINS` e o bundle, a versão e o hash na receita, `verify-release.sh` e
`check-recipe-pins.sh` com `RESULT PASS`, e a avaliação de cobertura da versão nova (D41 (2)). Enquanto nenhum patch do Wolfi aplicar ao tarball, o
`PINS` mantém a linha `no-patches`; se um aplicar, `patches-commit` e as linhas `patch` entram junto com a receita.

## Build

O melange do workflow compila a receita nas duas arquiteturas, com PGO e LTO. Medido em 05/12 num Docker local com 15 CPUs: 3 minutos em arm64 nativo
e 12 minutos em x86_64 emulado, sequencialmente. O job de CI da D36 precisa desse tempo; o passo atual do workflow para pacotes de rota tem 20 minutos.
