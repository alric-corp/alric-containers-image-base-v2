# Gerador Determinístico de Receitas Melange e Configurações Apko (#255)

Este documento descreve a investigação das receitas existentes da Factory Distroless V2, a arquitetura do módulo de geração determinística (`pipeline/recipe_generator/`), os controles de segurança fail-closed e o contrato de integração preparado para consumo pela automação de PRs mecânicos (#218, D19-R1) e pelo orquestrador recorrente (#179).

---

## 1. Investigação das Receitas Existentes

A inspeção das cinco famílias do catálogo (Node.js 22/24, Java 21/25, .NET 10, Python 3.13/3.14 — incluindo o PR #231 — e Go 1.25/1.26) identificou como cada rota alternativa empacota artefatos oficiais, valida integridade e autenticidade, avalia cobertura de componentes embutidos (D41) e integra pacotes APK nas imagens Apko.

### 1.1 Matriz Comparativa por Família e Unidade

| Família / Unidades | Receita Melange e Pacotes APK Gerados | Artefatos de Fontes Oficiais | Verificação de Checksums | Verificação de Assinaturas e Âncoras | Seleção pelo Apko (`pipeline/frameworks/`) | Componentes Embutidos e Cobertura (D41 / D46) | Limitações e Particularidades |
|---|---|---|---|---|---|---|---|
| **Node.js 22** (`nodejs22`, rota ativa) e **Node.js 24** (`nodejs24`, rota em prontidão) | `pipeline/melange/image-base-nodejs-22.yaml` e `image-base-nodejs-24.yaml`. Geram um APK por arquitetura contendo apenas `/usr/bin/node` (modo `0755`, sem `strip`) e `LICENSE`, com `provides: nodejs=${{package.full-version}}` e `runtime: [ca-certificates-bundle]`. | Tarballs glibc oficiais `https://nodejs.org/dist/v<versão>/node-v<versão>-linux-{x64,arm64}.tar.xz` e manifesto `SHASUMS256.txt` + `SHASUMS256.txt.sig`. | Dupla verificação: `expected-sha256` do tarball no passo `fetch` do Melange e `sha256sum bin/node` no passo de instalação contra o hash `binary` fixado no `PINS`. `check-recipe-pins.sh` amarra a receita ao `PINS`. | Assinatura OpenPGP destacada (`SHASUMS256.txt.sig`) verificada contra as 8 chaves primárias fixadas em `keys/PINNED` (`nodejs/release-keys`, commit `481637f813e912c4aa3622d7964ab426c97b8e8d`) por `verify-release.sh` (GnuPG) e pelo verificador Python puro (RSA PKCS#1 v1.5 e Ed25519 RFC 8032). | Na `nodejs22` (ativa): `image-base-nodejs-22` em `run` e `dev` (mais `npm` e `busybox` no `dev`) com `NODE_OPTIONS: --use-openssl-ca` (D40). Na `nodejs24` (prontidão): mantém `nodejs-24` do Wolfi até decisão de troca. | `process.versions` do binário oficial (21 componentes embutidos: OpenSSL 3.5.9, V8, ICU 78.3, zlib com duas cópias, libuv, nghttp2, c-ares, brotli, etc.) avaliados em `coverage/assessment.json`. | Binário oficial é ELF `EXEC` (não PIE) e omite cabeçalhos `/usr/include/node`, `npm` e `corepack` embutidos (o `-dev` usa o `npm` do Wolfi). Na v24.22.3, `nghttp3` e `ngtcp2` vêm vazios no `process.versions`. |
| **Java 21** (`java21`) e **Java 25** (`java25`) — Eclipse Temurin (prontidão) | `pipeline/melange/image-base-java-21.yaml` e `image-base-java-25.yaml`. Cada receita gera dois APKs: o pacote principal (JDK para `-dev`) e o subpacote `*-jre` (JRE gerado por `jlink` oficial a partir dos `jmods` oficiais com a lista exata de módulos do JRE do Wolfi, D38). | Tarballs HotSpot Linux `x64` e `aarch64` da Eclipse Temurin (`github.com/adoptium/temurin{21,25}-binaries`), mais tarballs `jmods` separados no Java 25. | `expected-sha256` em cada passo `fetch` (2 tarballs no Java 21; 4 no Java 25) e verificação explícita de `bin/java`, `bin/javac`, `lib/server/libjvm.so` e `lib/modules` contra as 8 linhas `file` do `PINS`, além de `cmp -s` provando igualdade byte a byte entre arquivos do JRE e do JDK (D38). | Assinatura OpenPGP destacada por tarball (`sig/<tarball>.sig`) verificada contra a chave da Adoptium fixada em `keys/PINNED` (`3B04D753C9050D9A5D343F39843C48A565F8F04B`). | Em prontidão: `frameworks/java{21,25}.yaml` usam `openjdk-{21,25}-jre` e `-dev.yaml` usam `openjdk-{21,25}` com `include: distroless/java.yaml`. Quando ativa, seleciona o subpacote `*-jre` no `run` e o JDK no `dev`. | `coverage/assessment.json` avalia as bibliotecas que a Temurin embute (`liblcms2`, `giflib`, `libjpeg-turbo`, `zlib`, `freetype`/HarfBuzz, etc., D39). | A versão APK converte `21.0.13+9` em `21.0.13.0.9` para ordenação monotônica. O JRE fica sem CDS (`classes.jsa`) por enquanto (D48). `cacerts` é link simbólico para `/etc/ssl/certs/java/cacerts` (D39). |
| **.NET 10** (`dotnet10`, rota A ativa) | `pipeline/melange/dotnet10.melange.yaml` (`factory-aspnet-10`, runtime `10.0.15`) e `dotnet10-dev.melange.yaml` (`factory-dotnet-10-sdk`, SDK `10.0.404`). Extraem os tarballs oficiais sem modificação em `/usr/share/dotnet` com link `/usr/bin/dotnet`, `no-depends: true`, `no-provides: true`, `no-commands: true`. | Tarballs oficiais Microsoft (`builds.dotnet.microsoft.com/dotnet/...`) para `linux-x64` e `linux-arm64`. | `expected-sha512` (128 hex) no `fetch` do Melange, amarrado a `release/dotnet10/upstream.json` por `check-recipe-pins.sh`. | Sem assinatura OpenPGP destacada no artefato; a confiança é ancorada por duas fontes HTTPS oficiais independentes fixadas por SHA-256 em `upstream.json`: `release.json` (`dotnet/core` em commit fixado) e `<versão>-sha.txt` (`builds.dotnet.microsoft.com`). | Rota ativa com pin exato de versão e epoch: `factory-aspnet-10=10.0.15-r0` em `dotnet10.yaml` e `factory-dotnet-10-sdk=10.0.404-r0` (mais `busybox`) em `dotnet10-dev.yaml`. | `coverage/assessment.json` avalia componentes nativos embutidos em `libSystem.IO.Compression.Native.so` (`brotli`, `zlib-ng`) para `x86_64` e `aarch64`. As demais bibliotecas (`libssl3`, `icu-libs`, `krb5-libs`) vêm do Wolfi em `runtime:`. | O SDK (`10.0.404`) embute o runtime (`10.0.15`); `upstream.json` exige que `runtime_version` do SDK seja idêntico à versão do pacote `factory-aspnet-10`. |
| **Python 3.13 e 3.14** (`python3-13`, `python3-14`, rota B em revisão no PR #231) | Receitas Melange que compilam o CPython a partir do tarball de fonte oficial com `autoconf/configure`, `make`, `make-install`, `compileall` e `strip` (D35). Geram um único APK com `provides` versionados para substituir `python-3.NN` e `python-3.NN-base`. | Tarball oficial `https://www.python.org/ftp/python/<versão>/Python-<versão>.tar.xz`, bundle Sigstore `<tarball>.sigstore`, e 5 patches do `wolfi-dev/os` em commit imutável para compatibilidade com OpenSSL 4. | `expected-sha256` no `fetch` do tarball de fonte e nos 5 fetches dos patches do Wolfi, conferidos contra `v<versão>/PINS` por `check-recipe-pins.sh`. | Bundle oficial Sigstore (`.sigstore`) verificado contra a identidade OIDC (`SIGNER`: `thomas@python.org` / Google na 3.13; `hugo@python.org` / GitHub na 3.14) e `cosign` fixado por SHA-256 em `TOOL`. | Em prontidão: `frameworks/python3-{13,14}*.yaml` mantêm `python-3.{13,14}` do Wolfi. | `coverage/assessment.json` e `embedded-components.tsv`: `expat`, `mpdecimal` e `pip` são trocados pelos pacotes do Wolfi; permanecem embutidos `mimalloc`, `macholib`, `libb2` (na 3.13) e `HACL*` (na 3.14). | Na 3.14.10, a imagem Wolfi atual contém o cherry-pick do `CVE-2025-15367` (`poplib`, gh-143923) que ainda não saiu em release oficial 3.14; pela **D46**, a 3.14 fica bloqueada para troca até a release oficial incorporar a correção. |
| **Go 1.25 / 1.26** (`go1-26`, prontidão; `go1-25` em saída pela D32) | Receita Melange que empacota o toolchain oficial em `/usr/lib/go` com links `/usr/bin/go` e `/usr/bin/gofmt`, removendo arquivos de teste de `src/` como o Wolfi faz, sem `strip`, com `provides: go=${{package.full-version}}`. | Tarballs oficiais `https://dl.google.com/go/go<versão>.linux-{amd64,arm64}.tar.gz`. | `expected-sha256` do tarball no `fetch` e verificação de `bin/go`, `bin/gofmt` e `VERSION` no build contra `PINS` (lido de `go.dev/dl/?mode=json` e `<tarball>.sha256`). | **Limitação atual:** confiança ancorada apenas em HTTPS (`go.dev` e `dl.google.com`); o arquivo `<tarball>.asc` existe upstream, mas a chave OpenPGP do Go ainda não está fixada no repositório (D30 item 2 prevê fixá-la em fatia própria). | `go1-26.yaml` (runtime distroless) não instala o compilador Go; apenas `go1-26-dev.yaml` instala `go-1.26` e `busybox`. | `coverage/assessment.json` e `vulndb-advisories.py` (D47, apenas `go1-26`): avalia `stdlib`, `toolchain` e módulos `golang.org/x/*` vendorizados, pois o scanner de imagem fica cego para o pacote de rota. | Duas diferenças em relação ao Wolfi: telemetria padrão `local` (sem envio externo, aceita pela D30 item 3) e ausência do patch `always-emit-ldflags-version-information`. |

### 1.2 Partes Parametrizáveis sem Alterar o Comportamento Aprovado

A análise comprova que a estrutura de pipeline, flags de instalação, permissões de arquivos, links simbólicos e regras de limpeza constituem o **template aprovado da família**, enquanto os dados que variam a cada release oficial limitam-se estritamente a:

1. Identificação da unidade e versão (`unit`, `major`, `package_name`, `wolfi_package`, `version`, `epoch`).
2. URLs oficiais canônicas derivadas da política de origem (`package_url`, `x86_64_fetch_uri`, `aarch64_fetch_uri`).
3. Hashes verificados por arquitetura (`x86_64_tarball_sha256`, `aarch64_tarball_sha256`, `x86_64_binary_sha256`, `aarch64_binary_sha256`).
4. Dependências e metadados declarados na política da unidade (`license`, `cpe_vendor`, `cpe_product`, `provides_entry`, `runtime_dependency`, `wolfi_repository`, `wolfi_keyring`, `build_package`).

Nenhuma linha de shell arbitrário ou estrutura YAML livre precisa ser gerada dinamicamente fora dos placeholders estritos do template aprovado.

**Regras dos placeholders:**
- Todo placeholder que carrega versão, hash, URL, dependência, repositório ou chave é obrigatório no template aprovado.
- Os só descritivos (`unit`, `major` e `wolfi_package`, que aparecem apenas em comentários e na descrição) podem ficar de fora. O template da Node 22 não cita a unidade nem o pacote do Wolfi.
- `runtime_dependency` só é oferecido quando a unidade autoriza **exatamente uma** dependência de runtime:
  - sem nenhuma (Node 22), um template que o cite falha fechado (`TEMPLATE_ERROR`, placeholder não declarado);
  - com mais de uma, falha fechado em vez de renderizar só a primeira.

### 1.3 Família Node 22 (D60 §2)

A unidade `nodejs22`, rota ativa, está registrada no `origins.json`:
- **Âncoras:** `pipeline/release/nodejs22/keys/PINNED`, as 2 impressões digitais primárias e o `verify-release.sh`, idêntico ao da 24.
- **Evidências aprovadas:** a avaliação D41 `coverage/assessment.json` e o caminho da evidência D46.
- **Dependências de runtime autorizadas:** nenhuma, como na receita de produção.
- **Templates:** o de Melange é próprio (`templates/nodejs22.melange.yaml.tmpl`, identidade `nodejs-official-binary-active` 1.0.0), e os de apko são os mesmos da 24.

Para a 22.23.5, com a rota ativa, o gerador reproduz **byte a byte** `pipeline/melange/image-base-nodejs-22.yaml`, `pipeline/frameworks/nodejs22.yaml` e `nodejs22-dev.yaml` (`tests/contracts/test_recipe_generator_node22.py`).

**Gerar não é autorizar (diretiva §5).** Na árvore real, o contrato não leva artefato enquanto houver HOLD. Até a evidência D46 da 22.23.5 entrar (#293, algoritmo 3 no #295), o resultado era `HOLD D46_EVIDENCE_ABSENT`. Desde então é `HOLD CVE_REGRESSION_D46_HOLD`, porque a evidência aprovada lista regressões (§3.2). A baseline D46 de uma rota já ativa está com a coordenação (INICIO 7152300239).

---

## 2. Arquitetura do Gerador Determinístico (`pipeline/recipe_generator/`)

O módulo é escrito em Python `>= 3.12` com a biblioteca padrão. Ele não usa rede nem AWS. Executa dois programas locais: `git`, para ler o commit de confiança, e o verificador GnuPG da unidade (`bash`, `gpg`, `gpgv`, `sha256sum`).

Duas entradas ficam separadas:

- **Política de confiança (`TrustPolicy`)**: lida por `resolver.load_trust_policy` de um commit de confiança, pelo SHA completo, no object store do git (`git --no-replace-objects cat-file`). Ela nunca vem da árvore de trabalho do candidato. Contém a política de origens, `keys/PINNED`, os arquivos de chave, o verificador de assinatura, os templates aprovados e as evidências D41/D46 aprovadas. Cada arquivo é conferido contra o registro do mesmo commit (`origins.json`, bloco da unidade).
- **Definição candidata (`CanonicalReleaseDefinition`)**: dados e evidências da release que o candidato traz (`PINS`, `SHASUMS256.txt`, a assinatura e o SHA-256 dos arquivos de cobertura). Se ela trouxer material de confiança (`pinned_keys`, `approved_template`, `trust_policy`, `origins_policy` e afins), o resultado é `TRUST_INPUT_REFUSED`.

Os componentes:

- `origins.json`: política de origens e, por unidade, o **registro de confiança**:
  - `trust_anchors`: diretório das chaves, SHA-256 do `keys/PINNED` e conjunto exato de fingerprints;
  - `signature_verifier`: caminho e SHA-256 do `verify-release.sh`;
  - `approved_templates`: identidade, versão, caminho e SHA-256 de cada template Melange e Apko;
  - `approved_evidence`: caminhos da avaliação D41 e da evidência D46.

  Vale o `origins.json` do commit de confiança, não o da árvore candidata.
- `models.py`: modelos imutáveis com esquema fechado. `TrustPolicy` registra sua identidade (`identity()`) no relatório de proveniência.
- `resolver.py`: `load_trust_policy`, `compare_candidate_tree` (compara a árvore candidata com o commit de confiança) e `resolve_node_release_from_evidence`, que lê só evidências.
- `crypto.py`: executa o `verify-release.sh` da unidade, com bytes, `PINNED` e chaves tirados do commit de confiança. Não há parser OpenPGP próprio.
- `pins_checker.py`: verificador determinístico equivalente a `check-recipe-pins.sh`.
- `renderer.py`: confere de novo a política de confiança contra o registro, avalia os gates e renderiza (`generate_recipe`, `evaluate_release`).
- `cli.py`: contrato para a #218 e a #179 (`prepare_mechanical_pr_contract`) e a CLI, com `--trust-commit` obrigatório.

### 2.1 Fluxo de Validação e Geração

```mermaid
flowchart TD
    T["Commit de confiança (SHA completo, object store do git)"] --> P["TrustPolicy: chaves, verificador, templates e evidências aprovadas, conferidos contra o registro"]
    C["Árvore candidata"] --> R["Definição candidata: PINS, manifesto, assinatura e SHA-256 da cobertura"]
    C --> X["Comparação da árvore candidata com o commit de confiança"]
    P --> G["generate_recipe"]
    R --> G
    X --> G
    G --> V["Esquema fechado, bloqueio de IA/shell e de material de confiança na entrada"]
    V --> U["URLs declaradas contra a política (sem confundir com o percurso observado)"]
    U --> K["Checksums do manifesto e registros de aquisição"]
    K --> S["Assinatura: verify-release.sh (GnuPG e gpgv) do commit de confiança"]
    S --> D["Evidência D41 aprovada e vinculada aos bin/node; D46 aprovada e vinculada à release"]
    D --> M["Renderização Melange e Apko com os templates aprovados e conferência de PINS"]
    M --> E["Gates: PASS, DECLARED, HOLD ou REQUIRED_DOWNSTREAM; ELIGIBLE só com os gates do gerador em PASS (TRUST_ROOT e GENERATOR_CODE em DECLARED)"]
```

---

## 3. Controles de Segurança e Comportamento Fail-Closed

| Regra | Mecanismo | Código e estado em violação |
|---|---|---|
| A entrada não escolhe as próprias âncoras (P1-1) | `TRUST_INPUT_KEYS` recusa chaves, templates e política na definição. A `TrustPolicy` vem só de `load_trust_policy`, e o renderer a confere de novo contra o registro antes do uso: `PINNED` aprovado, conjunto exato de fingerprints, cada `.asc` aprovado pelo `PINNED`, verificador aprovado. | `TRUST_INPUT_REFUSED`, `TRUST_ANCHOR_NOT_APPROVED`, `TRUST_ROOT_INCONSISTENT` (`REFUSED`) |
| Commit de confiança obrigatório | SHA completo e minúsculo de um commit existente. Um commit sem o registro da unidade (por exemplo, a `develop` antes desta integração) não tem confiança. *Replace refs* do git são ignoradas. | `TRUST_ROOT_REQUIRED`, `TRUST_ROOT_UNAVAILABLE`, `TRUST_ROOT_INCOMPLETE` (`HOLD`) |
| Candidato que troca, reduz ou acrescenta chaves ou verificador | `compare_candidate_tree` compara `keys/` e `verify-release.sh` byte a byte com o commit de confiança. | `TRUST_ANCHOR_CHANGED_BY_CANDIDATE` (`REFUSED`) |
| Template sem aprovação (P1-2) | O template é lido do commit de confiança, por caminho e SHA-256 registrados. Conteúdo com hash recalculado não aprova nada. | `TEMPLATE_NOT_APPROVED` (`REFUSED`) |
| Mudança estrutural no candidato (P1-2) | Template, `origins.json` ou código do gerador diferente do commit de confiança não é atualização mecânica. A receita continua sendo renderizada com o template aprovado, só para inspeção. | `STRUCTURAL_CHANGE_REVIEW_REQUIRED` (`HOLD`); sem árvore comparada, `CANDIDATE_TREE_UNCHECKED` (`HOLD`) |
| Código executado diferente do commit de confiança (P1-1 da rodada 2) | Os arquivos `.py` do gerador em execução são comparados byte a byte com os do commit de confiança. Templates e política já vêm do commit. Isso mostra qual código rodou; não vincula o commit à base protegida, o que fica com o consumidor (§5.2). | `GENERATOR_CODE_NOT_FROM_TRUST` (`HOLD`) |
| Evidência da árvore candidata fora dela (P2-3 da rodada 2) | A leitura confere cada componente com `lstat`. Symlink em qualquer ponto, componente que não é diretório ou arquivo que não é regular é recusado, e o alvo nunca é lido. A abertura final usa `O_NOFOLLOW`. Na comparação de âncoras e código, a mesma entrada é um achado. | `CANDIDATE_PATH_REFUSED` (`REFUSED`); achado `TRUST_ANCHOR_CHANGED_BY_CANDIDATE` ou `STRUCTURAL_CHANGE_REVIEW_REQUIRED` |
| Raiz de confiança com entrada que não é arquivo regular (P2-3 da rodada 2) | Cada caminho lido do commit de confiança precisa ter modo Git `100644` ou `100755`. Symlink (`120000`) e submódulo são recusados. | `TRUST_ROOT_INCONSISTENT` (`REFUSED`) |
| Versão pedida diferente da verificada (P2-2 da rodada 2) | A versão pedida, o diretório `v<x.y.z>` que ela seleciona e a `version` do `PINS` precisam ser iguais, também na escolha automática do maior diretório. Diretório de versão que é symlink é recusado. | `VERSION_MISMATCH`, `CANDIDATE_PATH_REFUSED` (`REFUSED`) |
| Proibição de YAML/shell arbitrário ou payload de IA | `_check_fields`, `FORBIDDEN_UNTRUSTED_KEYS` e `FORBIDDEN_EVIDENCE_ORIGINS`. | `UNKNOWN_FIELD`, `UNTRUSTED_AI_INPUT` (`REFUSED`) |
| Proibição de bypass de TRUST, SCAN, D41 ou D46 | `GateEnforcementPolicy` exige os quatro. | `GATE_BYPASS_REFUSED` (`REFUSED`) |
| URL declarada fora da política | `_validate_https_url`: `https`, host exato, sem credenciais, porta, query, fragmento ou travessia, igual ao padrão oficial. Erro de parsing (porta não numérica ou fora de faixa, IPv6 malformado) também é recusa estruturada (P3). | `UNAUTHORIZED_URL` (`REFUSED`) |
| Percurso de aquisição (P2-3) | A URL autorizada não prova o percurso. Sem registro, cada artefato fica `NOT_OBSERVED`. Um `AcquisitionRecord` de coletor tem cada salto conferido contra a política e o prefixo `/dist/v`, o último salto igual à URL pedida e o SHA-256 recebido igual ao verificado. Mesmo assim fica `RECORDED_BY_COLLECTOR`, nunca `PASS`. A regra do percurso (`check_observed_path`) e a da versão (`check_release_version`) são funções do `renderer.py` que o produtor de release também chama. | `UNAUTHORIZED_REDIRECT`, `CHECKSUM_MISMATCH` (`REFUSED`) |
| Arquitetura obrigatória ausente | `required_architectures` na definição e no manifesto. | `MISSING_ARCHITECTURE_HOLD` (`HOLD`) |
| Assinatura obrigatória ausente ou não verificável | Manifesto, assinatura e signatário ausentes, ou ferramentas GnuPG ausentes, ou verificador sem resposta. | `SIGNATURE_UNPROVABLE_HOLD`, `SIGNATURE_VERIFIER_UNAVAILABLE` (`HOLD`) |
| Assinatura inválida, chave expirada ou revogada, subpacote crítico desconhecido (P2-1) | `verify-release.sh` (GnuPG e gpgv) recusa `BADSIG`, `NO_PUBKEY`, `EXPKEYSIG`, `REVKEYSIG`, `EXPSIG` e `ERRSIG`, signatário expirado ou revogado, signatário diferente do `PINS` e rejeição do gpgv. O GnuPG transforma subpacote ou notação crítica desconhecida em `BADSIG`. O detalhe começa com o código do verificador, por exemplo `[signature-not-acceptable]`. | `INVALID_SIGNATURE` (`REFUSED`) |
| Divergência de checksum | Tarballs da definição contra o manifesto, que só conta depois de verificado. | `CHECKSUM_MISMATCH`, `INVALID_CHECKSUM` (`REFUSED`) |
| Dependências não previstas | Comparação exata com a política do commit de confiança. | `UNAUTHORIZED_DEPENDENCY` (`REFUSED`) |
| Evidência D41 (P2-2) | A avaliação do candidato precisa ter os mesmos bytes da aprovada no commit de confiança. A aprovada precisa ter o escopo da família e exatamente um sujeito por arquitetura, igual ao `bin/node` do `PINS`, com inventário. O veredito D41 em si não é do gerador. | `D41_BASELINE_ABSENT`, `D41_ASSESSMENT_ABSENT`, `D41_ASSESSMENT_NOT_APPROVED`, `D41_SCOPE_MISMATCH`, `D41_SUBJECT_MISMATCH`, `D41_INVENTORY_ABSENT`, `COVERAGE_REQUIRED_HOLD` (`HOLD`) |
| Não regressão D46 (P2-2 e P2-1 da rodada 2) | Evidência aprovada no commit de confiança, com os mesmos bytes no candidato, no esquema 2 (§3.2), vinculada a unidade, versão e `bin/node`. A baseline identifica os pacotes do Wolfi em uso: nome, origem e versão `x-rN` de cada um, a entrada do APKINDEX (`C:` e SHA-256 do índice) nas duas arquiteturas, e o primeiro pacote é o da política da unidade. Uma lista de correções vazia só vale com `empty_reason`. Uma correção da baseline ausente no candidato, ou listada como não corrigida, é regressão. Uma CVE que está em `candidate_fixed_cves` e em `unfixed_known_cves` conta como não corrigida: `unfixed_known_cves` vence. Isso acontece quando a mesma CVE foi corrigida em duas origens do Wolfi e só uma tem prova. | `D46_EVIDENCE_ABSENT`, `D46_EVIDENCE_NOT_APPROVED`, `D46_EVIDENCE_NOT_BOUND`, `D46_BASELINE_UNIDENTIFIED`, `D46_EVIDENCE_MALFORMED`, `CVE_REGRESSION_D46_HOLD` (`HOLD`) |

### 3.1 Estados dos gates

- `PASS`: verificado pelo gerador. São os gates de elegibilidade: `CANDIDATE_TREE`, `ORIGIN_URLS`, `ARCHITECTURES`, `DEPENDENCIES`, `SIGNATURE`, `CHECKSUMS`, `TEMPLATES`, `PINS_CHECK`, `D41_EVIDENCE` e `D46_NON_REGRESSION`.
- `DECLARED` (v3): `TRUST_ROOT` e `GENERATOR_CODE`. O gerador os confere contra o commit de confiança que o chamador nomeia, mas não pode provar que esse commit é a base protegida, então nunca os conta como verificados. O vínculo fica em `downstream_gates_required` como `TRUST_BINDING`, satisfeito só pelo wrapper da #218.
- `HOLD`: evidência obrigatória ausente, não aprovada ou divergente.
- `REQUIRED_DOWNSTREAM`: o gerador não verifica; uma etapa posterior nomeada tem de verificar.
  - `TRUST` e `SCAN`: pipeline de build e publicação.
  - `D41_VERDICT`: gate D41 sobre a imagem construída. Na nodejs24, os 21 componentes ainda são `unresolved_v1`, e o resultado seria INCONCLUSIVE.
  - `BINARY_HASHES`: o `bin/node` vem do `PINS` (`derive-binary-hash.sh`) e a receita o confere no build.
  - `BUILD_FETCH`: o `expected-sha256` do `fetch` do Melange.
  - `TRUST_BINDING` (v3): o wrapper da #218 autentica o commit de confiança como a base protegida e executa o gerador desse commit.
- `NOT_OBSERVED` e `RECORDED_BY_COLLECTOR`: informativos, nunca contam como verificação.

`gates_verified` só tem `true` para `PASS`, nunca para `DECLARED`. `ELIGIBLE` quer dizer "elegível para PR mecânico", com `downstream_gates_required` pendente.

### 3.2 Estado atual da nodejs24

Com o commit de confiança igual a esta árvore (lido na `develop` `fb719d4`, em 30/11), a nodejs24 24.22.3 e a nodejs22 22.23.5 ficam em **HOLD `CVE_REGRESSION_D46_HOLD`**, e o contrato não leva artefato.
- A evidência D46 aprovada (#271 e #293, algoritmo 3 no #295, em `pipeline/release/<unidade>/coverage/non-regression.json`) lista regressões.
- Os gates verificáveis passam: assinatura, checksums, `PINS`, evidência D41, templates, arquiteturas, dependências, URLs de origem e árvore candidata.
- `ACQUISITION_PATH` fica `NOT_OBSERVED` sem `--acquisitions`.
- Antes dessa evidência, o resultado era `HOLD D46_EVIDENCE_ABSENT`.

A receita aprovada é reproduzida byte a byte (`48644910…`) pelos testes de equivalência, com uma evidência D46 só de teste no commit de confiança. Do `PINS` gerado, as linhas normativas são iguais às do `PINS` oficial; o comentário mudou no #308 (§3.3).

Para chegar a `ELIGIBLE`, a evidência entra por PR revisado, no esquema 2 abaixo, e só depois passa a valer como commit de confiança. O recálculo e a verificação dela são da reserva própria da evidência D46 (#255, 7123193620, §4 e §6):

```json
{
  "schema_version": 2,
  "unit": "nodejs24",
  "upstream_version": "<x.y.z>",
  "subjects": {"amd64": "<bin/node x86_64>", "arm64": "<bin/node aarch64>"},
  "algorithm": {"name": "d46_non_regression", "version": "<versão do algoritmo>"},
  "sources_manifest_sha256": "<SHA-256 do MANIFEST das fontes>",
  "baseline": {
    "packages": [
      {"name": "nodejs-24", "origin": "nodejs-24", "version": "<x.y.z-rN em uso>",
       "apkindex": {"x86_64": {"checksum": "Q1...", "index_sha256": "..."}, "aarch64": {"checksum": "Q1...", "index_sha256": "..."}}}
    ],
    "fixed_cves": ["CVE-..."],
    "empty_reason": null
  },
  "candidate_fixed_cves": ["CVE-..."],
  "unfixed_known_cves": []
}
```

O mesmo vale para a avaliação D41 de uma versão nova: os sujeitos mudam, então a avaliação é outra e precisa de revisão. O fluxo de uma versão nova fica assim:
1. Evidência revisada (avaliação e não regressão) integrada.
2. PR mecânico com receita e `PINS`.

### 3.3 O que não é coberto

- A verificação de expiração e revogação usa o instante em que o verificador roda e o que os `.asc` fixados contêm. Uma revogação publicada depois não chega sozinha.
- O GnuPG (2.2 e 2.4) aceita a variante S+L de uma assinatura Ed25519 (maleabilidade). Ela assina os mesmos bytes do manifesto com a mesma chave. O SHA-256 da assinatura fica fora do lock: na proveniência ele é só o recibo dos bytes recebidos (`signature_receipt_sha256`), nunca a identidade da release.
- O gerador comprova de qual commit veio a confiança, mas não sabe se esse commit é protegido. O contrato diz isso em `trust_binding: CALLER_ASSERTED`; o vínculo é do consumidor (seção 5.2).
- A primeira adoção não passou pelo caminho mecânico: o registro (`origins.json`) entrou pela integração revisada do #257, e só depois um commit da `develop` passou a servir como raiz.
- O cabeçalho de comentário do `PINS` gerado (`format_pins_text`) nomeia a versão, a unidade e a pasta oficial, sem data nem rótulo de segurança: nenhuma entrada do gerador prova esses dados (#308). Por isso o `PINS` histórico da 24.22.3, escrito à mão, difere do gerado em duas linhas de comentário. As linhas normativas (`version`, `signer`, `tarball`, `binary`) são iguais.

---

## 4. Independência em Relação à Regra das 72 Horas (D21 e D21-R1)

1. O gerador não altera a D21 nem a D21-R1 e não lê relógio para decidir janela (`d21_window_independent: true`).
2. A troca de origem e o momento dela ficam com o seletor (#216) e com a D21-R1. O gerador não ativa rota: `route_active` só escolhe quais configurações Apko entram nos artefatos.

---

## 5. Contrato de Interface para a #218 e a #179

Fluxo: `detector (#215) → seletor (#216) → gerador (#255) → PR mecânico (#218) → CI → merge autorizado → orquestrador (#179)`.

Interface:
- `prepare_mechanical_pr_contract(definition, *, trust, candidate_root)`;
- CLI: `python -m pipeline.recipe_generator.cli --repo-root <árvore candidata> --trust-git-dir <repositório> --trust-commit <SHA protegido> --unit nodejs24 --format contract-json`. O código de saída é 0 só quando o resultado é `ELIGIBLE`, e quer dizer apenas "consistente com a raiz de confiança informada pelo chamador" (`trust_binding: CALLER_ASSERTED`). A opção `--acquisitions FILE` recebe os registros de aquisição do produtor (`docs/engineering/produtor-release-node.md`). Sem ela, `ACQUISITION_PATH` é `NOT_OBSERVED`.

### 5.1 Estrutura do Payload `factory-recipe-generator-d19-v3`

```json
{
  "schema_version": 3,
  "contract": "factory-recipe-generator-d19-v3",
  "generator_version": "2.0.0",
  "family": "nodejs",
  "unit": "nodejs24",
  "upstream_version": "24.22.3",
  "d21_window_independent": true,
  "trust_commit": "<SHA do commit de confiança>",
  "trust_binding": "CALLER_ASSERTED",
  "candidate_tree_checked": true,
  "eligibility": {
    "status": "ELIGIBLE | HOLD | REFUSED",
    "eligible": true,
    "reason_code": "ELIGIBLE",
    "gates": {"TRUST_ROOT": "DECLARED", "GENERATOR_CODE": "DECLARED", "SIGNATURE": "PASS", "D46_NON_REGRESSION": "PASS", "TRUST": "REQUIRED_DOWNSTREAM", "...": "..."},
    "gates_verified": {"TRUST_ROOT": false, "GENERATOR_CODE": false, "SIGNATURE": true, "TRUST": false, "SCAN": false, "...": "..."},
    "downstream_gates_required": ["BINARY_HASHES", "BUILD_FETCH", "D41_VERDICT", "SCAN", "TRUST", "TRUST_BINDING"]
  },
  "template_identity": "<identidade do conjunto de templates aprovado>",
  "artifacts": [
    {"path": "pipeline/melange/<pacote>.yaml", "kind": "melange_recipe", "sha256": "...", "bytes": 0, "content": "..."},
    {"path": "pipeline/release/nodejs24/v24.22.3/PINS", "kind": "release_pins", "sha256": "...", "bytes": 0, "content": "..."}
  ],
  "release_lock": {"trust_commit": "...", "lock_sha256": "...", "...": "..."},
  "provenance_report": {
    "trust_root": {"trust_commit": "...", "binding": "CALLER_ASSERTED", "origins_sha256": "...", "keys_pinned_sha256": "...", "key_fingerprints": ["..."], "verifier": {"path": "...", "sha256": "..."}, "templates": {"...": "..."}},
    "signature_verifier": {"path": "...", "sha256": "...", "gnupg_versions": "...", "signer": "..."},
    "signature_receipt_sha256": "...",
    "hash_sources": {"tarball_sha256": "...", "binary_sha256": "...", "manifest_sha256": "..."},
    "acquisition": {"<url>": {"status": "NOT_OBSERVED"}},
    "gates": {"...": "..."},
    "provenance_sha256": "..."
  },
  "pins_verification": {"passed": true, "code": "PASS", "output": "...\nRESULT PASS"}
}
```

**O conjunto de gates é fixo: 19 nomes, sempre os mesmos, em `ELIGIBLE`, `HOLD` ou `REFUSED`.** Só os estados mudam. Os testes `test_the_v3_contract_carries_exactly_the_documented_gates` fixam o conjunto no contrato da nodejs24 e no da nodejs22.

| Gate | Classe | Estado numa liberação `ELIGIBLE` |
|---|---|---|
| `TRUST_ROOT`, `GENERATOR_CODE` | elegibilidade, declarados | `DECLARED` (`gates_verified` falso). O vínculo com a base protegida é do wrapper da #218 (`TRUST_BINDING`) |
| `CANDIDATE_TREE`, `ORIGIN_URLS`, `ARCHITECTURES`, `DEPENDENCIES`, `SIGNATURE`, `CHECKSUMS`, `TEMPLATES`, `PINS_CHECK`, `D41_EVIDENCE`, `D46_NON_REGRESSION` | elegibilidade, verificados | `PASS` |
| `ACQUISITION_PATH` | informativo, fora da elegibilidade | `NOT_OBSERVED`, ou `RECORDED_BY_COLLECTOR` quando o coletor registrou a aquisição. O consumidor do #273 aceita só `NOT_OBSERVED` (decisão do recibo 7172092570), e o gate nunca conta como aprovado |
| `BINARY_HASHES`, `BUILD_FETCH`, `D41_VERDICT`, `SCAN`, `TRUST`, `TRUST_BINDING` | a jusante | `REQUIRED_DOWNSTREAM`, também em `downstream_gates_required` |

`gates_verified` só é verdadeiro para `PASS`.

### 5.2 Garantias e obrigações na interface com a #218

1. **Sem `ELIGIBLE`, sem PR.** `artifacts` vem vazio, `release_lock` e `provenance_report` vêm `null`, e `eligibility.reason_code` diz o motivo. `HOLD` exige evidência ou revisão; `REFUSED` é recusa.
2. **Allowlist mecânica (D19-R1).** Os caminhos de `artifacts[].path` são só a receita Melange da unidade e o `PINS` da versão, mais as configurações Apko da unidade quando `route_active`. Nunca há workflow, IAM, Terraform, política, template, chave ou `origins.json`.
3. **Fronteira de autoridade (coordenação, 7123193620, §3).** O gerador não tem autoridade de emissão: `trust_binding` é sempre `CALLER_ASSERTED`. **Só a saída do wrapper do consumidor (OP 2, corte 2 da #218) conta como elegibilidade mecânica.** O wrapper:
   - vincula `trust_commit`, a base do PR e o SHA vigente da `develop` lido pela API no momento. Não basta o commit ser ancestral do head, porque isso permitiria escolher uma revisão antiga;
   - executa o gerador a partir de um checkout da `develop` nesse SHA, com código, Git e PATH de confiança, e traz a árvore do PR como **dados**, em diretório separado, sem executar nada dela (`candidate_root`);
   - não importa módulos internos do gerador.

   Um candidato que altera o gerador cai em `STRUCTURAL_CHANGE_REVIEW_REQUIRED`, e o gate `GENERATOR_CODE` mostra se o código que rodou é o do commit, mas só a execução a partir do commit protegido garante as recusas;
   - o verificador da #218 compara `artifacts[].sha256` com os blobs do PR, cujo diff é exatamente `artifacts[].path`. O `release_lock` não é arquivo do PR: o `lock_sha256` se confere regenerando o contrato a partir do commit protegido (P3-8). Os dois são determinísticos entre ambientes. O `provenance_report` também registra as versões do GnuPG que verificaram a assinatura (`signature_verifier.gnupg_versions`), então o `provenance_sha256` só se repete no mesmo ambiente e não serve para essa comparação.
4. **ELIGIBLE não é PASS de TRUST, SCAN ou veredito D41**, nem autorização de merge, build ou promoção. Esses gates continuam em `downstream_gates_required` até o build e a publicação os executarem. Merge e promoção seguem a #218, a #219 e a #179.
5. **Evidências D41/D46** (`pipeline/release/<unidade>/coverage/`) não entram na classe "atualização de versão" da #218. Entram por classe própria (`coverage_evidence`, coordenação 7123193620, §3 e §6).

### 5.3 Mudanças desde a v2 (decisão 7158208433)

O contrato `factory-recipe-generator-d19-v3`, com `schema_version` 3, vale também para `release_lock` e `provenance_report`. O consumidor (#273) aceita só a v3.

- **Removido:** `release_lock.signature_sha256`. A assinatura muda de bytes sem mudar o signatário (Ed25519 S+L), e o lock só fixa o que é determinístico.
- **Renomeado:** `provenance_report.signature_sha256` passou a `signature_receipt_sha256`.
- **Acrescentado:**
  - `trust_binding` (`CALLER_ASSERTED`) e `trust_root.binding`;
  - o estado `DECLARED` (`TRUST_ROOT` e `GENERATOR_CODE`);
  - os gates `GENERATOR_CODE` e `TRUST_BINDING` (este, em `downstream_gates_required`).
- **Ligação D41 por hash** (7151443314, 7151527210 §3): a avaliação pode ter sujeitos de outras versões. Por arquitetura, exatamente um sujeito precisa ter o `node_sha256` do `bin/node` do `PINS` candidato, e a `version` dele, quando existir, é a do candidato.
- **Recusas novas:**
  - `schema_version` da evidência D46 que não é o inteiro 2 (`2.0`, `true`, `"2"`);
  - epoch fora de 0 a 99 ou booleano;
  - assinatura criada mais de 300 s no futuro (o tempo vem do próprio GnuPG, `gpg --list-packets`; não há parser próprio).
- **HOLD em vez de recusa:** `gpg` ou `gpgv` presentes, mas que não iniciam (biblioteca ausente), dão `SIGNATURE_VERIFIER_UNAVAILABLE`.
- **Comparações:**
  - os scripts e o README do diretório da release (`derive-binary-hash.sh`, `check-recipe-pins.sh`, `README.md`) alterados, acrescentados ou removidos pelo candidato são mudança estrutural (HOLD);
  - no código em execução, todo arquivo de `__pycache__` precisa ser um `.pyc` do interpretador cujo código é igual ao do fonte confiável compilado; um arquivo `.py` a mais também diverge.
- **CLI:** `--format yaml` em HOLD não imprime receita, só a elegibilidade.

Mudanças da reserva única dos P3 (7178406469, PR B). O contrato continua `factory-recipe-generator-d19-v3`, sem campo novo:
- **Conjunto de gates:** documentado no §5.1 e fixado em teste, com `ACQUISITION_PATH`.
- **CLI:** em HOLD, `--format lock-json` e `--format provenance-json` também imprimem só a elegibilidade e saem com 1. Nenhum formato imprime receita, lock ou proveniência de uma liberação em HOLD.

Mudanças da reserva do produtor (7270287992). O contrato continua `factory-recipe-generator-d19-v3`, sem campo novo:
- **`PINS`.** O comentário não afirma mais a data "2026-11-10" nem "security release". Esse texto era fixo e falso para qualquer versão que não a 24.22.3, e nenhuma entrada do gerador prova data nem rótulo de segurança. As linhas de dados não mudam. O `PINS` histórico da 24.22.3 difere do gerado só nas duas primeiras linhas de comentário, como o da 22.23.5 já diferia.
- **`--acquisitions FILE`.** Recebe uma lista JSON de registros (`requested_url`, `observed_urls`, `received_sha256`, `collector`), conferidos de novo pelo passo 10 contra os digests verificados e a política de URLs.
  - Com os registros de todos os URLs de artefato (manifesto, assinatura e tarballs), `ACQUISITION_PATH` vale `RECORDED_BY_COLLECTOR`.
  - Com um registro parcial ou sem a opção, vale `NOT_OBSERVED`.
  - Um arquivo que não é lista dá `MALFORMED_INPUT`, e um campo desconhecido dá `UNKNOWN_FIELD`.
  - No caminho mecânico, o contrato segue `NOT_OBSERVED` até o consumidor do #273 aceitar `RECORDED_BY_COLLECTOR` (condição de integração da reserva).
- **`crypto.verify_manifest_signature(latest=True)`.** Roda o `verify-release.sh` do commit de confiança no próprio modo `--latest`, sem `PINS`, para o produtor descobrir o signatário entre as chaves fixadas. O caminho do gerador não muda.
- **Bit de execução:** o modo de cada script do diretório da release (`100755` ou `100644`), lido do commit de confiança, é comparado com o candidato. Num script auxiliar ou no README, a diferença é `STRUCTURAL_CHANGE_REVIEW_REQUIRED` (HOLD). No `verify-release.sh`, é `TRUST_ANCHOR_CHANGED_BY_CANDIDATE` (REFUSED).
- **Código em execução:** além do `.py` e do `__pycache__`, entra todo arquivo do pacote com sufixo que o interpretador carrega: `.pyc` fora do `__pycache__` e módulos de extensão (`.so`, `.abi3.so`, `.pyd`), que o import prefere a um `.py` de mesmo nome. Um a mais ou diferente do commit de confiança dá `GENERATOR_CODE_NOT_FROM_TRUST` (HOLD).
