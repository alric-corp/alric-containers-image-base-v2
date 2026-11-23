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

---

## 2. Arquitetura do Gerador Determinístico (`pipeline/recipe_generator/`)

O módulo `pipeline/recipe_generator/` é independente, escrito em Python `>= 3.12` usando apenas a biblioteca padrão (sem I/O de rede, sem chamadas AWS, sem execução de código remoto), estruturado em seis componentes:

- `origins.json`: política fixada de origens autorizadas, mapeamento de arquiteturas (`amd64` → `x86_64` / `x64`; `arm64` → `aarch64` / `arm64`), templates de URLs HTTPS, exigência de assinatura e cobertura, e dependências autorizadas por unidade.
- `models.py`: modelos imutáveis (`CanonicalReleaseDefinition`, `ArchitectureArtifact`, `SignatureEvidence`, `PinnedKeyAnchor`, `AuthorizedDependencies`, `ApprovedTemplate`, `OriginIdentity`, `CoverageMetadata`, `GateEnforcementPolicy`, `ReleaseLock`, `ProvenanceReport`, `EligibilityResult`, `GenerationResult`) com validação estrita de esquema.
- `crypto.py`: verificador criptográfico OpenPGP v4 offline (RFC 4880 / RFC 9580, RSA PKCS#1 v1.5 e Ed25519 RFC 8032) que valida o hash SHA-256 de cada arquivo `.asc` em `keys/PINNED`, a impressão digital v4 da chave primária, as autocertificações de identidade, a ausência de assinatura de revogação (`0x20`) e a assinatura destacada sobre `SHASUMS256.txt`, recusando assinaturas maleáveis (`s >= L` ou `m >= n`).
- `pins_checker.py`: verificador determinístico (`verify_recipe_pins`) equivalente a `check-recipe-pins.sh`, executado automaticamente sobre o YAML renderizado antes de qualquer emissão.
- `renderer.py`: motor de validação de gates e renderização determinística (`generate_recipe` e `evaluate_release`).
- `resolver.py` e `cli.py`: resolvedor de evidências capturadas (`resolve_node_release_from_evidence`) e contrato de integração (`prepare_mechanical_pr_contract`).

### 2.1 Fluxo de Validação e Geração

```mermaid
flowchart TD
    A["CanonicalReleaseDefinition + Evidências Capturadas"] --> B["Validação Estrita de Esquema e Bloqueio de Payload IA / Shell"]
    B --> C["Verificação de Política de Gates (TRUST, SCAN, D41, D46)"]
    C --> D["Validação de Arquiteturas Obrigatórias (amd64 + arm64)"]
    D --> E["Validação de URLs HTTPS e Cadeia de Redirecionamentos"]
    E --> F["Validação de Dependências Autorizadas"]
    F --> G["Verificação Criptográfica OpenPGP contra keys/PINNED"]
    G --> H["Conferência de Checksums contra Manifesto Assinado"]
    H --> I["Validação de Cobertura D41 e Não Regressão D46"]
    I --> J["Cálculo da Identidade Criptográfica do Template"]
    J --> K["Renderização Determinística Melange + Apko + Verificação PINS"]
    K --> L["Emissão: YAML + ReleaseLock + ProvenanceReport + EligibilityResult"]
```

---

## 3. Controles de Segurança e Comportamento Fail-Closed

| Regra de Segurança | Mecanismo Implementado | Código e Estado em Violação |
|---|---|---|
| Proibição de YAML/shell arbitrário ou payload de IA | `_check_fields` e `FORBIDDEN_UNTRUSTED_KEYS` / `FORBIDDEN_EVIDENCE_ORIGINS` recusam campos desconhecidos, marcadores de IA (`ai_generated`, `llm_output`, `raw_yaml`, `raw_shell`) e `evidence_origin` não oficial. | `UNKNOWN_FIELD` / `UNTRUSTED_AI_INPUT` (`REFUSED`) |
| Proibição de bypass de TRUST, SCAN, D41 ou D46 | `GateEnforcementPolicy` exige que todos os quatro flags estejam ativos. | `GATE_BYPASS_REFUSED` (`REFUSED`) |
| URLs fora das origens autorizadas | `_validate_https_url` exige esquema `https`, host exato em `allowed_hosts` (`nodejs.org`), ausência de credenciais, porta, query, fragmento ou path traversal, e igualdade com o padrão oficial glibc `.tar.xz`. | `UNAUTHORIZED_URL` (`REFUSED`) |
| Redirecionamento para destino não autorizado | `_validate_redirect_chain` valida cada salto de `redirect_chain` contra os hosts HTTPS autorizados, o prefixo `/dist/v` e a URL canônica final. | `UNAUTHORIZED_REDIRECT` (`REFUSED`) |
| Arquitetura obrigatória ausente (`amd64` ou `arm64`) | Conferência de `required_architectures` na definição e no `SHASUMS256.txt` assinado. | `MISSING_ARCHITECTURE_HOLD` (`HOLD`, `refused=True`) |
| Assinatura obrigatória ausente ou não comprovável | Conferência da presença de `manifest_content`, `signature_content`, `signer_fingerprint` e `pinned_keys`. | `SIGNATURE_UNPROVABLE_HOLD` (`HOLD`, `refused=True`) |
| Assinatura criptográfica inválida ou chave adulterada | `validate_pinned_keyring_and_signature` valida SHA-256 dos `.asc`, fingerprint v4, autocertificação e assinatura RSA/Ed25519 sobre o manifesto. | `INVALID_SIGNATURE` / `INVALID_KEY_ANCHOR` (`REFUSED`) |
| Divergência de checksum | Comparação exata entre `tarball_sha256` da definição e a linha correspondente do `SHASUMS256.txt` assinado, mais validação SHA-256 de `binary_sha256`. | `CHECKSUM_MISMATCH` / `INVALID_CHECKSUM` (`REFUSED`) |
| Dependências não previstas | Comparação exata de `provides`, `runtime`, `build_packages`, `repositories`, `keyring` e `apko_dev_extra_packages` contra `origins.json`. | `UNAUTHORIZED_DEPENDENCY` (`REFUSED`) |
| Mudança de template | `ApprovedTemplate.template_identity` calcula o SHA-256 sobre o JSON canônico de `(template_id, template_version, melange_template_sha256, apko_run_template_sha256, apko_dev_template_sha256)`. Divergência entre conteúdo e hash declarado é recusada. | Nova `template_identity` / `TEMPLATE_HASH_MISMATCH` (`REFUSED`) |
| Ausência ou divergência de avaliação de cobertura (D41) | Exige `assessment_present=True`, `assessment_sha256` válido, `scope == "official-node-embedded"`, `subject_hashes` idênticos aos `binary_sha256` de `amd64` e `arm64`, e inventário de componentes embutidos inalterado em relação ao baseline (D41.2). | `COVERAGE_REQUIRED_HOLD` (`HOLD`, `refused=True`) |
| Regressão de CVE em relação ao pacote em uso (D46) | Recusa com `HOLD` se qualquer CVE presente em `baseline_fixed_cves` estiver ausente de `candidate_fixed_cves` ou listado em `unfixed_known_cves`. | `CVE_REGRESSION_D46_HOLD` (`HOLD`, `refused=True`) |

---

## 4. Independência em Relação à Regra das 72 Horas (D21)

A D21 registra uma janela de 72 horas antes da troca de origem quando o fornecedor corrige uma CVE CRITICAL ou HIGH e o Wolfi ainda não publicou a correção. Conforme diretriz do Owner:

1. **A D21 não foi alterada.**
2. **O gerador funciona de forma totalmente independente dessa janela temporal** (`d21_window_independent: true` no `ProvenanceReport` e no contrato da #218): ele não lê relógio nem decide se as 72 horas transcorreram.
3. A decisão de manter a unidade em prontidão (`route_active=False`, atualizando apenas a receita Melange e o `PINS` da rota) ou de ativar a rota nas configurações Apko (`route_active=True`) permanece com o seletor (#216) e com a política da Factory. Quando a política futura autorizar remediação imediata baseada em evidências e todos os gates passarem, o mesmo gerador atende à transição sem nenhuma mudança de código.

---

## 5. Contrato de Interface Proposto para a #218 e a #179

Para viabilizar o fluxo contínuo:

`detectar correção (#215) → resolver release (#255) → gerar receita (#255) → abrir PR mecânico (#218) → executar CI → integrar (#218) → iniciar build (#179)`

o módulo expõe a função `prepare_mechanical_pr_contract(definition)` e a CLI `python -m pipeline.recipe_generator.cli --unit <unidade> --format contract-json`.

### 5.1 Estrutura do Payload `factory-recipe-generator-d19-v1`

```json
{
  "schema_version": 1,
  "contract": "factory-recipe-generator-d19-v1",
  "generator_version": "1.0.0",
  "family": "nodejs",
  "unit": "nodejs24",
  "upstream_version": "24.22.3",
  "d21_window_independent": true,
  "eligibility": {
    "detail": "Release nodejs24 v24.22.3 verified against pinned trust anchors and D41/D46 gates.",
    "eligible": true,
    "gates_verified": {
      "ARCHITECTURES": true,
      "CHECKSUMS": true,
      "D41_COVERAGE": true,
      "D46_NON_REGRESSION": true,
      "DEPENDENCIES": true,
      "ORIGIN_URLS": true,
      "PINS_CHECK": true,
      "SCAN": true,
      "SIGNATURE": true,
      "TRUST": true
    },
    "hold_required": false,
    "reason_code": "ELIGIBLE",
    "refused": false,
    "status": "ELIGIBLE"
  },
  "template_identity": "4297eb16667c8475a6953096128031650b96510a209412789079025f6eb92684",
  "artifacts": [
    {
      "path": "pipeline/melange/<pacote>.yaml",
      "kind": "melange_recipe",
      "sha256": "48644910ef0c7b59a2e7a55bbffa5270b64b1644a64226f46bcb405eb80988f0",
      "bytes": 3511,
      "content": "..."
    },
    {
      "path": "pipeline/release/nodejs24/v24.22.3/PINS",
      "kind": "release_pins",
      "sha256": "...",
      "bytes": 713,
      "content": "..."
    }
  ],
  "release_lock": { "...": "lock imutável com lock_sha256" },
  "provenance_report": { "...": "relatório auditável com provenance_sha256" },
  "pins_verification": {
    "passed": true,
    "code": "PASS",
    "output": "...\nRESULT PASS"
  }
}
```

### 5.2 Garantias para o Verificador de Elegibilidade da #218

1. **Quando `eligibility.status != "ELIGIBLE"`:** a lista `artifacts` é vazia (`[]`), `release_lock` é `null` e nenhum PR mecânico deve ser aberto; se `hold_required` for `true`, o fluxo registra `HOLD` e emite alerta.
2. **Allowlist mecânica estrita (D19-R1):** os caminhos retornados em `artifacts[].path` restringem-se exclusivamente à receita Melange da unidade, ao arquivo `PINS` da versão (e às receitas Apko da unidade apenas quando `route_active=True`). Nenhum arquivo de workflow, IAM, Terraform, política, contrato ou âncora de confiança (`keys/PINNED`, `keys/*.asc`, `origins.json`) é incluído.
3. **Verificação independente no PR (#218):** o classificador de elegibilidade da #218, rodando a partir do código da `develop`, pode reexecutar `generate_recipe` sobre as evidências do PR e comparar o `yaml_sha256` e o `lock_sha256` com os blobs do PR, garantindo que o YAML do PR foi produzido deterministicamente pelo template aprovado da `develop`.
