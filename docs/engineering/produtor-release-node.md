# Produtor de release Node (`pipeline/recipe_generator/release_evidence.py`)

Reserva: #255, coordenação 7270287992 (Claude C / OP 3). Insumo: levantamento da coordenação de 30/11.

## 1. Para que serve

O gerador de receitas (#255, `pipeline/recipe_generator/`) lê da árvore candidata três arquivos: `pipeline/release/<unidade>/v<versão>/{PINS, SHASUMS256.txt, SHASUMS256.txt.sig}`. Nenhum código os produzia. O produtor os produz a partir das fontes oficiais, com a confiança de um commit protegido.

A candidata é sempre tratada como dado. O algoritmo, as chaves, o verificador, os URLs e o formato do `PINS` vêm do código e do commit protegidos.

## 2. Modos

Cada modo imprime uma única linha `RESULT PASS` ou `RESULT FAIL <código>: <motivo>`.

| Modo | Rede | O que faz |
|---|---|---|
| `adquirir OUT --unit U --version X --trust-commit SHA` | só GET, só nos hosts da política (`nodejs.org`) | Usa o coletor do #215 (`tools/wolfi_monitor/fetch.Collector`): só `https`, e início, fim e SHA-256 de cada corpo no `coleta.json`. Cada destino de redirecionamento é conferido **por inteiro**, com query e fragmento, pela regra de salto do gerador, antes que o coletor guarde só a forma pública dele (§3.1). Busca o índice de releases, o `SHASUMS256.txt`, a assinatura e o tarball de cada arquitetura exigida. |
| `montar CAPTURA OUT --unit U --trust-commit SHA` | não | Confere a captura, a assinatura, os tarballs e o `bin/node` de cada arquitetura. Escreve as saídas do §4. |
| `verificar CAPTURA PRODUZIDO --unit U --trust-commit SHA [--escopo tudo\|release] [--json]` | não | Monta de novo em memória e compara os bytes. |

Os URLs vêm dos templates da família no registro do gerador (`origins.json`), lidos do commit de confiança. A versão vem do argumento (`adquirir`) e da captura (`montar` e `verificar`), nunca do código.

**A versão é conferida em todos os modos, antes de montar qualquer URL,** pela regra do próprio gerador (`renderer.check_release_version`, a mesma do passo 3 dele): `x.y.z` canônico, sem zero à esquerda, sem `v`, sem sufixo nem espaço, e da linha maior da unidade (`major` do registro). Por exemplo, a `nodejs22` recusa `24.22.3`, e a `nodejs24` recusa `22.23.5`. A recusa é `version`, e o `adquirir` não faz nenhum GET.

**Escopos do `verificar`:**
- `tudo`: compara a saída do `montar` inteira, nada a mais e nada a menos.
- `release`: `PRODUZIDO` é a **raiz de um checkout candidato**, lida como dado. Só `<release_dir>/v<versão>/` é comparado, com o `release_dir` do registro confiável (por exemplo, `pipeline/release/nodejs24/v24.22.3/`), e a pasta precisa ter exatamente os três arquivos.
  - Cada componente, da raiz até os arquivos, é conferido com `lstat` pelos leitores de candidata do gerador (`resolver.candidate_directory` e `resolver.read_candidate`): um link simbólico em `pipeline`, em `pipeline/release`, na pasta da unidade, na pasta da versão ou num arquivo é recusado (`produced`), mesmo quando aponta para os bytes certos. Nada atrás de um link é lido.
  - Uma subpasta dentro de `v<versão>/` aparece como diferença.
  - A raiz é escolhida pelo chamador confiável (o job), não pela candidata.

**Saída `--json`:** é para o verificador da #218 (Claude A). Uma única linha, com as chaves ordenadas:

```json
{"code":"reproduced","differences":[],"pins_sha256":"…","producao_sha256":"…","producer":{"name":"release_evidence","version":"1"},"result":"PASS","unit":"nodejs24","version":"24.22.3"}
```

- O código de saída é 0 só com `result` `PASS` (`code` `reproduced`).
- Uma diferença dá `code` `differs`, com o arquivo nomeado em `differences`.
- Uma entrada ausente tem código próprio: `capture-missing` ou `produced-missing`.
- As falhas de conferência levam o código do §5.

## 3. Confiança

O commit de confiança é carregado por `load_trust_policy`, o mesmo loader do gerador: os blobs são lidos do armazenamento de objetos do git, sem replace refs. De lá vêm:
- o registro da família e da unidade;
- `keys/PINNED` e as chaves fixadas;
- o `verify-release.sh` da unidade.

A assinatura é conferida pelo próprio `verify-release.sh` (GnuPG e `gpgv`), em duas passagens:
1. **Modo `--latest`**, ainda sem `PINS`. O signatário pode ser qualquer chave primária fixada, e só é descoberto depois que o GnuPG valida a assinatura contra esse conjunto fechado (`crypto.verify_manifest_signature(latest=True)`).
2. **Modo fixado**, sobre o `PINS` gerado, que nomeia esse signatário. Esta passagem confere de novo cada tarball do `PINS` contra o manifesto assinado.

O produtor não analisa OpenPGP.

### 3.1 Percurso de aquisição

O produtor aplica a regra do passo 10 do gerador (`renderer.check_observed_path`): ela começa no URL pedido, cada salto é um URL `https` autorizado sob o prefixo, sem query, fragmento, porta ou credenciais, sem `..`, `%2e` ou `//`, e o último salto é o URL canônico pedido. O prefixo é `/dist/v` para os quatro artefatos. O índice, que não é artefato do gerador, só pode ficar no próprio caminho (`/dist/index.json`).

Essa regra é aplicada em três pontos, para que o produtor nunca entregue um registro que o gerador recuse:
1. **No `adquirir`, a cada redirecionamento, sobre o cabeçalho `Location` como o servidor mandou.**
   - O `http_error_30x` do `urllib` analisa, recompõe, cita e junta o `Location` antes de chamar o `redirect_request`, e nessa passagem um `?` ou `#` vazio some. Por isso o tratador de redirecionamento do próprio produtor, montado sobre o abridor do coletor, confere o cabeçalho antes, para 301, 302, 303, 307 e 308.
   - Exige exatamente um `Location`, absoluto.
   - O texto que o `urllib` entrega depois tem de ser o mesmo que foi conferido (senão `normalized`). Assim, o percurso que o coletor grava é o que o servidor mandou.
   - O coletor não muda, e o host continua conferido por ele também.
   - **Uma recusa nunca leva o URL.** A linha do `RESULT` e o `error` do `coleta.json` dizem só o rótulo, o salto e um motivo fixo: `query-or-fragment`, `credentials-or-port`, `scheme`, `host`, `path-prefix`, `path-traversal`, `unsafe-characters`, `unparseable`, `location-header` ou `normalized`. Uma query assinada ou credenciais de um destino recusado não chegam à captura nem ao log.
2. **No `adquirir`, depois de cada GET,** sobre o percurso inteiro registrado, antes de salvar a captura.
3. **No `montar` e no `verificar`,** sobre o percurso lido do `coleta.json`.

Um redirecionamento só é aceito quando volta ao URL canônico. O `nodejs.org` não redireciona esses URLs, e os controles não tiveram nenhum salto.

## 4. Saídas do `montar`

Todas são determinísticas para uma captura e um commit de confiança.

| Arquivo | Conteúdo |
|---|---|
| `v<versão>/PINS` | Os bytes de `pins_checker.format_pins_text`, a mesma função do gerador, com o signatário descoberto e os SHA-256 conferidos. É o `PINS` que o gerador emite como artefato para a mesma versão. |
| `v<versão>/SHASUMS256.txt` e `.sig` | O manifesto assinado e a assinatura, como foram adquiridos. |
| `acquisitions.json` | Um registro por URL de artefato: manifesto, assinatura e os dois tarballs. Não inclui o índice, que não é artefato do gerador. É a entrada do `--acquisitions` do gerador. |
| `subjects.json` | Arquitetura, máquina ELF e SHA-256 de cada `bin/node`. |
| `PRODUCAO.json` | O que foi produzido e a partir de quê: o SHA-256 do `coleta.json` e os instantes, a entrada do índice (data, `security`, linha LTS, arquivos), o signatário, o verificador e os SHA-256 do manifesto, da assinatura, dos tarballs e dos binários. |

## 5. Recusas (código do `RESULT FAIL`)

- `version`: a versão não é `x.y.z` canônico da linha maior da unidade.
- `capture`: a captura nomeia outra unidade ou release; um rótulo falta ou sobra; um URL difere do da política; o percurso não cumpre a regra do §3.1 (a mensagem é a do gerador); o URL final não é o último salto; um corpo difere do SHA-256 do `coleta.json`; um arquivo é link ou está fora de `files/`.
- `acquisition` (só no `adquirir`): um GET falhou; um redirecionamento foi recusado pela regra do §3.1 (`<rótulo> path hop <n> refused (<motivo>)`, sem o URL); ou o percurso não terminou no URL canônico.
- `produced` e `produced-missing` (só no `verificar`): a saída ou a candidata tem um link simbólico, uma entrada que não é arquivo regular, ou não tem a pasta da versão.
- `index`: a versão não está no índice, ou está duas vezes.
- `manifest`: linha malformada ou repetida.
- `signature`: o verificador recusou. O motivo traz o código dele, por exemplo `bad-signature`, `no-public-key` ou `signer-not-pinned`.
- `tarball`: o tarball não está no manifesto, ou o SHA-256 dele difere do manifesto assinado.
- `binary`: não há exatamente um `bin/node` regular no tarball, o ELF não é de 64 bits little-endian, ou a máquina ELF é de outra arquitetura.
- `trust-…`: o commit de confiança não confere com o registro, por exemplo o verificador com bytes diferentes do registrado.

## 6. Interface com o gerador e com o consumidor (#218)

- **`--acquisitions FILE` do gerador.**
  - Com os 4 registros, o gate `ACQUISITION_PATH` vale `RECORDED_BY_COLLECTOR`. Um registro parcial ou nenhum registro dá `NOT_OBSERVED`. O gate nunca é verificado (`gates_verified` falso).
  - Sem a opção, o contrato é o de antes. No caminho mecânico, ele continua `NOT_OBSERVED` até o consumidor da Claude A aceitar `RECORDED_BY_COLLECTOR`: é a condição de integração da reserva.
- **No job `verify` da #218, condição da Claude A:**
  - o `adquirir` e o `montar` rodam do checkout protegido; os registros nunca vêm da candidata;
  - o `verificar --escopo release --json`, com a raiz do checkout candidato como `PRODUZIDO`, confere os três arquivos da candidata.
- **`coverage_evidence`:** a classe é desenho conjunto com a Claude A, na #218. O produtor entrega os arquivos de release; a evidência D46 segue no `d46_non_regression.py`, cujo `verificar --json` roda do checkout protegido com a candidata só como dado. O encadeamento está em `evidencia-d41-d46-automatica.md` §2.5, item 2.

## 7. Controles com as releases fixadas (30/11/2026)

Sem release nova elegível, a 22.23.5 e a 24.22.3 servem de controle de aquisição e recálculo. **Não são atualização nem promoção.**

| | nodejs22 22.23.5 | nodejs24 24.22.3 |
|---|---|---|
| Captura | `nodejs.org`, 5 corpos | `nodejs.org`, 5 corpos |
| Manifesto e assinatura contra o repositório | idênticos byte a byte | idênticos byte a byte |
| Signatário (`--latest`, depois fixado) | `5BE8A3F6C8A5C01D106C0AD820B1A390B168D356` | o do `PINS` do repositório |
| Linhas de dados do `PINS` contra o repositório | iguais | iguais |
| `PINS` do produtor contra o `PINS` que o gerador renderiza | idênticos (`a1db00dd…`) | idênticos (`a24d88f3…`) |
| `verificar` (escopo `tudo`) | `reproduced` | `reproduced` |
| Inventário por arquitetura contra o `assessment.json` | igual, 21 chaves, nas duas | igual depois de tirar duas chaves vazias |

As duas chaves vazias da 24 são `nghttp3` e `ngtcp2`, já descritas no README da unidade.

**Diferenças legítimas contra o `PINS` do repositório**, só em comentário e numa linha que o gerador não usa:
- **nodejs22:** o comentário e a linha `tarball …-headers.tar.xz` do `PINS` escrito à mão.
- **nodejs24:** as duas primeiras linhas de comentário afirmavam "2026-11-10 … security release", e o gerador não as escreve mais. Para a 24.22.3 elas eram verdadeiras, mas eram um texto fixo, falso para qualquer outra versão. Nenhuma entrada do gerador prova data nem rótulo de segurança.

Por isso o `verificar --escopo release` contra o repositório aponta só o `PINS`.

**Inventário:** o `process.versions` de cada `bin/node` foi medido como o `node_gate` mede, num container sem rede por plataforma (`python:3.15-trixie`, amd64 emulado). A medição fica no pacote da OP 3, não neste código: o produtor não executa o binário.

## 8. O que não cobre

- O inventário (`process.versions`), que exige executar o binário. Em DEV, o `node_gate` o mede na imagem construída.
- As decisões D41 e D46: ficam no `d46_non_regression.py` e no gate.
- O PR, o merge e a promoção.
- O frescor: uma release mais nova é tarefa do seletor e do `node_freshness.py`.
