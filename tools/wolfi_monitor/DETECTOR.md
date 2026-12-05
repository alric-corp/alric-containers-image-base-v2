# Detecção diária do self-healing (D21, D21-R1, #215): captura, manifesto e formato de saída

A ferramenta responde, por unidade stable do catálogo e só lendo, uma pergunta: o que a política da D21 recomendaria hoje? Ela **recomenda e entrega os dados**; quem aplica a política e decide troca de origem é o consumidor (o seletor, #216, e o resumo diário, #220). Não dispara nada, não usa AWS e não escreve fora dos próprios arquivos de saída.

Há dois módulos, que se encadeiam por um arquivo (`manifesto.json`):

| Módulo | Rede | O que faz |
| --- | --- | --- |
| `python -m tools.wolfi_monitor.captura` | só GET, hosts fixos | lê as fontes oficiais, guarda cada corpo com URL, instantes e SHA-256, e monta o manifesto |
| `python -m tools.wolfi_monitor.detecta_diaria` | nenhuma | lê o manifesto (conferindo o SHA-256 de cada arquivo) e grava `deteccao.json` e `deteccao.md` |

Python 3.12 ou mais novo; a detecção precisa do pacote `distroless_factory` instalado (o classificador e o comparador de versões APK do #111 e o catálogo).

## 1. Captura (`captura.py`)

```text
python -m tools.wolfi_monitor.captura --estavel estavel.json --saida <pasta nova> \
    [--raiz <raiz do repositório>] [--chave <chave pública>] [--monitor relatorio.json] [--historico historico.json]
```

Fontes, todas oficiais (nada de terceiros: sem NVD, sem agregador, sem outro banco de scanner):

| Fonte | Host | Verificação |
| --- | --- | --- |
| secdb do Wolfi (`security.json`) | `packages.wolfi.dev` | TLS ao host; o hash fica registrado |
| `APKINDEX.tar.gz` das duas arquiteturas | `packages.wolfi.dev` | **assinatura conferida com a chave pública fixada no repositório** (`pipeline/melange/keys/wolfi-signing.rsa.pub`); índice que não confere para tudo, sem manifesto |
| chave que o canal serve | `packages.wolfi.dev` | só comparada com a fixada (`IGUAL` ou `DIFERENTE` em `captura.json`), nunca preferida a ela |
| registros CVE (CVE JSON 5) | `cveawg.mitre.org` (cve.org) | um por id CVE que a detecção lê; falha vira falha registrada |
| avisos GHSA (OSV), só para a CVE que cada um nomeia | `github.com` (só o feed Atom de `github/advisory-database`), `raw.githubusercontent.com` (o arquivo de cada aviso) | todos no **mesmo commit**, o que o feed Atom nomeia como cabeça de `main`; nunca a API REST, sem token; seção 1.1 |
| Node.js | `nodejs.org`, `raw.githubusercontent.com` (agenda do projeto `nodejs/Release`) | TLS ao host do fornecedor |
| Go | `go.dev` | idem |
| .NET | `builds.dotnet.microsoft.com` | idem |
| Python | `www.python.org`, `peps.python.org` | idem |
| Eclipse Temurin | `api.adoptium.net` | idem |

Nenhum documento de fornecedor lido aqui é assinado pelo seu publicador; a autenticidade é TLS ao host do fornecedor, e o manifesto diz isso ao guardar URL e hash. Só as famílias das unidades da entrada são lidas.

Restrições do coletor: só `GET`, só `https`, só os hosts de `captura.HOSTS` (cada destino de redirecionamento é conferido contra a mesma lista), sem credencial, cookie, proxy nem `Authorization`, corpo limitado a 64 MiB, cada corpo criado de forma exclusiva em `files/`. Em `github.com` só o caminho do feed Atom do banco de avisos é admitido (`captura.SO_ESTES_CAMINHOS`), sem query.

### 1.1 Avisos GHSA (`alias_ghsa.py`, #215)

O secdb do Wolfi lista uma correção sob cada id da falha (`2.44-r30: [CVE-2026-124024, GHSA-357v-hpjh-7cmw]`). Um GHSA não tem registro CVE, então cada um era um segundo achado, `INDETERMINADO`, de uma falha que a CVE já classificava (676 no run `47261307224/a1`). A captura lê o registro do próprio GitHub, que diz qual CVE o aviso é:

- o arquivo `advisories/{unreviewed|github-reviewed}/AAAA/MM/<GHSA>/<GHSA>.json` do repositório `github/advisory-database`, por `raw.githubusercontent.com`, no commit que o feed Atom público (`github.com/github/advisory-database/commits/main.atom`) nomeia como cabeça de `main`. Todos os arquivos de uma captura são do mesmo commit, e o arquivo pode ser lido de novo byte a byte;
- o ano e o mês do caminho são os da publicação do aviso, que o id não traz. Eles vêm do `datePublished` das CVEs da **mesma chave** do achado (membro, arquitetura, pacote, versão instalada, versão corrigida e classe), e do mês seguinte, primeiro em `unreviewed` e depois em `github-reviewed`. As CVEs **só localizam** o arquivo: a CVE é o `aliases` do próprio registro, nunca a coocorrência (o método da D46, #359);
- um GHSA sem CVE da mesma chave não é pedido (não há o que unir); um GHSA cujos pedidos deram todos 404 fica `nao_localizado`; outra falha é falha de captura (código 11); sem o commit do feed, nenhum arquivo é lido;
- o feed e os arquivos do banco de avisos só valem lidos da própria URL pedida: um redirecionamento, mesmo para um host admitido, é recusado (`host_not_allowed`), para que os bytes guardados sob a URL sejam os que ela serviu. Um registro CVE ilegível (por exemplo, `cveMetadata` que não é objeto) não localiza nada e não interrompe a captura.

### Entradas

`--estavel` é o que a captura **não** lê: os SBOMs e os relatórios do Trivy das releases stable. Esquema 1:

```json
{"esquema": 1, "trivy_versao": "0.76.2",
 "unidades": [{"unidade": "java21", "release": "r<run>-a<n>",
               "membros": [{"membro": "java21", "digest": "sha256:<64 hex>", "tag": "<BuildTag da release>",
                            "plataformas": {"x86_64": {"sbom": {"arquivo": "...", "sha256": "..."},
                                                       "trivy": {"arquivo": "...", "sha256": "..."}},
                                            "aarch64": {"sbom": {...}, "trivy": {...}}}}]}]}
```

- cada unidade traz exatamente os membros do catálogo, nas duas arquiteturas (a detecção recusa o que falta, repete ou é de outra unidade: nunca lê isso como "sem achado");
- `sbom` é o `sbom-<arquitetura>.spdx.json` que o build da release publicou (artifact `sbom-and-build-inputs-<tentativa>` do run da release, ou o attestation da imagem, que exige a role e não faz parte desta entrega);
- `trivy` é o relatório do Trivy **0.76.2** sobre esse SBOM, com o banco do dia (`trivy sbom --format json --output <arquivo> <sbom>`, relatório com `ArtifactType` `spdx`; a forma dos relatórios reais da #209 e do #124; um achado sem `FixedVersion` é aceito e vira `REGISTRAR`). O detector recusa versão diferente e relatório com mais de 24 horas.

`--monitor` é o `relatorio.json` do monitor do #30 (menos de 24 horas) e `--historico` um JSON `{origem: instante UTC do commit que removeu a receita}`: são entradas do trabalho do monitor, não são capturadas aqui. Sem o relatório do monitor o estado das receitas da unidade é `INDETERMINADO`.

### 1.2 Componentes npm embutidos num APK (`embutidos.py`, #215, recorte (a))

Um achado de linguagem (`lang-pkgs`) com dono pelo SBOM (`PELO_SBOM`) recebe a versão do APK que corrige pelo secdb ou pela identidade de versão (`correcoes_do_dono`). Quando nenhum dos dois se aplica, o achado ficava `SEM_PROVA` e a ação `INDETERMINADO`, mesmo quando o próprio canal já respondia. Para um componente npm (`pkg:npm/...`) com **um** APK dono, a captura lê os dois APKs que respondem:

- o APK **instalado** (nome e versão do SBOM), que localiza o componente: cada `package.json` logo abaixo de `node_modules/<nome>/` (ou `node_modules/@escopo/<nome>/`) cujo `name` e `version` são o pacote e a versão instalada do achado. Esses caminhos são o componente; uma cópia do mesmo nome em outra versão é outro componente;
- o APK **mais novo** do mesmo nome no `APKINDEX` assinado da arquitetura (ordem de versões do APK, #111), que dá a versão em cada um desses caminhos. Quando o instalado já é o mais novo, só ele é lido.

O pedido é `detecta_diaria.pedidos_de_apk`, sobre as mesmas entradas do detector, então captura e detecção nunca divergem. O arquivo vai para `files/apk-<arq>-<resumo>.apk`, nomeado por um resumo do nome e da versão (uma versão do Wolfi pode ter caracteres que o rótulo não aceita). Uma falha de GET fica no manifesto como falha (código 11), e o achado continua `SEM_PROVA`.

O detector vincula cada APK ao índice assinado **antes** de ler qualquer coisa dele: o SHA-1 do membro gzip de controle é o `C` (`Q1`) do registro daquele nome e versão; o `.PKGINFO` do controle declara esse `pkgname` e esse `pkgver`; e o SHA-256 do membro de dados é o `datahash` desse `.PKGINFO`. Um APK que falha em qualquer elo não é lido.

Decisão (fechada), com a lista `FixedVersion` do scanner e só versões `X.Y.Z`:

- `INSTALAVEL`: em todos os caminhos, o mais novo tem versão igual ou acima de uma corrigida da mesma linha major. O alvo é o APK mais novo, e a ação segue a de um achado instalável (`RELEASE_NOVA` com severidade grave);
- `NAO_INSTALAVEL`: nenhum caminho fica indeterminado, e em algum o mais novo ainda tem a versão instalada, ou uma versão da linha dela igual ou acima dela e abaixo de toda corrigida dessa linha. O scanner marcou a instalada e nomeia a primeira corrigida; as versões entre as duas contam como afetadas. Com dono fora do runtime, a ação é `REGISTRAR`; com dono no runtime, o fornecedor de um componente embutido não é lido aqui, e a ação fica `INDETERMINADO`;
- `SEM_PROVA` em todo outro caso, com o motivo: componente não localizado no instalado, caminho ausente no mais novo, versão fora de `X.Y.Z`, versão numa linha que a lista não nomeia, mais de um APK dono, APK não capturado ou que não se vincula ao índice.

Um componente nunca é casado só pelo nome, e uma correção nunca é presumida de uma versão que o scanner não lista.

### Saídas e código de saída

`<saida>/captura.json` (esquema 1; `--prazo-total`, padrão 900 s: o timeout de socket de cada GET é o menor entre o que resta do prazo e o limite de 60 s por operação, e depois do prazo cada GET é recusado e registrado como `prazo_total`; o prazo não corta uma resposta que chega a conta-gotas dentro do timeout do socket) lista cada GET (`label`, `kind`, `url`, `started_at`, `finished_at`, `outcome`, `status`, `bytes`, `sha256`, `file`), as assinaturas verificadas, o estado da chave servida e o resumo (`falhas_de_fornecedor`, `falhas_de_cve`, `cves_pedidos`, `ghsa_pedidos`, `falhas_de_ghsa`, `ghsa_nao_localizados`, `apks_pedidos`, `falhas_de_apk`). `<saida>/files/` guarda os corpos como vieram. `<saida>/manifesto.json` é o manifesto do detector (seção 2).

Código de saída: `0` tudo lido; `11` manifesto gravado, mas alguma fonte não essencial falhou (um documento de fornecedor, um registro CVE, o feed, um arquivo de aviso GHSA ou um APK dono: o detector mostra cada uma como indeterminada, e o GHSA e o achado embutido ficam como estão); `3` entrada errada ou fonte essencial (secdb, índice, assinatura) não lida: sem manifesto, e `captura.json` fica com o erro e o que foi lido.

## 2. Manifesto do detector (`manifesto.json`, esquema 1)

| Campo | Conteúdo |
| --- | --- |
| `trivy_versao`, `unidades` | como em `--estavel` |
| `secdb` | `{arquivo, sha256, url, obtido_em}`; **`obtido_em` é obrigatório** e a captura tem de estar nas 24 horas anteriores a `--agora` |
| `chave` | `{arquivo, sha256, url}`: a chave fixada |
| `indice` | por arquitetura, `{arquivo, sha256, url, obtido_em}`; a assinatura é conferida com a **chave fixada do repositório** (`--chave-fixada`, padrão `pipeline/melange/keys/wolfi-signing.rsa.pub`), e `chave` tem de ser essa mesma chave: uma chave diferente recusa o manifesto |
| `fonte_indice` | `https://packages.wolfi.dev/os` |
| `fornecedores` | por família, por documento: `{arquivo, sha256, url, obtido_em, formato?}` |
| `registros_cve` | por id CVE: `{arquivo, sha256, url, obtido_em}` ou `{falha, url, obtido_em}`; o instante é obrigatório e tem de estar na janela de 24 horas |
| `advisory_database` | `{arquivo, sha256, url, obtido_em, commit}` do feed Atom, ou `{falha, url, obtido_em}`; o feed capturado tem de nomear `commit`, senão o manifesto é recusado. O commit só fixa os arquivos quando `url` é exatamente a URL Atom contratada; com outra URL nenhum aviso é lido, e cada GHSA fica `INVALIDO` e preservado |
| `registros_ghsa` | por id GHSA: `{arquivo, sha256, url, obtido_em, commit}` ou `{falha, url, obtido_em, tentativas?, localizadores?}` (`falha` `nao_localizado`, `advisory_database_head` ou o resultado do GET); um arquivo de outro commit ou de outra URL que não a do aviso é lido como `INVALIDO`. Ausente num manifesto anterior à junção: nada é unido |
| `apks_dono` | por arquitetura, nome e versão: `{arquivo, sha256, url, obtido_em}` ou `{falha, url, obtido_em}`; o instante tem de estar na janela de 24 horas. Nome e versão fora do formato do canal recusam o manifesto. Um APK que não se vincula ao índice assinado fica como motivo, e o achado continua `SEM_PROVA`. Ausente num manifesto anterior: nenhum componente embutido é lido |
| `monitor`, `historico_receitas` | opcionais, como acima |

Um arquivo cujo SHA-256 diverge, uma captura fora da janela ou um campo ausente recusa o manifesto inteiro (`erro de entrada`, saída 3).

## 3. Saída da detecção (`deteccao.json`)

`esquema` continua **1** e `ferramenta` continua `tools/wolfi_monitor/detecta_diaria`, para o consumidor atual (`resumo_diario.py`) seguir aceitando. A D21-R1 só **acrescentou campos** (`formato_dados` 2), a junção dos GHSA também (`formato_dados` 3: `fontes.registros_ghsa`, `unidos_por_alias` e `alias_cve`), e a leitura dos componentes embutidos também (`formato_dados` **4**: `fontes.apks_dono` e `embutido`; `wolfi` de um achado de linguagem pode passar de `SEM_PROVA` a `INSTALAVEL` ou `NAO_INSTALAVEL`). Os campos antigos mantêm o significado, com uma exceção: `severidade` de um achado é a do feed (Trivy), **informativa**, e a política lê `severidade_politica`.

Topo: `esquema`, `formato_dados`, `ferramenta`, `agora`, `nota`, `fontes` (o que foi lido: `secdb`, `chave`, `apkindex` por arquitetura com `assinatura`, `registros_cve` com `declarados` e `falhas_de_captura`, `registros_ghsa` com `declarados`, `falhas_de_captura`, `commit` e `resolvidos`, `apks_dono` por arquitetura com o `estado` de cada APK, `fornecedores`, `monitor`), `unidades`, `resumo` (unidade para ação).

### Unidade

`unidade`, `release`, `familia`, `linha`, `fornecedor` (estado da linha do fornecedor, suporte, fontes), `acao`, `acoes` (contagem por ação, com precedência `SAIDA`, `ROTA_ALTERNATIVA`, `RELEASE_NOVA`, `INDETERMINADO`, `REGISTRAR`, `NENHUMA`), `achados`, `gatilhos_seletor`, `receitas`, `runtime`, `frescor`, `achados_sem_dono`, `contagem_por_severidade` (do feed), e os campos novos:

- `contagem_por_severidade_oficial`: contagem dos achados pela severidade que a política lê (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INDETERMINADA`);
- `subpacotes`: `{estado, problemas, plataformas}` (um campo `o` do APKINDEX vazio, só com espaço ou tabulação, ausente ou fora do padrão `[A-Za-z0-9][A-Za-z0-9._+-]*`, no registro exato ou em qualquer registro do nome, deixa a plataforma `INDETERMINADO`); por plataforma `{membro, arquitetura, estado, apks_com_origem_diferente, derivados, problemas, mapa}`, onde `mapa` lista cada subpacote com `{pacote, versao, origem, fonte}` (`apkindex`, `apkindex-nome` ou `sbom`). `estado` `INDETERMINADO` (um APK não mapeado, uma origem em conflito) ou `NAO_AVALIADO` faz a unidade sair `INDETERMINADO`: um `NENHUMA` nunca vale com subpacotes não mapeados.
- `unidos_por_alias` (formato 3): cada achado GHSA que saiu de `achados` por ser a mesma falha de um achado CVE: `{id, cve, membro, arquitetura, pacote, instalada, corrigida, classe_trivy, acao_do_ghsa, acao_da_cve, severidade_politica_da_cve, fonte}`, com `fonte` `{url, sha256, obtido_em, commit}` do registro do aviso. Só sai o GHSA cujo registro nomeia **exatamente uma** CVE e cuja CVE é achado de **exatamente a mesma chave** (membro, arquitetura, pacote, instalada, corrigida, classe); o achado da CVE fica como estava e é o que conta, com a severidade oficial do seu registro (D21-R1). `contagem_por_severidade` continua a do feed, como lida; `contagem_por_severidade_oficial`, `achados_sem_dono`, os gatilhos e `acoes` vêm dos achados que ficaram.

### Achado (cada item de `achados`)

Antigos: `membro`, `arquitetura`, `id`, `severidade` (feed), `pacote`, `instalada`, `corrigida`, `classe_trivy`, `classe_cl14`, `lacuna_cl14`, `dono`, `origens_dono`, `motivo_dono`, `correcoes_do_dono`, `classes_do_dono`, `wolfi` (`INSTALAVEL`, `NAO_INSTALAVEL`, `SEM_PROVA`, `NAO_AFETADO`, `SEM_CORRECAO`, `SO_EM_OUTRA_LINHA`), `fornecedor`, `rota_atual`, `acao`.

Novos:

| Campo | Conteúdo |
| --- | --- |
| `severidade_oficial` | `{estado, valor, nivel, provedor, metrica, pontuacao, vetor, motivo, fonte, outras, registro_atualizado_em}`. `estado` `LIDA` (com `valor`), `SEM_METRICA`, `SEM_REGISTRO`, `REJEITADA`, `INVALIDA`, `DIVERGENTE`, `NAO_CVE`, `NAO_CAPTURADA`. `nivel` `CNA` (container da CNA do registro), `CNA_TERCEIRA` (a CNA é uma empresa de inteligência de vulnerabilidades, hoje só a VulnCheck, lista fechada: lida, mas **não** é a avaliação do fornecedor) ou `ADP` (só o container do CISA-ADP, quando a CNA não dá métrica). Os níveis `ADP` e `CNA_TERCEIRA` são lidos e rotulados; **não sustentam troca de origem sozinhos** até a decisão do Owner, e o seletor os recusa pelo `severidade_nivel` do gatilho. `fonte` é `{url, sha256, obtido_em}` do registro lido |
| `severidade_politica` | `valor` quando `LIDA`; senão `INDETERMINADA`. **É o que a política lê.** Severidade desconhecida nunca é "abaixo de HIGH" e nunca sustenta troca de origem |
| `categoria_severidade` | `GRAVE` (CRITICAL ou HIGH), `LEVE` (MEDIUM ou LOW) ou `INDETERMINADA` |
| `via`, `origem_oficial`, `ambigua`, `versoes_do_secdb` | só nos achados que um subpacote recebeu do secdb da origem (`via` `subpacote-origem-secdb`); `ambigua` é a correção em mais de uma linha, com uma já instalada: nunca recebe ação |
| `fornecedor.instante` | `{estado, publicada, fonte, base}`: `PROVADO` (a data de publicação da release do fornecedor que traz a correção, com `fonte` `{documento, url, sha256, obtido_em}`) ou `SEM_PROVA` (a fonte não data a release) |
| `alias_cve` | só nos achados GHSA que **ficaram** (formato 3): `{estado, cve, cves, motivo, fonte}`. `estado` `SEM_CVE` (o registro não nomeia CVE), `CONFLITANTE` (nomeia duas ou mais), `RETIRADO`, `INVALIDO` (outro id, outro commit, outra URL), `NAO_LOCALIZADO`, `FALHA_DE_CAPTURA`, `NAO_CAPTURADO`, `SEM_GEMEO` (a CVE nomeada não é achado da mesma chave) ou `GEMEOS_REPETIDOS` (é mais de um). **Informativo**: o achado mantém severidade, classe e ação de antes |
| `correcao_wolfi` | só quando a correção é instalável: `{pacote, versao, construido_em, fonte}`, o carimbo `t` do registro do pacote corrigido no APKINDEX; `NAO_ENCONTRADA` se nenhum o oferece; `None` sem os índices. Num componente embutido, é o APK mais novo, o único lido: um APK intermediário pode já ter trazido a correção, então `construido_em` é um limite superior |
| `embutido` | só nos achados npm de linguagem com dono pelo SBOM e sem versão pelo secdb ou pela identidade (formato 4, seção 1.2): `{componente, dono, instalado, mais_novo, estado, motivo, caminhos?, alvo?}`. `estado` `INSTALAVEL`, `NAO_INSTALAVEL` ou `SEM_PROVA`; `caminhos` é `[[caminho, versão no mais novo]]`; `alvo` é `[nome, versão]` do APK mais novo, só quando `INSTALAVEL` |

Todo achado do relatório é avaliado (a severidade do feed não escolhe: um achado que o feed dá como LOW e o registro dá como CRITICAL, sem correção, registra a pendência). Ação por achado: com severidade `GRAVE`, a regra de sempre (`RELEASE_NOVA`, `ROTA_ALTERNATIVA`, `REGISTRAR`, `INDETERMINADO`); `LEVE`, `ROTA_ALTERNATIVA` (com a janela), `REGISTRAR` (sem correção em nenhuma origem: "continuar monitorando e registrar a pendência", D21-R1) ou `INDETERMINADO`, nunca pedido de release (o ciclo normal a leva); `INDETERMINADA`: **nunca `NENHUMA`** e nunca `ROTA_ALTERNATIVA`; `RELEASE_NOVA` ou `REGISTRAR` só se o feed disser CRITICAL ou HIGH, e em todo outro caso `INDETERMINADO`. Um registro CVE ilegível ou uma captura que falhou nunca deixa a unidade "sem pendência".

### Gatilho (cada item de `gatilhos_seletor`)

Antigos: `tipo` (`CORRECAO_SO_NO_FORNECEDOR` ou `RECEITA_REMOVIDA`), `achado`, `membro`, `arquitetura` (ou `origem`), `regra`, `inicio_mais_cedo`, `inicio_mais_tarde`, `base`, `agora`, `horas_min`, `horas_max`, `prazo_72h`.

- `regra`: `imediata` para severidade `GRAVE` (e para a remoção de receita), `72h` para `LEVE`. Um achado de severidade indeterminada **não gera gatilho**;
- `prazo_72h`: `VENCIDO`, `NAO_VENCIDO` ou `INDETERMINADO`, sempre dentro do vocabulário que `resumo_diario.py` valida;
- novos: `janela`, `severidade_oficial`, `severidade_nivel` e `severidade_provedor` (o nível e o provedor da severidade que decidiu a regra, para o seletor poder recusar), `instante_estado`, `fonte_do_instante`.

`janela` diz o que está provado do início: `NAO_SE_APLICA` (regra imediata), `INICIADA` (há limite inferior do início), `LIMITE_SUPERIOR` (só um limite superior) ou **`NAO_INICIADA`**: **sem prova** de quando a correção oficial ficou disponível, nenhum instante é inventado (`inicio_*` e `horas_*` ficam `null` e `prazo_72h` fica `INDETERMINADO`). O início de uma janela de 72 horas só existe com a data de publicação da release do fornecedor que traz a correção, lida da fonte oficial; data sem hora é o dia UTC inteiro, e `inicio_mais_cedo` e `inicio_mais_tarde` o delimitam.

### Código de saída da detecção

`0` nada indeterminado; `11` alguma parte de alguma unidade é indeterminada (mesmo sob uma ação mais forte); `3` entrada inválida.

## 4. Limites

- Os instantes dos fornecedores são as datas de publicação das releases (Node, Go, .NET, Python). **O Temurin não tem data oficial da release na API:** o `updated_at` do binário da GA mais nova não prova quando a correção ficou disponível (uma correção de uma release mais velha seria datada pela mais nova), então fica só como `referencia_nao_provada`, o instante é `SEM_PROVA` e a janela de um achado MEDIUM/LOW do Java é `NAO_INICIADA`.
- Um id que não é CVE (GHSA) não tem registro CVE: severidade `INDETERMINADA`. Do banco de avisos do GitHub só se lê o `aliases` de cada aviso, para unir o GHSA à CVE da mesma chave (seção 1.1); a severidade continua vindo só do registro CVE. Um GHSA sem CVE da mesma chave não é localizado, e um aviso publicado fora do mês da CVE e do seguinte fica `NAO_LOCALIZADO`: nos dois casos ele fica como está.
- Uma CNA sem métrica CVSS (por exemplo a do Go) deixa a severidade ao container do CISA-ADP, rotulado `ADP`; sem ele, `INDETERMINADA`.
- Só gerenciador APK; nada afirma cobertura de outro.
- A leitura de componentes embutidos cobre só npm (`package.json`). Um componente de outro ecossistema dentro de um APK (Go, PyPI, Maven) continua `SEM_PROVA` quando o secdb e a identidade não dão versão.
- Os SBOMs e o Trivy das releases stable vêm do build da release; ler os attestations das imagens em ECR exige a role e é uma etapa à parte. O relatório do monitor do #30 e o histórico de remoção de receitas também são entradas, não capturas.
- A cadência diária é do despachante governado (corte 3c-3); esta ferramenta não tem agendamento.
