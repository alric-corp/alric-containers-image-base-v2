# Runbook — monitor do canal público do Wolfi (KI-17, fatias 1 e 1b)

A ferramenta transforma em rotina o cruzamento pontual da KI-13. Ela cruza as listas de retirada anunciadas nas Discussions do Wolfi com os locks `apko.lock.json` das imagens, pelo nome exato do arquivo APK. Além disso, mapeia cada pacote travado para a origem e a receita, para que um 404 de receita, sozinho, nunca vire alarme. A retenção de APKs é a fatia 2, depois da DEC-24, e fica fora daqui.

A fatia 1b acrescenta a regra da receita ausente: pela política do Wolfi, a versão mais nova de um pacote também sai do repositório público quando a receita dele deixa o `wolfi-dev/os`. Para cada pacote travado nessa situação, o relatório traz a cláusula, a data de build e uma data estimada de remoção, marcada como inferência (seção 4.3). Isso não muda veredito, motivo nem código de saída.

Só usa a biblioteca padrão do Python 3.12 ou mais novo. Roda da raiz do repositório, com `python -m tools.wolfi_monitor`, sem instalação. A ferramenta fica fora do pacote instalado `distroless_factory`, e a suíte `tests/` do CI não a executa.

## 1. Comandos

| Comando | Rede | O que faz |
| --- | --- | --- |
| `coletar` | sim, só GET | Lê as fontes públicas e grava uma coleta: `coleta.json` mais um arquivo por corpo |
| `registrar` | não | Registra numa coleta a cópia local de uma fonte lida antes, com a URL, a data e o SHA-256 declarados |
| `montar-locks` | não | Monta o manifesto de locks a partir de registros de artifacts no formato da KI-13 e de arquivos locais |
| `verificar` | não | Cruza, mapeia e grava `relatorio.json`, `relatorio.md` e `entradas.jsonl` |

Execução típica, da raiz do repositório:

```text
python -m tools.wolfi_monitor coletar --saida <coleta> --descobrir --indice --arvore
python -m tools.wolfi_monitor verificar --coleta <coleta> --locks <manifesto de locks> --saida <relatório>
```

Opções de `coletar`:

- `--descobrir` lê a página de Announcements e segue cada aviso cujo título contém "Package Removal Notice";
- `--discussao N` acrescenta um aviso pelo número;
- `--anexo URL` acrescenta uma lista pela URL em `github.com/user-attachments`;
- `--indice` lê o APKINDEX de `x86_64` e de `aarch64` e a chave pública;
- `--arvore` lê o ramo `main` de `wolfi-dev/os` e a árvore raiz desse commit.

Opções de `verificar`:

- `--coleta DIR` é repetível: coletas de janelas diferentes entram juntas, e a ordem dos argumentos não importa (seção 6);
- `--chave ARQ --chave-sha256 HEX` fixa a chave; sem elas, vale a chave do keyring dos locks, a mesma que os builds usaram;
- `--anterior relatorio.json` compara com a execução anterior;
- `--somente-lista URL` restringe o cruzamento a uma ou mais listas;
- `--aviso-conferido N` registra que o operador leu o aviso N e que ele não tem lista a cruzar. É uma declaração manual, gravada no relatório, e não prova a ausência de lista: só vale para um aviso cuja leitura atual teve sucesso;
- `--sem-mapeamento` faz só o cruzamento com as listas.

## 2. Rede: só GET, só estes hosts

`coletar` é o único comando que usa a rede. O código não monta outro método, nenhum outro host é contatado e nenhum redirecionamento sai desta lista. A lista está em `fetch.ALLOWED_HOSTS`:

| Host | Para quê |
| --- | --- |
| `github.com` | página de Announcements, páginas dos avisos e links `user-attachments` |
| `objects.githubusercontent.com` | destino dos redirecionamentos dos anexos |
| `packages.wolfi.dev` | `os/<arch>/APKINDEX.tar.gz` e `os/wolfi-signing.rsa.pub` |
| `api.github.com` | `repos/wolfi-dev/os/branches/main` e `git/trees/<sha>`, sem token |

Restrições do coletor:

- **Nada de credencial:** nenhum token, cookie, proxy do ambiente ou cabeçalho `Authorization`. O opener só tem HTTPS, e cada URL e cada redirecionamento são conferidos antes do GET.
- **Registro de cada GET:** a URL sem query string (os redirecionamentos levam assinatura na query), o início e o fim em UTC, o resultado, o SHA-256 e o tamanho do corpo, e os cabeçalhos `last-modified`, `etag`, `date` e `content-type`.
- **Limite da API:** sem token, a API do GitHub aceita 60 requisições por hora por IP. Uma coleta completa faz duas.

## 3. Entradas

- **Locks:** só de arquivos locais, indicados num manifesto (esquema 1). Cada entrada tem a imagem, a variante, o build (artifact, run, commit, ramo e data), o caminho (arquivo ou membro de um zip local) e o SHA-256 esperado.
  - O SHA-256 esperado (`expected_sha256`) é obrigatório em toda entrada que não seja `missing`, com 64 dígitos hexadecimais minúsculos. Ausente, vazio ou inválido, o manifesto é recusado com saída 3.
  - O manifesto pode vir de `montar-locks`, com os registros de artifacts e o layout `dirs` (`<nome>/apko.lock.json`) ou `zips` (`<id>.zip`).
  - Nenhum artifact é baixado: um lock ausente vira entrada `missing` e deixa o resultado INCONCLUSIVO.
- **Coletas:** as de `coletar` e as cópias declaradas por `registrar`. A cópia declarada fica marcada `declared`, com a data da leitura original como declaração, não como observação desta execução.
- **Conferência ao ler:** antes de qualquer veredito, `verificar` confere cada registro de cada coleta, e qualquer desvio é erro de entrada, com saída 3. A conferência cobre:
  - o tipo da fonte e o método (`GET` ou `declared`);
  - os instantes UTC de cada GET, com `started_at` até `finished_at`;
  - em cada leitura com sucesso, inclusive a página de Announcements e os avisos, a existência do corpo, a posição dele dentro do diretório da coleta (sem `..`, caminho absoluto ou link para fora) e o SHA-256 contra o registro;
  - o SHA-256 de cada lock contra o manifesto.

## 4. Saídas e interpretação

`relatorio.json` traz:

- o veredito: `overall`, `withdrawal` e `mapping`;
- as fontes com as datas e a janela observada (`source_window`);
- as listas com as contagens;
- o cruzamento por imagem e por build (`withdrawal.per_lock`), com os achados e as entradas inconclusivas;
- o mapeamento (`mapping`), com a cláusula da receita ausente em `mapping.rows[].missing_recipe` e a referência fixa da política em `mapping.missing_recipe_rule` (seção 4.3);
- as mudanças desde a execução anterior (`changes`);
- o vínculo de ambiente (`binding`) e o que fica fora da cobertura (`not_covered`).

`entradas.jsonl` tem uma linha por entrada de lock, e o SHA-256 dele vai no relatório. `relatorio.md` é o resumo legível.

| Saída | Veredito | Significado |
| --- | --- | --- |
| 0 | `SEM_ACHADO` | Nenhuma retirada anunciada alcança um APK travado, e todo pacote público tem origem e receita mapeadas |
| 10 | `ACHADO` | Uma lista anunciada contém o nome exato de um APK travado: imagem, build, arquitetura e arquivo vão em `withdrawal.hits` |
| 11 | `INCONCLUSIVO` | Algo impede afirmar ausência de risco; os motivos vão em `withdrawal.reasons`, `mapping.reasons` e `mapping.inconclusive` |
| 2 | — | Erro de uso (argumentos) |
| 3 | — | Erro de entrada: arquivo ausente, SHA-256 divergente ou formato inválido |

Em `coletar`, a saída 11 indica que algum GET falhou; o `coleta.json` diz qual falhou e por quê.

### 4.1 Regra de alarme

- **Achado:** uma retirada anunciada que alcança um APK de um lock. O cruzamento é pelo nome de arquivo exato `{name}-{version}.apk`, com a revisão `-rN` inteira, e vale para todas as arquiteturas, porque a lista não traz arquitetura.
- **Não é achado:** um 404 de receita. Com a origem mapeada para uma receita existente, não há nada a relatar. Sem a origem mapeada, o resultado é INCONCLUSIVO, nunca "sem risco" e nunca "suporte encerrado".

### 4.2 Formas de ausência, que não se confundem

| Forma | Onde aparece | Leitura |
| --- | --- | --- |
| Retirada anunciada | `withdrawal.hits` | Achado |
| Linha da lista sem versão exata (ex.: `nodejs-22.apk`, `zlib-1.3.1.apk`) | `withdrawal.inconclusive` | Inconclusivo para todo nome que seja prefixo, até um hífen, da linha |
| Linha que não é um único token | `lists[].status = partial` | A lista inteira fica parcial e o veredito INCONCLUSIVO |
| Lista vazia, aviso sem lista ou aviso não lido | `withdrawal.reasons` | Inconclusivo; `--aviso-conferido N` registra o aviso lido pelo operador |
| Versão travada fora do índice atual | `index_presence = version_absent` | Retirada já executada, atraso de sincronização ou erro: investigar |
| Pacote fora do índice | `index_presence = name_absent`, `origin_unknown` | Origem não mapeada: inconclusivo |
| Receita renomeada, com vínculo demonstrado | `recipe_state = successor_by_provides` | Sem alarme: um pacote do índice provê `<nome travado>=<versão travada>`, e a origem dele, e só ela, tem receita. O APK travado ainda pode sair pela cláusula da receita ausente (`missing_recipe`, ação `refazer_lock_pelo_sucessor`) |
| Provedor sem vínculo demonstrado (ex.: `npm` travado em `12.0.2-r0`, e `npm-12` provê `npm=12.2.1-r1`) | `recipe_state = successor_unproven`, `providers` | Inconclusivo, sem alarme: o provedor fica como candidato. Vale para provedor só do nome da origem, nome virtual (sem versão), outra versão, provedor sem receita e várias origens. A cláusula da receita ausente vale como em `not_found` (`missing_recipe`) |
| Subpacote (ex.: `openjdk-21-jre` → `openjdk-21.yaml`) | `recipe_state = subpackage` | Sem alarme: a receita é a da origem `o:` |
| Receita da origem ausente, sem sucessor | `recipe_state = not_found` | "Receita não encontrada — investigar"; as candidatas por nome (`<origem>-<N>.yaml`) são listadas, sem valer como prova. O APK travado pode sair pela cláusula do aviso 78666: `missing_recipe` traz a data de build e a remoção estimada (seção 4.3) |
| 404, 429, 5xx, DNS, TLS, timeout ou conexão num GET | `outcome` do registro | Falha da fonte, nunca ausência. Só fica superada por uma leitura com sucesso da mesma fonte demonstrada posterior (seção 6) |
| Falha no GET do ramo `main` | `mapping.tree` com o rótulo do ramo; motivo "árvore de receitas não lida (…, no GET do ramo main)" | Falha da árvore naquela janela: sem o commit, a árvore não é pedida. Uma árvore lida antes não vale como leitura atual; só uma árvore lida depois a supera (seção 6) |
| Leituras da mesma fonte sem ordem demonstrada | `observations[].state = unordered` | Inconclusivo: janelas sobrepostas, ou uma cópia declarada entre leituras que divergem |

### 4.3 Receita ausente: a cláusula do aviso 78666

**A regra.** O [aviso 78666](https://github.com/orgs/wolfi-dev/discussions/78666), de 2026-04-08, reduziu a retenção para seis meses a partir de 2026-06-13 e diz:

> "The latest version of a package will also be removed if the package definition is no longer present in the wolfi-dev/os repository, unless it meets the exception conditions listed above."

As exceções que ele lista são: "a dependency for other packages in Wolfi, a dependency for Chainguard Container images, or has been pulled by a Chainguard customer through their virtual apk repository endpoint within the previous 90 days".

**Os avisos mensais não repetem a cláusula.** Os 15 avisos mensais falam só das versões que não são a mais nova: "non-latest versions of Wolfi APK packages older than 12 months" até junho de 2026, e "older than 6 months" desde julho. A atualização de junho de 2026 (78713) só muda a data. Quem lê só os avisos não vê esse caso antes de ele aparecer numa lista.

**Fontes.** A ferramenta não lê a política: o texto entra como referência fixa em `policy.py`, com a URL, a janela da leitura e o SHA-256 do corpo lido por GET no adendo da sessão H, em 2026-11-04. O relatório repete essa referência em `mapping.missing_recipe_rule`, e os testes conferem cada trecho contra os textos gravados em `tests/fixtures/politica/`.

| Fonte | Trecho | O que sustenta |
| --- | --- | --- |
| Aviso 78666, corpo SHA-256 `b460b318…` | a cláusula acima; "Removals will continue to occur monthly on the second Wednesday of each month." | a regra, as exceções e as datas |
| Avisos mensais (78719 a 78775) | "Were built more than 6 months ago" | a idade é contada do build |
| apk-package(5), campo `t` | "UNIX timestamp when the package was built." | a data de build vem do índice assinado |
| FAQ do Wolfi (`wolfi-dev/.github`, `profile/README.md`, blob `9cb39712…`) | MariaDB 11, receita movida para os pacotes enterprise: "became stale and were removed according to the Wolfi package retention policy (currently 6 months after initial publication)" | a versão mais nova sem receita também sai pela idade |
| Lista de 2026-11-11 (SHA-256 `24ee75e6…`) com o índice de 2026-11-04 | o build mais novo da lista é de 2026-05-12T13:50:58Z; nenhum build posterior está nela | o corte, observado numa única lista |
| Avisos 75618 e 78713 | janeiro de 2026 foi para o dia 21, e junho de 2026 para o dia 17 | a data planejada já mudou |

**O que o relatório mostra, por linha.** Para cada pacote travado cuja origem não tem `<origem>.yaml` na árvore lida, `missing_recipe` traz:

- `build_time`: o `t:` do registro travado no índice verificado, em UTC; sem registro (versão fora do índice) ou com `t:` inválido, fica vazio, com o motivo em `build_time_reason`;
- `version_rule`: `versao_mais_nova` quando nenhum outro build do mesmo nome é mais novo no índice lido, e então vale a cláusula; `versao_anterior` quando há build mais novo, e então vale a regra geral das versões antigas, que não depende da receita. O 78666 não define "latest"; a leitura pelo `t:` é da ferramenta. A data estimada é a mesma nos dois casos porque o modelo **supõe** o mesmo corte para as duas regras; isso não é uma regra expressa do 78666;
- `estimate`, **uma inferência**: a primeira remoção planejada cujo corte alcança o build;
- `certainty`: a remoção é possível, não certa;
- `action`: `escalar_ao_owner` ou, com sucessor demonstrado, `refazer_lock_pelo_sucessor`.

**Como a data é estimada.** As remoções planejadas são a segunda quarta-feira de cada mês, a partir de 2026-07-08, a primeira depois de 2026-06-13. O corte de cada uma fica à mesma distância que a lista de 11/11 mostra entre a data da remoção, às 00:00Z, e o build mais novo dela: 182 dias e 10:09:02. Um build alcança a remoção quando `build <= corte`. O relatório dá a remoção, o corte, a remoção anterior, o corte dela e:

- `days_before_cut`: quantos dias o build é mais velho que o corte da remoção estimada;
- `days_after_previous_cut`: quantos dias ele é mais novo que o corte da remoção anterior, arredondados a duas casas para apresentação; o gatilho de três dias usa os timestamps exatos (seção 10), não esse valor;
- `status`: a data estimada contra a janela da leitura do índice (seção 6).

**O que pode mudar a data.**

- **Para antes:** o build listado mais novo é de 13:50:58Z, e o seguinte do índice, de 14:15:33Z, não está na lista. Esse seguinte só limita o corte por cima **se não for exceção**; sua ausência não prova um limite superior garantido. A estimativa usa o build listado mais novo. Se o Wolfi contar seis meses de calendário, o corte de outras remoções fica no mesmo instante ou até 3 dias depois. O gatilho abaixo de três dias compara `build_time < previous_cut + 72 horas` em UTC, sem arredondamento (seção 10).
- **A data em si:** os avisos 75618 e 78713 adiaram uma semana a remoção de janeiro e a de junho de 2026, depois de publicada a lista.
- **Para depois, ou nunca:** as exceções da política não são verificáveis publicamente. Na lista de 11/11, das 556 últimas construções sem receita até 2026-05-11, por origem e arquitetura, 370 ficaram fora e 43 entraram só em parte.
- A lista publicada confirma o anúncio e a data planejada, não a execução da remoção. Nos 15 avisos mensais lidos, a lista saiu de 15 a 35 dias antes da data planejada; essa observação não garante antecedência futura. Quando ela trouxer o APK travado, o cruzamento da seção 4.1 dá ACHADO, mesmo se o APK ainda estiver no índice. Estas entradas não comprovam a execução nem a data efetiva da remoção.

**A regra escolhida para cada estado.** `missing_recipe` só aparece nos estados em que a origem do APK travado não tem receita na árvore lida. Nos outros, a cláusula não se aplica ou não pode ser determinada, e o estado continua com a leitura da seção 4.2.

| `recipe_state` | Cláusula | Por quê |
| --- | --- | --- |
| `direct`, `subpackage` | não se aplica | a origem tem `<origem>.yaml` na árvore lida |
| `not_found` | aplica; escalar | a origem não tem receita nem sucessor |
| `successor_unproven` | aplica; escalar como `not_found` | nenhum provedor tem vínculo demonstrado com o APK travado, então o candidato não o protege |
| `successor_by_provides` | aplica; encaminhar o lock, sem escalar | o APK travado pode sair; o sucessor demonstrado tem receita e provê o nome. Conferir sua seleção no lock resultante |
| `origin_unknown` | indeterminada | sem origem mapeada, não se sabe qual receita procurar |
| `tree_truncated`, `tree_unavailable` | indeterminada | a árvore lida não prova a ausência da receita |
| `index_unavailable` | indeterminada | sem índice verificado, não há origem nem data de build |

Um subpacote cuja origem não tem receita (ex.: `go-1.25-doc`, origem `go-1.25`) fica em `not_found` e recebe a cláusula como a origem. Uma versão travada fora do índice (`version_absent`) recebe a cláusula sem data de build, e vale também a leitura da seção 4.2.

## 5. Garantias e o que as sustenta

| Garantia | Mecanismo | O que não cobre |
| --- | --- | --- |
| Os testes não acessam a rede | Gancho de auditoria (PEP 578) instalado por `tests/__init__.py`, que levanta erro em conexão, envio e resolução de nome de socket, em `urllib.Request` e em criação de processo; `test_rede` confere o gancho | Código em extensão C que contorne a auditoria (a ferramenta não usa nenhuma) |
| A coleta só faz GET aos hosts declarados | `check_url` antes de cada GET e de cada redirecionamento; opener só com HTTPS e sem proxy, cookie ou autenticação | O que o próprio host serve: o conteúdo vale pelo SHA-256 registrado, não por confiança no host |
| O índice é o publicado pelo Wolfi | Assinatura RSA PKCS#1 v1.5 com SHA-256 (`.SIGN.RSA256.wolfi-signing.rsa.pub`) sobre os bytes depois do primeiro membro gzip, conferida em Python puro contra a chave fixada; o layout e o algoritmo foram reproduzidos com `openssl dgst -sha256 -verify` sobre um índice real | Frescor (a assinatura não tem data: um índice antigo bem assinado passa) e a legitimidade da chave, que é fixada pelo operador ou vem do keyring dos locks |
| O índice é da arquitetura declarada | O campo `A:` de cada registro é comparado com a arquitetura da URL; divergência descarta o índice | — |
| A árvore de receitas é a de um commit | O commit vem de `branches/main`, e a árvore é pedida pelo SHA da árvore desse commit; `truncated: true` torna todo o mapeamento inconclusivo | A árvore só diz se `<origem>.yaml` existe na raiz; não lê o conteúdo da receita |
| As entradas não mudaram desde a coleta | Existência, posição e SHA-256 de cada corpo lido, inclusive página e avisos, e SHA-256 obrigatório de cada lock, conferidos em `verificar` antes do veredito | Um corpo e um registro trocados juntos: a coleta é a referência, e a integridade dela depende de onde fica guardada |
| A leitura usada é a mais recente de cada fonte | `observations.resolve`: a leitura atual é a que começa depois do fim de todas as outras da mesma fonte; sem isso, a fonte fica `unordered`. Na árvore, o GET do ramo `main` que falhou entra como leitura falha da árvore (`report._mapping`) | O relógio da máquina da coleta: os instantes são os que ela mediu |
| A renomeação de uma receita é comprovada | `recipes._providers`: só um `provides` com versão igual à travada, de uma única origem com receita (apk-package(5), *provides*) | Uma renomeação real em que o sucessor já está em outra versão fica inconclusiva |
| A cláusula da receita ausente e a data estimada vêm das fontes publicadas | Referência fixa em `policy.py`, com URL, janela e SHA-256 de cada leitura do adendo; os testes conferem cada trecho contra os textos gravados e as datas planejadas dos 15 avisos mensais contra a regra da segunda quarta-feira; a data de build vem do `t:` do índice assinado | As exceções da política; um corte diferente do de 11/11 em outros meses; uma data de remoção adiada; a execução e a data efetiva da remoção, que estas entradas não comprovam. A lista só confirma o anúncio e a data planejada. A referência não é relida: uma mudança da política depois de 2026-11-04 só entra numa fatia nova |
| A coleta só grava dentro de `--saida` | `fetch.check_label` (um nome só de `[a-z0-9._-]`), criação exclusiva de `files/<rótulo>` sem seguir link, e `files` próprio da coleta; `coleta.json` e as saídas por arquivo temporário e `os.replace` | — |

## 6. Tempo e janelas

- **Instantes da coleta:** cada GET registra o início e o fim. O relatório dá a janela observada, da primeira leitura à última, e separa as datas declaradas das cópias registradas.
- **Várias leituras da mesma fonte:** quando as coletas trazem a mesma fonte mais de uma vez, a ordem temporal decide, nunca a ordem dos `--coleta`. A fonte é a URL da lista ou da página, o número do aviso (o `meta.number` ou, sem ele, o fim da URL), a arquitetura do APKINDEX (sem `meta.arch`, a URL), a URL da chave ou a árvore de `wolfi-dev/os`.
  - Leituras com os mesmos bytes concordam, em qualquer ordem.
  - Fora isso, a leitura atual é a que começa depois do fim de todas as outras. Uma falha só fica superada por um sucesso posterior, e um sucesso nunca esconde uma falha posterior. Janelas que se sobrepõem, ou que só se tocam, não demonstram ordem.
  - A data de uma cópia declarada não é observada. Entre leituras que divergem, ela deixa a ordem sem demonstração.
  - Sem ordem demonstrada, a fonte fica inconclusiva. Para usar só uma janela, o operador passa só as coletas dessa janela.
  - A árvore é lida em dois passos: o ramo `main` dá o commit, e só então a árvore desse commit é pedida. Por isso, um GET do ramo que falha conta como leitura falha da árvore naquela janela, com as mesmas regras de ordem: uma árvore lida antes não a esconde, e só uma árvore lida depois a supera. Uma leitura do ramo com sucesso, sozinha, não é leitura da árvore. Uma coleta feita sem `--arvore` não tentou ler a árvore e não muda a fonte.
  - As leituras anteriores ficam em `observations`, como histórico, e não provam leitura atual. Numa lista, o que só um conteúdo anterior alcança vira entrada inconclusiva, nunca achado.
- **Fontes lidas em momentos diferentes:** o índice, a árvore e as listas vêm de instantes distintos, e uma publicação legítima do Wolfi pode cair entre duas leituras. Por exemplo, uma receita renomeada depois da leitura do índice e antes da árvore aparece como `not_found`.
- **Confirmação antes de escalar:** um estado inconclusivo só se escala depois de se repetir numa coleta posterior. Com `--anterior`, cada inconclusivo traz `first_seen`, e `repeated: true` quando já existia na execução anterior. `repeated: true` não prova que a coleta é posterior: rodar de novo sobre a mesma coleta também o marca. Compare o `source_window` dos dois relatórios.
- **Data de cada lista:** a data no nome da lista, quando existe, é a data planejada da remoção. O post de conclusão do Wolfi não prova o dia exato da remoção (REPORT §11.3).
- **Data estimada da receita ausente:** o build é o instante `t:` do índice, em UTC. A remoção estimada é um dia inteiro em UTC, porque o Wolfi não publica a hora. `status` compara esse dia com a janela da leitura do índice que deu o registro: `futura` quando a leitura terminou antes do dia, `ja_passou` quando ela começou depois do fim do dia e `no_dia` no resto. Com cópia declarada do índice, a comparação usa a data declarada, e `basis` diz `data declarada`. `ja_passou` significa apenas leitura posterior ao dia estimado; não comprova execução, exceção ou causa da permanência do pacote no índice. A linha segue aberta, sem atribuir uma causa nem uma próxima remoção certa.

## 7. Vínculo de ambiente

- **Leituras:** só a internet pública, nos hosts da seção 2, e arquivos locais (os locks e as coletas).
- **Escritas:** só nos diretórios locais `--saida`. Em `registrar` e `coletar`, cada corpo vai para `<coleta>/files/<rótulo>`, e o rótulo é um nome só de `[a-z0-9._-]`, começando por letra ou dígito. Um rótulo com separador, `.`, `..`, vazio, absoluto ou repetido é recusado antes de qualquer escrita, assim como um arquivo ou link já presente nesse nome, um `files` que seja link e um `coleta.json` que seja link (saída 3).
- **Ambientes da Factory:** nenhum. DEV, HOM e recovery, em S3 e ECR, não são lidos nem escritos, e a publicação vigente das imagens não é verificada. Os locks dizem o que foi construído, não o que está publicado.
- **Como isso é verificado:** o relatório lista cada fonte com a URL e o SHA-256, e cada lock com o SHA-256 e o build.

## 8. Fora da cobertura

- imagens publicadas e retenção ou cópia de APK: fatia 2, depois da DEC-24;
- um manifesto de locks vazio: o resultado não prova cobertura de imagens, e o relatório mostra `lock_manifest.locks = 0`;
- retiradas não anunciadas em lista: aparecem só como versão ou pacote fora do índice;
- canais que não o público do Wolfi: pacotes locais (`melange-repo`) contam como `local`, e outros repositórios como `other`;
- espelho corporativo, mudança nas definições de imagem, workflow, cron e agendamento;
- as exceções da política de remoção (dependência de outro pacote do Wolfi, uso em imagens da Chainguard e pull de cliente nos últimos 90 dias), que não são públicas, e a regra de 12 meses, anterior a 2026-06-13.

## 9. Decisões pendentes e alternativas

- **DEC-24 (retenção):** esta fatia não guarda cópia nem escolhe local de retenção. Funciona igual em qualquer alternativa. A fatia 2 vai consumir `withdrawal.hits` e `mapping.rows` para decidir o que reter.
- **Frequência e agendamento:** são decisão do owner, e a ferramenta não cria workflow, cron nem agendamento. Proposta:
  - uma execução por semana;
  - uma a cada aviso novo, porque o aviso de novembro saiu em 27/10 para uma remoção em 11/11;
  - uma antes de toda promoção.
  - Rodada a mão ou por um agendador futuro, a ferramenta se comporta igual: cada execução é independente e só depende das coletas e do relatório anterior.
- **Fluxos sem receita (DEC-22, linha Node 22, e a nota sobre o Go 1.25; em 2026-11-04, `go1-25/dev`, `nodejs22/dev` e `nodejs22/prod`):** a ferramenta mostra o caso e a data estimada, e a decisão é do owner (seção 10, item 5). A saída é a mesma em qualquer alternativa:
  - trocar o fluxo da imagem para um que tem receita no `wolfi-dev/os`: o lock novo já não traz a linha;
  - espelhar os APKs travados antes da lista: o espelho é decisão fora da ferramenta (DEC-24 e o item abaixo); enquanto o lock apontar para o canal público, a linha continua;
  - não decidir antes da lista: o cruzamento da seção 4.1 dá ACHADO quando a lista trouxer o APK, com o aviso de 15 a 35 dias antes da remoção.
- **Espelho corporativo (Artifactory):** se o owner decidir por ele, os hosts da seção 2 e a regra de canal (`locks.channel`) precisam mudar. Hoje, um pacote de outro repositório conta como `other`, fora da cobertura das listas do Wolfi.

## 10. Procedimento do operador

1. **Coletar:** `coletar --descobrir --indice --arvore`. Se a saída for 11, ver no `coleta.json` qual GET falhou e coletar de novo mais tarde; a nova coleta entra junto em `verificar`.
2. **Verificar:** rodar `verificar` com o relatório anterior em `--anterior`.
3. **Se ACHADO:** registrar imagem, build, arquitetura e arquivo de cada item de `withdrawal.hits`, com a data e a URL da lista. O tratamento do achado (rebuild, exceção ou retenção) é decisão fora desta ferramenta.
4. **Se INCONCLUSIVO:** tratar cada motivo.
   - Aviso sem lista: ler o aviso e, se não houver lista a cruzar, registrar com `--aviso-conferido N`.
   - `not_found` e `successor_unproven`: seguir o item 5.
   - `version_absent`: confirmar numa segunda coleta.
5. **Receita ausente (`missing_recipe`, seção 4.3):**
   1. Confirmar numa coleta posterior: comparar o `source_window` dos relatórios, exigindo início observado posterior ao fim observado anterior (seção 6). Conferir o mesmo nome, versão, arquitetura, `recipe_state` e `index_presence` nas duas linhas. Depois, distinguir os percursos:
      - Com `level != ok`, exigir `repeated: true` na linha posterior. Isso cobre `not_found`, `successor_unproven` e qualquer sucessor que continue inconclusivo.
      - Com `recipe_state = successor_by_provides` e `level = ok`, o campo `repeated` não existe e não é exigido. Conferir `ok` nas duas linhas e o mesmo vínculo não vazio em `successors`, incluindo pacote, versão, origem, `provides`, receita e `link_demonstrated`. O vínculo confirmado permite seguir o item 3. Sem janela observada posterior ou com vínculo diferente, a confirmação continua pendente.
   2. Conferir no GitHub o histórico da receita: o commit que a removeu ou moveu, e para onde. Conferir na árvore se há receita de outro fluxo (as candidatas `<origem>-<N>.yaml` ajudam, sem valer como prova).
   3. Com `action = refazer_lock_pelo_sucessor`: anotar e encaminhar a conferência do lock no próximo build autorizado; sem escalar. O `provides` demonstra a possibilidade de resolver o nome, não a seleção num lock novo. Só concluir a substituição depois de ler o lock resultante e conferir que ele selecionou o sucessor demonstrado. Este procedimento não autoriza build nem troca de fluxo.
   4. Com `action = escalar_ao_owner`: escalar logo depois da confirmação, sem esperar a data estimada, porque a lista pode sair só 15 dias antes da remoção. Escalar no mesmo dia, sem esperar a confirmação, quando `status` for `no_dia` ou `ja_passou`, quando a remoção estimada estiver a 35 dias ou menos da leitura do índice, ou quando **`build_time < previous_cut + 72 horas`**, pelos timestamps exatos em UTC. `days_after_previous_cut` é apresentação arredondada: `3.0` pode esconder uma margem menor. A comparação é estrita: exatamente três dias e um segundo acima não disparam este gatilho específico; os demais gatilhos continuam aplicáveis. Sem build ou corte anterior, esse gatilho não é avaliável e não demonstra ausência de risco.
   5. O escalonamento leva: imagem, variante e build de cada lock afetado; o APK travado e a arquitetura; `build_time`; a remoção estimada, com o corte e as margens; o commit da receita; e a frase de que a data é estimativa e a remoção é possível, não certa.
   6. **O owner decide**, antes da lista da remoção estimada: trocar o fluxo da imagem para um que tem receita no `wolfi-dev/os`, ou espelhar os APKs travados. Sem decisão, a lista que trouxer o APK dá ACHADO, tratado como no item 3 desta seção.
   7. A cada aviso novo, conferir a lista: se ela trouxer o APK, é ACHADO (item 3 desta seção); se a data estimada passar e o APK continuar no índice, `status` fica `ja_passou`, e a linha segue aberta para as remoções seguintes.
6. **Guardar:** a coleta e o relatório, que trazem os SHA-256 e as datas, vão para a próxima execução.

Os exemplos abaixo executam apenas as comparações dos itens 5.1 e 5.4 sobre relatórios já gravados. Não fazem coleta nem refazem locks. No primeiro, `earlier_row` e `later_row` são as linhas correspondentes em `mapping.rows`. O retorno confirma somente as observações descritas no item 5.1; não comprova seleção num novo lock. No segundo, `None` indica timestamps insuficientes para esse gatilho, e não um veredito. A margem arredondada permanece no relatório, sem mudar cálculo, limiar ou schema.

```python
# KI17-1B: local checks on saved reports.
from datetime import datetime, timedelta, timezone


def utc(value):
    instant = datetime.fromisoformat(value.replace('Z', '+00:00'))
    if instant.tzinfo is None:
        raise ValueError('timestamp must include a timezone')
    return instant.astimezone(timezone.utc)


def confirmed_missing_recipe(earlier, later, earlier_row, later_row):
    end = earlier['source_window']['observed_end']
    start = later['source_window']['observed_start']
    if not end or not start or utc(start) <= utc(end):
        return False
    identity = ('name', 'version', 'architecture', 'recipe_state', 'index_presence')
    if any(earlier_row[k] != later_row[k] for k in identity):
        return False
    if later_row['level'] != 'ok':
        return later_row.get('repeated') is True
    return (later_row['recipe_state'] == 'successor_by_provides'
            and earlier_row['level'] == 'ok'
            and bool(later_row['successors'])
            and earlier_row['successors'] == later_row['successors'])


def margin_below_three_days(missing_recipe):
    built = missing_recipe.get('build_time')
    previous_cut = (missing_recipe.get('estimate') or {}).get('previous_cut')
    if built is None or previous_cut is None:
        return None
    return utc(built) < utc(previous_cut) + timedelta(days=3)
```
