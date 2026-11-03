# Runbook — monitor do canal público do Wolfi (KI-17, fatia 1)

A ferramenta transforma em rotina o cruzamento pontual da KI-13. Ela cruza as listas de retirada anunciadas nas Discussions do Wolfi com os locks `apko.lock.json` das imagens, pelo nome exato do arquivo APK. Além disso, mapeia cada pacote travado para a origem e a receita, para que um 404 de receita, sozinho, nunca vire alarme. A retenção de APKs é a fatia 2, depois da DEC-24, e fica fora daqui.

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
- o mapeamento (`mapping`);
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
| Receita renomeada, com vínculo demonstrado | `recipe_state = successor_by_provides` | Sem alarme: um pacote do índice provê `<nome travado>=<versão travada>`, e a origem dele, e só ela, tem receita |
| Provedor sem vínculo demonstrado (ex.: `npm` travado em `12.0.2-r0`, e `npm-12` provê `npm=12.2.1-r1`) | `recipe_state = successor_unproven`, `providers` | Inconclusivo, sem alarme: o provedor fica como candidato. Vale para provedor só do nome da origem, nome virtual (sem versão), outra versão, provedor sem receita e várias origens |
| Subpacote (ex.: `openjdk-21-jre` → `openjdk-21.yaml`) | `recipe_state = subpackage` | Sem alarme: a receita é a da origem `o:` |
| Receita da origem ausente, sem sucessor | `recipe_state = not_found` | "Receita não encontrada — investigar"; as candidatas por nome (`<origem>-<N>.yaml`) são listadas, sem valer como prova |
| 404, 429, 5xx, DNS, TLS, timeout ou conexão num GET | `outcome` do registro | Falha da fonte, nunca ausência. Só fica superada por uma leitura com sucesso da mesma fonte demonstrada posterior (seção 6) |
| Leituras da mesma fonte sem ordem demonstrada | `observations[].state = unordered` | Inconclusivo: janelas sobrepostas, ou uma cópia declarada entre leituras que divergem |

## 5. Garantias e o que as sustenta

| Garantia | Mecanismo | O que não cobre |
| --- | --- | --- |
| Os testes não acessam a rede | Gancho de auditoria (PEP 578) instalado por `tests/__init__.py`, que levanta erro em conexão, envio e resolução de nome de socket, em `urllib.Request` e em criação de processo; `test_rede` confere o gancho | Código em extensão C que contorne a auditoria (a ferramenta não usa nenhuma) |
| A coleta só faz GET aos hosts declarados | `check_url` antes de cada GET e de cada redirecionamento; opener só com HTTPS e sem proxy, cookie ou autenticação | O que o próprio host serve: o conteúdo vale pelo SHA-256 registrado, não por confiança no host |
| O índice é o publicado pelo Wolfi | Assinatura RSA PKCS#1 v1.5 com SHA-256 (`.SIGN.RSA256.wolfi-signing.rsa.pub`) sobre os bytes depois do primeiro membro gzip, conferida em Python puro contra a chave fixada; o layout e o algoritmo foram reproduzidos com `openssl dgst -sha256 -verify` sobre um índice real | Frescor (a assinatura não tem data: um índice antigo bem assinado passa) e a legitimidade da chave, que é fixada pelo operador ou vem do keyring dos locks |
| O índice é da arquitetura declarada | O campo `A:` de cada registro é comparado com a arquitetura da URL; divergência descarta o índice | — |
| A árvore de receitas é a de um commit | O commit vem de `branches/main`, e a árvore é pedida pelo SHA da árvore desse commit; `truncated: true` torna todo o mapeamento inconclusivo | A árvore só diz se `<origem>.yaml` existe na raiz; não lê o conteúdo da receita |
| As entradas não mudaram desde a coleta | Existência, posição e SHA-256 de cada corpo lido, inclusive página e avisos, e SHA-256 obrigatório de cada lock, conferidos em `verificar` antes do veredito | Um corpo e um registro trocados juntos: a coleta é a referência, e a integridade dela depende de onde fica guardada |
| A leitura usada é a mais recente de cada fonte | `observations.resolve`: a leitura atual é a que começa depois do fim de todas as outras da mesma fonte; sem isso, a fonte fica `unordered` | O relógio da máquina da coleta: os instantes são os que ela mediu |
| A renomeação de uma receita é comprovada | `recipes._providers`: só um `provides` com versão igual à travada, de uma única origem com receita (apk-package(5), *provides*) | Uma renomeação real em que o sucessor já está em outra versão fica inconclusiva |
| A coleta só grava dentro de `--saida` | `fetch.check_label` (um nome só de `[a-z0-9._-]`), criação exclusiva de `files/<rótulo>` sem seguir link, e `files` próprio da coleta; `coleta.json` e as saídas por arquivo temporário e `os.replace` | — |

## 6. Tempo e janelas

- **Instantes da coleta:** cada GET registra o início e o fim. O relatório dá a janela observada, da primeira leitura à última, e separa as datas declaradas das cópias registradas.
- **Várias leituras da mesma fonte:** quando as coletas trazem a mesma fonte mais de uma vez, a ordem temporal decide, nunca a ordem dos `--coleta`. A fonte é a URL da lista ou da página, o número do aviso (o `meta.number` ou, sem ele, o fim da URL), a arquitetura do APKINDEX (sem `meta.arch`, a URL), a URL da chave ou a árvore de `wolfi-dev/os`.
  - Leituras com os mesmos bytes concordam, em qualquer ordem.
  - Fora isso, a leitura atual é a que começa depois do fim de todas as outras. Uma falha só fica superada por um sucesso posterior, e um sucesso nunca esconde uma falha posterior. Janelas que se sobrepõem, ou que só se tocam, não demonstram ordem.
  - A data de uma cópia declarada não é observada. Entre leituras que divergem, ela deixa a ordem sem demonstração.
  - Sem ordem demonstrada, a fonte fica inconclusiva. Para usar só uma janela, o operador passa só as coletas dessa janela.
  - As leituras anteriores ficam em `observations`, como histórico, e não provam leitura atual. Numa lista, o que só um conteúdo anterior alcança vira entrada inconclusiva, nunca achado.
- **Fontes lidas em momentos diferentes:** o índice, a árvore e as listas vêm de instantes distintos, e uma publicação legítima do Wolfi pode cair entre duas leituras. Por exemplo, uma receita renomeada depois da leitura do índice e antes da árvore aparece como `not_found`.
- **Confirmação antes de escalar:** um estado inconclusivo só se escala depois de se repetir numa coleta posterior. Com `--anterior`, cada inconclusivo traz `first_seen`, e `repeated: true` quando já existia na execução anterior. `repeated: true` não prova que a coleta é posterior: rodar de novo sobre a mesma coleta também o marca. Compare o `source_window` dos dois relatórios.
- **Data de cada lista:** a data no nome da lista, quando existe, é a data planejada da remoção. O post de conclusão do Wolfi não prova o dia exato da remoção (REPORT §11.3).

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
- espelho corporativo, mudança nas definições de imagem, workflow, cron e agendamento.

## 9. Decisões pendentes e alternativas

- **DEC-24 (retenção):** esta fatia não guarda cópia nem escolhe local de retenção. Funciona igual em qualquer alternativa. A fatia 2 vai consumir `withdrawal.hits` e `mapping.rows` para decidir o que reter.
- **Frequência e agendamento:** são decisão do owner, e a ferramenta não cria workflow, cron nem agendamento. Proposta:
  - uma execução por semana;
  - uma a cada aviso novo, porque o aviso de novembro saiu em 27/10 para uma remoção em 11/11;
  - uma antes de toda promoção.
  - Rodada a mão ou por um agendador futuro, a ferramenta se comporta igual: cada execução é independente e só depende das coletas e do relatório anterior.
- **Espelho corporativo (Artifactory):** se o owner decidir por ele, os hosts da seção 2 e a regra de canal (`locks.channel`) precisam mudar. Hoje, um pacote de outro repositório conta como `other`, fora da cobertura das listas do Wolfi.

## 10. Procedimento do operador

1. **Coletar:** `coletar --descobrir --indice --arvore`. Se a saída for 11, ver no `coleta.json` qual GET falhou e coletar de novo mais tarde; a nova coleta entra junto em `verificar`.
2. **Verificar:** rodar `verificar` com o relatório anterior em `--anterior`.
3. **Se ACHADO:** registrar imagem, build, arquitetura e arquivo de cada item de `withdrawal.hits`, com a data e a URL da lista. O tratamento do achado (rebuild, exceção ou retenção) é decisão fora desta ferramenta.
4. **Se INCONCLUSIVO:** tratar cada motivo.
   - Aviso sem lista: ler o aviso e, se não houver lista a cruzar, registrar com `--aviso-conferido N`.
   - `not_found`: conferir o histórico da receita no GitHub e o aviso correspondente antes de concluir qualquer coisa sobre suporte.
   - `version_absent`: confirmar numa segunda coleta.
5. **Guardar:** a coleta e o relatório, que trazem os SHA-256 e as datas, vão para a próxima execução.
