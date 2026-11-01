# Sincronização entre o Work Ledger, o GitHub e o Git

A sincronização contínua está especificada, mas **não está ativada**. Nesta rodada o fluxo é operado pelo protocolo, sem automação: não existe watcher, cron, webhook nem serviço persistente. O MVP `tools/projects_sync` só lê e planeja.

## 1. Fluxo

1. O owner aprova o objetivo ou o incremento.
2. O Conductor aloca o ID ([README.md](README.md), §4), registra ou reconcilia o Issue a partir de um rascunho aprovado e define o implementador.
3. O implementador lê o Issue e os contratos no Git, trabalha numa worktree isolada e publica o `IMPLEMENTATION_REPORT`.
4. O Conductor encaminha o `REVIEW_REQUEST`.
5. O revisor publica o `REVIEW_RESULT` no SHA exato. Um BLOCKED volta ao implementador.
6. O owner confirma o parecer ao Conductor, que registra a confirmação estruturada no Work Ledger. Com o PASS verificado, o Conductor leva a decisão necessária ao owner.
7. O integrador executa só o que foi autorizado e publica o `INTEGRATION_REPORT`, com os testes na árvore integrada.
8. O Conductor grava o novo Status, confirmado.

## 2. O que o Conductor detecta

| Evento | Como o planejador o mostra |
| --- | --- |
| tarefa nova autorizada | entrada aprovada no manifesto sem Issue (`create_issue`, executável só com a confirmação estruturada de publicação); tarefa do Ledger sem Issue (`unmirrored_ledger_task`) |
| bloqueio | `codigo_status` `BLOCKED` no Ledger, com `causa_bloqueio` obrigatória; `set_field` para Bloqueado sempre leva a causa (`cause`) |
| revisão pendente | `REVIEW_REQUEST` sem `REVIEW_RESULT` no mesmo SHA (`REVIEW_REQUESTED`) |
| parecer recebido | mensagem nova (`notify_conductor`); o estado vira verificado ou `REVIEW_UNVERIFIED`, com os motivos |
| decisão do owner | só a confirmação estruturada do Ledger vale; um `OWNER_DECISION` novo é só registro (`owner_decision_recorded`) |
| decisões contraditórias | `contradictory_owner_decisions`: a tarefa fica suspensa, sem nenhuma operação, até a reconciliação |
| dependência concluída | `INTEGRATION_REPORT` com ancestralidade no branch de destino (`INTEGRATED`); SHAs do Ledger conferidos no clone |
| mudança externa | campo diferente do último valor gravado pelo escritor (`external_change`) ou fora da gramática canônica (`non_canonical_value`) |
| Issue canônico sem mapeamento | `adoption_required`: a adoção nunca é automática |

## 3. Mecanismos avaliados

| Mecanismo | Avaliação |
| --- | --- |
| `gh api graphql` | Adotado. O `gh` usa as credenciais que já guarda, sem que o código as veja, e o planejador só envia documentos `query` |
| GraphQL | Adotado. Uma consulta pagina os Issues com os comentários, outra os itens do Project com os campos, e uma terceira lê a configuração: poucas chamadas |
| REST | Não usado: a listagem de Issues mistura pull requests e exige mais chamadas |
| índice de busca | Proibido para deduplicação, porque é eventualmente consistente |
| polling controlado | Recomendado para a primeira ativação: o Conductor roda o planejador num intervalo escolhido por ele e só aciona agentes quando o fingerprint muda |
| snapshots locais | Adotado: `--save-snapshot` grava o que foi lido, já normalizado (§5.4), e um plano pode ser refeito e auditado offline |
| webhooks | Fora de escopo: exigem um endpoint público e um segredo de assinatura, que a V2 ainda não tem |

## 4. Requisitos do mecanismo futuro

- **Chave de junção:** o ID canônico. O mapeamento local entre o item do Ledger, o número do Issue e o item do Project fica no `sync-state.v1` (§5.3).
- **Leitura completa ou nada:** uma resposta deixa a fonte incompleta quando:
  - falta `nodes` ou `pageInfo`, ou há nó nulo;
  - um campo vem com o tipo errado;
  - o `totalCount` é negativo, menor que os nós lidos ou maior que eles (truncado);
  - os valores de campo de um item passam de uma página ou não batem com o seu `totalCount`;
  - o corpo não é um objeto JSON.

  Ausência de dado nunca prova ausência de Issue nem workflow desativado.
- **Sem processamento duplicado e resistente a reinício:** comentários e itens são deduplicados pelo node ID; o mesmo ID com conteúdo diferente torna a fonte incompleta. Um ID de comentário pertence a um só Issue: o mesmo ID em dois Issues deixa os comentários incompletos, e nenhum dos dois é lido. Comentários processados e fingerprints ficam no estado, que o executor grava de forma atômica, depois de cada operação confirmada por releitura.
- **Sem chamada de IA quando nada mudou:** o plano traz `unchanged: true` quando o fingerprint das entradas é igual ao último registrado. O fingerprint cobre:
  - o modo da leitura;
  - a leitura normalizada do GitHub: os textos originais pelo SHA-256 e a visão de protocolo que o parser lê pelo próprio SHA-256;
  - os campos e os workflows do Project;
  - o Ledger com os pins, o manifesto e o estado;
  - a configuração (organização, repositório, allowlist, branch de destino, número do Project);
  - todas as respostas do Git consultadas.

  Ficam de fora só o horário da leitura e o texto das mensagens de erro.
- **Texto como dado:** nenhuma operação nasce de texto livre ([protocolo-handoff.md](protocolo-handoff.md), §3).
- **Mudanças externas preservadas:** viram conflito, nunca sobrescrita.
- **Sem loops:** o escritor reconhece os próprios valores pelo `last_written` e ignora as mudanças que ele mesmo fez.
- **Escritor único de Status:** o Conductor, ou um serviço delegado por ele.

## 5. Formatos

### 5.1 `ledger-snapshot.v1`

É a interface que o Conductor exporta. A exportação v2 do Conductor, de 2026-10-25, e as suas atualizações parciais são lidas sem mudança.

- **Serialização:** um subconjunto estrito de YAML, ou JSON estrito (arquivo `.json`). São aceitos:
  - comentários;
  - mapas e listas em bloco, indentados com espaços;
  - listas de mapas;
  - strings entre aspas duplas, com os escapes `\" \\ \/ \b \f \n \r \t \uXXXX`. Um par `😀` vira um único caractere; um surrogate isolado é recusado.
- **Recusado, com o número da linha** (a exportação que se afastar do formato falha fechada):
  - valores sem aspas ou entre aspas simples;
  - listas e mapas em linha;
  - âncoras, aliases, tags e blocos `|` ou `>`;
  - mais de um documento;
  - tabulações, chaves repetidas, texto depois das aspas e indentação inesperada.
- **JSON estrito:** chaves repetidas, `NaN`, `Infinity`, surrogates isolados e aninhamento excessivo são recusados.
- **Exportação completa:** um mapa com a lista `tarefas`. As demais chaves (`fonte`, `regras`, `papeis_vigentes`, `identificadores`, `outros_itens_do_work_ledger`, `decisoes_abertas_do_owner`…) são preservadas como metadados. `schema` é opcional; quando presente, vale `factory-distroless.ledger-snapshot.v1`.
- **Atualização parcial:** uma lista de entradas, e a indentação inicial é aceita.
  - Cada entrada substitui por inteiro a de mesmo `id`; campos ausentes na atualização não são herdados.
  - Uma entrada nova é acrescentada.
  - As atualizações são aplicadas na ordem dada, e o plano registra em `replaced` o SHA-256 do arquivo de origem e o do substituto.
- **Entrada:** `id` com a gramática de Task ID, único no arquivo.

**Texto livre.** Campos como `titulo`, `status`, `responsavel`, `revisao` e `aceite_owner` são preservados e **nunca** viram Status, agente, revisão ou decisão: nenhum texto livre substitui um campo estruturado. Só os campos de SHA abaixo têm efeito, como checagem:

| Campo | Uso |
| --- | --- |
| `sha_base`, `sha_entrega`, `sha_alvo`, `sha_revisado`, `entregas_anteriores` | texto ou lista de textos; todo SHA de 40 hex citado precisa existir no clone. Outro tipo é erro de formato |

**Campos estruturados**, todos opcionais e com gramática fechada; qualquer valor fora dela é erro de formato, com o arquivo, a linha e o campo:

| Campo | Valor |
| --- | --- |
| `codigo_status` | um dos códigos da tabela abaixo |
| `causa_bloqueio` | texto não vazio, obrigatório com `BLOCKED` |
| `implementador` | agente canônico: `Kiro Conductor`, `Kiro Worker`, `Codex`, `Claude Code`, `GitHub Copilot` ou `Owner` |
| `revisor` | agente canônico |
| `confirmacoes_owner` | lista de confirmações do owner, uma por decisão |

| `codigo_status` | Status equivalente |
| --- | --- |
| `BACKLOG` | Backlog |
| `IN_PROGRESS` | Em andamento |
| `REVIEW_PENDING` | Em revisão |
| `NEEDS_OWNER` | Precisa de você |
| `BLOCKED` | Bloqueado |
| `DONE` | Concluído, que além disso exige o aceite confirmado |

Cada confirmação identifica sem ambiguidade o objeto decidido. Os campos são `tarefa` (repete o `id` da entrada), `tipo` (um dos tipos de decisão do protocolo), `data` (`AAAA-MM-DD` ou `AAAA-MM-DDTHH:MM:SSZ`) e as referências; campos desconhecidos são recusados:

| `tipo` | Referência obrigatória |
| --- | --- |
| `confirmacao_de_parecer` | `sha` (o SHA revisado, 40 hex), `resultado` (`PASS` ou `BLOCKED`) e `parecer_sha256` |
| `publicacao` | `sha256`: o digest do payload de publicação (§5.2), que autoriza a criação ou a atualização para esse estado exato |
| `mudanca_de_escopo` | `sha256` do corpo novo do Issue |
| `aceite`, `rejeicao`, `excecao_contratual`, `operacao_aws`, `cutover` | `sha` (decisão sobre um commit) ou `sha256` com `artefato` (identificador do artefato decidido) |

Nenhum SHA Git é inventado para uma decisão sem commit. Um `sha` precisa existir no clone; sem referência suficiente, a entrada é recusada.

**Proveniência.** Um arquivo só confirma revisões e decisões quando o seu SHA-256 é um dos que o operador recebeu do Conductor e informou com `--ledger-sha256`, e todos os arquivos lidos (exportação e atualizações) precisam estar nessa condição. O plano mostra cada arquivo, o seu SHA-256 e se ele foi fixado (`pinned`). Um arquivo que segue o esquema não vira fonte confiável só por isso, e o planejador nunca lê YAML de Issues ou comentários. Os campos estruturados registram decisões já confirmadas pelo owner ao Conductor; eles não criam autorização nova.

**Evolução do exportador do Conductor.** A exportação atual não traz campos estruturados. Para ela, o resultado correto é `ledger_status_unmapped` em toda tarefa espelhada, `REVIEW_UNVERIFIED` em todo parecer e nenhuma operação remota executável. Para que o piloto avance, o exportador precisa:

1. emitir `codigo_status`, com `causa_bloqueio` quando bloqueado;
2. emitir `implementador` e `revisor` com os nomes canônicos;
3. emitir `confirmacoes_owner` para cada parecer confirmado, cada aceite ou rejeição e cada publicação aprovada, com a referência exata da tabela acima;
4. publicar o SHA-256 de cada arquivo exportado pelo mesmo canal em que o owner o recebe.

Esta rodada não altera o Work Ledger nem o runtime do Conductor. Exemplo sintético: `tools/projects_sync/examples/ledger-snapshot.v1.yaml`.

### 5.2 Manifesto de publicação

`factory-distroless.pilot-manifest.v1` ou `v2`, em JSON estrito. `repository` nomeia o repositório (`org/repo`), e a lista `issues` tem uma entrada por rascunho, com os campos:

- `file`, relativo ao diretório do manifesto;
- `task` e `increment`;
- `title`;
- `status`, `status_cause`, `frente`, `prioridade` e `agente`;
- `sha256`;
- `approval`, com `by`, `sha256` e a repetição de `title`, `status`, `status_cause`, `frente`, `prioridade` e `agente`.

Regras:

- **Contenção:** `file` é um caminho relativo dentro do diretório do manifesto, sem `..`, sem `.` e sem componente vazio. Caminho absoluto, link simbólico em qualquer componente e arquivo que não seja regular são recusados antes de qualquer leitura, e o arquivo é aberto sem seguir links.
- **Identidade:** o rascunho é o Issue da entrada. A primeira linha é o marcador canônico desta organização e deste repositório, com o mesmo `task` e o mesmo `increment`, e o corpo tem as 11 seções. Um hash válido não substitui a identidade: qualquer divergência torna a entrada inválida, com o diagnóstico específico.
- **Aprovação:** uma entrada só está aprovada com `approval.by` igual a `owner`, `approval.sha256` igual a `sha256` e os valores repetidos iguais aos da entrada. Um valor alterado depois da aprovação a desfaz. O planejador recalcula o SHA-256 do arquivo e recusa o rascunho alterado depois da aprovação. A aprovação do manifesto só libera o planejamento: ela não é confirmação independente.
- **Sem aprovação,** a entrada só gera sinais: `awaiting_publication_approval` (sem Issue) ou `awaiting_update_approval` (campos que mudariam num item existente).
- **Texto em forma de credencial** no título ou na causa torna a entrada inválida, sem repetir o valor.

**Payload de publicação.** Por decisão do owner, uma autorização de publicação corresponde ao payload completo aprovado, não só ao corpo. A representação canônica, versionada, é este objeto JSON:

| Chave | Valor |
| --- | --- |
| `schema` | `factory-distroless.publication-payload.v1` |
| `org`, `repo` | organização e repositório |
| `project_id` | node ID do Project lido ao vivo |
| `task`, `increment` | Task ID e incremento (`null` quando não existe) |
| `title` | título exato |
| `body_sha256` | SHA-256 do corpo (o `sha256` da entrada) |
| `status`, `frente`, `prioridade`, `agente` | os quatro valores dos campos |

O digest é o SHA-256 do objeto serializado em JSON compacto: chaves em ordem, separadores `,` e `:` sem espaços, caracteres não ASCII como estão, codificado em UTF-8 e sem quebra de linha final.

- A confirmação estruturada `publicacao` da tarefa precisa citar exatamente esse digest.
- Uma confirmação vale para um estado só: um título, uma Prioridade, um responsável ou um Status diferentes têm outro digest e exigem outra confirmação, inclusive para atualizar um item já publicado.
- Repetir os valores novos no manifesto e no `approval` não confirma nada.
- O plano mostra o digest de cada entrada (`publication_sha256`), para o Conductor confirmar com o owner.

### 5.3 `sync-state.v1`

O estado é gravado só pelo executor autorizado (futuro), nunca pelo planejador. Cada parte é checada: chaves canônicas, números inteiros, node IDs, SHA-256 com 64 hex e `last_written` só com valores canônicos.

```json
{
  "schema": "factory-distroless.sync-state.v1",
  "mappings": {
    "alric-corp/alric-containers-image-base-v2#CL-16": {
      "issue_number": 12, "issue_id": "I_…", "project_item_id": "PVTI_…",
      "body_sha256": "<64 hex do corpo como o GitHub o devolve>",
      "last_written": {"Status": "Em revisão", "Frente": "CL", "Prioridade": "P1 Alta", "Agente responsável": "Claude Code"},
      "ledger_item_id": "<opcional>"
    }
  },
  "pending_creations": {"<chave>": {"requested_at": "<UTC>", "body_sha256": "<64 hex>"}},
  "processed_comments": ["<node id do comentário>"],
  "last_input_fingerprint": "<64 hex>"
}
```

### 5.4 `github-snapshot.v1`

É o que `--save-snapshot` grava, na mesma forma que o planejador usa ao vivo. Por decisão do owner, um snapshot salvo serve para auditoria e para conferir o determinismo, e **nada planejado a partir dele é executável**:

- `read` vale `live` só na leitura feita agora por `fetch_github`. O leitor de snapshots sempre o trata como `snapshot`, e toda operação sai com `executable: false` e `github-live` em `blocked_by`.
- O replay do mesmo snapshot dá sempre o mesmo plano. Ele difere do plano ao vivo só na precondição `github-live`, em `executable` e `blocked_by`, no fingerprint e em `unchanged`.
- Só o formato normalizado é aceito: normalizar o arquivo precisa devolver o próprio arquivo. O formato antigo, com o texto original, é recusado com diagnóstico.
- Todas as coleções são obrigatórias: `complete` com as quatro fontes, `errors`, `project`, `issues`, `items` e, em cada Issue, `comments`. A falta de uma delas é erro de entrada, nunca coleção vazia. Também é erro uma fonte marcada como completa que tem erro registrado, e o Project marcado como completo sem a configuração.

O snapshot traz:

- `project`: `public`, `closed`, os workflows e só os quatro campos gerenciados, com as opções canônicas;
- `issues`: abertos e fechados, com os comentários;
- `items`: inclusive arquivados, só com Status, Frente, Prioridade e Agente responsável. Um valor fora da gramática canônica fica só como `{"non_canonical_sha256": "<64 hex>"}`;
- `complete`: por fonte (`project`, `issues`, `comments`, `items`), verdadeiro só quando a fonte foi lida até o fim;
- `errors`: já mascarados;
- `fetched_at`.

**Sanitização.** De cada corpo e comentário ficam só as linhas que o protocolo lê:

- o marcador;
- os títulos `##` de um Issue;
- o cabeçalho e o bloco de campos de uma mensagem;
- as linhas com o prefixo do marcador.

Nessas linhas, o texto em forma de credencial é mascarado. As demais linhas viram `[…]`, e o título do Issue fica só como `title_sha256`. Efeitos:

- **Hashes:** `body_sha256` e `title_sha256` são do texto original, então o fingerprint, o escopo e o mapeamento comparam o original.
- **Replay:** o planejador sempre lê a forma normalizada, ao vivo ou do snapshot. Por isso o replay reproduz o plano, mas só a leitura ao vivo torna uma operação executável.
- **Rastreabilidade:** o original não pode ser reconstruído a partir do snapshot, mas o GitHub o guarda, e o SHA-256 confere o que foi lido.
- **Mascaramento:** quando uma linha de protocolo precisou ser mascarada, o conteúdo fica marcado como `tainted`. Um comentário marcado é ignorado (`credential_shaped_text`), e um corpo marcado é inválido.

**Limites da detecção.** Os padrões cobrem tokens do GitHub (`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, `github_pat_`), cabeçalhos `Authorization`, `bearer` e `token` seguidos de um valor, IDs de chave de acesso AWS (`AKIA`, `ASIA`), o cabeçalho de chaves privadas PEM e atribuições a nomes como `password`, `passwd`, `secret`, `senha`, `aws_secret_access_key` e `aws_session_token`. Ficam sem detecção um segredo sem formato reconhecível (uma chave secreta AWS isolada, por exemplo) e um segredo partido entre linhas. Por isso o snapshot não guarda texto livre, o plano só leva valores validados ou SHA-256, e os dois ficam fora do repositório, com permissão `0600`, sem publicação.

### 5.5 `sync-plan.v1`

| Chave | Conteúdo |
| --- | --- |
| `preconditions` | `github-live` (leitura ao vivo, não um snapshot salvo), `github-complete` (todas as fontes lidas até o fim), `native-workflows-disabled` (configuração do Project lida até o fim e nenhum workflow ativo), `ledger-valid` (Ledger dado e toda tarefa válida) e `ledger-provenance` (todos os arquivos do Ledger com SHA-256 fixado pelo operador) |
| `operations` | o que um escritor autorizado faria. Cada operação lista `requires`, `executable` e `blocked_by` |
| `conflicts` | `duplicate_issue`, `adoption_required`, `external_change`, `non_canonical_value`, `item_archived`, `mapped_issue_missing`, `mapping_mismatch`, `scope_change_without_owner_decision`, `contradictory_owner_decisions` |
| `invalid` | `manifest_entry`, `ledger_task`, `message`, `issue_body`, `status_without_acceptance`, `project_field_missing` |
| `ignored` | `author_not_allowlisted`, `forged_marker`, `foreign_marker`, `malformed_marker`, `credential_shaped_text` |
| `signals` | informação para o Conductor: `awaiting_publication_approval`, `awaiting_update_approval`, `review_unverified`, `owner_decision_recorded`, `scope_change_confirmed`, `delivery_after_acceptance`, `ledger_status_unmapped`, `ledger_status_differs`, `ledger_agent_differs`, `unmirrored_ledger_task`, `not_in_ledger`, `unmanaged_issue` e `unmanaged_item` |
| `tasks` | por chave: valores aprovados e atuais, o digest do payload de publicação (`publication_sha256`), visão estruturada do Ledger, estados técnicos derivados, `quarantined` e `suspended` |
| `fingerprint`, `unchanged`, `partial`, `summary` | controle da execução |

| Operação | Exige | Significado |
| --- | --- | --- |
| `record_mapping` | `github-live`, `github-complete` | registrar o Issue de uma criação indeterminada que apareceu com o SHA-256 de corpo aprovado; só estado local |
| `reconcile_issue` | `github-live` | ler de novo antes de decidir; nunca criar às cegas |
| `create_issue` | as cinco precondições e `owner-publication-confirmed` | criar o Issue de um rascunho aprovado (`body_file`, `body_sha256`, `publication_sha256`) |
| `add_to_project` | idem; num Issue que já existe, também `issue-matches-payload` | vincular o Issue ao Project |
| `set_field` | idem; num Issue que já existe, também `issue-matches-payload`; para Status, também `ledger-status-confirmed` | gravar um campo, com `expected_current`, `field_id` e `option_id` |
| `notify_conductor` | `github-live`, `github-complete` | avisar o Conductor de uma mensagem nova e válida |

Autorizações por tarefa:

- `owner-publication-confirmed`: a entrada confiável do Ledger tem uma confirmação `publicacao` com o digest exato do payload de publicação da entrada (§5.2).
- `issue-matches-payload`: num Issue que já existe, o título e o corpo observados são os do payload da entrada. Uma `mudanca_de_escopo` confirmada resolve o conflito de escopo, mas não estende a confirmação de um payload anterior ao corpo novo: o manifesto e a confirmação `publicacao` precisam descrever o Issue como ele está.
- `ledger-status-confirmed`: o `codigo_status` da entrada confiável equivale ao Status que seria gravado. Concluído, além disso, exige o aceite confirmado (`acceptance` `ACCEPTED`); sem ele, `status_without_acceptance`.

Uma operação que falha numa autorização continua no plano, com `executable: false`, como pendência; uma entrada sem aprovação nem chega a operação. Por decisão do owner, um conflito, no corpo ou em qualquer campo, suspende todas as escritas protegidas da tarefa até a reconciliação: nenhum `add_to_project` ou `set_field` é planejado para ela. Uma leitura parcial marca o plano como `partial`: só `reconcile_issue` fica executável, nenhuma criação é planejada e a ausência vira `reconcile_issue`. O planejador não tem operação de fechar, apagar, mergear, publicar ou operar AWS.

## 6. Operação do MVP

Requisitos: Python 3.12 ou mais novo, só a biblioteca padrão; `git`; `gh` autenticado, só no modo `--live`. Não há dependência nova.

**Testes**, da raiz do repositório e sem rede:

```sh
python3.12 -I -B -m unittest discover -s tools/projects_sync/tests -t tools -v
python3.15 -I -B -m unittest discover -s tools/projects_sync/tests -t tools -v
```

**Plano offline**, a partir de um snapshot salvo:

```sh
PYTHONPATH=tools python3.12 -B -m projects_sync plan --github-snapshot github.json \
  --ledger ledger-export.yaml --ledger-update ledger-update.yaml \
  --ledger-sha256 <SHA-256 da exportação> --ledger-sha256 <SHA-256 da atualização> \
  --manifest manifest.json --state sync-state.json --git-dir . --output-dir <área de saída> --out plan.json
```

**Plano contra o Project real**, só leitura:

```sh
PYTHONPATH=tools python3.12 -B -m projects_sync plan --live \
  --ledger ledger-export.yaml --ledger-update ledger-update.yaml --manifest manifest.json --git-dir . \
  --output-dir <área de saída> --save-snapshot github.json --out plan.json
```

Saídas: o plano em JSON, ordenado e determinístico, e um resumo de uma linha no stderr. Sem `--out`, o plano vai para o stdout.

**Área de saída.** Arquivos só são gravados com `--output-dir`, e `--out` e `--save-snapshot` precisam ficar dentro dela. O destino é recusado antes de qualquer escrita quando:

- está dentro de uma worktree, de um diretório `.git` ou de um repositório bare;
- é um link simbólico, um diretório ou outro arquivo especial;
- é um arquivo de entrada;
- os dois destinos são o mesmo arquivo.

A gravação cria um arquivo temporário no mesmo diretório e o renomeia sobre o destino, com permissão `0600`. Assim, um link criado depois da checagem é substituído, e o alvo dele não é alterado.

Limites da proteção:

- os metadados Git são reconhecidos pelos marcadores `.git` e pela forma de um repositório bare;
- arquivos protegidos fora dessas formas só ficam protegidos porque nada é gravado fora da área explícita;
- um diretório da área trocado por outro processo entre a checagem e a gravação está fora do modelo de ameaça.

A mesma premissa, de que não há processo concorrente hostil, vale para o diretório de rascunhos, por decisão do owner. A leitura de um rascunho recusa links em todos os componentes e abre o arquivo sem seguir link, mas não ancora a travessia: um diretório intermediário trocado entre a checagem e a abertura está fora do modelo.

| Código de saída | Significado |
| --- | --- |
| 0 | plano escrito a partir de entradas completas |
| 2 | erro de uso, inclusive destino de saída recusado e argumento com caractere NUL |
| 3 | plano escrito a partir de uma leitura parcial |
| 4 | entrada fora do formato, inclusive caminho de rascunho com NUL, `--org`, `--repo` ou `--target-branch` que não é texto Unicode válido (o diagnóstico cita a opção, nunca o valor), arquivo ausente, diretório que não é um clone Git ou revisão insegura |

O `-B` evita `__pycache__` na árvore. A ferramenta não lê variáveis de ambiente, e as mensagens de erro são mascaradas e não repetem valores. O parser de argumentos não imprime nada por conta própria: o diagnóstico sai pela própria ferramenta, sem os valores digitados (`'…'` no lugar deles) e sem a lista de argumentos desconhecidos. Um erro de leitura de arquivo (ausente, sem permissão) cita o caminho informado, também mascarado. Isso vale para a saída da ferramenta; o histórico do shell e a lista de processos do sistema operacional estão fora do alcance dela.

**Limites conhecidos:**

- Não há executor: aplicar um plano é tarefa de uma rodada própria, sob o escritor único.
- O status e as revisões em texto livre do Ledger não são lidos; até o exportador emitir os campos estruturados (§5.1), nenhuma operação remota é executável.
- `implementador` e `revisor` valem para a tarefa inteira; uma tarefa com entregas de implementadores diferentes precisa ser reconciliada pelo Conductor.
- Uma tarefa do Ledger corresponde a um Issue sem incremento; tarefas com vários incrementos ficam para uma versão posterior do formato.
- Os campos e workflows do Project são lidos até 100, e os valores de campo de cada item até 100; acima disso, a fonte fica incompleta.
- `INTEGRATED` é uma observação do Git (ancestralidade no branch de destino configurado); não autoriza nada e não leva a Concluído.
- Limites de taxa do GitHub não são tratados: um erro marca a fonte como incompleta, e o plano como parcial.
