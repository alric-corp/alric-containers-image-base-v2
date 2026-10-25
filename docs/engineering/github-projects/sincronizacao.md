# Sincronização entre o Work Ledger, o GitHub e o Git

A sincronização contínua está especificada, mas **não está ativada**. Nesta rodada o fluxo é operado pelo protocolo, sem automação: não existe watcher, cron, webhook nem serviço persistente. O MVP `tools/projects_sync` só lê e planeja.

## 1. Fluxo

1. O owner aprova o objetivo ou o incremento.
2. O Conductor aloca o ID ([README.md](README.md), §4), registra ou reconcilia o Issue a partir de um rascunho aprovado e define o implementador.
3. O implementador lê o Issue e os contratos no Git, trabalha numa worktree isolada e publica o `IMPLEMENTATION_REPORT`.
4. O Conductor encaminha o `REVIEW_REQUEST`.
5. O revisor publica o `REVIEW_RESULT` no SHA exato. Um BLOCKED volta ao implementador.
6. Com o PASS verificado, o Conductor leva a decisão necessária ao owner.
7. O integrador executa só o que foi autorizado e publica o `INTEGRATION_REPORT`, com os testes na árvore integrada.
8. O Conductor grava o novo Status, confirmado.

## 2. O que o Conductor detecta

| Evento | Como o planejador o mostra |
| --- | --- |
| tarefa nova autorizada | entrada aprovada no manifesto sem Issue (`create_issue`); tarefa do Ledger sem Issue (`unmirrored_ledger_task`). Um Issue só nasce de um rascunho aprovado pelo owner |
| bloqueio | status `BLOCKED` no Ledger, com causa obrigatória; `set_field` para Bloqueado sempre leva a causa (`cause`) |
| revisão pendente | `REVIEW_REQUEST` sem `REVIEW_RESULT` no mesmo SHA (`REVIEW_REQUESTED`) |
| parecer recebido | mensagem nova (`notify_conductor`); o estado vira verificado ou `REVIEW_UNVERIFIED`, com os motivos |
| decisão do owner | `OWNER_DECISION` novo (`owner_decision_recorded`), um registro que o Conductor confirma com o owner |
| dependência concluída | `INTEGRATION_REPORT` com ancestralidade no branch de destino (`INTEGRATED`); SHAs do Ledger conferidos no clone |
| mudança externa | campo diferente do último valor gravado pelo escritor (`external_change`) |

## 3. Mecanismos avaliados

| Mecanismo | Avaliação |
| --- | --- |
| `gh api graphql` | Adotado. O `gh` usa as credenciais que já guarda, sem que o código as veja, e o planejador só envia documentos `query` |
| GraphQL | Adotado. Uma consulta pagina os Issues com os comentários, outra os itens do Project com os campos, e uma terceira lê a configuração: poucas chamadas |
| REST | Não usado: a listagem de Issues mistura pull requests e exige mais chamadas |
| índice de busca | Proibido para deduplicação, porque é eventualmente consistente |
| polling controlado | Recomendado para a primeira ativação: o Conductor roda o planejador num intervalo escolhido por ele e só aciona agentes quando o fingerprint muda |
| snapshots locais | Adotado: `--save-snapshot` grava o que foi lido, e um plano pode ser refeito e auditado offline |
| webhooks | Fora de escopo: exigem um endpoint público e um segredo de assinatura, que a V2 ainda não tem |

## 4. Requisitos do mecanismo futuro

- **Chave de junção:** o ID canônico. O mapeamento local entre o item do Ledger, o número do Issue e o item do Project fica no `sync-state.v1` (§5.3).
- **Sem processamento duplicado e resistente a reinício:** comentários processados e fingerprints ficam no estado. O executor grava o estado de forma atômica, depois de cada operação confirmada por releitura.
- **Sem chamada de IA quando nada mudou:** o plano traz `unchanged: true` quando o fingerprint das entradas é igual ao último registrado. O horário da leitura não entra no fingerprint.
- **Texto como dado:** nenhuma operação nasce de texto livre ([protocolo-handoff.md](protocolo-handoff.md), §3).
- **Mudanças externas preservadas:** viram conflito, nunca sobrescrita.
- **Sem loops:** o escritor reconhece os próprios valores pelo `last_written` e ignora as mudanças que ele mesmo fez.
- **Escritor único de Status:** o Conductor, ou um serviço delegado por ele.

## 5. Formatos

### 5.1 `ledger-snapshot.v1`

É a interface que o Conductor exporta. A exportação v2 do Conductor, de 2026-10-25, e as suas atualizações parciais são exemplos reais aceitos.

- **Serialização:** um subconjunto estrito de YAML, ou JSON (arquivo `.json`). São aceitos:
  - comentários;
  - mapas e listas em bloco, indentados com espaços;
  - listas de mapas;
  - strings entre aspas duplas, com os escapes `\" \\ \/ \b \f \n \r \t \uXXXX`.
- **Recusado, com o número da linha** (a exportação que se afastar do formato falha fechada):
  - valores sem aspas ou entre aspas simples;
  - listas e mapas em linha;
  - âncoras, aliases, tags e blocos `|` ou `>`;
  - mais de um documento;
  - tabulações, chaves repetidas, texto depois das aspas e indentação inesperada.
- **Exportação completa:** um mapa com a lista `tarefas`. As demais chaves (`fonte`, `regras`, `papeis_vigentes`, `identificadores`, `outros_itens_do_work_ledger`, `decisoes_abertas_do_owner`…) são preservadas como metadados. `schema` é opcional; quando presente, vale `factory-distroless.ledger-snapshot.v1`.
- **Atualização parcial:** uma lista de entradas, e a indentação inicial é aceita.
  - Cada entrada substitui por inteiro a de mesmo `id`; campos ausentes na atualização não são herdados.
  - Uma entrada nova é acrescentada.
  - As atualizações são aplicadas na ordem dada, e o plano registra em `replaced` o SHA-256 do arquivo de origem e o do substituto.
- **Entrada:** `id` com a gramática de Task ID, único no arquivo. O planejador lê:

| Campo | Uso |
| --- | --- |
| `titulo`, `aceite_owner` | mostrados no plano |
| `status` | texto livre; só um código inicial em maiúsculas vira Status (tabela abaixo) |
| `responsavel` | o primeiro nome, antes de `;` ou `(`, vira agente canônico; "Kiro Crew" e "Kiro" são `Kiro Worker` |
| `sha_base`, `sha_entrega`, `sha_alvo`, `sha_revisado`, `entregas_anteriores` | todo SHA de 40 hex citado precisa existir no clone |
| `revisao` | texto ou lista; formas reconhecidas: `<sha>: <TOKEN> PASS\|BLOCKED`, `<TOKEN> PASS\|BLOCKED em <sha>` e `<TOKEN>_REVIEW PASS\|BLOCKED` com `sha_revisado`. Também `<sha>: …` sem resultado (revisão pedida). O SHA curto precisa resolver no clone, e "confirmado pelo owner" no mesmo texto marca a confirmação |
| `causa`, `bloqueio`, `motivo` | causa de um `BLOCKED`, quando ela não vem depois do código |

Os demais campos são preservados, sem efeito.

| Código inicial do `status` | Status equivalente |
| --- | --- |
| `BACKLOG` | Backlog |
| `IN_PROGRESS`, `CORRECTION_REQUIRED` | Em andamento |
| `REVIEW_PENDING` | Em revisão |
| `NEEDS_OWNER` | Precisa de você |
| `BLOCKED` (causa obrigatória: o texto depois do código ou `causa`) | Bloqueado |

Qualquer outro texto, como `ACCEPTED`, `ENTREGUE` ou uma frase em minúsculas, não vira Status. O planejador o mostra (`ledger_status_unmapped`) e mantém o Status aprovado. Exemplo sintético: `tools/projects_sync/examples/ledger-snapshot.v1.yaml`.

### 5.2 Manifesto de publicação

`factory-distroless.pilot-manifest.v1` ou `v2`, em JSON. A lista `issues` tem uma entrada por rascunho, com os campos:

- `file`, relativo ao manifesto;
- `task` e `increment`;
- `title`;
- `status`, `status_cause`, `frente`, `prioridade` e `agente`;
- `sha256`;
- `approval`, com `by` e `sha256`.

Regras:

- Uma entrada só está aprovada com `approval.by` igual a `owner` e `approval.sha256` igual a `sha256`.
- O planejador recalcula o SHA-256 do arquivo e recusa o rascunho alterado depois da aprovação.
- Sem aprovação, a entrada só gera o sinal `awaiting_publication_approval`.

### 5.3 `sync-state.v1`

O estado é gravado só pelo executor autorizado (futuro), nunca pelo planejador.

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

É o que `--save-snapshot` grava:

- `project`: campos, opções e workflows;
- `issues`: abertos e fechados, com os comentários;
- `items`: inclusive arquivados, com Status, Frente, Prioridade e Agente responsável;
- `complete`: por fonte (`project`, `issues`, `comments`, `items`);
- `errors`: já mascarados;
- `fetched_at`.

### 5.5 `sync-plan.v1`

| Chave | Conteúdo |
| --- | --- |
| `preconditions` | `github-complete` (todas as fontes lidas até o fim), `native-workflows-disabled` e, com Ledger, `ledger-valid` |
| `operations` | o que um escritor autorizado faria. Cada operação lista `requires`, `executable` e `blocked_by` |
| `conflicts` | `duplicate_issue`, `external_change`, `item_archived`, `mapped_issue_missing`, `mapping_mismatch`, `scope_change_without_owner_decision` |
| `invalid` | `manifest_entry`, `ledger_task`, `message`, `issue_body`, `status_without_acceptance` |
| `ignored` | `author_not_allowlisted`, `forged_marker`, `foreign_marker`, `malformed_marker` |
| `signals` | informação para o Conductor, por exemplo `awaiting_publication_approval`, `review_unverified`, `owner_decision_recorded`, `ledger_status_unmapped`, `ledger_status_differs`, `ledger_agent_differs`, `unmirrored_ledger_task`, `not_in_ledger`, `unmanaged_issue` e `unmanaged_item` |
| `tasks` | por chave: valores aprovados e atuais, visão do Ledger e estados técnicos derivados |
| `fingerprint`, `unchanged`, `partial`, `summary` | controle da execução |

| Operação | Exige | Significado |
| --- | --- | --- |
| `record_mapping` | `github-complete` | adotar um Issue canônico que já existe; só estado local |
| `reconcile_issue` | nada | ler de novo antes de decidir; nunca criar às cegas |
| `create_issue` | `github-complete`, `native-workflows-disabled` | criar o Issue de um rascunho aprovado (`body_file`, `body_sha256`) |
| `add_to_project` | idem | vincular o Issue ao Project |
| `set_field` | idem | gravar um campo, com `expected_current`, `field_id` e `option_id` |
| `notify_conductor` | nada | avisar o Conductor de uma mensagem nova e válida |

O planejador não tem operação de fechar, apagar, mergear, publicar ou operar AWS. Uma falha de leitura marca o plano como `partial`: nenhuma criação é planejada, e a ausência vira `reconcile_issue`.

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
  --manifest manifest.json --state sync-state.json --git-dir . --out plan.json
```

**Plano contra o Project real**, só leitura:

```sh
PYTHONPATH=tools python3.12 -B -m projects_sync plan --live \
  --ledger ledger-export.yaml --ledger-update ledger-update.yaml \
  --manifest manifest.json --git-dir . --save-snapshot github.json --out plan.json
```

Saídas: o plano em JSON, ordenado e determinístico, e um resumo de uma linha no stderr.

| Código de saída | Significado |
| --- | --- |
| 0 | plano escrito a partir de entradas completas |
| 2 | erro de uso |
| 3 | plano escrito a partir de uma leitura parcial |
| 4 | entrada fora do formato, arquivo ausente ou diretório que não é um clone Git |

O `-B` evita `__pycache__` na árvore. O plano e o snapshot não contêm credenciais: a ferramenta não lê variáveis de ambiente, e as mensagens de erro são mascaradas. Mesmo assim, ficam fora do repositório, na área de saída da frente, e não são publicados.

**Limites conhecidos:**

- Não há executor: aplicar um plano é tarefa de uma rodada própria, sob o escritor único.
- O status do Ledger é texto livre: só os códigos iniciais da §5.1 viram Status, e as revisões só são reconhecidas nas formas listadas.
- Uma tarefa do Ledger corresponde a um Issue sem incremento; tarefas com vários incrementos ficam para uma versão posterior do formato.
- Os campos e workflows do Project são lidos até 100; acima disso, a leitura do Project fica incompleta. Os valores de campo de cada item são lidos até 50.
- Limites de taxa do GitHub não são tratados: um erro marca a fonte como incompleta, e o plano como parcial.
