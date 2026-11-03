# Formato canônico do Issue

Um Issue por tarefa, ou por incremento quando o mesmo Task ID tem mais de um. O corpo é normativo; o histórico de execução vai nos comentários de protocolo ([protocolo-handoff.md](protocolo-handoff.md)). Modelo: [templates/issue.md](templates/issue.md).

## 1. Título

`[<TASK-ID>] <nome do incremento>`, por exemplo `[CO-06-F] Correção dos 2 defeitos P2 do verificador de planos Terraform da CO-06`.

O título segue o do Work Ledger, com uma exceção: um SHA não publicado no título aparece completo ou sai dele.

## 2. Marcador canônico e ID

A primeira linha do corpo é o marcador, invisível na renderização:

```
<!-- factory-distroless:v1 org=alric-corp repo=alric-containers-image-base-v2 task=CO-06 increment=terraform-foundation-dev -->
```

- `task` segue a gramática `(IN|CL|CO|KI)-NN`, com uma letra opcional e um sufixo opcional em maiúsculas. Exemplos válidos: `CL-16`, `CL-05A`, `CO-06-F`, `CO-06-R`.
- `increment` é opcional. Só aparece quando o mesmo Task ID tem mais de um Issue, como um slug em minúsculas com hífens.
- A identidade canônica é organização + repositório + Task ID, mais o incremento quando houver: `alric-corp/alric-containers-image-base-v2#CO-06/terraform-foundation-dev`.

O marcador só vale nas condições abaixo. Qualquer outra forma é ignorada e registrada pelo planejador:

| Forma | Tratamento |
| --- | --- |
| exatamente na primeira linha, sem espaços a mais, num Issue criado por autor da allowlist (`TomasAlric`) | canônico |
| de outra organização ou repositório | `foreign_marker` |
| primeira linha parecida com um marcador, mas fora da gramática | `malformed_marker` |
| abaixo da primeira linha | `forged_marker` |
| em Issue de autor fora da allowlist | `author_not_allowlisted` |

## 3. Corpo

Seções obrigatórias, com estes títulos exatos e nesta ordem:

| Seção | Conteúdo |
| --- | --- |
| `## 1. Identidade` | repositório, Task ID, Project, Frente e incremento |
| `## 2. Objetivo` | o resultado esperado |
| `## 3. Contexto` | origem, decisões e fatos verificáveis que explicam a tarefa |
| `## 4. Escopo autorizado` | o que pode ser feito e onde |
| `## 5. Fora de escopo` | o que não pode, mesmo que pareça adjacente |
| `## 6. Dependências` | tarefas, decisões e recursos de que a tarefa depende |
| `## 7. Critérios de aceite` | condições objetivas e verificáveis |
| `## 8. Handoff` | agente responsável, revisor, branch, worktree pelo nome lógico, SHA-base completo, arquivos autorizados, contratos aplicáveis, testes exigidos e restrições operacionais |
| `## 9. Evidências` | resultados verificáveis; o que for anterior à publicação aparece como histórico |
| `## 10. Decisão do owner` | aceito, rejeitado ou pendente, com referência à decisão efetivamente recebida |
| `## 11. Próxima ação` | quem faz o quê em seguida |

Regras do corpo:

- O corpo é normativo. Depois que a implementação começa, ele não é substituído por relatórios.
- Os critérios de aceite não mudam em silêncio. Uma mudança de escopo exige um `OWNER_DECISION` de `mudanca_de_escopo` que cite o SHA-256 do corpo novo. Sem ele, o planejador registra o conflito `scope_change_without_owner_decision`.
- SHAs não publicados aparecem com 40 caracteres, sem URL e sem forma curta.
- Status, Prioridade e Agente responsável moram nos campos do Project, não no corpo; o corpo traz o agente responsável e o revisor na seção 8.
- O conteúdo passa pela varredura de divulgação ([README.md](README.md), §8).

## 4. Deduplicação e idempotência

- Antes de criar um Issue, listam-se todos os Issues, abertos e fechados, até a última página, sem o índice de busca, que é eventualmente consistente. O marcador é procurado localmente.
- Também são listados os itens do Project, inclusive arquivados, até a última página. Uma listagem parcial não é inventário.
- Se um Issue canônico já carrega a chave, ele nunca é recriado nem adotado automaticamente: sem mapeamento no estado do escritor, é o conflito `adoption_required`, que o Conductor resolve com o owner.
- Se a criação teve resultado indeterminado (resposta perdida, tempo esgotado), a próxima ação é reconciliar por leitura (`reconcile_issue`). O Issue que aparecer com o SHA-256 de corpo da criação pendente é registrado (`record_mapping`); outro corpo é `adoption_required`. Só se tenta de novo com a ausência confirmada por uma listagem completa.
- Dois Issues canônicos com a mesma chave são um conflito (`duplicate_issue`). A chave fica em quarentena: nada é planejado, derivado nem notificado para ela até restar um.
- Comentários e itens são deduplicados pelo node ID, inclusive quando a mesma página volta repetida.
- Vincular ao Project (`addProjectV2ItemById`) é idempotente e devolve o item existente.

## 5. Publicação

1. Só se publica um rascunho aprovado pelo owner, identificado pelo SHA-256 registrado no manifesto de publicação, com a aprovação repetindo o título e os valores dos campos. Nunca se publica a listagem de um diretório.
2. O rascunho é o Issue da entrada: marcador canônico deste repositório com o mesmo Task ID e incremento, e as 11 seções.
3. A publicação exige a confirmação estruturada `publicacao` do owner na exportação confiável do Work Ledger, com o digest exato do payload de publicação: organização, repositório, Project, Task ID, incremento, título, SHA-256 do corpo e os quatro campos ([sincronizacao.md](sincronizacao.md), §5.2). Sem ela, as operações ficam pendentes e nada é executável. Um PASS técnico não libera a publicação.
4. Imediatamente antes de criar:
   - confirmar o SHA-256 do arquivo;
   - confirmar que os workflows nativos estão desativados;
   - confirmar que o ID canônico não existe;
   - confirmar que a reconciliação não tem conflito para a chave.
5. Criar com o título aprovado e `--body-file` apontando para o rascunho, e registrar o número e o node ID.
6. Vincular ao Project e registrar o ID do item.
7. Preencher Frente, Prioridade, Agente responsável e Status.
8. Esperar alguns segundos e reler os campos, para confirmar que nenhuma automação os alterou.
9. Conferir o corpo publicado contra o rascunho aprovado e registrar no estado do escritor o SHA-256 do corpo como o GitHub o devolve.
