# handoff/ — protocolo de entrega entre agentes

Esta pasta é o protocolo de entrega entre os agentes da V2. **Ela não é fonte de
status.** O estado integrado vive no quadro, as tarefas em andamento no Work
Ledger e o plano no roadmap. O `handoff/` guarda apenas as evidências de cada
tarefa, sempre citadas por SHA completo.

## Precedência

Contratos > acordo de trabalho > AGENTS.md > brief. Em conflito, vale a fonte de
maior precedência.

## Onde está o status

- **Estado integrado:** no quadro de tarefas (`docs/engineering/tarefas-v2-00.md`).
- **Tarefas em andamento:** no Work Ledger do Conductor.
- **Plano:** no roadmap (`docs/engineering/roadmap-v2.md`).
- **Evidências:** aqui, em `handoff/tasks/<ID>-<slug>/`, citadas por SHA.

O handoff nunca duplica quadro, roadmap nem contratos.

## Layout

```
handoff/tasks/<ID>-<slug>/
  brief.md    — o contrato da tarefa
  report.md   — o relatório da entrega (acordo §10)
  review.md   — o parecer, escrito pelo revisor
```

- **brief.md** — SHA-base, branch, worktree, allowlist de caminhos, condição de
  aceite e limites (o que é proibido). Transcrição do contrato recebido do
  Conductor.
- **report.md** — relatório de entrega no formato do acordo §10: worktree, branch
  e SHA inicial, arquivos modificados, testes executados com o fim da saída, SHA
  final, estado da working tree, dependências para integração e pedidos a outros
  responsáveis.
- **review.md** — o parecer da revisão independente, escrito pelo revisor, no SHA
  exato revisado.

## Ciclo de uma tarefa

brief → preflight → implementação → report → revisão do Codex no SHA exato →
integração → aceite do owner → `develop` por `merge --ff-only` → quadro
atualizado.

## Regra de SHA sem autorreferência

Um `report.md` **nunca** contém o SHA do commit que o cria — seria uma
autorreferência impossível de preencher antes do próprio commit existir. O
`report.md` lista o SHA-base e os SHAs dos commits anteriores da entrega. O SHA
final da entrega é registrado no Work Ledger (via `work_report`) depois do
commit, e é citado por referências posteriores (o parecer e a integração).

## Branches antigas não recebem arquivos criados no `develop`

Nenhum arquivo criado no `develop` é retroaplicado a uma branch antiga. Em vez
disso:

- toda tarefa lê `git show develop:AGENTS.md` e `git show develop:handoff/README.md`
  antes do preflight (até este bootstrap entrar no `develop`, a referência é o SHA
  aceito desta tarefa);
- branches novas saem do `develop`;
- nenhuma branch antiga é rebaseada.

## Parecer do Codex

O `review.md` é commitado pelo próprio Codex, numa branch própria criada a partir
do SHA revisado. A ancestralidade dessa branch prova o SHA sobre o qual o parecer
foi dado (`git merge-base --is-ancestor`).

## Bloqueios e perguntas

Os bloqueios e as perguntas vão pelo Work Ledger (`work_report` com
`blocked`/`question` e motivo) e são registrados na seção de bloqueios do
`report.md`. O handoff não é canal de decisão: a decisão volta pelo Conductor e
pelo owner.
