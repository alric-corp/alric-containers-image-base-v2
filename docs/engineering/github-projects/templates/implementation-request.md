<!-- factory-distroless:v1 msg=IMPLEMENTATION_REQUEST task=<TASK-ID> sha=<SHA-base, 40 hex> -->
## HANDOFF — IMPLEMENTATION_REQUEST

- agente: <Kiro Worker, Codex, Claude Code ou GitHub Copilot>
- solicitante: <Kiro Conductor ou Owner>
- base_sha: <SHA-base, 40 hex, igual ao do marcador>
- branch: <branch nova>
- worktree: <nome lógico da worktree>

### Objetivo

<O que entregar.>

### Contrato

<Contratos e seções que a entrega cumpre.>

### Arquivos autorizados

- `<caminho>`

### Testes exigidos

<Suítes, versões do Python, contagens esperadas e 0 skips.>

### Limites

<O que é proibido: AWS, push, PR, merge, arquivos fora da lista.>

### Critérios de entrega

<Como a entrega é reconhecida: commits locais, relatório e SHA final.>
