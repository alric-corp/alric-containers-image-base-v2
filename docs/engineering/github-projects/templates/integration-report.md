<!-- factory-distroless:v1 msg=INTEGRATION_REPORT task=<TASK-ID> sha=<SHA integrado, 40 hex> -->
## HANDOFF — INTEGRATION_REPORT

- integrador: <Kiro Worker, Claude Code ou Owner>
- integrated_sha: <SHA integrado, 40 hex, igual ao do marcador>
- branch_destino: <branch de destino>
- forma: <merge --no-ff de um SHA exato, merge --ff-only, outra forma autorizada>
- testes: <contagens reais na árvore integrada, por versão>

### Evidências

<Ancestralidade (`git merge-base --is-ancestor`), diff conferido e autorização recebida.>

### Pendências

<O que falta: publicação, aceite, outras integrações; "nenhuma" quando for o caso.>
