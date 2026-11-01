<!-- factory-distroless:v1 msg=IMPLEMENTATION_REPORT task=<TASK-ID> sha=<SHA final, 40 hex> -->
## HANDOFF — IMPLEMENTATION_REPORT

- agente: <Kiro Worker, Codex, Claude Code ou GitHub Copilot>
- base_sha: <SHA-base, 40 hex>
- final_sha: <SHA final, 40 hex, igual ao do marcador>
- testes: <contagens reais por versão, por exemplo 3.12 98/98; 3.15 98/98; 0 skips>

### Delta

<Commits desde o SHA-base e o que cada um muda.>

### Arquivos alterados

- `<caminho>`

### Testes executados

<Comandos e o fim da saída.>

### Efeitos produzidos

<Escritas locais, artefatos fora do repositório; "nenhum efeito remoto" quando for o caso.>

### Limitações

<O que a entrega não cobre ou não prova.>

### Impedimentos

<O que bloqueia a revisão ou a integração; "nenhum" quando for o caso.>
