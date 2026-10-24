# CONTRIBUTORS.md — contribuições efetivas

Este documento reconhece as contribuições efetivas ao repositório, **somente com
evidência verificável**: autores Git e trailers `Co-Authored-By` extraídos de
`git log --all` (leitura), além de documentos do próprio repositório. Nenhuma
contribuição, identidade ou handle é inventado; e-mails e handles não são
reproduzidos aqui. Nenhum commit histórico foi reescrito.

Evidência coletada em 2026-10-24 sobre o histórico visível em todas as refs locais
(base da coleta: `14ac194`). Total de commits em `git rev-list --all --count`:
**102**.

Fontes de evidência:

- autoria Git: `git log --all --format='%an <%ae>'`;
- coautoria: `git log --all --format='%(trailers:key=Co-Authored-By,valueonly)'`.

## Humanos

### Tomas Alric (owner)

- **Tipo:** autor Git de todos os commits; decide arquitetura e dá o aceite final.
- **Autoria Git:** 102 de 102 commits, sob duas identidades de autor:
  - 101 commits como `Tomas Alric` (identidade de e-mail principal).
    Exemplos: `214ffbd`, `9595fe3`, `14ac194`.
  - 1 commit como `Tomas Alric` (identidade de e-mail GitHub `noreply`).
    Exemplo: `7d1a379`.

## Agentes (coautoria por trailer `Co-Authored-By`)

As contagens abaixo são de trailers `Co-Authored-By`, não de autoria Git.

### Claude (Anthropic)

- **Tipo:** integração e fundação (histórico); fora desta rodada.
- **Trailers:** 70 no total, sob dois nomes de modelo:
  - `Claude Opus 5.5` — 63 trailers. Exemplos: `30235dd`, `0f433f3`.
  - `Claude Fable 5.1` — 7 trailers. Exemplos: `bd0a24d`, `f4cb616`.

### Codex (OpenAI)

- **Tipo:** implementação de componentes e revisão independente.
- **Trailers:** 15, sob o nome `Codex`. Exemplos: `14ac194`, `5cb6db8`.

### Kiro Crew

- **Tipo:** implementação, testes e revisão de componentes atribuídos.
- **Trailers:** 16 no total, sob três identidades de modelo:
  - `Kiro` (`kirocrew.local`) — 12 trailers. Exemplos: `214ffbd`, `9595fe3`.
  - `Kiro` (`kiro.dev`) — 3 trailers. Exemplos: `dc822ff`, `0d33729`.
  - `Kiro` (`kirodotdev.com`) — 1 trailer. Exemplo: `a15aee4`.

### GitHub Copilot

- Nenhuma contribuição localizada no histórico em `14ac194`: não há autoria Git
  nem trailer `Co-Authored-By` atribuível ao GitHub Copilot em
  `git log --all`.
