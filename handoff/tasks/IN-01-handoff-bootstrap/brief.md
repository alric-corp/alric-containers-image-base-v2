# IN-01 — bootstrap do handoff compartilhado

Transcrição do contrato recebido do Conductor para a tarefa IN-01.

## Identificação

| Campo | Valor |
| --- | --- |
| ID | IN-01 |
| Goal | Factory Distroless V2 bootstrap |
| Worker | Kiro Crew (`kirocrew-worker`) |
| Worktree | `/Users/tomasalric/Desktop/distroless-solution/worktrees-v2/kiro-handoff-bootstrap` |
| Branch | `v2-05/kiro-handoff-bootstrap` |
| SHA-base | `14ac194fd59ed978b426a9e5947406fa987284ad` |

## Condição de aceite

`human_approval` pelo owner, exigindo parecer **PASS** do Codex no SHA exato da
entrega, informado no Work Ledger. O `done` do worker é uma afirmação; o aceite é
do owner. O worker não contata o Codex: o owner aciona a revisão.

## Objetivo

Criar o bootstrap do handoff compartilhado entre Kiro Crew, Codex e Conductor, em
commits locais, numa worktree nova e exclusiva. Documentação em português;
mensagens de commit em inglês.

## Autorizado pelo owner (2026-10-24), e nada além disto

1. Conferir antes, só lendo, que **não** existem o caminho da worktree nem a
   branch `v2-05/kiro-handoff-bootstrap`. Se um existir: parar e reportar
   `blocked`.
2. Criar a worktree e a branch numa só operação, a partir do SHA-base exato
   (`git worktree add -b ... 14ac194...`).
3. Preflight na worktree nova (acordo §4): `pwd -P`, `git rev-parse
   --show-toplevel`, `git branch --show-current`, `git rev-parse HEAD`
   (= `14ac194...`), `git status --short` (limpo). Divergiu: parar e reportar.
4. Escrever e commitar somente os 6 caminhos da allowlist.

## Allowlist (6 caminhos)

- `AGENTS.md` (novo)
- `CONTRIBUTORS.md` (novo)
- `handoff/README.md` (novo)
- `handoff/tasks/IN-01-handoff-bootstrap/brief.md` (novo)
- `handoff/tasks/IN-01-handoff-bootstrap/report.md` (novo)
- `docs/engineering/acordo-de-trabalho.md` (emenda mínima)

## Proibido

- Tocar o checkout principal (inclusive `.kiro/` e `docs/` não rastreados),
  `develop` e as worktrees `kiro-contracts`, `codex-domain` e `claude-foundation`.
- `clean`, `reset`, `restore`, `stash`, `rebase`, `force`, `checkout` de outra
  branch, `merge`, `cherry-pick`, `tag`, `push`, PR, `fetch`, AWS.
- `git add -A` ou `git add .`. Stage só por caminho explícito; nunca `_out/`,
  `.venv/`, `__pycache__/`, `.kiro/settings/`, logs.
- Alterar quadro (`tarefas-v2-00.md`), roadmap, README, contratos ou qualquer
  arquivo fora da allowlist. Não duplicar roadmap, quadro nem contratos.
- Saídas temporárias só em `_out/kiro/IN-01/` dentro da worktree nova.

## Commits e validação

- Conventional Commits em inglês, corpo explicando o porquê, trailer
  `Co-Authored-By: Kiro <kiro@kirocrew.local>`; autor Git = identidade já
  configurada.
- `git diff --name-only 14ac194..HEAD` = exatamente os 6 caminhos;
  `git diff --check` limpo.
- Suíte: os mesmos 636 IDs de `14ac194`, 0 falhas, 0 erros, 0 skips, em 3.12 e
  3.15 (`python -m unittest discover -s tests -t .` com `PYTHONPATH=src` ou venv
  dentro da worktree nova, ignorado pelo `.gitignore`).
- Working tree limpa no fim.

## Reporte

- `work_report status=progress` ao criar a worktree e ao commitar.
- `done` só com tudo verificado, com `artifacts`: worktree, branch, base_sha,
  final_sha, commits, report_path, suite_312, suite_315. Sem `pr`.
- Aprovação expirou: `blocked` com `reason=approval`. Decisão necessária:
  `question`.

## Conteúdo dos arquivos

Resumo das fontes normativas citadas em cada arquivo:

- **AGENTS.md** — regras permanentes, cada uma citando a fonte normativa (seção
  do acordo ou contrato); sem estado de tarefa.
- **handoff/README.md** — protocolo, precedência, layout, ciclo, regra de SHA sem
  autorreferência, leitura de `develop` antes do preflight, parecer do Codex e
  canal de bloqueios.
- **CONTRIBUTORS.md** — contribuições com evidência verificável (autores Git e
  trailers `Co-Authored-By`), sem e-mails/handles, com "nenhuma contribuição
  localizada" para quem não tem evidência.
- **docs/engineering/acordo-de-trabalho.md** — emenda mínima datada "owner,
  2026-10-24", mantendo o resto byte a byte igual.
- **brief.md** — esta transcrição. **report.md** — relatório do acordo §10, sem o
  SHA do próprio commit.
