# IN-01 — relatório de entrega

Relatório no formato do acordo §10. Esta entrega é um commit único de bootstrap na
branch; por isso o `report.md` cita apenas o SHA-base. O SHA final da entrega é
registrado no Work Ledger (`work_report`) depois do commit — nunca aqui, pela
regra de SHA sem autorreferência (`handoff/README.md`).

## Worktree utilizada

`/Users/tomasalric/Desktop/distroless-solution/worktrees-v2/kiro-handoff-bootstrap`

## Branch e SHA inicial

- Branch: `v2-05/kiro-handoff-bootstrap`.
- SHA-base: `14ac194fd59ed978b426a9e5947406fa987284ad`.
- Commits anteriores na branch antes desta entrega: nenhum (branch criada a partir
  do SHA-base; esta é a primeira entrega).

## Arquivos modificados

Exatamente 6 caminhos, conforme a allowlist:

1. `AGENTS.md` (novo) — regras permanentes, cada uma citando a fonte normativa.
2. `CONTRIBUTORS.md` (novo) — contribuições com evidência verificável de Git.
3. `handoff/README.md` (novo) — protocolo de entrega.
4. `handoff/tasks/IN-01-handoff-bootstrap/brief.md` (novo) — transcrição do
   contrato.
5. `handoff/tasks/IN-01-handoff-bootstrap/report.md` (novo) — este relatório.
6. `docs/engineering/acordo-de-trabalho.md` — emenda mínima (apenas acréscimo da
   §13; o restante permanece byte a byte igual).

Verificação do conjunto: `git diff --name-only 14ac194..HEAD` retorna exatamente
esses 6 caminhos, e `git diff --check` fica limpo (registro no Work Ledger).

## Testes executados (com o fim da saída)

Suíte `unittest` com `PYTHONPATH=src python -m unittest discover -s tests -t .`,
sem instalação, árvore limpa.

- Python 3.12.13:
  ```
  Ran 636 tests in 2.517s

  OK
  ```
- Python 3.15.0:
  ```
  Ran 636 tests in 2.438s

  OK
  ```

Conferência adicional: o conjunto de IDs coletados é de 636 IDs únicos, idêntico
entre 3.12 e 3.15 e idêntico ao conjunto de IDs do SHA-base `14ac194`
(diff vazio). 0 falhas, 0 erros, 0 skips. Esta entrega é somente de documentação:
não adiciona nem remove testes.

## Estado da working tree

Limpa ao final (`git status --short` vazio após o commit). Saídas temporárias, se
houver, confinadas a `_out/kiro/IN-01/` e ignoradas pelo `.gitignore`.

## Dependências para integração

Nenhuma dependência de código ou de outra entrega. A integração ao `develop` é por
`git merge --ff-only` até o SHA aceito, executada pelo owner ou por delegação
explícita, após o parecer PASS do Codex no SHA exato.

## Pedidos a outros responsáveis

Nenhum. O worker não contata o Codex; o owner aciona a revisão independente sobre
o SHA final registrado no Work Ledger.
