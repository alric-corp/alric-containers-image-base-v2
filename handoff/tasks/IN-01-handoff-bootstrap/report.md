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

## Correção F1 (owner, 2026-10-24)

O Codex revisou de forma independente o SHA `6ac88679d91222a43e043c4146031caa7c0709c6`
(primeira entrega da IN-01) e retornou `IN_01_REVIEW: BLOCKED`, achado F1
(severidade média): conflito de precedência normativa entre os papéis antigos de
integração/coordenação atribuídos ao Codex no acordo e a nova atribuição ao Kiro
Crew. O owner marcou a IN-01 como CORRECTION_REQUIRED (2026-10-24 23:23).

Correção de escopo exclusivamente normativo, por commit corretivo novo sobre
`6ac8867` (sem amend, rebase ou reset), limitada à allowlist da IN-01:

- `docs/engineering/acordo-de-trabalho.md`: acréscimo, no §13, do ponto
  **Precedência dos papéis (owner, 2026-10-24)**, que torna a atribuição atual
  (Kiro Crew integra; Conductor coordena; Codex revisa; owner aceita; Claude fora)
  prevalente, a partir de 2026-10-24, sobre as menções anteriores que davam
  integração/coordenação ao Codex — a linha **Vigência** do cabeçalho, a linha
  **Integração e contratos compartilhados** da tabela de §1 e a passagem de §1 em
  que o Codex "publica a base, coordena entregas e integra localmente". Esses
  trechos ficam preservados como registro histórico; deixam de valer apenas como
  atribuição vigente. Nenhuma regra técnica ou de segurança foi tocada; a
  precedência normativa (contratos > acordo > AGENTS.md > brief) permanece.

Verificação documental (sem campanha extensa): nenhum teste lê os arquivos da
entrega (AGENTS.md, CONTRIBUTORS.md, handoff/, acordo) — a única ocorrência em
`tests/` é um comentário de docstring em `tests/architecture/test_boundaries.py`;
por isso a suíte não foi reexecutada nesta correção. O SHA final deste commit
corretivo é registrado no Work Ledger (`work_report`), nunca aqui.

## Correção F1 — 2ª rodada, allowlist ampliada (owner, 2026-10-25)

O Codex revisou `6ac8867` e, depois, a 1ª correção em
`ab82c31f0e625d1be544122b39e56e091a2918cb`, retornando `IN_01_F1_REVIEW: BLOCKED`:
a cláusula do §13 resolveu a contradição dentro do acordo, mas os contratos (de
maior precedência) ainda atribuíam a integração ao Codex. O worker reportou
`question` ao encontrar o mesmo tipo de atribuição vigente fora da allowlist; o
owner (2026-10-25 00:25) confirmou os papéis (Conductor coordena; Kiro Crew
implementa o autorizado e integra; Codex revisa; owner decide e aceita; Claude
histórico) e ampliou a allowlist, só para esta correção, com oito arquivos de
`docs/engineering/`.

Correção de escopo exclusivamente normativo, por commit corretivo novo sobre
`ab82c31` (sem amend, rebase ou reset). Foram alterados **apenas** trechos que
atribuíam a **responsabilidade atual de integração ou coordenação** ao Codex ou ao
Claude, harmonizando-os com os papéis vigentes:

- `roadmap-v2.md`: forma de trabalho, passo de publicação da base e a linha de
  responsabilidades do Codex (integração/coordenação → Conductor/Kiro; revisão e
  implementação do driver S3 preservadas com o Codex).
- `tarefas-v2-00.md`: linhas AWS-CONTRACTS, CO-06 e o parágrafo "Rodada sem
  Claude" (coordenação → Conductor, integração → Kiro Crew; driver S3 segue Codex).
- `contrato-casos-de-uso-cl-05.md`: a linha "Responsável" (fundação de Claude
  marcada como histórica; integração vigente do Kiro Crew).
- `contrato-ambiente-aws-cl-10.md`: "Responsáveis", o passo 1 (publicação →
  Conductor), o passo 4 (gate/integração → Kiro Crew) e a pré-condição §8.1.
- `contrato-transporte-s3-cl-11.md`: "Responsáveis", o passo 1 (publicação →
  Conductor), o passo 4 (gate → Kiro Crew) e o passo 6 (integração → Kiro Crew,
  revisão do runner preservada com o Codex).

Preservados sem alteração: as atribuições de revisão ao Codex; a implementação do
driver S3 e as atribuições de implementação futura ligadas à decisão C ainda
aberta (a "fila do Codex" em CL-08 e CL-13, "implementação e testes: Codex" em
CL-09); as referências históricas de trabalho já feito (linhas "INTEGRADA
(`sha`, merge `sha`)" e a procedência das consolidações); requisitos técnicos,
IAM, S3, segurança, critérios de aceite e a precedência contratos > acordo >
AGENTS.md > brief. Nenhum código, teste, modelo, porta, infraestrutura ou política
AWS foi tocado. O SHA final desta correção é registrado no Work Ledger, nunca aqui.

## Correção F1 — 3ª rodada, complementação dirigida (owner, 2026-10-25)

Complementação final do F1 sobre `be94fdbdf79a1190f65d3ff9551f08b6ee287179`,
preservando todas as alterações dele. Três ocorrências dirigidas:

- **CL-09 L10 — atribuição atual corrigida.** A integração da CL-09/CO-07 é
  pendente (quadro: "CO-07 NÃO INICIADA"; o ponto de partida da CO-07 é um SHA
  futuro do integrador, §Ponto de partida), logo é responsabilidade vigente.
  Troquei "contrato e integração: Claude" por "contrato: Claude (histórico);
  integração: Kiro Crew (acordo §13, owner 2026-10-24)". A implementação da CO-07
  pelo Codex (decisão C aberta) e a revisão independente do Kiro foram
  preservadas.
- **CL-13 L9 — referência histórica preservada.** "contrato e docstrings de
  `ports.py` (§9), já publicadas: Claude, integrador" descreve uma publicação
  efetivamente realizada: as docstrings §9 (`read_stable`/`write_stable`) já
  estão em `src/distroless_factory/lifecycle/ports.py` (desde `872d626`), e o
  próprio §13.3 registra "Feita: o integrador aplicou as docstrings do §9... no
  commit que publica este contrato". O contrato foi publicado em `885841d`/
  `73c570c` (Co-Authored-By: Codex, o integrador de então). É fato histórico, sem
  autoridade sobre integrações futuras; não foi alterado. As atribuições
  operacionais futuras na mesma linha são de implementação/revisão (CO-08 Codex;
  KI-07/KI-10 Kiro), não de integração a Claude.
- **Roadmap L125 (M4-11) — atribuição futura fora do escopo.** É atribuição
  futura de implementação (empacotamento da CLI), dependente de planejamento, não
  autoridade atual de integração; fora do F1. Não alterada; fica como pendência
  separada.

Nada de substituição global de nomes nem de reescrita de fatos históricos.
Preservadas as alterações de `be94fdb`, os requisitos técnicos, IAM, S3,
segurança, critérios de aceite e a precedência contratos > acordo > AGENTS.md >
brief. Nenhum código, teste, modelo, porta, infraestrutura ou política AWS
tocado. O SHA final é registrado no Work Ledger, nunca aqui.
