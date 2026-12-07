# AGENTS.md — regras permanentes dos agentes da V2

Este arquivo reúne as regras permanentes de operação dos agentes. Cada regra cita
sua fonte normativa (seção do acordo de trabalho ou contrato). **O AGENTS.md não
guarda estado de tarefa:** o estado integrado está no quadro, as tarefas em
andamento no Work Ledger e o plano no roadmap.

Precedência normativa: **contratos > acordo de trabalho > AGENTS.md > brief.** Em
conflito, vale a fonte de maior precedência; este arquivo nunca sobrepõe o acordo
([`docs/engineering/acordo-de-trabalho.md`](docs/engineering/acordo-de-trabalho.md))
nem os contratos (`contrato-*.md`).

## 1. Papéis

- O **owner** decide a arquitetura e dá o aceite final de cada entrega
  (acordo §1, gate único de aceite; §6.7).
- O **Conductor** é o único que organiza e delega tarefas e mantém o Work Ledger.
  Nenhum outro agente cria, atribui ou fecha itens de trabalho.
- **Kiro Crew** implementa e integra componentes e testes quando atribuído
  expressamente por contrato/tarefa (acordo §1).
- **Codex** revisa de forma independente as entregas sensíveis e os componentes
  que não implementou (acordo §1, revisão independente).
- **Claude Code** é implementador elegível, em paralelo com o Kiro Worker, em
  tarefa, branch e worktree próprias. Sua worktree e sua branch anteriores
  (`v2-00/claude-foundation`) permanecem histórico somente de leitura: não recebem
  implementação nem integração (acordo §1, §3; §13 — distribuição operacional de
  2026-11-01).
- **GitHub Copilot** é autor da arquitetura, dos contratos e das especificações das
  tarefas atribuídas a ele: a CL-17 (#61) e a CL-18 (#62), e a autoria futura da
  CL-12 (#24) e da CL-14 (#25). A revisão independente dessas entregas é do Codex;
  nenhum implementador aprova a própria entrega (acordo §1 — distribuição
  operacional de 2026-11-01, decisão do owner).
- **Kiro** é autor da CL-15 (#23), no lugar do GitHub Copilot, só para essa entrega
  (decisão do owner A6 de 2026-12-07, #23/7474600710). A revisão independente é do
  Codex, e os critérios de aceite e os testes T-2 a T-8 da CL-15 não mudam.

## 2. Escrita restrita à worktree e à allowlist

Cada agente escreve somente na própria worktree autorizada e nos caminhos da
allowlist da tarefa. Compartilhar o repositório Git ou ter acesso ao filesystem
não autoriza alterar arquivos, branches ou estados de outro agente
(acordo, Regra principal; §2 escritor único por arquivo; §3 worktrees oficiais).

## 3. Preflight obrigatório

Antes de qualquer escrita, confirmar `pwd -P`, `git rev-parse --show-toplevel`,
`git branch --show-current`, `git rev-parse HEAD` e `git status --short`, e
comparar raiz/branch/HEAD com o brief (acordo §4). Em caso de divergência, raiz
inesperada ou branch de destino já existente: **parar as escritas e caracterizar**,
sem compensar com `checkout`, `reset`, `restore`, `rebase`, `stash` ou `clean`
(acordo §4).

## 4. Checkout principal protegido

O checkout principal está em `develop`, protegido. Ele avança somente por
`git merge --ff-only` até um SHA aceito, executado pelo owner ou por quem tiver
delegação explícita. Nenhum agente o modifica fora disso (acordo §3, checkout
principal protegido; §6.7).

## 5. Uma branch nova por tarefa

Cada tarefa usa uma branch nova, criada a partir do SHA-base indicado no brief.
As branches e commits anteriores são preservados. Sem `rebase` e sem `force`
(acordo §4; §6.1; §3 — "preservar as branches e commits anteriores").

## 6. Integração só pelo integrador

Somente o integrador vigente faz merge, e apenas de entrega liberada: SHA exato,
diff completo inspecionado, allowlist conferida, testes e contratos verificados,
e parecer da revisão (acordo §6.3). `squash` ou `cherry-pick` só com a necessidade
registrada no brief (acordo §9 — convenção de commits; §6).

## 7. Stage explícito

O stage contém apenas caminhos explicitamente autorizados: `git add <caminho>`,
nunca `git add -A` ou `git add .`. Nunca entram em commit `_out/`, `.venv/`,
`__pycache__/`, `.kiro/settings/`, arquivos de sessão e logs locais (acordo §7).

## 8. Evidência por SHA completo

A evidência de que uma entrega contém um commit é dada por SHA completo e por
`git merge-base --is-ancestor`, nunca por ser o SHA mais recente. Aparecer num
tip de branch ou estar no mesmo repositório **não é integração** (acordo §6.5).

## 9. Independência da revisão: ninguém revisa o que implementou

Nenhum implementador revisa o que implementou, em nenhuma entrega; uma designação
de revisor vale só para os deltas que o designado não escreveu (correção da DEC-41,
decisão do owner de 2026-11-01). Em cima dessa regra geral, as operações sensíveis —
S3, ECR, identidade, estados, IAM, Terraform — exigem revisão dupla e independente:
o autor nunca é o revisor da própria entrega sensível (acordo §1, revisão dupla e
independente; gate único de aceite).

## 10. Limites AWS, push, PR e merge remoto

Sem autorização específica do owner: nenhuma chamada AWS, push, PR ou merge
remoto; não alterar `~/.aws/`. O `terraform apply` é do owner, com o próprio
perfil nomeado (acordo §11).

## 11. Regras técnicas de Python e testes

Python `>= 3.12`; testes com `unittest` da biblioteca padrão; a suíte roda em
3.12 e 3.15 com 0 skips (acordo §8).

## 12. Commits e idioma

Conventional Commits em inglês, com corpo que explica o porquê e trailer
`Co-Authored-By` próprio de cada agente; o autor Git é a identidade configurada
pelo owner. Documentação em português (acordo §9; §8 — "documentação em
português").

## 13. Reporte ao Conductor pelo Work Ledger

Os workers reportam ao Conductor pelo Work Ledger: `blocked` ou `question` com o
motivo (`approval`/`needs_human` quando só uma pessoa pode mover), e `done` com a
evidência da entrega. O `done` é uma afirmação do worker; o aceite é do owner,
sobre a condição de aceite do próprio item (acordo §10 — relatório de entrega).
