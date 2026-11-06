# Acordo de trabalho da V2

| Informação | Valor |
| --- | --- |
| Data | 2026-10-18; atualizado em 2026-10-19, 2026-10-23, 2026-10-24 e 2026-11-01 |
| Origem | Decisão do owner "Suspensão total da V1 e início da V2-00" (2026-10-18), "Contrato obrigatório de isolamento entre agentes" (2026-10-19) e "Papéis por capacidade e gate único de aceite" (2026-10-23); delegação da consolidação ao Codex, operator externa ao Terraform e exceção de credenciais administrativas (2026-10-23); criação, nome e trust OIDC da operator, por pedidos específicos do owner; Kiro como implementador e rodada sem participação do Claude (2026-10-24) |
| Vigência | V2-00 em diante; mudanças pelo integrador vigente. Nesta rodada, o Codex coordena a publicação e a integração local na própria worktree, por delegação do owner, sem modificar a frente do Claude |
| Quadro de tarefas | [`tarefas-v2-00.md`](tarefas-v2-00.md) |
| Insumos | [`inventario-contratos-v1.md`](inventario-contratos-v1.md), [`decisoes-pre-v2-00.md`](decisoes-pre-v2-00.md) |

**Regra principal:** cada agente só escreve na própria worktree e nos caminhos atribuídos à sua tarefa. Trabalhar no mesmo repositório Git, ou ter acesso ao filesystem, não autoriza alterar arquivos, branches ou estados de outro agente.

## 1. Frentes e responsabilidades

| Frente | Agente | Escopo |
| --- | --- | --- |
| Integração e contratos compartilhados | Claude, responsável habitual; Codex nesta rodada | O Claude não participa desta rodada. O Codex publica a base, coordena entregas e integra localmente na própria worktree/branch, respeitando o gate e a revisão independente por componente. Worktree e branch do Claude permanecem preservadas |
| Implementação de componentes e testes | Codex e Kiro Crew | Ambos podem implementar módulos de produção, infraestrutura e testes quando atribuídos expressamente pelo contrato/tarefa. Cada componente tem um único autor responsável, allowlist própria e SHA-base publicado; não há permissão para editar componentes de outro responsável |
| Testes adversariais, conformidade e revisão independente | Agente que não implementou o componente | Na CO-06, Codex revisa Terraform e os mutantes; pela decisão C1 do owner de 2026-10-26, o Kiro implementa o driver S3 e o Codex o revisa (antes o driver era implementado pelo Codex e revisado pelo Kiro). Fixtures, modelos, testes adversariais e conformidade continuam atribuídos por tarefa. Ser implementador não transfere credenciais nem autoriza escrita AWS |

**Gate único de aceite por capacidade (owner, 2026-10-23).** Cada capacidade tem um contrato, uma entrega funcional e um aceite na integração. Um defeito material, isto é, comportamento observável contra o contrato ou a porta, bloqueia e volta ao responsável como correção numa branch nova a partir da base de integração. Observações editoriais, redundâncias, lacunas de teste com implementação correta e melhorias vão para o backlog do [`roadmap-v2.md`](roadmap-v2.md) §8, sem nova rodada de revisão. A revisão dupla e independente fica reservada às operações sensíveis: S3, ECR, identidade e estados.

**Delegação pontual (owner, 2026-10-23).** Durante a pausa do Claude, o Codex consolida os rascunhos arquivados da fase AWS e as decisões já registradas, na própria worktree e em branch própria. Essa entrega não modifica a branch de integração do Claude, não integra o KI-07 e não inicia automaticamente a CO-06. A consolidação foi entregue em `885841d`; a continuação corrige os resultados recuperados da revisão do Claude e registra as decisões posteriores de IAM. Nesta delegação, o Codex prepara também este acordo, quadro, roadmap, README, os cinco contratos e os arquivos centrais explicitamente listados na entrega; o integrador os confere e assume na integração. D8j, D5 e as demais confirmações nomeadas no roadmap continuam pendentes; não são substituídas por suposições. O fechamento do workflow de revisão não implica PASS: oito análises retornaram, vinte verificações retornaram e vinte e uma falharam por limite; a triagem de cada item faz parte da entrega de correção.

**Rodada atual (owner, 2026-10-24).** A CO-06 mantém uma capacidade e um gate: Kiro implementa os 48 caminhos Terraform da CL-10 §13.1; Codex implementa os seis caminhos do driver S3 da CL-11 §13.2. A divisão não altera as listas, APIs ou requisitos de aceite. Cada autor executa os testes da sua parte; Codex faz a revisão independente do Terraform, incluindo as 22 mutações, e Kiro faz a revisão independente do driver S3. Nenhum dos dois aprova sozinho sua própria entrega sensível. A integração local só ocorre depois das duas entregas e revisões; read-back de infraestrutura coletado pelo próprio autor exige conferência do outro agente. O Codex mantém acordo, quadro, roadmap e responsabilidades dos contratos alinhados nesta rodada. D8j bloqueia o driver, sem impedir a implementação Terraform offline. Apply e janelas AWS continuam com as autorizações específicas da §11.

**Atualização de estado da D8j (owner, 2026-10-26).** As menções acima à D8j pendente ou bloqueando o driver descrevem os retratos de 2026-10-23/24. O [#12 §10](https://github.com/alric-corp/alric-containers-image-base-v2/issues/12) registra a D8j como decidida em 2026-10-26, conforme §12 abaixo. As atribuições históricas e as autorizações operacionais específicas permanecem separadas desse estado textual.

**Decisão C1 (owner, 2026-10-26).** A atribuição do driver S3 registrada acima na rodada de 2026-10-24 fica substituída: o Kiro Crew implementa os seis caminhos do driver S3 da CL-11 §13.2 e o Codex faz a revisão independente dele. A divisão permanece Terraform pelo Kiro (revisão do Codex) e driver S3 pelo Kiro (revisão do Codex); as listas, APIs, requisitos de aceite e o gate único não mudam. De forma geral nesta decisão, o Kiro Crew implementa e o Codex revisa; a autoria dos contratos CL-12, CL-14 e CL-15 fica com o Claude Code, com revisão do Codex.

**Distribuição operacional (owner, 2026-11-01).** O owner redefiniu a distribuição operacional dos agentes, e ela prevalece a partir de 2026-11-01 sobre as atribuições anteriores com que conflite — em especial a passagem da Decisão C1 acima em que "a autoria dos contratos CL-12, CL-14 e CL-15 fica com o Claude Code". A autoria de arquitetura, contratos e especificações das tarefas transferidas ao GitHub Copilot — a CL-17 (#61) e a CL-18 (#62) — e a autoria futura da CL-12 (#24), da CL-14 (#25) e da CL-15 (#23) ficam com o GitHub Copilot. O Claude Code é implementador elegível, em paralelo com o Kiro Worker, em tarefa, branch e worktree próprias; a worktree e a branch `v2-00/claude-foundation` continuam histórico somente de leitura. O Kiro Crew implementa e faz a integração autorizada. O Codex revisa de forma técnica independente, no SHA exato; nenhum implementador aprova a própria entrega. O Kiro Conductor coordena e mantém o GitHub Projects. O owner dá os aceites e as decisões reservadas. É a distribuição atual, alterável por decisão explícita, e vale para trabalho futuro ou ainda não iniciado; não muda decisões históricas nem a autoria de entregas concluídas, e as regras de aceite, de revisão independente e de integração não mudam. As atribuições anteriores em conflito ficam preservadas como registro histórico das rodadas anteriores, mas não valem mais como atribuição vigente.

## 2. Escritor único por arquivo

Cada caminho tem um único responsável, declarado na tarefa. Os **arquivos centrais** pertencem ao integrador:

- `pyproject.toml`, `.gitignore`, `README.md`;
- `src/distroless_factory/__init__.py`, `__main__.py`, `cli.py`;
- `src/distroless_factory/composition.py`, raiz de composição: criada pela CO-07 por delegação explícita da CL-09 §12.1; passa a arquivo central depois da integração da CO-07. A CO-08 altera apenas a entrada registry e a asserção de backends ausentes expressamente delegadas pela CL-13, depois da CO-07 integrada;
- contratos compartilhados: `src/distroless_factory/*/model.py`, `*/identity.py`, `*/ports.py` e `*/__init__.py`;
- `tests/__init__.py` e os `__init__.py` de `tests/unit/` e subpastas;
- `tests/architecture/**`;
- `policies/**`: as políticas versionadas que a V2 lê (o conteúdo é decisão do owner; o integrador publica, e nenhuma tarefa de implementação as altera);
- `docs/engineering/acordo-de-trabalho.md`, `tarefas-*.md`, `inventario-contratos-v1.md` e `contrato-*.md`.

Quando uma tarefa exige mudar arquivo de outro responsável, o agente não o modifica. Ele registra a mudança necessária e a justificativa, e pede ao responsável que a faça ou ao owner que redefina o escopo.

## 3. Worktrees oficiais

| Frente | Worktree | Branch |
| --- | --- | --- |
| Claude | `/Users/tomasalric/Developer/distroless-v2-worktrees/claude-foundation` | `v2-00/claude-foundation`, preservada durante esta rodada |
| Codex | `/Users/tomasalric/Desktop/distroless-solution/worktrees-v2/codex-domain` | `v2-03/codex-kiro-aws-round` para coordenação; implementação em branch própria indicada no brief a partir do SHA publicado |
| Kiro Crew | `/Users/tomasalric/Desktop/distroless-solution/worktrees-v2/kiro-contracts` | branch nova por tarefa, indicada no brief; preservar as branches e commits anteriores |

- **Checkout principal protegido:** `/Users/tomasalric/Desktop/distroless-solution/alric-containers-image-base-v2`, em `main`. Ninguém o modifica nesta etapa.
- A Factory V1 é somente leitura.
- Cada agente usa o próprio ambiente virtual em `.venv/`, dentro da própria worktree.
- Saídas temporárias ficam na área própria da frente: `_out/codex/` ou `_out/kiro/` dentro da respectiva worktree, ou no diretório externo expressamente atribuído no brief. Uma saída de outro agente não é área de execução ou escrita.
- Comandos usam caminhos absolutos e `git -C <worktree>`; nenhum comando depende de um `cd` compartilhado.

## 4. Preflight obrigatório

Antes de qualquer escrita, confirmar:

```sh
pwd -P
git rev-parse --show-toplevel
git branch --show-current
git rev-parse HEAD
git status --short
```

Comparar a raiz com a worktree da §3 e a branch/HEAD com o brief da tarefa; nomes históricos não substituem a atribuição atual. Com árvore limpa, pode-se criar a branch nova explicitamente atribuída a partir do SHA congelado, preservando as anteriores. Se houver outra raiz, trabalho inesperado ou branch de destino já existente, interromper escritas e caracterizar; não compensar com checkout, force, reset, restore, rebase, stash ou clean.

## 5. Operações entre agentes

**Permitido:**

- ler commits de outras branches com `git show`;
- comparar SHAs com `git diff`;
- consultar arquivos de outros agentes, só para leitura, quando necessário;
- verificar contratos e resultados publicados nas branches locais;
- propor mudanças de interface ao responsável.

**Proibido sem delegação explícita:**

- editar arquivos na worktree de outro agente;
- executar `git add`, `commit`, `reset`, `clean` ou `stash` em outra worktree;
- executar merge, cherry-pick ou rebase de entregas ainda não liberadas;
- remover, mover ou fazer prune de worktrees;
- excluir ou reescrever branches de outros agentes;
- modificar o checkout principal;
- incluir arquivos untracked ou temporários de outras frentes nos commits.

A autorização para implementar uma tarefa não inclui a de integrar outras branches.

## 6. Fluxo e integração controlada

Base compartilhada mínima → entregas paralelas → integração → testes.

1. Toda branch de frente parte do SHA indicado na tarefa. Uma frente de implementação não faz merge nem rebase sobre outra; somente o integrador vigente reúne entregas liberadas pelo procedimento abaixo, na própria worktree.
2. Entrega = commits locais na própria branch + relatório (§10).
3. Só o integrador vigente integra: Claude na frente habitual; Codex nesta rodada, em branch própria de coordenação na sua worktree. Nenhuma integração desta rodada escreve em `v2-00/claude-foundation`. O integrador só prossegue depois de:
   1. confirmar que o responsável concluiu a tarefa;
   2. receber o SHA exato do commit;
   3. inspecionar o diff completo;
   4. confirmar os arquivos autorizados;
   5. verificar os testes e os contratos afetados;
   6. confirmar que a entrega foi liberada para integração.
   Depois do merge, roda a suíte integrada.
4. Problemas encontrados na integração não são corrigidos na branch de origem: o integrador devolve um achado específico ao responsável, que corrige na própria worktree e libera um SHA novo.
5. Nenhuma integração automática de todas as branches disponíveis. Uma entrega só é integrada após o merge controlado na branch do integrador vigente, com SHA completo registrado no quadro e suíte integrada; estar no mesmo repositório ou aparecer num tip não é integração. A retomada do Claude recebe essa base explicitamente, sem atualização automática da sua branch.
6. Mudança de interface compartilhada gera um SHA novo do integrador; as frentes dependentes partem dele.
7. Push, PR e merge remoto só com autorização explícita do owner.

## 7. Arquivos temporários e stage

- Nunca entram em commit: `_out/`, `.venv/`, `__pycache__/`, `.kiro/settings/`, arquivos de sessão e logs locais.
- O stage contém só caminhos explicitamente autorizados (`git add <caminho>`; nunca `git add -A` ou `git add .`).
- Não executar limpeza destrutiva desses caminhos quando houver dúvida sobre a autoria.

## 8. Regras técnicas

- Python `>=3.12`; testes com `unittest` da biblioteca padrão; núcleo sem dependências de runtime. O extra opcional `aws` tem pins publicados em `pyproject.toml`; a confirmação D8j do owner, exigida antes da implementação dos drivers, foi registrada como decidida em 2026-10-26 ([#12 §10](https://github.com/alric-corp/alric-containers-image-base-v2/issues/12)). Adicionar dependência é decisão registrada, não detalhe de implementação.
- Domínio puro: sem I/O, ambiente, relógio, processos, rede ou AWS. `tests/architecture/test_boundaries.py` aplica a regra; abrir exceção é pedido ao integrador.
- A V1 é referência, não dependência: nenhum import de `scripts.pipeline.*` e nenhum `sys.path` apontando para a V1. Ler a V1 pelos objetos Git (`git -C <v1> show origin/develop:<caminho>`), nunca pela working tree, que tem trabalho não commitado de outra sessão.
- Código, docstrings e mensagens de erro em inglês; documentação em português.
- A suíte `tests/` não acessa rede nem AWS. Runners de conformidade hospedada ficam em `hosted/`, fora da descoberta, e só executam na janela expressamente autorizada.
- Fixtures sanitizadas: sem credenciais, tokens, URLs assinadas ou request IDs, com procedência registrada (origem, SHA ou ID, comando, SHA-256).
- Suíte: `.venv/bin/python -m unittest discover -s <worktree>/tests -t <worktree>`.

## 9. Commits, autonomia e interrupção

- Conventional Commits em inglês (`feat(catalog): …`), com corpo que explica o porquê. Cada agente assina com o próprio trailer `Co-Authored-By`; o autor Git é a identidade configurada pelo owner. A convenção final (D10) continua com o owner.
- Dentro do escopo autorizado, cada agente implementa, testa e cria commits locais sem pedir aprovação a cada arquivo, e não interrompe o trabalho por decisões triviais.
- Interromper só diante de:
  - conflito de propriedade de arquivos;
  - necessidade de alterar contrato compartilhado fora do escopo;
  - operação destrutiva não autorizada;
  - integração de branch ainda não liberada;
  - escrita AWS, push, PR ou merge remoto sem autorização específica já concedida para essa ação;
  - risco concreto de perda de trabalho.

## 10. Relatório de entrega

Cada entrega informa:
- worktree utilizada;
- branch e SHA inicial;
- arquivos modificados;
- testes executados, com o fim da saída;
- SHA final;
- estado da working tree;
- dependências para integração;
- pedidos a outros responsáveis.

## 11. Limites vigentes

- Nenhuma escrita AWS ou alteração de IAM, retenção, Settings ou executor compartilhado sem autorização específica do owner. A exceção abaixo registra apenas as ações IAM efetivamente autorizadas; não libera promoção, recovery, publicação, Terraform apply ou reativação da V1.
- Leitura AWS pelo executor expressamente atribuído pelo owner, quando necessária e com perfil/identidade autorizados pelo owner para a tarefa. A exceção já concedida ao Codex para inventário/preparo IAM permanece; Kiro só usa o perfil de leitura indicado para sua tarefa, sem herdar a credencial administrativa. Conferir `aws sts get-caller-identity` antes de cada sessão e não alterar `~/.aws/`.
- Não criar pastas de evidência histórica, backups ou cópias "por precaução".
- **Fase AWS (2026-10-23).** Com a V1 aposentada na AWS, a próxima fase usa recursos novos da V2 (roadmap, CL-10 e CL-11). Os limites acima continuam até o owner autorizar explicitamente cada janela: quem executa, com qual identidade, sobre quais recursos e quais escritas. O apply do Terraform é do owner, com o próprio perfil nomeado; os agentes não usam o perfil de apply. A exceção administrativa abaixo não inclui apply.
- **Exceção expressa e delimitada.** O owner autorizou o Codex a usar suas credenciais administrativas locais, passando explicitamente o perfil `default` e conferindo conta/ARN no STS, para inventário de leitura e preparo IAM da operator DEV. A identidade observada foi `arn:aws:iam::712107929769:user/Tomas-Instructor`. Pedidos específicos posteriores autorizaram a criação, substituição do nome e ajustes da trust: a role atual é `itau-github-repo-factory-distroless-v2`, criada fora do Terraform com uma única inline homônima e zero managed policies; a antiga `distroless-v2-dev-operator` foi removida após conferência da substituta. A trust usa o provedor GitHub OIDC existente, os IDs exatos da organização/repositório V2 e curinga somente em `refs/heads/*` (CL-10 §4.6). Foram feitas as chamadas IAM necessárias de `CreateRole`, `PutRolePolicy`, `DeleteRolePolicy`, `DeleteRole` e `UpdateAssumeRolePolicy`, além das leituras e validações. A autorização de credenciais persiste no escopo autorizado; não é autorização geral de administrador, nem se transmite ao Kiro. Não inclui alterar `~/.aws/`, criar chaves/usuários, modificar o provedor OIDC ou outras roles, anexar managed policies, conceder `PassRole`, aplicar Terraform, operar S3/ECR, abrir janelas de conformidade, promover ou operar HOM. O inventário independente KI-09 ainda requer executor/identidade e sua autorização próprios. A conformance continua separada e gerenciada pela IaC.

- **Permissões por prefixo (owner, 2026-10-24).** Por pedido específico do owner, o Codex substituiu os 16 ARNs ECR da única inline da operator por `arn:aws:ecr:us-east-1:712107929769:repository/image-base-*`, com `PutRolePolicy` e o perfil/identidade acima. Ações ECR, statements S3 e trust preservados. Access Analyzer sem findings, 80 decisões do simulador IAM conferidas e conteúdo gravado confirmado por releitura. A autorização cobre esta alteração; novos frameworks não exigem outra role, e a criação dos repositórios continua no fluxo de infraestrutura.

## 12. Decisões em aberto

D4 (executor compartilhado; documento em [`decisao-d4-build-por-unidade.md`](decisao-d4-build-por-unidade.md)) e D8j (extra AWS) foram registradas como decididas pelo owner em 2026-10-26 ([#12 §10](https://github.com/alric-corp/alric-containers-image-base-v2/issues/12)). Este registro de estado não concede autorização operacional de publicação, push ou janela AWS: continuam os limites de §6.7 e §11.

D5 (identidade do produtor), D7 (ADR-0001), D8 (revisor HOM), D10 (convenção final), D11 (fatia F0 da V1) e D12 (HGC-04/Athena) seguem com o owner ([`decisoes-pre-v2-00.md`](decisoes-pre-v2-00.md)). A D6 (credenciais do modo sombra) perdeu o objeto com a aposentadoria da V1 na AWS: o modo sombra foi descontinuado (roadmap M3-07). O escopo da V2-00 não depende delas. D1 (`distroless_factory`), D2 (Python 3.12) e D3 (`unittest`) foram adotadas na base e podem ser revistas.

## 13. Bootstrap do handoff (owner, 2026-10-24)

Emenda mínima registrada pelo bootstrap IN-01, limitada aos pontos abaixo. O
restante deste acordo permanece inalterado.

- **Papéis.** O owner decide a arquitetura e dá o aceite final. O Conductor é o
  único que organiza e delega tarefas e mantém o Work Ledger. Kiro Crew implementa
  e integra; Codex revisa de forma independente. O Claude Code está fora desta
  operação: sua worktree e sua branch são histórico somente de leitura e não
  recebem implementação.
- **Precedência dos papéis (owner, 2026-10-24).** Esta atribuição de papéis
  prevalece, a partir de 2026-10-24, sobre toda menção anterior deste acordo que
  atribua integração ou coordenação ao Codex ou a outro agente — em especial a
  linha **Vigência** do cabeçalho ("o Codex coordena a publicação e a integração
  local"), a linha **Integração e contratos compartilhados** da tabela de §1
  ("Claude, responsável habitual; Codex nesta rodada") e a passagem de §1 em que o
  Codex "publica a base, coordena entregas e integra localmente". Esses trechos
  ficam preservados como registro histórico das rodadas anteriores, mas não valem
  mais como atribuição vigente: a integração é do Kiro Crew e a coordenação do
  Conductor, conforme o ponto **Papéis** acima. A regra de precedência normativa
  (contratos > acordo > AGENTS.md > brief) e todas as regras técnicas e de
  segurança do acordo permanecem inalteradas.
- **Distribuição operacional (owner, 2026-11-01).** A partir de 2026-11-01, o
  Claude Code é implementador elegível, em paralelo com o Kiro Worker, em tarefa,
  branch e worktree próprias, conforme o ponto **Distribuição operacional (owner,
  2026-11-01)** de §1. Em consequência, o trecho do ponto **Papéis** acima que diz
  que "O Claude Code está fora desta operação" fica preservado como registro
  histórico da rodada de 2026-10-24, mas não vale mais como atribuição vigente — a
  worktree e a branch `v2-00/claude-foundation` continuam histórico somente de
  leitura. As regras de aceite, de revisão independente, de integração e de
  precedência normativa, e todas as regras técnicas e de segurança do acordo,
  permanecem inalteradas.
- **Checkout principal em `develop`.** O checkout principal passa a `develop`,
  protegido; avança somente por `git merge --ff-only` até um SHA aceito.
- **Isolamento.** Esta tarefa (IN-01) usa a worktree `kiro-handoff-bootstrap` e a
  branch `v2-05/kiro-handoff-bootstrap`, a partir de `14ac194`. O Claude
  permanece fora, com worktree e branch preservadas.
- **Handoff.** O `AGENTS.md` tem precedência abaixo do acordo e acima do brief
  (contratos > acordo > AGENTS.md > brief). Abre-se uma exceção pontual ao §11
  apenas para Markdown curto de coordenação em `handoff/tasks/`; logs e demais
  saídas continuam em `_out/`. A exceção não libera nenhuma escrita AWS, push, PR
  ou merge remoto.
