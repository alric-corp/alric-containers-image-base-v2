# Acordo de trabalho da V2

| Informação | Valor |
| --- | --- |
| Data | 2026-10-18 |
| Origem | Decisão do owner "Suspensão total da V1 e início da V2-00" (2026-10-18) |
| Vigência | V2-00 em diante; mudanças neste documento são feitas pelo integrador |
| Quadro de tarefas | [`tarefas-v2-00.md`](tarefas-v2-00.md) |
| Insumos | [`inventario-contratos-v1.md`](inventario-contratos-v1.md), [`decisoes-pre-v2-00.md`](decisoes-pre-v2-00.md) |

## 1. Frentes e responsabilidades

| Frente | Agente | Escopo |
| --- | --- | --- |
| Fundação e integração | Claude | `pyproject.toml`, empacotamento, CLI, contratos compartilhados (`*/model.py`, futuras portas), testes de arquitetura, este acordo, quadro de tarefas, integração das branches |
| Domínio | Codex | Domínio canônico das nove unidades, validações e testes unitários. Lifecycle/rules só depois de tipos e interfaces publicados num SHA comum |
| Contratos e cenários | Kiro | Fixtures sanitizadas, testes de contrato, catálogo de cenários de falha, modelo de referência S3 depois da revisão das premissas. Leitura AWS só quando necessária, com perfil e identidade verificados. Nenhuma escrita AWS |

## 2. Escritor único por arquivo

Cada caminho tem um único responsável, declarado na tarefa. Os **arquivos centrais** pertencem ao integrador:

- `pyproject.toml`, `.gitignore`, `README.md`;
- `src/distroless_factory/__init__.py`, `__main__.py`, `cli.py`;
- contratos compartilhados: `src/distroless_factory/*/model.py` e `src/distroless_factory/*/__init__.py`;
- `tests/__init__.py` e os `__init__.py` de `tests/unit/` e subpastas;
- `tests/architecture/**`;
- `docs/engineering/acordo-de-trabalho.md` e `docs/engineering/tarefas-*.md`.

Quem precisar mudar um arquivo central não o edita: registra o pedido no relatório de entrega (arquivo, mudança, motivo). O integrador aplica na branch de integração e publica um SHA novo.

## 3. Branches, worktrees e ambientes

Raiz local: `~/Developer/distroless-v2-worktrees/`, fora de `/tmp` (o macOS apaga `/private/tmp`) e fora de `~/Desktop/distroless-solution/`.

| Frente | Branch | Worktree | Saídas |
| --- | --- | --- | --- |
| Claude | `v2-00/claude-foundation` (também é a branch de integração) | `claude-foundation/` | `_out/claude/` |
| Codex | `v2-00/codex-domain` | `codex-domain/` | `_out/codex/` |
| Kiro | `v2-00/kiro-contracts` | `kiro-contracts/` | `_out/kiro/` |

- O clone em `~/Desktop/distroless-solution/alric-containers-image-base-v2` fica em `main` e não recebe trabalho.
- Cada agente usa o próprio ambiente virtual em `.venv/` dentro da própria worktree (ignorado pelo Git) e grava saídas só na própria pasta `_out/<frente>/`. Ambiente e saídas não são compartilhados.
- Comandos usam caminhos absolutos e `git -C <worktree>`; nenhum comando depende de um `cd` compartilhado.

## 4. Fluxo

Base compartilhada mínima → entregas paralelas → integração → testes.

1. Toda branch de frente parte do SHA indicado na tarefa. Uma frente não faz merge nem rebase sobre outra.
2. Entrega = commits locais na própria branch + relatório com o que mudou, os comandos de teste executados com o fim da saída e os pedidos ao integrador.
3. Só o integrador faz merge das frentes na branch de integração, roda a suíte completa e a prova de instalação fora da raiz do código.
4. Mudança de interface compartilhada gera um SHA novo do integrador; as frentes dependentes partem dele.
5. Push, PR e merge remoto só com autorização explícita do owner.

## 5. Regras técnicas

- Python `>=3.12`; testes com `unittest` da biblioteca padrão; dependências de runtime vazias. Adicionar dependência é decisão registrada, não detalhe de implementação.
- Domínio puro: sem I/O, ambiente, relógio, processos, rede ou AWS. `tests/architecture/test_boundaries.py` aplica a regra; abrir exceção é pedido ao integrador.
- A V1 é referência, não dependência: nenhum import de `scripts.pipeline.*` e nenhum `sys.path` apontando para a V1. Ler a V1 pelos objetos Git (`git -C <v1> show origin/develop:<caminho>`), nunca pela working tree, que tem trabalho não commitado de outra sessão.
- Código, docstrings e mensagens de erro em inglês; documentação em português.
- Testes não acessam rede nem AWS.
- Fixtures sanitizadas: sem credenciais, tokens, URLs assinadas ou request IDs. A procedência fica registrada (origem, SHA ou ID, comando, SHA-256).
- Suíte: `.venv/bin/python -m unittest discover -s <worktree>/tests -t <worktree>`.

## 6. Commits

- Conventional Commits em inglês (`feat(catalog): …`), com corpo que explica o porquê.
- Cada agente assina com o próprio trailer `Co-Authored-By`; o autor Git é a identidade configurada pelo owner.
- A convenção final de autoria e PRs (D10) continua com o owner; esta é a regra provisória.

## 7. Limites vigentes

- Nenhuma escrita AWS. Nenhuma promoção, recovery ou publicação pela V2. Nenhum Terraform apply. Nenhuma alteração de IAM, retenção, Settings ou executor compartilhado. Nenhuma reativação de workflows da V1.
- Leitura AWS: só a frente Kiro, só quando a tarefa não puder ser resolvida com material do repositório, com o perfil nomeado indicado pelo owner, `aws sts get-caller-identity` conferido antes de cada sessão e sem alterar `~/.aws/`.
- Não criar pastas de evidência histórica, backups ou cópias "por precaução".

## 8. Decisões em aberto

D4 (executor compartilhado), D5 (identidade do produtor), D6 (credenciais do modo sombra), D7 (ADR-0001), D8 (revisor HOM), D10 (convenção final), D11 (fatia F0 da V1) e D12 (HGC-04/Athena) seguem com o owner ([`decisoes-pre-v2-00.md`](decisoes-pre-v2-00.md)). O escopo da V2-00 não depende delas. D1 (`distroless_factory`), D2 (Python 3.12) e D3 (`unittest`) foram adotadas nesta base e podem ser revistas.
