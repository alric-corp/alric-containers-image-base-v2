# Contribuindo para a Factory V2

Este documento resume as regras técnicas e a convenção de commits da V2. A fonte
das regras é o [acordo de trabalho](docs/engineering/acordo-de-trabalho.md) (§8 e
§9). Se este arquivo e o acordo divergirem, vale o acordo, e a divergência é um
defeito a corrigir aqui. A exceção é uma decisão formal do owner registrada depois
do acordo e citada neste arquivo: ela vale até o integrador consolidá-la no acordo.

Este arquivo **não** define Settings, proteção de branch, required checks nem fluxo
de PR: essas decisões estão em aberto (DEC-31 e DEC-08) e não são presumidas.

## Regras técnicas

- Python `>=3.12`. O núcleo não tem dependências de runtime. O extra opcional `aws`
  tem pins em `pyproject.toml`. Adicionar uma dependência é decisão registrada, não
  detalhe de implementação.
- Testes com `unittest` da biblioteca padrão:

  ```sh
  .venv/bin/python -m unittest discover -s <worktree>/tests -t <worktree>
  ```

  Cada agente usa o próprio ambiente virtual em `.venv/`, dentro da própria worktree.
  A descoberta completa exige o extra opcional `aws` no venv:
  `tests/unit/drivers/aws_offline.py` (linha 22) importa `boto3`, e sem ele quatro
  módulos de teste falham na importação. Instale o extra com os pins de
  `pyproject.toml`, sem dependência nova:

  ```sh
  .venv/bin/python -m pip install '.[aws]'
  ```
- Domínio puro: sem I/O, ambiente, relógio, processos, rede ou AWS.
  `tests/architecture/test_boundaries.py` aplica a regra; abrir uma exceção é
  pedido ao integrador.
- A V1 é referência, não dependência: nenhum import de `scripts.pipeline.*` e nenhum
  `sys.path` apontando para a V1. A V1 se lê pelos objetos Git
  (`git -C <v1> show origin/develop:<caminho>`), nunca pela working tree.
- Código, docstrings e mensagens de erro em inglês. Documentação em português.
- A suíte `tests/` não acessa rede nem AWS. Runners de conformidade hospedada ficam
  em `hosted/`, fora da descoberta, e só executam na janela expressamente autorizada.
- Fixtures sanitizadas: sem credenciais, tokens, URLs assinadas ou request IDs, com
  procedência registrada (origem, SHA ou ID, comando, SHA-256).
- Arquivos temporários (`_out/`, `.venv/`, `__pycache__/`, logs locais) nunca entram
  em commit. O stage contém só caminhos explicitamente autorizados
  (`git add <caminho>`, nunca `git add -A` nem `git add .`).

## Convenção de commits

Por decisão do owner de 2026-11-03 (DEC-20, opção (a), registrada no
[#29](https://github.com/alric-corp/alric-containers-image-base-v2/issues/29#issuecomment-6591821983)),
a convenção do acordo §9 é **final**.

- **Conventional Commits em inglês**, no formato `tipo(escopo): resumo`, por
  exemplo `feat(catalog): add the canonical release units`.
- O corpo explica o porquê da mudança.
- Cada agente assina com o próprio trailer `Co-Authored-By`. O autor Git é a
  identidade configurada pelo owner.
- Commits são locais e novos: sem amend nem reescrita de histórico depois de citar
  um SHA.

O §9 do acordo ainda diz que a convenção final está com o owner. A atualização do
acordo é do integrador e não faz parte desta entrega. Até lá, vale a decisão
citada acima.

## Escritor único e worktrees

Cada caminho tem um único responsável, declarado na tarefa. Os arquivos centrais
pertencem ao integrador (acordo §2). Cada tarefa trabalha numa worktree própria e
numa branch nova a partir do SHA indicado (acordo §3 e §4), e não edita arquivo de
outro responsável: registra a mudança necessária e a pede ao responsável.

## Limites vigentes

AWS, push, PR e merge remoto exigem autorização específica para a ação (acordo §9
e §11). Os requisitos de arquitetura da V2 estão em [`docs/adr/`](docs/adr/README.md).
