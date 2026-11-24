# 1. Arquitetura do pacote `distroless_factory`

Este capítulo descreve as camadas do código em `src/distroless_factory/`, o sentido
permitido das dependências e os testes que impedem a violação desse sentido. Tudo o que
está aqui foi lido do código e de `tests/architecture/`. O contrato de arquitetura e as
decisões que o originaram estão em [`docs/adr/0002-arquitetura-v2.md`](../adr/0002-arquitetura-v2.md)
e em [`docs/engineering/arquitetura-v2.md`](../engineering/arquitetura-v2.md); este capítulo
não os substitui.

**Estado desta capacidade:** implementado e integrado. Evidência: o teste
`tests/architecture/test_boundaries.py` roda no `ci.yml` (passo "Run tests/architecture on
its own") e a suíte completa também o descobre.

## 1.1 As camadas reais

O pedido original chama as camadas de "model, adapters, drivers, composition, cli". No
código há seis módulos ou pacotes de primeiro nível, e o "model" se divide em dois
pacotes de domínio:

| Camada | Caminho | Papel | Pode fazer I/O? |
| --- | --- | --- | --- |
| Domínio do catálogo | `catalog/` (`model.py`, `units.py`) | As nove Release Units, seus 18 artefatos e a validação atômica de uma seleção (`validate_selection`) | Não |
| Domínio do ciclo de vida | `lifecycle/` (`identity.py`, `model.py`, `ports.py`, `rules.py`, `usecases.py`) | Identidades, modelo (Release, Approval, Gate, Eligibility), as portas, as regras puras e os casos de uso `plan`, `promote` e `reconcile` | Não. Só chama portas |
| Adapters | `adapters/` | Implementam as portas e os codecs sem tocar o sistema: JSON canônico dos registros no S3, leitura do índice e do registro ECR, o `ArtifactVerifier`, a política de scan (`scan_policy.py`), a política de confiança (`trust_policy.py`) e os componentes de saúde (`health_*.py`) | Não. Recebem um transporte injetado |
| Drivers | `drivers/` | O I/O concreto atrás dos transportes: S3 e ECR por `boto3`, STS, arquivos de política, relógio do sistema, processos do `cosign` e do `trivy`, leitura do GitHub | Sim, cada módulo só com o que o teste lhe concede |
| Composição | `composition.py` | Lê a configuração, confere a identidade (STS), escolhe os drivers e monta as portas dos casos de uso | Sim |
| Linha de comando | `cli.py`, `__main__.py` | Argumentos, fluxos, saída JSON e códigos de saída | Sim (processo) |

Os arquivos de ponto de entrada fora de qualquer capacidade são `__init__`, `__main__`,
`_build_info`, `cli` e `composition` (constante `ENTRYPOINTS` do teste).

## 1.2 Sentido das dependências

```mermaid
flowchart TD
    main["__main__.py"] --> cli["cli.py"]
    cli --> comp["composition.py"]
    cli --> adp["adapters/"]
    cli --> life["lifecycle/"]
    cli --> cat["catalog/"]
    comp --> drv["drivers/"]
    comp --> adp
    comp --> life
    drv --> adp
    drv --> life
    adp --> life
    life --> cat
```

*Legenda.* Uma seta significa "pode importar". Não há seta de volta: `catalog/` não importa
nada do pacote; `lifecycle/` só importa `catalog/`; `adapters/` só importa `lifecycle/`
(e a si mesmo); `drivers/` importa `adapters/` e `lifecycle/`. A `cli.py` importa a
composição e, direto, os tipos de domínio e de adapters de que precisa para montar o
relatório; ela nunca importa `drivers/`.

**Texto equivalente.** O domínio fica no centro e não conhece ninguém. As portas
(`lifecycle/ports.py`) são o contrato que os adapters cumprem. Os drivers fazem a chamada
real e só a composição os conhece. A CLI só conhece a composição, e só o `__main__` conhece
a CLI.

## 1.3 Regras testadas

`tests/architecture/test_boundaries.py` lê os módulos com `ast` (nunca os importa) e falha
quando:

1. um módulo não pertence a uma capacidade declarada (`catalog`, `lifecycle`, `adapters`,
   `drivers`) e não é um ponto de entrada;
2. um módulo importa algo fora da biblioteca padrão e do próprio pacote. A exceção são os
   módulos de `drivers/` que recebem um pacote de terceiros no dicionário `DRIVER_MODULES`
   (`boto3`, `botocore` e `urllib3`, do extra opcional `aws`);
3. uma capacidade pura (`catalog`, `lifecycle`, `adapters`) importa um módulo da biblioteca
   padrão que não está em `PURE_STDLIB` (`collections`, `dataclasses`, `enum`,
   `functools`, `itertools`, `re`, `typing`) ou na lista extra da própria capacidade
   (`datetime`, `hashlib` e `json` para `adapters`; `datetime` para `lifecycle`);
4. um módulo de `drivers/` importa algo da biblioteca padrão que o dicionário
   `DRIVER_MODULES` não lhe concede por nome exato;
5. qualquer módulo fora de `composition` e de `drivers/` importa `drivers/`. A CLI não pode
   importar `distroless_factory.drivers`; ela só chega aos drivers pela composição;
6. qualquer módulo de capacidade chama `open`, `print`, `input`, `exec`, `eval`, `compile`,
   `__import__` ou `breakpoint`;
7. qualquer módulo de capacidade, exceto `drivers/clock.py`, lê o relógio (`datetime.now`, `utcnow`,
   `today`). O tempo chega ao domínio como valor ou pela porta `Clock`;
8. `lifecycle/rules.py` importa `lifecycle/ports.py` ou `lifecycle/usecases.py`. As regras
   recebem fatos já lidos e devolvem decisões;
9. algum módulo, exceto `cli.py`, importa `composition`; ou algum módulo, exceto
   `__main__.py`, importa `cli`.

O teste `tests/architecture/test_domain_import.py` complementa: importa o domínio num
interpretador novo (`-I -B`) sob um gancho de auditoria (PEP 578) e falha se a importação
produzir rede, processo, escrita em arquivo ou alteração de ambiente.

**O que isso não cobre.** O teste prova imports e chamadas diretas, não o comportamento em
tempo de execução. Um driver pode ter um defeito de lógica sem violar nenhuma fronteira.
O que um driver faz de fato contra a AWS só é conferido por conformidade hospedada
(capítulo 3, workflows `ki08`, `ki10` e `ki11`).

## 1.4 Como um caso de uso chega ao mundo real

`plan`, `promote` e `reconcile` são funções de `lifecycle/usecases.py` que recebem portas.
A composição (`composition.compose`) é a única que sabe qual implementação entra em cada
porta:

- **registros** (Release, aprovação, recibos, estados): adapters `s3_releases.py`,
  `s3_receipts.py` e `s3_states.py` sobre o transporte do `drivers/s3.py`;
- **registro de imagens** (leitura e escrita da tag `stable`, leitura de índice):
  `ecr_registry.py` e `ecr_index.py` sobre `drivers/ecr.py`;
- **verificador** (gates `TRUST` e `SCAN`): `verifier.py` com `trust_policy.py` e
  `scan_policy.py` sobre `drivers/verifier_tools.py`;
- **políticas** (`policies/`): `file_policies.py` e `policy_codec.py` sobre
  `drivers/policy_files.py`;
- **relógio**: `drivers/clock.py`.

O comando que só grava registros (`register-release`) compõe um caminho reduzido, só de
registros: não precisa do registro de imagens nem do verificador (comentário em `cli.py`,
antes de `register-release`). O `approve-by-policy` grava a aprovação pela composição inteira,
porque lê o plano, os gates do destino e roda o verificador. O `approve`, que gravava a aprovação
dada por pessoa pelo caminho reduzido, foi retirado (#219, fatia 1b-2).

```mermaid
sequenceDiagram
    autonumber
    participant W as Workflow (YAML)
    participant C as cli.py
    participant K as composition.py
    participant U as lifecycle/usecases.py
    participant A as adapters/
    participant D as drivers/
    W->>C: distroless-factory promote --config ... --op-id ...
    C->>K: compose(invocation)
    K->>D: STS GetCallerIdentity (preflight)
    K-->>C: portas montadas (registros, registro de imagens, verificador, políticas, relógio)
    C->>U: execute_promotion(portas, ...)
    U->>A: portas (ReleaseRecords, Registry, ArtifactVerifier, ...)
    A->>D: transportes injetados (S3, ECR, cosign, trivy)
    D-->>A: leituras e escritas confirmadas
    A-->>U: observações e decisões
    U-->>C: relatório de execução
    C-->>W: JSON no stdout e código de saída
```

*Legenda.* Passos 1 a 3 acontecem antes de qualquer escrita. A composição recusa a execução
quando a identidade observada não é a configurada.

## 1.5 Códigos de saída e relatório

A CLI declara uma tabela fechada de códigos (`cli.py`, constantes `DONE`, `DECLINED`,
`INVALID_INVOCATION`, `NOT_CONCLUDED`, `DEFECT`):

| Código | Nome | Quando |
| --- | --- | --- |
| 0 | `DONE` | O plano não tem nada a fazer, ou todas as unidades chegaram a `PROMOTED`, ou a reconciliação é coerente |
| 1 | `DECLINED` | Plano bloqueado, ambíguo ou desabilitado; gate reprovado; unidade `FAILED` ou recusada |
| 2 | `INVALID_INVOCATION` | Argumento inválido ou combinação proibida (o `argparse` também sai com 2) |
| 3 | `NOT_CONCLUDED` | A execução parou por uma causa, ou uma unidade ficou `UNRESOLVED` ou `NOT_STARTED`, ou a leitura não concluiu |
| 70 | `DEFECT` | Defeito interno; nunca uma resposta de negócio |

Cada comando operacional escreve um único relatório JSON no `stdout` (schema 2, ou schema 3
em `reconcile --receipts`) e um resumo curto no `stderr`. A CLI não lê variáveis de
ambiente. Estados e causas que aparecem nesses relatórios estão listados no capítulo 8.

## 1.6 Comandos da CLI

Lidos de `cli.py` (função `parser`):

| Comando | Escreve? | Uso |
| --- | --- | --- |
| `units list`, `units validate` | Não | Listar as unidades e validar uma seleção. `--format text|json` |
| `plan` | Não | Planejar uma promoção (`--env DEV|HOM`) |
| `promote` | Sim (S3 e ECR de DEV) | Planejar e executar a promoção em DEV |
| `reconcile` | `inspect`: não. `repair`: só os reparos estreitos do contrato | Inspecionar ou reparar uma operação em DEV. `--receipts` pede o schema 3 |
| `register-release` | Sim (só registros) | Gravar a Release com criação única e reler |
| `approve-by-policy` | Sim (só a aprovação) | Aprovar uma Release por política (`--env DEV|HOM`), com criação única e releitura, depois do plano, dos gates do destino, do documento de evidências e do verificador. Não recebe aprovador; o `approve`, que recebia, foi retirado (#219, fatia 1b-2) |
| `--version` | Não | Versão pública e revisão da instalação pinada |

Não existe subcomando `recover`: o parser só aceita identificadores de operação de
promoção e a mensagem de recusa diz que a recuperação está adiada (CL-05A §8). A
recuperação é **planejada**, não implementada.
