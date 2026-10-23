# alric-containers-image-base-v2

Factory Distroless V2: pacote Python `distroless_factory`, organizado por
capacidades, com domínio puro e a linha de comando `distroless-factory`.

> **Estado:** V2-00 concluída tecnicamente no escopo local (sem publicação remota,
> aprovação corporativa ou cutover). Esta branch tem o empacotamento, o contrato
> compartilhado do catálogo, a CLI, o domínio das nove unidades (CO-01), as fixtures
> e os testes de contrato da V1 (KI-01), o catálogo de cenários de falha (KI-02 e o
> suplemento N1–N4), a revisão do modelo S3 (KI-03), o modelo de referência S3
> offline e só de testes, com enumeração pública de versões (KI-04), os contratos do lifecycle
> (CL-04), as regras puras (CO-02) e o primeiro incremento dos casos de uso (CL-05B
> I1). O I1 foi aprovado tecnicamente no escopo local simulado (`aba2095`), sobre
> portas em memória e sem adaptador real. O G2.1 foi aceito tecnicamente no mesmo
> escopo (`97dacdb`): a reconciliação DEV lê evidências derivadas pela porta
> `TerminalReceipts.evidence` e só classifica `COMPLETE` quando os fatos contratados
> concordam, sem nenhuma escrita nova. O G2.2A foi aceito tecnicamente no mesmo
> escopo (`099a858`): no `repair` DEV, a reconciliação reconstrói o evento terminal
> determinístico ausente de um recibo `PROMOTED` existente, numa chamada create-once
> seguida de releitura completa, sem liberar holds. O G2.2B foi aceito tecnicamente
> no mesmo escopo (`1a78298`), só em DEV: no `repair`, a reconciliação finaliza os
> estados pendentes de uma promoção comprovada, remove só holds próprios elegíveis e
> confirma cada membro por leitura. A CL-06 foi integrada (`720374e`, merge
> `bd3c260`): o primeiro adapter S3, `S3TerminalReceipts`, implementa os cinco
> métodos de `TerminalReceipts` sobre um transporte injetado, com JSON canônico,
> enumeração completa de versões, create-once verificado e a matriz de erros da porta,
> testado sobre o modelo S3 de referência e um dublê roteirizado, sem SDK, rede ou AWS.
> A CO-03 foi integrada (`45f6dd3`, merge `c69d75f`): `S3UnitStates` grava os estados
> mutáveis por artefato com uma escrita sem condição e uma releitura exata. O aceite
> escrito da demonstração DEV (KI-06, merge `f4cb616`) roda os casos de uso reais sobre
> os dois adapters S3, offline, e o reforço de testes do backlog entrou em `bd0a24d`
> (632 testes). Em 2026-10-23 o owner aposentou a V1 na AWS: a próxima fase constrói o
> ambiente AWS da V2 do zero e começa os testes reais. Isso não comprova conformidade com a AWS nem autoriza operação. Ver
> [`docs/engineering/tarefas-v2-00.md`](docs/engineering/tarefas-v2-00.md) e o
> [`docs/engineering/roadmap-v2.md`](docs/engineering/roadmap-v2.md), com os marcos
> até a substituição da V1 e a definição objetiva de pronto.

## Requisitos

- Python 3.12 ou mais novo.
- Nenhuma dependência de runtime. A instalação baixa `setuptools` para o build.

## Instalar

```sh
python3.12 -m venv .venv
.venv/bin/python -m pip install -e .   # desenvolvimento
.venv/bin/python -m pip install .      # instalação normal
```

## Testar

Da raiz do repositório, com o pacote instalado no venv:

```sh
.venv/bin/python -m unittest discover -s tests -t .
```

Os testes não acessam rede nem AWS. `tests/architecture` lê o código-fonte e
recusa dependências fora das fronteiras declaradas.

## Executar

```sh
distroless-factory --version
distroless-factory units list [--format text|json]
distroless-factory units validate ARTIFACT... [--format text|json]
python -m distroless_factory units list
```

`units validate` aceita nomes de artifacts do catálogo (por exemplo
`go1-26 go1-26-dev`) e recusa seleção vazia, nomes repetidos ou desconhecidos
e unidades runtime/dev incompletas, listando todos os problemas encontrados.

| Saída | Significado |
| --- | --- |
| `0` | seleção aceita (ou listagem concluída) |
| `1` | seleção recusada |
| `2` | uso inválido da linha de comando |

Com `--format json`, a saída vai sempre para stdout com `schema_version: 1`.
Em texto, a recusa vai para stderr.

## Documentação de engenharia

- [`docs/engineering/acordo-de-trabalho.md`](docs/engineering/acordo-de-trabalho.md): frentes, escritor único, branches e limites.
- [`docs/engineering/tarefas-v2-00.md`](docs/engineering/tarefas-v2-00.md): tarefas com responsável, SHA-base e aceite.
- [`docs/engineering/inventario-contratos-v1.md`](docs/engineering/inventario-contratos-v1.md) e [`docs/engineering/decisoes-pre-v2-00.md`](docs/engineering/decisoes-pre-v2-00.md): insumos da V1.
