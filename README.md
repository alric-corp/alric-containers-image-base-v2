# alric-containers-image-base-v2

Factory Distroless V2: pacote Python `distroless_factory`, organizado por
capacidades, com domínio puro e a linha de comando `distroless-factory`.

> **Estado:** V2-00 concluída tecnicamente no escopo local (sem publicação remota,
> aprovação corporativa ou cutover). Esta branch tem o empacotamento, o contrato
> compartilhado do catálogo, a CLI, o domínio das doze unidades (CO-01; nove até a D11, #211), as fixtures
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
> até a entrada em operação da V2 e a definição objetiva de pronto.

A fase AWS tem os contratos CL-08 (políticas/relógio), CL-09 (composição/CLI),
CL-10 (fundação DEV), CL-11 (transporte S3) e CL-13 (ECR) consolidados nesta
entrega offline. A coordenação da CO-06 pelo Codex é registro histórico de rodadas anteriores; pela §13 do acordo, a coordenação vigente é do Conductor e a integração local do Kiro Crew. Kiro implementa
o Terraform (48 caminhos) e o driver S3 (seis), com revisão independente do Codex nas duas partes e um gate.
As confirmações pendentes do owner estão no roadmap; a fundação não foi aplicada.
> **Nomes reais de recursos AWS.** Nesta árvore, `factory-distroless-pipeline-role` (e a variante `-v1`) é um
> nome genérico que representa a role externa de pipeline. Os nomes reais não ficam versionados: os workflows
> os recebem por variável de repositório e a ferramenta `tools/aws_dev_inventory` os lê de
> `FACTORY_V2_DEV_OPERATOR_ROLE_NAME` e `FACTORY_V1_OPERATOR_ROLE_NAME`.

A role externa `factory-distroless-pipeline-role` já foi criada por CLI, com
autorização do owner: uma única policy inline, ECR limitado ao prefixo `image-base-*`
na conta/região DEV e trust GitHub OIDC com IDs fixos e
qualquer branch (`refs/heads/*`). A demonstração real exige um workflow autorizado
e código publicado; a criação da role não demonstra autenticação ou promoção.
A role de conformidade continua separada e gerenciada pela IaC. A correção da
revisão de `885841d` está na base desta rodada; as entregas CO-06 serão integradas
localmente pelo Codex após as revisões, preservando a worktree e a branch do Claude.

## Requisitos

- Python 3.12 ou mais novo.
- Núcleo sem dependência de runtime. A instalação baixa `setuptools` para o build.
- Extra opcional `aws` com `boto3`, `botocore` e `urllib3` pinados para os drivers
  futuros. A adoção continua pendente da confirmação D8j; a declaração do extra
  não constitui validação hospedada.

## Instalar

```sh
python3.12 -m venv .venv
.venv/bin/python -m pip install -e .   # desenvolvimento
.venv/bin/python -m pip install .      # instalação normal
# Após D8j, para desenvolver os drivers/rodar sua suíte (CO-06 em diante):
.venv/bin/python -m pip install -e '.[aws]'
```

## Testar

Da raiz do repositório, com o pacote instalado no venv:

```sh
.venv/bin/python -m unittest discover -s tests -t .
```

Os testes não acessam rede nem AWS. `tests/architecture` lê o código-fonte e
recusa dependências fora das fronteiras declaradas por módulo. Os testes futuros
do driver S3 exigem o extra `aws`, usam credenciais de exemplo em ambiente isolado
e substituem o envio. Runners hospedados ficam em `hosted/`, fora da descoberta,
e só rodam em janelas autorizadas.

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
- Fase AWS: [CL-08](docs/engineering/contrato-politicas-relogio-cl-08.md), [CL-09](docs/engineering/contrato-composicao-cli-cl-09.md), [CL-10](docs/engineering/contrato-ambiente-aws-cl-10.md), [CL-11](docs/engineering/contrato-transporte-s3-cl-11.md) e [CL-13](docs/engineering/contrato-registry-ecr-cl-13.md).
