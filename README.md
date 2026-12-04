# alric-containers-image-base-v2

A Factory Distroless V2 constrói, verifica, assina, registra, aprova e promove imagens de
contêiner mínimas (*distroless*), com cada etapa registrada e verificável pelo digest. Este
repositório reúne o pacote Python `distroless_factory` (domínio puro, casos de uso, adapters e a
linha de comando `distroless-factory`), as definições de build das imagens, os workflows do
GitHub Actions, a infraestrutura como código dos ambientes e a documentação.

## Comece por aqui

| Se você quer... | Leia |
| --- | --- |
| Entender o que a Factory entrega, consumir uma imagem pelo digest e saber o que já foi provado | [Guia de produto](docs/product/README.md) |
| Operar, manter e evoluir a Factory: arquitetura, workflows, cadeia DEV, atualização, CVEs, testes | [Guia técnico](docs/technical/README.md) |
| Consultar contratos, decisões e roteiros | [`docs/engineering/`](docs/engineering/) e [`docs/adr/`](docs/adr/) |
| Rodar os testes e a CLI neste repositório | seções "Requisitos", "Instalar", "Testar" e "Executar" abaixo |

## O que o repositório tem

| Capacidade | Onde ler o detalhe |
| --- | --- |
| Catálogo de doze unidades (runtime e `-dev`, 24 artefatos) e seleção atômica | [Guia técnico, capítulo 1](docs/technical/01-arquitetura.md) |
| Cadeia DEV: build, scan, publicação por digest, assinatura, registro, consumer smoke, aprovação por política e promoção | [Guia técnico, capítulo 8](docs/technical/08-cadeia-dev.md) |
| Catálogo dos 29 workflows de `.github/workflows/` | [Guia técnico, capítulo 3](docs/technical/03-workflows.md) |
| Detecção, decisão de ciclo e atualização mecânica | [capítulo 3](docs/technical/03-workflows.md), seções do ciclo (`cycle-*`), do avaliador agendado e da atualização mecânica; [capítulo 6](docs/technical/06-atualizar-componentes.md) |
| Consumo seguro de uma imagem pelo digest | [Guia de produto](docs/product/README.md) e [`docs/engineering/jornada-consumidor-v2.md`](docs/engineering/jornada-consumidor-v2.md) |
| Adicionar ou atualizar uma unidade e os componentes da Factory | capítulos [5](docs/technical/05-adicionar-e-atualizar-unidade.md) e [6](docs/technical/06-atualizar-componentes.md) |
| CVEs e segredos | [capítulo 7](docs/technical/07-cves-e-seguranca.md) |
| Testes, CI e regras de trabalho em paralelo | [capítulo 9](docs/technical/09-testes-e-ci.md) |
| Plano e marcos | [`docs/engineering/roadmap-v2.md`](docs/engineering/roadmap-v2.md) |

## Estado, em quatro classes

Cada afirmação sobre o que existe tem uma classe: **implementado e integrado**, **validado
offline**, **demonstrado no DEV** ou **planejado**. Uma classe não implica a seguinte. O mapa
completo, com a evidência de cada capacidade, está no
[Guia técnico](docs/technical/README.md#mapa-de-capacidades), e a visão para quem consome está na
seção 7 do [Guia de produto](docs/product/README.md).

Em resumo, na `develop` lida para esta revisão:

- **Implementado e integrado:** o pacote, o catálogo, a CLI e os workflows manuais da cadeia DEV
  (qualquer unidade do catálogo, uma por release). Há também um avaliador agendado do ciclo, que
  decide, registra e, com a variável `CYCLE_DEV_SCHEDULE_ENABLED` ligada, despacha o ciclo DEV
  elegível, e uma atualização mecânica de receitas, manual e desligada por padrão. O despacho do
  merge mecânico pelo avaliador está implementado, mas desativado: depende da variável
  `MECHANICAL_UPDATE_ENABLED`, que não existe no repositório.
- **Demonstrado no DEV:** a cadeia de unidades individuais (por exemplo `python3-13` e `go1-26`),
  com as ressalvas dos guias, e a primeira execução completa do ciclo DEV: o run `47062837709`
  (`nodejs24`, D54 de 03/12) despachou build, assinatura, registro, smoke, aprovação, promoção e
  leitura independente, todos em success (#179, comentários 7372105461 e 7372109268).
- **Primeiro ciclo agendado:** o evento `schedule` `47116615496` despachou um único ciclo
  (`47116874152`, `go1-26`), que parou em `HOLD` antes do registro (`DEVELOP_MOVED_CONSUMED`)
  porque a `develop` avançou durante o ciclo (#179, comentário 7380229789). Esse `HOLD` foi encerrado
  de forma governada (`CLOSED_AFTER_DEVELOP_MOVED`) pelo run manual `47257725340`, sem despacho nem
  escrita AWS (#235, comentário 7399897036).
- **HOM:** a fundação está provisionada, o read-back D57 hospedado terminou em PASS, os três workflows de
  HOM estão instalados em `.github/workflows/` (PR #357) e a política de promoção HOM está habilitada só para
  `nodejs24`. A primeira promoção HOM foi executada e aceita (#42): run `promote-hom.yml` `47150577464`, `PROMOTED`
  na leitura independente (aceite no #42, comentário 7399010511). Os workflows de HOM só recebem
  `workflow_dispatch`. O elo automático do resultado DEV para a HOM está implementado (#367, `develop` `b31cfa20`) e
  **desligado**: a variável `CYCLE_HOM_ENABLED` não existe entre as variáveis do repositório (lido por GET), e nenhum
  run automático da HOM foi executado (#240).
- **Ainda não comprovado:** um ciclo agendado que chegue à promoção e à leitura independente.
  Nenhum guia descreve a recorrência ponta a ponta como operacional.

> A identidade usada pela pipeline fica descrita nos contratos de engenharia
> ([CL-10](docs/engineering/contrato-ambiente-aws-cl-10.md)). Este README não repete nomes de
> contas, roles ou buckets. Criar a role não demonstra autenticação nem promoção: isso só vale com
> um workflow hospedado autorizado, com run citado.

## Requisitos

- Python 3.12 ou mais novo.
- Núcleo sem dependência de runtime. A instalação baixa `setuptools` para o build.
- Extra opcional `aws` com `boto3`, `botocore` e `urllib3` pinados para os drivers
  de S3, ECR e STS. O CI instala `'.[aws]'`; a declaração do extra não constitui
  validação hospedada contra a AWS.

## Instalar

```sh
python3.12 -m venv .venv
.venv/bin/python -m pip install -e .   # desenvolvimento
.venv/bin/python -m pip install .      # instalação normal
# Para desenvolver os drivers e rodar a suíte completa:
.venv/bin/python -m pip install -e '.[aws]'
```

## Testar

Da raiz do repositório, com o pacote instalado no venv:

```sh
.venv/bin/python -m unittest discover -s tests -t .
```

Os testes não acessam rede nem AWS. `tests/architecture` lê o código-fonte e
recusa dependências fora das fronteiras declaradas por módulo. Os testes dos
drivers exigem o extra `aws`, usam credenciais de exemplo em ambiente isolado
e substituem o envio. Runners hospedados ficam em `hosted/`, fora da descoberta,
e só rodam em janelas autorizadas.

## Executar

```sh
distroless-factory --version
distroless-factory units list [--format text|json]
distroless-factory units validate ARTIFACT... [--format text|json]
python -m distroless_factory units list
```

Os demais subcomandos (`plan`, `promote`, `reconcile`, `register-release` e `approve-by-policy`)
são chamados pelos workflows da cadeia DEV e descritos no
[Guia técnico](docs/technical/01-arquitetura.md).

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
