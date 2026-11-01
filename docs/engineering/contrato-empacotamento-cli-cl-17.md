# Contrato CL-17 — empacotamento e identidade da CLI

| Informação | Valor |
| --- | --- |
| Estado | Proposta contratual para revisão independente do Codex e decisão do owner |
| Base factual | `64fe48767815449bc79a4f120b5c1ae1c0ce80ff` |
| Autoria | GitHub Copilot, conforme transferência registrada pelo Conductor no Issue #61 |
| Escopo desta entrega | Este documento; não implementa a KI-16 |
| Revisão e aceite | Codex no SHA exato; aceite final do owner |

## 1. Objetivo e limites

Este contrato define como a versão e a revisão do código da CLI serão identificadas, como o SHA será incorporado ao pacote e como o runner instalará a CLI a partir do código pinado. A implementação permanece na KI-16 (#27), depois do aceite deste contrato e dos pré-requisitos registrados naquela tarefa.

Esta entrega não altera a CL-09, o esquema do relatório, o roadmap, o `pyproject.toml`, o código, os testes ou workflows. Se a implementação exigir alteração fora da allowlist futura da KI-16, a necessidade deve ser proposta ao owner; não se presume autorização.

## 2. Estado factual na base

Os fatos abaixo foram conferidos na base integral indicada no cabeçalho:

| Fato | Fonte |
| --- | --- |
| A versão atual é `0.1.0.dev0`; o `pyproject.toml` a lê de `distroless_factory.__version__`. | `src/distroless_factory/__init__.py`; `pyproject.toml` |
| `distroless-factory --version` imprime atualmente o nome do programa e `__version__`. | `src/distroless_factory/cli.py`, `parser()` |
| O contrato CL-09 §9.3 já reserva `executor.revision` para o SHA do Git da M4-11 e define `null` antes dela. | `docs/engineering/contrato-composicao-cli-cl-09.md`, §9.3 |
| A CL-09 não autoriza mudar o esquema do relatório nesta tarefa. | CL-09 §9.3 e Issue #61, §§4–5 |
| A M4-11 exige versão por integração, revisão no `--version` e instalação no runner a partir do SHA pinado. | `docs/engineering/roadmap-v2.md`, §4, M4-11 |
| A M2-11 exige procedência do executor no relatório, incluindo versão e SHA. | `docs/engineering/roadmap-v2.md`, §3, M2-11; CL-09 §9.3 |
| O uso de um índice de pacotes, publicação de pacote, workflows, push e operação AWS estão fora desta entrega. | Issue #61, §5 |

As referências descrevem o conteúdo da base congelada, não afirmam que a CL-09 ou a M4-11 já estejam integradas ao `develop`.

## 3. Identidade do pacote e versão por integração

### 3.1 Regra comum

Cada pacote executável deve identificar separadamente:

1. **versão de distribuição**, no formato definido pelo owner;
2. **revisão de origem**, o SHA completo do commit Git cujo conteúdo foi empacotado.

A revisão é exatamente 40 caracteres hexadecimais minúsculos. Não usar SHA abreviado, nome de branch, tag móvel, data, `run_id`, nem valor inferido como substituto.

O pacote construído duas vezes a partir do mesmo commit e da mesma versão deve reportar a mesma identidade. A revisão não depende do diretório de instalação nem da presença do checkout original.

### 3.2 Escolha do esquema de versão — decisão pendente do owner

O contrato exige que cada integração aceita tenha uma versão declarada e rastreável, mas não escolhe o esquema. As alternativas para decisão são:

| Opção | Exemplo ilustrativo | Consequências |
| --- | --- | --- |
| Sequência PEP 440 de desenvolvimento por integração | `0.1.0.devN` | Ordenação de pré-lançamentos explícita; requer definir quem avança e registra `N`, e como a sequência continua após uma versão final. |
| Versão local PEP 440 derivada do commit integrado | `0.1.0+g<sha>` | A versão distingue commits sem contador separado; acopla a versão publicada ao SHA e requer definir o tratamento na transição para releases finais. |

Os exemplos não são versões aprovadas. O owner deve escolher o esquema, a regra para releases finais e a fonte de verdade da numeração antes da implementação. Não manter `0.1.0.dev0` para commits diferentes se isso contrariar a interpretação de “versão por integração” que o owner aceitar.

## 4. SHA de origem no pacote

### 4.1 Construção

O processo de build recebe o SHA completo do commit a empacotar e valida:

- formato de 40 caracteres hexadecimais minúsculos;
- igualdade com o commit efetivamente usado como fonte do build;
- presença da revisão no artefato resultante.

O build grava essa identidade em metadado/módulo de build incluído no pacote. O mecanismo concreto pode ser um hook do backend ou outro mecanismo aprovado na KI-16; a propriedade observável é obrigatória: os bytes instalados carregam a revisão sem depender de `.git`.

O job de build não deve aceitar silenciosamente um SHA fornecido que divirja do checkout. Para artefato destinado a execução pinada, ausência ou invalidade do SHA falha o build. Um fallback para branch, tag, data ou SHA curto é proibido.

### 4.2 Runtime e uma só fonte

O runtime lê versão e revisão apenas dos metadados incluídos no pacote. `--version` e `executor.revision` devem consumir o mesmo valor de revisão, por meio de uma única fonte de build-info:

- com revisão válida, `--version` apresenta o nome do programa, a versão e o SHA completo;
- o relatório mantém o esquema da CL-09 e preenche `executor.revision` com essa mesma string;
- a CLI e o relatório nunca executam `git`, leem `.git` ou consultam o checkout em runtime.

A saída deve ser estável e inequívoca; a forma textual recomendada é `distroless-factory <versão> (git <SHA-completo>)`. A implementação pode ajustar apenas a apresentação, preservando esses três elementos e a mesma revisão.

### 4.3 Revisão ausente

Um ambiente de desenvolvimento não empacotado com revisão pode carregar `revision = None`. Nesse caso:

- `--version` imprime a versão e o literal `revision unavailable`, sem sugerir um SHA;
- `executor.revision` permanece `null`, conforme a forma já definida na CL-09;
- não se fabrica SHA nem se usa outro identificador como se fosse revisão.

Isso não relaxa o gate de build: um artefato produzido para instalação pinada deve falhar se a revisão não estiver disponível ou não passar na validação.

## 5. Instalação no runner a partir de SHA pinado

O runner deve instalar a CLI cujo conteúdo foi obtido do SHA completo e imutável autorizado para aquela execução. O SHA usado para obter o código, o incorporado no pacote e o registrado no relatório deve ser idêntico.

Fluxo contratual:

1. receber o SHA completo por parâmetro explícito da configuração da execução;
2. obter o código nesse commit, em checkout destacado, sem depender de branch ou tag móvel;
3. construir o pacote no ambiente suportado, validando que a revisão incorporada corresponde ao SHA pinado;
4. instalar o artefato local produzido e invocar a CLI fora da raiz do repositório;
5. conferir que `--version` e `executor.revision` expõem o SHA pinado.

A instalação do pacote da Factory não consulta índice de pacotes. Ferramentas de build eventualmente necessárias devem ser providas/pinadas pelo ambiente de build, sem alterar a identidade da origem nem introduzir dependências de runtime. A estratégia concreta de disponibilização dessas ferramentas e do artefato pertence à implementação autorizada da KI-16/M4-01; esta entrega não cria workflow.

## 6. Compatibilidade preservada com CL-09

- `executor` continua com as chaves `package`, `version` e `revision`.
- `package` permanece `distroless-factory`; `version` permanece a versão da distribuição.
- `revision` passa de `null` para o SHA completo da origem, ou continua `null` somente no caso não pinado e sem metadado.
- Nenhuma outra chave, regra de serialização, código de saída ou formato do relatório CL-09 é alterado por este contrato.
- O preenchimento do campo não substitui nem modifica a procedência restante de M2-11.

Se uma inconsistência futura entre este contrato e CL-09 exigir emenda ao contrato vigente, registrar a proposta para decisão do owner e não editar CL-09 como parte da KI-16 sem autorização específica.

## 7. Implementação futura e allowlist proposta para KI-16

A KI-16 é planejamento, não autorização vigente. Para executar este contrato, o próximo despacho deve confirmar uma lista exata de caminhos. Proposta mínima para esse despacho:

| Caminho proposto | Finalidade |
| --- | --- |
| `pyproject.toml` | declarar a regra de versão e os metadados de build necessários |
| `setup.py` | hook de build, se necessário ao backend atual, para validar/incorporar a revisão |
| `src/distroless_factory/__init__.py` | preservar a versão pública e expor a fonte comum de identidade |
| `src/distroless_factory/_build_info.py` | metadados de build com revisão completa ou ausente |
| `src/distroless_factory/cli.py` | saída de `--version` com versão e revisão |
| `tests/unit/test_cli_version.py` | versão, revisão válida, revisão ausente e erro de metadado inválido |
| `tests/packaging/test_cli_install.py` | build/instalação por SHA completo e execução fora da raiz em Python 3.12 e 3.15 |

O Conductor deve rever essa proposta ao despachar a KI-16; o contrato CL-17 não amplia a allowlist da KI-16. Os testes futuros devem, no mínimo, provar:

1. `--version` contém versão e o SHA integral do pacote;
2. execução de `--version` e geração do relatório não leem `.git` nem chamam `git`;
3. o relatório mantém o esquema CL-09 e `executor.revision` é idêntico ao valor de `--version`;
4. SHA ausente em build pinado e SHA malformado/divergente causam falha explícita, enquanto o caso de desenvolvimento sem revisão não inventa identidade;
5. instalação de código obtido pelo SHA completo funciona em 3.12 e 3.15, fora da raiz e sem índice de pacotes para a distribuição Factory;
6. o relatório discrimina a contagem observada na baseline, confirma a preservação de todos os casos existentes, identifica os testes adicionais exigidos acima e registra a contagem real encontrada na entrega, com zero skips; não se exige que a contagem final permaneça igual à baseline.

## 8. Verificação e aceite desta entrega

Esta entrega é documental. Sua verificação é:

- o diff contém somente este arquivo novo;
- `git diff --check` está limpo;
- a suíte completa em Python 3.12 e 3.15 mantém as contagens da base, sem skips.

A revisão independente do Codex deve referir o SHA completo final. PASS de revisão não representa aceite final; o owner decide o aceite e a escolha do esquema de versão.

## 9. Referências

- Issue CL-17 (#61), §§2–9.
- Issue KI-16 (#27), §§4–7; implementação condicionada ao aceite deste contrato e aos pré-requisitos do despacho.
- [`contrato-composicao-cli-cl-09.md`](contrato-composicao-cli-cl-09.md), §§7.5, 9.3, 12 e 16.
- [`roadmap-v2.md`](roadmap-v2.md), §§3–5, M2-11 e M4-11.
- Base factual: `64fe48767815449bc79a4f120b5c1ae1c0ce80ff`.
