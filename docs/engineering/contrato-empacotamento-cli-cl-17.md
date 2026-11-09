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

### 3.2 Esquema de versão — opção B, decidida pelo owner em 2026-11-02

#### 3.2.1 Decisão registrada

Origem: [registro do owner no Issue #61](https://github.com/alric-corp/alric-containers-image-base-v2/issues/61#issuecomment-6590074248), de 2026-11-02. Texto da decisão:

> CL-17: escolho a opção B, a versão local do commit, `0.1.0.dev0+g<SHA completo>`. Um build sem SHA fica em `0.1.0.dev0`, com revision unavailable, e a versão final de um lançamento sai por decisão minha.

Este contrato registra essa escolha e não decide nada além dela. O que a decisão não fixa permanece com o owner (§3.2.7).

#### 3.2.2 Alternativas consideradas

| Opção | Exemplo ilustrativo | Consequências | Estado |
| --- | --- | --- | --- |
| A. Sequência de desenvolvimento por integração | `0.1.0.devN` | Ordenação explícita de pré-lançamentos; exige definir quem avança e registra `N` e como a sequência continua após uma versão final | Não escolhida |
| B. Versão local derivada do commit | `0.1.0.dev0+g<SHA completo>` | A versão distingue commits sem contador separado; acopla a versão ao SHA; não dá ordem entre integrações (§3.2.5) | **Escolhida pelo owner** |

#### 3.2.3 Forma da versão

| Caso | Versão | `--version` | `executor.revision` |
| --- | --- | --- | --- |
| Pacote de instalação pinada, com SHA válido | `0.1.0.dev0+g<SHA>` | `distroless-factory 0.1.0.dev0+g<SHA> (git <SHA>)` | `<SHA>` |
| Build de desenvolvimento sem SHA | `0.1.0.dev0` | versão e `revision unavailable` (§4.3) | `null` |
| Lançamento final | decidida pelo owner antes do build (§3.2.6) | conforme a decisão | conforme a decisão |

Onde `<SHA>` é o SHA completo do §3.1 e do §4.1, 40 caracteres hexadecimais minúsculos, o mesmo valor em todos os lugares em que aparece. A versão é a parte pública `0.1.0.dev0`, o sinal `+` e o rótulo local `g<SHA>`.

- **Fonte da parte pública:** o literal do pacote que `distroless_factory.__version__` expõe na base (`0.1.0.dev0`). Ela muda só por decisão do owner.
- **Fonte do rótulo local:** o SHA que o build recebeu e validou contra o checkout (§4.1). Nenhuma outra fonte vale: não há data, contador, nome de branch, tag nem SHA abreviado.
- Um build sem SHA, de desenvolvimento, não leva rótulo local e não inventa um. Isso **não** relaxa o gate do §4.1: um artefato para instalação pinada sem SHA válido continua falhando o build.

#### 3.2.4 Semântica da especificação oficial

A semântica abaixo vem da especificação [Version specifiers](https://packaging.python.org/en/latest/specifications/version-specifiers/) do Python Packaging User Guide (a antiga PEP 440), consultada em 2026-11-02, e da reprodução registrada no pacote de evidências (`packaging` 26.3). O que não está na especificação nem na reprodução não é afirmado aqui.

| Afirmação do contrato | Trecho da especificação | Reprodução |
| --- | --- | --- |
| `0.1.0.dev0+g<SHA>` é um identificador de versão local válido: versão pública mais rótulo | Seção "Local version identifiers": "`<public version identifier>[+<local version label>]`" | aceito |
| `g<SHA>` é rótulo permitido | "local version labels MUST be limited to … ASCII letters … ASCII digits … periods (.)" e "MUST start and end with an ASCII letter or digit"; o `g` inicial e os 40 hexadecimais cumprem as duas regras | aceito |
| O rótulo é normalizado em minúsculas; um SHA em maiúsculas vira o mesmo texto minúsculo | Seção "Case sensitivity": "All ascii letters should be interpreted case insensitively within a version and the normal form is lowercase" | `gABCDEF` normaliza para `gabcdef` |
| Versão local não é publicada em índice público | "Local version identifiers SHOULD NOT be used when publishing upstream projects to a public index server, but MAY be used to identify private builds created directly from the project source" | não aplicável |
| A versão local ordena depois da mesma versão sem rótulo | Apêndice sobre a ordenação, que "requires that they sort as greater than the same version without a local version" | `0.1.0.dev0+g<SHA>` é maior que `0.1.0.dev0` |
| Ordem entre versões locais | Seção "Local version identifiers": cada segmento do rótulo, separado por `.`, é comparado à parte; segmento com letra é comparado lexicograficamente, sem distinguir caixa | `g` seguido de SHA é um só segmento, comparado como texto |
| A igualdade de versões não distingue `1.0` de `1.0.0` | Seção "Final releases", sobre a comparação dos segmentos de release: "the shorter segment is padded out with additional zeros as necessary" | `1.0` e `1.0.0` comparam iguais, e a forma normalizada de `1.0.0` continua `1.0.0` (reprodução desta correção, com `packaging` 26.0); por isso a conferência do §3.2.8 compara o texto normalizado |

#### 3.2.5 Casos de borda e garantias

Cada garantia diz o mecanismo que a sustenta e o que ela não cobre.

1. **O mesmo commit, construído duas vezes, dá a mesma versão.** Mecanismo: o rótulo vem só do SHA validado no build (§3.2.3), e a parte pública vem do literal do pacote. Não cobre: um build com SHA divergente do checkout, que o §4.1 recusa e que não produz versão.
2. **Dois commits diferentes com a mesma parte pública dão versões diferentes.** Mecanismo: o rótulo local tem o SHA completo, que difere (reprodução: dois SHA distintos dão versões distintas). Não cobre: dois commits cujo conteúdo é idêntico, que ainda assim têm SHA diferentes e, portanto, versões diferentes.
3. **A ordem entre versões locais não segue o Git.** Mecanismo: a comparação é por texto do segmento (§3.2.4); na reprodução, `g` + 40 noves ordena antes de `g` + 40 letras `a`, e isso nada diz sobre qual commit é mais novo. Consequência: a versão **não** dá ordem entre integrações. A ordem vem do histórico do Git, e nenhum consumidor deve usar a comparação de versão como sinal de recência.
4. **A versão local ordena depois de `0.1.0.dev0` e antes de `0.1.0.dev1` e de `0.1.0`.** Mecanismo: o apêndice da especificação e a reprodução. Não cobre: a política de qual versão pública vem depois, que é do owner (§3.2.6).
5. **A normalização não muda o SHA hexadecimal minúsculo.** Como o SHA do §3.1 já é minúsculo, a versão normalizada é igual à versão escrita. Se um build recebesse maiúsculas, o §3.1 e o §4.1 já o recusariam; a normalização em minúsculas da especificação é só a segunda barreira, e não substitui a validação.
6. **SHA abreviado ou com tamanho diferente de 40.** Seria uma versão local válida para a especificação (`g` mais hexadecimais), mas é recusado pelo §3.1 e pelo §4.1. A especificação aceita o que o contrato proíbe, então a barreira é a validação do build, não o parser de versão.
7. **Saída do `--version` (§4.2).** O SHA aparece duas vezes por construção: dentro da versão (`+g<SHA>`) e como revisão (`git <SHA>`). Os dois valores vêm da mesma fonte de build-info e devem ser iguais; a conferência está em §3.2.8.

#### 3.2.6 Lançamento final

A versão pública muda só por decisão do owner registrada **antes** do build (por exemplo, a passagem de `0.1.0.dev0` para uma versão final). Se um lançamento final leva ou não o rótulo local `+g<SHA>` fica para essa decisão: este contrato não escolhe. Qualquer que seja a decisão, a revisão do §3.1 continua sendo gravada no pacote e continua alimentando o `--version` e o `executor.revision`.

#### 3.2.7 Não decidido por este contrato

- A versão pública e a regra do lançamento final (§3.2.6), com ou sem rótulo local.
- Se a versão com rótulo local é publicada em algum índice, o que a especificação desaconselha para projetos públicos; o contrato mantém o que o §1 já exclui, nenhum índice.
- A forma de gerar o `__version__` ou os metadados no build; é da KI-16 (§7), sob a propriedade observável do §4.1.

#### 3.2.8 Requisição e read-back

**Requisição.** Tudo o que o read-back é comparado a vir do lado da requisição, não de outro read-back:

| Papel | Valor |
| --- | --- |
| `S` | o SHA completo que o build recebe, já validado contra o checkout (§4.1); ausente só no desenvolvimento sem revisão |
| `P` | a parte pública da versão: o literal `0.1.0.dev0` do pacote (§3.2.3) ou, num lançamento final, a versão pública que o owner autorizou antes do build (§3.2.6) |
| `L` | o regime do rótulo local do caso: **com rótulo** (a versão esperada é `P+g<S>`) ou **sem rótulo** (a versão esperada é `P`). O desenvolvimento pinado é sempre com rótulo e o desenvolvimento sem revisão é sempre sem; o lançamento final segue a decisão do owner (§3.2.6) |
| `V` | a versão esperada para o caso, formada por `P`, `L` e `S`, como na linha acima |

**Read-back.** Três leituras, depois de instalar:

| Papel | Valor |
| --- | --- |
| Leitura 1 | a versão e a revisão lidas dos metadados do pacote instalado: `V1` e `S1` |
| Leitura 2 | a saída do `--version`: a versão `V2` e a revisão `S2` (ou `revision unavailable`) |
| Leitura 3 | o `executor.revision` do relatório: `S3` (ou `null`) |

**Comparações.** A versão e a revisão são conferidas cada uma contra a requisição, e as leituras entre si. As comparações da versão são por texto, na forma normalizada pela especificação (§3.2.4, "Case sensitivity" e "Integer Normalization"), e não pelo operador de igualdade de versões: a especificação preenche com zeros o segmento de release mais curto na comparação ("the shorter segment is padded out with additional zeros as necessary"), e `packaging` trata `1.0` e `1.0.0` como iguais na reprodução, de modo que a igualdade de versões aceitaria um texto que o owner não autorizou. A comparação do rótulo, quando existe, é do texto inteiro depois do `+`, que deve ser exatamente `g<S>`, sem outro segmento.

| Cód. | Vale para | Comparação |
| --- | --- | --- |
| V-a | todo caso | `V1` é igual a `V`; a presença ou ausência de `+` em `V1` corresponde a `L` |
| V-b | todo caso | `V2` é igual a `V1` |
| R-a | com revisão (`S` existe) | `S1` é igual a `S`, e `S2` é igual a `S1` |
| R-b | com revisão | `S3` é igual a `S2` |
| R-c | com rótulo | o texto depois do `+` em `V1` é exatamente `g<S>`; as comparações R-a e R-b já fixam que `S`, `S1`, `S2` e `S3` são o mesmo valor |
| A-a | sem revisão (`S` ausente) | `V1` e `V2` são `0.1.0.dev0`, sem `+`; `S2` é `revision unavailable`; `S3` é `null`; nenhum SHA aparece em nenhuma leitura |

Uma comparação que falha recusa a verificação, e a comparação que falhou é a causa informada. A comparação R-c só existe para as versões que levam o rótulo: num lançamento final sem rótulo ela não se aplica, e `V1` e `V2` não podem ter `+`, mas a igualdade das revisões (R-a e R-b) continua obrigatória, porque a revisão é gravada em todo pacote (§3.2.6). O desenvolvimento sem revisão (A-a) fica separado: ele não compara revisão, porque não há `S`, e não substitui R-a a R-c para os demais casos, nem relaxa o gate do §4.1.

**Os seis casos.** Os valores de `P` do lançamento final abaixo são ilustrativos e condicionais à decisão futura do owner (§3.2.6); não são versões aprovadas. `S` e `T` são dois SHA completos diferentes. Cada linha mostra as três leituras; "recusado por" cita a primeira comparação que falha.

| # | Caso | Requisição | Leitura 1 | Leitura 2 | Leitura 3 | Resultado |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | Desenvolvimento pinado, com rótulo | `P` = `0.1.0.dev0`, com rótulo, `S` | `0.1.0.dev0+g<S>`, `<S>` | `distroless-factory 0.1.0.dev0+g<S> (git <S>)` | `<S>` | passa: V-a, V-b, R-a, R-b e R-c |
| 2 | Desenvolvimento sem revisão | `P` = `0.1.0.dev0`, sem `S` | `0.1.0.dev0`, sem revisão | `distroless-factory 0.1.0.dev0 revision unavailable` | `null` | passa: V-a, V-b e A-a |
| 3 | Lançamento final com rótulo | `P` = `0.1.0` (exemplo), com rótulo, `S` | `0.1.0+g<S>`, `<S>` | `distroless-factory 0.1.0+g<S> (git <S>)` | `<S>` | passa, só se o owner decidir por rótulo: V-a, V-b, R-a, R-b e R-c |
| 4 | Lançamento final sem rótulo | `P` = `0.1.0` (exemplo), sem rótulo, `S` | `0.1.0`, `<S>` | `distroless-factory 0.1.0 (git <S>)` | `<S>` | passa, só se o owner decidir por não ter rótulo: V-a, V-b, R-a e R-b; R-c não se aplica |
| 5 | Versão da CLI divergente, SHA correto | como o caso 1 | `0.1.0.dev0+g<S>`, `<S>` | `distroless-factory 9.9.9 (git <S>)` | `<S>` | recusado por V-b, embora R-a, R-b e R-c passem |
| 6 | Revisão divergente | como o caso 1 | `0.1.0.dev0+g<S>`, `<S>` | `distroless-factory 0.1.0.dev0+g<S> (git <T>)` | `<T>` | recusado por R-a (`S2` é `T`, não `S1`); R-b passa porque `S3` é igual a `S2`, o que mostra que a igualdade entre leituras não basta sem a requisição |

Exemplo não é limite. Cada comparação falha por qualquer diferença, não só pelas dos exemplos: `V1` com outro rótulo (`+g<T>`) é recusada por V-a e R-c; `V1` sem rótulo num caso com rótulo, ou com rótulo num caso sem, é recusada por V-a; `S3` diferente de `S2` é recusada por R-b; qualquer SHA ou string JSON `"null"` onde o caso é sem revisão é recusado por A-a.

**Tipo JSON no caso sem revisão.** No caso 2, `null` em `S3` é o valor JSON nulo previsto para `executor.revision` pela CL-09 §9.3 (`"revision": null`; “revision recebe o SHA do Git na M4-11”), não uma string. O RFC 8259 §3 distingue os tipos na gramática `value = false / null / true / object / array / number / string`; portanto, A-a aceita o valor JSON `null` e recusa a string JSON `"null"` ou uma string contendo SHA em `S3`.

| Regressão documental para `S3` no caso sem revisão | Tipo JSON | Resultado |
| --- | --- | --- |
| `null` | valor nulo | passa A-a, como no caso 2 |
| `"null"` | string | recusado por A-a |
| `"<SHA completo>"` | string | recusado por A-a |

**Mecanismo e limite.** A conferência tem as comparações acima como mecanismo, e o teste da KI-16 as aplica depois de instalar, não só ao valor que o build recebeu: a requisição não prova o read-back. Ela não cobre: a decisão do owner sobre `P` e `L` num lançamento final, que entra como dado da requisição e não é escolhida aqui; o conteúdo do checkout, que o §4.1 valida no build; nem o comportamento de instalação do `pip` ou do backend, que a KI-16 verifica e que este contrato não afirma.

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

A revisão independente do Codex deve referir o SHA completo final. PASS de revisão não representa aceite final; o owner decide o aceite. O esquema de versão é o escolhido pelo owner em 2026-11-02 (§3.2).

## 9. Referências

- Issue CL-17 (#61), §§2–9.
- Issue KI-16 (#27), §§4–7; implementação condicionada ao aceite deste contrato e aos pré-requisitos do despacho.
- [`contrato-composicao-cli-cl-09.md`](contrato-composicao-cli-cl-09.md), §§7.5, 9.3, 12 e 16.
- [`roadmap-v2.md`](roadmap-v2.md), §§3–5, M2-11 e M4-11.
- Base factual: `64fe48767815449bc79a4f120b5c1ae1c0ce80ff`.
