# Especificação das verificações arquiteturais da V2

| Informação | Valor |
| --- | --- |
| Estado | Especificação; contraprovas e alteração dos testes não fazem parte desta entrega |
| Base factual | `64fe48767815449bc79a4f120b5c1ae1c0ce80ff` |
| Testes existentes | `tests/architecture/test_boundaries.py`, blob `2a4064757fe08afbeb6f0611837d3eabe286d0ab` |
| Método proposto | `unittest` e AST da biblioteca padrão; sem dependência nova |

## 1. Propósito e estados das regras

Esta especificação documenta os controles existentes e os controles que poderiam ser acrescentados. Ela não implementa verificações nem contraprovas.

Estados usados nesta especificação:

- **Aprovada/documentada:** uma fonte normativa citada explicita a fronteira. A classificação não afirma que um contrato consolidado offline já foi integrado ou aceito. A regra só pode bloquear CI se continuar vigente, o contrato estiver aceito/integrado e a suíte estiver conectada pela tarefa responsável.
- **Controle de teste:** existe uma asserção em `test_boundaries.py`, mas não foi identificada uma fonte normativa independente que a torne bloqueio de arquitetura. Não promover a novo bloqueio de CI sem aprovação.
- **Proposta:** controle ou contraprova futura não existente na árvore. Não bloqueia CI até decisão explícita.

Na base, o arquivo de fronteiras contém treze métodos de teste que inspecionam a árvore ou as concessões reais, sem injetar violações. O teste `test_the_probe_detects_an_effect` em `tests/architecture/test_domain_import.py` é o único controle positivo registrado: verifica que o probe detecta uma mutação deliberada de ambiente. Isso não equivale a contraprovas das regras da árvore. A menção “bloqueável após integração da suíte no CI” nas linhas abaixo é sempre condicional à vigência e aceitação do contrato que fundamenta a regra.

Para as regras que apontam para arquivos sem SHA próprio, a fonte é a árvore `64fe48767815449bc79a4f120b5c1ae1c0ce80ff`. Contratos históricos citados na coluna “Fonte” devem ser avaliados pelo estado declarado em seu próprio cabeçalho.

## 2. Regras de fronteira

| ID / teste atual | Regra e vigência | Controle válido | Violação intencional que o teste futuro deve detectar | CI |
| --- | --- | --- | --- | --- |
| A-01 `test_source_tree_is_present` | O teste AST precisa de uma raiz de pacote. Fonte: próprio `test_boundaries.py` @ blob `2a4064757fe08afbeb6f0611837d3eabe286d0ab`. É guarda do harness, não regra de desenho. | `src/distroless_factory/catalog/model.py` existe. | Executar o probe sobre uma raiz temporária sem `catalog/model.py`; o teste de harness deve falhar de modo explícito. | Controle de teste; não é gate arquitetural autônomo. |
| A-02 `test_every_module_belongs_to_a_declared_layer` | Cada módulo de produção pertence a um ponto de entrada ou capacidade declarada. Fonte: `test_boundaries.py`; organização por capacidades em CL-08 §2 e CL-09 §2 @ base. | `catalog/units.py` é atribuído a `catalog`; `lifecycle/rules.py` a `lifecycle`. | Adicionar em cópia temporária `src/distroless_factory/unknown/module.py`. | Aprovada/documentada; bloqueável após integração da suíte no CI. |
| A-03 `test_runtime_imports_only_the_standard_library_and_this_package` | Núcleo sem dependência de runtime de terceiros; terceiros só em módulo de driver com concessão. Fonte: `pyproject.toml` e CL-08 §2.2 / CL-09 §2.3 @ base. | `catalog/units.py` importa o próprio pacote e módulos permitidos da biblioteca padrão. | Adicionar `import requests` a `lifecycle/rules.py`; ou importar `boto3` de `adapters`. | Aprovada/documentada; bloqueável após integração da suíte no CI. |
| A-04 `test_pure_capabilities_import_only_pure_modules` | Capacidade pura importa somente módulos próprios permitidos e `PURE_STDLIB` mais suas extras declaradas. Fonte: CO-02 §4, CL-08 §2.1–2.2 e `PURE_CAPABILITIES` @ base. | `lifecycle/rules.py` importa `lifecycle.model`, `lifecycle.identity` e `catalog`. | Importar `lifecycle.ports`, `adapters` ou `drivers` de `lifecycle/rules.py`. | Aprovada/documentada; bloqueável após integração da suíte no CI. |
| A-05 `test_driver_modules_import_only_what_they_are_granted` | Driver importa apenas suas capacidades permitidas, biblioteca padrão concedida e terceiros listados para o módulo exato. Fonte: CL-08 §2.2, CL-09 §2.3 e CL-13 @ base. | `drivers.ecr` usa apenas `adapters`, `lifecycle` e o SDK concedido a esse módulo, quando implementado sob tarefa própria. | `drivers.ecr` importa `catalog` ou um pacote de terceiros não concedido. | Aprovada/documentada; bloqueável após integração da suíte no CI. |
| A-06 `test_driver_grants_name_driver_modules` | O nome de cada chave de concessão segue o formato de módulo de driver e identifica uma capacidade concedida; o teste valida nome e capacidade, não a existência física do módulo na árvore atual. Fonte: `test_driver_grants_name_driver_modules`, CL-08 §2.2 e tabela de concessões da CL-09 §2.3 @ base. | `distroless_factory.drivers.ecr` é uma chave de concessão com nome de driver e capacidade válida. | Inserir como chave `distroless_factory.composition`, usar um nome fora de `drivers` ou uma capacidade não concedida. | Aprovada/documentada; bloqueável após integração da suíte no CI. |
| A-07 `test_only_the_composition_root_and_the_drivers_import_the_drivers` | Somente a composição e módulos de driver importam `drivers`, inclusive em import tardio. Fonte: CL-08 §2.2 e CL-09 §2.1–2.3 @ base. | Uma futura `composition.py` importa drivers; módulos de `drivers` importam o próprio pacote. | Fazer `cli.py` importar `drivers.s3` diretamente, mesmo dentro de uma função. | Aprovada/documentada; bloqueável após integração da suíte no CI. |
| A-08 `test_capabilities_call_no_process_builtins` | Módulos de capacidade não chamam builtins de processo/I/O listados em `FORBIDDEN_BUILTINS`. Fonte: CL-08 §2.2 e `test_boundaries.py` @ base. | Um módulo puro recebe valores/Protocol e retorna resultado sem `open`, `print`, `exec` ou `eval`. | Chamar `open(path)` em `adapters/file_policies.py`; o mecanismo aprovado de leitura fica no driver. | Aprovada/documentada; bloqueável após integração da suíte no CI. |
| A-09 `test_only_the_system_clock_reads_the_clock` | Apenas `drivers.clock` lê o relógio de parede; casos de uso recebem `Clock` e regras recebem instante como valor. Fonte: CO-02 §4 e CL-08 §2.2 @ base. | `drivers.clock` chama `datetime.now`; `lifecycle/rules.py` recebe `now`. | Chamar `datetime.now()` em `lifecycle/rules.py` ou em outro adapter/driver. | Aprovada/documentada; bloqueável após integração da suíte no CI. |
| A-10 `test_lifecycle_rules_never_reach_the_ports` | Regras não importam nem chamam portas. Fonte: CO-02 §4 @ base. | `lifecycle/rules.py` decide a partir de modelos e valores recebidos. | `from distroless_factory.lifecycle.ports import ImageRegistry` em `lifecycle/rules.py`. | Aprovada/documentada; bloqueável após integração da suíte no CI. |
| A-11 `test_lifecycle_rules_never_import_the_use_cases` | Regras não dependem da orquestração. Fonte: CL-05A §§1–4 e `test_boundaries.py` comentário de CL-05A §9 @ base. | `lifecycle/usecases.py` usa regras; `lifecycle/rules.py` não importa `usecases`. | `from distroless_factory.lifecycle import usecases` em `lifecycle/rules.py`. | Aprovada/documentada; bloqueável após integração da suíte no CI. |
| A-12 `test_only_the_command_line_imports_the_composition_root` | A CLI é o único consumidor da raiz de composição. Fonte: CL-08 §2.2 e CL-09 §2.1–2.2 @ base. | Uma futura `cli.py` importa `composition`; os demais módulos não. | `lifecycle/usecases.py` importa `composition`. | Aprovada/documentada; bloqueável após integração da suíte no CI. |
| A-13 `test_only_the_module_entrypoint_imports_the_command_line` | Somente `__main__.py` importa a CLI. Fonte: asserção em `test_boundaries.py` @ base; não foi localizada regra normativa independente. | `__main__.py` importa `cli.main`. | `composition.py` ou `lifecycle` importa `cli`. | Controle de teste; não elevar a gate arquitetural sem decisão explícita. |
| A-14 `test_importing_the_domain_has_no_external_effect` | O teste atual verifica efeitos externos na importação. Fontes: `test_domain_import.py` @ base; CO-02 §4 e CL-05A §§1–4 definem pureza das regras e orquestração por portas, mas não declaram isoladamente um gate geral de importação para todo módulo listado em `DOMAIN`. | Importar os módulos listados em `DOMAIN` numa instância Python isolada produz lista `effects` vazia. | Um módulo importado cria socket, inicia subprocesso, escreve arquivo ou altera ambiente durante import. | Controle de teste; não elevar o escopo do teste a um gate arquitetural geral sem aprovação explícita. |

## 3. Contraprovas

Contraprovas futuras são testes adversariais separados e não fazem parte desta entrega. Para cada regra marcada aprovada:

1. conservar um exemplo válido que a regra aceite;
2. aplicar uma única violação intencional a uma cópia temporária da árvore ou a um AST sintético;
3. executar o mesmo predicado usado pela verificação normal;
4. exigir rejeição específica da violação;
5. remover a cópia temporária ao final, sem alterar a árvore real.

Exemplos da coluna anterior são sugestões de mutação, não afirmações de que a suíte já os executa. O teste `test_the_probe_detects_an_effect` demonstra apenas que o probe de import detecta `os.putenv`; não valida nenhuma das contraprovas AST A-02–A-13.

## 4. Estratégia de verificação

- Usar `unittest` e `ast` da biblioteca padrão; sem pacote novo.
- Analisar arquivos `src/distroless_factory/**/*.py` em ordem determinística; não importar código do produto para decidir suas fronteiras.
- Resolver imports absolutos e relativos, e percorrer também imports tardios dentro de funções.
- Manter concessões de driver por nome pontuado de módulo; não criar uma permissão global para `drivers`.
- Manter o probe de importação em subprocesso isolado para detectar efeitos de import. Seu escopo é definido pela lista de módulos e eventos observados; não afirmar que prova ausência de todo efeito possível.
- Executar a suíte completa com o comando padrão do repositório, e adicionar a verificação de CI pela tarefa de CI aprovada, não por esta documentação.
- Regra nova só pode bloquear CI se estiver vigente, explicitamente aprovada/aceita e integrada pelo processo responsável. Regra apenas sugerida, teste de integridade do harness ou contraprova futura continua não bloqueante até essa decisão.

## 5. Exclusões

Esta especificação não autoriza:

- alterar `tests/architecture/` ou adicionar contraprovas;
- ampliar ou corrigir concessões da tabela atual;
- reorganizar ou renomear módulos;
- remover `v1_promotion`;
- tornar propostas do ADR-0002 ou do roadmap em gates obrigatórios;
- alterar CI, workflows, contratos de runtime ou dependências.

## 6. Fontes

- Código de fronteiras: `tests/architecture/test_boundaries.py`, blob `2a4064757fe08afbeb6f0611837d3eabe286d0ab` na árvore `14ac194fd59ed978b426a9e5947406fa987284ad`; idêntico na base `64fe48767815449bc79a4f120b5c1ae1c0ce80ff`.
- Probe de import: `tests/architecture/test_domain_import.py` na base `64fe48767815449bc79a4f120b5c1ae1c0ce80ff`.
- Regras de domínio: [`contrato-lifecycle-co-02.md`](contrato-lifecycle-co-02.md) §4.
- Casos de uso: [`contrato-casos-de-uso-cl-05.md`](contrato-casos-de-uso-cl-05.md) §§1–4 e 9.
- Fronteiras de capacidades: [`contrato-politicas-relogio-cl-08.md`](contrato-politicas-relogio-cl-08.md) §2.
- Composição: [`contrato-composicao-cli-cl-09.md`](contrato-composicao-cli-cl-09.md) §§2.1–2.3.
- Driver ECR: [`contrato-registry-ecr-cl-13.md`](contrato-registry-ecr-cl-13.md), resumo normativo e §13.
