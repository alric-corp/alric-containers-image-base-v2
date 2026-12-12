# Contrato CL-09 — composição das portas e CLI de operação

| Informação | Valor |
| --- | --- |
| Data | 2026-10-23 |
| Estado | CONSOLIDADO OFFLINE para publicação pelo integrador; CO-07 não iniciada, dependências e confirmações do owner preservadas |
| Base | v2-00/claude-foundation no commit que publica este contrato (filho de 30235dd) |
| Ponto de partida da CO-07 | o SHA do integrador que contiver o commit que publica este contrato (com a regra de fronteira do §2.3), integrar a CO-06 (CL-10 e CL-11) e depois a CO-05 (CL-08), na ordem da decisão E, e republicar este contrato com os nomes de classe dessas entregas no lugar dos papéis da versão anterior: `FilePolicies` (CL-08), `SystemClock` e `FixedClock` (CL-08), `S3Transport` (CL-11) e `new_s3_client` (CL-11) |
| Regras herdadas | [CL-05A](contrato-casos-de-uso-cl-05.md) §3, §4, §5.2 e §6 (G1); N2 de [`cenarios-adicionais-cl-05b.md`](cenarios-adicionais-cl-05b.md); [G2](contrato-evidencias-g2.md) §8.1, itens 1 (transporte: uma requisição por chamada, `StorageError`, `ResponseLost`, nenhuma outra exceção) e 6 (as quatro formas, o fallback e o defeito que propaga); [CL-07](contrato-adapters-s3-cl-07.md) §A; decisões do integrador de 2026-10-23 (nomes, produtor aceito, extra `aws` e capacidade `drivers/`, CL-08, CL-11, janelas e conferência de identidade) e decisões de alinhamento do integrador de 2026-10-23 (A: fronteiras; B: gates do destino; C: clientes, sessão e drivers; E: tarefas e ordem; G: resolução das pendências); [acordo](acordo-de-trabalho.md) §2, §8 e §11. O que este documento não diz, vale como lá |
| Responsáveis | contrato: Claude (histórico); integração: Kiro Crew (acordo §13, owner 2026-10-24); implementação e testes: Kiro Crew (CO-07); demonstração offline pela CLI (M2-02, depois da CO-07, decisão E): Kiro Crew; revisão independente do preflight e dos gates: Codex (decisão C1 do owner de 2026-10-26: o Kiro Crew implementa e o Codex revisa; antes a implementação era do Codex e a revisão do Kiro) |
| Gate de aceite | um só, na integração (§14): defeito material bloqueia; observação editorial ou melhoria vai para o backlog do [roadmap](roadmap-v2.md) §8, sem nova rodada |
| Insumos | roadmap M1-09, M2-01, M2-02, M2-08, M2-09, M2-11 e M3-10; KI-06 ([`aceite-demonstracao-dev.md`](aceite-demonstracao-dev.md)); pesquisa ECR de 2026-10-23 (IDs `DR-`, `RT-`, `BC-`, `NX-`, `RP-`, `IAM-01`, `Q-T4`); pesquisas de infraestrutura e S3/boto3 de 2026-10-23 (`_out/claude/aws-phase-2026-10-23/research-facts.txt` e `research-s3-facts.txt`, IDs marcados "infra"); verificações desta redação (IDs `V-`, §13) |

Consolidação preparada pelo Codex na branch própria `v2-03/codex-aws-contract-alignment`, a pedido do owner durante a pausa do integrador, a partir dos rascunhos arquivados de 2026-10-23. Não modifica a branch do Claude nem inicia implementação. As pendências explícitas do owner continuam abertas; os dois trechos colados não transmitidos não são tratados como decisões. Referências à publicação pelo integrador descrevem o gate futuro, não uma integração já realizada.

## Resumo normativo

- **Entrega.** CO-07 (Kiro, com revisão do Codex; decisão C1 do owner de 2026-10-26): a raiz de composição `composition.py` (configuração TOML fechada, ordem de composição, preflight de identidade e gates do destino em DEV) e os comandos `plan`, `promote` e `reconcile` em `cli.py`, com relatório JSON e códigos de saída fechados; na entrega, o modo AWS ficava recusado até a CL-12, a CL-13 e a CL-14 entregarem os backends que faltavam, e no `develop` `011df7c0` os três têm padrão, sem recusa no passo 4 por falta deles (`composition.py:51-59` e `:841-849`; §1). M2-02 (Kiro): D-01 a D-14 pela CLI, offline, sobre composições injetadas.
- **Conferir primeiro:**
  1. Nenhuma rede antes do passo 6 do §4.2; no preflight, uma única `GetCallerIdentity`, precedida só pelas requisições do provedor de credenciais do perfil, todas com uma tentativa e no endpoint STS regional, sobre a sessão fixada do §4.4; nenhuma porta antes do `MATCH` (§5).
  2. Configuração fechada (§3.2, §3.3): conta e região iguais à tabela fixa de `composition.py` (DEV `712107929769` e `us-east-1`; HOM `248908662184` e `sa-east-1`; O-12); `policies_dir` resolvido para caminho absoluto antes do `PolicyDirectory` da CL-08.
  3. Gates do destino (§6.4): 401, 403, 5xx, resposta perdida ou não interpretável e status ou código sem linha própria são `NOT_CONCLUDED`; só um fato confirmado diferente do esperado é `FAILED`; `gates_passed` dá `None` sem nenhum check, `False` com algum `FAILED`, senão `None` com algum `NOT_CONCLUDED`, senão `True` (§6.2).
  4. Repositórios (§6.1): `check_destination` da CL-13, um `DescribeRepositories` por repositório, sobre os 18 artefatos do catálogo; a composição converte o `RepositoryCheck` no único registro de check, `DestinationCheck`.
  5. Clientes (§4.3): 10 s para conectar e 30 s para ler; `ignore_configured_endpoint_urls=True` e endpoint regional conferido no STS e no S3; `drivers/s3_configuration.py` instala, num cliente exclusivo de `new_s3_client`, os quatro mecanismos de um envio com as peças do `drivers/s3.py` da CL-11 e a lista `GetBucketVersioning` e `GetBucketPolicy`.
  6. Erros de `drivers/sts.py` e `drivers/s3_configuration.py` (§5.1): a tabela de `S3Transport` (CL-11) (`ClientError` pela operação, `ResponseLost` pelo envio) mais a regra do marcador `before-parse`; o resto propaga como defeito (saída 70).
  7. Códigos de saída do §8, totais e sem sobreposição; relatório do §9, determinístico, com exatamente um documento JSON na saída padrão.
  8. Fronteiras publicadas pelo integrador (§2.3): só `composition` e os módulos de `drivers` importam `drivers`; os dois drivers desta CL importam só o que lhes foi concedido.
- **Arquivos da CO-07** (§12.1). Novos em `src/distroless_factory/`: `composition.py`, `adapters/destination.py`, `drivers/sts.py` e `drivers/s3_configuration.py`; em `tests/unit/`: `test_composition.py`, `test_cli_operations.py`, `composition_fakes.py`, `adapters/test_destination.py`, `drivers/test_sts.py` e `drivers/test_s3_bucket_configuration.py`; `tests/fixtures/config/dev.toml` e os 12 arquivos de `tests/fixtures/cli/` (§11.2). Alterado, por delegação: `src/distroless_factory/cli.py`. Nunca `tests/architecture/**`, `pyproject.toml`, `ports.py`, `policies/**` nem os `__init__.py`.
- **Arquivos da M2-02** (§12.2). Novo: `tests/contracts/test_dev_isolation_cli.py`; alterado: `docs/engineering/aceite-demonstracao-dev.md`.
- **Dependências** (decisão E). Este contrato publicado, com a regra de fronteira e o extra `aws`; a CO-06 (CL-10 e CL-11) e depois a CO-05 (CL-08) integradas antes da CO-07; a M2-02 só com a CO-07 integrada.
- **Fora** (§16). Backends reais de `ReleaseRecords`, `ImageRegistry` e `ArtifactVerifier` (CL-12, CL-13, CL-14), que faltavam na entrega da CO-07 e são, os três, o padrão da composição no `develop` `011df7c0` (§1; `composition.py:51-59` e `:841-846`); HOM; recovery; workflows; trava técnica, lease e fencing.

Objetivo: dar à V2 um ponto de entrada operacional. Uma raiz de composição monta `LifecyclePorts` a partir de um arquivo de configuração e confere a identidade AWS antes de qualquer porta; os comandos `plan`, `promote` e `reconcile` rodam os casos de uso reais e entregam um relatório JSON e um código de saída fechados. É a entrada da CO-07 (Kiro, com revisão do Codex; decisão C1 do owner de 2026-10-26) e da M2-02 (Kiro, a matriz da KI-06 pela CLI). Com a CO-07 integrada, a CLI roda sobre composições injetadas nos testes; o modo AWS ficava recusado até que CL-12, CL-13 e CL-14 entregassem os três backends que faltavam, e no `develop` `011df7c0` os três têm padrão, montado no passo 7 (`composition.py:51-59`, `:841-846` e `:881-894`; §1).

## 1. Escopo

**Dentro:**
- raiz de composição `composition.py`: arquivo de configuração (§3), ordem de composição e recusa do modo AWS (§4), preflight de identidade (§5) e gates globais do destino em DEV (§6);
- comandos `plan`, `promote` e `reconcile` em `cli.py` (§7), códigos de saída (§8), relatório JSON e resumo (§9);
- regras da execução controlada pela CLI: janela, invocação única e GO/NO_GO (§10);
- testes da CO-07 e da M2-02 (§11) e listas exatas de arquivos (§12).

**Backends por porta.** "Modo AWS" é a única composição real; não há modo offline na configuração, e os testes injetam composições completas (§11).

| Porta | Backend no modo AWS | Contrato | Na entrega da CO-07 e no `develop` `011df7c0` (`composition.py:903-905`) |
| --- | --- | --- | --- |
| `UnitStates` | `S3UnitStates` sobre o driver S3 | CL-07 §A, CL-11 | composto |
| `TerminalReceipts` | `S3TerminalReceipts` sobre o mesmo driver | G2 §8.1, CL-11 | composto |
| `PolicyProvider` | provedor de políticas por arquivo, carregado uma vez num snapshot | CL-08 | composto |
| `Clock` | `SystemClock` ou `FixedClock` | CL-08 | composto |
| `ReleaseRecords` | registros de release nativos da V2 | CL-12 | **composto por padrão** no `develop` `011df7c0` (antes, **ausente**: recusa); montagem abaixo |
| `ImageRegistry` | adapter e transporte ECR, com o check `registry-repositories` (§6) | CL-13 | **composto por padrão** no `develop` `011df7c0` (antes, **ausente**: recusa); montagem abaixo |
| `ArtifactVerifier` | verificador real da CL-14 (`build_dev_verifier`), montado por `_default_verifier` | CL-14 | **composto por padrão** no `develop` `011df7c0` (antes, **ausente**: recusa); continua fail-closed (abaixo) |

**O verificador no `develop` `011df7c0`** (emenda de 2026-11-09, #75; as linhas citadas são as de `src/distroless_factory/composition.py` nesse SHA, salvo indicação):
- **Composição.** Sem verificador injetado, `compose` põe o padrão na tabela de backends (`:51`, `:59` e `:841-846`) e o monta no passo 7 (`:893-894`) com `_default_verifier` (`:560-591`), que chama `build_dev_verifier`. O modo AWS não recusa mais no passo 4 por falta dele (`:52-56`).
- **Fail-closed.** `TRUST` e `SCAN` são `Indeterminate`, nunca `PASSED`, enquanto o transporte das ferramentas não declarar as provas de cada execução (`:55-56`). Mecanismo: nenhuma ferramenta roda sem que o transporte declare antes a E5 (sempre) e a E1 (quando a execução recebe a credencial), e a falta da declaração encerra a chamada em `Indeterminate` (`adapters/verifier.py:74-81` e `adapters/verifier.py:579-584`). A composição só liga o confinamento que declara essas provas (a opção B do E5/E1) quando o diretório de layouts pré-buscados existe no runner (`:600-622`); sem ele, nenhuma prova é declarada.
- **As formas de ausência que continuam**, nenhuma delas `PASSED`: (1) backend: `{'verifier': None}` passado a `compose(..., backends=…)`, caminho só dos testes, ainda recusa no passo 4 (§4.2; `:841-849`); (2) canal de evidência: `:591` devolve `BackendParts(verifier)` sem canal, e com a fatia 2 da CO-07 integrada um `promote` sobre o verificador padrão termina na recusa do §9.9, item 7 (saída 2), até o backend fornecer o canal (CL-14 em `4c56bc2`, X-9); (3) provas: sem elas, `Indeterminate`, com `PORT_ERROR` e saída 3 (§9.8).
- **Os outros dois backends** (as linhas de `ReleaseRecords` e `ImageRegistry` da tabela, revistas na correção da emenda, #75): no mesmo SHA, os dois também têm padrão (`:51-54`, `:57-58` e `:841-846`), montado no passo 7. O de `releases` é `S3ReleaseRecords` sobre o transporte de registros, o mesmo dos estados e dos recibos, ligado ao ambiente da invocação (`:883`, `:887-890` e `:903-904`). O de `registry` é `_default_registry` (`:891-892`), que monta `EcrImageRegistry` sobre o transporte ECR e contribui o check `registry-repositories` do §6 (`:542-557`). A forma de ausência (1) vale para os dois: `None` injetado ainda recusa no passo 4 (`:841-849`).

Fora, com o destino de cada item: §16.

## 2. Onde a composição vive e as fronteiras publicadas em `test_boundaries`

### 2.1 Módulos

| Módulo | Camada | Pode importar | Papel |
| --- | --- | --- | --- |
| `src/distroless_factory/composition.py` (novo) | ponto de entrada (`ENTRYPOINTS`, desde `30235dd`) | biblioteca padrão; `catalog`, `lifecycle`, `adapters`; `drivers` só dentro de `compose`, por importação tardia | configuração, ordem de composição, julgamento do preflight, montagem dos gates |
| `src/distroless_factory/cli.py` (alterado) | ponto de entrada | biblioteca padrão; `catalog`, `lifecycle`, `adapters`; `composition` só dentro dos comandos operacionais, como já faz com o catálogo (`cli.py` L85-86) | argumentos, resolução da release, fluxo dos comandos, relatório, resumo e código de saída |
| `src/distroless_factory/adapters/destination.py` (novo) | capacidade pura `adapters` | o que `adapters` já pode: `lifecycle`, `datetime`, `hashlib`, `json` e `PURE_STDLIB` (`30235dd`) | interpretação dos checks do bucket de registros e agregação dos gates |
| `src/distroless_factory/drivers/sts.py` (novo) | `drivers` (`DRIVER_CAPABILITIES`; concessão própria em `DRIVER_MODULES`, §2.3) | `drivers`, `adapters`, `lifecycle` e `PURE_STDLIB`; de terceiros, `boto3`, `botocore` e `urllib3` | sessão do perfil nomeado e `GetCallerIdentity` |
| `src/distroless_factory/drivers/s3_configuration.py` (novo) | `drivers` (`DRIVER_CAPABILITIES`; concessão própria em `DRIVER_MODULES`, §2.3) | `drivers` (as peças de `drivers/s3.py`: `S3CallGuard`, `S3CallScope` e `TransportDefect`), `adapters`, `lifecycle`, `PURE_STDLIB` e `threading`; de terceiros, `boto3`, `botocore` e `urllib3` | `GetBucketVersioning` e `GetBucketPolicy` |

A sessão fica em `drivers/sts.py` (`open_session`, §4.4); a CL-11 não abre sessão. O `drivers/s3.py` da CL-11 (CO-06) expõe `client_config(region)`, `new_s3_client(session, region)` e as peças reutilizáveis dos quatro mecanismos de um envio, que `drivers/s3_configuration.py` usa (§4.3; decisão C).

### 2.2 Alternativas recusadas

- **Subpacote `composition/` como capacidade:** exigiria uma segunda camada não pura além de `drivers`, e a composição não é capacidade de domínio: é o único lugar que conhece todos os backends.
- **Composição dentro de `cli.py`:** misturaria argumentos e montagem, e a composição não poderia ser testada sem a linha de comando.

Escolhido: um módulo de topo, irmão de `cli.py`, importado só pela CLI. `cli.py` é arquivo central do integrador; `composition.py` passa a arquivo central depois da integração da CO-07 (acordo §2). A delegação explícita desta tarefa permite à CO-07 criar `composition.py` e alterar `cli.py` somente nos limites do §12.1. Depois da integração, a CO-08 recebe apenas a delegação da entrada registry e dos testes delimitados na CL-13 §13.1.

### 2.3 Fronteiras em `tests/architecture/test_boundaries.py`

O integrador publicou a regra de fronteira no commit que publica este contrato, no lugar da de `30235dd`, já implementada e sondada: 13 testes de fronteira e 12 violações injetadas, todas recusadas (decisão A). A CO-07 não altera `tests/architecture/**`. A regra, como está no arquivo central:
- `composition` está em `ENTRYPOINTS`, e só `cli` importa a composição (`test_only_the_command_line_imports_the_composition_root`);
- só `composition` e os módulos de `drivers` importam `drivers` (`test_only_the_composition_root_and_the_drivers_import_the_drivers`). O teste percorre a árvore inteira de cada módulo e pega também a importação tardia dentro de função: uma `cli` que importe um driver por conta própria, passando ao largo da composição e do preflight, é recusada (V-18);
- `DRIVER_CAPABILITIES = {'drivers': {'adapters', 'lifecycle'}}`: um módulo de `drivers` importa `drivers`, `adapters`, `lifecycle`, `PURE_STDLIB` e só o que `DRIVER_MODULES` concede a ele, pelo nome pontuado exato (`test_driver_modules_import_only_what_they_are_granted`), e nunca `catalog`, `cli`, `composition` nem `tests`. As concessões desta CL:
  - `distroless_factory.drivers.sts`: nenhum módulo da biblioteca padrão além de `PURE_STDLIB`; de terceiros, `boto3`, `botocore` e `urllib3`;
  - `distroless_factory.drivers.s3_configuration`: `threading`; de terceiros, `boto3`, `botocore` e `urllib3`;
- as demais concessões são da CL-11 (`drivers.s3`), da CL-13 (`drivers.ecr`) e da CL-08 (`drivers.policy_files` e `drivers.clock`, o único módulo em `CLOCK_READERS`); toda chave nomeia um módulo de `drivers` (`test_driver_grants_name_driver_modules`);
- `FORBIDDEN_BUILTINS` vale também em `drivers`, inclusive `open`;
- `adapters` tem `hashlib` entre as extras: `adapters/destination.py` cabe na entrada `adapters`, e `PURE_CAPABILITIES` não muda;
- pacotes de terceiros só entram por um módulo de `drivers` que os tenha concedidos, todos do extra `aws`, que o integrador publicou no `pyproject.toml` com `boto3==1.43.114`, `botocore==1.43.114` e `urllib3==2.8.0`.

Uma concessão nova é mudança do integrador: se a implementação precisar de outro módulo da biblioteca padrão num destes dois drivers, a CO-07 o pede ao integrador e nunca altera o arquivo.

### 2.4 Coordenação com a CL-11

- A capacidade `drivers`, as concessões por módulo e o extra `aws` estão publicados pelo integrador (§2.3); a CL-11, a CL-08, a CL-13 e esta CL só acrescentam módulos dentro dela, cada um com a concessão já publicada. A CL-09 não muda o arquivo de fronteiras nem o `pyproject.toml`.
- O AST não distingue importação tardia (pesquisa infra `PKG-02`). Por isso a prova de que o núcleo roda sem o extra `aws` é de execução: num interpretador novo (`-I -B`), importar `distroless_factory.cli` e `distroless_factory.composition` não carrega `boto3`, `botocore` nem `urllib3` (`tests/unit/test_composition.py`, §11.1). Essa prova não vê importação dentro de função; a regra do §2.3 cobre esse caso. `distroless-factory units ...` continua funcionando sem o extra.

## 3. Arquivo de configuração

### 3.1 Formato e leitura

- **TOML**, lido com `tomllib` da biblioteca padrão; nenhuma dependência nova.
- **Uma leitura:** `composition.load_configuration(path)` lê os bytes uma vez (no máximo 65 536), calcula o SHA-256 desses bytes (vai para o relatório, `config_sha256`), decodifica como UTF-8 estrito e analisa com `tomllib.loads`. O arquivo nunca é lido de novo.
- **Versão do TOML:** o Python 3.12 analisa TOML 1.0.0 e o 3.15, TOML 1.1.0 (V-01). Um arquivo que usa construções só do 1.1 (tabela inline em várias linhas, vírgula final em tabela inline, escapes `\e` e `\xHH`, hora sem segundos) é aceito no 3.15 e recusado no 3.12. O esquema 1 é TOML 1.0.0; o exemplo e as fixtures são 1.0, e a validação age sobre os valores lidos. A diferença entre interpretadores fica em "aceito × recusado", nunca em "outro significado".
- **Erros de leitura**, todos `ConfigurationError` (saída 2) com o caminho do arquivo e a mensagem original: arquivo ausente ou ilegível; mais de 65 536 bytes; UTF-8 inválido, que o `tomllib` deixa escapar como `UnicodeDecodeError`, e não como `TOMLDecodeError` (V-03); BOM; TOML inválido, inclusive chave ou tabela repetida (V-03). A mensagem usa `str(error)` (linha e coluna nas duas versões), nunca o atributo `doc`, que no 3.15 traz o documento inteiro.

### 3.2 Esquema fechado (`schema_version` 1)

| Chave | Tipo TOML | Obrigatória | Regra |
| --- | --- | --- | --- |
| `schema_version` | inteiro | sim | exatamente `1`; tipo `int`, nunca booleano (`true` é lido como `True`, que é `int` no Python, V-03) |
| `environments` | tabela | sim | chaves só `DEV` e `HOM` (valores de `Environment`); pelo menos uma |
| `environments.<ENV>.account` | texto | sim | `^[0-9]{12}$` (texto: uma conta pode começar com zero) e igual à conta do ambiente na tabela fixa (O-12, abaixo) |
| `….region` | texto | sim | `^[a-z]{2}-[a-z]+-[0-9]$`, o mesmo padrão do construtor de `S3Transport` (decisão C), e igual à região do ambiente na tabela fixa (O-12, abaixo) |
| `….profile` | texto | sim | perfil nomeado da configuração AWS disponível ao processo (na execução real, no runner); `^[A-Za-z0-9][A-Za-z0-9._@+=,-]{0,127}$`; nunca `default`, sem distinguir caixa |
| `….role_arn` | texto | sim | `^arn:aws:iam::([0-9]{12}):role/([A-Za-z0-9+=,.@_-]{1,64})$`: sem caminho, e a conta do ARN é `account` (V-12; pesquisa infra `IAM-08`) |
| `….policies_dir` | texto | sim | caminho não vazio, sem NUL; relativo ao diretório do arquivo de configuração, nunca ao diretório corrente; a composição o resolve para caminho absoluto antes de construir o `PolicyDirectory` da CL-08, que recusa raiz relativa (decisão C; §4.2, passo 5) |
| `….clock` | texto | sim | `system` ou `fixed` |
| `….fixed_now` | data-hora com deslocamento | só com `clock = "fixed"` | `tzinfo` definido (data-hora local é recusada, V-03); convertida para UTC; proibida com `system` |
| `….authorized_window` | texto | não | `^[a-z0-9][a-z0-9-]{2,62}$` |
| `….records.bucket` | texto | sim | 3 a 63 caracteres de `[a-z0-9-]`, começando e terminando com letra ou dígito, sem `--` |
| `….records.base_prefix` | texto | sim | `""` ou segmentos de `[A-Za-z0-9._-]+`, cada um terminado por `/`, sem `.` nem `..`, até 256 caracteres; se a regra de `S3Transport` (CL-11) for mais estrita, vale a dela |
| `….records.policy_deny_sids` | lista de textos | sim | 1 a 32 itens distintos, cada um `^[A-Za-z0-9]{1,128}$` (V-13) |
| `….registry.repository_prefix` | texto | sim | em DEV, exatamente `image-base-`, o prefixo do helper `image_base_repositories` (CL-13 §4.1) e do ARN `repository/image-base-*` da policy operator (CL-10 §4.7); outro valor é `ConfigurationError` com o caminho pontuado, antes de qualquer porta. Em HOM, `prefixo + artefato` mantém a validação lexical de nome ECR (2 a 256 caracteres, DR-04), sem autorizar a operação HOM, que continua fora desta fatia |

Nenhuma chave a mais, em nenhum nível; nenhuma omitida, salvo as marcadas como opcionais. A validação segue a ordem desta tabela e para na primeira violação: `ConfigurationError("configuration: environments.DEV.records.bucket: …")`, sempre com o caminho pontuado.

**Tabela fixa (O-12, decidida; decisão C).** `composition.py` traz, como constante revisada, o par (conta, região) de cada ambiente: DEV (`712107929769`, `us-east-1`, decisão de 2026-10-23) e HOM (`248908662184`, `sa-east-1`, roadmap §3, item 2). Uma seção cuja `account` ou `region` diverja do par do seu ambiente é `ConfigurationError` com o caminho pontuado (por exemplo `configuration: environments.DEV.account: …`), antes de qualquer chamada AWS. A configuração continua explícita e vai inteira ao relatório; a tabela fecha o caminho de uma seção coerente com um perfil e um destino de outra conta, que passaria no preflight e nos gates.

### 3.3 Restrições por comando

São "comandos de escrita" `promote` e `reconcile --mode repair`. Para eles, além do §3.2:
- `authorized_window` existe no ambiente e é igual a `--window`;
- `clock = "system"`. Um relógio fixo gravaria recibos com `completed_at` fictício e julgaria o soak num instante fictício;
- `records.base_prefix = ""`. A política do bucket da CL-10 protege o layout `v2/*` na raiz, e o check por Sid (§6) não confere os recursos: um prefixo levaria as escritas para fora da proteção sem que nada percebesse.

Para `plan` e `reconcile --mode inspect`: `--window` é opcional, mas, quando dado, precisa ser igual a `authorized_window` (sem ela no ambiente, é erro); o relógio fixo é aceito (simulação determinística, que o relatório mostra em `configuration.clock`); o prefixo é aceito.

Qualquer violação é `ConfigurationError`, saída 2, antes de qualquer chamada AWS.

### 3.4 Exemplo para DEV

```toml
# Factory Distroless V2: operational configuration (CL-09, schema_version 1).
schema_version = 1

[environments.DEV]
account = "712107929769"
region = "us-east-1"
profile = "factory-distroless-pipeline-role"
role_arn = "arn:aws:iam::123456789012:role/factory-distroless-pipeline-role"
policies_dir = "../alric-containers-image-base-v2/policies"
clock = "system"
authorized_window = "dev-2026102401"

[environments.DEV.records]
bucket = "712107929769-distroless-v2-records-dev"
base_prefix = ""
policy_deny_sids = ["DenyInsecureTransport", "DenyUnconditionalRecordWrite",
                    "DenyRecordWriteWithOtherCondition", "DenyRecordDeletion",
                    "DenyVersioningChange", "DenyLifecycleConfiguration"]

[environments.DEV.registry]
repository_prefix = "image-base-"
```

- Os Sids são exatamente os seis statements `Deny` da política de registros da CL-10 §4.3 (`infra/dev/tests/expected/records-bucket-policy.json`), na mesma ordem. Mudança nessa política exige alinhar esta lista e `tests/fixtures/config/dev.toml`; o teste usa o fixture da CL-10 como evidência independente da lista. O julgamento continua o alarme por Sid e `Effect` do §6.4, não uma interpretação completa da semântica IAM.
- `profile` é o nome de um perfil explícito do SDK. A role operator/pipeline `factory-distroless-pipeline-role`, agora a **role única de pipeline** (CL-10, 2026-11-04), foi provisionada externamente, com uma inline e nenhuma managed policy (CL-10 §4.6/§4.7). A decisão do owner é trust **somente GitHub OIDC**, `sts:AssumeRoleWithWebIdentity`, audience `sts.amazonaws.com` e subject `StringLike` `repo:alric-corp@178685987/alric-containers-image-base-v2@1424800881:ref:refs/heads/*`: IDs fixos e qualquer branch; sem principal IAM local nem condição `sts:RoleSessionName`. O nome de sessão é rótulo de auditoria escolhido pelo workflow, não autenticação.
- Para a operator, o perfil do runner usa `role_arn`, `web_identity_token_file` e `role_session_name`, sem `source_profile`. O arquivo efêmero contém o token OIDC do próprio job, com audience `sts.amazonaws.com`; obtenção, descarte e o arquivo de configuração são da futura composição do workflow (M4-01), não da CO-07. São próprios do `RUNNER_TEMP`, com modo `0600`, sem logs/artifacts. Não se presume que `configure-aws-credentials` exportar chaves no ambiente baste: com perfil explícito, `open_session` remove o provedor de credenciais do ambiente (§4.4). A CO-07 não cria workflow, não emite token real nem altera `~/.aws/`.
- Um perfil com credenciais de usuário produz ARN `arn:aws:iam::…:user/…`, e o preflight o recusa (§5). Um perfil `source_profile` não assume a operator: ele chama `AssumeRole`, não autorizado por essa trust. A conformance hospedada não usa perfil IAM local nem trust própria: roda como job de `workflow_dispatch` que assume a mesma role única por web identity (CL-10, 2026-11-04). O perfil e o ARN de exemplo não abrem uma janela nem conferem autorização de push.
- O mesmo conteúdo, com `policies_dir` apontando para o `policies/` do repositório, é a fixture `tests/fixtures/config/dev.toml` (§12).

Exemplo da seção de perfil que o futuro runner prepara, fora do arquivo TOML da aplicação; o caminho abaixo é ilustrativo, não uma credencial persistida ou um arquivo criado pela CO-07:

```ini
[profile factory-distroless-pipeline-role]
role_arn = arn:aws:iam::123456789012:role/factory-distroless-pipeline-role
web_identity_token_file = /caminho-efemero-do-runner/oidc-token
role_session_name = github-r200-a1
region = us-east-1
```

Esse perfil pode ser fornecido pelo arquivo próprio apontado ao SDK pelo runner; seu token/configuração obedecem ao escopo e descarte acima. O perfil explícito da CLI permanece obrigatório. A trust atual admite qualquer branch de `refs/heads/*` com os IDs fixos: não exige `main`, ambiente GitHub ou workflow reutilizável. Um job que use GitHub Environment emite outro contexto de subject e não está admitido por esse padrão; nenhuma ampliação é feita nesta CL.


## 4. Composição

### 4.1 Tipos

```python
class ConfigurationError(Exception):
    """The configuration, the policies or the composition refuse the invocation (exit 2)."""

    def __init__(self, detail: str, *, config_sha256: str | None = None,
                 configuration: 'EnvironmentConfiguration | None' = None) -> None: ...   # both for the report (§9.2)


class Command(StrEnum):
    PLAN = 'plan'
    PROMOTE = 'promote'
    RECONCILE = 'reconcile'


@dataclass(frozen=True)
class Invocation:
    """The parsed command line; argparse already validated every field (§7.2)."""

    command: Command
    config: str                         # --config, as given
    environment: Environment
    op_id: OperationId
    release: str | None = None          # --release text, resolved by the CLI (§7.3)
    resume: bool = False
    mode: ReconcileMode | None = None   # reconcile only
    operation: OperationId | None = None
    window: str | None = None

    @property
    def writes(self) -> bool:
        return self.command is Command.PROMOTE or self.mode is ReconcileMode.REPAIR


@dataclass(frozen=True)
class RecordsConfiguration:
    bucket: str
    base_prefix: str
    policy_deny_sids: tuple[str, ...]


@dataclass(frozen=True)
class RegistryConfiguration:
    repository_prefix: str


@dataclass(frozen=True)
class EnvironmentConfiguration:
    """One validated environment section (§3.2); built only by parse_configuration."""

    environment: Environment
    account: str
    region: str
    profile: str
    role_arn: str
    policies_dir: str                 # as written; compose makes it absolute against the configuration file's directory
    clock: str                        # 'system' or 'fixed'
    fixed_now: datetime | None        # UTC, only with clock 'fixed'
    authorized_window: str | None
    records: RecordsConfiguration
    registry: RegistryConfiguration


@dataclass(frozen=True)
class FactoryConfiguration:
    environments: tuple[EnvironmentConfiguration, ...]   # in Environment order


def parse_configuration(text: str) -> FactoryConfiguration: ...
def load_configuration(path: str) -> tuple[FactoryConfiguration, str]: ...   # (configuration, sha256 hex)


@dataclass(frozen=True)
class PolicyDigest:
    path: str      # relative POSIX path under policies_dir
    sha256: str    # of the exact bytes the CL-08 provider parsed


class PreflightResult(StrEnum):
    MATCH = 'MATCH'
    MISMATCH = 'MISMATCH'
    NOT_CONCLUDED = 'NOT_CONCLUDED'


@dataclass(frozen=True)
class CallerIdentity:
    account: str
    arn: str
    user_id: str


@dataclass(frozen=True)
class Preflight:
    result: PreflightResult
    expected_account: str
    expected_role_arn: str
    observed: CallerIdentity | None   # None when the answer could not be read
    detail: str = ''


def judge_identity(answer: object, configuration: EnvironmentConfiguration) -> Preflight: ...   # pure (§5.2)


class PreflightRefused(Exception):
    """The preflight did not MATCH (exit 2); carries what the report needs."""

    def __init__(self, preflight: Preflight, *, config_sha256: str,
                 policies: tuple[PolicyDigest, ...], configuration: EnvironmentConfiguration) -> None: ...


@dataclass(frozen=True)
class BackendParts:
    port: object
    checks: tuple[Callable[[], DestinationCheck], ...] = ()


Backend = Callable[[object, EnvironmentConfiguration], BackendParts]   # (session, configuration)


class AwsDrivers(Protocol):
    """Everything compose needs from the AWS drivers; tests pass a stand-in."""

    def open_session(self, profile: str, region: str) -> object: ...
    def caller_identity(self, session: object, region: str) -> object: ...
    def records_transport(self, session: object, configuration: EnvironmentConfiguration) -> object: ...
    def bucket_configuration(self, session: object,
                             configuration: EnvironmentConfiguration) -> BucketConfigurationTransport: ...


@dataclass(frozen=True)
class Composition:
    ports: LifecyclePorts
    configuration: EnvironmentConfiguration       # the validated environment section (§3.2)
    preflight: Preflight                           # always MATCH here (§5)
    config_sha256: str
    policies: tuple[PolicyDigest, ...]             # sorted by path
    destination: Callable[[], tuple[DestinationCheck, ...]]   # the global checks (§6), run by the CLI


def compose(invocation: Invocation, *, aws: AwsDrivers | None = None,
            backends: Mapping[str, Backend | None] | None = None) -> Composition: ...
```

- `parse_configuration` é a única função que valida a configuração; os construtores das dataclasses não validam, e só os testes as constroem diretamente (o `stand_in` do §11.1).
- `aws=None` usa os drivers reais, importados só dentro de `compose`: `open_session` e `caller_identity` de `drivers/sts.py` (§5.1), `records_transport` com `S3Transport` (CL-11), que implementa `ReceiptTransport` e `StateTransport`, e `bucket_configuration` com `S3BucketConfiguration` (§6.3). Os dois últimos criam cada um o próprio cliente S3, exclusivo, por `new_s3_client(session, region)` da CL-11 (§4.3).
- Na entrega da CO-07, `backends=None` usava `{'releases': None, 'registry': None, 'verifier': None}`, e a CL-12, a CL-13 e a CL-14 preencheriam esta tabela com seus construtores; no `develop` `011df7c0` elas já a preencheram: `backends=None` põe os três padrões na tabela (`composition.py:835-846`), montados no passo 7 (`:885-894`). Nenhuma delas muda a CLI. `checks` são chamáveis sem argumento que devolvem `DestinationCheck`.

### 4.2 Ordem

1. **Configuração:** `load_configuration(invocation.config)` e validação (§3).
2. **Ambiente:** `invocation.environment` existe na configuração; senão, `ConfigurationError`.
3. **Restrições do comando** (§3.3).
4. **Backends:** cada porta tem construtor. Faltando algum, `ConfigurationError` que nomeia todos os ausentes e o contrato de cada um, por exemplo `configuration: AWS mode cannot be composed yet: no backend for releases (CL-12), registry (CL-13), verifier (CL-14)`. Nenhum driver foi importado até aqui. Na entrega da CO-07, essa era a recusa do `compose` padrão; no `develop` `011df7c0` o `compose` padrão tem os três padrões e passa deste passo (`composition.py:841-846`), e a recusa vem só do `None` passado em `backends` para um nome, a forma de ausência (1) do §1 (`:841-849`).
5. **Políticas:** a composição resolve `policies_dir` para caminho absoluto, a partir do diretório do arquivo de configuração (§3.2), e o provedor por arquivo da CL-08 carrega o snapshot pelo `PolicyDirectory` dessa raiz absoluta e devolve os SHA-256 dos arquivos que leu (`provenance`, CL-08). O erro de configuração da CL-08 vira `ConfigurationError`, com a causa em `__cause__`. A composição nunca relê os arquivos para calcular digests.
6. **Preflight** (§5): `aws.open_session(configuration.profile, configuration.region)` fixa a sessão antes de qualquer cliente ou credencial (§4.4); a primeira rede da invocação: uma única `GetCallerIdentity` e, antes dela, as requisições do provedor de credenciais do perfil (para o perfil web identity do §3.4, uma `AssumeRoleWithWebIdentity`; §4.4).
7. **Montagem**, sem chamada nenhuma (criar cliente não envia requisição): `S3Transport` com `bucket`, `base_prefix` e o dono esperado (`account`), se a CL-11 o pedir; `S3UnitStates` e `S3TerminalReceipts` sobre **o mesmo** transporte, como na KI-06; o relógio (`SystemClock`, ou `FixedClock(fixed_now)`); os três backends; os checks do §6.
8. `LifecyclePorts(...)`, cuja construção confere o tipo de cada porta (`usecases.py` L79-95), e `Composition`.

**Invariantes:** nenhuma rede antes do passo 6; no passo 6, uma única `GetCallerIdentity` e as requisições do provedor de credenciais do perfil, todas com uma tentativa e no endpoint STS regional (§4.4, V-17); nenhuma chamada de porta dentro de `compose`; os checks do destino só rodam quando a CLI chama `destination()` (§6.2). "Uma única requisição STS" não é invariante possível: o perfil web identity do §3.4 chama `AssumeRoleWithWebIdentity` antes da `GetCallerIdentity`; um perfil IAM local pode chamar `AssumeRole`. Ambos os clientes internos recebem a configuração fixada na sessão do §4.4, não apenas o `Config` do cliente de preflight (V-17/V-20 para a sondagem histórica de `AssumeRole`).

Na entrega da CO-07 todos os backends do passo 4 eram `None`: sem injeção, toda invocação operacional terminava com saída 2 no passo 4, sem tocar a AWS. Era a recusa do modo AWS pedida pelo M1-09 até a chegada da CL-12, da CL-13 e da CL-14. No `develop` `011df7c0` as três chegaram: sem injeção, o passo 4 põe os três padrões na tabela e a invocação segue para o passo 5 (`composition.py:841-849`); a recusa do passo 4 fica para o `None` passado em `backends` (a forma de ausência (1) do §1), e um `compose` padrão que volte a recusar o modo AWS por falta de backend é defeito material (§14, item 3).

### 4.3 Clientes AWS

Uma sessão por invocação, aberta do perfil nomeado (§4.4), e todos os clientes saem dela, com a região da configuração.

| Ajuste | Valor | Por quê |
| --- | --- | --- |
| sessão | na sessão do botocore, antes de criar a sessão boto3, clientes ou resolver credenciais: região esperada, endpoint STS regional, endpoints configurados ignorados, FIPS/dual-stack desligados, uma tentativa e o default `Config` de 10 s/30 s do §4.4 | o `Config` das linhas seguintes vale só para os clientes que a composição cria. O cliente STS interno do provedor de credenciais (`AssumeRole` ou `AssumeRoleWithWebIdentity`, conforme o perfil) segue a sessão e, sem essa fixação, o ambiente: `AWS_ENDPOINT_URL_STS`, `AWS_STS_REGIONAL_ENDPOINTS=legacy` e `AWS_MAX_ATTEMPTS`, com nova tentativa sob throttling (V-17) |
| tentativas | `Config(retries={'mode': 'standard', 'total_max_attempts': 1})` | o padrão é `legacy` com até 5 envios, e `AWS_MAX_ATTEMPTS` vence um `Config` que fixa só o modo (RT-01 a RT-04); `adaptive` atrasa o primeiro envio (RT-05) |
| tempos | `connect_timeout=10` e `read_timeout=30` (segundos), os mesmos nos clientes STS, S3 e ECR (decisão C; os do `client_config` da CL-11) | o padrão é 60 s cada (NX-03) |
| endpoint | `ignore_configured_endpoint_urls=True`, `use_fips_endpoint=False`, `use_dualstack_endpoint=False` no cliente STS; nos clientes S3, os mesmos, pelo `client_config` da CL-11; o ECR faz o mesmo na CL-13 (decisão C) | `AWS_ENDPOINT_URL_STS` redireciona o STS para qualquer host sem esse ajuste (V-07); os outros dois mudam o host (pesquisa infra `RTY-03`) |
| STS | o endpoint resolvido precisa ser `https://sts.<region>.amazonaws.com`; outro é defeito, sem envio | o padrão do botocore 1.43.114 é regional, mas `AWS_STS_REGIONAL_ENDPOINTS=legacy` leva us-east-1 ao endpoint global (V-07); com a fixação da sessão (primeira linha), o ambiente não muda mais o endpoint (V-17), e a conferência fica como guarda |
| S3 de configuração | um cliente exclusivo, criado por `new_s3_client(session, region)` da CL-11 (com `client_config(region)`), cujo `meta.endpoint_url` precisa ser `https://s3.<region>.amazonaws.com`; nele, `drivers/s3_configuration.py` instala, com `S3CallGuard(client, bucket=configuration.records.bucket, expected_owner=configuration.account, region=configuration.region, allowed_operations=frozenset({'GetBucketVersioning', 'GetBucketPolicy'}))` de `drivers/s3.py` (CL-11 §4.1), os mesmos quatro mecanismos de um envio: uma tentativa, guarda no `before-send` com a lista de operações `{GetBucketVersioning, GetBucketPolicy}` e o host esperado, veto no `needs-retry` e supressão do redirecionador (decisão C) | o redirecionador regional do S3 reenvia mesmo com uma tentativa (pesquisa infra `RTY-06`, `RTY-10`, `RTY-11`). Nenhuma segunda guarda escrita à mão: as peças são as da CL-11, e o cliente dos registros é outro, exclusivo do driver S3 |

A execução de cada leitura de configuração usa `with guard.call(method, operation) as scope: client.<operação>(Bucket=..., ExpectedBucketOwner=...)`. `method` identifica o método de `S3BucketConfiguration`, e `operation` é exatamente `GetBucketVersioning` ou `GetBucketPolicy`; o escopo `S3CallScope` expõe `sent` e `parsing_started` também após a saída e nunca suprime a exceção. Só a chamada do SDK fica dentro do bloco cuja exceção é traduzida; defeitos na conversão da resposta propagam. A CL-09 reutiliza `TransportDefect` de `drivers.s3`, sem duplicar a classe nem a guarda. O `S3CallGuard` instala os hooks `before-send`, `needs-retry`, supressão do redirecionador e `before-parse`; não há segunda implementação desses mecanismos.

### 4.4 Sessão e credenciais

- `open_session(profile, region)` recebe a região já validada da configuração. Em `drivers/sts.py`, antes de criar a sessão boto3, qualquer cliente ou resolver credenciais, fixa na sessão botocore tanto as variáveis quanto o default `Config` abaixo. As variáveis vencem ambiente/perfil (`botocore/session.py:357-386`); o default `Config` alcança também o STS interno do provedor de credenciais, incluindo timeouts e flags (V-20). O tratamento de `ProfileNotFound` é o do §5.1. A composição não importa o SDK. Com perfil explícito, o provedor de credenciais do ambiente sai do encadeamento (V-04).

```python
core = botocore.session.Session()
for name, value in {
    'region': region,
    'sts_regional_endpoints': 'regional',
    'retry_mode': 'standard',
    'max_attempts': 1,
    'ignore_configured_endpoint_urls': True,
    'use_fips_endpoint': False,
    'use_dualstack_endpoint': False,
}.items():
    core.set_config_variable(name, value)
core.set_default_client_config(botocore.config.Config(
    region_name=region,
    connect_timeout=10,
    read_timeout=30,
    retries={'mode': 'standard', 'total_max_attempts': 1},
    ignore_configured_endpoint_urls=True,
    use_fips_endpoint=False,
    use_dualstack_endpoint=False,
))
session = boto3.session.Session(botocore_session=core, profile_name=profile)
```

Os testes conferem o default `Config` e o endpoint efetivamente resolvido. No SDK pinado, `client.meta.config` pode expor flags de endpoint como `None` mesmo quando os valores fixados foram respeitados; não exigir uma asserção falsa desses atributos. As credenciais continuam sem resolução nessa construção.
- Perfil inexistente levanta `ProfileNotFound` já na construção da sessão, antes de qualquer credencial (V-05). `drivers/sts.py` o converte em `ProfileNotConfigured`, e a composição, em `ConfigurationError` (saída 2): é um fato de configuração local, não um erro de credencial.
- As credenciais só se resolvem no passo 6: com o perfil do §3.4, a assinatura da `GetCallerIdentity` dispara antes a `AssumeRoleWithWebIdentity` do provedor; com chaves estáticas no perfil, nada é enviado antes dela. `NoCredentialsError`, `PartialCredentialsError`, `CredentialRetrievalError`, `TokenRetrievalError`, os erros de SSO e a falha de `AssumeRole` ou `AssumeRoleWithWebIdentity` durante a resolução (um `ClientError` de outra operação, pesquisa infra `RTY-09`) **propagam como defeito** (decisão de 2026-10-23; NX-02): saída 70, com o tipo da exceção no relatório. Uma credencial que expira no meio da execução tem o mesmo destino (§10.4).
- A mesma regra (perfil nomeado explícito e as configurações do STS fixadas na sessão para o provedor interno de credenciais) vale para os runners hospedados do KI-08 e do KI-10, que a implementam no próprio código, fora de `src/` (decisão C).

## 5. Preflight de identidade

### 5.1 Procedimento

Antes de construir qualquer porta, uma única `GetCallerIdentity` com a sessão do perfil nomeado (com o perfil do §3.4, precedida pela `AssumeRoleWithWebIdentity` do provedor de credenciais, §4.4). A operação não exige permissão nenhuma e responde mesmo sob negação explícita (V-06; pesquisa infra `IAM-06`). Em `drivers/sts.py`:

```python
class ProfileNotConfigured(Exception):
    """The named profile is not in the local AWS configuration (a configuration fact, exit 2)."""


def open_session(profile: str, region: str) -> object:
    """A boto3 session bound to exactly this named profile, over a botocore session pinned as in CL-09 §4.4."""


def caller_identity(session: object, region: str) -> object:
    """One GetCallerIdentity on https://sts.<region>.amazonaws.com, never retried.

    Returns the parsed answer as botocore returned it, unvalidated. Errors follow the
    CL-11 S3 driver table (CL-09 §5.1): a ClientError of GetCallerIdentity becomes
    StorageError(status, code, message), and one of another operation propagates; an
    exception of the CL-11 ResponseLost set becomes ResponseLost only if this call sent
    its request; AttributeError, TypeError or ValueError raised by the SDK call after the
    before-parse marker fired become ResponseLost; anything else propagates unchanged.
    """
```

`StorageError` e `ResponseLost` são os de `adapters/s3_receipts.py`, importados, não duplicados, como já faz `s3_states.py`. O julgamento é puro, em `composition.judge_identity(answer, configuration) -> Preflight`.

**Tradução de erros de `drivers/sts.py` e `drivers/s3_configuration.py` (decisão C).** É a tabela de `S3Transport` (CL-11), sem linha própria desta CL:
- `ClientError` cujo `operation_name` é a operação chamada vira `StorageError(status, code, message)`, com os valores da resposta (BC-01): `response.ResponseMetadata` e `response.Error` são dicionários, `type(HTTPStatusCode) is int` (sem impor faixa nova; `bool` é recusado), `Error.Code` é `str`, inclusive vazio; `Error.Message`, se ausente, vira `''`, e, se presente, é `str`. Estrutura ou tipo ilegível é o defeito `TransportDefect` da CL-11, com o `ClientError` em `__cause__`. O `ClientError` de outra operação, como a `AssumeRole` ou a `AssumeRoleWithWebIdentity` do provedor de credenciais, propaga (pesquisa infra `RTY-09`);
- uma exceção do conjunto `ResponseLost` da CL-11 (`ConnectionError`, `HTTPClientError`, `IncompleteReadError`, `FlexibleChecksumError` e `ResponseParserError` do botocore, e `urllib3.exceptions.HTTPError`) vira `ResponseLost` só se esta chamada enviou o pedido, registrado no `before-send` do próprio cliente; sem envio, propaga (NX-01);
- `AttributeError`, `TypeError` ou `ValueError` levantados pela chamada do SDK depois que o marcador `before-parse` disparou viram `ResponseLost`: é o corpo que o botocore não consegue analisar. Antes do marcador, propagam como defeito. O marcador é desligado antes de cada chamada, e só a chamada do SDK fica dentro do `try` (regra do marcador, CL-13);
- todo o resto propaga sem tradução (NX-02): credencial, SSO, `ParamValidationError`, a recusa da guarda e qualquer outra exceção.

### 5.2 Matriz

| Resposta | `preflight.result` | Saída |
| --- | --- | --- |
| `Account`, `Arn` e `UserId` são textos; `Arn` casa com `^arn:aws:sts::([0-9]{12}):assumed-role/([A-Za-z0-9+=,.@_-]{1,64})/([A-Za-z0-9+=,.@_-]{2,64})$`; a conta do ARN e `Account` são `account`; o nome da role é o de `role_arn` | `MATCH` | continua |
| os três membros são textos e o `Arn` tem uma forma de principal conhecida, mas não a esperada: a forma acima com outra conta (no ARN ou em `Account`) ou outra role; `^arn:aws:iam::[0-9]{12}:root$`; `^arn:aws:iam::[0-9]{12}:user/.+$`; ou `^arn:aws:sts::[0-9]{12}:federated-user/.+$` (as formas da referência do IAM e dos exemplos oficiais, V-06, V-12) | `MISMATCH` | 2 |
| membro ausente ou que não é texto; `Arn` fora dessas formas | `NOT_CONCLUDED` | 2 |
| `StorageError` (por exemplo 403 `ExpiredToken`) ou `ResponseLost` | `NOT_CONCLUDED` | 2 |
| `ProfileNotConfigured` | — (`ConfigurationError`) | 2 |
| credencial, SSO, `AssumeRole`, `AssumeRoleWithWebIdentity`, `ParamValidationError` ou outra exceção | — (propaga) | 70 |

O formato `assumed-role/<nome da role>/<nome da sessão>` é o da referência do IAM e o do exemplo oficial de `GetCallerIdentity` (V-06, V-12); como `role_arn` não admite caminho (§3.2), a comparação pelo nome é exata.

### 5.3 No relatório

`preflight` traz sempre o esperado e, quando houve resposta interpretável, o observado: `{"result", "expected": {"account", "role_arn"}, "observed": {"account", "arn", "user_id"} | null, "detail"}`. `provenance.caller_arn` repete o ARN, e `provenance.operator`, o nome da sessão. Um `MISMATCH` ou `NOT_CONCLUDED` produz o relatório com saída 2 e nenhuma porta construída.

## 6. Gates globais do destino (M2-09)

### 6.1 Checks em DEV

| Check | Chamada | Permissão de leitura | `PASSED` | `FAILED` |
| --- | --- | --- | --- | --- |
| `records-bucket-versioning` | S3 `GetBucketVersioning(Bucket, ExpectedBucketOwner=account)` | `s3:GetBucketVersioning` no ARN do bucket; a identidade precisa ser do dono do bucket (V-09) | `Status` é `Enabled` | `Suspended` ou ausente (nunca habilitado, V-09); 404 ou 301 (§6.4). 401 e 403 são `NOT_CONCLUDED` |
| `records-bucket-policy` | S3 `GetBucketPolicy(Bucket, ExpectedBucketOwner=account)` | `s3:GetBucketPolicy`; a identidade precisa ser da conta dona, senão 405 (V-10) | cada Sid de `policy_deny_sids` aparece em exatamente um statement, com `Effect` `Deny` | Sid ausente, repetido ou com outro `Effect`; 404 (sem política: `NoSuchBucketPolicy`, LIKELY, V-11), 405 ou 301 (§6.4). 401 e 403 são `NOT_CONCLUDED` |
| `registry-repositories` | pelo backend de registry da CL-13: `check_destination(Environment.DEV, catalog_artifacts())`, com um `DescribeRepositories(registryId=account, repositoryNames=[image-base-<artefato>])` por repositório, sobre os 18 artefatos do catálogo: 18 requisições, porque a lista mista não é documentada (decisão B; DR-01; Q-T4) | `ecr:DescribeRepositories` nos `image-base-*` (IAM-01 da pesquisa ECR) | `RepositoryCheck.passed` é `True`: os 18 existem, cada um com `IMMUTABLE_WITH_EXCLUSION` e exatamente `[{"filterType": "WILDCARD", "filter": "stable"}]`, com nome, conta e ARN (com a região) iguais aos esperados (DR-02) | `passed` é `False`: `(400, RepositoryNotFoundException)`, ou mutabilidade, exclusão, nome, conta ou ARN divergentes. 401, 403, 5xx, resposta perdida ou não interpretável dão `passed` `None`: `NOT_CONCLUDED` |

- **A identidade não é gate:** é o preflight (§5), uma parada dura antes de qualquer porta. O check do destino que falha vira `global_gates_passed = False`: a A2-13 recusa todas as unidades, sem escrita (KI-06, D-04).
- `ExpectedBucketOwner` em toda chamada: um bucket de mesmo nome recriado por outra conta responde 403 (V-09, V-10; pesquisa infra `SRV-07`), que não se distingue da falta de permissão e é `NOT_CONCLUDED` (§6.4): nenhuma escrita, pelo N2.
- O check de repositórios cobre os 18 repositórios do catálogo, e não só os membros da release (a V1 conferia só os membros: `87e59b4:scripts/pipeline/release/lifecycle.py` L55-63); O-8, decidida pelo integrador (decisão B).
- **Um só tipo de registro de check (decisão B).** A composição converte o `RepositoryCheck` da CL-13 em `DestinationCheck`, por papel: `check` é `registry-repositories`; `passed` `True`, `False` e `None` dão `PASSED`, `FAILED` e `NOT_CONCLUDED`; `permission` é `ecr:DescribeRepositories`; `detail` são os `findings` unidos por `; `, ou, sem nenhum, um texto que diz que os 18 repositórios conferem. A CL-09 não tem outro tipo de registro de check.
- As permissões da coluna 3 estão na role única de pipeline (E-9 da CL-10), a operator/pipeline `factory-distroless-pipeline-role`, aprovisionada externamente e mantida pelo owner, com uma única policy inline e nenhuma managed policy, sem recurso Terraform para essa role ou sua policy (decisão do owner de 2026-10-23; CL-10 §4.7, RG-2). A inline aplicada é a do read-back do #20 (comentário 6731211911, de 2026-11-09), descrita pela CL-10 em `fbf5c0163724c148f6702eb385ef0edc8fdc571a` (§4.7 e §4.8). O owner aceitou esse texto da CL-10 em `fbf5c0163724c148f6702eb385ef0edc8fdc571a`, no escopo revisado (OWNER_DECISION 6750798325 do #70, de 2026-11-09); uma mudança futura nele refaz este item. A classe de produção (CL-10 §4.7) cobre exatamente (decisões E e G7; decisão do owner de 2026-11-09, CL-10 §12, P-16): no bucket de registros, `s3:ListBucket` sem condição de prefixo, `s3:ListBucketVersions`, `s3:GetBucketVersioning` e `s3:GetBucketPolicy` no ARN do bucket (P-1); `s3:GetObject` e `s3:GetObjectVersion` em `v2/*`, inclusive `v2/HOM/*` (P-2; §10.4); `s3:PutObject` somente nos cinco espaços DEV `v2/DEV/receipts/*`, `v2/DEV/evidence/*`, `v2/DEV/state/*`, `v2/DEV/releases/*` e `v2/DEV/approvals/*` (P-3), e uma chave fora deles, mesmo sob `v2/`, é recusada por falta de permissão; nos repositórios `image-base-*` da conta e da região DEV (RG-4), `ecr:BatchGetImage`, `ecr:DescribeImages`, `ecr:DescribeRepositories` e `ecr:PutImage`, o envio de camadas (`ecr:BatchCheckLayerAvailability`, `ecr:InitiateLayerUpload`, `ecr:UploadLayerPart` e `ecr:CompleteLayerUpload`) e a leitura de camadas (`ecr:GetDownloadUrlForLayer`) (P-4, em três `Sid`; o prefixo é o limite de recursos, sem restrição aos 18 artefatos atuais). Fora das classes, a exceção X-1: `ecr:GetAuthorizationToken` em `*`, num statement só e como ação única, porque a ação não tem tipo de recurso. Pela CL-10, o token serve à assinatura e à verificação pelo cosign, e a promoção, os gates e a publicação usam só a API assinada, sem token (CL-10 §4.7). Na classe de produção, nada de exclusão, `CreateRepository`, `UpdateImageStorageClass`, `PutImageTagMutability`, `PutLifecyclePolicy`, `PutBucketPolicy`, `PutBucketVersioning` nem `PutLifecycleConfiguration` (CL-10 §4.9, PR-2 a PR-4). Exclusão existe só nas classes de teste da mesma role, nos recursos de teste (CL-10 §4.8). Outra permissão que o verificador real precise entra por emenda (P-3 da CL-14; pesquisa infra `V2-03`), sem concessão antecipada (CL-10 §4.7).

### 6.2 Agregação e uso

`gates_passed(checks)`: sem nenhum check, `None` (nunca uma aprovação vazia); qualquer `FAILED` dá `False`; senão, qualquer `NOT_CONCLUDED` dá `None`; senão, `True`. Todos os checks rodam (são leituras), na ordem `records-bucket-versioning`, `records-bucket-policy`, `registry-repositories` e, depois, os que outros backends contribuírem, na ordem `releases`, `registry`, `verifier`. Em DEV, a composição recusa (`ConfigurationError`) um backend de registry que não contribua `registry-repositories`.

| Comando | Quando os checks rodam | Uso do resultado |
| --- | --- | --- |
| `promote` | depois de um plano `EXECUTABLE`, antes de `execute_promotion` | vai, como está, para `ExecutorContext.global_gates_passed`. `False` reproduz a A2-13: todas as unidades `REFUSED`, nenhuma escrita. `None` reproduz o N2: `ENDED(INVALID_CONTEXT)` antes de qualquer porta, unidades `NOT_STARTED` (`usecases.py` L381-390, L449-451) |
| `plan` | depois de um plano `EXECUTABLE` | só relatório e código de saída: o que o `promote` veria (§8.2) |
| `reconcile --mode repair` | antes de `reconcile_operation` | o reparo só roda com `True`. O caso de uso confere apenas o tipo do valor (`usecases.py` L388-389, L825-827) e aceitaria `False`; por isso a CLI recusa antes: `False` dá saída 1 e `None`, 3, com `error.kind = "GATES"` |
| `reconcile --mode inspect` | nunca | — |

### 6.3 Transporte e adapter

Mesmo padrão da CL-06: interpretação pura num adapter, uma requisição por chamada num transporte injetado.

```python
# src/distroless_factory/adapters/destination.py (pure)
class CheckResult(StrEnum):
    PASSED = 'PASSED'
    FAILED = 'FAILED'
    NOT_CONCLUDED = 'NOT_CONCLUDED'


@dataclass(frozen=True)
class DestinationCheck:
    check: str           # 'records-bucket-versioning', 'records-bucket-policy', 'registry-repositories', ...
    result: CheckResult
    permission: str      # the read permission the check needs, for the report
    detail: str          # non-empty; what was seen, or why it did not conclude


class BucketConfigurationTransport(Protocol):
    """One request per call, never retried."""

    def versioning_status(self) -> object:
        """GetBucketVersioning: the Status member as returned, None when absent."""

    def policy_document(self) -> object:
        """GetBucketPolicy: the Policy member as returned."""


def check_records_bucket(transport: BucketConfigurationTransport,
                         deny_sids: tuple[str, ...]) -> tuple[DestinationCheck, DestinationCheck]: ...


def gates_passed(checks: tuple[DestinationCheck, ...]) -> bool | None: ...


# src/distroless_factory/drivers/s3_configuration.py
class S3BucketConfiguration:
    """BucketConfigurationTransport over its own S3 client from new_s3_client (CL-11), with the
    four one-send mechanisms of the CL-11 driver installed for GetBucketVersioning and GetBucketPolicy."""

    def __init__(self, client: object, bucket: str, expected_owner: str, region: str) -> None: ...
```

O construtor confere o cliente como o construtor de `S3Transport` o confere, sem nenhuma requisição (serviço `s3`, região igual a `region`, tentativas, tempos e `meta.endpoint_url` igual a `https://s3.<region>.amazonaws.com`), e só então instala os quatro mecanismos (§4.3). A tradução de erros é a do §5.1, com `status = e.response['ResponseMetadata']['HTTPStatusCode']`, `code = e.response['Error']['Code']` e `message = e.response['Error'].get('Message', '')` (BC-01). O driver não interpreta a resposta: o botocore não valida respostas (RP-01), e a conferência de tipo e presença é do adapter.

### 6.4 Matriz dos checks do bucket

| Resposta do transporte | `records-bucket-versioning` | `records-bucket-policy` |
| --- | --- | --- |
| valor devolvido | `"Enabled"`: `PASSED`; `"Suspended"` ou `None`: `FAILED`; outro valor ou tipo: `NOT_CONCLUDED` | texto JSON de um objeto cujo `Statement` é um objeto ou uma lista de objetos: julgamento dos Sids (`PASSED` ou `FAILED`), em que um statement sem `Sid` não conta para nenhum Sid esperado; texto que não é JSON, `Statement` ausente ou de outro tipo, `Sid` presente que não é texto, `Effect` que não é texto, ou valor que não é texto: `NOT_CONCLUDED` |
| `StorageError` 401 ou 403, qualquer código, inclusive o 403 de dono divergente | `NOT_CONCLUDED` | `NOT_CONCLUDED` |
| `StorageError` 404, qualquer código | `FAILED` | `FAILED` |
| `StorageError` 405 | `NOT_CONCLUDED` (não documentado para a operação) | `FAILED` (identidade fora da conta dona, isto é, conta divergente, V-10) |
| `StorageError` 301 | `FAILED` (o bucket respondeu de outra região) | `FAILED` |
| `StorageError` 5xx, inclusive 503 `SlowDown`; `ResponseLost`, inclusive o do corpo que o botocore não consegue analisar (§5.1) | `NOT_CONCLUDED` | `NOT_CONCLUDED` |
| outro status ou código | `NOT_CONCLUDED` (fallback do G2 §8.1, item 6) | `NOT_CONCLUDED` |
| exceção fora de `StorageError` e `ResponseLost` | propaga: defeito, saída 70 | propaga |

401 e 403 são `NOT_CONCLUDED`, e não `FAILED` (decisão B; O-2, decidida): a resposta não confirma nenhum fato do destino, só que esta identidade não leu a configuração (permissão ausente, credencial recusada ou dono divergente, que o 403 não distingue), e a regra é a mesma da leitura dos repositórios na CL-13. Só um fato confirmado diferente do esperado é `FAILED`. A falha continua fechada: com `None`, o `promote` termina no N2 (`INVALID_CONTEXT` antes de qualquer porta, saída 3), e o reparo não roda (§6.2). O check nunca é pulado.

### 6.5 Limites declarados

- A presença por Sid é um alarme de deriva, não prova do efeito da política: ações, recursos e condições são comparados semanticamente pelo read-back da CL-10 (Kiro), não aqui.
- A configuração de bucket tem consistência eventual; depois da primeira habilitação do versionamento, nenhuma escrita antes de 15 minutos (pesquisa infra `S3-06`, `SRV-01`): item do GO/NO_GO (§10.3).
- Os checks rodam antes do caso de uso; uma mudança depois deles não é vista (sem trava técnica, G1).
- O root da conta dona sempre pode reescrever a política do bucket (pesquisa infra `S3-10`).

## 7. Linha de comando

### 7.1 Comandos e argumentos

| Argumento | `plan` | `promote` | `reconcile` | Validação |
| --- | --- | --- | --- | --- |
| `--config PATH` | obrigatório | obrigatório | obrigatório | texto não vazio; lido só pela composição |
| `--env ENV` | obrigatório: `DEV` ou `HOM` | obrigatório: `DEV` | obrigatório: `DEV` | `choices`; os casos de uso de execução e reconciliação são só DEV (`usecases.py` L445, L823) |
| `--op-id OP` | obrigatório | obrigatório | obrigatório: o `op_id` desta invocação, que vira `ExecutorContext.op_id` no reparo | `OperationId.parse` e ação `promote`; `recover` é uso inválido (CL-05A §8) |
| `--release REF` | opcional | opcional | — | `r<run>-a<attempt>` (`ReleaseId.parse`) ou `<owner>/<name>@r<run>-a<attempt>`, a forma de `str(ReleaseRef)` (`identity.py` L223-224) |
| `--resume` | opcional, só com `--release` | opcional, só com `--release` | — | LC-41: só com release explícita e autorização manual; no workflow real, essa atestação é da M4-01 (§7.5), não é inferida do simples uso da CLI |
| `--window ID` | opcional | obrigatório | obrigatório com `--mode repair`; opcional com `inspect` | `^[a-z0-9][a-z0-9-]{2,62}$`; igual a `authorized_window` (§3.3) |
| `--mode MODE` | — | — | opcional: `inspect` (padrão) ou `repair` | valores de `ReconcileMode` |
| `--operation OP` | — | — | opcional: a operação reconciliada; sem ele, a descoberta pelos holds | `OperationId.parse`, ação `promote`, diferente de `--op-id` |
| `--receipts` | — | — | opcional, sem valor: pede o relatório de `schema_version` 3, com a evidência do recibo de cada unidade reconciliada (§9.5, §9.10); vale com `inspect` e com `repair` | marcador sem valor; não muda leitura, escrita, classe nem código de saída (§8.4), só o relatório |

Os comandos operacionais não têm `--format`: o relatório JSON vai sempre para a saída padrão (§9.1). `units list` e `units validate` não mudam. `--receipts` (emenda de 2026-11-11) existe só no `reconcile`: em outro comando, ou com um valor, é uso inválido (§7.2).

### 7.2 Uso inválido

Toda regra da tabela que só depende dos argumentos (presença, `choices`, padrões, `OperationId.parse` e a ação, `ReleaseId.parse` e a forma longa, e as combinações entre argumentos) é conferida pelo `argparse` ou por `parser.error`: saída 2, mensagem de uso na saída de erro, nada na saída padrão, e `compose` nunca é chamado (V-15). Isso inclui `--resume` sem `--release`, `--window` ausente onde é obrigatório e `--operation` igual a `--op-id`. As duas regras que dependem da configuração ou das políticas não são uso inválido: a igualdade de `--window` com `authorized_window` (§3.3, passo 3 do §4.2) e a resolução de `--release` contra os produtores aceitos (§7.3) saem com 2 e relatório (`CONFIGURATION` e `RELEASE`, §8.5).

### 7.3 Resolução da release

Depois da composição, a CLI faz uma única chamada `ports.policies.accepted_producers()` (o snapshot da CL-08, sem I/O):
- `<owner>/<name>@r<run>-a<attempt>`: exatamente um produtor aceito com esse `repository` dá a `ReleaseRef`; nenhum ou mais de um é saída 2 (`error.kind = "RELEASE"`);
- `r<run>-a<attempt>`: exatamente um produtor aceito dá a `ReleaseRef`; senão, saída 2. O owner confirmou a D5 em 2026-10-26, opção A (#12 §10), de aceitar somente a V2 (`repository_id` 1424800881, `owner_id` 178685987); a forma curta resolve nesse snapshot de políticas;
- uma release inexistente não é assunto da resolução: o plano responde `BLOCKED` (`usecases.py` L136-146).

### 7.4 Fluxo de cada comando

Em todos: a CLI lê o relógio de parede (`started_at`), monta a `Invocation`, chama `compose(invocation)` e, no fim, escreve o relatório e o resumo. `ConfigurationError` e `PreflightRefused` dão saída 2 com relatório; qualquer outra exceção, 70 (§8.5).

**`plan`:** resolve `--release` (§7.3); `plan_promotion(ports, environment, op_id, requested=…, resume=…)`, em que `PortError` ou `ValueError` dão saída 3 (`error.kind = "PLAN"`, "um plano interrompido não é plano", LC-20, LC-28); com plano `EXECUTABLE`, roda os checks (§6.2); código pelo §8.2.

**`promote`:** como `plan` até o plano. Sem `EXECUTABLE`, para, com o código do §8.2 e sem checks. Com `EXECUTABLE`: checks, `ExecutorContext(environment, op_id, gates_passed(checks))` e `execute_promotion(ports, plan, context)` **com o mesmo objeto de plano** que o relatório mostra; código pelo §8.3.

**`reconcile`:** em `repair`, primeiro os checks: sem `True`, para (§6.2). Depois, `reconcile_operation(ports, DEV, op_id=operation, mode=mode, context=…)`, com `ExecutorContext(DEV, op_id, True)` no reparo e `None` na inspeção. Um `ValueError` propagado dá saída 3 (`error.kind = "RECONCILE"`); código pelo §8.4.

**Nenhuma chamada de porta própria:** além das chamadas dos casos de uso, a CLI só faz `accepted_producers()`, uma vez e só com `--release`. Os checks do destino não são portas de `LifecyclePorts`. A M2-02 prova isso comparando o registro de chamadas com o das chamadas diretas da KI-06 (§11.3).

### 7.5 Workflow do GitHub, depois (M4-01)

- O workflow passará `--op-id "op-promote-r${GITHUB_RUN_ID}-a${GITHUB_RUN_ATTEMPT}"`. `run_id` é único por execução do workflow no repositório e não muda no re-run; `run_attempt` começa em 1 e cresce a cada re-run (V-14). Um re-run é, portanto, uma operação nova, como manda a D-IDENTITY ("A rerun (attempt + 1) is a new operation", `identity.py` L10-12).
- A CLI não lê variáveis de ambiente: o `op_id` chega sempre como argumento explícito.
- A M4-01 define o resto: o concurrency group por destino (M2-08), a forma da janela no Actions e a atestação do `resume` em disparo manual (a V1 exigia `GITHUB_EVENT_NAME == 'workflow_dispatch'`: `87e59b4:scripts/pipeline/release/lifecycle.py` L410-412). A CLI não atesta o tipo de evento por ler o ambiente, e a existência da trust não autoriza `resume`: B-OPEN-1 e a definição operacional da M4-01 continuam pendentes. A remoção da presunção de que toda CLI é manual não cria campo, parâmetro ou gate de atestação nesta fatia nem aprova a execução AWS desse caminho.
- Nas simulações locais/offline, o `op_id` é declarado no arranjo/registro; na execução real com a operator OIDC, o workflow fornece run/attempt como acima. O-3 continua como convenção proposta, sem autorizar uma identidade IAM local.

## 8. Códigos de saída

### 8.1 Tabela fechada

| Código | `outcome` | Significado | O que o operador faz |
| --- | --- | --- | --- |
| 0 | `DONE` | concluído; nada pede atenção | nada |
| 1 | `DECLINED` | a fábrica decidiu, com conhecimento confirmado, não promover algo: plano sem execução, unidade recusada ou `FAILED`, gates do destino reprovados | ler o relatório; não há o que reconciliar por causa desta invocação |
| 2 | `INVALID_INVOCATION` | a invocação não pode rodar: uso, configuração, janela, backend ausente, políticas, release não resolvida ou preflight | corrigir e repetir; nada foi lido nem escrito nos registros, no stable ou no registry |
| 3 | `NOT_CONCLUDED` | o resultado não está completo ou não é conhecido | `reconcile --mode inspect` antes de qualquer outra coisa |
| 70 | `DEFECT` | exceção inesperada: defeito, credencial (§4.4), guarda do driver | `inspect`; registrar o defeito com o traceback |

- 2 é o código de uso do `argparse` (V-15) e o que `units` já usa; 70 é `EX_SOFTWARE` do `sysexits` (`os.EX_SOFTWARE == 70`, V-15).
- Uma interrupção pelo operador (Ctrl-C) termina por sinal, com 130 no shell (V-15). A CLI não a captura nem a converte: não há relatório, e os efeitos ficam desconhecidos (§10.4).
- `units list` e `units validate` mantêm 0 (aceita), 1 (recusada) e 2 (uso).

### 8.2 `plan` e `promote` antes da execução

| `PlanStatus` | `plan` | `promote` |
| --- | --- | --- |
| `EXECUTABLE` | 0 com `gates.passed` `true`; 1 com `false`; 3 com `null` | segue para a execução (§8.3) |
| `NOTHING_TO_DO` | 0 | 0, sem execução |
| `BLOCKED` | 1 | 1, sem execução |
| `DISABLED` | 1 | 1, sem execução |
| `AMBIGUOUS` | 1 | 1, sem execução |
| sem plano: `PortError` ou `ValueError` de `plan_promotion` | 3 | 3 |

`DISABLED` é 1: o kill switch é uma recusa deliberada. Um workflow futuro que queira tratá-lo como neutro lê `plan.status` no JSON.

### 8.3 `promote`: execução

| `Attempt` | `EndCause` | Unidades | Código |
| --- | --- | --- | --- |
| `CONCLUDED` | `None` | todas `PROMOTED` | 0 |
| `CONCLUDED` | `None` | pelo menos uma `REFUSED` ou `FAILED`, nenhuma `UNRESOLVED` nem `NOT_STARTED` | 1 |
| `CONCLUDED` | `None` | alguma `UNRESOLVED` ou `NOT_STARTED` (o caso de uso não produz isso; linha defensiva) | 3 |
| `ENDED` | `INVALID_CONTEXT` (na CLI, só com gates `None`) | quaisquer (o caso de uso só produz todas `NOT_STARTED`) | 3 |
| `ENDED` | `OPERATION_INCOMPLETE` ou `OPERATION_REUSED` | quaisquer (idem) | 3: as duas vão para a reconciliação (`usecases.py` L300-303) |
| `ENDED` | `STALE_PLAN` | quaisquer (idem) | 3: o mundo mudou entre o plano e o replanejamento; sob G1, isso pede investigação |
| `ENDED` | `PORT_ERROR` ou `INVALID_RECORD` | quaisquer | 3 |
| `CONCLUDED` com causa, ou `ENDED` sem causa | incoerente | quaisquer | 70: relatório que `_Execution.report` nunca produz (`usecases.py` L512-516); a CLI o trata como defeito (§8.5) |

A tabela é total e sem sobreposição: cada combinação de `Attempt`, `EndCause` (ou nenhuma) e unidades cai em exatamente uma linha (V-19). O código não depende de `aggregate_ready`, que é calculado e nunca persistido (G3).

**Unidade já corrente (L-11; decisão (c-i) do owner, 2026-11-13; emenda F-0 de 2026-11-14, #116).** A tabela e os códigos não mudam. Esta nota só diz onde cai a unidade que já está corrente na release pedida, como a CLI a relata hoje, sem classe nova. São dois casos, que não se confundem:
- **Execução mista.** Numa release de várias unidades em DEV, com pelo menos uma unidade corrente e pelo menos uma elegível, o plano é `EXECUTABLE` e a execução acontece. A unidade corrente fica fora do conjunto executável e pode sair `REFUSED`, na fase `GATES`, com `reasons == ["CURRENT"]` e nenhuma escrita. A execução cai então na segunda linha da tabela ("pelo menos uma `REFUSED` ou `FAILED`"), e a saída é 1, mesmo que as outras unidades sejam promovidas.
- **Operação posterior com todas as unidades correntes.** Sem unidade elegível e com todas correntes, a decisão da release é `CURRENT`, o plano pode ser `NOTHING_TO_DO`, e o `promote` sai com 0, sem execução (§8.2): `execution` é nulo, e esta tabela não se aplica.

Por isso **nem toda segunda operação sobre a mesma release é `REFUSED`**: o resultado depende do estado de cada unidade quando a operação planeja. Uma unidade com o conteúdo da release mas com hold, ou com o `stable` divergente, não é `CURRENT`: fica `BLOCKED` pelo motivo dela. O mecanismo é a avaliação por unidade em DEV (`evaluate_units` e `execution_units`, em `lifecycle/rules.py`) e o motivo que o caso de uso copia da decisão (`_Execution.refusal`, em `lifecycle/usecases.py`). Os dois casos estão fixados pelos testes de caracterização da #121 (`tests/unit/lifecycle/test_caracterizacao_unidade_corrente.py` e `tests/unit/test_cli_caracterizacao_unidade_corrente.py`). A nota **não** cobre: a política do `NOTHING_TO_DO`, que é do owner (#121), nem se `REFUSED` é o nome certo para "nada a fazer nesta unidade"; uma segunda operação ainda mista, que não tem teste; e HOM, onde a decisão é global e não há execução mista. Um leitor que conte `REFUSED` como recusa precisa ler `reasons`. No atestado do §10.6 a unidade aparece como a CLI a relata.

### 8.4 `reconcile`

As regras valem nesta ordem, sobre todas as unidades de todas as operações devolvidas:

1. alguma classe em `PROMOTED_UNVERIFIED`, `PROMOTED_INCOMPLETE`, `INCOMPLETE`, `INDETERMINATE`, `CONFLICT` ou `V1_HOLD`: **3**;
2. em `repair`, alguma unidade com `repaired` ou `unconfirmed` não vazio: **3**;
3. alguma classe `FAILED`: **1**;
4. senão (só `COMPLETE` e `NOT_STARTED`, ou nenhuma operação encontrada): **0**.

Mais: `ValueError` propagado pelo caso de uso, 3; reparo recusado pelos gates, 1 (`False`) ou 3 (`None`).

**Por que a regra 2.** A parada de reparos de uma invocação (`_Halt`, `usecases.py` L860-869) não aparece em campo estruturado nenhum, e só o texto de `detail` a menciona; a CLI nunca interpreta texto. Uma unidade `COMPLETE` pode coexistir com a parada (escrita que levantou erro mas foi confirmada), e o re-hold de uma unidade `FAILED` posterior fica adiado sem mudar a classe dela. Toda parada nasce de uma leitura que não conclui (classe da regra 1) ou de uma tentativa de escrita (`repaired` ou `unconfirmed`). Com a regra 2, a invocação de reparo que escreveu nunca se declara concluída: a confirmação é a próxima invocação que não encontra nada a escrever, a mesma separação que o G2.2A e o G2.2B já exigem.

### 8.5 Invocação inválida e defeito

| Situação | Código | `error.kind` | Relatório |
| --- | --- | --- | --- |
| uso inválido (§7.2) | 2 | — | nenhum; mensagem do `argparse` na saída de erro |
| configuração ilegível ou inválida, ambiente ausente, restrição do comando, janela, backend ausente, políticas inválidas, perfil inexistente | 2 | `CONFIGURATION` | sim |
| release não resolvida (§7.3) | 2 | `RELEASE` | sim |
| preflight `MISMATCH` ou `NOT_CONCLUDED` | 2 | `PREFLIGHT` | sim, com `preflight` |
| qualquer outra exceção, inclusive `TypeError` de uma porta que viola o tipo (B-OPEN-3), credencial que expira, guarda do driver | 70 | `DEFECT` | mínimo: os blocos já calculados, `error` com tipo e mensagem; traceback na saída de erro |

### 8.6 Conferência contra a KI-06

Um protótipo descartável, fora do repositório (V-16), aplicou esta tabela aos casos de uso reais sobre os dois adapters S3 e o modelo KI-04, no arranjo da KI-06, com a injeção armada antes da invocação. Os resultados foram os mesmos no 3.12 e no 3.15:

| Cenário | `promote` | `inspect` em seguida | `repair` em sequência, até uma invocação sem escrita |
| --- | --- | --- | --- |
| D-01 | 0 | 0 | 0 |
| D-02, D-03 | 1 | 0 | 0 |
| D-04 (check `FAILED`) | 1 | 0 | 0 |
| D-05 | 1 | 1 | 1 |
| D-06 | 3 | 3 | 3 (nada a escrever: `INCOMPLETE` só se resolve por operação nova explícita ou recovery) |
| D-07, D-08, D-09 | 3 | 3 | 3 (evento), 3 (estados), 0 |
| D-10 | 3 | 3 | 3 (estados), 0 |
| D-11 | 3 | 0 | 0 |
| D-12 | 3 | 3 | 3 (nada a escrever) |
| D-13 | 3 | 3 | 3 (estado), 0 |
| D-14 | 3 (A), 3 (B) | — | sem `--operation`: 3, 3, 0 |

É a expectativa que a M2-02 fixa em testes (§11.3).

## 9. Relatório JSON

### 9.1 Saídas

- **Saída padrão:** exatamente um documento JSON por invocação operacional que passou pelo `argparse`, inclusive nas saídas 2 (configuração, release, preflight), 3 e 70. Formato: `json.dumps(document, sort_keys=True, indent=2, ensure_ascii=True, allow_nan=False)` seguido de uma quebra de linha.
- **Saída de erro:** um resumo humano curto (decidido: stderr, para que a saída padrão seja só o JSON redirecionável como evidência); na saída 70, também o traceback. O resumo não é contrato e muda sem versão de esquema. Exemplo:

```text
promote DEV op-promote-r200-a1: DECLINED (exit 1)
attempt CONCLUDED: promoted go1-26, python3-14; refused python3-13 (GATES)
```

- Se nem o relatório mínimo puder ser serializado, a saída padrão fica vazia e o código continua 70.

### 9.2 Campos de topo

Todas as chaves existem sempre, com `null` quando não se aplicam.

| Campo | Tipo | Valor |
| --- | --- | --- |
| `record` | texto | `operation-report` |
| `schema_version` | inteiro | `2`; `3` só no `reconcile` que recebeu `--receipts` (§9.10) |
| `command` | texto | `plan`, `promote` ou `reconcile` |
| `environment` | texto | `DEV` ou `HOM` |
| `op_id` | texto | `--op-id` |
| `window` | texto ou `null` | `--window` |
| `exit_code` | inteiro | §8 |
| `outcome` | texto | `DONE`, `DECLINED`, `INVALID_INVOCATION`, `NOT_CONCLUDED` ou `DEFECT` |
| `provenance` | objeto | §9.3 |
| `configuration` | objeto ou `null` | a seção validada do ambiente pedido, campo a campo do §3.2 (mais `environment`), com `fixed_now` como instante UTC. `null` só quando a invocação parou antes de validá-la (passos 1 e 2 do §4.2); nas recusas seguintes, inclusive a do preflight, vem da exceção (`ConfigurationError.configuration`, `PreflightRefused.configuration`, §4.1) |
| `preflight` | objeto ou `null` | §5.3 |
| `gates` | objeto ou `null` | `{"passed": true, false ou null, "checks": [{"check", "detail", "permission", "result"}]}`; `null` quando os checks não rodaram |
| `plan` | objeto ou `null` | §9.5 |
| `execution` | objeto ou `null` | §9.5 |
| `reconciliation` | objeto ou `null` | §9.5 |
| `error` | objeto ou `null` | `{"kind", "type", "detail"}`: `kind` do §8.5 (mais `PLAN`, `GATES` e `RECONCILE`), `type` o nome da classe da exceção ou `null`, `detail` a mensagem |
| `verifier` | objeto ou `null` | §9.8: as chamadas de `verify` da invocação, com as versões das ferramentas e a identificação da base de vulnerabilidades; `null` quando nenhuma chamada era possível |

**Versão do esquema.** O relatório de `schema_version` 2 é o de `schema_version` 1 mais a chave `verifier`; nenhuma outra chave, tipo ou regra muda, inclusive o bloco `executor` (§9.3). A fatia 1 da CO-07 emite `schema_version` 1, sem `verifier`, pela redação anterior deste contrato; a partir da fatia 2, a CLI emite só `schema_version` 2, salvo o pedido explícito da versão 3, descrito abaixo. A compatibilidade com os consumidores está no §9.10.

**Versão 3 (emenda de 2026-11-11, decisão do owner no #135).** O relatório de `schema_version` 3 é o de 2 mais a chave `receipt` em cada unidade do bloco `reconciliation` (§9.5). Nenhuma outra chave, tipo ou regra muda, inclusive as chaves do topo e `provenance.arguments` (§9.3), que não ganha chave: o pedido fica registrado pela própria versão.

- Só o `reconcile` que recebeu `--receipts` emite 3. Sem o argumento, o `reconcile` emite o relatório de 2, byte a byte o de antes desta emenda. `plan` e `promote` não têm o argumento e emitem só 2.
- A versão segue o argumento, e não o desfecho. A recusa antes da reconciliação (saída 2), o reparo recusado pelos gates, o `ValueError` do caso de uso (3), o defeito (70) e o relatório mínimo (§8.5, §9.1) também saem com 3, com `reconciliation` `null`. Assim, um leitor que só conhece 2 nunca recebe como seu o relatório de uma invocação que pediu 3.
- Com os mesmos relógios e as mesmas respostas das portas (§9.6), o relatório de 3, sem `schema_version` e sem `receipt`, é igual byte a byte ao de 2 da invocação sem o argumento; o código de saída, o resumo da saída de erro e as chamadas às portas são os mesmos.

### 9.3 Procedência (M2-11)

| Campo | Valor |
| --- | --- |
| `executor` | `{"package": "distroless-factory", "version": __version__, "revision": null}`; `revision` recebe o SHA do Git na M4-11 |
| `arguments` | `{"command", "config", "environment", "mode", "op_id", "operation", "release", "resume", "window"}`, como dados ou como interpretados |
| `config_sha256` | SHA-256 hexadecimal dos bytes lidos (§3.1), ou `null` |
| `policies` | `[{"path", "sha256"}]` do snapshot da CL-08, ordenados por `path`; `[]` antes dele |
| `caller_arn` | o ARN observado no preflight, ou `null` |
| `operator` | o nome da sessão no ARN, ou `null` |
| `started_at`, `finished_at` | instantes UTC do relógio de parede da CLI (`main(..., wall_clock=...)` nos testes) |

**Nunca no relatório:** chaves de acesso, tokens de sessão ou de SSO, o conteúdo bruto do arquivo de configuração, variáveis de ambiente, `ResponseMetadata`, IDs de requisição, cabeçalhos e URLs assinadas.

### 9.4 Serialização dos tipos

| Tipo | JSON |
| --- | --- |
| `Environment` e os demais enums | o valor (`"DEV"`, `"EXECUTABLE"`, `"inspect"`) |
| `OperationId`, `UnitId`, `ReleaseId`, `BuildTag` | `str()` |
| `ReleaseRef` | `{"producer": {"owner_id", "repository", "repository_id"}, "release_id"}`, a forma dos codecs da CL-06 e da CL-07 |
| `datetime` | UTC `AAAA-MM-DDTHH:MM:SS.ffffffZ`, o formato do G2 §8.1, item 2 |
| `ImageCandidate` | `{"artifact", "build_tag", "digest"}` |
| `Release` | `{"images", "ref", "source_sha", "units"}` (`units` derivado) |
| `Operation` | `{"environment", "op_id", "reason", "release", "units"}` |
| `EligibilityDecision` | `{"environment", "ready_at", "reasons", "release", "status"}` |
| `ArtifactState` | `{"artifact", "current", "digest", "environment", "hold", "watermark"}`; `hold` é `{"cause", "detail", "operation", "pending"}` e `watermark`, a `ReleaseRef` de `Watermark.release` |
| `StableObservation` | `{"artifact", "digest", "environment"}` |
| `UnitObservation` | `{"environment", "stable", "states", "unit"}` |
| `TerminalReceipt` | `{"completed_at", "detail", "digests", "environment", "failed_phase", "op_id", "record_sha256", "release", "status", "unit"}`; `digests` é a lista de pares `[artefato, digest]`; `record_sha256` é o SHA-256 hexadecimal de `encode_receipt(receipt)`, os bytes canônicos da CL-06 |
| `ReceiptEvidence` (só no esquema 3) | `{"detail", "record", "state"}`; `state` é `READ`, `ABSENT`, `UNREADABLE`, `DIVERGENT` ou `CONTRADICTORY` (§9.5); `record` é o `TerminalReceipt` desta tabela, com `record_sha256`, quando `state` é `READ`, e `null` nos outros quatro; `detail` é `""` em `READ` e o motivo, em texto, nos outros |
| tupla de textos | lista |

`record_sha256` é o elo com a leitura independente (M3-12): para cada recibo, o SHA-256 dos bytes do objeto gravado no bucket precisa ser igual (conferido no protótipo para os três recibos de D-01, V-16). Ele não depende do backend composto: é sempre a codificação canônica da CL-06.

**`record_sha256` no esquema 3 (emenda de 2026-11-11).** O `record_sha256` de `receipt.record` é calculado do mesmo modo, sobre o recibo que a porta devolveu na leitura desta invocação, e só existe quando o estado é `READ`. Nenhum digest informado por quem dispara entra no relatório ou é comparado no lugar dele.

- **Mecanismo.** O adapter S3 só devolve um recibo se os bytes lidos forem iguais à codificação canônica do objeto decodificado (`_decode`, em `adapters/json_records.py`) e se a chave do objeto for a do documento (`read_version`, em `adapters/s3_receipts.py`); senão levanta `RecordIntegrityError`, e o estado é `UNREADABLE`. Por isso o SHA-256 da codificação canônica é o SHA-256 dos bytes lidos.
- **O que não cobre.** A igualdade é do adapter, e não do caso de uso nem da CLI. Uma porta que não a aplique, como um duplo de teste, entrega o SHA-256 da codificação canônica do objeto que devolveu, que pode não ser o dos bytes que guarda. O digest é o do recibo lido nesta invocação: não diz que o objeto continua o mesmo depois dela.

### 9.5 Blocos dos casos de uso

| Bloco | Campos |
| --- | --- |
| `plan` | `{"decisions", "environment", "history", "now", "observations", "op_id", "operation", "release", "requested", "resume", "status", "units"}`; `units` é `[{"decision", "unit"}]` |
| `execution` | `{"aggregate_ready", "attempt", "cause", "detail", "promoted", "replan", "units"}`; cada unidade é `{"confirmed", "effects", "holds", "outcome", "phase", "reasons", "receipt", "unit", "unknown"}`; `ExecutionReport.plan` não é repetido: é o `plan` de topo, o mesmo objeto que a CLI executou |
| `reconciliation` | `{"mode", "operation", "operations"}`; cada operação é `{"op_id", "release", "units"}`, e cada unidade, `{"classification", "detail", "evidence", "repaired", "unconfirmed", "unit"}`; no esquema 3 (§9.10), cada unidade tem também `receipt`: o `ReceiptEvidence` do §9.4, ou `null` no grupo sem `op_id`, onde não há chave de recibo a ler |

`promoted` (a visão de saúde, LC-29), `effects` (`Knowledge`) e `Release.units` (§9.4) são as únicas propriedades derivadas do relatório; nenhuma outra entra (por exemplo `Plan.winners`, `ArtifactState.held`, `UnitObservation.held`, `TerminalReceipt.evidence` e `Operation.action`).

**Evidência do recibo (esquema 3, emenda de 2026-11-11).** `receipt` diz o que a reconciliação estabeleceu sobre o recibo terminal de cada (operação, unidade), só com as leituras que ela já faz: nenhuma leitura ou escrita a mais, e nenhuma mudança de classe, de `detail`, de `evidence`, de reparo ou de código de saída. O recibo de cada (operação, unidade) é lido uma vez, no início da reconciliação daquela operação e antes de qualquer escrita feita para ela, e o `reconcile` nunca cria nem altera recibo: nenhuma escrita da invocação muda o que o relatório diz ter lido. Os cinco estados são fechados, e nenhum é presumido: cada um vem de uma leitura que concluiu ou nomeia a que não concluiu.

| `state` | Quando |
| --- | --- |
| `READ` | a leitura do recibo encontrou um registro; o histórico da unidade lista esse registro, e só ele, para a operação; o registro nomeia a chave sob a qual foi lido (unidade, operação e ambiente), a release da operação e, se `PROMOTED`, os digests dos membros dessa release; e a evidência derivada lida por último para a unidade não o contradiz. Só este estado traz `record` |
| `ABSENT` | a leitura do recibo concluiu sem encontrar registro, toda leitura feita para a unidade concluiu, e nenhuma contradiz a ausência. O `detail` diz o que a sustenta: numa unidade da release, também o histórico e a evidência; numa operação que nada vincula a uma release, a evidência, sem o histórico; numa parada da operação inteira, ou numa unidade vinculada à operação fora da release dela, só a leitura do recibo |
| `UNREADABLE` | uma leitura não concluiu (`Indeterminate`, `AccessDenied`), ou a porta a respondeu contra o próprio contrato (`RecordIntegrityError`, ou uma leitura de evidência com registro fora da chave ou com dois do mesmo tipo), antes de o recibo ser validado: a do recibo, a de um estado da unidade, a do registro da release, a do histórico ou a da evidência derivada, inclusive a leitura de confirmação de um reparo de evento. Vale também quando a leitura do recibo já tinha concluído: nada é dado por lido nem por ausente |
| `DIVERGENT` | um registro foi lido, mas a reconciliação não o vinculou a esta operação e a esta release: ele nomeia outra unidade, operação, ambiente ou release, ou outros digests de membro; o histórico não bate com o recibo lido (lista outro registro, mais de um, ou um que a leitura não encontrou); os holds e os recibos da operação nomeiam releases diferentes; o registro da release falta ou é outro; a unidade está fora da release; ou a operação é de recovery, fora do primeiro incremento |
| `CONTRADICTORY` | a evidência derivada, lida validamente, contradiz o recibo ou a ausência dele: um evento que não descreve o recibo (outro desfecho ou outra release), um evento do desfecho do recibo que não é o que ele deriva, ou um evento terminal sem recibo |

O estado do recibo e a classe são independentes: a classe é a de sempre, e o estado diz só o que se pode afirmar sobre o recibo. Um consumidor que precise do recibo exige `READ`, qualquer que seja a classe. O texto de `detail` não é contrato, como o do `detail` da unidade (§8.4): o consumidor lê `state`. Ele nomeia a classe de um erro de porta e nunca repete a mensagem dele, que fica onde a reconciliação já a põe, no `detail` da unidade: a evidência do recibo não leva ao relatório texto vindo do serviço.

### 9.6 Determinismo

- Chaves ordenadas em todo nível; listas na ordem do domínio: membros, unidades e observações na ordem canônica; unidades da execução na ordem da release; `confirmed` e `unknown` na ordem dos efeitos; operações da reconciliação na ordem do caso de uso (o grupo sem `op_id` primeiro, depois por `str`, `usecases.py` L838-853).
- Duas listas são ordenadas pela CLI, porque a ordem de origem depende da listagem da porta: `plan.decisions` por (`repository`, `repository_id`, `owner_id`, run e attempt do build), já que a ordem de `select` é só apresentação (CL-05A §3); e `plan.history` por (posição canônica da unidade, ação, run e attempt do `op_id`), uma chave total, porque o histórico validado tem um recibo por (unidade, `op_id`) (`usecases.py` L251-268).
- Com relógio de parede, relógio do domínio, digests e identidade fixos, o mesmo cenário produz os mesmos bytes, no 3.12 e no 3.15 (V-16).

### 9.7 Exemplo (abreviado)

`promote` sobre o arranjo de D-02, com composição injetada; valores sintéticos do arranjo da KI-06, com o nome/ARN da role e a sessão de exemplo atualizados à decisão OIDC; trechos omitidos marcados com `…`. Os bytes exatos ficam nas fixtures (§11.2). Os gates aparecem na ordem em que o fake dos casos de uso e o backend da KI-20 os devolvem, `TRUST` e depois `SCAN`; o relatório repete a ordem devolvida, e nenhuma ordem é exigida (§9.9, item 8).

```text
{
  "command": "promote",
  "configuration": {"account": "712107929769", "authorized_window": "dev-2026102401", "clock": "system",
                    "environment": "DEV", "fixed_now": null, "policies_dir": "…", "profile": "factory-distroless-pipeline-role",
                    "records": {"base_prefix": "", "bucket": "712107929769-distroless-v2-records-dev", "policy_deny_sids": […]},
                    "region": "us-east-1", "registry": {"repository_prefix": "image-base-"},
                    "role_arn": "arn:aws:iam::123456789012:role/factory-distroless-pipeline-role"},
  "environment": "DEV",
  "error": null,
  "execution": {
    "aggregate_ready": false, "attempt": "CONCLUDED", "cause": null, "detail": "",
    "promoted": ["go1-26", "python3-14"],
    "replan": {… mesmo formato de "plan" …},
    "units": [
      {"confirmed": ["hold:go1-26", "hold:go1-26-dev", "stable:go1-26", "stable:go1-26-dev", "receipt", "event",
                     "state:go1-26", "state:go1-26-dev"],
       "effects": "CONFIRMED", "holds": [], "outcome": "PROMOTED", "phase": null, "reasons": [],
       "receipt": {"completed_at": "2026-10-19T12:00:00.000000Z", "detail": "",
                   "digests": [["go1-26", "sha256:…2714"], ["go1-26-dev", "sha256:…2715"]],
                   "environment": "DEV", "failed_phase": null, "op_id": "op-promote-r200-a1",
                   "record_sha256": "5f086c8303e07103a36ea277efde707be55bb7b086790d76ac88d262ba29a33f",
                   "release": {"producer": {"owner_id": 10, "repository": "factory/v1", "repository_id": 100},
                               "release_id": "r100-a1"},
                   "status": "PROMOTED", "unit": "go1-26"},
       "unit": "go1-26", "unknown": []},
      {"confirmed": [], "effects": "NONE", "holds": [], "outcome": "REFUSED", "phase": "GATES",
       "reasons": ["TRUST python3-13: TRUST refused."], "receipt": null, "unit": "python3-13", "unknown": []},
      {… "python3-14", "PROMOTED", "record_sha256": "ee96b07e4e3a8466d06295b428b7da45df6562da7f1354636d2109e349d80009" …}
    ]
  },
  "exit_code": 1,
  "gates": {"checks": [{"check": "records-bucket-versioning", "detail": "…", "permission": "s3:GetBucketVersioning",
                        "result": "PASSED"}, …], "passed": true},
  "op_id": "op-promote-r200-a1",
  "outcome": "DECLINED",
  "plan": {"decisions": [{… "r99-a1", "CURRENT" …}, {… "r100-a1", "ELIGIBLE" …}], "environment": "DEV", "history": [],
           "now": "2026-10-19T12:00:00.000000Z", "observations": […], "op_id": "op-promote-r200-a1",
           "operation": {"environment": "DEV", "op_id": "op-promote-r200-a1", "reason": "", "release": {…},
                         "units": ["go1-26", "python3-13", "python3-14"]},
           "release": {…}, "requested": null, "resume": false, "status": "EXECUTABLE", "units": […]},
  "preflight": {"detail": "", "expected": {"account": "712107929769",
                                           "role_arn": "arn:aws:iam::123456789012:role/factory-distroless-pipeline-role"},
                "observed": {"account": "712107929769",
                             "arn": "arn:aws:sts::123456789012:assumed-role/factory-distroless-pipeline-role/github-r200-a1",
                             "user_id": "AROAEXAMPLE:github-r200-a1"},
                "result": "MATCH"},
  "provenance": {"arguments": {…}, "caller_arn": "arn:aws:sts::123456789012:assumed-role/factory-distroless-pipeline-role/github-r200-a1",
                 "config_sha256": "…", "executor": {"package": "distroless-factory", "revision": null,
                                                    "version": "0.1.0.dev0"},
                 "finished_at": "…", "operator": "github-r200-a1", "policies": […], "started_at": "…"},
  "reconciliation": null,
  "record": "operation-report",
  "schema_version": 2,
  "verifier": {
    "calls": [
      {"environment": "DEV", "evidence": {"cause": null,
                                           "cosign": {"executed": "2.4.1", "pinned": "2.4.1", "source": "RUNNING_TOOL"},
                                           "trivy": {"executed": "0.58.0", "pinned": "0.58.0", "source": "RUNNING_TOOL"},
                                           "vulnerability_db": {"digest": null, "downloaded_at": "2026-10-19T11:00:00.000000Z",
                                                                "source": "RUNNING_TOOL", "updated_at": "2026-10-19T08:00:00.000000Z",
                                                                "version": "2"}},
       "gates": [{"detail": null, "gate": "TRUST", "status": "PASSED"}, {"detail": null, "gate": "SCAN", "status": "PASSED"}],
       "image": {"artifact": "go1-26", "build_tag": "…", "digest": "sha256:…2714"},
       "op_id": "op-promote-r200-a1", "result": "PASSED", "sequence": 1},
      {"environment": "DEV", "evidence": {…}, "gates": [{"detail": "TRUST refused.", "gate": "TRUST", "status": "FAILED"},
                                                         {"detail": null, "gate": "SCAN", "status": "PASSED"}],
       "image": {"artifact": "python3-13", …}, "op_id": "op-promote-r200-a1", "result": "FAILED", "sequence": 3},
      …
    ],
    "channel": "PROVIDED"
  },
  "window": "dev-2026102401"
}
```

### 9.8 A seção `verifier`

Emenda da P-2, forma 1 (escolha do owner registrada nos Issues da CL-14 e da CO-07). Ela define a chave, a versão do esquema, o vínculo de cada registro com uma chamada de `verify`, uma imagem e um ambiente, e onde aparece `Indeterminate`. Os campos de versão e de identificação da base de vulnerabilidades seguem o §4 do contrato da [CL-14](contrato-verificador-artefatos-cl-14.md) (`docs/engineering/contrato-verificador-artefatos-cl-14.md`); este contrato não interpreta o valor (a suficiência da identificação e a idade aceitável da base são da KI-20 e da DEC-23).

**Forma.** `{"calls": [...], "channel": "PROVIDED" | "NOT_PROVIDED" | "REFUSED"}`.

- `verifier` é `null` em `plan`, em `reconcile` e em toda invocação que termina antes de a composição existir (saída 2 até o §4.2, passo 8, inclusive a recusa por canal ausente do §9.9, item 7). Em `promote`, com a composição criada, é objeto. `plan` e `reconcile` nunca chamam `verify`.
- `channel` diz de onde veio a evidência: `PROVIDED` (o backend entregou evidência de cada chamada e a barreira do §9.9 aceitou todas), `NOT_PROVIDED` (verificador injetado sem canal de evidência, como os fakes dos casos de uso; só com o dublê do §9.9, item 7, nunca com o backend real em `promote`) ou `REFUSED` (a barreira do §9.9 recusou uma chamada).
- `calls` é `[]` quando nenhuma chamada foi feita. Imagem sem registro significa que não houve chamada para ela; nunca significa `PASSED`.

**Cada chamada**, na ordem em que ocorreu (a mesma imagem pode repetir-se em tentativas diferentes):

| Chave | Tipo | Conteúdo |
| --- | --- | --- |
| `sequence` | inteiro | 1, 2, 3…, a ordem das chamadas na invocação |
| `environment` | texto | o ambiente da invocação |
| `op_id` | texto | a operação da invocação |
| `image` | objeto | `{"artifact", "build_tag", "digest"}` da imagem verificada (§9.4); nunca o URI do repositório |
| `result` | texto | `PASSED`, `FAILED`, `INDETERMINATE`, `ACCESS_DENIED`, `STOPPED` (`RecordConflict` ou `RecordIntegrityError`) ou `DEFECT` (qualquer outra exceção, inclusive a recusa da barreira do §9.9) |
| `gates` | lista | `{"gate", "status", "detail"}` de cada `GateResult` devolvido, na ordem devolvida, sem reordenar; `detail` só em `FAILED`, o mesmo texto que o caso de uso recebe; `[]` quando a chamada levantou exceção ou foi recusada pela barreira |
| `evidence` | objeto ou `null` | `null` com `channel` diferente de `PROVIDED`; senão o objeto abaixo |

**Derivação do `result`.** Numa chamada que devolveu uma tupla, a cobertura exata é pré-condição do resultado: antes de atribuí-lo, a barreira do §9.9 confere que a tupla tem exatamente um `TRUST` e um `SCAN` (C-7), ligados ao artefato e ao digest da imagem chamada (C-4). Só então `result` é `FAILED`, se algum dos dois é `FAILED`, ou `PASSED`, se os dois são `PASSED`. Cobertura ausente, parcial ou duplicada (tupla vazia, só `TRUST`, só `SCAN`, gate repetido, elemento a mais ou de outra imagem) nunca recebe `PASSED` nem `FAILED`: a barreira recusa a chamada, que fica `DEFECT`, com `gates` `[]`. `INDETERMINATE` é a exceção `Indeterminate` do `verify` (CL-14 §2.3): o caso de uso encerra a tentativa com `PORT_ERROR` e saída 3 (§8), e nenhuma imagem posterior é verificada.

**`evidence`:** `{"cause", "cosign", "scan", "trivy", "vulnerability_db"}`. A chave `scan` entra por exceção explícita de 2026-12-07 (§9.10, decisão A8 do owner, X-16 da [CL-14](contrato-verificador-artefatos-cl-14.md), §9.5); as demais quatro são as da versão 2 original.

- `cosign` e `trivy`: `{"source", "pinned", "executed"}`. `pinned` é a versão pinada pelo adapter (CL-14 §4.2, item 4; o mecanismo de pinagem é da KI-20), conhecida pelo backend com ou sem execução; `executed` é a versão lida da ferramenta em execução (CL-14 §4.2, item 1). `source` diz só de onde veio `executed`: `RUNNING_TOOL` (lida da ferramenta em execução; `executed` e `pinned` não nulos) ou `NOT_DETERMINED` (não lida; `executed` é `null`). `NOT_DETERMINED` não anula `pinned`: o pino conhecido é preservado, por exemplo `{"source": "NOT_DETERMINED", "pinned": "2.4.1", "executed": null}`, e `pinned` só é `null` quando o backend não o conhece; nenhum dos dois é inferido. São três estados distintos: não lida (`NOT_DETERMINED`, `executed` `null`); lida e igual ao pino (`RUNNING_TOOL`, `executed` igual a `pinned`); lida e divergente (`RUNNING_TOOL`, `executed` diferente de `pinned`), válida só em `INDETERMINATE` com `TOOL_VERSION_DIFFERS` (CL-14 §4.2, item 4).
- `vulnerability_db`: `{"source", "version", "updated_at", "downloaded_at", "digest"}`. A base não tem `pinned`, e nenhum valor dela vem da configuração. `source` diz se a versão foi lida da ferramenta em execução: `RUNNING_TOOL` (`version` não nulo) ou `NOT_DETERMINED` (`version` é `null`). `updated_at`, `downloaded_at` e `digest` são os valores lidos, ou `null` quando a ferramenta não os oferece ou não foram lidos, e nunca são inventados; com `NOT_DETERMINED`, um metadado efetivamente lido continua registrado. Uma base inteiramente não determinada é `{"digest": null, "downloaded_at": null, "source": "NOT_DETERMINED", "updated_at": null, "version": null}`, sem versão nem datas inventadas. Base sem versão ou sem `updated_at` quando a chamada devolve `SCAN` `PASSED` é recusada pelo §9.9 (C-6 (b)).
- `scan` (X-16, emenda de 2026-12-07): `null` ou `{"classes", "secrets", "severities"}`, só contagens.
  - `severities` é um objeto com exatamente as chaves `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `UNKNOWN` e `OTHER`, e `classes` é um objeto com exatamente as chaves `ANUNCIADA_INSTALAVEL`, `ANUNCIADA_NAO_INSTALAVEL`, `ANUNCIADA_SEM_PROVA`, `SEM_CORRECAO` e `EXCECAO_VIGENTE`. Todas as chaves estão sempre presentes, cada valor é um inteiro maior ou igual a zero (booleano não é inteiro), e `secrets` é o número de segredos confirmados, também inteiro maior ou igual a zero.
  - Nunca há achado, pacote, identificador de vulnerabilidade, regra nem texto da política ou do scanner na seção; o texto do `detail` do gate reprovado continua o do §9.8 e não muda.
  - `scan` é `null` quando a política de scan não deu contagens: a imagem ausente, o digest divergente, um `Indeterminate` antes do juízo, a chamada sem gate `SCAN` e a política que não devolve contagens. `null` nunca significa zero achados.
  - O escritor grava a chave em toda evidência, com `null` ou com as contagens. Um relatório de versão 2 escrito antes da emenda não tem a chave, e os leitores o leem como o mesmo relatório, sem contagens (§9.10).
- `cause`: não nulo só quando `result` é `INDETERMINATE`, do conjunto fechado `INFRASTRUCTURE`, `TOOL_ABSENT`, `TOOL_VERSION_DIFFERS`, `DB_UNIDENTIFIED`, `OUTPUT_UNREADABLE` (as situações de `Indeterminate` do CL-14 §2.3 e §4.2). Num `INDETERMINATE` o registro traz o que foi lido; o que não foi lido fica `NOT_DETERMINED`, com `executed` `null` e o pino conhecido preservado nas ferramentas, e com `version` `null` na base.
- Texto de versão: `[A-Za-z0-9._+-]{1,64}`. Instantes no formato do §9.4.
- A projeção dos registros do backend nestes campos (por exemplo, leituras feitas antes e depois do scan) é do backend (CL-14 e KI-20); a composição confere só a forma e a coerência do §9.9.

**Nunca no relatório** (acréscimo ao §9.3): tokens, credenciais de registro, linhas de comando, saída bruta das ferramentas, o caminho do diretório de configuração isolado (L-20), URLs de registro e caminhos locais.

**Limite declarado.** O texto livre de `detail` é responsabilidade do backend (CL-14 §2.3 e §5.1, item 4). A composição confere a forma e a coerência da evidência, mas não prova a ausência de segredo no texto.

### 9.9 Canal de evidência e composição

O `ArtifactVerifier` continua com a assinatura do §4.1 e do contrato dos casos de uso; nenhuma porta, caso de uso ou tipo do modelo muda.

1. **Decorador e barreira preventiva.** A composição envolve o `ArtifactVerifier` do backend num decorador, `VerifierCallLog`, que implementa a mesma porta. Em cada chamada ele registra, antes de delegar, a identidade da chamada: `sequence`, o ambiente e a imagem recebidos e o `op_id` da invocação, que ele recebe da composição. Depois que o backend devolve ou levanta, e antes de entregar qualquer coisa ao caso de uso, aplica a barreira do item 5 a essa chamada. Se a barreira aceita, devolve exatamente a mesma tupla (os mesmos objetos, na mesma ordem) ou relança exatamente a mesma exceção. Se recusa, levanta `VerifierEvidenceError`, encadeada à exceção do backend quando houver; o caso de uso nunca recebe os gates da chamada recusada. Com todas as chamadas aceitas, o caso de uso se comporta de forma idêntica com ou sem o decorador.
2. Módulo novo e puro, `adapters/verifier_report.py` (dentro das fronteiras do §2.3, como `adapters/destination.py`): os tipos de evidência, o `VerifierCallLog`, a barreira e `VerifierEvidenceError`. Esta não é `PortError` nem `ValueError`, nem subclasse delas, para que o caso de uso não a converta (`execute_promotion` só captura essas duas, `usecases.py` L461-464).
3. Extensões aditivas dos tipos do §4.1, declaradas aqui porque o texto do §4.1 permanece como estava: `BackendParts` ganha `verification_evidence: Callable[[], tuple[VerificationEvidence, ...]] | None = None`; `Composition` ganha `verifier_log` (obrigatório) e `verifier_evidence` (opcional, o `verification_evidence` do backend). Quem constrói `Composition` diretamente (o `stand_in` de `composition_fakes.py`) passa a fornecer o `verifier_log`. `VerificationEvidence` carrega, além dos campos de `evidence` do §9.8 (inclusive `scan`, ausente por padrão), a identidade da chamada que o backend recebeu: o ambiente e a imagem (`ImageCandidate`). Essa identidade é conferida (C-5) e não é serializada, porque o registro da chamada já a traz.
4. **Leitura do canal.** `verification_evidence()` devolve, em memória e sem E/S, a tupla acumulada das evidências da composição, uma por chamada, na ordem das chamadas; não é chamada de porta. O backend registra a evidência de cada chamada antes de devolver ou de levantar qualquer exceção. O canal pertence a uma só composição, isto é, a uma só invocação. O decorador lê o canal uma vez por chamada, entre o fim da chamada no backend e a entrega ao caso de uso; a CLI não relê o canal depois do caso de uso, e o relatório usa as cópias conferidas na barreira. Antes de `execute_promotion`, a CLI entrega ao decorador o plano que vai executar, o mesmo objeto do relatório (§7.4); isso também não é chamada de porta.
5. **Barreira**, aplicada a cada chamada `k` na ordem abaixo; a primeira violação recusa a chamada. As conferências da chamada e dos gates (C-2, C-3, C-7 e C-4) valem com qualquer canal; as de evidência (C-1, C-5 e C-6), só com canal.
   - C-2: o ambiente recebido é o da invocação, e o `op_id` do plano entregue é o da invocação.
   - C-3: há plano entregue, e a imagem recebida é, inteira (artefato, build tag e digest), uma de `plan.release.images`.
   - C-7 (cobertura exata): numa chamada que devolveu, a tupla tem exatamente dois `GateResult`, um `TRUST` e um `SCAN`, em qualquer ordem. Tupla vazia, só um gate, gate repetido, elemento a mais ou elemento que não seja `GateResult` são recusados.
   - C-4: cada `GateResult` devolvido repete o artefato e o digest da imagem recebida (CL-14 §2.2, item 2).
   - C-1: a leitura do canal conclui e devolve exatamente `k` evidências, e as `k − 1` primeiras são iguais às já conferidas.
   - C-5: o formato da `k`-ésima evidência é fechado, inclusive o de `scan` (`null` ou as seis severidades e as cinco classes, só com inteiros maiores ou iguais a zero), os valores são válidos (§9.8), e o ambiente e a imagem que ela carrega são os da chamada `k`.
   - C-6: a evidência é coerente com o `result` da chamada (derivado pelo §9.8 depois de C-7 e C-4, ou dado pela exceção):
     - (a) se `TRUST` é `PASSED`, com qualquer `SCAN`, inclusive `FAILED`: `cosign` é `RUNNING_TOOL` e `executed` é igual a `pinned`;
     - (b) se `SCAN` é `PASSED`: `trivy` é `RUNNING_TOOL` com `executed` igual a `pinned`, e a base é `RUNNING_TOOL` com `version` e `updated_at` não nulos. A exigência do `updated_at` é a decisão D-5 da CL-14 (a base só está identificada com a versão e o `UpdatedAt` lidos; CL-14 em `4c56bc2`, §4.2, item 3, e §4.6), trazida por emenda de 2026-11-09 (#75), sem campo novo nem nova versão do esquema (§9.10). A linha 7 do §11.5 já é obrigação contratada por esta emenda; só a conferência em código (`adapters/verifier_report.py`) e o teste que cumpre a linha 7 entram por pedido próprio, e até lá a D-5 é garantida só pelo verificador (CL-14 §4.6);
     - (c) `cause` é não nulo se, e só se, `result` é `INDETERMINATE`;
     - (d) em `cosign` e em `trivy`: `NOT_DETERMINED` implica `executed` `null`, e só ele (o `pinned` conhecido é preservado e não é motivo de recusa); `RUNNING_TOOL` implica `executed` e `pinned` não nulos (CL-14 §4.2, item 4); com `RUNNING_TOOL`, `executed` diferente de `pinned` só é válido com `result` `INDETERMINATE` e `cause` `TOOL_VERSION_DIFFERS`;
     - (e) na base: `NOT_DETERMINED` implica `version` `null`; `RUNNING_TOOL` implica `version` não nula;
     - (f) `scan` não nulo só numa chamada que devolveu um gate `SCAN`: a contagem vem do juízo da política de scan, e uma chamada sem esse gate não tem juízo (emenda de 2026-12-07, X-16).
6. **Recusa: classificação e relatório.** A `VerifierEvidenceError` atravessa o caso de uso sem conversão e chega à CLI como "qualquer outra exceção" do §8.5: saída 70, `outcome` `DEFECT`, `error` com `kind` `DEFECT`, `type` `VerifierEvidenceError` e um `detail` que nomeia só o identificador da regra, sem valor da evidência nem texto do backend; traceback na saída de erro. `execution` é `null`, porque `execute_promotion` não devolveu relatório; `configuration`, `preflight`, `gates` e `plan` são os já calculados. `verifier` traz `channel` `REFUSED` e as chamadas até a recusada, inclusive: as anteriores com o `result` e os `gates` que o caso de uso recebeu; a recusada com `result` `DEFECT` e `gates` `[]`; todas com `evidence` `null`.
   - **Mecanismo da garantia de zero escrita.** Todo `verify` de `execute_promotion` ocorre na fase de gates (`_Execution.gates`, `usecases.py` L524-539), chamada em L460, antes do primeiro hold, `stable`, recibo, evento ou estado (L465-470). Uma recusa em qualquer chamada, seja a primeira, uma intermediária ou a última, encerra a invocação antes dessas escritas. A garantia vale para essa ordem do caso de uso na base; se ela mudar, a barreira continua a impedir que gates recusados cheguem ao caso de uso, mas a prova de zero escrita precisa ser refeita.
   - **O que a barreira não cobre.** Efeitos do próprio backend durante o `verify`, se ele violar a obrigação de ser só leitura (CL-14 §2.2, item 5): eles ocorrem antes que a barreira veja o retorno. As leituras que o caso de uso já fez (admissão e replanejamento) continuam feitas; escrita da promoção não houve. Evidência falsa mas coerente, ou registrada na posição certa e com a identidade certa mas com o conteúdo de outra execução, não é detectável pela composição: a veracidade é obrigação do backend (CL-14 §4.2). Evidência acrescentada ao canal depois da última chamada não é lida. Que o backend tenha lido o registry do ambiente recebido é obrigação dele (CL-14 §2.1); a barreira confere só que a identidade declarada é a da chamada.
7. **Canal ausente.** `NOT_PROVIDED` é preservado só para o dublê explicitamente identificado: um verificador que chega por injeção, pela tabela passada a `compose(..., backends=…)` ou pela `Composition` que o `stand_in` do §11.1 constrói, caminhos que só os testes contratados usam (§11). Com ele, `channel` é `NOT_PROVIDED`, `evidence` é `null`, e a barreira aplica só as conferências da chamada e dos gates. O backend real é o construtor da tabela padrão (`backends=None`, §4.1), o único caminho da CLI (§7.4). Em `promote`, se o `BackendParts` do verificador real não tem `verification_evidence`, a composição recusa no passo 8 do §4.2, antes de `LifecyclePorts` e de qualquer chamada de porta, com `ConfigurationError` que nomeia o verificador e este item: saída 2, `error.kind` `CONFIGURATION` (§8.5, backend ausente), `verifier` `null`, nada lido nem escrito nos registros, no `stable` ou no registry (§8.1). Isso não é `REFUSED`, que é a saída 70 da evidência fornecida e recusada pela barreira; a evidência que falta numa chamada com canal é recusada por C-1. `plan` e `reconcile` não chamam `verify` e não exigem o canal; por isso um `plan` com saída 0 no GO/NO_GO (§10.3) não prova que o `promote` terá canal. Ausência de evidência nunca é sucesso: um relatório com `NOT_PROVIDED` só existe com dublê injetado e não comprova versões nem base.
8. **Ordem.** A barreira exige um `TRUST` e um `SCAN` por chamada e nenhuma ordem entre eles; o decorador não reordena a tupla, e o relatório lista os gates na ordem devolvida. A ordem `TRUST`, `SCAN` do exemplo do §9.7 é a do arranjo de referência, não uma obrigação.
9. O contrato não depende da escolha A/B da quarentena (CL-14 §3.4) nem atribui uma ferramenta a um gate além do que o `GateResult` devolve.

### 9.10 Esquema e consumidores

- **Compatibilidade.** `schema_version` 2 é o 1 mais a chave `verifier`. Os leitores devem despachar por `schema_version`; um leitor de 1 não deve aceitar 2 por tolerância.
- **Por que 2 e não "1 mais uma chave".** O leitor de saúde da KI-34 (fatia 1, em revisão) exige o conjunto exato de chaves do topo e `schema_version` igual a 1; com chave a mais ou com 2, recusa o relatório como `INDETERMINATE`, sem falso `HEALTHY`. As duas alternativas exigem mudança no leitor; a versão 2 deixa a mudança explícita e verificável. Essa mudança no leitor está fora desta CL e da allowlist da CO-07, e é dependência a registrar com o Conductor e o owner antes de a fatia 2 ser integrada.
- **Outros consumidores.** A M2-02 lê campos por nome e não é afetada. O bloco `executor` (§9.3) não muda. Todas as fixtures do §11.2 mudam.
- **Evolução.** Acrescentar outra ferramenta ou campo à evidência (por exemplo, no incremento 2 da CL-14) exige nova versão do esquema, salvo a única exceção do item "Exceção A8" abaixo.
- **Campo novo pede versão nova (emenda de 2026-11-11).** A regra vale para qualquer bloco do relatório, e não só para a evidência: os leitores exigem o conjunto exato de chaves de cada objeto, então uma chave a mais sob uma versão conhecida seria recusada por um leitor e aceita por tolerância por outro. Por isso a evidência do recibo entra como `schema_version` 3 (§9.2, §9.5), e só sob pedido explícito, com `--receipts` (§7.1).
- **Exceção A8: a chave `scan` na evidência, sob a versão 2 (emenda de 2026-12-07).** A decisão A8, opção (a), do owner (comentário 7474601731 da #35) abre uma exceção explícita à regra anterior, para fechar o P2-1 do #425 (X-16).
  - **O que admite.** A evidência da versão 2 passa a ter o conjunto fechado de chaves `{"cause", "cosign", "trivy", "vulnerability_db"}`, que é o de todo relatório escrito antes da emenda, ou esse conjunto mais `scan` (forma do §9.8). `schema_version` continua 2.
  - **O que não admite.** Nenhuma outra chave, em nenhum objeto do relatório, e nenhuma outra extensão por inferência. Uma chave desconhecida ao lado de `scan`, na evidência, é recusada como uma chave a mais sem `scan`. Qualquer campo novo, inclusive a próxima chave da evidência, continua exigindo versão nova do esquema e emenda própria. A exceção não vale para a versão 1 (que não tem a seção `verifier`) nem para a 3.
  - **Compatibilidade.** Os relatórios já escritos, sem `scan`, continuam válidos e são lidos sem contagens. Os leitores aceitam a chave ausente e a chave presente com `null` ou com a forma do §9.8; uma forma outra (contagem fora do inteiro maior ou igual a zero, nome de severidade ou de classe a mais ou a menos, chave a mais ou a menos dentro de `scan`, tipo que não é objeto) é recusada, e nunca lida como ausente.
  - **Quem confere.** O escritor (`adapters/verifier_report.py`) grava a chave em toda evidência. O verificador e a barreira do §9.9 recusam a forma (C-5) e a contagem sem gate `SCAN` (C-6 (f)). O leitor de saúde (`adapters/health_classification.py`) aceita só as duas formas do conjunto de chaves e recusa a seção malformada como `INDETERMINATE`. O conferente do `promote-dev.yml` (`check_report.py`) só exige que `evidence` seja objeto com canal `PROVIDED` e não lê o conteúdo, portanto aceita a chave sem mudança.
  - **Gates preservados.** A exceção não muda o veredito da DEC-23, o texto fixo do `detail`, a proibição de texto da política ou do scanner no relatório (§9.8, "Nunca no relatório") nem a recusa por `Indeterminate`. As contagens são informação, nunca critério de gate.
- **Nenhum consumidor adota a versão 3 por esta emenda.** O leitor de saúde (`adapters/health_classification.py`) conhece 1 e 2 e classifica um relatório de 3 como `INDETERMINATE`. O conferente do `promote-dev.yml` (`check_report.py`) aceita 1 e 2 e responde `NO_GO` a um relatório de 3. Nenhum workflow chama `reconcile` com `--receipts`, em nenhuma grafia que o `argparse` aceite como esse argumento (um prefixo único, de `--r` a `--receipts`). As três afirmações são conferidas em `tests/contracts/test_reconcile_receipt_consumers.py`. A adoção por um consumidor exige pedido e testes próprios.

## 10. Execução controlada pela CLI e G1 (M2-08, M3-10)

### 10.1 Janela

A janela é o registro escrito pelo owner que autoriza uma sessão AWS (acordo §11). Com a trust atual da operator, a execução real pela CLI acontece em um job do repositório V2 numa branch admitida por `refs/heads/*`, usando o perfil de web identity do §3.4. Publicar o histórico e um workflow no repositório entra no caminho crítico da demonstração, mas push, workflow e janela continuam exigindo suas autorizações próprias. Não há autorização implícita para executar com credenciais administrativas locais. O registro contém:

| Campo | Conteúdo |
| --- | --- |
| identificador | igual a `authorized_window` |
| ambiente, conta e região | DEV, 712107929769, us-east-1 |
| operador e sessão | quem conduz a janela, o workflow/ref/run/attempt que executa e o nome de sessão do perfil, que aparece no ARN; esses identificadores são procedência, não condições novas da trust |
| perfil e role | o nome do perfil web identity configurado no runner e `arn:aws:iam::123456789012:role/factory-distroless-pipeline-role`; o token vem do próprio job, nunca de uma identidade IAM local |
| executor | o SHA do checkout instalado e a versão da CLI (`revision` só depois da M4-11) |
| configuração e políticas | `config_sha256` e o SHA-256 de cada arquivo de política (ou o SHA do checkout de `policies/`) |
| sequência autorizada | os comandos em ordem, o `op_id` de cada um e as escritas permitidas: `promote` grava estados, recibos e eventos em `v2/DEV/*` e o `stable` dos `image-base-*` das unidades da release; `repair` grava só holds, eventos e estados |
| início e fim | horário |
| em NO_GO ou interrupção | parar; `inspect`; qualquer reparo fora da sequência pede janela nova |

**Emenda de 2026-11-22 (D51, D54 e D57; #233, Parte B).** A tabela nomeia só o DEV porque só o DEV tem execução real. Para o HOM, esta emenda acrescenta só a aprovação por política (§10.7; CL-12 recorte DEV §3.2). Ela é ato da pipeline e não depende de registro de janela escrito pelo owner: a D51 tirou a aprovação humana do ciclo normal dos dois ambientes. O registro de janela, o atestado e o GO/NO_GO da promoção HOM são do contrato dela (#42); nada deles é definido aqui.

**Janela do ciclo DEV governado (#239, D52 §4).** O orquestrador `cycle-dev.yml` deriva a janela de promoção `dev-v2-cycle-r<run>` do seu próprio run. Uma nova tentativa do mesmo run conserva a janela e gera `op-cycle-r<run>-a<tentativa>`. Na retomada comprovada de outro run, o executor recupera a janela do ciclo de origem. A janela de 24 horas que o avaliador usa para deduplicar decisões tem finalidade própria. O executor calcula `config_sha256` com o template de `dev.toml` da promoção e os valores da janela. O job de promoção renderiza o arquivo e confere seu hash antes de prosseguir. Essa igualdade comprova a integridade da configuração. A política de aprovação DEV e os GO/NO_GO autorizam a promoção.

### 10.2 Invocação única

- Em cada instante, no máximo **uma** invocação da CLI contra o destino. Nenhuma outra invocação, de nenhum comando, roda em paralelo com uma escrita.
- As escritas são as do registro, em sequência, cada uma iniciada só depois de observado o código de saída da anterior, pela mesma sessão nomeada. Nenhuma outra credencial de escrita está em uso (CL-05A §6, G1).
- A conferência de `--window` pela CLI é uma trava contra engano (configuração errada, janela errada), não autorização nem exclusão de escritores. A interpretação alternativa, uma única escrita por janela, fica como decisão O-1.

### 10.3 GO/NO_GO, antes da primeira escrita da janela

1. O registro da janela existe e está completo (§10.1). Na promoção DEV governada, valem a aprovação registrada da release, os inputs pinados, o guarda de identidade do emissor e os GO/NO_GO do §10.6. Antes de iniciar a cadeia, o executor autentica a decisão do avaliador pelo SHA, run, tentativa, ID e SHA-256 do ZIP. Confere a unidade selecionada, a intenção de despacho e o recibo que identifica seu próprio run. Divergência impede o início dos estágios.
2. O preflight automático do bucket de registros (emenda de 2026-11-24, #237, abaixo) devolveu `PASS`, entre eles com o versionamento habilitado há pelo menos 15 minutos (pesquisa infra `S3-06`, `SRV-01`).
3. `reconcile --mode inspect` termina com 0, ou as operações pendentes estão listadas no registro.
4. `plan` com o `op_id` do `promote`: saída 0, `plan.status` `EXECUTABLE`, vencedor igual à release do registro, `preflight.result` `MATCH`, `gates.passed` `true`, e `config_sha256` e `provenance.policies` iguais aos do registro.
5. GO só com todos; qualquer divergência é NO_GO, sem escrita, anotado no registro.

Depois do `promote`: `inspect` e a leitura independente do Kiro (M3-12), que confere `record_sha256` contra os objetos gravados.

**Emenda de 2026-11-24 (#237, D52 §5B; item 2 em modo automático).** O item 2 não é mais conferido por pessoa no console. `pipeline/scripts/s3_records_preflight.py` roda no começo de cada workflow que escreve registros no S3 do DEV (`release-register-dev`, `approve-policy-dev` e `promote-dev`), antes de qualquer outra chamada AWS do job e, portanto, antes da primeira escrita, com o perfil web identity do próprio job, **só de leitura** e **fail-closed**. Ele devolve `PASS` somente quando todas estas conferências passam: o bucket é o esperado e está na região esperada (`HeadBucket`, com `ExpectedBucketOwner`); o versionamento está `Enabled` (`GetBucketVersioning`); não há regra ativa de expiração (`GetBucketLifecycleConfiguration`; sem configuração é o estado esperado); a política tem os seis `Deny` da CL-10 §4.3, reconhecidos por conteúdo (`GetBucketPolicy`); e o versionamento foi habilitado há pelo menos 15 minutos, contados do instante registrado em `pipeline/s3-records-foundation-dev.json`. Esse instante vem do repositório, revisado como código, e nunca é inferido: campo vazio, ausente, fora da forma, sem fuso ou no futuro é `HOLD`. Qualquer outro resultado, inclusive leitura negada, tempo esgotado ou resposta inconclusiva, é `HOLD`, e o `HOLD` para o job (`NO_GO`, sem escrita). Ausência de evidência nunca vira `PASS`.

*Identidade e ações de leitura mínimas.* A role operacional única da conta DEV (D53, D57), sem role nova, e as ações IAM `s3:ListBucket`, `s3:GetBucketVersioning`, `s3:GetLifecycleConfiguration` e `s3:GetBucketPolicy` no bucket de registros, nada de escrita. O nome IAM da leitura de lifecycle é `s3:GetLifecycleConfiguration` (a API é `GetBucketLifecycleConfiguration`); sem essa ação a leitura de retenção devolve 403 e o preflight dá `HOLD` (`ACCESS_DENIED`), de propósito. O cliente do preflight tem uma guarda `before-call` que recusa qualquer operação fora dessas quatro leituras e da troca do token pelo provedor de credenciais; a guarda cobre o processo do preflight, não o que outro passo do job faz.

*Relatório.* `s3-records-preflight.json`, sem nome de bucket, conta, role nem ARN, com `decision`, `holds`, cada conferência (nome, ação IAM, resultado e motivo) e `evidence_sha256`; fica no artefato de relatórios do workflow e o resultado entra no relatório do run. O preflight roda uma vez por run, no começo: é uma foto, não um bloqueio (uma alteração do bucket entre a leitura e a escrita não é detectada, e a serialização do §10.6 não exclui escritores externos). Fora desta emenda: o DEV só (HOM e recovery têm requisitos próprios, ainda sem contrato aqui) e o ciclo do orquestrador, que chamará o mesmo preflight por outro item.

**Emenda de 2026-11-22 (#233, Parte B).** Os itens acima são os da janela DEV. No HOM, a autorização que tem de existir antes da primeira escrita da promoção é a aprovação HOM por política (§10.7): um registro create-once em `v2/HOM/approvals/…`, gravado antes da cópia. O GO/NO_GO da promoção HOM é do contrato dela (#42); esta emenda define só o registro que ele vai encontrar.

### 10.4 Limites declarados

- **Sem trava, lease nem fencing** (ADR-0011 A.4, OPEN). Nada técnico impede outro job ou invocação admitido pela trust; a detecção é só indireta (`STALE_PLAN`, `OPERATION_REUSED`, releitura de estado divergente com `RecordIntegrityError`, CL-07 §A.5).
- Os checks do destino rodam antes do caso de uso e não se repetem durante a execução.
- Uma interrupção (Ctrl-C com 130, `kill`, suspensão da máquina, sessão expirada com 70) deixa holds e efeitos desconhecidos, possivelmente sem relatório: `inspect` antes de tudo. As roles da V2 têm sessão máxima de 3 600 s (pesquisa infra `IAM-05`). Perto do fim, o botocore pode renovar a sessão pelo provedor (`AssumeRoleWithWebIdentity` no perfil operator; `AssumeRole` em perfil IAM local), sempre com uma tentativa por chamada (§4.4): entre 15 e 10 minutos do fim, uma falha é ignorada e a sessão atual continua; nos últimos 10, ela propaga e termina a invocação com 70 no meio da execução (`botocore/credentials.py:80-81` e `:596-633`). A invocação precisa terminar antes dos últimos 10 minutos da sessão.
- A admissão do `op_id` lê todos os ambientes (N4, `usecases.py` L393-415): na composição DEV, isso inclui as chaves `v2/HOM/...` **do bucket DEV**. A role operator/pipeline externa, com a policy inline especificada na CL-10, lê `v2/*` inteiro, inclusive `v2/HOM/*` (decisão E; G2 §8.1, item 9, D8i), e um 403 ali encerra a tentativa (`PORT_ERROR`, saída 3). A admissão contra o HOM real é da M2-06.
- A unicidade dos `op_id` locais é organizacional (O-3).
- O check da política é alarme de deriva (§6.5).

**Emenda de 2026-11-25 (D60 §7, #36 7151423243; #235): a opção A do lease, aceita temporariamente.** O primeiro item acima ("sem trava, lease nem fencing") continua verdadeiro e fica **formalizado como limite**, não como defeito a esconder. O Owner aceitou a opção A: usar o `concurrency` existente, a leitura do destino, os títulos únicos, os registros create-once e a reconciliação, com `max_active_units = 1`. **O que ela cobre:** a serialização entre escritores gerenciados pela pipeline no DEV, um por vez (o grupo `factory-v2-destination-DEV`; a leitura do grupo pelo adaptador antes de cada despacho; o título único de cada passo; a recusa, no destino, do segundo escritor de conteúdo diferente nos registros create-once; a reconciliação de um estágio que pode ter escrito, que é lido de novo pelo próprio estágio create-once). **O que ela não cobre, e a CL-09 não declara:** fencing durável (nenhum token que o destino confira; o ECR não carrega token e o S3 só protege o que é create-once), exclusão contra escritores externos à pipeline, e um escritor que continua depois de perder o grupo (o cancelamento libera o grupo e uma requisição em voo pode ainda ser aceita). `decide_write` e `reconcile` (`cycle_retry_policy.py`) revalidam imediatamente antes de cada escrita, sem fechar a janela entre a releitura e a escrita; o módulo `cycle_destination_lease.py` existe como porta com duplas em memória e **não tem adaptador real nem uso**. **Reavaliação obrigatória** antes de ampliar a concorrência (`max_active_units` acima de 1, ciclos agendados concorrendo com despachos manuais) ou de permitir caminhos de escrita simultâneos. **Pendência residual rastreável:** lease durável com fencing, aberta na #235 (alternativas e fatos em `contrato-retry-remediate-lease-autonomia.md`, seção 11).

### 10.5 O que o §11 do acordo libera

Nada, por este contrato. A CL-09 define o registro e o GO/NO_GO de uma execução pela CLI; a autorização de cada janela continua com o owner. O apply do Terraform continua só com o owner, com o próprio perfil nomeado; os agentes não usam esse perfil nem executam apply. A exceção expressa do acordo §11 e da CL-10 §5.2 cobre apenas o Codex usando o perfil administrativo explicitamente declarado para inventário de leitura e preparo IAM da operator DEV; não abrange janelas de conformidade, escritas S3/ECR, promoção ou HOM. A role única de pipeline e sua única inline são externas ao Terraform (CL-10 §4.7), com a trust OIDC do §3.4, e não há mais role de conformidade separada. Esta CL não autoriza push, workflow nem troca da identidade da janela.

### 10.6 Atestado operacional automático em DEV (emenda 2026-11-08)

**Escopo: só DEV.** Esta emenda substitui, **somente em DEV**, a assinatura manual do registro da janela (§10.1) por um **atestado operacional** gerado pela própria automação ao fechar o run. HOM e produção ficam **fora**: continuam exigindo a assinatura humana do §10.1. O escopo DEV é a condição explícita `environment == "DEV"` no gerador (`pipeline/scripts/window_attestation.py`) e neste parágrafo; qualquer outro ambiente é recusado pelo gerador.

**Emenda de 2026-11-22 (D51; #233, Parte B): a frase sobre o HOM no parágrafo acima.** "Continuam exigindo a assinatura humana do §10.1" era a regra até a D51. A D51 §4 troca a aprovação humana do HOM por aprovação automática por política, e essa aprovação está especificada no §10.7. O que esta emenda **não** muda: o atestado deste parágrafo continua só do DEV, e o gerador continua recusando outro ambiente. O texto do gerador e os testes que o prendem ainda dizem que o HOM mantém a assinatura humana. É texto vivo fora desta entrega, registrado no #233 para quem tiver a promoção HOM (#42), que é também quem define o atestado dela.

**Autor do ato (regra dura).** O atestado é um **ato automatizado da pipeline**, nunca uma assinatura pessoal do owner. O documento traz um bloco `issuer` com `actor_type = "pipeline"` e `automated = true`, e **não** carrega campo de assinatura humana (`signature`). Um leitor distingue o atestado automático de DEV de um registro de janela assinado à mão (v1..v6) por `record == "operation-attestation"` e pelo `issuer.actor_type`, sem adivinhação. O gerador recusa (saída 1) qualquer documento que não seja emitido pela pipeline ou que traga uma assinatura humana.

**Autenticação do documento (regra de leitura).** Os campos de identidade vêm das **variáveis do runner do GitHub** do run (`GITHUB_REPOSITORY`, `GITHUB_REF`, `GITHUB_WORKFLOW_REF`, `GITHUB_RUN_ID`, `GITHUB_RUN_ATTEMPT`, `GITHUB_ACTOR`), **não** dos claims do token OIDC: o gerador **nunca lê o token** e o JSON **não é assinado**. O documento, por si, **não se autentica**: bytes idênticos podem ser produzidos à mão. A regra de leitura é: o atestado só vale como **artefato do run** cujos metadados no GitHub (`path`, `head_branch`, `head_sha`, `event`, `repository`) batem com o emissor autorizado. Não há assinatura criptográfica nem persistência S3 — não as prometa.

**Origem do acionamento pelo orquestrador (#239).** Na cadeia governada, a origem “orquestrador” é demonstrada pelo `cycle-record.json` do run de `cycle-dev.yml`. O campo `schedule_decision` vincula o ciclo à intenção e à decisão de `cycle-schedule.yml`. O emissor de `operation-attestation` continua sendo `.github/workflows/promote-dev.yml` na `refs/heads/develop` do repositório autorizado. O passo inicial verifica `GITHUB_WORKFLOW_REF` e o fechamento confere o emissor novamente.

Para verificar um ciclo concluído, o leitor localiza o run e a tentativa de promoção em `dev_result.stages.promote`, autentica o atestado desse run e confere a release, a janela e `config_sha256`. A operação da promoção usa `op-promote-r<run>-a<tentativa>` do próprio estágio. A origem da release é `dev_result.source_sha`, o SHA do build também registrado em `continuity.build_sha`. A leitura independente liga esse SHA, a release, a operação e os digests observados em `stable`. Havendo avanço linear de `develop` somente por caminhos admitidos como inertes, o SHA de execução de um estágio posterior pode diferir do SHA de origem da release. A identidade do atestado continua sendo a do run de promoção.

**Conteúdo mínimo.** O atestado (`record = "operation-attestation"`, `schema_version = 1`) contém, no mínimo:
- **identidade da execução** (`identity`), das variáveis do runner: `repository`, `ref`, `workflow`, `run_id`, `run_attempt`, `actor` e o `sha` do código;
- **operação pinada** (`operation`): `release`, `window` e `config_sha256` — os mesmos campos pinados do registro manual;
- **políticas aplicáveis** (`policies`): o SHA-256 de cada arquivo de `policies/` do checkout autorizado;
- **tempos reais** (`window_times`): `started_at` e `ended_at` do run (`started_at` pode ser `null` se o início não foi registrado — nunca um início inventado posterior ao fim);
- **emissor** (`emitter`): o repositório, a ref e o workflow autorizados e o `result` (`AUTHORIZED`/`UNAUTHORIZED`);
- **concorrência** (`concurrency`): o grupo, o `contract_sha256` do §10.6 no SHA pinado, a frase `"garantia organizacional, não prova contra escritor externo"` e o `result`;
- **passos** (`steps`): por etapa (`1-inspect`, `2-plan`, `3-promote`, `4-close`), o código de saída, o veredito do `check_report.py` e o **SHA-256 do relatório** da etapa (por onde entram, rastreáveis, a release e os digests do `plan`/`promote`);
- **problemas** (`problems`): a lista de problemas de validação/fail-closed, **gravada no documento** — se não estiver vazia, o `result` é `BLOCKED`;
- **resultado final** (`result`): `PROMOTED` ou `BLOCKED`.

A promoção parcial tem resultado e esquema próprios, `PARTIAL` e `schema_version = 2`, descritos adiante neste §10.6, no parágrafo "Promoção parcial", como contrato para a F-3; o conteúdo mínimo acima, do esquema 1, não muda.

**Create-once, durabilidade e compatibilidade.** O atestado é escrito **create-once** (`O_EXCL`, `O_NOFOLLOW`, 0600): um arquivo existente é recusado, nunca sobrescrito. Ele é gravado no diretório de relatórios do run e **sobe como artefato do run do GitHub** (retenção RD-09), **não** é persistido no bucket de registros; sua durabilidade é a do artefato do GitHub. **Não** há escrita em S3 por este mecanismo. O atestado é **artefato novo**: não altera a forma dos registros v1..v6 e não quebra quem os lê (compatibilidade de leitura por `record`/`schema_version`).

**§10.3 item 1 em DEV.** O item 1 do §10.3 (registro da janela completo, como autorização **antes** da primeira escrita) é satisfeito, em DEV, pela **aprovação DEV já registrada** (mecanismo A), pelos **inputs pinados** do dispatch, pelo **portão de identidade do emissor** no passo "Check the dispatch inputs" (antes de qualquer token OIDC ou chamada AWS) e pelos **GO/NO_GO 1 e 2**. O atestado é **registro posterior** do que ocorreu — **nunca** a autorização prévia; um documento de fechamento não substitui a autorização que precisa existir antes da escrita.

**Emenda de 2026-11-23 (#219, fatia 1b-2): o mecanismo A foi retirado.** No parágrafo acima, a "aprovação DEV já registrada (mecanismo A)" era a via que existia em 2026-11-08. O mecanismo A (o `approve-dev.yml` e o subcomando `approve` da CLI) não existe mais: uma release nova só ganha a aprovação DEV por política (§10.7; `registros-release-cl-12-recorte-dev.md` §3.1). Uma release aprovada antes pelo mecanismo A conserva a aprovação gravada, que continua válida e satisfaz o item 1 do mesmo jeito: o plano e o `promote-dev.yml` conferem que a aprovação da release existe, não quem a gravou.

**Fail-closed na identidade do emissor (regra dura).** O emissor autorizado é `repository = alric-corp/alric-containers-image-base-v2`, `ref = refs/heads/develop` e `workflow = .github/workflows/promote-dev.yml`. Isso é verificado em **dois** pontos: (1) no passo "Check the dispatch inputs", **antes** de qualquer token OIDC ou escrita, das variáveis confiáveis do runner — um run de outro repositório, branch ou workflow é **recusado ali**, antes da única escrita; (2) de novo no fechamento, pelo `emitter_result()`, que marca `emitter.result = "UNAUTHORIZED"` e `result = "BLOCKED"` fora do emissor autorizado. É garantia de **aplicação**, verificada em runtime, **independente da trust/IAM** (a trust mantém o wildcard `refs/heads/*`). Trocar o emissor autorizado é mudança de contrato, não valor que um dispatch passe.

**Concorrência, fail-closed (regra dura, base D-G1).** A ausência de runs concorrentes **não** é prova de exclusividade contra escritor externo (§10.4: sem trava, lease nem fencing), e **não existe** prova técnica de exclusividade absoluta hoje. O `result` só é `PROMOTED` quando a **base organizacional D-G1** é satisfeita, **derivada e nomeada**, nunca um booleano de contexto:
- **(a) exclusividade observada entre escritores gerenciados:** o run pertence ao grupo de concorrência `factory-v2-destination-DEV`, que **serializa** os workflows gerenciados que escrevem no destino DEV;
- **(b) compromisso organizacional:** a política permanente de escritor único deste §10.6 (abaixo), referenciada pelo **SHA-256 do contrato no SHA pinado** (`concurrency.contract_sha256`);
- **(c) detecções de estado já existentes:** `STALE_PLAN`, `OPERATION_REUSED`, `RecordIntegrityError` e a leitura de fechamento, que entram nos checks de `3-promote` e `4-close` (saída 0 e veredito 0).

Se qualquer elemento faltar, o `result` é `BLOCKED`. O atestado registra isso como **garantia organizacional, não prova contra escritor externo** (frase obrigatória no documento). **Não** é prova técnica de exclusividade absoluta, e **não** há booleano que um dispatch possa marcar para forçar um GO.

**Promoção efetiva, fail-closed (regra dura, decisão D3 do owner na KI-21; emenda 2026-11-10).** O atestado **nunca** diz `PROMOTED` sem promoção efetiva. A saída 0 e o veredito 0 do passo `3-promote` não bastam: um `promote` com plano `NOTHING_TO_DO` sai com 0 e sem execução (§8.2). Por isso o gerador lê o próprio relatório desse passo, o mesmo cujo SHA-256 vai em `steps`, e a promoção só é efetiva quando:
- `plan.status` é `EXECUTABLE`, o único status que executa (§8.2); e
- `execution.promoted` nomeia pelo menos uma unidade, cada uma um texto não vazio. É a visão de saúde do §9.5: as unidades com `outcome` `PROMOTED`, cada uma com um recibo terminal confirmado por esta execução.

Faltando qualquer um, o motivo vai para `problems` e o `result` é `BLOCKED`. O relatório ausente ou ilegível também. O mecanismo é a leitura do relatório pelo gerador. Ele **não** cobre a coerência do relatório, que é do check do passo (GO/NO_GO 3), nem a releitura do bucket de registros e do registry, que é a leitura de fechamento e a leitura independente da KI-32. A regra **não** decide a política do `NOTHING_TO_DO`, que fica com o owner: se ela for "falha", o `BLOCKED` serve; se for "run neutro", este §10.6 precisa de um terceiro resultado, e o atestado continua sem dizer `PROMOTED`.

**Promoção parcial: resultado próprio, por unidade, com o job vermelho (decisão Q-3 (b1) do owner, 2026-11-10; emenda F-0 de 2026-11-14, #116).** Este parágrafo e os seguintes, até a política permanente de escritor único, são contrato para a F-3: **nada deles está implementado**. O gerador da base escreve só o esquema 1, e nele uma promoção parcial continua `BLOCKED`, porque a saída do `3-promote` não é 0. Uma promoção é **parcial** quando uma execução concluída promove pelo menos uma unidade da release e deixa pelo menos uma sem promover, com as duas coisas confirmadas. Para ela o atestado tem um terceiro valor de `result`, `PARTIAL`. O atestado **nunca** diz `PROMOTED` para uma promoção parcial: `PROMOTED` continua exigindo a promoção efetiva do parágrafo anterior e a saída 0 do `3-promote`, que, havendo execução, só existe com todas as unidades `PROMOTED` (§8.3). O nome não contém o texto `PROMOTED`, para que uma comparação de texto não confunda os dois. Uma release de uma unidade nunca dá `PARTIAL`. Só DEV: HOM é global e não tem promoção parcial (CL-05), e o gerador recusa outro ambiente.

**Quando o resultado é `PARTIAL`.** Quando valem todas as condições abaixo. Faltando qualquer uma, e não sendo o caso de `PROMOTED`, o `result` é `BLOCKED`:
1. `problems` vazio, `emitter.result` `AUTHORIZED` e os elementos (a) e (b) da base D-G1, como para `PROMOTED`;
2. `3-promote` com saída 1 e veredito 0;
3. no relatório desse passo, `plan.status` `EXECUTABLE`, `execution.attempt` `CONCLUDED` e `execution.cause` nulo;
4. em `execution.units` (§9.5), pelo menos uma unidade com `outcome` `PROMOTED`, pelo menos uma com `REFUSED` ou `FAILED`, e nenhuma com outro `outcome`; as `PROMOTED` são exatamente as que `execution.promoted` nomeia;
5. `4-close` com veredito 0 e, no bloco `reconciliation` do relatório dele (§9.5), comparado com a execução pelo nome da unidade (`unit`):
   - a operação deste run é a que tem, no bloco, o `op_id` do relatório do `3-promote` (§9.2); se o bloco a lista, o `release` dela é a referência `plan.release.ref` desse relatório, e cada unidade com `outcome` `PROMOTED` aparece nela com classe `COMPLETE`;
   - toda unidade de classe `FAILED` do bloco está nessa operação, e o conjunto delas é igual ao das unidades com `outcome` `FAILED` em `execution.units`;
   - a saída é 0 com esse conjunto vazio e 1 com ele não vazio.

As condições 2 a 4 são a segunda linha da tabela do §8.3 mais a promoção efetiva. Para o `PARTIAL`, e só para ele, o elemento (c) da base D-G1 lê-se com as saídas das condições 2 e 5 no lugar de "saída 0": `STALE_PLAN`, `OPERATION_REUSED` e um erro de porta como o `RecordIntegrityError` encerram a tentativa (`ENDED`) com saída 3 (§8.3), e as classes da regra 1 do §8.4 dão 3 no fechamento. A saída 1 com tentativa `CONCLUDED` sem causa não carrega nenhuma dessas detecções, porque a tabela do §8.3 é total e sem sobreposição (V-19). O mecanismo é o mesmo da promoção efetiva: o gerador lê as saídas, os vereditos e os relatórios do `3-promote` e do `4-close`, os mesmos cujos SHA-256 vão em `steps`. Ele **não** cobre: a coerência interna de cada relatório, que é do check de cada passo; a releitura do bucket e do registry, que o gerador não faz; as unidades `REFUSED`, que ficam fora da comparação; a confirmação, pelo fechamento, das unidades `PROMOTED` quando ele não lista a operação deste run; nem um escritor externo entre a execução e o fechamento (§10.4). Uma unidade `FAILED` deixa o `inspect` em 1 também nas janelas seguintes (GO/NO_GO 1); o atestado não trata disso.

**Condição 5: a falha local esperada e o fechamento que não fecha (diretriz do owner, 2026-11-14; correção da emenda F-0, #116).** A presença de uma unidade `FAILED` na execução **não** basta para aceitar uma saída 1 do fechamento. A condição 5 separa dois casos, e o relatório do fechamento os distingue sem código de saída novo, porque traz `unit` e `classification` por unidade:
- **falha local esperada:** a unidade que a execução relatou `FAILED` tem um recibo terminal `FAILED`, e os membros dela ficam retidos pela operação (o hold conservador da falha). O fechamento roda sem `--operation` e descobre as operações pelos holds (`reconcile_operation`, em `src/distroless_factory/lifecycle/usecases.py`): encontra a operação deste run, classifica essa unidade como `FAILED` e sai com 1 (regra 3 do §8.4; D-05 do §8.6). Ele lista as unidades da release dessa operação, e nele as `PROMOTED` aparecem `COMPLETE`: a saída 1 fica explicada pelo fechamento, na mesma operação, release e unidades, e as promovidas ficam confirmadas. Sem unidade `FAILED`, a operação concluída não deixa hold: o fechamento não a lista e sai com 0 (D-02 e D-03 do §8.6, recusas locais por gate);
- **fechamento inválido, incompleto ou inconsistente:** o `result` é `BLOCKED`. São todas as outras combinações: o relatório do `4-close` ausente ou ilegível, com o motivo em `problems`; veredito diferente de 0; saída diferente de 0 e de 1; uma unidade de classe `FAILED` que a execução não relatou `FAILED`, ou em outra operação; uma unidade que a execução relatou `FAILED` e o fechamento não classifica `FAILED`, inclusive quando ele não lista a operação e sai com 0; saída 1 sem unidade `FAILED` na execução; a operação deste run listada com outra release; uma unidade `PROMOTED` ausente dessa operação listada, ou nela em classe diferente de `COMPLETE`. A F-3 fixa em teste o controle legítimo, que é a falha local esperada, e cada negativo desta lista.

As unidades `REFUSED` **ficam fora** da comparação: nada foi escrito para elas, e o fechamento as lista como `NOT_STARTED` quando lista a operação, ou não as lista. Por isso a condição vale igual sob a A-1 e a A-2 da Q-2: nas duas a unidade reprovada por um gate é `REFUSED`. Sem unidade `FAILED`, o fechamento não lista a operação deste run, e as unidades `PROMOTED` não são confirmadas por ele; a condição não exige que sejam: é o mesmo limite do resultado `PROMOTED` de hoje.

**Resultado por unidade (esquema 2).** O atestado `PARTIAL` tem `schema_version = 2` e o campo `units`: uma entrada por unidade de `execution.units`, na mesma ordem, que é a da release, cada uma `{"unit", "outcome", "reasons"}`, copiada do relatório do `3-promote`, o mesmo cujo SHA-256 vai em `steps`. Nada é inferido, resumido nem reordenado, e o atestado não interpreta o texto de `reasons`. O esquema 2 existe só para este resultado: os outros atestados, de releases de uma ou de várias unidades, continuam no esquema 1, com `PROMOTED` ou `BLOCKED` e os bytes de hoje. Estender o campo por unidade a eles não é desta emenda. Um leitor do esquema 1 não aceita o esquema 2 por tolerância: distingue os dois por `record` e `schema_version`. As outras regras deste §10.6 valem iguais para o esquema 2: autor do ato, autenticação do documento, create-once, artefato do run, sem assinatura criptográfica e sem S3.

**O que cada `outcome` afirma, e o que não afirma.** `PROMOTED`: um recibo terminal confirmado por esta execução (§9.5). `FAILED`: um recibo terminal `FAILED` confirmado, de uma falha local comprovada. `REFUSED`: a unidade não foi admitida pelas regras, e nada foi escrito para ela; os motivos são os do relatório. O `PARTIAL` descreve **a operação**, não o estado da release. Uma unidade já corrente aparece como a CLI a relata, `REFUSED` com `reasons == ["CURRENT"]` (§8.3), sem classe própria no atestado: a operação que promove a unidade que faltava e encontra a outra já corrente é `PARTIAL`, embora depois dela todas estejam correntes. O atestado não lê o registro da release e não copia a referência de assinatura (`signature`, ou `provenance.signatures` no esquema 2 do registro; `registros-release-cl-12-recorte-dev.md` §4.3). Um `null` nessa referência só diz que o registro não nomeia assinatura para aquela unidade: não prova ausência, não substitui o `TRUST` e não torna a unidade `REFUSED`. Uma referência não nula não a torna `PROMOTED`, e a referência de uma unidade não prova outra. O atestado não concede nem nega `TRUST`: copia o que os gates concluíram nesta execução.

**Formas de ausência e o resultado.** O atestado só é escrito pelo run que chega ao passo de fechamento: um run que para antes, num GO/NO_GO, não tem atestado. No run que chega lá, cada forma cai num resultado só:
- **unidade sem assinatura:** se o `TRUST` conclui `FAILED` para um membro, a unidade é `REFUSED` na fase `GATES`, sem escrita, e as outras seguem; com outra unidade promovida, `PARTIAL`. Se o verificador não conclui (`Indeterminate`), a tentativa termina antes de qualquer escrita (`ENDED`, `PORT_ERROR`, saída 3): `BLOCKED`, e nenhuma unidade é promovida. Qual dos dois o cosign real dá sobre um layout sem assinatura não foi reproduzido (ensaio E-1 da Q-2, aberto);
- **unidade sem evidência de publicação, membro ausente do ECR ao registrar, ou registro da release ausente:** não há registro (`registros-release-cl-12-recorte-dev.md` §4.5), logo não há plano executável nem execução: `BLOCKED`, nunca `PARTIAL`;
- **aprovação ausente:** `APPROVAL_MISSING` é motivo global, como os outros motivos globais da política e do produtor: o plano é `BLOCKED`, sem execução. Com os gates globais do destino reprovados (§6), a execução recusa todas as unidades. Nos dois casos nenhuma unidade é promovida: `BLOCKED`;
- **membro ausente do ECR depois do registro:** é da promoção (gates e read-back, CL-05 e CL-14). Esta emenda não muda a classificação dela: o atestado copia o `outcome` que a execução relata, e uma leitura que não conclui encerra a tentativa, com `BLOCKED`.

**Job vermelho, e o que a emenda pressupõe.** Num `PARTIAL` o job termina vermelho. O mecanismo é o passo "Verdict", que só passa com as saídas 0 e o `result` `PROMOTED`; a emenda não muda essa regra. O atestado sobe como artefato também no job vermelho (o upload dos relatórios roda sempre). O vermelho sozinho não distingue `PARTIAL` de `BLOCKED` e não diz que nada foi escrito: quem precisa saber lê `result` e `units`. Nenhum valor de disparo produz, espera ou força um `PARTIAL`. A regra não depende de qual gate reprova a unidade: vale sob a A-1 (`TRUST`) e sob a A-2 (`SCAN`) da Q-2, e nas duas a unidade sai `REFUSED` com o gate nomeado em `reasons`; a A-1 pressupõe que o ensaio E-1 mostre `FAILED`, e com `Indeterminate` não há parcial. Não depende de quem faz a leitura independente (Q-4), que o atestado não substitui, nem da ordem com a #102 (Q-6), que toca este mesmo §10.6 e entra antes ou depois, uma de cada vez. O destino da unidade não promovida (Q-7) só decide se haverá uma segunda operação, que o §8.3 descreve. A emenda **não** decide a política do `NOTHING_TO_DO`: o `PARTIAL` é outro caso, o de uma execução com pelo menos uma unidade promovida e pelo menos uma não, e o `NOTHING_TO_DO` não tem execução. O resultado que uma política de "run neutro" viesse a pedir seria outro valor, não o `PARTIAL`.

**Política permanente de escritor único em DEV (D-G1, decisão do owner, 2026-11-08).** Durante uma janela DEV, **só** os workflows do grupo `factory-v2-destination-DEV`, em `develop`, escrevem em `v2/DEV/*` e nos `stable` dos `image-base-*`. É a mesma garantia que a assinatura manual dava — a declaração recorrente da janela — agora **permanente**, escrita no contrato, sem assinatura recorrente. Inventário dos workflows com `id-token: write` (2026-11-08): no grupo `factory-v2-destination-DEV` (escritores gerenciados do destino): `promote-dev`, `release-register-dev`, `sign-dev`, `build-scan-publish-dev` e `approve-policy-dev`. Leitores no grupo (só leitura, serializados com os escritores; emenda de 2026-11-11, #124; e emenda de 2026-11-13, #158, que acrescenta o `health-collect-dev`, a coleta manual de saúde do OS-2a da KI-33, só por `workflow_dispatch`: a identidade que ele assume é a role do destino, que **pode escrever**, e a leitura-só dele é propriedade do código e dos testes, a guarda de operações AWS do processo e os testes de contrato do workflow, não do IAM; emenda de 2026-12-12, #35, que acrescenta o `verifier-conformance-dev`, a entrada protegida de conformidade do verificador da M3-11, só por `workflow_dispatch` na `develop`: lê o registro e o ECR nominais e roda TRUST e SCAN sem escrever, e a identidade que ele assume também **pode escrever**, então a leitura-só dele é do código e dos testes, não do IAM): `inspect-dev`, `health-collect-dev`, `independent-read-dev`, `cycle-observe-dev` e `verifier-conformance-dev`. Leitores fora do grupo (só leitura, cada um com um grupo de concorrência próprio, sem cancelamento; emenda de 2026-11-19, #210, decisão D15 do owner: o `consumer-smoke-dev`, o consumer smoke por digest em runner hospedado, só por `workflow_dispatch`, lê o registro create-once de uma release em `v2/DEV/*` e puxa os membros de uma unidade nos `image-base-*` pelo digest imutável desse registro; não lê `stable`, estados, recibos nem aprovações, e não escreve em `v2/DEV/*` nem nos `image-base-*`; por isso não é serializado com os escritores: uma escrita gerenciada intercalada não troca o que ele lê, no máximo faz a leitura falhar, e ele falha fechado; a identidade que ele assume é a role do destino, que **pode escrever**, e a leitura-só dele é propriedade do código e dos testes, a guarda de operações AWS do processo e os testes de contrato do workflow, não do IAM; o Docker do runner puxa com a senha do registro, fora da guarda, e nenhum passo do workflow faz push, tag ou remoção de imagem; emenda de 2026-12-04, #55: o modo opt-in verify do mesmo workflow, um job só, no mesmo grupo próprio e também só de leitura, lê ainda as assinaturas e as attestations, isto é, os referrers dos digests desse registro, numa sessão da mesma role restrita por política de sessão, e não assina, não atesta nem escreve; e emenda de 2026-11-21, Prova A: o `aws-readonly-proof`, a prova hospedada somente de leitura da role única, só por `workflow_dispatch` e em `develop`, lê o versionamento, o ciclo de vida, a política e as versões de objeto do bucket de registros só sob `v2/DEV/*`, o histórico de eventos de gerenciamento do CloudTrail, o gravador do AWS Config, os repositórios `image-base-*` e a tag `stable` deles, e registra cada leitura como permitida ou negada; não escreve em lugar nenhum e nunca tenta uma escrita para saber se ela é negada; o que o mantém só de leitura é a guarda de operações AWS do processo e os testes de contrato do workflow, não o IAM): `aws-readonly-proof` e `consumer-smoke-dev`. **Fora** do grupo: `ki08-s3-conformance`, `ki10-ecr-conformance`, `ki11-ecr-model-conformance`, `mechanical-update` e `mechanical-update-open` — os três de conformidade, verificados como operando em **escopos comprovadamente distintos**: os buckets de conformidade (`distroless-v2-conformance-dev` e `-unversioned-dev`, sob prefixo `runs/<window>/`) e o repositório de conformidade (`distroless-v2-conformance`), **nunca** `v2/DEV/*` nem os `image-base-*` (CL-10 §4.4, §10). Por isso eles **não** concorrem pelo destino e **não** bloqueiam o gate. O `mechanical-update` e o `mechanical-update-open` (#218, decisão definitiva A3 do Owner) obtêm o token só para ler, pela role compartilhada existente e sem Environment, o valor de um único segredo do Secrets Manager que guarda a credencial de merge (classe S-1 da matriz de identidades, só `secretsmanager:GetSecretValue`, na versão `AWSCURRENT`; o segredo é um JSON com a chave `github_pat`, registrada aqui sem valor, ARN nem conta); só o job `merge` e o job `open` o obtêm, só por `workflow_dispatch`. Eles não leem nem escrevem o destino `v2/DEV/*` nem os `image-base-*`, cada um tem o grupo de concorrência próprio, e por isso também não concorrem pelo destino. Esse acesso à credencial **não** é barreira IAM: a trust não distingue workflow nem Environment, e qualquer job que assuma a role poderia ler o mesmo segredo (lacuna G-9 da matriz); só a matriz e o verificador (V-4, V-5, V-6) sinalizam o uso fora da função `auto_merge`, e o verificador não prova que o segredo é um só. Escopo coberto: os cinco escritores gerenciados do destino DEV (o `approve-policy-dev` entrou pela emenda de 2026-11-20, #219; o `approve-dev`, a aprovação dada por pessoa, saiu pela retirada de 2026-11-23, #219 fatia 1b-2), serializados pelo grupo. **Limite de escritores externos:** um escritor **não** gerenciado (uma credencial local, ou um workflow alterado em outra branch que assuma a mesma role) **não** é coberto por esta política — é o que o parágrafo de limite IAM abaixo torna explícito. Se um escritor gerenciado passar a poder concorrer pelo mesmo destino **fora** deste controle, o gate **bloqueia** até a correção.

**Inventário HOM com `id-token: write` (instalado):** no grupo `factory-v2-destination-HOM`, os workflows `approve-policy-hom`, `promote-hom` e `recover-hom`. A aprovação lê DEV e grava a aprovação em HOM. A promoção lê DEV, copia para HOM e confere o destino em outro job. A recuperação e sua leitura independente usam somente HOM. Todos os jobs que obtêm OIDC compartilham o grupo do destino. A passagem de “planejado” a “instalado” acompanha os três entrypoints e o vínculo de suas funções na matriz após a releitura da trust e da inline da role HOM pela pipeline (D57, #41).

**Limite — o atestado não é barreira IAM (decisão do owner, 2026-11-08).** A trust da role operator/pipeline **preserva** o wildcard `refs/heads/*`; a restrição do subject da trust por branch foi **cancelada** e **nenhuma mudança de IAM** é feita. O atestado tem de caber nas regras existentes e **não inventa** um requisito de proteção de branch ou de trust. Honestamente, o que a garantia **não** cobre: com o wildcard preservado, qualquer branch/workflow com `id-token: write` pode assumir a **mesma** role e escrever em `v2/DEV/*` **por fora** do `promote-dev`; **o atestado não impede isso no nível do IAM**. O que o atestado garante é, no nível de aplicação: (a) uma escrita feita **fora** do emissor autorizado **não** é atestada como confiável (`emitter.result = UNAUTHORIZED`, `result = BLOCKED`); e (b) a identidade do emissor é verificada **antes da escrita** e de novo no fechamento quando a escrita é do `promote-dev`. A barreira IAM contra outros workflows na mesma role **não existe** e **não** é prometida por este mecanismo.

**Emenda de 2026-11-25 (D60 §7, #36 7151423243; #235): a base D-G1 e a opção A do lease.** A "garantia organizacional, não prova contra escritor externo" da concorrência acima **continua sendo exatamente isso**: a lease por destino com fencing (`cycle_destination_lease.py`) **não foi adotada** e não é camada adicional desta garantia. Para o DEV, e enquanto `max_active_units = 1`, o Owner aceitou temporariamente a opção A (§10.4, emenda de 2026-11-25): a garantia do atestado é a serialização entre escritores gerenciados, a leitura do destino, os títulos únicos e os registros create-once. O atestado **não** afirma fencing durável nem exclusão contra escritor externo, e a frase do campo `concurrency` não muda. A reavaliação é obrigatória antes de ampliar a concorrência ou de permitir caminhos de escrita simultâneos, e a pendência residual (lease durável com fencing) fica rastreável na #235.

### 10.7 Aprovação automática por política previamente autorizada (futuro — não no caminho da J2)

**Marcado como futuro.** Para a J2 **atual**, o `ApprovalRecord` **não** muda: a aprovação create-once `r42346308351-a1` é reutilizada como está (mecanismo A, assinada pelo owner). Esta subseção **especifica**, sem implementar o fluxo hospedado agora, a possibilidade futura de **aprovação automática por política previamente autorizada**:
- a pipeline seria identificada como **responsável pelo ato automatizado** (`actor_type = "pipeline"`), **nunca** se passando por aprovação pessoal do owner;
- exigiria **alteração explícita do contrato** (uma emenda própria), com a política de aprovação previamente autorizada e versionada, e a mesma regra dura de autoria;
- preservaria **compatibilidade** com os `ApprovalRecord` e registros anteriores (um aprovador-pipeline é um novo tipo de ator, não uma reescrita do campo `approver` dos registros existentes);
- ficaria **fora do caminho da J2**: nada nesta subseção autoriza aprovação automática hoje.

**Emenda de 2026-11-20 (D20 e D51, #219): a aprovação por política no DEV está decidida e especificada.** O texto acima fica como registro do que valia para a J2. A alteração explícita do contrato que ele exigia é a CL-12 recorte DEV §3.1, com a política versionada no pacote e o comando `approve-by-policy`. O que vale a partir dela:
- o ato é da pipeline, por política, e **nunca** se passa por aprovação pessoal do owner: o campo `approver` do registro leva `policy:approval-DEV-1@<revisão do pacote>`, e não `login:actor_id`;
- o `ApprovalRecord` não muda de esquema, e os registros anteriores, de mecanismo A, continuam válidos e são lidos como estão. Não foi criado um campo `actor_type` no registro: o prefixo `policy:` do `approver` é o que distingue o ato automatizado;
- só o DEV. O HOM não ganha aprovação por política por esta emenda (D51: fatia própria da #219 e a #233);
- o mecanismo A do DEV continua disponível até a retirada decidida na D51 (P4 b), que é uma entrega própria, depois da primeira aprovação por política provada em run real;
- o item 1 do §10.3 e o atestado do §10.6 não mudam: o emissor do atestado continua o `promote-dev.yml`, e a aprovação que ele encontra pode ter sido gravada por qualquer das duas vias.

**Emenda de 2026-11-22 (D51 e D57, #233 Parte B): a aprovação por política no HOM está especificada; nenhuma execução HOM existe.** A alteração explícita do contrato é a CL-12 recorte DEV §3.2. O item "só o DEV" da emenda de 2026-11-20 fica como registro do que valia até aqui. O que vale a partir desta:
- **emissor.** O ato é da pipeline, por política, e nunca se passa por aprovação pessoal: o comando não recebe aprovador e não confere ator. A política é `approval-HOM-1`, dado versionado no pacote (`src/distroless_factory/lifecycle/approval_policy.py`). Ela pede todos os gates do DEV, julgados de novo, mais a aprovação do DEV por uma política que ela aceita (`approval-DEV-1`) e a prova de que a release foi promovida no DEV com os mesmos digests. A aprovação do DEV sozinha nunca basta;
- **forma do aprovador.** `policy:approval-HOM-1@<revisão>`: o texto `policy:`, o identificador da política, `@` e a revisão do pacote, com 40 hexadecimais minúsculos. A forma tem uma definição só no código, `approval_policy.policy_approver` (monta) e `approval_policy.parse_policy_approver` (lê); as duas vias, DEV e HOM, usam a mesma. Qualquer outro texto não é aprovador de política. A revisão é a do build pinado que aplicou a política, e o comando não grava com build não pinado;
- **registro.** O mesmo `ApprovalRecord` de esquema 1, sem campo novo, na chave `v2/HOM/approvals/<repository_id>-<owner_id>/<release_id>.json` do bucket de registros do HOM, create-once e relido. `environment` é `HOM`. `release` é a referência da release de origem: os mesmos ids de produtor e o mesmo `release_id` do registro original do DEV;
- **quando.** Antes da cópia para o HOM. Nesse instante o HOM não tem registro nem imagem da release. Por isso o Release julgado é o registro original do DEV, e TRUST e SCAN são conferidos por digest no registry do DEV;
- **identidades (D57).** Uma role por conta. As leituras do DEV usam a role do DEV. A leitura da aprovação que já exista no HOM, os checks do destino e a escrita usam a role do HOM. O comando compõe os dois ambientes, um depois do outro, cada um com o próprio preflight (§5), e nenhuma composição serve o outro ambiente;
- **o que a promoção HOM confere no registro antes de copiar.** CL-12 recorte DEV §3.2, "O registro e o que a promoção confere";
- **o que não existe.** Workflow de aprovação HOM, coletor do documento de evidências do HOM, role e recursos do HOM, e a composição do HOM: o `compose` não tem backend de registry para o HOM (CL-13 §1.3) e recusa a invocação antes de qualquer sessão. A política de promoção do HOM (`policies/promotion/HOM.json`) segue desligada. Com ela desligada, o comando recusa sem compor o destino e sem escrever;
- o item 1 do §10.3 e o atestado do §10.6 seguem como estão; ver as emendas de 2026-11-22 nesses dois parágrafos.

**Emenda de 2026-11-23 (D51 P4 b e D56; #219, fatia 1b-2): o mecanismo A do DEV foi retirado.** A retirada que a emenda de 2026-11-20 anunciava aconteceu, depois da primeira aprovação por política provada em run real (#219). Os dois itens daquela emenda sobre o mecanismo A ("continua disponível até a retirada" e "pode ter sido gravada por qualquer das duas vias") ficam como registro do que valia até aqui. O que vale a partir desta:
- no DEV, a aprovação é gravada só por política: o `approve-policy-dev.yml`, com o comando `approve-by-policy`. Não existem mais o `approve-dev.yml` nem o subcomando `approve`, e nenhum comando da CLI recebe um aprovador digitado. Com isso deixa de existir a via em que a credencial de escrita do DEV gravava um aprovador digitado com a forma de política;
- os registros gravados pelo mecanismo A (`approver` na forma `login:actor_id`) continuam válidos e são lidos como estão. O plano, a promoção e a leitura independente não leem o aprovador; a aprovação HOM por política recusa uma aprovação do DEV que não seja de política aceita (`registros-release-cl-12-recorte-dev.md` §3.2);
- as variáveis de repositório `FACTORY_V2_OWNER_ACTOR_ID` e `FACTORY_V2_OWNER_LOGIN` deixam de ser lidas por qualquer workflow; apagá-las é do owner;
- o item 1 do §10.3 e o atestado do §10.6 seguem como estão; ver a emenda de 2026-11-23 no §10.6.

## 11. Testes

A suíte `tests/` nunca acessa rede nem AWS (acordo §8). Os testes de driver usam as técnicas offline das pesquisas: respostas programadas no evento `before-send`, com o envio real desligado, e `botocore.stub.Stubber` só para a forma dos parâmetros, porque ele contorna o `before-send` (pesquisa infra `STB-01`, `STB-07`). O ambiente é isolado, sem ler arquivos nem credenciais reais. Os testes que precisam do botocore seguem a regra da CL-11 para o extra `aws` (0 skips).

### 11.1 CO-07 (Kiro)

| Módulo | Cobre |
| --- | --- |
| `tests/unit/test_composition.py` | exemplo do §3.4 válido no 3.12 e no 3.15; os seis `policy_deny_sids` literais do exemplo/fixture conferem com o fixture de política de registros da CL-10 e fazem o julgamento por Sid/Effect passar; outro prefixo DEV, mesmo lexicalmente válido, é recusado antes de qualquer cliente ou porta; cada forma inválida do §3.1 e do §3.2, com o caminho na mensagem (UTF-8 inválido, BOM, TOML inválido, chave e tabela repetidas, tamanho, booleano no lugar de inteiro, data-hora local, chave a mais, chave ausente, perfil `default` em qualquer caixa); restrições do §3.3; a tabela fixa (O-12): conta ou região de outro ambiente recusada com o caminho; `policies_dir` relativo resolvido para caminho absoluto a partir do diretório do arquivo de configuração, com outro diretório corrente, antes do `PolicyDirectory`; a ordem do §4.2: nenhuma chamada STS quando os passos 1 a 5 recusam, e nenhum módulo de `drivers` importado quando os passos 1 a 4 recusam; `boto3`, `botocore` e `urllib3` fora de `sys.modules` depois de importar `cli` e `composition` num interpretador novo; a recusa padrão nomeando CL-12, CL-13 e CL-14 na entrega CO-07, sem carregar `boto3` (depois da CO-08, somente essa asserção passa a esperar CL-12 e CL-14, por delegação da CL-13 §13.1); o preflight com `aws` falso, que recebe perfil e região em `open_session`, cada linha do §5.2, e o conteúdo de `PreflightRefused`; o `MISMATCH` também com um cliente STS real sob `Stubber`, cuja resposta traz outra role; `ProfileNotConfigured` vira saída 2; nenhuma credencial do dublê aparece no relatório; e uma composição real de ponta a ponta: `aws` falso cujo `records_transport` é `ModelTransport(FakeBucket(page_size=1))`, backends injetados com os fakes dos casos de uso, as políticas do `policies/` do repositório (CL-08), `FixedClock`, rodando `plan` por `main(argv, compose=functools.partial(compose, aws=…, backends=…))`, com releases do produtor aceito pela CL-08 |
| `tests/unit/drivers/test_sts.py` | endpoint `https://sts.us-east-1.amazonaws.com`, tentativas `{'mode': 'standard', 'total_max_attempts': 1}`, tempos de 10 s e 30 s e endpoint configurado ignorado (V-07, V-08); outro endpoint resolvido é recusado sem envio; exatamente um envio de `GetCallerIdentity` por chamada; a fixação completa da sessão do §4.4 (V-17 e V-20), incluindo a região recebida, default `Config`, flags e timeouts dos clientes STS externo e interno: com um perfil que assume role, num arquivo de configuração do próprio teste com as chaves de exemplo da documentação, `AssumeRole` e `GetCallerIdentity` vão ao endpoint regional com uma tentativa cada, mesmo com região/endpoint/retries hostis no perfil e `AWS_ENDPOINT_URL_STS`, `AWS_STS_REGIONAL_ENDPOINTS=legacy`, `AWS_MAX_ATTEMPTS=9`, FIPS/dual-stack habilitados e modo adaptive no ambiente, e uma `AssumeRole` com `Throttling` propaga como `ClientError` de `AssumeRole`, sem segunda tentativa (respostas programadas num `before-send` registrado na sessão do botocore, porque o `Stubber` não alcança o cliente interno do provedor); `ClientError` de `GetCallerIdentity` vira `StorageError(status, code, message)`, e o de outra operação propaga; timeouts e falhas de conexão depois do envio viram `ResponseLost`, e antes dele propagam; corpo estruturalmente malformado vira `ResponseLost` depois do marcador `before-parse`, e `AttributeError`, `TypeError` ou `ValueError` antes dele propagam; `ProfileNotFound` vira `ProfileNotConfigured`; com `Stubber`, a requisição não tem parâmetros; acrescentar o caso de perfil web identity da operator, com token fictício criado em `TemporaryDirectory`, um `AssumeRoleWithWebIdentity` e um `GetCallerIdentity` interceptados, sem envio real, ambos com endpoint regional/10 s/30 s/uma tentativa sob ambiente hostil; erro do provedor com `operation_name=AssumeRoleWithWebIdentity` propaga sem ser convertido no erro da chamada de preflight; um `Throttling` do provedor não é repetido. O teste não requer token real nem workflow |
| `tests/unit/drivers/test_s3_bucket_configuration.py` | as duas chamadas com `Bucket` e `ExpectedBucketOwner`; cliente exclusivo de `new_s3_client` com os quatro mecanismos da CL-11 e a lista de duas operações: outra operação, outro host e segundo envio recusados pela guarda, sem envio; construtor que recusa cliente de outra região ou com endpoint diferente de `https://s3.<region>.amazonaws.com`; um envio; 301 sem redirecionamento seguido; `ClientError` da operação vira `StorageError(status, code, message)`; timeouts depois do envio viram `ResponseLost`; corpo malformado depois do marcador `before-parse` vira `ResponseLost`; outras exceções propagam |
| `tests/unit/adapters/test_destination.py` | cada linha do §6.4 com transporte roteirizado; `gates_passed` para toda combinação de resultados, inclusive nenhum check |
| `tests/unit/test_cli_operations.py` | §7.2: cada uso inválido com saída 2, saída padrão vazia e nenhuma chamada a `compose`; cada linha do §8.2 ao §8.5 com composições injetadas sobre `usecase_fakes`; as fixtures do §11.2 byte a byte; saída padrão com exatamente um documento JSON; resumo na saída de erro; defeito com 70 e traceback; nenhuma chamada de porta além das dos casos de uso, e `accepted_producers` uma vez com `--release`; os testes de `units` continuam intocados e verdes |
| `tests/unit/test_verifier_report.py` | §9.8 e §9.9: com a barreira aceitando, o decorador devolve o mesmo objeto de tupla, na mesma ordem, ou relança a mesma exceção que o `verify` do backend devolve ou levanta; cada `result` (`PASSED`, `FAILED`, `INDETERMINATE`, `ACCESS_DENIED`, `STOPPED`, `DEFECT`); `channel` `NOT_PROVIDED` com evidência `null` e só as conferências da chamada e dos gates; várias imagens e a mesma imagem em tentativas diferentes, com `sequence`; imagem não chamada sem registro; cada conferência C-1 a C-7 com o caso que a viola, na primeira, numa intermediária e na última chamada, recusada pela barreira antes de o caso de uso receber os gates: saída 70, `REFUSED`, `execution` `null`, a chamada recusada como `DEFECT` com `gates` `[]` e nenhuma escrita no arranjo; na última chamada, evidência ausente, trocada (de outra imagem, ou com uma entrada já conferida alterada) e incoerente; leitura do canal que levanta; plano não entregue ao decorador; as seis contraprovas do §11.5; canal ausente (§9.9, item 7): `promote` sobre a tabela padrão com um verificador sem `verification_evidence`, colocado nela pelo teste, termina no passo 8 com saída 2, `CONFIGURATION`, `verifier` `null` e nenhuma chamada de porta, e o mesmo verificador injetado por `backends=` dá `NOT_PROVIDED`; `verifier` `null` em `plan`, em `reconcile` e na saída 2 antes da composição; nenhuma credencial, caminho local, URL de registro ou saída bruta no relatório |
| `tests/unit/composition_fakes.py` | utilitário: `stand_in(ports, *, configuration=…, preflight=…, checks=…, policies=…, config_sha256=…, verifier_evidence=None)` envolve o verificador com o `VerifierCallLog` e devolve um `compose` para `main(argv, compose=...)` e registra cada `Invocation`; constantes de configuração DEV, preflight `MATCH` e checks `PASSED`, `FAILED` e `NOT_CONCLUDED`; uma variante que levanta `ConfigurationError` ou `PreflightRefused`. A M2-02 o usa |

### 11.2 Fixtures de relatório (`tests/fixtures/cli/`)

Bytes exatos, gerados uma vez e revisados, nunca regenerados por variável de ambiente; relógios, identidade e digests fixos. Com `schema_version` 2 (§9.10), as 12 fixtures originais passam a ter a chave `verifier` (`null` ou objeto, conforme o §9.8), e há três fixtures novas, num total de 15. Valores de versão e de base de vulnerabilidades são sintéticos. A emenda de 2026-11-11 acrescenta uma fixture de `schema_version` 3, a última da tabela, num total de 16; as 15 anteriores não mudam um byte.

| Arquivo | Cenário | Saída |
| --- | --- | --- |
| `plan-executable.json` | `plan`, release `(GO, PY)` dos fakes, checks `PASSED` | 0 |
| `plan-blocked.json` | `plan --release` de uma release inexistente | 1 |
| `promote-concluded.json` | todas `PROMOTED` | 0 |
| `promote-local-failure.json` | `TRUST` reprovado em `python3-14` | 1 |
| `promote-gates-failed.json` | `records-bucket-versioning` `FAILED`: todas `REFUSED` | 1 |
| `promote-gates-not-concluded.json` | `ResponseLost` no versionamento: `INVALID_CONTEXT` | 3 |
| `promote-port-error.json` | read-back indeterminado nas 3 tentativas | 3 |
| `reconcile-inspect.json` | `inspect` depois do cenário anterior: `INCOMPLETE` | 3 |
| `reconcile-repair-wrote.json` | `repair` que grava o evento ausente | 3 |
| `preflight-mismatch.json` | outra role no ARN observado | 2 |
| `configuration-error.json` | chave desconhecida | 2 |
| `defect.json` | uma porta que levanta `TypeError` | 70 |
| `promote-verifier-evidence.json` | várias imagens, uma `PASSED` e uma `FAILED`, com evidência `PROVIDED` | 1 |
| `promote-verifier-indeterminate.json` | a segunda chamada levanta `Indeterminate`; a terceira imagem não é chamada | 3 |
| `promote-verifier-refused.json` | evidência incoerente (C-6) na segunda chamada, recusada pela barreira antes de o caso de uso receber os gates: `channel` `REFUSED`, `execution` `null`, nenhuma escrita | 70 |
| `reconcile-inspect-receipts.json` | `reconcile --receipts` (`schema_version` 3) depois de um `promote` em que `go1-26` falhou no read-back e a tentativa terminou: `go1-26` `FAILED` com recibo `READ` e `record_sha256`; `python3-14` `NOT_STARTED` com recibo `ABSENT` | 1 |

### 11.3 M2-02 (Kiro): a demonstração DEV offline pela CLI

Módulo `tests/contracts/test_dev_isolation_cli.py`, que importa o arranjo e as injeções de `tests/contracts/test_dev_isolation_acceptance.py` e o `stand_in` da CO-07:
- D-01 a D-14 por `main(argv, compose=stand_in(run.ports, …))` sobre o arranjo S3 da KI-06 e, onde a KI-06 compara, também sobre os fakes; D-04 com um check `FAILED`;
- a injeção é armada antes da invocação. Nenhuma das injeções de D-01 a D-14 afeta as leituras do plano: todas dependem de escrita, de `written()` ou de `verify`, que o plano não faz (conferido no protótipo, V-16);
- códigos de saída do §8.6;
- o relatório tem as unidades, fases, recibos, classes, vereditos, `repaired` e `unconfirmed` que a KI-06 espera; `record_sha256` de cada recibo é igual ao SHA-256 do objeto gravado no `FakeBucket`, lido pelas operações públicas do modelo;
- o registro de chamadas de porta da invocação é igual ao das chamadas diretas `plan_promotion` e `execute_promotion` (ou `reconcile_operation`) da KI-06 no mesmo arranjo;
- `inspect` deixa a listagem do bucket igual;
- o mesmo cenário duas vezes dá os mesmos bytes na saída padrão.

O Kiro acrescenta a [`aceite-demonstracao-dev.md`](aceite-demonstracao-dev.md) uma seção com a coluna "pela CLI" (código de saída e conferências do relatório) e fecha a linha "Executor e CLI" do §9 daquele documento.

### 11.4 O que os testes não provam

STS, S3 e ECR reais; IAM; a política real do bucket; o redirecionamento real; a exclusão de escritores (G1); os backends da CL-12, da CL-13 e da CL-14. Isso fica para KI-08, KI-10, M3-06 e M3-12.

### 11.5 Contraprovas da seção `verifier`

Obrigações do `tests/unit/test_verifier_report.py` (§11.1), com canal `PROVIDED` salvo indicação. "Recusada" quer dizer: pela barreira do §9.9, com saída 70, `channel` `REFUSED`, `execution` `null` e nenhuma escrita.

| # | Caso | Esperado | Decidem |
| --- | --- | --- | --- |
| 1 | ferramenta ausente com pino conhecido: o backend levanta `Indeterminate` com causa `TOOL_ABSENT`, e `cosign` é `{"source": "NOT_DETERMINED", "pinned": "2.4.1", "executed": null}` | aceita: `result` `INDETERMINATE`, pino preservado, `executed` `null`; o caso de uso encerra com `PORT_ERROR`, saída 3, sem chamada posterior; nunca `REFUSED` | §9.8 (`cosign` e `trivy`, `cause`); C-6 (c) e (d) |
| 2 | cobertura parcial: só `TRUST`; só `SCAN`; tupla vazia; `TRUST` ou `SCAN` repetido; três elementos; os resultados de duas imagens numa chamada e tupla vazia na seguinte | recusada na primeira chamada defeituosa, nunca `PASSED` nem `FAILED`; o mesmo com `NOT_PROVIDED` | §9.8 (derivação do `result`); C-7 e C-4 |
| 3 | vetor misto: `TRUST` `PASSED` e `SCAN` `FAILED` | com `cosign` `RUNNING_TOOL` e `executed` igual a `pinned`: aceita, `result` `FAILED`; com `cosign` `NOT_DETERMINED`, ou lido e divergente: recusada | §9.8 (derivação do `result`); C-6 (a) e (d) |
| 4 | base inteiramente `NOT_DETERMINED` | com `SCAN` `FAILED`, ou em `INDETERMINATE` com `DB_UNIDENTIFIED`: aceita, com `version`, `updated_at`, `downloaded_at` e `digest` `null`; com `SCAN` `PASSED`: recusada; `NOT_DETERMINED` com `version` preenchida: recusada | §9.8 (`vulnerability_db`); C-6 (b) e (e) |
| 5 | ausência confirmada da imagem (CL-14 §2.4): `TRUST` e `SCAN` `FAILED`, com o detalhe de que nenhuma verificação rodou; ferramentas `NOT_DETERMINED` com pino conhecido e base `NOT_DETERMINED` | aceita, `result` `FAILED`; a unidade é recusada na fase de gates; nenhuma regra exige ferramenta executada. Dois `FAILED` com versões lidas e divergentes são recusados; a CL-14 §4.2, item 4, manda `Indeterminate` com `TOOL_VERSION_DIFFERS`, que é aceito. A precedência entre ausência e divergência é do backend | §9.8; C-7; C-6 (a), (b) e (d) |
| 6 | ordem: `(SCAN, TRUST)` e `(TRUST, SCAN)` | as duas aceitas; o caso de uso recebe o mesmo objeto de tupla, e o relatório lista a ordem devolvida | §9.8 (`gates`); §9.9, itens 1 e 8; C-7 |
| 7 | base com só um dos dois lidos: `RUNNING_TOOL` com `version` preenchida e `updated_at` `null`; `NOT_DETERMINED` com `updated_at` preenchido e `version` `null` | com `SCAN` `PASSED`: as duas recusadas; com `SCAN` `FAILED`, ou em `INDETERMINATE` com `DB_UNIDENTIFIED`: as duas aceitas, com o valor lido preservado e o outro `null` | §9.8 (`vulnerability_db`); C-6 (b), (c) e (e) |

Formas de ausência cobertas: o canal (§9.9, item 7, saída 2), a evidência de uma chamada (C-1), o plano entregue ao decorador (C-3), um gate (C-7, linha 2), a ferramenta (linha 1), a base inteira (linha 4), a versão ou o `updated_at` da base (linha 7) e a imagem (linha 5).

## 12. Arquivos (lista exata)

### 12.1 CO-07 (Kiro)

**Emenda da seção `verifier` (P-2, forma 1).** Para a fatia 2, valem os acréscimos abaixo; em caso de divergência com o Resumo normativo, com o cabeçalho ou com o §14, vale este §12.1.

- **Novos adicionais:** `src/distroless_factory/adapters/verifier_report.py`; `tests/unit/test_verifier_report.py`; as três fixtures novas do §11.2 em `tests/fixtures/cli/` (15 ao todo).
- **Alterados adicionais:** as 12 fixtures originais (versão 2 e chave `verifier`); `tests/unit/composition_fakes.py` (§11.1).
- **Fora desta CL e da CO-07:** a mudança do leitor de saúde da KI-34 para aceitar `schema_version` 2 (§9.10).

- **Novos:** `src/distroless_factory/composition.py`; `src/distroless_factory/adapters/destination.py`; `src/distroless_factory/drivers/sts.py`; `src/distroless_factory/drivers/s3_configuration.py`; `tests/unit/test_composition.py`; `tests/unit/test_cli_operations.py`; `tests/unit/composition_fakes.py`; `tests/unit/adapters/test_destination.py`; `tests/unit/drivers/test_sts.py`; `tests/unit/drivers/test_s3_bucket_configuration.py`; `tests/fixtures/config/dev.toml`; os 12 arquivos do §11.2 em `tests/fixtures/cli/`.
- **Alterado, por delegação do integrador:** `src/distroless_factory/cli.py`; a criação de `src/distroless_factory/composition.py` listada acima tem a mesma delegação, somente nos limites desta CL. Nenhum arquivo de `tests/architecture/**` (§2.3).
- **Pré-requisitos da base, do integrador:** o commit que publica este contrato, filho de `30235dd` (com `drivers/__init__.py`, `tests/unit/drivers/__init__.py`, a regra de fronteira do §2.3, o extra `aws` com `urllib3` e os `policies/**` da CL-08); depois, integradas nesta ordem (decisão E), a CO-06 (CL-10, com a fundação e a especificação da role operator/pipeline externa manual, e CL-11, com `client_config`, `new_s3_client`, `S3CallGuard`, `S3CallScope` e `TransportDefect`) e a CO-05 (CL-08, com o provedor por arquivo, o `PolicyDirectory`, a `provenance` e os relógios) (§4.2, §4.3).
- **Intocados:** `lifecycle/**`, `catalog/**`, `adapters/s3_receipts.py`, `adapters/s3_states.py`, os codecs e `json_records.py`, os drivers da CL-08 e da CL-11, `pyproject.toml` (o extra `aws` foi publicado pelo integrador, §2.3), `policies/**`, `tests/architecture/**`, `README.md`, `__init__.py`, `__main__.py`, `tests/unit/test_cli.py`, `tests/unit/lifecycle/usecase_fakes.py`, `tests/unit/adapters/model_transport.py` e `scripted_transport.py`, `tests/reference_s3/**`, `tests/contracts/**` e `docs/**`.

### 12.2 M2-02 (Kiro)

- **Base:** o SHA do integrador com a CO-07 integrada; na fila do Kiro, a M2-02 vem depois do KI-08 e antes do KI-10 (decisão E).
- **Novo:** `tests/contracts/test_dev_isolation_cli.py`.
- **Alterado:** `docs/engineering/aceite-demonstracao-dev.md` (nova seção).
- **Intocados:** todo o resto, inclusive `tests/contracts/test_dev_isolation_acceptance.py`, que só é importado.

### 12.3 Integrador, depois da integração

`README.md` (comandos operacionais); acordo §2 (`composition.py` passa a arquivo central; encerra-se a delegação de criação da CO-07); quadro (CO-07, M2-02); roadmap (M1-09, M2-01, M2-02, M2-09, M2-11 e M3-10).

**Decisão operacional posterior às sondas históricas.** O owner escolheu e provisionou a operator GitHub OIDC, renomeou-a para `factory-distroless-pipeline-role` e confirmou o padrão `repo:alric-corp@178685987/alric-containers-image-base-v2@1424800881:ref:refs/heads/*`. Isso atualiza a configuração/fixtures acima, não reclassifica V-17/V-20 como prova de uma autenticação OIDC hospedada. O cenário web identity é requisito do teste futuro; nenhuma chamada real é alegada nesta consolidação.

## 13. Fatos externos e verificações

Fatos usados aqui que vêm de fora do repositório. As verificações `V-` foram feitas nesta redação, offline, com `env -i`, `HOME` e arquivos AWS apontados para o diretório de rascunho ou `/dev/null`, credenciais de exemplo e envio de rede substituído por recusa; nenhuma credencial real foi lida. Scripts e saídas em `_out/claude/aws2-2026-10-23/draft-cl09/` (`probes/`, `proto/`), com SHA-256 em `manifest-sha256.txt`; as `V-17` a `V-19` vêm da revisão, nas mesmas condições, em `_out/claude/aws2-2026-10-23/review-cl09/` (`probes/`, `out/`, `boundary-sim/`), com SHA-256 em `manifest-sha256.txt`.

| ID | Fato | Fonte | Estado |
| --- | --- | --- | --- |
| V-01 | o `tomllib` analisa TOML 1.0.0 no 3.12 e TOML 1.1.0 no 3.15 ("Changed in version 3.15: Added TOML 1.1.0 support"); no 3.15 são aceitos tabela inline em várias linhas, vírgula final, `\e`, `\xHH` e hora sem segundos, recusados no 3.12 | https://docs.python.org/3.12/library/tomllib.html; https://docs.python.org/3.15/library/tomllib.html; `probes/toml-3.12.json`, `probes/toml-3.15.json`; https://raw.githubusercontent.com/toml-lang/toml/main/CHANGELOG.md (1.1.0: só relaxamentos e esclarecimentos; nenhum muda o sentido de um documento 1.0.0 válido) | VERIFIED |
| V-02 | `tomllib.load` exige arquivo binário (`TypeError` com texto); `TOMLDecodeError` é subclasse de `ValueError` | as mesmas páginas; probe | VERIFIED |
| V-03 | UTF-8 inválido escapa como `UnicodeDecodeError`; BOM, chave repetida e tabela repetida são `TOMLDecodeError`; `true` é lido como `True`; data-hora com deslocamento tem `tzinfo`, e a local não | probe nas duas versões | VERIFIED |
| V-04 | com perfil explícito, o botocore remove o provedor de credenciais do ambiente | `botocore/credentials.py:95` e `:154-170`; `boto3/session.py:81-82`; `botocore/session.py:357-386` (botocore e boto3 1.43.114) | VERIFIED |
| V-05 | `Session(profile_name=…)` com perfil inexistente levanta `ProfileNotFound` na construção; `available_profiles` lista os perfis | `probes/profile-probe.json`; `boto3/session.py:106` e `:137-141`; `botocore/session.py:413-424`; `botocore/exceptions.py:299` | VERIFIED |
| V-06 | `GetCallerIdentity`: nenhuma permissão é exigida, e a operação responde mesmo sob negação explícita; sem parâmetros; resposta `Account`, `Arn` e `UserId`; o exemplo de role assumida é `arn:aws:sts::123456789012:assumed-role/my-role-name/my-role-session-name` | https://docs.aws.amazon.com/STS/latest/APIReference/API_GetCallerIdentity.html; modelo STS do botocore 1.43.114; `probes/aws-model-probe.json`; pesquisa infra `IAM-06` | VERIFIED |
| V-07 | com a configuração fixada, o cliente STS de us-east-1 resolve `https://sts.us-east-1.amazonaws.com` (padrão `regional`, `botocore/configprovider.py:165-170`); `AWS_STS_REGIONAL_ENDPOINTS=legacy` leva ao endpoint global; `AWS_ENDPOINT_URL_STS` redireciona o cliente, salvo com `ignore_configured_endpoint_urls=True` | `probes/sts-regional-probe.jsonl`, `probes/endpoint-override-probe.json` | VERIFIED |
| V-08 | `client.meta.config.retries` fica `{'mode': 'standard', 'total_max_attempts': 1}`; uma `GetCallerIdentity` com resposta programada envia um único `POST` | `probes/aws-model-probe.json` | VERIFIED |
| V-09 | `GetBucketVersioning`: `Bucket` obrigatório e `ExpectedBucketOwner`; `Status` `Enabled` ou `Suspended`, e ausente quando o versionamento nunca foi habilitado; é preciso ser o dono do bucket; dono divergente dá 403 | https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetBucketVersioning.html; modelo S3 do botocore 1.43.114 | VERIFIED |
| V-10 | `GetBucketPolicy`: exige `s3:GetBucketPolicy`, com 403 sem a permissão e 405 para identidade fora da conta dona; dono divergente dá 403; a resposta é o JSON da política (`Policy`, texto) | https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetBucketPolicy.html; modelo S3 | VERIFIED |
| V-11 | bucket sem política responde 404 `NoSuchBucketPolicy` | listas de erros S3 de terceiros que espelham a AWS (Zenko, NetApp StorageGRID) e artigo de suporte da HashiCorp; a página oficial de erros não renderizou | LIKELY; o desenho não depende do código, porque qualquer 404 é `FAILED` |
| V-12 | sintaxe dos ARNs: `arn:aws:iam::<conta>:role/<nome-com-caminho>` e `arn:aws:sts::<conta>:assumed-role/<nome-da-role>/<nome-da-sessão>` | https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_identifiers.html | VERIFIED. Que o caminho da role nunca apareça no ARN assumido é inferido da sintaxe (LIKELY) e irrelevante, porque `role_arn` não admite caminho |
| V-13 | `Sid` admite A-Z, a-z e 0-9 e é único numa política do IAM; outros serviços podem ter regras próprias | https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_sid.html | VERIFIED para o IAM; para política de bucket, UNVERIFIED, e o check confere a unicidade ele mesmo |
| V-14 | `github.run_id` e `GITHUB_RUN_ID` são únicos por execução do workflow no repositório e não mudam no re-run; `github.run_attempt` e `GITHUB_RUN_ATTEMPT` começam em 1 e crescem a cada re-run | https://docs.github.com/en/actions/reference/workflows-and-actions/contexts; https://docs.github.com/en/actions/reference/workflows-and-actions/variables | VERIFIED |
| V-15 | `ArgumentParser.error` termina com status 2; `KeyboardInterrupt` não tratado termina com 130 no 3.12 e no 3.15; `os.EX_SOFTWARE == 70` | https://docs.python.org/3.12/library/argparse.html; probes locais | VERIFIED |
| V-16 | o mapeamento do §8 sobre os casos de uso reais no arranjo da KI-06 dá a tabela do §8.6; o relatório do protótipo tem os mesmos bytes no 3.12 e no 3.15; `sha256(encode_receipt(r))` é igual ao SHA-256 do objeto gravado no modelo para os três recibos de D-01 | `proto/report_proto.py`, `proto/exit-codes-ki06.json`, `proto/sha_crosscheck.py`, sobre `git archive 1f0761d` | VERIFIED (offline, sobre o modelo; nada sobre S3 real) |
| V-17 | com um perfil que assume role, a primeira assinatura dispara a `AssumeRole` do provedor de credenciais por um cliente STS interno, criado pela sessão sem o `Config` da composição. Sem fixação na sessão, o preflight envia 2 requisições STS (4 com `Throttling` na `AssumeRole`, com o `Config` fixado no cliente da `GetCallerIdentity`), e `AWS_ENDPOINT_URL_STS` ou `AWS_STS_REGIONAL_ENDPOINTS=legacy` desviam a `AssumeRole`. Com as quatro variáveis do §4.4 fixadas na sessão do botocore, `AssumeRole` e `GetCallerIdentity` vão a `https://sts.us-east-1.amazonaws.com` com uma tentativa cada, mesmo com `AWS_MAX_ATTEMPTS=9`; a `AssumeRole` com `Throttling` propaga como `ClientError` de `AssumeRole`; `ProfileNotFound` continua na construção, e o provedor do ambiente continua fora | `botocore/credentials.py:84-177`, `:295-303` e `:860-950`; `botocore/session.py:188-196`, `:357-386` e `:413-424`; `botocore/utils.py:373-382`; `review-cl09/probes/assume_role_probe.py`, `assume_role_probe_pinned_session.py`, `pinned_session_profile_probe.py`; saídas `review-cl09/out/assume-role-*.json` e `pinned-session-profile.json` | VERIFIED (offline, respostas programadas, chaves de exemplo; nada sobre o STS real) |
| V-18 | sobre `30235dd`, os módulos mínimos da CO-07 (composição com importação tardia de `drivers`, `cli` com importação tardia da composição) passam nos 11 testes de fronteira sem mudança no arquivo; uma `cli` que importe `drivers` por importação tardia também passa; com a regra então proposta, que o integrador publicou como `test_only_the_composition_root_and_the_drivers_import_the_drivers` (§2.3), os 12 testes passam e essa `cli` falha (2 falhas). O diff da redação não se aplica sobre `30235dd` (`ENTRYPOINTS` já tem `composition`) | `review-cl09/boundary-sim/` (`base-30235dd` = `git archive 30235dd`; `apply_modules.py`; cópias `b30-plain`, `b30-bypass`, `b30-rule`, `b30-rule-bypass2`) | VERIFIED (offline, cópias de rascunho) |
| V-19 | a tabela do §8.3 desta versão é total e sem sobreposição sobre `Attempt` × `EndCause` (ou nenhuma) × multiconjuntos de 3 `UnitOutcome` (a da redação deixava 381 combinações sem linha, 136 delas com `Attempt` e causa coerentes); a regra do §8.4 é total sobre as 9 classes, as marcas de escrita e os dois modos; a tabela do §8.6 e os `record_sha256` do §9.7 (D-02) se reproduzem, iguais no 3.12 e no 3.15 | `review-cl09/probes/exit_codes_check.py`; saídas `review-cl09/out/exit-codes-*.json` (sobre `git archive 1f0761d`) | VERIFIED (offline, sobre o modelo) |
| V-20 | completar somente as quatro variáveis de V-17 deixa o STS interno com FIPS/dual-stack herdados e timeouts 60/60; a receita completa do §4.4 fixa endpoint regional, 10/30 e uma tentativa tanto na AssumeRole interna quanto na GetCallerIdentity. Sucesso envia uma de cada; throttling interno envia só uma AssumeRole e propaga seu ClientError | sonda delegada desta consolidação, Python 3.15.0, boto3/botocore 1.43.114, perfil e credenciais fictícios somente em memória, XML local e Endpoint._send totalmente interceptado; nenhuma rede ou arquivo | VERIFIED offline; não é prova de STS hospedado nem ampliação retroativa de V-17 |
| RT-01 a RT-05 (ECR) | tentativas padrão do botocore e o ajuste `total_max_attempts=1` com modo `standard` | pesquisa ECR, com `botocore/configprovider.py`, `args.py` e `retries/` | VERIFIED |
| NX-01, NX-02, NX-03, BC-01, RP-01 (ECR) | exceções de transporte e de credencial; formato de `ClientError`; respostas não validadas; tempos padrão | pesquisa ECR | VERIFIED |
| DR-01, DR-02, DR-04, IAM-01, Q-T4 (ECR) | `DescribeRepositories` com até 100 nomes numa requisição; campos de mutabilidade e exclusão; nomes válidos; ação IAM; conta e região vindas da configuração; prefixo DEV validado como `image-base-` e regra de repositório no helper `image_base_repositories` da CL-13 | pesquisa ECR | VERIFIED; o comportamento de uma lista com nomes ausentes segue UNVERIFIED (DR-01), por isso a CL-13 faz um `DescribeRepositories` por repositório (decisão B), e `RepositoryNotFoundException` é `FAILED` |
| infra `IAM-03`, `IAM-05`, `IAM-08` | nome de sessão (2 a 64 caracteres `[\w+=,.@-]`), sessão máxima de 3 600 s, nome de role (1 a 64) | `research-facts.txt` | VERIFIED |
| infra `RTY-03`, `RTY-06`, `RTY-09`, `RTY-10`, `RTY-11` | ajustes sensíveis ao ambiente; redirecionador do S3; `ClientError` alheio na renovação de credencial; guarda de um envio; veto ao redirecionamento | `research-facts.txt` | VERIFIED |
| infra `S3-06`, `SRV-01`, `SRV-07`, `S3-10`, `V2-03`, `PKG-02`, `STB-01`, `STB-07` | 15 minutos depois do versionamento; consistência; `ExpectedBucketOwner`; root e a política; ações dos gates; teste de fronteiras e importação tardia; técnicas de teste offline | `research-facts.txt`, `research-s3-facts.txt` | VERIFIED |
| — | as run ids do GitHub ficam acima do intervalo dos `op_id` locais recomendados em O-3 | nenhuma fonte; a ordem de grandeza observada em outros repositórios não é garantia | UNVERIFIED |

## 14. Aceite (gate único, na integração)

**Defeitos materiais** (comportamento observável contra este contrato; bloqueiam e voltam à CO-07 numa branch nova a partir da base de integração):
1. Arquivo fora do §12.1, inclusive qualquer mudança em `tests/architecture/**`, `pyproject.toml`, `ports.py`, `policies/**` ou nos `__init__.py`; dependência de runtime nova; `src` importando `tests`.
2. Qualquer mudança no comportamento ou nos códigos de `units`.
3. Rede antes do passo 6 do §4.2; mais de uma `GetCallerIdentity`, ou requisição STS com nova tentativa ou fora do endpoint regional (inclusive `AssumeRole`/`AssumeRoleWithWebIdentity` do provedor de credenciais, §4.4); porta construída antes do `MATCH`; ou `compose` padrão que não recuse o modo AWS nomeando os contratos dos backends ainda ausentes: CL-12/CL-13/CL-14 na entrega CO-07; CL-12/CL-14 depois da entrada registry da CO-08 (CL-13 §13.1); nenhum no `develop` `011df7c0`, em que os três têm padrão (§1; `composition.py:841-846`); ou, a partir desse `develop`, `compose` padrão (sem `backends` passado) que volte a recusar o modo AWS por falta de backend. Não é defeito o `None` passado em `backends` para um nome, a forma de ausência (1) do §1, que continua recusando no passo 4 (§4.2; `composition.py:841-849`), nem as formas (2) e (3) do §1: o canal ausente (§9.9, item 7) e as provas ausentes (§9.8).
4. Configuração aceita fora do §3.2 e do §3.3, ou recusada dentro deles; mensagem sem o caminho pontuado.
5. Preflight com resultado diferente do §5.2 em qualquer linha; perfil `default` aceito; credencial do ambiente usada com perfil explícito; endpoint STS não regional aceito.
6. Check do destino com resultado diferente do §6.4, inclusive 401 ou 403 que não seja `NOT_CONCLUDED`; leitura do bucket com mais de um envio, redirecionamento seguido, endpoint não regional aceito ou guarda que não use as peças da CL-11 (§4.3); tradução de erro diferente do §5.1 em `drivers/sts.py` ou `drivers/s3_configuration.py`; `promote` que não entrega o agregado ao caso de uso; reparo que roda sem `True`; checks em `inspect`.
7. Código de saída diferente do §8 em qualquer linha.
8. Relatório com campo a mais ou a menos que o §9; não determinismo; fixture que não confere byte a byte; saída padrão com algo além de um documento JSON; segredo ou `ResponseMetadata` no relatório; `record_sha256` diferente de `sha256(encode_receipt(...))`.
9. A CLI chamando portas fora do §7.4, ou chamando os casos de uso de outro jeito (por exemplo, executar um plano diferente do relatado, ou pular a execução de um plano `EXECUTABLE`).
10. Defeito que não termina em 70 com traceback.
11. Suíte completa fora do verde em 3.12 e 3.15, inclusive instalada fora da raiz, com 0 falhas e 0 skips (com o extra `aws`, pela regra da CL-11).
12. Revisão independente do Codex sem PASS no preflight (`drivers/sts.py`, julgamento da identidade) e nos gates (`adapters/destination.py`, `drivers/s3_configuration.py`): são operações sensíveis de identidade e S3 (acordo §1).

**Observações não bloqueantes** (backlog do roadmap §8, sem nova rodada): texto do resumo; nomes internos e docstrings; redação das mensagens, desde que tragam o caminho, o status e o código; testes adicionais; refatorações sem efeito observável.

**Aceite da M2-02:** D-01 a D-14 verdes pela CLI com os códigos do §8.6; `record_sha256` conferido contra os bytes gravados; registro de chamadas igual ao das chamadas diretas; determinismo; `inspect` sem escrita; 0 skips. Divergência entre a M2-02 e este contrato é defeito de um dos dois e volta ao integrador antes da integração.

**Relatório de entrega:** o do acordo §10, nas duas tarefas, com a lista de observações não bloqueantes do próprio autor.

## 15. Decisões

O-2, O-8 e O-12 estão decididas pelo integrador (decisões de alinhamento B e C de 2026-10-23); as demais seguem pendentes, com a recomendação.

| # | Decisão | Opções | Recomendação | Decide |
| --- | --- | --- | --- | --- |
| O-1 | Sentido de "invocação única por janela" | (a) uma invocação por vez, com as escritas listadas no registro, em sequência; (b) uma única escrita por janela, e cada reparo pede janela nova | (a): G1 exige ausência de concorrência, não de sequência; (b) pede três janelas para o fluxo de D-07 | owner |
| O-2 | Política do bucket ilegível (403) | (a) `FAILED`, falha fechada; (b) pular o check, como sugere "se legível" | **DECIDIDA** (integrador, 2026-10-23, decisão B): nem (a) nem (b). 401 e 403 em qualquer leitura de gate são `NOT_CONCLUDED` (`None`: N2, `INVALID_CONTEXT` antes de qualquer porta), nunca `FAILED`, e o check nunca é pulado; a policy inline externa especificada na CL-10 dá `s3:GetBucketVersioning` e `s3:GetBucketPolicy` à role de operação (decisões E e G7) | integrador, com o owner (decidida) |
| O-3 | Convenção do `op_id` local | (a) `op-promote-r<AAAAMMDDNN>-a1`, data da janela mais sequência de dois dígitos, declarado no registro e nunca reutilizado; (b) livre, só registrado | (a). Uma colisão futura com uma run id do GitHub termina em `OPERATION_REUSED`, que falha fechado (UNVERIFIED que nunca ocorra) | owner |
| O-4 | Um código só para "não concluído" | (a) 3 para tudo; (b) um código próprio para `CONFLICT` e `INVALID_RECORD` | (a) até a M4-01; hoje todo 3 vai para um humano | integrador |
| O-5 | Credencial indisponível no preflight | (a) 70, pela decisão de 2026-10-23, com o tipo da exceção no relatório; (b) 2, abrindo uma exceção à decisão só para o preflight | (a); `ProfileNotFound` já é 2, por ser fato de configuração (§4.4) | integrador |
| O-6 | Onde vive a configuração do operador | (a) arquivo local fora do repositório, com o digest no registro da janela; (b) arquivo versionado no repositório | (a): a janela muda a cada sessão; o exemplo fica nas fixtures | owner |
| O-7 | `--window` obrigatório também nas leituras | (a) opcional em `plan` e `inspect`; (b) obrigatório em todo comando no modo AWS | (a): a conferência protege as escritas; as leituras dos agentes continuam exigindo janela por regra organizacional | owner |
| O-8 | Alcance do check de repositórios | (a) os 16 repositórios; (b) só os membros da release, como na V1 | **DECIDIDA** (integrador, 2026-10-23, decisão B): (a), os 16 artefatos do catálogo (18 desde a decisão do owner de 2026-11-10), pelo `check_destination` da CL-13, com um `DescribeRepositories` por repositório, porque a lista mista não é documentada (DR-01) | integrador, com a CL-13 (decidida) |
| O-9 | Identidade de uma invocação de `reconcile` | (a) `op-promote-…` da própria execução, nunca o da operação reconciliada; (b) ação nova `reconcile`, mudança em `identity.py` | (a) agora; (b) só com outro motivo para mexer na identidade | integrador |
| O-10 | GO/NO_GO pelo `plan` ou por comando próprio | (a) `plan` roda os checks quando `EXECUTABLE`; (b) um comando `check` | (a): o `plan` mostra exatamente o que o `promote` veria, sem comando novo | integrador |
| O-11 | Sids esperados | (a) na configuração, revisados e com digest; (b) constantes no código | (a): o Terraform da CL-10 não é legível pela biblioteca padrão, e a configuração entra na procedência | integrador, com a CL-10 |
| O-12 | De onde vem o par (conta, região) de cada ambiente | (a) só do arquivo de configuração, conferido pelo preflight, pelos gates e pelo registro da janela (como estava); (b) também de uma tabela fixa e revisada em `composition.py` (DEV: 712107929769, us-east-1, decisão de 2026-10-23; HOM: 248908662184, sa-east-1, roadmap §3, item 2), com recusa da configuração que diverja | **DECIDIDA** (integrador, 2026-10-23, decisão C): (b), a tabela fixa (conta, região) por ambiente em `composition.py`, DEV `712107929769` e `us-east-1`, HOM `248908662184` e `sa-east-1`, com recusa da configuração que diverja (§3.2) | integrador, com o owner (decidida) |

## 16. Fora do escopo e destino

| Item | Destino |
| --- | --- |
| backends reais de `ReleaseRecords`, `ImageRegistry` (com o check `registry-repositories`) e `ArtifactVerifier`, que faltavam na entrega da CO-07 (no `develop` `011df7c0` os três já são o padrão da composição, §1; `composition.py:51-59` e `:841-846`) | CL-12, CL-13, CL-14 |
| composição, gates e admissão do HOM, inclusive leitura entre contas | M2-06, M3-13 |
| recovery e um comando `recover` | M2-07 |
| workflows: `op_id` do run, concurrency por destino, janela no Actions, atestação do `resume` (LC-41) | M4-01 |
| trava técnica, lease e fencing | G1 e ADR-0011 A.4, OPEN; M2-08 depois |
| revisão do Git em `--version` e no relatório | M4-11 |
| persistência dos relatórios (bucket, artifacts) e saúde | M4-01, M4-03 |
| comparação semântica da política do bucket | read-back da CL-10 (Kiro) |
| permissões IAM dos gates e da admissão em `v2/*` | role operator/pipeline externa, com uma policy inline da CL-10 e as decisões E e G7 (§6.1) |
| conformidade hospedada do S3 e do ECR | KI-08, KI-10 |
| retenção das build tags e dos registros | M4-10 |
| perda do relatório depois de uma porta que viola o tipo (a CLI dá 70) | B-OPEN-3 |
| README, acordo, quadro e roadmap | integrador, depois da integração (§12.3) |
