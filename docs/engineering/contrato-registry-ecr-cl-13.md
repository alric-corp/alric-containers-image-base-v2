# Contrato CL-13 — `ImageRegistry` sobre o ECR (subconjunto DEV)

| Informação | Valor |
| --- | --- |
| Data | 2026-10-23 |
| Estado | CONSOLIDADO OFFLINE para publicação pelo integrador; alinhado ao KI-07 entregue em `3eccc62`, sem integrá-lo ou declarar conformidade hospedada; CO-08 não iniciada |
| Base | `v2-00/claude-foundation` no commit que publica este contrato (filho de `30235dd`). V1 só como referência de código, em `87e59b4`, por objetos Git |
| Regras herdadas | [G2](contrato-evidencias-g2.md) §8.1, a CL-06: item 1 (transporte interno: uma requisição por chamada, sem tentativa, só `StorageError` ou `ResponseLost`), item 6 (as quatro formas, fallback `Indeterminate`, relato, classes A a D, defeito que propaga) e item 8 (ponte sobre a API pública do modelo, dublê roteirizado sem estado). [CL-07](contrato-adapters-s3-cl-07.md) §A.1 (exceções importadas, não duplicadas) e §A.5 (relato do estado da escrita). Decisões do integrador de 2026-10-23: nomes DEV, produtores aceitos, boto3 como extra `aws`, `drivers/` não pura, transporte injetado, SDK sem tentativas, tradução dos erros; e as decisões de alinhamento do integrador do mesmo dia (A a G), aplicadas nesta publicação. O que este documento não diz vale como lá |
| Responsáveis | contrato e docstrings de `ports.py` (§9), já publicadas: Claude, integrador. Adapter, driver e testes offline: Kiro (CO-08), com revisão independente do Codex (decisão C1 do owner de 2026-10-26: o Kiro Crew implementa e o Codex revisa; antes a implementação da CO-08 era do Codex). Alinhamento do modelo de referência: Kiro (KI-07). Conformidade hospedada: Kiro (KI-10), na janela do owner |
| Gate de aceite | um só, na integração (§13.5): defeito material bloqueia; observação editorial vai para o backlog do [roadmap](roadmap-v2.md) §8, sem nova rodada |
| Insumos, fora do Git | preparação do KI-07 sobre `9555323` (worktree `kiro-contracts`, `_out/kiro/ki07-preparation-9555323/matriz-ecr-ki07.md`, SHA-256 `1306c585a1d1d56458d76007afaa7de9671d26471e7ba067bf0d78566e8b0441`: E-01 a E-39, H-01 a H-17, 23 perguntas); pesquisa ECR verificada do integrador (`_out/claude/aws2-2026-10-23/research-ecr/`, fontes e SHA-256 em `sources-manifest.json`); sondagens offline deste contrato (`_out/claude/aws2-2026-10-23/draft-cl13/`, Anexo A, PB-01 a PB-05) e da revisão adversarial (`_out/claude/aws2-2026-10-23/review-cl13/`, PB-06, PB-07 e STS-01) |
| Emenda 2026-11-24 (HOM) | Seção **§15** nova e notas "superado por §15" no §1.3 e no §4.3, a partir da RD-06(b) e da RD-08(a) do Owner (#41, comentários 7122082119 e 7113629036) e dos pontos do Codex (7123062986, 7123063019). Só HOM e só texto: acrescenta, não apaga, não muda permissão nem cria recurso. O mecanismo da marca de retenção e da regra é da implementação |

Consolidação preparada pelo Codex na branch própria `v2-03/codex-aws-contract-alignment`, a pedido do owner durante a pausa do integrador, a partir dos rascunhos arquivados de 2026-10-23. Não modifica a branch do Claude nem inicia implementação. As pendências explícitas do owner continuam abertas; os dois trechos colados não transmitidos não são tratados como decisões. Referências à publicação pelo integrador descrevem o gate futuro, não uma integração já realizada.

## Resumo normativo

- **Entrega.** CO-08 (Kiro, com revisão do Codex; decisão C1 do owner de 2026-10-26): o adapter `EcrImageRegistry` da porta `ImageRegistry` em DEV (conta 712107929769, us-east-1, 18 repositórios `image-base-<artefato>`; 24 desde a D11, #211), com `read_stable`, `write_stable`, `check_destination` e um `copy_image` que levanta `NotImplementedError` sem chamar o transporte; o transporte interno `RegistryTransport`, o driver `Boto3EcrTransport`, as fábricas `client_config(region)` e `new_ecr_client(session, region)`, a entrada registry da composição por delegação depois da CO-07 e os testes offline. Depois, o KI-10 (Kiro) roda a conformidade hospedada mínima (§11).
- **Regras a conferir primeiro:**
  1. Uma requisição HTTP por chamada do transporte, nunca repetida: o cliente usa a `Config` do §3.4 (`total_max_attempts=1`, `mode='standard'`, 10 s e 30 s, `ignore_configured_endpoint_urls=True`), e o driver recusa na construção cliente de outro serviço, de outra região, com endpoint diferente de `https://api.ecr.<região>.amazonaws.com` ou sem `total_max_attempts=1` e `mode='standard'` (§3.4, §8).
  2. Nos métodos da porta, só o par `(400, ImageNotFoundException)` do `DescribeImages` por tag conclui ausência; 401 e 403 são `AccessDenied`; `RepositoryNotFoundException`, throttling, 5xx, resposta perdida e o que não tem linha própria são `Indeterminate` (§5, §7).
  3. `read_stable` exige exatamente uma entrada, com ecos, tags e digest conferidos (`fullmatch`); `ARCHIVED` ou `ACTIVATING` é `RecordIntegrityError` (§5.2, §5.5).
  4. `write_stable` lê o candidato por digest no próprio repositório, exige um tipo de índice, prova `sha256(bytes) == image.digest` e envia no `PutImage` o mesmo texto recebido, com `imageDigest`: no máximo 2 requisições e 1 `PutImage`, e nenhum `PutImage` depois de falha na conferência, na codificação ou na prova (§6).
  5. No driver, `ClientError` apenas da operação chamada vira `StorageError`; estrutura ilegível vira o `TransportDefect` compartilhado da CL-11. O conjunto `ResponseLost` da CL-11, incluindo `urllib3.exceptions.HTTPError`, só é traduzido depois do envio, e o corpo que o SDK não analisa só depois do marcador `before-parse`; credencial, validação de parâmetro e o resto propagam. Nunca `except BotoCoreError` nem `except Exception` (§3.4; decisões G3 e G4).
  6. A composição chama `check_destination` com os 24 artefatos do catálogo (18 até a D11, #211), um `DescribeRepositories` por repositório: repositório ausente ou mutabilidade, exclusão, nome, conta ou ARN divergentes reprovam (`False`); 401, 403, 5xx, resposta perdida, não interpretável ou sem linha própria não concluem (`None`) (§4.2).
  7. O adapter não importa `drivers`, boto3 nem botocore, não analisa JSON, só captura `StorageError`, `ResponseLost` e o `UnicodeEncodeError` local, e só levanta `ValueError` antes da primeira chamada ao transporte (§3.1, §7.4, §13.5).
  8. Nenhum teste resolve credencial real, usa perfil ou chega à rede (§10.7).
- **Arquivos (§13.1).** Novos: `src/distroless_factory/adapters/ecr_registry.py`, `src/distroless_factory/drivers/ecr.py`, `tests/unit/adapters/ecr_model_transport.py`, `tests/unit/adapters/test_registry_port_contract.py`, `tests/unit/adapters/test_ecr_registry.py`, `tests/unit/adapters/test_ecr_usecase.py` e `tests/unit/drivers/test_ecr_driver.py`. Alterados: `tests/unit/adapters/scripted_transport.py` e, por delegação após a CO-07, somente a entrada registry em `src/distroless_factory/composition.py` e a asserção de recusa padrão/testes associados em `tests/unit/test_composition.py` (§13.1). Nenhuma tarefa altera `tests/architecture/**`, `pyproject.toml`, `ports.py`, `policies/**` nem os `__init__.py`: o integrador já publicou as fronteiras por módulo, com `hashlib` em `adapters` e a concessão de `drivers.ecr`, o extra `aws` e as docstrings do §9. O KI-10 não altera `src/` nem `tests/` (§13.2).
- **Dependências (§13.4).** A CO-08 vem depois da CO-06, da CO-05 e da CO-07 na fila de implementação (implementação pelo Kiro desde a decisão C1 do owner de 2026-10-26, que não altera a ordem), e só com o KI-07 integrado, cumprindo R-M1 a R-M8; a dependência do extra `aws` (D8j) foi decidida pelo owner em 2026-10-26 ([#12 §10](https://github.com/alric-corp/alric-containers-image-base-v2/issues/12)). O KI-10 vem depois da CO-08, do apply da fundação (CL-10) e da janela autorizada pelo owner (§11.1).
- **Fora (§1.3).** `copy_image` e HOM; assinatura, attestations e scan (CL-14); build e publicação (D4, CL-15 e CL-12); IaC e IAM (CL-10, com a role única de pipeline externa manual e uma única policy inline); preflight e a combinação de `global_gates_passed` (CL-09); transporte S3 (CL-11).

**Objetivo.** O adapter real de `ImageRegistry` para a demonstração DEV (R2, M3-06): ler e mover `stable` no ECR DEV da V2, com read-back, sobre um transporte boto3 injetado. Com `S3TerminalReceipts` (CL-06) e `S3UnitStates` (CL-07), é a última porta de efeito da promoção DEV; `ArtifactVerifier` (CL-14) e `PolicyProvider` (CL-08) têm contratos próprios. Portas, modelos, regras e casos de uso não mudam; a única mudança em `ports.py` é de docstring, já publicada pelo integrador (§9).

## 1. Escopo

### 1.1 Dentro

| Item | Onde |
| --- | --- |
| `read_stable` e `write_stable` sobre a API do ECR, em DEV (conta 712107929769, us-east-1), nos 24 repositórios `image-base-<artefato>` | §5, §6 |
| a verificação de destino do ECR, que entra em `global_gates_passed` | §4.2 |
| o transporte interno (`RegistryTransport`) e o driver boto3 (`Boto3EcrTransport`) | §3 |
| a matriz de erros, as tentativas e a precisão das docstrings da porta | §7 a §9 |
| os testes offline e o mínimo da conformidade hospedada | §10, §11 |

### 1.2 `copy_image` em DEV

`EcrImageRegistry.copy_image(image, source, target)` levanta `NotImplementedError('copy_image is not available in the CL-13 ECR composition (DEV only); the HOM copy is a later extension')`, sem chamar o transporte e sem validar os argumentos.
- Nenhum caso de uso o chama em DEV: `execute_promotion` recusa HOM (`usecases.py` L445), e a fase `COPY` é só HOM (CL-05A §4, fase 1b).
- Um no-op silencioso faria uma futura fase `COPY` parecer concluída, e a idempotência da porta já é frágil para cópias parciais (E-27).
- Não é `PortError`, porque não houve resposta remota. Os casos de uso só capturam `PortError` e `ValueError` (`usecases.py` L461-464 e L572-574), então o erro propaga como defeito de composição, nunca como falha da AWS.
- O fake da aplicação continua registrando a chamada; a bateria comum não cobre `copy_image` (§10.3).

### 1.3 Fora, e para onde vai

| Tema | Destino |
| --- | --- |
| `copy_image`, o grafo de cópia e os referrers (Q-C1 a Q-C6; H-02, H-08 a H-10, H-14, H-16, H-17; E-24 a E-35) | extensão HOM desta CL, depois de M2-06, M3-13, CL-14 e D4 (§12) |
| assinatura, attestations, scan, quarentena e imagem ausente no `verify` (G5) | CL-14 (M1-07) |
| build, envio de camadas e índices, build tags e publicação | D4, CL-15 (M2-03, M2-04) e CL-12 (M2-05) |
| conta do STS, bucket de registros e a combinação de `global_gates_passed` | composição da CL-09; o bucket pela CL-11 |
| repositórios, lifecycle e criptografia na IaC; role única de pipeline externa por chamado ou CLI, com uma única policy inline, nenhuma managed policy e sem recurso Terraform; não há role de conformidade separada (2026-11-04) | CL-10 (M3-02), com as premissas do §4.3 e a decisão do owner de 2026-10-23; principals de trust e janelas dependem do owner |
| transporte S3; extra `aws`, capacidade `drivers/` e fronteiras | CL-11 (M1-08); os três últimos já publicados pelo integrador, e nenhuma tarefa os altera (§13.4) |
| HOM (conta 248908662184, sa-east-1) | extensão HOM: um segundo destino (§4.1) e `copy_image`; **retenção das imagens de HOM: §15 (emenda 2026-11-24)** |
| retenção de build tags e referrers | M4-10 (DEV). Para HOM: **§15**; o destino "M4-10" fica superado por §15 no que toca a HOM |
| espera antes do read-back ou releitura de divergência | caso de uso, só se o H-07 exigir (§8) |
| token de registro (`GetAuthorizationToken`) | não usado: as quatro operações não precisam dele (GAT-01); M3-11 para ferramentas OCI |

## 2. Convenções

- Cada fato externo tem um ID do Anexo A, com fonte e estado: **VERIFIED** (referência oficial, modelo do botocore ou sondagem offline reproduzível), **LIKELY** (inferência forte, sem texto que a afirme) ou **UNVERIFIED** (sem fonte; só a conformidade hospedada decide). Nada **UNVERIFIED** vira garantia: vira hipótese com caso no §11.
- E-xx, H-01 a H-17 e Q-xx são os da matriz do KI-07. H-30 a H-35 são hipóteses novas desta CL (§11.4); o modelo KI-07 já usa H-18 a H-29 com outros sentidos. Quando houver correspondência, ela é indicada explicitamente, sem renumerar o modelo.
- "Modelo L<n>" é a linha n da cópia descompactada do modelo ECR do botocore 1.43.114 (`research-ecr/model/service-2.raw.json`, de `botocore/data/ecr/2015-09-21/service-2.json.gz`); "botocore/<arquivo>:<linha>" é relativo a `/Library/Frameworks/Python.framework/Versions/3.15/lib/python3.15/site-packages/botocore/`.
- Toda conferência de padrão usa `re.fullmatch`, nunca `match` nem `search`: os padrões `RegistryId` e `RepositoryName` do modelo e o `model.DIGEST` não têm âncoras (modelo L4086-4089 e L4368-4373; `model.py` L29), e o construtor de `StableObservation` confere o digest com `fullmatch` (`model.py` L53-55).

## 3. Camadas, transporte e driver

### 3.1 Responsabilidades

| Camada | Onde | Faz | Nunca faz |
| --- | --- | --- | --- |
| Adapter `EcrImageRegistry` | `adapters/ecr_registry.py`, capacidade pura | mapeia o ambiente para (registry, região, transporte) e o artefato para o repositório; monta cada pedido; confere cada retorno do transporte de forma explícita e localizada; prova os bytes por SHA-256; traduz para as quatro formas da porta, com o relato do §7.5 | importar `drivers`, boto3 ou botocore; repetir uma operação; ler manifesto por tag; analisar ou reserializar JSON; capturar exceção de forma ampla |
| Transporte `RegistryTransport` | `Protocol` interno no mesmo módulo, não porta do lifecycle | uma operação da API do ECR por chamada, com resultado tipado (§3.2) | interpretar, filtrar, juntar páginas ou repetir; levantar outra exceção além de `StorageError` e `ResponseLost` |
| Driver `Boto3EcrTransport` | `drivers/ecr.py`, capacidade não pura `drivers`, com a concessão de `drivers.ecr` (§13.4) | implementa o transporte sobre um cliente boto3 injetado; confere o cliente na construção; copia a resposta para os tipos, sem coerção; traduz os erros do SDK (§3.4) | criar sessão ou cliente dentro de `Boto3EcrTransport`; ler ambiente, arquivo ou credencial; validar ou corrigir uma resposta; registrar log. As fábricas públicas do mesmo módulo recebem a sessão pronta (§3.4) |
| Composição (CL-09; entrada registry delegada à CO-08 depois da CO-07) | `composition.py`, somente a entrada registry (§13.1) | cria o cliente com a `Config` do §3.4, o driver, os destinos e o adapter; converte o `RepositoryCheck` do §4.2 no registro de check da CL-09, por papel, e o combina com as demais verificações em `global_gates_passed` (§14, I-8) | — |

### 3.2 Transporte interno

Assinaturas exatas. Os nomes dos tipos diferem de propósito dos tipos do modelo KI-07, porque a ponte usa os dois (CL-06, item 8); o integrador alinha se a entrega do KI-07 usar algum deles.

```python
INDEX_MEDIA_TYPES = (
    'application/vnd.oci.image.index.v1+json',
    'application/vnd.docker.distribution.manifest.list.v2+json',
)
ACCEPTED_MEDIA_TYPES = INDEX_MEDIA_TYPES + (
    'application/vnd.oci.image.manifest.v1+json',
    'application/vnd.docker.distribution.manifest.v2+json',
)
STABLE_TAG = 'stable'


@dataclass(frozen=True)
class DescribedImage:
    """One ImageDetail of a DescribeImages answer, copied as received; any field may be None."""

    registry_id: str | None
    repository: str | None
    digest: str | None
    tags: tuple[str, ...] | None
    status: str | None


@dataclass(frozen=True)
class ImageDescription:
    """One DescribeImages answer; ``entries`` is None when imageDetails was absent."""

    entries: tuple[DescribedImage, ...] | None
    next_token: str | None


@dataclass(frozen=True)
class FetchedManifest:
    """One Image of a BatchGetImage answer; ``manifest`` is the exact text received."""

    registry_id: str | None
    repository: str | None
    digest: str | None
    media_type: str | None
    manifest: str | None


@dataclass(frozen=True)
class FetchFailure:
    """One ImageFailure of a BatchGetImage answer; ``reason`` is diagnostic only."""

    digest: str | None
    tag: str | None
    code: str | None
    reason: str | None


@dataclass(frozen=True)
class ManifestFetch:
    """One BatchGetImage answer; a field is None when the answer lacked it."""

    images: tuple[FetchedManifest, ...] | None
    failures: tuple[FetchFailure, ...] | None


@dataclass(frozen=True)
class PutImageEcho:
    """The Image a PutImage answer echoes: diagnostic, never a confirmation."""

    registry_id: str | None
    repository: str | None
    digest: str | None
    tag: str | None


@dataclass(frozen=True)
class DescribedRepository:
    """One Repository of a DescribeRepositories answer, copied as received."""

    registry_id: str | None
    name: str | None
    arn: str | None
    tag_mutability: str | None
    exclusion_filters: tuple[tuple[str | None, str | None], ...] | None


@dataclass(frozen=True)
class RepositoryDescription:
    """One DescribeRepositories answer."""

    repositories: tuple[DescribedRepository, ...] | None
    next_token: str | None


class RegistryTransport(Protocol):
    """ECR API operations in one region; one request per call, never retried (CL-13 §3)."""

    region: str

    def describe_tag(self, registry_id: str, repository: str, tag: str) -> ImageDescription:
        """DescribeImages with imageIds=[{'imageTag': tag}] and no other parameter."""
        ...

    def get_manifest(self, registry_id: str, repository: str, digest: str,
                     accepted_media_types: tuple[str, ...]) -> ManifestFetch:
        """BatchGetImage of imageIds=[{'imageDigest': digest}] with these acceptedMediaTypes."""
        ...

    def put_image(self, registry_id: str, repository: str, manifest: str,
                  media_type: str, tag: str, digest: str) -> PutImageEcho:
        """PutImage of exactly ``manifest``, declaring media type, tag and digest."""
        ...

    def describe_repository(self, registry_id: str, repository: str) -> RepositoryDescription:
        """DescribeRepositories with repositoryNames=[repository] and no other parameter."""
        ...
```

- **Uma operação do ECR por chamada**, porque cada efeito e cada resposta precisam de classificação própria (Q-T3; decisão de 2026-10-23). `describe_repository` recebe um nome só: o comportamento de uma lista com nomes existentes e ausentes não é documentado (DR-01, UNVERIFIED), e um nome por pedido atribui cada erro sem ambiguidade.
- `region` é a região de todas as requisições do transporte; o destino a confere na construção (§4.1).
- O manifesto é `str` nos dois sentidos: é o tipo da API (`ImageManifest`, texto de 1 a 4.194.304, modelo L2740-2744), o botocore o devolve como `str` e exige `str` no envio (BGI-02, PI-02, VERIFIED). Os bytes só existem no adapter, para a prova (§6.3).

### 3.3 Exceções

O transporte reusa `StorageError(status, code, message)` e `ResponseLost` da CL-06, importados de `distroless_factory.adapters.s3_receipts` como na CL-07 §A.1, sem duplicar:
- a decisão de 2026-10-23 pede exatamente um erro de armazenamento com status e código e um erro de resposta perdida;
- os drivers S3 (CL-11) e ECR compartilham uma só tradução do `ClientError`;
- uma subclasse de registry não acrescentaria nada que o adapter use. O prefixo `s3_` do módulo é só a origem; as duas classes continuam em `adapters/s3_receipts.py`, por decisão do integrador (§14, I-4).

`status` vem só da resposta (`ResponseMetadata.HTTPStatusCode`): o modelo não declara status para nenhuma exceção (ERR-02, VERIFIED). `code` é `Error.Code`, já sem prefixo de namespace (BC-01, VERIFIED). O adapter decide só por `status` e `code`; `message` e `__cause__` são diagnóstico, e nenhum resultado sai deles nem de `str(error)`, que com uma tentativa sempre diz `reached max retries: 0` (BC-04, VERIFIED).

### 3.4 Driver boto3

**Fábricas públicas (decisão G2).** `drivers/ecr.py` expõe `client_config(region: str) -> botocore.config.Config` e `new_ecr_client(session: boto3.session.Session, region: str) -> botocore.client.BaseClient`. A primeira exige região textual por `fullmatch(r'^[a-z]{2}-[a-z]+-[0-9]$', region)` e devolve a configuração abaixo, incluindo `use_fips_endpoint=False` e `use_dualstack_endpoint=False`; a segunda usa somente a sessão injetada e `session.client('ecr', region_name=region, config=client_config(region))`. Nenhuma cria sessão, descobre perfil ou consulta configuração por conta própria. A composição importa essas funções de `drivers.ecr`, nunca `botocore`, e a CO-08 preenche somente seu backend registry depois da CO-07 (§13.1). Criar cliente não envia uma operação de ECR.

**Construção.** `Boto3EcrTransport(client, *, region: str)` recebe o cliente pronto e expõe `region`. Levanta `ValueError`, erro de configuração antes de qualquer porta, quando:
- `region` não satisfaz o padrão exato das fábricas acima;
- `client.meta.service_model.service_name != 'ecr'`;
- `client.meta.region_name != region`: a região é escolhida só pelo endpoint, e nenhum campo da requisição a carrega (EP-01, VERIFIED);
- a configuração efetiva `client.meta.config.retries` não tem `total_max_attempts == 1` e `mode == 'standard'`. O atributo mostra o valor já combinado com o ambiente: com `AWS_MAX_ATTEMPTS=9`, `Config(retries={'mode': 'standard'})` aparece como nove tentativas e é recusado (PB-02, VERIFIED);
- `client.meta.endpoint_url != f'https://api.ecr.{region}.amazonaws.com'`, o endpoint regional do ECR (EP-01, VERIFIED para us-east-1; a extensão HOM confere o de sa-east-1). O botocore aceita `AWS_ENDPOINT_URL_ECR`, `AWS_ENDPOINT_URL` e `endpoint_url` no arquivo de configuração, e com qualquer um deles o cliente fala com outro endpoint sem mudar `region_name` (PB-06, VERIFIED). Um endpoint que não é o do ECR pode responder qualquer coisa, inclusive `ImageNotFoundException` e um `PutImage` aceito: uma ausência falsa e uma escrita que nunca chegou ao registry da conta, que o read-back pelo mesmo endpoint "confirmaria".

Na construção, o driver registra no cliente os marcadores de envio (`before-send.ecr`) e de análise (`before-parse.ecr`), próprios de cada chamada, usados nos itens 2 e 3 dos erros abaixo. Ambos são desligados antes de cada chamada; o marcador de envio não é inferido do tipo da exceção. A composição chama `new_ecr_client`; o trecho abaixo mostra o equivalente interno das fábricas em `drivers.ecr`, não um import de `Config` ou do SDK na composição:

```python
session.client('ecr', region_name=region, config=Config(
    retries={'total_max_attempts': 1, 'mode': 'standard'},
    connect_timeout=10, read_timeout=30,
    ignore_configured_endpoint_urls=True,
    use_fips_endpoint=False, use_dualstack_endpoint=False))
```

- `total_max_attempts=1` é a única forma que garante uma requisição em qualquer ambiente. Sem `Config`, o modo `legacy` padrão envia `PutImage` até 5 vezes em `ThrottlingException`, 5xx, `ReadTimeoutError` e erros de conexão; o modo `standard` padrão envia até 3 vezes, inclusive em `LimitExceededException`; o modo sem o número herda `AWS_MAX_ATTEMPTS` (RT-02 a RT-04, VERIFIED). O padrão do SDK ainda vai mudar (`AWS_NEW_RETRIES_2026`, RT-01, VERIFIED).
- `mode='standard'` exclui o `adaptive`, cujo limitador do lado do cliente pode atrasar a primeira requisição (RT-05, VERIFIED).
- Timeouts explícitos, porque os padrões são 60 s (NX-03, VERIFIED). Os valores 10 e 30 s são os da decisão do integrador, iguais nos clientes S3, ECR e STS (§14, I-3); um `ReadTimeoutError` em `PutImage` é `ResponseLost`, e o read-back decide.
- `ignore_configured_endpoint_urls=True` faz o cliente ignorar as sobreposições de endpoint do ambiente e do arquivo de configuração (PB-06, VERIFIED). A conferência do endpoint na construção do driver continua valendo: o driver não depende de como o cliente foi criado. Os clientes S3 e STS seguem a mesma regra, com a conferência do endpoint regional esperado (§14, I-9).

**Requisições**, exatamente:

| Operação do transporte | Chamada boto3 | Nunca |
| --- | --- | --- |
| `describe_tag` | `describe_images(registryId=r, repositoryName=n, imageIds=[{'imageTag': tag}])` | `maxResults` e `nextToken`, proibidos com `imageIds` (DI-02, VERIFIED); `filter` (DI-03, UNVERIFIED; §5.5) |
| `get_manifest` | `batch_get_image(registryId=r, repositoryName=n, imageIds=[{'imageDigest': digest}], acceptedMediaTypes=list(accepted))` | tag em `imageIds`; mais de um id |
| `put_image` | `put_image(registryId=r, repositoryName=n, imageManifest=manifest, imageManifestMediaType=media_type, imageTag=tag, imageDigest=digest)` | qualquer transformação de `manifest` (PI-02, VERIFIED) |
| `describe_repository` | `describe_repositories(registryId=r, repositoryNames=[n])` | `maxResults` e `nextToken` (DR-01) |

`registryId` vai sempre explícito. Sem ele vale "o registro padrão" (DI-01), cuja semântica é a H-15; com ele, a H-15 deixa de pesar.

**Conversão da resposta.** Membro ausente vira `None`; lista vira tupla; elemento de lista de estruturas que é `dict` vira o tipo do §3.2; qualquer outro elemento passa como veio; escalares passam como vieram. O botocore não valida respostas: um texto onde se espera lista chega como lista de caracteres, `imageDigest: 5` chega como `int`, `null` numa lista chega como `None`, e membros não modelados somem (RP-01, PB-03, VERIFIED). O driver lê com `.get`, nunca com `response['x']`, e ignora `ResponseMetadata`. `imageId` é lido de `Image.imageId` e de `ImageFailure.imageId`; `imageTagMutabilityExclusionFilters` vira pares `(filterType, filter)`.

**Erros**, nesta ordem:
1. `botocore.exceptions.ClientError` cujo `operation_name` é exatamente a operação chamada → `StorageError(status, code, message)`, com o erro em `__cause__`. `response.ResponseMetadata` e `response.Error` são dicionários; `type(ResponseMetadata.HTTPStatusCode) is int`, sem faixa adicional (`bool` é recusado; `0` pode ser transportado); `Error.Code` é `str`, inclusive vazio; `Error.Message`, se ausente, é `''` e, se presente, é `str`. Estrutura ou tipo ilegível → `TransportDefect` importado de `drivers.s3` (CL-11), com o `ClientError` em `__cause__`. `ClientError` de outra operação propaga sem tradução. Nunca analisar `str(error)` nem usar classes modeladas para decidir (ERR-03, PB-01; decisão G4).
2. As exceções do conjunto `ResponseLost` da CL-11 — `ConnectionError`, `HTTPClientError`, `IncompleteReadError`, `FlexibleChecksumError` e `ResponseParserError` do botocore, e `urllib3.exceptions.HTTPError` — viram `ResponseLost` somente se esta chamada enviou o pedido, conforme seu marcador `before-send`, com o erro em `__cause__`. Sem envio, propagam sem tradução (decisões C e G3). Timeout ou conexão não comprovam por si só que houve envio.
3. `AttributeError`, `TypeError` ou `ValueError` levantados pela chamada do SDK **depois** que o marcador `before-parse` disparou → `ResponseLost('<operação>: the answer could not be parsed')`, com o erro em `__cause__`. O parser do botocore levanta esses tipos nativos num corpo estruturalmente malformado: estrutura recebida como texto dá `AttributeError`; número onde há lista dá `TypeError`; data inválida em qualquer membro, usado ou não, dá `ValueError` (PB-03, VERIFIED). Sem esta regra, o `ValueError` chegaria ao caso de uso como `INVALID_RECORD` e, em `write_stable` depois de uma escrita aceita, pularia o read-back do A2-06. Antes do marcador, as mesmas exceções propagam como defeito (PB-04, VERIFIED). O marcador é desligado antes de cada chamada, e o `try` envolve só a chamada do SDK: a conversão da resposta fica fora dele, e uma exceção dela é defeito.
4. Tudo o mais propaga sem tradução, como defeito: `NoCredentialsError`, `PartialCredentialsError`, `CredentialRetrievalError`, `TokenRetrievalError`, `SSOTokenLoadError`, `UnauthorizedSSOTokenError`, `NoRegionError`, `ParamValidationError` (NX-02, VERIFIED) e qualquer outra. Nunca `except BotoCoreError` nem `except Exception`: isso transformaria credencial ausente em resposta perdida.

A regra 3 vale nos dois drivers: na CL-11, é uma regra adicional do driver S3, com um teste de corpo de sucesso estruturalmente malformado (§14, I-1).

## 4. Destino: ambiente, registry, região e repositório (Q-T4)

### 4.1 Configuração

```python
@dataclass(frozen=True)
class RegistryDestination:
    """The ECR registry that serves one environment (CL-13 §4.1)."""

    environment: Environment
    registry_id: str                           # 12-digit AWS account id, sent as registryId
    region: str                                # the transport's region
    repositories: tuple[tuple[str, str], ...]  # (artifact, repository name)
    transport: RegistryTransport


def image_base_repositories(artifacts: tuple[str, ...]) -> tuple[tuple[str, str], ...]:
    """The decided names: (artifact, 'image-base-' + artifact), in the given order."""


class EcrImageRegistry:
    """ImageRegistry over the ECR API of each configured environment (CL-13)."""

    def __init__(self, destinations: tuple[RegistryDestination, ...]) -> None: ...
    def read_stable(self, environment: Environment, artifact: str) -> StableObservation: ...
    def copy_image(self, image: ImageCandidate, source: Environment, target: Environment) -> None: ...
    def write_stable(self, environment: Environment, image: ImageCandidate) -> None: ...
    def check_destination(self, environment: Environment,
                          artifacts: tuple[str, ...]) -> RepositoryCheck: ...
```

`RegistryDestination` levanta `ValueError` na construção quando:
- `environment` não é `Environment`;
- `registry_id` não é texto `[0-9]{12}`, o padrão `RegistryId` do modelo, que o botocore não confere (PI-03, VERIFIED);
- `region` não é texto com `fullmatch(r'^[a-z]{2}-[a-z]+-[0-9]$', region)`;
- `repositories` não é tupla não vazia de pares; um artefato não é do catálogo, conferido pelo construtor de `StableObservation`, porque `adapters` não importa `catalog`; um artefato ou um nome se repete; um nome não casa com o padrão `RepositoryName` do modelo ou sai de 2 a 256 caracteres (modelo L4368-4373; DR-04, VERIFIED para os 17 nomes decididos);
- `transport.region != region`.

`EcrImageRegistry` recusa com `ValueError` uma tupla vazia ou dois destinos do mesmo ambiente. A composição DEV passa um destino, `RegistryDestination(environment=Environment.DEV, registry_id=configuration.account, region=configuration.region, repositories=image_base_repositories(catalog_artifacts()), transport=transport)`, depois de a CL-09 confirmar conta/região DEV e `configuration.registry.repository_prefix == 'image-base-'`, e a CL-09, que pode importar o catálogo, confere que os 24 artefatos estão mapeados. O KI-10 passa `(('go1-26', 'distroless-v2-conformance'),)`. A extensão HOM acrescenta um destino, sem mudar nada aqui.

**Resposta à Q-T4.**
- Conta e região chegam da configuração validada da composição (M1-09, CL-09). Em DEV a CL-09 aceita `registry.repository_prefix` somente como `image-base-`, coerente com os nomes/ARNs da CL-10; outro valor, ainda que forme nomes ECR válidos, é erro de configuração antes das portas. O helper puro `image_base_repositories` calcula esse mapeamento decidido e a composição o injeta pronto no destino. Não há prefixo arbitrário aceito e depois ignorado; o mapeamento é explícito, injetivo e testável (E-38).
- O adapter passa `registryId` em toda requisição e confere os ecos `registryId` e `repositoryName` de cada resposta (DI-07, VERIFIED; E-36). A região do transporte é conferida na construção, no driver e no destino, e, durante a execução, pelo ARN de cada repositório na verificação de destino (EP-01, DR-02; E-37).
- A configuração dos repositórios é conferida pela verificação de destino (§4.2), que a composição chama uma vez por execução para compor `global_gates_passed`, nunca a cada `read_stable` ou `write_stable` (M2-09; `ExecutorContext`, `usecases.py` L274-284; V1 `validate_destination`, `87e59b4:scripts/pipeline/release/lifecycle.py` L55-63).

### 4.2 Verificação de destino

`check_destination(environment, artifacts)` faz um `describe_repository` por artefato, na ordem recebida, sem parar no primeiro problema. `artifacts` é tupla não vazia de artefatos distintos e mapeados no destino; senão, `ValueError` antes de qualquer chamada. A composição da CL-09 passa os 24 artefatos do catálogo, e não só os membros da release, como fazia a V1 (§14, I-8; CL-09 O-8); o KI-10 passa o artefato do repositório de conformidade (§4.1). A verificação não substitui a conferência da conta do STS, que é da CL-09.

```python
@dataclass(frozen=True)
class RepositoryCheck:
    """ECR repository checks of one environment, one input of global_gates_passed (CL-13 §4.2)."""

    environment: Environment
    passed: bool | None        # True: all as expected; False: some differs; None: unconcluded
    findings: tuple[str, ...]  # one line per repository that differs or did not conclude
```

Para cada artefato, nesta ordem; a primeira conferência que falha decide aquele repositório:

| # | Conferência | Se falha |
| --- | --- | --- |
| D1 | o transporte respondeu sem erro | `StorageError(400, 'RepositoryNotFoundException')`: diverge, o repositório configurado não existe (DR-01: tratar como gate reprovado). 401 ou 403: não concluído. Outro erro, `ResponseLost`: não concluído |
| D2 | o retorno é `RepositoryDescription`, com `next_token` `None` e exatamente um `DescribedRepository`, cujos `name`, `registry_id`, `arn` e `tag_mutability` são textos | não concluído, com a violação |
| D3 | `name` igual ao pedido, `registry_id` igual ao configurado e `arn` igual a `arn:aws:ecr:<região>:<conta>:repository/<nome>` | diverge: outro nome, conta, região ou partição |
| D4 | `tag_mutability == 'IMMUTABLE_WITH_EXCLUSION'` | diverge: `IMMUTABLE`, `MUTABLE` ou `MUTABLE_WITH_EXCLUSION` (E-14) |
| D5 | `exclusion_filters` é tupla de pares de textos | não concluído |
| D6 | `exclusion_filters == (('WILDCARD', 'stable'),)` | diverge: filtro a mais (`latest`, `*`), a menos ou de outro tipo |

D3 a D6 repetem as conferências de identidade e de mutabilidade da V1 (DR-02, VERIFIED; `87e59b4:scripts/pipeline/release/validate_ecr_repository.py` L42-53 e L62-73); a V1 também conferia a URI, `scanOnPush` e `AES256` (L55-60 e L75-81), que ficam fora, abaixo. As linhas D1 a D6 aplicam a regra única de leitura de gate do integrador (§14, I-8): 401, 403, 5xx, resposta perdida, resposta não interpretável e status ou código sem linha própria são não concluído; só um fato confirmado diferente do esperado reprova, como o repositório ausente, `(400, RepositoryNotFoundException)`, ou mutabilidade, exclusão, nome, conta ou ARN divergentes. `passed` é `True` só com todos conformes; `False` com pelo menos uma divergência; senão `None`. A CL-09 entrega o resultado como está, combinado com os demais checks do destino pela regra `gates_passed`, a `global_gates_passed`: sem nenhum check, `None`; qualquer `False`, `False`; senão qualquer `None`, `None`; senão `True`. `False` recusa a release inteira (A2-13); `None` deixa o contexto sem booleano, e o `ExecutePromotion` encerra com `INVALID_CONTEXT` antes de qualquer porta (N2; `usecases.py` L381-390 e L449-451). Nunca converte `None` em `False`: um check que não concluiu não é reprovação confirmada, e a A2-13 não é o N2 ([cenários adicionais](cenarios-adicionais-cl-05b.md), N2). `RepositoryCheck` não é o registro de check de destino da CL-09: a composição o converte nele, por papel (`True`, `False` e `None` como aprovado, reprovado e não concluído; `findings` como detalhe; `ecr:DescribeRepositories` como permissão), e a CL-09 tem um só tipo de registro de check (§14, I-8).

Ficam fora da verificação, com o motivo: a URI, que repete conta, região e nome do ARN; criptografia e `scanOnPush`, que não mudam o resultado de nenhuma chamada desta CL e ficam com o read-back do Kiro depois do apply (M3-02); a política de lifecycle, que a IaC e o IAM controlam (§4.3); a listagem de imagens arquivadas, que é a decisão I-5 (§14).

### 4.3 Premissas para a CL-10

| # | Premissa | Por quê | Fonte |
| --- | --- | --- | --- |
| P-ARC | nenhum arquivamento na V2 DEV: nenhuma regra de lifecycle `transition` nos repositórios `image-base-*`, e nenhum `ecr:UpdateImageStorageClass` em `image-base-*` para nenhuma identidade da V2: a role única `factory-distroless-pipeline-role` e a role de publicação da D4. A role única só o receberia no repositório de conformidade, só para o K-15 e com decisão do owner e emenda própria da CL-10 (hoje não está na inline, CL-10 §4.8). Identidades de fora da V2 que possam arquivar, como o perfil do owner ou outra que o inventário do KI-09 encontre (M3-01), não o fazem em `image-base-*`: premissa organizacional | é a única base verificada para ler `ImageNotFoundException` como ausência confirmada (§5.3, §5.5) | ARC-01, ARC-02, IAM-01 (VERIFIED; o nome da ação, LIKELY); Q-E2 |
| P-MUT | os 25 repositórios em `IMMUTABLE_WITH_EXCLUSION`, com exatamente `[{WILDCARD, stable}]` | `stable` mutável e build tags imutáveis; `ImageTagAlreadyExistsException` em `stable` passa a ser deriva (§6.5) | decisão de 2026-10-23; DR-02, DR-03 |
| P-RET | nenhuma expiração por idade nos `image-base-*`. A proposta da CL-10 §10.4/P-3 protege `stable`, retém as 100 imagens mais recentes com build tag e não tem regra `untagged`, `any` ou `transition`; a decisão de aplicá-la continua com o owner. O índice candidato e seus filhos precisam continuar presentes até `write_stable` e read-back; uma regra por contagem não garante a disponibilidade do índice se ele ficar atrás de 100 ou mais imagens elegíveis mais novas no mesmo repositório | a disponibilidade do candidato é precondição operacional, não garantia de retenção infinita; se ele faltar, W4 aplica a recusa já contratada, sem novo `PutImage`. O read-back não autoriza retenção ou build | CL-10 §10.4/P-3; ARC-02; M4-10. **Emenda 2026-11-24:** esta premissa é de DEV; a retenção de HOM está no §15 (superado por §15 para HOM) |
| P-IAM | `factory-distroless-pipeline-role`, **classe de produção** P-4 da CL-10 §4.7: as quatro operações deste adapter usam exatamente `ecr:DescribeImages`, `ecr:BatchGetImage`, `ecr:PutImage` e `ecr:DescribeRepositories` (`Sid` `ImageBaseRepositories`) nos repositórios `image-base-*` (`arn:aws:ecr:us-east-1:123456789012:repository/image-base-*`): o prefixo é o limite de recursos, sem restrição aos 24 artefatos atuais. Desde a decisão do owner de 2026-11-09, a mesma classe tem também o envio de camadas (`ImageBasePublishLayers`, para a publicação) e a leitura de camadas (`SignVerifyReadLayers`, para a assinatura), e a role tem o token do registry pela exceção X-1 (`ecr:GetAuthorizationToken` em `*`); este adapter não usa nenhum deles, nem o token. As classes de teste ECR (CL-10 §4.8) são separadas por recurso e não alcançam `image-base-*`; o que o verificador real precisar entra pela CL-14 | o mínimo das quatro operações deste adapter; o resto da classe é de outros consumidores | IAM-01, GAT-01 (VERIFIED); decisão de alinhamento E (§14, O-1); decisão do owner de 2026-11-09 (CL-10 §4.7) |
| P-ENC | `AES256` nos 25 repositórios, como na V1 | com KMS, `KmsException` continua só no fallback (§7) | PI-07 (LIKELY); decisão O-4 (§14). **Emenda 2026-11-24:** `AES256` também em HOM, sem KMS (RD-08(a); §15.8) |

## 5. `read_stable`

### 5.1 Requisição

Um `describe_tag(registry_id, repository, 'stable')`, ou seja, `DescribeImages(registryId, repositoryName, imageIds=[{'imageTag': 'stable'}])` (DI-01, VERIFIED). A resposta traz o digest guardado sem buscar o manifesto, o que evita a conversão de formato da leitura por tag (BGI-06).
- Antes da chamada, `ValueError`, sem nenhuma chamada: ambiente não servido; artefato fora do catálogo ou não mapeado.
- Nunca: paginação, `maxResults` ou `nextToken` (DI-02); `filter` antes do K-14 e do K-15 (§5.5); varredura do repositório, que também devolveria referrers (REF-01); `BatchGetImage` por tag.
- Exatamente uma requisição por chamada.

### 5.2 Validação da resposta

As conferências correm nesta ordem, e a primeira que falha decide. Toda falha é `Indeterminate`, com a violação no relato, salvo onde a tabela diz outra coisa.

| # | Conferência | Se falha |
| --- | --- | --- |
| V1 | o retorno é `ImageDescription` | `Indeterminate` |
| V2 | `next_token` é `None` | `Indeterminate`: `nextToken` não é forma documentada de uma resposta a `imageIds` (DI-02) |
| V3 | `entries` é tupla | `Indeterminate`: `imageDetails` ausente não é "zero entradas" (RP-01) |
| V4 | exatamente uma entrada | zero: `Indeterminate`, porque a ausência só se conclui por `ImageNotFoundException` (§5.3); duas ou mais, mesmo com o mesmo digest: `Indeterminate`, com os digests |
| V5 | a entrada é `DescribedImage` | `Indeterminate` |
| V6 | `registry_id` e `repository` são textos iguais aos pedidos | `Indeterminate`: a resposta não liga o destino pedido (DI-07; E-38) |
| V7 | `tags` é tupla só de textos, com `'stable'` como elemento exato | `Indeterminate`: um texto chega como lista de caracteres (RP-01; E-09) |
| V8 | `digest` é texto e `model.DIGEST.fullmatch(digest)` não é `None` (`sha256:` e 64 hex minúsculos, §2) | `Indeterminate`. Com `match`, um sufixo passaria aqui, e o construtor de `StableObservation` levantaria `ValueError` depois da chamada (`model.py` L29, L53-55) |
| V9 | `status` é `None` ou `'ACTIVE'` | `'ARCHIVED'` ou `'ACTIVATING'`: `RecordIntegrityError` (§5.5). Outro valor ou tipo: `Indeterminate`, porque o botocore não valida enums (RP-01) |
| — | todas passaram | `StableObservation(environment, artifact, digest)` |

- **V4, exatamente uma entrada.** É a regra da V1 (`87e59b4:scripts/pipeline/release/lifecycle.py` L75-77) e a escolha do integrador. Os exemplos oficiais com o mesmo digest em duas entradas, ou com uma entrada de duas tags, são listagens sem `imageIds`: o pedido de exemplo da referência traz só `repositoryName`, e o do guia de retag é `describe-images --repository-name` (DI-08a, VERIFIED). Nenhuma fonte documenta a resposta a um pedido por tag; fica a H-13 (K-08). Se o K-08 mostrar entradas repetidas com um só digest, o integrador relaxa a V4 numa revisão para "todas as entradas com `stable` nomeiam o mesmo digest"; digests distintos continuam `Indeterminate` (Q-P1).
- **V9, status ausente.** É aceito como `ACTIVE`: todos os membros de `ImageDetail` são opcionais (DI-07, VERIFIED), a resposta de exemplo da referência não traz `imageStatus` (DI-08a, VERIFIED) e a P-ARC exclui o arquivamento. O K-17 registra a presença (H-32).
- Nenhuma conferência levanta `ValueError`: o adapter confere o digest antes de construir a `StableObservation`, cujo construtor não falha depois disso. Um `ValueError` depois da primeira chamada ao transporte é defeito material (§13.5).

### 5.3 Ausência confirmada

`StorageError(400, 'ImageNotFoundException')` → `StableObservation(environment, artifact, None)`. Cada condição e o que a sustenta:
- **O par exato:** é a única resposta documentada de "sem imagem" do `DescribeImages` (DI-04, VERIFIED). Outro status com o mesmo código cai no fallback.
- **O repositório pedido:** a referência diz "does not exist in the specified repository", e o repositório ausente tem erro declarado próprio, `RepositoryNotFoundException` (DI-06, VERIFIED). É isso que "com o repositório confirmado" significa nesta CL, na mesma resposta; antes de qualquer escrita, a verificação de destino o confirma de novo (§4.2). Qual erro vem quando o repositório falta não está documentado (H-31, UNVERIFIED).
- **O gatilho:** "nenhuma imagem tem a tag" é LIKELY: a referência não descreve o gatilho, e a V1 dependia dele (DI-05; H-30).
- **A P-ARC:** sem filtro, uma listagem só devolve `ACTIVE`, e não se sabe o que o filtro faz com `imageIds` (DI-03, UNVERIFIED). Só a exclusão do arquivamento impede que um `stable` arquivado seja lido como ausente.

Alternativa recusada: um `describe_repository` antes de cada leitura. Dobra as requisições, não dá garantia mais forte que a distinção documentada dos dois erros e ainda deixa a corrida entre as duas chamadas.

Risco se a P-ARC falhar: com estado gravado, as regras bloqueiam (`STABLE_DIVERGED`, `rules.py` L137-138); sem estado, a proteção D-BOOT seria contornada, e `write_stable` moveria a tag de uma imagem arquivada. Por isso a P-ARC fica na IaC e no IAM (CL-10), e o K-15 testa a H-03.

### 5.4 Repositório ausente

`StorageError(400, 'RepositoryNotFoundException')` → `Indeterminate`, com "configured repository not found in <registry>/<region>: not absence".
- É o precedente da CL-06: 404 `NoSuchBucket` é `Indeterminate`, porque o local inexistente não é ausência do registro (G2 §8.1, item 6). A referência trata o erro como destino errado ou não provisionado (DI-06, VERIFIED).
- `RecordIntegrityError` não cabe: nada foi lido que não mereça confiança, e a reconciliação classificaria uma lacuna de provisionamento como `CONFLICT` ("parar"). Com `Indeterminate`, a reconciliação fica `INDETERMINATE` ("repetir depois"), e o read-back gasta as três leituras limitadas, a primeira e duas releituras: três requisições, sem efeito.
- A verificação de destino transforma o mesmo fato numa divergência confirmada antes de qualquer escrita (§4.2).

### 5.5 `stable` arquivado (Q-E2)

- **Pedido sem filtro (variante A).** Não se sabe se `filter` vale, é ignorado ou é recusado junto com `imageIds` (DI-03, UNVERIFIED). A variante B, `filter={'imageStatus': 'ANY'}`, espera o K-14 e o K-15 (H-34, H-03): se o ECR aceitar e devolver a entrada `ARCHIVED`, o integrador troca a requisição do driver numa revisão, e as linhas do adapter não mudam.
- **Classificação.** Uma entrada com `status` `ARCHIVED` ou `ACTIVATING` é `RecordIntegrityError`: "stable designates <digest> with imageStatus=<status>; archiving is excluded in V2 (P-ARC)". É fato válido do ECR que a política da V2 recusa, como a política de versões da CL-06 (item 4), não resposta que não se interpreta. Uma imagem arquivada não pode ser puxada, e o pull dá 404 (ARC-01, VERIFIED): devolver o digest deixaria um read-back confirmar uma imagem que os consumidores não conseguem baixar. `Indeterminate` convidaria releituras que não mudam nada: só uma restauração explícita ou um novo envio tiram a imagem do arquivo (ARC-01), e nenhum dos dois acontece entre releituras imediatas.
- **Efeito.** O plano para; o read-back termina sem releitura; a reconciliação classifica `CONFLICT` ("parar") (`usecases.py` L801-806 e L929-934).
- **Nunca restaura de propósito.** Um novo envio restaura uma imagem arquivada (ARC-01, VERIFIED), e `write_stable` não serve para isso. Sob a P-ARC, nenhum candidato está arquivado. Se a P-ARC falhar, o que o `BatchGetImage` por digest devolve para um candidato arquivado é a H-03 (UNVERIFIED): se o recusar (`ImageNotFound` ou `ImageInaccessible`), não há `PutImage` (W4, W5); se devolver o manifesto, o `PutImage` do §6.4 o restauraria. O K-15 decide; até lá, a garantia é só a P-ARC (E-05).

### 5.6 Acesso e throttling

- 401 ou 403 de qualquer código é `AccessDenied`, nunca ausência: `AccessDeniedException`, `ExpiredTokenException`, `UnrecognizedClientException`, `IncompleteSignature`, `OptInRequired` e `NotAuthorized` (ERR-01, VERIFIED).
- `StorageError(400, 'ThrottlingException')` é `Indeterminate`. Ele divide o status 400 com `ImageNotFoundException`, então a classificação começa pelo código (ERR-01, ERR-02; E-04). Nem o SDK nem o adapter o repetem; o caso de uso lê até três vezes no read-back (§8).

## 6. `write_stable`

### 6.1 Sequência

1. **Entrada:** ambiente servido; `image` é `ImageCandidate`; artefato mapeado. Senão, `ValueError`, sem nenhuma chamada.
2. **Leitura:** um `get_manifest(registry_id, repository, image.digest, ACCEPTED_MEDIA_TYPES)`.
3. **Conferência** da resposta (§6.2). Qualquer falha termina a chamada sem `PutImage`.
4. **Bytes:** `manifest.encode('utf-8')`, estrito, num `try` local que só captura `UnicodeEncodeError` e o converte em `Indeterminate`. É a única captura do adapter fora das exceções do transporte: um substituto isolado não se codifica (BGI-02, sondagem da pesquisa), e o `UnicodeEncodeError`, subclasse de `ValueError`, não pode escapar.
5. **Prova:** `'sha256:' + sha256(bytes).hexdigest() == image.digest`. Senão, `RecordIntegrityError`, sem `PutImage`.
6. **Escrita:** um `put_image(registry_id, repository, manifest, media_type, 'stable', image.digest)`, com o **mesmo** texto recebido no passo 2, nunca recodificado nem reserializado.
7. **Resposta** (§6.5): devolve `None` ou levanta.

No máximo duas requisições e um `PutImage`; nenhuma leitura no adapter depois da escrita. `ImageCandidate.build_tag` não é usado (P-11).

### 6.2 Leitura do índice original

- **Por digest, nunca por tag:** por digest não há conversão; por tag, o ECR pode converter o formato (BGI-06, VERIFIED; E-06).
- **No mesmo repositório:** a V2 publica o índice multiarquitetura no repositório do artefato (proposta D4, [`decisao-d4-build-por-unidade.md`](decisao-d4-build-por-unidade.md); CL-15), e o DEV não copia.
- **`acceptedMediaTypes`:** os dois tipos de índice (OCI-01, VERIFIED) e os dois tipos de manifesto atuais. A referência lista como válidos só três tipos de manifesto, nenhum índice (BGI-01, VERIFIED), e o botocore envia qualquer texto (BGI-01, sondagem). Se o ECR aceita índices nesse parâmetro, e o que faz quando o tipo guardado não está na lista ou quando o parâmetro falta, é a H-05 (UNVERIFIED), decidida no K-05. Os dois tipos de manifesto entram para que um candidato que não é índice volte e seja classificado pelo adapter (W8), em vez de cair numa falha não documentada. Se o ECR recusar a lista, o integrador muda a constante numa revisão, antes do M3-06.

| # | Conferência | Se falha |
| --- | --- | --- |
| W1 | o retorno é `ManifestFetch`, e `images` e `failures` são tuplas | `Indeterminate` (RP-01) |
| W2 | um só item entre `images` e `failures`; ou, com `failures` vazia, duas ou mais imagens iguais entre si nos cinco campos do `FetchedManifest` (`registry_id`, `repository`, `digest`, `media_type` e `manifest`), que valem como uma imagem só | `Indeterminate` (H-12): nenhum item; imagem e falha juntas; duas ou mais falhas; imagens que diferem em qualquer dos cinco campos, inclusive só no tipo de mídia |
| W3 | se é falha: `FetchFailure` com `digest` igual ao pedido | `Indeterminate` |
| W4 | falha `ImageNotFound` | `RecordIntegrityError`: o candidato aprovado nos gates deste ambiente não está no repositório por digest; nada escrito. A referência não descreve o gatilho por código (BGI-03, VERIFIED; H-35) |
| W5 | falha de outro código: `InvalidImageDigest`, `MissingDigestAndTag`, `InvalidImageTag`, `ImageTagDoesNotMatchDigest`, `KmsError`, `ImageInaccessible`, `Upstream*`, `ImageReferencedByManifestList` ou desconhecido | `Indeterminate`, com o código; códigos desconhecidos passam pelo botocore (BGI-03) |
| W6 | se é imagem: `FetchedManifest` com `registry_id`, `repository` e `digest` iguais aos pedidos | `Indeterminate` |
| W7 | `media_type` é texto | `Indeterminate`. O campo consta da sintaxe da resposta, mas a amostra de 2016 não o traz (BGI-02a); presença no K-05 (H-32) |
| W8 | `media_type` é um dos dois tipos de índice | `RecordIntegrityError`: o digest designa `<tipo>`, não o índice que a porta exige; nada escrito |
| W9 | `manifest` é texto não vazio | `Indeterminate` |

**W2 com imagens repetidas.** No K-07 da janela DEV de 2026-11-10 (`dev-v2-ki10-20261109`, run 42735858377), o `BatchGetImage` por digest de um índice com duas tags (`stable` e a build tag) respondeu 200 com duas imagens e `failures` vazia. As duas tinham o mesmo `imageDigest`, o mesmo tipo de mídia, o mesmo registro e repositório e o mesmo manifesto, e diferiam só em `imageId.imageTag`, que o `FetchedManifest` não guarda (§3.2). Isso foi observado uma vez, não documentado: a referência do `BatchGetImage` não diz quantas entradas uma imagem de várias tags gera. A W2 não depende disso: vale para quaisquer imagens iguais e não diz quantas o serviço devolve. Com as imagens iguais, a W6 a W9 e a prova dos bytes (§6.3) seguem sobre a primeira, e o `PutImage` continua um só (§6.1). Uma entrada que não é `FetchedManifest` não tem os cinco campos: a W2 não a compara, e a W6 a recusa. Um campo que não é texto nem `None` nunca conta como igual.

### 6.3 Prova dos bytes

O índice original é provado por `sha256(bytes) == image.digest`. O digest de um descritor é calculado sobre os bytes exatos, e o consumidor deve conferi-lo (OCI-02, VERIFIED); o digest do índice é o que é assinado (`model.py` L97-98). A assinatura em si é gate da CL-14, que roda antes de qualquer escrita (CL-05A §4, fase 1).
- O adapter não analisa o manifesto, sem `json`, e não o reserializa: uma reserialização compacta do mesmo JSON dá outro digest (PI-02, VERIFIED). Por isso a prova também cobre E-12: outro índice com as mesmas plataformas tem outro digest.
- Que o ECR devolva os bytes guardados exatos é LIKELY (BGI-05: a amostra da referência tem SHA-256 igual ao digest declarado). A conferência transforma a suposição em requisito.

### 6.4 `PutImage`

- **Parâmetros:** `registryId`, `repositoryName`, `imageManifest` (o mesmo texto), `imageManifestMediaType` (o tipo que o ECR devolveu), `imageTag='stable'` e `imageDigest` (o candidato) (PI-01, VERIFIED).
- **`imageDigest` sempre:** o ECR recusa bytes cujo digest não é o declarado, com `ImageDigestDoesNotMatchException` (PI-04, VERIFIED), em vez de criar outro digest. Isso é seguro nas duas leituras da anomalia da amostra de 2016, em que um manifesto com quebra de linha final volta com o digest da versão sem ela (PI-08, UNVERIFIED; H-33).
- **Sem precondição:** a requisição não tem versão nem CAS, e o último escritor vence (PI-01; E-15), como a porta declara.
- **Texto no fio:** o botocore serializa com `ensure_ascii`, e o texto decodificado é igual ao original (PI-02, VERIFIED). Que o servidor calcule o digest sobre o UTF-8 desse texto é LIKELY (BGI-05, PI-02), confirmado no K-10 e no K-11.
- **Índice:** o retag documentado cobre manifestos Docker V2S2 (PI-09, VERIFIED); para índice OCI, quem decide é o K-06 (UNVERIFIED). Há fonte secundária de que o ECR valida o conteúdo do manifesto no `PutImage` (PI-10, UNVERIFIED).

### 6.5 Respostas do `PutImage`

| Resposta | Resultado | Motivo |
| --- | --- | --- |
| 200 | `None`. Um eco presente que contradiz o pedido (`registry_id`, `repository`, `digest` ou `tag`) é `Indeterminate`, "write accepted; echo contradicts the request" | aceito não é confirmado; só o read-back confirma (porta). Eco ausente é tolerado, porque nada se conclui dele |
| `(400, ImageAlreadyExistsException)` | `None` (Q-R3) | "already been pushed, and there were no changes to the manifest or image tag after the last push" (PI-05, VERIFIED): o par manifesto e `stable` já estava no lugar, que é a idempotência da porta. Não confirma nada depois da chamada; o read-back decide. A V1 tolerava a mesma exceção (`lifecycle.py` L89-91). Que "sem mudança" implique "a tag aponta para ele" é LIKELY |
| `(400, ImageTagAlreadyExistsException)` | `RecordIntegrityError`: `stable` está imutável neste repositório, deriva de configuração; nada escrito (LIKELY) | com `stable` excluído, o gatilho documentado não pode se aplicar (PI-05, DR-02), e reler não resolve: a verificação de destino devia ter recusado. Não é `RecordConflict`, porque a exceção não diz qual digest a tag guarda, e `stable` não é chave create-once |
| `(400, ImageDigestDoesNotMatchException)` | `RecordIntegrityError`: o ECR calculou outro digest para bytes que a Factory provou; nada escrito (LIKELY) | a premissa dos bytes exatos falhou (PI-04, PI-08; H-33) |
| `(400, LayersNotFoundException)` ou `(400, ReferencedImagesNotFoundException)` | `RecordIntegrityError`: o candidato está incompleto no próprio repositório; nada escrito (LIKELY) | o `PutImage` não copia conteúdo (PI-06, VERIFIED); com o índice lido no mesmo repositório, faltar filho ou camada é destino inconsistente, nunca ausência (E-10, E-11) |
| 401 ou 403 | `AccessDenied`, com `put_sent=True`: a escrita foi recusada | linha comum (§7.2) |
| 5xx, `ResponseLost`, retorno de tipo errado, fallback | `Indeterminate`, "the write may have occurred" | o read-back decide (A2-06) |
| `ThrottlingException`, `InvalidParameterException`, `LimitExceededException`, `KmsException`, `RepositoryNotFoundException` | `Indeterminate` | linhas comuns (§7.2) |

No caso de uso, qualquer `PortError` de `write_stable` mantém `REGISTRY_WRITE`, impede as escritas seguintes da unidade, e o read-back roda assim mesmo (`usecases.py` L587-601; CL-05A §5.2). A forma muda só o texto do relatório e o detalhe do recibo `FAILED`: nunca se o read-back roda, nem a classe que a reconciliação dá depois. E a tentativa termina com `PORT_ERROR` em qualquer caso, mesmo com o recibo `FAILED` ou `PROMOTED` firmado, e nenhuma outra unidade começa (`usecases.py` L622-640; CL-05A §5.1). Depois de um `RecordIntegrityError` sem efeito, o read-back confirma o `stable` antigo, e a unidade fica `FAILED(REGISTRY_WRITE)` com holds conservadores, como a CL-05A §5.2 já prevê para qualquer erro de escrita.

### 6.6 O que `write_stable` não faz

Repetir; compensar ou devolver `stable` ao digest anterior (E-22); apagar; copiar; escrever outra tag; ler `stable` antes ou depois; restaurar imagem arquivada; tomar o `PutImage` aceito como confirmação.

## 7. Matriz de erros (Q-E1, Q-E3)

### 7.1 Ordem de avaliação

1. As linhas por operação (§7.3), sempre sobre o **par exato** (status, código) documentado.
2. Status 401 ou 403, de qualquer código: `AccessDenied`.
3. Qualquer outro `StorageError`: `Indeterminate`.
4. `ResponseLost`: `Indeterminate`.
5. Retorno do transporte fora do tipo declarado: `Indeterminate`, com a violação.
6. Qualquer outra exceção: propaga sem tradução.

Só o par `(400, ImageNotFoundException)` do `describe_tag` conclui ausência. Status sozinho nunca classifica (ERR-01, ERR-02).

### 7.2 Linhas comuns

| Condição | Resultado da porta | Fonte |
| --- | --- | --- |
| 401 ou 403, qualquer código | `AccessDenied`, nunca ausência; na verificação de destino, não concluído | ERR-01; CL-06 item 6 |
| `(400, ThrottlingException)` | `Indeterminate`; nunca repetido pelo transporte nem pelo adapter | ERR-01, ERR-03, RT-02, RT-03 |
| 5xx de qualquer código (`ServerException`, `InternalFailure`, `ServiceUnavailable`, códigos numéricos de corpos não JSON) | `Indeterminate`; depois de um `PutImage` enviado, "the write may have occurred" | ERR-01, ERR-02, BC-03 |
| `(400, RepositoryNotFoundException)` | `Indeterminate`, "not absence" (§5.4); na verificação de destino, diverge | DI-06, DR-01 |
| `(400, InvalidParameterException)`, `(400, ValidationException)`, `(400, ValidationError)` | `Indeterminate`: o servidor recusou o pedido como foi feito | ERR-02 |
| `(400, LimitExceededException)`, `(400, KmsException)`, `(400, UnableToGetUpstreamImageException)` | `Indeterminate` | PI-07, BGI-04 |
| `ResponseLost`, inclusive resposta que o botocore não conseguiu analisar | `Indeterminate`; depois de um `PutImage` enviado, "the write may have occurred" | NX-01, PB-03, PB-04 |
| qualquer outro status ou código: outro 4xx, como 408 `RequestTimeoutException`, 413 ou 404 `UnknownOperationException`; 3xx; status inteiro `0` e código textual `''`, legíveis mas sem classificação própria | `Indeterminate`, o fallback, sem afirmar que a falha é transitória | CL-06 item 6 |
| retorno do transporte fora do tipo declarado | `Indeterminate`, com a violação | CL-06 item 6.A |
| exceção do transporte fora de `StorageError` e `ResponseLost`; defeito do adapter | propaga sem tradução | CL-06 item 6.D |

### 7.3 Linhas por operação

| Método e operação | Condição | Resultado |
| --- | --- | --- |
| `read_stable`, `describe_tag` | `(400, ImageNotFoundException)` | `None`, ausência confirmada (§5.3) |
| `read_stable`, `describe_tag` | 200 que passa V1 a V9 | o digest |
| `read_stable`, `describe_tag` | 200 com `status` `ARCHIVED` ou `ACTIVATING` | `RecordIntegrityError` |
| `read_stable`, `describe_tag` | 200 que falha outra conferência | `Indeterminate` |
| `write_stable`, `get_manifest` | 200 com falha `ImageNotFound` (W4), tipo que não é índice (W8) ou bytes que não provam o digest | `RecordIntegrityError`, sem `PutImage` |
| `write_stable`, `get_manifest` | 200 que falha outra conferência; texto que não se codifica | `Indeterminate`, sem `PutImage` |
| `write_stable`, `get_manifest` | qualquer erro | a linha comum, sem `PutImage` |
| `write_stable`, `put_image` | as linhas do §6.5 | idem |
| `check_destination`, `describe_repository` | as linhas do §4.2 | conforme, diverge ou não concluído |
| `copy_image` | qualquer chamada | `NotImplementedError`, sem transporte (§1.2) |

### 7.4 As quatro classes (Q-E3)

O padrão da CL-06 (item 6, A a D) vale sem mudança:
- **A, resposta que não se interpreta:** campo ausente ou de tipo errado, contagem errada, eco que não liga o pedido, `next_token` inesperado, enum desconhecido, texto que não se codifica. `Indeterminate`, com a violação, nunca ausência nem resultado parcial. O botocore deixa tudo isso passar (RP-01, PB-03).
- **B, fato válido do ECR que a política da V2 recusa:** `stable` arquivado; candidato que não é índice; bytes que não provam o digest; candidato ausente por digest; `stable` imutável; candidato incompleto. `RecordIntegrityError`.
- **C, entrada do chamador:** ambiente não servido, artefato não mapeado, tipo errado, configuração inválida. `ValueError` antes de qualquer chamada ao transporte, nunca depois.
- **D, defeito:** propaga sem tradução. O adapter só captura `StorageError` e `ResponseLost` do transporte e o `UnicodeEncodeError` local do §6.1; nenhum `except Exception` e nenhuma captura ampla de `TypeError`, `ValueError`, `KeyError` ou `AttributeError`. As conferências são explícitas.

`ListImageReferrers` com sujeito ausente (E-35, H-10) não é usado nesta CL.

### 7.5 Relato

Toda mensagem de erro da porta traz: o método; o ambiente e o artefato; a operação do ECR (`DescribeImages`, `BatchGetImage`, `PutImage`, `DescribeRepositories`); `<registry_id>/<repository>`; a tag ou o digest; o status e o código originais, ou a condição do transporte, ou a violação identificada. Em `write_stable`, também `put_sent=True|False` e, depois de um `PutImage` enviado sem resposta conclusiva, que a escrita pode ter ocorrido. A exceção do transporte vai em `__cause__`. Os casos de uso já levam a mensagem ao relatório (`_describe`).

## 8. Tentativas e espera (Q-R1, Q-R2)

| Nível | Regra |
| --- | --- |
| SDK e driver | uma requisição HTTP por chamada do transporte: `Config(retries={'total_max_attempts': 1, 'mode': 'standard'})`, conferida na construção (§3.4). Vale para `ThrottlingException`, `LimitExceededException`, 5xx, timeouts e conexões, que os modos padrão repetem (RT-02 a RT-04, VERIFIED); `RetryAttempts == 0` em toda resposta, conferido no K-01 |
| adapter | `read_stable`: 1 requisição. `write_stable`: até 2, com no máximo 1 `PutImage`. `check_destination`: 1 por artefato. `copy_image`: 0. Nenhuma repetição, nenhuma espera |
| caso de uso | até `READ_BACK_ATTEMPTS = 3` leituras por membro no read-back: a primeira e até duas releituras, cada uma só depois de `Indeterminate`, sem espera (`usecases.py` L50, L555-566). `write_stable` nunca é repetido |

**Espera (Q-R2): nenhuma agora.**
- Nenhuma página do ECR lida documenta consistência de leitura depois de escrita entre `PutImage` e `DescribeImages` (H-07, UNVERIFIED), e a cota de `DescribeImages` não é publicada (PI-11). Não há evidência para escolher um intervalo.
- O risco não é o `Indeterminate`, que já tem releituras, mas uma leitura **antiga e válida** logo depois do `PutImage`: ela é divergência confirmada e vira `FAILED(READ_BACK)`, uma falha local falsa (E-20). É segura, porque nunca produz `PROMOTED` falso, mas falha a unidade naquela release (baseline D-FAILED). Uma espera entre releituras de `Indeterminate` não a evitaria.
- O K-06 mede a H-07 antes do M3-06. Se aparecer leitura antiga, a correção é do caso de uso: espera antes do primeiro read-back, ou releitura de uma divergência antes de concluir. As duas mudam a CL-05A §5.1 e exigem uma dependência injetada, porque o lifecycle é puro e não dorme. Nunca no adapter nem no driver, onde uma espera ou releitura escondida quebraria "uma requisição por chamada" e esconderia a condição (§14, I-7).

**Volume da demonstração.** Para uma release de N artefatos: plano, N leituras; replano, N; verificação de destino, 18, uma por repositório do catálogo (§4.2); escritas, até 2N, com N `PutImage`; read-back, de N a 3N. Com 6 artefatos (os pares `go1-26`, `python3-13` e `python3-14`), de 48 a 60 requisições e 6 `PutImage`, muito abaixo das cotas (`PutImage` 10/s, `BatchGetImage` 2.000/s; PI-11, VERIFIED).

## 9. Precisão das docstrings da porta (Q-P1, Q-P2)

Publicado pelo integrador: as docstrings de `read_stable` e `write_stable` em `src/distroless_factory/lifecycle/ports.py` têm o texto abaixo desde o commit que publica este contrato. Só a docstring mudou: nenhuma assinatura, tipo ou fake, e o fake da aplicação continua válido, porque modela as formas da porta. Nenhuma tarefa altera `ports.py` (§13.3).

**`read_stable`, publicado:**

```python
        """Where ``stable`` points now in the repository of ``artifact`` in ``environment``.

        ``digest`` is the single image the tag designates; ``None`` only when the registry
        confirms that no image of that repository carries the tag. An answer that names
        more than one image for the tag, or that cannot be interpreted, raises
        ``Indeterminate``; a missing or unreachable repository is never absence.
        """
```

**`write_stable`, publicado:**

```python
        """Point ``stable`` at ``image.digest`` using its original index manifest.

        The original manifest is the exact bytes stored under ``image.digest`` in the
        repository of ``image.artifact`` in ``environment``: read by digest, never by tag,
        never rebuilt or re-serialized, and proven by their SHA-256 before any write.
        Bytes that do not prove the digest, a repository that does not hold the complete
        index, or a ``stable`` that cannot move there raise ``RecordIntegrityError``; a
        proof that fails sends no write.

        No compare-and-swap. Idempotent when stable already points there. Success is
        established only by a later ``read_stable``, never by this call returning.
        """
```

- **Q-P1:** pela OCI, uma tag designa um manifesto (OCI-03, VERIFIED), e no ECR o `PutImage` move uma tag mutável (PI-09, DR-02). A frase anterior, `A tag on more than one image raises Indeterminate`, só podia disparar numa resposta contraditória ou malformada, e o texto publicado diz isso. Entradas repetidas com o mesmo digest não são "mais de uma imagem" na porta; o adapter é mais estrito (V4) até o K-08.
- **Q-P2:** a fonte dos bytes é a leitura por digest no mesmo repositório, e a prova é o SHA-256 (§6.3). Que esses bytes sejam os assinados se reduz a `sha256(bytes) == image.digest`, porque o digest do índice é o que é assinado; a verificação da assinatura é da CL-14.
- `copy_image` não muda aqui: a idempotência "already present is a no-op" (E-27) fica para a extensão HOM.

## 10. Testes offline

A suíte `tests/` nunca acessa rede nem AWS (roadmap §3, princípio 6).

### 10.1 Ponte sobre o modelo KI-07

`EcrModelTransport(client)`, em `tests/unit/adapters/ecr_model_transport.py`, implementa `RegistryTransport` somente sobre a API pública do modelo KI-07 no SHA `3eccc6268b086d919ba0f1acb20aa1fcde946c8b`. O cliente é criado por `FakeWorld.client(account_id, region)`, e `transport.region` vem de `client.region`. Cada operação chama exatamente uma operação pública: `describe_images` por tag, `batch_get_image` por digest e tipos aceitos, `put_image` ou `describe_repositories` por nome, com `registryId` explícito selecionando o registry. `ECRError` vira `StorageError(error.status, error.code, error.message)`, com a causa; a ponte importa `from tests.reference_ecr.model import ResponseLost as ModelResponseLost` e traduz essa classe para `ResponseLost` da CL-06, com a causa, nunca expondo a exceção do modelo ao adapter. Nada mais é traduzido. A ponte não guarda estado, não repete e não usa atributo privado.

**Arranjo obrigatório (decisões F1 a F4 e F9).** Os mundos ordinários da ponte, da bateria §10.3, dos S-cenários pelo modelo e de U-01 a U-04 usam `FakeWorld(Hypotheses(accepted_media_types_include_indexes=True))`. A R-M3 não impõe o padrão da hipótese: no modelo entregue ele é `False`, e a lista com tipos de índice recebe 400 `InvalidParameterException` antes de resolver o repositório. O S-29 cobre esse mundo padrão como H-05 refutada; `ACCEPTED_MEDIA_TYPES` nunca é reduzido para caber no modelo. Falta `after=True` de `put_image` só é consumida por escrita efetiva; faltas disparam antes da validação de parâmetros; a H-03 padrão esconde `ACTIVATING` e `ARCHIVED` como ausência.

**Observação independente (R-M8).** Os testes usam um `ECRClient` separado do da ponte, por operações públicas, depois de consumir as faltas armadas ou restringindo-as por `when` (por exemplo, `callerAccount`). Para observar imagens arquivadas, usam `describe_images(..., filter={'imageStatus': 'ANY'})`. A ponte nunca serve de observador. Nenhum acesso aos dicionários internos nem interpretação de `ModelResponseLost.applied` decide o resultado.

**O que a CL-13 precisa do modelo**, para o alinhamento do KI-07, que precisa cumprir R-M1 a R-M8 (decisão de alinhamento E). O que ficar fora dessas linhas fica com o dublê do §10.2, declarado como tal:

| # | Capacidade | Usada em |
| --- | --- | --- |
| R-M1 | registry por (conta, região); repositório com nome, ARN, mutabilidade e exclusões `WILDCARD`; `RepositoryNotFoundException` para nome ausente | §4.2, §5.4 |
| R-M2 | imagens por digest com bytes exatos e tipo declarado; tags; `DescribeImages` por tag com `ImageNotFoundException` quando nenhuma imagem tem a tag, e ecos `registryId`, `repositoryName`, `imageDigest`, `imageTags` e `imageStatus` | §5 |
| R-M3 | `BatchGetImage` por digest com bytes exatos; falha por item `ImageNotFound` para digest ausente; o efeito de `acceptedMediaTypes` como hipótese alternável (H-05), sem impor padrão; os testes ordinários habilitam explicitamente tipos de índice, e o S-29 cobre o padrão contrário | §6.2 |
| R-M4 | `PutImage` com o digest calculado sobre os bytes; `ImageDigestDoesNotMatchException`; `ReferencedImagesNotFoundException` e `LayersNotFoundException`; `ImageTagAlreadyExistsException` para tag imutável já presente; `ImageAlreadyExistsException` para manifesto e tag sem mudança; tag mutável ou excluída que se move; nenhum CAS | §6.4, §6.5 |
| R-M5 | falhas injetáveis por operação e repositório, com contagem: erro (status, código) antes do efeito; resposta perdida antes e depois do efeito | §5, §6, §10.5 |
| R-M6 | arquivamento como mudança de estado só de teste (`imageStatus` `ARCHIVED`), com a H-03 alternável: `ImageNotFoundException` ou entrada `ARCHIVED` | §5.5 |
| R-M7 | conversão na leitura por tag só como hipótese alternável | S-21: a CL-13 nunca lê manifesto por tag |
| R-M8 | operações públicas de um `ECRClient` observador separado, com faltas consumidas ou restritas por `when`, e `filter={'imageStatus': 'ANY'}` para arquivados; a ponte nunca observa (§10.1) | §10.3 a §10.5 |

### 10.2 Dublê roteirizado

`ScriptedTransport` (`tests/unit/adapters/scripted_transport.py`) ganha `describe_tag`, `get_manifest`, `put_image`, `describe_repository` e o atributo `region`, com as regras de hoje: chamada fora do roteiro falha o teste, e `assert_finished` exige o roteiro completo. Não é um segundo registry: só produz os retornos tipados que o modelo não produz.
- `ImageDescription`: `entries` `None`; zero entradas; duas entradas, com o mesmo digest e com digests distintos; elemento que não é `DescribedImage`; `tags` como lista de caracteres, com `None` e sem `'stable'`; digest inválido ou de outro tipo; ecos ausentes ou de outro destino; `next_token` presente; `status` `ACTIVATING`, desconhecido ou não texto; `imageStatus` ausente, aceito como `ACTIVE` pela V9.
- `ManifestFetch`: `images` ou `failures` `None`; os dois com itens; duas imagens diferentes; imagem ou falha de outro digest; falhas `KmsError`, `ImageInaccessible` e `SomethingNew`; `media_type` ausente ou de manifesto; `manifest` vazio, não texto, com substituto isolado ou reserializado de forma compacta.
- `PutImageEcho` com digest ou tag contraditórios; `RepositoryDescription` malformada ou bem formada mas divergente: nome, `registryId`, ARN de outra região ou conta e `filterType` diferente de `WILDCARD`.
- Pares defensivos `StorageError` fora da tabela do modelo: `(404, 'ImageNotFoundException')`, `(403, 'IncompleteSignature')`, `(403, 'OptInRequired')`, `(413, 'RequestEntityTooLargeException')`, `(404, 'UnknownOperationException')`, `(302, '')` e `(0, '')`. São respostas roteirizadas, não comportamento hospedado demonstrado.
- Retorno de outro tipo em cada operação.

### 10.3 Bateria comum

`tests/unit/adapters/test_registry_port_contract.py`, com o fake `Registry` de `usecase_fakes` e com `EcrImageRegistry` sobre a ponte, como as baterias da CL-06 e da CL-07. Só o que as duas implementações representam, em DEV:
- `isinstance` da porta;
- `read_stable` sem `stable` devolve `digest` `None`, e a observação nomeia o ambiente e o artefato pedidos;
- `write_stable` seguido de `read_stable` devolve o digest do candidato;
- o mesmo `write_stable` de novo não levanta, e `stable` continua no candidato;
- `write_stable` de outra release move `stable`: sem CAS, o último escritor vence;
- artefatos vizinhos não se misturam (`go1-26`, `go1-26-dev`, `python3-13`);
- `AccessDenied` e `Indeterminate` injetados em `read_stable` nunca viram `None`, e a leitura seguinte funciona;
- `AccessDenied` e `Indeterminate` injetados antes do efeito em `write_stable` levantam, e `stable` fica onde estava.

Arranjo: no adapter, o teste publica os candidatos no modelo, índice e filhos, pela API pública dele; o fake não precisa de nada. Os dois recebem os mesmos objetos `ImageCandidate`, cujo digest é o SHA-256 dos bytes do índice publicado: os digests sintéticos de `usecase_fakes.release()` (`f'sha256:{number:064x}'`, `usecase_fakes.py` L31-41) não são o SHA-256 de nenhum índice publicado e fariam todo `write_stable` do adapter terminar em `RecordIntegrityError` (§6.3). Ficam fora: `copy_image`, HOM, mutabilidade, arquivamento, os retornos malformados e as contagens, que o fake não representa.

### 10.4 Cenários só do adapter

`tests/unit/adapters/test_ecr_registry.py`. "Modelo" é pela ponte; "dublê", pelo §10.2. Toda chamada confere o pedido exato e o número de operações do transporte.

| # | Cenário | E-xx | Por | Esperado |
| --- | --- | --- | --- | --- |
| S-01 | repositório sem `stable` | E-01 | modelo | `None`; 1 `describe_tag` com conta, repositório e `'stable'` exatos |
| S-02 | repositório ausente | E-02 | modelo | `Indeterminate` com "not absence"; nunca `None` |
| S-03 | 403 (`AccessDeniedException`, `ExpiredTokenException`) e 401 (`NotAuthorized`) | E-03 | modelo | `AccessDenied` |
| S-04 | `ThrottlingException` 400, `ServerException` 500, 503, `ResponseLost` | E-04 | modelo | `Indeterminate`; 1 requisição |
| S-05 | `stable` arquivado, nas duas variantes da H-03 no modelo; `ACTIVATING` | E-05 | modelo e dublê | entrada `ARCHIVED`: `RecordIntegrityError`; variante que esconde: `None`, com o teste nomeando a dependência da P-ARC; `ACTIVATING`, pelo dublê: `RecordIntegrityError` |
| S-06 | cada retorno malformado de `ImageDescription` (§10.2) | E-09 | dublê | `Indeterminate` com a violação; nunca `None` nem `ValueError` |
| S-07 | par runtime e `-dev` com digests distintos | E-13, E-38 | modelo | `go1-26-dev` lido e escrito só em `image-base-go1-26-dev` |
| S-08 | ambiente não servido; artefato fora do catálogo ou não mapeado; `image` que não é `ImageCandidate` | — | dublê sem roteiro | `ValueError`; 0 chamadas |
| S-09 | destino com conta ou região diferente da do modelo; eco de outro registry ou repositório | E-36, E-37 | modelo e dublê | nunca `None`: `AccessDenied`, `Indeterminate` ou o erro do modelo |
| S-10 | `write_stable` com sucesso | P-05, E-15 | modelo | `get_manifest` por digest com `ACCEPTED_MEDIA_TYPES`; `put_image` com o mesmo objeto de texto, o tipo devolvido, `'stable'` e o digest; 2 requisições; `read_stable` devolve o candidato |
| S-11 | `stable` já no candidato | E-16 | modelo | `ImageAlreadyExistsException` → `None`; `read_stable` confirma |
| S-12 | manifesto que não prova o digest, inclusive o mesmo JSON reserializado | E-08, E-12 | dublê | `RecordIntegrityError`; nenhum `put_image` |
| S-13 | candidato que é manifesto de imagem, não índice | E-07 | modelo | `RecordIntegrityError`; nenhum `put_image` |
| S-14 | `media_type` ausente ou não texto; `manifest` não texto, vazio ou com substituto isolado | E-07 | dublê | `Indeterminate`; nenhum `put_image`; nunca `ValueError` nem `UnicodeEncodeError` |
| S-15 | candidato ausente; falhas de outro código; contagens erradas | E-23 | modelo e dublê | `ImageNotFound`: `RecordIntegrityError`; o resto: `Indeterminate`; nenhum `put_image` |
| S-16 | filho ou camada ausente | E-10, E-11 | dublê; o modelo só confere referências de digest novo, não as do reenvio de digest existente; falta injetada no modelo é apenas complemento | `RecordIntegrityError` |
| S-17 | repositório `IMMUTABLE` sem exclusão | E-14, E-17 | modelo | `write_stable`: `RecordIntegrityError`; `check_destination`: diverge |
| S-18 | `ImageDigestDoesNotMatchException` | E-08 | dublê | `RecordIntegrityError` |
| S-19 | `PutImage` sem efeito e resposta perdida | E-18 | modelo | `Indeterminate` com "may have occurred"; `read_stable` mostra o `stable` anterior |
| S-20 | `PutImage` com efeito e resposta perdida | E-19 | modelo | `Indeterminate`; `read_stable` mostra o candidato |
| S-21 | conversão por tag ligada no modelo | E-06 | modelo | comprovar a requisição `get_manifest` só por digest, sem tag; não atribuir ao modelo conversão dos bytes de um índice, que ele não realiza nem por tag |
| S-22 | outro escritor move `stable` entre `write_stable` e `read_stable`, intercalado pela API pública (`Mock(wraps=…)`, como na CL-06) | E-15, E-21 | modelo | `read_stable` mostra o outro digest; o adapter não detecta nem compensa |
| S-23 | eco do `PutImage` contraditório | — | dublê | `Indeterminate`, com `put_sent=True` |
| S-24 | erros em `get_manifest` (`ThrottlingException`, 5xx, 403) e em `put_image` | E-04 | modelo | nenhum `put_image` depois de erro na leitura; formas do §7 |
| S-25 | verificação de destino: conforme; `IMMUTABLE`; `MUTABLE`; filtro a mais (`latest`, `*`); tipo de filtro; repositório ausente; ARN de outra região ou conta; 403; throttling; resposta malformada; divergência e não concluído juntos | E-14, E-36, E-37 | modelo e dublê | `True`, `False` ou `None`, como no §4.2; 1 requisição por artefato |
| S-26 | `copy_image` | P-08 | dublê sem roteiro | `NotImplementedError`, não `PortError`; 0 chamadas; `isinstance(adapter, ImageRegistry)` continua verdadeiro |
| S-27 | exceção do transporte fora de `StorageError` e `ResponseLost` (`RuntimeError`, `KeyError`) | — | dublê | propaga sem tradução |
| S-28 | construção: conta sem 12 dígitos, região inválida, nome fora do padrão, artefato ou nome repetido, região do transporte diferente, destinos repetidos | — | — | `ValueError` na construção |
| S-29 | mundo padrão `FakeWorld()`, H-05 refutada: tipos de índice recusados por `acceptedMediaTypes` | F1; H-05 | modelo padrão | `write_stable`: `Indeterminate`, 1 `get_manifest`, 0 `put_image`; não reduzir a constante de tipos aceitos |

Todo cenário de erro confere o relato do §7.5. Sem cenário offline próprio: E-20, porque o modelo não representa janela de consistência, e ela fica no K-06 (§8); E-22, porque a não compensação é do caso de uso, e o adapter fica coberto pelas contagens (um `put_image` por `write_stable`, só com o candidato pedido) e pelo S-24. E-25 (listagem paginada) não se aplica: a CL-13 nunca varre um repositório (§5.1). Ficam para a extensão HOM: E-24 e E-26 a E-35 (camadas, cópia, referrers e anexos) e E-39 (camadas entre repositórios).

### 10.5 Caso de uso real com o adapter ECR

`tests/unit/adapters/test_ecr_usecase.py`: o `World` de `usecase_fakes` com `ports.registry = EcrImageRegistry(...)` sobre a ponte, e `ports.states` e `ports.receipts` sobre os adapters S3 e o mesmo `FakeBucket(page_size=1)`, como no KI-06. A release tem `go1-26`, `python3-13` e `python3-14`, e `python3-14` é a testemunha ([aceite do KI-06](aceite-demonstracao-dev.md) §2). O oráculo é o mesmo cenário com o fake `Registry`: mesmas chamadas de porta, mesmo relatório e mesmos registros, salvo o texto dos erros.

**Arranjo.** As releases `r99` e `r100` das três unidades são montadas no próprio módulo, com `Release` e `ImageCandidate` de digests reais: o SHA-256 dos índices OCI publicados no modelo, cada um com os seus filhos, no repositório do próprio artefato, pela API pública do modelo (§10.3). Antes do cenário, o `stable` de cada artefato aponta para o índice de `r99`, posto pela API pública do modelo, como o estado `r99` é gravado pela porta S3 no KI-06; sem isso, o plano veria `STABLE_DIVERGED` (`rules.py` L137-138). O mundo do oráculo usa os mesmos objetos, `World.current` e o fake `Registry`. Os dois mundos trocam as portas com `dataclasses.replace`, porque `LifecyclePorts` é imutável (`usecases.py` L79-95), como faz o KI-06; `usecase_fakes.py` não muda.

| # | Análogo | Injeção no ECR | Esperado |
| --- | --- | --- | --- |
| U-01 | D-01 | nenhuma | as três `PROMOTED`; `stable` no modelo nos digests da release |
| U-02 | D-05 | outro escritor devolve o `stable` de `python3-13` ao digest de `r99`, intercalado depois do `PutImage` | `python3-13` `FAILED(READ_BACK)`; a testemunha `PROMOTED`; tentativa `CONCLUDED` |
| U-03 | D-06 | `ThrottlingException` no `DescribeImages` de `image-base-python3-13`, armada depois do `PutImage`, três vezes | `ENDED(PORT_ERROR)`; `python3-13` `UNRESOLVED(READ_BACK)`; a testemunha `NOT_STARTED`; três leituras e nenhuma reescrita |
| U-04 | D-04 | um repositório da release em `IMMUTABLE` no modelo; `check_destination` dá `passed=False`, e o contexto leva `global_gates_passed=False` | todas `REFUSED`; nenhum `PutImage` |

### 10.6 Testes do driver

`tests/unit/drivers/test_ecr_driver.py`, com o extra `aws` instalado, pela regra da CL-11 para os testes do driver S3, sem skip no ambiente da suíte. O `Stubber` responde no evento `before-call`, então o laço de tentativas do endpoint nunca roda nele, e ele valida os tipos da resposta programada (PB-01, VERIFIED). Por isso o `Stubber` cobre pedidos, respostas válidas, campos ausentes e erros, e um handler de `before-send`, que responde ou levanta dentro do laço de tentativas, cobre o número de envios e os corpos malformados (PB-05, VERIFIED).

| # | Teste | Técnica |
| --- | --- | --- |
| T-01 | a construção recusa cliente que não é ECR, de outra região, sem `Config`, só com `mode`, só com `mode` e `AWS_MAX_ATTEMPTS=9` no ambiente, e com `AWS_ENDPOINT_URL_ECR` apontando para outro endpoint sem `ignore_configured_endpoint_urls`; aceita o cliente do §3.4 com essa mesma variável definida | `mock.patch.dict(os.environ)` antes de criar o cliente, no ambiente isolado do §10.7 |
| T-02 | cada operação: `expected_params` exato, sem `maxResults`, `nextToken` nem `filter`; resposta válida convertida campo a campo; corpo `{}` dá campos `None`; listas viram tuplas | `Stubber.add_response` |
| T-03 | `ClientError` vira `StorageError(status, code, message)` com a causa, para `ImageNotFoundException`, `RepositoryNotFoundException`, `ThrottlingException`, `AccessDeniedException`, `ExpiredTokenException`, `ServerException` 500, `ImageAlreadyExistsException`, `ImageTagAlreadyExistsException`, `ImageDigestDoesNotMatchException`, `LayersNotFoundException`, `ReferencedImagesNotFoundException`, `KmsException` com `kmsError`, `InvalidParameterException` e `LimitExceededException` | `Stubber.add_client_error` |
| T-04 | um envio por chamada em `ThrottlingException` 400, `ServerException` 500, 503, 502 com corpo HTML, `ReadTimeoutError`, `ConnectTimeoutError`, `EndpointConnectionError` e `ConnectionClosedError`, inclusive com `AWS_MAX_ATTEMPTS=9` e `AWS_RETRY_MODE=legacy` | `before-send` que conta |
| T-05 | corpo 200 com estrutura como texto, número onde há lista e data inválida vira `ResponseLost`, com a causa; `TypeError` levantado antes do envio propaga sem tradução | `before-send` e o marcador |
| T-06 | `ParamValidationError` (`imageManifest` como `bytes`) e `NoCredentialsError` propagam, sem nenhum envio | cliente real com credenciais de mentira; o `NoCredentialsError` vem de um handler de `before-sign` registrado pelo teste, e a cadeia de credenciais nunca é consultada (PB-07, VERIFIED) |
| T-07 | `ClientError` ilegível vira `TransportDefect` compartilhado, com a causa; de outra operação propaga; status inteiro `0` e código textual vazio são valores transportáveis, e `bool` não é status | objeto de cliente mínimo do teste |
| T-08 | o texto de `put_image` chega igual ao `Stubber`, sem transformação | `expected_params` |
| T-09 | fábricas públicas: Config exata, região pelo padrão único, cliente apenas da sessão injetada; montagem delegada do backend registry mantém as outras entradas e traduz o check por papel; `urllib3.exceptions.HTTPError` depois de envio vira `ResponseLost`, e antes propaga | sessão/cliente de teste e handlers de evento, sem rede |

### 10.7 Segurança dos testes

Todo teste do driver roda num ambiente isolado por `mock.patch.dict(os.environ)`: o teste remove todas as variáveis `AWS_*` e `BOTO_*` herdadas e só então define `AWS_CONFIG_FILE`, `AWS_SHARED_CREDENTIALS_FILE` e `BOTO_CONFIG` para caminhos inexistentes e `AWS_EC2_METADATA_DISABLED=true`; cria sessão e cliente dentro desse ambiente, sempre com credenciais explícitas de mentira, de modo que a cadeia de credenciais nunca é consultada; substitui `botocore.endpoint.Endpoint._send` por uma função que levanta; nunca usa perfil. As variáveis que um caso exige (`AWS_MAX_ATTEMPTS` e `AWS_RETRY_MODE` no T-01 e no T-04, `AWS_ENDPOINT_URL_ECR` no T-01) são definidas pelo próprio teste dentro desse ambiente. A remoção é necessária: sem ela, a cadeia leria credenciais de `AWS_ACCESS_KEY_ID`, do arquivo de `AWS_WEB_IDENTITY_TOKEN_FILE` e de `/etc/boto.cfg` ou `~/.boto` quando falta `BOTO_CONFIG`, e o provedor de contêiner faria uma requisição HTTP própria, fora do `Endpoint._send` (PB-07, VERIFIED). Assim nenhum teste resolve credencial real nem chega à rede, inclusive ao IMDS e ao endpoint de contêiner. As sondagens deste contrato e da revisão usaram o mesmo isolamento e registraram zero tentativas de rede (Anexo A).

## 11. Conformidade hospedada mínima (KI-10)

### 11.1 Janela, identidade e recurso

- **Janela:** só depois do apply da fundação (CL-10), da CO-08 integrada e da autorização escrita do owner, que diz quem executa, com qual role, sobre quais recursos e com quais escritas ([acordo](acordo-de-trabalho.md) §11).
- **Identidade:** a role única `factory-distroless-pipeline-role`, assumida por web identity num job de `workflow_dispatch` (um workflow por conformidade; CL-10 §4.6 e §5.1), com sessão de rastreio. O primeiro passo é `sts get-caller-identity`, que precisa mostrar a conta 123456789012 e o ARN `arn:aws:sts::123456789012:assumed-role/factory-distroless-pipeline-role/<sessão>`, a forma do ARN de uma sessão de role assumida (STS-01, VERIFIED); outra identidade encerra a sessão.
- **Recurso:** só `distroless-v2-conformance`, em us-east-1, na mesma configuração dos repositórios `image-base-*` (P-MUT), e, para a H-31, o nome `distroless-v2-conformance-absent`, que não pode existir. Nenhuma chamada em `image-base-*`.
- **Permissões da classe de teste ECR da role única (CL-10 §4.8, TE-1 e TE-2; a mesma inline da classe de produção):** `ecr:DescribeImages`, `ecr:BatchGetImage` e `ecr:DescribeRepositories` no repositório `distroless-v2-conformance` e também no ARN exato de `distroless-v2-conformance-absent`, para o K-04 observar repositório ausente sem 403 (G8). Somente no repositório de conformidade existente: `ecr:PutImage`, `ecr:InitiateLayerUpload`, `ecr:UploadLayerPart`, `ecr:CompleteLayerUpload`, `ecr:BatchCheckLayerAvailability` e `ecr:BatchDeleteImage`; `ecr:UpdateImageStorageClass` só se o owner autorizar o K-15 (§14, O-3). A IaC nunca cria o nome ausente, e o read-back confirma sua ausência. Nenhuma permissão de mutação no ARN ausente.
- **Ferramentas:** o driver da CO-08 com a `Config` do §3.4 e, para as sondagens de hipótese, um cliente boto3 cru com a mesma `Config`. Sem ORAS, cosign nem token de registro. A sessão segue a regra da CL-09 §4.4 (perfil nomeado explícito; configurações do STS fixadas na sessão para a `AssumeRole` interna), que o runner implementa no próprio código, fora de `src/` (decisão de alinhamento C).

### 11.2 Imagens de teste

Geradas de forma determinística pelo harness, com bytes fixos e digests calculados, de poucos KB cada:
- **A:** índice OCI com dois manifestos OCI (`linux/amd64`, `linux/arm64`), cada um com um config JSON mínimo e uma camada (um tar gzip de um arquivo, com `mtime`, `uid` e `gid` fixos) e os `diff_ids` corretos;
- **B:** a mesma estrutura, com outra camada, e portanto outro digest;
- **S:** um único manifesto OCI de imagem, com tag: o candidato que não é índice;
- **L, opcional:** uma lista de manifestos Docker com manifestos Docker V2, para o segundo tipo de índice;
- **A-nl:** os bytes do índice A com uma quebra de linha final, só para o K-11.

O envio usa só a API do ECR, assinada por SigV4 e sem token de registro: para cada blob, `InitiateLayerUpload`, `UploadLayerPart` e `CompleteLayerUpload`; cada manifesto filho por `PutImage` sem tag e com `imageDigest`; o índice por `PutImage` com a build tag `ki10-<janela>-<nome>` e com `imageDigest`. As operações existem na API (PI-11); que o ECR aceite por elas o envio de filhos sem tag e de camadas de teste é LIKELY, e o próprio envio confirma. As tags levam a janela, porque são imutáveis.

### 11.3 Casos

| # | Caso | Decide |
| --- | --- | --- |
| K-01 | identidade; driver com `RetryAttempts == 0` em toda resposta | H-01, para o transporte escolhido |
| K-02 | `check_destination` do repositório de conformidade dá `True` | DR-02 na conta real; E-14 |
| K-03 | `read_stable` antes de qualquer `stable` dá `None` | H-30 |
| K-04 | `DescribeImages` e `BatchGetImage` no nome ausente | H-31 |
| K-05 | envio de A; `BatchGetImage` por digest com `ACCEPTED_MEDIA_TYPES`: bytes com SHA-256 igual a A, tipo OCI de índice, ecos presentes; cru: só índices, sem o parâmetro, e só os três tipos documentados | H-05, H-32; BGI-05 |
| K-06 | `write_stable(A)`; `read_stable` imediato e 20 vezes em 0, 100, 500 e 1000 ms, contando leituras antigas; o mesmo no K-08 | H-07 (E-20); PI-09 para índice |
| K-07 | `write_stable(A)` de novo, pelo caminho de `ImageAlreadyExistsException`; `read_stable` em A | Q-R3, PI-05 |
| K-08 | envio de B; `write_stable(B)`; `read_stable` em B; forma da resposta a `imageIds=[stable]`, com entradas e tags | H-13; DR-03 (`stable` se move com a exclusão) |
| K-09 | cru: `PutImage` do índice B com a build tag de A; `PutImage` do índice A com a build tag de A | H-06 |
| K-10 | cru: `PutImage` de `stable` com o `imageDigest` de A e os bytes de B dá `ImageDigestDoesNotMatchException`, e `stable` fica intocado | PI-04 |
| K-11 | cru: `PutImage` de A-nl com o `imageDigest` de A; e sem `imageDigest`, com a tag `ki10-<janela>-nl`, lendo de volta por digest | H-33; PI-08 |
| K-12 | `write_stable(S)` dá `RecordIntegrityError` antes de qualquer `PutImage`; o que o `BatchGetImage` devolve para S | W8; H-05 |
| K-13 | `write_stable` de um digest ausente dá `RecordIntegrityError`; forma exata de `images` e `failures` | H-12 para um id, em que duas ou mais imagens iguais do mesmo digest, com `failures` vazia, contam como um item, como na W2 (§6.2); H-35 |
| K-14 | cru: `imageIds=[stable]` com `maxResults`, e com `filter={'imageStatus': 'ANY'}` | H-34; DI-02, DI-03 |
| K-15 | só com autorização: arquivar a imagem com `stable`; `DescribeImages` com e sem filtro e `BatchGetImage` por digest; restaurar e cronometrar `ACTIVATING` até `ACTIVE`; `PutImage` do manifesto arquivado | H-03; §5.5 |
| K-16 | opcional: sessão com política de sessão que nega `ecr:DescribeImages`; `read_stable` levanta `AccessDenied` | H-11, em parte |
| K-17 | presença de `imageStatus` nas entradas `ACTIVE` | H-32 |
| K-18 | limpeza: `BatchDeleteImage` das imagens de teste. As arquivadas também podem ser apagadas, mas são cobradas pelo mínimo de 90 dias (ARC-01); o owner decide na janela | — |

Decide H-01 (só para o boto3), H-03 (com o K-15), H-05, H-06, H-07, H-11 em parte, H-12 para um id (imagens iguais do mesmo digest, sem falha, contam como uma, como na W2 do §6.2), H-13 e as novas H-30 a H-35. Não decide, e fica para a extensão HOM: H-02, H-04 (a CL-13 nunca lê por tag), H-08, H-09, H-10, H-14, H-15 (irrelevante com `registryId` explícito), H-16 e H-17.

### 11.4 Hipóteses novas

| # | Hipótese | Fonte | Caso |
| --- | --- | --- | --- |
| H-30 | `DescribeImages(imageIds=[{imageTag}])` num repositório existente sem a tag responde `ImageNotFoundException` 400 | DI-05, LIKELY | K-03 |
| H-31 | correspondência com M-04 do modelo KI-07: num repositório inexistente, `DescribeImages` e `BatchGetImage` respondem `RepositoryNotFoundException` 400, nunca `ImageNotFoundException` nem 200 | DI-06; precedência UNVERIFIED | K-04 |
| H-32 | `ImageDetail` e `Image` sempre trazem `registryId` e `repositoryName`; `Image` traz `imageManifestMediaType`; se `imageStatus` vem nas entradas `ACTIVE` | DI-07, BGI-02, BGI-02a, DI-08a | K-05, K-17 |
| H-33 | correspondência com H-20, M-08 e M-09 do modelo KI-07: o `PutImage` guarda os bytes enviados e, com `imageDigest`, recusa bytes de outro digest, inclusive os que só têm espaço em branco a mais | PI-04, PI-08, OCI-02 | K-10, K-11 |
| H-34 | o que o servidor responde a `imageIds` com `maxResults` ou com `filter` | DI-02, DI-03 | K-14 |
| H-35 | a resposta do `BatchGetImage` a um digest ausente: `images` vazia presente e uma falha `ImageNotFound` que liga o digest | BGI-03, RP-01 | K-13 |

### 11.5 O que o relatório decide

O relatório (`_out/kiro/ki10-<sha>/relatorio.md` e JSON, fora do Git) traz, por caso, o pedido, a resposta sanitizada, sem credencial nem token, o horário e a classificação de cada hipótese: CONFIRMADA, REFUTADA ou INCONCLUSIVA. Uma hipótese refutada que este contrato assume (H-05 na lista de tipos, H-13 na V4, H-30, H-31, H-32 na V6 e na W7, H-33) vira revisão da CL-13 antes do M3-06. O M3-06 exige K-01 a K-14 executados, nenhuma premissa da CL-13 refutada sem revisão e a H-07 sem nenhuma leitura antiga, ou a mudança do caso de uso do §8 aprovada.

## 12. Respostas às perguntas do KI-07

| # | Pergunta, em resumo | Resposta | Onde |
| --- | --- | --- | --- |
| Q-T1 | superfície de cada método | API JSON do ECR, assinada por SigV4, pelo boto3: `DescribeImages`, `BatchGetImage`, `PutImage` e `DescribeRepositories`. Nem API OCI do registry, nem ORAS, nem cosign em DEV; a cópia HOM pode precisar delas, e decide lá | §3 |
| Q-T2 | dependência | boto3 como extra opcional `aws`, só em `drivers/` (decisão de 2026-10-23); o integrador publicou o extra com `boto3==1.43.114`, `botocore==1.43.114` e `urllib3==2.8.0`, e a dependência em si (D8j) foi decidida pelo owner em 2026-10-26 ([#12 §10](https://github.com/alric-corp/alric-containers-image-base-v2/issues/12)) (§13.4). Nenhum binário nesta CL; a H-09 vai para a cópia e para a CL-14 | §3.4 |
| Q-T3 | o transporte imita operações do ECR? | sim: uma operação do ECR por chamada, com resultados tipados, como o `ReceiptTransport` | §3.2 |
| Q-T4 | onde ficam conta, região e repositório, e quem confere a configuração | na construção, pela configuração da composição; `registryId` explícito e ecos conferidos; a configuração, pela verificação de destino dentro de `global_gates_passed`, uma vez por execução, nunca a cada chamada | §4 |
| Q-E1 | forma de cada exceção e fallback | a matriz do §7: `ImageNotFoundException` é ausência só no `describe_tag`; `RepositoryNotFoundException` é `Indeterminate`; `ImageTagAlreadyExistsException` em `stable`, `ImageDigestDoesNotMatchException`, `LayersNotFoundException` e `ReferencedImagesNotFoundException` são `RecordIntegrityError`; `ThrottlingException`, `KmsException`, `LimitExceededException` e `InvalidParameterException` são `Indeterminate`; `ExpiredTokenException` é `AccessDenied`; o fallback é `Indeterminate`. A build tag no destino está na Q-C3 | §5 a §7 |
| Q-E2 | `stable` `ARCHIVED` | `RecordIntegrityError`; `imageStatus=ANY` só depois do K-14 e do K-15; o arquivamento é excluído pela IaC e pelo IAM (P-ARC), e por isso `ImageNotFoundException` é ausência | §4.3, §5.5 |
| Q-E3 | respostas que não se interpretam | `Indeterminate` com a violação nomeada (CL-06, 6.A); fato válido que a política recusa é `RecordIntegrityError`; `ListImageReferrers` com sujeito ausente vai para a cópia | §7.4 |
| Q-R1 | uma requisição por chamada; tentativas do SDK, do ORAS e do cosign | sim, com `total_max_attempts=1` e `mode='standard'`, conferidos na construção, inclusive para `ThrottlingException`; ORAS e cosign não são usados | §3.4, §8 |
| Q-R2 | as três leituras do read-back (`READ_BACK_ATTEMPTS`) são a única repetição? há espera? | sim; nenhuma espera, por falta de evidência. Se o K-06 mostrar leitura antiga, a correção é do caso de uso, com dependência injetada, nunca do adapter | §8 |
| Q-R3 | `ImageAlreadyExistsException` | retorna normalmente; o read-back decide | §6.5 |
| Q-C1 | o grafo da cópia completa | adiada para a extensão HOM: depende da profundidade que os gates de trust da CL-14 exigem (H-16) e do grafo de uma release real da V2 (D4). As primitivas já estão verificadas (Q-C1 da pesquisa) | §1.3 |
| Q-C2 | "já presente" na idempotência | adiada, pela mesma razão. Registrado: a API não tem consulta do grafo inteiro, então "presente" se define sobre primitivas por objeto, e a idempotência atual da porta pularia referrers de uma cópia parcial (E-27) | §1.3, §9 |
| Q-C3 | build tag no destino | adiada: o DEV não escreve build tag. O K-09 já mede a H-06, sem custo extra, para informar a extensão | §11.3 |
| Q-C4 | ordem | adiada; o verificado é filhos antes do índice (PI-06). A ordem dos referrers no ECR fica para a conformidade HOM | §1.3 |
| Q-C5 | quem confirma a cópia | adiada; necessariamente um caminho de leitura separado, no próprio `copy_image` ou nos gates do destino, porque o ECR não tem chamada que confirme um grafo (Q-C5 da pesquisa) | §1.3 |
| Q-C6 | cópia entre contas ou regiões | adiada; a replicação do ECR é alternativa do lado do servidor, a avaliar contra a barreira e as fases (G3, G4) antes de qualquer desenho de cliente | §1.3 |
| Q-M1 | o que o modelo representa | o que o integrador decidiu para o KI-07, mais os requisitos R-M1 a R-M8; lifecycle assíncrono fora; tags legadas do cosign como tags comuns | §10.1 |
| Q-M2 | falhas injetáveis; respostas malformadas | antes e depois do efeito, por operação; erros (status, código); falhas por item; as respostas malformadas ficam com o dublê | §10.1, §10.2 |
| Q-M3 | registry por (conta, região)? | sim, decidido; os testes de destino errado usam essa capacidade | §10.4, S-09 |
| Q-M4 | política, holds, recibos, unidades e quarentena fora; o adapter traduz o destino | confirmado | §3.1, §4.1 |
| Q-M5 | G1 só como intercalação pela API pública | confirmado, sem simular trava | §10.4, S-22 |
| Q-P1 | a frase sobre tag em mais de uma imagem | cobre só respostas contraditórias ou malformadas; o texto novo foi publicado pelo integrador | §9 |
| Q-P2 | de onde vêm os bytes originais e como se prova | leitura por digest no mesmo repositório e SHA-256 igual ao digest do candidato; a assinatura é da CL-14 | §6.3, §9 |

## 13. Arquivos, mudança do integrador e aceite

### 13.1 CO-08 (Kiro)

- **Novos:**
  - `src/distroless_factory/adapters/ecr_registry.py`: constantes, tipos e `Protocol` do transporte (§3.2), `RegistryDestination`, `image_base_repositories`, `RepositoryCheck` e `EcrImageRegistry`;
  - `src/distroless_factory/drivers/ecr.py`: `Boto3EcrTransport`, `client_config(region)` e `new_ecr_client(session, region)` (§3.4);
  - `tests/unit/adapters/ecr_model_transport.py` (ponte), `tests/unit/adapters/test_registry_port_contract.py` (bateria comum), `tests/unit/adapters/test_ecr_registry.py` (S-01 a S-29) e `tests/unit/adapters/test_ecr_usecase.py` (U-01 a U-04);
  - `tests/unit/drivers/test_ecr_driver.py` (T-01 a T-09); `tests/unit/drivers/__init__.py` já existe na base, desde `30235dd`.
- **Alterados:** `tests/unit/adapters/scripted_transport.py`, só com as quatro operações e o atributo `region` (§10.2); e, por delegação do integrador depois da CO-07 integrada, `src/distroless_factory/composition.py`, somente sua entrada de backend `registry`, e `tests/unit/test_composition.py`, somente a asserção da recusa padrão (CL-12/CL-14, sem CL-13) e os testes associados à entrada registry. Nenhuma outra asserção do módulo ou outro módulo de teste da CO-07 é alterado.
- **Mudança exata da composição (G2):** substituir `registry: None` no mapa padrão da CL-09 por um construtor `Backend(session, configuration)` da assinatura publicada. Na montagem DEV, a configuração já validou conta/região e `configuration.registry.repository_prefix == 'image-base-'`. Ele cria `client = new_ecr_client(session, configuration.region)`, `transport = Boto3EcrTransport(client, region=configuration.region)`, `destination = RegistryDestination(environment=configuration.environment, registry_id=configuration.account, region=configuration.region, repositories=image_base_repositories(catalog_artifacts()), transport=transport)` e `registry = EcrImageRegistry((destination,))`. Devolve `BackendParts(port=registry, checks=(check,))`, com um único callable sem argumentos, executado somente por `destination()`, nunca durante a montagem. Esse `check` faz uma única chamada a `registry.check_destination(configuration.environment, catalog_artifacts())`: a assinatura do §4.1 devolve um `RepositoryCheck` agregado único, não uma tupla de resultados por artefato. A chamada cobre os 24 artefatos e faz exatamente um `DescribeRepositories` por repositório (§4.2). O callable converte esse agregado em um `DestinationCheck(check='registry-repositories', ...)`: `passed` `True`/`False`/`None` vira `PASSED`/`FAILED`/`NOT_CONCLUDED`, a permissão é `ecr:DescribeRepositories`, e o detalhe não vazio resume o catálogo conferido e inclui os `findings` existentes, em ordem. Não há cache nem 24 chamadas ao check completo. As importações dos módulos de adapter/driver ficam locais a essa montagem; a composição não importa boto3/botocore. Não altera assinaturas, passos, esquema de configuração, CLI, mapa de `releases`/`verifier`, combinação dos checks ou admissão. A única mudança observável fora do backend é a recusa padrão do passo 4: ela deixa de nomear CL-13 e continua nomeando CL-12/CL-14, sem carregar o SDK. A CO-08 ajusta exclusivamente essa asserção em `tests/unit/test_composition.py` e acrescenta ali os testes da entrada registry; demais testes desse módulo ficam intactos, e os demais testes da delegação ficam nos arquivos novos da CO-08.
- **Intocados:** `ports.py`, cujas docstrings do §9 o integrador já publicou (§13.3); `model.py`, `identity.py`, `rules.py` e `usecases.py`; `usecase_fakes.py`; `s3_receipts.py`, `s3_states.py` e os codecs; `tests/reference_s3/**` e `tests/reference_ecr/**`, do Kiro; `tests/architecture/**`, `pyproject.toml`, `policies/**` e todo `__init__.py`, inclusive `adapters/__init__.py`, `drivers/__init__.py` e `tests/unit/drivers/__init__.py`, que só o integrador altera (§13.4); workflows e infraestrutura.

### 13.2 KI-10 (Kiro)

- O harness opt-in e o gerador determinístico das imagens de teste em `hosted/ecr_conformance/run_conformance.py` e `hosted/ecr_conformance/images.py`, fora de `tests/`, paralelos a `hosted/s3_conformance/` (decisão G9).
- O relatório em `_out/kiro/ki10-<sha>/`, ignorado pelo Git (§11.5).
- Nenhuma mudança em `src/` nem em `tests/`.
- A execução hospedada é um job de `workflow_dispatch` que assume a role única, um workflow por conformidade (decisão do owner de 2026-11-04). O workflow não faz parte desta emenda: não é criado nem redesenhado aqui, e o runner não muda.

### 13.3 Mudança do integrador

Feita: o integrador aplicou as docstrings do §9 em `src/distroless_factory/lifecycle/ports.py` no commit que publica este contrato, sem mudar assinatura, tipo ou fake. A suíte não muda: nenhum teste lê docstring. Nenhuma tarefa altera `ports.py`.

### 13.4 Dependências de integração

- **Fronteiras e extra (satisfeita, publicada pelo integrador):** em `tests/architecture/test_boundaries.py`, a capacidade não pura `drivers` pode importar `adapters` e `lifecycle`, e cada módulo dela importa `PURE_STDLIB` e só o que `DRIVER_MODULES` lhe concede, pelo nome pontuado exato. `drivers.ecr`: nenhum módulo da stdlib além de `PURE_STDLIB`; de terceiros, `boto3`, `botocore` e `urllib3`. `FORBIDDEN_BUILTINS` vale também em `drivers`, inclusive `open`; só `composition` e os módulos de `drivers` importam `drivers`, inclusive por importação tardia dentro de função, e só `cli` importa `composition`. `hashlib` está entre as extras de `adapters`, para a prova do §6.3 (§14, I-2). O extra `aws` de `pyproject.toml` é `boto3==1.43.114`, `botocore==1.43.114` e `urllib3==2.8.0`; a dependência em si (D8j) foi decidida pelo owner em 2026-10-26 ([#12 §10](https://github.com/alric-corp/alric-containers-image-base-v2/issues/12)). Uma concessão nova é mudança do integrador: o contrato que precisar de outro módulo o pede, e a tarefa nunca altera o arquivo.
- **CL-11 integrada (CO-06):** a regra que roda os testes do driver sem skip, com o extra `aws` instalado.
- **KI-07 integrado**, cumprindo os requisitos R-M1 a R-M8 do §10.1.
- **Ordem (decisão de alinhamento E):** a fila é CO-06, CO-05, CO-07 e CO-08, e a CO-08 só começa com o KI-07 integrado; o KI-10 vem depois da CO-08, na janela do owner (§11.1). A implementação dessa fila é do Kiro e a revisão do Codex (decisão C1 do owner de 2026-10-26, que substitui a atribuição da decisão E quanto a quem implementa e revisa, sem alterar a ordem).
- **Composição da CL-09:** chama `check_destination` com os 24 artefatos do catálogo, converte o `RepositoryCheck` no registro de check da CL-09, por papel, e o combina pela regra `gates_passed` (§4.2; §14, I-8); cria o cliente com a `Config` do §3.4. A CO-08 escreve somente a entrada registry e os ajustes/testes delimitados em `tests/unit/test_composition.py`, depois da CO-07 integrada, com as fábricas públicas de `drivers.ecr` (§3.4, §13.1; decisão G2); não há pendência de interface ou de responsável em I-8(d).

### 13.5 Aceite (gate único, na integração)

**Defeitos materiais (bloqueiam):**
1. Arquivo fora das listas do §13.1; dependência de runtime no núcleo; `adapters` importando `drivers`, boto3 ou botocore; `src` importando `tests`.
2. `isinstance(adapter, ImageRegistry)` falso, ou um método que termina fora das quatro formas da porta, salvo o `ValueError` de entrada antes de qualquer chamada, o `NotImplementedError` de `copy_image` e o defeito que propaga. Um `ValueError` depois da primeira chamada ao transporte é defeito.
3. Pedido diferente do §3.4 em qualquer operação: parâmetro a mais (`maxResults`, `nextToken`, `filter`), `registryId` ausente, manifesto transformado.
4. Mais requisições que o §8: `read_stable` com mais de 1; `write_stable` com mais de 2 ou mais de 1 `PutImage`; um `PutImage` depois de falha em W1 a W9, na codificação ou na prova; `check_destination` com mais de 1 por artefato; `copy_image` com alguma.
5. Uma linha do §4.2, do §5.2, do §6.2, do §6.5 ou do §7 com outro resultado, ou sem teste, pelo modelo ou, nas respostas malformadas, pelo dublê.
6. A prova sem o SHA-256 do texto recebido, ou o `PutImage` com outro texto que não o recebido.
7. O driver aceita cliente de outro serviço, de outra região, com endpoint diferente do regional do ECR, ou sem `total_max_attempts=1` e `mode='standard'`; envia mais de uma vez em algum caso do T-04; traduz erro de credencial ou de validação de parâmetro; não traduz o corpo malformado depois do marcador; captura `BotoCoreError` ou `Exception`.
8. Algum teste resolve credencial real, usa perfil ou chega à rede.
9. A bateria comum falha no fake ou no adapter, ou U-01 a U-04 divergem do oráculo.
10. Suíte completa em 3.12 e 3.15, editável e instalada fora da raiz, com falha ou skip.
11. Captura ampla no adapter, ou `message`, `__cause__` ou `str(error)` usados para decidir.

**Observações não bloqueantes (vão para o backlog do roadmap §8):** redação das mensagens além dos campos do §7.5; organização interna dos testes; nomes privados; diagnóstico a mais; a mudança do módulo das exceções (I-4).

A entrega traz o relatório do §10 do [acordo](acordo-de-trabalho.md), com as observações não bloqueantes do próprio autor. Nada desta CL vai para a AWS antes da janela do KI-10, e a demonstração (M3-06) espera o §11.5.

## 14. Decisões pendentes, com recomendação, e decididas pelo integrador

| # | Decisão | Quem | Recomendação | Bloqueia |
| --- | --- | --- | --- | --- |
| O-1 | permissões da `factory-distroless-pipeline-role` no ECR | owner, pela CL-10 | **ALINHADA com a CL-10** pelo integrador (decisão de alinhamento E): exatamente as quatro ações da P-IAM, `ecr:DescribeImages`, `ecr:BatchGetImage`, `ecr:PutImage` e `ecr:DescribeRepositories`, nos repositórios `image-base-*` (o prefixo é o limite de recursos, sem restrição aos 24 artefatos atuais; CL-10 §4.7); nada de exclusão (`BatchDeleteImage`, `DeleteRepository`), `UpdateImageStorageClass`, `PutImageTagMutability` nem `PutLifecyclePolicy`. O que o verificador real precisar no registry (CL-14 e M3-11: token do registro, download de camadas, referrers) entra pela CL-14: o `ExecutePromotion` chama o verificador no mesmo `promote` (`usecases.py` L529-532), com a identidade da composição. A operator/pipeline, agora a **role única**, e sua única inline, sem managed policy, foram provisionadas externamente por decisão do owner; a trust atual usa GitHub OIDC com IDs fixos e `refs/heads/*` (CL-10 §4.6), sem principal IAM local e sem distinguir workflow. A role e a trust existem no IAM, mas workflow, executor da janela, push e autorização operacional continuam etapas explícitas | read-back da role externa e janela, antes da operação |
| O-2 | lifecycle dos repositórios DEV | owner, pela CL-10 P-3 e pela M4-10 | a proposta e as alternativas ficam na CL-10 §10.4/P-3: proteger `stable`, reter as 100 imagens mais recentes com build tag, sem regras `untagged`, `any` ou `transition`; alternativa, nenhuma regra até a M4-10. Esta CL não escolhe uma política diferente nem declara a decisão do owner tomada | apply da fundação |
| O-3 | escopo da classe de teste ECR da role única | owner, pela CL-10 | as permissões do §11.1 (CL-10 TE-1 e TE-2), só no repositório de conformidade e no nome ausente; `UpdateImageStorageClass` lá, para o K-15, segue **fora** da inline até decisão do owner e emenda própria, com custo mínimo de 90 dias sobre poucos KB | KI-10 |
| O-4 | criptografia dos 25 repositórios | owner | `AES256`, como na V1 | apply da fundação |
| I-1 | corpo que o botocore não consegue analisar vira `ResponseLost`, pelo marcador `before-parse` | integrador, com a CL-11 | **DECIDIDA** (decisão de alinhamento C): adotada nos dois drivers. `AttributeError`, `TypeError` ou `ValueError` levantados pela chamada do SDK depois que o marcador disparou viram `ResponseLost`; antes dele, propagam como defeito. Na CL-11, é uma regra adicional do driver S3, com um teste de corpo de sucesso estruturalmente malformado | nada |
| I-2 | `hashlib` nas extras de `adapters` | integrador | **DECIDIDA e publicada** (decisão de alinhamento A): `hashlib` está entre as extras de `adapters`, e `drivers.ecr` tem a sua concessão: nenhum módulo da stdlib além de `PURE_STDLIB`; de terceiros, `boto3`, `botocore` e `urllib3` (§13.4) | nada |
| I-3 | timeouts | integrador, com a CL-11 | **DECIDIDA** (decisão de alinhamento C): 10 s para conectar e 30 s para ler, iguais nos três serviços (S3, ECR e STS); o K-06 registra as latências | nada |
| I-4 | módulo das exceções `StorageError` e `ResponseLost` | integrador | **DECIDIDA** (decisão de alinhamento C): `StorageError` e `ResponseLost` continuam em `adapters/s3_receipts.py` | — |
| I-5 | a verificação de destino listar imagens arquivadas: `DescribeImages` sem `imageIds`, com `filter={'imageStatus': 'ARCHIVED'}`, forma documentada | integrador | não agora; decidir depois do K-15. Se o ECR devolver a entrada `ARCHIVED` com `imageIds`, a V9 basta; se a esconder, adotar esta listagem ou a variante B | — |
| I-6 | aceitar a lista de manifestos Docker como índice | integrador | sim: é índice (OCI-01), e o custo é nulo | — |
| I-7 | correção da H-07, se o K-06 achar leitura antiga | integrador e owner | espera injetada antes do primeiro read-back, ou releitura de divergência no caso de uso, com mudança da CL-05A §5.1 | M3-06 |
| I-8 | alinhamento com a CL-09, redigida em paralelo | integrador | **DECIDIDA em (a), (b), (c), (d) e (e)** (decisão de alinhamento B): (a) a composição converte `RepositoryCheck` no registro de check da CL-09, por papel, e a CL-09 tem um só tipo de registro de check; (b) e (c) `check_destination` sobre os 16 artefatos do catálogo (18 desde a decisão do owner de 2026-11-10), com uma requisição `DescribeRepositories` por repositório, porque a lista mista não é documentada (DR-01; CL-09 O-8); (e) regra única para toda leitura de gate: 401, 403, 5xx, resposta perdida, resposta não interpretável e status ou código sem linha própria são não concluído (`None`, N2), e só um fato confirmado diferente do esperado reprova (`False`, A2-13); a CL-09 O-2 fica decidida assim, com o 403 não concluído. **(d) DECIDIDA** (G2): a CO-08 entrega `client_config(region)` e `new_ecr_client(session, region)` em `drivers.ecr` e, depois da CO-07 integrada, somente a entrada registry em `composition.py` e a asserção/testes delimitados de `tests/unit/test_composition.py`, nos limites exatos de §13.1; a composição não importa botocore | nada de interface pendente; a composição real chega com a CO-08 |
| I-9 | conferência do endpoint esperado e `ignore_configured_endpoint_urls=True` nos clientes S3 e STS | integrador, com a CL-11 e a CL-09 | **DECIDIDA** (decisão de alinhamento C): `ignore_configured_endpoint_urls=True` e conferência do endpoint regional esperado nos clientes S3, ECR e STS; a mesma sobreposição de endpoint (PB-06) desviaria recibos, estados e a conferência de identidade | nada |

## 15. Emenda HOM: retenção das imagens no ECR e recovery (2026-11-24)

Esta seção **acrescenta**. Nada do §1 ao §14 foi apagado: as frases que ela supera para HOM continuam no lugar, marcadas "superado por §15". Para DEV, a premissa P-RET (§4.3) e a decisão O-2 (§14) valem sem mudança.

### 15.1 Escopo e limites

- **Só HOM.** É a extensão HOM que a linha "HOM" do §1.3 anunciava, limitada à retenção. A cópia (`copy_image`) e o grafo de cópia continuam com a extensão HOM da promoção (#42).
- **Fonte:** RD-06(b) do Owner, 2026-11-24, transcrita pela coordenação na #41 (comentário 7122082119); a RD-08(a) (sem KMS) está em 7113629036. Handoff do Codex 7123062986 e evidência de código 7123063019 (#42).
- **Não autoriza** `terraform apply`, criação de recurso, exclusão de imagem, alteração de lifecycle real nem ativação de workflow HOM. **Não muda nenhuma permissão:** `ecr:PutLifecyclePolicy`, `ecr:BatchDeleteImage` e as demais proibições do §4.9 da CL-10 (PR-4) continuam valendo para a role única. Qualquer permissão que o mecanismo escolhido venha a exigir da identidade de promoção HOM (por exemplo, escrever tags) é decisão própria do Owner, na matriz de identidades; esta emenda não a concede.
- **O contrato fixa requisito, critério de aceitação e o que fica fail-closed. Não escolhe o mecanismo.** Onde o mecanismo é escolha em aberto, o texto diz "mecanismo a definir pela implementação, com o requisito acima". A infraestrutura é da #41 (PR #258); a promoção e o recovery, da #42.

### 15.2 O que a decisão exige

> RD-06(b), literal: "Manter as três últimas imagens promovidas por repositório image-base HOM (uma stable, duas anteriores para recovery), com expiração automática das excedentes e preservação integral dos manifestos multi-arquitetura, assinaturas, SBOMs, attestations e referrers das releases mantidas. Não aplicar ingenuamente `countNumber=3` sobre todos os manifestos do repositório. A lifecycle deve respeitar a semântica de promoção bem-sucedida e recovery da Factory, não apenas a data de push. Avaliar tags específicas de retenção e lifecycle nativa, preservando a publicação por digest e a autoridade da tag stable."

**Janela de retenção de HOM:** por repositório `image-base-*`, a release que tem a tag `stable` e as **duas** releases promovidas com sucesso imediatamente anteriores. Isso fixa a janela de retenção que a KI-41 (RT-16 e RD-06) deixava pendente (superado por §15). A **janela de execução** do recovery (identidade, role, janela e executor) é pendência nominal do KI-28 e **não** é fixada aqui.

### 15.3 Por que contagem de manifests e data de push não demonstram a garantia

Fatos conferidos no código integrado e nas decisões anteriores:

1. A publicação em HOM é **por digest**: nenhum `imageTag` é enviado; só o índice ativo recebe a tag `stable`. A promoção move somente `stable`, depois dos holds, e verifica por read-back (`hom_promotion`; `publish` em `pipeline/hom/oci.py`).
2. Os filhos `amd64` e `arm64`, as assinaturas, os SBOM, as attestations e os demais referrers **não têm tag**. Uma regra por contagem de imagens com tag não os enxerga. **Verificado:** uma imagem referenciada por uma lista de manifestos não expira antes dela (CL-10 [F36], VERIFICADO); os filhos de um índice mantido ficam protegidos pelo índice enquanto ele existir. **Não verificado:** se uma regra `untagged` ou `any` seleciona referrers de um sujeito vivo (CL-10 [F37] e KI-41 RQ-11, NÃO VERIFICADO); por isso essa regra continua proibida sem o caso hospedado (C-4). A release anterior perde a tag `stable` na promoção seguinte e fica com o índice sem tag.
3. **Verificado:** quando um índice expira, os artefatos que o referenciam (referrers) expiram em até 24 horas (CL-10 [F36], VERIFICADO). Os filhos dele, que só estavam protegidos pelo índice, ficam órfãos e **permanecem** enquanto nenhuma regra os selecionar (KI-41 PR-02 e CF-06). Expirar só o índice de uma release que saiu da janela de retenção não reduz o armazenamento dos filhos: a garantia de crescimento controlado exige uma regra que alcance os filhos da quarta release e **não** alcance os de nenhuma release mantida. Essa regra ainda não existe e depende do caso hospedado e do preview (C-4).
4. **Contagem de manifests:** o número de manifests de uma release varia com o número de SBOMs, attestations e referrers. N manifests não são 3 releases.
5. **Data de push:** a release que tem a tag `stable` pode ser antiga. Expirar por idade apagaria a release ativa. A própria RD-06(b) diz que a data de push não basta.
6. O ECR não sabe o que é "promoção bem-sucedida"; quem sabe é a promoção, pelo recibo `PROMOTED` e pelo read-back (CL-05A, CO-02).

Logo, **nenhuma regra por contagem de manifests ou por data de push é aceita como prova** desta garantia, e `countNumber=3` aplicado ao repositório todo é proibido (RD-06(b)).

### 15.4 Requisitos

**C-1, identidade de promoção bem-sucedida.** Só uma promoção com recibo `PROMOTED` e read-back verificado entra na conta das três. Uma promoção que falhou ou ficou incompleta **não conta nas três** e não desloca uma release mantida (a closure copiada dela continua protegida pelo C-8).

**C-2, marca de retenção que acompanha a closure inteira.** Cada release mantida tem uma **marca de retenção** cobrindo **todos** os membros da closure: o índice multi-arquitetura, os filhos `amd64` e `arm64`, as assinaturas, os SBOM, as attestations e **todos** os referrers (inclusive os que apontam para outros referrers). Em nenhum instante pode existir um membro de closure mantida sem a marca enquanto a lifecycle puder selecioná-lo. Cada membro **comprovadamente** carrega a marca, e o conjunto marcado é comparado com o grafo da closure; a forma da prova (leitura de cada membro ou outra) é mecanismo a definir pela implementação. **Mecanismo a definir pela implementação** (tag específica de retenção, outro, ou combinação), com o requisito acima.

**C-3, as três releases.** A regra que escolhe quais são as três (e, por exclusão, quais saem da janela de retenção) usa a identidade de C-1, não a idade nem a contagem de manifests. **Mecanismo a definir pela implementação.**

**C-4, a lifecycle respeita a closure.** A lifecycle nativa **não expira nenhum membro de closure retida**, qualquer que seja o número de SBOMs, attestations e referrers. Ela só expira closures **inteiras** de releases fora da janela de retenção, o índice e também os filhos e os referrers dela (crescimento controlado), por regra que se demonstre, no preview, que não alcança nenhum membro de closure retida nem o candidato em curso (C-8). Regra `untagged` ou `any` em `image-base-*` **continua proibida** (KI-41 §6.1, item 1) até as **duas** condições: (a) o caso hospedado do RT-09 (EM-06 da KI-41), que mostra quais itens sem tag a regra seleciona quando há referrers de sujeito vivo; e (b) a demonstração no preview deste contrato (15.5). **O preview não substitui o caso hospedado: é condição adicional.** Os membros órfãos de uma promoção que falhou ou ficou incompleta não expiram por esta emenda (C-8); a regra para eles exige demonstração própria.

**C-8, o candidato até o `write_stable` (reposição do P-RET para HOM).** O índice candidato copiado para HOM e os filhos, assinaturas, SBOM, attestations e referrers dele continuam presentes **da cópia até o read-back de `stable` e o recibo `PROMOTED`**. A closure copiada e ainda sem marca de retenção (promoção em curso, ainda não bem-sucedida) **não é alcançada por nenhuma regra de expiração**, e continua assim se a promoção falhar ou ficar incompleta, até haver regra demonstrada para esse caso. É o requisito do P-RET do §4.3 (candidato e filhos presentes até `write_stable` e o read-back), que a emenda de HOM repõe aqui e que não depende de contagem de imagens. Se a closure faltar, W4 aplica a recusa já contratada, sem novo `PutImage`. Fail-closed: estado inconclusivo da closure em curso não expira.

**C-5, publicação por digest e autoridade.** A publicação continua por digest, e a tag `stable` continua a **única** autoridade de qual release está ativa. A marca de retenção **nunca** é lida como autoridade de release ativa, não substitui `read_stable` nem o recibo, e não muda a ordem da promoção (holds, escrita de `stable`, read-back, recibo).

**C-6, compatibilidade com a mutabilidade.** Os repositórios continuam `IMMUTABLE_WITH_EXCLUSION` com exatamente a exclusão `stable` (P-MUT). Uma marca que seja tag **não amplia** esse filtro: ou é imutável, ou a emenda da P-MUT é explícita e revisada. A marca nunca é escrita pelo build nem por DEV.

**C-7, fail-closed.** Marca ausente, ilegível, incompleta ou inconsistente com o grafo: a closure é **tratada como retida** (nada dela expira) e o recovery dela é recusado com causa nomeada, nunca reconstruído em silêncio. Estado inconclusivo da lifecycle ou do preview: nenhuma expiração.

### 15.5 Aceitação: lifecycle preview e contraprovas

Antes de qualquer aplicação da lifecycle de HOM, e depois dela nas etapas operacionais autorizadas, com o preview nativo e o read-back. **O caso hospedado do RT-09 (EM-06) continua exigido antes de qualquer regra `untagged` ou `any`; o preview é condição adicional, não substituto.**

1. **Pelo menos quatro releases** no mesmo repositório, com **closures de tamanhos diferentes** (por exemplo, uma com um SBOM e uma attestation, outra com vários referrers, inclusive referrer de referrer).
2. As **três mantidas** ficam intactas **por membro**; a quarta (a mais antiga) expira **inteira**; nenhuma closure fica pela metade.
3. **Recuperação da segunda e da terceira**: a leitura completa da closure (índice, filhos, referrers) tem sucesso depois do preview.
4. **Falha e incompletude da marca**: um membro de closure mantida sem marca, uma marca de closure incompleta, uma marca que falhou ao escrever. Em todos, nada da closure expira e o recovery recusa.
5. **Contraprovas (mutantes) que têm de falhar o teste:** `countNumber=3` sobre o repositório todo; contagem de manifests; seleção por data de push; regra `untagged` ou `any` sem o caso hospedado do RT-09 ou sem a demonstração do C-4; preview aceito no lugar do caso hospedado; release `stable` antiga expirada por idade; promoção que falhou contada entre as três; closure copiada e ainda sem marca, antes do `write_stable`, selecionada pelo preview (C-8); filhos da quarta release que permanecem sem regra.
6. A leitura da configuração da lifecycle (read-back) é igual ao que o preview avaliou.

### 15.6 Recovery

O recovery de uma release da janela de retenção exige a closure completa e os registros obrigatórios (KI-28 §9). Fora da janela de retenção, ou com closure incompleta, o recovery é **recusado**. A janela de retenção aprovada é a das três releases (a janela de execução do recovery segue pendência nominal do KI-28); "recovery dentro da janela de retenção aprovada" é garantia do Owner.

### 15.7 O que esta emenda não escolhe

O mecanismo da marca, a regra de seleção das três, o formato do preview, a forma de escrever e ler a marca, e qualquer permissão nova. Tudo isso é da implementação (#41 e #42), com os requisitos e a aceitação acima, e com revisão independente dupla (S3, ECR, estados e IAM). Também não escolhe regra para o **crescimento sem teto** dos órfãos de promoção que falhou ou ficou incompleta e dos filhos da quarta release enquanto não houver regra que os alcance sem alcançar release mantida: eles não expiram (fail-closed declarado) e isso é dado conhecido e pendência com dono (KI-41 §12, ND-09).

### 15.8 Reconciliação

- **P-RET (§4.3) e O-2 (§14):** o texto é de DEV e continua. Para HOM, a regra das 100 builds da CL-10 §10.4 não se aplica; vale este §15, e o requisito do P-RET (candidato e filhos presentes até `write_stable` e o read-back) é reposto para HOM pelo C-8.
- **P-ENC e O-4:** `AES256` também em HOM, sem KMS e sem chave, alias ou grant (RD-08(a)); valem para HOM sem ramo opcional; o tratamento de erro do §7 não muda.
- **D4:** sem conflito. A marca é escrita pela promoção HOM; o build por unidade e a publicação em DEV não mudam. A frase da KI-41 "uma proteção por tag mudaria a CL-13 e a D4" fica **superada**: muda esta CL-13, não a D4.
- **CL-10:** a retenção de S3 e a autoridade da lifecycle estão no §14 dela.
- **Pin da fundação:** a lifecycle de um repositório `image-base-*` e a criptografia dele entram em `repository_control_hashes`, conferido pelo `foundation_preflight` na promoção e na aprovação HOM (CL-10 §14.6, item 5). Instalar a lifecycle ECR muda esse hash e exige **novo pin revisado**; sem ele, a promoção e a aprovação HOM recusam (fail-closed).

## Anexo A. Fatos externos

IDs da pesquisa verificada do integrador (`research-ecr/`), com as fontes oficiais. DI-08a e BGI-02a refinam fatos da pesquisa pela leitura das cópias locais das páginas; PB-01 a PB-05 são as sondagens deste contrato; PB-06, PB-07 e STS-01 vêm da revisão adversarial (`review-cl13/`).

| ID | Fato | Fonte | Estado |
| --- | --- | --- | --- |
| DI-01 | `DescribeImages`: `repositoryName` obrigatório; `registryId` opcional ("default registry"); `imageIds` de 1 a 100 `{imageDigest?, imageTag?}`; resposta com `imageDetails` e `nextToken`; erros `ServerException`, `InvalidParameterException`, `RepositoryNotFoundException`, `ImageNotFoundException` | API_DescribeImages; modelo L342-357, L1941-1983 | VERIFIED |
| DI-02 | `maxResults` e `nextToken` não podem ser usados com `imageIds`; o botocore não impede | API_DescribeImages; modelo L1957-1964 | VERIFIED; a reação do servidor, UNVERIFIED |
| DI-03 | sem `filter.imageStatus`, só `ACTIVE`; nada diz o que `filter` faz com `imageIds` | API_DescribeImagesFilter; modelo L1934-1937 | UNVERIFIED |
| DI-04 | `ImageNotFoundException` (400): "does not exist in the specified repository"; entre as quatro operações, só o `DescribeImages` a declara | API_DescribeImages; modelo L2745-2752 | VERIFIED |
| DI-05 | o gatilho de `ImageNotFoundException` não é descrito; a V1 dependia dele para tag ausente | API_DescribeImages; V1 `lifecycle.py` L66-77 | LIKELY |
| DI-06 | `RepositoryNotFoundException` (400): "check the spelling … correct registry"; declarada pelas quatro operações | páginas das quatro operações; modelo L4391-4401 | VERIFIED |
| DI-07 | todos os membros de `ImageDetail` são opcionais; `imageStatus` é `ACTIVE`, `ARCHIVED` ou `ACTIVATING` | API_ImageDetail; modelo L2598-2663 | VERIFIED |
| DI-08a | os exemplos oficiais com o mesmo digest em duas entradas (referência) e com uma entrada de duas tags (guia de retag) são listagens sem `imageIds`; a resposta de exemplo da referência não traz `imageStatus` | API_DescribeImages, Example (pedido `{"repositoryName": "hello-repository"}`); userguide image-retag (`describe-images --repository-name`); cópias em `research-ecr/text/aws-docs/` | VERIFIED |
| BGI-01 | `acceptedMediaTypes` documenta como válidos só os manifestos Docker V1, Docker V2 e OCI; `MediaType` é texto sem enum, e o botocore envia os tipos de índice | API_BatchGetImage; modelo L1197-1221, L3580-3586; sondagem da pesquisa | VERIFIED |
| BGI-02 | resposta com `images` (`registryId`, `repositoryName`, `imageId`, `imageManifest`, `imageManifestMediaType`) e `failures`; todo membro opcional; `imageManifest` chega como `str`, e o UTF-8 dele é idêntico ao original | API_Image; modelo L1222-1234, L2542-2567; sondagem da pesquisa | VERIFIED |
| BGI-02a | as amostras de resposta de 2016 do `BatchGetImage` e do `PutImage` não trazem `imageManifestMediaType`; a sintaxe da resposta o traz | API_BatchGetImage e API_PutImage (Sample Response); cópias em `research-ecr/text/aws-docs/` | VERIFIED |
| BGI-03 | `failureCode` num enum de 11 valores, sem descrição por código; código desconhecido passa pelo botocore | API_ImageFailure; modelo L2695-2710; sondagem da pesquisa | VERIFIED |
| BGI-04 | o `BatchGetImage` não declara `ImageNotFoundException`: a ausência é falha por item | API_BatchGetImage; modelo L57-63 | VERIFIED |
| BGI-05 | na amostra de 2016 do `BatchGetImage`, o SHA-256 de `imageManifest` é igual ao digest declarado | API_BatchGetImage (Sample Response); sondagens da pesquisa | LIKELY, quanto a bytes exatos em geral |
| BGI-06 | por tag, o ECR pode converter o manifesto; por digest, não há conversão | userguide image-manifest-formats | VERIFIED |
| PI-01 | `PutImage`: `imageManifest` obrigatório; `imageManifestMediaType`, `imageTag`, `imageDigest` e `registryId` opcionais; nenhum parâmetro de precondição | API_PutImage; modelo L658-679, L3769-3810 | VERIFIED |
| PI-02 | o botocore exige `str` em `imageManifest` (`bytes` dá `ParamValidationError`) e serializa com `ensure_ascii`; o texto decodificado é igual ao original; uma reserialização compacta dá outro digest | botocore/serialize.py:430-453; sondagem da pesquisa | VERIFIED |
| PI-03 | o botocore confere só obrigatórios, tipos e mínimos; padrões, máximos e enums não | botocore/validate.py:73-87, 314-328 | VERIFIED |
| PI-04 | `ImageDigestDoesNotMatchException` (400), só no `PutImage` | API_PutImage; modelo L2669-2676 | VERIFIED; "sem efeito", LIKELY |
| PI-05 | `ImageAlreadyExistsException` e `ImageTagAlreadyExistsException` (400), com os textos citados no §6.5; precedência não documentada | API_PutImage; userguide image-tag-mutability; modelo L2575-2585, L2973-2980 | VERIFIED; a precedência, UNVERIFIED (H-06) |
| PI-06 | `LayersNotFoundException` e `ReferencedImagesNotFoundException` (400); `PutImage` depois das camadas; imagens antes da lista de manifestos | API_PutImage; userguide docker-push-multi-architecture-image | VERIFIED |
| PI-07 | `KmsException` (400, com `kmsError`), `LimitExceededException` (400) e `ServerException` (500) | API_PutImage; modelo L3122-3133, L3406-3416, L4617-4628 | VERIFIED |
| PI-08 | a amostra do `PutImage` envia o manifesto com quebra de linha final e declara o digest da versão sem ela | amostras de API_PutImage e API_BatchGetImage; sondagens da pesquisa | UNVERIFIED |
| PI-09 | retag documentado para V2S2: `batch-get-image` e `put-image` com a nova tag, digest inalterado | userguide image-retag | VERIFIED; para índice, UNVERIFIED |
| PI-10 | fonte secundária: o ECR valida o `mediaType` de manifestos que não são índice no `PutImage` | https://github.com/aws/aws-cli/issues/8620 | UNVERIFIED |
| PI-11 | cotas: `PutImage` 10/s, `BatchGetImage` 2.000/s, operações de envio de camadas; nenhuma linha para `DescribeImages` | userguide service-quotas | VERIFIED |
| DR-01 | `DescribeRepositories` com até 100 nomes; com nomes, sem paginação; lista mista não documentada | API_DescribeRepositories; modelo L389-403, L2035-2068 | VERIFIED; a lista mista, UNVERIFIED |
| DR-02 | `Repository`: ARN, `registryId`, nome, `imageTagMutability` (4 valores) e `imageTagMutabilityExclusionFilters` (1 a 5 `{filterType: WILDCARD, filter}`) | API_Repository; API_ImageTagMutabilityExclusionFilter; modelo L4222-4260, L2985-3027 | VERIFIED |
| DR-03 | o guia ainda diz "tag immutability affects all tags" e documenta as exclusões na mesma página | userguide image-tag-mutability | VERIFIED |
| DR-04 | os 17 nomes decididos (os 2 novos de 2026-11-10 e os 6 da D11, #211, ficaram fora da sondagem; o PY-04 da CL-10 confere os 25 offline), `stable` e as build tags cabem nos padrões do modelo e da OCI | sondagem `check_names.py` da pesquisa; modelo L4368-4373 | VERIFIED |
| GAT-01 | a API do ECR é JSON 1.1 assinada por SigV4; as quatro operações não precisam do token de registro | API_GetAuthorizationToken; modelo L3-15 | VERIFIED |
| EP-01 | us-east-1 resolve para `api.ecr.us-east-1.amazonaws.com`; a região é escolhida só pelo endpoint | sondagem da pesquisa; modelo L3-15 | VERIFIED |
| IAM-01 | ações `ecr:DescribeImages`, `ecr:BatchGetImage`, `ecr:PutImage` e `ecr:DescribeRepositories`; `ecr:UpdateImageStorageClass` pela convenção de nomes | AmazonEC2ContainerRegistryPowerUser; API_ListImageReferrers | VERIFIED; a última, LIKELY |
| ERR-01 | erros comuns e status: `AccessDeniedException` 403, `ExpiredTokenException` 403, `NotAuthorized` 401, `ThrottlingException` 400, `ServiceUnavailable` 503 e outros | API CommonErrors | VERIFIED |
| ERR-02 | o modelo não traz status de exceção; o status só vem do fio; existem `ValidationException` e `ValidationError` | modelo; páginas da API | VERIFIED |
| ERR-03 | as exceções comuns não são modeladas e chegam como `ClientError` simples | botocore/errorfactory.py:17-42, client.py:1088-1094 | VERIFIED |
| BC-01 | `ClientError` expõe `Error.Code`, sem namespace, `Error.Message` e `ResponseMetadata.HTTPStatusCode` | botocore/exceptions.py:523-551, parsers.py:727-761 | VERIFIED |
| BC-03 | corpo de erro que não é JSON dá código numérico (`'502'`, `'400'`) | botocore/parsers.py:296-313, 769-779 | VERIFIED |
| BC-04 | com uma tentativa, toda mensagem diz `reached max retries: 0` | botocore/retries/standard.py:468-482 | VERIFIED |
| NX-01 | timeouts e conexões são subclasses de `ConnectionError` ou de `HTTPClientError` do botocore | botocore/exceptions.py:94-158 | VERIFIED |
| NX-02 | credencial, região e validação de parâmetro são outras subclasses de `BotoCoreError` | botocore/exceptions.py:160-205, 363 | VERIFIED |
| NX-03 | o urllib3 não repete; timeouts padrão de 60 s | botocore/httpsession.py:514, config.py:308-309 | VERIFIED |
| RT-01 a RT-05 | modo padrão `legacy` (5 tentativas) e `standard` (3); `Config` prevalece sobre o ambiente; `total_max_attempts=1` envia uma vez em qualquer ambiente; o `adaptive` tem limitador do lado do cliente | botocore/configprovider.py, args.py:596-644, data/_retry.json, retries/standard.py; boto3 guide retries; SDK reference feature-retry-behavior; sondagens da pesquisa | VERIFIED |
| RP-01 | o botocore não valida respostas: chaves ausentes, texto iterado em caracteres, `null` em lista, enums desconhecidos e digests contraditórios passam | botocore/parsers.py:343-364, 685-709; sondagem da pesquisa | VERIFIED |
| OCI-01 | tipos de índice: OCI e lista de manifestos Docker | OCI image-spec v1.1.1 media-types.md:7-8, 41-54 | VERIFIED |
| OCI-02 | digests sobre os bytes exatos; o registry guarda os bytes exatos enviados | OCI image-spec v1.1.1 descriptor.md; distribution-spec v1.1.1 spec.md:480, 488 | VERIFIED; que o ECR siga, UNVERIFIED |
| OCI-03 | uma tag designa um manifesto | OCI distribution-spec v1.1.1 spec.md:150-166 | VERIFIED |
| ARC-01 | imagem arquivada não é puxada (404), é descrita com `ARCHIVED` e volta por restauração ou novo envio; a duração mínima de armazenamento é de 90 dias, e apagá-la antes, por `batch-delete-image`, é cobrado como 90 dias | userguide archive-image; API_UpdateImageStorageClass | VERIFIED |
| ARC-02 | lifecycle com `expire` e `transition`; filho de índice protegido; a V1 só expirava | userguide LifecyclePolicies, lifecycle_policy_parameters; V1 `infra/ecr` | VERIFIED |
| REF-01 | referrers são imagens separadas e aparecem no `describe-images` | userguide images; AWS Open Source Blog sobre OCI 1.1 no ECR | LIKELY |
| PB-01 | `Stubber`: `add_response` valida os tipos contra a forma de saída (um texto em `imageTags` dá `ParamValidationError`) e aceita `{}`; `add_client_error` dá `ClientError` simples para `ThrottlingException` e a classe modelada para `ImageAlreadyExistsException`, os dois com código e status; responde em `before-call`, sem o laço de tentativas | botocore/stub.py:194-198, 225-351, 428-452; client.py:1061-1078; `draft-cl13/probe-default.json` | VERIFIED |
| PB-02 | `client.meta.config.retries` mostra a configuração efetiva: com `AWS_MAX_ATTEMPTS=9`, `{'mode': 'standard'}` vira 9 tentativas; a forma fixada continua em 1; `legacy` com `max_attempts=0` vira `total_max_attempts=1` | `draft-cl13/probe-default.json`, `probe-env-max9.json`, `probe-marker.json` | VERIFIED |
| PB-03 | corpo 200 malformado: estrutura como texto dá `AttributeError`; número onde há lista dá `TypeError`; data inválida dá `ValueError`, todos de dentro da chamada; escalares de outro tipo passam | botocore/parsers.py:349-354, 686-704; utils.py:976; `draft-cl13/probe-types.json`, `probe-default.json` | VERIFIED |
| PB-04 | `before-parse` dispara depois que a resposta chega e antes da análise: com o marcador, os casos do PB-03 levantam com ele ligado; um `TypeError` antes do envio e um `ReadTimeoutError` levantam com ele desligado | botocore/endpoint.py:308-317; `draft-cl13/probe-marker.json` | VERIFIED |
| PB-05 | um handler de `before-send` responde ou levanta dentro do laço de tentativas do endpoint, sem rede | botocore/endpoint.py:194-233, 277-288 | VERIFIED |
| PB-06 | `AWS_ENDPOINT_URL_ECR`, `AWS_ENDPOINT_URL` e `endpoint_url` no arquivo de configuração mudam `client.meta.endpoint_url` sem mudar `region_name`; `Config(ignore_configured_endpoint_urls=True)` mantém o endpoint regional `https://api.ecr.us-east-1.amazonaws.com` | botocore/configprovider.py:995-1005, 1039-1041, 1072-1082; config.py:208-209; args.py:391-405; `review-cl13/probe-endpoint.json` e `probe-endpoint2.json` | VERIFIED |
| PB-07 | a cadeia de credenciais desta versão tem os provedores `env`, `assume-role`, `assume-role-with-web-identity`, `sso`, `shared-credentials-file`, `login`, `custom-process`, `config-file`, `ec2-credentials-file`, `boto-config`, `container-role` e `iam-role`; `boto-config` lê `/etc/boto.cfg` e `~/.boto` quando falta `BOTO_CONFIG`; o provedor de contêiner busca por uma `URLLib3Session` própria, fora do `Endpoint._send`; um `NoCredentialsError` levantado num handler de `before-sign` propaga sem nenhum envio | botocore/credentials.py:1185-1192, 1489-1513; utils.py:3072-3088; `review-cl13/probe-results.json` (P7) | VERIFIED |
| STS-01 | `GetCallerIdentity` de uma sessão de role assumida devolve `Arn` na forma `arn:aws:sts::<conta>:assumed-role/<role>/<sessão>` | `https://docs.aws.amazon.com/STS/latest/APIReference/API_GetCallerIdentity.html` (exemplo de resposta; cópia em `review-cl13/dl-sts/`, SHA-256 `e914c87a934c5fb054fd4b429e928feac26559f38fa93d49cf3cdd01822098ff`) | VERIFIED |

**Fontes.**
- Referência da API do ECR: `https://docs.aws.amazon.com/AmazonECR/latest/APIReference/API_<Nome>.html`, para DescribeImages, DescribeImagesFilter, ImageDetail, BatchGetImage, Image, ImageFailure, PutImage, DescribeRepositories, Repository, ImageTagMutabilityExclusionFilter, GetAuthorizationToken, UpdateImageStorageClass e ListImageReferrers; e `https://docs.aws.amazon.com/AmazonECR/latest/APIReference/CommonErrors.html`.
- Guia do usuário do ECR: `https://docs.aws.amazon.com/AmazonECR/latest/userguide/<página>.html`, para image-manifest-formats, image-retag, image-tag-mutability, archive-image, LifecyclePolicies, lifecycle_policy_parameters, service-quotas, docker-push-multi-architecture-image e images.
- Política gerenciada: `https://docs.aws.amazon.com/aws-managed-policy/latest/reference/AmazonEC2ContainerRegistryPowerUser.html`.
- SDK: `https://boto3.amazonaws.com/v1/documentation/api/latest/guide/retries.html`, `https://boto3.amazonaws.com/v1/documentation/api/latest/guide/error-handling.html` e `https://docs.aws.amazon.com/sdkref/latest/guide/feature-retry-behavior.html`.
- STS: `https://docs.aws.amazon.com/STS/latest/APIReference/API_GetCallerIdentity.html`.
- OCI: `https://github.com/opencontainers/distribution-spec/blob/v1.1.1/spec.md` e `https://github.com/opencontainers/image-spec/tree/v1.1.1` (descriptor.md, media-types.md, image-index.md).
- Secundária: `https://github.com/aws/aws-cli/issues/8620`.
- Local: botocore e boto3 1.43.114 em `/Library/Frameworks/Python.framework/Versions/3.15/lib/python3.15/site-packages/`, com o modelo em `botocore/data/ecr/2015-09-21/service-2.json.gz`.
- Sondagens PB: `draft-cl13/probes/cl13_probe.py`, `cl13_probe_types.py` e `cl13_probe_marker.py`, rodadas com `python3.15 -I` sob `env -i`, com credenciais explícitas de mentira, `AWS_CONFIG_FILE` e `AWS_SHARED_CREDENTIALS_FILE` inexistentes, `AWS_EC2_METADATA_DISABLED=true`, proxy morto e `Endpoint._send` substituído por uma função que recusa: zero tentativas de rede. A sondagem da revisão `review-cl13/probes/review_probe.py` usou o mesmo isolamento, mais `BOTO_CONFIG` inexistente e um guarda em `socket.connect`; `endpoint_probe.py` e `endpoint_probe2.py` só criam clientes, sob `env -i` e com `Endpoint._send` substituído: zero tentativas de rede.
