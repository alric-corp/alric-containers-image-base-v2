# Contrato CL-08 — políticas e relógio (`PolicyProvider` por arquivos e `Clock`)

| Informação | Valor |
| --- | --- |
| Data | 2026-10-23 |
| Estado | CONSOLIDADO OFFLINE para publicação pelo integrador; revisão adversarial e decisões A–G pertinentes incorporadas. CO-05 não iniciada. D5, a unidade Python e o soak DEV foram confirmados pelo owner em 2026-10-26 (opção A, #12 §10): só a V2 como produtor aceito, `python3-14` e soak 0; em 2026-11-10 (rodada 88, ponto 4), o owner ampliou a política DEV para as nove unidades do catálogo (doze desde a D11, de 2026-11-19, #211), com os dois membros e soak 0 (#122); em 2026-11-21, pela D51, o HOM deixou de ter piso de soak e o `HOM.json` passou a `soak_hours` 0 (#233, §5.5); as demais confirmações do §14 continuam pendentes |
| Base | v2-00/claude-foundation no commit que publica este contrato (filho de 30235dd). Esse commit acrescenta a `30235dd` a regra de fronteira por módulo (§2.2), o extra `aws` com `urllib3`, as docstrings da CL-13 em `ports.py`, os quatro arquivos `policies/**` (§5.4, §6.4, §7.5) e a correção do acordo; a árvore técnica revisada de `885841d` tem 636 testes, 0 skips, em 3.12 e 3.15 (F22); isso não antecipa o resultado de uma futura integração. Código e testes foram lidos em `bd0a24d` (632 testes, F09) e são iguais nessa base, salvo `ports.py`, `tests/architecture/test_boundaries.py` e `pyproject.toml`, citados nela, e os dois `__init__.py` de `drivers`, novos; documentos lidos em `0f433f3`, iguais em `30235dd` |
| Regras herdadas | D-A1, D-A2, D-A3, D-A4, D-A9, D-A10, D-A11, D-A12 e D-A13 (propostas do integrador de 2026-10-23, sujeitas a veto do owner); acordo §2 (escritor único), §8 (regras técnicas) e §11 (limites vigentes); a regra de fronteira por módulo que o integrador publicou em `tests/architecture/test_boundaries.py` (decisão A; §2.2), nunca redefinida; o rigor da leitura estrita do G2 §8.1 item 2, **sem** a forma canônica dos registros (§1.2) |
| Tarefa | CO-05 (Kiro, com revisão do Codex; decisão C1 do owner de 2026-10-26), roadmap M1-04, M1-05 e M3-08; é o item 1 do AWS-2 (roadmap §5); na fila única, depois da CO-06 e antes da CO-07 (decisão E; §2.2) |
| Responsáveis | contrato, arquivos `policies/**` e arquivos centrais: Claude; implementação e testes: Kiro Crew (CO-05); revisão independente da parte de identidade (§6): Codex (decisão C1 do owner de 2026-10-26: o Kiro Crew implementa e o Codex revisa; antes a implementação era do Codex e a revisão da identidade do Kiro) |
| Gate de aceite | um só, na integração (§13): defeito material bloqueia; observação editorial vai para o backlog do roadmap (§8 dele), sem nova rodada |

Consolidação preparada pelo Codex a pedido do owner, a partir dos rascunhos do integrador de 2026-10-23. Esta proposta incorpora correções da revisão de `885841d` e aguarda integração controlada; não declara implementação nem abre janela AWS. As confirmações do owner indicadas no contrato continuam pendentes.

Objetivo: a V2 passa a ler a política de promoção de cada ambiente, os produtores aceitos e a quarentena em arquivos versionados no próprio repositório, num formato nativo da V2 (D-A11), validados por inteiro antes de qualquer chamada de porta, e ganha os dois relógios que a composição (CL-09) injeta. "Pronto" é o critério do roadmap M1-04: as políticas da demonstração lidas e validadas antes de qualquer porta.

As marcas `F01` a `F22` remetem à §16, que dá a fonte e o estado de verificação de cada fato externo.

## Resumo normativo

**Entrega (CO-05, Kiro; revisão do Codex, decisão C1 do owner de 2026-10-26).** `FilePolicies`, o `PolicyProvider` sobre os quatro arquivos de `policies/`, lidos uma vez na construção e validados por inteiro antes de qualquer chamada de porta; o leitor `PolicyDirectory`; os relógios `SystemClock` e `FixedClock`; os testes das matrizes L, P, I, Q, R, S e C e da bateria U (§11).

**Conferir primeiro:**

1. Leitura estrita na ordem do §4.2, com os 26 códigos do §4.4: UTF-8 sem BOM, até 8 níveis, propriedade repetida, número não inteiro e inteiro de mais de 16 dígitos recusados.
2. `PolicyConfigurationError` deriva de `Exception`, nunca de `ValueError` nem de `PortError`; `code`, `name` e `field` exatos (§4.3).
3. Promoção: unidades com membros explícitos, em ordem canônica; `units: []` só com `enabled: false`; `soak_hours` inteiro, de 0 a 8760 nos dois ambientes desde a D51 (§5.5; antes, do piso do ambiente a 8760), conferido mesmo desligada (§5).
4. Produtores com IDs inteiros de 1 a 2^53−1, `repository_id` e `repository` únicos, sem alias (§6); arquivo de quarentena obrigatório, digest por `DIGEST.fullmatch`, `date` nunca comparada com o relógio (§7).
5. Snapshot: cada arquivo lido uma vez, na ordem de `POLICY_FILES`, até o primeiro erro; depois, nenhuma leitura, relógio ou porta; `provenance` com o SHA-256 dos bytes lidos (§8).
6. Leitor: só `os.lstat`, `os.open` (`O_RDONLY`, `O_NOFOLLOW`, `O_NONBLOCK`, `O_CLOEXEC`), `os.fstat`, `os.read` e `os.close`; nenhuma escrita, listagem ou link abaixo da raiz; até 1 048 576 bytes (§9).
7. Relógio: `SystemClock` em `timezone.utc`; `FixedClock` só com `tzinfo is timezone.utc` (§10).
8. Fronteira publicada pelo integrador (§2.2): `drivers.policy_files` com `hashlib`, `os`, `pathlib` e `stat`; `drivers.clock` com `datetime`, único leitor do relógio; nenhum terceiro; `FORBIDDEN_BUILTINS`, inclusive `open`, também em `drivers`.
9. Suíte completa em 3.12 e 3.15 com o extra `aws` instalado: 0 falhas, 0 skips, nenhum teste da base perdido (§13, item 10).

**Arquivos.** Só os dez arquivos novos do §12.1. `policies/**`, `tests/architecture/**`, `pyproject.toml`, `ports.py` e os `__init__.py` são do integrador, já publicados, e a CO-05 não os altera (§12.2, §12.3).

**Dependências.** Fila CO-06 → CO-05 → CO-07 → CO-08 (decisão E; implementação pelo Kiro e revisão pelo Codex desde a decisão C1 do owner de 2026-10-26, sem alterar a ordem): a CO-05 parte do SHA do integrador que integra a CO-06 e contém esta publicação, com a confirmação do D5 registrada (roadmap §7). O owner confirmou D5, a unidade Python `python3-14` e o soak DEV 0 em 2026-10-26 (opção A, #12 §10).

**Fora.** Composição, raiz das políticas e relatório (CL-09); verificador e digests de plataforma ou de referrers (CL-14); conteúdo e habilitação da política HOM (M2-06, M3-13); renomeação de produtor; AWS, credencial e Terraform (§12.4, §15). **Emendado em 2026-11-22 (#233):** desde a emenda de 2026-11-21, os bytes do `HOM.json` estão neste contrato (§5.5). Continuam fora a habilitação da política HOM e as unidades dela.

## 1. Escopo

### 1.1 O que entra

1. `FilePolicies`, implementação de `PolicyProvider` (`ports.py:200-214`) feita de quatro arquivos do repositório da V2, lidos uma vez, na construção, e validados por inteiro antes de qualquer chamada de porta.
2. A leitura estrita, pura, em `adapters/` (`policy_codec.py` e `file_policies.py`), com a interface de leitor injetada `PolicySource`.
3. O leitor de arquivos `PolicyDirectory` e os relógios `SystemClock` e `FixedClock` na capacidade não pura `drivers/` (D-A10).
4. O formato e o conteúdo inicial de `policies/promotion/DEV.json`, `policies/promotion/HOM.json`, `policies/producers.json` e `policies/quarantine.json` (§5.4, §6.4, §7.5), já publicados pelo integrador (decisão D).

### 1.2 O que não muda

- As portas `Clock` e `PolicyProvider` (`ports.py:191-214`), o modelo (`DIGEST`, `MAXIMUM_SOAK`, `Environment.minimum_soak`, `PromotionPolicy`: `model.py:29-31, 84-93, 161-177`), as identidades (`UnitId`, `ProducerIdentity`: `identity.py:151-201`), o catálogo, as regras, os casos de uso e os fakes.
- Nenhuma compatibilidade com o formato da V1 (D-A11). Os arquivos da V1 em `87e59b4` (`policies/pipeline/promote-dev.json`, `promote-hom.json`, `policies/release/promotion-quarantine.json`, `signing-identities.json`) são recusados como estão (P20, I13, Q12), nunca convertidos.
- A forma canônica dos registros (G2 §8.1 item 2) **não** vale para as políticas, e os helpers de `json_records.py` não são reusados: exigem bytes ASCII canônicos e levantam `RecordIntegrityError`, que é um `PortError` (`json_records.py:90-104`). A preparação do Codex já apontava esse risco (`preparation.txt:19-20`).

### 1.3 Decisões aplicadas

| Decisão | Base |
| --- | --- |
| Formato próprio da V2, esquemas fechados, formatação humana, carregados uma vez num snapshot; arquivo malformado é erro de configuração antes de qualquer porta | D-A11 |
| Os detalhes do formato: nomes de campos, unidades com membros explícitos, horas inteiras, limites, ordem das conferências, códigos de erro e a classe do erro | especificação desta CL dentro de D-A11, com veto possível do owner |
| Arquivos em `policies/`, no repositório da V2, publicados pelo integrador com o conteúdo de §5.4, §6.4 e §7.5 | D-A11; roadmap M1-04; decisão D do alinhamento, DECIDIDO em 2026-10-23 (o owner confirmou D5, a unidade Python `python3-14` e o soak DEV 0 em 2026-10-26, opção A, #12 §10); o `DEV.json` foi ampliado para as nove unidades do catálogo em 2026-11-10 (#122) e para as doze em 2026-11-19 (D11, #211), fora do §5.4, pela exceção do owner do §14, decisão 5; o `HOM.json` teve o `soak_hours` trocado de 6 para 0 em 2026-11-21 (#233, §5.5), pela segunda exceção registrada na mesma decisão 5 |
| Parsing puro em `adapters/`; arquivos e relógios em `drivers/`, com as concessões por módulo da regra de fronteira publicada pelo integrador (§2.2); só `composition` e os módulos de `drivers` importam `drivers` | D-A10; decisão A do alinhamento, DECIDIDO em 2026-10-23 |
| Produtores aceitos: só a V2 (`repository_id` 1424800881, `owner_id` 178685987) | D-A3, consequência da destruição da V1; D5 confirmada pelo owner em 2026-10-26 (opção A, #12 §10) |
| HOM fora deste lote: a política HOM nasce desabilitada | D-A2 |
| Relógio do sistema em UTC e relógio fixo | D-A11 |
| Nenhum passo desta CL escreve na AWS, roda Terraform ou usa credencial | D-A12; acordo §11 |
| Kiro Crew implementa e testa; Codex revisa a identidade; um gate (decisão C1 do owner de 2026-10-26) | D-A13; acordo §1 |
| Ordem: uma só fila, CO-06 → CO-05 → CO-07 → CO-08; implementação do Kiro e revisão do Codex | ordem pela decisão E do alinhamento, DECIDIDA em 2026-10-23 (§2.2); implementação/revisão pela decisão C1 do owner de 2026-10-26, que substitui a atribuição da decisão E quanto a quem implementa e revisa, sem alterar a ordem |
| A suíte da CO-05 roda com o extra `aws` instalado (`boto3==1.43.114`, `botocore==1.43.114`, `urllib3==2.8.0`) e nunca pula; o código da CO-05 não importa o SDK | decisão A do alinhamento (extra publicado pelo integrador em `pyproject.toml`; a dependência em si segue com o owner, D8j); D-A9 |
| O soak continua: piso de 6 h em HOM e de 0 h em DEV, teto de 8760 h. **Emendado em 2026-11-21 (D51, #233):** o campo e o teto continuam, e o piso passa a 0 h nos dois ambientes (§5.5) | modelo (`model.py:31, 90-93`); "Manter o soak", decisão do owner relatada pela preparação do Codex (`preparation.txt:51-52`), não verificada pelo integrador |

### 1.4 Diferenças com a V1 (preparação do Codex, itens 1 a 7)

| # | Diferença (`preparation.txt:22-36`) | Resolução nativa da V2 | Onde |
| --- | --- | --- | --- |
| 1 | a V1 lista `frameworks`; o modelo usa unidades completas em ordem canônica | lista de unidades, cada uma com os membros explícitos | §5.1, §5.2 |
| 2 | a V1 exige lista não vazia; `PromotionPolicy(units=())` aceita vazio | vazio só é válido com `enabled: false` | §5.2 (`EMPTY_SCOPE`) |
| 3 | a V1 aceita `soak_hours` fracionário; o modelo recebe `timedelta` | horas inteiras; `timedelta(hours=n)` | §5.2, §5.3 |
| 4 | IDs textuais e `previous_names` na V1 | inteiros JSON; nenhum alias | §6.2, §6.5 |
| 5 | quarentena por repositório na V1; a porta devolve um conjunto global | conjunto global de digests | §7.3 |
| 6 | o leitor da V1 devolve quarentena vazia sem o arquivo | arquivo ausente é `MISSING_FILE` | §7.2 |
| 7 | caminhos, I/O, cache, coerência e tradução de erros sem contrato | leitor, snapshot e erro de configuração | §4, §8, §9 |

## 2. Camadas, fronteira e ordem

### 2.1 Camadas

| Módulo | Capacidade | Pode importar | I/O e relógio |
| --- | --- | --- | --- |
| `adapters/policy_codec.py` | `adapters` (pura) | `dataclasses`, `datetime`, `enum`, `json`, `re`; `lifecycle.identity`, `lifecycle.model` | nenhum |
| `adapters/file_policies.py` | `adapters` (pura) | `dataclasses`, `re`, `typing`; `adapters.policy_codec`; `lifecycle.identity`, `lifecycle.model` | nenhum: lê só pela `PolicySource` injetada |
| `drivers/policy_files.py` | `drivers` (não pura) | `hashlib`, `os`, `pathlib`, `stat` (a concessão deste módulo, §2.2); `adapters.file_policies`, `adapters.policy_codec` | lê arquivos; não lê o relógio |
| `drivers/clock.py` | `drivers` (não pura) | `datetime` (a concessão deste módulo, §2.2) | lê o relógio, único módulo em `CLOCK_READERS` (§2.2); nenhum arquivo |

- A entrada `adapters` atual (`test_boundaries.py:18-26`) já admite os dois módulos puros, sem mudança: o teste de fronteira, rodado sobre um esboço numa cópia de rascunho, não acusou nada em `adapters` (F07), também na base de publicação (F22).
- `hashlib` passou a constar dessa entrada (CL-13 §6.3; decisão A), mas os dois módulos puros desta CL não o importam: o SHA-256 de cada arquivo é calculado pelo leitor, em `drivers/`, onde os bytes são lidos, e chega pronto em `PolicyFile.sha256`; o lado puro confere só a forma do valor.
- Nenhum dos dois módulos de `drivers/` importa `boto3`, `botocore`, `urllib3` ou `s3transfer`, nem na importação (R11), e as concessões deles não incluem terceiros (§2.2): o código da CO-05 não depende do extra `aws` (D-A9). A suíte da base depende: o extra `aws` de `pyproject.toml` (`boto3==1.43.114`, `botocore==1.43.114`, `urllib3==2.8.0`; decisão A) fica instalado no venv, porque, com a CO-06 integrada antes da CO-05 (§2.2), os testes do driver S3 falham na importação sem ele, nunca pulam (CL-11, ambiente de testes; F18).

### 2.2 Regra de fronteira: a regra por módulo publicada pelo integrador

A CL-08 **não cria capacidade nem regra de fronteira**, e a CO-05 nunca altera `tests/architecture/**`. **DECIDIDO** (decisão A do alinhamento do integrador, 2026-10-23): o integrador publicou em `tests/architecture/test_boundaries.py`, no commit que publica esta CL, a regra única por módulo, no lugar da regra de `30235dd` e do delta que esta CL propunha sobre o rascunho da CL-11. `DRIVER_CAPABILITIES = {'drivers': {'adapters', 'lifecycle'}}`; os módulos de `drivers` importam `PURE_STDLIB` e só o que `DRIVER_MODULES` concede a cada um, pelo nome pontuado exato:

| Módulo | Contrato | Biblioteca padrão além de `PURE_STDLIB` | Terceiros |
| --- | --- | --- | --- |
| `drivers.s3` | CL-11 | `base64`, `hashlib`, `threading`, `urllib.parse` | `boto3`, `botocore`, `urllib3` |
| `drivers.s3_configuration` | CL-09 | `threading` | `boto3`, `botocore`, `urllib3` |
| `drivers.sts` | CL-09 | nenhum | `boto3`, `botocore`, `urllib3` |
| `drivers.ecr` | CL-13 | nenhum | `boto3`, `botocore`, `urllib3` |
| `drivers.policy_files` | CL-08 | `hashlib`, `os`, `pathlib`, `stat` | nenhum |
| `drivers.clock` | CL-08 | `datetime` | nenhum |

- `drivers.clock` é o único módulo em `CLOCK_READERS`: nenhum outro módulo de capacidade lê o relógio.
- `FORBIDDEN_BUILTINS` vale também em `drivers`, inclusive `open`.
- Só `composition` e os módulos de `drivers` importam `drivers` (`test_only_the_composition_root_and_the_drivers_import_the_drivers`, que também pega importação tardia dentro de função); só `cli` importa `composition`.
- `adapters` tem `hashlib` entre as extras (CL-13 §6.3).
- Uma concessão nova é mudança do integrador; o contrato que precisar de outro módulo da biblioteca padrão o pede, e a tarefa nunca altera o arquivo.

Para a CO-05, a regra fica assim:

1. `drivers/policy_files.py` importa `hashlib`, `os`, `pathlib` e `stat`, pelos nomes exatos (`import hashlib`, `import os`, `import stat`, `from pathlib import Path`), além de `adapters` e `lifecycle`; o teste compara o nome pontuado, e `import os.path` é recusado;
2. `drivers/clock.py` importa só `datetime` e é o único módulo do pacote que lê o relógio;
3. `FORBIDDEN_BUILTINS` vale em `drivers` (`test_boundaries.py:58-60`): a CO-05 não precisa de `open`;
4. nenhuma capacidade pura nem ponto de entrada além de `composition` importa `drivers`; as duas concessões desta CL não incluem terceiros, e a de `drivers/s3.py` continua sem `os`.

Verificado (F22): na árvore técnica revisada de `885841d`, os 13 testes de fronteira passam em 3.12.13 e 3.15.0 com os esboços da CL-08 e da CL-11, e 18 violações injetadas são recusadas; `policy_codec.py` importando `hashlib` deixou de ser recusado pelo teste, porque `adapters` ganhou `hashlib` (§2.1).

**Ordem. DECIDIDO** (decisão E do alinhamento): uma só fila, CO-06 (CL-10, Terraform, e CL-11, driver S3) → CO-05 (esta CL) → CO-07 (CL-09) → CO-08 (CL-13, depois do KI-07 integrado); a implementação é do Kiro e a revisão do Codex (decisão C1 do owner de 2026-10-26, que substitui a atribuição da decisão E quanto a quem implementa e revisa, sem alterar a ordem). A CO-05 parte do SHA do integrador que (a) integra a CO-06; (b) contém o commit que publica esta CL, com a regra acima, o extra `aws` e os arquivos `policies/**`, sobre `30235dd`, que já criou `src/distroless_factory/drivers/__init__.py` (só docstring) e `tests/unit/drivers/__init__.py`; (c) registra a confirmação do D5, que o roadmap exige antes da CO-05 (roadmap §7).

### 2.3 Requisitos para a composição (CL-09)

- Uma invocação constrói exatamente um `FilePolicies(PolicyDirectory(<raiz absoluta de policies/>))`, antes de qualquer chamada de porta (D-A11); recomendado também antes de criar qualquer cliente AWS. Um `PolicyConfigurationError` encerra a invocação sem nenhuma chamada de porta, com o código de saída e a mensagem que a CL-09 definir.
- O mesmo snapshot entra em todo `LifecyclePorts` da invocação: plano, replanejamento sob a trava e reconciliação.
- O relatório leva `policies_dir` como escrito no arquivo de configuração e `FilePolicies.provenance`, com os digests dos bytes lidos; a raiz absoluta resolvida é a usada por `PolicyDirectory` (CL-09; decisão G12; roadmap M2-11).
- A CL-09 decide de onde vem a raiz (arquivo de configuração) e se um `FixedClock` pode ser usado fora dos testes (§10.2; §14, item 4). Decidido no alinhamento (decisão C): o `policies_dir` da CL-09, relativo ao diretório do arquivo de configuração, é resolvido para caminho absoluto antes do `PolicyDirectory`. `policies/` fica na raiz do repositório, fora do pacote instalado, que só leva `src/` (`pyproject.toml:25-26`): a raiz chega sempre explícita, nunca deduzida do local do pacote.

## 3. Interfaces

Assinaturas exatas. Docstrings e mensagens em inglês (acordo §8).

```python
# src/distroless_factory/adapters/policy_codec.py
SCHEMA_VERSION = 1
MAX_NESTING = 8                  # objects and lists, counted outside strings
MAX_INTEGER_DIGITS = 16          # digits of a JSON integer literal, sign excluded
MAX_PRODUCER_ID = 2 ** 53 - 1
REASON_LIMIT, AUTHOR_LIMIT = 1000, 100


class PolicyErrorCode(StrEnum):
    """Why a policy file was refused (CL-08 §4.4). Values are part of the report contract."""
    # MISSING_FILE ... INVALID_DATE: exactly the 26 values of §4.4, in its order, value == name


class PolicyConfigurationError(Exception):
    """A policy file cannot be used. Raised before any port call; never a ValueError or a PortError."""

    def __init__(self, code: PolicyErrorCode, name: str, detail: str, field: str = '') -> None: ...
    # attributes: code, name, field, detail; str(): '<name>#<field>: <CODE>: <detail>'


@dataclass(frozen=True)
class QuarantineEntry:
    """One quarantined image digest and why (CL-08 §7)."""

    digest: str                  # sha256:<64 lowercase hex>
    reason: str
    author: str
    date: date                   # datetime.date; never compared with a clock


def decode_promotion(name: str, environment: Environment, content: bytes) -> PromotionPolicy: ...
def decode_producers(name: str, content: bytes) -> tuple[ProducerIdentity, ...]: ...
def decode_quarantine(name: str, content: bytes) -> tuple[QuarantineEntry, ...]: ...
# name only identifies the file in errors; environment is the one the file name declares
# (TypeError if it is not an Environment); QuarantineEntry checks its own fields in
# __post_init__ (the rules of §7.1, and type(date) is date) and raises ValueError, which
# the decoder never reaches (it checks first).
```

```python
# src/distroless_factory/adapters/file_policies.py
PRODUCERS_FILE = 'producers.json'
QUARANTINE_FILE = 'quarantine.json'
MAX_POLICY_BYTES = 1_048_576


def promotion_file(environment: Environment) -> str:
    """'promotion/<ENV>.json', relative to the policies root; TypeError unless an Environment."""


POLICY_FILES: tuple[str, ...]    # promotion_file(e) for e in Environment, then PRODUCERS_FILE, QUARANTINE_FILE


@dataclass(frozen=True)
class PolicyFile:
    """The exact bytes of one policy file and their SHA-256, as the source read them."""

    name: str                    # one of POLICY_FILES
    content: bytes
    sha256: str                  # 64 lowercase hex characters


@runtime_checkable
class PolicySource(Protocol):
    """Reads one policy file by its name relative to the policies root."""

    def read(self, name: str) -> PolicyFile:
        """The file, or PolicyConfigurationError (MISSING_FILE, NOT_A_REGULAR_FILE,
        UNREADABLE_FILE, FILE_TOO_LARGE) naming it."""


class FilePolicies:
    """PolicyProvider over the V2 policy files, every file read once, at construction (CL-08)."""

    def __init__(self, source: PolicySource) -> None: ...   # TypeError unless isinstance(source, PolicySource)
    def promotion(self, environment: Environment) -> PromotionPolicy: ...
    def accepted_producers(self) -> tuple[ProducerIdentity, ...]: ...
    def quarantined(self) -> frozenset[str]: ...

    @property
    def quarantine_entries(self) -> tuple[QuarantineEntry, ...]: ...

    @property
    def provenance(self) -> tuple[tuple[str, str], ...]: ...   # (name, sha256) in POLICY_FILES order
```

```python
# src/distroless_factory/drivers/policy_files.py
class PolicyDirectory:
    """PolicySource over a policies/ directory: reads only, never follows a symbolic link below the root."""

    def __init__(self, root: str | os.PathLike[str]) -> None: ...   # absolute, else ValueError; no I/O
    @property
    def root(self) -> Path: ...
    def read(self, name: str) -> PolicyFile: ...
```

```python
# src/distroless_factory/drivers/clock.py
class SystemClock:
    """The host clock, timezone-aware UTC."""

    def now(self) -> datetime: ...


class FixedClock:
    """Always one UTC instant: tests and, only where CL-09 allows it, controlled runs."""

    def __init__(self, instant: datetime) -> None: ...
    def now(self) -> datetime: ...
```

Nenhuma classe acima herda das portas: a conformidade é estrutural, conferida por `isinstance` com os `Protocol` de `ports.py` (S01, C02). Nenhum estado de módulo além de constantes imutáveis.

## 4. Leitura estrita comum aos quatro arquivos

### 4.1 Formatação admitida

- UTF-8 sem BOM, com qualquer texto Unicode; espaço, tabulação, LF e CR entre os tokens, que é o espaço em branco do JSON e do decodificador do Python (`json/decoder.py:133`, F01); qualquer indentação; CRLF; quebra de linha final opcional (L02).
- Sem comentários (o JSON não os tem) e sem campo de comentário: o `_comment` da quarentena da V1 (`promotion-quarantine.json:2`) é campo desconhecido aqui. O porquê de uma mudança fica no commit; o de uma quarentena, em `reason`.
- Ao contrário dos registros, não há reserialização nem comparação de bytes: dois arquivos com os mesmos valores e formatação diferente dão o mesmo snapshot e procedências diferentes, de propósito (§8.4).

### 4.2 Ordem das conferências

Cada `decode_*` faz, nesta ordem, e para no primeiro erro:

1. **Bytes.** `content` que não é `bytes` é `TypeError` (defeito do chamador). Começo `EF BB BF` (BOM) ou bytes que não decodificam em UTF-8 estrito: `INVALID_ENCODING`. O codec decodifica sozinho e entrega um `str` ao `json.loads`, nunca `bytes`: com `bytes`, o `json.loads` detecta UTF-16 e UTF-32 por conta própria, descarta o BOM e decodifica com `surrogatepass`, aceitando um substituto codificado em UTF-8 (F01, F19).
2. **Profundidade.** Objetos e listas aninhados, contados fora dos textos (um `\"` dentro de um texto não o encerra), até `MAX_NESTING` (8); além disso, `INVALID_JSON`. O documento válido mais fundo tem 4 níveis. A conferência é do codec porque o limite do decodificador muda com a versão: 100 000 níveis dão `RecursionError` no 3.12.13 e são aceitos no 3.15.0 (F02).
3. **Sintaxe**, por `json.loads(text, object_pairs_hook=…, parse_constant=…, parse_float=…, parse_int=…)`:
   - propriedade repetida em qualquer objeto: `DUPLICATE_PROPERTY` (o padrão guardaria a última em silêncio, F01);
   - `NaN`, `Infinity` ou `-Infinity`: `INVALID_NUMBER` (aceitos pelo padrão, F01);
   - número com fração ou expoente (`6.0`, `6.5`, `1e1`): `INVALID_NUMBER`; nenhum campo admite número que não seja inteiro;
   - literal inteiro com mais de `MAX_INTEGER_DIGITS` (16) dígitos, sem contar o sinal: `INVALID_NUMBER`. O gancho recebe o literal (F01), o que torna o resultado independente do limite de conversão de inteiros do interpretador, que muda com `sys.set_int_max_str_digits` (F01);
   - qualquer outro `ValueError` do `json.loads` (documento vazio, dado depois do valor, vírgula final, aspas simples, caractere de controle literal dentro de texto, zero à esquerda): `INVALID_JSON`, com linha e coluna no `detail`;
   - os ganchos levantam `PolicyConfigurationError`, que atravessa o `json.loads` sem tradução (F01) e, por não ser `ValueError`, não cai no tratamento de `INVALID_JSON`;
   - um `RecursionError` do decodificador, que a etapa 2 torna inalcançável, também seria `INVALID_JSON`;
   - o parâmetro `array_hook`, que só existe no 3.15 (`json/__init__.py:313-315` do 3.15), não é usado.
4. **Valores escalares Unicode.** Qualquer texto, inclusive nome de propriedade, com ponto de código entre U+D800 e U+DFFF, que um escape `\ud800` produz (F01): `INVALID_ENCODING`.
5. **Topo.** O documento é um objeto JSON; senão, `WRONG_TYPE`.
6. **Discriminador.** `policy` presente (`MISSING_FIELD`), texto (`WRONG_TYPE`) e igual ao tipo esperado para o arquivo (`WRONG_SCHEMA`); depois `schema_version` presente, inteiro e não booleano (`WRONG_TYPE`), igual a 1 (`WRONG_SCHEMA`). Assim, um arquivo trocado de lugar ou um arquivo da V1 é identificado antes de tudo.
7. **Campos do objeto.** Campo desconhecido: `UNKNOWN_FIELD`, no ponteiro do objeto, com os nomes em ordem no `detail`. Depois, campo ausente, na ordem da tabela do esquema: `MISSING_FIELD`, no ponteiro do campo.
8. **Cada campo**, na ordem da tabela: primeiro o tipo JSON (`WRONG_TYPE`; `null` nunca é aceito), depois o valor (o código próprio do campo). Listas são conferidas elemento a elemento, em ordem; objetos aninhados repetem os passos 7 e 8. Onde a seção do arquivo fixa a ordem dentro de um elemento, vale a da seção (§5.2, §6.2, §7.2).

`field` é o ponteiro do valor recusado, na forma `/units/1/unit`: só nomes do esquema e índices, sem escape. Fica vazio nos passos 1 a 5 e nos erros de leitura do arquivo.

### 4.3 O erro de configuração

- `PolicyConfigurationError`, em `distroless_factory.adapters.policy_codec`, deriva diretamente de `Exception`. **Não** é `ValueError` e **não** é `PortError`.
- **Por que não `ValueError`:** (a) o `execute_promotion` transforma qualquer `ValueError` em `INVALID_RECORD` (`usecases.py:463-464`), e um erro de configuração nunca pode ser relatado como problema de registro; (b) o codec trata todo `ValueError` do `json.loads` como `INVALID_JSON`, e os erros dos ganchos atravessam esse tratamento justamente por não serem `ValueError`; (c) o ponto de entrada o trata como erro de configuração (CL-09 §8.5: saída 2, `error.kind` `CONFIGURATION`, com relatório), distinto do uso inválido do `argparse`, que também sai com 2, mas sem relatório.
- **Por que não `PortError`:** nenhum método de porta o levanta, e as quatro formas de término de `ports.py:9-15` não se aplicam: ele acontece antes de qualquer chamada de porta.
- Atributos: `code` (`PolicyErrorCode`), `name` (o nome em `POLICY_FILES`), `field` (§4.2) e `detail` (texto em inglês, não vazio). `str(error)` é `<name>#<field>: <CODE>: <detail>`, sem `#<field>` quando `field` é vazio; por exemplo, com as unidades `python3-14` e `go1-26` nessa ordem, `promotion/DEV.json#/units/1/unit: UNIT_ORDER: go1-26 is out of canonical order`. A exceção de origem vai em `__cause__` (`UnicodeDecodeError`, `JSONDecodeError`, `OSError`, `IdentityError`, `ValueError` do `date.fromisoformat`).
- Os testes conferem `code`, `name` e `field`; o texto de `detail` não é contrato. Recomendado: um valor lido do arquivo entra no `detail` por `repr()`, para que um caractere de controle escapado no JSON (por exemplo `\u001b`) não chegue cru a um terminal ou a um log.

### 4.4 Códigos

| Código | Etapa | Quando |
| --- | --- | --- |
| `MISSING_FILE` | leitor | o arquivo, ou o diretório `promotion/`, não existe |
| `NOT_A_REGULAR_FILE` | leitor | o caminho é link simbólico, diretório, FIFO, socket ou dispositivo; ou `promotion/` não é um diretório real |
| `UNREADABLE_FILE` | leitor | permissão negada ou outro erro do sistema ao examinar, abrir ou ler |
| `FILE_TOO_LARGE` | leitor e snapshot | mais de `MAX_POLICY_BYTES` (1 048 576) bytes |
| `INVALID_ENCODING` | bytes | BOM; UTF-8 inválido; ponto de código substituto em qualquer texto |
| `INVALID_JSON` | sintaxe | JSON inválido, vazio, com dado depois do valor, ou mais fundo que `MAX_NESTING` |
| `DUPLICATE_PROPERTY` | sintaxe | nome de propriedade repetido em qualquer objeto |
| `INVALID_NUMBER` | sintaxe | `NaN`, `Infinity`, `-Infinity`; fração ou expoente; mais de 16 dígitos |
| `WRONG_TYPE` | esquema | tipo JSON diferente do da tabela, inclusive booleano onde se espera inteiro, inteiro onde se espera booleano e `null` |
| `UNKNOWN_FIELD` | esquema | campo a mais em qualquer objeto |
| `MISSING_FIELD` | esquema | campo obrigatório ausente |
| `WRONG_SCHEMA` | esquema | `policy` de outro tipo de arquivo, ou `schema_version` diferente de 1 |
| `ENVIRONMENT_MISMATCH` | promoção | `environment` diferente do ambiente do nome do arquivo |
| `UNKNOWN_UNIT` | promoção | `unit` que não é unidade canônica, inclusive um nome de artefato `-dev` |
| `UNIT_MEMBERS` | promoção | `members` diferente dos membros canônicos da unidade, na ordem: incompleta, a mais, repetida ou fora de ordem |
| `DUPLICATE_UNIT` | promoção | unidade repetida |
| `UNIT_ORDER` | promoção | unidades fora da ordem canônica |
| `EMPTY_SCOPE` | promoção | `units` vazio com `enabled: true` |
| `SOAK_OUT_OF_RANGE` | promoção | `soak_hours` abaixo de 0 ou acima de 8760 (até a D51, abaixo do piso do ambiente; §5.5) |
| `EMPTY_PRODUCERS` | produtores | lista vazia |
| `INVALID_PRODUCER` | produtores | `repository` fora de `owner/name` ou ID fora de 1 a 2^53−1 |
| `DUPLICATE_PRODUCER` | produtores | `repository_id` repetido, ou `repository` repetido sem distinção de maiúsculas |
| `INVALID_DIGEST` | quarentena | digest fora de `sha256:` seguido de 64 hexadecimais minúsculos, conferido com `DIGEST.fullmatch`: nada antes nem depois, nem um `\n` final |
| `DUPLICATE_DIGEST` | quarentena | digest repetido |
| `INVALID_TEXT` | quarentena | `reason` ou `author` vazio, só de espaço em branco (`str.strip()` vazio), longo demais ou com caractere de controle |
| `INVALID_DATE` | quarentena | `date` fora de `AAAA-MM-DD` ou data inexistente |

## 5. Política de promoção: `policies/promotion/<ENV>.json`

Um arquivo por membro de `Environment` (hoje `DEV.json` e `HOM.json`); um ambiente novo no enum exige o arquivo dele.

### 5.1 Esquema

| Campo | JSON | Regra | Código do valor |
| --- | --- | --- | --- |
| `policy` | texto | `"promotion"` | `WRONG_SCHEMA` |
| `schema_version` | inteiro | `1` | `WRONG_SCHEMA` |
| `environment` | texto | o ambiente do nome do arquivo (`"DEV"` em `promotion/DEV.json`) | `ENVIRONMENT_MISMATCH` |
| `enabled` | booleano | `true` ou `false` | — |
| `units` | lista de objetos | §5.2 | `UNKNOWN_UNIT`, `UNIT_MEMBERS`, `DUPLICATE_UNIT`, `UNIT_ORDER`, `EMPTY_SCOPE` |
| `soak_hours` | inteiro | `Environment.minimum_soak ≤ timedelta(hours=soak_hours) ≤ MAXIMUM_SOAK`: de 0 a 8760 em DEV e em HOM (até a D51, HOM de 6 a 8760; §5.5) | `SOAK_OUT_OF_RANGE` |

Cada objeto de `units`:

| Campo | JSON | Regra |
| --- | --- | --- |
| `unit` | texto | identidade de unidade canônica (o artefato runtime), aceita por `UnitId` |
| `members` | lista de textos | exatamente `UnitId(unit).unit.members`, na ordem do catálogo: runtime, depois `-dev` |

### 5.2 Regras

- **Membros explícitos.** A política nomeia a unidade e repete os membros. Três razões: quem revisa vê os artefatos autorizados; a unidade incompleta passa a ser representável e é recusada (`UNIT_MEMBERS`), em vez de impossível de escrever e fácil de ler errado; e, se o catálogo mudar os membros de uma unidade (um `-dev` novo, por exemplo), toda política que a cita para de carregar até ser revista. Uma política nunca se estende a um artefato que não nomeou.
- **Ordem por elemento:** campos do objeto (§4.2, passo 7); tipo de `unit`; unidade canônica (`UNKNOWN_UNIT`: `go1-27`, `go1-26-dev`, `Go1-26`, `""`); tipo de `members` e de cada membro; igualdade com os membros canônicos (`UNIT_MEMBERS`); repetição (`DUPLICATE_UNIT`); posição estritamente crescente em `UnitId.position` (`UNIT_ORDER`). Os ponteiros são `/units/<i>/unit` e `/units/<i>/members`. `EMPTY_SCOPE` é conferido depois da lista inteira.
- **`EMPTY_SCOPE`:** `units: []` com `enabled: true`. Com `enabled: false`, lista vazia ou não são válidas: desligar uma política preserva o escopo, como o kill switch `enabled` da V1 (`inventario-contratos-v1.md:148`), e a política HOM nasce com `[]`.
- **`soak_hours`** é sempre conferido, mesmo com a política desligada, porque `PromotionPolicy` exige a faixa em qualquer caso (`model.py:174-177`). A comparação nunca constrói um `timedelta` de um inteiro fora de 0 a 8760: um inteiro de 16 dígitos estouraria o `timedelta` (`OverflowError`, F19). `-0` é lido como 0, o que o JSON permite.
- **Horas inteiras.** A V1 aceitava horas fracionárias finitas (`configuration.py:96-99`; `policies/pipeline/README.md:42-45`). A V2 aceita só inteiros: sem arredondamento binário nem `NaN`, e o teto (8760 h) já é de horas inteiras, como era o piso de 6 h do HOM até a D51 (§5.5).
- **Quem aplica a política são as regras, não o codec:** `POLICY_DISABLED` (`rules.py:97-98`); `OUTSIDE_POLICY_SCOPE` quando qualquer unidade da release está fora de `units`, porque a política autoriza a release imutável inteira, nunca um recorte (`rules.py:103-106`); a espera `ready_at = approved_at + soak` (`rules.py:146-149`).

### 5.3 Mapeamento

`PromotionPolicy(environment, enabled, tuple(UnitId(item['unit']) for item in units), timedelta(hours=soak_hours))`, com o `environment` do nome do arquivo. Depois das conferências acima, a validação do próprio modelo (`model.py:170-177`) não falha; se falhar, é defeito do codec e o `ValueError` propaga.

### 5.4 Conteúdo inicial

**DEV: habilitada, os pares `go1-26` e `python3-14`, soak 0.** A demonstração real (roadmap R2 e M2-03) é uma release da V2 com o par `go1-26` e uma unidade Python, como no exemplo de lote da D4 (`["go1-26", "go1-26-dev", "python3-14"]`, `decisao-d4-build-por-unidade.md:30`, escrito quando `python3-14` ainda não tinha `-dev`). Como a política precisa autorizar toda unidade da release (`rules.py:103-106`), a unidade Python tem de estar no escopo DEV: só assim a falha local dela fica isolada e o Go é promovido, em vez de a release inteira ficar `OUTSIDE_POLICY_SCOPE`. O soak 0 é o valor da V1 em DEV (`promote-dev.json:8`) e o piso do modelo. O integrador publicou o arquivo (decisão D) com `python3-14` sem `-dev`; o membro `python3-14-dev` entrou pela decisão do owner de 2026-11-10 (#122). A escolha de `python3-14` e o soak 0 foram confirmadas pelo owner em 2026-10-26 (#12 §10). Os testes offline que usam a unidade testemunha `python3-13` (`aceite-demonstracao-dev.md:22, 27`) injetam as próprias políticas e não dependem destes arquivos.

`policies/promotion/DEV.json` (264 bytes; SHA-256 `12ec6e5d8412087e53cd4b4d34eb94c764fe79c512169b63e7e2395b147ed7e4`):

```json
{
  "policy": "promotion",
  "schema_version": 1,
  "environment": "DEV",
  "enabled": true,
  "units": [
    {"unit": "go1-26", "members": ["go1-26", "go1-26-dev"]},
    {"unit": "python3-14", "members": ["python3-14", "python3-14-dev"]}
  ],
  "soak_hours": 0
}
```

**HOM: desabilitada, escopo vazio, soak 6 até a D51 e 0 desde ela** (D-A2; decisão D; §5.5). Habilitar HOM exige escolher as unidades, porque `EMPTY_SCOPE` impede habilitar sem escopo; isso fica para a extensão HOM (roadmap M2-06 e M3-13).

`policies/promotion/HOM.json`, o conteúdo inicial, publicado até a D51 (129 bytes; SHA-256 `f10f02fe653f469a443c4da26864e8a65fa83d167370af59940cfae8e160fa14`):

```json
{
  "policy": "promotion",
  "schema_version": 1,
  "environment": "HOM",
  "enabled": false,
  "units": [],
  "soak_hours": 6
}
```

Os quatro arquivos iniciais usam indentação de dois espaços, LF, nenhum espaço no fim das linhas e uma quebra de linha final; os tamanhos e os SHA-256 são desses bytes exatos, e os arquivos publicados pelo integrador os têm (F14).

**Ampliação do `DEV.json` (2026-11-10).** Por decisão do owner de 2026-11-10 (rodada 88, ponto 4), registrada no #122, o `policies/promotion/DEV.json` passou a ter as nove unidades do catálogo, cada uma com os dois membros e soak 0 (721 bytes; SHA-256 `03c51040aaf82a92437e2cedda04726670bd9ae2edfc269088cc1fa95381a0ad`). O bloco acima continua sendo o conteúdo inicial e a fixture `DEV_DOCUMENT` dos testes; `tests/contracts/test_dev_promotion_policy.py` confere o arquivo real contra o catálogo.

**Ampliação do `DEV.json` (D11, 2026-11-19).** Pela D11 do owner (OWNER_DECISION 6998956195, #211), o `policies/promotion/DEV.json` passou a ter as doze unidades do catálogo: `go1-27`, `nodejs26` e `python3-15` entram, cada uma com os dois membros, na ordem canônica, e o soak continua 0 (922 bytes; SHA-256 `ba98bc00ee81ef7715df4bd3f063210b3eeac324aabd99c0e57bbbfd9bb67eab`). O teste do arquivo real é o mesmo.

### 5.5 Emenda de 2026-11-21: nenhum ambiente tem piso de soak (D51, #233)

Pela D51 do owner (autonomia total; registrada no #36 e no #233), o HOM deixa de ter soak obrigatório. Esta emenda muda só o piso. O campo `soak_hours`, o teto de 8760 h, a conferência com a política desligada e o cálculo `ready_at = approved_at + soak` continuam como estão.

- **Modelo.** `Environment.minimum_soak` é `timedelta(0)` nos dois ambientes. `PromotionPolicy` aceita de 0 a `MAXIMUM_SOAK` em DEV e em HOM.
- **Codec.** A regra do §5.1 não muda de forma. Com o piso em zero, `soak_hours` de 0 a 5 passa a ser aceito em HOM. Valor negativo e valor acima de 8760 continuam `SOAK_OUT_OF_RANGE`, com a política ligada ou desligada.
- **Sem espera.** Com soak 0, `ready_at` é o próprio instante da aprovação. Uma aprovação com instante posterior ao da avaliação já é recusada na entrada das regras, então nenhuma release espera. Uma política ainda pode fixar um soak maior que zero, e a fronteira continua exata.
- **Arquivo.** `policies/promotion/HOM.json` passa a ter `soak_hours` 0. Continua desabilitada e sem unidades: habilitar o HOM segue fora deste contrato (§15). O código e o arquivo mudam no mesmo commit, porque toda invocação, também a de DEV, lê os quatro arquivos (§8.3).

`policies/promotion/HOM.json` desde a emenda (129 bytes; SHA-256 `e13de55704209eebdbe28398331fff575951366169db931eca9e4c658dd06494`):

```json
{
  "policy": "promotion",
  "schema_version": 1,
  "environment": "HOM",
  "enabled": false,
  "units": [],
  "soak_hours": 0
}
```

- **Testes.** A fixture `HOM_DOCUMENT` e o SHA-256 dela acompanham o arquivo emendado, e um teste da matriz S confere que o arquivo publicado tem exatamente esses bytes. Mudam as linhas P03, P15 e P19 do §11.3. O caso do §8.3 passa a invalidar o `HOM.json` com um valor fora da faixa.
- **O que esta emenda não faz.** Não habilita o HOM, não define as unidades dele e não trata da aprovação do HOM, que é da CL-09 e da CL-12.

## 6. Produtores aceitos: `policies/producers.json` (D5)

### 6.1 Esquema

| Campo | JSON | Regra | Código do valor |
| --- | --- | --- | --- |
| `policy` | texto | `"producers"` | `WRONG_SCHEMA` |
| `schema_version` | inteiro | `1` | `WRONG_SCHEMA` |
| `producers` | lista não vazia de objetos | §6.2 | `EMPTY_PRODUCERS`, `INVALID_PRODUCER`, `DUPLICATE_PRODUCER` |

Cada produtor:

| Campo | JSON | Regra |
| --- | --- | --- |
| `repository` | texto | `owner/name` aceito por `ProducerIdentity` (`identity.py:35, 198-201`) |
| `repository_id` | inteiro | de 1 a 9007199254740991 (2^53−1) |
| `owner_id` | inteiro | idem |

### 6.2 Regras

- **IDs inteiros, nunca texto.** A V1 gravava os IDs como texto (`signing-identities.json:3-4`); aqui isso é `WRONG_TYPE`, nunca conversão. Booleano é `WRONG_TYPE`; 0, negativo, `-0` e 2^53 são `INVALID_PRODUCER`; fração, expoente e mais de 16 dígitos são `INVALID_NUMBER`; zero à esquerda é `INVALID_JSON`.
- **Teto 2^53−1:** o maior inteiro seguro de um `double` IEEE 754, que tem 53 bits de precisão; acima dele, inteiros distintos podem virar o mesmo número num leitor JSON baseado em `double`: `float(2**53 + 1) == float(2**53)` (F19). Com 16 dígitos, cabe em `MAX_INTEGER_DIGITS`. Os IDs do GitHub de hoje estão muito abaixo (1424800881).
- **Ordem por elemento:** campos do objeto (§4.2, passo 7); tipo de `repository`; tipo e faixa de `repository_id`, depois de `owner_id`; valor de `repository`, pela construção de `ProducerIdentity`, cujo `IdentityError` a essa altura só pode ser de `repository` (`INVALID_PRODUCER` em `/producers/<i>/repository`); repetição. O valor de `repository` vem depois dos IDs para usar a regra do próprio `ProducerIdentity` sem copiá-la.
- **Unicidade:** `repository_id` único, e `repository` único sem distinção de maiúsculas (escolha conservadora); a repetição é `DUPLICATE_PRODUCER` no ponteiro do elemento (`/producers/<i>`). `owner_id` pode repetir: vários repositórios de um dono.
- **Sem aliases.** Não há `previous_names` (é `UNKNOWN_FIELD`), e uma segunda entrada com o mesmo `repository_id` e outro nome é `DUPLICATE_PRODUCER`. A igualdade de `ProducerIdentity` inclui `repository` (`identity.py:185-201`), então um alias seria outro produtor, e ordenar releases dos dois levanta `ProducerOrderUndefined` (`identity.py:215-221`), que as regras transformam em `PRODUCER_ORDER_UNDEFINED` (`rules.py:126-136`); é o item 4 da preparação do Codex (`preparation.txt:27-30`). Na V1, os `previous_names` eram identidades alternativas do **assinante** (`verify_promotion.py:46-47`), assunto do verificador (CL-14), não produtores.
- **Ordem do arquivo:** é a ordem da tupla. O plano percorre os produtores nessa ordem (`usecases.py:209-215`), o que fixa só a ordem das chamadas de porta; o `Plan` não depende dela, porque `rules.select` ordena as decisões por ambiente, produtor e build (`rules.py:226-229`).

### 6.3 Mapeamento

`tuple(ProducerIdentity(p['repository'], p['repository_id'], p['owner_id']) for p in producers)`, na ordem do arquivo.

### 6.4 Conteúdo inicial: só a V2

`alric-corp/alric-containers-image-base-v2`, `repository_id` 1424800881, `owner_id` 178685987, lidos da API do GitHub pelo integrador em 2026-10-23 (D-A3; roadmap M3-08) e não relidos nesta redação, que não tem acesso à API (F11). É consequência da destruição da V1: nenhum artefato da V1 sobrevive (`inventario-contratos-v1.md:11-21`), então o produtor da V1 (`repository_id` 1360616627) não é aceito. Publicado pelo integrador com este conteúdo (decisão D) e confirmado pelo owner em 2026-10-26 (D5, opção A, #12 §10).

`policies/producers.json` (213 bytes; SHA-256 `b8c78a184efd990752d522799e2ae444efb85a8aede40936af351dc4ea92794d`):

```json
{
  "policy": "producers",
  "schema_version": 1,
  "producers": [
    {
      "repository": "alric-corp/alric-containers-image-base-v2",
      "repository_id": 1424800881,
      "owner_id": 178685987
    }
  ]
}
```

A docstring de `accepted_producers` ("V1 historical and V2 alike", `ports.py:208-210`) descreve a capacidade de aceitar vários produtores, não o conteúdo; o ajuste editorial, do integrador, vai para o backlog, e a porta não muda.

### 6.5 Renomeação

Renomear o repositório da V2 muda `repository` e mantém os IDs. No modelo atual, isso cria outro produtor, e as releases e os watermarks já gravados passam a ser de outro produtor. Exige decisão e mudança do modelo (identidade só pelos IDs), fora desta CL (§15).

## 7. Quarentena: `policies/quarantine.json`

### 7.1 Esquema

| Campo | JSON | Regra | Código do valor |
| --- | --- | --- | --- |
| `policy` | texto | `"quarantine"` | `WRONG_SCHEMA` |
| `schema_version` | inteiro | `1` | `WRONG_SCHEMA` |
| `entries` | lista de objetos, vazia é válida | §7.2 | `INVALID_DIGEST`, `DUPLICATE_DIGEST`, `INVALID_TEXT`, `INVALID_DATE` |

Cada entrada:

| Campo | JSON | Regra |
| --- | --- | --- |
| `digest` | texto | `sha256:` e 64 hexadecimais minúsculos, conferido com `DIGEST.fullmatch`, como faz o modelo (`model.py:29, 53-55`): nada antes nem depois. `match` aceitaria um espaço final, e um padrão com `$` aceitaria um `\n` final (F19); uma entrada assim nunca casaria com um digest real e deixaria a imagem fora da quarentena, em silêncio |
| `reason` | texto | de 1 a 1000 caracteres (pontos de código, `len`); não vazio depois de `str.strip()`, que remove o espaço em branco Unicode, como o `_text` do modelo (`model.py:63-64`); sem caractere de controle (U+0000 a U+001F e U+007F a U+009F) |
| `author` | texto | de 1 a 100 caracteres, com as mesmas regras. Por convenção de revisão, não conferida pelo codec: login do GitHub ou papel (`owner`), nunca e-mail, que é dado pessoal e iria para o histórico publicado no remoto (roadmap M4-07) |
| `date` | texto | `AAAA-MM-DD` só com os dígitos ASCII `[0-9]`, e uma data que existe |

Exemplo ilustrativo, não é o conteúdo inicial: o digest é sintético e o texto está fora do ASCII de propósito (aceito pelo esboço, F17).

```json
{
  "policy": "quarantine",
  "schema_version": 1,
  "entries": [
    {
      "digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      "reason": "regressão confirmada no openssl desta imagem; substituta em preparação",
      "author": "owner",
      "date": "2026-10-23"
    }
  ]
}
```

### 7.2 Regras

- **O arquivo é obrigatório.** `"entries": []` é a quarentena vazia explícita; o arquivo ausente é `MISSING_FILE`, nunca quarentena vazia. O leitor da V1 devolvia vazio quando o arquivo faltava (`find_promotion_candidate.py:148-155`), e a preparação do Codex pediu para não copiar isso (`preparation.txt:33-34`).
- **Ordem por elemento:** campos do objeto (§4.2, passo 7); `digest` (tipo, forma, repetição); `reason`; `author`; `date`.
- **Digests únicos:** a repetição é `DUPLICATE_DIGEST` em `/entries/<i>/digest`.
- **`date` só registra quando a entrada entrou.** Nunca é comparada com o relógio: sem validade, sem expiração e sem retirada automática (`preparation.txt:56`). Uma data futura é aceita (Q10). Lição da V1: um `review_by` vencido (`policies/operations/health.json:73`) virou alerta permanente (`operational_health.py:506-517`); nenhuma regra ou teste da V2 falha por causa de uma data.
- **Formato estrito da data:** `date.fromisoformat` aceita sozinho `20261023` e `2026-W43-5` (F03); por isso o formato é conferido antes, com `fullmatch` e `[0-9]`, nunca `\d`, que num `str` do Python aceita dígitos de outros sistemas de escrita (F19).
- **Retirada:** só por mudança revisada do arquivo (§12.4). A ordem das entradas é livre; `quarantine_entries` a preserva.

### 7.3 Escopo global: por que é seguro

- A porta devolve um conjunto global (`ports.py:212-214`), e as regras comparam com ele o `ImageCandidate.digest` de cada membro, que é o digest do índice, o que é assinado (`model.py:96-107`; `rules.py:113-116`), para todo produtor e todo ambiente.
- Um digest identifica conteúdo, não lugar: "The digest property of a Descriptor acts as a content identifier, enabling content addressability" e "It uniquely identifies content by taking a collision-resistant hash of the bytes" (especificação de imagem OCI, F10). O mesmo digest em dois repositórios são os mesmos bytes, e um conteúdo recusado é recusado onde estiver.
- A cópia DEV → HOM é por digest, nunca um rebuild (`ports.py:155-160`): uma entrada global também cobre a cópia em HOM. A quarentena da V1 (`promotion-quarantine.json:3-10`; `inventario-contratos-v1.md:78`) era indexada só pelo nome do repositório, o mesmo em DEV e em HOM: um digest em dois repositórios precisava de duas entradas, e a mesma entrada valia na seleção DEV e na promoção HOM (`promotion_batch.py:181`; `lifecycle.py:332-334`; F12).
- Na V2 cada artefato tem o próprio repositório `image-base-<artefato>` (D-A4): a chave de repositório não acrescentaria informação; o artefato, se útil, vai em `reason`.
- O bloqueio a mais só atinge conteúdo idêntico, byte a byte, o que é a intenção. O caso da V1 "mesmo digest em dois repositórios" (Q01 da preparação) vira uma entrada; duas entradas iguais são `DUPLICATE_DIGEST` (Q03).

### 7.4 O que a quarentena faz e o que não faz

- **Um digest em quarentena nunca é promovido.** `QUARANTINED` é avaliado no plano e de novo no replanejamento sob a trava, antes de qualquer escrita (`usecases.py:456`; `rules.py:113-116`). Em DEV é local à unidade cujo membro tem o digest, porque não está entre os motivos globais (`rules.py:27-30, 169-182`): o Go continua elegível quando o Python está em quarentena (U04). Em HOM bloqueia a release inteira (`rules.py:166-168`; U10).
- **Não retira um digest que já está no `stable`.** A release corrente com digest em quarentena passa a `BLOCKED(QUARANTINED)` em vez de `CURRENT` (`rules.py:113-116, 141-145`); retirar é recovery (M2-07), que deveria recusar um alvo em quarentena (recomendação para a M2-07).
- **Só o digest do índice.** Um digest de manifesto de plataforma ou de referrer na quarentena não bloqueia nada (§15).
- **Vale a partir da invocação seguinte:** uma entrada nova não alcança uma invocação em curso (snapshot, §8.3).

### 7.5 Conteúdo inicial

Nenhuma entrada: ainda não existe imagem da V2, e a entrada da V1 (`promotion-quarantine.json:3-10`) é de uma imagem da V1 destruída, que não se migra (D-A1). Publicado pelo integrador (decisão D).

`policies/quarantine.json` (69 bytes; SHA-256 `00266fda6755350f4e0c3660478a16489fa9db2f9af143c260aadf4319198506`):

```json
{
  "policy": "quarantine",
  "schema_version": 1,
  "entries": []
}
```

## 8. Snapshot e procedência: `FilePolicies`

### 8.1 Construção

`FilePolicies(source)` confere primeiro `isinstance(source, PolicySource)`; senão, `TypeError`, sem leitura. Depois:

1. Para cada nome de `POLICY_FILES`, nesta ordem: `promotion/DEV.json`, `promotion/HOM.json`, `producers.json`, `quarantine.json`, chama `source.read(name)` uma vez e faz os passos 2 a 4 desse arquivo antes de ler o seguinte.
2. O retorno precisa ser `PolicyFile` com o mesmo `name`; senão, `TypeError` (defeito da fonte). `PolicyFile` se valida na construção: `name` em `POLICY_FILES`, `content` em `bytes`, `sha256` com 64 hexadecimais minúsculos; senão, `ValueError`.
3. `len(content) > MAX_POLICY_BYTES`: `FILE_TOO_LARGE`, também com uma fonte em memória.
4. Decodifica pelo tipo do arquivo; a promoção recebe o ambiente do nome.
5. O primeiro erro encerra a construção, e os arquivos seguintes não são lidos. O `PolicyConfigurationError` da fonte propaga como veio; outra exceção da fonte propaga sem tradução (defeito).
6. Guarda o snapshot. A construção não chama porta nem relógio e não faz outro I/O.

### 8.2 Métodos

- `promotion(environment)`: a `PromotionPolicy` do ambiente. Um argumento que não é `Environment` é `TypeError`, inclusive o texto `'DEV'`: por `Environment` ser um `StrEnum`, `'DEV'` é igual a `Environment.DEV` e tem o mesmo hash, e um dicionário indexado pelo enum o aceitaria em silêncio sem o `isinstance` explícito (F16).
- `accepted_producers()`: a tupla, na ordem do arquivo. `quarantined()`: o `frozenset` dos digests.
- `quarantine_entries` e `provenance`: propriedades só de leitura.
- Nenhum método lê a fonte de novo, lê o relógio ou chama porta; com argumento válido, nenhum levanta exceção, e o único erro possível é o `TypeError` de `promotion`. Todos devolvem os mesmos valores em toda chamada. Não há método de recarga e não há cache no módulo.

### 8.3 Uma invocação, um snapshot

- Os quatro arquivos são um só snapshot: um arquivo HOM inválido impede também uma invocação DEV, de propósito.
- O plano e o replanejamento sob a trava veem as mesmas políticas, então uma mudança de arquivo nunca vira `STALE_PLAN` dentro da invocação; a mudança vale na invocação seguinte, que lê tudo de novo (S04, U09).
- **Limite:** um arquivo alterado entre duas leituras da mesma construção dá um snapshot com duas revisões; só a procedência mostra que bytes foram lidos. O executor roda sobre uma checkout limpa, num SHA conhecido (CL-09, M2-11).

### 8.4 Procedência

`provenance` é `(('promotion/DEV.json', <sha256>), ('promotion/HOM.json', <sha256>), ('producers.json', <sha256>), ('quarantine.json', <sha256>))`: o SHA-256 hexadecimal dos bytes exatos lidos, calculado pelo leitor, com os nomes relativos à raiz das políticas. Com o conteúdo inicial, são os quatro valores de §5.4, §6.4 e §7.5. A CL-09 os publica no relatório (`provenance.policies`), ao lado de `policies_dir` como escrito no arquivo de configuração (§2.3; decisão G12; M2-11).

## 9. Leitor de arquivos: `PolicyDirectory`

### 9.1 Procedimento de `read(name)`

1. `name` fora de `POLICY_FILES`: `ValueError`, antes de qualquer I/O.
2. Só para `promotion/<ENV>.json`: `os.lstat(root / 'promotion')`. Ausente: `MISSING_FILE`. Link simbólico, ou qualquer coisa que não seja diretório: `NOT_A_REGULAR_FILE`. Outro `OSError`: `UNREADABLE_FILE`.
3. `os.lstat(root / name)`. Ausente: `MISSING_FILE`. Não é arquivo regular (link simbólico, diretório, FIFO, socket, dispositivo): `NOT_A_REGULAR_FILE`. Outro `OSError`: `UNREADABLE_FILE`.
4. `os.open(root / name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)`. `FileNotFoundError`: `MISSING_FILE`. Outro `OSError`, como permissão negada ou um link posto no lugar do arquivo depois do passo 3: `UNREADABLE_FILE`. `O_NOFOLLOW` recusa um link no último componente, e `O_NONBLOCK` impede que um FIFO trocado no intervalo bloqueie a abertura (F05).
5. `os.fstat` do descritor: não regular, `NOT_A_REGULAR_FILE`; `st_size` acima de `MAX_POLICY_BYTES`, `FILE_TOO_LARGE`.
6. `os.read` até o fim, no máximo `MAX_POLICY_BYTES + 1` bytes no total. Passou do limite: `FILE_TOO_LARGE`. `OSError`: `UNREADABLE_FILE`.
7. `os.close` sempre, num `finally`.
8. Devolve `PolicyFile(name, content, hashlib.sha256(content).hexdigest())`.

Todo erro dos passos 2 a 6 é `PolicyConfigurationError(code, name, detail)`, com `field` vazio e, quando houver, o `OSError` em `__cause__`; o do passo 1 é `ValueError`.

### 9.2 Garantias e limites

- **Só leitura:** nunca abre para escrita; nunca cria, apaga, renomeia ou muda permissões; nunca lista diretórios (R10); não guarda cache, e cada `read` lê de novo; quem garante uma leitura por arquivo é `FilePolicies`.
- **Construção sem I/O:** `root` precisa ser absoluto (`ValueError`); a existência só aparece no primeiro `read`.
- **Raiz:** pode ser, ou estar sob, um link simbólico (nesta máquina, macOS 26.6.2, `/tmp` aponta para `private/tmp`, F17); só os componentes abaixo dela são conferidos (R09).
- **Primitivas:** `os.lstat`, `os.open`, `os.fstat`, `os.read` e `os.close`; nunca o `open` embutido, proibido também em `drivers` (`FORBIDDEN_BUILTINS`, `test_boundaries.py:58-60`).
- **Não atômico:** trocar o diretório `promotion/` por um link entre os passos 2 e 4 não é detectado, porque `O_NOFOLLOW` só vale para o último componente (F20). O risco é aceito: a raiz é uma checkout local do operador, e quem pode trocar diretórios nela pode editar os arquivos. `O_NOFOLLOW_ANY`, do macOS, recusa link em qualquer componente (F20), mas recusaria também uma raiz sob link (R09), e um equivalente no Linux não foi verificado; abrir cada componente com `dir_fd` fecharia a janela, e não é exigido.
- **Plataforma:** Unix. `O_NOFOLLOW`, `O_NONBLOCK`, `O_CLOEXEC` e `os.mkfifo` foram sondados no macOS (F05), e a página `open(2)` do SDK do macOS descreve `O_NOFOLLOW` e `O_NONBLOCK` como usados aqui (F20); no Linux, NÃO VERIFICADO nesta redação, a confirmar pela suíte em Linux. Windows não é suportado.

## 10. Relógio

### 10.1 `SystemClock`

- `now()` devolve `datetime.now(timezone.utc)`: com fuso, `tzinfo is timezone.utc` e deslocamento zero (F04). Lê o relógio do host a cada chamada, sem cache e sem estado.
- Não garante monotonia nem sincronia: um host atrasado ou adiantado muda a soak e os carimbos. O operador mantém o host sincronizado; o `Plan` guarda o `now` usado (`usecases.py:169`) e a CL-09 o publica no relatório (M2-11). Uma aprovação com carimbo posterior a esse `now` é recusada pelas regras (`rules.py:90`).

### 10.2 `FixedClock`

- `FixedClock(instant)` exige `isinstance(instant, datetime)` e `instant.tzinfo is timezone.utc`. Qualquer outro valor é `ValueError` na construção: `datetime` ingênuo, outro deslocamento (−03:00), `ZoneInfo('UTC')`, `timezone(timedelta(0), 'Z')`, `date`, texto ou `None`. `timezone(timedelta(0))` é aceito, porque é o próprio objeto `timezone.utc` (F04).
- `now()` devolve sempre o mesmo objeto.
- **Uso:** testes. Fora deles, só se a CL-09 permitir, por decisão do owner (§14, item 4). Recomendado: só em DEV; nunca um instante posterior ao do `SystemClock` no momento da composição, porque um relógio adiantado anteciparia a soak (a V1 também nunca deixava a soak manual abaixo da política, `inventario-contratos-v1.md:148`); e sempre registrado no relatório.

### 10.3 Onde o relógio é lido

- Só em `drivers/clock.py`. As capacidades puras recebem o instante como valor ou pela porta (`ports.clock.now()`, `usecases.py:203, 608`), e o teste de fronteira proíbe leitura de relógio em todo módulo de capacidade fora de `CLOCK_READERS`, que só tem `drivers.clock` (`test_boundaries.py:53-54, 210-214`).
- `FilePolicies` e o leitor nunca leem o relógio, e nenhuma data das políticas é comparada com o instante atual (§7.2).
- Os dois relógios ficam em `drivers/clock.py`, embora `FixedClock` não faça I/O: as implementações de `Clock` ficam juntas e fora das capacidades puras, que nunca precisam construir um relógio.

## 11. Testes

Offline, com `unittest`, sem rede nem AWS (acordo §8), em 3.12 e 3.15, com 0 skips: nada depende de rodar como root, porque a permissão negada é simulada com `unittest.mock`, nunca com `chmod`. Os testes desta CL não importam o SDK; a suíte da base, sim, porque inclui os da CO-06, e roda com o extra `aws` de `pyproject.toml` (`boto3==1.43.114`, `botocore==1.43.114`, `urllib3==2.8.0`) instalado no venv: sem ele, os testes do driver S3 falham na importação, nunca pulam (decisão A; CL-11, ambiente de testes). As regras do arcabouço dos testes offline da CL-11, entre elas nenhum arquivo gravado, valem para os testes do driver S3; os testes do leitor desta CL gravam só dentro de `tempfile.TemporaryDirectory()`, removido no fim, e nunca em `policies/`.

### 11.1 Módulos (Kiro)

| Módulo | Conteúdo |
| --- | --- |
| `tests/unit/adapters/policy_sources.py` | `MemoryPolicySource` (uma `PolicySource` sobre um dicionário nome → bytes, que calcula o SHA-256 com `hashlib`, registra cada `read` e levanta `MISSING_FILE` para nome ausente); os quatro documentos iniciais como bytes; `documents_for(world)`, que escreve em JSON as políticas, os produtores e a quarentena de um `World` de `usecase_fakes` (soak em horas inteiras) |
| `tests/unit/adapters/test_policy_codec.py` | matrizes L (§11.2), P (§11.3), I (§11.4) e Q (§11.5) |
| `tests/unit/adapters/test_file_policies.py` | matriz S (§11.7) |
| `tests/unit/adapters/test_file_policies_usecases.py` | bateria U (§11.8) |
| `tests/unit/drivers/test_policy_files.py` | matriz R (§11.6), em diretórios temporários, e RP1 a RP4 sobre o `policies/` da própria checkout |
| `tests/unit/drivers/test_clock.py` | matriz C (§11.9) |

Cada linha das matrizes vira um teste ou um `subTest` que confere a classe da exceção e `code`, `name` e `field` exatos; uma linha "aceito" confere o valor devolvido. Os documentos inválidos nascem dos documentos válidos com uma só mudança, salvo quando a linha diz outra coisa. As linhas L04, L06, P22, I11, Q05, Q06, Q13 e Q14, precisadas ou acrescentadas na revisão, dão o resultado da tabela com o esboço de referência (F21).

### 11.2 Matriz L — leitura comum, em cada um dos quatro decodificadores

| ID | Entrada | Resultado |
| --- | --- | --- |
| L01 | os quatro documentos iniciais (§5.4, §6.4, §7.5) | aceitos, com os valores de P01, P03, I01 e Q01 |
| L02 | os mesmos valores com CRLF, tabulações, sem quebra final ou numa linha só (texto fora do ASCII: Q02) | aceitos, valores iguais aos de L01 |
| L03 | BOM UTF-8 antes do documento | `INVALID_ENCODING`, `''` |
| L04 | byte `0xFF` num texto; os bytes `ED A0 80` (um substituto codificado em UTF-8) num texto; o documento em `str.encode('utf-16')` e em `str.encode('utf-32')`, que começam pelo BOM (`FF FE` e `FF FE 00 00` nesta máquina) | `INVALID_ENCODING`, `''` |
| L05 | escape `\ud800` num texto e num nome de propriedade | `INVALID_ENCODING`, `''` |
| L06 | vazio; `{} {}`; vírgula final; aspas simples; comentário `//`; tabulação literal dentro de texto; o documento em `str.encode('utf-16-le')`, sem BOM, que é UTF-8 válido com bytes nulos | `INVALID_JSON`, `''` |
| L07 | 9 níveis de aninhamento; 100 000 níveis | `INVALID_JSON`, `''`, igual no 3.12 e no 3.15 |
| L08 | propriedade repetida no topo; repetida num objeto aninhado | `DUPLICATE_PROPERTY`, `''` |
| L09 | `NaN`, `Infinity`, `-Infinity`; `1.0`, `1e1`, `1E1`; inteiro de 17 dígitos, em qualquer campo | `INVALID_NUMBER`, `''` |
| L10 | topo `[]`, `"x"`, `1`, `null` | `WRONG_TYPE`, `''` |
| L11 | sem `policy` | `MISSING_FIELD`, `/policy` |
| L12 | `policy` de outro arquivo (arquivo trocado); `policy` igual a `1` | `WRONG_SCHEMA` e `WRONG_TYPE`, `/policy` |
| L13 | `schema_version` 2 e 0; `true` e `"1"`; ausente | `WRONG_SCHEMA`; `WRONG_TYPE`; `MISSING_FIELD`; sempre `/schema_version` |
| L14 | campo a mais no topo | `UNKNOWN_FIELD`, `''` |
| L15 | cada campo obrigatório do topo, ausente | `MISSING_FIELD`, `/<campo>` |
| L16 | `null` em cada campo | `WRONG_TYPE`, `/<campo>` |

### 11.3 Matriz P — promoção

| ID | Entrada | Resultado |
| --- | --- | --- |
| P01 | DEV inicial | `PromotionPolicy(DEV, True, (UnitId('go1-26'), UnitId('python3-14')), timedelta(0))` |
| P02 | HOM habilitada, `[go1-26]`, soak 6 | aceita, soak de 6 h |
| P03 | HOM do contrato (§5.5) | `PromotionPolicy(HOM, False, (), timedelta(0))`; até a D51, `timedelta(hours=6)` |
| P04 | DEV com `enabled: false` e as duas unidades | aceita: desligar preserva o escopo |
| P05 | todas as unidades do catálogo (nove até a D11, doze desde ela), em ordem canônica, soak 8760 | aceita: teto exato |
| P06 | `go1-26` com `members: ["go1-26"]` (incompleta) | `UNIT_MEMBERS`, `/units/0/members` |
| P07 | `["go1-26-dev", "go1-26"]`; `["go1-26", "go1-26", "go1-26-dev"]`; `python3-14` com `["python3-14"]`; `[]` | `UNIT_MEMBERS`, `/units/<i>/members` |
| P08 | membro que não é texto | `WRONG_TYPE`, `/units/0/members/<j>` |
| P09 | `python3-14` antes de `go1-26` | `UNIT_ORDER`, `/units/1/unit` |
| P10 | `go1-26` duas vezes | `DUPLICATE_UNIT`, `/units/1/unit` |
| P11 | `unit` igual a `go1-27`, `go1-26-dev`, `Go1-26`, `""` | `UNKNOWN_UNIT`, `/units/0/unit` |
| P12 | `units: []` com `enabled: true` | `EMPTY_SCOPE`, `/units` |
| P13 | `units` como objeto; item `"go1-26"` (forma abreviada); item sem `members`; item com campo a mais | `WRONG_TYPE` `/units`; `WRONG_TYPE` `/units/0`; `MISSING_FIELD` `/units/0/members`; `UNKNOWN_FIELD` `/units/0` |
| P14 | `enabled` igual a `1`, `0`, `"true"` | `WRONG_TYPE`, `/enabled` |
| P15 | `soak_hours` −1 em DEV e em HOM; 8761; 9999999999999999. Até a D51, também 5 em HOM, que hoje é aceito. Desde 2026-11-22 (#233), também a política HOM **ligada**, com uma unidade: −1 e 8761 | `SOAK_OUT_OF_RANGE`, `/soak_hours`, sem `OverflowError`. Na HOM ligada com uma unidade, 0 e 8760 são aceitos |
| P16 | `soak_hours` `true`, `false`, `"6"` | `WRONG_TYPE`, `/soak_hours` |
| P17 | `soak_hours` `6.0`, `6.5`, `NaN` | `INVALID_NUMBER`, `''` |
| P18 | `environment` `"HOM"` em `DEV.json`; `"dev"`; `"PROD"` | `ENVIRONMENT_MISMATCH`, `/environment` |
| P19 | política desligada com `soak_hours` −1 ou 8761, em HOM e em DEV | `SOAK_OUT_OF_RANGE`: a faixa vale mesmo desligada. Até a D51 a linha era HOM desligada com 0, que hoje é aceito. Desde 2026-11-22 (#233), a linha confere também que a faixa é a mesma com a HOM ligada e desligada: com uma unidade no escopo, −1 e 8761 recusam e 0 e 8760 são aceitos nos dois casos |
| P20 | o `promote-dev.json` da V1 (`87e59b4`), byte a byte | `MISSING_FIELD`, `/policy` |
| P21 | `soak_hours` `-0` em DEV | aceita, soak 0 |
| P22 | `members` de `go1-26` com 8 níveis no total (`[[[[["go1-26"]]]]]`) | `WRONG_TYPE`, `/units/0/members/0`: o limite de 8 inclui o próprio 8; com 9 níveis, `INVALID_JSON` (L07) |

### 11.4 Matriz I — produtores

| ID | Entrada | Resultado |
| --- | --- | --- |
| I01 | inicial | `(ProducerIdentity('alric-corp/alric-containers-image-base-v2', 1424800881, 178685987),)` |
| I02 | dois produtores distintos | tupla na ordem do arquivo |
| I03 | `repository_id` `"1424800881"` (como na V1) | `WRONG_TYPE`, `/producers/0/repository_id` |
| I04 | `owner_id` `true` | `WRONG_TYPE`, `/producers/0/owner_id` |
| I05 | IDs 0, −1, `-0`, 9007199254740992 | `INVALID_PRODUCER`, `/producers/0/<campo>` |
| I06 | IDs `1424800881.0`, `1.4e9` | `INVALID_NUMBER`, `''` |
| I07 | ID com zero à esquerda | `INVALID_JSON`, `''` |
| I08 | campo `previous_names` | `UNKNOWN_FIELD`, `/producers/0` |
| I09 | segunda entrada com o mesmo `repository_id` e outro nome (alias) | `DUPLICATE_PRODUCER`, `/producers/1` |
| I10 | entrada idêntica repetida; mesmo nome com outra caixa e outro ID | `DUPLICATE_PRODUCER`, `/producers/1` |
| I11 | `repository` sem dono, `a/b/c`, com espaço, vazio, `-x/y`, com `\n` no fim | `INVALID_PRODUCER`, `/producers/0/repository` |
| I12 | lista vazia | `EMPTY_PRODUCERS`, `/producers` |
| I13 | o `signing-identities.json` da V1 (`87e59b4`), byte a byte | `MISSING_FIELD`, `/policy` |
| I14 | o mesmo `owner_id` em dois produtores distintos | aceito |

### 11.5 Matriz Q — quarentena

| ID | Entrada | Resultado |
| --- | --- | --- |
| Q01 | inicial | `quarantined() == frozenset()`, `quarantine_entries == ()` |
| Q02 | o exemplo de §7.1, com `reason` fora do ASCII | o digest no conjunto; a entrada preservada, com `date` do tipo `datetime.date` |
| Q03 | o mesmo digest em duas entradas | `DUPLICATE_DIGEST`, `/entries/1/digest` |
| Q04 | `quarantine.json` ausente da fonte | `MISSING_FILE`, `quarantine.json`; nunca quarentena vazia |
| Q05 | digest em maiúsculas; com 63 hexadecimais; `sha512:`; sem prefixo; com espaço no fim; com `\n` no fim | `INVALID_DIGEST`, `/entries/0/digest` |
| Q06 | `reason` `""`, `"   "`, só `\u00a0` (espaço sem quebra, representado aqui por escape ASCII), 1001 caracteres, com `\n`, com `\u0007`, com `\u0085` | `INVALID_TEXT`, `/entries/0/reason` |
| Q07 | `author` `""` e com 101 caracteres | `INVALID_TEXT`, `/entries/0/author` |
| Q08 | `reason` com exatamente 1000 caracteres e `author` com 100 | aceita |
| Q09 | `date` `2026-02-30`, `20261023`, `2026-W43-5`, `2026-10-23T00:00:00Z`, dígitos de largura total | `INVALID_DATE`, `/entries/0/date` |
| Q10 | `date` `2099-01-01` | aceita: nenhuma data é comparada com o relógio |
| Q11 | entrada com os campos da V1 (`added_by`, `added_at`) | `UNKNOWN_FIELD`, `/entries/0` |
| Q12 | o `promotion-quarantine.json` da V1 (`87e59b4`), byte a byte | `MISSING_FIELD`, `/policy` |
| Q13 | `reason` igual a `"[[[[[[[[[[ \"{{{{{{{{{{ \\"` (colchetes, chaves e aspas escapadas dentro do texto, que termina em barra invertida) | aceita: a profundidade conta só fora dos textos |
| Q14 | `reason` igual a `"fim \\"` e, na mesma entrada, um campo `x` com 8 listas aninhadas (11 níveis no total); o mesmo com 5 listas (8 níveis) | `INVALID_JSON`, `''`; `UNKNOWN_FIELD`, `/entries/0` |

### 11.6 Matriz R — leitor, em diretórios temporários

| ID | Entrada | Resultado |
| --- | --- | --- |
| R01 | cada um dos quatro arquivos ausente | `MISSING_FILE`, com o `name` do arquivo |
| R02 | `promotion/` ausente; a raiz inteira ausente | `MISSING_FILE`, `promotion/DEV.json` |
| R03 | link simbólico no lugar do arquivo; `promotion/` como link simbólico; diretório no lugar do arquivo; FIFO (`os.mkfifo`) | `NOT_A_REGULAR_FILE`, sem bloquear: cada `read` roda com prazo (uma thread daemon com `join(timeout=5)`, ou um subprocesso com `timeout`), e prazo vencido é falha do teste |
| R04 | `os.open` com `PermissionError` e `os.read` com `OSError`, simulados por `unittest.mock.patch` no módulo do leitor | `UNREADABLE_FILE`, com o `OSError` em `__cause__` |
| R05 | 1 048 577 bytes; 1 048 576 bytes | `FILE_TOO_LARGE`; lido inteiro |
| R06 | `read('promotion/PROD.json')`, `read('../x')`, `read(None)` | `ValueError`, nenhuma chamada de I/O |
| R07 | `PolicyDirectory('policies')` (raiz relativa) | `ValueError`, nenhuma chamada de I/O |
| R08 | conteúdo e `sha256` | bytes iguais aos do arquivo; `sha256 == hashlib.sha256(bytes).hexdigest()` |
| R09 | raiz que é um link simbólico para um diretório válido | aceita |
| R10 | `FilePolicies(PolicyDirectory(root))` num interpretador novo (`-I -B`), com gancho de auditoria (PEP 578) instalado depois dos imports, como em `tests/architecture/test_domain_import.py:20-54` | exatamente quatro eventos `open` com caminho sob a raiz, um por nome de `POLICY_FILES`, nenhum com flag de escrita; nenhum outro `open` para escrita; nenhum `os.listdir` nem `os.scandir`. `os.lstat`, `os.fstat`, `os.read` e `os.close` não geram evento (F19) |
| R11 | importar `drivers.clock` e `drivers.policy_files` num interpretador novo | nenhum efeito externo (a sonda de `test_domain_import`); nenhum `boto3`, `botocore`, `urllib3` ou `s3transfer` em `sys.modules` |
| RP1 | `FilePolicies(PolicyDirectory(<checkout>/policies))` | carrega |
| RP2 | os produtores do repositório | exatamente o de I01; nenhum `repository_id` 1360616627 (D-A3) |
| RP3 | a política HOM do repositório | `enabled is False` (D-A2), até o contrato da extensão HOM |
| RP4 | `os.listdir` de `policies/promotion` e de `policies/` | as entradas de `policies/promotion` terminadas em `.json` são exatamente `['DEV.json', 'HOM.json']`, ordenadas; as de `policies/` terminadas em `.json` são exatamente `['producers.json', 'quarantine.json']`, e `promotion` aparece com essa grafia. Outras entradas, como um `.DS_Store` não versionado, não contam. Num sistema de arquivos que não distingue maiúsculas, um `dev.json` abriria como `DEV.json` |

### 11.7 Matriz S — snapshot

| ID | Verificação |
| --- | --- |
| S01 | `isinstance(FilePolicies(src), PolicyProvider)`; `promotion` devolve `PromotionPolicy`; `accepted_producers`, tupla de `ProducerIdentity`; `quarantined`, `frozenset` de `str` |
| S02 | a fonte é lida exatamente nos nomes de `POLICY_FILES`, uma vez cada, na ordem, durante a construção |
| S03 | o primeiro erro encerra: com `DEV.json` inválido, só ele é lido; com a quarentena inválida, os quatro; o erro traz o `name` |
| S04 | depois da construção, a fonte esvaziada, ou os arquivos alterados ou apagados no disco: os métodos devolvem os mesmos valores, sem nova leitura |
| S05 | `provenance` com os nomes na ordem e os SHA-256 dos bytes; os mesmos bytes, a mesma procedência; um espaço a mais, outra procedência e o mesmo snapshot |
| S06 | `promotion('DEV')` e `promotion(None)`: `TypeError`; `promotion(Environment.HOM)`: a de HOM |
| S07 | `FilePolicies(object())`: `TypeError`, sem leitura; fonte que devolve outro tipo, ou um `PolicyFile` com outro `name`: `TypeError`; `PolicyFile` com `sha256` inválido ou nome desconhecido: `ValueError` |
| S08 | conteúdo acima do limite vindo de `MemoryPolicySource`: `FILE_TOO_LARGE` |
| S09 | `PolicyConfigurationError` não é `ValueError` nem `PortError`; atributos de §4.3; `__cause__` preservado |
| S10 | métodos chamados com uma fonte que falha em qualquer leitura depois da construção, e sem relógio algum, devolvem os valores |
| S11 | dois snapshots de fontes diferentes são independentes; nenhum estado de módulo muda |
| S12 | `quarantine_entries` na ordem do arquivo; `quarantined()` igual ao conjunto dos digests |

### 11.8 Bateria U — os usos do `PolicyProvider` nos casos de uso

Os casos de uso consultam o `PolicyProvider` só no plano (`usecases.py:204-210`), que também roda como replanejamento sob a trava do `execute_promotion` (`usecases.py:456`). Cada linha monta dois `World` de `usecase_fakes` idênticos: um com o `Policies` do fake e outro com `dataclasses.replace(world.ports, policies=FilePolicies(MemoryPolicySource(documents_for(world))))`. Conferem-se, iguais nos dois: o `Plan` ou o `ExecutionReport`; recibos, eventos e estados do `World`; e a lista de chamadas de porta sem as entradas `PolicyProvider.*`, que só o fake registra. O esboço de referência passou U01 a U08 e U10 nos dois Pythons (F08).

| ID | Arranjo | Resultado esperado (o mesmo dos fakes) |
| --- | --- | --- |
| U01 | `World` padrão, release `(GO, PY)` aprovada, `plan_promotion` DEV | `EXECUTABLE` |
| U02 | DEV desligada | `DISABLED`, sem nenhuma chamada a `ReleaseRecords` (LC-42, `usecases.py:140-141`) |
| U03 | escopo DEV só com `go1-26` | `BLOCKED`, `OUTSIDE_POLICY_SCOPE` |
| U04 | quarentena com o digest de `python3-14` | `EXECUTABLE`: `go1-26` `ELIGIBLE`; `python3-14` `BLOCKED(QUARANTINED)`, local |
| U05 | produtores só `OTHER` | `NOTHING_TO_DO` |
| U06 | HOM habilitada, aprovação HOM de 7 h, soak 6 e soak 8 | plano `EXECUTABLE`, decisão `ELIGIBLE`; plano `NOTHING_TO_DO`, decisão `WAITING` com `ready_at` |
| U07 | `execute_promotion` DEV, sucesso | relatório, recibos, eventos e estados iguais |
| U08 | `execute_promotion` DEV com `TRUST` reprovado em `python3-14` | `go1-26` `PROMOTED`, `python3-14` `REFUSED` |
| U09 | durante U07 | a fonte lida quatro vezes, todas antes de `plan_promotion`; nenhum `STALE_PLAN` |
| U10 | quarentena com o digest de `go1-26`, plano HOM | release `BLOCKED(QUARANTINED)` inteira |

### 11.9 Matriz C — relógio

| ID | Verificação |
| --- | --- |
| C01 | `SystemClock().now()` com `tzinfo is timezone.utc`, entre duas leituras de `datetime.now(timezone.utc)` feitas pelo próprio teste |
| C02 | `isinstance(SystemClock(), Clock)` e `isinstance(FixedClock(instante), Clock)` |
| C03 | `FixedClock(i).now() is i`, em toda chamada |
| C04 | `FixedClock` recusa com `ValueError`: ingênuo, −03:00, `ZoneInfo('UTC')`, `timezone(timedelta(0), 'Z')`, `date`, texto, `None`; aceita `timezone(timedelta(0))` |
| C05 | `LifecyclePorts` com `SystemClock()` e `FilePolicies(...)` passa a conferência de tipos (`usecases.py:91-95`) |

### 11.10 Correspondência com a matriz candidata da preparação do Codex

| Candidata (`preparation.txt:39-48`) | Resolução | Linhas |
| --- | --- | --- |
| P01 DEV, par Go, soak 0 | válida, com `python3-14` no escopo inicial | P01, P02 |
| P02 HOM, par Go, soak 6 | válida em teste; o arquivo do repositório nasce desligado | P02, P03 |
| P03 par incompleto | `UNIT_MEMBERS` | P06 |
| P04 par em ordem invertida | membros fora de ordem: `UNIT_MEMBERS`; unidades fora de ordem: `UNIT_ORDER` | P07, P09 |
| P05 framework repetido ou desconhecido | `DUPLICATE_UNIT`, `UNKNOWN_UNIT`; membro repetido, `UNIT_MEMBERS` | P10, P11, P07 |
| P06 lista vazia | `EMPTY_SCOPE` com a política ligada; válida desligada | P12, P03 |
| P07 `enabled` não booleano | `WRONG_TYPE` | P14 |
| P08 esquema, propriedade duplicada, campo desconhecido ou ausente | `WRONG_SCHEMA`, `DUPLICATE_PROPERTY`, `UNKNOWN_FIELD`, `MISSING_FIELD` | L08, L11 a L15, P13 |
| P09 soak fracionário | `INVALID_NUMBER` | P17 |
| P10 booleano, `NaN`, `Infinity`, negativo, abaixo do piso, acima do teto | `WRONG_TYPE`, `INVALID_NUMBER`, `SOAK_OUT_OF_RANGE` | P15 a P17, L09 |
| P11 teto exato | 8760 aceito, 8761 recusado | P05, P15 |
| I01 IDs textuais | sem conversão: `WRONG_TYPE` | I03 |
| I02 grafia dos IDs | `INVALID_JSON`, `INVALID_NUMBER`, `INVALID_PRODUCER` | I05 a I07 |
| I03 aliases | `UNKNOWN_FIELD`; mesmo ID, `DUPLICATE_PRODUCER` | I08, I09 |
| I04 identidades duplicadas ou conflitantes | `DUPLICATE_PRODUCER` | I09, I10 |
| Q01 mesmo digest em dois repositórios | escopo global, uma entrada; repetida, `DUPLICATE_DIGEST` | Q03, §7.3 |
| Q02 quarentena ausente | `MISSING_FILE` | Q04, R01 |
| Q03 digest ou metadados inválidos | `INVALID_DIGEST`, `INVALID_TEXT`, `INVALID_DATE`, `UNKNOWN_FIELD` | Q05 a Q12 |
| R01 acesso negado, ilegível, JSON quebrado | `UNREADABLE_FILE`, `NOT_A_REGULAR_FILE`, `INVALID_ENCODING`, `INVALID_JSON` | R03, R04, L03 a L07 |
| R02 arquivo muda entre métodos | snapshot: sem efeito | S04 |

## 12. Arquivos e autorizações

### 12.1 Lista exata da CO-05 (Kiro, arquivos novos)

- `src/distroless_factory/adapters/policy_codec.py`
- `src/distroless_factory/adapters/file_policies.py`
- `src/distroless_factory/drivers/policy_files.py`
- `src/distroless_factory/drivers/clock.py`
- `tests/unit/adapters/policy_sources.py`
- `tests/unit/adapters/test_policy_codec.py`
- `tests/unit/adapters/test_file_policies.py`
- `tests/unit/adapters/test_file_policies_usecases.py`
- `tests/unit/drivers/test_policy_files.py`
- `tests/unit/drivers/test_clock.py`

Nenhum arquivo existente é alterado pela CO-05.

### 12.2 Do integrador, antes da base da CO-05

- `docs/engineering/contrato-politicas-relogio-cl-08.md` (este documento) e a entrada da CO-05 no quadro (`tarefas-v2-00.md`).
- Publicados no commit que publica esta CL (decisões A e D): `policies/promotion/DEV.json`, `policies/promotion/HOM.json`, `policies/producers.json` e `policies/quarantine.json`, com os bytes exatos de §5.4, §6.4 e §7.5 (F14); a regra de fronteira por módulo do §2.2 em `tests/architecture/test_boundaries.py`; o extra `aws` com `urllib3==2.8.0` em `pyproject.toml`. `src/distroless_factory/drivers/__init__.py` (só docstring) e `tests/unit/drivers/__init__.py` existem desde `30235dd`.
- No acordo §2, `policies/**` passa à lista de arquivos centrais do integrador, como recomenda o §14, item 5.
- Na publicação da CL-11: o título das regras do arcabouço dos testes offline passa a "todo teste do driver S3", no lugar de "todo teste do driver", para que a regra de nenhum arquivo gravado não alcance os testes do leitor (§11).

### 12.3 Intocados pela CO-05

`ports.py`, `model.py`, `identity.py`, `rules.py`, `usecases.py`, `catalog/**`, `cli.py`, `__main__.py`, `pyproject.toml` (nenhuma dependência nova; `packages.find` já encontra um subpacote com `__init__.py`), `adapters/__init__.py`, `json_records.py`, `receipt_codec.py`, `state_codec.py`, `s3_receipts.py`, `s3_states.py`, `drivers/__init__.py`, os `__init__.py` de `tests/`, os módulos da CO-06 em `drivers/`, `tests/unit/lifecycle/usecase_fakes.py` (só importado), `tests/architecture/**`, `tests/reference_s3/**` e `policies/**`.

### 12.4 Quem faz cada passo, com qual identidade (D-A12)

| Passo | Quem | Identidade | Autorização | AWS |
| --- | --- | --- | --- | --- |
| Publicar esta CL e `policies/**`, commit local em `v2-00/claude-foundation` | Claude | autor Git configurado pelo owner (acordo §9) | integrador, com veto possível do owner | nenhuma |
| Implementar a CO-05, commits locais em branch nova da worktree exclusiva do Kiro, indicada no brief publicado pelo integrador, a partir do SHA de §2.2 | Kiro | idem | tarefa registrada no quadro; D5 confirmado (§14, item 1) | nenhuma; nenhuma rede, salvo instalar no venv, se faltar, o extra `aws` pinado em `pyproject.toml` (`boto3`, `botocore` e `urllib3`) a partir do PyPI, para rodar a suíte da base |
| Revisão independente de §6 e da matriz I | Codex | idem, na própria worktree | quadro | nenhuma |
| Integração local (`--no-ff`) e suíte integrada | Claude | idem | gate único (§13) | nenhuma |
| Mudar o conteúdo de `policies/**` depois da integração | Claude | idem | decisão do owner registrada, por mudança revisada (§14, item 5) | nenhuma |
| Push, PR ou merge remoto | owner | a do owner | autorização explícita (acordo §6.7) | — |

Nenhum passo desta CL acessa a AWS, usa credencial ou perfil ou roda Terraform; a única rede admitida é a instalação do extra acima, e os limites do acordo §11 continuam valendo.

## 13. Aceite (gate único, na integração)

**Defeitos materiais (bloqueiam):**

1. Arquivos fora de §12.1; arquivo existente alterado; dependência de runtime; `src` importando `tests`; capacidade pura importando `drivers`; uma segunda regra de fronteira, ou mudança em `tests/architecture/**` pela CO-05.
2. `isinstance(FilePolicies(...), PolicyProvider)`, `isinstance(SystemClock(), Clock)` ou `isinstance(FixedClock(...), Clock)` falso; assinatura diferente de §3.
3. Qualquer linha das matrizes L, P, I, Q, R, S e C com outro resultado: um arquivo inválido aceito, um válido recusado, outra classe de exceção, outro `code`, `name` ou `field`.
4. Leitura de arquivo, chamada de porta ou leitura de relógio depois da construção do snapshot; leitura repetida, fora de ordem ou além do primeiro erro; procedência diferente dos bytes lidos; arquivo ausente tratado como vazio.
5. Leitor que escreve, lista diretório, segue link simbólico abaixo da raiz, lê além do limite ou faz I/O antes de recusar nome ou raiz.
6. Relógio do sistema que não devolve `timezone.utc`; `FixedClock` que aceita valor fora de §10.2; leitura de relógio fora de `drivers/clock.py`.
7. Qualquer linha U com resultado diferente do dos fakes.
8. RP1 a RP4 falhando sobre o `policies/` da base.
9. `except` sem classe, `except Exception` ou `except BaseException`; `except` de `OSError` ou de uma subclasse sua fora dos passos 2 a 6 de §9.1; `except` de `ValueError` ou de uma subclasse sua fora destes pontos: o `json.loads` (inclusive `json.JSONDecodeError`), o `date.fromisoformat`, a decodificação UTF-8 estrita (`UnicodeDecodeError`) e a construção de `UnitId` e de `ProducerIdentity` (`IdentityError`); `except RecursionError` fora do `json.loads`.
10. Suíte completa em 3.12 e 3.15, editável e instalada fora da raiz, com o extra `aws` de `pyproject.toml` (`boto3==1.43.114`, `botocore==1.43.114`, `urllib3==2.8.0`) instalado, com falha ou skip; algum teste da base da CO-05 deixando de ser descoberto (636 no commit que publica esta CL, F22, mais os da CO-06).

**Conferido pelo integrador na publicação (feito, F14) e na integração:** os quatro arquivos de `policies/` com os tamanhos e os SHA-256 de §5.4, §6.4 e §7.5.

**Observações não bloqueantes (backlog, sem nova rodada):** texto de `detail` e das mensagens; nomes de helpers de teste; redundância entre testes; docstrings; a docstring de `accepted_producers` (§6.4); casos adversariais a mais que a revisão do Codex sugerir com implementação correta. A entrega traz o relatório do acordo §10, com as observações do próprio autor.

## 14. Decisões do owner

Os itens 1 a 3 foram confirmados pelo owner em 2026-10-26 (opção A, #12 §10): só a V2
como produtor aceito, a unidade Python `python3-14` e o soak DEV 0. Os itens 4 e 5
continuam pendentes ou dependem da CL-09.

| # | Decisão | Estado | Bloqueia |
| --- | --- | --- | --- |
| 1 | D5: só a V2 como produtor aceito, com os IDs de §6.4 (D-A3) | CONFIRMADA pelo owner em 2026-10-26 (opção A, #12 §10); o arquivo já estava publicado com esse conteúdo (decisão D) | não bloqueia mais o início da CO-05 (roadmap §7) |
| 2 | Unidade Python da primeira política DEV | CONFIRMADA pelo owner em 2026-10-26 (#12 §10): `python3-14`, como no lote de exemplo da D4. Com só `python3-14`, última na ordem canônica (`units.py:17-22`), nenhuma unidade roda depois da que falha: a diferença entre falha local e erro de porta aparece só no relatório (`CONCLUDED` ou `ENDED`, `usecases.py:287-294`), não no resultado de outra unidade (`aceite-demonstracao-dev.md:27`) | o conteúdo de `policies/promotion/DEV.json`, já publicado com essa escolha (decisão D) |
| 3 | Soak DEV da demonstração | CONFIRMADO pelo owner em 2026-10-26 (#12 §10): 0 h, valor da V1 e piso do modelo; a demonstração não precisa de `WAITING` | idem |
| 4 | `FixedClock` fora dos testes, em execuções controladas | só em DEV, nunca posterior ao `SystemClock` no momento da composição, sempre registrado no relatório; decidido na CL-09 | a CL-09; nada da CO-05 |
| 5 | Quem muda `policies/**` | o integrador como escritor único; cada mudança de conteúdo (habilitar, escopo, soak, produtor, quarentena) por decisão do owner registrada; um caminho de quarentena de emergência fica para os runbooks (M4-04); nesta rodada, nenhuma tarefa de implementação altera `policies/**` (alinhamento do integrador). Exceção do owner (2026-11-10, rodada 88, ponto 4): a sessão F escreve o `policies/promotion/DEV.json` no #122, só esse arquivo e só nesse item. Segunda exceção do owner (D51 §4, que tira o soak obrigatório do HOM, e D55 §4, que manda aplicar a mudança; as duas no #36): a sessão implementadora da Parte A do #233 escreveu o `policies/promotion/HOM.json` em 2026-11-21, só esse arquivo e só o campo `soak_hours`, de 6 para 0 (§5.5). A política HOM continua desabilitada e sem unidades. Remissão registrada em 2026-11-22, na Parte B do #233 | nada da CO-05 |

## 15. Fora deste contrato

| Tema | Onde |
| --- | --- |
| Composição, arquivo de configuração, raiz das políticas, códigos de saída, esquema do relatório com a procedência | CL-09 (M1-09, M2-01, M2-11) |
| Uso do `FixedClock` em execuções controladas | CL-09, com a decisão 4 |
| Identidade de assinatura aceita, verificação de trust e scan, e se o verificador também consulta a quarentena | CL-14 (M1-07) |
| Digests de manifesto de plataforma e de referrers na quarentena | CL-14 e KI-07 |
| Como os registros de release gravam o produtor; igualdade exata com o de `producers.json` | CL-12 (M1-03) |
| Conteúdo e habilitação da política HOM. **Emendado em 2026-11-22 (#233):** os bytes atuais do arquivo estão na §5.5, pela D51. Ficam fora a habilitação e as unidades | extensão HOM (M2-06, M3-13) e o item de ativação do HOM |
| Renomeação de produtor e identidade só pelos IDs | backlog do roadmap; exige mudança do modelo |
| Quarentena de emergência, retirada depois de um recovery, recovery que recusa alvo em quarentena | M2-07 e M4-04 |
| Recarga de políticas em processo longo | nenhum previsto |
| Saúde, consumidores e janelas | fora do `PolicyProvider` (`preparation.txt:55`) |
| Assinatura dos arquivos de política ou conferência da procedência contra o Git | CL-09 (M2-11) |
| Detecção de relógio do host fora de sincronia | operação (M4) |
| Windows | não suportado |

## 16. Fontes e verificação

Sondagens offline, sem rede e sem AWS, em `/Users/tomasalric/Developer/distroless-v2-worktrees/_out/claude/aws-phase-2026-10-23/draft-cl08/probes/`, com Python 3.12.13 e 3.15.0 no macOS (Darwin 25.6.0). O esboço de referência dessas sondagens é só evidência para esta CL, não código para o repositório: a CO-05 implementa a partir do contrato. A revisão adversarial de 2026-10-23 reproduziu F06 a F09 e F16 a partir de cópias e acrescentou F18 a F21, também offline, sem credencial e sem AWS, em `/Users/tomasalric/Developer/distroless-v2-worktrees/_out/claude/aws-phase-2026-10-23/review-cl08/` (abreviado `review-cl08/`); a única rede usada foi a releitura de F10. O alinhamento de 2026-10-23 acrescentou F22, offline, sem rede, sem credencial e sem AWS, em `/Users/tomasalric/Developer/distroless-v2-worktrees/_out/claude/alignment-2026-10-23/cl08/` (abreviado `alignment-2026-10-23/cl08/`), sobre uma cópia da base de publicação feita com `git archive` de `30235dd` e as mudanças do integrador copiadas da worktree de integração, sem escrever nela.

| ID | Fato | Fonte | Estado |
| --- | --- | --- | --- |
| F01 | `json.loads`: propriedade repetida guarda a última; aceita `NaN`, `Infinity` e `-Infinity`; chama `parse_float`, `parse_int` e `parse_constant` com o literal; exceção de gancho atravessa sem tradução; com `bytes`, detecta UTF-16 e UTF-32, descarta o BOM e decodifica com `surrogatepass`; com `str` que começa com BOM, `JSONDecodeError`; recusa caractere de controle literal e zero à esquerda; inteiro de mais de 4300 dígitos dá `ValueError` pelo limite do interpretador, que a mensagem manda ajustar com `sys.set_int_max_str_digits()`; espaço em branco do JSON é espaço, tabulação, LF e CR | `probes/probe_json.log` linhas 1-38 (3.12.13) e 40-77 (3.15.0); `/Users/tomasalric/.kiro/crew-python/cpython-3.12.13-macos-aarch64-none/lib/python3.12/json/__init__.py:315-328, 334-341`; `/Library/Frameworks/Python.framework/Versions/3.15/lib/python3.15/json/__init__.py:313-315, 339-350, 357-365`; `json/decoder.py:133` nas duas instalações; `detect_encoding` e `surrogatepass` em `json/__init__.py:244-271, 341` (3.12) e `:247-274, 365` (3.15); `review-cl08/probes/probe_review.log` linhas 13-19 e 46-52 | VERIFICADO |
| F02 | 100 000 níveis de aninhamento: `RecursionError` no 3.12.13; aceitos no 3.15.0; 1000 níveis aceitos nos dois | `probes/probe_nesting.log` linhas 1-4 | VERIFICADO |
| F03 | `date.fromisoformat` aceita `20261023` e `2026-W43-5` e recusa `2026-02-30` | `probes/probe_json.log` linhas 27-29 e 66-68 | VERIFICADO |
| F04 | `datetime.now(timezone.utc)` tem deslocamento zero e `tzinfo is timezone.utc`; `timezone(timedelta(0)) is timezone.utc`; `timezone(timedelta(0), 'Z')` e `ZoneInfo('UTC')` não são | `probes/probe_json.log` linhas 31-32 e 70-71; `probes/probe_tz.log` linhas 1-2 | VERIFICADO |
| F05 | No macOS: `os.O_NOFOLLOW`, `O_NONBLOCK` e `O_CLOEXEC` existem; abrir um link com `O_NOFOLLOW` dá `OSError` (errno 62); um FIFO abre na hora com `O_NONBLOCK`; um diretório abre só para leitura; arquivo ausente dá `FileNotFoundError`; modo 000 dá `PermissionError` para quem não é root | `probes/probe_json.log` linhas 33-38 e 72-77 | VERIFICADO no macOS; NÃO VERIFICADO no Linux |
| F06 | O leitor do esboço gera quatro eventos de auditoria `open`, todos sem escrita, nenhum `os.listdir` ou `os.scandir`, aceita raiz sob link, e sua importação não carrega `boto3`, `botocore`, `urllib3` nem `s3transfer` | `probes/check_extra.log` linhas 1-10; reproduzido em `review-cl08/ref-copy/probes` nos dois Pythons | VERIFICADO (esboço) |
| F07 | O teste de fronteira de `bd0a24d`, numa cópia com o esboço, recusa `drivers` em três verificações (camada, imports, relógio) e não acusa nada nos módulos de `adapters` | execução de `tests.architecture.test_boundaries` em `draft-cl08/base` (16 falhas, todas em `drivers`); reproduzido em `review-cl08/ref-copy/base` nos dois Pythons | VERIFICADO |
| F08 | O esboço passa 101 verificações nos dois Pythons: amostras das matrizes L, P, I, Q, R, S e C e a bateria U01 a U08; U10 em `check_extra` | `probes/check_reference.log`; `probes/check_extra.log`; reproduzido em `review-cl08/ref-copy/probes` (101 aprovadas nos dois Pythons) | VERIFICADO (esboço) |
| F09 | A suíte de `bd0a24d`, extraída por `git archive`, roda 632 testes, OK, sem skips, no 3.12.13 e no 3.15.0 | execução em `draft-cl08/clean`; reproduzido em `review-cl08/v2-bd0a24d` (632, OK, nos dois Pythons) | VERIFICADO |
| F10 | "The digest property of a Descriptor acts as a content identifier, enabling content addressability." e "It uniquely identifies content by taking a collision-resistant hash of the bytes." | https://github.com/opencontainers/image-spec/blob/main/descriptor.md (lido em 2026-10-23 e relido na revisão, seção "Digests") | VERIFICADO |
| F11 | `alric-corp/alric-containers-image-base-v2`, `repository_id` 1424800881, `owner_id` 178685987 | D-A3: lidos da API do GitHub pelo integrador em 2026-10-23; roadmap M3-08; o `owner_id` de `alric-corp` também está no `subject_prefix` da V1 (`87e59b4:policies/pipeline/config.json:5`) | VERIFICADO pelo integrador; nesta revisão, só o `owner_id` conferido localmente; o `repository_id` NÃO VERIFICADO aqui |
| F12 | Fatos da V1 | objetos Git em `87e59b4`: `policies/pipeline/promote-dev.json:1-9`, `promote-hom.json:1-9`, `policies/pipeline/README.md:42-45, 107-114`, `policies/release/promotion-quarantine.json:1-11`, `policies/release/signing-identities.json:1-7`, `policies/operations/health.json:66-75`, `scripts/pipeline/governance/configuration.py:18-23, 88-109`, `scripts/pipeline/release/find_promotion_candidate.py:148-155`, `scripts/pipeline/release/verify_promotion.py:46-47`, `scripts/pipeline/operations/operational_health.py:506-517`, `policies/pipeline/config.json:5`, `scripts/pipeline/release/lifecycle.py:332-334`, `scripts/pipeline/release/promotion_batch.py:181` | VERIFICADO (leitura) |
| F13 | Fatos da V2 | `bd0a24d`: os caminhos e linhas citados no texto, iguais na base de publicação; `ports.py`, `test_boundaries.py` e `pyproject.toml`, citados na base de publicação; documentos em `0f433f3`, iguais em `30235dd` | VERIFICADO (leitura) |
| F14 | Tamanhos e SHA-256 dos quatro arquivos iniciais | `shasum -a 256` sobre `draft-cl08/policies/**`, com os bytes de §5.4, §6.4 e §7.5; reconferido na revisão a partir dos blocos JSON deste documento (`review-cl08/probes/check_json_blocks.py`) e nos quatro arquivos publicados pelo integrador na base de publicação (`alignment-2026-10-23/cl08/base-sha256.txt`) | VERIFICADO |
| F15 | Matriz candidata e itens da preparação do Codex | `/Users/tomasalric/Desktop/distroless-solution/worktrees-v2/codex-domain/_out/codex/co05-preparation-yq1b98zc/preparation.txt:14-60` | VERIFICADO (leitura); as decisões do owner que ela relata não foram verificadas |
| F16 | `'DEV' == Environment.DEV`, mesmo hash, e `{Environment.DEV: 1}.get('DEV') == 1`; no plano U04, `go1-26` `ELIGIBLE` e `python3-14` `BLOCKED(QUARANTINED)`; no U02, nenhuma chamada a `ReleaseRecords` | `probes/check_more.log` linhas 1-6; reproduzido em `review-cl08/ref-copy/probes` | VERIFICADO |
| F17 | `/tmp` é link para `private/tmp` nesta máquina (macOS 26.6.2); o exemplo de quarentena de §7.1 é aceito pelo codec do esboço | `probes/probe_tmp.log` linhas 1-3; `examples/quarantine-example.json` | VERIFICADO |
| F18 | A entrada `drivers` proposta pela CL-11 (`DRIVER_CAPABILITIES['drivers']`: `adapters` e `lifecycle`; `base64`, `hashlib`, `threading` e `urllib.parse`; o SDK) recusa os módulos desta CL em cinco pontos (`os`, `pathlib`, `stat`, `datetime` e a leitura do relógio); com o delta que o §2.2 propunha na revisão, os 11 testes de fronteira passam em 3.12.13 e 3.15.0 sobre `bd0a24d` com os esboços da CL-08 e da CL-11, e 12 violações injetadas continuam recusadas. A CL-11 também diz que `drivers` nunca importa `os`, deixa a exceção do relógio para a CL-08, exige o extra `aws` para a suíte (erro, nunca skip) e proíbe arquivo gravado em "todo teste do driver" | `draft-cl11/contrato-transporte-s3-cl-11.md` linhas 105, 111, 217, 219, 460-468 e 737 (SHA-256 `81a91fd1dbfaf76f2d6c2e9f4fcc438cecccccd584de6a9c8574bb2b437db2ed` na leitura); `draft-cl11/boundary/tree/tests/architecture/test_boundaries.py` (SHA-256 `f84ec78999c4a5decde2a5c25fc1e8ef779e714bb4c9a2038d108d516b472b22`); `review-cl08/boundary/cl08-delta-on-cl11.diff`, `run.log` e `inject.log` | VERIFICADO; a parte do delta foi substituída pela regra publicada pelo integrador (decisão A; §2.2, F22); a CL-11 é rascunho e pode mudar |
| F19 | Fatos do Python usados no texto: `timedelta(hours=9999999999999999)` levanta `OverflowError`; `float(2**53 + 1) == float(2**53)`, `sys.float_info.mant_dig == 53` e 2^53−1 tem 16 dígitos; `\d` aceita dígitos de largura total e `[0-9]` não; `DIGEST.match` aceita um espaço final, um padrão com `^…$` aceita um `\n` final, e `fullmatch` recusa os dois; `'\u00a0'.isspace()` é verdadeiro e `str.strip()` remove esse espaço sem quebra; `str.encode('utf-16')` começa com `FF FE` e `str.encode('utf-32')` com `FF FE 00 00` (máquina little-endian); `utf-16-le` sem BOM decodifica como UTF-8 e cai no `JSONDecodeError`; `json.loads` de `bytes` aceita UTF-32 e um substituto codificado em UTF-8; `date.fromisoformat` recusa um `\n` final e dígitos de largura total; eventos de auditoria: `open` para `os.open`, `os.listdir` e `os.scandir` para as listagens, nenhum para `os.lstat`, `os.stat`, `os.fstat`, `os.read` e `os.close` | `review-cl08/probes/probe_review.log` linhas 1-32 (3.12.13) e 34-65 (3.15.0); `review-cl08/probes/probe_audit_scandir.log` linhas 1-2; `review-cl08/probes/probe_review2.log` linhas 1-2 | VERIFICADO |
| F20 | `open(2)` do macOS: com `O_NOFOLLOW`, a abertura falha se o alvo, o último componente, é link (`ELOOP`); `O_NOFOLLOW_ANY` recusa link em qualquer componente; com `O_NONBLOCK`, `open` não espera o arquivo ficar disponível. `os.O_NOFOLLOW_ANY` existe no Python 3.12.13 e 3.15.0 desta máquina | `/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk/usr/share/man/man2/open.2` linhas 187-198, 220-226, 251-257 e 402-409; `review-cl08/probes/probe_nofollow_any.log` linhas 1-2 | VERIFICADO no macOS; NÃO VERIFICADO no Linux |
| F21 | As linhas acrescentadas ou precisadas pela revisão (L04, L06, L07, P22, I11, Q05, Q06, Q13 e Q14) dão o resultado da tabela com o esboço de referência, nos dois Pythons | `review-cl08/probes/check_added_rows.py`; `review-cl08/probes/check_added_rows.log` linhas 1-16 (3.12.13) e 17-32 (3.15.0) | VERIFICADO (esboço) |
| F22 | Base da sondagem histórica: `git archive` de `30235dd` mais as mudanças do integrador lidas em 2026-10-23 (`tests/architecture/test_boundaries.py`, SHA-256 `b32a3893e4727a95f8bd1867d72877519ff0c9bc90c6dc706dcd026ce3195c61` naquela sondagem; após G3, que acrescenta `urllib3` à concessão de `drivers.ecr`, o arquivo de `885841d` tem SHA-256 `a3af0748424209a85edd8eba7ed99e94508da8a2fbacc4b2dd3392265fad4960`; `pyproject.toml`, SHA-256 `5ced359699875af53075b2d5e0544d3cfc3b16ea765819c2d730bec7efa90ddb`, com `aws = ["boto3==1.43.114", "botocore==1.43.114", "urllib3==2.8.0"]`; `ports.py`; `policies/**`). A árvore técnica revisada `885841d` roda 636 testes, OK, sem skips, no 3.12.13 e no 3.15.0, 13 deles de fronteira. A revisão de integração repetiu, sobre o arquivo `a3af0748…`, os 13 testes de fronteira e as 21 injeções nos dois Pythons, com os mesmos 18 casos recusados e três aceitos; essa confirmação está registrada nos logs citados, sem extrapolá-la para outro SHA. Com os esboços da CL-08 e o da CL-11 copiados para essa base, os 13 passam nos dois Pythons; 18 violações injetadas são recusadas: `drivers/s3.py` importando `os` ou `pathlib`; `policy_files.py` lendo o relógio, chamando `open()` ou importando `datetime`, `subprocess`, `os.path` ou `boto3`; `clock.py` importando `os`, `hashlib` ou `catalog`, ou chamando `print()`; `policy_codec.py` importando `os` ou lendo o relógio; `file_policies.py`, `lifecycle/rules.py` e a CLI importando `drivers`, a CLI também dentro de função. Três são aceitas pela própria regra: `composition` importando `drivers`; `policy_codec.py` importando `hashlib`, agora entre as extras de `adapters`; e `from os import path` em `policy_files.py`, cujo nome importado é `os`. As decisões de alinhamento registram a sondagem do próprio integrador: 13 testes de fronteira e 12 violações injetadas recusadas | `alignment-2026-10-23/cl08/base-sha256.txt`, `base-suite.log`, `inject.py` e `inject.log`; decisões de alinhamento do integrador de 2026-10-23 (preâmbulo e decisão A), cópia em `alignment-2026-10-23/cl08/alignment-decisions.md`; confirmação posterior em `integration-885841d/fidelity-cl08/probe/inject-885841d.log` e `verify-cl08-f1/inject-a3af0748.log` | VERIFICADO |
