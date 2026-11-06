# Quadro de tarefas da V2-00

| Informação | Valor |
| --- | --- |
| Regras | [`acordo-de-trabalho.md`](acordo-de-trabalho.md) |
| SHA-base de interface | `0a1edc47be6651266710540753e3c77090c41005` (empacotamento + `catalog/model.py` + testes de arquitetura) |
| Ponto de partida das frentes | o commit que adiciona este quadro, filho do SHA-base que só acrescenta documentos (`git diff --stat 0a1edc4 <ponto>` toca apenas `docs/`) |
| V1 de referência | `alric-corp/alric-containers-image-base`, `origin/develop` em `87e59b4f2b5a5a55fa3d23da1cfcd76ab516ee0f`, lida só por objetos Git |

Estados: `PRONTA`, `EM ANDAMENTO`, `ENTREGUE` (commits na branch da frente), `INTEGRADA`, `BLOQUEADA` (com o motivo).

## Resumo

| ID | Responsável | Estado | Depende de |
| --- | --- | --- | --- |
| CL-01 | Claude | INTEGRADA (`0a1edc4`) | — |
| CL-02 | Claude | INTEGRADA | CL-01 |
| CO-01 | Codex | INTEGRADA (`1ca351b`, merge `ad945be`) | CL-01 |
| KI-01 | Kiro | INTEGRADA (`0cb8d90`, merge `c15a0ec`) | CL-01 |
| KI-02 | Kiro | INTEGRADA (`0cb8d90`, merge `c15a0ec`); suplemento N1–N4 integrado (`0d33729`, merge `48ffa34`) | — |
| KI-03 | Kiro | INTEGRADA (`0cb8d90`, merge `c15a0ec`); revisada pelo integrador, falta a revisão do owner | — |
| CL-03 | Claude | INTEGRADA: V2-00 concluída tecnicamente no escopo local em 2026-10-19 | CO-01, KI-01, CL-02 |
| KI-04 | Kiro | INTEGRADA no escopo offline revisado: modelo de referência S3 offline e independente em `tests/reference_s3` (`cd3664f`, merge `3c869be`) e extensão de listagem de versões (`a15aee4`, merge `6a1fa16`), cada um com PASS do Codex no SHA exato; correção do limite de `max_keys` (`dc822ff`, merge `d88d390`), com PASS na revisão delimitada do integrador | KI-03 |
| CO-02 | Codex | INTEGRADA (`4269409`, merge `ac55cc4`) | CL-04 |
| CL-04 | Claude | INTEGRADA (`872d626`) | CL-03 |
| CL-05A | Claude | PARCIAL: contrato consolidado; o I1 tem escopo próprio, e o contrato completo depende do §6–§8 | CO-02 |
| CL-05B | Claude | INTEGRADA: I1 revisado e aprovado tecnicamente no escopo local simulado (`aba2095`); sem conformidade AWS nem autorização de operação; o próximo incremento não está autorizado | CO-02, CL-05A |
| G2 | Claude | INTEGRADA: G2.1 aceito tecnicamente no escopo local simulado (`97dacdb`): leitura de evidências e classificação da reconciliação DEV ([`contrato-evidencias-g2.md`](contrato-evidencias-g2.md)), sobre portas em memória; G2.2A aceito tecnicamente no mesmo escopo (`099a858`): gravação do evento terminal ausente pelo `repair`, só offline; G2.2B aceito tecnicamente no mesmo escopo (`1a78298`): finalização dos estados com remoção de holds próprios elegíveis, só em DEV e offline; sem conformidade AWS nem autorização de operação; o resto do G2 não está autorizado | CL-05B |
| CL-06 | Claude (contrato) e Codex (implementação) | INTEGRADA (`720374e`, merge `bd3c260`): primeiro adapter S3, os cinco métodos de `TerminalReceipts`, offline sobre transporte injetado; 524 testes, 0 skips, 3.12 e 3.15, instalado fora da raiz; observações não bloqueantes no backlog do roadmap | KI-04; D8g–D8j só para o transporte real |
| CL-07 | Claude | §A `UnitStates`: INTEGRADA pela CO-03 (merge `c69d75f`); §B `ReleaseRecords` sobre o layout da V1: OBSOLETA com a aposentadoria da V1 na AWS (2026-10-23), substituída por um contrato de registros nativos da V2 na fase AWS | CL-06 |
| CO-03 | Codex | INTEGRADA (`45f6dd3`, merge `c69d75f`): adapter S3 de `UnitStates`, com PASS na revisão independente do Kiro no SHA exato; reforço de testes da CL-06 e da CO-03 (`5c7fc88` e `031dd77`, merge `bd0a24d`) | CL-07 §A |
| KI-05 | Kiro | CANCELADA (2026-10-23), sem nenhuma chamada AWS: o owner destruiu os recursos AWS da V1 em DEV e HOM, e não há release store nem registry da V1 a ler; o inventário de ambiente limpo e o read-back da fundação V2 ficam com a KI-09 | — |
| KI-06 | Kiro | INTEGRADA (`17f6949` e `9555323`, merge `f4cb616`): aceite escrito da demonstração DEV, matriz D-01 a D-14, e 10 testes sobre os casos de uso reais com os dois adapters S3, offline; branch `v2-02/kiro-co03-acceptance` sobre `45f6dd3` | CL-06, CO-03 |
| ROADMAP | Claude | PROPOSTO ao owner: [`roadmap-v2.md`](roadmap-v2.md), marcos M1–M4, definição de pronto e backlog; reescrito em 2026-10-23 para a V1 aposentada e o ambiente AWS limpo | — |
| V1-AWS | Owner | APOSENTADA (2026-10-23): todos os recursos AWS da V1 destruídos em DEV e HOM (repositórios ECR, imagens, buckets e históricos); o workflow de certificação FULL do catálogo não existe mais; o repositório Git da V1 segue como referência só de leitura de código, políticas e definições de imagem | — |
| AWS-CONTRACTS | Codex nesta rodada sem Claude | BASE PUBLICADA para a divisão CO-06; incorpora consolidação `885841d`, correções `73c570c` e emenda IAM `5cb6db8`. O owner promoveu Kiro a implementador; coordenação pelo Conductor e integração local pelo Kiro Crew (acordo §13, owner 2026-10-24), sem alterar a frente Claude | confirmações operacionais abaixo; não declara CO-06 integrada |
| CL-08 | Claude | contrato consolidado: políticas e relógio; D5, unidade Python `python3-14` e soak DEV 0 confirmados pelo owner em 2026-10-26 (opção A, #12 §10); implementação CO-05 não iniciada | CO-06 antes da CO-05 |
| CL-09 | Claude | contrato consolidado: composição, CLI e gates; 401/403 são não concluídos; implementação CO-07 não iniciada | CO-05 e CO-06 integradas |
| CL-10 | Claude | contrato consolidado/corrigido: fundação DEV; operator OIDC externa já criada com uma inline, conformance separada na IaC; nenhum apply | principals/perfis da conformance, identidade KI-09 e controles do owner |
| CL-11 | Claude | contrato consolidado: transporte S3 de um envio por chamada; KI-08 depende de janela própria | D8j; CO-06 |
| CL-13 | Claude | contrato consolidado e alinhado ao KI-07 entregue; CO-08 não iniciada | KI-07 e CO-07 integradas |
| CO-06 | Kiro: Terraform, driver S3 e integração local; Codex: revisão; Conductor: coordenação | DELEGADA: 48 caminhos Terraform CL-10 e seis caminhos driver CL-11 para implementação offline pelo Kiro (decisão C1 do owner de 2026-10-26, que passou o driver do Codex ao Kiro); driver depende da D8j. Um gate após as entregas e a revisão independente do Codex; implementação ainda não entregue | base completa no brief; D8j só para driver; AWS depende de fundação/janelas |
| CO-05 | Kiro (impl), Codex (revisão) | NÃO INICIADA: políticas e relógio (CL-08), na fila depois da CO-06 (implementação passada ao Kiro pela decisão C1 do owner de 2026-10-26) | CO-06; D5, Python `python3-14` e soak DEV 0 confirmados pelo owner em 2026-10-26 (opção A, #12 §10), não como gate novo do loader |
| CO-07 | Kiro (impl), Codex (revisão) | NÃO INICIADA: composição e CLI (CL-09), depois da CO-05 (implementação passada ao Kiro pela decisão C1 do owner de 2026-10-26) | CO-05 e CO-06 |
| CO-08 | Kiro (impl), Codex (revisão) | NÃO INICIADA: adapter e driver ECR (CL-13), depois da CO-07 (implementação passada ao Kiro pela decisão C1 do owner de 2026-10-26) | CO-07 e KI-07 integradas |
| KI-07 | Kiro | ENTREGUE em `3eccc6268b086d919ba0f1acb20aa1fcde946c8b`, ainda não integrado nem liberado nesta consolidação; não refazer o modelo para alterar sua hipótese padrão | liberação e gate de integração |
| KI-09 | Kiro e Codex, por componente | PENDENTE: Codex revisa o driver S3; Codex revisa Terraform e os 22 mutantes (decisão C1 do owner de 2026-10-26, que passou a revisão do driver do Kiro ao Codex). Inventário/read-back seguem identidade autorizada; coleta Terraform pelo próprio Kiro exige conferência independente do Codex. Consultas preliminares Codex não são GO integral | SHA exato de cada entrega; identidade/janela para leitura; apply antes do read-back |
| KI-08 | Kiro | NÃO INICIADA: conformidade S3 hospedada, fora de `tests/`, somente na janela própria | fundação e CO-06 integradas; autorização da janela |
| KI-10 | Kiro | NÃO INICIADA: conformidade ECR hospedada em `hosted/ecr_conformance/`, somente na janela própria | CO-08; autorização da janela |

---

## Consolidação da fase AWS — base e limites da entrega

Fonte: rascunhos arquivados pelo integrador em `v2-aws-phase-drafts-20261023/`, decisões A–G e pedidos posteriores do owner sobre a role da pipeline. A primeira consolidação é `885841d989a0c50f1fe78d465885755fccfb2ea6` (base `30235dd`); a correção da revisão é entregue em branch própria `v2-03/codex-aws-review-fixes`, sem alterar a branch/worktree do Claude. Nesta rodada o Claude não participa: o Codex publica a base de delegação na própria branch, preservando a frente do Claude. O SHA completo do commit publicado será a base dos dois briefs. Naquele retrato, a parte Terraform offline podia começar e o driver ainda dependia da D8j; a decisão dela em 2026-10-26 está registrada abaixo. Nenhuma parte está implicitamente integrada ou aceita.

Contratos completos: [CL-08](contrato-politicas-relogio-cl-08.md), [CL-09](contrato-composicao-cli-cl-09.md), [CL-10](contrato-ambiente-aws-cl-10.md), [CL-11](contrato-transporte-s3-cl-11.md) e [CL-13](contrato-registry-ecr-cl-13.md). Cada implementação usa somente a allowlist do seu contrato. A CO-06 tem 48 caminhos Terraform e seis de driver/testes, disjuntos. A lista Terraform é atribuída ao Kiro; a lista driver também ao Kiro (decisão C1 do owner de 2026-10-26, que passou o driver do Codex ao Kiro), sem sobreposição. Arquivos centrais, inclusive o `tests/unit/hosted/__init__.py` preparado para KI-08, não são editados pelos implementadores da CO-06. Os briefs ficam fora do repositório, na área própria `_out/codex/` indicada no relatório, para o owner encaminhar; não foram enviados nem constituem autorização de janela.

**IAM decidido e executado por pedidos específicos do owner (2026-10-24):** `arn:aws:iam::712107929769:role/itau-github-repo-factory-distroless-v2`, externa ao Terraform; uma inline homônima única, zero managed policies, duração máxima 3600 segundos. Trust exclusiva do provedor GitHub OIDC existente: audience `sts.amazonaws.com` e subject em `StringLike` `repo:alric-corp@178685987/alric-containers-image-base-v2@1424800881:ref:refs/heads/*`. Na trust, somente a branch tem curinga, conforme a decisão final do owner; não está limitada à `main` nem inclui autorização IAM local. A role inicialmente chamada `distroless-v2-dev-operator` foi substituída e sua ausência conferida. Policy: leitura S3 `v2/*`, PUT nos três prefixos DEV e quatro ações ECR em `arn:aws:ecr:us-east-1:712107929769:repository/image-base-*`, por novo pedido do owner para abranger novos frameworks; sem upload/exclusão/configuração antecipados. Access Analyzer sem findings, 80 decisões do simulador IAM conferidas e inline gravada confirmada por releitura. A conformance continua separada na IaC. A existência da operator não é evidência de execução da pipeline, de gates, da fundação ou do inventário KI-09.

**Decisões registradas:** D4 (executor compartilhado) e D8j (extra AWS) foram dadas como decididas pelo owner em 2026-10-26 ([#12 §10](https://github.com/alric-corp/alric-containers-image-base-v2/issues/12)). **Pendências operacionais separadas:** autorização de push/publicação, controles da fundação e janelas continuam com o owner; o estado de D4/D8j não as concede. D5 (política de produtores) e a seleção Python/soak DEV foram confirmadas pelo owner em 2026-10-26 (opção A, #12 §10): só a V2 como produtor, `python3-14` e soak 0. A escolha do repositório para a role não decidiu D5 por inferência; a decisão veio do registro do owner. Principals/perfis da conformance e identidade/executor do KI-09 ainda precisam ser definidos; a exceção administrativa do Codex não passa ao Kiro nem libera apply/hosted/HOM. O caminho crítico da demonstração inclui publicar o código e o workflow autorizado, obter OIDC no job e usar o perfil de web identity da CL-09. Nenhum novo gate de proteção de branch ou restrição de workflow foi criado nesta correção.

As referências à D8j na coluna de dependências e no histórico da CL-06 preservam os pré-requisitos dos retratos anteriores; o estado dessa decisão é o de 2026-10-26 registrado acima. Os demais pré-requisitos não mudam.

**Revisão recuperada:** oito análises geraram 41 sinalizações materiais, com duplicatas; vinte verificadores retornaram e vinte e um falharam por limite. O término do workflow não significa PASS. A continuação reaproveita essas evidências, fecha os grupos de correções e registra a triagem, inclusive os itens superados por decisões posteriores do owner; não repete a auditoria geral.

**Rodada sem Claude:** a CO-06 é dividida em Terraform (Kiro, 48 caminhos) e driver S3 (Kiro, seis), pela decisão C1 do owner de 2026-10-26, que passou o driver do Codex ao Kiro. Codex revisa Terraform; Codex revisa driver; as duas revisões antecedem um único aceite e integração local pelo Kiro Crew (acordo §13), com a coordenação do Conductor. Depois seguem CO-05 → CO-07 → CO-08 e KI-08 → M2-02 → KI-10, conforme dependências e novas atribuições. KI-07 permanece entregue, sem incorporação automática. Perfis e janelas continuam do owner; o novo papel não transfere credenciais nem libera apply. A leitura preliminar do Codex é evidência de preparo, não aceite independente integral do KI-09.

---

## CL-01 — Base compartilhada mínima

- **Responsável:** Claude. **SHA-base:** `7d1a379`. **Branch e diretório:** `v2-00/claude-foundation`, `claude-foundation/`.
- **Caminhos de escrita:** `pyproject.toml`, `.gitignore`, `src/distroless_factory/__init__.py`, `src/distroless_factory/catalog/{__init__,model}.py`, `tests/**/__init__.py`, `tests/architecture/`, `tests/unit/catalog/test_model.py`.
- **Interfaces publicadas:** `catalog.model` (`ReleaseUnit`, `Selection`, `SelectionIssue`, `IssueCode`, `SelectionError`) e a API documentada no docstring de `catalog/model.py`.
- **Aceite:** `pip install -e .` em venv 3.12; 17 testes verdes; teste de fronteiras falha em cada violação injetada (import de `os`, import da CLI, `open()`, capacidade não declarada, dependência externa). **Cumprido em `0a1edc4`.**

## CL-02 — CLI, execução instalada e documentação mínima

- **Responsável:** Claude. **SHA-base:** `0a1edc4`. **Branch e diretório:** `v2-00/claude-foundation`, `claude-foundation/`.
- **Caminhos de escrita:** `src/distroless_factory/{cli,__main__}.py`, `pyproject.toml` (`[project.scripts]`), `README.md`, `tests/unit/test_cli.py`.
- **Interfaces utilizadas:** `catalog.model`; API de `catalog.units` (importada pela CLI; os testes da CLI usam um catálogo falso injetado e não dependem de CO-01).
- **Aceite:**
  1. `distroless-factory units list` e `distroless-factory units validate NOME...`, com `--format text` (padrão) e `--format json`; `python -m distroless_factory` equivalente; `--version`.
  2. JSON com `schema_version: 1`. `list`: `units[]` com `unit_id`, `runtime`, `dev`, `members`. `validate`: `valid`, e `units[]` + `artifacts[]` quando aceita ou `issues[]` com `code`, `subject`, `detail` quando recusada.
  3. Códigos de saída: `0` aceita, `1` seleção recusada, `2` uso inválido.
  4. Testes de arquitetura verdes; README com instalação, testes e execução.
- **Situação:** cumprida na branch de integração. Instalação não editável em 3.12 e 3.15, executada fora da raiz do código, com 27 testes verdes. `units list` e `units validate` dependem de CO-01 e só são provados de ponta a ponta em CL-03.

## CO-01 — Domínio canônico das nove unidades e validação de seleção

- **Responsável:** Codex. **SHA-base:** `0a1edc4` (partir do ponto de partida deste quadro). **Branch e diretório:** `v2-00/codex-domain`, `codex-domain/`.
- **Caminhos de escrita:** `src/distroless_factory/catalog/units.py`; arquivos novos `tests/unit/catalog/test_*.py`, exceto `test_model.py`.
- **Interfaces utilizadas (somente leitura):** `catalog.model`. Exportar exatamente a API listada no docstring de `catalog/model.py`.
- **Aceite:**
  1. `canonical_units()` devolve as 9 units do ADR-0010 D1 nesta ordem: `dotnet10`, `go1-25`, `go1-26`, `java21`, `java25`, `nodejs22`, `nodejs24` (pares com `-dev`), `python3-13`, `python3-14` (singletons). São 16 artifacts, 7 pares e 2 singletons, sem repetição.
  2. `catalog_artifacts()` devolve os 16 nomes na ordem das units, com o runtime antes do dev.
  3. `check_coverage(artifacts)` levanta `ValueError` com os nomes faltantes e os desconhecidos (ordenados) quando o conjunto difere, e também quando há nome repetido. Esta é a invariante I1 do ADR-0010 para quando houver receitas na V2.
  4. `validate_selection(names)` aceita `list` ou `tuple`; `str`, `bytes` ou não-sequência levantam `TypeError` (erro do chamador, não da seleção). Regras:
     - seleção vazia gera só `EMPTY_SELECTION`;
     - nome que não é `str` ou é vazio gera `INVALID_NAME`;
     - nome repetido gera `DUPLICATE_NAME`, uma vez por nome;
     - nome fora do catálogo gera `UNKNOWN_NAME` (comparação exata, sensível a maiúsculas);
     - unit com parte dos membros selecionada gera `INCOMPLETE_UNIT`, com `subject` = `unit_id` e os membros faltantes em `detail`.
     - Todas as issues são coletadas. A ordem segue a declaração de `IssueCode` e, dentro de cada código, a primeira aparição na entrada (nomes) ou a ordem canônica (units).
     - Aceita devolve `Selection` com as units em ordem canônica, qualquer que seja a ordem da entrada.
  5. Propriedade exaustiva sobre os 65.536 subconjuntos dos 16 artifacts: aceita se e só se não vazio e toda unit tocada está completa; os membros aceitos são iguais aos da regra da V1 (`release_units()` de `scripts/pipeline/release/release_manifest.py` em `87e59b4`), reproduzida no teste como oráculo, sem importar a V1.
  6. Domínio puro: `tests/architecture` verde sem alteração; nenhuma dependência nova; nada fora dos caminhos de escrita.
  7. Suíte completa verde em Python 3.12 e na versão mais nova disponível localmente, cada uma no venv próprio da frente.

## KI-01 — Fixtures V1 sanitizadas e testes de contrato do catálogo

- **Responsável:** Kiro. **SHA-base:** `0a1edc4` (partir do ponto de partida deste quadro). **Branch e diretório:** `v2-00/kiro-contracts`, `kiro-contracts/`.
- **Caminhos de escrita:** `tests/fixtures/**`, `tests/contracts/**` (incluindo `tests/contracts/__init__.py`).
- **Interfaces utilizadas:** `catalog.model` e a API documentada de `catalog.units` (implementada em paralelo por CO-01).
- **Aceite:**
  1. `tests/fixtures/v1/release-units/` contém saídas registradas da V1 em `87e59b4`: as 511 seleções formadas por units completas, com os `units` esperados, e um conjunto de seleções recusadas, cada uma com a mensagem da V1 e os `IssueCode` esperados na V2. As saídas são geradas na pasta de saídas da frente a partir de `git archive` da V1, nunca da working tree.
  2. Se a V1 tiver manifestos reais versionados em fixtures, a relação `images` → `units` deles entra como fixture. Leitura do S3 DEV só se o repositório não tiver nenhum, conforme o acordo (§7).
  3. Arquivo de procedência por fixture, com origem, SHA, comando gerador e SHA-256. Um teste de integridade confere os hashes e procura material proibido (chaves de acesso, tokens, `X-Amz-`, URLs assinadas, request IDs). IDs de conta e nomes de bucket são trocados por marcadores, salvo quando o contrato precisar deles.
  4. Os testes de contrato importam `distroless_factory.catalog.units` e usam `skipUnless` apenas para a ausência desse módulo; depois da integração não pode haver skip (aceite de CL-03).
  5. Testes sem rede e sem AWS; `tests/architecture` verde.
- **Achado de integração (devolvido ao Kiro em 2026-10-19):**
  - `tests/contracts/test_release_units_contract.py` pula em qualquer `ImportError`, o que transforma um erro interno de import de `catalog/units.py` (ou de algo que ele importa) em skip silencioso. O skip só pode valer para a ausência do próprio módulo, por exemplo `except ModuleNotFoundError as error:` seguido de `if error.name != 'distroless_factory.catalog.units': raise`.
  - A correção é feita na worktree do Kiro, validada e liberada com um SHA novo; `8c51264` não será integrado.
  - **Resolvido em `0cb8d90`:** o skip só ocorre na ausência do próprio módulo. O integrador confirmou numa cópia descartável: erro interno de import → erro; módulo ausente → 8 skips; código integrado → 0 skips.
  - As saídas em `_out/kiro/` e `.kiro/settings/` dentro da worktree ficam fora do commit.
  - Conferência offline do integrador: as fixtures batem com a `release_units()` real da V1 (511 aceitas, 7 recusadas).

## KI-02 — Catálogo de cenários de falha

- **Responsável:** Kiro. **SHA-base:** idem KI-01. **Branch e diretório:** `v2-00/kiro-contracts`, `kiro-contracts/`.
- **Caminhos de escrita:** `docs/engineering/catalogo-cenarios-falha.md`, `tests/fixtures/scenarios/catalog.json`, `tests/contracts/test_scenario_catalog.py`.
- **Interfaces utilizadas:** nenhuma de código. Fontes: testes de lifecycle da V1 em `87e59b4`, anexo A.2 do ADR-0011, procedimento G01 e §16 do inventário.
- **Aceite:** cada cenário tem ID estável, fonte (`arquivo::teste@SHA` ou seção de documento), comportamento da V1 em uma frase, proposta P/C/A/D e etapa-alvo da V2. Contagens reconciliadas com as fontes (50 de lifecycle, 20 do A.2, G01), com explicação de qualquer diferença; nenhum cenário sem fonte. Um teste garante IDs únicos, campos obrigatórios e consistência entre o JSON e o documento.

## KI-03 — Revisão das premissas do modelo de referência S3

- **Responsável:** Kiro. **SHA-base:** idem KI-01. **Branch e diretório:** `v2-00/kiro-contracts`, `kiro-contracts/`.
- **Caminhos de escrita:** `docs/engineering/modelo-referencia-s3-premissas.md`.
- **Interfaces utilizadas:** nenhuma de código. Fonte: `tests/unit/pipeline/release/s3_reference_model.py` da V1 em `87e59b4` e a documentação pública da AWS (escrita condicional com `If-None-Match`, 412 × 409, versionamento, delete markers, paginação de `ListObjectsV2`).
- **Aceite:** cada comportamento modelado aparece com a linha da V1, o comportamento documentado pela AWS (com link), um veredito (confirmado, divergente ou não verificado) e o que o transplante precisa mudar. Nenhum transplante nesta tarefa. Nenhuma sondagem por escrita: um PUT condicional também é escrita.

## KI-04 — Modelo de referência S3 offline (`tests/reference_s3`)

- **Responsável:** Kiro. **Branch e diretório:** `v2-02/kiro-s3-reference-model`, `kiro-contracts/`, sobre `aff58e4`.
- **Situação do KI-04 inicial:** INTEGRADA no escopo offline revisado. Entregue em 2026-10-22: modelo e testes em `f15ee16`, registro em `cd3664f`. O relato do Kiro está na seção KI-04 de `modelo-referencia-s3-premissas.md`.
- **Parecer do Codex sobre `cd3664f` (2026-10-22):** `KI_04_REVIEW`, `STORAGE_PRIMITIVE_SEPARATION` e `CONDITIONAL_WRITE_SEMANTICS` PASS; `ERROR_412_EXTRA_DATA` AUXILIARY; `VERSION_LISTING_PUBLIC_API` GAP; `CL_06_TRANSPORT_READINESS` EXTENSION_REQUIRED. A lacuna é uma capacidade adicional necessária à CL-06, não reprovação do subconjunto entregue.
- **Integração (2026-10-22, autorizada pelo owner):** o SHA exato `cd3664f`, por merge local `--no-ff` em `3c869be`. O delta desde `aff58e4` tem só os quatro arquivos do KI-04: `tests/reference_s3/__init__.py`, `model.py` e `test_reference_model.py`, e a seção KI-04 de `modelo-referencia-s3-premissas.md`. Os 27 testes do modelo e a suíte completa, de 387 testes, passam com 0 falhas e 0 skips em 3.12; `src` e `pyproject.toml` não mudaram.
- **Extensão de listagem de versões:** INTEGRADA no escopo offline revisado. Entregue pelo Kiro em `a15aee4` (2026-10-22), na mesma branch: um commit sobre `cd3664f` com três caminhos, `tests/reference_s3/model.py`, `tests/reference_s3/test_reference_model.py` e a seção KI-04 de `modelo-referencia-s3-premissas.md`.
- **Parecer do Codex sobre `a15aee4` (2026-10-22):** `KI_04_VERSION_EXTENSION_REVIEW`, `PUBLIC_VERSION_ENUMERATION`, `PAGINATION_WITHIN_ONE_KEY` e `DELETE_MARKER_VISIBILITY` PASS; `TEST_ONLY_SHORTCUT_DEPENDENCY` NONE; `CL_06_MODEL_CAPABILITY` READY. O Codex reportou 411 testes na suíte completa em 3.12, com zero skips, 51 do modelo em 3.12 e em 3.15 e 23 reproduções independentes em cada versão. Observação não bloqueante: o modelo não aplica integralmente o limite superior de `max_keys`. O Kiro a corrige em commit separado, que só entra depois da revisão do próprio delta.
- **Integração da extensão (2026-10-22, autorizada pelo owner):** o SHA exato `a15aee4`, por merge local `--no-ff` em `6a1fa16`, com a branch de origem preservada e sem nenhum commit posterior dela. O delta desde `cd3664f` tem só os três caminhos acima, sem conflito. Os 51 testes do modelo passam em 3.12 e em 3.15, e a suíte completa, de 411 testes, em 3.12, com 0 falhas e 0 skips; os 387 testes anteriores continuam descobertos. `src`, o lifecycle e `pyproject.toml` não mudaram.
- **Correção do limite de página:** INTEGRADA. Entregue pelo Kiro em `dc822ff` (2026-10-22), um commit sobre `a15aee4` com os mesmos três caminhos. Revisão delimitada do integrador, pedida pelo owner (2026-10-23): PASS. Um `max_keys` explícito precisa ser positivo e no máximo `min(page_size, 1000)`; fora da faixa, `S3Error(400, "InvalidArgument")`, regra do subconjunto modelado e não redação AWS verificada, sem truncar; `max_keys=None` usa o teto; versões e marcadores dividem o limite. Assinatura, cursores, ordem e `list_objects_v2` não mudaram, e dentro da faixa as páginas são idênticas às de `a15aee4`. As reproduções foram próprias, numa cópia isolada, em 3.12 e 3.15, com as duas versões do modelo lado a lado. Observação não bloqueante, devolvida ao Kiro: com `page_size` inválido (0 ou negativo), `max_keys=None` deixou de recusar (`IndexError`, ou página final vazia), onde `a15aee4` respondia 400; nenhum teste nem o handoff usa essa configuração. Integrada por merge local `--no-ff` em `d88d390`, com a branch de origem preservada. Os 65 testes do modelo passam em 3.12 e em 3.15, e a suíte completa, de 425 testes, em 3.12, com 0 falhas e 0 skips; os 411 testes anteriores continuam descobertos. `src`, o lifecycle e `pyproject.toml` não mudaram. A base do handoff da CL-06 (`1324c54`) é anterior a este merge e não depende dele.
- **Caminho:** `tests/reference_s3/` (`model.py` e `test_reference_model.py`), implementação independente e só de testes, que leu o modelo da V1 apenas como referência. A autorização do owner substituiu o transplante para `tests/contracts` do título original desta tarefa.
- **Para a CL-06 (D8f):** resolvida. A extensão dá a enumeração pública de versões e marcadores que faltava ao modelo inicial (§8.1, item 8, do [`contrato-evidencias-g2.md`](contrato-evidencias-g2.md)); `list_objects_v2` continua listando só as chaves correntes. A ponte usa só a escrita condicional, a listagem de versões e a leitura por `versionId`, e os testes ficam dentro do limite de página que o modelo publica (`max_keys` entre 1 e o `page_size`, até 1000) e, desde `d88d390`, também aplica.

## CL-03 — Integração da V2-00

- **Responsável:** Claude. **Branch e diretório:** `v2-00/claude-foundation`, `claude-foundation/`.
- **Aceite:**
  1. Merge local `--no-ff` de `v2-00/codex-domain` e `v2-00/kiro-contracts`.
  2. Suíte completa verde em 3.12 e na versão mais nova disponível, com 0 skips.
  3. Instalação não editável em venv limpo, com a CLI e a suíte executadas contra o pacote instalado a partir de um diretório fora da raiz do código.
  4. README e quadro atualizados.
  5. Só então `V2_FOUNDATION=IMPLEMENTED`.
- **Situação:** integração incremental. CO-01 integrada por merge local (`ad945be`) após revisão dirigida; a CO-01 concorda com a `release_units()` real da V1 em `87e59b4` nos 65.536 subconjuntos. Suíte, CLI e instalação não editável verificadas com o domínio real.
- **KI-01..03:** `0cb8d90` integrado por merge local (`c15a0ec`) após revisão dirigida. 72 testes, 0 skips, em 3.12 e 3.15, editável e instalado fora da raiz; os 8 testes de contrato antes em skip rodam contra o `catalog.units` real.
- **Encerramento (2026-10-19, autorizado pelo owner):** V2-00 concluída tecnicamente no escopo local, `V2_FOUNDATION=IMPLEMENTED` nesse escopo. Os cinco critérios de aceite acima foram cumpridos na branch de integração. Isso não significa publicação remota, aprovação corporativa nem cutover. O KI-04 fica fora do encerramento, bloqueado até a revisão do KI-03 pelo owner.

## CL-04 — Contratos do lifecycle por release unit (V2-01)

- **Responsável:** Claude. **SHA-base:** `446dba3`. **Branch e diretório:** `v2-00/claude-foundation`, `claude-foundation/`.
- **Caminhos de escrita:** `src/distroless_factory/lifecycle/{__init__,identity,model,ports}.py`, `tests/unit/lifecycle/`, `tests/architecture/`, `docs/engineering/contrato-lifecycle-co-02.md`.
- **Interfaces publicadas:** identidades, modelos e portas listados em [`contrato-lifecycle-co-02.md`](contrato-lifecycle-co-02.md) §2.
- **Aceite:** identidades validadas e disjuntas; modelos imutáveis com invariantes; portas com ausência, acesso negado, conflito e indeterminação distintos; domínio sem relógio nem efeitos no import; `rules` sem acesso às portas; V2-00 verde com 0 skips.
- **Situação:** INTEGRADA em `872d626`.

## CO-02 — Regras do lifecycle por release unit

- **Responsável:** Codex. **SHA-base:** `872d626cb06ba6839dc73084a63c663159d91cf7`. **Branch e diretório:** `v2-01/codex-lifecycle-rules` (nova, criada pelo Codex a partir do SHA-base), worktree `codex-domain/`.
- **Caminhos de escrita:** `src/distroless_factory/lifecycle/rules.py` (ou pacote `lifecycle/rules/`), arquivos novos `tests/unit/lifecycle/test_rules*.py`.
- **Interfaces utilizadas (somente leitura):** `lifecycle.identity`, `lifecycle.model`, `catalog`. Nunca `lifecycle.ports`.
- **Aceite:** [`contrato-lifecycle-co-02.md`](contrato-lifecycle-co-02.md) §6, sobre os 43 cenários do §5.
- **Situação:** INTEGRADA. `4269409` integrado por merge local (`ac55cc4`) após revisão dirigida. Antes disso:
  - `6edef84` foi bloqueado porque a policy recortava a release em DEV;
  - `e1e6027` corrigiu o escopo da policy, mas foi bloqueado por B (uma operação DEV `PROMOTE` sobre parte da release era aceita, e duas assim satisfaziam `aggregate_ready`) e por R1 (`evaluate` transformava `UNIT_HELD` ou `WATERMARK_AHEAD` de uma unidade em bloqueio da release, e `select` descartava a release que `execution_units` isolaria);
  - `1883a6f` corrigiu R1 e passou a exigir a release inteira em `PROMOTE` nos caminhos que já recebiam `Release`; `4269409` aplicou a extensão do §9 do contrato (`release` obrigatório, só por nome, em `holds_for`, `states_after_failure` e `next_phase`) e fechou B.
- **Verificação do integrador:** operação `PROMOTE` sobre parte da release recusada pelas sete APIs de operação, em DEV e HOM; `RECOVER` DEV sobre unidade completa aceito pelos helpers e recusado por `execution_units`. C1, C2 e C1b alcançam Go pela cadeia `evaluate` → `select` → operação completa → `evaluate_units` → `execution_units`, com o hold de Python preservado e `aggregate_ready` falso. 218 testes, 0 skips, em 3.12 e 3.15, com o código da branch e com o pacote instalado fora da raiz.

## CL-05A — Contrato dos casos de uso do lifecycle

- **Responsável:** Claude. **Documento:** [`contrato-casos-de-uso-cl-05.md`](contrato-casos-de-uso-cl-05.md).
- **Situação:** PARCIAL. Consolidado em `3673ebc` e atualizado depois da integração da CO-02 e do suplemento N1–N4. O primeiro incremento (§9) tem escopo próprio; o contrato completo ainda depende das decisões P1–P3 (§7), das mudanças de interface G2–G6 (§6) e das capacidades adiadas (§8).
- **Rastreabilidade (§10):** os 77 registros do `catalog.json` (73 do KI-02 e N1–N4 do suplemento) aparecem cada um num único grupo; 39 estão no I1.

## CL-05B — Casos de uso do lifecycle, incremento I1

- **Responsável:** Claude. **Autorização:** owner, 2026-10-19, só para o I1 da CL-05A §9. **Branch e diretório:** `v2-00/claude-foundation`, `claude-foundation/`.
- **Caminhos de escrita, registrados antes do código:**
  - `src/distroless_factory/lifecycle/usecases.py` (novo): `plan_promotion`, `execute_promotion`, `reconcile_operation` e os tipos de entrada e saída dos casos de uso;
  - `tests/unit/lifecycle/usecase_fakes.py` (novo): portas em memória que implementam os `Protocol` da CL-04, com registro de chamadas e injeção de erro por chamada;
  - `tests/unit/lifecycle/test_usecases.py` (novo): um teste por cenário do I1, com o ID no nome;
  - `tests/unit/lifecycle/test_usecases_contract.py` (novo): rastreabilidade do §10 contra o `catalog.json` e os nomes dos testes;
  - `tests/architecture/test_boundaries.py` e `tests/architecture/test_domain_import.py`: só a proibição de `rules` importar os casos de uso e a prova de import sem efeito do módulo novo (CL-05A §9, item 3);
  - este quadro, o README e o §9–§10 da CL-05A, só para o estado.
- **Interfaces utilizadas (somente leitura):** `lifecycle.identity`, `lifecycle.model`, `lifecycle.ports`, `lifecycle.rules`, `catalog`. Nenhuma porta, modelo ou regra nova.
- **Aceite:** CL-05A §9, critérios 1 a 9, sobre os 39 cenários do I1 do §10.
- **Situação (`a9929ab`):** I1 entregue na branch de integração. 269 testes, 0 skips, em 3.12 e 3.15, com o código da branch e com o pacote instalado fora da raiz. Cada um dos 39 cenários do I1 tem teste próprio no caso de uso do seu grupo; 14 mutações dirigidas do módulo (ordem dos holds, replano, `op_id` usado, contexto, releitura, recibo indeterminado, agregado, ambiguidade, policy desligada, holds conservadores, reparo, erro de porta, sucesso pelo retorno da escrita) são todas detectadas. Fora do I1, e não implementado: execução e cópia HOM, recovery, agregado persistido, leitura de evidência (G2), nova tentativa depois de `FAILED` (P1), `FAILED(HOLDS)` (P2), `FAILED(GATES)` e `FAILED(COPY)` (P3), adoção de stable sem estado, lease, fencing, cutover e qualquer adaptador real.
- **Correção pós-revisão (2026-10-19):** a revisão independente de `a9929ab` encontrou três defeitos reproduzíveis. Também mostrou que a liberação de holds no `repair` seguia um trecho permissivo da CL-05A.
  - **C1:** um hold conservador que falha passou a ser erro de porta. O recibo confirmado permanece, a tentativa termina, e nenhuma unidade seguinte começa.
  - **C2:** a verificação de `op_id` já usado lê DEV e HOM, porque o ambiente faz parte da identidade congelada. Detecta um vínculo que já existe; não é reserva atômica.
  - **C3:** o plano lê e valida o histórico de recibos, e a execução o entrega às regras.
  - **Restrição do I1 (CL-05A §5.3):** sem G2, o `repair` não remove holds nem grava evento.
  - **Validação:** 278 testes, 0 skips, em 3.12 e 3.15, com o código da branch e com o pacote instalado fora da raiz; 21 mutações dirigidas, todas detectadas. O aceite depende da revisão dirigida.
- **Encerramento técnico local (2026-10-19):** o I1 foi revisado e aprovado tecnicamente no escopo local simulado, sobre o SHA exato `aba20954ae8272253f72cb22ade4f6c1c75feff7`.
  - **Codex:** C1, C2 e C3 aprovados; caminhos DEV válidos preservados; 278 testes do repositório e 17 reproduções adicionais aprovados; nenhum defeito adicional confirmado no escopo revisado.
  - **Kiro:** `repair` sem liberação de holds na ausência de G2 aprovado; erros da proteção conservadora visíveis; estado posterior preservado; finalização normal preservada; contrato e código alinhados no escopo revisado.
  - **O que isto não é:** não comprova conformidade com S3, ECR ou AWS e não autoriza a entrada em operação.
  - **Fora do incremento:** G2, execução e cópia HOM, recovery operacional, bootstrap, publicação do agregado, adaptadores reais, lease, fencing e cutover.
  - **Escolhas que este encerramento não aprova:**
    - CONFLICT para operação legitimamente superada e para operação de recovery descoberta;
    - marca `N` no catálogo;
    - fronteira entre BLOCKED e NOTHING_TO_DO;
    - rótulos PROMOTED ou UNRESOLVED para o mesmo recibo confirmado com metadados pendentes;
    - uma tentativa por membro na proteção conservadora;
    - re-hold de `FAILED` não refeito sobre estado que avançou;
    - critérios de validação do histórico no plano.
  - **Base de evidência, por tipo:**
    - testes versionados: 278, 0 skips, em 3.12 e 3.15, inclusive com o pacote instalado fora da raiz;
    - reproduções adicionais dos revisores, fora do repositório: 17 do Codex, mais as conferências do Kiro;
    - sondagem do autor, fora do repositório e não versionada: `resume` manual sobre holds de uma operação com `PROMOTED`;
    - cenários ainda sem teste permanente: esse mesmo `resume` manual; ValueError dentro de uma unidade; recibo existente diferente na fase 5; operação de recovery na reconciliação; operação legitimamente superada; `requested` ausente da listagem; bloqueio real numa release antiga; re-hold diante de outro produtor ou só de watermark; recibo de outro ambiente na listagem do histórico.
  - **Unidade com `PROMOTED` confirmado e holds pendentes:** o relatório anterior afirmou que ela fica necessariamente bloqueada até G2. Isso não é exato.
    - Sem G2, o `repair` não a libera.
    - A finalização normal do `ExecutePromotion`, que grava e confirma o próprio recibo e evento, é outro caminho.
    - A sondagem do autor mostrou que um disparo manual com `requested` explícito, `resume=True` e `op_id` novo (LC-41) a promove por uma operação nova e libera os holds. Esse comportamento ainda precisa de teste permanente e de conferência independente, e não está aprovado.
    - O sucesso da operação nova não repara a evidência histórica da anterior: o evento ausente dela continua ausente.
    - Nenhuma extensão da política depois de `FAILED` está autorizada (baseline D-FAILED, P1).
- **Regressões permanentes do I1 (2026-10-20):** os 9 testes do Codex em `tests/unit/lifecycle/test_i1_regression_boundaries.py` (`6a735ce`, PASS do Kiro no SHA exato) foram integrados por merge local em `1039d7b`, sem mudança de runtime, fake ou contrato.
  - Passam a ter teste permanente quatro itens da lista acima: ValueError dentro de uma unidade (registro de read-back inválido); recibo existente diferente na fase 5; re-hold diante de outro produtor ou só de watermark; recibo de outro ambiente na listagem do histórico.
  - Cobrem também o veto de `FAILED` sob `resume` manual e as recusas em volta de `PROMOTED` com holds pendentes: plano agendado ou só com `requested`, replay do `op_id` original e aprovação exigida no `resume`.
  - O sucesso do `resume` manual depois de `PROMOTED` incompleto continua sem teste normativo e não está aprovado.

## G2 — Contrato mínimo de leitura de evidências derivadas

- **Responsável:** Claude. **Documento:** [`contrato-evidencias-g2.md`](contrato-evidencias-g2.md).
- **Situação:** INTEGRADA; G2.1 aceito tecnicamente no escopo local simulado (`97dacdb`), G2.2A no mesmo escopo (`099a858`) e G2.2B no mesmo escopo, só em DEV (`1a78298`). A proposta (`316df3d`) define um método novo de leitura, `TerminalReceipts.evidence(environment, unit, op_id)`, e a semântica do resultado: completo ou `Indeterminate`, sem snapshot entre chamadas. Define também o vínculo de cada evidência com o recibo canônico, a classificação `COMPLETE` na reconciliação e o primeiro incremento. Em 2026-10-20 o owner registrou as decisões e autorizou o G2.1, offline, sobre `1039d7b`, e depois o G2.2A; em 2026-10-21, o G2.2B (abaixo).
- **Decisões (§8 do documento):** D1 a D4 decididas; D5 e D8 pendentes; D6 decidida, com a D6a autorizada como G2.2A e a D6b como G2.2B, só em DEV e offline; D7 não autorizada.
- **Caminhos de escrita do G2.1, registrados antes do código (§6 do documento):**
  - `src/distroless_factory/lifecycle/ports.py`: só o método `TerminalReceipts.evidence`;
  - `src/distroless_factory/lifecycle/usecases.py`: só a reconciliação e os seus tipos (`EvidenceVerdict`, `ReconcileClass.COMPLETE`, `UnitReconciliation.evidence`);
  - `tests/unit/lifecycle/usecase_fakes.py`: a leitura nova e a injeção de registros inválidos;
  - `tests/unit/lifecycle/test_g2_evidence.py` (novo): os 18 testes listados no documento;
  - ajustes de expectativa em `tests/unit/lifecycle/test_ports.py` e em três testes da reconciliação em `tests/unit/lifecycle/test_usecases.py`;
  - a CL-05A, este quadro e o README, só para o estado.
- **Entrega do G2.1 (2026-10-20):**
  - **Commits:** decisões e lista de arquivos e testes em `6ac6f40`, antes do código; implementação e testes em `17c7477`, sobre `1039d7b`.
  - **Interface:** `TerminalReceipts.evidence(environment, unit, op_id) -> tuple[DerivedEvidence, ...]`; tipos novos `EvidenceVerdict` (`CONSISTENT`, `ABSENT`, `CONTRADICTORY`), `ReconcileClass.COMPLETE` e o campo `UnitReconciliation.evidence` (`None` quando não há veredito).
  - **Sem escrita nova:** a inspeção não escreve, e o `repair` continua o do I1, agora só com veredito `CONSISTENT` ou `ABSENT`. `PlanPromotion` e `ExecutePromotion` não mudaram (conferido por AST).
  - **Validação:** 305 testes, 0 falhas e 0 skips, em 3.12 e 3.15, com o código da branch e com o pacote instalado fora da raiz, sem `PYTHONPATH`. São 18 testes novos do G2.1, as 9 regressões do I1 e os 278 anteriores; os 77 IDs do catálogo não mudaram. 22 mutações dirigidas (17 nos casos de uso, 5 no fake) são todas detectadas. A CLI instalada responde com os códigos de saída documentados.
  - **O que isto não prova:** S3, ECR, paginação real, permissões, retenção, versionamento ou exclusão operacional. O KI-04 ainda não tinha sido iniciado; foi entregue e integrado depois, em 2026-10-22 (KI-04).
- **Revisão dirigida de `bbe0f16` (2026-10-20):** o Kiro aprovou, no seu escopo, o contrato da porta, o fake, a ausência de escrita nova, os holds preservados e as restrições do `repair`. O Codex demonstrou dois defeitos, corrigidos em `ed801eb`, só em `usecases.py` e `test_g2_evidence.py`, sem mudar o contrato:
  - **Digests:** `COMPLETE` aceitava recibo e stable com um digest e release e estado final com outro, no mesmo membro. Agora release, recibo, stable e estado final precisam nomear um só digest por membro; a divergência é `CONFLICT`, e o veredito da evidência é mantido.
  - **Veredito:** um erro posterior na leitura do stable apagava o veredito `CONSISTENT` ou `ABSENT` já estabelecido. A classe continua `INDETERMINATE`, agora com o veredito.
  - **Validação:** as 4 regressões novas falham em `bbe0f16`, em 10 subtestes, e passam em `ed801eb`. São 309 testes, 0 falhas e 0 skips, em 3.12 e 3.15, inclusive com o pacote instalado fora da raiz. 7 mutações dirigidas à correção e as 22 anteriores são todas detectadas.
  - **Estado:** corrigido e aguardando nova revisão dirigida; o G2.1 não está aceito.
- **Revalidação de `c833a42` e precedência (2026-10-20):** o Codex aprovou P1, P2 e o caminho `COMPLETE`. O Kiro aprovou os limites do delta e classificou como DIAGNOSTIC_GAP o recibo divergente com holds próprios, porque o contrato não definia a precedência.
  - **Decisão do owner:** um recibo `PROMOTED` com digests incompatíveis com a própria release é `CONFLICT`, mesmo com holds próprios. A cláusula está no §4.4 do contrato (`2a00de1`), e a implementação e os testes em `a8abb50`. Os holds ficam, nada é escrito, e o veredito é mantido. É uma extensão explícita da precedência, não a correção retroativa de uma regra.
  - **Validação:** os 6 subtestes de divergência com holds falham em `c833a42`, como esperado para uma regra nova, e passam em `a8abb50`. São 312 testes, 0 falhas e 0 skips, em 3.12 e 3.15, inclusive com o pacote instalado fora da raiz. As 5 mutações dirigidas à precedência, as 7 de P1 e P2 e as 22 do G2.1 são todas detectadas.
  - **Estado:** aguarda revisão do delta; o G2.1 não está aceito.
- **Encerramento técnico local (2026-10-20):** o G2.1 foi aceito tecnicamente no escopo local simulado, sobre o SHA exato `97dacdb870fc093d7604ccac4e477aa7497e0e7b`. A revisão do incremento está encerrada.
  - **Capacidade:** a reconciliação DEV lê as evidências derivadas só pela porta `TerminalReceipts.evidence` e classifica conforme o contrato vigente (§4.4 do documento). `COMPLETE` exige a concordância conjunta dos fatos contratados: evidência consistente com o recibo não substitui a consistência do recibo com a release.
  - **Base de verificação, por origem:**
    - validação final do autor, sobre `97dacdb`: 312 testes, 0 falhas e 0 skips, em 3.12 e 3.15, inclusive com o pacote instalado fora da raiz. Detectou todas as mutações dirigidas de três conjuntos: as 22 do G2.1, as 7 de P1 e P2 e as 5 da precedência;
    - revisão independente do Codex, sobre `c833a42`: P1 e P2 aprovados, caminho `COMPLETE` preservado, os 309 testes daquele SHA e reproduções próprias aprovados, nenhum defeito novo no escopo revisado;
    - revisões independentes do Kiro: em `bbe0f16`, o contrato da porta, o fake, a ausência de escrita nova, os holds e as restrições do `repair`; em `c833a42`, os limites do delta, com o recibo divergente com holds próprios classificado como DIAGNOSTIC_GAP; em `97dacdb`, o delta da precedência, com as divergências com holds próprios reproduzidas com e sem evento, em `inspect` e em `repair`. As três revisões tiveram PASS no escopo de cada uma.
  - **O que o aceite não é:** não comprova S3, ECR, permissões, paginação, retenção, versionamento nem exclusão operacional real. Não autoriza AWS, publicação, cutover, G2.2, liberação de holds nem escrita de evento ausente. Não aprova as decisões e as limitações ainda abertas.
  - **Limites que continuam:**
    - `COMPLETE` classifica a observação feita: não cria autoridade terminal nem promete estabilidade futura;
    - nenhuma capacidade de escrita foi acrescentada, e o `repair` continua o conservador do I1;
    - D5, D8, o `resume` manual, o KI-04 e as demais decisões pendentes continuam abertos;
    - a perda de relatório quando uma porta viola o contrato de tipo depois de um reparo parcial continua registrada, e este aceite não a resolve.
- **G2.2A (2026-10-20):** INTEGRADA: aceito tecnicamente no escopo local simulado, sobre `099a858` (encerramento abaixo). Correção em `0f33b8b`, sobre `b839e43`, e estado em `099a858`. Primeira entrega: contrato e lista de arquivos em `292f266`, antes do código; implementação e testes em `fbf6d48`, sobre `64d26ab`; estado em `5128a48`. Autorizado só offline: o `repair` grava o evento terminal determinístico ausente de um recibo `PROMOTED` (§5.1 do documento). A liberação de holds (D6b) continua não autorizada.
  - **Caminhos de escrita, registrados antes do código:**
    - `src/distroless_factory/lifecycle/usecases.py`: só a reconciliação;
    - `tests/unit/lifecycle/test_g2_event_repair.py` (novo), com 14 testes: `test_missing_event_under_own_holds_adds_only_the_record`, `test_missing_event_with_final_states_is_written_confirmed_and_complete`, `test_an_identical_event_already_stored_is_never_written_again`, `test_a_contradicting_event_is_never_replaced`, `test_no_event_is_written_without_a_promoted_receipt`, `test_a_receipt_diverging_from_its_release_blocks_the_repair_even_under_own_holds`, `test_diverging_or_unreadable_stable_never_authorizes_the_repair`, `test_foreign_holds_later_states_or_unorderable_producers_block_the_repair`, `test_record_failing_before_or_after_its_effect_is_reported_honestly`, `test_a_write_answer_never_verifies_the_repair_without_the_confirmation_read`, `test_a_failed_repair_keeps_earlier_effects_and_starts_no_other`, `test_a_second_invocation_is_idempotent`, `test_inspection_writes_nothing_in_every_repairable_arrangement` e `test_execution_and_the_failed_re_hold_are_unchanged`;
    - `tests/unit/lifecycle/test_g2_evidence.py`: um auxiliar `inspect()`, e a verificação em `inspect` nos quatro testes do G2.1 cuja expectativa de `repair` supunha a escrita proibida. São eles: `test_absent_event_after_a_complete_read_is_promoted_unverified`, `test_records_under_other_operations_units_or_environments_never_enter_the_verdict`, `test_started_without_a_receipt_is_neither_corruption_nor_completion` (parte com recibo) e `test_own_holds_on_a_receipt_bound_to_its_release_stay_promoted_incomplete` (variante `ABSENT`);
    - `tests/unit/lifecycle/test_usecases.py`: quatro testes do I1 que fixavam a limitação agora ampliada. `test_a2_08_unknown_receipt_persistence_keeps_holds_until_reconciled`, `test_a2_09_internal_retry_rewrites_only_identical_bytes` e `test_repair_keeps_own_holds_without_g2_even_with_receipt_and_stable_confirmed` passam a exigir exatamente o `record` do evento determinístico, com os holds e o recibo intactos. `test_promoted_unverified_never_claims_complete_without_the_event` passa a verificar em `inspect`;
    - o documento, a CL-05A (§3, §5.3, §6, §8 e §9) e este quadro.
  - **Intocados:** portas, `usecase_fakes.py`, `rules.py`, `identity.py`, `model.py`, `PlanPromotion`, `ExecutePromotion`, o catálogo e os 77 IDs, as nove regressões do I1, a CLI, o `pyproject.toml`, os workflows, a infraestrutura e as fixtures.
  - **Entrega:** os arquivos são exatamente os registrados. `PlanPromotion`, `ExecutePromotion` e as funções de julgamento do G2.1 não mudaram, conferido por AST.
    - Validação do autor sobre `fbf6d48`: 326 testes, 0 falhas e 0 skips, em 3.12 e 3.15, com o código da branch e com o pacote instalado fora da raiz; a CLI instalada responde com os códigos documentados.
    - Os 14 testes novos sobre `64d26ab`, antes da capacidade: falham os 6 que exigem a escrita, e passam os 8 de recusa e preservação.
    - Mutações dirigidas detectadas: 16 do G2.2A, além das 22 do G2.1, das 7 de P1 e P2 e das 5 da precedência, reaplicadas ao código novo.
    - O que isto não prova: S3, ECR, paginação real, permissões, retenção ou exclusão operacional.
  - **Revisão dirigida de `5128a48` (2026-10-20):**
    - **Codex:** demonstrou o F1: um hold próprio com causa `POST_RECOVERY` não bloqueava o `record`, contra a pré-condição 5 do §5.1.
    - **Kiro:** aprovou a sequência, o create-once com releitura, a idempotência, o relato dos efeitos e a preservação das recusas, e apontou a divergência entre a cláusula ampla de parada e a sua aplicação só no caminho de escrita.
    - **Decisão do owner:** corrigir o F1; trocar a cláusula ampla por uma matriz explícita de parada (§5.1, A a D); acrescentar regressões permanentes; atualizar só as cláusulas e o estado afetados. O G2.2A continua não aceito até a revisão da correção.
  - **Correção, caminhos de escrita registrados antes do código:**
    - `src/distroless_factory/lifecycle/usecases.py`: só a reconciliação;
    - `tests/unit/lifecycle/test_g2_event_repair.py`, com 11 testes novos. `PostRecoveryGuardTests`: `test_only_runtime_post_recovery_blocks_record_in_both_modes`, `test_only_dev_post_recovery_blocks_record_in_both_modes`, `test_both_members_post_recovery_block_record_in_both_modes`, `test_final_member_and_post_recovery_member_block_record_in_both_modes` e `test_write_in_progress_with_historical_fields_still_allows_event_repair`. `StopPolicyTests`: `test_a_local_refusal_before_any_write_stops_nothing_else`, `test_a_read_error_before_record_stops_every_later_repair`, `test_the_first_stop_names_the_cause_of_every_later_refusal`, `test_the_release_record_stops_the_call_unless_its_absence_was_read_validly`, `test_read_errors_of_a_unit_outside_the_event_repair_keep_the_i1_scope` e `test_each_record_outcome_continues_only_when_the_re_read_confirms_it_cleanly`;
    - no mesmo arquivo, dois testes ajustados à decisão: `test_a_write_answer_never_verifies_the_repair_without_the_confirmation_read`, em que `ALREADY_PRESENT` confirmado pela releitura não para mais a invocação, e `test_a_failed_repair_keeps_earlier_effects_and_starts_no_other`, com quatro variantes do erro da segunda unidade;
    - os `PostRecoveryGuardTests` partem da reprodução que uma sessão do Codex deixou sem commit nesta worktree em 2026-10-20, adotada com a autorização do owner e adaptada: o `inspect` mantém a saída do G2.1, e o `repair` informa a pausa;
    - o §5.1 e o estado do documento, a CL-05A §5.3 e este quadro.
  - **Intocados na correção:** portas, `usecase_fakes.py`, `rules.py`, `identity.py`, `model.py`, `PlanPromotion`, `ExecutePromotion`, `test_g2_evidence.py`, `test_usecases.py`, o catálogo e os 77 IDs, as nove regressões do I1, a CLI, o `pyproject.toml`, os workflows, a infraestrutura e as fixtures. A perda de relatório quando uma porta devolve um tipo inválido continua fora desta correção.
  - **Entrega da correção:** os arquivos são exatamente os registrados em `b839e43`. Por AST, mudaram só `_Halt`, `_repairable` (novo) e os métodos de reparo de `_Reconciliation` (`run`, `unit`, `evidence`, `failed`, `impediment` e `repair_event`, mais `unreadable` e `untrusted`, novos), além da docstring de `ReconcileMode` e do import de `HoldCause`. `PlanPromotion`, `ExecutePromotion`, `reconcile_operation`, `_evidence_verdict`, `promoted` e `untouched` não mudaram.
    - Validação do autor sobre `0f33b8b`, numa exportação limpa do commit: 337 testes, 0 falhas e 0 skips, em 3.12 e 3.15. Por grupo: G2.2A 25; G2.1 com P1, P2 e precedência 25; nove regressões do I1 9; arquitetura 11; contratos 26.
    - Os 25 testes do módulo sobre o código de `5128a48`: 21 subtestes divergem em comportamento (5 do F1, 14 da parada B e 2 do C1), e 9 só na redação do relato. Com as asserções de texto desligadas, `0f33b8b` passa todos. As diferenças da parada registram a decisão desta rodada, não um defeito do contrato anterior, que era ambíguo.
    - Mutações dirigidas da correção: 25, todas detectadas.
    - Não refeitos nesta rodada: a validação com o pacote instalado fora da raiz e as mutações das rodadas anteriores.
    - O que isto não prova: S3, ECR, paginação real, permissões, retenção ou exclusão operacional.
  - **Encerramento técnico local (2026-10-21):** o G2.2A foi aceito tecnicamente no escopo local simulado, só offline, sobre o SHA exato `099a85839c3e592afbcabef631c84fa3786699e1`. A revisão do incremento está encerrada; código e testes não mudaram depois desse SHA.
    - **Capacidade:** no `repair` DEV simulado, a reconciliação reconstrói o evento terminal determinístico ausente de um recibo `PROMOTED` existente, depois das verificações contratadas (§5.1 do documento), com uma chamada create-once e uma releitura completa. O relatório mantém distintos a chamada feita, o efeito confirmado, o evento observado na releitura, a consistência do conjunto de evidências relido e a classificação final.
    - **Pré-condições e limites:** um hold `POST_RECOVERY` impede o reparo da unidade; o `inspect` não escreve; nenhum hold é liberado; nenhum recibo terminal é criado ou substituído; nenhuma escrita no registry é acrescentada. A identidade e o instante do evento continuam derivados da operação original e do recibo canônico. O re-hold conservador de `FAILED` é capacidade anterior do I1, não uma autorização de escrita nova do G2.2A.
    - **Parada revisada (§5.1 do documento):** o Kiro classificou como compatíveis com a autorização as três leituras que o autor submeteu, e o aceite as registra só no escopo verificado, sem estendê-las a capacidades futuras, a outros ambientes ou a casos não exercitados. Nesse escopo:
      - um impedimento local confirmado por leitura válida não suspende por si as outras unidades e operações, que seguem as próprias pré-condições; isso inclui um `CONFLICT` de operação vindo de leituras válidas (leitura do autor);
      - um erro numa leitura necessária ao reparo de evento aciona a parada, inclusive quando o recibo não pôde ser lido; essas leituras são as da unidade cujo recibo ou histórico mostram `PROMOTED`, ou cujo recibo não pôde ser lido (leitura do autor);
      - uma resposta de porta contra o contrato da própria porta é tratada como erro de porta e aciona a parada, nunca como ausência (leitura do autor);
      - `CREATED` ou `ALREADY_PRESENT`, sem exceção e seguidos de releitura consistente, deixam continuar;
      - um erro de `record`, ou uma confirmação posterior que não satisfaz, impede novas escritas, com os efeitos anteriores e a primeira causa preservados;
      - depois da parada, as unidades seguintes são lidas e classificadas, mas não recebem `record` nem re-hold;
      - a lógica própria das unidades com `FAILED` confirmado continua a do I1, sem reformulação geral da sua política de falhas.
    - **Base de verificação, por origem:**
      - autor: 337 testes, 0 falhas e 0 skips, em 3.12 e 3.15, em exportações limpas de `0f33b8b` e de `099a858`; 25 mutações dirigidas da correção, todas detectadas;
      - Codex, sobre `099a858`: F1 aprovado, sem nenhuma chamada a `record` sob `POST_RECOVERY`; reparo válido preservado; plano e execução sem regressão; nenhuma escrita nova fora do escopo. Rodou a suíte completa em 3.12 (337 de 337), um recorte dirigido em 3.15 (117 de 117), 62 reproduções próprias em cada versão, a suíte (337) e as reproduções (62) contra o pacote instalado, e 8 verificações da CLI instalada;
      - Kiro, sobre `099a858`: parada aprovada; isolamento das recusas locais preservado; parada por falha de leitura e pelo resultado da escrita aprovadas; fronteira do re-hold de `FAILED` compatível; relato dos efeitos anteriores preservado; nenhuma escrita em `inspect`. Rodou 66 verificações próprias, em 3.12 e 3.15, além dos testes dirigidos;
      - as contagens não se somam como testes distintos: os 337 do autor e do Codex são a mesma suíte versionada, e as 62 reproduções do Codex são as mesmas em cada versão e no pacote instalado. Nem todos rodaram os mesmos testes em todas as versões: o Codex rodou a suíte completa em 3.12 e um recorte dirigido em 3.15, e o pacote instalado no SHA final foi verificado pelo Codex.
    - **O que o aceite não é:** não comprova S3, ECR, paginação, IAM, retenção, versionamento nem exclusão operacional real, e a leitura não cria snapshot transacional. Não autoriza o G2.2B, a liberação de holds, adapters novos, AWS, execução HOM, recovery operacional, bootstrap, cutover nem publicação remota.
    - **Limites que continuam:**
      - D5, D8, D6b, o `resume` manual, o KI-04 e as demais capacidades adiadas ficam fora deste aceite;
      - a perda de relatório quando uma porta viola o contrato de tipo continua registrada, e este aceite não a resolve;
      - nenhum sucesso de `resume` pendente fica aprovado implicitamente.
- **G2.2B (2026-10-21):** INTEGRADA: aceito tecnicamente no escopo local simulado, só em DEV, sobre `1a78298` (encerramento abaixo). Código e testes em `a65024c`, sobre `b17c9ff`; estado em `0c00b5d` e `1a78298`. Implementação autorizada pelo owner só em DEV, offline e sobre portas simuladas, depois dos pareceres do Codex e do Kiro sobre a proposta de `eb5d9cd`. O contrato consolidado está na §5.2 do documento.
  - **Decisões do owner:**
    - a autorização para gravar é do caso de uso, num helper privado e puro; `states_after_success` só calcula, e a CO-02 não muda;
    - causas `WRITE_IN_PROGRESS` e `INCOMPLETE_OPERATION`, sem prova de origem, e só operações `promote`;
    - separação do G2.2A por unidade, sem barreira de lote;
    - um membro sem hold só conta como final se for exatamente o estado final esperado; senão, a unidade é recusada;
    - releitura antes da primeira escrita: uma observação que mudou não é escrita, para a invocação e não é chamada de corrupção;
    - cada escrita é confirmada por uma leitura, e não há compensação automática.
  - **Caminhos de escrita, registrados antes do código:**
    - `src/distroless_factory/lifecycle/usecases.py`: só a reconciliação, o helper privado da finalização e as docstrings e textos do relatório que a autorização torna falsos;
    - `tests/unit/lifecycle/test_g2_state_finalization.py` (novo), com 23 testes: `test_eligible_holds_of_a_pair_or_a_singleton_are_finalized_and_confirmed`, `test_a_member_already_final_is_confirmed_and_never_rewritten`, `test_a_unit_already_final_writes_no_state`, `test_a_member_without_hold_that_differs_from_its_final_state_blocks_the_unit`, `test_post_recovery_on_any_member_is_never_finalized`, `test_foreign_or_unbound_holds_divergent_pending_and_unlisted_causes_are_never_finalized`, `test_later_or_unorderable_states_are_never_finalized`, `test_an_own_incomplete_operation_hold_is_finalized_without_proof_of_origin`, `test_facts_read_before_the_finalization_refuse_it_without_a_write`, `test_inspection_never_writes_in_any_finalizable_arrangement`, `test_a_unit_whose_event_this_call_writes_keeps_its_holds`, `test_the_next_call_reads_the_event_again_and_finalizes`, `test_units_of_one_call_take_their_own_paths_without_a_batch_barrier`, `test_the_event_repair_and_the_failed_re_hold_still_run_beside_a_finalization`, `test_a_state_changed_or_unreadable_before_the_first_write_stops_the_call`, `test_a_first_write_failing_before_its_effect_attempts_no_other_member`, `test_a_first_write_with_a_lost_response_is_confirmed_and_still_stops`, `test_a_second_write_failing_after_a_confirmed_first_leaves_the_pair_held`, `test_a_second_write_with_a_lost_response_completes_the_unit_and_still_stops`, `test_a_diverging_or_inconclusive_confirmation_is_never_success`, `test_a_new_call_after_a_partial_finalization_writes_only_the_pending_member`, `test_a_stop_blocks_every_later_repair_write` e `test_a_partly_final_pair_stays_held_for_planning_and_reconciliation`;
    - o 23º teste, `test_facts_read_before_the_finalization_refuse_it_without_a_write`, entrou neste registro antes do commit do código, ao conferir o critério 2 da §5.2: cobre as condições de admissão que o G2.2B compartilha com o G2.1 e o G2.2A, num arranjo com evento consistente e holds próprios;
    - testes existentes que fixavam a restrição D6b no `repair`, ajustados à autorização e mantendo a recusa onde ela continua: em `test_g2_evidence.py`, `test_consistent_evidence_never_releases_the_holds_of_promoted_incomplete`, o caso de hold próprio de `test_complete_keeps_distinct_member_digests_and_the_other_guards` e a variante `CONSISTENT` de `test_own_holds_on_a_receipt_bound_to_its_release_stay_promoted_incomplete`; em `test_g2_event_repair.py`, os subtestes com holds de `test_an_identical_event_already_stored_is_never_written_again` e de `test_a_second_invocation_is_idempotent`; em `test_usecases.py`, `test_a2_09_internal_retry_rewrites_only_identical_bytes`;
    - a §5.2, a D6 e o estado do documento, a CL-05A (§3, §5.3, §6, §8 e uma frase do §9), este quadro e, depois da validação, o README.
  - **Intocados:** `rules.py`, `identity.py`, `model.py`, as portas e as assinaturas, `usecase_fakes.py`, `PlanPromotion`, `ExecutePromotion`, a §5.1, o catálogo e os 77 IDs, as nove regressões do I1, a CLI, o `pyproject.toml`, os workflows, a infraestrutura e as fixtures.
  - **Entrega:** os arquivos são exatamente os registrados em `cf8eff3` e `b17c9ff`. Por AST, em `_Reconciliation` mudaram só `promoted`, `evidence`, `unit`, `untouched` e o texto de `repair_event`; `finalize`, `_finalization_impediment` e `_FINALIZABLE` são novos, e quatro docstrings mudaram. `PlanPromotion`, `ExecutePromotion`, `run`, `failed`, `impediment`, `_Halt`, `_evidence_verdict` e `_moved_past` não mudaram.
    - Validação do autor, numa exportação limpa de `a65024c`: 360 testes, 0 falhas e 0 skips, em 3.12.13 e 3.15.0, com o código da exportação e com o pacote instalado sem modo editável fora da raiz, sem `PYTHONPATH`. Por grupo, nas duas versões: G2.2B 23; G2.1 e G2.2A 50; nove regressões do I1 9; arquitetura 11; contratos 18, mais 14 nos módulos de contrato do lifecycle. A CLI instalada responde com os códigos documentados em 8 verificações, e `git diff --check` está limpo.
    - Os 23 testes novos sobre o código de `b17c9ff`, antes da capacidade: falham todos. Com as asserções de texto desligadas, 19 diferem em comportamento, porque exigem a finalização, e 4 de recusa e preservação passam.
    - Mutações dirigidas: as 33 do G2.2B são detectadas. Na primeira rodada sobreviveu a que passava à regra um evento reconstruído, de efeito idêntico; o teste da finalização passou então a exigir a tupla devolvida pela porta. As 25 da correção do G2.2A continuam detectadas, duas delas adaptadas a linhas reformatadas.
    - O que isto não prova: S3, ECR, paginação real, permissões, retenção, versionamento ou exclusão operacional. Sem compare-and-swap, a releitura antes da escrita não exclui outro escritor (G1).
  - **Encerramento técnico local (2026-10-22):** o G2.2B foi aceito tecnicamente no escopo local simulado, só em DEV e offline, sobre o SHA exato `1a782986930c2be23796cf6c264e06763c1b9a1e`. A revisão do incremento está encerrada. Código e testes não mudaram depois de `a65024c`: as árvores `src/` e `tests/` e o `pyproject.toml` de `a65024c` são os mesmos objetos Git de `1a78298`, e os dois commits seguintes só mudam documentos.
    - **Capacidade:** no `repair` DEV simulado, a reconciliação finaliza os estados pendentes de uma promoção comprovada (§5.2 do documento):
      - a autorização para gravar é do caso de uso, e `states_after_success` só calcula, sem mudança na CO-02;
      - só holds `WRITE_IN_PROGRESS` e `INCOMPLETE_OPERATION` da operação original, com `pending` igual à release, são removidos; `POST_RECOVERY`, holds alheios e causas não autorizadas ficam;
      - a unidade inteira é admitida antes da escrita, e um membro sem hold só participa da composição mista se for exatamente o estado final esperado;
      - os estados são relidos antes da primeira escrita, só os membros ainda pendentes são escritos, e cada escrita é confirmada pela porta de leitura;
      - a unidade só é concluída com todos os membros confirmados.
    - **Relação com o G2.2A, por unidade:** a primeira leitura de evidência `CONSISTENT` permite avaliar o G2.2B. Se o G2.2A chamou `record` para a unidade, os estados dela não são finalizados na mesma invocação. Outra unidade já comprovada segue o próprio caminho, respeitada a parada, e não há barreira de lote.
    - **Falhas parciais e retomada:**
      - nenhuma compensação automática e nenhuma escrita repetida às cegas;
      - uma resposta perdida pode ser esclarecida pela leitura de confirmação, sem apagar o erro original e sem liberar a continuidade das escritas;
      - um membro não tentado não é relatado como escrita incerta, e os efeitos anteriores ficam no relatório;
      - a parada impede novas escritas de reparo na invocação: estados, evento do G2.2A e re-hold de `FAILED`;
      - depois de uma finalização parcial, um membro pode estar final e outro em hold, e a unidade continua incompleta até a confirmação de todos os membros;
      - uma nova invocação relê os fatos e não reescreve membros exatamente finais. Essa retomada é a da `ReconcileOperation`; o `resume` manual do `ExecutePromotion` é outro caminho e continua fora deste aceite.
    - **Base de verificação, por origem:**
      - autor, sobre `a65024c`, cuja árvore de código e testes é idêntica à de `1a78298`: a suíte de 360 testes em 3.12 e 3.15, inclusive com o pacote instalado sem modo editável fora da raiz; as 33 mutações dirigidas do G2.2B e as 25 da correção do G2.2A, todas detectadas; as 8 verificações da CLI instalada;
      - Codex, sobre `1a78298`: autorização da finalização, lista de causas, exatidão dos membros finais, admissão da unidade inteira, separação entre evento e estados, reuso da CO-02, plano e execução sem regressão e validação com o pacote instalado aprovados. Rodou a suíte completa em 3.12 (360), um recorte em 3.15 (140), 179 reproduções próprias em cada versão, a suíte e as reproduções contra o pacote instalado, e a CLI instalada;
      - Kiro, sobre `1a78298`: releitura antes da escrita, confirmação por membro, conclusão da unidade inteira, parada nas falhas parciais, retomada e idempotência aprovadas; relato dos efeitos anteriores preservado; nenhuma compensação automática, nenhuma escrita em `inspect`, nenhuma escrita nova no registry e nenhum recibo terminal novo. Revisou a matriz de efeitos e a finalização parcial, reportou 109 reproduções próprias em cada versão e rodou 137 testes de módulos dirigidos em cada versão;
      - as contagens não se somam como testes distintos: os 360 do autor e do Codex são a mesma suíte versionada, o recorte do Codex e os módulos do Kiro são partes dela, e as reproduções de cada revisor são as mesmas em cada versão e, no Codex, também contra o pacote instalado. Nem todos rodaram a suíte completa em todas as versões: o autor rodou nas duas; o Codex, em 3.12, com um recorte em 3.15; o Kiro, módulos dirigidos e reproduções próprias.
    - **Observação do Codex, registrada sem correção:** no ramo preexistente em que nenhum membro tem hold, o estado final é o do G2.1 (§4.4 do documento), e um watermark ausente ou anterior à release ainda pode resultar em `COMPLETE` sem escrita. Na composição mista do caminho novo, o membro sem hold precisa corresponder exatamente ao estado final esperado (§5.2, item 8). A diferença é preexistente e não foi harmonizada pelo G2.2B. Não autoriza corrigir estados silenciosamente, e não é comportamento novo aprovado nesta entrega. Nenhuma correção foi iniciada.
    - **O que o aceite não é:** não comprova S3, ECR, paginação, IAM, retenção, versionamento nem exclusão operacional real. Não autoriza operação AWS, adapters reais, execução HOM, recovery operacional, bootstrap, cutover, publicação de agregado, push, PR, merge remoto nem outro incremento de implementação. Não encerra as demais pendências do G2 nem conclui a operação da Factory V2.
    - **Limites que continuam:**
      - a releitura antes da escrita não fornece compare-and-swap, fencing nem snapshot, e as escritas dos membros não são fisicamente atômicas;
      - `COMPLETE` classifica os fatos observados sob as premissas do executor e não cria autoridade terminal nova;
      - recibos, evidências e stable não são reescritos pelo caminho do G2.2B;
      - um estado anterior visto numa releitura não é prova histórica de que uma escrita nunca ocorreu;
      - D5, D8, o `resume` manual, o KI-04, adapters reais, HOM, recovery e cutover ficam fora deste aceite;
      - a perda de relatório quando uma porta viola o contrato de tipo continua registrada, e este aceite não a resolve;
      - a prioridade diagnóstica de uma unidade depois de uma parada continua pendente e não é aprovada em geral por este encerramento.
- **Fora do G2.1:** gravação de evento, liberação de holds, criação de recibo pela reconciliação, admissão do `ExecutePromotion`, HOM, recovery, adapters reais, layout de chaves, IAM, retenção, versionamento e infraestrutura.
- **Fora do G2:** o sucesso de um `resume` manual sobre os holds de uma operação `PROMOTED` incompleta continua em aberto, em questão separada.

## CL-06 — Primeiro adapter S3 de `TerminalReceipts` (V2-02)

- **Responsável:** Claude (contrato e integração) e Codex (implementação e testes). **Documento:** [`contrato-evidencias-g2.md`](contrato-evidencias-g2.md) §8.1, que detalha a D8.
- **Situação (2026-10-23):** INTEGRADA. O owner autorizou a implementação ao Codex sobre a base `1324c54`. Entrega na branch `v2-02/codex-terminal-receipts`: `9ef5c4b` (os cinco métodos sobre o transporte injetado, codec e vetores, ponte sobre o KI-04, dublê roteirizado, bateria comum e tentativas do chamador; 497 testes) e `720374e` (recusa dos pontos de código substitutos, depois que a caracterização do Codex mostrou que o formato JSON dá os mesmos bytes ao par explícito e ao escalar; 510 testes). O owner decidiu a regra dos valores escalares Unicode, registrada em `c4b84e3` (§8.1, item 2). Revisão do integrador: diff completo contra os itens 1 a 11; só os dez arquivos do item 10; a entrada `adapters` em `test_boundaries.py` revisada; nenhuma porta, modelo, regra, caso de uso, fake, fixture ou `pyproject.toml` mudou. Merge local `--no-ff` em `bd3c260`; árvore combinada com 524 testes (425 + 99 do adapter), 0 falhas e 0 skips, em 3.12 e 3.15, editável e instalado fora da raiz a partir de uma exportação do índice, com os smokes da CLI (`_out/claude/val-cl06/`). Sob o gate único: a lente independente de chaves e enumeração deu PASS com três observações não bloqueantes (sem teto de páginas além da detecção de ciclo, por contrato; ordem de leitura e vínculo chave × conteúdo na dimensão da unidade implementados mas não afirmados pelos testes), que estão no backlog do [`roadmap-v2.md`](roadmap-v2.md) §7; as demais lentes (codec, create-once e matriz, testes e aceite, integração com os casos de uso, mutantes) continuam depois do merge, e um achado material voltaria ao Codex como correção numa branch nova a partir da base de integração. Nada publicado; nenhum acesso à AWS; D8g a D8j continuam adiadas, e nenhum caminho fica aprovado para um ambiente real.
- **Histórico da especificação:** a proposta (`8d06689`, sobre `aff58e4`) teve a especificação offline consolidada em 2026-10-22 (`daa7a79`), ainda PROPOSED: o owner aprovou a direção de D8a a D8e; depois do parecer do Codex sobre o KI-04, delimitou o dublê roteirizado e a pré-condição dos instantes (`052a017`); e, depois da verificação das tentativas pelo Codex, fechou as decisões offline: o erro remoto não classificado é `Indeterminate`, com a tentativa limitada do caso de uso aceita; resposta malformada, documento inválido, entrada do chamador e defeito ficam separados; o dublê e a ponte ficam autorizados para a futura implementação dos testes. Com o PASS do Codex na extensão do KI-04 (`a15aee4`, integrada em `6a1fa16`), a D8f ficou resolvida, e o owner manteve os tipos internos do transporte e fixou as regras de páginas e cursores, a identidade das versões e os testes defensivos do dublê. O handoff está completo, com a ponte conferida contra o SHA revisado e o limite de página registrado. D8g a D8j ficam para a infraestrutura e o transporte real. Só documental: nenhum código do adapter, dependência ou acesso à AWS. Nenhum caminho proposto fica aprovado para produção.
- **Escopo proposto:** os cinco métodos de `TerminalReceipts` (`create`, `read`, `history`, `record` e `evidence`), juntos, sobre um transporte injetado. Ficam fora as outras portas, o transporte real, a infraestrutura, o G1, a D5, o `resume`, o HOM operacional e o cutover.
- **Handoff:** §8.1, item 10: os cinco métodos e o transporte (item 1), serialização e vetores (item 2), chaves e validação chave × conteúdo (item 3), páginas, cursores, ciclos, identidade das versões e política de histórico (item 4), inspeção e verificação (item 5), matriz, fallback e tentativas por camada (item 6), ponte e dublê, com o limite de página (item 8), dependências de implantação adiadas (item 9), arquivos, cenários e critérios de aceite (itens 10 e 11).
- **Arquivos** (lista exata do §8.1, item 10, conferida no merge; nenhum outro): `src/distroless_factory/adapters/__init__.py`, `receipt_codec.py` e `s3_receipts.py`; a entrada `adapters` em `tests/architecture/test_boundaries.py`; e, em `tests/unit/adapters/`, `__init__.py`, `test_receipt_codec.py`, `test_s3_receipts.py`, `model_transport.py`, `scripted_transport.py` e `test_receipts_port_contract.py`. O modelo do KI-04 (`3c869be` e `6a1fa16`) só é importado e nunca é alterado pela CL-06; seus arquivos são do Kiro. `ports.py`, `model.py`, `identity.py`, `rules.py`, `usecases.py`, os fakes e `pyproject.toml` não mudaram.
- **Aceite:** os critérios da §8.1, item 11, conferidos na integração.

## CL-07 — Adapters S3 de `UnitStates` (§A) e `ReleaseRecords` (§B) (V2-02)

- **Responsável:** Claude. **Documento:** [`contrato-adapters-s3-cl-07.md`](contrato-adapters-s3-cl-07.md).
- **Situação (2026-10-23):** §A (`UnitStates`) INTEGRADA pela CO-03 (`45f6dd3`, merge `c69d75f`). §B (`ReleaseRecords` sobre o layout da V1) OBSOLETA: o release store da V1 foi destruído com os demais recursos AWS da V1, e não há documento real a ler. A porta `ReleaseRecords` passa a ler registros gravados pela própria V2, num contrato da fase AWS (roadmap M1-03 e M2-05); a CO-04 prevista para o §B não existe.
- **Errata registrada na integração da CO-03** (observações do Kiro KI-CO03-OBS-1 e OBS-2): o vetor S3 do §A.3 mostrava `regressão` literal, mas os 537 bytes e o SHA-256 publicados são do escape ASCII `regress\u00e3o`, que a implementação usa; o §A.9, item 6, citava "510 testes da CL-06", e a base `0e11fb6` tem 524 testes, 99 deles do adapter de recibos. Os dois textos foram corrigidos; nenhum comportamento mudou.
- **Aceite:** gate único na integração, §A.9 do contrato, cumprido na CO-03.

## CO-03 — Adapter S3 de `UnitStates` (V2-02)

- **Responsável:** Codex. **Contrato:** CL-07 §A. **Base:** `0e11fb6`, branch `v2-02/codex-unit-states`.
- **Situação (2026-10-23):** INTEGRADA. A entrega `45f6dd3` tem exatamente os nove caminhos do §A.8: novos `adapters/json_records.py`, `state_codec.py` e `s3_states.py` e três módulos de teste; `receipt_codec.py` passa a importar os onze helpers extraídos, com AST idêntica e os vetores V1–V3 intactos; a ponte e o dublê ganham `put` e `get`. Revisão independente do Kiro no SHA exato: nenhum defeito material, 154 reproduções em 3.12 e 3.15, 17 de 19 mutantes dirigidos mortos e os 2 sobreviventes equivalentes na fronteira de leitura. Merge local `--no-ff` em `c69d75f`: 600 testes, 0 falhas, 0 skips.
- **Reforço de testes** (backlog B-CL06-2 e B-CL06-3 do roadmap e a observação KI-CO03-OBS-3): `5c7fc88` e `031dd77`, na branch `v2-02/codex-adapter-regressions` sobre `45f6dd3`, só nos três módulos de teste dos adapters, com 22 testes novos e sem mudança de produção. Merge `bd0a24d`, depois da KI-06.
- **Validação da árvore integrada (`bd0a24d`):** 632 testes, 0 falhas, 0 skips, em 3.12 e 3.15, editável e instalado fora da raiz a partir de uma exportação do índice, com os imports vindos de `site-packages`.

## KI-05 — Release store e registry da V1 (cancelada)

- **Situação (2026-10-23):** CANCELADA antes de qualquer chamada AWS. O owner destruiu todos os recursos AWS da V1 em DEV e HOM: repositórios ECR, imagens, buckets e históricos. Não há release store, `stable`, estado nem evento da V1 a ler, e a V2 parte de um ambiente AWS limpo. O que a KI-05 faria na V1 passa para a V2: o inventário de ambiente limpo antes do primeiro apply e o read-back da fundação depois dele (KI-09, CL-10). Nenhuma fixture da V1 foi criada.

## KI-06 — Aceite da demonstração DEV e testes adversariais (V2-02)

- **Responsável:** Kiro. **Base e branch:** `v2-02/kiro-co03-acceptance`, criada pelo Kiro a partir de `45f6dd3` (CO-03) para que o aceite rodasse sobre `S3UnitStates`; o brief original previa a branch da KI-05, cancelada.
- **Situação (2026-10-23):** INTEGRADA. `17f6949` (testes) e `9555323` (documento); depois do merge da CO-03, o delta são só `docs/engineering/aceite-demonstracao-dev.md` e `tests/contracts/test_dev_isolation_acceptance.py`. Merge `f4cb616`: 610 testes, 0 falhas, 0 skips.
- **O que prova:** a matriz D-01 a D-14 sobre os casos de uso reais com os dois adapters S3 num só `FakeBucket(page_size=1)`, comparada com os fakes da aplicação (mesmas chamadas de porta, mesmos relatórios e registros); três unidades, para que `python3-14` testemunhe se a tentativa continuou depois da injeção em `python3-13`; contagens separadas de chamadas do adapter, escritas do transporte e versões aceitas. Não prova CLI, S3, ECR, verificador nem trava reais: as lacunas estão no §9 do documento e no roadmap.
