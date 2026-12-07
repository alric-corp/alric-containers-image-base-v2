# Contrato CL-11 — transporte S3 real (boto3) e conformidade hospedada

| Informação | Valor |
| --- | --- |
| Data | 2026-10-23 |
| Estado | **ALINHADO para publicação pelo integrador**, com as correções da revisão adversarial preservadas (§16) e os alinhamentos A, C, E e G incorporados. D8j decidida pelo owner em 2026-10-26 ([#12 §10](https://github.com/alric-corp/alric-containers-image-base-v2/issues/12)) (§12, OD-1); o registro da decisão não autoriza janela, push nem execução AWS. Não se declara aqui nova implementação, validação ou execução AWS. A execução hospedada depende de uma janela autorizada (§11) |
| Base | Referência técnica auditada: `30235dddb4be64682fad9c87d4f8176e09c02db6`, de `v2-00/claude-foundation`; a revisão anterior registrou 634 testes, 0 falhas e 0 skips (632 em `bd0a24d`; REV-01). São contagens históricas, não validação deste alinhamento. Portas, adapters, codecs e casos de uso citados são os dessa referência. A base da CO-06 será o SHA completo que publicar conjuntamente estes contratos, a fronteira por módulo e o extra com três pins (§13.1), informado no brief; uma branch móvel não substitui esse SHA |
| Regras herdadas | [G2 §8.1](contrato-evidencias-g2.md): item 1 (tipos, exceções e regras do transporte), item 4 (páginas e cursores), item 5 (create-once), item 6 (matriz, relato, defeito que propaga), item 8 (modelo de teste) e item 9 (D8g a D8j). [CL-07 §A](contrato-adapters-s3-cl-07.md): A.1, A.4, A.5 e A.6. [Acordo](acordo-de-trabalho.md): §1, §2, §3, §8 e §11. A fronteira `drivers` e o extra `aws` do integrador (§2.2, §3). Decisões D-A1 a D-A13 e alinhamentos A, C, E e G do integrador (2026-10-23), com pendências do owner no §12 e a role de operação manual conforme decisão posterior do owner. O que este documento não diz vale como lá |
| Responsáveis | contrato: Claude, historicamente; nesta rodada ausente, coordenação pelo Conductor e integração local pelo Kiro Crew (acordo §1/§13, owner 2026-10-24). Driver S3 e testes offline (CO-06): Kiro, revisado pelo Codex; Terraform: Kiro, revisado pelo Codex (CL-10). Essa atribuição do driver segue a decisão C1 do owner de 2026-10-26, que substitui a anterior (driver implementado pelo Codex e revisado pelo Kiro). Runner hospedado, autoteste e relatório (KI-08): Kiro; revisão independente do driver no gate da CO-06 (KI-09): Codex. D8j, perfis, trust, janela e autorização: owner. A role única de pipeline (a operator existente) foi provisionada pelo Codex sob autorização do owner e segue a configuração da CL-10; não há role de conformidade separada (emenda de 2026-11-04). |
| Gate de aceite | um gate único por entrega, na integração (§14): CO-06 (transporte, no mesmo gate da parte Terraform da CO-06, que segue a CL-10) e KI-08 (relatório hospedado); o M1-08 do roadmap fica pronto com o aceite do KI-08. Defeito material bloqueia; observação editorial vai para o backlog do [roadmap](roadmap-v2.md) §8, sem nova rodada |
| Evidência | pesquisa offline de 2026-10-23 (`research-s3-boto3`, `research-infra`), sondas próprias do rascunho (`draft-cl11`, em especial `probes3`) e a revisão adversarial (`review-cl11`: a suíte em `bd0a24d` e em `30235dd`, a fronteira de `30235dd` com o driver de referência, as sondas do rascunho repetidas sobre `30235dd`, a fronteira em preparação na worktree e as sondas REV-02 a REV-07), todas sem rede para a AWS e sem credenciais; documentação pública e metadados do PyPI conferidos em 2026-10-23 (§15). Marcas: **[V]** verificado, **[P]** provável, **[N]** não verificado |

Consolidação preparada pelo Codex a pedido do owner, a partir dos rascunhos do integrador de 2026-10-23. Esta proposta incorpora correções da revisão de `885841d` e aguarda integração controlada; não declara implementação nem abre janela AWS. As confirmações do owner indicadas no contrato continuam pendentes.

## Resumo normativo do alinhamento

1. A CO-06 entrega o driver e os recursos Terraform da CL-10 em um gate. Não cria role IAM por IaC: a **role única de pipeline** é externa/manual, com uma única policy inline de menor privilégio, e não há mais role de conformidade separada (emenda de 2026-11-04, CL-10).
2. Não há sessão implícita: região e sessão são explícitas. CL-09 e runner também fixam na sessão subjacente as opções STS do provedor interno de `AssumeRole`.
3. A fronteira é por módulo; a CO-06 não a altera. A concessão `urllib3` da CL-13 ao ECR não amplia o driver S3.
4. O extra `aws` tem os três pins do §2.2, e a D8j foi decidida pelo owner em 2026-10-26 ([#12 §10](https://github.com/alric-corp/alric-containers-image-base-v2/issues/12)). Declarar metadados nem a decisão autorizam execução.
5. `S3CallGuard`/`S3CallScope` são as peças públicas reutilizáveis do §4.1. Configuração de bucket usa outro cliente exclusivo e somente `GetBucketVersioning`/`GetBucketPolicy`; `S3Transport` continua com suas três operações.
6. Configuração de uma tentativa, guarda, veto e supressão do redirecionador impedem reenvio. O marcador `before-parse` distingue três falhas do analisador SDK de defeitos anteriores; não autoriza retry.
7. `ClientError` ilegível da operação é `TransportDefect`; erro de outra operação propaga. `StorageError` e `ResponseLost` continuam em `adapters/s3_receipts.py` (CL-13 I-4); `s3_states.py` e os drivers os importam de lá, sem duplicar.
8. A CL-10 é a autoridade IAM: a role única lê `v2/*` de DEV/HOM, mas escreve no bucket de registros somente os cinco prefixos DEV da classe P-3 da CL-10 §4.7 (`receipts/`, `evidence/`, `state/`, `releases/` e `approvals/`). Não recebe exclusão na classe de produção nem escrita HOM; a exclusão existe só nos recursos de teste (CL-10 §4.8, PR-8).
9. A role única `factory-distroless-pipeline-role` usa OIDC do repositório V2, com IDs exatos e `refs/heads/*` (CL-10 §4.6); a trust **não distingue workflow**. As conformidades hospedadas rodam como jobs de `workflow_dispatch`, um workflow por conformidade, que assumem essa mesma role por web identity (decisão do owner de 2026-11-04). Este alinhamento não demonstra conformidade hospedada nem autoriza janela; a exceção já executada de preparo IAM pelo Codex não libera outros agentes ou etapas.

Objetivo: o primeiro transporte concreto dos dois adapters S3 já integrados. `S3TerminalReceipts` (CL-06) e `S3UnitStates` (CO-03) continuam iguais, e passam a falar com o S3 da V2 por um driver boto3 que faz exatamente uma requisição HTTP por chamada. A segunda metade do contrato é a suíte hospedada que prova, no bucket de conformidade da V2, o que o modelo offline só supõe (roadmap M1-08 e M3-05, etapa AWS-1).

## 0. O que não muda e o que fica fora

**Não muda:** `lifecycle/ports.py`, `model.py`, `identity.py`, `rules.py` e `usecases.py`; os adapters e codecs (`s3_receipts.py`, `s3_states.py`, `receipt_codec.py`, `state_codec.py`, `json_records.py`); os fakes, as fixtures, o modelo de referência do KI-04 (`tests/reference_s3/**`), a ponte e o dublê (`tests/unit/adapters/**`); `tests/architecture/**`, que é do integrador, inclusive a fronteira `drivers` (§3); as seções aceitas da G2 e da CL-07.

| Fora desta CL | Onde fica |
| --- | --- |
| Terraform da fundação DEV (buckets, políticas de recursos e ECR); especificação da role única externa/manual com uma policy inline; read-back da fundação e do IAM efetivo | CL-10 (CO-06 Terraform sem role IAM; role externa já preparada sob autorização do owner; KI-09 confere) |
| Composição das portas, arquivo de configuração, escolha de bucket e prefixo por ambiente, gates globais (conta, região do bucket, versionamento, política), CLI de operação | CL-09 (CO-07); roadmap M1-09, M2-09 e M3-10 |
| Os outros drivers de D-A10: leitor de políticas e relógio do sistema | CL-08 (CO-05), na mesma capacidade `drivers`, com as concessões de módulo dela; as regras 1 a 3 do §3 valem só para o driver S3 |
| Trust e permissões da role, perfis, prova da trust | CL-10; o §9.5 e o §11 desta CL só repetem o que o KI-08 usa, e a CL-10 prevalece |
| Leituras de configuração da AWS para os gates globais (STS, `GetBucketVersioning`, `GetBucketPolicy`, região do bucket) | CL-09 (M2-09): o `S3Transport` só aceita três operações (§7) e não serve para isso |
| ECR | CL-13 e KI-07 |
| `ReleaseRecords` nativo da V2 | CL-12 |
| HOM (sa-east-1, entre contas) | roadmap M3-13 |
| Tentativas automáticas no transporte | não existem nesta CL (§7); repetir continua decisão do caso de uso (A2-09) |
| G1 (exclusão de escritores), lease e fencing | continuam OPEN (ADR-0011) |
| Object Lock, KMS, eventos de dados do S3 | owner e CL-10 |
| Teto de páginas da enumeração (backlog B-CL06-1) | decidido pelo integrador depois do relatório do KI-08 (§9.9) |
| Testes de carga e throttling induzido | fora desta CL e do KI-08 (§10); só com decisão própria do owner |

## 1. Escopo e registro de decisões

### 1.1 A peça

Um módulo, `src/distroless_factory/drivers/s3.py`, com `S3Transport` e as peças reutilizáveis `S3CallGuard`/`S3CallScope` (§4.1). `S3Transport` implementa os dois transportes internos com as assinaturas exatas deles:

- `ReceiptTransport` ([`s3_receipts.py`](../../src/distroless_factory/adapters/s3_receipts.py)): `put_if_absent`, `list_versions`, `get_version`;
- `StateTransport` ([`s3_states.py`](../../src/distroless_factory/adapters/s3_states.py)): `put`, `get`.

Uma instância serve um bucket, um prefixo de base e um cliente, que é só dela (§4.2). Os adapters a recebem como transporte (`S3TerminalReceipts(transport)`, `S3UnitStates(transport)`); a mesma instância pode servir os dois. Quem monta as instâncias é a composição (CL-09) ou o runner hospedado (§9). Os dois protocolos não são `runtime_checkable` (`s3_receipts.py:56`, `s3_states.py:18`), então a conformidade de assinatura é testada por `inspect.signature` (§8, T-04).

### 1.2 Registro de decisões desta CL

Toda decisão abaixo é do integrador, dentro das decisões D-A citadas; as que dependem do owner estão no §12.

| # | Decisão | Base |
| --- | --- | --- |
| C11-01 | Uma classe implementa os dois protocolos; nenhum adapter, porta ou caso de uso muda | D-A9; G2 §8.1 item 1; CL-07 A.1 |
| C11-02 | Extra opcional `aws` com pins exatos de `boto3`, `botocore` e `urllib3`, publicados pelo integrador; T-05 confere todo pin, e T-29 trava o urllib3; núcleo sem dependência. D8j decidida em 2026-10-26 (§2) | D-A9; alinhamento A; `30235dd`; REV-07; PUT-01, CKS-01, RTY-06, RTY-07, PKG-01; a dependência em si é OD-1 |
| C11-03 | Capacidade `drivers/`, não pura, no teste de fronteira do integrador; a forma publicada é por módulo; as regras do §3 para o driver S3 são conferidas de novo no T-07, sem editar `tests/architecture/**` | D-A10; `30235dd`; REV-02, REV-07 |
| C11-04 | Cliente injetado; `client_config()` e `new_s3_client(session, region)` como única forma de construí-lo; nenhuma sessão implícita | D-A7, D-A9; lição V1-17 |
| C11-05 | O construtor recusa um cliente configurado de outro jeito em tudo o que é detectável, e o efeito do resto é conferido no envio | P-01, P-02 |
| C11-06 | Uma tentativa: `retries={'mode': 'standard', 'total_max_attempts': 1}` | RTY-01, RTY-02, RTY-04 |
| C11-07 | Guarda no `before-send`: um envio por chamada, lista fechada de operações por instância (§4.1), só o host esperado, SigV4, dono esperado, cabeçalhos condicionais e, nas escritas, carga assinada e soma SHA-256 conferidas | RTY-10; P-04 a P-06, P-23 |
| C11-08 | Veto no `needs-retry` e supressão do redirecionador de região (variante G3) | RTY-05, RTY-06, RTY-11; P-06, P-16 |
| C11-09 | Timeouts de 10 s (conexão) e 30 s (leitura) | alinhamento C (iguais em S3, ECR e STS); OD-6 |
| C11-10 | Somas de verificação: `when_supported` nos dois sentidos e `ChecksumSHA256` explícito em toda escrita; em `Config.s3`, carga assinada e aceleração e dual-stack desligados, para que a seção `s3` do arquivo compartilhado não mude o fio | CKS-01 a CKS-05; P-05, P-23 |
| C11-11 | Corpo lido por `read()` e fechado em `finally`; limite de 1 MiB; `VersionId` da resposta conferido na leitura por versão | CKS-06, GET-06 |
| C11-12 | Código reservado `DriverRefusedResponse` para a resposta de sucesso que os tipos do item 1 não representam sem perda; confirmado pelo integrador (G10), sujeito à D8j | G2 §8.1 item 9 (D8j); ERR-04 |
| C11-13 | Chave física = prefixo de base + chave lógica; marcadores opacos; elemento de marcador vazio numa página final vale como ausente | DSG-02, LST-03, LST-05; P-09 |
| C11-14 | `ClientError` só vira `StorageError` se for da operação chamada; exceções de transporte só viram `ResponseLost` se esta chamada enviou algo | RTY-09, EXC-05, STB-08; P-08 |
| C11-15 | `TransportDefect` para violações do contrato, nunca `ValueError` | `usecases.py:463,572` |
| C11-16 | `ExpectedBucketOwner` em toda chamada do driver e do observador do runner | SRV-07; REV-04 |
| C11-17 | Nunca `EncodingType`, `Delimiter` nem `MaxKeys` em produção | LST-01, LST-03 |
| C11-18 | Testes offline com o `Stubber` e com respostas canônicas no `before-send`; ambiente hermético, rede proibida, nenhum skip | D-A9; STB-01, STB-07; P-13 |
| C11-19 | Runner hospedado fora da descoberta de `tests/`, com opt-in explícito e preflight de identidade | D-A7, D-A9, D-A12 |
| C11-20 | Registro por chamada em `threading.local`; o cliente é exclusivo de uma instância do driver | RTY-10; P-06 (B19, B21) |
| C11-21 | Preflight do runner com cliente STS de configuração fixa (endpoint configurado ignorado, sem FIPS nem dual-stack, uma tentativa) e endpoint conferido; `AWS_ENDPOINT_URL*`, `AWS_USE_FIPS_ENDPOINT` e `AWS_USE_DUALSTACK_ENDPOINT` recusadas antes de qualquer chamada | D-A7; RTY-03; REV-04 |
| C11-22 | No runner, um cliente por instância do driver e outro para o observador; envios contados só por um handler passivo registrado depois do guarda | §4.2; P-06 (B21) |
| C11-23 | Marcador `before-parse`: `AttributeError`, `TypeError` ou `ValueError` da chamada SDK posterior ao marcador vira `ResponseLost`; anterior propaga. Validação do próprio driver fica fora da captura | alinhamento C; CL-13 I-1 |
| C11-24 | `ClientError` legível exige dicionários `ResponseMetadata` e `Error`, `type(HTTPStatusCode) is int` (nunca `bool`, sem faixa nova), `Code` `str` (inclusive vazio), `Message` `str` ou ausente (`''`); senão, `TransportDefect` | explicitação da interface comum já descrita no §6, CL-09 §5.1 e CL-13; proposta consolidada para aceite na integração, sem categoria nova de erro |

## 2. Dependência (D8j)

### 2.1 Fatos

| Fato | Estado | Fonte |
| --- | --- | --- |
| `PutObject` ganhou `IfNoneMatch` no botocore e no boto3 1.35.2 (2024-08-20) | [V] | PUT-01 |
| As opções de `Config` `request_checksum_calculation` e `response_checksum_validation` existem desde o botocore 1.36.0 (2025-01-15), versão que também mudou o padrão para CRC32 sempre | [V] | CKS-01; W-01 |
| A garantia de um envio depende de comportamento privado do botocore: o redirecionador `S3RegionRedirectorv2` ("considered private and subject to abrupt breaking changes") e a leitura de `False` no `needs-retry` | [V] | BOTOCORE `utils.py:1735-1741`; `endpoint.py:371-372` |
| Abaixo do botocore, a garantia depende de o urllib3 receber `Retry(False)` e não repetir nem seguir redirecionamento: com `total=False`, o urllib3 zera `redirect`, desliga `raise_on_redirect` e relança o erro na hora | [V] | BOTOCORE `httpsession.py:514`; URLLIB3 `util/retry.py:250-252,483-485`; RTY-07; REV-05 |
| boto3 1.43.114 exige Python >=3.10 e `botocore>=1.43.114,<1.44.0`; publicado em 2026-10-14. A última versão em 2026-10-23 é 1.43.118 | [V] | P-20 |
| A chave experimental `AWS_NEW_RETRIES_2026` ("not a public interface") muda o modo padrão de tentativas do botocore 1.43.114; com o `Config` da CL-11 não muda nada: um envio em 503, 500 e `ReadTimeoutError` | [V] | PKG-01; BOTOCORE `configprovider.py:24-41`; P-24 |
| botocore 1.43.114 exige `urllib3!=2.2.0,<3,>=1.25.4`; publicado em 2026-10-14. urllib3 2.8.0: Python >=3.10, publicado em 2026-09-15 | [V] | P-20 |
| boto3 1.43.114 e botocore 1.43.114, com urllib3 2.8.0, se resolvem num venv Python 3.12.13 (s3transfer 0.19.3, jmespath 1.1.0, python-dateutil 2.9.0.post0, six 1.17.0) e estão instalados no Python 3.15.0 local; as sondas deram resultados idênticos nas duas versões | [V] | P-14; REV-03 |
| Sem pin, o pip escolhe a versão mais nova do urllib3 dentro da faixa do botocore: em 2026-10-23, a 2.8.0 | [V] | W-03 |

### 2.2 Decisão (do owner, 2026-10-26: OD-1)

O extra fica no `pyproject.toml`, arquivo central do integrador (acordo §2), com `dependencies = []` intocado. O alinhamento A fixa os três pins abaixo; a decisão D8j de adotar o SDK opcional foi tomada pelo owner em 2026-10-26 ([#12 §10](https://github.com/alric-corp/alric-containers-image-base-v2/issues/12)):

```toml
[project.optional-dependencies]
aws = ["boto3==1.43.114", "botocore==1.43.114", "urllib3==2.8.0"]
```

- **Estado:** `30235dd` já declara o extra com `boto3==1.43.114` e `botocore==1.43.114`; o alinhamento A fixa também `urllib3==2.8.0`, publicado pelo integrador com esta CL. A CO-06 parte desse SHA consolidado. Declarar o extra não instala nada nem autoriza a CO-06: a D8j foi decidida pelo owner em 2026-10-26 (OD-1). Se o owner a tivesse recusado, a CO-06 de transporte não começaria, e o integrador retiraria o extra; o registro da decisão não autoriza janela nem execução.
- **Por que pins exatos, e não uma faixa.** O piso técnico da API seria 1.36.0 (as opções de `Config` acima); o piso de `IfNoneMatch`, 1.35.2, não basta. Uma faixa como `>=1.36.0,<2` foi considerada e recusada: dentro da série 1.x o botocore muda o comportamento privado de que o driver depende (redirecionador, ordem dos ganchos, leitura de `False`), e os testes de regressão do §8 são o único detector. O pin exato transforma cada atualização numa mudança revisada. O teto abaixo de 2 fica implícito.
- **`urllib3`.** O botocore 1.43.114 exige `urllib3!=2.2.0,<3,>=1.25.4` (`botocore-1.43.114.dist-info/METADATA:26`); sem pin, o pip escolhe a mais nova dessa faixa, a 2.8.0 em 2026-10-23 (W-03). O driver depende de duas coisas do urllib3 abaixo do guarda: `Retry(False)` sem repetição nem redirecionamento seguido (§7.4) e `urllib3.exceptions.HTTPError` como base dos erros crus (§6.1). O pin impede que uma versão nova entre no venv sem revisão; T-29, T-24 e T-25 travam o comportamento com ou sem pin, e o relatório do KI-08 registra a versão usada (§9.9).
- **Regra de atualização:** os pins mudam juntos, num commit do integrador que roda a suíte completa em 3.12 e 3.15; T-21 a T-23 e T-29 (§8) têm de passar sem mudança; o quadro registra a troca.
- **Núcleo:** `import distroless_factory`, a CLI de catálogo e todas as capacidades puras funcionam sem o extra; o T-06 prova isso num interpretador novo com o SDK bloqueado (§8). Sem o extra, `import distroless_factory.drivers.s3` levanta `ImportError`, o esperado.

### 2.3 Ambiente de desenvolvimento, testes e README

- Venv de cada frente, com caminhos absolutos (acordo §3): `python3.12 -m venv <worktree>/.venv` e `<worktree>/.venv/bin/python -m pip install -e '<worktree>[aws]'` (o mesmo em 3.15). Instalação normal: `<worktree>/.venv/bin/python -m pip install '<worktree>[aws]'`; a verificação do acordo com o pacote instalado e a suíte rodada fora da raiz continua igual, agora com o extra.
- Comando da suíte: o mesmo do acordo §8 (`<worktree>/.venv/bin/python -m unittest discover -s <worktree>/tests -t <worktree>`), agora com o extra instalado. Sem ele, os módulos de teste do driver S3 em `tests/unit/drivers/` e os de `tests/unit/hosted/` falham na importação: **erro, nunca skip**; os testes de políticas e relógio da CL-08 na mesma pasta não importam o SDK. Nenhum teste usa `skipUnless` por disponibilidade do SDK.
- `README.md` (integrador): registra o núcleo sem dependências, os três pins do extra `aws` e a D8j (decidida em 2026-10-26); mostra a instalação só do núcleo e, depois da D8j, com `[aws]`; informa que os testes do driver S3 exigem o extra, usam as chaves de exemplo da documentação da AWS em ambiente sem credenciais reais e substituem o envio (conteúdo equivalente ao publicado).
- Acordo §8 (integrador): núcleo sem dependências de runtime, extra `aws` com pins registrados e a D8j registrada como decidida em 2026-10-26 antes da implementação dos drivers (conteúdo equivalente ao publicado).

## 3. Capacidade `drivers/` e fronteiras

O teste de fronteira (`tests/architecture/test_boundaries.py`) é arquivo central do integrador, e esta CL não o edita. Ela exige que, no SHA em que for publicada, valham para o driver S3 as regras abaixo. A forma central é por módulo (A), e a CO-06 as confere de novo no T-07, com `imported_names`, `called_builtins` e `clock_reads` do próprio `test_boundaries.py`:

1. **`distroless_factory.drivers.s3` importa só:** da biblioteca padrão, `PURE_STDLIB` (`collections`, `dataclasses`, `enum`, `functools`, `itertools`, `re`, `typing`) e mais `base64`, `hashlib`, `threading` e `urllib.parse`, este pelo nome pontuado exato (`from urllib import parse` e `import urllib.request` são recusados); de terceiros, `boto3`, `botocore` e `urllib3`, com submódulos; do pacote, só `distroless_factory.adapters.s3_receipts` e `distroless_factory.adapters.s3_states`, e nomes deles. Nunca `os`, `io`, `pathlib`, `subprocess`, `socket`, `catalog`, `lifecycle`, os codecs, outro módulo de `drivers`, `tests` nem a raiz do pacote: o driver não lê perfil, chave, arquivo nem variável de ambiente (§4.1).
2. **Builtins:** nenhum de `FORBIDDEN_BUILTINS`, inclusive `open`.
3. **Relógio:** o driver não lê o relógio.
4. **Quem importa `drivers`:** dentro de `src/`, somente a composição da CL-09 e os módulos de `drivers`; nenhuma capacidade pura nem a CLI importam drivers. Só a CLI importa composição, que usa imports tardios para manter o catálogo sem SDK (T-06). `drivers.s3_configuration` reutiliza as peças públicas de `drivers.s3`. Nesta CL nenhum módulo de `src/` fora de `drivers` importa `drivers`; os consumidores desta entrega ficam fora de `src/`: `tests/unit/drivers/`, `tests/unit/hosted/` e `hosted/`.
5. **`drivers/__init__.py`** (integrador, já em `30235dd`) só com docstring e sem import, para que `import distroless_factory.drivers` não exija o SDK (P-12, REV-03).

**Forma central publicada, por módulo (A).** `DRIVER_CAPABILITIES` permite `adapters` e `lifecycle`; `DRIVER_MODULES` concede a `drivers.s3` exatamente a parte de biblioteca padrão e de terceiros da regra 1 (`base64`, `hashlib`, `threading`, `urllib.parse`; `boto3`, `botocore`, `urllib3`). A parte de pacote da regra 1 não é central: a capacidade admite qualquer módulo de `adapters`, `lifecycle` e `drivers`; o T-07 específico de S3 recusa `lifecycle`, os codecs e outro módulo de `drivers` em `drivers.s3`, sendo obrigatório e não redundante. `FORBIDDEN_BUILTINS`, inclusive `open`, vale em drivers; `CLOCK_READERS` contém só `distroless_factory.drivers.clock`; dentro de `src/`, somente composição e drivers importam drivers, e somente CLI importa composição. `adapters` tem `hashlib` entre as extras (já em `30235dd`; CL-13 §6.3, decisão A); os módulos puros da CL-08 não o importam (CL-08 §2.1). As concessões dos módulos `s3_configuration`, `sts`, `ecr`, `policy_files` e `clock` são as das CLs 08, 09 e 13; a do ECR inclui `urllib3` (G3), sem ampliar S3. A forma ampla de `30235dd` é somente antecedente histórico (REV-02), não alternativa autorizada.

O integrador publica a forma por módulo antes da CO-06, que não muda `tests/architecture/**`. A CL-08 tem suas concessões de I/O em `policy_files` e de relógio em `clock`; a regra 1 é específica de `drivers.s3`; as regras 2 e 3 valem centralmente para todo módulo de `drivers` (a 3, salvo `drivers.clock`). O arcabouço S3 do §8.2 não proíbe arquivos temporários nos testes CL-08/CL-09.

## 4. Construtor e configuração

### 4.1 Interface pública do módulo

```python
CONNECT_TIMEOUT_SECONDS = 10
READ_TIMEOUT_SECONDS = 30
MAX_BODY_BYTES = 1_048_576
REFUSED_CODE = 'DriverRefusedResponse'
RETRIES = {'mode': 'standard', 'total_max_attempts': 1}
S3_SETTINGS = {
    'us_east_1_regional_endpoint': 'regional',
    'addressing_style': 'virtual',
    'payload_signing_enabled': True,
    'use_accelerate_endpoint': False,
    'use_dualstack_endpoint': False,
}


class TransportDefect(Exception):
    """The driver, the SDK or its caller did what CL-11 forbids; never an answer of the store."""


def client_config(region: str) -> botocore.config.Config:
    """The only Config CL-11 accepts for the S3 client of a driver."""
    return botocore.config.Config(
        region_name=region,
        retries=dict(RETRIES),
        connect_timeout=CONNECT_TIMEOUT_SECONDS,
        read_timeout=READ_TIMEOUT_SECONDS,
        ignore_configured_endpoint_urls=True,
        use_fips_endpoint=False,
        use_dualstack_endpoint=False,
        s3=dict(S3_SETTINGS),
        request_checksum_calculation='when_supported',
        response_checksum_validation='when_supported',
    )


def new_s3_client(session: boto3.session.Session, region: str) -> botocore.client.BaseClient:
    """An S3 client from an explicit session, never from the module-level default session."""


class S3CallScope:
    @property
    def sent(self) -> bool: ...
    @property
    def parsing_started(self) -> bool: ...
    def __enter__(self) -> 'S3CallScope': ...
    def __exit__(self, exc_type: type[BaseException] | None,
                 exc: BaseException | None, traceback: object | None) -> bool: ...


class S3CallGuard:
    def __init__(self, client: botocore.client.BaseClient, *, bucket: str,
                 expected_owner: str, region: str,
                 allowed_operations: frozenset[str]) -> None: ...
    def call(self, method: str, operation: str, *, body: bytes | None = None,
             conditional: bool = False) -> S3CallScope: ...


class S3Transport:
    """ReceiptTransport and StateTransport over one injected boto3 S3 client (CL-11)."""

    def __init__(self, client: botocore.client.BaseClient, *, bucket: str, expected_owner: str,
                 region: str, base_prefix: str = '', max_keys: int | None = None) -> None: ...
    def put_if_absent(self, key: str, body: bytes) -> str | None: ...
    def put(self, key: str, body: bytes) -> str | None: ...
    def list_versions(self, prefix: str, key_marker: str | None,
                      version_id_marker: str | None) -> ListingPage: ...
    def get_version(self, key: str, version_id: str) -> bytes: ...
    def get(self, key: str) -> bytes: ...
```

- `new_s3_client` exige `isinstance(session, boto3.session.Session)` e chama `session.client('s3', region_name=region, config=client_config(region))`; qualquer outra coisa é `TypeError`. O módulo `boto3` em si é recusado, porque `boto3.client` usa a sessão padrão.
- O módulo nunca chama `boto3.client`, `boto3.resource`, `boto3.Session`, `boto3.session.Session(...)` nem `boto3.setup_default_session`, não lê perfil, chave nem variável de ambiente, e não guarda credencial (T-07). As credenciais são da sessão que o chamador construiu com um perfil nomeado (o runner, §9.2; a composição, CL-09). A regra do owner de nunca usar o perfil `default` fica nesses chamadores.
- `TransportDefect` herda só de `Exception`: não é `ValueError`, `TypeError` nem `PortError`. Os casos de uso capturam `ValueError` (`usecases.py:463,572`) e o transformariam em `INVALID_RECORD`; um defeito do transporte precisa propagar como defeito (G2 §8.1 item 6, D).

**Peças públicas reutilizáveis (C, G11).**

- `TransportDefect` é compartilhado (G4, G11): `drivers.sts` e `drivers.s3_configuration` (CL-09) e `drivers.ecr` (CL-13) o importam de `distroless_factory.drivers.s3` e nunca definem outra classe; nome, módulo e base (só `Exception`) fazem parte da interface pública.

- `S3CallGuard` recebe um cliente exclusivo criado por `new_s3_client`, valida cliente, bucket, dono, região e configuração do §4.2 e instala os ganchos do §7. `allowed_operations` é um `frozenset` não vazio contido em `{'PutObject', 'GetObject', 'ListObjectVersions', 'GetBucketVersioning', 'GetBucketPolicy'}`. Uma operação fora do conjunto da instância é recusada. Não há cliente global nem guarda compartilhada entre clientes.
- `S3Transport` usa `frozenset({'PutObject', 'GetObject', 'ListObjectVersions'})`. A CL-09 usa outro cliente exclusivo e `frozenset({'GetBucketVersioning', 'GetBucketPolicy'})`. Isso não acrescenta métodos/operações de configuração ao `S3Transport`, nem muda os cinco métodos dos seus protocolos.
- A chamada é delimitada por `with guard.call(method, operation, body=..., conditional=...) as scope:` em torno de uma chamada ao SDK e, quando houver, da leitura do corpo. `method` é o nome de diagnóstico do método do driver. Em `PutObject`, `body` são os bytes enviados e `conditional=True` identifica somente `put_if_absent`; nos demais casos `body is None` e `conditional is False`. A guarda calcula os dois SHA-256 do corpo para o §7.1. Argumento operacional inválido é `TransportDefect`, sem envio.
- `S3CallScope` é um context manager próprio, sem exigir `contextlib`. Ao entrar, registra em `threading.local` a chamada com `sent=False`, `parsing_started=False`; reentrada é defeito. `before-send` marca `sent` depois das conferências; `before-parse.s3` da operação ativa marca `parsing_started`. As propriedades são somente leitura para o consumidor e permanecem disponíveis após a saída; não se inferem de mensagem de erro.
- Ao sair, limpa o registro ativo em `finally` e devolve `False`: não suprime nem traduz exceções. Não chama SDK, não compensa, não refaz. Os drivers aplicam o §6 usando o escopo. A guarda não fabrica resposta de armazenamento nem autoridade do domínio.
- Os quatro mecanismos são reutilizados conjuntamente: `client_config` fornece uma tentativa, e `S3CallGuard` instala guarda, veto e supressão do redirecionador. O marcador é adicional. O consumidor CL-09 não copia uma variante divergente nem compartilha cliente já possuído por `S3Transport`.

### 4.2 Validação no construtor

Tudo é conferido antes de registrar ganchos e sem nenhuma requisição. Uma falha levanta `ValueError` (ou `TypeError` para tipo errado) com a lista de todas as regras violadas. Erros de construção acontecem na composição, antes de qualquer caso de uso.

| Parâmetro | Regra |
| --- | --- |
| `client` | instância de `botocore.client.BaseClient`; `client.meta.service_model.service_name == 's3'` |
| `bucket` | `^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$`: 3 a 63 caracteres, sem ponto, para que o host virtual seja sempre válido no TLS (com ponto, o certificado do host virtual não serve, W-05). Os quatro nomes de D-A4 passam |
| `expected_owner` | `^[0-9]{12}$` |
| `region` | `^[a-z]{2}-[a-z]+-[0-9]$`; `client.meta.region_name == region` |
| `base_prefix` | `''` ou de 1 a 4 segmentos `[A-Za-z0-9][A-Za-z0-9._-]{0,62}`, cada um terminado em `/`. Portanto ASCII, terminado em `/`, nunca começando por `/` e sem segmento vazio. O primeiro segmento não pode ser `v2`, para que o layout de registros na raiz (`v2/...`) nunca se confunda com um prefixo de base. Registros: `''`. Conformidade: `runs/<janela>/` (§9) |
| `max_keys` | `None` em produção; nos testes e na conformidade, `int` de 1 a 1000 (não `bool`) |
| `client.meta.config` | `retries == RETRIES`; `connect_timeout == 10`; `read_timeout == 30`; cada chave de `S3_SETTINGS` presente em `s3`, com o mesmo valor; `request_checksum_calculation == 'when_supported'`; `response_checksum_validation == 'when_supported'`; `parameter_validation is True` |
| `client.meta.endpoint_url` | igual a `f'https://s3.{region}.amazonaws.com'` |

- **Detectável e conferido (P-01):** depois da construção, `retries`, os timeouts, o dicionário `s3`, as duas opções de soma de verificação e `parameter_validation` leem o que foi pedido. `max_attempts: 0` no modo `standard` é normalizado para `total_max_attempts: 1` (P-03) e é aceito, porque o efeito é o mesmo.
- **Não detectável pelo atributo (P-01):** `ignore_configured_endpoint_urls`, `use_fips_endpoint` e `use_dualstack_endpoint` leem `None` mesmo quando definidos. O efeito deles aparece em `client.meta.endpoint_url`: com `AWS_ENDPOINT_URL_S3` e sem a opção de ignorar, o endpoint vira o sobrescrito; com `AWS_USE_FIPS_ENDPOINT` e `AWS_USE_DUALSTACK_ENDPOINT` no ambiente e sem os dois `False` do nível de cima, vira `s3-fips.dualstack.us-east-1` ou, com a chave `use_dualstack_endpoint` de `S3_SETTINGS`, `s3-fips.us-east-1` (P-02). Só o `False` do nível de cima neutraliza o FIPS do ambiente, e só o de `Config.s3` neutraliza o dual-stack da seção `s3` do arquivo (P-23). O host de cada requisição é conferido de novo no envio (§7).
- **Mesclagem do arquivo de configuração:** a seção `s3` do perfil no arquivo compartilhado se mistura ao `Config.s3`, e os valores do cliente vencem (BOTOCORE `args.py:159,410-425`). É nessa seção que a AWS CLI guarda `payload_signing_enabled`, `use_accelerate_endpoint`, `use_dualstack_endpoint`, `addressing_style` e opções de transferência como `max_concurrent_requests` (W-02). Sem as chaves de `S3_SETTINGS` no `Config`, `payload_signing_enabled = false` no arquivo troca a carga assinada por `UNSIGNED-PAYLOAD` em silêncio, e `use_dualstack_endpoint = true` leva o endpoint a `s3.dualstack.us-east-1.amazonaws.com`, mesmo com `use_dualstack_endpoint=False` no nível de cima do `Config` (P-23). Com elas, o cliente sai igual com qualquer arquivo. As demais chaves da seção são toleradas e não são comparadas; uma que mude o host é recusada no envio (§7).
- **Não detectável:** a verificação TLS (`verify=False`), o pacote de CAs e os proxies. `new_s3_client` nunca os altera; a CL-09 exige que a composição construa o cliente só por ele.
- **Ganchos:** `S3CallGuard` instala no emissor do próprio cliente (cada cliente tem o seu, P-21): `register_first('before-send.s3', guard)`, `register_first('needs-retry.s3', veto)` `register_first('before-call.s3', suppress_redirect)` e `register_first('before-parse.s3', mark_parsing)` (§7). `register_first` é API do emissor do botocore (BOTOCORE `hooks.py:108,426`), não do guia do boto3; o pin e os testes do §8 protegem a ordem.
- **Posse exclusiva do cliente:** depois do construtor, qualquer envio que não tenha começado num método desta instância é recusado com `TransportDefect`: uma chamada direta ao cliente, um segundo driver sobre o mesmo cliente, uma chamada interna do SDK (P-06, B19 e B21). Por isso cada instância tem o próprio cliente; o runner hospedado cria um por driver e outro para observar (§9.4). Um handler passivo de contagem, registrado depois do construtor com `register` (não `register_first`) em `before-send.s3`, que só incrementa e devolve `None`, é permitido aos testes e ao runner: roda depois do guarda, só quando ele deixa o pedido sair, e não envia nada.
- **Registro por chamada:** `S3CallScope` cria um registro `{method, operation, sent, parsing_started}`, com as duas somas do corpo nas escritas (§7.1, passo 8), num `threading.local()` ao entrar e o remove num `finally`. Uma chamada reentrante (um método do driver chamado de dentro de um gancho) é `TransportDefect`. Threads diferentes não interferem; os casos de uso chamam as portas em sequência.

## 5. Mapeamento das operações

### 5.1 Uma operação do SDK por método

| Método | Chamada do cliente | Parâmetros, exatamente estes | Retorno |
| --- | --- | --- | --- |
| `put_if_absent(key, body)` | `put_object` | `Bucket`, `Key=base_prefix+key`, `Body=body`, `ChecksumSHA256=base64(sha256(body))`, `IfNoneMatch='*'`, `ExpectedBucketOwner` | `response.get('VersionId')`, sem conversão |
| `put(key, body)` | `put_object` | os mesmos, sem `IfNoneMatch` | `response.get('VersionId')`, sem conversão |
| `list_versions(prefix, key_marker, version_id_marker)` | `list_object_versions` | `Bucket`, `Prefix=base_prefix+prefix`, `ExpectedBucketOwner`; `KeyMarker` e `VersionIdMarker` só quando os dois não são `None`; `MaxKeys` só quando o construtor recebeu `max_keys` | `ListingPage` (§5.4) |
| `get_version(key, version_id)` | `get_object` | `Bucket`, `Key=base_prefix+key`, `VersionId=version_id`, `ExpectedBucketOwner` | os bytes do corpo (§5.3) |
| `get(key)` | `get_object` | `Bucket`, `Key=base_prefix+key`, `ExpectedBucketOwner` | os bytes do corpo (§5.3) |

- Nunca enviados: `EncodingType`, `Delimiter`, `ChecksumMode`, `ChecksumAlgorithm`, ACL, metadados, criptografia, `ContentType`, `StorageClass`, `Tagging`, `RequestPayer`, `IfMatch`. O botocore acrescenta sozinho `EncodingType=url` na listagem e decodifica as chaves e o `NextKeyMarker` (LST-03), e `x-amz-checksum-mode: ENABLED` na leitura com `when_supported` (CKS-05; P-05, B6).
- O driver só chama `put_object`, `get_object` e `list_object_versions` do cliente: nenhum paginador, waiter, recurso, gerenciador de transferência (`upload_file` e os demais injetados pelo boto3), cópia, `head_*` ou exclusão (RTY-12; T-07). Uma página por `list_versions`; juntar páginas é do adapter.
- Os bytes de uma escrita viajam com `Content-Length`, carga assinada por SigV4 (`x-amz-content-sha256` igual ao SHA-256 hexadecimal do corpo, fixada por `payload_signing_enabled`), `x-amz-checksum-sha256` validado pelo S3 e, no condicional, `If-None-Match: *` entre os cabeçalhos assinados (CKS-03; P-05, P-23). O guarda confere os dois valores no envio (§7). O S3 nunca grava objeto parcial (PUT-05).

**Argumentos.** Conferidos antes de qualquer requisição; a violação é `TransportDefect`, com zero envios:

- `key` e `prefix`: `str` que casa `^v2/(?:[A-Za-z0-9_-][A-Za-z0-9._-]*/)*(?:[A-Za-z0-9_-][A-Za-z0-9._-]*)?$` (ASCII, começa por `v2/`, sem segmento vazio, `.` ou `..`) e cuja chave física tem no máximo 1024 bytes, o limite do S3 (S3-KEY). Todas as chaves dos layouts da G2 §8.1 item 3 e da CL-07 A.2 casam;
- `body`: `type(body) is bytes` e `len(body) <= MAX_BODY_BYTES`;
- marcadores: os dois `None` ou os dois textos não vazios;
- `version_id`: texto não vazio.

### 5.2 `VersionId`

- **Escrita:** cabeçalho ausente é `None`; presente, volta exatamente como veio, inclusive `'null'` e `''` (PUT-03). O driver nunca converte `'null'` em `None` nem o contrário. Quem decide é o adapter: na CL-06, `CREATED` exige um `versionId` que não seja `None` nem `'null'`, e `''` é `Indeterminate`; na CL-07, a escrita não olha o `versionId`.
- **Listagem:** o `VersionId` de cada entrada e o `NextVersionIdMarker` passam como vieram; `'null'` é literal (LST-04).
- **Leitura por versão:** o `VersionId` da resposta tem de ser igual ao pedido; ausente ou diferente, a resposta é recusada (§5.5). A documentação lista `x-amz-version-id` entre os cabeçalhos da resposta e o mostra na amostra de leitura por versão [V, P-19], mas a própria amostra usa textos diferentes no pedido (`3/L4kqtJlcpXroDTDmpUMLUo`) e na resposta (`3/L4kqtJlcpXroDTDmJ+rmSpXd3QBpUMLUo`). Que o S3 real devolva sempre o mesmo texto pedido é [P] e é conferido no H-02; se não devolver, o H-02 falha e esta regra volta ao integrador.
- **Leitura corrente** (`get`): não conferido.

### 5.3 Corpo da leitura

1. Sem `Body` na resposta: recusada.
2. Antes de ler: `ContentLength` precisa ser `int` entre 0 e `MAX_BODY_BYTES`; `DeleteMarker` verdadeiro numa resposta de sucesso é recusado; no `get_version`, a conferência do §5.2. Uma recusa não lê o corpo.
3. `data = body.read()`, sem tamanho: confere o `Content-Length` (`IncompleteReadError`) e, quando a resposta traz `x-amz-checksum-sha256`, a soma no fim do fluxo (`FlexibleChecksumError`) (GET-06, CKS-05).
4. `body.close()` num `finally`, também na recusa e no erro.
5. Proibido `with body as stream`: o `__enter__` devolve o fluxo cru do urllib3 e pula a conferência de tamanho, a de soma e o encapsulamento das exceções; a V1 tinha essa armadilha (CKS-06).

Registros e estados têm menos de 1 KB (vetores de 284 a 537 bytes); o limite de 1 MiB só protege a memória.

### 5.4 Chaves, marcadores e páginas

- **Envio:** chave física = `base_prefix` + chave lógica. Com `base_prefix == ''` (bucket de registros), são iguais.
- **Volta:** cada `Key` listada que é texto e começa com `base_prefix` vira a chave lógica, sem o prefixo. Um texto fora do prefixo de base não tem tradução sem perda: a página inteira é recusada (§5.5). Uma `Key` que não é texto passa como veio, e o adapter a recusa como entrada malformada.
- **Marcadores:** `NextKeyMarker` e `NextVersionIdMarker` voltam exatamente como vieram, chaves físicas e opacas, e são reenviados exatamente como recebidos. O adapter só os compara por igualdade (G2 §8.1 item 4).
- **Página final:** com `IsTruncated` igual a `False`, um elemento de marcador presente e vazio (`''`) vale como ausente (`None`). Fora desse caso, os marcadores passam como vieram: página truncada com `''` ou página final com texto chegam ao adapter, que dá `Indeterminate`. A regra existe para que um elemento vazio numa página final, se o S3 o enviar, não torne toda listagem indeterminada (LST-05); o H-01 registra o que o S3 manda.
- **`IsTruncated`:** passa como veio (`bool` do botocore; ausente, `None`, que o adapter recusa). Risco residual: o analisador XML do botocore lê como `False` qualquer texto diferente de `true` (BOTOCORE `parsers.py:566-570`); uma página truncada com o elemento corrompido e sem marcadores não é detectável. O S3 documenta só `true` e `false`.
- **Entradas:** `Versions` na ordem recebida e depois `DeleteMarkers`, com `is_delete_marker` igual a `False` e `True`; a ordem entre as duas listas se perde no botocore e não é usada pelo adapter (LST-02).
- **`CommonPrefixes` não vazio:** recusada (sem `Delimiter`, não deveria existir, e `ListingPage` não tem onde representá-lo).
- **Não usados:** `IsLatest`, `ETag`, `Size`, `LastModified`, `StorageClass`, `Owner` e os ecos (`Name`, `Prefix`, `KeyMarker`, `VersionIdMarker`, `MaxKeys`, `EncodingType`).

### 5.5 Resposta recusada (código reservado)

`StorageError(200, 'DriverRefusedResponse', <regra violada>)`, com `__cause__` igual a `None`, para uma resposta de sucesso que o driver não entrega sem perda:

- chave listada fora do prefixo de base;
- `CommonPrefixes` não vazio;
- leitura sem `Body`; `ContentLength` ausente, inválido ou acima do limite; `DeleteMarker` numa resposta de sucesso;
- `VersionId` ausente ou diferente do pedido no `get_version`.

É a tradução de uma resposta que o transporte não consegue interpretar, confirmada pelo integrador (G10) e sujeita à D8j (G2 §8.1 item 9). O status 200 diz que o armazenamento respondeu com sucesso; o código diz que o driver recusou. É a única exceção declarada à regra "status e código são os da resposta do armazenamento" (G2 §8.1 item 6): o status é o da resposta, e o código é reservado; ele não está na tabela de erros do S3 (https://docs.aws.amazon.com/AmazonS3/latest/API/API_Error.html), e que o S3 nunca o use é [P]. O botocore já faz o mesmo com um corpo de sucesso inválido em `PutObject` e `ListObjectVersions`, que chega como `StorageError(500, '500')` ou `(500, 'InternalError')` (ERR-04). Os dois adapters dão `Indeterminate`: `S3TerminalReceipts` pelo fallback, porque status 200 não tem linha própria (P-11, D3), e `S3UnitStates` porque não é 404 `NoSuchKey` nem 403 (`s3_states.py:54-66`). Nenhuma escrita é recusada assim.

## 6. Tradução de erros

### 6.1 Tabela

| Origem | O driver faz | `__cause__` |
| --- | --- | --- |
| `botocore.exceptions.ClientError` com `operation_name` igual à operação chamada e campos legíveis | `StorageError(status, code, message)`: `response['ResponseMetadata']['HTTPStatusCode']` é `type(...) is int`, nunca `bool`; `response['Error']['Code']` é `str` (inclusive vazio); `Error.Message` é `str` ou, se ausente, `''` | o `ClientError` |
| o mesmo, com `response`, `ResponseMetadata` ou `Error` fora da estrutura de dicionário; status não inteiro estrito, Code não textual ou Message presente não textual | `TransportDefect` | o `ClientError` |
| `ClientError` de outra operação (por exemplo `AssumeRole` na renovação de credencial) | propaga sem tradução | — |
| exceção do conjunto `ResponseLost` (abaixo), depois de esta chamada enviar | `ResponseLost('<método>: <operação>: <classe>: <texto>')` | a exceção |
| exceção do conjunto `ResponseLost` sem envio desta chamada | propaga sem tradução | — |
| `AttributeError`, `TypeError` ou `ValueError` levantado pela chamada ao SDK depois do marcador `before-parse` da operação ativa | `ResponseLost` com método, operação, classe e texto | a exceção |
| os mesmos três erros antes do marcador; erro de validação/programação do próprio driver | propaga sem tradução | — |
| resposta recusada (§5.5) | `StorageError(200, 'DriverRefusedResponse', ...)` | `None` |
| violação de argumento (§5.1) ou do guarda (§7) | `TransportDefect` | `None` |
| qualquer outra (`NoCredentialsError`, `CredentialRetrievalError`, `TokenRetrievalError`, `ProfileNotFound`, `ParamValidationError`, `NoRegionError`, `AwsChunkedWrapperError`, erros do `Stubber` e as demais, fora da regra específica do marcador) | propaga sem tradução | — |

- **Conjunto `ResponseLost`, exatamente estas classes:** `botocore.exceptions.ConnectionError` (cobre `EndpointConnectionError`, `SSLError`, `ConnectTimeoutError` e `ProxyConnectionError`), `botocore.exceptions.HTTPClientError` (cobre `ConnectionClosedError`, `ReadTimeoutError`, `ResponseStreamingError` e o invólucro genérico do envio), `botocore.exceptions.IncompleteReadError`, `botocore.exceptions.FlexibleChecksumError`, `botocore.parsers.ResponseParserError` e `urllib3.exceptions.HTTPError`. As subclasses foram conferidas no botocore pinado (BOTOCORE `exceptions.py:94-160,487-490,824-826`). O `urllib3.exceptions.HTTPError` é necessário porque erros crus escapam na leitura do corpo de uma resposta de erro do `GetObject` e numa falha de TLS no meio do corpo (EXC-03). `ResponseParserError` (BOTOCORE `parsers.py:193`) não apareceu nas sondas, porque o botocore converte o corpo inválido antes; entra por defesa.
- **Proibido:** `except Exception`, `except BaseException`, `except BotoCoreError`, `except OSError` e `except` sem classe. Eles engoliriam credencial, configuração e validação, que D-A9 manda propagar (EXC-01).
- **Status, código e mensagem** vêm da resposta, nunca de `str(e)`. O driver captura só `ClientError`, nunca subclasses modeladas pelo nome (`NoSuchKey` é subclasse, `PreconditionFailed` não é; ERR-01). A mensagem não inclui `RequestId` nem `HostId`.
- **Porta de envio e porta de operação** (C11-14): o `Stubber` não passa pelo `before-send`, então mapear `ClientError` só com envio registrado quebraria os testes (STB-08); por isso o `ClientError` é decidido pela operação, e o `ResponseLost`, pelo envio. Uma falha antes do envio (credencial, assinatura, validação) propaga com zero envios (P-08).
- **`ValueError` do botocore:** `InvalidRegionError` e `UnknownEndpointError` são subclasses de `ValueError` (P-08); antes do marcador, inclusive na criação do cliente, propagam. Só os três erros citados, levantados pela chamada SDK após o marcador da operação ativa, recebem a tradução adicional. A validação explícita do `ClientError` e das respostas do driver fica fora dessa captura: não converte defeito local em incerteza remota. Não se impõe faixa nova ao status nem se recusa Code textual vazio; preservam-se os valores legíveis para o consumidor.

### 6.2 A requisição pode ter chegado ao S3?

| Situação | `put_if_absent`, `put` | `list_versions`, `get_version`, `get` |
| --- | --- | --- |
| nenhum envio: defeito, credencial, assinatura, validação, recusa do guarda | não enviada | não enviada |
| `StorageError` 3xx ou 4xx, inclusive 412 e 403 | o S3 recusou e não aplicou [V para 412 (PUT-04) e para o 403 do Deny da política (SRV-02); P para os demais] | sem efeito |
| `StorageError` 409 `ConditionalRequestConflict` | a AWS manda repetir a escrita [V, PUT-04]; que ela não tenha sido aplicada é inferência dessa instrução [P] | — |
| `StorageError` 5xx | não se sabe se foi aplicada [N] | sem efeito |
| `ResponseLost` na conexão (`ConnectTimeoutError`, `EndpointConnectionError`, `SSLError` no handshake, `ProxyConnectionError`) | os bytes do pedido não saíram [P, EXC-04] | sem efeito |
| `ResponseLost` depois de escrever o pedido (`ReadTimeoutError`, `ConnectionClosedError`, `HTTPClientError`) | pode ter sido aplicada | sem efeito |
| `ResponseLost` na leitura do corpo (`IncompleteReadError`, `FlexibleChecksumError`, `ResponseStreamingError`, `urllib3.exceptions.HTTPError`) | — | o S3 respondeu; corpo não confiável; sem efeito |
| resposta recusada (§5.5) | — | o S3 respondeu; sem efeito |

Todos os casos de `ResponseLost` são tratados igualmente pelos adapters (`Indeterminate`); a classificação fina serve só ao diagnóstico.

### 6.3 Como os adapters traduzem (sem mudança)

O driver não remapeia nada (ERR-02); o resultado de cada resposta é o da [G2 §8.1 item 6](contrato-evidencias-g2.md) e da [CL-07 A.4 a A.6](contrato-adapters-s3-cl-07.md). Resumo para conferência:

| Resposta do driver | `S3TerminalReceipts` | `S3UnitStates` |
| --- | --- | --- |
| 412 `PreconditionFailed` na escrita condicional | comparação: `ALREADY_PRESENT` ou `RecordConflict` | — |
| 409, 5xx, 3xx, outro 4xx, `ResponseLost`, `DriverRefusedResponse` | `Indeterminate` | `Indeterminate` |
| 403 de qualquer código | `AccessDenied`; depois de escrita aceita, `Indeterminate` | `AccessDenied`; depois de escrita aceita, `Indeterminate` |
| 404 `NoSuchKey` no `get` | — | `None` na leitura; `RecordIntegrityError` depois de escrita aceita |
| 404 `NoSuchVersion` ou `NoSuchKey`, ou 405, no `get_version` | `RecordIntegrityError` | — |
| 404 `NoSuchBucket` | `Indeterminate` | `Indeterminate` |
| 404 sem corpo XML, código `'404'` (ERR-03) | `Indeterminate` | `Indeterminate`, não `None` |

A última linha importa: a amostra da documentação para a leitura de uma chave cuja versão corrente é marcador mostra um 404 com `Content-Type: text/plain` e sem corpo XML (P-19). Se o S3 real responder assim, o botocore dá o código `'404'`, e `S3UnitStates.read` devolve `Indeterminate` em vez de `None`. É seguro, porque a exclusão sob `v2/*` é negada, mas difere da limitação declarada na CL-07 A.4; o H-08 decide.

## 7. Uma requisição por chamada

### 7.1 Os quatro mecanismos, todos obrigatórios

1. **Uma tentativa.** `retries={'mode': 'standard', 'total_max_attempts': 1}`. `total_max_attempts` conta o pedido inicial e vence `max_attempts`, cujo sentido muda entre `Config` e ambiente; o modo `adaptive` é experimental e acrescenta espera no envio (RTY-02, RTY-04). Os valores explícitos do `Config` vencem as variáveis de ambiente (RTY-03). Sem isso, o modo `legacy` padrão reenvia até 5 vezes um `PutObject` condicional, inclusive em 400 `RequestTimeout` (RTY-01).
2. **Guarda** em `before-send.s3` (`register_first`). Na ordem:
   1. há uma chamada ativa desta instância nesta thread; senão, `TransportDefect('<operação>: send outside a driver call')`;
   2. a operação do evento é a da chamada ativa e pertence a `allowed_operations` da guarda (`PutObject`, `GetObject` ou `ListObjectVersions` no `S3Transport`; apenas `GetBucketVersioning` e `GetBucketPolicy` no consumidor CL-09); senão, `TransportDefect`. Isso recusa o `HeadBucket` do redirecionador, um `CreateSession` e qualquer outra;
   3. nada foi enviado nesta chamada; senão, `TransportDefect('<método>: second send of <operação>')`, e o pedido não sai;
   4. a URL tem esquema `https`, host `f'{bucket}.s3.{region}.amazonaws.com'` e nenhuma porta explícita;
   5. `Authorization` começa por `AWS4-HMAC-SHA256 ` (a escrita condicional exige SigV4, PUT-02);
   6. `x-amz-expected-bucket-owner` é igual a `expected_owner`;
   7. no `PutObject` com `conditional=True` (`put_if_absent`), `If-None-Match` é `*` e não há `If-Match`; nos demais, nenhum dos dois existe;
   8. no `put_if_absent` e no `put`, `x-amz-content-sha256` é o SHA-256 hexadecimal do corpo e `x-amz-checksum-sha256` é o mesmo SHA-256 em base64, os dois calculados pelo driver antes da chamada e guardados no registro dela; um pedido com `UNSIGNED-PAYLOAD` ou com outra soma não sai (P-23);
   9. só então marca `sent = True` e devolve `None`; nunca devolve resposta.

   No `before-send`, os valores dos cabeçalhos são `bytes` num `HeadersDict` sem distinção de maiúsculas (BOTOCORE `endpoint.py:140-148`, `awsrequest.py:391-410,616-637`; P-04). O guarda os decodifica como ASCII, e um valor não ASCII não confere.
3. **Veto** em `needs-retry.s3` (`register_first`), que devolve `False`. O endpoint trata `None` e `False` como "não reenviar" (BOTOCORE `endpoint.py:371-372`, P-16). O guia do boto3 documenta só `None` ou um inteiro (P-21), então o veto é uma camada redundante apoiada na fonte pinada: com uma tentativa e o redirecionador suprimido, nenhum handler pede reenvio. Ele existe para que um handler futuro que reenvie fora do orçamento de tentativas, como o redirecionador faz, não vença; se o botocore mudar essa leitura, o guarda recusa o segundo envio, e os testes T-21 a T-23 falham na atualização.
4. **Supressão do redirecionador** em `before-call.s3` (`register_first`): quando `context['s3_redirect']` é um dicionário, grava `redirected = True`. O redirecionador, registrado em todo cliente S3 e sem opção de `Config` (BOTOCORE `client.py:394-410`, `utils.py:1747-1756`), anota esse contexto em `before-parameter-build` (`utils.py:1929-1938`) e, ao ver `redirected`, volta logo (`utils.py:1778-1782`), sem calcular região, gravar no cache nem trocar a URL (`utils.py:1826-1863`) e sem o `HeadBucket` de `get_bucket_region` (`utils.py:1877-1906`). É estado privado ("considered private and subject to abrupt breaking changes", `utils.py:1735-1741`): por isso o pin e os testes T-22.

**Marcador adicional de análise.** `register_first('before-parse.s3', mark_parsing)` marca `parsing_started=True` no escopo da operação ativa, sem devolver resposta nem autorizar envio. Começa em `False` em cada chamada: não se reutiliza marcador de outra operação. A regra não muda o orçamento de tentativas nem a posse exclusiva; o §6 separa erros conhecidos de transporte após envio dos três erros do SDK após o início da análise.

### 7.2 Segundo envio

Uma tentativa de segundo envio na mesma chamada é recusada pelo guarda com `TransportDefect`. O botocore devolve a exceção do `before-send` como exceção da tentativa, o veto impede outra, e o endpoint a levanta para o chamador (RTY-10; BOTOCORE `endpoint.py:194-233,263-288`). Nunca vira repetição silenciosa, `StorageError` nem `ResponseLost`. O adapter não a captura (G2 §8.1 item 6, D), e os casos de uso também não: a invocação para, com o defeito visível.

### 7.3 A questão do redirecionador, decidida

Variante G3 adotada (RTY-11). Uma resposta 301, 302 ou 307, um 400 `AuthorizationHeaderMalformed` com `Region` ou um 400 `IllegalLocationConstraintException`, com ou sem informação de região, sai como `StorageError` com o status e o código originais, depois de exatamente um envio, sem `HeadBucket` e sem gravar no cache. A chamada seguinte da mesma instância vai para o host configurado (P-06). Operacionalmente, é configuração errada de região ou de bucket, e os adapters dão `Indeterminate` pelo fallback. Os gates globais (M2-09, CL-09) conferem a região do bucket antes das operações; o runner a confere no preflight (§9.3) e observa o 301 real no H-16.

### 7.4 Limites

- O guarda vê só os envios deste cliente. O cliente STS interno do provedor de credenciais por role não é coberto (RTY-09); as credenciais são congeladas na assinatura, antes do `before-send` (BOTOCORE `signers.py:310-313`).
- Abaixo do botocore, o urllib3 recebe `Retry(False)`: não repete nem segue redirecionamento (RTY-07). Com ou sem o pin do urllib3 (§2.2), o T-29 trava essa semântica na versão instalada, porque o guarda não veria uma repetição abaixo dele.
- `Expect: 100-continue` nunca reenvia; um 412 ou 403 pode chegar antes de o corpo sair (PUT-05).
- O veto fica no nó `needs-retry.s3`; um handler registrado no evento da operação (`needs-retry.s3.PutObject`) roda antes dele e pode pedir reenvio (P-17, P-22). O guarda impede o envio, não o laço: um handler de terceiros que pedisse repetição em toda tentativa faria o botocore repetir tentativas que o guarda recusa, sem nada sair, até o handler parar (P-22). Nenhum handler do botocore pinado faz isso (P-17), e o cliente é exclusivo do driver (§4.2); por isso o T-23 usa um handler de uma vez só.
- O `Stubber` não passa pelo `before-send` nem pelo `needs-retry` (STB-01): os testes de um envio usam respostas canônicas no `before-send` (§8).

## 8. Testes offline (CO-06)

### 8.1 Arquivos

| Arquivo | Conteúdo |
| --- | --- |
| `tests/unit/drivers/aws_offline.py` | auxiliares: ambiente hermético, sessão com as chaves de exemplo, proibição de rede, respostas canônicas (`AWSResponse`), respondedor roteirizado do `before-send`, montadores de XML |
| `tests/unit/drivers/test_s3_configuration.py` | T-01 a T-09 e T-33 |
| `tests/unit/drivers/test_s3_mapping.py` | T-10 a T-17 e T-35, com o `Stubber` e a injeção descrita no T-35 |
| `tests/unit/drivers/test_s3_wire.py` | T-20 a T-29 e T-34, com respostas canônicas no `before-send` (T-29, com o `urlopen` do urllib3 substituído) |
| `tests/unit/drivers/test_s3_adapters_over_driver.py` | T-30 a T-32: os dois adapters sobre o driver |

### 8.2 Regras do arcabouço (todo teste do driver S3 desta CL)

1. **Rede proibida:** `botocore.httpsession.URLLib3Session.send` substituído, durante cada teste, por uma função que levanta `AssertionError` (STB-07). Exceção única: no T-29, o substituído é `urllib3.connectionpool.HTTPConnectionPool.urlopen`, por um registrador que guarda os argumentos e levanta, para ver o que o botocore entrega ao urllib3; o pool só é construído, e nenhum socket é aberto (REV-05).
2. **Nenhuma cadeia de credenciais:** todo cliente nasce de `boto3.session.Session(region_name=..., aws_access_key_id='AKIAIOSFODNN7EXAMPLE', aws_secret_access_key='wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY')`, as chaves de exemplo da documentação da AWS; `botocore.credentials.create_credential_resolver` é substituído por uma função que levanta; cada classe confere que `session.get_credentials().method == 'explicit'`.
3. **Ambiente hermético:** `unittest.mock.patch.dict(os.environ)`, remoção de toda variável `AWS_*`, e `AWS_CONFIG_FILE=os.devnull`, `AWS_SHARED_CREDENTIALS_FILE=os.devnull`, `AWS_EC2_METADATA_DISABLED=true`. Com variáveis hostis no ambiente (perfil inexistente, `AWS_MAX_ATTEMPTS`, endpoint, região, chaves, FIPS, soma de verificação), o cliente sai com a configuração da CL-11 e credenciais explícitas (P-13).
4. **Duas técnicas, nenhuma terceira:**
   - `botocore.stub.Stubber` para parâmetros e para o mapeamento de respostas e `ClientError`. `expected_params` sem `EncodingType` nem `ChecksumMode`, que o botocore acrescenta depois da conferência (STB-02); `Body` como `botocore.response.StreamingBody(io.BytesIO(data), len(data))` (STB-05); `ResponseMetadata` não é exigido nas respostas de sucesso (STB-03); todo teste termina com `assert_no_pending_responses()` (STB-06);
   - respostas canônicas no `before-send`, registradas depois do driver: `AWSResponse` sobre um `urllib3.response.HTTPResponse` em memória, para que analisador, soma de verificação, `needs-retry` e redirecionador rodem de verdade; exceções levantadas no mesmo gancho simulam falhas de transporte (STB-07). Falhas anteriores ao envio são injetadas por um handler de teste em `before-sign.s3` (evento do botocore, BOTOCORE `signers.py:43,158`; não documentado no guia do boto3).
5. Nenhum socket real, `sleep`, skip ou import condicional do SDK. Nos testes S3 desta CL, nenhum arquivo gravado, salvo o arquivo de configuração do T-09, num diretório temporário próprio, apagado no fim. Essa restrição de arquivos não se estende aos testes CL-08/CL-09.

6. Testar reutilização da API pública em outro cliente exclusivo com `frozenset({'GetBucketVersioning', 'GetBucketPolicy'})`: um envio permitido por chamada, outra operação/host e segundo envio recusados, sem ampliar `S3Transport`. Um corpo de sucesso estruturalmente malformado faz o SDK levantar um dos três erros após `before-parse`, que vira `ResponseLost`; os mesmos tipos antes do marcador propagam. `ClientError` ilegível dá `TransportDefect` com causa original, mesmo após o marcador. O teste CL-09 é `test_s3_bucket_configuration.py`, distinto de `test_s3_configuration.py` desta CL (G1).

### 8.3 Cenários mínimos

| # | Cenário | Esperado |
| --- | --- | --- |
| T-01 | `client_config('us-east-1')` e `new_s3_client` | os atributos do §4.2; `meta.endpoint_url` igual a `https://s3.us-east-1.amazonaws.com`, e `https://s3.sa-east-1.amazonaws.com` em sa-east-1 |
| T-02 | construtor com cliente recusado: padrão; região diferente; `legacy`, `adaptive` ou `total_max_attempts` 2; outros timeouts; `path` ou endpoint global; cada chave de `S3_SETTINGS` ausente ou com outro valor; `when_required`; `parameter_validation=False`; `AWS_ENDPOINT_URL_S3` sem ignorar; FIPS e dual-stack do ambiente sem `False`; serviço que não é S3; objeto que não é cliente | `ValueError` ou `TypeError` com cada regra violada nomeada; nenhum gancho registrado |
| T-03 | argumentos do construtor: bucket com ponto, maiúscula, 2 ou 64 caracteres; dono com 11 ou 13 dígitos; região malformada; `base_prefix` igual a `/runs/`, `runs`, `v2/`, `runs//`, não ASCII, cinco segmentos ou segmento de 64 caracteres; `max_keys` 0, 1001, `True` ou `'1'` | recusados; `''` e `runs/w1/` aceitos |
| T-04 | assinaturas | `inspect.signature(..., eval_str=True)` de cada método igual à do método homônimo de `ReceiptTransport` e `StateTransport`, anotações incluídas |
| T-05 | pins | cada requisito `nome==versão` do extra `aws` em `pyproject.toml` (lido com `tomllib`) está instalado nessa versão (`importlib.metadata.version`); `boto3` e `botocore` estão entre eles; o comportamento do urllib3 é travado pelo T-29, com ou sem pin |
| T-06 | efeito na importação e núcleo sem o extra | (a) com `tests.architecture.test_domain_import.probe`: `distroless_factory.drivers` dá `[]`; `distroless_factory.drivers.s3` dá `[]`, `['socket.__new__']` ou `['socket.__new__', 'socket.bind']`, nada além: é a sonda de IPv6 do urllib3, um `bind` em `('::1', 0)` sem conexão (URLLIB3 `util/connection.py:114-137`; P-12, REV-03). (b) num interpretador novo (`-I -B`, como a sonda) com `boto3`, `botocore`, `urllib3` e `s3transfer` bloqueados (`sys.modules[nome] = None`): `distroless_factory`, `distroless_factory.cli`, `distroless_factory.catalog.units`, `distroless_factory.lifecycle.usecases`, `distroless_factory.adapters.s3_receipts`, `distroless_factory.adapters.s3_states` e `distroless_factory.drivers` importam; `distroless_factory.drivers.s3` levanta `ImportError` (REV-02) |
| T-07 | AST de `drivers/s3.py` | imports, builtins e leitura de relógio dentro das regras 1 a 3 do §3, conferidos com `imported_names`, `called_builtins` e `clock_reads` de `tests/architecture/test_boundaries.py`; nenhuma chamada a `boto3.client`, `boto3.resource`, `boto3.Session`, `boto3.session.Session` ou `boto3.setup_default_session`; os métodos chamados sobre o cliente são só `put_object`, `get_object` e `list_object_versions`; nenhum `except` proibido (§6.1) |
| T-08 | ambiente hermético | `method == 'explicit'`; o resolvedor substituído nunca é chamado |
| T-09 | arquivo compartilhado hostil, com as demais regras do §8.2: `AWS_CONFIG_FILE` aponta para um arquivo num diretório temporário do teste, com a seção `s3` do perfil `default` contendo `payload_signing_enabled = false`, `use_accelerate_endpoint = true`, `use_dualstack_endpoint = true`, `addressing_style = path` e `max_concurrent_requests = 20` | `new_s3_client` dá o `meta.endpoint_url` regional, o construtor aceita, e o `put` sai para o host virtual regional com a carga assinada (P-23) |
| T-10 | `put_if_absent`: parâmetros exatos (`ChecksumSHA256` com o valor exato) e `VersionId` `'V1'`, ausente, `'null'` e `''` | `'V1'`, `None`, `'null'`, `''` |
| T-11 | `put`: parâmetros exatos, sem `IfNoneMatch`, e as mesmas variantes | as mesmas |
| T-12 | `get_version`: parâmetros exatos; resposta com o mesmo `VersionId`; diferente; ausente; `DeleteMarker` verdadeiro; `ContentLength` ausente, não inteiro ou acima do limite; sem `Body` | bytes; recusa (§5.5) sem ler o corpo (um corpo cujo `read` falha prova isso); corpo fechado em todos os casos |
| T-13 | `get`: parâmetros exatos, sem `VersionId` | bytes; sem conferência de versão |
| T-14 | `list_versions`: primeira página sem marcadores, `MaxKeys` ausente e presente pelo construtor; entradas de `Versions` e `DeleteMarkers`; `IsTruncated` `True`, `False`, ausente e não booleano; marcadores físicos devolvidos e reenviados exatamente, inclusive `'null'`; página final sem marcadores, com `''` e com texto; página truncada com `''` | os valores do §5.4 |
| T-15 | prefixo de base `''` e `runs/w1/`: chave física enviada; chave listada traduzida; chave listada fora do prefixo de base; `Key` não textual; `CommonPrefixes` não vazio | como no §5.4; a fora do prefixo e o `CommonPrefixes` dão `StorageError(200, 'DriverRefusedResponse')` |
| T-16 | argumentos inválidos em cada método: chave fora de `v2/`, com `/` inicial, não ASCII, com segmento `..` ou acima de 1024 bytes; corpo `bytearray`, `str` ou acima do limite; um marcador só; marcador vazio; `version_id` vazio | `TransportDefect`, zero chamadas ao cliente |
| T-17 | `add_client_error` em cada método: 412 `PreconditionFailed`; 409 `ConditionalRequestConflict` e `OperationAborted`; 403 `AccessDenied`, `InvalidAccessKeyId` e `SignatureDoesNotMatch`; 404 `NoSuchKey`, `NoSuchVersion` e `NoSuchBucket`; 405 `MethodNotAllowed`; 400 `InvalidArgument` e `BadDigest`; 500 `InternalError`; 503 `SlowDown`; 301 `PermanentRedirect` | `StorageError` com status, código e mensagem originais e o `ClientError` em `__cause__` |
| T-20 | formato no fio | escrita: `Content-Length`, sem `Transfer-Encoding`, `x-amz-checksum-sha256` igual ao SHA-256 em base64, `x-amz-content-sha256` igual ao SHA-256 hexadecimal, SigV4 com `if-none-match` entre os cabeçalhos assinados, `If-None-Match: *` só no condicional, dono esperado, host virtual regional; leitura: `versionId` na query e `x-amz-checksum-mode: ENABLED`; listagem: `prefix`, marcadores e `encoding-type=url` |
| T-21 | sem repetição: 500 `InternalError`, 503 `SlowDown`, 400 `RequestTimeout`, 400 `BadDigest` | um envio; `StorageError` |
| T-22 | redirecionamentos: 301 `PermanentRedirect` sem região, com `x-amz-bucket-region` e com `Region` no corpo; 302; 307 `TemporaryRedirect`; 400 `AuthorizationHeaderMalformed` com `Region`; 400 `IllegalLocationConstraintException` | um envio, nenhum `HeadBucket`, `StorageError` com status e código originais; a chamada seguinte da mesma instância vai ao host configurado |
| T-23 | recusas do guarda: chamada direta ao cliente; segundo driver no mesmo cliente; reenvio forçado por um handler de teste em `needs-retry.s3.PutObject` que devolve 0 só na primeira vez e `None` depois; URL trocada para outro host (`request-created.s3`); pedido não assinado (`choose-signer.s3` devolvendo `botocore.UNSIGNED`); `If-None-Match` removido do condicional ou acrescentado ao incondicional (`before-sign.s3`); dono esperado removido; método do driver chamado de dentro de um gancho; `payload_signing_enabled` trocado para `False` em `client.meta.config.s3` depois do construtor (carga `UNSIGNED-PAYLOAD`) | `TransportDefect`; o pedido recusado não chega ao respondedor (P-22, P-23) |
| T-24 | depois do envio, em cada método: `ReadTimeoutError`, `ConnectTimeoutError`, `EndpointConnectionError`, `SSLError`, `ProxyConnectionError`, `ConnectionClosedError`, `HTTPClientError` e `urllib3.exceptions.ProtocolError` cru | `ResponseLost` com a exceção em `__cause__` |
| T-25 | falha na leitura do corpo: `Content-Length` maior que o corpo; `x-amz-checksum-sha256` errado; fluxo que levanta `ProtocolError` ou `urllib3.exceptions.SSLError` | `ResponseLost` (`IncompleteReadError`, `FlexibleChecksumError`, `ResponseStreamingError` ou o erro cru do urllib3) |
| T-26 | antes do envio, por `before-sign.s3`: `ClientError` de `AssumeRole`; `EndpointConnectionError` do STS; `NoCredentialsError`; `CredentialRetrievalError`; `ParamValidationError` | a mesma exceção, sem tradução, com zero envios |
| T-27 | 200 malformado: listagem com XML truncado; `PutObject` com corpo `<Error><Code>InternalError</Code>…</Error>` | `StorageError(500, '500')` e `StorageError(500, 'InternalError')` |
| T-28 | 404 sem corpo no `get` | `StorageError(404, '404')`; `S3UnitStates.read` dá `Indeterminate` |
| T-29 | abaixo do botocore, com `urllib3.connectionpool.HTTPConnectionPool.urlopen` substituído por um registrador que levanta (§8.2, regra 1) | um `put_if_absent` chega ao registrador com `retries` igual a um `Retry` de `total` `False`, `redirect` `0` e `raise_on_redirect` `False`, e com `preload_content=False`; a exceção do registrador sai como `ResponseLost`; `urllib3.util.Retry(False).increment(method='PUT', url='/k', error=urllib3.exceptions.ProtocolError('x'))` relança o `ProtocolError` (REV-05) |
| T-30 | `S3TerminalReceipts(S3Transport(...)).create(V1)` com `base_prefix='runs/w1/'` | `CREATED` com exatamente quatro chamadas na ordem `list_object_versions`, `put_object`, `list_object_versions`, `get_object`, com os parâmetros exatos; os bytes enviados são o vetor V1 da G2 (504 bytes, SHA-256 `d2fd2384…`) |
| T-31 | `S3UnitStates` sobre o driver: `read` com 404 `NoSuchKey`; `write(S1)` | `None`; um `put_object` sem `IfNoneMatch` e um `get_object`, confirmados; os bytes enviados são o vetor S1 da CL-07 |
| T-32 | recomendados: `read` de recibo com chave listada fora do prefixo de base; `S3UnitStates.read` com 403; `create` pelo caminho do 412 | `Indeterminate`; `AccessDenied`; `ALREADY_PRESENT` |
| T-33 | outro cliente exclusivo de `new_s3_client` com `S3CallGuard(..., allowed_operations=frozenset({'GetBucketVersioning', 'GetBucketPolicy'}))` | um envio permitido por chamada; outra operação, outro host e segundo envio recusados com `TransportDefect`, sem envio; `S3Transport` continua com três operações |
| T-34 | `ListObjectVersions` 200 com XML bem formado e membro estruturalmente inválido, por exemplo `<MaxKeys>x</MaxKeys>`, por resposta canônica; os mesmos três tipos injetados antes do marcador (`before-sign.s3`) | `ResponseLost` com a exceção em `__cause__`; antes do marcador, a exceção propaga sem tradução |
| T-35 | `ClientError` da operação com status `bool`, `Code` ou `Message` não textual e `Error` fora de dicionário; criar uma exceção válida e alterar seu `response` antes da injeção quando o construtor/Stubber não representar a forma ilegível | `TransportDefect` com o `ClientError` em `__cause__`; usar a técnica de `Stubber` ou a injeção de exceção no `before-send` já autorizadas no §8.2 |

O rascunho de referência deste contrato (`draft-cl11/probes3/draft_driver.py`, só evidência, não código do repositório) reproduz T-01 a T-03, T-09, T-10, T-14, T-15, T-17, T-20 a T-28, T-30 e T-31 em Python 3.12.13 e 3.15.0 (P-06 a P-11, P-22, P-23), e a revisão repetiu essas sondas sobre `30235dd` com os mesmos resultados e prototipou T-06, T-07 e T-29 (REV-02, REV-03, REV-05); o Kiro implementa contra o contrato, não contra o rascunho.

### 8.4 Comando e contagem

O comando da suíte não muda; o venv precisa do extra (§2.3). A suíte passa em 3.12 e 3.15, editável e instalada fora da raiz, com 0 falhas e 0 skips, e todos os testes do SHA de publicação continuam descobertos (634 em `30235dd`, REV-01; o integrador registra o número do SHA de publicação).

## 9. Conformidade hospedada (KI-08)

### 9.1 Local e arquivos

O runner fica em `hosted/s3_conformance/`, na raiz do repositório: fora de `tests/`, portanto fora de `unittest discover -s tests`, e fora do pacote instalado, porque `packages.find` só olha `src`. Ele roda da worktree do Kiro, com o venv da frente e o extra `aws`, por `python -P -m hosted.s3_conformance`, com `PYTHONPATH` igual à raiz da worktree (§9.2). A lista exata de arquivos está no §13.

### 9.2 Linha de comando

```sh
# plano: nenhuma chamada AWS; imprime cenários, chaves físicas e chamadas previstas
PYTHONPATH=<worktree> <worktree>/.venv/bin/python -P -m hosted.s3_conformance plan \
  --window ki08-20261024-01 --base-prefix runs/ki08-20261024-01/

# execução: só dentro da janela autorizada (§11)
PYTHONPATH=<worktree> <worktree>/.venv/bin/python -P -m hosted.s3_conformance run \
  --profile distroless-v2-pipeline \
  --account 712107929769 \
  --region us-east-1 \
  --session-name kiro-ki08 \
  --bucket 712107929769-distroless-v2-conformance-dev \
  --unversioned-bucket 712107929769-distroless-v2-conformance-unversioned-dev \
  --window ki08-20261024-01 \
  --base-prefix runs/ki08-20261024-01/ \
  --foundation-applied-at 2026-10-24T13:05:00Z \
  --out /Users/USER/Developer/distroless-v2-worktrees/_out/kiro/ki08-20261024-01 \
  --confirm-window ki08-20261024-01
```

`<worktree>` é o caminho absoluto da worktree do Kiro (acordo §3). O `-P` impede que o diretório corrente entre no `sys.path` (Python 3.11 ou mais novo, W-04), e o `PYTHONPATH` aponta para a raiz da worktree, de onde vem o pacote `hosted`: nenhum comando depende de `cd`, e um `hosted/` no diretório corrente não sombreia o runner (REV-06).

Opções: `--only H-01,H-02,...` (subconjunto); `--keep-objects` (pula a limpeza, só a pedido do owner); `--with-tls-probe` (H-17, só com autorização explícita).

Validação antes de qualquer chamada AWS (saída 2, uso inválido):

- `--profile` obrigatório, não vazio e diferente de `default`: o perfil nomeado do job que carrega a web identity da role única (CL-09 §4.4; CL-10 §5.3, ilustrativo). Nenhum perfil `source_profile` com IAM local;
- nenhuma variável de ambiente `AWS_ENDPOINT_URL` ou `AWS_ENDPOINT_URL_*`, `AWS_USE_FIPS_ENDPOINT` ou `AWS_USE_DUALSTACK_ENDPOINT` definida: o runner as recusa, em vez de confiar que cada cliente as ignora (REV-04);
- `--account` igual a `712107929769` e `--region` igual a `us-east-1`: o runner só conhece o par DEV (D-A2);
- `--session-name` repete o nome de sessão do perfil e casa `^kiro-ki08(?:-[a-z0-9]+)*$` (agente e tarefa, D-A7). É convenção de rastreio do runner: a trust da role única não impõe nome de sessão (CL-10 §4.6, T-R5). Se o nome passa a ter outro prefixo quando o job não for do Kiro, é decisão da tarefa do runner (KI-08), sem redesenho aqui;
- `--window` casa `^[a-z0-9][a-z0-9-]{2,38}[a-z0-9]$`, e `--confirm-window` repete o mesmo valor: é o opt-in explícito;
- `--base-prefix` igual a `runs/<window>/`;
- `--bucket` e `--unversioned-bucket` iguais aos nomes de D-A4; qualquer outro, em especial o bucket de registros e o de estado do Terraform, é recusado;
- `--foundation-applied-at` é um instante UTC (`AAAA-MM-DDTHH:MM:SSZ`), o fim do apply que ligou o versionamento, copiado da autorização (§11.2, item 1); o runner o confere no preflight (§9.3, passo 8);
- `--out` ainda não existe e não fica dentro de nenhuma worktree Git (nenhum ancestral contém `.git`); por convenção, `/Users/USER/Developer/distroless-v2-worktrees/_out/kiro/<janela>/` (acordo §3);
- a worktree está limpa (`git status --porcelain` vazio); o SHA (`git rev-parse HEAD`) vai para o relatório.

### 9.3 Preflight (GO ou NO_GO, saída 3)

Antes de qualquer escrita, nesta ordem, sem repetição. A prova T-3 da CL-10 §5.5 (recusa de IAM local) é do owner, fora do runner (§11.1, etapa 10).

1. O runner segue a sequência completa da CL-09 §4.4: cria primeiro `botocore.session.Session()`, fixa nela região `us-east-1`, STS regional, endpoints configurados ignorados, FIPS/dual-stack desligados, uma tentativa e o default `Config` de 10 s/30 s, e só depois cria `boto3.session.Session(botocore_session=<essa sessão>, profile_name=<perfil>)`. Tudo ocorre antes de criar qualquer cliente ou resolver credenciais, para alcançar também a `AssumeRole` interna. O perfil explícito remove as credenciais do ambiente da cadeia (P-18); nenhuma configuração externa é editada. A conferência observa endpoint e configuração efetivos, conforme a nuance de `meta.config` descrita na CL-09 §4.4 (V-20).
2. `sts.get_caller_identity()`, com um cliente STS da mesma sessão criado com `Config(region_name='us-east-1', retries={'mode': 'standard', 'total_max_attempts': 1}, connect_timeout=10, read_timeout=30, ignore_configured_endpoint_urls=True, use_fips_endpoint=False, use_dualstack_endpoint=False)`, e só depois de conferir `sts.meta.endpoint_url == 'https://sts.us-east-1.amazonaws.com'`. Sem isso, `AWS_ENDPOINT_URL_STS` ou `AWS_ENDPOINT_URL` mandariam a conferência de identidade para outro endpoint, e `AWS_USE_FIPS_ENDPOINT` mudaria o host (REV-04). `Account` precisa ser `123456789012` e `Arn`, exatamente `arn:aws:sts::123456789012:assumed-role/factory-distroless-pipeline-role/<session-name>` (IAM-06). Senão, NO_GO sem nenhuma chamada ao S3.
3. Um cliente **observador**, `new_s3_client(session, 'us-east-1')`, sem driver, para as operações que o driver não oferece, usado só depois de conferir `observer.meta.endpoint_url == 'https://s3.us-east-1.amazonaws.com'` (alinhamento C); senão, NO_GO sem chamada ao S3. O observador não tem a garantia de um envio, nunca sustenta uma hipótese sobre o driver, só toca `runs/<janela>/`, fora das leituras de bucket, e manda `ExpectedBucketOwner='712107929769'` em toda chamada: `HeadBucket`, `GetBucketVersioning`, `GetBucketPolicy`, `ListObjectVersions`, `DeleteObject`, `PutObject` e `GetObject` aceitam o parâmetro (REV-04).
4. `head_bucket(Bucket, ExpectedBucketOwner='712107929769')` nos dois buckets: 200, com `x-amz-bucket-region: us-east-1` (S3-11).
5. `get_bucket_versioning` nos dois buckets: `Status` igual a `Enabled` no versionado; nenhum `Status` no não versionado, que nunca pode ser ligado (SRV-03).
6. `list_object_versions(Prefix='runs/<janela>/', MaxKeys=1)` nos dois buckets: nada listado. Uma janela reaproveitada é NO_GO; os marcadores criados pelo ciclo de vida não podem se misturar a outra execução (SRV-10).
7. `get_bucket_policy` dos dois buckets (`s3:GetBucketPolicy` é uma leitura; a proibição da CL-10 é de **escrita** de configuração de bucket): o SHA-256 do texto vai para o relatório. É registro, não bloqueia.
8. O relógio do sistema, no preflight, marca pelo menos 15 minutos depois de `--foundation-applied-at`; senão, NO_GO. Depois de ligar o versionamento, a AWS recomenda esperar 15 minutos antes de escrever, e um GET pode responder 404 `NoSuchKey` nesse intervalo (SRV-01, S3-06).

### 9.4 O que escreve e onde

- Só nos dois buckets de conformidade, região us-east-1, e só sob `runs/<janela>/`.
- Escritas do driver: `PutObject` condicional e sem condição de registros sintéticos, feitos com os vetores da G2 §8.1 item 2 e da CL-07 A.3 e com o produtor sintético dos testes (`factory/v2`, 101, 10), nunca o produtor real da V2 (D-A3), para que nenhum registro hospedado se passe por release. Nenhum dado real. Fora dos cenários que citam um vetor pelo nome (H-02, H-14), o runner deriva os registros dos vetores trocando unidade, artefato ou `op_id`, para que cada cenário tenha chaves próprias.
- Escritas do observador: `DeleteObject` (marcadores dos cenários), `DeleteObject` com `VersionId` registrado (limpeza no bucket versionado), `DeleteObject` com `If-Match` igual ao ETag registrado (limpeza no bucket nunca versionado; [API](https://docs.aws.amazon.com/AmazonS3/latest/API/API_DeleteObject.html), [exclusões condicionais](https://docs.aws.amazon.com/AmazonS3/latest/userguide/conditional-deletes.html)) e `PutObject` condicional na intercalação do H-04. O §9.8 define o registro, a releitura e os limites dessas exclusões.
- Tentativas que devem ser recusadas: H-06 (escrita sem condição em recibos e evidências, no próprio prefixo da janela), H-11 na contraprova de escrita (um `put_if_absent` fora de `runs/`, negado pela política e sem gravar nada), H-13 (leitura com dono esperado errado) e H-16 (leitura em us-east-2). A leitura do H-11 fora de `runs/` não é uma tentativa recusada: com `s3:ListBucket` no bucket inteiro, uma chave ausente responde 404, que o cenário registra como ausência observada, não como negação.
- A escrita do H-11 fora de `runs/` (contraprova) não grava nada quando negada; um 200 ali seria achado. É a única escrita da conformidade fora de `runs/<janela>/` e, por ser negada, não cria objeto.
- Cada `S3Transport` do runner tem o próprio cliente, criado por `new_s3_client` a partir da mesma sessão: o do bucket versionado, o do não versionado, o do H-11 (`base_prefix=''`), o do H-13 (dono errado) e o do H-16 (us-east-2); o observador tem outro. Um cliente compartilhado faria o guarda recusar os envios do outro driver (§4.2; P-06, B21).
- O número de envios de cada passo vem de um handler passivo de contagem no cliente do driver (§4.2), nunca do observador.
- Cada cenário usa chaves próprias, com unidade ou artefato e `op_id` distintos, listadas pelo `plan`. O runner nunca repete uma etapa: o resultado que não conclui é `INCONCLUSIVO`, nunca tentado de novo dentro da janela.

### 9.5 Permissões que o KI-08 exige (a CL-10 é a fonte)

A CL-10 é a autoridade única para ações, recursos e trust, inclusive as classes de produção, de teste S3 e de teste ECR da role única. Divergência desta lista é achado antes da janela, não autorização de ampliar IAM pela CL-11. As seções da CL-10 citadas aqui (§4.6 trust, §4.7 a §4.9 permissões, §5.3 perfis, §4.10 read-back) seguem a redação de 2026-11-04; se a numeração mudar, vale o conteúdo.

| Role | Recurso | Ações |
| --- | --- | --- |
| `factory-distroless-pipeline-role` (classe de teste S3, CL-10 §4.8) | os dois buckets de conformidade (ARN do bucket) | `s3:ListBucket` (sem condição de prefixo), `s3:ListBucketVersions`, `s3:GetBucketVersioning`; `s3:GetBucketPolicy` opcional |
| `factory-distroless-pipeline-role` (classe de teste S3) | `<bucket>/runs/*` | `s3:PutObject`, `s3:GetObject`, `s3:GetObjectVersion`, `s3:DeleteObject`, `s3:DeleteObjectVersion` |
| `factory-distroless-pipeline-role` (classe de teste S3) | qualquer outro recurso S3 fora das classes de produção e de teste, inclusive objetos dos buckets de conformidade fora de `runs/` | nenhuma ação de objeto (`s3:GetObject`, `s3:PutObject`, `s3:DeleteObject`): disso depende o H-11, onde uma escrita fora de `runs/` é negada com 403 e não grava nada. O `s3:ListBucket` da primeira linha é do bucket inteiro, sem condição de prefixo, então uma leitura de chave ausente fora de `runs/` responde 404 (ausência observada), não 403 (GetObject/HeadObject: 404 com `s3:ListBucket`, 403 sem ele); por isso o H-11 não trata esse 404 como negação de leitura. Permissões ECR da CL-10 §4.8 pertencem ao KI-10, fora do KI-08; sem condição `aws:RequestedRegion` (CL-10 §4.8), e por isso o H-16 espera o erro de região do S3, não um 403 |
| `factory-distroless-pipeline-role` (fora do KI-08; requisito da CL-10 e da CL-09) | bucket de registros | `s3:ListBucket` sem condição de prefixo, para que a chave ausente responda 404 e não 403 (GET-04, S3-03); `s3:ListBucketVersions`; `s3:GetObject` e `s3:GetObjectVersion` em `v2/*`, os dois ambientes, porque a admissão do `ExecutePromotion` lê as chaves de DEV e de HOM (`usecases.py:402-405`) e, no DEV, um bucket só serve os dois prefixos; `s3:PutObject` somente nos cinco espaços DEV da classe P-3 da CL-10 §4.7 (`v2/DEV/receipts/*`, `v2/DEV/evidence/*`, `v2/DEV/state/*`, `v2/DEV/releases/*` e `v2/DEV/approvals/*`); `s3:GetBucketVersioning` e `s3:GetBucketPolicy` no bucket para os gates. A role é externa/manual, com uma única policy inline; a CO-06 não a cria por Terraform. A matriz definitiva é CL-10 §4.9; esta linha não autoriza PUT em HOM |

### 9.6 Cenários mínimos

`[N]` e `[P]` dizem o que ainda não foi observado; o cenário registra o observado. Resultados possíveis: `PASS`, `FAIL`, `OBSERVADO` (registro sem expectativa binária), `INCONCLUSIVO` (5xx, throttling ou resposta perdida impediram a observação), `NAO_EXECUTADO`.

| # | Cenário | Esperado | Hipóteses |
| --- | --- | --- | --- |
| H-01 | **Primeiro.** Uma escrita de estado e `list_versions` da chave, sem `max_keys` | página final com os dois marcadores `None`. O observador registra se o S3 omitiu os elementos `Next*` [P] ou os enviou vazios (normalizados pelo §5.4) | LST-05, DSG-03 |
| H-02 | `S3TerminalReceipts.create(V1)` no bucket versionado; `read`; `create` de novo; `history` | `CREATED`; o mesmo recibo; `ALREADY_PRESENT` sem nenhum `put_if_absent` (um proxy contador prova); `(V1,)`. A leitura por versão prova que o `VersionId` da resposta é o pedido | KI-03 #1, PUT-04, GET-06 |
| H-03 | `put_if_absent` do driver na chave do H-02, com outros bytes | `StorageError(412, 'PreconditionFailed')`; o observador lista uma versão só, a original | KI-03 #1 |
| H-04 | `create` com intercalação controlada: um proxy de teste faz um `PutObject` condicional do observador logo antes de repassar o `put_if_absent` do adapter; com os mesmos bytes e, noutra chave, com outros | `ALREADY_PRESENT` (412 seguido de comparação) e `RecordConflict`; exatamente um `put_if_absent` do adapter por chamada | G2 §8.1 item 5, passo 4 |
| H-05 | PUT condicional sobre marcador corrente: `put_if_absent` (V1); `DeleteObject` do observador (marcador); `put_if_absent` de outros bytes. Depois, `read` do adapter na chave; e `create` do adapter numa chave nova cujo histórico é só versão e marcador | 200 com um `versionId` novo [V na documentação, PUT-04]; a listagem mostra versão nova, marcador e V1; `read` dá `RecordIntegrityError`; `create` dá `RecordIntegrityError` sem nenhum `put_if_absent` | KI-03 #2, KI-04 §3 |
| H-06 | `put` sem condição do driver numa chave de recibo e numa de evidência; controle: `put` numa chave de estado | os dois primeiros, `StorageError(403, 'AccessDenied')`, e o observador não lista nada nessas chaves; o controle devolve um `versionId`. Registra a mensagem do 403 [N: "explicit deny in a resource-based policy"] | D-A6, SRV-02, S3-01, S3-02 |
| H-07 | paginação com `max_keys=1`: três recibos e `history` do adapter; percurso do transporte página a página; uma chave de estado com duas versões e um marcador | `history` com os três recibos; páginas truncadas com os dois marcadores não vazios; página final sem nenhum; versões de uma mesma chave em páginas diferentes. Registra número de páginas e duração | LST-02, LST-05, B-CL06-1 |
| H-08 | leitura corrente de marcador: `S3UnitStates.write`, `DeleteObject` do observador, `get` do driver e `S3UnitStates.read` | `StorageError(404, <código>)`; código `NoSuchKey` [P] ou `'404'` sem corpo (amostra da documentação, P-19); `read` dá `None` com `NoSuchKey` e `Indeterminate` com `'404'`. O observador registra `x-amz-delete-marker` | GET-02, CL-07 A.4 |
| H-09 | `get_version` do driver com o `versionId` de um marcador | `StorageError(405, <código>)`; `MethodNotAllowed` [P] | GET-03, KI-03 #4 |
| H-10 | bucket não versionado: (a) `put` do driver numa chave de estado (a política recusaria o `put` sem condição em recibos e evidências); (b) `create` do adapter; (c) duas chaves listadas com `max_keys=1`; (d) `S3UnitStates.write` | (a) `VersionId` registrado, `None` esperado [P]; (b) `RecordIntegrityError` com `write_accepted=True`; (c) página 1 com `NextVersionIdMarker` igual a `'null'` e continuação até a página 2 [P]; (d) confirmado | PUT-03, LST-04, KI-03 #5 |
| H-11 | fora de `runs/` com a role real: um driver com `base_prefix=''` no bucket versionado. (1) `S3UnitStates.read` de uma chave que esta execução nunca gravou; (2) contraprova de escrita: um `put_if_absent` do driver fora de `runs/`; (3) `list_versions` fora de `runs/`. Registra o status e o código de cada chamada | **Separa ausência observada de negação de acesso demonstrada, e nunca lê a primeira como a segunda.** (1) com `s3:ListBucket` no bucket inteiro (TS-1, CL-10 §4.8), a leitura de uma chave ausente é 404 e o adapter devolve `None`: **ausência observada**, não prova de negação de leitura. Um objeto preexistente fora de `runs/` daria 403 (`AccessDenied`), a **negação de leitura demonstrada**; como a TS-1 não concede criá-lo e a execução não o cria, a garantia de negação de leitura fica **não demonstrada**, com o motivo, salvo quando a própria leitura encontra 403 numa chave presente. (2) a escrita fora de `runs/` é recusada pela política (sem `s3:PutObject` ali) com 403 `AccessDenied` e não grava nada: **negação de escrita demonstrada** sem objeto preexistente. Um sucesso aqui é achado (FAIL). (3) `list_versions` fora de `runs/`: 200, normalmente vazio, porque a CL-10 concede `s3:ListBucketVersions` no bucket inteiro. Mecanismo: a documentação oficial do S3 ([GetObject](https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetObject.html), [HeadObject](https://docs.aws.amazon.com/AmazonS3/latest/API/API_HeadObject.html)) devolve 404 com `s3:ListBucket` e 403 sem ele, para não revelar a existência. Não cobre: a negação de leitura por um principal sem `s3:ListBucket` (outra role), e a prova de negação de leitura para a role atual, que exigiria um objeto preexistente fora de `runs/`. Nenhum 403 é fabricado, `ListBucket` não é removido e nenhuma política é enfraquecida | GET-04, KI-03 #3 |
| H-12 | chave ausente com a role exata: `S3UnitStates.read` de um estado nunca gravado sob `runs/<janela>/` | `None` (404 `NoSuchKey` com `s3:ListBucket`). Um 403 aqui é `FAIL` e material para a CL-10: a primeira execução DEV falharia com `AccessDenied` | GET-04, S3-03, S3-04 |
| H-13 | dono esperado errado: driver com `expected_owner='000000000000'`; `S3UnitStates.read` | `StorageError(403, 'AccessDenied')`; `AccessDenied` | SRV-07 |
| H-14 | leitura depois da escrita: `S3UnitStates.write(S1)`, `read`, `write(S2)`, `read` | S1 e depois S2; o observador lista duas versões na chave | CL-07 A.5, SRV-01 |
| H-15 | soma de verificação: uma escrita do driver (com `ChecksumSHA256`) e um `get` | o `get` conclui; o observador vê `x-amz-checksum-sha256` igual ao SHA-256 em base64 [P]. Sem o cabeçalho, `OBSERVADO`: a validação na leitura não está ativa | CKS-03, CKS-05, CKS-07 |
| H-16 | região errada: um driver em us-east-2 (cliente de `new_s3_client(session, 'us-east-2')`) lê uma chave sob `runs/<janela>/` | exatamente um envio e `StorageError` com 301 `PermanentRedirect` [P] ou 400 `AuthorizationHeaderMalformed` [P]. A CL-10 não restringe `aws:RequestedRegion` (§9.5): um 403 é `FAIL`, achado para a CL-10. Um `TransportDefect` de segundo envio é `FAIL`, achado para a CO-06 | RTY-06, RTY-11, D-A9 |
| H-17 | **Opcional, só com autorização explícita (OD-4).** Uma leitura assinada por HTTP em claro | 403 pelo Deny de TLS. Sem autorização, `NAO_EXECUTADO`, e o Deny fica provado só pela leitura da política (KI-09) | SRV-06 |

Fica para uma janela posterior, fora do KI-08: **H-L1**, o Deny de exclusão em `v2/*` no bucket de registros, por um `DeleteObject` numa chave só de sonda (`v2/DEV/state/__deny-probe__.json`), que deve voltar 403. A role única não tem `s3:DeleteObject` nesse bucket (CL-10 §4.7 e §4.9), então um 403 dela não distingue o Deny da política da simples falta de permissão. Por isso a sonda é do owner, com o próprio perfil e permissão de exclusão previamente conferida. Só um 403 atribuível ao Deny específico da política do bucket comprova esse efeito; se outras restrições impedirem distinguir a origem da recusa, registrar `NOT_PROVEN`, sem afirmar prova do Deny por um 403 isolado. O Kiro confere por leitura que nada mudou. Se o Deny faltar, a sonda cria um marcador no bucket de registros; por isso exige autorização própria (OD-7).

### 9.7 Classificação das hipóteses

O relatório classifica cada hipótese como `CONFIRMADA_HOSPEDADA`, `DIVERGENTE` ou `NAO_EXERCITADA`, com o cenário que a decide:

- as premissas 1 a 5 do KI-03 (`modelo-referencia-s3-premissas.md`, resumo dos vereditos) e, por analogia com `ListObjectVersions` (H-07), a 7, que trata do `ListObjectsV2`; a 6 (metadados) não se aplica, porque o driver não grava metadados; a 8 (lease) e a 9 (ECR) ficam fora do S3;
- as linhas da tabela de origem do KI-04 (§5 do mesmo documento);
- os itens de DSG-03 e os fatos marcados [P] ou [N] neste contrato.

### 9.8 Limpeza

Ao fim da execução, inclusive após falha, o observador tenta limpar em `finally`; encerramento forçado ou `SIGKILL` pode impedir essa etapa. O registro de criações contém somente escritas enviadas por esta execução cuja resposta de sucesso prove a criação. A listagem de `runs/<janela>/` nos dois buckets serve para conferir e relatar o que resta; nunca acrescenta itens ao registro nem prova propriedade.

**Bucket versionado.** Para cada `PutObject` próprio, o registro guarda o `VersionId` da resposta. Para cada `DeleteObject` próprio sem `VersionId` que crie marcador, guarda o `VersionId` da resposta que confirma `DeleteMarker`. A limpeza apaga cada versão ou marcador registrado pelo seu `VersionId`, sempre com `ExpectedBucketOwner` e depois de conferir que a chave pertence ao prefixo da janela. Uma versão `null` não é atribuída à execução e é preservada.

**Bucket nunca versionado.** Como objetos podem ser substituídos e seus `VersionId` não identificam uma criação, o registro guarda, por chave, o ETag da resposta da última escrita própria bem-sucedida. O conteúdo de cada escrita própria leva um token aleatório desta execução, de ao menos 128 bits, em campo de registro derivado que já varia (§9.4). A exclusão usa `DeleteObject` com `If-Match` exatamente igual ao ETag registrado; o S3 avalia a condição na exclusão. Um `412` ou `409` preserva o objeto, sem nova tentativa.

O ETag é o identificador condicional do conteúdo observado, não do escritor; é tratado como valor opaco, sem pressupor que seja MD5 ou checksum do corpo. O token diferencia os conteúdos produzidos por execuções, mas não autentica quem escreveu: uma cópia byte a byte feita por outro principal é indistinguível pelo ETag e não pode ser atribuída a um escritor por este mecanismo. Se essa cópia tiver a mesma chave e ETag registrados, a limpeza não consegue distingui-la da representação registrada. Portanto, o contrato não afirma que ETag ou token provem a identidade do principal que criou o objeto nem que este mecanismo evite toda exclusão de uma cópia idêntica de outro escritor. A releitura confirma o estado somente no instante observado; não exclui uma escrita posterior.

Resposta perdida, timeout, erro de conexão ou `5xx`/throttling numa escrita, assim como uma resposta de sucesso sem o `VersionId` necessário no bucket versionado ou sem ETag no nunca versionado, deixam a criação indeterminada. Ela vira possível sobra, identificada no relatório pelo cenário e passo quando conhecidos; a listagem não a atribui. Uma resposta perdida de exclusão própria é decidida pela releitura: ausência confirma o estado ausente naquele instante; presença ou releitura inconclusiva deixa a limpeza incompleta. Qualquer versão, marcador ou objeto sob o prefixo cuja identidade observável não corresponda ao registro é preservado e relatado como de origem não comprovada. No bucket nunca versionado, a comparação é por chave e ETag; a cópia byte a byte indistinguível descrita acima não pode ser classificada separadamente por este mecanismo.

A limpeza só resulta em `PASS` quando cada criação registrada foi apagada e relida como ausente, nenhuma escrita ficou indeterminada e nada resta sob o prefixo da janela. Item de origem não comprovada, possível sobra, exclusão própria ainda presente ou releitura inconclusiva tornam a limpeza incompleta e dão saída 4, que mantém a precedência do §9.9. O relatório distingue o que apagou, o que preservou e as possíveis sobras, sem registrar ETags nem ampliar a lista de cabeçalhos permitidos do §9.9.

O prefixo, o prefixo vazio no preflight, a `concurrency`, a recusa de reexecução e `ExpectedBucketOwner` continuam úteis nos seus alcances, mas nenhum deles prova propriedade. Com `--keep-objects`, a limpeza é pulada, e o ciclo de vida de 1 dia remove o resto em cerca de um a dois dias, com o arredondamento para a meia-noite UTC (SRV-10). Falha de limpeza é saída 4.

### 9.9 Relatório

Em `--out`: `report.json` (`schema_version` 1) e `report.md` (resumo legível). O SHA-256 de `report.json` vai para o relatório de entrega (acordo §10). O `report.json` tem:

- `contract: "CL-11"`, `window`, `started_at` e `finished_at` em UTC;
- `runner`: SHA do Git, árvore limpa, linha de comando, versões do Python, boto3, botocore e urllib3, e o endpoint STS conferido;
- `identity`: `account` e `arn` (o ARN não é segredo; M2-11);
- `region`, `buckets` (nome, versionamento, região, SHA-256 da política ou `null`) e `base_prefix`;
- `preflight`: resultado e cada verificação com esperado, observado e resultado;
- `scenarios[]`: `id`, `hypotheses`, `expected`, `result`, `notes` e `steps[]`. Cada passo tem chamada, chave física, status, código, mensagem, os cabeçalhos da lista permitida (`x-amz-version-id`, `x-amz-delete-marker`, `x-amz-checksum-sha256`, `x-amz-server-side-encryption`, `x-amz-bucket-region`, `content-length`), o resultado do adapter quando houver, o número de envios do driver e `duration_ms`;
- `pagination`: páginas e duração de cada enumeração (insumo do B-CL06-1);
- `hypotheses[]` (§9.7), `unverified[]` (§10) e `cleanup`. Este último separa, por bucket, criações registradas apagadas, itens preservados por origem não comprovada, possíveis sobras, exclusões que falharam e erros de releitura; cada item traz o motivo e, para possível sobra, o cenário e passo quando conhecidos. A releitura e a listagem não são registradas como prova de quem escreveu. Chaves e demais dados seguem a sanitização vigente; ETags não são incluídos nem passam a ser cabeçalho permitido. O conteúdo exato do relatório não muda `schema_version` 1.

**Sanitização:** nunca `x-amz-request-id`, `x-amz-id-2`, `RequestId`, `HostId`, `Authorization`, `x-amz-security-token`, URL assinada, credencial ou conteúdo de perfil. O resumo saneado que entra no repositório (§13) segue a regra de fixtures do acordo §8.

**Saídas:** 0, H-01 a H-16 com `PASS` ou `OBSERVADO`; 1, algum `FAIL`; 2, uso inválido; 3, NO_GO; 4, limpeza falhou; 5, nenhum `FAIL`, mas algum de H-01 a H-16 `INCONCLUSIVO` ou `NAO_EXECUTADO`. As saídas 2 e 3 acontecem antes de qualquer escrita; depois dela, a 4 tem precedência sobre a 1, e a 1 sobre a 5.

### 9.10 Autoteste offline do runner

`tests/unit/hosted/test_s3_conformance_offline.py` (Kiro), na suíte normal, com as regras do §8.2 e o `Stubber` nos clientes STS, observador e do driver:

- cada recusa da validação do §9.2, com zero chamadas AWS, inclusive cada variável `AWS_ENDPOINT_URL*`, `AWS_USE_FIPS_ENDPOINT` e `AWS_USE_DUALSTACK_ENDPOINT`;
- a sessão segue a receita completa da CL-09 §4.4 antes de qualquer cliente ou credencial: variáveis e default `Config` conferidos na sessão botocore; a `AssumeRole` interna usa endpoint STS regional, uma tentativa e 10/30 s, com envio interceptado, inclusive sob perfil/ambiente hostis (como a V-20 da CL-09);
- NO_GO, com zero chamadas ao S3, quando o endpoint do cliente STS não é `https://sts.us-east-1.amazonaws.com`;
- NO_GO com conta errada, role errada e sessão errada, com zero chamadas ao S3;
- NO_GO com versionamento errado e com janela reaproveitada;
- todas as chaves físicas e prefixos de todas as chamadas planejadas sob `runs/<janela>/`, salvo as leituras de bucket e as leituras recusadas que o §9.4 lista;
- a limpeza não apaga item fora de `runs/<janela>/` nem item cuja identidade observável não corresponda ao registro de criações: no bucket versionado, verifica versão e marcador pelo `VersionId` registrado e preserva a versão `null`; no nunca versionado, só exclui com `If-Match` do ETag da última escrita própria registrada e o token de execução no conteúdo. A guarda recusa exclusão de limpeza sem `VersionId` registrado ou sem o ETag registrado, inclusive `If-Match: *`; as exclusões dos cenários permanecem conforme §9.4. Um `412`/`409` preserva o objeto. Verifica respostas de escrita perdidas ou sem identificador como possíveis sobras, sem atribuição por listagem, e confirma a ausência após cada exclusão; uma resposta perdida de exclusão é decidida pela releitura. Origem não comprovada e limpeza incompleta resultam em saída 4; `PASS` exige prefixo vazio, sem indeterminação. Toda chamada do observador leva `ExpectedBucketOwner`. O teste não trata ETag como identidade do escritor nem prova que uma cópia byte a byte com a mesma chave e ETag veio desta execução; também não cobre estado posterior à releitura, `SIGKILL` ou cancelamento forçado.
- cada `S3Transport` tem o próprio cliente, e nenhum cliente de driver é usado pelo observador;
- o relatório não contém nenhum campo proibido pela sanitização.

### 9.11 Lista adversarial do Kiro

Além do mínimo, a critério do Kiro e dentro da mesma autorização: 409 `ConditionalRequestConflict` por exclusão concorrente com PUT condicional; `If-None-Match` diferente de `*` pelo observador; `CopyObject` e multipart no prefixo de recibos (S3-01: 403 ou 501); versão apagada permanentemente e lida de volta (`NoSuchVersion`, GET-05); `MaxKeys` acima de 1000 pelo observador; tempo de propagação da política. Nunca carga, throttling induzido, interrupção de rede nem recurso fora do §9.4.

## 10. O que continua não verificado

| # | Item | Por que não | Cobertura offline | Como o relatório registra |
| --- | --- | --- | --- | --- |
| U-01 | Throttling (503 `SlowDown`) sob carga real | não se induz carga | T-17, T-21 | `NAO_EXERCITADO`; fallback `Indeterminate` |
| U-02 | Resposta perdida depois de escrita aplicada | não se manipula a rede | T-24 | `NAO_EXERCITADO`; o caso de uso relê (A2-09) |
| U-03 | Corridas de 409 | concorrência real, opcional (§9.11) | T-17 | classificado se o Kiro exercitar; senão, `NAO_EXERCITADO` |
| U-04 | Se uma escrita com 5xx foi aplicada | não observável | — | permanente; `Indeterminate` |
| U-05 | Erros sem corpo XML no S3 real (código `'404'`) | depende do serviço | T-28 | `OBSERVADO` no H-08 |
| U-06 | `IsTruncated` corrompido sem marcadores | limite do botocore (§5.4) | — | risco residual declarado |
| U-07 | `ListBucket` com condição de prefixo e o 404 (S3-04) | depende da CL-10 | — | o H-12 registra com a política real |
| U-08 | Propagação da política e do IAM depois do apply | não documentada (IAM-07) | — | a janela começa 15 min depois do apply; a prova da trust segue a CL-10 §5.5, que admite repeti-la uma vez, alguns minutos depois, antes de declarar defeito; no runner, um 403 inesperado não é repetido, e o Kiro abre outra janela |
| U-09 | `Expect: 100-continue` e somas de verificação com escrita condicional | não documentado (CKS-07) | T-20 | H-02, H-03 e H-15 no formato real |

Cada linha de `unverified[]` tem `id`, `item`, `reason`, `offline_coverage`, `adapter_fallback` e `status`. Nada não observado é declarado coberto.

## 11. Autorizações por etapa

### 11.1 Quem faz o quê, com qual identidade

| Etapa | Quem | Identidade | AWS | O que autoriza |
| --- | --- | --- | --- | --- |
| 1. Publicar a CL-11 e os arquivos centrais (§13.1) num SHA-base completo | Conductor (coordenação) | nenhuma | nenhuma | delegação do owner no acordo §1/§13 |
| 2. Driver e testes offline (CO-06, transporte) | Kiro | nenhuma credencial; testes com as chaves de exemplo | nenhuma | a tarefa CO-06, depois de OD-1 |
| 3. Revisão independente do driver, parte da revisão da CO-06 (antes do gate) | Codex | nenhuma | nenhuma | a tarefa KI-09 (decisão E) |
| 4. Gate único da CO-06 (§14.1), após revisão independente do Terraform pelo Codex e do driver pelo Codex | Kiro Crew | nenhuma | nenhuma | sem autoaprovação do driver |
| 5. Runner e autoteste offline (KI-08), a partir do SHA que integra a CO-06 | Kiro | nenhuma | nenhuma | a tarefa KI-08 |
| 6. Revisão independente do runner pelo Codex e integração no SHA usado na janela pelo Kiro Crew | Codex (revisão) e Kiro Crew (integração) | nenhuma | nenhuma | runner implementado pelo Kiro |
| 7. Apply da fundação (CL-10) | owner | o próprio perfil nomeado | escrita | decisão do owner na CL-10 |
| 8. Read-back pós-apply (KI-09) | owner coleta; Codex confere o relatório independentemente, sem credencial | identidade do owner | leitura | janela de leitura da CL-10; sem autoaprovação da infraestrutura |
| 9. Workflow `workflow_dispatch` da conformidade S3 (um workflow por conformidade) | Kiro propõe; owner integra | nenhuma | nenhuma | decisão do owner de 2026-11-04; sem redesenho do runner |
| 10. Prova de trust | — | sem objeto: a trust é lida pelo owner no read-back da CL-10 §4.10; T-3 é do owner (CL-10 §5.5) | nenhuma | — |
| 11. Janela do KI-08: `plan` e depois `run` | job do workflow da conformidade, disparado por `workflow_dispatch` | web identity da role única `factory-distroless-pipeline-role`, sessão de rastreio do runner | escritas e leituras do §9.4 | o texto do §11.2, assinado para a janela |
| 12. Relatório, resumo saneado e aceite (§14.2) | Kiro, Codex nesta rodada e owner | nenhuma | nenhuma | — |

A disponibilidade de credenciais administrativas locais comunicada pelo owner não substitui a identidade OIDC do job nem a autorização delimitada. A trust não contém principal IAM local e a role única é a mesma da operação; não existe role de conformidade separada.

O acordo §1 habilita o Kiro a implementar componentes; essa atribuição não concede escrita AWS. As etapas 10 e 11 são a exceção que o acordo §11 (fase AWS) admite, e só com o texto do §11.2 assinado para a janela: quem executa, com qual identidade, sobre quais recursos e quais escritas.

Modelo do perfil do job, sem credencial de longa duração, que lê o token OIDC do GitHub (ilustrativo; CL-10 §5.3 não cria perfil local de agente para a role única). Não há `source_profile` nem principal IAM local:

```ini
[profile distroless-v2-pipeline]
role_arn = arn:aws:iam::123456789012:role/factory-distroless-pipeline-role
web_identity_token_file = <arquivo do token OIDC do job>
role_session_name = kiro-ki08
duration_seconds = 3600
region = us-east-1
```

### 11.2 Texto de autorização da janela (proposto; OD-3)

> **Autorização de janela: conformidade hospedada do S3 (KI-08, CL-11)**
>
> Eu, owner, autorizo a janela `<janela>` em `<AAAA-MM-DD>`, das `<HH:MM>` às `<HH:MM>` UTC (no máximo 2 horas), nas condições abaixo e só nelas.
>
> 1. **Executor:** Kiro, um único processo de `python -P -m hosted.s3_conformance run`, no SHA completo `<sha>` integrado pelo integrador vigente e registrado no quadro (nesta rodada, pelo Kiro Crew, acordo §13), com a worktree limpa e `--foundation-applied-at <AAAA-MM-DDTHH:MM:SSZ>`, o fim do apply que ligou o versionamento dos buckets de conformidade.
> 2. **Identidade:** o job do workflow `workflow_dispatch` da conformidade, que assume `arn:aws:iam::123456789012:role/factory-distroless-pipeline-role` por web identity, com a sessão `<nome de sessão>`. O preflight confere o endpoint `https://sts.us-east-1.amazonaws.com`, a conta `123456789012` e o ARN `arn:aws:sts::123456789012:assumed-role/factory-distroless-pipeline-role/<nome de sessão>` antes de qualquer chamada ao S3. Nenhum outro perfil; nenhuma credencial do owner.
> 3. **Recursos:** só os buckets `712107929769-distroless-v2-conformance-dev` e `712107929769-distroless-v2-conformance-unversioned-dev`, região us-east-1, sob o prefixo `runs/<janela>/`.
> 4. **Escritas:** `PutObject` com e sem condição, `DeleteObject` e `DeleteObject` com `versionId`, todas sob `runs/<janela>/`, inclusive a escrita sem condição que a CL-11 §9.6 espera recusada pela política (H-06). Uma única escrita fora de `runs/<janela>/`: o `put_if_absent` do H-11 (contraprova de escrita), que a política nega (sem `s3:PutObject` fora de `runs/*`) e que, por ser negada, não grava nada; um 200 ali é achado, e a janela não autoriza escrita fora de `runs/` que grave.
> 5. **Leituras:** `GetCallerIdentity`; `HeadBucket`, `GetBucketVersioning` e `GetBucketPolicy` dos dois buckets; `ListObjectVersions` e `GetObject` sob o prefixo; no H-11, um `GetObject` fora de `runs/` de uma chave ausente, que responde 404 (ausência observada, porque a role tem `s3:ListBucket` no bucket inteiro), e um `ListObjectVersions` fora de `runs/`, que a CL-10 permite e lista o que houver, normalmente nada; as leituras que devem ser recusadas com dono esperado errado (H-13) e em us-east-2 (H-16).
> 6. **Proibido:** acesso ao bucket de registros, ao bucket de estado do Terraform, ECR ou IAM; escritas ou mudanças de configuração de bucket, inclusive `PutBucketPolicy`, `PutBucketVersioning`, configuração de ciclo de vida ou criptografia; e qualquer chamada AWS fora do runner. As leituras `GetBucketVersioning` e `GetBucketPolicy` do item 5 permanecem permitidas. Não há prova de trust pelo runner. Sonda de TLS por HTTP (H-17): `[autorizada | não autorizada]`.
> 7. **Ao fim:** `[apagar todas as versões e marcadores sob runs/<janela>/ | manter os objetos para inspeção, com expiração pelo ciclo de vida]`.
> 8. **Interrupção:** o Kiro para no primeiro NO_GO, em qualquer `TransportDefect` de envio fora do previsto ou no fim do horário. Outra janela exige outra autorização.
>
> `<owner>`, `<data e hora>`

## 12. Decisões do owner pendentes

| # | Decisão | Recomendação | Bloqueia |
| --- | --- | --- | --- |
| OD-1 | D8j: adoção de boto3 como extra opcional `aws`, com os três pins do §2.2; núcleo sem dependência | **DECIDIDO** (owner, 2026-10-26, [#12 §10](https://github.com/alric-corp/alric-containers-image-base-v2/issues/12)): aprovar. Alternativa recusada: faixa `>=1.36.0,<2` (§2.2). Declarar o extra não aprova a D8j, mas a decisão já foi tomada; se tivesse sido recusada, o integrador retiraria o extra | CO-06, transporte |
| OD-2 | Quem roda a suíte hospedada e quando | Kiro, sozinho, por job `workflow_dispatch` com a role única; depois do read-back PASS do KI-09 e pelo menos 15 minutos depois do apply; no máximo 2 horas; um único processo | M3-05 |
| OD-3 | Texto exato da autorização | o texto do §11.2, assinado por janela | M3-05 |
| OD-4 | Sonda de TLS por HTTP em claro (H-17) | não autorizar: o pedido assinado e o token de sessão trafegariam sem TLS; o Deny fica provado pela leitura da política no KI-09 | — |
| OD-5 | Limpeza dos objetos da janela | limpar ao fim; `--keep-objects` só a pedido do owner | — |
| OD-6 | Timeouts de 10 s e 30 s | aceitar; revisar com as durações do relatório do KI-08 | — |
| OD-7 | H-L1, prova do Deny de exclusão em `v2/*` no bucket de registros | janela própria, depois da CL-09 (M3-10), executada pelo owner com o próprio perfil; o Kiro confere por leitura | — |

## 13. Arquivos (lista exata, sem sobreposição)

### 13.1 Integrador (Kiro Crew, acordo §13; historicamente Claude)

Já em `30235dd`: `src/distroless_factory/drivers/__init__.py` (só a docstring), `tests/unit/drivers/__init__.py` (vazio) e os padrões do Terraform no `.gitignore` (CL-10).

No SHA que publica esta CL, antes da CO-06:

- `docs/engineering/contrato-transporte-s3-cl-11.md` (este documento, com o campo Base atualizado);
- `pyproject.toml`: o extra `aws` com os três pins do §2.2, sem antecipar, na redação, a aprovação da D8j/OD-1, que o owner deu em 2026-10-26;
- `tests/architecture/test_boundaries.py`: forma por módulo do alinhamento A, com a concessão de biblioteca padrão e de terceiros da regra 1 do §3 (a parte de pacote fica no T-07), builtins proibidos, relógio e importadores restritos;
- `README.md` (§2.3) e `docs/engineering/acordo-de-trabalho.md` §8 (§2.3);
- `docs/engineering/tarefas-v2-00.md` e `roadmap-v2.md`: entradas da CO-06 (transporte) e do KI-08.

Antes do KI-08: `tests/unit/hosted/__init__.py`, vazio (acordo §2: os `__init__.py` de `tests/unit/` e subpastas são do integrador).

### 13.2 CO-06, parte de transporte (Kiro)

- `src/distroless_factory/drivers/s3.py`;
- `tests/unit/drivers/aws_offline.py`;
- `tests/unit/drivers/test_s3_configuration.py`;
- `tests/unit/drivers/test_s3_mapping.py`;
- `tests/unit/drivers/test_s3_wire.py`;
- `tests/unit/drivers/test_s3_adapters_over_driver.py`.

Nenhum outro: nem adapters, portas, lifecycle, fakes, fixtures, `tests/reference_s3/**`, `tests/architecture/**`, `pyproject.toml` ou `README.md`. Os arquivos de Terraform da CO-06 são da CL-10 e não se cruzam com estes; não incluem a role de operação externa/manual. A CO-07 usa `tests/unit/drivers/test_s3_bucket_configuration.py` (G1), preservando `test_s3_configuration.py` para a CO-06.

### 13.3 KI-08 (Kiro)

- `hosted/__init__.py` e `hosted/s3_conformance/__init__.py`;
- `hosted/s3_conformance/__main__.py` (subcomandos `plan` e `run`);
- `hosted/s3_conformance/runner.py` (validação, preflight, observador, limpeza, relatório);
- `hosted/s3_conformance/scenarios.py` (H-01 a H-17);
- `hosted/s3_conformance/README.md`;
- `tests/unit/hosted/test_s3_conformance_offline.py`;
- depois da janela, em commit separado: `docs/engineering/conformidade-hospedada-s3-ki08.md`, o resumo saneado com o SHA-256 do `report.json`, o SHA do runner e a classificação do §9.7.

O `report.json`, o `report.md` e tudo o que fica em `_out/` nunca entram em commit (acordo §7).

## 14. Aceite (gate único, na integração)

### 14.1 CO-06, transporte

1. Só os arquivos do §13.2, a partir do SHA do integrador que publica esta CL (§13.1); o `test_boundaries.py` desse SHA passa sem mudança.
2. `ports.py`, `model.py`, `identity.py`, `rules.py`, `usecases.py`, os adapters, os codecs, os fakes, as fixtures e o modelo do KI-04 sem mudança; `src` não importa `tests`; nenhum módulo de `src/` fora de `drivers` importa `drivers` (a composição da CL-09 será o primeiro).
3. Interface do §4.1 com as assinaturas dos protocolos (T-04) e das peças reutilizáveis, inclusive a lista de duas operações usada na CL-09; o construtor recusa cada configuração do §4.2 (T-02, T-03) e o cliente sai igual com um arquivo compartilhado hostil (T-09); nenhuma criação implícita de sessão ou cliente, e imports, builtins e relógio dentro das regras 1 a 3 do §3 (T-07); o núcleo importa sem o extra (T-06).
4. Cada linha do §5 e do §6 tem teste (T-10 a T-17, T-24 a T-28, T-34 e T-35); uma chamada do SDK por método; nenhum `except` proibido.
5. Um envio por chamada: T-21, T-22, T-23 e T-29 passam, com `TransportDefect` em cada recusa do guarda.
6. T-30 e T-31: os dois adapters sobre o driver, com o vetor V1 e o S1 byte a byte.
7. Nenhuma credencial lida, nenhuma conexão aberta, ambiente hermético (T-08); efeito na importação dentro do conjunto de T-06; cada pin do extra igual à versão instalada (T-05).
8. Suíte completa em 3.12 e 3.15, editável e instalada fora da raiz, 0 falhas e 0 skips; todos os testes do SHA de publicação continuam descobertos.
9. Revisão independente do Codex (KI-09) nas lentes de envio único, classificação de erros e tradução de chaves; relatório do acordo §10, com as observações não bloqueantes do próprio autor.

**Defeito material**, que bloqueia: comportamento observável contra os §4 a §7. Por exemplo: um segundo envio possível; uma exceção traduzida para a classe errada; um `ClientError` de outra operação virando `StorageError`; uma exceção não enviada virando `ResponseLost`; uma chave fora do prefixo de base aceita; `ExpectedBucketOwner` ausente; uma escrita com carga não assinada ou sem `x-amz-checksum-sha256`; corpo lido com `with`; um import, builtin ou leitura de relógio do driver fora das regras 1 a 3 do §3; o núcleo dependente do extra na importação; um teste que pula. **Não bloqueia**, e vai para o backlog: nomes internos, redação de mensagens além dos campos exigidos, testes a mais, refatorações.

### 14.2 KI-08, conformidade hospedada

1. Runner e autoteste integrados e revisados pelo integrador antes da janela; o relatório registra exatamente esse SHA, com a worktree limpa.
2. Preflight GO registrado: endpoint STS, identidade, região, versionamento, prefixo da janela vazio; a trust é conferida pelo owner no read-back da CL-10 §4.10, fora do runner.
3. H-01 a H-16 com resultado. É **material** um `FAIL` em H-01, H-02, H-03, H-06, H-07, H-12, H-14 ou H-16: devolve o achado ao responsável, a CO-06 para o driver e a CL-10 para política e IAM. Um `FAIL` em H-04, H-05, H-10, H-11 ou H-13 também é material quando contradiz a G2 §8.1 ou a CL-07 §A. Em H-08, H-09, H-10 (a) e (c) e H-15, o resultado `OBSERVADO` registra o fato e não bloqueia; o integrador corrige a CL-07 A.4 se o H-08 der `'404'`. Um `INCONCLUSIVO` ou `NAO_EXECUTADO` em H-01 a H-16 (saída 5) não é aceite: o cenário volta numa janela nova, com autorização própria.
4. Cada hipótese do §9.7 classificada; nenhuma declarada coberta sem observação.
5. Limpeza `PASS` somente quando cada criação registrada foi apagada e relida como ausente, nenhuma escrita ficou indeterminada, nada resta sob `runs/<janela>/` e nenhum item que a comparação observável classifique como de origem não comprovada foi apagado; ou limpeza pulada por decisão explícita do owner, sem classificar a execução como limpeza `PASS`. Não há objeto fora de `runs/<janela>/`; sanitização conferida. A limitação de atribuição de uma cópia byte a byte no bucket nunca versionado consta do §9.8.
6. Nenhuma chamada AWS fora da janela, do runner e dos recursos do §9.4: o relatório lista cada chamada.
7. Resumo saneado no repositório (§13.3) com o SHA-256 do `report.json`.

## 15. Fontes e estado de verificação

Abreviações: `BOTOCORE` = `/Library/Frameworks/Python.framework/Versions/3.15/lib/python3.15/site-packages/botocore` (1.43.114); `URLLIB3` = o mesmo diretório `site-packages/urllib3` (2.8.0); `RES` = `/Users/USER/Developer/distroless-v2-worktrees/_out/claude/aws-phase-2026-10-23/research-s3-boto3`; `INF` = `.../research-infra`; `DRF` = `.../draft-cl11`; `REV` = `/Users/USER/Developer/distroless-v2-worktrees/_out/claude/aws-phase-2026-10-23/review-cl11`. Nenhuma fonte foi lida com credencial, e nenhuma chamada AWS foi feita.

**Pesquisa de 2026-10-23 (IDs da pesquisa, com as fontes que ela registra).** Todas [V], salvo onde marcado.

| ID | Fato usado | Fonte |
| --- | --- | --- |
| PUT-01 | `IfNoneMatch` desde 1.35.2 | `raw.githubusercontent.com/boto/botocore/develop/.changes/1.35.2.json`; modelo local `BOTOCORE/data/s3/2006-03-01/service-2.json.gz` |
| PUT-02 | só `*`; SigV4 obrigatório | https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutObject.html; https://docs.aws.amazon.com/AmazonS3/latest/userguide/conditional-writes.html |
| PUT-03 [P] | `VersionId` por estado de versionamento | API_PutObject; https://docs.aws.amazon.com/AmazonS3/latest/userguide/versioning-workflows.html; RES `probes/probe_versionid.py` |
| PUT-04 | 412, marcador corrente, 409 | conditional-writes; API_PutObject |
| PUT-05 | `100-continue` e objeto parcial | `BOTOCORE/handlers.py:380-397,897-902`; `awsrequest.py:113-205`; API_PutObject |
| RTY-01 a RTY-12 | tentativas, ambiente, endpoint, redirecionador, guarda, ajudantes | `BOTOCORE/configprovider.py`, `args.py`, `client.py:248-311,394-410`, `endpoint.py:194-288,352-382`, `hooks.py`, `utils.py:1735-1938`, `httpsession.py:485-557`; `URLLIB3/util/retry.py`; https://docs.aws.amazon.com/boto3/latest/guide/retries.html; https://docs.aws.amazon.com/boto3/latest/guide/events.html; RES `probe-outputs-2026-10-23.log` (SHA-256 `0d8d96aa7958897d2852ec01749758eccc5a3831297323acf185c01f96f4c22e`) |
| CKS-01 a CKS-07 (CKS-07 [N]) | somas de verificação, formato e leitura | `.changes/1.36.0.json`; https://docs.aws.amazon.com/sdkref/latest/guide/feature-dataintegrity.html; https://docs.aws.amazon.com/AmazonS3/latest/userguide/checking-object-integrity-upload.html; `BOTOCORE/httpchecksum.py`, `response.py:92-192` |
| ERR-01 a ERR-05 | `ClientError`, códigos, 200 que vira 500, 3xx | `BOTOCORE/exceptions.py:523-557`, `parsers.py:238-330,1404-1474`, `handlers.py:170-185,1293-1351`; https://docs.aws.amazon.com/AmazonS3/latest/API/API_Error.html |
| EXC-01 a EXC-05 (EXC-04 [P]) | hierarquia e momento das exceções | `BOTOCORE/exceptions.py`, `httpsession.py:485-557`, `endpoint.py:43-74,263-298`; `URLLIB3/response.py:917-952` |
| LST-01 a LST-05 (LST-04 e LST-05 [P]) | listagem de versões | https://docs.aws.amazon.com/AmazonS3/latest/API/API_ListObjectVersions.html; `BOTOCORE/handlers.py:822-894` |
| GET-01 a GET-06 (GET-02, GET-03 e GET-05 [P]) | leitura por versão, marcadores, 404 e 403 | https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetObject.html; https://docs.aws.amazon.com/AmazonS3/latest/userguide/DeleteMarker.html |
| SRV-01 a SRV-10 | consistência, política, versionamento, criptografia, dono, ciclo de vida | as páginas do S3 User Guide citadas na pesquisa |
| STB-01 a STB-08 | `Stubber` e o arcabouço do `before-send` | `BOTOCORE/stub.py`; https://docs.aws.amazon.com/botocore/latest/reference/stubber.html; RES `probes/fakes3.py` |
| DSG-01, DSG-02 [P], DSG-03 [N] | mapeamento de referência; chaves físicas; lacunas para o KI-08 | RES `probes/reference_transport.py`; V2 `contrato-evidencias-g2.md` |
| PKG-01, PKG-02 | dependências; teste de fronteira | METADATA local; V2 `tests/architecture/test_boundaries.py:16-34,96-126`, em `bd0a24d`; na revisão, a fronteira vigente era a de `30235dd` (REV-02), substituída pela forma por módulo (alinhamento A, §3) |
| S3-01 a S3-04 (S3-04 [N]), S3-06, S3-10, S3-11, IAM-06, IAM-07 | política, curingas, permissões, propagação, identidade | https://docs.aws.amazon.com/AmazonS3/latest/userguide/conditional-writes-enforce.html; https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_resource.html; https://docs.aws.amazon.com/STS/latest/APIReference/API_GetCallerIdentity.html; https://docs.aws.amazon.com/IAM/latest/UserGuide/troubleshoot_general.html; INF |

**Sondas e leituras deste rascunho** (offline, em `DRF`, botocore 1.43.114, urllib3 2.8.0, Python 3.15.0 e 3.12.13; ambiente isolado por `DRF/probes3/run.sh`, com `PY` apontando para `DRF/venv312` na passada em 3.12; as sondas anteriores, em `DRF/probes`, deram os mesmos resultados com o rascunho anterior do driver). Os IDs W-xx são documentos públicos lidos nesta revisão.

| ID | Fato | Estado | Fonte |
| --- | --- | --- | --- |
| P-01 | atributos de `client.meta.config` depois da construção; `ignore_configured_endpoint_urls`, `use_fips_endpoint` e `use_dualstack_endpoint` leem `None` | [V] | `DRF/probes3/probe_cl11.log:4-8` |
| P-02 | `meta.endpoint_url`: regional com o `Config` da CL-11; global `s3.amazonaws.com` no cliente padrão; sobrescrito pelo ambiente sem a opção de ignorar; com FIPS e dual-stack do ambiente e sem os `False` do nível de cima, `s3-fips.dualstack.us-east-1` (sem as chaves de `Config.s3`) ou `s3-fips.us-east-1` (com elas) | [V] | `DRF/probes3/probe_cl11.log:7,9,13-16` |
| P-03 | `max_attempts: 0` normalizado para `total_max_attempts: 1` | [V] | `DRF/probes3/probe_cl11.log:11` |
| P-04 | cabeçalhos em `bytes` num `HeadersDict` no `before-send` | [V] | `DRF/probes/probe_headers.py`; `BOTOCORE/endpoint.py:140-148`, `awsrequest.py:391-410,616-637` |
| P-05 | formato no fio com `ChecksumSHA256`: `Content-Length`, carga assinada, `If-None-Match` assinado, dono esperado, host regional virtual; `x-amz-checksum-mode` na leitura | [V] | `DRF/probes3/probe_cl11.log:20-24,36` |
| P-06 | G3 com guarda: 301, 307, 400 `AuthorizationHeaderMalformed` e 400 `IllegalLocationConstraintException`, com e sem região, em um envio e sem efeito na chamada seguinte; envio direto e cliente compartilhado recusados | [V] | `DRF/probes3/probe_cl11.log:27-31,51-53` |
| P-07 | exceções depois do guarda viram `ResponseLost`, inclusive soma errada e corpo curto | [V] | `DRF/probes3/probe_cl11.log:32-38` |
| P-08 | falhas antes do envio (`ClientError` de `AssumeRole`, `EndpointConnectionError`, `NoCredentialsError`, `CredentialRetrievalError`, `ParamValidationError`) propagam com zero envios; `InvalidRegionError` e `UnknownEndpointError` são `ValueError` | [V] | `DRF/probes3/not_sent.log`; BOTOCORE `exceptions.py:270,415` (`UnknownEndpointError` e `InvalidRegionError`; a linha 249 é `NoRegionError`, que não é `ValueError`); consulta das classes no botocore pinado, repetida na revisão |
| P-09 | conversão da listagem: chave lógica, marcadores opacos, página final, elemento vazio, chave fora do prefixo de base, XML truncado | [V] | `DRF/probes3/probe_cl11.log:44-50` |
| P-10 | `expected_params` do `Stubber` para os cinco métodos | [V] | `DRF/probes3/probe_cl11.log:56-59` |
| P-11 | `create` `CREATED`, leitura ausente, escrita confirmada, 403 e chave fora do prefixo, com os adapters reais sobre o rascunho; bytes do vetor V1 | [V] | `DRF/probes3/probe_cl11.log:63-68` |
| P-12 | importar o urllib3 emite `socket.__new__` e `socket.bind(('::1', 0))`; `drivers/__init__.py` sem import não emite nada | [V] | `DRF/import_effects.log`; `DRF/import_probe_driver.log`; `URLLIB3/util/connection.py:114-137` |
| P-13 | ambiente hermético neutraliza variáveis hostis; credenciais `explicit` | [V] | `DRF/probes3/hermetic.log` |
| P-14 | boto3 1.43.114 e botocore 1.43.114, com urllib3 2.8.0, se resolvem em Python 3.12.13 | [V] | `DRF/venv312` (`site-packages`) |
| P-15 | superado: o rascunho propunha outro `test_boundaries.py` sobre `bd0a24d`, com concessões por módulo, verificado em `DRF/boundary2`; o integrador publicou outra forma em `30235dd`, e a verificação vigente é a REV-02 | — | `DRF/boundary2/variants.log` (histórico) |
| P-16 | `None` e `False` no `needs-retry` significam "não reenviar" | [V] | `BOTOCORE/endpoint.py:371-372` |
| P-17 | `register_first` acrescenta à seção `first` na ordem de registro; o nó mais específico vem antes; `_update_status_code` em `needs-retry.s3.*`; redirecionador em `needs-retry.s3` | [V] | `BOTOCORE/hooks.py:540-600`, `handlers.py:1600`, `utils.py:1747-1756` |
| P-18 | perfil explícito retira o provedor de ambiente | [V] | `BOTOCORE/credentials.py:95,154-174` |
| P-19 | `x-amz-version-id` entre os cabeçalhos da resposta e na amostra da leitura por versão, com textos diferentes no pedido e na resposta da própria amostra; a amostra do 404 de marcador corrente mostra `Content-Type: text/plain` e nenhum corpo XML | [V] na documentação; comportamento real [P] | https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetObject.html, lida em 2026-10-23 (cópia em `DRF/downloads/API_GetObject-2026-10-23.txt`, SHA-256 `ec810213f755e0a8df45400143342da7e0b9097aab2f015c64bdafc12368880b`) |
| P-20 | metadados e datas do boto3 1.43.114, do botocore 1.43.114 e do urllib3 2.8.0; boto3 1.43.118 é o mais novo (boto3 e urllib3 reconferidos nesta revisão) | [V] | https://pypi.org/pypi/boto3/1.43.114/json; https://pypi.org/pypi/botocore/1.43.114/json; https://pypi.org/pypi/urllib3/2.8.0/json; https://pypi.org/pypi/boto3/json |
| P-21 | o guia documenta `before-call`, `request-created`, `before-send` (`None` ou `AWSResponse`) e `needs-retry` (`None` ou inteiro), e um emissor por cliente; não documenta `register_first`, `before-sign` nem `before-parameter-build` | [V] | https://docs.aws.amazon.com/boto3/latest/guide/events.html, reconferida em 2026-10-23, também na revisão |
| P-22 | técnicas de T-23: reenvio forçado uma vez, host trocado, pedido sem assinatura, `If-None-Match` removido e acrescentado, dono esperado removido e chamada reentrante, cada uma recusada com `TransportDefect`; um handler que pede repetição em toda tentativa faz o botocore repetir tentativas recusadas sem enviar nada | [V] | `DRF/probes3/guard_tests.log:1-9` (SHA-256 `0cd605e731771331cafca48e6755c53072c5c70fe65f349de3cda7bb15856302`); `DRF/probes3/probe_guard_tests.py` |
| P-23 | a seção `s3` do perfil no arquivo compartilhado (chaves da AWS CLI) se mistura ao `Config.s3`: sem as chaves de `S3_SETTINGS`, `payload_signing_enabled = false` dá `UNSIGNED-PAYLOAD` e `use_dualstack_endpoint = true` leva a `s3.dualstack.us-east-1`, mesmo com `use_dualstack_endpoint=False` no nível de cima; com elas, host regional e carga assinada; a conferência da carga no guarda recusa a troca feita depois do construtor, sem envio | [V] | `DRF/probes2/s3_section.log`, `DRF/probes2/payload_guard.log`, `DRF/probes3/p23.log` (SHA-256 `5bc64109cecbc89b72e63d25c3c442556d38026f422b8a3d10bd360cd771ab6c`); BOTOCORE `args.py:410-425` |
| P-24 | `AWS_NEW_RETRIES_2026=true` com o `Config` da CL-11: um envio em 503 `SlowDown`, 500 `InternalError` e `ReadTimeoutError`; o cliente padrão passa a `{'mode': 'standard'}` | [V] | `DRF/probes3/new_retries.log`; BOTOCORE `configprovider.py:24-41` |
| W-01 | as entradas `s3` do botocore 1.36.0 citam os parâmetros `request_checksum_calculation` e `response_checksum_validation` do `Config` e as variáveis `AWS_REQUEST_CHECKSUM_CALCULATION` e `AWS_RESPONSE_CHECKSUM_VALIDATION` | [V] | https://raw.githubusercontent.com/boto/botocore/develop/.changes/1.36.0.json, lida em 2026-10-23 |
| W-02 | a seção `s3` do perfil guarda opções de transferência da AWS CLI, como `max_concurrent_requests`, e também `use_accelerate_endpoint`, `use_dualstack_endpoint`, `addressing_style` e `payload_signing_enabled` | [V] | https://docs.aws.amazon.com/cli/latest/topic/s3-config.html, lida em 2026-10-23 |
| S3-KEY | chave de no máximo 1024 bytes em UTF-8; evitar segmentos `.` e `..` | [V] | https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-keys.html, reconferida em 2026-10-23 |
| V2 | protocolos não `runtime_checkable`; leituras dos dois ambientes na admissão; `ValueError` capturado pelos casos de uso; fronteira `drivers` e extra `aws` | [V] | `src/distroless_factory/adapters/s3_receipts.py:56`, `s3_states.py:18,54-66`; `lifecycle/usecases.py:402-405,463,572` (`bd0a24d`, iguais em `30235dd`); `git show 30235dd:tests/architecture/test_boundaries.py` (histórico; REV-02); `git show 30235dd:pyproject.toml` |

**Revisão adversarial de 2026-10-23** (offline, em `REV`; botocore 1.43.114, urllib3 2.8.0; sondas isoladas por `REV/probes/run.sh`, igual ao do rascunho: `env -i`, arquivos de configuração e credenciais vazios, IMDS desligado, proxies para uma porta fechada, chaves de exemplo; as árvores do V2 lidas só por `git archive`, sem escrita em worktree).

| ID | Fato | Estado | Fonte |
| --- | --- | --- | --- |
| REV-01 | suíte: 632 testes em `bd0a24d` e 634 em `30235dd`, 0 falhas e 0 skips, em Python 3.12.13 | [V] | `REV/tree-bd0a24d` e `REV/tree-30235dd` (`git archive`), `python3.12 -B -m unittest discover -s <árvore>/tests -t <árvore>` |
| REV-02 | fronteira de `30235dd`: os 11 testes passam com o driver de referência como `drivers/s3.py`, e continuam passando com `import os`, `import subprocess`, leitura de `os.environ` e `open()` no driver e com a CLI importando `drivers.s3`; o protótipo da regra do T-07 aceita o driver de referência e recusa `os`, `from urllib import parse`, `urllib.request`, `subprocess`, `io`, `lifecycle`, `catalog` e `open()`; o protótipo do núcleo sem o extra passa e falha quando a CLI importa `drivers.s3`; o diff de fronteira do rascunho se aplica ao arquivo de `bd0a24d` e falha em 2 de 4 blocos no de `30235dd` (`patch --dry-run`) | [V] | `REV/bt` (cópia de `30235dd`); `REV/probes/t07_core.py`; `REV/log-t07_core.txt`; `REV/patchtest/` |
| REV-03 | as sondas do rascunho (`probe_cl11`, `probe_guard_tests`, `probe_not_sent`, `probe_hermetic`, `probe_p23`, `probe_new_retries`) repetidas sobre `30235dd`, com os mesmos resultados; efeito na importação: `drivers` dá `[]`, `drivers.s3` dá `socket.__new__` e `socket.bind` | [V] | `REV/probes/`; `REV/log-probe_cl11.py.txt` e demais `REV/log-*.txt`; `REV/probes/import_effects.py` e `REV/log-import_effects.txt` |
| REV-04 | cliente STS em us-east-1: `https://sts.us-east-1.amazonaws.com` por padrão; com `AWS_ENDPOINT_URL_STS` ou `AWS_ENDPOINT_URL` e sem `ignore_configured_endpoint_urls`, o endpoint vira o da variável; com a opção, volta ao regional; `AWS_USE_FIPS_ENDPOINT` leva a `sts-fips` sem `use_fips_endpoint=False`. `ExpectedBucketOwner` existe na entrada de `HeadBucket`, `GetBucketVersioning`, `GetBucketPolicy`, `ListObjectVersions`, `DeleteObject`, `PutObject` e `GetObject` | [V] | `REV/probes/probe_review.py`; `REV/log-probe_review.txt`; modelo local `BOTOCORE/data/s3/2006-03-01/service-2.json.gz` |
| REV-05 | com `urllib3.connectionpool.HTTPConnectionPool.urlopen` substituído por um registrador, um `put_if_absent` chega a ele com `Retry(total=False, redirect=0, raise_on_redirect=False)` e `preload_content=False`, sem socket, e a exceção do registrador sai como `ResponseLost`; `Retry(False).increment` relança o `ProtocolError`; o botocore 1.43.114 exige `urllib3!=2.2.0,<3,>=1.25.4` | [V] | `REV/probes/probe_t29.py`; `REV/log-probe_t29.txt`; BOTOCORE `httpsession.py:509-520`; URLLIB3 `util/retry.py:250-252,483-485`; `site-packages/botocore-1.43.114.dist-info/METADATA:26` |
| REV-06 | com `PYTHONPATH` na raiz e um pacote `hosted` homônimo no diretório corrente, `python3.12 -m hosted.s3c` executa o do diretório corrente, e `python3.12 -P -m hosted.s3c` executa o da raiz | [V] | `REV/ptest/` (Python 3.12.13) |
| REV-07 | worktree de integração, lida em 2026-10-23 por volta das 20h40 (horário de Brasília): mudanças do integrador ainda sem commit em `pyproject.toml` (`aws = ["boto3==1.43.114", "botocore==1.43.114", "urllib3==2.8.0"]`), `tests/architecture/test_boundaries.py` (forma por módulo: `DRIVER_MODULES` com a concessão de `drivers.s3` igual à biblioteca padrão e aos terceiros da regra 1 do §3, `CLOCK_READERS`, `FORBIDDEN_BUILTINS` em `drivers`, só a composição e os drivers importam `drivers`), `ports.py` (docstrings de `ImageRegistry`) e acordo §1; com o driver de referência, os 13 testes dessa forma passam, e `import os`, `open()`, `from urllib import parse`, um import de `catalog` e a CLI importando `drivers.s3` falham. Estado transitório: vale o SHA que o integrador commitar | [V] na hora da leitura | cópias `REV/wip/test_boundaries.wip.py` (SHA-256 `b32a3893e4727a95f8bd1867d72877519ff0c9bc90c6dc706dcd026ce3195c61`) e `REV/wip/pyproject.wip.toml` (SHA-256 `5ced359699875af53075b2d5e0544d3cfc3b16ea765819c2d730bec7efa90ddb`); árvore de teste `REV/bt2`; nada foi escrito na worktree |
| W-03 | a versão mais nova do urllib3 no PyPI é a 2.8.0 (`info.version`) | [V] | https://pypi.org/pypi/urllib3/json, lida em 2026-10-23 |
| W-04 | `-P`: no `python -m module`, não acrescenta o diretório corrente ao `sys.path`; desde o Python 3.11 | [V] | https://docs.python.org/3/using/cmdline.html, lida em 2026-10-23 |
| W-05 | regras de nome de bucket: prefixos e sufixos reservados; com ponto no nome, o endereçamento virtual por HTTPS exige validação de certificado própria | [V] | https://docs.aws.amazon.com/AmazonS3/latest/userguide/bucketnamingrules.html, lida em 2026-10-23 |

## 16. Revisão adversarial (2026-10-23)

Achados materiais corrigidos neste texto. Cada um traz a evidência no §15.

| # | Achado | Correção |
| --- | --- | --- |
| R-01 | A base mudou: `30235dd` (integrador) já publica uma fronteira `drivers` larga, o extra sem `urllib3`, `drivers/__init__.py` e `tests/unit/drivers/__init__.py`; o diff do antigo §3, sobre `bd0a24d`, não se aplica a `30235dd` e desfaria as regras dele (composição como ponto de entrada, `CLOCK_MODULES`, `hashlib` em `adapters`); a frase "o HEAD só muda docs" era falsa; e, durante a revisão, a worktree de integração preparava sem commit uma forma por módulo e o pin do `urllib3` (REV-07) | Base `30235dd`, com a nota da preparação; o §3 exige regras que valem nas duas formas, conferidas pelo T-07; o §13.1 lista o que o integrador fixa ao publicar |
| R-02 | Na forma de `30235dd`, a fronteira central aceita `os`, `subprocess`, leitura de ambiente e `open()` em `drivers/s3.py`, e a CLI importando `drivers` (REV-02); as promessas "o driver não lê perfil, chave nem variável" e "o núcleo funciona sem o extra" ficavam sem teste | regras 1 a 4 do §3; T-07 e T-06, que valem em qualquer forma |
| R-03 | O T-05 exigia `urllib3` igual a um pin que `30235dd` não tem, e o §7.4 dizia "urllib3 pinado" | T-05 confere todo pin `==` do extra; T-29 trava `Retry(False)` com ou sem pin; a OD-1 recomenda o pin |
| R-04 | Contagem fixa de 632, que é a de `bd0a24d`; `30235dd` tem 634, e a forma por módulo acrescenta testes (REV-01, REV-07) | §8.4 e §14.1, item 8: todos os testes do SHA de publicação |
| R-05 | O preflight de identidade usava um cliente STS sem configuração fixa: `AWS_ENDPOINT_URL_STS` ou `AWS_ENDPOINT_URL` desviariam a conferência (REV-04) | §9.2 recusa as variáveis; §9.3 fixa o `Config` do STS e confere o endpoint (C11-21) |
| R-06 | O observador do runner, que apaga versões, não mandava `ExpectedBucketOwner` | §9.3, §9.8 e §9.10; C11-16 |
| R-07 | Perfil do Kiro (histórico, superado em 2026-11-04: não há mais perfil local do Kiro nem role de conformidade): `distroless-v2-dev-conformance-kiro-ki08` aqui e `distroless-v2-dev-conformance-kiro` na CL-10 §5.3, cada uma dizendo ser "o mesmo" da outra | o nome da CL-10 |
| R-08 | (histórico, superado em 2026-11-04: a prova de trust do Kiro deixou de existir) A CL-10 §5.5 faz a prova da trust na primeira janela do KI-08, com o perfil base do Kiro, mas a autorização daqui proibia outro perfil e qualquer chamada fora do runner | §11.1, etapa 10; §11.2, itens 2 e 6; §14.2 |
| R-09 | 409 `ConditionalRequestConflict` marcado "não aplicada [V]"; a AWS só manda repetir | §6.2: a instrução é [V], a não aplicação é [P] |
| R-10 | O §9.5 dava ao operador `s3:PutObject` em todo `v2/*`; a CL-10 limita aos espaços DEV da classe P-3 (três quando este achado foi corrigido; cinco na CL-10 §4.7 desde a decisão do owner de 2026-11-09, com `releases/` e `approvals/`) | §9.5 |
| R-11 | O H-16 aceitava 403 como esperado, mas a CL-10 não tem condição de região | §9.5 e §9.6: 403 é `FAIL` para a CL-10 |
| R-12 | Os comandos do runner dependiam do diretório corrente (`.venv/bin/python -m ...`), contra o acordo §3 | §2.3, §9.1, §9.2 e §11.2: caminhos absolutos, `PYTHONPATH` e `-P` |
| R-13 | O runner cria cinco drivers, e o texto não exigia um cliente por driver, o que o guarda recusaria (B21); a contagem de envios não tinha mecanismo | §4.2 e §9.4; C11-22 |
| R-14 | A frase "nenhum ponto de entrada importa `drivers`" contrariava a D-A10 (a composição liga os drivers) e `30235dd` | §3 e §14.1, item 2 |

Nota do alinhamento A: R-01 e R-02 descrevem o §3 da revisão anterior; o §3 vigente traz só a forma por módulo publicada, e o T-07 continua obrigatório, porque a parte de pacote da regra 1 não é central.

Observações não bloqueantes (backlog do roadmap §8):

- `new_s3_client` não passa `verify`, e o botocore usa então o `ca_bundle` do perfil ou de `AWS_CA_BUNDLE` (BOTOCORE `session.py:946-949`); passar `verify=True` explícito fixaria o pacote de CAs do botocore, ao custo de quebrar um proxy corporativo com CA própria. Decisão da CL-09.
- O veto fica no nó `needs-retry.s3`; registrá-lo também nos eventos das três operações o poria antes de handlers específicos. O guarda já recusa o segundo envio.
- O guarda não confere o caminho da URL; um handler alheio que trocasse a chave em `request-created` geraria um pedido assinado para outra chave do mesmo bucket. A posse exclusiva do cliente cobre o caso.
- A regra do nome do bucket aceita prefixos e sufixos que o S3 reserva (`xn--`, `sthree-`, `amzn-s3-demo-`, `-s3alias`, `--ol-s3`, `--x-s3`, `--table-s3`, e `-an` fora do namespace regional da conta; W-05); os nomes da D-A4 não os usam.
- O construtor não detecta um segundo driver no mesmo cliente; o primeiro envio recusado o revela.
