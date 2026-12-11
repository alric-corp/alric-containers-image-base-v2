# 7. Tratamento de CVEs e de segredos

Este capítulo separa o que cada etapa decide sobre vulnerabilidades e segredos, o que
bloqueia o quê, e o que fazer quando um achado aparece. **Regra do capítulo:** nada aqui
flexibiliza a política. Uma exceção, uma allowlist ou um VEX **não existem** no código de
hoje; se vierem, entram por decisão do owner, com código e testes.

**Estado das capacidades deste capítulo.**

| Capacidade | Estado | Evidência |
| --- | --- | --- |
| Scan Trivy no build, com evidência por arquitetura | Demonstrado no DEV | `scan-evidence-<n>` dos runs de build (capítulo 8); `build_tests/test_scan_counts.py` |
| Gate `SCAN` da promoção (`DecScanJudge`, política DEC-23 de DEV) | Demonstrado no DEV | `src/distroless_factory/adapters/scan_policy.py`; `tests/fixtures/scan_policy/`; `docs/engineering/gates-trust-scan-go1-26.md`; promoção do `python3-13` (capítulo 8) |
| Gate `TRUST` (assinatura e attestations no digest exato) | Demonstrado no DEV | `src/distroless_factory/adapters/trust_policy.py`; mesma evidência |
| Quarentena de digest de índice | Implementado e integrado; lista vazia | `policies/quarantine.json`; `BlockReason.QUARANTINED`; `docs/engineering/contrato-politicas-relogio-cl-08.md` |
| Exceção, allowlist de CVE, VEX | Planejado (não existe no código) | `scan_policy.py` declara que não trata exceções futuras; o verificador passa `--skip-vex-repo-update` |
| Política de HOM | Habilitada para `dotnet10` e `nodejs24` (a `dotnet10` desde o #450); uma promoção HOM aceita, da `nodejs24` | `policies/promotion/HOM.json` (`enabled: true`, `soak_hours: 0`); `promote-hom.yml` run `47150577464` e aceite da #42 (comentário 7399010511); `scan_policy.py`: a política de scan é só de DEV |
| Política de produção | Planejado | não há arquivo de política de produção em `policies/promotion/` |
| Monitor de retirada de pacotes do Wolfi | Implementado e integrado como ferramenta manual | `tools/wolfi_monitor/RUNBOOK.md`; nenhum workflow o agenda |

## 7.1 Três verificações, três propósitos

| Verificação | Onde roda | Ferramenta e flags | O que um achado faz |
| --- | --- | --- | --- |
| **Scan do build** | job `build-scan` de `build-scan-publish-dev.yml`, `scan_counts.py` | `trivy image --platform <arq> --severity CRITICAL,HIGH,MEDIUM,LOW --ignore-unfixed --exit-code 1 --scanners vuln,secret`; base usada como está instalada | **Qualquer** achado, ou erro do scan, falha o job: nada é publicado. Serve para visibilidade; não é o gate de política |
| **Gate `SCAN` da promoção** | `promote-dev.yml`, `ArtifactVerifier` com o `DecScanJudge` | `trivy image --scanners vuln,secret --skip-db-update --offline-scan ...` por plataforma, **sem** `--ignore-unfixed`, ligado ao digest do índice | Reprova (`FAILED`) se houver vulnerabilidade **corrigível** `CRITICAL` ou `HIGH`, ou segredo. Sem conclusão, o gate **nunca** é `PASSED` |
| **Gate `TRUST` da promoção** | idem, `CosignTrustCheck` | `cosign verify` e `verify-attestation` no digest exato | Reprova se faltar ou falhar a assinatura keyless, o SBOM do índice, a provenance ou os SBOMs por arquitetura |

Duas consequências que costumam surpreender:

1. **O scan do build e o do gate usam filtros diferentes.** O do build esconde o que não
   tem correção (`--ignore-unfixed`); o do gate os lê e os **registra**, mas só reprova
   o que tem `FixedVersion` e severidade `CRITICAL` ou `HIGH`. Uma imagem pode passar no
   build e reprovar na promoção (a base de vulnerabilidades mudou, ou uma correção foi
   publicada depois) e o inverso não ocorre com o mesmo achado.
2. **Publicar por digest não autoriza `stable`.** O job `publish` grava a imagem no ECR por
   digest, sem tag, e nada mais. Só `promote` grava `stable`, e só depois de os dois gates
   passarem para **cada** imagem antes de qualquer escrita (invariante INV3 do modelo,
   `lifecycle/model.py`, `Gate`). Um digest com achado fica no registro sem `stable`.

## 7.2 O que o gate `SCAN` decide (DEC-23, só DEV)

Lido de `scan_policy.py`:

| Achado | Resultado |
| --- | --- |
| Vulnerabilidade com `FixedVersion` e severidade `CRITICAL` ou `HIGH` | `FAILED` |
| Segredo que o Trivy reporta depois das próprias regras | `FAILED` |
| `MEDIUM`, `LOW`, `UNKNOWN` | Registrados no detalhe, sem reprovar por severidade |
| Vulnerabilidade **sem** correção (sem `FixedVersion`) | Registrada explicitamente; o detalhe não alega ausência de CVEs |
| Relatório ilegível, de outro digest, de outro Trivy, sem campo obrigatório, ou scanner sem conclusão | Nunca `PASSED`: o verificador devolve `Indeterminate` antes de chegar ao juiz, com uma causa fechada (`INFRASTRUCTURE`, `TOOL_VERSION_DIFFERS` e as demais do CL-09 §9.8) |

O juiz não lê o valor de um segredo: só `RuleID`, `Category`, `Severity` e `Title`. O detalhe
do resultado traz as contagens reais e não se reduz a "saída 0". O comentário
`shortcut` do módulo registra o limite: confia nas regras embutidas do Trivy.

**O que isto não cobre.** Não há exceção com prazo nem VEX. Uma vulnerabilidade `MEDIUM` ou
`LOW` com correção não reprova. Outro scanner (corporativo, de consumidor) pode ter outra
fonte de dados e outro filtro: este gate não fala por ele. E a política é de **DEV**.

## 7.3 Achado de scan versus erro de scan

Nunca decida pelo texto do log. A evidência diz qual caso é:

```sh
gh run download <id-do-build> --repo alric-corp/alric-containers-image-base-v2 -n scan-evidence-1 -D <pasta-nova>
find <pasta-nova> -name 'evidence-*.json' -exec jq '{platform, exit_code, counts, error}' {} +
```

`scan_counts.py` grava um `evidence-<arq>.json` por arquitetura com `platform`,
`index_digest`, `manifest_digest`, `exit_code`, `scanned_architecture`, `counts` e, quando
algo falha antes da contagem, `error`.

- `error` preenchido: o scan **não concluiu** (validação do layout, Trivy sem relatório,
  relatório ilegível, arquitetura trocada). Não há achado a avaliar. Tratar como falha de
  infraestrutura.
- `counts` presente e sem `error`, com `exit_code` 1: o Trivy produziu um relatório e o
  script o contou; é o caso de achado. `trivy-<arq>.json` lista cada vulnerabilidade, com
  `FixedVersion` quando existe.
- **Limite.** O script grava `exit_code` e o relatório, mas não prova que o Trivy usa códigos
  de saída diferentes para achado e para erro. O roteiro de build (seção 7) declara essa
  separação como não verificada. Um `exit_code` 1 com `counts` zerados é ambíguo: leia o log do
  passo antes de concluir.

Na promoção, a separação está no relatório da CLI (seções `gates` e `verifier`, esta com a
causa de cada `Indeterminate`):

```sh
gh run download <id-do-promote> --repo alric-corp/alric-containers-image-base-v2 -D <pasta-nova>
find <pasta-nova> -name 3-promote.json -exec jq '.gates, .verifier' {} +
```

## 7.4 Árvore de decisão para um achado

```mermaid
flowchart TD
    A["Achado de CVE no scan do build ou no gate SCAN"] --> B{"O scan concluiu?"}
    B -- "não (erro, relatório ilegível)" --> C["Falha de infraestrutura. Nenhum achado a julgar. Investigar o passo; não repetir às cegas"]
    B -- "sim" --> D{"Tem FixedVersion?"}
    D -- "não" --> E["Sem correção publicada. Registrada. Não reprova no gate SCAN. Acompanhar o aviso do fornecedor"]
    D -- "sim" --> F{"Severidade CRITICAL ou HIGH?"}
    F -- "não" --> G["MEDIUM ou LOW. Registrada. Não reprova no gate"]
    F -- "sim" --> H{"A versão corrigida é instalável nas duas arquiteturas?"}
    H -- "sim" --> I["Novo build com a versão atual do canal. Nova release. O gate reavalia"]
    H -- "não" --> J["Correção anunciada, não instalável. Nada a fazer no código. Decisão do owner sobre o fluxo da imagem"]
```

*Legenda.* Retângulo é uma conclusão; losango é uma pergunta. O ramo da esquerda do primeiro
losango nunca termina em "aprovar". O ramo `J` **não** termina em exceção: não existe
mecanismo de exceção. A imagem continua sem `stable` até o pacote corrigido ser instalável
ou o owner mudar o fluxo.

**Texto equivalente.** Primeiro descubra se o scan concluiu. Se concluiu, só uma vulnerabilidade
com correção e severidade alta ou crítica reprova no gate. Se a correção existe no banco de
dados do scanner mas o pacote corrigido não está instalável, um novo build não resolve.

## 7.5 Procedimento: um scan reprovou

**Propósito.** Descobrir, sem enfraquecer a política, por que uma imagem não foi publicada ou
promovida.

1. Anotar o run, a unidade e o passo que falhou (`gh run view <id> --log-failed`).
2. Baixar a evidência (seção 7.3) e separar achado de erro.
3. Se for **erro de scan**, repetir **não** é a primeira ação: ler o motivo no `error` e no log
   do passo. O que um novo run faz (nova release, nova tentativa) está no capítulo 8.
4. Se for **achado**, listar por pacote: nome, versão instalada, `FixedVersion`, severidade.
5. Conferir se a versão corrigida está instalável, nas duas arquiteturas, no índice do
   repositório público (comando da seção 5.1, trocando o nome do pacote). Se aparecer a
   versão corrigida, um novo build a pega. Se não aparecer, o caso é "correção anunciada, não
   instalável".
6. Para esse caso, rodar o monitor `tools/wolfi_monitor` (manual) para conferir avisos de
   retirada, e levar o resultado ao owner com a lista dos pacotes. **Não** acrescentar o pacote
   a uma lista de exceções, não trocar a flag `--ignore-unfixed`, não baixar a severidade.
7. Registrar no item de trabalho o run, a evidência e a decisão.

**Resultado esperado.** Ou um novo build limpo com o pacote corrigido, ou uma decisão
registrada do owner sobre o fluxo da imagem.

## 7.6 Exemplo: `nodejs22`

A unidade `nodejs22` existe no catálogo, na política de DEV e em `pipeline/frameworks/`. O
registro de segurança do repositório
([`docs/engineering/security/cve-sem-correcao-wolfi-ki-12.md`](../engineering/security/cve-sem-correcao-wolfi-ki-12.md))
descreve o caso, com datas e fontes:

- o banco de dados de advisories do Wolfi associava `nodejs-22` `22.23.4-r0` a CVEs
  confirmadas, e o Trivy marcava `FixedVersion=22.23.4-r0`;
- o índice público parava em `22.23.2-r1`, o download de `22.23.4-r0` dava 404 nas duas
  arquiteturas e `apk add` falhava nas duas;
- um commit público de 2026-08-14 remove a receita `nodejs-22.yaml` do Wolfi, o que
  significa que o pacote **não tende a receber** a versão corrigida (§2.4 e X-07 do documento);
- o monitor `tools/wolfi_monitor` lista a linha como "fluxo sem receita" (RUNBOOK, §10).

É o caso 2 da árvore: correção anunciada, não instalável. O que se pode e o que não se pode
fazer:

| Pode | Não pode |
| --- | --- |
| Levar ao owner as opções (mudar o fluxo da imagem para um que tenha receita no repositório público do Wolfi, ou espelhar os APKs travados, ou esperar) | Reprovar menos: baixar o limite de severidade, ligar `--ignore-unfixed` no gate, criar lista de exceção |
| Manter a unidade fora do `stable` enquanto o gate reprova | Promover "com ressalva" |
| Registrar a evidência por run (scan e relatório da promoção) | Usar a decisão de scan como evidência do lote só para destravar a unidade; o próprio roteiro de build diz que ela **não serve para destravar `nodejs22`** (`build-scan-publish-dev-roteiro.md`, §7) |

Este capítulo não afirma o estado operacional atual da unidade (qual run falhou, qual
decisão vigora). Esse estado está nos registros do projeto e muda; confira lá antes de agir.
O documento citado é de 2026-11-03 e descreve fatos anteriores à V2 operacional.

### Candidato rota A: Node oficial em APK próprio (#124)

`pipeline/melange/image-base-nodejs-22.yaml` instala sem alteração o executável oficial
22.23.5. Chaves, fingerprints, manifests assinados, hashes dos tarballs e executáveis
ficam em `pipeline/release/nodejs22/`, com proveniência da Claude OP 4
(`eb9b90d13e597d00adb2716bf9047c7c6e235b89`). O nome próprio não recebe advisories Wolfi
por inferência. Trivy permanece; zero achados nele não basta para esse pacote.

O build existente acrescenta o gate `pipeline/scripts/node_gate.py`, só quando a seleção
resolvida contém Node22. Ele verifica a origem, os digests OCI, config e diffIDs, ownership
APK e exatamente um Node em `/usr/bin/node`. Importa o manifest verificado e executa o
digest imutável retornado pelo Docker (manifest ou config), confrontando versão, arquitetura e hash de `/proc/self/exe` com o arquivo
pinado extraído. O inventário Syft de todos os ELF também procura Node renomeado. Como o catalogador usa
basename como pré-filtro, cópias byte a byte recebem o nome `HASH/node` apenas para
identificação; `identity-paths.json` vincula o hash a todos os caminhos originais, e o
JSON bruto permanece intacto. O scan de vulnerabilidades usa só o executável original. Whiteouts, mudanças de tipo
e links no caminho avaliado falham fechados; a base APK regular usa a última camada.
Syft 1.57.2 e Grype 0.122.0, fixados por digest, analisam somente esse executável isolado;
os JSONs brutos, saídas, exits, versões e hashes do banco acompanham a decisão.
Banco Grype inválido, futuro ou com mais de 72h, identidade inconclusiva, ferramenta com
erro, achados ignorados ou qualquer vulnerabilidade enumerada impedem o avanço.

A atualidade é um controle complementar: o mesmo processo busca e carimba o índice de
releases e o manifest assinado de `latest-v22.x`, valida a origem com as chaves fixadas e
exige concordância entre o latest assinado e o índice. Índice vazio, truncado divergente,
duplicado, futuro, captura com mais de 24h, falha de rede ou assinatura reprovada são
inconclusivos. Qualquer release estável mais nova, mesmo sem marcador de segurança,
bloqueia o candidato. `CURRENT` não significa ausência de vulnerabilidades. O controle
22.23.2 e o candidato 22.23.5 usam o mesmo mecanismo, sem PASS especial por versão.

O laboratório enumerou 7 das 22 CVEs conhecidas no controle vulnerável. As 15 restantes,
sem faixas de versão utilizáveis na coleta, continuam no inventário histórico
`pipeline/release/nodejs22/coverage/expected-cves-control-b.tsv`. A atualidade bloqueia
releases antigas sem afirmar matching dessas CVEs. Não há PURL inventado, transformação
do resultado de scanner nem allowlist para obter zero. Dependências embutidas seguem o
ciclo de atualização do Node; seu inventário histórico permanece em `coverage/`.

O fechamento da cobertura embutida exige também
`pipeline/release/nodejs22/coverage/assessment.json`. Esse arquivo contém fatos e
provas, sem campo de aprovação: dois hashes ELF, arquiteturas, o inventário observado
de `process.versions`, 21 componentes e referências das avaliações existentes. O gate
confronta esse inventário com o processo medido e vincula a decisão aos digests de
índice, manifest e config da imagem. `process.versions` não é um SBOM exaustivo de todas
as cópias internas; a cópia separada de zlib no V8 recebe prova explícita.

O workflow passa `--source-revision "$DISPATCH_SHA"`. O CLI exige que o assessment seja
o arquivo regular versionado nessa revisão, com conteúdo idêntico ao blob Git, e que
`HEAD` corresponda à revisão. Assim, o input acompanha o código revisado sem registrar
o SHA do futuro commit dentro de si próprio. Hashes preservam integridade; não
autenticam sozinhos a origem nem substituem a revisão do commit. Para as três fontes C
materiais de zlib, o gate obtém por HTTPS os blobs primários em URLs de commit completo
permitidas e confronta bytes, SHA-256 e Git blob SHA. Falha de obtenção, redirecionamento
ou divergência torna a análise inconclusiva. Referências com `content_b64: null`
preservam fontes e hashes históricos, mas não dão fechamento automático.

A matriz finita dos 21 componentes e os pacotes anteriores continuam identificados em
`review_basis`, com seus hashes e limites. A prova `unresolved_v1` indica que o gate
ainda não deriva fechamento automático daquele material; ela não revoga a avaliação
finita já feita nem exige refazer 21 auditorias. Um tipo de prova desconhecido, um
componente ausente ou evidência insuficiente resulta em `INCONCLUSIVE`, nunca em
ausência de vulnerabilidades. Não se aceita uma conclusão `approved` ou uma ausência
de exploração como prova de que o componente não é afetado.

No candidato 22.23.5, a CVE-2026-27171 permanece materialmente identificada nas duas
cópias zlib dos dois ELF oficiais: as quatro funções exportadas de combinação de CRC
contêm o laço com deslocamento aritmético e saída somente em zero, sem a guarda de
comprimento negativo da correção upstream. O detector confronta os corpos completos
com os símbolos dinâmicos e com oito fingerprints de operações afetadas fixados no
código. Esses fingerprints só detectam a operação conhecida; uma função diferente não
recebe aprovação por não coincidir. O achado tem escopo de componente e condição de
chamada nativa `len2 < 0`; alcance por API JavaScript normal não foi demonstrado. Essa
limitação não apaga o achado. A fonte CNA registra Low 2.9; a classificação Medium da
consulta histórica permanece preservada separadamente.

Os oito avisos Low OpenSSL preservam a revisão de fontes vendorizadas, correções
upstream e condições restritas de API/configuração. Correção não observada nos trechos
examinados não equivale a oito exposições Node.js confirmadas; o contrato automático
mantém essas condições inconclusivas. Os JSONs brutos de Trivy, Syft e Grype permanecem
intactos. Achados derivados das provas aparecem em `manual_findings`, separados dos
matches dos scanners. A política complementar de build rejeita qualquer vulnerabilidade
de componente assim confirmada e retém cobertura inconclusiva; ela não altera os
limiares globais da Factory nem declara uma decisão corporativa ou exceção concedida.
O candidato atual permanece retido: cobertura `INCONCLUSIVE` e política `REJECT` pela
operação zlib afetada, mesmo quando os scans do candidato não enumeram CVEs.

A cadeia assinada de SHASUMS vincula tarballs e executáveis oficiais. A resolução da
tag Node para commit e os hashes dos blobs documentam separadamente as fontes GitHub;
não há assinatura individual dessas fontes nem atestado de build fontes→ELF inferido.
Os bytes medidos nas funções dos executáveis fornecem evidência independente da
presença da operação. Os pacotes anteriores e os resultados históricos são
preservados, sem reclassificar consultas de identificadores como scans das imagens.

Ambos os membros preparam `NODE_OPTIONS=--use-openssl-ca`, com o bundle da imagem.
Uma sobrescrita de `NODE_OPTIONS` pelo consumidor sem repetir essa opção pode alterar o
conjunto de CAs utilizado. A validação dirigida deve cobrir HTTPS, `npm ci`, rejeição de
certificados inválidos e build no dev com execução no runtime. O dev padrão não promete
compilar addons nativos: não contém Python, compilador nem headers Node.

O executável oficial é não PIE e não tem chamadas fortificadas; RELRO completo, NX e
canário foram medidos no laboratório. Essa diferença é explícita e não constitui
homologação ou exceção de hardening. Se PIE for requisito obrigatório sem exceção, a
rota A fica bloqueada; a rota B, compilada, é alternativa ainda não medida. A R107
permanece. A implementação e os testes locais não autorizam publicação, assinatura,
registro ou promoção AWS. O PASS técnico do gate não concede essa autorização.

## 7.7 Segredos

- **No repositório e nos logs.** Não há segredo estático: AWS entra por OIDC (token de curta
  duração), e nenhum workflow lê `secrets.*` (a busca `secrets\.` nos YAMLs não acha nada).
  Variáveis de repositório guardam só identificadores (conta, role, bucket, prefixo),
  mascarados com `::add-mask::` antes do uso, e os relatórios publicados trocam esses
  valores por marcadores. Um relatório que ainda tenha um identificador depois da
  sanitização **não é publicado** (`inspect` e `health`).
- **No token OIDC.** Fica em arquivo privado do job, é removido por `trap` ao fim do
  passo e nunca vai a `argv` (`tests/contracts/test_workflow_dependencies.py`, P3-02). Um
  token de registro passado em linha de comando seria legível por qualquer processo do host.
- **No registro público.** O `sign-dev` publica no Rekor. O certificado carrega os nomes do
  repositório e do workflow. A provenance é montada por `build_provenance.py`, que valida
  cada campo para não carregar caminho local ou credencial.
- **Segredo encontrado numa imagem.** O gate `SCAN` reprova qualquer segredo reportado pelo
  Trivy. Remover a causa (arquivo, variável de ambiente, pacote) e reconstruir. Nunca copiar o
  valor para issue, comentário ou log.
- **Credenciais do ECR para consumo.** Use senha temporária de registro **por stdin**, com
  `DOCKER_CONFIG` isolado fora do repositório e removido ao fim, nunca gravada num
  arquivo versionado (ver o roteiro de consumo, capítulo 8).
