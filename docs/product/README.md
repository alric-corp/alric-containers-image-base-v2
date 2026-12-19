# Factory Distroless V2: guia de produto

Este guia explica o que a Factory Distroless V2 entrega, como consumir as imagens e o que
já foi provado. Ele serve a três públicos: quem consome as imagens, quem acompanha o projeto
(liderança) e quem está entrando no time. Quem mantém e opera a Factory lê o
[guia técnico](../technical/README.md); o [README do repositório](../../README.md) aponta para os dois.

**Como ler o estado.** Cada afirmação sobre o que existe aparece em uma de quatro classes
separadas (seção 7): implementado e integrado, validado offline, demonstrado no DEV, e planejado
ou pendente. Uma classe não implica a seguinte. Onde uma prova tem limite, o limite está escrito
ao lado dela.

## 1. O que é a Factory V2 e o problema que resolve

A Factory V2 constrói, verifica, assina e promove imagens de contêiner *distroless* (sem shell,
sem gerenciador de pacotes e sem as ferramentas de uma distribuição completa) para linguagens e
runtimes do catálogo. O resultado é um conjunto de imagens pequenas, com cadeia de custódia
verificável, que times de aplicação usam como base no `FROM` do seu `Dockerfile`.

O problema central é a **entrega por release unit**. Uma release unit é o par formado por uma
imagem de execução (*runtime*) e a sua variante de preparação (*dev*), tratado como um bloco
único. Cada unidade é construída, verificada, aprovada e promovida por conta própria. Por isso a
falha de uma unidade (um pacote que sumiu do repositório upstream, uma vulnerabilidade com
correção disponível) não impede que as outras sigam até o consumo. O que o produto garante e o
que ainda não garante sobre esse isolamento está na seção 8.

Benefícios concretos:

- **Pin por digest.** Cada imagem é consumida por um endereço imutável (`@sha256:...`), não por
  uma tag que muda.
- **Evidência por imagem.** Assinatura, inventário de componentes (SBOM) e resultado de scan ficam
  presos ao mesmo digest que o time consome.
- **Promoção explícita.** Nada vira `stable` sem a aprovação registrada de uma release e sem os
  verificadores aprovarem o digest.
- **Duas arquiteturas.** O build produz `linux/amd64` e `linux/arm64` no mesmo índice.

### 1.1 Visão geral

```mermaid
flowchart LR
    CAT["Catálogo<br/>12 unidades, runtime e dev"] --> BLD["Construir e verificar<br/>apko, SBOM, scan"]
    BLD --> PUB["Publicar por digest<br/>registro privado DEV"]
    PUB --> SIG["Assinar<br/>Cosign keyless, SBOM, proveniência"]
    SIG --> REL["Registrar a release e aprovar por política<br/>consumer smoke e gates"]
    REL --> PRO["Promover<br/>tag stable e recibo"]
    PRO --> APP["Aplicação consome<br/>pelo digest e verifica"]
    REL -.-> HLT["Leitura independente e saúde<br/>só leitura"]
```

*Legenda:* as caixas contínuas são a cadeia, uma etapa por workflow. A linha tracejada só lê.
*Explicação:* a imagem só chega a quem consome depois de passar por todas as etapas, e cada etapa recusa em vez de
seguir quando a evidência anterior não existe. A figura mostra o desenho, não o que já foi demonstrado: a seção 7 diz
o que foi.

A V2 é uma reescrita, não uma migração da V1. A V1 foi aposentada na AWS pelo Owner em 2026-10-23
e este guia não herda comportamento dela: cada capacidade descrita aqui tem prova na V2.

## 2. Catálogo atual

O catálogo tem **doze unidades e 24 artefatos** (dois por unidade). A fonte é o código
([`src/distroless_factory/catalog/units.py`](../../src/distroless_factory/catalog/units.py)) e o
arquivo [`infra/catalog/artifacts.json`](../../infra/catalog/artifacts.json), que o teste de
paridade mantém iguais. A decisão está no [ADR-0003](../adr/0003-catalogo-de-nove-unidades-de-dois-membros.md) e,
para `go1-27`, `nodejs26` e `python3-15`, no [ADR-0004](../adr/0004-catalogo-de-doze-unidades-de-dois-membros.md) (D11).

| Unidade | Runtime | Dev |
| --- | --- | --- |
| `dotnet10` | `dotnet10` | `dotnet10-dev` |
| `go1-25` | `go1-25` | `go1-25-dev` |
| `go1-26` | `go1-26` | `go1-26-dev` |
| `go1-27` | `go1-27` | `go1-27-dev` |
| `java21` | `java21` | `java21-dev` |
| `java25` | `java25` | `java25-dev` |
| `nodejs22` | `nodejs22` | `nodejs22-dev` |
| `nodejs24` | `nodejs24` | `nodejs24-dev` |
| `nodejs26` | `nodejs26` | `nodejs26-dev` |
| `python3-13` | `python3-13` | `python3-13-dev` |
| `python3-14` | `python3-14` | `python3-14-dev` |
| `python3-15` | `python3-15` | `python3-15-dev` |

**`go1-25` tem retirada declarada** (P2.1 da OD-R140, #36/7594327722; fase F1 do plano da #31/7596051000): a linha segue no catálogo, nas receitas e em `infra/catalog/artifacts.json`, mas **não está** em `policies/promotion/DEV.json`, então nada a promove, e a avaliação do relógio a trata como fora do conjunto avaliado, registrando a unidade e o motivo. Nada foi excluído: receitas, rota alternativa, imagens e repositórios ECR ficam até a F3, que é ato do Owner.

Situação no ambiente DEV (detalhes e evidências na seção 7): **oito unidades chegaram a `stable`
e uma, a `nodejs22`, está bloqueada.** O build da `nodejs22` falhou porque a versão corrigida do
pacote `nodejs-22` que o scan exige não está publicada no repositório de pacotes (o diagnóstico
concluiu que a receita saiu do repositório upstream). A integração candidata da rota A usa o binário oficial 22.23.5 em APK próprio
`image-base-nodejs-22`, sobre Wolfi, com gate complementar fail-closed. Ela ainda requer
revisão e CI; a parada R107 e a pendência de hardening permanecem. A política de scan
não foi relaxada e a unidade não conta como promovida. Por isso o placar é **8/9**, nunca 8/8, nas nove
unidades de antes da D11. As três da D11 (`go1-27`, `nodejs26` e `python3-15`) ainda não têm repositório nem
cadeia no DEV: os repositórios vêm do apply depois da revisão (D17), e a primeira cadeia de cada uma segue a
autorização permanente da cadeia DEV.

Uma seleção só vale com unidades completas: pedir `python3-13` sem `python3-13-dev` é recusado
como unidade incompleta, e nenhuma seleção parcial é devolvida.

## 3. Como consumir uma imagem pelo digest

### 3.1 Regras

1. **Fixe o digest do índice**, não a tag. A tag `stable` é um ponteiro mutável, que só se move
   quando uma promoção termina. Um digest é o conteúdo; ele nunca muda.
2. **Use a variante certa.** `-dev` é para preparar a aplicação (instalar dependências, compilar,
   gerar bytecode). A imagem final da sua aplicação parte do **runtime**, sem ferramentas de build.
3. **Não espere shell na imagem final.** Imagem distroless sem shell não é defeito.
4. **Rode como o usuário não privilegiado `10000:10000`** e, quando possível, com sistema de
   arquivos somente leitura, sem capabilities e sem rede.
5. **Acesso.** As imagens ficam em um registro privado (Amazon ECR, ambiente DEV). Quem consome
   precisa de uma permissão de leitura concedida pelo time responsável e autentica o `docker`
   no registro por senha temporária via entrada padrão. O endereço do registro é parâmetro do seu
   ambiente, não está neste repositório.

### 3.2 Exemplo mínimo

Digests reais da release `r43631324998-a1` da unidade `python3-13`, usados no consumo comprovado
(seção 7.3):

| Membro | Digest do índice |
| --- | --- |
| `python3-13` | `sha256:8292de850e0a6d6286909e320a09cd44c46350581ffa82a831c012b60716eff2` |
| `python3-13-dev` | `sha256:0a9bc1f63854b8c5de388ca61dd8ff56d7c94e9ce61a556cb92dc8b7cd824c4e` |

Cada release tem digests próprios. Antes de adotar uma imagem, obtenha o digest da release
promovida que o time da Factory indicar; não copie estes valores como se fossem sempre os atuais.

Aplicação só com o runtime:

```dockerfile
# REGISTRY é o endereço do registro privado do seu ambiente.
ARG REGISTRY
FROM ${REGISTRY}/image-base-python3-13@sha256:8292de850e0a6d6286909e320a09cd44c46350581ffa82a831c012b60716eff2
WORKDIR /app
COPY --chown=10000:10000 app.py /app/app.py
USER 10000:10000
ENTRYPOINT ["/usr/bin/python3.13", "/app/app.py"]
```

Fluxo runtime/dev em dois estágios: o `-dev` prepara, o runtime executa.

```dockerfile
ARG REGISTRY
FROM ${REGISTRY}/image-base-python3-13-dev@sha256:0a9bc1f63854b8c5de388ca61dd8ff56d7c94e9ce61a556cb92dc8b7cd824c4e AS prepare
WORKDIR /app
USER 10000:10000
COPY --chown=10000:10000 app.py /app/app.py
RUN ["/usr/bin/python3.13", "-c", "import py_compile; py_compile.compile('/app/app.py', cfile='/app/app.pyc', doraise=True)"]

FROM ${REGISTRY}/image-base-python3-13@sha256:8292de850e0a6d6286909e320a09cd44c46350581ffa82a831c012b60716eff2
WORKDIR /app
COPY --from=prepare --chown=10000:10000 /app/app.pyc /app/app.pyc
USER 10000:10000
ENTRYPOINT ["/usr/bin/python3.13", "/app/app.pyc"]
```

O estágio final herda só o runtime e copia apenas o artefato preparado. Ferramentas como `pip`
ficam no `-dev` e não aparecem na imagem final. O roteiro completo, com os comandos de build e a
conferência dos resultados, está em
[`docs/engineering/consumo-python-dev-roteiro.md`](../engineering/consumo-python-dev-roteiro.md).

### 3.3 Como interpretar o resultado

- **Execução ok:** a aplicação do roteiro imprime uma linha JSON com `status=ok`, o Python
  esperado, `uid=gid=10000` e o resultado do cálculo; o processo termina com código 0 e sem saída
  de erro.
- **Digest ausente no registro:** o `describe-images` por digest é feito por repositório. Um digest
  de `python3-14` não existe no repositório de `go1-26`. Isso é esperado e não diz nada sobre `stable`.
- **Atualizar:** o consumidor troca o digest de forma deliberada, depois de a release nova ser
  promovida. Não há atualização automática do seu `FROM`.

Para verificar a assinatura, o SBOM e a proveniência de um digest antes de usá-lo, e para saber como a leitura do
registro é concedida, siga a [jornada do consumidor](../engineering/jornada-consumidor-v2.md). Esse documento é a
fonte desses passos; este guia não os repete.

## 4. Garantias e o que cada uma significa

| Garantia | O que significa | O que **não** significa |
| --- | --- | --- |
| **Assinatura** | A imagem, no digest exato, foi assinada sem chave de longa duração (*keyless*) pelo workflow de assinatura da Factory, com o token OIDC do GitHub e o Sigstore público (Fulcio e Rekor). A verificação confere a identidade exata do workflow e o emissor do token, sem coringa. | Não prova que o código da aplicação é seguro. A assinatura de um lote com várias unidades ainda não existe (seção 7.4). |
| **SBOM** | O build gera um inventário SPDX por arquitetura e um do índice. Eles são anexados ao digest como *attestations* assinadas, junto com a proveniência de build (SLSA). | Não é análise de vulnerabilidade. Lista os componentes. |
| **Scan** | O Trivy, em versão fixa, roda sobre cada imagem. A política DEV reprova vulnerabilidade CRITICAL ou HIGH **com correção disponível** e segredo confirmado. Vulnerabilidade sem correção é registrada com o seu achado, sem afirmar que a imagem não tem CVEs. MEDIUM e LOW ficam no detalhe. | Um scan limpo vale para a base de dados daquele instante. Não é garantia permanente. O scan do build é evidência e visibilidade; o veredito que libera `stable` é o da promoção. |
| **Promoção** | Uma release registrada, aprovada por política (assinatura e scan de cada digest; cobertura e consumer smoke de cada unidade) e validada de novo pelos verificadores de assinatura e scan antes da escrita. A operação termina em um recibo `PROMOTED`. | Publicar uma imagem por digest não é promover. Publicar não autoriza `stable`. |
| **`stable`** | Tag mutável do repositório da imagem, movida só ao fim de uma promoção concluída, apontando para o digest aprovado. Os demais digests do repositório são imutáveis. | Não é o pin de execução. Consumidores devem fixar o digest. |

Os verificadores não aceitam "ausência de evidência" como aprovação: relatório ilegível, de outro
digest ou sem conclusão resulta em recusa, nunca em `PASSED`. O contrato dos dois gates está em
[`docs/engineering/gates-trust-scan-go1-26.md`](../engineering/gates-trust-scan-go1-26.md).

## 5. Fluxo de uma release unit

```mermaid
flowchart TD
    A["1. Selecionar a unidade no catálogo<br/>(runtime + dev)"] --> B["2. Construir<br/>apko, amd64 e arm64, SBOM por arquitetura"]
    B --> C["3. Verificar<br/>scan Trivy, evidência por membro"]
    C -->|falha| X1["Para: nada é publicado<br/>as outras unidades não são tocadas"]
    C --> D["4. Publicar por digest no ECR DEV<br/>(sem tag stable)"]
    D --> E["5. Assinar por digest<br/>Cosign keyless + SBOM + proveniência"]
    E --> F["6. Registrar a release<br/>com as evidências e os digests"]
    F --> G["7. Aprovar por política<br/>consumer smoke e gates de cada digest"]
    G --> H["8. Promover<br/>GO/NO_GO, verificadores de assinatura e scan"]
    H -->|recusa ou falha| X2["Para: stable não se move<br/>estado observável por leitura"]
    H --> I["Recibo PROMOTED e tag stable"]
    I --> J["9. Consumir pelo digest e verificar"]
```

*Legenda:* retângulos são etapas; as caixas "Para" são os pontos de parada seguros. Cada etapa é
um workflow disparado manualmente (`workflow_dispatch`) e cada uma exige a anterior concluída.

**Explicação em texto.** A jornada de uma unidade tem nove passos:

1. **Selecionar.** O operador informa uma unidade do catálogo. O catálogo da CLI instalada dá a
   lista de membros; nenhuma lista fica escrita nos workflows.
2. **Construir.** O `apko` monta cada membro como índice OCI multiarquitetura, com SBOM.
3. **Verificar.** O Trivy pinado escaneia cada imagem e as contagens por severidade viram
   evidência. Achado reprova o job, para que quem disparou veja.
4. **Publicar.** Com `publish=true`, o job de publicação assume a identidade OIDC do repositório e
   grava as imagens por digest. Não existe `stable` nesta etapa.
5. **Assinar.** Assinatura e attestations por digest.
6. **Registrar a release.** Uma release guarda os digests de todos os membros, a origem do build e
   as referências das evidências.
7. **Aprovar por política.** Um consumer smoke roda cada unidade pelos digests registrados, nas duas
   arquiteturas. Depois a aprovação por política confere a assinatura e o scan de cada digest, a
   cobertura e o smoke de cada unidade, e só então grava a aprovação da release. Ninguém aprova à mão: a aprovação dada pelo Owner
   foi retirada (Issue #219).
8. **Promover.** Um preflight GO/NO_GO confere identidade, configuração e plano; a promoção só
   escreve depois disso, e termina com recibo.
9. **Consumir e verificar.** O time de aplicação fixa o digest promovido.

Os arquivos dos workflows ficam em `.github/workflows/`: `build-scan-publish-dev.yml`,
`sign-dev.yml`, `release-register-dev.yml`, `consumer-smoke-dev.yml`, `approve-policy-dev.yml` e
`promote-dev.yml` fazem a cadeia;
`inspect-dev.yml` e `health-collect-dev.yml` só leem. Os demais (`ci.yml` e os de conformidade
S3 e ECR) validam a plataforma.

**Detecção e decisão de ciclo.** Em volta da cadeia há workflows de apoio. `cycle-dev.yml` despacha as etapas em
ordem e para na primeira falha; `cycle-schedule.yml` decide, a cada duas horas, se um ciclo é necessário, registra a
decisão e, com a variável `CYCLE_DEV_SCHEDULE_ENABLED` ligada, despacha o ciclo elegível; `cycle-observe-dev.yml`,
`cycle-facts.yml` e `self-healing-detection-dev.yml` observam e coletam evidência sem promover nada. Todos são manuais,
exceto o avaliador agendado. A primeira execução completa de um ciclo DEV está comprovada pelo run `47062837709`
(`nodejs24`, despacho manual); um ciclo agendado que chegue à promoção **ainda não está comprovado** (seção 7.4). O
catálogo de todos os workflows, com gatilho e
permissões, está no [capítulo 3 do guia técnico](../technical/03-workflows.md).

## 6. Quando algo falha

| Situação | Comportamento | Onde está provado |
| --- | --- | --- |
| Build falha (por exemplo, pacote inexistente) | O job de publicação é pulado e o build não recebe identidade AWS de escrita. Nada é publicado. | Ensaio controlado em `go1-26`, seção 7.3 |
| Scan encontra CVE com correção | O build reprova e a unidade não avança | Política DEV (seção 4) e o caso da `nodejs22` (seção 7.3) |
| Versão corrigida ainda não publicada upstream | A unidade fica bloqueada; não há exceção automática | `nodejs22` |
| Unidade incompleta ou desconhecida na seleção | Recusa, listando todos os problemas de uma vez | Teste offline do catálogo |
| Promoção recusada ou interrompida | `stable` não é movido; a leitura de estado (`inspect`) e a reconciliação descrevem o que existe | Contratos de recuperação em `docs/engineering/` |

Uma falha de build antes da promoção **não** é um estado terminal gravado como `FAILED`: ela é um
resultado de run, sem registro de release.

### 6.1 Decisão de atualização e de falha

```mermaid
flowchart TD
    S["Novo pacote ou CVE publicado upstream"] --> Q{"Existe versão corrigida<br/>instalável?"}
    Q -->|sim| R["Atualizar a definição da unidade<br/>por PR revisado"]
    R --> B["Nova release: construir, verificar,<br/>assinar, registrar, aprovar, promover"]
    B --> OK["Aplicação atualiza o digest fixado"]
    Q -->|não| BLK["Unidade bloqueada<br/>sem exceção automática"]
    BLK --> W["Aguardar o upstream<br/>ou usar outra unidade"]
    B -->|falha em qualquer etapa| STP["Para na etapa<br/>stable não se move"]
    STP --> INS["Ler o estado<br/>e corrigir a causa"]
```

*Legenda:* o losango é uma decisão; "Para" é um ponto de parada seguro. *Explicação:* uma atualização é sempre uma
**nova release** com um novo digest, e o digest antigo continua válido para quem o fixou. Uma falha antes da promoção é
resultado de run, sem recibo de release. O caso hoje bloqueado por versão corrigida ainda não publicada é o da
`nodejs22` (seção 7.3). Para pinos da receita da rota A do Node existe um caminho mecânico, manual e desligado por
padrão, descrito no [capítulo 6 do guia técnico](../technical/06-atualizar-componentes.md).

## 7. Estado do projeto, em quatro classes

As classes são independentes. "Integrado" não quer dizer "demonstrado", e "demonstrado" não quer
dizer "aceito para sempre". As referências são Issues e comentários do repositório
`alric-corp/alric-containers-image-base-v2` e runs do GitHub Actions.

### 7.1 Implementado e integrado

Está no ramo `develop` (testado por CI):

- O pacote Python `distroless_factory` com domínio puro, casos de uso, adapters e a CLI
  `distroless-factory`, incluindo `units list`, `units validate`, `plan`, `promote`, `reconcile`,
  `register-release` e `approve-by-policy`.
- O catálogo de doze unidades e 24 artefatos e as receitas de build dos 24 membros em
  `pipeline/frameworks/`.
- Os workflows manuais da cadeia DEV, aceitando **qualquer unidade do catálogo**, uma por release
  (Issue #123), e os workflows de leitura.
- O registro de release e a aprovação para **várias unidades** (Issue #117, F-1), sobre o modelo
  de registros, com revisão independente PASS (comentário 6888396471).
- Política de promoção DEV (`policies/promotion/DEV.json`) com as doze unidades. A política HOM
  existe e está habilitada para `dotnet10` e `nodejs24` (a `dotnet10` entrou pelo #450).
- Roteiros e contratos em `docs/engineering/` e decisões em `docs/adr/`.

### 7.2 Validado offline

Exercitado em testes automatizados, sem AWS e sem rede:

- Seleção atômica de unidades, ordem canônica e recusa de seleções incompletas.
- Casos de uso e adapters sobre modelos de referência de S3 e ECR e dublês; registro e aprovação
  de múltiplas unidades, com mutantes de teste mortos pela revisão (comentário 6888396471).
- O comportamento dos workflows é lido estaticamente por testes de contrato.

Validação offline não demonstra conformidade com a AWS real.

### 7.3 Demonstrado no DEV

Executado de verdade no ambiente DEV, com evidência publicada:

- **Cadeia completa de uma unidade, `python3-13`** (release `r43631324998-a1`): publicação,
  assinatura, registro, aprovação e promoção até o recibo `PROMOTED`, com consumo `runtime` e `dev`
  em `linux/arm64`. Marco aceito: [#124, comentário 6887199975](https://github.com/alric-corp/alric-containers-image-base-v2/issues/124#issuecomment-6887199975).
- **Falha controlada em outra unidade.** O run [43643604346](https://github.com/alric-corp/alric-containers-image-base-v2/actions/runs/43643604346)
  fez o build da `go1-26` falhar por pacote inexistente; os digests e estados da `python3-13` foram
  observados intactos depois e o consumo posterior funcionou (mesmo marco).
- **Consumo em `linux/amd64`, sob emulação**, dos mesmos digests: aplicação com resultado
  idêntico. [#124, comentário 6887884670](https://github.com/alric-corp/alric-containers-image-base-v2/issues/124#issuecomment-6887884670).
  Execução amd64 nativa não foi feita.
- **Oito de nove unidades em `stable` no DEV** (as nove de antes da D11), uma cadeia por unidade, registradas no
  [#124](https://github.com/alric-corp/alric-containers-image-base-v2/issues/124): `go1-26`,
  `nodejs24` e `java25` no [comentário 6803475878](https://github.com/alric-corp/alric-containers-image-base-v2/issues/124#issuecomment-6803475878)
  (a `java25` fechou por uma exceção pontual do Owner, decisão 6800773562, que não vale para as
  demais), depois `java21` (6803694960), `dotnet10` (6803960159), `go1-25` (6804208588),
  `python3-14` (6804457636) e `python3-13` (6804855875). Os recibos citados nesses registros vêm
  do relatório do executor; o consumo funcional foi demonstrado apenas para `python3-13`.
- **`nodejs22` bloqueada**, com diagnóstico em [#124, comentário 6806301165](https://github.com/alric-corp/alric-containers-image-base-v2/issues/124#issuecomment-6806301165).
  A rota A candidata empacota o Node oficial 22.23.5. Não há homologação corporativa nem
  exceção concedida para o executável não PIE e sem fortificação. Se PIE for obrigatório
  sem exceção, a rota A fica bloqueada e a alternativa é a rota B, compilada e ainda não medida.
- **Lote de duas unidades (`go1-26` e `python3-14`)**, build, scan e publicação por digest no DEV:
  run [43737597701](https://github.com/alric-corp/alric-containers-image-base-v2/actions/runs/43737597701)
  (#177), sucesso nos jobs de build e de publicação, oito resultados limpos do Trivy, e consumo da
  imagem `python3-14` em `linux/arm64` nativo ([#177, comentário 6898105363](https://github.com/alric-corp/alric-containers-image-base-v2/issues/177#issuecomment-6898105363)).
  Limites: o run usou um ramo candidato que **não está integrado** em `develop`; esse lote não foi
  assinado, registrado, aprovado nem promovido.
- **Primeira execução completa do ciclo DEV e prova D54** (`nodejs24`, D54 de 03/12): o run
  [47062837709](https://github.com/alric-corp/alric-containers-image-base-v2/actions/runs/47062837709), por despacho
  manual autenticado, rodou build, assinatura, registro, smoke, aprovação, promoção para `stable` e leitura
  independente, todos em success, com a release `r47062944127-a1`
  ([#179, comentário 7372105461](https://github.com/alric-corp/alric-containers-image-base-v2/issues/179#issuecomment-7372105461);
  conferência da OP 1 no [comentário 7372109268](https://github.com/alric-corp/alric-containers-image-base-v2/issues/179#issuecomment-7372109268)).

### 7.4 Planejado ou pendente

Não use como pronto:

- **R2 completo** (cenário com várias unidades e falha Python isolada, #112), incluindo a
  demonstração de lote ponta a ponta.
- **F-3 (#119):** veredito da promoção parcial no `promote-dev` e no atestado.
- **Assinatura seletiva por unidade** de uma release ou lote (#178).
- **F-4 (#125):** workflow só de leitura para a leitura independente do estado.
- **12/12 unidades em `stable`**: depende da `nodejs22` e da primeira cadeia de `go1-27`, `nodejs26` e
  `python3-15`, depois do apply dos seis repositórios (D17).
- **HOM** (ambiente de homologação): a fundação está provisionada e o read-back D57 hospedado terminou em PASS (run
  47057470873). Os três workflows de HOM estão instalados (PR #357) e a política de promoção HOM está habilitada para
  `dotnet10` e `nodejs24` (a `dotnet10` entrou pelo #450). A primeira promoção HOM foi executada e aceita (#42): run `promote-hom.yml` `47150577464`, `PROMOTED`
  na leitura independente (aceite no #42, comentário 7399010511). Isso vale para essa unidade e essa release; não use
  HOM como ambiente de consumo.
- **Automação programada:** o avaliador agendado (`cycle-schedule.yml`) decide, registra e, com a variável
  `CYCLE_DEV_SCHEDULE_ENABLED` ligada (desde 2026-12-03T08:29:20Z, #179, comentário 7372355683), despacha o ciclo
  elegível. O primeiro evento agendado, run `47116615496`, despachou um ciclo de `go1-26` que parou em `HOLD` antes do
  registro porque a `develop` avançou durante o ciclo (#179, comentário 7380229789); esse `HOLD` foi encerrado de forma
  governada (`CLOSED_AFTER_DEVELOP_MOVED`, run `47257725340`, #235, comentário 7399897036). Um ciclo agendado que chegue à
  promoção **ainda não está comprovado**. Rebuild periódico e detecção automática de versões novas não estão em
  operação.

## 8. Limites e riscos conhecidos

- **Isolamento.** Uma falha de build de uma unidade, em um run próprio, não alterou os estados da
  `python3-13` na observação do #124. Isso não prova isolamento universal. Para um **lote** que
  construa várias unidades no mesmo run, o isolamento entre unidades ainda não está contratado nem
  demonstrado (R2). Não presuma que uma falha em um lote deixa as demais unidades do mesmo lote
  intactas.
- **Plataformas.** Consumo comprovado só em `linux/arm64` nativo e `linux/amd64` emulado, e só nas
  imagens citadas.
- **Evidência situada no tempo.** Leituras do registro valem para o momento em que foram feitas.
- **Ambiente.** O único ambiente com imagens promovidas é o DEV. A HOM tem fundação provisionada, sem
  promoção. O registro é privado e o acesso é concedido individualmente.
- **Scan.** Um digest aprovado hoje pode ter CVE publicada amanhã. A atualização é uma nova release.
- **Recuperação.** A leitura (`reconcile --mode inspect`), o reparo (`reconcile --mode repair`) e
  a retomada (`promote --resume`) valem no alcance descrito nos contratos de `docs/engineering/`,
  e só no DEV.

## 9. Perguntas frequentes

**Posso usar a tag `stable`?** Pode, mas ela muda. Para builds reproduzíveis, fixe o digest.

**Preciso do `-dev` em produção?** Não. O `-dev` é só para o estágio de preparação. A imagem final
parte do runtime.

**Minha aplicação precisa de shell.** Imagens distroless não têm. Faça as etapas que precisam de
shell no estágio `-dev` e copie o resultado.

**Uma unidade que preciso está bloqueada.** Hoje é o caso da `nodejs22`. Use `nodejs24` ou aguarde
a revisão, a CI e a decisão do Owner registrada no #124; o candidato local não altera a R107.

## 10. Glossário

| Termo | Significado |
| --- | --- |
| **Release unit (unidade)** | Par runtime e `-dev` do mesmo framework, tratado como bloco único |
| **Runtime / dev** | Imagem de execução / imagem com ferramentas de preparação |
| **Digest** | Hash `sha256` do conteúdo; endereço imutável de uma imagem |
| **Índice (OCI index)** | Manifesto que aponta uma imagem por plataforma (`amd64`, `arm64`) |
| **Release** | Registro que liga os digests de todos os membros de uma unidade às suas evidências |
| **Lote** | Execução que constrói duas ou mais unidades no mesmo run |
| **`stable`** | Tag mutável movida só ao fim de uma promoção concluída |
| **Promoção** | Operação que verifica assinatura e scan, e então move `stable` |
| **SBOM** | Inventário de componentes da imagem (formato SPDX) |
| **Attestation** | Declaração assinada anexada a um digest (SBOM, proveniência) |
| **Keyless** | Assinatura sem chave de longa duração, com identidade do workflow |
| **Distroless** | Imagem sem shell nem gerenciador de pacotes |
| **DEV / HOM** | Ambiente de desenvolvimento (ativo) / homologação (fundação provisionada, sem promoção) |
