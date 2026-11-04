# Destino dos itens herdados da M4-09 (IN-18)

| Informação | Valor |
| --- | --- |
| Data | 2026-11-02 |
| Estado | **PROPOSTA para revisão.** Dá a cada item herdado da M4-09 um destino explícito, sem transformá-lo em requisito da V2. Não decide nada pelo owner, não aprova exclusão e não altera outro repositório |
| Task | IN-18, Issue [#58](https://github.com/alric-corp/alric-containers-image-base-v2/issues/58); roadmap M4-09 |
| Base | `66c57a7e1cae62dac6327dbd1b247fc4311b4028`, o `develop` local desde 2026-11-02 |
| Autoria | Claude Code, pelo [IMPLEMENTATION_REQUEST](https://github.com/alric-corp/alric-containers-image-base-v2/issues/58#issuecomment-6585504902) de 2026-11-02 |
| Revisão | Codex, REVIEW_RESULT no SHA exato; aceite e decisões são do owner |
| Escopo de arquivos | só este documento, novo. O roadmap e o quadro têm só o integrador como escritor; o que parecer necessário neles está no §6 como emenda proposta |

## 0. Como ler

### 0.1 Estados de um destino

| Estado | Significado |
| --- | --- |
| **pendente** | a decisão é do owner e ainda não foi registrada. O item fica com a decisão nominal (DEC-xx) e as opções |
| **proposto** | recomendação desta nota ou do levantamento. Não vale como decisão |
| **decidido** | há registro do owner, citado. Só nesse estado uma exclusão conta como aprovada |

Nenhum item desta nota está no estado decidido, exceto a opção A da D4, que é vigente e citada como fato.

### 0.2 Citações

Uma citação tem a forma `{ALIAS:linhas}`. Os aliases `V2@` apontam para arquivos no objeto Git da base. Os aliases `PKG` apontam para arquivos do pacote do levantamento `backlog-v2-20261031T0338Z`. O SHA-256 de cada arquivo está fixado abaixo, e o `SHA256SUMS` do pacote, `51e0c3e360773788f33c3e7084651de683fd2d427e660802e3fb35cdc9895121`, confere em todas as entradas.

| Alias | Objeto |
| --- | --- |
| `RM` | `V2@66c57a7:docs/engineering/roadmap-v2.md` |
| `PRE` | `V2@66c57a7:docs/engineering/decisoes-pre-v2-00.md` |
| `D4` | `V2@66c57a7:docs/engineering/decisao-d4-build-por-unidade.md` |
| `AC` | `V2@66c57a7:docs/engineering/acordo-de-trabalho.md` |
| `INV` | `V2@66c57a7:docs/engineering/inventario-contratos-v1.md` |
| `DECP` | `PKG:decisoes-pendentes.md`, SHA-256 `92506caf115f95b7ce6e5b63df32ac77462a8a124fc29389f7b5efe4acc6d888` |
| `LEV` | `PKG:levantamento.md`, SHA-256 `85859aa840c4e5d2f43722949a7b039dc7b74d976cf22cf4762c1a235fbd9919` |
| `RAST` | `PKG:rastreabilidade.md`, SHA-256 `2d53125562ba61f7a06b4bbbb213caddc60207e2c0e9e8ff1f77dc14137b5444` |

### 0.3 Leituras do GitHub

Todas foram feitas por GET em 2026-11-02, entre 20:05:22Z e 20:05:47Z, com a identidade do owner. Cada leitura se liga ao repositório que nomeia, conferido pelo `full_name` da resposta (lição 8). As respostas estão no pacote (§8).

| ID | Leitura | Resposta |
| --- | --- | --- |
| GH-01 | repositório `alric-corp/alric-containers-reusable-workflows`, o executor compartilhado | público; branch padrão `main`, não arquivado |
| GH-02 | branch `main` do executor | `fd44ef512cf2e3ef9c65d0c005a9aa878ee26a69`, o pin da V1; `protected: false` |
| GH-03 | proteção do `main` do executor | HTTP 404, "Branch not protected" |
| GH-04 | rulesets do executor e regras que valem no `main` | listas vazias |
| GH-05 | PR #152 da V1 | "docs: move consumer portal to private external repository", fechado em 2026-10-18 com o merge `87e59b4`. O portal Docusaurus saiu de `docs/alric-users-doc-containers` para o repositório privado `alric-corp/alric-containers-docs-external` |
| GH-06 | alertas abertos do Dependabot na V1 (`alric-corp/alric-containers-image-base`) | 0 |
| GH-07 | alertas abertos do Dependabot em `alric-corp/alric-containers-docs-external` | HTTP 403, "Dependabot alerts are disabled for this repository" |
| GH-08 | Issues #34 (IN-16), #23 (CL-15) e #12 (IN-11) | abertos. O #12 §10 registra que, em 2026-10-26, o owner deu a D4 como decidida |

As respostas valem para o instante da leitura. A nota não infere delas mais do que dizem (lição 2): o 404 diz que não há proteção de branch, as listas vazias dizem que não há ruleset, e o 403 diz que os alertas estão desligados naquele repositório. Nenhuma delas diz quantas vulnerabilidades existem no site.

## 1. Escopo

**Itens**, pelo #58 §4 e pela M4-09 {RM:123}:

- **IH-01:** a D12, SBOM Analytics e HGC-04 na V2 ou não;
- **IH-02:** o `main` do executor compartilhado sem proteção;
- **IH-03:** os alertas do Dependabot do site;
- **IH-04:** a opção C futura do executor, como proposta posterior (DEC-25), com a opção A da D4 vigente.

A M4-09 lista os três primeiros. O IH-04 vem do #58 §4.

**Fora:**

- a auditoria da V1 ou do site;
- implementar analytics;
- alterar outro repositório;
- a fatia F0 não commitada e a custódia dos artifacts da V1, que são da IN-16 ([#34](https://github.com/alric-corp/alric-containers-image-base-v2/issues/34));
- o contrato de build e o pin do executor, que são da CL-15 ([#23](https://github.com/alric-corp/alric-containers-image-base-v2/issues/23));
- mudar contratos, arquivos centrais, o roadmap, o quadro, `src/`, `tests/`, `policies/` ou `.github/`;
- AWS, push, PR, merge e mudança de configuração do GitHub ou de campos do Project.

## 2. Registro item → opções → decisor → destino

| ID | Item | Decisão nominal | Opções registradas | Decisor | Próximo responsável | Destino | Impacto no pronto |
| --- | --- | --- | --- | --- | --- | --- | --- |
| IH-01 | D12: SBOM Analytics e HGC-04 {RM:123} | DEC-18 (D12) {DECP:129-130} | (a) descartar; (b) transplantar depois da entrada em operação; (c) pesquisa ou histórico {DECP:130} {PRE:66} | owner | owner, para registrar a DEC-18; depois o Conductor, se houver adoção | **pendente**. Proposto pelo levantamento: fora da definição de pronto, reavaliar depois da R6 {DECP:130} | nenhum com (a) ou (c); com (b), capacidade nova depois da entrada em operação (§5) |
| IH-02 | `main` do executor compartilhado sem proteção {RM:123} | DEC-30 {DECP:150-151} | uma recomendação registrada: proteger antes de a V2 pinar um SHA novo, com o pin por SHA como mitigação até lá {DECP:151}. A alternativa de não proteger e só revisar cada troca de pin é **proposta** desta nota | owner, como dono do repositório do executor | owner, no repositório do executor; a CL-15 registra o pin | **pendente** | não bloqueia o pronto da V2 enquanto o pin for por SHA completo; a troca de pin passa a depender da DEC-30 (§3.2) |
| IH-03 | alertas do Dependabot do site {RM:123} | nenhuma DEC existente; **D-IN18-1** proposta (§7) | (a) encaminhar ao dono de `alric-containers-docs-external`, que decide ligar os alertas e triar lá; (b) registrar como fora da V2, sem ação; (c) arquivar o site. As três são **propostas** desta nota | owner, como dono do repositório do site | owner | **pendente** | nenhum: o site está fora da definição de pronto da V2 {RM:26}, e a V2 não tem site |
| IH-04 | opção C futura do executor | DEC-25 {DECP:141-142} | A, B e C da D4 {D4:22-24}; A vigente (DEC-01 {DECP:13}); C "depois" {D4:28}; para a C, a recomendação registrada é "só depois de R2" {DECP:142} | owner | owner; depois o dono do repositório do executor e a CL-15 | **pendente**; a A continua **decidida** | nenhum agora; a C só muda como a V2 consome o executor (§5) |

## 3. Critério 1: decisão nominal, alternativas, impacto no pronto e próximo responsável

Cada linha do §2 tem os quatro elementos. O detalhe por item segue abaixo.

### 3.1 IH-01, D12

- **Origem:**
  - a D12 pergunta se o HGC-04 e o Athena entram na V2 ou ficam como pesquisa e histórico {PRE:66};
  - o plano anterior recomendava transplantar o analytics com adapter {PRE:47} e o deixou fora da V2-00 {PRE:84};
  - o roadmap pede a decisão antes da entrada em operação {RM:180}.
- **O que existe:**
  - o HGC-04 é um protocolo offline de custódia, só de teste e não integrado a workflow, na V1 {INV:51};
  - o analytics da V1 é um normalizador SPDX → Parquet, com staging, protocolo de snapshot S3 e rodadas Athena {LEV:169};
  - o bucket da V1 foi destruído {RAST:78}, com a aposentadoria da V1 na AWS (DEC-36 {DECP:22}).
- **Impacto por opção** (lição 1):
  - (a) e (c): nada muda na V2;
  - (b): uma capacidade nova, com contrato, recursos e identidade de produtor próprios, depois da entrada em operação. A identidade de produtor da V2 é só a V2, o que simplifica o vínculo {RAST:108}.

  Nenhuma das três exige trabalho antes da R6.
- **Próximo responsável:** o owner, que registra a DEC-18.

### 3.2 IH-02, proteção do `main` do executor

- **Estado lido:** o `main` está em `fd44ef5`, o pin da V1, sem proteção de branch e sem ruleset (GH-02 a GH-04). É o mesmo estado que o levantamento leu em 2026-10-31 {DECP:151}.
- **Mecanismo e o que ele não cobre** (lição 4). O pin por SHA completo, que a CL-15 vai fixar, garante que a V2 execute o commit revisado. Ele não cobre:
  - a revisão do conteúdo de um SHA novo antes de trocar o pin;
  - a disponibilidade do commit pinado se a história do `main` for reescrita, que esta nota não verificou;
  - nenhuma proteção do repositório do executor em si.
- **Impacto por opção:**
  - **proteger** é trabalho no repositório do executor, que esta tarefa não altera;
  - **não proteger** mantém a mitigação pelo pin e acrescenta a revisão do diff a cada troca de pin.

  Nas duas, a V2 continua pinando por SHA completo.
- **Tempo** (lição 6): a recomendação registrada é proteger antes do próximo pin {DECP:151}. A ordem que importa é proteção, depois a troca de pin.
- **Próximo responsável:** o owner, no repositório do executor. A CL-15 registra o pin que estiver vigente, e não muda a proteção.

### 3.3 IH-03, alertas do site

- **O que mudou desde o registro de origem:**
  - o inventário contava 144 alertas npm no site, quando ele ainda estava na V1 {INV:224};
  - o PR #152 moveu o site para o repositório privado `alric-corp/alric-containers-docs-external` (GH-05);
  - a V1 tem 0 alertas abertos (GH-06), e o levantamento já registrava isso em 2026-10-31 {LEV:109};
  - no repositório de destino, os alertas estão desligados (GH-07).
- **Leitura correta** (lições 2 e 4): os 144 alertas não foram resolvidos; o código deixou de ser monitorado onde está. O número 144 é uma contagem datada, de antes da mudança, e não um teto nem o estado atual (lição 3). A nota não sabe quantas vulnerabilidades o site tem hoje, porque a única leitura possível responde que os alertas estão desligados.
- **Impacto no pronto:** nenhum. O site está fora da definição de pronto {RM:26}, e a V2 não tem site. Pelo critério 2, o item não vira requisito da V2.
- **Próximo responsável:** o owner, como dono do repositório do site, pela D-IN18-1.

### 3.4 IH-04, opção C do executor

- **Estado da D4:**
  - o owner deu a D4 como decidida em 2026-10-26 (GH-08), com "A agora e C depois" (DEC-01 {DECP:13});
  - o documento da D4 na base ainda diz PROPOSTA {D4:6}, e o acordo §12 ainda diz "proposta" {AC:163};
  - o levantamento já registrava essa divergência sem tratar a A como vigente antes de achar a decisão {LEV:210}.
- **O que a C é:** uma API nova do executor para o layout da V2, com trabalho em outro repositório antes de qualquer imagem {D4:24}. Na ordem do levantamento, ela é posterior {LEV:278}.
- **Impacto por opção:**
  - adotar a C depois da R2 muda o consumo do executor e elimina os caminhos herdados da V1 {D4:28};
  - não adotar mantém a A.

  Nenhuma das duas muda o pronto atual.
- **Próximo responsável:** o owner, pela DEC-25. Se adotada, o dono do repositório do executor e a revisão da CL-15.

## 4. Critério 2: exclusões e melhorias opcionais

**Nenhuma exclusão está aprovada nesta nota.**

- **O roadmap** põe o SBOM Analytics, o HGC-04 e o site de documentação fora da definição de pronto "por decisão separada" {RM:26}. Esta nota lê essa frase como condicionada à D12. A DEC-18, que a registra, continua pendente {DECP:129-130}. Até o registro do owner, a exclusão do IH-01 não conta como aprovada.
- **O site** está fora da V2 pela mesma frase. Destinar os alertas dele é decisão do dono do repositório do site (D-IN18-1), não exclusão de requisito da V2.

| Item | Exclusão ou dispensa | Registro do owner | Situação |
| --- | --- | --- | --- |
| IH-01 | fora da definição de pronto | não há; a DEC-18 está pendente | não aprovada |
| IH-02 | não é requisito da V2 | não há; a DEC-30 está pendente | não aprovada; recomendação ao dono do executor |
| IH-03 | não é requisito da V2 | não há; a D-IN18-1 é proposta | não aprovada; recomendação ao dono do site |
| IH-04 | posterior | não há; a DEC-25 está pendente | não aprovada; a A da D4 continua decidida |

**Melhoria opcional não vira requisito externo.** Proteger o executor, ligar os alertas do site e adotar a C são recomendações aos donos desses repositórios. O pronto da V2 não depende delas, exceto onde a nota diz: a troca de pin do executor (IH-02).

## 5. Critério 3: recorte e evidência se houver adoção

Nada aqui inicia execução. Cada recorte só existe depois da decisão do owner.

| Item | Opção que adota | Recorte | Evidência para a alocação futura |
| --- | --- | --- | --- |
| IH-01 | (b) | contrato próprio do analytics na V2: transplante com adapter do normalizador e do staging, com bucket e identidade da V2, depois da entrada em operação | o registro da DEC-18; o dimensionamento de `evidence/` e do bucket; a revisão do contrato antes de qualquer recurso |
| IH-02 | proteger | proteção ou ruleset no `main` do repositório do executor, pelo dono dele | requisição e read-back separados (lição 5): a resposta da aplicação não basta, e a prova é um GET posterior da proteção e das regras do `main`, datado, ligado ao repositório pelo `full_name`; depois, o pin novo registrado na CL-15 |
| IH-03 | (a) | ligar os alertas no repositório do site e triar lá, pelo dono dele | um GET dos alertas abertos depois de ligados, datado; a triagem fica no repositório do site |
| IH-04 | C, depois da R2 | API nova do executor, com outro nome de workflow, no repositório do executor; depois, a revisão da CL-15 para consumi-la | o registro da DEC-25; a R2 cumprida; a revisão no repositório do executor |

**Papéis** (lição 7). Valem os donos atuais:

- o owner, para as decisões e para os repositórios fora da V2;
- o integrador, para o roadmap e o quadro;
- o Conductor, para o despacho.

Nenhum recorte atribui trabalho a um agente em outro repositório sem autorização própria.

## 6. Emendas propostas ao roadmap e ao quadro

O roadmap e o quadro têm só o integrador como escritor, e o acordo e o documento da D4 são arquivos centrais. Nada abaixo foi feito.

| ID | Onde | O que muda | Condição |
| --- | --- | --- | --- |
| ER-01 | roadmap, frase da definição de pronto {RM:26} | dizer que a exclusão do SBOM Analytics e do HGC-04 depende da D12 (DEC-18), pendente | nenhuma; revisão do integrador |
| ER-02 | roadmap, linha da M4-09 {RM:123} | nomear as decisões de cada item: DEC-18, DEC-30, D-IN18-1 e DEC-25, esta como posterior | nenhuma |
| ER-03 | documento da D4 {D4:6} e acordo §12 {AC:163} | registrar a D4 como decidida em 2026-10-26, opção A agora e C depois | nenhuma; o registro do owner já existe |
| ER-04 | inventário §15 {INV:224} | anotar que o site saiu da V1 pelo PR #152 e que os 144 alertas eram de antes da mudança | nenhuma |

## 7. Decisões do owner

**Reutilizadas do levantamento**, sem decisão nesta nota: DEC-18, DEC-25 e DEC-30.

**Já tomadas, usadas como fato:**

- **DEC-01:** D4 = A agora, C depois;
- **DEC-36:** a V1 foi aposentada na AWS, e nada é adotado dela;
- **DEC-04:** os produtores aceitos são só a V2.

**Fronteira:** a DEC-34 (custódia) e a DEC-21 (fatia F0) ficam com a IN-16.

**Nova, proposta porque nenhuma DEC a cobre:**

| ID | Pergunta | Opções | Recomendação | Bloqueia |
| --- | --- | --- | --- | --- |
| D-IN18-1 | Que destino têm os alertas de dependência do site, agora em `alric-containers-docs-external`, onde os alertas estão desligados? | (a) encaminhar ao dono do repositório, que liga os alertas e tria lá; (b) registrar fora da V2, sem ação; (c) arquivar o site | (a). Não muda a V2, e devolve o monitoramento que a mudança de repositório desligou | nada da V2 |

## 8. Fontes e evidências

- **Objetos Git:** os do §0.2, lidos na base por `git show`.
- **Pacote do levantamento:** `backlog-v2-20261031T0338Z`, com os arquivos e hashes do §0.2.
- **Pacote da entrega:** `_out/claude/in18-itens-herdados/`, fora do repositório. Ele contém:
  - o registro de início e os handoffs;
  - as respostas das leituras GH-01 a GH-08;
  - o verificador desta nota e as contraprovas.
- **O que não houve:**
  - nenhuma escrita em outro repositório;
  - nenhuma mudança de proteção, ruleset ou alerta;
  - nenhuma chamada AWS;
  - nenhuma escrita remota além da publicação dos handoffs no #58.
