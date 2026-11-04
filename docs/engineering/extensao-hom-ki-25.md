# Extensão HOM (KI-25): cópia, autoridade e contratos G3/G4/G6

Levantamento offline e documental dos pontos adiados de HOM, transformados em
contrato proposto e recortes de implementação revisáveis, conforme os §2 a §9 do
[Issue #40](https://github.com/alric-corp/alric-containers-image-base-v2/issues/40).
Esta entrega é análise; ela não implementa cópia, não aprova Settings nem revisor,
não altera portas, contratos ou arquivos centrais e não escolhe arquitetura pelo
owner. As interfaces G4 e G6 ficam definidas **só** aqui, para a KI-28 (#43)
consumir sem redefinir.

Base: `66c57a7e1cae62dac6327dbd1b247fc4311b4028` (o `develop` local).

## 0. Convenção de rótulos

Cada linha e cada afirmação deste documento carrega um rótulo de estado, para
separar o que já é contrato do que é proposta do autor, premissa, dado
indisponível ou decisão do owner:

| Rótulo | Significado |
| --- | --- |
| `[C]` requisito contratado | já normativo numa fonte da base, citada no objeto Git |
| `[P]` proposta do autor | desenho que este documento propõe; exige decisão antes de valer |
| `[A]` premissa | hipótese de trabalho declarada, não confirmada por fonte |
| `[D?]` dado indisponível | depende de contrato ou release que ainda não existe |
| `[OWNER]` decisão do owner | fica com o owner; este documento não a toma |

Nada aqui é dado como implementado ou validado na AWS, e nenhuma alternativa
aparece como escolhida.

## 1. Fontes e rastreabilidade

Todas na base `66c57a7e`, resolvidas por caminho relativo existente:

- CL-05A — [`contrato-casos-de-uso-cl-05.md`](contrato-casos-de-uso-cl-05.md),
  §4 (sequência de efeitos e admissão, linha 1b `COPY` HOM), §6 (lacunas
  G1–G6, com G3/G4/G6) e §8 (capacidades adiadas `[A]`).
- CL-13 — [`contrato-registry-ecr-cl-13.md`](contrato-registry-ecr-cl-13.md),
  §1.3 (o que fica fora de DEV e para onde vai) e §12 (respostas Q-C1 a Q-C6).
- CL-10 — [`contrato-ambiente-aws-cl-10.md`](contrato-ambiente-aws-cl-10.md),
  §1.3 (o que a IaC da V2 nunca toca: a conta HOM) e §5 (identidade e sessões).
- Roadmap — [`roadmap-v2.md`](roadmap-v2.md), M2-06, M3-13, M2-07, R3 e D8.
- Contrato G2 — [`contrato-evidencias-g2.md`](contrato-evidencias-g2.md),
  referenciado pela CL-05A §5.3 na reconciliação; citado aqui só como contexto.

Contratos futuros, tratados como perguntas abertas, sem bloquear o levantamento
(§6 do Issue #40):

- [CL-12](https://github.com/alric-corp/alric-containers-image-base-v2/issues/24)
  — publicação e registro de release create-once `[D?]`.
- [CL-14](https://github.com/alric-corp/alric-containers-image-base-v2/issues/25)
  — assinatura, attestations, scan, quarentena e imagem ausente no `verify`
  (G5) `[D?]`. O incremento 1 da CL-14 corre em paralelo (GitHub Copilot) e
  **não é fonte** desta entrega.
- [CL-15](https://github.com/alric-corp/alric-containers-image-base-v2/issues/23)
  — build, envio de camadas e índices, build tags e publicação `[D?]`.

Decisões do owner reutilizadas do levantamento `backlog-v2-20261031T0338Z`
(manifesto SHA256SUMS `51e0c3e360773788f33c3e7084651de683fd2d427e660802e3fb35cdc9895121`),
citadas pelo nome, sem decidir:

- `backlog-v2-20261031T0338Z/DEC-16` — D8: revisor humano em HOM (pendente)
  `[OWNER]`.
- `backlog-v2-20261031T0338Z/DEC-35` — instância Sigstore e attestations do
  GitHub com o repositório da V2 privado (pendente) `[OWNER]`.
- D8 — revisor humano em HOM, do owner antes da conclusão normativa (roadmap
  R3, M2-06, M4-02) `[OWNER]`.

Nenhuma decisão nova é criada: uma só entra, marcada como proposta `[P]`, quando
nenhuma existente a cobre.

## 2. Contexto: o que HOM herda e o que ficou adiado

A CL-13 fecha o subconjunto DEV do `ImageRegistry` sobre o ECR (quatro operações:
`DescribeImages`, `BatchGetImage`, `PutImage`, `DescribeRepositories`). A cópia
entre ambientes e o grafo de referrers foram **adiados** para esta extensão HOM,
com destino explícito em [CL-13 §1.3](contrato-registry-ecr-cl-13.md):
`copy_image`, o grafo de cópia e os referrers (Q-C1 a Q-C6) vão para a "extensão
HOM desta CL, depois de M2-06, M3-13, CL-14 e D4"; HOM é "um segundo destino
(§4.1) e `copy_image`".

A CL-05A §4 já contratou, como capacidade adiada `[A]`, a **forma** da fase de
cópia HOM: a linha 1b `COPY` descreve `copy_image` de toda imagem, `verify` no
destino e **cópia do registro original (G4)**, durável sem autoridade (imagens
por digest e registro create-once), confirmada quando a cópia ocorre sem erro e
os gates do destino aprovam o mesmo digest. A CL-05A §6 registra G3 (agregado),
G4 (registro da release em HOM) e G6 (digest do manifesto) como lacunas com
mudança de interface prevista, mas **não** fecha a assinatura dessas mudanças —
é o que este documento propõe.

## 3. Critério 1 — Matriz G3/G4/G6 e Q-C1 a Q-C6

Cada linha traz fonte, limite atual, proposta de contrato `[P]`, a decisão
necessária e o teste observável (offline, sobre fakes/dublês; nenhum exige AWS).

### 3.1 Lacunas de contrato (G3, G4, G6)

| ID | Fonte | Limite atual | Proposta de contrato `[P]` | Decisão necessária | Teste observável |
| --- | --- | --- | --- | --- | --- |
| **G3** Agregado v2 | CL-05A §6 (G3); §8 ("Agregado v2 persistido" → owner) | `aggregate_ready` é decisão pura; no I1 o relatório traz o valor calculado, nada é persistido e nenhum agregado persistido é prometido | uma escrita **create-once** numa porta de registros existente, com consumidor e formato definidos; o consumidor conhecido é a aprovação HOM, que exige a release inteira em DEV | `[OWNER]` consumidor e formato do agregado persistido (CL-05A §6 G3); enquanto não houver, G3 fica só como cálculo | fake de porta de registros: segunda escrita do mesmo agregado é `ALREADY_PRESENT`; agregado divergente é `RecordConflict`; `aggregate_ready` calculado bate com a release inteira em DEV |
| **G4** Registro da release em HOM | CL-05A §6 (G4); §4 linha 1b `COPY`; CL-13 §1.3, §12 Q-P2 | `ReleaseRecords` é só leitura e **não recebe ambiente**; o `Release` da CL-04 não tem todos os campos do documento original (estado, carimbos, resultados de consumidores, read-back DEV) e não pode regenerá-lo | copiar o **documento original verificado por conteúdo**, sem reserializar a partir do `Release`; confirmar por releitura no destino com o mesmo digest canônico; cópia idêntica já existente é `ALREADY_PRESENT`, divergente é `RecordConflict` (LC-25). Interface na §4 deste documento | `[P]` aprovação da assinatura `copy_release_record` em `ReleaseRecords` (§4); nenhuma decisão de owner isolada além de DEC-16 e das alternativas de cópia (Q-C6) | fake entre dois ambientes: cópia por conteúdo preserva bytes; releitura no destino tem o mesmo digest canônico; cópia idêntica → `ALREADY_PRESENT`; conteúdo diferente no mesmo rid → `RecordConflict` |
| **G6** Digest do manifesto v1 | CL-05A §6 (G6); §8 (`PlanRecovery` é `[A]`) | `ReleaseRecords.release` devolve só o `Release`; `recovery_target` exige o **digest canônico** do documento completo, calculado na mesma leitura imutável, nunca a partir do `Release` | a mesma leitura que produz o `Release` da validação devolve também o digest do documento original completo, vinculado à `ReleaseRef`. **G4 e G6 cabem numa única mudança em `ReleaseRecords`** (§4) | `[P]` aprovação da assinatura conjunta G4+G6 em `ReleaseRecords` (§4); `PlanRecovery` segue `[A]`, dependente de R2/G5 e do owner | fake: uma única leitura devolve `(Release, digest)`; o digest é o sha256 do JSON canônico do documento completo; recalcular a partir do `Release` diverge e é rejeitado |

### 3.2 Perguntas de cópia (Q-C1 a Q-C6)

Fonte: [CL-13 §12](contrato-registry-ecr-cl-13.md) (respostas do KI-07, todas
"adiada" para esta extensão) e §1.3 (destino). As primitivas por objeto já estão
verificadas no KI-07; o que falta é o **grafo** e a **confirmação**.

| # | Pergunta (resumo) | Fonte / limite atual | Proposta de contrato `[P]` | Decisão necessária | Teste observável |
| --- | --- | --- | --- | --- | --- |
| **Q-C1** | o grafo da cópia completa | CL-13 §12: adiada; depende da profundidade que os gates de trust da CL-14 exigem (H-16) e do grafo de uma release real da V2 (D4); primitivas já verificadas | `copy_image` percorre o grafo (índice → filhos → referrers) com profundidade definida pela CL-14; cópia por digest, create-once por objeto | `[D?]` profundidade de trust (CL-14) e forma do grafo de uma release real (D4); `[OWNER]` D4 | dublê roteirizado do ECR: dado um índice com N filhos e R referrers, `copy_image` emite exatamente as primitivas por objeto, na ordem filhos-antes-do-índice (PI-06) |
| **Q-C2** | "já presente" na idempotência | CL-13 §12, §9: a API não tem consulta do grafo inteiro; "presente" se define por primitivas por objeto; a idempotência atual pularia referrers de uma cópia parcial (E-27) | "presente" definido por verificação por objeto do grafo esperado, não pelo índice isolado; uma cópia parcial não conta como presente | `[P]` definição de "grafo esperado" depende de Q-C1; sem owner isolado | dublê: índice presente mas referrer ausente (E-27) não é tratado como já copiado; a cópia completa o grafo |
| **Q-C3** | build tag no destino | CL-13 §12, §11.3: adiada; DEV não escreve build tag; K-09 mede H-06 sem custo extra para informar a extensão | HOM não depende de build tag para confirmar; a confirmação é por digest (Q-C5) | `[D?]` resultado do K-09 (H-06); `[P]` sem build tag no caminho de confirmação | dublê: confirmação da cópia independe de qualquer build tag no destino |
| **Q-C4** | ordem | CL-13 §12, §1.3: adiada; verificado é filhos-antes-do-índice (PI-06); a ordem dos referrers fica para a conformidade HOM | manter filhos-antes-do-índice; ordem dos referrers definida pela conformidade hospedada HOM `[D?]` | `[D?]` conformidade HOM (M3-09/HOM) | dublê: a sequência emitida respeita filhos-antes-do-índice; a ordem dos referrers é parametrizável até a conformidade fixar |
| **Q-C5** | quem confirma a cópia | CL-13 §12, §1.3: adiada; necessariamente um **caminho de leitura separado**, no próprio `copy_image` ou nos gates do destino, porque o ECR não tem chamada que confirme um grafo | a confirmação é um read separado por objeto (não um retorno de escrita), executado por `copy_image` **ou** pelos gates do destino, sobre o mesmo digest — alinhado à barreira por fase da CL-05A §4 | `[P]` escolher onde fica a confirmação (dentro de `copy_image` vs. gates do destino); `[OWNER]` se mudar o contrato de gates | dublê: a confirmação lê cada objeto por digest após a escrita; retorno de `PutImage`/`copy` sozinho nunca confirma (CL-05A §4, fase "COPY") |
| **Q-C6** | cópia entre contas/regiões | CL-13 §12, §1.3: adiada; a replicação do ECR é alternativa do lado do servidor, a avaliar contra a barreira e as fases (G3, G4) antes de qualquer desenho de cliente; CL-13 Q-C6 cópia pelo cliente vs. replicação do ECR | duas alternativas, nenhuma escolhida: **(a)** cópia pelo cliente (controle total da barreira por fase e da ordem, custo de implementar o grafo) e **(b)** replicação do ECR do lado do servidor (menos código, mas a barreira por fase e a confirmação G4 passam a depender da semântica da replicação) | `[OWNER]` escolher (a) cópia pelo cliente ou (b) replicação do ECR, avaliada contra G3/G4 e a barreira por fase (CL-13 Q-C6) | dublê/documental: cada alternativa mapeada contra as fases da CL-05A §4; a opção (b) só é admissível se preservar confirmação por digest antes dos holds |

## 4. Critério 2 — Cópia de bytes, confirmação do grafo e autoridade, separadas

A CL-05A §4 (linha 1b `COPY`, "sim, sem autoridade") e §6 (G1, G4) já separam
três coisas que esta extensão mantém distintas. HOM nunca mistura **mover bytes**
com **criar autoridade**.

### 4.1 Os três eixos

1. **Cópia de bytes (sem autoridade)** `[C]`/`[P]`. `copy_image` move imagens por
   digest e copia o registro original create-once. É durável, mas **não** admite
   a unidade nem cria stable/recibo. Fonte: CL-05A §4 linha 1b ("durável, sem
   autoridade: imagens por digest e registro create-once"). A matriz de execução
   da CL-05A §5.2 confirma: na fase `COPY`, erro ou gate do destino reprovado
   deixa "imagens copiadas por digest, sem autoridade; stable intacto", recibo
   nenhum (P3), todas `RECUSADA`.
2. **Confirmação do grafo** `[P]` (Q-C5). Um caminho de leitura separado,
   por objeto, sobre o mesmo digest, porque o ECR não confirma um grafo numa só
   chamada. O retorno da escrita não confirma nada (CL-05A §4; CL-13 §12 Q-C5).
3. **Autoridade** `[C]`. A autoridade (holds, `write_stable`, recibo) só nasce
   depois de a cópia e os gates do destino aprovarem. A exclusão de escritores
   (G1, CL-05A §6) é do executor confiável, dentro da trava global do destino,
   com a identidade de execução da V2 — não do caso de uso. A produção da
   `Approval` HOM exige a **release inteira em DEV** (CL-05A §8) e o revisor
   humano da D8 `[OWNER]` (DEC-16).

### 4.2 Aprovações HOM e barreira por fase

- **Barreira por fase (HOM)** `[C]`. A CL-05A §4 fixa, para HOM `[A]`: barreira
  por fase sobre a release inteira. Todos os holds antes da primeira escrita,
  todos os read-backs antes de qualquer recibo, estados finais só depois de
  todos os `PROMOTED`; qualquer falha vale para todas as unidades. A reconciliação
  nunca resolve um `PROMOTED` parcial em HOM (CL-05A §5.3, final).
- **Ordem das fases com a cópia** `[C]`. A cópia (1b `COPY`) e os gates do destino
  vêm **antes** dos holds (fase 2). A confirmação por digest acontece dentro da
  fase `COPY`, antes de qualquer autoridade.
- **Aprovação integral DEV** `[C]`. A aprovação HOM exige a release inteira
  aprovada em DEV (CL-05A §8, "Produção de `Approval` … a aprovação HOM exige a
  release inteira em DEV"). Esta extensão não produz essa aprovação; registra o
  requisito.
- **Revisor humano em HOM** `[OWNER]`. D8/DEC-16: exigir revisor em Settings ou
  automação com aprovação registrada create-once. Fica com o owner, a registrar
  antes de M2-06 (roadmap R3, M4-02). Este documento não escolhe.

### 4.3 Interface G4 e G6 (definida só aqui) `[P]`

A CL-05A §6 prevê que G4 e G6 cabem numa única mudança em `ReleaseRecords`. Esta
extensão propõe a semântica completa, para a KI-28 (#43) consumir **sem
redefinir** (§6 da KI-28: uma proposta consolidada, sem dois escritores do
contrato). A proposta continua `[P]`, com a aprovação do owner pendente; a KI-28
a consome como contrato fixo, sem um segundo escritor.

**Limite atual que motiva o vínculo de ambiente** `[C]`. Na base,
`ReleaseRecords.release(ref)`
([`src/distroless_factory/lifecycle/ports.py`](../../src/distroless_factory/lifecycle/ports.py),
linha 73) recebe **só** a `ReleaseRef` e devolve `Release | None`; a porta não
nomeia ambiente. A CL-05A §6 G6 exige o documento lido **do store HOM**. Para a
mesma `ReleaseRef` presente no DEV e ausente no HOM, uma leitura ligada ao DEV
devolve conteúdo e digest, e a leitura exigida em HOM tem de preservar a
ausência: sem dizer a qual ambiente a leitura se liga, dois consumidores podem
obter conteúdo de ambientes diferentes para a mesma referência. O `copy_image`
([`ports.py`](../../src/distroless_factory/lifecycle/ports.py), linhas 155 a
158) já recebe `source` e `target`; a cópia de **registro** (G4) está hoje fora
de `ReleaseRecords`, que é só leitura e não recebe ambiente.

#### 4.3.1 Vínculo de ambiente (G6) `[P]`

A leitura G6 só é consumível sem um segundo autor se disser **a qual ambiente se
liga e como isso é verificado** (lição 8 do owner). A proposta `[P]`, sem
escolher ainda a forma concreta (owner decide):

- **Entrada.** A leitura recebe a `ReleaseRef` **e** o ambiente de destino da
  leitura, por um dos dois vínculos, equivalentes para o consumidor e
  mutuamente exclusivos numa mesma instância:
  - **(a) ambiente explícito por chamada** — a leitura ganha um argumento
    `Environment` (como `copy_image` já faz com `source`/`target`); a instância
    de `ReleaseRecords` serve qualquer ambiente, e a chamada o nomeia; **ou**
  - **(b) instância vinculada ao destino** — a instância de `ReleaseRecords` é
    construída ligada a um `Environment` fixo (a composição liga uma instância
    por ambiente), e a leitura herda esse vínculo.
  Qual das duas fica `[OWNER]`/integrador; a semântica abaixo vale para as
  duas, e cada uma diz o que a outra exige: **(a)** exige que toda chamada
  nomeie o ambiente e que a composição recuse a chamada sem ambiente; **(b)**
  exige uma instância por ambiente e que nenhuma instância sirva dois ambientes.
- **Verificação do vínculo.** O ambiente lido é observável no resultado: a
  leitura devolve, além de `Release` e digest, o `Environment` efetivo, e o
  consumidor confere que ele é o pedido. É o mesmo princípio da verificação de
  destino da CL-13 §4.2 (ecos conferidos de conta/região), aplicado à leitura de
  registro.
- **Resultado.** Numa só leitura imutável, a tripla `(Release, digest, ambiente)`
  **ou** a ausência confirmada para aquele ambiente:
  - **presente:** `Release`, o digest canônico do documento original completo
    (sha256 do JSON canônico do documento lido, nunca recalculado a partir do
    `Release`, nunca de outra leitura; CL-05A §6 G6), e o ambiente efetivo;
  - **ausente:** ausência confirmada **daquele ambiente** (o `None` atual da
    porta), que nunca é lida como ausência de outro ambiente;
  - **indeterminado:** `Indeterminate`, nunca lido como ausência.
  A ausência num ambiente e a presença noutro são resultados distintos, cada um
  ligado ao seu ambiente (lição 7: todas as formas contratadas de ausência).

#### 4.3.2 Associação da cópia à referência e ao documento (G4) `[P]`

A cópia de registro (G4) é uma operação na mesma porta `ReleaseRecords`,
separada da cópia de imagem (`copy_image`) e sem autoridade (CL-05A §4, fase
`COPY`):

- **Entrada.** A `ReleaseRef`, o ambiente de **origem** e o ambiente de
  **destino** (os mesmos dois vínculos do §4.3.1; na forma (b), as instâncias de
  origem e destino).
- **Associação.** A cópia lê o documento **original verificado por conteúdo** na
  origem — a mesma leitura imutável que produz `(Release, digest, ambiente)` do
  §4.3.1, vinculada à `ReleaseRef` — e escreve esse documento, sem reserializar
  a partir do `Release`, no destino, sob a mesma `ReleaseRef`. O digest canônico
  do documento é o elo: a confirmação relê no destino e exige o **mesmo digest**
  da origem (requisição e read-back são coisas distintas; lição 5).
- **Resultado (create-once).** Cópia idêntica já existente é `ALREADY_PRESENT`;
  conteúdo divergente sob a mesma `ReleaseRef` no destino é `RecordConflict`
  (LC-25). A cópia é durável sem autoridade e não admite a unidade (§4.1).

#### 4.3.3 Oráculos documentais (testes futuros) `[P]`

Para o vínculo de ambiente ser verificável, a proposta fixa dois oráculos, sobre
fakes/dublês entre dois ambientes, sem AWS (a implementação os realiza na KI-28):

1. **DEV presente / HOM ausente.** Para a mesma `ReleaseRef`, o documento existe
   no store DEV e não no store HOM. A leitura G6 ligada ao DEV devolve
   `(Release, digest, DEV)`; a leitura G6 ligada ao HOM devolve a ausência
   confirmada de HOM. Uma nunca é lida como a outra, e o `recovery_target`
   histórico (CL-05A §6 G6) só aceita a leitura ligada ao HOM.
2. **Dois ambientes com conteúdo divergente.** A mesma `ReleaseRef` resolve para
   documentos diferentes em DEV e em HOM (digests canônicos distintos). Cada
   leitura G6 devolve o par `(digest, ambiente)` do **seu** ambiente, e os dois
   digests diferem; a cópia G4 que tentasse gravar o documento da origem sobre um
   conteúdo divergente já presente no destino é `RecordConflict` (LC-25), nunca
   `ALREADY_PRESENT`.

## 5. Critério 3 — O ciclo de apresentação M2-06 ↔ M3-13

O roadmap mostra, na coluna "Depende de":

- **M2-06** (Execução HOM: cópia DEV→HOM, barreira por fase, registro HOM; G3,
  G4) depende de **M3-13, D8**.
- **M3-13** (Ambiente HOM da V2, conta 248908662184, sa-east-1, pela mesma IaC)
  depende de **M2-06**.

Isso é um ciclo **de apresentação**, não uma dependência de execução. Resolvê-lo
por **fase de definição** `[P]`:

- **Fase de definição (contrato/interface).** M2-06 define a **interface** da
  cópia e dos registros HOM (G3/G4/G6, a mudança de porta, a barreira por fase).
  Essa definição é documental e offline; não precisa do ambiente HOM existir.
  É exatamente o que esta KI-25 entrega.
- **Fase de ambiente (IaC).** M3-13 cria o **ambiente HOM** pela mesma IaC
  (extensão da CL-10). A CL-10 §1.3 já declara a conta HOM **fora** do que a IaC
  da V2 toca hoje; estendê-la é uma mudança de IaC, não de caso de uso.
- **Fase de execução.** Só a execução real (apply do ambiente HOM + promoção
  HOM) junta as duas, e isso é `[A]`/`[OWNER]`, fora desta entrega.

Assim, nenhuma das duas precisa da outra **para ser definida**: a interface não
espera o ambiente, e o ambiente não espera o caso de uso. A dependência real é só
na execução, que vem depois. **Não se inventa** dependência de execução entre
elas.

### 5.1 Emenda proposta ao roadmap `[P]`

O roadmap tem **só o integrador** como escritor; esta extensão **não** o edita.
Registra aqui a emenda proposta, para o integrador aplicar se o owner aprovar:

> Em M2-06 e M3-13, trocar a dependência mútua por dependência de **fase de
> definição**: M2-06 "Depende de" a definição de interface (esta KI-25) + D8;
> M3-13 "Depende de" a extensão da CL-10. A dependência M2-06 ↔ M3-13 passa a
> valer **só na fase de execução** (apply HOM + promoção HOM), sem ciclo de
> apresentação.

Esta é proposta `[P]` de emenda; o integrador decide a redação final e o owner
decide o conteúdo das fases de execução.

## 6. Critério do §9 — Entregáveis

### 6.1 Nota de decisão, alternativas e rastreabilidade

Decisões que ficam com o owner, com alternativas e rastreabilidade (nenhuma
escolhida aqui):

| Decisão | Alternativas | Fonte / rastreabilidade | Estado |
| --- | --- | --- | --- |
| Consumidor e formato do agregado persistido (G3) | cálculo só no relatório (hoje) vs. escrita create-once persistida | CL-05A §6 G3, §8 | `[OWNER]` |
| Cópia entre contas/regiões (Q-C6) | (a) cópia pelo cliente; (b) replicação do ECR do lado do servidor | CL-13 §12 Q-C6, §1.3 | `[OWNER]` |
| Revisor humano em HOM (D8) | exigir revisor em Settings vs. automação com aprovação create-once | `backlog-v2-20261031T0338Z/DEC-16`; roadmap R3, M2-06, M4-02 | `[OWNER]` |
| Instância Sigstore/attestations com repo privado | (a) cosign keyless público; (b) attestations do GitHub (Enterprise Cloud); (c) Sigstore privado | `backlog-v2-20261031T0338Z/DEC-35` | `[OWNER]` |
| Onde fica a confirmação da cópia (Q-C5) | dentro de `copy_image` vs. nos gates do destino | CL-13 §12 Q-C5; CL-05A §4 | `[P]`/`[OWNER]` se mudar o contrato de gates |
| Profundidade do grafo e forma da release (Q-C1) | definida pela CL-14 (trust) e D4 (release real) | CL-13 §12 Q-C1 (H-16, D4) | `[D?]`/`[OWNER]` D4 |

### 6.2 Brief de HOM-INFRA (M3-13) `[P]`

- **Objetivo.** Estender a IaC da CL-10 para a conta HOM (248908662184,
  sa-east-1), pela mesma IaC, criando o ambiente HOM: repositórios ECR, buckets
  de registros/conformidade e roles equivalentes aos de DEV, com os nomes e
  convenções da CL-10 adaptados à conta/região HOM.
- **Fonte/limite.** CL-10 §1.3 declara a conta HOM fora do escopo atual; a
  extensão é mudança de IaC. A identidade e as janelas HOM dependem do owner
  (CL-10 §5; roadmap M3-03 análogo).
- **Pronto quando.** read-back do HOM (roadmap M3-13), com conferência
  independente, análogo ao M3-02 de DEV.
- **Fora.** execução/promoção real, AWS, Settings, revisor (D8 é `[OWNER]`).

### 6.3 Brief de HOM-EXEC (M2-06) `[P]`

- **Objetivo.** Implementar `ExecutePromotion` HOM: cópia DEV→HOM por digest,
  barreira por fase sobre a release inteira, registro HOM create-once (G4) e
  digest do manifesto (G6), consumindo a interface definida nesta KI-25 (§4.3).
- **Fonte/limite.** CL-05A §4 (fase `COPY`, barreira HOM), §6 (G1/G3/G4/G6), §8
  (capacidade adiada `[A]`); CL-13 §1.3, §12 (Q-C1 a Q-C6). Depende da definição
  de interface (esta KI-25), de D8 `[OWNER]` e, na execução, do ambiente HOM
  (M3-13).
- **Pronto quando.** R3 (roadmap): execução controlada em HOM + evidência.
- **Fora.** redefinir a interface G4/G6 (vem só desta KI-25); escolher Q-C6 ou
  o revisor D8 (owner); AWS real sem o cutover.

## 7. Verificações do autor (controle)

- Cada citação resolve no objeto Git citado, sobre `66c57a7e`, com as linhas
  existentes; os links relativos (`contrato-casos-de-uso-cl-05.md`,
  `contrato-registry-ecr-cl-13.md`, `contrato-ambiente-aws-cl-10.md`,
  `roadmap-v2.md`, `contrato-evidencias-g2.md`) existem na base.
- Os três critérios do §7 do Issue #40 têm seção própria (§3, §4, §5), e cada
  linha das tabelas tem a decisão necessária ou a fonte que a dispensa.
- Nada é dado como implementado ou validado na AWS; nenhuma alternativa aparece
  como escolhida.
- A interface G4/G6 é definida só neste documento (§4.3), para a KI-28 consumir
  sem redefinir.
- A suíte não é exigida: nenhum teste lê este arquivo. Nenhuma execução de suíte
  foi feita por este autor, por não haver alvo que leia o arquivo novo.
