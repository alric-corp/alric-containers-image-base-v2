# Arquitetura da Factory V2 — referência

| Informação | Valor |
| --- | --- |
| Estado | Referência documental proposta; não reorganiza nem altera código |
| Base factual | `64fe48767815449bc79a4f120b5c1ae1c0ce80ff` |
| Autoria | GitHub Copilot, conforme transferência registrada pelo Conductor no Issue #62 |
| Decisões relacionadas | CO-02, CL-05, CL-08, CL-09, CL-13 e ADR-0001 |
| Revisão e aceite | Codex no SHA exato; aceite final do owner |

Esta referência fixa o vocabulário para descrever a árvore e os contratos existentes. Ela separa o que roda no `develop`, o que está documentado como contrato, o que existe somente em branches e a direção ainda proposta. Não afirma que código de uma branch não integrada já faz parte do produto.

## 1. Estados e evidências

Os caminhos sem uma revisão própria na tabela abaixo referem-se à árvore da base factual indicada no cabeçalho.

| Estado | Evidência | O que se pode afirmar |
| --- | --- | --- |
| Atual no `develop` | Commit `c9111d9c0189676e61e8f89ab1ae8e1b20c12b74`; `src/distroless_factory/`; `tests/architecture/test_boundaries.py` blob `3e352f26af2152a32101dbe99d0064fbb4acd374` | Há `catalog`, `lifecycle`, `adapters` e a CLI. Não há pacote `drivers`. O teste de fronteiras tem nove métodos. |
| Linha documental/contratual fora do `develop` | Commit `14ac194fd59ed978b426a9e5947406fa987284ad`; contratos CL-08, CL-09, CL-11 e CL-13; teste blob `2a4064757fe08afbeb6f0611837d3eabe286d0ab` | A linha contém a camada vazia `drivers/__init__.py` e treze verificações de fronteira. O contrato não equivale a uma implementação integrada. |
| Implementações ainda não integradas | Driver S3: commit `400315ad954e59e7012dabfa6f3393d3f922ade0`; declaração de fronteiras e raiz de composição no teste: commit `30235dddb4be64682fad9c87d4f8176e09c02db6` | O driver concreto de S3 foi registrado em branch; a declaração das fronteiras não significa que `composition.py` exista na árvore factual. |
| Árvore da base desta entrega | `64fe48767815449bc79a4f120b5c1ae1c0ce80ff`; `git ls-tree` e blob `2a4064757fe08afbeb6f0611837d3eabe286d0ab` | Há `drivers/__init__.py`, mas não há `drivers/s3.py`, `drivers/ecr.py` ou `composition.py`; a CLI atual atende ao catálogo. Os treze testes de fronteira estão presentes. |
| Direção contratual | [`contrato-lifecycle-co-02.md`](contrato-lifecycle-co-02.md), [`contrato-casos-de-uso-cl-05.md`](contrato-casos-de-uso-cl-05.md), [`contrato-politicas-relogio-cl-08.md`](contrato-politicas-relogio-cl-08.md), [`contrato-composicao-cli-cl-09.md`](contrato-composicao-cli-cl-09.md) e [`contrato-registry-ecr-cl-13.md`](contrato-registry-ecr-cl-13.md), todos na base | As seções e os cabeçalhos de cada contrato definem seu estado específico. CL-08, CL-09 e CL-13 se identificam como consolidações offline; esta referência não os declara integrados nem altera seu estado. |
| Direção arquitetural adotada | [`../adr/0002-arquitetura-v2.md`](../adr/0002-arquitetura-v2.md), em estado Aceito, e este documento, que a descreve | O ADR-0002 foi aceito pelo owner em 2026-11-02; a direção que ele adota não substitui contratos vigentes nem torna existentes os módulos futuros. |

A falta de `drivers` no `develop` é um fato de estado, não um defeito por si só. O mesmo vale para a falta de `composition.py` na base factual.

## 2. Contratos e fronteiras já descritos

Estas fontes orientam a arquitetura sem alterar os respectivos estados:

| Fonte | Direção documentada |
| --- | --- |
| CO-02 §4 | Regras de `lifecycle` recebem valores e produzem decisões; não chamam portas, não leem ambiente nem relógio. O tempo chega como valor. |
| CL-05A §§1–4 | Casos de uso orquestram leituras pelas portas, decisões pelas regras e efeitos pela ordem contratada. Elegibilidade, holds e transições pertencem às regras. |
| CL-08 §2 | `adapters` é a capacidade pura; `drivers` contém mecanismos concretos de arquivo/relógio. As concessões de import são por módulo, e `drivers.clock` é o único leitor do relógio. |
| CL-09 §§2 e 4 | A raiz de composição é um ponto de entrada separado, importado pela CLI; somente a composição e os drivers podem importar drivers. A composição monta portas e backends. |
| CL-13 | O transporte concreto do ECR fica no driver; o adapter implementa o comportamento da porta por meio do transporte injetado. |
| ADR-0001, finalidade preservada | Adota ADR-0010 e ADR-0011 como requisitos para a V2, autoriza implementação somente no escopo V2 e mantém a V1 inalterada. A autoria deste ADR não o substitui nem o edita. |

O documento [decisoes-pre-v2-00.md](decisoes-pre-v2-00.md) registra a direção inicial de produto por capacidades. Propostas e decisões do owner continuam sujeitas ao estado indicado em suas fontes; esta referência não as transforma em autorização de implementação.

## 3. Organização por capacidades

Os pacotes atuais se organizam pelas responsabilidades de produto, e não por uma árvore universal de camadas:

| Capacidade / ponto | Responsabilidade |
| --- | --- |
| `catalog/` | Modela e fornece o catálogo de unidades de release. É independente do lifecycle e de infraestrutura. |
| `lifecycle/` | Contém identidade, modelos, regras, casos de uso e os Protocols que os casos de uso necessitam. |
| `adapters/` | Converte entre modelos/formatos e implementa comportamentos de portas por meio de transportes explícitos; não importa o SDK nem o driver concreto. |
| `drivers/` | Contém transportes e efeitos concretos, como SDK de cloud, leitura de arquivos e relógio do sistema. Cada módulo recebe concessões explícitas. |
| `cli.py` / `__main__.py` | Interface do processo e sua entrada de módulo. A CLI traduz argumentos e resultados; não concentra domínio ou montagem de infraestrutura. |
| `composition.py` (alvo contratual, ausente da árvore-base) | Único lugar que seleciona e conecta adapters, drivers, regras e portas para uma invocação. A CLI é seu único consumidor. |

Pacotes futuros de build, governança, operações ou analytics só entram quando a capacidade e seu contrato forem autorizados. Não se cria diretório vazio nem se move um módulo atual apenas para fazer a árvore parecer completa.

## 4. Domínio, regras e casos de uso

**Regras puras** calculam decisões a partir de modelos e valores recebidos. Não executam I/O, não leem `.git`, ambiente, relógio, rede ou filesystem, e não importam portas nem casos de uso. Em `lifecycle`, `rules.py` depende de identidade, modelos e catálogo.

**Casos de uso** coordenam a operação: consultam Protocols para obter fatos, chamam regras e executam efeitos na sequência exigida. O caso de uso depende da abstração da porta em `lifecycle/ports.py`, nunca do SDK ou de um driver concreto. O relógio chega pelo `Clock`; a regra recebe o instante como valor.

**Catálogo** permanece uma capacidade independente. Uma regra de lifecycle pode usar os valores/modelos de catálogo previstos no contrato, mas o catálogo não conhece lifecycle, CLI, adapters ou drivers.

## 5. Portas, adapters e drivers

- **Portas** são Protocols orientados à capacidade, mantidos junto ao lifecycle quando pertencem aos casos de uso (`ReleaseRecords`, `UnitStates`, `TerminalReceipts`, `ImageRegistry`, `ArtifactVerifier`, `Clock`, `PolicyProvider`). Elas declaram operações e resultados tipados, não SDKs.
- **Adapters** traduzem a semântica da porta para o protocolo interno de transporte e convertem os retornos em modelos/erros do domínio. Recebem o transporte por composição; não criam clientes externos.
- **Drivers** implementam o transporte concreto ou uma fonte de efeito. A concessão de imports é específica do módulo, não uma permissão geral ao pacote `drivers`.
- **Composição** fornece adapters e drivers às portas e constrói casos de uso. A inversão é feita por injeção explícita e Protocols; não requer framework de injeção de dependência.

Um adapter não concede por si só acesso à rede: o contrato de cada porta e a composição definem o efeito permitido, e o driver implementa o transporte correspondente.

## 6. Direção das dependências

No diagrama, `A → B` significa que A conhece ou depende de B. A parte que menciona `composition.py` é o alvo dos contratos, não a árvore atual:

```text
__main__ → cli → catalog
               └→ composition (alvo; só a CLI importa)
                    ├→ lifecycle.usecases → lifecycle.ports
                    │                    ├→ lifecycle.rules → identity / model / catalog
                    │                    └→ lifecycle.model
                    ├→ adapters → lifecycle
                    └→ drivers → adapters / lifecycle

catalog → biblioteca padrão permitida
lifecycle.rules ↛ ports, usecases, drivers, adapters, CLI ou composição
adapters ↛ drivers, SDK de terceiros ou CLI
drivers ↛ catalog, CLI, composição ou tests
```

Uma capability pura não importa uma capability de efeito. A composição depende das implementações concretas e as injeta; as regras e os casos de uso não recebem dependência de volta da infraestrutura. Não há ciclo de imports.

## 7. Evolução sem template rígido

Para acrescentar comportamento:

1. localizar a responsabilidade na capacidade existente ou propor uma capacidade nova;
2. colocar regras e modelos puros junto à capacidade que os possui;
3. declarar interfaces necessárias aos casos de uso em Protocols; usar adapters para a semântica da porta e drivers para o efeito concreto;
4. conectar as dependências na composição, sem import direto do driver a partir da CLI ou do domínio;
5. atualizar a especificação e os controles de arquitetura por tarefa autorizada;
6. manter mudanças de interface compartilhada sob responsabilidade do integrador e registrar qualquer exceção ao owner.

As regras não obrigam uma árvore Clean Architecture rígida, divisão universal `domain/application/infrastructure`, uma classe por arquivo, nem um adapter para cada tipo. São igualmente não adotados frameworks de injeção, microserviços, plugins, CQRS e Event Sourcing. Uma necessidade concreta pode ser proposta, mas não se infere aprovação arquitetural.

## 8. Propostas pendentes e não adotadas

- O ADR-0002 foi **aceito pelo owner em 2026-11-02**; sua direção descreve a arquitetura da V2, mas não substitui os contratos vigentes nem torna existentes os módulos futuros.
- Novas capacidades de build, governança, operações ou analytics seguem o roadmap e seus próprios gates. A intenção de evolução não autoriza criar agora módulos, diretórios ou integrações.
- A adoção de framework de DI, microserviços, plugins, CQRS, Event Sourcing ou de um template Clean rígido não foi aprovada.
- Pendências e decisões de outros contratos conservam o status e o responsável publicados nas respectivas fontes; esta referência não escolhe alternativas nem converte propostas em requisitos.

## 9. `v1_promotion` e evolução adiada

`V1PromotionReceipt` e a porta `v1_promotion` são contratos herdados preservados no lifecycle. O fluxo `historical_v1=True` é tratado em `recovery_target`; não há fonte de dados V1 na V2 e nenhum caso de uso atual consome essa porta. A decisão de sua substituição ou remoção não pertence a esta arquitetura: o destino registrado é KI-28 (#43) e CL-12 (#24). A presença do tipo não é classificada como defeito.

## 10. Governança documental

O ADR-0002 relacionado foi aceito pelo owner em 2026-11-02. O ADR-0001 mantém sua finalidade anterior. Como `docs/adr/` e seu índice são tratados pela IN-14 (#29), esta entrega cria apenas `docs/adr/0002-arquitetura-v2.md`; a inclusão no índice é para o integrador responsável.

## 11. Evidências de origem

- Árvore atual em `develop`: `c9111d9c0189676e61e8f89ab1ae8e1b20c12b74`.
- Linha CL-08/09/11/13 e fronteiras: `14ac194fd59ed978b426a9e5947406fa987284ad`.
- Base factual desta entrega: `64fe48767815449bc79a4f120b5c1ae1c0ce80ff`.
- Driver S3 em branch: `400315ad954e59e7012dabfa6f3393d3f922ade0`.
- Declaração histórica da raiz de composição e da capacidade `drivers`: `30235dddb4be64682fad9c87d4f8176e09c02db6`.
- As referências normativas completas e seus estados ficam nos contratos citados acima, todos lidos na base factual.
