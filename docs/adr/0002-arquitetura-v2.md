# ADR-0002 — arquitetura modular por capacidades da Factory V2

| Campo | Valor |
| --- | --- |
| Estado | **Aceito** pelo owner em 2026-11-02, pela opção (a) ([OWNER_DECISION no Issue #62](https://github.com/alric-corp/alric-containers-image-base-v2/issues/62#issuecomment-6590091773)) |
| Data | 2026-11-01 |
| Decisores | Owner |
| Autoria desta proposta | GitHub Copilot |
| Contexto factual | Base `64fe48767815449bc79a4f120b5c1ae1c0ce80ff`; referência em [`../engineering/arquitetura-v2.md`](../engineering/arquitetura-v2.md) |
| Substitui | Nada |

## Contexto

A árvore da V2 organiza catálogo, lifecycle e adapters por responsabilidade, com CLI como entrada de processo. O contrato de fronteiras separa módulos puros de drivers com efeitos e reserva uma raiz de composição distinta da CLI. No entanto, a árvore atual no `develop` e a linha documental mais recente não têm todos os componentes previstos nos contratos: `drivers` está vazio além de `__init__.py` e `composition.py` ainda não existe na base factual.

As regras de lifecycle precisam continuar determinísticas e sem I/O; os casos de uso leem portas e executam efeitos na ordem contratada; os adapters traduzem o protocolo da porta; drivers realizam efeitos concretos. A composição futura deve conectar essas peças sem fazer o domínio importar infraestrutura.

O ADR-0001 tem finalidade distinta: adota ADR-0010 e ADR-0011 como requisitos para a V2, autoriza implementação apenas dentro do escopo V2 e preserva a V1 inalterada. Este ADR não o altera nem o substitui.

## Decisão

Adotar uma arquitetura modular organizada por capacidades e com fronteiras explícitas:

1. regras de domínio permanecem puras e recebem dados completos como valores;
2. casos de uso orquestram regras e efeitos por Protocols;
3. adapters traduzem entre contratos de porta e protocolos de transporte, sem SDK concreto;
4. drivers implementam os efeitos concretos com concessões de import explícitas por módulo;
5. uma raiz de composição conecta portas, adapters, drivers e casos de uso; a CLI é seu único consumidor;
6. imports respeitam a direção registrada na referência de arquitetura e verificável por AST;
7. a evolução adiciona módulos às capacidades existentes, ou uma nova capacidade quando a responsabilidade justificar; não exige reorganização preventiva do código.

Esta decisão não afirma que os módulos futuros já estão implementados ou integrados.

## Alternativas consideradas

| Alternativa | Tratamento |
| --- | --- |
| Aplicar um template Clean rígido com camadas e diretórios universais | Não proposto: não é necessário para expressar as fronteiras atuais e poderia impor movimentação sem requisito funcional. |
| Concentrar regras, portas e composição na CLI | Não proposto: amplia o ponto de entrada e mistura apresentação, domínio e montagem. |
| Permitir que regras ou casos de uso importem drivers concretos | Rejeitado nesta proposta: acopla decisões e orquestração a efeitos e impede a substituição por portas injetadas. |
| Introduzir framework de DI, microserviços, plugins, CQRS ou Event Sourcing | Fora da proposta: nenhuma necessidade aprovada exige esses mecanismos. |
| Reorganizar diretórios agora | Não proposto: a ausência de código futuro não constitui justificativa para mover ou renomear módulos existentes. |

## Consequências

**Positivas:**

- limites de efeito e dependências ficam explícitos e passíveis de teste;
- testes de regras podem operar com valores, enquanto casos de uso usam portas substituíveis;
- a composição é um ponto único de ligação entre contratos e mecanismos concretos;
- novas capacidades podem crescer sem tornar a CLI ou um pacote comum o centro do domínio.

**Custos e limites:**

- uma porta nova e seu adapter/driver exigem decisão de propriedade, concessão e teste;
- AST verifica imports e alguns padrões sintáticos, não correção semântica ou comportamento de rede;
- integração das implementações, ativação no CI e contraprovas exigem tarefas próprias;
- detalhes ainda não aprovados permanecem fora de CI obrigatório até decisão explícita.

## Escopo e compatibilidade

- Não muda interfaces ou comportamento de runtime.
- Não remove nem altera `v1_promotion`; KI-28 e CL-12 continuam como destinos registrados.
- Não afirma que a falta de `drivers` ou `composition.py` no `develop` seja um defeito.
- Não altera regras do ADR-0001, nem declara concluída a IN-14.
- Não autoriza reorganizar diretórios, introduzir dependências ou implementar contraprovas.

## Adoção

**Aceito pelo owner em 2026-11-02** ([OWNER_DECISION no Issue #62](https://github.com/alric-corp/alric-containers-image-base-v2/issues/62#issuecomment-6590091773)).

O que o aceite muda: o ADR passa a ser a referência da arquitetura da V2, e [`../engineering/arquitetura-v2.md`](../engineering/arquitetura-v2.md) descreve os estados factuais e a direção que ele adota. O aceite não faz os módulos futuros existirem: o que não está integrado continua não integrado.

O que o aceite não muda:

- As regras de CI obrigatórias continuam limitadas às já aprovadas e vigentes, que hoje são os testes de fronteira da suíte. O mecanismo que bloqueia é a falha desses testes quando a suíte roda no CI (tarefa IN-13, registrada nos Issues do projeto e fora deste repositório). Isso não cobre um required check de branch protection, que depende da DEC-31 e continua não decidido por este ADR.
- Transformar em gate os controles ainda propostos e implementar as contraprovas ficam para tarefa própria, depois do primeiro run na AWS DEV. Até lá, a especificação dos controles continua descrevendo propostas, e nenhuma é obrigatória por este aceite.
- Nada muda no runtime, no `v1_promotion` nem no ADR-0001, que mantém sua finalidade anterior.
- O ADR não cobre o índice `docs/adr/` (IN-14, #29), o `CONTRIBUTING.md` nem o `AGENTS.md`.

## Referências

- [`../engineering/arquitetura-v2.md`](../engineering/arquitetura-v2.md), estados factuais, capacidades e dependências.
- [`../engineering/arquitetura-v2-verificacoes.md`](../engineering/arquitetura-v2-verificacoes.md), especificação dos controles e contraprovas futuras.
- [`../engineering/decisoes-pre-v2-00.md`](../engineering/decisoes-pre-v2-00.md), orientação inicial da V2.
- CO-02, CL-05A, CL-08, CL-09 e CL-13, conforme status e seções indicados na referência de arquitetura.
