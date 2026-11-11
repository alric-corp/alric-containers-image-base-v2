# Índice dos ADRs da V2

Cada linha abaixo aponta para um ADR **que existe nesta base**. O estado é o que
está declarado no próprio ADR.

| ADR | Título | Estado |
| --- | --- | --- |
| [0001](0001-v2-adota-adr-0010-e-adr-0011-da-v1.md) | A V2 adota o ADR-0010 e o ADR-0011 da V1 como requisitos | Aceito |
| [0002](0002-arquitetura-v2.md) | arquitetura modular por capacidades da Factory V2 | Aceito |
| [0003](0003-catalogo-de-nove-unidades-de-dois-membros.md) | catálogo de nove unidades de dois membros | Aceito |

## ADRs de outras linhas

O ADR-0002 (arquitetura da V2) é da [CL-18](https://github.com/alric-corp/alric-containers-image-base-v2/issues/62)
e está no `develop` desde a integração do corte 3 B da IN-15. Por isso tem link e linha na tabela acima.

## Como um ADR entra neste índice

1. O ADR entra no `develop` pela integração da própria linha. Esse commit é o que
   cria o arquivo na base.
2. Quem integra o ADR adiciona a linha na tabela, com o link relativo e o estado
   copiado do ADR. A linha só existe se o arquivo existe na base: nenhum link
   aponta para arquivo ausente, seja a CL-18 integrada antes ou depois do
   ADR-0001.
3. Uma mudança de estado de um ADR (por exemplo, de Proposto para Aceito) é feita
   no ADR e repetida aqui no mesmo commit.
4. O número do ADR é o que o ADR declara. Este índice não reserva nem renumera.
