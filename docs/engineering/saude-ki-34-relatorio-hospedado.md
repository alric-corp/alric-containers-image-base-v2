# Saúde operacional (KI-34): relatório de saúde hospedado do DEV

| Informação | Valor |
| --- | --- |
| Tarefa | KI-34, [Issue #49](https://github.com/alric-corp/alric-containers-image-base-v2/issues/49) |
| Reserva | [#49/7429750151](https://github.com/alric-corp/alric-containers-image-base-v2/issues/49#issuecomment-7429750151), sobre o INICIO [#49/7429471388](https://github.com/alric-corp/alric-containers-image-base-v2/issues/49#issuecomment-7429471388) |
| Base | `develop` em `fd9f026769dc54a82a18ec4b946307310ae95e65` |
| Código | `pipeline/scripts/health_report_dev.py`, passo `Report the health of DEV (hosted)` de `.github/workflows/health-collect-dev.yml` e o passo `catalog` de `pipeline/scripts/health_collect_sources.py` |
| Estado | Código e testes offline. Nenhum run hospedado foi despachado por esta entrega |

## 1. O que o passo faz

Depois das três leituras e do `Verdict`, o passo compõe o que já existe: lê os arquivos que as leituras deixaram, lê o Actions do repositório por GET (A-6 a A-9, `health_actions.actions_sources`), monta a captura com `collect`, classifica com `read_capture` e escreve `health-report.json` (`render`) e `health-report.meta.json`. O estado é só o que `read_capture` devolve: SAUDÁVEL (`HEALTHY`), FALHA (`FAILURE`) ou INCONCLUSIVO (`INCONCLUSIVE`). Não há classificador novo, entrega, alerta, cron nem escrita no GitHub.

| Arquivo da leitura | Quem grava | Para que serve |
| --- | --- | --- |
| `plan.json`, `plan.exit` | leitura 1 | o relatório do `plan` e o código de saída da invocação |
| `inspect.json` | leitura 2 | o relatório do `inspect` |
| `catalog.capture.json` | leitura 3 (novo) | o catálogo lido, sem perda, no formato de captura do HC-1. As outras seções do arquivo são leituras que não concluíram e `coherent` é falso, então o arquivo sozinho nunca classifica como outra coisa que INCONCLUSIVO |
| `collection.json` | `Verdict` | se a coleta fechou para esta operação e esta janela |

O registro de digests das leituras (`*.record.json`) não muda de forma. Ele não basta para classificar, porque guarda SHA-256 de estados, históricos e `stable`, e o classificador precisa dos valores.

## 2. Saída

| Código | Significado | Efeito no passo | Efeito no job |
| --- | --- | --- | --- |
| 0 | SAUDÁVEL | sucesso | nenhum |
| 1 | FALHA | sucesso | nenhum |
| 2 | INCONCLUSIVO | sucesso | nenhum |
| 3 | relatório não produzido: contrato recusado, coleta recusada ou relatório que não se relê igual | falha | o job falha |

As leituras do Actions têm um prazo total de relógio de 240 s (relógio monotônico), menor que os 5 minutos do passo. Esgotado o prazo, nenhuma requisição sai, cada leitura restante é uma leitura que não concluiu, o relatório sai INCONCLUSIVO (código 2) e o `health-report.meta.json` traz `actions_deadline_exceeded: true`. Uma API lenta não derruba o job cuja coleta passou.

A observação do classificador abre na primeira leitura do job, e não no passo do relatório: o `plan` e o `inspect` rodam em passos anteriores, e um relatório cujo intervalo não está dentro da observação é INDETERMINADO (KI-33 §6). O início é o menor `provenance.started_at` entre os dois, aceito só se a coleta é completa e o início não é mais velho que o `timeout-minutes` do job. Corrige o run `47542849490/a1`, em que uma DEV completa e sem pendências saiu INCONCLUSIVA por SH-04 em `plan` e `inspect`. Atrito declarado: o início vem do próprio relatório; a amarração à operação (`op_id`, `config_sha256`, `collection.json` da operação e janela) continua sendo do classificador.

O estado sai no relatório, no resumo do job e no artifact sanitizado. Ele não muda a conclusão do job: o modo `health` também serve às coletas de janela das unidades, e o modo `registry-readback` não executa o passo.

## 3. Nunca SAUDÁVEL por falta de dado

- Arquivo de leitura ausente ou que não decodifica é uma leitura que não concluiu (INDETERMINADA).
- Coleta que não está `complete` para esta operação e esta janela derruba o `inspect` e o catálogo para INDETERMINADOS e retira `coherent`.
- Catálogo ausente ou que não decodifica vira um catálogo com todas as leituras INDETERMINADAS. `catalog=None` é a escolha de não ler o catálogo (D-KI33-5 (c)), que o classificador aceita como SAUDÁVEL, e por isso não é usado para uma leitura que falhou.
- Leitura do Actions com 401, 403 ou 429 é INDISPONÍVEL, e com outro status, redirecionamento ou orçamento esgotado é INDETERMINADA.
- Relatório que não se relê igual não é mantido: o passo sai com 3.

## 4. O que o passo não prova

- **Contrato.** Usa o contrato de referência do mesmo commit (`contract_source: reference`). O contrato oficial, com os donos por sinal, é decisão do Owner (D-KI33-1) e entra em `policies/` por quem integra.
- **Hold.** Não há registro, no job, do `head_sha` de um run de promote. `head_sha_of` devolve `None`, o status do run de uma retenção não se vincula, e uma retenção lida aparece como FALHA (`not-concluded`).
- **Ordem das leituras.** O Actions é lido depois do `inspect`. O KI-33 §6 pede o status do run antes dele.
- **Janela dos runs.** Só os runs criados nas últimas 24 horas entram. A listagem sem filtro de um workflow antigo passa de qualquer orçamento de requisições.
- **Nome do artifact do promote.** O promote nomeia o artifact por run e tentativa (`factory-v2-dev-promote-reports-r<run>-a<tentativa>`) e o classificador procura um nome fixo (`operation-report`). O passo dá o nome fixo ao artifact cujo nome é exatamente o esperado para o `op_id`; os outros artifacts mantêm o próprio nome. Sem isso, todo run concluído apareceria como relatório ausente (SA-02).
- **Coerência.** `coherent` é a afirmação de que as três leituras rodaram sob o grupo de concurrency do destino DEV. Ela não prova que não há outro escritor (D-KI33-5 e D-KI33-6 seguem abertas).
- **Hospedado.** Nenhuma resposta real da API do GitHub, permissão real do token (`actions: read`) nem run foi lido por esta entrega. A prova do critério 1 é um despacho único, com pré-registro e faixa admitida pela OP 1, depois da integração.
- **Cron.** O critério 3 não entra neste recorte.
