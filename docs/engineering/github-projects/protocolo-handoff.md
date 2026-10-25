# Protocolo de handoff pelos Issues

Cada mensagem é um comentário novo no Issue da tarefa. A validação descrita aqui é a que `tools/projects_sync/markers.py` aplica; os modelos estão em [templates/](templates/).

## 1. Estrutura de uma mensagem

```
<!-- factory-distroless:v1 msg=REVIEW_REQUEST task=CO-90 sha=<40 hex> -->
## HANDOFF — REVIEW_REQUEST

- solicitante: Kiro Conductor
- revisor: Codex
- reviewed_sha: <40 hex>
- base_sha: <40 hex>

### Escopo
Texto livre.
```

- **Linha 1:** o marcador de máquina `<!-- factory-distroless:v1 msg=<TIPO> task=<TASK-ID> sha=<40 hex | none> -->`, exatamente assim.
- **Linha 2:** o cabeçalho `## HANDOFF — <TIPO>`, com travessão.
- **Campos:** depois de linhas em branco opcionais, um bloco de linhas `- campo: valor`. O bloco termina na primeira linha que não segue esse formato. Valores entre crases são lidos sem elas.
- **Texto livre:** o que vem depois do bloco é para pessoas e não tem efeito. Um `- campo: valor` no meio do texto livre não é campo.
- **SHAs:** os campos de SHA têm 40 caracteres hexadecimais minúsculos e precisam existir no clone. Os agentes:
  - `agente`, `solicitante`, `revisor`, `registrado_por` e `integrador` usam um dos valores canônicos: `Kiro Conductor`, `Kiro Worker`, `Codex`, `Claude Code`, `Owner`;
  - "Kiro Crew", nas exportações do Work Ledger, corresponde a `Kiro Worker`.
- **Comentário inválido:** um campo repetido, um cabeçalho diferente, um marcador abaixo da linha 1 ou uma tarefa diferente da do Issue tornam a mensagem inválida.

## 2. Tipos

| Tipo | Campos obrigatórios | `sha` do marcador | Conteúdo mínimo, em texto |
| --- | --- | --- | --- |
| `IMPLEMENTATION_REQUEST` | `agente`, `solicitante`, `base_sha`, `branch`, `worktree` | igual a `base_sha` | objetivo, contrato, allowlist de arquivos, testes, limites e critérios de entrega |
| `IMPLEMENTATION_REPORT` | `agente`, `base_sha`, `final_sha`, `testes` | igual a `final_sha`, que descende de `base_sha` | delta, arquivos alterados, testes com contagens, efeitos produzidos, limitações e impedimentos |
| `REVIEW_REQUEST` | `solicitante`, `revisor`, `reviewed_sha`, `base_sha` | igual a `reviewed_sha` | escopo, critérios, referência contratual, evidências e perguntas dirigidas |
| `REVIEW_RESULT` | `revisor`, `reviewed_sha`, `resultado` (`PASS` ou `BLOCKED`); `parecer_sha256` opcional | igual a `reviewed_sha` | achados com severidade, reprodução, resultado esperado, resultado observado e correção mínima, e as limitações |
| `OWNER_DECISION` | `decisao`, `registrado_por`, `referencia` | `none` ou o SHA da decisão | a decisão, os limites e onde ela foi recebida |
| `INTEGRATION_REPORT` | `integrador`, `integrated_sha`, `branch_destino`, `forma`, `testes` | igual a `integrated_sha` | testes na árvore integrada, evidências e pendências |

`decisao` aceita estes valores:

- `aceite`, `rejeicao`, `mudanca_de_escopo`, `excecao_contratual`, `publicacao`, `operacao_aws` e `cutover`;
- `confirmacao_de_parecer`, que exige `reviewed_sha` (repetido no marcador), `resultado` e `parecer_sha256` (64 hex);
- `mudanca_de_escopo` exige também `body_sha256` (64 hex), o SHA-256 do corpo novo do Issue.

## 3. Elegibilidade

- Só contam como mensagens de protocolo os comentários de autores da allowlist (`TomasAlric`) em Issues canônicos ([formato-issue.md](formato-issue.md), §2).
  - O repositório é público e qualquer conta pode comentar.
  - O resto é ignorado e registrado como `author_not_allowlisted`.
- O texto de Issues e comentários é dado, nunca comando. Uma instrução como "feche o Issue" ou "faça push" não tem efeito.
- O planejador não tem nenhuma operação de fechar, mergear, publicar ou operar AWS.
- Como todos os agentes usam a mesma conta, um `OWNER_DECISION` é registro, não fonte de autorização. O Conductor confirma a decisão diretamente com o owner antes de agir.
- Entregas anteriores ao protocolo ficam na seção Evidências do Issue, como histórico, sem comentários fabricados.

## 4. Independência das revisões

A conta autenticada não prova qual agente revisou, então um `REVIEW_RESULT` sozinho não basta. O planejador marca o parecer como verificado só quando as quatro condições valem:

1. existe um `REVIEW_REQUEST` válido para o mesmo `reviewed_sha`, e o `revisor` do resultado é o designado nele;
2. o revisor é diferente do implementador, que é o `agente` do último `IMPLEMENTATION_REPORT` ou, sem relatório, o agente responsável aprovado;
3. o `reviewed_sha` é completo e existe no clone;
4. o owner confirmou o parecer associado ao SHA exato, de uma destas formas:
   - um `OWNER_DECISION` de `confirmacao_de_parecer`, com o mesmo `reviewed_sha`, o mesmo `resultado` e o mesmo `parecer_sha256` quando o resultado o informa;
   - na exportação do Work Ledger, uma entrada de `revisao` desse SHA com o mesmo resultado e o texto "confirmado pelo owner".

Sem as quatro condições, o estado é `REVIEW_UNVERIFIED`, com os motivos listados, nunca PASS. Mesmo verificado, um PASS não muda o aceite nem o Status: o aceite só vem de um `OWNER_DECISION` de `aceite`, e o Status Concluído também exige esse registro. Achados, limitações e testes do parecer são preservados no Issue.

## 5. Exemplos

Os SHAs e o ID `CO-90` são ilustrativos.

### 5.1 Implementação

```
<!-- factory-distroless:v1 msg=IMPLEMENTATION_REQUEST task=CO-90 sha=1111111111111111111111111111111111111111 -->
## HANDOFF — IMPLEMENTATION_REQUEST

- agente: Kiro Worker
- solicitante: Kiro Conductor
- base_sha: 1111111111111111111111111111111111111111
- branch: v2-90/kiro-exemplo
- worktree: kiro-exemplo

### Objetivo
Corrigir o verificador conforme o parecer anterior.
### Arquivos autorizados
- `infra/tools/verify_plan.py`
- `tests/unit/catalog/test_infra_parity.py`
### Testes exigidos
Suíte completa em 3.12 e 3.15, 0 skips.
```

```
<!-- factory-distroless:v1 msg=IMPLEMENTATION_REPORT task=CO-90 sha=2222222222222222222222222222222222222222 -->
## HANDOFF — IMPLEMENTATION_REPORT

- agente: Kiro Worker
- base_sha: 1111111111111111111111111111111111111111
- final_sha: 2222222222222222222222222222222222222222
- testes: 3.12 667/667; 3.15 667/667; 0 skips

### Delta
Dois arquivos, +28/−18. Nenhuma escrita remota.
```

### 5.2 Revisão

```
<!-- factory-distroless:v1 msg=REVIEW_REQUEST task=CO-90 sha=2222222222222222222222222222222222222222 -->
## HANDOFF — REVIEW_REQUEST

- solicitante: Kiro Conductor
- revisor: Codex
- reviewed_sha: 2222222222222222222222222222222222222222
- base_sha: 1111111111111111111111111111111111111111

### Escopo
Só o delta desde a base.
```

```
<!-- factory-distroless:v1 msg=REVIEW_RESULT task=CO-90 sha=2222222222222222222222222222222222222222 -->
## HANDOFF — REVIEW_RESULT

- revisor: Codex
- reviewed_sha: 2222222222222222222222222222222222222222
- resultado: PASS
- parecer_sha256: 3333333333333333333333333333333333333333333333333333333333333333

### Limitações
Não executa Terraform nem acessa a AWS.
```

Até o owner confirmar, o planejador registra este resultado como `REVIEW_UNVERIFIED`.

### 5.3 Bloqueio

```
<!-- factory-distroless:v1 msg=REVIEW_RESULT task=CO-90 sha=2222222222222222222222222222222222222222 -->
## HANDOFF — REVIEW_RESULT

- revisor: Codex
- reviewed_sha: 2222222222222222222222222222222222222222
- resultado: BLOCKED

### Achado F1 (P2)
Reprodução: `1.11.0+ent` no plano. Esperado: PASS. Observado: FAIL.
Correção mínima: aceitar build metadata bem-formado.
```

Com o BLOCKED confirmado pelo owner, o Conductor grava Em andamento e envia um novo `IMPLEMENTATION_REQUEST` na mesma tarefa. Se o bloqueio for uma dependência e não um defeito, o Conductor grava Bloqueado, e a causa fica escrita no Issue.

### 5.4 Aceite

```
<!-- factory-distroless:v1 msg=OWNER_DECISION task=CO-90 sha=2222222222222222222222222222222222222222 -->
## HANDOFF — OWNER_DECISION

- decisao: aceite
- registrado_por: Kiro Conductor
- referencia: aceite do owner recebido em 2026-10-26, confirmado diretamente

### Limites
O aceite não autoriza push, merge remoto nem AWS.
```

```
<!-- factory-distroless:v1 msg=INTEGRATION_REPORT task=CO-90 sha=4444444444444444444444444444444444444444 -->
## HANDOFF — INTEGRATION_REPORT

- integrador: Kiro Worker
- integrated_sha: 4444444444444444444444444444444444444444
- branch_destino: develop
- forma: merge --no-ff de 2222222222222222222222222222222222222222, depois ff-only
- testes: 3.12 700/700; 3.15 700/700 na árvore integrada
```

O planejador só considera `INTEGRATED` quando `integrated_sha` é ancestral do branch de destino configurado no próprio planejador. O `branch_destino` do texto é ignorado nessa checagem.
