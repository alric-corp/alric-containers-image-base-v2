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
- **SHAs:** os campos de SHA têm 40 caracteres hexadecimais minúsculos e precisam existir no clone.
- **Agentes:** `agente`, `solicitante`, `revisor`, `registrado_por` e `integrador` usam um dos valores canônicos: `Kiro Conductor`, `Kiro Worker`, `Codex`, `Claude Code`, `GitHub Copilot`, `Owner`. Nos campos estruturados do Work Ledger também só esses nomes valem; "Kiro Crew" é recusado. A lista reconhece a identidade do agente; o papel de cada um vem do acordo de trabalho e da atribuição de cada tarefa. Nota de 2026-11-23 (item KI-19, evolução da CL-16; OWNER_DECISION na #41): nesses cinco campos de mensagem CL-16, e só neles, o nome exato `Gemini 4 Argon` também é aceito, para que a sessão revisora use a identidade verdadeira em vez de `Claude Code`. Variantes (`Gemini`, caixa diferente, espaços extras) são recusadas. A opção não existe no campo `Agente responsável` do Project, que continua com os seis valores acima, e o Work Ledger continua só com eles. `revisor: Claude Code` em comentários históricos continua válido; nenhum comentário é editado.
- **Comentário inválido:** um campo repetido, um cabeçalho diferente, um marcador abaixo da linha 1 ou uma tarefa diferente da do Issue tornam a mensagem inválida. Texto em forma de credencial no marcador, no cabeçalho ou no bloco de campos faz o planejador ignorar o comentário (`credential_shaped_text`).

## 2. Tipos

| Tipo | Campos obrigatórios | `sha` do marcador | Conteúdo mínimo, em texto |
| --- | --- | --- | --- |
| `IMPLEMENTATION_REQUEST` | `agente`, `solicitante`, `base_sha`, `branch`, `worktree` | igual a `base_sha` | objetivo, contrato, allowlist de arquivos, testes, limites e critérios de entrega |
| `IMPLEMENTATION_REPORT` | `agente`, `base_sha`, `final_sha`, `testes` | igual a `final_sha`, que descende de `base_sha` | delta, arquivos alterados, testes com contagens, efeitos produzidos, limitações e impedimentos |
| `REVIEW_REQUEST` | `solicitante`, `revisor`, `reviewed_sha`, `base_sha` | igual a `reviewed_sha` | escopo, critérios, referência contratual, evidências e perguntas dirigidas |
| `REVIEW_RESULT` | `revisor`, `reviewed_sha`, `resultado` (`PASS` ou `BLOCKED`); `parecer_sha256` opcional | igual a `reviewed_sha` | achados com severidade, reprodução, resultado esperado, resultado observado e correção mínima, e as limitações |
| `OWNER_DECISION` | `decisao`, `registrado_por`, `referencia` | `none` ou o SHA da decisão | a decisão, os limites e onde ela foi recebida; é só registro (§4.2) |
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
- Como todos os agentes usam a mesma conta, um comentário não prova quem o escreveu. Por isso as mensagens são registros: elas podem deixar um parecer sem verificação ou suspender uma tarefa, nunca autorizar.
- Entregas anteriores ao protocolo ficam na seção Evidências do Issue, como histórico, sem comentários fabricados.

## 4. Independência das revisões e decisões do owner

A origem confiável é a exportação do Work Ledger com campos estruturados, fixada pelo SHA-256 que o operador recebeu do Conductor ([sincronizacao.md](sincronizacao.md), §5.1). Texto livre do Ledger, comentários, o manifesto e o agente declarado nunca atribuem implementador ou revisor, nem confirmam uma decisão.

### 4.1 Revisões

O planejador marca o parecer como verificado só quando todas as condições valem:

1. existe um `REVIEW_REQUEST` válido para o mesmo `reviewed_sha`, e o `revisor` do resultado é o designado nele;
2. o `reviewed_sha` é completo e existe no clone, e o `resultado` é `PASS` ou `BLOCKED`;
3. a entrada confiável do Ledger atribui o `implementador` e o `revisor`; o revisor atribuído é o do resultado e é diferente do implementador;
4. nenhum `IMPLEMENTATION_REPORT` da tarefa nomeia o revisor como agente, e o último deles nomeia o implementador atribuído;
5. a entrada confiável tem uma `confirmacao_de_parecer` desse SHA, com o mesmo resultado e, quando o `REVIEW_RESULT` informa `parecer_sha256`, o mesmo hash.

Sem todas as condições, o estado é `REVIEW_UNVERIFIED`, com os motivos listados, nunca PASS. Duas confirmações do mesmo SHA com resultado ou parecer diferentes são contraditórias: a tarefa fica suspensa. Mesmo verificado, um PASS não muda o aceite nem o Status. Achados, limitações e testes do parecer são preservados no Issue.

### 4.2 Decisões do owner

- Uma decisão só é reconhecida como confirmação estruturada no Ledger, com tarefa, tipo, referência exata e data. A referência é o SHA completo de um commit; o digest do payload de publicação, para `publicacao`; o SHA-256 do corpo novo, para `mudanca_de_escopo`; ou o SHA-256 do artefato decidido, com o identificador dele.
- Um `OWNER_DECISION` no Issue é só registro (`owner_decision_recorded`), sem efeito em aceite, integração, publicação ou escopo.
- O aceite (`ACCEPTED`) vem só de um `aceite` confirmado. Ausência de rejeição não é aceite.
- Cada aceite e cada rejeição, confirmados ou só registrados em comentário, precisam estar ordenados pela ancestralidade Git em relação aos outros:
  - uma rejeição de uma entrega anterior ao aceite fica superada;
  - uma rejeição posterior prevalece (`REJECTED`);
  - um par que não pode ser ordenado é contraditório e suspende a tarefa (`SUSPENDED`), sem nenhuma operação, até a reconciliação. Isso vale para o mesmo SHA, para SHAs sem ancestralidade e para referências que não são commits.
- Uma entrega posterior ao commit aceito deixa o aceite pendente (`delivery_after_acceptance`).
- Concluído exige o aceite confirmado e o `codigo_status` `DONE`.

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

Até a exportação confiável do Work Ledger trazer o implementador, o revisor e a confirmação deste SHA, o planejador registra este resultado como `REVIEW_UNVERIFIED`. A entrada correspondente, com valores ilustrativos:

```yaml
  - id: "CO-90"
    codigo_status: "NEEDS_OWNER"
    implementador: "Kiro Worker"
    revisor: "Codex"
    confirmacoes_owner:
      - tarefa: "CO-90"
        tipo: "confirmacao_de_parecer"
        sha: "2222222222222222222222222222222222222222"
        resultado: "PASS"
        parecer_sha256: "3333333333333333333333333333333333333333333333333333333333333333"
        data: "2026-10-26"
```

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

O comentário é o registro. O aceite vale pela confirmação estruturada que o Conductor exporta, com o SHA exato da entrega aceita:

```yaml
      - tarefa: "CO-90"
        tipo: "aceite"
        sha: "2222222222222222222222222222222222222222"
        data: "2026-10-26"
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

O planejador só considera `INTEGRATED` quando `integrated_sha` é ancestral do branch de destino configurado no próprio planejador. O `branch_destino` do texto é ignorado nessa checagem. `INTEGRATED` é uma observação do Git: não autoriza nada e não leva a Concluído.
