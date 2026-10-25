<!-- factory-distroless:v1 msg=OWNER_DECISION task=<TASK-ID> sha=<SHA da decisão, 40 hex, ou none> -->
## HANDOFF — OWNER_DECISION

- decisao: <aceite, rejeicao, mudanca_de_escopo, excecao_contratual, publicacao, operacao_aws, cutover ou confirmacao_de_parecer>
- registrado_por: <Kiro Conductor>
- referencia: <quando e como a decisão foi recebida diretamente do owner>

### Decisão

<O que foi decidido, nas palavras do owner.>

### Limites

<O que a decisão não autoriza.>

### Campos condicionais

Este registro não autoriza nada por si. A decisão vale pela confirmação estruturada que o Conductor registra no Work Ledger, com tarefa, tipo, referência exata e data; o Conductor confirma a decisão com o owner antes de agir.

- Para `confirmacao_de_parecer`, acrescente ao bloco de campos acima `- reviewed_sha:`, `- resultado:` e `- parecer_sha256:`; o `sha` do marcador repete `reviewed_sha`.
- Para `mudanca_de_escopo`, acrescente `- body_sha256:` com o SHA-256 do corpo novo do Issue.
