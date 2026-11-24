# Integração automática de PR mecânico (#218, D19-R1): corte 1

| Campo | Valor |
| --- | --- |
| Item | #218 (D19-R1 do Owner, em [#214](https://github.com/alric-corp/alric-containers-image-base-v2/issues/214#issuecomment-7034161655)) |
| Autora | Claude Code, sessão OP 2 (transferência 7080434269, D56) |
| Estado | CORTE 1, para revisão independente. Não é aceite do Owner, não ativa nada e não toca em permissões, Settings nem proteção |
| Código | `pipeline/scripts/mechanical_update_eligibility.py` (verificador), `pipeline/scripts/mechanical_update_merge.py` (executor) |
| Política | `pipeline/mechanical-update/D19.json`, **fora de `policies/`** (a pasta é o conjunto fechado da CL-08; ver a [nota 7046571739](https://github.com/alric-corp/alric-containers-image-base-v2/issues/218#issuecomment-7046571739)) |
| Testes | `build_tests/test_mechanical_update_eligibility.py`, `build_tests/test_mechanical_update_merge.py` |

## O que este corte entrega

Os três papéis da D19-R1 §3 são separados por código e por credencial. Este corte entrega os dois que decidem e mesclam.

| Papel | Quem | O que faz | Credencial (corte 2) |
| --- | --- | --- | --- |
| Gerador do PR | #255/#257 e o detector (#215), fora deste item | abre o PR com versão, hashes e pins | a do gerador, sem permissão de merge |
| Verificador independente | `mechanical_update_eligibility.decide` | decide ELIGIBLE ou HOLD, só com dados | só leitura |
| Executor de merge | `mechanical_update_merge.execute` | relê o PR vivo, confere e mescla | a única com escrita na `develop` |

O corte 2 acrescenta os dois workflows e as linhas deles nos arquivos compartilhados (matriz de identidades, inventário, dependências, retenção de artefatos e `docs/technical/03-workflows.md`). Fica de fora por pedido da transferência: só linhas próprias, em commits separados.

## Como a decisão é tomada

O verificador não lê label, título, corpo, autor nem commit message do PR. Entra com a política, lida da `develop` (nunca do head do PR), e com `facts`: o PR, os arquivos alterados (antes e depois), os check runs, o SHA vigente da `develop` e a **evidência de origem**. A evidência vem do arquivo oficial de checksums e da assinatura do fornecedor, lidos pelo corte 2; o gerador não a fornece. O PR é conferido contra a evidência, não contra o que ele declara.

Cada regra devolve um motivo próprio, e todo erro não previsto vira HOLD:

| Regra (D19-R1 §2) | Código |
| --- | --- |
| mudança fora da allowlist | `OUTSIDE_ALLOWLIST`, `FORBIDDEN_PATH`, `UNIT_MISMATCH` |
| workflow, IAM, Terraform, política, contrato, âncora de confiança | `FORBIDDEN_PATH` (prefixos da política) |
| arquivo que não é edição de texto no lugar | `FILE_NOT_MODIFIED_IN_PLACE`, `FILE_NOT_TEXT_OR_TRUNCATED`, `FILE_TOO_LARGE`, `FILE_UNCHANGED` |
| linha extra ou estrutura alterada | `LINE_COUNT_CHANGED`, `LINE_KIND_NOT_ALLOWED`, `LINE_STRUCTURE_CHANGED` |
| hash divergente | `HASH_MISMATCH`; assinatura não comprovada: `SIGNATURE_NOT_VERIFIED` |
| origem fora dos hosts da política | `ORIGIN_NOT_ALLOWED` |
| versão não maior ou diferente da evidência | `VERSION_NOT_NEWER`, `VERSION_INVALID`, `VERSION_MISMATCH` |
| componentes embutidos sem cobertura (D41) | `COVERAGE_MISSING`, `COVERAGE_UNKNOWN` |
| regressão de CVE (D46) | `CVE_REGRESSION` |
| CI incompleta, reprovada ou inconclusiva | `CI_INCONCLUSIVE`, `CI_FAILED` |
| divergência de SHA, base ou identidade | `BASE_NOT_CURRENT`, `BASE_REF_DIFFERENT`, `HEAD_FROM_ANOTHER_REPOSITORY`, `PR_NOT_OPEN` |
| estado desconhecido | `FACTS_INVALID`, `FILES_INVALID`, `POLICY_INVALID`, `PINS_UNREADABLE`, `EVIDENCE_INVALID`, `UNEXPECTED_STATE` |

A mudança de cada arquivo é conferida linha a linha. Só trocam as linhas de versão, `epoch`, `url`, `uri`, `expected-sha256`, o hash do binário e comentários, e cada linha mantém a estrutura: depois de trocar a versão por um marcador e os hashes por outro, a linha antiga e a nova têm de ser iguais. Os hashes do tarball e do binário, por arquitetura, têm de ser exatamente os da evidência, e a versão nova, a da evidência.

## O executor de merge

Roda num job próprio, sem checkout e sem executar nada do PR. Recebe a decisão e a **refaz contra o estado vivo**:

- a decisão tem de ser ELIGIBLE e do mesmo SHA de política que o executor leu agora;
- o PR tem de estar aberto, com o head e a base da decisão, e a base tem de ser a `develop` vigente. Se outro PR mecânico entrou antes, a base mudou e o resultado é HOLD (corrida entre dois PRs);
- o check obrigatório é lido de novo no head vivo;
- o merge usa `sha=<head decidido>`: o GitHub recusa se o head mudou entre a conferência e o merge;
- depois do merge, o executor lê de volta: o PR está mesclado, o merge commit é o que a API devolveu e os pais são a base e o head decididos.

Repetir a execução em PR já mesclado no head decidido devolve `ALREADY_MERGED` e não chama o merge de novo.

## O que a garantia não cobre

- **A verdade da evidência.** O verificador confia nos fatos que recebe. O corte 2 os produz com `verify-release.sh` (assinatura e checksums oficiais); este corte não faz rede.
- **D41 e D46 como cálculo.** São campos obrigatórios da evidência, não são calculados aqui: o verificador recusa a ausência e o estado desconhecido, mas não decide se há CVE.
- **A proteção da `develop`.** O merge respeita a proteção atual (um check obrigatório, branch atualizada, `enforce_admins` desligado). Este corte não a altera; ela é a barreira final.
- **O que acontece depois do merge.** A CI de push e a continuação da Factory dependem de a identidade do merge não ser o `GITHUB_TOKEN` (que não dispara novos workflows). Isso é do corte 2 e do GitHub App dedicado, que é do Owner (lacuna 3 da reserva).
- **Outras rotas.** A política v1 cobre só a rota A do Node (nodejs22 e nodejs24). Java, .NET, `PINS`, `upstream.json`, assinaturas e arquivos de cobertura voltam como HOLD até terem regras e testes próprios.
- **Tempo.** Uma decisão antiga nunca vale: o head e a base são conferidos de novo no merge. Não há janela de validade por tempo, porque o SHA é o vínculo.
- **Duplicidade de PR.** Não é deste corte (o gerador abre o PR). A prova hospedada do cenário 6 (execução repetida) cobre o PR e o merge duplicados.

## Prova hospedada (D19-R1 §5, do Conductor e do Owner)

Os seis cenários são provados em execução real, depois da revisão e de autorização própria: atualização elegível (PR, CI e merge sem humano), mudança extra (HOLD), hash inválido (HOLD), CI reprovada (HOLD), head ou base alterados (nova validação ou HOLD) e execução repetida (sem PR nem merge duplicado). Os testes deste corte provam a lógica de cada recusa por código; não substituem a prova hospedada.
