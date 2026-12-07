# Integração automática de PR mecânico (#218, D19-R1): corte 1

| Campo | Valor |
| --- | --- |
| Item | #218 (D19-R1 do Owner, em [#214](https://github.com/alric-corp/alric-containers-image-base-v2/issues/214#issuecomment-7034161655)) |
| Autora | Claude Code, sessão OP 2 (transferência 7080434269, D56) |
| Estado | CORTE 1 = **fundação**: o verificador e o executor, provados com dados e API simulados. **Não** é a #218 completa e **não** torna elegível uma atualização completa de Node: a atualização real traz também o diretório de release (`PINS`, manifesto, assinatura), que a política v1 ainda proíbe. O cenário 1 da D19-R1 (atualização elegível, PR, CI e merge sem humano) é inatingível até o corte 2. Não é aceite do Owner, não ativa nada e não toca em permissões, Settings nem proteção |
| Código | `pipeline/scripts/mechanical_update_eligibility.py` (verificador), `pipeline/scripts/mechanical_update_merge.py` (executor) |
| Política | `pipeline/mechanical-update/D19.json`, **fora de `policies/`** (a pasta é o conjunto fechado da CL-08; ver a [nota 7046571739](https://github.com/alric-corp/alric-containers-image-base-v2/issues/218#issuecomment-7046571739)) |
| Testes | `build_tests/test_mechanical_update_eligibility.py`, `build_tests/test_mechanical_update_merge.py` |

## O que este corte entrega

Os três papéis da D19-R1 §3 são separados por código e por credencial. Este corte entrega os dois que decidem e mesclam.

| Papel | Quem | O que faz | Credencial (corte 2) |
| --- | --- | --- | --- |
| Gerador do PR | #255/#257 e o detector (#215), fora deste item | abre o PR com versão, hashes e pins | a do gerador, sem permissão de merge |
| Verificador independente | `mechanical_update_eligibility.decide` | decide ELIGIBLE ou HOLD, só com dados | só leitura |
| Executor de merge | `mechanical_update_merge.execute` | relê o PR vivo, confere e mescla | a única com escrita na `develop`: a Fine-grained PAT da automação (decisão definitiva do Owner; sem GitHub App), guardada só no Secrets Manager e lida pela role compartilhada por OIDC (decisão A3), nunca administradora nem com bypass |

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
| terminador de linha que não é LF | `LINE_TERMINATOR_NOT_ALLOWED` |
| texto que não é o objeto git do PR, ou lista de arquivos cortada | `BLOB_MISMATCH`, `FILES_INCOMPLETE` |
| autor que não é a identidade de automação | `AUTHOR_NOT_ALLOWED` |
| classe de mudança que não é `version_update` | `CHANGE_CLASS_NOT_SUPPORTED` |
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

## Fronteira de autoridade do executor

A decisão é um dado, não uma ordem. O executor valida o formato exato dela (chaves, tipos, SHAs de 40 e 64 hex, `pr` inteiro positivo, sem booleano, decimal nem texto) e o SHA-256 canônico que o job de verificação publicou. Decisão forjada, de outro PR, de outra política ou adulterada é HOLD antes de qualquer chamada. O verificador exige que o autor do PR seja a identidade de automação listada na política (`authors`, lida da `develop`); com a lista vazia, que é o estado de hoje, nenhum PR é elegível. Cada arquivo traz o objeto git (`before_blob`, `after_blob`) e o texto tem de reproduzi-lo, e o PR traz a contagem total de arquivos: lista cortada e `before` forjado são HOLD. O check obrigatório tem de ser do app `github-actions`, um só no head; a leitura de check runs pagina até o total ou é HOLD.

## Falha antes e depois do merge

| Família | Resultado | O que significa | O que fazer |
| --- | --- | --- | --- |
| antes de escrever | `HOLD` | nenhum merge foi feito | corrigir a causa e repetir |
| a API confirmou o merge, mas o read-back falhou, ou a resposta se perdeu e o PR consta mesclado | `MERGED_UNVERIFIED` | **o merge existe**; a base ou o head lidos de volta não são os decididos | reconciliar; nunca repetir o merge |
| a resposta se perdeu e o estado não pôde ser relido | `MERGE_OUTCOME_UNKNOWN` | não se sabe se o merge ocorreu | reconciliar; nunca repetir o merge |

## A corrida da base e a proteção da `develop`

Uma leitura imediatamente antes do merge **não** elimina a corrida da base: a `develop` pode andar entre a leitura e o PUT, e o PUT só aceita o head (`sha`), não a base. O que garante a base é a proteção da `develop`, não o código:

1. com a proteção atual (um check obrigatório e branch atualizada exigida, `strict`), o GitHub recusa o merge de um PR cuja base não é a ponta da `develop` (HTTP 405); o executor devolve HOLD e nada foi escrito;
2. essa recusa **só vale para quem não contorna a proteção**. Com `enforce_admins` desligado, uma credencial de administrador mescla mesmo com a base velha ou com o check vermelho. Por isso a PAT não pode ser de administrador nem ter bypass, e a configuração exigida do Owner está no fim deste documento;
3. se, ainda assim, a `develop` andar e o merge sair, o read-back vê que os pais não são a base e o head decididos e devolve `MERGED_UNVERIFIED` (o merge existe, a reconciliação decide), em vez de declarar sucesso.

## Credencial: Fine-grained PAT

Decisão definitiva do Owner: **não haverá GitHub App**. A credencial de escrita é uma Fine-grained PAT, criada pelo Owner e guardada **só** no AWS Secrets Manager, sem cópia permanente nos segredos do GitHub Actions (decisão A3 definitiva do Owner, que substitui o Environment Secret). Os jobs `merge` e `open` obtêm o token OIDC, assumem a role compartilhada existente, sem Environment e sem role isolada, leem o valor do único segredo (classe S-1 da matriz de identidades, só `secretsmanager:GetSecretValue`, versão `AWSCURRENT`; o segredo é um JSON com a chave `github_pat`, sem valor, ARN nem conta neste documento) num passo próprio e o entregam só ao ambiente do processo que mescla ou abre o PR, com o valor mascarado. O Owner gera a PAT no GitHub e a insere no Secrets Manager; nenhum agente a lê, pede ou recebe. O job `verify` usa o token de leitura do run e nunca a recebe. Limite: a trust da role não distingue workflow nem Environment, então qualquer job que assuma a role poderia ler o mesmo segredo (lacuna G-9 da matriz de identidades); o que o sinaliza é a matriz e o verificador de identidade, não o IAM, e o verificador não prova que o segredo é um só (a restrição a um único segredo é da política inline da role, ato do Owner). Ausente, inválida ou expirada, a credencial resulta em HOLD (`CREDENTIAL_ABSENT`, `CREDENTIAL_REJECTED`), sem caminho alternativo. A PAT autentica o merge, então o merge dispara a CI de push e a continuação da Factory (o `GITHUB_TOKEN` não dispara novos workflows).

## O que a garantia não cobre

- **A verdade da evidência.** Os hashes oficiais e a assinatura são **evidência de quem chama**: o corte 1 não os verifica, só confere que o PR é igual a eles. O corte 2 os produz com o gerador da #255 (`factory-recipe-generator-d19-v3`) executado a partir do SHA protegido, e compara os bytes do PR com `artifacts[].sha256`.
- **D41 e D46 como cálculo.** São campos obrigatórios da evidência, não são calculados aqui: o verificador recusa a ausência e o estado desconhecido, mas não decide se há CVE.
- **A proteção da `develop`.** O merge respeita a proteção atual (um check obrigatório, branch atualizada, `enforce_admins` desligado). Este corte não a altera; ela é a barreira final, e só vale para uma credencial que não a contorne (seção acima).
- **O que acontece depois do merge.** A CI de push e a continuação da Factory dependem de a identidade do merge não ser o `GITHUB_TOKEN` (que não dispara novos workflows). O merge usa a Fine-grained PAT (D19-R2); não há GitHub App.
- **Outras rotas e o diretório de release.** A política v1 cobre só a receita Melange da rota A do Node (nodejs22 e nodejs24). O diretório `pipeline/release/<unidade>/v<versão>/` da versão nova (`PINS`, manifesto, assinatura) e o par apko de uma unidade de rota ativa entram só pelos caminhos exatos que o contrato do gerador nomeia (corte 2). Java, .NET, `upstream.json`, `coverage/` e as chaves seguem HOLD.
- **Classes de mudança.** Só `version_update` (versão dentro da mesma origem). `origin_transition` (troca de origem, D21-R1: CRITICAL ou HIGH imediata, MEDIUM ou LOW só com a janela de até 72 horas provada) e `coverage_evidence` (D41 e D46) são HOLD `CHANGE_CLASS_NOT_SUPPORTED`; entram em cortes próprios, sem alterar o seletor #216 nem duplicar o gerador #255.
- **Tempo.** Uma decisão antiga nunca vale: o head e a base são conferidos de novo no merge. Não há janela de validade por tempo, porque o SHA é o vínculo.
- **Duplicidade de PR.** Não é deste corte (o gerador abre o PR). A prova hospedada do cenário 6 (execução repetida) cobre o PR e o merge duplicados.

## Corte 2b: o que o executor e o verificador passaram a exigir (reserva 7183279723, só código)

Os seis P3 operacionais do corte 1 e os P3 das revisões do corte 2, fechados em código e em testes:

- **Resultado depois de um PUT.** Se o PUT do merge falha de um jeito que pode ter sido aceito (tempo esgotado, resposta ilegível, erro 5xx, ou sem status HTTP), o resultado é `MERGE_OUTCOME_UNKNOWN`, nunca HOLD "nada escrito", mesmo que a releitura mostre o PR ainda aberto; se a releitura mostra o PR mesclado, é `MERGED_UNVERIFIED`. Só uma recusa 4xx que a API respondeu (401, 403, 404, 405, 409, 422, 429) é HOLD, e vale mesmo que a releitura também falhe (um PUT 401 com releitura 401 é uma credencial recusada, não um resultado desconhecido). Um 403 ou 429 por limite de taxa tem o código `API_RATE_LIMITED`: é uma falha a repetir depois, nunca uma lista vazia nem uma credencial ruim.
- **Estado do PR.** O executor lê `mergeable_state` e só segue com `clean`; lê a posição do head contra a base decidida (`compare`) e só segue se o head está à frente e não atrás. Isso vale para uma credencial que contorna a proteção da `develop`; não substitui a prova de recusa com a PAT real.
- **O executor não confia na decisão.** Depois do hash e do run, ele relê o conteúdo da decisão contra a política que carregou: a unidade, as versões (sem zero à esquerda, a nova maior), os arquivos (a receita e os três da pasta de release da versão nova, mais o par apko só de uma unidade de rota ativa), o autor e os checks exigidos, todos passados.
- **Run, SHA buscado e `TRUST_BINDING`.** `run_context` é obrigatório (sem ele, HOLD `RUN_CONTEXT_MISSING`) e traz o SHA em que o job buscou o executor e a política (`--trusted-sha`); ele tem de ser o `trusted_sha` da decisão. A decisão registra o gate `TRUST_BINDING` (`trust_binding`: o commit de confiança que o gerador recebeu é a base protegida lida na API), e o executor recusa uma decisão sem ele.
- **Identidade dos commits.** O verificador lê cada commit do PR, não só o diff final. Cada um tem de ser do autor e do committer da automação, ter um pai só, não nomear co-autor e tocar só arquivos que a atualização pode tocar. Um commit acrescentado e revertido aparece aqui e não no diff.
- **Par apko e limite de arquivos.** A política lista as unidades de rota ativa (`contract.route_active_units`, hoje só `nodejs22`). O `verify` passa `--route-active` ao gerador só para elas; o consumidor exige o par apko exato dessas unidades e nenhum das outras; o limite é por tipo de PR: `max_files` (a receita e os três arquivos da pasta de release) mais os dois do par, só para uma unidade de rota ativa. Trocar a lista é mudança de política, em caminho protegido, e acompanha a troca da rota de uma unidade.
- **Verificador e política.** `binary` e `truncated` valem só `false`; uma versão com zero à esquerda (`1.2.04`) não é versão; `max_file_bytes` conta bytes, não caracteres; a política não pode deixar de proibir os prefixos do piso (workflows, verificador e executor, matriz de identidades, a própria política, pastas de release, testes).
- **Workflow.** Os SHAs observados na API são conferidos por `case` e comprimento, não por `grep` de linha (um valor de duas linhas com um SHA bom passava); os passos de guarda são executados nos testes, inclusive o guarda de ref do `verify`.

## Corte 2c: o que mudou depois do 2b (reserva 7192179557, só código)

- **Sem retrocesso de versão no release do Node.** `tests/contracts/test_node_release_no_rollback.py` roda na CI de todo PR, de qualquer autor: as pastas `v<versão>` são versões da linha da unidade (três números, sem zero à esquerda), a receita nomeia a pasta mais nova da linha, e, contra o commit pai, a pasta mais nova já fixada não some, a receita não anda para trás e uma pasta nova é maior que todas as anteriores.
- **O par apko é um modelo fechado.** `tests/contracts/test_apko_pair_closed_model.py`: cada arquivo do par das unidades de `route_active_units` tem, fora de linhas em branco e de comentários, exatamente as linhas do modelo da variante. Uma chave nova de `environment`, `entrypoint`, `accounts`, `repositories`, um pacote a mais, tag ou âncora falha.
- **Executor:** um PUT 2xx sem `merged: true` é `MERGE_OUTCOME_UNKNOWN`; `mergeable_state` `unknown` é relido até três vezes antes de `PR_NOT_CLEAN`.
- **Verificador e consumidor:** os commits são lidos antes da releitura final e o último é o head (`COMMITS_NOT_THE_HEAD`); `route_active_units` que não é lista de textos é `POLICY_INVALID`; o `VERSION` do consumidor é o do verificador, sem zero à esquerda.
- **Workflow:** os dígitos hexadecimais são escritos por extenso nos três `case`; o passo de busca do `merge` tem teste que o executa.

## O abridor do PR mecânico (corte 3, decisões 7270493726; só o executor)

`pipeline/scripts/mechanical_update_open.py` abre o PR de uma atualização a partir de um **pacote fechado** (unidade, versão, SHA base e os arquivos exatos que o contrato do gerador nomeia, cada um com o SHA-256) que o job `produce` monta com o código protegido. Ele roda num job `open` próprio, sem checkout, sem `git` e sem ação, com o mesmo PAT do merge, lido do AWS Secrets Manager (`AWSCURRENT`, JSON com a chave `github_pat`) pela role compartilhada por OIDC, sem Environment (decisão A3; a role vem do secret de configuração mascarado `DEV_CONFIG_ROLE`, comparado com a variável do repositório, e o identificador do segredo vem da cópia mascarada `DEV_CONFIG_PAT_SECRET_ID`, comparada com a variável `MECHANICAL_UPDATE_PAT_SECRET_ID`, para que nenhum dos dois apareça em claro no cabeçalho dos passos do log público; ausência ou divergência é recusa antes de qualquer chamada à AWS; nenhuma credencial nova é criada, e a cópia é só um identificador, nunca a PAT). Escreve pela API de dados do Git: blobs, uma árvore sobre a base, **um** commit (um pai, sem co-autor) e a ref `mechanical/<unidade>-<versão>`, e abre o PR para a `develop` (não rascunho).

- **Idempotente** pela chave `(unidade, versão)`: ref e PR existentes com a mesma árvore e a mesma base devolvem o PR (`EXISTING`); outra árvore, outra base, outro head ou mais de um PR é HOLD, e a ref nunca é reescrita. Uma ref sem PR (`OPEN_INCOMPLETE`) é completada na repetição.
- **Conjunto completo e linha do Node.** O pacote traz o conjunto inteiro da unidade antes da primeira chamada: a receita, os três arquivos da pasta de release e, numa unidade de rota ativa, os dois do par apko (bytes iguais aos da base só somem do diff do PR). A versão começa pelo major da unidade (`VERSION_NOT_OF_THE_UNIT`), como no gerador.
- **PR encerrado.** A consulta lê PRs de qualquer estado para o ramo. Um PR encerrado, com a ref preservada ou apagada, é `PULL_CLOSED_FOR_BRANCH` (HOLD): repetir não abre um segundo PR para a mesma atualização; reabrir é decisão humana.
- **Resposta perdida da ref.** Depois de enviar a criação da ref, qualquer falha relê a ref: o commit criado ali é `OPEN_INCOMPLETE` (saída 3; repetir completa); ref ausente é HOLD; releitura que também falha é `OPEN_INCOMPLETE` com `REF_STATE_UNKNOWN`.
- **Base que avança.** A `develop` é relida antes da primeira escrita visível (`BASE_CHANGED`, HOLD, só objetos sem ref) e depois do PR, com o `base.sha` do PR comparado à base do pacote. A leitura antes do PR vale também na retomada de uma ref legítima sem PR: base avançada é HOLD com a ref preservada e zero PRs criados. Se avançou depois da escrita, o resultado é `OPEN_INCOMPLETE` com `BASE_ADVANCED_AFTER_WRITE` e o número do PR; nunca `OPENED` nem `EXISTING`.
- **`NOOP`:** a versão pedida igual à da receita da base não abre nada; menor é HOLD (`VERSION_NOT_NEWER`). A decisão vem da versão da receita, não de uma comparação de `PINS`.
- **O abridor não acrescenta confiança.** O `verify` julga o PR como qualquer outro e, agora, **recusa um PR cujo head não seja `mechanical/<unidade>-<versão>`** (`HEAD_REF_NOT_THE_OPENER`). Até o ruleset de `mechanical/*` entrar na lista do Owner, essa é a única barreira do nome.
- **Fora desta entrega:** o construtor do pacote (`produce`), o workflow do `open` e o gatilho do ciclo, que dependem do produtor da Claude C (7270287992); o recálculo de `coverage_evidence` e o `RECORDED_BY_COLLECTOR`.

## Prova hospedada (D19-R1 §5, do Conductor e do Owner)

Os seis cenários são provados em execução real, depois da revisão e de autorização própria: atualização elegível (PR, CI e merge sem humano), mudança extra (HOLD), hash inválido (HOLD), CI reprovada (HOLD), head ou base alterados (nova validação ou HOLD) e execução repetida (sem PR nem merge duplicado). Os testes deste corte provam a lógica de cada recusa por código; não substituem a prova hospedada.

## Configuração que o Owner precisa fazer (nada foi alterado por este corte)

1. Criar uma **Fine-grained PAT** de uma conta que **não** seja administradora do repositório e não esteja em lista de bypass, restrita a este repositório, com o mínimo para mesclar: Contents (escrita), Pull requests (escrita), Checks e Metadata (leitura). Sem permissão de administração.
2. Inserir a PAT, gerada por ele, no segredo do Secrets Manager criado para esse fim (decisão A3 definitiva), como JSON com a chave `github_pat` (a versão lida é a `AWSCURRENT`). **Não** a guarde como segredo de repositório nem de Environment do GitHub: a PAT não tem cópia permanente nos segredos do GitHub Actions. A role compartilhada precisa da permissão de leitura desse único segredo (a mudança de IAM é do Owner). Sem revisores obrigatórios, para não exigir humano por execução saudável.
3. **Ou** ligar `enforce_admins` na proteção da `develop`. Sem um dos dois (conta sem bypass, ou `enforce_admins` ligado), a proteção não barra uma credencial que a contorna, e a garantia da base cai para o read-back.
4. Informar o id numérico da conta da automação para a lista `authors` de `pipeline/mechanical-update/D19.json` (a coordenação o registra por PR revisado).
5. **Precondição da ativação, antes do item 6:** o corte 2b (a seção acima, em código) integrado, e a **prova hospedada dos seis cenários** (a seção anterior), inclusive a recusa da PAT ao mesclar sem os checks exigidos (D19-R2). Sem as duas, a variável não se define. A PAT dos itens 1 e 2 no Secrets Manager e a leitura permitida à role são a condição para essa prova existir.
6. Só quando decidir ativar: definir a variável `MECHANICAL_UPDATE_ENABLED` com o valor exato `true` (minúsculas: a ativação é conferida byte a byte num passo, e `TRUE` não liga). Este corte não a define.

## Contrato do gerador consumido (v3) e como o PR é conferido contra a pasta candidata

O consumidor aceita só `factory-recipe-generator-d19-v3` (`schema_version` 3, geração `2.0.0` na política). `TRUST_ROOT` e `GENERATOR_CODE` vêm `DECLARED` com `gates_verified` falso (o gerador não atesta o próprio código nem a própria raiz de confiança), e `TRUST_BINDING` é um gate a jusante que **este wrapper** cumpre: ele autentica o commit de confiança como a base protegida lida na API (`trust_commit` igual à base do PR e à `develop`). A v2 é recusada; não há convivência. O gate `ACQUISITION_PATH` (o caminho de download que um coletor observou) é informativo: o consumidor o exige no estado `NOT_OBSERVED`, que é o que o gerador emite quando roda pela linha de comando do verificador (que não passa registros de aquisição). Ele nunca conta como aprovado nem satisfaz outro gate. `RECORDED_BY_COLLECTOR` (documentado pelo #296, só alcançável com registros que essa linha de comando não fornece), qualquer outro estado e qualquer gate desconhecido dão `GATES_INCOHERENT`. Uma unidade de rota ativa traz também o par `apko_config`: os dois arquivos podem estar no PR (e então são comparados por SHA-256 com o contrato) ou ficar como estão, e nesse caso o `verify` prova que o do head é o que o contrato gera.

A pasta `candidate/` que o gerador leu é a do head lido pela API, não a de `refs/pull/<n>/head` (que anda). O `verify` confere que a pasta está no mesmo commit e que cada arquivo da pasta de release, inclusive a `.sig` (que nenhum hash do contrato prende), tem os mesmos bytes do head; sem isso uma assinatura trocada entre a leitura do gerador e a do PR passaria.
