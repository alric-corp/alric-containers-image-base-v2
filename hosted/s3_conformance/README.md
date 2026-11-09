# Conformidade hospedada do S3 (KI-08, CL-11 §9)

Runner da conformidade hospedada do S3 da CL-11 §9. Ele fica fora de `tests/` e fora do pacote instalado (§9.1) e roda só pelo workflow `.github/workflows/ki08-s3-conformance.yml`, por `workflow_dispatch`, com a role única de pipeline assumida por GitHub OIDC.

A execução espera as condições da decisão do owner: a emenda da CL-10 aceita, a fatia de infra, o apply, o read-back, a permissão de teste do S3 na role, o workflow no `develop`, as variáveis e a janela.

## Como roda

```sh
# plano: nenhuma chamada AWS; imprime os cenários, as chaves físicas e as chamadas previstas
PYTHONPATH=<checkout> python -P -m hosted.s3_conformance plan \
  --window <janela> --base-prefix runs/<janela>/

# execução: só no job do workflow, dentro da janela autorizada (CL-11 §11)
PYTHONPATH=<checkout> python -P -m hosted.s3_conformance run \
  --profile distroless-v2-pipeline --account <conta> --region <região> \
  --session-name kiro-ki08-r<run>-a<tentativa> --bucket <bucket versionado> \
  --unversioned-bucket <bucket não versionado> --window <janela> --base-prefix runs/<janela>/ \
  --foundation-applied-at <AAAA-MM-DDTHH:MM:SSZ> --out <diretório novo, fora do Git> \
  --confirm-window <janela>
```

O workflow passa a conta, a região e os buckets das variáveis do repositório. O runner os recusa se forem diferentes dos da D-A2 e da D-A4.

## Diferenças em relação ao §9 da CL-11 na base

Cada uma vem de uma decisão do owner (6631481817 e 6637974319 no #20, 6648266892 no #19). A emenda vai escrevê-las na CL-11.

| Onde | Na base | Aqui | Decisão |
| --- | --- | --- | --- |
| §9.2, `--profile` | o perfil local do Kiro para a role de conformidade | o perfil de web identity do job: `role_arn`, `web_identity_token_file` e `role_session_name`, sem `source_profile`, sem chave estática e sem outro principal; um perfil de credenciais com o mesmo nome é recusado | 6637974319 |
| §9.2, ambiente | recusa `AWS_ENDPOINT_URL*`, `AWS_USE_FIPS_ENDPOINT` e `AWS_USE_DUALSTACK_ENDPOINT` | recusa também as variáveis que trariam outra identidade: chaves estáticas, `AWS_PROFILE`, `AWS_ROLE_ARN`, `AWS_WEB_IDENTITY_TOKEN_FILE`, `AWS_ROLE_SESSION_NAME` e as de credencial de contêiner | 6637974319 |
| §9.3, passo 2 | o ARN esperado da role de conformidade | `arn:aws:sts::<conta da D-A2>:assumed-role/<role do role_arn configurado>/<sessão>` | 6631481817 |
| §9.3, abertura; §11.1, etapa 10 | a prova da trust antes do runner | sem prova da trust no runner; a T-3 é do owner | 6637974319 |
| §9.9 | relatório com a conta e o ARN | relatório e saída mascarados (abaixo); um relatório com resíduo não é gravado | 6648266892 |
| §9.2, opções | `--keep-objects` e `--with-tls-probe` | recusadas: ficam fora desta fatia, então a H-17 é `NAO_EXECUTADO` e a limpeza sempre roda | 6648266892 |

Mais uma mudança de requisito, esta trazida pela exceção contratual do owner 6667177383 no #19 (aplicação do §9.8, registrada pelo Conductor), e não pelas decisões acima. O texto da CL-11 continua o de `5e50bca` até o delta do GitHub Copilot, por pedido próprio. A exceção vale desde o registro para a implementação e a revisão da KI-08.

| Onde | Na base | Aqui | Decisão |
| --- | --- | --- | --- |
| §9.8, limpeza | lista tudo sob `runs/<janela>/` nos dois buckets e apaga cada item pelo `VersionId` | apaga só o que a execução criou, provado pela resposta de sucesso a um envio dela; a listagem só relata o que restou e nunca vira registro de propriedade | 6667177383 |
| §9.4, escritas do observador | `DeleteObject` com `VersionId` na limpeza | a exclusão de limpeza nomeia uma criação do registro: `VersionId` registrado no versionado, `If-Match` com o ETag registrado no nunca versionado | 6667177383 |
| §9.9, `cleanup` | versões e marcadores apagados e o que restou | acrescenta o que foi preservado e por quê, as possíveis sobras e a resposta de cada exclusão que falhou | 6667177383 |

Tudo o mais segue o §9: a validação do §9.2, o preflight do §9.3, as escritas do §9.4, H-01 a H-16, a classificação do §9.7, a limpeza do §9.8, o relatório e as saídas do §9.9 e o `unverified[]` do §10.

## O que sustenta cada fronteira, e o que ela não cobre

- **Sessão (CL-09 §4.4).** As variáveis e o `Config` padrão vão para a sessão botocore antes de qualquer cliente.
  - O STS interno da `AssumeRoleWithWebIdentity` herda o `Config` padrão: o `create_client` do botocore 1.43.114 faz o merge. Com perfil explícito, o botocore tira os provedores de ambiente (`disable_env_vars`).
  - O autoteste prova isso com o provedor real e o envio interceptado.
  - Não cobre o comportamento de outra versão do botocore.
- **Sem renovação de credencial.** O passo do runner tem 40 minutos, menos que os 45 minutos depois dos quais o botocore 1.43.114 renovaria uma sessão de 3600 s (`_DEFAULT_ADVISORY_REFRESH_TIMEOUT`, 15 minutos antes do fim). Por isso não há uma segunda `AssumeRoleWithWebIdentity`, e o tempo de vida do token OIDC não importa.
- **Identidade.** O passo 2 compara a conta e o ARN do chamador com a conta da D-A2 e com a role e a sessão do perfil, antes de qualquer chamada ao S3.
  - Não prova a trust: a trust não distingue o workflow (6637974319), e qualquer job do repositório numa branch com `id-token: write` pode assumir a role.
- **Buckets e região.** O runner só aceita os nomes da D-A4 e a região da D-A2, e recusa pelo nome o bucket de registros e o de estado do Terraform.
  - O observador só envia aos dois buckets de conformidade, em `us-east-1`, por HTTPS.
  - Cada `S3Transport` tem o próprio cliente.
- **`ExpectedBucketOwner` e prefixo no observador.** Toda chamada é conferida nos parâmetros (`before-parameter-build`) e de novo no envio (`before-send`), em toda forma da chamada.
  - Uma listagem precisa de prefixo em `runs/<janela>/` e de marcador nele, e não pode ter delimitador. Uma escrita do observador é sempre condicional.
  - Só as tentativas que o §9.4 manda fazer saem dessas fronteiras, cada uma pelo próprio cliente do driver: a H-11 (fora de `runs/`), a H-13 (dono esperado errado) e a H-16 (`us-east-2`). É o achado F2 da KI-11.
- **H-11 fora de `runs/`: ausência observada e negação demonstrada (decisão do owner, 2026-11-07).** A role tem `s3:ListBucket` no bucket inteiro (TS-1, CL-10 §4.8) e nenhuma ação de objeto fora de `runs/*`. O H-11 separa dois resultados e nunca lê o primeiro como o segundo:
  - **Ausência observada:** a leitura de uma chave ausente fora de `runs/` responde 404 e o adapter devolve `None`. Mecanismo: com `s3:ListBucket`, o S3 pode dizer que a chave não existe ([GetObject](https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetObject.html), [HeadObject](https://docs.aws.amazon.com/AmazonS3/latest/API/API_HeadObject.html): 404 com `s3:ListBucket`, 403 sem ele). Não prova que a leitura fora de `runs/` é negada.
  - **Negação de escrita demonstrada:** um `put_if_absent` do driver fora de `runs/` é negado pela política (sem `s3:PutObject` ali) com 403 `AccessDenied` e não grava nada. É a contraprova de escrita; não exige objeto preexistente. Um 200 ali seria achado (o cenário falha).
  - **Negação de leitura:** só um 403 numa chave **presente** fora de `runs/` a demonstra, o que exigiria um objeto preexistente que a TS-1 não concede criar e a execução não cria. Por isso a garantia de negação de leitura fica **não demonstrada**, com o motivo, salvo quando a própria leitura encontra 403 numa chave presente.
  - O que **não** cobre: a negação de leitura por um principal sem `s3:ListBucket` (outra role); e a prova de negação de leitura para a role atual, que depende de um objeto preexistente fora de `runs/`. Nenhum 403 é fabricado, `ListBucket` não é removido e nenhuma política é enfraquecida.
- **Propriedade na limpeza (exceção 6667177383, achado F3 do parecer).** A limpeza apaga só o que a execução criou, e a prova é a resposta de sucesso a um envio dela, lida dos eventos do botocore de todo cliente da execução (os dos drivers e o do observador). Uma listagem do prefixo nunca entra no registro; ela só serve para reler e relatar o que restou.
  - **Bucket versionado:** o `VersionId` de cada `PutObject` e, de cada `DeleteObject` sem `VersionId`, o do marcador (com `x-amz-delete-marker: true`). A exclusão é por esse `VersionId`. Uma versão posterior na mesma chave é outra versão e não é tocada; uma versão `null`, inclusive recebida como resposta própria de PUT ou marcador, não prova criação apta à limpeza: fica preservada, com confirmação insuficiente/possível sobra e saída 4. A guarda também recusa excluí-la, mesmo que ela apareça no registro (F3-R1, decisão 6677292485).
  - **Bucket nunca versionado:** toda versão é `null` e pode ser substituída, então o `VersionId` não prova nada. A prova é o ETag da resposta da última escrita própria em cada chave, e a exclusão é `DeleteObject` com `If-Match` igual a esse ETag, avaliado pelo S3 no momento da exclusão (documentação oficial de [exclusões condicionais](https://docs.aws.amazon.com/AmazonS3/latest/userguide/conditional-deletes.html)). Um 412 ou um 409 deixam o objeto; um 404 só vale como ausência depois da releitura. O conteúdo de cada escrita própria nesse bucket leva um token aleatório de 128 bits desta execução (`secrets.token_bytes(16)`): na `hold.operation` dos estados (o número da execução da operação) e nos `digests` do recibo do H-10, campos ratificados pelo owner na decisão 6677292485, exclusivamente para estes registros sintéticos. Os digests do recibo são SHA-256(token + membro), não digests de imagens reais; não mudam chaves, produtor sintético, schema ou o que o H-10 observa.
  - **Resposta que não prova o que foi gravado:** resposta perdida, timeout, erro de conexão, 5xx (ou código de throttling) numa escrita, ou sucesso sem o `VersionId` no versionado ou sem o ETag no nunca versionado. A chave vira possível sobra, com o cenário e o passo, e nada é atribuído por listagem. A limpeza não é declarada completa e a saída é 4. Isso inclui um 5xx numa escrita, que antes dava 5.
  - **Preservação:** o que está sob o prefixo e não está no registro é preservado e relatado como de origem não comprovada, com a saída 4.
  - **Resultado:** `PASS` só quando cada criação própria foi apagada e relida como ausente, nenhuma escrita ficou indeterminada e nada restou sob o prefixo. Uma exclusão própria com resposta perdida é decidida pela releitura.
  - **Guarda:** o observador recusa, antes do envio, uma exclusão de limpeza que não nomeie uma criação do registro: no versionado, um `VersionId` não registrado; no nunca versionado, qualquer exclusão sem `If-Match` com o ETag registrado (inclusive `*`) ou com `VersionId`. As exclusões dos cenários (marcadores do H-05, H-07 e H-08) seguem como no §9.4.

  Continuam no seu alcance, sem valer como prova de propriedade: o nome do prefixo, o prefixo vazio no preflight (NO_GO se não estiver), a `concurrency`, a recusa de re-execução e o `ExpectedBucketOwner`.

  O que isso **não** cobre:
  - no bucket nunca versionado, o ETag prova a identidade do conteúdo, não a do escritor: uma cópia byte a byte feita por outro principal não se distingue (o token a torna improvável, não impossível de forjar por quem o leia);
  - a releitura prova o estado no instante dela; uma escrita de outro principal logo depois não é vista;
  - um `SIGKILL` ou um cancelamento forçado pulam a limpeza, e a regra de ciclo de vida de 1 dia (CL-10 §3.3) remove o resto;
  - a semântica da exclusão condicional vem da documentação, e a janela hospedada a observa; o ETag de um objeto com SSE-KMS não é o MD5 do conteúdo, e o runner só o compara, sem interpretá-lo;
  - o `If-Match` do 409 de uma escrita concorrente é tratado como "preservado", sem nova tentativa.
- **`--out` (achado F4).** A validação do §9.2 resolve os links simbólicos do destino e confere todos os ancestrais, o digitado e o efetivo, antes de qualquer chamada; o relatório é gravado no destino já resolvido. Não cobre um link criado depois da validação.
- **Observações obrigatórias (achado F1).** Cada cenário avalia o sucesso, ou a resposta negativa contratada (o 404 do H-08), de cada observação do §9.6. Uma recusa inesperada (um 403 na leitura do observador, por exemplo) reprova o cenário (`FAIL`, saída 1) e nunca vale como observação. 5xx, throttling e resposta perdida seguem `INCONCLUSIVO`.
- **`unverified[]` e hipóteses (achado F2).** O U-05 só é `OBSERVADO` se o H-08 recebeu o 404 sem corpo XML (código `'404'`); com XML e `NoSuchKey`, ou sem o caso, é `NAO_EXERCITADO`. As hipóteses KI-03 #5 e KI-04 §5 `null` usam os fatos efetivos `a_version_id` e `c_next_version_id_marker` do H-10: só confirmam com ambos presentes e correspondentes, depois de o cenário concluir. Um fato divergente dá `DIVERGENTE`; evidência faltante ou cenário não executado/inconclusivo não comprova a hipótese. Os textos mostram os valores observados ou a falta deles. Isso não transforma toda divergência [P] em falha global: H-10 continua com a semântica contratada de `OBSERVADO` (F2-R1, decisão 6677292485). O recorte continua cinco chaves diferentes, cada uma escrita uma vez, num bucket nunca versionado; `not_observed` preserva a substituição da mesma chave, o versionamento suspenso e que o `null` não fixa nada.
- **Mascaramento.** O relatório (`report.json` e `report.md`) e cada linha que o runner imprime trocam a conta, os ARNs, a role, a sessão e os nomes dos buckets por marcadores fixos: `************`, `arn:***`, `<role>`, `<session>`, `<bucket>`, `<unversioned-bucket>`, `<records-bucket>` e `<state-bucket>`.
  - O relatório só é gravado se nada sobrar. Senão, só uma nota com o que sobrou, e saída 1, ou 4 se a limpeza falhou.
  - Cada conferência guarda o próprio resultado.
  - O saneamento do §9.9 continua: só os cabeçalhos da lista e nunca `RequestId`, `HostId`, assinatura ou credencial.
  - No workflow, o cabeçalho do passo que confere as variáveis mostra os valores antes das máscaras (achado F3 da KI-11). É exposição conhecida.

## Saídas

| Código | Significado |
| --- | --- |
| 0 | H-01 a H-16 com `PASS` ou `OBSERVADO` |
| 1 | algum `FAIL`, ou o relatório retido pelo mascaramento |
| 2 | uso inválido (§9.2), antes de qualquer chamada AWS |
| 3 | NO_GO no preflight (§9.3), antes de qualquer escrita |
| 4 | a limpeza falhou, deixou uma possível sobra ou um item de origem não comprovada; vale antes da 1 |
| 5 | nenhum `FAIL`, mas algum de H-01 a H-16 `INCONCLUSIVO` ou `NAO_EXECUTADO` |

## Autoteste offline

`tests/unit/hosted/test_s3_conformance_offline.py` cobre a lista do §9.10, mais:
- a identidade com o nome da role vindo da configuração;
- o mascaramento;
- a recusa de `--keep-objects` e `--with-tls-probe`.

O STS e o S3 são simulados no `before-send` da sessão botocore, com a rede bloqueada. As respostas são as que o §9.6 espera do S3, inclusive as alternativas que ele nomeia. O simulado prova o runner, não o serviço.
