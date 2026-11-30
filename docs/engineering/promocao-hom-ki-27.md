# Promoção DEV → HOM da KI-27

## Identidade administrativa

A D57 atualiza a D53 para uma role operacional externa à IaC por conta. A sessão administrativa temporária do IAM Identity Center atende ao bootstrap. Em operação, cada perfil da CLI usa web identity do GitHub, com STS regional, verificação da role e da conta pelo CL-09 e validade máxima de 3.600 segundos. O subject imutável usa os IDs da organização e do repositório e a faixa de branches do CL-10 §4.6. O job privilegiado também confere emissor, branch protegida e SHA. A trust de branches por si só admite outros jobs do mesmo repositório. A proteção de branches e o inventário de workflows da #234 continuam necessários. [D57](https://github.com/alric-corp/alric-containers-image-base-v2/issues/36#issuecomment-7082296280) · [Read-back DEV](https://github.com/alric-corp/alric-containers-image-base-v2/issues/20#issuecomment-6731211911)

Em 22/11/2026, o STS do perfil que o Owner autenticou retornou a conta HOM do CL-10. As leituras administrativas confirmaram o provedor da própria conta, audiência STS, subject imutável do repositório e ausência da role candidata (`NoSuchEntity`). Foi avaliado o mesmo nome lógico de DEV na conta distinta. O IAM Access Analyzer validou a trust proposta. A simulação das operações administrativas `CreateRole` e `PutRolePolicy` resultou em `allowed`. A permissão efetiva de escrita e a assunção OIDC da role HOM ainda precisam de prova. O ECR de sa-east-1 retornou zero repositórios. Os três buckets listados na conta não têm vínculo com uma fundação HOM V2 aprovada. O preflight encerrou em HOLD com zero mutações. SHA-256 do relatório sanitizado `5282af1fb06afa65e09bb1648e0a6e201ca699b0f1f1381d404eab3d1ead8ac4`.

Depois da #41, o script administrativo local confere novamente STS e OIDC, confronta o inventário aprovado com ECR e S3, valida a inline por par ação/recurso e no Access Analyzer e imprime o hash do plano. A aplicação requer esse mesmo hash, nova leitura da identidade e da role e confirmação de que a role criada continua com o mesmo RoleId e sem políticas. Se uma das escritas falhar, a execução para. A retomada de uma role parcialmente configurada exige reconciliação. Um segundo processo deve reler trust, duração, path, inline, managed policies e o provedor e comparar os hashes antes de configurar a variável GitHub `FACTORY_V2_HOM_OPERATOR_ROLE_ARN`. As configurações administrativas completas ficam fora do Git.

## Permissões operacionais HOM

| Recurso verificado | Ações IAM necessárias | Uso |
| --- | --- | --- |
| Cada ARN de repositório aprovado em HOM | `ecr:DescribeRepositories`, `ecr:GetLifecyclePolicy`, `ecr:DescribeImages`, `ecr:BatchGetImage` | Inventário, lifecycle, leitura de manifests e de stable e enumeração dos referrers por subject via `ecr:BatchGetImage` |
| Os mesmos repositórios | `ecr:GetDownloadUrlForLayer`, `ecr:BatchCheckLayerAvailability`, `ecr:InitiateLayerUpload`, `ecr:UploadLayerPart`, `ecr:CompleteLayerUpload`, `ecr:PutImage` | Download e hash dos blobs, upload por partes, manifests por digest e stable depois dos holds |
| ARN do bucket de registros aprovado | `s3:ListBucket`, `s3:ListBucketVersions`, `s3:GetBucketVersioning`, `s3:GetBucketPolicy`, `s3:GetLifecycleConfiguration`, `s3:GetBucketObjectLockConfiguration`, `s3:GetEncryptionConfiguration` | Conferir proprietário, região, versão, proteção e retenção. O nome da operação API de lifecycle é GetBucketLifecycleConfiguration |
| Objetos de `v2/HOM/{releases,approvals,evidence,receipts}/` | `s3:GetObject`, `s3:GetObjectVersion`, `s3:PutObject` | O IAM exige `If-None-Match: *` para criar. A listagem de versões fica restrita aos quatro prefixos por `s3:prefix` |
| Estado por artefato e trava do destino | `s3:GetObject`, `s3:PutObject` | A leitura alcança o estado HOM para detectar operações reaproveitadas. A escrita alcança apenas chaves individuais do inventário ratificado e a trava. A trava requer criação condicional ou comparação de ETag |
| Identidade da sessão | `GetCallerIdentity` | STS confirma a identidade. A API dispensa concessão adicional na inline |

A cópia usa a API ECR assinada e as camadas originais das assinaturas. Dispensa token de login do registry, ações de criação/exclusão de repositório, reemissão de assinatura e classes de conformidade de DEV. As operações de leitura usam sessões novas da mesma role por ambiente. O escopo IAM dessa role inclui as escritas autorizadas para o ambiente. A RD-08(a) fixou SSE-S3/AES256. [ListImageReferrers no ECR](https://docs.aws.amazon.com/AmazonECR/latest/APIReference/API_ListImageReferrers.html) · [Permissão de lifecycle do S3](https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetBucketLifecycleConfiguration.html) · [Escritas condicionais S3](https://docs.aws.amazon.com/AmazonS3/latest/userguide/conditional-writes.html)

## Execução e recuperação

`pipeline/scripts/promote_hom.py` oferece `approve`, `plan`, `execute` e `verify`. A autoridade vem do documento original versionado, das duas aprovações CL-12, do run emissor de cada aprovação e da prova DEV por unidade. O leitor verifica tentativa, SHA, workflow, origem, hash do arquivo publicado e correspondência com os bytes da release. Reavalia cobertura e consumer smoke. Um run que apenas encontrou uma aprovação já existente não substitui o run que a emitiu. Os recibos, eventos, estados e stable da release inteira devem satisfazer `aggregate_ready` em DEV.

A aprovação HOM usa a Parte B da #233. O coletor autentica a tentativa da aprovação DEV e a tentativa de `independent-read-dev.yml`, verifica os hashes dos artefatos e produz o esquema 2 do CL-12 §3.2. O comando da OP 1 lê o registro e a aprovação de DEV, verifica TRUST e SCAN em DEV e grava a aprovação em HOM por criação condicional. O backend ECR de HOM entra pelo ponto de extensão da composição CL-09. A cópia exige o relatório HOM de esquema 2, a aprovação S3 correspondente e uma só operação DEV para todas as unidades. O instante da aprovação deve ser o início do run emissor. [Contrato candidato da Parte B](https://github.com/alric-corp/alric-containers-image-base-v2/pull/252)

O plano fixa as versões e hashes originais, digests aprovados, controles de destino, estado anterior de HOM, operação DEV, unidades, índice, manifests de plataforma, blobs e relações subject/referrer. Um destino divergente ou um formato OCI incompatível encerra a operação em HOLD. Os artefatos suportados são os índices da Factory com linux/amd64 e linux/arm64 e referrers OCI 1.1 de índice e plataforma previstos pelo contrato de assinatura. O leitor segue também os referrers dos próprios referrers, até o fim de cada ramo ativo. TRUST verifica os tipos de assinatura e atestação exigidos por meio do cosign confinado. Os gates de origem e destino usam layouts obtidos separadamente e a barreira de evidências da CL-09 §9.9. Para o destino, a #42 propõe a opção B da CL-14 e o julgador de scan da Factory sem transportar exceções de DEV. A decisão D-1 em vigor cobre DEV. A revisão da extensão para HOM antecede a prova.

O executor revalida o plano sob a trava de HOM e usa a sequência de barreiras do CL-05A. Todos os membros passam por cópia por digest e TRUST/SCAN no destino antes da cópia G4 do registro original. O S3 deve devolver uma única versão e os mesmos bytes. Todos os holds precedem a primeira atualização de stable. Toda a release passa por read-back antes do primeiro recibo por unidade. A gravação dos eventos e dos estados finais precede o resultado `RECORDED`. A leitura `verify`, em outro runner, confere plano, ECR, referrers, gates, G4 e agregado e só então emite `PROMOTED` com SHA-256 de cada recibo.

Para a #41 foi proposto um plano imutável em `v2/HOM/evidence/copy-plans/<op>.json` e um mutex em `v2/HOM/state/promotion-lock.json`. A aquisição e a liberação usam If-None-Match/If-Match e um nonce novo. Um erro de transporte ou perda do processo pode deixar a trava ativa. Para liberar, a reconciliação precisa comprovar que o escritor terminou e reler os efeitos pendentes. A passagem do tempo não cerca uma escrita ECR atrasada. O run saudável dispensa intervenção humana, e a repetição concluída relê registros, digests e recibos sem criar novas versões de autoridade.

## Prova hospedada e pendências

1. O [PR #258](https://github.com/alric-corp/alric-containers-image-base-v2/pull/258) prepara a IaC da #41. A prova aguarda a extensão da CL-10, inventário V2, prefixos, proteção contra exclusão/sobrescrita, parâmetros RD-02/06/07/08, data de habilitação do versionamento e read-back de bucket e repositórios. O contrato de consumo usa um JSON privado com `account`, `region`, `role_arn`, `bucket`, `repository_prefix`, `repository_arns` (por artefato), `lock_key`, `plans_prefix`, `window`, `versioning_enabled_at`, `policy_deny_sids` por ambiente, `s3_control_hashes` (policy, lifecycle, object_lock, encryption) e `repository_control_hashes` por artefato. O pin protegido em `pipeline/hom/foundation.sha256` é o hash dos bytes exatos desse arquivo. Ausência do pin, retenção inconclusiva ou leitura negada produz HOLD. [Pendências da #41](https://github.com/alric-corp/alric-containers-image-base-v2/issues/41#issuecomment-7082399644)
2. A Parte B da #233 entrou em develop pelo merge `75e51eebf8f77f253503811bc52fc40ca64cbfec`. O teste de integração chama o emissor real da OP 1, com duas composições e registros em memória. Na prova hospedada, obter uma aprovação HOM original e reler o registro create-once antes da cópia. [Coordenação da #233](https://github.com/alric-corp/alric-containers-image-base-v2/issues/233#issuecomment-7088199295)
3. A #42 entrega os templates `pipeline/hom/approve-policy-hom.yml` e `pipeline/hom/promote-hom.yml` para instalação nos caminhos homônimos de `.github/workflows/`, junto com a matriz, inventário e retenção RD-09 sob reserva. Os jobs requerem dispatch em develop protegida, OIDC, artefatos autenticados e exclusão de escritores por destino. O job independente publica `hom-promotion-attestation`, com SHA, operação, plano e hashes dos recibos, depois de verificar o destino. A retenção proposta para os dois artefatos de Actions é de 90 dias conforme a política de relatórios vigente.
4. Após o bootstrap e o read-back, configurar os bindings de HOM e selecionar uma release com provas válidas. Na janela controlada da #46, restringir o escopo da política à unidade da prova por alteração revisada. Executar plano, cópia e leitura independente com os mesmos digests. Registrar SHA do checkout, do plano, versões S3, recibos e tentativas GitHub. Repetir a mesma operação e conferir a ausência de novos objetos de autoridade. Executar contraprovas de autoridade e integridade em escopo isolado autorizado.
5. Entregar o resultado hospedado à #179 para decidir a ativação recorrente. O estado atual da #42 é implementação offline com preflight administrativo observado. A política HOM integrada está desabilitada.

## Retenção D59 e recovery

A promoção registra reserva, conclusão e elegibilidade em
`v2/HOM/releases/retention-ledger/<sequência>.json`, na mesma trava CAS de promoção. Cada
entrada é create-once, lida por versão via leitor independente. A reserva
vincula `op_id`, release, plano e inventário OCI antes da cópia. A conclusão
exige o read-back integral, os recibos e os hashes/versões dos registros
históricos. O veto observado em um recibo FAILED também entra no diário
durável. Recibos FAILED de releases sem promoção continuam fora da expiração.

Por repositório, a janela usa a ordem das conclusões confirmadas e dos recoveries
confirmados, com stable seguida de até dois alvos distintos. Uma release sai da
retenção somente quando sai de todas as suas janelas, porque o recovery é da
release inteira. O diário preserva a closure das releases ainda mantidas e das
reservas incompletas. Um manifesto compartilhado só se torna elegível com a
aposentadoria do último consumidor. O mecanismo gera marcas por manifesto
(inclusive índices, filhos e referrers), sem selecionar blobs individualmente:
o ECR gerencia blobs pelo vínculo aos manifestos.

A elegibilidade é irreversível. A promoção bloqueia a reutilização de uma release
ou de um manifesto já indicado para expiração, mesmo que ele ainda exista ou
tenha sido republicado externamente. Isso também protege contra uma execução
assíncrona que comece depois da liberação da trava. Um `op_id` de promoção ou de
recovery continua vinculado no diário quando os registros históricos deixam de
existir. O leitor HOM trata somente o marcador e a versão vinculados em um sinal
durável como histórico em expiração. Um marcador não explicado ou uma segunda
versão ainda causam recusa. O leitor DEV preserva a regra de histórico anterior.

A integração do recovery no runtime usa a mesma trava e as mesmas barreiras de
escrita de stable. Exige release original, aprovação, plano, recibos, evidências,
marcas e closure. O resultado confirmado reordena a janela e preserva o
`POST_RECOVERY` e o watermark. O dispatcher `recover-hom.yml` usa somente a sessão OIDC HOM. O job de leitura abre outra sessão e verifica o diário, a closure OCI, TRUST/SCAN, cada recibo, a evidência terminal, os digests de stable e o hold pós-recovery.

A janela nominal de execução da KI-28 deve constar em `recovery_execution` no inventário pinado. O documento identifica a janela (`window`), `workflow`, `executor`, `starts_at` e `ends_at` com fuso, a unidade inteira, release, `source_op` da promoção HOM e `reason`. O executor é o ator autenticado do dispatch e da tentativa em curso. A execução verifica a autorização antes e depois de adquirir a trava. Um retry que adota uma trava ativa requer reconciliação administrativa identificada pelos campos `operation`, `execution`, `revision`, `writer_quiescent` e `evidence_sha256` em `reconcile` na janela. A autoridade externa confere o encerramento do escritor e a ausência de escritas pendentes, arquiva a prova e submete o novo pin à revisão. O dispatcher confere a tentativa anterior na API do GitHub antes de usar CAS. O registro nominal da janela e sua ativação continuam pendentes na #43.

### Interface da fundação e prova

- O perfil pinado `D59-v1` vincula `retention_ledger_prefix` e os controles observados. O ECR exige o seletor positivo `factory-hom-retire-`, AES256 e imutabilidade com exceção para `stable`.
- O S3 mantém os originais com escrita create-once e Deny de exclusão. O evento durável no diário registra a elegibilidade. S3 Lifecycle seleciona por atributos da própria chave e mede a idade desde a criação. Duas versões com a mesma idade e atributos, uma retida e outra aposentada hoje, recebem o mesmo tratamento. Gravar um sinal em outra chave ou arquivar uma cópia conserva a versão original nas mesmas condições. O preflight exige ausência de lifecycle no bucket enquanto essa limitação persistir.
- R-3. O Owner autorizou as ações da inline operacional externa `s3:GetObjectTagging`, `s3:GetObjectVersionTagging`, `s3:PutObjectTagging` e `s3:PutObjectVersionTagging` nos três prefixos `v2/HOM/receipts/*`, `v2/HOM/evidence/*` e `v2/HOM/approvals/*` do bucket de registros confirmado pela D57. O bootstrap confere o inventário e o escopo da inline antes de aplicá-la e relê a policy. [Registro da autorização](https://github.com/alric-corp/alric-containers-image-base-v2/issues/234#issuecomment-7286828501)
- A execução do reconciliador exige 90 dias completos a partir do `LastModified` da versão do evento de aposentadoria. Ele relê o evento e o pacote selado, identifica cada original por versão e digest e só então pode armar a expiração. A configuração de lifecycle continua condicionada à decisão específica sobre `DenyLifecycleConfiguration` e aos gates da #41. [Leitura das tags](https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetObjectTagging.html) · [Escrita das tags](https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutObjectTagging.html) · [Filtros e idade das regras S3](https://docs.aws.amazon.com/AmazonS3/latest/userguide/intro-lifecycle-rules.html)
- O primeiro inventário ativo requer fundação vazia ou migração revisada do
  histórico e das marcas. Diário, vetos e reservas incompletas são duráveis.
  Uma resposta ambígua ao gravar o diário conserva a trava para reconciliação.
  O perfil sem lifecycle não arma seletores. Ativar o perfil depende da prova
  hospedada e da ratificação do inventário e das permissões na #41/#234.
- A prova hospedada futura usa pelo menos quatro promoções, tempos de push fora
  de ordem, closures de tamanhos diferentes e membros compartilhados. Deve
  comparar o preview e o read-back por digest, recuperar o segundo/terceiro
  alvo em cenários isolados e testar perda de runner, expiração parcial e replay.
  Em particular, deve demonstrar o efeito das marcas em referrers, a coleta de
  filhos órfãos sem perda de membros compartilhados e a remoção de marcadores
  órfãos após expiração das versões. Os testes Python controlam o modelo, sem
  decidir o comportamento nativo dos serviços.
