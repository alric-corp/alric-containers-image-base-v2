# Leitura protegida do recibo D57 da HOM

A sessão administrativa do IAM Identity Center responsável pela releitura confere a conta e a role HOM da fundação ratificada, em uma sessão distinta da aplicação. Conta quinze minutos desde a última escrita real na role até o início das quatro leituras. Os documentos, as credenciais e os identificadores AWS ficam no dossiê privado. O leitor consulta um único comentário na #41 usando GitHub Issues de leitura. A preparação mantém a autorização vazia.

## Corpo que Codex C publica na #41

O comentário inteiro é um objeto JSON em UTF-8. O SHA-256 do corpo inclui os espaços, a ordem das chaves e eventual quebra de linha final. A API entrega esse texto no campo `body`. Cada campo da tabela é obrigatório.

| Campo | Conteúdo |
|---|---|
| `schema`, `environment`, `source` | Respectivamente `factory-d57-readback-v1`, `HOM` e `IAM_IDENTITY_CENTER` |
| `applied_plan_sha256` | Digest do plano administrativo efetivamente aplicado, igual ao `applied_plan_sha256` do bootstrap |
| `role_sha256` | `pipeline/hom/identity.py:canonical_hash([conta HOM, nome da role])`, calculado para o alvo realmente confirmado pela sessão |
| `read_session_sha256` | SHA-256 dos bytes ASCII do identificador de chave temporária da sessão de releitura; publicar somente o digest |
| `started_at`, `ended_at` | Início da primeira e fim da última leitura, UTC no formato `YYYY-MM-DDTHH:MM:SSZ` |
| `hash_representation` | `cl10-4.10-v2` |
| `trust_sha256`, `policy_sha256` | SHA-256 canônico, respectivamente da trust e da única inline **observadas**, por `tools/aws_dev_inventory/canonical.py:document_sha256`; hexadecimal minúsculo de 64 caracteres |
| `reads` | Objeto com as quatro chaves exatas abaixo. Cada valor expressa o resultado daquela leitura. O leitor exige quatro `PASS` |
| `inline_count`, `managed_count` | Contagens inteiras da enumeração completa, uma inline e zero managed |

- `GetRole` confere alvo, atributos e trust do plano HOM.
- `ListRolePolicies` percorre todas as páginas e confere uma única inline com o nome esperado.
- `GetRolePolicy` confere o documento da inline, incluindo o conjunto exato de pares ação/recurso e suas condições conforme o plano.
- `ListAttachedRolePolicies` percorre todas as páginas e confirma a ausência de policies managed.

Negação, paginação incompleta, leitura simulada ou resultado inconclusivo mantêm a prova pendente. O coletor administrativo responde pela atestação sobre o IAM. A autenticação do comentário e a conferência dos vínculos são a prova oferecida por este leitor.

## O que a base de confiança fixa

Após a leitura real, a coordenação e dois revisores conferem o dossiê privado e a origem GitHub. A adoção prévia, na base protegida, preenche exclusivamente o campo `authorization` de `pipeline/identity/d57-readback.json`:

| Campos da autorização | Origem independente do comentário candidato |
|---|---|
| `author_id` | ID GitHub numérico da pessoa que a coordenação designou para publicar o recibo |
| `issue_comment`, `body_sha256` | ID da publicação na #41 e digest do texto integral entregue pelo produtor por canal autenticado e conferido por revisão; o hash não pode ser obtido somente do comentário que será julgado |
| `applied_plan_sha256`, `role_sha256` | Plano aplicado autorizado, na conta HOM do inventário ratificado |
| `hash_representation`, `trust_sha256`, `policy_sha256` | Método `cl10-4.10-v2` e par esperado, derivado independentemente dos documentos privados do **plano aprovado** pelo mesmo método. Os hashes de objeto que o bootstrap calcula com `identity.canonical_hash` continuam identificando o material administrativo e podem divergir do par CL-10 |
| `apply_session_sha256`, `read_session_sha256` | Digests dos identificadores temporários de acesso das duas sessões administrativamente confirmadas, calculados pelo procedimento acima |
| `applied_at`, `window_end` | UTC da última escrita efetiva na role e último instante autorizado para as leituras, no mesmo formato UTC do recibo |

A existência de um plano, um recibo de simulação ou a checagem imediata feita pela sessão de aplicação não fornece esses vínculos. O comentário dedicado deve permanecer sem edição. O resultado identifica o estado lido naquela janela.

## Execução em uma base integrada

O operador atualiza a referência local de `origin/develop` do repositório oficial, verifica o SHA completo da `develop` integrada por uma fonte de confiança e usa um checkout limpo, isolado, nesse SHA. Disponibiliza um token GitHub com `issues: read` em `GITHUB_TOKEN`. A chamada usa o código e o pin dessa base:

```sh
python3 -I -B pipeline/scripts/identity_d57_receipt.py --base-sha "$TRUSTED_DEVELOP_SHA"
```

O leitor exige que `HEAD` e `refs/remotes/origin/develop` apontem ao SHA indicado, que o arquivo executado seja idêntico ao blob desse commit e que o pin venha do próprio commit. A origem confiável do SHA e do checkout cabe ao operador ou ao executor protegido. O código recusa redirecionamentos, compara os bytes do comentário conferido e verifica a janela e os resultados. Em `PASS`, entrega JSON com o SHA da base, o link, o digest do comentário, o horário final e `read_back.{issue_comment,policy_sha256,trust_sha256}`. Em `HOLD`, encerra com código 1 e razão. A coordenação vincula a execução real na #234 antes de propor a mudança de V-12 com dupla revisão. A invocação hospedada por um job protegido ainda está pendente. Para o registro pela pipeline, esse job deve executar a CLI da base integrada com leitura da #41 e registrar o vínculo produzido e seu run/tentativa na #234. A chamada local serve à conferência do operador. A CLI não instala workflows, não assume role e não altera a matriz.

[Designação OP1](https://github.com/alric-corp/alric-containers-image-base-v2/issues/36#issuecomment-7294273031) · [Contrato do produtor](https://github.com/alric-corp/alric-containers-image-base-v2/issues/36#issuecomment-7294073896) · [CL-10 §4.10](../../docs/engineering/contrato-ambiente-aws-cl-10.md#410-conferência-por-read-back-leituras-critérios-e-representação-do-hash)
