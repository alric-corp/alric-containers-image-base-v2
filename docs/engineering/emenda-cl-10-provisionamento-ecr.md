# Emenda proposta da CL-10: provisionamento de ECR por política (#236, D52 seção 3)

**Proposta 1b.** O Owner escolheu a opção 1a(a), com uma role operacional por ambiente. A OP1 registra o aceite
da emenda após os pareceres independentes de Codex C e Claude A (OP2). O ato 1c admite separadamente o delta
exato de IAM e o primeiro plano salvo. Para conta, região, role e bucket, valem as referências da CL-10.
[Decisão 1a(a)](https://github.com/alric-corp/alric-containers-image-base-v2/issues/36#issuecomment-7415138151) ·
[Reserva 1b e 1c](https://github.com/alric-corp/alric-containers-image-base-v2/issues/236#issuecomment-7415181286).

## A. Alcance (acrescenta ao §1.3 e ao §8)

1. O recorte é só a criação de repositório ECR `image-base-<artefato>` e da política de ciclo dele, para artefato do
   catálogo autorizado (`distroless_factory.catalog.units`), com o conjunto calculado por
   `tools/infra_plan/ecr_catalog_increment.py` a partir do catálogo e da observação dos recursos existentes. Nenhum
   nome é digitado.
2. O ato 1c permite aplicar o incremento por um contexto específico da role DEV existente, conforme a seção B.
   Bootstrap, alteração da configuração do backend, buckets, outros recursos do §3.3 e qualquer outro plano
   seguem o procedimento do §8.
3. Update, delete, replace, move, import, forget, IAM, política de registro, configuração de conta e recurso fora do
   catálogo não fazem parte do recorte e dão HOLD, sem apply.

## B. Autoridade por contexto na role DEV existente

| Sessão | Permissões | Recusas exigidas |
| --- | --- | --- |
| Build e publicação DEV (PR-4) | As permissões efetivas vigentes dos §§4.6 a 4.9. | Criação de repositório, mudança de sua política de ciclo e escrita no backend Terraform do incremento. |
| **Plan** (contexto temporário de leitura e lock) | `DescribeRepositories` com nomes explícitos, `GetLifecyclePolicy` e `ListTagsForResource` no catálogo DEV. Ler o estado remoto e criar, ler e remover somente o lock de estado (§5.1, passo 9). | Escrita ECR, escrita no objeto de estado e IAM. |
| **Apply** (subject OIDC protegido e próprio) | `CreateRepository`, `PutLifecyclePolicy` e `TagResource` sobre os ARNs DEV `image-base-*` do incremento admitido. Leituras de refresh admitidas, acesso ao mesmo lock e leitura e escrita na chave exata de estado. | Exclusão, políticas de acesso ao repositório, `PutImage` e envio de camadas, alterações de registro, IAM, KMS, outro catálogo e outro ambiente. |

1. A role operacional da DEV é a única role operacional usada. O Plan usa uma sessão temporária de leitura já
   admitida ou um subject de Plan separado se for hospedado com a mesma role. Um Plan hospedado recebe só o
   escopo de leitura e lock do quadro. As permissões efetivas das sessões que já existem ficam preservadas.
2. A trust do Apply admite um subject OIDC imutável e exato do repositório e do contexto protegido de Apply,
   com a audiência STS definida pela CL-10. Um Environment exclusivo desse contexto, restrito a `develop`,
   produz um subject distinto com o template vigente. O workflow admitido confere ref protegida, SHA e o plano
   antes de pedir a sessão. O ato 1c vincula o contexto a esse workflow da base e verifica que só ele pode
   usar esse Environment para o Apply. [Subjects OIDC do GitHub](https://docs.github.com/en/actions/reference/security/oidc#filtering-for-a-specific-environment).
3. Na inline da role, condicionar os novos Allows ao valor exato de `token.actions.githubusercontent.com:sub`
   disponível na sessão. Os Allows vigentes de publicação continuam vinculados aos seus subjects atuais.
   A sessão Apply tem somente o escopo do quadro, inclusive sem ações de publicação. O nome da sessão,
   a policy opcional informada pelo cliente e o padrão amplo de branches da trust vigente não dão essa
   separação. [Chaves OIDC disponíveis na sessão AWS](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_iam-condition-keys.html#condition-keys-wif).
4. As escritas ECR ficam nos ARNs exatos derivados do catálogo para aquele plano e janela. O backend usa
   `dev/terraform.tfstate` e `dev/terraform.tfstate.tflock`, com `ListBucket` limitado ao prefixo necessário
   se demonstrado. O refresh do root `infra/dev` também lê buckets já gerenciados e o repositório de
   conformidade mesmo quando são `no-op`. O plano real precisa demonstrar somente as leituras mínimas
   desses recursos. Qualquer lacuna de ação ou recurso retorna para revisão antes do apply.
   [Permissões do backend S3](https://developer.hashicorp.com/terraform/language/backend/s3).

Antes da primeira aplicação, reler trust e inline pelo §4.10 e comprovar as recusas cruzadas. Build e Plan devem
receber recusa das escritas novas. A sessão Apply deve receber recusa de publicação, de escrita de estado em
outra chave e de ECR fora do incremento. Ref ou Environment divergentes devem receber recusa na obtenção da
sessão Apply. Falha de leitura, de vínculo ao plano ou de uma dessas provas mantém HOLD.

## C. Verificação do plano e do apply

1. **Plano imutável.** O plano é gerado pela identidade Plan, salvo em arquivo e verificado sobre o JSON bruto
   (`terraform show -json`) por `tools/infra_plan/verify_plan_raw.py`, que reaproveita
   `tools/infra_plan/verify_plan_increment.py` (D17) e, por ele, `infra/tools/verify_plan.py` (§6.9), sem alterá-los.
2. **Só `create` esperado passa.** O incremento é recalculado do catálogo e da observação, não recebido. O verificador
   dá HOLD para update, delete, replace, move, forget, `importing`, endereço repetido, recurso IAM ou de registro
   (por endereço e por tipo), recurso fora do catálogo ou do contrato de `plan-addresses.txt`, estado anterior que
   não bate com a observação e qualquer leitura de data source que não seja a da identidade chamadora (regra do
   `_data_check` do §6.9).
3. **Apply só do arquivo verificado.** O ato 1c vincula SHA-256 do binário de plano, JSON bruto, inventário observado,
   SHA completo protegido e contexto autorizado. O executor relê sua identidade e usa esses mesmos bytes.
   Plano diferente ou observação divergente exige nova verificação.
4. **Read-back independente.** Depois do apply, um leitor diferente de quem aplicou relê os recursos criados e
   registra a evidência. Sem o read-back, o provisionamento não está concluído. Unidade nova sem repositório fica
   BLOCKED e nada é criado sozinho.

## D. O que esta emenda não resolve

- A fidelidade da observação ao registro real é da identidade Plan, não do verificador.
- Incremento só de política de ciclo (repositório já existente sem política) é HOLD no verificador do plano bruto,
  porque o verificador D17 exige o par e a saída `repositories` precisa de um repositório novo. Passa a ser
  admitido por entrega própria.
- A primeira aplicação real e qualquer mudança de IAM dependem do ato específico 1c. A recorrência depende do
  read-back e do ato 1d.
