# Emenda proposta da CL-10: provisionamento de ECR por política (#236, D52 seção 3)

**Proposta 1b.** O Owner escolheu a opção 1a(a), com uma role operacional por ambiente. O ato 1b aprova o
recorte normativo deste texto. A OP1 registra o aceite após os pareceres de Codex C e Claude A (OP2). O ato 1c
autoriza a mudança exata de IAM e o primeiro plano salvo por hash. Para conta, região, role e bucket, valem
as referências da CL-10.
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
| **Apply** (subject OIDC protegido e próprio) | `CreateRepository`, `PutLifecyclePolicy` e `TagResource` sobre os ARNs DEV `image-base-*` do incremento admitido. Leituras de refresh admitidas, acesso ao mesmo lock e leitura e escrita na chave exata de estado. | Exclusão, políticas de acesso ao repositório, `PutImage` e envio de camadas, alterações de registro, IAM, KMS, escrita fora do incremento e acesso em outro ambiente. |

1. A role operacional DEV recebe o Apply. Para gerar o plano de 1c, a coordenação registra antes da geração
   uma sessão temporária externa à pipeline já admitida para leitura e lock. Se a sessão indicada não tiver
   esse escopo efetivo, o Plan fica em HOLD. As sessões de build e publicação conservam sua autoridade vigente.
2. A trust do Apply admite um subject OIDC imutável e exato do repositório e do contexto protegido de Apply,
   com a audiência STS definida pela CL-10. Um Environment exclusivo desse contexto, restrito a `develop`,
   produz um subject distinto com o template vigente. O Environment restringe o ramo. A exclusividade
   de uso pelo workflow é um controle da base protegida, conferido pelos caminhos protegidos, pela D45 e
   pelo inventário de workflows da base. O 1c relê as regras do Environment, a proteção de `develop`, os
   revisores aplicáveis e as referências ao Environment no SHA admitido. O job confere a ref protegida,
   esse SHA e o plano antes de obter a sessão. A trust não autentica o caminho do workflow com esse template.
   [Subjects OIDC do GitHub](https://docs.github.com/en/actions/reference/security/oidc#filtering-for-a-specific-environment) ·
   [Regras de Environment](https://docs.github.com/en/actions/how-tos/deploy/configure-and-manage-deployments/manage-environments).
3. A inline atual tem Allows sem condição. Antes da primeira assunção de Apply, condicionar **cada** Allow
   vigente, inclusive X-1 e classes de teste, com `StringLike` no subject imutável de branches que já é
   admitido pela trust. Preservar as ações e os recursos desses statements. Condicionar cada novo Allow
   de Apply com `StringEquals` ao único subject de Apply. Ambas as condições usam
   `token.actions.githubusercontent.com:sub`. A ausência desse contexto deixa os Allows inaplicáveis.
   Os conjuntos de contextos são disjuntos. A sessão Apply recebe somente as ações da sua linha do quadro
   e as leituras de refresh efetivamente admitidas. A sessão legada mantém os mesmos Allows efetivos.
   [Chaves OIDC disponíveis na sessão AWS](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_iam-condition-keys.html#condition-keys-wif).
4. As escritas ECR ficam nos ARNs exatos derivados do catálogo para aquele plano e janela. O backend usa
   `dev/terraform.tfstate` e `dev/terraform.tfstate.tflock`. Se o backend exigir `ListBucket`, use o bucket
   exato com condição `s3:prefix` nos valores demonstrados e admitidos. O refresh do root `infra/dev` também
   lê buckets já gerenciados e o repositório de conformidade mesmo quando são `no-op`.
   O plano real precisa demonstrar somente as leituras mínimas
   desses recursos. Qualquer lacuna de ação ou recurso retorna para revisão antes do apply.
   [Permissões do backend S3](https://developer.hashicorp.com/terraform/language/backend/s3).

Antes da primeira aplicação, reler trust e inline pelo §4.10 e comprovar as recusas cruzadas. Build e Plan devem
receber recusa das escritas novas. A sessão Apply deve receber recusa de publicação, de escrita de estado em
outra chave e de escrita ECR fora do incremento. A regra do Environment recusa ref divergente, e o STS recusa
subject divergente. Falha de leitura, de vínculo ao plano ou de uma dessas provas mantém HOLD.

Na janela de 1c, aplique e confira a inline segregada antes de admitir o novo subject na trust. Na reversão,
retire a admissão e as permissões de Apply. Preserve a condição de branches nos Allows anteriores até as sessões
Apply terem expirado ou sido revogadas. Só então restaure a inline anterior e faça read-back.

### B.1. Requisitos que a emenda altera e predicados do §4.10

Os predicados abaixo valem depois do ato 1c. O read-back de início registra os documentos vigentes antes da
mudança, e o verificador registra os hashes canônicos e os resultados por requisito. A lista abaixo delimita
as mudanças de T-R1 a T-R6, RG-3/RG-5 e PR-1/PR-4. Os demais predicados e os vínculos DEV ficam vigentes.

| Requisito | Emenda e predicado de aprovação |
| --- | --- |
| T-R4/T-R5 e mapa T-R1 a T-R6 | `GetRole` confirma o statement de branches vigente, com o mesmo principal, ação, audiência e padrão imutável, e um único statement adicional para o mesmo principal, ação e audiência com `StringEquals` no subject imutável do Environment Apply. Sem curinga no subject de Apply e sem outras claims. O limite 1 do §4.6 passa a distinguir esses dois contextos de sessão. |
| RG-3/RG-5 | `GetRolePolicy` confirma só Allows, Sids únicos e as restrições vigentes de ações e recursos. Cada Allow anterior conserva ações e recursos e exige exclusivamente o subject de branches por `StringLike`. Cada Allow novo exige o subject exato de Apply por `StringEquals`. Só a linha `ListBucket` do backend pode ter também `s3:prefix`, nos valores admitidos. X-1 continua em um único statement, só para as sessões de branches. Não há `aws:RequestedRegion`. RG-6 e a inline única continuam em vigor. |
| §4.9 | A matriz por contexto mantém a união exata das classes vigentes para branches. Acrescenta a linha Apply com os recursos e ações fechados do quadro e vinculados ao plano. A leitura compara os conjuntos em cada contexto. Uma condição ausente/errada ou uma união inesperada dá HOLD. |
| PR-1 | `GetRolePolicy` confirma zero acesso ao estado para as sessões de branches. Só o Apply recebe o acesso à chave exata de estado e de lock e o `ListBucket` limitado, se admitido. O Plan externo permanece no escopo de leitura e lock do seu contexto. |
| PR-4 | `GetRolePolicy` confirma a proibição vigente para as sessões de branches. A exceção de Apply contém somente as ações ECR de criação, ciclo e tagging e as leituras documentadas para os recursos exatos do incremento. Exclusão, alterações fora do plano e as demais proibições permanecem. |

O read-back do §4.10 usa a identidade administrativa externa e as quatro leituras já previstas. Os hashes de
trust e inline só registram o documento observado. A prova de efeito em 1c cobre a assunção válida do Apply e
as recusas cruzadas do quadro com os contextos e recursos do ato.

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
