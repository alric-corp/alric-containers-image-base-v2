# Emenda proposta da CL-10: provisionamento de ECR por política (#236, D52 seção 3)

Estado: **PROPOSTA**, texto para revisão do Codex C (infraestrutura) e do Codex A (identidade) e aceite do Owner. Só
vale como contrato depois do aceite do Owner, que fecha o critério 1 da #236. Este arquivo não altera a CL-10, não
autoriza AWS, Terraform real, IAM, apply nem workflow, e não designa pessoa, perfil ou role. Não traz conta, ARN,
role nem bucket literal: onde a CL-10 já os fixa, a emenda remete à seção dela.

## A. Alcance (acrescenta ao §1.3 e ao §8)

1. O recorte é só a criação de repositório ECR `image-base-<artefato>` e da política de ciclo dele, para artefato do
   catálogo autorizado (`distroless_factory.catalog.units`), com o conjunto calculado por
   `tools/infra_plan/ecr_catalog_increment.py` a partir do catálogo e da observação dos recursos existentes. Nenhum
   nome é digitado.
2. Para esse recorte, e só para ele, o `apply` deixa de ser exclusivo do procedimento do §8 do Owner e passa a ser
   feito pela **identidade de apply** da seção B. Bootstrap, estado, buckets, qualquer outro recurso do §3.3 e o
   `apply` de qualquer outro plano continuam como no §8.
3. Update, delete, replace, move, import, forget, IAM, política de registro, configuração de conta e recurso fora do
   catálogo não fazem parte do recorte e dão HOLD, sem apply.

## B. Recorte de permissões por identidade

| Identidade | Pode | Não pode |
| --- | --- | --- |
| Pipeline (a role única do §4.6 a §4.9) | O que o §4.7 já dá. Nada novo. | `CreateRepository` e `PutLifecyclePolicy` continuam fora (PR-4). Não planeja nem aplica o incremento. |
| **Plan** (identidade de leitura que gera o plano) | Ler o registro dos repositórios `image-base-*` (`DescribeRepositories` com nomes explícitos, `GetLifecyclePolicy`, `ListTagsForResource`); ler o estado remoto e gravar só o objeto de lock do estado (como no §5.1, passo 9). | Qualquer ação de escrita no ECR, qualquer ação de IAM e qualquer chamada fora de `image-base-*`. |
| **Apply** (identidade própria, separada da publicação de imagens) | No espaço `image-base-*` da conta e da região DEV: `CreateRepository`, `PutLifecyclePolicy`, `TagResource`, mais as leituras da linha Plan para o refresh. Ler o estado e gravá-lo, com o lock. Usar o arquivo de plano já verificado. | `DeleteRepository`, `BatchDeleteImage`, `SetRepositoryPolicy`, `PutImage` e envio de camadas, ações de registro (política, replicação, pull through, scanning), IAM, KMS e qualquer recurso fora de `image-base-*`. |

Regras comuns:

1. **Separação.** As identidades Plan e Apply não são a role de pipeline nem a identidade de publicação de imagens.
   Esta emenda não cria nem escolhe identidade: quem as designa e as prepara é o Owner, com read-back (§4.10) antes do
   primeiro uso.
2. **Conjunto exato.** A lista de ações da identidade de apply é fechada pelo plano real e conferida na revisão do
   Codex A. Uma ação a mais que o provider peça é pedida por nova emenda, nunca presumida.
3. **Limite da condição.** A condição de IAM limita só o nome (`image-base-*`). A pertença ao catálogo é garantida
   pela verificação do plano (seção C), não pelo IAM.

## C. Verificação do plano e do apply

1. **Plano imutável.** O plano é gerado pela identidade Plan, salvo em arquivo e verificado sobre o JSON bruto
   (`terraform show -json`) por `tools/infra_plan/verify_plan_raw.py`, que reaproveita
   `tools/infra_plan/verify_plan_increment.py` (D17) e, por ele, `infra/tools/verify_plan.py` (§6.9), sem alterá-los.
2. **Só `create` esperado passa.** O incremento é recalculado do catálogo e da observação, não recebido. O verificador
   dá HOLD para update, delete, replace, move, forget, `importing`, endereço repetido, recurso IAM ou de registro
   (por endereço e por tipo), recurso fora do catálogo ou do contrato de `plan-addresses.txt`, estado anterior que
   não bate com a observação e qualquer leitura de data source que não seja a da identidade chamadora (regra do
   `_data_check` do §6.9).
3. **Apply só do arquivo verificado.** O apply usa exclusivamente o arquivo de plano que passou, conferido por
   SHA-256 do plano e pelo SHA completo do commit. Plano diferente, ou o mesmo plano depois de outra leitura, exige
   nova verificação.
4. **Read-back independente.** Depois do apply, um leitor diferente de quem aplicou relê os recursos criados e
   registra a evidência. Sem o read-back, o provisionamento não está concluído. Unidade nova sem repositório fica
   BLOCKED e nada é criado sozinho.

## D. O que esta emenda não resolve

- A fidelidade da observação ao registro real é da identidade Plan, não do verificador.
- Incremento só de política de ciclo (repositório já existente sem política) é HOLD no verificador do plano bruto,
  porque o verificador D17 exige o par e a saída `repositories` precisa de um repositório novo. Passa a ser
  admitido por entrega própria.
- A primeira aplicação real depende do bootstrap e das identidades do Owner, e não é executada por este item.
