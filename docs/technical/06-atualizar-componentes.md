# 6. Atualizar os componentes da Factory

Este capítulo diz onde cada ferramenta e dependência está fixada, quem a atualiza, como se
prova a atualização e o que os testes cobrem. **A V2 não tem atualização automática geral de
dependências.** Não existe `.github/dependabot.yml` nem configuração do Renovate, e o único workflow
com `schedule` é o avaliador `cycle-schedule.yml`. Ele decide, registra e, com `CYCLE_DEV_SCHEDULE_ENABLED=true`,
despacha o ciclo DEV e a abertura mecânica de pedidos de pino; não atualiza dependências (capítulo 3, seção 3.13). A atualização dos componentes das tabelas abaixo é um PR manual.

Há um caminho **mecânico**, mais estreito, para os pinos da receita da rota A do Node: os workflows
`mechanical-update-open.yml` (abre o PR de um pedido de pino) e `mechanical-update.yml` (verifica o PR e,
quando ligado, o mescla). O `mechanical-update.yml` é despachado à mão ou, no `schedule`, pelo job `dispatch` do avaliador
agendado (implementado, mas desativado: exige `MECHANICAL_UPDATE_ENABLED` igual a `true`, variável que não existe no repositório); o
`mechanical-update-open.yml` é despachado à mão ou pelo avaliador agendado. Os jobs que escrevem ficam desligados por padrão e a
revisão independente de código e de workflow continua obrigatória. Ver a seção 6.5 e as seções 3.15 e
3.16 do capítulo 3. Um mecanismo automático mais amplo é **planejado** e entra aqui quando existir.

**Estado desta capacidade:** os pinos estão implementados e integrados, com testes que os
conferem em parte (coluna "Teste que protege"). A detecção de versões novas dos componentes
desta tabela é manual. A atualização mecânica da rota A está implementada e integrada, com contrato
testado offline; este guia não leu run hospedado que a tenha executado de ponta a ponta.

## 6.1 Mapa de pinos

| Componente | Versão hoje | Onde está fixado | Teste que protege | Observação |
| --- | --- | --- | --- | --- |
| Python do CI e dos jobs | `3.15` | `ci.yml` (matriz), `setup-python` com `python-version: '3.15'` nos workflows de DEV | `tests/contracts/test_*_workflow.py` leem os YAMLs | `requires-python` do pacote é `>=3.12` (`pyproject.toml`) |
| `boto3`, `botocore`, `urllib3` | `1.43.114`, `1.43.114`, `2.8.0` | `pyproject.toml` (extra `aws`) **e** `pipeline/requirements/aws-sdk.txt` (com os hashes e o restante do fecho) | `tests/contracts/test_workflow_dependencies.py` compara os dois | Mudar versão é mudar os dois arquivos, com os novos hashes e a fonte deles |
| Ferramentas de build Python | `build 1.6.1`, `packaging 26.3`, `pyproject_hooks 1.3.3`, `setuptools 80.9.0`, `wheel 0.45.1` | `pipeline/requirements/build-tooling.txt` | `test_workflow_dependencies.py` exige `--require-hashes --only-binary :all: --no-deps` em jobs com OIDC | O cabeçalho do arquivo registra a fonte dos hashes (API JSON do PyPI) |
| Ações do GitHub | `checkout` v7.0.1, `setup-python` v7.1.0, `upload-artifact` v7.0.2, `download-artifact` v4.3.0, `configure-aws-credentials` v4.2.1, `setup-qemu-action` v4, `setup-trivy` v0.3.1 | cada `uses:` por **SHA de commit**, com o rótulo da versão em comentário | os testes de workflow leem os `uses:` | Trocar a ação é trocar o SHA em **todos** os arquivos que a usam (`git grep -n "actions/checkout@"`) |
| Trivy (build) | `v0.76.2` | `build-scan-publish-dev.yml`: `TRIVY_VERSION` e `version:` do passo `Install the pinned Trivy` | nenhum compara com o pino do verificador | Uma cópia própria, comentada em `verifier_tools.py` |
| Trivy (verificador) | `0.76.2`, SHA-256 do arquivo `trivy_<versão>_Linux-64bit.tar.gz` | `src/distroless_factory/drivers/verifier_tools.py` (`TRIVY_PIN`, `TRIVY_SHA256`), lido pelo `promote-dev.yml` da CLI instalada | `tests/unit/drivers/test_verifier_tools.py`, `tests/contracts/test_promote_dev_workflow.py` | Fonte única dos pinos para `promote`; o teste do módulo não admite cópia no pacote |
| Base de vulnerabilidades do Trivy | repositórios `ghcr.io/aquasecurity/trivy-db:2` e `ghcr.io/aquasecurity/trivy-java-db:1` | `promote-dev.yml` (variáveis `TRIVY_DB_REPOSITORY` e `TRIVY_JAVA_DB_REPOSITORY` do passo da opção B) | `test_promote_dev_workflow.py` | O conteúdo da base muda todo dia; o que se fixa é a origem. O passo recusa base Java truncada ou danificada |
| cosign (verificador) | `v3.1.3`, SHA-256 do binário `cosign-linux-amd64` | `verifier_tools.py` (`COSIGN_PIN`, `COSIGN_SHA256`) | idem | idem |
| cosign (assinatura) | `v3.1.3`, SHA-256 literal | `sign-dev.yml` (`COSIGN_VERSION`, `COSIGN_SHA256`) | `tests/contracts/test_sign_dev_workflow.py` | Cópia própria, comentada em `verifier_tools.py` |
| apko e melange | imagens `cgr.dev/chainguard/apko` e `.../melange` **por digest** | `env` de `build-scan-publish-dev.yml` (`APKO_IMAGE`, `MELANGE_IMAGE`) | nenhum | Digest verificado na V1, vide comentário do YAML. Atualizar exige revisão |
| Chave pública do Wolfi, âncoras de CA | arquivos versionados | `pipeline/melange/keys/`, `pipeline/melange/certificates/` | `PROCEDENCIA.md` registra o SHA-256 de cada | Âncoras de CA são revisadas, não buscadas |
| Provider do Terraform | `hashicorp/aws 6.70.0`, Terraform `>= 1.11.0, < 2.0.0` | `infra/*/versions.tf` e `infra/*/.terraform.lock.hcl` | gate offline do CL-10 §7.1 (`terraform init -lockfile=readonly`, `validate`, `test`) | `terraform apply` é do owner |
| Pacotes das imagens (Wolfi) | o que o repositório público tem no dia do build | nenhum lock | n/a | Ver seção 4.1. O monitor `tools/wolfi_monitor` cruza avisos de retirada com locks, mas a V2 não gera locks de imagem hoje |
| Pacote da própria Factory | `0.1.0.dev0` + `+g<SHA>` | `src/distroless_factory/_build_info.py` e `setup.py` | `tests/contracts/test_promote_dev_workflow.py` (instalação pinada e leitura da identidade da CLI) | A versão pública só muda por decisão do owner |

## 6.2 Procedimento geral de atualização

**Propósito.** Trocar um componente com prova de que o novo é o esperado e de que nada
quebrou.

**Pré-requisitos.** A necessidade está identificada (CVE, fim de suporte, correção que o
projeto precisa) e o responsável pela mudança é conhecido; este repositório não tem
automação que a aponte.

1. Criar uma branch a partir do `develop` e uma worktree próprias.
2. Obter a versão nova **da fonte oficial** e anotar a origem (URL e data da leitura).
3. Calcular o SHA-256 do artefato **você mesmo** e comparar com o publicado (seção 6.3). Para
   dependências Python, a fonte do hash é a API JSON do PyPI
   (`https://pypi.org/pypi/<pacote>/<versão>/json`, campo `urls[].digests.sha256`).
4. Editar **todos** os lugares da tabela 6.1 que fixam o componente.
5. Rodar a suíte completa em Python 3.15 (seção 5.3) e, para workflow, os testes de
   `tests/contracts/`.
6. Escrever no corpo do commit: a origem, a versão antiga e a nova, e como o hash foi
   conferido.
7. Abrir o PR. O CI roda a suíte. Alteração de **workflow** ou de **código** pede revisão
   independente antes de integrar; só texto não pede.
8. Depois do merge, a mudança só se prova em execução real com uma cadeia DEV
   autorizada (capítulo 8). Offline, só o contrato e a forma foram provados.

**Resultado esperado.** Suíte verde, diff pequeno e legível, nenhum pino divergente entre as
cópias.

**Se falhar.** Um teste de contrato acusa o pino que ficou para trás; corrija a cópia
esquecida, nunca o teste.

## 6.3 Como provar um hash

```sh
WORK=$(mktemp -d)
# Dependência Python: baixar a wheel e comparar com o campo do PyPI
python3.15 -m pip download --no-deps --only-binary :all: -d "${WORK}/wheel" boto3==<versão>
shasum -a 256 "${WORK}"/wheel/*.whl
curl -fsSL https://pypi.org/pypi/boto3/<versão>/json | python3.15 -c \
  'import json,sys; [print(u["filename"], u["digests"]["sha256"]) for u in json.load(sys.stdin)["urls"]]'

# Trivy ou cosign: baixar o asset do release e calcular
curl -fsSL -o "${WORK}/trivy.tgz" "https://github.com/aquasecurity/trivy/releases/download/v<versão>/trivy_<versão>_Linux-64bit.tar.gz"
shasum -a 256 "${WORK}/trivy.tgz"
curl -fsSL -o "${WORK}/cosign" "https://github.com/sigstore/cosign/releases/download/v<versão>/cosign-linux-amd64"
shasum -a 256 "${WORK}/cosign"
```

**O que cada hash prova.** O arquivo de checksums do mesmo release só detecta corrupção de
transporte: um release trocado traz checksums trocados. O controle real é o **SHA-256 literal
escrito no repositório** (o `sign-dev.yml` e o `verifier_tools.py` dizem isto nos comentários).
Por isso, ao atualizar, registre no commit de onde o valor veio e, se possível, compare com
um segundo download feito de outra rede.

## 6.4 Casos específicos

**Trivy.** O precedente é o commit `a228635`. Ele mexeu em `build-scan-publish-dev.yml`,
`promote-dev.yml`, `verifier_tools.py`, nos testes de `test_promote_dev_workflow.py` e
`test_verifier_tools.py` e em textos de `docs/engineering/`. Passos: (1) atualizar
`TRIVY_PIN` e `TRIVY_SHA256` em `verifier_tools.py`; (2) atualizar `TRIVY_VERSION` e
`version:` no `build-scan-publish-dev.yml`; (3) conferir se os repositórios das bases
(`trivy-db`, `trivy-java-db`) continuam válidos para a versão; (4) rodar os testes; (5) o
scan novo pode mudar resultados: uma versão nova com base nova pode achar CVE nova ou parar
de achar uma. Isso é esperado e **não** é motivo para afrouxar a política (capítulo 7).

**cosign.** Atualizar `COSIGN_PIN` e `COSIGN_SHA256` em `verifier_tools.py` e
`COSIGN_VERSION` e `COSIGN_SHA256` em `sign-dev.yml`. Atenção: o `sign-dev.yml` assume o
comportamento do cosign `v3.x` (bundle novo e referrers do OCI 1.1, sem `--registry-referrers-mode`).
Uma troca de *major* exige reler os comentários do workflow e provar de novo a sonda dos
referrers, a assinatura e a leitura de volta num run real.

**Ações do GitHub.** Atualizar o SHA e o rótulo em comentário em cada arquivo. Conferir no
repositório da ação que o SHA pertence à tag anunciada.

**apko e melange.** Obter o novo digest da imagem de ferramenta, trocar no `env` do build e
rodar uma cadeia DEV (nenhum teste offline prova o build).

**Python.** Mudar a versão de `setup-python` em todos os workflows e em `ci.yml`. A versão
mínima do pacote (`requires-python`) é decisão separada. Já houve incompatibilidade de uma
ferramenta de build com o Python 3.15 (comentário no cabeçalho de `build-tooling.txt`).

**Dependências do SDK.** Mudar os dois arquivos (seção 6.1), regenerar os hashes de todo o
fecho transitivo (`jmespath`, `python-dateutil`, `s3transfer`, `six`), rodar
`pip install --require-hashes ...` e `pip check` num venv novo.

**O que os testes não cobrem.** Nenhum teste garante que o `TRIVY_VERSION` do build é igual ao
`TRIVY_PIN` do verificador, nem que o digest do apko continua válido. Se as duas
cópias do mesmo componente divergirem, a divergência só aparece como comportamento diferente
entre o scan do build e o da promoção.

## 6.5 Atualização mecânica de uma receita da rota A

**Propósito.** Atualizar só a versão e os hashes oficiais de uma receita da rota A do Node por um PR
produzido e julgado por código, sem tocar nos componentes da tabela 6.1. É um caminho à parte do
procedimento manual da seção 6.2.

**Como funciona.**

1. O avaliador `cycle-schedule.yml` pode publicar um pedido de pino (`PIN_UPDATE_REQUEST`) como artifact.
   O job `evaluate` só avalia; o despacho fica com o job `dispatch`, ligado pela variável
   `CYCLE_DEV_SCHEDULE_ENABLED` (seção 3.13).
2. `mechanical-update-open.yml` (manual, só `workflow_dispatch`) lê o pedido como dado, reproduz a evidência
   da release e, se tudo bate, abre o PR. Sem a variável de habilitação, ele termina em `HOLD` e grava o recibo.
3. `mechanical-update.yml` (manual, ou despachado pelo avaliador agendado quando `MECHANICAL_UPDATE_ENABLED` é `true`) julga o PR com o código da base protegida, sem executar nada que venha do
   PR. O job `merge` só roda quando ligado.

**O que não faz.** Não atualiza o SDK, o Trivy, o cosign, as ações do GitHub nem as imagens `apko` e
`melange`, que seguem a seção 6.2. Não usa AWS nem OIDC. Um HOLD ou uma decisão fora da política não é
contornado: vira recibo e o run termina em falha.

**Controles.** [`docs/engineering/integracao-automatica-d19-r1.md`](../engineering/integracao-automatica-d19-r1.md)
e a política `pipeline/mechanical-update/D19.json`. Os testes de contrato estão em `tests/contracts/` e
`build_tests/` (`test_mechanical_update_*`).
