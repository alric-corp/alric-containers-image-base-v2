# CI da V2

| Informação | Valor |
| --- | --- |
| Data | 2026-11-01 |
| Origem | IN-13 (#28), critérios 1, 2 e 4; pedido do Kiro Conductor de 2026-11-01; correção do achado F1 da revisão do Codex, de 2026-11-01; correção da instalação do CI (extra `aws`), pelo Kiro Worker, de 2026-11-02 |
| Workflow | [`.github/workflows/ci.yml`](../../.github/workflows/ci.yml) |
| Estado | Proposta local. O workflow ainda não rodou no remoto: o critério 3 depende do push, que espera a DEC-08. |

## 1. O que o workflow faz

O workflow `Factory - CI (automático)` tem um job, em Python 3.15.

**Gatilhos.**

- push no `develop`;
- pull request contra o `develop`.

Nenhum outro evento dispara o workflow: nem `pull_request_target`, nem `schedule`, nem `workflow_run`, nem execução manual.

**Passos do job:**

1. Faz o checkout sem gravar credencial no Git local (`persist-credentials: false`).
2. Instala o Python da matriz.
3. Mostra a versão efetiva do Python e do pip.
4. Instala o pacote a partir do checkout, de forma normal (não editável), com o extra `aws`: `python -m pip install '.[aws]'`. O extra entra porque, com a CO-06 integrada no `develop`, os módulos de teste do driver S3 (`tests/unit/drivers/`) importam `boto3` e `botocore` no topo do arquivo. Sem o extra, esses módulos falham na importação, como erro e nunca como skip (CL-11 §2.3), e o passo da suíte rejeita qualquer resultado com `errors` maior que 0. O núcleo continua sem dependências de runtime (`dependencies = []`); o `aws` é opcional e só o CI e quem usa os drivers o instalam.
5. Confere, de um diretório fora do checkout, que `distroless_factory` vem do `site-packages` da instalação, e não de `src/`.
6. Roda a suíte completa fora da árvore de origem, com a mesma execução de `python -m unittest discover -s <checkout>/tests -t <checkout>`. O passo chama o `unittest.main` que esse comando usa, com os mesmos argumentos, e lê o `unittest.TestResult` devolvido.
7. Roda `tests/architecture` sozinho, da mesma forma e com o mesmo programa.
8. Roda os testes de `hosted/ecr_conformance` (`<checkout>/hosted/ecr_conformance/tests`, com `-t <checkout>`), da mesma forma e com o mesmo programa.
9. Roda os testes de `hosted/ecr_model_conformance` (`<checkout>/hosted/ecr_model_conformance/tests`, com `-t <checkout>`), da mesma forma e com o mesmo programa.

Os pacotes de `hosted/` ficam fora de `tests/`, e por isso o passo 6 não os descobre. O `hosted/s3_conformance` não tem pasta `tests/` e não tem passo.

**Quando o job falha.**

Cada passo de teste decide pelos contadores do `unittest.TestResult`, e não pelo texto do log. O passo falha quando:

- `testsRun` é 0;
- `failures`, `errors`, `skipped`, `expectedFailures` ou `unexpectedSuccesses` é maior que 0.

O código de saída de `python -m unittest` não basta: ele é 0 com skip e com falha esperada.

A saída dos testes não muda a decisão. O passo não lê nenhuma linha da saída padrão nem da de erro, nem o resumo `OK` ou `FAILED`. Um teste que imprime `OK` não aprova o passo, e um que imprime `FAILED` não o reprova.

**Recibo de aceite.** O programa do passo grava um recibo só depois de aceitar o resultado, num diretório novo criado pelo `mktemp`, e o passo exige esse recibo.

- Se o interpretador terminar com código 0 antes da decisão, como faz um `os._exit(0)` num teste, o recibo não existe e o passo falha.
- Um `SystemExit` ou `KeyboardInterrupt` que escape do `unittest`, como um `sys.exit(0)` em `setUpModule`, também reprova o passo, com a anotação `the unittest run did not complete`.

## 2. Permissões e pins

- O workflow declara `permissions: contents: read`, e nenhum job amplia essas permissões.
- Ele não pede `id-token`, não referencia segredo nem credencial e não usa AWS.
- O `actions/setup-python` usa o `GITHUB_TOKEN` padrão do job, com essas mesmas permissões, para baixar o Python das versões publicadas pelo GitHub.

**O que o extra `aws` não muda.** A instalação do extra traz o SDK para dentro do ambiente de teste, mas não muda a postura do job:

- o job continua sem AWS, sem OIDC (`id-token`), sem segredos e sem credenciais reais;
- os testes do driver S3 usam as chaves de exemplo da documentação da AWS e substituem o envio, de modo que nenhuma chamada sai para a AWS;
- o núcleo continua sem dependências de runtime (`pyproject.toml` mantém `dependencies = []`), e o T-06 continua provando o import do núcleo com o SDK bloqueado.

Cada action está fixada pelo SHA completo do commit, com a versão em comentário:

| Action | Versão | Commit | Conferência (2026-11-01) |
| --- | --- | --- | --- |
| `actions/checkout` | v7.0.1 | `3d3c42e5aac5ba805825da76410c181273ba90b1` | Release mais recente; a tag `v7.0.1` aponta direto para o commit, com assinatura verificada. É o mesmo pin do CI da V1. |
| `actions/setup-python` | v7.1.0 | `6d4fd22b20465ccc0f7354476588e8df7c9ca0e0` | Release mais recente, publicada como imutável; a tag `v7.1.0` aponta direto para o commit, com assinatura verificada. |

**Como trocar um pin.** Resolva a tag pela API do GitHub até o commit e atualize o SHA e o comentário juntos. Uma referência por tag ou por branch não é aceita.

**Runner e versões resolvidas.**

- O runner é `ubuntu-24.04`. O rótulo fica fixo para que o job não mude de imagem quando `ubuntu-latest` mudar.
- A versão `3.15` resolve para o patch mais recente publicado; em 2026-11-01, era o 3.15.2.
- O `setuptools` do build é resolvido no PyPI a cada execução, dentro da faixa do `pyproject.toml` (`>=69`).

**O que a instalação baixa no runner.** Com o extra `aws`, o passo 4 baixa, além do próprio pacote construído do checkout, o SDK e suas dependências transitivas. O extra fixa três pins exatos no `pyproject.toml`:

| Pacote | Versão | Origem |
| --- | --- | --- |
| `boto3` | 1.43.114 | pin exato do extra `aws` |
| `botocore` | 1.43.114 | pin exato do extra `aws` |
| `urllib3` | 2.8.0 | pin exato do extra `aws` |

As dependências transitivas não têm pin no `pyproject.toml` e o resolvedor as traz na versão mais recente compatível; na resolução conferida localmente em 2026-11-02, foram:

| Pacote | Versão | Origem |
| --- | --- | --- |
| `jmespath` | 1.1.0 | transitiva de `boto3`/`botocore` |
| `python-dateutil` | 2.9.0.post0 | transitiva de `botocore` |
| `s3transfer` | 0.19.3 | transitiva de `boto3` |
| `six` | 1.17.0 | transitiva de `python-dateutil` |

**Lacuna nominal.** Essas versões não são fixadas por hash: no runner, o `pip` baixa do PyPI sem travar o conteúdo por digest. Os três pins do extra travam a versão, mas não o conteúdo; as transitivas não travam nem a versão. Fixar por hash não entra nesta correção.

## 3. Checks que o GitHub vai mostrar

O GitHub cria um check por job da matriz, e a matriz tem uma versão só. O nome do check é o nome do job, com a versão já incluída:

| Check | Python |
| --- | --- |
| `Suite and architecture tests (Python 3.15)` | 3.15 |

- **Na lista de checks de um pull request,** a forma usual é `Factory - CI (automático) / Suite and architecture tests (Python 3.15) (pull_request)`.
- **Num push no `develop`,** o sufixo é `(push)`.
- Essa forma ainda não foi conferida num run.

**Estes nomes são uma proposta para a DEC-31,** que decide a proteção do `develop` e os required checks. Eles não têm valor normativo. Nenhum required check e nenhuma proteção de branch estão configurados. Uma mudança de nome pedida pela DEC-31 é uma entrega nova, com revisão própria.

## 4. Reproduzir localmente

```sh
python3.15 -m venv <venv>
<venv>/bin/python -m pip install '<raiz>[aws]'
cd <diretório fora da raiz>
<venv>/bin/python -m unittest discover -s <raiz>/tests -t <raiz>
<venv>/bin/python -m unittest discover -s <raiz>/tests/architecture -t <raiz>
<venv>/bin/python -m unittest discover -s <raiz>/hosted/ecr_conformance/tests -t <raiz>
<venv>/bin/python -m unittest discover -s <raiz>/hosted/ecr_model_conformance/tests -t <raiz>
```

- O CI roda só em Python 3.15, e a reprodução usa a mesma versão.
- Nesses comandos, o resumo do `unittest` serve só de diagnóstico. Para aplicar o critério do CI, rode o script do passo, copiado do `ci.yml`, com o `<venv>/bin` no `PATH`, `GITHUB_WORKSPACE` na raiz e `RUNNER_TEMP` num diretório fora dela.
- A instalação editável (`pip install -e .`) continua sendo o modo de desenvolvimento do README. O CI usa a instalação normal.

## 5. Limites

- O workflow só valida a suíte. Ele não faz:
  - lint de workflows;
  - build ou publicação de imagens;
  - OIDC;
  - nenhuma operação na AWS.

  Os workflows operacionais ficam com a M4-01.
- Até o primeiro run no remoto, nada está provado sobre o comportamento hospedado: a resolução das actions, a imagem do runner e as permissões efetivas.

## 6. Jobs das rotas alternativas (D36, #217)

Depois do agregador, o `ci.yml` tem três jobs que constroem e verificam as rotas alternativas:
- `route-plan`;
- `route-build`, um par de unidade e arquitetura por runner nativo;
- `route-summary`.

Eles não entram na verificação exigida e não mudam nada do que as seções acima descrevem para os jobs de teste. O
desenho, as classes de falha (INFRA, RECIPE, CONTRACT) e os contratos estão em
[`docs/technical/09-testes-e-ci.md`](../technical/09-testes-e-ci.md), seção 9.9.
