# CI da V2

| Informação | Valor |
| --- | --- |
| Data | 2026-11-01 |
| Origem | IN-13 (#28), critérios 1, 2 e 4; pedido do Kiro Conductor de 2026-11-01 |
| Workflow | [`.github/workflows/ci.yml`](../../.github/workflows/ci.yml) |
| Estado | Proposta local. O workflow ainda não rodou no remoto: o critério 3 depende do push, que espera a DEC-08. |

## 1. O que o workflow faz

O workflow `CI - Test suite` tem um job, repetido para Python 3.12 e 3.15.

**Gatilhos.**

- push no `develop`;
- pull request contra o `develop`.

Nenhum outro evento dispara o workflow: nem `pull_request_target`, nem `schedule`, nem `workflow_run`, nem execução manual.

**Passos do job:**

1. Faz o checkout sem gravar credencial no Git local (`persist-credentials: false`).
2. Instala o Python da matriz.
3. Mostra a versão efetiva do Python e do pip.
4. Instala o pacote a partir do checkout, de forma normal (não editável), sem extras: `python -m pip install .`.
5. Confere, de um diretório fora do checkout, que `distroless_factory` vem do `site-packages` da instalação, e não de `src/`.
6. Roda a suíte completa fora da árvore de origem: `python -m unittest discover -s <checkout>/tests -t <checkout>`.
7. Roda `tests/architecture` sozinho, da mesma forma.

**Quando o job falha.**

- Cada passo de teste falha com falha, erro, skip, falha esperada ou nenhum teste executado.
- O `unittest` termina com código 0 quando há skip, por isso o passo confere a linha de resumo e só aceita exatamente `OK`.

## 2. Permissões e pins

- O workflow declara `permissions: contents: read`, e nenhum job amplia essas permissões.
- Ele não pede `id-token`, não referencia segredo nem credencial e não usa AWS.
- O `actions/setup-python` usa o `GITHUB_TOKEN` padrão do job, com essas mesmas permissões, para baixar o Python das versões publicadas pelo GitHub.

Cada action está fixada pelo SHA completo do commit, com a versão em comentário:

| Action | Versão | Commit | Conferência (2026-11-01) |
| --- | --- | --- | --- |
| `actions/checkout` | v7.0.1 | `3d3c42e5aac5ba805825da76410c181273ba90b1` | Release mais recente; a tag `v7.0.1` aponta direto para o commit, com assinatura verificada. É o mesmo pin do CI da V1. |
| `actions/setup-python` | v7.1.0 | `6d4fd22b20465ccc0f7354476588e8df7c9ca0e0` | Release mais recente, publicada como imutável; a tag `v7.1.0` aponta direto para o commit, com assinatura verificada. |

**Como trocar um pin.** Resolva a tag pela API do GitHub até o commit e atualize o SHA e o comentário juntos. Uma referência por tag ou por branch não é aceita.

**Runner e versões resolvidas.**

- O runner é `ubuntu-24.04`. O rótulo fica fixo para que o job não mude de imagem quando `ubuntu-latest` mudar.
- As versões `3.12` e `3.15` resolvem para o patch mais recente publicado; em 2026-11-01, eram 3.12.16 e 3.15.2.
- O `setuptools` do build é resolvido no PyPI a cada execução, dentro da faixa do `pyproject.toml` (`>=69`).

## 3. Checks que o GitHub vai mostrar

O GitHub cria um check por job da matriz. O nome de cada check é o nome do job, com a versão já incluída:

| Check | Python |
| --- | --- |
| `Suite and architecture tests (Python 3.12)` | 3.12 |
| `Suite and architecture tests (Python 3.15)` | 3.15 |

- **Na lista de checks de um pull request,** a forma usual é `CI - Test suite / Suite and architecture tests (Python 3.12) (pull_request)`, e o mesmo para 3.15.
- **Num push no `develop`,** o sufixo é `(push)`.
- Essa forma ainda não foi conferida num run.

**Estes nomes são uma proposta para a DEC-31,** que decide a proteção do `develop` e os required checks. Eles não têm valor normativo. Nenhum required check e nenhuma proteção de branch estão configurados. Uma mudança de nome pedida pela DEC-31 é uma entrega nova, com revisão própria.

## 4. Reproduzir localmente

```sh
python3.12 -m venv <venv>
<venv>/bin/python -m pip install <raiz>
cd <diretório fora da raiz>
<venv>/bin/python -m unittest discover -s <raiz>/tests -t <raiz>
<venv>/bin/python -m unittest discover -s <raiz>/tests/architecture -t <raiz>
```

- Repita com `python3.15`.
- O resultado precisa terminar em `OK`, sem `skipped`.
- A instalação editável (`pip install -e .`) continua sendo o modo de desenvolvimento do README. O CI usa a instalação normal.

## 5. Limites

- O workflow só valida a suíte. Ele não faz:
  - lint de workflows;
  - build ou publicação de imagens;
  - OIDC;
  - nenhuma operação na AWS.

  Os workflows operacionais ficam com a M4-01.
- Até o primeiro run no remoto, nada está provado sobre o comportamento hospedado: a resolução das actions, a imagem do runner e as permissões efetivas.
