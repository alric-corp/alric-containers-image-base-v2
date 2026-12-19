# 5. Adicionar uma unidade ao catálogo e atualizar uma existente

**Estado desta capacidade:** implementado e integrado como **procedimento de PR**. Não há
comando que gere os arquivos. O precedente real é o commit `6a017de` (integrado no
`develop` pelo merge `328ae7c`), que deu um membro `-dev` às duas unidades Python e levou
o catálogo de 16 para 18 artefatos. A D11 (#211) acrescentou `go1-27`, `nodejs26` e `python3-15` e levou o
catálogo de 18 para 24 artefatos. Os passos abaixo vêm desses precedentes, da leitura dos arquivos e
de um experimento descrito na seção 5.4. Nenhum passo desta seção altera a AWS por si só.

**Vocabulário.** *Unidade* (Release Unit) é um par `runtime` mais `-dev` que se promove
junto; *membro* é cada um dos dois artefatos; *artefato* é um nome de imagem
(`python3-14`, `python3-14-dev`). O catálogo tem doze unidades, 24 artefatos
([ADR-0003](../adr/0003-catalogo-de-nove-unidades-de-dois-membros.md) e
[ADR-0004](../adr/0004-catalogo-de-doze-unidades-de-dois-membros.md)).

## 5.1 Adicionar uma unidade: passos

O exemplo usa uma unidade **fictícia**, `python3-16`, com os membros `python3-16` e
`python3-16-dev`. Trocar o nome e os pacotes de linguagem pelos da unidade real.

**Propósito.** Fazer o catálogo, as definições de build, a política de promoção, a
infraestrutura declarada e os testes concordarem sobre os mesmos nomes.

**Pré-requisitos.**
- Uma decisão do owner registrada para a nova unidade. O catálogo é decisão, não detalhe
  de implementação. O [ADR-0003](../adr/0003-catalogo-de-nove-unidades-de-dois-membros.md)
  registra o membership atual: atualize-o ou acrescente um ADR.
- Os pacotes existem no canal público do Wolfi nas duas arquiteturas. Conferir:

  ```sh
  WORK=$(mktemp -d)
  for arch in x86_64 aarch64; do
    curl -fsSL "https://packages.wolfi.dev/os/${arch}/APKINDEX.tar.gz" -o "${WORK}/apkindex-${arch}.tgz"
    tar -xzOf "${WORK}/apkindex-${arch}.tgz" APKINDEX | awk -v RS= -v pkg="python-3.16" '
      $0 ~ "(^|\n)P:" pkg "(\n|$)" { n = split($0, l, "\n"); for (i = 1; i <= n; i++) if (l[i] ~ /^(P|V):/) print l[i] }'
  done
  ```

  Resultado esperado: linhas `P:` e `V:` com as versões publicadas. Nenhuma linha significa
  que o pacote não existe e o build vai parar em `nothing provides`. Repetir para os pacotes
  do `-dev` (`py3.16-pip`, `busybox`). O índice lista mais de uma versão; o apko escolhe.
- Ambiente de teste: Python 3.15 com o pacote instalado de forma **não editável** e o extra
  `aws` (`python -m pip install '.[aws]'`). Os testes de workflow rodam subprocessos com
  `python -I` e precisam enxergar o pacote instalado.

**Passos.**

1. Criar uma branch a partir do `develop` e uma worktree própria.
2. **Definições de build.** Criar `pipeline/frameworks/python3-16.yaml` e
   `pipeline/frameworks/python3-16-dev.yaml`, copiando as de `python3-15`
   (seção 4.1) e trocando os pacotes. Runtime: `include: distroless/runtime.yaml` e o pacote
   de linguagem. `-dev`: o mesmo pacote, mais o `pip` da versão e `busybox`. Unidades Java
   incluem `distroless/java.yaml`.
3. **Catálogo.** Em `src/distroless_factory/catalog/units.py`, acrescentar o runtime na
   tupla de `_CANONICAL_UNITS`, **na ordem canônica** (ordem alfabética dos runtimes). Os
   membros e os artefatos (24 hoje; 26 com a unidade do exemplo) derivam da tupla; não há outra lista no código.
4. **Política de promoção.** Em `policies/promotion/DEV.json`, acrescentar
   `{"unit": "python3-16", "members": ["python3-16", "python3-16-dev"]}` na mesma ordem.
   Sem isto a unidade fica fora do escopo da política (`BlockReason.OUTSIDE_POLICY_SCOPE`,
   `lifecycle/rules.py`) e nada a promove. `HOM.json` fica como está: a política está
   habilitada (`enabled: true`) só para `nodejs24` e `nodejs24-dev`. Uma unidade nova
   não entra na HOM por este passo; incluí-la na política HOM é decisão à parte.
5. **Infraestrutura declarada.** Em `infra/catalog/artifacts.json`, acrescentar os dois
   nomes, na ordem do catálogo, com o mesmo formato (lista JSON, indentação de 2, uma
   quebra de linha final). O Terraform de `infra/dev` lê esse arquivo com `jsondecode` e
   cria um repositório `image-base-<artefato>` e uma lifecycle policy por nome. Atualizar
   `infra/dev/tests/expected/plan-addresses.txt` e os testes `*.tftest.hcl` que contam os
   repositórios.
6. **Testes e fixtures que fixam o catálogo.** Esta é a parte maior. A suíte tem
   expectativas literais de doze unidades e 24 artefatos (seção 5.4). Cada uma deve passar
   a refletir as treze unidades e 26 artefatos. Nos precedentes, as fixtures de saúde e as da
   CLI foram regeneradas.
7. **Documentos.** Os textos que contam o catálogo: ADR-0003 (ou um ADR novo), as listas de
   repositórios do contrato de ambiente (CL-10), o contrato do registro ECR (CL-13) e a nota
   da política (CL-08 §5.4). `tests/unit/catalog/test_infra_parity.py` lê o CL-10, então um
   CL-10 desatualizado quebra o teste.
8. **Workflows: nada a alterar.** Os workflows aceitam qualquer unidade do catálogo e leem
   membros da CLI instalada. `tests/contracts/test_workflows_any_catalog_unit.py` garante
   isso para cada unidade do catálogo. Se você sentir que precisa editar um YAML para
   acrescentar uma unidade, algo está errado.
9. **Validar localmente** (seção 5.3) e abrir o PR. O CI roda a suíte completa.
10. **Antes da integração, fora do PR:** depois do PASS da revisão, o executor aplica o Terraform
    no DEV com o plano revisado. O plano esperado cria **exatamente** o repositório e a lifecycle
    policy de cada nome novo e atualiza o output `repositories` com as entradas novas; nada mais
    (`infra/tools/verify_plan.py` confere o JSON de um plano salvo e, desde o #132, aceita só esse
    update do output). Depois vem o read-back dos repositórios, e só então a integração. O motivo:
    o check `registry-repositories` da composição confere todos os repositórios do catálogo, e não
    só os da release (CL-09 O-8); com um repositório faltando, nenhum promote do DEV passa, de
    nenhuma unidade. Foi a ordem do #122 e é a da D17 (#211). Qualquer outra mudança no plano volta
    ao owner.
11. **Primeira release da unidade:** cadeia DEV do capítulo 8, uma unidade por vez, parando
    na primeira falha.

**Resultado esperado.** `distroless-factory units list --format json` mostra a unidade
nova; `units validate python3-16 python3-16-dev` aceita; `units validate python3-16`
recusa com `INCOMPLETE_UNIT` (uma unidade só entra completa). A suíte completa e a
arquitetura passam no CI.

**Como verificar.**

```sh
distroless-factory units list --format json
distroless-factory units validate python3-16 python3-16-dev --format json
distroless-factory units validate python3-16 --format json     # recusa: unidade incompleta
```

**Se falhar.** Um teste vermelho aponta um arquivo que ainda diz "doze" ou "24". Procure o
literal (`git grep -n "python3-14-dev"` mostra todo lugar que nomeia uma unidade). Se
`terraform plan` mostrar mais que os quatro endereços, **pare** e traga o plano ao owner.

## 5.2 Limites conhecidos deste procedimento

- **O teste de paridade da infraestrutura compara o arquivo com o catálogo do pacote desde a D17
  (#211).** Até ali, a seção "#132" de `tests/unit/catalog/test_infra_parity.py` redefinia, no fim
  do módulo, uma função com o nome `catalog_artifacts`, que lia `infra/catalog/artifacts.json`;
  como o Python usa a última definição, `test_py01_artifacts_file_lists_the_catalog_in_order` e
  `test_py02_artifacts_file_is_the_canonical_rendering` comparavam o arquivo com ele mesmo. O
  auxiliar agora se chama `artifacts_file()`, e um nome que falte no arquivo reprova PY-01.
- **O gerador das fixtures de saúde não está no repositório.** O manifesto
  `tests/fixtures/health/gates/manifest.json` cita um gerador (`gerar_fixtures.py`) que
  não é versionado. Nos dois precedentes, as fixtures foram regeneradas por ele (pacote
  `ki34-sl05-correcao`, SHA-256 `9dcbf25c046fed01879349e9595f7b1fd5cb17e37d18b8fe4ff549a9baba7986`,
  o que o manifesto cita): na base da D11, ele reproduz byte a byte os 166 arquivos que gera. Uma
  nova unidade obriga a usar esse gerador, a editar as fixtures à mão ou a trazê-lo para o
  repositório. As da CLI saem de `scenarios()` do `tests/unit/test_cli_operations.py`.
- **Não há automação que crie os repositórios ECR.** A criação é `terraform apply` do owner.

## 5.3 Validar localmente

```sh
python3.15 -m venv .venv
.venv/bin/python -m pip install '.[aws]'
.venv/bin/python -m unittest discover -s tests -t .                 # suíte completa
.venv/bin/python -m unittest discover -s tests/architecture -t .    # fronteiras
```

Resultado esperado: `OK`, sem `skipped`. O CI rejeita qualquer teste pulado, falha esperada
ou sucesso inesperado (capítulo 9). Reinstale o pacote depois de editar `src/`: a instalação
é não editável.

## 5.4 Experimento de referência: o que quebra com a mudança mínima

Para medir o alcance da mudança, uma cópia do commit de base recebeu **só** o passo 3
(`python3-15`, então fictícia, na tupla de `units.py`) e a suíte completa rodou em Python 3.15, sem instalar o
pacote (com `PYTHONPATH` absoluto para `src/`). Foi uma cópia temporária, descartada; nada foi
commitado.

Resultado: 3053 testes, **136 falhas e erros** (contando subtestes) em **17 módulos**, além de
3 falhas que também ocorrem no commit de base sem alteração nenhuma e vêm de rodar sem o
pacote instalado (`test_inspect_dev_workflow` duas vezes e
`test_promote_dev_workflow...test_x4...`). Os 17 módulos:

| Módulo de teste | O que fixa |
| --- | --- |
| `tests/unit/catalog/test_units.py`, `test_units_exhaustive.py` | Nove unidades, 18 artefatos, ordem canônica, os 65 536 subconjuntos |
| `tests/contracts/test_release_units_contract.py`, `test_catalog_units_matrix.py` | Pertinência canônica e a matriz "cada unidade vai de Release registrada a `PROMOTED`" |
| `tests/contracts/test_dev_promotion_policy.py` | A política `policies/promotion/DEV.json` cobre todo o catálogo, menos a unidade de retirada declarada (`go1-25`), com `soak_hours` 0 |
| `tests/contracts/test_workflows_any_catalog_unit.py` | O job de build resolve cada unidade e exige `pipeline/frameworks/<membro>.yaml`: acusou a definição ausente |
| `tests/unit/lifecycle/test_reconcile_receipt_evidence.py`, `test_model.py`, `test_identity.py`, `test_g2_evidence.py` | Contagens e identidades do ciclo de vida sobre o catálogo inteiro |
| `tests/unit/adapters/test_health_fixtures.py` | As leituras das fixtures de saúde cobrem toda unidade canônica |
| `tests/unit/adapters/test_policy_codec.py`, `test_ecr_registry.py`, `test_state_codec.py`, `test_s3_states.py`, `test_release_record_compat_monounidade.py` | Codecs e mapeamentos que enumeram o catálogo |
| `tests/unit/test_cli.py` | Testes integrados do catálogo pela CLI |

Leitura: a suíte é um **detector de lugares que nomeiam o catálogo**. Cada falha é uma lista ou
contagem que precisa receber a unidade nova. Não é defeito do teste; é o preço de o catálogo
ser fixo e conferido de fora para dentro. O que **não** falhou também importa: o teste de
paridade da infraestrutura passou com 20 artefatos no pacote e 18 no arquivo (seção 5.2; corrigido
pela D17). Na D11, a mesma medida, numa cópia com o catálogo de doze unidades, as seis receitas e a
política, deu 19 módulos que fixam o catálogo; os dois módulos de workflow que deram tempo esgotado
na máquina carregada passaram de novo com ela calma.

## 5.5 Atualizar uma unidade existente

Atualizar uma unidade (nova versão de patch, minor ou major do framework) **não muda o
catálogo**; muda o conteúdo de uma imagem. Hoje não existe lock de pacotes em `pipeline/`
(seção 4.1), então a versão que entra é a que o Wolfi publica no dia do build.

**Propósito.** Fazer uma nova release da unidade com a versão atual do canal.

1. Conferir no índice do Wolfi a versão disponível do pacote de linguagem (comando da seção
   5.1) e, para um *major* ou *minor* novo, se o pacote de nome novo existe (por exemplo,
   `python-3.16`). Um *major* novo é uma **unidade nova**, não uma atualização: segue a
   seção 5.1.
2. Para patch e minor do mesmo pacote (nome igual): **não há arquivo a editar**. Dispare
   uma nova cadeia DEV (capítulo 8). O build resolve a versão atual, o scan avalia e a
   promoção só avança se os gates passarem. Uma nova execução do build é outra release
   (`r<run>-a<tentativa>`), mesmo para o mesmo conteúdo.
3. Se o pacote de linguagem mudou de nome (`python-3.15` para `python-3.16` na mesma
   unidade), a unidade deixa de ser a mesma: tratar como unidade nova e descontinuar a
   antiga por decisão do owner.
4. Se a atualização depende de uma CVE corrigida, ver o capítulo 7: a correção só importa
   se o pacote corrigido for **instalável** nas duas arquiteturas.
5. **Rollback.** Não há comando de rollback. O `stable` aponta para o digest promovido, e uma
   release anterior continua no registro de imagens por digest. O plano deixa bloqueadas as
   releases mais antigas que o que o `stable` mantém (docstring de `PlanStatus`), então
   reverter exige uma decisão do owner e uma capacidade que hoje não está implementada.
