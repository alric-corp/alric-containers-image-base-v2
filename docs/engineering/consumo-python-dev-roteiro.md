# Roteiro manual — uma unidade DEV até o consumo

Este roteiro reutiliza o consumidor comprovado da **python3-13**, release `r43631324998-a1`, no [marco #124](https://github.com/alric-corp/alric-containers-image-base-v2/issues/124#issuecomment-6883571963). Não dispara nem autoriza repetir essa release. A cadeia abaixo é referência para outra janela expressamente autorizada; para consumir a release existente, começar na seção 3. Detalhes de build e promoção continuam nos [roteiros existentes](build-scan-publish-dev-roteiro.md) e [workflow DEV](workflow-promocao-dev-ki-21.md).

## 1. Catálogo e revisões

Usar a CLI instalada e pinada no SHA autorizado, conforme a instalação do repositório; o catálogo é o dessa CLI:

```sh
distroless-factory --version
distroless-factory units list --format json
distroless-factory units validate python3-13 python3-13-dev --format json
```

Selecionar `unit_id=python3-13` e conferir os dois membros, sem deduzir a unidade apenas dos nomes das receitas. Guardar a versão/revisão da CLI e o JSON. No marco executado:

| Papel | SHA completo |
| --- | --- |
| Origem da release; build e sign | `6d2be1e26c32cbff0017134e082bc6c0b8e5c350` |
| Workflows de register, approve e promote | `2a8772ba8a46df69776d736a76fd2fb820240a14` |

Antes de cada dispatch, o Conductor e o executor coordenam uma janela sem avanço do head de `develop`; registrar a ref e reler seu head remoto. `sha` precisa satisfazer a guarda do workflow e corresponder ao head disparado. Se avançar, parar e reconciliar os SHAs com o Conductor, sem mudar a origem registrada nem refazer etapas promovidas. O grupo de concurrency do destino serializa operações; **não congela o head Git**.

Neste marco, o primeiro register, [43631758217](https://github.com/alric-corp/alric-containers-image-base-v2/actions/runs/43631758217), recebeu `sha=6d2be1e2…` quando o head já era `2a8772ba…` e foi recusado em Check the dispatch inputs com **`sha is not the head of the dispatched branch`**, antes de qualquer escrita AWS. A execução corretiva [43631805320](https://github.com/alric-corp/alric-containers-image-base-v2/actions/runs/43631805320) usou o SHA de workflows da tabela (`2a8772ba…`), sem alterar a origem `6d2be1e2…` do build/release. São duas execuções históricas distintas; não repetir nenhuma delas para consumir a release promovida.

## 2. Cadeia manual existente — referência, não executar novamente

Cada linha exige autorização, sucesso da anterior e leitura de volta das evidências; assinatura e aprovação não são presumidas pelo sucesso do build.

| Ordem / workflow | Inputs | Run bem-sucedido deste marco |
| --- | --- | --- |
| Build / `build-scan-publish-dev.yml` | `sha`, `unit`, `window`, `publish` (padrão false; publicar exige true autorizado) | [43631324998](https://github.com/alric-corp/alric-containers-image-base-v2/actions/runs/43631324998) |
| Sign / `sign-dev.yml` | `sha`, `unit`, `digests` (`NAME=sha256:...` para cada membro), `build_run` | [43631563951](https://github.com/alric-corp/alric-containers-image-base-v2/actions/runs/43631563951) |
| Register / `release-register-dev.yml` | `sha` da CLI/workflow, `unit`, `release=r<source_run>-a<source_attempt>`, `source_run`, `source_attempt`, `build_evidence`, `scan_evidence`, `signature` | [43631805320](https://github.com/alric-corp/alric-containers-image-base-v2/actions/runs/43631805320) |
| Approve / `approve-dev.yml` | `sha`, `release`, `digests` completos aprovados pelo Owner | [43631901776](https://github.com/alric-corp/alric-containers-image-base-v2/actions/runs/43631901776) |
| Promote / `promote-dev.yml` | `sha`, `release`, `window`, `config_sha256` da configuração autorizada, `resume` (false na primeira execução) | [43632074978](https://github.com/alric-corp/alric-containers-image-base-v2/actions/runs/43632074978) |

`unit=python3-13`, `source_run=43631324998`, `source_attempt=1`, `release=r43631324998-a1`. A janela e a configuração são fornecidas pelo executor autorizado; não copiar configuração privada. As referências de evidência vêm dos artifacts reais: build `publish-evidence-1`/`sbom-and-build-inputs-1`, scan `scan-evidence-1` e assinatura `signing-evidence-1` dos runs indicados. O registro conserva esses vínculos, o source_sha e os digests. Nunca inventar IDs, evidências ou aprovação. Conferir as definições `workflow_dispatch.inputs` dos cinco YAMLs no SHA selecionado.

## 3. Endereços reais, digests e autenticação de leitura

Com região, perfil e conta obtidos da configuração aprovada, conferir STS e obter cada URI por `ecr describe-repositories`. Não inferir conta/região do host. Os digests vêm dos JSON de `publish-evidence-1` (`expected_index_digest`, `published_digest` e `read_back_digest` iguais) e de `images[].digest` no registro da release, confrontados com ECR por digest; **stable não é o pin de execução**.

```sh
CONSUMER_REGION='<regiao-autorizada>'
CONSUMER_PROFILE='<perfil-de-leitura-autorizado>'
CONSUMER_PLATFORM=linux/arm64
aws --profile "$CONSUMER_PROFILE" --region "$CONSUMER_REGION" sts get-caller-identity
CONSUMER_RUNTIME_URI=$(aws --profile "$CONSUMER_PROFILE" --region "$CONSUMER_REGION" ecr describe-repositories --repository-names image-base-python3-13 --query 'repositories[0].repositoryUri' --output text)
CONSUMER_DEV_URI=$(aws --profile "$CONSUMER_PROFILE" --region "$CONSUMER_REGION" ecr describe-repositories --repository-names image-base-python3-13-dev --query 'repositories[0].repositoryUri' --output text)
CONSUMER_RUNTIME_DIGEST=sha256:8292de850e0a6d6286909e320a09cd44c46350581ffa82a831c012b60716eff2
CONSUMER_DEV_DIGEST=sha256:0a9bc1f63854b8c5de388ca61dd8ff56d7c94e9ce61a556cb92dc8b7cd824c4e
CONSUMER_RUNTIME_IMAGE="$CONSUMER_RUNTIME_URI@$CONSUMER_RUNTIME_DIGEST"
CONSUMER_DEV_IMAGE="$CONSUMER_DEV_URI@$CONSUMER_DEV_DIGEST"
aws --profile "$CONSUMER_PROFILE" --region "$CONSUMER_REGION" ecr describe-images --repository-name image-base-python3-13 --image-ids "imageDigest=$CONSUMER_RUNTIME_DIGEST" --query 'imageDetails[].imageDigest' --output text
aws --profile "$CONSUMER_PROFILE" --region "$CONSUMER_REGION" ecr describe-images --repository-name image-base-python3-13-dev --image-ids "imageDigest=$CONSUMER_DEV_DIGEST" --query 'imageDetails[].imageDigest' --output text
```

Usar autenticação temporária já autorizada para pull: senha ECR somente por stdin, `DOCKER_CONFIG` isolado **fora do repositório**, eliminado pelo executor ao final, inclusive em erro. Não copiar a configuração Docker existente, tokens ou credenciais para este roteiro/artefatos. Registrar só a origem da autenticação e a confirmação de limpeza. Os runs do app não precisam de credenciais; com as imagens locais, usar `--pull=never` e rede desabilitada. O executor fornece Docker/OCI Linux compatível e, quando necessário, o contexto/buildx com esse isolamento.

O interpretador **verificado nesses digests** é `/usr/bin/python3.13`: foi encontrado no filesystem exportado da base, com ELF registrado, e confirmado em `sys.executable`. Outro digest exige nova conferência, sem presumir o caminho. Confirmar Python/pip no dev por exec-form, sem instalar ferramentas:

```sh
docker run --rm --platform "$CONSUMER_PLATFORM" --network none --read-only --user 10000:10000 --cap-drop ALL --security-opt no-new-privileges:true --entrypoint /usr/bin/python3.13 "$CONSUMER_DEV_IMAGE" --version
docker run --rm --platform "$CONSUMER_PLATFORM" --network none --read-only --user 10000:10000 --cap-drop ALL --security-opt no-new-privileges:true --entrypoint /usr/bin/python3.13 "$CONSUMER_DEV_IMAGE" -m pip --version
```

## 4. Mesmo consumidor, runtime e preparação dev

Em diretório de trabalho temporário, salvar `app.py` com o conteúdo já executado (SHA-256 `7d1e820e874804f56bf49b541fad0eaf0ce43124a9a80d1044a72233c92b445f`):

```python
"""Minimal stdlib-only consumer of the promoted Factory Python runtime."""
import json
import os
import platform
import sys

assert sys.version_info[:2] == (3, 13), sys.version
assert os.getuid() == 10000 and os.getgid() == 10000
numbers = [1, 2, 3, 4, 5]
result = sum(number * number for number in numbers)
assert result == 55
print(json.dumps({
    'status': 'ok',
    'python_version': platform.python_version(),
    'python_executable': sys.executable,
    'implementation': platform.python_implementation(),
    'platform_system': platform.system(),
    'platform_machine': platform.machine(),
    'uid': os.getuid(),
    'gid': os.getgid(),
    'operation': {'name': 'sum_of_squares', 'input': numbers, 'result': result},
}, sort_keys=True))
```

`Dockerfile` mínimo (o endereço privado é parâmetro, não conteúdo versionado):

```dockerfile
ARG RUNTIME_IMAGE
FROM ${RUNTIME_IMAGE}
WORKDIR /app
COPY --chown=10000:10000 app.py /app/app.py
USER 10000:10000
ENTRYPOINT ["/usr/bin/python3.13", "/app/app.py"]
```

`Dockerfile.multi`: a variante dev prepara bytecode, sem dependências externas; o estágio final começa novamente no runtime e copia **só app.pyc**, sem herdar ferramentas/camadas dev:

```dockerfile
ARG DEV_IMAGE
ARG RUNTIME_IMAGE
FROM ${DEV_IMAGE} AS prepare
WORKDIR /app
USER 10000:10000
COPY --chown=10000:10000 app.py /app/app.py
RUN ["/usr/bin/python3.13", "-c", "import py_compile;py_compile.compile('/app/app.py',cfile='/app/app.pyc',doraise=True);print('prepared app.pyc without external dependencies')"]

FROM ${RUNTIME_IMAGE}
WORKDIR /app
COPY --from=prepare --chown=10000:10000 /app/app.pyc /app/app.pyc
USER 10000:10000
ENTRYPOINT ["/usr/bin/python3.13", "/app/app.pyc"]
```

Construir apenas as imagens consumidoras locais, mantendo os mesmos digests-base. Não instalar shell, BusyBox, pip ou ferramentas extras no runtime; teste de shell não é critério de sucesso distroless.

```sh
docker build --platform "$CONSUMER_PLATFORM" --network none --build-arg RUNTIME_IMAGE="$CONSUMER_RUNTIME_IMAGE" --tag factory-v2-consumer:runtime --file Dockerfile .
docker build --platform "$CONSUMER_PLATFORM" --network none --build-arg RUNTIME_IMAGE="$CONSUMER_RUNTIME_IMAGE" --build-arg DEV_IMAGE="$CONSUMER_DEV_IMAGE" --tag factory-v2-consumer:prepared --file Dockerfile.multi .
for CONSUMER_VARIANT in runtime prepared; do
  CONSUMER_IMAGE_ID=$(docker image inspect --format '{{.Id}}' "factory-v2-consumer:$CONSUMER_VARIANT")
  printf '%s\n' "$CONSUMER_IMAGE_ID" > "$CONSUMER_VARIANT.image-id"
  if docker run --rm --pull=never --platform "$CONSUMER_PLATFORM" --network none --read-only --user 10000:10000 --cap-drop ALL --security-opt no-new-privileges:true "$CONSUMER_IMAGE_ID" > "$CONSUMER_VARIANT.stdout" 2> "$CONSUMER_VARIANT.stderr"; then
    printf '0\n' > "$CONSUMER_VARIANT.exit-code"
  else
    printf '%s\n' "$?" > "$CONSUMER_VARIANT.exit-code"
  fi
done
```

Esperado em ambos: exit **0**, stderr vazio, uma linha JSON com `status=ok`, `python_version=3.13.18`, `uid=gid=10000`, `platform_system=Linux`, `platform_machine=aarch64` e `operation.result=55`. Registrar comando, horários UTC, index digest, manifesto da plataforma e image ID. O dev observado tem pip **26.2.2**; nas imagens finais o prefixo de camadas coincide com o runtime e pip não é importável.

A plataforma comprovada foi **linux/arm64 nativa na VM Linux do Docker Desktop**, em host macOS arm64. Não foi runner hospedado GitHub. **amd64 não foi executada**: publicar um índice com duas arquiteturas ou obter sucesso em pull não comprova consumo amd64.

## 5. B existente e procedimento para uma futura janela

B **já executou**: run [43643604346](https://github.com/alric-corp/alric-containers-image-base-v2/actions/runs/43643604346), attempt 1, SHA `481e313a96762e5d735a03dcc172aa2f18079ad5`, branch `v2-276/kiro-ensaio-b-go1-26`, a partir de `2a8772ba8a46df69776d736a76fd2fb820240a14`. Conforme o [registro de autorização e autoria](https://github.com/alric-corp/alric-containers-image-base-v2/issues/124#issuecomment-6884904726), o mecanismo foi proposto pelo **Conductor**, decidido pelo **Owner no chat do Conductor** e implementado/executado por **Kiro Worker**, antes da nova designação a Codex 1. Codex 1 fez a [consolidação posterior](https://github.com/alric-corp/alric-containers-image-base-v2/issues/124#issuecomment-6884930218), não o desenho ou a implementação. A publicação da autorização foi posterior à execução; não constitui revisão prévia retroativa.

O procedimento abaixo documenta esse mecanismo para **outra janela expressamente autorizada**, sem propor, preparar ou disparar outro B neste marco:

1. O Conductor registra o SHA-base de `develop`, a unidade saudável `go1-26`, o executor, a janela e uma branch exclusiva de ensaio. Iniciar o acompanhamento dessa nova janela com `B=PENDENTE` e `consumo após B=PENDENTE`. Preservar a referência do consumo Python e as capturas remotas anteriores dos leitores independentes.
2. Na branch de ensaio, limitar o diff a **`pipeline/frameworks/go1-26.yaml`**: manter o include existente e acrescentar somente `contents.packages` com `factory-ensaio-b-pacote-inexistente`, pacote ausente dos índices da execução. Conferir ausência do nome e de provides equivalentes nos índices usados. Catálogo, receita dev, workflows e demais receitas ficam iguais à base; conferir `git diff --check` e a allowlist. Não é unit inválido nem exit artificial: a falha deve vir da resolução de dependências do apko.
3. Antes da escrita remota, obter a revisão independente exigida para a nova janela e conferir os triggers do SHA de ensaio, sem introduzir pipeline permanente ou PR. Autorizar **um push da branch e um único dispatch** de `build-scan-publish-dev.yml`, com `sha` igual ao head relido imediatamente antes, `unit=go1-26`, `window` autorizada e **`publish=false`**. Preservar payload/recibo bruto e URL/run/attempt; **sem rerun**. A branch **nunca é integrada nem apagada**; seus commits e evidências permanecem como histórico.
4. Conferir que inputs, checkout, CLI e seleção da unidade passaram; que a falha ocorreu em **Build each image to a multi-arch OCI layout**, no `apko build` do membro runtime `go1-26`, com `resolving apk packages` / **`nothing provides "factory-ensaio-b-pacote-inexistente"`**, exit 1. Registrar horários e arquiteturas citadas no erro, sem tratá-las como consumo das imagens. Falha de setup ou recusa de input não satisfaz esse resultado esperado.
5. Conferir separadamente permissões e trajetória: build sem identidade AWS/OIDC de escrita, job publish inteiramente skipped, nenhum caminho executado de publicação ECR ou de sign/register/approve/promote. Preservar logs e artifacts de diagnóstico que existirem. **Skipped não comprova o valor do input publish**: no B histórico false é o valor autorizado/declarado; o envio efetivo permanece [NÃO VERIFICADO](https://github.com/alric-corp/alric-containers-image-base-v2/issues/124#issuecomment-6885025008), sem payload bruto. Não executar novamente para preencher essa lacuna.
6. Recebido o run concluído, repetir **os mesmos image IDs** dos consumidores acima, sem rebuild da Factory nem nova cadeia, usando as mesmas bases/digests Python. Registrar URL/SHA/ref e fim do run B, horário posterior dos consumidores, plataforma, image IDs, comando, exit code e stdout/stderr. Comparar JSON, versão e UID/GID com o consumo inicial. Usar cache com `--pull=never`; se indisponível, coordenar a recuperação com o Conductor, mantendo os pins por digest e autenticação de leitura temporária isolada quando necessária.

No marco observado, a falha do apko ocorreu entre **21:35:56 e 21:35:58 UTC de 2026-11-14**; o run aparece concluído às **21:36:02 UTC**. Os dois mesmos consumidores executaram às **22:03:49 UTC**, depois do término do run, com exit 0, stderr vazio e JSON byte a byte idêntico ao inicial, conforme o [complemento de consumo](https://github.com/alric-corp/alric-containers-image-base-v2/issues/124#issuecomment-6884974891). Não houve nova execução por este roteiro. A proposta local de compilação de consumidor Go não foi usada como prova de build da Factory.

Consumo local por image ID **não demonstra preservação remota de stable**. A comparação remota e seus limites permanecem no [complemento independente de Codex 4](https://github.com/alric-corp/alric-containers-image-base-v2/issues/124#issuecomment-6885127158), separado deste roteiro e preservado. O alcance do consumo continua linux/arm64; não há consumo amd64 nem prova de lote multiunidade/R2. Documento e exemplos recebem revisão independente; uma alteração somente textual não pede suíte Factory inteira sem requisito material identificado.
