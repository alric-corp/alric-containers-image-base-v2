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

Antes de cada dispatch, o Conductor e o executor coordenam uma janela sem avanço do head de `develop`; registrar a ref e reler seu head remoto. `sha` precisa satisfazer a guarda do workflow e corresponder ao head disparado. Se avançar, parar e reconciliar os SHAs com o Conductor, sem mudar a origem registrada nem refazer etapas promovidas. O grupo de concurrency do destino serializa operações; **não congela o head Git**. Neste marco, o primeiro register foi recusado antes de AWS por divergência de SHA; o register seguinte usou o novo head, mantendo a origem `6d2be1e2`.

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

## 5. B e consumo posterior — acompanhamento separado

Inicializar a janela com `B=PENDENTE` e `consumo após B=PENDENTE`; trocar o estado só com run concluído, horário da falha e evidência de execução posterior. B pertence ao recorte preparado pelo Codex 1 e executado pelo Kiro, com aprovação do Conductor, `publish=false` e sem credenciais de escrita. A proposta local de falha de consumidor Go não é prova de build da Factory.

Após receber B concluído, registrar URL/run/attempt, SHA/ref, passo e horários da falha; distinguir erro de build de recusa de inputs. Repetir **os mesmos image IDs** acima, sem rebuild nem nova cadeia, usando os digests Python fixados e os comandos de execução registrados. Comparar JSON, versão, UID/GID, stdout/stderr e exit code com o consumo inicial, e comprovar que o horário da execução é posterior ao fim da falha. Se cache não existir, obter as mesmas bases por digest com leitura autorizada e autenticação temporária isolada; relatar qualquer reconstrução necessária.

Consumo local por image ID não demonstra preservação remota de stable. Essa comparação e os efeitos remotos são dos leitores independentes; anexar seu parecer separado. O documento e seus exemplos recebem revisão independente; uma mudança somente textual não pede a suíte Factory inteira sem requisito material identificado.

No marco observado, B [43643604346](https://github.com/alric-corp/alric-containers-image-base-v2/actions/runs/43643604346) falhou no passo de build entre 21:35:56 e 21:35:58 UTC de 2026-11-14; os mesmos consumidores executaram às 22:03:49 UTC, conforme o [complemento de consumo](https://github.com/alric-corp/alric-containers-image-base-v2/issues/124#issuecomment-6884974891). Isso preenche a execução posterior desse marco; o modelo PENDENTE acima vale para uma nova janela. O job publish skipped após falha não comprova por si o input publish=false: preservar o payload autorizado do próximo ensaio. O consumo local não verifica esse input nem a preservação remota.
