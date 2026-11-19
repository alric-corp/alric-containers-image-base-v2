# Smoke Go — dev compila, runtime executa

Este exemplo reutiliza o smoke de [consumo Python](../../../docs/engineering/consumo-python-dev-roteiro.md), com uma aplicação Go sem dependências externas. O membro `-dev` de uma unidade Go compila um binário estático; a imagem final parte do membro runtime da mesma unidade e copia apenas esse binário. O app exige Linux, a arquitetura do build, a família Go da unidade, UID/GID 10000 e calcula `sum_of_squares=55`, emitindo JSON com `status=ok` e exit 0.

O mesmo diretório serve a qualquer unidade Go `go1-NN` do catálogo (hoje `go1-26` e `go1-25`) em `linux/amd64` e `linux/arm64`. Nada disso está escrito no código:

- a unidade vem do build arg `SMOKE_UNIT`; a família esperada de `go1-NN` é `go1.NN`;
- a arquitetura vem de `TARGETARCH`, que o BuildKit define pela plataforma do build;
- o Dockerfile grava os dois no binário (`GOFLAGS=-ldflags=-X=main.build=<unidade>/<arquitetura>`), e o app falha fechado se faltar um deles, se a unidade não for `go1-NN` ou se a arquitetura não for `amd64` ou `arm64`. Sem BuildKit, `TARGETARCH` fica vazio e o app falha.

O caminho automatizado é o workflow `consumer-smoke-dev.yml` (D8, #210): ele lê os digests do registro da release, puxa as duas bases por digest de índice no runner nativo de cada plataforma, passa `DEV_IMAGE`, `RUNTIME_IMAGE` e `SMOKE_UNIT` e roda o app isolado. O bloco abaixo é o caminho manual, para um daemon local.

Forneça `CONSUMER_UNIT` (por exemplo `go1-25`), `CONSUMER_PLATFORM` (`linux/amd64` ou `linux/arm64`, a do daemon) e `CONSUMER_DEV_IMAGE` e `CONSUMER_RUNTIME_IMAGE` como referências ECR completas dos membros dessa unidade, terminadas em `@sha256:<64 hex minúsculos>`. As duas referências devem apontar à mesma conta/região. Obtenha os valores da evidência real da unidade promovida e confronte-os com o leitor independente existente. Este smoke não verifica o estado da Factory, não infere promoção de um pull e não substitui verificação de assinatura.

Em uma release parcial, a leitura usa a seleção completa da release; este consumidor usa os dois membros da unidade Go positivamente identificada como promovida. Preserve separadamente os resultados e lacunas das demais unidades. Ausência de recibo não comprova REFUSED; falha de leitura não manda promover novamente.

Use a autenticação temporária de leitura já autorizada para Docker, conforme a seção 3 do roteiro Python, em `DOCKER_CONFIG` isolado fora do repositório e eliminado pelo executor ao final. Se houver consulta AWS pelo executor, use o perfil `default` autorizado. O comando abaixo não faz login, assume role ou cria recursos AWS. Nenhuma credencial é passada ao app. O contexto Docker deve usar um endpoint Unix local e um daemon Linux da plataforma pedida; `desktop-linux` é o padrão local, podendo ser substituído por outro contexto local já existente.

Execute da raiz deste checkout, com as referências exportadas pelo operador. O bloco recusa entradas ausentes, unidade que não seja `go1-NN`, plataforma fora das duas, tags, config IDs, membros trocados, membros de outra unidade, destinos distintos e daemon de outra arquitetura antes de chamar Docker para build. Não define digests, release ou operação futuros.

```bash
bash <<'SMOKE'
set -euo pipefail
python3 - "${CONSUMER_UNIT-}" "${CONSUMER_PLATFORM-}" "${CONSUMER_DEV_IMAGE-}" "${CONSUMER_RUNTIME_IMAGE-}" <<'PY'
import re
import sys

unit, platform, dev_image, runtime_image = sys.argv[1:]
registry = r'([0-9]{12}\.dkr\.ecr\.[a-z0-9-]+\.amazonaws\.com)'
digest = r'@sha256:[0-9a-f]{64}'
if re.fullmatch(r'go1-[0-9]+', unit) is None or platform not in ('linux/amd64', 'linux/arm64'):
    print('Forneça uma unidade go1-NN e a plataforma linux/amd64 ou linux/arm64.', file=sys.stderr)
    sys.exit(2)
dev = re.fullmatch(registry + r'/image-base-' + unit + r'-dev' + digest, dev_image)
runtime = re.fullmatch(registry + r'/image-base-' + unit + digest, runtime_image)
if dev is None or runtime is None or dev[1] != runtime[1]:
    print('Forneça os dois membros da unidade por digest, na mesma conta/região.', file=sys.stderr)
    sys.exit(2)
PY

CONSUMER_DOCKER_CONTEXT=${CONSUMER_DOCKER_CONTEXT:-desktop-linux}
CONSUMER_ENDPOINT=$(docker context inspect "$CONSUMER_DOCKER_CONTEXT" --format '{{.Endpoints.docker.Host}}')
case "$CONSUMER_ENDPOINT" in
  unix://*) ;;
  *) printf '%s\n' 'Exige contexto Docker local com endpoint Unix.' >&2; exit 2 ;;
esac
CONSUMER_DAEMON=$(docker --context "$CONSUMER_DOCKER_CONTEXT" info --format '{{.OSType}}/{{.Architecture}}')
case "$CONSUMER_PLATFORM:$CONSUMER_DAEMON" in
  linux/arm64:linux/arm64|linux/arm64:linux/aarch64|linux/amd64:linux/amd64|linux/amd64:linux/x86_64) ;;
  *) printf '%s\n' 'Exige daemon Linux da plataforma pedida; emulação não é declarada nativa.' >&2; exit 2 ;;
esac

CONSUMER_OUT=$(mktemp -d "${TMPDIR:-/tmp}/factory-go-smoke.XXXXXX")
printf '%s\n' "$CONSUMER_OUT"
printf '%s\n' "$CONSUMER_DEV_IMAGE" "$CONSUMER_RUNTIME_IMAGE" > "$CONSUMER_OUT/base-refs.txt"
printf '%s\n' "$CONSUMER_UNIT" "$CONSUMER_PLATFORM" > "$CONSUMER_OUT/unit-platform.txt"
printf '%s\n' "$CONSUMER_DOCKER_CONTEXT" "$CONSUMER_DAEMON" > "$CONSUMER_OUT/docker-context.txt"
date -u '+%Y-%m-%dT%H:%M:%SZ' > "$CONSUMER_OUT/started-at.txt"

for CONSUMER_BASE in "$CONSUMER_DEV_IMAGE" "$CONSUMER_RUNTIME_IMAGE"; do
  if docker --context "$CONSUMER_DOCKER_CONTEXT" pull --platform "$CONSUMER_PLATFORM" "$CONSUMER_BASE" \
      >> "$CONSUMER_OUT/pull.stdout" 2>> "$CONSUMER_OUT/pull.stderr"; then
    :
  else
    CONSUMER_EXIT=$?
    printf '%s\n' "$CONSUMER_EXIT" > "$CONSUMER_OUT/pull.exit-code"
    date -u '+%Y-%m-%dT%H:%M:%SZ' > "$CONSUMER_OUT/finished-at.txt"
    exit "$CONSUMER_EXIT"
  fi
done
printf '0\n' > "$CONSUMER_OUT/pull.exit-code"

if docker --context "$CONSUMER_DOCKER_CONTEXT" build --pull=true --no-cache \
    --platform "$CONSUMER_PLATFORM" --network none \
    --build-arg "DEV_IMAGE=$CONSUMER_DEV_IMAGE" \
    --build-arg "RUNTIME_IMAGE=$CONSUMER_RUNTIME_IMAGE" \
    --build-arg "SMOKE_UNIT=$CONSUMER_UNIT" \
    --iidfile "$CONSUMER_OUT/consumer.iid" \
    --file tools/smoke/go1-26/Dockerfile tools/smoke/go1-26 \
    > "$CONSUMER_OUT/build.stdout" 2> "$CONSUMER_OUT/build.stderr"; then
  printf '0\n' > "$CONSUMER_OUT/build.exit-code"
else
  CONSUMER_EXIT=$?
  printf '%s\n' "$CONSUMER_EXIT" > "$CONSUMER_OUT/build.exit-code"
  date -u '+%Y-%m-%dT%H:%M:%SZ' > "$CONSUMER_OUT/finished-at.txt"
  exit "$CONSUMER_EXIT"
fi

CONSUMER_APP_ID=$(cat "$CONSUMER_OUT/consumer.iid")
if docker --context "$CONSUMER_DOCKER_CONTEXT" run --rm --pull=never \
    --platform "$CONSUMER_PLATFORM" --network none --read-only --user 10000:10000 \
    --cap-drop ALL --security-opt no-new-privileges:true "$CONSUMER_APP_ID" \
    > "$CONSUMER_OUT/run.stdout" 2> "$CONSUMER_OUT/run.stderr"; then
  CONSUMER_EXIT=0
else
  CONSUMER_EXIT=$?
fi
printf '%s\n' "$CONSUMER_EXIT" > "$CONSUMER_OUT/run.exit-code"
date -u '+%Y-%m-%dT%H:%M:%SZ' > "$CONSUMER_OUT/finished-at.txt"
exit "$CONSUMER_EXIT"
SMOKE
```

Os dois pulls explícitos por digest precisam concluir; erro de pull encerra antes do build, mesmo se houver imagens antigas no cache. O build mantém `--pull=true` e recompila o app (`--no-cache`); erro de build encerra antes do run, sem fallback. O ID em `consumer.iid` é exclusivamente da imagem consumidora criada por esse build, não substitui nenhum digest-base e não é um config ID histórico fornecido como entrada. O run usa essa imagem local com pull e rede desabilitados.

Guarde referências, origem/build SHA, operation/operation_sha, run/attempt e SHA do leitor na evidência operacional fornecida pelo operador, sem inventar valores ausentes. O diretório impresso guarda unidade, plataforma, contexto, horários, stdout/stderr e exit codes; esperado no run: exit 0, stderr vazio e JSON com resultado 55, a família Go da unidade (`go_family`), Linux, a arquitetura da plataforma e UID/GID 10000. Os arquivos podem conter o endereço privado do registro: publique-os somente pelo fluxo de evidência apropriado.

Preparação do exemplo, teste com fixture local, consumo de uma imagem promovida por digest e workload executado na AWS são provas distintas. Este comando executa no daemon local identificado; não faz deploy AWS, não prova promoção parcial e não autoriza dispatch. Na janela B, receber IDs/referências do operador único, verificar primeiro a existência de run de leitura equivalente e reutilizá-lo. O controle monounidade #125 já entregue não deve ser repetido.
