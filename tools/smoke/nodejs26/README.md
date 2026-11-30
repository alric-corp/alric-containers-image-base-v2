# Smoke Node26 — dev prepara, runtime executa

O dev prepara um startup snapshot do app stdlib; o runtime recebe só o blob dessa preparação e executa seu callback. Não usa npm, dependências externas ou compilador acrescentado ao runtime. É o mesmo app do [smoke Node24](../nodejs24/README.md), exigindo o major 26. O Node valida a compatibilidade do snapshot com a versão/plataforma executora; falha não autoriza fallback para outro blob. A saída observa versão, plataforma, UID/GID e raízes embutidas somente na desserialização. Raízes embutidas não comprovam uso do CA bundle do SO nem handshake TLS.

Execute da raiz do checkout, com a CLI instalada normalmente e `CONSUMER_DEV_IMAGE`/`CONSUMER_RUNTIME_IMAGE` exportadas como os endereços ECR reais por digest, confrontados com registro/recibo e leitor existentes. Não use stable como pin. Use a autenticação temporária de leitura da [seção3 do roteiro Python](../../../docs/engineering/consumo-python-dev-roteiro.md), com senha por stdin e DOCKER_CONFIG isolado fora do repositório, removido inclusive em erro. Não copie credenciais para logs. Os comandos abaixo não fazem login, deploy ou escrita AWS.

```bash
bash <<'SMOKE'
set -euo pipefail
SMOKE_UNIT=nodejs26
SMOKE_CONTEXT=tools/smoke/nodejs26
SMOKE_PLATFORM=${SMOKE_PLATFORM:-linux/arm64}
SMOKE_DOCKER_CONTEXT=${SMOKE_DOCKER_CONTEXT:-desktop-linux}
case "$SMOKE_PLATFORM" in linux/arm64|linux/amd64) ;; *) exit 2 ;; esac
distroless-factory units validate "$SMOKE_UNIT" "$SMOKE_UNIT-dev" --format json
python3 - "$SMOKE_UNIT" "${CONSUMER_DEV_IMAGE-}" "${CONSUMER_RUNTIME_IMAGE-}" <<'PY'
import re, sys
unit = re.escape(sys.argv[1])
registry = r'([0-9]{12}\.dkr\.ecr\.[a-z0-9-]+\.amazonaws\.com)'
digest = r'@sha256:[0-9a-f]{64}'
dev = re.fullmatch(registry + '/image-base-' + unit + '-dev' + digest, sys.argv[2])
runtime = re.fullmatch(registry + '/image-base-' + unit + digest, sys.argv[3])
if dev is None or runtime is None or dev[1] != runtime[1]:
    sys.exit('Exige o par correto ECR@sha256, na mesma conta/região.')
PY
case "$(docker context inspect "$SMOKE_DOCKER_CONTEXT" --format '{{.Endpoints.docker.Host}}')" in
  unix://*) ;; *) exit 2 ;;
esac
SMOKE_DAEMON=$(docker --context "$SMOKE_DOCKER_CONTEXT" info --format '{{.OSType}}/{{.Architecture}}')
case "$SMOKE_DAEMON" in linux/arm64|linux/aarch64|linux/amd64|linux/x86_64) ;; *) exit 2 ;; esac
SMOKE_OUT=$(mktemp -d "${TMPDIR:-/tmp}/factory-consumer.XXXXXX")
printf '%s\n' "$SMOKE_OUT"
printf '%s\n' "$CONSUMER_DEV_IMAGE" "$CONSUMER_RUNTIME_IMAGE" > "$SMOKE_OUT/base-refs.txt"
printf '%s\n' "$SMOKE_PLATFORM" "$SMOKE_DAEMON" > "$SMOKE_OUT/platform.txt"
date -u '+%Y-%m-%dT%H:%M:%SZ' > "$SMOKE_OUT/started-at.txt"
trap 'status=$?; printf "%s\n" "$status" > "$SMOKE_OUT/exit-code"; date -u "+%Y-%m-%dT%H:%M:%SZ" > "$SMOKE_OUT/finished-at.txt"' EXIT
for SMOKE_BASE in "$CONSUMER_DEV_IMAGE" "$CONSUMER_RUNTIME_IMAGE"; do
  docker --context "$SMOKE_DOCKER_CONTEXT" pull --platform "$SMOKE_PLATFORM" "$SMOKE_BASE" \
    >> "$SMOKE_OUT/pull.stdout" 2>> "$SMOKE_OUT/pull.stderr"
done
docker --context "$SMOKE_DOCKER_CONTEXT" build --pull=true --no-cache \
  --platform "$SMOKE_PLATFORM" --network none \
  --build-arg "DEV_IMAGE=$CONSUMER_DEV_IMAGE" --build-arg "RUNTIME_IMAGE=$CONSUMER_RUNTIME_IMAGE" \
  --iidfile "$SMOKE_OUT/consumer.iid" --file "$SMOKE_CONTEXT/Dockerfile" "$SMOKE_CONTEXT" \
  > "$SMOKE_OUT/build.stdout" 2> "$SMOKE_OUT/build.stderr"
SMOKE_APP_ID=$(cat "$SMOKE_OUT/consumer.iid")
docker --context "$SMOKE_DOCKER_CONTEXT" run --rm --pull=never --platform "$SMOKE_PLATFORM" \
  --network none --read-only --user 10000:10000 --cap-drop ALL --security-opt no-new-privileges:true \
  "$SMOKE_APP_ID" > "$SMOKE_OUT/run.stdout" 2> "$SMOKE_OUT/run.stderr"
cat "$SMOKE_OUT/run.stdout"
SMOKE
```

O diretório impresso é novo por chamada e registra bases, plataforma, tempos, exit code e logs. Os dois pulls precisam passar e o build recompila com --no-cache. Erro encerra o bloco antes de ler o iidfile ou executar a aplicação: nenhum build antigo é substituto. O ID local identifica somente a imagem consumidora criada agora; não substitui os digests-base. Esperado: exit0 e JSON com status=ok, result=55, UID/GID10000 e a versão real da família. Registre o SHA desses arquivos e a proveniência das bases; o comando não verifica assinatura/promoção.

SMOKE_PLATFORM padrão linux/arm64, podendo selecionar linux/amd64 quando suportado pelo daemon existente. Compare platform.txt, a arquitetura do host/daemon e a saída para declarar nativa, emulada ou não executada. Pull/manifest disponível não comprova execução. O exemplo usa Docker local; Actions e workload ECS/EKS exigem evidência própria. Não cria recursos, não redispara cadeia nem transforma preparação em consumo demonstrado. Certificados são um controle offline; teste TLS requer endpoint e escopo de homologação explícitos.

Declaração do smoke por digest em runner hospedado (D8): entra depois da integração do [#210](https://github.com/alric-corp/alric-containers-image-base-v2/issues/210), no formato que ele introduzir. Até lá vale o bloco acima, no Docker local.
