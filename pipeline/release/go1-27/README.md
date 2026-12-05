# Origem do Go 1.27 (rota alternativa do go1-27)

Rota alternativa da D21 (#217): o toolchain oficial do go.dev, sem modificação, num APK da Factory
(`pipeline/melange/image-base-go-1-27.yaml`). Nenhuma imagem usa este pacote:
`pipeline/frameworks/go1-27-dev.yaml` continua com o `go-1.27` do Wolfi, e a troca da unidade é outra decisão.

Versão fixada: 1.27.4, a mesma do `go-1.27 1.27.4-r0` da imagem stable do go1-27-dev (lida no SBOM do build `47405288572`) e a mais nova estável da linha 1.27 em `go.dev/dl` em 2026-12-05.

## Âncora de confiança

Fixada aqui e no `PINS`. Muda só por PR revisado.

- Índice oficial de checksums: `https://go.dev/dl/?mode=json&include=all`. Cada arquivo do índice traz
  `filename` e `sha256`.
- Segunda leitura do mesmo valor: `https://dl.google.com/go/<arquivo>.sha256`.
- Arquivos: `https://dl.google.com/go/<arquivo>`. O endereço `https://go.dev/dl/<arquivo>` responde 302 para ele
  (lido em 2026-11-19, para o go1-26).
- `bin/go` e `bin/gofmt`: os hashes do `PINS` foram derivados dos tarballs conferidos. A receita confere de novo
  os dois executáveis e o arquivo `VERSION` no build.

## Como conferir

```sh
v=1.27.4
for p in amd64 arm64; do
  f="go$v.linux-$p.tar.gz"
  curl -fsSLO "https://dl.google.com/go/$f"
  curl -fsS 'https://go.dev/dl/?mode=json&include=all' | python3 -c \
    "import json,sys; print([x['sha256'] for r in json.load(sys.stdin) for x in r['files'] if x['filename']=='$f'][0])"
  curl -fsS "https://dl.google.com/go/$f.sha256"; echo
  sha256sum "$f"
  tar -xzf "$f" go/bin/go go/bin/gofmt && sha256sum go/bin/go go/bin/gofmt && rm -r go
done
bash check-recipe-pins.sh ../../melange/image-base-go-1-27.yaml .
```

Os três valores de cada tarball têm de ser iguais à linha `tarball` do `PINS`, e os dois executáveis às linhas
`binary`. O `check-recipe-pins.sh` amarra a receita ao `PINS`. Ele só lê texto: não baixa nem abre arquivo.

## O que a âncora não cobre

- A confiança vem do HTTPS de go.dev e de dl.google.com (PKI da web). Não há verificação OpenPGP aqui.
  O dl.google.com publica `<arquivo>.asc`, mas a chave que assina não está fixada neste repositório. Fixá-la é
  caminho novo, fora desta entrega.
- Uma versão retirada ou corrigida depois no go.dev não chega aqui sozinha.

## Diferenças em relação ao `go-1.27` do Wolfi

Comparadas em imagens montadas localmente com o melange e o apko fixados do CI (`MELANGE_IMAGE`, `APKO_IMAGE`), em 2026-12-05, trocando
só o pacote (a imagem `go1-27-dev`: o pacote do Go mais o `busybox`). A receita do Wolfi lida é a de
`wolfi-dev/os/go-1.27.yaml`, de que o Wolfi compila a partir da fonte, com a telemetria desligada por padrão, `GOAMD64=v2`,
`GOARM64=v8.0` e o `go.env.chainguard`.

Ficam iguais (arm64, nas duas imagens):
- os caminhos: `/usr/lib/go` com `bin`, `pkg`, `lib`, `src` e `go.env`, e os links `/usr/bin/go` e `/usr/bin/gofmt`. A lista
  completa de caminhos é a mesma, menos a licença (`/usr/share/licenses/image-base-go-1-27/LICENSE` e `PATENTS`) e o SBOM do
  pacote, que só a rota tem; a receita tira de `lib/fips140` os cinco `.zip` e `.txt` que o Wolfi também tira;
- `go version` (`go1.27.4`), o usuário 10000, o diretório de trabalho `/app` e as variáveis da imagem;
- o consumer smoke de `tools/smoke/go1-27` (dev compila, runtime executa): a mesma saída nas duas imagens (arm64) e na
  rota em amd64, sob emulação;
- as dependências: nenhuma em runtime, e `provides: go`.

**Diferem, e o que a troca de unidade precisa fazer:**
- `go.env`. O da rota é o do go.dev (`GOTOOLCHAIN=auto`, sem `GOAMD64` e `GOARM64`); o do Wolfi traz `GOTOOLCHAIN=local`,
  `GOAMD64=v2` e `GOARM64=v8.0`. Efeitos medidos: com `go.mod` que exige uma versão maior, a rota tenta **baixar** o
  toolchain (`go: downloading go1.990.0`), e o Wolfi para com `go.mod requires go >= 1.990.0 (running go 1.27.4; GOTOOLCHAIN=local)`;
  um binário compilado na imagem amd64 sai com `GOAMD64=v1` na rota e `GOAMD64=v2` no Wolfi. Com as três variáveis como
  variáveis da imagem (`GOTOOLCHAIN=local`, `GOAMD64=v2`, `GOARM64=v8.0`), medido na rota: `go env` e o build info passam a ser
  os do Wolfi. **A unidade que trocar de rota precisa declará-las na imagem**; esta entrega não o faz.
- A telemetria: a rota usa o padrão do go.dev, `local` (coletada e guardada na máquina, sem envio); o Wolfi usa `off`
  (patch `change-default-telemetry-from-local-to-off`). `GOTELEMETRY` não se muda por variável de ambiente (medido): fica
  `go telemetry off` por usuário, e esta diferença **não é resolvida** pela troca.

Não são reproduzidos:
- o patch `cmd-go-always-emit-ldflags-version-information`. O efeito no build info dos binários do consumidor
  não foi avaliado.
- o `strip` dos executáveis, a compilação a partir da fonte (aqui os executáveis são os que o go.dev publicou) e o modo
  executável de 10 scripts em `src` (por exemplo `cmp.bash`), que o Wolfi instala sem o bit.
- os subpacotes do Wolfi (`go-1.27-doc`, `go-1.27-asm`, `go-1.27-cover`) não existem na rota; a imagem `go1-27-dev` não
  usa nenhum.

Esta medição é local e não prova a rota "operacionalmente validada" no CI. A prova de que a imagem mantém caminhos e variáveis é o
consumer smoke hospedado antes do promote (#210), quando a unidade trocar de rota, e a construção da receita no CI é o job da D36.
