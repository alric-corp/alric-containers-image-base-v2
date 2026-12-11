# Origem do Go 1.26 (rota alternativa do go1-26)

Rota alternativa da D21 (#217): o toolchain oficial do go.dev, sem modificação, num APK da Factory
(`pipeline/melange/image-base-go-1-26.yaml`). Nenhuma imagem usa este pacote:
`pipeline/frameworks/go1-26-dev.yaml` continua com o `go-1.26` do Wolfi, e a troca da unidade é outra decisão.

Versão fixada: 1.26.12, a mesma do `go-1.26 1.26.12-r0` da imagem go1-26-dev do push CI `48576013210` da `develop` (lock do apko) e a mais nova estável da linha 1.26 em `go.dev/dl` em 2026-12-10. A 1.26.12 traz o pacote `internal/mediatype`, com a correção da CVE-2026-97048, e um `golang.org/x/net` vendorizado novo (#217). A comparação com o Wolfi abaixo foi medida na 1.26.11; a CI de rotas mede de novo a paridade, a API e o smoke em cada PR que muda a rota.

## Âncora de confiança

Fixada aqui e no `PINS`. Muda só por PR revisado.

- Índice oficial de checksums: `https://go.dev/dl/?mode=json&include=all`. Cada arquivo do índice traz
  `filename` e `sha256`.
- Segunda leitura do mesmo valor: `https://dl.google.com/go/<arquivo>.sha256`.
- Arquivos: `https://dl.google.com/go/<arquivo>`. O endereço `https://go.dev/dl/<arquivo>` responde 302 para ele
  (lido em 2026-11-19).
- `bin/go` e `bin/gofmt`: os hashes do `PINS` foram derivados dos tarballs conferidos. A receita confere de novo
  os dois executáveis e o arquivo `VERSION` no build.

## Como conferir

```sh
v=1.26.12
for p in amd64 arm64; do
  f="go$v.linux-$p.tar.gz"
  curl -fsSLO "https://dl.google.com/go/$f"
  curl -fsS 'https://go.dev/dl/?mode=json&include=all' | python3 -c \
    "import json,sys; print([x['sha256'] for r in json.load(sys.stdin) for x in r['files'] if x['filename']=='$f'][0])"
  curl -fsS "https://dl.google.com/go/$f.sha256"; echo
  sha256sum "$f"
  tar -xzf "$f" go/bin/go go/bin/gofmt && sha256sum go/bin/go go/bin/gofmt && rm -r go
done
bash check-recipe-pins.sh ../../melange/image-base-go-1-26.yaml .
```

Os três valores de cada tarball têm de ser iguais à linha `tarball` do `PINS`, e os dois executáveis às linhas
`binary`. O `check-recipe-pins.sh` amarra a receita ao `PINS`. Ele só lê texto: não baixa nem abre arquivo.

## O que a âncora não cobre

- A confiança vem do HTTPS de go.dev e de dl.google.com (PKI da web). Não há verificação OpenPGP aqui.
  O dl.google.com publica `<arquivo>.asc`, mas a chave que assina não está fixada neste repositório. Fixá-la é
  caminho novo, fora desta entrega.
- Uma versão retirada ou corrigida depois no go.dev não chega aqui sozinha.

## Diferenças em relação ao `go-1.26` do Wolfi

Ficam iguais, conferidos contra `go-1.26-1.26.11-r0.apk` (x86_64) em 2026-11-19:
- os caminhos: `/usr/lib/go` com `bin`, `pkg`, `lib`, `src` e `go.env`, e os links `/usr/bin/go` e
  `/usr/bin/gofmt`;
- o `go.env`, byte a byte;
- as ferramentas em `pkg/tool` (asm, cgo, compile, cover, fix, link, preprofile e vet);
- os arquivos removidos de `src`;
- as dependências: nenhuma em runtime, e `provides: go`.

Não são reproduzidos:
- os dois patches do Wolfi:
  - `change-default-telemetry-from-local-to-off`. No binário oficial, o modo padrão é `local`: a telemetria é
    coletada e guardada na máquina, sem envio (https://go.dev/doc/telemetry).
  - `cmd-go-always-emit-ldflags-version-information`. O efeito no build info dos binários do consumidor não foi
    avaliado.
- o `strip` dos executáveis;
- a compilação a partir da fonte: aqui os executáveis são os que o go.dev publicou.

A prova de que a imagem mantém caminhos e variáveis é o consumer smoke antes do promote (#210), quando a unidade
trocar de rota.
