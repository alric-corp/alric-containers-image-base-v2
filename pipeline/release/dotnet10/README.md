# Origem do .NET 10 (rota A)

Pacotes da Factory com a distribuição oficial da Microsoft para Linux glibc, sem modificação:

| Pacote | Receita | Conteúdo | Imagem |
|---|---|---|---|
| `factory-aspnet-10` | `pipeline/melange/dotnet10.melange.yaml` | runtime ASP.NET Core 10.0.16 | `dotnet10` |
| `factory-dotnet-10-sdk` | `pipeline/melange/dotnet10-dev.melange.yaml` | SDK 10.0.405, que traz o runtime 10.0.16 | `dotnet10-dev` |

Derivado do laboratório da Codex 6, commit `7e575b3a0b0757a39836b5d683ec3de0754d2eb3`, revisado (#124/6964732850).

O conteúdo fica sob `/usr/share/dotnet`, com `/usr/bin/dotnet` apontando para o muxer. São os mesmos caminhos do pacote Wolfi que a imagem usava. As receitas apko não acrescentam variáveis: no Linux, o host .NET usa `/usr/share/dotnet` como diretório padrão sem `DOTNET_ROOT` (`pal.unix.cpp` do dotnet/runtime `a3788b71`).

## Âncora de confiança

`upstream.json` fixa, para cada pacote e arquitetura, a URL e o SHA-512 do tarball oficial. Os hashes foram conferidos, iguais, nas duas fontes oficiais da Microsoft que o arquivo nomeia, cada uma com o SHA-256 da cópia lida:

- `release.json` da 10.0.16 no repositório `dotnet/core`, num commit fixado (o histórico Git do GitHub registra quem publicou e quando);
- o arquivo de checksums `10.0.16-sha.txt` de `builds.dotnet.microsoft.com`.

**O que cobre.** O `fetch` do melange baixa o tarball e o recusa se o SHA-512 não for o fixado, antes de qualquer extração. `check-recipe-pins.sh` falha quando uma receita diverge de `upstream.json` (pacote, versão, URL, SHA-512, `extract: false`, um `fetch` por arquitetura, nenhum `expected-sha256` ou `expected-none`). Assim, o conteúdo do APK é byte a byte o tarball que as duas fontes da Microsoft descrevem.

**O que não cobre.**
- A Microsoft não publica assinatura destacada desses tarballs nem do arquivo de checksums. A garantia é o canal HTTPS dos dois endereços oficiais e a concordância entre eles, conferida na troca de versão, não uma chave da Microsoft verificada no build. Não foi encontrada assinatura destacada; se ela existir, entra na troca de versão.
- O comprometimento dos dois canais da Microsoft ao mesmo tempo não é detectado.
- Os hashes não dizem nada sobre vulnerabilidades do conteúdo. Isso fica com o Trivy da cadeia e com a avaliação de cobertura abaixo.

**Authenticode.** As DLLs gerenciadas da Microsoft trazem assinatura Authenticode. O laboratório a verificou, mas ela **não entra no build**:
- ela cobre só as DLLs, não os ELF (`dotnet`, `libhostfxr.so`, `libcoreclr.so`, `libSystem.*.so`) nem o tarball;
- para os mesmos bytes, ela não acrescenta nada ao SHA-512 fixado.

Ela entra na **troca de versão**, como conferência adicional de quem gera os novos pins. Uma DLL que não verifica contra as raízes da Microsoft barra a troca. Essa conferência ainda não tem ferramenta fixada no repositório. Até ter, a troca segue o caminho com revisão de Kiro Worker.

## Avaliação de cobertura

`coverage/assessment.json` registra o "não afetado" das quatro condições do zlib-ng 2.2.5 (THM-ZLIB-001, TOB-ZLIB-004, TOB-ZLIB-014, TOB-ZLIB-013). A análise está em #205/7006913754 e o PASS do Kiro Worker em #205/7007564624. As duas ressalvas P3 da revisão estão registradas no arquivo.

A avaliação vale só para os bytes avaliados: por arquitetura, a `libSystem.IO.Compression.Native.so` (SHA-256, build-id e o conjunto exato de exports) e o `System.IO.Compression.dll` do runtime 10.0.16.

O 10.0.16 foi medido em 2026-12-10 nos tarballs oficiais conferidos pelo SHA-512: a biblioteca nativa continua com zlib-ng 2.2.5 e o mesmo conjunto de exports do 10.0.15 (o método, aplicado aos tarballs do 10.0.15, reproduz os valores antes registrados). Mudaram só os SHA-256, os build-ids e o `System.IO.Compression.dll`. A análise do #205 e o PASS #205/7007564624 foram feitos sobre o 10.0.15 e não são reafirmados aqui: a extensão ao 10.0.16 depende da revisão independente deste commit, que não reanalisa o código gerenciado.

`pipeline/scripts/dotnet_gate.py` roda no passo de build, antes de qualquer imagem. Ele retém a unidade (exit 1) se:
- o assessment estiver ausente;
- o assessment não for o blob versionado da revisão autorizada;
- o assessment tiver JSON ambíguo ou campo fora do contrato;
- o APK construído trouxer outros bytes;
- a biblioteca exportar uma das quatro funções.

O gate da nodejs22 não muda.

## Troca de versão (D19)

Arquivos que mudam numa correção da Microsoft:
- `upstream.json`: versões, URLs, SHA-512, os dois endereços e os SHA-256 das fontes;
- as duas receitas melange: `version` e os quatro `expected-sha512`;
- as duas receitas apko: a versão exata de cada pacote.

Quem pega um hash errado:
- o `fetch` do melange no build;
- `check-recipe-pins.sh`, chamado pelo gate e pelos testes;
- `tests/contracts/test_dotnet_rota_a_recipes.py`.

Uma versão nova do runtime traz outra biblioteca nativa e outra DLL. Por isso o gate retém até existir uma avaliação de cobertura nova e revisada para os novos bytes. Uma troca da dotnet10 nunca é só mecânica.
