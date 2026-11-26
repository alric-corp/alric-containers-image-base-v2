# Cobertura da rota alternativa do go1-26 (D41 (1), D47)

Avaliação dos componentes que o toolchain oficial do Go embute, na versão fixada em `../PINS` (1.26.11), e do que
cada fonte de vulnerabilidade enxerga deles. Medida em 2026-11-20. A go1-25 não tem avaliação (D32, D47).

| Arquivo | O quê |
|---|---|
| `assessment.json` | inventário por arquitetura, entradas do banco oficial do Go, medição do scanner, controle e conclusão |
| `bundled-components.tsv` | cada componente embutido e quem o enxerga (gerado do `assessment.json`) |
| `expected-control-go1.26.0.tsv` | as 69 entradas oficiais que afetam a go1.26.0, escritas antes de o scanner rodar no controle |
| `vulndb-advisories.py` | avalia uma versão do toolchain contra uma cópia do banco oficial (`stdlib` e `toolchain`); é um experimento, não um gate |

## Conclusão

- **O scan de imagem do workflow não enxerga o Go da rota.**
  - O Trivy 0.76.2 tira dos resultados de linguagem os arquivos que um pacote do sistema instalou (`pkg/fanal/handler/sysfile/filter.go`).
  - O `image-base-go-1-26` não tem entrada no banco de segurança do Wolfi.
  - Por isso, a imagem da rota não reporta nada do Go, em nenhuma versão. No controle com a go1.26.0 empacotada pela receita da rota, o Trivy achou 0 das 69 entradas esperadas. O zero da versão fixada não é evidência.
- **O scan dos executáveis fora de um pacote** (o mesmo Trivy, sobre a árvore extraída) enxerga a `stdlib`: no controle, achou as 48 entradas `stdlib`. Não enxerga:
  - as 21 entradas `toolchain`;
  - os módulos vendorizados, que o buildinfo do toolchain não lista.
- **`vulndb-advisories.py`** enxerga as 69 entradas `stdlib` e `toolchain` do controle. Na 1.26.11, o resultado é 0.
- **Código vendorizado.** O banco oficial registra contra a `stdlib` as falhas do código vendorizado na biblioteca padrão: 19 entradas citam `stdlib` e `golang.org/x/net` com o mesmo CVE.
  - **Exceção: GO-2026-5970 (CVE-2026-56852).** É candidata, e nenhuma fonte a cobre:
    - o `unicode/norm` do x/text v0.32.0 está vendorizado sem mudança em `src/vendor` e `src/cmd/vendor`;
    - o `vendor/golang.org/x/net/idna` chama `NFC.String`, `IsNormalString` e `QuickSpan`;
    - a correção saiu no x/text v0.39.0;
    - não há entrada `stdlib`;
    - o alcance a partir de `net/http` não foi provado nem descartado aqui;
    - o `go-1.26` do Wolfi compila a mesma fonte, então não é regressão da rota.
  - A GO-2026-5024 é só de Windows.
- **Para uma troca (D41 (4)):** o gate único não pode depender do scan de imagem para o Go. Precisa do scan dos executáveis fora do pacote e da avaliação do banco oficial na versão fixada. O scan de imagem do `go-1.26` do Wolfi também é parcial: no controle, achou 29 de 69.

## Limites

- A medição é de uma data: o banco oficial (`modified` 2026-11-11T02:51:11Z) e o banco do Trivy (2026-11-20T01:04Z) mudam.
- Uma troca de versão herda esta avaliação só se os componentes embutidos e as versões deles não mudarem (D41 (2)). O teste falha se a versão do `PINS` e a deste diretório divergirem.
- O controle é de amd64. O inventário e o scan dos executáveis fora do pacote foram feitos nas duas arquiteturas.
- O ambiente de execução do Trivy (um contêiner amd64) e as imagens locais montadas com o melange e o apko fixados pelo workflow não fazem parte do repositório. A evidência está no pacote da entrega, citado no IMPLEMENTATION_REPORT do #217.

## Como conferir

```sh
curl -fsSLO https://vuln.go.dev/vulndb.zip
python3 vulndb-advisories.py vulndb.zip 1.26.11   # applicable_entries 0
python3 vulndb-advisories.py vulndb.zip 1.26.0    # com o banco de 2026-11-11: 69 (stdlib 48, toolchain 21)
```
