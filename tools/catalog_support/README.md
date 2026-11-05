# Suporte do catálogo: schema, estados e validador (KI-18, fatia 1)

Esta ferramenta define o arquivo de suporte do catálogo da V2 e o valida. Cada unidade do catálogo recebe um estado de suporte em quatro canais: suporte upstream, manutenção no canal público do Wolfi, correção disponível e correção instalável nas duas arquiteturas. Cada estado traz evidência datada, e cada registro traz um `review_by` com dono e prazo.

A fatia 1 entrega o schema, os estados, o validador e os testes. A fatia 1b acrescenta a guarda que recusa um `fix_installable` com mais de um repositório autorizado (§5.2). O conteúdo das unidades reais e a política ficam para a fatia 2, depois da DEC-22 e da DEC-23 (§9). Nada aqui bloqueia build, publicação ou promoção.

- Origem: [#31](https://github.com/alric-corp/alric-containers-image-base-v2/issues/31), critérios 1 e 2, pela decisão do owner de 2026-11-03.
- Base de conteúdo: o documento da KI-12 aceito em `f9657480ec73c73a4c55164f34dd8b9218652fef` (`docs/engineering/security/cve-sem-correcao-wolfi-ki-12.md`), em especial o §2.4, o §3.3, o §4, a PR-03, a PR-09 e o §8.
- Só biblioteca padrão. A ferramenta não importa `distroless_factory`, não usa rede e nunca lê o relógio.

Neste texto, "canal" tem os dois sentidos do pedido. Os quatro canais do §2 do #31 são as chaves de `channels`. O repositório de pacotes de onde se lê ou se instala é um `repository`, para que os dois sentidos não se confundam.

## 1. Uso

```text
python -m tools.catalog_support validar <arquivo> --data-referencia AAAA-MM-DD [--json]
```

Roda a partir da raiz do repositório.

| Saída | Quando |
| --- | --- |
| 0 | o arquivo é válido na data de referência |
| 1 | o arquivo é recusado. Cada campo recusado sai numa linha, `<caminho JSON>: <mensagem>`, por exemplo `$.units[0].review_by.due: review_by vencido em 2026-11-01 sem decisão registrada (data de referência 2026-11-10)` |
| 2 | erro de uso: argumento ausente ou inválido, ou arquivo que não se lê |

A `--data-referencia` não tem valor padrão. Com `--json`, a saída é um objeto com `valid`, `reference_date`, `problems` (cada um com `path` e `message`) e `units`. Em `units` vêm, por unidade válida na estrutura, os estados derivados, o estado de cada arquitetura, a situação do `review_by` e as evidências que não contam, com o motivo.

## 2. O arquivo

Um objeto JSON em UTF-8. Todo objeto tem exatamente os campos listados: campo ausente e campo a mais são recusados, com o caminho. Chave repetida em qualquer nível, `NaN` e `Infinity` são recusados.

| Campo | Conteúdo |
| --- | --- |
| `schema` | `catalog_support` |
| `schema_version` | `1` (inteiro) |
| `repositories` | objeto não vazio. Cada chave é o id de um repositório de pacotes, com `url` em https, sem credencial, query ou fragmento |
| `units` | lista não vazia de registros, um por unidade. Unidade repetida é recusada |

### 2.1 Registro de unidade

| Campo | Conteúdo |
| --- | --- |
| `unit` | nome da unidade: minúsculas, dígitos e hífens (`unidade-a`). A conferência contra o catálogo é da fatia 2 |
| `packages` | lista não vazia, sem repetição, dos pacotes da série. São subpacotes da mesma origem e têm uma só versão (§8) |
| `authorized_repositories` | lista não vazia, sem repetição, de ids declarados em `repositories`. Só a evidência desses repositórios conta nos canais de correção (§5.3). Com mais de um, `fix_installable` só é aceito vazio (§5.2) |
| `review_by` | `owner`, dono nominal (texto não vazio), e `due`, prazo (`AAAA-MM-DD`) |
| `review_decision` | `null`, ou a decisão registrada quando o prazo vence: `by`, `recorded_on` (`AAAA-MM-DD`), `reference` (onde a decisão está registrada) e `summary` |
| `channels` | os quatro canais, todos obrigatórios: `upstream_support`, `wolfi_public_channel`, `fix_available` e `fix_installable` |

### 2.2 Canais

| Canal | Campos |
| --- | --- |
| `upstream_support` | `state`, `declared_end` (último dia de suporte declarado pelo upstream, inclusive, ou `null`) e `evidence` |
| `wolfi_public_channel` | `state` e `evidence` |
| `fix_available` | `state`, `version` (versão-alvo do pacote, ou `null`), `references` (identificadores do que a correção corrige, como CVEs ou releases; lista, pode ser vazia) e `evidence` |
| `fix_installable` | `state` da unidade e `architectures`, com exatamente `aarch64` e `x86_64`, cada uma com `state` e `evidence` |

As arquiteturas seguem os nomes do APK; no OCI são `arm64` e `amd64`.

### 2.3 Evidência

Cada evidência é uma leitura com instante.

| Campo | Conteúdo |
| --- | --- |
| `kind` | o tipo de leitura (§4) |
| `source` | o que foi lido: uma URL https sem credencial, query ou fragmento, ou a descrição de um comando (`apk add pacote-a=1.2.4-r0 (ambiente limpo, x86_64)`). Toda URL dentro de um comando segue a mesma regra |
| `read_at` | instante UTC em que a leitura terminou, `AAAA-MM-DDTHH:MM:SSZ` |
| `http_status` | status HTTP da resposta, ou `null` quando não houve resposta HTTP |
| `failure` | `null` numa leitura concluída, ou a falha (§4.1) |
| `sha256` | SHA-256 do que foi lido (página, índice, pacote, log da instalação), em hexadecimal minúsculo; `null` só quando não houve resposta |
| `result` | numa leitura concluída, o resultado (§4); numa leitura com falha, `null` |
| `repository` | nos tipos que leem um repositório de pacotes: o id do repositório |
| `package` | nos mesmos tipos: o pacote, que precisa estar em `packages` |
| `version` | a versão de que a leitura trata (no `upstream_release`, a versão upstream) |

## 3. Canais e estados

Cada canal tem dois estados concluídos e dois comuns. O estado declarado precisa ser o que a evidência sustenta (§5); senão o registro é recusado.

| Canal | Estado | Significado | Evidência que exige |
| --- | --- | --- | --- |
| `upstream_support` | `MANTIDA_PELO_UPSTREAM` | o upstream mantém a série | a leitura concluída mais recente de `upstream_policy` dá `maintained`; com `declared_end`, a data de referência não passou dele |
| `upstream_support` | `ENCERRADA_PELO_UPSTREAM` | o upstream encerrou a série | a leitura concluída mais recente de `upstream_policy` dá `ended`; com `declared_end`, a data de referência já passou dele |
| `wolfi_public_channel` | `MANTIDA_NO_CANAL` | a linha tem receita no canal público do Wolfi | a leitura concluída mais recente de `recipe` dá `present` |
| `wolfi_public_channel` | `RETIRADA_DO_CANAL` | a receita da linha saiu do canal público | a leitura concluída mais recente de `recipe` dá `absent` |
| `fix_available` | `CORRECAO_ANUNCIADA` | alguma fonte anuncia a correção | a leitura concluída mais recente de alguma fonte (§5.1) anuncia: `upstream_release` com `released`, ou `advisory` de repositório autorizado com `announces` |
| `fix_available` | `CORRECAO_NAO_ANUNCIADA` | nenhuma fonte anuncia a correção | toda fonte lida concluiu, e a leitura concluída mais recente de cada uma nega: `not_released` ou `does_not_announce` |
| `fix_installable` | `INSTALAVEL` | a versão-alvo se instala do repositório autorizado | por arquitetura, para cada pacote: `index` com `listed`, `download` com `downloaded` e `install` com `installed`, no repositório autorizado e na versão-alvo. Na unidade: todas as arquiteturas |
| `fix_installable` | `NAO_INSTALAVEL` | a versão-alvo não se instala do repositório autorizado | por arquitetura: uma leitura concluída e negativa de algum passo (`not_listed`, `not_found` ou `not_installed`). Na unidade: alguma arquitetura |
| todos | `LEITURA_INCONCLUSIVA` | uma tentativa que conta falhou, e as leituras concluídas não bastam para um estado concluído | ao menos uma leitura com `failure` que conta, sem leitura concluída que decida (§5.1) |
| todos | `SEM_EVIDENCIA` | nenhuma leitura que conta sustenta um estado, e nenhuma tentativa que conta falhou | nenhuma. É o único estado que não exige evidência; a lista pode ter evidência que não conta ou uma sequência incompleta |

## 4. Tipos de evidência

| Tipo (`kind`) | Canais | Resultado positivo | Resultado negativo | Campos a mais | Decide o canal? |
| --- | --- | --- | --- | --- | --- |
| `upstream_policy` | `upstream_support` | `maintained` | `ended` | — | sim |
| `recipe` | `wolfi_public_channel` | `present` | `absent` | — | sim |
| `notice` | `wolfi_public_channel` | `published` | `not_published` | — | não, complementar |
| `index` | `wolfi_public_channel` | `listed` | `not_listed` | `repository`, `package`, `version` | não no canal público; sim em `fix_installable` |
| `upstream_release` | `fix_available` | `released` | `not_released` | `version` | sim |
| `advisory` | `fix_available` | `announces` | `does_not_announce` | `repository`, `package`, `version` | sim, se o repositório for autorizado |
| `index`, `download`, `install` | `fix_installable` | `listed`, `downloaded`, `installed` | `not_listed`, `not_found`, `not_installed` | `repository`, `package`, `version` | sim, os três juntos |

Um tipo fora da lista do canal é recusado. Um `advisory` dentro de `fix_installable`, por exemplo, nunca sustenta instalação.

### 4.1 Leitura concluída e leitura com falha

Uma leitura concluída tem `result` e `failure` `null`. Uma leitura com falha tem `failure` e `result` `null`, e é inconclusiva: nunca sustenta estado concluído, nem positivo nem negativo.

| `failure` | Caso | `http_status` | `sha256` |
| --- | --- | --- | --- |
| `dns`, `tls`, `timeout` | sem resposta | `null` | `null` |
| `http_429` | limite de requisições | `429` | obrigatório |
| `http_5xx` | erro do servidor | de 500 a 599 | obrigatório |
| `access_denied` | permissão negada: nunca é ausência | `401`, `403` ou `null` | obrigatório |
| `unreadable` | resposta que não se interpreta | 2xx ou `null` | obrigatório |

As cinco primeiras são as falhas temporárias do pedido. `access_denied` e `unreadable` também são inconclusivas, pela lição 7 e pela CL-14, que nunca tratam falta de permissão como ausência.

Numa leitura concluída, o `http_status` é 2xx, ou 404 e 410 só com o resultado negativo. Qualquer outro status (3xx, 401, 403, 429, 5xx) não conclui uma leitura e precisa ser registrado como falha. Um 503 registrado como `not_found` é recusado.

## 5. Regras

### 5.1 Derivação

- **A leitura concluída mais recente decide** cada tipo e, em `fix_available`, cada fonte. As anteriores são histórico. Uma falha posterior não desfaz uma leitura concluída.
- **Fonte**, em `fix_available`: duas leituras são da mesma fonte quando têm o mesmo `kind` e a mesma `source` e, no `advisory`, o mesmo `repository` e o mesmo `package`. A `version` não entra: é o que a fonte diz, e uma fonte que passa a anunciar outra versão se atualiza. Leituras de fontes diferentes nunca são histórico uma da outra. A mesma página lida por outra URL é outra fonte, e a leitura antiga continua contando até sair do registro.
- **Duas leituras concluídas opostas no mesmo instante** mais recente, do mesmo tipo ou, em `fix_available`, da mesma fonte, são recusadas: o estado não se deriva.
- **Correção instalável é uma composição em "e"**, num só repositório autorizado; com mais de um, o canal só é aceito vazio (§5.2). Para cada pacote, os três passos: índice, download e instalação. A ordem das leituras não é conferida; vale a mais recente de cada passo. Para a arquitetura, todos os pacotes. Para a unidade, todas as arquiteturas. Um negativo concluído basta para `NAO_INSTALAVEL`. Sem negativo, `INSTALAVEL` exige todos os positivos; senão, uma falha dá `LEITURA_INCONCLUSIVA`, e a falta de leitura dá `SEM_EVIDENCIA`.
- **Correção anunciada é uma composição em "ou" entre fontes.** Primeiro, a leitura mais recente decide dentro de cada fonte; só então as fontes se compõem. Uma fonte que anuncia basta, e o negativo de outra fonte não a apaga. `CORRECAO_NAO_ANUNCIADA` exige que toda fonte lida tenha concluído e negado; se alguma só tem leituras com falha, o estado é `LEITURA_INCONCLUSIVA`.
- O resultado não depende da ordem das evidências na lista.

### 5.2 As bordas do pedido, com a regra escolhida

| Borda | Regra |
| --- | --- |
| Correção anunciada não é instalável | `fix_available` e `fix_installable` são canais separados. Só `index`, `download` e `install` entram em `fix_installable`, e os três precisam ser positivos. Índice sem download, ou download sem instalação, dá `SEM_EVIDENCIA` |
| Instalável numa arquitetura só | não é instalável para a unidade. As duas arquiteturas são campos obrigatórios. Uma delas em `SEM_EVIDENCIA` deixa a unidade em `SEM_EVIDENCIA`; em `NAO_INSTALAVEL`, a unidade fica `NAO_INSTALAVEL` |
| Repositório não autorizado | a evidência de um repositório declarado mas fora de `authorized_repositories` fica registrada e não conta, em `fix_available` e em `fix_installable`. Ela aparece em `not_counted`. Repositório não declarado é recusado |
| Outra versão | evidência de instalação de uma versão diferente da versão-alvo não conta. Sem versão-alvo (`version` `null`), nada conta em `fix_installable` |
| Falha temporária | é leitura inconclusiva, nunca `NAO_INSTALAVEL` (§4.1) |
| Ausência de evidência | é `SEM_EVIDENCIA`, nunca estado negativo. Estado negativo sem leitura concluída é recusado |
| Canal público | só a receita decide. Um 404 isolado no índice e um aviso de retirada são complementares: nunca sustentam `RETIRADA_DO_CANAL` sozinhos |
| Mais de um repositório autorizado | `fix_installable` só é aceito vazio e em `SEM_EVIDENCIA`, como descrito logo abaixo |

**Mais de um repositório autorizado em `fix_installable` (fatia 1b).**

- **Regra.** Numa unidade com mais de um id em `authorized_repositories`, `fix_installable` só é aceito vazio: nenhuma evidência de repositório autorizado, conte ou não pela versão-alvo, em nenhuma arquitetura, e `SEM_EVIDENCIA` nas duas arquiteturas e na unidade. Qualquer outra coisa recusa o registro uma vez, no caminho do canal (`$.units[<i>].channels.fix_installable`), com um motivo fixo, igual em todo caso: a regra entre repositórios autorizados não está definida. A recusa falha fechada. Nenhum estado se deriva: em `units`, o estado do canal e o de cada arquitetura são `null`, e cada leitura do canal aparece em `not_counted`, com o motivo.
- **Motivo.** Sem regra entre repositórios, a composição em "e" do §5.1 juntava os passos de todos os autorizados. Uma cadeia com o índice e a instalação de um e o download de outro dava `INSTALAVEL`, embora nenhum repositório tivesse a cadeia inteira. O negativo mais recente de um repositório também apagava a cadeia completa de outro. É a limitação L1 da revisão de `c17cf43`. A guarda não escolhe o que esses casos deveriam dar: ela os recusa.
- **O que fica igual.** Com um só repositório autorizado, a validação e a derivação são as de `c17cf43`. A evidência de repositório declarado e não autorizado continua sem contar, em `not_counted`, e não aciona a guarda. `fix_available` com vários repositórios autorizados continua como está: as fontes se compõem em "ou" (§5.1), e fontes que anunciam versões diferentes são recusadas (§5.3).
- **O que a guarda não decide.** A regra entre repositórios autorizados, que pode ser um repositório selecionado, a cadeia completa em cada repositório ou um agregado com significado explícito. Também não decide a DEC-22 nem a DEC-23 (§7). Definida a regra, a guarda dá lugar a ela, com testes próprios.

### 5.3 Versão-alvo

- `version` só existe com `CORRECAO_ANUNCIADA`. Nos outros estados é `null`.
- Se a leitura concluída mais recente de uma fonte de `advisory` de repositório autorizado anuncia a correção, a versão-alvo é a desse anúncio, e `null` é recusado. Se duas fontes anunciam versões diferentes, o registro é recusado: a unidade tem uma só versão-alvo (§8).
- Com só a release upstream, a versão-alvo é a que o mantenedor do registro escolhe conferir, e a evidência de instalação a confere.

### 5.4 Tempo

- **A data de referência é uma entrada.** É um dia UTC, e a ferramenta nunca lê o relógio. O mesmo arquivo e a mesma data dão sempre o mesmo resultado.
- **Leitura posterior.** Uma leitura com `read_at` depois do fim do dia de referência é recusada. Uma leitura às 23:59:59Z do próprio dia é aceita.
- **`review_by`.** Vence quando `due` é anterior à data de referência. No próprio dia do prazo ainda não venceu.
- **Decisão.** Um `review_by` vencido precisa de `review_decision` com `recorded_on` no prazo ou depois dele, e nunca depois da data de referência. Uma decisão anterior ao prazo não cobre o vencimento. Renovar a revisão é mudar o `due`: a decisão antiga deixa de cobrir o novo prazo.
- **`declared_end`.** É o último dia de suporte, inclusive. `MANTIDA_PELO_UPSTREAM` é recusado depois dele, e `ENCERRADA_PELO_UPSTREAM` até ele.
- **Intervalo de uma coleta.** O schema guarda um instante por leitura: o fim. A janela de uma coleta é o intervalo entre a primeira e a última leitura. Uma escrita legítima no repositório entre duas leituras aparece como leituras de resultados diferentes, e vale a mais recente (§5.1).

A CL-08 registra a lição da V1: um `review_by` vencido virou alerta permanente, e nenhuma regra ou teste da V2 falha por causa de uma data. Aqui a falha por prazo vencido só acontece contra a data passada na entrada. Os testes desta fatia usam datas fixas e não falham com a passagem do tempo. O teste com a data do dia, sobre o arquivo real, é da fatia 2, e essa conciliação fica com ela.

### 5.5 Vínculo de ambiente (lição 8)

- Cada leitura de repositório diz de qual repositório é (`repository`), e o id precisa estar declarado.
- Em `index` e `download`, uma `source` https precisa estar sob a `url` do repositório declarado. A comparação é por fronteira de caminho, não por prefixo de texto.
- A arquitetura de uma leitura é a da chave em que ela está.
- O validador não confere a arquitetura dentro da URL. O formato `<repositório>/<arquitetura>/...` foi observado para o Wolfi e para a Chainguard (relatório de 2026-10-28, §3), mas não é contrato de todo repositório.
- O validador não confere se a URL de `advisory` pertence ao repositório: feeds de segurança podem morar em outro host.

## 6. Nomes

Os estados têm nomes próprios desta fatia, em português e sem acento. Não colidem com:

- os vereditos do `REVIEW_RESULT` (`PASS` e `BLOCKED`);
- os valores do modelo da V2 (`PASSED`, `FAILED`, `BLOCKED`, `QUARANTINED` e os demais enums de `src/`);
- os nomes da CL-14;
- os candidatos da D-2 da KI-12: os `FIX_*` do texto 3 e as disposições `LIBERADA`, `LIBERADA_COM_EXCECAO`, `RETIDA` e `RECUSADA`;
- os status da V1.

O teste `test_nomes` confere isso contra os enums de `src/`, lidos pela árvore sintática sem importar o pacote, e contra os nomes entre crases em `docs/`. As chaves estão em inglês, como nos arquivos de `policies/` da V2.

Estes estados são leituras por unidade e por canal. Não são estados por CVE nem disposições.

## 7. Decisões pendentes (lição 1)

O schema não decide nenhuma delas. Para cada uma, diz o que vale em cada alternativa e o que pressupõe.

- **D-2 da KI-12** (estados e disposições de correção por CVE; contrato no incremento 3 da CL-14). Vale em qualquer opção:
  - sem estados, os registros servem só para suporte;
  - com os estados do texto 3, ou com "anunciada não instalável" e "linha retirada", esses estados vivem por CVE na CL-14 e podem citar as evidências daqui;
  - a combinação `CORRECAO_ANUNCIADA` com `NAO_INSTALAVEL` é a leitura da série, não um estado de CVE;
  - os nomes não colidem com nenhum candidato.
- **DEC-22** (linha Node 22). O schema guarda leituras, não escolhe linha. A guarda do §5.2 vale em todas as alternativas, e o que muda é quantos repositórios ficam autorizados.
  - **Migrar para 24 ou 26:** a unidade nova tem registro próprio, e a antiga recebe a decisão no `review_by`. Com um repositório autorizado em cada uma, nada muda.
  - **Build próprio:** o repositório do build é declarado e autorizado, e os canais de correção passam a segui-lo. Se ele for o único autorizado, `fix_installable` o segue como hoje. Se for autorizado ao lado do público, o canal só é aceito vazio até haver regra entre os dois.
  - **Exceção por CVE com prazo:** é da DEC-23. O prazo da exceção não é o `review_by`. A guarda não muda.
  - **Outra distribuição ou canal enterprise:** o repositório é declarado e autorizado. Vale o mesmo que no build próprio: sozinho, é seguido como hoje; ao lado de outro autorizado, `fix_installable` só é aceito vazio.
  - **Pressuposto:** o canal `wolfi_public_channel` acompanha só o canal público do Wolfi, como o §2 pede. Nas alternativas que tiram a unidade do Wolfi público, a manutenção do outro canal não tem canal neste schema. Seria preciso um quinto canal (versão 2 do schema) ou uma regra da fatia 2.
- **DEC-23** (exceções e VEX; semântica do `--ignore-unfixed`). O schema não tem campo de exceção, de VEX nem de gate de CVE. As leituras não dependem de o gate filtrar ou não as CVEs sem correção, e o arquivo é o mesmo em qualquer opção.
- **Duas arquiteturas.** O schema pressupõe as duas da Factory, `aarch64` e `x86_64`. Uma terceira exige mudar `schema.ARCHITECTURES`; as regras de composição já valem para qualquer número de partes (`test_composicao`).

## 8. O que o validador garante e o que não cobre (lição 4)

**Garante, pelo próprio arquivo e pela data de referência:**

- a estrutura exata;
- que cada estado declarado é o que a evidência sustenta;
- as bordas do §5.2;
- que `fix_installable` só deriva estado com um único repositório autorizado. Com mais de um, o registro só passa com o canal vazio. A garantia vem do código, `_Validator.only_empty` em `validate.py`, chamado no lugar da derivação de `fix_installable`, e é conferida por `tests/test_guarda.py`;
- o `review_by` com dono, prazo e decisão no vencimento;
- a coerência de cada leitura entre falha, status, resultado e SHA-256.

**Não cobre:**

- **Se a leitura aconteceu.** O validador confere o registro, não refaz a leitura. O SHA-256 identifica o que foi lido, mas o arquivo lido não está aqui. Conferir exige o arquivo guardado à parte.
- **Se a evidência é atual.** Não há idade máxima de leitura: a atualização é governada pelo `review_by`, e um limite é política (fatia 2).
- **A conferência contra o catálogo:** se toda unidade do catálogo tem registro e se `packages` é o que a definição instala.
- **Pacotes de origens diferentes.** O schema pressupõe uma versão para todos os pacotes da unidade, porque são subpacotes da mesma origem. Uma unidade com pacotes de origens diferentes exigiria uma versão-alvo por pacote.
- **Consumidores.** O consumo pelo verificador (CL-14) e pela saúde (M4-03) fica com os contratos deles.
- **A regra entre repositórios autorizados.** A guarda do §5.2 impede o uso de `fix_installable` com vários repositórios autorizados, mas não define a regra entre eles. Ela também só vale para quem passa o arquivo pelo validador: um consumidor que lê o arquivo sem validá-lo não é coberto.

## 9. Fora desta fatia

- o conteúdo das unidades reais e qualquer arquivo em `policies/**`;
- a DEC-22 e a DEC-23;
- a D-2 da KI-12 e o incremento 3 da CL-14;
- a conferência contra o catálogo;
- a ligação com o provedor de políticas da CL-08, com o verificador e com a saúde;
- o teste com a data do dia sobre o arquivo real;
- incluir estes testes no CI, que hoje roda só `tests/`.

## 10. Testes

```text
python -m unittest discover -s tools/catalog_support/tests -t .
```

- **Fixtures:** todas sintéticas. `tests/fixtures/minimo.json` tem uma unidade; `tests/fixtures/valido.json` tem três, que cobrem um caso instalável, um caso de linha retirada com correção anunciada e não instalável e um caso de leituras inconclusivas e prazo no dia. Toda URL está sob o domínio reservado `exemplo.invalid`, que nunca resolve. Os SHA-256 são de rótulos, não de respostas reais.
- **Datas:** todo teste passa a data de referência; a dos testes é 2026-11-10.
- **Rede:** o pacote de testes instala, ao ser importado, um gancho de auditoria (PEP 578) que levanta erro em conexão, envio e resolução de nome de socket, em `urllib.Request` e em criação de processo. `test_rede` confere o gancho.
- **Regras de código:** `test_rede` também confere, pela árvore sintática, que a ferramenta não chama o relógio, não importa módulo de rede e só importa a biblioteca padrão, sem `distroless_factory`.
