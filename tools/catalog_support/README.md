# Suporte do catálogo: schema, estados e validador (KI-18, fatia 1)

Esta ferramenta define o arquivo de suporte do catálogo da V2 e o valida. Cada unidade do catálogo recebe um estado de suporte em quatro canais: suporte upstream, manutenção no canal público do Wolfi, correção disponível e correção instalável nas duas arquiteturas. Cada estado traz evidência datada, e cada registro traz um `review_by` com dono e prazo.

A fatia 1 entrega o schema, os estados, o validador e os testes. A fatia 1b acrescenta a guarda que recusa um `fix_installable` com mais de um repositório autorizado (§5.2). O conteúdo das unidades reais e a política ficam para a fatia 2, depois da DEC-22 e da DEC-23 (§9). Nada aqui bloqueia build, publicação ou promoção.

O incremento informativo acrescenta `collect_upstream.py`, separado do modo `validar`: recebe capturas fornecidas explicitamente e atualiza somente `upstream_support` (§11). Não faz GET nem lê relógio; mantém a guarda da fatia 1b e usa o mesmo schema fechado e validador.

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

- **Fixtures originais:** sintéticas. `tests/fixtures/minimo.json` tem uma unidade; `tests/fixtures/valido.json` tem três, que cobrem um caso instalável, um caso de linha retirada com correção anunciada e não instalável e um caso de leituras inconclusivas e prazo no dia. Suas URLs estão sob o domínio reservado `exemplo.invalid`, que nunca resolve. Seus SHA-256 são de rótulos, não de respostas reais. O coletor acrescenta os oito corpos públicos pinados em `lifecycle_responses.json`; suas variações e as extrações oficiais usadas em contraprovas são explicitamente sintéticas (§11.5).
- **Datas:** todo teste passa a data de referência. Os testes originais usam 2026-11-10; os do coletor usam a captura de 2026-11-06 e referências explícitas nas bordas temporais.
- **Rede:** o pacote de testes instala, ao ser importado, um gancho de auditoria (PEP 578) que levanta erro em conexão, envio e resolução de nome de socket, em `urllib.Request` e em criação de processo. `test_rede` confere o gancho.
- **Regras de código:** `test_rede` também confere, pela árvore sintática, que a ferramenta não chama o relógio, não importa módulo de rede e só importa a biblioteca padrão, sem `distroless_factory`.

## 11. Coletor informativo de capturas upstream

### 11.1 Uso e saídas

```text
python -m tools.catalog_support.collect_upstream entrada.json --captures leituras.json --data-referencia 2026-11-06 --documento suporte-gerado.json --auxiliar proveniencia.json
```

Executar na raiz do repositório. É um módulo da árvore de fontes, fora do pacote instalado; não existe promessa de comando instalado. O modo `python -m tools.catalog_support validar ...` permanece igual.

`entrada.json` é um documento v1 já válido na referência fornecida, com unidades, pacotes, repositórios, dono, prazo e eventual decisão definidos pelo chamador. O coletor não os preenche nem os corrige. As três outras chaves de `channels`, incluindo a versão-alvo e as referências da correção, são preservadas semanticamente. A formatação JSON de saída pode mudar. O campo `document` só é emitido quando o validador original aceita o resultado e não há captura sem representação. Se faltar contexto obrigatório, houver vencimento não coberto, captura futura ou limitação sem representação, ele é `null`.

A saída padrão é JSON: `valid_document`, `document` e `auxiliary`. O auxiliar contém todas as capturas brutas, metadados, hashes, erros, fatos com precisão, regras aplicadas, validações reais e resultados informativos por unidade. Os canais em `auxiliary.units[].channel` são candidatos informativos quando o documento completo não pode ser emitido; não são anúncio de validade. Ausência de correspondência Java não impede os demais produtos. Nenhum resultado dispara gate, build, cron, publicação ou promoção.

| Código | Significado |
| --- | --- |
| 0 | documento informativo representável e validado; pode conter `SEM_EVIDENCIA` ou `LEITURA_INCONCLUSIVA` |
| 1 | contexto recusado ou captura sem representação; auxiliar explica a tentativa e conserva os dados; nenhum documento válido é anunciado |
| 2 | erro de uso, formato dos arquivos de entrada ou I/O local, sem traceback |

Os arquivos indicados por `--auxiliar` e `--documento` precisam ser novos e distintos. Não há sobrescrita. O auxiliar pode ser escrito no código 1; o documento só é escrito no código 0. Ambos são opcionais, pois a saída padrão já contém o resultado completo. A referência é obrigatória e não há hora/data implícita.

### 11.2 Receita da captura e injeção

`leituras.json` tem exatamente `{"captures": [...]}`. Cada entrada tem exatamente os campos abaixo. É um envelope auxiliar da captura, não extensão do schema de suporte.

| Campo | Valor explícito |
| --- | --- |
| `unit` | unidade do documento de entrada |
| `format` | `endoflife_v1` para resposta do endpoint identificado, ou `official_policy` para corpo oficial com extração fornecida |
| `requested_url`, `final_url` | URL solicitada e final; https sem credencial, query ou fragmento. Sem resposta, `final_url=null` |
| `read_at` | instante real de fim da captura, UTC com segundos, no formato do §2.3; não será reestampado |
| `http_status` | status observado; `null` sem resposta |
| `body_base64` | bytes exatos em base64, inclusive corpo vazio; `null` sem resposta. Preserva inclusive HTML/UTF-8 inválido |
| `body_sha256` | SHA-256 desses bytes, conferido antes da interpretação; `null` sem resposta |
| `transport_error` | `null` com resposta; sem resposta, objeto com `kind` e `type`, identificando a classe observada |
| `official_assertion` | `null` na API secundária; extração explícita descrita no §11.3 para política oficial |

O processo que fez a captura fornece esses fatos. Este módulo não faz requisição, não resolve DNS e não conhece um transporte padrão. Na API Python, `acquire(unit, reader)` chama uma única vez um leitor explicitamente injetado com o endpoint daquela unidade e devolve sua captura, preservando o instante. `collect(document, captures, reference_date)` recebe os mesmos registros e retorna o mesmo envelope da CLI. Injetar um leitor não autoriza execução remota: a aquisição real futura continua fora deste recorte.

Uma amostra reutilizável de `leituras.json`, sem rede, pode ser extraída dos corpos congelados:

```python
import json
from pathlib import Path

fixtures = json.loads(Path("tools/catalog_support/tests/fixtures/lifecycle_responses.json").read_text())
capture = fixtures["public"]["python-3.13"]["capture"]
Path("leituras.json").write_text(json.dumps({"captures": [capture]}))
```

A entrada precisa conter `python3-13`, além de todo o contexto obrigatório que seu responsável efetivamente forneceu. A amostra continua com o `read_at` de 2026-11-06; rodá-la depois não a transforma em nova consulta.

### 11.3 Correspondência e autoridade

| Unidade | Produto/ciclo de endoflife.date | Política oficial identificada pelo spike |
| --- | --- | --- |
| `dotnet10` | `dotnet` / `10` | `https://dotnet.microsoft.com/platform/support/policy/dotnet-core` |
| `go1-25`, `go1-26` | `go` / `1.25`, `1.26` | `https://go.dev/doc/devel/release` |
| `nodejs22`, `nodejs24` | `nodejs` / `22`, `24` | `https://nodejs.org/en/about/previous-releases` |
| `python3-13`, `python3-14` | `python` / `3.13`, `3.14` | `https://devguide.python.org/versions/` |
| `java21`, `java25` | nenhum endpoint secundário mapeado | OpenJDK JDK Updates, linhas 21u e 25u (§12.5) |

O endpoint secundário é `https://endoflife.date/api/v1/products/<produto>/releases/<ciclo>/`. URLs solicitada/final e nome de ciclo da resposta precisam corresponder ao mapeamento. Produto inexistente, ciclo `latest` ou outro ciclo não provam suporte ou EOL. O coletor offline segue sem mapeamento Java. O catálogo registra suporte Java quando houver evidência oficial da linha registrada em `upstream_support`.

endoflife.date é fonte secundária. Uma captura oficial correspondente e concluída prevalece: a conclusão oficial mais recente efetivamente decisiva é a comparação aplicada à secundária nova e histórica. Uma conclusão oficial superada não legitima a secundária posterior conflitante. Leituras secundárias conflitantes ficam no auxiliar, com os corpos fornecidos e a divergência, em vez de criar duas evidências opostas para obter um estado. Evidência secundária anterior contraditória da mesma URL identificada também é conservada integralmente no auxiliar; a história oficial permanece. As demais leituras anteriores são histórico, mantido pelo coletor. Não se altera a regra do validador “leitura concluída mais recente”; empate real entre conclusões oficiais opostas no instante decisivo continua recusado, inclusive diante de secundária posterior.

O documento fechado v1 guarda URL, hash e resultado histórico, mas não guarda corpo capturado nem extração. Esses campos isolados não reconstituem autenticidade/autoridade oficial. O auxiliar explicita esse limite em `history_provenance_limit`, sem inventar prioridade global por domínio: na ausência das capturas oficiais verificáveis, permanece a regra existente de leitura concluída mais recente. Para reapresentar essa proveniência, fornecer a captura original no lote, com os bytes/extração e `read_at` originais, sem reestampá-la. O coletor não inventa bytes históricos ausentes. Quando presentes no lote, as oficiais são normalizadas e verificadas pelo mesmo mecanismo, e a decisão/índices/instante aplicáveis ficam em `official_decisive` no auxiliar.

Para `official_policy`, não há parser HTML geral nem prova de autenticidade por um rótulo. O chamador fornece o corpo original e `official_assertion` com exatamente `product`, `cycle`, `isEol` (booleano), `eolFrom` (data com precisão preservada ou `null`), `end_semantics` e `basis`. `basis` deve ser uma passagem literal do corpo UTF-8, incluindo o ciclo. As URLs precisam coincidir com a política identificada acima e a extração precisa nomear o mesmo produto/ciclo. O auxiliar declara que a extração veio do chamador e não foi autenticada independentemente. A qualidade e veracidade dessa captura/extração continuam fatos a conferir; o coletor não fabrica coleta oficial nem aceita uma URL arbitrária como oficial.

`end_semantics` é `unspecified_transition`, ou `last_supported_day` somente quando a extração explicita um último dia de suporte exato presente na passagem. Não há opção para subtrair um dia de `eolFrom` nem para escolher fornecedor Java. Uma data de transição da API, ainda que exata, nunca vira automaticamente último dia de suporte.

### 11.4 Precisão, tempo e falhas

O resultado usa o booleano explícito `isEol`, separado no auxiliar da data e da inferência local. `isMaintained`, `latest`, LTS e versão de release não decidem correção de CVE, pacote Wolfi, instalação ou saúde. Campos obrigatórios ausentes/null fora do tipo, chaves inesperadas, JSON com duplicação, NaN, UTF-8 inválido ou contradição da fonte dão leitura inconclusiva quando representáveis.

`eolFrom` conserva o valor bruto e precisão `day`, `month`, `year` ou `unknown`. Os limites de um mês/ano são cálculos locais de incerteza, nunca dias declarados pelo upstream. Sem semântica inclusiva comprovada, `declared_end=null`. Na data/intervalo de transição ambígua, ou quando uma captura congelada não demonstra o estado para a referência pedida, não se fabrica conclusão: a limitação fica no auxiliar e não se anuncia documento válido. Go sem data pode ser mantido ou encerrado pelo seu booleano explícito, sem inventar fim de suporte.

`generated_at`, `last_modified` e `read_at` são fatos separados. Geração posterior à consulta, modificação posterior à geração e contradição entre o estado explícito e a data da fonte são recusadas. Reuso conserva `read_at` e é identificado como histórico quando anterior à referência. Não se inventa TTL, dono, prazo, decisão ou nova elegibilidade; vencimento e leitura futura continuam sujeitos às recusas da base. Não se anuncia dado vencido como corrente.

Instantes cujo offset faz a conversão para UTC sair do intervalo representável, nos limites inferior ou superior de `generated_at`/`last_modified`, recebem diagnóstico controlado com o campo e a causa temporal. Uma resposta 2xx assim inutilizável conserva status, hash, corpo e metadados no auxiliar e usa `unreadable`, sem conclusão nova ou traceback. Esse tratamento é restrito à conversão temporal; não captura indiscriminadamente erros internos de programação. Uma conclusão histórica válida não é apagada por essa nova leitura com falha.

DNS, TLS e timeout só viram os nomes homônimos com status/hash nulos e sem resposta. 401/403, 429 e 5xx conservam o status e hash do corpo e produzem `access_denied`, `http_429` e `http_5xx`. Corpo 2xx ilegível produz `unreadable`. 404/410 HTML, conexão sem classe compatível e outros status não são renomeados para caber no schema: a tentativa fica no auxiliar com diagnóstico e sem evidência válida. Uma falha posterior não apaga uma leitura concluída anterior; eventual estado mantido vem dessa evidência histórica, nunca da falha.

### 11.5 Fontes e testes do incremento

As correspondências e oito corpos públicos foram fornecidos pelo spike exploratório de **Claude Code**, não por nova coleta de Codex. A fixture copia os literais de `test_prototipo.py` sem importar o protótipo, com SHA por corpo e instante conferido em `FONTES.md`. O protótipo não é dependência; suas funções `fetch`/relógio e sua escolha de regra de fim não foram incorporadas.

Pins SHA-256 dos insumos preservados no pacote de evidências:

- `prototipo.py`: `7688caf2fc59d24e41494b56e40657ff2e848e489d97a1f211163b997e3b88ec`;
- `test_prototipo.py`: `f557eb99aaf33036d62fb92fa24adec8ae46d5572b80d54a43cfe1019e20c9d4`;
- `FONTES.md`: `208a7fd85e658e97d566b5dc8c8f89f2f4904d5838ef9c16e058a551fcce4581`;
- `PROPOSTA_INTEGRACAO.md`: `ddf25994b2776e1ce3731456dfd6cfcba4d45551fdc906b350802f24ff196993`.

Os 29 testes relatados pelo spike são históricos, não resultados deste incremento. `test_collect_upstream.py` verifica os corpos pinados, produtos independentes e Java, origem oficial/secundária com os dois brutos, precisão e transição, falhas HTTP/sem resposta/conteúdo, validade/tempo, canais preservados e CLI positiva/negativa com o validador real. Variações de resposta e extrações oficiais são sintéticas e identificadas como tal. A lista exata de módulos de `test_rede` inclui o coletor; todas as proibições de rede, processo, relógio e dependências continuam iguais.

## 12. Fatia 2: a política real das unidades

Origem: [#31](https://github.com/alric-corp/alric-containers-image-base-v2/issues/31), OWNER_DECISION 02 e a admissão de 2026-12-07. O esquema (`schema.py`), o validador e o coletor `upstream_support` ficam como estão: nenhum contrato muda.

### 12.1 O arquivo

`tools/catalog_support/politica-unidades.json` é um documento v1 com as 12 unidades do catálogo (`src/distroless_factory/catalog/units.py`), na ordem canônica. `test_politica_real` confere que os nomes são exatamente os do catálogo, lidos pela árvore sintática.

```text
python -m tools.catalog_support validar tools/catalog_support/politica-unidades.json --data-referencia 2026-12-07
```

A política distingue, por unidade e por leitura datada, quatro coisas que não se confundem: o suporte oficial do upstream (`upstream_support`), a manutenção da linha no canal público do Wolfi (`wolfi_public_channel`), a correção anunciada (`fix_available`) e a correção instalável por arquitetura (`fix_installable`). Cada estado conclusivo cita a leitura que o sustenta, com URL, instante UTC do fim da leitura, status HTTP e SHA-256 dos bytes lidos. Todas as leituras são de 2026-12-07. O único repositório autorizado é o canal público do Wolfi, então a guarda da fatia 1b (§5.2) não se aplica.

### 12.2 O que o arquivo diz

| Unidade | Suporte upstream | Canal público do Wolfi |
| --- | --- | --- |
| `dotnet10` | `MANTIDA_PELO_UPSTREAM` | `SEM_EVIDENCIA` (rota A, sem linha no canal) |
| `go1-25` | `ENCERRADA_PELO_UPSTREAM` | `RETIRADA_DO_CANAL` |
| `go1-26`, `go1-27` | `MANTIDA_PELO_UPSTREAM` | `MANTIDA_NO_CANAL` |
| `java21`, `java25` | `SEM_EVIDENCIA` | `MANTIDA_NO_CANAL` |
| `nodejs22` | `MANTIDA_PELO_UPSTREAM` | `RETIRADA_DO_CANAL` |
| `nodejs24` | `MANTIDA_PELO_UPSTREAM` | `RETIRADA_DO_CANAL` |
| `nodejs26` | `MANTIDA_PELO_UPSTREAM` | `MANTIDA_NO_CANAL` |
| `python3-13`, `python3-14`, `python3-15` | `MANTIDA_PELO_UPSTREAM` | `MANTIDA_NO_CANAL` |

Todas as 12 unidades têm `fix_available` e `fix_installable` em `SEM_EVIDENCIA`, nas duas arquiteturas. A correção é por evento (uma CVE, uma versão-alvo): sem versão-alvo nada conta em `fix_installable` (§5.2), e a política não inventa um anúncio nem uma instalação. Quem produzir a leitura de um evento acrescenta a evidência e muda o estado, e o validador confere.

Fontes lidas: a página oficial de lançamentos do Go, a agenda oficial do Node.js (`nodejs/Release`), o guia de versões do Python, a política de suporte do .NET e a presença do arquivo de receita `<origem>.yaml` na árvore principal de `wolfi-dev/os`.

### 12.3 Limites declarados (lição 4)

- **`declared_end` é sempre `null`.** As páginas dão datas de fim com precisão de mês ou sem a semântica de "último dia inclusivo". Sem semântica comprovada, o arquivo não declara um fim.
- **Receita ausente é só o canal público do Wolfi.** `nodejs22` usa o pacote próprio `image-base-nodejs-22` (rota A), e `RETIRADA_DO_CANAL` descreve a linha `nodejs-22` do Wolfi, não esse pacote. O mesmo vale para `nodejs24`, cuja receita saiu do `os` para o canal enterprise em 2026-11-24, e para `go1-25`. O esquema não tem um canal para o repositório da rota A (§7, pressuposto da DEC-22). `dotnet10` não tem linha no canal, e o arquivo não a chama de retirada.
- **`packages` só traz a origem de uma versão (§8).** `dotnet10` lista `factory-aspnet-10`, sem o pacote do SDK, que tem outra versão. As unidades Go, Node e Python listam a origem da linha, sem `npm` nem `pip`, que são outras origens.
- **Java no retrato de 07/12.** O arquivo conserva `SEM_EVIDENCIA` no eixo upstream de `java21` e `java25` até o registro da evidência oficial por linha. A autoridade e a leitura posterior estão na §12.5.
- **O SHA-256 identifica o que foi lido, mas os bytes não estão aqui (§8).** O pacote de evidências da coleta os guarda à parte. Nenhum teste refaz a leitura.
- **`review_by`.** Dono `Owner` e prazo 2027-01-06 (30 dias após a leitura) são o valor inicial desta fatia, não uma decisão de cadência. O prazo de uma exceção de CVE não é este prazo (§7).
- **Sem idade máxima de evidência (§8).** A atualização é governada pelo `review_by`.
- **O arquivo não carrega exceção, VEX nem escolha de rota.** A DEC-23 vive em `policies/scan-exceptions/` (D23) e a saída de `go1-25` e `nodejs22` é da D32. A `go1-25` tem retirada declarada pela P2.1 da OD-R140 (#36/7594327722; F1 da #31): ela vive em `policies/promotion/DEV.json` (a unidade fora da política) e no avaliador do relógio, não neste arquivo, e `ENCERRADA_PELO_UPSTREAM` continua sendo só a leitura do upstream. Nada aqui retira runtime nem muda a política de vulnerabilidades.

### 12.4 Testes da fatia 2

`tests/test_politica_real.py`. Toda data de referência é passada explicitamente; o teste do arquivo real não lê o relógio (a lição da CL-08). A data efetiva é 2026-12-07, o prazo vence depois de 2027-01-06, e a contraprova roda em 2027-01-07.

- `review_by` vencido: recusado em 2027-01-07 nas 12 unidades, aceito no próprio dia do prazo, coberto por decisão registrada no prazo ou depois, não coberto por decisão anterior, e descoberto de novo quando o prazo é renovado.
- Estado sem evidência: esvaziar a evidência de cada canal com leitura é recusado nas 21 leituras do arquivo; declarar estado sem leitura em Java e em `dotnet10` é recusado; correção anunciada ou instalável sem leitura é recusada.
- Evidência ausente ou vencida: leitura depois do dia de referência é recusada (referência 2026-12-06), leitura no próprio dia é aceita, leitura com falha não sustenta estado conclusivo, e um 503 registrado como ausência é recusado.
- Contraprovas: inverter o estado de `go1-25`, `go1-26`, `nodejs22`, `nodejs24` e `nodejs26` é recusado.

Mutantes do arquivo (um por vez, nas duas versões do Python): 16 de 17 mortos. Sobrevive a troca do último dígito hexadecimal de um SHA-256, porque os bytes lidos não estão no repositório.

### 12.5 Política de suporte Java (P2.6)

A OD-R143 §5.4 escolhe o [OpenJDK JDK Updates](https://openjdk.org/projects/jdk-updates/) como autoridade para a manutenção dos fontes das linhas 21 e 25. Na consulta de 11/12/2026, o projeto listava as duas linhas como ativas.

| Unidade | Linha oficial | GA indicada como mais recente | Próxima GA prevista na consulta |
| --- | --- | --- | --- |
| `java21` | [JDK 21 Updates](https://wiki.openjdk.org/display/JDKUpdates/JDK+21u) | [21.0.13.1](https://github.com/openjdk/jdk21u/tree/jdk-21.0.13.1-ga), 17/11/2026 | 21.0.14, 19/01/2027 |
| `java25` | [JDK 25 Updates](https://wiki.openjdk.org/display/JDKUpdates/JDK+25u) | [25.0.5.1](https://github.com/openjdk/jdk25u/tree/jdk-25.0.5.1-ga), 17/11/2026 | 25.0.6, 19/01/2027 |

As datas futuras são previsões de lançamento. As fontes consultadas deixam em aberto o último dia inclusivo de suporte dessas linhas. `declared_end` fica `null`. O [calendário do Eclipse Temurin](https://adoptium.net/support/) se aplica aos binários do Adoptium na alternativa da D21. A fonte das receitas públicas de `java21` e `java25` é documentada pelo Wolfi. Os commits esperados das duas receitas conferiram com as tags GA do OpenJDK. [Receita 21](https://github.com/wolfi-dev/os/blob/d796d4557108edf0a55477bb6b4485ca6d24dd07/openjdk-21.yaml) · [Receita 25](https://github.com/wolfi-dev/os/blob/d796d4557108edf0a55477bb6b4485ca6d24dd07/openjdk-25.yaml)

| Eixo | Evidência exigida |
| --- | --- |
| Suporte upstream | Leitura oficial datada da linha correspondente, com URL, status e SHA-256 do corpo. Registrar a conclusão por unidade em `upstream_support`. Uma data de fim requer o último dia inclusivo declarado por essa autoridade. |
| Manutenção do canal público | Evidência do Wolfi para a receita da linha que fornece `openjdk-21` e `openjdk-21-jre`, ou `openjdk-25` e `openjdk-25-jre`. A presença da receita sustenta o eixo do canal. A publicação de um APK depende do índice correspondente. |
| Correção disponível | Vincular a CVE à versão-alvo por release upstream publicada com a correção ou advisory autorizado que a anuncia, conforme §5. Uma aprovação de backport ou data prevista mantém a correção em acompanhamento até surgir uma dessas evidências. |
| Correção instalável | No único repositório autorizado, comprovar índice, download e instalação de todos os pacotes da versão-alvo em `x86_64` e `aarch64`, conforme §5.2. |
| Compatibilidade da unidade | Validar as definições e os testes de paridade e smoke aplicáveis ao runtime e à variante DEV nas duas arquiteturas. Registrar unidade, versão e origem efetivamente usadas. |
| Cobertura efetiva | Vincular a evidência da correção ao componente e à versão que aparecem no SBOM ou na inspeção da imagem resultante, por arquitetura e digest. Aplicar os gates de vulnerabilidades e de cobertura vigentes. |

Cada conclusão usa a evidência de seu eixo. O retrato em `politica-unidades.json` conserva `SEM_EVIDENCIA` para suporte upstream Java até que a captura oficial qualificada seja registrada. Os controles de publicação e promoção seguem seus próprios atos de autorização.
