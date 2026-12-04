# Prova de fonte D41 por cópia: zlib e os achados VulnCheck (nodejs22 e nodejs24)

| Campo | Valor |
| --- | --- |
| Item | #217, recorte Node, fatia (c3) da D41. Reserva 7301490151; INICIO 7301625310 |
| Ferramenta | `pipeline/scripts/d41_source_proof.py`; testes em `build_tests/test_d41_source_proof.py` |
| Saída | **Proposta por advisory e por cópia, nunca o `assessment.json`** (`approval` `none`) |
| Base de regras | `evidencia-d41-d46-automatica.md` §1.3, classe C: o trecho anterior ou o posterior à correção, no arquivo compilado, por cópia |
| Fora desta fatia | A ligação com o `d41_closure.py` (#331), depois do merge dele. O V8 continua `INCONCLUSIVE`, sem catálogo de correções por versão do Chromium |

A fatia (c1) deixou dois tipos de componente pendentes:
- o `zlib` (classe C), `INCONCLUSIVE`;
- três componentes `AFFECTED` só por regra de versão da CNA VulnCheck: `icu` CVE-2026-137326, `nghttp2` CVE-2026-58055 e `sqlite` CVE-2026-119586.

Esta ferramenta decide esses advisories pelos bytes da fonte oficial de cada release aprovada, cópia por cópia.

**Só uma prova por bytes tira um advisory da conta:**
- sem ela, um `AFFECTED` da (c1) continua `AFFECTED`;
- um registro que só tem texto não é interpretado.

## 1. O que decide

**A prova de cada advisory, nesta ordem:**
1. **O commit de correção citado pelo registro CVE 5** (`github.com/<repo>/commit/<sha>` ou `chromium.googlesource.com/chromium/src/+/<sha>`): cada hunk de cada arquivo C que ele muda, o lado anterior ou o posterior à correção, na cópia.
2. **Sem commit, o código que o registro cita** numa tag ou commit (`github.com/<repo>/blob/<ref>/<caminho>#L<a>-L<b>`).
3. **Sem nenhum dos dois, só para o zlib:** o reconhecimento já aprovado do `d46_non_regression.py` (a guarda de `crc32_combine_gen64` da CVE-2026-27171).
4. **No resto, `UNDETERMINED`.**

**Tags citadas.** A resposta da referência tem de ser a de `refs/tags/<ref>`. Numa tag anotada, a primeira resposta anuncia um objeto com SHA Git válido (40 hex), e a segunda tem de ser esse mesmo objeto, com o mesmo nome de tag. Isso vale na captura e no recorte. Faltando qualquer vínculo, o código citado fica sem prova. A prova vale para o commit resolvido na captura, não para o nome da tag: uma tag movida muda o recorte, e o `verificar` mostra a diferença.

Só valem referências aos repositórios do componente: `madler/zlib` e o `third_party/zlib` do Chromium, `nghttp2/nghttp2`, `sqlite/sqlite` e `unicode-org/icu`.

**Estado por cópia:**

| Estado | Quando |
| --- | --- |
| `FIXED` | Todo hunk que muda código tem o lado posterior onde ele pode rodar (fora de condicional do pré-processador, sem salto antes, fora de `if (0)`) e não tem o anterior. É a regra de patch do D46 |
| `UNFIXED` | Os hunks têm só o lado anterior à correção |
| `PRESENT` | O código citado está no arquivo compilado |
| `ABSENT` | A lista de build da cópia é lida por inteiro antes, mesmo quando o arquivo não está na cópia. Ela não nomeia nenhum arquivo afetado, e, num amálgama selecionado por ela, nenhum arquivo afetado está na lista de arquivos concatenados (`Begin file`). Dão `UNDETERMINED`:
- lista ilegível;
- entrada não expandida, inclusive `<!@(...)` e `>!@(...)`, que a leitura do D46 não marca;
- elemento que não é um nome numa lista `sources`;
- **qualquer** fonte listada que falte na cópia, não só o arquivo citado, inclusive as do `target_defaults`, que o gyp junta a cada alvo, esteja ele na raiz ou num ramo de uma condição do projeto;
- arquivo gyp que inclui outros (`includes`), ou `target_defaults` com dependências;
- no zlib, `NOT_COMPILED` do D46 de um gyp com `includes` ou com fontes no `target_defaults`, que o leitor do D46 deste checkout não lê;
- lista que não seleciona o amálgama;
- amálgama sem lista de arquivos.

 As listas de variáveis do próprio arquivo (`<@(sqlite_sources)`, `<@(nghttp2_sources)`) são expandidas. Num amálgama, o código da correção ou o citado também não pode aparecer sob outro nome |
| `UNDETERMINED` | Os dois lados, nenhum, lista de build ilegível ou com entrada não expandida, fonte faltando |

**O que é compilado, por componente:**
- **`zlib`:** a leitura de gyp e GN do D46, nas duas cópias (`deps/zlib` e `deps/v8/third_party/zlib`). A cópia ligada tem de ser a que o `process.versions.zlib` do binário aprovado nomeia.
- **`nghttp2`:** o alvo `nghttp2` do `deps/nghttp2/nghttp2.gyp`.
- **`sqlite`:** o alvo `sqlite` do `deps/sqlite/sqlite.gyp`, que seleciona o amálgama `deps/sqlite/sqlite3.c`, e os marcadores `Begin file` dele.
- **`icu`:** nenhuma lista de build é lida. Todo arquivo C presente conta como compilado, e a ferramenta nunca afirma ausência, nem de arquivo que falta na cópia.

**Advisory e componente:**
- O advisory é `AFFECTED` com qualquer cópia `UNFIXED` ou `PRESENT`; `NOT_AFFECTED` só com toda cópia `FIXED` ou `ABSENT`; `UNDETERMINED` no resto. Registro `REJECTED` é `EXCLUDED`.
- **O `zlib` sai por componente,** sobre o conjunto derivado do pacote:
  - `AFFECTED` com qualquer advisory afetado;
  - `COMPLETE` só com todos `NOT_AFFECTED`;
  - `INCONCLUSIVE` no resto.
- **Para `icu`, `nghttp2` e `sqlite` sai a decisão do achado.** O estado do componente vem da composição com a (c1), na ligação.

## 2. Procedimento

| Modo | Rede | O que faz |
| --- | --- | --- |
| `capturar OUT [--local RÓTULO=CAMINHO] [--cvelist-tag TAG]` | só GET, sem token | Com o coletor do #215, traz o `node-v<versão>.tar.xz` oficial de cada unidade e o pacote do `cvelistV5` da mesma release que a (c1) lê: a mais nova, ou a de `--cvelist-tag` (o produtor da captura única passa a tag da (c1)). Vêm junto a resposta da release, a referência da tag e o asset (#217/7376027022). O pacote é lido por streaming, com cada salto conferido. Depois, para os advisories em escopo, traz cada patch por commit e cada arquivo citado, no commit em que a tag é resolvida. `--local` registra uma cópia lida antes, só para as fontes do Node e para o pacote, cujo SHA-256 é conhecido antes da leitura |
| `recortar CAPTURA OUT` | não | Confere a captura. Cada fonte do Node é conferida contra o `SHASUMS256.txt` aprovado no checkout; o pacote, pela regra da (c1) (`package_problems`): um único asset na resposta da release, a URL baixada, o tamanho e o SHA-256 publicado iguais aos bytes, e a tag resolvida num commit. Uma captura anterior, do pacote fixado na constante `CVELIST`, continua conferida contra o digest, o tamanho e a tag fixados; o resto, contra o `coleta.json`. Deriva do pacote os advisories em escopo e recorta os registros, os patches e os arquivos citados. De cada fonte do Node recorta os arquivos que a decisão lê e o inventário de cada cópia (`LISTA.json`). Escreve `ORIGENS.json` e `MANIFEST` |
| `verificar FONTES CAPTURA` | não | Deriva o recorte de novo e compara arquivo a arquivo e o inventário |
| `decidir FONTES [--json]` | não | Gera a proposta |

**O conjunto do zlib** é todo registro do pacote cuja CNA cumpre uma destas condições:
- nomeia o produto `zlib` com fornecedor `zlib`, `zlib software`, `madler` ou `Mark Adler` (ou o repositório `madler/zlib`);
- não nomeia produto (`n/a`, como os registros antigos da MITRE) e cita `github.com/madler/zlib`.

Forks e bindings com outro fornecedor ou produto são outro produto: o zlib da Cloudflare, o `zlib` do Ruby e o `Compress::Raw::Zlib`.

## 3. Resultado com as fontes de 01/12/2026

**Fontes:**
- **Pacote `cvelistV5`:** tag `cve_2026-11-30_2300Z`, commit `6233d6226bc7e051298206d245205cc95c7a5148`, 676.424.176 bytes, SHA-256 `417a76d5…`. São 433.570 registros, dos quais 10 de zlib.
- **Fontes do Node:**
  - `node-v22.23.5.tar.xz`, SHA-256 `6cce7c58…`;
  - `node-v24.22.3.tar.xz`, SHA-256 `48ca3aa8…`.

  As duas são iguais ao `SHASUMS256.txt` aprovado.
- **Patches por commit:** oito do `madler/zlib` (`6a043145`, `9aaec95e`, `e54e1299`, `d1d57749`, `5c44459c`, `eff308af`, `1eb7682f`, `df84af25`), dois do Chromium (`de29dd6c`, `d709fb23`) e um do `nghttp2` (`ab28105c`).
- **Arquivos citados**, com as tags resolvidas em commits:
  - `release-79.1` do ICU (`ddc6b669…`);
  - `version-3.54.1` do SQLite (`57520227…`);
  - `v1.3.2` do zlib (tag anotada, desreferenciada).

| Advisory | Componente | nodejs22 (22.23.5) | nodejs24 (24.22.3) |
| --- | --- | --- | --- |
| CVE-2026-27171 | zlib | **`AFFECTED`**: as duas cópias sem a guarda | **`AFFECTED`**: `deps/zlib` com a guarda, a cópia do V8 sem ela |
| CVE-2026-85091 | zlib | `UNDETERMINED`: nenhum lado do hunk nas cópias | **`AFFECTED`**: `deps/zlib` com o lado anterior do `df84af25` |
| CVE-2016-9840, 9841, 9842, 9843; CVE-2018-25032; CVE-2022-37434 | zlib | `UNDETERMINED` | `UNDETERMINED` |
| CVE-2023-45853 (minizip) | zlib | `UNDETERMINED`: ausente em `deps/zlib`; na cópia do V8, o `v8.gyp` tem entrada não expandida | idem |
| CVE-2026-22184 (untgz) | zlib | `UNDETERMINED`: só texto | idem |
| **`zlib`** | componente | **`AFFECTED`** | **`AFFECTED`** |
| CVE-2026-137326 | icu | `AFFECTED`: o código citado (`ucnv_ct.cpp` L305–319) está em `deps/icu-small` | idem |
| CVE-2026-58055 | nghttp2 | **`NOT_AFFECTED`**: os 7 arquivos do `ab28105c` são `src/shrpx_*` (o proxy `nghttpx`), e a cópia só tem `lib/` | idem |
| CVE-2026-119586 | sqlite | **`NOT_AFFECTED`**: `ext/recover/sqlite3recover.c` e `src/shell.c.in` não estão na cópia nem entre os 139 arquivos do amálgama, e o código citado não aparece nele | idem |

### 3.1 Leitura

- **`zlib` passa de `INCONCLUSIVE` a `AFFECTED` nas duas unidades.** Bate com a D46 aprovada:
  - a CVE-2026-27171 é regressão nas duas cópias da 22 e na cópia do V8 da 24;
  - a CVE-2026-85091 está na `deps/zlib` da 24 e fica sem prova na 22.
- **Os advisories antigos ficam `UNDETERMINED` pela regra conservadora do D46.** O lado posterior de alguns hunks está dentro de condicional do pré-processador (por exemplo, `#ifdef GUNZIP`), e o Chromium mudou o contexto de outros. Eles não mudam o estado.
- **`nghttp2` CVE-2026-58055 sai da conta,** como a D46 já lia (`evidencia-d46-nodejs22.md` §2): o defeito é do `nghttpx`.
- **`sqlite` CVE-2026-119586 sai da conta:** o Node embute o amálgama da biblioteca, sem o shell e sem o `.recover`.
- **`icu` CVE-2026-137326 continua `AFFECTED`.**
  - Os dois PRs de correção (#4297 e #4376 do ICU) não foram integrados.
  - O código citado está na cópia.
  - Observação lida e não provada pela ferramenta: o `configure.py` do Node compila todo `source/common`, e o `icu-generic.gyp` não define `UCONFIG_NO_LEGACY_CONVERSION`.

**Composição com a (c1)** (leitura, a ligação mecânica vem depois do merge do #331):
- o `nghttp2` passa a `INCONCLUSIVE`, pela CVE-2016-1544 sem decisão (CNA certcc);
- o `sqlite` passa a `INCONCLUSIVE`, por 58 registros sem decisão;
- o `icu` segue `AFFECTED`.

**As duas unidades seguem `REJECT`,** pelo `openssl` 3.5.9, pelo `simdutf`, pelo `icu` e agora pelo `zlib`.

## 4. Limites

- **A saída é proposta, nunca o `assessment.json`.**
- **Cada proposta vale para as fontes que cita:** o pacote (tag, commit e SHA-256), as duas fontes do Node, os commits e o `MANIFEST`. Desde #217/7376027022, o pacote é o da release que a (c1) lê, e a composição exige o mesmo nos dois lados. A constante `CVELIST` só serve às capturas anteriores, do pacote fixado.
- **O texto dos registros não é lido.** Sem commit e sem código citado, o advisory fica `UNDETERMINED`.
- **A regra de hunk é a do D46,** conservadora: só leva a `FIXED` quando o lado posterior está fora de condicional.
- **O pré-processador não é avaliado.**
- **No `icu`, a ferramenta nunca afirma ausência de arquivo presente.**
- **Sem `.github/**`, AWS ou mecânico.** Nenhum arquivo do #326 nem do #331.

## 5. Como reproduzir

```sh
python3 -I -B pipeline/scripts/d41_source_proof.py capturar /caminho/captura   # com rede
python3 -I -B pipeline/scripts/d41_source_proof.py recortar /caminho/captura /caminho/fontes
python3 -I -B pipeline/scripts/d41_source_proof.py verificar /caminho/fontes /caminho/captura
python3 -I -B pipeline/scripts/d41_source_proof.py decidir /caminho/fontes --json
```

Para não baixar de novo as fontes do Node e o pacote, use `--local node-<versão>=<arquivo>` e `--local cvelist-bulk=<arquivo>`. Cada cópia só é aceita com o SHA-256 conhecido antes da leitura: o de cada fonte do Node no `SHASUMS256.txt`, e o do pacote, com o tamanho, na resposta da release capturada. Assim o produtor da captura única entrega à (c3) o pacote que a (c1) baixou, sem baixar de novo.

## 6. Uma candidata (fatia c4)

Sem parâmetros, a prova é da release aprovada do checkout, como antes: `06ab1e7a…` nas fontes de 01/12. Com `--repo REPO --version V --medicao M` em `capturar`, `recortar` e `verificar`, os três juntos e de uma só unidade, a prova é da candidata (`d41_source_proof.candidate_release`):

- **O inventário** é o da medição, ligado ao `PINS` de `REPO/v<V>`, como na (c1) (`fechamento-d41-node.md` §5).
- **A proposta** traz, por unidade, o `candidate` do recorte (`pins_sha256` e `medicao_sha256`). A composição com a (c1) só a aceita quando é igual ao `candidate` do fechamento. Sem candidata, a proposta não ganha essa chave e os bytes são os de antes.
- **A fonte do Node** (`node-v<V>.tar.xz`) é a do `SHASUMS256.txt` de `REPO/v<V>`. Ela só vale depois que a assinatura destacada (`SHASUMS256.txt.sig`) é verificada pelo verificador do produtor (`crypto.verify_manifest_signature`), com as chaves fixadas no commit de confiança do checkout (`resolver.load_trust_policy` sobre o `HEAD` do `TRUST_ROOT`), nunca com chaves da árvore avaliada.
- **Sem GnuPG** (`gpg` e `gpgv`), a verificação não roda e a prova é recusada (`SIGNATURE_VERIFIER_UNAVAILABLE`). Nunca é aceita sem assinatura. Com uma assinatura que não confere, a recusa é `INVALID_SIGNATURE`.
- **O teste com o verificador real** (`CandidateSignatureTests`) roda na CI. A release assinada do checkout, dada como candidata, é verificada com as chaves fixadas. Um byte trocado no manifesto é recusado.
