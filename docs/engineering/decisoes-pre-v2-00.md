# Revisão do plano V2 e decisões antes da V2-00

| Informação | Valor |
| --- | --- |
| Data | 2026-10-18 |
| Objeto | Plano do Codex "Factory Distroless V2 nova" (etapas V2-00 a V2-04) após a decisão do owner de reconstruir em `alric-corp/alric-containers-image-base-v2` |
| Insumo | [`inventario-contratos-v1.md`](inventario-contratos-v1.md) |
| Estado do repo V2 | `main` em `7d1a379` ("Initial commit"), só `README.md` |

## 1. O que está certo no plano

- **Produto inteiro, por capacidade.** Catálogo, composição, certificação, lifecycle, governança, operações e analytics reconhecíveis na estrutura. Corrige a lacuna do desenho anterior.
- **Decisão separada de execução; contratos que expõem limites.** `commit()` não cria transação S3+ECR; atomicidade lógica do par, holds, read-back, recibo terminal único, falhas compartilhadas × locais, sem downgrade permissivo, paralelismo físico como evolução separada. Tudo coerente com o ADR-0011.
- **Classificação explícita** (preservado / compatível / alterado / descontinuado) em vez de equivalência absoluta. É o critério certo para uma reconstrução.
- **Transportar cenários, não mocks.** Os 50 cenários de lifecycle, os 20 do anexo A.2 e o G01 são o ativo; a forma dos testes não.
- **Repositórios separados** (produto, executor, troubleshooting). Sem monorepo.
- **`src/` e empacotamento próprio desde o início.** Numa base nova o custo é assumido conscientemente; a objeção anterior era sobre mover a V1.

## 2. O que falta ou está no lugar errado

**2.1 Cutover e escritor único pertencem à V2-00, não à V2-04.** O inventário mostra 32 tags `stable`, dois `state/` e três crons da V1 escrevendo hoje. O G01 constatou que a exclusividade de escritores já não é garantida tecnicamente. Se a V2 só pensar nisso na última etapa, o desenho do Store, da identidade e dos recibos pode nascer incompatível com uma transição segura. Proposta: a V2-00 inclui um documento curto **"contrato de cutover"** com três modos operacionais da V2:

| Modo | V2 lê | V2 escreve | Pré-condição |
| --- | --- | --- | --- |
| **Sombra** | S3/ECR da V1 (somente leitura) | nada; produz decisões e um diff contra os recibos da V1 | perfil nomeado local ou trust de leitura |
| **Paralelo isolado** | V1 | recursos **próprios** (bucket/repos V2) | infra V2 própria |
| **Titular** | V1 histórico + V2 | DEV/HOM reais | crons da V1 desligados, janela exclusiva (como C2 do G01), rollback definido |

Modo sombra é também o melhor teste de aceitação da V2-01: a seleção da V2 tem de reproduzir cada `completed.json` histórico da V1.

**2.2 Identidade do produtor (T1).** O repo V2 tem outro `repository_id`. Manifestos, assinaturas e trusts da V1 amarram o ID antigo. A V2 precisa nascer com "produtores aceitos" como lista (V1 histórica + V2), não com um `repository` único. Isso muda o domínio de identidade da V2-00.

**2.3 Executor compartilhado (T5).** A árvore proposta tem `images/`; o executor pinado lê `frameworks/`, `melange/` e `.github/scripts/*.py` do checkout do consumidor. Duas saídas: adaptadores no repo V2 (caminhos públicos preservados) ou release novo do executor. É decisão de V2-00 porque define a estrutura de diretórios.

**2.4 Gate dos ADRs (T6).** Começar a V2 implementando recibo por unidade enquanto o ADR-0011 diz `IMPLEMENTATION_AUTHORIZED: NO` cria contradição documental. Primeiro commit de `docs/adr/` da V2: **ADR-0001 — V2 adota ADR-0010 e ADR-0011 da V1 como requisitos; implementação autorizada no escopo V2; V1 inalterada.** Uma página.

**2.5 Settings não são código (T4).** O Environment HOM exige revisor humano. O plano fala em "automação como comportamento normal"; isso é decisão do owner em Settings, e precisa ser registrada antes de desenhar o fluxo HOM da V2.

**2.6 Ordem e tamanho.** A V1 tem 14,7 mil linhas de Python, 19,7 mil de testes unitários, 2,6 mil de YAML e 151 documentos. "Contemplar o produto inteiro" não significa reescrever tudo. Ordem por valor e dependência:

| Ordem | Capacidade | Tratamento |
| --- | --- | --- |
| 1 | lifecycle (seleção, transições, recibos, recovery) | **reescrever**: é onde a V1 mistura decisão e efeito |
| 2 | catálogo e handoff build → release | reescrever o domínio; adaptador para o formato `publication-*` da V1 |
| 3 | governança (lints de workflows, pins, retenção) | reescrever enxuto; o acoplamento policy ↔ workflows precisa ser redesenhado, não copiado |
| 4 | operações (saúde, alertas) | redesenhar métricas (`stable_age_hours` mede o fluxo errado hoje) |
| 5 | analytics | **transplantar com adapter**: 4,9 mil linhas já isoladas, 7,1 mil de testes, sem autoridade de release; reescrever não traz valor de produto |

**2.7 Testes como contrato: critério mensurável.** Além de transportar cenários, a V2 deve ter um teste por operação que **asserte a sequência de efeitos** (holds antes da primeira escrita, read-back antes do recibo, recibo antes dos derivados). É o que impede uma suíte verde que verifica menos.

## 3. Decisões que o owner precisa fixar antes da V2-00

| # | Decisão | Opções | Recomendação |
| --- | --- | --- | --- |
| D1 | Nome do pacote e da CLI | `distroless_factory` / `distroless-factory` (Codex) | aceitar; o repo pode chamar-se `-v2`, o pacote não precisa |
| D2 | Piso de Python | 3.12 (CI da V1) ou 3.13 | **3.12** |
| D3 | Test runner | `unittest` (stdlib, como a V1) ou `pytest` | **`unittest`** para continuidade e zero dependência; revisar se a equipe pedir |
| D4 | Estratégia para o executor compartilhado (T5) | adaptadores no repo V2 **ou** release novo do executor | adaptadores primeiro; release do executor só quando a V2 for titular |
| D5 | Identidade do produtor (T1) | lista de produtores aceitos | sim, desde a V2-00 |
| D6 | Modo sombra (2.1) | com perfil local nomeado **ou** nova trust de leitura | perfil local primeiro (sem IAM); trust depois |
| D7 | ADR-0001 da V2 (T6) | adotar 0010/0011 como requisitos | sim, no primeiro PR |
| D8 | Revisor humano em HOM (T4) | manter / remover para automação | registrar a escolha; não decidir no código |
| D9 | Um escritor por repositório | quem produz a V2-00 (um agente por vez) | a mesma regra de escritor único vale para o repo |
| D10 | Convenção de commits | autoria Codex / co-autoria Claude; PRs em `main` | definir no `CONTRIBUTING.md` da V2 |
| D11 | Destino da fatia F0 pendente na V1 | commitar/PR na V1 (está verde: 1254 testes) ou descartar | **commitar na V1**: reduz drift da V1 durante a construção longa da V2 e serve de oráculo para o domínio de unidades da V2 |
| D12 | HGC-04 e Athena | entram na V2 ou ficam como pesquisa/histórico | decidir cedo para não dimensionar `evidence/` à toa |

## 4. O que eu entregaria na V2-00

Uma base executável pequena, sem diretórios vazios, com critério de aceite por item.

| Entrega | Conteúdo | Aceite |
| --- | --- | --- |
| Empacotamento | `pyproject.toml` (build backend stdlib-friendly), `src/distroless_factory/`, console script `distroless-factory`, `python -m distroless_factory` | `pip install -e .` e `distroless-factory --help` funcionam num clone limpo |
| Domínio de unidades | `catalog/release_units.py`: 9 unidades, cobertura exata e disjunta do catálogo, ordem canônica | testes das invariantes I1–I4 do ADR-0010; equivalência de `units` com o manifesto v1 para as 511 seleções |
| Identidades | `lifecycle/identity.py`: `release_id`, build tag, `unit_id`, `op_id`, produtor aceito (lista) | parsing e disjunção testados (cenário 1 do anexo A.2) |
| Portas | `lifecycle/ports.py`: `ReleaseRecords` (get / put / create_once / keys), `ImageRegistry` (read_stable / write_stable_with_readback / read_index / copy), `Clock`, `OperationContext` | só `typing.Protocol`; nenhuma implementação AWS ainda |
| Regras puras | `lifecycle/rules.py`: seleção equivalente a `choose()` com policy, estados, relógio e manifestos como entrada | reproduz os 9 cenários de seleção da V1 sem `patch` |
| Fakes com log de efeitos | `tests/support/`: `MemoryRecords`, `MemoryRegistry` que registram a sequência de chamadas | base para asserir ordem de efeitos na V2-01 |
| Contratos | `tests/contracts/`: modelo de referência S3 transplantado da V1 | conformidade `create_once` com 8 escritores concorrentes |
| Arquitetura verificável | teste de fronteiras por AST: domínio não importa adapters; módulos puros não importam `subprocess`, `os.environ`, `boto3`, I/O | falha ao introduzir dependência não declarada |
| Governança | `docs/adr/0001-adocao-adr-0010-0011.md`, `docs/engineering/` (estes dois documentos + contrato de cutover), `CONTRIBUTING.md`, CI com unit + lint, sem AWS | CI verde no primeiro PR |

Fora da V2-00 por decisão: adaptadores AWS reais, workflows com cron, qualquer escrita em DEV/HOM, migração de dados, analytics.
