# Matriz de identidades e autorizações por operação e janela (KI-31)

| Informação | Valor |
| --- | --- |
| Tarefa | KI-31 (Issue #46), onda 1, 2026-11-01 |
| Autor | Kiro Worker; revisor independente: Codex |
| Natureza | documento novo, offline. Não cria credencial, principal, role ou trust, e não executa nada na AWS |
| Base | `8ed37a731d9bf4257699c621891573ee7b99d45c` (o `develop` local com aceite técnico do owner; não está no remoto, e o push depende da DEC-08) |
| Fontes reutilizadas | a CL-10 (`docs/engineering/contrato-ambiente-aws-cl-10.md`), a CL-11 (`docs/engineering/contrato-transporte-s3-cl-11.md`) e a CL-09 §10 (`docs/engineering/contrato-composicao-cli-cl-09.md`), todas na base; nenhum texto é reescrito, só citado por arquivo e linha |
| Fronteira com a KI-30 (#45) | o protocolo G1 de abertura, interrupção e encerramento da janela, e o inventário de escritores para a exclusão, são da KI-30, em andamento com o Claude Code. Esta matriz define as identidades e as autorizações por operação e janela, cita a KI-30 como entrega em andamento e **não** define o protocolo da janela. Uma divergência entre os dois documentos fica como pendência nominal, para o Conductor reconciliar |

## Convenções de leitura

Cada linha separa cinco graus, e nenhum é confundido com outro:

- **requisito contratado** — está escrito em CL-10, CL-11 ou CL-09 §10, citado por arquivo e linha;
- **proposta do autor (Kiro Worker)** — organização ou leitura que esta matriz propõe, sem força de contrato;
- **premissa** — fato pressuposto pelos contratos, ainda não observado na conta;
- **dado indisponível** — valor que só o owner tem (ARN real, perfil, lista de principais) e que aqui aparece como placeholder nominal;
- **decisão do owner** — ponto que continua do owner, citado e não decidido.

IDs de conta, ARNs, chaves e tokens **não** são copiados para este documento. Onde um identificador seria necessário, a matriz cita o arquivo e a linha do contrato que o contém. Nada é dado como criado, assinado ou executado na AWS.

As identidades em jogo, nomeadas sem copiar ARN:

- **operator externa** — a role de operação do GitHub Actions da V2, definida fora da IaC, com trust OIDC e uma única inline (CL-10 §4.6, linhas 471-491; §4.7, linhas 493-546). Aceita exclusivamente `sts:AssumeRoleWithWebIdentity` no contexto do repositório; não aceita `sts:AssumeRole` de principal IAM local (CL-10 §5.5, linha 732, caso T-3).
- **conformance gerida** — a role `distroless-v2-dev-conformance`, criada pela IaC em `infra/dev`, com trust `sts:AssumeRole` para principais IAM nomeados e `sts:RoleSessionName` `kiro-*` (CL-10 §4.6, linhas 413-431; §4.8, linhas 548-624).
- **identidade de leitura do KI-09** — identidade só de leitura, fora da IaC, indicada pelo owner, que não assume nenhuma role desta fundação (CL-10 §1.4 E-2; §5.3, linha 707; §9.5, linhas 1458+).
- **perfil nomeado do owner** — perfil de apply, nunca `default` nem uma role da V2 (CL-10 §5.2, linhas 675-681).

A separação entre as quatro é um requisito contratado, não uma proposta: a CL-10 §4.9 (linhas 626-644) é a matriz de permissões definitiva, e a CL-11 §9.5 (linhas 545-554) repete que a CL-10 é a autoridade única.

---

## §7 Critério 1 — matriz de operações

Cada operação traz o executor, o ambiente e o destino, a identidade AWS, o SHA ou workflow, o início e o fim (janela), e o efeito permitido, ou a pendência nominal do owner quando o dado só o owner tem. A fonte de cada linha é a tabela de identidade e sessões da CL-10 §5.1 (linhas 648-666) e a de autorizações por etapa da CL-11 §11.1 (linhas 649-672); a janela operacional da CLI vem da CL-09 §10 (linhas 832-876).

| # | Operação | Executor | Ambiente / destino | Identidade AWS | SHA / workflow | Início → fim (janela) | Efeito permitido / grau |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | Publicar CL-10, CL-11 e arquivos centrais num SHA-base | Codex | — (sem AWS) | nenhuma | SHA-base registrado no quadro | n/a | nenhuma escrita AWS — requisito contratado (CL-10 §5.1 l.652; CL-11 §11.1 l.651) |
| 2 | Implementar a CO-06 (Terraform) com o gate offline | Kiro | — (gate sem credencial) | nenhuma | branch da CO-06 | n/a | nenhuma escrita AWS — requisito contratado (CL-10 §5.1 l.653) |
| 3 | Revisão independente do Terraform no SHA exato | Codex | — | nenhuma | SHA integrado da CO-06 | n/a | nenhuma escrita AWS — requisito contratado (CL-10 §5.1 l.654) |
| 4 | Gate único e integração da CO-06 | Codex | — | nenhuma | SHA integrado | n/a | nenhuma escrita AWS — requisito contratado (CL-10 §5.1 l.655) |
| 5 | Conferir a operator preparada (E-9); preparar identidade de leitura (E-2), principais conformance (E-3) e perfis | owner (preparo da operator já executado pelo Codex na exceção §5.2) | conta DEV, fora da IaC | identidades declaradas e conferidas; sem perfil administrativo herdado pelo Kiro | — | decisão do owner, sem janela fixa | operator fora da IaC; nenhuma nova escrita implicitamente autorizada — decisão do owner (CL-10 §5.1 l.656; §5.2.1 l.682-691) |
| 6 | Inventário de ambiente limpo (fase A) | Kiro; execução pelo owner é alternativa P-9 | conta DEV, só leitura | identidade de leitura E-2, conferida em I-00 | SHA integrado; `git rev-parse HEAD` no relatório | AUT-1: `<início>`→`<fim>` (UTC) — **dado indisponível** (horário, perfil e ARN são do owner) | só leitura; nenhuma escrita AWS — requisito contratado (CL-10 §5.1 l.657; §9.1 l.1290-1307) |
| 7 | Decidir cada achado do inventário e as pendências que bloqueiam o apply | owner | conta DEV | perfil nomeado do owner, se decidir remover algo | — | decisão do owner | só as remoções que o owner decidir, fora da IaC da V2 — decisão do owner (CL-10 §5.1 l.658; §12 P-10) |
| 8 | Apply do `infra/bootstrap` e migração do estado | owner | conta DEV, `us-east-1` | perfil nomeado do owner (E-1) | SHA integrado | AUT-2 — **dado indisponível** (SHA e perfil do owner) | cria o bucket de estado; grava o estado — requisito contratado (CL-10 §5.1 l.659; §8.3-§8.4) |
| 9 | Plano do `infra/dev`, verificador e revisão do plano | owner (plano) e Codex (revisão) | conta DEV | owner: perfil nomeado (o plano só lê, além do lock); Codex: nenhuma | SHA integrado | AUT-3 — **dado indisponível** | só o objeto `.tflock` do estado — requisito contratado (CL-10 §5.1 l.660; §8.5) |
| 10 | Apply do `infra/dev` | owner | conta DEV | perfil nomeado do owner | SHA integrado | AUT-3 — **dado indisponível** | cria os 57 recursos — requisito contratado (CL-10 §5.1 l.661; §8.5) |
| 11 | Read-back (fase B) | Kiro coleta; Codex confere | conta DEV, só leitura | identidade de leitura E-2 | SHA integrado | AUT-4: `<início>`→`<fim>` (UTC) — **dado indisponível** | nenhuma escrita AWS — requisito contratado (CL-10 §5.1 l.662; §9.3 l.1393+) |
| 12 | Prova da trust (T-1 a T-4), na abertura da primeira janela do KI-08 | Kiro | conta DEV, STS | identidade base do Kiro e a role de conformidade | SHA integrado da CO-06 | primeira janela do KI-08 (CL-11 §11.2) — **dado indisponível** | só STS (`GetCallerIdentity` e `AssumeRole` recusado); nenhuma escrita — requisito contratado (CL-10 §5.1 l.663; §5.5 l.724-736; CL-11 §11.1 l.670) |
| 13 | Conformidade hospedada (KI-08) | Kiro | buckets de conformidade, `us-east-1` | role de conformidade, sessão `kiro-ki08` | SHA integrado; `python -P -m hosted.s3_conformance run` | janela `<janela>` autorizada, no máximo 2 h (CL-11 §11.2 l.681-692) — **dado indisponível** | escreve só nos dois buckets de conformidade, sob `runs/<janela>/` — requisito contratado (CL-10 §5.1 l.664; CL-11 §9.4 l.535-544; §11.1 l.671) |
| 14 | Janela operacional da CLI (`promote`/`repair`), demonstração M3-10 | job do repositório V2 numa branch `refs/heads/*` | conta DEV, `us-east-1` | operator externa, via `AssumeRoleWithWebIdentity` (web identity), perfil nomeado do job | SHA do checkout instalado; workflow/ref/run/attempt do job | registro de janela do owner (CL-09 §10.1 l.832-848) — **dado indisponível** (horário, operador, SHA, workflow) | `promote` grava estados, recibos e eventos em `v2/DEV/*` e o `stable` dos `image-base-*`; `repair` grava só holds, eventos e estados — requisito contratado (CL-09 §10.1 l.844) |

Notas de campo da matriz, todas fundadas no contrato:

- **Identidade por operação.** O par operação→identidade nunca mistura as quatro. A operator só aparece nas operações 5 e 14 (preparo externo e janela da CLI). A conformance só nas operações 12 e 13 (prova da trust e KI-08). A leitura só nas 6 e 11 (inventário e read-back). O perfil do owner só no apply (8, 9, 10) — CL-10 §5.1 (l.648-666), §5.4 (l.709-722).
- **O SHA/workflow é procedência, não autorização.** Para a operator, o `role_session_name` e o workflow/ref/run são procedência que aparece no ARN assumido, e não condição nova da trust (CL-09 §10.1 l.838; CL-10 §4.6 l.489). Para a conformance, `sts:RoleSessionName` `kiro-*` é rótulo de auditoria, não autenticação (CL-10 §4.6 l.431).
- **Início e fim.** Toda janela real tem início e fim definidos pelo owner no texto de autorização (AUT-1 a AUT-4 da CL-10 §5.1 l.668-671; texto de janela da CL-11 §11.2 l.681-692; registro de janela da CL-09 §10.1 l.832-848). Os horários concretos são **dado indisponível**: só o owner os preenche quando assina.
- **Efeito permitido.** O efeito de escrita de cada operação é exatamente o da matriz de permissões da CL-10 §4.9 (l.626-644): a operator escreve só em `v2/DEV/receipts/*`, `v2/DEV/evidence/*` e `v2/DEV/state/*` do bucket de registros e `PutImage` nos `image-base-*`; a conformance escreve só sob `runs/*` dos dois buckets de conformidade. Fora disso, nenhuma escrita é concedida.
- **Pendência nominal do owner.** Onde a coluna de janela traz `<início>`/`<fim>` ou um perfil/ARN entre `<...>`, o valor é do owner e não foi presumido. A operação não pode ocorrer antes de o owner preencher e assinar.

---

## §7 Critério 2 — fases da KI-09 e identidades distintas

### Fase A — inventário de ambiente limpo, sem dependência de gate ou apply

A fase A é o inventário que **precede** o primeiro apply (CL-10 §9.2, linhas 1328-1391). É requisito contratado que ela:

- rode **antes** do `infra/bootstrap` (§8.3) e, portanto, antes de qualquer recurso existir — não depende de gate de apply nem de read-back (CL-10 §9.2 l.1326);
- use **só leitura** (`Get*`, `List*`, `Describe*`, `HeadBucket`), com a identidade de leitura E-2, dentro da AUT-1, sem nenhuma escrita e sem `assume-role` além do previsto no §5.5 (CL-10 §9.1 l.1292-1296);
- trate `401`/`403` como achado, nunca como ausência: só um 404 com o código esperado prova ausência; um `AccessDenied` é achado, nunca `GO` (CL-10 §9.1 l.1295);
- termine com um veredito `GO` (nenhum achado bloqueia) ou `NO_GO` (com a lista para o owner decidir cada achado antes do §8.3) — CL-10 §9.2 l.1389-1391.

A fase A **não** apply e **não** read-back: ela só lê o estado atual da conta para provar que o ambiente está limpo. É a precondição de um apply, não parte dele (proposta do autor, para deixar a fronteira clara; fundada em CL-10 §9.2 l.1326).

### Fase B — apply e read-back

A fase B é o **read-back depois do apply** (CL-10 §9.3, linhas 1393-1456). É requisito contratado que ela:

- rode **depois** do apply do `infra/dev` (§8.6), com a AUT-4, comparando cada valor observado com o esperado (CL-10 §9.3 l.1393);
- confirme os recursos geridos (buckets, repositórios, role de conformance) e a operator externa, cada um com o critério próprio da tabela de read-back (CL-10 §9.3 l.1452-1456 e a tabela R-00…R-05);
- marque como `NOT_PROVEN`, nunca `PASS`, o efeito de cada Deny e de cada permissão em requisições reais — isso é do KI-08 (CL-10 §9.3, nota "Não provado pelo read-back").

O apply em si é do owner, com o perfil nomeado (operações 8-10 da matriz do Critério 1); o Kiro coleta o read-back e o Codex confere os recursos Terraform independentemente (CL-10 §5.1 l.662). A fase A não tem apply embutido; a fase B pressupõe que o apply já ocorreu.

### Identidades de conformance e operator distintas

As duas identidades de escrita são **distintas por construção**, e isso é requisito contratado:

| | conformance (`distroless-v2-dev-conformance`) | operator externa (`itau-github-repo-factory-distroless-v2`) |
| --- | --- | --- |
| Origem | recurso da IaC em `infra/dev` (CL-10 §3.3 l.120+; §4.8 l.548-624) | fora da IaC, preparada por chamado/CLI do owner (CL-10 §3.3 "Operator externa"; §5.2.1 l.682-691) |
| Trust | `sts:AssumeRole` de principais IAM nomeados, com `sts:RoleSessionName` `kiro-*` (CL-10 §4.6 l.413-431) | `sts:AssumeRoleWithWebIdentity` pelo provedor OIDC do GitHub, `sub` com os IDs do repositório e `refs/heads/*` (CL-10 §4.6 l.471-491) |
| Não aceita | — | `sts:AssumeRole` de IAM local, qualquer que seja o principal ou o nome de sessão (CL-10 §5.5 l.732, caso T-3) |
| Escreve em | só `runs/*` dos dois buckets de conformidade (CL-10 §4.8 l.548-624; §4.9 l.626-644) | só `v2/DEV/receipts|evidence|state/*` do bucket de registros e `PutImage` nos `image-base-*` (CL-10 §4.7 l.493-546; §4.9 l.626-644) |
| Nome de sessão | `kiro-*` exigido pela trust (auditoria, não autenticação) | não impõe nome de sessão; o workflow registra um nome rastreável (CL-10 §4.6 l.489; §5.3 l.706) |

A matriz de permissões da CL-10 §4.9 (l.626-644) é a fonte definitiva da separação: nenhuma das duas alcança o recurso da outra. A CL-11 §9.5 (l.545-554) e a CL-09 §10.5 (l.873-876) repetem que a autorização de credenciais locais do Codex não transfere nenhuma dessas identidades ao Kiro nem às janelas.

A matriz distingue ainda, como a KI-09 exige:

- **o inventário da KI-09** (leitura, fase A) do **apply do owner** (escrita, operações 8-10) — são identidades e autorizações diferentes (leitura E-2 vs. perfil nomeado do owner);
- **a conformance** (role gerida, `AssumeRole`) do **operator OIDC** (web identity, `AssumeRoleWithWebIdentity`) — trust e fluxo de assunção distintos, conforme a tabela acima.

---

## §7 Critério 3 — minutas revisáveis e decisões pendentes

### Minutas de autorização (todas **NÃO ASSINADAS**)

As minutas abaixo reproduzem, por citação, os textos de autorização que a CL-10 e a CL-11 já contêm. Cada uma é **minuta não assinada**: a autorização real é só a que o owner assinar, com os campos `<...>` preenchidos. Nenhuma aqui está assinada, e nada nelas autoriza qualquer operação.

- **Minuta AUT-1 (inventário, fase A) — NÃO ASSINADA.** Texto em CL-10 §5.1 (linha 668). Campos do owner: `<início>`, `<fim>` (UTC), `<perfil de leitura>`, `<ARN>`, `<lista conformance>`.
- **Minuta AUT-2 (apply do bootstrap) — NÃO ASSINADA.** Texto em CL-10 §5.1 (linha 669). Campos do owner: `<sha>`, `<perfil>`.
- **Minuta AUT-3 (apply do `infra/dev`) — NÃO ASSINADA.** Texto em CL-10 §5.1 (linha 670). Campos do owner: `<sha>`, `<valores>` de `trusted_principal_arns`.
- **Minuta AUT-4 (read-back, fase B) — NÃO ASSINADA.** Texto em CL-10 §5.1 (linha 671). Campos do owner: `<início>`, `<fim>` (UTC), `<perfil de leitura>`.
- **Minuta de janela do KI-08 (conformidade hospedada) — NÃO ASSINADA.** Texto em CL-11 §11.2 (linhas 681-692). Campos do owner: `<janela>`, data e horário (`<HH:MM>`→`<HH:MM>` UTC, máx. 2 h), `<perfil>`, `<sha>`, `--foundation-applied-at`, as escolhas entre colchetes (sonda TLS H-17; apagar ou manter objetos ao fim), e a assinatura `<owner>`, `<data e hora>`.
- **Minuta de registro de janela da CLI (demonstração M3-10) — NÃO ASSINADA.** Campos em CL-09 §10.1 (linhas 832-848): identificador, ambiente/conta/região, operador e sessão, perfil e role, executor (SHA + versão da CLI), `config_sha256` e SHA das políticas, sequência autorizada com `op_id` e escritas permitidas, início e fim. O preenchimento e a assinatura são do owner.

Nenhuma minuta inclui ARN, chave ou token; cada campo sensível é um placeholder nominal, remetido ao contrato que o define.

### Lista de decisões pendentes (continuam do owner)

A aceitação da KI-31 e o pedido #46 nomeiam cinco decisões que **continuam pendentes**: **DEC-10, DEC-11, DEC-12, DEC-16 e DEC-29**. O teor dessas decisões está no levantamento `backlog-v2-20261031T0338Z`, de onde são reutilizadas; esta matriz as **cita e não as decide**, e não copia o conteúdo de cada uma, porque ele não consta dos contratos CL-10/CL-11/CL-09 na base. Cada uma segue como pendência nominal do owner, para o Conductor reconciliar com o levantamento.

As pendências que os próprios contratos da base registram, e que a matriz cita sem decidir:

| Pendência | Onde | Natureza |
| --- | --- | --- |
| P-1 — principais IAM e perfis da conformance (operator já decidida) | CL-10 §12, linha 1661 | decisão do owner, antes do apply |
| P-2 — MFA na trust de conformance | CL-10 §12 | decisão do owner, depois; rever para HOM |
| P-9 — identidade e executor independentes do KI-09 | CL-10 §12 | decisão do owner, antes do inventário |
| P-10 — achados do inventário (recursos da V1, `github-actions-pipeline`, provedor OIDC) | CL-10 §12 | decisão do owner, antes do apply |
| OD-2 — quem roda a suíte hospedada e quando | CL-11 §12, linha 701 | decisão do owner |
| OD-3 — texto exato da autorização de janela | CL-11 §12, linha 702 | decisão do owner |
| O-1 — uma única escrita por janela (interpretação da trava `--window`) | CL-09 §10.2, linha 852 (registro em §15, linha 1012) | decisão do owner |
| G1 / M2-08 — exclusão técnica de escritores (lease, fencing), hoje só organizacional | CL-10 §2 L2 (linha 68); §11 (linha 1644); CL-09 §10.4 (linha 866) | **OPEN**; protocolo da janela é da **KI-30 (#45)** — fronteira nominal |

Sobre a fronteira com a KI-30: o G1 (abertura, interrupção e encerramento da janela) e a exclusão de escritores continuam `OPEN` e são da KI-30, em andamento com o Claude Code (CL-09 §10.4 linha 866; CL-10 §11 linha 1644). Esta matriz define quem é a identidade de cada operação e o que ela pode escrever, mas **não** o protocolo de abertura/encerramento da janela. Qualquer divergência entre esta matriz e o documento da KI-30 fica registrada aqui como pendência nominal, sem ser resolvida, para o Conductor reconciliar.

Nenhuma destas decisões é tomada neste documento. O aceite da KI-31 é do owner, depois do REVIEW_RESULT PASS do Codex no SHA exato da entrega.
