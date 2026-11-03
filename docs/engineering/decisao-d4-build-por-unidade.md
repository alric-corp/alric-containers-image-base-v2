# Decisão D4 — como a V2 constrói imagens por unidade

| Informação | Valor |
| --- | --- |
| Data | 2026-10-23 |
| Estado | PROPOSTA do integrador; decide o owner |
| Bloqueia | roadmap M2-03 (build por unidade), M2-04 (gates de publicação), M2-05 (registro de release) e, por eles, a demonstração DEV real (R2) |
| Fontes | executor compartilhado `alric-corp/alric-containers-reusable-workflows` (README e `docs/apko-contract.md` em `fd44ef5`, o pin da V1; checkout local em `922b20e`); V1 em `87e59b4`: `.github/workflows/build-base-images.yml` (460 linhas), `.github/scripts/*.py`, `frameworks/`, `distroless/`, `melange/`, `tests/runtime/`; [inventário](inventario-contratos-v1.md) §6–§8 e §10.1 |

## 1. O que existe

- **O executor compartilhado só valida.** `validate-apko-images.yml` faz o bundle Melange, um build Apko, o scan bloqueante amd64 e arm64 e o artifact OCI aprovado (`validated-oci-<framework>`, 3 dias); `test-runtime-images.yml` roda os contratos de runtime do consumidor sobre os candidatos das duas arquiteturas. Nenhum dos dois acessa a AWS. O README é explícito: "Gatilhos, catálogo, AWS, publicação/assinatura, promoção, recuperação, saúde e triagem permanecem no consumidor", e "um novo produto precisa implementar esse contrato".
- **O contrato Apko é do consumidor.** O checkout do executor lê o repositório chamador: `frameworks/<nome>.yaml` e suas inclusões em `distroless/`, `melange/<config>`, `tests/runtime/`, e os scripts `.github/scripts/validate_inputs.py`, `oci_artifact.py`, `scan_images.py`, `report_unfixed_cves.py` e `tool_versions.py`, com as interfaces de linha de comando versionadas (`oci_artifact.py prepare <layout>`, `scan_images.py oci <layout>` e afins). O executor ainda prefere `scripts/pipeline/catalog/validate_inputs.py` quando existe, um caminho da V1.
- **A publicação era da V1.** O job `build-push` da V1 baixava o artifact validado, autorizava a publicação pelo contrato funcional, conferia integridade e plataformas, assumia a role por OIDC, validava o repositório ECR, publicava o índice multiarquitetura, assinava com cosign keyless (identidade do workflow), atestava os três SPDX (índice e as duas plataformas) e a provenance SLSA. Tudo isso morreu com a V1 na AWS, mas o código está no Git da V1.
- **Uma chamada por run.** O contrato do executor exige uma única chamada de validação por run, com o lote completo, porque alguns artifacts têm nomes compartilhados dentro do run.
- **As definições de imagem sobrevivem no Git da V1:** 16 `frameworks/*.yaml`, `distroless/{image-base,java,runtime}.yaml`, `melange/` (receita de CA, chave pública Wolfi e pin).

## 2. Opções

| Opção | O que é | A favor | Contra |
| --- | --- | --- | --- |
| **A. Consumir o executor compartilhado** | A V2 implementa o contrato Apko: transplanta do Git da V1 as definições de imagem e os cinco scripts nos caminhos públicos que o executor lê; chama `validate-apko-images.yml` e `test-runtime-images.yml` pinados por SHA completo; e é dona só da publicação (push, assinatura, attestations), do registro de release (CL-12) e da aprovação (M2-10) | reaproveita o build, o scan e o endurecimento já feitos (HGC-01 a HGC-03: binfmt pinado, ambiente Melange, reprodutibilidade); menor caminho até imagens reais | os scripts transplantados são código da V1, com o domínio de catálogo da V1 dentro; a V2 passa a ter dois lugares que conhecem o catálogo (o domínio da V2 e os scripts do executor), o que pede um teste de paridade |
| B. Build próprio na V2 | A V2 escreve o próprio pipeline de build (Apko e Melange pinados, scan, SBOM, assinatura) sem o executor | um só lugar para o catálogo; sem acoplamento a caminhos da V1 | reimplementa e revalida o que o executor já faz; perde o endurecimento HGC; o caminho mais longo até imagens reais |
| C. Nova API no executor para a V2 | Uma versão nova do executor (outro nome de workflow, como o README prevê para mudanças incompatíveis) que lê o layout da V2 | limpo a longo prazo; preserva o endurecimento | trabalho em outro repositório, com revisão própria, antes de qualquer imagem da V2 |

## 3. Recomendação

**A agora, C depois.** A V2 consome o executor no contrato atual, pinado por SHA completo, com os insumos transplantados do Git da V1 para os caminhos públicos e um teste de paridade que confere que os 16 `frameworks/*.yaml` e os scripts concordam com `distroless_factory.catalog.units`. A V2 é dona de tudo o que vem depois do artifact validado: o workflow de publicação por unidade, a assinatura keyless com a identidade do workflow da V2, as attestations, o registro de release create-once pela CLI (CL-12) e a aprovação DEV (M2-10). Quando a V2 estiver estável, uma API nova do executor (C) elimina os caminhos herdados.

O build é por unidade no sentido do modelo da V2: a release lista as unidades que o lote construiu, e cada unidade tem as próprias imagens e digests. Como o executor exige uma única chamada por run, um run valida o lote completo de artefatos das unidades escolhidas (por exemplo `["go1-26", "go1-26-dev", "python3-14"]`); não existe mais o lote FULL do catálogo.

## 4. O que a opção A exige, além desta decisão

| Item | Por quê | Quem decide ou faz |
| --- | --- | --- |
| Publicar a história da V2 no GitHub (push e PR) | o executor e o cosign keyless só rodam em workflows do GitHub Actions do repositório da V2 | owner (roadmap M4-07) |
| Roles OIDC na conta DEV para o workflow de publicação, com o subject imutável do repositório da V2 (`repository_id` 1424800881) e escopo nos repositórios `image-base-*` | push no ECR sem credencial estática | extensão da CL-10; apply do owner |
| Identidade de assinatura aceita pelo verificador: o workflow de publicação da V2 | o gate de trust (CL-14) precisa saber quem assina | CL-14 |
| Transplante das definições e dos scripts para os caminhos públicos, com o teste de paridade | contrato Apko do executor | Kiro Crew implementa, pelo contrato de build CL-15 (autoria da CL-15: Claude Code, revisão do Codex) |
| Workflow de publicação por unidade e chamada da CLI para registrar a release | M2-04, M2-05 | Kiro Crew implementa, pela CL-15 e pela CL-12 (autoria da CL-15 e da CL-12: Claude Code, revisão do Codex) |
| Quem produz a aprovação DEV (contrato de runtime por unidade no build, consumidores ou operador) | M2-10 | owner |

> **Nota (2026-10-26, IN-10).** As atribuições das linhas "Transplante das definições e dos scripts" e "Workflow de publicação por unidade" acima foram atualizadas pela decisão C1 do owner de 2026-10-26: a implementação passa ao Kiro Crew, com a autoria da CL-12 e da CL-15 pelo Claude Code e revisão do Codex. O conteúdo da decisão D4 (opção A agora, C depois) não muda.

## 5. Pergunta ao owner

Adotar a opção A agora (executor compartilhado no contrato atual, com a V2 dona da publicação) e autorizar o push da história da V2 para que os workflows de build possam rodar? A alternativa B evita o acoplamento, ao custo de reconstruir o build inteiro antes da primeira imagem.
