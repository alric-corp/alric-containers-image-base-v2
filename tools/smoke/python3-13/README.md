# Smoke Python 3.13 — dev prepara, runtime executa

Este é o consumidor do [roteiro de consumo Python](../../../docs/engineering/consumo-python-dev-roteiro.md), seção 4, versionado para a unidade `python3-13`. O membro `python3-13-dev` compila `app.py` em `app.pyc`, sem dependências externas; a imagem final parte de `python3-13` e copia só `app.pyc`, sem herdar ferramentas ou camadas do dev. O app exige Python 3.13, UID/GID 10000 e calcula `sum_of_squares=55`, emitindo JSON com `status=ok` e exit 0. O `app.py` é o do roteiro, byte a byte (SHA-256 `7d1e820e874804f56bf49b541fad0eaf0ce43124a9a80d1044a72233c92b445f`).

O `Dockerfile` é o `Dockerfile.multi` do roteiro e recebe `DEV_IMAGE` e `RUNTIME_IMAGE` como referências por digest. O interpretador é `/usr/bin/python3.13`. O roteiro manda conferir o caminho em cada digest, sem presumi-lo: se ele não existir, o build falha no estágio dev ou o run falha, e o smoke não passa.

O caminho automatizado é o workflow `consumer-smoke-dev.yml` (D8, #210), que encontra este diretório pelo arquivo `units`, lê os digests do registro da release, puxa as duas bases por digest de índice no runner nativo de `linux/amd64` e de `linux/arm64` e roda o app com `--network none --read-only --user 10000:10000 --cap-drop ALL`. Para o caminho manual, siga as seções 3 e 4 do roteiro com este `Dockerfile` e este `app.py`.

Este smoke não verifica o estado da Factory, não infere promoção de um pull e não substitui verificação de assinatura.
