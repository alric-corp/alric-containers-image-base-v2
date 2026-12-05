"""Capture of the official sources of the daily detection, and the manifest the detector reads (#215, item 3).

``detecta_diaria`` reads documents captured elsewhere and never reaches the network. This module is the
capture: it reads, by GET only, the official sources, stores every body untouched with its URL, the start and end
instants (UTC) and its SHA-256, and writes ``manifesto.json`` for ``python -m tools.wolfi_monitor.detecta_diaria``.

What it reads, and from whom:

- **Wolfi**: the secdb (``security.json``) and the signed ``APKINDEX.tar.gz`` of both architectures, from
  ``packages.wolfi.dev``. The signature of each index is verified against the **public key pinned in the repository**
  (``pipeline/melange/keys/wolfi-signing.rsa.pub``, the key the builds use); the key the channel serves is read too, and
  only compared to the pinned one and recorded, never trusted over it. An index that does not verify is a failure of the
  whole capture: no manifest is written;
- **CVE Records** (CVE JSON 5) from the CVE Services API of cve.org, one per CVE id the detection needs (the findings of
  the feed with a fix or rated CRITICAL/HIGH, and the ones the secdb of an origin gives the subpackages). A record that could
  not be read stays in the manifest as a failed capture, so its severity is ``INDETERMINADA`` and never guessed;
- **GHSA advisories** (OSV), only for the CVE each one names (``alias_ghsa``): the file of every GHSA id of the findings
  in the ``github/advisory-database`` repository, from ``raw.githubusercontent.com`` and never through the REST API, all at
  the one commit the public Atom feed of the repository (``github.com``) names as the head of ``main``. The file is located
  by the ``datePublished`` month of the CVEs of the same finding key (and the month after), in ``unreviewed`` and then
  ``github-reviewed``; a GHSA whose file is not found stays in the manifest as not located, and one whose request failed as
  a failed capture: its finding is then kept as it is, never joined by a guess;
- **owner APKs** of the npm components embedded in an APK, from ``packages.wolfi.dev``: for a language finding whose
  fix neither the secdb nor identity gives, the installed owner APK and the newest one of the signed index
  (``embutidos``, the request is ``detecta_diaria.pedidos_de_apk``). The detector binds each to the signed index; a
  failed one is a non-essential failure;
- **vendor release data**, from the vendor's own host: Node.js (``nodejs.org``, ``raw.githubusercontent.com`` for the
  release schedule of the ``nodejs/Release`` project), Go (``go.dev``), .NET (``builds.dotnet.microsoft.com``), Python
  (``www.python.org``, ``peps.python.org``) and Eclipse Temurin (``api.adoptium.net``). None of these documents is
  signed by its publisher: the authenticity is TLS to the vendor's host, recorded as such. Only the families of the
  units in the input are read.

Nothing from a third party is read: no NVD feed, no aggregator, no scanner database but the one that produced the Trivy
report the input already holds. The stable inputs themselves (the SBOM and the Trivy report of each member and
architecture) come from the release's build and are given in ``--estavel``; they are copied into the manifest by
reference and checked by SHA-256 by the detector. The monitor report of #30 (``--monitor``) and the removal commits
(``--historico``) are inputs of the monitor job, not captured here: without them the recipe state of a unit is
``INDETERMINADO``, never "present".

Only GET, only ``https``, only the hosts of ``HOSTS`` (every redirect target is checked against the same list), no
credential, cookie, proxy or ``Authorization`` header. The body size is bounded. Exit status: 0 when every source
was read; 11 when the manifest was written but some non-essential source failed (a vendor document, a CVE Record: the
detector shows each as undetermined); 3 when an essential source failed or an input is wrong (no manifest).
"""
import argparse
import datetime
import hashlib
import http.client
import json
import os
import re
import socket
import ssl
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

from . import __version__, alias_ghsa, apkindex, detecta_diaria, embutidos, fetch, severidade

HOSTS = frozenset({
    'packages.wolfi.dev',            # security.json, APKINDEX and the channel's public key
    'cveawg.mitre.org',              # CVE Services API of cve.org: the CVE Records
    'github.com',                    # the Atom feed of github/advisory-database: the commit every GHSA file is read at
    'nodejs.org',                    # Node.js releases (index.json)
    'raw.githubusercontent.com',     # the release schedule of nodejs/Release; the GHSA files of github/advisory-database
    'go.dev',                        # Go releases and release history
    'builds.dotnet.microsoft.com',   # .NET release metadata
    'www.python.org',                # Python releases (API)
    'peps.python.org',               # Python release cycle (PEP 602 data)
    'api.adoptium.net',              # Eclipse Temurin releases
})
# a host that serves one document here and nothing else: github.com is only the Atom feed of the advisory database
# (never a page, an API path, an attachment or a redirect target elsewhere on it)
SO_ESTES_CAMINHOS = {'github.com': frozenset({urllib.parse.urlsplit(alias_ghsa.URL_CABECA).path})}
BASE_WOLFI = 'https://packages.wolfi.dev/os'
URL_SECDB = f'{BASE_WOLFI}/security.json'
URL_INDICE = BASE_WOLFI + '/{arq}/APKINDEX.tar.gz'
URL_CHAVE = f'{BASE_WOLFI}/wolfi-signing.rsa.pub'
URL_CVE = 'https://cveawg.mitre.org/api/cve/{id}'
CHAVE_FIXADA = os.path.join('pipeline', 'melange', 'keys', 'wolfi-signing.rsa.pub')
MAX_BYTES = 64 * 1024 * 1024
TIMEOUT = 60
PRAZO_TOTAL = 900          # seconds for the whole capture (the timeout above is per request): the hosted step has a limit
USER_AGENT = f'factory-distroless-wolfi-monitor-captura/{__version__}'
ENTRADA_INVALIDA, FALHA_ESSENCIAL = 3, 3
COM_FALHAS = 11


class PrazoTotal(Exception):
    """The deadline of the whole capture passed before this request."""


class CapturaInvalida(ValueError):
    """An input is wrong or an essential source could not be read: no manifest is written."""


def fornecedor_fontes(familia, linha):
    """The vendor documents of a family and line: ``[(key in the manifest, label, url, is text)]``.

    ``linha`` is the vendor line of the unit (``detecta_diaria.familia``): a document that is per line is keyed
    ``<key>:<line>`` as ``linha_do_fornecedor`` expects.
    """
    if familia == 'node':
        return [('index', 'node-index.json', 'https://nodejs.org/dist/index.json', False),
                ('schedule', 'node-schedule.json',
                 'https://raw.githubusercontent.com/nodejs/Release/main/schedule.json', False)]
    if familia == 'go':
        return [('dl', 'go-dl.json', 'https://go.dev/dl/?mode=json&include=all', False),
                ('historico', 'go-release-history.html', 'https://go.dev/doc/devel/release', True)]
    if familia == 'dotnet':
        base = 'https://builds.dotnet.microsoft.com/dotnet/release-metadata'
        return [('indice', 'dotnet-releases-index.json', f'{base}/releases-index.json', False),
                (f'releases:{linha}', f'dotnet-{linha}-releases.json', f'{base}/{linha}/releases.json', False)]
    if familia == 'python':
        return [('releases', 'python-releases.json',
                 'https://www.python.org/api/v2/downloads/release/?is_published=true', False),
                ('ciclo', 'python-release-cycle.json', 'https://peps.python.org/api/release-cycle.json', False)]
    if familia == 'java':
        return [('disponiveis', 'adoptium-available.json', 'https://api.adoptium.net/v3/info/available_releases', False),
                (f'latest:{linha}', f'adoptium-latest-{linha}.json',
                 f'https://api.adoptium.net/v3/assets/latest/{linha}/hotspot?architecture=x64&image_type=jdk&os=linux',
                 False)]
    raise CapturaInvalida(f'família sem regra de captura: {familia}')


def _url_publica(url):
    """The URL without credentials and fragment; the query stays (here it is part of what was asked)."""
    partes = urllib.parse.urlsplit(url)
    return urllib.parse.urlunsplit((partes.scheme, partes.netloc.rsplit('@', 1)[-1], partes.path, partes.query, ''))


def conferir_url(url):
    partes = urllib.parse.urlsplit(url)
    if partes.scheme != 'https' or partes.hostname not in HOSTS or partes.username or partes.password \
            or partes.port not in (None, 443):
        raise fetch.HostNotAllowed(f'URL fora da lista: {_url_publica(url)}')
    if partes.hostname in SO_ESTES_CAMINHOS and (partes.path not in SO_ESTES_CAMINHOS[partes.hostname] or partes.query):
        raise fetch.HostNotAllowed(f'URL fora dos caminhos admitidos em {partes.hostname}: {_url_publica(url)}')
    return partes


class _Redirecionamentos(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        # the advisory database is read only from the URL asked: its feed names the commit and its files are pinned by
        # that commit, so a redirect (even to an admitted host) would record bytes of another origin under that URL
        if alias_ghsa.origem_fixa(req.full_url):
            raise fetch.HostNotAllowed(f'redirecionamento recusado: {_url_publica(req.full_url)} tem de responder '
                                       f'sem redirecionar')
        conferir_url(newurl)
        novo = super().redirect_request(req, fp, code, msg, headers, newurl)
        if novo is not None and novo.get_method() != 'GET':
            raise fetch.HostNotAllowed('redirecionamento mudaria o método')
        return novo


def obter_pela_rede(url, tempo=TIMEOUT, limite=MAX_BYTES):
    """GET ``url``: ``(status, headers, body)``. HTTPS only, no proxy, cookie or credential; redirects checked."""
    conferir_url(url)
    abridor = urllib.request.OpenerDirector()
    for manipulador in (urllib.request.HTTPSHandler(context=ssl.create_default_context()),
                        urllib.request.HTTPDefaultErrorHandler(), urllib.request.HTTPErrorProcessor(),
                        _Redirecionamentos(), urllib.request.UnknownHandler()):
        abridor.add_handler(manipulador)
    pedido = urllib.request.Request(url, method='GET', headers={'User-Agent': USER_AGENT})
    with abridor.open(pedido, timeout=tempo) as resposta:
        corpo = resposta.read(limite + 1)
        if len(corpo) > limite:
            raise fetch.TooLarge(f'corpo acima de {limite} bytes')
        cabecalhos = {h: resposta.headers.get(h) for h in fetch.KEPT_HEADERS if resposta.headers.get(h)}
        return resposta.status, cabecalhos, corpo


def _instante(relogio):
    return relogio().strftime('%Y-%m-%dT%H:%M:%SZ')


class Capturador:
    """Performs the GETs and keeps one record per request; each body goes to ``<saida>/files/<label>``, created
    exclusively (an existing file or link there, or a ``files`` that is a link, is refused before anything is written).

    ``obter(url)`` returns ``(status, headers, body)`` or raises; tests give their own, the default is the network.
    """

    def __init__(self, saida, obter=obter_pela_rede, relogio=fetch.utc_now, pausa=0.0, dormir=time.sleep,
                 prazo_total=PRAZO_TOTAL, tempo_por_get=TIMEOUT):
        self.saida, self.obter, self.relogio, self.pausa, self.dormir = saida, obter, relogio, pausa, dormir
        self.prazo_total, self.inicio, self.tempo_por_get = prazo_total, relogio(), tempo_por_get
        self.registros = []
        os.makedirs(os.path.join(saida, 'files'), exist_ok=True)

    def _gravar(self, rotulo, corpo):
        pasta = os.path.join(self.saida, 'files')
        if os.path.islink(pasta) or not os.path.isdir(pasta) or \
                os.path.realpath(pasta) != os.path.join(os.path.realpath(self.saida), 'files'):
            raise CapturaInvalida('destino inválido: <saida>/files tem de ser um diretório da própria captura')
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0)
        try:
            descritor = os.open(os.path.join(pasta, rotulo), flags, 0o644)
        except FileExistsError:
            raise CapturaInvalida(f'destino já existe: files/{rotulo}') from None
        with os.fdopen(descritor, 'wb') as handle:
            handle.write(corpo)
        return os.path.join('files', rotulo)

    def get(self, rotulo, tipo, url, meta=None):
        """``(record, body)``; body is None unless the GET answered 200."""
        fetch.check_label(rotulo, self.registros)
        registro = {'label': rotulo, 'kind': tipo, 'method': 'GET', 'url': _url_publica(url), 'meta': meta or {},
                    'started_at': _instante(self.relogio)}
        if self.registros and self.pausa:
            self.dormir(self.pausa)
        try:
            conferir_url(url)
            restante = self.prazo_total - (self.relogio() - self.inicio).total_seconds()
            if restante < 0:
                # the whole capture has a deadline: a request after it is refused and recorded, like any failure
                raise PrazoTotal(f'prazo total de {self.prazo_total} s da captura excedido')
            # the request in flight is bounded too: its socket timeout is the smaller of what is left of the deadline
            # and the limit of one operation (a network that is down no longer costs one full timeout per GET)
            status, cabecalhos, corpo = self.obter(url, min(restante, self.tempo_por_get))
        except Exception as exc:  # noqa: BLE001 - every failure becomes a classified record
            registro.update(outcome='prazo_total' if isinstance(exc, PrazoTotal) else fetch.classify(exc),
                            status=getattr(exc, 'code', None),
                            error=f'{type(exc).__name__}: {exc}'[:300], finished_at=_instante(self.relogio))
            self.registros.append(registro)
            return registro, None
        registro.update(outcome='ok' if status == 200 else f'http_{status}', status=status, headers=cabecalhos,
                        finished_at=_instante(self.relogio))
        if status == 200:
            registro.update(bytes=len(corpo), sha256=hashlib.sha256(corpo).hexdigest(),
                            file=self._gravar(rotulo, corpo))
        self.registros.append(registro)
        return registro, corpo if status == 200 else None


def _chave_fixada(raiz, caminho):
    caminho = caminho or os.path.join(raiz, CHAVE_FIXADA)
    try:
        with open(caminho, 'rb') as handle:
            dados = handle.read()
    except OSError as exc:
        raise CapturaInvalida(f'chave pública fixada ilegível: {exc}') from None
    try:
        texto = dados.decode('ascii')
    except UnicodeDecodeError:
        raise CapturaInvalida('a chave pública fixada não é ASCII') from None
    return dados, texto, hashlib.sha256(dados).hexdigest()


def _entrada(registro, url=None):
    return {'arquivo': registro['file'], 'sha256': registro['sha256'], 'url': url or registro['url'],
            'obtido_em': registro['finished_at']}


def capturar(entrada, saida, raiz, agora_fn=fetch.utc_now, obter=obter_pela_rede, chave=None, monitor=None,
             historico=None, pausa=0.0, dormir=time.sleep, prazo_total=PRAZO_TOTAL):
    """Capture every source and write ``captura.json`` and ``manifesto.json`` into ``saida`` (a new directory).

    ``entrada``: the parsed ``--estavel`` document (``esquema`` 1, ``trivy_versao`` and ``unidades`` as in the
    detector's manifest, with each file path absolute or relative to ``raiz``). Returns the process exit status.
    """
    if os.path.exists(saida):
        raise CapturaInvalida(f'{saida} já existe')
    unidades = _unidades(entrada, raiz)
    dados_chave, texto_chave, sha_chave = _chave_fixada(raiz, chave)
    iniciada = _instante(agora_fn)
    os.makedirs(saida)
    cap = Capturador(saida, obter, agora_fn, pausa, dormir, prazo_total)
    try:
        return _capturar(cap, entrada, unidades, saida, agora_fn, dados_chave, texto_chave, sha_chave, iniciada,
                         monitor, historico, raiz, chave or os.path.join(raiz, CHAVE_FIXADA))
    except CapturaInvalida as exc:       # what was read stays as evidence; no manifest
        fetch.write_file(os.path.join(saida, 'captura.json'), (json.dumps(
            {'esquema': 1, 'ferramenta': 'tools/wolfi_monitor/captura', 'versao': __version__, 'iniciada_em': iniciada,
             'erro': str(exc), 'registros': cap.registros}, ensure_ascii=False, indent=1) + '\n').encode('utf-8'))
        raise


def _capturar(cap, entrada, unidades, saida, agora_fn, dados_chave, texto_chave, sha_chave, iniciada, monitor,
              historico, raiz, caminho_chave):
    manifesto = {'esquema': 1, 'trivy_versao': entrada['trivy_versao'], 'unidades': unidades}
    # Wolfi: secdb, signed indexes and the channel's key (essential)
    secdb, corpo = cap.get('secdb', 'wolfi_secdb', URL_SECDB)
    _essencial(secdb, corpo)
    manifesto['secdb'] = _entrada(secdb)
    fetch.write_file(os.path.join(saida, 'files', 'wolfi-signing.rsa.pub'), dados_chave)
    manifesto['chave'] = {'arquivo': os.path.join('files', 'wolfi-signing.rsa.pub'), 'sha256': sha_chave,
                          'url': f'repo:{CHAVE_FIXADA}'}
    servida, corpo_chave = cap.get('chave-servida', 'wolfi_signing_key', URL_CHAVE)
    chave_servida = {'estado': 'NAO_LIDA'} if corpo_chave is None else {
        'estado': 'IGUAL' if corpo_chave == dados_chave else 'DIFERENTE', 'sha256': servida['sha256']}
    manifesto['indice'] = {}
    assinaturas = {}
    for arq in detecta_diaria.ARQUITETURAS:
        indice, bruto = cap.get(f'apkindex-{arq}.tar.gz', 'wolfi_apkindex', URL_INDICE.format(arq=arq),
                                meta={'arch': arq})
        _essencial(indice, bruto)
        try:
            lido = apkindex.read(bruto)
            resultado = apkindex.verify(bruto, lido, texto_chave)
        except apkindex.IndexFormatError as exc:
            raise CapturaInvalida(f'APKINDEX {arq}: {exc}') from None
        assinaturas[arq] = {k: resultado.get(k) for k in ('verified', 'key_name', 'algorithm', 'reason')}
        if not resultado['verified']:
            raise CapturaInvalida(f'APKINDEX {arq}: a assinatura não confere com a chave fixada do repositório')
        manifesto['indice'][arq] = _entrada(indice)
    manifesto['fonte_indice'] = BASE_WOLFI
    # vendor documents of the families of the units
    fornecedores, falhas_fornecedor, tentados = {}, [], set()
    familias = {}
    for u in unidades:
        fam = detecta_diaria.familia(u['unidade'])
        if fam is None:
            raise CapturaInvalida(f'unidade sem família conhecida: {u["unidade"]}')
        familias.setdefault(fam[0], set()).add(fam[1])
    for nome in sorted(familias):
        for linha in sorted(familias[nome]):
            for chave_doc, rotulo, url, texto in fornecedor_fontes(nome, linha):
                if (nome, chave_doc) in tentados:     # a document two lines share is asked once, ok or failed
                    continue
                tentados.add((nome, chave_doc))
                registro, corpo = cap.get(rotulo, f'vendor_{nome}', url, meta={'familia': nome, 'linha': linha})
                if corpo is None:
                    falhas_fornecedor.append(rotulo)
                    continue
                fornecedores.setdefault(nome, {})[chave_doc] = {
                    **_entrada(registro, url), **({'formato': 'texto'} if texto else {})}
    manifesto['fornecedores'] = fornecedores
    if monitor:
        manifesto['monitor'] = _declarado(monitor, raiz, 'monitor')
    if historico:
        manifesto['historico_receitas'] = _historico(historico)
    # the CVE Records of the findings the detection will read
    manifesto['registros_cve'] = {}
    ids, ghsas, pedidos_apk = _ids_da_deteccao(manifesto, saida, agora_fn, caminho_chave)
    falhas_cve, corpos_cve = [], {}
    for identificador in ids:
        registro, corpo = cap.get(f'cve-{identificador.lower()}.json', 'cve_record', URL_CVE.format(id=identificador),
                                  meta={'cve': identificador})
        if corpo is None:
            falhas_cve.append(identificador)
            manifesto['registros_cve'][identificador] = {'falha': registro['outcome'], 'url': registro['url'],
                                                         'obtido_em': registro['finished_at']}
        else:
            corpos_cve[identificador] = corpo
            manifesto['registros_cve'][identificador] = _entrada(registro)
    # the GHSA advisories of the findings, only for the CVE each one names (``alias_ghsa``)
    falhas_ghsa, nao_localizados = _registros_ghsa(cap, manifesto, ghsas, corpos_cve, agora_fn)
    # the owner APKs of the npm components whose fix neither the secdb nor identity gives (``embutidos``)
    falhas_apk, apks_pedidos = _apks_dono(cap, manifesto, pedidos_apk)
    captura = {'esquema': 1, 'ferramenta': 'tools/wolfi_monitor/captura', 'versao': __version__,
               'hosts_permitidos': sorted(HOSTS), 'iniciada_em': iniciada, 'concluida_em': _instante(agora_fn),
               'chave_fixada': {'caminho': CHAVE_FIXADA, 'sha256': sha_chave, 'chave_servida': chave_servida},
               'assinaturas': assinaturas, 'registros': cap.registros,
               'resumo': {'registros': len(cap.registros), 'falhas_de_fornecedor': falhas_fornecedor,
                          'falhas_de_cve': falhas_cve, 'cves_pedidos': len(ids), 'ghsa_pedidos': len(ghsas),
                          'falhas_de_ghsa': falhas_ghsa, 'ghsa_nao_localizados': nao_localizados,
                          'apks_pedidos': apks_pedidos, 'falhas_de_apk': falhas_apk}}
    fetch.write_file(os.path.join(saida, 'captura.json'),
                     (json.dumps(captura, ensure_ascii=False, indent=1) + '\n').encode('utf-8'))
    fetch.write_file(os.path.join(saida, 'manifesto.json'),
                     (json.dumps(manifesto, ensure_ascii=False, indent=1) + '\n').encode('utf-8'))
    return COM_FALHAS if falhas_fornecedor or falhas_cve or falhas_ghsa or falhas_apk else 0


def _registro_cve(corpo):
    try:
        return json.loads(corpo) if corpo is not None else None
    except ValueError:
        return None


def _registros_ghsa(cap, manifesto, ghsas, corpos_cve, agora_fn):
    """Read the advisory-database file of each GHSA of ``ghsas`` (GHSA id -> the CVEs of the same finding key, which
    only locate the file) into ``manifesto['registros_ghsa']``; ``(failed, not located)``, both lists of GHSA ids.

    All files are read at one commit, the head of ``main`` the Atom feed names; without it nothing is read and every GHSA
    is a failed capture. A file is the first one found, by month and then by folder; a GHSA whose every request answered
    404 (or that no CVE of its key could locate) is not located; any other failure is a failed capture."""
    manifesto['registros_ghsa'] = {}
    falhas, nao_localizados = [], []
    if not ghsas:
        return falhas, nao_localizados
    cabeca, corpo_cabeca = cap.get('advisory-database-main.atom', 'advisory_database_head', alias_ghsa.URL_CABECA)
    commit = alias_ghsa.commit_do_atom(corpo_cabeca)
    if commit:
        manifesto['advisory_database'] = {**_entrada(cabeca), 'commit': commit}
    else:
        manifesto['advisory_database'] = {'falha': cabeca['outcome'] if corpo_cabeca is None else 'sem_commit',
                                          'url': cabeca['url'], 'obtido_em': cabeca['finished_at']}
    for ghsa, cves in ghsas.items():
        if not commit:
            falhas.append(ghsa)
            manifesto['registros_ghsa'][ghsa] = {'falha': 'advisory_database_head', 'url': cabeca['url'],
                                                 'obtido_em': cabeca['finished_at']}
            continue
        meses = sorted({m for cve in cves for m in alias_ghsa.meses_de_publicacao(_registro_cve(corpos_cve.get(cve)))})
        tentativas, achado = [], None
        for mes in meses:
            for pasta in alias_ghsa.PASTAS:
                registro, corpo = cap.get(f'adb-{ghsa.lower()}-{pasta}-{mes.replace("-", "")}.json', 'ghsa_record',
                                          alias_ghsa.url_do_arquivo(commit, pasta, mes, ghsa),
                                          meta={'ghsa': ghsa, 'localizadores': cves})
                tentativas.append(registro)
                if corpo is not None:
                    achado = registro
                    break
            if achado:
                break
        if achado:
            manifesto['registros_ghsa'][ghsa] = {**_entrada(achado), 'commit': commit}
            continue
        transporte = [r['outcome'] for r in tentativas if r['outcome'] != 'http_404']
        (falhas if transporte else nao_localizados).append(ghsa)
        ultimo = tentativas[-1] if tentativas else cabeca
        manifesto['registros_ghsa'][ghsa] = {
            'falha': transporte[0] if transporte else 'nao_localizado', 'url': ultimo['url'],
            'obtido_em': ultimo['finished_at'], 'tentativas': [r['url'] for r in tentativas], 'localizadores': cves}
    return falhas, nao_localizados


def _apks_dono(cap, manifesto, pedidos):
    """Read each owner APK of ``pedidos`` (``{arch: [(name, version)]}``, ``detecta_diaria.pedidos_de_apk``) from the
    channel into ``manifesto['apks_dono']`` (``{arch: {name: {version: entry}}}``); ``(failed, asked)``, the failed ones
    as ``"arch name version"``. The file is named by a digest of the name and version (a Wolfi version may hold
    characters a label cannot). An APK is bound to the signed index by the detector, never trusted here."""
    manifesto['apks_dono'], falhas, total = {}, [], 0
    for arq, pares in pedidos.items():
        for nome, versao in pares:
            if not embutidos.url_valida(nome, versao):
                raise CapturaInvalida(f'APK dono {arq} {nome} {versao}: nome ou versão fora do formato')
            total += 1
            resumo = hashlib.sha256(f'{nome}={versao}'.encode()).hexdigest()[:24]
            registro, corpo = cap.get(f'apk-{arq}-{resumo}.apk', 'wolfi_apk', f'{BASE_WOLFI}/{arq}/{nome}-{versao}.apk',
                                      meta={'arch': arq, 'pacote': nome, 'versao': versao})
            destino = manifesto['apks_dono'].setdefault(arq, {}).setdefault(nome, {})
            if corpo is None:
                falhas.append(f'{arq} {nome} {versao}')
                destino[versao] = {'falha': registro['outcome'], 'url': registro['url'],
                                   'obtido_em': registro['finished_at']}
            else:
                destino[versao] = _entrada(registro)
    return falhas, total


def _essencial(registro, corpo):
    if corpo is None:
        raise CapturaInvalida(f'fonte essencial não lida: {registro["label"]} ({registro["outcome"]})')


def _unidades(entrada, raiz):
    if not isinstance(entrada, dict) or entrada.get('esquema') != 1 or not isinstance(entrada.get('unidades'), list) \
            or not entrada['unidades'] or not isinstance(entrada.get('trivy_versao'), str):
        raise CapturaInvalida('--estavel: documento fora do esquema 1, sem unidades ou sem trivy_versao')
    unidades = json.loads(json.dumps(entrada['unidades']))     # a copy: the input is never changed
    for u in unidades:
        for membro in u.get('membros') or []:
            for plataforma in (membro.get('plataformas') or {}).values():
                for chave in ('sbom', 'trivy'):
                    ref = plataforma.get(chave)
                    if not isinstance(ref, dict) or not isinstance(ref.get('arquivo'), str):
                        raise CapturaInvalida(f'--estavel: {u.get("unidade")}/{membro.get("membro")} sem {chave}')
                    ref['arquivo'] = os.path.abspath(ref['arquivo'] if os.path.isabs(ref['arquivo'])
                                                     else os.path.join(raiz, ref['arquivo']))
    return unidades


def _declarado(caminho, raiz, rotulo):
    caminho = os.path.abspath(caminho if os.path.isabs(caminho) else os.path.join(raiz, caminho))
    try:
        with open(caminho, 'rb') as handle:
            dados = handle.read()
    except OSError as exc:
        raise CapturaInvalida(f'{rotulo}: {exc}') from None
    return {'arquivo': caminho, 'sha256': hashlib.sha256(dados).hexdigest()}


def _historico(caminho):
    try:
        with open(caminho, encoding='utf-8') as handle:
            dados = json.load(handle)
    except (OSError, ValueError) as exc:
        raise CapturaInvalida(f'--historico: {exc}') from None
    if not isinstance(dados, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in dados.items()):
        raise CapturaInvalida('--historico: esperado {origem: instante UTC}')
    return dados


def _ids_da_deteccao(manifesto, saida, agora_fn, caminho_chave):
    """``(cves, ghsas, owner APKs)``: the CVE ids whose record the detector will read, every finding of the very platforms the
    detector builds (the feed's and the subpackages' derived ones), so the two never disagree; and each GHSA id of those
    findings with the CVE ids of the same finding key (member, architecture, package, installed and fixed versions,
    scanner class), which only locate its advisory file. The feed's severity does not choose: only the official record
    can say that a finding the feed rates LOW is CRITICAL. The owner APKs are the ones the embedded reading of those
    findings needs (``detecta_diaria.pedidos_de_apk``), from the same entries."""
    caminho = os.path.join(saida, '.manifesto-parcial.json')
    fetch.write_file(caminho, (json.dumps({**manifesto, 'registros_cve': {}}) + '\n').encode('utf-8'))
    try:
        catalogo = {u['unidade']: tuple(m['membro'] for m in u['membros']) for u in manifesto['unidades']}
        agora = agora_fn()
        entradas = detecta_diaria.carregar(caminho, agora, catalogo, caminho_chave)
    except (detecta_diaria.EntradaInvalida, apkindex.IndexFormatError, ValueError, KeyError, OSError) as exc:
        raise CapturaInvalida(f'as entradas estáveis não carregam no detector: {exc}') from None
    finally:
        os.unlink(caminho)
    ids, ghsas = set(), {}
    pedidos_apk = detecta_diaria.pedidos_de_apk(entradas)
    for _, plataformas in entradas['unidades'].values():
        for plataforma in plataformas:
            ids |= {a['id'] for a in plataforma.achados if severidade.eh_cve(a['id'])}
            por_chave = {}
            for a in plataforma.achados:
                por_chave.setdefault(_chave_local(a), set()).add(a['id'])
            for a in plataforma.achados:
                if alias_ghsa.eh_ghsa(a['id']):
                    ghsas.setdefault(a['id'], set()).update(i for i in por_chave[_chave_local(a)]
                                                            if severidade.eh_cve(i))
    return sorted(ids), {g: sorted(c) for g, c in sorted(ghsas.items())}, pedidos_apk


def _chave_local(achado):
    """The key of a finding inside one platform (the member and the architecture are the platform's)."""
    return tuple(achado.get(k) for k in ('pacote', 'instalada', 'corrigida', 'classe_trivy'))


def main(argv=None, obter=obter_pela_rede, agora_fn=fetch.utc_now):
    analisador = argparse.ArgumentParser(
        prog='python -m tools.wolfi_monitor.captura',
        description='Captura das fontes oficiais da detecção diária (D21, D21-R1, #215).')
    analisador.add_argument('--estavel', required=True,
                            help='JSON das unidades stable: esquema 1, trivy_versao e unidades (SBOM e Trivy por arquivo e SHA-256)')
    analisador.add_argument('--saida', required=True, help='diretório novo: captura.json, manifesto.json e files/')
    analisador.add_argument('--raiz', default='.', help='raiz do repositório (chave fixada e caminhos relativos)')
    analisador.add_argument('--chave', help='chave pública fixada (padrão: a do repositório)')
    analisador.add_argument('--monitor', help='relatorio.json do monitor do #30, de menos de 24 horas (opcional)')
    analisador.add_argument('--historico', help='JSON {origem: instante UTC do commit de remoção} (opcional)')
    analisador.add_argument('--pausa', type=float, default=0.0, help='segundos entre dois GETs')
    analisador.add_argument('--prazo-total', type=float, default=PRAZO_TOTAL,
                            help='segundos para a captura inteira; depois dele cada GET é recusado e registrado')
    args = analisador.parse_args(argv)
    try:
        with open(args.estavel, encoding='utf-8') as handle:
            entrada = json.load(handle)
        return capturar(entrada, args.saida, os.path.abspath(args.raiz), agora_fn, obter, args.chave, args.monitor,
                        args.historico, args.pausa, prazo_total=args.prazo_total)
    except (CapturaInvalida, OSError, ValueError) as exc:
        print(f'erro de captura: {exc}', file=sys.stderr)
        return ENTRADA_INVALIDA


if __name__ == '__main__':
    sys.exit(main())
