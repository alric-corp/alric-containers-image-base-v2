"""Daily read-only detection for the self-healing of D21 (#215): one recommended action per stable unit.

For each unit of the catalog, one at a time, it reads the SBOMs of the release in stable and the
Trivy reports over them (the current feed), classifies each finding with the classifier of #111
(injected, never copied), maps language findings to their owner APK by the SBOM (``sbom_dono``,
D23 item 6), checks the vendor's official release data and the Wolfi monitor (#30), and gives the
D21 action:

- ``RELEASE_NOVA``: a CRITICAL/HIGH finding whose fix is installable from Wolfi (D7 chain);
- ``ROTA_ALTERNATIVA``: a fix exists at the vendor and not in Wolfi (CRITICAL/HIGH: at once; MEDIUM/LOW: with the
  window of up to 72 hours, D21-R1), or Wolfi removed the recipe of the unit's runtime (the count is
  ``dado_seletor``'s, for #216, which applies the policy: this tool recommends and never decides a swap);
- ``REGISTRAR``: no fix announced: the feed has no fixed version, or the vendor's line has no release
  that carries it (keep stable, record; D21 asks for a notice after 30 days);
- ``SAIDA``: the vendor no longer supports the unit's line (exit by date);
- ``NENHUMA``: no CRITICAL/HIGH finding and a supported line;
- ``INDETERMINADO``: an input is missing, stale or does not prove what the action needs;
- ``SEM_RELEASE_STABLE``: the catalog unit has no release in stable in the input.

The APKs of the SBOM are mapped to their source package (origin) by the verified APKINDEX, and every CVE the secdb
of the origin lists above the installed version of a subpackage becomes a finding of that subpackage
(``subpacotes``; the feed alone never sees them: Trivy looks the secdb up by the binary name). A platform whose
APKs cannot all be mapped, or whose subpackages were not evaluated, is ``INDETERMINADO``, never clean.

A unit of the input must bring exactly its catalog members on both architectures (``cobertura``): a
member or architecture missing, repeated or of another unit is refused, never read as "no finding".

D21-R1 (#214, 7121125225): the class of a finding is its **official severity** (``severidade``: the CVE Record
of cve.org, with its source and hash), never the feed's: CRITICAL/HIGH is ``imediata``, MEDIUM/LOW is ``72h``, and an
unknown severity is ``INDETERMINADA`` (never "below HIGH", never a swap). The window of ``72h`` starts only at an
instant an official source proves for the fix (the vendor's publication date of the release that carries it);
without that proof it is ``NAO_INICIADA`` and no instant is invented. The output format is in ``DETECTOR.md``.

A GHSA finding whose advisory names exactly one CVE (``alias_ghsa``: the GitHub Advisory Database's own record, at a pinned
commit) that is a finding of the very same key (member, architecture, package, installed and fixed versions, scanner
class) is the same flaw: it leaves the findings of the unit for ``unidos_por_alias``, and the CVE's finding, rated by its
CVE Record, is the one that counts. Any other GHSA finding keeps its classification and only gains ``alias_cve``.

The unit's action is the first of ``PRECEDENCIA`` among its findings and triggers; every finding keeps
its own action. The tool recommends only: no dispatch, no AWS, no write other than its two output
files. The vendor rules generalize ``pipeline/scripts/node_freshness.py`` (which stays untouched) to
Node, .NET, Go, Java (Temurin) and Python, over documents captured elsewhere: this module never
reaches the network.

Rules for one CRITICAL/HIGH finding (``_acao``), with the Wolfi side from the class of #111 (for a
language finding, from the class of the owner APK version ``sbom_dono`` derives) and the vendor side
from the official release data of the unit's line:

- runtime already on an alternative route (a Factory ``image-base-*`` package other than the CA
  anchors): vendor fixed -> ROTA_ALTERNATIVA (a version bump, D19); vendor without fix -> REGISTRAR;
- Wolfi installable -> RELEASE_NOVA; Wolfi without proof (no owner, stale or absent index...) -> INDETERMINADO;
- Wolfi declares the origin not affected, no fix announced, or a base package (only Wolfi fixes it)
  -> REGISTRAR;
- runtime finding not installable in Wolfi: vendor fixed in the line -> ROTA_ALTERNATIVA with the
  72-hour trigger; vendor without fix, or fix only on another line -> REGISTRAR; vendor unread -> INDETERMINADO.

Per unit, on top of the findings: a runtime origin whose recipe the monitor reports removed
(``not_found``/``successor_unproven``) -> ROTA_ALTERNATIVA with its trigger; a vendor line unsupported
at the informed instant -> SAIDA; an unread vendor line, unknown support or an origin the monitor did
not map -> INDETERMINADO.

Not covered: the capture of the vendor documents (signature checks of node_freshness stay with the
capture); a fix the vendor shipped while the feed announces no fixed version (the vendor is consulted
only with the version the feed or the owner's secdb gives); the Python fix inside a ``_git`` snapshot
after the release; the Temurin end of support (the Adoptium API has no date); findings below HIGH
(counted, not acted on); exceptions of CL-14 §9.4.
"""
import argparse
import collections
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import date, datetime, timedelta
import hashlib
import html
import importlib
import json
import os
import re
import sys

from . import alias_ghsa, apkindex, dado_seletor, embutidos, fetch, sbom_dono, severidade, subpacotes

RELEASE_NOVA, ROTA_ALTERNATIVA, REGISTRAR, SAIDA = 'RELEASE_NOVA', 'ROTA_ALTERNATIVA', 'REGISTRAR', 'SAIDA'
NENHUMA, INDETERMINADO, SEM_RELEASE_STABLE = 'NENHUMA', 'INDETERMINADO', 'SEM_RELEASE_STABLE'
PRECEDENCIA = (SAIDA, ROTA_ALTERNATIVA, RELEASE_NOVA, INDETERMINADO, REGISTRAR, NENHUMA)
SEVERIDADES = ('CRITICAL', 'HIGH')
ARQUITETURAS = ('x86_64', 'aarch64')
PLATAFORMA = {'x86_64': 'linux/amd64', 'aarch64': 'linux/arm64'}
IDADE_MAXIMA = timedelta(hours=24)          # the age node_freshness accepts for a vendor capture
CORRIGIDO, SEM_CORRECAO, SO_EM_OUTRA_LINHA = 'CORRIGIDO', 'SEM_CORRECAO', 'SO_EM_OUTRA_LINHA'
# the document of each vendor source that dates the releases (the start of the window, D21-R1)
FONTE_DA_DATA = {'node': 'index', 'go': 'historico', 'dotnet': 'releases', 'python': 'releases', 'java': 'latest'}
FORMATO_DADOS = 4     # 1: e942f520; 2: official severity, window state and sources; 3: GHSA joined by alias; 4: npm
                      # components read from the owner APKs (``embutido``); all additive, ``esquema`` stays 1
GRAVE, LEVE = 'GRAVE', 'LEVE'          # the policy class of a finding by its official severity; else INDETERMINADA
# Wolfi side of one finding, from the class of the #111 classifier (CL-14 §9.2)
INSTALAVEL, NAO_INSTALAVEL, SEM_PROVA, NAO_AFETADO = 'INSTALAVEL', 'NAO_INSTALAVEL', 'SEM_PROVA', 'NAO_AFETADO'
_DO_CL14 = {'ANUNCIADA_INSTALAVEL': INSTALAVEL, 'ANUNCIADA_NAO_INSTALAVEL': NAO_INSTALAVEL,
            'EXCECAO_VIGENTE': NAO_INSTALAVEL, 'ANUNCIADA_SEM_PROVA': SEM_PROVA, 'SEM_CORRECAO': SEM_CORRECAO}
_FAMILIAS = (
    (re.compile(r'dotnet(\d+)'), 'dotnet', lambda m: (f'{m[1]}.0', (f'dotnet-{m[1]}',))),
    (re.compile(r'go(\d+)-(\d+)'), 'go', lambda m: (f'{m[1]}.{m[2]}', (f'go-{m[1]}.{m[2]}',))),
    (re.compile(r'java(\d+)'), 'java', lambda m: (m[1], (f'openjdk-{m[1]}',))),
    (re.compile(r'nodejs(\d+)'), 'node', lambda m: (m[1], (f'nodejs-{m[1]}',))),
    (re.compile(r'python(\d+)-(\d+)'), 'python', lambda m: (f'{m[1]}.{m[2]}', (f'python-{m[1]}.{m[2]}',))),
)


# A Factory package (pipeline/melange, ``image-base-*``) other than the CA anchors is the runtime of an
# alternative route (route A of Node 22 today; the .NET of #205 and the routes of #217 tomorrow, whatever
# their names). Assumption named here: a new Factory package that is not a runtime must join this set.
FABRICA, FABRICA_NAO_RUNTIME = 'image-base-', frozenset({'image-base-ca-certificates'})


def _da_fabrica(origem):
    return isinstance(origem, str) and origem.startswith(FABRICA) and origem not in FABRICA_NAO_RUNTIME


class EntradaInvalida(ValueError):
    """An input is missing, altered or not in the expected form; nothing is invented in its place."""


class ClassificadorIndisponivel(RuntimeError):
    """The classifier of #111 is not importable from this tree."""


def familia(unidade):
    """``(family, vendor line, runtime origins)`` of a catalog unit, or None when no rule knows it."""
    for padrao, nome, partes in _FAMILIAS:
        m = padrao.fullmatch(unidade)
        if m:
            linha, origens = partes(m)
            return nome, linha, origens
    return None


def _numeros(texto):
    return sbom_dono.upstream(texto)


def _instante(texto):
    return dado_seletor.instante(texto)


def _fresco(documento, agora):
    """None when the capture is fresh at ``agora``; else the reason."""
    try:
        obtido = _instante(documento.get('obtido_em'))
    except (ValueError, AttributeError):
        return 'captura sem instante UTC'
    if not timedelta(0) <= agora - obtido <= IDADE_MAXIMA:
        return (f'captura de {documento.get("obtido_em")} fora da janela de {IDADE_MAXIMA} '
                f'até {agora:%Y-%m-%dT%H:%M:%SZ}')
    return None


# --- vendor lines (generalization of node_freshness.evaluate) ---------------------------------------
def linha_do_fornecedor(nome, linha, docs, agora):
    """The releases of one vendor line, its support at ``agora`` and the sources, or INDETERMINADO.

    A document given for one line (``<key>:<line>``, e.g. ``latest:25`` of Temurin or ``releases:10.0`` of
    .NET, whose sources are per line) takes the place of the generic ``<key>`` for that line.
    """
    exigidos = {'node': ('index', 'schedule'), 'go': ('dl', 'historico'), 'dotnet': ('releases', 'indice'),
                'python': ('releases', 'ciclo'), 'java': ('latest', 'disponiveis')}[nome]
    docs = {k: (docs or {}).get(f'{k}:{linha}') or (docs or {}).get(k) for k in exigidos}
    faltam = [k for k in exigidos if docs[k] is None]
    if faltam:
        return {'estado': INDETERMINADO, 'motivo': f'fonte do fornecedor ausente: {", ".join(faltam)}'}
    for chave in exigidos:
        motivo = _fresco(docs[chave], agora)
        if motivo:
            return {'estado': INDETERMINADO, 'motivo': f'{chave}: {motivo}'}
    try:
        releases, suporte = {'node': _node, 'go': _go, 'dotnet': _dotnet, 'python': _python, 'java': _java}[nome](
            linha, {k: docs[k]['documento'] for k in exigidos}, agora)
    except (KeyError, TypeError, ValueError, AttributeError, IndexError, StopIteration) as exc:
        return {'estado': INDETERMINADO, 'motivo': f'fonte do fornecedor ilegível: {type(exc).__name__}: {exc}'}
    if not releases:
        return {'estado': INDETERMINADO, 'motivo': f'a fonte não lista nenhuma release da linha {linha}'}
    return {'estado': 'LIDA', 'familia': nome, 'linha': linha, 'releases': releases, **suporte,
            'fontes': {k: {c: docs[k].get(c) for c in ('url', 'sha256', 'obtido_em')} for k in exigidos}}


def _node(linha, d, agora):
    releases = []
    for entry in d['index']:
        versao = entry['version']
        if re.fullmatch(rf'v{linha}\.\d+\.\d+', versao):
            if type(entry.get('security')) is not bool:
                raise ValueError(f'{versao} sem campo security booleano')
            releases.append({'versao': versao[1:], 'data': entry['date'], 'seguranca': entry['security']})
    fim = (d['schedule'].get(f'v{linha}') or {}).get('end')
    if fim is None:
        return releases, {'suportada': None, 'fim_suporte': None, 'base_suporte': f'v{linha} fora do calendário'}
    return releases, {'suportada': agora.date() <= date.fromisoformat(fim), 'fim_suporte': fim,
                      'base_suporte': 'schedule.json do Node.js (end)'}


def _go(linha, d, agora):
    texto = re.sub(r'\s+', ' ', html.unescape(re.sub(r'<[^>]+>', ' ', d['historico'])))
    notas = {m.group(1): (m.group(2), m.group(3)) for m in
             re.finditer(r'(go\d+\.\d+(?:\.\d+)?) \(released (\d{4}-\d{2}-\d{2})\)\s*(includes [^.]*|[^.]*)', texto)}
    releases = []
    for entry in d['dl']:
        versao = entry['version']
        if entry.get('stable') is True and re.fullmatch(rf'go{re.escape(linha)}\.\d+', versao):
            data, nota = notas.get(versao, (None, ''))
            releases.append({'versao': versao[2:], 'data': data,
                             'seguranca': ('security' in nota) if data else None})
    maiores = sorted({tuple(map(int, m.group(1, 2))) for m in
                      (re.fullmatch(r'go(\d+)\.(\d+)(?:\.0)?', e['version']) for e in d['dl'] if e.get('stable'))
                      if m})
    atual = tuple(map(int, linha.split('.')))
    novas = [(v, notas.get(f'go{v[0]}.{v[1]}.0', notas.get(f'go{v[0]}.{v[1]}', (None,)))[0])
             for v in maiores if v > atual]
    datadas = sorted(d2 for _, d2 in novas if d2)
    if len(novas) >= 2 and len(datadas) >= 2:
        fim = datadas[1]
        return releases, {'suportada': agora.date() < date.fromisoformat(fim), 'fim_suporte': fim,
                          'base_suporte': 'política do Go: suporte até haver duas versões maiores mais novas'}
    return releases, {'suportada': True if len(novas) < 2 else None, 'fim_suporte': None,
                      'base_suporte': 'política do Go: menos de duas versões maiores mais novas'}


def _dotnet(linha, d, agora):
    releases = [{'versao': r['release-version'], 'data': r['release-date'], 'seguranca': bool(r['security']),
                 'sdks': [s['version'] for s in r.get('sdks') or []],
                 'cves': [c['cve-id'] for c in r.get('cve-list') or []]} for r in d['releases']['releases']]
    canal = next(c for c in d['indice']['releases-index'] if c['channel-version'] == linha)
    fim = canal.get('eol-date')
    suportada = canal.get('support-phase') != 'eol' and (fim is None or agora.date() < date.fromisoformat(fim))
    return releases, {'suportada': suportada, 'fim_suporte': fim,
                      'base_suporte': f'releases-index do .NET: {canal.get("support-phase")}'}


def _python(linha, d, agora):
    releases = [{'versao': r['name'].split()[1], 'data': r['release_date'][:10], 'seguranca': None}
                for r in d['releases'] if re.fullmatch(rf'Python {re.escape(linha)}\.\d+', r['name'])]
    ciclo = d['ciclo'][linha]
    return releases, {'suportada': ciclo['status'] != 'end-of-life', 'fim_suporte': ciclo.get('end_of_life'),
                      'base_suporte': f'release-cycle do Python: {ciclo["status"]}'}


def _java(linha, d, agora):
    ultimo = d['latest'][0]
    versao = ultimo['release_name'].removeprefix('jdk-').split('+')[0]
    if _numeros(versao)[:1] != (int(linha),):
        raise ValueError(f'a GA mais nova ({versao}) não é da linha {linha}')
    disponiveis = d['disponiveis']
    suportada = (int(linha) in disponiveis['available_lts_releases']
                 or int(linha) == disponiveis['most_recent_feature_release'])
    # ``updated_at`` is when the binary of the newest GA was last updated, not when the release that carries a fix was
    # published (a fix shipped in an older release is dated later by it): it is kept as a reference and never as proof
    # of the start of a window (review 2, P2-2 of PR #284)
    return [{'versao': versao, 'data': None, 'seguranca': None,
             'data_referencia': ultimo['binary']['updated_at'],
             'nota_data': 'a API do Adoptium só dá o updated_at do binário da GA mais nova, que não prova quando a '
                          'correção ficou disponível'}], {
        'suportada': suportada, 'fim_suporte': None,
        'base_suporte': 'Adoptium: LTS disponível ou a feature release mais recente (sem data de fim na API)'}


def correcao_no_fornecedor(linha_lida, necessaria, vulnerabilidade):
    """The first vendor release of the line at or above ``necessaria`` (dotted numbers), with its date.

    For .NET the Wolfi version is the SDK of one feature band (10.0.1xx), so the comparison is over the
    SDKs of the same band; the release's own CVE list confirms the id when it lists it.
    """
    if linha_lida.get('estado') != 'LIDA':
        return {'estado': INDETERMINADO, 'motivo': linha_lida.get('motivo')}
    if not necessaria:
        return {'estado': INDETERMINADO, 'motivo': 'versão corrigida ilegível'}
    candidatas = []
    for r in linha_lida['releases']:
        if linha_lida['familia'] == 'dotnet':
            sdks = [_numeros(s) for s in r['sdks'] if _numeros(s)[:3] and _numeros(s)[2] // 100 == necessaria[2] // 100]
            if any(s >= necessaria for s in sdks):
                candidatas.append(r)
        elif _numeros(r['versao']) >= necessaria:
            candidatas.append(r)
    if not candidatas:
        return {'estado': SEM_CORRECAO, 'motivo': f'nenhuma release da linha {linha_lida["linha"]} chega a '
                                                  f'{".".join(map(str, necessaria))}'}
    primeira = min(candidatas, key=lambda r: (r['data'] or '9999', _numeros(r['versao'])))
    documento = FONTE_DA_DATA[linha_lida['familia']]
    fonte = {'documento': documento, **{k: ((linha_lida.get('fontes') or {}).get(documento) or {}).get(k)
                                         for k in ('url', 'sha256', 'obtido_em')}}
    if primeira['data'] is None:
        # the fix exists in the vendor's line, but the source does not date its release: no proof of the start
        instante = {'estado': 'SEM_PROVA', 'fonte': fonte,
                    'motivo': primeira.get('nota_data') or f'a fonte do fornecedor não data a release {primeira["versao"]}'}
        if primeira.get('data_referencia'):
            instante['referencia_nao_provada'] = primeira['data_referencia']
    else:
        instante = {'estado': 'PROVADO', 'publicada': primeira['data'], 'fonte': fonte,
                    'base': f'data de publicação da release {primeira["versao"]} na fonte oficial do fornecedor'}
    saida = {'estado': CORRIGIDO, 'versao': primeira['versao'], 'publicada': primeira['data'],
             'seguranca': primeira['seguranca'], 'instante': instante}
    if 'cves' in primeira:
        saida['cve_listada_pelo_fornecedor'] = vulnerabilidade in primeira['cves']
    return saida


def frescor(linha_lida, instalada):
    """CURRENT, NEWER_RELEASE or NEWER_SECURITY_RELEASE of the installed runtime (node_freshness), informative."""
    if linha_lida.get('estado') != 'LIDA' or not instalada:
        return {'resultado': 'INDETERMINATE', 'motivo': linha_lida.get('motivo') or 'versão instalada desconhecida'}
    alvo = _numeros(instalada)
    if linha_lida['familia'] == 'dotnet':
        novas = [r for r in linha_lida['releases']
                 if any(_numeros(s) > alvo and _numeros(s)[2] // 100 == alvo[2] // 100 for s in r['sdks'])]
    else:
        novas = [r for r in linha_lida['releases'] if _numeros(r['versao']) > alvo]
    lista = [{'versao': r['versao'], 'data': r['data'], 'seguranca': r['seguranca']} for r in novas]
    if not novas:
        return {'resultado': 'CURRENT', 'mais_novas': []}
    if any(r['seguranca'] for r in novas):
        return {'resultado': 'NEWER_SECURITY_RELEASE', 'mais_novas': lista}
    return {'resultado': 'NEWER_RELEASE', 'mais_novas': lista}


# --- the feed: Trivy reports over the SBOM -----------------------------------------------------------
def achados(relatorio, trivy_esperado):
    """The vulnerabilities of one Trivy JSON report (schema 2) of the pinned version, as reported."""
    if not isinstance(relatorio, dict) or relatorio.get('SchemaVersion') != 2:
        raise EntradaInvalida('relatório do Trivy fora do esquema 2')
    versao = (relatorio.get('Trivy') or {}).get('Version')
    if versao != trivy_esperado:
        raise EntradaInvalida(f'relatório do Trivy {versao!r}, esperado {trivy_esperado!r}')
    if relatorio.get('ArtifactType') != 'spdx':
        raise EntradaInvalida('o relatório não é de um SBOM SPDX')
    resultados = relatorio.get('Results')
    sistema_os = (relatorio.get('Metadata') or {}).get('OS') if isinstance(relatorio.get('Metadata'), dict) else None
    if not isinstance(resultados, list) or not isinstance(sistema_os, dict) or sistema_os.get('Family') != 'wolfi' \
            or not any(isinstance(r, dict) and r.get('Class') == 'os-pkgs' and r.get('Type') == 'wolfi'
                       for r in resultados):
        # every real report of a Wolfi SBOM, clean or not, has both; without them nothing proves the scan
        raise EntradaInvalida('o relatório não mostra a varredura dos pacotes do Wolfi (Metadata.OS e resultado '
                              'os-pkgs): um relatório vazio não vale como limpo')
    saida = []
    try:
        for resultado in resultados:
            for v in resultado.get('Vulnerabilities') or []:
                saida.append({'id': v['VulnerabilityID'], 'pacote': v['PkgName'], 'instalada': v['InstalledVersion'],
                              'corrigida': v.get('FixedVersion') or '', 'status': v.get('Status') or '',
                              'severidade': v['Severity'], 'classe_trivy': resultado.get('Class') or '',
                              'tipo_trivy': resultado.get('Type') or '',
                              'purl': (v.get('PkgIdentifier') or {}).get('PURL') or ''})
    except (KeyError, TypeError, AttributeError) as exc:
        raise EntradaInvalida(f'vulnerabilidade sem campo obrigatório no relatório do Trivy: {exc}') from None
    return saida


def sistema(relatorio):
    """``(family, name)`` of the OS Trivy detected in the SBOM, as the report gives them (``achados`` checked it)."""
    return relatorio['Metadata']['OS']['Family'], relatorio['Metadata']['OS'].get('Name') or ''


# --- the classifier port ---------------------------------------------------------------------------
class Classificador:
    """Port: the class of each finding of one member and platform, as CL-14 §9 defines (#111).

    ``classificar(membro, arquitetura, itens, sistema)`` receives the member (``membro``, ``digest``, ``tag``),
    the architecture, a tuple of findings (``id``, ``pacote``, ``instalada``, ``corrigida``, ``status``,
    ``severidade``, ``classe_trivy``, ``tipo_trivy``) and the ``(family, name)`` of the OS of the report, and
    returns, in the same order, ``(class, gap)`` with the names of ``FindingClass`` and ``InstallabilityGap``.
    """

    def classificar(self, membro, arquitetura, itens, sistema=('wolfi', '')):
        raise NotImplementedError


class ClassificadorCl14(Classificador):
    """Adapter to ``DecScanJudge`` of #111, built from its public names; nothing of it is copied here.

    ``indices`` maps each architecture to ``(APKINDEX text, sha256, observed_at)``; ``agora`` is the
    informed instant, used as the judge's clock. ``modulo`` lets a test give a double of the contract;
    by default the names come from ``distroless_factory`` once #111 is integrated.
    """

    def __init__(self, indices, agora, fonte, modulo=None):
        nomes = modulo or _modulo_cl14()
        self._n = nomes
        observacoes = tuple(nomes.observation_from_apkindex(texto, source=fonte, distribution='wolfi',
                                                            architecture=arq, observed_at=obtido, index_sha256=sha)
                            for arq, (texto, sha, obtido) in sorted(indices.items()))
        self._juiz = nomes.DecScanJudge(installability=observacoes, clock=lambda: agora)

    def classificar(self, membro, arquitetura, itens, sistema=('wolfi', '')):
        n = self._n
        imagem = n.ImageCandidate(membro['membro'], membro['digest'], n.BuildTag.parse(membro['tag']))
        varredura = n.PlatformScan(PLATAFORMA[arquitetura], sistema[0], sistema[1], tuple(
            n.ScanFinding(f'sbom-{arquitetura}.spdx.json', i['id'], i['pacote'], i['instalada'], i['corrigida'],
                          i['status'], i['severidade'] or 'UNKNOWN', i['classe_trivy'], i['tipo_trivy'])
            for i in itens))
        classes = self._juiz.classify(n.Environment.DEV, imagem, (varredura,))
        return tuple((str(c.finding_class), None if c.installability_gap is None else str(c.installability_gap))
                     for c in classes)


def _modulo_cl14(importar=importlib.import_module):
    """The public names of #111, or ClassificadorIndisponivel when this tree does not have them yet."""
    try:
        apk_index = importar('distroless_factory.adapters.apk_index')
        scan_policy = importar('distroless_factory.adapters.scan_policy')
        verifier = importar('distroless_factory.adapters.verifier')
        identity = importar('distroless_factory.lifecycle.identity')
        model = importar('distroless_factory.lifecycle.model')
    except ImportError as exc:
        raise ClassificadorIndisponivel(f'classificador do #111 indisponível nesta árvore: {exc}') from None
    if not hasattr(scan_policy, 'FindingClass') or not hasattr(apk_index, 'observation_from_apkindex'):
        raise ClassificadorIndisponivel('o scan_policy desta árvore não tem as classes da CL-14 §9 (#111)')

    class Nomes:
        observation_from_apkindex = staticmethod(apk_index.observation_from_apkindex)
        DecScanJudge = scan_policy.DecScanJudge
        ScanFinding, PlatformScan = verifier.ScanFinding, verifier.PlatformScan
        Environment, ImageCandidate, BuildTag = model.Environment, model.ImageCandidate, identity.BuildTag
    return Nomes


def comparador_apk(importar=importlib.import_module):
    """``(compare, valid)`` of the APK comparator of #111, or ClassificadorIndisponivel."""
    try:
        apk_index = importar('distroless_factory.adapters.apk_index')
        return apk_index.compare_versions, apk_index.valid_version
    except (ImportError, AttributeError) as exc:
        raise ClassificadorIndisponivel(f'comparador de versões APK do #111 indisponível nesta árvore: {exc}') from None


def com_subpacotes(membro, arquitetura, sbom, achados_do_feed, sistema_os, indice, secdb, comparador):
    """A ``Plataforma`` whose APKs carry the origin of the verified APKINDEX and whose findings include the ones
    the secdb of each subpackage's origin gives (``subpacotes``), next to the feed's."""
    compare, valid = comparador
    avaliacao = subpacotes.avaliar(sbom.apks(), indice, secdb, compare, valid, arquitetura,
                                   {(a['id'], a['pacote']) for a in achados_do_feed})
    return Plataforma(membro, arquitetura, sbom.com_origens(avaliacao.origens),
                      tuple(achados_do_feed) + tuple(avaliacao.achados), sistema_os, avaliacao.resumo())


# --- one unit ---------------------------------------------------------------------------------------
@dataclass(frozen=True)
class Plataforma:
    """One member and architecture of a release: the SBOM index and the findings of the feed."""

    membro: dict
    arquitetura: str
    sbom: sbom_dono.IndiceSbom
    achados: tuple
    sistema: tuple = ('wolfi', '')       # (family, name) of the OS of the Trivy report
    subpacotes: dict | None = None       # ``subpacotes.Avaliacao.resumo()``; None = the subpackages were not evaluated


def _acao(wolfi, do_runtime, rota_alternativa, fornecedor):
    """The D21 action of one CRITICAL/HIGH finding (rules in the module docstring)."""
    estado = fornecedor.get('estado')
    if rota_alternativa:                     # the runtime already comes from the vendor: only the vendor fixes it
        return ROTA_ALTERNATIVA if estado == CORRIGIDO else REGISTRAR if estado in (SEM_CORRECAO, SO_EM_OUTRA_LINHA) \
            else INDETERMINADO
    if wolfi == INSTALAVEL:
        return RELEASE_NOVA
    if wolfi == SEM_PROVA:
        return INDETERMINADO
    if wolfi in (NAO_AFETADO, SEM_CORRECAO) or not do_runtime:
        # declared not affected, no fix announced, or a base package that only Wolfi fixes
        return REGISTRAR
    if estado == CORRIGIDO:
        return ROTA_ALTERNATIVA
    if estado in (SEM_CORRECAO, SO_EM_OUTRA_LINHA):
        return REGISTRAR
    return INDETERMINADO


def _no_fornecedor(linha_lida, achado, wolfi, necessaria, correcao_sem_versao):
    """The vendor side of one runtime finding."""
    if wolfi == SEM_CORRECAO:
        return {'estado': SEM_CORRECAO,
                'motivo': 'o feed não anuncia versão corrigida; sem versão, o fornecedor não é consultado'}
    if correcao_sem_versao is not None:
        texto = correcao_sem_versao.motivo
        if texto.startswith(sbom_dono.SO_EM_OUTRA_LINHA) or texto.startswith(sbom_dono.NAO_AFETADO):
            linhas = [v.strip() for v in achado['corrigida'].split(',') if v.strip()]
            mesma = [v for v in linhas if _numeros(v)[:2] == _numeros(achado['instalada'])[:2]]
            if not mesma:
                return {'estado': SO_EM_OUTRA_LINHA,
                        'motivo': f'correções anunciadas: {", ".join(linhas) or "nenhuma"}'}
            necessaria = min(_numeros(v) for v in mesma)
        else:
            return {'estado': INDETERMINADO, 'motivo': texto}
    return correcao_no_fornecedor(linha_lida, necessaria, achado['id'])


def avaliar_unidade(unidade, release, plataformas, classificador, secdb, linha_lida, monitor, historico, agora,
                    severidades=None, wolfi=None, aliases=None):
    """The findings, triggers and action of one unit; ``plataformas`` is a tuple of ``Plataforma``.

    The coverage of the platforms (``cobertura``) is checked by ``detectar`` and by the loader before.
    ``severidades`` maps a finding id to ``severidade.ler``'s answer (the official severity); an id it does not hold,
    or None, is ``NAO_CAPTURADA`` and the policy severity of the finding is ``INDETERMINADA``. ``wolfi`` maps an
    architecture to ``{'indice': apkindex.Index, 'comparador': (compare, valid), 'fonte': {...}}`` to date the
    Wolfi build of an installable fix; without it that datum is absent. ``aliases`` maps a GHSA id to
    ``alias_ghsa.ler``'s answer; a GHSA finding is joined to its CVE's finding only as ``alias_ghsa.unir`` says, and an
    id it does not hold (or None) is ``NAO_CAPTURADO``: the finding stays as it is.
    """
    fam = familia(unidade)
    if fam is None:
        return {'unidade': unidade, 'release': release, 'acao': INDETERMINADO,
                'motivo': 'família da unidade desconhecida'}
    nome, linha, estaticas = fam
    origens_runtime = set(estaticas) | {a.origem or a.nome for p in plataformas for a in p.sbom.apks()
                                        if _da_fabrica(a.origem or a.nome)}
    resultado = {'unidade': unidade, 'release': release, 'familia': nome, 'linha': linha,
                 'fornecedor': {k: linha_lida.get(k) for k in ('estado', 'motivo', 'suportada', 'fim_suporte',
                                                               'base_suporte', 'fontes') if k in linha_lida}}
    itens, gatilhos, contagem_sev, runtime = [], [], {}, {}
    for p in plataformas:
        for apk in p.sbom.apks():
            if (apk.origem or apk.nome) in origens_runtime:
                runtime.setdefault(apk.origem or apk.nome, set()).add(apk.versao)
        for a in p.achados:
            if a['severidade']:
                contagem_sev[a['severidade']] = contagem_sev.get(a['severidade'], 0) + 1
        # every finding is evaluated: the official severity, not the feed's, decides its class, so the feed cannot
        # hide a finding (feed LOW, official CRITICAL, no fix still registers the pending item)
        if not p.achados:
            continue
        diretas = classificador.classificar(p.membro, p.arquitetura, p.achados, sistema=p.sistema)
        if len(diretas) != len(p.achados):
            raise EntradaInvalida('o classificador não devolveu uma classe por achado')
        for achado, (classe, lacuna) in zip(p.achados, diretas):
            itens.append(_avaliar_achado(p, achado, classe, lacuna, classificador, secdb, linha_lida, origens_runtime,
                                         severidades, (wolfi or {}).get(p.arquitetura)))
    # a GHSA finding of the same flaw as a CVE finding of the same key leaves the findings (``alias_ghsa``); the
    # triggers and the actions are taken from what is left, so a joined finding can never act or trigger
    itens, unidos = alias_ghsa.unir(itens, aliases)
    for item in itens:
        if item['acao'] == ROTA_ALTERNATIVA and item['fornecedor'].get('estado') == CORRIGIDO \
                and item['rota_atual'] == 'wolfi':
            gatilhos.append({'achado': item['id'], 'membro': item['membro'], 'arquitetura': item['arquitetura'],
                             **_gatilho_da_correcao(item, agora)})
    receitas = _receitas(runtime, monitor, historico, agora, gatilhos)
    versoes = sorted({_numeros(v) for vs in runtime.values() for v in vs})
    unica = next(iter(runtime.values())).copy().pop() if len(versoes) == 1 and len(runtime) == 1 else None
    problemas_sub = [f'{p.membro["membro"]} {p.arquitetura}: {"subpacotes não avaliados" if p.subpacotes is None else "; ".join(p.subpacotes["problemas"])}'
                     for p in plataformas if p.subpacotes is None or p.subpacotes['estado'] != subpacotes.AVALIADO]
    resultado.update(contagem_por_severidade=dict(sorted(contagem_sev.items())), achados=itens,
                     subpacotes={'estado': INDETERMINADO if problemas_sub else subpacotes.AVALIADO,
                                 'problemas': problemas_sub,
                                 'plataformas': [{'membro': p.membro['membro'], 'arquitetura': p.arquitetura,
                                                  **(p.subpacotes or {'estado': 'NAO_AVALIADO'})}
                                                 for p in plataformas]},
                     unidos_por_alias=unidos,
                     achados_sem_dono=sum(1 for i in itens if i['dono'] == sbom_dono.SEM_DONO), receitas=receitas,
                     contagem_por_severidade_oficial=_contagem_oficial(itens),
                     gatilhos_seletor=gatilhos, runtime={o: sorted(v) for o, v in sorted(runtime.items())},
                     frescor=frescor(linha_lida, unica))
    resultado['acoes'], resultado['acao'] = acoes_da_unidade(itens, receitas, bool(problemas_sub), linha_lida)
    return resultado


def acoes_da_unidade(itens, receitas, subpacotes_indeterminados, linha_lida):
    """``(acoes, acao)`` of one unit: the count of each action of its findings and of the unit's own conditions, and the
    first of ``PRECEDENCIA`` among them (``NENHUMA`` when there is none)."""
    acoes = [i['acao'] for i in itens] + [ROTA_ALTERNATIVA] * len(receitas['removidas'])
    if receitas['estado'] == INDETERMINADO:
        acoes.append(INDETERMINADO)
    if subpacotes_indeterminados:            # a clean answer never rests on an APK that was not mapped to its origin
        acoes.append(INDETERMINADO)
    if linha_lida.get('estado') != 'LIDA' or linha_lida.get('suportada') is None:
        acoes.append(INDETERMINADO)
    elif linha_lida.get('suportada') is False:
        acoes.append(SAIDA)
    return {a: acoes.count(a) for a in PRECEDENCIA if a in acoes}, next((a for a in PRECEDENCIA if a in acoes), NENHUMA)


def _contagem_oficial(itens):
    contagem = {}
    for i in itens:
        contagem[i['severidade_politica']] = contagem.get(i['severidade_politica'], 0) + 1
    return dict(sorted(contagem.items()))


def _gatilho_da_correcao(item, agora):
    """The ``CORRECAO_SO_NO_FORNECEDOR`` trigger of one finding, with its rule by the official severity (D21-R1).

    CRITICAL/HIGH: ``imediata`` (the remediation starts at once, no window). MEDIUM/LOW: ``72h``, counted from the
    instant the official fix became available, which is only the vendor's publication date of the release that carries
    it; with no such proof the window is ``NAO_INICIADA`` and nothing is invented. An undetermined severity never gets
    here (its action is INDETERMINADO), so no rule is chosen for it.
    """
    f = item['fornecedor']
    regra = 'imediata' if item['categoria_severidade'] == GRAVE else '72h'
    tipo = dado_seletor.CORRECAO_SO_NO_FORNECEDOR
    if f['publicada'] is None:
        dados = dado_seletor.sem_inicio(tipo, f'release {f["versao"]} do fornecedor sem data na fonte', agora, regra)
    else:
        inicio = dado_seletor.inicio_do_fornecedor(f['publicada'], f'release {f["versao"]} do fornecedor')
        dados = dado_seletor.contagem(tipo, inicio, agora, regra)
    oficial = item['severidade_oficial']
    # nivel (CNA, CNA_TERCEIRA or ADP) and provedor travel with the trigger, so the selector (#216) can refuse a swap
    # that rests on a level the Owner has not accepted
    return {**dados, 'severidade_oficial': item['severidade_politica'], 'severidade_nivel': oficial['nivel'],
            'severidade_provedor': oficial['provedor'], 'fonte_do_instante': f['instante']['fonte'],
            'instante_estado': f['instante']['estado']}


def _categoria(politica):
    return GRAVE if politica in severidade.GRAVES else LEVE if politica in severidade.NIVEIS else severidade.INDETERMINADA


def _acao_por_severidade(base, categoria, feed_grave):
    """The action of one finding once its class by official severity is known (D21-R1).

    A swap of source (ROTA_ALTERNATIVA) is only ever recommended from an official severity: CRITICAL/HIGH as the
    action says, MEDIUM/LOW with its window. A MEDIUM/LOW finding asks for no new release (the normal cadence
    carries it) but keeps what D21-R1 asks of it: a swap after the window, or, with no fix anywhere, the record of the
    pending item (REGISTRAR). An **undetermined severity never clears a finding**: it keeps a new release or a record
    only when the feed rates the finding CRITICAL/HIGH (harmless actions, never a swap), and is INDETERMINADO in every
    other case, so a failed or unreadable CVE Record can never read as "nothing pending".
    """
    if categoria == GRAVE:
        return base
    if categoria == LEVE:
        return NENHUMA if base == RELEASE_NOVA else base
    if base in (RELEASE_NOVA, REGISTRAR) and feed_grave:
        return base
    return INDETERMINADO


def _correcao_wolfi(wolfi_arq, alvos):
    """The build instant of the Wolfi package that fixes the finding, from the APKINDEX (``t``), or None."""
    if not wolfi_arq:
        return None
    compare, valid = wolfi_arq['comparador']
    for pacote, corrigida in alvos:
        achada = subpacotes.correcao_wolfi(wolfi_arq['indice'], pacote, corrigida, compare, valid)
        if achada:
            return {**achada, 'fonte': wolfi_arq['fonte']}
    return {'estado': 'NAO_ENCONTRADA', 'fonte': wolfi_arq['fonte']}


def _avaliar_achado(p, achado, classe, lacuna, classificador, secdb, linha_lida, origens_runtime, severidades=None,
                    wolfi_arq=None):
    dono = p.sbom.dono(achado['classe_trivy'], achado['purl'])
    oficial = severidade.nao_capturada(achado['id']) if severidades is None else \
        severidades.get(achado['id']) or severidade.nao_capturada(achado['id'])
    politica = severidade.politica(oficial)
    item = {'membro': p.membro['membro'], 'arquitetura': p.arquitetura,
            **{k: achado[k] for k in ('id', 'severidade', 'pacote', 'instalada', 'corrigida', 'classe_trivy')},
            'severidade_oficial': oficial, 'severidade_politica': politica, 'categoria_severidade': _categoria(politica),
            'classe_cl14': classe, 'lacuna_cl14': lacuna, 'dono': dono.classe, 'origens_dono': list(dono.origens),
            'motivo_dono': dono.motivo}
    sem_versao, necessaria, alvos_wolfi = None, None, []
    if achado['classe_trivy'] != sbom_dono.OS_PKGS and dono.classe == sbom_dono.PELO_SBOM:
        derivadas = sbom_dono.correcoes_do_dono(dono, achado['id'], achado['instalada'], achado['corrigida'], secdb)
        item['correcoes_do_dono'] = [vars(c) for c in derivadas]
        aplicaveis = [c for c in derivadas if c.corrigida is not None]
        if aplicaveis:                       # the derived OS findings go to the same classifier (#111)
            pedidos = tuple({**achado, 'pacote': c.pacote, 'instalada': c.instalada, 'corrigida': c.corrigida,
                             'classe_trivy': sbom_dono.OS_PKGS, 'tipo_trivy': 'wolfi'} for c in aplicaveis)
            classes = classificador.classificar(p.membro, p.arquitetura, pedidos, sistema=p.sistema)
            item['classes_do_dono'] = [list(c) for c in classes]
            vistas = [_DO_CL14.get(c, SEM_PROVA) for c, _ in classes]
            wolfi = next((w for w in (INSTALAVEL, NAO_INSTALAVEL) if w in vistas), SEM_PROVA)
            necessaria = min(_numeros(c.corrigida) for c in aplicaveis)
            alvos_wolfi = [(c.pacote, c.corrigida) for c in aplicaveis]
        else:
            sem_versao, wolfi = _sem_versao_do_dono(derivadas)
            embutido = _embutido(dono, achado, wolfi_arq) if wolfi == SEM_PROVA else None
            if embutido is not None:         # an npm component: the owner APKs themselves answer (``embutidos``)
                item['embutido'] = embutido
                if embutido['estado'] in (INSTALAVEL, NAO_INSTALAVEL):
                    wolfi = embutido['estado']
                if embutido['estado'] == INSTALAVEL:
                    alvos_wolfi = [tuple(embutido['alvo'])]
    else:
        wolfi = _DO_CL14.get(classe, SEM_PROVA)
        necessaria = _numeros(achado['corrigida']) if achado['corrigida'] else None
        if achado['classe_trivy'] == sbom_dono.OS_PKGS and achado['corrigida'] and ',' not in achado['corrigida']:
            alvos_wolfi = [(achado['pacote'], achado['corrigida'])]
    origem = dono.origens[0] if len(dono.origens) == 1 else None
    do_runtime = origem in origens_runtime
    rota_alt = do_runtime and _da_fabrica(origem)
    fornecedor = _no_fornecedor(linha_lida, achado, wolfi, necessaria, sem_versao) if do_runtime else \
        {'estado': 'NAO_SE_APLICA', 'motivo': 'pacote fora do runtime da unidade: só o Wolfi o corrige'}
    acao = _acao_por_severidade(_acao(wolfi, do_runtime, rota_alt, fornecedor), item['categoria_severidade'],
                                achado['severidade'] in SEVERIDADES)
    item.update(wolfi=wolfi, fornecedor=fornecedor, rota_atual='alternativa' if rota_alt else 'wolfi')
    if wolfi == INSTALAVEL:
        item['correcao_wolfi'] = _correcao_wolfi(wolfi_arq, alvos_wolfi)
    if achado.get('via'):                    # found through the origin's secdb, not by the feed
        item.update(via=achado['via'], origem_oficial=achado['origem'], ambigua=achado['ambigua'],
                    versoes_do_secdb=achado['versoes_do_secdb'])
        if achado['ambigua']:                # fixed in more than one line: never acted on, never "clean"
            acao = INDETERMINADO
    item['acao'] = acao
    return item


def _sem_versao_do_dono(derivadas):
    """``(the first derived fix, Wolfi state)`` when no owner fix carries a version: declared not affected, fixed only
    on another line, or ``SEM_PROVA``."""
    sem_versao = derivadas[0] if derivadas else None
    motivo = sem_versao.motivo if sem_versao else ''
    return sem_versao, (NAO_AFETADO if motivo.startswith(sbom_dono.NAO_AFETADO) else
                        SO_EM_OUTRA_LINHA if motivo.startswith(sbom_dono.SO_EM_OUTRA_LINHA) else SEM_PROVA)


def dono_do_embutido(dono, achado):
    """For an npm language finding the SBOM gives an owner: ``(owner APK, component, None)`` when exactly one APK owns
    it, ``(None, component, reason)`` otherwise; None for any other finding (``embutidos`` does not apply)."""
    if achado['classe_trivy'] == sbom_dono.OS_PKGS or dono.classe != sbom_dono.PELO_SBOM:
        return None
    componente = embutidos.componente_npm(achado['purl'])
    if componente is None:
        return None
    if len(dono.apks) != 1:
        return None, componente[0], f'{len(dono.apks)} APKs donos no SBOM'
    if componente[1] != achado['instalada']:
        return None, componente[0], 'a versão do PURL difere da instalada do achado'
    return dono.apks[0], componente[0], None


def apks_do_embutido(dono, achado, secdb, wolfi_arq):
    """The ``(name, version)`` of the owner APKs the embedded reading of one finding needs: the installed one and the
    newest of the signed index (one pair when they are the same); empty when it does not apply. The capture asks
    exactly these, so the two sides never disagree."""
    if achado['classe_trivy'] == sbom_dono.OS_PKGS or dono.classe != sbom_dono.PELO_SBOM:
        return ()
    derivadas = sbom_dono.correcoes_do_dono(dono, achado['id'], achado['instalada'], achado['corrigida'], secdb)
    if any(c.corrigida is not None for c in derivadas) or _sem_versao_do_dono(derivadas)[1] != SEM_PROVA:
        return ()
    aplicavel = dono_do_embutido(dono, achado)
    if aplicavel is None or aplicavel[0] is None:
        return ()
    apk = aplicavel[0]
    compare, valid = wolfi_arq['comparador']
    novo = embutidos.mais_novo(wolfi_arq['indice'], apk.nome, compare, valid)
    return tuple((apk.nome, versao) for versao in dict.fromkeys((apk.versao, novo) if novo else (apk.versao,)))


def _embutido(dono, achado, wolfi_arq):
    """The ``embutido`` of one finding (``embutidos.decidir`` over the captured owner APKs), or None when it does not
    apply or the loader did not read owner APKs (a caller without them keeps the earlier result)."""
    if not wolfi_arq or 'apks' not in wolfi_arq:
        return None
    aplicavel = dono_do_embutido(dono, achado)
    if aplicavel is None:
        return None
    apk, componente, motivo = aplicavel
    if apk is None:
        return {'estado': SEM_PROVA, 'componente': componente, 'motivo': motivo}
    compare, valid = wolfi_arq['comparador']
    novo = embutidos.mais_novo(wolfi_arq['indice'], apk.nome, compare, valid)
    base = {'componente': componente, 'dono': apk.nome, 'instalado': apk.versao, 'mais_novo': novo}
    if novo is None:
        return {**base, 'estado': SEM_PROVA, 'motivo': f'{apk.nome} ausente do índice assinado'}
    lidos = {}
    for versao in dict.fromkeys((apk.versao, novo)):
        lido = wolfi_arq['apks'].get((apk.nome, versao))
        if not isinstance(lido, embutidos.ApkLido):
            return {**base, 'estado': SEM_PROVA, 'motivo': f'{apk.nome} {versao}: {lido or "APK não capturado"}'}
        lidos[versao] = lido
    decisao = embutidos.decidir(componente, achado['instalada'], achado['corrigida'], lidos[apk.versao], lidos[novo])
    return {**base, 'estado': decisao.estado, 'motivo': decisao.motivo,
            'caminhos': [list(c) for c in decisao.caminhos], **({'alvo': list(decisao.alvo)} if decisao.alvo else {})}


def _receitas(runtime, monitor, historico, agora, gatilhos):
    """The recipe of each runtime origin of the unit in the monitor report (#30).

    A recipe belongs to an origin, so the monitor rows are joined by origin (any version and
    architecture the monitor mapped). ``not_found`` and ``successor_unproven`` are a removed recipe,
    the two states the monitor escalates; an origin the monitor did not map leaves the unit undetermined.
    Factory packages (``image-base-*``) have no Wolfi recipe and are not looked up.
    """
    if monitor is None:
        return {'estado': INDETERMINADO, 'motivo': 'relatório do monitor ausente', 'removidas': []}
    por_origem = {}
    for linha in monitor['mapping']['rows']:
        por_origem.setdefault(linha.get('origin'), []).append(linha)
    removidas, sem_linha = [], []
    for origem in sorted(o for o in runtime if not _da_fabrica(o)):
        linhas = por_origem.get(origem)
        if not linhas:
            sem_linha.append(origem)
            continue
        estados = sorted({l['recipe_state'] for l in linhas})
        if not set(estados) & {'not_found', 'successor_unproven'}:
            continue
        estimativas = sorted({((l.get('missing_recipe') or {}).get('estimate') or {}).get('removal') or ''
                              for l in linhas} - {''})
        primeiras = sorted(l['first_seen'] for l in linhas if l.get('first_seen'))
        commit = (historico or {}).get(origem)
        registro = {'origem': origem, 'estados_receita': estados, 'remocao_estimada': estimativas}
        if commit is None and not primeiras:
            gatilhos.append({'origem': origem, **dado_seletor.sem_inicio(
                dado_seletor.RECEITA_REMOVIDA, 'sem commit de remoção nem first_seen', agora)})
        else:
            inicio = dado_seletor.inicio_da_remocao(commit, primeiras[0] if primeiras else None)
            gatilhos.append({'origem': origem, **dado_seletor.contagem(dado_seletor.RECEITA_REMOVIDA, inicio, agora)})
        removidas.append(registro)
    return {'estado': INDETERMINADO if sem_linha else 'LIDO',
            'motivo': f'origem sem linha no monitor: {", ".join(sem_linha)}' if sem_linha else None,
            'removidas': removidas}


def cobertura(membros, pares):
    """The problems of the ``(member, architecture)`` pairs of one unit against its catalog members on both
    architectures: a pair missing, repeated, or not of this unit. Empty when the coverage is exact."""
    esperado = {(m, a) for m in membros for a in ARQUITETURAS}
    vistos = collections.Counter(pares)
    problemas = []
    for rotulo, itens in (('ausentes', sorted(esperado - set(vistos))),
                          ('fora dos membros do catálogo', sorted(set(vistos) - esperado, key=str)),
                          ('repetidos', sorted((p for p, n in vistos.items() if n > 1), key=str))):
        if itens:
            problemas.append(f'{rotulo}: ' + ', '.join(f'{m} {a}' for m, a in itens))
    return problemas


def _membros_do_catalogo(catalogo):
    if not isinstance(catalogo, Mapping) or not catalogo:
        raise EntradaInvalida('o catálogo é um mapa não vazio de unidade para os seus membros')
    return {unidade: tuple(membros) for unidade, membros in catalogo.items()}


def detectar(catalogo, unidades, classificador, secdb, fornecedores, monitor, historico, agora, severidades=None,
             wolfi=None, fontes=None, aliases=None):
    """Every catalog unit, one at a time; a unit outside the catalog, or one whose platforms do not cover
    exactly its members on both architectures, is refused (``catalogo`` maps each unit to its members).

    ``severidades``, ``wolfi`` and ``aliases`` are the official severities, the Wolfi indexes and the GHSA aliases of
    ``avaliar_unidade``;
    ``fontes`` is the record of what was read (the manifest's sources), copied to the output untouched."""
    if not isinstance(agora, datetime) or agora.utcoffset() != timedelta(0):
        raise EntradaInvalida('agora deve ser um instante UTC informado')
    catalogo = _membros_do_catalogo(catalogo)
    fora = sorted(set(unidades) - set(catalogo))
    if fora:
        raise EntradaInvalida(f'unidade fora do catálogo: {", ".join(fora)}')
    for unidade, (_, plataformas) in unidades.items():
        problemas = cobertura(catalogo[unidade], [(p.membro['membro'], p.arquitetura) for p in plataformas])
        if problemas:
            raise EntradaInvalida(f'{unidade}: cobertura incompleta, {"; ".join(problemas)}')
    saida = []
    for unidade in catalogo:
        if unidade not in unidades:
            saida.append({'unidade': unidade, 'acao': SEM_RELEASE_STABLE,
                          'motivo': 'nenhuma release stable informada para a unidade'})
            continue
        release, plataformas = unidades[unidade]
        fam = familia(unidade)
        linha = linha_do_fornecedor(fam[0], fam[1], (fornecedores or {}).get(fam[0]), agora) if fam else {}
        saida.append(avaliar_unidade(unidade, release, plataformas, classificador, secdb, linha, monitor, historico,
                                     agora, severidades, wolfi, aliases))
    return {'esquema': 1, 'formato_dados': FORMATO_DADOS, 'ferramenta': 'tools/wolfi_monitor/detecta_diaria',
            'agora': _iso(agora),
            'nota': 'só recomenda: sem dispatch, sem AWS e sem escrita fora dos arquivos de saída',
            'fontes': fontes, 'unidades': saida, 'resumo': {u['unidade']: u['acao'] for u in saida}}


def _iso(valor):
    return valor.isoformat().replace('+00:00', 'Z')


def resumo(resultado):
    """Readable summary of one run."""
    linhas = [f'# Detecção diária do self-healing (D21) — {resultado["agora"]}', '',
              '| unidade | release | ação | CRITICAL/HIGH | gatilhos do seletor | fornecedor |',
              '| --- | --- | --- | ---: | --- | --- |']
    for u in resultado['unidades']:
        graves = sum(v for k, v in (u.get('contagem_por_severidade') or {}).items() if k in SEVERIDADES)
        contagem = {}
        for g in u.get('gatilhos_seletor') or []:
            contagem[(g['tipo'], g['prazo_72h'])] = contagem.get((g['tipo'], g['prazo_72h']), 0) + 1
        gat = '; '.join(f'{tipo} {estado} ×{n}' for (tipo, estado), n in sorted(contagem.items())) or '—'
        forn = u.get('fornecedor') or {}
        texto = ('—' if not forn else f'suportada={forn.get("suportada")} fim={forn.get("fim_suporte")}'
                 if forn.get('estado') == 'LIDA' else f'INDETERMINADO: {forn.get("motivo")}')
        linhas.append(f'| {u["unidade"]} | {u.get("release") or "—"} | **{u["acao"]}** | {graves} | {gat} | {texto} |')
    linhas += ['', 'A ferramenta só recomenda. Datas de remoção são inferência do monitor; a contagem de 72 horas é '
               'do instante informado.']
    return '\n'.join(linhas) + '\n'


# --- inputs from files -----------------------------------------------------------------------------
def _ler(base, entrada, rotulo):
    if not isinstance(entrada, dict) or not isinstance(entrada.get('arquivo'), str):
        raise EntradaInvalida(f'{rotulo}: arquivo ausente no manifesto')
    caminho = entrada['arquivo'] if os.path.isabs(entrada['arquivo']) else os.path.join(base, entrada['arquivo'])
    try:
        with open(caminho, 'rb') as handle:
            dados = handle.read()
    except OSError as exc:
        raise EntradaInvalida(f'{rotulo}: {exc}') from None
    if hashlib.sha256(dados).hexdigest() != entrada.get('sha256'):
        raise EntradaInvalida(f'{rotulo}: SHA-256 diverge do manifesto')
    return dados


def _fonte(entrada, rotulo, agora):
    """``{url, sha256, obtido_em}`` of a manifest entry, whose capture instant must be inside the daily window."""
    try:
        obtido = _instante(entrada.get('obtido_em'))
    except (ValueError, AttributeError):
        raise EntradaInvalida(f'{rotulo}: obtido_em ausente ou ilegível no manifesto') from None
    if not timedelta(0) <= agora - obtido <= IDADE_MAXIMA:
        raise EntradaInvalida(f'{rotulo}: captura de {entrada["obtido_em"]} fora da janela de {IDADE_MAXIMA}')
    return {'url': entrada.get('url'), 'sha256': entrada.get('sha256'), 'obtido_em': entrada['obtido_em']}


def _json(dados, rotulo):
    try:
        return json.loads(dados)
    except ValueError as exc:
        raise EntradaInvalida(f'{rotulo}: JSON ilegível: {exc}') from None


# The public key the repository pins for the Wolfi channel (the one the builds use): the only anchor of trust for the
# signature of the APKINDEX. The manifest carries a copy of it, which must be this very key (review 1 and 2, P3 of #284).
CHAVE_FIXADA = os.path.join(os.path.dirname(os.path.abspath(__file__)), os.pardir, os.pardir, 'pipeline', 'melange',
                            'keys', 'wolfi-signing.rsa.pub')


def _chave_fixada(caminho):
    try:
        with open(caminho or CHAVE_FIXADA, 'rb') as handle:
            dados = handle.read()
        return dados.decode('ascii'), hashlib.sha256(dados).hexdigest()
    except (OSError, UnicodeDecodeError) as exc:
        raise EntradaInvalida(f'chave pública fixada do repositório ilegível: {exc}') from None


def carregar(caminho_manifesto, agora, catalogo, chave_fixada=None):
    """The inputs of one run, each checked against the SHA-256 the manifest declares, and the members of each
    unit against the catalog (``catalogo`` maps each unit to its members). The signature of each APKINDEX is verified
    with the key pinned in the repository (``chave_fixada``: a path, by default ``CHAVE_FIXADA``), never with a key
    the manifest brings: the key of the manifest has to be that one."""
    try:
        return _carregar(caminho_manifesto, agora, _membros_do_catalogo(catalogo), chave_fixada)
    except (KeyError, TypeError, AttributeError) as exc:
        raise EntradaInvalida(f'manifesto ou entrada sem campo obrigatório: {type(exc).__name__}: {exc}') from None


def _carregar(caminho_manifesto, agora, catalogo, chave_fixada=None):
    base = os.path.dirname(os.path.abspath(caminho_manifesto))
    with open(caminho_manifesto, encoding='utf-8') as handle:
        m = json.load(handle)
    if not isinstance(m, dict) or m.get('esquema') != 1:
        raise EntradaInvalida('manifesto fora do esquema 1')
    trivy = m.get('trivy_versao')
    secdb_doc = _json(_ler(base, m.get('secdb'), 'secdb'), 'secdb')
    secdb = {p['pkg']['name']: p['pkg'].get('secfixes') or {} for p in secdb_doc['packages']}
    fontes = {'secdb': _fonte(m['secdb'], 'secdb', agora)}
    bruta = _ler(base, m.get('chave'), 'chave')
    chave, sha_fixada = _chave_fixada(chave_fixada)
    if hashlib.sha256(bruta).hexdigest() != sha_fixada:
        raise EntradaInvalida('a chave do manifesto difere da chave fixada do repositório: o índice só se verifica com a fixada')
    fontes['chave'] = {'sha256': m['chave']['sha256'], 'url': m['chave'].get('url'), 'fixada': True}
    indices, objetos, wolfi = {}, {}, {}
    comparador = comparador_apk()
    fonte_indice = m.get('fonte_indice', 'https://packages.wolfi.dev/os')
    fontes['apkindex'] = {}
    for arq in ARQUITETURAS:
        entrada = (m.get('indice') or {}).get(arq)
        bruto = _ler(base, entrada, f'APKINDEX {arq}')
        lido = apkindex.read(bruto)
        if not apkindex.verify(bruto, lido, chave)['verified']:
            raise EntradaInvalida(f'APKINDEX {arq}: assinatura não confere com a chave fixada')
        indices[arq] = (lido['apkindex'], entrada['sha256'], _instante(entrada['obtido_em']))
        objetos[arq] = subpacotes.indice_do_texto(lido['apkindex'], arq)
        fontes['apkindex'][arq] = {'url': entrada.get('url') or f'{fonte_indice}/{arq}/APKINDEX.tar.gz',
                                   'sha256': entrada['sha256'], 'obtido_em': entrada['obtido_em'],
                                   'assinatura': 'verificada com a chave fixada'}
        wolfi[arq] = {'indice': objetos[arq], 'comparador': comparador, 'fonte': fontes['apkindex'][arq],
                      'apks': _apks_dono(base, m, arq, objetos[arq], agora, fontes)}
    severidades, falhas = {}, 0
    for identificador, entrada in (m.get('registros_cve') or {}).items():
        fonte = _fonte(entrada, f'registro {identificador}', agora)
        if entrada.get('falha'):
            falhas += 1
            severidades[identificador] = severidade.sem_registro(
                identificador, f'a captura do registro falhou: {entrada["falha"]}', fonte)
            continue
        severidades[identificador] = severidade.ler(
            identificador, _json(_ler(base, entrada, f'registro {identificador}'), f'registro {identificador}'), fonte)
    fontes['registros_cve'] = {'declarados': len(severidades), 'falhas_de_captura': falhas}
    aliases = _aliases(base, m, agora, fontes)
    unidades = {}
    for u in m.get('unidades') or []:
        unidade = u['unidade']
        if unidade in unidades:
            raise EntradaInvalida(f'unidade repetida no manifesto: {unidade}')
        if unidade not in catalogo:
            raise EntradaInvalida(f'unidade fora do catálogo: {unidade}')
        nomes = [membro.get('membro') for membro in u['membros']]
        if sorted(map(str, nomes)) != sorted(catalogo[unidade]):
            raise EntradaInvalida(f'{unidade}: membros {nomes} diferem dos do catálogo {list(catalogo[unidade])}')
        plataformas = []
        for membro in u['membros']:
            sobra = sorted(set(membro.get('plataformas') or {}) - set(ARQUITETURAS))
            if sobra:
                raise EntradaInvalida(f'{membro["membro"]}: arquitetura fora das do catálogo: {", ".join(sobra)}')
            for arq in ARQUITETURAS:
                entrada = (membro.get('plataformas') or {}).get(arq)
                if entrada is None:
                    raise EntradaInvalida(f'{membro["membro"]} {arq}: SBOM e relatório ausentes')
                sbom = sbom_dono.IndiceSbom(_json(_ler(base, entrada.get('sbom'), f'SBOM {membro["membro"]} {arq}'),
                                                  'SBOM'))
                relatorio = _json(_ler(base, entrada.get('trivy'), f'Trivy {membro["membro"]} {arq}'), 'Trivy')
                criado = relatorio.get('CreatedAt', '')
                try:
                    idade = agora - datetime.fromisoformat(criado)
                except (TypeError, ValueError):
                    raise EntradaInvalida(f'Trivy {membro["membro"]} {arq}: CreatedAt ilegível') from None
                if not timedelta(0) <= idade <= IDADE_MAXIMA:
                    raise EntradaInvalida(f'Trivy {membro["membro"]} {arq}: feed de {criado} fora da janela')
                plataformas.append(com_subpacotes(
                    {k: membro.get(k) for k in ('membro', 'digest', 'tag')}, arq, sbom,
                    tuple(achados(relatorio, trivy)), sistema(relatorio),
                    objetos[arq], secdb, comparador))
        unidades[unidade] = (u.get('release'), tuple(plataformas))
    fornecedores = {}
    for nome, docs in (m.get('fornecedores') or {}).items():
        fornecedores[nome] = {}
        for chave_doc, entrada in docs.items():
            dados = _ler(base, entrada, f'{nome}/{chave_doc}')
            documento = dados.decode('utf-8') if entrada.get('formato') == 'texto' else _json(dados, chave_doc)
            fornecedores[nome][chave_doc] = {'documento': documento, **{k: entrada.get(k) for k in
                                                                        ('url', 'sha256', 'obtido_em')}}
    fontes['fornecedores'] = {nome: {c: {k: d[k] for k in ('url', 'sha256', 'obtido_em')} for c, d in docs.items()}
                              for nome, docs in fornecedores.items()}
    monitor = _json(_ler(base, m['monitor'], 'monitor'), 'monitor') if m.get('monitor') else None
    if monitor is not None and not timedelta(0) <= agora - _instante(monitor['generated_at']) <= IDADE_MAXIMA:
        raise EntradaInvalida('relatório do monitor fora da janela de 24 horas')
    if monitor is not None:
        fontes['monitor'] = {'sha256': m['monitor']['sha256'], 'gerado_em': monitor['generated_at']}
    return {'unidades': unidades, 'secdb': secdb, 'indices': indices, 'fornecedores': fornecedores,
            'monitor': monitor, 'historico': m.get('historico_receitas') or {}, 'fonte_indice': fonte_indice,
            'severidades': severidades, 'wolfi': wolfi, 'fontes': fontes, 'aliases': aliases}


def _apks_dono(base, m, arq, indice, agora, fontes):
    """The owner APKs the capture read for ``arq`` (``embutidos``): ``{(name, version): ApkLido or the reason}``.

    Each file is checked against its SHA-256 and capture instant like every input, and then bound to the verified
    index of the architecture; an APK that does not bind stays as the reason, and nothing of it is read."""
    lidos, registro = {}, {}
    for nome, versoes in ((m.get('apks_dono') or {}).get(arq) or {}).items():
        for versao, entrada in (versoes or {}).items():
            rotulo = f'APK dono {arq} {nome} {versao}'
            if not embutidos.url_valida(nome, versao) or not isinstance(entrada, dict):
                raise EntradaInvalida(f'{rotulo}: nome, versão ou entrada fora do formato')
            if entrada.get('falha'):
                lido = f'a captura falhou: {entrada["falha"]}'
                fonte = {k: entrada.get(k) for k in ('url', 'obtido_em', 'falha')}
            else:
                fonte = _fonte(entrada, rotulo, agora)
                try:
                    lido = embutidos.ler_apk(_ler(base, entrada, rotulo), nome, versao, indice.exact(nome, versao))
                except embutidos.ApkInvalido as exc:
                    lido = f'não se vincula ao índice assinado: {exc}'
            lidos[(nome, versao)] = lido
            registro[f'{nome} {versao}'] = {**fonte, 'estado': 'LIDO' if isinstance(lido, embutidos.ApkLido) else lido}
    fontes.setdefault('apks_dono', {})[arq] = registro
    return lidos


def pedidos_de_apk(entradas):
    """``{arch: [(name, version), ...]}``: the owner APKs the embedded reading of every finding of ``entradas`` (the
    answer of ``carregar``) needs, in a stable order (``apks_do_embutido``)."""
    pedidos = {arq: {} for arq in ARQUITETURAS}
    for _, plataformas in entradas['unidades'].values():
        for p in plataformas:
            for achado in p.achados:
                dono = p.sbom.dono(achado['classe_trivy'], achado['purl'])
                for par in apks_do_embutido(dono, achado, entradas['secdb'], entradas['wolfi'][p.arquitetura]):
                    pedidos[p.arquitetura][par] = None
    return {arq: list(pares) for arq, pares in pedidos.items()}


def _aliases(base, m, agora, fontes):
    """GHSA id -> ``alias_ghsa.ler``'s answer, from the manifest's ``registros_ghsa`` (absent in a manifest older than
    the join: then nothing is joined). Every file is checked by its SHA-256 and capture instant like a CVE Record; the
    Atom feed must name the commit the manifest declares, and a record read at another commit, or from a URL that is not
    exactly the advisory-database file of its id, is ``INVALIDO`` (its finding is kept as it is)."""
    if 'registros_ghsa' not in m:
        return {}
    registros = m['registros_ghsa']
    if not isinstance(registros, dict):
        raise EntradaInvalida('registros_ghsa: esperado {GHSA: entrada}')
    cabeca = m.get('advisory_database') or {}
    commit, sem_commit = None, 'o arquivo não é o do aviso no commit do feed Atom capturado'
    if cabeca.get('arquivo') is not None:
        _fonte(cabeca, 'advisory-database', agora)
        lido = alias_ghsa.commit_do_atom(_ler(base, cabeca, 'advisory-database'))
        if lido is None or lido != cabeca.get('commit'):
            raise EntradaInvalida('advisory-database: o feed Atom capturado não nomeia o commit declarado no manifesto')
        # the commit pins the files only when it was read from the contracted feed itself (review 7416539337, P2-1):
        # bytes recorded under another URL, however admitted, pin nothing and every GHSA is kept as it is
        if cabeca.get('url') == alias_ghsa.URL_CABECA:
            commit = lido
        else:
            sem_commit = 'o feed capturado não é o feed Atom contratado: o commit dele não fixa nenhum arquivo'
    aliases, falhas = {}, 0
    for ghsa, entrada in registros.items():
        if not alias_ghsa.eh_ghsa(ghsa):
            raise EntradaInvalida(f'registros_ghsa: {ghsa!r} não é um id GHSA')
        fonte = _fonte(entrada, f'aviso {ghsa}', agora)
        if entrada.get('falha'):
            nao_localizado = entrada['falha'] == 'nao_localizado'
            falhas += 0 if nao_localizado else 1
            aliases[ghsa] = alias_ghsa.sem_registro(
                ghsa, alias_ghsa.NAO_LOCALIZADO if nao_localizado else alias_ghsa.FALHA_DE_CAPTURA,
                'nenhum arquivo do aviso nos meses que as CVEs da mesma chave dão' if nao_localizado else
                f'a captura do aviso falhou: {entrada["falha"]}', fonte)
            continue
        fonte['commit'] = entrada.get('commit')
        documento = _json(_ler(base, entrada, f'aviso {ghsa}'), f'aviso {ghsa}')
        lido_em = alias_ghsa.commit_da_url(entrada.get('url'), ghsa)
        if commit is None or lido_em != commit or entrada.get('commit') != commit:
            aliases[ghsa] = alias_ghsa.sem_registro(ghsa, alias_ghsa.INVALIDO, sem_commit, fonte)
            continue
        aliases[ghsa] = alias_ghsa.ler(ghsa, documento, fonte)
    fontes['registros_ghsa'] = {'declarados': len(aliases), 'falhas_de_captura': falhas, 'commit': commit,
                                'resolvidos': sum(1 for a in aliases.values() if a['estado'] == alias_ghsa.RESOLVIDO)}
    return aliases


def main(argv=None, classificador=None, catalogo=None):
    parser = argparse.ArgumentParser(prog='python -m tools.wolfi_monitor.detecta_diaria',
                                     description='Detecção diária só de leitura do self-healing (D21, #215).')
    parser.add_argument('--entrada', required=True, help='manifesto JSON das entradas, com o SHA-256 de cada arquivo')
    parser.add_argument('--agora', required=True, help='instante UTC da avaliação (ex.: 2026-11-19T16:00:00Z)')
    parser.add_argument('--saida', required=True, help='diretório novo para deteccao.json e deteccao.md')
    parser.add_argument('--chave-fixada', help='chave pública fixada do canal Wolfi (padrão: a do repositório)')
    args = parser.parse_args(argv)
    try:
        agora = _instante(args.agora)
        if os.path.exists(args.saida):
            raise EntradaInvalida(f'{args.saida} já existe')
        if catalogo is None:
            from distroless_factory.catalog.units import canonical_units
            catalogo = {u.unit_id: tuple(u.members) for u in canonical_units()}
        entradas = carregar(args.entrada, agora, catalogo, args.chave_fixada)
        if classificador is None:
            classificador = ClassificadorCl14(entradas['indices'], agora, entradas['fonte_indice'])
        resultado = detectar(catalogo, entradas['unidades'], classificador, entradas['secdb'],
                             entradas['fornecedores'], entradas['monitor'], entradas['historico'], agora,
                             entradas['severidades'], entradas['wolfi'], entradas['fontes'], entradas['aliases'])
    except (EntradaInvalida, ClassificadorIndisponivel, sbom_dono.SbomInvalido, apkindex.IndexFormatError,
            ValueError, OSError) as exc:
        print(f'erro de entrada: {exc}', file=sys.stderr)
        return 3
    os.makedirs(args.saida)
    fetch.write_file(os.path.join(args.saida, 'deteccao.json'),
                     (json.dumps(resultado, ensure_ascii=False, indent=1, default=list) + '\n').encode('utf-8'))
    fetch.write_file(os.path.join(args.saida, 'deteccao.md'), resumo(resultado).encode('utf-8'))
    print(json.dumps(resultado['resumo'], ensure_ascii=False))
    # 11 when any part of any unit is undetermined, even under a stronger action (the monitor's convention)
    return 11 if any(INDETERMINADO in (u.get('acoes') or {u['acao']: 1}) for u in resultado['unidades']) else 0


if __name__ == '__main__':
    sys.exit(main())
