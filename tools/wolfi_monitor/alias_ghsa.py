"""The CVE a GHSA advisory names, from the GitHub Advisory Database itself, and the join of a GHSA finding to the
finding of that CVE (#215, reservation 7401784986).

The secdb of Wolfi lists a fix under every id of the flaw: ``2.44-r30: [CVE-2026-124024, GHSA-357v-hpjh-7cmw]``. Most of
those GHSA ids are **unreviewed** GitHub advisories, each a mirror of one CVE that the CVE Record already rates, and
since a GHSA id has no CVE Record (``severidade.NAO_CVE``) every one of them was a second, undetermined finding of a flaw
the detection had already classified (676 in the run 47261307224/a1; the only reason go1-26 read ``INDETERMINADO``).

**Where the alias comes from.** The advisory database of GitHub is a public repository, ``github/advisory-database``:
one OSV file per advisory under ``advisories/{unreviewed|github-reviewed}/YYYY/MM/<id>/<id>.json``. The capture reads
that file as a plain file from ``raw.githubusercontent.com``, never through the REST API (anonymous: 60 calls an hour
per address; a token is never used), and every file at the **one commit** the public Atom feed of the repository names
as the head of ``main``, so what was read can be read again byte for byte. The year and month of the path are those of
the advisory's publication, which the id does not carry: the ``datePublished`` of the CVEs of the same finding key (and
the month after it, for an advisory published a day later) only **locate** the file. The CVE is the record's own
``aliases``, never the co-occurrence. This is the method D46 uses (``pipeline/scripts/d46_non_regression.py``, #359).

**Reading rules**, none of them a guess (``ler``):

- the record must be an object whose ``id`` is the GHSA asked; anything else is ``INVALIDO``;
- a record with ``withdrawn`` is ``RETIRADO``: GitHub took the advisory back, and nothing is read from it;
- ``aliases`` must be a list; the CVE ids in it decide: exactly one is ``RESOLVIDO``, none is ``SEM_CVE`` and two or
  more is ``CONFLITANTE`` (which flaw the finding is cannot be told from it);
- a record the capture could not locate is ``NAO_LOCALIZADO``, a failed request is ``FALHA_DE_CAPTURA`` and an id the
  manifest does not hold is ``NAO_CAPTURADO``.

**The join** (``unir``): a GHSA finding leaves the findings of its unit only when its alias is ``RESOLVIDO`` and that
CVE is a finding of exactly the same key: member, architecture, package, installed version, fixed version and the
scanner's class. The finding of the CVE is then the one finding of that flaw, with the official severity its record
gives; the GHSA is kept in ``unidos_por_alias`` with the evidence of the alias. In **every** other case (alias absent,
conflicting, not located, failed, withdrawn, invalid, a CVE that is not a finding of the same key, or more than one
such finding) the GHSA finding stays exactly as it was (``NAO_CVE``, ``INDETERMINADA``, the same action) and only
gains ``alias_cve``, the state of its alias: the classification is preserved and nothing is ever cleared by a guess.

The severity policy (D21-R1) is not touched: severities still come only from CVE Records (``severidade``). Pure: no
I/O, no clock.
"""
import re
import urllib.parse

URL_CABECA = 'https://github.com/github/advisory-database/commits/main.atom'
URL_ARQUIVO = ('https://raw.githubusercontent.com/github/advisory-database/{commit}/advisories/{pasta}/{ano}/{mes}/'
               '{ghsa}/{ghsa}.json')
PASTAS = ('unreviewed', 'github-reviewed')
GHSA_ID = re.compile(r'GHSA(-[0-9a-z]{4}){3}')
CVE_ID = re.compile(r'CVE-[0-9]{4}-[0-9]{4,}')
COMMIT = re.compile(r'[0-9a-f]{40}')
_COMMIT_DO_ATOM = re.compile(rb'Grit::Commit/([0-9a-f]{40})<')
_CAMINHO = re.compile(r'/github/advisory-database/(?P<commit>[0-9a-f]{40})/advisories/(?P<pasta>unreviewed|github-reviewed)/'
                      r'(?P<ano>[0-9]{4})/(?P<mes>0[1-9]|1[0-2])/(?P<ghsa>GHSA(-[0-9a-z]{4}){3})/(?P=ghsa)\.json')
_DATA = re.compile(r'([0-9]{4})-(0[1-9]|1[0-2])-')

RESOLVIDO, SEM_CVE, CONFLITANTE, RETIRADO, INVALIDO = 'RESOLVIDO', 'SEM_CVE', 'CONFLITANTE', 'RETIRADO', 'INVALIDO'
NAO_LOCALIZADO, FALHA_DE_CAPTURA, NAO_CAPTURADO = 'NAO_LOCALIZADO', 'FALHA_DE_CAPTURA', 'NAO_CAPTURADO'
SEM_GEMEO, GEMEOS_REPETIDOS = 'SEM_GEMEO', 'GEMEOS_REPETIDOS'
CHAVE = ('membro', 'arquitetura', 'pacote', 'instalada', 'corrigida', 'classe_trivy')


def eh_ghsa(identificador):
    return isinstance(identificador, str) and GHSA_ID.fullmatch(identificador) is not None


def commit_do_atom(corpo):
    """The head commit of ``main`` the Atom feed names first, or None."""
    achado = _COMMIT_DO_ATOM.search(corpo or b'')
    return achado.group(1).decode('ascii') if achado else None


def meses_de_publicacao(registro_cve):
    """``['YYYY-MM', next 'YYYY-MM']`` of a CVE Record's ``datePublished``; [] when it has none or the record is not
    the expected shape (a CVE Record that is not an object, ``cveMetadata`` that is not one, a date that is not text):
    an unreadable record only locates nothing, it never stops the capture (review 7416539337, P2-2)."""
    meta = registro_cve.get('cveMetadata') if isinstance(registro_cve, dict) else None
    data = meta.get('datePublished') if isinstance(meta, dict) else None
    achado = _DATA.match(data) if isinstance(data, str) else None
    if not achado:
        return []
    ano, mes = int(achado.group(1)), int(achado.group(2))
    seguinte = (ano + 1, 1) if mes == 12 else (ano, mes + 1)
    return [f'{ano:04d}-{mes:02d}', f'{seguinte[0]:04d}-{seguinte[1]:02d}']


def origem_fixa(url):
    """True for a URL of the advisory database the capture reads (the Atom feed, or any file of the repository on
    raw.githubusercontent.com): such a request must be answered by that very URL, never through a redirect, so the bytes
    recorded under it are the bytes that URL served (review 7416539337, P2-1)."""
    if not isinstance(url, str):
        return False
    if url == URL_CABECA:
        return True
    partes = urllib.parse.urlsplit(url)
    return partes.netloc == 'raw.githubusercontent.com' and partes.path.startswith('/github/advisory-database/')


def url_do_arquivo(commit, pasta, mes, ghsa):
    return URL_ARQUIVO.format(commit=commit, pasta=pasta, ano=mes[:4], mes=mes[5:], ghsa=ghsa)


def commit_da_url(url, ghsa):
    """The commit of an advisory-database file URL of ``ghsa``, or None when the URL is not exactly one."""
    if not isinstance(url, str):
        return None
    partes = urllib.parse.urlsplit(url)
    if partes.scheme != 'https' or partes.netloc != 'raw.githubusercontent.com' or partes.query or partes.fragment:
        return None
    achado = _CAMINHO.fullmatch(partes.path)
    return achado.group('commit') if achado and achado.group('ghsa') == ghsa else None


def _resposta(estado, motivo, cve=None, cves=(), fonte=None):
    return {'estado': estado, 'cve': cve, 'cves': list(cves), 'motivo': motivo, 'fonte': fonte}


def sem_registro(ghsa, estado, motivo, fonte=None):
    """The answer for a GHSA whose record was not read (``NAO_LOCALIZADO``, ``FALHA_DE_CAPTURA``, ``NAO_CAPTURADO``)."""
    return _resposta(estado, motivo, fonte=fonte)


def nao_capturado(ghsa):
    return sem_registro(ghsa, NAO_CAPTURADO, f'o registro de {ghsa} não foi capturado')


def ler(ghsa, documento, fonte):
    """The CVE ``ghsa`` is an alias of, from its advisory-database record ``documento`` (parsed JSON).

    ``fonte`` is the capture of the record (``{url, sha256, obtido_em, commit}``), returned untouched."""
    if not isinstance(documento, dict) or documento.get('id') != ghsa:
        return _resposta(INVALIDO, f'o registro não é o de {ghsa}', fonte=fonte)
    if documento.get('withdrawn'):
        return _resposta(RETIRADO, f'o aviso foi retirado em {documento["withdrawn"]}', fonte=fonte)
    aliases = documento.get('aliases', [])
    if not isinstance(aliases, list):
        return _resposta(INVALIDO, 'aliases não é uma lista', fonte=fonte)
    cves = sorted({a for a in aliases if isinstance(a, str) and CVE_ID.fullmatch(a)})
    if not cves:
        return _resposta(SEM_CVE, 'o registro não nomeia uma CVE', fonte=fonte)
    if len(cves) > 1:
        return _resposta(CONFLITANTE, f'o registro nomeia {len(cves)} CVEs: {", ".join(cves)}', cves=cves, fonte=fonte)
    return _resposta(RESOLVIDO, None, cve=cves[0], cves=cves, fonte=fonte)


def chave(item):
    return tuple(item.get(k) for k in CHAVE)


def unir(itens, aliases):
    """``(kept, joined)``: the evaluated findings of one unit without the GHSA ones joined to their CVE, in their
    order, and the record of each join. ``aliases`` maps a GHSA id to ``ler``'s answer (absent: ``NAO_CAPTURADO``).

    A GHSA finding that is not joined is returned as it was plus ``alias_cve``; every other finding is untouched."""
    por_chave = {}
    for item in itens:
        if not eh_ghsa(item.get('id')):
            por_chave.setdefault((chave(item), item.get('id')), []).append(item)
    mantidos, unidos = [], []
    for item in itens:
        if not eh_ghsa(item.get('id')):
            mantidos.append(item)
            continue
        alias = (aliases or {}).get(item['id']) or nao_capturado(item['id'])
        if alias['estado'] == RESOLVIDO:
            gemeos = por_chave.get((chave(item), alias['cve']), [])
            if len(gemeos) == 1:
                gemeo = gemeos[0]
                unidos.append({'id': item['id'], 'cve': alias['cve'], **{k: item.get(k) for k in CHAVE},
                               'acao_do_ghsa': item.get('acao'), 'acao_da_cve': gemeo.get('acao'),
                               'severidade_politica_da_cve': gemeo.get('severidade_politica'),
                               'fonte': alias['fonte']})
                continue
            alias = {**alias, 'estado': SEM_GEMEO if not gemeos else GEMEOS_REPETIDOS,
                     'motivo': (f'{alias["cve"]} não é achado do mesmo membro, arquitetura, pacote, versões e classe'
                                if not gemeos else f'{alias["cve"]} é {len(gemeos)} achados da mesma chave')}
        mantidos.append({**item, 'alias_cve': alias})
    return mantidos, unidos
