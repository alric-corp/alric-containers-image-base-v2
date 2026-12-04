"""npm components embedded in an owner APK: is the fix installable from the newest APK of the owner (#215, cut (a))?

A language finding (``lang-pkgs``) whose owner APK the SBOM names (``sbom_dono.PELO_SBOM``) gets the APK version that
carries the fix from the secdb or by identity (``sbom_dono.correcoes_do_dono``). When neither applies the finding is
``SEM_PROVA``. For an npm component (``pkg:npm/...``) this module reads the answer from the APKs themselves:

- the **installed** owner APK (the name and version the SBOM gives) locates the component: every ``package.json``
  directly under ``node_modules/<name>/`` (or ``node_modules/@scope/<name>/``) whose ``name`` and ``version`` are the
  finding's package and installed version. Those paths are the component; a copy of the same name at another version
  is another component, never this one;
- the **newest** APK of the same name in the signed APKINDEX of the same architecture gives the version at each of
  those paths.

An APK is bound to the signed index before anything is read from it: the SHA-1 of its control gzip member is the
``C`` (``Q1``) of the index record of that name and version, the control's ``.PKGINFO`` declares that ``pkgname`` and
``pkgver``, and the SHA-256 of its data gzip member is the ``datahash`` of that ``.PKGINFO``. An APK that fails any of
these is not read at all.

Decision (closed), from the scanner's ``FixedVersion`` list of the finding and plain ``X.Y.Z`` versions only:

- ``INSTALAVEL``: at every path, the newest APK has a version at or above a fixed version of its own major line; the
  target is the newest APK;
- ``NAO_INSTALAVEL``: no path is undetermined, and at some path the newest APK still has the installed version, or a
  version of the installed one's major line at or above it and below every fixed version of that line (the scanner
  flagged the installed version and names the first fixed one; the versions between them are taken as affected);
- ``SEM_PROVA`` otherwise, with the reason: the component not located in the installed APK, a path absent from the
  newest APK, a version that is not ``X.Y.Z``, a version on a line the fixed list does not name.

A component is never matched by name alone, and a fix is never assumed from a version the scanner does not list.
Pure: the caller reads the bytes and passes the index record; nothing here reaches the network or the disk.
"""
import base64
import functools
import hashlib
import io
import json
import re
import tarfile
import urllib.parse
import zlib
from dataclasses import dataclass

INSTALAVEL, NAO_INSTALAVEL, SEM_PROVA = 'INSTALAVEL', 'NAO_INSTALAVEL', 'SEM_PROVA'
MAX_PACKAGE_JSON = 1024 * 1024
# An APK is at most three gzip members (signature, control, data). The whole decompressed APK is bounded too: a fourth
# member is refused before it is decompressed, and decompression stops at the bound (review 7424282083, P2).
MAX_MEMBERS = 3
MAX_DECOMPRESSED = 256 * 1024 * 1024
# The characters of an APK name and version in the Wolfi index; anything else never becomes a URL or a file name.
NOME_APK = re.compile(r'[a-z0-9][a-z0-9._+-]*')
VERSAO_APK = re.compile(r'[0-9][0-9a-z._+-]*')
_NPM = re.compile(r'pkg:npm/(?P<nome>(?:%40[^/@?#]+/)?[^/@?#]+)@(?P<versao>[^?#]+)(?:\?[^#]*)?(?:#.*)?')
_SEMVER = re.compile(r'(\d+)\.(\d+)\.(\d+)')
_DATAHASH = re.compile(r'^datahash = ([0-9a-f]{64})$', re.M)


class ApkInvalido(ValueError):
    """The APK does not bind to the signed index, or is not a readable APK."""


@dataclass(frozen=True)
class ApkLido:
    """An APK bound to the signed index, with every ``package.json`` of a ``node_modules`` package it holds."""

    nome: str
    versao: str
    componentes: tuple            # ((path, name, version), ...) in archive order


@dataclass(frozen=True)
class Decisao:
    estado: str
    motivo: str
    caminhos: tuple = ()          # ((path, version in the newest APK or None), ...)
    alvo: tuple | None = None     # (name, version) of the newest APK when INSTALAVEL


def componente_npm(purl):
    """``(name, version)`` of an npm purl (``pkg:npm/tar@7.5.21``, ``pkg:npm/%40npmcli/arborist@9.1.4``), else None."""
    achado = _NPM.fullmatch(purl or '')
    if not achado:
        return None
    return urllib.parse.unquote(achado.group('nome')), urllib.parse.unquote(achado.group('versao'))


def url_valida(nome, versao):
    """True when an APK name and version can form a channel URL and a file name."""
    return bool(isinstance(nome, str) and NOME_APK.fullmatch(nome) and isinstance(versao, str)
                and VERSAO_APK.fullmatch(versao))


def mais_novo(indice, nome, comparar, valida):
    """The newest valid version of ``nome`` in the index of one architecture, or None."""
    versoes = [v for v in (indice.versions.get(nome) or {}) if valida(v)]
    if not versoes:
        return None
    return max(versoes, key=functools.cmp_to_key(comparar))


def _membros(bruto, limite=None):
    """``(compressed bytes, decompressed bytes)`` of each gzip member of an APK.

    At most ``MAX_MEMBERS`` members and ``limite`` decompressed bytes in all: a further member is refused before any of it
    is decompressed, and a member that would pass the bound stops decompressing at it."""
    limite = MAX_DECOMPRESSED if limite is None else limite
    saida, pos, total = [], 0, 0
    while pos < len(bruto):
        if len(saida) == MAX_MEMBERS:
            raise ApkInvalido(f'mais de {MAX_MEMBERS} membros gzip')
        fluxo = zlib.decompressobj(16 + zlib.MAX_WBITS)
        try:
            dados = fluxo.decompress(bruto[pos:], limite - total + 1)
        except zlib.error as exc:
            raise ApkInvalido(f'APK ilegível: gzip inválido: {exc}') from None
        total += len(dados)
        if total > limite or fluxo.unconsumed_tail:
            raise ApkInvalido(f'APK descomprimido acima de {limite} bytes')
        if not fluxo.eof:
            raise ApkInvalido('APK ilegível: membro gzip truncado')
        usado = len(bruto) - pos - len(fluxo.unused_data)
        saida.append((bruto[pos:pos + usado], dados))
        pos += usado
    if not saida:
        raise ApkInvalido('APK ilegível: arquivo vazio')
    return saida


def _pkginfo(controle):
    try:
        with tarfile.open(fileobj=io.BytesIO(controle), mode='r:') as arquivo:
            membro = arquivo.getmember('.PKGINFO')
            if not membro.isfile() or membro.size > MAX_PACKAGE_JSON:
                raise ApkInvalido('.PKGINFO ausente ou fora do limite')
            return arquivo.extractfile(membro).read().decode('utf-8')
    except (tarfile.TarError, KeyError, UnicodeDecodeError) as exc:
        raise ApkInvalido(f'controle sem .PKGINFO legível: {exc}') from None


def _campo(pkginfo, nome):
    valores = re.findall(rf'^{re.escape(nome)} = (.*)$', pkginfo, re.M)
    return valores[0] if len(valores) == 1 else None


def _caminho_de_pacote(nome_membro):
    """The package directory name of ``.../node_modules/<name>/package.json`` (or ``@scope/<name>``), else None."""
    partes = nome_membro.split('/')
    if len(partes) >= 3 and partes[-1] == 'package.json':
        if partes[-3] == 'node_modules' and not partes[-2].startswith('@'):
            return partes[-2]
        if len(partes) >= 4 and partes[-4] == 'node_modules' and partes[-3].startswith('@'):
            return f'{partes[-3]}/{partes[-2]}'
    return None


def ler_apk(bruto, nome, versao, registro):
    """The ``ApkLido`` of the APK ``bruto``, which the index record ``registro`` (of ``nome`` ``versao``) must bind.

    Raises ``ApkInvalido`` with the reason when any link fails; then nothing of the APK is read."""
    if not isinstance(registro, dict) or registro.get('P') != nome or registro.get('V') != versao:
        raise ApkInvalido(f'{nome} {versao} ausente do índice assinado')
    membros = _membros(bruto)
    if len(membros) not in (2, 3):     # control + data, or signature + control + data: the index pins the control
        raise ApkInvalido(f'{len(membros)} membros gzip (esperados 2 ou 3)')
    (controle_bruto, controle), (dados_bruto, dados) = membros[-2], membros[-1]
    q1 = 'Q1' + base64.b64encode(hashlib.sha1(controle_bruto).digest()).decode('ascii')
    if q1 != registro.get('C'):
        raise ApkInvalido('o SHA-1 do controle difere do C do índice assinado')
    pkginfo = _pkginfo(controle)
    if _campo(pkginfo, 'pkgname') != nome or _campo(pkginfo, 'pkgver') != versao:
        raise ApkInvalido('o .PKGINFO declara outro nome ou versão')
    declarado = _DATAHASH.findall(pkginfo)
    if len(declarado) != 1 or hashlib.sha256(dados_bruto).hexdigest() != declarado[0]:
        raise ApkInvalido('o SHA-256 dos dados difere do datahash do .PKGINFO')
    componentes = []
    try:
        with tarfile.open(fileobj=io.BytesIO(dados), mode='r:') as arquivo:
            for membro in arquivo:
                diretorio = _caminho_de_pacote(membro.name)
                if diretorio is None or not membro.isfile():
                    continue
                if membro.size > MAX_PACKAGE_JSON:
                    raise ApkInvalido(f'{membro.name}: package.json fora do limite')
                try:
                    documento = json.loads(arquivo.extractfile(membro).read())
                except ValueError:
                    continue                 # not JSON: no name or version is read from it
                if not isinstance(documento, dict):
                    continue
                nome_pkg, versao_pkg = documento.get('name'), documento.get('version')
                if isinstance(nome_pkg, str) and isinstance(versao_pkg, str) and nome_pkg == diretorio:
                    componentes.append((membro.name, nome_pkg, versao_pkg))
    except tarfile.TarError as exc:
        raise ApkInvalido(f'dados ilegíveis: {exc}') from None
    return ApkLido(nome, versao, tuple(componentes))


def _semver(texto):
    achado = _SEMVER.fullmatch(texto.strip()) if isinstance(texto, str) else None
    return tuple(int(n) for n in achado.groups()) if achado else None


def _situacao(versao, instalada, corrigidas):
    """``'corrigida'``, ``'afetada'`` or the reason it is neither, for the version at one path of the newest APK."""
    if versao == instalada:
        return 'afetada'
    atual, base = _semver(versao), _semver(instalada)
    if atual is None:
        return f'versão {versao} fora do formato X.Y.Z'
    da_linha = [c for c in corrigidas if c[0] == atual[0]]
    if any(atual >= c for c in da_linha):
        return 'corrigida'
    if da_linha and base is not None and base[0] == atual[0] and base <= atual:
        return 'afetada'                     # between the flagged installed version and the first fix of its line
    return f'versão {versao} numa linha sem correção anunciada pelo scanner'


def decidir(componente, instalada, corrigida, instalado, novo):
    """The ``Decisao`` for the npm ``componente`` (its name) installed at ``instalada``, fixed per the scanner at
    ``corrigida`` (comma-separated), from the ``ApkLido`` of the installed APK and of the newest one."""
    caminhos = [c for c, n, v in instalado.componentes if n == componente and v == instalada]
    if not caminhos:
        return Decisao(SEM_PROVA, f'{componente} {instalada} não localizado em {instalado.nome} {instalado.versao}')
    textos = [v.strip() for v in (corrigida or '').split(',') if v.strip()]
    corrigidas = [_semver(v) for v in textos]
    if not textos or any(c is None for c in corrigidas):
        return Decisao(SEM_PROVA, f'versões corrigidas fora do formato X.Y.Z: {corrigida or "nenhuma"}')
    no_novo = {c: v for c, n, v in novo.componentes if n == componente}
    lidos, situacoes = [], []
    for caminho in caminhos:
        versao = no_novo.get(caminho)
        lidos.append((caminho, versao))
        situacoes.append(f'{caminho} ausente de {novo.nome} {novo.versao}' if versao is None
                         else _situacao(versao, instalada, corrigidas))
    lidos = tuple(lidos)
    indeterminadas = [s for s in situacoes if s not in ('corrigida', 'afetada')]
    if indeterminadas:
        return Decisao(SEM_PROVA, '; '.join(indeterminadas), lidos)
    if all(s == 'corrigida' for s in situacoes):
        return Decisao(INSTALAVEL, f'{novo.nome} {novo.versao} traz {componente} corrigido em todos os caminhos',
                       lidos, (novo.nome, novo.versao))
    return Decisao(NAO_INSTALAVEL, f'{novo.nome} {novo.versao}, o mais novo do índice, ainda traz {componente} '
                                   f'afetado', lidos)
