"""Subpackage to origin by the Wolfi APKINDEX, and the findings the secdb of the origin gives (#215, defect 7032861798).

The Wolfi security database (``security.json``, the secdb) records an advisory under the **source**
package, the *origin* (``openjdk-21``). The SBOM of an image lists **binary** packages, the
*subpackages* (``openjdk-21-jre``). Trivy, reading an SBOM, looks the advisories up by the name of the
binary package, so a CVE of the origin never reaches the subpackage: the runtime of ``java21`` and of
``java25`` showed no finding while the secdb had nine and ten CVEs above their installed version.

This module closes that gap with two official sources and no guess:

- **origin of an APK**: the ``o`` field of the Wolfi APKINDEX of the architecture (the index signature is
  verified by the loader against the pinned public key before this module reads the text). The record of
  the exact name and version wins; if the installed version is no longer in the index, the origin all
  versions of the name agree on; only for a name the index no longer knows does the origin the SBOM
  declares (``origin=`` of its purl, which the build tool took from the index at build time) stand, and
  it is labelled ``sbom`` (and an origin the SBOM declares equal to the package's own name proves nothing: it is
  undetermined). An ``o`` field that is empty, blank (a space, a tab), absent or outside the pattern of a source
  package name (``[A-Za-z0-9][A-Za-z0-9._+-]*``) is never read as "the origin is the name", on the exact record or on
  any record of the name. An origin the SBOM declares that differs from the index is a conflict, never settled by
  choosing one. A Factory package (``image-base-*``) has no Wolfi origin and is not looked up;
- **findings**: for an APK whose origin differs from its name, every id the secdb of the origin lists under
  a fixed version above the installed one (compared with the APK comparator of #111, injected). The secdb
  version ``0`` means "origin not affected" and gives nothing. An id listed under several versions with the
  installed version already at or above one of them is **ambiguous** (fixed in more than one line): it is
  kept as a finding marked ``ambigua`` and the detector never acts on it.

An APK whose origin equals its name is left to the feed (Trivy finds it by name): nothing derived for it.
Anything this module cannot settle (an origin that cannot be resolved, an APK of another architecture, an
unreadable version) is a problem, and the platform is ``INDETERMINADO``: a clean answer never rests on an
APK this module could not map. Pure: no I/O, no clock.
"""
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
import functools
import re

from . import apkindex

AVALIADO, INDETERMINADO = 'AVALIADO', 'INDETERMINADO'
ORIGEM_APKINDEX_EXATO, ORIGEM_APKINDEX_NOME, ORIGEM_SBOM, ORIGEM_FABRICA = (
    'apkindex', 'apkindex-nome', 'sbom', 'fabrica')
FABRICA = 'image-base-'
# what the ``o`` field of the index must look like: a source package name. Anything else (blank, a tab, a CR, a leading
# dash or dot, an inner space) is not an origin and the platform is undetermined, never "the origin is the name".
PADRAO_ORIGEM = re.compile(r'[A-Za-z0-9][A-Za-z0-9._+-]*')
VIA = 'subpacote-origem-secdb'


@dataclass(frozen=True)
class Origem:
    """The origin of one APK, where it came from, or why there is none."""

    origem: str | None
    fonte: str | None
    motivo: str | None = None


@dataclass
class Avaliacao:
    """The result for one platform: the origins, the derived findings and the problems."""

    origens: dict = field(default_factory=dict)      # (name, version) -> origin, only where the index is the source
    mapa: list = field(default_factory=list)          # one dict per subpackage (origin differs from the name)
    achados: list = field(default_factory=list)       # derived findings, in the shape of the feed's
    problemas: list = field(default_factory=list)

    @property
    def estado(self):
        return INDETERMINADO if self.problemas else AVALIADO

    def resumo(self):
        return {'estado': self.estado, 'apks_com_origem_diferente': len(self.mapa), 'derivados': len(self.achados),
                'problemas': list(self.problemas), 'mapa': list(self.mapa)}


def _origem_valida(valor):
    return isinstance(valor, str) and PADRAO_ORIGEM.fullmatch(valor) is not None


def origem_do_apk(apk, indice):
    """The origin of ``apk`` (an ``ApkDoSbom``) by ``indice`` (an ``apkindex.Index`` of its architecture)."""
    if apk.nome.startswith(FABRICA):
        return Origem(None, ORIGEM_FABRICA, 'pacote da Factory, sem origem no Wolfi')
    declarada = apk.origem
    registro = indice.exact(apk.nome, apk.versao)
    if registro is not None:
        achada, fonte = registro.get('o'), ORIGEM_APKINDEX_EXATO
        if not _origem_valida(achada):    # empty, blank or absent is not "the origin is the name": nothing proves it
            return Origem(None, None, f'{apk.nome} {apk.versao}: o campo o do registro do APKINDEX é vazio, ausente ou '
                                      f'fora do padrão de um nome de origem: {achada!r}')
    else:
        registros = (indice.versions.get(apk.nome) or {}).values()
        if registros:
            valores = [r.get('o') for r in registros]
            foras = sorted({repr(v) for v in valores if not _origem_valida(v)})
            if foras:              # one bad record of the name is enough: the index does not say what this package is
                return Origem(None, None, f'{apk.nome} {apk.versao}: o campo o de um registro do nome no APKINDEX é '
                                          f'vazio, ausente ou fora do padrão: {", ".join(foras)}')
            todas = sorted(set(valores))
            if len(todas) > 1:
                return Origem(None, None, f'{apk.nome} {apk.versao}: o APKINDEX dá origens diferentes para o nome: '
                                          f'{", ".join(todas)}')
            achada, fonte = todas[0], ORIGEM_APKINDEX_NOME
        elif declarada == apk.nome:
            # the index no longer knows the package and the SBOM only says "its own name": nothing can be checked
            return Origem(None, None, f'{apk.nome} {apk.versao}: o APKINDEX não conhece o pacote e o SBOM declara a '
                                      f'origem igual ao próprio nome: sem prova')
        elif declarada:
            return Origem(declarada, ORIGEM_SBOM, None)
        else:
            return Origem(None, None, f'{apk.nome} {apk.versao}: nem o APKINDEX nem o SBOM dão a origem')
    if declarada and declarada != achada:
        return Origem(None, None, f'{apk.nome} {apk.versao}: o SBOM declara a origem {declarada} e o APKINDEX '
                                  f'{achada}')
    return Origem(achada, fonte, None)


def avaliar(apks, indice, secdb, comparar, valida, arquitetura, ja_reportados=frozenset()):
    """The origins of ``apks`` and the findings of the secdb the feed missed, for one platform.

    ``apks``: the ``ApkDoSbom`` of the platform's SBOM; ``indice``: the ``apkindex.Index`` of ``arquitetura``;
    ``secdb``: ``{origin: {fixed version: [ids]}}``; ``comparar(a, b)``: -1, 0 or 1 as the APK comparator of
    #111; ``valida(text)``: whether that comparator reads the text as a version; ``ja_reportados``: the
    ``(id, package)`` pairs the feed already reports (not derived again).
    """
    resultado = Avaliacao()
    grupos = {}
    for apk in apks:           # the SBOM may list one APK twice (with and without origin= in the purl): one APK here
        grupos.setdefault((apk.nome, apk.versao), []).append(apk)
    for (nome, versao), lista in sorted(grupos.items()):
        declaradas = sorted({a.origem for a in lista if a.origem})
        if len(declaradas) > 1:
            resultado.problemas.append(f'{nome} {versao}: o SBOM declara origens diferentes: {", ".join(declaradas)}')
            continue
        foras = sorted({a.arquitetura for a in lista if a.arquitetura not in (None, arquitetura)})
        if foras:
            resultado.problemas.append(f'{nome} {versao}: APK de {", ".join(foras)} no SBOM de {arquitetura}')
            continue
        apk = replace(next((a for a in lista if a.purl), lista[0]), origem=declaradas[0] if declaradas else None)
        origem = origem_do_apk(apk, indice)
        if origem.fonte == ORIGEM_FABRICA:
            continue
        if origem.origem is None:
            resultado.problemas.append(origem.motivo)
            continue
        if origem.fonte in (ORIGEM_APKINDEX_EXATO, ORIGEM_APKINDEX_NOME):
            resultado.origens[(apk.nome, apk.versao)] = origem.origem
        if origem.origem == apk.nome:
            continue
        resultado.mapa.append({'pacote': apk.nome, 'versao': apk.versao, 'origem': origem.origem,
                               'fonte': origem.fonte})
        _derivar(resultado, apk, origem.origem, secdb, comparar, valida, ja_reportados)
    return resultado


def _derivar(resultado, apk, origem, secdb, comparar, valida, ja_reportados):
    por_id = {}
    for versao, ids in (secdb.get(origem) or {}).items():
        if versao == '0':
            continue
        for identificador in ids or ():
            por_id.setdefault(identificador, []).append(versao)
    if not por_id:
        return
    if not valida(apk.versao):
        resultado.problemas.append(f'{apk.nome} {apk.versao}: versão instalada ilegível para o comparador do APK')
        return
    for identificador, versoes in sorted(por_id.items()):
        if (identificador, apk.nome) in ja_reportados:
            continue
        if not all(valida(v) for v in versoes):
            resultado.problemas.append(f'{origem} {identificador}: versão corrigida do secdb ilegível: '
                                       f'{", ".join(sorted(versoes))}')
            continue
        acima = sorted((v for v in versoes if comparar(apk.versao, v) < 0), key=_chave(comparar))
        if not acima:
            continue
        ambigua = len(acima) < len(versoes)         # one fix in another line is already installed
        resultado.achados.append({
            'id': identificador, 'pacote': apk.nome, 'instalada': apk.versao, 'corrigida': acima[0],
            'status': 'fixed', 'severidade': None, 'classe_trivy': 'os-pkgs', 'tipo_trivy': 'wolfi',
            'purl': apk.purl, 'via': VIA, 'origem': origem, 'ambigua': ambigua,
            'versoes_do_secdb': sorted(versoes, key=_chave(comparar))})


def _chave(comparar):
    return functools.cmp_to_key(comparar)


def indice_do_texto(texto, arquitetura):
    """The ``apkindex.Index`` of the text of an APKINDEX (already verified by the loader)."""
    return apkindex.Index(apkindex.parse_records(texto), arquitetura)


def correcao_wolfi(indice, pacote, corrigida, comparar, valida):
    """The first version of ``pacote`` at or above ``corrigida`` that the index offers, with its build instant.

    The ``t`` field of the APKINDEX record is the build timestamp of the package, which Wolfi publishes next to it:
    the earliest instant an installable fix existed for that package, read from an official source. None when the
    index offers no such version; ``construido_em`` is None when the record has no readable ``t``.
    """
    if not isinstance(corrigida, str) or not valida(corrigida):
        return None
    candidatas = [r for versao, r in (indice.versions.get(pacote) or {}).items()
                  if valida(versao) and comparar(versao, corrigida) >= 0]
    if not candidatas:
        return None
    menor = min(candidatas, key=functools.cmp_to_key(lambda a, b: comparar(a['V'], b['V'])))
    carimbo = menor.get('t')
    construido = None
    if isinstance(carimbo, str) and carimbo.isdigit():
        try:
            construido = datetime.fromtimestamp(int(carimbo), timezone.utc).isoformat().replace('+00:00', 'Z')
        except (OverflowError, OSError, ValueError):
            construido = None
    return {'pacote': pacote, 'versao': menor['V'], 'construido_em': construido}
