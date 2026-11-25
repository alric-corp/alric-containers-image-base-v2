"""Owner APK of a scanner finding, read from the SPDX SBOM of the build (#215, D23 item 6).

A Trivy finding of an OS package (``Class`` ``os-pkgs``) names the APK itself. A finding of a
language package (``lang-pkgs``, e.g. the Go ``stdlib`` inside the ``go`` binary) names a package
that no APK index lists, so its installability cannot be read from the index (CL-14 §9.3 gives it
``FORA_DA_FONTE``). The SBOM apko writes for each architecture says which APK contains that
package: the APK package has a ``pkg:apk/<distro>/<name>@<version>?...&origin=<origin>`` purl and a
``CONTAINS`` relationship to the language package. This module reads that link.

Classes of the owner (closed; a finding never disappears):

- ``PROPRIO``: an OS finding; the owner is the APK of the finding, found in the SBOM by its purl.
- ``PELO_SBOM``: a language finding contained by APKs of exactly one origin.
- ``AMBIGUO``: a language finding contained by APKs of more than one origin.
- ``SEM_DONO``: the finding has no purl, the purl is not in the SBOM, or no APK contains it.

For an owner found by the SBOM, the APK version that would carry the fix is derived, never guessed:

- ``secdb``: the Wolfi security database of the owner's origin lists the CVE under a version
  (``0`` means Wolfi declares the origin not affected, ``NAO_AFETADO``);
- ``identidade``: the SBOM shows the owner APK at the same upstream version as the language package
  (``go-1.25 1.25.12-r1`` contains ``stdlib 1.25.12``), and the finding has a fixed version on the same
  ``major.minor`` line; the owner needs that version with release ``-r0``;
- otherwise no version: ``SO_EM_OUTRA_LINHA`` when every fixed version is on another line, or
  ``SEM_PROVA`` when neither mechanism applies.

Pure: no I/O; the caller reads the files and passes the parsed JSON.
"""
import copy
from dataclasses import dataclass, replace
import re
import urllib.parse

PROPRIO, PELO_SBOM, AMBIGUO, SEM_DONO = 'PROPRIO', 'PELO_SBOM', 'AMBIGUO', 'SEM_DONO'
SECDB, IDENTIDADE = 'secdb', 'identidade'
NAO_AFETADO, SO_EM_OUTRA_LINHA, SEM_PROVA = 'NAO_AFETADO', 'SO_EM_OUTRA_LINHA', 'SEM_PROVA'
OS_PKGS = 'os-pkgs'
_APK_PURL = re.compile(r'pkg:apk/[^/]+/(?P<name>[^@?]+)@(?P<version>[^?]+)(?:\?(?P<qualifiers>.*))?')
_UPSTREAM = re.compile(r'v?(?:go)?(?P<numbers>\d+(?:\.\d+)*)')


class SbomInvalido(ValueError):
    """The SBOM is not an SPDX document this module can read."""


@dataclass(frozen=True)
class ApkDoSbom:
    nome: str
    versao: str
    origem: str | None
    arquitetura: str | None
    purl: str = ''                     # the purl of the SBOM without qualifiers (``base_purl``), to find the APK again


@dataclass(frozen=True)
class Dono:
    classe: str
    apks: tuple[ApkDoSbom, ...]
    motivo: str

    @property
    def origens(self):
        return tuple(sorted({a.origem or a.nome for a in self.apks}))


@dataclass(frozen=True)
class CorrecaoDoDono:
    """The version of the owner APK that carries the fix, or None with the reason."""

    pacote: str
    instalada: str
    corrigida: str | None
    base: str | None
    motivo: str


def base_purl(purl):
    """The purl without qualifiers and subpath, to compare the scanner's with the SBOM's."""
    return purl.split('?', 1)[0].split('#', 1)[0] if isinstance(purl, str) else ''


def upstream(version):
    """Leading dotted numbers of a version: '1.25.12-r1', 'go1.25.12', '1.25.12' -> (1, 25, 12)."""
    match = _UPSTREAM.match(version) if isinstance(version, str) else None
    return tuple(int(x) for x in match.group('numbers').split('.')) if match else ()


class IndiceSbom:
    """The APK packages and the CONTAINS links of one SPDX SBOM."""

    def __init__(self, documento):
        if not isinstance(documento, dict) or not isinstance(documento.get('packages'), list) \
                or not str(documento.get('spdxVersion', '')).startswith('SPDX-'):
            raise SbomInvalido('o SBOM não é um documento SPDX com packages')
        self._pacotes, self._apks, self._por_purl = {}, {}, {}
        for pacote in documento['packages']:
            if not isinstance(pacote, dict) or not isinstance(pacote.get('SPDXID'), str):
                raise SbomInvalido('pacote do SBOM sem SPDXID')
            self._pacotes[pacote['SPDXID']] = pacote
            for ref in pacote.get('externalRefs') or []:
                if not isinstance(ref, dict) or ref.get('referenceType') != 'purl':
                    continue
                locator = ref.get('referenceLocator') or ''
                self._por_purl.setdefault(base_purl(locator), []).append(pacote['SPDXID'])
                apk = _apk(locator)
                if apk is not None:
                    self._apks[pacote['SPDXID']] = apk
        self._contido_por = {}
        for rel in documento.get('relationships') or []:
            if isinstance(rel, dict) and rel.get('relationshipType') == 'CONTAINS':
                self._contido_por.setdefault(rel.get('relatedSpdxElement'), []).append(rel.get('spdxElementId'))
        self.nome = documento.get('name')

    def apks(self):
        """Every APK of the SBOM, once each, sorted."""
        return tuple(sorted(set(self._apks.values()), key=lambda a: (a.nome, a.versao, a.arquitetura or '')))

    def com_origens(self, origens):
        """A copy of this index whose APKs carry the origin ``origens[(name, version)]`` where one is given.

        The origin the SBOM declares (``origin=`` of the purl) is what the build tool copied from the APKINDEX
        at build time; ``subpacotes`` resolves it again from the verified APKINDEX, and this applies the answer
        so the rest of the detection (runtime origins, owner of a language finding, secdb lookup) reads the
        official origin. An APK with no entry keeps what the SBOM says.
        """
        outro = copy.copy(self)
        outro._apks = {spdx: replace(apk, origem=origens.get((apk.nome, apk.versao), apk.origem))
                       for spdx, apk in self._apks.items()}
        return outro

    def dono(self, classe, purl):
        """The owner of a finding of Trivy ``Class`` ``classe`` with package purl ``purl``."""
        if not purl:
            return Dono(SEM_DONO, (), 'achado sem PURL')
        alvos = self._por_purl.get(base_purl(purl), [])
        if not alvos:
            return Dono(SEM_DONO, (), f'PURL {base_purl(purl)} ausente do SBOM')
        if classe == OS_PKGS:
            apks = tuple(sorted({self._apks[a] for a in alvos if a in self._apks}, key=lambda a: a.nome))
            if not apks:
                return Dono(SEM_DONO, (), 'o pacote do achado não é um APK no SBOM')
            return Dono(PROPRIO, apks, 'pacote do próprio achado')
        apks = tuple(sorted({self._apks[o] for a in alvos for o in self._contido_por.get(a, []) if o in self._apks},
                            key=lambda a: (a.nome, a.versao)))
        if not apks:
            return Dono(SEM_DONO, (), 'nenhum APK do SBOM contém o pacote (CONTAINS)')
        origens = {a.origem or a.nome for a in apks}
        if len(origens) > 1:
            return Dono(AMBIGUO, apks, f'contido por APKs de {len(origens)} origens: {", ".join(sorted(origens))}')
        return Dono(PELO_SBOM, apks, 'APK que contém o pacote no SBOM (CONTAINS)')

    def versao_do_pacote(self, purl):
        """``versionInfo`` of the SBOM packages with this purl (several entries may repeat it)."""
        alvos = self._por_purl.get(base_purl(purl), [])
        return tuple(sorted({self._pacotes[a].get('versionInfo') or '' for a in alvos}))


def _apk(locator):
    match = _APK_PURL.fullmatch(locator)
    if match is None:
        return None
    qualifiers = dict(item.partition('=')[::2] for item in (match.group('qualifiers') or '').split('&') if item)
    # a purl percent-encodes what its syntax reserves (``libstdc%2B%2B`` is ``libstdc++``): the APK is known by its
    # decoded name, as the APKINDEX writes it, so it can be looked up there (``purl`` itself stays as it came)
    decodificar = urllib.parse.unquote
    return ApkDoSbom(decodificar(match.group('name')), decodificar(match.group('version')),
                     decodificar(qualifiers['origin']) if qualifiers.get('origin') else None,
                     qualifiers.get('arch') or None, base_purl(locator))


def correcoes_do_dono(dono, vulnerabilidade, instalada, corrigidas, secdb):
    """The owner APK versions that carry the fix of one language finding.

    ``vulnerabilidade`` is the finding's id, ``instalada`` its installed version, ``corrigidas`` the
    scanner's ``FixedVersion`` text (comma-separated, possibly empty) and ``secdb`` the Wolfi security
    database as ``{origin: {version: [ids]}}``. Returns one ``CorrecaoDoDono`` per owner APK and per
    fixing version (a version listed more than once in secdb gives one each), so the classifier can
    judge each one without this module comparing APK versions.
    """
    if dono.classe != PELO_SBOM:
        return ()
    saida = []
    for apk in dono.apks:
        origem = apk.origem or apk.nome
        listadas = [v for v, ids in (secdb.get(origem) or {}).items() if vulnerabilidade in (ids or ())]
        if '0' in listadas:
            saida.append(CorrecaoDoDono(apk.nome, apk.versao, None, SECDB,
                                        f'{NAO_AFETADO}: o secdb do Wolfi declara a origem {origem} não afetada'))
            continue
        if listadas:
            saida.extend(CorrecaoDoDono(apk.nome, apk.versao, v, SECDB, f'secdb de {origem} lista a correção em {v}')
                         for v in sorted(listadas))
            continue
        linha_dono, linha_pacote = upstream(apk.versao), upstream(instalada)
        if not linha_dono or linha_dono != linha_pacote:
            saida.append(CorrecaoDoDono(apk.nome, apk.versao, None, None,
                                        f'{SEM_PROVA}: sem entrada no secdb e a versão do APK ({apk.versao}) não é '
                                        f'a do pacote ({instalada})'))
            continue
        mesma_linha = [v.strip() for v in (corrigidas or '').split(',')
                       if v.strip() and upstream(v.strip())[:2] == linha_pacote[:2]
                       and not re.search(r'-(rc|beta|alpha)', v.strip())]
        if not mesma_linha:
            outras = ', '.join(v.strip() for v in (corrigidas or '').split(',') if v.strip()) or 'nenhuma'
            saida.append(CorrecaoDoDono(apk.nome, apk.versao, None, None,
                                        f'{SO_EM_OUTRA_LINHA}: correções anunciadas: {outras}'))
            continue
        saida.extend(CorrecaoDoDono(apk.nome, apk.versao, f'{v}-r0', IDENTIDADE,
                                    f'{apk.nome} {apk.versao} contém {instalada}; correção na mesma linha: {v}')
                     for v in sorted(set(mesma_linha)))
    return tuple(saida)
