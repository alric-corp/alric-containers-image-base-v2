"""Official severity of a vulnerability, from the CVE Record of cve.org (D21-R1, #215).

D21-R1 (#214, 7121125225) makes the severity of each finding decide the policy: CRITICAL or HIGH with a
verifiable official fix starts the remediation at once, MEDIUM or LOW keeps the window of up to 72 hours. The
severity therefore comes only from an **official source**, never from the scanner's feed (Trivy's own
severity mixes vendors, NVD and heuristics; for CVE-2026-114938 it said CRITICAL where the CNA, Oracle, says HIGH
with a CVSS 3.1 score of 8.1).

The source read here is the CVE Record (CVE JSON 5) that cve.org serves, which the capture stores byte for byte with
its URL, instant and SHA-256 (``captura``). Reading rules, none of them a guess:

- the record must be a ``CVE_RECORD`` whose ``cveMetadata.cveId`` is the id asked and whose ``state`` is
  ``PUBLISHED``; anything else is not a severity (``SEM_REGISTRO``, ``REJEITADA``);
- the **CNA container** (the CVE numbering authority that published the record: the vendor or the project
  itself) is read first, from its ``metrics``: ``cvssV3_1``, ``cvssV3_0`` and ``cvssV4_0`` with their
  ``baseSeverity`` and ``baseScore``. A metric whose ``baseSeverity`` does not match the CVSS qualitative band
  of its ``baseScore`` (0.1-3.9 LOW, 4.0-6.9 MEDIUM, 7.0-8.9 HIGH, 9.0-10.0 CRITICAL) makes the record ``INVALIDA``:
  nothing is read from a record that contradicts itself;
- a CNA that is a third party (``CNAS_TERCEIRAS``: VulnCheck) is read like any CNA but labelled ``CNA_TERCEIRA`` and
  never ``CNA``: its score is not the vendor's own assessment, and the consumer decides whether a swap may rest on it;
- only when the CNA gives no metric, the ``adp`` container of **CISA-ADP** (an Authorized Data Publisher of the same
  record, run by CISA) is read, labelled ``nivel`` ``ADP``. Any other ADP is not read. The consumer may refuse the
  ``ADP`` level; it is never mixed into a ``CNA`` answer;
- the metrics of one container that fall in different severities are settled only inside one policy class (both
  CRITICAL or HIGH: the highest; both MEDIUM or LOW: the highest). One CRITICAL/HIGH and one MEDIUM/LOW is
  ``DIVERGENTE``: no value, never the lower one;
- a finding whose id is not a CVE id (a GHSA id, say) has no CVE Record: ``NAO_CVE``. No severity is read from the
  GitHub advisory database: only the CVE id of the same flaw is what the policy uses, and ``alias_ghsa`` reads from
  that database (as files at a pinned commit, never the REST API) only which CVE a GHSA is, to join the two findings.
  A CVE Record without a usable metric is ``SEM_METRICA``.

``valor`` is set only when ``estado`` is ``LIDA``. Everything else leaves it ``None`` and the finding's policy
severity is ``INDETERMINADA``: an unknown severity is never "below HIGH". Pure: no I/O, no clock.
"""
import re

CRITICAL, HIGH, MEDIUM, LOW = 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'
NIVEIS = (LOW, MEDIUM, HIGH, CRITICAL)                 # ascending
GRAVES = (HIGH, CRITICAL)
INDETERMINADA = 'INDETERMINADA'
LIDA, SEM_METRICA, SEM_REGISTRO, REJEITADA, INVALIDA, DIVERGENTE, NAO_CVE, NAO_CAPTURADA = (
    'LIDA', 'SEM_METRICA', 'SEM_REGISTRO', 'REJEITADA', 'INVALIDA', 'DIVERGENTE', 'NAO_CVE', 'NAO_CAPTURADA')
CNA, CNA_TERCEIRA, ADP = 'CNA', 'CNA_TERCEIRA', 'ADP'
ADP_CONFIAVEIS = frozenset({'CISA-ADP'})
# A CNA that is a vulnerability-intelligence company, not the vendor or the project of the product: its CVSS is read and
# labelled (``nivel`` ``CNA_TERCEIRA``) but is not the vendor's own assessment; the consumer decides whether a swap may
# rest on it (open question to the Owner). A closed list, extended only by review.
CNAS_TERCEIRAS = frozenset({'VulnCheck'})
METRICAS = ('cvssV3_1', 'cvssV3_0', 'cvssV4_0')
CVE_ID = re.compile(r'CVE-[0-9]{4}-[0-9]{4,}')


def eh_cve(identificador):
    return isinstance(identificador, str) and CVE_ID.fullmatch(identificador) is not None


def faixa(pontuacao):
    """The CVSS qualitative band of a base score (v3.x and v4.0 share it), or None for 0.0 and out of range."""
    if isinstance(pontuacao, bool) or not isinstance(pontuacao, (int, float)):
        return None
    if 9.0 <= pontuacao <= 10.0:
        return CRITICAL
    if 7.0 <= pontuacao < 9.0:
        return HIGH
    if 4.0 <= pontuacao < 7.0:
        return MEDIUM
    if 0.1 <= pontuacao < 4.0:
        return LOW
    return None


def politica(resultado):
    """The severity the policy uses: the official value, or ``INDETERMINADA``."""
    return resultado['valor'] if resultado.get('estado') == LIDA and resultado.get('valor') in NIVEIS else INDETERMINADA


def _vazio(estado, motivo, fonte=None):
    return {'estado': estado, 'valor': None, 'nivel': None, 'provedor': None, 'metrica': None, 'pontuacao': None,
            'vetor': None, 'motivo': motivo, 'fonte': fonte, 'outras': []}


def sem_registro(identificador, motivo, fonte=None):
    """The answer for an id whose capture failed (``motivo`` names the failure) or has no CVE Record."""
    if not eh_cve(identificador):
        return _vazio(NAO_CVE, f'{identificador} não é um id CVE: sem registro CVE para ler', fonte)
    return _vazio(SEM_REGISTRO, motivo, fonte)


def nao_capturada(identificador):
    """The answer for an id whose record was not given to the detector."""
    if not eh_cve(identificador):
        return _vazio(NAO_CVE, f'{identificador} não é um id CVE: sem registro CVE para ler')
    return _vazio(NAO_CAPTURADA, 'o registro CVE deste id não foi capturado')


def _leituras(container):
    """``(readings, problem)`` of one container: (metric, score, severity, vector) for each usable metric."""
    leituras = []
    for entrada in container.get('metrics') or []:
        if not isinstance(entrada, dict):
            return None, 'metrics com item que não é objeto'
        for chave in METRICAS:
            metrica = entrada.get(chave)
            if metrica is None:
                continue
            if not isinstance(metrica, dict):
                return None, f'{chave} não é objeto'
            severidade, pontuacao = metrica.get('baseSeverity'), metrica.get('baseScore')
            if severidade not in NIVEIS or faixa(pontuacao) != severidade:
                return None, (f'{chave} com baseSeverity {severidade!r} e baseScore {pontuacao!r}, que a faixa '
                              f'do CVSS não confirma')
            leituras.append((chave, pontuacao, severidade, metrica.get('vectorString')))
    return leituras, None


def _escolher(leituras):
    """The reading of one container: the highest severity when they agree on the policy class, else None."""
    classes = {s in GRAVES for _, _, s, _ in leituras}
    if len(classes) > 1:
        return None
    return max(leituras, key=lambda x: (NIVEIS.index(x[2]), -METRICAS.index(x[0])))


def ler(identificador, documento, fonte):
    """The official severity of ``identificador`` from the CVE Record ``documento`` (parsed JSON).

    ``fonte`` is the capture of that record: ``{'url', 'sha256', 'obtido_em'}``; it is returned untouched in
    the answer so that what was read can be found again.
    """
    if not eh_cve(identificador):
        return _vazio(NAO_CVE, f'{identificador} não é um id CVE: sem registro CVE para ler', fonte)
    if not isinstance(documento, dict) or documento.get('dataType') != 'CVE_RECORD':
        return _vazio(SEM_REGISTRO, 'o documento não é um CVE_RECORD', fonte)
    meta = documento.get('cveMetadata')
    if not isinstance(meta, dict) or meta.get('cveId') != identificador:
        return _vazio(SEM_REGISTRO, f'o registro não é o de {identificador}', fonte)
    if meta.get('state') != 'PUBLISHED':
        return _vazio(REJEITADA, f'o registro está {meta.get("state")!r}, não PUBLISHED', fonte)
    containers = documento.get('containers')
    if not isinstance(containers, dict) or not isinstance(containers.get('cna'), dict):
        return _vazio(SEM_REGISTRO, 'o registro não tem o container da CNA', fonte)
    cna = containers['cna']
    candidatos = [(CNA, (cna.get('providerMetadata') or {}).get('shortName'), cna)]
    for adp in containers.get('adp') or []:
        provedor = (adp.get('providerMetadata') or {}).get('shortName') if isinstance(adp, dict) else None
        if provedor in ADP_CONFIAVEIS:
            candidatos.append((ADP, provedor, adp))
    outras, escolhida = [], None
    for nivel, provedor, container in candidatos:
        leituras, problema = _leituras(container)
        if problema:
            return _vazio(INVALIDA, f'{nivel} {provedor}: {problema}', fonte)
        if not leituras:
            continue
        unica = _escolher(leituras)
        if unica is None:
            if escolhida is None:
                return _vazio(DIVERGENTE, f'{nivel} {provedor}: as métricas ' + ', '.join(
                    f'{m} {s}' for m, _, s, _ in leituras) + ' ficam em classes de política diferentes', fonte)
            continue
        registro = {'nivel': nivel, 'provedor': provedor, 'metrica': unica[0], 'pontuacao': unica[1],
                    'severidade': unica[2], 'vetor': unica[3]}
        if nivel == CNA and provedor in CNAS_TERCEIRAS:
            registro['nivel'] = CNA_TERCEIRA
        if escolhida is None:
            escolhida = registro
        else:
            outras.append(registro)
    if escolhida is None:
        saida = _vazio(SEM_METRICA, 'nem a CNA nem o CISA-ADP deram uma métrica CVSS neste registro', fonte)
        saida['provedor'] = candidatos[0][1]
        return saida
    return {'estado': LIDA, 'valor': escolhida['severidade'], 'nivel': escolhida['nivel'],
            'provedor': escolhida['provedor'], 'metrica': escolhida['metrica'], 'pontuacao': escolhida['pontuacao'],
            'vetor': escolhida['vetor'], 'motivo': None, 'fonte': fonte, 'outras': outras,
            'registro_atualizado_em': meta.get('dateUpdated')}
