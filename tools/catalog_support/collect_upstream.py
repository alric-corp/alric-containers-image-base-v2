"""Offline acquisition and normalization of captured upstream policy readings.

Claude Code's lifecycle spike supplies the pinned public examples and unit mapping.
This separate tool accepts bytes and capture metadata; it never fetches or timestamps
anything. Only upstream_support may change. The closed v1 validator remains decisive.
"""
import argparse
import base64
import binascii
import copy
import datetime
import hashlib
import json
from pathlib import Path
import re
import sys
import urllib.parse

from . import schema as s
from . import validate as v

API = 'https://endoflife.date/api/v1'
MAPPING = {
    'dotnet10': ('dotnet', '10'), 'go1-25': ('go', '1.25'), 'go1-26': ('go', '1.26'), 'go1-27': ('go', '1.27'),
    'nodejs22': ('nodejs', '22'), 'nodejs24': ('nodejs', '24'), 'nodejs26': ('nodejs', '26'),
    'python3-13': ('python', '3.13'), 'python3-14': ('python', '3.14'), 'python3-15': ('python', '3.15'),
}
# The units the pinned public examples of tests/fixtures cover; go1-27, nodejs26 and python3-15 (D11, #211) were
# mapped after them, by the product/cycle endpoints that answered 200 on 2026-11-19.
UNMAPPED_JAVA = frozenset({'java21', 'java25'})
OFFICIAL_URLS = {
    'dotnet': 'https://dotnet.microsoft.com/platform/support/policy/dotnet-core',
    'go': 'https://go.dev/doc/devel/release',
    'nodejs': 'https://nodejs.org/en/about/previous-releases',
    'python': 'https://devguide.python.org/versions/',
}
CAPTURE_FIELDS = frozenset({'unit', 'format', 'requested_url', 'final_url', 'read_at', 'http_status',
                            'body_base64', 'body_sha256', 'transport_error', 'official_assertion'})
CYCLE_FIELDS = frozenset({'name', 'codename', 'label', 'releaseDate', 'isLts', 'ltsFrom', 'isEol',
                          'eolFrom', 'isMaintained', 'latest', 'custom', 'isEoas', 'eoasFrom',
                          'isEoes', 'eoesFrom', 'isDiscontinued', 'discontinuedFrom'})


class CaptureError(ValueError):
    """A controlled error naming a field or rule, without copying untrusted values."""


def strict_json(text):
    """Reject duplicate keys, non-JSON numbers, excessive nesting and lone surrogates."""
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise CaptureError('JSON repeats a key')
            result[key] = value
        return result

    def constant(_):
        raise CaptureError('JSON contains a non-finite number')

    try:
        value = json.loads(text, object_pairs_hook=pairs, parse_constant=constant)
    except (ValueError, RecursionError) as error:
        raise CaptureError('unreadable JSON: ' + type(error).__name__) from None
    pending = [value]
    while pending:
        item = pending.pop()
        if isinstance(item, dict):
            pending.extend(item.keys())
            pending.extend(item.values())
        elif isinstance(item, list):
            pending.extend(item)
        elif isinstance(item, str) and re.search('[\ud800-\udfff]', item):
            raise CaptureError('JSON contains a lone surrogate')
    return value


def _fields(value, required, optional=(), path='$'):
    if not isinstance(value, dict) or set(value) - set(required) - set(optional) or set(required) - set(value):
        raise CaptureError(path + ': missing or unexpected fields')


def _text(value, path, nullable=False):
    if value is None and nullable:
        return None
    if not isinstance(value, str) or not value.strip():
        raise CaptureError(path + ': expected nonempty text')
    return value


def _bool(value, path, nullable=False):
    if value is None and nullable:
        return None
    if type(value) is not bool:
        raise CaptureError(path + ': expected a boolean')
    return value


def _url(value):
    _text(value, 'URL')
    try:
        url = urllib.parse.urlsplit(value)
        if (url.scheme != 'https' or not url.hostname or url.username is not None or
                url.password is not None or url.query or url.fragment or url.port not in (None, 443)):
            raise ValueError()
    except ValueError:
        raise CaptureError('URL must be https without credentials, query or fragment') from None
    return value


def release_url(unit):
    """The verified product/cycle endpoint; Java has no approved vendor mapping."""
    product, cycle = MAPPING[unit]
    return f'{API}/products/{product}/releases/{cycle}/'


def acquire(unit, reader):
    """Call an explicitly injected capture reader once; no default transport exists.

    reader receives the identified endpoint and returns the complete capture record.
    Its read_at is preserved. The caller owns transport/capture and any permission.
    """
    if not isinstance(unit, str) or unit not in MAPPING:
        raise CaptureError('unit has no verified product/cycle mapping')
    capture = reader(release_url(unit))
    if not isinstance(capture, dict) or capture.get('unit') != unit:
        raise CaptureError('injected reader returned another unit')
    return copy.deepcopy(capture)


def _instant(value, path):
    if not isinstance(value, str) or not re.fullmatch(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})', value):
        raise CaptureError(path + ': expected an ISO instant with offset')
    try:
        return datetime.datetime.fromisoformat(value).astimezone(datetime.timezone.utc)
    except (ValueError, OverflowError) as error:
        raise CaptureError(path + ': invalid or unrepresentable UTC instant (' + type(error).__name__ + ')') from None


def _date_fact(value, path):
    """Bounds are local uncertainty bounds, never a declared day attributed to a month."""
    if value is None:
        return {'raw': None, 'precision': 'unknown', 'bounds': None,
                'bounds_origin': 'local calendar uncertainty bounds, not upstream declared days'}
    if not isinstance(value, str):
        raise CaptureError(path + ': expected a date or null')
    try:
        if re.fullmatch(r'\d{4}-\d{2}-\d{2}', value):
            lower = upper = datetime.date.fromisoformat(value)
            precision = 'day'
        elif re.fullmatch(r'\d{4}-\d{2}', value):
            year, month = map(int, value.split('-'))
            lower = datetime.date(year, month, 1)
            upper = (datetime.date(year, 12, 31) if month == 12 else
                     datetime.date(year, month + 1, 1) - datetime.timedelta(days=1))
            precision = 'month'
        elif re.fullmatch(r'\d{4}', value):
            lower, upper = datetime.date(int(value), 1, 1), datetime.date(int(value), 12, 31)
            precision = 'year'
        else:
            raise ValueError()
    except (ValueError, OverflowError):
        raise CaptureError(path + ': invalid calendar date or precision') from None
    return {'raw': value, 'precision': precision, 'bounds': [lower.isoformat(), upper.isoformat()],
            'bounds_origin': 'local calendar uncertainty bounds, not upstream declared days'}


def _exact_date(value, path, nullable=True):
    fact = _date_fact(value, path)
    if fact['precision'] != 'day' and not (nullable and value is None):
        raise CaptureError(path + ': expected an exact calendar date')
    return fact


def _api_facts(body, target, read_at):
    try:
        document = strict_json(body.decode('utf-8'))
    except UnicodeDecodeError:
        raise CaptureError('response is not UTF-8') from None
    _fields(document, {'schema_version', 'generated_at', 'result'}, {'last_modified'})
    if not isinstance(document['schema_version'], str) or not re.fullmatch(r'1\.\d+\.\d+', document['schema_version']):
        raise CaptureError('unsupported API schema version')
    generated = _instant(document['generated_at'], '$.generated_at')
    if generated > read_at:
        raise CaptureError('generated_at is after captured read_at')
    modified = document.get('last_modified')
    if modified is not None and _instant(modified, '$.last_modified') > generated:
        raise CaptureError('last_modified is after generated_at')
    cycle = document['result']
    required = {'name', 'codename', 'label', 'releaseDate', 'isLts', 'ltsFrom', 'isEol', 'eolFrom',
                'isMaintained', 'latest', 'custom'}
    _fields(cycle, required, CYCLE_FIELDS - required, '$.result')
    if cycle['name'] != target[1]:
        raise CaptureError('response names another cycle')
    _text(cycle['codename'], 'codename', nullable=True)
    _text(cycle['label'], 'label')
    released = _exact_date(cycle['releaseDate'], 'releaseDate', nullable=False)
    if released['raw'] > generated.date().isoformat():
        raise CaptureError('releaseDate is after generated_at')
    _bool(cycle['isLts'], 'isLts')
    _exact_date(cycle['ltsFrom'], 'ltsFrom')
    ended = _bool(cycle['isEol'], 'isEol')
    maintained = _bool(cycle['isMaintained'], 'isMaintained')
    if not ended and not maintained:
        raise CaptureError('isEol false contradicts isMaintained false')
    for flag, date, nullable in [('isEoas', 'eoasFrom', False), ('isEoes', 'eoesFrom', True),
                                 ('isDiscontinued', 'discontinuedFrom', False)]:
        if flag in cycle or date in cycle:
            if flag not in cycle or date not in cycle:
                raise CaptureError('incomplete optional support phase')
            _bool(cycle[flag], flag, nullable=nullable)
            _exact_date(cycle[date], date)
    latest = cycle['latest']
    if latest is not None:
        _fields(latest, {'name', 'date', 'link'}, path='$.result.latest')
        _text(latest['name'], 'latest.name')
        _exact_date(latest['date'], 'latest.date')
        if latest['link'] is not None:
            _text(latest['link'], 'latest.link')
            # Auxiliary release links may carry anchors; they are not evidence source URLs.
            link = urllib.parse.urlsplit(latest['link'])
            if link.scheme != 'https' or not link.hostname or link.username or link.password:
                raise CaptureError('latest.link: expected a public https link')
    return {'product': target[0], 'cycle': target[1], 'isEol': ended,
            'end': _date_fact(cycle['eolFrom'], 'eolFrom'), 'end_semantics': 'unspecified_transition',
            'generated_at': document['generated_at'], 'last_modified': modified,
            'last_modified_provided': 'last_modified' in document,
            'schema_version': document['schema_version'], 'source_fields': cycle,
            'state_as_of': generated.date().isoformat()}


def _official_facts(capture, body, target, read_at):
    assertion = capture['official_assertion']
    _fields(assertion, {'product', 'cycle', 'isEol', 'eolFrom', 'end_semantics', 'basis'})
    if (assertion['product'], assertion['cycle']) != target:
        raise CaptureError('official extraction identifies another product/cycle')
    try:
        text = body.decode('utf-8')
    except UnicodeDecodeError:
        raise CaptureError('official captured response is not UTF-8') from None
    basis = _text(assertion['basis'], 'official_assertion.basis')
    if basis not in text or target[1] not in basis:
        raise CaptureError('official extraction lacks its literal basis in the raw body')
    end = _date_fact(assertion['eolFrom'], 'official_assertion.eolFrom')
    semantics = assertion['end_semantics']
    if semantics not in ('unspecified_transition', 'last_supported_day'):
        raise CaptureError('unsupported official end semantics')
    if semantics == 'last_supported_day' and (end['precision'] != 'day' or end['raw'] not in basis):
        raise CaptureError('inclusive declared end needs an exact date in its literal basis')
    return {'product': target[0], 'cycle': target[1], 'isEol': _bool(assertion['isEol'], 'isEol'),
            'end': end, 'end_semantics': semantics, 'state_as_of': read_at.date().isoformat(),
            'extraction': copy.deepcopy(assertion),
            'authenticity': 'identified official URL and caller-provided extraction; not independently authenticated'}


def _decision(facts, reference):
    ended, end = facts['isEol'], facts['end']
    if end['bounds'] is None:
        return ('ended' if ended else 'maintained'), None, 'explicit isEol; end date unknown'
    lower, upper = map(datetime.date.fromisoformat, end['bounds'])
    source_day = datetime.date.fromisoformat(facts['state_as_of'])
    inclusive = facts['end_semantics'] == 'last_supported_day'
    if inclusive:
        if ended == (source_day <= upper):
            raise CaptureError('explicit isEol contradicts the inclusive source date')
        if ended == (reference <= upper):
            return None, None, 'frozen source state does not establish the state at the reference date'
        return ('ended' if ended else 'maintained'), end['raw'], 'explicit isEol and explicit inclusive day'
    if (ended and source_day < lower) or (not ended and source_day > upper):
        raise CaptureError('explicit isEol contradicts the source transition interval')
    if lower <= reference <= upper:
        return None, None, 'reference lies within a transition interval with unspecified day semantics'
    if (ended and reference < lower) or (not ended and reference > upper):
        return None, None, 'frozen source state does not establish the state at the reference date'
    return ('ended' if ended else 'maintained'), None, 'explicit isEol; no inclusive declared end inferred'


def normalize_capture(capture, reference_date):
    """Normalize one real capture record, retaining raw bytes/metadata even on failure."""
    row = {'capture': copy.deepcopy(capture), 'classification': None, 'facts': None, 'evidence': None,
           'declared_end': None, 'diagnostics': [], 'blocking': False, 'selected': False}
    unit = capture.get('unit') if isinstance(capture, dict) else None
    if not isinstance(unit, str) or unit not in MAPPING:
        row.update(classification='unmapped_unit', diagnostics=['no verified distribution/product mapping'],
                   blocking=not isinstance(unit, str) or unit not in UNMAPPED_JAVA)
        return row
    try:
        _fields(capture, CAPTURE_FIELDS)
        form = capture['format']
        if form not in ('endoflife_v1', 'official_policy'):
            raise CaptureError('unknown capture format')
        row['source_class'] = 'secondary endoflife.date' if form == 'endoflife_v1' else 'identified official URL'
        expected = release_url(unit) if form == 'endoflife_v1' else OFFICIAL_URLS[MAPPING[unit][0]]
        if _url(capture['requested_url']) != expected:
            raise CaptureError('requested URL does not identify the mapped product/cycle or official policy')
        read_at = v.parse_instant(capture['read_at'])
        if read_at is None:
            raise CaptureError('captured read_at must be UTC with whole seconds')
        row['reuse'] = 'captured_history' if read_at.date() < reference_date else 'captured_on_or_after_reference'
        status, encoded, pin, transport = (capture[k] for k in
                                          ['http_status', 'body_base64', 'body_sha256', 'transport_error'])
        if transport is not None:
            _fields(transport, {'kind', 'type'})
            _text(transport['kind'], 'transport_error.kind')
            _text(transport['type'], 'transport_error.type')
            if status is not None or encoded is not None or pin is not None or capture['final_url'] is not None:
                raise CaptureError('transport failure without response has inconsistent response fields')
            if transport['kind'] not in s.NO_RESPONSE:
                row.update(classification='unrepresented_transport', blocking=True)
                row['diagnostics'].append('connection failure has no matching v1 no-response failure class')
                return row
            failure, body = transport['kind'], None
        else:
            if type(status) is not int or not 100 <= status <= 599:
                raise CaptureError('response requires an integer HTTP status')
            if not isinstance(encoded, str):
                raise CaptureError('response requires body_base64, including empty bodies')
            try:
                body = base64.b64decode(encoded, validate=True)
            except (binascii.Error, ValueError):
                raise CaptureError('invalid body_base64') from None
            if hashlib.sha256(body).hexdigest() != pin:
                raise CaptureError('captured body does not match its SHA-256')
            if _url(capture['final_url']) != expected:
                raise CaptureError('final URL no longer identifies the mapped source')
            failure = ('http_429' if status == 429 else 'http_5xx' if 500 <= status <= 599 else
                       'access_denied' if status in (401, 403) else None)
            if failure is None and not 200 <= status <= 299:
                row.update(classification='unrepresented_http', blocking=True)
                row['diagnostics'].append('404/410, redirects and other statuses do not establish upstream EOL')
                return row
        evidence = {'kind': 'upstream_policy', 'source': expected, 'read_at': capture['read_at'],
                    'http_status': status, 'failure': failure, 'sha256': pin, 'result': None}
        row['evidence'] = evidence
        if failure:
            row['classification'] = 'reading_failure'
        else:
            try:
                if form == 'endoflife_v1':
                    if capture['official_assertion'] is not None:
                        raise CaptureError('secondary API capture cannot carry an official assertion')
                    facts = _api_facts(body, MAPPING[unit], read_at)
                else:
                    facts = _official_facts(capture, body, MAPPING[unit], read_at)
                row['facts'] = facts
                result, declared, rule = _decision(facts, reference_date)
                row['diagnostics'].append(rule)
                if result is None:
                    row.update(classification='unrepresented_temporal', evidence=None, blocking=True)
                else:
                    evidence['result'] = result
                    row.update(classification='concluded', declared_end=declared)
            except (CaptureError, RecursionError) as error:
                evidence['failure'] = 'unreadable'
                row.update(classification='reading_failure')
                row['diagnostics'].append(str(error) if isinstance(error, CaptureError) else 'response nested too deeply')
        if read_at.date() > reference_date:
            row['blocking'] = True
            row['diagnostics'].append('capture is later than the reference date; read_at was not refreshed')
    except (CaptureError, TypeError, ValueError, RecursionError) as error:
        row.update(classification='invalid_capture_metadata', evidence=None, blocking=True)
        row['diagnostics'].append(str(error) if isinstance(error, CaptureError) else 'invalid capture metadata type')
    return row


def _validation(result):
    return {'valid': result.valid, 'problems': [p._asdict() for p in result.problems], 'units': list(result.units)}


def _state(evidence):
    readings = [v.Evidence('', e['kind'], v.parse_instant(e['read_at']), e['failure'] is None,
                           e['result'] == 'maintained', None, None, None, e['source']) for e in evidence]
    return v.state_of(s.UPSTREAM_SUPPORT, v.kind_status(readings))


def collect(document, captures, reference_date):
    """Return {document, valid_document, auxiliary}; invalid/unrepresentable output has no document.

    Only the existing upstream channel is changed. Captures and old upstream data stay
    in the auxiliary even when excluded by identified official-source precedence.
    No owner, due date, decision, unit or package is manufactured.
    """
    if not isinstance(reference_date, datetime.date) or isinstance(reference_date, datetime.datetime):
        raise CaptureError('reference_date must be an explicit calendar date')
    # Round-trip also bounds this API to the same JSON data accepted by the CLI.
    try:
        document = strict_json(json.dumps(document, allow_nan=False))
        captures = strict_json(json.dumps(captures, allow_nan=False))
    except (TypeError, ValueError, RecursionError):
        raise CaptureError('inputs must be finite Unicode JSON data') from None
    if not isinstance(captures, list):
        raise CaptureError('captures must be a list')
    rows = [normalize_capture(c, reference_date) for c in captures]
    initial = v.validate_document(document, reference_date)
    aux = {'purpose': 'informational upstream_support only; no policy, gate or publication authorization',
           'reference_date': reference_date.isoformat(), 'live_reads': False, 'clock_reads': False,
           'input_validation': _validation(initial), 'output_validation': None, 'captures': rows,
           'units': [], 'diagnostics': [], 'mapping_source': 'Claude Code lifecycle spike, pinned in README'}
    output = {'valid_document': False, 'document': None, 'auxiliary': aux}
    if not initial.valid:
        aux['diagnostics'].append('input context refused by the unchanged v1 validator')
        return output
    result = copy.deepcopy(document)
    names = {u['unit'] for u in result['units']}
    blocked = any(r['blocking'] for r in rows)
    if any(not isinstance(r['capture'], dict) or not isinstance(r['capture'].get('unit'), str)
           or r['capture']['unit'] not in names for r in rows):
        blocked = True
        aux['diagnostics'].append('capture has no corresponding unit in the input document')
    for unit in result['units']:
        name = unit['unit']
        old = copy.deepcopy(unit['channels'][s.UPSTREAM_SUPPORT])
        relevant = [r for r in rows if isinstance(r['capture'], dict) and r['capture'].get('unit') == name]
        report = {'unit': name, 'previous_upstream': old, 'excluded_previous_evidence': [],
                  'divergences': [], 'diagnostics': []}
        aux['units'].append(report)
        if old['evidence']:
            report['history_provenance_limit'] = (
                'closed v1 history has no captured body or extraction; URL/hash alone do not establish '
                'official authority. Replay the original capture with its unchanged read_at to supply '
                'that provenance. Otherwise the existing latest-concluded-reading rule applies.')
        if name in UNMAPPED_JAVA:
            unit['channels'][s.UPSTREAM_SUPPORT] = {'state': s.NO_EVIDENCE, 'declared_end': None, 'evidence': []}
            report['diagnostics'].append('Wolfi OpenJDK has no verified API vendor mapping; no vendor substituted')
        elif relevant and name in MAPPING:
            primary = [r for r in relevant if r['capture'].get('format') == 'official_policy' and
                       r['classification'] == 'concluded']
            decisive = []
            if primary:
                latest_primary = max(r['evidence']['read_at'] for r in primary)
                decisive = [r for r in primary if r['evidence']['read_at'] == latest_primary]
                conclusions = {r['evidence']['result'] for r in decisive}
                report['official_decisive'] = {'read_at': latest_primary,
                    'capture_indices': [rows.index(r) for r in decisive],
                    'result': next(iter(conclusions)) if len(conclusions) == 1 else None,
                    'conflict': len(conclusions) > 1}
                if len(conclusions) > 1:
                    blocked = True
                    report['diagnostics'].append('opposite official conclusions at the latest instant; no decisive result')
            selected = []
            for row in relevant:
                if primary and row['capture'].get('format') == 'endoflife_v1' and row['classification'] == 'concluded':
                    report['divergences'].append({'secondary_capture': rows.index(row),
                        'official_captures': [rows.index(r) for r in decisive],
                        'contradictory': any((r['facts']['isEol'], r['facts']['end']) !=
                                             (row['facts']['isEol'], row['facts']['end']) for r in decisive),
                        'rule': 'identified corresponding official conclusion retained; secondary stays in auxiliary'})
                    continue
                if row['evidence'] is not None:
                    row['selected'] = True
                    selected.append(row)
            history = copy.deepcopy(old['evidence'])
            if primary:
                excluded = [e for e in history if e['source'] == release_url(name) and e['failure'] is None
                            and (len(conclusions) > 1 or e['result'] not in conclusions)]
                report['excluded_previous_evidence'] = excluded
                for evidence in excluded:
                    report['divergences'].append({'historical_evidence': copy.deepcopy(evidence),
                        'official_captures': [rows.index(r) for r in decisive],
                        'contradictory': True,
                        'rule': 'secondary history cannot override the decisive current official conclusion'})
                history = [e for e in history if e not in excluded]
            evidence = history + [r['evidence'] for r in selected]
            concluded = [r for r in selected if r['classification'] == 'concluded']
            declared = old['declared_end']
            if concluded:
                latest = max(r['evidence']['read_at'] for r in concluded)
                ends = {r['declared_end'] for r in concluded if r['evidence']['read_at'] == latest}
                declared = next(iter(ends)) if len(ends) == 1 else None
            derived = _state(evidence)
            # Keep a legal placeholder on conflict; the real validator diagnoses the conflict.
            unit['channels'][s.UPSTREAM_SUPPORT] = {'state': derived or old['state'],
                                                   'declared_end': declared, 'evidence': evidence}
        report['channel'] = copy.deepcopy(unit['channels'][s.UPSTREAM_SUPPORT])
    checked = v.validate_document(result, reference_date)
    aux['output_validation'] = _validation(checked)
    if blocked:
        aux['diagnostics'].append('one or more captures have no valid v1 representation; channels above are informational candidates')
    if checked.valid and not blocked:
        output.update(valid_document=True, document=result)
    return output


def main(argv=None, stdout=None, stderr=None):
    """Actual offline CLI; 0 valid informative document, 1 refused/partial, 2 usage or local I/O."""
    stdout, stderr = stdout or sys.stdout, stderr or sys.stderr
    parser = argparse.ArgumentParser(prog='python -m tools.catalog_support.collect_upstream',
                                     description='Normalize captured upstream readings offline; no live transport.')
    parser.add_argument('input')
    parser.add_argument('--captures', required=True)
    parser.add_argument('--data-referencia', required=True)
    parser.add_argument('--auxiliar')
    parser.add_argument('--documento')
    args = parser.parse_args(argv)
    reference = v.parse_date(args.data_referencia)
    if reference is None:
        print('$: invalid reference date; expected YYYY-MM-DD', file=stderr)
        return 2
    try:
        document = strict_json(Path(args.input).read_bytes().decode('utf-8'))
        capture_file = strict_json(Path(args.captures).read_bytes().decode('utf-8'))
        _fields(capture_file, {'captures'})
        output = collect(document, capture_file['captures'], reference)
        targets = [Path(p) for p in [args.auxiliar, args.documento] if p is not None]
        if len({p.resolve() for p in targets}) != len(targets) or any(p.exists() for p in targets):
            raise CaptureError('output destinations must be distinct new files')
        if args.auxiliar:
            with Path(args.auxiliar).open('x', encoding='utf-8') as stream:
                json.dump(output['auxiliary'], stream, ensure_ascii=True, indent=2)
                stream.write('\n')
        if args.documento and output['valid_document']:
            with Path(args.documento).open('x', encoding='utf-8') as stream:
                json.dump(output['document'], stream, ensure_ascii=True, indent=2)
                stream.write('\n')
    except (OSError, UnicodeError, CaptureError, RecursionError) as error:
        message = str(error) if isinstance(error, CaptureError) else 'unable to read or create a local UTF-8 JSON file'
        print('$: ' + message, file=stderr)
        return 2
    print(json.dumps(output, ensure_ascii=True, indent=2), file=stdout)
    return 0 if output['valid_document'] else 1


if __name__ == '__main__':
    sys.exit(main())
