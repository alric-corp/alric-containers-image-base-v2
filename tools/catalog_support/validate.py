"""Validation of a catalog support file (KI-18, slice 1).

``validate_text(text, reference_date)`` parses and validates one file and returns a
``Result``: the refused fields, each with its JSON path, and a summary per unit.

The reference date is always an input. Nothing in this package reads the clock, so the
same file and the same date always give the same answer (README, "Tempo").

Two phases per unit: the structure first (fields, types, formats); then, only for a unit
whose structure is valid, the rules that tie each declared state to its evidence. A unit
with a structural problem gets no rule check, so one error does not cascade.
"""
import datetime
import json
import re
import urllib.parse
from typing import NamedTuple

from . import schema as s

_DATE = re.compile(r'([0-9]{4})-([0-9]{2})-([0-9]{2})\Z')
_INSTANT = re.compile(r'([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})Z\Z')
_SHA256 = re.compile(r'[0-9a-f]{64}\Z')
_UNIT = re.compile(r'[a-z0-9]+(?:-[a-z0-9]+)*\Z')
_PACKAGE = re.compile(r'[a-z0-9][a-z0-9+._-]*\Z')
_REPOSITORY = re.compile(r'[a-z0-9]+(?:[.-][a-z0-9]+)*\Z')
_VERSION = re.compile(r'[0-9A-Za-z][0-9A-Za-z+._~-]*\Z')
_SCHEME = re.compile(r'[A-Za-z][A-Za-z0-9+.-]*://')
_DNS_AUTHORITY = re.compile(r'\A(https://)([a-z0-9._-]+)(?=[:/]|\Z)', re.ASCII | re.IGNORECASE)
_EMBEDDED_URL = re.compile(r'[A-Za-z][A-Za-z0-9+.-]*://\S*')
_SURROGATE = re.compile('[\ud800-\udfff]')

# Status of one evidence kind, or of a composition of them.
POSITIVE, NEGATIVE, INCONCLUSIVE, ABSENT, CONFLICT = 'positive', 'negative', 'inconclusive', 'absent', 'conflict'

# fix_installable with more than one authorized repository (README §5.2). The rule between
# authorized repositories is not defined, so the channel is accepted only empty. Fixed texts:
# the same reason for every refused record, whatever the repositories or the evidence.
MULTIPLE_AUTHORIZED = (f'{s.FIX_INSTALLABLE} com mais de um repositório autorizado só é aceito vazio, sem '
                       f'evidência de repositório autorizado e em {s.NO_EVIDENCE}: a regra entre repositórios '
                       'autorizados não está definida')
MULTIPLE_AUTHORIZED_NOT_COUNTED = 'mais de um repositório autorizado: a regra entre eles não está definida'


class Problem(NamedTuple):
    path: str
    message: str


class Result(NamedTuple):
    problems: tuple
    units: tuple

    @property
    def valid(self):
        return not self.problems


class Evidence(NamedTuple):
    """A well-formed evidence, as the rules read it."""
    path: str
    kind: str
    at: datetime.datetime
    concluded: bool
    positive: bool
    repository: str
    package: str
    version: str
    source: str = None


def _fold_dns_host(url):
    """Comparison key for repository URLs. Keep the original spelling of every other component."""
    return _DNS_AUTHORITY.sub(lambda match: match[1] + match[2].lower(), url)


def source_identity(evidence):
    """The source of a reading in ``fix_available`` (README, §5.1, "Fonte").

    Two readings are of the same source when they have the same kind and the same
    ``source`` and, in a reading of a package repository, the same repository and the
    same package. The version is not part of it: it is what the source says, and a
    source that announces another version updates itself.
    """
    return evidence.kind, evidence.source, evidence.repository, evidence.package


def by_source(evidence):
    """The readings grouped by source, each group in list order."""
    groups = {}
    for item in evidence:
        groups.setdefault(source_identity(item), []).append(item)
    return list(groups.values())


def parse_date(value):
    """``AAAA-MM-DD`` as a calendar date, or None."""
    match = _DATE.match(value) if isinstance(value, str) else None
    if not match:
        return None
    try:
        return datetime.date(*map(int, match.groups()))
    except ValueError:
        return None


def parse_instant(value):
    """``AAAA-MM-DDTHH:MM:SSZ`` (UTC, whole seconds) as an aware datetime, or None."""
    match = _INSTANT.match(value) if isinstance(value, str) else None
    if not match:
        return None
    try:
        return datetime.datetime(*map(int, match.groups()), tzinfo=datetime.timezone.utc)
    except ValueError:
        return None


def kind_status(evidence):
    """Status of one evidence kind.

    The latest concluded reading decides; earlier ones are history. Failed readings only
    make the kind inconclusive when nothing concluded. Two concluded readings with
    opposite results at the same latest instant are a conflict.
    """
    concluded = [e for e in evidence if e.concluded]
    if not concluded:
        return INCONCLUSIVE if evidence else ABSENT
    last = max(e.at for e in concluded)
    results = {e.positive for e in concluded if e.at == last}
    if len(results) > 1:
        return CONFLICT
    return POSITIVE if results.pop() else NEGATIVE


def combine_all(statuses):
    """Every part is needed (steps, packages, architectures): one negative is enough to fail."""
    statuses = list(statuses)
    if CONFLICT in statuses:
        return CONFLICT
    if NEGATIVE in statuses:
        return NEGATIVE
    if statuses and all(status == POSITIVE for status in statuses):
        return POSITIVE
    if INCONCLUSIVE in statuses:
        return INCONCLUSIVE
    return ABSENT


def combine_any(statuses):
    """Any source is enough (fix announced): a negative needs every source concluded.

    Each status is already the status of one source (``by_source``): readings of
    different sources are never history of one another.
    """
    statuses = list(statuses)
    if CONFLICT in statuses:
        return CONFLICT
    if POSITIVE in statuses:
        return POSITIVE
    if INCONCLUSIVE in statuses:
        return INCONCLUSIVE
    if NEGATIVE in statuses:
        return NEGATIVE
    return ABSENT


def state_of(channel, status):
    """The state of ``channel`` that a status sustains (None for a conflict)."""
    positive, negative = s.CONCLUSIVE[channel]
    return {POSITIVE: positive, NEGATIVE: negative, INCONCLUSIVE: s.INCONCLUSIVE,
            ABSENT: s.NO_EVIDENCE}.get(status)


class _DuplicateKey(ValueError):
    pass


def _pairs(pairs):
    seen = {}
    for key, value in pairs:
        if key in seen:
            raise _DuplicateKey(key)
        seen[key] = value
    return seen


def _constant(name):
    raise ValueError(f'constante não permitida: {name}')


def _lone_surrogate(document):
    """The first key or string of ``document`` with a lone surrogate, or None.

    ``json`` decodes an escape such as ``\\ud800`` without its pair into a string that is
    not Unicode text and cannot be written in UTF-8. Iterative, so nesting depth is no
    concern here.
    """
    pending = [document]
    while pending:
        value = pending.pop()
        if isinstance(value, dict):
            for key, item in value.items():
                if _SURROGATE.search(key):
                    return key
                pending.append(item)
        elif isinstance(value, list):
            pending.extend(value)
        elif isinstance(value, str) and _SURROGATE.search(value):
            return value
    return None


def validate_text(text, reference_date):
    """Parse ``text`` as JSON (duplicate keys, NaN and lone surrogates refused) and validate it."""
    try:
        document = json.loads(text, object_pairs_hook=_pairs, parse_constant=_constant)
    except _DuplicateKey as error:
        return Result((Problem('$', f'chave duplicada no JSON: {error.args[0]!r}'),), ())
    except RecursionError:
        return Result((Problem('$', 'JSON aninhado demais'),), ())
    except ValueError as error:
        return Result((Problem('$', f'não é JSON válido: {error}'),), ())
    surrogate = _lone_surrogate(document)
    if surrogate is not None:
        return Result((Problem('$', f'texto com surrogate isolado, que não é Unicode nem se escreve em UTF-8: '
                                    f'{ascii(surrogate[:60])}'),), ())
    return validate_document(document, reference_date)


def validate_document(document, reference_date):
    """Validate a parsed document against the schema, on ``reference_date``."""
    if not isinstance(reference_date, datetime.date) or isinstance(reference_date, datetime.datetime):
        raise TypeError('reference_date must be a datetime.date')
    validator = _Validator(reference_date)
    validator.document(document)
    return Result(tuple(validator.problems), tuple(validator.units))


def _is_int(value):
    return type(value) is int


def _plain(value):
    """A non-empty string without leading or trailing whitespace."""
    return isinstance(value, str) and value != '' and value == value.strip()


class _Validator:
    def __init__(self, reference_date):
        self.reference = reference_date
        self.problems = []
        self.units = []
        self.known_repositories = set()
        self.repository_urls = {}

    def fail(self, path, message):
        self.problems.append(Problem(path, message))

    def fields(self, value, path, expected):
        """Exact field set: missing and unexpected fields are refused. False if not an object."""
        if not isinstance(value, dict):
            self.fail(path, 'deve ser um objeto')
            return False
        for name in sorted(expected - value.keys()):
            self.fail(f'{path}.{name}', 'campo ausente')
        for name in sorted(value.keys() - expected):
            self.fail(f'{path}.{name}', 'campo não previsto no schema')
        return True

    def https_url(self, value, path):
        if not _plain(value) or any(c.isspace() for c in value):
            self.fail(path, 'deve ser uma URL https sem espaços')
            return False
        try:
            parts = urllib.parse.urlsplit(value)
        except ValueError as error:  # documented: brackets, IPv6 host, NFKC in the netloc
            self.fail(path, f'URL malformada, que não se interpreta: {ascii(str(error))}')
            return False
        if parts.scheme != 'https' or not parts.hostname:
            self.fail(path, 'deve ser uma URL https')
            return False
        if '@' in parts.netloc:
            self.fail(path, 'URL com credencial')
            return False
        if parts.query or parts.fragment or value.endswith(('?', '#')):
            self.fail(path, 'URL com query ou fragmento')
            return False
        return True

    def date(self, value, path, nullable=False):
        if value is None and nullable:
            return None
        parsed = parse_date(value)
        if parsed is None:
            self.fail(path, 'data inválida: o formato é AAAA-MM-DD, com data de calendário existente')
        return parsed

    def names(self, value, path, pattern, what, allow_empty=False):
        """A list of unique names matching ``pattern``; None when refused."""
        if not isinstance(value, list) or (not value and not allow_empty):
            self.fail(path, f'deve ser uma lista{"" if allow_empty else " não vazia"} de {what}')
            return None
        ok = True
        seen = set()
        for index, item in enumerate(value):
            if not isinstance(item, str) or not pattern.match(item):
                self.fail(f'{path}[{index}]', f'{what} inválido: {item!r}')
                ok = False
            elif item in seen:
                self.fail(f'{path}[{index}]', f'{what} repetido: {item!r}')
                ok = False
            else:
                seen.add(item)
        return value if ok else None

    # Document ---------------------------------------------------------------------------

    def document(self, document):
        if not self.fields(document, '$', s.TOP_FIELDS):
            return
        if 'schema' in document and document['schema'] != s.SCHEMA:
            self.fail('$.schema', f'deve ser {s.SCHEMA!r}')
        if 'schema_version' in document and (not _is_int(document['schema_version'])
                                             or document['schema_version'] != s.SCHEMA_VERSION):
            self.fail('$.schema_version', f'versão não suportada; esta ferramenta lê a {s.SCHEMA_VERSION}')
        if 'repositories' in document:
            self.repositories(document['repositories'], '$.repositories')
        if 'units' not in document:
            return
        units = document['units']
        if not isinstance(units, list) or not units:
            self.fail('$.units', 'deve ser uma lista não vazia de unidades')
            return
        seen = {}
        for index, unit in enumerate(units):
            path = f'$.units[{index}]'
            name = self.unit(unit, path)
            if name is None:
                continue
            if name in seen:
                self.fail(f'{path}.unit', f'unidade repetida: {name!r} já aparece em $.units[{seen[name]}]')
            else:
                seen[name] = index

    def repositories(self, repositories, path):
        if not isinstance(repositories, dict) or not repositories:
            self.fail(path, 'deve ser um objeto com ao menos um repositório')
            return
        for rid, entry in repositories.items():
            entry_path = f'{path}.{rid}'
            if not _REPOSITORY.match(rid):
                self.fail(entry_path, f'id de repositório inválido: {rid!r}')
                continue
            self.known_repositories.add(rid)
            if self.fields(entry, entry_path, s.REPOSITORY_FIELDS) and 'url' in entry:
                if self.https_url(entry['url'], f'{entry_path}.url'):
                    self.repository_urls[rid] = _fold_dns_host(entry['url']).rstrip('/')

    # Unit -------------------------------------------------------------------------------

    def unit(self, unit, path):
        """Validate one unit; returns its name when the name itself is valid."""
        before = len(self.problems)
        if not self.fields(unit, path, s.UNIT_FIELDS):
            return None
        name = unit.get('unit')
        if 'unit' in unit and (not isinstance(name, str) or not _UNIT.match(name)):
            self.fail(f'{path}.unit', f'nome de unidade inválido: {name!r}')
            name = None
        packages = authorized = None
        if 'packages' in unit:
            packages = self.names(unit['packages'], f'{path}.packages', _PACKAGE, 'pacote')
        if 'authorized_repositories' in unit:
            authorized = self.names(unit['authorized_repositories'], f'{path}.authorized_repositories',
                                    _REPOSITORY, 'repositório')
            for index, rid in enumerate(authorized or ()):
                if rid not in self.known_repositories:
                    self.fail(f'{path}.authorized_repositories[{index}]',
                              f'repositório não declarado em $.repositories: {rid!r}')
        due = owner = None
        if 'review_by' in unit and self.fields(unit['review_by'], f'{path}.review_by', s.REVIEW_FIELDS):
            review = unit['review_by']
            if 'owner' in review:
                owner = review['owner']
                if not _plain(owner):
                    self.fail(f'{path}.review_by.owner', 'dono nominal obrigatório: texto não vazio')
            if 'due' in review:
                due = self.date(review['due'], f'{path}.review_by.due')
        decision = None
        if 'review_decision' in unit and unit['review_decision'] is not None:
            decision = self.decision(unit['review_decision'], f'{path}.review_decision')
        channels = {}
        if 'channels' in unit and self.fields(unit['channels'], f'{path}.channels', set(s.CHANNELS)):
            for channel in s.CHANNELS:
                if channel in unit['channels']:
                    channels[channel] = self.channel(channel, unit['channels'][channel],
                                                     f'{path}.channels.{channel}', packages or ())
        if len(self.problems) == before:
            self.rules(name, path, packages, authorized, owner, due, decision, channels)
        return name

    def decision(self, decision, path):
        if not self.fields(decision, path, s.DECISION_FIELDS):
            return None
        for name in ('by', 'reference', 'summary'):
            if name in decision and not _plain(decision[name]):
                self.fail(f'{path}.{name}', 'texto não vazio obrigatório')
        recorded = None
        if 'recorded_on' in decision:
            recorded = self.date(decision['recorded_on'], f'{path}.recorded_on')
            if recorded is not None and recorded > self.reference:
                self.fail(f'{path}.recorded_on', f'decisão registrada depois da data de referência '
                                                 f'{self.reference.isoformat()}')
        return recorded

    # Channels ---------------------------------------------------------------------------

    def channel(self, channel, value, path, packages):
        """Structure of one channel. Returns its parsed parts for the rules."""
        if not self.fields(value, path, s.CHANNEL_FIELDS[channel]):
            return None
        parsed = {'state': self.state(channel, value.get('state'), f'{path}.state') if 'state' in value else None}
        if channel == s.UPSTREAM_SUPPORT and 'declared_end' in value:
            parsed['declared_end'] = self.date(value['declared_end'], f'{path}.declared_end', nullable=True)
        if channel == s.FIX_AVAILABLE:
            if 'version' in value:
                version = value['version']
                if version is not None and (not isinstance(version, str) or not _VERSION.match(version)):
                    self.fail(f'{path}.version', 'versão inválida: texto sem espaços, ou null')
                parsed['version'] = version
            if 'references' in value:
                if not isinstance(value['references'], list):
                    self.fail(f'{path}.references', 'deve ser uma lista')
                else:
                    seen = set()
                    for index, item in enumerate(value['references']):
                        if not _plain(item):  # type first: only valid text goes into the set
                            self.fail(f'{path}.references[{index}]',
                                      'referência inválida: deve ser texto não vazio, sem espaço nas pontas')
                        elif item in seen:
                            self.fail(f'{path}.references[{index}]', f'referência repetida: {item!r}')
                        else:
                            seen.add(item)
        if channel == s.FIX_INSTALLABLE:
            parsed['architectures'] = {}
            if 'architectures' in value and self.fields(value['architectures'], f'{path}.architectures',
                                                        set(s.ARCHITECTURES)):
                for arch in s.ARCHITECTURES:
                    if arch not in value['architectures']:
                        continue
                    arch_path = f'{path}.architectures.{arch}'
                    entry = value['architectures'][arch]
                    if not self.fields(entry, arch_path, s.ARCHITECTURE_FIELDS):
                        continue
                    parsed['architectures'][arch] = {
                        'state': self.state(channel, entry.get('state'), f'{arch_path}.state')
                        if 'state' in entry else None,
                        'evidence': self.evidence_list(channel, entry.get('evidence'), f'{arch_path}.evidence',
                                                       packages) if 'evidence' in entry else (),
                    }
        elif 'evidence' in value:
            parsed['evidence'] = self.evidence_list(channel, value['evidence'], f'{path}.evidence', packages)
        return parsed

    def state(self, channel, value, path):
        if value not in s.STATES[channel]:
            self.fail(path, f'estado {value!r} não existe em {channel}; aceitos: {", ".join(s.STATES[channel])}')
            return None
        return value

    def evidence_list(self, channel, value, path, packages):
        if not isinstance(value, list):
            self.fail(path, 'deve ser uma lista de evidências')
            return ()
        parsed = []
        for index, item in enumerate(value):
            evidence = self.evidence(channel, item, f'{path}[{index}]', packages)
            if evidence is not None:
                parsed.append(evidence)
        return tuple(parsed)

    def evidence(self, channel, value, path, packages):
        """Structure of one evidence; None when anything is refused."""
        if not isinstance(value, dict):
            self.fail(path, 'deve ser um objeto')
            return None
        kind = value.get('kind')
        if kind not in s.CHANNEL_KINDS[channel]:
            self.fail(f'{path}.kind', f'tipo de evidência {kind!r} não é aceito em {channel}; '
                                      f'aceitos: {", ".join(s.CHANNEL_KINDS[channel])}')
            return None
        spec = s.KINDS[kind]
        before = len(self.problems)
        self.fields(value, path, s.evidence_fields(kind))
        source = value.get('source')
        is_url = _plain(source) and _SCHEME.match(source) is not None
        if 'source' in value:
            if not _plain(source):
                self.fail(f'{path}.source', 'fonte obrigatória: texto não vazio')
            elif is_url:
                self.https_url(source, f'{path}.source')
            else:  # a command: every URL inside it follows the same rule
                for embedded in _EMBEDDED_URL.findall(source):
                    self.https_url(embedded, f'{path}.source')
        at = None
        if 'read_at' in value:
            at = parse_instant(value['read_at'])
            if at is None:
                self.fail(f'{path}.read_at', 'instante inválido: o formato é AAAA-MM-DDTHH:MM:SSZ, em UTC')
            elif at.date() > self.reference:
                self.fail(f'{path}.read_at', f'leitura posterior à data de referência {self.reference.isoformat()}')
        status = value.get('http_status')
        if 'http_status' in value and status is not None and (not _is_int(status) or not 100 <= status <= 599):
            self.fail(f'{path}.http_status', 'status HTTP inválido: inteiro de 100 a 599, ou null')
            status = None
        failure = value.get('failure')
        if 'failure' in value and failure is not None and failure not in s.FAILURES:
            self.fail(f'{path}.failure', f'falha {failure!r} desconhecida; aceitas: {", ".join(s.FAILURES)}')
        sha = value.get('sha256')
        if 'sha256' in value and sha is not None and (not isinstance(sha, str) or not _SHA256.match(sha)):
            self.fail(f'{path}.sha256', 'SHA-256 inválido: 64 dígitos hexadecimais minúsculos, ou null')
        result = value.get('result')
        if 'result' in value and result is not None and result not in (spec.positive, spec.negative):
            self.fail(f'{path}.result', f'resultado {result!r} não existe para {kind}; '
                                        f'aceitos: {spec.positive}, {spec.negative}')
        if len(self.problems) == before:
            self.reading(value, path, spec, failure, result, status, sha)
        repository = value.get('repository')
        if spec.repository and 'repository' in value:
            if not isinstance(repository, str):  # type first: the set lookup needs text
                self.fail(f'{path}.repository', f'id de repositório inválido: {repository!r}; deve ser texto')
            elif repository not in self.known_repositories:
                self.fail(f'{path}.repository', f'repositório não declarado em $.repositories: {repository!r}')
            elif spec.under_repository and is_url:
                base = self.repository_urls.get(repository)
                location = _fold_dns_host(source)
                if base is not None and not (location == base or location.startswith(base + '/')):
                    self.fail(f'{path}.source', f'a URL não está sob o repositório {repository!r}')
        package = value.get('package')
        if spec.package and 'package' in value and package not in packages:
            self.fail(f'{path}.package', f'pacote fora de packages da unidade: {package!r}')
        version = value.get('version')
        if spec.version and 'version' in value and (not isinstance(version, str) or not _VERSION.match(version)):
            self.fail(f'{path}.version', 'versão inválida: texto sem espaços')
        if len(self.problems) != before:
            return None
        return Evidence(path, kind, at, failure is None, result == spec.positive, repository, package, version,
                        source)

    def reading(self, value, path, spec, failure, result, status, sha):
        """Coherence of one reading: outcome, response, status and SHA-256."""
        if failure is None and result is None:
            self.fail(f'{path}.result', 'leitura sem falha precisa de resultado')
        if failure is not None and result is not None:
            self.fail(f'{path}.result', 'leitura com falha não tem resultado: ela é inconclusiva')
        if failure in s.NO_RESPONSE:
            if sha is not None:
                self.fail(f'{path}.sha256', f'falha {failure} não teve resposta: o SHA-256 é null')
            if status is not None:
                self.fail(f'{path}.http_status', f'falha {failure} não teve resposta: o status é null')
        elif sha is None:
            self.fail(f'{path}.sha256', 'leitura com resposta exige o SHA-256 do que foi lido')
        if failure == 'http_429' and status != 429:
            self.fail(f'{path}.http_status', 'falha http_429 exige status 429')
        if failure == 'http_5xx' and not (status is not None and 500 <= status <= 599):
            self.fail(f'{path}.http_status', 'falha http_5xx exige status de 500 a 599')
        if failure == 'access_denied' and status not in (None, 401, 403):
            self.fail(f'{path}.http_status', 'falha access_denied exige status 401, 403 ou null')
        if failure == 'unreadable' and status is not None and not 200 <= status <= 299:
            self.fail(f'{path}.http_status', 'falha unreadable exige status 2xx ou null')
        if failure is None and status is not None and not 200 <= status <= 299:
            if status in (404, 410):
                if result != spec.negative:
                    self.fail(f'{path}.http_status', f'status {status} só sustenta o resultado {spec.negative}')
            else:
                self.fail(f'{path}.http_status', f'status {status} não conclui uma leitura: registre a falha')

    # Rules ------------------------------------------------------------------------------

    def rules(self, name, path, packages, authorized, owner, due, decision, channels):
        """Tie each declared state to its evidence; check review_by on the reference date."""
        summary = {'unit': name, 'states': {}, 'fix_installable_by_architecture': {}, 'not_counted': []}
        authorized = set(authorized)
        expired = due < self.reference
        if expired and decision is None:
            self.fail(f'{path}.review_by.due', f'review_by vencido em {due.isoformat()} sem decisão registrada '
                                               f'(data de referência {self.reference.isoformat()})')
        if expired and decision is not None and decision < due:
            self.fail(f'{path}.review_decision.recorded_on',
                      f'decisão de {decision.isoformat()} é anterior ao prazo {due.isoformat()} '
                      f'e não cobre o vencimento')
        summary['review_by'] = {'owner': owner, 'due': due.isoformat(), 'expired': expired,
                                'decision_recorded': decision is not None}

        upstream = channels[s.UPSTREAM_SUPPORT]
        derived = state_of(s.UPSTREAM_SUPPORT, kind_status(upstream['evidence']))
        self.compare(f'{path}.channels.{s.UPSTREAM_SUPPORT}', upstream['state'], derived, upstream['evidence'])
        end = upstream['declared_end']
        if end is not None and upstream['state'] == s.UPSTREAM_MAINTAINED and end < self.reference:
            self.fail(f'{path}.channels.{s.UPSTREAM_SUPPORT}.declared_end',
                      f'fim declarado {end.isoformat()} já passou na data de referência: '
                      f'{s.UPSTREAM_MAINTAINED} contradiz o próprio registro')
        if end is not None and upstream['state'] == s.UPSTREAM_ENDED and end >= self.reference:
            self.fail(f'{path}.channels.{s.UPSTREAM_SUPPORT}.declared_end',
                      f'fim declarado {end.isoformat()} ainda não passou na data de referência: '
                      f'{s.UPSTREAM_ENDED} contradiz o próprio registro')
        summary['states'][s.UPSTREAM_SUPPORT] = derived

        public = channels[s.PUBLIC_CHANNEL]
        recipes = [e for e in public['evidence'] if e.kind == 'recipe']
        for e in public['evidence']:
            if e.kind != 'recipe':
                summary['not_counted'].append({'path': e.path, 'reason': 'tipo complementar: não decide o canal'})
        derived = state_of(s.PUBLIC_CHANNEL, kind_status(recipes))
        self.compare(f'{path}.channels.{s.PUBLIC_CHANNEL}', public['state'], derived, recipes,
                     hint='só a leitura da receita decide este canal; índice e aviso são complementares')
        summary['states'][s.PUBLIC_CHANNEL] = derived

        fix = channels[s.FIX_AVAILABLE]
        releases = [e for e in fix['evidence'] if e.kind == 'upstream_release']
        advisories = []
        for e in fix['evidence']:
            if e.kind == 'advisory':
                if e.repository in authorized:
                    advisories.append(e)
                else:
                    summary['not_counted'].append({'path': e.path, 'reason': 'repositório não autorizado'})
        # The latest reading decides within each source; only then the sources combine in "or".
        derived = state_of(s.FIX_AVAILABLE, combine_any(kind_status(group)
                                                        for group in by_source(releases + advisories)))
        self.compare(f'{path}.channels.{s.FIX_AVAILABLE}', fix['state'], derived, releases + advisories)
        target = fix['version']
        if target is not None and fix['state'] != s.FIX_ANNOUNCED:
            self.fail(f'{path}.channels.{s.FIX_AVAILABLE}.version',
                      f'versão-alvo só existe com {s.FIX_ANNOUNCED}: use null')
        versions = set()
        for group in by_source(advisories):
            if kind_status(group) == POSITIVE:
                last = max(e.at for e in group if e.concluded)
                versions |= {e.version for e in group if e.concluded and e.at == last}
        if versions and sorted(versions) != [target]:
            message = (f'a versão-alvo {target!r} difere da última correção anunciada pelo repositório '
                       f'autorizado ({", ".join(sorted(versions))})')
            if len(versions) > 1:
                message += ': as fontes que anunciam divergem, e a unidade tem uma só versão-alvo'
            self.fail(f'{path}.channels.{s.FIX_AVAILABLE}.version', message)
        summary['states'][s.FIX_AVAILABLE] = derived

        installable = channels[s.FIX_INSTALLABLE]
        if len(authorized) > 1:  # README §5.2: no rule between authorized repositories, so only empty
            self.only_empty(path, installable, authorized, summary)
            self.units.append(summary)
            return
        by_arch = []
        for arch in s.ARCHITECTURES:
            entry = installable['architectures'][arch]
            counted = []
            for e in entry['evidence']:
                if e.repository not in authorized:
                    summary['not_counted'].append({'path': e.path, 'reason': 'repositório não autorizado'})
                elif target is None or e.version != target:
                    summary['not_counted'].append({'path': e.path, 'reason': 'versão diferente da versão-alvo'})
                else:
                    counted.append(e)
            per_package = []
            for package in packages:
                mine = [e for e in counted if e.package == package]
                per_package.append(combine_all(kind_status([e for e in mine if e.kind == step])
                                               for step in s.DECIDING[s.FIX_INSTALLABLE]))
            status = combine_all(per_package)
            by_arch.append(status)
            derived = state_of(s.FIX_INSTALLABLE, status)
            self.compare(f'{path}.channels.{s.FIX_INSTALLABLE}.architectures.{arch}', entry['state'], derived,
                         counted, hint='só conta a evidência do repositório autorizado e da versão-alvo; '
                                       'instalável exige índice, download e instalação de cada pacote')
            summary['fix_installable_by_architecture'][arch] = derived
        derived = state_of(s.FIX_INSTALLABLE, combine_all(by_arch))
        self.compare(f'{path}.channels.{s.FIX_INSTALLABLE}', installable['state'], derived, (),
                     hint='a unidade só é instalável se todas as arquiteturas forem',
                     composed=True)
        summary['states'][s.FIX_INSTALLABLE] = derived
        self.units.append(summary)

    def only_empty(self, path, installable, authorized, summary):
        """fix_installable of a unit with more than one authorized repository (README §5.2).

        Accepted only empty: no evidence from any authorized repository, whether or not it is of
        the target version, in either architecture, and SEM_EVIDENCIA in both architectures and in
        the unit. Anything else is refused once, on the channel, with the fixed reason, and no state
        is derived. Evidence from a repository that is not authorized is recorded and does not
        count, as with one authorized repository, and does not trigger the refusal.
        """
        evidence = [e for arch in s.ARCHITECTURES for e in installable['architectures'][arch]['evidence']]
        states = [installable['state']] + [installable['architectures'][arch]['state'] for arch in s.ARCHITECTURES]
        refused = (any(e.repository in authorized for e in evidence)
                   or any(state != s.NO_EVIDENCE for state in states))
        for e in evidence:
            reason = MULTIPLE_AUTHORIZED_NOT_COUNTED if e.repository in authorized else 'repositório não autorizado'
            summary['not_counted'].append({'path': e.path, 'reason': reason})
        derived = None if refused else s.NO_EVIDENCE
        for arch in s.ARCHITECTURES:
            summary['fix_installable_by_architecture'][arch] = derived
        summary['states'][s.FIX_INSTALLABLE] = derived
        if refused:
            self.fail(f'{path}.channels.{s.FIX_INSTALLABLE}', MULTIPLE_AUTHORIZED)

    def compare(self, path, declared, derived, counted, hint=None, composed=False):
        """Refuse a declared state that the evidence does not sustain."""
        if derived is None:
            if not composed:  # the architecture already reported the conflict
                self.fail(f'{path}.evidence',
                          'leituras concluídas contraditórias no mesmo instante: o estado não pode ser derivado')
            return
        if declared == derived:
            return
        if composed:
            message = f'estado declarado {declared}; a composição das arquiteturas dá {derived}: {hint}'
        elif derived == s.NO_EVIDENCE:
            message = f'estado {declared} sem evidência que o sustente'
            if hint:
                message += f' ({hint})'
        elif derived == s.INCONCLUSIVE and declared in s.CONCLUSIVE_STATES:
            message = (f'estado {declared} sustentado só por leituras inconclusivas: a evidência dá '
                       f'{s.INCONCLUSIVE}')
        else:
            message = f'estado declarado {declared}; a evidência sustenta {derived}'
        self.fail(f'{path}.state', message)
