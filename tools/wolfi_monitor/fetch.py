"""GET-only collection of public Wolfi sources, one record per request.

Only ``https`` URLs on ``ALLOWED_HOSTS`` are requested, and every redirect
target is checked against the same list before it is followed. No credential,
cookie, proxy or token is used: the opener has no proxy, cookie or auth
handler, and no ``Authorization`` header is ever set. A record keeps the URL
without its query string (redirects to signed object URLs carry one), the start
and end instants in UTC, the outcome and the SHA-256 of the body.

Outcomes keep apart the forms of absence a monitor must not merge: ``http_404``
(the server answered "not found" now), ``http_429`` and ``http_5xx``
(transient by HTTP semantics, RFC 9110 §15.6 and RFC 6585 §4), ``dns``,
``tls``, ``timeout`` and ``connection``. A failed GET is never read as
"absent" by the report: it makes the dependent result inconclusive.
"""
import datetime
import hashlib
import http.client
import json
import os
import re
import socket
import ssl
import tempfile
import urllib.error
import urllib.parse
import urllib.request

from . import __version__

ALLOWED_HOSTS = frozenset({
    'packages.wolfi.dev',            # APKINDEX and the public signing key
    'github.com',                    # Discussions pages and user-attachments links
    'objects.githubusercontent.com',  # redirect target of user-attachments files
    'api.github.com',                # wolfi-dev/os branch and tree (public, no token)
})
USER_AGENT = f'factory-distroless-wolfi-monitor/{__version__}'
MAX_BYTES = 64 * 1024 * 1024
TIMEOUT = 60
KEPT_HEADERS = ('content-type', 'content-length', 'last-modified', 'etag', 'date')
_LABEL = re.compile(r'[a-z0-9][a-z0-9._-]{0,120}')  # always used with fullmatch: no '/', no leading '.'


class HostNotAllowed(Exception):
    """The URL is not https on an allowed host."""


class TooLarge(Exception):
    """The body exceeds the size limit."""


def utc_now():
    return datetime.datetime.now(datetime.timezone.utc)


def iso(instant):
    return instant.isoformat(timespec='microseconds').replace('+00:00', 'Z')


def check_url(url):
    parts = urllib.parse.urlsplit(url)
    if parts.scheme != 'https' or parts.hostname not in ALLOWED_HOSTS or parts.username \
            or parts.password or parts.port not in (None, 443):
        raise HostNotAllowed(f'URL fora da lista: {public_url(url)}')
    return parts


def public_url(url):
    """The URL without query string or fragment."""
    parts = urllib.parse.urlsplit(url)
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc.rsplit('@', 1)[-1], parts.path, '', ''))


class _CheckedRedirects(urllib.request.HTTPRedirectHandler):
    def __init__(self):
        super().__init__()
        self.chain = []

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        check_url(newurl)
        self.chain.append({'status': code, 'to': public_url(newurl)})
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new is not None and new.get_method() != 'GET':
            raise HostNotAllowed('redirecionamento mudaria o método')
        return new


def _build(redirects):
    """Opener with HTTPS only: no proxy, cookie or auth handler."""
    opener = urllib.request.OpenerDirector()
    for handler in (urllib.request.HTTPSHandler(context=ssl.create_default_context()),
                    urllib.request.HTTPDefaultErrorHandler(), urllib.request.HTTPErrorProcessor(),
                    redirects, urllib.request.UnknownHandler()):
        opener.add_handler(handler)
    return opener


def classify(exc):
    """Outcome name of a failed GET."""
    if isinstance(exc, HostNotAllowed):
        return 'host_not_allowed'
    if isinstance(exc, TooLarge):
        return 'too_large'
    if isinstance(exc, urllib.error.HTTPError):
        code = exc.code
        if code == 404:
            return 'http_404'
        if code == 429:
            return 'http_429'
        return 'http_5xx' if 500 <= code <= 599 else f'http_{code}'
    reason = exc.reason if isinstance(exc, urllib.error.URLError) else exc
    if isinstance(reason, HostNotAllowed):
        return 'host_not_allowed'
    if isinstance(reason, socket.gaierror):
        return 'dns'
    if isinstance(reason, (ssl.SSLError, ssl.CertificateError)):
        return 'tls'
    if isinstance(reason, (TimeoutError, socket.timeout)):
        return 'timeout'
    if isinstance(reason, (ConnectionError, OSError)):
        return 'connection'
    if isinstance(reason, http.client.HTTPException):
        return 'protocol'
    return 'error'


def check_label(label, records):
    """Refuse a label that is not a plain file name, or that a record of the collection already uses.

    A label names the body file ``<coleta>/files/<label>``. It is one name of
    ``[a-z0-9._-]`` that starts with a letter or digit, so it has no directory
    separator, is never ``.``, ``..``, empty or absolute, and cannot leave
    ``files``.
    """
    if not isinstance(label, str) or not _LABEL.fullmatch(label):
        raise ValueError(f'rótulo inválido: {label!r} (um nome só de [a-z0-9._-], começando por letra ou '
                         f'dígito, sem separador de diretório)')
    if any(r.get('label') == label for r in records):
        raise ValueError(f'rótulo repetido: {label}')


def write_file(path, data):
    """Write ``data`` to ``path`` through a temporary file in the same directory and ``os.replace``.

    ``os.replace`` renames over the final name, so a symbolic link already at
    ``path`` is replaced, never followed: nothing is written outside the directory.
    """
    directory = os.path.dirname(os.path.abspath(path))
    fd, temp = tempfile.mkstemp(prefix='.tmp-', dir=directory)
    try:
        os.chmod(temp, 0o644)
        with os.fdopen(fd, 'wb') as handle:
            handle.write(data)
        os.replace(temp, path)
    except BaseException:
        if os.path.lexists(temp):
            os.unlink(temp)
        raise


class Collector:
    """Performs GETs and writes ``coleta.json`` plus one file per successful body.

    Every body goes to ``<out_dir>/files/<label>``, created exclusively: an
    existing file or symbolic link at that name, or a ``files`` that is itself a
    link, is refused before anything is written.
    """

    def __init__(self, out_dir, opener_factory=_build, clock=utc_now, timeout=TIMEOUT, max_bytes=MAX_BYTES):
        self.out_dir = out_dir
        self.opener_factory = opener_factory
        self.clock = clock
        self.timeout = timeout
        self.max_bytes = max_bytes
        self.records = []
        os.makedirs(os.path.join(out_dir, 'files'), exist_ok=True)

    def _write_body(self, label, body):
        files = os.path.join(self.out_dir, 'files')
        if os.path.islink(files) or not os.path.isdir(files) or \
                os.path.realpath(files) != os.path.join(os.path.realpath(self.out_dir), 'files'):
            raise ValueError('destino inválido: <coleta>/files tem de ser um diretório da própria coleta')
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0)
        try:
            fd = os.open(os.path.join(files, label), flags, 0o644)
        except FileExistsError:
            raise ValueError(f'destino já existe: files/{label}') from None
        with os.fdopen(fd, 'wb') as handle:
            handle.write(body)
        return os.path.join('files', label)

    def get(self, label, kind, url, meta=None):
        check_label(label, self.records)
        record = {'label': label, 'kind': kind, 'method': 'GET', 'url': public_url(url),
                  'meta': meta or {}, 'started_at': iso(self.clock())}
        redirects = _CheckedRedirects()
        try:
            check_url(url)
            request = urllib.request.Request(url, method='GET', headers={'User-Agent': USER_AGENT})
            with self.opener_factory(redirects).open(request, timeout=self.timeout) as response:
                body = response.read(self.max_bytes + 1)
                if len(body) > self.max_bytes:
                    raise TooLarge(f'corpo acima de {self.max_bytes} bytes')
                status = response.status
                headers = {h: response.headers.get(h) for h in KEPT_HEADERS if response.headers.get(h)}
                final = public_url(response.geturl())
        except Exception as exc:  # noqa: BLE001 - every failure becomes a classified record
            record.update(outcome=classify(exc), status=getattr(exc, 'code', None),
                          error=f'{type(exc).__name__}: {exc}'[:300], redirects=redirects.chain,
                          finished_at=iso(self.clock()))
            self.records.append(record)
            return record, None
        path = self._write_body(label, body)
        record.update(outcome='ok' if status == 200 else f'http_{status}', status=status, headers=headers,
                      redirects=redirects.chain, final_url=final, bytes=len(body),
                      sha256=hashlib.sha256(body).hexdigest(), file=path, finished_at=iso(self.clock()))
        self.records.append(record)
        return record, body if status == 200 else None

    def add_declared(self, label, kind, path, url, obtained_at, expected_sha256, meta=None):
        """Register a local copy of a source read earlier (not observed by this run).

        The label is checked first, as in ``get``; then the hash of the copy; only
        then is ``files/<label>`` created, exclusively.
        """
        check_label(label, self.records)
        with open(path, 'rb') as handle:
            body = handle.read()
        digest = hashlib.sha256(body).hexdigest()
        if digest != expected_sha256:
            raise ValueError(f'SHA-256 da cópia local não confere: {digest} != {expected_sha256}')
        target = self._write_body(label, body)
        record = {'label': label, 'kind': kind, 'method': 'declared', 'url': public_url(url),
                  'meta': meta or {}, 'obtained_at_declared': obtained_at, 'registered_at': iso(self.clock()),
                  'outcome': 'declared', 'bytes': len(body), 'sha256': digest, 'file': target}
        self.records.append(record)
        return record

    def save(self, extra=None):
        document = {'schema': 1, 'tool_version': __version__, 'allowed_hosts': sorted(ALLOWED_HOSTS),
                    'records': self.records, **(extra or {})}
        text = json.dumps(document, ensure_ascii=False, indent=1) + '\n'
        write_file(os.path.join(self.out_dir, 'coleta.json'), text.encode('utf-8'))
        return document
