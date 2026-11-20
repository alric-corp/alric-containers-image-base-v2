"""APK versions and one package index per architecture: the installability evidence of CL-14 §9.

Two pure pieces, with no I/O and no clock:

- ``compare_versions`` orders two APK versions exactly as ``knqyf263/go-apk-version`` at
  ``041fdbb8563f839c2d5ed1fd380a697803ecdee1`` does. That is the comparator the pinned Trivy
  (v0.76.2, ``go.mod``) uses to report a Wolfi finding: ``installed.LessThan(fixed)`` in
  ``pkg/detector/ospkg/wolfi/wolfi.go``. Using the same order means "installable" is decided with
  the rule that made the scanner report the finding. The port mirrors the Go reader state by
  state and is checked against the library's own 728 test vectors
  (``tests/fixtures/scan_policy/go-apk-version-041fdbb.data``). The library is Apache-2.0
  (Copyright Teppei Fukuda); this is a port of its algorithm, with attribution in
  ``tests/fixtures/scan_policy/PROCEDENCIA.md``.
- ``InstallabilityObservation`` is what one package index of one architecture offered at one
  instant: the source, the distribution, the APK architecture, the instant, the SHA-256 of the
  index file and every version of every package name. ``observation_from_apkindex`` builds it
  from the text of an ``APKINDEX``.

What this module does not do: download the index, check its signature or prove it complete. The
producer of the observation does that, outside the verifier (NOVO-11, MAP-01 with the owner).
"""
from dataclasses import dataclass
from datetime import datetime, timedelta
import re

APK_ARCHITECTURES = ('x86_64', 'aarch64')
# OCI platform of a scanned manifest -> APK architecture of the Wolfi index. The pairs are the
# ones observed together: an amd64 image whose Trivy finding carries ``arch=x86_64`` in its purl,
# and the ``A:`` field of each index. Any other platform has no index here.
PLATFORM_ARCHITECTURE = {'linux/amd64': 'x86_64', 'linux/arm64': 'aarch64', 'linux/arm64/v8': 'aarch64'}
SHA256_HEX = re.compile(r'[0-9a-f]{64}')
# A version this module accepts: ASCII, no space, no comma (Trivy lists several fixed versions of
# a language package as "a, b"), at most 128 characters, and no digit run longer than 18, so the
# integer of every token fits the Go ``int`` of the original.
_VERSION_TEXT = re.compile(r'[0-9A-Za-z._+~-]{1,128}')
_LONG_DIGITS = re.compile(r'[0-9]{19,}')

_INVALID, _DIGIT_OR_ZERO, _DIGIT, _LETTER, _SUFFIX, _SUFFIX_NO, _REVISION_NO, _END = range(-1, 7)
_PRE_SUFFIXES = ('alpha', 'beta', 'pre', 'rc')
_POST_SUFFIXES = ('cvs', 'svn', 'git', 'hg', 'p')


def _digit(char):
    return '0' <= char <= '9' if char else False


def _lower(char):
    return 'a' <= char <= 'z' if char else False


class _Reader:
    """The ``bufio.Reader`` of the Go original, over ASCII text: read, unread, peek and discard.

    ``last`` is the size of the last rune read, or -1 when the last operation was not a read that
    returned a rune; as in Go, an unread after anything else does nothing.
    """

    __slots__ = ('text', 'at', 'last')

    def __init__(self, text):
        self.text, self.at, self.last = text, 0, -1

    def read(self):
        if self.at >= len(self.text):
            self.last = -1
            return ''
        self.at += 1
        self.last = 1
        return self.text[self.at - 1]

    def unread(self):
        if self.last > 0:
            self.at -= self.last
        self.last = -1

    def peek(self, size):
        self.last = -1
        return self.text[self.at:self.at + size]

    def discard(self, size):
        self.last = -1
        self.at = min(len(self.text), self.at + size)

    def next_token(self, kind):
        found = _INVALID
        char = self.read()
        if not char:
            found = _END
        if kind in (_DIGIT, _DIGIT_OR_ZERO) and _lower(char):
            found = _LETTER
        elif kind == _LETTER and _digit(char):
            found = _DIGIT
        elif kind == _SUFFIX and _digit(char):
            found = _SUFFIX_NO
        elif char == '.':
            found = _DIGIT_OR_ZERO
        elif char == '_':
            found = _SUFFIX
        elif char == '-':
            found = _REVISION_NO if self.read() else _INVALID
        if found in (_END, _LETTER, _DIGIT, _SUFFIX_NO):
            self.unread()
        if found < kind:
            if (found, kind) in ((_DIGIT_OR_ZERO, _DIGIT), (_SUFFIX, _SUFFIX_NO), (_DIGIT, _LETTER)):
                return found
            return _INVALID
        return found

    def token(self, kind):
        following, value = _INVALID, 0
        char = self.read()
        if kind == _DIGIT_OR_ZERO and char == '0':
            while True:                             # leading zeros count down
                value -= 1
                more = self.read()
                if not more:
                    break
                if more != '0':
                    self.unread()
                    break
            following = _DIGIT
        elif kind in (_DIGIT_OR_ZERO, _DIGIT, _SUFFIX_NO, _REVISION_NO):
            while _digit(char):
                value = value * 10 + (ord(char) - 48)
                char = self.read()
                if not char:
                    break
            self.unread()
        elif kind == _LETTER:
            value = ord(char) if char else 0
        elif kind == _SUFFIX:
            self.unread()
            for number, name in enumerate(_PRE_SUFFIXES):
                if self.peek(len(name)) == name:
                    value = number - len(_PRE_SUFFIXES)
                    self.discard(len(name))
                    break
            if value == 0:
                value = -1
                for number, name in enumerate(_POST_SUFFIXES):
                    if self.peek(len(name)) == name:
                        value = number
                        self.discard(len(name))
                        break
                if value < 0:
                    return -1, _INVALID
        else:
            return -1, _INVALID
        if not self.peek(1):
            kind = _END
        elif following != _INVALID:
            kind = following
        else:
            kind = self.next_token(kind)
        return value, kind


def compare_versions(first: str, second: str) -> int:
    """-1, 0 or 1, as ``go-apk-version`` compares ``first`` with ``second`` (invalid text included)."""
    if type(first) is not str or type(second) is not str:
        raise TypeError('APK versions are text')
    left, right = _Reader(first), _Reader(second)
    left_kind = right_kind = _DIGIT
    left_value = right_value = 0
    while left_kind == right_kind and left_kind not in (_END, _INVALID) and left_value == right_value:
        left_value, left_kind = left.token(left_kind)
        right_value, right_kind = right.token(right_kind)
    if left_value != right_value:
        return -1 if left_value < right_value else 1
    if left_kind == right_kind:
        return 0
    if left_kind == _SUFFIX and left.token(left_kind)[0] < 0:
        return -1
    if right_kind == _SUFFIX and right.token(right_kind)[0] < 0:
        return 1
    if left_kind != right_kind:
        return -1 if left_kind > right_kind else 1
    return 0


def _library_valid(text):
    kind, reader = _DIGIT, _Reader(text)
    while kind not in (_END, _INVALID):
        _, kind = reader.token(kind)
    return kind == _END


def valid_version(text) -> bool:
    """A single APK version this module decides on: the library's ``Valid`` plus the text limits above.

    The library alone accepts the empty text; here it is not a version.
    """
    return (type(text) is str and _VERSION_TEXT.fullmatch(text) is not None
            and _LONG_DIGITS.search(text) is None and _library_valid(text))


def _utc(moment, name):
    if type(moment) is not datetime or moment.tzinfo is None or moment.utcoffset() != timedelta(0):
        raise ValueError(f'{name} must be an aware datetime in UTC')
    return moment


@dataclass(frozen=True)
class InstallabilityObservation:
    """Every version of every package one index of one architecture offered at ``observed_at``."""

    source: str                       # the repository, e.g. the Wolfi URL; text, never fetched here
    distribution: str                 # the Trivy result type it serves, e.g. 'wolfi'
    architecture: str                 # one of APK_ARCHITECTURES
    observed_at: datetime             # when the index was read, aware UTC
    index_sha256: str                 # SHA-256 of the index file as read
    packages: tuple                   # ((name, (version, ...)), ...) sorted by name; a dict is accepted

    def __post_init__(self):
        for name in ('source', 'distribution'):
            value = getattr(self, name)
            if type(value) is not str or not value.strip() or value != value.strip():
                raise ValueError(f'{name} must be non-empty text without surrounding space')
        if self.architecture not in APK_ARCHITECTURES or type(self.architecture) is not str:
            raise ValueError(f'architecture must be one of {APK_ARCHITECTURES}')
        _utc(self.observed_at, 'observed_at')
        if type(self.index_sha256) is not str or SHA256_HEX.fullmatch(self.index_sha256) is None:
            raise ValueError('index_sha256 must be 64 lowercase hex digits')
        given = self.packages.items() if type(self.packages) is dict else self.packages
        if type(given) is not tuple and type(self.packages) is not dict:
            raise TypeError('packages must be a dict or a tuple of (name, versions) pairs')
        frozen = {}
        for pair in given:
            if type(pair) is not tuple or len(pair) != 2:
                raise TypeError('each package is a (name, versions) pair')
            name, versions = pair
            if name in frozen:
                raise ValueError(f'the package {name} appears twice')
            if type(name) is not str or not name or name != name.strip():
                raise ValueError('a package name is non-empty text without surrounding space')
            if type(versions) is not tuple or not versions or not all(type(item) is str and item for item in versions):
                raise ValueError(f'the versions of {name} must be a non-empty tuple of text')
            frozen[name] = versions
        if not frozen:
            raise ValueError('an index with no package is not an observation')
        object.__setattr__(self, 'packages', tuple(sorted(frozen.items())))
        object.__setattr__(self, '_by_name', frozen)

    def versions(self, package: str):
        """The versions offered for ``package``, or None when the index does not name it."""
        return self._by_name.get(package)


def observation_from_apkindex(text: str, *, source: str, distribution: str, architecture: str,
                              observed_at: datetime, index_sha256: str) -> InstallabilityObservation:
    """The observation of the ``APKINDEX`` text of one architecture.

    Records are separated by an empty line; each line is ``<letter>:<value>``. A record needs
    ``P`` (name), ``V`` (version) and ``A`` (architecture), and ``A`` must be ``architecture``:
    an index that mixes architectures is refused (ValueError), never read as another.
    """
    if type(text) is not str:
        raise TypeError('the APKINDEX text is text')
    packages = {}
    for number, record in enumerate(text.split('\n\n'), 1):
        lines = [line for line in record.split('\n') if line]
        if not lines:
            continue
        fields = {}
        for line in lines:
            key, colon, value = line.partition(':')
            if not colon or len(key) != 1:
                raise ValueError(f'record {number}: a line is not "<letter>:<value>"')
            if key in fields:
                raise ValueError(f'record {number}: the field {key} appears twice')
            fields[key] = value
        for key in ('P', 'V', 'A'):
            if not fields.get(key):
                raise ValueError(f'record {number}: no {key} field')
        if fields['A'] != architecture:
            raise ValueError(f'record {number}: architecture {fields["A"]} in an index of {architecture}')
        versions = packages.setdefault(fields['P'], [])
        if fields['V'] not in versions:
            versions.append(fields['V'])
    return InstallabilityObservation(source, distribution, architecture, observed_at, index_sha256,
                                     {name: tuple(items) for name, items in packages.items()})
