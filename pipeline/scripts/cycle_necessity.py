#!/usr/bin/env python3
"""The second source of the need for a cycle (#179 cut 3c, #239; D59 section 7): what the officials say is new.

The first source of ``cycle_schedule.py`` is the material basis of a unit (its recipes, components, policy) against
the last COMPLETE cycle: it sees what a commit changed. It cannot see what the world changed under an unchanged
commit: Wolfi builds a newer package, a vendor releases a newer runtime. This module reads that, from official
sources only, and nothing else (no aggregator, no advisory feed, no lifecycle service of a third party):

* **Wolfi.** The official ``APKINDEX.tar.gz`` of ``packages.wolfi.dev`` (``x86_64`` and ``aarch64``), whose signature is
  verified against the public key the repository already pins (``pipeline/melange/keys/wolfi-signing.rsa.pub``, the same
  file melange trusts). The versions the last COMPLETE build resolved are the ones of the SPDX SBOMs that build preserved
  (artifact ``sbom-and-build-inputs-<attempt>`` of its build run, hashed to the digest of its listing). A package that has a
  newer version in the index than in that SBOM is ``WOLFI_CHANGED``. A signed index carries no time, so an index whose newest
  package is older than ``INDEX_MAX_AGE_DAYS`` is refused (a replayed old index must not read as "nothing new").
* **Vendors**, for the units on a route (the Factory packages of ``pipeline/route-origins.json``). Node: the signed
  ``SHASUMS256.txt`` of ``latest-vNN.x`` of nodejs.org, verified with the pinned release keys by the ``verify-release.sh`` the
  repository already has (GnuPG, a closed keyring). .NET: the official ``releases.json`` of the channel, from the two official
  channels (builds.dotnet.microsoft.com and the dotnet/core repository), which must agree; Microsoft names a detached PKCS#7
  signature of the file that this module does not verify, and says so in the evidence (``signature_not_verified``). The pin is the version in
  the melange recipe of the package. A vendor version newer than the pin is ``UPSTREAM_CHANGED``.

Every read is recorded with its source, the instant (UTC) and the SHA-256 of the bytes. Anything that is not proven is
``Unread``: an unreadable source, a signature that does not verify, a source that disagrees with its twin, a package the
index does not know, a version the comparison cannot order, a route package without a vendor reader. ``Unread`` is the
HOLD of the unit (undetermined, never ``NO_CHANGE`` and never ``ELIGIBLE``). The comparison of versions is the one of
apk-tools (``compare_versions``); a version it does not parse is ``Unread``.

What it does not cover (said in the record): a new dependency that is not in the baseline SBOM, a vendor line other than
the pinned one, the vulnerabilities (that is the scan), and the signature of the .NET file.
"""
import hashlib
from importlib import util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
from urllib.parse import unquote
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener
import zipfile
import io

WOLFI_INDEX_URL = 'https://packages.wolfi.dev/os/{arch}/APKINDEX.tar.gz'
WOLFI_KEY_PATH = 'pipeline/melange/keys/wolfi-signing.rsa.pub'
ARCHES = ('x86_64', 'aarch64')
SBOM_ARTIFACT = 'sbom-and-build-inputs-{attempt}'
INDEX_LIMIT = 64 * 1024 * 1024
SBOM_MEMBER_LIMIT = 16 * 1024 * 1024
RELEASES_LIMIT = 8 * 1024 * 1024
MANIFEST_LIMIT = 2 * 1024 * 1024
SIGNATURE_LIMIT = 65536
INDEX_MAX_AGE_DAYS = 7
DAY_SECONDS = 86400
HOSTS = frozenset({'packages.wolfi.dev', 'nodejs.org', 'builds.dotnet.microsoft.com', 'raw.githubusercontent.com'})
DOTNET_MICROSOFT = 'https://builds.dotnet.microsoft.com/dotnet/release-metadata/{channel}/releases.json'
DOTNET_REPOSITORY = 'https://raw.githubusercontent.com/dotnet/core/main/release-notes/{channel}/releases.json'
NODE_MANIFEST = 'https://nodejs.org/dist/latest-v{major}.x/SHASUMS256.txt'
NODE_SIGNATURE = 'https://nodejs.org/dist/latest-v{major}.x/SHASUMS256.txt.sig'
# The vendor readers: the Factory packages they know. A route package outside this table is Unread, never skipped.
DOTNET_PACKAGES = {'factory-aspnet-10': 'aspnetcore-runtime', 'factory-dotnet-10-sdk': 'sdk'}
NODE_PACKAGES = {'image-base-nodejs-22': (22, 'pipeline/release/nodejs22'), 'image-base-nodejs-24': (24, 'pipeline/release/nodejs24')}
CHANGES_LISTED = 40            # the changed packages named one by one in a record; the count says the rest

SUFFIX_ORDER = ('alpha', 'beta', 'pre', 'rc', '', 'cvs', 'svn', 'git', 'hg', 'p')
VERSION = re.compile(r'(?P<numbers>[0-9]+(?:\.[0-9]+)*)(?P<letter>[a-z])?(?P<suffixes>(?:_(?:alpha|beta|pre|rc|cvs|svn|git|hg|p)[0-9]*)*)'
                     r'(?:-r(?P<revision>[0-9]+))?')
SUFFIX = re.compile(r'_(alpha|beta|pre|rc|cvs|svn|git|hg|p)([0-9]*)')
PURL = re.compile(r'pkg:apk/wolfi/(?P<name>[^@?/]+)@(?P<version>[^?]+)\?arch=(?P<arch>x86_64|aarch64)&distro=wolfi')
SBOM_FILE = re.compile(r'(?P<member>[a-z0-9][a-z0-9.-]*)\.oci/sbom/sbom-(?P<arch>x86_64|aarch64)\.spdx\.json')
PACKAGE_NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9._+-]{0,127}')
STABLE = re.compile(r'(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)')


class Unread(Exception):
    """The second source cannot be proven for a unit: a code and the data of the code (a HOLD of the unit)."""

    def __init__(self, code, **data):
        super().__init__(code)
        self.code, self.data = code, data


# ---- the order of versions, as apk-tools has it ---------------------------------------------------

def parse_version(text):
    """``(numbers, letter, suffixes, revision)`` of an apk version, or None: the grammar of apk-tools, no more."""
    found = VERSION.fullmatch(text) if isinstance(text, str) else None
    if found is None:
        return None
    suffixes = [(SUFFIX_ORDER.index(name), int(number or 0)) for name, number in SUFFIX.findall(found['suffixes'])]
    return found['numbers'].split('.'), found['letter'] or '', suffixes, int(found['revision'] or 0)


def _compare(a, b):
    return (a > b) - (a < b)


def compare_versions(left, right):
    """-1, 0 or 1 by the order of apk-tools; None when either is not an apk version (the caller must treat that as unread).

    The numbers go left to right (a component after the first that starts with a zero is compared as text, so ``1.01`` is
    older than ``1.1``); more components is newer; then the letter (none is older); then the suffixes pairwise, where the
    absence of one orders between ``_rc`` and ``_cvs`` (so ``1.0_rc1`` is older than ``1.0`` and ``1.0_p1`` is newer); then the
    revision ``-rN``.
    """
    a, b = parse_version(left), parse_version(right)
    if a is None or b is None:
        return None
    for index, (x, y) in enumerate(zip(a[0], b[0])):
        if index and (x.startswith('0') or y.startswith('0')):
            order = _compare(x, y)
        else:
            order = _compare(int(x), int(y))
        if order:
            return order
    if len(a[0]) != len(b[0]):
        return _compare(len(a[0]), len(b[0]))
    if a[1] != b[1]:
        return _compare(a[1], b[1])
    blank = SUFFIX_ORDER.index('')
    for index in range(max(len(a[2]), len(b[2]))):
        x = a[2][index] if index < len(a[2]) else (blank, 0)
        y = b[2][index] if index < len(b[2]) else (blank, 0)
        if x != y:
            return _compare(x, y)
    return _compare(a[3], b[3])


# ---- the reads of the second source, recorded -------------------------------------------------------

def _stamp(epoch):
    return time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(epoch))


class Journal:
    """The reads of one evaluation: ``get(url, limit)`` is the fetcher of the evaluation (counted, bounded by the deadline) and
    each answer is written down with its source, instant and SHA-256. The record names the reads, never their bytes."""

    def __init__(self, fetch, clock):
        self._fetch, self._clock, self.reads = fetch, clock, []

    def get(self, url, limit, code):
        try:
            data = self._fetch(url, limit)
        except Exception as error:   # a transport, a timeout, the budget or the deadline: the source was not read
            raise Unread(code, source=url, reason=type(error).__name__) from error
        if not isinstance(data, bytes) or not data or len(data) > limit:
            raise Unread(code, source=url, reason='the answer is empty, oversized or not bytes')
        read = {'source': url, 'read_at': _stamp(self._clock()), 'sha256': hashlib.sha256(data).hexdigest(), 'bytes': len(data)}
        self.reads.append(read)
        return data, read


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class HttpSource:
    """The real fetcher: GET, and only GET, of https URLs of ``HOSTS``; no credential, no proxy, no redirect, status 200."""

    def __init__(self, opener=None, timeout=60):
        self._opener = build_opener(ProxyHandler({}), _NoRedirect()).open if opener is None else opener
        self._timeout = timeout

    def get(self, url, limit):
        parts = re.fullmatch(r'https://([a-z0-9.-]+)(/[A-Za-z0-9._~/+-]*)', url)
        if parts is None or parts.group(1) not in HOSTS:
            raise ValueError('the address is not https on an official host')
        request = Request(url, method='GET', headers={'User-Agent': 'factory-distroless-cycle-schedule/1', 'Accept': '*/*'})
        with self._opener(request, timeout=self._timeout) as response:
            if response.status != 200 or response.geturl() != url:
                raise ValueError(f'unexpected answer {response.status}')
            data = response.read(limit + 1)
        if len(data) > limit:
            raise ValueError('the answer is larger than the evaluator reads')
        return data


# ---- Wolfi: the verified index and the baseline SBOM ---------------------------------------------------

def _monitor():
    """The reader of signed APKINDEX of ``tools/wolfi_monitor`` (read only, loaded by file; its tests are its own)."""
    name = 'wolfi_monitor_readonly'
    if name in sys.modules:
        return sys.modules[name], sys.modules[name + '.apkindex']
    root = Path(__file__).resolve().parents[2] / 'tools' / 'wolfi_monitor'
    spec = util.spec_from_file_location(name, root / '__init__.py', submodule_search_locations=[str(root)])
    package = util.module_from_spec(spec)
    sys.modules[name] = package
    try:
        spec.loader.exec_module(package)
        __import__(name + '.apkindex')
    except BaseException:
        for loaded in [loaded for loaded in sys.modules if loaded == name or loaded.startswith(name + '.')]:
            del sys.modules[loaded]
        raise
    return package, sys.modules[name + '.apkindex']


def read_index(raw, key_text, arch, now):
    """``{package: [versions]}`` and the facts of the index, from the signed APKINDEX bytes; Unread unless the signature verifies
    against the pinned key, the architecture is the one asked for and the newest package is not older than ``INDEX_MAX_AGE_DAYS``."""
    def unread(reason, **data):
        return Unread('WOLFI_INDEX_NOT_READ', arch=arch, reason=reason, **data)
    try:
        _, apkindex = _monitor()
        parsed = apkindex.read(raw)
        verdict = apkindex.verify(raw, parsed, key_text)
    except Exception as error:
        raise unread(f'the index cannot be read: {type(error).__name__}') from error
    if verdict.get('verified') is not True:
        raise unread('the signature of the index does not verify against the pinned key', detail=str(verdict.get('reason'))[:120])
    if verdict.get('key_name') != Path(WOLFI_KEY_PATH).name:
        raise unread('the index is signed by a key that is not the pinned one', key_name=str(verdict.get('key_name'))[:60])
    versions, newest, count = {}, 0, 0
    for record in apkindex.parse_records(parsed['apkindex']):
        if record.get('A') != arch:
            raise unread('a record is not of the architecture the index declares', package=record['P'][:80])
        versions.setdefault(record['P'], []).append(record['V'])
        count += 1
        built = record.get('t', '')
        if built.isdigit():
            newest = max(newest, int(built))
    if not count or not newest:
        raise unread('the index has no package or no build time')
    age = int(now) - newest
    if age < -DAY_SECONDS or age > INDEX_MAX_AGE_DAYS * DAY_SECONDS:
        raise unread('the newest package of the index is too old (or in the future): a replayed index is not a source',
                     newest_package_built_at=_stamp(newest), max_age_days=INDEX_MAX_AGE_DAYS)
    return versions, {'arch': arch, 'packages': count, 'newest_package_built_at': _stamp(newest), 'max_age_days': INDEX_MAX_AGE_DAYS,
                      'signature': 'VERIFIED', 'key_name': verdict['key_name'], 'key_sha256': hashlib.sha256(key_text.encode()).hexdigest()}


def baseline_packages(data, listed_digest, members, exclude):
    """``{(package, arch): version}`` the baseline build resolved, from the zip of its SBOM artifact; Unread otherwise.

    The zip must hash to the digest of its listing, hold the SPDX SBOM of every member and architecture of the unit (and no other
    file, but the index evidence of a member and, once each, the apko lock of the build and its binding, which are not read here), and every Wolfi package in it counts once with one version. The Factory's own packages (``exclude``) are not Wolfi's.
    """
    def unread(reason, **data):
        return Unread('NECESSITY_BASELINE_NOT_READ', reason=reason, **data)
    if 'sha256:' + hashlib.sha256(data).hexdigest() != listed_digest:
        raise unread('the SBOM artifact does not hash to the digest of its listing (or the listing gave none)')
    found, expected, locks = {}, {(member, arch) for member in members for arch in ARCHES}, set()
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            for info in archive.infolist():
                named = SBOM_FILE.fullmatch(info.filename)
                if info.is_dir():
                    continue
                if named is None:
                    if re.fullmatch(r'[a-z0-9][a-z0-9.-]*\.oci/(validated-index\.json|sbom/sbom-index\.spdx\.json)', info.filename):
                        continue
                    lock = re.fullmatch(r'([a-z0-9][a-z0-9.-]*)\.oci/(apko\.lock\.json|apko-lock-binding\.json)', info.filename)
                    if lock is not None and lock[1] in members and info.filename not in locks:      # the build's lock and its binding (#384): not read here
                        locks.add(info.filename)
                        continue
                    raise unread('the SBOM artifact holds a file this reader does not know', file=info.filename[:100])
                if info.file_size > SBOM_MEMBER_LIMIT:
                    raise unread('an SBOM is larger than the evaluator reads', file=info.filename[:100])
                key = (named['member'], named['arch'])
                if key in found:
                    raise unread('an SBOM is repeated', file=info.filename[:100])
                found[key] = json.loads(archive.read(info).decode('utf-8'))
    except (zipfile.BadZipFile, ValueError, UnicodeError, RuntimeError, KeyError) as error:
        raise unread(f'the SBOM artifact cannot be read: {type(error).__name__}') from error
    if set(found) != expected:
        raise unread('the SBOMs are not exactly those of the members and architectures of the unit', found=sorted(f'{m}:{a}' for m, a in found))
    packages = {}
    for (member, arch), document in sorted(found.items()):
        if not isinstance(document, dict) or document.get('spdxVersion') != 'SPDX-2.3' or not isinstance(document.get('packages'), list):
            raise unread('an SBOM is not SPDX 2.3 with packages', file=f'{member}:{arch}')
        listed = 0
        for item in document['packages']:
            for ref in item.get('externalRefs', []) if isinstance(item, dict) else []:
                if not isinstance(ref, dict) or ref.get('referenceType') != 'purl':
                    continue
                purl = PURL.fullmatch(ref.get('referenceLocator', '')) if isinstance(ref.get('referenceLocator'), str) else None
                if purl is None:
                    continue
                name, version = unquote(purl['name']), unquote(purl['version'])
                if purl['arch'] != arch or PACKAGE_NAME.fullmatch(name) is None or parse_version(version) is None:
                    raise unread('a package of an SBOM is not of its architecture, name or version grammar', package=name[:80])
                listed += 1
                if name in exclude:
                    continue
                if packages.setdefault((name, arch), version) != version:
                    raise unread('a package has two versions in the SBOMs of the unit', package=name[:80], arch=arch)
        if not listed:   # an SBOM with no APK is a gap in what the baseline resolved, not "nothing to compare"
            raise unread('an SBOM names no APK package', file=f'{member}:{arch}')
    if not packages:
        raise unread('the SBOMs name no Wolfi package')
    return packages


def wolfi_changes(baseline, indexes):
    """The packages of the baseline that have a newer version in the verified index: ``(changed, checked)``; Unread when the index
    cannot answer for a package (it does not know it, or its newest version is older than the baseline's)."""
    changed = []
    for (name, arch), version in sorted(baseline.items()):
        available = indexes[arch].get(name)
        if not available:
            raise Unread('WOLFI_SOURCE_AMBIGUOUS', package=name, arch=arch, baseline=version,
                         reason='the verified index does not list the package of the baseline')
        newest = available[0]
        for candidate in available[1:]:
            order = compare_versions(candidate, newest)
            if order is None:
                raise Unread('WOLFI_SOURCE_AMBIGUOUS', package=name, arch=arch, reason='two versions of the index cannot be ordered')
            if order > 0:
                newest = candidate
        order = compare_versions(newest, version)
        if order is None or (order < 0 and version not in available):
            raise Unread('WOLFI_SOURCE_AMBIGUOUS', package=name, arch=arch, baseline=version, newest=newest,
                         reason='the newest version of the index is older than the baseline')
        if order > 0:
            changed.append({'package': name, 'arch': arch, 'baseline': version, 'available': newest})
    return changed, len(baseline)


def wolfi_check(baseline, indexes, reads):
    changed, checked = wolfi_changes(baseline, indexes)
    return {'checked_packages': checked, 'changed_count': len(changed), 'changed': changed[:CHANGES_LISTED],
            'changed_listed_up_to': CHANGES_LISTED, 'reads': reads, 'reasons': ['WOLFI_CHANGED'] if changed else []}


# ---- the vendors of the routes ------------------------------------------------------------------------

def recipe_pin(read, listing, package):
    """The version a melange recipe pins for a Factory package, from the checkout; Unread unless exactly one recipe names it."""
    found = []
    for name in listing('pipeline/melange') or ():
        if not name.endswith('.yaml'):
            continue
        data = read(f'pipeline/melange/{name}')
        text = data.decode('utf-8', 'replace') if data else ''
        head = re.search(r'(?m)^package:\n((?:  .*\n|\n|#.*\n)*)', text)
        if head is None:
            continue
        names = re.findall(r'(?m)^  name: ([A-Za-z0-9][A-Za-z0-9._+-]*)$', head.group(1))
        versions = re.findall(r'(?m)^  version: "([0-9][0-9A-Za-z._+-]*)"$', head.group(1))
        if package in names:
            if len(names) != 1 or len(versions) != 1 or STABLE.fullmatch(versions[0]) is None:
                raise Unread('UPSTREAM_NOT_READ', package=package, reason='the recipe does not pin exactly one stable version')
            found.append(versions[0])
    if len(found) != 1:
        raise Unread('UPSTREAM_NOT_READ', package=package, reason='not exactly one melange recipe names the package')
    return found[0]


def _stable(text):
    found = STABLE.fullmatch(text) if isinstance(text, str) else None
    return tuple(int(part) for part in found.groups()) if found else None


def _dotnet_latest(raw, channel, kind, band):
    try:
        document = json.loads(raw.decode('utf-8'), object_pairs_hook=_unique)
    except (ValueError, UnicodeError) as error:
        raise Unread('UPSTREAM_NOT_READ', reason='releases.json is not JSON') from error
    if not isinstance(document, dict) or document.get('channel-version') != channel or not isinstance(document.get('releases'), list):
        raise Unread('UPSTREAM_NOT_READ', reason='releases.json is not of the channel asked for')
    versions = []
    for release in document['releases']:
        if not isinstance(release, dict):
            raise Unread('UPSTREAM_NOT_READ', reason='a release is not an object')
        if kind == 'sdk':
            entries = [release.get('sdk')] + (release.get('sdks') if isinstance(release.get('sdks'), list) else [])
        else:
            entries = [release.get(kind)]
        for entry in entries:
            version = entry.get('version') if isinstance(entry, dict) else None
            parsed = _stable(version)
            if parsed is not None and (kind != 'sdk' or parsed[2] // 100 == band):
                versions.append(parsed)
    if not versions:
        raise Unread('UPSTREAM_NOT_READ', reason='releases.json lists no stable version of the line')
    return '.'.join(map(str, max(versions)))


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate key')
        result[key] = value
    return result


def dotnet_check(journal, package, pin):
    """The newest version of the pinned line in the two official channels, which must agree; ``UPSTREAM_CHANGED`` when it is newer."""
    pinned = _stable(pin)
    kind = DOTNET_PACKAGES[package]
    channel = f'{pinned[0]}.{pinned[1]}'
    band = pinned[2] // 100
    sources, latest = [], []
    for template in (DOTNET_MICROSOFT, DOTNET_REPOSITORY):
        raw, read = journal.get(template.format(channel=channel), RELEASES_LIMIT, 'UPSTREAM_NOT_READ')
        sources.append(read)
        latest.append(_dotnet_latest(raw, channel, kind, band))
    if latest[0] != latest[1]:
        raise Unread('UPSTREAM_SOURCES_DISAGREE', package=package, channel=channel, sources=sources, versions=latest)
    order = compare_versions(latest[0], pin)
    return {'package': package, 'vendor': 'Microsoft', 'line': channel + ('.' + str(band) + 'xx' if kind == 'sdk' else ''), 'pinned': pin,
            'available': latest[0], 'newer': order > 0, 'verification': 'two official channels agree (Microsoft and dotnet/core)',
            'signature_not_verified': 'the PKCS#7 signature named in the file of the Microsoft channel is not verified here',
            'reads': sources}


def verify_node_manifest(manifest, signature, release_root, run=subprocess.run):
    """The OpenPGP signature of the manifest against the pinned keys, by the verifier the repository has; the signer, or Unread."""
    def unread(reason):
        return Unread('UPSTREAM_NOT_READ', reason=reason)
    script, keys = Path(release_root) / 'verify-release.sh', Path(release_root) / 'keys'
    if not script.is_file() or not (keys / 'PINNED').is_file():
        raise unread('the verifier or the pinned keys of the Node release are missing')
    with tempfile.TemporaryDirectory() as folder:
        latest = Path(folder) / 'latest'
        latest.mkdir()
        (latest / 'SHASUMS256.txt').write_bytes(manifest)
        (latest / 'SHASUMS256.txt.sig').write_bytes(signature)
        try:
            done = run(['bash', str(script), str(latest), str(keys), '--latest'], capture_output=True, text=True, timeout=60,
                       env={'PATH': os.environ.get('PATH', '/usr/bin:/bin'), 'LC_ALL': 'C'}, check=False)
        except (OSError, subprocess.SubprocessError) as error:
            raise unread(f'the verifier did not run: {type(error).__name__}') from error
    signers = re.findall(r'(?m)^verified-signer ([A-F0-9]{40})$', done.stdout)
    if done.returncode != 0 or len(signers) != 1 or 'RESULT PASS' not in done.stdout.splitlines():
        raise unread('the signature of the manifest was not verified against the pinned keys')
    return signers[0]


def node_check(journal, package, pin, root, verify=verify_node_manifest):
    """The newest Node of the pinned major in the signed manifest of ``latest-vNN.x``; ``UPSTREAM_CHANGED`` when it is newer."""
    major, release_dir = NODE_PACKAGES[package]
    manifest, first = journal.get(NODE_MANIFEST.format(major=major), MANIFEST_LIMIT, 'UPSTREAM_NOT_READ')
    signature, second = journal.get(NODE_SIGNATURE.format(major=major), SIGNATURE_LIMIT, 'UPSTREAM_NOT_READ')
    signer = verify(manifest, signature, Path(root) / release_dir)
    versions = set()
    for line in manifest.decode('utf-8', 'replace').splitlines():
        fields = line.split()
        if len(fields) != 2 or re.fullmatch(r'[a-f0-9]{64}', fields[0]) is None:
            raise Unread('UPSTREAM_NOT_READ', reason='the signed manifest has an entry that is not a checksum line')
        named = re.fullmatch(rf'node-v({major}\.[0-9]+\.[0-9]+)(?:-|\.)[A-Za-z0-9_.-]+', fields[1])
        if named:
            versions.add(named.group(1))
    if len(versions) != 1:
        raise Unread('UPSTREAM_NOT_READ', reason='the signed manifest does not name exactly one version of the major')
    latest = versions.pop()
    if _stable(latest) is None or _stable(latest)[0] != major or _stable(pin)[0] != major:
        raise Unread('UPSTREAM_NOT_READ', reason='the version is not of the pinned major')
    return {'package': package, 'vendor': 'Node.js', 'line': str(major), 'pinned': pin, 'available': latest,
            'newer': compare_versions(latest, pin) > 0, 'verification': 'OpenPGP signature of SHASUMS256.txt against the pinned keys',
            'verified_signer': signer, 'reads': [first, second]}


def upstream_check(journal, local_read, local_listing, root, package, verifiers=None):
    """The vendor check of one route package against the pin of its recipe at the head."""
    pin = recipe_pin(local_read, local_listing, package)
    if package in DOTNET_PACKAGES:
        return dotnet_check(journal, package, pin)
    if package in NODE_PACKAGES:
        return node_check(journal, package, pin, root, **(verifiers or {}))
    raise Unread('UPSTREAM_UNSUPPORTED', package=package, reason='no official reader for this route package')
