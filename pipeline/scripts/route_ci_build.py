#!/usr/bin/env python3
"""D36 (#217): the CI job that builds and checks the alternative routes, even when no image uses them.

A route is a melange recipe ``pipeline/melange/image-base-<family>-<n>[-<n>].yaml`` of a known family (go, java,
nodejs, python) with its vendor anchors in ``pipeline/release/<unit>/check-recipe-pins.sh``. The unit is the family
followed by the numbers of the name joined by dashes: the recipe of Go 1.26 is unit go1-26, of Java 21 java21, of
Node.js 24 nodejs24 and of Python 3.13 python3-13. A new route of a known family enters without a change here.

The units whose effective origin in ``pipeline/route-origins.json`` is the route (``rota-alternativa``, read by the
canonical parser ``route_select.parse_declaration`` of D42) are routes in use (``discover_in_use``, #217/7471599173); a unit
declared ``wolfi``, like one left out of the declaration, is on Wolfi (Codex C, #217/7474689073). ``discover`` leaves them out, so the readers of the alternative routes (the selector, their readiness)
never see them. Their legs run the same stages the other way round: the image of the unit as it is, with the route
package, is checked against the reference, the image of the Wolfi packages the route replaced. A unit in use is planned
only once a smoke declares it (#217/7472482699): its consumer smoke is a decision of its own (nodejs22, B4 of the Owner).
A unit in use of another family (dotnet10) is not planned yet.

Three operations:

plan     the legs (unit x architecture) to run. On push, every route. On a pull request, the routes whose files
         changed (recipe, release anchors, frameworks of the unit, its smoke), or every route when a file that
         all of them use changed. Writes ``matrix`` and ``any`` to GITHUB_OUTPUT.
leg      one unit on one architecture, on a native runner, in stages. The first failure stops the leg, and the
         leg names one class for it:
           INFRA     a service the leg depends on failed: the network of a download, the Wolfi repository, the
                     Sigstore TUF repository, a log with a network failure; or the smoke failed on the current
                     images too, so the route is not what failed;
           RECIPE    melange did not build the recipe (or the reviewed CA package);
           CONTRACT  the route does not keep its contract: the pins, the provenance of the vendor files, a source
                     hash, a source the vendor no longer serves, an image that does not resolve with the route
                     package in place of the Wolfi one, a second supplier of what the Wolfi package supplied or an image
                     that does not compose again from the Wolfi index and the locked bodies alone (``absence``), the parity of config, executables and toolchain settings
                     with the current image, the TLS trust (a handshake, or cacerts), the public API (a lack or a
                     change not declared in API_DIFF, or a declaration not observed), a declaration that cannot be
                     read, or the consumer smoke.
         The route variant carries the image variables of IMAGE_ENV. Besides the report, the leg writes its
         readiness, deterministic: build, provenance and compatibility, the known differences and the verdict
         VALIDATED (ready for use, subject to the gates of the promotion), DELIVERED_NOT_VALIDATED (a declared
         difference of API) or FAILED.
         Writes one JSON report and the logs of every command.
summary  reads the needs of the job, the plan and the reports, prints a table per family and fails unless every
         planned leg left a passing report of this run and commit.

What this never does: publish, sign, push or promote an image; use AWS, a token or a secret; change a framework
of the repository or the origin of a stable image. The route images exist only in the runner. TRUST, SCAN and
the consumer smoke of a promotion stay in the promotion workflows; nothing here stands in for them. There is no
option to skip a stage.

Standard library only.
"""
import argparse
import base64
from datetime import datetime, timedelta
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess
import sys
import tarfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zlib

SCHEMA = 'route-ci-leg-v2'
SUMMARY_SCHEMA = 'route-ci-summary-v2'
READINESS_SCHEMA = 'route-ci-readiness-v1'
FAMILIES = ('go', 'java', 'nodejs', 'python')
RECIPE_NAME = re.compile(r'^image-base-(go|java|nodejs|python)-([0-9]+(?:-[0-9]+)*)\.yaml$')
ARCHES = {'x86_64': {'runner': 'ubuntu-24.04', 'platform': 'linux/amd64'},
          'aarch64': {'runner': 'ubuntu-24.04-arm', 'platform': 'linux/arm64'}}
INFRA, RECIPE, CONTRACT = 'INFRA', 'RECIPE', 'CONTRACT'
STAGES = ('route', 'pins', 'sources', 'provenance', 'packages', 'images', 'absence', 'parity', 'trust', 'api', 'smoke')
# What each part of the readiness says (cut 2 of D36): the stages behind it must all pass.
GROUPS = (('build', ('packages', 'images', 'absence')), ('provenance', ('pins', 'sources', 'provenance')),
          ('compatibility', ('parity', 'trust', 'api', 'smoke')))
VALIDATED, NOT_VALIDATED, FAILED = 'VALIDATED', 'DELIVERED_NOT_VALIDATED', 'FAILED'
# A change to one of these touches every route: the job, its script and the CA package every image holds. The apko
# includes of a unit's frameworks touch the units that include them (``framework_files``).
SHARED = ('.github/workflows/ci.yml', 'pipeline/scripts/route_ci_build.py',
          'pipeline/melange/image-base-ca-certificates.yaml', 'pipeline/melange/certificates/',
          'pipeline/melange/keys/', 'pipeline/route-origins.json', 'pipeline/scripts/route_select.py')
WOLFI_REPOSITORY = 'https://packages.wolfi.dev/os'
WOLFI_INDEX = WOLFI_REPOSITORY + '/{arch}/APKINDEX.tar.gz'
WOLFI_KEY = 'pipeline/melange/keys/wolfi-signing.rsa.pub'
WOLFI_KEY_PIN = 'pipeline/melange/keys/wolfi-signing-key.json'
APK_DB = ('usr/lib/apk/db/installed', 'lib/apk/db/installed')
REPOSITORIES = 'etc/apk/repositories'  # the one file the image composed from the local repository may differ in
SIGSTORE_TUF = 'https://tuf-repo-cdn.sigstore.dev/timestamp.json'
# A failed melange or apko whose log carries one of these failed on the network, not on the recipe or the route.
NETWORK_SIGNS = ('i/o timeout', 'connection reset by peer', 'tls handshake timeout', 'no such host',
                 'context deadline exceeded', '502 bad gateway', '503 service unavailable', '504 gateway timeout',
                 'connection refused', 'temporary failure in name resolution', 'network is unreachable',
                 # melange and apko when the index of a repository does not arrive whole (seen in a leg on 05/12:
                 # "error getting repository indexes: ... fetching .../APKINDEX.tar.gz: unable to write to cache file:
                 # unexpected EOF"); a recipe does not fail like this, the network does.
                 'error getting repository indexes', 'unable to write to cache file')
DOWNLOAD_LIMIT = 1024 * 1024 * 1024
DOWNLOAD_TRIES = (0, 5, 15)
USER_AGENT = 'factory-v2-route-ci'
CONFIG_KEYS = ('Env', 'Entrypoint', 'Cmd', 'WorkingDir', 'User')
# The settings file a toolchain reads by itself, whose lines the route must keep: the variables of the image do not
# show them (Go reads GOTOOLCHAIN, GOAMD64 and GOARM64 from go.env when the environment does not set them).
SETTINGS_FILES = {'go': ('usr/lib/go/go.env',)}
SETTINGS_LIMIT = 64 * 1024
# The declarations of the owner of the routes in pipeline/release/<unit>/ (#217/7442635758, #217/7442864199):
# IMAGE_ENV, one "NAME value" per line, the image variables a switch needs; API_DIFF, one "attribute route wolfi"
# per line, the measured public API the route lacks or changes. Comments and blank lines are not read.
IMAGE_ENV, API_DIFF = 'IMAGE_ENV', 'API_DIFF'
ENV_NAME = re.compile(r'[A-Z_][A-Z0-9_]*')
ENV_VALUE = re.compile(r'[!#-\[\]-~]+(?: [!#-\[\]-~]+)*')  # printable, no quote, no backslash
API_ATTRIBUTE = re.compile(r'[A-Za-z0-9_][A-Za-z0-9_.:/+@-]*')
API_TOKEN = re.compile(r'-?[A-Za-z0-9_.+]+')
DECLARATION_LIMIT = 64 * 1024
BUNDLE = 'etc/ssl/certs/ca-certificates.crt'
BUNDLE_LIMIT = 4 * 1024 * 1024
SAMPLE = 20
OUTPUT_LIMIT = 4096


# The probes run inside the images, without network, read-only, as 10000:10000. A probe prints one line that starts
# with PROBE; anything else in its output is ignored.
# A verdict on the certificate is TRUSTED or REFUSED <code>; a probe that did not reach the verdict is ERROR <code>
# (Codex B, #217/7452528021: a transport error is never read as a refusal). Node completes the handshake without
# rejecting and reads authorized and authorizationError, which only the verification of the chain sets; with no
# reason given, it is no verdict (Codex B, #217/7453073409).
NODE_TRUST_PROBE = """const tls = require('tls'), fs = require('fs');
const srv = tls.createServer({key: fs.readFileSync('/t/leaf.key'), cert: fs.readFileSync('/t/leaf.crt')}, s => s.end());
srv.listen(0, '127.0.0.1', () => {
  const c = tls.connect({host: '127.0.0.1', port: srv.address().port, servername: 'localhost', rejectUnauthorized: false}, () => {
    // authorized and authorizationError (a string such as UNABLE_TO_VERIFY_LEAF_SIGNATURE) come from the verification only
    const e = c.authorizationError;
    console.log(c.authorized === true ? 'PROBE TRUSTED'
      : typeof e === 'string' && e ? 'PROBE REFUSED ' + e : 'PROBE ERROR NO_VERIFICATION_RESULT');
    c.end(); srv.close();
  });
  c.on('error', e => { console.log('PROBE ERROR ' + (e.code || 'UNKNOWN')); srv.close(); });
});
"""
PYTHON_TRUST_PROBE = """import socket, ssl, threading
server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
server.load_cert_chain('/t/leaf.crt', '/t/leaf.key')
listener = socket.socket()
listener.bind(('127.0.0.1', 0))
listener.listen(1)
def serve():
    try:
        connection, _ = listener.accept()
        with server.wrap_socket(connection, server_side=True) as tls:
            tls.recv(1)
    except (OSError, ssl.SSLError):
        pass
threading.Thread(target=serve, daemon=True).start()
try:
    with socket.create_connection(listener.getsockname(), timeout=20) as raw:
        with ssl.create_default_context().wrap_socket(raw, server_hostname='localhost'):
            print('PROBE TRUSTED')
except ssl.SSLCertVerificationError as error:
    print('PROBE REFUSED', str(error.verify_code))
except Exception as error:
    print('PROBE ERROR', type(error).__name__)
"""
PYTHON_API_PROBE = """import json, ssl, hashlib, socket
found = {}
for module in (ssl, hashlib, socket):
    for name in dir(module):
        if name.startswith('_'):
            continue
        value = getattr(module, name)
        found[module.__name__ + '.' + name] = (str(value) if isinstance(value, bool) else
                                               str(int(value)) if isinstance(value, int) else 'present')
for algorithm in hashlib.algorithms_available:
    found['hashlib.algorithms_available:' + algorithm] = 'present'
print('PROBE ' + json.dumps(found, sort_keys=True))
"""
NODE_API_PROBE = ("const c = require('crypto'), m = require('module'), found = {};"
                  "for (const n of m.builtinModules) found['module.builtinModules:' + n] = 'present';"
                  "for (const n of c.getHashes()) found['crypto.getHashes:' + n] = 'present';"
                  "for (const n of c.getCiphers()) found['crypto.getCiphers:' + n] = 'present';"
                  "for (const n of c.getCurves()) found['crypto.getCurves:' + n] = 'present';"
                  "console.log('PROBE ' + JSON.stringify(found));")
GO_ENV = {'GOTOOLCHAIN': 'local', 'GOCACHE': '/tmp/go-cache', 'GOPATH': '/tmp/go', 'HOME': '/tmp', 'GOFLAGS': '-mod=mod'}


class Failure(Exception):
    """A failed stage, with its class (INFRA, RECIPE or CONTRACT)."""

    def __init__(self, kind, reason):
        super().__init__(reason)
        self.kind = kind
        self.reason = reason


def sha256_file(path):
    with open(path, 'rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def strict_json(raw, what):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f'{what}: duplicate key {key}')
            result[key] = value
        return result
    return json.loads(raw, object_pairs_hook=unique)


# --- the routes ---------------------------------------------------------------------------------------------

def sections(text):
    """The top-level sections of a melange recipe, ``{key: text}``, read line by line."""
    found, key, lines = {}, None, []
    for line in text.splitlines(keepends=True):
        top = re.match(r'^([a-z][a-z-]*):', line)
        if top:
            if key is not None:
                found[key] = ''.join(lines)
            key, lines = top.group(1), [line]
            if key in found:
                raise Failure(CONTRACT, f'the recipe has the section {key} twice')
        elif key is not None:
            lines.append(line)
    if key is not None:
        found[key] = ''.join(lines)
    return found


def recipe_facts(path):
    """Name, version, epoch, subpackages and fetch steps of a route recipe. Every form it cannot read fails."""
    text = path.read_text(encoding='utf-8')
    parts = sections(text)
    package = parts.get('package', '')

    def field(name):
        values = re.findall(rf'^  {name}: "?([^"\s]+)"?\s*$', package, re.MULTILINE)
        if len(values) != 1:
            raise Failure(CONTRACT, f'{path.name}: package.{name} is not one plain value')
        return values[0]
    name, version, epoch = field('name'), field('version'), field('epoch')
    subpackages = re.findall(r'^  - name: (\S+)\s*$', parts.get('subpackages', ''), re.MULTILINE)
    steps = re.split(r'^(?=  - )', parts.get('pipeline', ''), flags=re.MULTILINE)
    fetches = []
    for step in steps:
        if not re.search(r'^\s*(?:- )?uses: fetch\s*$', step, re.MULTILINE):
            continue
        conditions = re.findall(r'^\s*(?:- )?if: (.+?)\s*$', step, re.MULTILINE)
        uris = re.findall(r'^\s+uri: (\S+)\s*$', step, re.MULTILINE)
        hashes = re.findall(r'^\s+expected-sha256: (\S+)\s*$', step, re.MULTILINE)
        if len(uris) != 1 or len(hashes) != 1 or len(conditions) > 1 or 'expected-sha512' in step:
            raise Failure(CONTRACT, f'{name}: a fetch step is not one uri with one expected-sha256')
        if not re.fullmatch(r'[0-9a-f]{64}', hashes[0]):
            raise Failure(CONTRACT, f'{name}: a fetch hash is not 64 hexadecimal digits')
        arches = tuple(ARCHES)
        if conditions:
            match = re.fullmatch(r"\$\{\{build\.arch\}\} == '([a-z0-9_]+)'", conditions[0])
            if not match or match.group(1) not in ARCHES:
                raise Failure(CONTRACT, f'{name}: a fetch condition the job cannot read: {conditions[0]}')
            arches = (match.group(1),)
        uri = (uris[0].replace('${{package.version}}', version).replace('${{package.name}}', name)
               .replace('${{package.full-version}}', f'{version}-r{epoch}'))
        if '${{' in uri or not uri.startswith('https://'):
            raise Failure(CONTRACT, f'{name}: a fetch uri is not a plain https address: {uri}')
        fetches.append({'uri': uri, 'sha256': hashes[0], 'arches': arches})
    if len(fetches) != len(re.findall(r'^\s*(?:- )?uses: fetch\s*$', text, re.MULTILINE)):
        raise Failure(CONTRACT, f'{name}: a fetch step outside the main pipeline')
    if not fetches:
        raise Failure(CONTRACT, f'{name}: the recipe fetches nothing')
    return {'name': name, 'version': version, 'epoch': epoch, 'subpackages': subpackages, 'fetches': fetches,
            'sha256': hashlib.sha256(text.encode('utf-8')).hexdigest()}


def declaration_lines(path):
    """The lines of a declaration file that say something, or [] when there is no file. A link, another type or a
    file over the limit is CONTRACT: the declaration cannot be read as written."""
    if not path.exists() and not path.is_symlink():
        return []
    if path.is_symlink() or not path.is_file() or path.stat().st_size > DECLARATION_LIMIT:
        raise Failure(CONTRACT, f'{path.name} is not a regular file under {DECLARATION_LIMIT} bytes')
    return [line.strip() for line in path.read_text(encoding='utf-8').splitlines()
            if line.strip() and not line.lstrip().startswith('#')]


def read_image_env(path):
    """``{NAME: value}`` of IMAGE_ENV. A line that is not one ``NAME value``, or a name twice, is CONTRACT."""
    found = {}
    for line in declaration_lines(path):
        name, _, value = line.partition(' ')
        if not ENV_NAME.fullmatch(name) or not ENV_VALUE.fullmatch(value) or name in found:
            raise Failure(CONTRACT, f'{path.name}: a line is not one "NAME value": {line!r}')
        found[name] = value
    return found


def read_api_diff(path):
    """``{attribute: (route, wolfi)}`` of API_DIFF. A line that is not three plain fields, an attribute twice or two
    equal values is CONTRACT."""
    found = {}
    for line in declaration_lines(path):
        fields = line.split()
        if (len(fields) != 3 or not API_ATTRIBUTE.fullmatch(fields[0]) or fields[0] in found or fields[1] == fields[2]
                or not all(API_TOKEN.fullmatch(field) for field in fields[1:])):
            raise Failure(CONTRACT, f'{path.name}: a line is not one "attribute route wolfi": {line!r}')
        found[fields[0]] = (fields[1], fields[2])
    return found


def api_differences(current, route):
    """What the route lacks or changes against the current image, ``{attribute: (route, wolfi)}``, and what only the
    route has. A name absent on one side reads ``absent``/``present`` whatever its value, as API_DIFF writes it."""
    differences = {key: ('absent', 'present') if key not in route else (route[key], value)
                   for key, value in current.items() if route.get(key) != value}
    return differences, sorted(set(route) - set(current))


# The only refusals that are a verdict on trust (Codex B, #217/7453073409): OpenSSL's X509_V_ERR codes that say the
# issuer is not trusted, by name in Node and by number in Python. Any other output (no code, an unknown text, a
# fallback, another verification error such as an expired or mismatched test certificate) is no verdict, even when
# both images give it.
UNTRUSTED_ISSUER = {'UNABLE_TO_GET_ISSUER_CERT': 2, 'DEPTH_ZERO_SELF_SIGNED_CERT': 18, 'SELF_SIGNED_CERT_IN_CHAIN': 19,
                    'UNABLE_TO_GET_ISSUER_CERT_LOCALLY': 20, 'UNABLE_TO_VERIFY_LEAF_SIGNATURE': 21, 'CERT_UNTRUSTED': 27}
TRUST_VERDICTS = {'nodejs': {'TRUSTED'} | {f'REFUSED {name}' for name in UNTRUSTED_ISSUER},
                  'python': {'TRUSTED'} | {f'REFUSED {code}' for code in UNTRUSTED_ISSUER.values()}}


def indeterminate(vector, family):
    """The scenarios of a handshake vector whose output is not an explicit verdict on the certificate. Java's vector
    is the list of cacerts, not a handshake, and keytool must list one certificate at least."""
    if family not in TRUST_VERDICTS:
        return {}
    return {scenario: value for scenario, value in vector.items() if value not in TRUST_VERDICTS[family]}


def probe_line(text, where):
    lines = [line[len('PROBE '):] for line in text.splitlines() if line.startswith('PROBE ')]
    if len(lines) != 1:
        raise ValueError(f'{where}: {len(lines)} probe lines')
    return lines[0].strip()


def swaps_of(family, numbers):
    """Wolfi package -> route package, the same rule for every version of a family."""
    dotted, dashed = '.'.join(numbers), '-'.join(numbers)
    route = f'image-base-{family}-{dashed}'
    if family == 'go':
        return {f'go-{dotted}': route}
    if family == 'java':
        return {f'openjdk-{dotted}': route, f'openjdk-{dotted}-jre': route + '-jre'}
    if family == 'nodejs':
        return {f'nodejs-{dotted}': route}
    return {f'python-{dotted}': route}


def route_select():
    """The canonical reader of ``pipeline/route-origins.json`` (D42), loaded by file so ``python -I`` needs no import path."""
    if 'route_select' not in sys.modules:
        spec = importlib.util.spec_from_file_location('route_select', Path(__file__).with_name('route_select.py'))
        module = importlib.util.module_from_spec(spec)
        sys.modules['route_select'] = module
        try:
            spec.loader.exec_module(module)
        except BaseException:
            del sys.modules['route_select']
            raise
    return sys.modules['route_select']


def units_on_a_route(root):
    """The units whose effective origin is the route, as the canonical parser reads ``pipeline/route-origins.json``. A
    unit declared ``wolfi`` is on Wolfi, as is one left out (#217/7474689073); a declaration the parser refuses fails
    closed (CONTRACT)."""
    selector = route_select()
    try:
        declaration = selector.load_declaration(root / 'pipeline/route-origins.json')
    except selector.Refused as exc:
        raise Failure(CONTRACT, f'route-origins.json: {exc}') from None
    return {unit for unit, (origin, _) in declaration.items() if origin == selector.ROTA}


def smoke_dir(root, unit, optional=False):
    """The one smoke folder that declares ``unit``; with ``optional``, None when no folder declares it."""
    found = []
    for units in sorted((root / 'tools/smoke').glob('*/units')):
        names = [line.strip() for line in units.read_text(encoding='utf-8').splitlines()
                 if line.strip() and not line.lstrip().startswith('#')]
        if unit in names:
            found.append(units.parent.name)
    if optional and not found:
        return None
    if len(found) != 1:
        raise Failure(CONTRACT, f'{unit}: {len(found)} smoke directories declare the unit, expected one')
    return found[0]


def discover(root):
    """Every route of the repository, ``{unit: route}``, in name order. A recipe of a known family without its
    anchors, or a route without its frameworks or smoke, fails the discovery (CONTRACT)."""
    in_use = units_on_a_route(root)
    routes = {}
    for recipe in sorted((root / 'pipeline/melange').glob('image-base-*.yaml')):
        match = RECIPE_NAME.match(recipe.name)
        if not match:
            continue
        family, numbers = match.group(1), match.group(2).split('-')
        unit = family + '-'.join(numbers)
        if unit in in_use:
            continue
        anchors = root / 'pipeline/release' / unit
        if not (anchors / 'check-recipe-pins.sh').is_file():
            raise Failure(CONTRACT, f'{recipe.name}: no pipeline/release/{unit}/check-recipe-pins.sh')
        for member in (unit, unit + '-dev'):
            if not (root / 'pipeline/frameworks' / f'{member}.yaml').is_file():
                raise Failure(CONTRACT, f'{unit}: no pipeline/frameworks/{member}.yaml')
        routes[unit] = {'unit': unit, 'family': family, 'numbers': numbers, 'recipe': recipe.name,
                        'anchors': f'pipeline/release/{unit}', 'smoke': smoke_dir(root, unit),
                        'frameworks': framework_files(root, unit), 'swaps': swaps_of(family, numbers)}
    return routes


IN_USE_UNIT = re.compile(r'(' + '|'.join(FAMILIES) + r')([0-9]+(?:-[0-9]+)*)')


def discover_in_use(root):
    """The routes in use, ``{unit: route}`` in name order with ``in_use`` True: each unit ``pipeline/route-origins.json``
    declares on a route whose name is of a known family. Their recipe, anchors and frameworks fail closed as in
    ``discover``. A unit that no smoke declares has ``smoke`` None: ``plan`` leaves it out until one does
    (#217/7472482699), and a leg run anyway fails at the smoke (CONTRACT)."""
    routes = {}
    for unit in sorted(units_on_a_route(root)):
        match = IN_USE_UNIT.fullmatch(unit)
        if not match:
            continue
        family, numbers = match.group(1), match.group(2).split('-')
        recipe = f'image-base-{family}-{"-".join(numbers)}.yaml'
        if not (root / 'pipeline/melange' / recipe).is_file():
            raise Failure(CONTRACT, f'{unit}: on a route in route-origins.json, but no pipeline/melange/{recipe}')
        if not (root / 'pipeline/release' / unit / 'check-recipe-pins.sh').is_file():
            raise Failure(CONTRACT, f'{recipe}: no pipeline/release/{unit}/check-recipe-pins.sh')
        for member in (unit, unit + '-dev'):
            if not (root / 'pipeline/frameworks' / f'{member}.yaml').is_file():
                raise Failure(CONTRACT, f'{unit}: no pipeline/frameworks/{member}.yaml')
        routes[unit] = {'unit': unit, 'family': family, 'numbers': numbers, 'recipe': recipe, 'anchors': f'pipeline/release/{unit}',
                        'smoke': smoke_dir(root, unit, optional=True), 'frameworks': framework_files(root, unit),
                        'swaps': swaps_of(family, numbers), 'in_use': True}
    return routes


def framework_files(root, unit):
    """The frameworks of the unit's two images and every apko include they reach, as repository paths."""
    found = []
    for member in (unit, unit + '-dev'):
        path = f'pipeline/frameworks/{member}.yaml'
        while path not in found:
            found.append(path)
            includes = re.findall(r'^include:\s*(\S+)\s*$', (root / path).read_text(encoding='utf-8'), re.MULTILINE)
            if not includes:
                break
            if len(includes) > 1 or '..' in includes[0] or includes[0].startswith('/'):
                raise Failure(CONTRACT, f'{path}: an include the job cannot follow')
            path = 'pipeline/' + includes[0]
            if not (root / path).is_file():
                raise Failure(CONTRACT, f'{path}: the include does not exist')
    return found


def route_paths(route):
    """What a route is made of, as ``(files, folders)``: its recipe and frameworks, and its release and smoke folders.
    The one definition of the inputs of a route: the plan re-runs a unit when one of them changes (``affected``), and
    its readiness is bound to their bytes (``inputs_digest``). A route in use that no smoke declares yet is bound to every
    smoke folder, so the change that declares it re-plans the unit."""
    smoke = 'tools/smoke/' if route['smoke'] is None else f'tools/smoke/{route["smoke"]}/'
    return ((f'pipeline/melange/{route["recipe"]}', *route['frameworks']), (f'{route["anchors"]}/', smoke))


def affected(routes, changed):
    """The units a set of changed paths touches; every unit when a shared file changed."""
    if any(path == shared or (shared.endswith('/') and path.startswith(shared)) for path in changed for shared in SHARED):
        return set(routes)
    found = set()
    for unit, route in routes.items():
        own, prefixes = route_paths(route)
        if any(path in own or path.startswith(prefixes) for path in changed):
            found.add(unit)
    return found


def route_inputs(root, route):
    """Every file whose change re-plans the route (``affected``): the shared files and folders, then its own, as sorted
    repository paths. A named file that does not exist stays in the list (``inputs_digest`` binds its absence); a link
    or another kind of file among them fails (CONTRACT): its bytes would not bind anything."""
    own, prefixes = route_paths(route)
    files, folders = set(own), list(prefixes)
    for shared in SHARED:
        if shared.endswith('/'):
            folders.append(shared)
        else:
            files.add(shared)
    for folder in folders:
        base = root / folder
        if base.is_symlink() or (base.exists() and not base.is_dir()):
            raise Failure(CONTRACT, f'{folder} is not a folder')
        for path in sorted(base.rglob('*')) if base.is_dir() else []:
            if path.is_symlink() or not (path.is_file() or path.is_dir()):
                raise Failure(CONTRACT, f'{path.relative_to(root)}: an input of the route that is not a regular file')
            if path.is_file():
                files.add(str(path.relative_to(root)))
    for name in files:
        if (root / name).is_symlink() or ((root / name).exists() and not (root / name).is_file()):
            raise Failure(CONTRACT, f'{name}: an input of the route that is not a regular file')
    return sorted(files)


def inputs_digest(root, route):
    """The SHA-256 of the inputs of a route: one ``path NUL sha256`` line per file of ``route_inputs``, in order, with
    ``absent`` for a named file that does not exist."""
    lines = ''.join(f'{name}\0{sha256_file(root / name) if (root / name).is_file() else "absent"}\n'
                    for name in route_inputs(root, route))
    return hashlib.sha256(lines.encode('utf-8')).hexdigest()


def plan(root, event, changed):
    # a route in use enters once a smoke declares it (#217/7472482699); until then the certification view says why
    routes = {**discover(root), **{unit: route for unit, route in discover_in_use(root).items() if route['smoke'] is not None}}
    if event == 'push':
        units = set(routes)
    elif event == 'pull_request':
        units = affected(routes, changed)
    else:
        raise Failure(CONTRACT, f'the route job runs on push and pull_request, not {event}')
    include = [{'unit': unit, 'family': routes[unit]['family'], 'arch': arch, 'runner': spec['runner']}
               for unit in sorted(units) for arch, spec in ARCHES.items()]
    return {'include': include}


# --- what the absence stage reads (N24-R1, #217/7869180705) -----------------------------------------------------

def provided_name(token):
    """The name of a ``p:`` token of the APK database: ``cmd:node=24.1-r0`` is ``cmd:node``."""
    return re.match(r'[^=<>~\s]+', token).group(0)


def read_apk_db(tar):
    """The installed APK database of a single-image archive written by apko (the last layer that has it wins), as one
    ``{name, version, provides}`` per package; ``provides`` holds its ``p:`` names, ``cmd:`` and virtual ones included.
    No database is CONTRACT: the image cannot be proved from it."""
    raw = None
    with tarfile.open(tar) as archive:
        manifest = json.load(archive.extractfile('manifest.json'))
        for layer in manifest[0]['Layers']:
            with tarfile.open(fileobj=archive.extractfile(layer), mode='r|*') as inner:
                for member in inner:
                    if member.isfile() and member.name.removeprefix('./') in APK_DB:
                        raw = inner.extractfile(member).read()
    if raw is None:
        raise Failure(CONTRACT, f'{Path(tar).name}: no installed APK database')
    found = []
    for block in raw.decode('utf-8', errors='replace').split('\n\n'):
        fields = {}
        for line in block.splitlines():
            if len(line) > 1 and line[1] == ':':
                fields.setdefault(line[0], []).append(line[2:])
        if fields.get('P') and fields.get('V'):
            found.append({'name': fields['P'][0], 'version': fields['V'][0],
                          'provides': {provided_name(token) for line in fields.get('p', []) for token in line.split()}})
    return found


def image_tree(tar):
    """Every path of a single-image archive (the last layer that has it wins) with its type, its mode and, for a
    regular file, its SHA-256, and for a link its target. Times and owners are not read."""
    tree = {}
    with tarfile.open(tar) as archive:
        manifest = json.load(archive.extractfile('manifest.json'))
        for layer in manifest[0]['Layers']:
            with tarfile.open(fileobj=archive.extractfile(layer), mode='r|*') as inner:
                for member in inner:
                    name = member.name.removeprefix('./').strip('/')
                    if not name:
                        continue
                    if member.isfile():
                        content = hashlib.sha256(inner.extractfile(member).read()).hexdigest()
                    else:
                        content = member.linkname if member.issym() or member.islnk() else ''
                    tree[name] = (member.type.decode('latin-1'), member.mode & 0o7777, content)
    return tree


def lock_set(packages):
    """The packages of an apko lock as sorted ``(name, version, architecture, control checksum, data checksum)``; the
    ``url`` is the one field not read, because it names the repository the lock came from."""
    found = []
    for package in packages:
        control, data = package.get('control') or {}, package.get('data') or {}
        row = (package.get('name'), package.get('version'), package.get('architecture'), control.get('checksum'),
               data.get('checksum'))
        if not all(isinstance(field, str) and field for field in row):
            raise Failure(CONTRACT, f'a package of the apko lock without name, version, architecture or checksums: {package.get("name")}')
        found.append(row)
    return sorted(found)


def check_apk(raw, package):
    """The control and data segments of an APK, by the ranges and checksums the apko lock gives, are the ones locked."""
    for key, algorithm in (('control', 'sha1'), ('data', 'sha256')):
        spec = package.get(key) or {}
        span = re.fullmatch(r'bytes=([0-9]+)-([0-9]+)', str(spec.get('range')))
        want = spec.get('checksum')
        if not span or not isinstance(want, str) or not want.startswith(algorithm + '-'):
            raise Failure(CONTRACT, f'{package["name"]}: the lock has no {key} range and {algorithm} checksum')
        got = algorithm + '-' + base64.b64encode(hashlib.new(algorithm, raw[int(span[1]):int(span[2]) + 1]).digest()).decode()
        if got != want:
            raise Failure(CONTRACT, f'{package["name"]}: the {key} segment of the body is not the one the lock names')


def split_index(raw):
    """``(signature name, signature, signed bytes, text)`` of an ``APKINDEX.tar.gz``: a gzip member with the signature
    and a second one, the signed bytes, with the index. Anything else is CONTRACT."""
    try:
        first = zlib.decompressobj(31)
        head = first.decompress(raw)
        signed = first.unused_data
        with tarfile.open(fileobj=io.BytesIO(head)) as archive:
            signatures = [member for member in archive.getmembers() if member.name.startswith('.SIGN.')]
            if len(signatures) != 1:
                raise Failure(CONTRACT, 'the index does not carry one signature')
            name, signature = signatures[0].name, archive.extractfile(signatures[0]).read()
        with tarfile.open(fileobj=io.BytesIO(zlib.decompress(signed, 31))) as archive:
            text = archive.extractfile('APKINDEX').read().decode('utf-8', errors='replace')
    except (zlib.error, tarfile.TarError, KeyError, OSError) as exc:
        raise Failure(CONTRACT, f'the index cannot be read: {type(exc).__name__}') from exc
    return name, signature, signed, text


def index_versions(text):
    """``{name: {version, ...}}`` of the packages an APKINDEX lists."""
    found = {}
    for block in text.split('\n\n'):
        fields = dict(line.split(':', 1) for line in block.splitlines() if len(line) > 1 and line[1] == ':')
        if 'P' in fields and 'V' in fields:
            found.setdefault(fields['P'], set()).add(fields['V'])
    return found


# --- one leg ------------------------------------------------------------------------------------------------

class Leg:
    def __init__(self, root, unit, arch, apko, work, report, melange_image, apko_image, env=None):
        if arch not in ARCHES:
            raise ValueError(f'unknown architecture {arch}')
        self.root, self.unit, self.arch = root, unit, arch
        self.apko, self.work, self.out = apko, work, report
        self.melange_image, self.apko_image = melange_image, apko_image
        self.env = os.environ if env is None else env
        self.logs = report / 'logs'
        self.melange = root / 'pipeline/melange'
        self.in_use = False  # set by the route stage (discover_in_use)
        family = next((name for name in FAMILIES if re.fullmatch(name + r'[0-9]+(?:-[0-9]+)*', unit)), None)
        # the family is known before the route stage, so a leg that fails there still names it (the summary binds it)
        self.facts = {'schema': SCHEMA, 'unit': unit, 'arch': arch, 'platform': ARCHES[arch]['platform'], 'family': family,
                      'revision': self.env.get('GITHUB_SHA'), 'run_id': self.env.get('GITHUB_RUN_ID'),
                      'run_attempt': self.env.get('GITHUB_RUN_ATTEMPT'),
                      'tools': {'melange_image': melange_image, 'apko_image': apko_image},
                      'stages': [], 'sources': [], 'apks': [], 'images': {}, 'parity': {}, 'smoke': {},
                      'result': None, 'class': None}

    # commands, downloads and probes ---------------------------------------------------------------------

    def run(self, name, args, kind, timeout, cwd=None, network_signs=False):
        """Runs one command; its output goes to logs/<name>.log. A failure raises with ``kind``, or INFRA when
        ``network_signs`` is set and the log carries a sign of a network failure."""
        self.logs.mkdir(parents=True, exist_ok=True)
        log = self.logs / f'{name}.log'
        started = time.monotonic()
        with open(log, 'wb') as stream:
            try:
                done = subprocess.run([str(arg) for arg in args], cwd=cwd, stdout=stream, stderr=subprocess.STDOUT,
                                      timeout=timeout, check=False)
                code = done.returncode
            except subprocess.TimeoutExpired:
                code = None
            except OSError as exc:
                raise Failure(INFRA, f'{name}: could not start {args[0]}: {type(exc).__name__}') from exc
        seconds = round(time.monotonic() - started, 1)
        if code == 0:
            return log
        text = log.read_text(encoding='utf-8', errors='replace')
        tail = text[-600:].strip().replace('\n', ' | ')
        reason = f'{name}: exceeded {timeout} s' if code is None else f'{name}: exit {code} after {seconds} s: {tail}'
        if network_signs and any(sign in text.lower() for sign in NETWORK_SIGNS):
            raise Failure(INFRA, reason)
        raise Failure(kind, reason)

    def probe(self, url):
        """INFRA unless ``url`` answers. Used before a stage whose failure could otherwise be the network's."""
        last = None
        for pause in DOWNLOAD_TRIES:
            time.sleep(pause)
            try:
                request = urllib.request.Request(url, method='HEAD', headers={'User-Agent': USER_AGENT})
                with urllib.request.urlopen(request, timeout=30) as response:
                    if response.status < 400:
                        return
                    last = f'HTTP {response.status}'
            except urllib.error.HTTPError as exc:
                exc.close()
                last = f'HTTP {exc.code}'
            except (urllib.error.URLError, OSError) as exc:
                last = f'{type(exc).__name__}: {str(getattr(exc, "reason", exc))[:160]}'
        raise Failure(INFRA, f'{url} does not answer ({last})')

    def download(self, url, expected, target):
        """Downloads to ``target`` and checks the hash. A network failure or a 5xx is INFRA after the retries; a
        4xx (the vendor no longer serves the file the recipe pins) and a wrong hash are CONTRACT. Without ``expected``
        the file is always fetched again and the caller checks it (the index and the APKs of Wolfi)."""
        if expected is not None and target.is_file() and sha256_file(target) == expected:
            return target.stat().st_size
        target.parent.mkdir(parents=True, exist_ok=True)
        partial = target.with_name(target.name + '.part')
        last = None
        for pause in DOWNLOAD_TRIES:
            time.sleep(pause)
            try:
                request = urllib.request.Request(url, headers={'User-Agent': USER_AGENT})
                digest, size = hashlib.sha256(), 0
                with urllib.request.urlopen(request, timeout=60) as response, open(partial, 'wb') as stream:
                    while True:
                        chunk = response.read(1024 * 1024)
                        if not chunk:
                            break
                        size += len(chunk)
                        if size > DOWNLOAD_LIMIT:
                            raise Failure(CONTRACT, f'{url}: more than {DOWNLOAD_LIMIT} bytes')
                        digest.update(chunk)
                        stream.write(chunk)
            except urllib.error.HTTPError as exc:
                exc.close()
                partial.unlink(missing_ok=True)
                if 400 <= exc.code < 500:
                    raise Failure(CONTRACT, f'{url}: HTTP {exc.code}, the source the recipe pins is not served') from exc
                last = f'HTTP {exc.code}'
                continue
            except Failure:
                partial.unlink(missing_ok=True)
                raise
            except (urllib.error.URLError, OSError, ValueError) as exc:
                partial.unlink(missing_ok=True)
                last = f'{type(exc).__name__}: {str(getattr(exc, "reason", exc))[:160]}'
                continue
            if expected is not None and digest.hexdigest() != expected:
                partial.unlink(missing_ok=True)
                raise Failure(CONTRACT, f'{url}: sha256 {digest.hexdigest()}, the recipe pins {expected}')
            partial.replace(target)
            return size
        raise Failure(INFRA, f'{url}: not downloaded after {len(DOWNLOAD_TRIES)} tries ({last})')

    # the stages ------------------------------------------------------------------------------------------

    def stage_route(self):
        routes = {**discover(self.root), **discover_in_use(self.root)}
        if self.unit not in routes:
            raise Failure(CONTRACT, f'{self.unit} is not a route of the repository')
        self.route = routes[self.unit]
        self.in_use = self.facts['in_use'] = self.route.get('in_use', False)
        # the bytes of every input of the route, so its readiness is bound to them (route_readiness)
        self.facts['inputs_sha256'] = inputs_digest(self.root, self.route)
        self.recipe_path = self.melange / self.route['recipe']
        self.recipe = recipe_facts(self.recipe_path)
        anchors = self.root / self.route['anchors']
        release = anchors if (anchors / 'PINS').is_file() else anchors / ('v' + self.recipe['version'])
        if not (release / 'PINS').is_file():
            raise Failure(CONTRACT, f'{self.unit}: no PINS in {self.route["anchors"]} nor in v{self.recipe["version"]}')
        self.anchors, self.release = anchors, release
        routes_built = set(self.route['swaps'].values())
        provided = {self.recipe['name'], *self.recipe['subpackages']}
        if not routes_built <= provided:
            raise Failure(CONTRACT, f'{self.unit}: the recipe does not build {sorted(routes_built - provided)}')
        self.facts['family'] = self.route['family']
        self.facts['recipe'] = {'path': f'pipeline/melange/{self.route["recipe"]}', 'sha256': self.recipe['sha256'],
                                'package': self.recipe['name'], 'version': self.recipe['version'],
                                'epoch': self.recipe['epoch']}
        self.facts['release'] = str(release.relative_to(self.root))
        self.facts['smoke_dir'] = None if self.route['smoke'] is None else f'tools/smoke/{self.route["smoke"]}'
        self.facts['swaps'] = self.route['swaps']
        self.image_env = read_image_env(anchors / IMAGE_ENV)
        self.api_diff = read_api_diff(anchors / API_DIFF)
        self.facts['declared'] = {'image_env': self.image_env,
                                  'api_diff': {key: list(value) for key, value in sorted(self.api_diff.items())}}
        return (f'{"in use, against the Wolfi packages it replaced: " if self.in_use else ""}{self.route["recipe"]}, '
                f'release {self.facts["release"]}, smoke {self.facts["smoke_dir"] or "none declared"}, '
                f'{len(self.image_env)} image variable(s), {len(self.api_diff)} declared API difference(s)')

    def stage_pins(self):
        self.tools('bash', 'awk', 'grep', 'sed')
        self.run('pins', ['bash', self.anchors / 'check-recipe-pins.sh', self.recipe_path, self.release], CONTRACT, 120)
        return 'check-recipe-pins.sh passed'

    def pins_tarballs(self):
        lines = [line.split() for line in (self.release / 'PINS').read_text(encoding='utf-8').splitlines()]
        return {fields[1]: fields[2] for fields in lines if len(fields) == 3 and fields[0] == 'tarball'}

    def stage_sources(self):
        """The sources of this architecture into the melange cache, by hash; for Java and Node also every
        tarball of PINS, which their provenance scripts read."""
        cache = self.melange / 'melange-cache'
        wanted = [fetch for fetch in self.recipe['fetches'] if self.arch in fetch['arches']]
        by_name = {PurePosixPath(urllib.parse.unquote(urllib.parse.urlparse(fetch['uri']).path)).name: fetch
                   for fetch in self.recipe['fetches']}
        tarballs = {}
        if self.route['family'] in ('java', 'nodejs'):
            for name, digest in sorted(self.pins_tarballs().items()):
                fetch = by_name.get(name)
                if fetch is None or fetch['sha256'] != digest:
                    raise Failure(CONTRACT, f'PINS names {name} {digest}, which no fetch of the recipe has')
                tarballs[name] = fetch
            if not tarballs:
                raise Failure(CONTRACT, 'PINS names no tarball')
        for fetch in wanted + [fetch for fetch in tarballs.values() if fetch not in wanted]:
            size = self.download(fetch['uri'], fetch['sha256'], cache / f'sha256:{fetch["sha256"]}')
            self.facts['sources'].append({'uri': fetch['uri'], 'sha256': fetch['sha256'], 'bytes': size,
                                          'for_build': fetch in wanted})
        self.tarballs = self.work / 'tarballs'
        self.tarballs.mkdir(parents=True, exist_ok=True)
        for name, fetch in tarballs.items():
            link = self.tarballs / name
            link.unlink(missing_ok=True)
            os.link(cache / f'sha256:{fetch["sha256"]}', link)
        return f'{len(self.facts["sources"])} sources, each with the hash of the recipe'

    def tools(self, *names):
        """INFRA when the runner lacks a tool a stage runs: the runner, not the route, is what failed."""
        missing = [name for name in names if shutil.which(name) is None]
        if missing:
            raise Failure(INFRA, f'the runner has no {", ".join(missing)}')

    def stage_provenance(self):
        family = self.route['family']
        if family in ('java', 'nodejs'):
            self.tools('bash', 'gpg', 'gpgv', 'sha256sum', 'tar')
        elif family == 'python':
            self.tools('sh', 'awk', 'grep')
        if family == 'go':
            return 'go.dev publishes checksums, not signatures: PINS, the pins check and the fetch hash are the chain'
        if family == 'java':
            self.run('provenance-verify-release', ['bash', self.anchors / 'verify-release.sh', self.release,
                                                   self.tarballs], CONTRACT, 600)
            return 'verify-release.sh: every tarball of PINS signed by the pinned Adoptium key'
        if family == 'nodejs':
            self.run('provenance-verify-release', ['bash', self.anchors / 'verify-release.sh', self.release,
                                                   self.anchors / 'keys'], CONTRACT, 600)
            self.run('provenance-derive-binary-hash', ['bash', self.anchors / 'derive-binary-hash.sh', self.release,
                                                       self.tarballs], CONTRACT, 600)
            return 'verify-release.sh and derive-binary-hash.sh: manifest signed by a pinned key, tarball and bin/node hashes'
        tool = [line.split() for line in (self.anchors / 'TOOL').read_text(encoding='utf-8').splitlines()]
        version = [fields[2] for fields in tool if len(fields) == 3 and fields[0] == 'tool' and fields[1] == 'cosign']
        platform = 'linux-' + ARCHES[self.arch]['platform'].split('/')[1]
        binary = [fields for fields in tool if len(fields) == 4 and fields[0] == 'binary' and fields[1] == platform]
        if len(version) != 1 or len(binary) != 1:
            raise Failure(CONTRACT, f'TOOL does not pin one cosign for {platform}')
        cosign = self.work / 'cosign'
        self.download(f'https://github.com/sigstore/cosign/releases/download/{version[0]}/{binary[0][2]}',
                      binary[0][3], cosign)
        cosign.chmod(0o755)
        self.probe(SIGSTORE_TUF)
        self.run('provenance-verify-release', ['sh', self.anchors / 'verify-release.sh', self.release, cosign],
                 CONTRACT, 600)
        return f'verify-release.sh with the pinned cosign {version[0]}: the release manager signed the tarball of PINS'

    def stage_packages(self):
        self.tools('docker')
        self.probe(WOLFI_INDEX.format(arch=self.arch))
        work = ['docker', 'run', '--rm', '-v', f'{self.melange}:/work', '-w', '/work']
        if not (self.melange / 'melange.rsa').is_file():
            self.run('melange-keygen', work + [self.melange_image, 'keygen', 'melange.rsa'], INFRA, 300)
        build = ['docker', 'run', '--privileged', '--rm', '-v', f'{self.melange}:/work', '-w', '/work',
                 self.melange_image, 'build']
        self.run('melange-ca', build + ['image-base-ca-certificates.yaml', '--arch', self.arch, '--signing-key',
                                        'melange.rsa'], RECIPE, 1200, network_signs=True)
        self.run('melange-recipe', build + [self.route['recipe'], '--arch', self.arch, '--signing-key',
                                            'melange.rsa'], RECIPE, 5700, network_signs=True)
        built = self.melange / 'packages' / self.arch
        release = f'{self.recipe["version"]}-r{self.recipe["epoch"]}'
        for name in sorted({self.recipe['name'], *self.route['swaps'].values()}):
            apk = built / f'{name}-{release}.apk'
            if not apk.is_file():
                raise Failure(RECIPE, f'melange left no {apk.name}')
        for apk in sorted(built.glob('*.apk')):
            self.facts['apks'].append({'file': apk.name, 'sha256': sha256_file(apk)})
        return f'{len(self.facts["apks"])} APKs for {self.arch}'

    def route_config(self, member):
        """The framework of ``member`` with each Wolfi package of the family replaced by the route package and, when
        it replaced one, the variables of IMAGE_ENV in its ``environment``. Returns (text, replaced) where replaced
        lists the Wolfi packages that left."""
        text = (self.root / 'pipeline/frameworks' / f'{member}.yaml').read_text(encoding='utf-8')
        replaced = []
        for wolfi, route in self.route['swaps'].items():
            text, count = re.subn(rf'^(\s+- ){re.escape(wolfi)}(\s*)$', rf'\g<1>{route}\g<2>', text, flags=re.MULTILINE)
            replaced += [wolfi] * count
        image_env = getattr(self, 'image_env', {})
        if replaced and image_env:
            lines = ''.join(f'  {name}: {json.dumps(value)}\n' for name, value in sorted(image_env.items()))
            if re.search(r'^environment:[ \t]*$', text, re.MULTILINE):
                text = re.sub(r'^environment:[ \t]*\n', lambda found: found.group(0) + lines, text, count=1,
                              flags=re.MULTILINE)
            else:
                text = text.rstrip('\n') + '\n\nenvironment:\n' + lines
        return text, replaced

    def reference_config(self, member):
        """For a route in use: the framework of ``member`` with each route package (and the exact version it may carry)
        put back to the Wolfi package it replaced and, when it put one back, without the variables of IMAGE_ENV: the
        image the unit would have on Wolfi, which the image of the unit as it is is checked against. Returns (text,
        replaced) where replaced lists the Wolfi packages put back."""
        text = (self.root / 'pipeline/frameworks' / f'{member}.yaml').read_text(encoding='utf-8')
        replaced = []
        for wolfi, route in self.route['swaps'].items():
            text, count = re.subn(rf'^(\s+- ){re.escape(route)}(?:=\S+)?(\s*)$', rf'\g<1>{wolfi}\g<2>', text,
                                  flags=re.MULTILINE)
            replaced += [wolfi] * count
        image_env = getattr(self, 'image_env', {})
        if replaced and image_env:
            kept, block = [], False
            for line in text.splitlines(keepends=True):
                if re.fullmatch(r'environment:[ \t]*\n?', line):
                    block = True
                elif block and not line[:1].isspace() and line.strip():
                    block = False
                name = re.match(r'[ \t]+([A-Z_][A-Z0-9_]*):', line) if block else None
                if not (name and name.group(1) in image_env):
                    kept.append(line)
            text = re.sub(r'^environment:[ \t]*\n(?=\S|\Z)', '', ''.join(kept), flags=re.MULTILINE)  # left empty
        return text, replaced

    def image(self, member, variant, config, cwd=None):
        tag = f'localhost/route-ci/{member}:{variant}'
        base = self.work / 'images' / f'{member}.{variant}'
        (base / 'sbom').mkdir(parents=True, exist_ok=True)
        lock, out = base / 'apko.lock.json', base / 'image.tar'
        common = ['--arch', self.arch, '--repository-append', 'melange/packages',
                  '--keyring-append', 'melange/melange.rsa.pub']
        pipeline = cwd or self.root / 'pipeline'
        self.run(f'apko-lock-{member}-{variant}', [self.apko, 'lock'] + common + ['--output', lock, config],
                 CONTRACT, 900, cwd=pipeline, network_signs=True)
        self.run(f'apko-build-{member}-{variant}', [self.apko, 'build'] + common + [
            '--sbom-path', base / 'sbom', '--lockfile', lock, config, tag, out], CONTRACT, 900, cwd=pipeline,
            network_signs=True)
        packages = {entry['name']: entry['version'] for entry in
                    strict_json(lock.read_text(encoding='utf-8'), 'apko lock')['contents']['packages']}
        return {'tar': out, 'lock': lock, 'lock_sha256': sha256_file(lock), 'packages': packages, 'tag': tag}

    def stage_images(self):
        self.probe(WOLFI_INDEX.format(arch=self.arch))
        configs = self.work / 'configs'
        configs.mkdir(parents=True, exist_ok=True)
        self.images, swapped = {}, 0
        for member in (self.unit, self.unit + '-dev'):
            framework = self.root / 'pipeline/frameworks' / f'{member}.yaml'
            if self.in_use:
                # The unit as it is holds the route; the reference ('current') is the image of the Wolfi packages.
                text, replaced = self.reference_config(member)
                route = self.image(member, 'route', framework)
                entry = {'replaced': replaced, 'route': route}
                if replaced:
                    path = configs / f'{member}.yaml'
                    path.write_text(text, encoding='utf-8')
                    entry['current'] = self.image(member, 'current', path)
                    swapped += 1
                else:
                    entry['current'] = route
                current = entry['current']
            else:
                text, replaced = self.route_config(member)
                current = self.image(member, 'current', framework)
                entry = {'replaced': replaced, 'current': current}
                if replaced:
                    path = configs / f'{member}.yaml'
                    path.write_text(text, encoding='utf-8')
                    entry['route'] = self.image(member, 'route', path)
                    swapped += 1
                else:
                    entry['route'] = current
            self.images[member] = entry
            self.facts['images'][member] = {
                'replaced': replaced,
                'current': {'lock_sha256': current['lock_sha256'], 'image_sha256': sha256_file(current['tar']),
                            # the Wolfi packages the route was compared with (route_readiness returns them)
                            'versions': {wolfi: current['packages'].get(wolfi) for wolfi in replaced}},
                'route': {'lock_sha256': entry['route']['lock_sha256'], 'image_sha256': sha256_file(entry['route']['tar'])}}
        if not swapped:
            raise Failure(CONTRACT, f'no image of {self.unit} holds a package the route replaces'
                          if not self.in_use else f'no image of {self.unit} holds a route package to put back')
        return (f'{swapped} member(s) as they are, against the Wolfi packages the route replaced' if self.in_use
                else f'{swapped} member(s) with the route package in place of the Wolfi one')

    def stage_absence(self):
        """N24-R1 (#217/7869180705): the route is the one supplier of what the Wolfi package supplied (rule 1), and each
        route image is composed again from the authentic Wolfi index and the bodies of its own lock alone, with no
        public package of the family in reach (rule 2). Only the members that replaced a package have both."""
        self.tools('openssl')
        members = {member: entry for member, entry in self.images.items() if entry['replaced']}
        self.facts['suppliers'], self.facts['absence'] = {}, {}
        problems = [problem for member, entry in members.items() for problem in self.suppliers(member, entry)]
        if problems:
            raise Failure(CONTRACT, '; '.join(problems))
        index = self.work / 'absence' / 'APKINDEX.tar.gz'
        self.download(WOLFI_INDEX.format(arch=self.arch), None, index)
        raw = index.read_bytes()
        versions = index_versions(self.verified_index(raw))
        for member, entry in members.items():
            self.absent(member, entry, raw, versions)
        return (f'{len(members)} member(s): the route package is the only supplier of what the Wolfi package supplied, and '
                f'the image composes again, with the same packages and files, from the index and the locked bodies alone')

    def suppliers(self, member, entry):
        """Rule 1: every name the replaced Wolfi packages supplied in the reference image (their own, ``cmd:`` and virtual
        ones) has no supplier in the route image but the route packages, a transitive one included."""
        reference = {package['name']: package for package in read_apk_db(entry['current']['tar'])}
        installed = read_apk_db(entry['route']['tar'])
        route_packages = set(self.route['swaps'].values())
        problems, found = [], self.facts['suppliers'].setdefault(member, {})
        for wolfi in entry['replaced']:
            if wolfi not in reference:
                problems.append(f'{member}: the reference image has no {wolfi} to read what it supplied')
                continue
            names = {wolfi} | reference[wolfi]['provides']
            found[wolfi] = sorted(names)
            for package in installed:
                shared = sorted(names & ({package['name']} | package['provides']))
                if shared and package['name'] not in route_packages:
                    problems.append(f'{member}: {package["name"]} also supplies {shared[:5]}, which {wolfi} supplied')
        return problems

    def verified_index(self, raw):
        """The text of the APKINDEX, once its signature verifies with the Wolfi key pinned in the repository."""
        key = self.root / WOLFI_KEY
        pinned = strict_json((self.root / WOLFI_KEY_PIN).read_text(encoding='utf-8'), WOLFI_KEY_PIN).get('expected_sha256')
        if not key.is_file() or sha256_file(key) != pinned:
            raise Failure(CONTRACT, f'{WOLFI_KEY} is not the key {WOLFI_KEY_PIN} pins')
        name, signature, signed, text = split_index(raw)
        algorithm = {'.SIGN.RSA.wolfi-signing.rsa.pub': 'sha1', '.SIGN.RSA256.wolfi-signing.rsa.pub': 'sha256'}.get(name)
        if algorithm is None:
            raise Failure(CONTRACT, f'the index is signed by {name}, not by the pinned Wolfi key')
        folder = self.work / 'absence'
        (folder / 'index.sig').write_bytes(signature)
        (folder / 'index.signed').write_bytes(signed)
        self.run('absence-index-verify', ['openssl', 'dgst', '-' + algorithm, '-verify', key, '-signature',
                                          folder / 'index.sig', folder / 'index.signed'], CONTRACT, 120)
        return text

    def absent(self, member, entry, raw, versions):
        """Rule 2 for one member: the mirror holds the authentic index and the bodies of the first lock, nothing else; the
        second composition, with that mirror as its only Wolfi repository, has the packages of the first lock and the
        files of its image, but for ``etc/apk/repositories``."""
        digest = hashlib.sha256(raw).hexdigest()
        route = entry['route']
        locked = strict_json(route['lock'].read_text(encoding='utf-8'), 'apko lock')['contents']['packages']
        first = lock_set(locked)
        public = sorted({row[0] for row in first} & set(entry['replaced']))
        if public:
            raise Failure(CONTRACT, f'{member}: the lock of the route image holds {public}')
        base = self.work / 'absence' / member
        repository = (base / 'repo').resolve()
        mirror = repository / self.arch
        mirror.mkdir(parents=True, exist_ok=True)
        wolfi = {}
        for package in locked:
            url = str(package.get('url'))
            if url.startswith(f'{WOLFI_REPOSITORY}/{self.arch}/'):
                name = url.rsplit('/', 1)[1]
                if name != f'{package["name"]}-{package["version"]}.apk':
                    raise Failure(CONTRACT, f'{member}: {url} is not the body of {package["name"]} {package["version"]}')
                wolfi[name] = package
            elif '://' in url:
                raise Failure(CONTRACT, f'{member}: {package["name"]} comes from {url}, neither Wolfi nor melange')
        for name, package in sorted(wolfi.items()):
            body = mirror / name
            self.download(package['url'], None, body)
            check_apk(body.read_bytes(), package)
        (mirror / 'APKINDEX.tar.gz').write_bytes(raw)
        allowed = {*wolfi, 'APKINDEX.tar.gz'}

        def mirror_holds():
            found = {path.name for path in mirror.iterdir()}
            if found != allowed or any(not (mirror / name).is_file() for name in allowed):
                raise Failure(CONTRACT, f'{member}: the mirror holds {sorted(found - allowed)[:5]} beyond the locked bodies'
                                        f'{" and lacks " + str(sorted(allowed - found)[:5]) if allowed - found else ""}')
            if sha256_file(mirror / 'APKINDEX.tar.gz') != digest:
                raise Failure(CONTRACT, f'{member}: the index of the mirror is not the authentic one')

        mirror_holds()

        def moved():
            return [package['name'] for package in wolfi.values() if versions.get(package['name']) != {package['version']}]
        framework = self.root / 'pipeline/frameworks' / f'{member}.yaml'
        config = framework if self.in_use else self.work / 'configs' / f'{member}.yaml'
        cwd = self.local_cwd(base, repository, config)
        try:
            second = self.image(member, 'absence', config, cwd=cwd)
        except Failure as exc:
            if exc.kind == CONTRACT and moved():
                raise Failure(INFRA, f'{member}: the Wolfi index moved on since the first lock ({moved()[:5]}): {exc.reason}') from exc
            raise
        mirror_holds()
        again = lock_set(strict_json(second['lock'].read_text(encoding='utf-8'), 'apko lock')['contents']['packages'])
        if again != first:
            beyond = sorted(set(again) ^ set(first))
            reason = f'{member}: the second lock differs from the first in {[row[:2] for row in beyond[:5]]}'
            raise Failure(INFRA if moved() else CONTRACT, reason)
        before, after = image_tree(route['tar']), image_tree(second['tar'])
        differing = sorted(path for path in before.keys() | after.keys() if before.get(path) != after.get(path))
        if differing != [REPOSITORIES]:
            raise Failure(CONTRACT, f'{member}: the image composed from the mirror differs in {differing[:20]}' if differing else
                          f'{member}: the image composed from the mirror has the same {REPOSITORIES}: it did not use the mirror')
        repositories = read_image_file(second['tar'], REPOSITORIES, 64 * 1024) or b''
        if b'wolfi.dev' in repositories or str(repository) not in repositories.decode('utf-8', errors='replace'):
            raise Failure(CONTRACT, f'{member}: the {REPOSITORIES} of the image composed from the mirror does not name the mirror alone')
        self.facts['absence'][member] = {'index_sha256': digest, 'bodies': len(wolfi), 'packages': len(first),
                                         'files': len(before), 'difference': differing}

    def local_cwd(self, base, repository, config):
        """The folder apko runs in for the second composition: the includes of ``pipeline/distroless`` with the Wolfi
        repository replaced by the mirror, and the melange folder of the job. Nothing else names a public repository."""
        cwd = base / 'cwd'
        (cwd / 'distroless').mkdir(parents=True, exist_ok=True)
        replaced = 0
        for source in sorted((self.root / 'pipeline/distroless').iterdir()):
            if source.is_file():
                text, count = re.subn(r'^([ \t]*-[ \t]+)' + re.escape(WOLFI_REPOSITORY) + r'/?[ \t]*$',
                                      lambda found: found.group(1) + str(repository), source.read_text(encoding='utf-8'),
                                      flags=re.MULTILINE)
                if 'wolfi.dev' in text:
                    raise Failure(CONTRACT, f'{source.name} names a Wolfi host the job cannot replace by the mirror')
                (cwd / 'distroless' / source.name).write_text(text, encoding='utf-8')
                replaced += count
        if not replaced or 'wolfi.dev' in config.read_text(encoding='utf-8'):
            raise Failure(CONTRACT, 'the includes of the image do not name the Wolfi repository once, or the image names it itself')
        link = cwd / 'melange'
        if not link.is_symlink():
            link.symlink_to(self.melange)
        return cwd

    def stage_parity(self):
        release = f'{self.recipe["version"]}-r{self.recipe["epoch"]}'
        problems = []
        for member, entry in self.images.items():
            settings = SETTINGS_FILES.get(self.route['family'], ())
            current = read_image(entry['current']['tar'], settings)
            route = read_image(entry['route']['tar'], settings)
            facts = {'config': {key: current['config'].get(key) for key in CONFIG_KEYS}}
            for key in CONFIG_KEYS:
                if key != 'Env' and current['config'].get(key) != route['config'].get(key):
                    problems.append(f'{member}: {key} differs: {current["config"].get(key)} / {route["config"].get(key)}')
            added = self.image_env if entry['replaced'] else {}
            before, after = env_map(current['config']), env_map(route['config'])
            if set(added) & set(before):
                problems.append(f'{member}: IMAGE_ENV sets {sorted(set(added) & set(before))}, which the current image '
                                f'already sets')
            if after != {**before, **added}:
                problems.append(f'{member}: Env differs beyond IMAGE_ENV: {sorted(before.items())} / {sorted(after.items())}')
            facts['image_env'] = added
            for wolfi in entry['replaced']:
                package = self.route['swaps'][wolfi]
                if wolfi not in entry['current']['packages']:
                    problems.append(f'{member}: the current image has no {wolfi}')
                if wolfi in entry['route']['packages']:
                    problems.append(f'{member}: the route image still holds {wolfi}')
                if entry['route']['packages'].get(package) != release:
                    problems.append(f'{member}: the route image holds {package} {entry["route"]["packages"].get(package)}, '
                                    f'not {release}')
            facts['settings'] = {}
            for path in settings:
                before, after = settings_state(current, path), settings_state(route, path)
                facts['settings'][path] = before
                if before == after == ABSENT and not entry['replaced']:
                    continue  # a member that swaps no package of the family (the runtime image of Go has no toolchain)
                if before == after == ABSENT:
                    problems.append(f'{member}: swaps {entry["replaced"]} and neither image holds /{path}: '
                                    f'the parity of the toolchain settings cannot be proved')
                    continue
                if isinstance(before, str) or isinstance(after, str) or before != after:
                    problems.append(f'{member}: /{path} differs: {before} / {after}')
            dirs = executable_dirs(current['config'])
            missing = sorted(path for path in current['paths'] if PurePosixPath(path).parent.as_posix() in dirs
                             and path not in route['paths'])
            extra = sorted(path for path in route['paths'] if PurePosixPath(path).parent.as_posix() in dirs
                           and path not in current['paths'])
            if missing:
                problems.append(f'{member}: the route image lacks {missing[:20]}')
            facts.update({'executable_dirs': sorted(dirs), 'missing': missing, 'extra': extra})
            self.facts['parity'][member] = facts
        if problems:
            raise Failure(CONTRACT, '; '.join(problems))
        return 'config, packages, executables and toolchain settings of the current image kept by the route image'

    def loaded(self, member, variant):
        """The tag of the image, loaded into docker once."""
        cache = self.__dict__.setdefault('_loaded', {})
        tar = self.images[member][variant]['tar']
        if tar not in cache:
            self.run(f'docker-load-{member}-{variant}', ['docker', 'load', '-i', tar], INFRA, 600)
            cache[tar] = read_image(tar)['tag']
        return cache[tar]

    def container(self, label, member, variant, entrypoint, args, mounts=(), env=None, tmpfs=False, timeout=300):
        """Runs ``entrypoint`` in the image without network, read-only, as 10000:10000, without capabilities. A
        failure is INFRA on the current image (the control) and CONTRACT on the route image."""
        kind = INFRA if variant == 'current' else CONTRACT
        command = ['docker', 'run', '--rm', '--pull=never', '--platform', ARCHES[self.arch]['platform'], '--network',
                   'none', '--read-only', '--user', '10000:10000', '--cap-drop', 'ALL', '--security-opt',
                   'no-new-privileges:true']
        for source, target in mounts:
            command += ['--mount', f'type=bind,source={source},target={target},readonly']
        for name, value in sorted((env or {}).items()):
            command += ['--env', f'{name}={value}']
        if tmpfs:
            command += ['--tmpfs', '/tmp:rw,exec,size=512m']
        command += ['--entrypoint', entrypoint, self.loaded(member, variant), *args]
        log = self.run(f'{label}-{member}-{variant}', command, kind, timeout)
        return log.read_text(encoding='utf-8', errors='replace'), kind

    def material(self):
        """The throwaway CA, the leaf for localhost signed by it, an empty bundle and the probe programs, made once
        in the runner and mounted read-only. Nothing of it reaches an image."""
        tls = self.work / 'tls'
        if (tls / 'leaf.crt').is_file():
            return tls
        self.tools('openssl')
        tls.mkdir(parents=True, exist_ok=True)
        (tls / 'leaf.ext').write_text('subjectAltName=DNS:localhost,IP:127.0.0.1\nbasicConstraints=critical,CA:FALSE\n'
                                      'keyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n',
                                      encoding='utf-8')
        self.run('tls-ca', ['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '2', '-subj',
                            '/CN=route-ci probe CA', '-addext', 'basicConstraints=critical,CA:TRUE', '-addext',
                            'keyUsage=critical,keyCertSign,cRLSign', '-keyout', tls / 'ca.key', '-out', tls / 'ca.crt'],
                 INFRA, 120)
        self.run('tls-csr', ['openssl', 'req', '-newkey', 'rsa:2048', '-nodes', '-subj', '/CN=localhost',
                             '-keyout', tls / 'leaf.key', '-out', tls / 'leaf.csr'], INFRA, 120)
        self.run('tls-leaf', ['openssl', 'x509', '-req', '-in', tls / 'leaf.csr', '-CA', tls / 'ca.crt', '-CAkey',
                              tls / 'ca.key', '-CAcreateserial', '-days', '2', '-extfile', tls / 'leaf.ext', '-out',
                              tls / 'leaf.crt'], INFRA, 120)
        for name, text in (('empty.pem', ''), ('probe.js', NODE_TRUST_PROBE), ('probe.py', PYTHON_TRUST_PROBE),
                           ('api.py', PYTHON_API_PROBE)):
            (tls / name).write_text(text, encoding='utf-8')
        for path in tls.iterdir():
            path.chmod(0o644)
        tls.chmod(0o755)
        return tls

    def interpreter(self, member, variant):
        family = self.route['family']
        if family == 'python':
            return f'/usr/bin/python{".".join(self.route["numbers"])}'
        if family == 'nodejs':
            return '/usr/bin/node'
        if family == 'go':
            return '/usr/bin/go'
        home = env_map(read_image(self.images[member][variant]['tar'])['config']).get('JAVA_HOME', '')
        if not home.startswith('/'):
            raise Failure(CONTRACT, f'{member}: the {variant} image sets no JAVA_HOME')
        return home + '/bin/java'

    def swapped(self):
        return [member for member, entry in self.images.items() if entry['replaced']]

    def trust_vector(self, member, variant, tls):
        """How the image decides TLS trust. Node and Python: a handshake with a local server whose certificate the
        throwaway CA signed, in each scenario; Java: the SHA-256 of every entry of cacerts."""
        family = self.route['family']
        if family == 'java':
            keytool = self.interpreter(member, variant)[:-len('java')] + 'keytool'
            text, kind = self.container('trust-cacerts', member, variant, keytool,
                                        ['-list', '-cacerts', '-storepass', 'changeit'])
            prints = sorted(re.findall(r'\(SHA-256\): ([0-9A-F:]{95})', text))
            if not prints:
                raise Failure(kind, f'{member}: keytool listed no certificate in the {variant} image')
            return {'cacerts_entries': len(prints), 'cacerts_sha256': hashlib.sha256('\n'.join(prints).encode()).hexdigest()}
        bundle = read_image_file(self.images[member][variant]['tar'], BUNDLE, BUNDLE_LIMIT)
        if bundle is None:
            raise Failure(INFRA if variant == 'current' else CONTRACT, f'{member}: the {variant} image has no readable /{BUNDLE}')
        with_ca = tls / f'bundle-{member}-{variant}.pem'
        with_ca.write_bytes(bundle.rstrip(b'\n') + b'\n' + (tls / 'ca.crt').read_bytes())
        with_ca.chmod(0o644)
        material = [(tls / name, f'/t/{name}') for name in ('ca.crt', 'leaf.crt', 'leaf.key', 'empty.pem', 'probe.js', 'probe.py')]
        if family == 'nodejs':
            program, scenarios = ['/t/probe.js'], {
                'image-bundle': ([(with_ca, '/' + BUNDLE)], {}),
                'openssl-store': ([], {'SSL_CERT_FILE': '/t/ca.crt', 'NODE_EXTRA_CA_CERTS': '/t/empty.pem'}),
                'extra-only': ([], {'SSL_CERT_FILE': '/t/empty.pem', 'NODE_EXTRA_CA_CERTS': '/t/ca.crt'}),
                'no-ca': ([], {'SSL_CERT_FILE': '/t/empty.pem', 'NODE_EXTRA_CA_CERTS': '/t/empty.pem'})}
        else:
            program, scenarios = ['/t/probe.py'], {
                'image-bundle': ([(with_ca, '/' + BUNDLE)], {}),
                'openssl-store': ([], {'SSL_CERT_FILE': '/t/ca.crt'}),
                'no-ca': ([], {'SSL_CERT_FILE': '/t/empty.pem'})}
        vector = {}
        for scenario, (mounts, env) in scenarios.items():
            text, kind = self.container(f'trust-{scenario}', member, variant, self.interpreter(member, variant), program,
                                        mounts=material + mounts, env=env, timeout=120)
            try:
                vector[scenario] = probe_line(text, f'{member} {variant} {scenario}')
            except ValueError as exc:
                raise Failure(kind, str(exc)) from exc
        return vector

    def stage_trust(self):
        if self.route['family'] == 'go':
            self.facts['trust'] = {'applicable': False}
            return ('not applicable: the Go toolchain ships no trust store; a Go program reads the store of the image, '
                    'which the route does not change')
        family = self.route['family']
        tls = self.material() if family != 'java' else None
        found, problems = {}, []
        for member in self.swapped():
            current = self.trust_vector(member, 'current', tls)
            found[member] = {'current': current}
            self.facts['trust'] = {'applicable': True, 'members': found}
            if indeterminate(current, family):
                raise Failure(INFRA, f'{member}: the control probe on the current image did not reach a verdict: '
                                     f'{indeterminate(current, family)}')
            if family in TRUST_VERDICTS and (current.get('image-bundle') != 'TRUSTED'
                                             or not current.get('no-ca', '').startswith('REFUSED ')):
                # The control must tell trust from refusal: the CA added to its own bundle is trusted, and with no CA
                # the same certificate is refused. A probe that cannot say both proves nothing about the route.
                raise Failure(INFRA, f'{member}: the control does not tell trust from refusal: {current}')
            route = self.trust_vector(member, 'route', tls)
            found[member]['route'] = route
            if indeterminate(route, family):
                raise Failure(CONTRACT, f'{member}: the probe on the route image did not reach a verdict where the '
                                        f'current image did, so the route is not certified: {indeterminate(route, family)}')
            if current != route:
                problems.append(f'{member}: TLS trust differs: {current} / {route}')
        self.facts['trust'] = {'applicable': True, 'members': found}
        if problems:
            raise Failure(CONTRACT, '; '.join(problems))
        return f'TLS trust of the current image kept by the route ({", ".join(sorted(found))})'

    def api_map(self, member, variant):
        family = self.route['family']
        if family == 'python':
            tls = self.material()
            text, kind = self.container('api', member, variant, self.interpreter(member, variant), ['/t/api.py'],
                                        mounts=[(tls / 'api.py', '/t/api.py')])
        elif family == 'nodejs':
            text, kind = self.container('api', member, variant, '/usr/bin/node', ['-e', NODE_API_PROBE])
        elif family == 'java':
            java = self.interpreter(member, variant)
            modules, kind = self.container('api-modules', member, variant, java, ['--list-modules'])
            providers, _ = self.container('api-providers', member, variant, java,
                                          ['-XshowSettings:security:providers', '-version'])
            found = {f'java.modules:{name}': 'present' for name in re.findall(r'^([a-z][a-z0-9.]*)@\S+\s*$', modules, re.MULTILINE)}
            found.update({f'java.security.providers:{name}': 'present'
                          for name in re.findall(r'^\s*Provider name: (\S+)\s*$', providers, re.MULTILINE)})
            if not any(key.startswith('java.modules:') for key in found):
                raise Failure(kind, f'{member}: no module listed by the {variant} image')
            return found
        else:
            text, kind = self.container('api', member, variant, '/usr/bin/go', ['list', 'std'], env=GO_ENV, tmpfs=True)
            found = {f'go.std:{name}': 'present' for name in re.findall(r'^([a-z][A-Za-z0-9_./-]*)\s*$', text, re.MULTILINE)}
            if 'go.std:fmt' not in found:
                raise Failure(kind, f'{member}: go list std did not list the standard library in the {variant} image')
            return found
        try:
            found = strict_json(probe_line(text, f'{member} {variant} api'), 'api probe')
        except ValueError as exc:
            raise Failure(kind, str(exc)) from exc
        if not isinstance(found, dict) or not found:
            raise Failure(kind, f'{member}: the api probe of the {variant} image found nothing')
        return found

    def stage_api(self):
        """Each member's differences are checked against API_DIFF on their own, before anything is aggregated (Codex B,
        #217/7452528021): a difference of the runtime image is never covered by another one of the dev image."""
        members, unexpected, observed, known = {}, [], set(), {}
        for member in self.swapped():
            differences, added = api_differences(self.api_map(member, 'current'), self.api_map(member, 'route'))
            members[member] = {'differences': {key: list(value) for key, value in sorted(differences.items())},
                               'added': len(added), 'added_sample': added[:SAMPLE]}
            for key, value in sorted(differences.items()):
                observed.add(key)
                if self.api_diff.get(key) != value:
                    unexpected.append((member, key, value))
                else:
                    known[key] = list(value)
        stale = sorted(key for key in self.api_diff if key not in observed)
        self.known = {} if unexpected else dict(sorted(known.items()))
        self.facts['api'] = {'members': members, 'stale': stale, 'known': self.known,
                             'unexpected': [{'member': member, 'attribute': key, 'route': value[0], 'wolfi': value[1]}
                                            for member, key, value in unexpected]}
        problems = []
        if unexpected:
            problems.append(f'differences not declared in {API_DIFF}: '
                            + ', '.join(f'{member}: {key} {value[0]} {value[1]}' for member, key, value in unexpected[:SAMPLE]))
        if stale:
            problems.append(f'{API_DIFF} declares what is not observed: {stale[:SAMPLE]}')
        if problems:
            raise Failure(CONTRACT, '; '.join(problems))
        return (f'public API of the current image kept by the route; {len(self.known)} declared difference(s)'
                if self.known else 'public API of the current image kept by the route')

    def smoke(self, variant):
        refs = {member: self.loaded(member, variant) for member in self.images}
        iid = self.work / f'smoke-{variant}.iid'
        platform = ARCHES[self.arch]['platform']
        self.run(f'smoke-build-{variant}', [
            'docker', 'build', '--no-cache', '--platform', platform, '--network', 'none', '--iidfile', iid,
            '--build-arg', f'RUNTIME_IMAGE={refs[self.unit]}', '--build-arg', f'DEV_IMAGE={refs[self.unit + "-dev"]}',
            '--build-arg', f'SMOKE_UNIT={self.unit}', self.root / 'tools/smoke' / self.route['smoke']], CONTRACT, 1200)
        image = iid.read_text(encoding='utf-8').strip()
        if not re.fullmatch(r'sha256:[0-9a-f]{64}', image):
            raise Failure(CONTRACT, 'the smoke image ID is not a digest')
        log = self.run(f'smoke-run-{variant}', [
            'docker', 'run', '--rm', '--pull=never', '--platform', platform, '--network', 'none', '--read-only',
            '--user', '10000:10000', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges:true', image],
            CONTRACT, 300)
        return {'images': refs, 'consumer': image,
                'output': log.read_text(encoding='utf-8', errors='replace')[:OUTPUT_LIMIT]}

    def stage_smoke(self):
        if self.route['smoke'] is None:
            self.facts['smoke']['dir'] = None
            raise Failure(CONTRACT, f'no tools/smoke/*/units declares {self.unit}: the consumer smoke of the unit cannot run')
        self.facts['smoke']['dir'] = f'tools/smoke/{self.route["smoke"]}'
        try:
            self.facts['smoke']['route'] = self.smoke('route')
        except Failure as route_failure:
            try:
                self.facts['smoke']['control'] = self.smoke('current')
            except Failure as control:
                raise Failure(INFRA, f'the smoke fails on the current images too ({control.reason}); '
                                     f'route: {route_failure.reason}') from control
            raise Failure(CONTRACT, f'the smoke passes on the current images and fails on the route: '
                                    f'{route_failure.reason}') from route_failure
        return 'consumer smoke built from the route images and run without network, read-only, 10000:10000, no capabilities'

    def execute(self):
        self.out.mkdir(parents=True, exist_ok=True)
        self.work.mkdir(parents=True, exist_ok=True)
        failed = None
        for name in STAGES:
            entry = {'name': name, 'result': 'SKIPPED', 'class': None, 'detail': None, 'seconds': 0}
            self.facts['stages'].append(entry)
            if failed:
                continue
            started = time.monotonic()
            try:
                entry['detail'] = getattr(self, 'stage_' + name)()
                entry['result'] = 'PASS'
            except Failure as exc:
                entry.update(result='FAIL', **{'class': exc.kind, 'detail': exc.reason})
                failed = entry
            except Exception as exc:  # the checker itself broke: not a verdict on the route
                entry.update(result='FAIL', **{'class': INFRA, 'detail': f'the checker failed: {type(exc).__name__}: {exc}'})
                failed = entry
            entry['seconds'] = round(time.monotonic() - started, 1)
        self.facts['result'] = 'FAIL' if failed else 'PASS'
        self.facts['class'] = failed['class'] if failed else None
        self.facts['failed_stage'] = failed['name'] if failed else None
        self.facts['readiness'] = readiness(self.facts, getattr(self, 'known', {}), getattr(self, 'image_env', {}))
        deterministic = {'schema': READINESS_SCHEMA, 'unit': self.unit, 'arch': self.arch,
                         'revision': self.facts['revision'], 'recipe': self.facts.get('recipe'),
                         'inputs_sha256': self.facts.get('inputs_sha256'),
                         'apks': self.facts['apks'], 'readiness': self.facts['readiness']}
        raw = (json.dumps(deterministic, indent=2, sort_keys=True) + '\n').encode('utf-8')
        (self.out / f'route-ci-readiness-{self.unit}-{self.arch}.json').write_bytes(raw)
        self.facts['readiness_sha256'] = hashlib.sha256(raw).hexdigest()
        report = self.out / f'route-ci-{self.unit}-{self.arch}.json'
        report.write_text(json.dumps(self.facts, indent=2, sort_keys=True) + '\n', encoding='utf-8')
        return self.facts


def readiness(facts, known, image_env):
    """What the leg proves, part by part, and the verdict: VALIDATED (every stage passed and no known difference:
    ready for use, subject to the gates of the promotion), DELIVERED_NOT_VALIDATED (every stage passed, and the route
    has a declared difference of API), or FAILED (with the class of the first failure)."""
    results = {stage['name']: stage['result'] for stage in facts['stages']}
    parts = {name: ('PASS' if all(results.get(stage) == 'PASS' for stage in stages) else
                    'FAIL' if any(results.get(stage) == 'FAIL' for stage in stages) else 'NOT_RUN')
             for name, stages in GROUPS}
    if facts['result'] != 'PASS':
        verdict = FAILED
    else:
        verdict = NOT_VALIDATED if known else VALIDATED
    return {**parts, 'known_differences': known, 'image_env': image_env, 'verdict': verdict,
            'class': facts['class']}


ABSENT = 'absent'


def settings_state(image, path):
    """What an image holds at a settings path: ``ABSENT``, ``'unreadable: <why>'`` (a link, another type or a file over
    the limit: the parity cannot be proved from it), or the lines that set something."""
    if path in image['contents']:
        return image['contents'][path]
    if path in image['unreadable']:
        return f'unreadable: {image["unreadable"][path]}'
    return ABSENT if path not in image['paths'] else 'unreadable: not read'


def settings_lines(data):
    """The lines of a settings file that set something: no comment, no blank line."""
    return [line.strip() for line in data.decode('utf-8', errors='replace').splitlines()
            if line.strip() and not line.lstrip().startswith('#')]


def read_image_file(tar, path, limit):
    """The bytes of a regular file of the image (the last layer that has it wins), or None: absent, a link, another
    type or over ``limit``."""
    found = None
    with tarfile.open(tar) as archive:
        manifest = json.load(archive.extractfile('manifest.json'))
        for layer in manifest[0]['Layers']:
            with tarfile.open(fileobj=archive.extractfile(layer), mode='r|*') as inner:
                for member in inner:
                    if member.name.removeprefix('./').strip('/') != path:
                        continue
                    found = inner.extractfile(member).read() if member.isfile() and member.size <= limit else None
    return found


def read_image(tar, settings=()):
    """Config, tag and paths of a single-image docker archive written by apko, read without docker, and the lines of
    the ``settings`` files it holds (``contents``)."""
    with tarfile.open(tar) as archive:
        manifest = json.load(archive.extractfile('manifest.json'))
        if len(manifest) != 1 or len(manifest[0].get('RepoTags') or []) != 1:
            raise Failure(CONTRACT, f'{tar.name}: not one image with one tag')
        config = json.load(archive.extractfile(manifest[0]['Config']))
        paths, contents, unreadable = set(), {}, {}
        for layer in manifest[0]['Layers']:
            with tarfile.open(fileobj=archive.extractfile(layer), mode='r|*') as inner:
                for member in inner:
                    name = member.name.removeprefix('./').strip('/')
                    if name:
                        paths.add(name)
                    if name not in settings:
                        continue
                    if not member.isfile():
                        unreadable[name] = 'not a regular file'
                        contents.pop(name, None)
                    elif member.size > SETTINGS_LIMIT:
                        unreadable[name] = f'{member.size} bytes, over {SETTINGS_LIMIT}'
                        contents.pop(name, None)
                    else:
                        contents[name] = settings_lines(inner.extractfile(member).read())
                        unreadable.pop(name, None)
    return {'tag': manifest[0]['RepoTags'][0], 'config': config.get('config') or {}, 'paths': paths, 'contents': contents,
            'unreadable': unreadable}


def env_map(config):
    return dict(item.split('=', 1) for item in config.get('Env') or [] if '=' in item)


def executable_dirs(config):
    """The directories PATH names in the image, and JAVA_HOME/bin when the image sets JAVA_HOME."""
    env = dict(item.split('=', 1) for item in config.get('Env') or [] if '=' in item)
    dirs = {entry.strip('/') for entry in env.get('PATH', '').split(':') if entry.startswith('/')}
    if env.get('JAVA_HOME', '').startswith('/'):
        dirs.add(env['JAVA_HOME'].strip('/') + '/bin')
    return dirs


# --- the summary --------------------------------------------------------------------------------------------

LEG_ARTIFACT = 'factory-v2-route-ci-leg-'   # the prefix of the artifact of a leg in ci.yml (retention RD-09)
READINESS_FILE = re.compile(r'route-ci-readiness-([a-z0-9][a-z0-9-]*)-(x86_64|aarch64)\.json')
LEG_REPORT = re.compile(r'route-ci-([a-z0-9][a-z0-9-]*)-(x86_64|aarch64)\.json')
VERDICT_ORDER = (FAILED, NOT_VALIDATED, VALIDATED)  # the worst first: a family or unit is as ready as its least ready leg


def readiness_holds(data):
    """The readiness of a PASS report follows from its stages: every part passed, and the verdict is VALIDATED
    exactly when no known difference is declared."""
    found = data.get('readiness')
    if not isinstance(found, dict) or any(found.get(name) != 'PASS' for name, _ in GROUPS):
        return False
    known = found.get('known_differences')
    if not isinstance(known, dict) or not isinstance(data.get('readiness_sha256'), str):
        return False
    return found.get('verdict') == (NOT_VALIDATED if known else VALIDATED)


def readiness_file_holds(raw, data):
    """The readiness file of a PASS leg is there, its SHA-256 is the one the report names, and it says the same
    readiness for the same unit, architecture and commit."""
    if raw is None or hashlib.sha256(raw).hexdigest() != data.get('readiness_sha256'):
        return False
    try:
        document = strict_json(raw.decode('utf-8'), 'readiness')
    except (UnicodeDecodeError, ValueError):
        return False
    return (isinstance(document, dict) and document.get('schema') == READINESS_SCHEMA
            and (document.get('unit'), document.get('arch'), document.get('revision')) == (data.get('unit'), data.get('arch'), data.get('revision'))
            and isinstance(document.get('inputs_sha256'), str) and document['inputs_sha256'] == data.get('inputs_sha256')
            and document.get('readiness') == data.get('readiness'))


def report_fields_hold(data):
    """The fields the summary reads and prints have their shape: a result, a class and a failed stage from their sets,
    and each stage a result from its set and a detail that is text or nothing."""
    return (data.get('result') in ('PASS', 'FAIL') and data.get('class') in (None, INFRA, RECIPE, CONTRACT)
            and data.get('failed_stage') in (None, *STAGES)
            and all(stage.get('result') in ('PASS', 'FAIL', 'SKIPPED') and isinstance(stage.get('detail'), (str, type(None)))
                    for stage in data['stages']))


def stages_of(data):
    stages = data.get('stages')
    return [stage for stage in stages if isinstance(stage, dict)] if isinstance(stages, list) and all(
        isinstance(stage, dict) for stage in stages) else []


def collect_reports(reports, env, problems, *, snapshot=None):
    """The leg reports and readiness files under ``reports``, each bound to the artifact of its own leg of this
    run and attempt: ``(found, ready_files, unreadable)`` by ``(unit, arch)``; what cannot be admitted goes to
    ``problems``. Shared by the summary and by ``route_readiness``."""
    found, ready_files, unreadable = {}, {}, set()

    def artifact_of(key):
        return f'{LEG_ARTIFACT}{key[0]}-{key[1]}-r{env.get("GITHUB_RUN_ID")}-a{env.get("GITHUB_RUN_ATTEMPT")}'
    if snapshot is None:
        entries = ((path.relative_to(reports), path)
                   for path in sorted(reports.rglob('route-ci-*.json'))) if reports.is_dir() else ()
    else:
        entries = ((Path(name), raw) for name, raw in sorted(snapshot.items()) if Path(name).match('route-ci-*.json'))
    for path, content in entries:
        named = READINESS_FILE.fullmatch(path.name) or LEG_REPORT.fullmatch(path.name)
        if not named:
            problems.append(f'{path.name} is not the report of a leg')
            continue
        key = named.groups()
        # Each file is bound to the artifact of its own leg (Codex B, #217/7452528021): the folder that download-artifact
        # makes for it is named after the unit, the architecture, the run and the attempt.
        if path.parent != Path(artifact_of(key)):
            problems.append(f'{path.name} is not in the artifact of its leg ({artifact_of(key)})')
            continue
        raw = content.read_bytes() if snapshot is None else content
        if READINESS_FILE.fullmatch(path.name):  # the readiness file of a leg, never a report (#406, run 47566177794)
            if key in ready_files:
                problems.append(f'two readiness files for {key}')
            ready_files[key] = raw
            continue
        try:
            data = strict_json(raw.decode('utf-8'), path.name)
        except (UnicodeDecodeError, ValueError):
            data = None
        if not isinstance(data, dict):  # [] or a string is JSON, not a report (Codex B, #217/7453073409)
            problems.append(f'{path.name} is not a readable JSON object')
            unreadable.add(key)
            continue
        if key in found:
            problems.append(f'two reports for {key}')
        found[key] = data
    return found, ready_files, unreadable


def judge_leg(leg, found, ready_files, unreadable, env):
    """The row of one planned leg from what ``collect_reports`` admitted (its report is taken out of ``found``).
    Shared by the summary and by ``route_readiness``, so a leg is judged the same way by both."""
    key = (leg['unit'], leg['arch'])
    data = found.pop(key, None)
    row = {'family': leg['family'], 'unit': leg['unit'], 'arch': leg['arch']}
    if data is None:
        row.update(result='FAIL', **{'class': INFRA, 'stage': None, 'detail': (
            'the report of the leg is not a readable JSON object' if key in unreadable
            else 'the leg left no report (cancelled, timed out or the runner was lost)')})
    elif data.get('schema') != SCHEMA or (data.get('revision'), data.get('run_id'), data.get('run_attempt')) != (
            env.get('GITHUB_SHA'), env.get('GITHUB_RUN_ID'), env.get('GITHUB_RUN_ATTEMPT')):
        row.update(result='FAIL', **{'class': INFRA, 'stage': None,
                                     'detail': 'the report is not of this commit, run and attempt'})
    elif (data.get('unit'), data.get('arch'), data.get('family'), data.get('platform')) != (
            leg['unit'], leg['arch'], leg['family'], ARCHES.get(leg['arch'], {}).get('platform')):
        row.update(result='FAIL', **{'class': INFRA, 'stage': None,
                                     'detail': 'the report names another unit, architecture, family or platform than its leg'})
    elif [stage.get('name') for stage in stages_of(data)] != list(STAGES):
        row.update(result='FAIL', **{'class': INFRA, 'stage': None,
                                     'detail': f'the report does not list the stages {list(STAGES)} by name, in order'})
    elif not report_fields_hold(data):
        row.update(result='FAIL', **{'class': INFRA, 'stage': None,
                                     'detail': 'the result, class, failed stage or stage details of the report are malformed'})
    else:
        failed = data.get('failed_stage')
        detail = next((stage.get('detail') for stage in data['stages'] if stage['name'] == failed), None)
        row.update(result=data.get('result'), **{'class': data.get('class'), 'stage': failed, 'detail': detail})
        if data.get('result') == 'PASS' and (data.get('class') or failed or
                                             [stage.get('result') for stage in data['stages']] != ['PASS'] * len(STAGES)):
            row.update(result='FAIL', **{'class': INFRA, 'detail': 'a PASS report whose stages did not all pass'})
        elif data.get('result') == 'PASS' and not readiness_holds(data):
            row.update(result='FAIL', **{'class': INFRA, 'detail': 'the readiness does not follow from the stages'})
        elif data.get('result') == 'PASS' and not readiness_file_holds(ready_files.get(key), data):
            row.update(result='FAIL', **{'class': INFRA, 'detail': 'the readiness file is missing or does not match the report'})
    # the readiness of a PASS row was checked by readiness_holds; a FAIL row keeps only what is well-formed
    readiness = data.get('readiness') if isinstance(data, dict) and isinstance(data.get('readiness'), dict) else {}
    known = readiness.get('known_differences')
    row['readiness'] = readiness.get('verdict') if row['result'] == 'PASS' else FAILED
    row['known_differences'] = len(known) if isinstance(known, dict) else 0
    sha = data.get('readiness_sha256') if isinstance(data, dict) else None
    row['readiness_sha256'] = sha if isinstance(sha, str) and re.fullmatch('[0-9a-f]{64}', sha) else None
    return row


def wolfi_compared(report):
    """What of Wolfi a leg compared the route with, per member: the lock of the current image and the versions of the
    packages the route replaces; None when the report does not say it."""
    images = report.get('images') if isinstance(report, dict) else None
    if not isinstance(images, dict):
        return None
    found = {}
    for member, entry in sorted(images.items()):
        current = entry.get('current') if isinstance(entry, dict) else None
        if not isinstance(current, dict):
            return None
        found[member] = {'lock_sha256': current.get('lock_sha256'), 'versions': current.get('versions')}
    return found


EVIDENCE_WORKFLOW = '.github/workflows/ci.yml'
SUMMARY_ARTIFACT = 'factory-v2-route-ci-summary-'
NO_EVIDENCE = 'NO_EVIDENCE'


def route_readiness(evidence, root, unit, run, *, max_age, now=None, snapshot=None, in_use=False):
    """Whether the D36 job proved ``unit`` ready for the tree at ``root``, read from the artifacts of one run of it
    (``evidence``: the folder where they were downloaded) and its ``run`` as the caller authenticated it from the API
    (``path``, ``event``, ``head_branch``, ``head_sha``, ``id``, ``attempt`` and ``completed_at``, an aware datetime).
    Callers that authenticated the artifacts in memory pass ``snapshot``, a mapping of artifact-relative paths to bytes.
    In that case the verifier reads all evidence from that mapping without opening the artifact directory.

    Returns ``{unit, verdict, validated, evidence, reasons}``. ``verdict`` is VALIDATED, DELIVERED_NOT_VALIDATED,
    FAILED or NO_EVIDENCE, and ``validated`` is True only for VALIDATED: both architectures passed in a push run of
    ci.yml on develop, every report and readiness file is bound to its leg of that run and attempt and agrees with the
    summary of the run, and the inputs of the route (``route_inputs``) have the bytes they had in the run. It reads
    files only and decides no age by itself: ``max_age`` (a timedelta, or None for no limit) is the caller's, and
    ``evidence`` always carries the end of the run and the Wolfi packages the route was compared with.

    ``in_use`` (keyword only, cut 2 of #217/7471787107) reads a route in use instead (``discover_in_use``): the same binding to
    the run, its summary and the inputs, over the legs that ran the other way round, the unit as it is against the Wolfi
    packages its route replaced. Only ``route_certification`` passes it. With the default, a unit in use is no route of the job,
    so its legs are never evidence of a switch; and a report counts only for the direction it was asked for, stated as true or
    false (a report from before the routes in use states none and is an alternative route's)."""
    result = {'unit': unit, 'verdict': NO_EVIDENCE, 'validated': False, 'evidence': {}, 'reasons': []}

    def without(reason):
        result.update(verdict=NO_EVIDENCE, validated=False)
        result['reasons'].append(reason)
        return result
    if not (isinstance(run, dict) and run.get('path') == EVIDENCE_WORKFLOW and run.get('event') == 'push'
            and run.get('head_branch') == 'develop' and isinstance(run.get('head_sha'), str)
            and re.fullmatch('[0-9a-f]{40}', run['head_sha']) and type(run.get('id')) is int and run['id'] > 0
            and type(run.get('attempt')) is int and run['attempt'] > 0):
        return without('the evidence is not a push run of ci.yml on develop')
    completed = run.get('completed_at')
    result['evidence'] = {'run_id': run['id'], 'attempt': run['attempt'], 'revision': run['head_sha'],
                          'completed_at': completed.isoformat() if isinstance(completed, datetime) else None}
    if max_age is not None and not (isinstance(completed, datetime) and completed.tzinfo is not None
                                    and isinstance(now, datetime) and now.tzinfo is not None
                                    and timedelta(0) <= now - completed <= max_age):
        return without(f'the run is not within the age the caller admits ({max_age})')
    if type(in_use) is not bool:
        return without('in_use is True or False')
    try:
        routes = discover_in_use(root) if in_use else discover(root)
    except Failure as exc:
        return without(f'the routes of the tree cannot be read: {exc.reason}')
    if unit not in routes:
        return without(f'{unit} is not a route in use of the D36 job' if in_use else f'{unit} is not a route of the D36 job')
    route = routes[unit]
    if in_use and route['smoke'] is None:
        return without(f'no tools/smoke/*/units declares {unit}: a route in use has no leg until one does (#217/7472482699)')
    env = {'GITHUB_SHA': run['head_sha'], 'GITHUB_RUN_ID': str(run['id']), 'GITHUB_RUN_ATTEMPT': str(run['attempt'])}
    problems = []
    reports = Path(evidence) if snapshot is None else None
    if snapshot is not None:
        try:
            snapshot = dict(snapshot)
        except (TypeError, ValueError):
            return without('the snapshot must contain paths and immutable bytes')
        if not all(isinstance(name, str) and isinstance(raw, bytes) for name, raw in snapshot.items()):
            return without('the snapshot must contain paths and immutable bytes')
    found, ready_files, unreadable = collect_reports(reports, env, problems, snapshot=snapshot)
    own = [name for arch in ARCHES for name in (f'route-ci-{unit}-{arch}.json', f'route-ci-readiness-{unit}-{arch}.json')]
    mine = [problem for problem in problems if any(name in problem for name in own)
            or any(repr((unit, arch)) in problem for arch in ARCHES)]
    if mine:
        return without('; '.join(mine))
    reports_of = {arch: found.get((unit, arch)) for arch in ARCHES}  # judge_leg takes them out of found
    for arch, report in reports_of.items():
        # the direction of the comparison is the one asked for: a reverse leg is never evidence of a switch, nor the other way.
        # A report from before the routes in use has no in_use and is an alternative route's; any other value than true or
        # false states no direction, so it is evidence of neither (#217/7490539779)
        if not isinstance(report, dict):
            continue
        direction = report.get('in_use', False)
        if type(direction) is not bool:
            return without(f'{arch}: the leg states no direction (in_use {direction!r} is not true or false)')
        if direction is not in_use:
            return without(f'{arch}: the leg compared the other way round (in_use {direction!r})')
    rows = {arch: judge_leg({'unit': unit, 'family': route['family'], 'arch': arch}, found, ready_files, unreadable, env)
            for arch in ARCHES}
    try:
        name = f'{SUMMARY_ARTIFACT}r{run["id"]}-a{run["attempt"]}/summary.json'
        raw = (reports / name).read_bytes() if snapshot is None else snapshot[name]
        summary = strict_json(raw.decode('utf-8'), 'summary')
    except (KeyError, OSError, UnicodeDecodeError, ValueError):
        return without('the summary of the run is not there or not readable')
    listed = {row.get('arch'): row for row in summary.get('legs', []) if isinstance(row, dict) and row.get('unit') == unit} \
        if isinstance(summary, dict) and isinstance(summary.get('legs'), list) else {}
    if not (isinstance(summary, dict) and summary.get('schema') == SUMMARY_SCHEMA
            and (summary.get('revision'), summary.get('run_id'), summary.get('run_attempt'))
            == (env['GITHUB_SHA'], env['GITHUB_RUN_ID'], env['GITHUB_RUN_ATTEMPT'])
            and set(listed) == set(ARCHES)
            and all({key: listed[arch].get(key) for key in ('result', 'readiness', 'readiness_sha256')}
                    == {key: rows[arch][key] for key in ('result', 'readiness', 'readiness_sha256')} for arch in ARCHES)):
        return without('the summary of the run does not say what the legs of the unit say')
    digest = inputs_digest(root, route)
    for arch, row in rows.items():
        raw = ready_files.get((unit, arch))
        try:
            document = strict_json(raw.decode('utf-8'), 'readiness') if raw is not None else None
        except (UnicodeDecodeError, ValueError):
            document = None
        if not (isinstance(document, dict) and row['readiness_sha256'] == hashlib.sha256(raw).hexdigest()):
            return without(f'{arch}: no readiness file bound to the report of the leg')
        if document.get('inputs_sha256') != digest:
            return without(f'{arch}: the inputs of the route changed since the run')
    failed = [(arch, row) for arch, row in rows.items() if row['result'] != 'PASS']
    for arch, row in failed:
        if row['stage'] is None:  # no report of the leg, or one that does not hold: nothing was proved either way
            return without(f'{arch}: {row["detail"]}')
    result['evidence']['legs'] = {arch: {'readiness_sha256': row['readiness_sha256'], 'result': row['result'],
                                         'class': row['class'], 'stage': row['stage']} for arch, row in rows.items()}
    result['evidence']['inputs_sha256'] = digest
    result['evidence']['wolfi'] = {arch: wolfi_compared(reports_of[arch]) for arch in ARCHES}
    if failed:
        result['verdict'] = FAILED
        result['reasons'] += [f'{arch}: {row["class"]} at {row["stage"]}: {row["detail"]}' for arch, row in failed]
        return result
    result['verdict'] = min((row['readiness'] for row in rows.values()), key=VERDICT_ORDER.index)
    result['validated'] = result['verdict'] == VALIDATED
    if not result['validated']:
        result['reasons'].append('a declared difference of API: delivered, not validated')
    return result


def summarize(legs, plan_error, needs, reports, env):
    """Judges the legs of this run against the plan the summary recomputed from the same commit and event (``legs``,
    or ``plan_error`` when it failed). Returns (summary, markdown); summary['result'] is PASS only when the plan
    holds and every planned leg left a passing report of this commit, run and attempt."""
    problems, rows = [], []
    build_job = needs.get('route-build') or {}
    if plan_error is not None:
        problems.append(f'the plan fails: {plan_error}')
        legs = []
    if not legs:
        if plan_error is None and build_job.get('result') != 'skipped':
            problems.append(f'no leg was planned, but the build job is {build_job.get("result")}')
    elif build_job.get('result') != 'success':
        # failure with passing reports is a contradiction (a step after the leg failed); cancelled or skipped is legs not run
        problems.append(f'the build job is {build_job.get("result")}, not success')
    found, ready_files, unreadable = collect_reports(reports, env, problems)
    for leg in legs:
        rows.append(judge_leg(leg, found, ready_files, unreadable, env))
    for key in found:
        problems.append(f'a report for {key}, which the plan did not ask for')
    for key in ready_files.keys() - {(leg['unit'], leg['arch']) for leg in legs}:
        problems.append(f'a readiness file for {key}, which the plan did not ask for')
    result = 'PASS' if not problems and all(row['result'] == 'PASS' for row in rows) else 'FAIL'
    families = {}
    for row in rows:
        families.setdefault(row['family'], []).append(row)
    readiness_of = {family: min((row['readiness'] for row in members), key=VERDICT_ORDER.index)
                    for family, members in sorted(families.items())}
    units = {}
    for row in rows:
        units.setdefault(row['unit'], []).append(row['readiness'])
    readiness_of_units = {unit: min(verdicts, key=VERDICT_ORDER.index) for unit, verdicts in sorted(units.items())}
    lines = ['## Alternative routes (D36, #217)', '',
             f'Result: **{result}**; {len(rows)} leg(s) planned.', '']
    if rows:
        lines += [f'Readiness by unit: ' + ', '.join(f'`{unit}` {verdict}' for unit, verdict in readiness_of_units.items()), '']
    if problems:
        lines += [f'- {problem}' for problem in problems] + ['']
    if rows:
        lines += ['| Family | Unit | Architecture | Result | Readiness | Known differences | Class | Stage | Detail |',
                  '| --- | --- | --- | --- | --- | --- | --- | --- | --- |']
        for family in sorted(families):
            for row in families[family]:
                detail = (row['detail'] or '').replace('|', '/').replace('\n', ' ')[:300]
                lines.append(f'| {family} | {row["unit"]} | {row["arch"]} | {row["result"]} | {row["readiness"]} | '
                             f'{row["known_differences"]} | {row["class"] or ""} | {row["stage"] or ""} | {detail} |')
    else:
        lines.append('No route was affected by this change.')
    summary = {'schema': SUMMARY_SCHEMA, 'result': result, 'problems': problems, 'legs': rows,
               'families': {family: ('PASS' if all(r['result'] == 'PASS' for r in rows) else 'FAIL')
                            for family, rows in sorted(families.items())},
               'readiness': {'families': readiness_of, 'units': readiness_of_units},
               'revision': env.get('GITHUB_SHA'), 'run_id': env.get('GITHUB_RUN_ID'),
               'run_attempt': env.get('GITHUB_RUN_ATTEMPT')}
    return summary, '\n'.join(lines) + '\n'


# --- the command line ---------------------------------------------------------------------------------------

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split('\n\n', 1)[0])
    sub = parser.add_subparsers(dest='operation', required=True)
    p = sub.add_parser('plan')
    p.add_argument('--root', type=Path, required=True)
    p.add_argument('--event', required=True)
    p.add_argument('--changed', type=Path, required=True, help='one changed path per line')
    p.add_argument('--output', type=Path, required=True, help='GITHUB_OUTPUT')
    leg = sub.add_parser('leg')
    leg.add_argument('--root', type=Path, required=True)
    leg.add_argument('--unit', required=True)
    leg.add_argument('--arch', required=True, choices=sorted(ARCHES))
    leg.add_argument('--apko', type=Path, required=True)
    leg.add_argument('--work', type=Path, required=True)
    leg.add_argument('--report', type=Path, required=True)
    s = sub.add_parser('summary')
    s.add_argument('--root', type=Path, required=True)
    s.add_argument('--event', required=True)
    s.add_argument('--changed', type=Path, required=True, help='one changed path per line')
    s.add_argument('--needs-env', required=True)
    s.add_argument('--reports', type=Path, required=True)
    s.add_argument('--out', type=Path, required=True)
    s.add_argument('--step-summary', type=Path)
    args = parser.parse_args(argv)
    changed = None
    if args.operation in ('plan', 'summary'):
        changed = [line.strip() for line in args.changed.read_text(encoding='utf-8').splitlines() if line.strip()]
    if args.operation == 'plan':
        try:
            matrix = plan(args.root.resolve(), args.event, changed)
        except Failure as exc:
            print(f'::error::route plan: {exc.kind}: {exc.reason}')
            return 1
        legs = matrix['include']
        with open(args.output, 'a', encoding='utf-8') as stream:
            stream.write(f'matrix={json.dumps(matrix, separators=(",", ":"))}\n')
            stream.write(f'any={"true" if legs else "false"}\n')
        print(f'{len(legs)} leg(s): ' + (', '.join(f'{leg["unit"]}/{leg["arch"]}' for leg in legs) or 'none'))
        return 0
    if args.operation == 'leg':
        for name in ('MELANGE_IMAGE', 'APKO_IMAGE'):
            if not re.fullmatch(r'cgr\.dev/chainguard/[a-z]+@sha256:[0-9a-f]{64}', os.environ.get(name, '')):
                print(f'::error::{name} is not an image pinned by digest')
                return 1
        facts = Leg(args.root.resolve(), args.unit, args.arch, args.apko.resolve(), args.work.resolve(),
                    args.report.resolve(), os.environ['MELANGE_IMAGE'], os.environ['APKO_IMAGE']).execute()
        for stage in facts['stages']:
            print(f'{stage["name"]:<11} {stage["result"]:<7} {stage["class"] or "":<8} {stage["seconds"]:>7} s  '
                  f'{stage["detail"] or ""}'[:2000])
        print(f'RESULT {facts["result"]}' + (f' {facts["class"]} at {facts["failed_stage"]}' if facts['class'] else ''))
        return 0 if facts['result'] == 'PASS' else 1
    try:
        needs = strict_json(os.environ[args.needs_env], 'needs')
    except (KeyError, ValueError) as exc:
        print(f'::error::the needs of the summary are not readable: {exc}')
        return 1
    try:
        legs, plan_error = plan(args.root.resolve(), args.event, changed)['include'], None
    except Failure as exc:
        legs, plan_error = [], f'{exc.kind}: {exc.reason}'
    summary, markdown = summarize(legs, plan_error, needs, args.reports, os.environ)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(summary, indent=2, sort_keys=True) + '\n', encoding='utf-8')
    print(markdown)
    if args.step_summary:
        with open(args.step_summary, 'a', encoding='utf-8') as stream:
            stream.write(markdown)
    return 0 if summary['result'] == 'PASS' else 1


if __name__ == '__main__':
    sys.exit(main())
