#!/usr/bin/env python3
"""D36 (#217): the CI job that builds and checks the alternative routes, even when no image uses them.

A route is a melange recipe ``pipeline/melange/image-base-<family>-<n>[-<n>].yaml`` of a known family (go, java,
nodejs, python) with its vendor anchors in ``pipeline/release/<unit>/check-recipe-pins.sh``. The unit is the family
followed by the numbers of the name joined by dashes: the recipe of Go 1.26 is unit go1-26, of Java 21 java21, of
Node.js 24 nodejs24 and of Python 3.13 python3-13. The units that ``pipeline/route-origins.json`` already declares
on a route are left out, because the real cycles build them. A new route of a known family enters without a change
here.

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
                     package in place of the Wolfi one, the parity of config and executables with the current
                     image, or the consumer smoke.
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
import hashlib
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

SCHEMA = 'route-ci-leg-v1'
SUMMARY_SCHEMA = 'route-ci-summary-v1'
FAMILIES = ('go', 'java', 'nodejs', 'python')
RECIPE_NAME = re.compile(r'^image-base-(go|java|nodejs|python)-([0-9]+(?:-[0-9]+)*)\.yaml$')
ARCHES = {'x86_64': {'runner': 'ubuntu-24.04', 'platform': 'linux/amd64'},
          'aarch64': {'runner': 'ubuntu-24.04-arm', 'platform': 'linux/arm64'}}
INFRA, RECIPE, CONTRACT = 'INFRA', 'RECIPE', 'CONTRACT'
STAGES = ('route', 'pins', 'sources', 'provenance', 'packages', 'images', 'parity', 'smoke')
# A change to one of these touches every route: the job, its script and the CA package every image holds. The apko
# includes of a unit's frameworks touch the units that include them (``framework_files``).
SHARED = ('.github/workflows/ci.yml', 'pipeline/scripts/route_ci_build.py',
          'pipeline/melange/image-base-ca-certificates.yaml', 'pipeline/melange/certificates/',
          'pipeline/melange/keys/', 'pipeline/route-origins.json')
WOLFI_INDEX = 'https://packages.wolfi.dev/os/{arch}/APKINDEX.tar.gz'
SIGSTORE_TUF = 'https://tuf-repo-cdn.sigstore.dev/timestamp.json'
# A failed melange or apko whose log carries one of these failed on the network, not on the recipe or the route.
NETWORK_SIGNS = ('i/o timeout', 'connection reset by peer', 'tls handshake timeout', 'no such host',
                 'context deadline exceeded', '502 bad gateway', '503 service unavailable', '504 gateway timeout',
                 'connection refused', 'temporary failure in name resolution', 'network is unreachable')
DOWNLOAD_LIMIT = 1024 * 1024 * 1024
DOWNLOAD_TRIES = (0, 5, 15)
USER_AGENT = 'factory-v2-route-ci'
CONFIG_KEYS = ('Env', 'Entrypoint', 'Cmd', 'WorkingDir', 'User')
# The settings file a toolchain reads by itself, whose lines the route must keep: the variables of the image do not
# show them (Go reads GOTOOLCHAIN, GOAMD64 and GOARM64 from go.env when the environment does not set them).
SETTINGS_FILES = {'go': ('usr/lib/go/go.env',)}
SETTINGS_LIMIT = 64 * 1024
OUTPUT_LIMIT = 4096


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


def units_on_a_route(root):
    data = strict_json((root / 'pipeline/route-origins.json').read_text(encoding='utf-8'), 'route-origins.json')
    units = data.get('units') if isinstance(data, dict) else None
    if not isinstance(units, dict):
        raise Failure(CONTRACT, 'route-origins.json has no units map')
    return set(units)


def smoke_dir(root, unit):
    found = []
    for units in sorted((root / 'tools/smoke').glob('*/units')):
        names = [line.strip() for line in units.read_text(encoding='utf-8').splitlines()
                 if line.strip() and not line.lstrip().startswith('#')]
        if unit in names:
            found.append(units.parent.name)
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


def affected(routes, changed):
    """The units a set of changed paths touches; every unit when a shared file changed."""
    if any(path == shared or (shared.endswith('/') and path.startswith(shared)) for path in changed for shared in SHARED):
        return set(routes)
    found = set()
    for unit, route in routes.items():
        own = (f'pipeline/melange/{route["recipe"]}', *route['frameworks'])
        prefixes = (f'{route["anchors"]}/', f'tools/smoke/{route["smoke"]}/')
        if any(path in own or path.startswith(prefixes) for path in changed):
            found.add(unit)
    return found


def plan(root, event, changed):
    routes = discover(root)
    if event == 'push':
        units = set(routes)
    elif event == 'pull_request':
        units = affected(routes, changed)
    else:
        raise Failure(CONTRACT, f'the route job runs on push and pull_request, not {event}')
    include = [{'unit': unit, 'family': routes[unit]['family'], 'arch': arch, 'runner': spec['runner']}
               for unit in sorted(units) for arch, spec in ARCHES.items()]
    return {'include': include}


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
        self.facts = {'schema': SCHEMA, 'unit': unit, 'arch': arch, 'platform': ARCHES[arch]['platform'],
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
        4xx (the vendor no longer serves the file the recipe pins) and a wrong hash are CONTRACT."""
        if target.is_file() and sha256_file(target) == expected:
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
            if digest.hexdigest() != expected:
                partial.unlink(missing_ok=True)
                raise Failure(CONTRACT, f'{url}: sha256 {digest.hexdigest()}, the recipe pins {expected}')
            partial.replace(target)
            return size
        raise Failure(INFRA, f'{url}: not downloaded after {len(DOWNLOAD_TRIES)} tries ({last})')

    # the stages ------------------------------------------------------------------------------------------

    def stage_route(self):
        routes = discover(self.root)
        if self.unit not in routes:
            raise Failure(CONTRACT, f'{self.unit} is not a route of the repository')
        self.route = routes[self.unit]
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
        self.facts['smoke_dir'] = f'tools/smoke/{self.route["smoke"]}'
        self.facts['swaps'] = self.route['swaps']
        return f'{self.route["recipe"]}, release {self.facts["release"]}, smoke {self.facts["smoke_dir"]}'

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
        """The framework of ``member`` with each Wolfi package of the family replaced by the route package.
        Returns (text, replaced) where replaced lists the Wolfi packages that left."""
        text = (self.root / 'pipeline/frameworks' / f'{member}.yaml').read_text(encoding='utf-8')
        replaced = []
        for wolfi, route in self.route['swaps'].items():
            text, count = re.subn(rf'^(\s+- ){re.escape(wolfi)}(\s*)$', rf'\g<1>{route}\g<2>', text, flags=re.MULTILINE)
            replaced += [wolfi] * count
        return text, replaced

    def image(self, member, variant, config):
        tag = f'localhost/route-ci/{member}:{variant}'
        base = self.work / 'images' / f'{member}.{variant}'
        (base / 'sbom').mkdir(parents=True, exist_ok=True)
        lock, out = base / 'apko.lock.json', base / 'image.tar'
        common = ['--arch', self.arch, '--repository-append', 'melange/packages',
                  '--keyring-append', 'melange/melange.rsa.pub']
        pipeline = self.root / 'pipeline'
        self.run(f'apko-lock-{member}-{variant}', [self.apko, 'lock'] + common + ['--output', lock, config],
                 CONTRACT, 900, cwd=pipeline, network_signs=True)
        self.run(f'apko-build-{member}-{variant}', [self.apko, 'build'] + common + [
            '--sbom-path', base / 'sbom', '--lockfile', lock, config, tag, out], CONTRACT, 900, cwd=pipeline,
            network_signs=True)
        packages = {entry['name']: entry['version'] for entry in
                    strict_json(lock.read_text(encoding='utf-8'), 'apko lock')['contents']['packages']}
        return {'tar': out, 'lock_sha256': sha256_file(lock), 'packages': packages, 'tag': tag}

    def stage_images(self):
        self.probe(WOLFI_INDEX.format(arch=self.arch))
        configs = self.work / 'configs'
        configs.mkdir(parents=True, exist_ok=True)
        self.images, swapped = {}, 0
        for member in (self.unit, self.unit + '-dev'):
            text, replaced = self.route_config(member)
            current = self.image(member, 'current', self.root / 'pipeline/frameworks' / f'{member}.yaml')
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
                'current': {'lock_sha256': current['lock_sha256'], 'image_sha256': sha256_file(current['tar'])},
                'route': {'lock_sha256': entry['route']['lock_sha256'], 'image_sha256': sha256_file(entry['route']['tar'])}}
        if not swapped:
            raise Failure(CONTRACT, f'no image of {self.unit} holds a package the route replaces')
        return f'{swapped} member(s) with the route package in place of the Wolfi one'

    def stage_parity(self):
        release = f'{self.recipe["version"]}-r{self.recipe["epoch"]}'
        problems = []
        for member, entry in self.images.items():
            settings = SETTINGS_FILES.get(self.route['family'], ())
            current = read_image(entry['current']['tar'], settings)
            route = read_image(entry['route']['tar'], settings)
            facts = {'config': {key: current['config'].get(key) for key in CONFIG_KEYS}}
            for key in CONFIG_KEYS:
                if current['config'].get(key) != route['config'].get(key):
                    problems.append(f'{member}: {key} differs: {current["config"].get(key)} / {route["config"].get(key)}')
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

    def smoke(self, variant):
        refs = {}
        for member, entry in self.images.items():
            tar = entry[variant]['tar']
            self.run(f'docker-load-{member}-{variant}', ['docker', 'load', '-i', tar], INFRA, 600)
            refs[member] = read_image(tar)['tag']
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
        report = self.out / f'route-ci-{self.unit}-{self.arch}.json'
        report.write_text(json.dumps(self.facts, indent=2, sort_keys=True) + '\n', encoding='utf-8')
        return self.facts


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


def executable_dirs(config):
    """The directories PATH names in the image, and JAVA_HOME/bin when the image sets JAVA_HOME."""
    env = dict(item.split('=', 1) for item in config.get('Env') or [] if '=' in item)
    dirs = {entry.strip('/') for entry in env.get('PATH', '').split(':') if entry.startswith('/')}
    if env.get('JAVA_HOME', '').startswith('/'):
        dirs.add(env['JAVA_HOME'].strip('/') + '/bin')
    return dirs


# --- the summary --------------------------------------------------------------------------------------------

def stages_of(data):
    stages = data.get('stages')
    return [stage for stage in stages if isinstance(stage, dict)] if isinstance(stages, list) and all(
        isinstance(stage, dict) for stage in stages) else []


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
    found = {}
    for path in sorted(reports.rglob('route-ci-*.json')) if reports.is_dir() else []:
        try:
            data = strict_json(path.read_text(encoding='utf-8'), path.name)
        except ValueError:
            problems.append(f'{path.name} is not readable JSON')
            continue
        key = (data.get('unit'), data.get('arch'))
        if key in found:
            problems.append(f'two reports for {key}')
        found[key] = data
    for leg in legs:
        key = (leg['unit'], leg['arch'])
        data = found.pop(key, None)
        row = {'family': leg['family'], 'unit': leg['unit'], 'arch': leg['arch']}
        if data is None:
            row.update(result='FAIL', **{'class': INFRA, 'stage': None,
                                         'detail': 'the leg left no report (cancelled, timed out or the runner was lost)'})
        elif data.get('schema') != SCHEMA or (data.get('revision'), data.get('run_id'), data.get('run_attempt')) != (
                env.get('GITHUB_SHA'), env.get('GITHUB_RUN_ID'), env.get('GITHUB_RUN_ATTEMPT')):
            row.update(result='FAIL', **{'class': INFRA, 'stage': None,
                                         'detail': 'the report is not of this commit, run and attempt'})
        elif [stage.get('name') for stage in stages_of(data)] != list(STAGES):
            row.update(result='FAIL', **{'class': INFRA, 'stage': None,
                                         'detail': f'the report does not list the stages {list(STAGES)} by name, in order'})
        else:
            failed = data.get('failed_stage')
            detail = next((stage['detail'] for stage in data['stages'] if stage['name'] == failed), None)
            row.update(result=data.get('result'), **{'class': data.get('class'), 'stage': failed, 'detail': detail})
            if data.get('result') == 'PASS' and (data.get('class') or failed or
                                                 [stage.get('result') for stage in data['stages']] != ['PASS'] * len(STAGES)):
                row.update(result='FAIL', **{'class': INFRA, 'detail': 'a PASS report whose stages did not all pass'})
        rows.append(row)
    for key in found:
        problems.append(f'a report for {key}, which the plan did not ask for')
    result = 'PASS' if not problems and all(row['result'] == 'PASS' for row in rows) else 'FAIL'
    families = {}
    for row in rows:
        families.setdefault(row['family'], []).append(row)
    lines = ['## Alternative routes (D36, #217)', '',
             f'Result: **{result}**; {len(rows)} leg(s) planned.', '']
    if problems:
        lines += [f'- {problem}' for problem in problems] + ['']
    if rows:
        lines += ['| Family | Unit | Architecture | Result | Class | Stage | Detail |', '| --- | --- | --- | --- | --- | --- | --- |']
        for family in sorted(families):
            for row in families[family]:
                detail = (row['detail'] or '').replace('|', '/').replace('\n', ' ')[:300]
                lines.append(f'| {family} | {row["unit"]} | {row["arch"]} | {row["result"]} | {row["class"] or ""} | '
                             f'{row["stage"] or ""} | {detail} |')
    else:
        lines.append('No route was affected by this change.')
    summary = {'schema': SUMMARY_SCHEMA, 'result': result, 'problems': problems, 'legs': rows,
               'families': {family: ('PASS' if all(r['result'] == 'PASS' for r in rows) else 'FAIL')
                            for family, rows in sorted(families.items())},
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
