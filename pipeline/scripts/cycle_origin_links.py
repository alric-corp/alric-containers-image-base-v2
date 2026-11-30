#!/usr/bin/env python3
"""The local links of an approved route origin, derived from the checkout (#239, D59 section 7, D60 section 3).

The evidence of a route (``pipeline/route-origins-evidence.json``) approves what does not change with a version: the decisions of the
Owner, the deliveries, the real release, and the identity of the origin (the vendor, its official host, the signers approved, the
trust anchors with their hash). What a version moves (the recipe, the vendor pins, the signed manifest, ``upstream.json``) is **not**
written in it and has no hash in a test: it is read from the checkout and checked for **consistency** here, so a coherent change of
pin (the mechanical update of the #218: the recipe and the files of the new version) passes, and an incoherent or adulterated one is
``Unlinked`` and the unit is a HOLD.

* ``node-signed-manifest`` (nodejs22): the recipe pins one version; ``<release_dir>/v<version>/PINS`` names the same version and a signer
  that is an approved one and is in the pinned keys; the two tarball hashes of the recipe are the ``tarball`` lines of ``PINS`` and the
  lines of the signed ``SHASUMS256.txt``; the hashes of ``bin/node`` the recipe checks are the ``binary`` lines of ``PINS``; the
  signature file of the manifest is there. The OpenPGP signature itself is not verified (that is the build gate, and ``verify-release.sh``).
* ``dotnet-official-hashes`` (dotnet10): each recipe pins one version whose two fetches (x86_64 and aarch64) are the URL (on an official
  host) and the SHA-512 of the same package in ``upstream.json``, whose version is the recipe's, whose anchors are on official hosts, and
  the apko framework of the package pins that version.

``Unlinked`` carries a reason; the caller turns it into the HOLD of the unit.
"""
import json
import re

STABLE = re.compile(r'(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)')
SHA256 = re.compile(r'[0-9a-f]{64}')
SHA512 = re.compile(r'[0-9a-f]{128}')
FINGERPRINT = re.compile(r'[A-F0-9]{40}')
NAME_LINE = re.compile(r'(?m)^  name: ([A-Za-z0-9][A-Za-z0-9._+-]*)$')
VERSION_LINE = re.compile(r'(?m)^  version: "([0-9][0-9A-Za-z._+-]*)"$')
FETCH = re.compile(r'(?m)^      uri: (\S+)\n      expected-(sha256|sha512): ([0-9a-f]+)$')
BINARY = re.compile(r'(?m)^        (x86_64|aarch64)\) expected=([0-9a-f]{64}) ;;$')
ARCH_OF = {'linux-x64': 'x86_64', 'linux-arm64': 'aarch64'}
KINDS = ('node-signed-manifest', 'dotnet-official-hashes')
SIGNATURE_LIMIT = 65536
MAJOR_OF_NAME = re.compile(r'-([1-9][0-9]*)(?:-|$)')


class Unlinked(Exception):
    """The files of the checkout are not a coherent pin of the approved origin."""


def _text(read, path, what):
    data = read(path)
    if data is None:
        raise Unlinked(f'{what} {path} is absent')
    try:
        return data.decode('utf-8')
    except UnicodeDecodeError as error:
        raise Unlinked(f'{what} {path} is not UTF-8') from error


def _strict_json(text):
    """JSON with no repeated key in any object (the last one must not win silently) and no NaN or Infinity."""
    def pairs(items):
        keys = [key for key, _ in items]
        if len(set(keys)) != len(keys):
            raise ValueError('a key is repeated')
        return dict(items)

    def constant(name):
        raise ValueError(f'{name} is not JSON')
    return json.loads(text, object_pairs_hook=pairs, parse_constant=constant)


def major_of(package):
    """The major version a package of a route is of, from its name (``image-base-nodejs-22``: 22; ``factory-dotnet-10-sdk``: 10)."""
    found = MAJOR_OF_NAME.findall(package)
    return found[0] if len(found) == 1 else None


def _recipe(read, path, package):
    """``(version, {arch: (uri, algorithm, sum)}, {arch: binary hash})`` of a melange recipe that pins exactly ``package``."""
    text = _text(read, path, 'the recipe')
    names, versions = NAME_LINE.findall(text), VERSION_LINE.findall(text)
    if names != [package] or len(versions) != 1 or STABLE.fullmatch(versions[0]) is None:
        raise Unlinked(f'the recipe {path} does not pin exactly {package} at one stable version')
    major = major_of(package)
    if major is None or versions[0].split('.')[0] != major:
        raise Unlinked(f'the recipe {path} pins {versions[0]}, which is not of the major {major} the name of {package} says')
    fetches = {}
    for uri, algorithm, value in FETCH.findall(text):
        arch = next((arch for key, arch in ARCH_OF.items() if f'-{key}.tar.' in uri), None)
        if arch is None or arch in fetches:
            raise Unlinked(f'the recipe {path} has a fetch that is not one per architecture')
        fetches[arch] = (uri, algorithm, value)
    if set(fetches) != {'x86_64', 'aarch64'}:
        raise Unlinked(f'the recipe {path} does not fetch both architectures')
    found = BINARY.findall(text)
    binaries = dict(found)
    if len(binaries) != len(found):
        raise Unlinked(f'the recipe {path} checks the binary of an architecture more than once')
    return versions[0], fetches, binaries


def _node(read, origin):
    package, version_dir = origin['package'], origin['release_dir']
    version, fetches, binaries = _recipe(read, origin['recipe'], package)
    expected = {'x86_64': 'linux-x64', 'aarch64': 'linux-arm64'}
    for arch, (uri, algorithm, value) in fetches.items():
        if uri != f"https://{origin['host']}/dist/v${{{{package.version}}}}/node-v${{{{package.version}}}}-{expected[arch]}.tar.xz" \
                or algorithm != 'sha256' or SHA256.fullmatch(value) is None:
            raise Unlinked(f'the recipe fetch of {arch} is not the official tarball of {origin["host"]} with a sha256')
    if set(binaries) != {'x86_64', 'aarch64'}:
        raise Unlinked('the recipe does not check the binary of both architectures')
    folder = f'{version_dir}/v{version}'
    pins = {}
    for number, line in enumerate(_text(read, f'{folder}/PINS', 'the pins').splitlines(), 1):
        if not line.strip() or line.startswith('#'):
            continue
        fields = line.split()
        if fields[0] in ('version', 'signer') and len(fields) == 2 and fields[0] not in pins:
            pins[fields[0]] = fields[1]
        elif fields[0] in ('tarball', 'binary') and len(fields) == 3 and (fields[0], fields[1]) not in pins:
            pins[(fields[0], fields[1])] = fields[2]
        else:
            raise Unlinked(f'{folder}/PINS line {number} is repeated or not of the form')
    if pins.get('version') != version:
        raise Unlinked(f'{folder}/PINS is not of the version {version} the recipe pins')
    keyed = set()
    for line in _text(read, f"{origin['keys_dir']}/PINNED", 'the pinned keys').splitlines():
        fields = line.split()
        if fields and not line.startswith('#'):
            keyed.add(fields[0])
    if keyed != set(origin['signers']):
        raise Unlinked('the approved signers are not exactly the keys pinned in the repository')
    signer = pins.get('signer')
    if signer is None or FINGERPRINT.fullmatch(signer) is None or signer not in keyed:
        raise Unlinked(f'{folder}/PINS names a signer that is not an approved one')
    signed = {}
    for line in _text(read, f'{folder}/SHASUMS256.txt', 'the signed manifest').splitlines():
        fields = line.split()
        if len(fields) == 2 and SHA256.fullmatch(fields[0]):
            if fields[1] in signed:
                raise Unlinked(f'{folder}/SHASUMS256.txt lists {fields[1]} more than once')
            signed[fields[1]] = fields[0]
    for arch, kind in expected.items():
        name = f'node-v{version}-{kind}.tar.xz'
        recipe_sum = fetches[arch][2]
        if pins.get(('tarball', name)) != recipe_sum or signed.get(name) != recipe_sum:
            raise Unlinked(f'the tarball hash of {name} is not the same in the recipe, the pins and the signed manifest')
        if pins.get(('binary', arch)) != binaries[arch]:
            raise Unlinked(f'the binary hash of {arch} is not the same in the recipe and the pins')
    signature = read(f'{folder}/SHASUMS256.txt.sig')
    if not signature or len(signature) > SIGNATURE_LIMIT:
        raise Unlinked(f'the signature file of the manifest {folder}/SHASUMS256.txt.sig is absent, empty or too large')
    return {'versions': {package: version}, 'signer': signer, 'folder': folder}


def _dotnet(read, origin):
    hosts = tuple(origin['hosts'])
    try:
        upstream = _strict_json(_text(read, origin['upstream'], 'the upstream pins'))
    except ValueError as error:
        raise Unlinked('upstream.json is not JSON, or repeats a key') from error
    if not isinstance(upstream, dict) or upstream.get('vendor') != origin['vendor'] or not isinstance(upstream.get('packages'), list) \
            or not isinstance(upstream.get('anchors'), list) or not upstream['anchors']:
        raise Unlinked('upstream.json is not the pins of the approved vendor')
    for anchor in upstream['anchors']:
        url = anchor.get('url') if isinstance(anchor, dict) else None
        found = re.fullmatch(r'https://([a-z0-9.-]+)/\S+', url) if isinstance(url, str) else None
        if found is None or found.group(1) not in hosts:
            raise Unlinked('an anchor of upstream.json is not on an official host')
    by_name = {item.get('package'): item for item in upstream['packages'] if isinstance(item, dict)}
    if len(by_name) != len(upstream['packages']):
        raise Unlinked('upstream.json pins a package more than once, or an entry that is not one')
    versions = {}
    for package, path in sorted(origin['recipes'].items()):
        version, fetches, _ = _recipe(read, path, package)
        pinned = by_name.get(package)
        if pinned is None or pinned.get('version') != version or not isinstance(pinned.get('files'), list):
            raise Unlinked(f'upstream.json does not pin {package} at the version {version} of its recipe')
        files = {item.get('arch'): item for item in pinned['files'] if isinstance(item, dict)}
        if len(files) != len(pinned['files']):
            raise Unlinked(f'upstream.json lists a file of {package} for an architecture more than once, or an entry that is not one')
        for arch, (uri, algorithm, value) in fetches.items():
            expanded = uri.replace('${{package.version}}', version)
            host = re.fullmatch(r'https://([a-z0-9.-]+)/\S+', expanded)
            item = files.get(arch)
            if algorithm != 'sha512' or SHA512.fullmatch(value) is None or host is None or host.group(1) not in hosts \
                    or item is None or item.get('url') != expanded or item.get('sha512') != value:
                raise Unlinked(f'the fetch of {package} for {arch} is not the URL and the SHA-512 of upstream.json on an official host')
        framework = _text(read, origin['frameworks'][package], 'the framework')
        lines = [line for line in framework.splitlines() if re.match(rf'\s*- {re.escape(package)}=', line)]
        if lines != [f'    - {package}={version}-r0']:
            raise Unlinked(f'the apko framework of {package} does not pin it exactly once, at the version {version} of its recipe')
        versions[package] = version
    if set(by_name) != set(origin['recipes']):
        raise Unlinked('upstream.json pins a package the unit does not have, or lacks one it has')
    return {'versions': versions}


def derive(read, origin):
    """The versions and facts the checkout pins for the origin; Unlinked when its files are not a coherent pin of it."""
    if origin['kind'] == 'node-signed-manifest':
        return _node(read, origin)
    if origin['kind'] == 'dotnet-official-hashes':
        return _dotnet(read, origin)
    raise Unlinked('an origin kind this evaluator does not know')
