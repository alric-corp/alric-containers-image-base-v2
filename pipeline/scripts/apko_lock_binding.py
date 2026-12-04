#!/usr/bin/env python3
"""Binding of an apko lock to the build that consumed it (#30, #215; reservation #215/7415305859).

The build job of ``build-scan-publish-dev.yml`` runs ``apko lock`` once per member, then ``apko build --lockfile`` with
**that file**: the lock lives inside the member's layout directory (``<member>.oci/apko.lock.json``), is hashed before
the build and is not written again. ``bind`` runs after ``oci_artifact.py prepare`` and writes
``<member>.oci/apko-lock-binding.json``, which ties the bytes of the lock to this run, attempt and commit, to the
member and to the digests the build produced. The staging step copies the lock and the binding into the artifact
``sbom-and-build-inputs-<attempt>``, beside ``validated-index.json``.

``sha256 FILE``
    Print the SHA-256 of a file (no ``sha256sum`` is assumed on the runner or on the host of the tests): the workflow takes
    the lock's hash with it, once, before the build.

``bind --layout DIR --member NAME --lock-sha256 HEX --run ID --attempt N --sha SHA``
    Refuses (exit 1, nothing written) unless:

    - the lock is a regular file whose SHA-256 is the one taken before the build (it is the file the build consumed);
    - the lock is JSON of the ``apko lock`` shape: a version, ``contents.packages`` non-empty, each package with a
      name, a version and an architecture, for both ``x86_64`` and ``aarch64`` and no other;
    - the layout verifies (``oci_artifact.verify``, SBOMs required) and its ``validated-index.json`` is that verified
      evidence: the index digest and the two platform digests of the binding are those, never read from anywhere else;
    - every package of the lock for an architecture is a package of the SBOM of that platform (``pkg:apk/<distro>/
      <name>@<version>?arch=<arch>``): the build installed what the lock pinned, at that version.

    The binding carries no clock and no path outside the layout. Pure standard library, no network.

The consumption of the lock by the detector is not here (``tools/wolfi_monitor/locks.py`` and the work reserved to the
Codex C). A lock proves what the build was *pinned to*; it does not say the image is free of vulnerabilities.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys
import urllib.parse

sys.path.insert(0, str(Path(__file__).resolve().parent))
import oci_artifact  # noqa: E402

LOCK = 'apko.lock.json'
BINDING = 'apko-lock-binding.json'
ARCHITECTURES = {'x86_64': 'linux/amd64', 'aarch64': 'linux/arm64'}
SBOM_OF = {'x86_64': 'sbom/sbom-x86_64.spdx.json', 'aarch64': 'sbom/sbom-aarch64.spdx.json'}
NAME = re.compile(r'[a-z0-9][a-z0-9-]{0,62}')
HEX = re.compile(r'[0-9a-f]{64}')
SHA = re.compile(r'[0-9a-f]{40}')
MAX_LOCK = 8 * 1024 * 1024


class Refused(ValueError):
    """The lock cannot be bound to this build."""


def require(condition, reason):
    if not condition:
        raise Refused(reason)


def _read_lock(path, expected_sha256):
    path = Path(path)
    require(path.is_file() and not path.is_symlink(), f'{LOCK} is not a regular file')
    raw = path.read_bytes()
    require(0 < len(raw) <= MAX_LOCK, f'{LOCK} is empty or too large')
    require(hashlib.sha256(raw).hexdigest() == expected_sha256,
            f'{LOCK} is not the file the build consumed: its SHA-256 changed after the lock was taken')
    try:
        document = json.loads(raw)
    except ValueError:
        raise Refused(f'{LOCK} is not JSON') from None
    return raw, document


def locked_packages(document):
    """``{architecture: [(name, version)]}`` of an ``apko lock`` document; Refused when it is not of that shape."""
    require(isinstance(document, dict) and isinstance(document.get('version'), str), 'the lock has no version')
    contents = document.get('contents')
    items = contents.get('packages') if isinstance(contents, dict) else None
    require(isinstance(items, list) and items, 'the lock has no contents.packages')
    found = {}
    for item in items:
        require(isinstance(item, dict) and all(isinstance(item.get(k), str) and item.get(k)
                                               for k in ('name', 'version', 'architecture')),
                'a locked package has no name, version or architecture')
        require(item['architecture'] in ARCHITECTURES, f'a locked package is of architecture {item["architecture"]!r}')
        found.setdefault(item['architecture'], []).append((item['name'], item['version']))
    require(set(found) == set(ARCHITECTURES), 'the lock must pin both x86_64 and aarch64')
    return found


def sbom_packages(raw, architecture):
    """``{(name, version)}`` of the ``pkg:apk`` packages of an SBOM that are of ``architecture``."""
    try:
        document = json.loads(raw)
    except ValueError:
        raise Refused('an SBOM is not JSON') from None
    found = set()
    for package in document.get('packages', []) if isinstance(document, dict) else []:
        for reference in package.get('externalRefs', []) if isinstance(package, dict) else []:
            locator = reference.get('referenceLocator') if isinstance(reference, dict) else None
            if not isinstance(locator, str) or not locator.startswith('pkg:apk/'):
                continue
            path, _, query_text = locator[len('pkg:apk/'):].partition('?')
            segments = path.split('/')
            if len(segments) != 2 or '@' not in segments[1]:
                continue
            name, _, version = segments[1].partition('@')
            query = urllib.parse.parse_qs(query_text)
            if query.get('arch') == [architecture]:
                found.add((urllib.parse.unquote(name), urllib.parse.unquote(version)))
    return found


def bind(layout, member, lock_sha256, run, attempt, sha):
    """The binding document of ``layout`` (and the lock in it); Refused with the reason when anything fails."""
    require(NAME.fullmatch(member or ''), 'the member is not of its form')
    require(HEX.fullmatch(lock_sha256 or ''), 'the SHA-256 of the lock is not of its form')
    require(re.fullmatch(r'[1-9][0-9]*', run or '') and re.fullmatch(r'[1-9][0-9]*', attempt or ''),
            'the run or the attempt is not of its form')
    require(SHA.fullmatch(sha or ''), 'the commit is not of its form')
    layout = Path(layout)
    require(layout.is_dir() and not layout.is_symlink(), 'the layout is not a directory')
    raw, document = _read_lock(layout / LOCK, lock_sha256)
    pinned = locked_packages(document)
    try:
        evidence = oci_artifact.verify(layout, require_sbom=True)
        recorded = json.loads((layout / 'validated-index.json').read_text(encoding='utf-8'))
    except (OSError, ValueError, KeyError, TypeError) as error:
        raise Refused(f'the layout does not verify: {type(error).__name__}') from None
    require(recorded == evidence, 'validated-index.json is not the verified evidence of the layout')
    counts = {}
    for architecture, platform in ARCHITECTURES.items():
        installed = sbom_packages((layout / SBOM_OF[architecture]).read_bytes(), architecture)
        missing = sorted(set(pinned[architecture]) - installed)
        require(not missing, f'{architecture}: the SBOM of {platform} lacks locked package(s): '
                f'{", ".join(f"{n}@{v}" for n, v in missing[:5])}')
        counts[architecture] = len(set(pinned[architecture]))
    return dict(record='apko-lock-binding', schema_version=1, run=run, attempt=attempt, sha=sha, member=member,
                lock=dict(path=LOCK, sha256=hashlib.sha256(raw).hexdigest(), bytes=len(raw),
                          version=document['version'], packages=counts),
                index_digest=evidence['digest'], platforms=evidence['platforms'])


def main(argv=None, stdout=sys.stdout, stderr=sys.stderr):
    argv = sys.argv[1:] if argv is None else list(argv)
    if argv[:1] == ['sha256']:
        if len(argv) != 2 or not Path(argv[1]).is_file():
            stderr.write('usage: apko_lock_binding.py sha256 FILE\n')
            return 2
        stdout.write(hashlib.sha256(Path(argv[1]).read_bytes()).hexdigest() + '\n')
        return 0
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('command', choices=('bind',))
    for name in ('layout', 'member', 'lock-sha256', 'run', 'attempt', 'sha'):
        parser.add_argument('--' + name, required=True)
    args = parser.parse_args(argv)
    try:
        document = bind(args.layout, args.member, args.lock_sha256, args.run, args.attempt, args.sha)
    except Refused as error:
        stderr.write(f'apko lock binding refused: {error}\n')
        return 1
    (Path(args.layout) / BINDING).write_text(json.dumps(document, sort_keys=True, indent=2) + '\n', encoding='utf-8')
    stdout.write(f'{args.member} lock {document["lock"]["sha256"]} index {document["index_digest"]}\n')
    return 0


if __name__ == '__main__':
    sys.exit(main())
