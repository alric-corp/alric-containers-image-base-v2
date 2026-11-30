"""Evaluate a Go toolchain version against a saved copy of the official Go vulnerability database.

usage: python3 vulndb-advisories.py VULNDB_ZIP VERSION

VULNDB_ZIP is https://vuln.go.dev/vulndb.zip (OSV format, https://go.dev/doc/security/vuln/database); VERSION is
a Go release such as 1.26.11. An entry applies when one of its "affected" items is the module "stdlib" (the
importable packages of the standard library) or "toolchain" (the go command) and a SEMVER range of that item
contains the version. Entries of other modules, golang.org/x/* included, are not evaluated: they are about code
that the toolchain carries vendored, which coverage/assessment.json assesses one by one.

It reads the file given and nothing else: no network, no package is installed. Prints one JSON document and exits
0, or exits 2 on a usage error. An experiment: it is not a gate. It exists because the image scan of the route does
not see the Go toolchain at all (coverage/README.md), and no scanner maps the "toolchain" entries.
"""
import json
import re
import sys
import zipfile

SEMVER = re.compile(r'^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?$')
MODULES = ('stdlib', 'toolchain')


def key(version):
    match = SEMVER.match(version)
    if not match:
        raise ValueError(f'not a semantic version: {version}')
    major, minor, patch, pre = match.groups()
    # A release sorts after every pre-release of itself; "-0" is the lowest pre-release.
    pre_key = (1,) if pre is None else (0, tuple((0, int(p)) if p.isdigit() else (1, p) for p in pre.split('.')))
    return int(major), int(minor), int(patch), pre_key


def event_key(event):
    (_, value), = event.items()
    return key('0.0.0-0' if value == '0' else value)


def in_range(ranges, version):
    """OSV evaluation of SEMVER ranges: walk the sorted events up to the version; the last one decides."""
    target = key(version)
    for item in ranges:
        if item.get('type') != 'SEMVER':
            continue
        vulnerable = False
        for event in sorted(item.get('events', []), key=event_key):
            if event_key(event) > target:
                break
            vulnerable = 'introduced' in event
        if vulnerable:
            return True
    return False


def evaluate(archive, version):
    key(version)
    applicable, read = [], 0
    with zipfile.ZipFile(archive) as z:
        modified = json.loads(z.read('index/db.json')).get('modified') if 'index/db.json' in z.namelist() else None
        for name in sorted(z.namelist()):
            if not (name.startswith('ID/') and name.endswith('.json')):
                continue
            read += 1
            entry = json.loads(z.read(name))
            if entry.get('withdrawn'):
                continue
            for item in entry.get('affected', []):
                module = item.get('package', {}).get('name')
                if module in MODULES and in_range(item.get('ranges', []), version):
                    applicable.append({
                        'id': entry['id'], 'module': module, 'aliases': sorted(entry.get('aliases', [])),
                        'fixed': sorted({e['fixed'] for r in item.get('ranges', []) for e in r.get('events', [])
                                         if 'fixed' in e}, key=key),
                        'packages': [i['path'] for i in item.get('ecosystem_specific', {}).get('imports', [])]})
                    break
    return {'version': version, 'database_modified': modified, 'entries_read': read,
            'applicable_entries': len(applicable),
            'by_module': {m: sum(a['module'] == m for a in applicable) for m in MODULES},
            'cves': sorted({c for a in applicable for c in a['aliases'] if c.startswith('CVE-')}),
            'applicable': applicable}


def main():
    if len(sys.argv) != 3:
        print('usage: vulndb-advisories.py VULNDB_ZIP VERSION', file=sys.stderr)
        sys.exit(2)
    try:
        result = evaluate(sys.argv[1], sys.argv[2])
    except (OSError, ValueError, KeyError, zipfile.BadZipFile) as error:
        print(f'error: {error}', file=sys.stderr)
        sys.exit(2)
    print(json.dumps(result, indent=1, sort_keys=True))


if __name__ == '__main__':
    main()
