#!/usr/bin/env bash
# Check that a melange recipe of the .NET route A carries exactly the package, version, URLs and
# SHA-512 of release/dotnet10/upstream.json.
#
# usage: check-recipe-pins.sh RECIPE UPSTREAM_JSON
#
# upstream.json is the single place a version bump (D19) edits, together with the recipes; it is
# copied from the two official Microsoft sources it names. This ties each recipe to it: one fetch
# per architecture (x86_64 and aarch64), whose uri, once ${{package.version}} is expanded, is the
# pinned URL and whose expected-sha512 is the pinned hash; extract stays false, so the install
# step extracts the verified file itself; no expected-sha256 and no expected-none anywhere.
# Reads text only. Prints "RESULT PASS" and exits 0, or "RESULT FAIL <code>: <reason>" and exits 1.
set -euo pipefail

[ "$#" -eq 2 ] || { echo "usage: check-recipe-pins.sh RECIPE UPSTREAM_JSON" >&2; exit 2; }
[ -f "$1" ] && [ -f "$2" ] || { echo "missing $1 or $2" >&2; exit 2; }

exec python3 -I - "$1" "$2" <<'PY'
import json
import re
import sys
from pathlib import Path

recipe, upstream = Path(sys.argv[1]), Path(sys.argv[2])


def fail(code, reason):
    print(f'RESULT FAIL {code}: {reason}')
    sys.exit(1)


def unique(pairs):
    seen = {}
    for key, value in pairs:
        if key in seen:
            fail('pins', f'duplicate key {key} in {upstream.name}')
        seen[key] = value
    return seen


try:
    pins = json.loads(upstream.read_text(encoding='utf-8'), object_pairs_hook=unique)
except ValueError as exc:
    fail('pins', f'{upstream.name} is not valid JSON: {exc}')
entries = [p for p in pins.get('packages', []) if isinstance(p, dict) and p.get('recipe') == recipe.name]
if len(entries) != 1:
    fail('pins', f'{upstream.name} must have exactly one entry for {recipe.name}, found {len(entries)}')
entry = entries[0]
files = entry.get('files')
if not isinstance(files, list) or sorted(f.get('arch') for f in files if isinstance(f, dict)) != ['aarch64', 'x86_64'] or len(files) != 2:
    fail('pins', f'{recipe.name}: upstream.json must pin exactly one x86_64 and one aarch64 file')

lines = recipe.read_text(encoding='utf-8').splitlines()
top = {}
section = None
for line in lines:
    if re.match(r'^[a-z]', line):
        section = line.split(':')[0]
    match = re.match(r'^  (name|version): (.+)$', line)
    if section == 'package' and match and match.group(1) not in top:
        top[match.group(1)] = match.group(2).strip().strip('"')
if top.get('name') != entry.get('package'):
    fail('package', f'recipe {top.get("name")}, upstream.json {entry.get("package")}')
if top.get('version') != entry.get('version'):
    fail('version', f'recipe {top.get("version")}, upstream.json {entry.get("version")}')
text = '\n'.join(lines)
for forbidden in ('expected-sha256:', 'expected-none:'):
    if forbidden in text:
        fail('hash', f'{recipe.name} has {forbidden.rstrip(":")}; only expected-sha512 from upstream.json is accepted')
if text.count('uses: fetch') != 2:
    fail('fetch', f'{recipe.name} must have exactly two fetch steps, found {text.count("uses: fetch")}')

blocks = {}
current = None
for line in lines:
    opened = re.match(r"^  - if: \$\{\{build\.arch\}\} == '([a-z0-9_]+)'$", line)
    if opened:
        current = opened.group(1)
        if current in blocks:
            fail('fetch', f'{recipe.name}: two fetch steps for {current}')
        blocks[current] = {}
        continue
    if re.match(r'^  - ', line):
        current = None
        continue
    field = re.match(r'^      (uri|expected-sha512|extract): (.+)$', line)
    if current and field:
        if field.group(1) in blocks[current]:
            fail('fetch', f'{recipe.name}: {field.group(1)} twice for {current}')
        blocks[current][field.group(1)] = field.group(2).strip()

for pinned in sorted(files, key=lambda f: f['arch']):
    arch = pinned['arch']
    found = blocks.get(arch)
    if not found:
        fail('fetch', f'{recipe.name} has no fetch step for {arch}')
    uri = found.get('uri', '').replace('${{package.version}}', top['version'])
    if uri != pinned.get('url'):
        fail('url', f'{arch}: recipe {uri or "nothing"}, upstream.json {pinned.get("url")}')
    if not re.fullmatch(r'[0-9a-f]{128}', str(pinned.get('sha512', ''))):
        fail('pins', f'{arch}: upstream.json sha512 is not 128 lowercase hexadecimal digits')
    if found.get('expected-sha512') != pinned['sha512']:
        fail('tarball', f'{arch}: recipe {found.get("expected-sha512") or "nothing"}, upstream.json {pinned["sha512"]}')
    if found.get('extract') != 'false':
        fail('extract', f'{arch}: the fetch step must keep extract: false')
    print(f'{arch}: {uri} sha512 {pinned["sha512"]}')
if set(blocks) != {'x86_64', 'aarch64'}:
    fail('fetch', f'{recipe.name}: fetch steps for {sorted(blocks)}, expected aarch64 and x86_64')
print(f'package {top["name"]} version {top["version"]}')
print('RESULT PASS')
PY
