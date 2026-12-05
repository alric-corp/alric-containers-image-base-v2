#!/usr/bin/env bash
# Check that the melange recipe of a Node.js alternative route carries exactly the version and hashes
# of a PINS file.
#
# usage: check-recipe-pins.sh RECIPE RELEASE_DIR
#
# PINS (in RELEASE_DIR) holds the version, the releaser that must have signed SHASUMS256.txt, the
# hashes of the two official Linux tarballs and the SHA-256 of bin/node inside each of them.
# verify-release.sh ties PINS to the signed manifest and derive-binary-hash.sh to the extracted
# binary; this ties the recipe to PINS. Reads text only: no network, no archive, no signature.
# Prints "RESULT PASS" and exits 0, or "RESULT FAIL <code>: <reason>" and exits 1. Exit 2 is a
# usage error.
set -euo pipefail

fail() {
  echo "RESULT FAIL $1: $2"
  exit 1
}

[ "$#" -eq 2 ] || { echo "usage: check-recipe-pins.sh RECIPE RELEASE_DIR" >&2; exit 2; }
recipe="$1"
pins="$2/PINS"
[ -f "${recipe}" ] && [ -f "${pins}" ] || { echo "missing ${recipe} or ${pins}" >&2; exit 2; }

# 1. PINS has one form: one version, one signer, two tarballs and two binaries; no other line and
#    no pin twice.
awk '
  /^#/ || NF == 0 { next }
  $1 == "version" && NF == 2 { if (seen["version"]++) bad = 1; next }
  $1 == "signer" && NF == 2 { if (seen["signer"]++) bad = 1; next }
  $1 == "tarball" && NF == 3 { if (seen["tarball " $2]++) bad = 1; next }
  $1 == "binary" && NF == 3 { if (seen["binary " $2]++) bad = 1; next }
  { bad = 1 }
  END { exit bad }' "${pins}" || fail pins "a line out of form or a pin given twice"
version="$(awk '$1 == "version" { print $2 }' "${pins}")"
[[ "${version}" =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] \
  || fail pins "version ${version:-absent} is not a Node.js release"
signer="$(awk '$1 == "signer" { print $2 }' "${pins}")"
[[ "${signer}" =~ ^[0-9A-F]{40}$ ]] || fail pins "signer ${signer:-absent} is not a primary fingerprint"
for hash in $(awk '$1 == "tarball" || $1 == "binary" { print $3 }' "${pins}"); do
  [[ "${hash}" =~ ^[0-9a-f]{64}$ ]] || fail pins "${hash} is not a SHA-256"
done
[ "$(awk '$1 == "tarball" { n++ } END { print n + 0 }' "${pins}")" -eq 2 ] || fail pins "expected two tarballs"
[ "$(awk '$1 == "binary" { n++ } END { print n + 0 }' "${pins}")" -eq 2 ] || fail pins "expected two binaries"

# 2. The version and the page of the package.
in_recipe="$(awk '$1 == "version:" { gsub(/"/, "", $2); print $2; exit }' "${recipe}")"
[ "${in_recipe}" = "${version}" ] || fail version "recipe ${in_recipe:-nothing}, PINS ${version}"
grep -qxF "  url: https://nodejs.org/dist/v${version}/" "${recipe}" \
  || fail url "the url of the recipe is not the v${version} directory"
[ "$(awk '$1 == "uses:" && $2 == "fetch" { n++ } END { print n + 0 }' "${recipe}")" -eq 2 ] \
  || fail fetch "expected one fetch per architecture and no other"

# 3. Per architecture: one fetch of the official tarball with the pinned hash, and the pinned bin/node.
for pair in "x86_64 x64" "aarch64 arm64"; do
  arch="${pair%% *}"
  platform="${pair##* }"
  name="node-v${version}-linux-${platform}.tar.xz"
  expected="$(awk -v name="${name}" '$1 == "tarball" && $2 == name { print $3 }' "${pins}")"
  [ -n "${expected}" ] || fail pins "PINS has no ${name}"
  found="$(awk -v marker="\${{build.arch}} == '${arch}'" '
    index($0, marker) { inside = 1; blocks++; next }
    inside && /^  - / { inside = 0 }
    inside && $1 == "uses:" { uses = $2 }
    inside && $1 == "uri:" { uri = $2 }
    inside && $1 == "expected-sha256:" { sha = $2 }
    END { print blocks + 0, uses, uri, sha }' "${recipe}")"
  read -r blocks uses uri sha <<<"${found}"
  [ "${blocks}" -eq 1 ] || fail fetch "${arch}: ${blocks} blocks for this architecture, expected one"
  [ "${uses:-}" = fetch ] || fail fetch "${arch}: the block is not a fetch"
  [ "${uri:-}" = "https://nodejs.org/dist/v\${{package.version}}/node-v\${{package.version}}-linux-${platform}.tar.xz" ] \
    || fail uri "${arch}: ${uri:-nothing} is not the official tarball"
  [ "${sha:-}" = "${expected}" ] || fail tarball "${arch}: recipe ${sha:-nothing}, PINS ${expected}"

  binary="$(awk -v arch="${arch}" '$1 == "binary" && $2 == arch { print $3 }' "${pins}")"
  [ -n "${binary}" ] || fail pins "PINS has no ${arch} binary"
  [ "$(grep -c "^        ${arch})" "${recipe}" || true)" -eq 1 ] || fail binary "${arch}: expected one case line"
  grep -qxF "        ${arch}) expected=${binary} ;;" "${recipe}" \
    || fail binary "${arch}: the recipe does not pin bin/node ${binary}"
  echo "${arch}: tarball ${expected}, bin/node ${binary}"
done
echo "version ${version}"
echo "RESULT PASS"
