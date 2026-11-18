#!/usr/bin/env bash
# Check that a melange recipe carries exactly the version and hashes of a PINS file.
#
# usage: check-recipe-pins.sh RECIPE RELEASE_DIR
#
# PINS is what verify-release.sh ties to the signed manifest and derive-binary-hash.sh
# ties to the extracted binary; this ties the recipe to PINS. Reads text only.
# Prints "RESULT PASS" and exits 0, or "RESULT FAIL <code>: <reason>" and exits 1.
set -euo pipefail

fail() {
  echo "RESULT FAIL $1: $2"
  exit 1
}

[ "$#" -eq 2 ] || { echo "usage: check-recipe-pins.sh RECIPE RELEASE_DIR" >&2; exit 2; }
recipe="$1"
pins="$2/PINS"
[ -f "${recipe}" ] && [ -f "${pins}" ] || { echo "missing ${recipe} or ${pins}" >&2; exit 2; }

pin() { awk -v kind="$1" -v key="$2" '$1 == kind && $2 ~ key { print $3 }' "${pins}"; }

version="$(awk '$1 == "version" { print $2 }' "${pins}")"
in_recipe="$(awk '$1 == "version:" { gsub(/"/, "", $2); print $2; exit }' "${recipe}")"
[ "${in_recipe}" = "${version}" ] || fail version "recipe ${in_recipe}, PINS ${version}"
grep -q "^  url: https://nodejs.org/dist/v${version}/\$" "${recipe}" || fail url "the url of the recipe is not the v${version} directory"

# The fetch of each architecture: its uri names the tarball and its hash is the pinned one.
for pair in "x86_64 linux-x64" "aarch64 linux-arm64"; do
  arch="${pair%% *}"
  platform="${pair##* }"
  expected="$(pin tarball "${platform}[.]tar[.]xz\$")"
  [ -n "${expected}" ] || fail pins "PINS has no ${platform} tarball"
  found="$(awk -v arch="${arch}" -v platform="${platform}" '
    $0 ~ "build.arch}} == \047" arch "\047" { inside = 1; next }
    inside && $1 == "uri:" { uri = $2 }
    inside && $1 == "expected-sha256:" { if (uri ~ "-" platform "[.]tar[.]xz$") print $2; inside = 0 }' "${recipe}")"
  [ "${found}" = "${expected}" ] || fail tarball "${arch}: recipe ${found:-nothing}, PINS ${expected}"
  binary="$(awk -v arch="${arch}" '$1 == "binary" && $2 == arch { print $3 }' "${pins}")"
  [ -n "${binary}" ] || fail pins "PINS has no ${arch} binary"
  grep -q "^        ${arch}) expected=${binary} ;;\$" "${recipe}" || fail binary "${arch}: the recipe does not pin bin/node ${binary}"
  echo "${arch}: tarball ${expected}, bin/node ${binary}"
done
echo "version ${version}"
echo "RESULT PASS"
