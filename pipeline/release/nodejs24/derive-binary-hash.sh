#!/usr/bin/env bash
# Close the chain "tarball hash -> hash of the extracted binary": check each Linux tarball
# against PINS, extract only bin/node and compare its SHA-256 with the "binary" pin.
#
# usage: derive-binary-hash.sh RELEASE_DIR TARBALLS_DIR
#
# Run verify-release.sh first: this script trusts the tarball hashes of PINS.
# Prints "RESULT PASS" and exits 0, or "RESULT FAIL <code>: <reason>" and exits 1.
set -euo pipefail

fail() {
  echo "RESULT FAIL $1: $2"
  exit 1
}

[ "$#" -eq 2 ] || { echo "usage: derive-binary-hash.sh RELEASE_DIR TARBALLS_DIR" >&2; exit 2; }
pins="$1/PINS"
tarballs="$2"
[ -f "${pins}" ] || { echo "missing ${pins}" >&2; exit 2; }
work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT

count=0
while read -r kind name sha; do
  [ "${kind}" = tarball ] || continue
  case "${name}" in
    *-linux-x64.tar.xz) arch=x86_64 ;;
    *-linux-arm64.tar.xz) arch=aarch64 ;;
    *) continue ;;
  esac
  file="${tarballs}/${name}"
  [ -f "${file}" ] || fail tarball-file-missing "${name}"
  found="$(sha256sum "${file}" | awk '{print $1}')"
  [ "${found}" = "${sha}" ] || fail tarball-hash "${name} is ${found}, PINS ${sha}"
  mkdir "${work}/${arch}"
  tar -xJf "${file}" -C "${work}/${arch}" --strip-components=1 --no-same-owner "${name%.tar.xz}/bin/node"
  binary="$(sha256sum "${work}/${arch}/bin/node" | awk '{print $1}')"
  pinned="$(awk -v arch="${arch}" '$1 == "binary" && $2 == arch { print $3 }' "${pins}")"
  [ "${binary}" = "${pinned}" ] || fail binary-pin "${arch}: bin/node is ${binary}, PINS ${pinned:-nothing}"
  echo "binary ${arch} ${binary}: bin/node of ${name} (tarball ${sha}), $(stat -c %s "${work}/${arch}/bin/node") bytes"
  count=$((count + 1))
done <"${pins}"
[ "${count}" -eq 2 ] || fail pins "expected the linux-x64 and linux-arm64 tarballs, found ${count}"
echo "RESULT PASS"
