#!/bin/sh
# Verify one CPython source release against its official Sigstore bundle (#217, D35).
#
# usage: verify-release.sh RELEASE_DIR COSIGN [TRUSTED_ROOT]
#   RELEASE_DIR   PINS and the Sigstore bundle of one release (e.g. pipeline/release/python3-13/v3.13.18);
#                 SIGNER and TOOL are read from its parent directory
#   COSIGN        a cosign binary; its SHA-256 must be one of the binaries pinned in TOOL
#   TRUSTED_ROOT  optional Sigstore trusted root (JSON) for an offline run. Without it, cosign
#                 refreshes its trusted root from the Sigstore TUF repository, starting from the
#                 TUF root built into the pinned binary.
#
# Chain checked here: pinned verifier -> bundle file of PINS -> certificate of the release manager
# (identity and issuer of SIGNER, checked by cosign) -> signature over the message digest -> the
# tarball hash of PINS. The tarball itself is not needed: cosign verifies the digest. The recipe's
# fetch checks the same hash at build time, and check-recipe-pins.sh ties the recipe to PINS.
#
# Prints "RESULT PASS" and exits 0, or "RESULT FAIL <code>: <reason>" and exits 1. Exit 2 is a
# usage error. The codes are stable; the contract test asserts them.
set -eu

fail() {
  echo "RESULT FAIL $1: $2"
  exit 1
}

[ "$#" -ge 2 ] && [ "$#" -le 3 ] || { echo "usage: verify-release.sh RELEASE_DIR COSIGN [TRUSTED_ROOT]" >&2; exit 2; }
release_dir="${1%/}"
cosign="$2"
trusted_root="${3:-}"
unit_dir="$(dirname "${release_dir}")"
pins="${release_dir}/PINS"
signer="${unit_dir}/SIGNER"
tool="${unit_dir}/TOOL"
for required in "${pins}" "${signer}" "${tool}" "${cosign}"; do
  [ -f "${required}" ] || { echo "missing ${required}" >&2; exit 2; }
done
[ -z "${trusted_root}" ] || [ -f "${trusted_root}" ] || { echo "missing ${trusted_root}" >&2; exit 2; }

sha256() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | awk '{print $1}'; else shasum -a 256 "$1" | awk '{print $1}'; fi
}
hex64() { printf '%s\n' "$1" | grep -Eq '^[0-9a-f]{64}$'; }
# The single line of FILE whose first field is KEY must have NF fields; prints nothing otherwise.
single() { awk -v k="$2" -v n="$3" '$1 == k { c++; line = $0; ok = (NF == n) } END { if (c == 1 && ok) print line }' "$1"; }

# 1. The release: version, tarball hash and bundle file of PINS.
version="$(single "${pins}" version 2 | awk '{print $2}')"
tarball_line="$(single "${pins}" tarball 3)"
bundle_line="$(single "${pins}" bundle 3)"
[ -n "${version}" ] && [ -n "${tarball_line}" ] && [ -n "${bundle_line}" ] || fail pins "PINS needs one version, one tarball and one bundle line"
tarball="$(printf '%s\n' "${tarball_line}" | awk '{print $2}')"
tarball_sha="$(printf '%s\n' "${tarball_line}" | awk '{print $3}')"
bundle="$(printf '%s\n' "${bundle_line}" | awk '{print $2}')"
bundle_sha="$(printf '%s\n' "${bundle_line}" | awk '{print $3}')"
[ "${tarball}" = "Python-${version}.tar.xz" ] && [ "${bundle}" = "${tarball}.sigstore" ] || fail pins "unexpected file names in PINS"
hex64 "${tarball_sha}" && hex64 "${bundle_sha}" || fail pins "malformed hash in PINS"

# 2. The signer of the series: one identity and one issuer, for the series of the version.
series="$(single "${signer}" series 2 | awk '{print $2}')"
identity="$(single "${signer}" identity 2 | awk '{print $2}')"
issuer="$(single "${signer}" issuer 2 | awk '{print $2}')"
[ -n "${series}" ] && [ -n "${identity}" ] && [ -n "${issuer}" ] || fail signer "SIGNER needs one series, one identity and one issuer line"
[ "${series}" = "$(printf '%s\n' "${version}" | cut -d. -f1-2)" ] || fail signer "SIGNER is for ${series}, the release is ${version}"
case "${issuer}" in https://*) ;; *) fail signer "the issuer is not an https URL" ;; esac

# 3. The verifier: the binary given must be one of the pinned binaries.
tool_line="$(single "${tool}" tool 3)"
[ -n "${tool_line}" ] && [ "$(printf '%s\n' "${tool_line}" | awk '{print $2}')" = cosign ] || fail tool "TOOL must name one cosign version"
found="$(sha256 "${cosign}")"
platform="$(awk -v h="${found}" '$1 == "binary" && NF == 4 && $4 == h { print $2 }' "${tool}")"
[ -n "${platform}" ] || fail tool "the verifier ${found} is not a binary pinned in TOOL"

# 4. The bundle file is the one of PINS.
[ -f "${release_dir}/${bundle}" ] || fail bundle-missing "${bundle}"
found="$(sha256 "${release_dir}/${bundle}")"
[ "${found}" = "${bundle_sha}" ] || fail bundle-hash "${bundle} is ${found}, PINS ${bundle_sha}"

# 5. The signature, by the pinned identity and issuer, over the pinned tarball digest.
set -- verify-blob --bundle "${release_dir}/${bundle}" --certificate-identity "${identity}" \
  --certificate-oidc-issuer "${issuer}"
[ -z "${trusted_root}" ] || set -- "$@" --trusted-root "${trusted_root}"
if ! out="$("${cosign}" "$@" "sha256:${tarball_sha}" 2>&1)"; then
  fail signature "$(printf '%s\n' "${out}" | tail -n 1)"
fi

echo "verifier $(printf '%s\n' "${tool_line}" | awk '{print $2, $3}') (${platform})"
echo "signer ${identity} ${issuer}"
echo "tarball ${tarball} ${tarball_sha}"
echo "RESULT PASS"
