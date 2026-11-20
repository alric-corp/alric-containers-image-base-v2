#!/usr/bin/env bash
# Derived from Claude OP 4 laboratory eb9b90d13e597d00adb2716bf9047c7c6e235b89.
# Verify a Node.js release manifest with GnuPG against the pinned release keys.
#
# usage: verify-release.sh RELEASE_DIR KEYS_DIR
#   RELEASE_DIR  PINS, SHASUMS256.txt and SHASUMS256.txt.sig of one release
#   KEYS_DIR     PINNED and the armored public keys it lists
#
# Chain checked here: pinned key file -> pinned fingerprint -> signature of the manifest
# -> tarball hashes of PINS. The step tarball -> bin/node is derive-binary-hash.sh, and
# the melange recipe checks both hashes again at build time.
#
# The keyring is created empty in a temporary directory. No key server, no agent, no
# key of the user. A key is trusted only because its file and fingerprint are pinned.
#
# Prints "RESULT PASS" and exits 0, or "RESULT FAIL <code>: <reason>" and exits 1.
# Exit 2 is a usage error. The codes are stable; the negative controls assert them.
set -euo pipefail

fail() {
  echo "RESULT FAIL $1: $2"
  exit 1
}

[ "$#" -ge 2 ] && [ "$#" -le 3 ] || { echo "usage: verify-release.sh RELEASE_DIR KEYS_DIR" >&2; exit 2; }
release_dir="$1"
keys_dir="$2"
mode="${3:-pinned}"
[ "${mode}" = pinned ] || [ "${mode}" = --latest ] || fail usage "unknown verification mode"
pins="${release_dir}/PINS"
manifest="${release_dir}/SHASUMS256.txt"
signature="${manifest}.sig"
required_files=("${manifest}" "${signature}" "${keys_dir}/PINNED")
[ "${mode}" = --latest ] || required_files+=("${pins}")
for required in "${required_files[@]}"; do
  [ -f "${required}" ] || { echo "missing ${required}" >&2; exit 2; }
done

work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT
export GNUPGHOME="${work}/gnupg"
mkdir -m 700 "${GNUPGHOME}"
gpg_cmd=(gpg --batch --no-tty --no-autostart --no-auto-key-locate)

echo "verifier: $(gpg --version | head -n 1); $(gpgv --version | head -n 1)"

# 1. Import only the pinned key files, each checked by its SHA-256 first.
pinned=""
while read -r fingerprint sha file extra; do
  case "${fingerprint}" in '' | '#'*) continue ;; esac
  [[ "${fingerprint}" =~ ^[A-F0-9]{40}$ ]] && [[ "${sha}" =~ ^[a-f0-9]{64}$ ]] && [ -z "${extra}" ] || fail pins "malformed key pin"
  [ "${file}" = "${fingerprint}.asc" ] || fail pins "unexpected key filename"
  if printf '%s' "${pinned}" | grep -qx "${fingerprint}"; then fail pins "duplicate key pin"; fi
  [ -f "${keys_dir}/${file}" ] || fail key-file-missing "${file}"
  found="$(sha256sum "${keys_dir}/${file}" | awk '{print $1}')"
  [ "${found}" = "${sha}" ] || fail key-file-hash "${file} is ${found}, pinned ${sha}"
  "${gpg_cmd[@]}" --quiet --import "${keys_dir}/${file}" 2>>"${work}/import.log" \
    || fail key-import "${file}: $(tail -n 1 "${work}/import.log")"
  pinned="${pinned}${fingerprint}"$'\n'
done <"${keys_dir}/PINNED"
[ -n "${pinned}" ] || fail keyring-set "PINNED lists no key"

# 2. The keyring must hold exactly the pinned primary keys: a key file cannot bring another.
listing="$("${gpg_cmd[@]}" --with-colons --fingerprint)"
primaries="$(printf '%s\n' "${listing}" \
  | awk -F: '$1 == "pub" { want = 1; next } want && $1 == "fpr" { print $10; want = 0 }' | sort)"
[ "${primaries}" = "$(printf '%s' "${pinned}" | sort)" ] \
  || fail keyring-set "primary keys in the keyring differ from PINNED: $(echo ${primaries})"

# 3. A pinned release names exactly one signer. Latest may use any pinned primary;
# discovery happens only after GnuPG validates its signature against this closed keyset.
if [ "${mode}" != --latest ]; then
  [ "$(awk '$1 == "version" { n++ } END { print n+0 }' "${pins}")" -eq 1 ] || fail pins "expected one version"
  [ "$(awk '$1 == "signer" { n++ } END { print n+0 }' "${pins}")" -eq 1 ] || fail pins "expected one signer"
  awk '!/^#/ && NF { if (($1 == "version" || $1 == "signer") && NF != 2) exit 1; if (($1 == "binary" || $1 == "tarball") && NF != 3) exit 1; key=$1 " " $2; if (seen[key]++) exit 1; if ($1 != "version" && $1 != "signer" && $1 != "binary" && $1 != "tarball") exit 1 }' "${pins}" || fail pins "malformed or duplicate pin"
  signer="$(awk '$1 == "signer" { print $2 }' "${pins}")"
  printf '%s' "${pinned}" | grep -qx "${signer}" || fail signer-not-pinned "${signer}"
fi

# 4. The detached signature, by the status lines of gpg and not only by its exit code.
status="${work}/status"
gpg_exit=0
"${gpg_cmd[@]}" --status-fd 3 --verify "${signature}" "${manifest}" \
  3>"${status}" 2>"${work}/verify.log" || gpg_exit=$?
sed -n 's/^\[GNUPG:\] /gpg status: /p' "${status}" | grep -E 'SIG|PUBKEY|KEYEXPIRED|KEYREVOKED' || true
if grep -q '^\[GNUPG:\] BADSIG ' "${status}"; then
  fail bad-signature "the manifest does not match its signature"
fi
if grep -q '^\[GNUPG:\] NO_PUBKEY ' "${status}"; then
  fail no-public-key "signed by a key that is not in the pinned keyring"
fi
if grep -qE '^\[GNUPG:\] (EXPKEYSIG|REVKEYSIG|EXPSIG|ERRSIG) ' "${status}"; then
  fail signature-not-acceptable "$(grep -E '^\[GNUPG:\] (EXPKEYSIG|REVKEYSIG|EXPSIG|ERRSIG) ' "${status}" | head -n 1)"
fi
[ "${gpg_exit}" -eq 0 ] || fail gpg-exit "gpg --verify exited ${gpg_exit}"
[ "$(grep -c '^\[GNUPG:\] GOODSIG ' "${status}")" -eq 1 ] || fail no-good-signature "expected exactly one GOODSIG"
[ "$(grep -c '^\[GNUPG:\] VALIDSIG ' "${status}")" -eq 1 ] || fail no-valid-signature "expected one VALIDSIG"
signed_by="$(awk '$2 == "VALIDSIG" { print $NF }' "${status}")"
printf '%s' "${pinned}" | grep -qx "${signed_by}" || fail signer-not-pinned "${signed_by}"
if [ "${mode}" = --latest ]; then signer="${signed_by}"; fi
[ "${signed_by}" = "${signer}" ] || fail signer-mismatch "signed by ${signed_by}, PINS names ${signer}"
state="$(printf '%s\n' "${listing}" | awk -F: -v signer="${signer}" '
  $1 == "pub" { validity = $2; expires = $7; want = 1; next }
  want && $1 == "fpr" { if ($10 == signer) print validity ":" expires; want = 0 }')"
[ -n "${state}" ] || fail signer-key-invalid "primary key absent"
validity="${state%%:*}"
expires="${state#*:}"
case "${validity}" in
 e) fail signer-key-expired "${signer}" ;;
 r) fail signer-key-revoked "${signer}" ;;
 i | d | n) fail signer-key-invalid "${signer}" ;;
esac
if [ -n "${expires}" ] && [ "${expires}" -le "$(date -u +%s)" ]; then fail signer-key-expired "${signer}"; fi
echo "verified-signer ${signer}"

# 5. Second standard verifier: gpgv over a keyring exported from the pinned keys only.
#    gpgv does not check expiry or revocation; steps 3 and 4 do.
"${gpg_cmd[@]}" --export >"${work}/pinned.gpg"
gpgv --keyring "${work}/pinned.gpg" "${signature}" "${manifest}" 2>"${work}/gpgv.log" \
  || fail gpgv-reject "$(tail -n 1 "${work}/gpgv.log")"
echo "gpgv: $(grep -m 1 'Good signature' "${work}/gpgv.log" || tail -n 1 "${work}/gpgv.log")"

if [ "${mode}" = --latest ]; then
  echo "manifest sha256 $(sha256sum "${manifest}" | awk '{print $1}')"
  echo "RESULT PASS"
  exit 0
fi

# 6. Every tarball of PINS must carry the hash of the signed manifest.
count=0
while read -r kind name sha; do
  [ "${kind}" = tarball ] || continue
  in_manifest="$(awk -v name="${name}" '$2 == name { print $1 }' "${manifest}")"
  [ -n "${in_manifest}" ] || fail tarball-missing "${name} is not in the signed manifest"
  [ "${in_manifest}" = "${sha}" ] || fail tarball-pin "${name}: manifest ${in_manifest}, PINS ${sha}"
  echo "tarball ${name} ${sha}: equal to the signed manifest"
  count=$((count + 1))
done <"${pins}"
[ "${count}" -gt 0 ] || fail pins "PINS lists no tarball"

echo "manifest sha256 $(sha256sum "${manifest}" | awk '{print $1}')"
echo "RESULT PASS"
