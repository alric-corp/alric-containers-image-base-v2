#!/usr/bin/env bash
# Verify the Eclipse Temurin tarballs of a PINS file with GnuPG against the pinned Adoptium key, and derive the files
# that the recipe pins inside each JDK tarball.
#
# usage: verify-release.sh RELEASE_DIR TARBALLS_DIR
#   RELEASE_DIR   PINS, keys/PINNED with the armored key it lists, and sig/<tarball>.sig for each tarball of PINS
#   TARBALLS_DIR  the tarballs of PINS, downloaded from the links that api.adoptium.net gives (README.md)
#
# Chain checked here: pinned key file (SHA-256) -> pinned primary fingerprint -> for each tarball of PINS: its
# SHA-256 equal to PINS, its signature file equal to the "signature" line, the detached signature made by the PINS
# signer (gpg status lines, then gpgv) -> the SHA-256 of each pinned file inside it equal to the "file" lines. check-recipe-pins.sh ties the recipe to PINS, and the
# melange fetch checks each tarball hash again at build time.
#
# The keyring is created empty in a temporary directory. No key server, no agent, no key of the user. A key is
# trusted only because its file and fingerprint are pinned. The same file is in release/java21 and release/java25.
#
# Prints "RESULT PASS" and exits 0, or "RESULT FAIL <code>: <reason>" and exits 1. Exit 2 is a usage error. The codes
# are stable.
set -euo pipefail

fail() {
  echo "RESULT FAIL $1: $2"
  exit 1
}

[ "$#" -eq 2 ] || { echo "usage: verify-release.sh RELEASE_DIR TARBALLS_DIR" >&2; exit 2; }
release_dir="$1"
tarballs="$2"
pins="${release_dir}/PINS"
keys_dir="${release_dir}/keys"
for required in "${pins}" "${keys_dir}/PINNED"; do
  [ -f "${required}" ] || { echo "missing ${required}" >&2; exit 2; }
done
[ -d "${tarballs}" ] || { echo "missing ${tarballs}" >&2; exit 2; }

work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT
export GNUPGHOME="${work}/gnupg"
mkdir -m 700 "${GNUPGHOME}"
gpg_cmd=(gpg --batch --no-tty --no-autostart --no-auto-key-locate)
echo "verifier: $(gpg --version | head -n 1); $(gpgv --version | head -n 1)"

# 1. Import only the pinned key file, checked by its SHA-256 first.
pinned=""
while read -r fingerprint sha file extra; do
  case "${fingerprint}" in '' | '#'*) continue ;; esac
  [[ "${fingerprint}" =~ ^[A-F0-9]{40}$ ]] && [[ "${sha}" =~ ^[a-f0-9]{64}$ ]] && [ -z "${extra}" ] \
    || fail pins "malformed key pin"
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

# 3. PINS names exactly one signer, and it is pinned; the key is valid now.
[ "$(awk '$1 == "signer" { n++ } END { print n + 0 }' "${pins}")" -eq 1 ] || fail pins "expected one signer"
signer="$(awk '$1 == "signer" { print $2 }' "${pins}")"
printf '%s' "${pinned}" | grep -qx "${signer}" || fail signer-not-pinned "${signer}"
state="$(printf '%s\n' "${listing}" | awk -F: -v signer="${signer}" '
  $1 == "pub" { validity = $2; expires = $7; want = 1; next }
  want && $1 == "fpr" { if ($10 == signer) print validity ":" expires; want = 0 }')"
[ -n "${state}" ] || fail signer-key-invalid "primary key absent"
case "${state%%:*}" in
  e) fail signer-key-expired "${signer}" ;;
  r) fail signer-key-revoked "${signer}" ;;
  i | d | n) fail signer-key-invalid "${signer}" ;;
esac
expires="${state#*:}"
if [ -n "${expires}" ] && [ "${expires}" -le "$(date -u +%s)" ]; then fail signer-key-expired "${signer}"; fi
"${gpg_cmd[@]}" --export >"${work}/pinned.gpg"

# 4. Each tarball: hash of PINS, then its detached signature by the signer, by the status lines of gpg and by gpgv.
count=0
while read -r kind name sha; do
  [ "${kind}" = tarball ] || continue
  file="${tarballs}/${name}"
  signature="${release_dir}/sig/${name}.sig"
  [ -f "${file}" ] || fail tarball-file-missing "${name}"
  [ -f "${signature}" ] || fail signature-file-missing "${name}.sig"
  found="$(sha256sum "${file}" | awk '{print $1}')"
  [ "${found}" = "${sha}" ] || fail tarball-pin "${name} is ${found}, PINS ${sha}"
  pinned_sig="$(awk -v name="${name}" '$1 == "signature" && $2 == name { print $3 }' "${pins}")"
  found="$(sha256sum "${signature}" | awk '{print $1}')"
  [ "${found}" = "${pinned_sig}" ] || fail signature-pin "${name}.sig is ${found}, PINS ${pinned_sig:-nothing}"
  status="${work}/status"
  gpg_exit=0
  "${gpg_cmd[@]}" --status-fd 3 --verify "${signature}" "${file}" 3>"${status}" 2>"${work}/verify.log" || gpg_exit=$?
  if grep -q '^\[GNUPG:\] BADSIG ' "${status}"; then fail bad-signature "${name} does not match its signature"; fi
  if grep -q '^\[GNUPG:\] NO_PUBKEY ' "${status}"; then fail no-public-key "${name}: signed by a key that is not pinned"; fi
  if grep -qE '^\[GNUPG:\] (EXPKEYSIG|REVKEYSIG|EXPSIG|ERRSIG) ' "${status}"; then
    fail signature-not-acceptable "${name}: $(grep -E '^\[GNUPG:\] (EXPKEYSIG|REVKEYSIG|EXPSIG|ERRSIG) ' "${status}" | head -n 1)"
  fi
  [ "${gpg_exit}" -eq 0 ] || fail gpg-exit "${name}: gpg --verify exited ${gpg_exit}"
  [ "$(grep -c '^\[GNUPG:\] GOODSIG ' "${status}")" -eq 1 ] || fail no-good-signature "${name}: expected exactly one GOODSIG"
  [ "$(grep -c '^\[GNUPG:\] VALIDSIG ' "${status}")" -eq 1 ] || fail no-valid-signature "${name}: expected one VALIDSIG"
  signed_by="$(awk '$2 == "VALIDSIG" { print $NF }' "${status}")"
  [ "${signed_by}" = "${signer}" ] || fail signer-mismatch "${name}: signed by ${signed_by}, PINS names ${signer}"
  gpgv --keyring "${work}/pinned.gpg" "${signature}" "${file}" 2>"${work}/gpgv.log" \
    || fail gpgv-reject "${name}: $(tail -n 1 "${work}/gpgv.log")"
  echo "tarball ${name} ${sha}: signed by ${signed_by} (gpg and gpgv)"

  # 5. The pinned files inside this tarball: four in each JDK, none in the jmods.
  case "${name}" in
    *-jdk_x64_linux_*) arch=x86_64 tree=jdk ;;
    *-jdk_aarch64_linux_*) arch=aarch64 tree=jdk ;;
    *-jmods_x64_linux_* | *-jmods_aarch64_linux_*) count=$((count + 1)); continue ;;
    *) fail pins "${name} is not a Linux x64 or aarch64 JDK or jmods tarball" ;;
  esac
  mkdir "${work}/${arch}-${tree}"
  tar -xzf "${file}" -C "${work}/${arch}-${tree}" --strip-components=1 --no-same-owner
  files=0
  while read -r f_arch f_tree f_path f_sha; do
    found="$(sha256sum "${work}/${arch}-${tree}/${f_path}" | awk '{print $1}')" || fail file-missing "${name}: ${f_path}"
    [ "${found}" = "${f_sha}" ] || fail file-pin "${arch} ${tree} ${f_path} is ${found}, PINS ${f_sha}"
    files=$((files + 1))
  done < <(awk -v arch="${arch}" -v tree="${tree}" '$1 == "file" && $2 == arch && $3 == tree { print $2, $3, $4, $5 }' "${pins}")
  [ "${files}" -eq 4 ] || fail pins "PINS pins ${files} files of the ${arch} JDK, expected four"
  echo "files ${arch} ${tree}: ${files} equal to PINS"
  rm -rf "${work:?}/${arch}-${tree}"
  count=$((count + 1))
done <"${pins}"
[ "${count}" -eq 2 ] || [ "${count}" -eq 4 ] || fail pins "expected two or four tarballs, found ${count}"
echo "verified-signer ${signer}"
echo "RESULT PASS"
