#!/usr/bin/env bash
# Check that a melange recipe of the Java alternative route carries exactly the version and hashes of a PINS file.
#
# usage: check-recipe-pins.sh RECIPE RELEASE_DIR
#
# PINS holds the official checksums of the Linux tarballs of one Eclipse Temurin release (the JDK of x64 and aarch64
# and, where the release publishes them apart, the jmods of both), the fingerprint that signed them, the SHA-256 of
# their signatures in sig/, and the SHA-256 of pinned files inside each JDK tarball (README.md says where they come
# from and how to check them). This ties the recipe to PINS; verify-release.sh ties PINS to the signed tarballs.
# Reads text only: no network and no archive. The same file is in release/java21 and release/java25.
# Prints "RESULT PASS" and exits 0, or "RESULT FAIL <code>: <reason>" and exits 1. Exit 2 is a usage error.
set -euo pipefail

fail() {
  echo "RESULT FAIL $1: $2"
  exit 1
}

[ "$#" -eq 2 ] || { echo "usage: check-recipe-pins.sh RECIPE RELEASE_DIR" >&2; exit 2; }
recipe="$1"
pins="$2/PINS"
[ -f "${recipe}" ] && [ -f "${pins}" ] || { echo "missing ${recipe} or ${pins}" >&2; exit 2; }

# 1. PINS has one form: one version, one signer, the tarballs, one signature per tarball and four files of each JDK;
#    no other line and no pin twice.
awk '
  /^#/ || NF == 0 { next }
  $1 == "version" && NF == 2 { if (seen["version"]++) bad = 1; next }
  $1 == "signer" && NF == 2 { if (seen["signer"]++) bad = 1; next }
  $1 == "tarball" && NF == 3 { if (seen["tarball " $2]++) bad = 1; next }
  $1 == "signature" && NF == 3 { if (seen["signature " $2]++) bad = 1; next }
  $1 == "file" && NF == 5 { if (seen["file " $2 " " $3 " " $4]++) bad = 1; next }
  { bad = 1 }
  END { exit bad }' "${pins}" || fail pins "a line out of form or a pin given twice"
version="$(awk '$1 == "version" { print $2 }' "${pins}")"
[[ "${version}" =~ ^([0-9]+)\.([0-9]+)\.([0-9]+)(\.([0-9]+))?\+([0-9]+)$ ]] \
  || fail pins "version ${version:-absent} is not a Temurin release"
major="${BASH_REMATCH[1]}"
# The APK version: feature.interim.update.patch.build, so that 21.0.13.1+2 sorts after 21.0.13+9.
apk_version="${BASH_REMATCH[1]}.${BASH_REMATCH[2]}.${BASH_REMATCH[3]}.${BASH_REMATCH[5]:-0}.${BASH_REMATCH[6]}"
signer="$(awk '$1 == "signer" { print $2 }' "${pins}")"
[[ "${signer}" =~ ^[0-9A-F]{40}$ ]] || fail pins "signer ${signer:-absent} is not a primary fingerprint"
for hash in $(awk '$1 == "tarball" || $1 == "signature" { print $3 } $1 == "file" { print $5 }' "${pins}"); do
  [[ "${hash}" =~ ^[0-9a-f]{64}$ ]] || fail pins "${hash} is not a SHA-256"
done
[ "$(awk '$1 == "tarball" { print $2 }' "${pins}" | sort)" = "$(awk '$1 == "signature" { print $2 }' "${pins}" | sort)" ] \
  || fail pins "the signatures do not name the tarballs"
suffix="_linux_hotspot_${version/+/_}.tar.gz"
trees=""
for name in $(awk '$1 == "tarball" { print $2 }' "${pins}"); do
  [[ "${name}" =~ ^OpenJDK${major}U-(jdk|jmods)_(x64|aarch64)${suffix//./\\.}$ ]] \
    || fail pins "${name} is not a Linux x64 or aarch64 JDK or jmods tarball of ${version}"
  trees="${trees} ${BASH_REMATCH[1]}"
done
for tree in jdk jmods; do
  count="$(printf '%s\n' ${trees} | grep -cx "${tree}" || true)"
  case "${tree}:${count}" in
    jdk:2 | jmods:0 | jmods:2) ;;
    *) fail pins "expected the ${tree} tarball of both architectures, found ${count}" ;;
  esac
done
tarballs="$(awk '$1 == "tarball" { n++ } END { print n + 0 }' "${pins}")"
[ "$(awk '$1 == "file" { n++ } END { print n + 0 }' "${pins}")" -eq 8 ] || fail pins "expected eight files"
[ "$(awk '$1 == "file" && $3 != "jdk" { n++ } END { print n + 0 }' "${pins}")" -eq 0 ] \
  || fail pins "a file line names a tree other than jdk"

# 2. The version, the page of the package and the release checks.
in_recipe="$(awk '$1 == "version:" { gsub(/"/, "", $2); print $2; exit }' "${recipe}")"
[ "${in_recipe}" = "${apk_version}" ] || fail version "recipe ${in_recipe:-nothing}, PINS ${version} (${apk_version})"
grep -qx '  url: https://adoptium.net/temurin/releases/' "${recipe}" \
  || fail url "the url of the recipe is not https://adoptium.net/temurin/releases/"
[ "$(awk '$1 == "uses:" && $2 == "fetch" { n++ } END { print n + 0 }' "${recipe}")" -eq "${tarballs}" ] \
  || fail fetch "expected one fetch per tarball of PINS and no other"
# The JDK carries the release file of Adoptium; jlink writes the one of the JRE, with JAVA_VERSION and MODULES.
[ "$(grep -cxF "      grep -qx 'JAVA_RUNTIME_VERSION=\"${version}-LTS\"' jdk/release || { echo \"jdk/release is not ${version}\" >&2; exit 1; }" "${recipe}" || true)" -eq 1 ] \
  || fail release "the jdk step does not check the release file of ${version}"
[ "$(grep -cxF "      grep -qx 'JAVA_VERSION=\"${version%%+*}\"' jre/release || { echo \"jre/release is not ${version%%+*}\" >&2; exit 1; }" "${recipe}" || true)" -eq 1 ] \
  || fail release "the jre step does not check the release file of ${version%%+*}"

# 3. The jlink of the JRE (D38) reads the jmods of PINS: the official jmods tarballs, or the jmods of the JDK.
module_path="jdk/jmods"
case " ${trees} " in *" jmods "*) module_path="jmods" ;; esac
[ "$(grep -c 'jdk/bin/jlink ' "${recipe}" || true)" -eq 1 ] || fail jlink "expected one jlink"
grep -q "^      jdk/bin/jlink --module-path ${module_path} --add-modules " "${recipe}" \
  || fail jlink "jlink does not read the jmods at ${module_path}"

# 4. Per tarball: one fetch of the official file with the pinned hash, into the directory of its tree.
base="https://github.com/adoptium/temurin${major}-binaries/releases/download/jdk-${version/+/%2B}"
for name in $(awk '$1 == "tarball" { print $2 }' "${pins}"); do
  [[ "${name}" =~ U-(jdk|jmods)_(x64|aarch64)_ ]]
  tree="${BASH_REMATCH[1]}"
  case "${BASH_REMATCH[2]}" in x64) arch=x86_64 ;; *) arch=aarch64 ;; esac
  expected="$(awk -v name="${name}" '$1 == "tarball" && $2 == name { print $3 }' "${pins}")"
  found="$(awk -v marker="\${{build.arch}} == '${arch}'" -v tree="${tree}" '
    function flush() { if (inside && dir == tree) { blocks++; f_uses = uses; f_uri = uri; f_sha = sha } }
    /^  - / { flush(); inside = index($0, marker) > 0; uses = uri = sha = dir = ""; next }
    /^[^ ]/ { flush(); inside = 0; next }
    inside && $1 == "uses:" { uses = $2 }
    inside && $1 == "uri:" { uri = $2 }
    inside && $1 == "expected-sha256:" { sha = $2 }
    inside && $1 == "directory:" { dir = $2 }
    END { flush(); print blocks + 0, f_uses, f_uri, f_sha }' "${recipe}")"
  read -r blocks uses uri sha <<<"${found}"
  [ "${blocks}" -eq 1 ] || fail fetch "${arch} ${tree}: ${blocks} blocks for this architecture and tree, expected one"
  [ "${uses:-}" = fetch ] || fail fetch "${arch} ${tree}: the block is not a fetch"
  [ "${uri:-}" = "${base}/${name}" ] || fail uri "${arch} ${tree}: ${uri:-nothing} is not the official tarball"
  [ "${sha:-}" = "${expected}" ] || fail tarball "${arch} ${tree}: recipe ${sha:-nothing}, PINS ${expected}"
  echo "${arch} ${tree}: tarball ${expected}"
done

# 5. The files of each JDK, as the first step checks them.
for arch in x86_64 aarch64; do
  pin() { awk -v arch="${arch}" -v file="$1" '$1 == "file" && $2 == arch && $3 == "jdk" && $4 == file { print $5 }' "${pins}"; }
  java="$(pin bin/java)" javac="$(pin bin/javac)" jvm="$(pin lib/server/libjvm.so)" modules="$(pin lib/modules)"
  [ -n "${java}" ] && [ -n "${javac}" ] && [ -n "${jvm}" ] && [ -n "${modules}" ] || fail pins "PINS lacks a file of the ${arch} JDK"
  [ "$(grep -c "^        ${arch})" "${recipe}" || true)" -eq 1 ] || fail file "${arch} jdk: expected one case line"
  grep -qxF "        ${arch}) java=${java} javac=${javac} jvm=${jvm} modules=${modules} ;;" "${recipe}" \
    || fail file "${arch} jdk: the recipe does not pin the files of PINS"
  echo "${arch}: files of the JDK"
done
echo "version ${version} (apk ${apk_version}), signer ${signer}, jmods ${module_path}"
echo "RESULT PASS"
