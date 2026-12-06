#!/bin/sh
# Check that a CPython route recipe carries exactly the source, hashes and patches of a PINS file.
#
# usage: check-recipe-pins.sh RECIPE RELEASE_DIR
#   RECIPE       pipeline/melange/image-base-python-3-NN.yaml
#   RELEASE_DIR  the directory of one release, with its PINS (e.g. pipeline/release/python3-13/v3.13.18)
#
# verify-release.sh ties PINS to the official Sigstore bundle; this ties the recipe to PINS. It
# reads text only, the recipe line by line in the layout of the image-base-python-3-NN recipes.
# The source is one tarball for every architecture, so the recipe has no conditional step.
# A release has the patches of Wolfi that its recipe applies (patches-commit and patch lines) or, when none of them applies to
# the official source, one "no-patches" line that names the patch that does not apply and says why (hunk-failed), and then
# the recipe fetches and applies none. Nothing else is accepted: a PINS without patches and without the declaration is refused.
# Prints "RESULT PASS" and exits 0, or "RESULT FAIL <code>: <reason>" and exits 1. Exit 2 is a
# usage error. The codes are stable; the contract test asserts them.
set -eu

fail() {
  echo "RESULT FAIL $1: $2"
  exit 1
}

[ "$#" -eq 2 ] || { echo "usage: check-recipe-pins.sh RECIPE RELEASE_DIR" >&2; exit 2; }
recipe="$1"
pins="${2%/}/PINS"
[ -f "${recipe}" ] && [ -f "${pins}" ] || { echo "missing ${recipe} or ${pins}" >&2; exit 2; }

hex64() { printf '%s\n' "$1" | grep -Eq '^[0-9a-f]{64}$'; }

# 1. PINS: only known lines, one version, tarball and bundle, and either patches-commit with at least one patch or one no-patches.
unknown="$(awk '!/^#/ && NF && $1 !~ /^(version|tarball|bundle|patches-commit|patch|no-patches)$/' "${pins}")"
[ -z "${unknown}" ] || fail pins "unknown line in PINS: ${unknown}"
count() { awk -v k="$1" '$1 == k' "${pins}" | wc -l | tr -d ' '; }
for key in version tarball bundle; do
  [ "$(count "${key}")" = 1 ] || fail pins "PINS must have exactly one ${key} line"
done
if [ "$(count no-patches)" = 0 ]; then
  [ "$(count patches-commit)" = 1 ] || fail pins "PINS must have exactly one patches-commit line"
  [ "$(count patch)" -ge 1 ] || fail pins "PINS has no patch line"
else
  [ "$(count no-patches)" = 1 ] && [ "$(count patches-commit)" = 0 ] && [ "$(count patch)" = 0 ] \
    || fail pins "no-patches excludes patches-commit and patch, and appears once"
  [ -z "$(awk '$1 == "no-patches" && ($3 != "hunk-failed" || $2 !~ /\.patch$/ || $2 ~ /\//)' "${pins}")" ] \
    || fail pins "no-patches must name the patch that does not apply and say hunk-failed"
fi
[ -z "$(awk '($1 == "version" || $1 == "patches-commit") && NF != 2; ($1 == "tarball" || $1 == "bundle" || $1 == "patch" || $1 == "no-patches") && NF != 3' "${pins}")" ] \
  || fail pins "a PINS line has the wrong number of fields"

version="$(awk '$1 == "version" { print $2 }' "${pins}")"
printf '%s\n' "${version}" | grep -Eq '^3\.[0-9]+\.[0-9]+$' || fail pins "malformed version ${version}"
minor="$(printf '%s\n' "${version}" | cut -d. -f2)"
tarball="$(awk '$1 == "tarball" { print $2 }' "${pins}")"
tarball_sha="$(awk '$1 == "tarball" { print $3 }' "${pins}")"
[ "${tarball}" = "Python-${version}.tar.xz" ] || fail pins "tarball ${tarball} is not Python-${version}.tar.xz"
hex64 "${tarball_sha}" || fail pins "malformed tarball hash"
[ "$(awk '$1 == "bundle" { print $2 }' "${pins}")" = "${tarball}.sigstore" ] || fail pins "the bundle is not ${tarball}.sigstore"
hex64 "$(awk '$1 == "bundle" { print $3 }' "${pins}")" || fail pins "malformed bundle hash"
commit="$(awk '$1 == "patches-commit" { print $2 }' "${pins}")"
[ "$(count no-patches)" = 1 ] || printf '%s\n' "${commit}" | grep -Eq '^[0-9a-f]{40}$' || fail pins "malformed patches-commit"
[ -z "$(awk '$1 == "patch" && ($3 !~ /^[0-9a-f]+$/ || length($3) != 64 || $2 !~ /\.patch$/ || $2 ~ /\//)' "${pins}")" ] \
  || fail pins "malformed patch line"
[ -z "$(awk '$1 == "patch" { print $2 }' "${pins}" | sort | uniq -d)" ] || fail pins "duplicate patch in PINS"

# 2. The package: name, version and page of the release.
name="$(awk '$1 == "name:" { print $2; exit }' "${recipe}")"
[ "${name}" = "image-base-python-3-${minor}" ] || fail name "package ${name}, expected image-base-python-3-${minor}"
in_recipe="$(awk '/^  version: / { gsub(/"/, "", $2); print $2; exit }' "${recipe}")"
[ "${in_recipe}" = "${version}" ] || fail version "recipe ${in_recipe}, PINS ${version}"
[ "$(grep -cxF "  url: https://www.python.org/ftp/python/${version}/" "${recipe}")" = 1 ] \
  || fail url "the url of the recipe is not the ${version} directory of python.org"

# 3. No step depends on the architecture: one source, the same fetch for x86_64 and aarch64.
if grep -Eq '^[[:space:]]*(- )?if:' "${recipe}"; then fail arch "the recipe has a conditional step"; fi
if grep -Eq '^[[:space:]]*target-architecture:' "${recipe}"; then fail arch "the recipe restricts the architectures"; fi

# 4. Every fetch, as "uri sha256 other": one block per "- uses: fetch" step.
fetches="$(awk '
  function flush() { if (inside) print (uri == "" ? "-" : uri), (sha == "" ? "-" : sha), other; inside = 0 }
  /^  - / { flush() }
  /^[^ ]/ { flush() }
  /^  - uses: fetch[[:space:]]*$/ { inside = 1; uri = ""; sha = ""; other = "none"; next }
  inside && $1 == "uri:" { uri = $2 }
  inside && $1 == "expected-sha256:" { sha = $2 }
  inside && ($1 == "expected-sha512:" || $1 == "expected-none:") { other = $1 }
  END { flush() }' "${recipe}")"
[ -n "${fetches}" ] || fail fetch "the recipe fetches nothing"
[ -z "$(printf '%s\n' "${fetches}" | awk '$3 != "none"')" ] || fail fetch "a fetch is not checked by expected-sha256 alone"
source_uri='https://www.python.org/ftp/python/${{package.version}}/Python-${{package.version}}.tar.xz'
[ "$(printf '%s\n' "${fetches}" | awk -v u="${source_uri}" '$1 == u' | wc -l | tr -d ' ')" = 1 ] \
  || fail tarball "the recipe must fetch ${source_uri} exactly once"
found="$(printf '%s\n' "${fetches}" | awk -v u="${source_uri}" '$1 == u { print $2 }')"
[ "${found}" = "${tarball_sha}" ] || fail tarball "recipe ${found}, PINS ${tarball_sha}"

prefix="https://raw.githubusercontent.com/wolfi-dev/os/${commit}/python-3.${minor}/"
printf '%s\n' "${fetches}" | while read -r uri sha other; do
  [ "${uri}" = "${source_uri}" ] && continue
  [ "$(count no-patches)" = 0 ] || fail patch "PINS declares no patches and the recipe fetches ${uri}"
  case "${uri}" in
    "${prefix}"*) ;;
    *) fail fetch "fetch outside the pinned source and patches: ${uri}" ;;
  esac
  patch="${uri#"${prefix}"}"
  expected="$(awk -v p="${patch}" '$1 == "patch" && $2 == p { print $3 }' "${pins}")"
  [ -n "${expected}" ] || fail patch "${patch} is not in PINS"
  [ "${sha}" = "${expected}" ] || fail patch "${patch}: recipe ${sha}, PINS ${expected}"
done
fetched="$(printf '%s\n' "${fetches}" | awk -v p="${prefix}" 'index($1, p) == 1 { print substr($1, length(p) + 1) }' | sort)"
[ -z "$(printf '%s\n' "${fetched}" | uniq -d)" ] || fail patch "a patch is fetched twice"
[ "${fetched}" = "$(awk '$1 == "patch" { print $2 }' "${pins}" | sort)" ] || fail patch "the fetched patches are not the patches of PINS"

# 5. The patch step applies exactly the patches of PINS, in the order of PINS.
applied="$(awk '
  /^      patches: \|[[:space:]]*$/ { inside = 1; steps++; next }
  inside && /^        [^ ]/ { print $1; next }
  inside { inside = 0 }
  END { if (steps != 1) print "STEPS " (steps + 0) }' "${recipe}")"
if [ "$(count no-patches)" = 1 ]; then
  [ "${applied}" = "STEPS 0" ] || fail patch "PINS declares no patches and the recipe has a patch step"
else
  [ "${applied}" = "$(awk '$1 == "patch" { print $2 }' "${pins}")" ] || fail patch "the patch step does not apply the patches of PINS in order"
fi

echo "source ${tarball} ${tarball_sha}"
if [ "$(count no-patches)" = 1 ]; then echo "patches none ($(awk '$1 == "no-patches" { print $2 }' "${pins}") does not apply)"; else echo "patches $(count patch) from wolfi-dev/os ${commit}"; fi
echo "version ${version}"
echo "RESULT PASS"
