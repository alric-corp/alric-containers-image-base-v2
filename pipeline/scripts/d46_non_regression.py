#!/usr/bin/env python3
"""D46 non-regression evidence of a Node.js unit: capture, cut, recalculate, verify (#255).

D46 (OWNER_DECISION 7030960347, broad reading confirmed by D59 §5, 7131656216): "Uma unidade só troca para
a rota se a versão da rota trouxer todas as correções de CVE que o pacote do Wolfi em uso já tem." The Wolfi
side is the unit's Wolfi package and the system packages the switch removes from the image (README of the
unit, "O que muda na imagem"): the official binary embeds those libraries instead.

Modes:

  capturar REPO_ROOT OUT_DIR [--unit U] [--version X.Y.Z]
      The only mode that uses the network. GETs the official sources with the collector of #215
      (tools/wolfi_monitor/fetch.Collector: https only, every redirect checked, start and end instant and the
      SHA-256 of each body in coleta.json); hosts are widened, for this process only, to the official sources
      below. The version comes from the unit's PINS, never from this file.
  recortar CAPTURE_DIR REPO_ROOT OUT_DIR [--unit U]
      Offline. Checks the capture (coleta.json, every body against its SHA-256, no future instant), checks each
      APKINDEX signature against the pinned Wolfi key (tools/wolfi_monitor/apkindex.verify) and cuts what the
      decision needs into OUT_DIR, with ORIGENS.json (URL, redirects, capture instants, SHA-256 of each
      original, signature record) and MANIFEST (sha256sum format, every file).
  recalcular SOURCES_DIR REPO_ROOT [--unit U]
      Offline. Print non-regression.json (schema 2 of the generator #255) recalculated from the sources.
  verificar SOURCES_DIR REPO_ROOT EVIDENCE [--unit U] [--originais CAPTURE_DIR]
      Offline. Check the sources, recalculate and compare bytes with EVIDENCE. With --originais, the whole cut
      is derived again from the preserved capture by recortar's own derivation (APKINDEX signatures verified
      again, every selection redone) and compared file by file and as an inventory; only the declared
      EXCECOES.json stays outside it, under its own policy.
  REPO_ROOT may be a candidate tree, read as data only: its PINS and coverage/assessment.json, and SOURCES_DIR or
  EVIDENCE when they lie inside it, are read confined to it (pipeline/recipe_generator/resolver of the trusted
  checkout: no symbolic link at any component), and the release must be one of its real v<x.y.z> directories.
  decisoes SOURCES_DIR REPO_ROOT [--unit U]
      Offline. Print the decision of every Wolfi fix, with its basis (EXCEPTED for a declared exception).
  frescor SOURCES_DIR CAPTURE_DIR [--unit U]
      Offline. Freshness rule: the evidence holds only while the signed APKINDEX entries (version and C:) and the
      secdb fixes of the closure are the ones it pins. A newer capture with any difference: RESULT STALE, exit 1,
      and the evidence must be recalculated before any automatic use.

Every mode prints one RESULT line: PASS, FAIL <reason> or STALE.

Decision of each fix the Wolfi side has (secdb version other than "0"), algorithm version 3:
  FIXED_IN_OFFICIAL  every applicable source decides "fixed": the CNA states (CVE 5 semantics, as
                     node_gate.primary_version_proof: matched rules or the default, all equal and none unknown)
                     put the embedded version unaffected; or, for a component the Node security releases
                     patched, the Node advisory's patched range holds the route's Node version; or the post-fix
                     code of the fix commit is in every compiled copy (zlib);
  NOT_COMPILED       the vulnerable file is in no build list of the copy (parsed, not searched as text);
  REGRESSION         a compiled copy has the pre-fix code, or the CNA states put the embedded version affected,
                     or the Node advisory does not cover the route's version;
  UNDETERMINED       anything else: ambiguous or unknown CNA states, a version that cannot be ordered, a Wolfi
                     fix newer than the route's version on the same release line, sources that disagree, two
                     entries of the Node index for one CVE, code neither before nor after the fix, or post-fix
                     code only where it cannot run. It never counts as fixed: unfixed_known_cves, HOLD.
Release lines (algorithm 3): a component's line is its major, and major.minor for OpenSSL (3.5 and 3.6 are two
lines). A Wolfi fix newer than the route's on the same line is never fixed (order lock). On another line of the
same major, only a CNA rule for the embedded line decides "fixed": the embedded version unaffected by a version
rule, or an affected range of that line ending at or before it; a defaultStatus alone leaves it UNDETERMINED.
Wolfi entries under version "0" (declared not affected) are not fixes. A declared exception (EXCECOES.json in the
sources, checked by the tool against the captured CNA record) takes an UNDETERMINED row out of the baseline.
"""
from __future__ import annotations

import argparse
import ast
from datetime import datetime, timezone
import base64
import hashlib
import io
import json
import os
import posixpath
from pathlib import Path
import re
import shlex
import stat
import sys
import tokenize
from urllib.parse import urlsplit

ALGORITHM = {"name": "d46_non_regression", "version": "3"}
WOLFI_ARCHES = ("x86_64", "aarch64")
SUBJECT_ARCH = {"amd64": "x86_64", "arm64": "aarch64"}
# The checkout this code runs from. Code (tools/wolfi_monitor) and trust (the pinned Wolfi key) come from here,
# never from the REPO_ROOT argument, which may be a candidate tree read as data (PINS, assessment): #255, the
# coverage_evidence class of #218 runs this tool from the protected checkout over a candidate.
TRUST_ROOT = Path(__file__).resolve().parents[2]
WOLFI_KEY = "pipeline/melange/keys/wolfi-signing.rsa.pub"
WOLFI_KEY_RECORD = "pipeline/melange/keys/wolfi-signing-key.json"
EXCEPTIONS = "EXCECOES.json"  # declared exceptions, in the sources (MANIFEST), never an official source
# An embedded component of the official binary: the CNA product names, the process.versions key, and how many
# leading numbers name one release line of it. OpenSSL keeps separate lines per major.minor (3.5 and 3.6 are
# different lines, each with its own fixes); the other components are read by the major.
_OPENSSL = {"products": ("OpenSSL",), "component": "openssl", "line": 2}
_BROTLI = {"products": ("Brotli",), "component": "brotli", "line": 1}
_CARES = {"products": ("c-ares",), "component": "ares", "line": 1}
_LIBUV = {"products": ("libuv",), "component": "uv", "line": 1}
_NGHTTP2 = {"products": ("nghttp2",), "component": "nghttp2", "line": 1}
_ICU = {"products": ("ICU", "icu4c"), "component": "icu", "line": 1}
_ZLIB = {"products": ("zlib",), "component": "zlib", "line": 1}
# Policy per unit (structural: changes only by reviewed PR). No release version is written here. "embedded" maps
# each Wolfi origin of the closure that the official binary embeds to its component.
UNITS = {
    "nodejs24": {
        "release_dir": "pipeline/release/nodejs24",
        "assessment": "pipeline/release/nodejs24/coverage/assessment.json",
        "node_line": "24",
        # The Wolfi packages that leave the image when the unit switches (README of the unit, 2026-11-19).
        "closure": (
            "nodejs-24", "openssl-4.0-libcrypto", "openssl-4.0-libssl", "openssl-provider-legacy-allowed",
            "libicu79", "icu79-data-full", "libbrotlicommon1", "libbrotlidec1", "libbrotlienc1", "c-ares",
            "libnghttp2-14", "libuv", "zlib",
        ),
        "node_origin": "nodejs-24",
        "embedded": {"openssl-4.0": _OPENSSL, "brotli": _BROTLI, "c-ares": _CARES, "libuv": _LIBUV,
                     "nghttp2": _NGHTTP2, "icu": _ICU, "zlib": _ZLIB},
    },
    "nodejs22": {
        "release_dir": "pipeline/release/nodejs22",
        "assessment": "pipeline/release/nodejs22/coverage/assessment.json",
        "node_line": "22",
        # The Wolfi packages that leave the image when the unit takes the official binary, measured with the
        # pinned apko on 2026-11-25 (docs/engineering/evidencia-d46-nodejs22.md §1), x86_64 and aarch64 alike.
        "closure": (
            "nodejs-22", "openssl-3.6-libcrypto", "openssl-3.6-libssl", "openssl-4.0-libcrypto",
            "openssl-4.0-libssl", "openssl-provider-legacy-allowed", "libicu78", "icu78-data-full",
            "libbrotlicommon1", "libbrotlidec1", "libbrotlienc1", "c-ares", "libnghttp2-14", "libuv", "zlib",
        ),
        "node_origin": "nodejs-22",
        # Two OpenSSL lines of the Wolfi: "openssl" (openssl-3.6-*) and "openssl-4.0".
        "embedded": {"openssl": _OPENSSL, "openssl-4.0": _OPENSSL, "brotli": _BROTLI, "c-ares": _CARES,
                     "libuv": _LIBUV, "nghttp2": _NGHTTP2, "icu": _ICU, "zlib": _ZLIB},
    },
}
# zlib is embedded twice: decide from the source of the tag. "gyp"/"gyp_target" name the build list of each copy
# (the GN list of deps/zlib is read through Node's GN-scraper, emulated below and pinned to its source); "linked"
# marks the copy that process.versions.zlib of the official binary must name.
ZLIB_COPIES = {
    "deps/zlib": {"header": "deps/zlib/zlib.h", "gyp": "deps/zlib/zlib.gyp", "gn": "deps/zlib/BUILD.gn",
                  "gyp_target": "zlib", "linked": True, "prefixes": ("<(ZLIB_ROOT)/", "./"), "relative_in_copy": True},
    "deps/v8/third_party/zlib": {"header": "deps/v8/third_party/zlib/zlib.h", "gyp": "tools/v8_gypfiles/v8.gyp",
                                 "gyp_target": "v8_zlib", "linked": False,
                                 "prefixes": ("<(V8_ROOT)/third_party/zlib/",), "relative_in_copy": False},
}
GN_SCRAPER = "tools/v8_gypfiles/GN-scraper.py"
GN_SCRAPER_LINES = (  # the two lines of Node's GN-scraper that _gn_sources emulates; any change: UNDETERMINED
    r"""PLAIN_SOURCE_RE = re.compile(r'\s*"([^/$].+)"\s*')""",
    r"""scraper_re = re.compile(pattern + r'\[([^\]]+)', re.DOTALL)""",
)
_PLAIN_SOURCE_RE = re.compile(r'\s*"([^/$].+)"\s*')
ZLIB_SOURCE_FIXES = {  # CVE -> (file, recognition, upstream reference)
    "CVE-2026-85091": ("gzwrite.c", ("patch", "zlib/df84af25dc1942490e1d1c899a07619152a46148.patch"),
                       "madler/zlib df84af25dc1942490e1d1c899a07619152a46148"),
    "CVE-2026-27171": ("crc32.c", ("guard", "crc32_combine_gen64", "if ( len2 < 0 ) return 0 ;"),
                       "madler/zlib v1.3.2: crc32_combine_gen64 returns 0 for len2 < 0"),
}
ZLIB_VERSION_FIXES = {  # older zlib CVEs: upstream release with the fix, file that carries the code
    "CVE-2018-25032": ("1.2.12", "deflate.c"),
    "CVE-2022-37434": ("1.2.13", "inflate.c"),
    "CVE-2023-45853": ("1.3.1", "contrib/minizip/zip.c"),
}
NODE_SOURCES = (
    "deps/zlib/zlib.h", "deps/zlib/zlib.gyp", "deps/zlib/BUILD.gn", "deps/zlib/gzwrite.c", "deps/zlib/crc32.c",
    "deps/v8/third_party/zlib/zlib.h", "tools/v8_gypfiles/v8.gyp", "deps/v8/third_party/zlib/gzwrite.c",
    "deps/v8/third_party/zlib/crc32.c", GN_SCRAPER,
)
CAPTURE_HOSTS = frozenset({"cveawg.mitre.org", "api.osv.dev", "raw.githubusercontent.com",
                           "patch-diff.githubusercontent.com"})
# Where every source of the evidence comes from (the requested URL; redirects are recorded in ORIGENS.json).
SOURCE_HOSTS = frozenset({"packages.wolfi.dev", "cveawg.mitre.org", "api.osv.dev", "api.github.com",
                          "raw.githubusercontent.com", "github.com"})
# GHSA -> CVE without the REST API of GitHub (anonymous: 60 calls an hour, a token never; #217/7371342752). An advisory
# the OSV does not publish (the unreviewed ones, mirrors of one CVE each) is read from the advisory-database repository
# as a plain file, all of them at the one commit the public Atom feed of the repository names as its head. The CVEs of
# the same secfix entry only LOCATE the file (its year and month of publication); the CVE is the record's own alias.
ADVISORY_DATABASE_HEAD = "https://github.com/github/advisory-database/commits/main.atom"
ADVISORY_DATABASE_FILE = ("https://raw.githubusercontent.com/github/advisory-database/{commit}/advisories/{folder}/"
                          "{year}/{month}/{ident}/{ident}.json")
ADVISORY_DATABASE_FOLDERS = ("unreviewed", "github-reviewed")
_GHSA_RE = re.compile(r"\AGHSA(-[0-9a-z]{4}){3}\Z")
_ATOM_COMMIT_RE = re.compile(rb"Grit::Commit/([0-9a-f]{40})<")
# The CVE 5 records come from the cvelistV5 release package the (c1) closure captured (#217, option b of the OP 1),
# never from cveawg.mitre.org (162 GETs a run, and one timeout failed the whole capture): its release answer and the
# reference of its tag are captured here, the package is the c1's copy, accepted only with the size and the SHA-256
# the release publishes, and the cut authenticates it with the c1's own rule.
CVELIST_REPO = "CVEProject/cvelistV5"
CVELIST_RELEASE_URL = f"https://api.github.com/repos/{CVELIST_REPO}/releases/tags/{{tag}}"
CVELIST_REF_URL = f"https://api.github.com/repos/{CVELIST_REPO}/git/ref/tags/{{tag}}"
_CVELIST_TAG_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")

_CVE_RE = re.compile(r"\ACVE-[0-9]{4}-[0-9]{4,}\Z")
_NUM_RE = re.compile(r"\A[0-9]+(\.[0-9]+)*\Z")
_CANONICAL_RE = re.compile(r"\A(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\Z")  # a release directory v<x.y.z>
_INSTANT_RE = re.compile(r"\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?Z\Z")


class EvidenceError(Exception):
    """The sources or the capture are missing, altered, ambiguous or from the future."""


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def dump(doc) -> bytes:
    return (json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode()


def num(version: str):
    """Numeric version tuple, or None when the version cannot be ordered (never guessed)."""
    return tuple(int(p) for p in version.split(".")) if isinstance(version, str) and _NUM_RE.fullmatch(version) else None


def instant(text: str, what: str) -> datetime:
    if not isinstance(text, str) or not _INSTANT_RE.fullmatch(text):
        raise EvidenceError(f"{what}: '{text}' is not a UTC instant")
    value = datetime.fromisoformat(text.replace("Z", "+00:00"))
    if value > datetime.now(timezone.utc):
        raise EvidenceError(f"{what}: {text} is in the future")
    return value


def unit_policy(unit: str) -> dict:
    if unit not in UNITS:
        raise EvidenceError(f"no D46 policy for unit '{unit}'")
    return UNITS[unit]


def _candidate_reader():
    """The protected resolver of the trusted checkout: what reads the tree under evaluation (REPO_ROOT, data only),
    component by component, never through a symbolic link."""
    return _trusted_module("pipeline.recipe_generator.resolver")


def release_file(repo: Path, rel: str) -> bytes:
    """A file of the release data under REPO_ROOT, confined to it: every component checked with lstat, none a
    symbolic link, a regular file at the end, opened without following a final link (resolver.read_candidate)."""
    resolver = _candidate_reader()
    try:
        data = resolver.read_candidate(repo, rel)
    except resolver.CandidatePathError as exc:
        raise EvidenceError(f"release data: {exc}") from None
    if data is None:
        raise EvidenceError(f"release data: {rel} is absent")
    return data


def _below_root(real: Path, root_id: tuple[int, int]) -> Path | None:
    """The part of the real path below REPO_ROOT, or None when no directory on it (itself included) is REPO_ROOT.
    The root is recognised by identity (device and inode), never by name: two names the system gives to one root
    (a symbolic link, a bind mount, a spelling of another case) are the same root."""
    parts = real.parts
    for j in range(1, len(parts) + 1):
        try:
            info = os.stat(Path(*parts[:j]))
        except OSError:
            return None
        if (info.st_dev, info.st_ino) == root_id:
            return Path(*parts[j:])
    return None


def candidate_input(repo: Path, path: Path, directory: bool) -> Path:
    """The path to read for SOURCES_DIR or EVIDENCE: the one the resolver checked, never the spelling received.

    The spelling is walked component by component, as given ('..' kept). From the first directory that is REPO_ROOT
    or lies inside it, recognised by identity whatever name reached it, every remaining component is checked
    literally, before any normalisation: a '..' is refused, none may be a symbolic link (the trusted resolver, like
    the release data), and the final one is never resolved. A path that never enters REPO_ROOT is the caller's own
    choice and is returned as given (its reader still never follows a final link)."""
    try:
        info = os.stat(repo)
    except OSError as exc:
        raise EvidenceError(f"release data: REPO_ROOT {repo} cannot be read ({exc.strerror})") from None
    root_id = (info.st_dev, info.st_ino)
    literal = Path(os.getcwd(), path).parts  # absolute, '..' kept: Path drops only '.' and repeated slashes
    for i in range(1, len(literal)):  # every proper prefix: the final component is never resolved
        inside = _below_root(Path(os.path.realpath(Path(*literal[:i]))), root_id)
        if inside is None:
            continue
        below = literal[i:]
        if ".." in below:
            raise EvidenceError(f"release data: {path} has a parent component ('..') inside REPO_ROOT")
        rel = Path(inside, *below).as_posix()
        resolver = _candidate_reader()
        try:
            checked = (resolver.candidate_directory if directory else resolver.candidate_path)(repo, rel)
        except resolver.CandidatePathError as exc:
            raise EvidenceError(f"release data: {exc}") from None
        if checked is None:
            raise EvidenceError(f"release data: {rel} is absent")
        return checked
    return path


def evidence_bytes(path: Path) -> bytes | None:
    """The evidence file, opened without following a final symbolic link and without blocking (a FIFO with no writer
    never holds the receipt back); None when it is not a regular file."""
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    except OSError:
        return None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        chunks = []
        while chunk := os.read(fd, 1 << 20):
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def release_versions(repo: Path, unit: str) -> list[str]:
    """The releases of the unit: the real v<x.y.z> directories of its release directory, canonical and of its Node
    line (no symbolic link at any component, as resolver.candidate_directory), oldest first."""
    policy = unit_policy(unit)
    resolver = _candidate_reader()
    try:
        base = resolver.candidate_directory(repo, policy["release_dir"])
    except resolver.CandidatePathError as exc:
        raise EvidenceError(f"release data: {exc}") from None
    if base is None:
        raise EvidenceError(f"release data: {policy['release_dir']} is absent")
    with os.scandir(base) as entries:
        names = [e.name[1:] for e in entries if e.name.startswith("v") and e.is_dir(follow_symlinks=False)
                 and _CANONICAL_RE.fullmatch(e.name[1:]) and e.name[1:].split(".")[0] == policy["node_line"]]
    return sorted(names, key=num)


def release_version(repo: Path, unit: str, version: str | None) -> str:
    """The release of the unit, from its PINS: the newest release directory, or the one asked, which must be one of
    them (never a path built from a version the enumeration does not hold)."""
    policy = unit_policy(unit)
    names = release_versions(repo, unit)
    if version is None:
        if not names:
            raise EvidenceError(f"release data: no release directory in {policy['release_dir']}")
        version = names[-1]
    elif version not in names:
        raise EvidenceError(f"release data: {version!r} is not a release directory of {unit} "
                            f"(a real v<x.y.z> directory of line {policy['node_line']})")
    pins = release_file(repo, f"{policy['release_dir']}/v{version}/PINS").decode()
    declared = re.findall(r"^version (\S+)$", pins, re.M)
    if declared != [version]:
        raise EvidenceError(f"PINS of v{version} declares {declared}")
    return version


def release_inputs(repo: Path, unit: str, version: str) -> tuple[dict, dict]:
    policy = unit_policy(unit)
    if version not in release_versions(repo, unit):
        raise EvidenceError(f"release data: {version!r} is not a release directory of {unit}")
    pins = release_file(repo, f"{policy['release_dir']}/v{version}/PINS").decode()
    binaries = {f[1]: f[2] for f in (l.split() for l in pins.splitlines()) if f and f[0] == "binary"}
    subjects = {arch: binaries[melange] for arch, melange in SUBJECT_ARCH.items()}
    assessment = json.loads(release_file(repo, policy["assessment"]))
    if {s["architecture"]: s["node_sha256"] for s in assessment["subjects"]} != subjects:
        raise EvidenceError("the coverage assessment is not bound to the bin/node of PINS")
    inventories = {s["architecture"]: s["inventory"] for s in assessment["subjects"]}
    if inventories["amd64"] != inventories["arm64"]:
        raise EvidenceError("the embedded inventory differs between architectures")
    return subjects, inventories["amd64"]


# ---------------------------------------------------------------------------------------------- capture

def _trusted_module(name: str):
    """A module of the trusted checkout (TRUST_ROOT), never of the tree under evaluation."""
    import importlib
    if str(TRUST_ROOT) not in sys.path:
        sys.path.insert(0, str(TRUST_ROOT))
    module = importlib.import_module(name)
    if not Path(module.__file__).resolve().is_relative_to(TRUST_ROOT):
        raise EvidenceError(f"{name} was loaded from {module.__file__}, not from the trusted checkout")
    return module


def _wolfi_selection(raw: dict[str, bytes], closure: tuple[str, ...]) -> tuple[dict, dict]:
    """Signature check of each APKINDEX and the newest closure block per architecture, with the code and the
    pinned key of the trusted checkout."""
    apkindex = _trusted_module("tools.wolfi_monitor.apkindex")  # #215: signed APKINDEX

    key_bytes = (TRUST_ROOT / WOLFI_KEY).read_bytes()
    if sha256(key_bytes) != json.loads((TRUST_ROOT / WOLFI_KEY_RECORD).read_text())["expected_sha256"]:
        raise EvidenceError("the pinned Wolfi key differs from its record")
    signatures, selected = {}, {}
    for arch in WOLFI_ARCHES:
        parsed = apkindex.read(raw[arch])
        check = apkindex.verify(raw[arch], parsed, key_bytes.decode())
        if not check["verified"]:
            raise EvidenceError(f"APKINDEX {arch}: {check['reason']}")
        signatures[arch] = {"verified": True, "entry": check["entry"], "algorithm": check["algorithm"],
                            "key": WOLFI_KEY, "key_sha256": sha256(key_bytes),
                            "signature_b64": base64.b64encode(parsed["signature"]["bytes"]).decode(),
                            "signed_part_sha256": sha256(raw[arch][parsed["signed_offset"]:])}
        blocks: dict[str, list[str]] = {}
        for block in re.split(r"\n\s*\n", parsed["apkindex"]):
            fields = dict(l.split(":", 1) for l in block.splitlines() if len(l) > 2 and l[1] == ":")
            if fields.get("P") in closure:
                blocks.setdefault(fields["P"], []).append(block.strip("\n") + "\n")
        for name in closure:
            if name not in blocks:
                raise EvidenceError(f"APKINDEX {arch} has no {name}")
            keyed = [(apk_key(re.search(r"^V:(.*)$", b, re.M).group(1)), b) for b in blocks[name]]
            if any(key is None for key, _ in keyed):
                raise EvidenceError(f"APKINDEX {arch}: a version of {name} cannot be ordered")
            keys = [key for key, _ in keyed]
            if len(set(keys)) != len(keys):
                raise EvidenceError(f"APKINDEX {arch}: {name} has two entries of the same version")
            selected.setdefault(arch, []).append(max(keyed)[1])
    return signatures, selected


_APK_VERSION_RE = re.compile(r"\A([0-9]+(?:\.[0-9]+)*)([a-z]?)((?:_(?:alpha|beta|pre|rc|cvs|svn|git|hg|p)[0-9]*)*)-r([0-9]+)\Z")
_APK_SUFFIX = {"alpha": -4, "beta": -3, "pre": -2, "rc": -1, "cvs": 1, "svn": 2, "git": 3, "hg": 4, "p": 5}


def apk_key(version: str):
    """Ordering of apk versions (apk-tools: numbers, letter, _suffix with its weight, -rN), or None."""
    match = _APK_VERSION_RE.fullmatch(version)
    if not match:
        return None
    suffixes = tuple((_APK_SUFFIX[s.rstrip("0123456789")], int(s[len(s.rstrip("0123456789")):] or 0))
                     for s in match.group(3).split("_")[1:])
    return (tuple(int(n) for n in match.group(1).split(".")), match.group(2), suffixes + ((0, 0),), int(match.group(4)))


class CaptureIncomplete(EvidenceError):
    """A capture that could not read every record a fix identifier needs: saved with its state, never a PASS."""


_CLOSURE = None


def _closure():
    """d41_closure.py of this checkout (by its path): the package is authenticated by the c1's own rule."""
    global _CLOSURE
    if _CLOSURE is None:
        import importlib.util
        spec = importlib.util.spec_from_file_location("d46_closure", TRUST_ROOT / "pipeline" / "scripts" / "d41_closure.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        _CLOSURE = module
    return _CLOSURE


def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        for block in iter(lambda: stream.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def _distinct_members(archive, what: str) -> list:
    """The members of a ZIP, each name once. A ZIP may hold two physical members under one name, and a read by name
    returns the last one and hides the other (#217/7384948430): such an archive is refused, whatever the bytes."""
    infos = archive.infolist()
    seen: set[str] = set()
    for info in infos:
        if info.filename in seen:
            raise EvidenceError(f"{what} holds {info.filename} twice")
        seen.add(info.filename)
    return infos


class Package:
    """The CVE 5 records of a cvelistV5 release package (an archive holding the archive of every record), read by id.
    Before any record is read, the package is refused when either archive holds a name twice, or when a CVE stands
    under two names with different bytes (#217/7384948430); each record is then read from its own member, never by
    name. The inner archive is spooled once; a refused package closes the spool."""

    def __init__(self, path: Path) -> None:
        import shutil
        import tempfile
        import zipfile
        self._spool = tempfile.TemporaryFile()
        self._zip = None
        try:
            with zipfile.ZipFile(path) as outer:
                inner = [i for i in _distinct_members(outer, "the cvelistV5 package") if i.filename.endswith(".zip")]
                if len(inner) != 1:
                    raise EvidenceError(f"the cvelistV5 package holds {len(inner)} archives, not one")
                with outer.open(inner[0]) as stream:
                    shutil.copyfileobj(stream, self._spool, 1 << 20)
            self._spool.seek(0)
            self._zip = zipfile.ZipFile(self._spool)
            self._members = {}
            repeated: dict = {}
            for info in _distinct_members(self._zip, "the archive of the cvelistV5 package"):
                match = re.search(r"(CVE-[0-9]{4}-[0-9]{4,})\.json\Z", info.filename)
                if not match:
                    continue
                cve = match.group(1)
                if cve in self._members:
                    repeated.setdefault(cve, [self._members[cve]]).append(info)
                else:
                    self._members[cve] = info
            for cve, infos in sorted(repeated.items()):  # one CVE under two names: the same bytes, or refused
                if len({self._zip.read(info) for info in infos}) > 1:
                    raise EvidenceError(f"{cve} appears twice in the cvelistV5 package with different bytes")
        except zipfile.BadZipFile as exc:
            self.close()
            raise EvidenceError(f"the cvelistV5 package is not a readable archive: {exc}") from None
        except BaseException:
            self.close()
            raise

    def record(self, cve: str) -> bytes | None:
        info = self._members.get(cve)
        return None if info is None else self._zip.read(info)

    def close(self) -> None:
        if self._zip is not None:
            self._zip.close()
        self._spool.close()


def _declare_package(local: Path, target: Path, url: str, size, published, obtained_at: str) -> dict:
    """The c1's copy of the package, accepted only with the size and the SHA-256 the release publishes for the asset
    (checked before the copy); a record of the collector's own form, as a declared copy."""
    import shutil
    if local.is_symlink() or not local.is_file():
        raise EvidenceError(f"{local} is not a regular file")
    digest = _file_sha256(local)
    if f"sha256:{digest}" != published or local.stat().st_size != size:
        raise EvidenceError(f"the local package is not the one the release publishes ({digest})")
    target.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.link(local, target)
    except OSError:
        shutil.copyfile(local, target)
    if _file_sha256(target) != digest:
        raise EvidenceError("the copy of the package differs from its source")
    return {"label": "cvelist-bulk", "kind": "cvelist-bulk", "method": "declared", "url": url, "meta": {},
            "obtained_at_declared": obtained_at, "registered_at": obtained_at, "outcome": "declared", "bytes": size,
            "sha256": digest, "file": "files/cvelist-bulk"}


def _publication_months(record) -> list[str]:
    """'YYYY-MM' of a CVE 5 record's datePublished and of the month after (an advisory published a day later)."""
    published = str(((record or {}).get("cveMetadata") or {}).get("datePublished") or "")
    match = re.match(r"\A([0-9]{4})-(0[1-9]|1[0-2])", published)
    if not match:
        return []
    year, month = int(match.group(1)), int(match.group(2))
    following = (year + 1, 1) if month == 12 else (year, month + 1)
    return [f"{year:04d}-{month:02d}", f"{following[0]:04d}-{following[1]:02d}"]


def capturar(repo: Path, out: Path, unit: str, version: str | None, cvelist_tag: str, cvelist_bulk: Path) -> None:
    """Capture every source of the evidence with the GET-only collector of #215, without a token, without the REST
    API of GitHub for the advisories and without cveawg: the CVE 5 records are read from the cvelistV5 package of the
    (c1) closure (``cvelist_tag``, the c1's copy ``cvelist_bulk``). The capture is saved in every case, with the state
    of each non-CVE identifier (``resolved``, ``not_found``, ``not_located``, ``transport_failure``, ``ambiguous``), the
    CVEs the package does not hold and ``complete``. When a fix identifier has no CVE, or a CVE the cut needs is not in
    the package, the capture is incomplete: ``CaptureIncomplete``, which the CLI ends in ``RESULT FAIL incomplete``."""
    if not isinstance(cvelist_tag, str) or not _CVELIST_TAG_RE.fullmatch(cvelist_tag):
        raise EvidenceError(f"--cvelist-tag {cvelist_tag!r} is not a tag name")
    fetch = _trusted_module("tools.wolfi_monitor.fetch")  # #215: the GET-only collector

    policy = unit_policy(unit)
    version = release_version(repo, unit, version)
    previous = fetch.ALLOWED_HOSTS
    fetch.ALLOWED_HOSTS = previous | CAPTURE_HOSTS  # this process only; the collector checks every hop
    package = None
    try:
        collector = fetch.Collector(str(out))

        def get(label: str, kind: str, url: str) -> bytes:
            record, body = collector.get(label, kind, url)
            if body is None:
                raise EvidenceError(f"{url}: {record.get('outcome')} {record.get('error', '')}")
            return body

        def read(label: str, kind: str, url: str, outcomes: list[str]) -> dict | None:
            """One record that may be absent: its outcome is kept, and an unreadable body is no record."""
            record, body = collector.get(label, kind, url)
            if body is None:
                outcomes.append(str(record.get("outcome")))
                return None
            try:
                doc = json.loads(body)
            except ValueError:
                outcomes.append("unreadable")
                return None
            outcomes.append("ok")
            return doc if isinstance(doc, dict) else None

        raw = {arch: get(f"apkindex-{arch}", "apkindex", f"https://packages.wolfi.dev/os/{arch}/APKINDEX.tar.gz")
               for arch in WOLFI_ARCHES}
        _, selected = _wolfi_selection(raw, policy["closure"])
        origins = {re.search(r"^o:(.*)$", b, re.M).group(1) for blocks in selected.values() for b in blocks}
        secdb = json.loads(get("secdb", "secdb", "https://packages.wolfi.dev/os/security.json"))
        entries = [ids for p in secdb["packages"] if p["pkg"]["name"] in origins
                   for ids in (p["pkg"].get("secfixes") or {}).values()]
        fixes = {i for p in secdb["packages"] if p["pkg"]["name"] in origins
                 for v, ids in (p["pkg"].get("secfixes") or {}).items() if v != "0" for i in ids}
        identifiers = {i for ids in entries for i in ids}
        cves = {i for i in identifiers if _CVE_RE.fullmatch(i)}
        listed: dict[str, set[str]] = {}  # a non-CVE identifier -> the CVEs of its secfix entries (they only locate)
        for ids in entries:
            for ident in ids:
                if not _CVE_RE.fullmatch(ident):
                    listed.setdefault(ident, set()).update(i for i in ids if _CVE_RE.fullmatch(i))
        # The package of the (c1) closure: its release answer and tag reference, and the c1's copy by its published digest.
        release = json.loads(get("cvelist-release", "cvelist-release", CVELIST_RELEASE_URL.format(tag=cvelist_tag)))
        get("cvelist-tag", "cvelist-tag", CVELIST_REF_URL.format(tag=cvelist_tag))
        assets = [a for a in (release.get("assets") or []) if isinstance(a, dict) and isinstance(a.get("name"), str)
                  and a["name"].endswith(_closure().CVELIST_ASSET_SUFFIX)] if isinstance(release, dict) else []
        if not isinstance(release, dict) or release.get("tag_name") != cvelist_tag or len(assets) != 1:
            raise EvidenceError(f"the release {cvelist_tag} does not publish exactly one cvelistV5 package")
        bulk = _declare_package(Path(cvelist_bulk), Path(out) / "files" / "cvelist-bulk", assets[0].get("browser_download_url"),
                                assets[0].get("size"), assets[0].get("digest"), fetch.iso(fetch.utc_now()))
        bulk["meta"] = {"tag": cvelist_tag, "asset": assets[0]["name"], "asset_size": assets[0].get("size"),
                        "asset_digest": assets[0].get("digest")}
        collector.records.append(bulk)
        package = Package(Path(out) / "files" / "cvelist-bulk")
        absent: list[str] = []

        def record_of(cve: str) -> dict | None:
            body = package.record(cve)
            if body is None:
                absent.append(cve)
                return None
            return json.loads(body)

        cna = {cve: record_of(cve) for cve in sorted(cves)}
        head: str | None = None
        head_outcome = None
        found: dict[str, list[dict]] = {}
        attempts: dict[str, dict] = {}
        for ident in sorted(identifiers - cves):
            outcomes: list[str] = []
            records = [doc for doc in [read(f"osv-{ident.lower()}", "osv", f"https://api.osv.dev/v1/vulns/{ident}", outcomes)]
                       if doc is not None]
            months: list[str] = []
            if not any(alias_cves(doc) for doc in records) and _GHSA_RE.fullmatch(ident):
                if head is None:
                    head_record, head_body = collector.get("advisory-database-head", "advisory-database-head",
                                                           ADVISORY_DATABASE_HEAD)
                    match = _ATOM_COMMIT_RE.search(head_body or b"")
                    head = match.group(1).decode() if match else ""
                    head_outcome = "ok" if match else str(head_record.get("outcome")) if head_body is None else "unreadable"
                months = sorted({m for cve in listed.get(ident, ()) for m in _publication_months(cna.get(cve))})
                if not head:
                    outcomes.append(f"advisory-database-head: {head_outcome}")
                for month in months if head else []:
                    for folder in ADVISORY_DATABASE_FOLDERS:
                        url = ADVISORY_DATABASE_FILE.format(commit=head, folder=folder, year=month[:4], month=month[5:],
                                                            ident=ident)
                        doc = read(f"adb-{ident.lower()}-{folder}-{month.replace('-', '')}", "advisory-database", url,
                                   outcomes)
                        if doc is not None and doc.get("id") == ident and alias_cves(doc):
                            records.append(doc)
                            break
                    if any(doc.get("id") == ident for doc in records if alias_cves(doc)):
                        break
            found[ident] = records
            attempts[ident] = {"outcomes": outcomes, "months": months}
            for doc in records:
                cves |= alias_cves(doc)
        resolved = alias_map(doc for docs in found.values() for doc in docs)
        states = {}
        for ident in sorted(found):
            outcomes = attempts[ident]["outcomes"]
            named = sorted({cve for doc in found.get(ident, []) for cve in alias_cves(doc)})
            state = ("resolved" if ident in resolved else "ambiguous" if len(named) > 1
                     else "transport_failure" if any(o not in ("ok", "http_404") for o in outcomes)
                     else "not_located" if _GHSA_RE.fullmatch(ident) and not attempts[ident]["months"]
                     else "not_found")
            states[ident] = {"state": state, "fix": ident in fixes, "cve": resolved.get(ident), "outcomes": outcomes}
        for cve in sorted({resolved[i] for i in found if i in resolved} - set(cna)):  # the ones the cut needs
            cna[cve] = record_of(cve)
        get("node-security-wg-core", "node-advisories",
            "https://raw.githubusercontent.com/nodejs/security-wg/main/vuln/core/index.json")
        for rel in NODE_SOURCES:
            get("node-src-" + rel.replace("/", "_").lower(), "node-source",
                f"https://raw.githubusercontent.com/nodejs/node/v{version}/{rel}")
        for cve, (_, how, _) in ZLIB_SOURCE_FIXES.items():
            if how[0] == "patch":
                commit = how[1].rsplit("/", 1)[1].removesuffix(".patch")
                get(f"zlib-{commit}", "fix-commit", f"https://github.com/madler/zlib/commit/{commit}.patch")
        # Only fixes need a CVE (identifiers under version "0" may stay unresolved), as in the cut; every CVE the cut
        # takes must be in the package.
        missing = sorted(i for i, s in states.items() if s["fix"] and s["state"] != "resolved") + sorted(set(absent))
        collector.save({"unit": unit, "release": version, "algorithm": ALGORITHM, "complete": not missing,
                        "advisory_database_commit": head or None, "cvelist_tag": cvelist_tag,
                        "cves_absent_from_the_package": sorted(set(absent)), "identifiers": states})
    finally:
        fetch.ALLOWED_HOSTS = previous
        if package is not None:
            package.close()
    if missing:
        counts = {}
        for ident in missing:
            state = states[ident]["state"] if ident in states else "not_in_the_package"
            counts[state] = counts.get(state, 0) + 1
        raise CaptureIncomplete(f"{len(missing)} fix identifiers or CVEs without a CVE record "
                                f"({', '.join(f'{k} {v}' for k, v in sorted(counts.items()))}): {missing[:10]}")


class Capture:
    """A capture of the collector, checked before any read: coleta.json, bodies, instants."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.doc = json.loads((root / "coleta.json").read_text())
        self.by_label = {}
        for record in self.doc.get("records", []):
            if record.get("outcome") == "declared":
                record = {**record, "started_at": record["obtained_at_declared"],
                          "finished_at": record["obtained_at_declared"], "declared": True}
                instant(record["registered_at"], f"{record['label']} registered_at")
            elif record.get("outcome") != "ok" or record.get("status") != 200:
                continue
            started = instant(record["started_at"], f"{record['label']} started_at")
            finished = instant(record["finished_at"], f"{record['label']} finished_at")
            if finished < started:
                raise EvidenceError(f"{record['label']}: finished before it started")
            body = self._read(record["file"])
            if sha256(body) != record["sha256"]:
                raise EvidenceError(f"{record['label']}: body differs from coleta.json")
            self.by_label[record["label"]] = record

    def _read(self, rel: str) -> bytes:
        path = self.root / rel
        if path.is_symlink() or not path.is_file() or not path.resolve().is_relative_to(self.root.resolve()):
            raise EvidenceError(f"{rel} is not a regular file of the capture")
        return path.read_bytes()

    def body(self, label: str) -> bytes:
        if label not in self.by_label:
            raise EvidenceError(f"the capture has no successful '{label}'")
        return self._read(self.by_label[label]["file"])

    def origin(self, label: str, cut: str) -> dict:
        record = self.by_label[label]
        return {"url": record["url"], "final_url": record.get("final_url"), "redirects": record.get("redirects", []),
                "started_at": record["started_at"], "captured_at": record["finished_at"],
                "original_sha256": record["sha256"], "cut": cut,
                **({"declared_copy": record["meta"].get("reader")} if record.get("declared") else {})}


def recortar(capture_dir: Path, repo: Path, out: Path, unit: str) -> None:
    files = derive_cut(Capture(capture_dir), repo, unit)
    out.mkdir(parents=True, exist_ok=False)
    for rel, data in files.items():
        target = out / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    write_manifest(out)


def derive_cut(capture: "Capture", repo: Path, unit: str) -> dict[str, bytes]:
    """Every file of the cut (ORIGENS.json included, MANIFEST not) as bytes, derived from a checked capture. The one
    derivation of recortar and of verificar --originais: a cut is checked by deriving it again, never piecewise."""
    policy = unit_policy(unit)
    version = capture.doc.get("unit") == unit and capture.doc.get("release") or None
    if not version or release_version(repo, unit, version) != version:
        raise EvidenceError("the capture does not name this unit and a release of its PINS")
    if capture.doc.get("complete", True) is not True:  # its own state, never cut around (a capture before it has none)
        missing = sorted(i for i, s in (capture.doc.get("identifiers") or {}).items()
                         if isinstance(s, dict) and s.get("fix") and s.get("state") != "resolved")
        raise EvidenceError(f"the capture declares itself incomplete: {missing[:10]}")
    files: dict[str, bytes] = {}
    origins: dict[str, dict] = {}

    def put(rel: str, data: bytes, label: str, cut: str, extra: dict | None = None) -> None:
        files[rel] = data
        origins[rel] = {**capture.origin(label, cut), **(extra or {})}

    raw = {arch: capture.body(f"apkindex-{arch}") for arch in WOLFI_ARCHES}
    signatures, selected = _wolfi_selection(raw, policy["closure"])
    for arch in WOLFI_ARCHES:
        put(f"wolfi/apkindex-{arch}.txt", "\n".join(selected[arch]).encode(), f"apkindex-{arch}",
            "the newest block of each closure package", {"signature": signatures[arch]})
    wanted = {re.search(r"^o:(.*)$", b, re.M).group(1) for blocks in selected.values() for b in blocks}
    secdb = json.loads(capture.body("secdb"))
    closure_secdb = {p["pkg"]["name"]: p["pkg"].get("secfixes") or {} for p in secdb["packages"]
                     if p["pkg"]["name"] in wanted}
    put("wolfi/secdb-closure.json", dump(closure_secdb), "secdb", "the secfixes of the closure origins")
    identifiers = {i for fixes in closure_secdb.values() for ids in fixes.values() for i in ids}
    cves = {i for i in identifiers if _CVE_RE.fullmatch(i)}
    records: dict[str, dict] = {}
    for ident in sorted(identifiers - cves):
        # Every record the capture holds for the identifier, one per folder: the OSV, a GitHub advisory of an earlier
        # capture (REST, or a declared copy), and the advisory-database file at the pinned commit (the first found).
        located = sorted(label for label in capture.by_label if label.startswith(f"adb-{ident.lower()}-"))
        for folder, labels in (("osv", [f"osv-{ident.lower()}"]), ("ghsa", [f"ghsa-{ident.lower()}", f"ghsa-gh-{ident.lower()}"]),
                               ("advisory-database", located)):
            label = next((label for label in labels if label in capture.by_label), None)
            if label is None:
                continue
            body = capture.body(label)
            record = json.loads(body)
            if folder == "advisory-database" and (not isinstance(record, dict) or record.get("id") != ident):
                raise EvidenceError(f"{label} is not the advisory {ident}")
            put(f"{folder}/{ident}.json", body, label, "full record")
            records[f"{folder}/{ident}.json"] = record
    resolved = alias_map(records.values())
    # Only fixes need a CVE: identifiers under version "0" (declared not affected) may stay unresolved.
    fix_identifiers = {i for fixes in closure_secdb.values() for v, ids in fixes.items() if v != "0" for i in ids}
    unresolved = sorted(i for i in fix_identifiers - cves if i not in resolved)
    if unresolved:
        raise EvidenceError(f"fix identifiers without a single CVE in any captured record: {unresolved}")
    cves |= {resolved[i] for i in identifiers - cves if i in resolved}
    package = None
    if "cvelist-bulk" in capture.by_label:
        # The records of the cvelistV5 package of the (c1) closure, authenticated by the c1's own rule on the captured
        # release answer, tag reference and the bytes of the package (a capture before #217 option b reads cveawg).
        for label in ("cvelist-release", "cvelist-tag"):
            if label not in capture.by_label:
                raise EvidenceError(f"the capture has the package without its '{label}'")
        problems, tag, _, _, _ = _closure().package_problems(capture.body("cvelist-release"), capture.body("cvelist-tag"),
                                                             capture.by_label["cvelist-bulk"])
        if problems:
            raise EvidenceError("the cvelistV5 package is not the one its release publishes: " + "; ".join(problems))
        for label in ("cvelist-release", "cvelist-tag"):
            put(f"cvelist/{label}.json", capture.body(label), label, "full response")
        package = Package(capture.root / capture.by_label["cvelist-bulk"]["file"])
    try:
        for cve in sorted(cves):
            if package is not None:
                label = "cvelist-bulk"
                body = package.record(cve)
                if body is None:
                    raise EvidenceError(f"{cve} is not in the cvelistV5 package {tag}")
                cut = f"record of the cvelistV5 package (tag {tag})"
            else:
                label = f"cve-{cve.lower()}"
                body = capture.body(label)
                cut = "full CVE 5 record"
            record = json.loads(body)
            if record.get("cveMetadata", {}).get("cveId") != cve:
                raise EvidenceError(f"{label} is not the record of {cve}")
            published = record["cveMetadata"].get("datePublished")
            if published and published.replace("Z", "")[:19] > capture.by_label[label]["finished_at"][:19]:
                raise EvidenceError(f"{cve} published after its capture")
            put(f"cna/{cve}.json", body, label, cut)
    finally:
        if package is not None:
            package.close()
    core = json.loads(capture.body("node-security-wg-core"))
    put("nodejs/security-wg-core.json", dump({k: v for k, v in core.items() if set(v.get("cve", [])) & cves}),
        "node-security-wg-core", "the entries that name a CVE of the closure")
    for rel in NODE_SOURCES:
        label = "node-src-" + rel.replace("/", "_").lower()
        put(f"node-v{version}/{rel}", capture.body(label), label, "full file")
    for cve, (_, how, _) in ZLIB_SOURCE_FIXES.items():
        if how[0] == "patch":
            commit = how[1].rsplit("/", 1)[1].removesuffix(".patch")
            put(how[1], capture.body(f"zlib-{commit}"), f"zlib-{commit}", "full file")
    files["ORIGENS.json"] = dump({"unit": unit, "release": version, "files": origins})
    return files


def alias_cves(doc: dict) -> set[str]:
    """CVE identifiers an OSV record (id, aliases) or a GitHub advisory (cve_id, identifiers) names."""
    names = [doc.get("id"), doc.get("cve_id")] + list(doc.get("aliases") or [])
    names += [i.get("value") for i in doc.get("identifiers") or [] if isinstance(i, dict)]
    return {n for n in names if isinstance(n, str) and _CVE_RE.fullmatch(n)}


def alias_map(records) -> dict[str, str]:
    """Identifier -> CVE, from every name each record carries (its own id and its aliases). A record with two
    CVEs, or two records that disagree, leave the identifier unresolved."""
    found: dict[str, set[str]] = {}
    for doc in records:
        cves = alias_cves(doc)
        names = [doc.get("id"), doc.get("ghsa_id")] + list(doc.get("aliases") or [])
        names += [i.get("value") for i in doc.get("identifiers") or [] if isinstance(i, dict)]
        for name in names:
            if isinstance(name, str) and not _CVE_RE.fullmatch(name):
                found.setdefault(name, set()).update(cves)
    return {name: next(iter(cves)) for name, cves in found.items() if len(cves) == 1}


def write_manifest(sources: Path) -> None:
    lines = [f"{sha256(p.read_bytes())}  {p.relative_to(sources).as_posix()}\n"
             for p in sorted(sources.rglob("*")) if p.is_file() and p.relative_to(sources).as_posix() != "MANIFEST"]
    (sources / "MANIFEST").write_text("".join(lines))


# ---------------------------------------------------------------------------------------------- sources

class Sources:
    """The cut sources, checked before any read: real directory, MANIFEST at its root, no link anywhere,
    every file listed with its digest, every capture instant a past UTC instant."""

    def __init__(self, root: Path) -> None:
        if root.is_symlink() or not root.is_dir():
            raise EvidenceError(f"{root} is not a real directory")
        self.root = root
        manifest_path = root / "MANIFEST"
        try:
            info = os.lstat(manifest_path)
        except FileNotFoundError:
            raise EvidenceError("no MANIFEST at the root of the sources") from None
        if not stat.S_ISREG(info.st_mode):
            raise EvidenceError("MANIFEST is not a regular file at the root of the sources")
        manifest = manifest_path.read_bytes()
        self.manifest_sha256 = sha256(manifest)
        listed: dict[str, str] = {}
        for line in manifest.decode().splitlines():
            digest, _, rel = line.partition("  ")
            if (not re.fullmatch(r"[0-9a-f]{64}", digest) or not rel or rel in listed or rel == "MANIFEST"
                    or rel.startswith("/") or any(p in ("", ".", "..") for p in rel.split("/"))):
                raise EvidenceError(f"malformed MANIFEST line: {line!r}")
            listed[rel] = digest
        present = set()
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            for name in dirnames + filenames:
                path = Path(dirpath) / name
                rel = path.relative_to(root).as_posix()
                mode = os.lstat(path).st_mode
                if stat.S_ISLNK(mode):
                    raise EvidenceError(f"{rel} is a symbolic link")
                if stat.S_ISREG(mode) and rel != "MANIFEST":
                    present.add(rel)
                elif not stat.S_ISREG(mode) and not stat.S_ISDIR(mode):
                    raise EvidenceError(f"{rel} is not a regular file")
        if present != set(listed):
            raise EvidenceError(f"files and MANIFEST differ: {sorted(present ^ set(listed))}")
        for rel, digest in listed.items():
            if sha256((root / rel).read_bytes()) != digest:
                raise EvidenceError(f"{rel} differs from MANIFEST")
        self.origins = self.json("ORIGENS.json")
        if EXCEPTIONS in self.origins.get("files", {}):
            raise EvidenceError(f"ORIGENS.json names {EXCEPTIONS}, which is a declaration, not a source")
        for rel, origin in self.origins.get("files", {}).items():
            if rel not in listed:
                raise EvidenceError(f"ORIGENS.json names {rel}, which is not a source")
            url = urlsplit(origin.get("url") or "")
            if url.scheme != "https" or url.hostname not in SOURCE_HOSTS:
                raise EvidenceError(f"{rel}: origin {origin.get('url')} is not an official https source")
            if instant(origin.get("started_at"), f"{rel} started_at") > instant(origin.get("captured_at"), f"{rel} captured_at"):
                raise EvidenceError(f"{rel}: captured before the request started")
            if not re.fullmatch(r"[0-9a-f]{64}", str(origin.get("original_sha256"))):
                raise EvidenceError(f"{rel}: no SHA-256 of the original")
            if str(origin.get("cut")).startswith("full") and listed[rel] != origin["original_sha256"]:
                raise EvidenceError(f"{rel}: a full copy that differs from its original")
        missing = set(listed) - set(self.origins.get("files", {})) - {"ORIGENS.json", EXCEPTIONS}
        if missing:
            raise EvidenceError(f"sources without an origin: {sorted(missing)}")

    def bytes(self, rel: str) -> bytes:
        return (self.root / rel).read_bytes()

    def json(self, rel: str):
        return json.loads(self.bytes(rel))

    def text(self, rel: str) -> str:
        return self.bytes(rel).decode()

    def has(self, rel: str) -> bool:
        return (self.root / rel).is_file()


# ---------------------------------------------------------------------------------------------- decisions

_BOUND_RE = re.compile(r"\A([0-9]+(?:\.[0-9]+)*)([a-z]*)\Z")
_COMPARATOR_RE = re.compile(r"\A(<=|>=|<|>|=)\s*(\S+)\Z")


def compare(observed: tuple, bound: str) -> int | None:
    """-1, 0 or 1 for the observed numeric version against a bound; None when it cannot be decided. A bound with
    a letter suffix (OpenSSL 1.1.1zh) is decided only when its numeric prefix differs from the observed version."""
    match = _BOUND_RE.fullmatch(bound) if isinstance(bound, str) else None
    if match is None:
        return None
    prefix = tuple(int(x) for x in match.group(1).split("."))
    width = max(len(prefix), len(observed))
    a, b = observed + (0,) * (width - len(observed)), prefix + (0,) * (width - len(prefix))
    if match.group(2) and a == b:
        return None
    return (a > b) - (a < b)


def _rule_applies(rule: dict, observed: tuple, version: str) -> bool | None:
    start, end = rule.get("version"), rule.get("lessThan", rule.get("lessThanOrEqual"))
    if "lessThan" in rule and "lessThanOrEqual" in rule:
        return None
    if end is None:
        if not isinstance(start, str):
            return None
        parts = [p.strip() for p in start.split(",")]
        comparators = [_COMPARATOR_RE.fullmatch(p) for p in parts]
        if all(comparators):  # GitHub CNA style: "< 1.19.1", ">= 1.45.0, < 1.48.0"
            results = []
            for m in comparators:
                c = compare(observed, m.group(2))
                if c is None:
                    return None
                results.append({"<": c < 0, "<=": c <= 0, ">": c > 0, ">=": c >= 0, "=": c == 0}[m.group(1)])
            return all(results)
        c = compare(observed, start)
        return None if c is None else c == 0
    if isinstance(end, str) and re.fullmatch(r"[0-9]+\.\*", end):  # "N.*": the whole line N
        return version.split(".")[0] == end[:-2]
    low = 1 if start in ("0", None) else compare(observed, start)
    high = compare(observed, end)
    if low is None or high is None:
        return None
    return low >= 0 and (high < 0 if "lessThan" in rule else high <= 0)


_CNA_IDENTITY_KEYS = {"vendor", "product", "packageName", "collectionURL", "packageURL", "repo", "cpes",
                      "defaultStatus", "versions"}


def cna_state(record: dict | None, products: tuple[str, ...], version: str) -> tuple[bool | None, str, str]:
    """CVE 5 states of the embedded version, as node_gate.primary_version_proof: (state, basis, kind).

    state True affected, False unaffected, None undecided. The matched rules of every entry of the product
    decide (or, when none matches, its defaultStatus), and they must agree. kind says what the state rests on:
      "rule"      a matched version rule;
      "default"   only the defaultStatus;
      "silent"    no record, no entry for the product, or no matched rule and no defaultStatus: another
                  source may decide;
      "ambiguous" an unknown status, states that disagree, a rule or a version that cannot be ordered, an
                  entry without rules or with platform/module conditions: nothing may decide "fixed"."""
    if record is None:
        return None, "no CNA record", "silent"
    meta = record.get("cveMetadata", {})
    if meta.get("state") != "PUBLISHED":
        return None, f"CNA record state {meta.get('state')}", "ambiguous"
    assigner = meta.get("assignerShortName")
    observed = num(version)
    if observed is None:
        return None, f"embedded version {version} cannot be ordered", "ambiguous"
    entries = [e for e in record.get("containers", {}).get("cna", {}).get("affected", [])
               if {e.get("product"), e.get("packageName")} & set(products)]
    if not entries:
        return None, f"CNA {assigner}: no product {list(products)}", "silent"
    states: list[tuple[str, str]] = []
    for entry in entries:
        rules = entry.get("versions")
        if set(entry) - _CNA_IDENTITY_KEYS:
            return None, f"CNA {assigner}: conditions {sorted(set(entry) - _CNA_IDENTITY_KEYS)}", "ambiguous"
        if not isinstance(rules, list) or not rules:
            return None, f"CNA {assigner}: product without version rules", "ambiguous"
        matched = []
        for rule in rules:
            status = rule.get("status")
            if status not in ("affected", "unaffected", "unknown"):
                return None, f"CNA {assigner}: rule status {status}", "ambiguous"
            if "changes" in rule:  # status changes inside the range: not read by this tool
                return None, f"CNA {assigner}: rule with changes", "ambiguous"
            applies = _rule_applies(rule, observed, version)
            if applies is None:
                bound = rule.get("lessThan", rule.get("lessThanOrEqual"))
                return None, f"CNA {assigner}: rule {rule.get('version')}..{bound} cannot be ordered against {version}", "ambiguous"
            if applies:
                matched.append((status, "rule"))
        if matched:
            states.extend(matched)
        elif "defaultStatus" in entry:
            states.append((entry["defaultStatus"], "default"))
        else:
            states.append(("silent", "silent"))
    statuses = {s for s, _ in states}
    if statuses == {"silent"}:
        return None, f"CNA {assigner}: {version} matches no rule and there is no defaultStatus", "silent"
    if len(statuses) != 1 or not statuses <= {"affected", "unaffected"}:
        return None, f"CNA {assigner}: states {sorted(statuses)} for {version}", "ambiguous"
    kind = "rule" if any(k == "rule" for _, k in states) else "default"
    word = statuses.pop()
    return word == "affected", f"CNA {assigner}: {version} {word} ({'version rule' if kind == 'rule' else 'defaultStatus'})", kind


def _node_range(expr, observed: tuple) -> bool | None:
    """Node security-wg ranges: 'N.x', '^x.y.z', '<x.y.z' alternatives joined by '||'; None when unreadable."""
    if not isinstance(expr, str) or not expr.strip():
        return None
    results = []
    for alt in (a.strip() for a in expr.split("||")):
        line = re.fullmatch(r"([0-9]+)\.x", alt)
        comparator = _COMPARATOR_RE.fullmatch(alt)
        if line:
            results.append(observed[0] == int(line.group(1)))
        elif alt.startswith("^") and num(alt[1:]):
            bound = num(alt[1:])
            results.append(observed[0] == bound[0] and observed >= bound)
        elif comparator and num(comparator.group(2)):
            c = compare(observed, comparator.group(2))
            results.append({"<": c < 0, "<=": c <= 0, ">": c > 0, ">=": c >= 0, "=": c == 0}[comparator.group(1)])
        else:
            return None
    return any(results)


def node_patched(entry: dict | None, node_version: str) -> tuple[bool | None, str]:
    """True when the Node advisory does not reach the route's Node version or its patched range holds it."""
    if entry is None:
        return None, "not in the Node advisories"
    if "_duplicate" in entry:
        return None, f"two Node advisories name this CVE ({', '.join(entry['_duplicate'])})"
    observed = num(node_version)
    if observed is None:
        return None, f"Node version {node_version} cannot be ordered"
    vulnerable = _node_range(entry.get("vulnerable"), observed)
    if vulnerable is None:
        return None, f"Node advisory {entry.get('_id')}: vulnerable '{entry.get('vulnerable')}' cannot be read"
    if not vulnerable:
        return True, f"Node advisory {entry.get('_id')}: {node_version} outside vulnerable {entry.get('vulnerable')}"
    patched = _node_range(entry.get("patched"), observed)
    if patched is None:
        return None, f"Node advisory {entry.get('_id')}: patched '{entry.get('patched')}' cannot be read"
    return patched, f"Node advisory {entry.get('_id')}: {'in' if patched else 'not in'} patched {entry.get('patched')}"


# --- structural zlib proofs: build lists parsed, C read as tokens without comments or #if 0 blocks.

def _gn_sources(gn: str, pattern: str) -> set[str] | None:
    """Node's GN-scraper (tools/v8_gypfiles/GN-scraper.py), line for line: the first '[' list after the pattern,
    each line that is a plain quoted path."""
    match = re.compile(pattern + r"\[([^\]]+)", re.DOTALL).search(gn)
    if not match:
        return None
    return {m.group(1) for m in map(_PLAIN_SOURCE_RE.match, match.group(1).splitlines()) if m}


_UNKNOWN = object()


class _GypUnreadable(Exception):
    pass


def _gyp_eval(expr: str, variables: dict):
    """Three-valued gyp condition: its Python value, or _UNKNOWN when it names a variable the file does not fix
    (OS, target_arch, a '%' default that configure may override)."""
    try:
        tree = ast.parse(expr, mode="eval").body
    except SyntaxError as exc:
        raise _GypUnreadable(expr) from exc

    def ev(node):
        if isinstance(node, ast.Constant) and isinstance(node.value, (str, int)):
            return node.value
        if isinstance(node, ast.Name):
            return variables.get(node.id, _UNKNOWN)
        if isinstance(node, (ast.List, ast.Tuple)):
            items = [ev(e) for e in node.elts]
            return _UNKNOWN if any(i is _UNKNOWN for i in items) else items
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            value = ev(node.operand)
            return _UNKNOWN if value is _UNKNOWN else not value
        if isinstance(node, ast.BoolOp):
            values = [ev(v) for v in node.values]
            known = [bool(v) for v in values if v is not _UNKNOWN]
            decisive = isinstance(node.op, ast.Or)  # True decides an 'or', False decides an 'and'
            if decisive in known:
                return decisive
            return _UNKNOWN if len(known) < len(values) else not decisive
        if isinstance(node, ast.Compare) and len(node.ops) == 1:
            left, right, op = ev(node.left), ev(node.comparators[0]), node.ops[0]
            if left is _UNKNOWN or right is _UNKNOWN:
                return _UNKNOWN
            if isinstance(op, (ast.Eq, ast.NotEq)):
                return (left == right) == isinstance(op, ast.Eq)
            if isinstance(op, (ast.In, ast.NotIn)) and isinstance(left, str) and isinstance(right, (str, list)):
                return (left in right) == isinstance(op, ast.In)
        raise _GypUnreadable(expr)

    return ev(tree)


def _gyp_branches(condition, variables: dict) -> list[dict]:
    """The branches of [expr, then, (expr, then)*, (else)?] a build may take: a decided expression takes its
    branch, an undecided one adds its branch and goes on (so more sources count as compiled: the safe side)."""
    if not isinstance(condition, list) or len(condition) < 2:
        raise _GypUnreadable(repr(condition))
    items, chosen = list(condition), []
    while len(items) >= 2:
        expr, then = items[0], items[1]
        if not isinstance(expr, str) or not isinstance(then, dict):
            raise _GypUnreadable(repr(condition))
        value = _gyp_eval(expr, variables)
        if value is _UNKNOWN:
            chosen.append(then)
        elif value:
            return chosen + [then]
        items = items[2:]
    if items:
        if not isinstance(items[0], dict):
            raise _GypUnreadable(repr(condition))
        chosen.append(items[0])
    return chosen


def _gyp_walk(node, variables: dict, visit) -> None:
    if isinstance(node, list):
        for item in node:
            _gyp_walk(item, variables, visit)
    elif isinstance(node, dict):
        visit(node)
        for key, value in node.items():
            if key in ("conditions", "target_conditions"):
                if not isinstance(value, list):
                    raise _GypUnreadable(key)
                for condition in value:
                    for branch in _gyp_branches(condition, variables):
                        _gyp_walk(branch, variables, visit)
            elif key != "variables":
                _gyp_walk(value, variables, visit)


def _gyp_sources(text: str, target: str | None) -> set[str] | None:
    """Every source of the target and of the targets of the same file it depends on (target None: of every
    target of the file), with what the file's target_defaults gives every target, in every branch a build may take;
    None when the file or a condition cannot be read."""
    try:
        tokens = [t for t in tokenize.generate_tokens(io.StringIO(text).readline) if t.type != tokenize.COMMENT]
        doc = ast.literal_eval(tokenize.untokenize(tokens))
        if not isinstance(doc, dict):
            return None
        variables = {k: v for k, v in (doc.get("variables") or {}).items()
                     if not k.endswith("%") and isinstance(v, (str, int))}
        targets: dict[str, list[dict]] = {}
        _gyp_walk(doc, variables, lambda d: isinstance(d.get("target_name"), str)
                  and targets.setdefault(d["target_name"], []).append(d))
        if target is not None and target not in targets:
            return None
        found: set[str] = set()
        pending, seen = [target] if target is not None else list(targets), set()

        def visit(node: dict) -> None:
            for key in ("sources", "sources+"):
                if isinstance(node.get(key), list):
                    found.update(v for v in node[key] if isinstance(v, str))
            for dep in node.get("dependencies") or []:
                if isinstance(dep, str) and dep in targets:  # a target of this file
                    pending.append(dep)

        # gyp merges target_defaults into every target of the file, also when a branch of a project condition holds
        # it (the project conditions are merged first): every target_defaults a build may take is read
        defaults: list = []
        _gyp_walk(doc, variables, lambda d: "target_defaults" in d and defaults.append(d["target_defaults"]))
        if any(not isinstance(d, dict) for d in defaults):
            return None
        if pending:
            for found_defaults in defaults:
                _gyp_walk(found_defaults, variables, visit)
        while pending:
            name = pending.pop()
            if name in seen:
                continue
            seen.add(name)
            for definition in targets.get(name, []):
                _gyp_walk(definition, variables, visit)
        return found
    except (ValueError, SyntaxError, tokenize.TokenError, _GypUnreadable, RecursionError):
        return None


def _gyp_odd_sources(text: str) -> bool:
    """Whether a 'sources' list anywhere in a gyp file (any target, any condition) is not a list of names:
    _gyp_sources keeps names only, so such an element would be dropped without a word and the list read as whole."""
    def odd(node) -> bool:
        if isinstance(node, dict):
            return any((key in ("sources", "sources+") and (not isinstance(value, list)
                                                         or not all(isinstance(v, str) for v in value)))
                       or odd(value) for key, value in node.items())
        return isinstance(node, list) and any(odd(v) for v in node)
    try:
        tokens = [t for t in tokenize.generate_tokens(io.StringIO(text).readline) if t.type != tokenize.COMMENT]
        return odd(ast.literal_eval(tokenize.untokenize(tokens)))
    except (ValueError, SyntaxError, tokenize.TokenError, RecursionError):
        return True


def _gyp_includes(text: str) -> bool:
    """Whether a gyp file includes other files (an 'includes' anywhere): gyp merges them into the file, and this
    tool does not read them, so the lists of the file alone are not the whole build list (unreadable: True)."""
    def has(node) -> bool:
        if isinstance(node, dict):
            return "includes" in node or any(has(v) for v in node.values())
        return isinstance(node, list) and any(has(v) for v in node)
    try:
        tokens = [t for t in tokenize.generate_tokens(io.StringIO(text).readline) if t.type != tokenize.COMMENT]
        return has(ast.literal_eval(tokenize.untokenize(tokens)))
    except (ValueError, SyntaxError, tokenize.TokenError, RecursionError):
        return True


def compiled_sources(src: Sources, version: str, copy: str, whole_file: bool = False) -> tuple[set[str], bool] | None:
    """(names, unresolved): the file names (relative to the copy) in the build list of the copy (whole_file: of
    every target of its gyp file), and whether an entry could not be expanded (a list variable, a script other
    than the pinned GN-scraper of the copy), so it may name any file. None when the list cannot be read."""
    info = ZLIB_COPIES[copy]
    base = f"node-v{version}/"
    gyp = src.text(base + info["gyp"])
    listed = _gyp_sources(gyp, None if whole_file else info["gyp_target"])
    if listed is None or _gyp_odd_sources(gyp):
        return None
    names: set[str] = set()
    unresolved = False
    for entry in listed:
        command = re.fullmatch(r"<!@?pymod_do_main\((.*)\)", entry, re.S)
        if command:
            # gyp: shlex.split of the arguments, then DoMain(args) of the named module.
            args = shlex.split(command.group(1))
            if len(args) == 3 and args[:2] == ["GN-scraper", "<(ZLIB_ROOT)/BUILD.gn"] and "gn" in info:
                scraper_lines = {l.strip() for l in src.text(base + GN_SCRAPER).splitlines()}
                if not set(GN_SCRAPER_LINES) <= scraper_lines:
                    return None
                gn = _gn_sources(src.text(base + info["gn"]), args[2])
                if not gn:
                    return None
                for name in gn:
                    unresolved |= not _add_name(names, name)
            else:
                unresolved = True
            continue
        prefix = next((p for p in info["prefixes"] if entry.startswith(p)), None)
        rest = entry[len(prefix):] if prefix is not None else entry  # the prefix of the copy is the only expansion read
        if re.search(r"[<>]!?@?\(", rest):  # <(v), <@(v), <!(cmd), <!@(cmd), >(v), >@(v), >!(cmd), >!@(cmd), anywhere
            unresolved = True  # an expansion this tool does not resolve
        elif prefix is not None:
            unresolved |= not _add_name(names, rest)
        elif info["relative_in_copy"]:
            unresolved |= not _add_name(names, entry)
    return names, unresolved


def _add_name(names: set[str], entry: str) -> bool:
    """Adds the path normalized inside the copy ('sub/../gzwrite.c' is gzwrite.c); a path that leaves the copy
    is not added and makes the list unresolved (False)."""
    name = posixpath.normpath(entry)
    if name.startswith(("../", "/")) or name in ("..", "."):
        return False
    names.add(name)
    return True


_C_TOKEN_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*|0[xX][0-9a-fA-F]+|[0-9]+|->|\+\+|--|<=|>=|==|!=|&&|\|\||[^\sA-Za-z0-9_]")


def _c_scan(text: str) -> tuple[list[str], list[bool]]:
    """C tokens without comments and without #if 0 blocks, and for each token whether it lies inside a
    preprocessor conditional (#if, #ifdef, #ifndef, the directive lines included): code there may not be built."""
    text = re.sub(r"/\*.*?\*/", " ", text, flags=re.S)
    text = re.sub(r"//[^\n]*", " ", text)
    tokens: list[str] = []
    conditional: list[bool] = []
    skip, depth = 0, 0
    for line in text.splitlines():
        stripped = line.strip()
        if skip:
            if re.match(r"#\s*if", stripped):
                skip += 1
            elif re.match(r"#\s*endif", stripped):
                skip -= 1
            elif skip == 1 and re.match(r"#\s*(else|elif)", stripped):
                skip = 0
            continue
        if re.fullmatch(r"#\s*if\s+0", stripped):
            skip = 1
            continue
        opens = bool(re.match(r"#\s*if", stripped))
        closes = bool(re.match(r"#\s*endif", stripped))
        found = _C_TOKEN_RE.findall(line)
        tokens.extend(found)
        conditional.extend([depth > 0 or opens or closes] * len(found))
        depth = depth + 1 if opens else max(depth - 1, 0) if closes else depth
    return tokens, conditional


def _c_tokens(text: str) -> list[str]:
    return _c_scan(text)[0]


def _positions(tokens: list[str], seq: list[str]) -> list[int]:
    return [i for i in range(len(tokens) - len(seq) + 1) if seq and tokens[i:i + len(seq)] == seq]


def _contains(tokens: list[str], seq: list[str]) -> bool:
    return bool(seq) and any(tokens[i:i + len(seq)] == seq for i in range(len(tokens) - len(seq) + 1))


def _hunk_sides(patch: str, file_name: str) -> tuple[str, str]:
    old, new, current, in_hunk = [], [], None, False
    for line in patch.splitlines():
        if line.startswith("+++ "):
            current, in_hunk = (line[6:] if line.startswith("+++ b/") else line[4:]), False
        elif line.startswith("@@"):
            in_hunk = True
        elif in_hunk and current == file_name and line[:1] in (" ", "-", "+"):
            if line[0] in (" ", "-"):
                old.append(line[1:])
            if line[0] in (" ", "+"):
                new.append(line[1:])
    if not old or not new:
        raise EvidenceError(f"the fix patch has no hunk for {file_name}")
    return "\n".join(old), "\n".join(new)


_JUMPS = ("return", "goto", "break", "continue")
_DISABLED = (["if", "(", "0", ")"], ["while", "(", "0", ")"], ["if", "(", "false", ")"], ["while", "(", "false", ")"])
_IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


def _disabled_header(tokens: list[str], end: int) -> bool:
    """tokens[:end] ends with 'if (0)' or 'while (0)' (or false), with an optional 'do' after it."""
    k = end - 1 if end > 0 and tokens[end - 1] == "do" else end
    return tokens[max(0, k - 4):k] in _DISABLED


def _dead(tokens: list[str], start: int) -> bool:
    """Code at `start` that cannot run: under 'if (0)' / 'while (0)' (directly or by an enclosing block), or after an
    unconditional return, goto, break or continue of its own block with no label in between. A reading of C by
    tokens: it can only take a FIXED away, never give one."""
    opens, depth = [], 0
    for i in range(start - 1, -1, -1):
        if tokens[i] == "}":
            depth += 1
        elif tokens[i] == "{":
            if depth:
                depth -= 1
            else:
                opens.append(i)
    if _disabled_header(tokens, start) or any(_disabled_header(tokens, b) for b in opens):
        return True
    if not opens:
        return False
    depth, jumped, statement = 0, False, []
    for i in range(opens[0] + 1, start):
        tok = tokens[i]
        if tok in ("{", "}"):
            depth += 1 if tok == "{" else -1
            statement = []
            continue
        if depth:
            continue
        prev = tokens[i - 1]
        if tok in _JUMPS and prev in (";", "{", "}"):
            jumped = True
        elif tok == ":" and (statement[:1] in (["case"], ["default"])
                             or (len(statement) == 1 and _IDENT_RE.fullmatch(statement[0]))):
            jumped = False  # a label: other paths may reach what follows
        statement = [] if tok in (";", ":") else statement + [tok]
    return jumped


def _function_spans(tokens: list[str], name: str) -> list[tuple[int, int]]:
    """(index of '{', index after '}') of every definition of the function (a call or a prototype is not
    followed by '{')."""
    spans = []
    for i in range(len(tokens) - 1):
        if tokens[i] == name and tokens[i + 1] == "(" and (i == 0 or tokens[i - 1] not in (".", "->")):
            depth, j = 0, i + 1
            while j < len(tokens):
                depth += {"(": 1, ")": -1}.get(tokens[j], 0)
                j += 1
                if depth == 0:
                    break
            if j < len(tokens) and tokens[j] == "{":
                depth, k = 0, j
                while k < len(tokens):
                    depth += {"{": 1, "}": -1}.get(tokens[k], 0)
                    k += 1
                    if depth == 0:
                        spans.append((j, k))
                        break
    return spans


def _function_bodies(tokens: list[str], name: str) -> list[list[str]]:
    return [tokens[start:end] for start, end in _function_spans(tokens, name)]


def fix_state(src: Sources, version: str, copy: str, cve: str) -> str:
    """FIXED only when the post-fix code is certainly what is built:
      patch  the post-fix side is present outside any preprocessor conditional, where it can run, and the pre-fix
             side is absent (both present, or the post-fix side only inside a conditional or after a jump or
             under 'if (0)': UNDETERMINED);
      guard  the guard is the first statement of every definition of the function, outside any preprocessor
             conditional (after a return, inside 'if (0)', '#ifdef' or a string it is not the guard)."""
    file_name, how, _ = ZLIB_SOURCE_FIXES[cve]
    tokens, conditional = _c_scan(src.text(f"node-v{version}/{copy}/{file_name}"))
    if how[0] == "patch":
        old, new = (_c_tokens(side) for side in _hunk_sides(src.text(how[1]), file_name))
        new_at, old_at = _positions(tokens, new), _positions(tokens, old)
        if old_at and not new_at:
            return "UNFIXED"
        if new_at and not old_at and any(not any(conditional[i:i + len(new)]) and not _dead(tokens, i) for i in new_at):
            return "FIXED"
        return "UNDETERMINED"
    spans = _function_spans(tokens, how[1])
    if not spans:
        return "UNDETERMINED"
    guard = _c_tokens(how[2])

    def guarded(start: int) -> bool:
        first = slice(start + 1, start + 1 + len(guard))
        return tokens[first] == guard and not any(conditional[first])

    return "FIXED" if all(guarded(start) for start, _ in spans) else "UNFIXED"


def _apkindex_entries(src: Sources, closure: tuple[str, ...]) -> dict[str, dict]:
    files = src.origins["files"]
    packages: dict[str, dict] = {}
    for arch in WOLFI_ARCHES:
        rel = f"wolfi/apkindex-{arch}.txt"
        if not files[rel].get("signature", {}).get("verified"):
            raise EvidenceError(f"{rel}: no verified signature record")
        for block in re.split(r"\n\s*\n", src.text(rel)):
            fields = dict(l.split(":", 1) for l in block.splitlines() if len(l) > 2 and l[1] == ":")
            if not fields:
                continue
            pkg = packages.setdefault(fields["P"], {"name": fields["P"], "apkindex": {}})
            for key, value in (("version", fields["V"]), ("origin", fields["o"])):
                if pkg.setdefault(key, value) != value:
                    raise EvidenceError(f"{fields['P']}: {key} differs between architectures")
            pkg["apkindex"][arch] = {"checksum": fields["C"], "index_sha256": files[rel]["original_sha256"]}
    missing = [n for n in closure if n not in packages or set(packages[n]["apkindex"]) != set(WOLFI_ARCHES)]
    if missing or set(packages) != set(closure):
        raise EvidenceError(f"the APKINDEX cut is not exactly the closure: {missing or sorted(set(packages) - set(closure))}")
    return packages


def _upstream(wolfi_version: str):
    return num(wolfi_version.rpartition("-r")[0]) if "-r" in wolfi_version else None


def decide(src: Sources, repo: Path, unit: str) -> dict:
    policy = unit_policy(unit)
    version = src.origins.get("release")
    if src.origins.get("unit") != unit or release_version(repo, unit, version) != version:
        raise EvidenceError("the sources do not name this unit and a release of its PINS")
    subjects, inventory = release_inputs(repo, unit, version)
    packages = _apkindex_entries(src, policy["closure"])
    secdb = src.json("wolfi/secdb-closure.json")
    aliases = alias_map(src.json(r) for r in src.origins["files"] if r.startswith(("osv/", "ghsa/", "advisory-database/")))
    core: dict[str, dict] = {}
    for key, entry in src.json("nodejs/security-wg-core.json").items():
        for cve in entry.get("cve", []):
            # Two entries of the Node index for one CVE: neither decides (never "the last one wins").
            core[cve] = {"_duplicate": sorted([core[cve].get("_id", "?"), key])} if cve in core else {**entry, "_id": key}
    embedded = policy["embedded"]
    rows, not_affected = [], []
    for origin in sorted({p["origin"] for p in packages.values()}):
        for wolfi_version, ids in sorted(secdb.get(origin, {}).items()):
            groups: dict[str, list[str]] = {}
            for ident in ids:
                groups.setdefault(ident if _CVE_RE.fullmatch(ident) else aliases.get(ident, ident), []).append(ident)
            for cve, names in sorted(groups.items()):
                row = {"origin": origin, "wolfi_fixed_in": wolfi_version, "id": cve, "identifiers": sorted(names)}
                if wolfi_version == "0":
                    not_affected.append(row)
                    continue
                record = src.json(f"cna/{cve}.json") if src.has(f"cna/{cve}.json") else None
                if record is not None:
                    captured = instant(src.origins["files"][f"cna/{cve}.json"]["captured_at"], f"{cve} capture")
                    for field in ("datePublished", "dateUpdated"):
                        stamp = record.get("cveMetadata", {}).get(field)
                        if stamp and instant(stamp[:19] + "Z", f"{cve} {field}") > captured:
                            raise EvidenceError(f"{cve}: {field} {stamp} is after its capture")
                if not _CVE_RE.fullmatch(cve):
                    row.update(decision="UNDETERMINED", basis="identifier without a CVE alias")
                elif origin == "zlib":
                    row.update(_decide_zlib(src, version, cve, inventory))
                elif origin == policy["node_origin"]:
                    row.update(_decide_node(record, core.get(cve), version, wolfi_version))
                elif origin in embedded and inventory.get(embedded[origin]["component"]) is not None:
                    component = embedded[origin]
                    row.update(_decide_embedded(record, core.get(cve), version, wolfi_version, component["products"],
                                                inventory[component["component"]], component["line"]))
                else:
                    row.update(decision="UNDETERMINED", basis=f"{origin} is not in the embedded inventory")
                rows.append(row)
    _apply_exceptions(src, rows, core, inventory, embedded)
    return {"packages": packages, "subjects": subjects, "release": version, "rows": rows,
            "wolfi_declared_not_affected": not_affected}


EXCEPTION_REASONS = ("cna-rejected", "foreign-product")
NODE_PRODUCTS = ("node", "Node.js", "nodejs")


def _apply_exceptions(src: Sources, rows: list[dict], core: dict, inventory: dict, embedded: dict) -> None:
    """The declared exceptions of EXCECOES.json (reviewed by PR, bound by MANIFEST). Each names one undetermined
    row and a reason this tool checks against the captured record, never against the text of the file:
      cna-rejected     the CNA record of the CVE is REJECTED;
      foreign-product  the CNA record names products and none is a component of the unit (Node, the embedded
                       components, the keys of process.versions), and the Node index does not name the CVE.
    An excepted row leaves the baseline and is listed by decisoes with its reason. An exception that does not hold,
    names a row twice, or names a row that is not UNDETERMINED (a REGRESSION, a decided row): EvidenceError."""
    if not src.has(EXCEPTIONS):
        return
    doc = src.json(EXCEPTIONS)
    if not isinstance(doc, dict) or set(doc) != {"schema", "exceptions"} or doc["schema"] != 1 \
            or not isinstance(doc["exceptions"], list):
        raise EvidenceError(f"{EXCEPTIONS}: not schema 1 with a list of exceptions")
    components = {n.lower() for n in NODE_PRODUCTS} | {k.lower() for k in inventory}
    components |= {name.lower() for c in embedded.values() for name in c["products"]}
    seen = set()
    for item in doc["exceptions"]:
        if not isinstance(item, dict) or set(item) != {"id", "origin", "wolfi_fixed_in", "reason", "note"} \
                or item["reason"] not in EXCEPTION_REASONS or not all(isinstance(v, str) and v for v in item.values()):
            raise EvidenceError(f"{EXCEPTIONS}: malformed exception {item!r}")
        key = (item["origin"], item["wolfi_fixed_in"], item["id"])
        matches = [r for r in rows if (r["origin"], r["wolfi_fixed_in"], r["id"]) == key]
        if key in seen or len(matches) != 1:
            raise EvidenceError(f"{EXCEPTIONS}: {key} names no single row, or twice")
        seen.add(key)
        row = matches[0]
        if row["decision"] != "UNDETERMINED":
            raise EvidenceError(f"{EXCEPTIONS}: {key} is {row['decision']}; only an undetermined row may be excepted")
        rel = f"cna/{item['id']}.json"
        record = src.json(rel) if src.has(rel) else None
        if record is None:
            raise EvidenceError(f"{EXCEPTIONS}: {key} has no captured CNA record")
        state = record.get("cveMetadata", {}).get("state")
        if item["reason"] == "cna-rejected":
            holds, why = state == "REJECTED", f"the CNA record is {state}"
        else:
            named = {e.get(f) for e in record.get("containers", {}).get("cna", {}).get("affected", [])
                     for f in ("product", "packageName")} - {None}
            holds = (state == "PUBLISHED" and bool(named) and all(isinstance(n, str) for n in named)
                     and not {n.lower() for n in named} & components and item["id"] not in core)
            why = f"the CNA names {sorted(map(str, named))}, none a component of the unit, and the Node index does not name it"
        if not holds:
            raise EvidenceError(f"{EXCEPTIONS}: {key} {item['reason']} does not hold ({why})")
        row.update(decision="EXCEPTED", basis=f"declared exception {item['reason']}: {why}; "
                                              f"{rel} sha256 {src.origins['files'][rel]['original_sha256']}")


def _line(version: tuple, width: int) -> tuple:
    return (version + (0,) * width)[:width]


def _order_lock(wolfi_version: str, embedded: str, width: int = 1) -> str | None:
    """A Wolfi fix that came with an upstream release newer than the route's, on the same release line (the first
    `width` numbers: the major, or major.minor for OpenSSL)."""
    upstream, observed = _upstream(wolfi_version), num(embedded)
    if upstream is None or observed is None:
        return None
    if _line(upstream, width) == _line(observed, width) and upstream > observed:
        return f"the Wolfi fix ({wolfi_version}) is newer than the route's {embedded}"
    return None


def _other_line(wolfi_version: str, embedded: str, width: int) -> str | None:
    """A Wolfi fix newer than the route's, on another release line of the same major (OpenSSL 3.6 against 3.5):
    the order lock of the major held it until algorithm 3."""
    upstream, observed = _upstream(wolfi_version), num(embedded)
    if width < 2 or upstream is None or observed is None:
        return None
    if upstream[0] == observed[0] and _line(upstream, width) != _line(observed, width) and upstream > observed:
        return ".".join(map(str, _line(observed, width)))
    return None


def explicit_line_rule(record: dict | None, products: tuple[str, ...], version: str, width: int) -> str | None:
    """The CNA rule that states the embedded release line: a rule matching the embedded version as unaffected,
    or an affected range whose upper bound is on that line, at or before the embedded version. None: the CNA is
    silent about the line (a defaultStatus alone never states it)."""
    observed = num(version)
    if record is None or observed is None:
        return None
    for entry in record.get("containers", {}).get("cna", {}).get("affected", []):
        if not {entry.get("product"), entry.get("packageName")} & set(products):
            continue
        for rule in entry.get("versions") or []:
            if not isinstance(rule, dict):
                continue
            if rule.get("status") == "unaffected" and _rule_applies(rule, observed, version):
                return f"{version} unaffected by a version rule"
            inclusive = "lessThanOrEqual" in rule
            bound = rule.get("lessThanOrEqual" if inclusive else "lessThan")
            if rule.get("status") != "affected" or ("lessThan" in rule and inclusive) or num(bound) is None:
                continue
            c = compare(observed, bound)
            if _line(num(bound), width) == _line(observed, width) and c is not None and (c > 0 if inclusive else c >= 0):
                return f"affected {rule.get('version')} to {'<=' if inclusive else '<'} {bound}"
    return None


def _decide_node(record, advisory, version: str, wolfi_version: str) -> dict:
    """Node itself: the CNA record and the Node advisory, cross-checked.

    Two sources that disagree, an ambiguous CNA without a vulnerable verdict, or a CNA "affected" that rests
    only on its defaultStatus: UNDETERMINED. A version rule of the CNA or the Node advisory saying vulnerable,
    with no source saying fixed: REGRESSION. One saying fixed and none saying vulnerable: FIXED_IN_OFFICIAL."""
    cna, cna_basis, kind = cna_state(record, NODE_PRODUCTS, version)
    node, node_basis = node_patched(advisory, version)
    basis = f"{cna_basis}; {node_basis}"
    if advisory is not None and "_duplicate" in advisory:  # the Node index contradicts itself: nothing decides
        return {"decision": "UNDETERMINED", "basis": basis, "official": version}
    lock = _order_lock(wolfi_version, version)
    verdicts = {v for v in ({True: "vulnerable", False: "fixed"}.get(cna), {False: "vulnerable", True: "fixed"}.get(node)) if v}
    if lock:
        decision, basis = "UNDETERMINED", f"{basis}; {lock}"
    elif verdicts == {"vulnerable"}:
        confirmed = node is False or (cna is True and kind == "rule")
        decision = "REGRESSION" if confirmed else "UNDETERMINED"
    elif verdicts == {"fixed"} and kind != "ambiguous":
        decision = "FIXED_IN_OFFICIAL"
    else:
        decision = "UNDETERMINED"
    return {"decision": decision, "basis": basis, "official": version}


def _decide_embedded(record, advisory, node_version: str, wolfi_version: str, products, embedded: str,
                     width: int = 1) -> dict:
    if advisory is not None:
        # The Node security release shipped the fix for this component: its range decides, not the label.
        node, basis = node_patched(advisory, node_version)
        decision = {True: "FIXED_IN_OFFICIAL", False: "REGRESSION", None: "UNDETERMINED"}[node]
        return {"decision": decision, "basis": f"patched by a Node security release: {basis}", "official": embedded}
    cna, basis, kind = cna_state(record, products, embedded)
    lock = _order_lock(wolfi_version, embedded, width)
    if cna is True and kind == "rule":
        return {"decision": "REGRESSION", "basis": basis, "official": embedded}
    if cna is True or kind == "ambiguous":
        return {"decision": "UNDETERMINED", "basis": basis, "official": embedded}
    if lock:
        return {"decision": "UNDETERMINED", "basis": f"{basis}; {lock}", "official": embedded}
    line = _other_line(wolfi_version, embedded, width)
    if line is not None:
        # Another release line of the component: only a rule of the CNA for the embedded line decides "fixed".
        stated = explicit_line_rule(record, products, embedded, width) if cna is False else None
        if stated is None:
            return {"decision": "UNDETERMINED", "official": embedded,
                    "basis": f"{basis}; the Wolfi fix ({wolfi_version}) is on another release line and the CNA "
                             f"states nothing explicit for the {line} line"}
        return {"decision": "FIXED_IN_OFFICIAL", "official": embedded,
                "basis": f"{basis}; the Wolfi fix ({wolfi_version}) is on another release line; the {line} line: {stated}"}
    if cna is False:
        return {"decision": "FIXED_IN_OFFICIAL", "basis": basis, "official": embedded}
    upstream, observed = _upstream(wolfi_version), num(embedded)
    if (wolfi_version.endswith("-r0") and upstream is not None and observed is not None
            and upstream[0] == observed[0] and upstream <= observed):
        return {"decision": "FIXED_IN_OFFICIAL", "official": embedded,
                "basis": f"{basis}; Wolfi fixed it with upstream {wolfi_version[:-3]} (-r0), embedded {embedded}"}
    return {"decision": "UNDETERMINED", "basis": basis, "official": embedded}


def zlib_version(src: Sources, version: str, copy: str) -> str | None:
    """ZLIB_VERSION of the copy's zlib.h (the header compiled with it), e.g. '1.3.2.1-motley'."""
    found = re.findall(r'^#\s*define\s+ZLIB_VERSION\s+"([^"]+)"', src.text(f"node-v{version}/{ZLIB_COPIES[copy]['header']}"), re.M)
    return found[0] if len(found) == 1 else None


def _not_compiled(src: Sources, version: str, copy: str, file_name: str) -> tuple[str, str]:
    """NOT_COMPILED only when the file is in no source list of any target of the build file, in any branch,
    and every entry of the file could be expanded."""
    whole = compiled_sources(src, version, copy, whole_file=True)
    gyp = ZLIB_COPIES[copy]["gyp"]
    if whole is None:
        return "UNDETERMINED", f"{gyp} cannot be read"
    if file_name in whole[0]:
        return "UNDETERMINED", f"{file_name} is in another target of {gyp}"
    if whole[1]:
        return "UNDETERMINED", f"{file_name} is not in the copy's target, but {gyp} has entries this tool does not expand"
    if _gyp_includes(src.text(f"node-v{version}/{gyp}")):
        return "UNDETERMINED", f"{file_name} is in no source list of {gyp}, but {gyp} includes files this tool does not read"
    return "NOT_COMPILED", f"{file_name} is in no source list of {gyp}"


def _decide_zlib(src: Sources, version: str, cve: str, inventory: dict) -> dict:
    copies = []
    for copy, info in ZLIB_COPIES.items():
        header = zlib_version(src, version, copy)
        prefix = re.fullmatch(r"([0-9]+(?:\.[0-9]+)*)(?:-[A-Za-z0-9.]+)?", header or "")
        upstream = prefix.group(1) if prefix else None
        built = compiled_sources(src, version, copy)
        reported = inventory.get("zlib")
        if info["linked"] and not (header and isinstance(reported, str)
                                   and re.fullmatch(re.escape(header) + r"(-[0-9a-f]{7,40})?", reported)):
            # The binary must report this copy: otherwise another zlib is linked and this source says nothing.
            built = None
            unbound = f"process.versions.zlib '{reported}' does not name this copy's ZLIB_VERSION '{header}'"
        else:
            unbound = None
        if unbound:
            state, basis = "UNDETERMINED", unbound
        elif cve in ZLIB_SOURCE_FIXES:
            file_name = ZLIB_SOURCE_FIXES[cve][0]
            if built is None:
                state, basis = "UNDETERMINED", "the build list of the copy cannot be read"
            elif file_name not in built[0]:
                state, basis = _not_compiled(src, version, copy, file_name)
            else:
                state = fix_state(src, version, copy, cve)
                basis = f"{file_name} compiled; {ZLIB_SOURCE_FIXES[cve][2]}"
        elif cve in ZLIB_VERSION_FIXES:
            fixed_in, file_name = ZLIB_VERSION_FIXES[cve]
            if built is None:
                state, basis = "UNDETERMINED", "the build list of the copy cannot be read"
            elif file_name not in built[0]:
                state, basis = _not_compiled(src, version, copy, file_name)
            elif num(upstream) is None:
                state, basis = "UNDETERMINED", f"upstream label '{upstream}' cannot be ordered"
            else:
                state = "FIXED" if num(upstream) >= num(fixed_in) else "UNFIXED"
                basis = f"{file_name} compiled; upstream {upstream} against the fix in {fixed_in}"
        else:
            state, basis = "UNDETERMINED", "no rule for this zlib CVE"
        copies.append({"copy": copy, "zlib_version": header, "state": state, "basis": basis})
    states = {c["state"] for c in copies}
    decision = ("REGRESSION" if "UNFIXED" in states else "UNDETERMINED" if "UNDETERMINED" in states
                else "NOT_COMPILED" if states == {"NOT_COMPILED"} else "FIXED_IN_OFFICIAL")
    return {"decision": decision, "copies": copies}


def recalcular(src: Sources, repo: Path, unit: str) -> bytes:
    result = decide(src, repo, unit)
    rows = [r for r in result["rows"] if r["decision"] != "EXCEPTED"]  # a declared exception leaves the baseline
    if any(not _CVE_RE.fullmatch(r["id"]) for r in rows):
        raise EvidenceError("a Wolfi fix has no CVE identifier; the evidence cannot list it")
    fixed = sorted({r["id"] for r in rows})
    evidence = {
        "schema_version": 2,
        "unit": unit,
        "upstream_version": result["release"],
        "subjects": result["subjects"],
        "algorithm": ALGORITHM,
        "sources_manifest_sha256": src.manifest_sha256,
        "baseline": {
            "packages": [{"name": p["name"], "version": p["version"], "origin": p["origin"],
                          "apkindex": dict(sorted(p["apkindex"].items()))}
                         for p in (result["packages"][n] for n in unit_policy(unit)["closure"])],
            "fixed_cves": fixed,
            "empty_reason": None if fixed else "the secdb of the closure lists no fix at the versions in use",
        },
        "candidate_fixed_cves": sorted({r["id"] for r in rows if r["decision"] in ("FIXED_IN_OFFICIAL", "NOT_COMPILED")}),
        "unfixed_known_cves": sorted({r["id"] for r in rows if r["decision"] in ("REGRESSION", "UNDETERMINED")}),
    }
    return dump(evidence)


def check_originals(src: Sources, capture_dir: Path, repo: Path, unit: str) -> None:
    """The sources are the cut of the preserved capture: the whole cut is derived again by recortar's own
    derivation (APKINDEX signatures verified again with the trusted key, every selection redone: the closure
    secfixes, the Node advisories, the records, the copies, ORIGENS.json) and compared file by file and as an
    inventory. The only file outside the derivation is the declared EXCECOES.json, which keeps its own policy
    (reviewed by PR, bound by MANIFEST, each exception checked against its captured record by decide)."""
    expected = derive_cut(Capture(capture_dir), repo, unit)
    present = {p.relative_to(src.root).as_posix() for p in src.root.rglob("*")
               if p.is_file() and p.relative_to(src.root).as_posix() not in ("MANIFEST", EXCEPTIONS)}
    if present != set(expected):
        raise EvidenceError(f"the sources are not the cut of the preserved capture: "
                            f"missing {sorted(set(expected) - present)}, extra {sorted(present - set(expected))}")
    for rel in sorted(expected):
        if src.bytes(rel) != expected[rel]:
            raise EvidenceError(f"{rel}: not the cut of the preserved original")


def frescor(src: Sources, capture_dir: Path, repo: Path, unit: str) -> list[str]:
    """Differences between the evidence's Wolfi side and a newer capture (empty: still fresh)."""
    capture = Capture(capture_dir)
    raw = {arch: capture.body(f"apkindex-{arch}") for arch in WOLFI_ARCHES}
    _, selected = _wolfi_selection(raw, unit_policy(unit)["closure"])
    diffs = [f"APKINDEX {arch} closure entries changed" for arch in WOLFI_ARCHES
             if src.text(f"wolfi/apkindex-{arch}.txt") != "\n".join(selected[arch])]
    secdb = json.loads(capture.body("secdb"))
    origins = set(src.json("wolfi/secdb-closure.json"))
    current = {p["pkg"]["name"]: p["pkg"].get("secfixes") or {} for p in secdb["packages"] if p["pkg"]["name"] in origins}
    if current != src.json("wolfi/secdb-closure.json"):
        diffs.append("secdb fixes of the closure changed")
    return diffs


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="d46_non_regression", description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="mode", required=True)
    for name, args in (("capturar", ("repo", "out")), ("recortar", ("capture", "repo", "out")),
                       ("recalcular", ("sources", "repo")), ("decisoes", ("sources", "repo")),
                       ("verificar", ("sources", "repo", "evidence")), ("frescor", ("sources", "capture", "repo"))):
        p = sub.add_parser(name)
        for arg in args:
            p.add_argument(arg, type=Path)
        p.add_argument("--unit", default="nodejs24")
        if name == "capturar":
            p.add_argument("--version", default=None)
            p.add_argument("--cvelist-tag", required=True, help="the cvelistV5 release the (c1) closure captured")
            p.add_argument("--cvelist-bulk", type=Path, required=True,
                           help="the c1's copy of its package, accepted only with the size and SHA-256 its release publishes")
        if name == "verificar":
            p.add_argument("--originais", type=Path, default=None)
            p.add_argument("--json", action="store_true",
                           help="one closed JSON line instead of the RESULT line (for the #218 verifier)")
    args = parser.parse_args(argv)
    if args.mode == "verificar" and args.json:
        return _verificar_json(args)
    try:
        if args.mode == "capturar":
            try:
                capturar(args.repo, args.out, args.unit, args.version, args.cvelist_tag, args.cvelist_bulk)
            except CaptureIncomplete as exc:  # saved with the state of each identifier (coleta.json), never a PASS
                print(f"RESULT FAIL incomplete: {exc}")
                return 1
            print(f"RESULT PASS captured into {args.out}")
            return 0
        if args.mode == "recortar":
            recortar(args.capture, args.repo, args.out, args.unit)
            print(f"RESULT PASS sources_manifest_sha256={sha256((args.out / 'MANIFEST').read_bytes())}")
            return 0
        src = Sources(candidate_input(args.repo, args.sources, directory=True))
        if args.mode == "decisoes":
            sys.stdout.write(dump(decide(src, args.repo, args.unit)).decode())
            return 0
        if args.mode == "frescor":
            diffs = frescor(src, args.capture, args.repo, args.unit)
            print("RESULT STALE " + "; ".join(diffs) if diffs else "RESULT PASS fresh")
            return 1 if diffs else 0
        recalculated = recalcular(src, args.repo, args.unit)
        if args.mode == "recalcular":
            sys.stdout.write(recalculated.decode())
            return 0
        if args.originais is not None:
            check_originals(src, args.originais, args.repo, args.unit)
        if not os.path.lexists(args.evidence):
            args.evidence.lstat()  # absent: the FileNotFoundError of before, one RESULT line
        evidence = evidence_bytes(candidate_input(args.repo, args.evidence, directory=False))
        if evidence is None:
            raise EvidenceError(f"{args.evidence} is not a regular file (a symbolic link is never followed)")
        if evidence != recalculated:
            print("RESULT FAIL evidence-differs: the recalculation does not reproduce the evidence bytes")
            return 1
        print(f"RESULT PASS sha256={sha256(recalculated)} sources_manifest_sha256={src.manifest_sha256}")
        return 0
    except EvidenceError as exc:
        print(f"RESULT FAIL sources: {exc}")
        return 1
    except Exception as exc:  # noqa: BLE001 - every failure ends in one RESULT line
        print(f"RESULT FAIL internal: {type(exc).__name__}: {exc}")
        return 1


def _verificar_json(args) -> int:
    """verificar for a machine consumer: exactly one JSON line with sorted keys. Exit 0 only when the sources
    recalculate to exactly the evidence bytes ("reproduced"); a reproduced evidence may still list regressions,
    which the consumer holds (D46): exit 0 says "the evidence is the recalculation", never "no regression"."""
    doc = {"result": "FAIL", "code": "internal", "unit": args.unit, "version": None, "evidence_sha256": None,
           "sources_manifest_sha256": None, "algorithm": ALGORITHM, "regressions": [], "unfixed_known_cves": [],
           "differences": []}
    try:
        for label, path, code in (("sources", args.sources, "sources-missing"), ("evidence", args.evidence, "evidence-missing")):
            if path.is_symlink() or not path.exists():
                raise _Missing(code, f"{label} {path} is absent")
        sources = candidate_input(args.repo, args.sources, directory=True)
        evidence_path = candidate_input(args.repo, args.evidence, directory=False)
        src = Sources(sources)
        doc.update(version=src.origins.get("release"), sources_manifest_sha256=src.manifest_sha256)
        result = decide(src, args.repo, args.unit)
        recalculated = recalcular(src, args.repo, args.unit)
        if args.originais is not None:
            check_originals(src, args.originais, args.repo, args.unit)
        evidence = json.loads(recalculated)
        doc.update(evidence_sha256=sha256(recalculated), unfixed_known_cves=evidence["unfixed_known_cves"],
                   regressions=sorted({r["id"] for r in result["rows"] if r["decision"] == "REGRESSION"}))
        given = evidence_bytes(evidence_path)
        if given is None:
            raise EvidenceError(f"{args.evidence} is not a regular file (a symbolic link is never followed)")
        if given != recalculated:
            doc.update(code="differs", differences=["the recalculation does not reproduce the evidence bytes"])
        else:
            doc.update(result="PASS", code="reproduced")
    except _Missing as exc:
        doc.update(code=exc.code, differences=[str(exc)])
    except EvidenceError as exc:
        doc.update(code="sources", differences=[str(exc)])
    except Exception as exc:  # noqa: BLE001 - one closed line, whatever happens
        doc.update(differences=[f"{type(exc).__name__}: {exc}"])
    sys.stdout.write(json.dumps(doc, sort_keys=True, ensure_ascii=True, separators=(",", ":")) + "\n")
    return 0 if doc["result"] == "PASS" else 1


class _Missing(Exception):
    def __init__(self, code: str, reason: str) -> None:
        super().__init__(reason)
        self.code = code


if __name__ == "__main__":
    raise SystemExit(main())
