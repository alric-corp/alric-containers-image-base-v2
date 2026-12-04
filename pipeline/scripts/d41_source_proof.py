#!/usr/bin/env python3
"""D41 source proof by copy (#217, slice (c3)): a proposal per advisory and per copy, never the assessment.

The closure of slice (c1) leaves zlib (class C) INCONCLUSIVE and three components AFFECTED only by a version rule of
the VulnCheck CNA (icu CVE-2026-137326, nghttp2 CVE-2026-58055, sqlite CVE-2026-119586). This tool decides those
advisories from the bytes of the official Node source of each approved release, copy by copy, in the file the build
compiles (docs/engineering/evidencia-d41-d46-automatica.md §1.3, class C):

- a fix commit the CVE 5 record cites (github.com/<repo>/commit/<sha>, chromium.googlesource.com/chromium/src/+/<sha>):
  every hunk of every C file it changes, the side before the fix or the side after it, in the copy;
- otherwise, the code the record cites at a tag or commit (github.com/<repo>/blob/<ref>/<path>#L<a>-L<b>);
- otherwise, for zlib, the recognition d46_non_regression already applies (its ZLIB_SOURCE_FIXES "guard");
- a record with none of these, or text only, is not interpreted: UNDETERMINED.

Per copy: FIXED (every changed hunk has the post-fix side where it can run and not the pre-fix side), UNFIXED (the
pre-fix side only), PRESENT (the cited code is in the compiled copy), ABSENT (no affected file is in the copy, in its
build list or, for an amalgamation, in its file list) or UNDETERMINED. Per advisory: AFFECTED with any UNFIXED or
PRESENT copy, NOT_AFFECTED only when every copy is FIXED or ABSENT, UNDETERMINED otherwise. Only NOT_AFFECTED takes an
advisory away, and only with bytes: without proof, an AFFECTED of (c1) stays.

Modes (each prints one RESULT line):

  capturar OUT [--units nodejs22,nodejs24] [--local LABEL=PATH ...]
      The only mode that uses the network (GET, no token). With the collector of #215, hosts widened for this process
      only: the official node-v<version>.tar.xz of each unit; the cvelistV5 release package pinned below (tag, commit,
      size and SHA-256), streamed with every hop checked; then, for the advisories in scope, every fix patch by commit
      and every cited file at the commit its tag resolves to. --local registers a copy read earlier, accepted only
      for the Node sources and the package, whose SHA-256 is known before the read.
  recortar CAPTURE OUT
      Offline. Checks the capture: each Node source against the SHASUMS256.txt approved in this checkout, the package
      against the pinned digest and size, every other body against coleta.json. Derives the advisories in scope from
      the package, and cuts the records, the patches, the cited files and, from each Node source, the files the
      decision reads with the inventory of each copy (LISTA.json). ORIGENS.json and MANIFEST.
  verificar SOURCES CAPTURE
      Offline. The cut is derived again from the capture and compared file by file and as an inventory.
  decidir SOURCES [--json]
      Offline. The proposal; approval is the constant "none". v8 stays INCONCLUSIVE.

The releases, their inventories and SHASUMS256.txt come from the checkout this script runs from (d46_non_regression's
confined readers), never from a candidate. The zlib advisories are every record of the package whose CNA names the
product zlib of zlib/madler, or whose CNA names no product (n/a) and cites github.com/madler/zlib.
"""
from __future__ import annotations

import argparse
import ast
import base64
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import posixpath
import re
import shutil
import sys
import tarfile
import tempfile
import tokenize
import zipfile

HERE = Path(__file__).resolve().parent
TRUST_ROOT = HERE.parents[1]
ALGORITHM = {"name": "d41_source_proof", "version": "1"}
PROPOSAL_SCHEMA = "node-d41-source-proof-proposal-v1"
UNITS = ("nodejs22", "nodejs24")

# The cvelistV5 release package of the (c1) closure (coordination 7296094120): a reviewed constant. A newer package is
# a change of this file; the proof is valid for the sources it cites.
CVELIST = {"repo": "CVEProject/cvelistV5", "tag": "cve_2026-11-30_2300Z",
           "commit": "6233d6226bc7e051298206d245205cc95c7a5148",
           "asset": "2026-11-30_all_CVEs_at_midnight.zip.zip", "bytes": 676424176,
           "sha256": "417a76d5daf7e3023b6fef2866851baba2282124697a2d25349959d9a5aec3d9"}
CVELIST_URL = f"https://github.com/{CVELIST['repo']}/releases/download/{CVELIST['tag']}/{CVELIST['asset']}"
CVELIST_TAG_URL = f"https://api.github.com/repos/{CVELIST['repo']}/git/ref/tags/{CVELIST['tag']}"
CVELIST_MAX_BYTES = 1536 * 1024 * 1024
# Since #217/7376027022 the capture takes the release the (c1) closure takes, authenticated the same way (its release
# answer, the reference of its tag, the published SHA-256 of the package): the newest one, or the one --cvelist-tag
# names (the producer of the single capture names the c1's). A capture of the pinned package above derives as before.
CVELIST_LATEST_URL = f"https://api.github.com/repos/{CVELIST['repo']}/releases/latest"
CVELIST_RELEASE_URL = f"https://api.github.com/repos/{CVELIST['repo']}/releases/tags/{{tag}}"
CVELIST_REF_URL = f"https://api.github.com/repos/{CVELIST['repo']}/git/ref/tags/{{tag}}"
_CVELIST_TAG_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
NODE_SOURCE_URL = "https://nodejs.org/dist/v{version}/node-v{version}.tar.xz"
CAPTURE_HOSTS = frozenset({"nodejs.org", "api.github.com", "github.com", "objects.githubusercontent.com",
                           "release-assets.githubusercontent.com", "patch-diff.githubusercontent.com",
                           "raw.githubusercontent.com", "chromium.googlesource.com"})
C_SUFFIXES = (".c", ".h", ".cc", ".cpp", ".cxx", ".hh", ".hpp", ".inc", ".c.in")  # sqlite's shell.c.in is C
HEADER_SUFFIXES = (".h", ".hh", ".hpp", ".inc")

# The components of this slice: the copies in the Node source, how the build selects their files ("zlib": the gyp/GN
# reading of d46_non_regression; a gyp file and target; a gyp file and target that select an amalgamation; None: no
# build list is read, every C file present counts as built and absence is never claimed),
# and the upstream repositories a reference may name, each with the prefix that maps an upstream path into a copy.
COMPONENTS = {
    "zlib": {"copies": ("deps/zlib", "deps/v8/third_party/zlib"), "build": ("zlib",),
             "repos": {("github", "madler/zlib"): "", ("googlesource", "chromium/src"): "third_party/zlib/"}},
    "nghttp2": {"copies": ("deps/nghttp2",), "build": ("gyp", "deps/nghttp2/nghttp2.gyp", "nghttp2"),
                "repos": {("github", "nghttp2/nghttp2"): ""}},
    "sqlite": {"copies": ("deps/sqlite",), "build": ("amalgamation", "deps/sqlite/sqlite.gyp", "sqlite", "deps/sqlite/sqlite3.c"),
               "repos": {("github", "sqlite/sqlite"): ""}},
    "icu": {"copies": ("deps/icu-small",), "build": None, "repos": {("github", "unicode-org/icu"): "icu4c/"}},
}
# The AFFECTED of (c1) that rest on a VulnCheck version rule only (#331, fechamento-d41-node.md §2.1).
FINDINGS = {"icu": ("CVE-2026-137326",), "nghttp2": ("CVE-2026-58055",), "sqlite": ("CVE-2026-119586",)}
# Files of the Node source every decision reads, besides those the references name (zlib: d46's NODE_SOURCES).
BUILD_FILES = ("deps/nghttp2/nghttp2.gyp", "deps/sqlite/sqlite.gyp", "deps/sqlite/sqlite3.c")

_COMMIT_GH = re.compile(r"https://github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)/commit/([0-9a-f]{40})(?:\.patch)?/?")
_COMMIT_GS = re.compile(r"https://chromium\.googlesource\.com/(chromium/src)/\+/([0-9a-f]{40})/?")
_BLOB_GH = re.compile(r"https://github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)/blob/([A-Za-z0-9_.-]+)/([^#?]+)"
                      r"#L([0-9]+)(?:-L([0-9]+))?")
_HUNK = re.compile(r"@@ -[0-9]+(?:,([0-9]+))? \+[0-9]+(?:,([0-9]+))? @@")
_MARKER = re.compile(r"^/\*+ Begin file (\S+) \*+/$", re.M)
_SHA40 = re.compile(r"[0-9a-f]{40}")


class ProofError(Exception):
    """A source is missing, altered, truncated or unreadable."""


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def dump(doc) -> bytes:
    return (json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode()


def _trusted(name: str, rel: str):
    """A module of the checkout this script runs from, by path (never of a tree under evaluation)."""
    spec = importlib.util.spec_from_file_location(name, TRUST_ROOT / rel)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


_D46 = None


def d46():
    global _D46
    if _D46 is None:
        _D46 = _trusted("d41_source_proof_d46", "pipeline/scripts/d46_non_regression.py")
    return _D46


def _source_of(manifest: str, unit: str, version: str) -> str:
    found = re.findall(rf"^([0-9a-f]{{64}})  node-v{re.escape(version)}\.tar\.xz$", manifest, re.M)
    if len(found) != 1:
        raise ProofError(f"SHASUMS256.txt of {unit} v{version} does not list node-v{version}.tar.xz once")
    return found[0]


def unit_release(unit: str, candidate: dict | None = None) -> tuple[str, str, dict]:
    """(Node version, SHA-256 of node-v<version>.tar.xz in the approved SHASUMS256.txt, inventory) of the approved
    release of ``unit`` in this checkout; with ``candidate``, of that candidate (``candidate_release``)."""
    if candidate is not None:
        return candidate_release(unit, candidate)
    tool = d46()
    version = tool.release_version(TRUST_ROOT, unit, None)
    _, inventory = tool.release_inputs(TRUST_ROOT, unit, version)
    manifest = tool.release_file(TRUST_ROOT, f"{tool.unit_policy(unit)['release_dir']}/v{version}/SHASUMS256.txt").decode()
    return version, _source_of(manifest, unit, version), inventory


_GATE = None


def node_gate():
    global _GATE
    if _GATE is None:
        _GATE = _trusted("d41_source_proof_node_gate", "pipeline/scripts/node_gate.py")
    return _GATE


_CLOSURE = None


def closure():
    """d41_closure.py of this checkout: the package of the c3 is the c1's, authenticated by its very rule."""
    global _CLOSURE
    if _CLOSURE is None:
        _CLOSURE = _trusted("d41_source_proof_closure", "pipeline/scripts/d41_closure.py")
    return _CLOSURE


def candidate_inventory(unit: str, candidate: dict) -> tuple[str, dict, dict]:
    """(Node version, inventory, binding) of a candidate release: the code of this checkout (TRUST_ROOT), the tree under
    evaluation only as data. ``candidate`` names the unit, ``repo`` (the candidate tree), ``version`` (a real
    v<version> directory of it whose PINS declares it) and ``medicao`` (the measurement of node_gate.py medir). The
    inventory is the measured one, bound to that PINS by its SHA-256 and its executables; the candidate's own
    assessment is never read. Anything missing or another is refused (ProofError), never read in part."""
    if not isinstance(candidate, dict) or candidate.get("unit") != unit:
        raise ProofError(f"the candidate is not of {unit}")
    repo, version, medicao = (candidate.get(key) for key in ("repo", "version", "medicao"))
    if repo is None or not isinstance(version, str) or medicao is None:
        raise ProofError("a candidate needs --repo, --version and --medicao")
    tool, gate = d46(), node_gate()
    repo = Path(repo)
    if repo.is_symlink() or not repo.is_dir():
        raise ProofError("the candidate tree is a link or not a directory: it is never followed")
    if repo.resolve() == TRUST_ROOT.resolve():
        raise ProofError("the candidate tree is the trusted checkout: without --repo the approved release is read")
    try:
        version = tool.release_version(repo, unit, version)  # a real v<version> directory of REPO, PINS declares it
        pins = tool.release_file(repo, f"{tool.unit_policy(unit)['release_dir']}/v{version}/PINS")
    except tool.EvidenceError as exc:
        raise ProofError(f"candidate: {exc}") from None
    try:
        raw = gate.plain_file(Path(medicao))  # the bytes the binding names: read before and after, never through a link
        measured, measured_version, by_arch, inventory, _ = gate.measurement_of(unit, Path(medicao))
        pinned_version, pinned_tarballs, pinned_binaries = gate.release_pins(pins.decode())
        if gate.plain_file(Path(medicao)) != raw:
            raise ValueError("it changed while it was read")
    except (ValueError, KeyError, TypeError, OSError) as exc:
        raise ProofError(f"the measurement of the candidate cannot be read: {exc}") from None
    if measured_version != version or pinned_version != version:
        raise ProofError(f"the measurement ({measured_version}) is not of the candidate v{version}")
    if measured.get("pins_sha256") != sha256(pins):
        raise ProofError("the measurement is not of the PINS of the candidate")
    for arch in sorted(gate.ARCHES):  # measurement_of gives exactly one subject per architecture
        subject = by_arch[arch]
        # the official tarball of this version and architecture: its name never comes from the subject, and the PINS lists it
        name = f"node-v{version}-linux-{gate.PLATFORMS[arch]}.tar.xz"
        if (name not in pinned_tarballs or subject.get("tarball") != name
                or subject.get("tarball_sha256") != pinned_tarballs[name]
                or subject.get("node_sha256") != pinned_binaries[gate.ARCHES[arch]]):
            raise ProofError(f"{arch}: the measurement is not of the executables of the PINS of the candidate ({name})")
    return version, dict(inventory), {"pins_sha256": sha256(pins), "medicao_sha256": sha256(raw)}


def _trust_commit() -> str:
    import subprocess
    done = subprocess.run(["git", "-C", str(TRUST_ROOT), "rev-parse", "HEAD"], capture_output=True, text=True,
                          env={k: v for k, v in os.environ.items() if not k.startswith("GIT_")})
    commit = done.stdout.strip()
    if done.returncode or not re.fullmatch("[0-9a-f]{40}", commit):
        raise ProofError("the trusted checkout has no commit: the keys of a candidate cannot be read")
    return commit


def verified_manifest(unit: str, repo: Path, version: str, pins: bytes) -> str:
    """The SHASUMS256.txt of the candidate, only once its detached signature is valid under the keys of the trust
    commit of this checkout, by the producer's own verifier (never the keys of the tree under evaluation)."""
    tool = d46()
    rel = f"{tool.unit_policy(unit)['release_dir']}/v{version}"
    try:
        manifest = tool.release_file(repo, f"{rel}/SHASUMS256.txt")
        signature = tool.release_file(repo, f"{rel}/SHASUMS256.txt.sig")
    except tool.EvidenceError as exc:
        raise ProofError(f"candidate: {exc}") from None
    resolver = tool._trusted_module("pipeline.recipe_generator.resolver")
    crypto = tool._trusted_module("pipeline.recipe_generator.crypto")
    models = tool._trusted_module("pipeline.recipe_generator.models")
    try:
        trust = resolver.load_trust_policy(git_dir=TRUST_ROOT, trust_commit=_trust_commit(), unit=unit)
        crypto.verify_manifest_signature(trust=trust, pins_text=pins.decode(), manifest_bytes=manifest, signature_bytes=signature)
    except models.RecipeGenerationError as exc:
        raise ProofError(f"the SHASUMS256.txt of the candidate is not proven: {exc.code}: {exc.message}") from None
    return manifest.decode()


def candidate_release(unit: str, candidate: dict) -> tuple[str, str, dict]:
    """(Node version, SHA-256 of node-v<version>.tar.xz in the candidate's signed SHASUMS256.txt, measured inventory)."""
    version, inventory, _ = candidate_inventory(unit, candidate)
    tool = d46()
    pins = tool.release_file(Path(candidate["repo"]), f"{tool.unit_policy(unit)['release_dir']}/v{version}/PINS")
    return version, _source_of(verified_manifest(unit, Path(candidate["repo"]), version, pins), unit, version), inventory


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9._-]+", "-", text.lower()).strip("-.")


def patch_label(host: str, repo: str, commit: str) -> str:
    return f"patch-{host}-{_slug(repo)}-{commit}"


def ref_label(repo: str, ref: str) -> str:
    return f"ref-{_slug(repo)}-{_slug(ref)}"[:110]


def cited_label(repo: str, commit: str, path: str) -> str:
    return f"cited-{_slug(repo)}-{commit}-{sha256(path.encode())[:16]}"


def references(component: str, record: dict) -> dict:
    """The fix commits and the cited C code of a CVE 5 record, kept only for the component's repositories."""
    repos = COMPONENTS[component]["repos"]
    commits, cited = set(), set()
    for ref in record.get("containers", {}).get("cna", {}).get("references", []) or []:
        url = ref.get("url") if isinstance(ref, dict) else None
        if not isinstance(url, str):
            continue
        for host, pattern in (("github", _COMMIT_GH), ("googlesource", _COMMIT_GS)):
            match = pattern.fullmatch(url)
            if match and (host, match.group(1)) in repos:
                commits.add((host, match.group(1), match.group(2)))
        match = _BLOB_GH.fullmatch(url)
        if match and ("github", match.group(1)) in repos and match.group(3).endswith(C_SUFFIXES):
            first = int(match.group(4))
            last = int(match.group(5) or first)
            if 0 < first <= last:
                cited.add((match.group(1), match.group(2), match.group(3), first, last))
    return {"commits": [list(c) for c in sorted(commits)], "cited": [list(c) for c in sorted(cited)]}


# ------------------------------------------------------------------------------------------ the package

def is_zlib_advisory(record: dict) -> bool:
    """The record of an advisory of zlib (madler): its CNA names the product zlib of zlib or madler, or it names no
    product (n/a, as the legacy MITRE records) and cites github.com/madler/zlib. A fork or a binding that names
    another vendor or product (Cloudflare zlib, ruby zlib, Compress::Raw::Zlib) is another product."""
    cna = record.get("containers", {}).get("cna", {})
    entries = [e for e in cna.get("affected", []) or [] if isinstance(e, dict)]
    for entry in entries:
        vendor, product = str(entry.get("vendor", "")).strip().lower(), str(entry.get("product", "")).strip().lower()
        repo = str(entry.get("repo", "") or entry.get("collectionURL", "")).lower()
        if product == "zlib" and (vendor in ("zlib", "zlib software", "madler", "mark adler") or "madler/zlib" in repo):
            return True
    legacy = bool(entries) and all(str(e.get("product", "n/a")).strip().lower() == "n/a"
                                   and str(e.get("vendor", "n/a")).strip().lower() == "n/a" for e in entries)
    cites = any(isinstance(r, dict) and "github.com/madler/zlib" in str(r.get("url", "")).lower()
                for r in cna.get("references", []) or [])
    return legacy and cites


def _distinct_members(archive: zipfile.ZipFile, what: str) -> list[zipfile.ZipInfo]:
    """The members of a ZIP, each name once. A ZIP may hold two physical members under one name, and a read by name
    returns the last one and hides the other (#217/7385503797): such an archive is refused, whatever the bytes."""
    infos = archive.infolist()
    seen: set[str] = set()
    for info in infos:
        if info.filename in seen:
            raise ProofError(f"{what} holds {info.filename} twice")
        seen.add(info.filename)
    return infos


def _refuse_conflicting_records(archive: zipfile.ZipFile, infos: list[zipfile.ZipInfo]) -> None:
    """One CVE under two names is one record when the bytes are the same (as the c1 reads it); with different bytes
    the package is refused, before any record is read."""
    first: dict[str, zipfile.ZipInfo] = {}
    for info in infos:
        match = re.search(r"(CVE-[0-9]{4}-[0-9]{4,})\.json\Z", info.filename)
        if not match:
            continue
        if match.group(1) not in first:
            first[match.group(1)] = info
        elif archive.read(first[match.group(1)]) != archive.read(info):
            raise ProofError(f"{match.group(1)} appears twice with different bytes")


def scan_package(bulk: Path) -> tuple[dict[str, bytes], dict[str, list[str]], int]:
    """The records in scope, read from the cvelistV5 release package as a stream (an archive of the archive of every
    record): CVE id -> original bytes, component -> sorted CVE ids, records scanned. Before any record is read, the
    package is refused when either archive holds a name twice, or when a CVE stands under two names with different
    bytes (#217/7385503797); each record is then read from its own member, never by name."""
    wanted = {cve: component for component, cves in FINDINGS.items() for cve in cves}
    kept: dict[str, bytes] = {}
    found: dict[str, set[str]] = {c: set() for c in COMPONENTS}
    scanned = 0
    with zipfile.ZipFile(bulk) as outer:
        inner_infos = [i for i in _distinct_members(outer, "the cvelistV5 package") if i.filename.endswith(".zip")]
        if len(inner_infos) != 1:
            raise ProofError(f"the cvelistV5 package holds {len(inner_infos)} archives, not one")
        with tempfile.TemporaryFile() as spool:
            with outer.open(inner_infos[0]) as stream:
                shutil.copyfileobj(stream, spool, 1 << 20)
            spool.seek(0)
            with zipfile.ZipFile(spool) as inner:
                infos = _distinct_members(inner, "the archive of the cvelistV5 package")
                _refuse_conflicting_records(inner, infos)
                for info in infos:
                    name = info.filename
                    match = re.search(r"(CVE-[0-9]{4}-[0-9]{4,})\.json\Z", name)
                    if not match:
                        continue
                    scanned += 1
                    cve, data = match.group(1), inner.read(info)
                    hits = {wanted[cve]} if cve in wanted else set()
                    if b"zlib" in data.lower():
                        try:
                            if is_zlib_advisory(json.loads(data)):
                                hits.add("zlib")
                        except ValueError as exc:
                            raise ProofError(f"{name} of the cvelistV5 package is not JSON") from exc
                    if hits:
                        if cve in kept and kept[cve] != data:
                            raise ProofError(f"{cve} appears twice with different bytes")
                        kept[cve] = data
                        for component in hits:
                            found[component].add(cve)
    return kept, {c: sorted(v) for c, v in sorted(found.items())}, scanned


# ----------------------------------------------------------------------------------------------- capture

def _file_sha256(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def _stream(fetch, url: str, target: Path, ceiling: int) -> dict:
    """GET ``url`` to ``target`` as a stream, every redirect checked by the collector's handler, the SHA-256 computed
    while the bytes are written; a body past ``ceiling`` stops the read (nothing kept)."""
    import urllib.request
    redirects = fetch._CheckedRedirects()
    record = {"url": fetch.public_url(url), "method": "GET", "started_at": fetch.iso(fetch.utc_now())}
    digest, size = hashlib.sha256(), 0
    try:
        fetch.check_url(url)
        request = urllib.request.Request(url, method="GET", headers={"User-Agent": fetch.USER_AGENT})
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o644)
        with os.fdopen(fd, "wb") as out, fetch._build(redirects).open(request, timeout=600) as response:
            status = response.status
            while chunk := response.read(1 << 20):
                size += len(chunk)
                if size > ceiling:
                    raise fetch.TooLarge(f"body past {ceiling} bytes")
                digest.update(chunk)
                out.write(chunk)
            final = fetch.public_url(response.geturl())
    except Exception as exc:  # noqa: BLE001 - every failure becomes a classified record
        if target.exists() and not target.is_symlink():
            target.unlink()
        record.update(outcome=fetch.classify(exc), error=f"{type(exc).__name__}: {exc}"[:300],
                      redirects=redirects.chain, finished_at=fetch.iso(fetch.utc_now()))
        return record
    record.update(outcome="ok" if status == 200 else f"http_{status}", status=status, redirects=redirects.chain,
                  final_url=final, bytes=size, sha256=digest.hexdigest(), finished_at=fetch.iso(fetch.utc_now()))
    return record


def _declare_package(fetch, local: Path, target: Path, url: str, size, published) -> dict:
    """A copy of the package read earlier, accepted only with the size and the SHA-256 the release publishes for its
    asset (checked before the copy): the producer of the single capture hands the c1's package to the c3 this way."""
    if local.is_symlink() or not local.is_file():
        raise ProofError(f"{local} is not a regular file")
    digest = _file_sha256(local)
    if f"sha256:{digest}" != published or local.stat().st_size != size:
        raise ProofError(f"the local package is not the one the release publishes ({digest})")
    try:
        os.link(local, target)
    except OSError:
        shutil.copyfile(local, target)
    if _file_sha256(target) != digest:
        raise ProofError("the copy of the package differs from its source")
    now = fetch.iso(fetch.utc_now())
    return {"url": url, "method": "declared", "outcome": "declared", "obtained_at_declared": now,
            "registered_at": now, "bytes": size, "sha256": digest}


def _candidate_units(units, candidate):
    """The units of a run: with a candidate, exactly its unit (a candidate is of one unit)."""
    units = list(units)
    if candidate is not None and units != [candidate.get("unit")]:
        raise ProofError(f"a candidate is evaluated alone: units {units} for a candidate of {candidate.get('unit')}")
    return units


def capturar(out: Path, units=UNITS, local: dict[str, str] | None = None, candidate: dict | None = None,
             cvelist_tag: str | None = None) -> dict:
    fetch = d46()._trusted_module("tools.wolfi_monitor.fetch")  # #215, from this checkout only
    local = dict(local or {})
    if cvelist_tag is not None and not _CVELIST_TAG_RE.fullmatch(cvelist_tag):
        raise ProofError(f"--cvelist-tag {cvelist_tag!r} is not a tag name")
    previous = fetch.ALLOWED_HOSTS
    fetch.ALLOWED_HOSTS = previous | CAPTURE_HOSTS  # this process only; every hop checked
    try:
        collector = fetch.Collector(str(out))
        for unit in _candidate_units(units, candidate):
            version, expected, _ = unit_release(unit, candidate)
            label, url = f"node-{version}", NODE_SOURCE_URL.format(version=version)
            if label in local:
                collector.add_declared(label, "node-source", local.pop(label), url, fetch.iso(fetch.utc_now()), expected,
                                       {"unit": unit})
            else:
                collector.get(label, "node-source", url, {"unit": unit})
        # The package of the (c1) closure: its release (the newest, or the tag named), the reference of the tag and the
        # asset; the cut authenticates them with the c1's own rule. A package that cannot be read stays missing.
        local_bulk = local.pop("cvelist-bulk", None)
        if local:
            raise ProofError(f"--local only for the Node sources and the package: {sorted(local)}")
        release_url = CVELIST_RELEASE_URL.format(tag=cvelist_tag) if cvelist_tag else CVELIST_LATEST_URL
        _, release_body = collector.get("cvelist-release", "cvelist-release", release_url)
        try:
            release = json.loads(release_body) if release_body is not None else None
        except ValueError:
            release = None
        tag = release.get("tag_name") if isinstance(release, dict) else None
        if isinstance(tag, str) and _CVELIST_TAG_RE.fullmatch(tag) and tag == (cvelist_tag or tag):
            collector.get("cvelist-tag", "cvelist-tag", CVELIST_REF_URL.format(tag=tag))
            assets = [a for a in release.get("assets") or [] if isinstance(a, dict) and isinstance(a.get("name"), str)
                      and a["name"].endswith(closure().CVELIST_ASSET_SUFFIX)]
            if len(assets) == 1 and isinstance(assets[0].get("browser_download_url"), str):
                asset = assets[0]
                target = Path(out) / "files" / "cvelist-bulk"
                bulk = (_declare_package(fetch, Path(local_bulk), target, asset["browser_download_url"], asset.get("size"),
                                         asset.get("digest")) if local_bulk is not None
                        else _stream(fetch, asset["browser_download_url"], target, CVELIST_MAX_BYTES))
                bulk.update(label="cvelist-bulk", kind="cvelist-bulk", meta={
                    "tag": tag, "asset": asset["name"], "asset_size": asset.get("size"), "asset_digest": asset.get("digest"),
                    "ceiling": CVELIST_MAX_BYTES})
                if bulk.get("outcome") in ("ok", "declared"):
                    bulk["file"] = "files/cvelist-bulk"
                collector.records.append(bulk)
                if bulk.get("outcome") in ("ok", "declared") and f"sha256:{bulk.get('sha256')}" == asset.get("digest"):
                    records, _, _ = scan_package(target)
                    _capture_references(collector, records)
        elif local_bulk is not None:
            raise ProofError("--local cvelist-bulk needs the release of the package, which was not read")
        return collector.save({"units": list(units), "algorithm": ALGORITHM})
    finally:
        fetch.ALLOWED_HOSTS = previous


def _capture_references(collector, records: dict[str, bytes]) -> None:
    bodies: dict[str, bytes | None] = {}

    def get(label, kind, url, meta=None):
        if label not in bodies:
            bodies[label] = collector.get(label, kind, url, meta)[1]
        return bodies[label]

    for cve, data in sorted(records.items()):
        record = json.loads(data)
        for component in COMPONENTS:
            refs = references(component, record)
            for host, repo, commit in refs["commits"]:
                url = (f"https://github.com/{repo}/commit/{commit}.patch" if host == "github"
                       else f"https://chromium.googlesource.com/{repo}/+/{commit}%5E%21/?format=TEXT")
                get(patch_label(host, repo, commit), "fix-patch", url, {"repo": repo, "commit": commit, "host": host})
            for repo, ref, path, _, _ in refs["cited"]:
                commit = ref if _SHA40.fullmatch(ref) else _resolve_tag(get, repo, ref)
                if commit:
                    get(cited_label(repo, commit, path), "cited-file",
                        f"https://raw.githubusercontent.com/{repo}/{commit}/{path}", {"repo": repo, "commit": commit, "path": path})


def _object(body: bytes | None) -> dict | None:
    """The object a git reference (or an annotated tag) points to, from the API answer."""
    try:
        obj = json.loads(body)["object"] if body else None
    except (ValueError, KeyError, TypeError):
        return None
    return obj if isinstance(obj, dict) else None


def _commit_of(obj: dict | None) -> str | None:
    sha = obj.get("sha") if obj and obj.get("type") == "commit" else None
    return sha if isinstance(sha, str) and _SHA40.fullmatch(sha) else None


def tag_target(ref_body: bytes | None, ref: str) -> tuple[dict | None, str | None]:
    """The object of the answer for refs/tags/<ref>, only when the answer names that very reference."""
    try:
        doc = json.loads(ref_body) if ref_body else None
    except ValueError:
        doc = None
    if not isinstance(doc, dict) or doc.get("ref") != f"refs/tags/{ref}":
        return None, f"the answer is not the one of refs/tags/{ref}"
    obj = doc.get("object")
    return (obj, None) if isinstance(obj, dict) else (None, "the answer has no object")


def tag_object_target(obj: dict, deref_body: bytes | None, ref: str) -> tuple[dict | None, str | None]:
    """The target of an annotated tag, only when the second answer is the very tag object the first announced."""
    try:
        doc = json.loads(deref_body) if deref_body else None
    except ValueError:
        doc = None
    announced = obj.get("sha")
    if not isinstance(announced, str) or not _SHA40.fullmatch(announced):
        return None, "the reference announces no valid tag object (40 hex)"
    if not isinstance(doc, dict) or doc.get("sha") != announced or doc.get("tag") != ref:
        return None, "the tag object answered is not the one the reference announced"
    target = doc.get("object")
    return (target, None) if isinstance(target, dict) else (None, "the tag object has no target")


def _resolve_tag(get, repo: str, ref: str) -> str | None:
    """The commit a tag points to (a lightweight tag, or an annotated tag dereferenced once), each answer bound to the
    reference and the object asked."""
    obj, _ = tag_target(get(ref_label(repo, ref), "tag-ref", f"https://api.github.com/repos/{repo}/git/ref/tags/{ref}",
                            {"repo": repo, "ref": ref}), ref)
    if obj and obj.get("type") == "tag" and _SHA40.fullmatch(str(obj.get("sha"))):
        obj, _ = tag_object_target(obj, get(ref_label(repo, ref) + "-deref", "tag-object",
                                            f"https://api.github.com/repos/{repo}/git/tags/{obj['sha']}", {"repo": repo, "ref": ref}), ref)
    return _commit_of(obj)


# ------------------------------------------------------------------------------------------------- the cut

class Capture:
    """A capture, checked before any read: every body against its SHA-256 (the large ones as a stream), the instants.
    A record that did not end in a body stays in ``missing``."""

    def __init__(self, root: Path) -> None:
        self.root = root
        tool = d46()
        path = root / "coleta.json"
        if path.is_symlink() or not path.is_file():
            raise ProofError(f"{path} is not a regular file")
        self.raw = path.read_bytes()
        self.doc = json.loads(self.raw)
        self.by_label: dict[str, dict] = {}
        self.missing: dict[str, str] = {}
        for record in self.doc.get("records", []):
            label = record.get("label")
            if record.get("outcome") == "declared":
                record = {**record, "started_at": record["obtained_at_declared"], "finished_at": record["obtained_at_declared"]}
            elif record.get("outcome") != "ok" or record.get("status") != 200:
                self.missing[label] = f"{record.get('outcome')} {record.get('error', '')}".strip()
                continue
            started = tool.instant(record["started_at"], f"{label} started_at")
            if tool.instant(record["finished_at"], f"{label} finished_at") < started:
                raise ProofError(f"{label}: finished before it started")
            if _file_sha256(self.path(record["file"])) != record["sha256"]:
                raise ProofError(f"{label}: body differs from coleta.json")
            self.by_label[label] = record

    def path(self, rel: str) -> Path:
        path = self.root / rel
        if path.is_symlink() or not path.is_file() or not path.resolve().is_relative_to((self.root / "files").resolve()):
            raise ProofError(f"{rel} is not a regular file of the capture")
        return path

    def body(self, label: str) -> bytes | None:
        record = self.by_label.get(label)
        return None if record is None else self.path(record["file"]).read_bytes()

    def origin(self, label: str, cut: str) -> dict:
        record = self.by_label[label]
        return {"url": record["url"], "final_url": record.get("final_url"), "redirects": record.get("redirects", []),
                "started_at": record["started_at"], "captured_at": record["finished_at"],
                "original_sha256": record["sha256"], "cut": cut,
                **({"declared_copy": True} if record.get("outcome") == "declared" else {})}


def _patch_text(host: str, body: bytes) -> str:
    """The unified diff of a captured patch (googlesource answers in base64)."""
    return (base64.b64decode(body, validate=False) if host == "googlesource" else body).decode("utf-8", "replace")


def patch_files(text: str) -> dict[str, list[tuple[str, str]]]:
    """Path (after the fix; the path before it for a removed file) -> hunks (side before, side after), read by the
    line counts of each hunk header, so a line that starts with '---' or '+++' inside a hunk is never a header."""
    files: dict[str, list[tuple[str, str]]] = {}
    current, old_path, lines, left = None, None, iter(text.splitlines()), (0, 0)
    for line in lines:
        if left != (0, 0):
            tag, body = line[:1], line[1:]
            if tag == "\\":
                continue
            old, new = files[current][-1]
            if tag in (" ", "-"):
                old.append(body)
                left = (left[0] - 1, left[1])
            if tag in (" ", "+"):
                new.append(body)
                left = (left[0], left[1] - 1)
            if tag not in (" ", "-", "+"):
                raise ProofError("a hunk ends before its line count")
            continue
        if line.startswith("--- "):
            old_path = line[4:].split("\t")[0]
            old_path = None if old_path == "/dev/null" else old_path.removeprefix("a/")
        elif line.startswith("+++ "):
            new_path = line[4:].split("\t")[0]
            current = old_path if new_path == "/dev/null" else new_path.removeprefix("b/")
        elif line.startswith("@@") and current:
            match = _HUNK.match(line)
            if not match:
                raise ProofError(f"unreadable hunk header: {line[:80]}")
            files.setdefault(current, []).append(([], []))
            left = (int(match.group(1) or 1), int(match.group(2) or 1))
    if left != (0, 0):
        raise ProofError("the patch ends inside a hunk")
    return {path: [("\n".join(o), "\n".join(n)) for o, n in hunks] for path, hunks in files.items()}


def _mapped(component: str, repo_key: tuple[str, str], path: str) -> list[str]:
    """The Node paths of an upstream path, one per copy; empty when the path is outside the component."""
    prefix = COMPONENTS[component]["repos"].get(repo_key)
    if prefix is None or not path.startswith(prefix):
        return []
    rel = posixpath.normpath(path[len(prefix):])
    if rel.startswith(("../", "/")) or rel in (".", ".."):
        return []
    return [f"{copy}/{rel}" for copy in COMPONENTS[component]["copies"]]


def _scope(capture: Capture, records: dict[str, bytes], by_component: dict[str, list[str]]):
    """The references of every advisory in scope, the captured texts they need and the Node paths they name."""
    files, origins, missing, wanted = {}, {}, {}, set()
    advisories = {}
    for component, cves in by_component.items():
        for cve in cves:
            refs = references(component, json.loads(records[cve]))
            patches, cited = [], []
            for host, repo, commit in refs["commits"]:
                label, rel = patch_label(host, repo, commit), f"patches/{host}/{repo}/{commit}.patch"
                if label not in capture.by_label:
                    missing[label] = capture.missing.get(label, "not captured")
                    patches.append({"host": host, "repo": repo, "commit": commit, "file": None})
                    continue
                try:
                    text = _patch_text(host, capture.body(label))
                    changed = patch_files(text)
                except (ProofError, ValueError) as exc:
                    missing[label] = f"unreadable patch: {exc}"
                    patches.append({"host": host, "repo": repo, "commit": commit, "file": None})
                    continue
                files[rel] = text.encode()
                origins[rel] = capture.origin(label, "the unified diff" + (" (base64 decoded)" if host == "googlesource" else ""))
                patches.append({"host": host, "repo": repo, "commit": commit, "file": rel})
                for path in changed:
                    if path.endswith(C_SUFFIXES):
                        wanted.update(_mapped(component, (host, repo), path))
            for repo, ref, path, first, last in refs["cited"]:
                commit = ref if _SHA40.fullmatch(ref) else _cut_tag(capture, repo, ref, files, origins, missing)
                label = cited_label(repo, commit, path) if commit else None
                if label is None or label not in capture.by_label:
                    if label:
                        missing[label] = capture.missing.get(label, "not captured")
                    cited.append({"repo": repo, "ref": ref, "commit": commit, "path": path, "lines": [first, last], "file": None})
                    continue
                rel = f"cited/{repo}/{commit}/{path}"
                files[rel] = capture.body(label)
                origins[rel] = capture.origin(label, "the whole file at the commit")
                cited.append({"repo": repo, "ref": ref, "commit": commit, "path": path, "lines": [first, last], "file": rel})
                wanted.update(_mapped(component, ("github", repo), path))
            advisories.setdefault(component, {})[cve] = {"patches": patches, "cited": cited}
    return files, origins, missing, wanted, advisories


def _cut_tag(capture, repo, ref, files, origins, missing) -> str | None:
    """The commit of a cited tag, from the captured reference (and its dereference), both kept in the cut."""
    label = ref_label(repo, ref)
    body = capture.body(label)
    if body is None:
        missing[label] = capture.missing.get(label, "not captured")
        return None
    rel = f"refs/{repo}/{ref}.json"
    files[rel], origins[rel] = body, capture.origin(label, "full response")
    obj, why = tag_target(body, ref)
    if obj is None:
        missing[label] = why
        return None
    if obj.get("type") == "tag":
        deref = capture.body(label + "-deref")
        if deref is None:
            missing[label + "-deref"] = capture.missing.get(label + "-deref", "not captured")
            return None
        files[f"refs/{repo}/{ref}.deref.json"] = deref
        origins[f"refs/{repo}/{ref}.deref.json"] = capture.origin(label + "-deref", "full response")
        obj, why = tag_object_target(obj, deref, ref)
        if obj is None:
            missing[label + "-deref"] = why
            return None
    commit = _commit_of(obj)
    if commit is None:
        missing[label] = "the tag does not resolve to a commit"
    return commit


def node_cut(tarball: Path, version: str, wanted: set[str]) -> tuple[dict[str, bytes], dict]:
    """From an official Node source: the wanted files (regular members only) and, for every copy of the components,
    its inventory (path -> SHA-256 of a regular file, or the kind of another member). One pass, as a stream."""
    top = f"node-v{version}/"
    copies = tuple(f"{c}/" for comp in COMPONENTS.values() for c in comp["copies"])
    kept: dict[str, bytes] = {}
    listing: dict[str, dict[str, str]] = {c.rstrip("/"): {} for c in copies}
    with tarfile.open(tarball, "r|xz") as archive:
        for member in archive:
            name = posixpath.normpath(member.name)
            if not name.startswith(top):
                continue
            rel = name[len(top):]
            owner = next((c for c in copies if rel.startswith(c)), None)
            if owner is None and rel not in wanted:
                continue
            data = None
            if member.isreg():
                stream = archive.extractfile(member)
                data = stream.read() if stream is not None else None
            if owner is not None:
                listing[owner.rstrip("/")][rel] = (sha256(data) if data is not None else
                                                   "link" if member.issym() or member.islnk() else "dir" if member.isdir() else "other")
            if rel in wanted and data is not None:
                kept[rel] = data
    return kept, listing


def derive_cut(capture: Capture, candidate: dict | None = None) -> dict[str, bytes]:
    """Every file of the cut (ORIGENS.json included, MANIFEST not): the one derivation of recortar and verificar.
    With ``candidate``, the release is that candidate's (candidate_release) and its entry names the PINS and the
    measurement it is bound to."""
    units = _candidate_units(capture.doc.get("units") or list(UNITS), candidate)
    files: dict[str, bytes] = {}
    origins: dict[str, dict] = {}
    missing: dict[str, str] = {}
    cvelist = {"usable": False, "reason": None, **{k: CVELIST[k] for k in ("tag", "commit", "asset", "bytes", "sha256")}}
    records: dict[str, bytes] = {}
    by_component: dict[str, list[str]] = {}
    bulk = capture.by_label.get("cvelist-bulk")
    tag = capture.body("cvelist-tag")
    problems = []
    cut_tag = CVELIST["tag"]
    if "cvelist-release" in capture.by_label or "cvelist-release" in capture.missing:
        # The package of the (c1) closure: authenticated by the c1's own rule (package_problems) on the release answer,
        # the tag reference and the bytes measured, never by fields copied at capture time.
        release = capture.body("cvelist-release")
        cvelist.update(tag=None, commit=None, asset=None, bytes=None, sha256=None)
        if release is None:
            problems.append("the release of the package was not captured: " + capture.missing.get("cvelist-release", "absent"))
        elif tag is None:
            problems.append("the tag of the package was not captured: " + capture.missing.get("cvelist-tag", "absent"))
        elif bulk is None:
            problems.append("the package was not captured: " + capture.missing.get("cvelist-bulk", "absent"))
        else:
            found, cut_tag, commit, _, asset = closure().package_problems(release, tag, bulk)
            problems.extend(found)
            cvelist.update(tag=cut_tag, commit=commit, asset=asset, bytes=bulk["bytes"], sha256=bulk["sha256"])
            for label in ("cvelist-release", "cvelist-tag"):
                files[f"cvelist/{label}.json"] = capture.body(label)
                origins[f"cvelist/{label}.json"] = capture.origin(label, "full response")
    elif bulk is None:
        problems.append("the package was not captured: " + capture.missing.get("cvelist-bulk", "absent"))
    else:
        if bulk["sha256"] != CVELIST["sha256"] or bulk["bytes"] != CVELIST["bytes"]:
            problems.append(f"the package is not the pinned one: {bulk['bytes']} bytes, SHA-256 {bulk['sha256']}")
        if tag is None:
            problems.append("the tag of the package was not captured: " + capture.missing.get("cvelist-tag", "absent"))
        else:
            try:
                ref = json.loads(tag)
                pointed = ((ref.get("object") or {}).get("sha"), ref.get("ref"))
            except (ValueError, AttributeError):
                pointed = (None, None)
            if pointed != (CVELIST["commit"], f"refs/tags/{CVELIST['tag']}"):
                problems.append(f"the tag does not point to the pinned commit: {pointed}")
            files["cvelist/cvelist-tag.json"], origins["cvelist/cvelist-tag.json"] = tag, capture.origin("cvelist-tag", "full response")
    if not problems:
        try:
            records, by_component, scanned = scan_package(capture.path(bulk["file"]))
        except (ProofError, zipfile.BadZipFile, OSError) as exc:
            problems.append(f"the package cannot be read: {exc}")
        else:
            cvelist.update(usable=True, scanned=scanned, by_component=by_component, url=bulk["url"])
            for cve, data in sorted(records.items()):
                files[f"cvelist/{cve}.json"] = data
                origins[f"cvelist/{cve}.json"] = {"url": bulk["url"], "captured_at": bulk["finished_at"],
                                                  "original_sha256": bulk["sha256"],
                                                  "cut": f"record of the package (tag {cut_tag})"}
    cvelist["reason"] = "; ".join(problems) or None
    scope_files, scope_origins, scope_missing, wanted, advisories = _scope(capture, records, by_component)
    files.update(scope_files)
    origins.update(scope_origins)
    missing.update(scope_missing)
    wanted |= set(d46().NODE_SOURCES) | set(BUILD_FILES)
    unit_index = {}
    for unit in units:
        version, expected, inventory = unit_release(unit, candidate)
        label = f"node-{version}"
        record = capture.by_label.get(label)
        entry = {"version": version, "inventory": {k: inventory.get(k) for k in sorted(COMPONENTS)},
                 "node_source_sha256": expected, "usable": False}
        if candidate is not None:
            entry["candidate"] = candidate_inventory(unit, candidate)[2]
        if record is None:
            entry["reason"] = "the Node source was not captured: " + capture.missing.get(label, "absent")
        elif record["sha256"] != expected:
            entry["reason"] = (f"the Node source {record['sha256']} is not the one of the "
                               f"{'signed SHASUMS256.txt of the candidate' if candidate else 'approved SHASUMS256.txt'}")
        else:
            try:
                kept, listing = node_cut(capture.path(record["file"]), version, wanted)
            except (tarfile.TarError, OSError, EOFError, ValueError) as exc:
                entry["reason"] = f"the Node source cannot be read: {exc}"
            else:
                for rel, data in sorted(kept.items()):
                    files[f"node/{version}/{rel}"] = data
                    origins[f"node/{version}/{rel}"] = {**capture.origin(label, f"member node-v{version}/{rel}")}
                files[f"node/{version}/LISTA.json"] = dump(listing)
                origins[f"node/{version}/LISTA.json"] = capture.origin(label, "inventory of the copies")
                entry["usable"] = True
        unit_index[unit] = entry
    files["INDEX.json"] = dump({"units": unit_index, "cvelist": cvelist, "advisories": advisories,
                                "missing": missing, "algorithm": ALGORITHM})
    files["ORIGENS.json"] = dump({"capture_sha256": sha256(capture.raw), "files": origins})
    return files


def recortar(capture_dir: Path, out: Path, candidate: dict | None = None) -> None:
    files = derive_cut(Capture(capture_dir), candidate)
    out.mkdir(parents=True, exist_ok=False)
    for rel, data in files.items():
        (out / rel).parent.mkdir(parents=True, exist_ok=True)
        (out / rel).write_bytes(data)
    d46().write_manifest(out)


class Sources:
    """The cut, checked before any read: MANIFEST at its root, no link, every file listed with its digest."""

    def __init__(self, root: Path) -> None:
        if root.is_symlink() or not root.is_dir():
            raise ProofError(f"{root} is not a real directory")
        manifest = root / "MANIFEST"
        if manifest.is_symlink() or not manifest.is_file():
            raise ProofError("no MANIFEST at the root of the sources")
        self.root = root
        self.manifest_sha256 = sha256(manifest.read_bytes())
        listed = {}
        for line in manifest.read_text().splitlines():
            digest, _, rel = line.partition("  ")
            if not re.fullmatch("[0-9a-f]{64}", digest) or not rel or ".." in rel.split("/") or rel.startswith("/"):
                raise ProofError(f"malformed MANIFEST line: {line!r}")
            listed[rel] = digest
        present = set()
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            for name in dirnames + filenames:
                path = Path(dirpath) / name
                if path.is_symlink():
                    raise ProofError(f"{path.relative_to(root)} is a symbolic link")
                if path.is_file() and path.relative_to(root).as_posix() != "MANIFEST":
                    present.add(path.relative_to(root).as_posix())
        if present != set(listed):
            raise ProofError(f"files and MANIFEST differ: {sorted(present ^ set(listed))[:10]}")
        for rel, digest in listed.items():
            if sha256((root / rel).read_bytes()) != digest:
                raise ProofError(f"{rel} differs from MANIFEST")
        self.files = set(listed)

    def json(self, rel: str):
        return json.loads((self.root / rel).read_bytes())

    def text(self, rel: str) -> str:
        if rel not in self.files:
            raise ProofError(f"{rel} is not in the sources")
        return (self.root / rel).read_text(errors="replace")


def verificar(sources: Path, capture_dir: Path, candidate: dict | None = None) -> list[str]:
    """Differences between the sources and a new derivation of the capture (empty: the cut is the capture's)."""
    src = Sources(sources)
    expected = derive_cut(Capture(capture_dir), candidate)
    diffs = [f"{rel}: {'missing' if rel not in src.files else 'differs'}" for rel in sorted(expected)
             if rel not in src.files or (sources / rel).read_bytes() != expected[rel]]
    return diffs + [f"{rel}: not derived from the capture" for rel in sorted(src.files - set(expected))]


# ----------------------------------------------------------------------------------------------- decision

class NodeView:
    """d46's reading of a Node source (``src.text('node-v<version>/<path>')``) over the cut."""

    def __init__(self, src: Sources, version: str) -> None:
        self.src, self.version = src, version
        self.listing = src.json(f"node/{version}/LISTA.json")

    def text(self, rel: str) -> str:
        prefix = f"node-v{self.version}/"
        if not rel.startswith(prefix):
            raise ProofError(f"{rel} is not a file of the Node source")
        return self.src.text(f"node/{self.version}/{rel[len(prefix):]}")

    def has(self, path: str) -> bool:
        copy = next((c for c in self.listing if path.startswith(c + "/")), None)
        return copy is not None and re.fullmatch("[0-9a-f]{64}", self.listing[copy].get(path, "")) is not None

    def node_text(self, path: str) -> str:
        return self.src.text(f"node/{self.version}/{path}")


def _amalgamated(view: NodeView, component: str, path: str) -> bool | None:
    """For an amalgamation: whether the upstream file of ``path`` is one of the files it concatenates."""
    build = COMPONENTS[component]["build"]
    if not build or build[0] != "amalgamation":
        return None
    names = set(_MARKER.findall(view.node_text(build[3])))
    base = posixpath.basename(path)
    return bool({base, base.removesuffix(".in")} & names)


_UNEXPANDED = re.compile(r"[<>]!?@?\(")  # <(v), <@(v), <!(cmd), <!@(cmd), >(v), >@(v), >!(cmd), >!@(cmd)


def _gyp_doc(text: str):
    """A gyp file as Python data (comments dropped), or None."""
    try:
        tokens = [t for t in tokenize.generate_tokens(io.StringIO(text).readline) if t.type != tokenize.COMMENT]
        doc = ast.literal_eval(tokenize.untokenize(tokens))
    except (ValueError, SyntaxError, tokenize.TokenError, RecursionError):
        return None
    return doc if isinstance(doc, dict) else None


def _odd_source_lists(node) -> bool:
    """Whether any 'sources' list of a gyp document (in any target or condition) holds something other than names:
    d46's reader keeps strings only, so such an element would be dropped without a word."""
    if isinstance(node, dict):
        for key, value in node.items():
            if key in ("sources", "sources+") and (not isinstance(value, list) or not all(isinstance(v, str) for v in value)):
                return True
            if _odd_source_lists(value):
                return True
    elif isinstance(node, list):
        return any(_odd_source_lists(v) for v in node)
    return False


def _gyp_has_key(node, key: str) -> bool:
    if isinstance(node, dict):
        return key in node or any(_gyp_has_key(v, key) for v in node.values())
    return isinstance(node, list) and any(_gyp_has_key(v, key) for v in node)


def _gyp_values(node, key: str) -> list:
    """Every value of a key anywhere in a gyp document (in every branch: a superset of what a build takes)."""
    if isinstance(node, dict):
        return ([node[key]] if key in node else []) + [v for value in node.values() for v in _gyp_values(value, key)]
    return [v for value in node for v in _gyp_values(value, key)] if isinstance(node, list) else []


def _defaults_unread(doc) -> bool:
    """Whether a gyp document has a target_defaults (anywhere: gyp merges the project conditions first) that
    is not a plain dict, or that adds dependencies."""
    return any(not isinstance(d, dict) or _gyp_has_key(d, "dependencies") for d in _gyp_values(doc, "target_defaults"))


def _gyp_all_sources(node) -> set:
    """Every entry of every 'sources' list under a node, in every branch (more than a build takes: a superset)."""
    if isinstance(node, dict):
        found = set()
        for key, value in node.items():
            if key in ("sources", "sources+") and isinstance(value, list):
                found.update(value)
            found |= _gyp_all_sources(value)
        return found
    return set().union(*(_gyp_all_sources(v) for v in node)) if isinstance(node, list) else set()


def gyp_list(text: str, target: str) -> tuple[set[str] | None, str]:
    """The whole source list of a gyp target, every branch (d46's reading), with what the file's target_defaults gives
    every target (any branch of it) and the list variables of the same file expanded (<@(name) of its top-level
    'variables', a list of plain names). (None, why) when the file cannot be read, includes other files, or any entry
    stays unexpanded: absence is then never claimed."""
    listed = d46()._gyp_sources(text, target)
    doc = _gyp_doc(text)
    if listed is None or doc is None:
        return None, "cannot be read"
    if _odd_source_lists(doc):
        return None, "a source list holds something other than names"
    if _gyp_has_key(doc, "includes"):
        return None, "it includes other gyp files, which this tool does not read"
    if _defaults_unread(doc):  # gyp merges target_defaults (at the root or in a project condition) into every target
        return None, "its target_defaults is not a plain list of sources this tool reads"
    listed = set(listed).union(*(_gyp_all_sources(d) for d in _gyp_values(doc, "target_defaults")))
    variables = doc.get("variables") if isinstance(doc.get("variables"), dict) else {}
    names: set[str] = set()
    for entry in sorted(listed):
        match = re.fullmatch(r"<@\(([A-Za-z0-9_]+)\)", entry)
        if match:
            value = variables.get(match.group(1))
            if not (isinstance(value, list) and all(isinstance(v, str) and not _UNEXPANDED.search(v) for v in value)):
                return None, f"<@({match.group(1)}) is not a list of plain names of the file"
            names.update(posixpath.normpath(v) for v in value)
        elif _UNEXPANDED.search(entry):
            return None, f"entry {entry!r} is not expanded by this tool"
        else:
            names.add(posixpath.normpath(entry))
    return names, ""


_D46_MISSES = re.compile(r"[<>]!@\(")  # <!@(cmd) and >!@(cmd): forms d46's "[<>][@!]?\(" does not see as unexpanded


def _unexpanded_by_d46(gyp_text: str) -> bool:
    """Whether a gyp file has source entries d46's compiled_sources neither expands nor flags (or cannot be read): its
    NOT_COMPILED is then no proof that every entry of the list was read."""
    listed = d46()._gyp_sources(gyp_text, None)
    return listed is None or any(_D46_MISSES.search(entry) for entry in listed)


def _absent_listed(view: NodeView, copy: str, names) -> list[str]:
    """The names of a build list that the copy does not hold (at most three, sorted): a list that names a missing file
    is not the list of this copy, and no absence is read from it."""
    return sorted(n for n in names if not view.has(f"{copy}/{n}"))[:3]


def built(view: NodeView, component: str, copy: str, path: str) -> tuple[str | None, str, str]:
    """(state or None, basis, the Node file to read). The build list of the copy is read whole before anything is
    claimed: ABSENT only when the list is read whole and does not name the file (nor, for an amalgamation, its file
    list); a list that cannot be read or holds an unexpanded entry, or that names a file the copy does not hold, is
    UNDETERMINED; None when the file is built, or taken as built. Without a build list (icu) absence is never claimed."""
    build = COMPONENTS[component]["build"]
    rel = path[len(copy) + 1:]
    present = view.has(path)
    missing = "" if present else "; the file is not in the copy either"
    if build is None:
        if present:
            return None, f"{path} is in the copy (taken as built)", path
        return "UNDETERMINED", f"{path} is not in the copy, and no build list of this copy is read: absence is never claimed", path
    if build[0] == "zlib":
        tool = d46()
        gyp = tool.ZLIB_COPIES[copy]["gyp"]
        listed = tool.compiled_sources(view, view.version, copy)
        whole = tool.compiled_sources(view, view.version, copy, whole_file=True)
        if listed is None or whole is None or _unexpanded_by_d46(view.node_text(gyp)) or _odd_source_lists(_gyp_doc(view.node_text(gyp)) or {}):
            return "UNDETERMINED", f"{gyp} cannot be read whole by this tool", path
        absent = _absent_listed(view, copy, (listed[0] | whole[0]) - {rel})
        if absent:
            return "UNDETERMINED", f"{gyp} names {', '.join(absent)}, which the copy does not hold: the list is not the copy's", path
        if rel in listed[0]:
            if present:
                return None, f"{rel} is in the build list of the copy", path
            return "UNDETERMINED", f"{rel} is in the build list of the copy, which does not hold it", path
        if present and path.endswith(HEADER_SUFFIXES):
            return None, f"{path} is in the copy (a header, taken as built)", path
        state, basis = tool._not_compiled(view, view.version, copy, rel)
        if state != "NOT_COMPILED":
            return "UNDETERMINED", basis, path
        doc = _gyp_doc(view.node_text(gyp)) or {}
        if _gyp_has_key(doc, "includes") or _defaults_unread(doc) or any(
                _gyp_all_sources(d) for d in _gyp_values(doc, "target_defaults")):
            # gyp merges included files and target_defaults into the targets; d46's reader of this checkout reads
            # neither, so its NOT_COMPILED would not cover them.
            return "UNDETERMINED", f"{gyp} includes files or has target_defaults that this tool does not read for absence", path
        return "ABSENT", basis + missing, path
    names, why = gyp_list(view.node_text(build[1]), build[2])
    if names is None:
        return "UNDETERMINED", f"{build[1]}: {why}", path
    absent = _absent_listed(view, copy, names)
    if absent:
        return "UNDETERMINED", f"{build[1]} names {', '.join(absent)}, which the copy does not hold: the list is not the copy's", path
    if rel in names:  # every name of the list is in the copy (checked just above)
        return None, f"{rel} is in {build[1]}", path
    if present and path.endswith(HEADER_SUFFIXES):
        return None, f"{path} is in the copy (a header, taken as built)", path
    if build[0] == "gyp":
        return "ABSENT", f"{rel} is in no source list of {build[1]}{missing}", path
    amalgamation = build[3]
    if amalgamation[len(copy) + 1:] not in names or not view.has(amalgamation):
        return "UNDETERMINED", f"{build[1]} does not select the amalgamation {amalgamation}", path
    listed_files = set(_MARKER.findall(view.node_text(amalgamation)))
    if not listed_files:
        return "UNDETERMINED", f"{amalgamation} lists no file it concatenates", path
    if _amalgamated(view, component, path):
        return None, f"{posixpath.basename(path)} is concatenated into {amalgamation}", amalgamation
    return "ABSENT", f"{rel} is in no source list of {build[1]} nor in the file list of {amalgamation}{missing}", path


def _hunk_state(tokens: list[str], conditional: list[bool], old: list[str], new: list[str]) -> str | None:
    """FIXED, UNFIXED or UNDETERMINED for one hunk (d46's patch rule); None for a hunk that changes no token."""
    tool = d46()
    if old == new:
        return None
    new_at = tool._positions(tokens, new) if new else []
    old_at = tool._positions(tokens, old) if old else []
    if old_at and not new_at:
        return "UNFIXED"
    if new_at and not old_at and any(not any(conditional[i:i + len(new)]) and not tool._dead(tokens, i) for i in new_at):
        return "FIXED"
    return "UNDETERMINED"


def patch_state(view: NodeView, component: str, copy: str, host: str, repo: str, text: str) -> tuple[str, list[dict]]:
    """The state of one fix patch in one copy, with the state of each C file it changes."""
    tool = d46()
    rows = []
    for path, hunks in sorted(patch_files(text).items()):
        if not path.endswith(C_SUFFIXES):
            continue
        mapped = [m for m in _mapped(component, (host, repo), path) if m.startswith(copy + "/")]
        if not mapped:
            continue
        state, basis, node_file = built(view, component, copy, mapped[0])
        if state is None:
            tokens, conditional = tool._c_scan(view.node_text(node_file))
            states = [s for s in (_hunk_state(tokens, conditional, tool._c_tokens(o), tool._c_tokens(n)) for o, n in hunks)
                      if s is not None]
            if not states:
                state, basis = "UNDETERMINED", f"{path}: the fix changes no code token"
            elif set(states) == {"FIXED"}:
                state, basis = "FIXED", f"{basis}; every changed hunk has the code after the fix"
            elif set(states) == {"UNFIXED"}:
                state, basis = "UNFIXED", f"{basis}; every changed hunk has the code before the fix"
            else:
                state, basis = "UNDETERMINED", f"{basis}; hunks {states}"
        elif state == "ABSENT" and _amalgamated(view, component, mapped[0]) is False:
            # the code must not be in the amalgamation under another file name either
            tokens = tool._c_tokens(view.node_text(COMPONENTS[component]["build"][3]))
            if any(tool._contains(tokens, tool._c_tokens(o)) for o, _ in hunks if tool._c_tokens(o)):
                state, basis = "UNDETERMINED", f"{basis}, but code of the fix is in the amalgamation"
        rows.append({"file": path, "node_file": node_file, "state": state, "basis": basis})
    if not rows:
        return "UNDETERMINED", [{"file": None, "state": "UNDETERMINED", "basis": "the fix changes no C file of this copy"}]
    return _combine([r["state"] for r in rows]), rows


def cited_state(view: NodeView, component: str, copy: str, repo: str, path: str, lines: list[int], text: str) -> dict:
    """The cited lines of an upstream file in one copy: ABSENT, PRESENT (in a built file) or UNDETERMINED."""
    tool = d46()
    mapped = [m for m in _mapped(component, ("github", repo), path) if m.startswith(copy + "/")]
    if not mapped:
        return {"state": "UNDETERMINED", "basis": f"{path} is outside the component"}
    cited = tool._c_tokens("\n".join(text.splitlines()[lines[0] - 1:lines[1]]))
    if not cited:
        return {"state": "UNDETERMINED", "basis": "the cited lines hold no code token"}
    state, basis, node_file = built(view, component, copy, mapped[0])
    if state == "ABSENT" and _amalgamated(view, component, mapped[0]) is False:
        if tool._contains(tool._c_tokens(view.node_text(COMPONENTS[component]["build"][3])), cited):
            return {"state": "UNDETERMINED", "basis": f"{basis}, but the cited code is in the amalgamation"}
    if state is not None:
        return {"state": state, "basis": basis, "node_file": node_file}
    if tool._contains(tool._c_tokens(view.node_text(node_file)), cited):
        return {"state": "PRESENT", "basis": f"{basis}; the cited code is in it", "node_file": node_file}
    return {"state": "UNDETERMINED", "basis": f"{basis}; the cited code is not in it (no fix commit proves why)",
            "node_file": node_file}


def _combine(states: list[str]) -> str:
    if any(s in ("UNFIXED", "PRESENT") for s in states):
        return next(s for s in states if s in ("UNFIXED", "PRESENT"))
    if states and set(states) == {"ABSENT"}:
        return "ABSENT"
    if states and set(states) <= {"FIXED", "ABSENT"}:
        return "FIXED"
    return "UNDETERMINED"


def _zlib_bound(view: NodeView, copy: str, inventory: dict) -> str | None:
    """d46's binding of the linked zlib copy to the binary: process.versions.zlib names this copy's ZLIB_VERSION."""
    tool = d46()
    if not tool.ZLIB_COPIES[copy]["linked"]:
        return None
    header = tool.zlib_version(view, view.version, copy)
    reported = inventory.get("zlib")
    if header and isinstance(reported, str) and re.fullmatch(re.escape(header) + r"(-[0-9a-f]{7,40})?", reported):
        return None
    return f"process.versions.zlib '{reported}' does not name this copy's ZLIB_VERSION '{header}'"


def decide_advisory(src: Sources, view: NodeView, index: dict, inventory: dict, component: str, cve: str) -> dict:
    record = src.json(f"cvelist/{cve}.json")
    if record.get("cveMetadata", {}).get("state") == "REJECTED":
        return {"cve": cve, "decision": "EXCLUDED", "basis": "the record is REJECTED", "copies": []}
    refs = index["advisories"].get(component, {}).get(cve, {"patches": [], "cited": []})
    copies = []
    for copy in COMPONENTS[component]["copies"]:
        unbound = _zlib_bound(view, copy, inventory) if component == "zlib" else None
        if unbound:
            copies.append({"copy": copy, "state": "UNDETERMINED", "basis": unbound, "proof": "binding"})
            continue
        if refs["patches"]:
            states, detail = [], []
            for patch in refs["patches"]:
                if patch["file"] is None:
                    states.append("UNDETERMINED")
                    detail.append({"commit": patch["commit"], "state": "UNDETERMINED", "basis": "the patch was not captured"})
                    continue
                state, rows = patch_state(view, component, copy, patch["host"], patch["repo"], src.text(patch["file"]))
                states.append(state)
                detail.append({"commit": patch["commit"], "repo": patch["repo"], "state": state, "files": rows})
            copies.append({"copy": copy, "state": _combine(states), "proof": "fix_commit", "patches": detail})
        elif refs["cited"]:
            rows = []
            for cited in refs["cited"]:
                if cited["file"] is None:
                    rows.append({**{k: cited[k] for k in ("repo", "path", "lines")}, "state": "UNDETERMINED",
                                 "basis": "the cited file was not captured"})
                else:
                    rows.append({**{k: cited[k] for k in ("repo", "commit", "path", "lines")},
                                 **cited_state(view, component, copy, cited["repo"], cited["path"], cited["lines"],
                                               src.text(cited["file"]))})
            copies.append({"copy": copy, "state": _combine([r["state"] for r in rows]), "proof": "cited_code", "cited": rows})
        elif component == "zlib" and d46().ZLIB_SOURCE_FIXES.get(cve, (None, ("",)))[1][0] == "guard":
            file_name = d46().ZLIB_SOURCE_FIXES[cve][0]
            state, basis, _ = built(view, component, copy, f"{copy}/{file_name}")
            if state is None:
                state = d46().fix_state(view, view.version, copy, cve)
                basis = f"{basis}; d46 recognition: {d46().ZLIB_SOURCE_FIXES[cve][2]}"
            copies.append({"copy": copy, "state": state, "basis": basis, "proof": "d46_guard"})
        else:
            copies.append({"copy": copy, "state": "UNDETERMINED", "proof": None,
                           "basis": "the record cites no fix commit and no code of the component (text is not interpreted)"})
    states = [c["state"] for c in copies]
    decision = ("AFFECTED" if any(s in ("UNFIXED", "PRESENT") for s in states)
                else "NOT_AFFECTED" if states and set(states) <= {"FIXED", "ABSENT"} else "UNDETERMINED")
    return {"cve": cve, "decision": decision, "copies": copies}


def decidir(src: Sources) -> dict:
    index = src.json("INDEX.json")
    cvelist = index["cvelist"]
    units = {}
    for unit, data in sorted(index["units"].items()):
        entry = {"node_version": data["version"], "node_source_sha256": data["node_source_sha256"],
                 "v8": {"state": "INCONCLUSIVE", "basis": "class C without a catalogue of fixes per Chromium version"}}
        if "candidate" in data:  # the PINS and the measurement the cut of a candidate is bound to: the composition compares them
            entry["candidate"] = data["candidate"]
        if not data["usable"] or not cvelist["usable"]:
            reason = data.get("reason") or cvelist.get("reason")
            entry["zlib"] = {"state": "INCONCLUSIVE", "basis": reason, "advisories": []}
            entry["findings"] = [{"component": c, "cve": cve, "decision": "UNDETERMINED", "basis": reason}
                                 for c, cves in sorted(FINDINGS.items()) for cve in cves]
            units[unit] = entry
            continue
        view = NodeView(src, data["version"])
        advisories = [decide_advisory(src, view, index, data["inventory"], "zlib", cve)
                      for cve in cvelist["by_component"].get("zlib", [])]
        decisions = {a["decision"] for a in advisories} - {"EXCLUDED"}
        state = ("AFFECTED" if "AFFECTED" in decisions else "COMPLETE" if decisions <= {"NOT_AFFECTED"} else "INCONCLUSIVE")
        entry["zlib"] = {"state": state, "advisories": advisories,
                         "set": "every zlib record of the pinned package (is_zlib_advisory)"}
        findings = []
        for component, cves in sorted(FINDINGS.items()):
            for cve in cves:
                if cve not in cvelist["by_component"].get(component, []):
                    findings.append({"component": component, "cve": cve, "decision": "UNDETERMINED",
                                     "basis": "the record is not in the package"})
                    continue
                findings.append({"component": component, **decide_advisory(src, view, index, data["inventory"], component, cve)})
        entry["findings"] = findings
        units[unit] = entry
    return {"schema": PROPOSAL_SCHEMA, "algorithm": ALGORITHM, "approval": "none",
            "sources_manifest_sha256": src.manifest_sha256,
            "cvelist": {k: v for k, v in cvelist.items() if k != "by_component"},
            "missing": index["missing"], "units": units}


def add_candidate_arguments(p) -> None:
    p.add_argument("--repo", type=Path, default=None, help="a candidate tree, read as data only (the code and keys are this checkout's)")
    p.add_argument("--version", default=None, help="the candidate release: a real v<version> directory of --repo")
    p.add_argument("--medicao", type=Path, default=None, help="the measurement of the candidate (node_gate.py medir)")


def candidate_of(args, units) -> dict | None:
    """The candidate the arguments name, or None for the approved release of this checkout; a partial one is refused."""
    given = [value is not None for value in (args.repo, args.version, args.medicao)]
    if not any(given):
        return None
    if not all(given):
        raise ProofError("a candidate needs --repo, --version and --medicao together")
    units = list(units)
    if len(units) != 1:
        raise ProofError(f"a candidate is evaluated alone: one unit, not {units}")
    return {"unit": units[0], "repo": args.repo, "version": args.version, "medicao": args.medicao}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="d41_source_proof", description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="mode", required=True)
    p = sub.add_parser("capturar")
    p.add_argument("out", type=Path)
    p.add_argument("--units", default=",".join(UNITS))
    p.add_argument("--local", action="append", default=[], metavar="LABEL=PATH",
                   help="a copy read earlier of node-<version> or cvelist-bulk, accepted only with its known SHA-256")
    p.add_argument("--cvelist-tag", default=None,
                   help="the cvelistV5 release to read (default: the newest, as the c1 does); the producer names the c1's")
    add_candidate_arguments(p)
    p = sub.add_parser("recortar")
    p.add_argument("capture", type=Path)
    p.add_argument("out", type=Path)
    add_candidate_arguments(p)
    p = sub.add_parser("verificar")
    p.add_argument("sources", type=Path)
    p.add_argument("capture", type=Path)
    add_candidate_arguments(p)
    p = sub.add_parser("decidir")
    p.add_argument("sources", type=Path)
    p.add_argument("--json", action="store_true", help="the whole proposal as one JSON document")
    args = parser.parse_args(argv)
    try:
        if args.mode == "capturar":
            units = tuple(args.units.split(","))
            if set(units) - set(UNITS):
                raise ProofError(f"units outside {UNITS}")
            local = dict(item.split("=", 1) for item in args.local if "=" in item)
            if len(local) != len(args.local):
                raise ProofError("--local takes LABEL=PATH")
            doc = capturar(args.out, units, local, candidate_of(args, units), args.cvelist_tag)
            failed = [r["label"] for r in doc["records"] if r.get("outcome") not in ("ok", "declared")]
            print(f"RESULT PASS captured into {args.out}" + (f" (not captured: {', '.join(failed)})" if failed else ""))
            return 0
        if args.mode == "recortar":
            recortar(args.capture, args.out, candidate_of(args, Capture(args.capture).doc.get("units") or UNITS))
            print(f"RESULT PASS sources_manifest_sha256={sha256((args.out / 'MANIFEST').read_bytes())}")
            return 0
        if args.mode == "verificar":
            diffs = verificar(args.sources, args.capture, candidate_of(args, Capture(args.capture).doc.get("units") or UNITS))
            print("RESULT FAIL differs: " + "; ".join(diffs[:20]) if diffs else "RESULT PASS reproduced")
            return 1 if diffs else 0
        proposal = decidir(Sources(args.sources))
        if args.json:
            sys.stdout.write(dump(proposal).decode())
            return 0
        print("RESULT " + " ".join(
            f"{u}=zlib:{d['zlib']['state']}," + ",".join(f"{f['component']}:{f['cve']}:{f['decision']}" for f in d["findings"])
            for u, d in proposal["units"].items()) + " approval=none")
        return 0
    except ProofError as exc:
        print(f"RESULT FAIL sources: {exc}")
        return 1
    except Exception as exc:  # noqa: BLE001 - one RESULT line
        print(f"RESULT FAIL internal: {type(exc).__name__}: {exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
