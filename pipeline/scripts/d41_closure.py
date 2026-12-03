#!/usr/bin/env python3
"""D41 closure by component, classes A and B (#217, slice (c1)): a proposal of proof per component, never the assessment.

The approved assessments of nodejs22 and nodejs24 carry 21 components each, all ``unresolved_v1`` (INCONCLUSIVE).
This tool closes, for the classes A and B of docs/engineering/evidencia-d41-d46-automatica.md §1.3, the set of known
advisories of each component and decides each one, so that a component is COMPLETE (every advisory of a finite set
decided unaffected), AFFECTED (one advisory reaches the embedded version) or INCONCLUSIVE (a source missing, truncated
or unreadable, an advisory that no rule decides). Class C (v8, zlib) stays INCONCLUSIVE in this slice.

Modes (each prints one RESULT line):

  capturar OUT [--units nodejs22,nodejs24]
      The only mode that uses the network. With the collector of #215 (tools/wolfi_monitor/fetch.Collector: GET,
      https, every redirect checked, instants and SHA-256 in coleta.json), hosts widened for this process only: the
      security-advisories feed of each class A repository (one page of 100; a full page is a possible truncation),
      the vendor page of each class B component, the Node security index; then the cvelistV5 release package, fixed
      by tag and commit, streamed to disk with every hop checked, under its own ceiling (CVELIST_MAX_BYTES), its
      SHA-256 computed while it is written and compared with the digest GitHub publishes for the asset.
  recortar CAPTURE OUT
      Offline. Checks the capture (every body, and the package, against its SHA-256) and cuts what the decision needs
      into OUT: the feeds, the advisory lines of the vendor pages, the Node index entries of the components' CVEs and
      the CNA records of each component's product, scanned from the package as a stream; ORIGENS.json and MANIFEST.
  verificar SOURCES CAPTURE
      Offline. The cut is derived again from the capture and compared file by file and as an inventory.
  decidir SOURCES [--json]
      Offline. The proposal: per unit and component, the state, every advisory with its decision and basis, and the
      unit's result under NODE_BUILD_ANY_VULNERABILITY (REJECT with any AFFECTED, PASS only with every component
      COMPLETE, INDETERMINATE otherwise). approval is the constant "none".

The inventory and the Node version of each unit are the approved assessment and the PINS of the checkout this script
runs from (read by d46_non_regression's confined readers), never of a candidate. The CVE 5 decision is d46's
cna_state; the Node index decision is d46's node_patched: a component advisory that a Node security release names is
decided by that release's patched range, never by the component label (§1.3).
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import zipfile

HERE = Path(__file__).resolve().parent
TRUST_ROOT = HERE.parents[1]
ALGORITHM = {"name": "d41_closure", "version": "1"}
PROPOSAL_SCHEMA = "node-d41-closure-proposal-v1"
UNITS = ("nodejs22", "nodejs24")
FEED_PAGE = 100  # one page; a full page may hide more: INCONCLUSIVE
CVELIST_REPO = "CVEProject/cvelistV5"
CVELIST_MAX_BYTES = 1536 * 1024 * 1024  # the ceiling of this one source (coordination 7296094120); 64 MiB elsewhere
CVELIST_INNER_MAX_BYTES = CVELIST_MAX_BYTES  # the archive inside the package, expanded to a spool
CVELIST_RECORD_MAX_BYTES = 64 * 1024 * 1024  # one record read from the inner archive (the largest member is ~24 MB)
CVELIST_ASSET_SUFFIX = "_all_CVEs_at_midnight.zip.zip"
FEED_MAX_BYTES = 64 * 1024 * 1024  # the collector's limit, kept for the authenticated copy of a feed too
CVELIST_HOSTS = frozenset({"github.com", "objects.githubusercontent.com", "release-assets.githubusercontent.com"})
CAPTURE_HOSTS = frozenset({"api.github.com", "raw.githubusercontent.com", "openssl-library.org", "www.sqlite.org"})
NODE_INDEX_URL = "https://raw.githubusercontent.com/nodejs/security-wg/main/vuln/core/index.json"
_CVE_RE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")

# process.versions key -> class, the upstream repository (class A: its security-advisories feed), the vendor page of
# class B, the CNA product names of the component in a CVE 5 record and the CNA vendor names of its upstream (both
# compared case-insensitively). A product name alone is no identity: see entry_identity.
COMPONENTS = {
    "acorn": {"class": "A", "repo": "acornjs/acorn", "products": ("acorn",), "vendors": ("acornjs", "acorn")},
    "ada": {"class": "A", "repo": "ada-url/ada", "products": ("ada", "ada-url"), "vendors": ("ada-url", "ada")},
    "amaro": {"class": "A", "repo": "nodejs/amaro", "products": ("amaro",), "vendors": ("nodejs",)},
    "ares": {"class": "A", "repo": "c-ares/c-ares", "products": ("c-ares",), "vendors": ("c-ares",)},
    "brotli": {"class": "A", "repo": "google/brotli", "products": ("brotli",), "vendors": ("google", "google llc")},
    "cjs_module_lexer": {"class": "A", "repo": "nodejs/cjs-module-lexer", "products": ("cjs-module-lexer",), "vendors": ("nodejs",)},
    "icu": {"class": "A", "repo": "unicode-org/icu", "products": ("icu", "icu4c"), "vendors": ("unicode", "unicode, inc.", "unicode consortium", "unicode-org")},
    "llhttp": {"class": "A", "repo": "nodejs/llhttp", "products": ("llhttp",), "vendors": ("nodejs",)},
    "merve": {"class": "A", "repo": "nodejs/merve", "products": ("merve",), "vendors": ("nodejs",)},
    "nbytes": {"class": "A", "repo": "nodejs/nbytes", "products": ("nbytes",), "vendors": ("nodejs",)},
    "ncrypto": {"class": "A", "repo": "nodejs/ncrypto", "products": ("ncrypto",), "vendors": ("nodejs",)},
    "nghttp2": {"class": "A", "repo": "nghttp2/nghttp2", "products": ("nghttp2",), "vendors": ("nghttp2",)},
    "simdjson": {"class": "A", "repo": "simdjson/simdjson", "products": ("simdjson",), "vendors": ("simdjson",)},
    "simdutf": {"class": "A", "repo": "simdutf/simdutf", "products": ("simdutf",), "vendors": ("simdutf",)},
    "undici": {"class": "A", "repo": "nodejs/undici", "products": ("undici",), "vendors": ("undici", "nodejs")},
    "uv": {"class": "A", "repo": "libuv/libuv", "products": ("libuv",), "vendors": ("libuv",)},
    "uvwasi": {"class": "A", "repo": "nodejs/uvwasi", "products": ("uvwasi",), "vendors": ("nodejs",)},
    "zstd": {"class": "A", "repo": "facebook/zstd", "products": ("zstd", "zstandard"), "vendors": ("facebook", "meta")},
    "openssl": {"class": "B", "repo": "openssl/openssl", "page": "https://openssl-library.org/news/vulnerabilities/",
                "products": ("openssl",), "vendors": ("openssl", "openssl software foundation", "the openssl project",
                                                     "openssl project")},
    "sqlite": {"class": "B", "repo": "sqlite/sqlite", "page": "https://www.sqlite.org/cves.html", "products": ("sqlite",),
               "vendors": ("sqlite",)},
    "v8": {"class": "C"},
    "zlib": {"class": "C"},
}


class ClosureError(Exception):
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


def d46():
    return _trusted("d41_closure_d46", "pipeline/scripts/d46_non_regression.py")


def source_proof():
    return _trusted("d41_closure_source_proof", "pipeline/scripts/d41_source_proof.py")


def unit_inventory(unit: str, candidate: dict | None = None) -> tuple[str, dict]:
    """(Node version, inventory) of the approved assessment of ``unit`` in this checkout, bound to its PINS; with
    ``candidate``, the candidate's release and measured inventory (d41_source_proof.candidate_inventory: the code of
    this checkout, the candidate tree only as data, never its assessment)."""
    if candidate is not None:
        try:
            version, inventory, _ = source_proof().candidate_inventory(unit, candidate)
        except source_proof().ProofError as exc:
            raise ClosureError(str(exc)) from None
        return version, inventory
    tool = d46()
    version = tool.release_version(TRUST_ROOT, unit, None)
    _, inventory = tool.release_inputs(TRUST_ROOT, unit, version)
    return version, inventory


def feed_url(repo: str) -> str:
    return f"https://api.github.com/repos/{repo}/security-advisories?per_page={FEED_PAGE}"


def feed_label(component: str) -> str:
    return f"feed-{component.replace('_', '-')}"


# ----------------------------------------------------------------------------------------------- capture

def _gh_feed(repo: str, limit: int = FEED_MAX_BYTES, command: list[str] | None = None) -> bytes | None:
    """An authenticated, read-only copy of a feed (gh api), when the unauthenticated GET is refused. Read as a stream
    under the collector's limit: a copy past ``limit`` bytes, a failed command or one over 120 s gives None (the feed
    stays unavailable), never a larger body."""
    import shutil
    import subprocess
    import threading
    if command is None:
        if shutil.which("gh") is None:
            return None
        command = ["gh", "api", feed_url(repo).removeprefix("https://api.github.com")]
    proc = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    timer = threading.Timer(120, proc.kill)
    timer.start()
    chunks, size = [], 0
    try:
        while chunk := proc.stdout.read(1 << 16):
            size += len(chunk)
            if size > limit:
                proc.kill()
                return None
            chunks.append(chunk)
        code = proc.wait()
    finally:
        timer.cancel()
        proc.stdout.close()
        if proc.poll() is None:
            proc.kill()
            proc.wait()
    return b"".join(chunks) if code == 0 and chunks else None


def _capture_feed(collector, fetch, out: Path, name: str, repo: str, gh_feed) -> None:
    """The feed of one class A repository: the collector's GET, then, only when that GET was refused for another
    reason than the size of the body, the bounded authenticated copy."""
    record, body = collector.get(feed_label(name), "advisory-feed", feed_url(repo), {"repo": repo, "per_page": FEED_PAGE})
    if body is not None or gh_feed is None or record.get("outcome") == "too_large":
        return
    copy = gh_feed(repo)
    if copy is None:
        return
    path = Path(out) / f".gh-{feed_label(name)}.json"
    path.write_bytes(copy)
    try:
        collector.add_declared(feed_label(name) + "-gh", "advisory-feed", str(path), feed_url(repo),
                               fetch.iso(fetch.utc_now()), sha256(copy),
                               {"repo": repo, "per_page": FEED_PAGE, "reader": "gh api (authenticated, read-only)",
                                "limit": FEED_MAX_BYTES})
    finally:
        path.unlink()


def _stream(fetch, url: str, target: Path, ceiling: int) -> dict:
    """GET ``url`` to ``target`` as a stream, every redirect checked by the collector's handler, the SHA-256 computed
    while the bytes are written; a body past ``ceiling`` stops the read (outcome too_large, nothing kept)."""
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


def _candidate_units(units, candidate):
    """The units of a run: with a candidate, exactly its unit (a candidate is of one unit)."""
    units = list(units)
    if candidate is not None and units != [candidate.get("unit")]:
        raise ClosureError(f"a candidate is evaluated alone: units {units} for a candidate of {candidate.get('unit')}")
    return units


def capturar(out: Path, units=UNITS, gh_feed=_gh_feed, candidate: dict | None = None) -> dict:
    fetch = d46()._trusted_module("tools.wolfi_monitor.fetch")  # #215, from this checkout only
    units = _candidate_units(units, candidate)
    components = sorted({name for unit in units for name in unit_inventory(unit, candidate)[1]})
    previous = fetch.ALLOWED_HOSTS
    fetch.ALLOWED_HOSTS = previous | CAPTURE_HOSTS | CVELIST_HOSTS  # this process only; every hop checked
    try:
        collector = fetch.Collector(str(out))
        for name in components:
            info = COMPONENTS.get(name)
            if info is None or info["class"] == "C":
                continue
            if info["class"] == "A":
                _capture_feed(collector, fetch, out, name, info["repo"], gh_feed)
            else:
                collector.get(f"page-{name}", "vendor-page", info["page"])
        collector.get("node-index", "node-advisories", NODE_INDEX_URL)
        release_record, release_body = collector.get(
            "cvelist-release", "cvelist-release", f"https://api.github.com/repos/{CVELIST_REPO}/releases/latest")
        bulk = None
        if release_body is not None:
            release = json.loads(release_body)
            tag = release["tag_name"]
            assets = [a for a in release.get("assets", []) if a.get("name", "").endswith(CVELIST_ASSET_SUFFIX)]
            ref_record, _ = collector.get("cvelist-tag", "cvelist-tag",
                                          f"https://api.github.com/repos/{CVELIST_REPO}/git/ref/tags/{tag}")
            if len(assets) == 1:
                asset = assets[0]
                url = asset["browser_download_url"]
                files = Path(out) / "files"
                bulk = _stream(fetch, url, files / "cvelist-bulk", CVELIST_MAX_BYTES)
                bulk.update(label="cvelist-bulk", kind="cvelist-bulk", meta={
                    "tag": tag, "asset": asset["name"], "asset_size": asset.get("size"),
                    "asset_digest": asset.get("digest"), "ceiling": CVELIST_MAX_BYTES})
                if bulk.get("outcome") == "ok":
                    bulk["file"] = "files/cvelist-bulk"
                collector.records.append(bulk)
        return collector.save({"units": list(units), "algorithm": ALGORITHM})
    finally:
        fetch.ALLOWED_HOSTS = previous


# ------------------------------------------------------------------------------------------------- the cut

class Capture:
    """A capture, checked before any read: every body against its SHA-256 (the package as a stream), the instants.
    A record that did not end in a body stays in ``missing``: the cut records it, the decision makes it INCONCLUSIVE."""

    def __init__(self, root: Path) -> None:
        self.root = root
        tool = d46()
        path = root / "coleta.json"
        if path.is_symlink() or not path.is_file():
            raise ClosureError(f"{path} is not a regular file")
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
                raise ClosureError(f"{label}: finished before it started")
            if self._digest(record["file"]) != record["sha256"]:
                raise ClosureError(f"{label}: body differs from coleta.json")
            self.by_label[label] = record

    def path(self, rel: str) -> Path:
        path = self.root / rel
        if path.is_symlink() or not path.is_file() or not path.resolve().is_relative_to((self.root / "files").resolve()):
            raise ClosureError(f"{rel} is not a regular file of the capture")
        return path

    def _digest(self, rel: str) -> str:
        with self.path(rel).open("rb") as stream:
            return hashlib.file_digest(stream, "sha256").hexdigest()

    def body(self, label: str) -> bytes | None:
        record = self.by_label.get(label)
        return None if record is None else self.path(record["file"]).read_bytes()

    def origin(self, label: str, cut: str) -> dict:
        record = self.by_label[label]
        return {"url": record["url"], "final_url": record.get("final_url"), "redirects": record.get("redirects", []),
                "started_at": record["started_at"], "captured_at": record["finished_at"],
                "original_sha256": record["sha256"], "cut": cut,
                **({"declared_copy": record["meta"].get("reader")} if record.get("outcome") == "declared" else {})}


def _products(record: dict) -> set[str]:
    """The product names a CVE 5 record's CNA container states, lowercased."""
    names = set()
    for entry in record.get("containers", {}).get("cna", {}).get("affected", []) or []:
        for key in ("product", "packageName"):
            if isinstance(entry.get(key), str):
                names.add(entry[key].strip().lower())
    return names


def scan_cvelist(bulk: Path, wanted: dict[str, set[str]]) -> tuple[dict[str, bytes], dict[str, list[str]], int]:
    """The CNA records of the wanted products, read from the cvelistV5 release package as a stream (the package is an
    archive of the archive of every record): CVE id -> original bytes, component -> sorted CVE ids, records scanned."""
    by_product: dict[str, set[str]] = {}
    for component, products in wanted.items():
        for product in products:
            by_product.setdefault(product, set()).add(component)
    kept: dict[str, bytes] = {}
    found: dict[str, set[str]] = {c: set() for c in wanted}
    scanned = 0
    with zipfile.ZipFile(bulk) as outer:
        inner_names = [n for n in outer.namelist() if n.endswith(".zip")]
        if len(inner_names) != 1:
            raise ClosureError(f"the cvelistV5 package holds {len(inner_names)} archives, not one")
        with tempfile.TemporaryFile() as spool:
            size = 0
            with outer.open(inner_names[0]) as stream:
                while chunk := stream.read(1 << 20):
                    size += len(chunk)
                    if size > CVELIST_INNER_MAX_BYTES:
                        raise ClosureError(f"the archive inside the package passes {CVELIST_INNER_MAX_BYTES} bytes")
                    spool.write(chunk)
            spool.seek(0)
            with zipfile.ZipFile(spool) as inner:
                for info in inner.infolist():
                    name = info.filename
                    match = re.search(r"(CVE-[0-9]{4}-[0-9]{4,})\.json\Z", name)
                    if not match:
                        continue
                    scanned += 1
                    if info.file_size > CVELIST_RECORD_MAX_BYTES:
                        raise ClosureError(f"{name} of the package passes {CVELIST_RECORD_MAX_BYTES} bytes")
                    data = inner.read(info)
                    try:
                        products = _products(json.loads(data))
                    except ValueError as exc:
                        raise ClosureError(f"{name} of the cvelistV5 package is not JSON") from exc
                    hits = {c for p in products for c in by_product.get(p, ())}
                    if hits:
                        if match.group(1) in kept and kept[match.group(1)] != data:
                            raise ClosureError(f"{match.group(1)} appears twice with different bytes")
                        kept[match.group(1)] = data
                        for component in hits:
                            found[component].add(match.group(1))
    return kept, {c: sorted(v) for c, v in sorted(found.items())}, scanned


def package_problems(release: bytes, tag_ref: bytes, bulk: dict) -> tuple[list[str], str | None, str | None, str | None, str | None]:
    """The package authenticated by the captured release itself, never by fields copied at capture time: exactly one
    asset of the package in the release answer, the very URL that was downloaded, its size and a published SHA-256
    (sha256:<64 hex>) equal to the bytes measured; the tag of the release resolves to a commit. Returns the problems
    (empty: authenticated), the tag, the commit, the published digest and the asset name."""
    problems: list[str] = []
    try:
        rel_doc, ref_doc = json.loads(release), json.loads(tag_ref)
    except ValueError:
        return ["the release or the tag answer is not JSON"], None, None, None, None
    if not isinstance(rel_doc, dict) or not isinstance(ref_doc, dict):
        return ["the release or the tag answer is not an object"], None, None, None, None
    tag = rel_doc.get("tag_name") if isinstance(rel_doc.get("tag_name"), str) else None
    assets = [a for a in rel_doc.get("assets") or [] if isinstance(a, dict) and isinstance(a.get("name"), str)
              and a["name"].endswith(CVELIST_ASSET_SUFFIX)]
    published = asset_name = None
    if len(assets) != 1:
        problems.append(f"the release lists {len(assets)} packages, not one")
    else:
        asset = assets[0]
        asset_name, published = asset["name"], asset.get("digest")
        if asset.get("browser_download_url") != bulk.get("url"):
            problems.append("the package was not downloaded from the asset of the release")
        if type(asset.get("size")) is not int or asset["size"] != bulk.get("bytes"):
            problems.append(f"truncated or other: {bulk.get('bytes')} bytes, the release lists {asset.get('size')}")
        if not isinstance(published, str) or not re.fullmatch("sha256:[0-9a-f]{64}", published):
            problems.append("the release publishes no SHA-256 of the package (sha256:<64 hex>)")
        elif published != f"sha256:{bulk.get('sha256')}":
            problems.append(f"SHA-256 {bulk.get('sha256')} is not the published {published}")
    obj = ref_doc.get("object") if isinstance(ref_doc.get("object"), dict) else {}
    commit = obj.get("sha") if isinstance(obj.get("sha"), str) else None
    if tag is None or ref_doc.get("ref") != f"refs/tags/{tag}":
        problems.append("the tag answer is not the tag of the release")
    if obj.get("type") != "commit" or commit is None or not re.fullmatch("[0-9a-f]{40}", commit):
        problems.append("the tag does not resolve to a commit")
    return problems, tag, commit, published, asset_name


def derive_cut(capture: Capture, candidate: dict | None = None) -> dict[str, bytes]:
    """Every file of the cut (ORIGENS.json included, MANIFEST not): the one derivation of recortar and verificar.
    With ``candidate``, the unit's release and inventory are the candidate's, and its entry names the PINS and the
    measurement they are bound to."""
    units = _candidate_units(capture.doc.get("units") or list(UNITS), candidate)
    inventories = {unit: unit_inventory(unit, candidate) for unit in units}
    components = sorted({name for _, inventory in inventories.values() for name in inventory})
    files: dict[str, bytes] = {}
    origins: dict[str, dict] = {}
    missing: dict[str, str] = {}

    def put(rel: str, label: str, cut: str) -> None:
        files[rel] = capture.body(label)
        origins[rel] = capture.origin(label, cut)

    for name in components:
        info = COMPONENTS.get(name, {"class": "C"})
        if info["class"] == "A":
            label = next((l for l in (feed_label(name), feed_label(name) + "-gh") if l in capture.by_label), None)
            if label is None:
                missing[f"feed:{name}"] = capture.missing.get(feed_label(name), "not captured")
            else:
                put(f"feeds/{name}.json", label, "full feed page")
        elif info["class"] == "B":
            if f"page-{name}" in capture.by_label:
                put(f"pages/{name}.html", f"page-{name}", "full page")
            else:
                missing[f"page:{name}"] = capture.missing.get(f"page-{name}", "not captured")
    if "node-index" in capture.by_label:
        put("nodejs/security-wg-core.json", "node-index", "full index")
    else:
        missing["node-index"] = capture.missing.get("node-index", "not captured")

    cvelist = {"usable": False, "reason": None}
    bulk = capture.by_label.get("cvelist-bulk")
    release = capture.body("cvelist-release")
    tag_ref = capture.body("cvelist-tag")
    if bulk is None or release is None or tag_ref is None:
        cvelist["reason"] = "the cvelistV5 package, its release or its tag was not captured: " + "; ".join(
            f"{l} {capture.missing[l]}" for l in ("cvelist-bulk", "cvelist-release", "cvelist-tag") if l in capture.missing)
    else:
        problems, tag, commit, published, asset_name = package_problems(release, tag_ref, bulk)
        cvelist.update(tag=tag, asset=asset_name, bytes=bulk["bytes"], sha256=bulk["sha256"], ref_object=commit,
                       published_digest=published, url=bulk["url"])
        if problems:
            cvelist["reason"] = "; ".join(problems)
        else:
            wanted = {n: set(COMPONENTS[n]["products"]) for n in components if COMPONENTS.get(n, {}).get("class") in ("A", "B")}
            try:
                kept, found, scanned = scan_cvelist(capture.path(bulk["file"]), wanted)
            except (ClosureError, zipfile.BadZipFile, OSError) as exc:
                cvelist["reason"] = f"the package cannot be read: {exc}"
            else:
                for cve, data in sorted(kept.items()):
                    files[f"cvelist/{cve}.json"] = data
                    origins[f"cvelist/{cve}.json"] = {"url": bulk["url"], "captured_at": bulk["finished_at"],
                                                      "original_sha256": bulk["sha256"],
                                                      "cut": f"record of the package (tag {tag})"}
                cvelist.update(usable=True, scanned=scanned, by_component=found)
        for label in ("cvelist-release", "cvelist-tag"):
            files[f"cvelist/{label}.json"] = capture.body(label)
            origins[f"cvelist/{label}.json"] = capture.origin(label, "full response")
    bound = {unit: source_proof().candidate_inventory(unit, candidate)[2] for unit in units} if candidate is not None else {}
    files["INDEX.json"] = dump({"units": {u: {"version": v, "inventory": inv, **({"candidate": bound[u]} if u in bound else {})}
                                          for u, (v, inv) in inventories.items()},
                                "cvelist": cvelist, "missing": missing, "algorithm": ALGORITHM})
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
            raise ClosureError(f"{root} is not a real directory")
        manifest = root / "MANIFEST"
        if manifest.is_symlink() or not manifest.is_file():
            raise ClosureError("no MANIFEST at the root of the sources")
        self.root = root
        self.manifest_sha256 = sha256(manifest.read_bytes())
        listed = {}
        for line in manifest.read_text().splitlines():
            digest, _, rel = line.partition("  ")
            if not re.fullmatch("[0-9a-f]{64}", digest) or not rel or ".." in rel.split("/") or rel.startswith("/"):
                raise ClosureError(f"malformed MANIFEST line: {line!r}")
            listed[rel] = digest
        present = set()
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            for name in dirnames + filenames:
                path = Path(dirpath) / name
                if path.is_symlink():
                    raise ClosureError(f"{path.relative_to(root)} is a symbolic link")
                if path.is_file() and path.relative_to(root).as_posix() != "MANIFEST":
                    present.add(path.relative_to(root).as_posix())
        if present != set(listed):
            raise ClosureError(f"files and MANIFEST differ: {sorted(present ^ set(listed))}")
        for rel, digest in listed.items():
            if sha256((root / rel).read_bytes()) != digest:
                raise ClosureError(f"{rel} differs from MANIFEST")
        self.files = set(listed)

    def json(self, rel: str):
        return json.loads((self.root / rel).read_bytes())

    def text(self, rel: str) -> str:
        return (self.root / rel).read_text(errors="replace")


def verificar(sources: Path, capture_dir: Path, candidate: dict | None = None) -> list[str]:
    """Differences between the sources and a new derivation of the capture (empty: the cut is the capture's)."""
    src = Sources(sources)
    expected = derive_cut(Capture(capture_dir), candidate)
    diffs = [f"{rel}: {'missing' if rel not in src.files else 'differs'}" for rel in sorted(expected)
             if rel not in src.files or (sources / rel).read_bytes() != expected[rel]]
    return diffs + [f"{rel}: not derived from the capture" for rel in sorted(src.files - set(expected))]


# ----------------------------------------------------------------------------------------------- decision

def _feed_items(src: Sources, name: str) -> tuple[list[dict] | None, str | None]:
    rel = f"feeds/{name}.json"
    if rel not in src.files:
        return None, "the advisory feed was not captured"
    items = src.json(rel)
    if not isinstance(items, list):
        return None, "the advisory feed is not a list"
    if len(items) >= FEED_PAGE:
        return None, f"the feed page is full ({len(items)} items): it may be truncated"
    return items, None


def _plain(text: str) -> str:
    """A GitHub advisory bound without the "v" some repositories write (">= v1.24.0", "v1.48.0")."""
    return re.sub(r"(?<![0-9A-Za-z.])v(?=[0-9])", "", text)


def _patched(patched: str | None, observed: tuple) -> bool | None:
    """Whether the advisory's patched_versions cover the embedded version: with patched releases on its major line, at
    or past the first of them; with every patched release newer than it, not patched; otherwise None (another major
    line, unreadable): never guessed."""
    tool = d46()
    if not isinstance(patched, str) or not patched.strip():
        return None
    versions = [tool.num(_plain(p).strip().removeprefix(">=").strip()) for p in patched.split(",")]
    if any(v is None for v in versions):
        return None
    same_line = [v for v in versions if v[0] == observed[0]]
    if same_line:
        return observed >= min(same_line)
    if all(v > observed for v in versions):
        return False
    return None


def _ghsa_state(advisory: dict, version: str) -> tuple[bool | None, str]:
    """The repository advisory's own ranges for the embedded version: inside a vulnerable range and not at or past a
    patched version is affected. Every vulnerability entry of the advisory must agree."""
    tool = d46()
    observed = tool.num(version)
    entries = advisory.get("vulnerabilities") or []
    if observed is None or not entries:
        return None, f"advisory {advisory.get('ghsa_id')}: no readable vulnerable range"
    states, shown = set(), []
    for entry in entries:
        rng = entry.get("vulnerable_version_range")
        if not isinstance(rng, str) or not rng.strip():
            return None, f"advisory {advisory.get('ghsa_id')}: an entry without a vulnerable range"
        inside = tool._rule_applies({"version": _plain(rng)}, observed, version)
        patched = _patched(entry.get("patched_versions"), observed) if inside else False
        states.add(None if inside is None or (inside and patched is None and entry.get("patched_versions"))
                   else bool(inside and not patched))
        shown.append(f"{rng} (patched {entry.get('patched_versions') or '-'})")
    if None in states or len(states) != 1:
        return None, f"advisory {advisory.get('ghsa_id')}: {shown} do not decide {version}"
    state = states.pop()
    return state, f"advisory {advisory.get('ghsa_id')}: {version} {'affected by' if state else 'outside or patched in'} {shown}"


def _cna_rule_applies(rule: dict, observed: tuple, version: str) -> bool | None:
    """d46's rule reader, plus one conservative step: a rule whose orderable upper bound already excludes the version
    does not apply, whatever its unreadable start says ("stable" .. 1.0.7 against 1.1.0)."""
    tool = d46()
    applies = tool._rule_applies(rule, observed, version)
    if applies is not None:
        return applies
    end = rule.get("lessThan", rule.get("lessThanOrEqual"))
    if isinstance(end, str) and not ("lessThan" in rule and "lessThanOrEqual" in rule):
        c = tool.compare(observed, end)
        if c is not None and (c >= 0 if "lessThan" in rule else c > 0):
            return False
    return None


def cna_state(record: dict | None, products: tuple[str, ...], version: str) -> tuple[bool | None, str, str]:
    """d46_non_regression.cna_state (CVE 5 states, as node_gate.primary_version_proof) with _cna_rule_applies: the
    matched rules of every entry of the product decide, or its defaultStatus; no matched rule and no defaultStatus is
    "silent" (never "unaffected"); anything unreadable is "ambiguous"."""
    tool = d46()
    if record is None:
        return None, "no CNA record", "silent"
    meta = record.get("cveMetadata", {})
    if meta.get("state") != "PUBLISHED":
        return None, f"CNA record state {meta.get('state')}", "ambiguous"
    assigner = meta.get("assignerShortName")
    observed = tool.num(version)
    if observed is None:
        return None, f"embedded version {version} cannot be ordered", "ambiguous"
    entries = [e for e in record.get("containers", {}).get("cna", {}).get("affected", [])
               if {e.get("product"), e.get("packageName")} & set(products)]
    if not entries:
        return None, f"CNA {assigner}: no product {list(products)}", "silent"
    states: list[tuple[str, str]] = []
    for entry in entries:
        rules = entry.get("versions")
        if set(entry) - tool._CNA_IDENTITY_KEYS:
            return None, f"CNA {assigner}: conditions {sorted(set(entry) - tool._CNA_IDENTITY_KEYS)}", "ambiguous"
        if not isinstance(rules, list) or not rules:
            return None, f"CNA {assigner}: product without version rules", "ambiguous"
        matched = []
        for rule in rules:
            status = rule.get("status")
            if status not in ("affected", "unaffected", "unknown"):
                return None, f"CNA {assigner}: rule status {status}", "ambiguous"
            if "changes" in rule:
                return None, f"CNA {assigner}: rule with changes", "ambiguous"
            applies = _cna_rule_applies(rule, observed, version)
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


_GITHUB_REPO = re.compile(r"github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)", re.I)


def _repos_of(entry: dict) -> set[str]:
    """The GitHub repositories an affected entry names (repo, collectionURL, packageURL), lowercased."""
    found = set()
    for key in ("repo", "collectionURL", "packageURL"):
        value = entry.get(key)
        if isinstance(value, str):
            if value.startswith("pkg:github/"):
                found.add(value[len("pkg:github/"):].split("@")[0].lower())
            found.update(m.group(1).lower().removesuffix(".git") for m in _GITHUB_REPO.finditer(value))
    return found


def entry_identity(entry: dict, info: dict) -> str | None:
    """Whether an affected entry is the component's upstream: None when it does not name the product; OTHER when it
    names a GitHub repository other than the upstream's (a homonym of another project); UPSTREAM when it names the
    upstream's repository, or a vendor of the upstream; UNPROVEN otherwise (n/a, a distribution package, another
    vendor without a repository): a product name alone proves nothing."""
    names = {entry[k].strip().lower() for k in ("product", "packageName") if isinstance(entry.get(k), str)}
    if not names & set(info["products"]):
        return None
    repos = _repos_of(entry)
    if repos:
        return "UPSTREAM" if info.get("repo", "").lower() in repos else "OTHER"
    vendor = entry.get("vendor").strip().lower() if isinstance(entry.get("vendor"), str) else ""
    return "UPSTREAM" if vendor in info.get("vendors", ()) else "UNPROVEN"


def record_identity(record: dict, info: dict) -> tuple[str, list[dict], str]:
    """(UPSTREAM, the upstream entries, basis) | (OTHER, [], the other project) | (UNPROVEN, [], basis). Only the
    entries that name the product speak for it: an entry of another product in the same record never decides, nor
    lends its repository to them. A record with no upstream entry is OTHER only when every entry that names the
    product names a repository of its own, another than the upstream's (a homonym proven by itself). A vendor alone
    proves nothing, even when it owns a repository that another product's entry of the record names (the same owner
    of two products is no link between the evaluated entry and that repository): any other entry naming the product
    leaves it UNPROVEN."""
    entries = [e for e in record.get("containers", {}).get("cna", {}).get("affected", []) or [] if isinstance(e, dict)]
    named = [(k, e) for k, e in ((entry_identity(e, info), e) for e in entries) if k is not None]
    upstream = [e for k, e in named if k == "UPSTREAM"]
    if upstream:
        return "UPSTREAM", upstream, "the CNA names the upstream (vendor or repository)"
    if named and all(kind == "OTHER" for kind, _ in named):
        others = {r for _, entry in named for r in _repos_of(entry)} - {info.get("repo", "").lower()}
        return "OTHER", [], f"the record is of another project ({', '.join(sorted(others))})"
    vendors = sorted({str(e.get("vendor")) for k, e in named if k == "UNPROVEN"})
    return "UNPROVEN", [], f"the CNA names the product but not its upstream (vendor {', '.join(vendors) or 'absent'})"


def _node_entries(src: Sources) -> dict[str, dict] | None:
    if "nodejs/security-wg-core.json" not in src.files:
        return None
    entries: dict[str, dict] = {}
    for key, entry in src.json("nodejs/security-wg-core.json").items():
        for cve in entry.get("cve", []) or []:
            if cve in entries:
                entries[cve] = {**entries[cve], "_duplicate": sorted({*entries[cve].get("_duplicate", [entries[cve]["_id"]]), key})}
            else:
                entries[cve] = {**entry, "_id": key}
    return entries


def decide_component(src: Sources, index: dict, name: str, version: str, node_version: str, node: dict | None) -> dict:
    tool = d46()
    info = COMPONENTS.get(name)
    row = {"name": name, "version": version, "class": (info or {}).get("class"), "advisories": []}
    if info is None:
        return {**row, "state": "INCONCLUSIVE", "basis": "no closure rule for this component"}
    if info["class"] == "C":
        return {**row, "state": "INCONCLUSIVE", "basis": "class C: a source proof per compiled copy (slice c3)"}
    reasons = []
    cvelist = index["cvelist"]
    if not cvelist.get("usable"):
        reasons.append(f"cvelistV5: {cvelist.get('reason')}")
    if node is None:
        reasons.append("the Node security index was not captured")
    feed, page_cves = None, set()
    if info["class"] == "A":
        feed, why = _feed_items(src, name)
        if feed is None:
            reasons.append(why)
    else:
        rel = f"pages/{name}.html"
        if rel not in src.files:
            reasons.append("the vendor page was not captured")
        else:
            page_cves = set(_CVE_RE.findall(src.text(rel)))
            if not page_cves:
                reasons.append("the vendor page names no CVE: it was not read as expected")
    if reasons:
        return {**row, "state": "INCONCLUSIVE", "basis": "; ".join(reasons)}
    advisories: dict[str, dict] = {}
    for item in feed or []:
        if item.get("withdrawn_at"):
            continue
        key = item.get("cve_id") or item.get("ghsa_id")
        advisories.setdefault(key, {"id": key, "ghsa": []})["ghsa"].append(item)
    for cve in sorted(set(cvelist["by_component"].get(name, [])) | page_cves):
        advisories.setdefault(cve, {"id": cve, "ghsa": []})
    for key in sorted(advisories):
        entry = advisories[key]
        decision, basis = None, None
        record = src.json(f"cvelist/{key}.json") if f"cvelist/{key}.json" in src.files else None
        if record is not None and record.get("cveMetadata", {}).get("state") == "REJECTED":
            row["advisories"].append({"id": key, "decision": "EXCLUDED", "basis": "rejected by the CNA"})
            continue
        if key in (node or {}):  # a Node security release names it: its patched range decides, never the label
            patched, basis = tool.node_patched(node[key], node_version)
            decision = None if patched is None else ("UNAFFECTED" if patched else "AFFECTED")
        else:
            identity = record_identity(record, info) if record is not None else ("ABSENT", [], "no CNA record in the package")
            if identity[0] == "UPSTREAM":
                cna = record.get("containers", {}).get("cna", {})
                upstream = {**record, "containers": {**record.get("containers", {}), "cna": {**cna, "affected": identity[1]}}}
                products = tuple(sorted({e[k] for e in identity[1] for k in ("product", "packageName")
                                         if isinstance(e.get(k), str) and e[k].strip().lower() in info["products"]}))
                state, basis, kind = cna_state(upstream, products, version)
            else:
                state, basis, kind = None, identity[2], "silent"  # a CNA without the upstream's identity decides nothing
            if state is not None:
                decision = "AFFECTED" if state else "UNAFFECTED"
            elif kind == "silent" and entry["ghsa"]:
                ghsa_states = [_ghsa_state(g, version) for g in entry["ghsa"]]
                values = {s for s, _ in ghsa_states}
                basis = "; ".join(b for _, b in ghsa_states)
                if len(values) == 1 and None not in values:
                    decision = "AFFECTED" if values.pop() else "UNAFFECTED"
            elif identity[0] == "OTHER" and key not in page_cves:
                # proven another project, and neither the repository's feed nor the vendor page names it
                row["advisories"].append({"id": key, "decision": "EXCLUDED", "basis": identity[2], "identity": "OTHER"})
                continue
            row["advisories"].append({"id": key, "decision": decision or "UNDECIDED", "basis": basis or "no source decides",
                                      "identity": identity[0]})
            continue
        row["advisories"].append({"id": key, "decision": decision or "UNDECIDED", "basis": basis or "no source decides"})
    decisions = {a["decision"] for a in row["advisories"]}
    state = "AFFECTED" if "AFFECTED" in decisions else "INCONCLUSIVE" if "UNDECIDED" in decisions else "COMPLETE"
    basis = (f"{len(row['advisories'])} advisories of a finite set: the {'repository feed' if info['class'] == 'A' else 'vendor page'}"
             f" and the CNA records of the product in cvelistV5 {cvelist.get('tag')}")
    return {**row, "state": state, "basis": basis}


SOURCE_PROOF_DECISION = {"AFFECTED": "AFFECTED", "NOT_AFFECTED": "UNAFFECTED"}  # anything else decides nothing
ZLIB_DECISION = {**SOURCE_PROOF_DECISION, "EXCLUDED": "EXCLUDED"}  # a record the CNA rejected, as in the closure itself


def _component_state(advisories: list[dict]) -> str:
    decisions = {a["decision"] for a in advisories}
    return "AFFECTED" if "AFFECTED" in decisions else "INCONCLUSIVE" if "UNDECIDED" in decisions else "COMPLETE"


def _copies(entry: dict) -> str:
    return ", ".join(f"{c.get('copy')} {c.get('state')}" for c in entry.get("copies") or [] if isinstance(c, dict))


def compose(proposal: dict, proof: dict, proof_sha256: str, approved: dict) -> dict:
    """The closure composed with the source proof of the slice c3 (d41_source_proof.py decidir).

    ``approved`` maps each unit to (Node version, SHA-256 of node-v<version>.tar.xz in the approved SHASUMS256.txt) of
    the checkout this runs from. The proof is refused (ClosureError), never half applied, unless it is a c3 proposal
    of the very cvelistV5 package of the closure (tag, SHA-256 and commit, usable on both sides) and, for every unit
    of the closure, of the approved release: the same Node version on the three sides and the approved Node source;
    for the cut of a candidate, also the same PINS and measurement on both sides (the unit's ``candidate``).
    Then: zlib (class C) takes the per-copy decisions of the proof; an advisory of the closure the proof decides
    takes its decision (NOT_AFFECTED: UNAFFECTED; AFFECTED stays AFFECTED); anything else the proof says decides
    nothing; and the state of a component whose state comes from its advisories is recomputed by the closure's own
    rule, so an absence proved for one advisory never approves the rest of its component. A component the closure
    did not read (INCONCLUSIVE with no list) is never touched by a finding: no state better than the closure's or
    the proof's ever comes out."""
    if not (isinstance(proof, dict) and proof.get("schema") == source_proof().PROPOSAL_SCHEMA and proof.get("approval") == "none"
            and isinstance(proof.get("units"), dict)):
        raise ClosureError("the source proof is not a proposal of d41_source_proof")
    mine, theirs = proposal.get("cvelist") or {}, proof.get("cvelist") or {}
    if not (mine.get("usable") is True and theirs.get("usable") is True
            and (mine.get("tag"), mine.get("sha256"), mine.get("ref_object")) == (theirs.get("tag"), theirs.get("sha256"), theirs.get("commit"))):
        raise ClosureError("the source proof cites another cvelistV5 package than the closure, or an unusable one")
    composed = json.loads(dump(proposal))
    record = {"sha256": proof_sha256, "sources_manifest_sha256": proof.get("sources_manifest_sha256"),
              "cvelist": {k: theirs.get(k) for k in ("tag", "sha256", "commit")}, "units": {}}
    for unit, row in composed["units"].items():
        theirs_unit = proof["units"].get(unit)
        version, source = approved.get(unit) or (None, None)
        if not isinstance(theirs_unit, dict):
            raise ClosureError(f"the source proof has no {unit}")
        if not (version is not None and row.get("node_version") == version and theirs_unit.get("node_version") == version):
            raise ClosureError(f"{unit}: the closure ({row.get('node_version')}) and the source proof ({theirs_unit.get('node_version')}) "
                               f"are not both of the approved release ({version})")
        if theirs_unit.get("node_source_sha256") != source:
            raise ClosureError(f"{unit}: the source proof read another Node source than the approved SHASUMS256.txt lists")
        # the cut of a candidate names the PINS and the measurement it is bound to: the proof must be of the very same ones
        # (the same version and source with another measurement is another candidate); an approved release names none
        if theirs_unit.get("candidate") != row.get("candidate"):
            raise ClosureError(f"{unit}: the source proof was cut for another PINS or measurement than the closure")
        record["units"][unit] = {"node_version": version, "node_source_sha256": source}
        by_name = {c["name"]: c for c in row["components"]}
        zlib = theirs_unit.get("zlib") or {}
        if "zlib" in by_name and isinstance(zlib.get("advisories"), list):
            advisories = [{"id": a["cve"], "decision": ZLIB_DECISION.get(a.get("decision"), "UNDECIDED"),
                           "basis": f"source proof per compiled copy: {_copies(a)}"}
                          for a in zlib["advisories"] if isinstance(a, dict) and isinstance(a.get("cve"), str)]
            # Never a state better than the proof's own. Its list must give its state, save one case: INCONCLUSIVE over
            # a list that would read COMPLETE, a proof that did not read the unit (empty list): the closure's
            # INCONCLUSIVE stays, with the proof's reason. Any other disagreement is a proof that contradicts itself.
            proof_state, derived = zlib.get("state"), _component_state(advisories)
            if derived != proof_state and (proof_state, derived) != ("INCONCLUSIVE", "COMPLETE"):  # an unknown state too
                raise ClosureError(f"{unit}: the source proof of zlib contradicts itself (state {proof_state!r}, its advisories give {derived})")
            if derived == proof_state:
                by_name["zlib"].update(advisories=advisories, state=proof_state,
                                       basis=f"{len(advisories)} advisories of zlib by the rule of the source proof (c3), per compiled copy")
            else:
                reason = str(zlib.get("basis") or "")[:300]
                by_name["zlib"]["basis"] = f"{by_name['zlib'].get('basis')}; the source proof gives zlib INCONCLUSIVE" + (f": {reason}" if reason else "")
        for finding in theirs_unit.get("findings") or []:
            component = by_name.get(finding.get("component")) if isinstance(finding, dict) else None
            decision = SOURCE_PROOF_DECISION.get(finding.get("decision")) if component else None
            if decision is None:
                continue  # the proof decides nothing: the closure's decision stays
            if _component_state(component["advisories"]) != component["state"]:
                # a state that does not come from the component's advisories (a source not captured, no rule, class C:
                # INCONCLUSIVE with no list): the closure did not read it, and no finding touches it
                continue
            for advisory in component["advisories"]:  # a finding that matches no advisory changes nothing
                if advisory["id"] == finding.get("cve"):
                    advisory.update(decision=decision, basis=f"source proof per compiled copy: {_copies(finding)}")
            component["state"] = _component_state(component["advisories"])
        states = {c["state"] for c in row["components"]}
        row["result"] = "REJECT" if "AFFECTED" in states else "PASS" if states == {"COMPLETE"} else "INDETERMINATE"
        row["counts"] = {st: sum(1 for c in row["components"] if c["state"] == st) for st in sorted(states)}
    composed["source_proof"] = record
    return composed


def decidir(src: Sources) -> dict:
    index = src.json("INDEX.json")
    node = _node_entries(src)
    units = {}
    for unit, data in sorted(index["units"].items()):
        components = [decide_component(src, index, name, version, data["version"], node)
                      for name, version in sorted(data["inventory"].items())]
        states = {c["state"] for c in components}
        result = "REJECT" if "AFFECTED" in states else "PASS" if states == {"COMPLETE"} else "INDETERMINATE"
        units[unit] = {"node_version": data["version"], "result": result, "components": components,
                       "counts": {s: sum(1 for c in components if c["state"] == s) for s in sorted(states)},
                       **({"candidate": data["candidate"]} if "candidate" in data else {})}
    return {"schema": PROPOSAL_SCHEMA, "algorithm": ALGORITHM, "approval": "none",
            "policy": "NODE_BUILD_ANY_VULNERABILITY", "sources_manifest_sha256": src.manifest_sha256,
            "cvelist": {k: v for k, v in index["cvelist"].items() if k != "by_component"}, "units": units}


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
        raise ClosureError("a candidate needs --repo, --version and --medicao together")
    units = list(units)
    if len(units) != 1:
        raise ClosureError(f"a candidate is evaluated alone: one unit, not {units}")
    return {"unit": units[0], "repo": args.repo, "version": args.version, "medicao": args.medicao}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="d41_closure", description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="mode", required=True)
    p = sub.add_parser("capturar")
    p.add_argument("out", type=Path)
    p.add_argument("--units", default=",".join(UNITS))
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
    p.add_argument("--prova-fonte", type=Path, help="the sources of the source proof (c3), checked by its own Sources")
    p.add_argument("--json", action="store_true", help="the whole proposal as one JSON document")
    add_candidate_arguments(p)
    args = parser.parse_args(argv)
    try:
        if args.mode == "capturar":
            units = tuple(args.units.split(","))
            if set(units) - set(UNITS):
                raise ClosureError(f"units outside {UNITS}")
            doc = capturar(args.out, units, candidate=candidate_of(args, units))
            failed = [r["label"] for r in doc["records"] if r.get("outcome") not in ("ok", "declared")]
            print(f"RESULT PASS captured into {args.out}" + (f" (not captured: {', '.join(failed)})" if failed else ""))
            return 0
        if args.mode == "recortar":
            recortar(args.capture, args.out, candidate_of(args, Capture(args.capture).doc.get("units") or UNITS))
            print(f"RESULT PASS sources_manifest_sha256={sha256((args.out / 'MANIFEST').read_bytes())}")
            return 0
        if args.mode == "verificar":
            diffs = verificar(args.sources, args.capture, candidate_of(args, Capture(args.capture).doc.get("units") or UNITS))
            print("RESULT FAIL differs: " + "; ".join(diffs) if diffs else "RESULT PASS reproduced")
            return 1 if diffs else 0
        proposal = decidir(Sources(args.sources))
        candidate = candidate_of(args, proposal["units"])
        if candidate is not None:  # the closure must be the cut of this very candidate (its PINS and measurement)
            bound = source_proof().candidate_inventory(candidate["unit"], candidate)[2]
            if proposal["units"][candidate["unit"]].get("candidate") != bound:
                raise ClosureError("the closure is not the cut of this candidate (another PINS or measurement, or the approved release)")
        elif any("candidate" in row for row in proposal["units"].values()):
            raise ClosureError("the closure is the cut of a candidate: name it (--repo, --version and --medicao)")
        if args.prova_fonte is not None:
            tool = source_proof()
            proof = tool.decidir(tool.Sources(args.prova_fonte))
            approved = {unit: tool.unit_release(unit, candidate)[:2] for unit in proposal["units"]}
            proposal = compose(proposal, proof, sha256(tool.dump(proof)), approved)
        if args.json:
            sys.stdout.write(dump(proposal).decode())
            return 0
        print("RESULT " + " ".join(f"{u}={d['result']}(" + ",".join(f"{k}={v}" for k, v in d["counts"].items()) + ")"
                                   for u, d in proposal["units"].items()) + " approval=none")
        return 0
    except ClosureError as exc:
        print(f"RESULT FAIL sources: {exc}")
        return 1
    except Exception as exc:  # noqa: BLE001 - one RESULT line
        print(f"RESULT FAIL internal: {type(exc).__name__}: {exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
