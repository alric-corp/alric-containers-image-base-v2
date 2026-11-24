#!/usr/bin/env python3
"""D46 non-regression evidence of nodejs24: cut the official sources, recalculate, verify (#255).

D46 (OWNER_DECISION 7030960347): "Uma unidade só troca para a rota se a versão da rota trouxer todas as
correções de CVE que o pacote do Wolfi em uso já tem." The Wolfi side is the nodejs-24 package in use and
the system packages that leave the image on a switch (README of the unit, "O que muda na imagem"): the
official binary embeds those libraries instead. This is the reading that does not weaken D46.

Modes, all offline (no network, no AWS):

  recortar CAPTURE_DIR REPO_ROOT OUT_DIR
      Cut, from a full capture of the official sources, what the decision needs into OUT_DIR
      (pipeline/release/nodejs24/coverage/d46-sources/). Checks each APKINDEX signature against the Wolfi
      key pinned in pipeline/melange/keys (tools/wolfi_monitor/apkindex.verify). Writes ORIGENS.json
      (URL, capture instant and SHA-256 of each original) and MANIFEST (sha256sum format, every file).
  recalcular SOURCES_DIR REPO_ROOT
      Print non-regression.json (schema 2 of the generator #255) recalculated from the sources.
  verificar SOURCES_DIR REPO_ROOT EVIDENCE
      Check MANIFEST, recalculate and compare bytes with EVIDENCE. Exit 0 only when identical.
  decisoes SOURCES_DIR REPO_ROOT
      Print the decision of every Wolfi fix, with its basis (for review and the documentation).

Decision of each fix the Wolfi side has (secdb version other than "0"), algorithm version 1:
  FIXED_IN_OFFICIAL  the CNA ranges exclude the embedded version, or the Wolfi fix came with the upstream
                     release (-r0) that the embedded version already contains, or the post-fix code of the
                     fix commit is in every compiled copy;
  NOT_COMPILED       the vulnerable file is not built into the official binary;
  REGRESSION         a compiled copy has the pre-fix code, or the CNA range includes the embedded version;
  UNDETERMINED       nothing above decides; it never counts as fixed and goes to unfixed_known_cves (HOLD).
Wolfi entries under version "0" (declared not affected) are not fixes.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import sys

ALGORITHM = {"name": "d46_non_regression", "version": "1"}
UNIT = "nodejs24"
RELEASE = "24.22.3"
WOLFI_ARCHES = ("x86_64", "aarch64")
SUBJECT_ARCH = {"amd64": "x86_64", "arm64": "aarch64"}
# The Wolfi packages that leave the image when nodejs24 switches (README of the unit, measured 2026-11-19).
CLOSURE = (
    "nodejs-24", "openssl-4.0-libcrypto", "openssl-4.0-libssl", "openssl-provider-legacy-allowed", "libicu79",
    "icu79-data-full", "libbrotlicommon1", "libbrotlidec1", "libbrotlienc1", "c-ares", "libnghttp2-14", "libuv",
    "zlib",
)
# Wolfi origin -> (CNA product names, process.versions key of the official binary; None = the release itself).
EMBEDDED = {
    "nodejs-24": (("node",), None),
    "openssl-4.0": (("OpenSSL",), "openssl"),
    "brotli": (("Brotli",), "brotli"),
    "c-ares": (("c-ares",), "ares"),
    "libuv": (("libuv",), "uv"),
    "nghttp2": (("nghttp2",), "nghttp2"),
    "icu": (("ICU", "icu4c"), "icu"),
    "zlib": (("zlib",), "zlib"),
}
# zlib is embedded twice and neither copy carries a CNA-orderable version: decide from the source of the tag.
ZLIB_COPIES = {
    "deps/zlib": {"readme": "deps/zlib/README.chromium", "build": "deps/zlib/BUILD.gn",
                  "build_entry": '"{file}"'},
    "deps/v8/third_party/zlib": {"readme": "deps/v8/third_party/zlib/README.chromium",
                                 "build": "tools/v8_gypfiles/v8.gyp",
                                 "build_entry": "'<(V8_ROOT)/third_party/zlib/{file}'"},
}
ZLIB_SOURCE_FIXES = {  # CVE -> (file, recognition, upstream reference)
    "CVE-2026-85091": ("gzwrite.c", "patch:zlib/df84af25dc1942490e1d1c899a07619152a46148.patch",
                       "madler/zlib df84af25dc1942490e1d1c899a07619152a46148"),
    "CVE-2026-27171": ("crc32.c", "guard:crc32_combine_gen64:len2 < 0",
                       "madler/zlib v1.3.2: crc32_combine_gen64 returns 0 for len2 < 0"),
}
ZLIB_VERSION_FIXES = {  # older zlib CVEs: upstream release with the fix, file that carries the code
    "CVE-2018-25032": ("1.2.12", "deflate.c"),
    "CVE-2022-37434": ("1.2.13", "inflate.c"),
    "CVE-2023-45853": ("1.3.1", "contrib/minizip/zip.c"),
}
NODE_SOURCES = (
    "deps/zlib/README.chromium", "deps/zlib/BUILD.gn", "deps/zlib/gzwrite.c", "deps/zlib/crc32.c",
    "deps/v8/third_party/zlib/README.chromium", "tools/v8_gypfiles/v8.gyp",
    "deps/v8/third_party/zlib/gzwrite.c", "deps/v8/third_party/zlib/crc32.c",
)
ASSESSMENT = "pipeline/release/nodejs24/coverage/assessment.json"
PINS = f"pipeline/release/nodejs24/v{RELEASE}/PINS"
WOLFI_KEY = "pipeline/melange/keys/wolfi-signing.rsa.pub"
WOLFI_KEY_RECORD = "pipeline/melange/keys/wolfi-signing-key.json"

_CVE_RE = re.compile(r"\ACVE-[0-9]{4}-[0-9]{4,}\Z")


class EvidenceError(Exception):
    """The sources are missing, altered or do not decide what the algorithm needs."""


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def dump(doc) -> bytes:
    return (json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode()


def vkey(version: str):
    return [(0, int(p)) if p.isdigit() else (1, p) for p in re.findall(r"\d+|[a-z]+", str(version).lower())]


# ---------------------------------------------------------------------------------------------- recortar

def _mtime(path: Path) -> str:
    return datetime.fromtimestamp(path.stat().st_mtime, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _apkindex_blocks(text: str, names: set[str]) -> dict[str, list[str]]:
    blocks: dict[str, list[str]] = {}
    for block in re.split(r"\n\s*\n", text):
        fields = dict(line.split(":", 1) for line in block.splitlines() if len(line) > 2 and line[1] == ":")
        if fields.get("P") in names:
            blocks.setdefault(fields["P"], []).append(block.strip("\n") + "\n")
    return blocks


def recortar(capture: Path, repo: Path, out: Path) -> None:
    sys.path.insert(0, str(repo))
    from tools.wolfi_monitor import apkindex  # noqa: E402  (reuse of #215: signed APKINDEX)

    key_record = json.loads((repo / WOLFI_KEY_RECORD).read_text())
    key_bytes = (repo / WOLFI_KEY).read_bytes()
    if sha256(key_bytes) != key_record["expected_sha256"]:
        raise EvidenceError("the pinned Wolfi key differs from its record")
    out.mkdir(parents=True, exist_ok=False)
    origins: dict[str, dict] = {}

    def put(rel: str, data: bytes, url: str, original: Path, cut: str, extra: dict | None = None) -> None:
        target = out / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        origins[rel] = {"url": url, "captured_at": _mtime(original), "original_sha256": sha256(original.read_bytes()),
                        "cut": cut, **(extra or {})}

    # Wolfi: the closure entries of each signed APKINDEX, the newest of each name, and their secdb entries.
    selected: dict[str, dict] = {}
    for arch in WOLFI_ARCHES:
        raw_path = capture / "wolfi" / f"APKINDEX-{arch}.tar.gz"
        raw = raw_path.read_bytes()
        parsed = apkindex.read(raw)
        check = apkindex.verify(raw, parsed, key_bytes.decode())
        if not check["verified"]:
            raise EvidenceError(f"APKINDEX {arch}: {check['reason']}")
        blocks = _apkindex_blocks(parsed["apkindex"], set(CLOSURE))
        chosen = []
        for name in CLOSURE:
            if name not in blocks:
                raise EvidenceError(f"APKINDEX {arch} has no {name}")
            newest = max(blocks[name], key=lambda b: vkey(re.search(r"^V:(.*)$", b, re.M).group(1)))
            chosen.append(newest)
            selected.setdefault(name, {})[arch] = newest
        put(f"wolfi/apkindex-{arch}.txt", "\n".join(chosen).encode(),
            f"https://packages.wolfi.dev/os/{arch}/APKINDEX.tar.gz", raw_path,
            "the newest block of each closure package",
            {"signature": {"verified": True, "entry": check["entry"], "algorithm": check["algorithm"],
                           "key": WOLFI_KEY, "key_sha256": sha256(key_bytes)}})
    secdb_path = capture / "wolfi" / "security.json"
    secdb = json.loads(secdb_path.read_text())
    wanted_origins = {re.search(r"^o:(.*)$", b, re.M).group(1) for per in selected.values() for b in per.values()}
    closure_secdb = {p["pkg"]["name"]: p["pkg"].get("secfixes") or {} for p in secdb["packages"]
                     if p["pkg"]["name"] in wanted_origins}
    put("wolfi/secdb-closure.json", dump(closure_secdb), "https://packages.wolfi.dev/os/security.json", secdb_path,
        "the secfixes of the closure origins")

    # Identifiers: every CVE of those secfixes, through GHSA (GitHub) or OSV aliases when needed.
    aliases: dict[str, dict] = {}
    cve_ids: set[str] = set()
    for fixes in closure_secdb.values():
        for ident in (i for ids in fixes.values() for i in ids):
            if _CVE_RE.fullmatch(ident):
                cve_ids.add(ident)
                continue
            for kind, folder, url in (("ghsa", "ghsa", "https://api.github.com/advisories/{}"),
                                      ("osv", "osv", "https://api.osv.dev/v1/vulns/{}")):
                path = capture / folder / f"{ident}.json"
                if path.is_file():
                    doc = json.loads(path.read_text())
                    cve = doc.get("cve_id") if kind == "ghsa" else next(
                        (a for a in [doc.get("id")] + (doc.get("aliases") or []) if a and _CVE_RE.fullmatch(a)), None)
                    if cve:
                        aliases[ident] = {"cve": cve, "source": url.format(ident),
                                          "source_sha256": sha256(path.read_bytes())}
                        cve_ids.add(cve)
                        break
            else:
                for path in sorted((capture / "osv").glob("*.json")):
                    doc = json.loads(path.read_text())
                    names = [doc.get("id")] + (doc.get("aliases") or [])
                    cve = next((a for a in names if a and _CVE_RE.fullmatch(a)), None)
                    if ident in names and cve:
                        aliases[ident] = {"cve": cve, "source": f"https://api.osv.dev/v1/vulns/{doc['id']}",
                                          "source_sha256": sha256(path.read_bytes())}
                        cve_ids.add(cve)
                        break
    alias_path = out / "aliases.json"
    alias_path.write_bytes(dump(aliases))
    origins["aliases.json"] = {"url": "https://api.github.com/advisories and https://api.osv.dev/v1/vulns",
                               "captured_at": None, "original_sha256": None,
                               "cut": "identifier -> CVE, with the URL and SHA-256 of each record read"}

    # CNA records (CVE JSON 5): metadata and affected ranges of each CVE.
    for cve in sorted(cve_ids):
        path = capture / "cve" / f"{cve}.json"
        doc = json.loads(path.read_text())
        cna = doc["containers"]["cna"]
        compact = {"cveMetadata": {k: doc["cveMetadata"].get(k) for k in
                                   ("cveId", "state", "assignerShortName", "datePublished")},
                   "affected": cna.get("affected", [])}
        put(f"cna/{cve}.json", dump(compact), f"https://cveawg.mitre.org/api/cve/{cve}", path,
            "cveMetadata (id, state, assigner, published) and containers.cna.affected")

    # Node.js security-wg core index: the entries of those CVEs.
    core_path = capture / "node" / "core-index.json"
    core = json.loads(core_path.read_text())
    subset = {k: v for k, v in core.items() if set(v.get("cve", [])) & cve_ids}
    put("nodejs/security-wg-core.json", dump(subset),
        "https://raw.githubusercontent.com/nodejs/security-wg/main/vuln/core/index.json", core_path,
        "the entries that name a CVE of the closure")

    # Source of the official release (tag) and the upstream zlib fix commit.
    for rel in NODE_SOURCES:
        path = capture / "src" / rel.replace("/", "_")
        put(f"node-v{RELEASE}/{rel}", path.read_bytes(),
            f"https://raw.githubusercontent.com/nodejs/node/v{RELEASE}/{rel}", path, "full file")
    for cve, (_, how, _) in ZLIB_SOURCE_FIXES.items():
        if how.startswith("patch:"):
            rel = how[6:]
            commit = rel.rsplit("/", 1)[1].removesuffix(".patch")
            path = capture / "src" / f"zlib-{commit}.patch"
            put(rel, path.read_bytes(), f"https://github.com/madler/zlib/commit/{commit}.patch", path, "full file")

    (out / "ORIGENS.json").write_bytes(dump(origins))
    write_manifest(out)


def write_manifest(sources: Path) -> None:
    lines = [f"{sha256(p.read_bytes())}  {p.relative_to(sources).as_posix()}\n"
             for p in sorted(sources.rglob("*")) if p.is_file() and p.name != "MANIFEST"]
    (sources / "MANIFEST").write_text("".join(lines))


# ---------------------------------------------------------------------------------------------- recalcular

class Sources:
    """The cut sources, checked against MANIFEST before any read."""

    def __init__(self, root: Path) -> None:
        self.root = root
        manifest = (root / "MANIFEST").read_bytes()
        self.manifest_sha256 = sha256(manifest)
        listed = {}
        for line in manifest.decode().splitlines():
            digest, _, rel = line.partition("  ")
            if not re.fullmatch(r"[0-9a-f]{64}", digest) or not rel or rel in listed:
                raise EvidenceError(f"malformed MANIFEST line: {line!r}")
            listed[rel] = digest
        present = {p.relative_to(root).as_posix() for p in root.rglob("*")
                   if (p.is_file() or p.is_symlink()) and p.name != "MANIFEST"}
        if present != set(listed):
            raise EvidenceError(f"files and MANIFEST differ: {sorted(present ^ set(listed))}")
        for rel, digest in listed.items():
            path = root / rel
            if path.is_symlink() or sha256(path.read_bytes()) != digest:
                raise EvidenceError(f"{rel} differs from MANIFEST")

    def bytes(self, rel: str) -> bytes:
        return (self.root / rel).read_bytes()

    def json(self, rel: str):
        return json.loads(self.bytes(rel))

    def text(self, rel: str) -> str:
        return self.bytes(rel).decode()


def _apkindex_entries(src: Sources) -> dict[str, dict]:
    origins = src.json("ORIGENS.json")
    packages: dict[str, dict] = {}
    for arch in WOLFI_ARCHES:
        rel = f"wolfi/apkindex-{arch}.txt"
        index_sha = origins[rel]["original_sha256"]
        for block in re.split(r"\n\s*\n", src.text(rel)):
            fields = dict(line.split(":", 1) for line in block.splitlines() if len(line) > 2 and line[1] == ":")
            if not fields:
                continue
            pkg = packages.setdefault(fields["P"], {"name": fields["P"], "apkindex": {}})
            for key, value in (("version", fields["V"]), ("origin", fields["o"])):
                if pkg.setdefault(key, value) != value:
                    raise EvidenceError(f"{fields['P']}: {key} differs between architectures")
            pkg["apkindex"][arch] = {"checksum": fields["C"], "index_sha256": index_sha}
    missing = [n for n in CLOSURE if n not in packages or set(packages[n]["apkindex"]) != set(WOLFI_ARCHES)]
    if missing:
        raise EvidenceError(f"closure packages without an APKINDEX entry on both architectures: {missing}")
    return packages


def _cna_affected(record: dict | None, products: tuple[str, ...], version: str):
    if record is None:
        return None, "no CNA record"
    assigner = record["cveMetadata"].get("assignerShortName")
    decided = None
    for entry in record.get("affected", []):
        if (entry.get("product") or "").lower() not in {p.lower() for p in products}:
            continue
        decided = False if decided is None else decided
        for r in entry.get("versions", []):
            if r.get("status") != "affected":
                continue
            lo, hi = r.get("version"), r.get("lessThan") or r.get("lessThanOrEqual")
            if not re.fullmatch(r"[0-9.]+", version):
                return None, f"embedded version {version} is not orderable"
            if hi and re.fullmatch(r"[0-9]+\.\*", hi):
                if version.split(".")[0] == hi[:-2]:
                    return True, f"CNA {assigner}: {version} in line {hi}"
                continue
            if not hi or "*" in hi:
                return None, f"CNA {assigner}: range {lo}..{hi} not orderable"
            lo_ok = lo in (None, "0") or vkey(lo) <= vkey(version)
            hi_ok = vkey(version) < vkey(hi) if r.get("lessThan") else vkey(version) <= vkey(hi)
            if lo_ok and hi_ok:
                return True, f"CNA {assigner}: {version} in [{lo}, {hi}{')' if r.get('lessThan') else ']'}"
    if decided is None:
        return None, f"CNA {assigner}: no product {list(products)}"
    return False, f"CNA {assigner}: {version} outside every affected range"


def _hunk_sides(patch: str, file_name: str) -> tuple[list[str], list[str]]:
    old, new, current, in_hunk = [], [], None, False
    for line in patch.splitlines():
        if line.startswith("+++ "):
            current, in_hunk = (line[6:] if line.startswith("+++ b/") else line[4:]), False
        elif line.startswith("@@"):
            in_hunk = True
        elif in_hunk and current == file_name and line[:1] in (" ", "-", "+"):
            body = " ".join(line[1:].split())
            if body:
                if line[0] in (" ", "-"):
                    old.append(body)
                if line[0] in (" ", "+"):
                    new.append(body)
    if not old or not new:
        raise EvidenceError(f"the fix patch has no hunk for {file_name}")
    return old, new


def _contains(lines: list[str], seq: list[str]) -> bool:
    return any(lines[i:i + len(seq)] == seq for i in range(len(lines) - len(seq) + 1))


def _fix_state(src: Sources, copy: str, cve: str) -> str:
    file_name, how, _ = ZLIB_SOURCE_FIXES[cve]
    text = src.text(f"node-v{RELEASE}/{copy}/{file_name}")
    if how.startswith("patch:"):
        old, new = _hunk_sides(src.text(how[6:]), file_name)
        norm = [" ".join(l.split()) for l in text.splitlines() if l.strip()]
        return "FIXED" if _contains(norm, new) else "UNFIXED" if _contains(norm, old) else "UNDETERMINED"
    _, func, needle = how.split(":", 2)
    match = re.search(r"uLong ZEXPORT " + re.escape(func) + r"\(z_off64_t len2\) \{(.*?)\n\}", text, re.S)
    if not match:
        return "UNDETERMINED"
    return "FIXED" if needle in match.group(1) else "UNFIXED"


def _compiled(src: Sources, copy: str, file_name: str) -> bool:
    info = ZLIB_COPIES[copy]
    return info["build_entry"].format(file=file_name) in src.text(f"node-v{RELEASE}/{info['build']}")


def _upstream(src: Sources, copy: str) -> str:
    match = re.search(r"^Version: (\S+)$", src.text(f"node-v{RELEASE}/{ZLIB_COPIES[copy]['readme']}"), re.M)
    if not match:
        raise EvidenceError(f"no upstream version in the README of {copy}")
    return match.group(1)


def _release_inputs(repo: Path) -> tuple[dict, dict]:
    pins = {f[1]: f[2] for f in (l.split() for l in (repo / PINS).read_text().splitlines()) if f and f[0] == "binary"}
    subjects = {arch: pins[melange] for arch, melange in SUBJECT_ARCH.items()}
    assessment = json.loads((repo / ASSESSMENT).read_text())
    if {s["architecture"]: s["node_sha256"] for s in assessment["subjects"]} != subjects:
        raise EvidenceError("the coverage assessment is not bound to the bin/node of PINS")
    inventories = {s["architecture"]: s["inventory"] for s in assessment["subjects"]}
    if inventories["amd64"] != inventories["arm64"]:
        raise EvidenceError("the embedded inventory differs between architectures")
    return subjects, inventories["amd64"]


def decide(src: Sources, repo: Path) -> dict:
    subjects, inventory = _release_inputs(repo)
    packages = _apkindex_entries(src)
    secdb = src.json("wolfi/secdb-closure.json")
    aliases = {k: v["cve"] for k, v in src.json("aliases.json").items()}
    core = {c: v for v in src.json("nodejs/security-wg-core.json").values() for c in v.get("cve", [])}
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
                products, inv_key = EMBEDDED.get(origin, ((), None))
                if not _CVE_RE.fullmatch(cve):
                    row.update(decision="UNDETERMINED", basis="identifier without a CVE alias")
                elif origin == "zlib":
                    copies = []
                    for copy in ZLIB_COPIES:
                        upstream = _upstream(src, copy)
                        if cve in ZLIB_SOURCE_FIXES:
                            file_name = ZLIB_SOURCE_FIXES[cve][0]
                            state = _fix_state(src, copy, cve) if _compiled(src, copy, file_name) else "NOT_COMPILED"
                            basis = f"{file_name} ({ZLIB_SOURCE_FIXES[cve][2]})"
                        elif cve in ZLIB_VERSION_FIXES:
                            fixed_in, file_name = ZLIB_VERSION_FIXES[cve]
                            built = _compiled(src, copy, file_name)
                            state = ("NOT_COMPILED" if not built
                                     else "FIXED" if vkey(upstream) >= vkey(fixed_in) else "UNFIXED")
                            basis = f"{file_name}, upstream {upstream} against the fix in {fixed_in}"
                        else:
                            state, basis = "UNDETERMINED", "no rule for this zlib CVE"
                        copies.append({"copy": copy, "upstream": upstream, "state": state, "basis": basis})
                    states = {c["state"] for c in copies}
                    row.update(decision="REGRESSION" if "UNFIXED" in states else
                               "UNDETERMINED" if "UNDETERMINED" in states else
                               "NOT_COMPILED" if states == {"NOT_COMPILED"} else "FIXED_IN_OFFICIAL",
                               copies=copies, official=inventory.get("zlib"))
                else:
                    embedded = RELEASE if inv_key is None else inventory.get(inv_key)
                    if embedded is None:
                        row.update(decision="UNDETERMINED", basis=f"{origin} is not in the embedded inventory")
                        rows.append(row)
                        continue
                    record = None
                    if (src.root / f"cna/{cve}.json").is_file():
                        record = src.json(f"cna/{cve}.json")
                    affected, basis = _cna_affected(record, products, embedded)
                    if affected is None and wolfi_version.endswith("-r0") and vkey(wolfi_version[:-3]) <= vkey(embedded):
                        affected, basis = False, f"Wolfi fixed it with upstream {wolfi_version[:-3]} (-r0); embedded {embedded}"
                    if origin == "nodejs-24" and cve in core:
                        basis += f"; security-wg patched {core[cve].get('patched')}"
                    row.update(decision={True: "REGRESSION", False: "FIXED_IN_OFFICIAL", None: "UNDETERMINED"}[affected],
                               basis=basis, official=embedded)
                rows.append(row)
    return {"packages": packages, "subjects": subjects, "rows": rows, "wolfi_declared_not_affected": not_affected}


def recalcular(src: Sources, repo: Path) -> bytes:
    result = decide(src, repo)
    rows = result["rows"]
    fixed = sorted({r["id"] for r in rows if _CVE_RE.fullmatch(r["id"])})
    open_ids = sorted({r["id"] for r in rows if r["decision"] in ("REGRESSION", "UNDETERMINED")})
    if any(not _CVE_RE.fullmatch(r["id"]) for r in rows):
        raise EvidenceError("a Wolfi fix has no CVE identifier; the evidence cannot list it")
    ordered = [result["packages"][n] for n in CLOSURE]
    evidence = {
        "schema_version": 2,
        "unit": UNIT,
        "upstream_version": RELEASE,
        "subjects": result["subjects"],
        "algorithm": ALGORITHM,
        "sources_manifest_sha256": src.manifest_sha256,
        "baseline": {
            "packages": [{"name": p["name"], "version": p["version"], "origin": p["origin"],
                          "apkindex": dict(sorted(p["apkindex"].items()))} for p in ordered],
            "fixed_cves": fixed,
            "empty_reason": None if fixed else "the secdb of the closure lists no fix at the versions in use",
        },
        "candidate_fixed_cves": sorted({r["id"] for r in rows if r["decision"] in ("FIXED_IN_OFFICIAL", "NOT_COMPILED")}),
        "unfixed_known_cves": open_ids,
    }
    return dump(evidence)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="d46_non_regression", description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="mode", required=True)
    p = sub.add_parser("recortar")
    p.add_argument("capture", type=Path)
    p.add_argument("repo", type=Path)
    p.add_argument("out", type=Path)
    for name in ("recalcular", "decisoes"):
        p = sub.add_parser(name)
        p.add_argument("sources", type=Path)
        p.add_argument("repo", type=Path)
    p = sub.add_parser("verificar")
    p.add_argument("sources", type=Path)
    p.add_argument("repo", type=Path)
    p.add_argument("evidence", type=Path)
    args = parser.parse_args(argv)
    try:
        if args.mode == "recortar":
            recortar(args.capture, args.repo, args.out)
            return 0
        src = Sources(args.sources)
        if args.mode == "decisoes":
            sys.stdout.write(dump(decide(src, args.repo)).decode())
            return 0
        recalculated = recalcular(src, args.repo)
        if args.mode == "recalcular":
            sys.stdout.write(recalculated.decode())
            return 0
        if args.evidence.read_bytes() != recalculated:
            print("RESULT FAIL evidence-differs: the recalculation does not reproduce the evidence bytes")
            return 1
        print(f"RESULT PASS sha256={sha256(recalculated)} sources_manifest_sha256={src.manifest_sha256}")
        return 0
    except EvidenceError as exc:
        print(f"RESULT FAIL sources: {exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
