#!/usr/bin/env python3
"""Producer of the release material of a Node.js unit: acquire, assemble and verify it (#255).

The recipe generator reads from a candidate tree `pipeline/release/<unit>/v<version>/{PINS, SHASUMS256.txt,
SHASUMS256.txt.sig}` and nothing produced them. This producer does, from the official sources only, with the
trust of a protected commit: the URLs, the pinned keys and the verifier come from the generator's registry
(`pipeline/recipe_generator/origins.json`) at `--trust-commit`, read by `load_trust_policy`, never from the
captured material, which is data.

Modes (each prints one RESULT line: PASS or FAIL <code>: <reason>):

  adquirir OUT --unit U --version X --trust-commit SHA [--trust-git-dir DIR] [--source]
      The only mode that uses the network. GETs, with the collector of #215 (tools/wolfi_monitor/fetch.Collector:
      https only, every redirect checked, start and end instant and the SHA-256 of each body in coleta.json),
      the release index, the signed manifest, its detached signature and the tarball of each required
      architecture; with --source, also the signed source tarball node-v<version>.tar.xz (label "source"), for the
      D41 inventory. Hosts are widened, for this process only, to the family's allowed hosts (nodejs.org).
  montar CAPTURE OUT --unit U --trust-commit SHA [--trust-git-dir DIR]
      Offline. Checks the capture (every body against its SHA-256, the requested URLs exactly the ones of the
      policy, every observed path by the generator's own rule, renderer.check_observed_path), discovers the signer among the pinned keys with the trusted
      verify-release.sh (--latest), checks each tarball against the signed manifest, extracts bin/node of each
      architecture (ELF machine checked) and writes, under OUT:
        v<version>/PINS                 the bytes the generator emits (pins_checker.format_pins_text), verified
                                        again by verify-release.sh in its pinned mode;
        v<version>/SHASUMS256.txt       the signed manifest, as acquired;
        v<version>/SHASUMS256.txt.sig   its signature, as acquired;
        acquisitions.json               one record per artifact URL, for the generator's --acquisitions;
        subjects.json                   architecture, ELF machine and SHA-256 of each bin/node;
        PRODUCAO.json                   what was produced from what: the capture, the index entry, the digests.
        source.json                     only when the capture holds the source tarball: its SHA-256 (checked against
                                        the signed manifest) and the digest of each deps/<component> tree, read
                                        from the tarball's members, nothing extracted, no link followed.
      Every file is deterministic for one capture and one trust commit. A capture without the source tarball
      produces exactly the files above it, byte for byte as before the source label existed.
  verificar CAPTURE PRODUCED --unit U --trust-commit SHA [--trust-git-dir DIR] [--escopo tudo|release] [--json]
      Offline. Runs montar again in memory and compares every file, byte for byte. With --escopo release,
      PRODUCED is the root of a candidate checkout, read as data: only <release_dir>/v<version>/ of the trusted
      registry is compared, and every component from that root down is checked (resolver.candidate_directory,
      resolver.read_candidate): nothing behind a symbolic link is read.

The version, from --version or from the capture, is checked in every mode, before any URL is built, by the
generator's own rule (renderer.check_release_version): canonical x.y.z of the unit's major line.

What it does not do: it measures no inventory (process.versions needs the binary to run: node_gate.py medir runs
the official bin/node and node_gate.py inventario compares it with the approved assessment), decides no D41/D46
(d46_non_regression.py), opens no PR and moves no release.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import lzma
import os
from pathlib import Path
import re
import stat
import sys
import tarfile
import tempfile
import urllib.request
from urllib.parse import urlsplit

REPO_ROOT = Path(__file__).resolve().parents[2]  # the protected checkout this code runs from
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from pipeline.recipe_generator.crypto import verify_manifest_signature  # noqa: E402
from pipeline.recipe_generator.models import RecipeGenerationError, TrustPolicy  # noqa: E402
from pipeline.recipe_generator.pins_checker import format_pins_text  # noqa: E402
from pipeline.recipe_generator.renderer import _validate_hop, check_observed_path, check_release_version  # noqa: E402
from pipeline.recipe_generator.resolver import (  # noqa: E402
    CandidatePathError, candidate_directory, load_trust_policy, read_candidate)

PRODUCER = {"name": "release_evidence", "version": "1"}
INDEX_URL_TEMPLATE = "https://{host}/dist/index.json"
ELF_MACHINE = {"amd64": 62, "arm64": 183}  # x86_64 and aarch64
MAX_BINARY_BYTES = 512 * 1024 * 1024
MAX_TARBALL_BYTES = 64 * 1024 * 1024  # the collector's own limit
_SHA_RE = re.compile(r"\A[0-9a-f]{64}\Z")
_MANIFEST_LINE_RE = re.compile(r"\A([0-9a-f]{64})  (\S+)\Z")
OUTPUT_FILES = ("PINS", "SHASUMS256.txt", "SHASUMS256.txt.sig")
SOURCE_FILENAME_TEMPLATE = "node-v{version}.tar.xz"  # the signed source tarball, under package_url_template
MAX_SOURCE_UNPACKED = 3 * 1024 * 1024 * 1024  # bytes of all members together: an archive past it is refused
MAX_SOURCE_MEMBERS = 400_000
DEPS_TREE_FORMAT = "deps-tree-v2"  # one JSON array per member: [kind, mode, digest or link target, path]


# Reasons a redirect target is refused for, matched on the generator's hop message with the URL taken out. Only the
# reason is ever printed or recorded at acquisition: never any part of a refused URL (a signed query, credentials).
_REFUSAL_REASONS = (
    ("query string or fragment", "query-or-fragment"),
    ("credentials or explicit port", "credentials-or-port"),
    ("must use https scheme", "scheme"),
    ("is not in authorized hosts", "host"),
    ("invalid host authority", "host"),
    ("path traversal or double slash", "path-traversal"),
    ("leaves the authorized", "path-prefix"),
    ("cannot be parsed", "unparseable"),
    ("malformed or unsafe URL", "unsafe-characters"),
)


def refusal_reason(message: str) -> str:
    """One reason of _REFUSAL_REASONS for a generator hop message whose URL was already taken out, else
    "refused": a fixed word, whatever the message holds."""
    for fragment, reason in _REFUSAL_REASONS:
        if fragment in message:
            return reason
    return "refused"


class ProducerError(Exception):
    """The capture, the trust or the material does not hold; code names the failing check."""

    def __init__(self, code: str, reason: str) -> None:
        super().__init__(f"{code}: {reason}")
        self.code = code


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def dump(doc) -> bytes:
    return (json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode()


# ------------------------------------------------------------------------------------------------- policy

class ReleasePolicy:
    """The URLs and names of one release, from the trust commit's registry; never from the capture."""

    def __init__(self, trust: TrustPolicy, version: str, source: bool = False) -> None:
        family = trust.origins["families"][trust.family]
        unit = family["units"][trust.unit]
        try:  # the generator's own rule, before any URL: canonical x.y.z of this unit's major line
            check_release_version(version, unit=trust.unit, major=unit["major"])
        except RecipeGenerationError as exc:
            raise ProducerError("version", exc.message) from exc
        self.trust = trust
        self.version = version
        self.release_dir = unit["release_dir"]
        self.allowed_hosts = tuple(family["allowed_hosts"])
        self.hosts = frozenset(self.allowed_hosts)
        self.path_prefix = family.get("redirect_path_prefix", "/dist/v")
        if len(self.hosts) != 1:
            raise ProducerError("policy", f"expected one allowed host, the registry lists {sorted(self.hosts)}")
        self.index_url = INDEX_URL_TEMPLATE.format(host=next(iter(self.hosts)))
        self.manifest_url = family["manifest_url_template"].format(version=version)
        self.signature_url = family["signature_url_template"].format(version=version)
        self.tarballs: dict[str, dict[str, str]] = {}
        for arch in trust.origins["required_architectures"]:
            platform = family["platform_by_arch"][arch]
            self.tarballs[arch] = {
                "platform": platform,
                "name": family["tarball_filename_template"].format(version=version, platform=platform),
                "url": family["tarball_url_template"].format(version=version, platform=platform),
            }
        if set(self.tarballs) != set(ELF_MACHINE):
            raise ProducerError("policy", f"architectures {sorted(self.tarballs)} have no ELF rule here")
        self.source: dict[str, str] | None = None
        if source:  # the release directory of the registry, the file name fixed here
            base = family["package_url_template"].format(version=version)
            if not base.endswith("/"):
                raise ProducerError("policy", "package_url_template does not name a release directory")
            name = SOURCE_FILENAME_TEMPLATE.format(version=version)
            self.source = {"name": name, "url": base + name}

    def labels(self) -> dict[str, tuple[str, str]]:
        """label -> (kind, url) of every body montar needs."""
        out = {"index": ("index", self.index_url), "manifest": ("manifest", self.manifest_url),
               "signature": ("signature", self.signature_url)}
        out.update({f"tarball-{arch}": ("tarball", t["url"]) for arch, t in self.tarballs.items()})
        if self.source is not None:
            out["source"] = ("source", self.source["url"])
        return out

    def hop_prefix(self, label: str) -> str:
        """The path every hop of ``label`` must stay under: the generator's prefix for the four artifacts; the
        index, which is no artifact of the generator, only its own path."""
        return urlsplit(self.index_url).path if label == "index" else self.path_prefix

    def check_hop(self, label: str, url, index: int) -> None:
        """Hop ``index`` of the observed path of ``label`` (0 is the requested URL), in full (query and fragment
        included), by the generator's hop rule."""
        try:
            _validate_hop(url, allowed_hosts=self.allowed_hosts, path_prefix=self.hop_prefix(label),
                          context=f"{label}.observed_urls[{index}]")
        except RecipeGenerationError as exc:
            raise ProducerError("capture", exc.message) from exc

    def hop_refusal(self, label: str, url, index: int) -> str | None:
        """None when ``url`` is an authorized hop of ``label``, else the reason, with nothing of the URL."""
        try:
            self.check_hop(label, url, index)
        except ProducerError as exc:
            return refusal_reason(str(exc).replace(str(url), ""))
        return None

    def check_observed(self, label: str, observed: list) -> None:
        """A whole observed path by the generator's rule (renderer.check_observed_path): every hop authorized
        and the last one the canonical URL. The producer never records a path the generator refuses."""
        try:
            check_observed_path(self.labels()[label][1], observed, allowed_hosts=self.allowed_hosts,
                                path_prefix=self.hop_prefix(label), context=label)
        except RecipeGenerationError as exc:
            raise ProducerError("capture", exc.message) from exc


def trust_policy(args) -> TrustPolicy:
    git_dir = Path(args.trust_git_dir).resolve() if args.trust_git_dir else REPO_ROOT
    try:
        return load_trust_policy(git_dir=git_dir, trust_commit=args.trust_commit, unit=args.unit)
    except RecipeGenerationError as exc:
        raise ProducerError(f"trust-{exc.code.lower()}", exc.message) from exc


# ------------------------------------------------------------------------------------------------ capture

def adquirir(policy: ReleasePolicy, out: Path) -> None:
    sys.path.insert(0, str(REPO_ROOT))
    from tools.wolfi_monitor import fetch  # noqa: E402  (#215: the GET-only collector)

    previous = fetch.ALLOWED_HOSTS
    fetch.ALLOWED_HOSTS = frozenset(policy.hosts)  # this process only, the family's hosts alone; every hop checked
    try:
        current: dict = {}

        def opener(redirects):  # the collector's own opener, with the producer's redirect handler in front
            current["handler"] = _PolicyRedirects(redirects, policy, current["label"], fetch.HostNotAllowed)
            return fetch._build(current["handler"])

        collector = fetch.Collector(str(out), max_bytes=MAX_TARBALL_BYTES, opener_factory=opener)
        failures = []
        for label, (kind, url) in policy.labels().items():
            current.update(label=label, handler=None)
            record, body = collector.get(label, kind, url)
            refused = getattr(current["handler"], "refused", None)
            if refused:  # label, hop and reason; the collector's record holds the same, nothing of the URL
                failures.append(f"{label} path {refused}")
                continue
            if body is None:
                failures.append(f"{label} {record.get('outcome')} {record.get('error', '')}".strip())
                continue
            try:  # the whole recorded path, as montar will read it, before the capture is saved
                policy.check_observed(label, [url] + [hop["to"] for hop in record.get("redirects") or []])
                if record.get("final_url") != url:
                    raise ProducerError("capture", f"final URL {record.get('final_url')} is not {url}")
            except ProducerError as exc:
                failures.append(f"{label} path {exc}")
        collector.save({"unit": policy.trust.unit, "release": policy.version, "producer": PRODUCER,
                        "trust_commit": policy.trust.trust_commit})
    finally:
        fetch.ALLOWED_HOSTS = previous
    if failures:
        raise ProducerError("acquisition", "; ".join(failures))


class _PolicyRedirects(urllib.request.HTTPRedirectHandler):
    """The collector's redirect handler with the Node rule first. The collector stays the one of #215; this is
    the producer's own opener configuration.

    Each target is checked as the server sent it: the Location header, exactly one, before urllib parses,
    recomposes, quotes and joins it (http_error_302, which can drop an empty "?" or "#"). urllib must then hand
    redirect_request that same text, so the path the collector records is the one the server sent and the rule
    passed. A refusal names the label, the hop and a fixed reason, never the URL: a signed query or credentials
    of a refused target reach neither coleta.json nor stdout."""

    def __init__(self, inner, policy: ReleasePolicy, label: str, refusal) -> None:
        super().__init__()
        self.inner, self.policy, self.label, self.refusal = inner, policy, label, refusal
        self.followed, self.refused, self.sent = 0, None, None

    def _refuse(self, fp, reason: str):
        self.refused = f"hop {self.followed} refused ({reason})"
        if fp is not None:
            fp.close()
        raise self.refusal(f"{self.label} {self.refused}")

    def http_error_302(self, req, fp, code, msg, headers):
        self.followed += 1
        locations = headers.get_all("location") or []
        if len(locations) != 1:
            self._refuse(fp, "location-header")
        reason = self.policy.hop_refusal(self.label, locations[0], self.followed)
        if reason is not None:
            self._refuse(fp, reason)
        self.sent = locations[0]
        return super().http_error_302(req, fp, code, msg, headers)

    # The base class binds these names to its own http_error_302; each must reach the override.
    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if newurl != self.sent:  # urllib's parse, quote and join changed the text that was checked
            self._refuse(fp, "normalized")
        return self.inner.redirect_request(req, fp, code, msg, headers, newurl)


class Capture:
    """A capture of the collector, checked before any read: the unit and release it names, the requested URLs
    exactly the ones of the policy, every hop on an allowed host under the release path, every body against
    its SHA-256."""

    def __init__(self, root: Path, policy: ReleasePolicy) -> None:
        self.root = root
        try:
            self.raw = (root / "coleta.json").read_bytes()
            self.doc = json.loads(self.raw)
        except (OSError, ValueError) as exc:
            raise ProducerError("capture", f"coleta.json cannot be read: {exc}") from exc
        if (self.doc.get("unit"), self.doc.get("release")) != (policy.trust.unit, policy.version):
            raise ProducerError("capture", f"the capture names {self.doc.get('unit')} {self.doc.get('release')}")
        wanted = policy.labels()
        listed = [r.get("label") for r in self.doc.get("records", []) if isinstance(r, dict)]
        if len(listed) != len(set(listed)) or len(listed) != len(self.doc.get("records", [])):
            raise ProducerError("capture", f"coleta.json records a label twice or holds a non-record: {listed}")
        records = {r.get("label"): r for r in self.doc.get("records", [])}
        if set(records) != set(wanted):
            raise ProducerError("capture", f"labels {sorted(records)} are not exactly {sorted(wanted)}")
        self.records: dict[str, dict] = {}
        self.bodies: dict[str, bytes] = {}
        for label, (kind, url) in wanted.items():
            record = records[label]
            if record.get("method") != "GET" or record.get("outcome") != "ok" or record.get("status") != 200:
                raise ProducerError("capture", f"{label} was not an observed successful GET")
            if (record.get("kind"), record.get("url")) != (kind, url):
                raise ProducerError("capture", f"{label} requested {record.get('url')}, the policy names {url}")
            redirects = record.get("redirects") or []
            if not isinstance(redirects, list) or not all(isinstance(hop, dict) for hop in redirects):
                raise ProducerError("capture", f"{label}: redirects is not a list of hops")
            hops = [url] + [hop.get("to") for hop in redirects]
            policy.check_observed(label, hops)  # the generator's rule: every hop, and the canonical URL last
            if record.get("final_url") != hops[-1]:
                raise ProducerError("capture", f"{label}: final URL {record.get('final_url')} is not the last hop")
            body = self._read(record.get("file"))
            if sha256(body) != record.get("sha256") or len(body) != record.get("bytes"):
                raise ProducerError("capture", f"{label}: body differs from coleta.json")
            self.records[label], self.bodies[label] = record, body
        self.hops = {label: [url] + [hop["to"] for hop in self.records[label].get("redirects") or []]
                     for label, (_, url) in wanted.items()}

    def _read(self, rel) -> bytes:
        files = self.root / "files"
        if files.is_symlink() or not files.is_dir() or os.path.realpath(files) != os.path.join(os.path.realpath(self.root), "files"):
            raise ProducerError("capture", "files/ is not a directory of the capture itself")
        path = self.root / str(rel)
        if not isinstance(rel, str) or path.is_symlink() or not path.is_file() \
                or not path.resolve().is_relative_to((self.root / "files").resolve()):
            raise ProducerError("capture", f"{rel} is not a regular file of the capture")
        return path.read_bytes()


# --------------------------------------------------------------------------------------------- assembly

def manifest_entries(manifest: bytes) -> dict[str, str]:
    """name -> SHA-256 of the signed manifest; a malformed or repeated line fails."""
    try:
        text = manifest.decode("ascii")
    except UnicodeDecodeError as exc:
        raise ProducerError("manifest", "the manifest is not ASCII") from exc
    entries: dict[str, str] = {}
    for line in text.splitlines():
        match = _MANIFEST_LINE_RE.fullmatch(line)
        if not match or match.group(2) in entries:
            raise ProducerError("manifest", f"malformed or repeated line: {line[:120]!r}")
        entries[match.group(2)] = match.group(1)
    return entries


def index_entry(index: bytes, version: str) -> dict:
    """The entry of the release in the official index: date, security flag, LTS line, files."""
    try:
        rows = json.loads(index)
    except ValueError as exc:
        raise ProducerError("index", f"the release index is not JSON: {exc}") from exc
    found = [r for r in rows if isinstance(r, dict) and r.get("version") == f"v{version}"] if isinstance(rows, list) else []
    if len(found) != 1:
        raise ProducerError("index", f"the release index lists v{version} {len(found)} times")
    entry = found[0]
    return {"version": entry["version"], "date": entry.get("date"), "security": entry.get("security"),
            "lts": entry.get("lts"), "files": sorted(entry.get("files") or [])}


def extract_binary(tarball: bytes, member: str) -> bytes:
    """bin/node of an official tarball: exactly one regular member at the expected path, never a link."""
    try:
        with tarfile.open(fileobj=io.BytesIO(tarball), mode="r:xz") as archive:
            matches = [m for m in archive.getmembers() if m.name == member]
            if len(matches) != 1 or not matches[0].isreg() or matches[0].size > MAX_BINARY_BYTES:
                raise ProducerError("binary", f"{member}: not exactly one regular file in the tarball")
            handle = archive.extractfile(matches[0])
            assert handle is not None
            return handle.read()
    except (tarfile.TarError, lzma.LZMAError, EOFError) as exc:
        raise ProducerError("binary", f"the tarball cannot be read: {exc}") from exc


def deps_digests(tarball: bytes, prefix: str) -> tuple[dict[str, str], dict[str, str]]:
    """The digest of each deps/<component> tree of a signed source tarball, read from its members (nothing is
    extracted, no link is followed), and the SHA-256 of the files directly under deps/.

    The digest of a tree (format DEPS_TREE_FORMAT) is the SHA-256 of the line "deps-tree-v2" followed by one line
    per member below deps/<component>/, sorted by that relative path. Each line is a JSON array with escaped,
    delimited fields (no field can end another, whatever spaces or line breaks a path or a link target holds):
    ["file", "x"|"-", <sha256>, <path>], ["dir", "-", "-", <path>], ["symlink", "-", <target>, <path>],
    ["hardlink", "-", <target>, <path>] (x: any execute bit). Every member of the tarball must lie under <prefix>/,
    once, with a plain path, and be a regular file, a directory or a link: any other type (device, FIFO) is refused
    wherever it is. Two tarballs give the same digest exactly when the trees hold the same paths, types, execute
    bits, contents and link targets."""
    base = f"{prefix}/deps/"
    trees: dict[str, list[tuple[str, str]]] = {}
    files: dict[str, str] = {}
    seen: set[str] = set()
    total = 0
    try:
        with tarfile.open(fileobj=io.BytesIO(tarball), mode="r|xz") as archive:
            for member in archive:
                name = member.name.removeprefix("./").rstrip("/")
                parts = name.split("/")
                if (not name or name.startswith("/") or any(p in ("", ".", "..") for p in parts)
                        or "\n" in name or (name != prefix and not name.startswith(prefix + "/"))):
                    raise ProducerError("source", f"member {member.name[:120]!r} is not a plain path under {prefix}/")
                if name in seen:
                    raise ProducerError("source", f"member {name[:120]!r} appears twice")
                seen.add(name)
                total += max(member.size, 0)
                if len(seen) > MAX_SOURCE_MEMBERS or total > MAX_SOURCE_UNPACKED:
                    raise ProducerError("source", "the source tarball exceeds the producer's limits")
                if not (member.isreg() or member.isdir() or member.issym() or member.islnk()):
                    raise ProducerError("source", f"member {name[:120]!r} is a special file")
                if not name.startswith(base):
                    continue
                component, _, inner = name[len(base):].partition("/")
                if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", component):
                    raise ProducerError("source", f"deps/{component[:64]!r} is not a plain component name")
                if not inner:  # deps/<component> itself, or a file directly under deps/
                    if member.isreg():
                        handle = archive.extractfile(member)
                        files[component] = hashlib.sha256(handle.read() if handle else b"").hexdigest()
                    elif not member.isdir():
                        raise ProducerError("source", f"deps/{component} is neither a directory nor a regular file")
                    continue
                if member.isreg():
                    handle = archive.extractfile(member)
                    digest = hashlib.file_digest(handle, "sha256").hexdigest() if handle else sha256(b"")
                    fields = ["file", "x" if member.mode & 0o111 else "-", digest, inner]
                elif member.isdir():
                    fields = ["dir", "-", "-", inner]
                elif member.issym():
                    fields = ["symlink", "-", member.linkname, inner]
                else:
                    fields = ["hardlink", "-", member.linkname, inner]
                trees.setdefault(component, []).append(
                    (inner, json.dumps(fields, ensure_ascii=True, separators=(",", ":"))))
    except (tarfile.TarError, lzma.LZMAError, EOFError) as exc:
        raise ProducerError("source", f"the source tarball cannot be read: {exc}") from exc
    if not trees:
        raise ProducerError("source", f"the source tarball has no {base} tree")
    digests = {component: sha256((DEPS_TREE_FORMAT + "\n" + "".join(line + "\n" for _, line in sorted(lines))).encode())
               for component, lines in sorted(trees.items())}
    return digests, dict(sorted(files.items()))


def elf_machine(binary: bytes) -> int:
    if len(binary) < 64 or binary[:4] != b"\x7fELF" or binary[4] != 2 or binary[5] != 1:
        raise ProducerError("binary", "bin/node is not a 64-bit little-endian ELF")
    return int.from_bytes(binary[18:20], "little")


def montar(capture_dir: Path, out: Path, policy: ReleasePolicy) -> dict[str, bytes]:
    """Every output file (relative path -> bytes); written to OUT only when OUT is given and all checks pass."""
    trust, version = policy.trust, policy.version
    capture = Capture(capture_dir, policy)
    manifest, signature = capture.bodies["manifest"], capture.bodies["signature"]
    entry = index_entry(capture.bodies["index"], version)

    # 1. The signer, discovered among the pinned keys by the trusted verifier (no PINS yet).
    try:
        discovered = verify_manifest_signature(trust=trust, pins_text=None, manifest_bytes=manifest,
                                               signature_bytes=signature, latest=True)
    except RecipeGenerationError as exc:
        raise ProducerError("signature", exc.message) from exc

    # 2. Each tarball against the signed manifest, then its bin/node.
    signed = manifest_entries(manifest)
    tarballs, binaries, subjects = {}, {}, []
    for arch in sorted(policy.tarballs):
        info = policy.tarballs[arch]
        body = capture.bodies[f"tarball-{arch}"]
        if info["name"] not in signed:
            raise ProducerError("tarball", f"{info['name']} is not in the signed manifest")
        if sha256(body) != signed[info["name"]]:
            raise ProducerError("tarball", f"{info['name']} is {sha256(body)}, the signed manifest says {signed[info['name']]}")
        binary = extract_binary(body, f"node-v{version}-linux-{info['platform']}/bin/node")
        machine = elf_machine(binary)
        if machine != ELF_MACHINE[arch]:
            raise ProducerError("binary", f"{arch}: bin/node has ELF machine {machine}, expected {ELF_MACHINE[arch]}")
        tarballs[arch], binaries[arch] = signed[info["name"]], sha256(binary)
        subjects.append({"architecture": arch, "elf_machine": machine, "node_sha256": binaries[arch],
                         "version": version})

    # 2b. With the source label: the signed source tarball and the digest of each deps/<component> (D41 inventory).
    source = None
    if policy.source is not None:
        name, body = policy.source["name"], capture.bodies["source"]
        if name not in signed:
            raise ProducerError("source", f"{name} is not in the signed manifest")
        if sha256(body) != signed[name]:
            raise ProducerError("source", f"{name} is {sha256(body)}, the signed manifest says {signed[name]}")
        deps, deps_files = deps_digests(body, f"node-v{version}")
        source = {"name": name, "url": policy.source["url"], "sha256": signed[name], "prefix": f"node-v{version}",
                  "deps": deps, "deps_files": deps_files, "deps_format": DEPS_TREE_FORMAT}

    # 3. PINS in the generator's own bytes, then the whole chain again in the verifier's pinned mode.
    pins_text = format_pins_text(
        version=version, signer=discovered.signer, x64_tarball_sha256=tarballs["amd64"],
        arm64_tarball_sha256=tarballs["arm64"], x86_64_binary_sha256=binaries["amd64"],
        aarch64_binary_sha256=binaries["arm64"], unit=trust.unit)
    try:
        pinned = verify_manifest_signature(trust=trust, pins_text=pins_text, manifest_bytes=manifest,
                                           signature_bytes=signature)
    except RecipeGenerationError as exc:
        raise ProducerError("signature", exc.message) from exc
    if pinned.signer != discovered.signer:
        raise ProducerError("signature", f"signer {pinned.signer} differs from the discovered {discovered.signer}")

    collector = f"tools/wolfi_monitor/fetch.Collector {capture.doc.get('tool_version')}"
    acquisitions = [
        {"requested_url": capture.records[label]["url"], "observed_urls": capture.hops[label],
         "received_sha256": capture.records[label]["sha256"], "collector": collector}
        for label in ["manifest", "signature"] + [f"tarball-{arch}" for arch in sorted(policy.tarballs)]
    ]
    production = {
        "producer": PRODUCER,
        "unit": trust.unit,
        "version": version,
        "trust_commit": trust.trust_commit,
        "capture": {"coleta_sha256": sha256(capture.raw),
                    "instants": {label: [r["started_at"], r["finished_at"]] for label, r in sorted(capture.records.items())}},
        "index_entry": entry,
        "signer": discovered.signer,
        "verifier": {"path": trust.verifier.path, "sha256": trust.verifier.sha256,
                     "pinned_file_sha256": trust.pinned_file.sha256},
        "manifest": {"url": policy.manifest_url, "sha256": sha256(manifest)},
        "signature": {"url": policy.signature_url, "sha256": sha256(signature)},
        "tarballs": {arch: {"name": policy.tarballs[arch]["name"], "url": policy.tarballs[arch]["url"],
                            "sha256": tarballs[arch]} for arch in sorted(tarballs)},
        "binaries": {arch: binaries[arch] for arch in sorted(binaries)},
    }
    if source is not None:
        production["source"] = {"name": source["name"], "url": source["url"], "sha256": source["sha256"]}
    files = {
        f"v{version}/PINS": pins_text.encode("utf-8"),
        f"v{version}/SHASUMS256.txt": manifest,
        f"v{version}/SHASUMS256.txt.sig": signature,
        "acquisitions.json": dump(acquisitions),
        "subjects.json": dump(subjects),
        "PRODUCAO.json": dump(production),
    }
    if source is not None:
        files["source.json"] = dump(source)
    if out is not None:
        out.mkdir(parents=True, exist_ok=False)
        for rel, data in files.items():
            (out / rel).parent.mkdir(parents=True, exist_ok=True)
            (out / rel).write_bytes(data)
    return files


def verificar(capture_dir: Path, produced: Path, policy: ReleasePolicy, scope: str = "tudo") -> tuple[list[str], dict]:
    """Differences between PRODUCED and a new assembly of the same capture (empty: reproduced), and the assembly.

    scope "tudo": PRODUCED is an OUT of montar, compared file by file, nothing more and nothing less.
    scope "release": PRODUCED is the root of a candidate checkout, read as data; only <release_dir>/v<version>/ of
    the trusted registry is compared (candidate_release: every component from that root down, no link), and it
    must hold exactly PINS, SHASUMS256.txt and SHASUMS256.txt.sig."""
    full = montar(capture_dir, None, policy)
    if scope == "release":
        expected = {rel: data for rel, data in full.items() if rel.startswith(f"v{policy.version}/")}
        present = candidate_release(produced, policy)
        diffs = [f"{rel}: {'missing' if rel not in present else 'differs'}" for rel in sorted(expected)
                 if present.get(rel) != expected[rel]]
        diffs += [f"{rel}: not produced by this capture" for rel in sorted(set(present) - set(expected))]
        return diffs, full
    expected, prefix = full, ""
    if produced.is_symlink() or not produced.is_dir():
        raise ProducerError("produced-missing", f"{produced} is not a directory")
    present = set()
    for dirpath, dirnames, filenames in os.walk(produced, followlinks=False):
        for name in dirnames + filenames:
            path = Path(dirpath) / name
            if stat.S_ISLNK(os.lstat(path).st_mode):
                raise ProducerError("produced", f"{path.relative_to(produced)} is a symbolic link")
            if path.is_file():
                present.add(prefix + path.relative_to(produced).as_posix())
            elif not path.is_dir():
                raise ProducerError("produced", f"{path.relative_to(produced)} is not a regular file")
    base = produced.parent if prefix else produced
    diffs = [f"{rel}: {'missing' if rel not in present else 'differs'}" for rel in sorted(expected)
             if rel not in present or (base / rel).read_bytes() != expected[rel]]
    diffs += [f"{rel}: not produced by this capture" for rel in sorted(present - set(expected))]
    return diffs, full


def candidate_release(root: Path, policy: ReleasePolicy) -> dict[str, bytes | None]:
    """The entries of <release_dir>/v<version>/ in a candidate checkout ``root``, read as data with the
    generator's candidate readers: every component from the root down must be a directory or a regular file,
    never a symbolic link, and every file is opened without following one. A subdirectory is listed (value
    None) so that it shows as a difference."""
    rel_dir = f"{policy.release_dir}/v{policy.version}"
    try:
        directory = candidate_directory(root, rel_dir)
        if directory is None:
            raise ProducerError("produced-missing", f"{rel_dir} is absent from the candidate")
        present: dict[str, bytes | None] = {}
        for name in sorted(os.listdir(directory)):
            mode = os.lstat(directory / name).st_mode
            key = f"v{policy.version}/{name}"
            if stat.S_ISDIR(mode):
                present[key + "/"] = None
            else:
                data = read_candidate(root, f"{rel_dir}/{name}")
                if data is None:
                    raise ProducerError("produced", f"{rel_dir}/{name} disappeared while it was read")
                present[key] = data
        return present
    except CandidatePathError as exc:
        raise ProducerError("produced", str(exc)) from exc


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="release_evidence", description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="mode", required=True)
    for name, positional in (("adquirir", ("out",)), ("montar", ("capture", "out")),
                             ("verificar", ("capture", "produced"))):
        p = sub.add_parser(name)
        for arg in positional:
            p.add_argument(arg, type=Path)
        p.add_argument("--unit", required=True)
        p.add_argument("--trust-commit", required=True)
        p.add_argument("--trust-git-dir", default=None)
        if name == "adquirir":
            p.add_argument("--version", required=True)
            p.add_argument("--source", action="store_true",
                           help="also the signed source tarball, for the D41 inventory (deps/<component> digests)")
        if name == "verificar":
            p.add_argument("--escopo", choices=("tudo", "release"), default="tudo")
            p.add_argument("--json", action="store_true",
                           help="one closed JSON line instead of the RESULT line (for the #218 verifier)")
    args = parser.parse_args(argv)
    if args.mode == "verificar" and args.json:
        return _verificar_json(args)
    try:
        trust = trust_policy(args)
        if args.mode == "adquirir":
            adquirir(ReleasePolicy(trust, args.version, source=args.source), args.out)
            print(f"RESULT PASS captured into {args.out}")
            return 0
        policy = ReleasePolicy(trust, *_capture_release(args.capture))
        if args.mode == "montar":
            files = montar(args.capture, args.out, policy)
            print(f"RESULT PASS pins_sha256={sha256(files[f'v{policy.version}/PINS'])} "
                  f"producao_sha256={sha256(files['PRODUCAO.json'])}")
            return 0
        diffs, _ = verificar(args.capture, args.produced, policy, args.escopo)
        if diffs:
            print("RESULT FAIL differs: " + "; ".join(diffs))
            return 1
        print("RESULT PASS reproduced")
        return 0
    except ProducerError as exc:
        print(f"RESULT FAIL {exc}")
        return 1
    except Exception as exc:  # noqa: BLE001 - every failure ends in one RESULT line
        print(f"RESULT FAIL internal: {type(exc).__name__}: {exc}")
        return 1


def _capture_release(capture: Path) -> tuple[str, bool]:
    """The release a capture names and whether it holds the source tarball (a record labelled "source"). The
    policy built from them requires exactly its labels, so the label set is still checked whole by Capture."""
    path = capture / "coleta.json"
    if path.is_symlink() or not path.is_file():
        raise ProducerError("capture-missing", f"{path} is not a regular file")
    try:
        doc = json.loads(path.read_bytes())
        records = doc.get("records") or []
        return doc.get("release"), any(isinstance(r, dict) and r.get("label") == "source" for r in records)
    except (OSError, ValueError, AttributeError) as exc:
        raise ProducerError("capture", f"coleta.json cannot be read: {exc}") from exc


def _verificar_json(args) -> int:
    """verificar for a machine consumer: exactly one JSON line with sorted keys; exit 0 only when reproduced."""
    doc = {"result": "FAIL", "code": "internal", "unit": args.unit, "version": None, "pins_sha256": None,
           "producao_sha256": None, "differences": [], "producer": PRODUCER}
    try:
        policy = ReleasePolicy(trust_policy(args), *_capture_release(args.capture))
        doc["version"] = policy.version
        diffs, expected = verificar(args.capture, args.produced, policy, args.escopo)
        doc.update(pins_sha256=sha256(expected[f"v{policy.version}/PINS"]), differences=diffs,
                   producao_sha256=sha256(expected["PRODUCAO.json"]),
                   result="FAIL" if diffs else "PASS", code="differs" if diffs else "reproduced")
    except ProducerError as exc:
        doc.update(code=exc.code, differences=[str(exc)])
    except Exception as exc:  # noqa: BLE001 - one closed line, whatever happens
        doc.update(differences=[f"{type(exc).__name__}: {exc}"])
    sys.stdout.write(json.dumps(doc, sort_keys=True, ensure_ascii=True, separators=(",", ":")) + "\n")
    return 0 if doc["result"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
