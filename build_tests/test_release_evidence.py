"""Tests of the producer of the release material of a Node.js unit (#255): pipeline/recipe_generator/release_evidence.py.

Run without network or AWS (from the repository root):
    PYTHONPATH=. <python3.15> -B -m unittest -v build_tests.test_release_evidence

Fixtures, all built here and thrown away:
- a trust repository: a temporary git commit of pipeline/recipe_generator/** and pipeline/release/nodejs24/** of this
  checkout (the .sh files keep their execute bit, as a git checkout would). The offline tests use it as it is (the
  real pinned key set); the GnuPG tests replace the pinned key set by throwaway Ed25519 keys generated with gpg in a
  temporary GNUPGHOME and approve them in the registry of the same commit (PINNED hash and fingerprints);
- a synthetic release v24.99.1: two .tar.xz tarballs with node-v24.99.1-linux-<platform>/bin/node as a tiny fake
  64-bit little-endian ELF (e_machine 62 for x64, 183 for arm64), SHASUMS256.txt listing them, its detached
  signature, and an index.json list with the entry of the release;
- a capture in the format of tools/wolfi_monitor/fetch.Collector (coleta.json and files/<label>).

Tests that run the verifier (gpg, gpgv) are skipped when GnuPG is absent, and fail in CI (CI=true). The test
keys sign nothing but these fixtures and exist only in the temporary GNUPGHOME of one test class.
"""
from __future__ import annotations

from contextlib import redirect_stdout
import hashlib
import http.client
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest import mock
import urllib.error
import urllib.parse
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

SCRIPT = ROOT / "pipeline" / "recipe_generator" / "release_evidence.py"
_spec = importlib.util.spec_from_file_location("release_evidence", SCRIPT)
rel = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(rel)

from pipeline.recipe_generator.crypto import SignatureVerification  # noqa: E402
from pipeline.recipe_generator.models import AcquisitionRecord, RecipeGenerationError  # noqa: E402
from pipeline.recipe_generator.pins_checker import format_pins_text  # noqa: E402
from pipeline.recipe_generator.renderer import check_observed_path  # noqa: E402
from pipeline.recipe_generator.resolver import load_trust_policy  # noqa: E402
from tools.wolfi_monitor import __version__ as COLLECTOR_VERSION  # noqa: E402
from tools.wolfi_monitor import fetch  # noqa: E402

UNIT = "nodejs24"
VERSION = "24.99.1"
ORIGINS = "pipeline/recipe_generator/origins.json"
KEYS = "pipeline/release/nodejs24/keys"
VERIFIER = "pipeline/release/nodejs24/verify-release.sh"
TRUST_SOURCES = ("pipeline/recipe_generator", "pipeline/release/nodejs24", "pipeline/release/nodejs22")
PRODUCER = {"name": "release_evidence", "version": "1"}

PLATFORM = {"amd64": "x64", "arm64": "arm64"}
TARBALL = {arch: f"node-v{VERSION}-linux-{platform}.tar.xz" for arch, platform in PLATFORM.items()}
BIN_NODE = {arch: f"node-v{VERSION}-linux-{platform}/bin/node" for arch, platform in PLATFORM.items()}
RELEASE_URL = f"https://nodejs.org/dist/v{VERSION}/"
# label -> (kind, url): written here by hand, never read from the producer.
URLS = {
    "index": ("index", "https://nodejs.org/dist/index.json"),
    "manifest": ("manifest", RELEASE_URL + "SHASUMS256.txt"),
    "signature": ("signature", RELEASE_URL + "SHASUMS256.txt.sig"),
    "tarball-amd64": ("tarball", RELEASE_URL + TARBALL["amd64"]),
    "tarball-arm64": ("tarball", RELEASE_URL + TARBALL["arm64"]),
}
SOURCE_NAME = f"node-v{VERSION}.tar.xz"
SOURCE_URL = RELEASE_URL + SOURCE_NAME  # the source label: written here by hand, never read from the producer
ARM64_HOP = RELEASE_URL + "mirror/" + TARBALL["arm64"]  # a hop inside the release path, on the allowed host
# The arm64 tarball of every fixture capture is redirected to ARM64_HOP and back to its canonical URL: the only kind
# of redirect the generator's acquisition rule admits (every hop authorized, the canonical URL last).
ARM64_HOPS = [ARM64_HOP, URLS["tarball-arm64"][1]]
OUTPUT = {f"v{VERSION}/PINS", f"v{VERSION}/SHASUMS256.txt", f"v{VERSION}/SHASUMS256.txt.sig",
          "acquisitions.json", "subjects.json", "PRODUCAO.json"}
JSON_KEYS = ["code", "differences", "pins_sha256", "producao_sha256", "producer", "result", "unit", "version"]
INDEX_ENTRY = {"version": f"v{VERSION}", "date": "2026-11-20", "files": ["linux-x64", "linux-arm64", "src", "headers"],
               "npm": "11.6.2", "v8": "13.6.233.10", "uv": "1.51.0", "zlib": "1.3.1", "openssl": "3.5.4",
               "modules": "137", "lts": "Krypton", "security": True}
EXPECTED_INDEX_ENTRY = {"version": f"v{VERSION}", "date": "2026-11-20", "security": True, "lts": "Krypton",
                        "files": ["headers", "linux-arm64", "linux-x64", "src"]}
PLACEHOLDER_SIGNATURE = b"offline tests fail before the verifier runs\n"

GNUPG_TOOLS = ("bash", "gpg", "gpgv", "sha256sum")
HAVE_GNUPG = all(shutil.which(tool) for tool in GNUPG_TOOLS)
requires_gnupg = unittest.skipUnless(
    HAVE_GNUPG or os.environ.get("CI") == "true",
    "GnuPG (gpg and gpgv) is not installed here; CI runs these tests",
)


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# --- trust repositories ------------------------------------------------------------------------------------------

_GIT = shutil.which("git")
_GIT_ENV = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
_GIT_ENV.update({
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_CONFIG_GLOBAL": os.devnull,
    "GIT_AUTHOR_NAME": "trust fixture",
    "GIT_AUTHOR_EMAIL": "trust@example.invalid",
    "GIT_COMMITTER_NAME": "trust fixture",
    "GIT_COMMITTER_EMAIL": "trust@example.invalid",
    "GIT_AUTHOR_DATE": "2026-01-01T00:00:00Z",
    "GIT_COMMITTER_DATE": "2026-01-01T00:00:00Z",
})


def _git(repo: Path, *args: str) -> bytes:
    assert _GIT is not None, "git is required by these tests"
    proc = subprocess.run([_GIT, "-C", str(repo), *args], env=_GIT_ENV, capture_output=True, check=False)
    if proc.returncode != 0:
        raise AssertionError(f"git {args} failed: {proc.stderr.decode()}")
    return proc.stdout


def checkout_files() -> dict[str, bytes]:
    """The trust files of this checkout, by repository path."""
    files: dict[str, bytes] = {}
    for top in TRUST_SOURCES:
        for path in sorted((ROOT / top).rglob("*")):
            if path.is_file() and "__pycache__" not in path.parts and path.suffix != ".pyc":
                files[path.relative_to(ROOT).as_posix()] = path.read_bytes()
    return files


def commit_trust(repo: Path, files: dict[str, bytes]) -> tuple[Path, str]:
    """A git repository holding one commit of ``files``; the execute bit as a git checkout of this repo sets it."""
    repo.mkdir(parents=True)
    _git(repo, "init", "-q")
    for rel_path, data in files.items():
        target = repo / rel_path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        source = ROOT / rel_path
        if rel_path.endswith(".sh") or (source.is_file() and source.stat().st_mode & stat.S_IXUSR):
            target.chmod(0o755)
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "--no-gpg-sign", "-m", "trust")
    return repo, _git(repo, "rev-parse", "HEAD").decode().strip()


def with_registry(files: dict[str, bytes], mutate) -> dict[str, bytes]:
    origins = json.loads(files[ORIGINS])
    mutate(origins["families"]["nodejs"]["units"][UNIT])
    return {**files, ORIGINS: (json.dumps(origins, indent=2) + "\n").encode()}


def with_keys(files: dict[str, bytes], keys: list[tuple[str, bytes]]) -> dict[str, bytes]:
    """Replace the pinned key set (PINNED, key files) and approve it in the registry of the same commit."""
    out = {k: v for k, v in files.items() if not k.startswith(KEYS + "/")}
    pinned = ("# test key set\n" + "".join(f"{fpr} {sha(data)} {fpr}.asc\n" for fpr, data in keys)).encode()
    out[f"{KEYS}/PINNED"] = pinned
    for fpr, data in keys:
        out[f"{KEYS}/{fpr}.asc"] = data

    def mutate(unit: dict) -> None:
        unit["trust_anchors"]["pinned_file_sha256"] = sha(pinned)
        unit["trust_anchors"]["fingerprints"] = sorted(fpr for fpr, _ in keys)

    return with_registry(out, mutate)


def with_verifier(files: dict[str, bytes], content: bytes) -> dict[str, bytes]:
    """Another verify-release.sh, approved by the registry of the same commit."""
    def mutate(unit: dict) -> None:
        unit["signature_verifier"]["sha256"] = sha(content)

    return with_registry({**files, VERIFIER: content}, mutate)


# --- synthetic release -------------------------------------------------------------------------------------------

def fake_elf(machine: int, tag: bytes, *, ei_class: int = 2) -> bytes:
    """A 64-byte ELF header (64-bit little-endian unless ei_class says otherwise), e_machine at bytes 18-19."""
    ident = b"\x7fELF" + bytes([ei_class, 1, 1, 0]) + bytes(8)
    return ident + struct.pack("<HHI", 2, machine, 1) + bytes(40) + b"fake bin/node " + tag + b"\n"


ELF = {"amd64": fake_elf(62, b"x64"), "arm64": fake_elf(183, b"arm64")}


def make_tarball(arch: str, node: bytes | None = None, *, members: list[tuple[str, str, bytes]] | None = None,
                 mode: str = "w:xz") -> bytes:
    top = f"node-v{VERSION}-linux-{PLATFORM[arch]}"
    if members is None:
        members = [(top, "dir", b""), (f"{top}/bin", "dir", b""),
                   (f"{top}/bin/node", "file", ELF[arch] if node is None else node),
                   (f"{top}/README.md", "file", b"# fixture\n")]
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode=mode) as archive:
        for name, kind, data in members:
            info = tarfile.TarInfo(name)
            info.mtime, info.uid, info.gid, info.uname, info.gname = 1_700_000_000, 0, 0, "", ""
            if kind == "dir":
                info.type, info.mode = tarfile.DIRTYPE, 0o755
                archive.addfile(info)
            elif kind == "symlink":
                info.type, info.mode, info.linkname = tarfile.SYMTYPE, 0o777, data.decode()
                archive.addfile(info)
            else:
                info.size, info.mode = len(data), 0o755
                archive.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def make_manifest(tarballs: dict[str, bytes], source: bytes | None = None) -> bytes:
    """SHASUMS256.txt: the two tarballs plus the source tarball line (used only with the source label), sorted by
    name like the real one."""
    entries = {f"node-v{VERSION}.tar.xz": sha(b"fixture source tarball\n" if source is None else source)}
    entries.update({TARBALL[arch]: sha(data) for arch, data in tarballs.items()})
    return "".join(f"{digest}  {name}\n" for name, digest in sorted(entries.items())).encode()


def make_index(*entries: dict) -> bytes:
    rows = [{"version": "v25.9.0", "date": "2026-11-25", "files": ["linux-x64"], "lts": False, "security": False},
            *entries,
            {"version": "v24.99.0", "date": "2026-10-01", "files": ["linux-x64"], "lts": "Krypton", "security": False}]
    return json.dumps(rows).encode()


TARBALLS = {arch: make_tarball(arch) for arch in PLATFORM}

SRC = f"node-v{VERSION}"
# (path, kind, data, mode): a small deps/ with a regular file, an executable, a directory and a link in zlib, a second
# component, a file directly under deps/ and a file outside deps/ (which no digest reads).
SOURCE_MEMBERS = [
    (SRC, "dir", b"", 0o755), (f"{SRC}/deps", "dir", b"", 0o755), (f"{SRC}/deps/zlib", "dir", b"", 0o755),
    (f"{SRC}/deps/zlib/zlib.h", "file", b'#define ZLIB_VERSION "1.3.2"\n', 0o644),
    (f"{SRC}/deps/zlib/configure", "file", b"#!/bin/sh\n", 0o755),
    (f"{SRC}/deps/zlib/contrib", "dir", b"", 0o755),
    (f"{SRC}/deps/zlib/contrib/link.h", "symlink", b"../zlib.h", 0o777),
    (f"{SRC}/deps/uv", "dir", b"", 0o755), (f"{SRC}/deps/uv/include", "dir", b"", 0o755),
    (f"{SRC}/deps/uv/include/uv.h", "file", b"#define UV_VERSION_MINOR 52\n", 0o644),
    (f"{SRC}/deps/README.md", "file", b"# deps\n", 0o644),
    (f"{SRC}/src", "dir", b"", 0o755), (f"{SRC}/src/node.cc", "file", b"int main() {}\n", 0o644),
]


def make_source(members=None) -> bytes:
    """A .tar.xz source tarball of (path, kind, data, mode) members; kind file, dir, symlink, hardlink or fifo."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:xz") as archive:
        for name, kind, data, mode in (SOURCE_MEMBERS if members is None else members):
            info = tarfile.TarInfo(name)
            info.mtime, info.uid, info.gid, info.uname, info.gname, info.mode = 1_700_000_000, 0, 0, "", "", mode
            if kind == "file":
                info.size = len(data)
                archive.addfile(info, io.BytesIO(data))
                continue
            info.type = {"dir": tarfile.DIRTYPE, "symlink": tarfile.SYMTYPE, "hardlink": tarfile.LNKTYPE,
                         "fifo": tarfile.FIFOTYPE}[kind]
            info.linkname = data.decode() if kind in ("symlink", "hardlink") else ""
            archive.addfile(info)
    return buf.getvalue()


SOURCE = make_source()
INDEX = make_index(INDEX_ENTRY)


def capture_record(doc: dict, label: str) -> dict:
    return next(r for r in doc["records"] if r.get("label") == label)


def write_capture(root: Path, bodies: dict[str, bytes], *, commit: str, unit: str = UNIT, release: str = VERSION,
                  edit=None) -> Path:
    """A capture in the collector's format; ``edit`` changes coleta.json before it is written."""
    files = root / "files"
    files.mkdir(parents=True)
    records = []
    labels = {**URLS, **({"source": ("source", SOURCE_URL)} if "source" in bodies else {})}
    for position, (label, (kind, url)) in enumerate(labels.items()):
        body = bodies[label]
        (files / label).write_bytes(body)
        hops = ARM64_HOPS if label == "tarball-arm64" else []
        records.append({
            "label": label, "kind": kind, "method": "GET", "url": url, "meta": {},
            "started_at": f"2026-11-30T12:00:{position:02d}.000000Z", "outcome": "ok", "status": 200,
            "headers": {"content-type": "application/octet-stream", "content-length": str(len(body))},
            "redirects": [{"status": 302, "to": hop} for hop in hops], "final_url": hops[-1] if hops else url,
            "bytes": len(body), "sha256": sha(body), "file": f"files/{label}",
            "finished_at": f"2026-11-30T12:00:{position:02d}.500000Z",
        })
    doc = {"schema": 1, "tool_version": COLLECTOR_VERSION,
           "allowed_hosts": sorted(fetch.ALLOWED_HOSTS | {"nodejs.org"}), "records": records,
           "unit": unit, "release": release, "producer": PRODUCER, "trust_commit": commit}
    if edit is not None:
        edit(doc)
    (root / "coleta.json").write_bytes((json.dumps(doc, ensure_ascii=False, indent=1) + "\n").encode())
    return root


def tree_bytes(root: Path) -> dict[str, bytes]:
    return {p.relative_to(root).as_posix(): p.read_bytes() for p in sorted(root.rglob("*")) if p.is_file()}


# --- GnuPG keys --------------------------------------------------------------------------------------------------

class GnuPGKeys:
    """Throwaway Ed25519 keys in a temporary GNUPGHOME (gpg-agent is started by gpg and killed in close)."""

    def __init__(self, base: Path) -> None:
        self.home = base / "gnupg"
        self.home.mkdir(mode=0o700)
        self.env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "GNUPGHOME": str(self.home),
                    "HOME": str(base), "LC_ALL": "C", "TZ": "UTC"}

    def gpg(self, *args: str, data: bytes | None = None) -> bytes:
        proc = subprocess.run(["gpg", "--batch", "--no-tty", "--pinentry-mode", "loopback", "--passphrase", "", *args],
                              env=self.env, input=data, capture_output=True, check=False, timeout=120)
        if proc.returncode != 0:
            raise AssertionError(f"gpg {args} failed: {proc.stderr.decode(errors='replace')}")
        return proc.stdout

    def primaries(self) -> list[str]:
        out, want = [], False
        for line in self.gpg("--with-colons", "--list-keys").decode().splitlines():
            fields = line.split(":")
            if fields[0] == "pub":
                want = True
            elif fields[0] == "fpr" and want:
                out.append(fields[9])
                want = False
        return out

    def generate(self, uid: str) -> tuple[str, bytes]:
        before = set(self.primaries())
        self.gpg("--quick-gen-key", uid, "ed25519", "sign", "never")
        (fpr,) = [f for f in self.primaries() if f not in before]
        return fpr, self.gpg("--armor", "--export", fpr)

    def sign(self, fpr: str, data: bytes) -> bytes:
        return self.gpg("--local-user", f"{fpr}!", "--detach-sign", "--output", "-", data=data)

    def close(self) -> None:
        subprocess.run(["gpgconf", "--kill", "gpg-agent"], env=self.env, capture_output=True, check=False)


# --- base case -----------------------------------------------------------------------------------------------------

class ProducerCase(unittest.TestCase):
    """One trust commit and the bodies of one release per class; each test writes its captures in its own dir."""

    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory(prefix="release-evidence-", ignore_cleanup_errors=True)
        cls.base = Path(cls._tmp.name)
        cls._repos = 0
        cls.files = checkout_files()
        cls.prepare()
        cls.repo, cls.commit = cls.new_commit(cls.trust_files)
        cls.trust = load_trust_policy(git_dir=cls.repo, trust_commit=cls.commit, unit=UNIT)
        cls.policy = rel.ReleasePolicy(cls.trust, VERSION)

    @classmethod
    def prepare(cls) -> None:
        cls.trust_files = cls.files
        cls.bodies = {"index": INDEX, "manifest": make_manifest(TARBALLS), "signature": PLACEHOLDER_SIGNATURE,
                      "tarball-amd64": TARBALLS["amd64"], "tarball-arm64": TARBALLS["arm64"]}

    @classmethod
    def tearDownClass(cls) -> None:
        cls._tmp.cleanup()

    @classmethod
    def new_commit(cls, files: dict[str, bytes]) -> tuple[Path, str]:
        cls._repos += 1
        return commit_trust(cls.base / f"trust-{cls._repos}", files)

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="release-evidence-test-", ignore_cleanup_errors=True)
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)
        self._dirs = 0

    def fresh(self, name: str) -> Path:
        self._dirs += 1
        return self.work / f"{name}-{self._dirs}"

    def capture(self, bodies: dict[str, bytes] | None = None, *, edit=None, unit: str = UNIT,
                release: str = VERSION) -> Path:
        return write_capture(self.fresh("capture"), {**self.bodies, **(bodies or {})}, commit=self.commit,
                             unit=unit, release=release, edit=edit)

    def run_main(self, *argv) -> tuple[int, str]:
        """main() in this process; exactly one line on stdout."""
        out = io.StringIO()
        with redirect_stdout(out):
            code = rel.main([str(a) for a in argv])
        text = out.getvalue()
        self.assertEqual(text.count("\n"), 1, text)
        self.assertTrue(text.endswith("\n"), text)
        return code, text[:-1]

    def trust_args(self, repo: Path | None = None, commit: str | None = None, unit: str = UNIT) -> list[str]:
        return ["--unit", unit, "--trust-commit", commit or self.commit, "--trust-git-dir", str(repo or self.repo)]

    def montar(self, capture: Path, out: Path | None = None, **trust) -> tuple[int, str]:
        return self.run_main("montar", capture, out or self.fresh("out"), *self.trust_args(**trust))

    def verificar(self, capture: Path, produced: Path, *extra: str, **trust) -> tuple[int, str]:
        return self.run_main("verificar", capture, produced, *self.trust_args(**trust), *extra)

    def verificar_json(self, capture: Path, produced: Path, *extra: str, **trust) -> tuple[int, dict]:
        code, line = self.verificar(capture, produced, "--json", *extra, **trust)
        doc = json.loads(line)
        self.assertEqual(sorted(doc), JSON_KEYS)
        self.assertEqual(line, json.dumps(doc, sort_keys=True, ensure_ascii=True, separators=(",", ":")))
        self.assertEqual(doc["producer"], PRODUCER)
        self.assertEqual(doc["unit"], UNIT)
        return code, doc

    def fake_network(self, bodies_by_url: dict[str, bytes], *, fail: set[str] = frozenset(),
                     redirect: dict[str, list[str]] | None = None,
                     responses: dict[str, list[tuple[int, list[str]]]] | None = None):
        """(requests, patch): the patch replaces only the HTTPS transport (urllib.request.HTTPSHandler, which
        fetch._build installs) by canned responses, with no network. The rest is real: fetch._build's opener,
        urllib's error processor and redirect entry points (http_error_30x, which parse, recompose and join the
        Location header before redirect_request), the producer's handler and the collector.

        ``redirect`` maps a requested URL to the targets it is sent to in order, each as one 302 with one
        Location; ``responses`` gives, per URL, the 3xx answers of its successive visits as (code, Location
        values). A visit with nothing left is a 200 with the URL's body. Each request records its URL, its method
        and the allowed hosts at that instant."""
        requests: list[tuple[str, str, frozenset]] = []
        pending: dict[str, list[tuple[int, list[str]]]] = {}
        for start, hops in (redirect or {}).items():
            chain = [start] + list(hops)
            for here, target in zip(chain, chain[1:]):
                pending.setdefault(here, []).append((302, [target]))
        for url, answers in (responses or {}).items():
            pending.setdefault(url, []).extend(answers)

        class Served:
            """What urllib's processors and the collector read from an http.client.HTTPResponse."""

            def __init__(self, url: str, code: int, reason: str, locations=(), body: bytes = b"") -> None:
                self.url, self.code, self.status, self.msg, self.reason = url, code, code, reason, reason
                self.headers = http.client.HTTPMessage()
                for location in locations:
                    self.headers["Location"] = location
                if code == 200:
                    self.headers["Content-Type"] = "application/octet-stream"
                    self.headers["Content-Length"] = str(len(body))
                self._body = io.BytesIO(body)

            def info(self):
                return self.headers

            def geturl(self) -> str:
                return self.url

            def read(self, size: int = -1) -> bytes:
                return self._body.read(size)

            def close(self) -> None:
                self._body.close()

            def __enter__(self):
                return self

            def __exit__(self, *exc) -> bool:
                self.close()
                return False

        class Transport(urllib.request.BaseHandler):
            def __init__(self, context=None) -> None:
                self.context = context

            def https_open(self, request):
                url = request.full_url
                requests.append((url, request.get_method(), frozenset(fetch.ALLOWED_HOSTS)))
                if url in fail:
                    return Served(url, 404, "Not Found")
                if pending.get(url):
                    code, locations = pending[url].pop(0)
                    return Served(url, code, "Found", locations)
                return Served(url, 200, "OK", body=bodies_by_url.get(url, b"served elsewhere\n"))

        return requests, mock.patch.object(urllib.request, "HTTPSHandler", Transport)

    def served(self) -> dict[str, bytes]:
        return {url: self.bodies[label] for label, (_, url) in URLS.items()}

    def adquirir(self, out: Path) -> tuple[int, str]:
        return self.run_main("adquirir", out, "--version", VERSION, *self.trust_args())

    def assert_fail(self, result: tuple[int, str], expected_line: str) -> None:
        code, line = result
        self.assertEqual((code, line), (1, expected_line))

    def assert_fail_prefix(self, result: tuple[int, str], prefix: str) -> None:
        code, line = result
        self.assertEqual(code, 1, line)
        self.assertTrue(line.startswith(prefix), f"{line!r} does not start with {prefix!r}")


# --- offline: no GnuPG -----------------------------------------------------------------------------------------

class OfflineCaptureTests(ProducerCase):
    """Refusals that happen before the verifier runs: capture, index, trust, unit and release. The trust commit holds
    the checkout's own registry and pinned keys; the signature is a placeholder that is never verified."""

    def test_policy_urls_come_from_the_registry_of_the_trust_commit(self) -> None:
        self.assertEqual(self.policy.labels(), URLS)
        self.assertEqual(self.policy.hosts, frozenset({"nodejs.org"}))
        self.assertEqual({a: t["name"] for a, t in self.policy.tarballs.items()}, TARBALL)
        with self.assertRaises(rel.ProducerError) as ctx:
            rel.ReleasePolicy(self.trust, "24.99")
        self.assertEqual(ctx.exception.code, "version")
        self.assert_fail(self.montar(self.capture(release="24.99")),
                         "RESULT FAIL version: upstream_version '24.99' is not a canonical x.y.z semantic version")

    def test_the_version_is_canonical_and_of_the_unit_line_in_every_mode(self) -> None:
        # The generator's own rule (renderer.check_release_version), applied before any URL is built.
        trust22 = load_trust_policy(git_dir=self.repo, trust_commit=self.commit, unit="nodejs22")
        other_line = "does not belong to unit"
        cases = [(self.trust, "22.23.5", other_line), (self.trust, "26.0.0", other_line), (self.trust, "4.99.1", other_line),
                 (trust22, "24.22.3", other_line), (trust22, "2.23.5", other_line)]
        cases += [(self.trust, bad, "is not a canonical x.y.z") for bad in (
            "024.99.1", "24.099.1", "24.99.01", "v24.99.1", "24.99", "24.99.1.0", "24.99.1-rc.1", " 24.99.1",
            "24.99.1\n", "２４.99.1", "", None, 24)]
        for trust, version, reason in cases:
            with self.subTest(unit=trust.unit, version=version):
                with self.assertRaises(rel.ProducerError) as ctx:
                    rel.ReleasePolicy(trust, version)
                self.assertEqual(ctx.exception.code, "version")
                self.assertIn(reason, str(ctx.exception))
        self.assertEqual(rel.ReleasePolicy(trust22, "22.23.5").manifest_url, "https://nodejs.org/dist/v22.23.5/SHASUMS256.txt")
        self.assertEqual(rel.ReleasePolicy(trust22, "22.23.5").release_dir, "pipeline/release/nodejs22")
        for unit, version in (("nodejs24", "22.23.5"), ("nodejs22", "24.22.3"), ("nodejs24", "024.99.1")):
            with self.subTest(mode="adquirir", unit=unit, version=version):
                requests, patch = self.fake_network(self.served())
                with patch:
                    result = self.run_main("adquirir", self.fresh("acquired"), "--version", version,
                                           *self.trust_args(unit=unit))
                self.assert_fail_prefix(result, "RESULT FAIL version: upstream_version ")
                self.assertEqual(requests, [])  # refused before any URL is built, so before any GET
        capture = self.capture(release="22.23.5")  # a capture of the nodejs24 unit that names another line
        self.assert_fail_prefix(self.montar(capture), "RESULT FAIL version: upstream_version '22.23.5' does not belong")
        self.assert_fail_prefix(self.verificar(capture, self.fresh("out")),
                                "RESULT FAIL version: upstream_version '22.23.5' does not belong")
        code, doc = self.verificar_json(capture, self.fresh("out"))
        self.assertEqual((code, doc["result"], doc["code"], doc["version"]), (1, "FAIL", "version", None))

    def test_capture_labels_must_be_exactly_the_policy_labels(self) -> None:
        wanted = "['index', 'manifest', 'signature', 'tarball-amd64', 'tarball-arm64']"

        def extra(doc):
            doc["records"].append({**capture_record(doc, "index"), "label": "extra"})

        def missing(doc):
            doc["records"] = [r for r in doc["records"] if r["label"] != "index"]

        self.assert_fail(self.montar(self.capture(edit=extra)),
                         "RESULT FAIL capture: labels ['extra', 'index', 'manifest', 'signature', 'tarball-amd64', "
                         f"'tarball-arm64'] are not exactly {wanted}")
        self.assert_fail(self.montar(self.capture(edit=missing)),
                         "RESULT FAIL capture: labels ['manifest', 'signature', 'tarball-amd64', 'tarball-arm64'] "
                         f"are not exactly {wanted}")

    def test_a_label_recorded_twice_is_refused(self) -> None:
        # The collector never writes one label twice (check_label); a coleta.json that does is not one capture.
        def twice(doc):
            first = dict(capture_record(doc, "manifest"), sha256="0" * 64, bytes=1, file="files/other")
            doc["records"].insert(0, first)

        self.assert_fail_prefix(self.montar(self.capture(edit=twice)), "RESULT FAIL capture: ")

    def test_records_must_be_observed_successful_gets(self) -> None:
        for field, value in (("method", "declared"), ("outcome", "http_404"), ("status", 304)):
            with self.subTest(field=field):
                result = self.montar(self.capture(edit=lambda doc: capture_record(doc, "signature").update({field: value})))
                self.assert_fail(result, "RESULT FAIL capture: signature was not an observed successful GET")

    def test_requested_urls_must_be_exactly_the_policy_urls(self) -> None:
        cases = {
            "manifest": ("url", RELEASE_URL + "SHASUMS256.txt.asc"),
            "tarball-amd64": ("url", "http://nodejs.org/dist/v24.99.1/" + TARBALL["amd64"]),
            "index": ("url", "https://nodejs.org/download/release/index.json"),
        }
        for label, (field, value) in cases.items():
            with self.subTest(label=label):
                result = self.montar(self.capture(edit=lambda doc: capture_record(doc, label).update({field: value})))
                self.assert_fail(result, f"RESULT FAIL capture: {label} requested {value}, the policy names "
                                         f"{URLS[label][1]}")
        with self.subTest("kind"):
            result = self.montar(self.capture(edit=lambda doc: capture_record(doc, "tarball-arm64").update(kind="manifest")))
            self.assert_fail(result, f"RESULT FAIL capture: tarball-arm64 requested {URLS['tarball-arm64'][1]}, "
                                     f"the policy names {URLS['tarball-arm64'][1]}")

    def test_every_observed_path_follows_the_generator_rule(self) -> None:
        """Capture refuses exactly what the generator's acquisition step refuses (renderer.check_observed_path):
        the message is the generator's own, computed here from the same observed path."""
        canonical = {label: url for label, (_, url) in URLS.items()}

        def redirect(label, hops, final=None):
            def edit(doc):
                record = capture_record(doc, label)
                record["redirects"] = [{"status": 302, "to": hop} for hop in hops]
                record["final_url"] = final if final is not None else (hops[-1] if hops else record["url"])
            return edit

        arm = canonical["tarball-arm64"]
        cases = [  # (name, label, hops, reason the generator gives)
            ("ends on a mirror path of the release", "tarball-arm64", [ARM64_HOP], "differs from canonical URL"),
            ("ends on another release", "manifest", ["https://nodejs.org/dist/v24.99.0/SHASUMS256.txt"],
             "differs from canonical URL"),
            ("another host", "tarball-arm64", ["https://evil.example/dist/v24.99.1/" + TARBALL["arm64"], arm],
             "is not in authorized hosts"),
            ("another host of the collector", "tarball-amd64", ["https://github.com/" + TARBALL["amd64"]],
             "is not in authorized hosts"),
            ("http", "tarball-arm64", [arm.replace("https://", "http://"), arm], "must use https scheme"),
            ("a query", "tarball-arm64", [ARM64_HOP + "?token=1", arm], "must not contain query string or fragment"),
            ("a fragment", "tarball-arm64", [ARM64_HOP + "#x", arm], "must not contain query string or fragment"),
            ("an empty query", "signature", [canonical["signature"] + "?"], "must not contain query string or fragment"),
            ("userinfo", "tarball-arm64", [ARM64_HOP.replace("https://", "https://u@"), arm],
             "must not contain credentials or explicit port"),
            ("another port", "tarball-arm64", [ARM64_HOP.replace("nodejs.org", "nodejs.org:8443"), arm],
             "must not contain credentials or explicit port"),
            ("the default port spelled out", "tarball-arm64", [ARM64_HOP.replace("nodejs.org", "nodejs.org:443"), arm],
             "must not contain credentials or explicit port"),
            ("outside the release prefix", "signature",
             ["https://nodejs.org/download/release/v24.99.1/SHASUMS256.txt.sig", canonical["signature"]],
             "leaves the authorized /dist/v prefix"),
            ("a traversal", "tarball-arm64", ["https://nodejs.org/dist/v24.99.1/../v24.99.0/" + TARBALL["arm64"], arm],
             "forbidden path traversal"),
            ("an encoded traversal", "tarball-arm64", ["https://nodejs.org/dist/v24.99.1/%2E%2E/x", arm],
             "forbidden path traversal"),
            ("a double slash", "tarball-arm64", ["https://nodejs.org/dist/v24.99.1//" + TARBALL["arm64"], arm],
             "double slash"),
            ("the index leaves its own path", "index", ["https://nodejs.org/dist/v24.99.1/index.json", canonical["index"]],
             "leaves the authorized /dist/index.json prefix"),
            ("the index ends elsewhere", "index", ["https://nodejs.org/dist/index.json.bak"], "differs from canonical URL"),
        ]
        for name, label, hops, reason in cases:
            with self.subTest(name):
                prefix = "/dist/index.json" if label == "index" else "/dist/v"
                with self.assertRaises(RecipeGenerationError) as generator:
                    check_observed_path(canonical[label], [canonical[label]] + hops, allowed_hosts=("nodejs.org",),
                                        path_prefix=prefix, context=label)
                self.assertIn(reason, generator.exception.message)
                self.assert_fail(self.montar(self.capture(edit=redirect(label, hops))),
                                 f"RESULT FAIL capture: {generator.exception.message}")
        with self.subTest("final URL is not the last hop"):
            self.assert_fail(self.montar(self.capture(edit=redirect("tarball-arm64", ARM64_HOPS, ARM64_HOP))),
                             f"RESULT FAIL capture: tarball-arm64: final URL {ARM64_HOP} is not the last hop")
        with self.subTest("final URL on another host without a redirect"):
            mirror = "https://mirror.example/dist/v24.99.1/SHASUMS256.txt"
            self.assert_fail(self.montar(self.capture(edit=redirect("manifest", [], mirror))),
                             f"RESULT FAIL capture: manifest: final URL {mirror} is not the last hop")
        with self.subTest("redirects that are not hops"):
            self.assert_fail(self.montar(self.capture(edit=lambda doc: capture_record(doc, "manifest").update(
                redirects=["https://nodejs.org/dist/v24.99.1/SHASUMS256.txt"]))),
                "RESULT FAIL capture: manifest: redirects is not a list of hops")
        with self.subTest("accepted: a hop inside the release and back to the canonical URL"):
            capture = rel.Capture(self.capture(), self.policy)
            self.assertEqual(capture.hops["tarball-arm64"], [arm] + ARM64_HOPS)
            check_observed_path(arm, capture.hops["tarball-arm64"], allowed_hosts=("nodejs.org",), path_prefix="/dist/v",
                                context="the generator accepts it too")

    def test_every_body_must_match_coleta_json(self) -> None:
        with self.subTest("body changed after the capture"):
            capture = self.capture()
            (capture / "files" / "signature").write_bytes(PLACEHOLDER_SIGNATURE + b"x")
            self.assert_fail(self.montar(capture), "RESULT FAIL capture: signature: body differs from coleta.json")
        with self.subTest("recorded size differs"):
            result = self.montar(self.capture(
                edit=lambda doc: capture_record(doc, "tarball-amd64").update(bytes=len(TARBALLS["amd64"]) + 1)))
            self.assert_fail(result, "RESULT FAIL capture: tarball-amd64: body differs from coleta.json")
        with self.subTest("body missing"):
            capture = self.capture()
            (capture / "files" / "index").unlink()
            self.assert_fail(self.montar(capture), "RESULT FAIL capture: files/index is not a regular file of the capture")

    def test_a_body_outside_the_capture_or_behind_a_link_is_refused(self) -> None:
        with self.subTest("file path escapes the capture"):
            capture = self.capture(edit=lambda doc: capture_record(doc, "manifest").update(file="../outside/manifest"))
            (capture.parent / "outside").mkdir()
            (capture.parent / "outside" / "manifest").write_bytes(self.bodies["manifest"])  # same bytes, same hash
            self.assert_fail(self.montar(capture),
                             "RESULT FAIL capture: ../outside/manifest is not a regular file of the capture")
        with self.subTest("absolute file path"):
            outside = self.fresh("abs")
            outside.mkdir()
            (outside / "manifest").write_bytes(self.bodies["manifest"])
            path = str(outside / "manifest")
            capture = self.capture(edit=lambda doc: capture_record(doc, "manifest").update(file=path))
            self.assert_fail(self.montar(capture), f"RESULT FAIL capture: {path} is not a regular file of the capture")
        for name, target in (("body is a link out of files/", "../manifest.copy"),
                             ("body is a link inside files/", "manifest.copy")):
            with self.subTest(name):
                # The second link resolves inside files/: only the link check itself refuses it.
                capture = self.capture()
                (capture / "manifest.copy").write_bytes(self.bodies["manifest"])
                (capture / "files" / "manifest.copy").write_bytes(self.bodies["manifest"])
                (capture / "files" / "manifest").unlink()
                os.symlink(target, capture / "files" / "manifest")
                self.assert_fail(self.montar(capture),
                                 "RESULT FAIL capture: files/manifest is not a regular file of the capture")

    def test_a_files_directory_that_is_a_link_out_of_the_capture_is_refused(self) -> None:
        # files/ itself a symbolic link to a directory outside the capture, holding the same bodies: every body
        # would be read from outside the capture although each path is "files/<label>".
        capture = self.capture()
        outside = self.fresh("outside-files")
        shutil.move(str(capture / "files"), str(outside))
        os.symlink(str(outside), capture / "files")
        self.assert_fail_prefix(self.montar(capture), "RESULT FAIL capture: ")

    def test_the_capture_must_name_the_unit_and_the_release(self) -> None:
        self.assert_fail(self.montar(self.capture(unit="nodejs22")),
                         "RESULT FAIL capture: the capture names nodejs22 24.99.1")
        # main() builds the policy from the release the capture names: another release fails on its URLs.
        self.assert_fail(self.montar(self.capture(release="24.99.2")),
                         f"RESULT FAIL capture: manifest requested {URLS['manifest'][1]}, the policy names "
                         "https://nodejs.org/dist/v24.99.2/SHASUMS256.txt")
        # The check itself, for a policy of another release than the capture's.
        with self.assertRaises(rel.ProducerError) as ctx:
            rel.montar(self.capture(release="24.99.2"), None, self.policy)
        self.assertEqual((ctx.exception.code, str(ctx.exception)), ("capture", "capture: the capture names nodejs24 24.99.2"))
        capture = self.capture()
        (capture / "coleta.json").write_bytes(b"not json\n")
        self.assert_fail_prefix(self.montar(capture), "RESULT FAIL capture: coleta.json cannot be read: ")

    def test_the_index_must_list_the_release_exactly_once(self) -> None:
        cases = [
            ("absent", make_index(), "RESULT FAIL index: the release index lists v24.99.1 0 times"),
            ("twice", make_index(INDEX_ENTRY, dict(INDEX_ENTRY, date="2026-11-21")),
             "RESULT FAIL index: the release index lists v24.99.1 2 times"),
            ("not a list", json.dumps({"version": "v24.99.1"}).encode(),
             "RESULT FAIL index: the release index lists v24.99.1 0 times"),
        ]
        for name, index, expected in cases:
            with self.subTest(name):
                self.assert_fail(self.montar(self.capture({"index": index})), expected)
        with self.subTest("not JSON"):
            self.assert_fail_prefix(self.montar(self.capture({"index": b"<html>"})),
                                    "RESULT FAIL index: the release index is not JSON: ")

    def test_the_pinned_mode_runs_on_the_written_pins_and_must_name_the_discovered_signer(self) -> None:
        # The verifier replaced by a stub (the GnuPG tests run the real one): discovery (--latest, no PINS), then the
        # pinned mode over exactly the PINS that would be written; nothing is written unless both agree.
        discovered, other = "A" * 40, "B" * 40
        calls = []

        def stub(answers):
            def verify(*, trust, pins_text, manifest_bytes, signature_bytes, latest=False):
                calls.append((latest, pins_text, manifest_bytes, signature_bytes))
                answer = answers[latest]
                if isinstance(answer, Exception):
                    raise answer
                return SignatureVerification(signer=answer, verifier_path=VERIFIER, verifier_sha256="0" * 64,
                                             gnupg_versions="stub", manifest_sha256=sha(manifest_bytes))
            return verify

        pins = format_pins_text(version=VERSION, signer=discovered, x64_tarball_sha256=sha(TARBALLS["amd64"]),
                                arm64_tarball_sha256=sha(TARBALLS["arm64"]), x86_64_binary_sha256=sha(ELF["amd64"]),
                                aarch64_binary_sha256=sha(ELF["arm64"]), unit=UNIT)
        cases = [
            ("another signer in the pinned mode", {True: discovered, False: other},
             f"RESULT FAIL signature: signer {other} differs from the discovered {discovered}"),
            ("the pinned mode refuses", {True: discovered, False: RecipeGenerationError(
                "INVALID_SIGNATURE", "[tarball-pin] verify-release.sh rejected the signed manifest: stub")},
             "RESULT FAIL signature: [tarball-pin] verify-release.sh rejected the signed manifest: stub"),
            ("discovery refuses", {True: RecipeGenerationError(
                "INVALID_SIGNATURE", "[signer-key-expired] verify-release.sh rejected the signed manifest: stub"),
                False: discovered},
             "RESULT FAIL signature: [signer-key-expired] verify-release.sh rejected the signed manifest: stub"),
        ]
        for name, answers, expected in cases:
            with self.subTest(name):
                calls.clear()
                out = self.fresh("out")
                with mock.patch.object(rel, "verify_manifest_signature", stub(answers)):
                    self.assert_fail(self.montar(self.capture(), out), expected)
                self.assertFalse(out.exists())
                latest_call = (True, None, self.bodies["manifest"], self.bodies["signature"])
                pinned_call = (False, pins, self.bodies["manifest"], self.bodies["signature"])
                self.assertEqual(calls, [latest_call] if name == "discovery refuses" else [latest_call, pinned_call])

    def test_a_missing_capture_is_capture_missing(self) -> None:
        absent = self.work / "no-capture"
        produced = self.fresh("produced")
        produced.mkdir()
        expected = f"RESULT FAIL capture-missing: {absent / 'coleta.json'} is not a regular file"
        self.assert_fail(self.verificar(absent, produced), expected)
        self.assert_fail(self.montar(absent), expected)
        code, doc = self.verificar_json(absent, produced)
        self.assertEqual(code, 1)
        self.assertEqual((doc["result"], doc["code"], doc["version"], doc["pins_sha256"], doc["producao_sha256"]),
                         ("FAIL", "capture-missing", None, None, None))
        self.assertEqual(doc["differences"], [expected.removeprefix("RESULT FAIL ")])
        with self.subTest("coleta.json is a link"):
            capture = self.capture()
            (capture / "real.json").write_bytes((capture / "coleta.json").read_bytes())
            (capture / "coleta.json").unlink()
            os.symlink("real.json", capture / "coleta.json")
            self.assert_fail(self.montar(capture),
                             f"RESULT FAIL capture-missing: {capture / 'coleta.json'} is not a regular file")

    def test_trust_errors_come_from_the_trust_commit(self) -> None:
        # The verifier of the trust commit differs from the SHA-256 its own registry approves.
        changed = self.files[VERIFIER] + b"# changed after approval\n"
        repo, commit = self.new_commit({**self.files, VERIFIER: changed})
        capture = self.capture()
        self.assert_fail(self.montar(capture, repo=repo, commit=commit),
                         f"RESULT FAIL trust-trust_anchor_not_approved: signature verifier '{VERIFIER}' at the trust "
                         f"commit is {sha(changed)}, the registry approves {sha(self.files[VERIFIER])}")
        produced = self.fresh("produced")
        produced.mkdir()
        code, doc = self.verificar_json(capture, produced, repo=repo, commit=commit)
        self.assertEqual((code, doc["result"], doc["code"], doc["version"]),
                         (1, "FAIL", "trust-trust_anchor_not_approved", None))
        with self.subTest("a branch name is not a trust commit"):
            self.assert_fail_prefix(self.montar(capture, commit="HEAD"), "RESULT FAIL trust-trust_root_required: ")
        with self.subTest("an unknown unit"):
            self.assert_fail_prefix(self.montar(capture, unit="nodejs99"), "RESULT FAIL trust-unknown_unit: ")

    # --- adquirir, with a fake opener: no network -----------------------------------------------------------------

    def test_adquirir_gets_exactly_the_policy_urls_and_widens_the_hosts_only_during_the_call(self) -> None:
        original = fetch.ALLOWED_HOSTS
        self.assertNotIn("nodejs.org", original)
        requests, patch = self.fake_network(self.served())
        out = self.fresh("acquired")
        with patch:
            result = self.adquirir(out)
        self.assertEqual(result, (0, f"RESULT PASS captured into {out}"))
        self.assertEqual([url for url, _, _ in requests], [url for _, url in URLS.values()])
        self.assertEqual({method for _, method, _ in requests}, {"GET"})
        self.assertEqual({hosts for _, _, hosts in requests}, {frozenset({"nodejs.org"})})  # the family's host alone
        self.assertIs(fetch.ALLOWED_HOSTS, original)
        doc = json.loads((out / "coleta.json").read_bytes())
        self.assertEqual((doc["unit"], doc["release"], doc["producer"], doc["trust_commit"]),
                         (UNIT, VERSION, PRODUCER, self.commit))
        self.assertEqual(doc["allowed_hosts"], ["nodejs.org"])
        self.assertEqual([(r["label"], r["kind"], r["url"], r["outcome"]) for r in doc["records"]],
                         [(label, kind, url, "ok") for label, (kind, url) in URLS.items()])
        # What adquirir writes is what montar reads: the capture passes every check of Capture.
        capture = rel.Capture(out, self.policy)
        self.assertEqual(capture.bodies, self.bodies)
        self.assertEqual(capture.hops, {label: [url] for label, (_, url) in URLS.items()})

    def test_adquirir_checks_the_location_header_as_sent_and_records_no_part_of_a_refused_url(self) -> None:
        # urllib's http_error_302 parses, recomposes, quotes and joins Location before redirect_request: an empty
        # "?" or "#" disappears there. The producer checks the header as the server sent it, and a refusal names the
        # label, the hop and a reason only, so a signed query or credentials reach neither coleta.json nor stdout.
        arm = URLS["tarball-arm64"][1]
        self.assertEqual(urllib.parse.urlunparse(urllib.parse.urlparse(arm + "?")), arm)  # what urllib would pass on
        self.assertEqual(urllib.parse.urlunparse(urllib.parse.urlparse(arm + "#")), arm)
        secret = "S3CR3T-SIGNATURE-VALUE"
        cases = [  # (name, 3xx answers of the canonical URL, reason, secrets that must appear nowhere)
            ("a signed query", [(302, [arm + f"?X-Amz-Signature={secret}"])], "query-or-fragment", [secret, "X-Amz"]),
            ("a signed query of two parameters", [(302, [arm + f"?X-Amz-Signature={secret}&X-Amz-Credential=AKIAEXAMPLEKEY"])],
             "unsafe-characters", [secret, "AKIAEXAMPLEKEY", "X-Amz"]),  # "&" is one of the generator's unsafe characters
            ("a fragment", [(302, [arm + f"#{secret}"])], "query-or-fragment", [secret]),
            ("an empty query", [(302, [arm + "?"])], "query-or-fragment", []),
            ("an empty fragment", [(302, [arm + "#"])], "query-or-fragment", []),
            ("credentials", [(302, [arm.replace("https://", f"https://user:{secret}@")])], "credentials-or-port",
             [secret, "user:"]),
            ("another port", [(302, [arm.replace("nodejs.org", "nodejs.org:8443")])], "credentials-or-port", []),
            ("another host", [(302, [f"https://{secret.lower()}.example/dist/v24.99.1/" + TARBALL["arm64"]])], "host",
             [secret.lower()]),
            ("http", [(302, [arm.replace("https://", "http://")])], "scheme", []),
            ("a relative Location", [(302, ["/dist/v24.99.1/mirror/" + TARBALL["arm64"]])], "scheme", []),
            ("outside the release prefix", [(302, ["https://nodejs.org/download/release/v24.99.1/" + TARBALL["arm64"]])],
             "path-prefix", []),
            ("a traversal", [(302, ["https://nodejs.org/dist/v24.99.1/../v24.99.0/" + TARBALL["arm64"]])],
             "path-traversal", []),
            ("two Location headers", [(302, [ARM64_HOP, arm])], "location-header", []),
            ("no Location header", [(302, [])], "location-header", []),
            ("301 with a query", [(301, [arm + f"?{secret}"])], "query-or-fragment", [secret]),
            ("303 with a query", [(303, [arm + f"?{secret}"])], "query-or-fragment", [secret]),
            ("307 with a query", [(307, [arm + f"?{secret}"])], "query-or-fragment", [secret]),
            ("308 with a query", [(308, [arm + f"?{secret}"])], "query-or-fragment", [secret]),
            ("the second hop", [(302, [ARM64_HOP])], "query-or-fragment", [secret]),
        ]
        for name, answers, reason, secrets in cases:
            with self.subTest(name):
                responses = {arm: answers}
                hop = 1
                if name == "the second hop":
                    responses[ARM64_HOP] = [(302, [arm + f"?{secret}"])]
                    hop = 2
                requests, patch = self.fake_network(self.served(), responses=responses)
                out = self.fresh("acquired")
                with patch:
                    code, line = self.adquirir(out)
                self.assertEqual((code, line), (1, f"RESULT FAIL acquisition: tarball-arm64 path hop {hop} refused ({reason})"))
                coleta = (out / "coleta.json").read_bytes()
                for value in secrets:
                    self.assertNotIn(value, line)
                    self.assertNotIn(value.encode(), coleta)
                record = capture_record(json.loads(coleta), "tarball-arm64")
                self.assertEqual((record["outcome"], record["error"]),
                                 ("host_not_allowed", f"HostNotAllowed: tarball-arm64 hop {hop} refused ({reason})"))
                self.assertEqual(record["redirects"], [{"status": 302, "to": ARM64_HOP}] if hop == 2 else [])
                self.assertFalse((out / "files" / "tarball-arm64").exists())
                self.assert_fail_prefix(self.montar(out), "RESULT FAIL capture: tarball-arm64 was not an observed")

    def test_the_text_urllib_passes_on_must_be_the_text_that_was_checked(self) -> None:
        # A Location that urllib would change while quoting (a space, a non-ASCII byte) passes nowhere: either the
        # generator's rule refuses the header, or the handler sees another text reach redirect_request.
        arm = URLS["tarball-arm64"][1]
        # The generator's hop rule admits both texts; urllib quotes them (%20, %F6), so they never reach the collector.
        for name, location, reason in (("a space", ARM64_HOP.replace("mirror", "mir ror"), "normalized"),
                                       ("a non-ASCII byte", ARM64_HOP.replace("mirror", "mirr\u00f6r"), "normalized")):
            with self.subTest(name):
                requests, patch = self.fake_network(self.served(), responses={arm: [(302, [location])]})
                with patch:
                    code, line = self.adquirir(self.fresh("acquired"))
                self.assertEqual((code, line), (1, f"RESULT FAIL acquisition: tarball-arm64 path hop 1 refused ({reason})"))
        with mock.patch.object(rel.ReleasePolicy, "hop_refusal", lambda *args: None):  # the header check alone off
            requests, patch = self.fake_network(self.served(), responses={arm: [(302, [arm + "?"])]})
            with patch:
                self.assertEqual(self.adquirir(self.fresh("acquired")),
                                 (1, "RESULT FAIL acquisition: tarball-arm64 path hop 1 refused (normalized)"))

    def test_refusal_reasons_are_fixed_words(self) -> None:
        secret = "S3CR3T"
        for url, reason in (
                (URLS["tarball-arm64"][1] + f"?sig={secret}", "query-or-fragment"),
                (URLS["tarball-arm64"][1].replace("https://", f"https://u:{secret}@"), "credentials-or-port"),
                (f"https://{secret}.example/dist/v24.99.1/x", "host"),
                (f"ftp://nodejs.org/dist/v24.99.1/{secret}", "scheme"),
                (f"https://nodejs.org/other/{secret}", "path-prefix"),
                (f"https://nodejs.org/dist/v24.99.1/../{secret}", "path-traversal"),
                (f"https://nodejs.org/dist/v24.99.1/{secret};x", "unsafe-characters"),
                (f"https://[{secret}/dist/v24.99.1/x", "unparseable"),
                # The URL is taken out of the message before matching: its own text never picks the reason.
                ("https://nodejs.org/other/must not contain query string or fragment", "path-prefix")):
            with self.subTest(reason=reason):
                self.assertEqual(self.policy.hop_refusal("tarball-arm64", url, 1), reason)
        self.assertIsNone(self.policy.hop_refusal("tarball-arm64", ARM64_HOP, 1))
        self.assertEqual(rel.refusal_reason("anything else"), "refused")

    def test_adquirir_refuses_a_path_that_does_not_end_on_the_canonical_url(self) -> None:
        arm = URLS["tarball-arm64"][1]
        requests, patch = self.fake_network(self.served(), redirect={arm: [ARM64_HOP]})
        out = self.fresh("acquired")
        with patch:
            result = self.adquirir(out)
        self.assert_fail(result, f"RESULT FAIL acquisition: tarball-arm64 path capture: tarball-arm64: final hop "
                                 f"'{ARM64_HOP}' differs from canonical URL '{arm}'")
        self.assertEqual([url for url, _, _ in requests][-2:], [arm, ARM64_HOP])

    def test_adquirir_keeps_an_admitted_redirect_as_montar_reads_it(self) -> None:
        arm = URLS["tarball-arm64"][1]
        for code in (301, 302, 303, 307, 308):
            with self.subTest(code=code):
                requests, patch = self.fake_network(self.served(), responses={arm: [(code, [ARM64_HOP])],
                                                                             ARM64_HOP: [(code, [arm])]})
                out = self.fresh("acquired")
                with patch:
                    self.assertEqual(self.adquirir(out), (0, f"RESULT PASS captured into {out}"))
                self.assertEqual([url for url, _, _ in requests][-3:], [arm, ARM64_HOP, arm])
                record = capture_record(json.loads((out / "coleta.json").read_bytes()), "tarball-arm64")
                self.assertEqual((record["redirects"], record["final_url"]),
                                 ([{"status": code, "to": ARM64_HOP}, {"status": code, "to": arm}], arm))
                self.assertEqual(rel.Capture(out, self.policy).hops["tarball-arm64"], [arm] + ARM64_HOPS)

    def test_adquirir_fails_with_acquisition_when_a_get_fails(self) -> None:
        original = fetch.ALLOWED_HOSTS
        requests, patch = self.fake_network(self.served(), fail={URLS["signature"][1]})
        out = self.fresh("acquired")
        with patch:
            result = self.adquirir(out)
        self.assert_fail(result, "RESULT FAIL acquisition: signature http_404 HTTPError: HTTP Error 404: Not Found")
        self.assertEqual(len(requests), 5)  # every GET is made and recorded, the failure is reported after
        self.assertIs(fetch.ALLOWED_HOSTS, original)
        doc = json.loads((out / "coleta.json").read_bytes())
        self.assertEqual(capture_record(doc, "signature")["outcome"], "http_404")
        self.assertFalse((out / "files" / "signature").exists())

    def test_adquirir_widens_only_the_family_host(self) -> None:
        evil = "https://evil.example/" + TARBALL["amd64"]
        requests, patch = self.fake_network(self.served(), redirect={URLS["tarball-amd64"][1]: [evil]})
        with patch:
            result = self.adquirir(self.fresh("acquired"))
        self.assert_fail(result, "RESULT FAIL acquisition: tarball-amd64 path hop 1 refused (host)")
        # The collector's own host check still holds behind the producer's handler (defence in depth).
        requests, patch = self.fake_network(self.served(), redirect={URLS["tarball-amd64"][1]: [evil]})
        with mock.patch.object(rel.ReleasePolicy, "check_hop", lambda *args: None), patch:
            result = self.adquirir(self.fresh("acquired"))
        self.assert_fail(result, f"RESULT FAIL acquisition: tarball-amd64 host_not_allowed HostNotAllowed: "
                                 f"URL fora da lista: {evil}")

    def test_adquirir_refuses_a_redirect_to_another_collector_host(self) -> None:
        # The collector of #215 allows github.com for the Wolfi monitor; during the acquisition only the family's
        # host is allowed, so the redirect is refused at acquisition, not later at montar.
        other = "https://github.com/" + TARBALL["amd64"]
        requests, patch = self.fake_network(self.served(), redirect={URLS["tarball-amd64"][1]: [other]})
        with patch:
            result = self.adquirir(self.fresh("acquired"))
        self.assert_fail(result, "RESULT FAIL acquisition: tarball-amd64 path hop 1 refused (host)")
        requests, patch = self.fake_network(self.served(), redirect={URLS["tarball-amd64"][1]: [other]})
        with mock.patch.object(rel.ReleasePolicy, "check_hop", lambda *args: None), patch:
            result = self.adquirir(self.fresh("acquired"))
        self.assert_fail(result, f"RESULT FAIL acquisition: tarball-amd64 host_not_allowed HostNotAllowed: "
                                 f"URL fora da lista: {other}")

    def test_adquirir_restores_the_hosts_when_the_collector_raises(self) -> None:
        original = fetch.ALLOWED_HOSTS
        seen = []

        def broken(out_dir, **kwargs):
            seen.append(frozenset(fetch.ALLOWED_HOSTS))
            raise RuntimeError("collector broke")

        with mock.patch.object(fetch, "Collector", broken):
            result = self.adquirir(self.fresh("acquired"))
            with self.assertRaises(RuntimeError):
                rel.adquirir(self.policy, self.fresh("acquired"))
        self.assert_fail(result, "RESULT FAIL internal: RuntimeError: collector broke")
        self.assertEqual(seen, [frozenset({"nodejs.org"})] * 2)
        self.assertIs(fetch.ALLOWED_HOSTS, original)


# --- with GnuPG: the verifier runs -------------------------------------------------------------------------------

@requires_gnupg
class SignedProducerTests(ProducerCase):
    """The whole chain with the repository's verifier, run from the trust commit, over throwaway test keys."""

    @classmethod
    def prepare(cls) -> None:
        cls.keys = GnuPGKeys(cls.base)
        cls.signer, cls.signer_asc = cls.keys.generate("Release Evidence Test Signer <signer@example.invalid>")
        cls.second, cls.second_asc = cls.keys.generate("Release Evidence Second Signer <second@example.invalid>")
        cls.rogue, _ = cls.keys.generate("Release Evidence Unpinned <rogue@example.invalid>")
        cls.trust_files = with_keys(cls.files, [(cls.signer, cls.signer_asc)])
        cls.bodies = cls.signed()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.keys.close()
        super().tearDownClass()

    @classmethod
    def signed(cls, tarballs: dict[str, bytes] | None = None, *, manifest: bytes | None = None,
               signer: str | None = None) -> dict[str, bytes]:
        """Bodies of a release whose manifest is signed by ``signer`` (the pinned test key by default)."""
        tarballs = {**TARBALLS, **(tarballs or {})}
        manifest = make_manifest(tarballs) if manifest is None else manifest
        return {"index": INDEX, "manifest": manifest, "signature": cls.keys.sign(signer or cls.signer, manifest),
                "tarball-amd64": tarballs["amd64"], "tarball-arm64": tarballs["arm64"]}

    def produce(self, capture: Path | None = None, **trust) -> tuple[Path, Path]:
        capture = capture or self.capture()
        out = self.fresh("out")
        code, line = self.montar(capture, out, **trust)
        self.assertEqual(code, 0, line)
        return capture, out

    def expected_pins(self, signer: str | None = None) -> bytes:
        return format_pins_text(
            version=VERSION, signer=signer or self.signer, x64_tarball_sha256=sha(TARBALLS["amd64"]),
            arm64_tarball_sha256=sha(TARBALLS["arm64"]), x86_64_binary_sha256=sha(ELF["amd64"]),
            aarch64_binary_sha256=sha(ELF["arm64"]), unit=UNIT).encode("utf-8")

    # --- positive ------------------------------------------------------------------------------------------------

    def test_montar_writes_exactly_the_release_material(self) -> None:
        capture = self.capture()
        out = self.fresh("out")
        proc = subprocess.run([sys.executable, "-I", "-B", str(SCRIPT), "montar", str(capture), str(out),
                               *self.trust_args()], cwd=self.work, capture_output=True, text=True, check=False,
                              timeout=300)
        files = tree_bytes(out)
        pins, production = files.get(f"v{VERSION}/PINS", b""), files.get("PRODUCAO.json", b"")
        self.assertEqual((proc.returncode, proc.stdout),
                         (0, f"RESULT PASS pins_sha256={sha(pins)} producao_sha256={sha(production)}\n"), proc.stderr)
        self.assertEqual(set(files), OUTPUT)
        self.assertEqual({p.relative_to(out).as_posix() for p in out.rglob("*") if p.is_dir()}, {f"v{VERSION}"})

        # PINS: the generator's own bytes, the discovered signer, the computed hashes.
        self.assertEqual(pins, self.expected_pins())
        self.assertIn(f"signer {self.signer}\n".encode(), pins)
        self.assertEqual(files[f"v{VERSION}/SHASUMS256.txt"], self.bodies["manifest"])
        self.assertEqual(files[f"v{VERSION}/SHASUMS256.txt.sig"], self.bodies["signature"])

        self.assertEqual(json.loads(files["subjects.json"]), [
            {"architecture": "amd64", "elf_machine": 62, "node_sha256": sha(ELF["amd64"]), "version": VERSION},
            {"architecture": "arm64", "elf_machine": 183, "node_sha256": sha(ELF["arm64"]), "version": VERSION},
        ])

        collector = f"tools/wolfi_monitor/fetch.Collector {COLLECTOR_VERSION}"
        acquisitions = json.loads(files["acquisitions.json"])
        self.assertEqual(acquisitions, [
            {"requested_url": URLS[label][1], "observed_urls": [URLS[label][1]] + hops,
             "received_sha256": sha(self.bodies[label]), "collector": collector}
            for label, hops in (("manifest", []), ("signature", []), ("tarball-amd64", []),
                                ("tarball-arm64", ARM64_HOPS))
        ])
        self.assertNotIn(URLS["index"][1], json.dumps(acquisitions))
        for position, item in enumerate(acquisitions):  # the generator's --acquisitions reads them
            AcquisitionRecord.from_dict(item, f"acquisitions[{position}]")

        coleta = (capture / "coleta.json").read_bytes()
        doc = json.loads(coleta)
        self.assertEqual(json.loads(production), {
            "producer": PRODUCER, "unit": UNIT, "version": VERSION, "trust_commit": self.commit,
            "capture": {"coleta_sha256": sha(coleta),
                        "instants": {r["label"]: [r["started_at"], r["finished_at"]]
                                     for r in sorted(doc["records"], key=lambda r: r["label"])}},
            "index_entry": EXPECTED_INDEX_ENTRY,
            "signer": self.signer,
            "verifier": {"path": VERIFIER, "sha256": sha(self.files[VERIFIER]),
                         "pinned_file_sha256": sha(self.trust_files[f"{KEYS}/PINNED"])},
            "manifest": {"url": URLS["manifest"][1], "sha256": sha(self.bodies["manifest"])},
            "signature": {"url": URLS["signature"][1], "sha256": sha(self.bodies["signature"])},
            "tarballs": {arch: {"name": TARBALL[arch], "url": URLS[f"tarball-{arch}"][1], "sha256": sha(TARBALLS[arch])}
                         for arch in PLATFORM},
            "binaries": {arch: sha(ELF[arch]) for arch in PLATFORM},
        })

        self.assertEqual(self.verificar(capture, out), (0, "RESULT PASS reproduced"))

    def test_montar_twice_writes_identical_bytes(self) -> None:
        capture, first = self.produce()
        second = self.fresh("out")
        self.assertEqual(self.montar(capture, second)[0], 0)
        self.assertEqual(tree_bytes(first), tree_bytes(second))
        self.assertEqual(set(tree_bytes(first)), OUTPUT)

    def test_the_signer_is_discovered_among_the_pinned_keys(self) -> None:
        repo, commit = self.new_commit(with_keys(self.files, [(self.signer, self.signer_asc),
                                                              (self.second, self.second_asc)]))
        capture = self.capture(self.signed(signer=self.second))
        capture, out = self.produce(capture, repo=repo, commit=commit)
        self.assertEqual((out / f"v{VERSION}" / "PINS").read_bytes(), self.expected_pins(self.second))
        self.assertEqual(json.loads((out / "PRODUCAO.json").read_bytes())["signer"], self.second)
        self.assertEqual(self.verificar(capture, out, repo=repo, commit=commit), (0, "RESULT PASS reproduced"))
        # The same capture with the class trust commit, which pins only the first key: no public key.
        self.assert_fail_prefix(self.montar(capture), "RESULT FAIL signature: [no-public-key] ")

    # --- verificar -----------------------------------------------------------------------------------------------

    def test_verificar_json_reproduced_and_differences(self) -> None:
        capture, out = self.produce()
        pins_sha, producao_sha = sha((out / f"v{VERSION}/PINS").read_bytes()), sha((out / "PRODUCAO.json").read_bytes())

        proc = subprocess.run([sys.executable, "-I", "-B", str(SCRIPT), "verificar", str(capture), str(out),
                               *self.trust_args(), "--json"], capture_output=True, text=True, check=False, timeout=300)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(proc.stdout.count("\n"), 1)
        self.assertEqual(json.loads(proc.stdout), {
            "code": "reproduced", "differences": [], "pins_sha256": pins_sha, "producao_sha256": producao_sha,
            "producer": PRODUCER, "result": "PASS", "unit": UNIT, "version": VERSION})

        def variant(change) -> Path:
            copy = self.fresh("produced")
            shutil.copytree(out, copy)
            change(copy)
            return copy

        def flip(copy: Path) -> None:
            data = bytearray((copy / "subjects.json").read_bytes())
            data[10] ^= 0x01
            (copy / "subjects.json").write_bytes(bytes(data))

        cases = [
            ("one byte changed", flip, ["subjects.json: differs"]),
            ("an extra file", lambda c: (c / "extra.txt").write_bytes(b"x"), ["extra.txt: not produced by this capture"]),
            ("an extra file in v<version>", lambda c: (c / f"v{VERSION}" / "NOTES").write_bytes(b"x"),
             [f"v{VERSION}/NOTES: not produced by this capture"]),
            ("a missing file", lambda c: (c / "acquisitions.json").unlink(), ["acquisitions.json: missing"]),
        ]
        for name, change, differences in cases:
            with self.subTest(name):
                produced = variant(change)
                code, doc = self.verificar_json(capture, produced)
                self.assertEqual((code, doc["result"], doc["code"], doc["differences"]),
                                 (1, "FAIL", "differs", differences))
                self.assertEqual((doc["pins_sha256"], doc["producao_sha256"], doc["version"]),
                                 (pins_sha, producao_sha, VERSION))
                self.assert_fail(self.verificar(capture, produced), "RESULT FAIL differs: " + "; ".join(differences))
        with self.subTest("a symbolic link in the produced directory"):
            produced = variant(lambda c: os.symlink("subjects.json", c / "link.json"))
            code, doc = self.verificar_json(capture, produced)
            self.assertEqual((code, doc["code"], doc["differences"]),
                             (1, "produced", ["produced: link.json is a symbolic link"]))
        with self.subTest("produced directory missing"):
            absent = self.work / "no-such-output"
            code, doc = self.verificar_json(capture, absent)
            self.assertEqual((code, doc["result"], doc["code"], doc["differences"]),
                             (1, "FAIL", "produced-missing", [f"produced-missing: {absent} is not a directory"]))
            self.assert_fail(self.verificar(capture, absent), f"RESULT FAIL produced-missing: {absent} is not a directory")

    def test_verificar_escopo_release_compares_only_the_version_directory(self) -> None:
        capture, out = self.produce()
        pins_sha, producao_sha = sha((out / f"v{VERSION}/PINS").read_bytes()), sha((out / "PRODUCAO.json").read_bytes())
        unit_dir = "pipeline/release/nodejs24"

        def candidate(extra: dict[str, bytes] | None = None, drop: str | None = None) -> Path:
            """A candidate checkout root: the unit's release directory holds the produced v<version>/ and more."""
            root = self.fresh("candidate")
            shutil.copytree(out / f"v{VERSION}", root / unit_dir / f"v{VERSION}")
            for rel_path, data in {f"{unit_dir}/keys/PINNED": b"# not compared\n", f"{unit_dir}/v24.22.3/PINS": b"other\n",
                                   f"{unit_dir}/README.md": b"not compared\n", "README.md": b"not compared\n",
                                   **(extra or {})}.items():
                (root / rel_path).parent.mkdir(parents=True, exist_ok=True)
                (root / rel_path).write_bytes(data)
            if drop:
                (root / drop).unlink()
            return root

        code, doc = self.verificar_json(capture, candidate(), "--escopo", "release")
        self.assertEqual((code, doc["result"], doc["code"], doc["differences"], doc["pins_sha256"],
                          doc["producao_sha256"]), (0, "PASS", "reproduced", [], pins_sha, producao_sha))
        self.assertEqual(self.verificar(capture, candidate(), "--escopo", "release"), (0, "RESULT PASS reproduced"))
        cases = [
            ("an extra file inside v<version>", candidate({f"{unit_dir}/v{VERSION}/NOTES": b"x"}),
             [f"v{VERSION}/NOTES: not produced by this capture"]),
            ("a directory inside v<version>", candidate({f"{unit_dir}/v{VERSION}/sub/PINS": b"x"}),
             [f"v{VERSION}/sub/: not produced by this capture"]),
            ("PINS changed", candidate({f"{unit_dir}/v{VERSION}/PINS": b"version 24.99.1\n"}), [f"v{VERSION}/PINS: differs"]),
            ("signature missing", candidate(drop=f"{unit_dir}/v{VERSION}/SHASUMS256.txt.sig"),
             [f"v{VERSION}/SHASUMS256.txt.sig: missing"]),
        ]
        for name, produced, differences in cases:
            with self.subTest(name):
                code, doc = self.verificar_json(capture, produced, "--escopo", "release")
                self.assertEqual((code, doc["code"], doc["differences"]), (1, "differs", differences))
        with self.subTest("no v<version> directory"):
            root = self.fresh("candidate")
            (root / unit_dir).mkdir(parents=True)
            code, doc = self.verificar_json(capture, root, "--escopo", "release")
            self.assertEqual((code, doc["code"], doc["differences"]),
                             (1, "produced-missing", [f"produced-missing: {unit_dir}/v{VERSION} is absent from the candidate"]))
        with self.subTest("the unit directory given instead of the candidate root"):
            code, doc = self.verificar_json(capture, candidate() / unit_dir, "--escopo", "release")
            self.assertEqual((code, doc["code"]), (1, "produced-missing"))
        with self.subTest("an OUT of montar is not a candidate root"):
            code, doc = self.verificar_json(capture, out, "--escopo", "release")
            self.assertEqual((code, doc["code"]), (1, "produced-missing"))

    def test_verificar_escopo_release_reads_nothing_behind_a_link_of_the_candidate(self) -> None:
        # Each component from the candidate root down to the files is the candidate's: a link anywhere is refused,
        # even when it points to the exact produced bytes (before #308's corrective, a link at the unit directory or
        # above was followed and the comparison ran on bytes outside the tree under examination).
        capture, out = self.produce()
        outside = self.fresh("outside")
        shutil.copytree(out / f"v{VERSION}", outside / "pipeline/release/nodejs24" / f"v{VERSION}")
        target = outside / "pipeline/release/nodejs24" / f"v{VERSION}"

        def linked(component: str, to: Path) -> Path:
            root = self.fresh("candidate")
            (root / component).parent.mkdir(parents=True, exist_ok=True)
            os.symlink(to, root / component)
            return root

        cases = [
            ("pipeline", outside / "pipeline"),
            ("pipeline/release", outside / "pipeline/release"),
            ("pipeline/release/nodejs24", outside / "pipeline/release/nodejs24"),
            (f"pipeline/release/nodejs24/v{VERSION}", target),
        ]
        for component, to in cases:
            with self.subTest(link=component):
                root = linked(component, to)
                self.assertEqual((root / "pipeline/release/nodejs24" / f"v{VERSION}" / "PINS").read_bytes(),
                                 (out / f"v{VERSION}" / "PINS").read_bytes())  # the link leads to the right bytes
                code, doc = self.verificar_json(capture, root, "--escopo", "release")
                self.assertEqual((code, doc["result"], doc["code"]), (1, "FAIL", "produced"))
                self.assertEqual(doc["differences"], [f"produced: 'pipeline/release/nodejs24/v{VERSION}' crosses a "
                                                      f"symbolic link at '{component}'"])
                self.assert_fail_prefix(self.verificar(capture, root, "--escopo", "release"), "RESULT FAIL produced: ")
        for name in ("PINS", "SHASUMS256.txt", "SHASUMS256.txt.sig"):
            with self.subTest(link=f"v<version>/{name}"):
                root = self.fresh("candidate")
                shutil.copytree(out / f"v{VERSION}", root / "pipeline/release/nodejs24" / f"v{VERSION}")
                (root / "pipeline/release/nodejs24" / f"v{VERSION}" / name).unlink()
                os.symlink(target / name, root / "pipeline/release/nodejs24" / f"v{VERSION}" / name)
                code, doc = self.verificar_json(capture, root, "--escopo", "release")
                self.assertEqual((code, doc["code"], doc["differences"]), (1, "produced", [
                    f"produced: 'pipeline/release/nodejs24/v{VERSION}/{name}' crosses a symbolic link at "
                    f"'pipeline/release/nodejs24/v{VERSION}/{name}'"]))
        with self.subTest("a link to a directory inside v<version>"):
            root = self.fresh("candidate")
            shutil.copytree(out / f"v{VERSION}", root / "pipeline/release/nodejs24" / f"v{VERSION}")
            os.symlink(outside, root / "pipeline/release/nodejs24" / f"v{VERSION}" / "more")
            code, doc = self.verificar_json(capture, root, "--escopo", "release")
            self.assertEqual((code, doc["code"]), (1, "produced"))

    def test_the_producer_acquisitions_go_through_the_generator_cli(self) -> None:
        """Producer -> the generator's real CLI (pipeline/recipe_generator/cli.py --acquisitions): the file montar
        writes is accepted (RECORDED_BY_COLLECTOR, never verified), and every adulterated acquisition is refused
        by both sides: the producer refuses the capture, the generator refuses the record."""
        capture, out = self.produce()  # the arm64 tarball goes to a mirror path of the release and back
        root = self.fresh("candidate")
        shutil.copytree(self.repo, root, ignore=shutil.ignore_patterns(".git"))
        shutil.copytree(out / f"v{VERSION}", root / "pipeline/release/nodejs24" / f"v{VERSION}")
        records = json.loads((out / "acquisitions.json").read_bytes())
        self.assertEqual(records[3]["observed_urls"], [URLS["tarball-arm64"][1]] + ARM64_HOPS)

        def cli(acquisitions: Path) -> tuple[int, dict]:
            proc = subprocess.run(
                [sys.executable, "-I", "-B", str(ROOT / "pipeline" / "recipe_generator" / "cli.py"), "--repo-root", str(root),
                 "--trust-git-dir", str(self.repo), "--trust-commit", self.commit, "--unit", UNIT, "--version", VERSION,
                 "--format", "contract-json", "--acquisitions", str(acquisitions)],
                capture_output=True, text=True, timeout=300, check=False)
            self.assertTrue(proc.stdout, proc.stderr[-3000:])
            return proc.returncode, json.loads(proc.stdout)

        def refused(acquisitions: Path) -> str:
            code, contract = cli(acquisitions)
            eligibility = contract["eligibility"]
            self.assertEqual((code, eligibility["status"], eligibility["refused"], contract["artifacts"]),
                             (1, "REFUSED", True, []), contract)
            return eligibility["reason_code"]

        code, contract = cli(out / "acquisitions.json")
        eligibility = contract["eligibility"]
        self.assertEqual((eligibility["gates"]["ACQUISITION_PATH"], eligibility["gates_verified"]["ACQUISITION_PATH"]),
                         ("RECORDED_BY_COLLECTOR", False), contract)

        arm = URLS["tarball-arm64"][1]
        adulterated = [
            ("ends on a mirror path", [arm, ARM64_HOP], "UNAUTHORIZED_REDIRECT"),
            ("a hop with a query", [arm, ARM64_HOP + "?token=1", arm], "UNAUTHORIZED_REDIRECT"),
            ("a hop with a fragment", [arm, ARM64_HOP + "#x", arm], "UNAUTHORIZED_REDIRECT"),
            ("a hop outside /dist/v", [arm, "https://nodejs.org/download/release/v24.99.1/" + TARBALL["arm64"], arm],
             "UNAUTHORIZED_REDIRECT"),
            ("a hop on another host", [arm, "https://evil.example/dist/v24.99.1/" + TARBALL["arm64"], arm],
             "UNAUTHORIZED_REDIRECT"),
            ("a hop on another port", [arm, ARM64_HOP.replace("nodejs.org", "nodejs.org:8443"), arm],
             "UNAUTHORIZED_REDIRECT"),
            ("a traversal", [arm, "https://nodejs.org/dist/v24.99.1/../v24.99.0/" + TARBALL["arm64"], arm],
             "UNAUTHORIZED_REDIRECT"),
        ]
        for name, observed, reason_code in adulterated:
            with self.subTest(name):
                hops = observed[1:]

                def edit(doc, hops=hops):
                    record = capture_record(doc, "tarball-arm64")
                    record["redirects"] = [{"status": 302, "to": hop} for hop in hops]
                    record["final_url"] = hops[-1]

                self.assert_fail_prefix(self.montar(self.capture(edit=edit)), "RESULT FAIL capture: tarball-arm64")
                tampered = self.fresh("acquisitions")
                tampered.write_text(json.dumps(records[:3] + [{**records[3], "observed_urls": observed}]))
                self.assertEqual(refused(tampered), reason_code)
        with self.subTest("other bytes than the verified ones"):
            tampered = self.fresh("acquisitions")
            tampered.write_text(json.dumps(records[:3] + [{**records[3], "received_sha256": "0" * 64}]))
            self.assertEqual(refused(tampered), "CHECKSUM_MISMATCH")
        with self.subTest("a record the producer never writes: the index"):
            tampered = self.fresh("acquisitions")
            index = {**records[0], "requested_url": URLS["index"][1], "observed_urls": [URLS["index"][1]],
                     "received_sha256": sha(INDEX)}
            tampered.write_text(json.dumps(records + [index]))
            self.assertEqual(refused(tampered), "UNAUTHORIZED_URL")

    # --- refusals of montar --------------------------------------------------------------------------------------

    def test_a_tarball_that_differs_from_the_signed_manifest_is_refused(self) -> None:
        other = make_tarball("amd64", fake_elf(62, b"other x64"))
        result = self.montar(self.capture({"tarball-amd64": other}))
        self.assert_fail(result, f"RESULT FAIL tarball: {TARBALL['amd64']} is {sha(other)}, the signed manifest says "
                                 f"{sha(TARBALLS['amd64'])}")

    def test_a_manifest_changed_after_signing_is_refused_by_the_verifier(self) -> None:
        manifest = self.bodies["manifest"].replace(sha(b"fixture source tarball\n").encode(), b"0" * 64)
        self.assertNotEqual(manifest, self.bodies["manifest"])
        self.assert_fail(self.montar(self.capture({"manifest": manifest})),
                         "RESULT FAIL signature: [bad-signature] verify-release.sh rejected the signed manifest: "
                         "the manifest does not match its signature")

    def test_a_signature_by_an_unpinned_key_is_refused(self) -> None:
        self.assert_fail(self.montar(self.capture(self.signed(signer=self.rogue))),
                         "RESULT FAIL signature: [no-public-key] verify-release.sh rejected the signed manifest: "
                         "signed by a key that is not in the pinned keyring")

    def test_a_tarball_absent_from_the_signed_manifest_is_refused(self) -> None:
        manifest = b"".join(line + b"\n" for line in self.bodies["manifest"].splitlines()
                            if not line.endswith(TARBALL["amd64"].encode()))
        self.assert_fail(self.montar(self.capture(self.signed(manifest=manifest))),
                         f"RESULT FAIL tarball: {TARBALL['amd64']} is not in the signed manifest")

    def test_bin_node_must_be_one_regular_elf_of_the_architecture(self) -> None:
        top = f"node-v{VERSION}-linux-x64"
        not_one = f"RESULT FAIL binary: {BIN_NODE['amd64']}: not exactly one regular file in the tarball"
        not_elf = "RESULT FAIL binary: bin/node is not a 64-bit little-endian ELF"
        cases = [
            ("x64 bin/node is aarch64", {"amd64": make_tarball("amd64", fake_elf(183, b"x"))},
             "RESULT FAIL binary: amd64: bin/node has ELF machine 183, expected 62"),
            ("arm64 bin/node is x86_64", {"arm64": make_tarball("arm64", fake_elf(62, b"y"))},
             "RESULT FAIL binary: arm64: bin/node has ELF machine 62, expected 183"),
            ("bin/node is a symbolic link", {"amd64": make_tarball("amd64", members=[
                (f"{top}/bin/node-real", "file", ELF["amd64"]), (f"{top}/bin/node", "symlink", b"node-real")])},
             not_one),
            ("two members named bin/node", {"amd64": make_tarball("amd64", members=[
                (f"{top}/bin/node", "file", ELF["amd64"]), (f"{top}/bin/node", "file", ELF["amd64"])])}, not_one),
            ("no bin/node", {"amd64": make_tarball("amd64", members=[(f"{top}/README.md", "file", b"x")])}, not_one),
            ("bin/node is a script", {"amd64": make_tarball("amd64", b"#!/bin/sh\necho node\n")}, not_elf),
            ("bin/node is a 32-bit ELF", {"amd64": make_tarball("amd64", fake_elf(62, b"z", ei_class=1))}, not_elf),
            ("bin/node is only the ELF magic", {"amd64": make_tarball("amd64", b"\x7fELF")}, not_elf),
        ]
        for name, tarballs, expected in cases:
            with self.subTest(name):
                self.assert_fail(self.montar(self.capture(self.signed(tarballs))), expected)
        with self.subTest("the tarball is not xz"):
            tarballs = {"amd64": make_tarball("amd64", mode="w:gz")}
            self.assert_fail_prefix(self.montar(self.capture(self.signed(tarballs))),
                                    "RESULT FAIL binary: the tarball cannot be read: ")

    def test_a_malformed_signed_manifest_is_refused(self) -> None:
        good = self.bodies["manifest"]
        first = good.splitlines()[0]
        cases = [
            ("one space", good.replace(b"  ", b" ", 1)),
            ("a repeated line", good + first + b"\n"),
            ("upper-case hex", first.upper() + b"\n" + b"\n".join(good.splitlines()[1:]) + b"\n"),
            ("a blank line", b"\n" + good),
        ]
        for name, manifest in cases:
            with self.subTest(name):
                self.assert_fail_prefix(self.montar(self.capture(self.signed(manifest=manifest))),
                                        "RESULT FAIL manifest: malformed or repeated line: ")

    # --- the trust is the commit's, never the capture's ------------------------------------------------------------

    def test_keys_in_the_capture_are_never_read(self) -> None:
        rogue_asc = self.keys.gpg("--armor", "--export", self.rogue)
        planted = {
            "keys/PINNED": f"{self.rogue} {sha(rogue_asc)} {self.rogue}.asc\n".encode(),
            f"keys/{self.rogue}.asc": rogue_asc,
            "files/PINNED": f"{self.rogue} {sha(rogue_asc)} {self.rogue}.asc\n".encode(),
            f"{KEYS}/PINNED": f"{self.rogue} {sha(rogue_asc)} {self.rogue}.asc\n".encode(),
            f"{KEYS}/{self.rogue}.asc": rogue_asc,
            "verify-release.sh": b"#!/usr/bin/env bash\necho 'verified-signer X'\necho 'RESULT PASS'\n",
        }

        def plant(capture: Path) -> Path:
            for rel_path, data in planted.items():
                (capture / rel_path).parent.mkdir(parents=True, exist_ok=True)
                (capture / rel_path).write_bytes(data)
            return capture

        self.assert_fail(self.montar(plant(self.capture(self.signed(signer=self.rogue)))),
                         "RESULT FAIL signature: [no-public-key] verify-release.sh rejected the signed manifest: "
                         "signed by a key that is not in the pinned keyring")
        _, clean = self.produce()
        _, planted_out = self.produce(plant(self.capture()))
        self.assertEqual(tree_bytes(planted_out), tree_bytes(clean))
        self.assertNotIn(self.signer.encode(), (ROOT / KEYS / "PINNED").read_bytes())  # nor from this checkout

    def test_the_verifier_is_the_one_of_the_trust_commit(self) -> None:
        variant = self.files[VERIFIER] + b"# the verifier of this trust commit\n"
        repo, commit = self.new_commit(with_verifier(self.trust_files, variant))
        _, out = self.produce(repo=repo, commit=commit)
        verifier = json.loads((out / "PRODUCAO.json").read_bytes())["verifier"]
        self.assertEqual(verifier["sha256"], sha(variant))
        self.assertNotEqual(verifier["sha256"], sha((ROOT / VERIFIER).read_bytes()))

        refusing = b"#!/usr/bin/env bash\necho 'RESULT FAIL commit-verifier: the verifier of the trust commit ran'\nexit 1\n"
        repo, commit = self.new_commit(with_verifier(self.trust_files, refusing))
        self.assert_fail(self.montar(self.capture(), repo=repo, commit=commit),
                         "RESULT FAIL signature: [commit-verifier] verify-release.sh rejected the signed manifest: "
                         "the verifier of the trust commit ran")

    def test_adquirir_then_montar(self) -> None:
        requests, patch = self.fake_network(self.served())
        acquired = self.fresh("acquired")
        with patch:
            self.assertEqual(self.adquirir(acquired), (0, f"RESULT PASS captured into {acquired}"))
        self.assertEqual(len(requests), 5)
        out = self.fresh("out")
        self.assertEqual(self.montar(acquired, out)[0], 0)
        self.assertEqual((out / f"v{VERSION}" / "PINS").read_bytes(), self.expected_pins())
        self.assertEqual([item["observed_urls"] for item in json.loads((out / "acquisitions.json").read_bytes())],
                         [[URLS[label][1]] for label in ("manifest", "signature", "tarball-amd64", "tarball-arm64")])
        self.assertEqual(self.verificar(acquired, out), (0, "RESULT PASS reproduced"))


# --- the source label: deps/<component> digests for the D41 inventory (#217, slice (b)) ---------------------------

def tree_digest(lines: list[str]) -> str:
    """The digest the producer documents (format deps-tree-v2), computed here from JSON lines written by hand."""
    return sha(("deps-tree-v2\n" + "".join(line + "\n" for line in lines)).encode())


EXPECTED_DEPS = {
    "uv": tree_digest(['["dir","-","-","include"]', f'["file","-","{sha(b"#define UV_VERSION_MINOR 52" + bytes([10]))}","include/uv.h"]']),
    "zlib": tree_digest([f'["file","x","{sha(b"#!/bin/sh" + bytes([10]))}","configure"]', '["dir","-","-","contrib"]',
                         '["symlink","-","../zlib.h","contrib/link.h"]',
                         f'["file","-","{sha(b"#define ZLIB_VERSION " + bytes([34]) + b"1.3.2" + bytes([34, 10]))}","zlib.h"]']),
}
EXPECTED_DEPS_FILES = {"README.md": sha(b"# deps" + bytes([10]))}


class SourceInventoryTests(ProducerCase):
    """Offline: the policy of the source label and the digest of each deps/<component> of a source tarball."""

    def test_the_source_url_comes_from_the_registry_and_a_fixed_name(self) -> None:
        with_source = rel.ReleasePolicy(self.trust, VERSION, source=True)
        self.assertEqual(with_source.labels(), {**URLS, "source": ("source", SOURCE_URL)})
        self.assertEqual(with_source.source, {"name": SOURCE_NAME, "url": SOURCE_URL})
        self.assertEqual(rel.ReleasePolicy(self.trust, VERSION).labels(), URLS)  # without the label: as before
        self.assertIsNone(rel.ReleasePolicy(self.trust, VERSION).source)

    def test_deps_digests_cover_paths_types_execute_bits_contents_and_link_targets(self) -> None:
        self.assertEqual(rel.deps_digests(SOURCE, SRC), (EXPECTED_DEPS, EXPECTED_DEPS_FILES))

    def test_a_link_target_or_a_path_never_moves_the_boundary_of_a_field(self) -> None:
        def tree(*members):
            return rel.deps_digests(make_source([(SRC, "dir", b"", 0o755), (f"{SRC}/deps", "dir", b"", 0o755),
                                                 (f"{SRC}/deps/c", "dir", b"", 0o755), *members]), SRC)[0]["c"]
        x = sha(b"x")
        # Claude A's pair (#326 P3-1): one link whose target holds a line break and a forged second line, against a
        # link and a file whose name holds a space. In the space-separated lines of before, both gave one digest.
        forged = tree((f"{SRC}/deps/c/r", "symlink", f"x p\nfile - {x} q".encode(), 0o777))
        honest = tree((f"{SRC}/deps/c/p", "symlink", b"x", 0o777), (f"{SRC}/deps/c/q r", "file", b"x", 0o644))
        self.assertNotEqual(forged, honest)
        # a space in a link target against a space in a path: "symlink - a b c" was both
        self.assertNotEqual(tree((f"{SRC}/deps/c/c", "symlink", b"a b", 0o777)),
                            tree((f"{SRC}/deps/c/b c", "symlink", b"a", 0o777)))
        self.assertEqual(rel.DEPS_TREE_FORMAT, "deps-tree-v2")

    def test_each_change_moves_only_the_digest_of_its_component(self) -> None:
        def changed(path: str, kind: str, data: bytes, mode: int) -> dict[str, str]:
            members = [m for m in SOURCE_MEMBERS if m[0] != path] + [(path, kind, data, mode)]
            return rel.deps_digests(make_source(members), SRC)[0]
        cases = {
            "content": (f"{SRC}/deps/zlib/zlib.h", "file", b'#define ZLIB_VERSION "1.3.1"\n', 0o644),
            "execute bit": (f"{SRC}/deps/zlib/zlib.h", "file", b'#define ZLIB_VERSION "1.3.2"\n', 0o755),
            "link target": (f"{SRC}/deps/zlib/contrib/link.h", "symlink", b"../configure", 0o777),
            "file added": (f"{SRC}/deps/zlib/new.c", "file", b"", 0o644),
            "link turned file": (f"{SRC}/deps/zlib/contrib/link.h", "file", b'#define ZLIB_VERSION "1.3.2"\n', 0o644),
        }
        for name, member in cases.items():
            with self.subTest(change=name):
                digests = changed(*member)
                self.assertNotEqual(digests["zlib"], EXPECTED_DEPS["zlib"])
                self.assertEqual(digests["uv"], EXPECTED_DEPS["uv"])
        outside = changed(f"{SRC}/src/node.cc", "file", b"int main() { return 1; }\n", 0o644)
        self.assertEqual(outside, EXPECTED_DEPS)  # nothing outside deps/ is read
        reordered = rel.deps_digests(make_source(list(reversed(SOURCE_MEMBERS))), SRC)
        self.assertEqual(reordered, (EXPECTED_DEPS, EXPECTED_DEPS_FILES))  # the archive order does not matter

    def test_an_unsafe_or_unexpected_tarball_is_refused(self) -> None:
        cases = {
            "outside the prefix": [*SOURCE_MEMBERS, ("other/deps/x/y.c", "file", b"", 0o644)],
            "a parent component": [*SOURCE_MEMBERS, (f"{SRC}/deps/zlib/../../escape.c", "file", b"", 0o644)],
            "an absolute path": [*SOURCE_MEMBERS, ("/etc/passwd", "file", b"", 0o644)],
            "a member twice": [*SOURCE_MEMBERS, (f"{SRC}/deps/uv/include/uv.h", "file", b"again\n", 0o644)],
            "a FIFO in deps": [*SOURCE_MEMBERS, (f"{SRC}/deps/zlib/pipe", "fifo", b"", 0o644)],
            "a FIFO outside deps": [*SOURCE_MEMBERS, (f"{SRC}/src/pipe", "fifo", b"", 0o644)],
            "no deps tree": [m for m in SOURCE_MEMBERS if "/deps" not in m[0]],
            "a component name that is not plain": [*SOURCE_MEMBERS, (f"{SRC}/deps/bad name/x.c", "file", b"", 0o644)],
        }
        for name, members in cases.items():
            with self.subTest(case=name):
                with self.assertRaises(rel.ProducerError) as caught:
                    rel.deps_digests(make_source(members), SRC)
                self.assertEqual(caught.exception.code, "source")
        with self.assertRaises(rel.ProducerError):
            rel.deps_digests(b"not an xz archive", SRC)

    def test_a_capture_with_the_source_holds_exactly_its_url(self) -> None:
        capture = self.capture({"source": SOURCE})
        policy = rel.ReleasePolicy(self.trust, VERSION, source=True)
        self.assertEqual(rel.Capture(capture, policy).bodies["source"], SOURCE)
        with self.assertRaisesRegex(rel.ProducerError, "labels .* are not exactly"):
            rel.Capture(capture, self.policy)  # a source record the policy does not name
        moved = self.capture({"source": SOURCE}, edit=lambda d: capture_record(d, "source").update(
            url=RELEASE_URL + "node-v24.99.0.tar.xz"))
        with self.assertRaisesRegex(rel.ProducerError, "source requested"):
            rel.Capture(moved, policy)
        self.assertEqual(rel._capture_release(capture), (VERSION, True))
        self.assertEqual(rel._capture_release(self.capture()), (VERSION, False))


@requires_gnupg
class SignedSourceTests(ProducerCase):
    """montar and verificar with the source label, over a manifest signed by a throwaway pinned test key."""

    @classmethod
    def prepare(cls) -> None:
        cls.keys = GnuPGKeys(cls.base)
        cls.signer, cls.signer_asc = cls.keys.generate("Release Evidence Source Signer <source@example.invalid>")
        cls.trust_files = with_keys(cls.files, [(cls.signer, cls.signer_asc)])
        manifest = make_manifest(TARBALLS, SOURCE)
        cls.bodies = {"index": INDEX, "manifest": manifest, "signature": cls.keys.sign(cls.signer, manifest),
                      "tarball-amd64": TARBALLS["amd64"], "tarball-arm64": TARBALLS["arm64"], "source": SOURCE}

    @classmethod
    def tearDownClass(cls) -> None:
        cls.keys.close()
        super().tearDownClass()

    def without_source(self) -> Path:
        return write_capture(self.fresh("capture"), {k: v for k, v in self.bodies.items() if k != "source"},
                             commit=self.commit)

    def test_montar_writes_source_json_next_to_the_release_material(self) -> None:
        capture, out = self.capture(), self.fresh("out")
        code, line = self.montar(capture, out)
        self.assertEqual(code, 0, line)
        self.assertEqual(set(tree_bytes(out)), OUTPUT | {"source.json"})
        self.assertEqual(json.loads((out / "source.json").read_bytes()), {
            "name": SOURCE_NAME, "url": SOURCE_URL, "sha256": sha(SOURCE), "prefix": SRC,
            "deps": EXPECTED_DEPS, "deps_files": EXPECTED_DEPS_FILES, "deps_format": "deps-tree-v2"})
        production = json.loads((out / "PRODUCAO.json").read_bytes())
        self.assertEqual(production["source"], {"name": SOURCE_NAME, "url": SOURCE_URL, "sha256": sha(SOURCE)})
        # The release material is the same with and without the label: only source.json and its PRODUCAO entry differ.
        plain = self.fresh("plain")
        self.assertEqual(self.montar(self.without_source(), plain)[0], 0)
        self.assertEqual(set(tree_bytes(plain)), OUTPUT)
        for rel_path in OUTPUT - {"PRODUCAO.json"}:
            self.assertEqual((out / rel_path).read_bytes(), (plain / rel_path).read_bytes(), rel_path)
        plain_production = json.loads((plain / "PRODUCAO.json").read_bytes())
        self.assertNotIn("source", plain_production)
        self.assertEqual({k: v for k, v in production.items() if k not in ("source", "capture")},
                         {k: v for k, v in plain_production.items() if k != "capture"})

    def test_a_source_that_differs_from_the_signed_manifest_is_refused(self) -> None:
        other = make_source([*SOURCE_MEMBERS, (f"{SRC}/deps/zlib/extra.c", "file", b"", 0o644)])
        code, line = self.montar(self.capture({"source": other}))
        self.assertEqual(code, 1)
        self.assertEqual(line, f"RESULT FAIL source: {SOURCE_NAME} is {sha(other)}, the signed manifest says {sha(SOURCE)}")

    def test_verificar_reproduces_source_json_and_finds_a_change(self) -> None:
        capture, out = self.capture(), self.fresh("out")
        self.assertEqual(self.montar(capture, out)[0], 0)
        self.assertEqual(self.verificar(capture, out), (0, "RESULT PASS reproduced"))
        doc = json.loads((out / "source.json").read_bytes())
        doc["deps"]["zlib"] = EXPECTED_DEPS["uv"]
        (out / "source.json").write_bytes(rel.dump(doc))
        self.assertEqual(self.verificar(capture, out), (1, "RESULT FAIL differs: source.json: differs"))

    def test_adquirir_with_the_source_label_then_montar(self) -> None:
        served = {url: self.bodies[label] for label, (_, url) in URLS.items()} | {SOURCE_URL: SOURCE}
        requests, patch = self.fake_network(served)
        acquired = self.fresh("acquired")
        with patch:
            result = self.run_main("adquirir", acquired, "--version", VERSION, "--source", *self.trust_args())
        self.assertEqual(result, (0, f"RESULT PASS captured into {acquired}"))
        self.assertEqual([url for url, _, _ in requests], [url for _, url in URLS.values()] + [SOURCE_URL])
        out = self.fresh("out")
        self.assertEqual(self.montar(acquired, out)[0], 0)
        self.assertEqual(json.loads((out / "source.json").read_bytes())["deps"], EXPECTED_DEPS)


if __name__ == "__main__":
    unittest.main()
