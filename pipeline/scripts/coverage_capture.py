"""The single capture of the D41/D46 coverage of one candidate release, and the proposal derived from it (#217).

Option a) of #217/7372815564, reserved in 7376027022: a recomputation from a NEW capture can never match, byte for
byte, a pull request made from another capture (every cut records the instants of its own capture). So the sources
are captured once, here, in a protected job on develop, and published raw; the consumer of the class coverage_evidence
authenticates this run and derives everything again, offline, from the very same bytes.

One run, with the code and the keys of the checkout it runs from (the trust commit is its HEAD), and no token:

1. the signed release of the candidate acquired and assembled (``release_evidence.py adquirir`` and ``montar``);
2. the official bin/node of each architecture measured, offline (``node_gate.py medir``);
3. the candidate tree, as DATA: this checkout with the assembled ``v<version>/`` of the unit;
4. the sources captured once each, with the network: the closure (c1) of that candidate (``--repo``, ``--version``,
   ``--medicao``) first; then D46 (``d46_non_regression.py capturar``, complete or refused) and the source proof (c3),
   both on the very cvelistV5 package the c1 read (``--cvelist-tag`` with ``--cvelist-bulk`` or ``--local cvelist-bulk``,
   the copy accepted by its published digest): the CVE 5 records of the D46 come from that package, not from cveawg;
5. with no network, the files of the pull request of the class derived from those captures by the same code
   (``proposta/``): the D46 cut and its evidence, verified again against the capture; the c1 and c3 cuts verified,
   the closure composed twice to the same bytes; the assessment proposed by ``node_gate.py avaliar``;
6. the cvelistV5 package once: the c1, the c3 and the D46 hold the same bytes, published once under ``bulk/``;
7. ``MANIFEST.json``: the SHA-256 of every file, the unit, the version, the trust commit, the cvelistV5 package and
   ``shared`` (where each capture holds the package: the consumer puts ``bulk/cvelist-bulk`` back at those paths).

The output folder is the artifact: ``release/``, ``d46/``, ``c1/``, ``c3/``, ``proposta/``, ``bulk/`` and ``MANIFEST.json``.
Any step that does not pass ends the run with ``RESULT FAIL <step>: ...`` (exit 1) and no MANIFEST: a partial capture
is never published. Nothing here decides: the consumer does, on its own derivation.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile

HERE = Path(__file__).resolve().parent
TRUST_ROOT = HERE.parents[1]
SCHEMA = "coverage-capture-v1"
UNITS = ("nodejs22", "nodejs24")  # the units the D41 and D46 tools know; the class takes the official route only
ARCHES = ("amd64", "arm64")
VERSION = re.compile(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)")
RELEASE_FILES = ("PINS", "SHASUMS256.txt", "SHASUMS256.txt.sig")
STEP_TIMEOUT = 60 * 60
VERDICT_CEILING = 64 * 1024
# The modes that may use the network: only these, and only before the proposal is derived.
NETWORK_MODES = {("release_evidence.py", "adquirir"), ("d46_non_regression.py", "capturar"),
                 ("d41_closure.py", "capturar"), ("d41_source_proof.py", "capturar")}


class CaptureFailed(Exception):
    """A step that did not pass: the run publishes nothing."""

    def __init__(self, step: str, reason: str) -> None:
        super().__init__(f"{step}: {reason}")
        self.step = step


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        for block in iter(lambda: stream.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def clean_env(home: Path) -> dict[str, str]:
    """The environment of every tool: no token, no git or Python override, the PATH of this process."""
    return {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(home), "LC_ALL": "C.UTF-8",
            "PYTHONDONTWRITEBYTECODE": "1"}


def last_line(data: bytes | None) -> str:
    lines = [line for line in (data or b"").decode("utf-8", "replace").splitlines() if line.strip()]
    return lines[-1][:VERDICT_CEILING] if lines else ""


class Run:
    """The tools of this checkout, run with the clean environment; the network is used only by NETWORK_MODES, and never
    after the proposal began (``offline``)."""

    def __init__(self, trusted: Path, home: Path, runner=subprocess.run) -> None:
        self.trusted, self.env, self.runner = trusted, clean_env(home), runner
        self.offline = False
        self.lines: list[dict] = []

    def tool(self, step: str, script: str, mode: str, args: list, *, want: str | None = "RESULT PASS", stdout_to: Path | None = None):
        if self.offline and (script, mode) in NETWORK_MODES:
            raise CaptureFailed(step, f"{script} {mode} uses the network, after the proposal began")
        folder = "pipeline/recipe_generator" if script == "release_evidence.py" else "pipeline/scripts"
        argv = [sys.executable, "-B", str(self.trusted / folder / script), mode] + [str(a) for a in args]
        try:
            proc = self.runner(argv, cwd=str(self.trusted), capture_output=True, timeout=STEP_TIMEOUT, check=False, env=self.env)
        except subprocess.TimeoutExpired:
            raise CaptureFailed(step, "timeout") from None
        except OSError as exc:
            raise CaptureFailed(step, f"not runnable: {type(exc).__name__}") from None
        line = last_line(proc.stdout)
        self.lines.append({"step": step, "tool": script, "mode": mode, "exit": proc.returncode, "line": line[:300]})
        if stdout_to is not None:
            if proc.returncode != 0:
                raise CaptureFailed(step, f"exit {proc.returncode}: {line[:200]!r}")
            stdout_to.write_bytes(proc.stdout)
            return proc
        if proc.returncode != 0 or (want is not None and not line.startswith(want)):
            raise CaptureFailed(step, f"exit {proc.returncode}: {line[:200]!r}")
        return proc


def plain_json(path: Path, step: str):
    if path.is_symlink() or not path.is_file():
        raise CaptureFailed(step, f"{path.name} is not a regular file")
    try:
        return json.loads(path.read_bytes())
    except ValueError:
        raise CaptureFailed(step, f"{path.name} is not JSON") from None


def capture_complete(capture: Path, step: str) -> dict:
    """A capture of the c1 or the c3 holds a body for every record it asked for: one that is missing is never published."""
    doc = plain_json(capture / "coleta.json", step)
    missing = sorted(r.get("label", "?") for r in doc.get("records", []) if r.get("outcome") not in ("ok", "declared"))
    if missing:
        raise CaptureFailed(step, f"not captured: {', '.join(missing[:12])}")
    return doc


def candidate_tree(trusted: Path, produced: Path, unit: str, version: str, target: Path, runner=subprocess.run) -> Path:
    """This checkout at its HEAD, as data (git archive: committed files only), with the assembled v<version>/ of the
    unit: the tree the pull request of the class will hold for these files."""
    target.mkdir(parents=True)
    with tempfile.TemporaryDirectory() as scratch:
        archive = Path(scratch) / "tree.tar"
        done = runner(["git", "-C", str(trusted), "archive", "--format=tar", "-o", str(archive), "HEAD"], capture_output=True,
                      timeout=600, check=False, env={k: v for k, v in os.environ.items() if not k.startswith("GIT_")})
        if done.returncode != 0:
            raise CaptureFailed("candidate", "git archive of the trusted checkout failed")
        with tarfile.open(archive) as tar:
            tar.extractall(target, filter="data")
    release = target / "pipeline" / "release" / unit / f"v{version}"
    release.mkdir(parents=True, exist_ok=True)
    for name in RELEASE_FILES:
        source = produced / f"v{version}" / name
        if source.is_symlink() or not source.is_file():
            raise CaptureFailed("candidate", f"montar left no {name}")
        shutil.copyfile(source, release / name)
    return target


def walk_files(root: Path) -> list[str]:
    """Every regular file under root, relative and sorted; a link or anything else is refused."""
    found = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        for name in dirnames + filenames:
            path = Path(dirpath) / name
            if path.is_symlink():
                raise CaptureFailed("manifest", f"{path.relative_to(root)} is a link")
            if path.is_file():
                found.append(path.relative_to(root).as_posix())
            elif not path.is_dir():
                raise CaptureFailed("manifest", f"{path.relative_to(root)} is not a regular file")
    return sorted(found)


def capture(unit: str, version: str, out: Path, work: Path, trusted: Path = TRUST_ROOT, runner=subprocess.run) -> dict:
    """The whole run (see the module docstring); returns the MANIFEST document, or raises CaptureFailed."""
    if unit not in UNITS or not isinstance(version, str) or not VERSION.fullmatch(version):
        raise CaptureFailed("input", "unit or version out of the contract")
    for path, name in ((out, "out"), (work, "work")):
        if path.exists() or path.is_symlink():
            raise CaptureFailed("input", f"--{name} must be a new folder")
    head = runner(["git", "-C", str(trusted), "rev-parse", "HEAD"], capture_output=True, timeout=60, check=False,
                  env={k: v for k, v in os.environ.items() if not k.startswith("GIT_")})
    trusted_sha = (head.stdout or b"").decode().strip()
    if head.returncode != 0 or not re.fullmatch("[0-9a-f]{40}", trusted_sha):
        raise CaptureFailed("input", "the trusted checkout has no commit")
    out.mkdir(parents=True)
    work.mkdir(parents=True)
    (work / "home").mkdir()
    run = Run(trusted, work / "home", runner)
    trust = ["--unit", unit, "--trust-commit", trusted_sha, "--trust-git-dir", str(trusted / ".git")]

    # 1. the signed release, acquired and assembled by this run
    release, produced = out / "release", work / "produced"
    run.tool("adquirir", "release_evidence.py", "adquirir", [release, "--version", version] + trust)
    run.tool("montar", "release_evidence.py", "montar", [release, produced] + trust)
    tarballs = {arch: release / "files" / f"tarball-{arch}" for arch in ARCHES}
    for arch, path in tarballs.items():
        if path.is_symlink() or not path.is_file():
            raise CaptureFailed("adquirir", f"no tarball of {arch}")

    # 2. the measurement of the official bin/node (offline: the tool runs its own container without network)
    measure = work / "measure"
    run.tool("medir", "node_gate.py", "medir", ["--unit", unit, "--pins", produced / f"v{version}" / "PINS", "--out", measure]
             + [part for arch in ARCHES for part in ("--tarball", f"{arch}={tarballs[arch]}")], want="RESULT PASS measured")
    medicao = measure / "medicao.json"

    # 3. the candidate tree, as data
    repo = candidate_tree(trusted, produced, unit, version, work / "candidate", runner)
    candidate = ["--repo", repo, "--version", version, "--medicao", medicao]

    # 4. the sources, captured once each: the closure first, whose cvelistV5 package the D46 and the c3 then take
    d46, c1, c3 = out / "d46", out / "c1", out / "c3"
    run.tool("c1", "d41_closure.py", "capturar", [c1, "--units", unit, *candidate])
    c1_doc = capture_complete(c1, "c1")
    labels = {r.get("label"): r for r in c1_doc.get("records", [])}
    try:
        release_doc = json.loads((c1 / labels["cvelist-release"]["file"]).read_bytes())
        ref_doc = json.loads((c1 / labels["cvelist-tag"]["file"]).read_bytes())
        package = {"tag": release_doc["tag_name"], "sha256": labels["cvelist-bulk"]["sha256"], "commit": ref_doc["object"]["sha"]}
        bulk = c1 / labels["cvelist-bulk"]["file"]
    except (KeyError, TypeError, ValueError, OSError):
        raise CaptureFailed("c1", "the cvelistV5 package of the closure cannot be read") from None
    run.tool("d46", "d46_non_regression.py", "capturar", [repo, d46, "--unit", unit, "--version", version,
                                                         "--cvelist-tag", package["tag"], "--cvelist-bulk", bulk])
    if plain_json(d46 / "coleta.json", "d46").get("complete") is not True:  # the D46 states its completeness (#359)
        raise CaptureFailed("d46", "the capture does not declare itself complete")
    run.tool("c3", "d41_source_proof.py", "capturar", [c3, "--units", unit, "--cvelist-tag", package["tag"],
                                                         "--local", f"cvelist-bulk={bulk}", *candidate])
    c3_doc = capture_complete(c3, "c3")
    c3_bulk = next((r for r in c3_doc.get("records", []) if r.get("label") == "cvelist-bulk"), {})
    if c3_bulk.get("sha256") != package["sha256"] or (c3_bulk.get("meta") or {}).get("tag") != package["tag"]:
        raise CaptureFailed("c3", "the source proof is not on the package of the closure")

    # 5. the proposal: no network from here on
    run.offline = True
    coverage = Path("pipeline") / "release" / unit / "coverage"
    proposal = out / "proposta"
    d46_sources, evidence = proposal / coverage / "d46-sources", proposal / coverage / "non-regression.json"
    d46_sources.parent.mkdir(parents=True)
    run.tool("d46-recortar", "d46_non_regression.py", "recortar", [d46, repo, d46_sources, "--unit", unit])
    run.tool("d46-recalcular", "d46_non_regression.py", "recalcular", [d46_sources, repo, "--unit", unit], stdout_to=evidence)
    verdict = run.tool("d46-verificar", "d46_non_regression.py", "verificar",
                       [d46_sources, repo, evidence, "--unit", unit, "--originais", d46, "--json"], want=None)
    try:
        d46_verdict = json.loads(last_line(verdict.stdout))
    except ValueError:
        raise CaptureFailed("d46-verificar", "the verdict is not one JSON line") from None
    if d46_verdict.get("result") != "PASS" or d46_verdict.get("code") != "reproduced":
        raise CaptureFailed("d46-verificar", f"the cut is not reproduced: {d46_verdict.get('code')}")
    sources = {}
    for step, script, captured in (("c1", "d41_closure.py", c1), ("c3", "d41_source_proof.py", c3)):
        sources[step] = work / f"sources-{step}"
        run.tool(f"{step}-recortar", script, "recortar", [captured, sources[step], *candidate])
        run.tool(f"{step}-verificar", script, "verificar", [sources[step], captured, *candidate], want="RESULT PASS reproduced")
    composed = []
    for _ in range(2):
        proc = run.tool("decidir", "d41_closure.py", "decidir", [sources["c1"], "--prova-fonte", sources["c3"], "--json", *candidate],
                        want=None)
        if proc.returncode != 0 or not proc.stdout or proc.stdout.startswith(b"RESULT FAIL"):
            raise CaptureFailed("decidir", last_line(proc.stdout)[:200] or f"exit {proc.returncode}")
        composed.append(proc.stdout)
    if composed[0] != composed[1]:
        raise CaptureFailed("decidir", "two runs gave different bytes")
    closure_file = work / "composed.json"
    closure_file.write_bytes(composed[0])
    gate = work / "gate"
    preview = run.tool("avaliar", "node_gate.py", "avaliar",
                       ["--unit", unit, "--medicao", medicao, "--fechamento", closure_file, "--produzido", produced]
                       + [part for arch in ARCHES for part in ("--tarball", f"{arch}={tarballs[arch]}")] + ["--out", gate],
                       want="RESULT PROPOSED")
    assessment = gate / "assessment.proposto.json"
    if assessment.is_symlink() or not assessment.is_file():
        raise CaptureFailed("avaliar", "no assessment was proposed")
    shutil.copyfile(assessment, proposal / coverage / "assessment.json")
    closures = sorted((gate / "d41-closure").glob("*.json"))
    if not closures:
        raise CaptureFailed("avaliar", "no closure was proposed")
    (proposal / coverage / "d41-closure").mkdir()
    for path in closures:
        if path.is_symlink() or not path.is_file() or path.stem != file_sha256(path):
            raise CaptureFailed("avaliar", f"{path.name} is not named by its SHA-256")
        shutil.copyfile(path, proposal / coverage / "d41-closure" / path.name)
    versioned = proposal / "pipeline" / "release" / unit / f"v{version}"
    versioned.mkdir(parents=True)
    for name in RELEASE_FILES:
        shutil.copyfile(produced / f"v{version}" / name, versioned / name)

    # 6. the package once: the c1, the c3 and the D46 hold the same bytes (the c1's); they are published once, under
    # bulk/, and the MANIFEST names where each capture holds them (``shared``), so a run uploads them once
    (out / "bulk").mkdir()
    shared_bulk = out / "bulk" / "cvelist-bulk"
    os.replace(c1 / "files" / "cvelist-bulk", shared_bulk)
    if file_sha256(shared_bulk) != package["sha256"]:
        raise CaptureFailed("manifest", "the package of the closure changed during the run")
    shared = {}
    for captured in (c1, c3, d46):
        rel = f"{captured.name}/files/cvelist-bulk"
        copy = out / rel
        if captured is not c1:
            if copy.is_symlink() or not copy.is_file() or file_sha256(copy) != package["sha256"]:
                raise CaptureFailed("manifest", f"{rel} is not the package of the closure")
            copy.unlink()
        shared[rel] = "bulk/cvelist-bulk"

    # 7. the manifest, last: every file, by its SHA-256
    files = {rel: file_sha256(out / rel) for rel in walk_files(out)}
    document = {"schema": SCHEMA, "unit": unit, "version": version, "trusted_sha": trusted_sha, "cvelist": package, "files": files,
                "shared": shared}
    (out / "MANIFEST.json").write_text(json.dumps(document, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    return {**document, "gate_preview": last_line(preview.stdout)[:300]}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="coverage_capture", description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="mode", required=True)
    p = sub.add_parser("capturar")
    p.add_argument("--unit", required=True)
    p.add_argument("--version", required=True)
    p.add_argument("--out", type=Path, required=True, help="the folder of the artifact: new, and nothing else goes in it")
    p.add_argument("--work", type=Path, required=True, help="a new folder for what is not published")
    args = parser.parse_args(argv)
    try:
        document = capture(args.unit, args.version, args.out, args.work)
    except CaptureFailed as exc:
        print(f"RESULT FAIL {exc}")
        return 1
    except Exception as exc:  # noqa: BLE001 - one RESULT line, never a partial artifact
        print(f"RESULT FAIL internal: {type(exc).__name__}: {exc}")
        return 1
    print(f"RESULT PASS captured {len(document['files'])} files, cvelistV5 {document['cvelist']['tag']}, "
          f"trust commit {document['trusted_sha']} | {document['gate_preview']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
