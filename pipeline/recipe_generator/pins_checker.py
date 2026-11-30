"""Deterministic verification of Melange recipes against release PINS files.

Reproduces the exact rules and failure codes of pipeline/release/nodejs24/check-recipe-pins.sh
purely in Python (text-only, no network, no archive extraction), and also provides a helper
to run the official bash verifier when testing against filesystem paths.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import re
import shutil
import subprocess

_SEMVER_RE = re.compile(r"\A(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\Z")
_FPR_RE = re.compile(r"\A[0-9A-F]{40}\Z")
_SHA256_RE = re.compile(r"\A[0-9a-f]{64}\Z")


@dataclass(frozen=True)
class PinsCheckResult:
    passed: bool
    code: str
    reason: str
    output: str


def _fail(code: str, reason: str, lines: list[str] | None = None) -> PinsCheckResult:
    prefix = "\n".join(lines) + "\n" if lines else ""
    msg = f"RESULT FAIL {code}: {reason}"
    return PinsCheckResult(passed=False, code=code, reason=reason, output=prefix + msg)


def verify_recipe_pins(recipe_text: str, pins_text: str) -> PinsCheckResult:
    """Verify that a rendered Node.js Melange recipe matches a PINS specification."""
    seen: set[str] = set()
    version = ""
    signer = ""
    tarballs: dict[str, str] = {}
    binaries: dict[str, str] = {}

    for raw_line in pins_text.splitlines():
        stripped = raw_line.strip()
        if not stripped or raw_line.startswith("#"):
            continue
        fields = raw_line.split()
        kind = fields[0]
        if kind == "version" and len(fields) == 2:
            if "version" in seen:
                return _fail("pins", "a line out of form or a pin given twice")
            seen.add("version")
            version = fields[1]
        elif kind == "signer" and len(fields) == 2:
            if "signer" in seen:
                return _fail("pins", "a line out of form or a pin given twice")
            seen.add("signer")
            signer = fields[1]
        elif kind == "tarball" and len(fields) == 3:
            key = f"tarball {fields[1]}"
            if key in seen:
                return _fail("pins", "a line out of form or a pin given twice")
            seen.add(key)
            tarballs[fields[1]] = fields[2]
        elif kind == "binary" and len(fields) == 3:
            key = f"binary {fields[1]}"
            if key in seen:
                return _fail("pins", "a line out of form or a pin given twice")
            seen.add(key)
            binaries[fields[1]] = fields[2]
        else:
            return _fail("pins", "a line out of form or a pin given twice")

    if not _SEMVER_RE.fullmatch(version):
        return _fail("pins", f"version {version or 'absent'} is not a Node.js release")
    if not _FPR_RE.fullmatch(signer):
        return _fail("pins", f"signer {signer or 'absent'} is not a primary fingerprint")
    for h in list(tarballs.values()) + list(binaries.values()):
        if not _SHA256_RE.fullmatch(h):
            return _fail("pins", f"{h} is not a SHA-256")
    if len(tarballs) != 2:
        return _fail("pins", "expected two tarballs")
    if len(binaries) != 2:
        return _fail("pins", "expected two binaries")

    recipe_lines = recipe_text.splitlines()
    in_recipe = ""
    for line in recipe_lines:
        parts = line.split()
        if parts and parts[0] == "version:":
            in_recipe = parts[1].replace('"', "") if len(parts) > 1 else ""
            break
    if in_recipe != version:
        return _fail("version", f"recipe {in_recipe or 'nothing'}, PINS {version}")

    if f"  url: https://nodejs.org/dist/v{version}/" not in recipe_lines:
        return _fail("url", f"the url of the recipe is not the v{version} directory")

    fetch_count = sum(
        1 for line in recipe_lines if line.split()[:2] == ["uses:", "fetch"]
    )
    if fetch_count != 2:
        return _fail("fetch", "expected one fetch per architecture and no other")

    out_lines: list[str] = []
    for arch, platform in (("x86_64", "x64"), ("aarch64", "arm64")):
        tar_name = f"node-v{version}-linux-{platform}.tar.xz"
        expected_tar = tarballs.get(tar_name, "")
        if not expected_tar:
            return _fail("pins", f"PINS has no {tar_name}", out_lines)

        marker = f"${{{{build.arch}}}} == '{arch}'"
        inside = False
        blocks = 0
        uses = ""
        uri = ""
        sha = ""
        for line in recipe_lines:
            if marker in line:
                inside = True
                blocks += 1
                continue
            if inside and line.startswith("  - "):
                inside = False
            if inside:
                tokens = line.split()
                if not tokens:
                    continue
                if tokens[0] == "uses:" and len(tokens) > 1:
                    uses = tokens[1]
                elif tokens[0] == "uri:" and len(tokens) > 1:
                    uri = tokens[1]
                elif tokens[0] == "expected-sha256:" and len(tokens) > 1:
                    sha = tokens[1]

        if blocks != 1:
            return _fail(
                "fetch",
                f"{arch}: {blocks} blocks for this architecture, expected one",
                out_lines,
            )
        if uses != "fetch":
            return _fail("fetch", f"{arch}: the block is not a fetch", out_lines)
        expected_uri = (
            "https://nodejs.org/dist/v${{package.version}}/"
            f"node-v${{{{package.version}}}}-linux-{platform}.tar.xz"
        )
        if uri != expected_uri:
            return _fail(
                "uri",
                f"{arch}: {uri or 'nothing'} is not the official tarball",
                out_lines,
            )
        if sha != expected_tar:
            return _fail(
                "tarball",
                f"{arch}: recipe {sha or 'nothing'}, PINS {expected_tar}",
                out_lines,
            )

        binary_sha = binaries.get(arch, "")
        if not binary_sha:
            return _fail("pins", f"PINS has no {arch} binary", out_lines)
        case_count = sum(1 for line in recipe_lines if line.startswith(f"        {arch})"))
        if case_count != 1:
            return _fail("binary", f"{arch}: expected one case line", out_lines)
        if f"        {arch}) expected={binary_sha} ;;" not in recipe_lines:
            return _fail(
                "binary",
                f"{arch}: the recipe does not pin bin/node {binary_sha}",
                out_lines,
            )
        out_lines.append(f"{arch}: tarball {expected_tar}, bin/node {binary_sha}")

    out_lines.append(f"version {version}")
    out_lines.append("RESULT PASS")
    return PinsCheckResult(
        passed=True,
        code="PASS",
        reason="recipe matches PINS",
        output="\n".join(out_lines),
    )


def format_pins_text(
    *,
    version: str,
    signer: str,
    x64_tarball_sha256: str,
    arm64_tarball_sha256: str,
    x86_64_binary_sha256: str,
    aarch64_binary_sha256: str,
    unit: str = "nodejs24",
) -> str:
    """Format canonical PINS file content for a Node.js release.

    The comment states only what the data lines prove: no release date and no "security release" label,
    which no input of the generator carries (they were a fixed text, false for any other release)."""
    return (
        f"# Node.js v{version}: the official Linux binaries of the alternative route of {unit}.\n"
        f"# Source: https://nodejs.org/dist/v{version}/\n"
        "#\n"
        '# "signer" is the primary fingerprint that must have signed SHASUMS256.txt.\n'
        '# "tarball" lines must equal the signed manifest. "binary" lines are the SHA-256 of bin/node\n'
        "# inside each verified tarball; ../derive-binary-hash.sh recomputes them.\n"
        f"version {version}\n"
        f"signer {signer}\n"
        f"tarball node-v{version}-linux-x64.tar.xz {x64_tarball_sha256}\n"
        f"tarball node-v{version}-linux-arm64.tar.xz {arm64_tarball_sha256}\n"
        f"binary x86_64 {x86_64_binary_sha256}\n"
        f"binary aarch64 {aarch64_binary_sha256}\n"
    )


def run_bash_pins_checker(
    script_path: Path, recipe_path: Path, release_dir: Path
) -> tuple[int, str]:
    bash = shutil.which("bash")
    if not bash:
        raise RuntimeError("bash executable not found")
    proc = subprocess.run(
        [bash, str(script_path), str(recipe_path), str(release_dir)],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    return proc.returncode, proc.stdout
