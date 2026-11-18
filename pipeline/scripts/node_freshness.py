#!/usr/bin/env python3
"""Node release freshness, complementary to vulnerability matching.

The CLI always captures upstream itself. A signed latest-v22.x manifest independently
anchors the newest version in the release index; a truncated index cannot claim CURRENT.
CURRENT means current at capture, never proof of absence of vulnerabilities.
Derived from Claude OP 4 lab_freshness.py at eb9b90d13e597d00adb2716bf9047c7c6e235b89.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import urllib.parse
import urllib.request

VERSION = re.compile(r"v?(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(-[0-9A-Za-z.-]+)?")
NOTE = "additional freshness control; not an advisory feed and not proof of security"
BASE = "https://nodejs.org/dist/"


def parse(text):
    if not isinstance(text, str):
        return None
    match = VERSION.fullmatch(text)
    return (tuple(map(int, match.groups()[:3])), bool(match.group(4))) if match else None


def evaluate(index_path, captured_at, version, latest_version=None, now=None, max_age_hours=24.0):
    """Pure evaluation; latest_version must come from the authenticated live capture."""
    result = {"version": version, "captured_at": captured_at, "note": NOTE}

    def unknown(reason):
        return {**result, "result": "INDETERMINATE", "reason": reason}

    wanted, latest = parse(version), parse(latest_version)
    if wanted is None or wanted[1] or wanted[0][0] != 22:
        return unknown("expected a stable Node 22 version")
    if latest is None or latest[1] or latest[0][0] != 22:
        return unknown("missing authenticated latest Node 22 version")
    clock = now or datetime.now(timezone.utc)
    try:
        captured = datetime.strptime(captured_at, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        age = (clock - captured).total_seconds() / 3600
        if not 0 <= age <= max_age_hours or not 0 < max_age_hours <= 24:
            return unknown("capture time is future, stale, or age policy invalid")
        result["index_age_hours"] = round(age, 3)
        entries = json.loads(Path(index_path).read_text(encoding="utf-8"))
    except (ValueError, TypeError, OSError):
        return unknown("unreadable index or invalid capture time")
    if not isinstance(entries, list) or not entries:
        return unknown("index is not a nonempty list")
    releases, seen, prereleases = {}, set(), 0
    for entry in entries:
        if not isinstance(entry, dict):
            return unknown("invalid release entry")
        parsed = parse(entry.get("version"))
        if parsed is None or type(entry.get("security")) is not bool:
            return unknown("entry lacks a valid version or boolean security field")
        key = entry["version"].removeprefix("v")
        if key in seen:
            return unknown("duplicate release version")
        seen.add(key)
        try:
            date = datetime.strptime(entry["date"], "%Y-%m-%d").date()
            if entry["date"] != date.isoformat() or date > captured.date():
                return unknown("release date is future or malformed")
        except (KeyError, ValueError, TypeError):
            return unknown("release date is absent or malformed")
        if parsed[1]:
            prereleases += 1
        else:
            releases[parsed[0]] = entry
    if wanted[0] not in releases:
        return unknown("index does not list the executed version")
    major = [item for item in releases if item[0] == 22]
    if not major or max(major) != latest[0]:
        return unknown("release index disagrees with signed latest-v22.x manifest")
    result["latest_of_major"] = ".".join(map(str, latest[0]))
    result["prereleases_ignored"] = prereleases
    newer = sorted(item for item in major if item > wanted[0])
    result["newer_releases"] = [{"version": ".".join(map(str, item)),
                                 "date": releases[item]["date"],
                                 "security": releases[item]["security"]} for item in newer]
    if not newer:
        return {**result, "result": "CURRENT"}
    return {**result, "result": "NEWER_SECURITY_RELEASE" if any(releases[item]["security"] for item in newer)
            else "NEWER_RELEASE"}


def _fetch(url, limit):
    request = urllib.request.Request(url, headers={"User-Agent": "Factory-Node22-freshness/1"})
    with urllib.request.urlopen(request, timeout=30) as response:
        final = urllib.parse.urlsplit(response.geturl())
        if final.scheme != "https" or final.hostname != "nodejs.org" or response.status != 200:
            raise ValueError("unexpected upstream origin or status")
        content = response.read(limit + 1)
        if not content or len(content) > limit:
            raise ValueError("empty or oversized upstream response")
        return content


def _manifest_version(manifest):
    versions, names = set(), set()
    for line in manifest.decode("utf-8").splitlines():
        fields = line.split()
        if len(fields) != 2 or not re.fullmatch(r"[a-f0-9]{64}", fields[0]):
            raise ValueError("invalid signed checksum entry")
        name = fields[1]
        if name in names:
            raise ValueError("duplicate signed checksum filename")
        names.add(name)
        match = re.fullmatch(r"node-v(22\.\d+\.\d+)(?:-|\.)([A-Za-z0-9_.-]+)", name)
        if not match and re.fullmatch(r"win-(arm64|x64|x86)/(node\.(exe|lib)|node_pdb\.(7z|zip))", name):
            continue
        if not match:
            raise ValueError("unexpected filename in latest-v22.x manifest")
        versions.add(match.group(1))
    if len(versions) != 1:
        raise ValueError("latest manifest has no single Node 22 version")
    version, = versions
    for arch in ("x64", "arm64"):
        if f"node-v{version}-linux-{arch}.tar.xz" not in names:
            raise ValueError("latest manifest lacks supported Linux tarball")
    return version


def capture(out_dir, release_root):
    """Capture live inputs, signature verification, hashes and timestamp in one operation.

    out_dir must be empty. Failures retain collected bytes and a fail-closed receipt.
    The trusted keyset comes only from release_root/keys/PINNED.
    """
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    if any(out.iterdir()):
        raise ValueError("freshness capture requires an empty output directory")
    root = Path(release_root).resolve()
    receipt = {"result": "INDETERMINATE", "note": NOTE, "directory": str(out.resolve()),
               "started_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
               "files": {}, "sources": {}}
    try:
        targets = (("index.json", "index.json", 16 * 1024 * 1024),
                   ("latest/SHASUMS256.txt", "latest-v22.x/SHASUMS256.txt", 2 * 1024 * 1024),
                   ("latest/SHASUMS256.txt.sig", "latest-v22.x/SHASUMS256.txt.sig", 65536))
        for filename, relative, limit in targets:
            content = _fetch(BASE + relative, limit)
            target = out / filename
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(content)
            receipt["files"][filename] = {"sha256": hashlib.sha256(content).hexdigest(), "bytes": len(content)}
            receipt["sources"][filename] = BASE + relative
        command = ["bash", str(root / "verify-release.sh"), str((out / "latest").resolve()),
                   str(root / "keys"), "--latest"]
        verification = subprocess.run(command, capture_output=True, text=True, timeout=60)
        (out / "latest-verification.stdout").write_text(verification.stdout)
        (out / "latest-verification.stderr").write_text(verification.stderr)
        receipt["verification_exit"] = verification.returncode
        if verification.returncode:
            raise ValueError("latest manifest signature rejected")
        signers = re.findall(r"^verified-signer ([A-F0-9]{40})$", verification.stdout, re.MULTILINE)
        if len(signers) != 1 or "RESULT PASS" not in verification.stdout.splitlines():
            raise ValueError("latest verification did not establish one pinned signer")
        manifest = (out / "latest/SHASUMS256.txt").read_bytes()
        version = _manifest_version(manifest)
        sums = {line.split()[1]: line.split()[0] for line in manifest.decode().splitlines()}
        lines = [f"version {version}", f"signer {signers[0]}"]
        lines.extend(f"tarball node-v{version}-linux-{arch}.tar.xz {sums[f'node-v{version}-linux-{arch}.tar.xz']}"
                     for arch in ("x64", "arm64"))
        (out / "latest/PINS").write_text("\n".join(lines) + "\n")
        receipt.update({"result": "CAPTURED", "latest_version": version,
                        "verified_signer": signers[0], "index_path": str((out / "index.json").resolve())})
    except (OSError, ValueError, TimeoutError, subprocess.SubprocessError) as error:
        receipt["reason"] = f"{type(error).__name__}: {error}"
    receipt["captured_at"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    for filename in ("latest-verification.stdout", "latest-verification.stderr", "latest/PINS"):
        target = out / filename
        if target.exists():
            content = target.read_bytes()
            receipt["files"][filename] = {"sha256": hashlib.sha256(content).hexdigest(), "bytes": len(content)}
    (out / "capture.json").write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n")
    return receipt


def evaluate_capture(receipt, version, now=None):
    """Evaluate a capture made in this process, checking retained bytes again."""
    if receipt.get("result") != "CAPTURED":
        return {**receipt, "result": "INDETERMINATE"}
    try:
        root = Path(receipt["directory"])
        for filename, metadata in receipt["files"].items():
            content = (root / filename).read_bytes()
            if hashlib.sha256(content).hexdigest() != metadata["sha256"] or len(content) != metadata["bytes"]:
                raise ValueError("captured upstream input changed after verification")
        result = evaluate(root / "index.json", receipt["captured_at"], version, receipt["latest_version"], now=now)
        return {**result, "verified_signer": receipt["verified_signer"], "upstream_files": receipt["files"],
                "sources": receipt["sources"]}
    except (KeyError, ValueError, OSError) as error:
        return {"result": "INDETERMINATE", "reason": str(error), "note": NOTE}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", required=True)
    parser.add_argument("--release-root", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args(argv)
    try:
        receipt = capture(args.output, args.release_root)
        result = evaluate_capture(receipt, args.version)
    except (OSError, ValueError) as error:
        result = {"result": "INDETERMINATE", "reason": str(error), "note": NOTE}
    print(json.dumps(result, indent=2, sort_keys=True))
    if Path(args.output).is_dir():
        (Path(args.output) / "decision.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    return {"CURRENT": 0, "INDETERMINATE": 3}.get(result["result"], 1)


if __name__ == "__main__":
    sys.exit(main())
