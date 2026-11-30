"""Trust loading from a git commit, candidate-tree comparison and evidence resolution for Node.js units.

Trust and evidence travel on separate paths:

- ``load_trust_policy`` reads origins policy, ``keys/PINNED``, the key files, the signature verifier, the
  approved templates and the approved D41/D46 evidence from ``trust_commit`` in the git object store
  (``git --no-replace-objects cat-file``), and checks them against the registry of that same commit. The
  candidate's working tree is never read for trust.
- ``resolve_node_release_from_evidence`` reads only release evidence from the candidate tree: PINS,
  SHASUMS256.txt, its detached signature and the SHA-256 of the coverage files.
- ``compare_candidate_tree`` lists every trust path whose bytes in the candidate tree differ from the
  trust commit: a key or verifier change is a refusal, a template, policy or generator change needs its own
  review (HOLD); neither is a mechanical version update.

Which commit is protected is the caller's binding: #218 passes the base commit of the protected branch.
"""
from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
from typing import Any

from .models import (
    AcquisitionRecord,
    ApprovedTemplate,
    ArchitectureArtifact,
    AuthorizedDependencies,
    CanonicalReleaseDefinition,
    CoverageMetadata,
    GateEnforcementPolicy,
    OriginIdentity,
    PinnedKeyAnchor,
    RecipeGenerationError,
    SignatureEvidence,
    TrustedBlob,
    TrustPolicy,
    sha256_hex,
)

ORIGINS_REPO_PATH = "pipeline/recipe_generator/origins.json"
PACKAGE_REPO_DIR = "pipeline/recipe_generator"

_COMMIT_RE = re.compile(r"\A[0-9a-f]{40}\Z")
_FINGERPRINT_RE = re.compile(r"\A[0-9A-F]{40}\Z")
_SHA256_RE = re.compile(r"\A[0-9a-f]{64}\Z")
_SEMVER_DIR_RE = re.compile(r"\Av(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\Z")
_REPO_PATH_RE = re.compile(r"\A[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)*\Z")
_GIT_TIMEOUT_SECONDS = 60


def _trust_error(code: str, message: str, *, hold: bool = False) -> RecipeGenerationError:
    return RecipeGenerationError(code, message, status="HOLD" if hold else "REFUSED")


def _git_env() -> dict[str, str]:
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    env.update({
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_NO_REPLACE_OBJECTS": "1",
        "LC_ALL": "C",
    })
    return env


def _git(git_dir: Path, *args: str) -> subprocess.CompletedProcess[bytes]:
    git = shutil.which("git")
    if git is None:
        raise _trust_error("TRUST_ROOT_UNAVAILABLE", "git is not on PATH; the trust commit cannot be read", hold=True)
    try:
        return subprocess.run(
            [git, "--no-replace-objects", "-C", str(git_dir), *args],
            env=_git_env(),
            capture_output=True,
            timeout=_GIT_TIMEOUT_SECONDS,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise _trust_error("TRUST_ROOT_UNAVAILABLE", f"git could not read the trust commit: {exc}", hold=True) from exc


def _check_repo_path(path: Any, context: str) -> str:
    if not isinstance(path, str) or not _REPO_PATH_RE.fullmatch(path) or ".." in path.split("/"):
        raise _trust_error("TRUST_ROOT_INCONSISTENT", f"{context}: '{path}' is not a plain repository path")
    return path


_REGULAR_MODES = (b"100644", b"100755")


def _tree_entry(git_dir: Path, commit: str, path: str) -> tuple[bytes, bytes] | None:
    """(mode, type) of ``path`` in the tree of ``commit``; None when the path is absent."""
    proc = _git(git_dir, "ls-tree", "-z", commit, "--", path)
    if proc.returncode != 0:
        raise _trust_error("TRUST_ROOT_UNAVAILABLE", f"git could not list '{path}' at {commit}", hold=True)
    for record in proc.stdout.split(b"\0"):
        meta, _, name = record.partition(b"\t")
        if name.decode("utf-8", "replace") == path:
            fields = meta.split()
            return fields[0], fields[1]
    return None


def _read_blob(git_dir: Path, commit: str, path: str, *, optional: bool = False) -> TrustedBlob | None:
    _check_repo_path(path, "trust path")
    entry = _tree_entry(git_dir, commit, path)
    if entry is None:
        if optional:
            return None
        raise _trust_error(
            "TRUST_ROOT_INCOMPLETE",
            f"trust commit {commit} has no '{path}'",
            hold=True,
        )
    mode, kind = entry
    if kind != b"blob" or mode not in _REGULAR_MODES:
        # A symbolic link (120000) is a blob whose bytes are the link text; a submodule is a commit.
        raise _trust_error(
            "TRUST_ROOT_INCONSISTENT",
            f"'{path}' at the trust commit is not a regular file (mode {mode.decode()}, {kind.decode()})",
        )
    proc = _git(git_dir, "cat-file", "blob", f"{commit}:{path}")
    if proc.returncode != 0:
        raise _trust_error("TRUST_ROOT_UNAVAILABLE", f"git could not read '{path}' at {commit}", hold=True)
    return TrustedBlob(path=path, sha256=sha256_hex(proc.stdout), content=proc.stdout)


def _expect_sha(blob: TrustedBlob, expected: Any, what: str, code: str) -> None:
    if not isinstance(expected, str) or not _SHA256_RE.fullmatch(expected):
        raise _trust_error("TRUST_ROOT_INCONSISTENT", f"registry SHA-256 of {what} is malformed")
    if blob.sha256 != expected:
        raise _trust_error(
            code,
            f"{what} '{blob.path}' at the trust commit is {blob.sha256}, the registry approves {expected}",
        )


def parse_pinned_file(content: bytes) -> list[tuple[str, str, str]]:
    """Parse keys/PINNED with the rules of verify-release.sh: fingerprint, file SHA-256, file name."""
    try:
        text = content.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise _trust_error("INVALID_KEY_ANCHOR", "keys/PINNED is not UTF-8") from exc
    entries: list[tuple[str, str, str]] = []
    seen: set[str] = set()
    for raw_line in text.splitlines():
        fields = raw_line.split()
        if not fields or fields[0].startswith("#"):
            continue
        if len(fields) != 3:
            raise _trust_error("INVALID_KEY_ANCHOR", f"malformed line in keys/PINNED: '{raw_line}'")
        fpr, sha, filename = fields
        if not _FINGERPRINT_RE.fullmatch(fpr) or not _SHA256_RE.fullmatch(sha) or filename != f"{fpr}.asc":
            raise _trust_error("INVALID_KEY_ANCHOR", f"malformed key pin in keys/PINNED: '{raw_line}'")
        if fpr in seen:
            raise _trust_error("INVALID_KEY_ANCHOR", f"duplicate key pin {fpr} in keys/PINNED")
        seen.add(fpr)
        entries.append((fpr, sha, filename))
    if not entries:
        raise _trust_error("INVALID_KEY_ANCHOR", "keys/PINNED lists no key")
    return entries


def _unit_policy(origins: dict[str, Any], family: str, unit: str) -> tuple[dict[str, Any], dict[str, Any]]:
    try:
        family_policy = origins["families"][family]
    except (KeyError, TypeError) as exc:
        raise _trust_error("UNKNOWN_FAMILY", f"family '{family}' is not in the trusted origins policy") from exc
    units = family_policy.get("units", {}) if isinstance(family_policy, dict) else {}
    if unit not in units:
        raise _trust_error("UNKNOWN_UNIT", f"unit '{unit}' is not registered under family '{family}'")
    return family_policy, units[unit]


def load_trust_policy(
    *,
    git_dir: Path,
    trust_commit: str,
    family: str = "nodejs",
    unit: str = "nodejs24",
) -> TrustPolicy:
    """Load and check the trust of ``unit`` from ``trust_commit`` (a full commit SHA) of ``git_dir``."""
    if not isinstance(trust_commit, str) or not _COMMIT_RE.fullmatch(trust_commit):
        raise _trust_error(
            "TRUST_ROOT_REQUIRED",
            "a trust commit (40 lowercase hex) is required; a branch name or a candidate tree is not accepted",
            hold=True,
        )
    kind = _git(git_dir, "cat-file", "-t", trust_commit)
    if kind.returncode != 0 or kind.stdout.strip() != b"commit":
        raise _trust_error(
            "TRUST_ROOT_UNAVAILABLE",
            f"trust commit {trust_commit} is not a commit in the object store",
            hold=True,
        )

    origins_blob = _read_blob(git_dir, trust_commit, ORIGINS_REPO_PATH)
    assert origins_blob is not None
    try:
        origins = json.loads(origins_blob.content.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise _trust_error("TRUST_ROOT_INCONSISTENT", f"trusted origins policy is not JSON: {exc}") from exc
    if not isinstance(origins, dict):
        raise _trust_error("TRUST_ROOT_INCONSISTENT", "trusted origins policy must be a JSON object")
    _, unit_policy = _unit_policy(origins, family, unit)

    try:
        anchors = unit_policy["trust_anchors"]
        verifier_entry = unit_policy["signature_verifier"]
        templates_entry = unit_policy["approved_templates"]
        evidence_entry = unit_policy["approved_evidence"]
        keys_dir = _check_repo_path(anchors["keys_dir"], "trust_anchors.keys_dir")
        registry_fprs = anchors["fingerprints"]
    except (KeyError, TypeError) as exc:
        raise _trust_error(
            "TRUST_ROOT_INCOMPLETE",
            f"the trust commit has no complete registry for unit '{unit}' ({exc})",
            hold=True,
        ) from exc

    # Keys: PINNED approved by hash, exactly the registered fingerprints, each file approved by PINNED.
    pinned_blob = _read_blob(git_dir, trust_commit, f"{keys_dir}/PINNED")
    assert pinned_blob is not None
    _expect_sha(pinned_blob, anchors.get("pinned_file_sha256"), "keys/PINNED", "TRUST_ANCHOR_NOT_APPROVED")
    entries = parse_pinned_file(pinned_blob.content)
    if (
        not isinstance(registry_fprs, list)
        or not registry_fprs
        or any(not isinstance(f, str) or not _FINGERPRINT_RE.fullmatch(f) for f in registry_fprs)
        or len(set(registry_fprs)) != len(registry_fprs)
    ):
        raise _trust_error("TRUST_ROOT_INCONSISTENT", "registry fingerprints are malformed or duplicated")
    pinned_fprs = sorted(fpr for fpr, _, _ in entries)
    if pinned_fprs != sorted(registry_fprs):
        raise _trust_error(
            "TRUST_ANCHOR_NOT_APPROVED",
            f"keys/PINNED lists {pinned_fprs}, the registry approves {sorted(registry_fprs)}",
        )
    keys: list[PinnedKeyAnchor] = []
    for fpr, sha, filename in entries:
        key_blob = _read_blob(git_dir, trust_commit, f"{keys_dir}/{filename}")
        assert key_blob is not None
        _expect_sha(key_blob, sha, f"key {fpr}", "TRUST_ANCHOR_NOT_APPROVED")
        keys.append(PinnedKeyAnchor(fingerprint=fpr, file_sha256=sha, filename=filename,
                                    armored_public_key=key_blob.content))

    verifier_blob = _read_blob(git_dir, trust_commit, _check_repo_path(verifier_entry.get("path"), "verifier path"))
    assert verifier_blob is not None
    _expect_sha(verifier_blob, verifier_entry.get("sha256"), "signature verifier", "TRUST_ANCHOR_NOT_APPROVED")

    template_blobs: dict[str, TrustedBlob] = {}
    for role in ("melange", "apko_run", "apko_dev"):
        entry = templates_entry.get(role)
        if not isinstance(entry, dict):
            raise _trust_error("TRUST_ROOT_INCOMPLETE", f"no approved {role} template for '{unit}'", hold=True)
        blob = _read_blob(git_dir, trust_commit, _check_repo_path(entry.get("path"), f"{role} template path"))
        assert blob is not None
        _expect_sha(blob, entry.get("sha256"), f"{role} template", "TEMPLATE_NOT_APPROVED")
        template_blobs[role] = blob
    try:
        texts = {role: blob.content.decode("utf-8") for role, blob in template_blobs.items()}
    except UnicodeDecodeError as exc:
        raise _trust_error("TEMPLATE_NOT_APPROVED", "approved template is not UTF-8") from exc
    templates = ApprovedTemplate(
        template_id=str(templates_entry.get("template_id")),
        template_version=str(templates_entry.get("template_version")),
        melange_template_content=texts["melange"],
        melange_template_sha256=template_blobs["melange"].sha256,
        apko_run_template_content=texts["apko_run"],
        apko_run_template_sha256=template_blobs["apko_run"].sha256,
        apko_dev_template_content=texts["apko_dev"],
        apko_dev_template_sha256=template_blobs["apko_dev"].sha256,
    )

    assessment = _read_blob(
        git_dir, trust_commit, _check_repo_path(evidence_entry.get("assessment_path"), "assessment path"),
        optional=True,
    )
    non_regression = _read_blob(
        git_dir, trust_commit, _check_repo_path(evidence_entry.get("non_regression_path"), "non-regression path"),
        optional=True,
    )

    listing = _git(git_dir, "ls-tree", "-r", "-z", trust_commit, "--", PACKAGE_REPO_DIR)
    if listing.returncode != 0:
        raise _trust_error("TRUST_ROOT_UNAVAILABLE", "git could not list the generator at the trust commit", hold=True)
    package_files: list[tuple[str, str]] = []
    for record in listing.stdout.split(b"\0"):
        if not record:
            continue
        meta, _, raw_path = record.partition(b"\t")
        mode, kind = meta.split()[0], meta.split()[1]
        path = raw_path.decode("utf-8")
        if kind != b"blob" or mode not in _REGULAR_MODES:
            raise _trust_error(
                "TRUST_ROOT_INCONSISTENT",
                f"generator path '{path}' at the trust commit is not a regular file (mode {mode.decode()})",
            )
        blob = _read_blob(git_dir, trust_commit, path)
        assert blob is not None
        package_files.append((path, blob.sha256))

    release_dir = _check_repo_path(unit_policy.get("release_dir"), "release directory")
    release_listing = _git(git_dir, "ls-tree", "-z", trust_commit, "--", f"{release_dir}/")
    if release_listing.returncode != 0:
        raise _trust_error("TRUST_ROOT_UNAVAILABLE", "git could not list the release directory at the trust commit",
                           hold=True)
    release_files: list[tuple[str, str]] = []
    release_modes: list[tuple[str, bool]] = []
    for record in release_listing.stdout.split(b"\0"):
        if not record:
            continue
        meta, _, raw_path = record.partition(b"\t")
        mode, kind = meta.split()[0], meta.split()[1]
        path = raw_path.decode("utf-8")
        if kind == b"blob" and mode in _REGULAR_MODES:
            release_modes.append((path, mode == b"100755"))
        if kind == b"tree" or path == verifier_blob.path:
            continue  # version directories, keys/ and coverage/ have their own rules; the verifier is an anchor
        if kind != b"blob" or mode not in _REGULAR_MODES:
            raise _trust_error(
                "TRUST_ROOT_INCONSISTENT",
                f"release path '{path}' at the trust commit is not a regular file (mode {mode.decode()})",
            )
        blob = _read_blob(git_dir, trust_commit, path)
        assert blob is not None
        release_files.append((path, blob.sha256))

    return TrustPolicy(
        trust_commit=trust_commit,
        family=family,
        unit=unit,
        origins_blob=origins_blob,
        origins=origins,
        pinned_file=pinned_blob,
        pinned_keys=tuple(keys),
        verifier=verifier_blob,
        templates=templates,
        template_blobs=tuple(template_blobs[role] for role in ("melange", "apko_run", "apko_dev")),
        approved_assessment=assessment,
        approved_non_regression=non_regression,
        package_files=tuple(sorted(package_files)),
        release_files=tuple(sorted(release_files)),
        release_modes=tuple(sorted(release_modes)),
    )


@dataclass(frozen=True)
class TreeFinding:
    code: str
    status: str
    path: str
    detail: str


class CandidatePathError(Exception):
    """A candidate path is a symbolic link, leaves the candidate root or is not a regular file."""


def _candidate_root(root: Path) -> Path:
    return Path(os.path.realpath(root))


def candidate_path(root: Path, rel: str) -> Path | None:
    """The regular file ``rel`` inside the candidate ``root``, or None when it does not exist.

    Every component is checked with lstat: a symbolic link anywhere, a component that is not a directory,
    or a final entry that is not a regular file raises CandidatePathError. Nothing outside the root is read.
    """
    base = _candidate_root(root)
    parts = [p for p in rel.split("/") if p]
    if not parts or any(p in (".", "..") for p in parts):
        raise CandidatePathError(f"'{rel}' is not a plain relative path")
    current = base
    for index, part in enumerate(parts):
        current = current / part
        try:
            info = os.lstat(current)
        except FileNotFoundError:
            return None
        if stat.S_ISLNK(info.st_mode):
            raise CandidatePathError(f"'{rel}' crosses a symbolic link at '{'/'.join(parts[:index + 1])}'")
        last = index == len(parts) - 1
        if not last and not stat.S_ISDIR(info.st_mode):
            raise CandidatePathError(f"'{'/'.join(parts[:index + 1])}' is not a directory")
        if last and not stat.S_ISREG(info.st_mode):
            raise CandidatePathError(f"'{rel}' is not a regular file")
    return current


def candidate_directory(root: Path, rel: str) -> Path | None:
    """The directory ``rel`` inside the candidate ``root``, or None when it does not exist; every component is
    checked with lstat as in candidate_path, and each must be a directory, never a symbolic link."""
    base = _candidate_root(root)
    parts = [p for p in rel.split("/") if p]
    if not parts or any(p in (".", "..") for p in parts):
        raise CandidatePathError(f"'{rel}' is not a plain relative path")
    current = base
    for index, part in enumerate(parts):
        current = current / part
        try:
            info = os.lstat(current)
        except FileNotFoundError:
            return None
        if stat.S_ISLNK(info.st_mode):
            raise CandidatePathError(f"'{rel}' crosses a symbolic link at '{'/'.join(parts[:index + 1])}'")
        if not stat.S_ISDIR(info.st_mode):
            raise CandidatePathError(f"'{'/'.join(parts[:index + 1])}' is not a directory")
    return current


def read_candidate(root: Path, rel: str) -> bytes | None:
    """Bytes of a regular candidate file, opened without following a final symbolic link."""
    path = candidate_path(root, rel)
    if path is None:
        return None
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise CandidatePathError(f"'{rel}' is not a regular file")
        chunks = []
        while chunk := os.read(fd, 1 << 20):
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _candidate_error(exc: CandidatePathError) -> RecipeGenerationError:
    return RecipeGenerationError("CANDIDATE_PATH_REFUSED", str(exc))


def _executable(root: Path, rel: str) -> bool:
    """The owner execute bit of a regular in-tree file of the candidate (what git records as 100755)."""
    return bool(os.lstat(_candidate_root(root) / rel).st_mode & stat.S_IXUSR)


def _top_level_files(root: Path, repo_dir: str, skip: str) -> tuple[list[str], list[str]]:
    """Entries directly in ``repo_dir`` that are not directories: regular files, and the odd ones (links,
    FIFOs, devices), whose targets are never read. ``skip`` (the verifier) has its own rule."""
    base = _candidate_root(root)
    start = base / repo_dir
    try:
        if not stat.S_ISDIR(os.lstat(start).st_mode):
            return [], [repo_dir]
    except FileNotFoundError:
        return [], []
    files, odd = [], []
    with os.scandir(start) as listing:
        names = sorted(entry.name for entry in listing)
    for name in names:
        rel = f"{repo_dir}/{name}"
        if rel == skip:
            continue
        mode = os.lstat(start / name).st_mode
        if stat.S_ISDIR(mode):
            continue
        (files if stat.S_ISREG(mode) else odd).append(rel)
    return files, odd


def _tree_entries(root: Path, repo_dir: str) -> tuple[dict[str, str], list[str]]:
    """Regular files under ``repo_dir`` (repo path -> SHA-256) and every entry that is not one."""
    base = _candidate_root(root)
    files: dict[str, str] = {}
    odd: list[str] = []
    start = base
    for part in repo_dir.split("/"):
        start = start / part
        try:
            info = os.lstat(start)
        except FileNotFoundError:
            return files, odd
        if not stat.S_ISDIR(info.st_mode):  # lstat: a symbolic link is never a directory here
            return files, [start.relative_to(base).as_posix()]
    for dirpath, dirnames, filenames in os.walk(start, followlinks=False):
        here = Path(dirpath)
        for name in list(dirnames):
            if os.path.islink(here / name):
                odd.append((here / name).relative_to(base).as_posix())
                dirnames.remove(name)
            elif name == "__pycache__":
                dirnames.remove(name)
        for name in filenames:
            path = here / name
            rel = path.relative_to(base).as_posix()
            if name.endswith(".pyc"):
                continue
            info = os.lstat(path)
            if not stat.S_ISREG(info.st_mode):
                odd.append(rel)
                continue
            data = read_candidate(root, rel)
            assert data is not None
            files[rel] = sha256_hex(data)
    return files, odd


def compare_candidate_tree(candidate_root: Path, trust: TrustPolicy) -> list[TreeFinding]:
    """List the trust paths whose bytes in the candidate tree differ from the trust commit.

    A symbolic link or another non-regular entry on a trust path is a finding of its own: its target is
    never read.
    """
    findings: list[TreeFinding] = []
    trusted_modes = dict(trust.release_modes)

    def compare(path: str, expected_sha: str | None, code: str, status: str) -> None:
        if expected_sha is None:
            findings.append(TreeFinding(code, status, path, "added by the candidate"))
            return
        try:
            data = read_candidate(candidate_root, path)
        except CandidatePathError as exc:
            findings.append(TreeFinding(code, status, path, f"not a regular in-tree file ({exc})"))
            return
        if data is None:
            findings.append(TreeFinding(code, status, path, "removed by the candidate"))
        elif sha256_hex(data) != expected_sha:
            findings.append(TreeFinding(code, status, path, "changed by the candidate"))
        elif path in trusted_modes and _executable(candidate_root, path) != trusted_modes[path]:
            findings.append(TreeFinding(code, status, path, "execute bit changed by the candidate"))

    # Keys and verifier: any change is a refusal (trust anchor substitution, reduction or addition).
    keys_dir = trust.pinned_file.path.rsplit("/", 1)[0]
    trusted_key_files = {trust.pinned_file.path: trust.pinned_file.sha256}
    trusted_key_files.update({f"{keys_dir}/{k.filename}": sha256_hex(k.armored_public_key) for k in trust.pinned_keys})
    key_files, key_odd = _tree_entries(candidate_root, keys_dir)
    for path in key_odd:
        findings.append(TreeFinding("TRUST_ANCHOR_CHANGED_BY_CANDIDATE", "REFUSED", path,
                                    "not a regular in-tree file"))
    for path in sorted((set(trusted_key_files) | set(key_files)) - set(key_odd)):
        compare(path, trusted_key_files.get(path), "TRUST_ANCHOR_CHANGED_BY_CANDIDATE", "REFUSED")
    compare(trust.verifier.path, trust.verifier.sha256, "TRUST_ANCHOR_CHANGED_BY_CANDIDATE", "REFUSED")

    # Templates, policy and generator code: a structural change that needs its own review.
    trusted_package = dict(trust.package_files)
    for blob in trust.template_blobs:
        if blob.path not in trusted_package:
            compare(blob.path, blob.sha256, "STRUCTURAL_CHANGE_REVIEW_REQUIRED", "HOLD")
    # Release helpers and README (derive-binary-hash.sh, check-recipe-pins.sh, ...): a structural change (P3-3).
    if trust.release_files:
        release_dir = trust.release_files[0][0].rsplit("/", 1)[0]
        trusted_release = dict(trust.release_files)
        candidate_release, release_odd = _top_level_files(candidate_root, release_dir, trust.verifier.path)
        for path in release_odd:
            findings.append(TreeFinding("STRUCTURAL_CHANGE_REVIEW_REQUIRED", "HOLD", path,
                                        "not a regular in-tree file"))
        for path in sorted((set(trusted_release) | set(candidate_release)) - set(release_odd)):
            compare(path, trusted_release.get(path), "STRUCTURAL_CHANGE_REVIEW_REQUIRED", "HOLD")
    package_files, package_odd = _tree_entries(candidate_root, PACKAGE_REPO_DIR)
    for path in package_odd:
        findings.append(TreeFinding("STRUCTURAL_CHANGE_REVIEW_REQUIRED", "HOLD", path,
                                    "not a regular in-tree file"))
    for path in sorted((set(trusted_package) | set(package_files)) - set(package_odd)):
        compare(path, trusted_package.get(path), "STRUCTURAL_CHANGE_REVIEW_REQUIRED", "HOLD")
    return findings


def _parse_pins(content: bytes | None, where: str) -> dict[str, Any]:
    if content is None:
        raise RecipeGenerationError(
            "MALFORMED_INPUT",
            f"missing PINS file at '{where}'",
        )
    versions: list[str] = []
    signers: list[str] = []
    tarballs: dict[str, str] = {}
    binaries: dict[str, str] = {}

    for raw_line in content.decode("utf-8").splitlines():
        stripped = raw_line.strip()
        if not stripped or raw_line.startswith("#"):
            continue
        fields = raw_line.split()
        if fields[0] == "version" and len(fields) == 2:
            versions.append(fields[1])
        elif fields[0] == "signer" and len(fields) == 2:
            signers.append(fields[1])
        elif fields[0] == "tarball" and len(fields) == 3:
            if fields[1] in tarballs:
                raise RecipeGenerationError("MALFORMED_INPUT", f"duplicate tarball '{fields[1]}' in PINS")
            tarballs[fields[1]] = fields[2]
        elif fields[0] == "binary" and len(fields) == 3:
            if fields[1] in binaries:
                raise RecipeGenerationError("MALFORMED_INPUT", f"duplicate binary '{fields[1]}' in PINS")
            binaries[fields[1]] = fields[2]
        else:
            raise RecipeGenerationError("MALFORMED_INPUT", f"malformed line in PINS: '{raw_line}'")

    if len(versions) != 1 or len(signers) != 1:
        raise RecipeGenerationError("MALFORMED_INPUT", "PINS must contain exactly one version and one signer")

    return {
        "version": versions[0],
        "signer": signers[0],
        "tarballs": tarballs,
        "binaries": binaries,
    }


def _latest_release_dir(root: Path, release_dir: str) -> str:
    """Name of the highest vX.Y.Z directory under the unit's release directory (real directories only)."""
    unit_dir = _candidate_root(root)
    for part in release_dir.split("/"):
        unit_dir = unit_dir / part
        try:
            info = os.lstat(unit_dir)
        except FileNotFoundError:
            break
        if not stat.S_ISDIR(info.st_mode):
            raise _candidate_error(CandidatePathError(f"'{release_dir}' is not a real directory at '{part}'"))
    candidates: list[tuple[tuple[int, int, int], str]] = []
    if unit_dir.is_dir() and not os.path.islink(unit_dir):
        with os.scandir(unit_dir) as entries:
            listed = [(entry.name, entry.is_symlink(), entry.is_dir(follow_symlinks=False)) for entry in entries]
        for name, is_link, is_dir in sorted(listed):
            match = _SEMVER_DIR_RE.fullmatch(name)
            if match and is_link:
                raise _candidate_error(CandidatePathError(f"'{release_dir}/{name}' is a symbolic link"))
            if match and is_dir:
                candidates.append(((int(match[1]), int(match[2]), int(match[3])), name))
    if not candidates:
        raise RecipeGenerationError("MALFORMED_INPUT", f"no version directory found in {release_dir}")
    return max(candidates)[1]


def _candidate_bytes(root: Path, rel: str) -> bytes | None:
    try:
        return read_candidate(root, rel)
    except CandidatePathError as exc:
        raise _candidate_error(exc) from exc


def resolve_node_release_from_evidence(
    *,
    repo_root: Path,
    trust: TrustPolicy,
    unit: str = "nodejs24",
    version: str | None = None,
    route_active: bool = False,
    acquisitions: tuple[AcquisitionRecord, ...] = (),
) -> CanonicalReleaseDefinition:
    """Resolve a definition for a Node.js unit from the release evidence in the candidate tree.

    Layout and URLs come from the trusted policy. Nothing in the result is trust: no key, no template.
    """
    family_policy, unit_policy = _unit_policy(trust.origins, "nodejs", unit)
    release_dir = unit_policy["release_dir"]

    if version is None:
        dir_name = _latest_release_dir(repo_root, release_dir)
    else:
        dir_name = version if isinstance(version, str) and version.startswith("v") else f"v{version}"
        if not _SEMVER_DIR_RE.fullmatch(dir_name):
            raise RecipeGenerationError("MALFORMED_INPUT", f"version '{version}' is not x.y.z")
    version_rel = f"{release_dir}/{dir_name}"

    pins_data = _parse_pins(_candidate_bytes(repo_root, f"{version_rel}/PINS"), f"{version_rel}/PINS")
    resolved_version = pins_data["version"]
    # The version asked for, the directory it selects and the PINS inside must all be the same release.
    if f"v{resolved_version}" != dir_name:
        raise RecipeGenerationError(
            "VERSION_MISMATCH",
            f"directory {dir_name} holds a PINS of version {resolved_version}"
            + ("" if version is None else f" (version asked: {version})"),
        )

    manifest_bytes = _candidate_bytes(repo_root, f"{version_rel}/SHASUMS256.txt")
    sig_bytes = _candidate_bytes(repo_root, f"{version_rel}/SHASUMS256.txt.sig")

    evidence_paths = unit_policy.get("approved_evidence", {})
    assessment_bytes = _candidate_bytes(repo_root, evidence_paths.get("assessment_path", "-"))
    non_regression_bytes = _candidate_bytes(repo_root, evidence_paths.get("non_regression_path", "-"))
    assessment_sha = None if assessment_bytes is None else sha256_hex(assessment_bytes)
    non_regression_sha = None if non_regression_bytes is None else sha256_hex(non_regression_bytes)

    arch_mapping = trust.origins["architecture_mapping"]
    platform_by_arch = family_policy["platform_by_arch"]
    architectures: dict[str, ArchitectureArtifact] = {}
    for arch_key in trust.origins["required_architectures"]:
        melange_arch = arch_mapping[arch_key]["melange_arch"]
        platform = platform_by_arch[arch_key]
        tarball_name = family_policy["tarball_filename_template"].format(
            version=resolved_version, platform=platform
        )
        download_url = family_policy["tarball_url_template"].format(
            version=resolved_version, platform=platform
        )
        if tarball_name not in pins_data["tarballs"] or melange_arch not in pins_data["binaries"]:
            continue
        architectures[arch_key] = ArchitectureArtifact(
            arch=arch_key,
            melange_arch=melange_arch,
            platform=platform,
            tarball_name=tarball_name,
            download_url=download_url,
            tarball_sha256=pins_data["tarballs"][tarball_name],
            binary_sha256=pins_data["binaries"][melange_arch],
        )

    package_url = family_policy["package_url_template"].format(version=resolved_version)
    manifest_url = family_policy["manifest_url_template"].format(version=resolved_version)
    signature_url = family_policy["signature_url_template"].format(version=resolved_version)
    allowed_urls = [package_url, manifest_url, signature_url] + [
        art.download_url for art in architectures.values()
    ]

    return CanonicalReleaseDefinition(
        family="nodejs",
        unit=unit,
        upstream_version=resolved_version,
        epoch=0,
        allowed_official_urls=tuple(allowed_urls),
        architectures=architectures,
        signature_evidence=SignatureEvidence(
            required=bool(family_policy["signature_required"]),
            scheme=family_policy["signature_scheme"],
            signer_fingerprint=pins_data["signer"],
            manifest_content=manifest_bytes,
            manifest_sha256=None if manifest_bytes is None else sha256_hex(manifest_bytes),
            signature_content=sig_bytes,
            signature_sha256=None if sig_bytes is None else sha256_hex(sig_bytes),
            manifest_url=manifest_url,
            signature_url=signature_url,
        ),
        authorized_dependencies=AuthorizedDependencies(
            provides=tuple(unit_policy["authorized_provides"]),
            runtime=tuple(unit_policy["authorized_runtime_dependencies"]),
            build_packages=tuple(unit_policy["authorized_build_packages"]),
            repositories=(family_policy["wolfi_repository"],),
            keyring=(family_policy["wolfi_keyring"],),
            apko_dev_extra_packages=tuple(unit_policy["authorized_apko_dev_extra_packages"]),
        ),
        origin_identity=OriginIdentity(
            vendor=family_policy["vendor"],
            product=family_policy["product"],
            cpe_vendor=family_policy["cpe_vendor"],
            cpe_product=family_policy["cpe_product"],
            license=family_policy["license"],
            source_commit=unit_policy["source_commit"],
            package_url=package_url,
            allowed_hosts=tuple(family_policy["allowed_hosts"]),
        ),
        coverage_metadata=CoverageMetadata(
            required=bool(family_policy["coverage_required"]),
            assessment_sha256=assessment_sha,
            non_regression_sha256=non_regression_sha,
        ),
        gate_policy=GateEnforcementPolicy(),
        route_active=route_active,
        evidence_origin="official_pinned_artifacts",
        acquisitions=tuple(acquisitions),
    )
