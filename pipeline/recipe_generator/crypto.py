"""Signature verification of a release manifest by the repository's own GnuPG verifier.

The generator does not parse OpenPGP. It runs the unit's ``verify-release.sh`` (GnuPG and gpgv, the
verifier the route already uses) with the script bytes, ``keys/PINNED`` and the key files taken from the
trust commit, never from the candidate's tree. The script imports only the pinned keys into an empty
keyring, requires the keyring to hold exactly the pinned primaries, and refuses BADSIG, NO_PUBKEY,
EXPKEYSIG, REVKEYSIG, EXPSIG and ERRSIG, an expired or revoked signer, a signer other than the one of
PINS, and a gpgv rejection. GnuPG itself turns a signature with an unknown critical subpacket or notation
into BADSIG (RFC 9580 section 5.2.3.7).

What this does not cover: expiry and revocation are judged at the time the verifier runs, against what the
pinned ``.asc`` files carry; a revocation published upstream after the files were pinned does not reach
here (README of the unit, "O que a âncora não cobre").
"""
from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import time

from .models import RecipeGenerationError, TrustPolicy, sha256_hex

REQUIRED_TOOLS = ("bash", "gpg", "gpgv", "sha256sum")
VERIFIER_TIMEOUT_SECONDS = 120

_FINGERPRINT_RE = re.compile(r"\A[0-9A-F]{40}\Z")
_RESULT_FAIL_RE = re.compile(r"\ARESULT FAIL ([a-z0-9-]+): (.*)\Z")


@dataclass(frozen=True)
class SignatureVerification:
    signer: str
    verifier_path: str
    verifier_sha256: str
    gnupg_versions: str
    manifest_sha256: str

    def to_dict(self) -> dict[str, str]:
        return {
            "gnupg_versions": self.gnupg_versions,
            "manifest_sha256": self.manifest_sha256,
            "path": self.verifier_path,
            "sha256": self.verifier_sha256,
            "signer": self.signer,
        }


def missing_verifier_tools() -> list[str]:
    return [tool for tool in REQUIRED_TOOLS if shutil.which(tool) is None]


def unstartable_verifier_tools(env: dict[str, str]) -> list[str]:
    """GnuPG tools on PATH that do not start (a missing library, a broken binary): the verifier cannot run,
    which is HOLD, never a rejected signature (P3-5)."""
    broken = []
    for tool in ("gpg", "gpgv"):
        try:
            proc = subprocess.run([shutil.which(tool, path=env.get("PATH")) or tool, "--version"], env=env,
                                  capture_output=True,
                                  timeout=VERIFIER_TIMEOUT_SECONDS, check=False)
        except (OSError, subprocess.TimeoutExpired):
            broken.append(tool)
            continue
        if proc.returncode != 0:
            broken.append(tool)
    return broken


# Tolerance for a signature creation time ahead of this clock (P3-4); beyond it the signature is refused.
SIGNATURE_CLOCK_SKEW_SECONDS = 300
_SIG_CREATED_RE = re.compile(r"^\s*version [0-9]+, created ([0-9]+),", re.M)


def signature_creation_times(signature_path: Path, env: dict[str, str]) -> list[int] | None:
    """Creation times of the signature packets, read by GnuPG itself (gpg --list-packets); no own parser."""
    try:
        proc = subprocess.run([shutil.which("gpg") or "gpg", "--batch", "--list-packets", str(signature_path)],
                              env=env, capture_output=True, text=True, timeout=VERIFIER_TIMEOUT_SECONDS, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return None
    times = [int(t) for t in _SIG_CREATED_RE.findall(proc.stdout)]
    return times or None


def verify_manifest_signature(
    *,
    trust: TrustPolicy,
    pins_text: str | None,
    manifest_bytes: bytes,
    signature_bytes: bytes,
    latest: bool = False,
) -> SignatureVerification:
    """Run the trusted verify-release.sh over the candidate manifest, signature and generated PINS.

    Returns the verified signer, or raises RecipeGenerationError: HOLD when the verifier cannot run,
    REFUSED (INVALID_SIGNATURE) when it rejects; the detail names the verifier's own failure code.

    ``latest`` runs the verifier's own --latest mode, without PINS: the signer may be any pinned primary
    and is discovered only after GnuPG validates the signature against that closed key set (the producer
    of #255 uses it before it writes the PINS; the same chain is then verified again in the pinned mode).
    """
    missing = missing_verifier_tools()
    if missing:
        raise RecipeGenerationError(
            "SIGNATURE_VERIFIER_UNAVAILABLE",
            f"the GnuPG verifier needs {missing}, absent from PATH; the signature cannot be proven",
            status="HOLD",
        )
    if sha256_hex(trust.verifier.content) != trust.verifier.sha256:
        raise RecipeGenerationError(
            "TRUST_ROOT_INCONSISTENT",
            f"verifier bytes differ from their recorded SHA-256 ({trust.verifier.path})",
        )

    with tempfile.TemporaryDirectory(prefix="recipe-generator-gpg-") as tmp:
        work = Path(tmp)
        keys_dir = work / "keys"
        release_dir = work / "release"
        home = work / "home"
        for directory in (keys_dir, release_dir, home):
            directory.mkdir(mode=0o700)
        (keys_dir / "PINNED").write_bytes(trust.pinned_file.content)
        for anchor in trust.pinned_keys:
            (keys_dir / anchor.filename).write_bytes(anchor.armored_public_key)
        if latest != (pins_text is None):
            raise ValueError("pins_text is required in the pinned mode and absent in the latest mode")
        if pins_text is not None:
            (release_dir / "PINS").write_text(pins_text, encoding="utf-8")
        (release_dir / "SHASUMS256.txt").write_bytes(manifest_bytes)
        (release_dir / "SHASUMS256.txt.sig").write_bytes(signature_bytes)
        script = work / "verify-release.sh"
        script.write_bytes(trust.verifier.content)

        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(home),
            "LC_ALL": "C",
            "LANG": "C",
            "TZ": "UTC",
            "TMPDIR": str(work),
        }
        broken = unstartable_verifier_tools(env)
        if broken:
            raise RecipeGenerationError(
                "SIGNATURE_VERIFIER_UNAVAILABLE",
                f"the GnuPG tools {broken} are on PATH but do not start; the signature cannot be proven",
                status="HOLD",
            )
        try:
            proc = subprocess.run(
                [shutil.which("bash") or "bash", str(script), str(release_dir), str(keys_dir)]
                + (["--latest"] if latest else []),
                cwd=work,
                env=env,
                capture_output=True,
                text=True,
                timeout=VERIFIER_TIMEOUT_SECONDS,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise RecipeGenerationError(
                "SIGNATURE_VERIFIER_UNAVAILABLE",
                f"the GnuPG verifier did not finish in {VERIFIER_TIMEOUT_SECONDS} s",
                status="HOLD",
            ) from exc
        except OSError as exc:
            raise RecipeGenerationError(
                "SIGNATURE_VERIFIER_UNAVAILABLE",
                f"the GnuPG verifier could not start: {exc}",
                status="HOLD",
            ) from exc
        created = signature_creation_times(release_dir / "SHASUMS256.txt.sig", env)

    lines = [line for line in proc.stdout.splitlines() if line.strip()]
    last = lines[-1] if lines else ""
    if proc.returncode == 0 and last == "RESULT PASS":
        now = int(time.time())
        if created is None:
            raise RecipeGenerationError(
                "INVALID_SIGNATURE", "[signature-time] GnuPG reported no creation time for the signature"
            )
        if max(created) > now + SIGNATURE_CLOCK_SKEW_SECONDS:
            raise RecipeGenerationError(
                "INVALID_SIGNATURE",
                f"[signature-in-future] the signature was created at {max(created)}, after this clock ({now}) "
                f"plus {SIGNATURE_CLOCK_SKEW_SECONDS} s",
            )
        signers = [line.split()[1] for line in lines if line.startswith("verified-signer ") and len(line.split()) == 2]
        if len(signers) != 1 or not _FINGERPRINT_RE.fullmatch(signers[0]):
            raise RecipeGenerationError(
                "INVALID_SIGNATURE",
                "[verifier-output] RESULT PASS without exactly one verified-signer line",
            )
        versions = next((line.removeprefix("verifier: ") for line in lines if line.startswith("verifier: ")), "")
        return SignatureVerification(
            signer=signers[0],
            verifier_path=trust.verifier.path,
            verifier_sha256=trust.verifier.sha256,
            gnupg_versions=versions,
            manifest_sha256=sha256_hex(manifest_bytes),
        )

    match = _RESULT_FAIL_RE.fullmatch(last)
    if proc.returncode == 1 and match:
        raise RecipeGenerationError(
            "INVALID_SIGNATURE",
            f"[{match.group(1)}] verify-release.sh rejected the signed manifest: {match.group(2)}",
        )
    stderr_tail = proc.stderr.strip().splitlines()[-1:] if proc.stderr.strip() else []
    raise RecipeGenerationError(
        "INVALID_SIGNATURE",
        f"[verifier-exit-{proc.returncode}] verify-release.sh did not pass: {last or stderr_tail}",
    )
