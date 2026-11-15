#!/usr/bin/env python3
"""Scan both architectures of one OCI layout with Trivy and preserve the evidence.

Self-contained for the DEV V2 window-1 minimal release unit: it reuses only the
copied ``oci_artifact`` (``pipeline/scripts/oci_artifact.py``, provenance in
``pipeline/PROCEDENCIA.md``) and the standard library. It never judges a policy and
never declares a scan PASS: the V2 SCAN gate stays without a ``ScanJudge``. The
purpose is visibility, and the gate of the run is the Trivy exit code the caller
reads, not a verdict this script writes.

For each architecture it runs one Trivy scan over a single-platform view of the
layout, keeps the raw JSON report (``reports/trivy-<arch>.json``), counts the
vulnerabilities by severity and writes one evidence file per architecture
(``reports/evidence-<arch>.json``) with the scanned architecture, the index and
manifest digests, the Trivy exit code and the severity counts. A scanner that read
another architecture than requested is an error recorded in the evidence.

Usage: scan_counts.py OCI_LAYOUT [REPORTS_DIR]

Exit status: 0 only when every architecture scanned clean and matched; 1 when any
architecture reported findings, failed to scan or mismatched. The exit code mirrors
Trivy's own ``--exit-code 1`` so the caller can gate the run on it.

Opt-in usage: scan_counts.py OCI_LAYOUT [REPORTS_DIR] --batch
Batch exit: 0 for complete evidence (CLEAN or FINDINGS), 3 for ERROR; CLI usage is 2.
Only this mode configures Trivy findings as 10 and EOL as 0, so fatal exit 1 cannot
masquerade as completed findings. The raw child status is preserved in exit_code.
Additional batch fields bind report_sha256, config_digest, execution_id, release_id,
scanned_os, classification and finding_counts. No policy approval is produced.
GITHUB_RUN_ID/ATTEMPT bind release_id on Actions; outside Actions it is null, and a
batch summary requiring a release id refuses it. See scan_batch_summary.py.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import uuid

from oci_artifact import blob, load_index, platform_view, verify

# The platforms of the index, and how Trivy names each architecture.
PLATFORMS = (("amd64", "linux/amd64"), ("arm64", "linux/arm64"))
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")
# Trivy flags of the V1 scan, preserved verbatim (image-base scan_images.py):
# every severity, drop CVEs nobody can fix yet, exit 1 on a finding, scan
# vulnerabilities and secrets. The database is used as installed; this script
# does not update it.
TRIVY_FLAGS = (
    "--severity", "CRITICAL,HIGH,MEDIUM,LOW",
    "--ignore-unfixed", "--exit-code", "1", "--scanners", "vuln,secret",
)
SCAN_ERRORS = (OSError, ValueError, KeyError, TypeError, IndexError)
BATCH_FINDINGS_EXIT_CODE = 10
TRIVY_VERSION = "0.76.2"


def _object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _constant(_):
    raise ValueError("non-finite JSON number")


def json_document(raw):
    """Read one UTF-8 JSON object without normalizing duplicate keys or NaN."""
    document = json.loads(raw.decode("utf-8"), object_pairs_hook=_object,
                          parse_constant=_constant)
    if type(document) is not dict:
        raise ValueError("JSON document must be an object")
    return document


def read_document(path):
    path = Path(path)
    if path.is_symlink() or not path.is_file():
        raise ValueError("evidence must be a regular file")
    raw = path.read_bytes()
    return json_document(raw), raw


def expected_image(layout):
    """Verify the prepared OCI bytes; ImageID is the config, not the manifest."""
    layout = Path(layout)
    verified = verify(str(layout))
    prepared, _ = read_document(layout / "validated-index.json")
    if prepared != verified:
        raise ValueError("OCI layout differs from its prepared evidence")
    descriptor, _ = load_index(layout)
    index = json_document(blob(layout, descriptor).read_bytes())
    platforms = {}
    for entry in index["manifests"]:
        name = entry["platform"]["os"] + "/" + entry["platform"]["architecture"]
        manifest = json_document(blob(layout, entry).read_bytes())
        config = json_document(blob(layout, manifest["config"]).read_bytes())
        platforms[name] = {"manifest_digest": entry["digest"],
                           "config_digest": manifest["config"]["digest"],
                           "architecture": config["architecture"], "os": config["os"]}
    return {"index_digest": verified["digest"], "platforms": platforms}


def report_facts(raw, expected, platform):
    """Validate the pinned image report and count findings, without a policy verdict.

    Trivy v0.76.2 pkg/types/report.go: Results/Secrets/Vulnerabilities use omitempty;
    Results.Failed includes secrets. ImageID identifies the image config blob.
    A missing Results is valid for an empty scan; malformed/null arrays are not.
    """
    report = json_document(raw)
    if type(report.get("SchemaVersion")) is not int or report["SchemaVersion"] != 2:
        raise ValueError("unsupported report schema")
    if report.get("ArtifactType") != "container_image":
        raise ValueError("report is not an image scan")
    if type(report.get("Trivy")) is not dict or report["Trivy"].get("Version") != TRIVY_VERSION:
        raise ValueError("report does not identify the pinned Trivy")
    metadata = report["Metadata"]
    image = expected["platforms"][platform]
    config = metadata["ImageConfig"]
    if (metadata["ImageID"] != image["config_digest"]
            or config["architecture"] != image["architecture"]
            or config["os"] != image["os"]):
        raise ValueError("report image/config/platform differs from expected OCI")
    results = report.get("Results", [])
    if type(results) is not list:
        raise ValueError("invalid report results")
    secrets = 0
    for result in results:
        if type(result) is not dict or not isinstance(result.get("Target"), str):
            raise ValueError("invalid report result")
        for name, identity in (("Vulnerabilities", "VulnerabilityID"), ("Secrets", "RuleID")):
            findings = result.get(name, [])
            if type(findings) is not list:
                raise ValueError("invalid findings array")
            for finding in findings:
                if (type(finding) is not dict or not isinstance(finding.get(identity), str)
                        or not finding[identity] or finding.get("Severity") not in SEVERITIES):
                    raise ValueError("invalid finding")
            if name == "Secrets":
                secrets += len(findings)
        # These scanners are not enabled by the fixed invocation.
        if any(result.get(name) for name in ("Misconfigurations", "Licenses")):
            raise ValueError("report contains an unexpected scanner")
    counts = count_by_severity(report)
    return {"counts": counts,
            "finding_counts": {"vulnerabilities": sum(counts.values()), "secrets": secrets},
            "scanned_architecture": config["architecture"], "scanned_os": config["os"],
            "report_sha256": hashlib.sha256(raw).hexdigest()}


def finding_classification(exit_code, findings):
    """Separate completed findings from fatal exit 1, including post-report errors.

    Pin v0.76.2: commands/operation/operation.go Exit returns the configured code;
    log/logger.go Fatal exits 1. artifact/run.go can fail after writing the report.
    Only --batch configures 10 for findings and disables the independent EOL exit.
    """
    if type(exit_code) is not int or exit_code not in (0, BATCH_FINDINGS_EXIT_CODE):
        raise ValueError("Trivy did not complete normally")
    found = findings["vulnerabilities"] + findings["secrets"] > 0
    if (exit_code == BATCH_FINDINGS_EXIT_CODE) != found:
        raise ValueError("Trivy exit/report combination is inconsistent")
    return "FINDINGS" if found else "CLEAN"


def validate_evidence(evidence, raw, expected, platform, release_id):
    """Recompute the classification; never trust a receipt's claimed CLEAN."""
    if type(evidence) is not dict or "error" in evidence:
        raise ValueError("scan evidence records an error")
    if (evidence.get("platform") != platform
            or evidence.get("index_digest") != expected["index_digest"]
            or evidence.get("manifest_digest") != expected["platforms"][platform]["manifest_digest"]
            or evidence.get("config_digest") != expected["platforms"][platform]["config_digest"]):
        raise ValueError("evidence differs from the expected OCI digests/platform")
    if (not isinstance(evidence.get("execution_id"), str)
            or not re.fullmatch(r"[0-9a-f]{32}", evidence["execution_id"])
            or evidence.get("release_id") != release_id):
        raise ValueError("missing or foreign scan execution")
    facts = report_facts(raw, expected, platform)
    for name in ("counts", "finding_counts"):
        value = evidence.get(name)
        if (type(value) is not dict or set(value) != set(facts[name])
                or any(type(n) is not int or n < 0 for n in value.values())
                or value != facts[name]):
            raise ValueError("finding counts differ from the raw report")
    for name in ("scanned_architecture", "scanned_os", "report_sha256"):
        if evidence.get(name) != facts[name]:
            raise ValueError("report binding differs from evidence")
    classification = finding_classification(evidence.get("exit_code"), facts["finding_counts"])
    if evidence.get("classification") != classification:
        raise ValueError("classification differs from report/process")
    return {"manifest_digest": evidence["manifest_digest"],
            "config_digest": evidence["config_digest"], "classification": classification,
            "counts": facts["counts"], "finding_counts": facts["finding_counts"],
            "report_sha256": facts["report_sha256"], "execution_id": evidence["execution_id"]}


def count_by_severity(report):
    """Vulnerabilities per severity in one Trivy JSON report; absent keys are zero."""
    counts = {name: 0 for name in SEVERITIES}
    for result in report.get("Results") or []:
        for finding in result.get("Vulnerabilities") or []:
            severity = finding.get("Severity")
            counts[severity if severity in counts else "UNKNOWN"] += 1
    return counts


def scan_layout(layout, reports, *, batch=False):
    if batch:
        return scan_batch_layout(layout, reports)
    layout, reports = Path(layout), Path(reports)
    reports.mkdir(parents=True, exist_ok=True)
    oci, validation_error = None, None
    try:
        oci = verify(str(layout))
    except SCAN_ERRORS as error:
        validation_error = str(error)
    failed = False
    for arch, platform in PLATFORMS:
        report_path = reports / f"trivy-{arch}.json"
        evidence = {"platform": platform, "layout": str(layout)}
        view = None
        try:
            report_path.unlink(missing_ok=True)
            if validation_error is not None:
                raise ValueError(f"OCI validation failed: {validation_error}")
            evidence["index_digest"] = oci["digest"]
            evidence["manifest_digest"] = oci["platforms"][platform]
            view = tempfile.TemporaryDirectory(prefix="oci-scan-")
            platform_view(str(layout), arch, view.name)
            command = ["trivy", "image", "--platform", platform, "--format", "json",
                       "--output", str(report_path), *TRIVY_FLAGS, "--input", view.name]
            result = subprocess.run(command, check=False)
            evidence["exit_code"] = result.returncode
            failed |= result.returncode != 0
            report = json.loads(report_path.read_text())
            scanned = report["Metadata"]["ImageConfig"]["architecture"]
            evidence["scanned_architecture"] = scanned
            if scanned != arch:
                raise ValueError(f"scanner read {scanned}, expected {arch}")
            evidence["counts"] = count_by_severity(report)
        except SCAN_ERRORS as error:
            evidence["error"] = str(error)
            failed = True
        finally:
            if view is not None:
                view.cleanup()
        (reports / f"evidence-{arch}.json").write_text(json.dumps(evidence, indent=2) + "\n")
    return int(failed)


def _write_evidence(path, evidence):
    path.write_text(json.dumps(evidence, indent=2) + "\n")


def scan_batch_layout(layout, reports):
    """Opt-in evidence mode. Legacy scan_layout and its bytes remain unchanged."""
    layout, reports = Path(layout), Path(reports)
    execution = uuid.uuid4().hex
    run, attempt = os.environ.get("GITHUB_RUN_ID", ""), os.environ.get("GITHUB_RUN_ATTEMPT", "")
    release = f"r{run}-a{attempt}" if re.fullmatch(r"[1-9][0-9]*", run) and re.fullmatch(r"[1-9][0-9]*", attempt) else None
    records = {arch: {"platform": platform, "layout": str(layout),
                      "classification": "ERROR", "finding_counts": None,
                      "execution_id": execution, "release_id": release,
                      "error": "scan not completed"} for arch, platform in PLATFORMS}
    try:
        reports.mkdir(parents=True, exist_ok=True)
        # Invalidate BOTH old receipts before scanning either platform. An interrupted
        # scan must not combine the new amd64 with an old successful arm64.
        for arch, _ in PLATFORMS:
            (reports / f"trivy-{arch}.json").unlink(missing_ok=True)
            (reports / f"evidence-{arch}.json").unlink(missing_ok=True)
            _write_evidence(reports / f"evidence-{arch}.json", records[arch])
        expected = expected_image(layout)
    except SCAN_ERRORS:
        for arch, _ in PLATFORMS:
            records[arch]["error"] = "invalid OCI input or evidence destination"
            try:
                _write_evidence(reports / f"evidence-{arch}.json", records[arch])
            except OSError:
                pass
        return 3
    failed = False
    for arch, platform in PLATFORMS:
        evidence = records[arch]
        evidence.pop("error", None)
        evidence.update(index_digest=expected["index_digest"], **expected["platforms"][platform])
        # architecture/os in the expected record are not claims about the report.
        evidence.pop("architecture")
        evidence.pop("os")
        report_path = reports / f"trivy-{arch}.json"
        try:
            with tempfile.TemporaryDirectory(prefix="oci-scan-") as view:
                platform_view(str(layout), arch, view)
                flags = list(TRIVY_FLAGS)
                flags[flags.index("--exit-code") + 1] = str(BATCH_FINDINGS_EXIT_CODE)
                command = ["trivy", "image", "--platform", platform, "--format", "json",
                           "--output", str(report_path), *flags, "--exit-on-eol", "0", "--input", view]
                env = os.environ.copy()
                env.pop("TRIVY_RUN_AS_PLUGIN", None)
                process = subprocess.run(command, check=False, env=env)
            evidence["exit_code"] = process.returncode
            _, raw = read_document(report_path)
            evidence.update(report_facts(raw, expected, platform))
            evidence["classification"] = finding_classification(process.returncode, evidence["finding_counts"])
        except SCAN_ERRORS:
            evidence["classification"] = "ERROR"
            evidence["error"] = "scan execution/report/platform/digest validation failed"
            failed = True
        try:
            _write_evidence(reports / f"evidence-{arch}.json", evidence)
        except OSError:
            failed = True
    try:
        if expected_image(layout) != expected:
            raise ValueError("OCI changed while scanning")
    except SCAN_ERRORS:
        failed = True
        for arch, _ in PLATFORMS:
            records[arch]["classification"] = "ERROR"
            records[arch]["error"] = "OCI changed while scanning"
            try:
                _write_evidence(reports / f"evidence-{arch}.json", records[arch])
            except OSError:
                pass
    return 3 if failed else 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("layout", help="OCI layout directory produced by apko")
    parser.add_argument("reports", nargs="?", default="reports", help="where the evidence goes")
    parser.add_argument("--batch", action="store_true", help="classify complete evidence; findings are not a policy verdict")
    args = parser.parse_args()
    sys.exit(scan_layout(args.layout, args.reports, batch=args.batch))
