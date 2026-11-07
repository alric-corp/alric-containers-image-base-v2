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
"""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile

from oci_artifact import platform_view, verify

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


def count_by_severity(report):
    """Vulnerabilities per severity in one Trivy JSON report; absent keys are zero."""
    counts = {name: 0 for name in SEVERITIES}
    for result in report.get("Results") or []:
        for finding in result.get("Vulnerabilities") or []:
            severity = finding.get("Severity")
            counts[severity if severity in counts else "UNKNOWN"] += 1
    return counts


def scan_layout(layout, reports):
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


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("layout", help="OCI layout directory produced by apko")
    parser.add_argument("reports", nargs="?", default="reports", help="where the evidence goes")
    args = parser.parse_args()
    sys.exit(scan_layout(args.layout, args.reports))
