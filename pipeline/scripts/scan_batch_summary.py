#!/usr/bin/env python3
"""Validate batch scan evidence against prepared OCI layouts; never publish images.

Layouts are REPORTS_DIR/../<member>.oci, as in the existing pipeline placement.
Only OUT_JSON is written. Classification is evidence, never a SCAN policy approval.
"""
import argparse
import json
from pathlib import Path
import re
import sys

from scan_counts import (PLATFORMS, SEVERITIES, SCAN_ERRORS, expected_image,
                         read_document, validate_evidence)


NAME = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*\Z")


def _inputs(release_id, sha, window, publish, units):
    if not re.fullmatch(r"r[1-9][0-9]*-a[1-9][0-9]*", release_id):
        raise ValueError("invalid release id")
    if not re.fullmatch(r"[0-9a-f]{40}", sha):
        raise ValueError("invalid source SHA")
    if not window or not re.fullmatch(r"[A-Za-z0-9._-]+", window):
        raise ValueError("invalid window")
    names = units.split()
    if len(names) < 2 or len(set(names)) != len(names) or any(not NAME.fullmatch(n) for n in names):
        raise ValueError("invalid units input")
    if type(publish) is not bool:
        raise ValueError("publish must be a boolean")


def summarize(reports, members_file, out, *, release_id, sha, window, publish, units):
    reports, members_file, out = Path(reports), Path(members_file), Path(out)
    # OUT_JSON is the sole write destination, never an alias of input evidence.
    try:
        if out.is_symlink() or out.resolve() == members_file.resolve():
            return 3
        if reports.is_dir():
            for directory in reports.iterdir():
                if directory.is_dir() and out.resolve().is_relative_to(directory.resolve()):
                    return 3
    except OSError:
        return 3
    result = {"schema_version": 1, "release_id": release_id,
              "dispatch_inputs": {"sha": sha, "units": units, "window": window, "publish": publish},
              "members": {}, "totals": {"members": 0, "CLEAN": 0, "FINDINGS": 0, "ERROR": 0,
                                         "counts": {s: 0 for s in SEVERITIES},
                                         "finding_counts": {"vulnerabilities": 0, "secrets": 0}},
              "complete": False, "errors": []}
    members = []
    try:
        _inputs(release_id, sha, window, publish, units)
        if members_file.is_symlink() or not members_file.is_file():
            raise ValueError("members must be a regular file")
        raw = members_file.read_text(encoding="utf-8")
        members = raw.splitlines()
        if (not members or len(set(members)) != len(members)
                or any(not NAME.fullmatch(n) for n in members)):
            raise ValueError("invalid members file")
    except SCAN_ERRORS:
        result["errors"].append({"reason": "invalid batch inputs or members file"})
    if not result["errors"]:
        if any(out.resolve().is_relative_to((reports.parent / (n + ".oci")).resolve())
               for n in members):
            return 3
        try:
            if reports.is_symlink() or not reports.is_dir():
                raise ValueError("invalid reports directory")
            if any(p.is_dir() and p.name not in members for p in reports.iterdir()):
                result["errors"].append({"reason": "unexpected member directory"})
        except OSError:
            result["errors"].append({"reason": "unreadable reports directory"})
        except ValueError:
            result["errors"].append({"reason": "invalid reports directory"})
        for member in members:
            record = {"index_digest": None, "platforms": {}}
            result["members"][member] = record
            layout = reports.parent / (member + ".oci")
            expected = None
            try:
                expected = expected_image(layout)
                record["index_digest"] = expected["index_digest"]
            except SCAN_ERRORS:
                result["errors"].append({"member": member, "reason": "invalid expected OCI layout"})
            execution = set()
            for arch, platform in PLATFORMS:
                try:
                    evidence, _ = read_document(reports / member / f"evidence-{arch}.json")
                    _, raw = read_document(reports / member / f"trivy-{arch}.json")
                    if expected is None:
                        raise ValueError("missing OCI expectation")
                    declared = Path(evidence["layout"])
                    if not declared.is_absolute():
                        declared = reports.parent / declared
                    if declared.resolve() != layout.resolve():
                        raise ValueError("foreign layout")
                    value = validate_evidence(evidence, raw, expected, platform, release_id)
                    execution.add(value["execution_id"])
                    record["platforms"][platform] = value
                except SCAN_ERRORS:
                    record["platforms"][platform] = {"classification": "ERROR", "counts": None,
                                                       "finding_counts": None, "error": "invalid or incomplete scan evidence"}
                    result["errors"].append({"member": member, "platform": platform,
                                             "reason": "invalid or incomplete scan evidence"})
            try:
                if len(execution) != 1 or expected is None or expected_image(layout) != expected:
                    raise ValueError("mixed execution or OCI changed")
            except SCAN_ERRORS:
                result["errors"].append({"member": member, "reason": "mixed execution or OCI changed"})
                for value in record["platforms"].values():
                    value["classification"] = "ERROR"
                    value["error"] = "mixed execution or OCI changed"
    totals = result["totals"]
    totals["members"] = len(result["members"])
    for member in result["members"].values():
        for value in member["platforms"].values():
            totals[value["classification"]] += 1
            if value["classification"] == "ERROR":
                continue
            for severity, count in value["counts"].items():
                totals["counts"][severity] += count
            for name, count in value["finding_counts"].items():
                totals["finding_counts"][name] += count
    result["complete"] = not result["errors"]
    # Totals on an error are explicitly only the validated evidence, not unknown zeros.
    totals["validated_platforms"] = totals["CLEAN"] + totals["FINDINGS"]
    try:
        out.write_text(json.dumps(result, indent=2) + "\n")
    except OSError:
        return 3
    return 0 if result["complete"] else 3


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reports")
    parser.add_argument("members_file")
    parser.add_argument("out_json")
    parser.add_argument("--release-id", required=True)
    parser.add_argument("--sha", required=True)
    parser.add_argument("--window", required=True)
    parser.add_argument("--publish", required=True, choices=("true", "false"))
    parser.add_argument("--units", required=True)
    args = parser.parse_args(argv)
    return summarize(args.reports, args.members_file, args.out_json,
                     release_id=args.release_id, sha=args.sha, window=args.window,
                     publish=args.publish == "true", units=args.units)


if __name__ == "__main__":
    sys.exit(main())
