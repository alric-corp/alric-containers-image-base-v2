"""Tests of the D46 non-regression evidence of nodejs24 and nodejs22 and of its recalculator (#255, #271).

Offline: no network, no AWS, no GnuPG. Each evidence must be the byte-exact recalculation of the cut sources in
pipeline/release/<unit>/coverage/d46-sources; every source must match MANIFEST and ORIGENS.json; each decision
keeps its mechanism: CVE 5 states, the Node advisory, the upstream release of the Wolfi fix, or the pre-fix /
post-fix code of the compiled zlib copies, read from the build lists.
"""
from contextlib import redirect_stdout
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import shutil
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("d46_non_regression", ROOT / "pipeline/scripts/d46_non_regression.py")
d46 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(d46)

UNIT = "nodejs24"
COVERAGE = ROOT / "pipeline/release/nodejs24/coverage"
SOURCES = COVERAGE / "d46-sources"
EVIDENCE = COVERAGE / "non-regression.json"
V = "node-v24.22.3"
REGRESSIONS = ["CVE-2026-27171", "CVE-2026-85091"]
UNDETERMINED = ["CVE-2023-45853", "CVE-2026-58055"]
HELD = sorted(REGRESSIONS + UNDETERMINED)


def copy_sources() -> tuple[tempfile.TemporaryDirectory, Path]:
    tmp = tempfile.TemporaryDirectory(prefix="d46-sources-")
    target = Path(tmp.name) / "d46-sources"
    shutil.copytree(SOURCES, target)
    return tmp, target


def seal(root: Path) -> None:
    """MANIFEST and the SHA-256 of each full original rewritten, as a capture that said this would be."""
    origins = json.loads((root / "ORIGENS.json").read_text())
    for rel, origin in origins["files"].items():
        if origin["cut"].startswith("full"):
            origin["original_sha256"] = hashlib.sha256((root / rel).read_bytes()).hexdigest()
    (root / "ORIGENS.json").write_bytes(d46.dump(origins))
    d46.write_manifest(root)


def run(*args: str) -> tuple[int, str]:
    out = io.StringIO()
    with redirect_stdout(out):
        code = d46.main(list(args))
    return code, out.getvalue()


def rows_after(change) -> dict:
    tmp, root = copy_sources()
    with tmp:
        change(root)
        seal(root)
        return {r["id"]: r for r in d46.decide(d46.Sources(root), ROOT, UNIT)["rows"]}


def replace_in(rel: str, old: str, new: str):
    def change(root: Path) -> None:
        text = (root / rel).read_text()
        if old not in text:
            raise AssertionError(f"{old!r} not in {rel}")
        (root / rel).write_text(text.replace(old, new, 1))
    return change


def edit_json(rel: str, change):
    def apply(root: Path) -> None:
        doc = json.loads((root / rel).read_text())
        change(doc)
        (root / rel).write_text(json.dumps(doc))
    return apply


def states(row: dict) -> dict:
    return {c["copy"]: c["state"] for c in row["copies"]}


class EvidenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.src = d46.Sources(SOURCES)
        cls.decided = d46.decide(cls.src, ROOT, UNIT)
        # What the algorithm produces now; the first test pins it to the committed bytes.
        cls.evidence = json.loads(d46.recalcular(cls.src, ROOT, UNIT))
        cls.rows = {row["id"]: row for row in cls.decided["rows"]}

    def test_the_evidence_is_the_recalculation_of_the_sources(self) -> None:
        self.assertEqual(d46.recalcular(self.src, ROOT, UNIT), EVIDENCE.read_bytes())
        code, out = run("verificar", str(SOURCES), str(ROOT), str(EVIDENCE))
        self.assertEqual(code, 0, out)
        self.assertTrue(out.startswith("RESULT PASS sha256=" + hashlib.sha256(EVIDENCE.read_bytes()).hexdigest()))

    def test_the_evidence_has_the_schema_the_generator_reads(self) -> None:
        ev = self.evidence
        self.assertEqual(set(ev), {"schema_version", "unit", "upstream_version", "subjects", "algorithm",
                                   "sources_manifest_sha256", "baseline", "candidate_fixed_cves",
                                   "unfixed_known_cves"})
        self.assertEqual(ev["schema_version"], 2)
        self.assertEqual((ev["unit"], ev["upstream_version"]), (UNIT, "24.22.3"))
        self.assertEqual(ev["algorithm"], {"name": "d46_non_regression", "version": "3"})
        self.assertEqual(ev["sources_manifest_sha256"], hashlib.sha256((SOURCES / "MANIFEST").read_bytes()).hexdigest())
        pins = (ROOT / "pipeline/release/nodejs24/v24.22.3/PINS").read_text()
        binaries = dict(re.findall(r"^binary (\S+) (\S+)$", pins, re.M))
        self.assertEqual(ev["subjects"], {"amd64": binaries["x86_64"], "arm64": binaries["aarch64"]})
        self.assertEqual(set(ev["baseline"]), {"packages", "fixed_cves", "empty_reason"})
        self.assertIsNone(ev["baseline"]["empty_reason"])

    def test_the_release_comes_from_pins_never_from_the_code(self) -> None:
        self.assertFalse(hasattr(d46, "RELEASE"))
        self.assertEqual(d46.release_version(ROOT, UNIT, None), "24.22.3")
        with tempfile.TemporaryDirectory() as name:
            repo = Path(name)
            pins = repo / "pipeline/release/nodejs24/v24.22.3/PINS"
            pins.parent.mkdir(parents=True)
            pins.write_text((ROOT / "pipeline/release/nodejs24/v24.22.3/PINS").read_text().replace(
                "version 24.22.3", "version 24.22.4"))
            with self.assertRaisesRegex(d46.EvidenceError, "PINS of v24.22.3 declares"):
                d46.release_version(repo, UNIT, None)
        with self.assertRaisesRegex(d46.EvidenceError, "no D46 policy"):
            d46.release_version(ROOT, "nodejs26", None)

    def test_the_baseline_is_the_wolfi_closure_in_use_pinned_to_the_signed_index(self) -> None:
        packages = self.evidence["baseline"]["packages"]
        self.assertEqual([p["name"] for p in packages], list(d46.UNITS[UNIT]["closure"]))
        self.assertEqual(packages[0], {**packages[0], "name": "nodejs-24", "origin": "nodejs-24", "version": "24.22.3-r2"})
        origins = json.loads((SOURCES / "ORIGENS.json").read_text())["files"]
        key_record = json.loads((ROOT / "pipeline/melange/keys/wolfi-signing-key.json").read_text())
        for arch in ("x86_64", "aarch64"):
            record = origins[f"wolfi/apkindex-{arch}.txt"]
            self.assertEqual(record["url"], f"https://packages.wolfi.dev/os/{arch}/APKINDEX.tar.gz")
            signature = record["signature"]
            self.assertTrue(signature["verified"])
            self.assertEqual((signature["key"], signature["key_sha256"]),
                             ("pipeline/melange/keys/wolfi-signing.rsa.pub", key_record["expected_sha256"]))
            self.assertRegex(signature["signed_part_sha256"], r"\A[0-9a-f]{64}\Z")
            self.assertGreater(len(signature["signature_b64"]), 300)
            for pkg in packages:
                entry = pkg["apkindex"][arch]
                self.assertRegex(entry["checksum"], r"\AQ1[A-Za-z0-9+/]{27}=\Z")
                self.assertEqual(entry["index_sha256"], record["original_sha256"])
                block = next(b for b in (SOURCES / f"wolfi/apkindex-{arch}.txt").read_text().split("\n\n")
                             if f"P:{pkg['name']}\n" in b + "\n")
                self.assertIn(f"C:{entry['checksum']}", block)
                self.assertIn(f"V:{pkg['version']}", block)

    def test_two_zlib_fixes_are_missing_and_two_fixes_are_not_proven(self) -> None:
        self.assertEqual(self.evidence["unfixed_known_cves"], HELD)
        self.assertEqual(states(self.rows["CVE-2026-85091"]),
                         {"deps/zlib": "UNFIXED", "deps/v8/third_party/zlib": "UNDETERMINED"})
        self.assertEqual(states(self.rows["CVE-2026-27171"]),
                         {"deps/zlib": "FIXED", "deps/v8/third_party/zlib": "UNFIXED"})
        for cve in REGRESSIONS:
            self.assertEqual(self.rows[cve]["decision"], "REGRESSION")
        # VulnCheck puts every version not listed as affected (defaultStatus) while Wolfi took the fix with the
        # upstream 1.70.0: the sources disagree, so it is held, never fixed and never a confirmed regression.
        self.assertEqual(self.rows["CVE-2026-58055"]["decision"], "UNDETERMINED")
        self.assertIn("affected (defaultStatus)", self.rows["CVE-2026-58055"]["basis"])
        # minizip: not in zlib.gyp; v8.gyp has entries this tool does not expand, so absence is not proven there.
        self.assertEqual(states(self.rows["CVE-2023-45853"]),
                         {"deps/zlib": "NOT_COMPILED", "deps/v8/third_party/zlib": "UNDETERMINED"})
        for cve in HELD:
            self.assertIn(cve, self.evidence["baseline"]["fixed_cves"])
            self.assertNotIn(cve, self.evidence["candidate_fixed_cves"])

    def test_every_other_wolfi_fix_is_carried_by_the_official_release(self) -> None:
        fixed = set(self.evidence["baseline"]["fixed_cves"])
        self.assertEqual(len(fixed), 73)
        self.assertEqual(set(self.evidence["candidate_fixed_cves"]), fixed - set(HELD))
        for cve in fixed - set(HELD):
            with self.subTest(cve=cve):
                row = self.rows[cve]
                self.assertEqual(row["decision"], "FIXED_IN_OFFICIAL", row)
                if row["origin"] == "nodejs-24":  # cross-checked: the CNA record and the Node advisory
                    self.assertRegex(row["basis"], r"\ACNA \S+: 24\.22\.3 unaffected .*; "
                                                   r"(Node advisory \d+: (in patched|24\.22\.3 outside)|not in the Node advisories)")
        self.assertIn("not in the Node advisories", self.rows["CVE-2026-123863"]["basis"])
        narrow = [r for r in self.decided["rows"] if r["origin"] == "nodejs-24"]
        self.assertEqual((len(narrow), {r["decision"] for r in narrow}), (15, {"FIXED_IN_OFFICIAL"}))
        brotli = self.rows["CVE-2026-111497"]
        self.assertEqual((brotli["origin"], brotli["decision"]), ("brotli", "FIXED_IN_OFFICIAL"))
        self.assertIn("patched by a Node security release: Node advisory 204", brotli["basis"])

    def test_wolfi_entries_declared_not_affected_are_not_fixes(self) -> None:
        declared = {r["id"] for r in self.decided["wolfi_declared_not_affected"]}
        self.assertTrue({"CVE-2025-59466", "CVE-2026-21636", "CVE-2026-22184"} <= declared)
        self.assertEqual([r for r in self.decided["rows"] if r["wolfi_fixed_in"] == "0"], [])
        # CVE-2026-111497 is both: declared not affected for nodejs-24 and fixed in the brotli of the Wolfi.
        self.assertEqual(declared & set(self.evidence["baseline"]["fixed_cves"]), {"CVE-2026-111497"})

    def test_cna_and_alias_records_are_full_copies_of_their_originals(self) -> None:
        origins = json.loads((SOURCES / "ORIGENS.json").read_text())["files"]
        for rel, origin in origins.items():
            if rel.startswith(("cna/", "osv/", "ghsa/", f"{V}/", "zlib/")):
                with self.subTest(rel=rel):
                    self.assertTrue(origin["cut"].startswith("full"))
                    self.assertEqual(hashlib.sha256((SOURCES / rel).read_bytes()).hexdigest(), origin["original_sha256"])
            if rel.startswith("cna/"):
                self.assertEqual(json.loads((SOURCES / rel).read_text())["cveMetadata"]["cveId"], rel[4:-5])
                self.assertEqual(origin["url"], f"https://cveawg.mitre.org/api/cve/{rel[4:-5]}")


UNIT_22 = "nodejs22"
COVERAGE_22 = ROOT / "pipeline/release/nodejs22/coverage"
SOURCES_22 = COVERAGE_22 / "d46-sources"
EVIDENCE_22 = COVERAGE_22 / "non-regression.json"
# Measured with the pinned apko (docs/engineering/evidencia-d46-nodejs22.md §1): what leaves the image when the
# unit takes the official binary instead of the Wolfi nodejs-22, the same on x86_64 and aarch64.
CLOSURE_22 = ["nodejs-22", "openssl-3.6-libcrypto", "openssl-3.6-libssl", "openssl-4.0-libcrypto",
              "openssl-4.0-libssl", "openssl-provider-legacy-allowed", "libicu78", "icu78-data-full",
              "libbrotlicommon1", "libbrotlidec1", "libbrotlienc1", "c-ares", "libnghttp2-14", "libuv", "zlib"]
REGRESSIONS_22 = ["CVE-2026-27171", "CVE-2026-58055"]
OPENSSL_UNORDERABLE_22 = ["CVE-2022-3358", "CVE-2022-3602"]
NODE_UNPROVEN_22 = ["CVE-2024-6923", "CVE-2024-7592", "CVE-2025-23090"]
ZLIB_UNPROVEN_22 = ["CVE-2023-45853", "CVE-2026-85091"]
# OpenSSL fixes of the Wolfi 3.6 line whose CNA record says nothing explicit about the 3.5 line embedded.
OPENSSL_SILENT_22 = ["CVE-2026-28386", "CVE-2026-35188", "CVE-2026-42765", "CVE-2026-54876"]


class Node22EvidenceTests(unittest.TestCase):
    """The nodejs22 evidence (reservation 7170899667): the official 22.23.5 against the Wolfi closure in use."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.src = d46.Sources(SOURCES_22)
        cls.decided = d46.decide(cls.src, ROOT, UNIT_22)
        cls.evidence = json.loads(d46.recalcular(cls.src, ROOT, UNIT_22))
        cls.rows: dict[str, list[dict]] = {}
        for row in cls.decided["rows"]:
            cls.rows.setdefault(row["id"], []).append(row)

    def only(self, cve: str) -> dict:
        self.assertEqual(len(self.rows[cve]), 1, self.rows[cve])
        return self.rows[cve][0]

    def test_the_evidence_is_the_recalculation_of_the_sources(self) -> None:
        self.assertEqual(d46.recalcular(self.src, ROOT, UNIT_22), EVIDENCE_22.read_bytes())
        code, out = run("verificar", str(SOURCES_22), str(ROOT), str(EVIDENCE_22), "--unit", UNIT_22)
        self.assertEqual(code, 0, out)
        self.assertTrue(out.startswith("RESULT PASS sha256=" + hashlib.sha256(EVIDENCE_22.read_bytes()).hexdigest()))
        # The sources of one unit never verify the evidence of the other.
        code, out = run("verificar", str(SOURCES_22), str(ROOT), str(EVIDENCE), "--unit", UNIT)
        self.assertEqual((code, out), (1, "RESULT FAIL sources: the sources do not name this unit and a release of its PINS\n"))

    def test_the_evidence_is_bound_to_the_pinned_release_and_its_bin_node(self) -> None:
        ev = self.evidence
        self.assertEqual((ev["schema_version"], ev["unit"], ev["upstream_version"]), (2, UNIT_22, "22.23.5"))
        self.assertEqual(d46.release_version(ROOT, UNIT_22, None), "22.23.5")
        self.assertEqual(ev["algorithm"], {"name": "d46_non_regression", "version": "3"})
        self.assertEqual(ev["sources_manifest_sha256"], hashlib.sha256((SOURCES_22 / "MANIFEST").read_bytes()).hexdigest())
        pins = (ROOT / "pipeline/release/nodejs22/v22.23.5/PINS").read_text()
        binaries = dict(re.findall(r"^binary (\S+) (\S+)$", pins, re.M))
        self.assertEqual(ev["subjects"], {"amd64": binaries["x86_64"], "arm64": binaries["aarch64"]})
        self.assertIsNone(ev["baseline"]["empty_reason"])

    def test_the_baseline_is_the_measured_closure_pinned_to_the_signed_index(self) -> None:
        self.assertEqual(list(d46.UNITS[UNIT_22]["closure"]), CLOSURE_22)
        self.assertEqual(d46.UNITS[UNIT_22]["node_origin"], "nodejs-22")
        packages = self.evidence["baseline"]["packages"]
        self.assertEqual([p["name"] for p in packages], CLOSURE_22)
        # The Wolfi nodejs-22 in use is older than the route's release: every Node fix is checked against 22.23.5.
        self.assertEqual(packages[0], {**packages[0], "name": "nodejs-22", "origin": "nodejs-22", "version": "22.23.2-r1"})
        self.assertEqual({p["origin"] for p in packages}, {"nodejs-22", "openssl", "openssl-4.0", "icu", "brotli",
                                                          "c-ares", "nghttp2", "libuv", "zlib",
                                                          "openssl-provider-legacy-allowed"})
        origins = json.loads((SOURCES_22 / "ORIGENS.json").read_text())["files"]
        for arch in ("x86_64", "aarch64"):
            record = origins[f"wolfi/apkindex-{arch}.txt"]
            self.assertEqual(record["url"], f"https://packages.wolfi.dev/os/{arch}/APKINDEX.tar.gz")
            self.assertTrue(record["signature"]["verified"])
            for pkg in packages:
                self.assertEqual(pkg["apkindex"][arch]["index_sha256"], record["original_sha256"])

    def test_the_new_embedded_origin_is_the_3x_openssl_of_the_wolfi(self) -> None:
        embedded = d46.UNITS[UNIT_22]["embedded"]
        self.assertEqual(embedded["openssl"], embedded["openssl-4.0"])
        self.assertEqual((embedded["openssl"]["component"], embedded["openssl"]["line"]), ("openssl", 2))
        self.assertNotIn("openssl", d46.UNITS[UNIT]["embedded"])  # the 24 embeds only the 4.0 origin
        self.assertFalse(hasattr(d46, "EMBEDDED"))  # no global table: each unit names its own components
        self.assertNotIn("openssl", {p["origin"] for p in json.loads(EVIDENCE.read_text())["baseline"]["packages"]})
        lines = {p["origin"]: p["version"] for p in self.evidence["baseline"]["packages"]}
        self.assertTrue(lines["openssl"].startswith("3.6.") and lines["openssl-4.0"].startswith("4.0."))

    def test_two_fixes_are_lost_in_the_switch(self) -> None:
        for cve in REGRESSIONS_22:
            self.assertEqual(self.only(cve)["decision"], "REGRESSION")
        # zlib: neither copy of 22.23.5 has the guard (the D41 assessment of the 22 says the same).
        self.assertEqual(states(self.only("CVE-2026-27171")),
                         {"deps/zlib": "UNFIXED", "deps/v8/third_party/zlib": "UNFIXED"})
        # nghttp2: a version rule of the CNA puts the embedded 1.69.0 affected; the Wolfi has 1.71.0.
        self.assertEqual(self.only("CVE-2026-58055")["basis"], "CNA VulnCheck: 1.69.0 affected (version rule)")

    def test_unproven_fixes_never_count_as_fixed(self) -> None:
        unfixed = set(self.evidence["unfixed_known_cves"])
        for cve in OPENSSL_SILENT_22:  # the CNA lists the 3.6 (and 4.0) lines only: silence never counts as fixed
            row = next(r for r in self.rows[cve] if r["origin"] == "openssl")
            self.assertEqual(row["decision"], "UNDETERMINED")
            self.assertTrue(row["basis"].startswith("CNA openssl: 3.5.9 unaffected (defaultStatus); the Wolfi fix (3.6."))
            self.assertTrue(row["basis"].endswith("is on another release line and the CNA states nothing explicit "
                                                  "for the 3.5 line"))
        for cve in OPENSSL_UNORDERABLE_22:
            self.assertIn("cannot be ordered against 3.5.9", self.only(cve)["basis"])
        self.assertIn("CNA record state REJECTED", self.only("CVE-2025-23090")["basis"])
        for cve in ("CVE-2024-6923", "CVE-2024-7592"):  # CPython CVEs in the secdb of nodejs-22
            self.assertEqual(self.only(cve)["basis"],
                             "CNA PSF: no product ['node', 'Node.js', 'nodejs']; not in the Node advisories")
        self.assertEqual(states(self.only("CVE-2026-85091")),
                         {"deps/zlib": "UNDETERMINED", "deps/v8/third_party/zlib": "UNDETERMINED"})
        self.assertEqual(states(self.only("CVE-2023-45853")),
                         {"deps/zlib": "NOT_COMPILED", "deps/v8/third_party/zlib": "UNDETERMINED"})
        expected = set(REGRESSIONS_22 + OPENSSL_UNORDERABLE_22 + NODE_UNPROVEN_22 + ZLIB_UNPROVEN_22 + OPENSSL_SILENT_22)
        self.assertEqual(unfixed, expected)
        self.assertEqual(len(unfixed), 13)
        for cve in unfixed:
            self.assertTrue(any(r["decision"] in ("REGRESSION", "UNDETERMINED") for r in self.rows[cve]))

    def test_a_cve_is_carried_only_when_every_origin_that_fixed_it_is_proven(self) -> None:
        fixed, carried = set(self.evidence["baseline"]["fixed_cves"]), set(self.evidence["candidate_fixed_cves"])
        unfixed = set(self.evidence["unfixed_known_cves"])
        self.assertEqual((len(fixed), len(carried)), (141, 131))
        self.assertEqual(carried | unfixed, fixed)
        # Fixed in both OpenSSL lines of the Wolfi: the 4.0 row is proven, the 3.6 row is silent about the 3.5 line.
        both = carried & unfixed
        self.assertEqual(sorted(both), ["CVE-2026-35188", "CVE-2026-42765", "CVE-2026-54876"])
        for cve in both:
            self.assertEqual({(r["origin"], r["decision"]) for r in self.rows[cve]},
                             {("openssl-4.0", "FIXED_IN_OFFICIAL"), ("openssl", "UNDETERMINED")})
        for cve in carried - unfixed:
            for row in self.rows[cve]:
                self.assertEqual(row["decision"], "FIXED_IN_OFFICIAL", row)

    def test_openssl_fixes_of_another_line_count_only_by_a_cna_range_of_the_embedded_line(self) -> None:
        other = [r for r in self.decided["rows"] if r["origin"] == "openssl" and "another release line" in r["basis"]]
        self.assertEqual(len(other), 39)  # the Wolfi fixed them on the 3.6 line; the route embeds 3.5.9
        fixed = [r for r in other if r["decision"] == "FIXED_IN_OFFICIAL"]
        self.assertEqual(sorted({r["id"] for r in other} - {r["id"] for r in fixed}), OPENSSL_SILENT_22)
        ends = {}
        for row in fixed:  # every one by an affected range of the 3.5 line that ends before 3.5.9
            match = re.search(r"the 3\.5 line: affected 3\.5\.0 to < (3\.5\.[0-9]+)\Z", row["basis"])
            self.assertIsNotNone(match, row["basis"])
            ends[match.group(1)] = ends.get(match.group(1), 0) + 1
        self.assertEqual(ends, {"3.5.5": 12, "3.5.6": 7, "3.5.7": 15, "3.5.8": 1})
        # Fixes of the 3.x line older than 3.5.9 and of the 4.0 line keep the rules of algorithm 2.
        for row in self.decided["rows"]:
            if row["origin"].startswith("openssl") and row not in other:
                self.assertNotIn("release line", row["basis"])

    def test_node_fixes_are_cross_checked_and_brotli_is_decided_by_the_node_advisory(self) -> None:
        node = [r for r in self.decided["rows"] if r["origin"] == "nodejs-22"]
        self.assertEqual(len(node), 28)
        for row in node:
            if row["id"] not in NODE_UNPROVEN_22:
                self.assertEqual(row["decision"], "FIXED_IN_OFFICIAL", row)
                self.assertRegex(row["basis"], r"; (Node advisory \d+: (in patched|22\.23\.5 outside)|not in the Node advisories)")
        brotli = self.only("CVE-2026-111497")
        self.assertEqual((brotli["origin"], brotli["decision"], brotli["official"]), ("brotli", "FIXED_IN_OFFICIAL", "1.1.0"))
        self.assertIn("patched by a Node security release: Node advisory 204: in patched ^22.23.4", brotli["basis"])

    def test_wolfi_entries_declared_not_affected_are_not_fixes(self) -> None:
        declared = {r["id"] for r in self.decided["wolfi_declared_not_affected"]}
        self.assertTrue({"CVE-2025-59466", "CVE-2026-21636", "CVE-2026-22184", "CVE-2023-0466"} <= declared)
        self.assertEqual([r for r in self.decided["rows"] if r["wolfi_fixed_in"] == "0"], [])


def openssl_record(*rules, default="unaffected"):
    return {"cveMetadata": {"state": "PUBLISHED", "assignerShortName": "openssl"},
            "containers": {"cna": {"affected": [{"product": "OpenSSL", "defaultStatus": default,
                                                 "versions": [dict(r, versionType="semver") for r in rules]}]}}}


class ReleaseLineTests(unittest.TestCase):
    """Algorithm 3 (reservation 7178406469): OpenSSL lines are major.minor; across lines of one major only an explicit
    CNA rule for the embedded line decides "fixed"; the other components and the other majors keep algorithm 2."""

    def decide(self, record, wolfi, embedded="3.5.9", width=2, products=("OpenSSL",)):
        return d46._decide_embedded(record, None, "22.23.5", wolfi, products, embedded, width)

    def test_another_line_needs_an_explicit_range_of_the_embedded_line(self) -> None:
        line_36 = {"status": "affected", "version": "3.6.0", "lessThan": "3.6.1"}
        cases = {
            "range of 3.5 ending before": ([line_36, {"status": "affected", "version": "3.5.0", "lessThan": "3.5.5"}],
                                           "FIXED_IN_OFFICIAL"),
            "range of 3.5 ending at the embedded": ([line_36, {"status": "affected", "version": "3.5.0", "lessThan": "3.5.9"}],
                                                    "FIXED_IN_OFFICIAL"),
            "silent about 3.5": ([line_36], "UNDETERMINED"),
            "only a range of 3.4": ([line_36, {"status": "affected", "version": "3.4.0", "lessThan": "3.4.4"}],
                                    "UNDETERMINED"),
            "range of 3.5 holding the embedded": ([line_36, {"status": "affected", "version": "3.5.0", "lessThan": "3.5.10"}],
                                                  "REGRESSION"),
            "inclusive bound at the embedded": ([line_36, {"status": "affected", "version": "3.5.0",
                                                           "lessThanOrEqual": "3.5.9"}], "REGRESSION"),
        }
        for name, (rules, decision) in cases.items():
            with self.subTest(case=name):
                decided = self.decide(openssl_record(*rules), "3.6.1-r0")
                self.assertEqual(decided["decision"], decision, decided["basis"])
        explicit = openssl_record({"status": "unaffected", "version": "3.5.9", "lessThan": "3.6.0"}, line_36,
                                  default="affected")
        decided = self.decide(explicit, "3.6.1-r0")
        self.assertEqual(decided["decision"], "FIXED_IN_OFFICIAL")
        self.assertTrue(decided["basis"].endswith("the 3.5 line: 3.5.9 unaffected by a version rule"))
        silent = self.decide(openssl_record(line_36), "3.6.1-r0")
        self.assertIn("states nothing explicit for the 3.5 line", silent["basis"])

    def test_the_order_lock_still_holds_inside_the_embedded_line(self) -> None:
        stated = openssl_record({"status": "affected", "version": "3.5.0", "lessThan": "3.5.5"})
        decided = self.decide(stated, "3.5.12-r0")  # newer than the route on its own line
        self.assertEqual(decided["decision"], "UNDETERMINED")
        self.assertIn("is newer than the route's 3.5.9", decided["basis"])
        self.assertIsNotNone(d46._order_lock("3.5.12-r0", "3.5.9", 2))
        self.assertIsNone(d46._order_lock("3.6.1-r0", "3.5.9", 2))
        self.assertIsNotNone(d46._order_lock("3.6.1-r0", "3.5.9", 1))  # algorithm 2, still the rule of the others

    def test_other_majors_and_other_components_keep_algorithm_2(self) -> None:
        only_40 = openssl_record({"status": "affected", "version": "4.0.0", "lessThan": "4.0.2"})
        self.assertEqual(self.decide(only_40, "4.0.2-r0")["decision"], "FIXED_IN_OFFICIAL")  # never under the lock
        self.assertIsNone(d46._other_line("4.0.2-r0", "3.5.9", 2))
        nghttp2 = {"cveMetadata": {"state": "PUBLISHED", "assignerShortName": "t"},
                   "containers": {"cna": {"affected": [{"product": "nghttp2", "defaultStatus": "unaffected",
                                                        "versions": [{"status": "affected", "version": "1.70.0",
                                                                      "lessThan": "1.71.0", "versionType": "semver"}]}]}}}
        decided = self.decide(nghttp2, "1.71.0-r0", embedded="1.69.0", width=1, products=("nghttp2",))
        self.assertEqual(decided["decision"], "UNDETERMINED")
        self.assertIn("newer than the route's 1.69.0", decided["basis"])
        self.assertEqual({u: {o: c["line"] for o, c in d46.UNITS[u]["embedded"].items()} for u in d46.UNITS},
                         {"nodejs24": {"openssl-4.0": 2, "brotli": 1, "c-ares": 1, "libuv": 1, "nghttp2": 1, "icu": 1,
                                       "zlib": 1},
                          "nodejs22": {"openssl": 2, "openssl-4.0": 2, "brotli": 1, "c-ares": 1, "libuv": 1,
                                       "nghttp2": 1, "icu": 1, "zlib": 1}})

    def test_a_cve_named_by_two_node_advisories_is_never_decided(self) -> None:
        def twice(cve):
            def change(d):
                first = next(e for e in d.values() if cve in e.get("cve", []))
                d["9999"] = {**first, "patched": "^0.0.1"}
            return edit_json("nodejs/security-wg-core.json", change)
        rows = rows_after(twice("CVE-2026-111497"))  # brotli, fixed by a Node security release
        self.assertEqual(rows["CVE-2026-111497"]["decision"], "UNDETERMINED")
        self.assertIn("two Node advisories name this CVE (204, 9999)", rows["CVE-2026-111497"]["basis"])
        rows = rows_after(twice("CVE-2026-21637"))  # Node itself
        self.assertEqual(rows["CVE-2026-21637"]["decision"], "UNDETERMINED")
        self.assertIn("two Node advisories name this CVE", rows["CVE-2026-21637"]["basis"])


def copy_sources_22() -> tuple[tempfile.TemporaryDirectory, Path]:
    tmp = tempfile.TemporaryDirectory(prefix="d46-sources-22-")
    target = Path(tmp.name) / "d46-sources"
    shutil.copytree(SOURCES_22, target)
    return tmp, target


class ExceptionTests(unittest.TestCase):
    """EXCECOES.json (resposta da coordenação por mensagem, 26/11): two reasons, checked against the captured record;
    never a REGRESSION or a decided row; anything that does not hold is RESULT FAIL."""

    REJECTED = {"id": "CVE-2025-23090", "origin": "nodejs-22", "wolfi_fixed_in": "22.13.1-r0", "reason": "cna-rejected",
                "note": "test"}
    CPYTHON = {"id": "CVE-2024-6923", "origin": "nodejs-22", "wolfi_fixed_in": "22.21.1-r1",
               "reason": "foreign-product", "note": "test"}

    def evidence_with(self, exceptions, change=None):
        tmp, root = copy_sources_22()
        with tmp:
            (root / d46.EXCEPTIONS).write_text(json.dumps({"schema": 1, "exceptions": exceptions}))
            if change:
                change(root)
            d46.write_manifest(root)
            src = d46.Sources(root)
            rows = d46.decide(src, ROOT, UNIT_22)["rows"]
            return rows, json.loads(d46.recalcular(src, ROOT, UNIT_22))

    def refused(self, exceptions, pattern, change=None):
        with self.assertRaisesRegex(d46.EvidenceError, pattern):
            self.evidence_with(exceptions, change)

    def test_a_declared_exception_that_holds_leaves_the_baseline(self) -> None:
        rows, evidence = self.evidence_with([self.REJECTED, self.CPYTHON])
        excepted = {r["id"]: r for r in rows if r["decision"] == "EXCEPTED"}
        self.assertEqual(sorted(excepted), ["CVE-2024-6923", "CVE-2025-23090"])
        self.assertTrue(excepted["CVE-2025-23090"]["basis"].startswith(
            "declared exception cna-rejected: the CNA record is REJECTED; cna/CVE-2025-23090.json sha256 "))
        self.assertIn("declared exception foreign-product: the CNA names ['CPython']", excepted["CVE-2024-6923"]["basis"])
        for cve in excepted:
            self.assertNotIn(cve, evidence["baseline"]["fixed_cves"])
            self.assertNotIn(cve, evidence["unfixed_known_cves"])
        committed = json.loads(EVIDENCE_22.read_text())
        self.assertEqual(set(committed["unfixed_known_cves"]) - set(evidence["unfixed_known_cves"]), set(excepted))
        self.assertNotEqual(evidence["sources_manifest_sha256"], committed["sources_manifest_sha256"])
        self.assertFalse((SOURCES_22 / d46.EXCEPTIONS).exists())  # no real exception is declared yet

    def test_an_exception_that_does_not_hold_fails_closed(self) -> None:
        def into_the_node_index(root: Path) -> None:
            edit_json("nodejs/security-wg-core.json", lambda d: d.__setitem__("9999", {"cve": ["CVE-2024-6923"]}))(root)
            origins = json.loads((root / "ORIGENS.json").read_text())
            origins["files"]["nodejs/security-wg-core.json"]["original_sha256"] = "0" * 64  # a cut, not a full copy
            (root / "ORIGENS.json").write_bytes(d46.dump(origins))
        cases = {
            "rejected reason on a published record": ([{**self.CPYTHON, "reason": "cna-rejected"}], "does not hold"),
            "foreign product on an OpenSSL record": ([{"id": "CVE-2026-28386", "origin": "openssl",
                                                       "wolfi_fixed_in": "3.6.2-r0", "reason": "foreign-product",
                                                       "note": "test"}], "does not hold"),
            "a regression": ([{"id": "CVE-2026-27171", "origin": "zlib", "wolfi_fixed_in": "1.3.2-r0",
                               "reason": "foreign-product", "note": "test"}], "only an undetermined row"),
            "a decided row": ([{"id": "CVE-2026-111497", "origin": "brotli", "wolfi_fixed_in": "1.2.0-r7",
                                "reason": "foreign-product", "note": "test"}], "only an undetermined row"),
            "no such row": ([{**self.REJECTED, "wolfi_fixed_in": "22.13.1-r9"}], "names no single row"),
            "twice": ([self.REJECTED, self.REJECTED], "names no single row, or twice"),
            "another reason": ([{**self.REJECTED, "reason": "accepted-risk"}], "malformed exception"),
            "an extra key": ([{**self.REJECTED, "approved": "yes"}], "malformed exception"),
            "an empty note": ([{**self.REJECTED, "note": ""}], "malformed exception"),
        }
        for name, (exceptions, pattern) in cases.items():
            with self.subTest(case=name):
                self.refused(exceptions, pattern)
        with self.subTest(case="named by the Node index"):
            self.refused([self.CPYTHON], "does not hold", into_the_node_index)
        with self.subTest(case="not schema 1"):
            tmp, root = copy_sources_22()
            with tmp:
                (root / d46.EXCEPTIONS).write_text(json.dumps({"schema": 2, "exceptions": []}))
                d46.write_manifest(root)
                with self.assertRaisesRegex(d46.EvidenceError, "not schema 1"):
                    d46.decide(d46.Sources(root), ROOT, UNIT_22)

    def test_the_declaration_is_never_an_official_source(self) -> None:
        tmp, root = copy_sources_22()
        with tmp:
            (root / d46.EXCEPTIONS).write_text(json.dumps({"schema": 1, "exceptions": []}))
            origins = json.loads((root / "ORIGENS.json").read_text())
            origins["files"][d46.EXCEPTIONS] = dict(next(iter(origins["files"].values())))
            (root / "ORIGENS.json").write_bytes(d46.dump(origins))
            d46.write_manifest(root)
            with self.assertRaisesRegex(d46.EvidenceError, "a declaration, not a source"):
                d46.Sources(root)
            (root / d46.EXCEPTIONS).unlink()  # outside MANIFEST it is refused as any other stray file
            d46.write_manifest(root)
        tmp, root = copy_sources_22()
        with tmp:
            (root / d46.EXCEPTIONS).write_text(json.dumps({"schema": 1, "exceptions": []}))
            with self.assertRaisesRegex(d46.EvidenceError, "files and MANIFEST differ"):
                d46.Sources(root)


class TrustedCheckoutTests(unittest.TestCase):
    """The REPO_ROOT argument may be a candidate tree read as data (the coverage_evidence class of #218): the code
    of tools/wolfi_monitor and the pinned Wolfi key always come from the checkout this tool runs from."""

    def test_the_trusted_root_is_the_checkout_of_the_tool(self) -> None:
        self.assertEqual(d46.TRUST_ROOT, ROOT)
        module = d46._trusted_module("tools.wolfi_monitor.apkindex")
        self.assertTrue(Path(module.__file__).resolve().is_relative_to(ROOT))

    def test_a_module_loaded_from_elsewhere_is_refused(self) -> None:
        import types
        fake = types.ModuleType("tools.wolfi_monitor.apkindex")
        fake.__file__ = "/candidate/tools/wolfi_monitor/apkindex.py"
        with mock.patch.dict(sys.modules, {"tools.wolfi_monitor.apkindex": fake}):
            with self.assertRaisesRegex(d46.EvidenceError, "not from the trusted checkout"):
                d46._trusted_module("tools.wolfi_monitor.apkindex")

    def test_the_wolfi_key_and_code_never_come_from_the_data_root(self) -> None:
        apkindex = d46._trusted_module("tools.wolfi_monitor.apkindex")
        trusted_key = (ROOT / d46.WOLFI_KEY).read_bytes()
        seen = []

        def verify(raw, parsed, key):
            seen.append(key)
            return {"verified": False, "reason": "stop here"}

        with tempfile.TemporaryDirectory() as name:
            data = Path(name)
            (data / "tools/wolfi_monitor").mkdir(parents=True)
            (data / "tools/wolfi_monitor/__init__.py").write_text("raise SystemExit('candidate code ran')\n")
            (data / "tools/wolfi_monitor/apkindex.py").write_text("raise SystemExit('candidate code ran')\n")
            (data / d46.WOLFI_KEY).parent.mkdir(parents=True)
            (data / d46.WOLFI_KEY).write_text("-----BEGIN PUBLIC KEY-----\nnot the pinned key\n-----END PUBLIC KEY-----\n")
            with mock.patch.object(apkindex, "read", return_value={}), mock.patch.object(apkindex, "verify", verify):
                with self.assertRaisesRegex(d46.EvidenceError, "stop here"):
                    d46._wolfi_selection({"x86_64": b"", "aarch64": b""}, d46.UNITS[UNIT]["closure"])
        self.assertEqual(seen, [trusted_key.decode()])
        # A data root with its own tools/ and key changes nothing in a verification of the real evidence.
        with tempfile.TemporaryDirectory() as name:
            data = Path(name)
            shutil.copytree(ROOT / "pipeline/release/nodejs24", data / "pipeline/release/nodejs24")
            (data / "tools/wolfi_monitor").mkdir(parents=True)
            (data / "tools/wolfi_monitor/apkindex.py").write_text("raise SystemExit('candidate code ran')\n")
            code, out = run("verificar", str(SOURCES), str(data), str(EVIDENCE), "--json")
        self.assertEqual((code, json.loads(out)["code"]), (0, "reproduced"))


class VerificarJsonTests(unittest.TestCase):
    """verificar --json for the #218 verifier: one closed line; exit 0 only when the evidence is reproduced."""

    KEYS = ["algorithm", "code", "differences", "evidence_sha256", "regressions", "result", "sources_manifest_sha256",
            "unfixed_known_cves", "unit", "version"]

    def doc(self, *args):
        code, out = run("verificar", *map(str, args), "--json")
        self.assertEqual(out.count("\n"), 1, out)
        doc = json.loads(out)
        self.assertEqual(sorted(doc), self.KEYS)
        self.assertEqual(out, json.dumps(doc, sort_keys=True, separators=(",", ":")) + "\n")
        return code, doc

    def test_both_evidences_are_reproduced_and_list_their_regressions(self) -> None:
        code, doc = self.doc(SOURCES, ROOT, EVIDENCE)
        self.assertEqual((code, doc["result"], doc["code"]), (0, "PASS", "reproduced"))
        self.assertEqual(doc["evidence_sha256"], hashlib.sha256(EVIDENCE.read_bytes()).hexdigest())
        self.assertEqual((doc["unit"], doc["version"], doc["algorithm"]), (UNIT, "24.22.3", d46.ALGORITHM))
        self.assertEqual(doc["regressions"], REGRESSIONS)
        self.assertEqual(doc["unfixed_known_cves"], json.loads(EVIDENCE.read_text())["unfixed_known_cves"])
        code, doc = self.doc(SOURCES_22, ROOT, EVIDENCE_22, "--unit", UNIT_22)
        self.assertEqual((code, doc["code"], doc["regressions"]), (0, "reproduced", REGRESSIONS_22))

    def test_a_reproduction_is_the_only_success(self) -> None:
        data = bytearray(EVIDENCE.read_bytes())
        at = data.index(b'"sources_manifest_sha256": "') + len(b'"sources_manifest_sha256": "')
        data[at:at + 1] = b"0" if data[at:at + 1] != b"0" else b"1"
        with tempfile.TemporaryDirectory() as name:
            forged = Path(name) / "non-regression.json"
            forged.write_bytes(bytes(data))  # same size, one byte changed
            code, doc = self.doc(SOURCES, ROOT, forged)
            self.assertEqual((code, doc["result"], doc["code"]), (1, "FAIL", "differs"))
            self.assertEqual(doc["evidence_sha256"], hashlib.sha256(EVIDENCE.read_bytes()).hexdigest())
            code, doc = self.doc(SOURCES, ROOT, Path(name) / "absent.json")
            self.assertEqual((code, doc["code"]), (1, "evidence-missing"))
            code, doc = self.doc(Path(name) / "no-sources", ROOT, EVIDENCE)
            self.assertEqual((code, doc["code"]), (1, "sources-missing"))
        tmp, root = copy_sources()
        with tmp:
            (root / "cna/CVE-2026-27171.json").write_text("{}")
            code, doc = self.doc(root, ROOT, EVIDENCE)
        self.assertEqual((code, doc["code"]), (1, "sources"))
        self.assertIn("differs from MANIFEST", doc["differences"][0])


class SourcesIntegrityTests(unittest.TestCase):
    def refused(self, change, pattern: str, sealed: bool = False) -> None:
        tmp, root = copy_sources()
        with tmp:
            change(root)
            if sealed:
                d46.write_manifest(root)
            with self.assertRaisesRegex(d46.EvidenceError, pattern):
                d46.Sources(root)
            code, out = run("verificar", str(root), str(ROOT), str(EVIDENCE))
            self.assertEqual(code, 1)
            self.assertTrue(out.startswith("RESULT FAIL sources:"), out)

    def test_every_source_file_must_match_the_manifest(self) -> None:
        cna = "cna/CVE-2026-85091.json"
        self.refused(lambda root: (root / cna).write_bytes((root / cna).read_bytes() + b" "), "differs from MANIFEST")
        self.refused(lambda root: (root / "cna/extra.json").write_text("{}"), "files and MANIFEST differ")
        self.refused(lambda root: (root / "zlib/df84af25dc1942490e1d1c899a07619152a46148.patch").unlink(),
                     "files and MANIFEST differ")

    def test_links_are_refused_anywhere(self) -> None:
        core = "nodejs/security-wg-core.json"
        self.refused(lambda root: (root / core).unlink() or os.symlink(SOURCES / core, root / core), "symbolic link")
        self.refused(lambda root: shutil.rmtree(root / "zlib") or os.symlink(SOURCES / "zlib", root / "zlib"),
                     "symbolic link")

        def manifest_link(root: Path) -> None:
            shutil.move(root / "MANIFEST", root.parent / "MANIFEST.out")
            os.symlink(root.parent / "MANIFEST.out", root / "MANIFEST")
        self.refused(manifest_link, "MANIFEST is not a regular file")
        with tempfile.TemporaryDirectory() as name:
            link = Path(name) / "sources"
            os.symlink(SOURCES, link)
            with self.assertRaisesRegex(d46.EvidenceError, "not a real directory"):
                d46.Sources(link)

    def test_manifest_lines_cannot_leave_the_sources(self) -> None:
        def traversal(root: Path) -> None:
            with (root / "MANIFEST").open("a") as f:
                f.write(f"{'0' * 64}  ../outside.json\n")
        self.refused(traversal, "malformed MANIFEST line")

    def test_origins_are_official_dated_and_full_copies(self) -> None:
        rel = "cna/CVE-2026-35189.json"

        def origin(key, value):
            return edit_json("ORIGENS.json", lambda d: d["files"][rel].update({key: value}))
        self.refused(origin("captured_at", "2099-01-01T00:00:00Z"), "is in the future", sealed=True)
        self.refused(origin("captured_at", "2026-11-25"), "is not a UTC instant", sealed=True)
        self.refused(edit_json("ORIGENS.json", lambda d: d["files"][rel].update(
            started_at="2026-11-25T03:00:02Z", captured_at="2026-11-25T03:00:01Z")),
            "captured before the request started", sealed=True)
        self.refused(origin("url", "https://mirror.example/cve.json"), "not an official https source", sealed=True)
        self.refused(origin("url", "http://cveawg.mitre.org/api/cve/CVE-2026-35189"), "not an official https source",
                     sealed=True)
        self.refused(lambda root: (root / rel).write_bytes((root / rel).read_bytes() + b" "),
                     "a full copy that differs from its original", sealed=True)
        self.refused(edit_json("ORIGENS.json", lambda d: d["files"].pop(rel)), "sources without an origin", sealed=True)

    def test_a_cna_record_dated_after_its_capture_is_refused(self) -> None:
        def late(root: Path) -> None:
            edit_json("cna/CVE-2026-35189.json", lambda d: d["cveMetadata"].update(
                dateUpdated="2026-11-25T03:00:05.000Z"))(root)
            edit_json("ORIGENS.json", lambda d: d["files"]["cna/CVE-2026-35189.json"].update(
                started_at="2026-11-25T03:00:00Z", captured_at="2026-11-25T03:00:01Z"))(root)
            seal(root)
        tmp, root = copy_sources()
        with tmp:
            late(root)
            with self.assertRaisesRegex(d46.EvidenceError, "dateUpdated .* is after its capture"):
                d46.decide(d46.Sources(root), ROOT, UNIT)

    def test_the_apkindex_cut_is_exactly_the_closure(self) -> None:
        def stray(root: Path) -> None:
            path = root / "wolfi/apkindex-x86_64.txt"
            path.write_text(path.read_text() + "\nP:stray\nV:1.0-r0\no:stray\nC:Q1AAAAAAAAAAAAAAAAAAAAAAAAAAA=\n")
            seal(root)

        def other_version(root: Path) -> None:
            path = root / "wolfi/apkindex-aarch64.txt"
            path.write_text(path.read_text().replace("V:24.22.3-r2", "V:24.22.3-r1", 1))
            seal(root)
        for change, pattern in ((stray, "not exactly the closure"), (other_version, "version differs between")):
            tmp, root = copy_sources()
            with tmp:
                change(root)
                with self.assertRaisesRegex(d46.EvidenceError, pattern):
                    d46.recalcular(d46.Sources(root), ROOT, UNIT)

    def test_a_changed_evidence_file_fails_verification(self) -> None:
        with tempfile.TemporaryDirectory() as name:
            doc = json.loads(EVIDENCE.read_text())
            doc["unfixed_known_cves"] = []
            doc["candidate_fixed_cves"] = sorted(doc["baseline"]["fixed_cves"])
            forged = Path(name) / "non-regression.json"
            forged.write_bytes(d46.dump(doc))
            code, out = run("verificar", str(SOURCES), str(ROOT), str(forged))
            self.assertEqual(code, 1)
            self.assertIn("evidence-differs", out)

    def test_an_evidence_of_the_same_size_with_one_byte_changed_fails_verification(self) -> None:
        # M26 of the round 2 review 2 of #271: the comparison is by bytes, never by size.
        data = bytearray(EVIDENCE.read_bytes())
        at = data.index(b'"sources_manifest_sha256": "') + len(b'"sources_manifest_sha256": "')
        data[at:at + 1] = b"0" if data[at:at + 1] != b"0" else b"1"
        with tempfile.TemporaryDirectory() as name:
            forged = Path(name) / "non-regression.json"
            forged.write_bytes(bytes(data))
            self.assertEqual(len(bytes(data)), EVIDENCE.stat().st_size)
            code, out = run("verificar", str(SOURCES), str(ROOT), str(forged))
        self.assertEqual((code, out.startswith("RESULT FAIL evidence-differs")), (1, True), out)

    def test_every_failure_ends_in_one_result_line(self) -> None:
        with tempfile.TemporaryDirectory() as name:
            code, out = run("verificar", str(SOURCES), str(ROOT), str(Path(name) / "absent.json"))
        self.assertEqual((code, out.count("\n"), out.startswith("RESULT FAIL internal: FileNotFoundError")),
                         (1, 1, True), out)
        code, out = run("recalcular", str(SOURCES), str(ROOT), "--unit", "nodejs26")
        self.assertEqual((code, out), (1, "RESULT FAIL sources: no D46 policy for unit 'nodejs26'\n"))
        code, out = run("recalcular", str(SOURCES), str(ROOT), "--unit", "nodejs22")  # sources of another unit
        self.assertEqual((code, out), (1, "RESULT FAIL sources: the sources do not name this unit and a release of its PINS\n"))


class CveRecordTests(unittest.TestCase):
    @staticmethod
    def record(*entries, state="PUBLISHED"):
        return {"cveMetadata": {"state": state, "assignerShortName": "t"},
                "containers": {"cna": {"affected": list(entries)}}}

    @staticmethod
    def rule(status, version, **bound):
        return {"status": status, "version": version, "versionType": "semver", **bound}

    def state(self, record, version="3.5.9", products=("OpenSSL",)):
        result = d46.cna_state(record, products, version)
        return result[0], result[2]

    def test_matched_rules_and_default_follow_cve5(self) -> None:
        entry = {"product": "OpenSSL", "versions": [self.rule("affected", "3.5.0", lessThan="3.5.9")]}
        self.assertEqual(self.state(self.record(entry)), (None, "silent"))
        self.assertEqual(self.state(self.record(entry), "3.5.8"), (True, "rule"))
        self.assertEqual(self.state(self.record({**entry, "defaultStatus": "unaffected"})), (False, "default"))
        self.assertEqual(self.state(self.record({**entry, "defaultStatus": "affected"})), (True, "default"))
        self.assertEqual(self.state(self.record({**entry, "defaultStatus": "unknown"})), (None, "ambiguous"))
        unaffected = {"product": "OpenSSL", "defaultStatus": "affected",
                      "versions": [self.rule("unaffected", "3.5.9", lessThan="3.6.0")]}
        self.assertEqual(self.state(self.record(unaffected)), (False, "rule"))

    def test_ambiguous_records_never_decide_fixed(self) -> None:
        base = {"product": "OpenSSL", "defaultStatus": "unaffected"}
        cases = {
            "unknown rule": self.record({**base, "versions": [self.rule("unknown", "3.5.0", lessThan="3.6.0")]}),
            "versions []": self.record({**base, "versions": []}),
            "no versions": self.record(dict(base)),
            "mixed": self.record({**base, "versions": [self.rule("affected", "3.5.0", lessThan="3.6.0"),
                                                       self.rule("unaffected", "3.5.9", lessThan="3.6.0")]}),
            "two entries disagree": self.record(
                {**base, "versions": [self.rule("unaffected", "3.5.0", lessThan="3.6.0")]},
                {**base, "versions": [self.rule("affected", "3.5.0", lessThan="3.6.0")]}),
            "platforms": self.record({**base, "platforms": ["Windows"],
                                      "versions": [self.rule("unaffected", "3.5.0", lessThan="3.6.0")]}),
            "status other": self.record({**base, "versions": [self.rule("fixed", "3.5.0", lessThan="3.6.0")]}),
            "two bounds": self.record({**base, "versions": [self.rule("unaffected", "3.5.0", lessThan="3.6.0",
                                                                      lessThanOrEqual="3.6.0")]}),
            "unordered bound": self.record({**base, "versions": [self.rule("unaffected", "3.5.0", lessThan="3.x")]}),
            "letter at the same prefix": self.record({**base, "versions": [self.rule("unaffected", "3.5.9a")]}),
            "rejected": self.record({**base, "versions": [self.rule("unaffected", "3.5.9")]}, state="REJECTED"),
            "changes": self.record({**base, "versions": [dict(self.rule("unaffected", "3.5.0", lessThan="3.6.0"),
                                                              changes=[{"at": "3.5.5", "status": "affected"}])]}),
        }
        for name, record in cases.items():
            with self.subTest(case=name):
                self.assertEqual(self.state(record), (None, "ambiguous"))
        self.assertEqual(self.state(self.record({**base, "versions": [self.rule("unaffected", "3.5.9")]}), "3.5.9-DEV"),
                         (None, "ambiguous"))

    def test_version_bounds(self) -> None:
        entry = lambda *rules: self.record({"product": "c-ares", "versions": list(rules)})  # noqa: E731
        github = entry({"status": "affected", "version": ">= 1.45.0, < 1.48.0"})
        self.assertEqual(self.state(github, "1.47.9", ("c-ares",)), (True, "rule"))
        self.assertEqual(self.state(github, "1.48.0", ("c-ares",)), (None, "silent"))
        letters = entry(self.rule("affected", "1.1.1", lessThan="1.1.1zh"))
        self.assertEqual(self.state(letters, "3.5.9", ("c-ares",)), (None, "silent"))
        self.assertEqual(self.state(letters, "1.1.1", ("c-ares",)), (None, "ambiguous"))
        line = entry(self.rule("affected", "4.0", lessThan="4.*"))
        self.assertEqual(self.state(line, "4.9.1", ("c-ares",)), (True, "rule"))
        self.assertEqual(self.state(line, "5.0.0", ("c-ares",)), (None, "silent"))
        self.assertEqual(d46.compare((1, 2), "1.2.0"), 0)
        self.assertIsNone(d46.compare((1, 1, 1), "1.1.1zh"))

    def test_node_advisory_ranges(self) -> None:
        entry = {"_id": "1", "vulnerable": "20.x || 22.x || 24.x", "patched": "^22.23.4 || ^24.22.1 || ^26.12.1"}
        self.assertEqual(d46.node_patched(entry, "24.22.3")[0], True)
        self.assertEqual(d46.node_patched(entry, "24.22.0")[0], False)
        self.assertEqual(d46.node_patched({**entry, "vulnerable": "18.x || 20.x"}, "24.22.0")[0], True)
        self.assertIsNone(d46.node_patched({**entry, "patched": "see advisory"}, "24.22.3")[0])
        self.assertIsNone(d46.node_patched({**entry, "vulnerable": None}, "24.22.3")[0])
        self.assertIsNone(d46.node_patched(None, "24.22.3")[0])

    def test_aliases_resolve_to_one_cve_only(self) -> None:
        osv = {"id": "GHSA-aaaa-bbbb-cccc", "aliases": ["CVE-2026-1111"]}
        github = {"ghsa_id": "GHSA-dddd-eeee-ffff", "cve_id": "CVE-2026-2222",
                  "identifiers": [{"type": "GHSA", "value": "GHSA-dddd-eeee-ffff"}]}
        two = {"id": "GHSA-gggg-hhhh-iiii", "aliases": ["CVE-2026-3333", "CVE-2026-4444"]}
        self.assertEqual(d46.alias_map([osv, github, two]),
                         {"GHSA-aaaa-bbbb-cccc": "CVE-2026-1111", "GHSA-dddd-eeee-ffff": "CVE-2026-2222"})
        disagree = {"id": "GHSA-aaaa-bbbb-cccc", "aliases": ["CVE-2026-5555"]}
        self.assertEqual(d46.alias_map([osv, disagree]), {})


class DecisionMechanismTests(unittest.TestCase):
    def test_the_upstream_release_rule_needs_an_orderable_version_on_the_same_line(self) -> None:
        silent = None
        self.assertEqual(d46._decide_embedded(silent, None, "24.22.3", "1.19.1-r0", ("c-ares",), "1.34.9")["decision"],
                         "FIXED_IN_OFFICIAL")
        for wolfi, embedded in (("1.19.1-r1", "1.34.9"), ("2.0.0-r0", "1.34.9"), ("0.9.0-r0", "1.34.9"),
                                ("1.19.1-r0", "1.34.9-DEV"), ("1.19.1_rc1-r0", "1.34.9")):
            with self.subTest(wolfi=wolfi, embedded=embedded):
                self.assertEqual(d46._decide_embedded(silent, None, "24.22.3", wolfi, ("c-ares",), embedded)["decision"],
                                 "UNDETERMINED")

    def test_an_ambiguous_or_default_affected_cna_blocks_the_upstream_release_rule(self) -> None:
        rule = {"status": "unknown", "version": "1.0.0", "lessThan": "2.0.0", "versionType": "semver"}
        ambiguous = {"cveMetadata": {"state": "PUBLISHED", "assignerShortName": "t"},
                     "containers": {"cna": {"affected": [{"product": "c-ares", "versions": [rule]}]}}}
        default_affected = json.loads(json.dumps(ambiguous))
        default_affected["containers"]["cna"]["affected"][0].update(
            defaultStatus="affected", versions=[{**rule, "status": "affected", "lessThan": "1.19.1"}])
        for name, record in (("ambiguous", ambiguous), ("default affected", default_affected)):
            with self.subTest(record=name):
                decided = d46._decide_embedded(record, None, "24.22.3", "1.19.1-r0", ("c-ares",), "1.34.9")
                self.assertEqual(decided["decision"], "UNDETERMINED")
        confirmed = json.loads(json.dumps(default_affected))
        confirmed["containers"]["cna"]["affected"][0]["versions"][0]["lessThan"] = "1.35.0"
        self.assertEqual(d46._decide_embedded(confirmed, None, "24.22.3", "1.19.1-r0", ("c-ares",), "1.34.9")["decision"],
                         "REGRESSION")

    def test_every_definition_of_the_guarded_function_needs_the_guard(self) -> None:
        crc = f"{V}/deps/v8/third_party/zlib/crc32.c"
        head = "uLong ZEXPORT crc32_combine_gen64(z_off64_t len2) {"
        # The live definition has the guard first; another definition, built under a flag, does not.
        second = "\n#ifdef OTHER\nuLong ZEXPORT crc32_combine_gen64(z_off64_t len2) {\n    return 1;\n}\n#endif\n"

        def change(root: Path) -> None:
            replace_in(crc, head, f"{head}\n    if (len2 < 0)\n        return 0;")(root)
            (root / crc).write_text((root / crc).read_text() + second)
        rows = rows_after(change)
        self.assertEqual(states(rows["CVE-2026-27171"])["deps/v8/third_party/zlib"], "UNFIXED")
        rows = rows_after(replace_in(crc, head, f"{head}\n    if (len2 < 0)\n        return 0;"))
        self.assertEqual(states(rows["CVE-2026-27171"])["deps/v8/third_party/zlib"], "FIXED")

    def test_a_wolfi_fix_newer_than_the_route_is_never_fixed(self) -> None:
        rows = rows_after(edit_json("wolfi/secdb-closure.json", lambda d: (
            [ids.remove("CVE-2026-21637") for ids in d["nodejs-24"].values() if "CVE-2026-21637" in ids],
            d["nodejs-24"].setdefault("24.23.0-r0", []).append("CVE-2026-21637"))))
        self.assertEqual(rows["CVE-2026-21637"]["decision"], "UNDETERMINED")
        self.assertIn("newer than the route's 24.22.3", rows["CVE-2026-21637"]["basis"])

    def test_node_cna_and_node_advisory_are_cross_checked(self) -> None:
        def advisory(cve, **values):
            return edit_json("nodejs/security-wg-core.json",
                             lambda d: [e.update(values) for e in d.values() if cve in e.get("cve", [])])
        rows = rows_after(advisory("CVE-2026-21637", patched="^20.20.0 || ^22.22.0 || ^24.23.0"))
        self.assertEqual(rows["CVE-2026-21637"]["decision"], "UNDETERMINED")
        rows = rows_after(advisory("CVE-2026-111497", patched="^22.23.4 || ^24.22.4 || ^26.12.1"))
        self.assertEqual(rows["CVE-2026-111497"]["decision"], "REGRESSION")
        rows = rows_after(advisory("CVE-2026-111497", patched="later"))
        self.assertEqual(rows["CVE-2026-111497"]["decision"], "UNDETERMINED")

    def test_the_post_fix_code_in_the_v8_copy_clears_its_regression(self) -> None:
        rows = rows_after(replace_in(f"{V}/deps/v8/third_party/zlib/crc32.c",
                                     "uLong ZEXPORT crc32_combine_gen64(z_off64_t len2) {",
                                     "uLong ZEXPORT crc32_combine_gen64(z_off64_t len2) {\n    if (len2 < 0)\n        return 0;"))
        self.assertEqual(rows["CVE-2026-27171"]["decision"], "FIXED_IN_OFFICIAL")

    def test_code_in_comments_or_disabled_blocks_is_not_the_fix(self) -> None:
        crc = f"{V}/deps/v8/third_party/zlib/crc32.c"
        head = "uLong ZEXPORT crc32_combine_gen64(z_off64_t len2) {"
        for body in ("/* if (len2 < 0) return 0; */", "// if (len2 < 0) return 0;",
                     "#if 0\n    if (len2 < 0)\n        return 0;\n#endif"):
            with self.subTest(body=body):
                rows = rows_after(replace_in(crc, head, f"{head}\n    {body}"))
                self.assertEqual(states(rows["CVE-2026-27171"])["deps/v8/third_party/zlib"], "UNFIXED")
        fixed = ("            if (ret == -1) {\n                state->strm.avail_in = 0;\n"
                 "                state->strm.next_in = state->in;\n"
                 "                return state->again ? put - len : 0;\n            }")
        gz = f"{V}/deps/zlib/gzwrite.c"
        pre = "            if (ret == -1)\n                return state->again ? put - len : 0;"
        rows = rows_after(replace_in(gz, pre, f"/*\n{fixed}\n*/\n{pre}"))
        self.assertEqual(states(rows["CVE-2026-85091"])["deps/zlib"], "UNFIXED")
        rows = rows_after(replace_in(gz, pre, fixed))
        self.assertEqual(states(rows["CVE-2026-85091"])["deps/zlib"], "FIXED")
        self.assertEqual(rows["CVE-2026-85091"]["decision"], "UNDETERMINED")  # the V8 copy still has neither

    def test_the_guard_must_be_the_first_statement_outside_preprocessor_conditionals(self) -> None:
        # P2-1 of the unpublished review 1 of f5dfea08 (forwarded by the coordination): dead code is not the fix.
        crc = f"{V}/deps/v8/third_party/zlib/crc32.c"
        head = "uLong ZEXPORT crc32_combine_gen64(z_off64_t len2) {"
        variants = {
            "D03 after a return": "    return x2nmodp(len2, 3);\n    if (len2 < 0)\n        return 0;",
            "D04 inside if (0)": "    if (0) {\n        if (len2 < 0)\n            return 0;\n    }",
            "D05 inside #ifdef": "#ifdef NEVER_DEFINED\n    if (len2 < 0)\n        return 0;\n#endif",
            "in a string": '    (void)"if (len2 < 0) return 0;";',
        }
        for name, body in variants.items():
            with self.subTest(case=name):
                rows = rows_after(replace_in(crc, head, f"{head}\n{body}"))
                self.assertEqual(states(rows["CVE-2026-27171"])["deps/v8/third_party/zlib"], "UNFIXED")
                self.assertEqual(rows["CVE-2026-27171"]["decision"], "REGRESSION")
        # A definition inside a preprocessor conditional never proves the fix, even with the guard first.
        wrapped = replace_in(crc, head, f"#ifdef SOME_BUILD_FLAG\n{head}\n    if (len2 < 0)\n        return 0;")

        def close_after_the_function(root: Path) -> None:
            wrapped(root)
            text = (root / crc).read_text()
            end = text.index("    return x2nmodp(len2, 3);\n}\n", text.index("SOME_BUILD_FLAG")) + len("    return x2nmodp(len2, 3);\n}\n")
            (root / crc).write_text(text[:end] + "#endif\n" + text[end:])
        rows = rows_after(close_after_the_function)
        self.assertEqual(states(rows["CVE-2026-27171"])["deps/v8/third_party/zlib"], "UNFIXED")
        # The guard as the first statement, as in deps/zlib and upstream 1.3.2, is the fix.
        main = (SOURCES / f"{V}/deps/zlib/crc32.c").read_text()
        self.assertIn(f"{head}\n    if (len2 < 0)\n        return 0;", main)

    def test_post_fix_code_counts_only_when_built_and_alone(self) -> None:
        gz = f"{V}/deps/zlib/gzwrite.c"
        patch = (SOURCES / "zlib/df84af25dc1942490e1d1c899a07619152a46148.patch").read_text()
        old_side, new_side = d46._hunk_sides(patch, "gzwrite.c")
        pre = "            if (ret == -1)\n                return state->again ? put - len : 0;"

        def append(code: str, drop_pre: bool):
            def change(root: Path) -> None:
                text = (root / gz).read_text()
                if drop_pre:
                    self.assertIn(pre, text)
                    text = text.replace(pre, "            (void)ret;", 1)
                (root / gz).write_text(text + "\n" + code + "\n")
            return change

        # Post-fix code live, pre-fix code live too: which one runs is not decided.
        rows = rows_after(append(f"static void live_copy(void) {{\n{new_side}\n}}", drop_pre=False))
        self.assertEqual(states(rows["CVE-2026-85091"])["deps/zlib"], "UNDETERMINED")
        # Post-fix code only inside a preprocessor conditional: it may not be built.
        rows = rows_after(append(f"#ifdef NEVER_DEFINED\n{new_side}\n#endif", drop_pre=True))
        self.assertEqual(states(rows["CVE-2026-85091"])["deps/zlib"], "UNDETERMINED")
        # Post-fix code live and the pre-fix code only in a removed #if 0 block: fixed.
        rows = rows_after(append(f"#if 0\n{old_side}\n#endif\nstatic void live_copy(void) {{\n{new_side}\n}}",
                                 drop_pre=True))
        self.assertEqual(states(rows["CVE-2026-85091"])["deps/zlib"], "FIXED")

    def test_post_fix_code_that_cannot_run_is_not_the_fix(self) -> None:
        # P3 of the round 2 reviews of #271: with the pre-fix code removed, the post-fix code after a jump or under
        # if (0) still counted as the fix.
        gz = f"{V}/deps/zlib/gzwrite.c"
        new_side = d46._hunk_sides((SOURCES / "zlib/df84af25dc1942490e1d1c899a07619152a46148.patch").read_text(),
                                   "gzwrite.c")[1]
        pre = "            if (ret == -1)\n                return state->again ? put - len : 0;"

        def appended(body: str):
            def change(root: Path) -> None:
                text = (root / gz).read_text().replace(pre, "            (void)ret;", 1)
                (root / gz).write_text(text + "\nstatic int dead_copy(int x) {\n" + body.replace("@", new_side) + "\n}\n")
            return change
        dead = {
            "after a return": "    return 0;\n@",
            "after a goto": "    goto out;\n@\n    return 1;\n    out:\n    return 0;",
            "inside if (0)": "    if (0) {\n@\n    }",
            "inside if (0) do": "    if (0) do {\n@\n    } while (0);",
            "inside while (0)": "    while (0) {\n@\n    }",
            "right after if (0)": "    if (0)\n@",
        }
        for name, body in dead.items():
            with self.subTest(case=name):
                self.assertEqual(states(rows_after(appended(body))["CVE-2026-85091"])["deps/zlib"], "UNDETERMINED")
        live = {
            "plain": "@",
            "after a conditional return": "    if (x)\n        return 1;\n@",
            "after a return in a nested block": "    if (x) {\n        return 1;\n    }\n@",
            "after a return and a label": "    if (x)\n        goto again;\n    return 0;\n    again:\n@",
            "after a return and a case": "    switch (x) {\n    case 1:\n        return 1;\n    case 2:\n@\n    }",
        }
        for name, body in live.items():
            with self.subTest(case=name):
                self.assertEqual(states(rows_after(appended(body))["CVE-2026-85091"])["deps/zlib"], "FIXED")

    def test_a_copy_without_a_definition_of_the_guarded_function_is_undetermined(self) -> None:
        # R11 of the round 2 review 1 of #271: no definition is neither fixed nor unfixed.
        crc = f"{V}/deps/v8/third_party/zlib/crc32.c"
        rows = rows_after(replace_in(crc, "uLong ZEXPORT crc32_combine_gen64(z_off64_t len2) {",
                                     "uLong ZEXPORT crc32_combine_gen64_elsewhere(z_off64_t len2) {"))
        self.assertEqual(states(rows["CVE-2026-27171"])["deps/v8/third_party/zlib"], "UNDETERMINED")
        self.assertEqual(rows["CVE-2026-27171"]["decision"], "UNDETERMINED")

    def test_every_unexpanded_gyp_form_leaves_absence_unproven(self) -> None:
        # deps/zlib without gzwrite.c in the GN list is NOT_COMPILED; an entry of zlib.gyp that this tool does not
        # expand (the command forms <!@( and >!@( included) may name it: absence is then not proven. The expansion
        # may come after the prefix of the copy, or anywhere in the entry.
        anchor = r'''"\\"zlib\\".*?sources = ")'''
        drop = replace_in(f"{V}/deps/zlib/BUILD.gn", '    "gzwrite.c",\n', '    # "gzwrite.c",\n')
        for entry in ("<!@(ls extra)", ">!@(ls extra)", "<!(ls extra)", "<@(extra_sources)",
                      "<(ZLIB_ROOT)/<!@(ls)", "./>!@(ls)", "<(ZLIB_ROOT)/<(x).c",
                      "foo<!@(ls)", "x.c <!@(ls)", "<!@(ls <!@(echo a))", "<!@(ls"):
            with self.subTest(entry=entry):
                extra = replace_in(f"{V}/deps/zlib/zlib.gyp", anchor, anchor + "',\n            '" + entry)

                def change(root: Path) -> None:
                    drop(root)
                    extra(root)
                rows = rows_after(change)
                zlib = next(c for c in rows["CVE-2026-85091"]["copies"] if c["copy"] == "deps/zlib")
                self.assertEqual(zlib["state"], "UNDETERMINED")
                self.assertIn("does not expand", zlib["basis"])

    def test_an_expansion_after_the_prefix_of_the_v8_copy_leaves_its_list_unresolved(self) -> None:
        gyp = f"{V}/tools/v8_gypfiles/v8.gyp"
        line = "'<(V8_ROOT)/third_party/zlib/crc32.c',"
        for entry in (None, "<(V8_ROOT)/third_party/zlib/<!@(ls)", "<(V8_ROOT)/third_party/zlib/>!@(ls)",
                      "<(V8_ROOT)/third_party/zlib/<(x).c"):
            with self.subTest(entry=entry):
                tmp, root = copy_sources()
                with tmp:
                    if entry:
                        replace_in(gyp, line, line + "\n        '" + entry + "',")(root)
                    seal(root)
                    names, unresolved = d46.compiled_sources(d46.Sources(root), V.removeprefix("node-v"),
                                                             "deps/v8/third_party/zlib")
                self.assertIn("crc32.c", names)
                self.assertEqual(unresolved, entry is not None)

    def test_a_source_list_that_is_not_a_list_of_names_cannot_be_read(self) -> None:
        # gyp keeps names only: an element of another type (in any target), or a 'sources' that is not a list,
        # would be dropped without a word and the list read as whole.
        gyp = f"{V}/deps/zlib/zlib.gyp"
        anchor = r'''"\\"zlib\\".*?sources = ")'''
        drop = replace_in(f"{V}/deps/zlib/BUILD.gn", '    "gzwrite.c",\n', '    # "gzwrite.c",\n')
        cases = {
            "a number in the copy's target": replace_in(gyp, anchor, anchor + "', 42, 'crc32.c"),
            "a nested list in the copy's target": replace_in(gyp, anchor, anchor + "', ['gzwrite.c'], 'crc32.c"),
            "a 'sources' that is a string": replace_in(gyp, "'sources': [ '<(ZLIB_ROOT)/inflate.c' ],",
                                                       "'sources': '<(ZLIB_ROOT)/inflate.c',"),
            "a number in another target": replace_in(gyp, "'sources': [ '<(ZLIB_ROOT)/slide_hash_simd.h' ]",
                                                     "'sources': [ 7 ]"),
        }
        for case, change in cases.items():
            with self.subTest(case=case):
                def both(root: Path) -> None:
                    drop(root)
                    change(root)
                rows = rows_after(both)
                zlib = next(c for c in rows["CVE-2026-85091"]["copies"] if c["copy"] == "deps/zlib")
                self.assertEqual((zlib["state"], zlib["basis"]), ("UNDETERMINED", "the build list of the copy cannot be read"))

    def test_what_target_defaults_or_an_include_may_add_to_a_list_is_read(self) -> None:
        # gyp merges the file's target_defaults into every target, and an included file into the file: a source
        # there is compiled even if no target names it, so neither may leave it NOT_COMPILED.
        gyp = f"{V}/deps/zlib/zlib.gyp"
        top = "{\n  'variables': {\n    'ZLIB_ROOT': '.',"
        drop = replace_in(f"{V}/deps/zlib/BUILD.gn", '    "gzwrite.c",\n', '    # "gzwrite.c",\n')
        cases = {
            "target_defaults names it": ("{\n  'target_defaults': {'sources': ['gzwrite.c']},\n  'variables': {\n    'ZLIB_ROOT': '.',",
                                         "UNFIXED", None),
            "a branch of target_defaults names it": (
                "{\n  'target_defaults': {'conditions': [['OS==\"linux\"', {'sources': ['<(ZLIB_ROOT)/gzwrite.c']}]]},"
                "\n  'variables': {\n    'ZLIB_ROOT': '.',", "UNFIXED", None),
            "target_defaults names another file": ("{\n  'target_defaults': {'sources': ['crc32.c']},\n  'variables': {\n    'ZLIB_ROOT': '.',",
                                                   "NOT_COMPILED", None),
            "the file includes another": ("{\n  'includes': ['extra.gypi'],\n  'variables': {\n    'ZLIB_ROOT': '.',",
                                          "UNDETERMINED", "includes files this tool does not read"),
            "target_defaults in the true branch of a project condition": (
                ("  'conditions': [\n    ['use_system_zlib==0', {",
                 "  'conditions': [\n    ['ZLIB_ROOT==\".\"', {'target_defaults': {'sources': ['gzwrite.c']}}],\n    ['use_system_zlib==0', {"),
                "UNFIXED", None),
            "target_defaults in the else branch of a project condition": (
                ("  'conditions': [\n    ['use_system_zlib==0', {",
                 "  'conditions': [\n    ['ZLIB_ROOT==\"x\"', {}, {'target_defaults': {'sources': ['gzwrite.c']}}],\n    ['use_system_zlib==0', {"),
                "UNFIXED", None),
            "target_defaults in a branch no build takes": (
                ("  'conditions': [\n    ['use_system_zlib==0', {",
                 "  'conditions': [\n    ['ZLIB_ROOT==\"x\"', {'target_defaults': {'sources': ['gzwrite.c']}}],\n    ['use_system_zlib==0', {"),
                "NOT_COMPILED", None),
            "a target includes another": (None, "UNDETERMINED", "includes files this tool does not read"),
        }
        for case, (head, state, why) in cases.items():
            with self.subTest(case=case):
                if head is None:
                    change = replace_in(gyp, "'target_name': 'zlib',", "'target_name': 'zlib',\n          'includes': ['extra.gypi'],")
                elif isinstance(head, tuple):
                    change = replace_in(gyp, *head)
                else:
                    change = replace_in(gyp, top, head)

                def both(root: Path) -> None:
                    drop(root)
                    change(root)
                rows = rows_after(both)
                zlib = next(c for c in rows["CVE-2026-85091"]["copies"] if c["copy"] == "deps/zlib")
                self.assertEqual(zlib["state"], state)
                if why:
                    self.assertIn(why, zlib["basis"])

    def test_build_entries_are_normalized_inside_the_copy(self) -> None:
        gn = f"{V}/deps/zlib/BUILD.gn"
        rows = rows_after(replace_in(gn, '    "gzwrite.c",\n', '    "sub/../gzwrite.c",\n'))
        self.assertEqual(states(rows["CVE-2026-85091"])["deps/zlib"], "UNFIXED")
        rows = rows_after(replace_in(gn, '    "gzwrite.c",\n', '    "../elsewhere/gzwrite.c",\n'))
        self.assertEqual(states(rows["CVE-2026-85091"])["deps/zlib"], "UNDETERMINED")

    def test_build_lists_are_parsed_not_searched(self) -> None:
        gyp = f"{V}/tools/v8_gypfiles/v8.gyp"
        for entry in ('"<(V8_ROOT)/third_party/zlib/crc32.c",', "'<(V8_ROOT)/third_party/zlib/./crc32.c',"):
            with self.subTest(entry=entry):
                rows = rows_after(replace_in(gyp, "'<(V8_ROOT)/third_party/zlib/crc32.c',", entry))
                self.assertEqual(states(rows["CVE-2026-27171"])["deps/v8/third_party/zlib"], "UNFIXED")
        # Out of the v8_zlib target, but v8.gyp has entries this tool does not expand: absence is not proven.
        rows = rows_after(replace_in(gyp, "'<(V8_ROOT)/third_party/zlib/crc32.c',\n", "# '<(V8_ROOT)/third_party/zlib/crc32.c',\n"))
        v8 = next(c for c in rows["CVE-2026-27171"]["copies"] if c["copy"] == "deps/v8/third_party/zlib")
        self.assertEqual(v8["state"], "UNDETERMINED")
        self.assertIn("does not expand", v8["basis"])
        # deps/zlib: out of the GN list the scraper reads and of every list of zlib.gyp: not compiled.
        rows = rows_after(replace_in(f"{V}/deps/zlib/BUILD.gn", '    "gzwrite.c",\n', '    # "gzwrite.c",\n'))
        self.assertEqual(states(rows["CVE-2026-85091"])["deps/zlib"], "NOT_COMPILED")
        self.assertEqual(rows["CVE-2026-85091"]["decision"], "UNDETERMINED")

    def test_the_gn_scraper_emulation_is_pinned_to_its_source(self) -> None:
        rows = rows_after(replace_in(f"{V}/tools/v8_gypfiles/GN-scraper.py", "re.DOTALL)", "re.DOTALL | re.I)"))
        zlib = next(c for c in rows["CVE-2026-27171"]["copies"] if c["copy"] == "deps/zlib")
        self.assertEqual((zlib["state"], zlib["basis"]), ("UNDETERMINED", "the build list of the copy cannot be read"))

    def test_gyp_conditions_take_every_branch_a_build_may_take(self) -> None:
        variables = {"use_system_zlib": 0}
        cond = ["use_system_zlib==0", {"a": 1}, {"b": 2}]
        self.assertEqual(d46._gyp_branches(cond, variables), [{"a": 1}])
        self.assertEqual(d46._gyp_branches(["OS=='linux'", {"a": 1}, {"b": 2}], variables), [{"a": 1}, {"b": 2}])
        self.assertEqual(d46._gyp_branches(["x in ['a', 'b'] or use_system_zlib==0", {"a": 1}], variables), [{"a": 1}])
        with self.assertRaises(d46._GypUnreadable):
            d46._gyp_eval("__import__('os')", variables)
        self.assertIsNone(d46._gyp_sources("{'targets': [", "zlib"))

    def test_the_linked_copy_must_be_the_one_the_binary_reports(self) -> None:
        rows = rows_after(replace_in(f"{V}/deps/zlib/zlib.h", '#define ZLIB_VERSION "1.3.2.1-motley"',
                                     '#define ZLIB_VERSION "1.3.3"'))
        zlib = next(c for c in rows["CVE-2018-25032"]["copies"] if c["copy"] == "deps/zlib")
        self.assertEqual(zlib["state"], "UNDETERMINED")
        self.assertIn("does not name this copy", zlib["basis"])
        rows = rows_after(replace_in(f"{V}/deps/v8/third_party/zlib/zlib.h", '#define ZLIB_VERSION "1.3.0.1-motley"',
                                     '#define ZLIB_VERSION "banana"'))
        self.assertEqual(rows["CVE-2018-25032"]["decision"], "UNDETERMINED")


class CaptureTests(unittest.TestCase):
    """recortar and frescor on a capture built from the sources (the APKINDEX selection is mocked: its signature
    check is the one of tools/wolfi_monitor/apkindex, tested in #215)."""

    def capture(self, into: Path, secdb_change=None) -> Path:
        src = d46.Sources(SOURCES)
        origins = src.origins["files"]
        records = []
        files = into / "files"
        files.mkdir(parents=True)

        def add(label, kind, url, body, finished="2026-11-25T03:15:00.000000Z"):
            (files / label).write_bytes(body)
            records.append({"label": label, "kind": kind, "url": url, "final_url": url, "redirects": [],
                            "started_at": "2026-11-25T03:14:00.000000Z", "finished_at": finished, "outcome": "ok",
                            "status": 200, "sha256": hashlib.sha256(body).hexdigest(), "file": f"files/{label}"})
        for arch in ("x86_64", "aarch64"):
            add(f"apkindex-{arch}", "apkindex", origins[f"wolfi/apkindex-{arch}.txt"]["url"], b"mocked")
        secdb = src.json("wolfi/secdb-closure.json")
        if secdb_change:
            secdb_change(secdb)
        add("secdb", "secdb", origins["wolfi/secdb-closure.json"]["url"],
            json.dumps({"packages": [{"pkg": {"name": k, "secfixes": v}} for k, v in secdb.items()]}).encode())
        for rel, origin in origins.items():
            name = rel.split("/", 1)[1].removesuffix(".json")
            if rel.startswith("cna/"):
                add(f"cve-{name.lower()}", "cna", origin["url"], src.bytes(rel))
            elif rel.startswith(("osv/", "ghsa/")):
                add(f"{rel.split('/')[0]}-{name.lower()}", "alias", origin["url"], src.bytes(rel))
            elif rel.startswith(f"{V}/"):
                add("node-src-" + rel[len(V) + 1:].replace("/", "_").lower(), "node-source", origin["url"], src.bytes(rel))
            elif rel.startswith("zlib/"):
                add("zlib-" + name.removesuffix(".patch"), "fix-commit", origin["url"], src.bytes(rel))
        add("node-security-wg-core", "node-advisories", origins["nodejs/security-wg-core.json"]["url"],
            src.bytes("nodejs/security-wg-core.json"))
        (into / "coleta.json").write_text(json.dumps({"unit": UNIT, "release": "24.22.3", "records": records}))
        return into

    def selection(self):
        src = d46.Sources(SOURCES)
        signatures = {a: src.origins["files"][f"wolfi/apkindex-{a}.txt"]["signature"] for a in ("x86_64", "aarch64")}
        selected = {a: [b + "\n" for b in src.text(f"wolfi/apkindex-{a}.txt").rstrip("\n").split("\n\n")]
                    for a in ("x86_64", "aarch64")}
        return mock.patch.object(d46, "_wolfi_selection", return_value=(signatures, selected))

    def test_recortar_reproduces_the_decisions(self) -> None:
        with tempfile.TemporaryDirectory() as name, self.selection():
            capture = self.capture(Path(name) / "capture")
            out = Path(name) / "sources"
            d46.recortar(capture, ROOT, out, UNIT)
            cut = d46.Sources(out)
            self.assertEqual(cut.origins["files"]["cna/CVE-2026-35189.json"]["captured_at"], "2026-11-25T03:15:00.000000Z")
            again = json.loads(d46.recalcular(cut, ROOT, UNIT))
            base = json.loads(EVIDENCE.read_text())
            mocked = hashlib.sha256(b"mocked").hexdigest()  # the synthetic capture has no original APKINDEX
            for pkg in base["baseline"]["packages"]:
                for entry in pkg["apkindex"].values():
                    entry["index_sha256"] = mocked
            self.assertEqual({k: v for k, v in again.items() if k != "sources_manifest_sha256"},
                             {k: v for k, v in base.items() if k != "sources_manifest_sha256"})
            self.assertEqual(d46.frescor(cut, capture, ROOT, UNIT), [])

    def test_a_newer_secdb_makes_the_evidence_stale(self) -> None:
        with tempfile.TemporaryDirectory() as name, self.selection():
            capture = self.capture(Path(name) / "capture",
                                   lambda d: d["zlib"].setdefault("1.4-r1", []).append("CVE-2026-99999"))
            self.assertEqual(d46.frescor(d46.Sources(SOURCES), capture, ROOT, UNIT),
                             ["secdb fixes of the closure changed"])
            code, out = run("frescor", str(SOURCES), str(capture), str(ROOT))
            self.assertEqual((code, out), (1, "RESULT STALE secdb fixes of the closure changed\n"))

    def test_a_capture_is_checked_before_any_cut(self) -> None:
        with tempfile.TemporaryDirectory() as name, self.selection():
            capture = self.capture(Path(name) / "capture")
            (capture / "files/secdb").write_bytes(b"{}")
            with self.assertRaisesRegex(d46.EvidenceError, "secdb: body differs from coleta.json"):
                d46.recortar(capture, ROOT, Path(name) / "out", UNIT)
        with tempfile.TemporaryDirectory() as name, self.selection():
            capture = self.capture(Path(name) / "capture")
            doc = json.loads((capture / "coleta.json").read_text())
            doc["records"][0]["finished_at"] = "2099-01-01T00:00:00Z"
            (capture / "coleta.json").write_text(json.dumps(doc))
            with self.assertRaisesRegex(d46.EvidenceError, "is in the future"):
                d46.recortar(capture, ROOT, Path(name) / "out", UNIT)


class OriginalsDerivationTests(unittest.TestCase):
    """verificar --originais (#320 review, P2 of 7293940980 and 7293942714): the sources must be the cut of the
    preserved capture, derived again whole by recortar's own derivation, not only the two APKINDEX. A benign change
    to any derived cut, resealed in MANIFEST, is refused; only the declared EXCECOES.json stays outside."""

    capture = CaptureTests.capture
    selection = CaptureTests.selection

    def cut(self, name: str) -> tuple[Path, Path]:
        capture = self.capture(Path(name) / "capture")
        out = Path(name) / "sources"
        d46.recortar(capture, ROOT, out, UNIT)
        return capture, out

    def refused(self, change, pattern: str) -> None:
        with tempfile.TemporaryDirectory() as name, self.selection():
            capture, out = self.cut(name)
            d46.check_originals(d46.Sources(out), capture, ROOT, UNIT)  # the intact cut passes
            change(out)
            d46.write_manifest(out)
            with self.assertRaisesRegex(d46.EvidenceError, pattern):
                d46.check_originals(d46.Sources(out), capture, ROOT, UNIT)

    def test_the_closure_secfixes_are_the_cut_of_the_captured_secdb(self) -> None:
        def drop_a_fix(doc):
            del doc["zlib"][next(iter(doc["zlib"]))]
        self.refused(edit_json("wolfi/secdb-closure.json", drop_a_fix),
                     r"^wolfi/secdb-closure\.json: not the cut of the preserved original$")

    def test_the_node_advisories_are_the_cut_of_the_captured_index(self) -> None:
        def drop_an_entry(doc):
            del doc[next(iter(doc))]
        self.refused(edit_json("nodejs/security-wg-core.json", drop_an_entry),
                     r"^nodejs/security-wg-core\.json: not the cut of the preserved original$")

    def test_the_inventory_is_the_derived_one(self) -> None:
        def extra(root: Path) -> None:
            body = b"{}"
            (root / "cna/CVE-2026-00001.json").write_bytes(body)
            doc = json.loads((root / "ORIGENS.json").read_text())  # with an origin of its own, as a forger would
            doc["files"]["cna/CVE-2026-00001.json"] = {**doc["files"]["cna/CVE-2026-27171.json"],
                                                      "original_sha256": hashlib.sha256(body).hexdigest()}
            (root / "ORIGENS.json").write_bytes(d46.dump(doc))
        self.refused(extra, r"not the cut of the preserved capture: missing \[\], extra \['cna/CVE-2026-00001\.json'\]")

        def missing(root: Path) -> None:
            (root / "zlib").rename(root.parent / "zlib-moved")
            doc = json.loads((root / "ORIGENS.json").read_text())  # and from ORIGENS.json, as a forger would
            doc["files"] = {rel: o for rel, o in doc["files"].items() if not rel.startswith("zlib/")}
            (root / "ORIGENS.json").write_bytes(d46.dump(doc))
        self.refused(missing, r"missing \['zlib/[^']+\.patch'\], extra \[\]")

    def test_origens_is_derived_too(self) -> None:
        def later(root: Path) -> None:
            doc = json.loads((root / "ORIGENS.json").read_text())
            doc["files"]["wolfi/secdb-closure.json"]["captured_at"] = "2026-11-25T03:15:01.000000Z"
            (root / "ORIGENS.json").write_bytes(d46.dump(doc))
        self.refused(later, r"^ORIGENS\.json: not the cut of the preserved original$")

    def test_declared_exceptions_keep_their_own_policy(self) -> None:
        with tempfile.TemporaryDirectory() as name, self.selection():
            capture, out = self.cut(name)
            (out / d46.EXCEPTIONS).write_text("[]\n")
            d46.write_manifest(out)
            d46.check_originals(d46.Sources(out), capture, ROOT, UNIT)

    def test_the_machine_receipt_refuses_a_cut_that_is_not_derived(self) -> None:
        with tempfile.TemporaryDirectory() as name, self.selection():
            capture, out = self.cut(name)
            evidence = Path(name) / "non-regression.json"
            evidence.write_bytes(d46.recalcular(d46.Sources(out), ROOT, UNIT))
            code, line = run("verificar", str(out), str(ROOT), str(evidence), "--originais", str(capture), "--json")
            self.assertEqual((code, json.loads(line)["code"]), (0, "reproduced"))
            edit_json("wolfi/secdb-closure.json", lambda d: d["zlib"].clear())(out)
            d46.write_manifest(out)
            evidence.write_bytes(d46.recalcular(d46.Sources(out), ROOT, UNIT))  # a coherent forged pair
            code, line = run("verificar", str(out), str(ROOT), str(evidence), "--json")
            self.assertEqual((code, json.loads(line)["code"]), (0, "reproduced"))  # without originals: no proof
            code, line = run("verificar", str(out), str(ROOT), str(evidence), "--originais", str(capture), "--json")
            doc = json.loads(line)
            self.assertEqual((code, doc["result"], doc["code"]), (1, "FAIL", "sources"))
            self.assertEqual(doc["differences"], ["wolfi/secdb-closure.json: not the cut of the preserved original"])


def cvelist_package(members, outer=("all_CVEs.zip",)) -> bytes:
    """A cvelistV5 package: an archive holding one archive of ``members`` (name, bytes), written in order. A name may
    come twice: zipfile warns and writes a second physical member under the same name."""
    import warnings
    import zipfile
    inner, package = io.BytesIO(), io.BytesIO()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", UserWarning)  # "Duplicate name": the second physical member is the case
        with zipfile.ZipFile(inner, "w") as archive:
            for name, data in members:
                archive.writestr(name, data)
        with zipfile.ZipFile(package, "w") as archive:
            for name in outer:
                archive.writestr(name, inner.getvalue())
    return package.getvalue()


def members_of(package: bytes) -> list[tuple[str, bytes]]:
    """The physical members of the archive inside a package, in order, each read by its own entry."""
    import zipfile
    with zipfile.ZipFile(io.BytesIO(package)) as outer:
        with zipfile.ZipFile(io.BytesIO(outer.read(outer.infolist()[0]))) as inner:
            return [(info.filename, inner.read(info)) for info in inner.infolist()]


def reseal(capture: Path, label: str, body: bytes) -> None:
    """The file of ``label`` in a capture replaced by ``body`` and resealed in coleta.json, as a forger would."""
    doc = json.loads((capture / "coleta.json").read_text())
    record = next(r for r in doc["records"] if r["label"] == label)
    target = capture / record["file"]
    target.unlink()  # the package is a hard link of the c1's copy: replaced, never written through
    target.write_bytes(body)
    record["sha256"] = hashlib.sha256(body).hexdigest()
    if "bytes" in record:
        record["bytes"] = len(body)
    (capture / "coleta.json").write_text(json.dumps(doc))


class FakeNetwork:
    """The public sources of a capture, served from the evidence's own sources (SOURCES), with no host reached. A
    GitHub advisory is served only as a file of the advisory-database, in OSV form, at the commit of the Atom feed and
    under the month of its CVE's publication: the REST API of GitHub answers nothing here."""

    COMMIT = "5" * 40
    INSTANT = "2026-11-30T00:00:00.000000Z"
    TAG = "cve_2026-11-30_2300Z"
    ASSET = "2026-11-30_all_CVEs_at_midnight.zip.zip"

    def __init__(self, refuse=(), omit=(), month_after=(), aliases=None, reviewed=(), wrong_id=()):
        src = d46.Sources(SOURCES)
        self.calls: list[str] = []
        self.refuse = set(refuse)
        self.bodies: dict[str, bytes] = {d46.ADVISORY_DATABASE_HEAD: (
            f"<feed><entry><id>tag:github.com,2008:Grit::Commit/{self.COMMIT}</id></entry></feed>").encode()}
        # the cvelistV5 package of the c1: every CVE 5 record of the evidence, in an archive held by an archive
        import zipfile
        inner = io.BytesIO()
        with zipfile.ZipFile(inner, "w") as archive:
            for rel in sorted(src.origins["files"]):
                if rel.startswith("cna/"):
                    cve = rel[len("cna/"):-len(".json")]
                    archive.writestr(f"cvelistV5-main/cves/{cve.split('-')[1]}/{cve.split('-')[2][:-3]}xxx/{cve}.json", src.bytes(rel))
        outer = io.BytesIO()
        with zipfile.ZipFile(outer, "w") as archive:
            archive.writestr("all_CVEs.zip", inner.getvalue())
        self.bulk = outer.getvalue()
        url = f"https://github.com/CVEProject/cvelistV5/releases/download/{self.TAG}/{self.ASSET}"
        self.bodies[d46.CVELIST_RELEASE_URL.format(tag=self.TAG)] = json.dumps({"tag_name": self.TAG, "assets": [
            {"name": self.ASSET, "browser_download_url": url, "size": len(self.bulk),
             "digest": f"sha256:{hashlib.sha256(self.bulk).hexdigest()}"}]}).encode()
        self.bodies[d46.CVELIST_REF_URL.format(tag=self.TAG)] = json.dumps(
            {"ref": f"refs/tags/{self.TAG}", "object": {"sha": "6" * 40, "type": "commit"}}).encode()
        secdb = src.json("wolfi/secdb-closure.json")
        self.bodies["https://packages.wolfi.dev/os/security.json"] = json.dumps(
            {"packages": [{"pkg": {"name": k, "secfixes": v}} for k, v in secdb.items()]}).encode()
        for arch in ("x86_64", "aarch64"):
            self.bodies[f"https://packages.wolfi.dev/os/{arch}/APKINDEX.tar.gz"] = b"mocked"
        self.ghsa: dict[str, str] = {}
        for rel, origin in src.origins["files"].items():
            if rel.startswith(("osv/", f"{V}/", "zlib/")) or rel == "nodejs/security-wg-core.json":
                self.bodies[origin["url"]] = src.bytes(rel)
            elif rel.startswith("ghsa/"):
                doc = src.json(rel)
                (cve,) = d46.alias_cves(doc)
                ghsa = doc["ghsa_id"]
                self.ghsa[ghsa] = cve
                if ghsa in omit:
                    continue
                months = d46._publication_months(src.json(f"cna/{cve}.json"))
                month = months[1] if ghsa in month_after else months[0]
                url = d46.ADVISORY_DATABASE_FILE.format(commit=self.COMMIT, folder="github-reviewed" if ghsa in reviewed else "unreviewed",
                                                        year=month[:4], month=month[5:], ident=ghsa)
                named = (aliases or {}).get(ghsa, [cve])
                own = "GHSA-zzzz-zzzz-zzzz" if ghsa in wrong_id else ghsa  # a file at the path that is another advisory
                self.bodies[url] = json.dumps({"schema_version": "1.4.0", "id": own, "aliases": named}).encode()

    def fetch(self):
        network = self

        class Collector:
            def __init__(self, out):
                self.out, self.records = Path(out), []
                (self.out / "files").mkdir(parents=True, exist_ok=True)

            def get(self, label, kind, url):
                network.calls.append(url)
                record = {"label": label, "kind": kind, "url": url, "final_url": url, "redirects": [],
                          "started_at": network.INSTANT, "finished_at": network.INSTANT}
                body = None if url in network.refuse else network.bodies.get(url)
                if url in network.refuse:
                    record.update(outcome="http_403", status=403, error="HTTP Error 403: rate limit exceeded")
                elif body is None:
                    record.update(outcome="http_404", status=404, error="HTTP Error 404: Not Found")
                else:
                    (self.out / "files" / label).write_bytes(body)
                    record.update(outcome="ok", status=200, sha256=hashlib.sha256(body).hexdigest(), file=f"files/{label}")
                self.records.append(record)
                return record, body

            def save(self, extra=None):
                doc = {"schema": 1, "records": self.records, **(extra or {})}
                (self.out / "coleta.json").write_text(json.dumps(doc))
                return doc

        import types
        return types.SimpleNamespace(ALLOWED_HOSTS=frozenset(), Collector=Collector, iso=lambda _: network.INSTANT,
                                     utc_now=lambda: None)

    def bulk_file(self, folder: Path) -> Path:
        """The c1's copy of the package, as the producer hands it to the D46."""
        folder.mkdir(parents=True, exist_ok=True)
        path = folder / "c1-cvelist-bulk"
        path.write_bytes(self.bulk)
        return path

    def publish(self, bulk: bytes) -> None:
        """Another package, which the release answer publishes with its own size and SHA-256."""
        self.bulk = bulk
        url = d46.CVELIST_RELEASE_URL.format(tag=self.TAG)
        release = json.loads(self.bodies[url])
        release["assets"][0].update(size=len(bulk), digest=f"sha256:{hashlib.sha256(bulk).hexdigest()}")
        self.bodies[url] = json.dumps(release).encode()


class CaptureWithoutTheRestApiTests(unittest.TestCase):
    """#217/7371342752: the capture resolves GHSA -> CVE without the REST API of GitHub (anonymous: 60 calls an hour)
    and without a token, from the advisory-database at one pinned commit; an incomplete capture is saved with the state
    of each identifier and ends in RESULT FAIL incomplete, never in RESULT PASS with refusals."""

    selection = CaptureTests.selection

    @staticmethod
    def network_only(network: FakeNetwork):
        """Only the collector is the fake one: every other module of the checkout stays the real one."""
        real, fake = d46._trusted_module, network.fetch()
        return mock.patch.object(d46, "_trusted_module", side_effect=lambda name: fake if name == "tools.wolfi_monitor.fetch" else real(name))

    def capture(self, network: FakeNetwork, into: Path) -> None:
        with self.network_only(network):
            d46.capturar(ROOT, into, UNIT, "24.22.3", FakeNetwork.TAG, network.bulk_file(into.parent / "c1"))

    def test_the_advisories_come_from_the_advisory_database_at_one_commit_and_the_decisions_stay(self) -> None:
        network = FakeNetwork()
        self.assertGreater(len(network.ghsa), 10)
        with tempfile.TemporaryDirectory() as name, self.selection():
            capture, out = Path(name) / "capture", Path(name) / "sources"
            self.capture(network, capture)
            rest = sorted(url for url in network.calls if url.startswith("https://api.github.com/"))
            # never the REST API for an advisory; only the release answer and the tag reference of the c1's package, as the c1
            self.assertEqual(rest, sorted([d46.CVELIST_RELEASE_URL.format(tag=FakeNetwork.TAG), d46.CVELIST_REF_URL.format(tag=FakeNetwork.TAG)]))
            self.assertFalse([url for url in network.calls if "cveawg" in url])
            self.assertEqual(network.calls.count(d46.ADVISORY_DATABASE_HEAD), 1)
            adb = [url for url in network.calls if url.startswith("https://raw.githubusercontent.com/github/advisory-database/")]
            self.assertTrue(adb and all(f"/{FakeNetwork.COMMIT}/advisories/" in url for url in adb))
            doc = json.loads((capture / "coleta.json").read_text())
            self.assertEqual((doc["complete"], doc["advisory_database_commit"]), (True, FakeNetwork.COMMIT))
            for ghsa, cve in network.ghsa.items():
                self.assertEqual((doc["identifiers"][ghsa]["state"], doc["identifiers"][ghsa]["cve"]), ("resolved", cve), ghsa)
            d46.recortar(capture, ROOT, out, UNIT)
            cut = d46.Sources(out)
            self.assertFalse([r for r in cut.origins["files"] if r.startswith("ghsa/")])
            self.assertEqual(len([r for r in cut.origins["files"] if r.startswith("advisory-database/")]), len(network.ghsa))
            d46.check_originals(cut, capture, ROOT, UNIT)
            decided = lambda src: sorted((r["id"], r["decision"]) for r in d46.decide(src, ROOT, UNIT)["rows"])
            self.assertEqual(decided(cut), decided(d46.Sources(SOURCES)))  # the same CVEs, the same decisions

    def test_a_refused_request_makes_an_incomplete_capture_that_fails_closed(self) -> None:
        plain = FakeNetwork()
        ghsa = sorted(plain.ghsa)[0]
        month = d46._publication_months(d46.Sources(SOURCES).json(f"cna/{plain.ghsa[ghsa]}.json"))[0]
        refused = d46.ADVISORY_DATABASE_FILE.format(commit=FakeNetwork.COMMIT, folder="unreviewed", year=month[:4],
                                                    month=month[5:], ident=ghsa)
        for case, network, state in (("the file refused", FakeNetwork(refuse=[refused]), "transport_failure"),
                                     ("the head of the Atom feed refused", FakeNetwork(refuse=[d46.ADVISORY_DATABASE_HEAD]), "transport_failure"),
                                     ("absent at every path", FakeNetwork(omit=[ghsa]), "not_found")):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as name, self.selection():
                capture = Path(name) / "capture"
                with self.assertRaisesRegex(d46.CaptureIncomplete, "without a CVE record"):
                    self.capture(network, capture)
                doc = json.loads((capture / "coleta.json").read_text())  # saved, with its state
                self.assertIs(doc["complete"], False)
                self.assertEqual(doc["identifiers"][ghsa]["state"], state)
                with self.assertRaisesRegex(d46.EvidenceError, "the capture declares itself incomplete"):
                    d46.recortar(capture, ROOT, Path(name) / "out", UNIT)
                buffer = io.StringIO()
                with self.network_only(network), redirect_stdout(buffer):
                    code = d46.main(["capturar", str(ROOT), str(Path(name) / "again"), "--unit", UNIT, "--version", "24.22.3",
                                     "--cvelist-tag", FakeNetwork.TAG, "--cvelist-bulk", str(network.bulk_file(Path(name) / "c1b"))])
                self.assertEqual(code, 1)
                self.assertTrue(buffer.getvalue().startswith("RESULT FAIL incomplete: "), buffer.getvalue())
                self.assertNotIn("RESULT PASS", buffer.getvalue())

    def test_an_advisory_published_the_month_after_its_cve_is_found(self) -> None:
        ghsa = sorted(FakeNetwork().ghsa)[0]
        with tempfile.TemporaryDirectory() as name, self.selection():
            self.capture(FakeNetwork(month_after=[ghsa]), Path(name) / "capture")
            doc = json.loads((Path(name) / "capture" / "coleta.json").read_text())
            self.assertEqual(doc["identifiers"][ghsa]["state"], "resolved")
        self.assertEqual(d46._publication_months({"cveMetadata": {"datePublished": "2025-12-31T23:59:00Z"}}), ["2025-12", "2026-01"])
        self.assertEqual(d46._publication_months({"cveMetadata": {"datePublished": "2025-13-01T00:00:00Z"}}), [])
        self.assertEqual(d46._publication_months(None), [])

    def test_the_record_decides_the_cve_the_secfix_entry_only_locates_it(self) -> None:
        plain = FakeNetwork()
        ghsa = sorted(plain.ghsa)[0]
        recorded = sorted(r[len("cna/"):-len(".json")] for r in d46.Sources(SOURCES).origins["files"] if r.startswith("cna/"))
        other = next(cve for cve in recorded if cve != plain.ghsa[ghsa])  # a CVE with its own record, not the co-listed one
        with tempfile.TemporaryDirectory() as name, self.selection():
            self.capture(FakeNetwork(aliases={ghsa: [other]}), Path(name) / "capture")
            doc = json.loads((Path(name) / "capture" / "coleta.json").read_text())
            self.assertEqual(doc["identifiers"][ghsa]["cve"], other)
        with tempfile.TemporaryDirectory() as name, self.selection():  # a record that names two CVEs decides nothing
            with self.assertRaises(d46.CaptureIncomplete):
                self.capture(FakeNetwork(aliases={ghsa: [plain.ghsa[ghsa], other]}), Path(name) / "capture")
            doc = json.loads((Path(name) / "capture" / "coleta.json").read_text())
            self.assertEqual(doc["identifiers"][ghsa]["state"], "ambiguous")

    def test_a_reviewed_advisory_is_found_and_a_file_of_another_advisory_never_resolves(self) -> None:
        ghsa = sorted(FakeNetwork().ghsa)[0]
        with tempfile.TemporaryDirectory() as name, self.selection():
            self.capture(FakeNetwork(reviewed=[ghsa]), Path(name) / "capture")
            doc = json.loads((Path(name) / "capture" / "coleta.json").read_text())
            self.assertEqual(doc["identifiers"][ghsa]["state"], "resolved")
        with tempfile.TemporaryDirectory() as name, self.selection():
            with self.assertRaises(d46.CaptureIncomplete):
                self.capture(FakeNetwork(wrong_id=[ghsa]), Path(name) / "capture")
            doc = json.loads((Path(name) / "capture" / "coleta.json").read_text())
            self.assertEqual(doc["identifiers"][ghsa]["state"], "not_found")

    def test_the_cut_takes_an_advisory_database_record_only_for_its_own_identifier(self) -> None:
        with tempfile.TemporaryDirectory() as name, self.selection():
            capture = Path(name) / "capture"
            self.capture(FakeNetwork(), capture)
            doc = json.loads((capture / "coleta.json").read_text())
            record = next(r for r in doc["records"] if r["label"].startswith("adb-") and r["outcome"] == "ok")
            body = json.dumps({"id": "GHSA-zzzz-zzzz-zzzz", "aliases": ["CVE-2026-27171"]}).encode()
            (capture / record["file"]).write_bytes(body)  # resealed in coleta.json, as a forger would
            record["sha256"] = hashlib.sha256(body).hexdigest()
            (capture / "coleta.json").write_text(json.dumps(doc))
            with self.assertRaisesRegex(d46.EvidenceError, "is not the advisory"):
                d46.recortar(capture, ROOT, Path(name) / "out", UNIT)

    def test_the_cve_records_come_from_the_package_of_the_closure_and_only_from_it(self) -> None:
        # #217, option b of the OP 1: the CVE 5 records are the c1's cvelistV5 package, never cveawg
        network = FakeNetwork()
        with tempfile.TemporaryDirectory() as name, self.selection():
            capture, out = Path(name) / "capture", Path(name) / "sources"
            self.capture(network, capture)
            d46.recortar(capture, ROOT, out, UNIT)
            cut = d46.Sources(out)
            cna = {rel: origin for rel, origin in cut.origins["files"].items() if rel.startswith("cna/")}
            self.assertTrue(cna)
            for rel, origin in cna.items():
                self.assertEqual(origin["cut"], f"record of the cvelistV5 package (tag {FakeNetwork.TAG})", rel)
                self.assertEqual(cut.bytes(rel), d46.Sources(SOURCES).bytes(rel), rel)  # the very bytes of the record
            self.assertTrue(cut.has("cvelist/cvelist-release.json") and cut.has("cvelist/cvelist-tag.json"))
        with tempfile.TemporaryDirectory() as name, self.selection():  # a copy the release does not publish
            other = network.bulk_file(Path(name) / "other")
            other.write_bytes(network.bulk + b" ")
            with self.network_only(network), self.assertRaisesRegex(d46.EvidenceError, "not the one the release publishes"):
                d46.capturar(ROOT, Path(name) / "capture", UNIT, "24.22.3", FakeNetwork.TAG, other)
            self.assertFalse((Path(name) / "capture" / "files" / "cvelist-bulk").exists())
        with tempfile.TemporaryDirectory() as name, self.selection():  # the package changed after the capture
            capture = Path(name) / "capture"
            self.capture(network, capture)
            bulk = capture / "files" / "cvelist-bulk"
            bulk.unlink()  # a hard link of the c1's copy: replaced, never written through
            bulk.write_bytes(network.bulk + b" ")
            doc = json.loads((capture / "coleta.json").read_text())
            record = next(r for r in doc["records"] if r["label"] == "cvelist-bulk")
            record.update(sha256=hashlib.sha256(network.bulk + b" ").hexdigest(), bytes=len(network.bulk) + 1)  # resealed
            (capture / "coleta.json").write_text(json.dumps(doc))
            with self.assertRaisesRegex(d46.EvidenceError, "not the one its release publishes"):
                d46.recortar(capture, ROOT, Path(name) / "out", UNIT)

    def test_a_cve_the_package_does_not_hold_makes_the_capture_incomplete(self) -> None:
        network = FakeNetwork()
        import zipfile
        outer = zipfile.ZipFile(io.BytesIO(network.bulk))
        inner = zipfile.ZipFile(io.BytesIO(outer.read(outer.namelist()[0])))
        dropped = sorted(inner.namelist())[0]
        smaller = io.BytesIO()
        with zipfile.ZipFile(smaller, "w") as archive:
            for member in inner.namelist():
                if member != dropped:
                    archive.writestr(member, inner.read(member))
        rebuilt = io.BytesIO()
        with zipfile.ZipFile(rebuilt, "w") as archive:
            archive.writestr("all_CVEs.zip", smaller.getvalue())
        network.bulk = rebuilt.getvalue()
        release = json.loads(network.bodies[d46.CVELIST_RELEASE_URL.format(tag=FakeNetwork.TAG)])
        release["assets"][0].update(size=len(network.bulk), digest=f"sha256:{hashlib.sha256(network.bulk).hexdigest()}")
        network.bodies[d46.CVELIST_RELEASE_URL.format(tag=FakeNetwork.TAG)] = json.dumps(release).encode()
        cve = dropped.rsplit("/", 1)[1][:-len(".json")]
        with tempfile.TemporaryDirectory() as name, self.selection():
            capture = Path(name) / "capture"
            with self.assertRaisesRegex(d46.CaptureIncomplete, "not_in_the_package"):
                self.capture(network, capture)
            doc = json.loads((capture / "coleta.json").read_text())
            self.assertEqual((doc["complete"], doc["cves_absent_from_the_package"]), (False, [cve]))

    def test_the_package_its_release_and_its_records_are_each_checked(self) -> None:
        import zipfile
        network = FakeNetwork()
        with tempfile.TemporaryDirectory() as name, self.selection():
            bulk = network.bulk_file(Path(name) / "c1")
            with self.network_only(network), self.assertRaisesRegex(d46.EvidenceError, "is not a tag name"):
                d46.capturar(ROOT, Path(name) / "a", UNIT, "24.22.3", "../x", bulk)
            release = json.loads(network.bodies[d46.CVELIST_RELEASE_URL.format(tag=FakeNetwork.TAG)])
            release["tag_name"] = "cve_other"  # the answer for the tag named is the release of another tag
            network.bodies[d46.CVELIST_RELEASE_URL.format(tag=FakeNetwork.TAG)] = json.dumps(release).encode()
            with self.network_only(network), self.assertRaisesRegex(d46.EvidenceError, "does not publish exactly one"):
                d46.capturar(ROOT, Path(name) / "b", UNIT, "24.22.3", FakeNetwork.TAG, bulk)
        # a record that appears twice with different bytes: test_a_package_whose_members_conflict_is_refused_when_opened

    def test_a_package_whose_members_conflict_is_refused_when_opened(self) -> None:
        # #217/7384948430 (Codex A) and 7385380722 (Kiro): two physical members under one name, and a read by name
        # returns the last one and hides the first. The package is refused when it is opened, before any record is
        # read: a name held twice whatever its bytes, and a CVE under two names with different bytes.
        name = "cves/2026/10xxx/CVE-2026-10001.json"
        record = lambda value: json.dumps({"cveMetadata": {"cveId": "CVE-2026-10001"}, "v": value}).encode()
        cases = {
            "one path, conflicting bytes": ([(name, record(1)), (name, record(2))], (), f"holds {name} twice"),
            "one path, the same bytes": ([(name, record(1)), (name, record(1))], (), f"holds {name} twice"),
            "the outer archive holds its name twice": ([(name, record(1))], ("all.zip", "all.zip"),
                                                       "the cvelistV5 package holds all.zip twice"),
            "two paths, conflicting bytes": ([(name, record(1)), ("b/CVE-2026-10001.json", record(2))], (),
                                             "CVE-2026-10001 appears twice in the cvelistV5 package with different bytes"),
        }
        real = tempfile.TemporaryFile
        for case, (members, outer, reason) in cases.items():
            with self.subTest(case=case), tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "bulk"
                path.write_bytes(cvelist_package(members, *([outer] if outer else [])))
                spools = []
                with mock.patch("tempfile.TemporaryFile", side_effect=lambda *a, **k: spools.append(real(*a, **k)) or spools[-1]):
                    with self.assertRaisesRegex(d46.EvidenceError, re.escape(reason)):
                        d46.Package(path)
                self.assertEqual(len(spools), 1)
                self.assertTrue(spools[0].closed)  # a refused package leaves no spool open
        with tempfile.TemporaryDirectory() as tmp:  # not an archive: refused as the D46's own error, the spool closed
            path = Path(tmp) / "bulk"
            path.write_bytes(b"not a zip")
            spools = []
            with mock.patch("tempfile.TemporaryFile", side_effect=lambda *a, **k: spools.append(real(*a, **k)) or spools[-1]):
                with self.assertRaisesRegex(d46.EvidenceError, "is not a readable archive"):
                    d46.Package(path)
            self.assertTrue(spools[0].closed)

    def test_a_record_under_two_paths_with_the_same_bytes_is_one_record(self) -> None:
        # the rule the D46 already had and the c1 has (d41_closure.scan_cvelist): one CVE under two names with the same
        # bytes is that record; each record is read from its own member
        body = json.dumps({"cveMetadata": {"cveId": "CVE-2026-10001"}}).encode()
        for case, members in {"one path": [("a/CVE-2026-10001.json", body)],
                              "two paths, the same bytes": [("a/CVE-2026-10001.json", body), ("b/CVE-2026-10001.json", body)]}.items():
            with self.subTest(case=case), tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "bulk"
                path.write_bytes(cvelist_package(members + [("a/delta.json", b"{}")]))
                package = d46.Package(path)
                self.addCleanup(package.close)
                self.assertEqual(package.record("CVE-2026-10001"), body)
                self.assertIsNone(package.record("CVE-2026-10002"))

    def test_a_package_with_a_record_twice_under_one_path_is_neither_captured_nor_cut(self) -> None:
        # the reproduction of 7384948430: the release publishes the size and SHA-256 of the whole package and the second
        # member keeps the cveId; at b64fa7f2 capturar wrote complete=true and recortar took the last member
        network = FakeNetwork()
        members = members_of(network.bulk)
        name, body = members[0]
        doc = json.loads(body)
        doc["containers"] = {"cna": {"affected": []}}  # the same cveId, other bytes
        forged = cvelist_package(members + [(name, json.dumps(doc).encode())])
        with tempfile.TemporaryDirectory() as tmp, self.selection():
            good = Path(tmp) / "g" / "capture"
            self.capture(network, good)  # the package of the closure, before it is forged
            network.publish(forged)
            capture = Path(tmp) / "f" / "capture"
            with self.assertRaisesRegex(d46.EvidenceError, f"holds {re.escape(name)} twice"):
                self.capture(network, capture)
            self.assertFalse((capture / "coleta.json").exists())  # no capture, complete or not
            reseal(good, "cvelist-bulk", forged)  # a capture whose package and release answer are swapped and resealed
            reseal(good, "cvelist-release", network.bodies[d46.CVELIST_RELEASE_URL.format(tag=FakeNetwork.TAG)])
            with self.assertRaisesRegex(d46.EvidenceError, f"holds {re.escape(name)} twice"):
                d46.recortar(good, ROOT, Path(tmp) / "out", UNIT)

    def test_the_cut_refuses_a_cve_the_package_does_not_hold(self) -> None:
        # a capture that claims to be complete, over a package without a record the cut needs: refused by name
        network = FakeNetwork()
        with tempfile.TemporaryDirectory() as name, self.selection():
            capture = Path(name) / "capture"
            self.capture(network, capture)
            with mock.patch.object(d46.Package, "record", lambda self, cve: None):
                with self.assertRaisesRegex(d46.EvidenceError, "is not in the cvelistV5 package"):
                    d46.recortar(capture, ROOT, Path(name) / "out", UNIT)

    def test_no_authenticated_reader_is_left(self) -> None:
        self.assertFalse(hasattr(d46, "_gh_reader"))
        self.assertEqual(list(__import__("inspect").signature(d46.capturar).parameters),
                         ["repo", "out", "unit", "version", "cvelist_tag", "cvelist_bulk"])
        source = (ROOT / "pipeline/scripts/d46_non_regression.py").read_text()
        self.assertNotIn('"gh", "api"', source)
        self.assertNotIn("https://api.github.com/advisories/", source)
        self.assertNotIn("https://cveawg.mitre.org/api/cve/", source)  # the CVE records come from the c1's package


class ReleaseDataConfinementTests(unittest.TestCase):
    """REPO_ROOT is a candidate tree read as data (#320 review, P2 of 7293942714): its PINS and assessment.json are
    read confined to it by the trusted resolver, never through a symbolic link at any component, and the release
    is one of its real canonical v<x.y.z> directories of the unit's line, never a path built from another version."""

    RELEASE = "pipeline/release/nodejs24"

    def candidate(self, name: str) -> Path:
        root = Path(name) / "candidate"
        (root / self.RELEASE / "coverage").mkdir(parents=True)
        shutil.copytree(ROOT / self.RELEASE / "v24.22.3", root / self.RELEASE / "v24.22.3")
        shutil.copy(ROOT / self.RELEASE / "coverage/assessment.json", root / self.RELEASE / "coverage/assessment.json")
        return root

    def outside(self, name: str) -> Path:
        """A copy of the same data outside the candidate: anything read from it is a read the root does not own."""
        out = Path(name) / "outside"
        shutil.copytree(ROOT / self.RELEASE / "v24.22.3", out / "v24.22.3")
        (out / "coverage").mkdir()
        shutil.copy(ROOT / self.RELEASE / "coverage/assessment.json", out / "coverage/assessment.json")
        return out

    def test_the_intact_candidate_is_read(self) -> None:
        with tempfile.TemporaryDirectory() as name:
            root = self.candidate(name)
            self.assertEqual(d46.release_version(root, UNIT, None), "24.22.3")
            self.assertEqual(d46.release_inputs(root, UNIT, "24.22.3"), d46.release_inputs(ROOT, UNIT, "24.22.3"))
            code, out = run("verificar", str(SOURCES), str(root), str(EVIDENCE), "--json")
        self.assertEqual((code, json.loads(out)["code"]), (0, "reproduced"))

    def refused(self, change, pattern: str) -> None:
        with tempfile.TemporaryDirectory() as name:
            root = self.candidate(name)
            change(root, self.outside(name))
            with self.assertRaisesRegex(d46.EvidenceError, pattern):
                d46.release_inputs(root, UNIT, d46.release_version(root, UNIT, "24.22.3"))
            code, out = run("verificar", str(SOURCES), str(root), str(EVIDENCE), "--json")
            doc = json.loads(out)
            self.assertEqual((code, doc["result"], doc["code"]), (1, "FAIL", "sources"), doc)
            self.assertRegex(doc["differences"][0], pattern)

    def test_no_link_at_the_assessment(self) -> None:
        def link(root: Path, outside: Path) -> None:
            (root / self.RELEASE / "coverage/assessment.json").unlink()
            (root / self.RELEASE / "coverage/assessment.json").symlink_to(outside / "coverage/assessment.json")
        self.refused(link, r"^release data: .*crosses a symbolic link at 'pipeline/release/nodejs24/coverage/assessment\.json'")

    def test_no_link_at_an_intermediate_component(self) -> None:
        def link(root: Path, outside: Path) -> None:
            shutil.rmtree(root / self.RELEASE / "coverage")
            (root / self.RELEASE / "coverage").symlink_to(outside / "coverage", target_is_directory=True)
        self.refused(link, r"^release data: .*crosses a symbolic link at 'pipeline/release/nodejs24/coverage'")

    def test_no_link_at_the_pins_nor_at_the_release_directory(self) -> None:
        def link_pins(root: Path, outside: Path) -> None:
            (root / self.RELEASE / "v24.22.3/PINS").unlink()
            (root / self.RELEASE / "v24.22.3/PINS").symlink_to(outside / "v24.22.3/PINS")
        self.refused(link_pins, r"^release data: .*crosses a symbolic link at 'pipeline/release/nodejs24/v24\.22\.3/PINS'")

        def link_release(root: Path, outside: Path) -> None:
            shutil.copytree(root / "pipeline/release", outside.parent / "outside-release")
            shutil.rmtree(root / "pipeline/release")
            (root / "pipeline/release").symlink_to(outside.parent / "outside-release", target_is_directory=True)
        self.refused(link_release, r"^release data: .*crosses a symbolic link at 'pipeline/release'")

    def test_the_version_is_one_of_the_release_directories(self) -> None:
        with tempfile.TemporaryDirectory() as name:
            root, outside = self.candidate(name), self.outside(name)
            (outside / "v24.22.9").mkdir()
            (outside / "v24.22.9/PINS").write_text("version 24.22.9\n")
            (root / self.RELEASE / "v24.22.9").symlink_to(outside / "v24.22.9", target_is_directory=True)
            for odd in ("v24.22.03", "v22.23.5", "v24.22"):  # not canonical, another line, not x.y.z
                shutil.copytree(ROOT / self.RELEASE / "v24.22.3", root / self.RELEASE / odd)
            self.assertEqual(d46.release_versions(root, UNIT), ["24.22.3"])
            self.assertEqual(d46.release_version(root, UNIT, None), "24.22.3")
            for version in ("24.22.9", "24.22.03", "22.23.5", "24.22", "../../outside/v24.22.9"):
                with self.subTest(version=version):
                    with self.assertRaisesRegex(d46.EvidenceError, "is not a release directory of nodejs24"):
                        d46.release_version(root, UNIT, version)
                    with self.assertRaisesRegex(d46.EvidenceError, "is not a release directory of nodejs24"):
                        d46.release_inputs(root, UNIT, version)

    def test_sources_and_evidence_inside_the_candidate_are_confined_too(self) -> None:
        with tempfile.TemporaryDirectory() as name:
            root, outside = self.candidate(name), self.outside(name)
            inside = root / self.RELEASE / "coverage"
            for base in (inside, outside / "coverage"):
                shutil.copytree(SOURCES, base / "d46-sources")
                shutil.copy(EVIDENCE, base / "non-regression.json")
            code, out = run("verificar", str(inside / "d46-sources"), str(root), str(inside / "non-regression.json"), "--json")
            self.assertEqual((code, json.loads(out)["code"]), (0, "reproduced"))
            # A final link to the evidence inside the candidate.
            (inside / "non-regression.json").unlink()
            (inside / "non-regression.json").symlink_to(outside / "coverage/non-regression.json")
            code, out = run("verificar", str(inside / "d46-sources"), str(root), str(inside / "non-regression.json"))
            self.assertEqual(code, 1)
            self.assertRegex(out, r"^RESULT FAIL sources: release data: .*non-regression\.json")
            # An evidence outside REPO_ROOT is the caller's own choice.
            code, out = run("verificar", str(inside / "d46-sources"), str(root), str(outside / "coverage/non-regression.json"))
            self.assertEqual((code, out.startswith("RESULT PASS")), (0, True), out)
            # Sources reached through a link inside the candidate.
            (inside / "linked").symlink_to(outside / "coverage", target_is_directory=True)
            code, out = run("verificar", str(inside / "linked/d46-sources"), str(root), str(EVIDENCE), "--json")
            doc = json.loads(out)
            self.assertEqual((code, doc["code"]), (1, "sources"), doc)
            self.assertRegex(doc["differences"][0], r"^release data: .*crosses a symbolic link at '[^']*/linked'")

    def escape(self, name: str) -> tuple[Path, Path, Path]:
        """A candidate whose coverage/ holds only a link to outside/deep, and, next to the link's target, a complete
        and reproducible pair (sources and evidence) OUTSIDE the root: what coverage/link/../<x> really reaches."""
        root, outside = self.candidate(name), self.outside(name)
        (outside / "deep").mkdir()
        shutil.copytree(SOURCES, outside / "d46-sources")
        shutil.copy(EVIDENCE, outside / "non-regression.json")
        inside = root / self.RELEASE / "coverage"
        (inside / "link").symlink_to(outside / "deep", target_is_directory=True)
        return root, inside, outside

    def test_a_parent_component_never_takes_the_read_out_of_the_root(self) -> None:
        """#320 review 7294509367: the attack link/../ on both inputs. The operating system reaches the outside
        pair through the spelling; the check refuses the '..' before any read, in both output modes."""
        with tempfile.TemporaryDirectory() as name:
            root, inside, outside = self.escape(name)
            sources, evidence = inside / "link/../d46-sources", inside / "link/../non-regression.json"
            self.assertTrue(sources.is_dir() and evidence.is_file())  # the spelling does reach outside
            self.assertEqual(os.path.realpath(sources), os.path.realpath(outside / "d46-sources"))
            for given in ((sources, EVIDENCE), (SOURCES, evidence), (sources, evidence)):
                with self.subTest(given=[str(g).removeprefix(str(root)) for g in given]):
                    code, out = run("verificar", str(given[0]), str(root), str(given[1]), "--json")
                    doc = json.loads(out)
                    self.assertEqual((code, doc["result"], doc["code"]), (1, "FAIL", "sources"), doc)
                    self.assertRegex(doc["differences"][0], r"^release data: .* has a parent component \('\.\.'\) inside REPO_ROOT$")
                    code, out = run("verificar", str(given[0]), str(root), str(given[1]))
                    self.assertEqual(code, 1)
                    self.assertRegex(out, r"^RESULT FAIL sources: release data: .* has a parent component")

    def test_a_parent_component_is_refused_even_through_an_ordinary_directory(self) -> None:
        with tempfile.TemporaryDirectory() as name:
            root = self.candidate(name)
            inside = root / self.RELEASE / "coverage"
            shutil.copytree(SOURCES, inside / "d46-sources")
            (inside / "plain").mkdir()
            code, out = run("verificar", str(inside / "plain/../d46-sources"), str(root), str(EVIDENCE), "--json")
            self.assertEqual((code, json.loads(out)["code"]), (1, "sources"))
            self.assertIn("has a parent component", json.loads(out)["differences"][0])

    def test_the_reader_opens_the_path_the_resolver_checked(self) -> None:
        with tempfile.TemporaryDirectory() as name:
            root = self.candidate(name)
            inside = root / self.RELEASE / "coverage"
            shutil.copytree(SOURCES, inside / "d46-sources")
            shutil.copy(EVIDENCE, inside / "non-regression.json")
            resolver = d46._candidate_reader()
            checked = [("dir", resolver.candidate_directory(root, f"{self.RELEASE}/coverage/d46-sources")),
                       ("file", resolver.candidate_path(root, f"{self.RELEASE}/coverage/non-regression.json"))]
            alias = Path(name) / "alias"  # a second spelling of the root: what is read is never the spelling
            alias.symlink_to(root, target_is_directory=True)
            opened, real_sources, real_bytes = [], d46.Sources, d46.evidence_bytes
            for repo, base in ((root, inside), (alias, alias / self.RELEASE / "coverage")):
                for mode in ((), ("--json",)):
                    opened.clear()
                    with mock.patch.object(d46, "Sources", side_effect=lambda p: opened.append(("dir", p)) or real_sources(p)), \
                            mock.patch.object(d46, "evidence_bytes", side_effect=lambda p: opened.append(("file", p)) or real_bytes(p)):
                        code, out = run("verificar", str(base / "d46-sources"), str(repo), str(base / "non-regression.json"), *mode)
                    self.assertEqual(code, 0, out)
                    self.assertEqual(opened, checked)

    def test_a_root_reached_through_an_alias_is_checked_all_the_same(self) -> None:
        with tempfile.TemporaryDirectory() as name:
            root, inside, outside = self.escape(name)
            alias = Path(name) / "alias"
            alias.symlink_to(root, target_is_directory=True)
            (inside / "linked").symlink_to(outside, target_is_directory=True)
            # REPO_ROOT and the input spelled through different names of the same root: the inner link is still seen.
            for repo, base in ((alias, inside), (root, alias / self.RELEASE / "coverage")):
                code, out = run("verificar", str(base / "linked/d46-sources"), str(repo), str(EVIDENCE), "--json")
                doc = json.loads(out)
                self.assertEqual((code, doc["code"]), (1, "sources"), doc)
                self.assertRegex(doc["differences"][0], r"crosses a symbolic link at 'pipeline/release/nodejs24/coverage/linked'")
                code, out = run("verificar", str(base / "link/../d46-sources"), str(repo), str(EVIDENCE), "--json")
                self.assertIn("has a parent component", json.loads(out)["differences"][0])

    def test_the_root_is_recognised_by_identity_not_by_name(self) -> None:
        """#320 review 7294543979: one root under two names that realpath does not unify (a bind mount, a spelling of
        another case on a case-insensitive volume), simulated with a link and a realpath that unifies nothing. The root
        is recognised by device and inode: the inner link is seen whichever name each argument uses."""
        with tempfile.TemporaryDirectory() as name:
            root, inside, outside = self.escape(name)
            shutil.copytree(SOURCES, inside / "d46-sources")
            shutil.copy(EVIDENCE, inside / "non-regression.json")
            alias = Path(name) / "alias"
            alias.symlink_to(root, target_is_directory=True)
            (inside / "linked").symlink_to(outside, target_is_directory=True)
            abspath = os.path.abspath
            with mock.patch("os.path.realpath", lambda path, *_, **__: abspath(path)):
                for repo, base in ((alias, inside), (root, alias / self.RELEASE / "coverage")):
                    with self.subTest(repo=repo.name, inputs=base.parts[-5]):
                        code, out = run("verificar", str(base / "linked/d46-sources"), str(repo), str(EVIDENCE), "--json")
                        doc = json.loads(out)
                        self.assertEqual((code, doc["code"]), (1, "sources"), doc)
                        self.assertRegex(doc["differences"][0],
                                         r"crosses a symbolic link at 'pipeline/release/nodejs24/coverage/linked'")
                        code, out = run("verificar", str(base / "d46-sources"), str(repo), str(base / "non-regression.json"), "--json")
                        self.assertEqual((code, json.loads(out)["code"]), (0, "reproduced"))  # the control, same names

    def test_special_files_as_evidence_end_in_a_receipt_without_blocking(self) -> None:
        """#320 review 7294543979, P3: a FIFO with no writer, a socket and a device given as EVIDENCE end in one
        receipt with the sources code, in both output modes, never in a blocked open."""
        import socket
        import threading
        with tempfile.TemporaryDirectory() as name:
            fifo, sock = Path(name) / "fifo.json", Path(name) / "sock.json"
            os.mkfifo(fifo)
            server = socket.socket(socket.AF_UNIX)
            server.bind(str(sock))
            try:
                for special in (fifo, sock, Path(os.devnull)):
                    for mode in (("--json",), ()):
                        with self.subTest(special=special.name, mode=mode):
                            result = []
                            worker = threading.Thread(target=lambda: result.append(
                                run("verificar", str(SOURCES), str(ROOT), str(special), *mode)), daemon=True)
                            worker.start()
                            worker.join(30)
                            if worker.is_alive():  # blocked in the open: release it with a writer, then fail
                                threading.Thread(target=lambda: os.close(os.open(fifo, os.O_WRONLY)), daemon=True).start()
                                worker.join(10)
                                self.fail(f"the open of {special.name} blocked the receipt")
                            code, out = result[0]
                            self.assertEqual(code, 1, out)
                            if mode:
                                doc = json.loads(out)
                                self.assertEqual((doc["result"], doc["code"]), ("FAIL", "sources"), doc)
                                self.assertEqual(doc["differences"], [f"{special} is not a regular file (a symbolic link is never followed)"])
                            else:
                                self.assertEqual(out, f"RESULT FAIL sources: {special} is not a regular file (a symbolic link is never followed)\n")
            finally:
                server.close()

    def test_a_name_that_enters_the_root_below_it_is_checked_from_there(self) -> None:
        """A name outside REPO_ROOT that leads into a directory of it (not the root itself): the root is found among
        the real ancestors of that directory, and the components after it are checked like any inside spelling."""
        with tempfile.TemporaryDirectory() as name:
            root, inside, outside = self.escape(name)
            shutil.copytree(SOURCES, inside / "d46-sources")
            shutil.copy(EVIDENCE, inside / "non-regression.json")
            (inside / "linked").symlink_to(outside, target_is_directory=True)
            entry = Path(name) / "entry"
            entry.symlink_to(inside, target_is_directory=True)
            code, out = run("verificar", str(entry / "linked/d46-sources"), str(root), str(EVIDENCE), "--json")
            doc = json.loads(out)
            self.assertEqual((code, doc["code"]), (1, "sources"), doc)
            self.assertRegex(doc["differences"][0], r"crosses a symbolic link at 'pipeline/release/nodejs24/coverage/linked'")
            code, out = run("verificar", str(entry / "d46-sources"), str(root), str(entry / "non-regression.json"), "--json")
            self.assertEqual((code, json.loads(out)["code"]), (0, "reproduced"))

    def test_outside_paths_stay_the_callers_even_with_a_parent_component(self) -> None:
        with tempfile.TemporaryDirectory() as name:
            root, _, outside = self.escape(name)
            code, out = run("verificar", str(outside / "deep/../d46-sources"), str(root),
                            str(outside / "deep/../non-regression.json"), "--json")
        self.assertEqual((code, json.loads(out)["code"]), (0, "reproduced"))

    def test_a_final_link_to_the_evidence_is_never_followed(self) -> None:
        with tempfile.TemporaryDirectory() as name:
            link = Path(name) / "non-regression.json"
            link.symlink_to(EVIDENCE)
            code, out = run("verificar", str(SOURCES), str(ROOT), str(link))
        self.assertEqual(code, 1)
        self.assertEqual(out, f"RESULT FAIL sources: {link} is not a regular file (a symbolic link is never followed)\n")


class MissingManifestTests(unittest.TestCase):
    """A sources directory without MANIFEST is an input failure of the sources (#320 review, P3 of 7293942714)."""

    def test_a_missing_manifest_is_a_sources_failure(self) -> None:
        tmp, root = copy_sources()
        with tmp:
            (root / "MANIFEST").unlink()
            code, out = run("verificar", str(root), str(ROOT), str(EVIDENCE), "--json")
            doc = json.loads(out)
            self.assertEqual((code, doc["result"], doc["code"]), (1, "FAIL", "sources"))
            self.assertEqual(doc["differences"], ["no MANIFEST at the root of the sources"])
            code, out = run("verificar", str(root), str(ROOT), str(EVIDENCE))
        self.assertEqual((code, out), (1, "RESULT FAIL sources: no MANIFEST at the root of the sources\n"))


if __name__ == "__main__":
    unittest.main()
