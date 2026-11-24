"""Tests of the D46 non-regression evidence of nodejs24 and of its recalculator (#255).

Offline: no network, no AWS, no GnuPG. The evidence must be the byte-exact recalculation of the cut
sources in pipeline/release/nodejs24/coverage/d46-sources, every source must match MANIFEST, and each
decision keeps its mechanism: CNA range, upstream release, or the pre-fix / post-fix code of the zlib copies.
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
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("d46_non_regression", ROOT / "pipeline/scripts/d46_non_regression.py")
d46 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(d46)

COVERAGE = ROOT / "pipeline/release/nodejs24/coverage"
SOURCES = COVERAGE / "d46-sources"
EVIDENCE = COVERAGE / "non-regression.json"
REGRESSIONS = ["CVE-2026-27171", "CVE-2026-85091"]


def copy_sources() -> tuple[tempfile.TemporaryDirectory, Path]:
    tmp = tempfile.TemporaryDirectory(prefix="d46-sources-")
    target = Path(tmp.name) / "d46-sources"
    shutil.copytree(SOURCES, target)
    return tmp, target


def run(*args: str) -> tuple[int, str]:
    out = io.StringIO()
    with redirect_stdout(out):
        code = d46.main(list(args))
    return code, out.getvalue()


class EvidenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.src = d46.Sources(SOURCES)
        cls.decided = d46.decide(cls.src, ROOT)
        cls.evidence = json.loads(EVIDENCE.read_text())
        cls.rows = {row["id"]: row for row in cls.decided["rows"]}

    def test_the_evidence_is_the_recalculation_of_the_sources(self) -> None:
        self.assertEqual(d46.recalcular(self.src, ROOT), EVIDENCE.read_bytes())
        code, out = run("verificar", str(SOURCES), str(ROOT), str(EVIDENCE))
        self.assertEqual(code, 0, out)
        self.assertTrue(out.startswith("RESULT PASS sha256=" + hashlib.sha256(EVIDENCE.read_bytes()).hexdigest()))

    def test_the_evidence_has_the_schema_the_generator_reads(self) -> None:
        ev = self.evidence
        self.assertEqual(set(ev), {"schema_version", "unit", "upstream_version", "subjects", "algorithm",
                                   "sources_manifest_sha256", "baseline", "candidate_fixed_cves",
                                   "unfixed_known_cves"})
        self.assertEqual(ev["schema_version"], 2)
        self.assertEqual((ev["unit"], ev["upstream_version"]), ("nodejs24", "24.22.3"))
        self.assertEqual(ev["algorithm"], {"name": "d46_non_regression", "version": "1"})
        self.assertEqual(ev["sources_manifest_sha256"], hashlib.sha256((SOURCES / "MANIFEST").read_bytes()).hexdigest())
        pins = (ROOT / "pipeline/release/nodejs24/v24.22.3/PINS").read_text()
        binaries = dict(re.findall(r"^binary (\S+) (\S+)$", pins, re.M))
        self.assertEqual(ev["subjects"], {"amd64": binaries["x86_64"], "arm64": binaries["aarch64"]})
        self.assertEqual(set(ev["baseline"]), {"packages", "fixed_cves", "empty_reason"})
        self.assertIsNone(ev["baseline"]["empty_reason"])

    def test_the_baseline_is_the_wolfi_closure_in_use_pinned_to_the_signed_index(self) -> None:
        packages = self.evidence["baseline"]["packages"]
        self.assertEqual([p["name"] for p in packages], list(d46.CLOSURE))
        self.assertEqual(packages[0], {**packages[0], "name": "nodejs-24", "origin": "nodejs-24", "version": "24.22.3-r2"})
        origins = json.loads((SOURCES / "ORIGENS.json").read_text())
        for arch in ("x86_64", "aarch64"):
            record = origins[f"wolfi/apkindex-{arch}.txt"]
            self.assertTrue(record["signature"]["verified"])
            self.assertEqual(record["signature"]["key"], "pipeline/melange/keys/wolfi-signing.rsa.pub")
            self.assertEqual(record["signature"]["key_sha256"], json.loads(
                (ROOT / "pipeline/melange/keys/wolfi-signing-key.json").read_text())["expected_sha256"])
            for pkg in packages:
                entry = pkg["apkindex"][arch]
                self.assertRegex(entry["checksum"], r"\AQ1[A-Za-z0-9+/]{27}=\Z")
                self.assertEqual(entry["index_sha256"], record["original_sha256"])
                block = next(b for b in (SOURCES / f"wolfi/apkindex-{arch}.txt").read_text().split("\n\n")
                             if f"P:{pkg['name']}\n" in b + "\n")
                self.assertIn(f"C:{entry['checksum']}", block)
                self.assertIn(f"V:{pkg['version']}", block)

    def test_two_zlib_fixes_of_the_wolfi_are_missing_in_the_official_binary(self) -> None:
        self.assertEqual(self.evidence["unfixed_known_cves"], REGRESSIONS)
        gz = {c["copy"]: c["state"] for c in self.rows["CVE-2026-85091"]["copies"]}
        self.assertEqual(gz, {"deps/zlib": "UNFIXED", "deps/v8/third_party/zlib": "UNDETERMINED"})
        crc = {c["copy"]: c["state"] for c in self.rows["CVE-2026-27171"]["copies"]}
        self.assertEqual(crc, {"deps/zlib": "FIXED", "deps/v8/third_party/zlib": "UNFIXED"})
        for cve in REGRESSIONS:
            self.assertEqual(self.rows[cve]["decision"], "REGRESSION")
            self.assertIn(cve, self.evidence["baseline"]["fixed_cves"])
            self.assertNotIn(cve, self.evidence["candidate_fixed_cves"])

    def test_every_other_wolfi_fix_is_carried_by_the_official_release(self) -> None:
        fixed = set(self.evidence["baseline"]["fixed_cves"])
        self.assertEqual(len(fixed), 73)
        self.assertEqual(set(self.evidence["candidate_fixed_cves"]), fixed - set(REGRESSIONS))
        for cve in fixed - set(REGRESSIONS):
            with self.subTest(cve=cve):
                row = self.rows[cve]
                self.assertEqual(row["decision"], "FIXED_IN_OFFICIAL", row)
                if row["origin"] == "nodejs-24":
                    self.assertIn("CNA openjs" if cve == "CVE-2026-123863" else "CNA", row["basis"])
        # The narrow reading (only the nodejs-24 entry of the secdb) would see no regression: 15 of 15.
        narrow = [r for r in self.decided["rows"] if r["origin"] == "nodejs-24"]
        self.assertEqual((len(narrow), {r["decision"] for r in narrow}), (15, {"FIXED_IN_OFFICIAL"}))

    def test_wolfi_entries_declared_not_affected_are_not_fixes(self) -> None:
        declared = {r["id"] for r in self.decided["wolfi_declared_not_affected"]}
        self.assertTrue({"CVE-2025-59466", "CVE-2026-21636", "CVE-2026-22184"} <= declared)
        self.assertEqual([r for r in self.decided["rows"] if r["wolfi_fixed_in"] == "0"], [])
        recalculated = json.loads(d46.recalcular(self.src, ROOT))
        # CVE-2026-111497 is both: declared not affected for nodejs-24 and fixed in the brotli of the Wolfi.
        self.assertEqual(declared & set(recalculated["baseline"]["fixed_cves"]), {"CVE-2026-111497"})


class SourcesIntegrityTests(unittest.TestCase):
    def test_every_source_file_must_match_the_manifest(self) -> None:
        cases = {
            "altered": lambda root: (root / "cna/CVE-2026-85091.json").write_bytes(
                (root / "cna/CVE-2026-85091.json").read_bytes().replace(b"1.3.2", b"1.3.3", 1)),
            "added": lambda root: (root / "cna/extra.json").write_text("{}"),
            "removed": lambda root: (root / "zlib/df84af25dc1942490e1d1c899a07619152a46148.patch").unlink(),
            "link": lambda root: (root / "nodejs/security-wg-core.json").unlink() or os.symlink(
                SOURCES / "nodejs/security-wg-core.json", root / "nodejs/security-wg-core.json"),
        }
        for name, change in cases.items():
            with self.subTest(case=name):
                tmp, root = copy_sources()
                with tmp:
                    change(root)
                    with self.assertRaises(d46.EvidenceError):
                        d46.Sources(root)
                    code, out = run("verificar", str(root), str(ROOT), str(EVIDENCE))
                    self.assertEqual(code, 1)
                    self.assertTrue(out.startswith("RESULT FAIL sources:"), out)

    def test_a_changed_evidence_file_fails_verification(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        with tmp:
            doc = json.loads(EVIDENCE.read_text())
            doc["unfixed_known_cves"] = []
            doc["candidate_fixed_cves"] = sorted(doc["baseline"]["fixed_cves"])
            forged = Path(tmp.name) / "non-regression.json"
            forged.write_bytes(d46.dump(doc))
            code, out = run("verificar", str(SOURCES), str(ROOT), str(forged))
            self.assertEqual(code, 1)
            self.assertIn("evidence-differs", out)


class DecisionMechanismTests(unittest.TestCase):
    def recalculated(self, change) -> dict:
        tmp, root = copy_sources()
        with tmp:
            change(root)
            d46.write_manifest(root)
            return json.loads(d46.recalcular(d46.Sources(root), ROOT))

    def test_unknown_never_counts_as_fixed(self) -> None:
        # Without the CNA record of an OpenSSL fix, nothing decides it: it is held, never fixed.
        ev = self.recalculated(lambda root: (root / "cna/CVE-2026-35189.json").unlink())
        self.assertIn("CVE-2026-35189", ev["unfixed_known_cves"])
        self.assertNotIn("CVE-2026-35189", ev["candidate_fixed_cves"])

    def test_the_post_fix_code_in_the_v8_copy_clears_its_regression(self) -> None:
        path = "node-v24.22.3/deps/v8/third_party/zlib/crc32.c"

        def patch(root: Path) -> None:
            text = (root / path).read_text()
            fixed = text.replace("uLong ZEXPORT crc32_combine_gen64(z_off64_t len2) {",
                                 "uLong ZEXPORT crc32_combine_gen64(z_off64_t len2) {\n    if (len2 < 0)\n        return 0;", 1)
            self.assertNotEqual(fixed, text)
            (root / path).write_text(fixed)

        ev = self.recalculated(patch)
        self.assertEqual(ev["unfixed_known_cves"], ["CVE-2026-85091"])

    def test_the_post_fix_gzwrite_in_the_main_copy_clears_its_regression(self) -> None:
        path = "node-v24.22.3/deps/zlib/gzwrite.c"

        def patch(root: Path) -> None:
            text = (root / path).read_text()
            fixed = text.replace(
                "            if (ret == -1)\n                return state->again ? put - len : 0;",
                "            if (ret == -1) {\n                state->strm.avail_in = 0;\n"
                "                state->strm.next_in = state->in;\n"
                "                return state->again ? put - len : 0;\n            }", 1)
            self.assertNotEqual(fixed, text)
            (root / path).write_text(fixed)

        # The V8 copy has neither the pre-fix nor the post-fix code: it stays UNDETERMINED, so still held.
        ev = self.recalculated(patch)
        self.assertEqual(ev["unfixed_known_cves"], ["CVE-2026-27171", "CVE-2026-85091"])
        decided = None
        tmp, root = copy_sources()
        with tmp:
            patch(root)
            d46.write_manifest(root)
            decided = {r["id"]: r for r in d46.decide(d46.Sources(root), ROOT)["rows"]}
        self.assertEqual(decided["CVE-2026-85091"]["decision"], "UNDETERMINED")
        copies = {c["copy"]: c["state"] for c in decided["CVE-2026-85091"]["copies"]}
        self.assertEqual(copies, {"deps/zlib": "FIXED", "deps/v8/third_party/zlib": "UNDETERMINED"})

    def test_a_file_removed_from_the_build_is_not_compiled(self) -> None:
        def unbuild(root: Path) -> None:
            path = root / "node-v24.22.3/tools/v8_gypfiles/v8.gyp"
            path.write_text(path.read_text().replace("'<(V8_ROOT)/third_party/zlib/crc32.c',\n", ""))

        tmp, root = copy_sources()
        with tmp:
            unbuild(root)
            d46.write_manifest(root)
            rows = {r["id"]: r for r in d46.decide(d46.Sources(root), ROOT)["rows"]}
        copies = {c["copy"]: c["state"] for c in rows["CVE-2026-27171"]["copies"]}
        self.assertEqual(copies["deps/v8/third_party/zlib"], "NOT_COMPILED")
        self.assertEqual(rows["CVE-2026-27171"]["decision"], "FIXED_IN_OFFICIAL")

    def test_cna_ranges(self) -> None:
        record = {"cveMetadata": {"assignerShortName": "t"}, "affected": [{"product": "node", "versions": [
            {"version": "24.0.0", "lessThan": "24.22.3", "status": "affected", "versionType": "semver"},
            {"version": "4.0", "lessThan": "4.*", "status": "affected", "versionType": "semver"},
            {"version": "25.2.1", "lessThanOrEqual": "25.2.1", "status": "affected", "versionType": "semver"},
        ]}]}
        cases = {"24.22.3": False, "24.22.2": True, "4.9.1": True, "25.2.1": True, "25.2.2": False}
        for version, expected in cases.items():
            with self.subTest(version=version):
                self.assertIs(d46._cna_affected(record, ("node",), version)[0], expected)
        self.assertIsNone(d46._cna_affected(record, ("OpenSSL",), "3.5.9")[0])
        self.assertIsNone(d46._cna_affected(None, ("node",), "24.22.3")[0])
        self.assertIsNone(d46._cna_affected(record, ("node",), "1.3.2.1-motley")[0])


if __name__ == "__main__":
    unittest.main()
