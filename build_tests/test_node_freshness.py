"""Freshness rejects missing, stale, truncated, invalid or unauthenticated upstream data."""
from datetime import datetime, timezone
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location("node_freshness", Path(__file__).resolve().parents[1] /
                                               "pipeline/scripts/node_freshness.py")
freshness = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(freshness)
NOW = datetime(2026, 11, 17, 12, tzinfo=timezone.utc)
CAPTURED = "2026-11-17T11:00:00Z"
INDEX = [{"version": "v22.23.5", "date": "2026-11-11", "security": True},
         {"version": "v22.23.2", "date": "2026-07-28", "security": False}]


class NodeFreshnessTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)

    def evaluate(self, version="22.23.5", entries=INDEX, captured=CAPTURED, latest="22.23.5"):
        path = self.root / "index.json"
        path.write_text(json.dumps(entries))
        return freshness.evaluate(path, captured, version, latest, now=NOW)

    def test_current_candidate_and_rejection_of_vulnerable_control(self):
        self.assertEqual(self.evaluate()["result"], "CURRENT")
        result = self.evaluate("22.23.2")
        self.assertEqual(result["result"], "NEWER_SECURITY_RELEASE")
        self.assertEqual([entry["version"] for entry in result["newer_releases"]], ["22.23.5"])

    def test_nonsecurity_new_release_also_requires_review(self):
        entries = [{**INDEX[0], "security": False}, INDEX[1]]
        self.assertEqual(self.evaluate("22.23.2", entries)["result"], "NEWER_RELEASE")

    def test_truncated_index_cannot_claim_current(self):
        result = self.evaluate("22.23.2", [INDEX[1]])
        self.assertEqual(result["result"], "INDETERMINATE")
        self.assertIn("signed latest", result["reason"])

    def test_malformed_inputs_are_indeterminate(self):
        for entries in ([], {}, [None], INDEX + [INDEX[0]],
                        [{**INDEX[0], "security": "true"}],
                        [{**INDEX[0], "date": "2026-11-18"}],
                        [{**INDEX[0], "date": "2026-02-30"}],
                        [{"version": "v22.23.5", "security": True}]):
            with self.subTest(entries=entries):
                self.assertEqual(self.evaluate(entries=entries)["result"], "INDETERMINATE")
        for captured in ("2026-11-15T01:00:00Z", "2026-11-18T01:00:00Z", "today"):
            self.assertEqual(self.evaluate(captured=captured)["result"], "INDETERMINATE")
        for version in ("22.99.0", "24.0.0", "22.23.5-rc.1", "v022.23.5", "latest"):
            self.assertEqual(self.evaluate(version=version)["result"], "INDETERMINATE")
        for latest in (None, "22.23.6", "24.0.0"):
            self.assertEqual(self.evaluate(latest=latest)["result"], "INDETERMINATE")

    def test_other_major_and_prerelease_do_not_change_latest(self):
        entries = INDEX + [{"version": "v24.1.0", "date": "2026-11-10", "security": True},
                           {"version": "v22.24.0-rc.1", "date": "2026-11-10", "security": True}]
        self.assertEqual(self.evaluate(entries=entries)["result"], "CURRENT")

    def test_missing_and_invalid_json_fail_closed(self):
        path = self.root / "missing"
        self.assertEqual(freshness.evaluate(path, CAPTURED, "22.23.5", "22.23.5", now=NOW)["result"],
                         "INDETERMINATE")
        path.write_text("<html>")
        self.assertEqual(freshness.evaluate(path, CAPTURED, "22.23.5", "22.23.5", now=NOW)["result"],
                         "INDETERMINATE")

    def test_fetch_failure_is_preserved_as_indeterminate_receipt(self):
        with patch.object(freshness, "_fetch", side_effect=OSError("offline")):
            receipt = freshness.capture(self.root / "capture", self.root)
        self.assertEqual(receipt["result"], "INDETERMINATE")
        self.assertTrue((self.root / "capture/capture.json").is_file())

    def test_signature_failure_never_yields_authenticated_latest(self):
        with patch.object(freshness, "_fetch", return_value=b"upstream bytes"), \
                patch.object(freshness.subprocess, "run", return_value=subprocess.CompletedProcess([], 1, "FAIL", "bad")):
            receipt = freshness.capture(self.root / "capture", self.root)
        self.assertEqual(receipt["result"], "INDETERMINATE")
        self.assertNotIn("latest_version", receipt)
        self.assertEqual(receipt["verification_exit"], 1)


    def capture_fixture(self, name, returncode=0, stdout=None):
        """Valid candidate bodies isolate subprocess status and signer proof decisions."""
        signer = 'A' * 40
        if stdout is None:
            stdout = 'verified-signer ' + signer + '\nRESULT PASS\n'
        manifest = ('\n'.join('a' * 64 + f'  node-v22.23.5-linux-{arch}.tar.xz'
                              for arch in ('x64', 'arm64')) + '\n').encode()
        bodies = {freshness.BASE + 'index.json': json.dumps(INDEX).encode(),
                  freshness.BASE + 'latest-v22.x/SHASUMS256.txt': manifest,
                  freshness.BASE + 'latest-v22.x/SHASUMS256.txt.sig': b'fixture detached signature'}
        with patch.object(freshness, '_fetch', side_effect=lambda url, limit: bodies[url]), \
                patch.object(freshness.subprocess, 'run', return_value=subprocess.CompletedProcess(
                    [], returncode, stdout, 'fixture verifier stderr')):
            return freshness.capture(self.root / name, self.root)

    def test_nonzero_verification_rejects_even_plausible_success_output(self):
        valid = self.capture_fixture('valid-status')
        self.assertEqual(valid['result'], 'CAPTURED', valid)
        self.assertEqual(freshness.evaluate_capture(valid, '22.23.5')['result'], 'CURRENT')
        receipt = self.capture_fixture('failed-status', returncode=1)
        self.assertEqual(receipt['result'], 'INDETERMINATE', receipt)
        self.assertEqual(receipt['verification_exit'], 1)
        self.assertIn('signature rejected', receipt['reason'])
        self.assertNotIn('latest_version', receipt)
        self.assertFalse((self.root / 'failed-status/latest/PINS').exists())
        self.assertEqual(freshness.evaluate_capture(receipt, '22.23.5')['result'], 'INDETERMINATE')

    def test_zero_verification_requires_one_signer_and_pass_proof(self):
        valid = self.capture_fixture('valid-proof')
        self.assertEqual(valid['result'], 'CAPTURED', valid)
        self.assertEqual(freshness.evaluate_capture(valid, '22.23.5')['result'], 'CURRENT')
        signer = 'verified-signer ' + 'A' * 40 + '\n'
        for name, stdout in (('missing-signer', 'RESULT PASS\n'),
                             ('missing-pass', signer),
                             ('duplicate-signer', signer + signer + 'RESULT PASS\n')):
            with self.subTest(proof=name):
                receipt = self.capture_fixture(name, stdout=stdout)
                self.assertEqual(receipt['result'], 'INDETERMINATE', receipt)
                self.assertEqual(receipt['verification_exit'], 0)
                self.assertIn('one pinned signer', receipt['reason'])
                self.assertNotIn('latest_version', receipt)
                self.assertFalse((self.root / name / 'latest/PINS').exists())
                self.assertEqual(freshness.evaluate_capture(receipt, '22.23.5')['result'], 'INDETERMINATE')

    def test_http_status_is_checked_even_with_valid_origin_and_candidate_body(self):
        class Response(io.BytesIO):
            def __init__(self, status):
                super().__init__(json.dumps(INDEX).encode())
                self.status = status

            def geturl(self):
                return freshness.BASE + 'index.json'

        with patch.object(freshness.urllib.request, 'urlopen', return_value=Response(200)):
            self.assertEqual(json.loads(freshness._fetch(freshness.BASE + 'index.json', 65536)), INDEX)
        for status in (204, 206, 301, 503):
            with self.subTest(http_status=status):
                with patch.object(freshness.urllib.request, 'urlopen', return_value=Response(status)):
                    with self.assertRaisesRegex(ValueError, 'origin or status'):
                        freshness._fetch(freshness.BASE + 'index.json', 65536)
                with patch.object(freshness.urllib.request, 'urlopen', return_value=Response(status)), \
                        patch.object(freshness.subprocess, 'run') as verification:
                    receipt = freshness.capture(self.root / ('http-' + str(status)), self.root)
                self.assertEqual(receipt['result'], 'INDETERMINATE', receipt)
                self.assertIn('origin or status', receipt['reason'])
                self.assertNotIn('latest_version', receipt)
                verification.assert_not_called()

    def test_manifest_requires_unique_version_and_supported_tarballs(self):
        good = "\n".join("a" * 64 + f"  node-v22.23.5-linux-{arch}.tar.xz" for arch in ("x64", "arm64"))
        self.assertEqual(freshness._manifest_version(good.encode()), "22.23.5")
        for suffix in (".tar.gz", ".tar.xz", ".pkg"):
            supported = good + "\n" + "b" * 64 + "  node-v22.23.5" + suffix
            self.assertEqual(freshness._manifest_version(supported.encode()), "22.23.5")
        for bad in (good + "\n" + good, good.splitlines()[0], "x", "", good.replace("22.23.5-linux-arm64", "22.23.4-linux-arm64")):
            with self.assertRaises(ValueError):
                freshness._manifest_version(bad.encode())

    def test_complete_historical_manifest_format(self):
        root = Path(__file__).resolve().parents[1] / "pipeline/release/nodejs22"
        manifest = root / "v22.23.5/SHASUMS256.txt"
        self.assertEqual(freshness._manifest_version(manifest.read_bytes()), "22.23.5")



INDEX_24 = [{"version": "v24.24.0", "date": "2026-12-07", "security": True},
            {"version": "v24.23.0", "date": "2026-11-30", "security": False},
            {"version": "v24.22.3", "date": "2026-11-10", "security": True}] + INDEX


class Line24Tests(unittest.TestCase):
    """The gate cut of #31: the line is the unit's (22 or 24); every rule is the same, and nothing crosses lines."""

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        (self.root / "index.json").write_text(json.dumps(INDEX_24))

    def evaluate(self, version, latest, major):
        return freshness.evaluate(self.root / "index.json", "2026-12-11T03:00:00Z", version, latest, major=major,
                                  now=datetime(2026, 12, 11, 4, tzinfo=timezone.utc))

    def test_the_24_line_is_judged_against_its_own_signed_latest(self):
        self.assertEqual(self.evaluate("24.24.0", "24.24.0", 24)["result"], "CURRENT")
        stale = self.evaluate("24.22.3", "24.24.0", 24)
        self.assertEqual(stale["result"], "NEWER_SECURITY_RELEASE")
        self.assertEqual([entry["version"] for entry in stale["newer_releases"]], ["24.23.0", "24.24.0"])
        self.assertEqual(self.evaluate("22.23.5", "22.23.5", 22)["result"], "CURRENT")   # the 22 line, unchanged

    def test_no_version_or_latest_crosses_lines(self):
        for version, latest, major in (("22.23.5", "24.24.0", 24), ("24.24.0", "22.23.5", 24),
                                       ("24.24.0", "24.24.0", 22), ("22.23.5", "22.23.5", 24)):
            with self.subTest(version=version, latest=latest, major=major):
                self.assertEqual(self.evaluate(version, latest, major)["result"], "INDETERMINATE")
        self.assertIn("latest-v24.x", self.evaluate("24.22.3", "24.23.0", 24)["reason"])  # truncated against the signed latest

    def test_an_unknown_line_is_refused_everywhere(self):
        for major in (20, 26, "24", None, True):
            with self.subTest(major=major):
                with self.assertRaises(ValueError):
                    freshness.evaluate(self.root / "index.json", "2026-12-11T03:00:00Z", "24.24.0", "24.24.0", major=major)
                with self.assertRaises(ValueError):
                    freshness._manifest_version(b"", major)
                with self.assertRaises(ValueError):
                    freshness.capture(self.root / ("capture-" + str(major)), self.root, major)
                with self.assertRaises(ValueError):
                    freshness.evaluate_capture({"result": "CAPTURED"}, "24.24.0", major=major)

    def test_the_manifest_of_one_line_never_names_the_other(self):
        good = "\n".join("a" * 64 + f"  node-v24.24.0-linux-{arch}.tar.xz" for arch in ("x64", "arm64")).encode()
        self.assertEqual(freshness._manifest_version(good, 24), "24.24.0")
        with self.assertRaisesRegex(ValueError, "latest-v22.x"):
            freshness._manifest_version(good)
        old = "\n".join("a" * 64 + f"  node-v22.23.5-linux-{arch}.tar.xz" for arch in ("x64", "arm64")).encode()
        with self.assertRaisesRegex(ValueError, "latest-v24.x"):
            freshness._manifest_version(old, 24)

    def test_the_capture_of_the_24_line_reads_latest_v24_and_its_evaluation_keeps_the_line(self):
        manifest = ("\n".join("a" * 64 + f"  node-v24.24.0-linux-{arch}.tar.xz" for arch in ("x64", "arm64")) + "\n").encode()
        bodies = {freshness.BASE + "index.json": json.dumps(INDEX_24).encode(),
                  freshness.BASE + "latest-v24.x/SHASUMS256.txt": manifest,
                  freshness.BASE + "latest-v24.x/SHASUMS256.txt.sig": b"fixture detached signature"}
        read = []
        with patch.object(freshness, "_fetch", side_effect=lambda url, limit: read.append(url) or bodies[url]), \
                patch.object(freshness.subprocess, "run", return_value=subprocess.CompletedProcess(
                    [], 0, "verified-signer " + "A" * 40 + "\nRESULT PASS\n", "")):
            receipt = freshness.capture(self.root / "capture", self.root, 24)
        self.assertEqual((receipt["result"], receipt["latest_version"]), ("CAPTURED", "24.24.0"), receipt)
        self.assertEqual(read, [freshness.BASE + "index.json", freshness.BASE + "latest-v24.x/SHASUMS256.txt",
                                freshness.BASE + "latest-v24.x/SHASUMS256.txt.sig"])
        self.assertEqual(freshness.evaluate_capture(receipt, "24.24.0", major=24)["result"], "CURRENT")
        self.assertEqual(freshness.evaluate_capture(receipt, "24.22.3", major=24)["result"], "NEWER_SECURITY_RELEASE")
        self.assertEqual(freshness.evaluate_capture(receipt, "24.24.0")["result"], "INDETERMINATE")   # judged as 22: refused


if __name__ == "__main__":
    unittest.main()
