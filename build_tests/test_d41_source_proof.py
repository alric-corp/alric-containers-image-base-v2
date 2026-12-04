"""Tests of the D41 source proof by copy (#217, slice (c3)): pipeline/scripts/d41_source_proof.py.

Offline: no network, no AWS. A synthetic capture in the collector's format is cut and decided: two official Node
sources (node-v<version>.tar.xz with both zlib copies, nghttp2, a sqlite amalgamation and ICU), a cvelistV5 release
package (an archive of an archive of CVE 5 records), fix patches by commit (one from googlesource, in base64), tag
references (one annotated) and the files the records cite. The pinned package and the approved releases of this
checkout are replaced by the synthetic ones for the duration of each test.
"""
from contextlib import redirect_stdout
import base64
import copy
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import shutil
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import zipfile

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("d41_source_proof", ROOT / "pipeline/scripts/d41_source_proof.py")
proof = importlib.util.module_from_spec(spec)
spec.loader.exec_module(proof)

TAG = "cve_2026-12-01_0000Z"
PACKAGE_COMMIT = "a" * 40
C_INFLATE, C_GZWRITE, C_MINIZIP, C_NGHTTPX = "1" * 40, "2" * 40, "3" * 40, "4" * 40
ICU_COMMIT, SQLITE_TAG_OBJECT, SQLITE_COMMIT = "5" * 40, "6" * 40, "7" * 40


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def record(cve, *, vendor="n/a", product="n/a", refs=(), state="PUBLISHED", repo=None):
    entry = {"vendor": vendor, "product": product, **({"repo": repo} if repo else {})}
    return {"cveMetadata": {"cveId": cve, "state": state},
            "containers": {"cna": {"affected": [entry], "references": [{"url": u} for u in refs]}}}


GH = "https://github.com"
RECORDS = {
    # zlib, by d46's guard (no commit cited)
    "CVE-2026-27171": record("CVE-2026-27171", vendor="zlib", product="zlib",
                             refs=(f"{GH}/madler/zlib/issues/904", f"{GH}/madler/zlib/releases/tag/v1.3.2")),
    # zlib (legacy n/a record citing madler/zlib): a fix both copies carry
    "CVE-2026-90001": record("CVE-2026-90001", refs=(f"{GH}/madler/zlib/commit/{C_INFLATE}",)),
    # zlib: a fix deps/zlib lacks
    "CVE-2026-90002": record("CVE-2026-90002", vendor="zlib", product="zlib", refs=(f"{GH}/madler/zlib/commit/{C_GZWRITE}",)),
    # zlib minizip, fixed by Chromium: no copy holds minizip
    "CVE-2026-90003": record("CVE-2026-90003", refs=(f"{GH}/madler/zlib/pull/843",
                                                     f"https://chromium.googlesource.com/chromium/src/+/{C_MINIZIP}")),
    # zlib: text only
    "CVE-2026-90004": record("CVE-2026-90004", vendor="zlib software", product="zlib", refs=("https://zlib.net/",)),
    # zlib: rejected
    "CVE-2026-90005": record("CVE-2026-90005", vendor="zlib", product="zlib", state="REJECTED"),
    # not zlib (madler): a fork, a binding, a record that names no product and cites no madler/zlib
    "CVE-2026-90006": record("CVE-2026-90006", vendor="Cloudflare", product="zlib", repo="https://github.com/cloudflare/zlib"),
    "CVE-2026-90007": record("CVE-2026-90007", vendor="ruby", product="zlib"),
    "CVE-2026-90008": record("CVE-2026-90008", refs=("https://mail.zlib.net/pigz-announce.html",)),
    # the VulnCheck findings of (c1)
    "CVE-2026-137326": record("CVE-2026-137326", vendor="Unicode", product="ICU4C", refs=(
        f"{GH}/unicode-org/icu/pull/4297", f"{GH}/unicode-org/icu/blob/release-79.1/icu4c/source/common/ucnv_ct.cpp#L2-L3")),
    "CVE-2026-58055": record("CVE-2026-58055", vendor="nghttp2", product="nghttp2",
                             refs=(f"{GH}/nghttp2/nghttp2/commit/{C_NGHTTPX}",)),
    "CVE-2026-119586": record("CVE-2026-119586", vendor="SQLite", product="SQLite", refs=(
        f"{GH}/sqlite/sqlite/blob/version-3.54.1/ext/recover/sqlite3recover.c#L2-L3",
        f"{GH}/sqlite/sqlite/blob/version-3.54.1/src/shell.c.in#L1-L2")),
}

PATCH_INFLATE = """From 1111 Mon Sep 17 00:00:00 2001
Subject: fix

diff --git a/inflate.c b/inflate.c
--- a/inflate.c
+++ b/inflate.c
@@ -1,5 +1,5 @@
 int check(int len) {
     int max = 10;
-    if (len > 0) {
+    if (len > 0 && len < max) {
         copy(len);
     }
diff --git a/README b/README
--- a/README
+++ b/README
@@ -1 +1 @@
-old
+new
"""
PATCH_GZWRITE = """diff --git a/gzwrite.c b/gzwrite.c
--- a/gzwrite.c
+++ b/gzwrite.c
@@ -1,3 +1,4 @@
 int put(int ret) {
-    if (ret == -1)
+    if (ret == -1) {
+        reset();
         return 0;
"""
PATCH_MINIZIP = """diff --git a/third_party/zlib/contrib/minizip/zip.c b/third_party/zlib/contrib/minizip/zip.c
--- a/third_party/zlib/contrib/minizip/zip.c
+++ b/third_party/zlib/contrib/minizip/zip.c
@@ -1,2 +1,2 @@
 int open_zip(int n) {
-    return grow(n);
+    return n > 0 ? grow(n) : 0;
diff --git a/third_party/zlib/BUILD.gn b/third_party/zlib/BUILD.gn
--- a/third_party/zlib/BUILD.gn
+++ b/third_party/zlib/BUILD.gn
@@ -1 +1 @@
-a
+b
"""
PATCH_NGHTTPX = """diff --git a/src/shrpx_downstream.cc b/src/shrpx_downstream.cc
--- a/src/shrpx_downstream.cc
+++ b/src/shrpx_downstream.cc
@@ -1,2 +1,2 @@
 void forward() {
-  keep_alive();
+  if (!upgrade) keep_alive();
"""
ICU_CT = "// header\nstatic void ct_clone(UConverter *c) {\n    c->extraInfo = shared(c);\n}\n"
SQLITE_RECOVER = "/* recover */\nstatic void emit(const char *z) {\n    output_line(z, verbatim);\n}\n"
SHELL_C_IN = "static int do_recover(void) {\n    return run_recover(p);\n}\n"

CRC_GUARDED = "uLong crc32_combine_gen64(z_off64_t len2) {\n    if (len2 < 0)\n        return 0;\n    return x2nmodp(len2, 3);\n}\n"
CRC_UNGUARDED = "uLong crc32_combine_gen64(z_off64_t len2) {\n    return x2nmodp(len2, 3);\n}\n"
INFLATE_FIXED = ("int check(int len) {\n    int max = 10;\n    if (len > 0 && len < max) {\n        copy(len);\n    }\n"
                 "    return 0;\n}\n")
GZ_UNFIXED = "int put(int ret) {\n    if (ret == -1)\n        return 0;\n    return 1;\n}\n"
GZ_FIXED = "int put(int ret) {\n    if (ret == -1) {\n        reset();\n        return 0;\n    }\n    return 1;\n}\n"
ZLIB_GYP = "{'targets': [{'target_name': 'zlib', 'type': 'static_library', 'sources': ['crc32.c', 'gzwrite.c', 'inflate.c', 'zlib.h']}]}\n"
V8_GYP = ("{'targets': [{'target_name': 'v8_zlib', 'type': 'static_library', 'sources': ["
          "'<(V8_ROOT)/third_party/zlib/crc32.c', '<(V8_ROOT)/third_party/zlib/gzwrite.c', "
          "'<(V8_ROOT)/third_party/zlib/inflate.c']}]}\n")
NGHTTP2_GYP = "{'targets': [{'target_name': 'nghttp2', 'type': 'static_library', 'sources': ['lib/nghttp2_session.c']}]}\n"
AMALGAMATION = ("/************** Begin file sqlite3.h ***************************************/\nint a;\n"
                "/************** Begin file os.c *********************************************/\nint b(void) { return 0; }\n")


def node_files(guarded_deps_zlib: bool) -> dict[str, str]:
    return {
        "deps/zlib/zlib.gyp": ZLIB_GYP, "deps/zlib/BUILD.gn": "# gn\n",
        "deps/zlib/zlib.h": '#define ZLIB_VERSION "1.3.1"\n',
        "deps/zlib/crc32.c": CRC_GUARDED if guarded_deps_zlib else CRC_UNGUARDED,
        "deps/zlib/gzwrite.c": GZ_UNFIXED, "deps/zlib/inflate.c": INFLATE_FIXED,
        "deps/v8/third_party/zlib/zlib.h": '#define ZLIB_VERSION "1.3.0.1-motley"\n',
        "deps/v8/third_party/zlib/crc32.c": CRC_UNGUARDED, "deps/v8/third_party/zlib/gzwrite.c": GZ_FIXED,
        "deps/v8/third_party/zlib/inflate.c": INFLATE_FIXED,
        "tools/v8_gypfiles/v8.gyp": V8_GYP, "tools/v8_gypfiles/GN-scraper.py": "# scraper\n",
        "deps/nghttp2/nghttp2.gyp": NGHTTP2_GYP, "deps/nghttp2/lib/nghttp2_session.c": "int s(void) { return 0; }\n",
        "deps/sqlite/sqlite.gyp": "{'targets': [{'target_name': 'sqlite', 'sources': ['sqlite3.c']}]}\n",
        "deps/sqlite/sqlite3.c": AMALGAMATION, "deps/sqlite/sqlite3.h": "int a;\n",
        "deps/icu-small/source/common/ucnv_ct.cpp": "#include <x>\n" + ICU_CT,
        "README.md": "node\n",
    }


def tarball(version: str, files: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:xz") as archive:
        for rel, text in sorted(files.items()):
            data = text.encode()
            info = tarfile.TarInfo(f"node-v{version}/{rel}")
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def package(records: dict[str, dict]) -> bytes:
    inner = io.BytesIO()
    with zipfile.ZipFile(inner, "w") as archive:
        for cve, doc in records.items():
            archive.writestr(f"cves/{cve.split('-')[1]}/1xxx/{cve}.json", json.dumps(doc))
        archive.writestr("cves/delta.json", "{}")
    outer = io.BytesIO()
    with zipfile.ZipFile(outer, "w") as archive:
        archive.writestr("cves.zip", inner.getvalue())
    return outer.getvalue()


def package_of(members, outer=("cves.zip",)) -> bytes:
    """A package with ``members`` (name, bytes) written in order. A name may come twice: zipfile warns and writes a
    second physical member under the same name."""
    import warnings
    inner, bulk = io.BytesIO(), io.BytesIO()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", UserWarning)  # "Duplicate name": the second physical member is the case
        with zipfile.ZipFile(inner, "w") as archive:
            for name, data in members:
                archive.writestr(name, data)
        with zipfile.ZipFile(bulk, "w") as archive:
            for name in outer:
                archive.writestr(name, inner.getvalue())
    return bulk.getvalue()


def members_in(bulk: bytes) -> list[tuple[str, bytes]]:
    """The physical members of the archive inside a package, in order, each read by its own entry."""
    with zipfile.ZipFile(io.BytesIO(bulk)) as outer:
        with zipfile.ZipFile(io.BytesIO(outer.read(outer.infolist()[0]))) as inner:
            return [(info.filename, inner.read(info)) for info in inner.infolist()]


class Fixture:
    """A capture in the collector's format, the approved releases and the pinned package swapped in."""

    def __init__(self, root: Path, records=None, node=None, drop=(), patches=None, units=("nodejs22", "nodejs24"),
                 inventory_zlib="1.3.1-abc1234"):
        self.root = root
        self.records = copy.deepcopy(RECORDS if records is None else records)
        self.node = node or {"nodejs22": ("22.1.0", node_files(False)), "nodejs24": ("24.1.0", node_files(True))}
        self.bodies: dict[str, tuple[str, bytes, dict]] = {}
        for unit, (version, files) in self.node.items():
            self.bodies[f"node-{version}"] = ("node-source", tarball(version, files), {"unit": unit})
        bulk = package(self.records)
        self.pinned = {"repo": "CVEProject/cvelistV5", "tag": TAG, "commit": PACKAGE_COMMIT, "asset": "a.zip.zip",
                       "bytes": len(bulk), "sha256": sha(bulk)}
        self.bodies["cvelist-tag"] = ("cvelist-tag", json.dumps(
            {"ref": f"refs/tags/{TAG}", "object": {"sha": PACKAGE_COMMIT, "type": "commit"}}).encode(), {})
        self.bodies["cvelist-bulk"] = ("cvelist-bulk", bulk, {})
        patch_texts = {("github", "madler/zlib", C_INFLATE): PATCH_INFLATE, ("github", "madler/zlib", C_GZWRITE): PATCH_GZWRITE,
                       ("googlesource", "chromium/src", C_MINIZIP): PATCH_MINIZIP,
                       ("github", "nghttp2/nghttp2", C_NGHTTPX): PATCH_NGHTTPX, **(patches or {})}
        for (host, repo, commit), text in patch_texts.items():
            body = base64.b64encode(text.encode()) if host == "googlesource" else text.encode()
            self.bodies[proof.patch_label(host, repo, commit)] = ("fix-patch", body, {})
        self.bodies[proof.ref_label("unicode-org/icu", "release-79.1")] = ("tag-ref", json.dumps(
            {"ref": "refs/tags/release-79.1", "object": {"sha": ICU_COMMIT, "type": "commit"}}).encode(), {})
        self.bodies[proof.cited_label("unicode-org/icu", ICU_COMMIT, "icu4c/source/common/ucnv_ct.cpp")] = (
            "cited-file", ICU_CT.encode(), {})
        self.bodies[proof.ref_label("sqlite/sqlite", "version-3.54.1")] = ("tag-ref", json.dumps(
            {"ref": "refs/tags/version-3.54.1", "object": {"sha": SQLITE_TAG_OBJECT, "type": "tag"}}).encode(), {})
        self.bodies[proof.ref_label("sqlite/sqlite", "version-3.54.1") + "-deref"] = ("tag-object", json.dumps(
            {"sha": SQLITE_TAG_OBJECT, "tag": "version-3.54.1", "object": {"sha": SQLITE_COMMIT, "type": "commit"}}).encode(), {})
        self.bodies[proof.cited_label("sqlite/sqlite", SQLITE_COMMIT, "ext/recover/sqlite3recover.c")] = (
            "cited-file", SQLITE_RECOVER.encode(), {})
        self.bodies[proof.cited_label("sqlite/sqlite", SQLITE_COMMIT, "src/shell.c.in")] = ("cited-file", SHELL_C_IN.encode(), {})
        for label in drop:
            self.bodies.pop(label)
        self.units = units
        self.inventory_zlib = inventory_zlib

    def write_capture(self) -> Path:
        cap = self.root / "capture"
        (cap / "files").mkdir(parents=True)
        records = []
        for label, (kind, body, meta) in sorted(self.bodies.items()):
            (cap / "files" / label).write_bytes(body)
            records.append({"label": label, "kind": kind, "method": "GET", "url": f"https://example.test/{label}",
                            "meta": meta, "started_at": "2026-12-01T00:00:00Z", "finished_at": "2026-12-01T00:00:01Z",
                            "outcome": "ok", "status": 200, "bytes": len(body), "sha256": sha(body),
                            "file": f"files/{label}"})
        (cap / "coleta.json").write_text(json.dumps({"schema": 1, "records": records, "units": list(self.units)}))
        return cap

    def release(self, unit, candidate=None):
        version, files = self.node[unit]
        body = self.bodies.get(f"node-{version}", (None, tarball(version, files), None))[1]
        return version, sha(body), {"zlib": self.inventory_zlib, "icu": "78.3", "nghttp2": "1.69.0", "sqlite": "3.54.1"}


class SourceProofCase(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.saved = (proof.CVELIST, proof.unit_release)
        self.addCleanup(self.restore)

    def restore(self):
        proof.CVELIST, proof.unit_release = self.saved

    def run_fixture(self, fixture: Fixture, name="fontes"):
        proof.CVELIST = fixture.pinned
        proof.unit_release = fixture.release
        cap = fixture.write_capture()
        out = self.tmp / name
        proof.recortar(cap, out)
        return cap, out, proof.decidir(proof.Sources(out))

    @staticmethod
    def advisory(proposal, unit, cve):
        entry = proposal["units"][unit]
        return next(a for a in entry["zlib"]["advisories"] + entry["findings"] if a["cve"] == cve)


class DecisionTests(SourceProofCase):
    def test_the_synthetic_sources_decide_each_proof(self):
        _, _, proposal = self.run_fixture(Fixture(self.tmp))
        self.assertEqual(proposal["approval"], "none")
        for unit in ("nodejs22", "nodejs24"):
            entry = proposal["units"][unit]
            self.assertEqual(entry["zlib"]["state"], "AFFECTED")
            self.assertEqual(entry["v8"]["state"], "INCONCLUSIVE")
            decided = {a["cve"]: a["decision"] for a in entry["zlib"]["advisories"]}
            self.assertEqual(decided, {"CVE-2026-27171": "AFFECTED", "CVE-2026-90001": "NOT_AFFECTED",
                                       "CVE-2026-90002": "AFFECTED", "CVE-2026-90003": "NOT_AFFECTED",
                                       "CVE-2026-90004": "UNDETERMINED", "CVE-2026-90005": "EXCLUDED"})
            self.assertEqual({f["component"]: f["decision"] for f in entry["findings"]},
                             {"icu": "AFFECTED", "nghttp2": "NOT_AFFECTED", "sqlite": "NOT_AFFECTED"})
        guard = {c["copy"]: c["state"] for c in self.advisory(proposal, "nodejs24", "CVE-2026-27171")["copies"]}
        self.assertEqual(guard, {"deps/zlib": "FIXED", "deps/v8/third_party/zlib": "UNFIXED"})
        guard22 = {c["copy"]: c["state"] for c in self.advisory(proposal, "nodejs22", "CVE-2026-27171")["copies"]}
        self.assertEqual(guard22, {"deps/zlib": "UNFIXED", "deps/v8/third_party/zlib": "UNFIXED"})
        gz = {c["copy"]: c["state"] for c in self.advisory(proposal, "nodejs22", "CVE-2026-90002")["copies"]}
        self.assertEqual(gz, {"deps/zlib": "UNFIXED", "deps/v8/third_party/zlib": "FIXED"})
        sqlite = self.advisory(proposal, "nodejs22", "CVE-2026-119586")["copies"][0]
        self.assertEqual([c["state"] for c in sqlite["cited"]], ["ABSENT", "ABSENT"])
        self.assertEqual(self.advisory(proposal, "nodejs22", "CVE-2026-137326")["copies"][0]["state"], "PRESENT")
        self.assertEqual([c["state"] for c in self.advisory(proposal, "nodejs22", "CVE-2026-58055")["copies"]], ["ABSENT"])
        self.assertEqual([c["state"] for c in self.advisory(proposal, "nodejs22", "CVE-2026-90003")["copies"]],
                         ["ABSENT", "ABSENT"])

    def test_the_zlib_set_is_derived_by_the_rule(self):
        cap, out, _ = self.run_fixture(Fixture(self.tmp))
        index = json.loads((out / "INDEX.json").read_bytes())
        self.assertEqual(index["cvelist"]["by_component"]["zlib"],
                         ["CVE-2026-27171", "CVE-2026-90001", "CVE-2026-90002", "CVE-2026-90003", "CVE-2026-90004",
                          "CVE-2026-90005"])
        self.assertTrue(proof.is_zlib_advisory(record("X", vendor="Mark Adler", product="zlib")))
        self.assertFalse(proof.is_zlib_advisory(record("X", vendor="PMQS", product="Compress::Raw::Zlib",
                                                       refs=(f"{GH}/madler/zlib",))))

    def test_a_post_fix_side_inside_a_preprocessor_conditional_is_not_fixed(self):
        files = node_files(False)
        files["deps/zlib/inflate.c"] = "#ifdef STRICT\n" + INFLATE_FIXED + "#endif\n"
        fixture = Fixture(self.tmp, node={"nodejs22": ("22.1.0", files)}, units=("nodejs22",))
        _, _, proposal = self.run_fixture(fixture)
        copies = {c["copy"]: c["state"] for c in self.advisory(proposal, "nodejs22", "CVE-2026-90001")["copies"]}
        self.assertEqual(copies["deps/zlib"], "UNDETERMINED")
        self.assertEqual(self.advisory(proposal, "nodejs22", "CVE-2026-90001")["decision"], "UNDETERMINED")

    def test_a_hunk_with_both_sides_present_is_undetermined(self):
        files = node_files(False)
        files["deps/zlib/gzwrite.c"] = GZ_UNFIXED + GZ_FIXED.replace("put", "put2")
        fixture = Fixture(self.tmp, node={"nodejs22": ("22.1.0", files)}, units=("nodejs22",))
        _, _, proposal = self.run_fixture(fixture)
        copies = {c["copy"]: c["state"] for c in self.advisory(proposal, "nodejs22", "CVE-2026-90002")["copies"]}
        self.assertEqual(copies["deps/zlib"], "UNFIXED")  # the post-fix side differs by the function name
        files["deps/zlib/gzwrite.c"] = GZ_UNFIXED + GZ_FIXED
        fixture = Fixture(self.tmp / "b", node={"nodejs22": ("22.1.0", files)}, units=("nodejs22",))
        (self.tmp / "b").mkdir()
        _, _, proposal = self.run_fixture(fixture, "fontes-b")
        copies = {c["copy"]: c["state"] for c in self.advisory(proposal, "nodejs22", "CVE-2026-90002")["copies"]}
        self.assertEqual(copies["deps/zlib"], "UNDETERMINED")

    def test_a_missing_patch_never_gives_not_affected(self):
        fixture = Fixture(self.tmp, drop=(proof.patch_label("github", "nghttp2/nghttp2", C_NGHTTPX),))
        _, out, proposal = self.run_fixture(fixture)
        self.assertEqual(self.advisory(proposal, "nodejs22", "CVE-2026-58055")["decision"], "UNDETERMINED")
        self.assertIn(proof.patch_label("github", "nghttp2/nghttp2", C_NGHTTPX),
                      json.loads((out / "INDEX.json").read_bytes())["missing"])

    def test_a_missing_cited_file_or_tag_never_gives_not_affected(self):
        for label in (proof.ref_label("sqlite/sqlite", "version-3.54.1") + "-deref",
                      proof.cited_label("sqlite/sqlite", SQLITE_COMMIT, "src/shell.c.in")):
            with self.subTest(label=label):
                root = self.tmp / label
                root.mkdir()
                _, _, proposal = self.run_fixture(Fixture(root, drop=(label,)), label + "-fontes")
                self.assertEqual(self.advisory(proposal, "nodejs22", "CVE-2026-119586")["decision"], "UNDETERMINED")

    def test_cited_code_present_in_the_amalgamation_is_not_absent(self):
        files = node_files(False)
        files["deps/sqlite/sqlite3.c"] = AMALGAMATION + "static void emit(const char *z) {\n    output_line(z, verbatim);\n}\n"
        _, _, proposal = self.run_fixture(Fixture(self.tmp, node={"nodejs22": ("22.1.0", files)}, units=("nodejs22",)))
        finding = self.advisory(proposal, "nodejs22", "CVE-2026-119586")
        self.assertEqual(finding["decision"], "UNDETERMINED")
        self.assertIn("in the amalgamation", finding["copies"][0]["cited"][0]["basis"])

    def test_a_file_the_amalgamation_concatenates_is_read_inside_it(self):
        files = node_files(False)
        files["deps/sqlite/sqlite3.c"] = (AMALGAMATION + "/************** Begin file sqlite3recover.c "
                                          "***********************************/\n" + SQLITE_RECOVER)
        _, _, proposal = self.run_fixture(Fixture(self.tmp, node={"nodejs22": ("22.1.0", files)}, units=("nodejs22",)))
        finding = self.advisory(proposal, "nodejs22", "CVE-2026-119586")
        self.assertEqual(finding["decision"], "AFFECTED")
        self.assertEqual(finding["copies"][0]["cited"][0]["state"], "PRESENT")

    def test_a_file_in_the_copy_but_in_no_build_list_is_absent_only_when_the_list_is_read(self):
        files = node_files(False)
        files["deps/nghttp2/src/shrpx_downstream.cc"] = "void forward() {\n  keep_alive();\n}\n"
        _, _, proposal = self.run_fixture(Fixture(self.tmp, node={"nodejs22": ("22.1.0", files)}, units=("nodejs22",)))
        row = self.advisory(proposal, "nodejs22", "CVE-2026-58055")["copies"][0]["patches"][0]["files"][0]
        self.assertEqual((row["state"], row["basis"]), ("ABSENT", "src/shrpx_downstream.cc is in no source list of deps/nghttp2/nghttp2.gyp"))
        files["deps/nghttp2/nghttp2.gyp"] = "{'targets': [{'target_name': 'nghttp2', 'sources': ['<!@(ls lib)']}]}\n"
        (self.tmp / "b").mkdir()
        _, _, proposal = self.run_fixture(Fixture(self.tmp / "b", node={"nodejs22": ("22.1.0", files)}, units=("nodejs22",)), "b-fontes")
        self.assertEqual(self.advisory(proposal, "nodejs22", "CVE-2026-58055")["decision"], "UNDETERMINED")

    def test_a_zlib_file_outside_the_build_list_is_absent_only_when_every_entry_is_expanded(self):
        commit = "8" * 40
        patch = ("--- a/contrib/untgz/untgz.c\n+++ b/contrib/untgz/untgz.c\n@@ -1,2 +1,2 @@\n int tgz(char *n) {\n"
                 "-    strcpy(buf, n);\n+    strncpy(buf, n, 1);\n")
        records = {**RECORDS, "CVE-2026-90009": record("CVE-2026-90009", vendor="zlib", product="zlib",
                                                       refs=(f"{GH}/madler/zlib/commit/{commit}",))}
        files = node_files(False)
        files["deps/zlib/contrib/untgz/untgz.c"] = "int tgz(char *n) {\n    strcpy(buf, n);\n}\n"
        expected = {"": "ABSENT", ", '<!@(ls contrib)'": "UNDETERMINED", ", '>!@(ls contrib)'": "UNDETERMINED"}
        for number, (extra, state) in enumerate(expected.items()):
            with self.subTest(entry=extra):
                root = self.tmp / f"case-{number}"
                root.mkdir()
                case = dict(files)
                case["deps/zlib/zlib.gyp"] = ZLIB_GYP.replace("'zlib.h']", f"'zlib.h'{extra}]")
                fixture = Fixture(root, records=records, node={"nodejs22": ("22.1.0", case)}, units=("nodejs22",),
                                  patches={("github", "madler/zlib", commit): patch})
                _, _, proposal = self.run_fixture(fixture, root.name + "-fontes")
                rows = {c["copy"]: c for c in self.advisory(proposal, "nodejs22", "CVE-2026-90009")["copies"]}
                self.assertEqual({k: v["state"] for k, v in rows.items()}, {"deps/zlib": state, "deps/v8/third_party/zlib": "ABSENT"})
                if extra:  # the reason is the list that cannot be read whole, not a missing name
                    self.assertIn("cannot be read whole", json.dumps(rows["deps/zlib"]))

    def test_the_cut_and_the_proposal_have_the_same_bytes_twice(self):
        fixture = Fixture(self.tmp)
        cap, first, proposal = self.run_fixture(fixture, "fontes-1")
        proof.recortar(cap, self.tmp / "fontes-2")
        files = sorted(p.relative_to(first).as_posix() for p in first.rglob("*") if p.is_file())
        self.assertEqual(files, sorted(p.relative_to(self.tmp / "fontes-2").as_posix()
                                       for p in (self.tmp / "fontes-2").rglob("*") if p.is_file()))
        for rel in files:
            self.assertEqual((first / rel).read_bytes(), (self.tmp / "fontes-2" / rel).read_bytes(), rel)
        self.assertEqual(proof.dump(proposal), proof.dump(proof.decidir(proof.Sources(self.tmp / "fontes-2"))))

    def decide_with(self, name, files=None, bodies=None, units=("nodejs22",)):
        root = self.tmp / name
        root.mkdir()
        fixture = Fixture(root, node={"nodejs22": ("22.1.0", files or node_files(False))}, units=units)
        for label, body in (bodies or {}).items():
            fixture.bodies[label] = (fixture.bodies[label][0], body, {})
        return self.run_fixture(fixture, name + "-fontes")[2]

    def test_absence_is_claimed_only_from_a_build_list_read_whole(self):
        nghttp2 = {  # the decision, and the reason the basis must give (each rule is seen apart from the others)
            "an unreadable gyp": ("{'targets': [", "UNDETERMINED", "cannot be read"),
            "an unexpanded entry": ("{'targets': [{'target_name': 'nghttp2', 'sources': ['lib/nghttp2_session.c', '<(extra)']}]}\n", "UNDETERMINED", "is not expanded by this tool"),
            "a list that names the missing file": ("{'targets': [{'target_name': 'nghttp2', 'sources': ['lib/nghttp2_session.c', 'src/shrpx_downstream.cc']}]}\n", "UNDETERMINED", "which the copy does not hold"),
            "the list in a variable of the file": ("{'variables': {'nghttp2_sources': ['lib/nghttp2_session.c']}, 'targets': [{'target_name': 'nghttp2', 'sources': ['<@(nghttp2_sources)']}]}\n", "NOT_AFFECTED", "is in no source list"),
            "a variable the file does not hold": ("{'targets': [{'target_name': 'nghttp2', 'sources': ['<@(nghttp2_sources)']}]}\n", "UNDETERMINED", "is not a list of plain names"),
            "a second listed source the copy does not hold": ("{'targets': [{'target_name': 'nghttp2', 'sources': ['lib/nghttp2_session.c', 'lib/ghost.c']}]}\n", "UNDETERMINED", "which the copy does not hold"),
            "an element that is not a name": ("{'targets': [{'target_name': 'nghttp2', 'sources': ['lib/nghttp2_session.c', 42]}]}\n", "UNDETERMINED", "something other than names"),
            "a source list that is not a list": ("{'targets': [{'target_name': 'nghttp2', 'sources': 'lib/nghttp2_session.c'}]}\n", "UNDETERMINED", "something other than names"),
            "a target_defaults source the copy does not hold": ("{'target_defaults': {'sources': ['lib/additional.c']}, 'targets': [{'target_name': 'nghttp2', 'sources': ['lib/nghttp2_session.c']}]}\n", "UNDETERMINED", "which the copy does not hold"),
            "a target_defaults branch with the cited file": ("{'target_defaults': {'conditions': [['OS==\"linux\"', {'sources': ['src/shrpx_downstream.cc']}]]}, 'targets': [{'target_name': 'nghttp2', 'sources': ['lib/nghttp2_session.c']}]}\n", "UNDETERMINED", "which the copy does not hold"),
            "a target_defaults with sources the copy holds": ("{'target_defaults': {'defines': ['_U_='], 'sources': ['lib/nghttp2_session.c']}, 'targets': [{'target_name': 'nghttp2', 'sources': ['lib/nghttp2_session.c']}]}\n", "NOT_AFFECTED", "is in no source list"),
            "a target_defaults with dependencies": ("{'target_defaults': {'dependencies': ['other']}, 'targets': [{'target_name': 'nghttp2', 'sources': ['lib/nghttp2_session.c']}, {'target_name': 'other', 'sources': ['lib/nghttp2_session.c']}]}\n", "UNDETERMINED", "target_defaults is not a plain list"),
            "an included file": ("{'includes': ['common.gypi'], 'targets': [{'target_name': 'nghttp2', 'sources': ['lib/nghttp2_session.c']}]}\n", "UNDETERMINED", "includes other gyp files"),
            "an include in the target": ("{'targets': [{'target_name': 'nghttp2', 'includes': ['common.gypi'], 'sources': ['lib/nghttp2_session.c']}]}\n", "UNDETERMINED", "includes other gyp files"),
            "a target_defaults in the true branch of a project condition": ("{'conditions': [['1==1', {'target_defaults': {'sources': ['lib/additional.c']}}]], 'targets': [{'target_name': 'nghttp2', 'sources': ['lib/nghttp2_session.c']}]}\n", "UNDETERMINED", "which the copy does not hold"),
            "a target_defaults in the else branch of a project condition": ("{'conditions': [['1==0', {}, {'target_defaults': {'sources': ['lib/additional.c']}}]], 'targets': [{'target_name': 'nghttp2', 'sources': ['lib/nghttp2_session.c']}]}\n", "UNDETERMINED", "which the copy does not hold"),
            "a target_defaults in a project condition, with dependencies": ("{'conditions': [['OS==\"linux\"', {'target_defaults': {'dependencies': ['other']}}]], 'targets': [{'target_name': 'nghttp2', 'sources': ['lib/nghttp2_session.c']}, {'target_name': 'other', 'sources': ['lib/nghttp2_session.c']}]}\n", "UNDETERMINED", "target_defaults is not a plain list"),
            "a target_defaults in a project condition, with sources the copy holds": ("{'conditions': [['1==1', {'target_defaults': {'sources': ['lib/nghttp2_session.c']}}]], 'targets': [{'target_name': 'nghttp2', 'sources': ['lib/nghttp2_session.c']}]}\n", "NOT_AFFECTED", "is in no source list"),
        }
        for number, (case, (gyp, decision, why)) in enumerate(nghttp2.items()):
            with self.subTest(component="nghttp2", case=case):
                files = {**node_files(False), "deps/nghttp2/nghttp2.gyp": gyp}
                proposal = self.decide_with(f"n-{number}", files)
                row = self.advisory(proposal, "nodejs22", "CVE-2026-58055")
                self.assertEqual(row["decision"], decision)
                self.assertIn(why, json.dumps(row))
        sqlite = {
            "an amalgamation that lists no file": ({"deps/sqlite/sqlite3.c": "int a;\nint b(void) { return 0; }\n"}, "UNDETERMINED"),
            "an unreadable gyp": ({"deps/sqlite/sqlite.gyp": "{'targets': "}, "UNDETERMINED"),
            "a list that does not select the amalgamation": ({"deps/sqlite/sqlite.gyp": "{'targets': [{'target_name': 'sqlite', 'sources': ['sqlite3.h']}]}\n"}, "UNDETERMINED"),
            "the real form, a variable of the file": ({"deps/sqlite/sqlite.gyp": "{'variables': {'sqlite_sources': ['sqlite3.c']}, 'targets': [{'target_name': 'sqlite', 'sources': ['<@(sqlite_sources)']}]}\n"}, "NOT_AFFECTED"),
            "a second listed source the copy does not hold": ({"deps/sqlite/sqlite.gyp": "{'targets': [{'target_name': 'sqlite', 'sources': ['sqlite3.c', 'ghost.c']}]}\n"}, "UNDETERMINED"),
            "an element that is not a name": ({"deps/sqlite/sqlite.gyp": "{'variables': {'sqlite_sources': ['sqlite3.c', None]}, 'targets': [{'target_name': 'sqlite', 'sources': ['<@(sqlite_sources)']}]}\n"}, "UNDETERMINED"),
            "an element that is not a name, in the target": ({"deps/sqlite/sqlite.gyp": "{'targets': [{'target_name': 'sqlite', 'sources': ['sqlite3.c', ['x.c']]}]}\n"}, "UNDETERMINED"),
            "a target_defaults source the copy does not hold": ({"deps/sqlite/sqlite.gyp": "{'target_defaults': {'sources': ['additional.c']}, 'targets': [{'target_name': 'sqlite', 'sources': ['sqlite3.c']}]}\n"}, "UNDETERMINED"),
            "an included file": ({"deps/sqlite/sqlite.gyp": "{'includes': ['common.gypi'], 'targets': [{'target_name': 'sqlite', 'sources': ['sqlite3.c']}]}\n"}, "UNDETERMINED"),
        }
        for case, (changed, decision) in sqlite.items():
            with self.subTest(component="sqlite", case=case):
                proposal = self.decide_with("s-" + str(len(case)) + case[:6].replace(" ", "-"), {**node_files(False), **changed})
                row = self.advisory(proposal, "nodejs22", "CVE-2026-119586")
                self.assertEqual(row["decision"], decision)
                if case == "a list that does not select the amalgamation":
                    self.assertIn("does not select the amalgamation", json.dumps(row))
        files = node_files(False)
        files.pop("deps/icu-small/source/common/ucnv_ct.cpp")
        proposal = self.decide_with("icu-missing", files)
        self.assertEqual(self.advisory(proposal, "nodejs22", "CVE-2026-137326")["decision"], "UNDETERMINED")
        # The minizip file of CVE-2026-90003 is ABSENT from deps/zlib: gyp would merge target_defaults and included
        # files into the target, which d46's reader of this checkout does not read; a target_defaults with no
        # source keeps the absence.
        for case, (head, state) in {"target_defaults with a source": ("{'target_defaults': {'sources': ['crc32.c']}, 'targets':", "UNDETERMINED"),
                                    "a branch of target_defaults with a source": ("{'target_defaults': {'conditions': [['OS==\"linux\"', {'sources': ['crc32.c']}]]}, 'targets':", "UNDETERMINED"),
                                    "an include": ("{'includes': ['common.gypi'], 'targets':", "UNDETERMINED"),
                                    "target_defaults with a source in a project condition": ("{'conditions': [['1==1', {'target_defaults': {'sources': ['crc32.c']}}]], 'targets':", "UNDETERMINED"),
                                    "target_defaults with a source in the else branch": ("{'conditions': [['1==0', {}, {'target_defaults': {'sources': ['crc32.c']}}]], 'targets':", "UNDETERMINED"),
                                    "target_defaults without a source": ("{'target_defaults': {'defines': ['_U_=']}, 'targets':", "ABSENT")}.items():
            with self.subTest(case=case):
                files = {**node_files(False), "deps/zlib/zlib.gyp": ZLIB_GYP.replace("{'targets':", head, 1)}
                proposal = self.decide_with("zlib-" + str(len(case)) + case[:6].replace(" ", "-"), files)
                row = next(c for c in self.advisory(proposal, "nodejs22", "CVE-2026-90003")["copies"] if c["copy"] == "deps/zlib")
                self.assertEqual(row["state"], state)
                if state == "UNDETERMINED":  # this module's reason, or d46's own once it reads includes (#335)
                    self.assertIn("this tool does not read", json.dumps(row))
        files = node_files(False)
        files["deps/zlib/zlib.gyp"] = ZLIB_GYP.replace("'zlib.h']", "'zlib.h', 'ghost.c']")  # a listed file the copy does not hold
        proposal = self.decide_with("zlib-ghost", files)
        copies = {c["copy"]: c["state"] for c in self.advisory(proposal, "nodejs22", "CVE-2026-90003")["copies"]}
        self.assertEqual(copies["deps/zlib"], "UNDETERMINED")  # it was ABSENT with the list the copy holds
        files = node_files(False)
        files.pop("deps/zlib/gzwrite.c")  # still in zlib.gyp
        proposal = self.decide_with("zlib-listed-missing", files)
        copies = {c["copy"]: c["state"] for c in self.advisory(proposal, "nodejs22", "CVE-2026-90002")["copies"]}
        self.assertEqual(copies["deps/zlib"], "UNDETERMINED")

    def test_a_tag_answer_must_be_the_one_of_the_tag_and_of_the_object_asked(self):
        ref, deref = proof.ref_label("sqlite/sqlite", "version-3.54.1"), proof.ref_label("sqlite/sqlite", "version-3.54.1") + "-deref"
        cases = {
            "the answer of another tag": {ref: json.dumps({"ref": "refs/tags/version-3.0.0",
                                                          "object": {"sha": SQLITE_TAG_OBJECT, "type": "tag"}}).encode()},
            "another tag object": {deref: json.dumps({"sha": "9" * 40, "tag": "version-3.54.1",
                                                     "object": {"sha": SQLITE_COMMIT, "type": "commit"}}).encode()},
            "the object of another tag name": {deref: json.dumps({"sha": SQLITE_TAG_OBJECT, "tag": "version-3.0.0",
                                                                 "object": {"sha": SQLITE_COMMIT, "type": "commit"}}).encode()},
            "no object id in either answer": {
                ref: json.dumps({"ref": "refs/tags/version-3.54.1", "object": {"type": "tag"}}).encode(),
                deref: json.dumps({"tag": "version-3.54.1", "object": {"sha": SQLITE_COMMIT, "type": "commit"}}).encode()},
            "the same malformed object id in both": {
                ref: json.dumps({"ref": "refs/tags/version-3.54.1", "object": {"sha": "xyz", "type": "tag"}}).encode(),
                deref: json.dumps({"sha": "xyz", "tag": "version-3.54.1", "object": {"sha": SQLITE_COMMIT, "type": "commit"}}).encode()},
        }
        for case, bodies in cases.items():
            with self.subTest(case=case):
                proposal = self.decide_with("t-" + str(len(case)) + case[:5].replace(" ", "-"), bodies=bodies)
                self.assertEqual(self.advisory(proposal, "nodejs22", "CVE-2026-119586")["decision"], "UNDETERMINED")

    def test_the_linked_zlib_copy_must_be_the_one_the_binary_reports(self):
        _, _, proposal = self.run_fixture(Fixture(self.tmp, inventory_zlib="1.2.13"))
        copies = {c["copy"]: c for c in self.advisory(proposal, "nodejs22", "CVE-2026-90001")["copies"]}
        self.assertEqual(copies["deps/zlib"]["state"], "UNDETERMINED")
        self.assertEqual(copies["deps/zlib"]["proof"], "binding")


class SourceTests(SourceProofCase):
    def test_a_package_other_than_the_pinned_one_makes_everything_undecided(self):
        fixture = Fixture(self.tmp)
        cap = fixture.write_capture()
        proof.unit_release = fixture.release
        for change in ({"sha256": "0" * 64}, {"bytes": 1}, {"commit": "b" * 40}):
            with self.subTest(change=change):
                proof.CVELIST = {**fixture.pinned, **change}
                out = self.tmp / f"fontes-{sorted(change)[0]}"
                proof.recortar(cap, out)
                proposal = proof.decidir(proof.Sources(out))
                for entry in proposal["units"].values():
                    self.assertEqual(entry["zlib"]["state"], "INCONCLUSIVE")
                    self.assertEqual({f["decision"] for f in entry["findings"]}, {"UNDETERMINED"})

    def test_a_node_source_that_is_not_the_approved_one_is_not_read(self):
        fixture = Fixture(self.tmp)
        proof.CVELIST = fixture.pinned
        proof.unit_release = lambda unit, candidate=None: (fixture.release(unit)[0], "0" * 64, fixture.release(unit)[2])
        cap = fixture.write_capture()
        proof.recortar(cap, self.tmp / "fontes")
        proposal = proof.decidir(proof.Sources(self.tmp / "fontes"))
        self.assertEqual(proposal["units"]["nodejs22"]["zlib"]["state"], "INCONCLUSIVE")
        self.assertIn("approved SHASUMS256.txt", proposal["units"]["nodejs22"]["zlib"]["basis"])

    def test_verificar_reproduces_and_sees_a_change(self):
        cap, out, _ = self.run_fixture(Fixture(self.tmp))
        self.assertEqual(proof.verificar(out, cap), [])
        index = json.loads((out / "INDEX.json").read_bytes())
        (out / "INDEX.json").write_bytes(proof.dump({**index, "missing": {"x": "y"}}))
        with self.assertRaisesRegex(proof.ProofError, "differs from MANIFEST"):
            proof.verificar(out, cap)

    def test_a_body_that_differs_from_the_capture_record_is_refused(self):
        fixture = Fixture(self.tmp)
        proof.CVELIST, proof.unit_release = fixture.pinned, fixture.release
        cap = fixture.write_capture()
        (cap / "files" / proof.patch_label("github", "madler/zlib", C_INFLATE)).write_bytes(b"other")
        with self.assertRaisesRegex(proof.ProofError, "body differs from coleta.json"):
            proof.recortar(cap, self.tmp / "fontes")

    def test_the_cli_prints_one_result_line(self):
        cap, out, _ = self.run_fixture(Fixture(self.tmp))
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(proof.main(["decidir", str(out)]), 0)
        self.assertRegex(buf.getvalue(), r"\ARESULT nodejs22=zlib:AFFECTED,icu:CVE-2026-137326:AFFECTED,"
                                         r"nghttp2:CVE-2026-58055:NOT_AFFECTED,sqlite:CVE-2026-119586:NOT_AFFECTED .* approval=none\n\Z")
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(proof.main(["verificar", str(out), str(cap)]), 0)
        self.assertEqual(buf.getvalue(), "RESULT PASS reproduced\n")

    def test_a_local_copy_of_the_package_needs_the_pinned_digest(self):
        class Clock:
            @staticmethod
            def utc_now():
                return None

            @staticmethod
            def iso(_):
                return "2026-12-01T00:00:00Z"

        # Since #217/7376027022 the digest is the one the release publishes for its asset (the producer hands the c1's
        # package to the c3), no longer a constant of this file: another digest or another size is refused before the copy.
        local = self.tmp / "bulk"
        local.write_bytes(b"not the package")
        url = "https://github.com/CVEProject/cvelistV5/releases/download/t/a_all_CVEs_at_midnight.zip.zip"
        for published, size in ((f"sha256:{'0' * 64}", len(b"not the package")), (f"sha256:{sha(b'not the package')}", 1),
                                (sha(b"not the package"), len(b"not the package")), (None, len(b"not the package"))):
            with self.subTest(published=published, size=size), \
                    self.assertRaisesRegex(proof.ProofError, "not the one the release publishes"):
                proof._declare_package(Clock, local, self.tmp / "target", url, size, published)
        self.assertFalse((self.tmp / "target").exists())
        doc = proof._declare_package(Clock, local, self.tmp / "target", url, len(b"not the package"), f"sha256:{sha(b'not the package')}")
        self.assertEqual((doc["outcome"], doc["url"], (self.tmp / "target").read_bytes()), ("declared", url, b"not the package"))


class ParserTests(unittest.TestCase):
    def test_hunks_are_read_by_their_line_counts(self):
        text = ("--- a/x.c\n+++ b/x.c\n@@ -1,3 +1,3 @@\n a;\n--- removed line that looks like a header\n"
                "+++ added line that looks like a header\n b;\n")
        self.assertEqual(proof.patch_files(text), {"x.c": [("a;\n-- removed line that looks like a header\nb;",
                                                            "a;\n++ added line that looks like a header\nb;")]})
        with self.assertRaisesRegex(proof.ProofError, "ends inside a hunk"):
            proof.patch_files("--- a/x.c\n+++ b/x.c\n@@ -1,3 +1,3 @@\n a;\n")

    def test_references_keep_only_the_component_repositories_and_c_files(self):
        doc = record("X", refs=(f"{GH}/madler/zlib/commit/{'c' * 40}", f"{GH}/other/zlib/commit/{'d' * 40}",
                                f"{GH}/madler/zlib/blob/v1/README#L1-L2", f"{GH}/madler/zlib/blob/v1/gzread.c#L5",
                                f"{GH}/sqlite/sqlite/blob/t/src/shell.c.in#L1-L3"))
        self.assertEqual(proof.references("zlib", doc), {"commits": [["github", "madler/zlib", "c" * 40]],
                                                          "cited": [["madler/zlib", "v1", "gzread.c", 5, 5]]})
        self.assertEqual(proof.references("sqlite", doc)["cited"], [["sqlite/sqlite", "t", "src/shell.c.in", 1, 3]])



def candidate_tree(base: Path, unit: str, version: str, inventory: dict, *, pins_version=None, assessment_inventory=None):
    """(c4) A candidate as data: <repo>/pipeline/release/<unit>/v<version>/ with PINS, SHASUMS256.txt and its signature,
    and the measurement of node_gate.py medir bound to that PINS. ``assessment_inventory`` also writes a coverage
    assessment in the candidate tree (bound to the same executables), which the tools must never read."""
    gate = proof.node_gate()
    repo = base / "repo"
    release = repo / "pipeline" / "release" / unit / f"v{version}"
    release.mkdir(parents=True)
    binaries = {arch: sha(f"{unit}-{version}-{arch}".encode()) for arch in gate.ARCHES}
    names = {arch: f"node-v{version}-linux-{gate.PLATFORMS[arch]}.tar.xz" for arch in gate.ARCHES}
    tarballs = {names[arch]: sha(f"tarball-{arch}-{version}".encode()) for arch in gate.ARCHES}
    source = sha(f"source-{version}".encode())
    pins = (f"version {pins_version or version}\n" + "".join(f"tarball {n} {h}\n" for n, h in sorted(tarballs.items()))
            + "".join(f"binary {gate.ARCHES[a]} {binaries[a]}\n" for a in sorted(gate.ARCHES))).encode()
    (release / "PINS").write_bytes(pins)
    (release / "SHASUMS256.txt").write_text(f"{source}  node-v{version}.tar.xz\n" + "".join(f"{h}  {n}\n" for n, h in sorted(tarballs.items())))
    (release / "SHASUMS256.txt.sig").write_bytes(b"fixture signature")
    measured = {"schema": gate.MEASUREMENT_SCHEMA, "unit": unit, "version": version, "pins_sha256": sha(pins),
                "runtime_image": "fixture", "subjects": [
                    {"architecture": a, "elf_machine": gate.ELF_MACHINES[a], "node_sha256": binaries[a], "tarball": names[a],
                     "tarball_sha256": tarballs[names[a]], "versions": {}, "inventory": dict(inventory), "empty_keys": []}
                    for a in sorted(gate.ARCHES)]}
    medicao = base / "medicao.json"
    medicao.write_text(json.dumps(measured))
    if assessment_inventory is not None:
        coverage = repo / "pipeline" / "release" / unit / "coverage"
        coverage.mkdir(parents=True)
        (coverage / "assessment.json").write_text(json.dumps({"subjects": [
            {"architecture": a, "node_sha256": binaries[a], "inventory": dict(assessment_inventory)} for a in sorted(gate.ARCHES)]}))
    return {"unit": unit, "repo": repo, "version": version, "medicao": medicao}, {"source": source, "pins": pins, "measured": measured}


class CandidateTests(unittest.TestCase):
    """(c4): a candidate is read with the code and keys of this checkout and the candidate tree only as data; its
    inventory is the authenticated measurement bound to its PINS, never its own assessment; anything partial, other
    or divergent is refused (ProofError), never read in part. Without a candidate, the approved release as before."""

    INVENTORY = {"zlib": "1.3.2", "icu": "78.4", "nghttp2": "1.70.1", "sqlite": "3.54.2"}

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)

    def tree(self, **options):
        return candidate_tree(self.base / f"c{len(list(self.base.iterdir()))}", "nodejs22", "22.99.1", self.INVENTORY, **options)

    def test_the_inventory_is_the_measured_one_bound_to_the_pins_never_the_candidate_assessment(self):
        candidate, made = self.tree(assessment_inventory={"zlib": "0.0.1"})
        version, inventory, binding = proof.candidate_inventory("nodejs22", candidate)
        self.assertEqual((version, inventory), ("22.99.1", self.INVENTORY))
        self.assertEqual(binding, {"pins_sha256": sha(made["pins"]), "medicao_sha256": sha(candidate["medicao"].read_bytes())})
        # the candidate's assessment given as the measurement is not a measurement: refused
        assessment = candidate["repo"] / "pipeline/release/nodejs22/coverage/assessment.json"
        with self.assertRaisesRegex(proof.ProofError, "cannot be read"):
            proof.candidate_inventory("nodejs22", {**candidate, "medicao": assessment})

    def test_a_candidate_whose_pins_diverges_from_the_measurement_is_refused(self):
        cases = {
            "another PINS": (lambda m, made: m.update(pins_sha256="0" * 64), "not of the PINS of the candidate"),
            "another executable": (lambda m, made: m["subjects"][0].update(node_sha256="0" * 64), "not of the executables"),
            "another tarball": (lambda m, made: m["subjects"][1].update(tarball_sha256="0" * 64), "not of the executables"),
            "another version": (lambda m, made: m.update(version="22.99.2"), "is not of the candidate"),
            "another unit": (lambda m, made: m.update(unit="nodejs24"), "cannot be read"),
        }
        for case, (change, message) in cases.items():
            with self.subTest(case=case):
                candidate, made = self.tree()
                measured = json.loads(candidate["medicao"].read_text())
                change(measured, made)
                candidate["medicao"].write_text(json.dumps(measured))
                with self.assertRaisesRegex(proof.ProofError, message):
                    proof.candidate_inventory("nodejs22", candidate)
        candidate, _ = self.tree(pins_version="22.99.2")  # a PINS that declares another version than its directory
        with self.assertRaisesRegex(proof.ProofError, "PINS of v22.99.1 declares"):
            proof.candidate_inventory("nodejs22", candidate)

    def test_a_partial_or_other_candidate_is_refused(self):
        candidate, _ = self.tree()
        cases = {
            "no measurement": ({**candidate, "medicao": None}, "needs --repo, --version and --medicao"),
            "no version": ({**candidate, "version": None}, "needs --repo, --version and --medicao"),
            "another unit": ({**candidate, "unit": "nodejs24"}, "not of nodejs22"),
            "a version that is not a directory of the candidate": ({**candidate, "version": "22.99.3"}, "is not a release directory"),
            "the trusted checkout as the candidate": ({**candidate, "repo": proof.TRUST_ROOT}, "is the trusted checkout"),
        }
        for case, (given, message) in cases.items():
            with self.subTest(case=case), self.assertRaisesRegex(proof.ProofError, message):
                proof.candidate_inventory("nodejs22", given)
        link = self.base / "linked"
        link.symlink_to(candidate["repo"], target_is_directory=True)
        with self.assertRaisesRegex(proof.ProofError, "is a link"):  # the candidate tree itself is never followed
            proof.candidate_inventory("nodejs22", {**candidate, "repo": link})
        inner, _ = self.tree()  # a release directory that is a link inside the candidate tree is not one of its releases
        real = inner["repo"] / "pipeline/release/nodejs22/v22.99.1"
        moved = self.base / "elsewhere"
        real.rename(moved)
        real.symlink_to(moved, target_is_directory=True)
        with self.assertRaisesRegex(proof.ProofError, "is not a release directory"):
            proof.candidate_inventory("nodejs22", inner)

    def test_the_source_of_a_candidate_comes_from_its_manifest_once_the_trusted_keys_verify_it(self):
        candidate, made = self.tree()
        tool = proof.d46()
        crypto = tool._trusted_module("pipeline.recipe_generator.crypto")
        resolver = tool._trusted_module("pipeline.recipe_generator.resolver")
        models = tool._trusted_module("pipeline.recipe_generator.models")
        seen = {}

        def trust(**kwargs):
            seen["trust"] = kwargs
            return "the trust of the checkout"

        def verify(**kwargs):
            seen["verify"] = kwargs

        with patch.object(resolver, "load_trust_policy", side_effect=trust), patch.object(crypto, "verify_manifest_signature", side_effect=verify):
            version, source, inventory = proof.candidate_release("nodejs22", candidate)
        self.assertEqual((version, source, inventory), ("22.99.1", made["source"], self.INVENTORY))
        self.assertEqual(seen["trust"]["git_dir"], proof.TRUST_ROOT)  # the keys of this checkout, never of the candidate
        self.assertRegex(seen["trust"]["trust_commit"], "^[0-9a-f]{40}$")
        self.assertEqual((seen["verify"]["trust"], seen["verify"]["pins_text"], seen["verify"]["signature_bytes"]),
                         ("the trust of the checkout", made["pins"].decode(), b"fixture signature"))
        refusal = models.RecipeGenerationError("INVALID_SIGNATURE", "the verifier rejects the signature")
        with patch.object(resolver, "load_trust_policy", side_effect=trust), \
                patch.object(crypto, "verify_manifest_signature", side_effect=refusal), \
                self.assertRaisesRegex(proof.ProofError, "not proven: INVALID_SIGNATURE"):
            proof.candidate_release("nodejs22", candidate)
        self.assertEqual(proof.unit_release("nodejs22")[0], proof.d46().release_version(proof.TRUST_ROOT, "nodejs22", None))

    def test_a_run_of_a_candidate_is_of_its_unit_alone(self):
        candidate, _ = self.tree()
        with self.assertRaisesRegex(proof.ProofError, "evaluated alone"):
            proof._candidate_units(["nodejs22", "nodejs24"], candidate)
        with self.assertRaisesRegex(proof.ProofError, "evaluated alone"):
            proof._candidate_units(["nodejs24"], candidate)
        self.assertEqual(proof._candidate_units(["nodejs22"], candidate), ["nodejs22"])
        self.assertEqual(proof._candidate_units(("nodejs22", "nodejs24"), None), ["nodejs22", "nodejs24"])

    def test_the_arguments_name_a_whole_candidate_or_none(self):
        parse = lambda *argv: proof.argparse.Namespace(repo=argv[0], version=argv[1], medicao=argv[2])
        self.assertIsNone(proof.candidate_of(parse(None, None, None), ["nodejs22", "nodejs24"]))
        with self.assertRaisesRegex(proof.ProofError, "together"):
            proof.candidate_of(parse(Path("r"), None, None), ["nodejs22"])
        with self.assertRaisesRegex(proof.ProofError, "alone"):
            proof.candidate_of(parse(Path("r"), "22.99.1", Path("m")), ["nodejs22", "nodejs24"])
        self.assertEqual(proof.candidate_of(parse(Path("r"), "22.99.1", Path("m")), ["nodejs22"])["unit"], "nodejs22")

    def test_each_architecture_is_bound_to_the_official_tarball_of_its_version_in_the_pins(self):
        # Codex A, P2 (#217/7366255535): the name that looked the tarball up in the PINS came from the subject itself, so a
        # subject with no tarball, or with the name and digest of the other architecture, passed. The name is now the official
        # one of the version and the architecture, the PINS must list it, and both digests must be the PINS's.
        gate = proof.node_gate()
        names = {arch: f"node-v22.99.1-linux-{gate.PLATFORMS[arch]}.tar.xz" for arch in gate.ARCHES}

        def arm64(m):
            return next(s for s in m["subjects"] if s["architecture"] == "arm64")

        def amd64(m):
            return next(s for s in m["subjects"] if s["architecture"] == "amd64")

        cases = {
            "no tarball in one architecture": lambda m: [arm64(m).pop(k) for k in ("tarball", "tarball_sha256")],
            "the tarball of the other architecture": lambda m: arm64(m).update(tarball=amd64(m)["tarball"], tarball_sha256=amd64(m)["tarball_sha256"]),
            "the right name with the other digest": lambda m: arm64(m).update(tarball_sha256=amd64(m)["tarball_sha256"]),
            "the tarball of another version": lambda m: arm64(m).update(tarball="node-v22.99.0-linux-arm64.tar.xz"),
            "no executable digest": lambda m: amd64(m).pop("node_sha256"),
            "the executable of the other architecture": lambda m: amd64(m).update(node_sha256=arm64(m)["node_sha256"]),
        }
        for case, change in cases.items():
            with self.subTest(case=case):
                candidate, _ = self.tree()
                measured = json.loads(candidate["medicao"].read_text())
                change(measured)
                candidate["medicao"].write_text(json.dumps(measured))
                with self.assertRaisesRegex(proof.ProofError, r"not of the executables of the PINS of the candidate \(node-v22\.99\.1-linux-"):
                    proof.candidate_inventory("nodejs22", candidate)
        # a PINS that does not list the official tarball of one architecture (only another name with its digest), with a
        # measurement bound to that very PINS, is refused too: the subject's name is never the key
        candidate, made = self.tree()
        pins = made["pins"].replace(names["arm64"].encode(), b"node-v22.99.1-headers.tar.xz")
        pins_file = candidate["repo"] / "pipeline/release/nodejs22/v22.99.1/PINS"
        pins_file.write_bytes(pins)
        measured = json.loads(candidate["medicao"].read_text())
        measured["pins_sha256"] = sha(pins)
        arm64(measured).update(tarball="node-v22.99.1-headers.tar.xz")
        candidate["medicao"].write_text(json.dumps(measured))
        with self.assertRaisesRegex(proof.ProofError, r"arm64: the measurement is not of the executables .*linux-arm64"):
            proof.candidate_inventory("nodejs22", candidate)
        # the same PINS, the subject with the official name and no digest at all: the PINS must list the name
        arm64(measured).update(tarball=names["arm64"])
        arm64(measured).pop("tarball_sha256")
        candidate["medicao"].write_text(json.dumps(measured))
        with self.assertRaisesRegex(proof.ProofError, r"arm64: the measurement is not of the executables .*linux-arm64"):
            proof.candidate_inventory("nodejs22", candidate)
        whole, _ = self.tree()  # the control: the whole measurement passes
        self.assertEqual(proof.candidate_inventory("nodejs22", whole)[0], "22.99.1")

    def test_the_binding_names_the_bytes_that_were_read_and_a_measurement_that_changes_meanwhile_is_refused(self):
        candidate, _ = self.tree()
        gate = proof.node_gate()
        real = gate.measurement_of

        def changing(unit, path):
            result = real(unit, path)
            path.write_bytes(path.read_bytes() + b" ")
            return result

        with patch.object(gate, "measurement_of", side_effect=changing), \
                self.assertRaisesRegex(proof.ProofError, "changed while it was read"):
            proof.candidate_inventory("nodejs22", candidate)
        link = self.base / "medicao-link.json"
        link.symlink_to(candidate["medicao"])
        with self.assertRaisesRegex(proof.ProofError, "cannot be read"):  # never through a link, for the digest too
            proof.candidate_inventory("nodejs22", {**candidate, "medicao": link})


class CandidateProofTests(SourceProofCase):
    """(c4, Codex A P2 #217/7366255535): the proof of a candidate names the PINS and the measurement its cut is bound to,
    so the composition can refuse a proof cut on another measurement; the proof of the approved release names none."""

    def cut(self, fixture, name, candidate=None, binding=None):
        proof.CVELIST = fixture.pinned
        proof.unit_release = fixture.release
        cap = fixture.write_capture()
        out = self.tmp / name
        with patch.object(proof, "candidate_inventory", side_effect=lambda unit, given: ("22.1.0", {}, binding)):
            proof.recortar(cap, out, candidate)
        return proof.decidir(proof.Sources(out))

    def test_the_proof_of_a_candidate_names_the_pins_and_measurement_of_its_cut(self):
        a = {"pins_sha256": "1" * 64, "medicao_sha256": "2" * 64}
        b = {"pins_sha256": "1" * 64, "medicao_sha256": "3" * 64}  # the same PINS, another measurement
        candidate = {"unit": "nodejs22", "repo": self.tmp, "version": "22.1.0", "medicao": self.tmp / "m"}
        one = self.cut(Fixture(self.tmp / "a", units=("nodejs22",)), "a-out", candidate, a)
        other = self.cut(Fixture(self.tmp / "b", units=("nodejs22",)), "b-out", candidate, b)
        self.assertEqual((one["units"]["nodejs22"]["candidate"], other["units"]["nodejs22"]["candidate"]), (a, b))
        drop = lambda doc: {**doc, "units": {u: {k: v for k, v in e.items() if k != "candidate"} for u, e in doc["units"].items()}}
        self.assertEqual(drop(one)["units"], drop(other)["units"])  # all else equal: only the binding tells them apart
        approved = self.cut(Fixture(self.tmp / "approved"), "approved-out")
        self.assertTrue(all("candidate" not in entry for entry in approved["units"].values()))


ASSET = "2026-12-01_all_CVEs_at_midnight.zip.zip"
ASSET_URL = f"https://github.com/CVEProject/cvelistV5/releases/download/{TAG}/{ASSET}"


def release_capture(fixture: Fixture, change=None) -> Path:
    """The capture of the fixture in the form of #217/7376027022: the release answer of the package, the reference of its
    tag and the package downloaded from the asset of that release (the (c1) closure's form). ``change`` edits the
    release answer, the reference and the record of the package before they are written."""
    cap = fixture.write_capture()
    doc = json.loads((cap / "coleta.json").read_text())
    bulk = next(r for r in doc["records"] if r["label"] == "cvelist-bulk")
    release = {"tag_name": TAG, "assets": [{"name": ASSET, "browser_download_url": ASSET_URL, "size": bulk["bytes"],
                                            "digest": f"sha256:{bulk['sha256']}"}]}
    ref = {"ref": f"refs/tags/{TAG}", "object": {"sha": PACKAGE_COMMIT, "type": "commit"}}
    bulk.update(url=ASSET_URL)
    if change:
        change(release, ref, bulk)
    for label, body in (("cvelist-release", json.dumps(release).encode()), ("cvelist-tag", json.dumps(ref).encode())):
        (cap / "files" / label).write_bytes(body)
        record = next((r for r in doc["records"] if r["label"] == label), None)
        if record is None:
            record = {"label": label, "kind": label, "method": "GET", "meta": None, "started_at": "2026-12-01T00:00:00Z",
                      "finished_at": "2026-12-01T00:00:01Z", "outcome": "ok", "status": 200, "file": f"files/{label}"}
            doc["records"].append(record)
        record.update(url=f"https://api.github.com/repos/CVEProject/cvelistV5/{label}", bytes=len(body), sha256=sha(body))
    (cap / "coleta.json").write_text(json.dumps(doc))
    return cap


class PackageOfTheClosureTests(SourceProofCase):
    """#217/7376027022 (option a of 7372815564): the c3 reads the cvelistV5 release the (c1) closure reads, authenticated
    by the c1's own rule (release answer, tag reference, published SHA-256 and size of the very asset downloaded), so
    the composition of the two sees one package; a package the release does not publish is unusable, never read."""

    def cut(self, fixture: Fixture, change=None, name="fontes") -> dict:
        proof.unit_release = fixture.release
        proof.CVELIST = {**fixture.pinned, "sha256": "0" * 64}  # the pinned constant plays no part in this form
        cap = release_capture(fixture, change)
        out = self.tmp / name
        proof.recortar(cap, out)
        return proof.decidir(proof.Sources(out))

    def test_the_package_is_the_release_of_the_closure_authenticated_by_its_rule(self):
        fixture = Fixture(self.tmp / "f")
        proposal = self.cut(fixture)
        cvelist = proposal["cvelist"]
        self.assertEqual((cvelist["usable"], cvelist["tag"], cvelist["commit"], cvelist["asset"], cvelist["sha256"]),
                         (True, TAG, PACKAGE_COMMIT, ASSET, fixture.pinned["sha256"]))
        self.assertTrue(all((self.tmp / "fontes" / "cvelist" / f"{label}.json").is_file() for label in ("cvelist-release", "cvelist-tag")))
        # the very fields the composition compares with the c1's (tag, SHA-256, commit) and the same decisions
        _, _, pinned = self.run_fixture(Fixture(self.tmp / "p"), "pinned")
        self.assertEqual(proposal["units"], pinned["units"])
        closure = proof.closure()
        c1 = {"tag": TAG, "sha256": fixture.pinned["sha256"], "ref_object": PACKAGE_COMMIT, "usable": True}
        self.assertEqual((c1["tag"], c1["sha256"], c1["ref_object"]), (cvelist["tag"], cvelist["sha256"], cvelist["commit"]))
        self.assertTrue(callable(closure.package_problems))

    def test_a_package_the_release_does_not_publish_is_never_read(self):
        other = f"sha256:{'0' * 64}"
        cases = {
            "another published digest": (lambda rel, ref, bulk: rel["assets"][0].update(digest=other), "is not the published"),
            "no published digest": (lambda rel, ref, bulk: rel["assets"][0].pop("digest"), "publishes no SHA-256"),
            "another size": (lambda rel, ref, bulk: rel["assets"][0].update(size=1), "truncated or other"),
            "two packages": (lambda rel, ref, bulk: rel["assets"].append(dict(rel["assets"][0], name="x" + ASSET)), "lists 2 packages"),
            "downloaded elsewhere": (lambda rel, ref, bulk: bulk.update(url="https://github.com/other/x.zip.zip"), "not downloaded from the asset"),
            "the tag of another release": (lambda rel, ref, bulk: ref.update(ref="refs/tags/other"), "not the tag of the release"),
            "a tag that is not a commit": (lambda rel, ref, bulk: ref["object"].update(type="tag"), "does not resolve to a commit"),
        }
        for case, (change, reason) in cases.items():
            with self.subTest(case=case):
                proposal = self.cut(Fixture(self.tmp / case.replace(" ", "-")), change, name=case.replace(" ", "-") + "-out")
                self.assertIs(proposal["cvelist"]["usable"], False)
                self.assertIn(reason, proposal["cvelist"]["reason"])
                for unit in proposal["units"].values():  # nothing decided from an unread package
                    self.assertEqual(unit["zlib"]["state"], "INCONCLUSIVE")
        fixture = Fixture(self.tmp / "no-release")
        proof.unit_release = fixture.release
        cap = release_capture(fixture)
        doc = json.loads((cap / "coleta.json").read_text())
        next(r for r in doc["records"] if r["label"] == "cvelist-release").update(outcome="http_403", status=403)
        (cap / "coleta.json").write_text(json.dumps(doc))
        proof.recortar(cap, self.tmp / "no-release-out")
        proposal = proof.decidir(proof.Sources(self.tmp / "no-release-out"))
        self.assertIn("the release of the package was not captured", proposal["cvelist"]["reason"])

    def test_the_capture_takes_the_tag_named_and_the_local_package_only_with_the_published_digest(self):
        fixture = Fixture(self.tmp / "f")
        proof.unit_release = fixture.release
        bulk_bytes = fixture.bodies["cvelist-bulk"][1]
        local = self.tmp / "c1-bulk"
        local.write_bytes(bulk_bytes)
        release = {"tag_name": TAG, "assets": [{"name": ASSET, "browser_download_url": ASSET_URL, "size": len(bulk_bytes),
                                                "digest": f"sha256:{sha(bulk_bytes)}"}]}
        ref = {"ref": f"refs/tags/{TAG}", "object": {"sha": PACKAGE_COMMIT, "type": "commit"}}
        calls = []

        class Collector:
            def __init__(self, out):
                self.out, self.records = Path(out), []
                (self.out / "files").mkdir(parents=True, exist_ok=True)

            def get(self, label, kind, url, meta=None):
                calls.append(url)
                body = {proof.CVELIST_RELEASE_URL.format(tag=TAG): json.dumps(release).encode(),
                        proof.CVELIST_REF_URL.format(tag=TAG): json.dumps(ref).encode()}.get(url)
                record = {"label": label, "kind": kind, "url": url, "started_at": "2026-12-01T00:00:00Z",
                          "finished_at": "2026-12-01T00:00:01Z", "outcome": "ok" if body else "http_404"}
                if body:
                    (self.out / "files" / label).write_bytes(body)
                    record.update(status=200, bytes=len(body), sha256=sha(body), file=f"files/{label}")
                self.records.append(record)
                return record, body

            def add_declared(self, *args):
                self.records.append({"label": args[0], "outcome": "declared"})

            def save(self, extra=None):
                doc = {"schema": 1, "records": self.records, **(extra or {})}
                (self.out / "coleta.json").write_text(json.dumps(doc))
                return doc

        import types
        fake = types.SimpleNamespace(ALLOWED_HOSTS=frozenset(), Collector=Collector, iso=lambda _: "2026-12-01T00:00:00Z",
                                     utc_now=lambda: None)
        tool = proof.d46()
        with patch.object(tool, "_trusted_module", side_effect=lambda name: fake):
            doc = proof.capturar(self.tmp / "cap", ("nodejs22",), {"cvelist-bulk": str(local)}, None, TAG)
            self.assertIn(proof.CVELIST_RELEASE_URL.format(tag=TAG), calls)
            self.assertNotIn(proof.CVELIST_LATEST_URL, calls)
            self.assertNotIn(ASSET_URL, calls)  # the c1's package, not downloaded again
            bulk = next(r for r in doc["records"] if r.get("label") == "cvelist-bulk")
            self.assertEqual((bulk["outcome"], bulk["url"], bulk["sha256"], bulk["meta"]["tag"]),
                             ("declared", ASSET_URL, sha(bulk_bytes), TAG))
            local.write_bytes(bulk_bytes + b" ")
            with self.assertRaisesRegex(proof.ProofError, "not the one the release publishes"):
                proof.capturar(self.tmp / "cap2", ("nodejs22",), {"cvelist-bulk": str(local)}, None, TAG)
            calls.clear()
            proof.capturar(self.tmp / "cap3", ("nodejs22",), {}, None, None)  # no tag named: the newest, as the c1
            self.assertIn(proof.CVELIST_LATEST_URL, calls)
            # the answer for the tag named is the release of another tag: no package is taken from it
            release["tag_name"] = "cve_other"
            local.write_bytes(bulk_bytes)
            with self.assertRaisesRegex(proof.ProofError, "needs the release of the package"):
                proof.capturar(self.tmp / "cap5", ("nodejs22",), {"cvelist-bulk": str(local)}, None, TAG)
            doc = proof.capturar(self.tmp / "cap6", ("nodejs22",), {}, None, TAG)
            self.assertFalse([r for r in doc["records"] if r.get("label") in ("cvelist-bulk", "cvelist-tag")])
            with self.assertRaisesRegex(proof.ProofError, "is not a tag name"):
                proof.capturar(self.tmp / "cap4", ("nodejs22",), {}, None, "../x")

    def with_package(self, members, outer=("cves.zip",), name="f") -> Fixture:
        fixture = Fixture(self.tmp / name)
        bulk = package_of(members, outer)
        fixture.bodies["cvelist-bulk"] = ("cvelist-bulk", bulk, {})  # the release answer publishes its size and SHA-256
        fixture.pinned.update(bytes=len(bulk), sha256=sha(bulk))
        return fixture

    def test_a_package_whose_members_conflict_is_never_read(self):
        # #217/7385503797 (Codex A): two physical members under one name, and a read by name returns the last one and
        # hides the first. The package is refused before any record is read: a name held twice whatever its bytes, and
        # a CVE under two names with different bytes, even when one of them is outside the scope of the scan.
        plain = members_in(package(RECORDS))
        path = next(n for n, _ in plain if n.endswith("/CVE-2026-58055.json"))
        other = json.dumps(record("CVE-2026-58055", vendor="nghttp2", product="nghttp2")).encode()  # the same cveId
        zlib_path = next(n for n, _ in plain if n.endswith("/CVE-2026-90002.json"))
        not_zlib = json.dumps(record("CVE-2026-90002")).encode()  # names no zlib: the scan at d744e849 never compared it
        cases = {
            "one path, conflicting bytes": (plain + [(path, other)], ("cves.zip",), f"the archive of the cvelistV5 package holds {path} twice"),
            "one path, the same bytes": (plain + [(path, dict(plain)[path])], ("cves.zip",), f"the archive of the cvelistV5 package holds {path} twice"),
            "the outer archive holds its name twice": (plain, ("cves.zip", "cves.zip"),
                                                       "the cvelistV5 package holds cves.zip twice"),
            "two paths, conflicting bytes": (plain + [("b/" + path, other)], ("cves.zip",),
                                             "CVE-2026-58055 appears twice with different bytes"),
            "two paths, one outside the scope": (plain + [("b/" + zlib_path, not_zlib)], ("cves.zip",),
                                                 "CVE-2026-90002 appears twice with different bytes"),
        }
        for case, (members, outer, reason) in cases.items():
            with self.subTest(case=case):
                slug = case.replace(" ", "-").replace(",", "")
                fixture = self.with_package(members, outer, slug)
                proposal = self.cut(fixture, name=slug + "-out")
                self.assertIs(proposal["cvelist"]["usable"], False)
                self.assertIn(f"the package cannot be read: {reason}", proposal["cvelist"]["reason"])
                for unit in proposal["units"].values():  # nothing decided from an unread package
                    self.assertEqual(unit["zlib"]["state"], "INCONCLUSIVE")
                self.assertFalse(list((self.tmp / (slug + "-out")).rglob("CVE-*.json")))  # no record cut
                with self.assertRaisesRegex(proof.ProofError, re.escape(reason)):  # the capture reads it as the cut
                    proof.scan_package(fixture.root / "capture" / "files" / "cvelist-bulk")

    def test_a_record_under_two_paths_with_the_same_bytes_is_one_record(self):
        # the rule of the c1 (d41_closure.scan_cvelist), kept: one CVE under two names with the same bytes is that record
        plain = members_in(package(RECORDS))
        path, body = next((n, b) for n, b in plain if n.endswith("/CVE-2026-58055.json"))
        proposal = self.cut(self.with_package(plain + [("b/" + path, body)], name="two"), name="two-out")
        self.assertIs(proposal["cvelist"]["usable"], True)
        self.assertEqual(proposal["units"], self.cut(Fixture(self.tmp / "plain"), name="plain-out")["units"])
        self.assertEqual((self.tmp / "two-out" / "cvelist" / "CVE-2026-58055.json").read_bytes(), body)


GNUPG_TOOLS = ("bash", "gpg", "gpgv", "sha256sum")
requires_gnupg = unittest.skipUnless(
    all(shutil.which(tool) for tool in GNUPG_TOOLS) or os.environ.get("CI") == "true",
    "GnuPG (gpg and gpgv) is not installed here; CI runs these tests",
)


@requires_gnupg
class CandidateSignatureTests(unittest.TestCase):
    """(c4), the real verifier: the signed release of this checkout (its PINS, SHASUMS256.txt and Node's detached
    signature) given as a candidate tree is verified with the pinned keys of the trust commit, and its source is the
    approved one; one byte changed in the manifest is rejected by GnuPG. In CI this always runs (CI=true)."""

    def test_the_real_signed_manifest_of_a_release_verifies_and_a_changed_one_does_not(self):
        tool, gate = proof.d46(), proof.node_gate()
        version, source, inventory = proof.unit_release("nodejs22")
        rel = f"{tool.unit_policy('nodejs22')['release_dir']}/v{version}"
        with tempfile.TemporaryDirectory() as name:
            base = Path(name)
            release = base / "repo" / rel
            release.mkdir(parents=True)
            for file in ("PINS", "SHASUMS256.txt", "SHASUMS256.txt.sig"):
                (release / file).write_bytes(tool.release_file(proof.TRUST_ROOT, f"{rel}/{file}"))
            pins = (release / "PINS").read_bytes()
            _, tarballs, binaries = gate.release_pins(pins.decode())
            names = {arch: f"node-v{version}-linux-{gate.PLATFORMS[arch]}.tar.xz" for arch in gate.ARCHES}
            measured = {"schema": gate.MEASUREMENT_SCHEMA, "unit": "nodejs22", "version": version, "pins_sha256": sha(pins),
                        "runtime_image": "fixture", "subjects": [
                            {"architecture": a, "elf_machine": gate.ELF_MACHINES[a], "node_sha256": binaries[gate.ARCHES[a]],
                             "tarball": names[a], "tarball_sha256": tarballs[names[a]], "versions": {}, "inventory": dict(inventory),
                             "empty_keys": []} for a in sorted(gate.ARCHES)]}
            (base / "medicao.json").write_text(json.dumps(measured))
            candidate = {"unit": "nodejs22", "repo": base / "repo", "version": version, "medicao": base / "medicao.json"}
            self.assertEqual(proof.candidate_release("nodejs22", candidate), (version, source, inventory))
            manifest = (release / "SHASUMS256.txt").read_bytes()
            (release / "SHASUMS256.txt").write_bytes(manifest.replace(source.encode(), ("0" * 64).encode(), 1))
            with self.assertRaisesRegex(proof.ProofError, "not proven"):
                proof.candidate_release("nodejs22", candidate)

if __name__ == "__main__":
    unittest.main()
