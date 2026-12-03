"""Tests of the D41 closure by component (#217, slice (c1)): pipeline/scripts/d41_closure.py.

Offline: no network, no AWS. A synthetic capture in the collector's format (feeds, vendor pages, the Node index, a
cvelistV5 release package as an archive of an archive of CVE 5 records) is cut and decided against the approved
inventories of this checkout (nodejs22 and nodejs24, 21 components each).
"""
from contextlib import redirect_stdout
import copy
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
import zipfile

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("d41_closure", ROOT / "pipeline/scripts/d41_closure.py")
closure = importlib.util.module_from_spec(spec)
spec.loader.exec_module(closure)

TAG = "cve_2026-12-01_0000Z"
ASSET = "2026-12-01_all_CVEs_at_midnight.zip.zip"
COMMIT = "a" * 40


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


UPSTREAM_VENDOR = {"c-ares": "c-ares", "openssl": "OpenSSL", "sqlite": "SQLite", "brotli": "Google", "zstd": "Facebook"}


def cve_record(cve, product, versions=None, default=None, state="PUBLISHED", assigner="test", extra=None, vendor=None):
    vendor = vendor if vendor is not None else UPSTREAM_VENDOR.get(product.lower(), "someone")
    entry = {"vendor": vendor, "product": product, **({"versions": versions} if versions is not None else {}),
             **({"defaultStatus": default} if default else {}), **(extra or {})}
    return {"cveMetadata": {"cveId": cve, "state": state, "assignerShortName": assigner},
            "containers": {"cna": {"affected": [entry]}}}


def bulk(records: dict[str, dict]) -> bytes:
    """The release package: an archive holding one archive of cves/<year>/<n>xxx/<CVE>.json."""
    inner = io.BytesIO()
    with zipfile.ZipFile(inner, "w") as archive:
        for cve, record in records.items():
            year = cve.split("-")[1]
            archive.writestr(f"cves/{year}/1xxx/{cve}.json", json.dumps(record))
        archive.writestr("cves/delta.json", "{}")
    outer = io.BytesIO()
    with zipfile.ZipFile(outer, "w") as archive:
        archive.writestr("cves.zip", inner.getvalue())
    return outer.getvalue()


RECORDS = {
    # c-ares: the CNA bounds the range below 1.34.9 but states no defaultStatus (silent); the feed's patched 1.34.7
    # decides it.
    "CVE-2026-33630": cve_record("CVE-2026-33630", "c-ares", [{"version": ">= 1.32.3, < 1.34.7", "status": "affected"}]),
    # OpenSSL: affected by the CNA's own rule.
    "CVE-2026-90001": cve_record("CVE-2026-90001", "OpenSSL", [{"version": "3.5.0", "lessThan": "3.5.10", "status": "affected"}],
                                 default="unaffected", assigner="openssl"),
    # OpenSSL: an older line only, unaffected by its defaultStatus.
    "CVE-2016-0001": cve_record("CVE-2016-0001", "openssl", [{"version": "1.0.2", "lessThan": "1.0.2h", "status": "affected"}],
                                default="unaffected", assigner="openssl"),
    # SQLite: an unreadable start, an upper bound that excludes 3.54.1: the rule does not apply; defaultStatus decides.
    "CVE-2019-0002": cve_record("CVE-2019-0002", "SQLite", [{"version": "unspecified", "lessThan": "3.30.0", "status": "affected"}],
                                default="unaffected"),
    # brotli: the CNA puts 1.1.0 affected, but a Node security release names it: the Node index decides.
    "CVE-2026-111497": cve_record("CVE-2026-111497", "brotli", [{"version": "1.1.0", "lessThan": "1.1.1", "status": "affected"}],
                                  default="unaffected"),
    # zstd: a rule that does not reach 1.5.7 and no defaultStatus: silent, and no repository advisory decides it.
    "CVE-2019-0003": cve_record("CVE-2019-0003", "zstd", [{"version": "1.0.0", "lessThan": "1.3.8", "status": "affected"}]),
    # A rejected record of a product: never an advisory.
    "CVE-2026-90002": cve_record("CVE-2026-90002", "OpenSSL", [], state="REJECTED"),
    # A record of an unrelated product with a name no component uses: never kept.
    "CVE-2026-90003": cve_record("CVE-2026-90003", "something-else", [{"version": "1.0", "status": "affected"}]),
}
FEEDS = {
    "ares": [{"ghsa_id": "GHSA-6wfj-rwm7-3542", "cve_id": "CVE-2026-33630", "state": "published",
              "vulnerabilities": [{"package": {"name": "c-ares"}, "vulnerable_version_range": "> 1.32.3",
                                   "patched_versions": "1.34.7"}]}],
    "simdutf": [{"ghsa_id": "GHSA-2hcf-vh97-g9vq", "cve_id": None, "state": "published",
                 "vulnerabilities": [{"package": {"name": "simdutf"}, "vulnerable_version_range": ">= 5.6.4, < 9.2.1",
                                      "patched_versions": "9.2.1"}]}],
    "uv": [{"ghsa_id": "GHSA-f74f-cvh7-c6q6", "cve_id": "CVE-2024-24806", "state": "published",
            "vulnerabilities": [{"package": {"name": ""}, "vulnerable_version_range": ">= v1.24.0",
                                 "patched_versions": "v1.48.0"}]}],
}
PAGES = {"openssl": b"<html>CVE-2026-90001 CVE-2016-0001 CVE-2026-90002</html>",
         "sqlite": b"<html><td>CVE-2019-0002</td></html>"}
NODE_INDEX = {"204": {"cve": ["CVE-2026-111497"], "vulnerable": "22.x || 24.x", "patched": "^22.23.0 || ^24.10.0"}}


class Fixture:
    def __init__(self, base: Path, *, records=None, feeds=None, pages=None, node=NODE_INDEX, package=None,
                 published=None, asset_size=None, drop=(), release_tag=TAG, assets=None, asset_url=None, tag_type="commit"):
        self.root = base / "capture"
        files = self.root / "files"
        files.mkdir(parents=True)
        self.records = []
        units = ["nodejs22", "nodejs24"]
        components = sorted({n for u in units for n in closure.unit_inventory(u)[1]})
        feeds = {**{n: [] for n in components if closure.COMPONENTS.get(n, {}).get("class") == "A"}, **(feeds if feeds is not None else FEEDS)}
        package = bulk(records if records is not None else RECORDS) if package is None else package
        bodies = {closure.feed_label(n): json.dumps(items).encode() for n, items in feeds.items()}
        bodies.update({f"page-{n}": data for n, data in (pages if pages is not None else PAGES).items()})
        if node is not None:
            bodies["node-index"] = json.dumps(node).encode()
        asset = {"name": ASSET, "browser_download_url": asset_url or "https://example.invalid/cvelist-bulk",
                 "size": len(package) if asset_size is None else asset_size,
                 **({} if published == "" else {"digest": f"sha256:{sha(package)}" if published is None else published})}
        bodies["cvelist-release"] = json.dumps({"tag_name": release_tag,
                                                "assets": [asset] if assets is None else assets(asset)}).encode()
        bodies["cvelist-tag"] = json.dumps({"ref": f"refs/tags/{TAG}", "object": {"sha": COMMIT, "type": tag_type}}).encode()
        for i, (label, body) in enumerate(bodies.items()):
            if label in drop:
                continue
            self.add(label, body, i)
        if "cvelist-bulk" not in drop:
            self.add("cvelist-bulk", package, 99, meta={
                "tag": TAG, "asset": ASSET, "asset_size": len(package) if asset_size is None else asset_size,
                "asset_digest": f"sha256:{sha(package)}" if published is None else published})
        (self.root / "coleta.json").write_text(json.dumps({"schema": 1, "records": self.records, "units": units}))

    def add(self, label, body, i, meta=None):
        (self.root / "files" / label).write_bytes(body)
        self.records.append({"label": label, "kind": label.split("-")[0], "method": "GET",
                             "url": f"https://example.invalid/{label}", "outcome": "ok", "status": 200,
                             "started_at": f"2026-12-01T00:00:{i % 60:02d}.000000Z",
                             "finished_at": f"2026-12-01T00:00:{i % 60:02d}.500000Z",
                             "bytes": len(body), "sha256": sha(body), "file": f"files/{label}", "meta": meta or {}})


class ClosureTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)

    def decide(self, **fixture):
        capture = Fixture(self.base / f"f{len(list(self.base.iterdir()))}", **fixture).root
        out = capture.parent / "sources"
        closure.recortar(capture, out)
        return capture, out, closure.decidir(closure.Sources(out))

    def component(self, proposal, unit, name):
        return next(c for c in proposal["units"][unit]["components"] if c["name"] == name)

    def advisory(self, row, ident):
        return next(a for a in row["advisories"] if a["id"] == ident)

    def test_the_proposal_per_component_and_unit(self):
        _, _, proposal = self.decide()
        self.assertEqual((proposal["approval"], proposal["schema"]), ("none", closure.PROPOSAL_SCHEMA))
        openssl = self.component(proposal, "nodejs22", "openssl")
        self.assertEqual(openssl["state"], "AFFECTED")
        self.assertEqual(self.advisory(openssl, "CVE-2026-90001")["decision"], "AFFECTED")
        self.assertEqual(self.advisory(openssl, "CVE-2016-0001")["decision"], "UNAFFECTED")
        self.assertEqual(self.advisory(openssl, "CVE-2026-90002")["decision"], "EXCLUDED")  # rejected record
        self.assertEqual(self.component(proposal, "nodejs22", "sqlite")["state"], "COMPLETE")  # upper bound rule
        self.assertEqual(self.component(proposal, "nodejs22", "acorn")["state"], "COMPLETE")  # empty set, both sources read
        zstd = self.component(proposal, "nodejs22", "zstd")  # silent and nothing else: never "unaffected"
        self.assertEqual((zstd["state"], self.advisory(zstd, "CVE-2019-0003")["decision"]), ("INCONCLUSIVE", "UNDECIDED"))
        for unit in ("nodejs22", "nodejs24"):
            self.assertEqual(self.component(proposal, unit, "v8")["state"], "INCONCLUSIVE")
            self.assertEqual(self.component(proposal, unit, "zlib")["state"], "INCONCLUSIVE")
            self.assertEqual(proposal["units"][unit]["result"], "REJECT")  # OpenSSL affected

    def test_a_silent_cna_falls_back_to_the_advisory_range_and_its_patched_version(self):
        _, _, proposal = self.decide()
        ares = self.component(proposal, "nodejs22", "ares")
        self.assertEqual(self.advisory(ares, "CVE-2026-33630")["decision"], "UNAFFECTED")  # patched 1.34.7 <= 1.34.9
        self.assertEqual(ares["state"], "COMPLETE")
        uv = self.component(proposal, "nodejs22", "uv")
        self.assertEqual(self.advisory(uv, "CVE-2024-24806")["decision"], "UNAFFECTED")  # "v1.48.0" read
        simdutf = self.component(proposal, "nodejs24", "simdutf")
        self.assertEqual((simdutf["state"], self.advisory(simdutf, "GHSA-2hcf-vh97-g9vq")["decision"]), ("AFFECTED", "AFFECTED"))

    def test_a_node_security_release_decides_never_the_label(self):
        _, _, proposal = self.decide()
        brotli = self.component(proposal, "nodejs22", "brotli")
        row = self.advisory(brotli, "CVE-2026-111497")
        self.assertEqual(row["decision"], "UNAFFECTED")
        self.assertIn("Node advisory 204", row["basis"])
        _, _, proposal = self.decide(node={"204": {**NODE_INDEX["204"], "patched": "^22.99.0 || ^24.99.0"}})
        self.assertEqual(self.advisory(self.component(proposal, "nodejs22", "brotli"), "CVE-2026-111497")["decision"], "AFFECTED")

    def test_an_unusable_package_makes_every_a_and_b_component_inconclusive(self):
        cases = {
            "another digest": {"published": "sha256:" + "0" * 64},
            "truncated": {"asset_size": 10 ** 9},
            "not an archive": {"package": b"not a zip"},
            "not captured": {"drop": ("cvelist-bulk",)},
            "another tag": {"release_tag": "cve_2026-11-30_2300Z"},
            "no published digest": {"published": ""},
            "a digest that is not sha256:<64 hex>": {"published": "sha256:abc"},
            "two packages in the release": {"assets": lambda a: [a, {**a, "name": "other" + ASSET}]},
            "downloaded from another URL": {"asset_url": "https://example.invalid/elsewhere"},
            "a tag that is not a commit": {"tag_type": "tag"},
        }
        for name, fixture in cases.items():
            with self.subTest(case=name):
                _, _, proposal = self.decide(**fixture)
                for unit, data in proposal["units"].items():
                    states = {c["name"]: c["state"] for c in data["components"]}
                    self.assertEqual(set(states.values()), {"INCONCLUSIVE"}, (unit, states))
                    self.assertEqual(data["result"], "INDETERMINATE")
                self.assertFalse(proposal["cvelist"]["usable"])

    def test_a_missing_or_full_feed_and_a_missing_page_are_inconclusive(self):
        full = [{"ghsa_id": f"GHSA-{i:04d}", "cve_id": None, "vulnerabilities": []} for i in range(closure.FEED_PAGE)]
        _, _, proposal = self.decide(feeds={**FEEDS, "acorn": full}, drop=(closure.feed_label("ada"), "page-sqlite"))
        acorn, ada, sqlite = (self.component(proposal, "nodejs22", n) for n in ("acorn", "ada", "sqlite"))
        self.assertEqual((acorn["state"], ada["state"], sqlite["state"]), ("INCONCLUSIVE",) * 3)
        self.assertIn("may be truncated", acorn["basis"])
        self.assertIn("was not captured", ada["basis"])
        _, _, proposal = self.decide(node=None)
        self.assertIn("Node security index", self.component(proposal, "nodejs22", "acorn")["basis"])

    def test_the_cut_keeps_only_the_records_of_the_products(self):
        _, out, proposal = self.decide()
        kept = sorted(p.name for p in (out / "cvelist").glob("CVE-*.json"))
        self.assertEqual(kept, sorted(f"{c}.json" for c in RECORDS if c != "CVE-2026-90003"))
        self.assertEqual(proposal["cvelist"]["scanned"], len(RECORDS))
        index = json.loads((out / "INDEX.json").read_text())
        self.assertEqual(index["cvelist"]["by_component"]["openssl"], ["CVE-2016-0001", "CVE-2026-90001", "CVE-2026-90002"])

    def test_verificar_derives_the_cut_again(self):
        capture, out, _ = self.decide()
        self.assertEqual(closure.verificar(out, capture), [])
        (out / "feeds/acorn.json").write_text("[]\n")
        closure.d46().write_manifest(out)
        self.assertEqual(closure.verificar(out, capture), ["feeds/acorn.json: differs"])
        (out / "feeds/acorn.json").write_bytes((capture / "files/feed-acorn").read_bytes())
        (out / "feeds/extra.json").write_text("[]\n")
        closure.d46().write_manifest(out)
        self.assertEqual(closure.verificar(out, capture), ["feeds/extra.json: not derived from the capture"])

    def test_a_body_that_is_not_the_recorded_one_is_refused(self):
        capture = Fixture(self.base / "altered").root
        (capture / "files/feed-acorn").write_text('[{"ghsa_id": "x"}]')
        with self.assertRaisesRegex(closure.ClosureError, "feed-acorn: body differs from coleta.json"):
            closure.recortar(capture, self.base / "altered-out")

    def test_a_product_name_alone_is_no_identity(self):
        homonyms = {
            # the Rust crate "openssl": its entry names no repository; the record's sfackler/rust-openssl is another
            # product's entry (rust-openssl), so the shared owner is no link to this one: not proven
            "CVE-2023-53159": {"cveMetadata": {"cveId": "CVE-2023-53159", "state": "PUBLISHED", "assignerShortName": "mitre"},
                               "containers": {"cna": {"affected": [
                                   {"vendor": "sfackler", "product": "openssl", "defaultStatus": "unaffected",
                                    "versions": [{"version": "0.10.0", "lessThan": "0.10.48", "status": "affected"}]},
                                   {"packageName": "rust-openssl", "collectionURL": "https://github.com/sfackler/rust-openssl",
                                    "defaultStatus": "unaffected", "versions": [{"version": "0", "lessThan": "0.10.48", "status": "affected"}]}]}}},
            # a distribution package of the same name: identity not proven, never decided by its versions
            "CVE-2026-90010": cve_record("CVE-2026-90010", "Red Hat Enterprise Linux 9", [{"version": "0", "lessThan": "1:3.0.7", "status": "affected"}],
                                         default="unaffected", vendor="Red Hat", extra={"packageName": "openssl"}),
            # PHP's extension "openssl": another vendor without a repository: not proven
            "CVE-2026-90011": cve_record("CVE-2026-90011", "php", [{"version": "8.0", "lessThan": "8.1", "status": "affected"}],
                                         default="unaffected", vendor="php", extra={"packageName": "openssl"}),
            # the upstream's repository proves the identity even with an unknown vendor spelling
            "CVE-2026-90012": cve_record("CVE-2026-90012", "openssl", [{"version": "3.5.0", "lessThan": "3.5.10", "status": "affected"}],
                                         default="unaffected", vendor="OpenSSL Inc", extra={"repo": "https://github.com/openssl/openssl"}),
            # a fork that keeps the product name but names its own repository: another project
            "CVE-2026-90014": cve_record("CVE-2026-90014", "openssl", [{"version": "0", "lessThan": "1.0", "status": "affected"}],
                                         default="unaffected", vendor="someone", extra={"repo": "https://github.com/someone/openssl-fork"}),
            # a legacy n/a vendor: not proven
            "CVE-2026-90013": cve_record("CVE-2026-90013", "openssl", [{"version": "0", "lessThan": "1.0", "status": "affected"}],
                                         default="unaffected", vendor="n/a"),
        }
        _, _, proposal = self.decide(records={**RECORDS, **homonyms})
        openssl = self.component(proposal, "nodejs22", "openssl")
        rows = {a["id"]: (a["decision"], a.get("identity")) for a in openssl["advisories"]}
        self.assertEqual(rows["CVE-2023-53159"], ("UNDECIDED", "UNPROVEN"))
        self.assertEqual(rows["CVE-2026-90010"], ("UNDECIDED", "UNPROVEN"))
        self.assertEqual(rows["CVE-2026-90011"], ("UNDECIDED", "UNPROVEN"))
        self.assertEqual(rows["CVE-2026-90012"], ("AFFECTED", "UPSTREAM"))
        self.assertEqual(rows["CVE-2026-90013"], ("UNDECIDED", "UNPROVEN"))
        self.assertEqual(rows["CVE-2026-90014"], ("EXCLUDED", "OTHER"))
        self.assertEqual(rows["CVE-2026-90001"], ("AFFECTED", "UPSTREAM"))
        self.assertIn("vendor sfackler", self.advisory(openssl, "CVE-2023-53159")["basis"])
        self.assertIn("someone/openssl-fork", self.advisory(openssl, "CVE-2026-90014")["basis"])
        # a record the vendor page names is the component's even when its CNA entry is of another project
        _, _, proposal = self.decide(records={**RECORDS, **homonyms},
                                     pages={**PAGES, "openssl": PAGES["openssl"] + b" CVE-2026-90014"})
        row = self.advisory(self.component(proposal, "nodejs22", "openssl"), "CVE-2026-90014")
        self.assertEqual(row["decision"], "UNDECIDED")

    def test_only_the_entries_that_name_the_product_speak_for_it(self):
        def record(cve, *entries):
            return {"cveMetadata": {"cveId": cve, "state": "PUBLISHED", "assignerShortName": "mitre"},
                    "containers": {"cna": {"affected": list(entries)}}}
        brotli = {"product": "brotli", "defaultStatus": "unaffected",
                  "versions": [{"version": "1.0.0", "lessThan": "1.2.0", "status": "affected"}]}
        cases = {
            # Codex C's case: a legacy n/a entry for brotli and an OpenSSL entry with OpenSSL's repository: the
            # second explains its own provenance, not brotli's
            "an entry of another product": (record("CVE-2026-90020", {**brotli, "vendor": "n/a"},
                                                   {"vendor": "OpenSSL", "product": "openssl", "repo": "https://github.com/openssl/openssl",
                                                    "versions": [{"version": "3.0.0", "lessThan": "3.0.1", "status": "affected"}]}),
                                            ("UNDECIDED", "UNPROVEN"), "INCONCLUSIVE"),
            # the brotli entry's vendor owns the repository another product's entry names: the same owner of two
            # products is no link from this entry to that repository (Codex C, 7355000014): not proven
            "the vendor owns the other repository": (record("CVE-2026-90020", {**brotli, "vendor": "someone"},
                                                            {"packageName": "brotli-rs", "collectionURL": "https://github.com/someone/brotli-rs"}),
                                                     ("UNDECIDED", "UNPROVEN"), "INCONCLUSIVE"),
            # a homonym proven by its own entry, which names its own repository: another project
            "a homonym with its own repository": (record("CVE-2026-90020", {**brotli, "vendor": "someone", "repo": "https://github.com/someone/brotli-fork"}),
                                                  ("EXCLUDED", "OTHER"), "COMPLETE"),
            # a repository of another owner says nothing of this entry
            "another owner's repository": (record("CVE-2026-90020", {**brotli, "vendor": "someone"},
                                                  {"packageName": "x", "collectionURL": "https://github.com/other/x"}),
                                           ("UNDECIDED", "UNPROVEN"), "INCONCLUSIVE"),
            # one entry of the product is another project's, a second one is not proven: not proven
            "one product entry proven other, one not": (record("CVE-2026-90020", {**brotli, "vendor": "n/a"},
                                                               {**brotli, "vendor": "someone", "repo": "https://github.com/someone/brotli-fork"}),
                                                        ("UNDECIDED", "UNPROVEN"), "INCONCLUSIVE"),
        }
        for case, (doc, decision, state) in cases.items():
            with self.subTest(case=case):
                _, _, proposal = self.decide(records={**RECORDS, "CVE-2026-90020": doc})
                row = self.component(proposal, "nodejs22", "brotli")
                advisory = self.advisory(row, "CVE-2026-90020")
                self.assertEqual((advisory["decision"], advisory.get("identity")), decision)
                self.assertEqual(row["state"], state)

    def test_a_second_product_of_the_same_owner_never_proves_the_first_is_another_project(self):
        """Codex C, 7355000014: the same CNA record before and after an entry of another product (Undici, with its
        repository nodejs/undici) of the vendor that the brotli entry names without a repository. The brotli entry is
        not proven another project's by it: UNDECIDED / INCONCLUSIVE before and after, with the brotli entry's bytes
        the same."""
        brotli = {"vendor": "nodejs", "product": "brotli", "defaultStatus": "unaffected",
                  "versions": [{"version": "1.0.0", "lessThan": "1.2.0", "status": "affected"}]}
        undici = {"vendor": "nodejs", "product": "undici", "repo": "https://github.com/nodejs/undici",
                  "versions": [{"version": "6.0.0", "lessThan": "6.0.1", "status": "affected"}]}

        def record(*entries):
            return {"cveMetadata": {"cveId": "CVE-2026-90021", "state": "PUBLISHED", "assignerShortName": "mitre"},
                    "containers": {"cna": {"affected": [dict(e) for e in entries]}}}

        seen = []
        for case, doc in (("brotli alone", record(brotli)), ("brotli and undici", record(brotli, undici))):
            with self.subTest(case=case):
                _, _, proposal = self.decide(records={**RECORDS, "CVE-2026-90021": doc})
                row = self.component(proposal, "nodejs22", "brotli")
                advisory = self.advisory(row, "CVE-2026-90021")
                self.assertEqual((advisory["decision"], advisory.get("identity"), row["state"]), ("UNDECIDED", "UNPROVEN", "INCONCLUSIVE"))
                self.assertNotIn("nodejs/undici", advisory["basis"])
                seen.append(json.dumps(doc["containers"]["cna"]["affected"][0], sort_keys=True))
        self.assertEqual(seen[0], seen[1])

    def test_the_authenticated_copy_of_a_feed_is_bounded_and_never_follows_a_refusal_for_size(self):
        write = "import sys; sys.stdout.buffer.write(b'a' * {})"
        self.assertEqual(closure._gh_feed("o/r", limit=10, command=[sys.executable, "-c", write.format(10)]), b"a" * 10)
        self.assertIsNone(closure._gh_feed("o/r", limit=10, command=[sys.executable, "-c", write.format(11)]))
        self.assertIsNone(closure._gh_feed("o/r", limit=10, command=[sys.executable, "-c", "raise SystemExit(1)"]))

        class Collector:
            def __init__(self, outcome):
                self.outcome, self.declared = outcome, []

            def get(self, label, kind, url, meta=None):
                return {"label": label, "outcome": self.outcome}, None

            def add_declared(self, label, *args):
                self.declared.append(label)

        class Fetch:
            @staticmethod
            def utc_now():
                return None

            @staticmethod
            def iso(_):
                return "2026-12-01T00:00:00Z"

        calls = []
        for outcome, copies in (("too_large", []), ("http_403", ["feed-acorn-gh"])):
            with self.subTest(outcome=outcome):
                collector = Collector(outcome)
                closure._capture_feed(collector, Fetch, self.base, "acorn", "acornjs/acorn",
                                      lambda repo: calls.append(repo) or b"[]")
                self.assertEqual(collector.declared, copies)
        self.assertEqual(calls, ["acornjs/acorn"])  # never called after a body refused for its size

    def test_the_inner_archive_and_each_record_are_bounded(self):
        for name in ("CVELIST_INNER_MAX_BYTES", "CVELIST_RECORD_MAX_BYTES"):
            with self.subTest(ceiling=name):
                saved = getattr(closure, name)
                setattr(closure, name, 64)
                try:
                    _, _, proposal = self.decide()
                finally:
                    setattr(closure, name, saved)
                self.assertFalse(proposal["cvelist"]["usable"])
                self.assertIn("passes 64 bytes", proposal["cvelist"]["reason"])

    def test_rules_and_ranges(self):
        state = closure.cna_state
        record = cve_record("CVE-1", "zstd", [{"version": "1.4.1", "lessThan": "unspecified", "status": "affected"}])
        self.assertEqual(state(record, ("zstd",), "1.5.7")[2], "ambiguous")  # no orderable bound: never decided
        record = cve_record("CVE-1", "zstd", [{"version": "stable", "lessThan": "1.0.7", "status": "affected"}])
        self.assertEqual(state(record, ("zstd",), "1.1.0")[2], "silent")  # excluded by the bound; no defaultStatus
        self.assertEqual(closure._patched("9.2.1", (6, 4, 2)), False)
        self.assertEqual(closure._patched("1.34.7", (1, 34, 9)), True)
        self.assertIsNone(closure._patched("2.0.0", (3, 1, 0)))  # another line, older: never guessed

    def test_the_cli_prints_one_line(self):
        _, out, _ = self.decide()
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            self.assertEqual(closure.main(["decidir", str(out)]), 0)
        self.assertRegex(buffer.getvalue(), r"\ARESULT nodejs22=REJECT\(.*\) nodejs24=REJECT\(.*\) approval=none\n\Z")



PACKAGE = {"tag": "cve_fixture", "sha256": "e" * 64, "ref_object": "f" * 40, "usable": True}
SOURCE = "c" * 64
APPROVED = {"nodejs22": ("22.99.1", SOURCE)}


def closure_component(name, advisories, klass="A"):
    rows = [{"id": i, "decision": d, "basis": "closure " + i} for i, d in advisories]
    decisions = {d for _, d in advisories}
    state = "AFFECTED" if "AFFECTED" in decisions else "INCONCLUSIVE" if "UNDECIDED" in decisions or klass == "C" else "COMPLETE"
    return {"name": name, "version": "1.0.0", "class": klass, "state": state, "basis": "fixture", "advisories": rows}


def closure_of(components, version="22.99.1", candidate=None):
    states = {c["state"] for c in components}
    return {"schema": closure.PROPOSAL_SCHEMA, "algorithm": closure.ALGORITHM, "approval": "none",
            "policy": "NODE_BUILD_ANY_VULNERABILITY", "sources_manifest_sha256": "a" * 64, "cvelist": dict(PACKAGE),
            "units": {"nodejs22": {"node_version": version, "result": "REJECT" if "AFFECTED" in states else "INDETERMINATE",
                                   "components": components, "counts": {}, **({"candidate": candidate} if candidate else {})}}}


def c3_state(zlib):
    """The state d41_source_proof.decidir gives zlib for these decisions (EXCLUDED aside)."""
    decisions = {d for _, d, _ in zlib} - {"EXCLUDED"}
    return "AFFECTED" if "AFFECTED" in decisions else "COMPLETE" if decisions <= {"NOT_AFFECTED"} else "INCONCLUSIVE"


def proof_of(findings=(), zlib=(), version="22.99.1", package=None, source=SOURCE, zlib_doc=None, candidate=None):
    package = package or {"tag": PACKAGE["tag"], "sha256": PACKAGE["sha256"], "commit": PACKAGE["ref_object"], "usable": True}
    return {"schema": closure.source_proof().PROPOSAL_SCHEMA, "approval": "none", "sources_manifest_sha256": "b" * 64,
            "cvelist": package, "units": {"nodejs22": {
                "node_version": version, "node_source_sha256": source, **({"candidate": candidate} if candidate else {}),
                "zlib": zlib_doc if zlib_doc is not None else {"set": "fixture", "state": c3_state(zlib), "advisories": [
                    {"cve": c, "decision": d, "copies": [{"copy": "deps/zlib", "state": s}]} for c, d, s in zlib]},
                "v8": {"state": "INCONCLUSIVE", "basis": "fixture"},
                "findings": [{"component": n, "cve": c, "decision": d, "copies": [{"copy": "deps/" + n, "state": s}]}
                             for n, c, d, s in findings]}}}


class CompositionTests(unittest.TestCase):
    """The link of the slice c3 to the closure: the source proof is taken only for the same cvelistV5 package and the
    approved release and Node source of this checkout, else refused; and an absence proved for one advisory never
    approves the rest of its component."""

    def composed(self, components, proof):
        return closure.compose(closure_of(components), proof, "d" * 64, APPROVED)["units"]["nodejs22"]

    def states(self, unit):
        return {c["name"]: c["state"] for c in unit["components"]}

    def test_an_absence_proved_for_one_advisory_never_approves_its_component(self):
        proof = proof_of(findings=[("nghttp2", "CVE-2026-58055", "NOT_AFFECTED", "ABSENT")])
        cases = {
            "another advisory still undecided": ([("CVE-2026-58055", "AFFECTED"), ("CVE-2016-1544", "UNDECIDED")], "INCONCLUSIVE", "INDETERMINATE"),
            "every other advisory decided": ([("CVE-2026-58055", "AFFECTED"), ("CVE-2016-1544", "UNAFFECTED")], "COMPLETE", "PASS"),
            "another advisory affected": ([("CVE-2026-58055", "AFFECTED"), ("CVE-2016-1545", "AFFECTED")], "AFFECTED", "REJECT"),
        }
        for case, (advisories, state, result) in cases.items():
            with self.subTest(case=case):
                unit = self.composed([closure_component("nghttp2", advisories)], proof)
                row = next(a for a in unit["components"][0]["advisories"] if a["id"] == "CVE-2026-58055")
                self.assertEqual(row["decision"], "UNAFFECTED")
                self.assertIn("deps/nghttp2 ABSENT", row["basis"])
                self.assertEqual((unit["components"][0]["state"], unit["result"]), (state, result))

    def test_a_present_cited_code_keeps_the_advisory_affected_and_an_undecided_proof_changes_nothing(self):
        proof = proof_of(findings=[("icu", "CVE-2026-137326", "AFFECTED", "PRESENT"), ("sqlite", "CVE-2026-119586", "UNDETERMINED", "UNDETERMINED"),
                                   ("nghttp2", "CVE-2026-58055", "EXCLUDED", "ABSENT")])
        unit = self.composed([closure_component("icu", [("CVE-2026-137326", "AFFECTED")]),
                              closure_component("sqlite", [("CVE-2026-119586", "AFFECTED")]),
                              closure_component("nghttp2", [("CVE-2026-58055", "UNDECIDED")])], proof)
        icu, sqlite, nghttp2 = unit["components"]
        self.assertEqual((icu["state"], icu["advisories"][0]["decision"]), ("AFFECTED", "AFFECTED"))
        self.assertIn("deps/icu PRESENT", icu["advisories"][0]["basis"])
        self.assertEqual((sqlite["advisories"][0]["decision"], sqlite["advisories"][0]["basis"]), ("AFFECTED", "closure CVE-2026-119586"))
        self.assertEqual((nghttp2["state"], nghttp2["advisories"][0]["decision"]), ("INCONCLUSIVE", "UNDECIDED"))

    def test_zlib_takes_the_per_copy_decisions_of_the_source_proof(self):
        cases = {
            "one copy unfixed": ([("CVE-2026-27171", "AFFECTED", "UNFIXED"), ("CVE-2016-9840", "UNDETERMINED", "UNDETERMINED")], "AFFECTED"),
            "undetermined left": ([("CVE-2016-9840", "UNDETERMINED", "UNDETERMINED"), ("CVE-2026-90001", "NOT_AFFECTED", "FIXED")], "INCONCLUSIVE"),
            "every advisory decided": ([("CVE-2026-90001", "NOT_AFFECTED", "FIXED")], "COMPLETE"),
            "a rejected record and the rest decided": ([("CVE-2026-90002", "EXCLUDED", "ABSENT"), ("CVE-2026-90001", "NOT_AFFECTED", "FIXED")], "COMPLETE"),
            "a rejected record and one undetermined": ([("CVE-2026-90002", "EXCLUDED", "ABSENT"), ("CVE-2016-9840", "UNDETERMINED", "UNDETERMINED")], "INCONCLUSIVE"),
            "a decision outside the vocabulary": ([("CVE-2026-90003", "MAYBE", "FIXED")], "INCONCLUSIVE"),
        }
        for case, (zlib, state) in cases.items():
            with self.subTest(case=case):
                unit = self.composed([closure_component("zlib", [], klass="C"), closure_component("v8", [], klass="C")], proof_of(zlib=zlib))
                self.assertEqual(self.states(unit), {"zlib": state, "v8": "INCONCLUSIVE"})
                self.assertEqual([a["id"] for a in unit["components"][0]["advisories"]], [c for c, _, _ in zlib])

    def test_a_proof_that_did_not_read_zlib_never_makes_it_complete(self):
        """Claude A, 7358060221 (P2): the c3 proof of a unit it could not read gives zlib INCONCLUSIVE with an empty list
        and every finding UNDETERMINED. The composition never gives zlib a state better than the proof's own: the
        closure's INCONCLUSIVE stays, with the proof's reason, and the findings decide nothing. A legitimate COMPLETE
        (an empty set read, or only not affected and excluded records) still composes to COMPLETE; a proof whose state
        is not the one its own list gives contradicts itself and is refused whole."""
        components = [closure_component("zlib", [], klass="C"), closure_component("v8", [], klass="C"),
                      closure_component("nghttp2", [("CVE-2026-58055", "AFFECTED")])]
        unread = {"state": "INCONCLUSIVE", "basis": "the unit is unusable", "advisories": []}
        undetermined = [("nghttp2", "CVE-2026-58055", "UNDETERMINED", "UNDETERMINED")]
        entry = lambda c, d: {"cve": c, "decision": d, "copies": [{"copy": "deps/zlib", "state": "FIXED"}]}
        composed = {
            "a unit the proof could not read": (proof_of(undetermined, zlib_doc=unread), "INCONCLUSIVE", "the unit is unusable"),
            "INCONCLUSIVE over records all read not affected": (
                proof_of(zlib_doc={"state": "INCONCLUSIVE", "advisories": [entry("CVE-2026-90001", "NOT_AFFECTED")]}), "INCONCLUSIVE", "gives zlib INCONCLUSIVE"),
            "INCONCLUSIVE with an undetermined record": (proof_of(zlib=[("CVE-2016-9840", "UNDETERMINED", "UNDETERMINED")]),
                                                         "INCONCLUSIVE", "by the rule of the source proof"),
            "an empty set read": (proof_of(zlib_doc={"state": "COMPLETE", "advisories": []}), "COMPLETE", "by the rule of the source proof"),
            "only not affected and excluded": (proof_of(zlib=[("CVE-2026-90001", "NOT_AFFECTED", "FIXED"), ("CVE-2026-90002", "EXCLUDED", "ABSENT")]),
                                               "COMPLETE", "by the rule of the source proof"),
        }
        for case, (proof, state, basis) in composed.items():
            with self.subTest(case=case):
                unit = self.composed(copy.deepcopy(components), proof)
                zlib = next(c for c in unit["components"] if c["name"] == "zlib")
                self.assertEqual(zlib["state"], state)
                self.assertIn(basis, zlib["basis"])
                self.assertEqual(self.states(unit)["nghttp2"], "AFFECTED")  # a finding that decides nothing changes nothing
        refused = {
            "COMPLETE claimed over an affected record": {"state": "COMPLETE", "advisories": [entry("CVE-2026-27171", "AFFECTED")]},
            "AFFECTED claimed with none affected": {"state": "AFFECTED", "advisories": [entry("CVE-2026-90001", "NOT_AFFECTED")]},
            "INCONCLUSIVE over an affected record": {"state": "INCONCLUSIVE", "advisories": [entry("CVE-2026-27171", "AFFECTED")]},
            "COMPLETE over an undetermined record": {"state": "COMPLETE", "advisories": [entry("CVE-2016-9840", "UNDETERMINED")]},
            "no state": {"advisories": []},
            "a state c3 does not give": {"state": "NOT_AFFECTED", "advisories": []},
        }
        for case, doc in refused.items():
            with self.subTest(case=case), self.assertRaisesRegex(closure.ClosureError, "the source proof of zlib contradicts itself"):
                self.composed(copy.deepcopy(components), proof_of(zlib_doc=doc))

    def test_a_finding_never_touches_a_component_the_closure_did_not_read(self):
        """Claude A, 7358729144 (P2): a component the closure left INCONCLUSIVE with no list (a feed or a page not
        captured, no rule, class C) is not read; a decided finding of the proof has no advisory there to decide, and
        recomputing its empty list would give COMPLETE. The loop of the findings touches a component only when an
        advisory of the closure matches the finding and the component's state comes from its own advisories; else the
        closure's component stays as it was. A read component with the matched advisory still recomputes."""
        unread = {"name": "nghttp2", "version": "1.0.0", "class": "A", "state": "INCONCLUSIVE",
                  "basis": "the repository feed was not captured", "advisories": []}
        not_from_list = {**closure_component("sqlite", [("CVE-2026-119586", "UNAFFECTED")], klass="B"), "state": "INCONCLUSIVE",
                         "basis": "the vendor page was not captured"}
        untouched = {
            "an unread component and a NOT_AFFECTED finding": ([unread], [("nghttp2", "CVE-2026-58055", "NOT_AFFECTED", "ABSENT")]),
            "an unread component and an AFFECTED finding": ([unread], [("nghttp2", "CVE-2026-58055", "AFFECTED", "PRESENT")]),
            "a state that does not come from the list": ([not_from_list], [("sqlite", "CVE-2026-119586", "NOT_AFFECTED", "ABSENT")]),
            "a finding of an advisory the closure did not list": ([closure_component("icu", [("CVE-2026-1", "AFFECTED")])],
                                                                  [("icu", "CVE-2026-137326", "NOT_AFFECTED", "ABSENT")]),
        }
        for case, (components, findings) in untouched.items():
            with self.subTest(case=case):
                given = copy.deepcopy(components)
                unit = self.composed(copy.deepcopy(components), proof_of(findings=findings))
                self.assertEqual(unit["components"], given)
                self.assertNotEqual(unit["result"], "PASS")
        read = [closure_component("nghttp2", [("CVE-2026-58055", "AFFECTED"), ("CVE-2016-1544", "UNAFFECTED")])]
        unit = self.composed(read, proof_of(findings=[("nghttp2", "CVE-2026-58055", "NOT_AFFECTED", "ABSENT")]))
        self.assertEqual((unit["components"][0]["state"], unit["result"]), ("COMPLETE", "PASS"))
        self.assertIn("deps/nghttp2 ABSENT", unit["components"][0]["advisories"][0]["basis"])

    def test_a_proof_of_another_package_release_or_source_is_refused_never_half_applied(self):
        components = [closure_component("nghttp2", [("CVE-2026-58055", "AFFECTED")]), closure_component("zlib", [], klass="C")]
        findings, zlib = [("nghttp2", "CVE-2026-58055", "NOT_AFFECTED", "ABSENT")], [("CVE-2026-90001", "NOT_AFFECTED", "FIXED")]
        good = {"tag": PACKAGE["tag"], "sha256": PACKAGE["sha256"], "commit": PACKAGE["ref_object"], "usable": True}
        package, release, source = "another cvelistV5 package", "approved release", "another Node source"
        cases = {
            "another tag": (closure_of(components), proof_of(findings, zlib, package={**good, "tag": "cve_other"}), APPROVED, package),
            "another package digest": (closure_of(components), proof_of(findings, zlib, package={**good, "sha256": "0" * 64}), APPROVED, package),
            "another commit": (closure_of(components), proof_of(findings, zlib, package={**good, "commit": "0" * 40}), APPROVED, package),
            "an unusable package in the proof": (closure_of(components), proof_of(findings, zlib, package={**good, "usable": False}), APPROVED, package),
            "an unusable package in the closure": ({**closure_of(components), "cvelist": {**PACKAGE, "usable": False}}, proof_of(findings, zlib), APPROVED, package),
            "another schema": (closure_of(components), {**proof_of(findings, zlib), "schema": "other"}, APPROVED, "not a proposal"),
            "not a proposal": (closure_of(components), {**proof_of(findings, zlib), "approval": "approved"}, APPROVED, "not a proposal"),
            "the unit missing in the proof": (closure_of(components), {**proof_of(findings, zlib), "units": {}}, APPROVED, "has no nodejs22"),
            "a proof of another release": (closure_of(components), proof_of(findings, zlib, version="22.99.2"), APPROVED, release),
            "a closure of another release": (closure_of(components, version="22.99.2"), proof_of(findings, zlib, version="22.99.2"), APPROVED, release),
            "no approved release in the checkout": (closure_of(components), proof_of(findings, zlib), {}, release),
            "another Node source": (closure_of(components), proof_of(findings, zlib, source="0" * 64), APPROVED, source),
            "no Node source": (closure_of(components), proof_of(findings, zlib, source=None), APPROVED, source),
        }
        for case, (given, proof, approved, reason) in cases.items():
            with self.subTest(case=case):
                with self.assertRaisesRegex(closure.ClosureError, reason):
                    closure.compose(given, proof, "d" * 64, approved)
        composed = closure.compose(closure_of(components), proof_of(findings, zlib), "d" * 64, APPROVED)
        self.assertEqual(composed["source_proof"]["units"]["nodejs22"], {"node_version": "22.99.1", "node_source_sha256": SOURCE})
        self.assertEqual((composed["source_proof"]["sha256"], composed["source_proof"]["sources_manifest_sha256"]), ("d" * 64, "b" * 64))
        self.assertEqual(self.states(composed["units"]["nodejs22"]), {"nghttp2": "COMPLETE", "zlib": "COMPLETE"})

    def test_a_proof_cut_for_another_pins_or_measurement_than_the_closure_is_refused(self):
        # Codex A, P2 (#217/7366255535): with the same unit, version, source, PINS and package, a proof cut on another
        # measurement raised zlib to COMPLETE. The proof names the PINS and measurement of its cut, and they must be the closure's.
        components = [closure_component("zlib", [], klass="C")]
        zlib = [("CVE-2026-90001", "NOT_AFFECTED", "FIXED")]
        a = {"pins_sha256": "1" * 64, "medicao_sha256": "2" * 64}
        b = {"pins_sha256": "1" * 64, "medicao_sha256": "3" * 64}
        pins = {"pins_sha256": "4" * 64, "medicao_sha256": "2" * 64}
        cases = {
            "another measurement": (a, b),
            "another PINS": (a, pins),
            "a proof of the approved release for a candidate": (a, None),
            "a proof of a candidate for the approved release": (None, a),
        }
        for case, (mine, theirs) in cases.items():
            with self.subTest(case=case), self.assertRaisesRegex(closure.ClosureError, "cut for another PINS or measurement"):
                closure.compose(closure_of(components, candidate=mine), proof_of(zlib=zlib, candidate=theirs), "d" * 64, APPROVED)
        composed = closure.compose(closure_of(components, candidate=a), proof_of(zlib=zlib, candidate=a), "d" * 64, APPROVED)
        self.assertEqual((composed["units"]["nodejs22"]["candidate"], self.states(composed["units"]["nodejs22"])), (a, {"zlib": "COMPLETE"}))

    def test_the_composition_never_touches_the_closure_it_was_given_and_is_deterministic(self):
        given = closure_of([closure_component("nghttp2", [("CVE-2026-58055", "AFFECTED")])])
        before = closure.dump(given)
        proof = proof_of(findings=[("nghttp2", "CVE-2026-58055", "NOT_AFFECTED", "ABSENT")])
        first, second = closure.compose(given, proof, "d" * 64, APPROVED), closure.compose(given, proof, "d" * 64, APPROVED)
        self.assertEqual(closure.dump(given), before)
        self.assertEqual(closure.dump(first), closure.dump(second))

    def test_the_cli_reads_the_proof_from_its_checked_sources_and_binds_it_to_the_checkout(self):
        """decidir --prova-fonte: the proof is decided again from its own Sources (never a JSON taken as given), bound to
        the approved release of the checkout, and a refusal prints one RESULT FAIL line and no proposal."""
        real = closure.source_proof()
        calls = []

        class Tool:
            PROPOSAL_SCHEMA = real.PROPOSAL_SCHEMA
            dump = staticmethod(real.dump)

            def __init__(self, proof, approved):
                self.proof, self.approved = proof, approved

            def Sources(self, root):
                calls.append(("Sources", Path(root).name))
                return root

            def decidir(self, src):
                calls.append(("decidir", Path(src).name))
                return self.proof

            def unit_release(self, unit, candidate=None):
                calls.append(("unit_release", unit))
                return (*self.approved[unit], {})

        given = closure_of([closure_component("nghttp2", [("CVE-2026-58055", "AFFECTED")])])
        original_sources, original_decidir, original_tool = closure.Sources, closure.decidir, closure.source_proof
        try:
            closure.Sources = lambda root: calls.append(("closure Sources", Path(root).name)) or root
            closure.decidir = lambda src: json.loads(closure.dump(given))
            for case, approved, code, line in (
                    ("bound", APPROVED, 0, r'"source_proof":'),
                    ("another approved source", {"nodejs22": ("22.99.1", "0" * 64)}, 1, r"\ARESULT FAIL sources: nodejs22: the source proof read another Node source")):
                with self.subTest(case=case):
                    calls.clear()
                    tool = Tool(proof_of(findings=[("nghttp2", "CVE-2026-58055", "NOT_AFFECTED", "ABSENT")]), approved)
                    closure.source_proof = lambda tool=tool: tool
                    buffer = io.StringIO()
                    with tempfile.TemporaryDirectory() as tmp, redirect_stdout(buffer):
                        (Path(tmp) / "c1").mkdir()
                        (Path(tmp) / "c3").mkdir()
                        rc = closure.main(["decidir", str(Path(tmp) / "c1"), "--prova-fonte", str(Path(tmp) / "c3"), "--json"])
                    self.assertEqual(rc, code, buffer.getvalue())
                    self.assertRegex(buffer.getvalue(), line)
                    self.assertEqual(calls, [("closure Sources", "c1"), ("Sources", "c3"), ("decidir", "c3"), ("unit_release", "nodejs22")])
                    if code:
                        self.assertNotIn('"units"', buffer.getvalue())
        finally:
            closure.Sources, closure.decidir, closure.source_proof = original_sources, original_decidir, original_tool


class CandidateClosureTests(unittest.TestCase):
    """(c4): the closure of a candidate: its release and its measured inventory, bound to its PINS and measurement,
    with the code of this checkout; the same derivation in recortar and verificar; decidir and the composition refuse
    a closure that is not the cut of the candidate named. Without a candidate, the approved release as before."""

    VERSION = "22.99.1"

    def setUp(self):
        from build_tests.test_d41_source_proof import candidate_tree
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.inventory = closure.unit_inventory("nodejs22")[1]
        self.candidate, self.made = candidate_tree(self.base / "cand", "nodejs22", self.VERSION, self.inventory,
                                                   assessment_inventory={"zlib": "0.0.1"})
        self.make = candidate_tree

    def cut(self, candidate):
        capture = Fixture(self.base / f"f{len(list(self.base.iterdir()))}").root
        doc = json.loads((capture / "coleta.json").read_text())
        (capture / "coleta.json").write_text(json.dumps({**doc, "units": ["nodejs22"]}))
        out = capture.parent / "sources"
        closure.recortar(capture, out, candidate)
        return capture, out

    def test_the_cut_of_a_candidate_is_its_release_and_measured_inventory(self):
        capture, out = self.cut(self.candidate)
        index = json.loads((out / "INDEX.json").read_text())
        binding = {"pins_sha256": sha(self.made["pins"]), "medicao_sha256": sha(self.candidate["medicao"].read_bytes())}
        self.assertEqual(index["units"], {"nodejs22": {"version": self.VERSION, "inventory": self.inventory, "candidate": binding}})
        proposal = closure.decidir(closure.Sources(out))
        self.assertEqual((list(proposal["units"]), proposal["units"]["nodejs22"]["node_version"], proposal["units"]["nodejs22"]["candidate"]),
                         (["nodejs22"], self.VERSION, binding))
        self.assertEqual(closure.verificar(out, capture, self.candidate), [])
        self.assertIn("INDEX.json: differs", closure.verificar(out, capture, None))  # the approved release is another
        other, _ = self.make(self.base / "other", "nodejs22", self.VERSION, {**self.inventory, "zlib": "1.3.2"})
        self.assertIn("INDEX.json: differs", closure.verificar(out, capture, other))

    def test_a_run_of_a_candidate_is_of_its_unit_alone(self):
        with self.assertRaisesRegex(closure.ClosureError, "evaluated alone"):
            closure._candidate_units(["nodejs22", "nodejs24"], self.candidate)
        capture = Fixture(self.base / "both").root
        with self.assertRaisesRegex(closure.ClosureError, "evaluated alone"):
            closure.recortar(capture, self.base / "both-out", self.candidate)

    def test_decidir_takes_only_the_cut_of_the_candidate_it_names(self):
        _, out = self.cut(self.candidate)
        flags = ["--repo", str(self.candidate["repo"]), "--version", self.VERSION, "--medicao", str(self.candidate["medicao"])]
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            self.assertEqual(closure.main(["decidir", str(out), *flags]), 0, buffer.getvalue())
        self.assertRegex(buffer.getvalue(), r"\ARESULT nodejs22=REJECT")
        other, _ = self.make(self.base / "other", "nodejs22", self.VERSION, {**self.inventory, "zlib": "1.3.2"})
        for case, argv, message in (
                ("another measurement", ["--repo", str(other["repo"]), "--version", self.VERSION, "--medicao", str(other["medicao"])],
                 "not the cut of this candidate"),
                ("a partial candidate", ["--repo", str(self.candidate["repo"])], "together")):
            with self.subTest(case=case):
                buffer = io.StringIO()
                with redirect_stdout(buffer):
                    self.assertEqual(closure.main(["decidir", str(out), *argv]), 1)
                self.assertIn(message, buffer.getvalue())
        approved = self.base / "approved"
        closure.recortar(Fixture(self.base / "approved-capture").root, approved)
        buffer = io.StringIO()
        with redirect_stdout(buffer):  # the closure of the approved releases (two units) is not a candidate's
            self.assertEqual(closure.main(["decidir", str(approved), *flags]), 1)
        self.assertIn("alone", buffer.getvalue())

    def test_decidir_composes_only_a_source_proof_cut_on_the_same_pins_and_measurement_as_the_closure(self):
        # Codex A, P2 (#217/7366255535), end to end through decidir --prova-fonte with the real binding of the candidate: the
        # same unit, version, source and PINS, only the measurement differs. The proof of the other measurement would raise
        # zlib to COMPLETE; it is refused, and the proof of this very measurement composes.
        from unittest.mock import patch
        _, out = self.cut(self.candidate)
        flags = ["--repo", str(self.candidate["repo"]), "--version", self.VERSION, "--medicao", str(self.candidate["medicao"])]
        other, _ = self.make(self.base / "other", "nodejs22", self.VERSION, {**self.inventory, "zlib": "1.3.2"})
        tool = closure.source_proof()
        a, b = (tool.candidate_inventory("nodejs22", given)[2] for given in (self.candidate, other))
        self.assertEqual(a["pins_sha256"], b["pins_sha256"])
        self.assertNotEqual(a["medicao_sha256"], b["medicao_sha256"])
        package = closure.decidir(closure.Sources(out))["cvelist"]
        package = {"tag": package["tag"], "sha256": package["sha256"], "commit": package["ref_object"], "usable": True}
        zlib = [("CVE-2026-90001", "NOT_AFFECTED", "FIXED")]
        for case, binding, code, line in (("the proof of another measurement", b, 1, r"\ARESULT FAIL sources: nodejs22: the source proof was cut for another PINS or measurement"),
                                          ("the proof of the approved release", None, 1, r"\ARESULT FAIL sources: nodejs22: the source proof was cut for another"),
                                          ("the proof of this measurement", a, 0, r'"source_proof":')):
            with self.subTest(case=case):
                given = proof_of(zlib=zlib, version=self.VERSION, source=self.made["source"], package=package, candidate=binding)
                buffer = io.StringIO()
                with patch.object(closure, "source_proof", lambda: tool), patch.object(tool, "Sources", lambda root: root), \
                        patch.object(tool, "decidir", lambda src, given=given: given), \
                        patch.object(tool, "unit_release", lambda unit, candidate=None: (self.VERSION, self.made["source"], {})), \
                        redirect_stdout(buffer):
                    rc = closure.main(["decidir", str(out), "--prova-fonte", str(self.base / "c3"), "--json", *flags])
                self.assertEqual(rc, code, buffer.getvalue())
                self.assertRegex(buffer.getvalue(), line)
        # the cut of a candidate never decides without the candidate named
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            self.assertEqual(closure.main(["decidir", str(out)]), 1)
        self.assertIn("the closure is the cut of a candidate: name it", buffer.getvalue())


if __name__ == "__main__":
    unittest.main()
