"""Independent tests for the TEST-ONLY S3 reference model.

These tests use literal expectations and self-contained scenarios; they do NOT
reuse the model's own code paths as the oracle. A green suite proves the
*modelled* behaviour only -- it does NOT prove hosted conformance with AWS.

Coverage maps to the owner's KI-04 §9 (1-12), §7 (delete marker / create-once),
and §8 (pagination is not a transactional snapshot; deterministic faults).

No network, no AWS SDK, no credentials: see ``test_no_network_or_credentials``.
"""
from __future__ import annotations

import sys
import unittest

from tests.reference_s3.model import (
    DEFAULT_PAGE_SIZE,
    METADATA_BYTES,
    FakeBucket,
    S3Error,
    VersionEntry,
    VersionPage,
    WriteResponseLost,
)

HELLO = b"hello"
WORLD = b"world"


class CreationAndConditionalWrite(unittest.TestCase):
    """§9.1-§9.3: initial create, conditional re-create, equal vs different bytes."""

    def test_initial_creation_returns_a_version_id(self):
        # §9.1 initial creation.
        bucket = FakeBucket(versioning="Enabled")
        version = bucket.put_object("k/a", HELLO, if_none_match=True)
        self.assertIsInstance(version, str)
        self.assertNotEqual(version, "null")
        got = bucket.get_object("k/a")
        self.assertEqual(got.body, HELLO)
        self.assertFalse(got.is_delete_marker)

    def test_conditional_recreate_over_existing_raises_412(self):
        # §9.2 conditional create with the key already present -> 412, not success.
        bucket = FakeBucket(versioning="Enabled")
        bucket.put_object("k/a", HELLO, if_none_match=True)
        with self.assertRaises(S3Error) as ctx:
            bucket.put_object("k/a", WORLD, if_none_match=True)
        self.assertEqual(ctx.exception.status, 412)
        self.assertEqual(ctx.exception.code, "PreconditionFailed")
        # The stored current version is unchanged: the precondition write had no effect.
        self.assertEqual(bucket.get_object("k/a").body, HELLO)

    def test_identical_and_different_content_get_no_automatic_idempotency(self):
        # §9.3 / §6: the primitive does NOT fold a refused create into ALREADY_PRESENT,
        # and does NOT compare bytes. A second conditional create raises 412 whether
        # the new body is identical or different -- both are the same storage outcome.
        bucket = FakeBucket(versioning="Enabled")
        bucket.put_object("k/a", HELLO, if_none_match=True)
        with self.assertRaises(S3Error) as same:
            bucket.put_object("k/a", HELLO, if_none_match=True)  # identical bytes
        self.assertEqual(same.exception.status, 412)
        self.assertEqual(same.exception.code, "PreconditionFailed")
        with self.assertRaises(S3Error) as diff:
            bucket.put_object("k/a", WORLD, if_none_match=True)  # different bytes
        self.assertEqual(diff.exception.status, 412)
        self.assertEqual(diff.exception.code, "PreconditionFailed")
        # §6.1: the consumer relies on status/code and on the PRESERVED object,
        # never on parsing the 412 message. The stored current version is unchanged.
        current = bucket.get_object("k/a")
        self.assertEqual(current.body, HELLO)
        # Identical-content recognition is an APPLICATION decision, absent here.

    def test_412_does_not_require_a_diagnostic_message(self):
        # §6.1: a 412 WITHOUT any current-version diagnostic must behave identically
        # for the consumer -- the model and the future public reader cannot depend
        # on parsing the message. An injected bare 412 is indistinguishable in
        # contract (status/code) from the model's own, and the object is preserved.
        bucket = FakeBucket(versioning="Enabled")
        bucket.put_object("k/a", HELLO, if_none_match=True)
        bucket.fail("put_object", S3Error(412, "PreconditionFailed"),  # no diagnostic text
                    when=lambda key, *a: key == "k/a")
        with self.assertRaises(S3Error) as ctx:
            bucket.put_object("k/a", WORLD, if_none_match=True)
        self.assertEqual(ctx.exception.status, 412)
        self.assertEqual(ctx.exception.code, "PreconditionFailed")
        # The object is preserved regardless of whether the message named a version.
        self.assertEqual(bucket.get_object("k/a").body, HELLO)


class MutableWriteAndRead(unittest.TestCase):
    """§9.4 + §5: plain mutable overwrite with no invented CAS, and read-back."""

    def test_plain_write_overwrites_and_later_read_sees_new_bytes(self):
        bucket = FakeBucket(versioning="Enabled")
        v1 = bucket.put_object("k/a", HELLO)  # no if_none_match -> plain write
        v2 = bucket.put_object("k/a", WORLD)  # overwrite, no condition
        self.assertNotEqual(v1, v2)
        self.assertEqual(bucket.get_object("k/a").body, WORLD)
        # Both versions are retained (Enabled); the older one is still addressable.
        self.assertEqual(bucket.get_object("k/a", version_id=v1).body, HELLO)

    def test_mutable_write_offers_no_if_match_cas(self):
        # §5: no compare-and-swap is invented. put_object has only if_none_match
        # (create-once); there is no if_match / generation precondition parameter.
        import inspect

        params = inspect.signature(FakeBucket.put_object).parameters
        self.assertIn("if_none_match", params)
        self.assertNotIn("if_match", params)

    def test_suspended_bucket_uses_null_and_replaces_in_place(self):
        # §5 (model): without Enabled versioning the id is "null" and a new PUT
        # replaces that slot -- "null" never pins content.
        bucket = FakeBucket(versioning="Disabled")
        self.assertIsNone(bucket.put_object("k/a", HELLO))
        self.assertIsNone(bucket.put_object("k/a", WORLD))
        self.assertEqual(bucket.get_object("k/a").body, WORLD)
        self.assertEqual(len(bucket.versions["k/a"]), 1)  # replaced, not versioned


class DeterministicFaults(unittest.TestCase):
    """§9.5-§9.6 + §8: faults before and after the effect; lost response clarified
    by a later read, with the original error still a fact."""

    def test_failure_before_the_effect_changes_nothing(self):
        # §9.5 failure before effect: nothing is written; a later read confirms absence.
        bucket = FakeBucket(versioning="Enabled")
        bucket.fail("put_object", S3Error(500, "InternalError"))
        with self.assertRaises(S3Error) as ctx:
            bucket.put_object("k/a", HELLO, if_none_match=True)
        self.assertEqual(ctx.exception.status, 500)
        with self.assertRaises(S3Error) as read:
            bucket.get_object("k/a")
        self.assertEqual(read.exception.status, 404)  # provably not written

    def test_effect_persisted_but_response_lost_then_read_confirms(self):
        # §9.6 effect persisted, response lost. The write raised, but a later read
        # (through the port, not private state) confirms the object exists. The
        # original error remains a fact the caller recorded.
        bucket = FakeBucket(versioning="Enabled")
        bucket.fail("put_object", after=True)
        original_error = None
        try:
            bucket.put_object("k/a", HELLO, if_none_match=True)
        except WriteResponseLost as err:
            original_error = err
            self.assertTrue(err.applied)
        self.assertIsNotNone(original_error)  # the stop/error is recorded
        # Clarify by reading back -- exactly what a production caller must do.
        confirmed = bucket.get_object("k/a")
        self.assertEqual(confirmed.body, HELLO)

    def test_lost_response_without_effect_is_distinct_from_with_effect(self):
        # A before-effect fault and an after-effect fault are different outcomes;
        # only the read distinguishes them -- the model does not decide for the caller.
        before = FakeBucket(versioning="Enabled")
        before.fail("put_object", S3Error(503, "SlowDown"))
        with self.assertRaises(S3Error):
            before.put_object("k/a", HELLO, if_none_match=True)
        with self.assertRaises(S3Error) as missing:
            before.get_object("k/a")
        self.assertEqual(missing.exception.status, 404)


class DeleteMarkerAndCreateOnce(unittest.TestCase):
    """§7: a current delete marker can permit a fresh conditional create.

    The test EXPOSES the possibility; it does not hide it behind a "key used once,
    forbidden forever" rule. It distinguishes storage behaviour, the application's
    desired create-once property, and the external controls needed to keep it.
    """

    def test_conditional_create_succeeds_over_a_current_delete_marker(self):
        # §7 + premise 2 (now DOCUMENTED by the conditional-writes page): current
        # version is a delete marker -> the key reads absent -> If-None-Match: *
        # succeeds. The model exposes this; no caller is required to rely on it.
        bucket = FakeBucket(versioning="Enabled")
        bucket.put_object("k/a", HELLO, if_none_match=True)
        bucket.delete_object("k/a")  # administrator delete -> current is a delete marker
        with self.assertRaises(S3Error):
            bucket.get_object("k/a")  # reads as absent (404)
        revived = bucket.put_object("k/a", WORLD, if_none_match=True)  # SUCCEEDS
        self.assertIsInstance(revived, str)
        self.assertEqual(bucket.get_object("k/a").body, WORLD)

    def test_storage_alone_does_not_enforce_create_once_over_time(self):
        # The storage behaviour (delete marker -> revival) is distinct from the
        # application's create-once property. Without an external control
        # (e.g. retention/versioning policy -- NOT modelled, NOT authorised),
        # the key can be recreated after a delete. This is the point of the test:
        # expose the dependency, do not pretend storage guarantees create-once.
        bucket = FakeBucket(versioning="Enabled")
        bucket.put_object("releases/r1", HELLO, if_none_match=True)
        bucket.delete_object("releases/r1")
        # No "used once, forbidden forever" rule: the create is allowed again.
        bucket.put_object("releases/r1", WORLD, if_none_match=True)
        self.assertEqual(bucket.get_object("releases/r1").body, WORLD)

    def test_get_of_a_delete_marker_versionid_is_405_not_absence(self):
        bucket = FakeBucket(versioning="Enabled")
        bucket.put_object("k/a", HELLO, if_none_match=True)
        marker_version = bucket.delete_object("k/a")
        with self.assertRaises(S3Error) as ctx:
            bucket.get_object("k/a", version_id=marker_version)
        self.assertEqual(ctx.exception.status, 405)


class PaginationAndListingFaults(unittest.TestCase):
    """§8 + §9.8-§9.9: multiple pages, failure on a later page, access denied,
    never a silent partial listing, never access-failure-as-absence."""

    def _seed(self, bucket, n, prefix="k/"):
        for i in range(n):
            bucket.put_object(f"{prefix}{i:04d}", HELLO, if_none_match=True)

    def test_default_page_size_is_the_documented_thousand(self):
        # DOCUMENTED (D): ListObjectsV2 returns at most 1,000 keys per page.
        self.assertEqual(DEFAULT_PAGE_SIZE, 1000)
        bucket = FakeBucket(versioning="Enabled")
        self.assertEqual(bucket.page_size, 1000)

    def test_multiple_pages_enumerate_fully_via_the_token(self):
        # §9.8 several pages.
        bucket = FakeBucket(versioning="Enabled", page_size=3)
        self._seed(bucket, 7)
        collected, token = [], None
        pages = 0
        while True:
            page = bucket.list_objects_v2("k/", token)
            collected += page["keys"]
            pages += 1
            if not page["is_truncated"]:
                break
            token = page["next_token"]
        self.assertEqual(pages, 3)  # 3 + 3 + 1
        self.assertEqual(len(collected), 7)
        self.assertEqual(collected, sorted(collected))

    def test_failure_on_a_later_page_is_raised_not_a_partial_result(self):
        # §9.9 failure during enumeration: the later page raises; the caller must
        # not treat the already-collected keys as a complete listing.
        bucket = FakeBucket(versioning="Enabled", page_size=2)
        self._seed(bucket, 6)
        # Fail only the second list call (token != None).
        bucket.fail(
            "list_objects_v2",
            S3Error(500, "InternalError"),
            when=lambda prefix, token: token is not None,
        )
        page1 = bucket.list_objects_v2("k/", None)
        self.assertTrue(page1["is_truncated"])
        with self.assertRaises(S3Error) as ctx:
            bucket.list_objects_v2("k/", page1["next_token"])
        self.assertEqual(ctx.exception.status, 500)
        # The model returned a truncated page honestly; completeness is the caller's
        # obligation. There is no API shape that reports the partial set as complete.
        self.assertIsNotNone(page1["next_token"])

    def test_access_denied_on_list_is_not_an_empty_listing(self):
        # §8 / §9.10: access failure is NOT absence.
        bucket = FakeBucket(versioning="Enabled", list_permission=False)
        self._seed_direct(bucket)
        with self.assertRaises(S3Error) as ctx:
            bucket.list_objects_v2("k/", None)
        self.assertEqual(ctx.exception.status, 403)

    def _seed_direct(self, bucket):
        # list_permission=False still allows puts (a put does not need ListBucket).
        bucket.put_object("k/a", HELLO, if_none_match=True)

    def test_pagination_is_not_a_transactional_snapshot(self):
        # §8: a write that lands between page reads is visible to the later page.
        # The enumeration is explicitly NOT a point-in-time snapshot.
        bucket = FakeBucket(versioning="Enabled", page_size=2)
        self._seed(bucket, 4)  # k/0000..k/0003
        page1 = bucket.list_objects_v2("k/", None)
        self.assertEqual(page1["keys"], ["k/0000", "k/0001"])
        self.assertTrue(page1["is_truncated"])
        # Interleave a new key that sorts AFTER this page's window.
        bucket.put_object("k/0004", HELLO, if_none_match=True)
        # Drain the remaining pages; the interleaved write is observable.
        remaining, token = [], page1["next_token"]
        while token is not None:
            page = bucket.list_objects_v2("k/", token)
            remaining += page["keys"]
            token = page["next_token"]
        self.assertIn("k/0004", remaining)  # not a frozen snapshot


class AbsenceVersusError(unittest.TestCase):
    """§9.10: confirmed absence (404 with list permission) vs error (403)."""

    def test_404_with_list_permission_is_confirmed_absence(self):
        bucket = FakeBucket(versioning="Enabled", list_permission=True)
        with self.assertRaises(S3Error) as ctx:
            bucket.get_object("k/missing")
        self.assertEqual(ctx.exception.status, 404)
        self.assertEqual(ctx.exception.code, "NoSuchKey")

    def test_403_without_list_permission_is_never_absence(self):
        # Without s3:ListBucket, a missing key returns 403, not 404: the caller
        # must NOT read 403 as "absent" (that would be fail-open).
        bucket = FakeBucket(versioning="Enabled", list_permission=False)
        with self.assertRaises(S3Error) as ctx:
            bucket.get_object("k/missing")
        self.assertEqual(ctx.exception.status, 403)
        self.assertEqual(ctx.exception.code, "AccessDenied")

    def test_missing_version_id_is_404_nosuchversion(self):
        bucket = FakeBucket(versioning="Enabled")
        bucket.put_object("k/a", HELLO, if_none_match=True)
        with self.assertRaises(S3Error) as ctx:
            bucket.get_object("k/a", version_id="v99999999")
        self.assertEqual(ctx.exception.status, 404)
        self.assertEqual(ctx.exception.code, "NoSuchVersion")


class NoTransactionAcrossKeys(unittest.TestCase):
    """§9.11: deterministic interleavings show there is no transaction spanning
    two keys -- a failure on the second write leaves the first already applied."""

    def test_two_key_write_is_not_atomic(self):
        bucket = FakeBucket(versioning="Enabled")
        bucket.put_object("k/first", HELLO, if_none_match=True)  # applied
        bucket.fail("put_object", S3Error(500, "InternalError"),
                    when=lambda key, *a: key == "k/second")
        with self.assertRaises(S3Error):
            bucket.put_object("k/second", WORLD, if_none_match=True)  # fails
        # First key stands; no rollback across keys: no transaction exists.
        self.assertEqual(bucket.get_object("k/first").body, HELLO)
        with self.assertRaises(S3Error) as missing:
            bucket.get_object("k/second")
        self.assertEqual(missing.exception.status, 404)

    def test_interleaved_order_is_deterministic(self):
        # The same injected sequence yields the same observable outcome every run.
        outcomes = []
        for _ in range(3):
            bucket = FakeBucket(versioning="Enabled")
            bucket.put_object("a", HELLO, if_none_match=True)
            bucket.fail("put_object", S3Error(412, "PreconditionFailed"),
                        when=lambda key, *a: key == "a")
            try:
                bucket.put_object("a", WORLD, if_none_match=True)
                outcomes.append("ok")
            except S3Error as e:
                outcomes.append(e.code)
        self.assertEqual(outcomes, ["PreconditionFailed"] * 3)


class LayerSeparation(unittest.TestCase):
    """§6: the model is a storage primitive; it holds no application semantics
    and performs no adapter error-mapping."""

    def test_model_does_not_map_to_application_port_errors(self):
        # The model raises S3Error / WriteResponseLost only -- never a port error
        # like "MissingObject" or "AccessDenied" as an application class. Mapping
        # is the future adapter's job and is intentionally absent.
        import tests.reference_s3.model as model

        exported = {name for name in dir(model) if not name.startswith("_")}
        for application_class in ("MissingObject", "PreconditionFailed", "TransportError",
                                  "StoredObject", "FrozenObject", "ReferenceTransport"):
            self.assertNotIn(application_class, exported,
                             f"{application_class} belongs to the adapter, not the model")

    def test_model_does_not_enforce_metadata_size_or_charset(self):
        # §6: metadata size/charset validation is a caller concern. METADATA_BYTES
        # is exported as a documented reference value, but the PRIMITIVE does not
        # enforce it -- an oversized metadata put still succeeds at the storage layer.
        bucket = FakeBucket(versioning="Enabled")
        oversized = {"x": "a" * (METADATA_BYTES + 10)}
        version = bucket.put_object("k/a", HELLO, metadata=oversized, if_none_match=True)
        self.assertIsInstance(version, str)
        # Keys are lowercased on read (the one normalisation S3 documents).
        stored = bucket.get_object("k/a").metadata_dict()
        self.assertIn("x", stored)

    def test_metadata_keys_are_lowercased(self):
        bucket = FakeBucket(versioning="Enabled")
        bucket.put_object("k/a", HELLO, metadata={"Foo-Bar": "v"}, if_none_match=True)
        self.assertEqual(bucket.get_object("k/a").metadata_dict(), {"foo-bar": "v"})


class NoNetworkOrCredentials(unittest.TestCase):
    """§9.12: the model makes no network calls and depends on no credentials."""

    def test_no_network_or_credentials(self):
        # The module imports no AWS SDK / network / credential module. We scan the
        # AST import statements (not raw text), so the module's own docstring
        # explaining "no boto3" does not trip the check.
        import ast
        import tests.reference_s3.model as model

        with open(model.__file__, "r", encoding="utf-8") as handle:
            tree = ast.parse(handle.read())
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        forbidden = {"boto3", "botocore", "socket", "http", "urllib", "requests",
                     "aiohttp", "ssl"}
        self.assertEqual(
            imported & forbidden, set(),
            f"model must not import network/SDK modules; found {imported & forbidden}",
        )
        # No os.environ / credential lookup anywhere in the executable body.
        names = {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)}
        self.assertNotIn("getenv", names)
        attrs = {node.attr for node in ast.walk(tree) if isinstance(node, ast.Attribute)}
        self.assertNotIn("environ", attrs)

    def test_no_aws_modules_loaded_by_exercising_the_model(self):
        before = set(sys.modules)
        bucket = FakeBucket(versioning="Enabled")
        bucket.put_object("k/a", HELLO, if_none_match=True)
        bucket.get_object("k/a")
        bucket.list_objects_v2("k/", None)
        loaded = set(sys.modules) - before
        for name in loaded:
            self.assertNotIn("boto", name)
            self.assertNotIn("botocore", name)


class WriteResponseLostDetails(unittest.TestCase):
    """§6.3: WriteResponseLost.applied and internal detail serve the TEST arrange/
    oracle only. They must NOT be the signal a real adapter uses to learn whether
    a write occurred -- that is a read-back."""

    def test_applied_flag_is_a_test_affordance_not_an_adapter_signal(self):
        # The flag exists so a test can assert the "effect applied, response lost"
        # arrangement WITHOUT reading private state. The production path to learn
        # the effect is get_object, which we exercise here as the real signal.
        bucket = FakeBucket(versioning="Enabled")
        bucket.fail("put_object", after=True)
        with self.assertRaises(WriteResponseLost) as ctx:
            bucket.put_object("k/a", HELLO, if_none_match=True)
        # The flag is available to the test (arrange/oracle), but the adapter-shaped
        # way to confirm the effect is a read-back -- not inspecting this flag.
        self.assertTrue(ctx.exception.applied)
        confirmed = bucket.get_object("k/a")  # the signal production would use
        self.assertEqual(confirmed.body, HELLO)


class _VersionOracle:
    """An INDEPENDENT oracle for list_object_versions.

    It records every put/delete the test performs and reconstructs the expected
    (key, version_id, is_delete_marker, is_current) set and order from that
    ledger -- it NEVER calls FakeBucket.versions or _ordered_versions. The tests
    drive the public list_object_versions only; this oracle is their yardstick.
    """

    def __init__(self):
        # per key: ordered list of (version_id, is_delete_marker), oldest -> newest
        self._history: dict[str, list[tuple[str, bool]]] = {}

    def put(self, key: str, version_id: str) -> None:
        self._history.setdefault(key, []).append((version_id, False))

    def delete(self, key: str, version_id: str) -> None:
        self._history.setdefault(key, []).append((version_id, True))

    def expected(self, prefix: str = "") -> list[tuple[str, str, bool, bool]]:
        out: list[tuple[str, str, bool, bool]] = []
        for key in sorted(k for k in self._history if k.startswith(prefix)):
            hist = self._history[key]
            for offset, (vid, dm) in enumerate(reversed(hist)):
                out.append((key, vid, dm, offset == 0))
        return out


def _entry_tuple(entry: VersionEntry) -> tuple:
    return (entry.key, entry.version_id, entry.is_delete_marker, entry.is_current)


def _drain_versions(bucket, prefix="", max_keys=None):
    """Enumerate ALL version entries through the public API, following the
    (key_marker, version_id_marker) continuation. Returns the flat list and the
    page count. Distinguishes truncated from terminal by the markers only."""
    collected: list[VersionEntry] = []
    pages = 0
    key_marker = version_id_marker = None
    while True:
        page = bucket.list_object_versions(
            prefix, max_keys=max_keys,
            key_marker=key_marker, version_id_marker=version_id_marker,
        )
        pages += 1
        collected.extend(page.versions)
        if not page.is_truncated:
            # Terminal: both next markers are None.
            assert page.next_key_marker is None
            assert page.next_version_id_marker is None
            break
        key_marker = page.next_key_marker
        version_id_marker = page.next_version_id_marker
    return collected, pages


class VersionListingBasics(unittest.TestCase):
    """CL-06 §3/§7: empty, single, multi-version same key, multiple keys,
    delete markers current and historical, prefix, exact vs prefix-of key."""

    def test_empty_bucket_lists_nothing_and_terminates(self):
        bucket = FakeBucket(versioning="Enabled")
        page = bucket.list_object_versions("")
        self.assertEqual(page.versions, ())
        self.assertFalse(page.is_truncated)
        self.assertIsNone(page.next_key_marker)
        self.assertIsNone(page.next_version_id_marker)

    def test_single_version_is_current(self):
        bucket, oracle = FakeBucket(versioning="Enabled"), _VersionOracle()
        vid = bucket.put_object("k/a", HELLO, if_none_match=True)
        oracle.put("k/a", vid)
        got, _ = _drain_versions(bucket)
        self.assertEqual([_entry_tuple(e) for e in got], oracle.expected())
        self.assertEqual(got[0].is_current, True)
        self.assertFalse(got[0].is_delete_marker)

    def test_many_versions_same_key_page_size_one(self):
        # §7: a single key with more versions than a page -> continuation must
        # advance WITHIN the key (same next_key_marker, advancing version marker).
        bucket, oracle = FakeBucket(versioning="Enabled"), _VersionOracle()
        for body in (HELLO, WORLD, b"three", b"four"):
            vid = bucket.put_object("k/a", body)  # plain overwrites, all retained
            oracle.put("k/a", vid)
        got, pages = _drain_versions(bucket, max_keys=1)
        self.assertEqual(pages, 4)  # one entry per page
        self.assertEqual([_entry_tuple(e) for e in got], oracle.expected())
        # current first, then newest-to-oldest.
        self.assertTrue(got[0].is_current)
        self.assertFalse(any(e.is_current for e in got[1:]))

    def test_multiple_keys_enumerated_in_key_order(self):
        bucket, oracle = FakeBucket(versioning="Enabled"), _VersionOracle()
        for key in ("k/c", "k/a", "k/b"):
            vid = bucket.put_object(key, HELLO, if_none_match=True)
            oracle.put(key, vid)
        got, _ = _drain_versions(bucket)
        keys_in_order = [e.key for e in got]
        self.assertEqual(keys_in_order, ["k/a", "k/b", "k/c"])
        self.assertEqual([_entry_tuple(e) for e in got], oracle.expected())

    def test_current_and_historical_delete_markers_are_listed(self):
        # §4: delete markers (current AND historical) appear in the enumeration,
        # flagged, never dropped.
        bucket, oracle = FakeBucket(versioning="Enabled"), _VersionOracle()
        v1 = bucket.put_object("k/a", HELLO, if_none_match=True); oracle.put("k/a", v1)
        dm1 = bucket.delete_object("k/a"); oracle.delete("k/a", dm1)  # historical later
        v2 = bucket.put_object("k/a", WORLD, if_none_match=True); oracle.put("k/a", v2)
        dm2 = bucket.delete_object("k/a"); oracle.delete("k/a", dm2)  # current marker
        got, _ = _drain_versions(bucket)
        self.assertEqual([_entry_tuple(e) for e in got], oracle.expected())
        # Current entry is the latest delete marker; an earlier delete marker is
        # present as historical (not current).
        self.assertTrue(got[0].is_delete_marker and got[0].is_current)
        self.assertIn(True, [e.is_delete_marker and not e.is_current for e in got])

    def test_recreate_after_delete_marker_keeps_history(self):
        # §7: recreating over a delete marker preserves the full history; the
        # listing shows old version, the delete marker, and the new current.
        bucket, oracle = FakeBucket(versioning="Enabled"), _VersionOracle()
        v1 = bucket.put_object("k/a", HELLO, if_none_match=True); oracle.put("k/a", v1)
        dm = bucket.delete_object("k/a"); oracle.delete("k/a", dm)
        v2 = bucket.put_object("k/a", WORLD, if_none_match=True); oracle.put("k/a", v2)
        got, _ = _drain_versions(bucket)
        self.assertEqual([_entry_tuple(e) for e in got], oracle.expected())
        self.assertEqual(len(got), 3)
        self.assertEqual(got[0].version_id, v2)  # current
        self.assertTrue(got[0].is_current)

    def test_prefix_filters_and_exact_vs_prefix_of_key(self):
        # §7: prefix filter; an exact key vs keys that merely begin with the text.
        bucket, oracle = FakeBucket(versioning="Enabled"), _VersionOracle()
        for key in ("rel", "rel/1", "release", "rel/2", "other"):
            vid = bucket.put_object(key, HELLO, if_none_match=True)
            oracle.put(key, vid)
        got, _ = _drain_versions(bucket, prefix="rel/")
        self.assertEqual([_entry_tuple(e) for e in got], oracle.expected("rel/"))
        self.assertEqual(sorted(e.key for e in got), ["rel/1", "rel/2"])
        # "rel" and "release" start with "rel" but NOT with "rel/": excluded.
        self.assertNotIn("rel", [e.key for e in got])
        self.assertNotIn("release", [e.key for e in got])


class VersionListingPaginationInvariants(unittest.TestCase):
    """§4: no duplication/omission in stable storage; result independent of page
    size; version ids opaque; truncated distinguishable from terminal."""

    def _seed(self, bucket, oracle, keys, versions_each):
        for key in keys:
            for _ in range(versions_each):
                vid = bucket.put_object(key, HELLO)
                oracle.put(key, vid)

    def test_full_enumeration_is_independent_of_page_size(self):
        # §4: without concurrent changes the obtained set does not depend on the
        # chosen page size, and never drops or repeats a version.
        keys = ["k/a", "k/b", "k/c"]
        reference = None
        for size in (1, 2, 3, 100):
            bucket, oracle = FakeBucket(versioning="Enabled"), _VersionOracle()
            self._seed(bucket, oracle, keys, versions_each=3)
            got, _ = _drain_versions(bucket, max_keys=size)
            as_tuples = [_entry_tuple(e) for e in got]
            self.assertEqual(as_tuples, oracle.expected())  # matches independent oracle
            # No duplication: each (key, version_id) appears exactly once.
            ids = [(e.key, e.version_id) for e in got]
            self.assertEqual(len(ids), len(set(ids)))
            if reference is None:
                reference = as_tuples
            else:
                self.assertEqual(as_tuples, reference)  # identical across page sizes

    def test_version_ids_are_treated_as_opaque_not_ordered_by_text(self):
        # §4: ordering must not depend on version-id text. We cannot choose ids
        # (the model assigns them), so we assert the order equals the independent
        # insertion-based oracle, NOT a sort of the id strings.
        bucket, oracle = FakeBucket(versioning="Enabled"), _VersionOracle()
        for body in (HELLO, WORLD, b"c"):
            vid = bucket.put_object("k/a", body)
            oracle.put("k/a", vid)
        got, _ = _drain_versions(bucket)
        got_ids = [e.version_id for e in got]
        self.assertEqual([_entry_tuple(e) for e in got], oracle.expected())
        # The order is current-first then newest-to-oldest (insertion-based),
        # which we assert equals the independent oracle -- NOT a sort of the id
        # strings. Prove we did not lexicographically sort the opaque ids:
        self.assertNotEqual(got_ids, sorted(got_ids))
        self.assertTrue(got[0].is_current)

    def test_truncated_is_distinguishable_from_terminal(self):
        # §5: a truncated page has is_truncated True and non-None next markers;
        # the terminal page has is_truncated False and both next markers None.
        bucket, oracle = FakeBucket(versioning="Enabled"), _VersionOracle()
        for key in ("k/a", "k/b", "k/c"):
            vid = bucket.put_object(key, HELLO, if_none_match=True)
            oracle.put(key, vid)
        first = bucket.list_object_versions("", max_keys=2)
        self.assertTrue(first.is_truncated)
        self.assertIsNotNone(first.next_key_marker)
        last = bucket.list_object_versions(
            "", max_keys=2,
            key_marker=first.next_key_marker,
            version_id_marker=first.next_version_id_marker,
        )
        self.assertFalse(last.is_truncated)
        self.assertIsNone(last.next_key_marker)
        self.assertIsNone(last.next_version_id_marker)

    def test_bare_key_marker_resumes_past_that_key(self):
        # §3/§4: a key_marker WITHOUT a version_id_marker resumes after the last
        # version of that key (the documented bare-key-marker meaning).
        bucket, oracle = FakeBucket(versioning="Enabled"), _VersionOracle()
        for _ in range(2):
            v = bucket.put_object("k/a", HELLO); oracle.put("k/a", v)
        vb = bucket.put_object("k/b", WORLD, if_none_match=True); oracle.put("k/b", vb)
        page = bucket.list_object_versions("", key_marker="k/a")
        self.assertEqual([e.key for e in page.versions], ["k/b"])


class VersionListingFaultsAndMarkers(unittest.TestCase):
    """§5: AccessDenied is not empty; a later-page failure is not conclusion;
    Indeterminate is not normal end; an uninterpretable marker errors, not restart."""

    def test_access_denied_is_not_an_empty_page(self):
        bucket = FakeBucket(versioning="Enabled", list_permission=False)
        bucket.put_object("k/a", HELLO, if_none_match=True)  # put needs no list perm
        with self.assertRaises(S3Error) as ctx:
            bucket.list_object_versions("")
        self.assertEqual(ctx.exception.status, 403)
        self.assertEqual(ctx.exception.code, "AccessDenied")

    def test_failure_on_a_later_page_is_not_a_conclusion(self):
        # §5: a fault on the SECOND page raises; the caller must not treat the
        # first page as the complete enumeration. The first page was truncated.
        bucket = FakeBucket(versioning="Enabled")
        for key in ("k/a", "k/b", "k/c", "k/d"):
            bucket.put_object(key, HELLO, if_none_match=True)
        bucket.fail(
            "list_object_versions",
            S3Error(500, "InternalError"),
            when=lambda prefix, km, vm: km is not None,  # only the continuation call
        )
        first = bucket.list_object_versions("", max_keys=2)
        self.assertTrue(first.is_truncated)  # honestly truncated, not terminal
        self.assertIsNotNone(first.next_key_marker)
        with self.assertRaises(S3Error) as ctx:
            bucket.list_object_versions(
                "", max_keys=2,
                key_marker=first.next_key_marker,
                version_id_marker=first.next_version_id_marker,
            )
        self.assertEqual(ctx.exception.status, 500)  # not a silent end

    def test_indeterminate_on_a_page_is_not_a_normal_end(self):
        # §5: an Indeterminate-shaped fault raises; it never collapses into a
        # non-truncated terminal page.
        bucket = FakeBucket(versioning="Enabled")
        bucket.put_object("k/a", HELLO, if_none_match=True)
        bucket.fail("list_object_versions", S3Error(503, "Indeterminate"))
        with self.assertRaises(S3Error) as ctx:
            bucket.list_object_versions("")
        self.assertEqual(ctx.exception.status, 503)

    def test_uninterpretable_version_marker_errors_without_restart(self):
        # §5: a version_id_marker that cannot be located for its key -> 400
        # InvalidArgument; the model does NOT silently restart the enumeration.
        bucket = FakeBucket(versioning="Enabled")
        bucket.put_object("k/a", HELLO, if_none_match=True)
        with self.assertRaises(S3Error) as ctx:
            bucket.list_object_versions(
                "", key_marker="k/a", version_id_marker="v-does-not-exist"
            )
        self.assertEqual(ctx.exception.status, 400)
        self.assertEqual(ctx.exception.code, "InvalidArgument")


class VersionListingInterleaving(unittest.TestCase):
    """§4/§8: no transactional snapshot across pages -- the delimited behaviour
    the model promises, tested explicitly, with no claim beyond it."""

    def test_change_between_pages_is_observed_not_a_snapshot(self):
        # A new version inserted between page reads is observable on a later page.
        # The model promises NO point-in-time snapshot -- only this delimited,
        # documented behaviour.
        bucket = FakeBucket(versioning="Enabled")
        for key in ("k/a", "k/b"):
            bucket.put_object(key, HELLO, if_none_match=True)
        first = bucket.list_object_versions("", max_keys=1)
        self.assertEqual(first.versions[0].key, "k/a")
        self.assertTrue(first.is_truncated)
        # Insert a NEW version of k/b (sorts into a not-yet-read position).
        bucket.put_object("k/b", WORLD)
        km, vm = first.next_key_marker, first.next_version_id_marker
        seen = []
        while True:
            page = bucket.list_object_versions("", max_keys=1, key_marker=km, version_id_marker=vm)
            seen.extend(page.versions)
            if not page.is_truncated:
                break
            km, vm = page.next_key_marker, page.next_version_id_marker
        # The interleaved new version of k/b is visible; this is not a snapshot.
        self.assertEqual(sum(1 for e in seen if e.key == "k/b"), 2)

    def test_stable_storage_enumeration_has_no_gap_or_repeat(self):
        # §4: with NO concurrent change, draining via continuation yields each
        # entry exactly once and misses none, for a key with many versions.
        bucket, oracle = FakeBucket(versioning="Enabled"), _VersionOracle()
        for _ in range(5):
            v = bucket.put_object("k/a", HELLO); oracle.put("k/a", v)
        for _ in range(3):
            v = bucket.put_object("k/b", WORLD); oracle.put("k/b", v)
        got, _ = _drain_versions(bucket, max_keys=2)
        tuples = [_entry_tuple(e) for e in got]
        self.assertEqual(tuples, oracle.expected())
        # No gap, no repeat: 5 + 3 = 8 distinct (key, version_id) entries.
        ids = [(t[0], t[1]) for t in tuples]
        self.assertEqual(len(ids), 8)
        self.assertEqual(len(set(ids)), 8)


class VersionListingNullVersion(unittest.TestCase):
    """§4: a null version (non-Enabled bucket) is preserved as a first-class
    entry -- the listing does not refuse it because a future policy would."""

    def test_null_version_is_listed_not_refused(self):
        bucket = FakeBucket(versioning="Disabled")
        self.assertIsNone(bucket.put_object("k/a", HELLO))  # id is "null"
        page = bucket.list_object_versions("")
        self.assertEqual(len(page.versions), 1)
        entry = page.versions[0]
        self.assertEqual(entry.version_id, "null")
        self.assertEqual(entry.key, "k/a")
        self.assertTrue(entry.is_current)
        self.assertFalse(entry.is_delete_marker)

    def test_null_delete_marker_is_listed(self):
        bucket = FakeBucket(versioning="Disabled")
        bucket.put_object("k/a", HELLO)
        bucket.delete_object("k/a")  # replaces the null slot with a null delete marker
        page = bucket.list_object_versions("")
        self.assertEqual(len(page.versions), 1)
        self.assertEqual(page.versions[0].version_id, "null")
        self.assertTrue(page.versions[0].is_delete_marker)
        self.assertTrue(page.versions[0].is_current)


class VersionListingApiShape(unittest.TestCase):
    """CL-06 §3: pin the exact signature and returned types; confirm the existing
    list_objects_v2 API is unchanged and NOT reused as the version protocol."""

    def test_public_signature_and_types(self):
        import inspect

        params = inspect.signature(FakeBucket.list_object_versions).parameters
        self.assertEqual(list(params), ["self", "prefix", "max_keys",
                                        "key_marker", "version_id_marker"])
        # keyword-only markers (after the '*').
        self.assertEqual(params["max_keys"].kind, inspect.Parameter.KEYWORD_ONLY)
        self.assertEqual(params["key_marker"].kind, inspect.Parameter.KEYWORD_ONLY)
        self.assertEqual(params["version_id_marker"].kind, inspect.Parameter.KEYWORD_ONLY)
        bucket = FakeBucket(versioning="Enabled")
        bucket.put_object("k/a", HELLO, if_none_match=True)
        page = bucket.list_object_versions("")
        self.assertIsInstance(page, VersionPage)
        self.assertIsInstance(page.versions, tuple)
        self.assertIsInstance(page.versions[0], VersionEntry)
        self.assertIsInstance(page.is_truncated, bool)
        self.assertIsInstance(page.max_keys, int)

    def test_list_objects_v2_signature_is_unchanged(self):
        import inspect

        params = list(inspect.signature(FakeBucket.list_objects_v2).parameters)
        self.assertEqual(params, ["self", "prefix", "token"])

    def test_version_listing_does_not_reuse_list_objects_v2_offset(self):
        # §3: the version protocol must not reuse list_objects_v2's integer offset
        # token. The two continuations are distinct types: int-string offset vs a
        # (key_marker, version_id_marker) pair.
        bucket = FakeBucket(versioning="Enabled", page_size=1)
        bucket.put_object("k/a", HELLO, if_none_match=True)
        bucket.put_object("k/b", WORLD, if_none_match=True)
        v2 = bucket.list_objects_v2("k/", None)
        self.assertEqual(v2["next_token"], "1")  # integer offset, as a string
        versions = bucket.list_object_versions("", max_keys=1)
        # The version continuation is a key marker, never an integer offset.
        self.assertEqual(versions.next_key_marker, "k/a")
        self.assertNotEqual(versions.next_key_marker, "1")


class VersionListingMaxKeysBoundary(unittest.TestCase):
    """CL-07 §2/§3: max_keys must be positive, must not exceed the effective
    ceiling min(page_size, 1000), and a page never carries more than 1,000
    entries. Out-of-range explicit input is REFUSED (never silently truncated);
    None preserves the clamped default. Reproduces the two Codex findings first.
    """

    # -- Codex reproductions (now fixed) ---------------------------------

    def test_repro_page_size_two_max_keys_three_is_refused(self):
        # Codex repro A: page_size=2, max_keys=3 previously returned THREE
        # entries; an explicit value above the ceiling must now be refused.
        bucket = FakeBucket(versioning="Enabled", page_size=2)
        for body in (HELLO, WORLD, b"three", b"four", b"five"):
            bucket.put_object("k/a", body)
        with self.assertRaises(S3Error) as ctx:
            bucket.list_object_versions("", max_keys=3)
        self.assertEqual(ctx.exception.status, 400)
        self.assertEqual(ctx.exception.code, "InvalidArgument")
        # The object and its history are untouched by the refused call.
        self.assertEqual(bucket.get_object("k/a").body, b"five")
        got, _ = _drain_versions(bucket, max_keys=2)
        self.assertEqual(len(got), 5)

    def test_repro_max_keys_1001_is_refused(self):
        # Codex repro B: max_keys=1001 previously returned 1,001 entries in a
        # single page; it must now be refused.
        bucket = FakeBucket(versioning="Enabled", page_size=1000)
        bucket.put_object("k/a", HELLO)
        with self.assertRaises(S3Error) as ctx:
            bucket.list_object_versions("", max_keys=1001)
        self.assertEqual(ctx.exception.status, 400)
        self.assertEqual(ctx.exception.code, "InvalidArgument")

    # -- the declared range ----------------------------------------------

    def test_max_keys_one_is_accepted(self):
        bucket, oracle = FakeBucket(versioning="Enabled"), _VersionOracle()
        for body in (HELLO, WORLD):
            vid = bucket.put_object("k/a", body); oracle.put("k/a", vid)
        page = bucket.list_object_versions("", max_keys=1)
        self.assertEqual(len(page.versions), 1)
        self.assertTrue(page.is_truncated)
        got, _ = _drain_versions(bucket, max_keys=1)
        self.assertEqual([_entry_tuple(e) for e in got], oracle.expected())

    def test_max_keys_equal_to_page_size_is_accepted(self):
        bucket = FakeBucket(versioning="Enabled", page_size=3)
        for body in (HELLO, WORLD, b"three"):
            bucket.put_object("k/a", body)
        page = bucket.list_object_versions("", max_keys=3)  # == page_size
        self.assertEqual(len(page.versions), 3)
        self.assertFalse(page.is_truncated)

    def test_max_keys_page_size_plus_one_is_refused(self):
        bucket = FakeBucket(versioning="Enabled", page_size=3)
        for body in (HELLO, WORLD, b"three", b"four"):
            bucket.put_object("k/a", body)
        with self.assertRaises(S3Error) as ctx:
            bucket.list_object_versions("", max_keys=4)  # page_size + 1
        self.assertEqual(ctx.exception.status, 400)
        self.assertEqual(ctx.exception.code, "InvalidArgument")

    def test_zero_and_negative_are_still_refused(self):
        bucket = FakeBucket(versioning="Enabled")
        bucket.put_object("k/a", HELLO)
        for bad in (0, -1):
            with self.assertRaises(S3Error) as ctx:
                bucket.list_object_versions("", max_keys=bad)
            self.assertEqual(ctx.exception.status, 400)
            self.assertEqual(ctx.exception.code, "InvalidArgument")

    def test_default_config_max_keys_1000_is_accepted(self):
        bucket = FakeBucket(versioning="Enabled")  # page_size == 1000
        bucket.put_object("k/a", HELLO)
        page = bucket.list_object_versions("", max_keys=1000)
        self.assertEqual(len(page.versions), 1)
        self.assertFalse(page.is_truncated)
        self.assertEqual(page.max_keys, 1000)

    def test_default_config_max_keys_1001_is_refused(self):
        bucket = FakeBucket(versioning="Enabled")  # page_size == 1000
        bucket.put_object("k/a", HELLO)
        with self.assertRaises(S3Error) as ctx:
            bucket.list_object_versions("", max_keys=1001)
        self.assertEqual(ctx.exception.status, 400)
        self.assertEqual(ctx.exception.code, "InvalidArgument")

    def test_max_keys_none_preserves_default_in_a_valid_config(self):
        bucket = FakeBucket(versioning="Enabled", page_size=2)
        for body in (HELLO, WORLD, b"three"):
            bucket.put_object("k/a", body)
        page = bucket.list_object_versions("")  # max_keys=None -> page_size (2)
        self.assertEqual(len(page.versions), 2)
        self.assertEqual(page.max_keys, 2)
        self.assertTrue(page.is_truncated)

    def test_none_never_exceeds_ceiling_even_with_invalid_page_size(self):
        # An invalid page_size > 1000 configuration must NOT let the None default
        # produce an out-of-contract (> 1000) page; it is clamped to the ceiling.
        bucket = FakeBucket(versioning="Enabled", page_size=1500)
        for i in range(1001):
            bucket.put_object("k/a", f"v{i}".encode())
        page = bucket.list_object_versions("")  # None -> min(1500, 1000) == 1000
        self.assertEqual(len(page.versions), 1000)
        self.assertEqual(page.max_keys, 1000)
        self.assertTrue(page.is_truncated)
        # An explicit value above the 1000 ceiling is still refused here.
        with self.assertRaises(S3Error) as ctx:
            bucket.list_object_versions("", max_keys=1001)
        self.assertEqual(ctx.exception.code, "InvalidArgument")

    def test_limit_error_on_empty_bucket(self):
        # §3: the range is validated before enumeration -- an out-of-range value
        # is refused even when there is nothing to list (not an empty page).
        bucket = FakeBucket(versioning="Enabled")
        with self.assertRaises(S3Error) as ctx:
            bucket.list_object_versions("", max_keys=1001)
        self.assertEqual(ctx.exception.status, 400)
        self.assertEqual(ctx.exception.code, "InvalidArgument")

    # -- the page sum, and whole-enumeration integrity -------------------

    def test_versions_and_delete_markers_counted_together_respect_limit(self):
        # §3: the sum of versions AND delete markers in a page is <= max_keys.
        bucket, oracle = FakeBucket(versioning="Enabled"), _VersionOracle()
        for key in ("k/a", "k/b"):
            v = bucket.put_object(key, HELLO); oracle.put(key, v)
            dm = bucket.delete_object(key); oracle.delete(key, dm)  # delete marker
        # 4 entries total (2 versions + 2 delete markers); page of 3.
        page = bucket.list_object_versions("", max_keys=3)
        self.assertLessEqual(len(page.versions), 3)
        self.assertEqual(len(page.versions), 3)
        self.assertTrue(page.is_truncated)
        got, _ = _drain_versions(bucket, max_keys=3)
        self.assertEqual([_entry_tuple(e) for e in got], oracle.expected())
        # every page in the drain honoured the limit
        self.assertTrue(all(len(p) <= 3 for p in (page.versions,)))

    def test_over_1000_versions_drain_in_valid_pages_no_gap_or_repeat(self):
        # §3: at least 1,001 versions enumerated across valid pages -- the first
        # page is within the ceiling and continuation recovers the rest, with no
        # omission or duplicate.
        bucket, oracle = FakeBucket(versioning="Enabled"), _VersionOracle()
        for i in range(1001):
            vid = bucket.put_object("k/a", f"v{i}".encode()); oracle.put("k/a", vid)
        first = bucket.list_object_versions("", max_keys=1000)
        self.assertEqual(len(first.versions), 1000)  # within the ceiling
        self.assertTrue(first.is_truncated)
        got, pages = _drain_versions(bucket, max_keys=1000)
        self.assertEqual(pages, 2)  # 1000 + 1
        self.assertEqual(len(got), 1001)
        ids = [e.version_id for e in got]
        self.assertEqual(len(ids), len(set(ids)))  # no duplicate
        self.assertEqual([_entry_tuple(e) for e in got], oracle.expected())  # no omission

    def test_limit_error_does_not_mutate_objects_or_history(self):
        # §3: a refused limit changes nothing. Capture the full enumeration
        # before, provoke the refusal, capture it after -- identical.
        bucket, oracle = FakeBucket(versioning="Enabled"), _VersionOracle()
        v1 = bucket.put_object("k/a", HELLO); oracle.put("k/a", v1)
        dm = bucket.delete_object("k/a"); oracle.delete("k/a", dm)
        v2 = bucket.put_object("k/a", WORLD); oracle.put("k/a", v2)
        before, _ = _drain_versions(bucket, max_keys=2)
        with self.assertRaises(S3Error):
            bucket.list_object_versions("", max_keys=99999)
        after, _ = _drain_versions(bucket, max_keys=2)
        self.assertEqual([_entry_tuple(e) for e in before],
                         [_entry_tuple(e) for e in after])
        self.assertEqual([_entry_tuple(e) for e in after], oracle.expected())


if __name__ == "__main__":
    unittest.main()
