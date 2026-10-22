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
        with self.assertRaises(S3Error) as diff:
            bucket.put_object("k/a", WORLD, if_none_match=True)  # different bytes
        self.assertEqual(diff.exception.status, 412)
        # Identical-content recognition is an APPLICATION decision, absent here:
        # the error carries the current version so an adapter can compare, if it must.
        self.assertIn("current version", str(same.exception))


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


if __name__ == "__main__":
    unittest.main()
