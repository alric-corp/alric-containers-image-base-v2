"""Exact version-pinned release bytes and create-once read-back across distinct model buckets."""
from dataclasses import replace
import unittest

from distroless_factory.adapters.hom_records import PromotionRecords
from distroless_factory.lifecycle.ports import CreateOutcome, RecordConflict, RecordIntegrityError
from tests.reference_s3.model import FakeBucket
from tests.unit.adapters.model_transport import ModelTransport
from tests.unit.adapters.test_s3_releases import DEV, HOM, PROVENANCE, REF, release


class OriginalStoreTests(unittest.TestCase):
    def setUp(self):
        self.source = PromotionRecords(ModelTransport(FakeBucket()), DEV)
        self.bucket = FakeBucket()
        self.target = PromotionRecords(ModelTransport(self.bucket), HOM)
        self.reader = PromotionRecords(ModelTransport(self.bucket), HOM)
        self.source.create_release(release(), PROVENANCE)
        self.original = self.source.original(REF)

    def test_exact_bytes_and_version_checked_on_every_delivery(self):
        self.assertIsNone(self.reader.original(REF))
        self.assertEqual(self.target.copy_original(REF, self.original), CreateOutcome.CREATED)
        self.assertEqual(self.reader.original(REF).body, self.original.body)
        first = self.reader.original(REF)
        self.assertEqual(self.target.copy_original(REF, self.original), CreateOutcome.ALREADY_PRESENT)
        self.assertEqual(first, self.reader.original(REF))
        self.assertEqual(first.sha256, self.original.sha256)

    def test_existing_different_release_body_is_preserved(self):
        self.target.create_release(replace(release(), source_sha='b' * 40), PROVENANCE)
        before = self.reader.original(REF)
        with self.assertRaises(RecordConflict):
            self.target.copy_original(REF, self.original)
        self.assertEqual(self.reader.original(REF), before)

    def test_dev_endpoint_cannot_receive_hom_copy(self):
        with self.assertRaises(RecordIntegrityError):
            self.source.copy_original(REF, self.original)
