"""KI-27 contract and adversarial tests for the ECR, S3 and administrative boundaries."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stdout
from datetime import UTC, datetime
import hashlib
import io
import json
from pathlib import Path
import sys
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'pipeline/scripts'), str(ROOT / 'pipeline/hom')]
import promote_hom
from identity import IdentityHold, disposition, permission_pairs, sso_identity, verify_inline, verify_trust
from oci import ClosureReader, publish, sha
from runtime import approved
from storage import Journal, canonical
from distroless_factory.adapters.hom_records import OriginalRecord
from distroless_factory.adapters.release_codec import encode_approval
from distroless_factory.lifecycle.hom_promotion import PromotionHold
from distroless_factory.lifecycle.model import Environment
from tests.unit.adapters.test_s3_releases import APPROVED_AT, REF, approval

MANIFEST = 'application/vnd.oci.image.manifest.v1+json'
INDEX = 'application/vnd.oci.image.index.v1+json'
LAYER = 'application/vnd.oci.image.layer.v1.tar+gzip'
CONFIG = 'application/vnd.oci.image.config.v1+json'
BUNDLE = 'application/vnd.dev.sigstore.bundle.v0.3+json'
DEV, HOM = Environment.DEV, Environment.HOM


class Registry:
    """Two unrelated ECR stores. Every call asserts both the registry ID and the repository."""
    def __init__(self, account, repo):
        self.account, self.repo = account, repo
        self.manifests, self.blobs, self.refs, self.uploads = {}, {}, {}, {}

    def check(self, scope):
        assert scope == {'registryId': self.account, 'repositoryName': self.repo}, scope

    def store(self, data, media, manifest=False):
        if isinstance(data, dict):
            data = canonical(data)
        d = sha(data)
        (self.manifests if manifest else self.blobs)[d] = data
        return {'digest': d, 'mediaType': media, 'size': len(data)}

    def seed(self):
        children = []
        conf = self.store(b'{}', CONFIG)
        for arch in ('amd64', 'arm64'):
            child = self.store({'schemaVersion': 2, 'mediaType': MANIFEST, 'config': conf,
                                'layers': [self.store(arch.encode(), LAYER)]}, MANIFEST, True)
            children.append(dict(child, platform={'os': 'linux', 'architecture': arch}))
        index = self.store({'schemaVersion': 2, 'mediaType': INDEX, 'manifests': children}, INDEX, True)
        for item in [*children, index]:
            subject = {k: item[k] for k in ('digest', 'mediaType', 'size')}
            for role in (('signature', 'sbom', 'provenance') if item == index else ('sbom',)):
                layer = self.store((role + item['digest']).encode(), BUNDLE)
                ref = self.store({'schemaVersion': 2, 'mediaType': MANIFEST, 'config': conf,
                                  'artifactType': BUNDLE, 'layers': [layer], 'subject': subject}, MANIFEST, True)
                self.refs.setdefault(item['digest'], []).append(ref['digest'])
        return index['digest']

    def batch_get_image(self, imageIds, acceptedMediaTypes, **scope):
        self.check(scope)
        d = imageIds[0]['imageDigest']
        return {'images': [dict(scope, imageId={'imageDigest': d}, imageManifest=self.manifests[d].decode())]}

    def list_image_referrers(self, subjectId, nextToken=None, **scope):
        self.check(scope)
        refs = self.refs.get(subjectId['imageDigest'], [])
        offset = int(nextToken or '0')
        page = {'referrers': [{'digest': d} for d in refs[offset:offset + 1]]}
        if len(refs) > offset + 1:
            page['nextToken'] = str(offset + 1)
        return page

    def get_download_url_for_layer(self, layerDigest, **scope):
        self.check(scope)
        return {'downloadUrl': 'https://example.invalid/' + layerDigest}

    def batch_check_layer_availability(self, layerDigests, **scope):
        self.check(scope)
        return {'layers': [{'layerDigest': d, 'layerAvailability': 'AVAILABLE'}
                           for d in layerDigests if d in self.blobs]}

    def initiate_layer_upload(self, **scope):
        self.check(scope)
        self.uploads['id'] = bytearray()
        return {'uploadId': 'id'}

    def upload_layer_part(self, uploadId, partFirstByte, partLastByte, layerPartBlob, **scope):
        self.check(scope)
        data = self.uploads[uploadId]
        assert partFirstByte == len(data)
        data.extend(layerPartBlob)
        return {'lastByteReceived': len(data) - 1}

    def complete_layer_upload(self, uploadId, layerDigests, **scope):
        self.check(scope)
        blob = bytes(self.uploads.pop(uploadId))
        assert layerDigests == [sha(blob)]
        self.blobs[sha(blob)] = blob
        return {'layerDigest': sha(blob)}

    def put_image(self, imageManifest, imageManifestMediaType, imageDigest, **scope):
        self.check(scope)  # imageTag would also fail here.
        body = imageManifest.encode()
        assert sha(body) == imageDigest
        self.manifests[imageDigest] = body
        subject = json.loads(body).get('subject')
        if subject:
            refs = self.refs.setdefault(subject['digest'], [])
            if imageDigest not in refs:
                refs.append(imageDigest)
        return {'image': {'imageId': {'imageDigest': imageDigest}}}


def collect(reg, layout, index):
    reader = ClosureReader(reg, reg.account, reg.repo, layout)
    reader._download = lambda url: reg.blobs[url.rsplit('/', 1)[1]]
    return reader.collect(index)


class OciTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.dev, self.hom = Registry('111111111111', 'source'), Registry('222222222222', 'target')
        self.index = self.dev.seed()

    def test_roundtrip_reads_every_digest_and_referrer_independently(self):
        closure = collect(self.dev, self.root / 'dev', self.index)
        for attempt in range(2):
            publish(self.hom, self.hom.account, self.hom.repo, self.root / 'dev', closure)
            self.assertEqual(collect(self.hom, self.root / str(attempt), self.index), closure)
        self.assertEqual(self.dev.manifests, self.hom.manifests)
        self.assertEqual(self.dev.blobs, self.hom.blobs)
        self.assertEqual(sum(len(refs) for _, refs in closure.referrers), 5)

    def test_missing_mandatory_referrer_or_tampered_layer_holds(self):
        refs = self.dev.refs.pop(self.index)
        with self.assertRaisesRegex(PromotionHold, 'referrer is absent'):
            collect(self.dev, self.root / 'no-ref', self.index)
        self.dev.refs[self.index] = refs
        self.dev.blobs[next(iter(self.dev.blobs))] = b'divergent'
        with self.assertRaisesRegex(Exception, 'do not prove the digest'):
            collect(self.dev, self.root / 'bad-layer', self.index)

    def test_destination_loses_one_of_three_referrers_even_though_tag_would_match(self):
        closure = collect(self.dev, self.root / 'dev', self.index)
        publish(self.hom, self.hom.account, self.hom.repo, self.root / 'dev', closure)
        self.hom.refs[self.index].pop()
        self.assertNotEqual(collect(self.hom, self.root / 'hom', self.index), closure)

    def test_wrong_registry_echo_and_pagination_cycle(self):
        real = self.dev.batch_get_image
        def wrong(**kwargs):
            page = real(**kwargs)
            page['images'][0]['registryId'] = self.hom.account
            return page
        with patch.object(self.dev, 'batch_get_image', side_effect=wrong):
            with self.assertRaisesRegex(PromotionHold, 'another repository'):
                collect(self.dev, self.root / 'wrong', self.index)
        with patch.object(self.dev, 'list_image_referrers', return_value={'nextToken': 'again', 'referrers': []}):
            with self.assertRaisesRegex(PromotionHold, 'pagination'):
                collect(self.dev, self.root / 'cycle', self.index)


class S3Error(Exception):
    def __init__(self, code):
        self.response = {'Error': {'Code': code}}


class ConditionalBucket:
    def __init__(self):
        self.val = self.etag = None
        self.guard = threading.Lock()

    def get_object(self, **kwargs):
        with self.guard:
            if self.val is None:
                raise S3Error('NoSuchKey')
            return {'Body': io.BytesIO(self.val), 'ETag': self.etag}

    def put_object(self, *, Body, IfMatch=None, IfNoneMatch=None, **kwargs):
        with self.guard:
            if (IfMatch and IfMatch != self.etag) or (IfNoneMatch == '*' and self.val is not None):
                raise S3Error('PreconditionFailed')
            self.val, self.etag = Body, '"' + hashlib.sha256(Body).hexdigest() + '"'
            return {'ETag': self.etag}


class ConcurrencyTests(unittest.TestCase):
    def test_concurrent_writers_and_indeterminate_termination(self):
        bucket = ConditionalBucket()
        j = Journal(bucket, None, bucket='test', account='222222222222')
        barrier = threading.Barrier(2)
        def second():
            barrier.wait(timeout=5)
            with self.assertRaisesRegex(PromotionHold, 'lock is held'):
                with j.exclusive():
                    self.fail('second writer admitted')
        with ThreadPoolExecutor(max_workers=1) as pool, j.exclusive():
            future = pool.submit(second)
            barrier.wait(timeout=5)
            future.result(timeout=5)
        with self.assertRaises(TimeoutError):
            with j.exclusive():
                raise TimeoutError()
        with self.assertRaisesRegex(PromotionHold, 'lock is held'):
            with j.exclusive():
                self.fail('timed-out writer was replaced')


class AdministrativeTests(unittest.TestCase):
    def test_wrong_sso_account_and_principal_refused(self):
        ident = {'Account': '111111111111', 'Arn': 'arn:aws:sts::111111111111:assumed-role/AWSReservedSSO_x/test'}
        with self.assertRaisesRegex(IdentityHold, 'WRONG_ACCOUNT'):
            sso_identity(ident, '222222222222')
        sso_identity(ident, ident['Account'])
        with self.assertRaisesRegex(IdentityHold, 'NOT_IDENTITY_CENTER'):
            sso_identity(dict(ident, Arn=ident['Arn'].replace('AWSReservedSSO_', '')), ident['Account'])

    def test_role_absence_compatible_and_divergent(self):
        args = {'trust': {'test': 'trust-fingerprint'}, 'inline': {'test': 'inline-fingerprint'}, 'name': 'pipeline'}
        self.assertEqual(disposition(None, **args), 'CREATE')
        role = dict(RoleName='pipeline', Path='/', MaxSessionDuration=3600, AssumeRolePolicyDocument=args['trust'])
        self.assertEqual(disposition(role, policies=['pipeline'], actual_inline=args['inline'], **args),
                         'ALREADY_COMPATIBLE')
        for kwargs in ({'managed': ['broad']}, {'actual_inline': {}}, {'policies': ['unknown']}):
            with self.assertRaisesRegex(IdentityHold, 'DIVERGES'):
                disposition(role, **kwargs, **args)

    def test_oidc_and_inline_refuse_unverified_scope(self):
        with self.assertRaisesRegex(IdentityHold, 'OIDC_PROVIDER'):
            verify_trust({}, account='222222222222', provider_arn='other', provider={}, repository='test/repo',
                         owner_id=1, repo_id=2, github={})
        arn = 'arn:aws:ecr:sa-east-1:222222222222:repository/synthetic'
        needed = permission_pairs('222222222222', 'sa-east-1', [arn], 'synthetic-records')
        self.assertNotIn(('ecr:GetAuthorizationToken', '*'), needed)
        with self.assertRaisesRegex(IdentityHold, 'INLINE_SCOPE'):
            verify_inline({'Version': '2012-10-17', 'Statement': []}, needed)
        with self.assertRaisesRegex(IdentityHold, 'HOM_RESOURCES'):
            permission_pairs('111111111111', 'sa-east-1', [arn], 'synthetic-records')


class ApprovalTests(unittest.TestCase):
    def test_only_immutable_policy_approval_for_this_environment(self):
        e = SimpleNamespace(config=SimpleNamespace(environment=DEV), records=Mock())
        revisions = {'DEV': ['a' * 40]}
        now = datetime(2026, 11, 22, tzinfo=UTC)
        e.records.original.return_value = None
        with self.assertRaisesRegex(PromotionHold, 'absent'):
            approved(e, REF, revisions, now)
        for approver, accepted in (('human:1', False), ('policy:approval-DEV-1@' + 'b'*40, False),
                                   ('policy:approval-DEV-1@' + 'a'*40, True)):
            approved_doc = OriginalRecord(encode_approval(approval(), approver), 'one')
            e.records.original.return_value = approved_doc
            if accepted:
                self.assertEqual(approved(e, REF, revisions, now)[1], approved_doc)
            else:
                with self.assertRaisesRegex(PromotionHold, 'issuer'):
                    approved(e, REF, revisions, now)
        e.config.environment = HOM
        with patch('runtime.policy_for', return_value=None):
            with self.assertRaisesRegex(PromotionHold, 'not integrated'):
                approved(e, REF, revisions, now)

    def test_cli_holds_before_opening_any_session_while_policy_disabled(self):
        output = io.StringIO()
        with redirect_stdout(output), patch.object(promote_hom, 'Endpoint') as session:
            self.assertEqual(promote_hom.main(['plan', '--release', 'r1-a1', '--operation', 'op-promote-r2-a1',
                 '--dev-operation', 'op-promote-r3-a1', '--config', 'missing', '--foundation', 'missing',
                 '--dev-approval-run', 'r4-a1', '--hom-approval-run', 'r5-a1', '--window', 'test-window']), 2)
        self.assertIn('disabled', output.getvalue())
        session.assert_not_called()

class ComposedPromotionTests(unittest.TestCase):
    """The runner, G4, journal, real receipt encoding and policy reports in a two-account model."""
    def setUp(self):
        from dataclasses import replace
        from approval_runs import ApprovalRun
        from distroless_factory import composition
        from distroless_factory.adapters.hom_records import PromotionRecords
        from distroless_factory.adapters.receipt_codec import _instant
        from distroless_factory.lifecycle import approval_policy
        from distroless_factory.lifecycle.hom_promotion import RecordsView
        from distroless_factory.lifecycle.identity import OperationId
        from distroless_factory.lifecycle.model import DerivedEvidence, TerminalReceipt, TerminalStatus
        from tests.reference_s3.model import FakeBucket
        from tests.unit.adapters.model_transport import ModelTransport
        from tests.unit.lifecycle.usecase_fakes import GO, NOW, OP, World, release
        from tests.unit.test_cli_approval_policy import evidence_document
        import runtime
        self.runtime = runtime
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        def patched(patcher):
            value = patcher.start()
            self.addCleanup(patcher.stop)
            return value
        patched(patch.object(composition, 'VERIFIER_LAYOUT_DIRECTORY', temporary.name))
        pol = approval_policy.policy_for(DEV)
        patched(patch.object(approval_policy, '_POLICIES', (pol, replace(pol, environment=HOM, policy_id='approval-HOM-test'))))
        self.world = World()
        r = release(units=(GO,))
        self.origin = Registry('111111111111', 'src')
        self.destination = Registry('222222222222', 'dst')
        self.index = self.origin.seed()
        r = replace(r, images=tuple(replace(i, digest=self.index) for i in r.images))
        dev_op = OperationId.parse('op-promote-r101-a1')
        self.world.publish(r, environments=(DEV, HOM))
        self.world.current(r, DEV)
        ports = self.world.ports
        self.view = RecordsView(ports.states, ports.receipts, ports.registry)
        for unit in r.units:
            receipt = TerminalReceipt(unit, dev_op, DEV, r.ref, TerminalStatus.PROMOTED, NOW,
                                      tuple((a, r.image(a).digest) for a in unit.unit.members))
            ports.receipts.create(receipt)
            ports.receipts.record(DerivedEvidence(receipt.evidence, unit, dev_op, DEV, r.ref, NOW))
        revisions = 'c' * 40
        self.proofs = {}
        self.endpoints = []
        self.release = r
        dev_transport, hom_transport = ModelTransport(FakeBucket()), ModelTransport(FakeBucket())
        for env, transport, reg in ((DEV, dev_transport, self.origin), (HOM, hom_transport, self.destination)):
            view = RecordsView(ports.states, ports.receipts, ports.registry)
            records = PromotionRecords(transport, env)
            if env is DEV:
                records.create_release(r, {'source_run':'100','source_attempt':'1','build_evidence':'build',
                                           'scan_evidence':'scan','signature':'sign'})
                self.original = records.original(r.ref)
            policy_id = approval_policy.policy_for(env).policy_id
            approver = f'policy:{policy_id}@{revisions}'
            a = self.world.approvals[r.ref, env]
            records.create_approval(a, approver)
            attempt = 'r300-a1' if env is DEV else 'r301-a1'
            evidence = canonical(evidence_document(r))
            report = dict(record='approval-policy-report', schema_version=1, command='approve-by-policy',
                          environment=env.value, op_id='op-promote-' + attempt, exit_code=0, decision='APPROVED',
                          refusals=[], error=None, policy={'id':policy_id}, provenance={'executor':{'revision':revisions}},
                          release=dict(release_id=str(r.ref.release_id), source_sha=r.source_sha, units=[str(u) for u in r.units],
                                       release_sha256=self.original.sha256, digests={i.artifact:i.digest for i in r.images}),
                          write={'outcome':'CREATED','read_back':{'approver':approver, 'approved_at':_instant(a.approved_at)}},
                          evidence={'sha256':hashlib.sha256(evidence).hexdigest()},
                          verifier=[dict(artifact=i.artifact,digest=i.digest,gate=g,status='PASSED')
                                    for i in r.images for g in ('TRUST','SCAN')])
            self.proofs[env] = ApprovalRun(attempt, revisions, 'sha256:' + 'c'*64, report, evidence)
            cfg = SimpleNamespace(environment=env, account=reg.account, region='sa-east-1' if env is HOM else 'us-east-1',
                                  records=SimpleNamespace(bucket='test'), registry=SimpleNamespace(repository_prefix=reg.repo))
            def collect_release(release, root, store=reg):
                return {i.artifact: collect(store, root / i.artifact / i.digest, i.digest) for i in release.images}
            self.endpoints.append(SimpleNamespace(view=view, records=records, transport=transport, config=cfg, ecr=reg,
                                  s3=ConditionalBucket(), gates=Mock(), collect=collect_release, check_repositories=Mock()))
        def transfer(client, account, repo, layout, graph):
            self.assertTrue(repo.startswith(client.repo))
            publish(client, account, client.repo, layout, graph)
        patched(patch.object(runtime, 'publish', side_effect=transfer))
        patched(patch.object(runtime, 'foundation_preflight'))
        self.opts = dict(dev=self.endpoints[0], writer=self.endpoints[1], reader=self.endpoints[1], ref=r.ref, op=OP,
                         dev_ops=(dev_op,), proofs=self.proofs, policies=Mock(wraps=ports.policies), clock=ports.clock,
                         foundation={'test':'ratified'})
        self.opts['policies'].provenance = Mock(return_value=(('policy', 'f'*64),))

    def test_plan_execute_verify_and_replay(self):
        sha = self.runtime.run('plan', expected_sha=None, **self.opts)['plan_sha256']
        with self.assertRaisesRegex(PromotionHold, 'plan no longer matches'):
            self.runtime.run('execute', expected_sha='0'*64, **self.opts)
        self.assertEqual(self.destination.manifests, {})
        first = self.runtime.run('execute', expected_sha=sha, **self.opts)
        self.assertEqual(first['result'], 'RECORDED')
        again = self.runtime.run('execute', expected_sha=sha, **self.opts)
        self.assertEqual(first, again)
        verified = self.runtime.run('verify', expected_sha=sha, **self.opts)
        self.assertEqual(verified['result'], 'PROMOTED')
        self.assertEqual(verified['receipts'], first['receipts'])
        self.assertEqual(self.endpoints[1].records.original(self.release.ref).body, self.original.body)
        self.destination.refs[self.index].pop()
        with self.assertRaisesRegex(PromotionHold, 'inventory differs'):
            self.runtime.run('verify', expected_sha=sha, **self.opts)

    def test_false_coverage_and_foreign_approval_do_not_copy(self):
        from dataclasses import replace
        evidence = json.loads(self.proofs[DEV].evidence)
        evidence['coverage'][0].update(required=True, gate='route', result='FAILED')
        encoded = canonical(evidence)
        proof = self.proofs[DEV]
        proof.report['evidence']['sha256'] = hashlib.sha256(encoded).hexdigest()
        self.proofs[DEV] = replace(proof, evidence=encoded)
        with self.assertRaisesRegex(PromotionHold, 'coverage'):
            self.runtime.run('plan', expected_sha=None, **self.opts)
        self.assertFalse(self.destination.manifests)

    def test_approval_for_another_original_is_rejected_before_destination_write(self):
        self.proofs[HOM].report['release']['release_sha256'] = '0' * 64
        with self.assertRaisesRegex(PromotionHold, 'does not bind release bytes'):
            self.runtime.run('plan', expected_sha=None, **self.opts)
        self.assertFalse(self.destination.manifests)

class FoundationTests(unittest.TestCase):
    def setUp(self):
        from storage import LOCK, PLANS
        from identity import canonical_hash
        self.c = SimpleNamespace(account='222222222222', region='sa-east-1', role_arn='synthetic-target',
                                 records=SimpleNamespace(bucket='synthetic-hom'),
                                 registry=SimpleNamespace(repository_prefix='factory-'))
        self.s3, self.ecr = Mock(), Mock()
        self.s3.head_bucket.return_value = {'BucketRegion': self.c.region}
        self.s3.get_bucket_versioning.return_value = {'Status':'Enabled'}
        self.s3.get_bucket_lifecycle_configuration.side_effect = S3Error('NoSuchLifecycleConfiguration')
        self.s3.get_object_lock_configuration.side_effect = S3Error('ObjectLockConfigurationNotFoundError')
        policy = {'Statement':[{'synthetic':'reviewed bucket config'}]}
        encryption = {'synthetic':'reviewed encryption'}
        self.s3.get_bucket_policy.return_value = {'Policy':json.dumps(policy)}
        self.s3.get_bucket_encryption.return_value = {'ServerSideEncryptionConfiguration':encryption}
        arn = 'arn:aws:ecr:sa-east-1:222222222222:repository/factory-go'
        self.ecr.describe_repositories.return_value = {'repositories':[{'repositoryArn':arn, 'registryId':self.c.account,
                                                             'repositoryName':'factory-go','encryptionConfiguration':encryption}]}
        self.ecr.get_lifecycle_policy.side_effect = S3Error('LifecyclePolicyNotFoundException')
        self.f = dict(account=self.c.account, region=self.c.region, role_arn=self.c.role_arn, bucket=self.c.records.bucket,
                      repository_arns={'go':arn}, lock_key=LOCK, plans_prefix=PLANS, versioning_enabled_at='2026-11-01T00:00:00Z',
                      s3_control_hashes={k: canonical_hash(v) for k,v in dict(policy=policy, encryption=encryption,
                                          lifecycle=None, object_lock=None).items()},
                      repository_control_hashes={'go':canonical_hash({'encryption':encryption,'lifecycle':None})})

    def check(self):
        from storage import foundation_preflight
        foundation_preflight(self.c, self.f, self.s3, self.ecr, ('go',), datetime(2026,11,22,tzinfo=UTC))

    def test_expected_owner_on_every_bucket_read_and_denial_is_not_absence(self):
        self.check()
        for method, args, kwargs in self.s3.method_calls:
            self.assertEqual(kwargs, {'Bucket':self.c.records.bucket, 'ExpectedBucketOwner':self.c.account}, method)
        self.s3.get_object_lock_configuration.side_effect = S3Error('AccessDenied')
        with self.assertRaises(S3Error) as raised:
            self.check()
        self.assertEqual(raised.exception.response['Error']['Code'], 'AccessDenied')

    def test_wrong_owner_region_and_controls_hold(self):
        self.s3.head_bucket.return_value = {'BucketRegion':'us-east-1'}
        with self.assertRaisesRegex(PromotionHold, 'wrong bucket region'):
            self.check()
        self.s3.head_bucket.return_value = {'BucketRegion':self.c.region}
        self.ecr.describe_repositories.return_value['repositories'][0]['registryId'] = '111111111111'
        with self.assertRaisesRegex(PromotionHold, 'owner'):
            self.check()
        self.s3.get_bucket_policy.return_value = {'Policy':'{"Statement":[]}'}
        with self.assertRaisesRegex(PromotionHold, 'bucket controls'):
            self.check()
