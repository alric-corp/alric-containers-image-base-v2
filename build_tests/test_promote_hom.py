"""KI-27 contract and adversarial tests for the ECR, S3 and administrative boundaries."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stdout
from dataclasses import replace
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
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'pipeline/scripts'), str(ROOT / 'pipeline/hom')]
import promote_hom
from identity import IdentityHold, disposition, permission_pairs, required_conditions, sso_identity, verify_inline, verify_trust
from oci import ClosureReader, publish, sha
from runtime import approved
from storage import Journal, canonical
from distroless_factory.adapters.file_policies import FilePolicies
from distroless_factory.adapters.hom_records import OriginalRecord
from distroless_factory.adapters.release_codec import encode_approval
from distroless_factory.lifecycle.hom_promotion import PromotionHold
from distroless_factory.lifecycle.model import Environment
from tests.unit.adapters.policy_sources import INITIAL_DOCUMENTS, MemoryPolicySource, documents_for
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
        self.tags = {}
        self.aliases = set()

    def check(self, scope):
        assert set(scope) == {'registryId', 'repositoryName'}, scope
        assert scope['registryId'] == self.account and scope['repositoryName'] in self.aliases | {self.repo}, scope

    def store(self, data, media, manifest=False):
        if isinstance(data, dict):
            data = canonical(data)
        d = sha(data)
        (self.manifests if manifest else self.blobs)[d] = data
        return {'digest': d, 'mediaType': media, 'size': len(data)}

    def seed(self, revision=None):
        children = []
        conf = self.store(b'{}', CONFIG)
        for arch in ('amd64', 'arm64'):
            child = self.store({'schemaVersion': 2, 'mediaType': MANIFEST, 'config': conf,
                                'layers': [self.store((arch if arch == 'arm64' or not revision else arch + str(revision)).encode(), LAYER)]}, MANIFEST, True)
            children.append(dict(child, platform={'os': 'linux', 'architecture': arch}))
        index = self.store({'schemaVersion': 2, 'mediaType': INDEX, 'manifests': children}, INDEX, True)
        for item in [*children, index]:
            subject = {k: item[k] for k in ('digest', 'mediaType', 'size')}
            for role in (('signature', 'sbom', 'provenance') if item == index else ('sbom',)):
                layer = self.store((role + item['digest']).encode(), BUNDLE)
                ref = self.store({'schemaVersion': 2, 'mediaType': MANIFEST, 'config': conf,
                                  'artifactType': BUNDLE, 'layers': [layer], 'subject': subject}, MANIFEST, True)
                refs = self.refs.setdefault(item['digest'], [])
                if ref['digest'] not in refs:
                    refs.append(ref['digest'])
        return index['digest']

    def batch_get_image(self, imageIds, acceptedMediaTypes=None, **scope):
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

    def describe_images(self, *, imageIds, **scope):
        self.check(scope)
        identity, = imageIds
        tags = self.tags.get(scope['repositoryName'], {})
        digest = identity.get('imageDigest', tags.get(identity.get('imageTag')))
        if digest not in self.manifests:
            raise S3Error('ImageNotFoundException')
        return {'imageDetails': [dict(scope, imageDigest=digest,
                                     imageTags=[tag for tag, member in tags.items() if member == digest])]}

    def put_image(self, imageManifest, imageManifestMediaType, imageDigest, *, imageTag=None, **scope):
        self.check(scope)
        if imageTag is not None:
            tags = self.tags.setdefault(scope['repositoryName'], {})
            if imageTag in tags:
                raise S3Error('ImageTagAlreadyExistsException')
            tags[imageTag] = imageDigest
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

    def test_signature_of_an_attestation_follows_its_subject_to_the_destination(self):
        subject = self.dev.refs[self.index][0]
        payload = json.loads(self.dev.manifests[subject])
        payload['subject'] = {'digest': subject, 'mediaType': MANIFEST, 'size': len(self.dev.manifests[subject])}
        extra = self.dev.store(payload, MANIFEST, True)['digest']
        self.dev.refs[subject] = [extra]
        graph = collect(self.dev, self.root / 'dev', self.index)
        self.assertLess(graph.manifests().index(subject), graph.manifests().index(extra))
        publish(self.hom, self.hom.account, self.hom.repo, self.root / 'dev', graph)
        self.assertEqual(collect(self.hom, self.root / 'hom', self.index), graph)
        self.hom.refs[subject] = []
        self.assertNotEqual(collect(self.hom, self.root / 'changed', self.index), graph)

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
    def test_retirement_tagging_is_exactly_the_three_historical_prefixes(self):
        repo = 'arn:aws:ecr:sa-east-1:222222222222:repository/image-base-go'
        bucket = 'synthetic-records'
        resources = {f'arn:aws:s3:::{bucket}/v2/HOM/{space}/*' for space in ('receipts', 'approvals', 'evidence')}
        actions = {'s3:GetObjectTagging', 's3:GetObjectVersionTagging',
                   's3:PutObjectTagging', 's3:PutObjectVersionTagging'}
        pairs = permission_pairs('222222222222', 'sa-east-1', {'go': repo}, bucket)
        self.assertEqual({(action, resource) for action, resource in pairs if 'Tag' in action},
                         {(action, resource) for action in actions for resource in resources})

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
        needed = permission_pairs('222222222222', 'sa-east-1', {'go': arn}, 'synthetic-records')
        self.assertNotIn(('ecr:GetAuthorizationToken', '*'), needed)
        with self.assertRaisesRegex(IdentityHold, 'INLINE_SCOPE'):
            verify_inline({'Version': '2012-10-17', 'Statement': []}, needed)
        with self.assertRaisesRegex(IdentityHold, 'HOM_RESOURCES'):
            permission_pairs('111111111111', 'sa-east-1', {'go': arn}, 'synthetic-records')

    def test_inline_requires_conditional_records_and_exact_mutable_state(self):
        repo = 'arn:aws:ecr:sa-east-1:222222222222:repository/synthetic-go'
        pairs = permission_pairs('222222222222', 'sa-east-1', {'go': repo}, 'synthetic-records')
        rows = []
        for action, resource in sorted(pairs):
            for condition in required_conditions(action, resource):
                rule = dict(Sid=f'S{len(rows)}', Effect='Allow', Action=action, Resource=resource)
                if condition:
                    rule['Condition'] = condition
                rows.append(rule)
        policy = {'Version': '2012-10-17', 'Statement': rows}
        verify_inline(policy, pairs)
        puts = [r for r in rows if r['Action'] == 's3:PutObject']
        self.assertEqual([r['Resource'].split('/')[-1] for r in puts if 'Condition' not in r], ['go.json'])
        del next(r for r in puts if '/approvals/' in r['Resource'])['Condition']
        with self.assertRaisesRegex(IdentityHold, 'INLINE_SCOPE'):
            verify_inline(policy, pairs)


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
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name, document in INITIAL_DOCUMENTS.items():
                policy_file = root / 'policies' / name
                policy_file.parent.mkdir(parents=True, exist_ok=True)
                policy_file.write_bytes(document)
            with (redirect_stdout(output), patch.object(promote_hom, 'ROOT', root),
                  patch.object(promote_hom, 'Endpoint') as session):
                code = promote_hom.main(['plan', '--release', 'r1-a1', '--operation', 'op-promote-r2-a1',
                    '--dev-operation', 'op-promote-r3-a1', '--config', 'missing', '--foundation', 'missing',
                    '--dev-approval-run', 'r4-a1', '--hom-approval-run', 'r5-a1', '--window', 'test-window'])
                session.assert_not_called()
        self.assertEqual(code, 2)
        self.assertEqual(json.loads(output.getvalue()), {'result': 'HOLD', 'reason': 'HOM promotion policy is disabled'})

def dev_section(release, operation):
    return {'environment': 'DEV', 'release': str(release.ref.release_id), 'source_sha': release.source_sha,
            'operation': str(operation), 'approval_binds_release': True,
            'reading': {'run': '303', 'attempt': '1', 'conclusion': 'success',
                        'exit_code': 0, 'complete': True, 'coherent': True},
            'units': [{'unit': str(unit), 'outcome': 'PROMOTED', 'effects': 'CONFIRMED',
                       'members': {m: {'candidate': release.image(m).digest, 'stable': release.image(m).digest,
                                       'hold': None} for m in unit.unit.members}} for unit in release.units]}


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
            from distroless_factory.adapters.s3_receipts import S3TerminalReceipts
            view = RecordsView(ports.states, S3TerminalReceipts(transport) if env is HOM else ports.receipts,
                               ports.registry)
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
            document = evidence_document(r)
            if env is HOM:
                document.update(schema_version=2, dev_promotion=dev_section(r, dev_op))
            evidence = canonical(document)
            report = dict(record='approval-policy-report', schema_version=document['schema_version'], command='approve-by-policy',
                          environment=env.value, op_id='op-promote-' + attempt, exit_code=0, decision='APPROVED',
                          refusals=[], error=None, policy={'id':policy_id}, provenance={'executor':{'revision':revisions}},
                          release=dict(release_id=str(r.ref.release_id), source_sha=r.source_sha, units=[str(u) for u in r.units],
                                       release_sha256=self.original.sha256, digests={i.artifact:i.digest for i in r.images}),
                          write={'outcome':'CREATED','read_back':{'approver':approver, 'approved_at':_instant(a.approved_at)}},
                          evidence={'sha256':hashlib.sha256(evidence).hexdigest()},
                          verifier=[dict(artifact=i.artifact,digest=i.digest,gate=g,status='PASSED')
                                    for i in r.images for g in ('TRUST','SCAN')])
            if env is HOM:
                report['origin'] = {'environment': 'DEV', 'approval': self.proofs[DEV].report['write']['read_back']}
                report['policy']['dev_policies'] = [approval_policy.policy_for(DEV).policy_id]
                report['evidence']['dev_promotion'] = document['dev_promotion']
            self.proofs[env] = ApprovalRun(attempt, revisions, 'sha256:' + 'c'*64, report, evidence,
                                           _instant(a.approved_at))
            cfg = SimpleNamespace(environment=env, account=reg.account, region='sa-east-1' if env is HOM else 'us-east-1',
                                  records=SimpleNamespace(bucket='test'), registry=SimpleNamespace(repository_prefix=reg.repo))
            def collect_release(release, root, store=reg):
                return {i.artifact: collect(store, root / i.artifact / i.digest, i.digest) for i in release.images}
            self.endpoints.append(SimpleNamespace(view=view, records=records, transport=transport, config=cfg, ecr=reg,
                                  s3=ConditionalBucket(), gates=Mock(), collect=collect_release, check_repositories=Mock(),
                                  recovery_writes=runtime.RecoveryWrites(Mock(), lambda: True) if env is HOM else None))
        def transfer(client, account, repo, layout, graph):
            self.assertTrue(repo.startswith(client.repo))
            publish(client, account, client.repo, layout, graph)
        patched(patch.object(runtime, 'publish', side_effect=transfer))
        patched(patch.object(runtime, 'foundation_preflight'))
        policies = FilePolicies(MemoryPolicySource(documents_for(self.world)))
        self.opts = dict(dev=self.endpoints[0], writer=self.endpoints[1], reader=self.endpoints[1], ref=r.ref, op=OP,
                         dev_ops=(dev_op,), proofs=self.proofs, policies=policies, clock=ports.clock,
                         foundation={'test':'ratified'})

    def test_plan_execute_verify_and_replay(self):
        sha = self.runtime.run('plan', expected_sha=None, **self.opts)['plan_sha256']
        with self.assertRaisesRegex(PromotionHold, 'plan no longer matches'):
            self.runtime.run('execute', expected_sha='0'*64, **self.opts)
        self.assertEqual(self.destination.manifests, {})
        first = self.runtime.run('execute', expected_sha=sha, **self.opts)
        self.assertEqual(first['result'], 'RECORDED')
        reader = self.opts['reader']
        journal = Journal(reader.s3, reader.transport, bucket=reader.config.records.bucket,
                          account=reader.config.account)
        stored_plan = json.loads(journal.plan(self.opts['op']))
        self.assertEqual(stored_plan['policies'], [list(entry) for entry in self.opts['policies'].provenance])
        again = self.runtime.run('execute', expected_sha=sha, **self.opts)
        self.assertEqual(first, again)
        verified = self.runtime.run('verify', expected_sha=sha, **self.opts)
        self.assertEqual(verified['result'], 'PROMOTED')
        self.assertEqual(verified['receipts'], first['receipts'])
        self.assertEqual(self.endpoints[1].records.original(self.release.ref).body, self.original.body)
        self.destination.refs[self.index].pop()
        with self.assertRaisesRegex(PromotionHold, 'inventory differs'):
            self.runtime.run('verify', expected_sha=sha, **self.opts)


    def promote_series(self, total=4, *, units=None, first=410):
        from dataclasses import replace
        from distroless_factory.adapters.release_codec import decode_release
        from distroless_factory.lifecycle.identity import OperationId
        from tests.unit.lifecycle.usecase_fakes import GO, release

        runtime = self.runtime
        options = dict(self.opts)
        results = []
        for run in range(first, first + total):
            index = self.origin.seed(run)
            candidate = release(run=run, units=(GO,) if units is None else units)
            candidate = replace(candidate, images=tuple(replace(image, digest=index) for image in candidate.images))
            self.world.publish(candidate, environments=(DEV, HOM))
            source, target = self.endpoints
            signatures = ({'signature': 'sign'} if len(candidate.units) == 1 else
                          {'signatures': {str(unit): 'sign' for unit in candidate.units}})
            source.records.create_release(candidate, {'source_run': str(run), 'source_attempt': '1',
                                                      'build_evidence': 'build', 'scan_evidence': 'scan', **signatures})
            approver = 'test-policy'
            approval = self.world.approvals[candidate.ref, HOM]
            target.records.create_approval(approval, approver)
            original = source.records.original(candidate.ref)
            self.assertEqual(decode_release(original.body).release, candidate)
            operation = OperationId.parse(f'op-promote-r{run + 100}-a1')
            options.update(ref=candidate.ref, op=operation)
            with patch.object(runtime, 'authority', return_value=(candidate, approval, original, {})):
                plan = runtime.run('plan', expected_sha=None, **options)['plan_sha256']
                runtime.run('execute', expected_sha=plan, **options)
            results.append((candidate, operation))
        return results

    def test_four_real_runtime_promotions_and_rollback_protect_shared_oci(self):
        from distroless_factory.lifecycle.identity import OperationId
        from distroless_factory.lifecycle.model import Operation
        from retention import RetentionLedger

        a, b, c, d = self.promote_series()
        writer = self.endpoints[1]
        store = RetentionLedger(writer.transport)
        snap = store.load()
        repository = next(iter(snap.windows))
        self.assertEqual(snap.windows[repository], [str(r[1]) for r in (d, c, b)])
        signal = snap.retired[self.runtime.release_identity(a[0].ref)]
        retired = set(signal['manifests'][repository])
        self.assertIn(a[0].image(repository).digest, retired)
        self.assertTrue(retired)
        retained = set().union(*(set(snap.reserved[str(r[1])].manifests[repository]) for r in (b, c, d)))
        self.assertFalse(retired & retained)
        self.assertTrue((set(snap.reserved[str(a[1])].manifests[repository]) & retained) - retired)
        with tempfile.TemporaryDirectory() as folder:
            with self.assertRaisesRegex(PromotionHold, 'outside'):
                self.runtime.recovery_admission(snap, writer, a[0], a[1], Path(folder) / 'a', verify_marks=False)
            operation = Operation(OperationId.parse('op-recover-r700-a1'), HOM, b[0].ref, b[0].units, 'offline test')
            kwargs = dict(writer=writer, reader=writer, operation=operation, release=b[0], original_op=b[1],
                          clock=self.opts['clock'], foundation=self.opts['foundation'], root=Path(folder) / 'b',
                          execution='r700-a1')
            with self.assertRaisesRegex(PromotionHold, 'not authorized'):
                self.runtime.recover(**kwargs, authorize=lambda *_: False)
            before = writer.s3.val
            for invalid in (None, '', 'r0-a1'):
                with self.subTest(invalid=invalid), self.assertRaisesRegex(PromotionHold, 'lock owner'):
                    self.runtime.recover(**(kwargs | {'execution': invalid}), authorize=lambda *_: True)
                self.assertEqual(writer.s3.val, before)
                self.assertEqual(store.load().sequence, snap.sequence)
            self.runtime.recover(**kwargs, authorize=lambda *_: True)
        after = store.load()
        self.assertEqual(after.windows[repository], [str(r[1]) for r in (b, d, c)])
        self.assertEqual(after.retired, snap.retired)
        for image in b[0].images:
            self.assertEqual(writer.view.registry.read_stable(HOM, image.artifact).digest, image.digest)
            self.assertEqual(writer.view.states.read(HOM, image.artifact).hold.cause.value, 'POST_RECOVERY')


    def test_recovery_and_replay_retire_only_whole_releases_in_the_granted_unit(self):
        from distroless_factory.lifecycle.identity import OperationId
        from distroless_factory.lifecycle.model import Operation
        from retention import EXPIRE_ECR, KEEP_TAG, RetentionLedger
        from tests.unit.lifecycle.usecase_fakes import GO, PY

        target = self.endpoints[1]
        prefix = target.config.registry.repository_prefix
        self.destination.aliases = {prefix + name for unit in (GO, PY) for name in unit.unit.members}
        self.opts['foundation']['retention_profile'] = 'D59-v1'
        # Supply the states the selector must resume: completed releases with outstanding
        # retirement decisions, plus immutable retirement decisions awaiting ECR marking.
        with patch.object(self.runtime, 'select_historical'):
            both = self.promote_series(2, units=(GO, PY))
            py = self.promote_series(5, first=412, units=(PY,))
            go = self.promote_series(5, first=417, units=(GO,))
        store = RetentionLedger(target.transport)
        snapshot = store.load()
        for series in (both, py, go):
            store.append(store, snapshot, 'retire', snapshot.signal(str(series[0][1])))
        pending = {str(series[1][1]) for series in (both, py, go)}
        self.assertEqual(set(snapshot.candidates()), pending)

        def marks():
            return {(repo, digest) for repo, tags in self.destination.tags.items()
                    for tag, digest in tags.items() if tag.startswith(EXPIRE_ECR)}

        def selected(signals):
            return {(prefix + name, digest) for signal in signals for name, members in signal['manifests'].items()
                    for digest in members}

        allowed = [snapshot.retired[self.runtime.release_identity(go[0][0].ref)], snapshot.signal(str(go[1][1]))]
        self.assertTrue(all(selected([signal]) for signal in allowed))
        self.assertFalse(marks())
        release, original = go[-2]
        operation = Operation(OperationId.parse('op-recover-r875-a1'), HOM, release.ref, release.units, 'GO only')
        with tempfile.TemporaryDirectory() as folder:
            def recover(stage):
                return self.runtime.recover(writer=target, reader=target, operation=operation, release=release,
                                            original_op=original, clock=self.opts['clock'],
                                            foundation=self.opts['foundation'], root=Path(folder) / stage,
                                            authorize=lambda *_: True, execution='r875-a1')

            for stage in ('first', 'replay'):
                with self.subTest(stage=stage):
                    recover(stage)
                    self.assertEqual(set(store.load().candidates()), pending - {str(go[1][1])})
                    self.assertEqual(marks(), selected(allowed))

            # Protection observations remain global, including the out-of-window unit.
            foreign = py[-1][0].images[0]
            with patch.dict(self.world.stable, {(HOM, foreign.artifact): None}):
                with self.assertRaisesRegex(PromotionHold, 'reconcile current state'):
                    recover('foreign-stable')
            tags = self.destination.tags[prefix + foreign.artifact]
            with patch.dict(tags):
                del tags[KEEP_TAG + '-' + foreign.digest[7:]]
                with self.assertRaisesRegex(PromotionHold, 'missing or contradictory mark'):
                    recover('foreign-keep')
            self.assertEqual(marks(), selected(allowed))

        self.promote_series(1, first=422, units=(PY,))
        after = store.load()
        self.assertFalse(after.candidates())
        self.assertEqual(marks(), selected(after.retired.values()))

    def interrupted_recovery(self, directory, point):
        from distroless_factory.lifecycle.identity import OperationId
        from distroless_factory.lifecycle.model import Operation
        from retention import RetentionLedger
        target, current = self.promote_series(2)
        release, original_op = target
        endpoint = self.endpoints[1]
        operation = Operation(OperationId.parse('op-recover-r700-a1'), HOM, release.ref, release.units, 'offline')
        args = dict(writer=endpoint, reader=endpoint, operation=operation, release=release, original_op=original_op,
                    clock=self.opts['clock'], foundation=self.opts['foundation'], authorize=lambda *_: True,
                    root=directory / 'first', execution='r700-a1')
        registry = endpoint.view.registry
        write_stable = registry.write_stable
        def lose_runner(*params):
            if point == 'after':
                write_stable(*params)
            raise TimeoutError('runner lost')
        if point == 'intent':
            failure = patch.object(self.runtime, 'execute_hom_recovery', side_effect=TimeoutError('runner lost'))
        else:
            failure = patch.object(registry, 'write_stable', side_effect=lose_runner)
        with failure, self.assertRaisesRegex(TimeoutError, 'runner lost'):
            self.runtime.recover(**args)
        snapshot = RetentionLedger(endpoint.transport).load()
        self.assertEqual(snapshot.pending(), {str(operation.op_id)})
        args.update(root=directory / 'retry', execution='r700-a2')
        return args, snapshot, current

    def check_recovery_retry(self, point):
        from retention import RetentionLedger
        with tempfile.TemporaryDirectory() as folder:
            args, before, current = self.interrupted_recovery(Path(folder), point)
            endpoint = args['reader']
            with self.assertRaisesRegex(PromotionHold, 'lock is held'):
                self.runtime.recover(**args, terminated=lambda *_: False)
            proof = Mock(return_value=True)
            receipts = self.runtime.recover(**args, terminated=proof)
            proof.assert_called_once_with('r700-a1')
            after = RetentionLedger(endpoint.transport).load()
            self.assertEqual(after.sequence, before.sequence + 1)
            self.assertFalse(after.pending())
            for artifact, window in after.windows.items():
                self.assertEqual(window, [str(args['original_op']), str(current[1])])
                self.assertEqual(endpoint.view.registry.read_stable(HOM, artifact).digest,
                                 args['release'].image(artifact).digest)
                self.assertEqual(endpoint.view.states.read(HOM, artifact).hold.operation, args['operation'].op_id)
            self.assertEqual({r.op_id for r in receipts}, {args['operation'].op_id})
            args.update(root=Path(folder) / 'read-back', execution='r700-a3')
            self.assertEqual(self.runtime.recover(**args), receipts)
            self.assertEqual(RetentionLedger(endpoint.transport).load().sequence, after.sequence)

    def test_recovery_resumes_same_intent_before_stable_write(self):
        self.check_recovery_retry('before')

    def test_recovery_resumes_same_intent_after_stable_write(self):
        self.check_recovery_retry('after')

    def test_completed_recovery_replay_rejects_a_lowered_watermark(self):
        from distroless_factory.lifecycle.model import Watermark
        from retention import RetentionLedger
        with tempfile.TemporaryDirectory() as folder:
            args, _, _ = self.interrupted_recovery(Path(folder), 'after')
            endpoint = args['reader']
            self.runtime.recover(**args, terminated=lambda previous: previous == 'r700-a1')
            store = RetentionLedger(endpoint.transport)
            before = store.load().sequence
            artifact = args['release'].images[0].artifact
            genuine = endpoint.view.states.read(HOM, artifact)
            forged = replace(genuine, watermark=Watermark(args['release'].ref))
            self.assertNotEqual(genuine, forged)
            endpoint.view.states.write(forged)
            args.update(root=Path(folder) / 'forged-replay', execution='r700-a3')
            with self.assertRaisesRegex(PromotionHold, 'sealed baseline and receipt'):
                self.runtime.recover(**args)
            self.assertEqual(endpoint.view.states.read(HOM, artifact), forged)
            self.assertEqual(store.load().sequence, before)

    def test_pending_recovery_with_final_states_rejects_a_forged_watermark(self):
        from distroless_factory.lifecycle.model import Watermark
        from retention import RetentionLedger
        with tempfile.TemporaryDirectory() as folder:
            args, _, _ = self.interrupted_recovery(Path(folder), 'after')
            endpoint = args['reader']
            append = RetentionLedger.append
            def lose_before_completion(store, reader, snapshot, kind, body):
                if kind == 'recovered':
                    raise TimeoutError('terminal event not sent')
                return append(store, reader, snapshot, kind, body)
            with patch.object(RetentionLedger, 'append', lose_before_completion):
                with self.assertRaisesRegex(TimeoutError, 'terminal event not sent'):
                    self.runtime.recover(**args, terminated=lambda previous: previous == 'r700-a1')
            artifact = args['release'].images[0].artifact
            state = endpoint.view.states.read(HOM, artifact)
            forged = replace(state, watermark=Watermark(args['release'].ref))
            endpoint.view.states.write(forged)
            args.update(root=Path(folder) / 'forged-resume', execution='r700-a3')
            with self.assertRaisesRegex(RuntimeError, 'must reconcile') as failure:
                self.runtime.recover(**args, terminated=lambda previous: previous == 'r700-a2')
            self.assertIn('watermark differs', str(failure.exception.__cause__))
            self.assertEqual(endpoint.view.states.read(HOM, artifact), forged)
            self.assertEqual(RetentionLedger(endpoint.transport).load().pending(), {str(args['operation'].op_id)})

    def test_expired_window_refuses_intent_and_guards_each_stable_write(self):
        from distroless_factory.lifecycle.identity import OperationId
        from distroless_factory.lifecycle.model import Operation
        from retention import RetentionLedger
        (target, original_op), _ = self.promote_series(2)
        endpoint = self.endpoints[1]
        op = Operation(OperationId.parse('op-recover-r700-a1'), HOM, target.ref, target.units, 'offline')
        store = RetentionLedger(endpoint.transport)
        before = store.load().sequence
        open_window = True
        def close_window(*_):
            nonlocal open_window
            open_window = False
        args = dict(writer=endpoint, reader=endpoint, operation=op, release=target, original_op=original_op,
                    clock=self.opts['clock'], foundation=self.opts['foundation'], execution='r700-a1',
                    authorize=lambda *_: open_window)
        with tempfile.TemporaryDirectory() as folder:
            with patch.object(endpoint, 'gates', side_effect=close_window):
                with self.assertRaisesRegex(PromotionHold, 'authorization changed'):
                    self.runtime.recover(**args, root=Path(folder) / 'expired-in-gates')
            self.assertEqual(store.load().sequence, before)
            open_window = True
            write_stable = endpoint.view.registry.write_stable
            def write_first(*params):
                write_stable(*params)
                close_window()
            with patch.object(endpoint.view.registry, 'write_stable', side_effect=write_first) as write:
                with self.assertRaisesRegex(RuntimeError, 'reconcile the destination'):
                    self.runtime.recover(**args, root=Path(folder) / 'expired-between-members')
            self.assertEqual(write.call_count, 1)
            self.assertEqual(store.load().pending(), {str(op.op_id)})
            self.assertIsNone(endpoint.view.receipts.read(HOM, target.units[0], op.op_id))
            open_window = True
            args['execution'] = 'r700-a2'
            receipts = self.runtime.recover(**args, root=Path(folder) / 'new-window',
                                            terminated=lambda previous: previous == 'r700-a1')
            self.assertEqual(tuple(receipt.op_id for receipt in receipts), (op.op_id,))
            self.assertFalse(store.load().pending())

    def test_failed_recovery_reconciles_unchanged_destination_preserving_original_target(self):
        from distroless_factory.lifecycle import rules
        from distroless_factory.lifecycle.identity import OperationId
        from distroless_factory.lifecycle.model import OperationPhase
        from retention import RetentionLedger
        with tempfile.TemporaryDirectory() as folder:
            args, _, _ = self.interrupted_recovery(Path(folder), 'intent')
            endpoint, op, release = args['reader'], args['operation'], args['release']
            receipt = rules.receipt_for_failure(op, release, release.units[0], OperationPhase.GATES,
                                                'recovery failed', args['clock'].now())
            endpoint.view.receipts.create(receipt)
            with self.assertRaisesRegex(PromotionHold, 'resolved at the original'):
                self.runtime.recover(**args, terminated=lambda prev: prev == 'r700-a1')
            snapshot = RetentionLedger(endpoint.transport).load()
            self.assertIn(str(op.op_id), snapshot.aborted_ops)
            self.assertFalse(snapshot.pending())
            self.assertEqual(snapshot.target(str(args['original_op'])).op, str(args['original_op']))
            with self.assertRaisesRegex(PromotionHold, 'already terminal'):
                self.runtime.recover(**args)
            args.update(operation=replace(op, op_id=OperationId.parse('op-recover-r704-a1')), execution='r704-a1')
            self.assertEqual(self.runtime.recover(**args)[0].op_id, args['operation'].op_id)

    def test_failed_recovery_with_a_changed_destination_stays_pending_and_never_aborts(self):
        from distroless_factory.lifecycle import rules
        from distroless_factory.lifecycle.model import OperationPhase
        from retention import RetentionLedger
        with tempfile.TemporaryDirectory() as folder:
            args, _, _ = self.interrupted_recovery(Path(folder), 'after')
            endpoint, op, release = args['reader'], args['operation'], args['release']
            endpoint.view.receipts.create(rules.receipt_for_failure(
                op, release, release.units[0], OperationPhase.GATES, 'recovery failed', args['clock'].now()))
            with self.assertRaisesRegex(PromotionHold, 'requires reconciliation'):
                self.runtime.recover(**args, terminated=lambda prev: prev == 'r700-a1')
            after = RetentionLedger(endpoint.transport).load()
            self.assertEqual(after.pending(), {str(op.op_id)})
            self.assertNotIn(str(op.op_id), after.aborted_ops)
            self.assertEqual(str(op.op_id) in after.failed_recoveries, True)

    def test_recovery_retry_with_another_reason_does_not_reuse_the_bound_intent(self):
        from retention import RetentionLedger
        with tempfile.TemporaryDirectory() as folder:
            args, before, _ = self.interrupted_recovery(Path(folder), 'intent')
            args['operation'] = replace(args['operation'], reason='another reason')
            with self.assertRaisesRegex(PromotionHold, 'differs from the bound recovery intent'):
                self.runtime.recover(**args, terminated=lambda prev: prev == 'r700-a1')
            after = RetentionLedger(args['reader'].transport).load()
            self.assertEqual(after.pending(), before.pending())
            self.assertEqual(after.sequence, before.sequence)

    def test_retirement_refuses_a_changed_historical_bundle(self):
        from retention import RetentionLedger
        # Tamper with the projected record binding between completion and retirement.
        from distroless_factory.lifecycle.hom_retention import Retention
        real = Retention.signal
        def tampered(snapshot, op):
            signal = real(snapshot, op)
            key = next(iter(signal['records']))
            return dict(signal, records=signal['records'] | {key: [signal['records'][key][0], '0' * 64]})
        with patch.object(Retention, 'signal', tampered), self.assertRaisesRegex(PromotionHold, 'bundle differs'):
            self.promote_series()
        self.assertFalse(RetentionLedger(self.endpoints[1].transport).load().retired)

    def test_active_lifecycle_selectors_only_arm_after_fourth_promotion(self):
        from retention import EXPIRE_ECR, KEEP_TAG, RetentionLedger

        endpoint = self.endpoints[1]
        store = RetentionLedger(endpoint.transport)
        repo_prefix = endpoint.config.registry.repository_prefix
        self.destination.aliases = {repo_prefix + img.artifact for img in self.release.images}
        self.opts['foundation']['retention_profile'] = 'D59-v1'
        a, b, c, d = self.promote_series()
        snapshot = store.load()
        signal, = snapshot.retired.values()
        for artifact, window in snapshot.windows.items():
            repo = repo_prefix + artifact
            expired = {digest for tag, digest in self.destination.tags[repo].items() if tag.startswith(EXPIRE_ECR)}
            self.assertEqual(expired, set(signal['manifests'][artifact]))
            protected = {digest for op in window for digest in snapshot.reserved[op].manifests[artifact]}
            for member in protected:
                self.assertNotIn(member, expired)
                self.assertEqual(self.destination.tags[repo][KEEP_TAG + '-' + member[7:]], member)
        self.assertEqual(store.objects(signal['records']), signal['records'])

    def test_r3_only_matures_records_in_authorized_recovery_or_its_replay(self):
        from dataclasses import replace
        from datetime import timedelta
        from build_tests.test_hom_retirement_maturity import VersionClient, VersionedBucket
        from distroless_factory.adapters.s3_receipts import S3TerminalReceipts
        from distroless_factory.lifecycle.identity import OperationId
        from distroless_factory.lifecycle.model import Operation
        from retention import MATURE_TAG, R3_PROFILE, RetentionLedger

        target = self.endpoints[1]
        target.transport.bucket = bucket = VersionedBucket()
        client = VersionClient(bucket, {'Bucket': target.config.records.bucket,
                                        'ExpectedBucketOwner': target.config.account})
        for method in ('head_object', 'get_object_tagging', 'put_object_tagging'):
            setattr(target.s3, method, getattr(client, method))
        repo_prefix = target.config.registry.repository_prefix
        self.destination.aliases = {repo_prefix + img.artifact for img in self.release.images}
        self.opts['foundation']['retention_profile'] = R3_PROFILE
        ledger = RetentionLedger.for_endpoint(target)
        target.view = replace(target.view, receipts=S3TerminalReceipts(target.transport,
                              hom_history=lambda prefix: ledger.load().history_bindings(prefix)))
        a, b, c, d = self.promote_series()
        self.assertFalse(bucket.tags)
        self.assertFalse(ledger.load().matured)
        release, original = b
        operation = Operation(OperationId.parse('op-recover-r705-a1'), HOM, release.ref, release.units, 'model')
        with tempfile.TemporaryDirectory() as folder:
            params = dict(writer=target, reader=target, operation=operation, release=release, original_op=original,
                          clock=self.opts['clock'], foundation=self.opts['foundation'], root=Path(folder) / 'first',
                          execution='r705-a1')
            bucket.now += timedelta(days=89)
            receipts = self.runtime.recover(**params, authorize=lambda *_: True)
            self.assertFalse(bucket.tags)
            bucket.now += timedelta(days=2)
            params.update(root=Path(folder) / 'replay', execution='r705-a2')
            with self.assertRaisesRegex(PromotionHold, 'not authorized'):
                self.runtime.recover(**params, authorize=lambda *_: False)
            self.assertFalse(bucket.tags)
            self.assertEqual(self.runtime.recover(**params, authorize=lambda *_: True), receipts)
            mature = ledger.load()
            self.assertEqual(set(mature.matured), {self.runtime.release_identity(a[0].ref)})
            keys = mature.completed[str(a[1])]
            self.assertEqual({(key, version): [MATURE_TAG] for key, (version, _) in keys.items()}, bucket.tags)
            for key in keys:
                bucket.delete_object(key)
                del bucket.versions[key]
            self.assertEqual(self.runtime.recover(**(params | {'root': Path(folder) / 'expired'}),
                                                  authorize=lambda *_: True), receipts)
            self.assertEqual(mature.sequence, ledger.load().sequence)
            current = mature.windows[next(iter(mature.windows))]
            self.assertEqual(current, [str(item[1]) for item in (b, d, c)])
            for item in (b, c, d):
                self.assertEqual(ledger.objects(mature.completed[str(item[1])]), mature.completed[str(item[1])])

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

    def test_production_issuer_composes_part_b_twice_on_its_own_records(self):
        from contextlib import nullcontext
        from dataclasses import replace
        import os
        from distroless_factory import cli, composition
        from distroless_factory.adapters.hom_records import PromotionRecords
        from distroless_factory.lifecycle.identity import OperationId
        from tests.reference_s3.model import FakeBucket
        from tests.unit.adapters.model_transport import ModelTransport
        from tests.unit.composition_fakes import DEV_CONFIGURATION, stand_in
        import hom_approval
        dev, hom = self.endpoints
        hom.records = PromotionRecords(ModelTransport(FakeBucket()), HOM)
        hom.artifacts = tuple(i.artifact for i in self.release.images)
        for endpoint in self.endpoints:
            endpoint.config.role_arn = 'arn:aws:iam::' + endpoint.config.account + ':role/sample-role'
            endpoint.config.records = SimpleNamespace(bucket='synthetic-records-bucket')
        dev.layouts = lambda release, directory: nullcontext()
        ports = self.world.ports
        composers = {side.config.environment: stand_in(replace(ports, releases=side.records),
                     configuration=replace(DEV_CONFIGURATION, environment=side.config.environment))
                     for side in (dev, hom)}
        def composed(invocation, *, endpoints):
            self.assertEqual(endpoints, (dev, hom))
            return composers[invocation.environment](invocation)
        op = OperationId.parse('op-promote-r301-a1')
        root = Path(composition.VERIFIER_LAYOUT_DIRECTORY)
        args = SimpleNamespace(config=root / 'factory.toml', output_dir=root / 'reports',
                               release=str(self.release.ref.release_id), dev_operation=[str(self.opts['dev_ops'][0])])
        env = {'GITHUB_RUN_ATTEMPT': '1', 'GITHUB_SHA': self.proofs[HOM].revision}
        def issue():
            return hom_approval.issue(dev, hom, args, op, self.release, self.original, self.proofs[DEV],
                                      self.proofs[HOM].evidence, {})
        with (patch.dict(os.environ, env), patch.object(cli, 'REVISION', env['GITHUB_SHA']),
              patch.object(hom_approval, 'current_start', return_value=self.proofs[HOM].started_at),
              patch.object(hom_approval, 'foundation_preflight'),
              patch.object(hom_approval, 'approval_composition', composed)):
            with patch.object(hom_approval.RetentionLedger, 'load', return_value=SimpleNamespace(
                    retired={self.runtime.release_identity(self.release.ref)}, matured={})):
                with self.assertRaisesRegex(PromotionHold, 'retired release'):
                    issue()
            self.assertIsNone(hom.records.original(self.release.ref, approval=True))
            self.assertEqual(issue()['result'], 'APPROVED')
            self.assertEqual(len(composers[DEV].invocations), 2)
            self.assertEqual(len(composers[HOM].invocations), 2)
            self.assertEqual((args.output_dir / 'evidence.json').read_bytes(), self.proofs[HOM].evidence)
            self.assertNotIn('arn:aws', (args.output_dir / 'p2-approve.json').read_text())
            self.assertEqual(json.loads((args.output_dir / 'p2-approve.json').read_bytes())['schema_version'], 2)
            args.output_dir = root / 'retry'
            self.assertEqual(issue()['result'], 'ALREADY_APPROVED')
            self.assertEqual(list(args.output_dir.iterdir()), [])
            self.assertIsNone(hom.records.original(self.release.ref))

    def test_schema_one_hom_and_split_dev_operations_refuse(self):
        self.proofs[HOM].report['schema_version'] = 1
        with self.assertRaisesRegex(PromotionHold, 'policy decision'):
            self.runtime.run('plan', expected_sha=None, **self.opts)
        self.opts['dev_ops'] *= 2
        with self.assertRaisesRegex(PromotionHold, 'single DEV operation'):
            self.runtime.run('plan', expected_sha=None, **self.opts)
        self.assertFalse(self.destination.manifests)

    def test_hom_issuer_must_observe_same_dev_record(self):
        self.proofs[HOM].report['origin']['approval'] = {'approver': 'foreign'}
        with self.assertRaisesRegex(PromotionHold, 'another DEV promotion'):
            self.runtime.run('plan', expected_sha=None, **self.opts)
        self.assertFalse(self.destination.manifests)

class EvidenceCollectorTests(unittest.TestCase):
    def setUp(self):
        from distroless_factory.lifecycle.identity import ReleaseId
        from tests.unit.lifecycle.usecase_fakes import release
        from tests.unit.test_cli_approval_policy import evidence_document
        self.release = release()
        self.attempt = ReleaseId.parse('r303-a1').build
        self.operation = promote_hom.OperationId.parse('op-promote-r101-a1')
        self.dev = SimpleNamespace(evidence=canonical(evidence_document(self.release)), digest='sha256:' + '7'*64)
        self.owner = self.release.ref.producer
        self.reading = {
            'record': 'independent-promotion-observation-dev', 'schema_version': 1, 'environment': 'DEV',
            'release_id': str(self.release.ref.release_id), 'source_sha': self.release.source_sha,
            'operation': str(self.operation), 'collector': {'run': str(self.attempt), 'sha': 'b'*40},
            'checks': [{'check':'approval_binds_release', 'matches':True}], 'exit_code':0,
            'collection': {'complete':True, 'coherent':True},
            'promotion': {'units':[{'unit':str(u),'outcome':'PROMOTED','effects':'CONFIRMED',
                'members':[{'member':m,'candidate_digest':self.release.image(m).digest,
                            'stable_digest':self.release.image(m).digest,'hold':None} for m in u.unit.members]}
                                   for u in self.release.units]}}
        self.workflow = '.github/workflows/independent-read-dev.yml'
        self.wrong_digest = False

    def get(self, path):
        if path.endswith('/attempts/1'):
            repo = {'id':self.owner.repository_id,'owner':{'id':self.owner.owner_id}}
            return canonical({'id':303, 'run_attempt':1, 'path':self.workflow, 'event':'workflow_dispatch',
                 'head_branch':'develop','head_sha':'b'*40,'status':'completed','conclusion':'success',
                 'repository':repo,'head_repository':repo})
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, 'w') as archive:
            archive.writestr(zipfile.ZipInfo('independent-read.json'), canonical(self.reading))
        raw = buf.getvalue()
        if path.endswith('/9/zip'):
            return raw
        digest = 'sha256:' + ('0'*64 if self.wrong_digest else hashlib.sha256(raw).hexdigest())
        return canonical({'total_count':1, 'artifacts':[{'id':9,'name':'factory-v2-dev-independent-read-reports-r303-a1',
            'expired':False,'size_in_bytes':len(raw),'digest':digest,
            'workflow_run':{'id':303,'head_sha':'b'*40,'head_repository_id':self.owner.repository_id,
                            'repository_id':self.owner.repository_id}}]})

    def collect(self):
        from approval_runs import collect_evidence
        return json.loads(collect_evidence(self.owner, self.dev, self.attempt, self.release, self.operation, self.get))

    def test_collector_preserves_negative_facts_and_hashes_each_file(self):
        self.assertEqual(self.collect()['dev_promotion'], dev_section(self.release,self.operation))
        self.reading['checks'][0]['matches'] = False
        member = self.reading['promotion']['units'][0]['members'][0]
        member['hold'] = {'cause':'INCOMPLETE_OPERATION'}
        doc = self.collect()
        self.assertFalse(doc['dev_promotion']['approval_binds_release'])
        seen = doc['dev_promotion']['units'][0]['members'][member['member']]
        self.assertEqual(seen['hold'], 'INCOMPLETE_OPERATION')
        self.assertEqual(doc['sources']['dev_independent_read']['report_sha256'],
                         hashlib.sha256(canonical(self.reading)).hexdigest())

    def test_wrong_workflow_collector_operation_or_archive_fails_closed(self):
        self.workflow = '.github/workflows/other.yml'
        with self.assertRaisesRegex(PromotionHold, 'workflow attempt'):
            self.collect()
        self.workflow = '.github/workflows/independent-read-dev.yml'
        self.wrong_digest = True
        with self.assertRaisesRegex(PromotionHold, 'archive digest'):
            self.collect()
        self.wrong_digest = False
        self.reading['collector']['run'] = 'r303-a2'
        with self.assertRaisesRegex(PromotionHold, 'another collector'):
            self.collect()

class FoundationTests(unittest.TestCase):
    def setUp(self):
        from storage import LOCK, PLANS
        from identity import canonical_hash
        self.c = SimpleNamespace(account='222222222222', region='sa-east-1', role_arn='synthetic-target',
                                 records=SimpleNamespace(bucket='synthetic-hom', policy_deny_sids=('SyntheticDeny',)),
                                 registry=SimpleNamespace(repository_prefix='factory-'))
        self.s3, self.ecr = Mock(), Mock()
        self.s3.head_bucket.return_value = {'BucketRegion': self.c.region}
        self.s3.get_bucket_versioning.return_value = {'Status':'Enabled'}
        self.s3.get_bucket_lifecycle_configuration.side_effect = S3Error('NoSuchLifecycleConfiguration')
        self.s3.get_object_lock_configuration.side_effect = S3Error('ObjectLockConfigurationNotFoundError')
        resource = 'arn:aws:s3:::synthetic-hom/v2/HOM/releases/*'
        deny = {'Effect': 'Deny', 'Principal': '*', 'Resource': [resource], 'Action': ['s3:PutObject']}
        policy = {'Statement': [
            dict(deny, Sid='SyntheticDeny', Condition={'Null': {'s3:if-none-match': 'true'}}),
            dict(deny, Sid='DenyOther', Condition={'Null': {'s3:if-none-match': 'false'},
                                                   'StringNotEquals': {'s3:if-none-match': '*'}}),
            dict(deny, Sid='DenyDelete', Action=['s3:DeleteObject', 's3:DeleteObjectVersion'])]}
        encryption = {'Rules': [{'ApplyServerSideEncryptionByDefault': {'SSEAlgorithm': 'AES256'},
                                 'BucketKeyEnabled': False,
                                 'BlockedEncryptionTypes': {'EncryptionType': ['SSE-C']}}]}
        self.s3.get_bucket_policy.return_value = {'Policy':json.dumps(policy)}
        self.s3.get_bucket_encryption.return_value = {'ServerSideEncryptionConfiguration':encryption}
        arn = 'arn:aws:ecr:sa-east-1:222222222222:repository/factory-go'
        self.ecr.describe_repositories.return_value = {'repositories':[{'repositoryArn':arn, 'registryId':self.c.account,
                                                             'repositoryName':'factory-go','encryptionConfiguration':{'encryptionType':'AES256'}}]}
        self.ecr.get_lifecycle_policy.side_effect = S3Error('LifecyclePolicyNotFoundException')
        self.f = dict(account=self.c.account, region=self.c.region, role_arn=self.c.role_arn, bucket=self.c.records.bucket,
                      repository_prefix='factory-', policy_deny_sids={'HOM':['SyntheticDeny']},
                      repository_arns={'go':arn}, lock_key=LOCK, plans_prefix=PLANS, versioning_enabled_at='2026-11-01T00:00:00Z',
                      s3_control_hashes={k: canonical_hash(v) for k,v in dict(policy=policy, encryption=encryption,
                                          lifecycle=None, object_lock=None).items()},
                      repository_control_hashes={'go':canonical_hash({'encryption':{'encryptionType':'AES256'},'lifecycle':None})})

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

    def test_ledger_cover_is_required_even_when_the_narrower_policy_hash_is_pinned(self):
        from identity import canonical_hash
        policy = json.loads(self.s3.get_bucket_policy.return_value['Policy'])
        for index, mutation in ((0, {'Principal': {'AWS': 'someone'}}),
                                (0, {'Resource': ['arn:aws:s3:::synthetic-hom/v2/HOM/evidence/*']}),
                                (1, {'Condition': {'Null': {'s3:if-none-match': 'true'}}}),
                                (2, {'Action': ['s3:DeleteObject']})):
            statements = list(policy['Statement'])
            statements[index] = dict(statements[index], **mutation)
            weak = {'Statement': statements}
            self.s3.get_bucket_policy.return_value = {'Policy': json.dumps(weak)}
            self.f['s3_control_hashes']['policy'] = canonical_hash(weak)
            with self.subTest(index=index, mutation=mutation), self.assertRaisesRegex(PromotionHold, 'ledger'):
                self.check()

    def test_sse_readback_requires_blocked_sse_c_and_no_kms_or_bucket_keys(self):
        from identity import canonical_hash
        response = self.s3.get_bucket_encryption.return_value
        original, = response['ServerSideEncryptionConfiguration']['Rules']
        for changes in ({'BlockedEncryptionTypes': {}}, {'BucketKeyEnabled': True},
                        {'ApplyServerSideEncryptionByDefault': {'SSEAlgorithm': 'aws:kms'}},
                        {'ApplyServerSideEncryptionByDefault': {'SSEAlgorithm': 'AES256', 'KMSMasterKeyID': 'x'}}):
            encryption = {'Rules': [original | changes]}
            response['ServerSideEncryptionConfiguration'] = encryption
            self.f['s3_control_hashes']['encryption'] = canonical_hash(encryption)
            with self.subTest(changes=changes), self.assertRaisesRegex(PromotionHold, 'SSE-S3'):
                self.check()
        encryption = {'Rules': [{k: v for k, v in original.items() if k != 'BucketKeyEnabled'}]}
        response['ServerSideEncryptionConfiguration'] = encryption
        self.f['s3_control_hashes']['encryption'] = canonical_hash(encryption)
        self.check()

    def test_even_a_pinned_object_lock_or_s3_expiration_is_refused(self):
        self.s3.get_object_lock_configuration.side_effect = None
        self.s3.get_object_lock_configuration.return_value = {'ObjectLockConfiguration': {'ObjectLockEnabled':'Enabled'}}
        with self.assertRaisesRegex(PromotionHold, 'Object Lock'):
            self.check()
        self.s3.get_object_lock_configuration.side_effect = S3Error('ObjectLockConfigurationNotFoundError')
        self.s3.get_bucket_lifecycle_configuration.side_effect = None
        self.s3.get_bucket_lifecycle_configuration.return_value = {'Rules':[{'ID':'expired'}]}
        self.f.update(retention_profile='D59-v1', retention_ledger_prefix='v2/HOM/releases/retention-ledger/')
        from identity import canonical_hash
        self.f['s3_control_hashes']['lifecycle'] = canonical_hash([{'ID':'expired'}])
        with self.assertRaisesRegex(PromotionHold, 'S3 lifecycle selectors'):
            self.check()

    def test_r3_requires_exact_scoped_mature_version_rules_even_when_hashes_match(self):
        from identity import canonical_hash
        from retention import LEDGER_PREFIX, R3_PROFILE, ecr_rules, s3_rules

        self.f.update(retention_profile=R3_PROFILE, retention_ledger_prefix=LEDGER_PREFIX)
        self.s3.get_bucket_lifecycle_configuration.side_effect = None
        self.ecr.get_lifecycle_policy.side_effect = None
        self.ecr.get_lifecycle_policy.return_value = {'lifecyclePolicyText': json.dumps(ecr_rules())}
        repo, = self.ecr.describe_repositories.return_value['repositories']
        repo.update(imageTagMutability='IMMUTABLE_WITH_EXCLUSION',
                    imageTagMutabilityExclusionFilters=[{'filterType': 'WILDCARD', 'filter': 'stable'}])
        self.f['repository_control_hashes']['go'] = canonical_hash({
            'lifecycle': ecr_rules(), 'encryption': repo['encryptionConfiguration']})
        def rules_config(rules):
            self.s3.get_bucket_lifecycle_configuration.return_value = {'Rules': rules}
            self.f['s3_control_hashes']['lifecycle'] = canonical_hash(rules)
        expected = s3_rules()
        self.assertEqual({rule['Filter']['And']['Prefix'] for rule in expected},
                         {'v2/HOM/receipts/', 'v2/HOM/evidence/', 'v2/HOM/approvals/'})
        rules_config(expected[::-1])
        self.check()
        rule, *rest = expected
        for change in ({'Filter': {'Prefix': 'v2/HOM/'}}, {'Status': 'Disabled'},
                       {'Expiration': {'ExpiredObjectDeleteMarker': True}},
                       {'NoncurrentVersionExpiration': {'NoncurrentDays': 90}}):
            rules_config([rule | change, *rest])
            with self.subTest(change=change), self.assertRaisesRegex(PromotionHold, 'S3 lifecycle selectors'):
                self.check()
        for invalid in (rest, expected + [rule], []):
            rules_config(invalid)
            with self.assertRaisesRegex(PromotionHold, 'S3 lifecycle selectors'):
                self.check()
        rules_config(expected)
        self.f['retention_profile'] = 'D59-v1'
        with self.assertRaisesRegex(PromotionHold, 'S3 lifecycle selectors'):
            self.check()

    def test_wrong_owner_region_and_controls_hold(self):
        self.s3.head_bucket.return_value = {'BucketRegion':'us-east-1'}
        with self.assertRaisesRegex(PromotionHold, 'wrong bucket region'):
            self.check()
        self.s3.head_bucket.return_value = {'BucketRegion':self.c.region}
        self.ecr.describe_repositories.return_value['repositories'][0]['registryId'] = '111111111111'
        with self.assertRaisesRegex(PromotionHold, 'owner'):
            self.check()
        self.s3.get_bucket_policy.return_value = {'Policy':'{"Statement":[]}'}
        with self.assertRaisesRegex(PromotionHold, 'create-once'):
            self.check()
        self.s3.get_bucket_policy.return_value = {'Policy':'{"Statement":[{"Sid":"SyntheticDeny","Effect":"Deny","Resource":"*"}]}'}
        with self.assertRaisesRegex(PromotionHold, 'bucket controls'):
            self.check()
