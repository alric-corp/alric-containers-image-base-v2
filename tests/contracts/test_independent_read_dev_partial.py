"""#125 continuation: business outcomes and observation quality, offline models only.

The fixtures use the approved collector's existing S3/ECR models and codecs. They
are synthetic, not AWS. Fable's unchanged reports and Codex 4's seven prepared
cases are also bound to this interface in the evidence package, not regenerated.
"""
from dataclasses import replace
from contextlib import redirect_stdout
import hashlib
import inspect
import io
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
from urllib.error import HTTPError
import zipfile

from build_tests.test_independent_read_dev import (
    fixture, reader, CONFIG, PRODUCER, REGION, REF, OP, NOW, SOURCE_SHA, OPERATION_SHA,
)
from distroless_factory.adapters.receipt_codec import encode_evidence, encode_receipt
from distroless_factory.adapters.s3_receipts import ListingPage, ResponseLost, StorageError
from distroless_factory.adapters.state_codec import encode_state
from distroless_factory.lifecycle.model import (
    ArtifactState, DerivedEvidence, Environment, EvidenceKind, Hold, HoldCause,
    OperationPhase, TerminalReceipt, TerminalStatus,
)
from tests.reference_s3.model import FakeBucket
from tests.unit.adapters.model_transport import ModelTransport

STAMP = '2026-11-15T15:00:00+00:00'


def dump(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':')).encode()


def ref_json(ref=REF):
    return dict(producer=dict(repository=ref.producer.repository, repository_id=ref.producer.repository_id,
                              owner_id=ref.producer.owner_id), release_id=str(ref.release_id))


def source(f, statuses):
    """F-3's report/attestation wire shape, using real model bytes from this fixture."""
    units = []
    observations = []
    for unit, outcome in zip(f.request.units, statuses):
        members = unit.unit.members
        receipt = None
        key = f'v2/DEV/receipts/{unit}/{OP}.json'
        if outcome != 'REFUSED':
            body = f.bucket.get_object(key).body
            receipt = json.loads(body)
            receipt.pop('record'); receipt.pop('schema_version')
            receipt['record_sha256'] = reader._hash(body)
        states = []
        before = []
        for member in members:
            state = json.loads(f.bucket.get_object(f'v2/DEV/state/{member}.json').body)
            state.pop('record'); state.pop('schema_version')
            states.append(state)
            before.append(dict(artifact=member, current=None, digest=None, environment='DEV', hold=None, watermark=None))
        units.append(dict(unit=str(unit), outcome=outcome, reasons=[] if outcome == 'PROMOTED' else ['synthetic'],
                          effects='NONE' if outcome == 'REFUSED' else 'CONFIRMED', receipt=receipt,
                          confirmed=[] if outcome == 'REFUSED' else ['receipt'] + ['stable:' + a for a in members],
                          unknown=[], holds=[] if outcome=='PROMOTED' else states))
        observations.append(dict(unit=str(unit), environment='DEV', states=before,
                                 stable=[dict(artifact=a, environment='DEV', digest=f.release.image(a).digest) for a in members]))
    promoted = [u['unit'] for u in units if u['outcome'] == 'PROMOTED']
    failed = {u['unit'] for u in units if u['outcome'] == 'FAILED'}
    report = dict(record='operation-report', schema_version=2, command='promote', environment='DEV', op_id=str(OP),
                  exit_code=0 if len(promoted) == len(units) else 1, error=None,
                  provenance=dict(executor=dict(revision=OPERATION_SHA)),
                  plan=dict(status='EXECUTABLE', release=dict(ref=ref_json(), source_sha=SOURCE_SHA,
                      images=[dict(artifact=i.artifact,digest=i.digest,build_tag=str(i.build_tag)) for i in f.release.images])),
                  execution=dict(attempt='CONCLUDED', cause=None, promoted=promoted, units=units,
                                 replan=dict(observations=observations)))
    closing = dict(record='operation-report', schema_version=2, command='reconcile', environment='DEV', op_id=str(OP),
                   exit_code=1 if failed else 0, error=None, provenance=dict(executor=dict(revision=OPERATION_SHA)),
                   reconciliation=dict(mode='inspect', operations=[dict(op_id=str(OP), release=ref_json(), units=[
                       dict(unit=u['unit'], classification='COMPLETE' if u['outcome']=='PROMOTED' else u['outcome'])
                       for u in units if u['outcome'] != 'REFUSED'])] if failed else []))
    mixed=bool(promoted) and len(promoted)<len(units)
    a = dict(record='operation-attestation', schema_version=2 if mixed else 1,
             result='PARTIAL' if mixed else 'PROMOTED' if len(promoted)==len(units) else 'BLOCKED', problems=[], environment='DEV',
             identity=dict(repository=reader.REPOSITORY,ref='refs/heads/develop',workflow='.github/workflows/promote-dev.yml',
                           run_id=str(OP.run.run),run_attempt=str(OP.run.attempt),sha=OPERATION_SHA),
             operation=dict(release=str(REF.release_id)))
    if a['schema_version']==2:a['units']=[{k:u[k] for k in ('unit','outcome','reasons')} for u in units]
    blobs={'3-promote.json':dump(report),'4-close.json':dump(closing)}
    a['steps']=[dict(step=n[:-5],exit_code=json.loads(b)['exit_code'],report_check=0,report_sha256=reader._hash(b)) for n,b in blobs.items()]
    blobs['attestation.json']=dump(a)
    return blobs


def arrange(outcome='REFUSED', names=('go1-26','python3-14')):
    f=fixture(names); original=f.bucket; f.bucket=FakeBucket(page_size=1)
    for space in ('releases','approvals'):
        key=f'v2/DEV/{space}/42-7/r100-a2.json'
        f.bucket.put_object(key,original.get_object(key).body,if_none_match=True)
    for unit in f.request.units:
        status='PROMOTED' if str(unit)=='go1-26' else outcome
        if status=='PROMOTED':
            for key in (f'v2/DEV/receipts/{unit}/{OP}.json',f'v2/DEV/evidence/{unit}/{OP}/COMPLETED.json'):
                f.bucket.put_object(key,original.get_object(key).body,if_none_match=True)
        elif status=='FAILED':
            receipt=TerminalReceipt(unit,OP,Environment.DEV,REF,TerminalStatus.FAILED,NOW,
                                    failed_phase=OperationPhase.READ_BACK,detail='synthetic failure after effects')
            f.bucket.put_object(f'v2/DEV/receipts/{unit}/{OP}.json',encode_receipt(receipt),if_none_match=True)
        for member in unit.unit.members:
            state=(original.get_object(f'v2/DEV/state/{member}.json').body if status=='PROMOTED' else encode_state(
                ArtifactState(Environment.DEV,member,hold=Hold(HoldCause.INCOMPLETE_OPERATION,'synthetic',REF,OP)
                              if status=='FAILED' else None)))
            f.bucket.put_object(f'v2/DEV/state/{member}.json',state)
    f.s3=Mock(wraps=ModelTransport(f.bucket));f.ecr.region=REGION
    old=f.github.side_effect
    f.github.side_effect=lambda path:{**old(path),'head_branch':'develop',**({'conclusion':'failure'} if '/runs/200/' in path and outcome!='PROMOTED' else {})}
    f.blobs=source(f,tuple('PROMOTED' if str(u)=='go1-26' else outcome for u in f.request.units))
    return f


def collect(f, provider=None):
    kw=dict(identity=f.identity,s3=f.s3,ecr=f.ecr,github_get=f.github,clock=lambda:STAMP)
    if 'promotion_source' in inspect.signature(reader.collect).parameters:
        kw['promotion_source']=provider or (lambda trace: f.blobs)
    return reader.collect(f.request,CONFIG,PRODUCER,**kw)


def replace_document(f, name, mutate, *, bind=True):
    value=json.loads(f.blobs[name]);mutate(value);f.blobs[name]=dump(value)
    if bind and name!='attestation.json':
        a=json.loads(f.blobs['attestation.json'])
        next(s for s in a['steps'] if s['step']==name[:-5])['report_sha256']=reader._hash(f.blobs[name])
        f.blobs['attestation.json']=dump(a)


class PartialObservationTests(unittest.TestCase):
    def test_refused_is_positive_execution_evidence_with_legitimate_receipt_absence(self):
        r=collect(arrange())
        self.assertTrue(r.get('collection',{}).get('complete',r['complete']))
        self.assertTrue(r['collection']['coherent'])
        self.assertFalse(r['promotion']['successful'])
        self.assertEqual([u['outcome'] for u in r['promotion']['units']],['PROMOTED','REFUSED'])
        self.assertEqual(r['exit_code'],0)

    def test_failed_preserves_receipt_and_holds_in_a_complete_collection(self):
        r=collect(arrange('FAILED'))
        self.assertTrue(r.get('collection',{}).get('complete',r['complete']))
        self.assertTrue(r['collection']['coherent'])
        self.assertFalse(r['promotion']['successful'])
        failed=r['promotion']['units'][1]
        self.assertEqual(failed['outcome'],'FAILED')
        self.assertEqual(failed['receipt_status'],'FAILED')
        self.assertTrue(all(m['hold']['operation']==str(OP) for m in failed['members']))
        self.assertTrue(any(m['stable_digest']==m['candidate_digest'] for m in failed['members']))
        self.assertEqual(r['exit_code'],0)

    def test_all_promoted_is_business_success_separate_from_observation(self):
        r=collect(arrange('PROMOTED'))
        self.assertTrue(r['collection']['complete'] and r['collection']['coherent'])
        self.assertTrue(r['promotion']['successful'])

    def test_concluded_single_refusal_or_failure_can_also_be_completely_observed(self):
        for outcome in ('REFUSED','FAILED'):
            r=collect(arrange(outcome,('python3-14',)))
            self.assertEqual(r['promotion']['attestation_result'],'BLOCKED')
            self.assertFalse(r['promotion']['successful'])
            self.assertTrue(r['collection']['complete'] and r['collection']['coherent'])
            self.assertEqual(r['exit_code'],0)

    def test_missing_positive_execution_never_becomes_refused(self):
        def absent(trace):raise reader.IncompleteRead('synthetic missing execution')
        r=collect(arrange(),absent)
        self.assertFalse(r['collection']['complete'])
        self.assertIsNone(r['promotion']['successful'])
        self.assertTrue(all(u['outcome'] is None for u in r['promotion']['units']))
        self.assertEqual(r['exit_code'],1)

    def test_required_receipt_absence_is_not_an_optional_refusal(self):
        f=arrange('FAILED');old=f.s3.list_versions._mock_wraps
        f.s3.list_versions.side_effect=lambda prefix,*markers:ListingPage((),False,None,None) if 'receipts/python3-14/' in prefix else old(prefix,*markers)
        r=collect(f)
        self.assertFalse(r['collection']['complete'])
        self.assertEqual(r['promotion']['units'][1]['outcome'],'FAILED')
        self.assertEqual(r['exit_code'],1)

    def test_access_denied_and_incomplete_are_not_absence(self):
        for error in (StorageError(403,'AccessDenied'),ResponseLost('synthetic')):
            f=arrange('FAILED');old=f.s3.list_versions._mock_wraps
            def call(prefix,*markers):
                if 'receipts/python3-14/' in prefix:raise error
                return old(prefix,*markers)
            f.s3.list_versions.side_effect=call;r=collect(f)
            self.assertFalse(r['collection']['complete'])
            self.assertIsNone(r['collection']['coherent'])
            self.assertIn(reader.DENIED if isinstance(error,StorageError) else reader.INCOMPLETE,[v['result'] for v in r['reads']])
            self.assertEqual(r['exit_code'],1)

    def test_known_contradiction_survives_another_unavailable_read(self):
        for fact in ('state','stable','closing'):
            for error in (StorageError(403,'AccessDenied'),ResponseLost('synthetic')):
                with self.subTest(fact=fact,error=type(error).__name__):
                    f=arrange('FAILED')
                    if fact=='state':
                        f.bucket.put_object('v2/DEV/state/go1-26.json',encode_state(ArtifactState(Environment.DEV,'go1-26')))
                    elif fact=='stable':
                        original=f.ecr.describe_tag._mock_wraps
                        def stable(account,repo,tag):
                            answer=original(account,repo,tag)
                            return replace(answer,entries=(replace(answer.entries[0],digest='sha256:'+'d'*64),)) if repo=='image-base-go1-26' else answer
                        f.ecr.describe_tag.side_effect=stable
                    else:
                        replace_document(f,'4-close.json',lambda c:c['reconciliation']['operations'][0]['release'].update(release_id='r101-a1'))
                    previous=f.s3.list_versions._mock_wraps
                    def unavailable(prefix,*markers):
                        if 'receipts/python3-14/' in prefix:raise error
                        return previous(prefix,*markers)
                    f.s3.list_versions.side_effect=unavailable
                    r=collect(f)
                    self.assertFalse(r['collection']['complete'])
                    self.assertIs(r['collection']['coherent'],False)
                    self.assertEqual(r['exit_code'],1)
                    self.assertFalse(r['promotion']['successful'])

    def test_unavailable_origin_without_known_contradiction_stays_undetermined(self):
        f=arrange('FAILED');previous=f.github.side_effect
        def github(path):
            if '/runs/200/' in path:raise reader.GitHubReadError(403)
            return previous(path)
        f.github.side_effect=github
        r=collect(f)
        self.assertFalse(r['collection']['complete'])
        self.assertIsNone(r['collection']['coherent'])
        self.assertEqual(r['exit_code'],1)

    def test_incompatible_state_is_complete_but_incoherent(self):
        f=arrange('FAILED')
        f.bucket.put_object('v2/DEV/state/python3-14.json',encode_state(ArtifactState(Environment.DEV,'python3-14')))
        r=collect(f)
        self.assertTrue(r['collection']['complete'])
        self.assertFalse(r['collection']['coherent'])
        self.assertEqual(r['promotion']['units'][1]['outcome'],'FAILED')
        self.assertEqual(r['exit_code'],1)

    def test_failed_preserves_mixed_stable_effects_without_assuming_no_write(self):
        f=arrange('FAILED')
        replace_document(f,'3-promote.json',lambda p:p['execution']['units'][1]['confirmed'].remove('stable:python3-14-dev'))
        replace_document(f,'3-promote.json',lambda p:p['execution']['replan']['observations'][1]['stable'][1].update(digest='sha256:'+'d'*64))
        old=f.ecr.describe_tag._mock_wraps
        f.ecr.describe_tag.side_effect=lambda account,repo,tag:(
            replace(old(account,repo,tag),entries=(replace(old(account,repo,tag).entries[0],digest='sha256:'+'d'*64),))
            if repo.endswith('python3-14-dev') else old(account,repo,tag))
        r=collect(f)
        self.assertTrue(r['complete'])
        self.assertEqual([m['stable_digest']==m['candidate_digest'] for m in r['promotion']['units'][1]['members']],[True,False])

    def test_failed_stable_from_neither_the_before_state_nor_candidate_is_incoherent(self):
        f=arrange('FAILED');old=f.ecr.describe_tag._mock_wraps
        replace_document(f,'3-promote.json',lambda p:p['execution']['units'][1]['confirmed'].remove('stable:python3-14-dev'))
        f.ecr.describe_tag.side_effect=lambda account,repo,tag:(
            replace(old(account,repo,tag),entries=(replace(old(account,repo,tag).entries[0],digest='sha256:'+'d'*64),))
            if repo.endswith('python3-14-dev') else old(account,repo,tag))
        r=collect(f)
        self.assertTrue(r['collection']['complete'])
        self.assertFalse(r['collection']['coherent'])
        self.assertEqual(r['promotion']['units'][1]['outcome'],'FAILED')

    def test_receipt_of_another_operation_or_release_is_never_rebound(self):
        for field,value in (('op_id',reader.OperationId.parse('op-promote-r201-a1')),
                            ('release',replace(REF,release_id=reader.ReleaseId.parse('r101-a1')))):
            f=arrange('FAILED')
            original=reader.decode_receipt(f.bucket.get_object(f'v2/DEV/receipts/python3-14/{OP}.json').body)
            f.bucket.put_object(f'v2/DEV/receipts/python3-14/{OP}.json',encode_receipt(replace(original,**{field:value})))
            r=collect(f)
            self.assertFalse(r['complete'])
            self.assertEqual(r['promotion']['units'][1]['outcome'],'FAILED')

    def test_missing_or_contradictory_page_cannot_confirm_refusal_absence(self):
        for page in (ListingPage((),True,None,None),ListingPage((),False,'unexpected','version')):
            f=arrange();old=f.s3.list_versions._mock_wraps
            f.s3.list_versions.side_effect=lambda prefix,*markers:page if 'receipts/python3-14/' in prefix else old(prefix,*markers)
            r=collect(f)
            self.assertFalse(r['collection']['complete'])
            self.assertEqual(r['promotion']['units'][1]['outcome'],'REFUSED')  # source, not missing storage
            self.assertTrue(any(row['result']==reader.INCOMPLETE for row in r['reads']))
            self.assertFalse(any(row['result']==reader.ABSENT and row['subject']=='python3-14' and row['operation']=='receipt' for row in r['reads']))

    def test_confirmed_tag_absence_does_not_hide_an_invalid_transport_read_interval(self):
        f=arrange();old=f.ecr.describe_tag._mock_wraps
        replace_document(f,'3-promote.json',lambda p:p['execution']['replan']['observations'][1]['stable'][1].update(digest=None))
        def describe(account,repo,tag):
            if repo.endswith('python3-14-dev'):raise StorageError(400,'ImageNotFoundException')
            return old(account,repo,tag)
        f.ecr.describe_tag.side_effect=describe
        self.assertTrue(collect(f)['complete'])  # legitimate confirmed absence remains supported
        holder={};trace_class=reader.Trace
        def trace(*args,**kwargs):
            value=trace_class(*args,**kwargs);holder['trace']=value;return value
        def clock():
            rows=holder['trace'].rows
            if rows and rows[-1]['operation']=='stable' and rows[-1]['subject']=='python3-14-dev' and rows[-1]['result']==reader.UNKNOWN:
                return '2026-11-15T15:01:00+00:00'
            return STAMP
        with patch.object(reader,'Trace',side_effect=trace):
            r=reader.collect(f.request,CONFIG,PRODUCER,identity=f.identity,s3=f.s3,ecr=f.ecr,
                             github_get=f.github,clock=clock,promotion_source=lambda trace:f.blobs)
        self.assertFalse(r['complete'])
        row=next(v for v in r['reads'] if v['operation']=='DescribeImages' and v['subject']=='image-base-python3-14-dev')
        self.assertEqual(row['reason'],'INVALID_READING_INTERVAL')
        self.assertEqual(row['result'],reader.UNKNOWN)

    def test_promoted_stable_difference_does_not_rewrite_reported_outcome(self):
        f=arrange('PROMOTED');old=f.ecr.describe_tag._mock_wraps
        f.ecr.describe_tag.side_effect=lambda account,repo,tag:replace(old(account,repo,tag),
            entries=(replace(old(account,repo,tag).entries[0],digest='sha256:'+'d'*64),))
        r=collect(f)
        self.assertTrue(r['promotion']['successful'])  # reported operation; current reads disagree
        self.assertTrue(r['collection']['complete'])
        self.assertFalse(r['collection']['coherent'])
        self.assertEqual(r['exit_code'],1)

    def test_failed_event_if_present_must_agree_including_its_timestamp(self):
        from datetime import timedelta
        f=arrange('FAILED')
        event=DerivedEvidence(EvidenceKind.FAILED,f.request.units[1],OP,Environment.DEV,REF,NOW+timedelta(seconds=1))
        f.bucket.put_object(f'v2/DEV/evidence/python3-14/{OP}/FAILED.json',encode_evidence(event),if_none_match=True)
        r=collect(f)
        self.assertFalse(r['complete'])
        self.assertEqual(r['promotion']['units'][1]['receipt_status'],'FAILED')

    def test_event_contradiction_uses_positive_report_even_when_current_receipt_is_unavailable(self):
        for error in (StorageError(403,'AccessDenied'),ResponseLost('synthetic')):
            with self.subTest(error=type(error).__name__):
                f=arrange('FAILED')
                event=DerivedEvidence(EvidenceKind.COMPLETED,f.request.units[1],OP,Environment.DEV,REF,NOW)
                f.bucket.put_object(f'v2/DEV/evidence/python3-14/{OP}/COMPLETED.json',encode_evidence(event),if_none_match=True)
                previous=f.s3.list_versions._mock_wraps
                def unavailable(prefix,*markers):
                    if 'receipts/python3-14/' in prefix:raise error
                    return previous(prefix,*markers)
                f.s3.list_versions.side_effect=unavailable
                r=collect(f)
                self.assertEqual(next(v for v in r['reads'] if v['operation']=='events' and v['subject']=='python3-14')['result'],reader.FOUND)
                self.assertEqual(r['promotion']['units'][1]['outcome'],'FAILED')
                self.assertFalse(r['collection']['complete'])
                self.assertIs(r['collection']['coherent'],False)
                self.assertEqual(r['exit_code'],1)

    def test_closing_wrong_operation_release_or_unit_class_is_incoherent(self):
        changes=(lambda c:c['reconciliation']['operations'][0].update(op_id='op-promote-r201-a1'),
                 lambda c:c['reconciliation']['operations'][0]['release'].update(release_id='r101-a1'),
                 lambda c:c['reconciliation']['operations'][0]['units'][0].update(classification='FAILED'),
                 lambda c:c['reconciliation']['operations'].clear(),
                 lambda c:c['reconciliation']['operations'][0].pop('op_id'))
        for mutate in changes:
            f=arrange('FAILED');replace_document(f,'4-close.json',mutate);r=collect(f)
            self.assertTrue(r['collection']['complete'])
            self.assertFalse(r['collection']['coherent'])
            self.assertEqual([u['outcome'] for u in r['promotion']['units']],['PROMOTED','FAILED'])

    def test_report_attempt_sha_release_and_raw_hash_are_bound(self):
        changes=(('attestation.json',lambda a:a['identity'].update(run_attempt='2')),
                 ('attestation.json',lambda a:a['identity'].update(sha='d'*40)),
                 ('attestation.json',lambda a:a['operation'].update(release='r101-a1')),
                 ('3-promote.json',lambda p:p.update(op_id='op-promote-r201-a1')),
                 ('3-promote.json',lambda p:p['plan']['release']['ref'].update(release_id='r101-a1')))
        for name,mutate in changes:
            f=arrange();replace_document(f,name,mutate);r=collect(f)
            self.assertFalse(r['complete'])
            self.assertTrue(all(u['outcome'] is None for u in r['promotion']['units']))
        f=arrange();replace_document(f,'3-promote.json',lambda p:p.update(command='repair'),bind=False)
        self.assertFalse(collect(f)['complete'])

    def test_incomplete_source_keeps_independent_receipt_state_and_stable_observations(self):
        f=arrange('FAILED');f.blobs.pop('4-close.json');r=collect(f)
        failed=r['promotion']['units'][1]
        self.assertIsNone(failed['outcome'])
        self.assertEqual(failed['receipt_status'],'FAILED')
        self.assertTrue(all(m['hold'] and m['stable_digest'] for m in failed['members']))
        self.assertFalse(r['collection']['complete'])

    def test_additional_mode_keeps_manifest_readers_and_never_calls_a_writer(self):
        f=arrange('FAILED');r=collect(f)
        self.assertEqual(r['record'],'independent-promotion-observation-dev')
        self.assertTrue(r['manifest_verification_performed'])
        self.assertEqual([len(m['platforms']) for m in r['members']],[2]*4)
        self.assertEqual({c[0] for c in f.s3.mock_calls},{'get','get_version','list_versions'})
        self.assertEqual({c[0] for c in f.ecr.mock_calls},{'get_manifest','describe_tag'})
        self.assertEqual(r['temporal_consistency'],'SEQUENTIAL_NON_ATOMIC')
        self.assertNotIn('synthetic failure after effects',json.dumps(r))

    def test_approved_mode_has_the_same_canonical_report(self):
        f=fixture();f.ecr.region=REGION
        r=reader.collect(f.request,CONFIG,PRODUCER,identity=f.identity,s3=f.s3,ecr=f.ecr,github_get=f.github,clock=lambda:STAMP)
        self.assertEqual(hashlib.sha256(dump(r)).hexdigest(),'f170d6907baffb45bf04238d595eaa4f44c51b3b73725cf5e41060899a5ba6ba')


class ArtifactSourceTests(unittest.TestCase):
    """Real urllib Request construction, only the existing HTTP boundary is replaced."""
    def setup_source(self, *, files=None):
        f=arrange('FAILED');stream=io.BytesIO()
        with zipfile.ZipFile(stream,'w') as archive:
            for name,body in (files or f.blobs).items():archive.writestr(name,body)
        data=stream.getvalue()
        entry=dict(id=123,name=f'factory-v2-dev-promote-reports-{OP.run}',expired=False,size_in_bytes=len(data),
                   digest='sha256:'+reader._hash(data),workflow_run=dict(id=OP.run.run,head_sha=OPERATION_SHA,
                       repository_id=PRODUCER.repository_id,head_repository_id=PRODUCER.repository_id))
        listing=dict(total_count=1,artifacts=[entry]);calls=[]
        def response(body,headers=None):
            r=Mock();r.status=200;r.headers=headers or {};r.read.return_value=body;r.__enter__=Mock(return_value=r);r.__exit__=Mock(return_value=False)
            return r
        def open_http(req,**kwargs):
            calls.append(req)
            if '/runs/' in req.full_url:return response(dump(listing))
            if req.full_url.endswith('/zip'):
                raise HTTPError(req.full_url,302,'synthetic',{'Location':'https://synthetic.blob.core.windows.net/report?signature=synthetic'},None)
            return response(data)
        opener=Mock();opener.open.side_effect=open_http
        with patch.object(reader,'build_opener',return_value=opener):
            provider=reader.github_promotion_source('synthetic-read-token',f.request,PRODUCER)
        return SimpleNamespace(f=f,data=data,entry=entry,listing=listing,calls=calls,opener=opener,provider=provider,response=response)

    def test_exact_archive_bytes_bound_to_id_sha_and_attempt_without_forwarding_token(self):
        x=self.setup_source();trace=reader.Trace(x.f.request,REGION,lambda:STAMP)
        self.assertEqual(x.provider(trace),x.f.blobs)
        self.assertEqual([r.get_method() for r in x.calls],['GET']*3)
        self.assertIn('/runs/200/artifacts?per_page=100',x.calls[0].full_url)
        self.assertTrue(x.calls[1].full_url.endswith('/artifacts/123/zip'))
        self.assertEqual(x.calls[0].get_header('Authorization'),'Bearer synthetic-read-token')
        self.assertIsNone(x.calls[2].get_header('Authorization'))
        self.assertNotIn('signature=',json.dumps(trace.rows))

    def test_partial_inventory_missing_expired_duplicate_or_foreign_artifact_never_passes(self):
        mutations=(lambda x:x.listing.update(total_count=2),lambda x:x.listing.update(artifacts=[],total_count=0),
                   lambda x:x.entry.update(expired=True),lambda x:x.entry['workflow_run'].update(head_sha='d'*40),
                   lambda x:x.entry['workflow_run'].update(head_repository_id=99),
                   lambda x:x.entry.update(name='factory-v2-dev-promote-reports-r200-a2'),
                   lambda x:x.listing.update(artifacts=[x.entry,x.entry],total_count=2))
        for change in mutations:
            x=self.setup_source();change(x)
            with self.assertRaises((reader.IncompleteRead,reader.RecordIntegrityError)):
                x.provider(reader.Trace(x.f.request,REGION))
            self.assertEqual(len(x.calls),1)

    def test_redirect_target_archive_hash_and_required_files_are_checked(self):
        x=self.setup_source();x.entry['digest']='sha256:'+'d'*64
        with self.assertRaises(reader.RecordIntegrityError):x.provider(reader.Trace(x.f.request,REGION))
        for files in ({'3-promote.json':b'{}'}, {'../outside':b'{}','3-promote.json':b'{}','4-close.json':b'{}','attestation.json':b'{}'}):
            x=self.setup_source(files=files)
            with self.assertRaises((reader.IncompleteRead,reader.RecordIntegrityError)):
                x.provider(reader.Trace(x.f.request,REGION))
        x=self.setup_source();old=x.opener.open.side_effect
        def foreign(req,**kwargs):
            if req.full_url.endswith('/zip'):raise HTTPError(req.full_url,302,'synthetic',{'Location':'https://untrusted.invalid/report'},None)
            return old(req,**kwargs)
        x.opener.open.side_effect=foreign
        with self.assertRaises(reader.RecordIntegrityError):x.provider(reader.Trace(x.f.request,REGION))

    def test_pagination_and_access_denied_are_explicit_not_absence(self):
        for denied in (False,True):
            x=self.setup_source()
            def broken(req,**kwargs):
                if denied:raise HTTPError(req.full_url,403,'synthetic secret',{},None)
                return x.response(dump(x.listing),{'Link':'<next>; rel="next"'})
            x.opener.open.side_effect=broken
            r=collect(x.f,x.provider)
            self.assertFalse(r['collection']['complete'])
            self.assertIn(reader.DENIED if denied else reader.INCOMPLETE,[row['result'] for row in r['reads']])
            self.assertTrue(all(u['outcome'] is None for u in r['promotion']['units']))


class InvocationTests(unittest.TestCase):
    def test_promotion_observation_is_explicit_and_requires_operation_before_aws(self):
        argv=['--config','synthetic.toml','--config-sha256','d'*64,'--window','synthetic-window',
              '--release',str(REF.release_id),'--source-sha',SOURCE_SHA,'--units','go1-26 python3-14',
              '--collector-run','r300-a1','--collector-sha','c'*40,'--out','synthetic.json']
        self.assertFalse(reader.arguments(argv).observe_promotion)
        with self.assertRaises(ValueError):reader.arguments(argv+['--observe-promotion'])
        args=reader.arguments(argv+['--observe-promotion','--operation',str(OP),'--operation-sha',OPERATION_SHA])
        self.assertTrue(args.observe_promotion)

    def test_real_main_uses_the_additional_collector_with_existing_models_injected(self):
        from distroless_factory.adapters.file_policies import FilePolicies
        from distroless_factory.drivers import ecr,s3,sts
        f=arrange('FAILED');guard=SimpleNamespace(seen=[],refused=[])
        with tempfile.TemporaryDirectory() as temporary:
            out=Path(temporary)/'observation.json'
            argv=['--config',str(Path(temporary)/'synthetic.toml'),'--config-sha256','d'*64,'--window',CONFIG.authorized_window,
                  '--release',str(REF.release_id),'--source-sha',SOURCE_SHA,'--units','go1-26 python3-14',
                  '--collector-run','r300-a1','--collector-sha','c'*40,'--out',str(out),
                  '--observe-promotion','--operation',str(OP),'--operation-sha',OPERATION_SHA]
            with patch.object(reader,'load_configuration',return_value=(SimpleNamespace(environments=[CONFIG]),'d'*64)), \
                    patch.object(FilePolicies,'__init__',return_value=None), \
                    patch.object(FilePolicies,'accepted_producers',return_value=(PRODUCER,)), \
                    patch.object(reader,'_guard',return_value=guard), \
                    patch.object(sts,'open_session',return_value=object()), \
                    patch.object(sts,'caller_identity',side_effect=lambda *_:f.identity()), \
                    patch.object(s3,'new_s3_client',return_value=object()), \
                    patch.object(s3,'S3Transport',return_value=f.s3), \
                    patch.object(ecr,'new_ecr_client',return_value=object()), \
                    patch.object(ecr,'Boto3EcrTransport',return_value=f.ecr), \
                    patch.object(reader,'github_reader',return_value=f.github), \
                    patch.object(reader,'github_promotion_source',return_value=lambda trace:f.blobs) as provider, \
                    patch.dict(reader.os.environ,{'GITHUB_TOKEN':'synthetic-read-token'}),redirect_stdout(io.StringIO()) as stdout:
                code=reader.main(argv)
            self.assertEqual(code,0,stdout.getvalue())
            r=json.loads(out.read_text())
            self.assertEqual(r['record'],'independent-promotion-observation-dev')
            self.assertTrue(r['collection']['complete'] and r['collection']['coherent'])
            self.assertFalse(r['promotion']['successful'])
            provider.assert_called_once()


if __name__=='__main__':unittest.main()
