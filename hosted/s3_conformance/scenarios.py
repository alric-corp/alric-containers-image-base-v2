"""The scenarios H-01 to H-17 of CL-11 §9.6, their keys, and the classification of §9.7.

Every scenario declares the keys it touches (``keys``) and the driver transports it uses, so the
``plan`` subcommand lists them without any AWS call and the run touches nothing else (§9.4). A
scenario never retries: a step without a usable answer stops it as INCONCLUSIVO (§9.4, last item).

The records are the vectors of G2 §8.1 item 2 (V1) and CL-07 A.3/A.5 (S1, S2), built here with the
real model and codecs and the synthetic producer of the tests (``factory/v2``, 101, 10), never the
real producer of the V2 (D-A3). Outside H-02 and H-14, which cite a vector by name, each scenario
derives its own records by changing the unit, the artifact or the ``op_id`` (§9.4).

What each response of S3 means is the contract's expectation (CL-11 §9.6), observed in the run;
the facts CL-11 marks [P] or [N] are recorded as observed, never presumed (lesson 2).
"""
import hashlib
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from typing import Callable

from distroless_factory.adapters.receipt_codec import encode_evidence, encode_receipt
from distroless_factory.adapters.s3_receipts import S3TerminalReceipts, StorageError
from distroless_factory.adapters.s3_states import S3UnitStates
from distroless_factory.adapters.state_codec import encode_state
from distroless_factory.lifecycle.identity import (
    OperationAction, OperationId, ProducerIdentity, ReleaseId, ReleaseRef, RunAttempt, UnitId,
)
from distroless_factory.lifecycle.model import (
    ArtifactState, DerivedEvidence, Environment, EvidenceKind, Hold, HoldCause, TerminalReceipt,
    TerminalStatus, Watermark,
)
from distroless_factory.lifecycle.ports import (
    AccessDenied, CreateOutcome, Indeterminate, RecordConflict, RecordIntegrityError,
)

PASS, FAIL, OBSERVADO, INCONCLUSIVO, NAO_EXECUTADO = (
    'PASS', 'FAIL', 'OBSERVADO', 'INCONCLUSIVO', 'NAO_EXECUTADO')
# CL-11 §9.7.
CONFIRMADA, DIVERGENTE, NAO_EXERCITADA = 'CONFIRMADA_HOSPEDADA', 'DIVERGENTE', 'NAO_EXERCITADA'

DEV = Environment.DEV

# -- the vectors (G2 §8.1 item 2; CL-07 A.3 and A.5) ----------------------------------------------
PRODUCER = ProducerIdentity('factory/v2', 101, 10)
RELEASE = ReleaseRef(PRODUCER, ReleaseId(RunAttempt(100, 1)))
COMPLETED_AT = datetime(2026, 10, 19, 12, 0, 0, 123456, tzinfo=timezone.utc)
V1_SHA256 = 'd2fd23840107c32d7612e2cab7faaca8ad2989dcf41074014e0f29a46b7a06e9'
S1_SHA256 = '6b116c4b1b72583ad0dcef9e274ff405b7fbf7d3da656bca3f90b0691918d7b3'
S2_SHA256 = 'dcc7b6f3a9ed74332cb0a7307b38d848afb9c670543953b07708794623e83967'


def op(run: int) -> OperationId:
    return OperationId(OperationAction.PROMOTE, RunAttempt(run, 1))


V1_OP = op(200)


def receipt(unit: str, op_id: OperationId, variant: int = 0, token: bytes = None) -> TerminalReceipt:
    """V1 with another unit or op_id; ``variant`` moves completed_at to give other bytes.

    With a ``token`` (a write to the never-versioned bucket) each digest is derived from it, so the bytes
    of the receipt, and the ETag of its write, are the ones of this run alone (F3).
    """
    members = UnitId(unit).unit.members
    digests = tuple((member, 'sha256:' + 'abcdef'[index % 6] * 64) for index, member in enumerate(members))
    if token is not None:
        digests = tuple((member, 'sha256:' + hashlib.sha256(token + member.encode('utf-8')).hexdigest())
                        for member in members)
    return TerminalReceipt(
        unit=UnitId(unit), op_id=op_id, environment=DEV, release=RELEASE, status=TerminalStatus.PROMOTED,
        completed_at=COMPLETED_AT.replace(microsecond=COMPLETED_AT.microsecond + variant), digests=digests)


V1 = receipt('go1-26', V1_OP)


def evidence(unit: str, op_id: OperationId) -> DerivedEvidence:
    return DerivedEvidence(EvidenceKind.STARTED, UnitId(unit), op_id, DEV, RELEASE, COMPLETED_AT)


def state_s1(artifact: str) -> ArtifactState:
    """S1 (CL-07 A.3) with another artifact: a hold of the V1 operation."""
    return ArtifactState(environment=DEV, artifact=artifact,
                         hold=Hold(HoldCause.WRITE_IN_PROGRESS, 'stable write in progress',
                                   pending=RELEASE, operation=V1_OP))


def tokened_state(artifact: str, token: bytes) -> ArtifactState:
    """S1 whose hold names an operation run taken from the token (128 bits or more), for a write to the
    never-versioned bucket (F3): the op_id is a field the derived records already vary (§9.4)."""
    state = state_s1(artifact)
    run = int.from_bytes(token, 'big') + 1
    return replace(state, hold=replace(state.hold, operation=OperationId(OperationAction.PROMOTE,
                                                                         RunAttempt(run, 1))))


def state_s2(artifact: str) -> ArtifactState:
    """S2 (CL-07 A.5) with another artifact: the release current, no hold."""
    return ArtifactState(environment=DEV, artifact=artifact, current=RELEASE,
                         digest='sha256:' + 'a' * 64, watermark=Watermark(RELEASE))


def receipt_key(unit: str, op_id: OperationId) -> str:
    return f'v2/DEV/receipts/{unit}/{op_id}.json'


def receipts_prefix(unit: str) -> str:
    return f'v2/DEV/receipts/{unit}/'


def evidence_key(unit: str, op_id: OperationId, kind: EvidenceKind = EvidenceKind.STARTED) -> str:
    return f'v2/DEV/evidence/{unit}/{op_id}/{kind.value}.json'


def state_key(artifact: str) -> str:
    return f'v2/DEV/state/{artifact}.json'


@dataclass(frozen=True)
class Key:
    """One key or prefix a scenario touches. ``bucket`` is 'versioned' or 'unversioned'; ``outside``
    marks the one read §9.4 sends outside ``runs/<window>/`` (H-11)."""

    bucket: str
    logical: str
    prefix: bool = False
    outside: bool = False


@dataclass(frozen=True)
class Scenario:
    """``calls`` are the requests the scenario may send, as '<actor> <S3 operation>': the plan prints
    them, and the run records every request it sends against them (§14.2, item 6)."""

    id: str
    title: str
    hypotheses: tuple
    expected: str
    keys: tuple
    transports: tuple
    calls: tuple
    run: Callable


# -- helpers for the judgements ---------------------------------------------------------------------

def storage(step, status, code=None) -> bool:
    error = step.error
    return isinstance(error, StorageError) and error.status == status and (code is None or error.code == code)


def raised(step, kind) -> bool:
    return isinstance(step.error, kind)


def versions_of(page_list, physical_key):
    """(version ids, delete-marker ids) the observer listed for exactly ``physical_key``."""
    versions, markers = [], []
    for page in page_list:
        versions += [item['VersionId'] for item in page.get('Versions', []) if item.get('Key') == physical_key]
        markers += [item['VersionId'] for item in page.get('DeleteMarkers', []) if item.get('Key') == physical_key]
    return versions, markers


# -- H-01 to H-17 -----------------------------------------------------------------------------------
# Keys: each scenario has its own unit, artifact or op_id (§9.4). Versioned-bucket state keys:
# dotnet10 (H-01), dotnet10-dev (H-06), go1-25 (H-07), go1-25-dev (H-08), java21 (H-09),
# java21-dev (H-12), java25 (H-13), go1-26 (H-14, S1 and S2 by name), java25-dev (H-15),
# nodejs22 (H-16). Unversioned: nodejs22-dev, nodejs24, nodejs24-dev and python3-13 (H-10).

def h01(ctx):
    key = state_key('dotnet10')
    put = ctx.call('driver:versioned', 'put', 'versioned', key,
                   lambda: ctx.transport('versioned').put(key, encode_state(state_s1('dotnet10'))))
    ctx.check('the state write is accepted', put.error is None, put.describe())
    page = ctx.call('driver:versioned', 'list_versions', 'versioned', key,
                    lambda: ctx.transport('versioned').list_versions(key, None, None))
    ctx.check('the page is final', page.error is None and page.value.is_truncated is False, page.describe())
    if page.error is None:
        ctx.check('both continuation markers are None on the final page',
                  (page.value.next_key_marker, page.value.next_version_id_marker) == (None, None))
        ctx.check('the page lists the written version',
                  [entry.version_id for entry in page.value.entries] == [put.value])
    raw = ctx.call('observer', 'ListObjectVersions', 'versioned', key,
                   lambda: ctx.observer.list_versions('versioned', key))
    if ctx.observation(raw, 'the observer lists the key to record the final page'):
        last = raw.value[-1]
        present = [name for name in ('NextKeyMarker', 'NextVersionIdMarker') if name in last]
        ctx.fact('final_page_next_markers', 'omitted' if not present
                 else 'empty' if all(last[name] == '' for name in present) else 'present')


def h02(ctx):
    counted = ctx.counting('versioned')
    receipts = S3TerminalReceipts(counted)
    first = ctx.call('adapter:versioned', 'S3TerminalReceipts.create', 'versioned', receipt_key('go1-26', V1_OP),
                     lambda: receipts.create(V1))
    ctx.check('create(V1) is CREATED', first.value is CreateOutcome.CREATED, first.describe())
    read = ctx.call('adapter:versioned', 'S3TerminalReceipts.read', 'versioned', receipt_key('go1-26', V1_OP),
                    lambda: receipts.read(DEV, UnitId('go1-26'), V1_OP))
    ctx.check('read returns V1 (the read by version checked the VersionId)', read.value == V1, read.describe())
    before = counted.put_if_absent_calls
    again = ctx.call('adapter:versioned', 'S3TerminalReceipts.create', 'versioned', receipt_key('go1-26', V1_OP),
                     lambda: receipts.create(V1))
    ctx.check('create(V1) again is ALREADY_PRESENT', again.value is CreateOutcome.ALREADY_PRESENT, again.describe())
    ctx.check('the second create sends no put_if_absent', counted.put_if_absent_calls == before)
    history = ctx.call('adapter:versioned', 'S3TerminalReceipts.history', 'versioned', receipts_prefix('go1-26'),
                       lambda: receipts.history(DEV, UnitId('go1-26')))
    ctx.check('history is (V1,)', history.value == (V1,), history.describe())
    ctx.fact('v1_sha256', ctx.sha256(encode_receipt(V1)))


def h03(ctx):
    key = receipt_key('go1-26', V1_OP)
    other = encode_receipt(receipt('go1-26', V1_OP, variant=1))
    put = ctx.call('driver:versioned', 'put_if_absent', 'versioned', key,
                   lambda: ctx.transport('versioned').put_if_absent(key, other))
    ctx.check("put_if_absent over V1 is StorageError(412, 'PreconditionFailed')",
              storage(put, 412, 'PreconditionFailed'), put.describe())
    listed = ctx.call('observer', 'ListObjectVersions', 'versioned', key,
                      lambda: ctx.observer.list_versions('versioned', key))
    if ctx.observation(listed, 'the observer lists the key'):
        versions, markers = versions_of(listed.value, ctx.physical(key))
        ctx.check('the observer lists one version, the original, and no marker',
                  len(versions) == 1 and not markers, f'{len(versions)} versions, {len(markers)} markers')


def h04(ctx):
    same_key, other_key = receipt_key('go1-25', op(401)), receipt_key('go1-25', op(402))
    same = receipt('go1-25', op(401))
    mine, theirs = receipt('go1-25', op(402)), receipt('go1-25', op(402), variant=1)
    for label, key, record, interleaved, expected in (
            ('same bytes', same_key, same, encode_receipt(same), 'ALREADY_PRESENT'),
            ('other bytes', other_key, mine, encode_receipt(theirs), 'RecordConflict')):
        interleaving = []
        proxy = ctx.counting('versioned', before_put=lambda k, body, data=interleaved, seen=interleaving: seen.append(
            ctx.call('observer', 'PutObject (If-None-Match)', 'versioned', k,
                     lambda: ctx.observer.put_if_absent('versioned', k, data))))
        result = ctx.call('adapter:versioned', 'S3TerminalReceipts.create', 'versioned', key,
                          lambda: S3TerminalReceipts(proxy).create(record))
        ctx.check(f'{label}: the interleaved observer write is accepted',
                  len(interleaving) == 1 and interleaving[0].error is None,
                  interleaving[0].describe() if interleaving else 'not made')
        if expected == 'ALREADY_PRESENT':
            ok = result.value is CreateOutcome.ALREADY_PRESENT
        else:
            ok = raised(result, RecordConflict)
        ctx.check(f'{label}: create gives {expected} after the interleaved observer write', ok, result.describe())
        ctx.check(f'{label}: exactly one put_if_absent of the adapter', proxy.put_if_absent_calls == 1,
                  f'{proxy.put_if_absent_calls} calls')


def h05(ctx):
    key, fresh = receipt_key('java21', op(501)), receipt_key('java21', op(502))
    versioned = ctx.transport('versioned')
    first = ctx.call('driver:versioned', 'put_if_absent', 'versioned', key,
                     lambda: versioned.put_if_absent(key, encode_receipt(receipt('java21', op(501)))))
    ctx.check('put_if_absent (V1 of the key) is accepted', first.error is None, first.describe())
    marker = ctx.call('observer', 'DeleteObject', 'versioned', key, lambda: ctx.observer.delete('versioned', key))
    ctx.check('the observer creates a delete marker', marker.error is None and marker.value.get('DeleteMarker') is True,
              marker.describe())
    second = ctx.call('driver:versioned', 'put_if_absent', 'versioned', key,
                      lambda: versioned.put_if_absent(key, encode_receipt(receipt('java21', op(501), variant=1))))
    ctx.check('put_if_absent over the current marker succeeds with a new versionId',
              second.error is None and isinstance(second.value, str) and second.value not in ('', first.value),
              second.describe())
    listed = ctx.call('observer', 'ListObjectVersions', 'versioned', key,
                      lambda: ctx.observer.list_versions('versioned', key))
    if ctx.observation(listed, 'the observer lists the key'):
        versions, markers = versions_of(listed.value, ctx.physical(key))
        ctx.check('the listing shows the new version, the marker and V1',
                  sorted(versions) == sorted([first.value, second.value]) and len(markers) == 1,
                  f'{len(versions)} versions, {len(markers)} markers')
    read = ctx.call('adapter:versioned', 'S3TerminalReceipts.read', 'versioned', key,
                    lambda: S3TerminalReceipts(versioned).read(DEV, UnitId('java21'), op(501)))
    ctx.check('read gives RecordIntegrityError', raised(read, RecordIntegrityError), read.describe())
    arranged = ctx.call('driver:versioned', 'put_if_absent', 'versioned', fresh,
                        lambda: versioned.put_if_absent(fresh, encode_receipt(receipt('java21', op(502)))))
    hidden = ctx.call('observer', 'DeleteObject', 'versioned', fresh, lambda: ctx.observer.delete('versioned', fresh))
    ctx.check('the new key holds one version and one marker', arranged.error is None and hidden.error is None)
    counted = ctx.counting('versioned')
    create = ctx.call('adapter:versioned', 'S3TerminalReceipts.create', 'versioned', fresh,
                      lambda: S3TerminalReceipts(counted).create(receipt('java21', op(502), variant=2)))
    ctx.check('create over version and marker gives RecordIntegrityError', raised(create, RecordIntegrityError),
              create.describe())
    ctx.check('that create sends no put_if_absent', counted.put_if_absent_calls == 0)


def h06(ctx):
    versioned = ctx.transport('versioned')
    receipt_target, evidence_target = receipt_key('java25', op(601)), evidence_key('java25', op(601))
    bodies = {receipt_target: encode_receipt(receipt('java25', op(601))),
              evidence_target: encode_evidence(evidence('java25', op(601)))}
    for key, body in bodies.items():
        put = ctx.call('driver:versioned', 'put', 'versioned', key, lambda k=key, b=body: versioned.put(k, b))
        ctx.check(f"unconditional put on {key.split('/')[2]} is StorageError(403, 'AccessDenied')",
                  storage(put, 403, 'AccessDenied'), put.describe())
        if isinstance(put.error, StorageError):
            ctx.fact(f"denied_message_{key.split('/')[2]}", ctx.mask(put.error.message))
        listed = ctx.call('observer', 'ListObjectVersions', 'versioned', key,
                          lambda k=key: ctx.observer.list_versions('versioned', k))
        if ctx.observation(listed, f"the observer lists the {key.split('/')[2]} key"):
            versions, markers = versions_of(listed.value, ctx.physical(key))
            ctx.check(f"the observer lists nothing at the {key.split('/')[2]} key", not versions and not markers)
    control_key = state_key('dotnet10-dev')
    control = ctx.call('driver:versioned', 'put', 'versioned', control_key,
                       lambda: versioned.put(control_key, encode_state(state_s1('dotnet10-dev'))))
    ctx.check('the control put on a state key returns a versionId',
              control.error is None and isinstance(control.value, str) and control.value != '', control.describe())


def h07(ctx):
    paged = ctx.transport('versioned_paged')
    versioned = ctx.transport('versioned')
    records = [receipt('nodejs22', op(run)) for run in (701, 702, 703)]
    for record in records:
        created = ctx.call('adapter:versioned', 'S3TerminalReceipts.create', 'versioned',
                           receipt_key('nodejs22', record.op_id),
                           lambda r=record: S3TerminalReceipts(versioned).create(r))
        ctx.check(f'create {record.op_id} is CREATED', created.value is CreateOutcome.CREATED, created.describe())
    history = ctx.call('adapter:versioned_paged', 'S3TerminalReceipts.history', 'versioned',
                       receipts_prefix('nodejs22'), lambda: S3TerminalReceipts(paged).history(DEV, UnitId('nodejs22')))
    ctx.check('history (max_keys=1) has the three receipts', history.value == tuple(records), history.describe())
    pages = ctx.walk('versioned_paged', 'versioned', receipts_prefix('nodejs22'))
    ctx.check('page by page: every truncated page has both markers, the final page none', pages.markers_ok,
              pages.describe())
    ctx.check('page by page: three pages of one receipt each', pages.sizes == [1, 1, 1], pages.describe())
    key = state_key('go1-25')
    for label, state in (('write 1', state_s1('go1-25')), ('write 2', state_s2('go1-25'))):
        put = ctx.call('driver:versioned', 'put', 'versioned', key,
                       lambda s=state: versioned.put(key, encode_state(s)))
        ctx.check(f'state {label} is accepted', put.error is None, put.describe())
    marker = ctx.call('observer', 'DeleteObject', 'versioned', key, lambda: ctx.observer.delete('versioned', key))
    ctx.check('the observer creates a delete marker', marker.error is None, marker.describe())
    state_pages = ctx.walk('versioned_paged', 'versioned', key)
    ctx.check('the three versions of one key come in different pages', state_pages.sizes == [1, 1, 1]
              and state_pages.markers_ok, state_pages.describe())


def h08(ctx):
    key, artifact = state_key('go1-25-dev'), 'go1-25-dev'
    states = S3UnitStates(ctx.transport('versioned'))
    written = ctx.call('adapter:versioned', 'S3UnitStates.write', 'versioned', key,
                       lambda: states.write(state_s1(artifact)))
    ctx.check('S3UnitStates.write is confirmed', written.error is None, written.describe())
    marker = ctx.call('observer', 'DeleteObject', 'versioned', key, lambda: ctx.observer.delete('versioned', key))
    ctx.check('the observer creates a delete marker', marker.error is None, marker.describe())
    get = ctx.call('driver:versioned', 'get', 'versioned', key, lambda: ctx.transport('versioned').get(key))
    ctx.check('get of the current marker is StorageError(404, ...)', storage(get, 404), get.describe())
    seen = ctx.call('observer', 'GetObject', 'versioned', key, lambda: ctx.observer.get('versioned', key))
    # The observation of the contract is a negative answer: the 404 of the marker, with or without a body.
    # Any other refusal (a 403, say) is not that observation.
    ctx.check('the observer reads the marker and gets a 404', storage(seen, 404), seen.describe())
    if storage(seen, 404):
        ctx.fact('delete_marker_header', seen.headers.get('x-amz-delete-marker'))
    read = ctx.call('adapter:versioned', 'S3UnitStates.read', 'versioned', key, lambda: states.read(DEV, artifact))
    if storage(get, 404, 'NoSuchKey'):
        ctx.fact('code', 'NoSuchKey')
        ctx.check('read gives None with NoSuchKey', read.error is None and read.value is None, read.describe())
    elif storage(get, 404, '404'):
        ctx.fact('code', '404')
        ctx.check("read gives Indeterminate with '404'", raised(read, Indeterminate), read.describe())
        ctx.observed("the code is '404' without a body: CL-07 A.4 needs the integrator's correction")
    elif storage(get, 404):
        ctx.fact('code', ctx.mask(get.error.code))
        ctx.observed('another 404 code')


def h09(ctx):
    key = state_key('java21')
    versioned = ctx.transport('versioned')
    put = ctx.call('driver:versioned', 'put', 'versioned', key,
                   lambda: versioned.put(key, encode_state(state_s1('java21'))))
    marker = ctx.call('observer', 'DeleteObject', 'versioned', key, lambda: ctx.observer.delete('versioned', key))
    ctx.check('the arrangement holds a version and a marker with a versionId',
              put.error is None and marker.error is None and isinstance(marker.value.get('VersionId'), str),
              marker.describe())
    if marker.error is None and isinstance(marker.value.get('VersionId'), str):
        version_id = marker.value['VersionId']
        get = ctx.call('driver:versioned', 'get_version', 'versioned', key,
                       lambda: versioned.get_version(key, version_id))
        ctx.check('get_version of the marker is StorageError(405, ...)', storage(get, 405), get.describe())
        if storage(get, 405):
            ctx.fact('code', ctx.mask(get.error.code))
            if get.error.code != 'MethodNotAllowed':
                ctx.observed('405 with another code than MethodNotAllowed')


def h10(ctx):
    unversioned, paged = ctx.transport('unversioned'), ctx.transport('unversioned_paged')
    key_a = state_key('nodejs22-dev')
    put = ctx.call('driver:unversioned', 'put', 'unversioned', key_a,
                   lambda: unversioned.put(key_a, encode_state(tokened_state('nodejs22-dev', ctx.token))))
    ctx.check('(a) the put is accepted', put.error is None, put.describe())
    if put.error is None:
        ctx.fact('a_version_id', put.value)
        if put.value is not None:
            ctx.observed('(a) the unversioned put returned a VersionId')
    record = receipt('python3-13', op(1001), token=ctx.token)
    created = ctx.call('adapter:unversioned', 'S3TerminalReceipts.create', 'unversioned',
                       receipt_key('python3-13', op(1001)), lambda: S3TerminalReceipts(unversioned).create(record))
    ctx.check('(b) create gives RecordIntegrityError with write_accepted=True',
              raised(created, RecordIntegrityError) and 'write_accepted=True' in str(created.error), created.describe())
    for artifact in ('nodejs24', 'nodejs24-dev'):
        written = ctx.call('driver:unversioned', 'put', 'unversioned', state_key(artifact),
                           lambda a=artifact: unversioned.put(state_key(a),
                                                              encode_state(tokened_state(a, ctx.token))))
        ctx.check(f'(c) the put of {artifact} is accepted', written.error is None, written.describe())
    pages = ctx.walk('unversioned_paged', 'unversioned', 'v2/DEV/state/nodejs24')
    ctx.check('(c) two pages of one key each, the continuation reaching page 2', pages.sizes == [1, 1]
              and pages.markers_ok, pages.describe())
    if pages.first_markers is not None:
        ctx.fact('c_next_version_id_marker', pages.first_markers[1])
        if pages.first_markers[1] != 'null':
            ctx.observed("(c) NextVersionIdMarker of page 1 is not 'null'")
    states = S3UnitStates(unversioned)
    key_d = state_key('python3-13')
    written = ctx.call('adapter:unversioned', 'S3UnitStates.write', 'unversioned', key_d,
                       lambda: states.write(tokened_state('python3-13', ctx.token)))
    ctx.check('(d) S3UnitStates.write is confirmed', written.error is None, written.describe())


def h11(ctx):
    """Outside runs/<window>/: what the role may and may not do (owner's decision 2026-11-07).

    TS-1 (CL-10 §4.8) grants s3:ListBucket/s3:ListBucketVersions on the whole bucket and no
    s3:GetObject/PutObject/DeleteObject outside runs/*. By the documented S3 semantics
    (GetObject and HeadObject: 404 with s3:ListBucket, 403 without, to avoid disclosing existence),
    the run keeps two results apart, and never reads the first as the second:

    - observed absence of the object: a read of an ABSENT key answers 404 (adapter None). Mechanism:
      s3:ListBucket lets S3 say the key is absent. It does NOT prove that a read outside runs/ is
      denied; a present key would be needed for that.
    - demonstrated denial of access: a 403 (adapter AccessDenied). For a READ this needs a key that
      exists outside runs/, which TS-1 cannot create and this run must not create; so the read-denial
      guarantee is declared not demonstrated unless the read itself met a present key with a 403. For
      a WRITE the policy denies it with 403 and stores nothing, so the write-denial counterproof needs
      no preexisting object.

    A 403 is never fabricated, ListBucket is never removed and no policy is weakened: the run only
    records what S3 answered to the real role.
    """
    outside = ctx.transport('outside')
    key = state_key('go1-26')

    # 1. Read outside runs/ of a key this run never wrote: record the status and the code observed.
    read = ctx.call('adapter:outside', 'S3UnitStates.read', 'versioned', key,
                    lambda: S3UnitStates(outside).read(DEV, 'go1-26'), outside_prefix=True)
    cause = read.error.__cause__ if read.error is not None else None
    read_status = cause.status if isinstance(cause, StorageError) else read.status
    read_code = cause.code if isinstance(cause, StorageError) else None
    ctx.fact('read_status', read_status)
    ctx.fact('read_code', ctx.mask(read_code) if read_code else None)
    observed_absence = read.error is None and read.value is None and read_status == 404
    demonstrated_denial = (isinstance(cause, StorageError) and cause.status == 403
                           and cause.code == 'AccessDenied' and raised(read, AccessDenied))
    # The read must land in exactly one of the two contracted outcomes, never a third.
    ctx.check('the read outside runs/ is observed absence (404 -> adapter None) or demonstrated denial '
              '(403 -> AccessDenied), and never a third outcome', observed_absence != demonstrated_denial
              and (observed_absence or demonstrated_denial), read.describe())
    if observed_absence:
        ctx.fact('read_result', 'absence_observed')
        ctx.observed('404 outside runs/: absence of the object observed, not a proof of read denial '
                     '(s3:ListBucket on the whole bucket, CL-10 §4.8)')
    elif demonstrated_denial:
        ctx.fact('read_result', 'denial_demonstrated')

    # 2. The read-denial guarantee. A 403 proof of read denial needs a key that exists outside runs/;
    #    TS-1 does not grant creating it and this run does not create it, so unless the read above was
    #    itself a 403 on a present key, the guarantee stays not demonstrated, with the reason.
    if demonstrated_denial:
        ctx.fact('read_denial', 'demonstrated')
    else:
        ctx.fact('read_denial', 'not_demonstrated')
        ctx.fact('read_denial_reason', 'needs a preexisting object outside runs/; TS-1 does not grant '
                 'it and this run does not create it (owner 2026-11-07)')
        ctx.observed('read denial outside runs/ not demonstrated: it needs a preexisting object there')

    # 3. Write-denial counterproof. A conditional write outside runs/ is refused by the policy (no
    #    s3:PutObject there) and stores nothing. A success would mean the policy allows a write
    #    outside runs/: a finding, so the scenario fails.
    write = ctx.call('driver:outside', 'put_if_absent', 'versioned', key,
                     lambda: outside.put_if_absent(key, b'{}'), outside_prefix=True)
    w_status = write.error.status if isinstance(write.error, StorageError) else write.status
    ctx.fact('write_status', w_status)
    write_denied = isinstance(write.error, StorageError) and write.error.status == 403 \
        and write.error.code == 'AccessDenied'
    ctx.check('a write outside runs/ is denied by the policy (403 AccessDenied) and stores nothing; a '
              'success would be a finding', write_denied, write.describe())
    if write_denied:
        ctx.fact('write_denial', 'demonstrated')

    # 4. Record the listing outside runs/: s3:ListBucketVersions is bucket-wide, so it answers 200.
    listing = ctx.call('driver:outside', 'list_versions', 'versioned', 'v2/',
                       lambda: outside.list_versions('v2/', None, None), outside_prefix=True)
    if listing.error is None:
        ctx.fact('outside_listing_entries', len(listing.value.entries))
    else:
        ctx.fact('outside_listing_error', listing.describe())


def h12(ctx):
    read = ctx.call('adapter:versioned', 'S3UnitStates.read', 'versioned', state_key('java21-dev'),
                    lambda: S3UnitStates(ctx.transport('versioned')).read(DEV, 'java21-dev'))
    ctx.check('a state never written reads as None (404 NoSuchKey with s3:ListBucket); a 403 is a CL-10 finding',
              read.error is None and read.value is None, read.describe())


def h13(ctx):
    read = ctx.call('adapter:wrong_owner', 'S3UnitStates.read', 'versioned', state_key('java25'),
                    lambda: S3UnitStates(ctx.transport('wrong_owner')).read(DEV, 'java25'), wrong_owner=True)
    cause = read.error.__cause__ if read.error is not None else None
    ctx.check("the read with the wrong expected owner is StorageError(403, 'AccessDenied')",
              isinstance(cause, StorageError) and cause.status == 403 and cause.code == 'AccessDenied',
              read.describe())
    ctx.check('the adapter gives AccessDenied', raised(read, AccessDenied), read.describe())


def h14(ctx):
    key = state_key('go1-26')
    states = S3UnitStates(ctx.transport('versioned'))
    for label, state, digest in (('S1', state_s1('go1-26'), S1_SHA256), ('S2', state_s2('go1-26'), S2_SHA256)):
        ctx.check(f'{label} is the vector of CL-07', ctx.sha256(encode_state(state)) == digest)
        written = ctx.call('adapter:versioned', 'S3UnitStates.write', 'versioned', key, lambda s=state: states.write(s))
        ctx.check(f'write({label}) is confirmed', written.error is None, written.describe())
        read = ctx.call('adapter:versioned', 'S3UnitStates.read', 'versioned', key, lambda: states.read(DEV, 'go1-26'))
        ctx.check(f'read gives {label}', read.value == state, read.describe())
    listed = ctx.call('observer', 'ListObjectVersions', 'versioned', key,
                      lambda: ctx.observer.list_versions('versioned', key))
    if ctx.observation(listed, 'the observer lists the key'):
        versions, markers = versions_of(listed.value, ctx.physical(key))
        ctx.check('the observer lists two versions on the key', len(versions) == 2 and not markers,
                  f'{len(versions)} versions, {len(markers)} markers')


def h15(ctx):
    key = state_key('java25-dev')
    body = encode_state(state_s1('java25-dev'))
    expected = ctx.checksum(body)
    put = ctx.call('driver:versioned', 'put', 'versioned', key, lambda: ctx.transport('versioned').put(key, body))
    ctx.check('the write with ChecksumSHA256 is accepted', put.error is None, put.describe())
    get = ctx.call('driver:versioned', 'get', 'versioned', key, lambda: ctx.transport('versioned').get(key))
    ctx.check('the get concludes with the written bytes', get.error is None and get.value == body, get.describe())
    seen = ctx.call('observer', 'GetObject', 'versioned', key, lambda: ctx.observer.get('versioned', key))
    # A read that failed shows nothing about the header: only a successful read can be OBSERVADO for its absence.
    if ctx.observation(seen, 'the observer reads the key'):
        header = seen.headers.get('x-amz-checksum-sha256')
        ctx.fact('x_amz_checksum_sha256', 'absent' if header is None else 'equal' if header == expected
                 else 'different')
        if header is None:
            ctx.observed('no x-amz-checksum-sha256 on the read: the validation on read is not active')
        else:
            ctx.check('x-amz-checksum-sha256 is the SHA-256 of the bytes, in base64', header == expected)


def h16(ctx):
    key = state_key('nodejs22')
    read = ctx.call('driver:other_region', 'get', 'versioned', key, lambda: ctx.transport('other_region').get(key),
                    other_region=True)
    ctx.check('exactly one send', read.sends == 1, f'{read.sends} sends')
    redirect = storage(read, 301, 'PermanentRedirect') or storage(read, 400, 'AuthorizationHeaderMalformed')
    ctx.check("StorageError 301 PermanentRedirect or 400 AuthorizationHeaderMalformed; a 403 is a CL-10 finding",
              redirect, read.describe())
    if isinstance(read.error, StorageError):
        ctx.fact('status_code', f'{read.error.status} {ctx.mask(read.error.code)}')


def h17(ctx):  # pragma: no cover - never run in slice 1
    raise AssertionError('H-17 runs only with an explicit authorization, which slice 1 does not offer')


def _key(bucket, logical, prefix=False, outside=False):
    return Key(bucket, logical, prefix, outside)


SCENARIOS = (
    Scenario('H-01', 'first: a state write and list_versions of the key without max_keys', ('LST-05', 'DSG-03'),
             'final page with both markers None; the observer records omitted or empty Next*',
             (_key('versioned', state_key('dotnet10')),), ('versioned',),
             ('driver:versioned PutObject', 'driver:versioned ListObjectVersions', 'observer ListObjectVersions'), h01),
    Scenario('H-02', 'S3TerminalReceipts create(V1), read, create again, history', ('KI-03 #1', 'PUT-04', 'GET-06'),
             'CREATED; V1; ALREADY_PRESENT with no put_if_absent; (V1,)',
             (_key('versioned', receipt_key('go1-26', V1_OP)), _key('versioned', receipts_prefix('go1-26'), True)),
             ('versioned',),
             ('driver:versioned PutObject', 'driver:versioned GetObject', 'driver:versioned ListObjectVersions'), h02),
    Scenario('H-03', 'put_if_absent of the driver on the key of H-02 with other bytes', ('KI-03 #1',),
             "StorageError(412, 'PreconditionFailed'); one version listed, the original",
             (_key('versioned', receipt_key('go1-26', V1_OP)),), ('versioned',),
             ('driver:versioned PutObject', 'observer ListObjectVersions'), h03),
    Scenario('H-04', 'create with a controlled interleaving of a conditional observer write',
             ('G2 §8.1 item 5, step 4',), 'ALREADY_PRESENT (same bytes) and RecordConflict (other bytes); one '
             'put_if_absent of the adapter per call',
             (_key('versioned', receipt_key('go1-25', op(401))), _key('versioned', receipt_key('go1-25', op(402)))),
             ('versioned',),
             ('driver:versioned PutObject', 'driver:versioned GetObject', 'driver:versioned ListObjectVersions',
              'observer PutObject'), h04),
    Scenario('H-05', 'conditional PUT over a current delete marker; read and create over version and marker',
             ('KI-03 #2', 'KI-04 §3'), '200 with a new versionId; versions and marker listed; read and create give '
             'RecordIntegrityError, the create with no put_if_absent',
             (_key('versioned', receipt_key('java21', op(501))), _key('versioned', receipt_key('java21', op(502)))),
             ('versioned',),
             ('driver:versioned PutObject', 'driver:versioned GetObject', 'driver:versioned ListObjectVersions',
              'observer DeleteObject', 'observer ListObjectVersions'), h05),
    Scenario('H-06', 'unconditional put of the driver on a receipt and an evidence key; control on a state key',
             ('D-A6', 'SRV-02', 'S3-01', 'S3-02'), "StorageError(403, 'AccessDenied') twice, nothing listed; the "
             'control returns a versionId',
             (_key('versioned', receipt_key('java25', op(601))), _key('versioned', evidence_key('java25', op(601))),
              _key('versioned', state_key('dotnet10-dev'))), ('versioned',),
             ('driver:versioned PutObject', 'observer ListObjectVersions'), h06),
    Scenario('H-07', 'pagination with max_keys=1: three receipts and history; a state key with two versions and a '
             'marker', ('LST-02', 'LST-05', 'B-CL06-1'), 'history with three receipts; truncated pages with both '
             'markers, the final page none; versions of one key in different pages',
             tuple(_key('versioned', receipt_key('nodejs22', op(run))) for run in (701, 702, 703))
             + (_key('versioned', receipts_prefix('nodejs22'), True), _key('versioned', state_key('go1-25'))),
             ('versioned', 'versioned_paged'),
             ('driver:versioned PutObject', 'driver:versioned GetObject', 'driver:versioned ListObjectVersions',
              'driver:versioned_paged GetObject', 'driver:versioned_paged ListObjectVersions',
              'observer DeleteObject'), h07),
    Scenario('H-08', 'current read of a delete marker', ('GET-02', 'CL-07 A.4'),
             "StorageError(404, ...): NoSuchKey [P] and read None, or '404' and read Indeterminate",
             (_key('versioned', state_key('go1-25-dev')),), ('versioned',),
             ('driver:versioned PutObject', 'driver:versioned GetObject', 'observer DeleteObject',
              'observer GetObject'), h08),
    Scenario('H-09', 'get_version of the driver with the versionId of a delete marker', ('GET-03', 'KI-03 #4'),
             'StorageError(405, ...); MethodNotAllowed [P]', (_key('versioned', state_key('java21')),),
             ('versioned',),
             ('driver:versioned PutObject', 'driver:versioned GetObject', 'observer DeleteObject'), h09),
    Scenario('H-10', 'unversioned bucket: put, create, listing with max_keys=1, S3UnitStates.write',
             ('PUT-03', 'LST-04', 'KI-03 #5'), "(a) VersionId None [P]; (b) RecordIntegrityError with "
             "write_accepted=True; (c) NextVersionIdMarker 'null' and page 2 [P]; (d) confirmed",
             (_key('unversioned', state_key('nodejs22-dev')), _key('unversioned', receipt_key('python3-13', op(1001))),
              _key('unversioned', state_key('nodejs24')), _key('unversioned', state_key('nodejs24-dev')),
              _key('unversioned', 'v2/DEV/state/nodejs24', True), _key('unversioned', state_key('python3-13'))),
             ('unversioned', 'unversioned_paged'),
             ('driver:unversioned PutObject', 'driver:unversioned GetObject', 'driver:unversioned ListObjectVersions',
              'driver:unversioned_paged ListObjectVersions'), h10),
    Scenario('H-11', 'outside runs/ with the real role: absence observed on a read, write denial '
             'demonstrated, read denial declared not demonstrated', ('GET-04', 'KI-03 #3'),
             'a read of an absent key outside runs/ is observed absence (404 -> None), never read '
             'denial; a write outside runs/ is denied (403 AccessDenied) and stores nothing; read '
             'denial not demonstrated without a preexisting object; list_versions outside runs/ recorded',
             (_key('versioned', state_key('go1-26'), outside=True), _key('versioned', 'v2/', True, outside=True)),
             ('outside',),
             ('driver:outside GetObject', 'driver:outside PutObject', 'driver:outside ListObjectVersions'), h11),
    Scenario('H-12', 'absent key with the exact role: a state never written under runs/<window>/',
             ('GET-04', 'S3-03', 'S3-04'), 'None (404 NoSuchKey with s3:ListBucket); a 403 is FAIL',
             (_key('versioned', state_key('java21-dev')),), ('versioned',),
             ('driver:versioned GetObject',), h12),
    Scenario('H-13', 'wrong expected owner: a driver with expected_owner 000000000000', ('SRV-07',),
             "StorageError(403, 'AccessDenied'); AccessDenied", (_key('versioned', state_key('java25')),),
             ('wrong_owner',),
             ('driver:wrong_owner GetObject',), h13),
    Scenario('H-14', 'read after write: write(S1), read, write(S2), read', ('CL-07 A.5', 'SRV-01'),
             'S1 then S2; two versions listed', (_key('versioned', state_key('go1-26')),), ('versioned',),
             ('driver:versioned PutObject', 'driver:versioned GetObject', 'observer ListObjectVersions'), h14),
    Scenario('H-15', 'checksum: a write of the driver with ChecksumSHA256 and a get', ('CKS-03', 'CKS-05', 'CKS-07'),
             'the get concludes; x-amz-checksum-sha256 is the SHA-256 in base64 [P]; without it, OBSERVADO',
             (_key('versioned', state_key('java25-dev')),), ('versioned',),
             ('driver:versioned PutObject', 'driver:versioned GetObject', 'observer GetObject'), h15),
    Scenario('H-16', 'wrong region: a driver in us-east-2 reads a key under runs/<window>/',
             ('RTY-06', 'RTY-11', 'D-A9'), 'one send and StorageError 301 PermanentRedirect [P] or 400 '
             'AuthorizationHeaderMalformed [P]; 403 or a second send is FAIL',
             (_key('versioned', state_key('nodejs22')),), ('other_region',),
             ('driver:other_region GetObject',), h16),
    Scenario('H-17', 'optional: a signed read over plain HTTP (OD-4)', ('SRV-06',),
             'never run in slice 1: the workflow offers no authorization; NAO_EXECUTADO', (), (),
             (), h17),
)
BY_ID = {scenario.id: scenario for scenario in SCENARIOS}
REQUIRED = tuple(scenario.id for scenario in SCENARIOS if scenario.id != 'H-17')


# -- CL-11 §9.7: the hypotheses and the scenario that decides each ----------------------------------
# A hypothesis without ``fact`` or ``facts`` is decided by the results of its scenarios: all PASS or OBSERVADO,
# CONFIRMADA_HOSPEDADA; any FAIL, DIVERGENTE; otherwise NAO_EXERCITADA. One with ``fact`` is decided by
# the observed value against ``expected``; ``facts`` requires all named facts to match, once the scenario
# concluded. A missing fact is not an observed None.

# What H-10 shows for the premises about null: five different keys, each written once, in a bucket that was
# never versioned (not one with versioning suspended). The rest of the premises is not observed (F2).
H10_NULL_FACTS = (('a_version_id', None), ('c_next_version_id_marker', 'null'))
H10_NOT_OBSERVED = ('the replacement of a key by a second write (no key is written twice)',
                    'versioning suspended (the bucket was never versioned)', 'that null fixes nothing')

HYPOTHESES = (
    {'id': 'KI-03 #1', 'origin': 'KI-03, premise 1', 'statement': 'PutObject with If-None-Match: * gives 412 over a '
     'live current version; the first to complete wins', 'scenarios': ('H-02', 'H-03', 'H-04')},
    {'id': 'KI-03 #2', 'origin': 'KI-03, premise 2 (documented in KI-04 §5)', 'statement': 'a conditional PUT over '
     'a current delete marker succeeds', 'scenarios': ('H-05',)},
    {'id': 'KI-03 #3', 'origin': 'KI-03, premise 3', 'statement': 'GET gives 404 only with s3:ListBucket, else 403; '
     '403 is never absence', 'scenarios': ('H-11', 'H-12')},
    {'id': 'KI-03 #4', 'origin': 'KI-03, premise 4', 'statement': 'GET of the versionId of a delete marker gives 405',
     'scenarios': ('H-09',)},
    {'id': 'KI-03 #5', 'origin': 'KI-03, premise 5', 'statement': 'H-10, in a bucket that was never versioned: the '
     'put returns no VersionId and the listing marker of page 1 is null',
     'facts': ('H-10', H10_NULL_FACTS), 'not_observed': H10_NOT_OBSERVED, 'scenarios': ('H-10',)},
    {'id': 'KI-03 #7', 'origin': 'KI-03, premise 7, by analogy with ListObjectVersions', 'statement': 'pages are '
     'truncated with a continuation and never silently partial', 'scenarios': ('H-07',)},
    {'id': 'KI-04 §5 412/409', 'origin': 'KI-04 §5, documented', 'statement': '412 on a conditional create over a '
     'live current version; 409 on a concurrent conflict (the 409 is not exercised: U-03)',
     'scenarios': ('H-03', 'H-04')},
    {'id': 'KI-04 §5 delete marker', 'origin': 'KI-04 §5, documented', 'statement': 'a conditional create over a '
     'current delete marker succeeds', 'scenarios': ('H-05',)},
    {'id': 'KI-04 §5 404/403/405', 'origin': 'KI-04 §5, documented', 'statement': '404 with ListBucket and 403 '
     'without; 403 is not absence; 405 for the versionId of a delete marker', 'scenarios': ('H-08', 'H-09', 'H-11',
                                                                                             'H-12')},
    {'id': 'KI-04 §5 null', 'origin': 'KI-04 §5, documented', 'statement': 'H-10, in a bucket that was never '
     'versioned: the null of the put and of the listing', 'facts': ('H-10', H10_NULL_FACTS),
     'not_observed': H10_NOT_OBSERVED, 'scenarios': ('H-10',)},
    {'id': 'KI-04 §5 ListObjectVersions', 'origin': 'KI-04 §5, documented', 'statement': 'prefix, max-keys, both '
     'markers, IsTruncated and the Next markers; versions and delete markers listed',
     'scenarios': ('H-01', 'H-07', 'H-10')},
    {'id': 'LST-05 [P]', 'origin': 'CL-11 §15, [P]', 'statement': 'the final page omits the Next elements',
     'fact': ('H-01', 'final_page_next_markers'), 'expected': 'omitted'},
    {'id': 'LST-04 [P]', 'origin': 'CL-11 §15, [P]', 'statement': "NextVersionIdMarker is 'null' in an unversioned "
     'bucket', 'fact': ('H-10', 'c_next_version_id_marker'), 'expected': 'null'},
    {'id': 'PUT-03 [P]', 'origin': 'CL-11 §15, [P]', 'statement': 'an unversioned bucket returns no VersionId',
     'fact': ('H-10', 'a_version_id'), 'expected': None},
    {'id': 'GET-02 [P]', 'origin': 'CL-11 §15, [P]', 'statement': 'the current read of a delete marker is 404 '
     'NoSuchKey', 'fact': ('H-08', 'code'), 'expected': 'NoSuchKey'},
    {'id': 'GET-03 [P]', 'origin': 'CL-11 §15, [P]', 'statement': 'the read of the versionId of a delete marker is '
     '405 MethodNotAllowed', 'fact': ('H-09', 'code'), 'expected': 'MethodNotAllowed'},
    {'id': 'CKS [P]', 'origin': 'CL-11 §9.6 H-15, [P]', 'statement': 'the read returns x-amz-checksum-sha256 equal '
     'to the SHA-256 of the bytes', 'fact': ('H-15', 'x_amz_checksum_sha256'), 'expected': 'equal'},
    {'id': 'CKS-07 [N]', 'origin': 'CL-11 §15, [N]; U-09', 'statement': 'checksums with conditional writes and '
     'Expect: 100-continue work in the real format', 'scenarios': ('H-02', 'H-03', 'H-15')},
    {'id': 'S3-04 [N]', 'origin': 'CL-11 §15, [N]; U-07', 'statement': 'with the real policy, an absent key under '
     'runs/ answers 404, not 403', 'scenarios': ('H-12',)},
    {'id': 'H-06 [N]', 'origin': 'CL-11 §9.6 H-06, [N]', 'statement': 'the bucket policy refuses an unconditional '
     'put on receipts and evidence with 403', 'scenarios': ('H-06',)},
    {'id': 'H-16 [P]', 'origin': 'CL-11 §9.6 H-16, [P]', 'statement': 'a read in us-east-2 gives 301 '
     'PermanentRedirect or 400 AuthorizationHeaderMalformed, in one send', 'scenarios': ('H-16',)},
    {'id': 'DSG-03 [N]', 'origin': 'CL-11 §15, [N]', 'statement': 'the gaps of the reference mapping left to KI-08 '
     'are observed', 'scenarios': REQUIRED},
)


def _h10_observed(result, facts):
    """Describe the recorded values, including missing evidence, without asserting the expected values."""
    parts = [f'H-10 result={result}']
    if result in (PASS, OBSERVADO):
        parts.append('five different keys of a never-versioned bucket, each written once')
    else:
        parts.append('no completed H-10 observation')
    for name, _ in H10_NULL_FACTS:
        parts.append(f'{name}={facts[name]!r}' if name in facts else f'{name}: not observed')
    return '; '.join(parts)


def classify(results: dict, facts: dict) -> list:
    """CL-11 §9.7: one row per hypothesis, with the scenarios that decide it."""
    rows = []
    for item in HYPOTHESES:
        if 'facts' in item:
            scenario, expected = item['facts']
            result = results.get(scenario, NAO_EXECUTADO)
            observed = facts.get(scenario, {})
            if result == FAIL:
                status = DIVERGENTE
            elif result not in (PASS, OBSERVADO):
                status = NAO_EXERCITADA
            elif any(name in observed and observed[name] != value for name, value in expected):
                status = DIVERGENTE
            elif all(name in observed for name, _ in expected):
                status = CONFIRMADA
            else:
                status = NAO_EXERCITADA
            decided_by = (scenario,)
        elif 'fact' in item:
            scenario, name = item['fact']
            result = results.get(scenario, NAO_EXECUTADO)
            if result == FAIL:
                status = DIVERGENTE
            elif result in (PASS, OBSERVADO) and name in facts.get(scenario, {}):
                status = CONFIRMADA if facts[scenario][name] == item['expected'] else DIVERGENTE
            else:
                status = NAO_EXERCITADA
            decided_by = (scenario,)
        else:
            decided_by = item['scenarios']
            seen = [results.get(scenario, NAO_EXECUTADO) for scenario in decided_by]
            if FAIL in seen:
                status = DIVERGENTE
            elif all(result in (PASS, OBSERVADO) for result in seen):
                status = CONFIRMADA
            else:
                status = NAO_EXERCITADA
        row = {'id': item['id'], 'origin': item['origin'], 'statement': item['statement'],
               'decided_by': list(decided_by), 'classification': status}
        if 'facts' in item:  # only the narrowed H-10 hypotheses; keep their unobserved premises separate
            row['observed'] = _h10_observed(result, observed)
            row['not_observed'] = list(item['not_observed'])
        rows.append(row)
    return rows


# -- CL-11 §10: what stays unverified ---------------------------------------------------------------
UNVERIFIED = (
    ('U-01', 'throttling (503 SlowDown) under real load', 'load is never induced', 'T-17, T-21', 'Indeterminate', ()),
    ('U-02', 'a response lost after an applied write', 'the network is not manipulated', 'T-24',
     'the use case reads again (A2-09)', ()),
    ('U-03', '409 races', 'real concurrency, optional (§9.11)', 'T-17', 'Indeterminate', ()),
    ('U-04', 'whether a write answered 5xx was applied', 'not observable', '-', 'Indeterminate', ()),
    ('U-05', "S3 errors without an XML body (code '404')", 'depends on the service', 'T-28', 'Indeterminate',
     ('H-08',)),  # OBSERVADO only when H-08 got the 404 without a body (F2)
    ('U-06', 'a corrupted IsTruncated without markers', 'limit of botocore (§5.4)', '-', 'declared residual risk', ()),
    ('U-07', 's3:ListBucket with a prefix condition and the 404 (S3-04)', 'depends on CL-10', '-',
     'AccessDenied, never None', ('H-12',)),
    ('U-08', 'propagation of the policy and of IAM after the apply', 'not documented (IAM-07)', '-',
     'an unexpected 403 is not repeated; another window', ()),
    ('U-09', 'Expect: 100-continue and checksums with a conditional write', 'not documented (CKS-07)', 'T-20',
     'Indeterminate', ('H-02', 'H-03', 'H-15')),
)


def unverified(results: dict, facts: dict) -> list:
    rows = []
    for ident, item, reason, offline, fallback, scenarios in UNVERIFIED:
        observed = scenarios and all(results.get(scenario) in (PASS, OBSERVADO) for scenario in scenarios)
        if ident == 'U-05':  # the case itself, not the result of the scenario: an error with no XML body
            observed = observed and facts.get('H-08', {}).get('code') == '404'
        if ident == 'U-04':
            status = 'PERMANENTE'
        elif ident == 'U-06':
            status = 'RISCO_RESIDUAL'
        else:
            status = 'OBSERVADO' if observed else 'NAO_EXERCITADO'
        rows.append({'id': ident, 'item': item, 'reason': reason, 'offline_coverage': offline,
                     'adapter_fallback': fallback, 'status': status, 'scenarios': list(scenarios)})
    return rows
