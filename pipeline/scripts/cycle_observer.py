"""Cycle observer (#179, KI-21): operational facts of one DEV cycle, read from GitHub, S3 and ECR.

A thin layer of facts, apart from the pure cores (the plan resolver and the cycle orchestrator):
it decides nothing, approves nothing and writes nothing operational. One cycle is one source build,
``r<run>-a<attempt>`` (the release id), its expected source SHA and its catalog units. For each unit
and each step (build, scan, publish, sign, register, consumer_smoke, approve, promote,
independent_read) the report carries what each service answered: runs and attempts with the SHA each
one ran at, jobs, records, receipts, events, states, image digests and platforms, the origin of every
value, the service times and the interval of each reading.

The approval observed is the one by policy (owner decisions D20 and D51): the runs of
``approve-policy-dev.yml`` and the approval record of the release. The consumer smoke is a step of
its own, between the record and the approval: the runs of ``consumer-smoke-dev.yml``, one unit for
each run. A run of either workflow is of this cycle only by the exact run name the workflow renders,
``consumer smoke DEV <unit> <release>`` and ``approve DEV Release <release> by policy``: a consumer
smoke run of another release or of another unit, and an approval of another release, are never
listed under a unit of this cycle. Not covered: the observer lists those runs with their status and
conclusion and does not open their artifacts, so it does not say that a consumer smoke passed on
every platform, which digests it consumed, nor which consumer smoke runs an approval was given; two
consumer smoke runs of one unit are two facts, and the observer does not choose between them; a run
whose release or unit was given in another form fails its own input check and is not listed. The
runs of the workflow of the human approver are no longer read. An approval record that mechanism
wrote is still read as the approval record of the release: the observer reads no approver from the
record, so it does not say which of the two mechanisms wrote it.

Reuse, not a second implementation. S3 and ECR are read through the existing adapters and drivers
(``S3ReleaseRecords``, ``S3TerminalReceipts``, ``S3UnitStates``, ``EcrIndexReader``,
``EcrImageRegistry``; ``drivers.sts``, ``drivers.s3``, ``drivers.ecr``). The per-call journal, the
read-only transport facade, the child-manifest check and the read classes are the ones of the
independent reading of #125 (``independent_read_dev.py``, loaded from this directory), and the guard
is ``health_collect_guard``. The GitHub pagination rule is the one of ``adapters/health_actions.py``.
What differs from #125 is the question: #125 verifies one finished promotion and stops at the first
missing record; a cycle is observed while it runs, so a confirmed absence is a fact here.

Read classes (per reading): FOUND; ABSENT_CONFIRMED (the service answered that the object does not
exist: S3 404 NoSuchKey of a current object, an empty version listing, ECR ImageNotFound of a digest
or of the ``stable`` tag, which holds while nothing archives images (CL-13 P-ARC), no run with the
label in a complete listing); ACCESS_DENIED (401/403); INCOMPLETE (a lost or cut GitHub answer, a
listing that changed or hit the 1,000 cap, the request budget); INDETERMINATE (anything else, a
GitHub 404 and 429 included: on a private repository a 404 does not prove absence). A fact carries
the class its port concluded (a lost S3 or ECR answer is INDETERMINATE there), and the journal keeps
the class of each request. A fact that could not be asked says NOT_READ and why. Nothing is presumed
from absence of evidence.

Identity binding. ``--identity role``: the caller must be the single pipeline role of the
configuration (``judge_identity`` MATCH), as in the workflows. ``--identity local``: an explicitly
named local profile of the same account; the report then says LOCAL_PRINCIPAL and
``proves_pipeline_role_permission`` false: a read that works for a local principal proves nothing
about the role. Either way the role and the local principal CAN WRITE; read-only is a property of
this code: the guard is installed before any client (default deny, before signing) and the facade
exposes reads only. Not covered: clients created before the guard, child processes, another SDK.

What an observation is not: an atomic snapshot (readings are sequential, each with its own interval,
and external writers can interleave); a signature or source verification; a promotion authorization.
``grants_promotion_authorization`` is always false. ``complete`` speaks of the collection, never of
the cycle: every reading concluded (FOUND or ABSENT_CONFIRMED). A cycle that stopped at its build is
a complete observation, and a complete observation of a finished cycle concludes nothing either: the
state of each step is in the facts, for whoever plans. A run is linked to the cycle by its id (build),
by a receipt ``op_id`` (promote) or by its run name, which is a label the workflow derives from its
inputs, not a proof; the report says which. DEV only; HOM and recovery are out of scope.

``permissions`` compares the text of ONE identity policy (the single inline of the role, read by the
owner: the role cannot read itself) with the actions and resources this observer uses. It does not
evaluate conditions, boundaries, SCP/RCP, session or resource policies, and it changes nothing: no
IAM call exists here. A statement is read against all a reading may touch: one bucket, one
repository, or every key under ``v2/DEV/<space>/`` (the key names are not known here). COVERED and
DENIED need a plain statement that takes all of it; a statement that takes part of it, or carries a
condition or a negated element, or would only match by a wildcard spanning ARN segments, leaves the
pair NOT_EVALUATED. Only a pair the text does not cover at all (MISSING) is a gap an addition can close,
and only then a proposal comes out, as text: the whole updated document (what a PutRolePolicy takes:
the fragment alone would erase the rest), with every existing statement kept as it is and in its
place, conditions and Deny included, plus new Allow statements for exactly the missing pairs. An
explicit Deny or an unevaluated statement is reported and never proposed around. Without a gap there
is no proposal. A denial the pipeline role met in an observation is listed beside the text; a denial
of a local principal says nothing about the role.

Collection and determinism. Importing this module opens no connection and creates no client. A
collection happens only in ``observe`` and only in the mode the caller names: ``--identity role``
(the profile of the configuration, which in the workflows is the web-identity profile of the single
pipeline role: no local profile and no copied credential) or ``--identity local --profile NAME``.
``permissions`` reads two local files and no service. A live collection changes with time: two
observations at different moments may differ. What is deterministic is the report of one capture:
the same request, configuration, answers and clock readings give the same bytes (``observe`` over
injected transports and clock).

Interface. ``observe --config FILE --config-sha256 HEX --release r<run>-a<attempt> --source-sha SHA
--units "U1 U2" --identity {role,local} [--profile NAME] --out FILE [--observer-run r<run>-a<attempt>]
[--observer-sha SHA] [--budget 1..1000]`` with ``GITHUB_TOKEN`` in the environment (Actions read).
``permissions --config FILE --policy-file FILE --out FILE [--units "U1 U2"] [--observation FILE]
[--proposal-file FILE]``: the report carries no identifier; the updated document, which does, is
written only to ``--proposal-file`` (a new private file), and only when there is a proposal.

Exit: 0 the observation completed and its links agree (whatever the state of the cycle); 1 a reading
was denied, incomplete or indeterminate, or two sources contradict (``permissions``: a gap); 2
invocation or configuration refused, or a report that would carry an identifier of the destination
(an answer that repeats one is not written, by design): no report of this call and nothing incomplete
is left written.

Files. Each file is prepared whole inside a directory this call reserves beside its destination
(created exclusively, for this user only) and removes afterwards, and is put in place by one step: a
report by a rename, the proposal document by a link, which never replaces a file. Nothing is removed
outside those reservations: no name another operation can use is ever removed by this code. The
proposal document and its report are two files and not one atomic step: when the report cannot be put
in place after the document was, the document stays, whole, the exit is 2 and the error output says
so. Not covered: a process of the same user that deliberately acts inside a reservation; a file system
without hard links (``--proposal-file`` then fails, exit 2, nothing published); a process killed
midway, or a reservation that cannot be removed, which leave the reservation and never an incomplete
file under a final name. A reservation that stays never changes the exit nor what the error output says.
"""
import argparse
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import sys
import tempfile
from http.client import IncompleteRead as HTTPIncompleteRead
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import HTTPRedirectHandler, Request, build_opener

from distroless_factory.adapters.ecr_index import EcrIndexReader
from distroless_factory.adapters.ecr_registry import EcrImageRegistry, RegistryDestination
# The single D05 pagination rule and strict JSON of the Actions reader (#159) are reused as they are.
from distroless_factory.adapters.health_actions import Response, _following, _json
from distroless_factory.adapters.health_classification import FILTER_CAP, PAGE_MAXIMUM
from distroless_factory.adapters.s3_receipts import S3TerminalReceipts
from distroless_factory.adapters.s3_releases import S3ReleaseRecords
from distroless_factory.adapters.s3_states import S3UnitStates
from distroless_factory.composition import PreflightResult, judge_identity, load_configuration
from distroless_factory.lifecycle.identity import ReleaseId, ReleaseRef, UnitId
from distroless_factory.lifecycle.model import Environment
from distroless_factory.lifecycle.ports import RecordIntegrityError


def _sibling(name):
    """A script of this directory by its path (``python -I`` puts no script directory on sys.path)."""
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


reader = _sibling('independent_read_dev')   # journal, facade, child check and classes of #125
REPOSITORY = reader.REPOSITORY
FOUND, ABSENT, DENIED = reader.FOUND, reader.ABSENT, reader.DENIED
INCOMPLETE, UNKNOWN, NOT_READ = reader.INCOMPLETE, reader.UNKNOWN, 'NOT_READ'
CONCLUDED = frozenset({FOUND, ABSENT})
ROLE, LOCAL = 'PIPELINE_ROLE', 'LOCAL_PRINCIPAL'
STEPS = ('build', 'scan', 'publish', 'sign', 'register', 'consumer_smoke', 'approve', 'promote',
         'independent_read')
# The steps whose runs are read from the listing of their own workflow, by run name; in the order of STEPS.
LISTED = ('sign', 'register', 'consumer_smoke', 'approve', 'promote', 'independent_read')
WORKFLOWS = {
    'build': '.github/workflows/build-scan-publish-dev.yml',
    'sign': '.github/workflows/sign-dev.yml',
    'register': '.github/workflows/release-register-dev.yml',
    'consumer_smoke': '.github/workflows/consumer-smoke-dev.yml',
    'approve': '.github/workflows/approve-policy-dev.yml',
    'promote': '.github/workflows/promote-dev.yml',
    'independent_read': '.github/workflows/independent-read-dev.yml',
}
# The jobs of build-scan-publish-dev.yml by their names, the only key the jobs API gives.
BUILD_JOBS = {'Build and scan the unit': ('build', 'scan'),
              'Publish the unit by digest to DEV ECR': ('publish',)}
READ_OPERATIONS = {
    's3': frozenset({'GetObject', 'ListObjectVersions'}),
    'ecr': frozenset({'DescribeImages', 'BatchGetImage'}),
    'sts': frozenset({'GetCallerIdentity', 'AssumeRoleWithWebIdentity'}),
}
# SDK operation -> IAM actions and resource class it needs (Service Authorization Reference of S3
# and ECR; CL-10 §4.7: GetObject of a version needs GetObjectVersion, and a missing key answers 404
# only with ListBucket). sts:GetCallerIdentity needs no permission.
IAM_REQUIREMENTS = (
    ('s3', 'GetObject', 's3:GetObject', 'records-object'),
    ('s3', 'GetObject', 's3:GetObjectVersion', 'records-object'),
    ('s3', 'GetObject', 's3:ListBucket', 'records-bucket'),
    ('s3', 'ListObjectVersions', 's3:ListBucketVersions', 'records-bucket'),
    ('ecr', 'DescribeImages', 'ecr:DescribeImages', 'image-repository'),
    ('ecr', 'BatchGetImage', 'ecr:BatchGetImage', 'image-repository'),
)
RECORD_SPACES = ('releases', 'approvals', 'receipts', 'evidence', 'state')
# What neither command verifies, said in each report.
OBSERVATION_NOT_VERIFIED = ('ATOMIC_SNAPSHOT', 'SIGNATURE', 'SOURCE_ARTIFACT', 'EVIDENCE_ARTIFACT_CONTENT',
                            'RUN_NAME_LABEL_AS_PROOF', 'HOM_AND_RECOVERY')
POLICY_NOT_VERIFIED = ('CONDITIONS', 'NEGATED_ELEMENTS', 'PERMISSIONS_BOUNDARY', 'SCP_AND_RCP', 'SESSION_POLICY',
                       'RESOURCE_POLICY', 'TRUST_POLICY', 'EFFECTIVE_AUTHORIZATION_OF_THE_ROLE')
# Providers after the profile's own in botocore's chain; the same tuple as drivers/sts.py.
NOT_THE_PROFILE = ('ec2-credentials-file', 'boto-config', 'container-role', 'iam-role')
LISTING_CAP = FILTER_CAP   # GitHub: a filtered run listing returns at most 1,000 results
SHA = re.compile(r'[0-9a-f]{40}')
HEX = re.compile(r'[0-9a-f]{64}')
_RUN_FIELDS = ('status', 'conclusion', 'event', 'head_sha', 'head_branch', 'created_at',
               'run_started_at', 'updated_at')


class _GitHub:
    """The GitHub readings of one observation: journal, budget and complete listings only."""

    def __init__(self, transport, trace, producer, budget):
        self.transport, self.trace, self.producer, self.left = transport, trace, producer, budget
        self.base = f'/repos/{producer.repository}/actions'

    def get(self, path):
        """One GET inside the budget, journaled: (document, link header)."""
        def invoke():
            if self.left < 1:
                raise reader.IncompleteRead('request budget exhausted')
            self.left -= 1
            response = self.transport(path)
            if not isinstance(response, Response):
                raise reader.IncompleteRead('not a response')
            if response.status != 200:
                raise reader.GitHubReadError(response.status)
            try:
                document = _json(response.body)
            except (ValueError, UnicodeError):
                raise reader.IncompleteRead('unreadable response') from None
            if not isinstance(document, dict):
                raise reader.IncompleteRead('not an object')
            return document, response.headers.get('link')
        return self.trace.call('github', 'GET', path, invoke, raw=True)

    def listing(self, path, field, query=''):
        """Every page of a listing, or an exception: never a shorter list.

        The completeness rule is the one of ``health_classification.listing_read`` (§7.3): read to
        its last page, no page over the page maximum, the same count on every page, exactly that many
        items and all of them distinct by their id, and a filtered listing below the cap: a listing
        that reaches 1,000 does not say whether there was more."""
        items, number, total = [], 1, None
        while True:
            document, link = self.get(f'{path}?per_page=100&page={number}{query}')
            page, count = document.get(field), document.get('total_count')
            if type(page) is not list or type(count) is not int or not all(isinstance(i, dict) for i in page) \
                    or len(page) > PAGE_MAXIMUM:
                raise reader.IncompleteRead('invalid page')
            if total is not None and count != total:
                raise reader.IncompleteRead('the listing changed between pages')
            total = count
            items += page
            try:
                following = _following(link, number)
            except ValueError:
                raise reader.IncompleteRead('invalid continuation') from None
            if not following:
                break
            number += 1
        if len(items) != total or (query and max(total, len(items)) >= LISTING_CAP):
            raise reader.IncompleteRead('the listing is cut or capped')
        identities = [item.get('id') for item in items]
        if not all(type(identity) is int for identity in identities) or len(set(identities)) != len(identities):
            raise reader.IncompleteRead('the listing repeats an item or gives one without an id')
        return tuple(items)

    def bound(self, run, workflow, run_id=None, attempt=None):
        """A run document only counts for this repository and workflow (and run and attempt)."""
        repository = run.get('repository') if isinstance(run.get('repository'), dict) else {}
        owner = repository.get('owner') if isinstance(repository.get('owner'), dict) else {}
        if not (type(run.get('id')) is int and type(run.get('run_attempt')) is int
                and run.get('path') == workflow and repository.get('full_name') == self.producer.repository
                and repository.get('id') == self.producer.repository_id
                and owner.get('id') == self.producer.owner_id
                and (run_id is None or run['id'] == run_id)
                and (attempt is None or run['run_attempt'] == attempt)):
            raise RecordIntegrityError('a run of another context')
        return run


def _run_fact(run, link):
    # A listed run is described by its latest attempt; ``earlier_attempts_not_read`` says how many
    # attempts came before it. An earlier attempt is read only when a receipt names it.
    fact = {'run': run['id'], 'attempt': run['run_attempt'], 'linked_by': [link]}
    if link == 'RUN_NAME_LABEL':
        fact['earlier_attempts_not_read'] = run['run_attempt'] - 1
    fact.update({name: run.get(name) if isinstance(run.get(name), str) else None for name in _RUN_FIELDS})
    return fact


def _signs(title, unit, run):
    """Whether a sign run name is of this unit and build run: ``sign DEV <units> build <run>``, with one
    unit or, in a selective signing of several, the units separated by spaces."""
    head, tail = 'sign DEV ', f' build {run}'
    return (title.startswith(head) and title.endswith(tail) and len(title) > len(head) + len(tail)
            and str(unit) in title[len(head):len(title) - len(tail)].split(' '))


def _labels(step, release_id, unit, repository):
    """The run names each workflow can give a run of this cycle: labels, not proofs. The sign label
    (``_signs``) names the build run without its attempt, so it does not tell two attempts of the same
    build apart, and one sign run can name several units. The promote workflow takes the release as
    ``r<run>-a<attempt>`` or qualified by its repository, and its run name copies what was given: both
    forms are this release. The consumer smoke and the approval by policy take the release only as
    ``r<run>-a<attempt>``, and the whole run name is compared, never its beginning: the consumer smoke
    label names the unit and the release, so a run of another unit or of another release has another
    name, and so has a release or a unit that only begins with the ones of this cycle. The approval
    label ends with ``by policy``: a run named as the workflow of the human approver named its runs is
    not one."""
    release = str(release_id)
    forms = (release, f'{repository}@{release}')
    return {'register': ((f'register DEV Release {release}',), False),
            'consumer_smoke': ((f'consumer smoke DEV {unit} {release}',), False),
            'approve': ((f'approve DEV Release {release} by policy',), False),
            'promote': (tuple(f'promote DEV {form} window ' for form in forms), True),
            'independent_read': ((f'independent DEV release {release}',), False)}[step]


def observe(request, configuration, producer, *, binding, identity, s3, ecr, github,
            clock=reader._now, budget=200):
    """The facts of one cycle over injected transports; the same code runs over the offline models."""
    trace = reader.Trace(request, configuration.region, clock)
    release_id, units = request.release_id, tuple(sorted(request.units, key=lambda unit: unit.position))
    report = dict(record='cycle-observation', schema_version=1, environment='DEV',
                  cycle=dict(release=str(release_id), build_run=release_id.build.run,
                             build_attempt=release_id.build.attempt, units=[str(unit) for unit in units]),
                  observer=dict(run=request.observer_run, sha=request.observer_sha),
                  identity=dict(binding=binding, judgement=None, account_matches_expected=False,
                                proves_pipeline_role_permission=False),
                  started_at=clock(), reads=trace.rows, checks=[], units=[], complete=False, consistent=False,
                  complete_means='EVERY_READING_CONCLUDED_NOT_CYCLE_CONCLUDED',
                  not_verified=list(OBSERVATION_NOT_VERIFIED),
                  workflows={step: WORKFLOWS['build' if step in ('scan', 'publish') else step] for step in STEPS},
                  temporal_consistency='SEQUENTIAL_NON_ATOMIC', grants_promotion_authorization=False,
                  signature_verification_performed=False, iam_read_only=False,
                  region=configuration.region, account='[REDACTED]')

    def check(name, matches):
        report['checks'].append(dict(check=name, matches=bool(matches)))

    def read(service, operation, subject, function, **kwargs):
        position = len(trace.rows)
        value = trace.read(service, operation, subject, function, **kwargs)
        result = trace.rows[position]['result']
        if result == ABSENT:
            # The journal of #125 names one raw absence, the S3 one. When the ECR adapter concludes that
            # ``stable`` is absent, it did so from the exact pair (400, ImageNotFoundException) of its
            # DescribeImages (CL-13 §5): that request is the confirmed absence, said with its reason.
            for row in trace.rows[position + 1:]:
                if (row['raw'], row['service'], row['operation'], row['result']) == (
                        True, 'ecr', 'DescribeImages', UNKNOWN) and 'reason' not in row:
                    row.update(result=ABSENT, reason='ADAPTER_CONFIRMED_ABSENCE')
        # The journal may lower a request after its value came back (an invalid interval). A reading is
        # as good as the worst request under it, and a fact is only derived from one that concluded.
        worst = next((row for row in trace.rows[position + 1:] if row['result'] not in CONCLUDED), None)
        if result in CONCLUDED and worst is not None:
            result = UNKNOWN
            trace.rows[position].update(result=UNKNOWN, reason=worst.get('reason', 'REQUEST_NOT_CONCLUDED'))
        return (value if result in CONCLUDED else None), result

    def finish():
        report['completed_at'] = clock()
        check('observation_interval', reader._interval(report['started_at'], report['completed_at']))
        counts = {}
        for row in trace.rows:
            counts[row['result']] = counts.get(row['result'], 0) + 1
        report['read_classes'] = dict(sorted(counts.items()))
        report['complete'] = bool(trace.rows) and all(row['result'] in CONCLUDED for row in trace.rows)
        report['consistent'] = all(row['matches'] for row in report['checks'])
        report['exit_code'] = 0 if report['complete'] and report['consistent'] else 1
        return report

    # --- identity: the environment binding of every AWS reading that follows ---------------------
    answer, _ = read('sts', 'GetCallerIdentity', 'DEV caller', identity, raw=True)
    judged = judge_identity(answer, configuration)
    same_account = judged.observed is not None and judged.observed.account == configuration.account
    is_role = judged.result is PreflightResult.MATCH
    accepted = is_role if binding == ROLE else (
        same_account and judged.result in (PreflightResult.MATCH, PreflightResult.MISMATCH))
    report['identity'].update(judgement=judged.result.value, account_matches_expected=same_account,
                              proves_pipeline_role_permission=binding == ROLE and is_role)
    check('caller_bound_to_configured_destination', accepted)
    if not accepted:
        if trace.rows[-1]['result'] == FOUND:
            trace.rows[-1].update(result=UNKNOWN, reason='DESTINATION_MISMATCH')
        return finish()   # nothing else is read after a mismatch, a denial or an unanswered identity

    # --- GitHub: the build attempt, its jobs, and the runs of the other workflows ----------------
    hub = _GitHub(github, trace, producer, budget)
    build = release_id.build
    exact = f'{hub.base}/runs/{build.run}/attempts/{build.attempt}'
    origin, origin_read = read('github', 'build_attempt', str(release_id),
                               lambda: hub.bound(hub.get(exact)[0], WORKFLOWS['build'], build.run, build.attempt))
    latest, latest_read = read('github', 'build_run', str(build.run),
                               lambda: hub.bound(hub.get(f'{hub.base}/runs/{build.run}')[0], WORKFLOWS['build'],
                                                 build.run))
    jobs, jobs_read = read('github', 'build_jobs', str(release_id), lambda: hub.listing(exact + '/jobs', 'jobs'))
    stored, stored_read = read('github', 'build_artifacts', str(build.run),
                               lambda: hub.listing(f'{hub.base}/runs/{build.run}/artifacts', 'artifacts'))
    # The evidence artifacts of the build run, by name, size and the SHA-256 GitHub gives the archive.
    # Their content is not downloaded here, so the published image digest is not read from them.
    artifacts_fact = dict(read=stored_read, artifacts=sorted((dict(
        name=item.get('name'), bytes=item.get('size_in_bytes'), archive_digest=item.get('digest'),
        expired=item.get('expired'), created_at=item.get('created_at')) for item in stored or ()),
        key=lambda item: str(item['name'])))
    build_fact = dict(runs_read=origin_read, runs=[_run_fact(origin, 'RUN_ID')] if origin else [],
                      latest_attempt=dict(read=latest_read, attempt=latest['run_attempt'] if latest else None),
                      evidence_artifacts=artifacts_fact)
    check('build_run_head_is_source_sha', origin is None or origin.get('head_sha') == request.source_sha)
    job_facts = {step: dict(read=jobs_read if jobs is None else ABSENT) for step in ('build', 'scan', 'publish')}
    for job in jobs or ():
        for step in BUILD_JOBS.get(job.get('name'), ()) if isinstance(job.get('name'), str) else ():
            job_facts[step] = dict(read=FOUND, name=job['name'], **{
                name: job.get(name) if isinstance(job.get(name), str) else None
                for name in ('status', 'conclusion', 'started_at', 'completed_at')})
    since = origin.get('created_at') if origin and isinstance(origin.get('created_at'), str) else None
    query = '&created=' + quote('>=' + since, safe='') if since else ''
    listings = {}
    for step in LISTED:
        path = f'{hub.base}/workflows/{WORKFLOWS[step].rpartition("/")[2]}/runs'
        runs, result = read('github', 'runs', step,
                            lambda p=path, s=step: tuple(hub.bound(run, WORKFLOWS[s])
                                                         for run in hub.listing(p, 'workflow_runs', query)))
        listings[step] = (runs, result)

    def labelled(step, unit):
        runs, result = listings[step]
        if runs is None:
            return dict(runs_read=result, runs=[])
        texts, prefix = _labels(step, release_id, unit, producer.repository) if step != 'sign' else ((), False)
        chosen = [run for run in runs if isinstance(run.get('display_title'), str) and (
            _signs(run['display_title'], unit, release_id.build.run) if step == 'sign' else
            run['display_title'].startswith(texts) if prefix else run['display_title'] in texts)]
        chosen.sort(key=lambda run: run['id'])
        return dict(runs_read=FOUND if chosen else ABSENT,
                    runs=[_run_fact(run, 'RUN_NAME_LABEL') for run in chosen])

    # --- S3 and ECR, through the existing adapters ----------------------------------------------
    observed_s3, observed_ecr = reader.ReadTransport(s3, trace), reader.ReadTransport(ecr, trace)
    releases = S3ReleaseRecords(observed_s3, Environment.DEV)
    receipts, states = S3TerminalReceipts(observed_s3), S3UnitStates(observed_s3)
    ref = ReleaseRef(producer, release_id)
    record, record_read = read('s3', 'release_record', str(release_id), lambda: releases.release_record(ref),
                               absent=lambda value: value is None)
    approval, approval_read = read('s3', 'approval_record', str(release_id),
                                   lambda: releases.approval_record(ref, Environment.DEV),
                                   absent=lambda value: value is None)
    release = record.release if record is not None else None
    images = {image.artifact: image.digest for image in release.images} if release else {}
    register = dict(read=record_read)
    if release is not None:
        provenance = record.provenance
        register.update(source_sha=release.source_sha, units=[str(unit) for unit in release.units],
                        images=dict(sorted(images.items())), source_run=provenance.get('source_run'),
                        source_attempt=provenance.get('source_attempt'))
        check('release_source_sha', release.source_sha == request.source_sha)
        check('release_source_run_attempt', provenance.get('source_run') == str(build.run)
              and provenance.get('source_attempt') == str(build.attempt))
    approve = dict(read=approval_read)
    if approval is not None:
        approve.update(binds_release=approval.approval.release == ref,
                       approved_at=approval.approval.approved_at.isoformat())
        check('approval_binds_release', approval.approval.release == ref)
    artifacts = tuple(member for unit in units for member in unit.unit.members)
    destination = RegistryDestination(Environment.DEV, configuration.account, configuration.region,
                                      tuple((a, configuration.registry.repository_prefix + a) for a in artifacts),
                                      observed_ecr)
    index_reader, registry = EcrIndexReader((destination,)), EcrImageRegistry((destination,))

    def signature(unit):
        if record is None:
            return dict(read=NOT_READ, reason='NO_RELEASE_RECORD' if record_read == ABSENT else
                        'RELEASE_RECORD_NOT_READ')
        value = record.provenance.get('signature') if len(release.units) == 1 else (
            record.provenance.get('signatures') or {}).get(str(unit))
        return dict(read=FOUND if isinstance(value, str) else ABSENT, origin='RELEASE_RECORD_PROVENANCE',
                    reference_sha256=hashlib.sha256(value.encode()).hexdigest() if isinstance(value, str) else None)

    def image(artifact):
        fact = dict(repository=destination.repository_of(artifact), digest=images.get(artifact))
        if artifact not in images:
            # The digest of a publication is only known from the release record here (the publish
            # evidence artifact is listed, not opened): without it the index cannot be asked, which
            # says nothing about the publication itself.
            fact.update(read=NOT_READ, platforms={}, manifests={}, reason='NO_DIGEST_SOURCE' if (
                record is not None or record_read == ABSENT) else 'DIGEST_SOURCE_NOT_READ')
            return fact
        platforms, result = read('ecr', 'index_by_digest', artifact,
                                 lambda: index_reader.manifest_digests(Environment.DEV, artifact, images[artifact]),
                                 absent=lambda value: value == {})
        fact.update(read=result, digest_origin='RELEASE_RECORD', platforms=dict(sorted((platforms or {}).items())),
                    manifests={})
        if platforms is not None:
            check('platforms:' + artifact, set(platforms) == reader.PLATFORMS)
        for platform, digest in sorted((platforms or {}).items()):
            fact['manifests'][platform] = read(
                'ecr', 'platform_manifest', artifact + ':' + platform,
                lambda d=digest: reader._child(observed_ecr, destination, artifact, d))[1]
        return fact

    def promotion(unit):
        history, result = read('s3', 'receipt_history', str(unit), lambda: receipts.history(Environment.DEV, unit),
                               absent=lambda value: value == ())
        fact = dict(history_read=result, receipts=[], states={}, stable={})
        for receipt in history or ():
            if receipt.release != ref:
                continue
            events, events_read = read('s3', 'events', f'{unit}:{receipt.op_id}',
                                       lambda r=receipt: receipts.evidence(Environment.DEV, unit, r.op_id),
                                       absent=lambda value: value == ())
            digests = dict(receipt.digests)
            fact['receipts'].append(dict(
                op_id=str(receipt.op_id), run=receipt.op_id.run.run, attempt=receipt.op_id.run.attempt,
                status=receipt.status.value, completed_at=receipt.completed_at.isoformat(),
                failed_phase=getattr(receipt.failed_phase, 'value', receipt.failed_phase),
                digests=dict(sorted(digests.items())),
                events=dict(read=events_read, kinds=sorted(event.kind.value for event in events or ()))))
            check(f'receipt_digests:{unit}:{receipt.op_id}', all(
                images.get(artifact) == digest for artifact, digest in digests.items()) or not images)
        for artifact in unit.unit.members:
            state, state_read = read('s3', 'state', artifact, lambda a=artifact: states.read(Environment.DEV, a),
                                     absent=lambda value: value is None)
            fact['states'][artifact] = dict(read=state_read) if state is None else dict(
                read=state_read, digest=state.digest, hold=state.hold is not None,
                current=str(state.current.release_id) if state.current is not None else None,
                current_is_release=state.current == ref,
                watermark=str(state.watermark.release.release_id) if state.watermark is not None else None)
            stable, stable_read = read('ecr', 'stable', artifact,
                                       lambda a=artifact: registry.read_stable(Environment.DEV, a),
                                       absent=lambda value: value.digest is None)
            fact['stable'][artifact] = dict(read=stable_read, digest=getattr(stable, 'digest', None),
                                            is_release_digest=stable is not None and artifact in images
                                            and stable.digest == images[artifact])
        return fact

    for unit in units:
        if release is not None:
            check('unit_in_release:' + str(unit), unit in release.units)
        promote = labelled('promote', unit)
        promote.update(promotion(unit))
        known = {(run['run'], run['attempt']): run for run in promote['runs']}
        for receipt in promote['receipts']:
            if (receipt['run'], receipt['attempt']) in known:
                known[receipt['run'], receipt['attempt']]['linked_by'].append('RECEIPT_OP_ID')
            else:   # the receipt names an attempt the labelled listing did not give: read that exact attempt
                path = f'{hub.base}/runs/{receipt["run"]}/attempts/{receipt["attempt"]}'
                run, result = read('github', 'promote_attempt', receipt['op_id'],
                                   lambda p=path, r=receipt: hub.bound(hub.get(p)[0], WORKFLOWS['promote'],
                                                                       r['run'], r['attempt']))
                promote['runs'].append(_run_fact(run, 'RECEIPT_OP_ID') if run else dict(
                    run=receipt['run'], attempt=receipt['attempt'], linked_by=['RECEIPT_OP_ID'], read=result))
        sign = labelled('sign', unit)
        sign.update(signature=signature(unit), signature_verification_performed=False)
        steps = dict(
            build=dict(build_fact, job=job_facts['build'], granularity='JOB_BUILD_AND_SCAN'),
            scan=dict(build_fact, job=job_facts['scan'], granularity='JOB_BUILD_AND_SCAN'),
            publish=dict(build_fact, job=job_facts['publish'],
                         images={artifact: image(artifact) for artifact in unit.unit.members}),
            sign=sign,
            register=dict(labelled('register', unit), record=register),
            consumer_smoke=labelled('consumer_smoke', unit),
            approve=dict(labelled('approve', unit), record=approve),
            promote=promote,
            independent_read=labelled('independent_read', unit))
        report['units'].append(dict(unit=str(unit), members=list(unit.unit.members), steps=steps))
    report['sha_roles'] = dict(
        source=dict(expected=request.source_sha, build_run_head=origin.get('head_sha') if origin else None,
                    release_record=release.source_sha if release else None),
        observer=request.observer_sha,
        **{step: sorted({run['head_sha'] for unit in report['units'] for run in unit['steps'][step]['runs']
                         if run.get('head_sha')}) for step in LISTED})
    return finish()


# --- the text of one identity policy against what this observer uses ---------------------------------

def canonical_policy(document):
    """The canonical bytes of CL-10 §4.10 (scalars as lists, sorted lists, statements by Sid)."""
    def normal(value, key=None):
        if isinstance(value, dict):
            return {name: normal([item] if name in ('Action', 'Resource', 'NotAction', 'NotResource')
                                 and isinstance(item, str) else item, name) for name, item in value.items()}
        if isinstance(value, list):
            items = [normal(item) for item in value]
            return sorted(set(items), key=lambda text: text.encode()) if all(
                isinstance(item, str) for item in items) else items
        return value
    document = normal(document)
    statements = document.get('Statement')
    document['Statement'] = sorted([statements] if isinstance(statements, dict) else statements,
                                   key=lambda statement: statement.get('Sid') if isinstance(
                                       statement.get('Sid'), str) else '')
    return json.dumps(document, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode()


def _reach(pattern, text):
    """The positions of ``pattern`` (``*`` any run, ``?`` any one character) once it consumed ``text``."""
    def closed(states):
        while True:
            more = {i + 1 for i in states if i < len(pattern) and pattern[i] == '*'} - states
            if not more:
                return states
            states = states | more
    states = closed({0})
    for character in text:
        states = closed({i if pattern[i] == '*' else i + 1 for i in states
                         if i < len(pattern) and pattern[i] in ('*', '?', character)})
    return states


def _glob(pattern, text, *, fold=False):
    """IAM wildcard match of a whole text; an action is compared without case (ASCII), a resource with it."""
    if fold:
        pattern, text = pattern.lower(), text.lower()
    return len(pattern) in _reach(pattern, text)


def _relation(pattern, resource, whole):
    """How a resource pattern stands to what a reading touches: FULL, PARTIAL or NONE.

    ``whole`` readings touch one exact resource (the bucket, a repository). The others touch every key
    under a prefix, whatever its name: FULL is a pattern that takes every such key, PARTIAL one that
    takes some. A wildcard is matched inside its ARN segment; a pattern that would only match by
    spanning segments is PARTIAL here, never FULL: this reader does not decide it."""
    def within(pattern, text):
        states = _reach(pattern, text)
        if whole:
            return 'FULL' if len(pattern) in states else 'NONE'
        if any(i < len(pattern) and set(pattern[i:]) == {'*'} for i in states):
            return 'FULL'
        return 'PARTIAL' if states else 'NONE'

    if pattern == '*':
        return 'FULL'
    ours, theirs = pattern.split(':', 5), resource.split(':', 5)
    if len(ours) == len(theirs) == 6 and all(_glob(mine, other) for mine, other in zip(ours[:5], theirs[:5])):
        return within(ours[5], theirs[5])
    return 'NONE' if within(pattern, resource) == 'NONE' else 'PARTIAL'


def _statements(policy):
    statements = policy.get('Statement') if isinstance(policy, dict) else None
    statements = [statements] if isinstance(statements, dict) else statements
    if not (isinstance(statements, list) and all(isinstance(item, dict) for item in statements)):
        raise ValueError('not a policy document')
    return statements


def _resources(configuration, artifacts):
    """Resource class -> (what a reading touches, whether that is one whole resource, what an addition names).

    A record reading touches keys under ``v2/DEV/<space>/`` whose names this comparison does not know,
    so a statement is judged against all of them."""
    bucket = 'arn:aws:s3:::' + configuration.records.bucket
    repository = f'arn:aws:ecr:{configuration.region}:{configuration.account}:repository/'
    return {
        'records-bucket': [(bucket, True, bucket)],
        'records-object': [(f'{bucket}/v2/DEV/{space}/', False, f'{bucket}/v2/DEV/{space}/*')
                           for space in RECORD_SPACES],
        'image-repository': [(name, True, name) for name in dict.fromkeys(
            repository + configuration.registry.repository_prefix + artifact for artifact in artifacts)],
    }


def _judge(statements, action, resource, whole):
    """One (action, resource) against the text: (COVERED | MISSING | DENIED | NOT_EVALUATED, Sids).

    COVERED and DENIED need a plain statement that takes all a reading touches. A statement with a
    condition or a negated element, a Deny that takes part of it, and an Allow that takes part of it
    with no Allow taking all, are NOT_EVALUATED: neither covered nor a gap an addition could close."""
    def strings(statement, key):
        value = statement.get(key)
        return [item for item in ([value] if isinstance(value, str) else value if isinstance(value, list) else [])
                if isinstance(item, str)]

    allowed, denied, partial, unclear = [], [], set(), False
    for statement in statements:
        plain = not ({'Condition', 'NotAction', 'NotResource', 'Principal', 'NotPrincipal'} & set(statement))
        acts = any(_glob(pattern, action, fold=True) for pattern in strings(statement, 'Action'))
        relations = {_relation(pattern, resource, whole) for pattern in strings(statement, 'Resource')}
        reach = next((name for name in ('FULL', 'PARTIAL') if name in relations), 'NONE')
        effect = statement.get('Effect')
        if not plain:
            if (acts and reach != 'NONE') or {'NotAction', 'NotResource'} & set(statement):
                unclear = True   # a condition or a negated element this reader does not evaluate
        elif acts and reach == 'FULL' and effect in ('Allow', 'Deny'):
            (allowed if effect == 'Allow' else denied).append(statement.get('Sid'))
        elif acts and reach == 'PARTIAL' and effect in ('Allow', 'Deny'):
            partial.add(effect)
    if denied:
        return 'DENIED', denied
    if unclear or 'Deny' in partial or (not allowed and 'Allow' in partial):
        return 'NOT_EVALUATED', []
    return ('COVERED', allowed) if allowed else ('MISSING', [])


def _symbol(resource):
    """A resource without its identifiers, for a report that carries none."""
    if resource.startswith('arn:aws:ecr:'):
        return '<image-repository>/' + resource.rpartition('repository/')[2]
    _, slash, key = resource.partition('/')
    return '<records-bucket>' + slash + key


def preserves(policy, document):
    """Whether ``document`` is ``policy`` with plain Allow statements appended and nothing else changed:
    every existing statement equal and in its place, every other key equal, the new names not taken."""
    before, after = _statements(policy), _statements(document)
    added, others = after[len(before):], lambda given: {key: value for key, value in given.items()
                                                         if key != 'Statement'}
    names = [statement.get('Sid') for statement in added]
    return (after[:len(before)] == before and others(document) == others(policy) and bool(added)
            and all(set(statement) == {'Sid', 'Effect', 'Action', 'Resource'} and statement['Effect'] == 'Allow'
                    and isinstance(statement['Sid'], str) for statement in added)
            and len(set(names)) == len(names)
            and not set(names) & {statement.get('Sid') for statement in before if isinstance(
                statement.get('Sid'), str)})


def propose(policy, configuration, artifacts):
    """(updated document, added statements) for the pairs the text does not cover, or None.

    The document is the given one with new Allow statements after the existing ones: one per resource
    class and set of missing actions, naming only the resources that miss them. Nothing existing is
    edited, reordered or dropped: ``preserves`` compares the result with the given policy, and the
    result is judged again, before it is returned."""
    statements = _statements(policy)
    missing = {}
    for kind, touched in _resources(configuration, artifacts).items():
        for resource, whole, named in touched:
            actions = tuple(sorted({action for _, _, action, wanted in IAM_REQUIREMENTS if wanted == kind
                                    and _judge(statements, action, resource, whole)[0] == 'MISSING'}))
            if actions:
                missing.setdefault((kind, actions), []).append(named)
    if not missing:
        return None
    added = [dict(Sid='CycleObserver' + kind.title().replace('-', '') + str(number), Effect='Allow',
                  Action=list(actions), Resource=sorted(resources))
             for number, ((kind, actions), resources) in enumerate(sorted(missing.items()), 1)]
    document = copy.deepcopy(policy)
    document['Statement'] = copy.deepcopy(statements) + added
    if not preserves(policy, document) or propose(document, configuration, artifacts) is not None:
        raise ValueError('the proposal would not preserve the policy or would not close the gap')
    return document, added


def permissions(policy, configuration, artifacts, seen=None, *, denied=(), binding=None):
    """Each (action, resource) this observer needs: COVERED, MISSING, DENIED or NOT_EVALUATED.

    ``seen`` are the operations a guard let through and ``denied`` the ones an observation was denied,
    both as ``service Operation``; ``binding`` says whose observation it was. Only a denial of the
    pipeline role is a fact about the role."""
    statements = _statements(policy)
    resources = _resources(configuration, artifacts)
    of_the_role = sorted(set(denied)) if binding == ROLE else []
    rows = []
    for service, operation, action, kind in IAM_REQUIREMENTS:
        results = [_judge(statements, action, resource, whole) for resource, whole, _ in resources[kind]]
        worst = next((name for name in ('DENIED', 'NOT_EVALUATED', 'MISSING')
                      if any(result == name for result, _ in results)), 'COVERED')
        rows.append(dict(operation=f'{service} {operation}', action=action, resource_class=kind,
                         resources=len(results), result=worst,
                         denied_to_the_role_in_observation=f'{service} {operation}' in of_the_role,
                         statements=sorted({sid for _, sids in results for sid in sids if isinstance(sid, str)})))
    # a row says the worst of its resources; the statements named are of every resource of the row
    mapped = {f'{service} {operation}' for service, operation, _, _ in IAM_REQUIREMENTS} | {
        'sts GetCallerIdentity', 'sts AssumeRoleWithWebIdentity'}
    unmapped = sorted((set(seen or ()) | set(denied)) - mapped)
    gaps = [row for row in rows if row['result'] != 'COVERED' or row['denied_to_the_role_in_observation']]
    current = hashlib.sha256(canonical_policy(policy)).hexdigest()
    composed = propose(policy, configuration, artifacts)
    proposal, added = None, []
    if composed is not None:
        document, added = composed
        proposal = dict(
            applied=False, apply_as='WHOLE_UPDATED_DOCUMENT_BY_THE_OWNER',
            current_policy_sha256=current,
            proposed_policy_sha256=hashlib.sha256(canonical_policy(document)).hexdigest(),
            proposed_compact_characters=len(json.dumps(document, separators=(',', ':'))),
            preserved=dict(statements=len(statements),
                           deny=sum(statement.get('Effect') == 'Deny' for statement in statements),
                           with_condition=sum('Condition' in statement for statement in statements),
                           statement_sha256=[hashlib.sha256(json.dumps(
                               statement, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
                               for statement in statements]),
            added=[dict(sid=statement['Sid'], effect='Allow', actions=statement['Action'],
                        resources=[_symbol(resource) for resource in statement['Resource']])
                   for statement in added])
    return dict(record='cycle-observer-permissions', schema_version=1, environment='DEV',
                policy_sha256=current, statements=len(statements),
                requirements=rows, unmapped_operations=unmapped, gap=bool(gaps or unmapped),
                missing_actions=sorted({action for statement in added for action in statement['Action']}),
                not_proposable=[dict(action=row['action'], resource_class=row['resource_class'], reason={
                    'DENIED': 'EXPLICIT_DENY', 'NOT_EVALUATED': 'STATEMENT_NOT_EVALUATED'}.get(
                        row['result'], 'DENIED_OUTSIDE_THIS_TEXT'))
                    for row in rows if row['result'] in ('DENIED', 'NOT_EVALUATED')
                    or (row['result'] == 'COVERED' and row['denied_to_the_role_in_observation'])],
                observation=dict(binding=binding, denied=sorted(set(denied)),
                                 speaks_for_the_role=binding == ROLE),
                proposal=proposal, evaluated='IDENTITY_POLICY_TEXT_ONLY', not_verified=list(POLICY_NOT_VERIFIED),
                exit_code=1 if gaps or unmapped else 0)


# --- the real transports and the command line --------------------------------------------------------

class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *_args, **_kwargs):
        return None


_PATH = re.compile(r'/repos/' + re.escape(REPOSITORY) + r'/actions/(?:workflows/[a-z0-9-]+\.yml/runs|runs/[1-9][0-9]*'
                   r'(?:/artifacts|/attempts/[1-9][0-9]*(?:/jobs)?)?)(?:\?[A-Za-z0-9_=&%.-]*)?')


def github_transport(token):
    """GET of the Actions read endpoints only: bounded answer, no redirect, no retry, no error text."""
    opener = build_opener(_NoRedirect())

    def get(path):
        if _PATH.fullmatch(path) is None:
            raise ValueError('non-read GitHub endpoint refused')
        request = Request('https://api.github.com' + path, method='GET', headers={
            'Authorization': 'Bearer ' + token, 'Accept': 'application/vnd.github+json',
            'X-GitHub-Api-Version': '2022-11-28', 'User-Agent': 'factory-cycle-observer'})
        try:
            with opener.open(request, timeout=30) as response:
                body = response.read(4_000_001)
                length = response.headers.get('Content-Length')
                if len(body) > 4_000_000 or (length is not None and (not length.isdigit() or int(length) != len(body))):
                    raise reader.IncompleteRead('incomplete response bytes')
                headers = {'link': response.headers['Link']} if response.headers.get('Link') else {}
                return Response(response.status, headers, body)
        except HTTPError as error:
            return Response(error.code, {}, b'')
        except (OSError, URLError, HTTPIncompleteRead):
            raise reader.IncompleteRead('GitHub response unavailable or incomplete') from None
    return get


def local_session(profile, region):
    """A session of an explicitly named local profile, pinned as the driver pins its own (CL-09 §4.4).

    ``drivers.sts.open_session`` refuses ``default`` by contract; this is the local, read-only entry the
    owner authorizes by naming the profile, and its report never claims the pipeline role."""
    import boto3
    import botocore.credentials
    import botocore.session
    from distroless_factory.drivers import sts
    core = botocore.session.Session(profile=profile)
    for name, value in sts.session_variables(region).items():
        core.set_config_variable(name, value)
    core.set_default_client_config(sts.client_config(region))
    resolver = botocore.credentials.create_credential_resolver(core, region_name=region)
    for name in NOT_THE_PROFILE:
        resolver.remove(name)
    core.register_component('credential_provider', resolver)
    return boto3.session.Session(botocore_session=core)


def live_sources(identity, profile, dev, token):
    """The real collectors of the one mode the caller selected: (guard, allowed, identity, S3, ECR, GitHub).

    The guard is installed first: the drivers are imported, and the session and every client created,
    after it. ``role`` opens the profile of the configuration through ``drivers.sts.open_session``, as
    the workflows do (there it is the web-identity profile of the single pipeline role, rendered by
    the workflow itself); ``local`` opens the named local profile and may not exchange a web identity."""
    if identity not in ('role', 'local') or (identity == 'local') != bool(profile):
        raise ValueError('one explicit collection mode required')
    local = identity == 'local'
    allowed = dict(READ_OPERATIONS, sts=frozenset({'GetCallerIdentity'})) if local else dict(READ_OPERATIONS)
    guard = _sibling('health_collect_guard').install(allowed)
    from distroless_factory.drivers import ecr, s3, sts
    session = local_session(profile, dev.region) if local else sts.open_session(dev.profile, dev.region)
    storage = s3.S3Transport(s3.new_s3_client(session, dev.region), bucket=dev.records.bucket,
                             expected_owner=dev.account, region=dev.region)
    registry = ecr.Boto3EcrTransport(ecr.new_ecr_client(session, dev.region), region=dev.region)
    return (guard, allowed, lambda: sts.caller_identity(session, dev.region), storage, registry,
            github_transport(token))


def _units(text):
    units = [UnitId.parse(name) for name in text.split()]
    if not units or len(set(units)) != len(units):
        raise ValueError('nonempty distinct catalog units required')
    return tuple(sorted(units, key=lambda unit: unit.position))


def arguments(argv):
    parser = argparse.ArgumentParser(prog='cycle_observer.py')
    commands = parser.add_subparsers(dest='command', required=True)
    look = commands.add_parser('observe')
    for name in ('config', 'config-sha256', 'release', 'source-sha', 'units', 'out'):
        look.add_argument('--' + name, required=True)
    look.add_argument('--identity', required=True, choices=('role', 'local'))
    look.add_argument('--profile', default='')
    look.add_argument('--observer-run', default=None)
    look.add_argument('--observer-sha', default=None)
    look.add_argument('--budget', type=int, default=200)
    compare = commands.add_parser('permissions')
    for name in ('config', 'policy-file', 'out'):
        compare.add_argument('--' + name, required=True)
    compare.add_argument('--units', default='')
    compare.add_argument('--observation', default='')
    compare.add_argument('--proposal-file', default='')
    args = parser.parse_args(argv)
    if args.command == 'observe':
        args.release_id = ReleaseId.parse(args.release)
        if not (SHA.fullmatch(args.source_sha) and HEX.fullmatch(args.config_sha256) and 1 <= args.budget <= 1000
                and (args.observer_sha is None or SHA.fullmatch(args.observer_sha))
                and (args.observer_run is None or re.fullmatch(r'r[1-9][0-9]*-a[1-9][0-9]*', args.observer_run))):
            raise ValueError('invalid identity')
        if (args.identity == 'local') != bool(args.profile):
            raise ValueError('--profile names the local profile, exactly with --identity local')
        args.units = _units(args.units)
    return args


def _text(document, secrets):
    """The bytes of a report, or ValueError when they would carry an identifier of the destination."""
    text = json.dumps(document, sort_keys=True, indent=2) + '\n'
    if 'arn:aws' in text or any(secret and secret in text for secret in secrets):
        raise ValueError('an identifier would be published')
    return text


def _observed(path, digest):
    """What an observation report says to the comparison: (operations seen, operations denied, binding).

    Only a report of ``observe`` for this same configuration is taken. It speaks for the role only when
    the four things ``observe`` says of its caller agree: the binding is the pipeline role, the judgement
    is MATCH, the account is the expected one and the indicator is true. ``observe`` writes the indicator
    as exactly that conjunction, so an identity block of another shape, or one whose indicator disagrees
    with the other three, is not a report of ``observe`` and is refused. A coherent report of a local
    principal, or of a caller that was not the role, is taken and does not speak for the role: nothing
    declared in the file makes a local principal the role. A GitHub denial is not a denial of the role.

    Not covered: the file is not authenticated; a file edited coherently in all four fields is taken."""
    observation = json.loads(Path(path).read_text(encoding='utf-8'))
    observation = observation if isinstance(observation, dict) else {}
    identity, guard, reads = (observation.get(name) for name in ('identity', 'guard', 'reads'))
    seen = guard.get('seen') if isinstance(guard, dict) else None
    if not ((observation.get('record'), observation.get('environment'), observation.get('config_sha256')) == (
            'cycle-observation', 'DEV', digest) and isinstance(identity, dict)
            and isinstance(seen, list) and all(isinstance(item, str) for item in seen)
            and isinstance(reads, list) and all(isinstance(row, dict) for row in reads)):
        raise ValueError('not an observation of this configuration')
    denied = sorted({f"{row.get('service')} {row.get('operation')}" for row in reads
                     if row.get('raw') is True and row.get('result') == DENIED
                     and row.get('service') in READ_OPERATIONS and isinstance(row.get('operation'), str)})
    binding, judgement = identity.get('binding'), identity.get('judgement')
    same_account, proves = identity.get('account_matches_expected'), identity.get('proves_pipeline_role_permission')
    if not (binding in (ROLE, LOCAL) and isinstance(judgement, str) and type(same_account) is bool
            and type(proves) is bool):
        raise ValueError('the identity of the observation is not the one observe writes')
    role = binding == ROLE and judgement == PreflightResult.MATCH.value and same_account
    if proves != role:
        raise ValueError('the identity of the observation contradicts itself')
    return seen, denied, ROLE if role else LOCAL


def _create(path, text):
    """A new private file with exactly ``text``, or an exception and no file of this call.

    The file is created exclusively (a file that is already there is never opened, truncated or
    removed), and its creation, writing, flush and closing are under one clean-up: if any of them fails,
    the file this call created is removed, and only it (``_discard``). Returns the identity of the file
    it created, which is what a later clean-up of this call needs. It is only called for a name inside
    a directory this call reserved (``_stage``)."""
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    created = None
    try:
        status = os.fstat(descriptor)
        created = (status.st_dev, status.st_ino)
        with os.fdopen(descriptor, 'w', encoding='utf-8') as file:
            descriptor = None   # the file object owns it from here
            file.write(text)
            file.flush()
    except BaseException:
        if descriptor is not None:
            os.close(descriptor)
        _discard(path, created)
        raise
    return created


def _same(path, created):
    """Whether ``path`` still names the file this call created: the same device and inode, read from
    the name itself (a link put under the name is another file)."""
    try:
        current = os.lstat(path)
    except FileNotFoundError:
        return False
    return created is not None and (current.st_dev, current.st_ino) == created


def _discard(path, created):
    """Remove the file this call created, and nothing else.

    A name is not ownership: after the exclusive creation another operation can put another file
    under the same name (a rename, a link). The name is removed only while it still names the file
    whose identity was read from the descriptor at creation; otherwise it is left as it is, and so is
    a name that is no longer there.

    The identity does not make the removal atomic: between that check and the removal there is an
    interval, and an inode number can be given again. That is why this is only called for a name inside
    a directory this call reserved (``_stage``), where no other operation publishes: it never removes
    a name of a destination directory. Not covered: a process of the same user that deliberately acts
    inside the reservation in that interval."""
    if _same(path, created):
        try:
            os.unlink(path)
        except FileNotFoundError:
            pass


class _DocumentLeft(Exception):
    """The report could not be put in place after the proposal document was: the document stays, whole."""


def _stage(target, text):
    """``text``, whole, in a new file inside a directory this call reserves beside ``target``.

    The directory is created exclusively, under a name of its own and for this user only (``mkdtemp``):
    no other user can enter it, and no operation of this code enters a reservation it did not make, so
    the file prepared there is this call's from its creation until it is put in place or removed. It is
    beside the target, so that putting the file in place is one step inside one file system. Returns
    what ``_put`` and ``_unstage`` need: (directory, its identity, staged file, its identity)."""
    out = Path(target)
    folder = tempfile.mkdtemp(prefix=f'.{out.name}.', suffix='.staging', dir=out.parent)
    reserved = None
    try:
        status = os.lstat(folder)
        reserved = (status.st_dev, status.st_ino)
        staged = os.path.join(folder, out.name)
        return folder, reserved, staged, _create(staged, text)
    except BaseException:
        _unstage((folder, reserved, None, None))
        raise


def _put(stage, place, target):
    """Put the staged file at ``target`` by the one step ``place`` (a rename or a link), and only while
    it still is the file this call created: a staged file that was replaced is never published."""
    _, _, staged, created = stage
    if not _same(staged, created):
        raise OSError('the staged file is no longer the file of this call')
    place(staged, target)


def _unstage(stage):
    """Remove what this call staged and nothing else: the staged file while it still is the one this
    call created, then the reserved directory while it still is that directory and is empty. Both are
    inside the reservation; a directory that holds anything else is left as it is.

    What cannot be removed stays (a volume that became read-only, say), as a killed process would leave
    it, and that is not an error of the call: what the call put in place, or could not, was decided
    before this, and a failure here never replaces that outcome nor the exception that tells it."""
    folder, reserved, staged, created = stage
    try:
        if staged is not None:
            _discard(staged, created)
        if _same(folder, reserved):
            os.rmdir(folder)
    except OSError:
        pass


def _write(path, document, secrets):
    """The report at ``path``, whole or not at all: it is prepared in a reservation of this call and
    put in place by one rename, so a failure leaves the previous content of ``path``, if any, as it was."""
    text = _text(document, secrets)
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    stage = _stage(out, text)
    try:
        _put(stage, os.replace, out)
    finally:
        _unstage(stage)


def _write_both(proposal, text, path, document, secrets):
    """The proposal document at ``proposal`` and its report at ``path``.

    Both are prepared whole before either is put in place. The document is put by a link: it appears
    whole, and never over anything that is there (``FileExistsError``, and nothing of this call stays).
    Then the report is put by a rename. No name of a destination directory is removed, so a file another
    operation puts under either name, at any moment, is never removed by this call. The two files are
    not one atomic step: if the report cannot be put in place after the document was, the document
    stays, whole (``_DocumentLeft``); a report path that is a directory is refused before anything."""
    report = _text(document, secrets)
    out = Path(path)
    if out.is_dir():
        raise ValueError('the report path is a directory')
    first = _stage(proposal, text)
    try:
        out.parent.mkdir(parents=True, exist_ok=True)
        second = _stage(out, report)
        try:
            _put(first, os.link, proposal)
            try:
                _put(second, os.replace, out)
            except Exception as error:
                raise _DocumentLeft('the document stays without its report') from error
        finally:
            _unstage(second)
    finally:
        _unstage(first)


def main(argv):
    try:
        args = arguments(argv)
        configuration, digest = load_configuration(args.config)
        dev = next(item for item in configuration.environments if item.environment is Environment.DEV)
        if dev.records.base_prefix != '' or dev.region != 'us-east-1' or dev.registry.repository_prefix != 'image-base-':
            raise ValueError('configuration does not match the DEV destination')
        secrets = (dev.account, dev.role_arn, dev.role_arn.rpartition('/')[2], dev.records.bucket)
        if args.command == 'permissions':
            from distroless_factory.catalog.units import canonical_units
            units = _units(args.units) if args.units else tuple(UnitId.of(unit) for unit in canonical_units())
            seen, denied, binding = _observed(args.observation, digest) if args.observation else (None, (), None)
            policy = json.loads(Path(args.policy_file).read_text(encoding='utf-8'))
            members = tuple(member for unit in units for member in unit.unit.members)
            result = permissions(policy, dev, members, seen, denied=denied, binding=binding)
            result['config_sha256'] = digest
            composed = propose(policy, dev, members)
            _text(result, secrets)   # judged before anything is written
            if composed is None or not args.proposal_file:
                _write(args.out, result, secrets)
            else:
                # The whole updated document, identifiers included: a new private file, never the report
                # and never over a file (``_write_both``).
                if Path(args.proposal_file).resolve() == Path(args.out).resolve():
                    raise ValueError('the proposal and the report are two files')
                _write_both(args.proposal_file, json.dumps(composed[0], indent=2) + '\n', args.out, result, secrets)
            print(json.dumps(dict(gap=result['gap'], requirements=len(result['requirements']),
                                  proposal=result['proposal'] is not None, exit_code=result['exit_code'])))
            return result['exit_code']
        if digest != args.config_sha256:
            raise ValueError('configuration is not the declared one')
        from distroless_factory.adapters.file_policies import FilePolicies
        from distroless_factory.drivers.policy_files import PolicyDirectory
        policies = FilePolicies(PolicyDirectory(Path(args.config).parent / dev.policies_dir))
        producers = [p for p in policies.accepted_producers() if p.repository == REPOSITORY]
        if len(producers) != 1 or not os.environ.get('GITHUB_TOKEN'):
            raise ValueError('one accepted producer and GitHub read credential required')
        guard, allowed, identity, storage, registry, github = live_sources(
            args.identity, args.profile, dev, os.environ['GITHUB_TOKEN'])
        report = observe(args, dev, producers[0], binding=LOCAL if args.identity == 'local' else ROLE,
                         identity=identity, s3=storage, ecr=registry, github=github, budget=args.budget)
        report['guard'] = dict(allowed={service: sorted(names) for service, names in sorted(allowed.items())},
                               seen=sorted({f'{service} {operation}' for service, operation in guard.seen}),
                               refused=[f'{service} {operation}' for service, operation in guard.refused])
        report['config_sha256'] = digest
        if guard.refused:
            report.update(complete=False, exit_code=1)
        _write(args.out, report, secrets)
        print(json.dumps(dict(complete=report['complete'], complete_means=report['complete_means'],
                              consistent=report['consistent'],
                              reads=len(report['reads']), classes=report.get('read_classes'),
                              exit_code=report['exit_code'])))
        return report['exit_code']
    except (Exception, SystemExit) as error:
        print('cycle observation refused: invalid invocation/configuration or unavailable observer', file=sys.stderr)
        if isinstance(error, _DocumentLeft):
            print('the proposal document of this call stays at --proposal-file: its report could not be put in place',
                  file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main(sys.argv[1:]))
