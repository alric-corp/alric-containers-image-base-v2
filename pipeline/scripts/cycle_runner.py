#!/usr/bin/env python3
"""Cycle runner of DEV (#179 cut 1, #239): the healthy chain, dispatched by one run, no human step.

Usage (inside the run of ``.github/workflows/cycle-dev.yml``; the files and the variables are the ones the
workflow gives it)::

    python pipeline/scripts/cycle_runner.py run --sha <40 hex> --units "<unit> [<unit>...]" \
        --cli <distroless-factory> --workflows .github/workflows --out-dir DIR --journal-dir DIR \
        [--from-run <run id>[-a<attempt>]] [--finops-params FILE]

The runner dispatches, one after the other and each one at most once, the workflows that already exist:
build-scan-publish, sign (one run per unit), release-register, consumer smoke (one run per unit),
approval by policy, promotion and independent read. It has one credential, the ``GITHUB_TOKEN`` of its own
run with ``actions: write`` and ``contents: read``; it has no AWS access, no OIDC token and no role. Every
dispatch, every read of a run and the exclusion by destination go through ``cycle_actions_adapter.py``
(workflow conformance, the shapes of the inputs, the journal, the correlation of the run); the catalog is read
through ``catalog_unit.py``. The cycle core, the composition and the observer are not used: see "What it does
not do".

What it generates, so that nobody types it (#239):

* window: ``dev-v2-cycle-r<run id>``, one per cycle (the run of the runner; a re-run of the same run is the
  same cycle), inside ``^[a-z0-9][a-z0-9-]{2,62}$``.
* config_sha256: the SHA-256 of the ``dev.toml`` that the shared step of ``promote-dev.yml`` writes for that
  window, rendered from the ``promote-dev.yml`` of the pinned commit (the template between the markers of that
  step) and the three repository variables. Mechanism: the same text the workflow's here-document renders; the
  tests render the real block with bash and compare. What it is not: an authorization. With both sides
  generated in one cycle the equality of the hash is an integrity check of the cycle; each workflow still
  compares the hash with the configuration it renders itself, and the authorization is the policy that the
  approval workflow evaluates.
* op id of the cycle: ``op-cycle-r<run id>-a<attempt>``, new at every attempt. The promotion keeps deriving
  its own ``op-promote-...`` from its run.
* the chained values: ``build_run`` and ``release`` from the build run that was dispatched; ``digests`` from
  the ``publish-evidence`` artifact of that run, checked against the catalog of the pinned commit and against
  its own read-back; ``signature`` and the evidence references from the run that produced each of them;
  ``smoke_runs`` from the consumer smoke run of each unit; ``operation`` and ``operation_sha`` from the
  promotion run.

Rules, each with the mechanism that holds it and what it does not cover:

* The commit of a dispatch is the head of ``develop`` at that moment, and only a proven head. Every workflow of the
  chain runs the file of the ref it was dispatched on and refuses a ``sha`` that is not the head of that ref
  (``sha == GITHUB_SHA``); a dispatch cannot pin an older commit. So when ``develop`` moves in the middle of the
  cycle the next stages run on the new head, and the cycle goes on only when it is proven, by the API, that nothing
  the cycle consumes changed: (1) the sha the cycle started at is the base of the new head (``compare`` says
  ``ahead``, ``behind_by`` 0, same base and merge base, no rewrite; and, after a first advance, the last accepted
  head is an ancestor too); (2) the list of changed files is whole (the API shows at most 300, so 300 or more is
  a HOLD, and the commits listed are exactly ``total_commits``, the last one the new head, at most 50); (3) every
  changed file, and the old name of every renamed one, is in the closed list of inert paths: ``docs/`` except
  ``docs/engineering/contrato-composicao-cli-cl-09.md`` (the promotion hashes it into the attestation), and the
  files ``AGENTS.md``, ``CONTRIBUTING.md`` and ``CONTRIBUTORS.md`` of the root. Everything else is consumed
  (workflows, ``pipeline/``, ``src/`` and ``setup.py``/``pyproject.toml``, ``policies/``, ``tools/``, ``infra/``,
  ``hosted/``, the tests and ``README.md``, which ``pyproject.toml`` reads) and holds the cycle. The comparison is
  always against the sha the cycle started at, so every stage ran on consumed files equal to the ones the runner
  itself read (its installed CLI, catalog, workflow files and the ``promote-dev.yml`` of the hash). Anything not
  proven is a HOLD with its own code (``DEVELOP_MOVED_NOT_READ``, ``_NOT_AHEAD``, ``_TOO_LARGE``,
  ``_INCOMPLETE``, ``_CONSUMED``, ``_LIMIT``) and the data of the comparison. At most six heads are accepted per
  cycle. The adapter reads the head again before the dispatch and refuses one whose ``sha`` is not the head. Not
  covered: a push between that read and the dispatch (the workflows refuse it with ``sha == GITHUB_SHA``) and a
  consumer of an inert path that this reading of the repository did not find.
* The two commits of the chain. ``source_sha`` is the build origin: the ``head_sha`` of the build run, which is
  the head the build was dispatched at. It is what the release records, what ``sign``, ``release-register`` and
  ``approve-policy`` read from the build run, and what the independent read compares (``source_sha`` input equal
  to the ``head_sha`` of the build, not to the ``sha`` of its own stage). Once the build ran it never changes: the
  later stages name it as ``source_sha`` and the adapter checks it against the build run. The ``sha`` input of
  each stage is the proven head at its dispatch.
* No step without the real inputs. A step is prepared by the adapter from the inputs the workflow declares; one
  the adapter refuses is a HOLD, never a dispatch with something left out.
* A failure stops the cycle. Any run that is not completed with ``success``, a dispatch the adapter could not
  settle (rejected, ambiguous, a run with that title that already exists, a destination in use) and a value that
  cannot be read back are HOLD: no later stage is dispatched, nothing is skipped, nothing is retried by this run
  (a resume decides whether a failed stage is dispatched again: see RETRY and REMEDIATE). The one
  read that is repeated is the read-back of a run whose only difference is its title (not rendered yet): the
  adapter reads it again within the polls of the step and never accepts a title that is not the expected one.
  The other is the group of the destination that is not free right before a dispatch (``DESTINATION_UNKNOWN`` or
  ``DESTINATION_BUSY``; nothing was sent): the adapter is called again after a short wait (``DESTINATION_WAIT_SECONDS``,
  at most ``DESTINATION_WAITS`` times, inside the budget of the cycle) and every call reads the group again and sends only if
  it is free, so a run that is alive is never dispatched over. Still not free after the waits: the same HOLD, with
  what each listing of active runs answered, when it was read and its rate-limit numbers (``evidence.destination``; ``at``,
  ``rate``: ``remaining`` and ``reset``, numbers only); free after a wait: the record says it waited (``destination_waits``). The cause of the first ``DESTINATION_UNKNOWN`` (#239 cut 3c-1b) is a hypothesis, and this is
  the mitigation of that hypothesis plus the evidence that settles it.
  The budget is checked before every dispatch and while a run is awaited. A download of the evidence that fails
  in transport is HOLD ``ARTIFACT_TRANSPORT``; the listing must give the digest and the signed address must be
  of the artifact storage.
  Not covered: what a failed run left in the destination; the record says the run, and the independent read
  and the policy are what judge the destination.
* TRUST, SCAN, coverage, the consumer smoke result and the approval are judged by the workflows and by the
  policy, inside their own runs. The runner reads only the conclusion of each run and the evidence it must
  hand to the next step. It never approves and never promotes: it dispatches the workflows that do.
* One consumer smoke run per unit, and a build, a registration, an approval, a promotion and an independent
  read for the whole selection; sign runs per unit. The adapter refuses two steps of one unit and workflow.
* Authorization. The adapter asks for an authorizer. The one here answers yes only inside the run of
  ``cycle-dev.yml`` dispatched on ``develop`` of this repository, for a workflow of the chain, for DEV, at the
  sha of the cycle. It is the decision of the owner to run the proven DEV chain without a human step (D51,
  D52), applied by the context of this run; it is not a record of an owner decision and it is not read from
  anything a dispatch can write.
* A re-run of the same run (another attempt) is the same cycle with a new cycle op id. The adapter finds the
  build run of the first attempt by its title and stops with HOLD ``PRIOR_RUN_EXISTS`` before dispatching:
  nothing is written twice. A cycle that stopped is not re-run: it is resumed (next rule).
* Resume (cut 3b). ``--from-run <run id>[-a<attempt>]`` starts a new cycle run that goes on from the last stage
  PROVEN of an interrupted one (HOLD, failure, cancelled, timed out). It is the same cycle (the same window, units,
  configuration hash and start sha) under a new op id, a new run and a new attempt number, linked to the original
  in ``resumed_from``. What it reads, by GET, and what it proves:
  (1) the record of the earlier cycle: the run (workflow, branch, event, a title with the units and the sha, a
  conclusion that a resume may start from) and its artifact ``cycle-dev-record-r<run>-a<attempt>`` hashed to the
  digest of the listing; the repository, workflow, window, units, configuration hash and sha of the record must
  be the ones of this resume (the hash is recomputed from the variables), and the stages of the record must be a
  prefix of the chain in its order; (2) the sha of this resume: it is the start sha or a proven, inert advance of
  it (the rule of the cut 3a, the original sha stays the reference), and the last head of the record is its
  ancestor; (3) for EVERY stage of the chain, the runs with its title (a listing), not only the run of the record:
  the run must be the one recorded, alone, of the sha the cycle accepted, and is read again (workflow, branch, sha,
  event, title, ids and creation time in the window of the cycle); the key of the step (``step_sha256``) is
  computed again from the values this resume reads (digests of the ``publish-evidence`` of the build, release,
  runs of the signatures and of the smokes, operation of the promotion) and must be equal to the recorded one.
  Only a run concluded ``success`` that passed all of it is inherited (with its proof in the new record); a stage
  recorded as success that reads otherwise is a HOLD. The record is never the proof: the API is.
  A stage with no run is dispatched, once, by the same path as in a fresh cycle (same guards, same adapter, which
  refuses a title that already has a run). A run in flight or not read is a HOLD, never a dispatch on top of it. A
  failed run is dispatched again only when the policy of #243 (``cycle_retry_policy``) authorizes it and the table
  of stages lets the runner act (RETRY and REMEDIATE below); every other failed run is HOLD (``RETRY_NOT_AUTHORIZED``,
  with the class, the effect and the cause, or the code of the table). Never twice: ``promote`` is not dispatched when
  any run with the title of its release exists (or a promotion of
  that release by another title), or when an earlier attempt to dispatch it was not settled; a dispatch whose answer
  was lost is adopted only when the listing shows exactly one run that agrees with every identifier, otherwise
  HOLD. A second resume of the same run finds the first (a title ``... resume <run>``) and stops with
  ``RESUME_EXISTS``; at most ``max_attempts`` of #243 cycle runs (the original included) per window.
  Not covered: the destination (the runner reads runs and their evidence, never the destination: the independent
  read is the stage that does), a cause of failure that the API does not give as a structured field (the runner
  reads conclusions, jobs and steps, never logs, annotations or the text of a step), and a lost run that the
  listing no longer shows.
* RETRY and REMEDIATE (#235). In a resume, a stage whose run ended without success is decided by the policy from the
  CAUSE (``failure_code``: the conclusion of the run, of its jobs and of their steps; ``cycle_failure_evidence``), the
  EFFECT (the adapter: ``NONE`` only when no writer job of the run ran) and the ATTEMPTS (the failed runs of the
  stage: the earlier ones are in ``retried_runs`` of the stage entry, the one in hand counts too). A cause the API
  does not prove has no code, and no code is HOLD; a gate that refuses (TRUST, SCAN, coverage, smoke, policy) is a
  ``failure``, so it is never dispatched again. The table of stages (``NEVER_REDISPATCHED``, ``RECONCILE_BY_RERUN``)
  says what the runner then does: RETRY (a transient cause, effect NONE) is a new dispatch of the same step; REMEDIATE
  with RECONCILE is a new dispatch only of ``register`` and ``approve``, which are create-once and whose own run reads
  what exists before it writes (the run is the reconciliation, and the runner judges its result like any stage);
  ``promote`` is never dispatched again; every other REMEDIATE is a HOLD (``RECONCILE_NOT_AVAILABLE``). The effect is
  NONE only with the writer job listed and not begun (``skipped``, or with no start time): a writer job that is not in the
  listing is UNKNOWN. ``max_duration_seconds`` counts from the start of the run that decides (the bound of one execution,
  as the contract of #235 defines it), ``max_attempts`` across the runs. The new
  dispatch goes through the same path as any stage (the same guards, the adapter, the destination group, the budget
  check), after the backoff of the policy, and the adapter is told which earlier runs may carry the title; nothing
  else may. One new dispatch per stage per resume run; the cycle runs of a window are bounded by ``max_attempts``.
  Every decision, executed or not, is in ``decisions`` of the record with the cause, its basis, the effect, the class,
  the policy answer and what was requested. A failure in a run that is not a resume stays a HOLD (a resume decides).
* FinOps (#238, D60 section 8). The consumption of the cycle (every run of its stages, the failed attempts and the earlier
  cycle runs; seconds measured, minutes estimated, no money) is measured by GET at the end of every run and kept in
  ``finops.measurement``; the run that measures is in progress, so it is named and left out and the report says it is partial;
  a measurement that cannot be made never changes the outcome. With ``--finops-params`` the dispatch is checked first
  (``cycle_finops.check``, the modules of #244 and #247): the technical limits of #235 and invalid input stop it (HOLD
  ``BUDGET_HOLD``, no gate is touched) and so does a cap read from a real billing; with no financial block in the parameters
  nothing can be held for money, and the estimate of the threshold, a reading that is missing or old and a cap read from an
  estimate are reported and never stop a necessary update, unless the parameters say ``on_threshold: hold``. The alert (50,
  75, 90 by default) is in ``finops.alert`` of the record (a stable shape, ``schema`` 1, for the daily summary of #220) and,
  with the destination ``log`` (the default), an annotation of the run; a level is said once per CYCLE: the levels the earlier
  runs emitted come from their record. The consumption of the month is an input of the parameters: reading it needs a
  permission of the organisation and Billing is not changed.
* The record. ``cycle-record.json`` is written after each stage and holds only identifiers: run ids, urls of
  runs, units, the window, the hash of the configuration, the chain of shas (``continuity``: the sha the cycle
  started at, the build sha, and each accepted advance with its base, head, number of commits and files, the
  inert paths and the stage it came before) and, in a HOLD, its code, the data of the comparison and the
  expected and observed run titles (unit ids and the window). The three repository variables are masked by the runner before it prints
  anything and never written to the record; the header of the workflow step lists its environment before the
  runner starts, so the log of the step still shows the repository variables (open, see the workflow).

What it does not do: it does not choose units (the units are the input; the selector is #216), it does not
read the cycle resolver, the cycle core, the composition or the observer, it does not enable a schedule, it does
not follow ``develop`` past an advance it cannot prove, it does not cancel anything (a resume dispatches only a
stage that has no run, or a failed one that RETRY and REMEDIATE allow), it does not hold a lease of its own (the group
of the destination, the adapter's read of it and the create-once records are what serialize the writers: see the
contract of #235), and it does not read the destination. The adapter's real reader and transport have been exercised only against simulated answers.

Exit 0: every stage of the chain ended with success. Exit 3: HOLD (the record says where and why). Exit 2: wrong
usage, or the context of the run is not the one the cycle is authorized in.
"""
import sys
sys.dont_write_bytecode = True

import argparse
import hashlib
from http.client import HTTPException
import io
from importlib import util
import json
import os
from pathlib import Path
import re
import time
import zipfile
from urllib.error import HTTPError
from urllib.request import Request, build_opener, HTTPRedirectHandler


def _sibling(name):
    """A component of the cycle, loaded from the folder of this file without touching sys.path."""
    path = Path(__file__).resolve().with_name(f'{name}.py')
    loaded = sys.modules.get(name)
    if loaded is not None and getattr(loaded, '__file__', None) == str(path):
        return loaded
    spec = util.spec_from_file_location(name, path)
    module = util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _isolated(name):
    """A component that puts its own folder on ``sys.path`` to import its neighbours (the retry policy, the FinOps
    modules), loaded by file like the others. The path is restored, so the runner stays isolated."""
    saved = list(sys.path)
    try:
        return _sibling(name)
    finally:
        sys.path[:] = saved


adapter = _sibling('cycle_actions_adapter')
catalog_unit = _sibling('catalog_unit')
retry = _isolated('cycle_retry_policy')
evidence_of = _sibling('cycle_failure_evidence')
cycle_finops = _isolated('cycle_finops')

SCHEMA = 1
RECORD = 'cycle-record'
REPOSITORY = adapter.REPOSITORY
WORKFLOW_FILE = 'cycle-dev.yml'
OWN_GROUP = 'factory-v2-cycle-DEV'
WINDOW = re.compile(r'[a-z0-9][a-z0-9-]{2,62}')
WINDOW_PREFIX = 'dev-v2-cycle-r'
MAX_UNITS = 4              # a budget of one run (the job limit is 360 minutes), not a rule of the chain
# Continuity when develop advances in the middle of a cycle (#239 cut 3a). The list is closed: a path that is not
# in it is consumed by the chain and holds the cycle. The one file of docs/ the promotion reads (it hashes it
# into the attestation) is not inert; README.md is read by pyproject.toml, so it is not either.
INERT_DIRECTORY = 'docs/'
CONSUMED_DOCUMENT = 'docs/engineering/contrato-composicao-cli-cl-09.md'
INERT_FILES = ('AGENTS.md', 'CONTRIBUTING.md', 'CONTRIBUTORS.md')
MAX_ADVANCE_COMMITS = 50   # commits between the start of the cycle and a new head (the API lists up to 250)
COMPARE_FILES_SHOWN = 300  # the API shows up to 300 files for the whole comparison: a list this long may be cut
MAX_ADVANCES = 6           # distinct heads a cycle accepts after the one it started at
COMPARE_PAGE = 100
REGISTRY_PREFIX = 'image-base-'
EVIDENCE_PREFIX = 'publish-evidence-'
MAX_EVIDENCE_BYTES = 1_000_000
# The signed address the API redirects an artifact download to (read from the real service, #239): the blob
# storage of the artifacts. Any other host is a HOLD, not a download.
ARTIFACT_HOST = re.compile(r'https://productionresultssa[0-9]{1,3}\.blob\.core\.windows\.net/[^\s]*')
DIGEST = re.compile(r'sha256:[0-9a-f]{64}')
POLL_SECONDS = 30
SETTLE_POLLS = 6
SETTLE_SECONDS = 10
# The destination group that is not free right before a dispatch (#239 cut 3c-1b). In the first real cycle the read of the
# group answered UNKNOWN two seconds after the run of the stage before had concluded, with no run alive in the group (the
# listing of active runs was not read to its end): not a busy destination, which would have been BUSY. A short, bounded wait
# and a new read give a listing that is in the middle of a change the time to settle. After the waits it is the same HOLD,
# without a dispatch, with what each listing answered; a run that is alive is never dispatched over: every new call of the
# adapter reads the group again and sends only if it is free.
DESTINATION_NOT_FREE = ('DESTINATION_UNKNOWN', 'DESTINATION_BUSY')
DESTINATION_WAITS = 3
# #179 (the slot of 05/12 02:17Z): the listing of a status said ``total_count`` 1 and gave 0 rows, twice in a row one second apart, and the
# guard held a cycle that was free. A count that is larger than the rows of its only page is a lag of the listing, not a writer: the guard
# reads the destination again, completely, after each of these waits (seconds, at most 50 in all), and holds when the gap persists.
DESTINATION_GAP_WAITS = (5, 15, 30)
DESTINATION_WAIT_SECONDS = SETTLE_SECONDS
UNREAD_LIMIT = 10          # consecutive reads of a run that do not answer before the cycle holds
DEADLINE_MINUTES = 340
VARIABLES_JSON = 'CYCLE_REPOSITORY_VARIABLES'
VARIABLES = ('FACTORY_V2_DEV_ACCOUNT', 'FACTORY_V2_DEV_OPERATOR_ROLE_ARN', 'FACTORY_V2_DEV_RECORDS_BUCKET')
EXPAND = {'${account}': 'FACTORY_V2_DEV_ACCOUNT', '${role_arn}': 'FACTORY_V2_DEV_OPERATOR_ROLE_ARN',
          '${bucket}': 'FACTORY_V2_DEV_RECORDS_BUCKET'}
TEMPLATE_OPEN = '          cat > "$base/config/dev.toml" <<EOF'
TEMPLATE_CLOSE = '          EOF'
INDENT = ' ' * 10
PROMOTE = 'promote-dev.yml'
# Resume (cut 3b).
RECORD_FILE = 'cycle-record.json'
RECORD_ARTIFACT = 'cycle-dev-record-r{run}-a{attempt}'
CYCLE_WORKFLOW_PATH = f'.github/workflows/{WORKFLOW_FILE}'
# Pins of the one post-effect HOLD admitted for closure by #179/7333766417.
# They identify existing evidence and never serve as dispatch or resume inputs.
D17_HOLD_RUN = 46795777125
D17_HOLD_SHA = '1f1f72e5ca5c82b4909bc34bb59353e3a2999e44'
D17_HOLD_RECORD = (15564970515, 'sha256:20b5e9a55fccd3a1a12cc3fddbd92031ecc8c5817be08f96e2bccdf25d92ebfe')
D17_APPROVAL_RUN = 46796748410
D17_APPROVAL_REPORT = (15565005417, 'sha256:a3c148e10f29d0f39938089774c7787b5ef3f4c13e740c62ed23e1403ac258c6')
D17_HOLD_UNIT = 'nodejs24'
D17_HOLD_RELEASE = 'r46795880386-a1'
D17_READBACK_WORKFLOW = 'health-collect-dev.yml'
D17_READBACK_WINDOW = f'dev-v2-hold-r{D17_HOLD_RUN}'
D17_READBACK_TITLE = f'DEV registry readback {D17_READBACK_WINDOW}'
D17_CLOSED = 'CLOSED_AFTER_REMEDIATION'
# The single continuity incident admitted by #235/7384752018.
MOVED_HOLD_RUN = 47116874152
MOVED_HOLD_PARENT = 47116615496
MOVED_HOLD_BUILD = 47117016491
MOVED_HOLD_SIGN = 47117433675
MOVED_HOLD_UNIT = 'go1-26'
MOVED_HOLD_RELEASE = f'r{MOVED_HOLD_BUILD}-a1'
MOVED_HOLD_SHA = '673454ba4fe176a55463cf74410092a44bb0592b'
MOVED_HOLD_HEAD = '91d9661b39d1dcac9136053d30956a731e83f639'
MOVED_HOLD_WINDOW = '2026-12-03T00:00:00Z'
MOVED_HOLD_KEY = 'cb006e13d541b7848961e28a36b4afcd430172714144ff8280726e0e8e0ce89d'
MOVED_HOLD_ARTIFACTS = {
    'cycle': (15724483484, 'sha256:3a3f0280744263e3577fe3ee04a3af44ed0321c37b022dfb5dbccb7ec1bbce7b'),
    'decision': (15726851563, 'sha256:0ea7af4e17d4ea1f1d3bf60e2001b435b1e973b5d2c0a25590d780bb7d5aec87'),
    'intent': (15725992699, 'sha256:9627ac8e64de4bc95adfe2703a6374dee9be326754a069f2cb8263ffee6b6085'),
    'receipt': (15725797856, 'sha256:d7bb0a22aceddcb4e937f0eb8fffec140b5ad2f9b1c74ec57ae9e7d6140ebf28'),
    'publish': (15726783154, 'sha256:f1138d63ca6923a1e5b786031c4665b1e6a193eb4ab0d53940acb88bd4d081a0'),
    'sign': (15724987879, 'sha256:f48df9587a1b856d68e2243bd1faf14bd6671d335bf451ecd40527ee83e47cc9'),
}
MOVED_HOLD_DIGESTS = {
    'go1-26': 'sha256:b8be3ff861e14fe4de186b2391bdbf264ebf079a35adb7ea128352cd0d36daea',
    'go1-26-dev': 'sha256:20bdd1350b48bae87a8ffeba4f280d0ad668516274eb893891919dc5f44162a9',
}
# The prior promoted release and independently read digests in the Go baseline.
MOVED_HOLD_STABLE_RELEASE = 'r44981190456-a1'
MOVED_HOLD_STABLE = {
    'go1-26': 'sha256:47903382fce8f760b0639f974427a8003c489d6aa39309f49ee19143c37b34c9',
    'go1-26-dev': 'sha256:946a3830aa8d3ed6d0cb0d9065d9255bdc9bacc87ada80d7c846d38e398e56e6',
}
MOVED_HOLD_READBACK_WINDOW = f'dev-v2-hold-r{MOVED_HOLD_RUN}'
MOVED_CLOSED = 'CLOSED_AFTER_DEVELOP_MOVED'
RESUME_INPUT = re.compile(r'([1-9][0-9]{0,18})(?:-a([1-9][0-9]{0,18}))?')
SCHEDULE_ID = r'[1-9][0-9]{0,18}'
DECISION_TOKEN = rf'r{SCHEDULE_ID}-a{SCHEDULE_ID}\.{SCHEDULE_ID}\.{adapter.SHA256}\.{adapter.SHA256}'
CYCLE_TITLE = re.compile(r'cycle DEV ([a-z0-9][a-z0-9 -]*) at ([0-9a-f]{40})'
                         rf'(?:(?: resume ([1-9][0-9]*(?:-a[1-9][0-9]*)?))|(?: decision ({DECISION_TOKEN})))?')
SCHEDULE_PATH = '.github/workflows/cycle-schedule.yml'
SCHEDULE_POST_STEP = 'Dispatch through the cycle runner'
PIN_POST_STEP = 'Dispatch mechanical PINs '
PIN_UNSENT_STEP = 'Record PINs stopped before POST '
PIN_WORKFLOW = 'mechanical-update-open.yml'
PIN_MERGE_WORKFLOW = 'mechanical-update.yml'
PIN_MERGE_POST_STEP = 'Dispatch mechanical merge '
PIN_MERGE_INTENT = 'cycle-schedule-pin-merge-intent-'
PIN_MERGE_UPLOAD_STEP = 'Record the mechanical merge intent'
PIN_MERGE_RETRY = frozenset(('CI_INCONCLUSIVE', 'CHECKS_INCOMPLETE', 'PR_NOT_CLEAN'))
PIN_MERGE_EXITS = {'MERGED': '0', 'ALREADY_MERGED': '0', 'HOLD': '2',
                   'MERGED_UNVERIFIED': '3', 'MERGE_OUTCOME_UNKNOWN': '4'}
# The protected cycle-schedule.yml at #324 (1b096c2b) and #307 (ea45d10d) had no PIN sender.
PRE_PIN_SCHEDULE_SHA256 = '3306fb5c80cc793934ad74a9317643aa03d2ac1a81e6dabaefdac5df47e1f6f1'
# The governed build stays closed until the reviewed first-writer preflight is present in the evaluated commit.
# #237, PR #312: reviewed first publish workflow and both implementations it extracts from GITHUB_SHA.
# A cherry-pick with identical bytes is sufficient. Changing the gate requires reviewing its new content.
PREFLIGHT_FILES = {
    '.github/workflows/build-scan-publish-dev.yml': 'db090113496b2c39bbfb77d3ada55950972dc46e64b43a309040d53a60133ef5',  # #384 (the lock of apko), P0 #217 (apko v1.5.22)
    'pipeline/scripts/s3_records_preflight.py': '1a9175d32944bd3df1aabdbc497ca26aff3b4dd13a245197f724931b2a238b4c',
    'pipeline/scripts/s3_records_publish_preflight.py': 'e49b846977343bbe91b70c33bbc9919baa175c4cf2da15a819330f06252c3001',
}
# #280/#312 bind the same records preflight before the first register, approve and promote writer, respectively.
RECOVERY_PREFLIGHT = {
    'register': 'cdccaf26b48170212b17a2ba5b30dcf18a76fe284c429434ad183aab4e7520f4',
    'approve': 'a7fb57ce436e84fe95eb75219b2ab7b5429c9c00271f4e18d7bff8f3d994a592',
    'promote': '1d3011b3ef1d1698564e3034ed3d5cf1449199fc9746347e8c3b8087603ae5df',
}
# GitHub Actions permits a rerun within 30 days of creation and execution for up to 35 days including waits.
# https://docs.github.com/en/actions/how-tos/manage-workflow-runs/re-run-workflows-and-jobs
# https://docs.github.com/en/actions/reference/limits
PRODUCER_LOOKBACK_DAYS = 65
RESUMABLE_CONCLUSIONS = ('success', 'failure', 'cancelled', 'timed_out')
# The outcomes of the adapter after which nothing was sent (the adapter returns them before the request leaves).
# Any other outcome (DISPATCHED, DISPATCHED_UNREAD, RECONCILED_BY_LISTING, AMBIGUOUS, an unknown one) may have
# started a run.
NOT_SENT = ('DRY_RUN', 'REFUSED', 'NOT_AUTHORIZED', 'PRIOR_ATTEMPT_EXISTS', 'PRIOR_RUN_EXISTS', 'DESTINATION_BUSY',
            'DESTINATION_UNKNOWN', 'UNKNOWN', 'REJECTED')
QUIET_SECONDS = 300        # a dispatch that was not settled and left no run is read again only this long after the earlier run ended
ORIGINS = ('DISPATCHED', 'INHERITED', 'CARRIED', 'OBSERVED')
LINK_FIELDS = ('run_id', 'attempt', 'op_id', 'outcome', 'conclusion', 'hold', 'hold_stage')   # one cycle run of the chain

# What the runner may do with a stage after a run of it failed (#235). The policy of #243 decides RETRY, REMEDIATE or
# HOLD from the cause and the effect; this table says which stages the runner may then dispatch again, and why:
# * RETRY (a transient cause and an effect that is provably NONE: no writer job of the run ran) is a new dispatch of the
#   same step for every stage but the promotion;
# * REMEDIATE with the action RECONCILE is a new dispatch only of a stage whose own run reads what exists before it
#   writes and writes create-once: ``register`` (the release record is create-once, an identical record is answered
#   ALREADY_PRESENT and a different one is refused) and ``approve`` (an approval that exists ends the run with
#   ALREADY_APPROVED, without judging and without writing). The stage's run is the read; the runner judges its result.
#   The signature, the build with a publish job that ran and every other action (REPLAN, REPRODUCE_EVIDENCE) have no
#   such read, so they stay HOLD;
# * the promotion is never dispatched again by the runner: only the independent read of the destination decides what a
#   promotion did, and no read of a failed promotion exists in the chain.
NEVER_REDISPATCHED = ('promote',)
RECONCILE_BY_RERUN = ('register', 'approve')
MAX_DECISIONS = 40

STAGES = ('build', 'sign', 'register', 'consumer_smoke', 'approve', 'promote', 'independent_read')
STAGE_WORKFLOW = {'build': adapter.BUILD_WORKFLOW, 'sign': 'sign-dev.yml', 'register': 'release-register-dev.yml',
                  'consumer_smoke': 'consumer-smoke-dev.yml', 'approve': 'approve-policy-dev.yml',
                  'promote': PROMOTE, 'independent_read': 'independent-read-dev.yml'}

NOT_VERIFIED = (
    'what a failed run left in the destination: the independent read and the policy judge the destination',
    'that a push did not reach develop between the read of its head and the dispatch: the workflows compare sha with their own',
    'that no stage consumes a path the continuity rule lists as inert but this reading of the repository did not find',
    'TRUST, SCAN, coverage and the smoke result: they are judged inside the workflows and by the policy',
    'that the adapter real reader and transport work against the real service: only simulated answers were used',
    'what the destination holds: a resume reads runs and their evidence, the independent read is the stage that reads the destination',
)


class Refused(Exception):
    """The start of the cycle is refused: a value or the context of the run is not the one the cycle is for."""


class Hold(Exception):
    """The cycle stops here. Nothing later is dispatched and nothing is repeated."""

    def __init__(self, code, detail, stage=None, units=None, expected_title=None, observed_title=None,
                 evidence=None, cause=None):
        super().__init__(f'{code}: {detail}')
        self.code, self.detail, self.stage, self.units = code, detail, stage, units
        self.expected_title, self.observed_title = expected_title, observed_title
        self.evidence, self.cause = evidence, cause


class ListingNotes:
    """The reader of one call of the adapter (GET only, it has no other method) that keeps the shape of every listing of
    active runs it answers: the status asked, the page, the HTTP status, ``total_count``, the rows read and how many of
    them did not say their workflow, and, since #239 cut 3c-1c, when it was read (``at``, UTC, from the clock given) and the two
    numbers of the rate limit of that answer (``rate``: ``remaining`` and ``reset``, only when the reader says them: the real one
    does, ``RateReader``). The adapter keeps only "the group of the destination is not free"; this is what a HOLD needs to say
    why. It reads nothing of its own and changes no answer."""

    LIMIT = 20
    FILTERED_LIMIT = 1000
    READ_ERRORS = {'BudgetExceeded', 'DeadlineExceeded', 'ReadTimeout', 'TimeoutError', 'ClientError', 'OSError',
                   'URLError', 'HTTPError', 'HTTPException', 'ConnectionError', 'ConnectionResetError', 'IncompleteRead'}

    def __init__(self, reader, repository, clock=None, workflows=None, except_child=None):
        self._reader, self._path, self.notes = reader, f'/repos/{repository}/actions/runs', []
        self._clock = clock
        self._workflows = workflows
        self._except_child = except_child
        self.active_ids = set()
        self.can_reread = True
        self._totals = {}
        self._previous = {}          # the total of the page before, by status: a rise from it is never a run that ended
        self._status_rows = 0
        self.changed_total = False
        self.total_rose = False      # a total larger than the first one read of its status: never a run that ended (#179)
        self.excess_rows = False
        self.count_gap = False       # a page 1 that gave fewer rows than its total, the total being of one page (#179)
        self.page_problem = None

    def get(self, path, query):
        watched = path == self._path and 'status' in query
        try:
            status, body = self._reader.get(path, query)
        except Exception as error:
            if watched:
                name = type(error).__name__
                name = name if name in self.READ_ERRORS else 'ReadError'
                note = {'status': query.get('status'), 'page': query.get('page'), 'error': name}
                self.page_problem = name
                http = getattr(error, 'http_status', None)
                if type(http) is int and 100 <= http <= 599:
                    note['http'] = http
                    self.page_problem = f'{name} reading HTTP {http}'
                self._note(note)
            raise
        if watched:
            rows = body.get('workflow_runs') if isinstance(body, dict) else None
            total = body.get('total_count') if isinstance(body, dict) else None
            if self._workflows is not None:
                self._observe_page(status, query, total, rows)
            self._note({'status': query.get('status'), 'page': query.get('page'), 'http': status if type(status) is int else None,
                        'total_count': total if type(total) is int else None,
                        'rows': len(rows) if isinstance(rows, list) else None,
                        'without_path': len([row for row in rows if not (isinstance(row, dict) and isinstance(row.get('path'), str)
                                                                         and row['path'])]) if isinstance(rows, list) else None})
        return status, body

    def _observe_page(self, status, query, total, rows):
        # A filtered GitHub listing exposes at most 1,000 results. A capped tail, malformed
        # row or exhausted rate limit cannot establish a transient change of page count.
        rate = getattr(self._reader, 'last_rate', None) or {}
        page = query['page']
        if type(total) is int and self._totals.setdefault(query['status'], total) != total:
            self.changed_total = True
        if type(total) is int:
            if total > self._previous.get(query['status'], total) or total > self._totals[query['status']]:
                self.total_rose = True       # compared with the page before and with the first one: 4, 3, 4 is a rise
            self._previous[query['status']] = total
        limit = min(self.FILTERED_LIMIT, adapter.MAX_PAGES * adapter.PAGE_SIZE)
        if status != 200:
            self.page_problem = f'HTTP {status}' if type(status) is int and 100 <= status <= 599 else 'invalid HTTP status'
        elif type(total) is not int or total < 0:
            self.page_problem = 'malformed active listing'
        elif total > limit or (page - 1) * adapter.PAGE_SIZE >= limit:
            self.page_problem = 'active listing exceeds the readable limit'
        if page >= adapter.MAX_PAGES or rate.get('remaining') == 0:
            self.can_reread = False
        if not isinstance(rows, list):
            self.page_problem = self.page_problem or 'malformed active listing'
            return
        # The adapter counts distinct IDs. A complete filter must also contain exactly
        # total raw rows across its pages. The same run may appear again under a different status.
        self._status_rows = (0 if page == 1 else self._status_rows) + len(rows)
        if page == 1 and type(total) is int and len(rows) < total <= adapter.PAGE_SIZE:
            self.count_gap = True
        if type(total) is int and self._status_rows > total:
            self.excess_rows = True
        if len(rows) > adapter.PAGE_SIZE:
            self.page_problem = self.page_problem or 'oversized active listing page'
        for row in rows:
            if not isinstance(row, dict) or not _whole(row.get('id')) or not isinstance(row.get('path'), str) or not row['path']:
                self.page_problem = self.page_problem or 'active run lacks a valid ID or workflow'
            else:
                path = row['path'].split('@', 1)[0]
                if row['id'] == self._except_child and path != CYCLE_WORKFLOW_PATH:
                    self.page_problem = 'the child ID appeared under another workflow'
                if path in self._workflows and len(self.active_ids) < self.LIMIT:
                    self.active_ids.add(row['id'])

    def _note(self, note):
        if self._clock is not None:
            note = dict(note, at=time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(self._clock())))
        rate = getattr(self._reader, 'last_rate', None)
        if isinstance(rate, dict):
            numbers = {k: rate[k] for k in ('remaining', 'reset') if type(rate.get(k)) is int and rate[k] >= 0}
            if numbers:
                note['rate'] = numbers
        if len(self.notes) < self.LIMIT:
            self.notes.append(note)
        elif self._workflows is not None:
            self.notes[-1] = note   # retain the terminal page in the bounded diagnostic

    def take(self):
        taken, self.notes = self.notes, []
        return taken


def read_active_destination(reader, repository, paths, *, clock=None, before_reread=None, except_child=None,
                            gap_waits=(), sleep=None, before_wait=None):
    """Read the whole destination. Only a short/inconsistent listing may receive a second complete scan.

    ``gap_waits`` (seconds, empty by default: the readers that do not give it keep the single immediate reread) adds, after the second
    scan, one more complete scan after each wait, but only while every reason to doubt is a count larger than the rows of its only page
    (#179): no writer seen, no page problem, no changed total, no excess of rows and a rate limit that is not spent. A total that only
    fell between pages (a run that ended during the reading, as the parent of the schedule ends its self-healing) waits the same way and
    is accepted only by a later scan that is coherent; a total that rose, or a fall with more rows than the total, is not waited for. A gap that is
    still there after the last wait is the same UNKNOWN, with every reading in the evidence. ``before_wait`` runs before each wait (the
    caller's revalidation) and may raise; ``sleep`` is injected, ``time.sleep`` by default."""
    paths = set(paths)
    readings = []
    short_listing = 'the listing was not read to its end'
    changed_total = 'the reported total changed between pages'
    excess_rows = 'one status returned more rows than its reported total'
    waits = list(gap_waits)
    attempt = 0
    rose = False
    while True:
        notes = ListingNotes(reader, repository, clock, paths, except_child)
        state = adapter.destination_state(notes, repository, {'workflows': paths})
        # destination_state discards prior and partial pages when one listing fails.
        # An observed writer is still a reason to refuse, even if it disappears on another read.
        seen = notes.active_ids - {except_child}
        rose = rose or notes.total_rose
        if notes.excess_rows:
            reason = notes.page_problem or (changed_total if notes.changed_total else excess_rows)
            state = {'state': 'UNKNOWN', 'active': [], 'reason': reason}
        elif state['state'] != 'UNKNOWN' and seen - {row['id'] for row in state['active']}:
            state = {'state': 'UNKNOWN', 'active': [], 'reason': 'an active writer changed within the listing'}
        elif notes.page_problem and (state['state'] == 'UNKNOWN' or not seen):
            state = {'state': 'UNKNOWN', 'active': [], 'reason': notes.page_problem}
        elif notes.changed_total and (state['state'] == 'UNKNOWN' or not seen):
            # The adapter compares unique rows with the last total. Shrinkage can satisfy that
            # equality without the earlier total ever having been read.
            state = {'state': 'UNKNOWN', 'active': [], 'reason': changed_total}
        elif state['state'] != 'UNKNOWN':
            # Only a coherent scan can exclude the authenticated child. Keep its observed ID in the diagnostic.
            active = [row for row in state['active'] if row['id'] != except_child]
            reason = 'a managed workflow is active' if active else 'no managed workflow is active'
            if not active and state['active']:
                reason = 'only the authenticated child is active'
            state = {'state': 'BUSY' if active else 'FREE', 'active': active, 'reason': reason}
        elif state['reason'] != short_listing:
            state['reason'] = 'the active listing could not be read'
        readings.append({'state': state['state'], 'reason': state['reason'], 'active_ids': sorted(notes.active_ids), 'listings': notes.take()})
        doubtful = (state['state'] == 'UNKNOWN' and state['reason'] in (short_listing, changed_total, excess_rows)
                    and not notes.page_problem and notes.can_reread and not seen)
        if not doubtful:
            break
        if attempt == 0:
            if before_reread is not None and before_reread() is False:
                break
        else:
            gap_only = (state['reason'] == short_listing and notes.count_gap and not notes.changed_total and not notes.excess_rows
                        # a total that only fell between pages is a run that ended during the reading (the parent of the
                        # schedule finishing its self-healing): it waits like the gap; only a later coherent scan is accepted
                        or notes.changed_total and not rose and not notes.excess_rows)
            if not (waits and gap_only):
                break
            if before_wait is not None:
                before_wait()
            (time.sleep if sleep is None else sleep)(waits.pop(0))
        attempt += 1
    if rose and state['state'] == 'FREE':
        # a total that rose in any reading is a run that appeared, not one that ended: no later coherent scan frees the destination
        state = {'state': 'UNKNOWN', 'active': [], 'reason': changed_total}
    return {**state, 'readings': readings}


# ---- what the cycle generates -----------------------------------------------------------------

def _positive(value, name):
    if not isinstance(value, str) or re.fullmatch(r'[1-9][0-9]{0,18}', value) is None:
        raise Refused(f'{name} is not a positive number')
    return value


def cycle_window(run_id):
    """One window for one cycle: the run of the runner. A re-run of the run is the same cycle."""
    window = WINDOW_PREFIX + _positive(run_id, 'run id')
    if WINDOW.fullmatch(window) is None:
        raise Refused('the window is outside ^[a-z0-9][a-z0-9-]{2,62}$')
    return window


def cycle_op_id(run_id, attempt):
    """One op id for one attempt of the cycle."""
    return f"op-cycle-r{_positive(run_id, 'run id')}-a{_positive(attempt, 'run attempt')}"


def config_template(text):
    """The template the shared step of promote-dev.yml renders, with its literal indentation removed.

    The step is read between its two markers: the text must have exactly one opening, every line of the
    block must keep the indentation of the literal YAML block, and the here-document must be closed. Only
    the three expansions of the variables and the window may appear: any other expansion would make a textual
    substitution differ from what bash renders, so it is refused.
    """
    lines = text.split('\n')
    starts = [index for index, line in enumerate(lines) if line == TEMPLATE_OPEN]
    if len(starts) != 1:
        raise Refused(f'{len(starts)} openings of the configuration here-document in {PROMOTE}')
    body = []
    for line in lines[starts[0] + 1:]:
        if line == TEMPLATE_CLOSE:
            break
        if line and not line.startswith(INDENT):
            raise Refused('a line of the configuration template is outside the literal block')
        body.append(line[len(INDENT):])
    else:
        raise Refused('the configuration here-document is not closed')
    template = '\n'.join(body) + '\n'
    rest = template
    for token in list(EXPAND) + ['${DISPATCH_WINDOW}']:
        rest = rest.replace(token, '')
    if '$' in rest or '`' in rest or '\\' in rest:
        raise Refused('the configuration template has an expansion this renderer does not reproduce')
    return template


def read_variables(environ):
    """The three repository variables, in the formats promote-dev.yml checks before it writes them."""
    values = {name: environ.get(name, '') for name in VARIABLES}
    if not any(values.values()) and environ.get(VARIABLES_JSON):
        try:  # the repository variables as the workflow hands them over: one JSON object, three names read
            document = json.loads(environ[VARIABLES_JSON])
        except ValueError as error:
            raise Refused('the repository variables are not a JSON object') from error
        if not isinstance(document, dict):
            raise Refused('the repository variables are not a JSON object')
        values = {name: document.get(name, '') for name in VARIABLES}
        if not all(isinstance(value, str) for value in values.values()):
            raise Refused('a repository variable of the DEV configuration is not text')
    if not all(values.values()):
        raise Refused('the repository variables of the DEV configuration are not set')
    if any('\n' in value or '\r' in value for value in values.values()):
        raise Refused('a repository variable of the DEV configuration has a line break')
    account, role = values['FACTORY_V2_DEV_ACCOUNT'], values['FACTORY_V2_DEV_OPERATOR_ROLE_ARN']
    bucket = values['FACTORY_V2_DEV_RECORDS_BUCKET']
    if re.fullmatch(r'[0-9]{12}', account) is None:
        raise Refused('FACTORY_V2_DEV_ACCOUNT is not 12 digits')
    match = re.fullmatch(r'arn:aws:iam::([0-9]{12}):role/([A-Za-z0-9+=,.@_-]{1,64})', role)
    if match is None or match[1] != account:
        raise Refused('FACTORY_V2_DEV_OPERATOR_ROLE_ARN is not a role ARN of the account')
    if re.fullmatch(r'[a-z0-9][a-z0-9-]{1,61}[a-z0-9]', bucket) is None or '--' in bucket:
        raise Refused('FACTORY_V2_DEV_RECORDS_BUCKET is not a bucket name')
    return values, (account, role, match[2], bucket)


def config_sha256(promote_text, window, values):
    """The SHA-256 of the dev.toml the shared step of promote-dev.yml writes for ``window``."""
    if WINDOW.fullmatch(window or '') is None:
        raise Refused('the window is outside ^[a-z0-9][a-z0-9-]{2,62}$')
    rendered = config_template(promote_text).replace('${DISPATCH_WINDOW}', window)
    for token, name in EXPAND.items():
        rendered = rendered.replace(token, values[name])
    return hashlib.sha256(rendered.encode('utf-8')).hexdigest()


def resolve_units(ask, text):
    """The units of the cycle and their members, in catalog order, from the catalog of the installed CLI."""
    names = text.split() if isinstance(text, str) else []
    if not names or len(names) > MAX_UNITS:
        raise Refused(f'a cycle takes one to {MAX_UNITS} units')
    try:
        if len(names) == 1:
            return [(names[0], list(catalog_unit.members_of(ask, names[0])))]
        return [(unit, list(members)) for unit, members in catalog_unit.named_units(ask, ' '.join(names))]
    except catalog_unit.Refused as error:
        raise Refused(f'the units are not whole units of the catalog: {error}') from error


# ---- continuity: a head of develop that is not the one the cycle started at -----------------------

def is_inert(path):
    """Whether a changed path is in the closed list of paths no stage of the chain consumes."""
    if not isinstance(path, str) or not path or path.startswith('/') or '\\' in path \
            or any(part in ('', '.', '..') for part in path.split('/')):
        return False
    if path == CONSUMED_DOCUMENT:
        return False
    return path.startswith(INERT_DIRECTORY) or path in INERT_FILES


def _count(value):
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def judge_compare(body, base, head):
    """The proof that ``head`` simply advances ``base`` and changed only inert paths, or the HOLD that says why.

    ``body`` is the answer of the API for ``base...head``. Nothing is inferred: a field that is missing or of
    another shape, a status that is not ``ahead``, a base or merge base that is not ``base``, more commits than
    the limit, a list of commits that is not exactly ``total_commits`` ending at ``head``, 300 files or more (the
    API cuts the list there), a rename without its old name and any path outside the inert list are each a HOLD
    with its own code. The first path of a rename counts too: moving a consumed file to ``docs/`` removes it.
    """
    def hold(code, detail, **data):
        raise Hold(code, detail, evidence=dict({'base': base, 'head': head}, **data))

    if not isinstance(body, dict):
        hold('DEVELOP_MOVED_NOT_READ', 'the comparison was not read')
    base_commit, merge_base = body.get('base_commit'), body.get('merge_base_commit')
    status, ahead, behind, total = (body.get(name) for name in ('status', 'ahead_by', 'behind_by', 'total_commits'))
    commits, files = body.get('commits'), body.get('files')
    if not (isinstance(status, str) and _count(ahead) and _count(behind) and _count(total)
            and isinstance(base_commit, dict) and isinstance(merge_base, dict)
            and isinstance(commits, list) and isinstance(files, list)):
        hold('DEVELOP_MOVED_NOT_READ', 'the comparison is not of the shape this reading needs')
    seen = {'status': status, 'ahead_by': ahead, 'behind_by': behind, 'total_commits': total}
    if status != 'ahead' or behind != 0 or ahead != total or total < 1 \
            or base_commit.get('sha') != base or merge_base.get('sha') != base:
        hold('DEVELOP_MOVED_NOT_AHEAD', f'develop is not a simple advance of {base[:12]}: status {status}, '
             f'ahead {ahead}, behind {behind}', **seen)
    if total > MAX_ADVANCE_COMMITS:
        hold('DEVELOP_MOVED_TOO_LARGE', f'{total} commits are more than the {MAX_ADVANCE_COMMITS} this cycle follows',
             **seen)
    listed = [item.get('sha') if isinstance(item, dict) else None for item in commits]
    if len(listed) != total or listed[-1] != head or any(re.fullmatch(adapter.SHA, str(sha)) is None for sha in listed):
        hold('DEVELOP_MOVED_INCOMPLETE', 'the commits listed are not exactly the commits of the comparison', **seen)
    if len(files) >= COMPARE_FILES_SHOWN:
        hold('DEVELOP_MOVED_INCOMPLETE', f'{len(files)} files: the API shows at most {COMPARE_FILES_SHOWN} and the '
             'list may be cut', files=len(files), **seen)
    paths = set()
    for item in files:
        name = item.get('filename') if isinstance(item, dict) else None
        previous = item.get('previous_filename') if isinstance(item, dict) else None
        if not isinstance(name, str) or (previous is not None and not isinstance(previous, str)) \
                or (item.get('status') == 'renamed' and previous is None):
            hold('DEVELOP_MOVED_INCOMPLETE', 'a changed file is not described by its name (and its old name)',
                 files=len(files), **seen)
        paths.update(path for path in (name, previous) if path is not None)
    consumed = sorted(path for path in paths if not is_inert(path))
    if consumed:
        hold('DEVELOP_MOVED_CONSUMED', f'{len(consumed)} changed path(s) are consumed by the chain, for example '
             f'{consumed[0]}', files=len(files), consumed_paths=consumed[:10], consumed_count=len(consumed), **seen)
    return {'base': base, 'head': head, 'commits': total, 'files': len(files), 'inert_paths': sorted(paths)}


# ---- the real parts that are not in the adapter -----------------------------------------------

class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *_arguments, **_options):
        return None


def _rate(headers):
    """{'remaining': n, 'reset': n} from the rate-limit headers of an answer: only the numbers, only the ones present."""
    lowered = {str(name).lower(): value for name, value in headers.items()} if headers is not None else {}
    found = {}
    for name in ('remaining', 'reset'):
        value = lowered.get(f'x-ratelimit-{name}')
        if isinstance(value, str) and re.fullmatch(r'[0-9]{1,12}', value):
            found[name] = int(value)
    return found or None


class _RateOpener:
    """The opener of the real reader, which keeps the two rate-limit numbers of the last answer (also of an HTTP error) and
    returns the answer untouched. It sends nothing of its own."""

    def __init__(self, opener):
        self._opener, self.last = opener, None

    def __call__(self, request, timeout=None):
        try:
            response = self._opener(request, timeout=timeout)
        except HTTPError as error:
            self.last = _rate(error.headers)
            raise
        self.last = _rate(getattr(response, 'headers', None))
        return response


class RateReader(adapter.HttpReader):
    """The adapter's GET reader, with the rate numbers and HTTP status observed before a version refusal."""

    def __init__(self, opener=None, credential=None, timeout=adapter.CLIENT_TIMEOUT):
        self._rate_opener = _RateOpener(build_opener(_NoRedirect()).open if opener is None else opener)
        super().__init__(opener=self._rate_opener, credential=credential, timeout=timeout)

    def get(self, path, query):
        self._rate_opener.last = None
        before = len(self.calls)
        try:
            return super().get(path, query)
        except adapter.ClientError as error:
            # The adapter records the HTTP status before checking the selected REST version.
            if len(self.calls) > before:
                error.http_status = self.calls[-1]['status']
            raise

    @property
    def last_rate(self):
        return self._rate_opener.last


class HttpFetcher:
    """Downloads the zip of one artifact: the API answers with a redirect to a signed address.

    The credential goes to the API only; the signed address is fetched without it. The answer is capped.
    """

    def __init__(self, opener=None, plain=None, credential=None, timeout=adapter.CLIENT_TIMEOUT):
        self._opener = build_opener(_NoRedirect()).open if opener is None else opener
        self._plain = build_opener().open if plain is None else plain
        self._credential = adapter._credential if credential is None else credential
        self._timeout = timeout

    def artifact_zip(self, repository, artifact_id):
        path = f'/repos/{repository}/actions/artifacts/{artifact_id}/zip'
        request = Request(adapter.API + path, method='GET', headers={
            'Authorization': 'Bearer ' + self._credential(), 'Accept': adapter.ACCEPT,
            'X-GitHub-Api-Version': adapter.API_VERSION, 'User-Agent': adapter.USER_AGENT})
        try:
            with self._opener(request, timeout=self._timeout) as response:
                raise Hold('ARTIFACT_NOT_READ', f'the API answered {response.status} instead of a redirect')
        except HTTPError as error:
            with error:
                location = error.headers.get('Location')
                status = error.code
        except (OSError, HTTPException) as error:  # no answer at all: a defect of the transport, not of the artifact
            raise Hold('ARTIFACT_TRANSPORT', f'the artifact address was not read: {type(error).__name__}') from error
        if status not in (301, 302, 303, 307, 308) or not isinstance(location, str) \
                or ARTIFACT_HOST.fullmatch(location) is None:
            raise Hold('ARTIFACT_NOT_READ', f'the API answered {status} without an address of the artifact storage')
        try:
            with self._plain(Request(location, method='GET', headers={'User-Agent': adapter.USER_AGENT}),
                             timeout=self._timeout) as response:
                data = response.read(MAX_EVIDENCE_BYTES + 1)
        except (OSError, HTTPException) as error:  # HTTPError (a 403 of the signed address) is an OSError
            raise Hold('ARTIFACT_TRANSPORT', f'the artifact was not downloaded: {type(error).__name__}') from error
        if len(data) > MAX_EVIDENCE_BYTES:
            raise Hold('ARTIFACT_NOT_READ', 'the artifact is larger than the runner reads')
        return data


def read_evidence(data, expected_digest, members):
    """{member: digest} from the zip of ``publish-evidence``: exactly the members, each one read back.

    The zip must hash to the digest the listing gave (the listing must give one), have exactly one ``<member>.json``
    per member of the units and nothing else, and every file must name its own repository and say that the
    digest read back from the registry is the published one.
    """
    if not isinstance(expected_digest, str) or DIGEST.fullmatch(expected_digest) is None:
        raise Hold('EVIDENCE_DIGEST_MISSING', 'the listing of the artifact gave no sha256 digest to compare with')
    if 'sha256:' + hashlib.sha256(data).hexdigest() != expected_digest:
        raise Hold('EVIDENCE_NOT_THE_LISTED_ONE', 'the downloaded artifact does not hash to its listed digest')
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            infos = archive.infolist()
            if sorted(info.filename for info in infos) != sorted(f'{member}.json' for member in members) \
                    or any(info.is_dir() or info.file_size > MAX_EVIDENCE_BYTES for info in infos):
                raise Hold('EVIDENCE_NOT_THE_MEMBERS', 'the publish evidence is not exactly one file per member')
            found = {}
            for member in members:
                document = json.loads(archive.read(f'{member}.json').decode('utf-8'))
                digest = document.get('published_digest') if isinstance(document, dict) else None
                if not isinstance(digest, str) or re.fullmatch(r'sha256:[0-9a-f]{64}', digest) is None \
                        or document.get('repository') != REGISTRY_PREFIX + member \
                        or document.get('expected_index_digest') != digest \
                        or document.get('read_back_digest') != digest \
                        or document.get('read_back_matches') is not True:
                    raise Hold('EVIDENCE_NOT_READ_BACK', f'the evidence of {member} is not a digest read back')
                found[member] = digest
    except (zipfile.BadZipFile, ValueError, UnicodeError, KeyError) as error:
        raise Hold('EVIDENCE_UNREADABLE', f'the publish evidence cannot be read: {type(error).__name__}') from error
    return found


# ---- resume: the record of an earlier cycle (cut 3b) ------------------------------------------------

def planned(names):
    """The stages of a cycle in the order the chain dispatches them: [(stage, [units])]."""
    names = list(names)
    return ([('build', names)] + [('sign', [unit]) for unit in names] + [('register', names)]
            + [('consumer_smoke', [unit]) for unit in names]
            + [('approve', names), ('promote', names), ('independent_read', names)])


def read_record(data, listed_digest):
    """The cycle record in the zip of its artifact: hashed to the digest of the listing, one file, a JSON object."""
    def unreadable(detail):
        return Hold('RESUME_RECORD_UNREADABLE', detail)

    if 'sha256:' + hashlib.sha256(data).hexdigest() != listed_digest:  # a listing without a digest never equals one
        raise unreadable('the downloaded record does not hash to the digest of its listing (or the listing gave none)')
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            infos = archive.infolist()
            if [info.filename for info in infos] != [RECORD_FILE] or infos[0].is_dir() \
                    or infos[0].file_size > MAX_EVIDENCE_BYTES:
                raise unreadable(f'the record artifact is not exactly one {RECORD_FILE}')
            document = json.loads(archive.read(RECORD_FILE).decode('utf-8'))
    except (zipfile.BadZipFile, ValueError, UnicodeError, KeyError, RuntimeError) as error:
        raise unreadable(f'the record cannot be read: {type(error).__name__}') from error
    if not isinstance(document, dict):
        raise unreadable('the record is not a JSON object')
    return document


def _invalid(where):
    raise Hold('RESUME_RECORD_INVALID', f'the record of the earlier cycle is not of the shape a resume reads: {where}')


def _full(pattern, value):
    return isinstance(value, str) and re.fullmatch(pattern, value) is not None


def _whole(value):
    return isinstance(value, int) and not isinstance(value, bool) and value > 0


def _entry_of(item):
    """One stage entry of a record, checked field by field (an entry of cut 2 has no ``sha``)."""
    if not isinstance(item, dict):
        _invalid('a stage is not an object')
    stage, units, run_id = item.get('stage'), item.get('units'), item.get('run_id')
    if stage not in STAGES or item.get('workflow') != STAGE_WORKFLOW[stage]:
        _invalid('a stage is not one of the chain or names another workflow')
    if not (isinstance(units, list) and units and all(_full(adapter.NAME, unit) for unit in units)):
        _invalid(f'the units of {stage}')
    if not _full(adapter.SHA256, item.get('step_sha256')):
        _invalid(f'the key of {stage}')
    if run_id is None:
        if item.get('attempt') is not None or item.get('url') is not None:
            _invalid(f'{stage} names an attempt or an address without a run')
    elif not (_whole(run_id) and _whole(item.get('attempt')) and item.get('url') == run_url(REPOSITORY, run_id)):
        _invalid(f'the run of {stage}')
    if not (item.get('conclusion') is None or isinstance(item.get('conclusion'), str)) \
            or not isinstance(item.get('dispatch_outcome'), str) \
            or not (item.get('sha') is None or _full(adapter.SHA, item.get('sha'))) \
            or not (item.get('origin') is None or item.get('origin') in ORIGINS):
        _invalid(f'the conclusion, outcome, sha or origin of {stage}')
    retried = item.get('retried_runs')
    if retried is not None and not (
            isinstance(retried, list) and all(
                isinstance(run, dict) and _whole(run.get('run_id')) and _whole(run.get('attempt'))
                and isinstance(run.get('conclusion'), str) for run in retried)
            and len({run['run_id'] for run in retried}) == len(retried)
            and run_id not in {run['run_id'] for run in retried}):
        _invalid(f'the runs of the earlier attempts of {stage}')
    return item


def check_record(document):
    """The parts of a cycle record a resume reads, after checking their shape; a HOLD names what is wrong.

    Nothing is inferred from a missing field, except that a record of cut 1 or 2 has no ``continuity`` and no ``sha``
    in its stages (there the only head is the start sha). The values are claims: the resume proves each by a read.
    """
    if document.get('record') != RECORD or document.get('schema_version') != SCHEMA \
            or document.get('repository') != REPOSITORY or document.get('outcome') not in ('RUNNING', 'HOLD', 'COMPLETE'):
        _invalid('record, schema, repository or outcome')
    cycle = document.get('cycle')
    if not isinstance(cycle, dict) or not (
            _full(WINDOW, cycle.get('window')) and _full(adapter.SHA, cycle.get('source_sha'))
            and _full(adapter.SHA256, cycle.get('config_sha256')) and _full(adapter.NUMBER, cycle.get('run_id'))
            and _full(adapter.NUMBER, cycle.get('attempt')) and _full(r'op-cycle-r[1-9][0-9]*-a[1-9][0-9]*', cycle.get('op_id'))
            and isinstance(cycle.get('units'), list) and cycle['units'] and all(_full(adapter.NAME, u) for u in cycle['units'])
            and (cycle.get('runner_sha') is None or _full(adapter.SHA, cycle.get('runner_sha')))):
        _invalid('the cycle')
    continuity = document.get('continuity')
    advances, build_sha = [], None
    if continuity is not None:
        if not isinstance(continuity, dict) or continuity.get('initial_sha') != cycle['source_sha'] \
                or not (continuity.get('build_sha') is None or _full(adapter.SHA, continuity.get('build_sha'))) \
                or not isinstance(continuity.get('advances'), list):
            _invalid('the continuity')
        build_sha, advances = continuity.get('build_sha'), continuity['advances']
        previous = cycle['source_sha']
        for advance in advances:  # the chain of heads: each advance starts at the head before it
            if not isinstance(advance, dict) or advance.get('previous') != previous \
                    or not _full(adapter.SHA, advance.get('head')):
                _invalid('an advance of the chain of shas')
            previous = advance['head']
    stages = document.get('stages')
    if not isinstance(stages, list):
        _invalid('the stages')
    entries = [_entry_of(item) for item in stages]
    hold = document.get('hold')
    if hold is not None and not (isinstance(hold, dict) and isinstance(hold.get('code'), str)):
        _invalid('the hold')
    origin = document.get('resumed_from')
    links = []
    if origin is not None:
        chain = origin.get('chain') if isinstance(origin, dict) else None
        if not (isinstance(chain, list) and _full(r'[0-9]+(-a[0-9]+)?', origin.get('input'))
                and all(isinstance(link, dict) and _whole(link.get('run_id')) and _whole(link.get('attempt'))
                        for link in chain)):
            _invalid('resumed_from')
        links = [{name: link.get(name) for name in LINK_FIELDS
                  if isinstance(link.get(name), (int, str)) and not isinstance(link.get(name), bool)} for link in chain]
    finops_part = document.get('finops')
    alert = finops_part.get('alert') if isinstance(finops_part, dict) else None
    levels = alert.get('emitted_levels') if isinstance(alert, dict) else None
    return {'cycle': cycle, 'advances': advances, 'build_sha': build_sha, 'entries': entries,
            'outcome': document['outcome'], 'hold': hold, 'links': links,
            'input': origin.get('input') if origin else None, 'schedule_decision': document.get('schedule_decision'),
            'alert_levels': [level for level in levels if isinstance(level, int) and not isinstance(level, bool)]
            if isinstance(levels, list) else []}


# ---- the cycle ---------------------------------------------------------------------------------

def make_authorizer(context, shas=None):
    """The authorizer of the adapter: yes only in the run of cycle-dev.yml on develop, for a sha the cycle proved.

    ``shas()`` answers ``(sha of the dispatch, source_sha)``: the head the cycle accepted for the stage and the
    commit of the build origin. Without it the only commit is the one this run executes.
    """
    expected_ref = f'{REPOSITORY}/.github/workflows/{WORKFLOW_FILE}@refs/heads/develop'

    def authorize(dispatch):
        inside = (context.get('event') == 'workflow_dispatch' and context.get('repository') == REPOSITORY
                  and context.get('ref') == 'refs/heads/develop' and context.get('workflow_ref') == expected_ref)
        concerns = (isinstance(dispatch, dict) and dispatch.get('repository') == REPOSITORY
                    and dispatch.get('workflow') in dict(adapter.CHAIN) and dispatch.get('destination') == 'DEV'
                    and dispatch.get('source_sha') == (shas()[1] if shas else context.get('sha'))
                    and dispatch.get('workflow_sha') == (shas()[0] if shas else context.get('sha')))
        return {'authorized': True, 'key': dispatch['key']} if inside and concerns else None
    return authorize


def read_context(environ, sha):
    """The context of the run, refused unless it is the run of cycle-dev.yml on develop at ``sha``."""
    context = {'event': environ.get('GITHUB_EVENT_NAME'), 'repository': environ.get('GITHUB_REPOSITORY'),
               'ref': environ.get('GITHUB_REF'), 'workflow_ref': environ.get('GITHUB_WORKFLOW_REF'),
               'sha': environ.get('GITHUB_SHA'), 'run_id': environ.get('GITHUB_RUN_ID'),
               'attempt': environ.get('GITHUB_RUN_ATTEMPT')}
    if re.fullmatch(adapter.SHA, sha or '') is None or context['sha'] != sha:
        raise Refused('the sha of the cycle is not the commit this run executes')
    if context['event'] != 'workflow_dispatch' or context['repository'] != REPOSITORY \
            or context['ref'] != 'refs/heads/develop' \
            or context['workflow_ref'] != f'{REPOSITORY}/.github/workflows/{WORKFLOW_FILE}@refs/heads/develop':
        raise Refused('the cycle runs only as the manual dispatch of cycle-dev.yml on develop of this repository')
    _positive(context['run_id'], 'run id')
    _positive(context['attempt'], 'run attempt')
    return context


def run_url(repository, run_id):
    return f'https://{adapter.API_HOST}/{repository}/actions/runs/{run_id}'


def _observed_title(observation):
    """The title of the run an observation read, or None: an identifier (unit ids and the window), no secret."""
    run = observation.get('run') if isinstance(observation, dict) else None
    title = run.get('display_title') if isinstance(run, dict) else None
    return ' '.join(title.split()) if isinstance(title, str) else None


class Cycle:
    """One cycle: seven stages in order, each dispatched once through the adapter, the first failure a HOLD.

    ``sha`` is the commit the cycle started at (the one this run executes). ``current`` is the head the last
    dispatch used; it moves only by a proven advance (``continuity``). ``build_sha`` is the build origin once the
    build ran.
    """

    def __init__(self, *, sha, window, config, op_id, units, workflows, reader, transport, fetcher, journal,
                 authorize, run_id, attempt, clock=time.time, sleep=time.sleep, monotonic=time.monotonic,
                 poll_seconds=POLL_SECONDS, deadline_minutes=DEADLINE_MINUTES, repository=REPOSITORY, out=None,
                 resume=None, config_of=None, limits=None, finops_params=None):
        self.sha, self.window, self.config, self.op_id = sha, window, config, op_id
        self.limits = retry.DEFAULT_LIMITS if limits is None else limits   # the limits of #235: attempts, duration
        self.finops = finops_params                                        # the parameters of #238, or None
        self.alerts = cycle_finops.Alerts(finops_params, self._log) if finops_params is not None else None
        self.run_id, self.attempt = run_id, attempt
        self.resume, self.config_of = resume, config_of  # resume: the text of --from-run; config_of(window): its hash
        self.units = [(unit, list(members)) for unit, members in units]
        self.names = [unit for unit, _ in self.units]
        self.members = {unit: members for unit, members in self.units}
        self.workflows, self.reader, self.transport = Path(workflows), reader, transport
        self.fetcher, self.journal, self.authorize = fetcher, journal, authorize
        self.clock, self.sleep, self.monotonic = clock, sleep, monotonic
        self.poll_seconds, self.repository, self.out = poll_seconds, repository, out
        self.deadline = monotonic() + deadline_minutes * 60
        self.current, self.build_sha, self.advances = sha, None, []
        self.plan = planned(self.names)
        self.proven = set()       # (stage, units) of every stage that ended with success, dispatched or inherited
        self.schedule_origin = self.recovery_origin = None
        self.recovery_writer_started = False
        self.dispatched = 0       # dispatches this run sent
        self.prior = None         # what a resume read of the earlier cycle
        self.prior_entries, self._position, self._last, self._step = [], 0, None, None
        self._evidence, self._writers = {}, []   # the jobs of failed runs, judged once; the writer jobs of the stage
        self.started = clock()                   # the start of this run: the anchor of max_duration_seconds
        self.record = {
            'record': RECORD, 'schema_version': SCHEMA, 'repository': repository, 'outcome': 'RUNNING',
            'cycle': {'window': window, 'op_id': op_id, 'source_sha': sha, 'units': self.names,
                      'config_sha256': config, 'run_id': run_id, 'attempt': attempt},
            'continuity': {'initial_sha': sha, 'build_sha': None, 'advances': self.advances, 'rule': {
                'inert_directory': INERT_DIRECTORY, 'inert_files': list(INERT_FILES),
                'consumed_document': CONSUMED_DOCUMENT, 'max_commits': MAX_ADVANCE_COMMITS,
                'files_cut_at': COMPARE_FILES_SHOWN, 'max_advances': MAX_ADVANCES}},
            'stages': [], 'hold': None, 'not_verified': list(NOT_VERIFIED),
            'decisions': [],   # every decision about a failed run: the policy, the cause and what was done
            'finops': {'configured': finops_params is not None,
                       'financial': bool(finops_params is not None and finops_params.financial), 'limits': {
                'max_attempts': self.limits.max_attempts, 'max_duration_seconds': self.limits.max_duration_seconds},
                'preflights': [], 'alert': None, 'measurement': None}}
        if resume is not None:  # the link to the earlier cycle; its fields are filled as the earlier record is read
            self.record['resumed_from'] = {'input': resume, 'run_id': None, 'attempt': None, 'chain': [], 'summary': None}

    # -- record
    def flush(self):
        if self.out is None:
            return
        path = Path(self.out) / 'cycle-record.json'
        temporary = path.with_name(path.name + '.tmp')
        temporary.write_text(adapter.canonical(self.record) + '\n', encoding='utf-8')
        os.replace(temporary, path)

    def _log(self, text):
        print(text, flush=True)

    # -- reads
    def develop_head(self):
        try:
            status, body = self.reader.get(f'/repos/{self.repository}/branches/{adapter.ADMITTED_REF}', {})
        except Exception as error:  # a transport defect is an unread head, never a head
            raise Hold('DEVELOP_NOT_READ', f'the head of develop was not read: {type(error).__name__}') from error
        commit = body.get('commit') if status == 200 and isinstance(body, dict) else None
        head = commit.get('sha') if isinstance(commit, dict) else None
        if not isinstance(head, str) or re.fullmatch(adapter.SHA, head) is None:
            raise Hold('DEVELOP_NOT_READ', 'the head of develop was not read')
        return head

    def shas(self):
        """(the sha of the next dispatch, the source_sha of the chain): the authorizer asks for the two."""
        return self.current, self.build_sha or self.current

    def _compare(self, base, head):
        try:
            status, body = self.reader.get(f'/repos/{self.repository}/compare/{base}...{head}',
                                           {'per_page': COMPARE_PAGE})
        except Exception as error:  # a transport defect is an unread comparison, never a proof
            raise Hold('DEVELOP_MOVED_NOT_READ', f'the comparison was not read: {type(error).__name__}',
                       evidence={'base': base, 'head': head}) from error
        return judge_compare(body if status == 200 else None, base, head)

    def _proven_head(self, stage, units):
        """The head of develop for the next dispatch: the one the cycle is at, or a proven advance of it, or a HOLD."""
        head = self.develop_head()
        if head == self.current:
            return head
        if head == self.sha or len(self.advances) >= MAX_ADVANCES:
            raise Hold('DEVELOP_MOVED_NOT_AHEAD' if head == self.sha else 'DEVELOP_MOVED_LIMIT',
                       'develop is back at the sha the cycle started at' if head == self.sha
                       else f'the cycle follows at most {MAX_ADVANCES} advances of develop',
                       evidence={'base': self.sha, 'head': head, 'accepted': len(self.advances)})
        # the consumed files are compared with the sha the cycle started at, which is what the runner itself read
        proof = self._compare(self.sha, head)
        if self.current != self.sha:  # the head of the last dispatch is still an ancestor: no rewrite of the chain
            self._compare(self.current, head)
        self.advances.append(dict(proof, previous=self.current, before_stage=stage, reason=(
            f'develop advanced from {self.current[:12]} to {head[:12]} before {stage}: the start sha is its ancestor, '
            f'{proof["commits"]} commit(s), {proof["files"]} file(s), every path inert')))
        self.current = head
        self.flush()
        self._log(f'develop advanced to {head[:12]} before {stage}: {proof["commits"]} commit(s), '
                  f'{proof["files"]} inert file(s)')
        return head

    # -- one dispatch
    def dispatch(self, stage, units, inputs):
        """Dispatch one step through the adapter, wait for its run and return the observed run.

        In a resume every stage first looks for its run (``_resumed``): a stage that is proven is not dispatched.
        """
        try:
            if self.resume is None:
                return self._dispatch(stage, units, inputs)
            position, self._position = self._position, self._position + 1
            return self._resumed(position, stage, list(units), inputs)
        except Hold as hold:
            hold.stage = hold.stage or stage
            hold.units = hold.units or list(units)
            raise

    def _prepared(self, stage, units, inputs, head):
        """The dispatch the adapter prepares for a stage at ``head``; a step it refuses is a HOLD."""
        workflow = STAGE_WORKFLOW[stage]
        source = self.build_sha or head  # the build origin: the head the build was dispatched at, never another
        document = {'schema': adapter.SCHEMA, 'repository': self.repository, 'source_sha': source,
                    'steps': [{'units': list(units), 'workflow': workflow, 'ref': adapter.ADMITTED_REF,
                               'source_sha': source, 'destination': adapter.ADMITTED_DESTINATION,
                               'inputs': dict(inputs, sha=head)}]}
        report = adapter.prepare_document(document, self.workflows, self.transport)
        if not report['accepted'] or len(report['steps']) != 1 or report['steps'][0]['outcome'] != 'PREPARED':
            codes = sorted({item['code'] for item in report['document_refusals']}
                           | {item['code'] for entry in report['steps'] for item in entry['refusals']})
            raise Hold('STEP_REFUSED', f"the adapter refused the step: {', '.join(codes) or 'not prepared'}",
                       stage, units)
        return report['steps'][0]['dispatch']

    def _dispatch(self, stage, units, inputs, acknowledged=(), retried=(), attempt_number=1):
        """Dispatch one step. ``retried`` are the failed runs of the earlier attempts of this stage (#235): the adapter
        is told it may see them (``acknowledged``, the only runs that may have the title), and the entry keeps them."""
        workflow = STAGE_WORKFLOW[stage]
        if self.monotonic() >= self.deadline:  # the budget is checked before a dispatch too, not only while waiting
            raise Hold('CYCLE_DEADLINE', 'the time budget of the cycle ended before the dispatch', stage, units)
        self._budget(stage, units, attempt_number)
        head = self._proven_head(stage, units)
        dispatch = self._prepared(stage, units, inputs, head)
        context = {'execute': True, 'workflows': str(self.workflows), 'holding_groups': [OWN_GROUP],
                   'acknowledged_prior_runs': sorted(acknowledged), 'polls': SETTLE_POLLS}
        notes = ListingNotes(self.reader, self.repository, self.clock)
        governed = 'schedule_decision' in self.record
        journal = adapter.RetryJournal(self.journal, acknowledged) if governed and acknowledged else self.journal

        recovery_writer = self.recovery_origin and not self.recovery_writer_started and stage not in ('consumer_smoke', 'independent_read')
        if recovery_writer:
            self.recovery_origin.rollout(writer=stage)
        origin = self.recovery_origin or self.schedule_origin
        readings, waits = [], 0
        admission_hold = None

        def authorize(step):
            nonlocal admission_hold
            if recovery_writer:
                self.recovery_origin.rollout(writer=stage)
            try:
                answer = self.authorize(step)
            except Hold as error:
                # The adapter converts a refused authorizer to NOT_AUTHORIZED. Keep the live reading for its record.
                if error.code == 'SCHEDULE_DESTINATION_NOT_FREE' and error.evidence:
                    admission_hold = error
                raise
            # Inherited runs never reach this method. Every new governed workflow request needs a current decision.
            if origin and answer:
                origin.revalidate()
                return dict(answer, valid_from=origin.evaluated_at, valid_until=origin.expires_at)
            return answer

        def execute():
            return adapter.execute(dispatch, self.transport, notes, context, authorize, journal, self.clock,
                                   lambda: self.sleep(SETTLE_SECONDS))
        result = execute()
        while result['outcome'] in DESTINATION_NOT_FREE:   # nothing was sent: the adapter stops before the journal and the request
            readings.append({'outcome': result['outcome'], 'active_runs': list(result.get('candidates') or [])[:10],
                             'listings': notes.take()})
            if waits >= DESTINATION_WAITS or self.monotonic() + DESTINATION_WAIT_SECONDS >= self.deadline:
                break
            waits += 1
            self._log(f"{stage} {' '.join(units)}: the group of the destination is not free ({result['outcome']}), "
                      f'reading it again in {DESTINATION_WAIT_SECONDS} s ({waits} of {DESTINATION_WAITS})')
            self.sleep(DESTINATION_WAIT_SECONDS)
            result = execute()
        destination = {'waits': waits, 'wait_seconds': DESTINATION_WAIT_SECONDS, 'readings': readings} if readings else None
        entry = {'stage': stage, 'units': list(units), 'workflow': workflow, 'sha': head, 'step_sha256': dispatch['key'],
                 'dispatch_outcome': result['outcome'], 'run_id': None, 'attempt': None, 'url': None,
                 'conclusion': None}
        if self.resume is not None:
            entry['origin'] = 'DISPATCHED'
        if retried:
            entry['retried_runs'] = [dict(item) for item in retried]
        self.dispatched += 1
        if governed and retried and self.record['stages'] and self.record['stages'][-1]['run_id'] == retried[-1]['run_id']:
            self.record['stages'][-1] = entry
        else:
            self.record['stages'].append(entry)
        self.flush()
        identity = result['identity']
        if result['outcome'] == 'NOT_AUTHORIZED' and origin and origin.clock() >= origin.expires_at:
            raise Hold('GOVERNED_DECISION_EXPIRED', 'the decision expired before this stage was sent; reconcile prior effects and obtain a fresh positive decision for any new dispatch',
                       stage, units, evidence={'decision': self.record['schedule_decision']['decision'],
                           'evaluated_at': origin.evaluated_at, 'exclusive_deadline': origin.expires_at,
                           'next_stage': stage, 'resume_from': self.run_id, 'required_for_new_dispatch':
                           'FRESH_POSITIVE_DECISION_AFTER_RECONCILIATION'})
        if result['outcome'] not in ('DISPATCHED', 'RECONCILED_BY_LISTING') or identity is None:
            evidence = {'destination': destination} if destination else None
            cause = None
            if result['outcome'] == 'NOT_AUTHORIZED' and result['dispatch_calls'] == 0 and admission_hold is not None:
                evidence = {**(evidence or {}), **admission_hold.evidence}
                cause = admission_hold.code
            raise Hold(result['outcome'] or 'NOT_DISPATCHED', result['reason'] or 'the dispatch was not settled',
                       stage, units, dispatch['correlation']['expected_display_title'],
                       _observed_title(result.get('run')),
                       evidence=evidence, cause=cause)
        if destination:   # the destination was not free at first and was after the wait: the record says it happened
            self.record.setdefault('destination_waits', []).append(dict(destination, stage=stage, units=list(units)))
        entry.update(run_id=identity['run_id'], attempt=identity['attempt'],
                     url=run_url(self.repository, identity['run_id']))
        self.flush()
        if identity['attempt'] != 1:
            raise Hold('RUN_NOT_FIRST_ATTEMPT', 'the run of a dispatch is read at attempt 1', stage, units)
        observation = self._await(dispatch, identity, stage, units)
        if recovery_writer and observation['conclusion'] == 'success':
            self.recovery_writer_started = True
        entry['conclusion'] = observation['conclusion']
        self.flush()
        if observation['conclusion'] != 'success':
            if governed:
                return self._failed(stage, units, inputs, entry, observation['run'], observation, dispatch)
            raise Hold('RUN_NOT_SUCCESS', f"the run ended {observation['conclusion']}", stage, units)
        self.proven.add((stage, tuple(units)))
        self._log(f"{stage} {' '.join(units)}: run {identity['run_id']} success")
        return observation

    def _await(self, dispatch, identity, stage, units):
        expect = {'path': dispatch['workflow_path'], 'head_branch': dispatch['ref'],
                  'head_sha': dispatch['workflow_sha'], 'event': 'workflow_dispatch',
                  'display_title': dispatch['correlation']['expected_display_title']}
        unread = 0
        while True:
            observation = adapter.observe_run(self.reader, self.repository, identity['run_id'],
                                              identity['attempt'], expect)
            state = observation['state']
            if state == 'COMPLETED':
                return observation
            if state == 'REFUSED':
                raise Hold('RUN_IDENTITY_REFUSED', observation['refusals'][0]['detail'], stage, units,
                           expect['display_title'], _observed_title(observation))
            unread = unread + 1 if state in ('UNKNOWN', 'NOT_FOUND') else 0
            if unread >= UNREAD_LIMIT:
                raise Hold('RUN_NOT_READ', 'the run could not be read repeatedly', stage, units)
            if self.monotonic() >= self.deadline:
                raise Hold('CYCLE_DEADLINE', 'the time budget of the cycle ended while a run was in flight',
                           stage, units)
            self.sleep(self.poll_seconds)

    # -- resume (cut 3b): read what the earlier cycle left, prove each stage again, go on from the last proven one
    def _get(self, path, query=None):
        """('OK', body), ('NOT_FOUND', None) or ('UNREADABLE', reason): the adapter read, never a guess."""
        return adapter._get(self.reader, path, query)

    def _listing(self, path, query, key):
        state, rows = adapter._listing(self.reader, path, query, key)
        return state, rows

    def _cycle_runs_of(self, target):
        """The runs of this workflow that name ``target`` in their title as the cycle they resume."""
        state, rows = self._listing(f'/repos/{self.repository}/actions/workflows/{WORKFLOW_FILE}/runs',
                                    {'branch': adapter.ADMITTED_REF, 'event': 'workflow_dispatch'}, 'workflow_runs')
        if state != 'OK':
            raise Hold('RESUME_RUNS_NOT_READ', f'the runs of {WORKFLOW_FILE} were not read: {rows}', 'resume')
        found = []
        for row in rows:
            match = CYCLE_TITLE.fullmatch(' '.join(str(row.get('display_title')).split()))
            if match and match[3] is not None and match[3].split('-a')[0] == str(target) \
                    and row['id'] != int(self.run_id):
                found.append(row)
        return found

    def _no_other_resume(self, target):
        """A cycle is resumed once: an earlier resume of it that is live, or that ran far enough to leave a record, wins."""
        for row in self._cycle_runs_of(target):
            if row['id'] > int(self.run_id):
                continue  # a later one is the one that stops, not this
            live = row.get('status') in adapter.ACTIVE_STATUSES
            if not live:
                state, artifacts = self._listing(f"/repos/{self.repository}/actions/runs/{row['id']}/artifacts", {},
                                                 'artifacts')
                if state != 'OK':
                    raise Hold('RESUME_RUNS_NOT_READ', f"the artifacts of run {row['id']} were not read: {artifacts}",
                               'resume')
                live = any(str(item.get('name')).startswith(f"cycle-dev-record-r{row['id']}-") and not item.get('expired')
                           for item in artifacts)
            if live:
                raise Hold('RESUME_EXISTS', f"run {row['id']} already resumes run {target}: resume the latest cycle "
                           'run, not the first', 'resume', evidence={'resume_run': row['id'], 'resumes': target})

    def _read_prior(self, run_id, attempt):
        """The earlier cycle run and its record: read back, hashed to the listing, of this repository and workflow."""
        if attempt is None:  # the run named without an attempt is read at its latest one
            state, body = self._get(f'/repos/{self.repository}/actions/runs/{run_id}')
            attempt = body.get('run_attempt') if state == 'OK' else None
            if not _whole(attempt):
                raise Hold('RESUME_PRIOR_NOT_READ', 'the run to resume was not read', 'resume')
        observation = adapter.observe_run(self.reader, self.repository, run_id, attempt, {
            'path': CYCLE_WORKFLOW_PATH, 'head_branch': adapter.ADMITTED_REF, 'event': 'workflow_dispatch'})
        state = observation['state']
        if state == 'REFUSED':
            raise Hold('RESUME_PRIOR_IDENTITY', observation['refusals'][0]['detail'], 'resume')
        if state in ('UNKNOWN', 'NOT_FOUND'):
            raise Hold('RESUME_PRIOR_NOT_READ', f'the run to resume was not read ({state})', 'resume')
        if state != 'COMPLETED':
            raise Hold('RESUME_PRIOR_IN_FLIGHT', 'the run to resume has not ended: nothing is resumed over a live run',
                       'resume')
        run = observation['run']
        title = CYCLE_TITLE.fullmatch(' '.join(run['display_title'].split()))
        if title is None or title[2] != run['head_sha'] or sorted(title[1].split()) != sorted(self.names):
            raise Hold('RESUME_PRIOR_IDENTITY', 'the title of the run to resume is not a cycle of these units at its own sha',
                       'resume')
        if observation['conclusion'] not in RESUMABLE_CONCLUSIONS:
            raise Hold('RESUME_PRIOR_NOT_RESUMABLE', f"the run to resume ended {observation['conclusion']}", 'resume')
        name = RECORD_ARTIFACT.format(run=run_id, attempt=attempt)
        found = [item for item in observation['artifacts'] if item['name'] == name]
        if len(found) != 1 or found[0]['expired']:
            raise Hold('RESUME_RECORD_MISSING', f'the run has not exactly one live artifact {name}', 'resume')
        try:
            data = self.fetcher.artifact_zip(self.repository, found[0]['id'])
        except (OSError, HTTPException) as error:
            raise Hold('ARTIFACT_TRANSPORT', f'the record was not downloaded: {type(error).__name__}', 'resume') from error
        document = read_record(data, found[0].get('digest'))
        state, body = self._get(f'/repos/{self.repository}/actions/runs/{run_id}/attempts/{attempt}')
        ended = adapter._epoch(body.get('updated_at')) if state == 'OK' else None
        created = adapter._epoch(run['created_at'])
        if ended is None or created is None:
            raise Hold('RESUME_PRIOR_NOT_READ', 'the time the run to resume ended was not read', 'resume')
        facts = check_record(document)
        facts.update(run_id=run_id, attempt=attempt, run=run, created=created, ended=ended, conclusion=observation['conclusion'],
                     record_sha256=found[0]['digest'], suffix=title[3], decision=title[4])
        return facts

    def _prepare_resume(self):
        """Read the earlier cycle and make this run its continuation, or HOLD. Nothing is dispatched here."""
        def hold(code, detail, **evidence):
            raise Hold(code, detail, 'resume', evidence=evidence or None)

        match = RESUME_INPUT.fullmatch(self.resume or '')
        if match is None:
            hold('RESUME_INPUT', 'the run to resume is a run id, or a run id and -a and an attempt')
        if str(self.attempt) != '1':
            hold('RESUME_RERUN', 'a resume is dispatched, not re-run: dispatch the resume of the run again')
        run_id, attempt = int(match[1]), int(match[2]) if match[2] else None
        self.record['resumed_from'].update(run_id=run_id, attempt=attempt)
        self._no_other_resume(run_id)
        prior = self._read_prior(run_id, attempt)
        self.prior = prior
        if self.alerts is not None:   # the levels the earlier runs of this cycle already emitted are not said again
            self.alerts.seed(prior['alert_levels'])
        cycle, run = prior['cycle'], prior['run']
        self.record['resumed_from'].update(attempt=prior['attempt'])
        # the same cycle: the record is of this repository, workflow and units, and of the run that was read
        if cycle['run_id'] != str(run_id) or cycle['attempt'] != str(prior['attempt']) \
                or cycle['op_id'] != cycle_op_id(cycle['run_id'], cycle['attempt']) \
                or run['head_sha'] != (cycle.get('runner_sha') or cycle['source_sha']) \
                or prior['suffix'] != prior['input']:
            hold('RESUME_NOT_THE_SAME_CYCLE', 'the record is not the one of the run it was read from')
        if cycle['units'] != self.names:
            hold('RESUME_NOT_THE_SAME_CYCLE', 'the units of the record are not the units of this resume')
        root = re.fullmatch(re.escape(WINDOW_PREFIX) + r'([1-9][0-9]*)', cycle['window'])
        if root is None:
            hold('RESUME_NOT_THE_SAME_CYCLE', 'the window of the record is not the window of a cycle')
        # the run that began the cycle (its id is in the window): a run of a stage that no record names is adopted
        # only when it was created while the cycle was running, from the first run of the chain to the end of this one
        prior['root_id'], prior['root_created'] = int(root[1]), prior['created']
        root_title = CYCLE_TITLE.fullmatch(' '.join(run['display_title'].split()))
        if prior['root_id'] != run_id:
            state, body = self._get(f"/repos/{self.repository}/actions/runs/{prior['root_id']}")
            prior['root_created'] = adapter._epoch(body.get('created_at')) if state == 'OK' else None
            root_run, _ = adapter._run_facts(body, self.repository) if state == 'OK' else (None, None)
            root_title = CYCLE_TITLE.fullmatch(' '.join(root_run['display_title'].split())) if root_run else None
            if prior['root_created'] is None or root_title is None or root_run['id'] != prior['root_id'] \
                    or (root_run['path'], root_run['event'], root_run['head_branch']) != (CYCLE_WORKFLOW_PATH, 'workflow_dispatch', 'develop') \
                    or root_title[2] != root_run['head_sha'] or sorted(root_title[1].split()) != sorted(self.names):
                hold('RESUME_PRIOR_NOT_READ', 'the run that began the cycle was not read')
        token = root_title[4]
        if token or prior['schedule_decision'] is not None or prior['decision']:
            self.record['governed_origin'] = {'decision': token, 'child': prior['root_id'], 'attempt': 1}
            if not token or not prior['schedule_decision'] or not prior['entries'] or not governed_limits(self.limits, self.finops):
                hold('GOVERNED_RESUME_NOT_ADMITTED', 'the originating governed cycle has no proven admission or attempted stage, or its limits changed')
            try:
                service, intent = historical_schedule_intent(self.reader, self.fetcher, token, root_title[2], self.names, prior['root_id'], 1)
            except (Hold, Refused, ValueError, OSError, KeyError, TypeError) as error:
                raise Hold('GOVERNED_RESUME_NOT_ADMITTED', 'the original decision, intent, receipt and child were not proven', 'resume') from error
            if intent != prior['schedule_decision']:
                hold('GOVERNED_RESUME_NOT_ADMITTED', 'the earlier cycle record does not preserve the confirmed decision')
            self.record['schedule_decision'] = intent
            service.clock = self.clock
            self.recovery_origin = service
        config = self.config_of(cycle['window'])
        if config != cycle['config_sha256']:
            hold('RESUME_NOT_THE_SAME_CYCLE', 'the configuration hash of the record is not the one of this window and '
                 'these repository variables')
        if (prior['outcome'] == 'COMPLETE') != (prior['conclusion'] == 'success'):
            hold('RESUME_NOT_THE_SAME_CYCLE', 'the outcome of the record and the conclusion of its run disagree')
        links = list(prior['links']) + [{'run_id': run_id, 'attempt': prior['attempt'], 'op_id': cycle['op_id'],
                                         'outcome': prior['outcome'], 'conclusion': prior['conclusion'],
                                         'hold': (prior['hold'] or {}).get('code'),
                                         'hold_stage': (prior['hold'] or {}).get('stage')}]
        limit = self.limits.max_attempts
        if len(links) + 1 > limit:
            hold('RESUME_LIMIT', f'{len(links)} cycle runs of this window already ran: at most {limit} (max_attempts of #235)',
                 attempts=len(links) + 1, max_attempts=limit)
        self.record['resumed_from'].update(
            chain=links, op_id=cycle['op_id'], outcome=prior['outcome'], conclusion=prior['conclusion'],
            hold=(prior['hold'] or {}).get('code'), record_sha256=prior['record_sha256'])
        # the stages of the record are a prefix of the chain, in its order; only the last may be anything but success
        entries = prior['entries']
        if len(entries) > len(self.plan):
            hold('RESUME_RECORD_INVALID', 'the record has more stages than the chain')
        last = 0
        for index, item in enumerate(entries):
            if (item['stage'], item['units']) != self.plan[index]:
                hold('RESUME_RECORD_INVALID', f"the stage {index + 1} of the record is not the stage {index + 1} of the chain")
            if index + 1 < len(entries) and (item['conclusion'] != 'success' or item['run_id'] is None):
                hold('RESUME_RECORD_INVALID', 'a stage that is not the last one of the record did not end with success')
            if item['run_id'] is not None:
                if item['run_id'] <= max(last, int(root[1])):
                    hold('RESUME_RECORD_INVALID', 'the runs of the record are not in the order of the chain')
                last = item['run_id']
        self.prior_entries = entries
        # the sha of this resume against the start sha of the cycle: the rule of the cut 3a, the original is the reference
        start, runner = cycle['source_sha'], self.sha
        self.sha, self.window, self.config = start, cycle['window'], config
        self.record['cycle'].update(window=cycle['window'], source_sha=start, config_sha256=config, runner_sha=runner)
        self.record['continuity']['initial_sha'] = start
        self.advances[:] = [dict(item) for item in prior['advances']]
        newest = self.advances[-1]['head'] if self.advances else start
        self.current = newest
        if runner != newest:
            if runner == start or len(self.advances) >= MAX_ADVANCES:
                hold('DEVELOP_MOVED_NOT_AHEAD' if runner == start else 'DEVELOP_MOVED_LIMIT',
                     'develop is back at the sha the cycle started at' if runner == start
                     else f'the cycle follows at most {MAX_ADVANCES} advances of develop',
                     base=start, head=runner, accepted=len(self.advances))
            try:
                proof = self._compare(start, runner)
                if newest != start:
                    self._compare(newest, runner)
            except Hold as error:
                error.stage = 'resume'
                raise
            self.advances.append(dict(proof, previous=newest, before_stage='resume', reason=(
                f'the resume runs at {runner[:12]}, after {newest[:12]}: the start sha is its ancestor, '
                f'{proof["commits"]} commit(s), {proof["files"]} file(s), every path inert')))
            self.current = runner
        self.flush()
        self._log(f'resuming run {run_id} (attempt {prior["attempt"]}): {len(entries)} stage(s) in its record, '
                  f'cycle {cycle["window"]}')

    def _heads(self):
        """The heads of develop this cycle accepted, oldest first: the start sha and each advance."""
        return [self.sha] + [item['head'] for item in self.advances]

    def _before_promote(self):
        """The promotion is dispatched only when everything it depends on is proven: the build, a signature and a
        smoke for every unit, the registration and the approval."""
        missing = [f"{stage} {' '.join(units)}" for stage, units in self.plan
                   if stage not in ('promote', 'independent_read') and (stage, tuple(units)) not in self.proven]
        if missing:
            raise Hold('PROMOTE_DEPENDENCY_MISSING', f'the promotion needs {missing[0]} proven first', 'promote', self.names)

    def failure_evidence(self, observation):
        """The jobs of the failed attempt, judged by ``cycle_failure_evidence`` (read once, by GET): the code the API
        proves or None, its basis, and what the record keeps of the jobs and the steps. Nothing is read from a log."""
        run = observation['run']
        key = (run['id'], run['run_attempt'])
        if key not in self._evidence:
            state, rows = self._listing(
                f"/repos/{self.repository}/actions/runs/{run['id']}/attempts/{run['run_attempt']}/jobs", {}, 'jobs')
            jobs = evidence_of.read_jobs(rows) if state == 'OK' else None
            self._evidence[key] = evidence_of.judge(observation['conclusion'], jobs, self._writers)
        return self._evidence[key]

    def failure_code(self, stage, observation):
        """The cause of a failed run, in the vocabulary of ``cycle_retry_policy``, or None.

        Only what the API proves (``cycle_failure_evidence``): the conclusion of the run, of its jobs and of their steps.
        A failure whose cause is not proven has no code, the policy reads it as an unknown cause and the decision is
        HOLD. The policy then decides RETRY, REMEDIATE or HOLD from the code and from the effect.
        """
        return self.failure_evidence(observation)['code']

    def _keep(self, stage, units, entry, run, observation):
        """Keep the run found in the record, so the next resume sees it."""
        if entry is not None and self.record['stages'] and self.record['stages'][-1] is entry:
            return
        if entry is not None:
            kept = dict(entry, origin='CARRIED')
            if observation is not None and observation.get('state') == 'COMPLETED':
                kept['conclusion'] = observation['conclusion']
        elif run is not None:
            # the key of the step at the commit of that run, so that the next resume recomputes the same one
            step_stage, step_units, step_inputs = self._step
            key = self._prepared(step_stage, step_units, step_inputs, run['head_sha'])['key']
            kept = {'stage': stage, 'units': list(units), 'workflow': STAGE_WORKFLOW[stage], 'sha': run['head_sha'],
                    'step_sha256': key, 'dispatch_outcome': 'FOUND_BY_LISTING',
                    'run_id': run['id'], 'attempt': run['run_attempt'], 'url': run_url(self.repository, run['id']),
                    'conclusion': observation['conclusion'] if observation and observation.get('state') == 'COMPLETED'
                    else None, 'origin': 'OBSERVED'}
        else:
            kept = None
        if kept is not None:
            self.record['stages'].append(kept)
            self.flush()

    def _stop_at(self, stage, units, entry, run, observation, code, detail, **evidence):
        """Keep what was found in the record, so the next resume sees it, and stop."""
        self._keep(stage, units, entry, run, observation)
        raise Hold(code, detail, stage, units, evidence=evidence or None)

    def _single_promotion(self, release, titled):
        """No promotion of this release exists but the ones with the title of this cycle: not by another title."""
        state, rows = self._listing(f'/repos/{self.repository}/actions/workflows/{PROMOTE}/runs', {}, 'workflow_runs')
        if state != 'OK':
            raise Hold('PROMOTE_RUNS_NOT_READ', f'the runs of {PROMOTE} were not read: {rows}', 'promote', self.names)
        prefix = f'promote DEV {release} window '
        others = sorted(row['id'] for row in rows
                        if ' '.join(str(row.get('display_title')).split()).startswith(prefix)
                        and row['id'] not in {run['id'] for run in titled})
        if others:
            raise Hold('PROMOTE_BY_OTHER_PATH', f'a promotion of {release} exists under another title or window',
                       'promote', self.names, evidence={'runs': others[:10]})

    def _adoptable(self, run):
        """Why a run that the record does not name cannot be taken for a stage of the cycle; None when it can."""
        if run['head_sha'] not in self._heads():
            return 'the run is of a commit this cycle did not accept'
        if run['run_attempt'] != 1:
            return 'the run is not at attempt 1'
        created = adapter._epoch(run['created_at'])
        prior = self.prior
        if run['id'] <= prior['root_id'] or created is None \
                or created < prior['root_created'] - adapter.CLOCK_SKEW or created > prior['ended'] + adapter.CLOCK_SKEW:
            return 'the run was not created while the cycle was running'
        return None

    def _resumed(self, position, stage, units, inputs):
        """One stage of a resume: its proven run is inherited, a stage with no run is dispatched, anything else is a HOLD."""
        if position >= len(self.plan) or self.plan[position] != (stage, units):
            raise Hold('RESUME_PLAN_MISMATCH', 'the stage is not the one the chain expects at this place', stage, units)
        entry = self.prior_entries[position] if position < len(self.prior_entries) else None
        if entry is not None and entry.get('sha') is None:
            entry = dict(entry, sha=self.sha)  # a record of cut 1 or 2: the only head the cycle had
        probe = self._prepared(stage, units, inputs, entry['sha'] if entry else self.current)
        self._step = (stage, units, inputs)  # what a run that the record does not name is kept with (see _stop_at)
        state, titled = adapter.runs_like(self.reader, probe)
        if state != 'OK':
            raise Hold('STAGE_RUNS_NOT_READ', f'the runs of {stage} were not read: {titled}', stage, units)
        # the failed runs of the earlier attempts (#235): the record names them, the listing must still show every one,
        # and they are not the run of the attempt that counts
        retried = list(entry.get('retried_runs') or ()) if entry else []
        earlier = {item['run_id'] for item in retried}
        if earlier - {run['id'] for run in titled}:
            self._stop_at(stage, units, entry, None, None, 'RESUME_STAGE_DIVERGED',
                          f'a run of an earlier attempt of {stage} that the record names is not listed any more')
        titled = [run for run in titled if run['id'] not in earlier]
        if stage == 'promote':
            self._single_promotion(inputs['release'], titled)
        recorded = entry is not None and entry['run_id'] is not None
        ids = [run['id'] for run in titled]
        if recorded:
            if len(ids) > 1:
                self._stop_at(stage, units, entry, None, None, 'STAGE_RUN_AMBIGUOUS',
                              f'{len(ids)} runs have the title of {stage}', runs=ids[:10])
            if ids != [entry['run_id']]:
                self._stop_at(stage, units, entry, None, None, 'RESUME_STAGE_DIVERGED',
                              f'the run of the record for {stage} is not the run with its title', runs=ids[:10])
            run = titled[0]
        elif titled:
            if len(titled) > 1:
                self._stop_at(stage, units, None, None, None, 'STAGE_RUN_AMBIGUOUS',
                              f'{len(titled)} runs have the title of {stage} and none is recorded', runs=ids[:10])
            run = titled[0]
            if entry is not None and entry['dispatch_outcome'] in NOT_SENT:
                self._stop_at(stage, units, entry, run, None, 'STAGE_RUN_NOT_OF_THE_CYCLE',
                              f'a run has the title of {stage} though the record says no request was sent')
            problem = self._adoptable(run)
            if problem:
                self._stop_at(stage, units, entry, run, None, 'STAGE_RUN_NOT_ADOPTABLE',
                              f'the only run with the title of {stage} cannot be taken for the one of this cycle: {problem}')
        else:
            if entry is not None and entry['dispatch_outcome'] not in NOT_SENT and entry['run_id'] is None:
                # a dispatch whose answer was lost and that left no run: it is read again only when the earlier
                # cycle ended long ago, and a promotion is never dispatched over such a doubt
                if stage == 'promote':
                    self._stop_at(stage, units, entry, None, None, 'PROMOTE_UNSETTLED',
                                  'an earlier dispatch of the promotion was not settled and no run is listed: '
                                  'only the independent read of the destination decides it')
                if self.clock() < self.prior['ended'] + QUIET_SECONDS:
                    self._stop_at(stage, units, entry, None, None, 'RESUME_DISPATCH_UNSETTLED',
                                  f'an earlier dispatch of {stage} was not settled and the earlier run ended less than '
                                  f'{QUIET_SECONDS} s ago')
            return self._dispatch(stage, units, inputs, acknowledged=earlier, retried=retried,
                                  attempt_number=len(retried) + 1)
        return self._confirm(stage, units, inputs, entry, run, probe)

    def _confirm(self, stage, units, inputs, entry, run, probe):
        """Read a run again, whole, and inherit it when it is the proven stage; a HOLD when it is not."""
        sha = entry['sha'] if entry else run['head_sha']
        if run['run_attempt'] != 1:
            self._stop_at(stage, units, entry, run, None, 'RUN_NOT_FIRST_ATTEMPT', 'the run of a stage is read at attempt 1')
        heads = self._heads()
        if sha not in heads or run['head_sha'] != sha:
            self._stop_at(stage, units, entry, run, None, 'RESUME_STAGE_DIVERGED',
                          'the run is not of a commit this cycle accepted, or not of the one the record names')
        title = probe['correlation']['expected_display_title']
        expect = {'path': probe['workflow_path'], 'head_branch': probe['ref'], 'head_sha': sha,
                  'event': 'workflow_dispatch', 'display_title': title}
        observation = adapter.observe_run(self.reader, self.repository, run['id'], 1, expect)
        state = observation['state']
        if state == 'REFUSED':
            self._stop_at(stage, units, entry, run, None, 'RUN_IDENTITY_REFUSED', observation['refusals'][0]['detail'])
        if state in ('UNKNOWN', 'NOT_FOUND'):
            self._stop_at(stage, units, entry, run, None, 'STAGE_NOT_READ', f'the run of {stage} was not read ({state})')
        if state != 'COMPLETED':
            self._stop_at(stage, units, entry, run, observation, 'STAGE_IN_FLIGHT',
                          f'the run of {stage} has not ended: nothing is dispatched over a live run')
        conclusion = observation['conclusion']
        again = self._prepared(stage, units, inputs, sha)
        if entry is not None and again['key'] != entry['step_sha256']:
            self._stop_at(stage, units, entry, run, observation, 'RESUME_KEY_MISMATCH',
                          f'the step recorded for {stage} is not the dispatch of the values this resume reads')
        if entry is not None and entry['conclusion'] not in (None, conclusion):
            self._stop_at(stage, units, entry, run, observation, 'RESUME_STAGE_DIVERGED',
                          f"the record says {entry['conclusion']} for {stage} and the run ended {conclusion}")
        created = adapter._epoch(run['created_at'])
        last = self._last or {'id': int(self.window[len(WINDOW_PREFIX):]), 'created': 0, 'head': 0}
        position = heads.index(sha)
        if run['id'] <= last['id'] or created is None or created < last['created'] or position < last['head'] \
                or created > self.prior['ended'] + adapter.CLOCK_SKEW:
            self._stop_at(stage, units, entry, run, observation, 'RESUME_STAGE_DIVERGED',
                          f'the run of {stage} is not in the order and the window of the cycle')
        if conclusion != 'success':
            return self._failed(stage, units, inputs, entry, run, observation, probe)
        self._last = {'id': run['id'], 'created': created, 'head': position}
        proof = {'by': 'RECORD' if entry is not None and entry['run_id'] is not None else 'LISTING',
                 'recorded_in': self.prior['run_id'] if entry is not None and entry['run_id'] is not None else None,
                 'read_back': ['workflow', 'branch', 'sha', 'event', 'title', 'conclusion', 'window'],
                 'step': 'EQUAL' if entry is not None else 'NOT_RECORDED', 'created_at': run['created_at']}
        inherited = {'stage': stage, 'units': list(units), 'workflow': STAGE_WORKFLOW[stage], 'sha': sha,
                     'step_sha256': again['key'], 'dispatch_outcome': entry['dispatch_outcome'] if entry else 'FOUND_BY_LISTING',
                     'run_id': run['id'], 'attempt': 1, 'url': run_url(self.repository, run['id']),
                     'conclusion': 'success', 'origin': 'INHERITED', 'proof': proof}
        if entry is not None and entry.get('retried_runs'):   # the failed attempts of this stage stay named for the next resume
            inherited['retried_runs'] = [dict(item) for item in entry['retried_runs']]
        self.record['stages'].append(inherited)
        self.flush()
        self.proven.add((stage, tuple(units)))
        self._log(f"{stage} {' '.join(units)}: run {run['id']} proven again, not dispatched")
        return observation

    def _failed(self, stage, units, inputs, entry, run, observation, probe):
        """A run that ended without success: decide with the policy of #235, record the decision, and act only where the
        table of stages allows it.

        The cause is what the API proves (``failure_code``), the effect is what the adapter reads from the writer jobs
        (``NONE_BY_THIS_ATTEMPT`` only when no writer job ran), and the attempts are the failed runs of this stage so far.
        RETRY and REMEDIATE are acted on only for the stages ``may_redispatch`` lets through, by the same dispatch a
        stage with no run gets; every other decision, and every unknown, is a HOLD that keeps the run in the record.
        """
        writers = adapter.writer_jobs({'jobs': probe['workflow_declares']['jobs']})
        self._writers = writers
        effect = retry.EFFECT_NONE if adapter.classify(observation, writers)['destination_effect'] == \
            'NONE_BY_THIS_ATTEMPT' else retry.EFFECT_UNKNOWN
        code = self.failure_code(stage, observation)
        judged = self.failure_evidence(observation)
        retried = list(entry.get('retried_runs') or ()) if entry else []
        attempts = len(retried) + 1   # the failed runs of this stage, this one included
        now = self.clock()
        failure = retry.Failure(code or 'UNSPECIFIED', effect)
        decision = retry.decide(retry.Outcome(False, False, failure), retry.AttemptState(attempts, self.started),
                                self.limits, now)
        facts = {'run_id': run['id'], 'conclusion': observation['conclusion'], 'effect': effect, 'policy': decision.outcome,
                 'reason': decision.reason, 'failure_class': decision.failure_class, 'action': decision.action,
                 'attempt': attempts, 'cause': code, 'cause_basis': judged['basis'], 'jobs': judged['jobs']}
        refusal = self.may_redispatch(stage, decision) if decision.outcome in (retry.RETRY, retry.REMEDIATE) else None
        if 'schedule_decision' in self.record and (observation['conclusion'] == 'cancelled' or code == 'INTERRUPTED_OPERATION'
                or any(job.get('conclusion') == 'cancelled' for job in observation['jobs'])):
            refusal = ('GOVERNED_CANCELLED', 'the service cannot rule out a deliberate cancellation; no automatic retry')
        row = {'stage': stage, 'units': list(units), 'run_id': run['id'], 'attempt': attempts, 'conclusion':
               observation['conclusion'], 'code': code, 'basis': judged['basis'], 'effect': effect,
               'failure_class': decision.failure_class, 'policy': decision.outcome, 'reason': decision.reason,
               'action': decision.action, 'delay_seconds': decision.delay_seconds, 'executed': None, 'hold': None}
        if decision.outcome in (retry.RETRY, retry.REMEDIATE) and refusal is None:
            row['executed'] = 'REDISPATCH_REQUESTED'
            self._decided(row)
            retried.append({'run_id': run['id'], 'attempt': run['run_attempt'], 'conclusion': observation['conclusion'],
                            'code': code, 'effect': effect, 'policy': decision.outcome, 'action': decision.action})
            self._log(f"{stage} {' '.join(units)}: run {run['id']} ended {observation['conclusion']}, the policy says "
                      f'{decision.outcome} ({decision.reason}), dispatching it again as attempt {attempts + 1}')
            if decision.delay_seconds:   # the backoff of the policy; ``_dispatch`` checks the budget of the cycle after it
                self.sleep(decision.delay_seconds)
            before = len(self.record['stages'])
            try:
                return self._dispatch(stage, units, inputs, acknowledged={item['run_id'] for item in retried},
                                      retried=retried, attempt_number=attempts + 1)
            except Hold:
                if len(self.record['stages']) == before and ('schedule_decision' not in self.record
                        or self.record['stages'][-1] is entry):  # the dispatch stopped before it left its own entry
                    self._keep(stage, units, entry, run, observation)
                raise
        if refusal is not None:
            row['hold'] = refusal[0]
            self._decided(row)
            self._stop_at(stage, units, entry, run, observation, refusal[0], refusal[1], **facts)
        row['hold'] = 'RETRY_NOT_AUTHORIZED'
        self._decided(row)
        self._stop_at(stage, units, entry, run, observation, 'RETRY_NOT_AUTHORIZED',
                      f"the run of {stage} ended {observation['conclusion']} and the policy says {decision.outcome} "
                      f'({decision.reason})', **facts)

    def may_redispatch(self, stage, decision):
        """None when the table lets the runner dispatch the stage again; else (the code of the HOLD, why)."""
        if stage in NEVER_REDISPATCHED:
            return ('PROMOTE_NOT_REDISPATCHED', f'the policy says {decision.outcome} for {stage}; a promotion is never '
                    'dispatched again: only the independent read of the destination decides what it did')
        if decision.outcome == retry.RETRY:
            return None   # a transient cause and an effect that is NONE: the failed run wrote nothing
        if decision.action == 'RECONCILE' and stage in RECONCILE_BY_RERUN:
            return None   # a create-once stage whose own run reads first
        return ('RECONCILE_NOT_AVAILABLE', f'the policy says REMEDIATE ({decision.action}) for {stage}; the runner has no '
                'read that reconciles it, so nothing is dispatched again')

    def _decided(self, row):
        decisions = self.record['decisions']
        if len(decisions) < MAX_DECISIONS:
            decisions.append(row)
        self.flush()

    # -- FinOps (#238): the budget before a dispatch, the alert, the consumption of the cycle
    def _budget(self, stage, units, attempt_number):
        """The budget check before a dispatch. A HOLD is the end of the dispatch, never a bypass of another gate."""
        if self.finops is None:
            return
        result = cycle_finops.check(self.finops, attempts=attempt_number, now=self.clock())
        kept = self.record['finops']['preflights']
        if len(kept) < cycle_finops.MAX_PREFLIGHTS_KEPT:
            kept.append(dict(result, stage=stage, units=list(units)))
        if result['decision'] == cycle_finops.HOLD:
            raise Hold('BUDGET_HOLD', f"the budget check stops the dispatch of {stage}: {', '.join(result['blocking'])}",
                       stage, units, evidence={'finops': result})
        if result['reported']:
            self._log(f"{stage}: the budget check reports {', '.join(result['reported'])} and does not stop the dispatch")

    def _alert(self):
        """The alert of the consumption read: emitted once per level to the destination of the parameters."""
        if self.alerts is not None:
            if self.resume is None or self.prior is not None:   # a resume that did not read its earlier record cannot know
                self.alerts.consider()                           # the levels already said, so it says nothing
            self.record['finops']['alert'] = self.alerts.level()

    def _measure(self):
        """The consumption of the runs of this cycle, by the API. It never changes the outcome of the cycle."""
        runs = []
        for entry in self.record['stages']:
            for item in [entry] + list(entry.get('retried_runs') or ()):
                if item.get('run_id') is not None:
                    runs.append({'run_id': item['run_id'], 'workflow': entry['workflow'], 'cycle': self.window,
                                 'unit': '+'.join(entry['units'])})
        # the earlier cycle runs of the window; this run is not among them (it is in progress: its job has not ended)
        for link in (self.record.get('resumed_from') or {}).get('chain') or ():
            runs.append({'run_id': link['run_id'], 'workflow': WORKFLOW_FILE, 'cycle': self.window,
                         'unit': '+'.join(self.names)})
        try:
            measurement = cycle_finops.measure(self._listing, self.repository, runs, in_progress=[self.run_id])
        except Exception as error:   # a report of consumption must never stop or change a cycle
            measurement = {'complete': False, 'problems': [f'NOT_MEASURED {type(error).__name__}']}
        self.record['finops']['measurement'] = measurement

    # -- the seven stages
    def _members(self, units):
        return [member for unit in units for member in self.members[unit]]

    def _selection(self):
        return {'unit': self.names[0]} if len(self.names) == 1 else {'units': ' '.join(self.names)}

    def run(self):
        """Run the chain. The record is the result; a HOLD is a result, not an exception."""
        try:
            if self.resume is not None:
                self._prepare_resume()
            self._alert()
            self._chain()
            self.record['outcome'] = 'COMPLETE'
        except Hold as hold:
            self.record['outcome'] = 'HOLD'
            self.record['hold'] = {'code': hold.code, 'detail': hold.detail, 'stage': hold.stage,
                                   'units': list(hold.units) if hold.units else None,
                                   'expected_title': hold.expected_title, 'observed_title': hold.observed_title,
                                   'evidence': hold.evidence}
            if hold.cause:
                self.record['hold']['cause'] = hold.cause
        self._alert()   # idempotent: a level is emitted once, also when the cycle held before it could say it
        if self.resume is not None:
            kinds = [entry.get('origin') for entry in self.record['stages']]
            self.record['resumed_from']['summary'] = {
                'inherited': kinds.count('INHERITED'), 'dispatched': self.dispatched}
        self._measure()
        self.flush()
        return self.record

    def _chain(self):
        window, config = self.window, self.config
        build = self.dispatch('build', self.names, dict(self._selection(), window=window, publish=True))
        run, attempt = build['run']['id'], build['run']['run_attempt']
        # the build origin: the adapter read this run back at the sha it was dispatched at, and the release records it
        if self.prior is not None and self.prior['build_sha'] not in (None, build['run']['head_sha']):
            raise Hold('RESUME_STAGE_DIVERGED', 'the build run is not of the build sha the earlier record names',
                       'build', self.names)
        self.build_sha = self.record['continuity']['build_sha'] = build['run']['head_sha']
        release, evidence = f'r{run}-a{attempt}', run_url(self.repository, run)
        digests, artifact = self._build_digests(build, run, attempt)

        signed = {}
        for unit in self.names:
            pairs = ' '.join(f'{member}={digests[member]}' for member in self.members[unit])
            sign = self.dispatch('sign', [unit], {'unit': unit, 'digests': pairs, 'build_run': str(run)})
            signed[unit] = run_url(self.repository, sign['run']['id'])

        registration = {'release': release, 'source_run': str(run), 'source_attempt': str(attempt),
                        'build_evidence': evidence, 'scan_evidence': evidence}
        if len(self.names) == 1:
            registration.update(unit=self.names[0], signature=signed[self.names[0]])
        else:
            registration.update(units=' '.join(self.names),
                                signatures=' '.join(f'{unit}={signed[unit]}' for unit in self.names))
        self.dispatch('register', self.names, registration)

        smoke = {}
        for unit in self.names:
            observed = self.dispatch('consumer_smoke', [unit], {
                'window': window, 'config_sha256': config, 'release': release, 'unit': unit})
            smoke[unit] = f"r{observed['run']['id']}-a{observed['run']['run_attempt']}"

        approval = self.dispatch('approve', self.names, {
            'release': release, 'units': ' '.join(self.names),
            'smoke_runs': ' '.join(f'{unit}={smoke[unit]}' for unit in self.names),
            'window': window, 'config_sha256': config})

        self._before_promote()
        promotion = self.dispatch('promote', self.names, {
            'release': release, 'window': window, 'config_sha256': config})
        operation = f"op-promote-r{promotion['run']['id']}-a{promotion['run']['run_attempt']}"

        independent = self.dispatch('independent_read', self.names, {
            'window': window, 'config_sha256': config, 'release': release, 'source_sha': self.build_sha,
            'units': ' '.join(self.names), 'operation': operation, 'operation_sha': promotion['run']['head_sha'],
            'observe_promotion': True})
        if 'schedule_decision' in self.record:
            independent_artifact = independent_evidence(self.fetcher, independent, self.names, digests, release,
                                                       self.build_sha, operation, promotion['run']['head_sha'], config)
            observations = {'approve': approval, 'promote': promotion, 'independent_read': independent}
            self.record['dev_result'] = {
                'release': release, 'source_sha': self.build_sha, 'units': list(self.names), 'digests': digests,
                'independent_evidence': independent_artifact,
                'build_evidence': {'run_id': run, 'attempt': attempt, 'artifact_id': artifact['id'],
                                   'name': artifact['name'], 'digest': artifact['digest'],
                                   'member_files': {member: f'{member}.json' for member in digests}},
                'stages': {stage: {'workflow': STAGE_WORKFLOW[stage], 'run_id': seen['run']['id'],
                                   'attempt': seen['run']['run_attempt'], 'head_sha': seen['run']['head_sha']}
                           for stage, seen in observations.items()}}

    def _build_digests(self, build, run, attempt):
        name = f'{EVIDENCE_PREFIX}{attempt}'
        found = [item for item in build['artifacts'] if item['name'] == name and item['of_this_attempt']]
        if len(found) != 1 or found[0]['expired']:
            raise Hold('EVIDENCE_NOT_FOUND', f'the run has not exactly one live artifact {name}', 'build', self.names)
        try:
            data = self.fetcher.artifact_zip(self.repository, found[0]['id'])
            return read_evidence(data, found[0].get('digest'), self._members(self.names)), found[0]
        except (OSError, HTTPException) as error:  # a fetcher that did not turn its transport failure into a HOLD
            raise Hold('ARTIFACT_TRANSPORT', f'the artifact was not downloaded: {type(error).__name__}',
                       'build', self.names) from error
        except Hold as hold:
            hold.stage, hold.units = 'build', self.names
            raise


def independent_evidence(fetcher, observation, units, digests, release, source_sha, operation, operation_sha, config):
    """Bind the official independent read ZIP from the exact observed stage to this release and promotion."""
    run = observation['run']
    identity = f"r{run['id']}-a{run['run_attempt']}"
    name = f'factory-v2-dev-independent-read-reports-{identity}'
    listed = [a for a in observation['artifacts'] if a['name'] == name]
    if len(listed) != 1 or listed[0]['expired'] is not False or listed[0]['of_this_attempt'] is not True:
        raise Hold('INDEPENDENT_EVIDENCE_MISSING', 'the independent stage lacks exactly one live report of its own attempt', 'independent_read', units)
    artifact = listed[0]
    produce = _sibling('cycle_baseline_produce')
    try:
        data = fetcher.artifact_zip(REPOSITORY, artifact['id'])
        if len(data) > MAX_EVIDENCE_BYTES or artifact['digest'] != 'sha256:' + hashlib.sha256(data).hexdigest():
            raise ValueError('artifact digest')
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            reports = [info for info in archive.infolist() if info.filename == 'independent-read.json']
            if len(reports) != 1 or reports[0].file_size > MAX_EVIDENCE_BYTES:
                raise ValueError('report member')
            report = produce._report(archive.read(reports[0]))
        if len(units) != 1:
            raise ValueError('governed unit scope')
        evidence = produce.report_evidence(units[0], report)
        independent = evidence['independent_read']
        if report['record'] != 'independent-promotion-observation-dev' or report['collector'] != {'run': identity, 'sha': run['head_sha']} \
                or (report['operation'], report['operation_sha'], report['config_sha256']) != (operation, operation_sha, config) \
                or report['collection'].get('coherent') is not True or report['collection'].get('complete') is not True \
                or report['promotion']['run_conclusion'] != 'success' \
                or (evidence['release'], evidence['build_sha']) != (release, source_sha) or independent['members'] != digests or independent['stable'] != digests:
            raise ValueError('independent observation differs from this chain')
    except (OSError, HTTPException, zipfile.BadZipFile, RuntimeError, produce.Refused, ValueError, TypeError, KeyError, AttributeError) as error:
        raise Hold('INDEPENDENT_EVIDENCE_REFUSED', 'the independent report could not be bound to the collector, release, promotion and published digests',
                   'independent_read', units) from error
    return {'artifact_id': artifact['id'], 'name': name, 'digest': artifact['digest'], 'member': 'independent-read.json',
            'run_id': run['id'], 'attempt': run['run_attempt'], 'operation': operation, 'stable': independent['stable']}


# ---- admission of a cycle selected by the schedule ----------------------------------------------

def _schedule_hold(code, detail):
    return Hold(code, detail, 'schedule')


def _artifact_json(fetcher, row, member, *, limit=MAX_EVIDENCE_BYTES, regular=False, one_line=False):
    data = fetcher.artifact_zip(REPOSITORY, row['id'])
    if len(data) > limit or row.get('digest') != 'sha256:' + hashlib.sha256(data).hexdigest():
        raise _schedule_hold('SCHEDULE_ARTIFACT_DIGEST', 'the downloaded ZIP does not match the digest of its listing')
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            entries = archive.infolist()
            if len(entries) != 1 or entries[0].filename != member or entries[0].file_size > limit \
                    or (regular and entries[0].external_attr >> 28 not in (0, 8)):
                raise ValueError(member)
            raw = archive.read(entries[0])
            if one_line and len(raw.splitlines()) != 1:
                raise ValueError(member)
            document = _sibling('route_select').strict_json(raw)
        if not isinstance(document, dict):
            raise ValueError(member)
        return document
    except (ValueError, zipfile.BadZipFile, RuntimeError, OSError, KeyError) as error:
        raise _schedule_hold('SCHEDULE_ARTIFACT_NOT_READ', f'the artifact is not one readable {member}') from error


def _handoff_file(path, document):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('x', encoding='utf-8') as stream:
        stream.write(adapter.canonical(document))


def _outputs(environ, **values):
    if environ.get('GITHUB_OUTPUT'):
        with open(environ['GITHUB_OUTPUT'], 'a', encoding='utf-8') as output:
            for name, value in values.items():
                output.write(f'{name}={value}\n')


# ---- closing admitted incidents with immutable read-only evidence -----------------------------

def _hold_attempt(reader, run, workflow, sha, title, conclusion, *, attempt=1, event='workflow_dispatch'):
    path = f'/repos/{REPOSITORY}/actions/runs/{run}/attempts/{attempt}'
    state, body = adapter._get(reader, path)
    facts, _ = adapter._run_facts(body, REPOSITORY) if state == 'OK' else (None, None)
    repository_id = adapter._object(body.get('repository')).get('id') if facts else None
    times = [adapter._epoch(body.get(field)) for field in ('created_at', 'run_started_at', 'updated_at')] if facts else []
    if (not facts or not _whole(repository_id) or adapter._object(body.get('head_repository')).get('id') != repository_id
            or (facts['id'], facts['run_attempt'], facts['path'], facts['head_sha'], facts['head_branch'],
                facts['event'], facts['display_title'], facts['status'], facts['conclusion']) != (
                run, attempt, f'.github/workflows/{workflow}', sha, 'develop', event, title, 'completed', conclusion)
            or None in times or times != sorted(times)):
        raise Hold('HOLD_PROOF_RUN', 'the workflow attempt does not have the required identity or completion')
    owner_id = adapter._object(adapter._object(body['repository']).get('owner')).get('id')
    return dict(facts, repository_id=repository_id, owner_id=owner_id, started=times[1], ended=times[2])


def _hold_artifact(reader, run, name, member, pin=None):
    path = f"/repos/{REPOSITORY}/actions/runs/{run['id']}/artifacts"
    state, entries = adapter._listing(reader, path, {}, 'artifacts')
    matches = [entry for entry in entries if entry.get('name') == name] if state == 'OK' else []
    if len(matches) != 1:
        raise Hold('HOLD_PROOF_ARTIFACT', f'the run has no unique {name} artifact')
    artifact = matches[0]
    expected = {'id': run['id'], 'head_sha': run['head_sha'], 'head_branch': 'develop',
                'repository_id': run['repository_id'], 'head_repository_id': run['repository_id']}
    origin = adapter._object(artifact.get('workflow_run'))
    if (artifact.get('expired') is not False or not _whole(artifact['id']) or not _full(DIGEST, artifact.get('digest'))
            or any(origin.get(key) != value for key, value in expected.items())
            or (pin is not None and (artifact['id'], artifact['digest']) != pin)):
        raise Hold('HOLD_PROOF_ARTIFACT', f'{name} does not bind to the required attempt or immutable digest')
    return {'run': run['id'], 'attempt': run['run_attempt'], 'workflow': run['path'], 'sha': run['head_sha'], 'id': artifact['id'],
            'name': name, 'digest': artifact['digest'], 'member': member}


def _hold_zip(reader, fetcher, artifact):
    charge = getattr(reader, 'charge', None)
    if charge is not None:
        charge(2)  # one GET for the redirect and one for the authenticated ZIP
    data = fetcher.artifact_zip(REPOSITORY, artifact['id'])
    if len(data) > MAX_EVIDENCE_BYTES or 'sha256:' + hashlib.sha256(data).hexdigest() != artifact['digest']:
        raise Hold('HOLD_PROOF_DIGEST', 'the downloaded ZIP does not match its authenticated digest')
    return data


def _hold_members(reader, fetcher, artifact, members, *, approval=False, collection=False):
    data = _hold_zip(reader, fetcher, artifact)
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            entries = archive.infolist()
            names = [entry.filename for entry in entries]
            if (len(set(names)) != len(names) or not set(members) <= set(names) or
                    any('/' in entry.filename or entry.is_dir() or entry.external_attr >> 28 not in (0, 8)
                        or entry.file_size > MAX_EVIDENCE_BYTES for entry in entries)):
                raise ValueError('unexpected members')
            if approval:
                if 'p1-ready.exit' not in names or archive.read('p1-ready.exit') != b'1\n' \
                        or any(name.startswith('p2-approve.') for name in names):
                    raise ValueError('the archive does not prove a first-invocation refusal only')
            elif not collection and names != list(members):
                raise ValueError('unexpected members')
            content = {member: archive.read(member) for member in members}
        documents = {member: _sibling('route_select').strict_json(raw) for member, raw in content.items()}
        if not all(isinstance(document, dict) for document in documents.values()):
            raise ValueError('a member is not an object')
    except (OSError, KeyError, ValueError, RuntimeError, zipfile.BadZipFile) as error:
        raise Hold('HOLD_PROOF_MEMBER', f'the ZIP lacks readable evidence: {", ".join(members)}') from error
    return documents, {member: hashlib.sha256(raw).hexdigest() for member, raw in content.items()}


def _hold_member(reader, fetcher, artifact, *, approval=False):
    member = artifact['member']
    documents, hashes = _hold_members(reader, fetcher, artifact, (member,), approval=approval)
    return documents[member], dict(artifact, member_sha256=hashes[member])


def _registry_check(gates, names, result):
    checks = gates.get('checks')
    if not isinstance(checks, list) or not all(isinstance(check, dict) for check in checks):
        raise Hold('HOLD_PROOF_REGISTRY', 'the report has no structured destination checks')
    registry = [check for check in checks if check.get('check') == 'registry-repositories']
    scope = f'checked {len(names)} of {len(names)} catalog repositories: ' + ', '.join(names) + '; '
    if (len(registry) != 1 or registry[0].get('result') != result
            or registry[0].get('permission') != 'ecr:DescribeRepositories'
            or not isinstance(registry[0].get('detail'), str) or not registry[0]['detail'].startswith(scope)
            or (result == 'PASSED' and registry[0]['detail'] != scope + 'every image-base repository is as expected')):
        raise Hold('HOLD_PROOF_REGISTRY', 'the CL-13 check does not prove the required result for the entire catalog')
    return registry[0]


def _hold_ancestor(reader, base, head):
    if base == head:
        return True
    target = f'/compare/{base}...{head}'
    state, body = adapter._get(reader, f'/repos/{REPOSITORY}{target}')
    return (state == 'OK' and body.get('status') == 'ahead' and _whole(body.get('ahead_by'))
            and type(body.get('behind_by')) is int and body['behind_by'] == 0
            and all(adapter._object(body.get(key)).get('sha') == base for key in ('base_commit', 'merge_base_commit'))
            and all(isinstance(body.get(key), str) and body[key].endswith(target) for key in ('url', 'html_url')))


def _hold_job(reader, run, name, conclusion, *, single=True):
    path = f'/repos/{REPOSITORY}/actions/runs/{run["id"]}/attempts/{run["run_attempt"]}/jobs'
    state, jobs = adapter._listing(reader, path, {}, 'jobs')
    matches = [job for job in jobs if job.get('name') == name] if state == 'OK' else []
    job = matches[0] if len(matches) == 1 and (not single or len(jobs) == 1) else {}
    steps = job.get('steps')
    return steps if ((job.get('run_id'), job.get('run_attempt'), job.get('head_sha'), job.get('name'), job.get('conclusion'))
                     == (run['id'], run['run_attempt'], run['head_sha'], name, conclusion) and isinstance(steps, list)) else []


def _step_conclusions(steps, name):
    return [step.get('conclusion') for step in steps if adapter._object(step).get('name') == name]


def _d17_approval(reader, fetcher, cycle, build, started, ended, names):
    run = _hold_attempt(reader, D17_APPROVAL_RUN, STAGE_WORKFLOW['approve'], D17_HOLD_SHA,
                        f'approve DEV Release {D17_HOLD_RELEASE} by policy', 'failure')
    if not started <= run['started'] <= run['ended'] <= ended:
        raise Hold('HOLD_PROOF_RUN', 'the approval is outside the observed cycle')
    artifact = _hold_artifact(reader, run, f'factory-v2-dev-approve-policy-reports-r{run["id"]}-a1',
                              'p1-ready.json', D17_APPROVAL_REPORT)
    report, evidence = _hold_member(reader, fetcher, artifact, approval=True)
    operation = f'op-promote-r{run["id"]}-a1'
    release, provenance = (adapter._object(report.get(name)) for name in ('release', 'provenance'))
    expected_report = {'record': 'approval-policy-report', 'schema_version': 1, 'command': 'approve-by-policy',
                       'environment': 'DEV', 'op_id': operation, 'decision': 'REFUSED', 'outcome': 'DECLINED',
                       'exit_code': 1, 'write': None, 'verifier': None}
    expected_release = {'release_id': D17_HOLD_RELEASE, 'source_run': str(build['run_id']),
                        'source_attempt': str(build['attempt']), 'source_sha': build['sha'], 'units': cycle['units']}
    if (any(name not in report or type(report[name]) is not type(value) or report[name] != value
            for name, value in expected_report.items())
            or any(release.get(name) != value for name, value in expected_release.items())
            or not _full(adapter.SHA256, release.get('release_sha256'))
            or provenance.get('config_sha256') != cycle['config_sha256']
            or adapter._object(provenance.get('executor')).get('revision') != run['head_sha']):
        raise Hold('HOLD_PROOF_APPROVAL', 'the refusal does not bind the release, operation, config and absence of write')
    if report.get('refusals') != [
            {'gate': 'TRUST', 'detail': 'not evaluated'}, {'gate': 'SCAN', 'detail': 'not evaluated'},
            {'gate': 'DESTINATION', 'detail': 'the gates of the destination did not pass'}]:
        raise Hold('HOLD_PROOF_APPROVAL', 'the approval is not the destination-only refusal before TRUST and SCAN')
    gates = adapter._object(report.get('destination_gates'))
    registry = _registry_check(gates, names, 'FAILED')
    missing = [REGISTRY_PREFIX + member for unit in ('go1-27', 'nodejs26', 'python3-15')
               for member in (unit, unit + '-dev')]
    if gates.get('passed') is not False or any(check.get('result') != 'PASSED' for check in gates['checks'] if check != registry) \
            or any(f"The repository with name '{name}' does not exist" not in registry['detail'] for name in missing):
        raise Hold('HOLD_PROOF_APPROVAL', 'the refusal does not prove the six D17 repository absences')
    steps = _hold_job(reader, run, 'Approve DEV Release by policy', 'failure')
    first = 'Invocation 1 of 2 - approve-by-policy --before-verifier'
    write = 'Invocation 2 of 2 - approve-by-policy (the only write)'
    if _step_conclusions(steps, first) != ['failure'] or _step_conclusions(steps, write) != ['skipped']:
        raise Hold('HOLD_PROOF_APPROVAL_EFFECT', 'the jobs do not prove that the only approval write was skipped')
    return dict(evidence, operation=operation, release_sha256=release['release_sha256'], gate='DESTINATION',
                check='registry-repositories', result='FAILED', missing=missing, approval_write=False)


def _d17_readback(reader, fetcher, ended, head, now, names):
    path = f'/repos/{REPOSITORY}/actions/workflows/{D17_READBACK_WORKFLOW}/runs'
    since = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(ended))
    state, rows = adapter._listing(reader, path, {'branch': 'develop', 'event': 'workflow_dispatch',
                                                 'created': '>=' + since}, 'workflow_runs')
    if state != 'OK':
        raise Hold('HOLD_PROOF_READBACK_HISTORY', 'the readback workflow listing is not complete')
    candidates = [row for row in rows if row.get('display_title') == D17_READBACK_TITLE]
    if not candidates:
        raise Hold('HOLD_PROOF_READBACK_MISSING', 'the OIDC readback for this closure has not been published')
    # The listing presents the latest attempt. The first successful, authenticated a1
    # is the closure proof, even if an unrelated or rejected observation came later.
    for row in candidates:
        try:
            return _d17_readback_attempt(reader, fetcher, row, ended, head, now, names)
        except Hold as refused:
            failure = refused
    raise failure


def _d17_readback_attempt(reader, fetcher, row, ended, head, now, names):
    sha = row.get('head_sha')
    if not _full(adapter.SHA, sha) or not _hold_ancestor(reader, sha, head):
        raise Hold('HOLD_PROOF_READBACK_ORIGIN', 'the readback is not a first attempt at a protected ancestor')
    run = _hold_attempt(reader, row['id'], D17_READBACK_WORKFLOW, sha, D17_READBACK_TITLE, 'success')
    if not ended < run['started'] <= run['ended'] <= now:
        raise Hold('HOLD_PROOF_READBACK_TIME', 'the readback did not run after the held cycle and before the evaluation')
    steps = _hold_job(reader, run, 'Health collection DEV', 'success')
    if _step_conclusions(steps, 'Read the DEV registry gate under OIDC') != ['success']:
        raise Hold('HOLD_PROOF_READBACK_ORIGIN', 'the run did not execute the guarded OIDC readback')
    artifact = _hold_artifact(reader, run, f'factory-v2-dev-health-collect-reports-r{run["id"]}-a1',
                              'registry-readback.json')
    report, evidence = _hold_member(reader, fetcher, artifact)
    operation = f'op-promote-r{run["id"]}-a1'
    expected = {'record': 'dev-registry-readback', 'schema_version': 1, 'environment': 'DEV', 'source_sha': sha,
                'op_id': operation, 'window': D17_READBACK_WINDOW, 'oidc_session': f'github-r{run["id"]}-a1-h0-registry',
                'failure': None}
    guard = adapter._object(report.get('guard'))
    allowlist = _sibling('health_collect_guard').READ_OPERATIONS
    allowed = {f'{service} {operation}' for service, operations in allowlist.items() for operation in operations}
    required = {'sts AssumeRoleWithWebIdentity', 'sts GetCallerIdentity', 'ecr DescribeRepositories'}
    seen = guard.get('seen')
    if (any(key not in report or type(report[key]) is not type(value) or report[key] != value for key, value in expected.items())
            or not _full(adapter.SHA256, report.get('config_sha256')) or guard.get('refused') != []
            or guard.get('allowed') != {service: sorted(operations) for service, operations in allowlist.items()}
            or not isinstance(seen, list) or not all(isinstance(operation, str) and operation in allowed for operation in seen)
            or seen != sorted(set(seen)) or not required <= set(seen)
            or type(guard.get('describe_repositories')) is not int or guard['describe_repositories'] != len(names)):
        raise Hold('HOLD_PROOF_READBACK', 'the report does not bind the OIDC session, operation, commit and read coverage')
    started, finished = (adapter._epoch(report.get(key)) for key in ('started_at', 'finished_at'))
    if started is None or finished is None or not run['started'] <= started <= finished <= run['ended']:
        raise Hold('HOLD_PROOF_READBACK_TIME', 'the measured reads are outside this attempt')
    gates = adapter._object(report.get('destination_gates'))
    _registry_check(gates, names, 'PASSED')
    return dict(evidence, operation=operation, config_sha256=report['config_sha256'], checked_repositories=names,
                check='registry-repositories', result='PASSED', started_at=report['started_at'],
                finished_at=report['finished_at'])


def _d17_later_refusals(reader, fetcher, original, latest, cycle, decision, now):
    """The pinned incident is a1. Any later attempt needs its own authenticated pre-effect refusal."""
    proofs, ended = [], original['ended']
    run_id, title = original['id'], original['display_title']
    for attempt in range(2, latest + 1):
        try:
            run = _hold_attempt(reader, run_id, WORKFLOW_FILE, D17_HOLD_SHA, title, 'failure', attempt=attempt)
            artifact = _hold_artifact(reader, run, RECORD_ARTIFACT.format(run=run_id, attempt=attempt), RECORD_FILE)
            document, evidence = _hold_member(reader, fetcher, artifact)
            read = check_record(document)
            hold, finops = adapter._object(read['hold']), adapter._object(document.get('finops'))
            steps = _hold_job(reader, run, 'Run the DEV cycle', 'failure')
            expected = dict(cycle, attempt=str(attempt), op_id=cycle_op_id(str(run_id), str(attempt)))
            if (not ended <= run['started'] <= run['ended'] <= now or read['cycle'] != expected
                    or read['outcome'] != 'HOLD' or read['entries'] or read['links'] or read['build_sha'] is not None
                    or read['advances'] or document.get('decisions') != [] or document.get('destination_waits', []) != []
                    or any(field in document for field in ('schedule_decision', 'resumed_from', 'governed_origin', 'dev_result'))
                    or finops.get('preflights') != [] or any(field not in finops or finops[field] is not None
                                                            for field in ('measurement', 'alert'))
                    or (hold.get('stage'), hold.get('code'), hold.get('decision'), hold.get('detail')) != (
                        'schedule', 'GOVERNED_ADMISSION_REFUSED', decision, 'governed admission refused before the first effect')
                    or not _full(r'[A-Z][A-Z0-9_]*', hold.get('cause')) or type(hold.get('dispatches')) is not int or hold['dispatches'] != 0
                    or _step_conclusions(steps, 'Run the cycle') != ['failure']
                    or _step_conclusions(steps, 'Upload the cycle record') != ['success']):
                raise Hold('LATER_ATTEMPT_EFFECT_NOT_PROVEN', 'the record and job do not prove an admission refusal before effect')
        except Hold as error:
            raise Hold('HOLD_PROOF_LATER_ATTEMPT', f'a{attempt}: {error.code}: {error.detail}') from error
        proofs.append(dict(evidence, cause=hold['cause'], dispatches=0))
        ended = run['ended']
    return proofs


def d17_hold_status(reader, fetcher, row, catalog, head, now):
    """Reconstruct the terminal fact from the original refusal and the admitted OIDC read, without a write."""
    result = {'state': 'OPEN_HOLD', 'cycle_run': D17_HOLD_RUN, 'unit': D17_HOLD_UNIT, 'release': D17_HOLD_RELEASE}
    names = sorted(REGISTRY_PREFIX + member for _, members in catalog for member in members)
    try:
        latest = row['run_attempt']
        if (len(names) != 24 or len(set(names)) != len(names) or not _whole(latest)
                or (row['id'], row['head_sha']) != (D17_HOLD_RUN, D17_HOLD_SHA)):
            raise Hold('HOLD_PROOF_SCOPE', 'the admitted D17 attempt and its 24-repository catalog are required')
        if latest > 1 and (row['status'], row['conclusion']) != ('completed', 'failure'):
            raise Hold('HOLD_PROOF_LATER_ATTEMPT', 'the latest listed attempt did not conclude with a refusal')
        run = _hold_attempt(reader, D17_HOLD_RUN, WORKFLOW_FILE, D17_HOLD_SHA, row['display_title'], 'failure')
        artifact = _hold_artifact(reader, run, RECORD_ARTIFACT.format(run=run['id'], attempt=1), RECORD_FILE, D17_HOLD_RECORD)
        document, evidence = _hold_member(reader, fetcher, artifact)
        read = check_record(document)
        cycle, entries, hold = read['cycle'], read['entries'], adapter._object(read['hold'])
        intent = adapter._object(document.get('schedule_decision'))
        title = CYCLE_TITLE.fullmatch(run['display_title'])
        if (read['outcome'] != 'HOLD' or read['links'] or cycle['units'] != [D17_HOLD_UNIT]
                or cycle['run_id'] != str(run['id']) or cycle['attempt'] != '1'
                or cycle['op_id'] != cycle_op_id(str(run['id']), '1') or cycle['window'] != cycle_window(str(run['id']))
                or cycle['source_sha'] != D17_HOLD_SHA or read['build_sha'] != D17_HOLD_SHA
                or title is None or title.groups()[:2] != (D17_HOLD_UNIT, D17_HOLD_SHA) or title[4] is None
                or title[4] != intent.get('decision') or intent.get('key') != title[4].rsplit('.', 1)[-1]
                or intent.get('window') != '2026-12-02T00:00:00Z'
                or (hold.get('stage'), hold.get('code')) != ('approve', 'RETRY_NOT_AUTHORIZED')
                or 'dev_result' in document
                or [(entry['stage'], entry['units']) for entry in entries] != planned(cycle['units'])[:5]
                or any(entry['conclusion'] != 'success' for entry in entries[:4])
                or (entries[-1]['run_id'], entries[-1]['attempt'], entries[-1]['sha'], entries[-1]['conclusion']) != (
                    D17_APPROVAL_RUN, 1, D17_HOLD_SHA, 'failure')):
            raise Hold('HOLD_PROOF_CYCLE', 'the record is not the bound post-effect approval HOLD')
        result.update(cycle=dict(evidence, operation=cycle['op_id']), window=intent['window'], key=intent['key'],
                      attempts_used=len(read['links']) + 1, max_attempts=retry.DEFAULT_LIMITS.max_attempts)
        result['refusal'] = _d17_approval(reader, fetcher, cycle, entries[0], run['started'], run['ended'], names)
        later = _d17_later_refusals(reader, fetcher, run, latest, cycle, title[4], now)
        if later:
            result['later_refusals'] = later
        result['readback'] = _d17_readback(reader, fetcher, run['ended'], head, now, names)
    except Hold as error:
        return dict(result, code=error.code, detail=error.detail)
    except (OSError, ValueError, HTTPException) as error:
        return dict(result, code='HOLD_PROOF_NOT_READ', detail=type(error).__name__)
    return dict(result, state=D17_CLOSED)


def _moved_source(reader, fetcher, child, service, selected, now):
    """Bind the terminal child to the one successful sender of the historical schedule."""
    parent = _hold_attempt(reader, MOVED_HOLD_PARENT, 'cycle-schedule.yml', MOVED_HOLD_SHA,
                           f'cycle schedule schedule evaluate at {MOVED_HOLD_SHA}', 'success', event='schedule')
    state, latest = adapter._get(reader, f'/repos/{REPOSITORY}/actions/runs/{MOVED_HOLD_PARENT}')
    if state != 'OK' or (latest.get('id'), latest.get('run_attempt')) != (MOVED_HOLD_PARENT, 1):
        raise Hold('HOLD_PROOF_PARENT', 'the schedule producer has another or unreadable attempt')
    steps = _hold_job(reader, parent, 'Dispatch the eligible DEV cycle', 'success', single=False)
    submitted = [step for step in steps if adapter._object(step).get('name') == SCHEDULE_POST_STEP]
    started, ended = (adapter._epoch(submitted[0].get(field)) if len(submitted) == 1 else None
                      for field in ('started_at', 'completed_at'))
    created = adapter._epoch(child['created_at'])
    if (None in (started, ended, created) or not parent['started'] <= started <= created <= ended <= parent['ended'] <= now
            or _step_conclusions(steps, SCHEDULE_POST_STEP) != ['success']
            or _step_conclusions(steps, 'Record the dispatch intent') != ['success']
            or _step_conclusions(steps, 'Record the dispatched cycle') != ['success']
            or child['triggering_actor'] != 'github-actions[bot]'):
        raise Hold('HOLD_PROOF_PARENT', 'the schedule sender and its child cannot be correlated')
    input_files = {
        'decision': (f'cycle-schedule-decision-{service.prefix}', 'cycle-schedule-decision.json'),
        'intent': (service.intent_name(MOVED_HOLD_KEY), 'intent.json'),
        'receipt': (service.receipt_name(MOVED_HOLD_KEY), 'dispatch-receipt.json'),
    }
    evidence, documents = {}, {}
    for kind, (name, member) in input_files.items():
        artifact = _hold_artifact(reader, parent, name, member, MOVED_HOLD_ARTIFACTS[kind])
        documents[kind], evidence[kind] = _hold_member(reader, fetcher, artifact)
    record = documents['decision']
    context = adapter._object(record.get('evaluation'))
    evaluated = adapter._epoch(context.get('evaluated_at'))
    verdict = adapter._object(record.get('verdict'))
    units = record.get('units')
    eligible = [unit for unit in units if adapter._object(unit).get('decision') == 'ELIGIBLE'] if isinstance(units, list) else []
    row = eligible[0] if len(eligible) == 1 else {}
    # The pinned decision was accepted at the incident SHA. Bind its historical selection without
    # reclassifying it against the catalog and policies installed by a later develop.
    if ((record.get('record'), record.get('schema_version'), record.get('repository')) != ('cycle-schedule-decision', 1, REPOSITORY)
            or adapter._object(record.get('trigger')).get('event') != 'schedule'
            or (context.get('sha'), context.get('run_id'), context.get('attempt'),
                adapter._object(context.get('window')).get('id')) != (MOVED_HOLD_SHA, str(MOVED_HOLD_PARENT), '1', MOVED_HOLD_WINDOW)
            or evaluated is None or not parent['started'] <= evaluated <= started
            or (verdict.get('decision'), verdict.get('eligible')) != ('ELIGIBLE', [MOVED_HOLD_UNIT])
            or (row.get('unit'), row.get('action'), row.get('dedup_key'), row.get('window')) != (
                MOVED_HOLD_UNIT, 'CYCLE', MOVED_HOLD_KEY, MOVED_HOLD_WINDOW)
            or 'pin_update' not in row or row['pin_update'] is not None
            or adapter.canonical(documents['intent']) != adapter.canonical(service.intent(selected))
            or adapter.canonical(documents['receipt']) != adapter.canonical(service.receipt(selected, child['id']))):
        raise Hold('HOLD_PROOF_PARENT', 'the decision, intent or receipt does not bind the admitted child and key')
    return evidence


def _moved_terminal(reader, fetcher, child, intent):
    artifact = _hold_artifact(reader, child, RECORD_ARTIFACT.format(run=child['id'], attempt=1), RECORD_FILE,
                              MOVED_HOLD_ARTIFACTS['cycle'])
    document, evidence = _hold_member(reader, fetcher, artifact)
    read = check_record(document)
    cycle, hold, entries = read['cycle'], adapter._object(read['hold']), read['entries']
    units, cycle_run = [MOVED_HOLD_UNIT], str(child['id'])
    expected_prefix = [(stage, [MOVED_HOLD_UNIT], run, 1, MOVED_HOLD_SHA, 'success', 'DISPATCHED')
                       for stage, run in (('build', MOVED_HOLD_BUILD), ('sign', MOVED_HOLD_SIGN))]
    prefix = [tuple(entry.get(key) for key in ('stage', 'units', 'run_id', 'attempt', 'sha', 'conclusion', 'dispatch_outcome'))
              for entry in entries]
    steps = _hold_job(reader, child, 'Run the DEV cycle', 'failure')
    if (read['outcome'] != 'HOLD' or read['links'] or read['advances'] or read['build_sha'] != MOVED_HOLD_SHA
            or (cycle['units'], cycle['source_sha'], cycle.get('runner_sha', MOVED_HOLD_SHA), cycle['run_id'],
                cycle['attempt'], cycle['op_id'], cycle['window']) != (
                units, MOVED_HOLD_SHA, MOVED_HOLD_SHA, cycle_run, '1', cycle_op_id(cycle_run, '1'), cycle_window(cycle_run))
            or adapter.canonical(read['schedule_decision']) != adapter.canonical(intent)
            or document.get('decisions') != [] or document.get('destination_waits', []) != []
            or any(field in document for field in ('resumed_from', 'governed_origin', 'dev_result'))
            or (hold.get('stage'), hold.get('code'), hold.get('units'), hold.get('expected_title'),
                hold.get('observed_title')) != ('register', 'DEVELOP_MOVED_CONSUMED', units, None, None)
            or prefix != expected_prefix or any(entry.get('origin') not in (None, 'DISPATCHED') or entry.get('retried_runs')
                                                for entry in entries)
            or _step_conclusions(steps, 'Run the cycle') != ['failure']
            or _step_conclusions(steps, 'Upload the cycle record') != ['success']):
        raise Hold('HOLD_PROOF_CYCLE', 'the terminal does not prove a stop before registration after the two admitted stages')
    return dict(evidence, operation=cycle['op_id']), hold


def _moved_compare(reader, head, hold):
    target = f'/compare/{MOVED_HOLD_SHA}...{MOVED_HOLD_HEAD}'
    state, body = adapter._get(reader, f'/repos/{REPOSITORY}{target}', {'per_page': COMPARE_PAGE})
    if (state != 'OK' or not all(isinstance(body.get(key), str) and body[key].endswith(target) for key in ('url', 'html_url'))
            or not _hold_ancestor(reader, MOVED_HOLD_HEAD, head)):
        raise Hold('HOLD_PROOF_CONTINUITY', 'the consumed change is not proven on the evaluated develop history')
    try:
        judge_compare(body, MOVED_HOLD_SHA, MOVED_HOLD_HEAD)
    except Hold as error:
        if (error.code, error.detail, error.evidence) == (hold['code'], hold.get('detail'), hold.get('evidence')):
            return error.evidence
    raise Hold('HOLD_PROOF_CONTINUITY', 'the comparison does not reproduce the original stop')


def _moved_downstream(reader, child, now):
    """Confirm the terminal prefix against the whole protected workflow history for this release."""
    release = r'(r[1-9][0-9]*-a[1-9][0-9]*)'
    titles = {
        'register': f'register DEV Release {release}',
        'consumer_smoke': f'consumer smoke DEV {adapter.NAME} {release}',
        'approve': f'approve DEV Release {release} by policy',
        'promote': f'promote DEV {release} window {WINDOW.pattern}',
        'independent_read': f'independent DEV release {release}',
    }
    since = child['created_at']
    observed = {}
    for stage, pattern in titles.items():
        workflow = STAGE_WORKFLOW[stage]
        path = f'/repos/{REPOSITORY}/actions/workflows/{workflow}/runs'
        state, rows = adapter._listing(reader, path, {'branch': 'develop', 'created': '>=' + since}, 'workflow_runs')
        if state != 'OK':
            raise Hold('HOLD_PROOF_DESTINATION_UNKNOWN', f'the {stage} history is incomplete')
        for row in rows:
            run, _ = adapter._run_facts(row, REPOSITORY)
            title = re.fullmatch(pattern, run['display_title']) if run else None
            created = adapter._epoch(run['created_at']) if run else None
            if (not title or not _whole(run['id']) or not _whole(run['run_attempt']) or created is None
                    or not adapter._epoch(since) <= created <= now or
                    (run['path'].split('@', 1)[0], run['head_branch'], run['event']) != (
                        f'.github/workflows/{workflow}', 'develop', 'workflow_dispatch')):
                raise Hold('HOLD_PROOF_DESTINATION_UNKNOWN', f'the {stage} history contains an unrecognized run')
            if title[1] == MOVED_HOLD_RELEASE:
                raise Hold('HOLD_PROOF_DOWNSTREAM_DISPATCH', f'{stage} has run {run["id"]} for the held release')
        observed[workflow] = {'complete': True, 'runs_read': len(rows), 'matching_dispatches': 0}
    return {'since': since, 'workflows': observed}


def _moved_effects(reader, fetcher, child):
    build = _hold_attempt(reader, MOVED_HOLD_BUILD, STAGE_WORKFLOW['build'], MOVED_HOLD_SHA,
                          f'build-scan-publish DEV {MOVED_HOLD_UNIT} window {cycle_window(str(child["id"]))}', 'success')
    sign = _hold_attempt(reader, MOVED_HOLD_SIGN, STAGE_WORKFLOW['sign'], MOVED_HOLD_SHA,
                         f'sign DEV {MOVED_HOLD_UNIT} build {MOVED_HOLD_BUILD}', 'success')
    if not child['started'] <= build['started'] <= build['ended'] <= sign['started'] <= sign['ended'] <= child['ended']:
        raise Hold('HOLD_PROOF_EFFECT_TIME', 'build and signature do not form the original cycle prefix')
    steps = _hold_job(reader, sign, 'Sign and attest the unit by digest', 'success')
    if _step_conclusions(steps, 'Read back the signature and attestations by digest') != ['success']:
        raise Hold('HOLD_PROOF_EFFECT', 'the signer did not read back its output')
    publish = _hold_artifact(reader, build, 'publish-evidence-1', None, MOVED_HOLD_ARTIFACTS['publish'])
    signing = _hold_artifact(reader, sign, 'signing-evidence-1', None, MOVED_HOLD_ARTIFACTS['sign'])
    published = _hold_zip(reader, fetcher, publish)
    digests = read_evidence(published, publish['digest'], sorted(MOVED_HOLD_DIGESTS))
    if digests != MOVED_HOLD_DIGESTS:
        raise Hold('HOLD_PROOF_EFFECT', 'the published digests differ from the admitted indexes')
    try:
        with zipfile.ZipFile(io.BytesIO(published)) as archive:
            publish['members'] = {name: hashlib.sha256(archive.read(name)).hexdigest() for name in archive.namelist()}
        with zipfile.ZipFile(io.BytesIO(_hold_zip(reader, fetcher, signing))) as archive:
            names = archive.namelist()
            signing['members'] = {}
            for member, digest in digests.items():
                name = f'{member}/read-back-signature.json'
                if names.count(name) != 1 or archive.getinfo(name).file_size > MAX_EVIDENCE_BYTES:
                    raise ValueError('missing or ambiguous signature')
                raw = archive.read(name)
                values = _sibling('route_select').strict_json(raw)
                if (not isinstance(values, list) or not values or
                        any(value['critical']['image']['docker-manifest-digest'] != digest for value in values)):
                    raise ValueError('signature subject')
                signing['members'][name] = hashlib.sha256(raw).hexdigest()
    except (ValueError, TypeError, OSError, KeyError, RuntimeError, zipfile.BadZipFile) as error:
        raise Hold('HOLD_PROOF_EFFECT', 'the signature evidence does not bind the admitted indexes') from error
    return {'publish': publish, 'sign': signing, 'unregistered_digests': digests}


def _guarded_health_read(report, required):
    guard = adapter._object(report.get('guard'))
    allowed = _sibling('health_collect_guard').READ_OPERATIONS
    seen = guard.get('seen')
    return (guard.get('refused') == [] and guard.get('allowed') == {service: sorted(ops) for service, ops in allowed.items()}
            and isinstance(seen, list) and all(isinstance(operation, str) for operation in seen)
            and required <= set(seen) <= {f'{service} {op}' for service, operations in allowed.items() for op in operations})


def _moved_release_ref(ref):
    ref = adapter._object(ref)
    producer = adapter._object(ref.get('producer'))
    name, repo, owner, release = (producer.get('repository'), producer.get('repository_id'),
                                  producer.get('owner_id'), ref.get('release_id'))
    if not _full(r'[^/\s]+/[^/\s]+', name) or not _whole(repo) or not _whole(owner) \
            or not _full(r'r[1-9][0-9]*-a[1-9][0-9]*', release):
        raise Hold('HOLD_PROOF_RELEASE_INVENTORY', 'the destination report has an ambiguous release identity')
    return name, repo, owner, release


def _moved_release_inventory(plan, plan_sha256, receipt, catalog, run, operation):
    """Bind accepted-producer decisions and the complete DEV record space to the targeted approval."""
    read = adapter._object(receipt.get('plan'))
    preflight = adapter._object(plan.get('preflight'))
    provenance = adapter._object(plan.get('provenance'))
    result = adapter._object(plan.get('plan'))
    if (read.get('read') != 'CONCLUDED'
            or plan_sha256 != read.get('report_sha256') or plan_sha256 != catalog.get('plan_report_sha256')
            or not _guarded_health_read(receipt, {'sts AssumeRoleWithWebIdentity', 's3 ListObjectVersions', 's3 GetObject'})
            or (plan.get('record'), plan.get('schema_version'), plan.get('command'), plan.get('environment'),
                plan.get('op_id'), plan.get('window'), preflight.get('result'), plan.get('error')) != (
                'operation-report', 2, 'plan', 'DEV', operation, MOVED_HOLD_READBACK_WINDOW, 'MATCH', None)
            or not _full(adapter.SHA256, provenance.get('config_sha256'))
            or adapter._object(provenance.get('executor')).get('revision') != run['head_sha']
            or result.get('status') not in ('NOTHING_TO_DO', 'BLOCKED', 'EXECUTABLE', 'AMBIGUOUS')
            or (result.get('environment'), result.get('op_id')) != ('DEV', operation) or result.get('resume') is not False
            or 'requested' not in result or result['requested'] is not None or not isinstance(result.get('decisions'), list)):
        raise Hold('HOLD_PROOF_RELEASE_INVENTORY', 'the guarded plan did not complete the protected release inventory')
    planned = {_moved_release_ref(adapter._object(decision).get('release')) for decision in result['decisions']}
    producer = (REPOSITORY, run['repository_id'], run['owner_id'])
    previous = (*producer, MOVED_HOLD_STABLE_RELEASE)
    held = (*producer, MOVED_HOLD_RELEASE)
    if held in planned or adapter._object(catalog.get('approval')).get('release') == MOVED_HOLD_RELEASE:
        raise Hold('HOLD_PROOF_RELEASE_PRESENT', 'the destination already references the held release')
    if len(planned) != len(result['decisions']) or previous not in planned:
        raise Hold('HOLD_PROOF_RELEASE_INVENTORY', 'the plan does not identify the prior release unambiguously')

    incident = adapter._object(catalog.get('continuity_hold'))
    approval = adapter._object(incident.get('approval'))
    inventory = adapter._object(incident.get('release_inventory'))
    records = inventory.get('records')
    if (incident.get('record') != 'dev-continuity-hold-destination-read' or type(incident.get('schema_version')) is not int
            or incident['schema_version'] != 1 or inventory.get('prefix') != 'v2/DEV/releases/'
            or inventory.get('complete') is not True or not isinstance(records, list)
            or approval.get('read') != 'CONCLUDED' or _moved_release_ref(approval.get('release')) != held
            or approval.get('state') not in ('ABSENT', 'PRESENT')):
        raise Hold('HOLD_PROOF_RELEASE_INVENTORY', 'the complete inventory or targeted approval read is absent or incongruent')
    if approval['state'] == 'PRESENT':
        raise Hold('HOLD_PROOF_RELEASE_PRESENT', 'the targeted approval is present')
    registered = {}
    retained_digests = set(MOVED_HOLD_DIGESTS.values())
    for item in records:
        record = adapter._object(item)
        identity = _moved_release_ref(record.get('release'))
        members = adapter._object(record.get('members'))
        if (identity in registered or not members
                or not all(_full(adapter.NAME, member) and _full(DIGEST, digest) for member, digest in members.items())):
            raise Hold('HOLD_PROOF_RELEASE_INVENTORY', 'the release inventory has an invalid record or repeats an identity')
        if identity == held or retained_digests.intersection(members.values()):
            raise Hold('HOLD_PROOF_RELEASE_PRESENT', 'a registered release already names the held release or its digests')
        registered[identity] = members
    if not planned <= registered.keys() or registered.get(previous) != MOVED_HOLD_STABLE:
        raise Hold('HOLD_PROOF_RELEASE_INVENTORY', 'the inventory disagrees with the plan or the prior registered release')
    return {'release_records_read': len(records), 'held_release_registered': False, 'held_approval': 'ABSENT'}


def _moved_stable(reader, fetcher, child, head, now):
    """Read the admitted health plan and catalog observation made after the incident."""
    workflow = 'health-collect-dev.yml'
    title = f'health collection DEV window {MOVED_HOLD_READBACK_WINDOW}'
    path = f'/repos/{REPOSITORY}/actions/workflows/{workflow}/runs'
    state, rows = adapter._listing(reader, path, {'branch': 'develop', 'event': 'workflow_dispatch',
                                                 'created': '>=' + child['created_at']}, 'workflow_runs')
    matches = [row for row in rows if row.get('display_title') == title] if state == 'OK' else []
    if len(matches) != 1 or matches[0].get('run_attempt') != 1:
        raise Hold('HOLD_PROOF_STABLE_NOT_READ', 'the unique post-incident catalog read is absent or ambiguous')
    sha = matches[0].get('head_sha')
    if not _full(adapter.SHA, sha) or not _hold_ancestor(reader, MOVED_HOLD_HEAD, sha) or not _hold_ancestor(reader, sha, head):
        raise Hold('HOLD_PROOF_STABLE_ORIGIN', 'the health read is outside the protected evaluated history')
    run = _hold_attempt(reader, matches[0]['id'], workflow, sha, title, 'success')
    if not child['ended'] < run['started'] <= run['ended'] <= now:
        raise Hold('HOLD_PROOF_STABLE_ORIGIN', 'the health read is outside the required time range')
    steps = _hold_job(reader, run, 'Health collection DEV', 'success')
    if any(_step_conclusions(steps, name) != ['success'] for name in (
            'Read 1 of 3 - plan (the CLI in-process, under the guard)',
            'Read 3 of 3 - the catalog through the ports (under the guard)')):
        raise Hold('HOLD_PROOF_STABLE_ORIGIN', 'the health job did not complete its guarded plan and catalog reads')
    artifact = _hold_artifact(reader, run, f'factory-v2-dev-health-collect-reports-r{run["id"]}-a1', 'catalog.record.json')
    members = ('catalog.record.json', 'plan.record.json', 'plan.json')
    reports, hashes = _hold_members(reader, fetcher, artifact, members, collection=True)
    operation = f'op-promote-r{run["id"]}-a1'
    expected = {'record': 'health-collection-reading', 'schema_version': 1, 'environment': 'DEV',
                'op_id': operation, 'window': MOVED_HOLD_READBACK_WINDOW, 'failure': None, 'complete': True}
    for name in ('catalog', 'plan'):
        report = reports[f'{name}.record.json']
        if (report.get('reading') != name or
                any(key not in report or type(report[key]) is not type(value) or report[key] != value
                    for key, value in expected.items())):
            raise Hold('HOLD_PROOF_STABLE_ORIGIN', 'a reading does not bind to the completed health attempt')
    report = reports['catalog.record.json']
    catalog = adapter._object(report.get('catalog'))
    if not _guarded_health_read(report, {'sts AssumeRoleWithWebIdentity', 'ecr DescribeImages',
                                         's3 ListObjectVersions', 's3 GetObject'}):
        raise Hold('HOLD_PROOF_RELEASE_INVENTORY', 'the guarded catalog did not prove its destination reads')
    inventory = _moved_release_inventory(reports['plan.json'], hashes['plan.json'],
                                         reports['plan.record.json'], catalog, run, operation)
    stable = adapter._object(catalog.get('stable'))
    from distroless_factory.catalog.units import canonical_units
    catalog_members = {member for unit in canonical_units() for member in unit.members}
    if (catalog.get('writes') != {} or set(stable) != catalog_members
            or any(not isinstance(entry, dict) or entry.get('read') != 'CONCLUDED' or 'digest' not in entry
                   or (entry['digest'] is not None and not _full(DIGEST, entry['digest']))
                   or entry['digest'] in MOVED_HOLD_DIGESTS.values() for entry in stable.values())
            or any(stable[member]['digest'] != digest for member, digest in MOVED_HOLD_STABLE.items())):
        raise Hold('HOLD_PROOF_STABLE_DIVERGENT', 'the guarded stable reading does not prove the prior digests')
    return dict(artifact, member_sha256=hashes[artifact['member']], members=hashes, release_inventory=inventory,
                check='stable', result='PASSED', release=MOVED_HOLD_STABLE_RELEASE, digests=MOVED_HOLD_STABLE)


def _moved_no_other_cycle(service, child):
    history = service.cycles_since(None)
    original = [run for run, _, _ in history if run['id'] == child['id']]
    if len(original) != 1 or any(original[0][key] != child[key] for key in (
            'run_attempt', 'head_sha', 'status', 'conclusion', 'display_title', 'created_at')):
        raise Hold('HOLD_PROOF_OTHER_CYCLE', 'the original attempt has changed or the listing no longer proves it')
    prior_reads = None
    for run, title, created in history:
        if run['id'] == child['id']:
            continue
        if (title[3] or '').split('-a', 1)[0] == str(child['id']) or (title[4] or '').endswith('.' + MOVED_HOLD_KEY):
            raise Hold('HOLD_PROOF_OTHER_CYCLE', 'another cycle names the held attempt or key')
        units = title[1].split()
        if MOVED_HOLD_UNIT not in units:
            continue
        if run['status'] != 'completed' or adapter._epoch(child['created_at']) <= created:
            raise Hold('HOLD_PROOF_OTHER_CYCLE', 'another cycle of the held unit is open, unknown or later')
        if prior_reads is None:
            prior_reads = service.cycle_history(MOVED_HOLD_UNIT)
        try:
            kind, _ = prior_reads.record_of(dict(run, created=created, units=units, resume=title[3]))
        except service.schedule.Stop as error:
            raise Hold('HOLD_PROOF_OTHER_CYCLE', f'the earlier cycle {run["id"]} is not proven ({error.code})') from error
        if kind not in ('COMPLETE', 'REFUSAL'):
            raise Hold('HOLD_PROOF_OTHER_CYCLE', f'the earlier cycle {run["id"]} still has a HOLD')
    return {'history': 'complete', 'original_attempt': 1, 'other_open_attempts': 0}


def moved_hold_status(reader, fetcher, row, head, now):
    """Dispose only the authenticated pre-register stop, with no dispatch or destination write."""
    result = {'state': 'OPEN_HOLD', 'cycle_run': MOVED_HOLD_RUN, 'unit': MOVED_HOLD_UNIT, 'release': MOVED_HOLD_RELEASE,
              'window': MOVED_HOLD_WINDOW, 'key': MOVED_HOLD_KEY, 'stage': 'register',
              'attempts_used': 1, 'max_attempts': retry.DEFAULT_LIMITS.max_attempts}
    try:
        if (row['id'], row['run_attempt'], row['head_sha'], row['units']) != (MOVED_HOLD_RUN, 1, MOVED_HOLD_SHA, [MOVED_HOLD_UNIT]):
            raise Hold('HOLD_PROOF_SCOPE', 'the listed cycle has another unit, commit or attempt')
        selection = {'action': 'CYCLE', 'unit': MOVED_HOLD_UNIT, 'key': MOVED_HOLD_KEY, 'window': MOVED_HOLD_WINDOW}
        artifact, digest = MOVED_HOLD_ARTIFACTS['decision']
        service = ScheduledDispatch(MOVED_HOLD_SHA, MOVED_HOLD_PARENT, 1, artifact, digest.removeprefix('sha256:'),
                                    reader, fetcher, lambda: now)
        title = service.request(selection)['correlation']['expected_display_title']
        child = _hold_attempt(reader, MOVED_HOLD_RUN, WORKFLOW_FILE, MOVED_HOLD_SHA, title, 'failure')
        if row['display_title'] != title or row['created_at'] != child['created_at'] or child['ended'] > now:
            raise Hold('HOLD_PROOF_SCOPE', 'the listed cycle does not match its terminal attempt')
        result['cycle'], terminal = _moved_terminal(reader, fetcher, child, service.intent(selection))
        result['continuity'] = _moved_compare(reader, head, terminal)
        result['schedule'] = _moved_source(reader, fetcher, child, service, selection, now)
        result['effects'] = _moved_effects(reader, fetcher, child)
        result['downstream'] = _moved_downstream(reader, child, now)
        result['readback'] = _moved_stable(reader, fetcher, child, head, now)
        result['cycle_history'] = _moved_no_other_cycle(service, child)
    except Hold as error:
        return dict(result, code=error.code, detail=error.detail)
    except (OSError, ValueError, HTTPException) as error:
        return dict(result, code='HOLD_PROOF_NOT_READ', detail=type(error).__name__)
    return dict(result, state=MOVED_CLOSED)


class ScheduledDispatch:
    """The immutable evaluator artifact, its service-visible intent and the one cycle they name."""

    def __init__(self, sha, run, attempt, artifact, digest, reader, fetcher, clock):
        self.sha, self.run, self.attempt = sha, int(run), int(attempt)
        self.artifact, self.digest = int(artifact), digest
        if min(self.run, self.attempt, self.artifact) < 1 or not _full(adapter.SHA, sha) or not _full(adapter.SHA256, digest):
            raise Refused('invalid decision origin or artifact digest')
        self.reader, self.fetcher, self.clock = reader, fetcher, clock
        self.schedule = _sibling('cycle_schedule')
        self.repository = REPOSITORY
        self.prefix = f'r{self.run}-a{self.attempt}'
        self.token_prefix = f'{self.prefix}.{self.artifact}.{self.digest}.'
        self.destination_reread = False

    gap_sleep = None   # the wait of the rereads of a count gap (#179): ``time.sleep`` when None; a test puts its own

    def listing(self, path, query, field):
        state, rows = adapter._listing(self.reader, f'/repos/{REPOSITORY}/actions/{path}', query, field)
        if state != 'OK':
            raise _schedule_hold('SCHEDULE_HISTORY_NOT_READ', f'the {field} listing was not read to its end')
        return rows

    def artifacts(self, run):
        return self.listing(f'runs/{run}/artifacts', {}, 'artifacts')

    def document(self, name, member, artifact_id=None, digest=None):
        found = [r for r in self.artifacts(self.run) if r.get('name') == name]
        if not found:
            raise _schedule_hold('SCHEDULE_ARTIFACT_ABSENT', f'the artifact {name} is absent')
        if len(found) != 1:
            raise _schedule_hold('SCHEDULE_ARTIFACT_IDENTITY', f'the artifact {name} is not unique')
        row = found[0]
        origin = adapter._object(row.get('workflow_run'))
        if row.get('expired') is not False or origin.get('id') != self.run or origin.get('head_sha') != self.sha \
                or (artifact_id is not None and row['id'] != artifact_id) or (digest is not None and row.get('digest') != 'sha256:' + digest):
            raise _schedule_hold('SCHEDULE_ARTIFACT_IDENTITY', f'the artifact {name} has another origin, id or digest, or expired')
        return _artifact_json(self.fetcher, row, member)

    def producer(self, event=None):
        state, body = adapter._get(self.reader, f'/repos/{REPOSITORY}/actions/runs/{self.run}/attempts/{self.attempt}')
        run, reason = adapter._run_facts(body, REPOSITORY) if state == 'OK' else (None, 'unreadable run')
        if not run or run['id'] != self.run or run['run_attempt'] != self.attempt or run['path'] != SCHEDULE_PATH \
                or run['head_branch'] != 'develop' or run['head_sha'] != self.sha or run['event'] not in ('schedule', 'workflow_dispatch') \
                or (event and run['event'] != event):
            raise _schedule_hold('SCHEDULE_ORIGIN', reason or 'the decision producer differs from the requested schedule attempt')
        return run

    def selection(self, event=None):
        run = self.producer(event)
        record = self.document('cycle-schedule-decision-' + self.prefix, 'cycle-schedule-decision.json', self.artifact, self.digest)
        if adapter._object(record.get('trigger')).get('event') != run['event']:
            raise _schedule_hold('SCHEDULE_ORIGIN', 'the decision event differs from the observed producer')
        context = dict(sha=self.sha, run_id=self.run, attempt=self.attempt, now=int(self.clock()))
        try:
            selected = self.schedule.scheduled_selection(record, **context)
            pins = self.schedule.scheduled_pin_requests(record, **context)
        except ValueError as error:
            raise _schedule_hold('SCHEDULE_DECISION_NOT_ACTIONABLE', str(error)[:200]) from error
        self.cycle_limit = record['budget']['cycle_runs_per_day']['limit']
        self.evaluated_at = adapter._epoch(record['evaluation']['evaluated_at'])
        window_start = adapter._epoch(record['evaluation']['window']['id'])
        self.expires_at = min(self.evaluated_at + self.schedule.DECISION_MAX_AGE_MINUTES * 60,
                              window_start + self.schedule.SCHEDULE_AUTHORIZED['window_hours'] * 3600)
        self.snapshot, self.selected = record, selected
        return selected, pins

    def revalidate(self):
        # This exact document has passed the ZIP/producer checks. No service discovery belongs at the transport boundary.
        try:
            selected = self.schedule.scheduled_selection(self.snapshot, sha=self.sha, run_id=self.run,
                                                        attempt=self.attempt, now=int(self.clock()))
        except ValueError as error:
            raise _schedule_hold('SCHEDULE_DECISION_NOT_ACTIONABLE', str(error)[:200]) from error
        if selected != self.selected:
            raise _schedule_hold('SCHEDULE_SELECTION_CHANGED', 'the immutable decision no longer authorizes the same cycle')
        # Re-sample after the pure selector has read the checkout. Both the maximum age and UTC window are exclusive.
        if not self.evaluated_at <= self.clock() < self.expires_at:
            raise _schedule_hold('SCHEDULE_DECISION_NOT_ACTIONABLE', 'the governed decision is outside its valid time window')

    def request(self, selection):
        token = self.token_prefix + selection['key']
        unit = selection['unit']
        return {'repository': REPOSITORY, 'workflow': WORKFLOW_FILE, 'workflow_path': CYCLE_WORKFLOW_PATH,
                'ref': 'develop', 'source_sha': self.sha, 'workflow_sha': self.sha,
                'correlation': {'expected_display_title': f'cycle DEV {unit} at {self.sha} decision {token}'},
                'request': {'method': 'POST', 'path': f'/repos/{REPOSITORY}/actions/workflows/{WORKFLOW_FILE}/dispatches',
                            'body': {'ref': 'develop', 'inputs': {'sha': self.sha, 'units': unit, 'decision': token}}}}

    def cycles_since(self, since):
        query = {'branch': 'develop', 'event': 'workflow_dispatch'}
        if since is not None:
            query['created'] = '>=' + since
        rows = self.listing(f'workflows/{WORKFLOW_FILE}/runs', query, 'workflow_runs')
        found = []
        for row in rows:
            run, reason = adapter._run_facts(row, REPOSITORY)
            title = CYCLE_TITLE.fullmatch(' '.join(run['display_title'].split())) if run else None
            created = adapter._epoch(run['created_at']) if run else None
            if not title or created is None or not _whole(run['id']) or not _whole(run['run_attempt']) or run['path'].split('@', 1)[0] != CYCLE_WORKFLOW_PATH \
                    or run['head_branch'] != 'develop' or run['event'] != 'workflow_dispatch':
                raise _schedule_hold('SCHEDULE_CHILD_HISTORY_NOT_READ', reason or 'a cycle run had a different identity')
            if since is None or created >= adapter._epoch(since):
                run['updated_at'] = row.get('updated_at')
                found.append((run, title, created))
        return found

    def matching_children(self, selection):
        return [run for run, title, created in self.cycles_since(selection['window'])
                if title[4] and title[4].endswith('.' + selection['key'])]

    def before_destination_reread(self):
        if self.destination_reread:
            return False
        self.revalidate()
        self.destination_reread = True
        return True

    def live(self, selection, except_child=None):
        if adapter._ref_head(self.reader, REPOSITORY, 'develop') != self.sha:
            raise _schedule_hold('SCHEDULE_DEVELOP_MOVED', 'develop no longer points to the evaluated commit')
        # Reuse the evaluator's exact latest-push-CI rule, including a newer pending run.
        ci = self.schedule.Evaluation.ci(self)
        if ci['state'] != 'OK':
            raise _schedule_hold(ci['code'], 'the push CI of the evaluated commit is no longer green')
        try:
            workflows = adapter.Workflows(Path(__file__).resolve().parents[2] / '.github/workflows')
            paths = set(workflows.sharing(OWN_GROUP)) | set(workflows.sharing(adapter.DESTINATION_GROUP.format(destination='DEV')))
        except (adapter.ShapeError, OSError, UnicodeError) as error:
            raise _schedule_hold('SCHEDULE_WORKFLOWS_NOT_READ', 'the managed destination groups could not be read') from error
        if CYCLE_WORKFLOW_PATH not in paths:
            raise _schedule_hold('SCHEDULE_WORKFLOWS_NOT_READ', 'the cycle workflow no longer declares its managed group')
        busy = read_active_destination(self.reader, REPOSITORY, paths, clock=self.clock,
                                       before_reread=self.before_destination_reread, except_child=except_child,
                                       gap_waits=DESTINATION_GAP_WAITS, sleep=self.gap_sleep, before_wait=self.revalidate)
        if busy['state'] != 'FREE':
            detail = 'the managed destination is busy' if busy['state'] == 'BUSY' else 'the managed destination is unreadable'
            raise Hold('SCHEDULE_DESTINATION_NOT_FREE', detail, 'schedule',
                       evidence={'state': busy['state'], 'reason': busy['reason'], 'readings': busy['readings']})
        if len(busy['readings']) > 1:
            self.revalidate()
            print('::notice::managed destination reread ' + json.dumps(busy['readings'], separators=(',', ':')), flush=True)
        # Evaluation counts every cycle-dev workflow_dispatch on develop created in the last rolling 24 hours.
        since = int(self.clock()) - self.schedule.DAY_SECONDS
        window = adapter._epoch(selection['window'])
        # A recent attempt may have an old created_at. The API filters the original creation, including on reruns.
        earliest = self.evaluated_at - PRODUCER_LOOKBACK_DAYS * self.schedule.DAY_SECONDS
        rows = self.cycles_since(time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(min(since, window, earliest))))
        count = sum(created >= since for _, _, created in rows)
        if count + (1 if except_child is None else 0) > self.cycle_limit:
            raise _schedule_hold('BUDGET_CYCLE_RUNS', 'the selected cycle would exceed the rolling daily run budget')
        children = [run for run, title, created in rows if created >= window and title[4] and title[4].endswith('.' + selection['key'])]
        if any(child['id'] != except_child for child in children) or (except_child is not None and len(children) != 1):
            raise _schedule_hold('SCHEDULE_DUPLICATE', 'the same cycle key is already present or the executing child could not be correlated')

        self.check_intervening_cycles(rows, selection['unit'], except_child)

    def cycle_history(self, unit):
        root = Path(__file__).resolve().parents[2]
        return self.schedule.Evaluation(sha=self.sha, context={}, params={'window_seconds': self.schedule.DAY_SECONDS},
                                        units=[unit], reader=self.reader, fetcher=self.fetcher, ask=None,
                                        workflows=root / '.github/workflows', root=root, now=int(self.clock()))

    def check_intervening_cycles(self, rows, unit, except_child):
        history = self.cycle_history(unit)
        for latest, title, created in rows:
            if latest['id'] == except_child or unit not in title[1].split():
                continue
            run = latest['id']
            for attempt in range(latest['run_attempt'], 0, -1):
                facts = latest
                if attempt != latest['run_attempt']:
                    state, body = adapter._get(self.reader, f'/repos/{REPOSITORY}/actions/runs/{run}/attempts/{attempt}')
                    facts, _ = adapter._run_facts(body, REPOSITORY) if state == 'OK' else (None, None)
                    if not facts or facts['run_attempt'] != attempt or any(facts[k] != latest[k] for k in
                            ('id', 'path', 'head_sha', 'head_branch', 'event', 'display_title', 'created_at')):
                        raise _schedule_hold('SCHEDULE_INTERVENING_UNKNOWN', 'an earlier attempt of this unit could not be identified')
                    facts['updated_at'] = body.get('updated_at')
                ended = adapter._epoch(facts['updated_at'])
                if facts['status'] == 'completed' and ended is not None and created <= ended < self.evaluated_at:
                    break  # this and every earlier attempt ended before the evaluator began
                if facts['status'] != 'completed' or (created < self.evaluated_at and ended is None):
                    raise _schedule_hold('SCHEDULE_INTERVENING_UNKNOWN', 'a cycle of this unit has an uncertain completion boundary')
                facts = dict(facts, created=created, units=title[1].split(), resume=title[3])
                try:
                    kind, _ = history._classify(facts)
                except self.schedule.Stop as error:
                    raise _schedule_hold('SCHEDULE_INTERVENING_UNKNOWN', f'the intervening cycle record is not proven ({error.code})') from error
                if kind != 'REFUSAL':
                    raise _schedule_hold('SCHEDULE_INTERVENING_CYCLE', f'run {run} attempt {attempt} of this unit ended {kind}; evaluate again')
                # Legacy refused resumes can lack a window, but require their record to name this exact run and unit.
                observation = adapter.observe_run(self.reader, REPOSITORY, run, attempt, {'path': CYCLE_WORKFLOW_PATH,
                    'head_branch': 'develop', 'event': 'workflow_dispatch', 'head_sha': facts['head_sha'], 'display_title': facts['display_title']})
                name = RECORD_ARTIFACT.format(run=run, attempt=attempt)
                records = [a for a in observation['artifacts'] if a['name'] == name and a['expired'] is False]
                if observation['state'] != 'COMPLETED' or len(records) != 1:
                    raise _schedule_hold('SCHEDULE_INTERVENING_UNKNOWN', 'the refusal could not be bound to this run and attempt')
                doc = read_record(self.fetcher.artifact_zip(REPOSITORY, records[0]['id']), records[0]['digest'])
                cycle = adapter._object(doc.get('cycle'))
                if (doc.get('record'), doc.get('schema_version'), doc.get('repository')) != (RECORD, SCHEMA, REPOSITORY) \
                        or doc.get('outcome') != 'HOLD' or doc.get('stages') != [] or facts['conclusion'] != 'failure' \
                        or cycle.get('run_id') != str(run) or cycle.get('attempt') != str(attempt) \
                        or cycle.get('op_id') != cycle_op_id(str(run), str(attempt)) \
                        or (cycle.get('runner_sha') or cycle.get('source_sha')) != facts['head_sha'] or cycle.get('units') != facts['units'] \
                        or (doc['hold']['stage'] == 'resume' and not title[3]):
                    raise _schedule_hold('SCHEDULE_INTERVENING_UNKNOWN', 'the refusal record identity differs from its run')

    def other_intent(self, selection, completing=False):
        """Search all retained producers; updated_at can exclude a run only if it ended before this key's window."""
        since = adapter._epoch(selection['window'])
        pattern = re.compile(rf'cycle-schedule-intent-({adapter.SHA256})-r({SCHEDULE_ID})-a({SCHEDULE_ID})')
        seen_self = False
        earliest = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(since - PRODUCER_LOOKBACK_DAYS * 86400))
        for row in self.listing('workflows/cycle-schedule.yml/runs', {'branch': 'develop', 'created': '>=' + earliest}, 'workflow_runs'):
            run = row['id']
            ended = adapter._epoch(row.get('updated_at'))
            if ended is not None and ended < since and row.get('status') == 'completed' and run != self.run:
                continue
            if row.get('path') != SCHEDULE_PATH or row.get('head_branch') != 'develop' or row.get('event') not in ('workflow_dispatch', 'schedule') \
                    or adapter._object(row.get('repository')).get('full_name') != REPOSITORY or not _whole(row.get('run_attempt')):
                raise _schedule_hold('SCHEDULE_HISTORY_NOT_READ', 'a candidate decision producer has incomplete identity')
            attempts_with_intent = set()
            for item in self.artifacts(run):
                match = pattern.fullmatch(str(item.get('name')))
                if not match:
                    continue
                owner, attempt = int(match[2]), int(match[3])
                if owner != run or adapter._object(item.get('workflow_run')).get('id') != run:
                    raise _schedule_hold('SCHEDULE_HISTORY_NOT_READ', 'the intent belongs to a different producer')
                if attempt in attempts_with_intent:
                    raise _schedule_hold('SCHEDULE_HISTORY_NOT_READ', 'one producer attempt published multiple cycle intents')
                attempts_with_intent.add(attempt)
                if match[1] == selection['key'] and not (completing and (owner, attempt) == (self.run, self.attempt)):
                    return True
            if run == self.run:
                seen_self = row['run_attempt'] == self.attempt
            for attempt in range(1, row['run_attempt'] + 1):
                if attempt in attempts_with_intent or (run, attempt) == (self.run, self.attempt):
                    continue
                jobs = self.listing(f'runs/{run}/attempts/{attempt}/jobs', {}, 'jobs')
                if not jobs:
                    raise _schedule_hold('SCHEDULE_HISTORY_NOT_READ', 'the prior attempt has no job evidence')
                for job in jobs:
                    if job.get('run_attempt') != attempt or job.get('head_sha') != row.get('head_sha') or not isinstance(job.get('steps'), list) \
                            or not all(isinstance(step, dict) for step in job['steps']):
                        raise _schedule_hold('SCHEDULE_HISTORY_NOT_READ', 'the prior attempt jobs were not read')
                    if job.get('name') == 'Dispatch the eligible DEV cycle' and job.get('conclusion') == 'success' \
                            and not any(step.get('name') == SCHEDULE_POST_STEP for step in job['steps']):
                        raise _schedule_hold('SCHEDULE_HISTORY_NOT_READ', 'a completed sender omits its submission step')
                    if any(step.get('name') == SCHEDULE_POST_STEP and step.get('status') != 'queued' and step.get('conclusion') != 'skipped'
                           for step in job['steps']):
                        raise _schedule_hold('SCHEDULE_PRIOR_INTENT_UNKNOWN', 'a prior sender may have run and its immutable intent is absent')
        if not seen_self:
            raise _schedule_hold('SCHEDULE_HISTORY_NOT_READ', 'the history does not contain the current producer attempt')
        return False

    def pin_envelope(self, pins):
        return {'schema_version': 1, 'record': 'cycle-schedule-pin-requests', 'repository': REPOSITORY, 'sha': self.sha,
                'decision_run': self.run, 'decision_attempt': self.attempt, 'artifact_id': self.artifact,
                'artifact_sha256': self.digest, 'requests': pins}

    def intent(self, selection):
        return {'schema_version': 1, 'record': 'cycle-schedule-dispatch-intent', 'repository': REPOSITORY,
                'workflow': WORKFLOW_FILE, 'sha': self.sha, 'decision': self.token_prefix + selection['key'],
                'unit': selection['unit'], 'window': selection['window'], 'key': selection['key']}

    def intent_name(self, key):
        return f'cycle-schedule-intent-{key}-{self.prefix}'

    def receipt_name(self, key):
        return f'cycle-schedule-dispatch-{key}-{self.prefix}'

    def receipt(self, selection, child):
        return {'schema_version': 1, 'record': 'cycle-schedule-dispatch-receipt', 'intent': self.intent(selection),
                'child': {'workflow': WORKFLOW_FILE, 'id': child, 'attempt': 1, 'sha': self.sha}}

    @classmethod
    def from_token(cls, token, sha, reader, fetcher, clock):
        if not _full(DECISION_TOKEN, token):
            raise Refused('invalid schedule decision identity')
        origin, artifact, digest, key = token.split('.')
        run, attempt = origin[1:].split('-a')
        return cls(sha, run, attempt, artifact, digest, reader, fetcher, clock), key

    def already_sent(self, selected, completing):
        children = self.matching_children(selected)
        previous = self.other_intent(selected, completing)
        if not children and not previous:
            return False
        if len(children) == 1:
            child = children[0]
            title = CYCLE_TITLE.fullmatch(child['display_title'])
            earlier, key = self.from_token(title[4], child['head_sha'], self.reader, self.fetcher, self.clock)
            earlier.producer()
            intent = earlier.document(earlier.intent_name(key), 'intent.json')
            receipt = earlier.document(earlier.receipt_name(key), 'dispatch-receipt.json')
            if title[1] == selected['unit'] and title[2] == child['head_sha'] and intent == earlier.intent(selected) \
                    and receipt == earlier.receipt(selected, child['id']):
                if child['status'] == 'completed' and child['conclusion'] == 'failure' and child['run_attempt'] == 1:
                    row = dict(child, units=title[1].split(), resume=title[3], created=adapter._epoch(child['created_at']))
                    try:
                        kind, classified = self.cycle_history(selected['unit'])._classify(row)
                    except self.schedule.Stop as error:
                        raise _schedule_hold('SCHEDULE_CHILD_HISTORY_NOT_READ', 'the prior confirmed child ended without a readable cycle record') from error
                    if kind == 'REFUSAL' and classified.get('code') == 'GOVERNED_ADMISSION_REFUSED':
                        return 'CHILD_REFUSED_BEFORE_EFFECT'
                return 'ALREADY_DISPATCHED'
        raise _schedule_hold('SCHEDULE_PRIOR_INTENT_UNKNOWN', 'a previous dispatch may have reached the service; no second request is allowed')

    def handle(self, args, env, transport, sleep):
        try:
            context = self.schedule.read_context(env, self.sha)
        except self.schedule.Refused as error:
            raise _schedule_hold('SCHEDULE_NOT_AUTHORIZED', str(error)) from error
        if context['run_id'] != str(self.run) or context['attempt'] != str(self.attempt) \
                or (context['event'] == 'schedule' and env.get('CYCLE_DEV_SCHEDULE_ENABLED') != 'true') \
                or (context['event'] == 'workflow_dispatch' and env.get('EXECUTE_SELECTED') != 'true'):
            raise _schedule_hold('SCHEDULE_NOT_AUTHORIZED', 'this schedule attempt was not enabled for governed execution')
        selected, pins = self.selection(context['event'])
        if args.prepare_intent:
            if args.intent_artifact_id or args.intent_artifact_sha256 or args.receipt_out:
                raise Refused('prepare-intent and send are separate entries')
            if pins:
                _handoff_file(Path(args.prepare_intent).with_name('pin-update-request.json'), self.pin_envelope(pins))
            _outputs(env, pin_requests=str(bool(pins)).lower(), pin_keys=' '.join(sorted(pin['key'] for pin in pins)))
        elif not (args.receipt_out and args.intent_artifact_id and _full(adapter.SHA256, args.intent_artifact_sha256)):
            raise Refused('a send needs its intent artifact id, ZIP digest and receipt output')
        if not selected or selected['action'] != 'CYCLE':
            _outputs(env, action='PIN_UPDATE_REQUEST' if pins else 'NONE', key='', intent_name='')
            return
        key = selected['key']
        previous = self.already_sent(selected, not args.prepare_intent)
        if previous:
            _outputs(env, action=previous, key=key, intent_name='')
            return
        self.live(selected)
        if args.prepare_intent:
            _handoff_file(args.prepare_intent, self.intent(selected))
            _outputs(env, action='CYCLE', key=key, intent_name=self.intent_name(key))
            return
        saved = self.document(self.intent_name(key), 'intent.json', args.intent_artifact_id, args.intent_artifact_sha256)
        if saved != self.intent(selected):
            raise _schedule_hold('SCHEDULE_INTENT_MISMATCH', 'the uploaded intent differs from the selected cycle')
        # Repeat the read after all discovery and before the exclusive local attempt. The service-visible
        # intent covers loss of the runner; the create-only journal covers re-entry in this attempt.
        latest, _ = self.selection(context['event'])
        if latest != selected:
            raise _schedule_hold('SCHEDULE_SELECTION_CHANGED', 'the selection changed before submission')
        self.live(selected)
        folder = Path(env['RUNNER_TEMP']) / 'cycle-schedule-submission'
        folder.mkdir(exist_ok=True)
        journal = adapter.FileJournal(folder)
        began = int(self.clock())
        if not journal.begin(key, saved):
            raise _schedule_hold('SCHEDULE_PRIOR_INTENT_UNKNOWN', 'this attempt already tried to submit the selected cycle')
        dispatch = self.request(selected)
        self.revalidate()
        try:
            response = adapter._response(transport.dispatch(dispatch['request']), REPOSITORY)
        except (OSError, adapter.ClientError):
            response = adapter._response({}, REPOSITORY)
        attempt = {'known': [], 'not_before': began, 'not_after': int(self.clock()),
                   'actor': None if response['status'] == 200 and response['run_id'] else 'github-actions[bot]'}
        result, _, _, observation, _ = adapter._settle(
            dispatch, self.reader, attempt, response, SETTLE_POLLS, lambda: sleep(SETTLE_SECONDS), created_since=selected['window'])
        if result not in ('DISPATCHED', 'RECONCILED_BY_LISTING') or not observation or observation['state'] not in ('IN_FLIGHT', 'COMPLETED'):
            raise _schedule_hold('SCHEDULE_POST_UNCONFIRMED', 'the selected cycle was not confirmed; reconcile without resending')
        child = observation['run']['id']
        confirmed = self.receipt(selected, child)
        journal.finish(key, confirmed)
        _handoff_file(args.receipt_out, confirmed)
        _outputs(env, child_receipt='true', receipt_name=self.receipt_name(key))
        print(f'::notice::selected cycle {selected["unit"]} confirmed in run {child} ({result})', flush=True)

    def rollout(self, checkout=None, *, writer='build'):
        root = checkout or Path(__file__).resolve().parents[2]
        required = dict(PREFLIGHT_FILES)
        if writer != 'build':
            if writer not in RECOVERY_PREFLIGHT:
                raise _schedule_hold('GOVERNED_RECOVERY_WRITER_PREFLIGHT', f'the first recovery writer {writer} has no reviewed preflight binding')
            required[f'.github/workflows/{STAGE_WORKFLOW[writer]}'] = RECOVERY_PREFLIGHT[writer]
        try:
            for name, expected in required.items():
                if hashlib.sha256((root / name).read_bytes()).hexdigest() != expected:
                    raise ValueError(name)
        except (OSError, ValueError) as error:
            raise _schedule_hold('GOVERNED_PREFLIGHT_NOT_INTEGRATED', 'the protected checkout lacks the reviewed first-writer binding') from error
        records = _sibling('s3_records_preflight')
        enabled = records.read_foundation(root / 'pipeline/s3-records-foundation-dev.json')
        if enabled is None or self.clock() - enabled.timestamp() < records.MIN_VERSIONING_AGE.total_seconds():
            raise _schedule_hold('GOVERNED_PREFLIGHT_FOUNDATION', 'the DEV versioning foundation is absent, too recent or in the future')
        # The admitted publish workflow captures, retains and confirms the live result under the writer credentials.
        # Missing lifecycle read permission (G-6) is a HOLD in that workflow before any publish.

    def consumer(self, key, unit, context, wait=False, sleep=time.sleep):
        self.rollout()
        selected, _ = self.selection()
        if not selected or (selected['action'], selected['key'], selected['unit']) != ('CYCLE', key, unit) or int(context['attempt']) != 1:
            raise _schedule_hold('SCHEDULE_CHILD_IDENTITY', 'the cycle is not the single selected unit in its first attempt')
        if self.document(self.intent_name(key), 'intent.json') != self.intent(selected):
            raise _schedule_hold('SCHEDULE_INTENT_MISMATCH', 'the producer intent does not bind this decision')
        child = int(context['run_id'])
        for index in range(SETTLE_POLLS if wait else 1):
            try:
                saved = self.document(self.receipt_name(key), 'dispatch-receipt.json')
                break
            except Hold as hold:
                if not wait or hold.code != 'SCHEDULE_ARTIFACT_ABSENT':
                    raise
                if index == SETTLE_POLLS - 1:
                    raise _schedule_hold('SCHEDULE_DISPATCH_RECEIPT_PENDING', 'the dispatch receipt was still absent after bounded polling') from hold
                sleep(SETTLE_SECONDS)
        if saved != self.receipt(selected, child):
            raise _schedule_hold('SCHEDULE_CHILD_IDENTITY', 'the decision producer did not confirm this child run')
        self.live(selected, except_child=child)
        observed = adapter.observe_run(self.reader, REPOSITORY, child, 1, adapter._expect(self.request(selected)))
        if observed['state'] != 'IN_FLIGHT':
            raise _schedule_hold('SCHEDULE_CHILD_IDENTITY', 'the cycle is not the in-flight run of this decision')
        self.revalidate()
        return self.intent(selected)

class ScheduledPins(ScheduledDispatch):
    """Deliver each authenticated request from one cron attempt. A subsequent attempt may only observe an earlier send."""

    def pages(self, endpoint, query, field):
        # These listings establish absence. A shrinking total, a repeated row or the filtered API cap
        # cannot be used as proof that a key was never submitted.
        rows, seen, total = [], set(), None
        for page in range(1, adapter.MAX_PAGES + 1):
            status, body = adapter._get(self.reader, f'/repos/{REPOSITORY}/actions/{endpoint}',
                                        dict(query, page=page, per_page=adapter.PAGE_SIZE))
            if status != 'OK':
                break
            count, part = body.get('total_count'), body.get(field)
            if type(count) is not int or not 0 <= count <= 1000 or (total is not None and total != count) \
                    or not isinstance(part, list) or len(part) != min(adapter.PAGE_SIZE, count - len(rows)):
                break
            total = count
            for row in part:
                identifier = adapter._object(row).get('id')
                if not _whole(identifier) or identifier in seen:
                    raise _schedule_hold('PIN_HISTORY_UNKNOWN', f'the {field} listing has an invalid or repeated identity')
                seen.add(identifier)
            rows.extend(part)
            if len(rows) == count:
                return rows
        raise _schedule_hold('PIN_HISTORY_UNKNOWN', f'the {field} listing is incomplete, changed, or reached a read limit')

    def document(self, name, member, artifact_id=None, digest=None):
        return self.pin_document(self.run, self.sha, name, member, artifact_id, digest)

    def pin_document(self, run, sha, name, member, artifact_id=None, digest=None, *, proof=None, one_line=False, artifacts=None):
        rows = self.pages(f'runs/{run}/artifacts', {}, 'artifacts') if artifacts is None else artifacts
        found = [row for row in rows if row.get('name') == name]
        if len(found) != 1:
            raise _schedule_hold('PIN_ARTIFACT_IDENTITY', 'the named artifact of the attempt is absent or ambiguous')
        row = found[0]
        origin = adapter._object(row.get('workflow_run'))
        if row.get('expired') is not False or not _whole(origin.get('id')) or (origin['id'], origin.get('head_sha'), origin.get('head_branch')) != (
                run, sha, 'develop') or any(not _whole(origin[field]) or str(origin[field]) != self.repository_id
                                           for field in ('repository_id', 'head_repository_id') if field in origin) \
                or (artifact_id is not None and row['id'] != artifact_id) or not _full(DIGEST, row.get('digest')) \
                or (digest is not None and row['digest'] != 'sha256:' + digest):
            raise _schedule_hold('PIN_ARTIFACT_IDENTITY', 'the artifact differs from its expected identity, digest, repository or branch')
        try:
            self.reader.charge(2)  # authenticated API redirect and storage GET
        except self.schedule.BudgetExceeded as error:
            raise _schedule_hold('PIN_HISTORY_UNKNOWN', 'the artifact would exceed the read budget') from error
        limit = MAX_EVIDENCE_BYTES if member == 'cycle-schedule-decision.json' else 256 * 1024
        document = _artifact_json(self.fetcher, row, member, limit=limit, regular=True, one_line=one_line)
        if proof is not None:
            proof.update(id=row['id'], digest=row['digest'], name=name, member=member)
        return document

    def schedule_predates_pin_sender(self, sha):
        if sha not in self.pre_pin_workflows:
            try:
                data = self.schedule.ContentsAt(self.reader, REPOSITORY, sha).read(SCHEDULE_PATH)
            except self.schedule.Stop as error:
                raise _schedule_hold('PIN_HISTORY_UNKNOWN', 'the workflow blob at the historical cron SHA could not be verified') from error
            self.pre_pin_workflows[sha] = data is not None and hashlib.sha256(data).hexdigest() == PRE_PIN_SCHEDULE_SHA256
        return self.pre_pin_workflows[sha]

    def pin_sender_keys(self, run, keys=None, *, observe_jobs=None):
        """Read the first attempt's possible POSTs, explicit skips, and authenticated no-POST markers."""
        prior, own_step = set(), False
        jobs = None
        if run['id'] == self.run or not self.pre_pin_workflows.get(run['head_sha']):
            try:
                jobs = self.pages(f"runs/{run['id']}/attempts/1/jobs", {}, 'jobs')
            except Hold:
                if run['id'] == self.run or not self.schedule_predates_pin_sender(run['head_sha']):
                    raise
        if observe_jobs is not None:
            observe_jobs(run, jobs)
        if jobs is None:  # the verified workflow at this historical SHA predates the sender
            return prior
        if sum(job.get('name') == 'Dispatch the eligible DEV cycle' for job in jobs) > 1:
            raise _schedule_hold('PIN_HISTORY_UNKNOWN', 'the first attempt does not identify one sender job')
        sender_seen = False
        for job in jobs:
            if job.get('run_attempt') != 1 or job.get('head_sha') != run['head_sha'] or job.get('run_id', run['id']) != run['id']:
                raise _schedule_hold('PIN_HISTORY_UNKNOWN', 'the job history does not belong to the listed first attempt')
            if (job.get('status'), job.get('conclusion')) == ('completed', 'skipped'):
                if job.get('name') == 'Dispatch the eligible DEV cycle':
                    if any(isinstance(step, dict) and str(step.get('name', '')).startswith(PIN_POST_STEP.rstrip()) and
                           (step.get('status'), step.get('conclusion')) != ('completed', 'skipped') for step in (job.get('steps') or [])):
                        raise _schedule_hold('PIN_HISTORY_UNKNOWN', 'the skipped job contains a PIN step that was not skipped')
                    sender_seen = True
                continue
            steps = job.get('steps')
            if not isinstance(steps, list) or not steps or not all(isinstance(adapter._object(s).get('name'), str) for s in steps):
                raise _schedule_hold('PIN_HISTORY_UNKNOWN', 'the run has an unreadable step history')
            submitted, sender_number = None, None
            for step in steps:
                name = step['name']
                if name.startswith(PIN_UNSENT_STEP) and submitted and (step.get('status'), step.get('conclusion')) == ('completed', 'success'):
                    stopped = name.removeprefix(PIN_UNSENT_STEP).split(' ')
                    if _whole(sender_number) and _whole(step.get('number')) and step['number'] > sender_number \
                            and stopped == sorted(set(stopped)) and set(stopped) <= submitted:
                        submitted.difference_update(stopped)
                    continue
                if name != PIN_POST_STEP.rstrip() and not name.startswith(PIN_POST_STEP):
                    continue
                if job.get('name') != 'Dispatch the eligible DEV cycle':
                    raise _schedule_hold('PIN_HISTORY_UNKNOWN', 'the PIN step belongs to an unexpected job')
                sender_seen = True
                if (step.get('status'), step.get('conclusion')) == ('completed', 'skipped'):
                    continue
                names = name.removeprefix(PIN_POST_STEP).split(' ')
                if submitted is not None or names != sorted(set(names)) or not all(_full(adapter.SHA256, k) for k in names):
                    raise _schedule_hold('PIN_HISTORY_UNKNOWN', 'the sender step does not identify its keys')
                submitted, sender_number = set(names), step.get('number')
                if run['id'] == self.run:
                    own_step = run['run_attempt'] == 1 and (keys is None or submitted == set(keys))
            if submitted:
                prior.update(submitted)
        if not sender_seen and not (run['id'] != self.run and self.schedule_predates_pin_sender(run['head_sha'])):
            raise _schedule_hold('PIN_HISTORY_UNKNOWN', 'the sender or its explicit skip was not read at a proven workflow identity')
        if run['id'] == self.run and keys is not None and not own_step:
            raise _schedule_hold('PIN_HISTORY_UNKNOWN', 'the current first attempt does not publish the authenticated keys in its step')
        return prior

    def receipt_origin(self, receipt, child, pin):
        """Authenticate the two source ZIPs of this receipt, including an earlier cron at another SHA."""
        decision, request = receipt['decision'], receipt['request']
        if not isinstance(decision, dict) or not isinstance(request, dict):
            raise ValueError('invalid origin')
        run, attempt, did, rid = (decision.get('run'), decision.get('attempt'), decision.get('artifact_id'), request.get('artifact_id'))
        if not all(_full(SCHEDULE_ID, value) for value in (run, attempt, did, rid)) or did == rid \
                or not all(_full(adapter.SHA256, pair.get('artifact_sha256')) for pair in (decision, request)):
            raise ValueError('invalid origin identities')
        run, attempt, did, rid = map(int, (run, attempt, did, rid))
        ddigest, rdigest = decision['artifact_sha256'], request['artifact_sha256']
        created = adapter._epoch(child['created_at'])
        if created is None:
            raise ValueError('unknown child creation time')
        if (run, attempt, did, ddigest, rid, rdigest) == self.pin_origin:
            if self.evaluated_at > created:
                raise ValueError('source decision postdates consumer')
            return  # this invocation has already verified both immutable ZIPs and their selection
        state, body = adapter._get(self.reader, f'/repos/{REPOSITORY}/actions/runs/{run}/attempts/{attempt}')
        parent, _ = adapter._run_facts(body, REPOSITORY) if state == 'OK' else (None, None)
        if not parent or (parent['id'], parent['run_attempt'], parent['path'], parent['event'], parent['head_branch']) != (
                run, attempt, SCHEDULE_PATH, 'schedule', 'develop'):
            raise ValueError('unproven source schedule')
        sha = parent['head_sha']
        prefix = f'r{run}-a{attempt}'
        record = self.pin_document(run, sha, 'cycle-schedule-decision-' + prefix, 'cycle-schedule-decision.json', did, ddigest)
        when = adapter._epoch(record['evaluation']['evaluated_at'])
        if record['trigger']['event'] != 'schedule' or when is None or when > created:
            raise ValueError('unproven chronology')
        # A historical decision proves what it selected then. This read does not authorize a new write.
        pins = self.schedule.scheduled_pin_requests(record, sha=sha, run_id=run, attempt=attempt, now=when)
        envelope = self.pin_document(run, sha, 'cycle-schedule-pin-requests-' + prefix, 'pin-update-request.json', rid, rdigest)
        wanted = dict(self.pin_envelope(pins), sha=sha, decision_run=run, decision_attempt=attempt, artifact_id=did, artifact_sha256=ddigest)
        if adapter.canonical(envelope) != adapter.canonical(wanted) or not any(
                (p['unit'], p['key']) == (pin['unit'], pin['key']) for p in pins):
            raise ValueError('source decision does not bind this key')

    def child_result(self, child, pin, transport_result):
        evidence = {'child_run': child['id'], 'child_attempt': child['run_attempt']}
        if child['status'] in adapter.ACTIVE_STATUSES:
            return dict(evidence, result=transport_result)
        try:
            if child['status'] != 'completed' or not _whole(child['run_attempt']):
                raise ValueError('unknown consumer status')
            name = f"factory-v2-mechanical-update-open-receipt-r{child['id']}-a{child['run_attempt']}"
            artifact = {}
            doc = self.pin_document(child['id'], child['head_sha'], name, 'open-receipt.json', proof=artifact)
            result = doc.get('result')
            exits = {'OPENED': '0', 'EXISTING': '0', 'NOOP': '0', 'HOLD': '2', 'OPEN_INCOMPLETE': '3'}
            if doc.get('receipt') != 'mechanical-update-open' or type(doc.get('schema_version')) is not int or doc['schema_version'] != 1 \
                    or (doc.get('unit'), doc.get('key'), doc.get('run_id'), doc.get('run_attempt')) != (
                        pin['unit'], pin['key'], str(child['id']), str(child['run_attempt'])) \
                    or result not in exits or doc.get('exit') != exits[result] or not isinstance(doc.get('reasons'), list) \
                    or not all(isinstance(reason, dict) and _full(r'[A-Z0-9_]+', reason.get('code')) and isinstance(reason.get('detail'), str)
                               for reason in doc['reasons']):
                raise ValueError('invalid consumer identity or result')
            self.receipt_origin(doc, child, pin)
            version = pin['pins'][0]['available']
            branch = f"mechanical/{pin['unit']}-{version}"
            pr = doc['pr']
            if result in ('HOLD', 'OPEN_INCOMPLETE'):
                if child['conclusion'] != 'failure' or doc.get('version') not in (None, version) or doc['branch'] not in (None, branch) \
                        or (pr is not None and (result != 'OPEN_INCOMPLETE' or not _whole(pr) or doc['branch'] != branch)):
                    raise ValueError('invalid held consumer')
                evidence.update(consumer_result=result, pr=pr, branch=doc['branch'])
            else:
                if child['conclusion'] != 'success' or doc['reasons'] or doc.get('version') != version or doc.get('branch') != branch \
                        or not _full(adapter.SHA, doc.get('base_sha')) or doc.get('trusted_sha') != doc['base_sha'] \
                        or not _full(adapter.SHA256, doc.get('package_sha256')):
                    raise ValueError('invalid successful consumer')
                if (result == 'NOOP' and (pr is not None or doc.get('head_sha') is not None)) or (
                        result != 'NOOP' and (not _whole(pr) or not _full(adapter.SHA, doc.get('head_sha')))):
                    raise ValueError('invalid PR identity')
                if result != 'NOOP':
                    evidence.update(head_sha=doc['head_sha'], base_sha=doc['base_sha'], open_artifact=artifact,
                                    open_created_at=child['created_at'], open_workflow_sha=child['head_sha'],
                                    open_origin_run=int(doc['decision']['run']))
                return dict(evidence, result=result, pr=pr, branch=branch, version=version)
        except (Hold, ValueError, KeyError, TypeError, OSError, HTTPException) as error:
            raise Hold('PIN_CONSUMER_RECEIPT_UNKNOWN', 'the completed consumer lacks a proven nominal receipt and request origin',
                       'schedule', evidence=evidence) from error
        raise Hold('PIN_CONSUMER_HOLD', 'the mechanical receipt requires recovery', 'schedule', evidence=evidence)

    def send_pin(self, pin, args, env, transport, sleep):
        key, unit = pin['key'], pin['unit']
        title = f'mechanical update open {unit} {key}'
        history = self.history_view(keys=[p['key'] for p in self.pins], current_artifact=self.history_artifact)
        if not history.complete:
            raise _schedule_hold('PIN_HISTORY_UNKNOWN', str(history.reason)[:200])
        children = history.children(unit, key)
        if len(children) == 1:
            state, body = adapter._get(self.reader, f'/repos/{REPOSITORY}/actions/runs/{children[0]}')
            run, _ = adapter._run_facts(body, REPOSITORY) if state == 'OK' else (None, None)
            if not run or (run['id'], run['path'], run['head_branch'], run['event'], run['display_title']) != (
                    children[0], f'.github/workflows/{PIN_WORKFLOW}', 'develop', 'workflow_dispatch', title):
                raise _schedule_hold('PIN_HISTORY_UNKNOWN', 'the indexed consumer does not match the requested workflow, unit and key')
            return self.child_result(run, pin, 'ALREADY_OBSERVED')
        if children or history.prior(key):
            raise _schedule_hold('PIN_PRIOR_SUBMISSION_UNKNOWN', 'the key has an earlier sender or conflicting consumers; recover by reading')
        inputs = {'unit': unit, 'key': key, 'decision_run': str(self.run), 'decision_attempt': str(self.attempt),
                  'decision_artifact_id': str(self.artifact), 'decision_artifact_sha256': self.digest,
                  'request_artifact_id': str(args.request_artifact_id), 'request_artifact_sha256': args.request_artifact_sha256}
        dispatch = {'repository': REPOSITORY, 'workflow': PIN_WORKFLOW, 'workflow_path': f'.github/workflows/{PIN_WORKFLOW}',
                    'ref': 'develop', 'workflow_sha': self.sha, 'correlation': {'expected_display_title': title},
                    'request': {'method': 'POST', 'path': f'/repos/{REPOSITORY}/actions/workflows/{PIN_WORKFLOW}/dispatches',
                                'body': {'ref': 'develop', 'inputs': inputs}}}
        if adapter._ref_head(self.reader, REPOSITORY, 'develop') != self.sha:
            raise _schedule_hold('SCHEDULE_DEVELOP_MOVED', 'develop no longer points to the evaluated commit')
        if self.reader.limit - self.reader.made < 3:  # the ACK needs at least the attempt, jobs and artifacts GETs
            raise _schedule_hold('PIN_HISTORY_UNKNOWN', 'the read budget cannot cover the consumer read-back')
        try:
            current = self.schedule.scheduled_pin_requests(self.snapshot, sha=self.sha, run_id=self.run,
                                                           attempt=self.attempt, now=int(self.clock()))
        except ValueError as error:
            raise _schedule_hold('SCHEDULE_DECISION_NOT_ACTIONABLE', str(error)[:200]) from error
        if pin not in current:
            raise _schedule_hold('PIN_REQUEST_MISMATCH', 'this request is no longer in the authenticated decision')
        if not self.journal.begin(key, inputs):
            raise _schedule_hold('PIN_PRIOR_SUBMISSION_UNKNOWN', 'this runner already attempted this key')
        self.reserved.add(key)
        self.revalidate()
        began = int(self.clock())
        self.tried.add(key)
        try:
            answer = adapter._response(transport.dispatch(dispatch['request']), REPOSITORY)
        except (OSError, HTTPException, adapter.ClientError):
            answer = adapter._response({}, REPOSITORY)
        attempt = {'known': [], 'not_before': began, 'not_after': int(self.clock()),
                   'actor': None if answer['status'] == 200 and answer['run_id'] else 'github-actions[bot]'}
        result, _, _, observation, _ = adapter._settle(dispatch, self.reader, attempt, answer, SETTLE_POLLS,
                                                       lambda: sleep(SETTLE_SECONDS), created_since=self.snapshot['evaluation']['window']['id'])
        if result not in ('DISPATCHED', 'RECONCILED_BY_LISTING') or not observation or observation['state'] not in ('IN_FLIGHT', 'COMPLETED'):
            raise _schedule_hold('PIN_POST_UNCONFIRMED', 'the consumer was not confirmed after one POST; recover without resending')
        return self.child_result(observation['run'], pin, result)

    def authorize_cron(self, env):
        try:
            context = self.schedule.read_context(env, self.sha)
        except self.schedule.Refused as error:
            raise _schedule_hold('SCHEDULE_NOT_AUTHORIZED', str(error)) from error
        if context['event'] != 'schedule' or context['run_id'] != str(self.run) or (self.attempt, context['attempt']) != (1, '1') \
                or env.get('CYCLE_DEV_SCHEDULE_ENABLED') != 'true':
            raise _schedule_hold('SCHEDULE_NOT_AUTHORIZED', 'only the enabled first cron attempt may send a PIN request')
        self.repository_id = env.get('GITHUB_REPOSITORY_ID')
        self.pre_pin_workflows = {self.sha: False}
        self.reader = self.schedule.CountingReader(self.reader, self.schedule.SCHEDULE_AUTHORIZED['max_requests'])

    def history_view(self, **options):
        history = _sibling('cycle_pin_history')
        try:
            return history.advance(self, **options)
        except history.HistoryError as error:
            raise _schedule_hold('PIN_HISTORY_UNKNOWN', str(error)[:200]) from error

    def handle(self, args, env, transport, sleep):
        self.authorize_cron(env)
        folder = Path(env['RUNNER_TEMP']) / 'cycle-pin-submission'
        folder.mkdir(exist_ok=True)
        self.journal = adapter.FileJournal(folder)
        self.reserved, self.tried = set(), set()
        self.pins = []
        keys = env.get('PIN_KEYS', '').split()
        if keys != sorted(set(keys)) or not all(_full(adapter.SHA256, k) for k in keys):
            raise _schedule_hold('PIN_HISTORY_UNKNOWN', 'the sender step does not identify canonical request keys')
        try:
            self.deliver(args, env, transport, sleep, keys)
        finally:
            # The protected prepare step's keys may attest to an early refusal even if a ZIP was unreadable.
            # They never authorize a POST. A previous local attempt or transport entry cannot be exonerated.
            covered = keys or sorted(p['key'] for p in self.pins)
            unsent = [k for k in covered if k not in self.tried and (k in self.reserved or self.journal.read(k)[0] is None)]
            _outputs(env, unsubmitted_pin_keys=' '.join(unsent))

    def pin_inputs(self, args, env, keys, *, used=None):
        if not all(_full(SCHEDULE_ID, value) for value in (args.history_artifact_id, args.request_artifact_id)):
            raise _schedule_hold('PIN_ARTIFACT_IDENTITY', 'a required PIN upload is absent or has an invalid ID')
        args.history_artifact_id, args.request_artifact_id = int(args.history_artifact_id), int(args.request_artifact_id)
        identifiers = (self.artifact, args.request_artifact_id, args.history_artifact_id)
        reads = env.get('PIN_HISTORY_READS')
        if len(set(identifiers)) != 3 or not all(_whole(i) for i in identifiers) or not all(
                _full(adapter.SHA256, value) for value in (args.request_artifact_sha256, args.history_artifact_sha256)):
            raise _schedule_hold('PIN_ARTIFACT_IDENTITY', 'decision, request and checkpoint require distinct positive IDs and ZIP digests')
        if not _full(r'[1-9][0-9]{0,2}', reads) or int(reads) >= self.reader.limit:
            raise _schedule_hold('PIN_HISTORY_UNKNOWN', 'the checkpoint reads are unknown or exhaust the shared budget')
        # The count is from the prepare job. The checkpoint reader verifies it again against the authenticated ZIP.
        debit = int(reads) if used is None else used
        if not int(reads) <= debit < self.reader.limit:
            raise _schedule_hold('PIN_HISTORY_UNKNOWN', 'the handoff does not preserve the read debit')
        self.reader.charge(debit)
        self.history_artifact = (args.history_artifact_id, args.history_artifact_sha256, int(reads))
        _, pins = self.selection('schedule')
        self.pins = pins
        if keys and keys != sorted(pin['key'] for pin in pins):
            raise _schedule_hold('PIN_REQUEST_MISMATCH', 'the prepared step keys differ from the authenticated decision')
        document = self.document('cycle-schedule-pin-requests-' + self.prefix, 'pin-update-request.json',
                                 args.request_artifact_id, args.request_artifact_sha256)
        if not pins or adapter.canonical(document) != adapter.canonical(self.pin_envelope(pins)):
            raise _schedule_hold('PIN_REQUEST_MISMATCH', 'the uploaded requests differ from the authenticated decision')
        self.pin_origin = (self.run, self.attempt, self.artifact, self.digest, args.request_artifact_id, args.request_artifact_sha256)
        return pins

    def deliver(self, args, env, transport, sleep, keys):
        pins = self.pin_inputs(args, env, keys)
        policy = json.loads((Path(__file__).resolve().parents[1] / 'mechanical-update/D19.json').read_bytes())
        holds = False
        reports = {}
        for pin in pins:
            report = {'key': pin['key'], 'unit': pin['unit']}
            try:
                major = policy['contract']['units'].get(pin['unit'])
                if not major or [p['package'] for p in pin['pins']] != [f'image-base-nodejs-{major}']:
                    raise _schedule_hold('PIN_OUTSIDE_MECHANICAL_POLICY', 'the mechanical consumer has no policy for these pins')
                report.update(self.send_pin(pin, args, env, transport, sleep))
            except Hold as error:
                holds = True
                report.update(result='HOLD', code=error.code, reason=error.detail, **(error.evidence or {}))
            reports[pin['key']] = report
            line = 'Mechanical PIN delivery ' + json.dumps(report, sort_keys=True, separators=(',', ':'))
            print(('::error::' if report['result'] == 'HOLD' else '::notice::') + line, flush=True)
            if env.get('GITHUB_STEP_SUMMARY'):
                with open(env['GITHUB_STEP_SUMMARY'], 'a', encoding='utf-8') as summary:
                    summary.write(line + '\n')
        if holds:
            raise _schedule_hold('PIN_DELIVERY_HOLD', 'one or more requests require recovery')
        if args.prepare_merge:
            self.prepare_merge(args, env, reports)


class ScheduledPinMerge(ScheduledPins):
    """Continue a proven PIN open on the protected base, with a separate merge intent."""

    def checkpoint(self, args, env):
        written = False
        try:
            self.authorize_cron(env)
            self.producer('schedule')
            decision = self.document('cycle-schedule-decision-' + self.prefix, 'cycle-schedule-decision.json', self.artifact, self.digest)
            at = adapter._object(decision.get('evaluation'))
            if (decision.get('repository'), adapter._object(decision.get('trigger')).get('event'), at.get('sha'), at.get('run_id'), at.get('attempt')) != (
                    REPOSITORY, 'schedule', self.sha, str(self.run), str(self.attempt)):
                raise _schedule_hold('SCHEDULE_ORIGIN', 'the checkpoint decision differs from its source cron')
            view = self.history_view()
            if not isinstance(view.document, dict) or view.document.get('reads') != self.reader.made:
                raise _schedule_hold('PIN_HISTORY_UNKNOWN', 'the history could not produce a bounded checkpoint')
            if env.get('MECHANICAL_UPDATE_ENABLED') == 'true':
                self.observe_recent_merges(env)
            view.document['reads'] = self.reader.made
            if len(adapter.canonical(view.document).encode('ascii')) > _sibling('cycle_pin_history').MAX_DOCUMENT:
                raise _schedule_hold('PIN_HISTORY_UNKNOWN', 'the checkpoint exceeds its artifact limit')
            _handoff_file(args.out, view.document)
            written = True
            state = 'complete' if view.complete else 'partial'
            print(f'::notice::PIN history checkpoint {state} after {self.reader.made} reads', flush=True)
        finally:
            _outputs(env, history_written=str(written).lower(), history_reads=getattr(self.reader, 'made', 0))

    def merge_subject(self, pin, opened):
        return {**{field: opened[field] for field in ('pr', 'branch', 'version', 'head_sha', 'base_sha', 'child_run',
                                                       'child_attempt', 'open_artifact', 'open_created_at', 'open_workflow_sha',
                                                       'open_origin_run')},
                'key': pin['key'], 'unit': pin['unit']}

    def merge_request(self, subject, workflow_sha):
        title = f"mechanical update PR {subject['pr']}"
        return {'repository': REPOSITORY, 'workflow': PIN_MERGE_WORKFLOW, 'workflow_path': '.github/workflows/' + PIN_MERGE_WORKFLOW,
                'ref': 'develop', 'workflow_sha': workflow_sha, 'correlation': {'expected_display_title': title},
                'request': {'method': 'POST', 'path': f'/repos/{REPOSITORY}/actions/workflows/{PIN_MERGE_WORKFLOW}/dispatches',
                            'body': {'ref': 'develop', 'inputs': {'pr': str(subject['pr']), 'expected_head_sha': subject['head_sha']}}}}

    def merge_receipt(self, child, subject, workflow_sha):
        dispatch = self.merge_request(subject, workflow_sha)
        if not _whole(child.get('id')) or not _whole(child.get('run_attempt')) or child['run_attempt'] != 1 or any(
                child.get(field) != value for field, value in adapter._expect(dispatch).items() if value is not None):
            raise _schedule_hold('PIN_MERGE_RECEIPT_UNKNOWN', 'the merge run differs from the admitted first attempt')
        evidence = {'merge_run': child['id'], 'merge_attempt': 1}
        name = f"factory-v2-mechanical-update-merge-receipt-r{child['id']}-a1"
        if child['status'] in adapter.ACTIVE_STATUSES:
            return dict(evidence, result='MERGE_IN_FLIGHT', receipt_name=name)
        if child['status'] != 'completed':
            raise _schedule_hold('PIN_MERGE_RECEIPT_UNKNOWN', 'the merge run has an unrecognized status')
        try:
            artifact = {}
            doc = self.pin_document(child['id'], child['head_sha'], name, 'merge-receipt.json', proof=artifact, one_line=True)
            result, commit, decision = doc['result'], doc['merge_commit_sha'], doc['decision_sha256']
            fields = ('unit', 'version')
            merged = result in ('MERGED', 'ALREADY_MERGED')
            reasons = doc['reasons']
            expected = subject['head_sha']
            observed, decided = doc['observed_head_sha'], doc['head_sha']
            if set(doc) != {'receipt', 'schema_version', 'pr', 'result', 'exit', 'reasons', 'merge_commit_sha',
                            'decision_sha256', 'run_id', 'run_attempt', 'trusted_sha', 'expected_head_sha', 'observed_head_sha',
                            'head_sha', 'base_sha', *fields} \
                    or doc['receipt'] != 'mechanical-update-merge' or type(doc['schema_version']) is not int or doc['schema_version'] != 2 \
                    or (doc['pr'], doc['run_id'], doc['run_attempt'], doc['expected_head_sha']) != (
                        str(subject['pr']), str(child['id']), '1', expected) \
                    or result not in PIN_MERGE_EXITS or doc['exit'] != PIN_MERGE_EXITS[result] \
                    or child['conclusion'] != ('success' if merged else 'failure') \
                    or not isinstance(reasons, list) or bool(reasons) == merged \
                    or not all(isinstance(reason, dict) and set(reason) == {'code', 'detail'}
                               and _full(r'[A-Z0-9_]+', reason['code']) and isinstance(reason['detail'], str)
                               and len(reason['detail']) <= 300 for reason in reasons) \
                    or any(doc[field] != subject[field] and (merged or doc[field] is not None) for field in fields) \
                    or (decision is not None and not _full(adapter.SHA256, decision)) \
                    or not _full(adapter.SHA, doc['trusted_sha']) \
                    or (doc['base_sha'] is not None and not _full(adapter.SHA, doc['base_sha'])) \
                    or (observed is not None and not _full(adapter.SHA, observed)) or decided not in (None, expected) \
                    or (merged and not (_full(adapter.SHA, commit) and _full(adapter.SHA256, decision)
                                        and doc['base_sha'] == doc['trusted_sha'] and observed == decided == expected)) \
                    or (not merged and commit is not None):
                raise ValueError('the receipt does not bind the admitted pull request and its workflow')
            codes = [reason['code'] for reason in reasons]
            if 'EXPECTED_HEAD_DIVERGED' in codes and (result != 'HOLD' or observed in (None, expected) or decided is not None):
                raise ValueError('the reported head divergence was not observed before the decision')
            if result == 'HOLD' and set(codes) <= PIN_MERGE_RETRY and observed != expected:
                raise ValueError('a temporary refusal did not read the expected head')
        except (Hold, ValueError, KeyError, TypeError, OSError, HTTPException) as error:
            raise Hold('PIN_MERGE_RECEIPT_UNKNOWN', 'the terminal attempt lacks a coherent nominal merge receipt',
                       'schedule', evidence=evidence) from error
        return dict(evidence, result=result, merge_commit_sha=commit, decision_sha256=decision,
                    merge_artifact=artifact, reasons=codes, observed_head_sha=observed, merge_base_sha=doc['base_sha'],
                    decided_head_sha=decided, trusted_sha=doc['trusted_sha'])

    def merge_get(self, endpoint):
        state, body = adapter._get(self.reader, f'/repos/{REPOSITORY}/{endpoint}')
        if state != 'OK':
            raise _schedule_hold('PIN_MERGE_READ_UNKNOWN', f'cannot authenticate {endpoint}')
        return body

    def merge_pr(self, subject):
        pr = self.merge_get(f"pulls/{subject['pr']}")
        head, base = adapter._object(pr.get('head')), adapter._object(pr.get('base'))
        if pr.get('number') != subject['pr'] or (head.get('sha'), head.get('ref'), base.get('ref')) != (
                subject['head_sha'], subject['branch'], 'develop') or any(
                adapter._object(ref.get('repo')).get('full_name') != REPOSITORY for ref in (head, base)):
            raise _schedule_hold('PIN_MERGE_PR_CHANGED', 'the PR no longer identifies the opened head, branch and destination')
        return pr

    def merge_confirm(self, subject, pr, promised, recorded_base):
        commit = pr.get('merge_commit_sha')
        if pr.get('state') != 'closed' or pr.get('merged') is not True or not _full(adapter.SHA, commit) \
                or (promised is not None and promised != commit):
            raise _schedule_hold('PIN_MERGE_EFFECT_UNKNOWN', 'the PR does not corroborate the merge')
        detail = self.merge_get(f'commits/{commit}')
        parents = detail.get('parents')
        parents = [adapter._object(parent).get('sha') for parent in parents] if isinstance(parents, list) else []
        if detail.get('sha') != commit or len(parents) != 2 or parents[1] != subject['head_sha'] \
                or not _full(adapter.SHA, parents[0]) or parents[0] == parents[1] \
                or parents[0] != recorded_base:
            raise Hold('PIN_MERGE_EFFECT_UNKNOWN', 'the merge parents differ from the decided head or base', 'schedule',
                       evidence={'decided_merge_base_sha': recorded_base, 'observed_merge_parents': parents})
        tip = adapter._ref_head(self.reader, REPOSITORY, 'develop')
        if not _full(adapter.SHA, tip):
            raise _schedule_hold('PIN_MERGE_EFFECT_UNKNOWN', 'the protected destination was not read')
        if tip != commit:
            compare = self.merge_get(f'compare/{commit}...{tip}')
            count, commits = compare.get('total_commits'), compare.get('commits')
            if compare.get('status') != 'ahead' or compare.get('behind_by') != 0 or not _whole(count) \
                    or compare.get('ahead_by') != count or not isinstance(commits, list) or len(commits) != count \
                    or any(adapter._object(compare.get(key)).get('sha') != commit for key in ('base_commit', 'merge_base_commit')) \
                    or not all(_full(adapter.SHA, adapter._object(item).get('sha')) for item in commits) or commits[-1]['sha'] != tip:
                raise _schedule_hold('PIN_MERGE_EFFECT_UNKNOWN', 'the admitted merge is not proven on develop')
        return {'merge_commit_sha': commit, 'merge_base_sha': parents[0], 'develop_sha': tip}

    def merge_read_back(self, subject, receipt):
        result = receipt['result']
        uncertain = result in ('MERGED_UNVERIFIED', 'MERGE_OUTCOME_UNKNOWN')
        if not uncertain and result not in ('MERGED', 'ALREADY_MERGED'):
            return receipt
        evidence = {key: receipt[key] for key in ('merge_run', 'merge_attempt', 'merge_artifact', 'decision_sha256')}
        evidence.update(receipt_result=result, decided_merge_base_sha=receipt['merge_base_sha'])
        try:
            if (receipt['merge_base_sha'] != receipt['trusted_sha'] or not receipt['decision_sha256']
                    or receipt['decided_head_sha'] != subject['head_sha'] or receipt['observed_head_sha'] != subject['head_sha']):
                raise _schedule_hold('PIN_MERGE_EFFECT_UNKNOWN', 'the nominal receipt does not prove the decided head and base')
            confirmed = self.merge_confirm(subject, self.merge_pr(subject), receipt['merge_commit_sha'], receipt['merge_base_sha'])
        except Hold as error:
            raise Hold(error.code, error.detail, 'schedule', evidence={**evidence, **(error.evidence or {})}) from error
        return dict(receipt, **confirmed, result='MERGE_RECONCILED' if uncertain else result)

    def merge_ready(self, subject, pr):
        if (pr.get('state'), pr.get('merged'), pr.get('draft'), pr.get('mergeable_state')) != ('open', False, False, 'clean'):
            raise _schedule_hold('PR_NOT_CLEAN', 'the mechanical PR is still waiting to be clean and open')
        if adapter._object(pr.get('base')).get('sha') != self.sha or adapter._ref_head(self.reader, REPOSITORY, 'develop') != self.sha:
            raise _schedule_hold('PIN_MERGE_BASE_CHANGED', 'the pull request does not target the currently evaluated protected SHA')
        eligibility = _sibling('mechanical_update_eligibility')
        policy = eligibility.load_policy((Path(__file__).resolve().parents[1] / 'mechanical-update/D19.json').read_bytes())
        state, rows = adapter._listing(self.reader, f"/repos/{REPOSITORY}/commits/{subject['head_sha']}/check-runs", {}, 'check_runs')
        if state != 'OK':
            raise _schedule_hold('CHECKS_INCOMPLETE', 'the checks of the opened head could not be read to the end')
        checks = [dict(row, app_slug=adapter._object(row.get('app')).get('slug')) for row in rows]
        try:
            eligibility.check_checks(policy, checks, subject['head_sha'])
        except eligibility.Hold as error:
            raise _schedule_hold(error.code, 'the checks of the opened head do not authorize the merge') from error

    def merge_op(self, subject, previous):
        key = [subject['key'], subject['pr'], subject['head_sha']]
        return hashlib.sha256(adapter.canonical(['mechanical-update-merge', *key, previous]).encode()).hexdigest()

    def merge_intent(self, subject, previous, operation):
        return {'record': 'cycle-schedule-pin-merge-intent', 'schema_version': 1, 'repository': REPOSITORY,
                'operation': operation, 'subject': subject, 'previous': previous,
                'producer': {'run': self.run, 'attempt': 1, 'sha': self.sha},
                'decision': {'artifact_id': self.artifact, 'sha256': self.digest},
                'request': {'artifact_id': self.pin_origin[4], 'sha256': self.pin_origin[5]}, 'reads': self.reader.made}

    def merge_steps(self, run, sha):
        jobs = self.pages(f'runs/{run}/attempts/1/jobs', {}, 'jobs')
        sender = [job for job in jobs if job.get('name') == 'Dispatch the eligible DEV cycle']
        if len(sender) != 1 or (sender[0].get('run_attempt'), sender[0].get('head_sha'), sender[0].get('run_id')) != (1, sha, run) \
                or not isinstance(sender[0].get('steps'), list):
            raise _schedule_hold('PIN_MERGE_HISTORY_UNKNOWN', 'the mechanical merge sender job is unproven')
        steps = sender[0]['steps']
        if not all(isinstance(s, dict) for s in steps):
            raise _schedule_hold('PIN_MERGE_HISTORY_UNKNOWN', 'the mechanical merge steps could not be read')
        return steps

    def merge_step(self, steps, operation):
        upload = [s for s in steps if s.get('name') == PIN_MERGE_UPLOAD_STEP]
        send = [s for s in steps if s.get('name') == PIN_MERGE_POST_STEP + operation]
        if len(upload) != 1 or len(send) != 1 or (upload[0].get('status'), upload[0].get('conclusion')) != ('completed', 'success') \
                or not all(_whole(s.get('number')) for s in (*upload, *send)) or upload[0]['number'] >= send[0]['number']:
            raise _schedule_hold('PIN_MERGE_PRIOR_INTENT_UNKNOWN', 'the intent has no authenticated upload and sender step')
        return send[0]

    def merge_archive(self, row, operation, *, steps=None):
        origin = adapter._object(row.get('workflow_run'))
        run_id, sha, digest = origin.get('id'), origin.get('head_sha'), row.get('digest')
        if not _whole(run_id) or not _full(adapter.SHA, sha) or not _full(DIGEST, digest) or row.get('expired') is not False:
            raise _schedule_hold('PIN_MERGE_PRIOR_INTENT_UNKNOWN', 'a prior merge intent has unavailable identity')
        run_body = self.merge_get(f'actions/runs/{run_id}/attempts/1')
        facts, _ = adapter._run_facts(run_body, REPOSITORY)
        if not facts or (facts['id'], facts['run_attempt'], facts['path'], facts['event'], facts['head_branch'], facts['head_sha']) != (
                run_id, 1, SCHEDULE_PATH, 'schedule', 'develop', sha):
            raise _schedule_hold('PIN_MERGE_PRIOR_INTENT_UNKNOWN', 'a prior intent is not from the protected schedule first attempt')
        doc = self.pin_document(run_id, sha, PIN_MERGE_INTENT + operation, 'merge-intent.json', row['id'], digest[7:])
        subject = adapter._object(doc.get('subject'))
        previous = doc.get('previous')
        if set(doc) != {'record', 'schema_version', 'repository', 'operation', 'subject', 'previous', 'producer', 'decision',
                        'request', 'reads'} or type(doc['schema_version']) is not int or doc['schema_version'] != 1 \
                or (doc['record'], doc['repository'], doc['operation']) != ('cycle-schedule-pin-merge-intent', REPOSITORY, operation) \
                or adapter.canonical(doc['producer']) != adapter.canonical({'run': run_id, 'attempt': 1, 'sha': sha}) \
                or not _whole(doc['reads']) or doc['reads'] >= self.schedule.SCHEDULE_AUTHORIZED['max_requests'] \
                or not all(isinstance(pair, dict) and set(pair) == {'artifact_id', 'sha256'}
                           and _whole(pair['artifact_id']) and _full(adapter.SHA256, pair['sha256']) for pair in (doc['decision'], doc['request'])) \
                or doc['decision']['artifact_id'] == doc['request']['artifact_id'] \
                or set(subject) != {'pr', 'branch', 'version', 'head_sha', 'base_sha', 'child_run', 'child_attempt',
                                    'open_artifact', 'open_created_at', 'open_workflow_sha', 'open_origin_run', 'key', 'unit'} \
                or not _whole(subject.get('pr')) or not _full(adapter.SHA256, subject.get('key')) \
                or not _full(adapter.SHA, subject.get('head_sha')) or self.merge_op(subject, previous) != operation:
            raise _schedule_hold('PIN_MERGE_PRIOR_INTENT_UNKNOWN', 'a prior intent contradicts the operation or source artifacts')
        return doc, self.merge_step(self.merge_steps(run_id, sha) if steps is None else steps, operation)

    def merge_candidates(self, subject):
        if adapter._epoch(subject['open_created_at']) is None:
            raise _schedule_hold('PIN_MERGE_HISTORY_UNKNOWN', 'the open has no proven creation time')
        names = {'branch': 'develop', 'event': 'workflow_dispatch', 'created': '>=' + subject['open_created_at']}
        rows = self.pages(f'workflows/{PIN_MERGE_WORKFLOW}/runs', names, 'workflow_runs')
        runs = []
        title = self.merge_request(subject, self.sha)['correlation']['expected_display_title']
        for row in rows:
            run, _ = adapter._run_facts(row, REPOSITORY)
            if not run or (run['path'], run['head_branch'], run['event']) != (
                    '.github/workflows/' + PIN_MERGE_WORKFLOW, 'develop', 'workflow_dispatch'):
                raise _schedule_hold('PIN_MERGE_HISTORY_UNKNOWN', 'the mechanical merge listing contains an unproven run')
            if ' '.join(run['display_title'].split()) == title:
                runs.append(run)
        return runs

    def merge_child(self, subject, workflow_sha, step, candidates, known):
        started, ended = map(adapter._epoch, (step.get('started_at'), step.get('completed_at')))
        if step.get('status') != 'completed' or started is None or ended is None or ended < started:
            raise _schedule_hold('PIN_MERGE_PRIOR_INTENT_UNKNOWN', 'the older merge sender did not leave a proven closed interval')
        dispatch = self.merge_request(subject, workflow_sha)
        attempt = {'not_before': started, 'not_after': ended, 'known': known, 'actor': 'github-actions[bot]'}
        children = [r for r in candidates if not adapter._not_this_dispatch(r, dispatch, attempt)]
        if len(children) != 1:
            raise _schedule_hold('PIN_MERGE_PRIOR_INTENT_UNKNOWN', 'the older merge intent lacks one matching child')
        child = children[0]
        if child['run_attempt'] != 1:
            raise _schedule_hold('PIN_MERGE_PRIOR_INTENT_UNKNOWN', 'a further attempt of the merge child requires destination read-back')
        run_id = child['id']
        run, _ = adapter._run_facts(self.merge_get(f'actions/runs/{run_id}/attempts/1'), REPOSITORY)
        if not run or run['id'] != run_id or adapter._not_this_dispatch(run, dispatch, attempt):
            raise _schedule_hold('PIN_MERGE_PRIOR_INTENT_UNKNOWN', 'the indexed merge child has an incompatible first attempt')
        return self.merge_receipt(run, subject, workflow_sha)

    def merge_sender(self, run, operation, with_sender):
        jobs = self.pages(f"runs/{run['id']}/attempts/1/jobs", {}, 'jobs')
        senders = [job for job in jobs if job.get('name') == 'Dispatch the eligible DEV cycle']
        if len(senders) != 1:
            if not senders and not with_sender:
                return
            raise _schedule_hold('PIN_MERGE_HISTORY_UNKNOWN', 'a possible earlier sender job is absent or ambiguous')
        job = senders[0]
        steps = job.get('steps')
        if (job.get('run_attempt'), job.get('head_sha'), job.get('run_id')) != (1, run['head_sha'], run['id']) \
                or not isinstance(steps, list) or not all(isinstance(adapter._object(s).get('name'), str) for s in steps):
            raise _schedule_hold('PIN_MERGE_HISTORY_UNKNOWN', 'a possible earlier sender job could not be validated')
        matched = [s for s in steps if s['name'].startswith(PIN_MERGE_POST_STEP.rstrip())]
        if any(s['name'] == PIN_MERGE_POST_STEP + operation and
               (s.get('status'), s.get('conclusion')) != ('completed', 'skipped') for s in matched):
            raise _schedule_hold('PIN_MERGE_PRIOR_INTENT_UNKNOWN', 'an earlier sender has no available intent; recover by reading')
        if not with_sender:
            if matched:
                raise _schedule_hold('PIN_MERGE_HISTORY_UNKNOWN', 'a sender executed where the protected workflow had no sender')
            return
        if (job.get('status'), job.get('conclusion')) == ('completed', 'skipped') and all(
                (s.get('status'), s.get('conclusion')) == ('completed', 'skipped') for s in matched):
            return
        uploads = [s for s in steps if s['name'] == PIN_MERGE_UPLOAD_STEP]
        if len(uploads) != 1 or len(matched) != 1:
            raise _schedule_hold('PIN_MERGE_HISTORY_UNKNOWN', 'the previous workflow did not prove a complete sender or a skip')
        step = matched[0]
        if (step.get('status'), step.get('conclusion')) != ('completed', 'skipped') and not _full(
                adapter.SHA256, step['name'].removeprefix(PIN_MERGE_POST_STEP)):
            raise _schedule_hold('PIN_MERGE_HISTORY_UNKNOWN', 'the previous sender step does not name its operation')

    def merge_no_lost_intent(self, subject, operation):
        origin = self.merge_get(f"actions/runs/{subject['open_origin_run']}/attempts/1")
        source, _ = adapter._run_facts(origin, REPOSITORY)
        if not source or (source['id'], source['run_attempt'], source['path'], source['event'], source['head_branch']) != (
                subject['open_origin_run'], 1, SCHEDULE_PATH, 'schedule', 'develop') or adapter._epoch(source['created_at']) is None:
            raise _schedule_hold('PIN_MERGE_HISTORY_UNKNOWN', 'the original open had no readable schedule producer')
        created = source['created_at']
        query = {'branch': 'develop', 'event': 'schedule', 'created': '>=' + created}
        rows = self.pages('workflows/cycle-schedule.yml/runs', query, 'workflow_runs')
        if not any(row['id'] == subject['open_origin_run'] for row in rows):
            raise _schedule_hold('PIN_MERGE_HISTORY_UNKNOWN', 'the schedule history does not include the original open producer')
        workflow_by_sha = {}
        for row in rows:
            run, _ = adapter._run_facts(row, REPOSITORY)
            if not run or (run['path'], run['event'], run['head_branch']) != (SCHEDULE_PATH, 'schedule', 'develop'):
                raise _schedule_hold('PIN_MERGE_HISTORY_UNKNOWN', 'a possible merge sender has an unknown identity')
            if run['id'] == self.run:
                continue
            sha = run['head_sha']
            if sha not in workflow_by_sha:
                try:
                    workflow = self.schedule.ContentsAt(self.reader, REPOSITORY, sha).read(SCHEDULE_PATH)
                except self.schedule.Stop as error:
                    raise _schedule_hold('PIN_MERGE_HISTORY_UNKNOWN', 'a previous protected sender workflow was not read') from error
                if workflow is None:
                    raise _schedule_hold('PIN_MERGE_HISTORY_UNKNOWN', 'a previous protected sender workflow was missing')
                workflow_by_sha[sha] = b'dispatch-pin-merge' in workflow
            self.merge_sender(run, operation, workflow_by_sha[sha])

    def merge_progress(self, subject, own=None):
        pr = self.merge_pr(subject)
        candidates = self.merge_candidates(subject)
        previous, known = None, []
        for _ in range(retry.DEFAULT_LIMITS.max_attempts):
            operation = self.merge_op(subject, previous)
            name = PIN_MERGE_INTENT + operation
            rows = self.pages('artifacts', {'name': name}, 'artifacts')
            if len(rows) > 1 or any(row.get('name') != name for row in rows):
                raise _schedule_hold('PIN_MERGE_PRIOR_INTENT_UNKNOWN', 'the operation does not have a unique intent')
            if not rows or (own and rows[0]['id'] == own[0]):
                self.merge_no_lost_intent(subject, operation)
                if sorted(known) != sorted(r['id'] for r in candidates):
                    raise _schedule_hold('PIN_MERGE_PRIOR_INTENT_UNKNOWN', 'the PR has a matching prior merge run without an accounted intent')
                if pr.get('merged') is True:
                    raise _schedule_hold('PIN_MERGE_EFFECT_UNKNOWN', 'the closed PR lacks a matching governed merge receipt')
                if own:
                    if not rows or own[2] != operation:
                        raise _schedule_hold('PIN_MERGE_PRIOR_INTENT_UNKNOWN', 'the prepared intent does not match the next operation')
                    doc, step = self.merge_archive(rows[0], operation)
                    expected = self.merge_intent(subject, previous, operation)
                    expected['reads'] = own[3]
                    if adapter.canonical(doc) != adapter.canonical(expected) or rows[0]['digest'] != 'sha256:' + own[1] \
                            or step.get('status') != 'in_progress':
                        raise _schedule_hold('PIN_MERGE_PRIOR_INTENT_UNKNOWN', 'the published intent is not the current authenticated handoff')
                self.merge_ready(subject, pr)
                return {'result': 'MERGE_READY', 'operation': operation, 'previous': previous, 'known': known}
            doc, step = self.merge_archive(rows[0], operation)
            if adapter.canonical([doc['subject'], doc['previous']]) != adapter.canonical([subject, previous]):
                raise _schedule_hold('PIN_MERGE_PRIOR_INTENT_UNKNOWN', 'the prior intent has another subject or predecessor')
            receipt = self.merge_child(subject, doc['producer']['sha'], step, candidates, known)
            if receipt['result'] != 'HOLD' or not receipt['decision_sha256'] or not set(receipt['reasons']) <= PIN_MERGE_RETRY:
                return self.merge_read_back(subject, receipt)
            known.append(receipt['merge_run'])
            previous = {'id': receipt['merge_artifact']['id'], 'digest': receipt['merge_artifact']['digest']}
        raise _schedule_hold('PIN_MERGE_ATTEMPT_LIMIT', 'the mechanical update reached the existing attempt limit')

    def observed_merge_inputs(self, document, artifacts):
        """Prove the two source ZIPs without applying today's catalog to the historical decision."""
        subject, producer = document['subject'], document['producer']
        run, sha = producer['run'], producer['sha']
        prefix = f'r{run}-a1'
        origin, request = document['decision'], document['request']
        decision = self.pin_document(run, sha, 'cycle-schedule-decision-' + prefix, 'cycle-schedule-decision.json',
                                     origin['artifact_id'], origin['sha256'], artifacts=artifacts)
        stored = self.pin_document(run, sha, 'cycle-schedule-pin-requests-' + prefix, 'pin-update-request.json',
                                   request['artifact_id'], request['sha256'], artifacts=artifacts)
        at = adapter._object(decision.get('evaluation'))
        verdict = adapter._object(decision.get('verdict'))
        rows = decision.get('units')
        if (decision.get('record'), decision.get('schema_version'), decision.get('repository'),
                adapter._object(decision.get('trigger')).get('event'), at.get('sha'), at.get('run_id'), at.get('attempt'),
                verdict.get('decision'), verdict.get('eligible')) != (
                self.schedule.RECORD, self.schedule.SCHEMA, REPOSITORY, 'schedule', sha, str(run), '1', 'ELIGIBLE', []) \
                or type(decision.get('schema_version')) is not int or not isinstance(rows, list) \
                or not all(isinstance(row, dict) and _full(r'[a-z0-9][a-z0-9-]*', row.get('unit')) for row in rows) \
                or len({row['unit'] for row in rows}) != len(rows):
            raise _schedule_hold('PIN_MERGE_PRIOR_INTENT_UNKNOWN', 'the former evaluation did not prove a pin-only selection')
        pins, updates = [], []
        for row in rows:
            if row.get('decision') != 'ELIGIBLE':
                continue
            unit, key = row['unit'], row.get('dedup_key')
            update = adapter._object(row.get('pin_update'))
            packages = update.get('packages')
            if row.get('action') != 'PIN_UPDATE_REQUEST' or row.get('window') is not None or not _full(adapter.SHA256, key) \
                    or set(update) != {'dedup_key', 'packages'} or update['dedup_key'] != key \
                    or not isinstance(packages, list) or not packages \
                    or not all(isinstance(package, dict) and set(package) == {'package', 'pinned', 'available'}
                               and all(isinstance(value, str) for value in package.values()) for package in packages) \
                    or self.schedule.pin_update_key(unit, packages) != key:
                raise _schedule_hold('PIN_MERGE_PRIOR_INTENT_UNKNOWN', 'an eligible row in the former decision is not a bound PIN')
            pins.append({'unit': unit, 'key': key, 'pins': packages})
            updates.append({'unit': unit, 'action': 'PIN_UPDATE_REQUEST', **update})
        expected = dict(self.pin_envelope(pins), sha=sha, decision_run=run, decision_attempt=1,
                        artifact_id=origin['artifact_id'], artifact_sha256=origin['sha256'])
        if not pins or adapter.canonical(stored) != adapter.canonical(expected) \
                or adapter.canonical(verdict.get('pin_updates')) != adapter.canonical(updates) \
                or (pins[0]['unit'], pins[0]['key']) != (subject['unit'], subject['key']):
            raise _schedule_hold('PIN_MERGE_PRIOR_INTENT_UNKNOWN', 'the former decision and PIN request do not bind the intent')
        packages = pins[0]['pins']
        if len(packages) != 1 or packages[0]['available'] != subject['version']:
            raise _schedule_hold('PIN_MERGE_PRIOR_INTENT_UNKNOWN', 'the former request does not identify the opened version')

    def observed_merge_open(self, subject):
        """Reread the protected open receipt named by a prior intent. This does not select a PIN again."""
        identifier = subject.get('child_run')
        sha = subject.get('open_workflow_sha')
        unit, version, key = (subject.get(field) for field in ('unit', 'version', 'key'))
        if (not _whole(identifier) or type(subject.get('child_attempt')) is not int or subject['child_attempt'] != 1
                or not _full(adapter.SHA, sha)
                or not _full(r'[a-z0-9][a-z0-9-]*', unit) or not _full(r'[0-9]+\.[0-9]+\.[0-9]+', version)
                or subject.get('branch') != f'mechanical/{unit}-{version}'
                or not _whole(subject.get('open_origin_run')) or not _full(adapter.SHA, subject.get('base_sha'))):
            raise _schedule_hold('PIN_MERGE_OPEN_UNPROVEN', 'the previous intent lacks a complete open identity')
        body = self.merge_get(f'actions/runs/{identifier}/attempts/1')
        child, _ = adapter._run_facts(body, REPOSITORY)
        if not child or (child['id'], child['run_attempt'], child['path'], child['head_branch'], child['head_sha'],
                         child['event'], child['display_title'], child['status'], child['conclusion'], child['created_at']) != (
                identifier, 1, '.github/workflows/' + PIN_WORKFLOW, 'develop', sha, 'workflow_dispatch',
                f'mechanical update open {unit} {key}', 'completed', 'success', subject.get('open_created_at')):
            raise _schedule_hold('PIN_MERGE_OPEN_UNPROVEN', 'the historical open attempt differs from the prior intent')
        proof = adapter._object(subject.get('open_artifact'))
        name = f'factory-v2-mechanical-update-open-receipt-r{identifier}-a1'
        if (proof.get('name'), proof.get('member')) != (name, 'open-receipt.json') or not _whole(proof.get('id')) \
                or not _full(DIGEST, proof.get('digest')):
            raise _schedule_hold('PIN_MERGE_OPEN_UNPROVEN', 'the previous intent lacks an authenticated open artifact identity')
        document = self.pin_document(identifier, sha, name, 'open-receipt.json', proof['id'], proof['digest'][7:])
        fields = ('pr', 'head_sha', 'base_sha', 'unit', 'version', 'key', 'branch')
        if type(document.get('schema_version')) is not int or (document.get('receipt'), document.get('schema_version'),
                document.get('run_id'), document.get('run_attempt'),
                document.get('exit'), document.get('reasons'), document.get('trusted_sha'),
                adapter._object(document.get('decision')).get('run')) != (
                'mechanical-update-open', 1, str(identifier), '1', '0', [], subject['base_sha'], str(subject['open_origin_run'])) \
                or document.get('result') not in ('OPENED', 'EXISTING') \
                or adapter.canonical([document.get(field) for field in fields]) != adapter.canonical([subject[field] for field in fields]):
            raise _schedule_hold('PIN_MERGE_OPEN_UNPROVEN', 'the saved open receipt differs from the prior intent')

    def observe_recent_merges(self, env):
        """Use the checkpoint's read budget to finish recent sends when their PIN is no longer selected."""
        limit = self.reader.limit
        spare = _sibling('cycle_pin_history').RESERVE
        self.reader.limit = max(self.reader.made, limit - spare)
        page = adapter.PAGE_SIZE
        try:
            state, body = adapter._get(self.reader, f'/repos/{REPOSITORY}/actions/workflows/cycle-schedule.yml/runs',
                                       {'branch': 'develop', 'event': 'schedule', 'page': 1, 'per_page': page})
            rows = body.get('workflow_runs') if state == 'OK' else None
            if not isinstance(rows, list) or len(rows) > page:
                raise _schedule_hold('PIN_MERGE_HISTORY_UNKNOWN', 'the recent cron page could not be read')
            runs = [adapter._run_facts(row, REPOSITORY)[0] for row in rows]
            if any(not run or (run['path'], run['event'], run['head_branch']) != (SCHEDULE_PATH, 'schedule', 'develop') for run in runs):
                raise _schedule_hold('PIN_MERGE_HISTORY_UNKNOWN', 'a recent cron differs from the protected origin')
            for run in sorted(runs, key=lambda item: item['id'], reverse=True):
                if run['id'] >= self.run:
                    continue
                if (run['run_attempt'], run['status'], run['conclusion']) == (1, 'completed', 'startup_failure'):
                    continue
                steps = self.merge_steps(run['id'], run['head_sha'])
                sent = [step['name'].removeprefix(PIN_MERGE_POST_STEP) for step in steps
                        if isinstance(step.get('name'), str) and step['name'].startswith(PIN_MERGE_POST_STEP)
                        and step.get('conclusion') != 'skipped']
                if not sent:
                    continue
                if len(sent) != 1 or not _full(adapter.SHA256, sent[0]):
                    raise _schedule_hold('PIN_MERGE_PRIOR_INTENT_UNKNOWN', 'a recent sender did not name one operation')
                operation = sent[0]
                artifacts = self.pages(f"runs/{run['id']}/artifacts", {}, 'artifacts')
                intents = [item for item in artifacts if item.get('name') == PIN_MERGE_INTENT + operation]
                if len(intents) != 1 or adapter._object(intents[0].get('workflow_run')).get('id') != run['id']:
                    raise _schedule_hold('PIN_MERGE_PRIOR_INTENT_UNKNOWN', 'the recent sender lacks its unique nominal intent')
                document, step = self.merge_archive(intents[0], operation, steps=steps)
                subject = document['subject']
                try:
                    self.observed_merge_inputs(document, artifacts)
                    self.observed_merge_open(subject)
                    receipt = self.merge_child(subject, run['head_sha'], step, self.merge_candidates(subject), ())
                    result = self.merge_read_back(subject, receipt)
                except Hold as error:
                    result = {'result': 'HOLD', 'code': error.code, **(error.evidence or {})}
                self.merge_report(env, subject, dict(result, operation=operation))
                # The destination guard permits only one in-flight merge. Inspect the newest
                # sender even if several subsequent crons had no PIN.
                break
        except (Hold, self.schedule.BudgetExceeded) as error:
            code = error.code if isinstance(error, Hold) else 'PIN_MERGE_HISTORY_UNKNOWN'
            line = f'Mechanical merge observation HOLD {code}'
            print('::warning::' + line, flush=True)
            if env.get('GITHUB_STEP_SUMMARY'):
                with open(env['GITHUB_STEP_SUMMARY'], 'a', encoding='utf-8') as summary:
                    summary.write(line + '\n')
        finally:
            self.reader.limit = limit

    def merge_report(self, env, subject, report):
        record = dict(report, key=subject['key'], pr=subject['pr'], head_sha=subject['head_sha'], base_sha=subject['base_sha'])
        line = 'Mechanical merge ' + json.dumps(record, sort_keys=True, separators=(',', ':'))
        print('::notice::' + line, flush=True)
        if env.get('GITHUB_STEP_SUMMARY'):
            with open(env['GITHUB_STEP_SUMMARY'], 'a', encoding='utf-8') as summary:
                summary.write(line + '\n')

    def merge_pin(self, env):
        chosen = self.selected or {}
        if env.get('MECHANICAL_UPDATE_ENABLED') != 'true' or chosen.get('action') != 'PIN_UPDATE_REQUEST':
            return None
        if self.snapshot['gates']['active_runs']['state'] != 'OK':
            raise _schedule_hold('PIN_MERGE_DESTINATION_NOT_FREE', 'the decision did not prove an available DEV slot')
        return next((pin for pin in self.pins if pin['key'] == chosen['key']), None)

    def prepare_merge(self, args, env, reports):
        pin = self.merge_pin(env)
        opened = reports[pin['key']] if pin else {}
        if opened.get('result') not in ('OPENED', 'EXISTING'):
            return
        if opened['child_attempt'] != 1:
            raise _schedule_hold('PIN_MERGE_OPEN_UNPROVEN', 'the open was not read from its first attempt')
        subject = self.merge_subject(pin, opened)
        try:
            decision = self.merge_progress(subject)
        except Hold as error:
            self.merge_report(env, subject, {'result': 'HOLD', 'code': error.code, **(error.evidence or {})})
            return
        self.merge_report(env, subject, decision)
        if decision['result'] == 'MERGE_READY':
            operation = decision['operation']
            intent = self.merge_intent(subject, decision['previous'], operation)
            _handoff_file(args.prepare_merge, intent)
            _outputs(env, merge_operation=operation, merge_reads=intent['reads'])

    def merge_open(self, doc, pin):
        recorded = adapter._object(doc.get('subject'))
        open_id = recorded.get('child_run')
        if not _whole(open_id) or recorded.get('child_attempt') != 1:
            raise _schedule_hold('PIN_MERGE_OPEN_UNPROVEN', 'the intent does not name a first open attempt')
        child, _ = adapter._run_facts(self.merge_get(f'actions/runs/{open_id}/attempts/1'), REPOSITORY)
        title = f"mechanical update open {pin['unit']} {pin['key']}"
        if not child or (child['id'], child['run_attempt'], child['path'], child['event'], child['head_branch'], child['display_title']) != (
                open_id, 1, '.github/workflows/' + PIN_WORKFLOW, 'workflow_dispatch', 'develop', title):
            raise _schedule_hold('PIN_MERGE_OPEN_UNPROVEN', 'the open attempt is not bound to this PIN request')
        opened = self.child_result(child, pin, 'ALREADY_OBSERVED')
        if opened['result'] not in ('OPENED', 'EXISTING'):
            raise _schedule_hold('PIN_MERGE_OPEN_UNPROVEN', 'the open did not provide a PR')
        subject = self.merge_subject(pin, opened)
        if adapter.canonical(recorded) != adapter.canonical(subject):
            raise _schedule_hold('PIN_MERGE_OPEN_UNPROVEN', 'the prepared PR does not match the authenticated open')
        return subject

    def follow_merge(self, subject, child, sleep):
        for _ in range(SETTLE_POLLS - 1):
            if child['status'] not in adapter.ACTIVE_STATUSES:
                break
            sleep(SETTLE_SECONDS)
            run, _ = adapter._run_facts(self.merge_get(f"actions/runs/{child['id']}/attempts/1"), REPOSITORY)
            if not run or run['id'] != child['id']:
                raise _schedule_hold('PIN_MERGE_RECEIPT_UNKNOWN', 'the admitted merge run could not be reread')
            child = run
        return self.merge_read_back(subject, self.merge_receipt(child, subject, self.sha))

    def dispatch_merge(self, args, env, transport, sleep):
        self.authorize_cron(env)
        operation, digest = args.merge_operation, args.merge_intent_sha256
        if not _whole(args.merge_intent_id) or not all(_full(adapter.SHA256, value) for value in (operation, digest)) \
                or args.merge_reads < 1 or args.merge_reads >= self.reader.limit:
            raise _schedule_hold('PIN_MERGE_PRIOR_INTENT_UNKNOWN', 'the sender requires the prepared merge intent and its read debit')
        self.pin_inputs(args, env, [], used=args.merge_reads)
        pin = self.merge_pin(env)
        if pin is None:
            raise _schedule_hold('PIN_MERGE_NOT_AUTHORIZED', 'the authenticated decision and activation do not admit a merge')
        own = (args.merge_intent_id, digest, operation, args.merge_reads)
        doc = self.document(PIN_MERGE_INTENT + operation, 'merge-intent.json', own[0], digest)
        subject = self.merge_open(doc, pin)
        plan = self.merge_progress(subject, own)
        if plan['result'] != 'MERGE_READY':
            self.merge_report(env, subject, plan)
            return
        dispatch = self.merge_request(subject, self.sha)
        workflows = adapter.Workflows(Path(__file__).resolve().parents[2] / '.github/workflows')
        paths = set(workflows.sharing(OWN_GROUP)) | set(workflows.sharing(adapter.DESTINATION_GROUP.format(destination='DEV')))
        paths.update((dispatch['workflow_path'], '.github/workflows/' + PIN_WORKFLOW))
        busy = read_active_destination(self.reader, REPOSITORY, paths, clock=self.clock, before_reread=self.before_destination_reread,
                                       gap_waits=DESTINATION_GAP_WAITS, sleep=self.gap_sleep, before_wait=self.revalidate)
        if busy['state'] != 'FREE':
            raise Hold('PIN_MERGE_DESTINATION_NOT_FREE', 'the slot is no longer confirmed free', 'schedule',
                       evidence={key: busy[key] for key in ('state', 'reason', 'readings')})
        if self.reader.limit - self.reader.made < (SETTLE_POLLS * 4 + 6):
            raise _schedule_hold('PIN_MERGE_HISTORY_UNKNOWN', 'the read allowance cannot cover merge settlement')
        if self.schedule.Evaluation.ci(self)['state'] != 'OK' or adapter._ref_head(self.reader, REPOSITORY, 'develop') != self.sha:
            raise _schedule_hold('PIN_MERGE_BASE_CHANGED', 'the live base or its push CI no longer matches the decision')
        self.revalidate()
        folder = Path(env['RUNNER_TEMP']) / 'cycle-pin-merge'
        folder.mkdir(exist_ok=True)
        if not adapter.FileJournal(folder).begin(operation, dispatch['request']['body']):
            raise _schedule_hold('PIN_MERGE_PRIOR_INTENT_UNKNOWN', 'the runner already attempted this merge operation')
        began = int(self.clock())
        try:
            response = adapter._response(transport.dispatch(dispatch['request']), REPOSITORY)
        except (OSError, HTTPException, adapter.ClientError):
            response = adapter._response({}, REPOSITORY)
        attempt = {'known': plan['known'], 'not_before': began, 'not_after': int(self.clock()),
                   'actor': None if response['status'] == 200 and response['run_id'] else 'github-actions[bot]'}
        result, _, _, observed, _ = adapter._settle(dispatch, self.reader, attempt, response, SETTLE_POLLS,
                                                    lambda: sleep(SETTLE_SECONDS), created_since=subject['open_created_at'])
        if result not in ('DISPATCHED', 'RECONCILED_BY_LISTING') or not observed or observed['state'] not in ('IN_FLIGHT', 'COMPLETED'):
            raise _schedule_hold('PIN_MERGE_POST_UNCONFIRMED', 'the single POST has an uncertain result; recover by reading')
        self.merge_report(env, subject, {'result': result, 'operation': operation, 'merge_run': observed['run']['id'], 'merge_attempt': 1})
        try:
            outcome = self.follow_merge(subject, observed['run'], sleep)
        except Hold as error:
            self.merge_report(env, subject, {'result': 'HOLD', 'code': error.code, 'operation': operation, **(error.evidence or {})})
            raise
        self.merge_report(env, subject, dict(outcome, operation=operation))


def historical_schedule_intent(reader, fetcher, token, sha, units, child, attempt, *, conclusion=None):
    """Prove the original immutable decision at the time of its child and read both service-side artifacts."""
    service, key = ScheduledDispatch.from_token(token, sha, reader, fetcher, time.time)
    if attempt != 1 or len(units) != 1:
        raise Refused('invalid governed child attempt or units')
    expected = {'unit': units[0], 'key': key}
    observed = adapter.observe_run(reader, REPOSITORY, child, attempt, adapter._expect(service.request(expected)))
    if observed['state'] != 'COMPLETED' or (conclusion and observed['conclusion'] != conclusion):
        raise Refused('the historical governed child identity and terminal outcome were not read')
    when = adapter._epoch(observed['run']['created_at'])
    if when is None:
        raise Refused('the creation time of the governed child was not read')
    service.clock = lambda: when
    selected, _ = service.selection()
    if not selected or (selected['action'], selected['unit'], selected['key']) != ('CYCLE', units[0], key):
        raise Refused('the historical decision did not select that child')
    intent = service.intent(selected)
    if service.document(service.intent_name(key), 'intent.json') != intent \
            or service.document(service.receipt_name(key), 'dispatch-receipt.json') != service.receipt(selected, child):
        raise Refused('the parent did not confirm that intent and child')
    return service, intent


def confirm_late_schedule_receipt(reader, fetcher, *, token, sha, unit, child, attempt):
    """Read-only reconciliation for a terminal pre-effect refusal whose only missing evidence was the parent receipt."""
    try:
        historical_schedule_intent(reader, fetcher, token, sha, [unit], child, attempt, conclusion='failure')
        return True
    except (Hold, Refused, ValueError, OSError, HTTPException, KeyError, TypeError):
        return False


def governed_limits(limits, finops):
    return (limits.max_attempts <= retry.DEFAULT_LIMITS.max_attempts and
            limits.max_duration_seconds <= retry.DEFAULT_LIMITS.max_duration_seconds and
            (finops is None or (finops.on_threshold == 'report' and finops.alert_percents == (50, 75, 90))))


# ---- command line ------------------------------------------------------------------------------

def _mask(values):
    for value in values:
        print(f'::add-mask::{value}', flush=True)


def _hold_diagnostic(code, evidence):
    if code == 'SCHEDULE_DESTINATION_NOT_FREE' and evidence:
        return ' ' + json.dumps(evidence, separators=(',', ':'))
    return ''


def _summary(record, environ):
    path = environ.get('GITHUB_STEP_SUMMARY')
    if not path:
        return
    cycle = record['cycle']
    lines = [f"## Cycle {cycle['window']}: {record['outcome']}", '', f"units: {' '.join(cycle['units'])}", '']
    lines += [f"- {entry['stage']} ({' '.join(entry['units'])}): run {entry['run_id']} {entry['conclusion']}"
              for entry in record['stages']]
    if record['hold']:
        hold = record['hold']
        reason = f" ({hold['cause']})" if 'cause' in hold else ''
        lines += ['', f"HOLD at {hold['stage']}: {hold['code']}{reason}" + _hold_diagnostic(hold.get('cause'), hold.get('evidence'))]
    with open(path, 'a', encoding='utf-8') as stream:
        stream.write('\n'.join(lines) + '\n')


def main(argv=None, environ=None, *, reader=None, transport=None, fetcher=None, ask=None, sleep=time.sleep,
         monotonic=time.monotonic, clock=time.time):
    environ = os.environ if environ is None else environ
    parser = argparse.ArgumentParser(prog='cycle_runner.py', description=__doc__.split('\n')[0])
    commands = parser.add_subparsers(dest='command', required=True)
    run = commands.add_parser('run')
    run.add_argument('--sha', required=True)
    run.add_argument('--units', required=True)
    run.add_argument('--cli', required=True)
    run.add_argument('--workflows', required=True)
    run.add_argument('--out-dir', required=True)
    run.add_argument('--journal-dir', required=True)
    run.add_argument('--poll-seconds', type=int, default=POLL_SECONDS)
    run.add_argument('--deadline-minutes', type=int, default=DEADLINE_MINUTES)
    run.add_argument('--from-run', dest='resume_run', default=None, help='the cycle run to resume, <run id> or <run id>-a<attempt>')
    run.add_argument('--decision', default='', help='the originating schedule decision for this governed cycle')
    run.add_argument('--finops-params', default=None, help='JSON file with the FinOps parameters of #238 (budget check and '
                     'alert); without it the consumption of the cycle is measured and reported, nothing is checked')
    scheduled = commands.add_parser('dispatch-scheduled')
    pins = commands.add_parser('dispatch-pin-requests')
    merge = commands.add_parser('dispatch-pin-merge')
    checkpoint = commands.add_parser('checkpoint-pin-history')
    checkpoint.add_argument('--out', required=True)
    for command in (scheduled, pins, merge, checkpoint):
        for name in ('sha', 'decision-run', 'decision-attempt', 'artifact-id', 'artifact-sha256'):
            command.add_argument('--' + name, required=True)
    for command in (pins, merge):
        for name in ('request-artifact-id', 'request-artifact-sha256', 'history-artifact-id', 'history-artifact-sha256'):
            command.add_argument('--' + name, required=True)
    pins.add_argument('--prepare-merge')
    merge.add_argument('--merge-operation', required=True)
    merge.add_argument('--merge-intent-id', type=int, required=True)
    merge.add_argument('--merge-intent-sha256', required=True)
    merge.add_argument('--merge-reads', type=int, required=True)
    scheduled.add_argument('--prepare-intent')
    scheduled.add_argument('--intent-artifact-id', type=int)
    scheduled.add_argument('--intent-artifact-sha256')
    scheduled.add_argument('--receipt-out')
    arguments = parser.parse_args(argv)
    if arguments.command in ('dispatch-scheduled', 'dispatch-pin-requests', 'dispatch-pin-merge', 'checkpoint-pin-history'):
        try:
            service_type = ScheduledDispatch
            if arguments.command in ('dispatch-pin-merge', 'checkpoint-pin-history') or getattr(arguments, 'prepare_merge', None):
                service_type = ScheduledPinMerge
            elif arguments.command != 'dispatch-scheduled':
                service_type = ScheduledPins
            service = service_type(arguments.sha, arguments.decision_run, arguments.decision_attempt, arguments.artifact_id,
                                   arguments.artifact_sha256, reader or RateReader(), fetcher or HttpFetcher(), clock)
            if arguments.command == 'checkpoint-pin-history':
                service.checkpoint(arguments, environ)
            elif arguments.command == 'dispatch-pin-merge':
                service.dispatch_merge(arguments, environ, transport or adapter.HttpTransport(), sleep)
            else:
                service.handle(arguments, environ, transport or adapter.HttpTransport(), sleep)
        except (Hold, Refused, ValueError, OSError, KeyError) as error:
            code = error.code if isinstance(error, Hold) else 'SCHEDULE_INPUT_OR_EVIDENCE'
            diagnostic = _hold_diagnostic(code, error.evidence if isinstance(error, Hold) else None)
            print(f'::error::governed dispatch HOLD: {code}{diagnostic}', file=sys.stderr, flush=True)
            if environ.get('GITHUB_STEP_SUMMARY'):
                with open(environ['GITHUB_STEP_SUMMARY'], 'a', encoding='utf-8') as summary:
                    summary.write(f'Governed dispatch HOLD: {code}{diagnostic}\n')
            return 3
        return 0
    limits = finops_params = None
    governed_config_error = False
    try:
        if arguments.finops_params is not None:
            try:
                finops_params = cycle_finops.load_params(Path(arguments.finops_params).read_text(encoding='utf-8'))
                limits = retry.RetryLimits(max_attempts=finops_params.limits['max_attempts'],
                                           max_duration_seconds=finops_params.limits['max_duration_seconds'])
                if arguments.decision and not governed_limits(limits, finops_params):
                    governed_config_error = True
            except (OSError, UnicodeError, cycle_finops.ParamsError, ValueError) as error:
                if not arguments.decision:
                    raise Refused(f'the FinOps parameters are not usable: {error}') from error
                governed_config_error = True
        context = read_context(environ, arguments.sha)
        values, masked = read_variables(environ)
        _mask(masked)
        workflows = Path(arguments.workflows)
        promote = (workflows / PROMOTE)
        if promote.is_symlink() or not promote.is_file():
            raise Refused(f'{PROMOTE} is not a file of the checkout')
        promote_text = promote.read_text(encoding='utf-8')
        window = config = None  # a resume takes both from the record of the cycle it continues
        if arguments.resume_run is None:
            window = cycle_window(context['run_id'])
            config = config_sha256(promote_text, window, values)
        units = resolve_units(ask if ask is not None else catalog_unit.ask_cli(arguments.cli), arguments.units)
        out_dir, journal_dir = Path(arguments.out_dir), Path(arguments.journal_dir)
        for folder in (out_dir, journal_dir):
            folder.mkdir(parents=True, exist_ok=True)
    except Refused as error:
        print(f'::error::the cycle is refused: {error}', file=sys.stderr)
        if arguments.decision and environ.get('GITHUB_STEP_SUMMARY'):
            with open(environ['GITHUB_STEP_SUMMARY'], 'a', encoding='utf-8') as summary:
                summary.write('Governed cycle HOLD before the first effect: inputs or configuration refused.\n')
        return 2
    authorizer = make_authorizer(context, lambda: cycle.shas())
    cycle = Cycle(
        sha=arguments.sha, window=window, config=config, op_id=cycle_op_id(context['run_id'], context['attempt']),
        units=units, workflows=workflows, reader=reader if reader is not None else RateReader(),
        transport=transport if transport is not None else adapter.HttpTransport(),
        fetcher=fetcher if fetcher is not None else HttpFetcher(), journal=adapter.FileJournal(journal_dir),
        authorize=authorizer, run_id=context['run_id'], attempt=context['attempt'], clock=clock,
        sleep=sleep, monotonic=monotonic, poll_seconds=arguments.poll_seconds,
        deadline_minutes=arguments.deadline_minutes, out=out_dir, resume=arguments.resume_run,
        config_of=lambda cycle_window_: config_sha256(promote_text, cycle_window_, values),
        limits=limits, finops_params=finops_params)
    if arguments.decision:
        try:
            if arguments.resume_run:
                raise Hold('GOVERNED_RESUME_CONFLICT', 'a governed decision and a manual resume cannot be combined', 'resume')
            if governed_config_error:
                raise _schedule_hold('GOVERNED_FINOPS_PARAMS', 'the governed FinOps parameters did not pass validation')
            service, key = ScheduledDispatch.from_token(arguments.decision, arguments.sha, cycle.reader, cycle.fetcher, clock)
            if len(cycle.names) != 1:
                raise Refused('the governed cycle must select exactly one unit')
            def admission(wait=False):
                return service.consumer(key, cycle.names[0], context, wait, sleep)
            def authorize(dispatch):
                if dispatch.get('workflow') == adapter.BUILD_WORKFLOW:
                    admission()
                return authorizer(dispatch)
            cycle.authorize = authorize
            cycle.record['schedule_decision'] = admission(wait=True)
            cycle.schedule_origin = service
        except (Hold, Refused, OSError, ValueError, KeyError) as error:
            reason = error.code if isinstance(error, Hold) else 'SCHEDULE_CHILD_IDENTITY'
            stage, code = ('resume', reason) if reason == 'GOVERNED_RESUME_CONFLICT' else ('schedule', 'GOVERNED_ADMISSION_REFUSED')
            token = arguments.decision if _full(DECISION_TOKEN, arguments.decision) else None
            cycle.record.update(outcome='HOLD', hold={'stage': stage, 'code': code, 'cause': reason, 'decision': token,
                'dispatches': 0, 'detail': 'governed admission refused before the first effect'})
            if reason == 'SCHEDULE_DESTINATION_NOT_FREE' and error.evidence:
                cycle.record['hold']['evidence'] = error.evidence
            cycle.flush()
            _summary(cycle.record, environ)
            diagnostic = _hold_diagnostic(reason, cycle.record['hold'].get('evidence'))
            print(f'::error::cycle HOLD before the first effect: {code} ({reason}){diagnostic}', file=sys.stderr)
            return 3
    record = cycle.run()
    _summary(record, environ)
    if record['outcome'] == 'HOLD':
        hold = record['hold']
        cause = f" ({hold['cause']})" if 'cause' in hold else ''
        diagnostic = _hold_diagnostic(hold.get('cause'), hold.get('evidence'))
        print(f"::error::cycle HOLD at {hold['stage']}: {hold['code']}{cause}{diagnostic}", file=sys.stderr)
        return 3
    return 0


if __name__ == '__main__':
    sys.exit(main())
