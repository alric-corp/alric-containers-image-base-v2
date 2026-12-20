#!/usr/bin/env python3
"""Schedule evaluator of the DEV cycle (#179 cut 3c-1, #239): decides, for each unit, whether a cycle is needed. It dispatches nothing.

Usage (inside the run of ``.github/workflows/cycle-schedule.yml``; the files and the environment are the ones the
workflow gives it)::

    python pipeline/scripts/cycle_schedule.py evaluate --mode evaluate --sha <40 hex> [--units "<unit> ..."] \
        --cli <distroless-factory> --workflows .github/workflows --root CHECKOUT --out-dir DIR \
        [--expected-interval-minutes N] [--window-hours N] [--max-units N] [--max-cycle-runs-per-day N] \
        [--max-active-units N] [--max-requests N] [--deadline-seconds N] [--max-baseline-age-days N] [--max-in-flight-minutes N] [--origins FILE]

What it is. The trigger of a cycle is one authority and the cycle is another: ``cycle-dev.yml`` still owns the seven
stages. This evaluator is the part that decides whether a cycle is worth starting, before anything starts it. In
this cut it only decides: it reads (GET) and writes one record, ``cycle-schedule-decision.json``, as the artifact
of its own run. What it would start (``ELIGIBLE``) is written down and nothing more. There is no mutable mode:
``--mode`` has one value, ``evaluate``, and any other is refused. Its credential is the ``GITHUB_TOKEN`` of its run
with ``actions: read`` and ``contents: read``; no AWS, no OIDC token, no role. It never imports a transport that
writes: it uses the cycle runner's GET reader for the API and its GET-only fetcher for artifacts.

One decision per unit, four values (the verdict of the whole evaluation is one of five, below):

* ``NO_CHANGE``: the readable sources prove that nothing the unit is built from changed since its last COMPLETE
  cycle. No build, no promotion. What the record says it proves, and what it does not, is in the record itself.
* ``ELIGIBLE``: something changed, every preventive check passed. It carries the reason (which part of the basis
  changed) and the deduplication key ``unit + version + window``: the version is the hash of the basis of the unit
  at the head, the window is the slot of ``--window-hours`` hours (UTC) the evaluation falls in.
* ``DEFERRED`` (cut 3c-1c): a run is alive for the unit (``CYCLE_IN_FLIGHT``) or in the destination (``ACTIVE_RUN``). Nothing is
  decided for the unit and nothing can start for it (never ELIGIBLE); the next evaluation decides. With a clock this is the
  normal state, so it is a green run; the record names the run and its age. It is not a way to hide a failure: a run older
  than ``--max-in-flight-minutes`` (default 680, twice the 340-minute budget of the cycle) is a red HOLD, ``CYCLE_STUCK`` or
  ``ACTIVE_RUN_STUCK``.
* ``HOLD``: with a code and the data of the code. Anything not proven is a HOLD, never a presumed success.

The source of "a cycle is needed" (what was read, and why this one). The resolver of the plan
(``execution_plan.plan``) needs the facts ``release``, ``scan`` and ``block``, which only the observer reads, from S3
and ECR: without AWS it answers ``INSUFFICIENT_INFORMATION`` and cannot be the source here. What is readable without AWS,
and is already the definition of the basis of a unit in the plan: the material facts of the unit at a commit
(``cycle_facts.material_facts``: ``source``, ``components``, ``reevaluation``) and the promotion policy
(``policies/promotion/DEV.json``). The evaluator computes them at the head of ``develop`` (from the checkout) and at
the commit the last COMPLETE cycle of the unit built (``continuity.build_sha`` of its record, read from the artifact
``cycle-dev-record-*``, with the contents of that commit read by GET) and compares them. Equal: ``NO_CHANGE``.
Different: ``ELIGIBLE``, with the names that changed (``SOURCE_CHANGED``, ``COMPONENTS_CHANGED``,
``REEVALUATION_CHANGED``, ``POLICY_CHANGED``). No cycle in the records, or any value that cannot be read:
``HOLD``, never ``NO_CHANGE``.

The second source (cut 3c, #239, D59 section 7; ``cycle_necessity``). A basis that did not change says nothing of what the world
changed under the same commit, so a unit with a baseline and an unchanged basis is also compared with the officials (official
sources only, no third party): its Wolfi packages (the versions of the SPDX SBOMs of the baseline build, from the artifact
``sbom-and-build-inputs`` of that build run) against the signed ``APKINDEX`` of packages.wolfi.dev, and the Factory packages of a
route against the release data of their vendor (Node: signed ``SHASUMS256.txt``; .NET: two official channels that must agree). A
newer version is ``ELIGIBLE`` with the reason ``WOLFI_CHANGED`` or ``UPSTREAM_CHANGED`` and the evidence (every read with its
source, instant and SHA-256, in ``necessity``); an unreadable, unverified, ambiguous or disagreeing source is a HOLD of the
unit (``WOLFI_INDEX_NOT_READ``, ``WOLFI_SOURCE_AMBIGUOUS``, ``NECESSITY_BASELINE_NOT_READ``, ``UPSTREAM_NOT_READ``,
``UPSTREAM_SOURCES_DISAGREE``, ``UPSTREAM_UNSUPPORTED``, ``SECOND_SOURCE_NOT_CONFIGURED``), never ``NO_CHANGE`` and never
``ELIGIBLE``. Each read counts in the budget of requests and is bounded by the deadline. A unit whose basis changed is already
ELIGIBLE and does not read the officials. For a route, ``UPSTREAM_CHANGED`` says the pin of the recipe is behind the vendor: the
cycle builds the pin, so the pin moves first (the mechanical update), and the record says which version is pinned and which is available.

Per-unit checks, in this order, each with its own HOLD code: the unit is in the catalog and its name is well formed
(``UNIT_NOT_IN_CATALOG``, ``INPUT_INVALID``); it is eligible by the promotion policy (``POLICY_DISABLED``,
``UNIT_NOT_IN_POLICY``, ``POLICY_NOT_READ``); the route gate of #216 accepts it (``route_select.classify``, called
as it is: ``ROUTE_GATE_REFUSED``); no cycle of the unit is in flight (``CYCLE_IN_FLIGHT``, DEFERRED; ``CYCLE_STUCK`` when too old) or open in HOLD
(``UNIT_OPEN_HOLD``, which leaves RETRY, REMEDIATE and the resume to the cycle and to the policy of #243: the
evaluator never re-runs a stopped cycle); the records are readable (``CYCLE_HISTORY_NOT_READ``,
``CYCLE_HISTORY_AMBIGUOUS``, ``CYCLE_RECORD_NOT_READ``); the facts are readable (``FACTS_NOT_READ``) and there is
a baseline (``NO_BASELINE``, ``BASELINE_EXPIRED``); and, for an ELIGIBLE unit, no cycle of the same key was already started in the window
(``KEY_ALREADY_STARTED``).

Checks of the evaluation, which hold every ELIGIBLE unit (a NO_CHANGE stays NO_CHANGE: it needs no start):
the head of ``develop`` is the head the evaluation was dispatched at (``DEVELOP_MOVED``, ``DEVELOP_NOT_READ``;
these two stop the evaluation, every unit is HOLD); the push CI of that head is green (``DEVELOP_CI_ABSENT``,
``DEVELOP_CI_RUNNING``, ``DEVELOP_CI_NOT_GREEN``, ``DEVELOP_CI_NOT_READ``); no run is active in the workflows that
write the destination or in the cycle workflow, the same notion of destination as the runner and the adapter
(``ACTIVE_RUN``: the ELIGIBLE units are DEFERRED; ``ACTIVE_RUN_STUCK``, ``ACTIVE_RUNS_NOT_READ``, ``WORKFLOWS_NOT_READ``: HOLD); the budget: units per evaluation
(``BUDGET_UNITS``, stops the evaluation), cycle runs in the last 24 hours (``BUDGET_CYCLE_RUNS``), requests
(``BUDGET_REQUESTS``) and units a later start may process at once, ``max_active_units`` of #235
(``BUDGET_ACTIVE_UNITS``: the units beyond the slots are DEFERRED, green, the one that waited longest first); the history of the evaluations (``SCHEDULE_HISTORY_NOT_READ``).

Lateness. The record says when the last concluded evaluation ended and how late this one is against the expected
interval: ``since_last_seconds``, ``late_by_seconds``, ``late``. The search starts at ``history_since``. With no
earlier completed evaluation in that period, the result is ``NO_RECENT_EVALUATION``.

The trigger (3c-2). The evaluation runs as a manual dispatch or as the ``schedule`` event of twelve daily logical slots
(``SLOT_CRONS``, UTC), each with two opportunities (``SCHEDULE_CRONS``: the slot and, fifteen minutes later, the second one
of the Owner decision #179/7429412689). The record says which (``trigger``: event, cron, start, logical slot,
``start_delay_seconds`` from the slot, ``late_start``) and the schedule gate adds ``missed_slots`` (logical slots with no
concluded evaluation after them). A scheduled run takes no input and is refused outside the limits D58 authorizes; it is
evaluation only, as before. Before the catalog is read, a scheduled run is admitted to its slot (``Admission``, the step
``admit``): at most one evaluation per logical slot, the other opportunity of a consumed slot leaves only the receipt of the
duplicate, and an admission that is not proven is a HOLD (``admission`` in the record).

The approved origins (#239, D59 section 7). The route gate of #216 reads a declaration of the origin of the runtime of each
unit (``pipeline/route-origins.json``, the format of ``route_select``): without it a unit whose recipes use Factory packages
(a route) is refused as declared wolfi. The workflow passes it with ``--origins``, and a scheduled evaluation reads exactly that
file of its own commit (``scheduled_arguments``), never another. The declaration alone is not an approval: the file
``pipeline/route-origins-evidence.json`` (bound to it by its sha256) names, for each route unit, the decisions of the Owner that
approve the route, the integrated delivery and the real release the route built, or in words why there is none. A route unit
whose evidence is not readable is the red HOLD ``ROUTE_ORIGIN_NO_EVIDENCE`` (and the evaluation holds, ``ORIGINS_EVIDENCE_NOT_READ``);
the record carries the declaration, its hash and the evidence of each route (``origins``, ``route.evidence``). A unit that passes the
gate goes on to the checks below: with no cycle it is ``NO_BASELINE``, which is its next, real block.

What it does not cover, written in the record (``not_verified``): the upstream of Wolfi (a new package version
changes no file here: the facts say so themselves), the state of the destination and of ``stable`` (S3 and ECR are
read by the observer, never here), changes of the scripts, the CLI and the build workflow that no fact hashes,
the catalog at the baseline commit (the members of a unit are the unit and its ``-dev`` by construction, so the
catalog of the head is used), the support and lifecycle sources, and a push between the reads and the decision.

The verdict of the evaluation, in the record and in the exit of the process (#239 cut 3c-1b, 3c-1c). The outcomes are
kept apart, because a daily run that is red for a reason everybody knows hides the day something real happens. The
verdict has five values:

* ``ELIGIBLE``: at least one unit is ELIGIBLE and nothing is undetermined. The record lists the units that need a cycle
  (``eligible``) and the requests to move a pin (``pin_updates``, a unit whose row says ``PIN_UPDATE_REQUEST``: the vendor is
  ahead of the pin of its route; no cycle is needed for it and it takes no active-unit slot); the mutable path of 3c-3 will act
  on these two lists and on nothing else. With ``eligible`` empty the verdict is a pin request only: no cycle is needed. Exit 0.
* ``DEFERRED``: no unit is ELIGIBLE, nothing is undetermined and at least one unit waits for a run in flight
  (``deferred``). Exit 0, a green run. It is not ``NO_CHANGE`` and not ``ELIGIBLE``.
* ``STRUCTURAL_ONLY``: no unit is ELIGIBLE or deferred and every HOLD is a known structural block: a pair (unit, code) of the
  table ``pipeline/cycle-schedule-structural.json`` (closed, versioned, reviewed in a PR; its codes are of the closed list
  ``STRUCTURAL_CODES``: ``NO_BASELINE``, ``BASELINE_EXPIRED``, ``ROUTE_GATE_REFUSED``): the unit cannot be decided until
  a person acts. They are listed (``structural``) and have no effect. The table and its sha256 are in the record
  (``structural_table``). A structural code for a pair that is not in the table (a new unit in ``ROUTE_GATE_REFUSED``, a baseline
  that expired) is the red HOLD ``STRUCTURAL_PAIR_UNKNOWN`` with the pair; a table that is absent, unreadable or not the closed
  shape is the red HOLD ``STRUCTURAL_TABLE_NOT_READ`` and nothing is structural. A pair of the table whose unit went past the
  block, or is now in another structural block (``ROUTE_GATE_REFUSED`` that became ``NO_BASELINE`` once the origin was declared), is informed
  (``structural_cleared``, a ``::notice::``), never an error; the pairs of units this run did not evaluate
  are listed apart (``structural_not_evaluated``). Exit 0, a green run. It is not ``NO_CHANGE``: the
  units it lists were not decided at all.
* ``NO_CHANGE``: every unit of the scope was proved unchanged. Never presumed. Exit 0. The scope is the catalog less the units with a
  declared state out of scope (``DECLARED_STATES`` and ``OUT_OF_SCOPE_STATES``, F1 of #31): they are not rows and decide nothing, and the record lists
  every declared unit with its state and reason under ``scope`` (version ``SCOPE_VERSION``). A unit without a declared state keeps every rule above.
* ``HOLD``: anything undetermined (``indeterminate``): a read that is not proven, an ambiguous or truncated answer, the
  API down, an ambiguous history, a moved ``develop``, a CI that is not green, a budget that ran out, the clock deadline,
  an unexpected error, and every HOLD of a unit whose code is not in the closed list (a cycle open in HOLD or stuck in
  flight among them). It wins over every other outcome, an ELIGIBLE one included. Exit 3, a red run.

The baseline and its age (#239 cut 3c-1b, 3c-1c). The records of the cycles are kept 90 days (``RETENTION_DAYS``: GitHub's
documented default for artifacts, logs and runs; the real artifacts of this repository carry ``expires_at`` 90 days after
``created_at``). The documentation defines ``expired`` and ``expires_at`` only as schema fields and does not say whether an
expired artifact stays in the listing, and the real listing (206 artifacts, none expired) cannot tell; so the evaluator decides
from what the listings prove. A unit with no COMPLETE record it can read is ``NO_BASELINE``, unless the listing of
``cycle-dev.yml`` has a COMPLETE-candidate run of the unit (one that concluded ``success``) that lost its record: its artifact is
listed with ``expired`` exactly ``true``, or the run is as old as the retention (90 days) and its artifact is not listed.
Then it is ``BASELINE_EXPIRED``, with the age of that run (``baseline_age_days``) and the evidence
(``ARTIFACT_EXPIRED_FLAG`` or ``RUN_OLDER_THAN_RETENTION``). A run that is not listed any more (its own retention passed) is not
seen, and the unit is ``NO_BASELINE``; a young run whose artifact is missing is unexplained and stays ``CYCLE_RECORD_NOT_READ``
(red). Both stay a HOLD, structural and with no effect: they are never ELIGIBLE and never NO_CHANGE, and
whether a unit with no baseline may ever be made ELIGIBLE is a decision of the Owner, not of this script. A baseline that
can still be read and is older than ``--max-baseline-age-days`` (80, at most 89) is flagged (``baseline_aging``,
``baselines_aging`` of the verdict, a ``::warning::`` in the log) and decided as usual: the unit is about to lose it.

The clock deadline (#239 cut 3c-1b). The step of the workflow has a ``timeout-minutes`` and a step killed by it leaves no
record. The script has its own deadline (``--deadline-seconds``, default 600, at most 600; the step has 900 and the longest
read that can still be in flight is ``OVERSHOOT_SECONDS``): past it no read, download or CLI call is made, every one of
them fails at once, the evaluation finishes at once and the record is written with the HOLD ``EVALUATION_DEADLINE`` (the
units that were not decided are HOLD too) and exit 3. Each read has its own timeout already (``CLIENT_TIMEOUT`` for the
reader and the download, ``CLI_TIMEOUT`` for the catalog CLI). A last safety net at the top: an error that nothing else
caught is printed (not swallowed) and the record says ``UNEXPECTED_ERROR`` with the type of the error, exit 3.

Exit 0: the verdict is ELIGIBLE, DEFERRED, STRUCTURAL_ONLY or NO_CHANGE (the record is written). Exit 3: the verdict is HOLD. Exit
2: wrong usage, a mode that is not ``evaluate``, or a context that is not the manual dispatch of ``cycle-schedule.yml``
on ``develop``.
"""
import sys
sys.dont_write_bytecode = True

import argparse
import base64
import binascii
import hashlib
from http.client import HTTPException
from importlib import util
import json
import os
from pathlib import Path
import re
import threading
import time
import traceback
from types import SimpleNamespace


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


def _guarded(name):
    """A component that puts its own folders on ``sys.path`` to import others; the path is restored."""
    saved = list(sys.path)
    try:
        return _sibling(name)
    finally:
        sys.path[:] = saved


runner = _sibling('cycle_runner')
adapter = runner.adapter
catalog_unit = runner.catalog_unit
retry = runner.retry
facts = _sibling('cycle_facts')
route = _sibling('route_select')
necessity = _sibling('cycle_necessity')
links = _sibling('cycle_origin_links')
baseline_evidence = _sibling('cycle_baseline')
plan = _guarded('execution_plan')

SCHEMA = 1
RECORD = 'cycle-schedule-decision'
MODE = 'evaluate'
REPOSITORY = adapter.REPOSITORY
WORKFLOW_FILE = 'cycle-schedule.yml'
WORKFLOW_PATH = f'.github/workflows/{WORKFLOW_FILE}'
CI_PATH = '.github/workflows/ci.yml'
POLICY_PATH = 'policies/promotion/DEV.json'
# The known structural blocks, by pair (unit, code): a closed, versioned and reviewable table in the repository. It is not under
# ``policies/`` (a closed snapshot, see tests/contracts/test_policies_directory_closed.py).
STRUCTURAL_PATH = 'pipeline/cycle-schedule-structural.json'
STRUCTURAL_KIND = 'cycle-schedule-structural-pairs'
STRUCTURAL_LIMIT = 16384
# The approved origin of the runtime of each unit on a route (#216 declaration, D42), and the evidence that approves it (#239,
# D59 section 7). Both are files of the repository at the head, outside ``policies/`` (a closed snapshot). A scheduled evaluation
# reads exactly this declaration and no other (``scheduled_arguments``); a route without evidence is a red HOLD.
ORIGINS_PATH = 'pipeline/route-origins.json'
ORIGINS_EVIDENCE_PATH = 'pipeline/route-origins-evidence.json'
ORIGINS_EVIDENCE_KIND = 'route-origins-evidence'
ORIGINS_EVIDENCE_LIMIT = 32768
UNIT = re.compile(adapter.NAME)
SHA = re.compile(adapter.SHA)
DAY_SECONDS = 86400
# The parameters and their bounds (the Owner fixes the values; these are the declared defaults of this cut).
DEFAULT_INTERVAL_MINUTES = 120
DEFAULT_WINDOW_HOURS = 24
# D60 section 4 (the Owner approved the raise from 9 to 12 units per evaluation; the other limits stay as D58 fixed them).
DEFAULT_MAX_UNITS = 12
DEFAULT_MAX_CYCLE_RUNS = 12
DEFAULT_MAX_REQUESTS = 400
# A cycle in flight is a normal state once a clock starts cycles (#239 cut 3c-1c): the unit is DEFERRED (green), not a failure.
# It is a failure only when the cycle in flight is older than it can legitimately be. The cycle has its own time budget
# (``cycle_runner.DEADLINE_MINUTES``, 340) and its job is killed by GitHub at ``CYCLE_JOB_TIMEOUT_MINUTES`` (355, the
# ``timeout-minutes`` of ``cycle-dev.yml``, read by a test): a run older than that is not working. The declared default is
# twice the budget (680 minutes = 11 h 20): the room is for the time a run waits to start (queued, a busy runner pool), which
# counts from its creation. Evaluations every two hours can observe the same healthy cycle before this threshold.
# Below the job timeout a healthy cycle would be flagged: the bound refuses it.
CYCLE_JOB_TIMEOUT_MINUTES = 355
DEFAULT_MAX_IN_FLIGHT_MINUTES = 2 * runner.DEADLINE_MINUTES
ACTIVE_RUNS_READ_LIMIT = 20       # the active runs of the destination whose age is read; more is not a normal state
# The workflow declares the same expressions. Historical receipts retain their original UTC slots and interval.
# Owner decision #179/7429412689: twelve logical slots a day (``SLOT_CRONS``, minute 17 of the even UTC hours) and two
# opportunities of the GitHub ``schedule`` for each one: the slot itself and a second one fifteen minutes later
# (``SECOND_OPPORTUNITY``: cron -> its offset after the slot). A run of either answers the same logical slot, and at most one
# evaluation is admitted per slot (``Admission``). The second opportunity is not a retry: an admitted slot is consumed.
SCHEDULE_EVENT = 'schedule'
SLOT_CRONS = ('17 */2 * * *',)
SECOND_OPPORTUNITY = {'32 */2 * * *': 15 * 60}
SCHEDULE_CRONS = SLOT_CRONS + tuple(SECOND_OPPORTUNITY)
SCHEDULE_INTERVAL_MINUTES = DEFAULT_INTERVAL_MINUTES
# The profile of the decisions recorded with the one expression, before the second opportunity (#377 to #179/7429412689).
SINGLE_SCHEDULE_CRONS = ('17 */2 * * *',)
LEGACY_SCHEDULE_CRONS = ('17 11 * * *', '17 23 * * *')
LEGACY_SCHEDULE_INTERVAL_MINUTES = 720
# The admission of a slot (#179/7429412689). The artifact named by the slot is the key: listed by its exact name before the
# catalog is read; absent, the slot is free and this run uploads it before the evaluation; present, the slot is consumed and
# the run leaves only the receipt of the duplicate. The evaluation lists the name again and requires exactly its own artifact.
ADMISSION_PREFIX = 'cycle-schedule-admission-'
DUPLICATE_PREFIX = 'cycle-schedule-duplicate-'
ADMISSION_RECORD = 'cycle-schedule-admission'
DUPLICATE_RECORD = 'cycle-schedule-duplicate'
ADMISSION_DEADLINE_SECONDS = 120
ADMISSION_MAX_READS = 20
ADMISSION_DECISION_BYTES = 4_000_000   # a decision of a run of the slot read by the admission (7431504955, 7432045159)
# The job of cycle-schedule.yml whose run is the evaluation, and its steps in each version of the workflow: before the second
# opportunity (no admission) and with it (pinned by the contract of the workflow). The admission reads them to prove that a run
# of the slot stopped before its admission (#179/7432870979): the steps listed must be exactly those of one version.
EVALUATE_JOB, EVALUATE_STEP, ADMISSION_STEP = 'Evaluate the cycle schedule', 'Evaluate the schedule', 'Record the slot admission'
EVALUATION_STEPS_BEFORE = ('Check dispatch origin', 'Check out the requested commit', 'Confirm checked-out commit', 'Set up Python',
                           'Install the pinned core package', EVALUATE_STEP, 'Upload the decision record')
EVALUATION_STEPS = EVALUATION_STEPS_BEFORE[:5] + ('Admit the run to its slot', ADMISSION_STEP, 'Record the duplicate of the slot') \
    + EVALUATION_STEPS_BEFORE[5:]
# The version a run executed is the workflow at its own commit (#179/7432978303): with this step it is the version with the admission.
ADMISSION_MARKER = b'- name: Admit the run to its slot\n'
# Safety deadline for existing governed decisions, including each stage of an admitted cycle.
DECISION_MAX_AGE_MINUTES = 720
# Bound the diagnostic search below the GitHub cap of 1,000 filtered runs. At 12 slots a day, 30 days gives 360
# scheduled runs plus room for manual evaluations. This search does not establish absence of an intent or cycle.
SCHEDULE_HISTORY_DAYS = 30
# A start later than this after its slot is ``late_start``. GitHub says a scheduled run can be delayed under load; 30 minutes
# is the observation tolerance. It informs, it decides nothing.
LATE_START_SECONDS = 1800
# What a scheduled evaluation is authorized to do (D58): at most these, whatever the arguments say. They are the defaults.
SCHEDULE_AUTHORIZED = {'max_units': 12, 'max_cycle_runs_per_day': 12, 'max_requests': 400, 'window_hours': 24}
# The records of the cycles (``cycle-dev-record-*``) are kept 90 days, and the baseline of a unit is the record of its last
# COMPLETE cycle: a unit that does not change loses its baseline. A baseline older than ``max_baseline_age_days`` is flagged
# in the record while it can still be read (``baseline_age_days``, ``baseline_aging``); a COMPLETE-candidate run whose record
# is gone (artifact listed ``expired: true``, or run as old as the retention with no artifact listed) is ``BASELINE_EXPIRED``. The flag decides nothing: what a unit with no baseline may do is a decision of the Owner.
RETENTION_DAYS = 90
DEFAULT_MAX_BASELINE_AGE_DAYS = 80
# The clock deadline of the whole evaluation. The step of the workflow has its own ``timeout-minutes`` and the script must
# end first: after the deadline no new read is made, the record is written (HOLD ``EVALUATION_DEADLINE``) and the exit is 3.
# One read that was already in flight is not interrupted and can still finish: ``OVERSHOOT_SECONDS`` is the longest of
# them (the catalog CLI, or the two calls of an artifact download), and the deadline plus it stays inside the step.
DEFAULT_DEADLINE_SECONDS = 600
OVERSHOOT_SECONDS = max(catalog_unit.CLI_TIMEOUT, adapter.CLIENT_TIMEOUT * 2)
# The TOTAL time of one read (#239 cut 3c-1c). The timeout of the HTTP client (``CLIENT_TIMEOUT``) is per operation of the socket
# (connect, each receive), so a server that sends a byte now and then keeps one read alive for ever. One read of the service
# (a GET of the reader) is given ``READ_SECONDS`` in all, and one artifact download (two calls) ``DOWNLOAD_SECONDS``; neither
# is given more than what is left of the deadline of the evaluation, so no HTTP read outlives the deadline. The read that
# runs out of time is abandoned (its thread is a daemon and its late answer is dropped): it is an unread answer, which the
# layers above turn into a HOLD, and, when the deadline was what limited it, the record says ``EVALUATION_DEADLINE``.
READ_SECONDS = adapter.CLIENT_TIMEOUT
DOWNLOAD_SECONDS = adapter.CLIENT_TIMEOUT * 2
BOUNDS = {'expected_interval_minutes': (5, 10080), 'window_hours': (1, 168), 'max_units': (1, 16),
          'max_cycle_runs_per_day': (1, 48), 'max_requests': (20, 1000), 'deadline_seconds': (60, 600),
          'max_baseline_age_days': (1, RETENTION_DAYS - 1),
          'max_in_flight_minutes': (CYCLE_JOB_TIMEOUT_MINUTES + 5, 1380)}
BASIS = ('source', 'components', 'reevaluation', 'policy')
# What a baseline commit older than ``pipeline/reevaluation.json`` says of the requests of a new assessment: none. The builds of the chain of 11/11
# predate the file (introduced with no request, by the commit below), and without this their basis could not be computed (FACTS_NOT_READ,
# POLICY_ABSENT) and the unit would be a red HOLD for want of a file that did not exist. Only a 404 at a commit **proven to be an ancestor** of
# the commit that introduced the file is read so: the file of the head, an absence at any other commit and any other answer stay strict.
REEVALUATION_INTRODUCED = 'bdf6b18008b333ce30216579f1f6953e3458b08c'
NO_REEVALUATION_YET = json.dumps({'policy': 'reevaluation', 'schema_version': 1, 'entries': []}).encode('utf-8')
EVIDENCE_WARNING_DAYS = 10     # an entry of the baseline evidence is flagged (green) this many days before it expires
POLICY_GLOBAL_FIELDS = ('policy', 'schema_version', 'environment', 'enabled', 'soak_hours')
DECISIONS = ('NO_CHANGE', 'ELIGIBLE', 'DEFERRED', 'HOLD')
# What a stage entry says when the dispatch was refused before it was sent: no request reached the service (#179, 06/12).
NO_EFFECT_OUTCOMES = ('NOT_AUTHORIZED', 'REFUSED', 'DESTINATION_BUSY', 'DESTINATION_UNKNOWN')
REFUSED_BEFORE_DISPATCH = 'NOT_AUTHORIZED'
RECEIPT_PROVEN_REFUSALS = ('SCHEDULE_DISPATCH_RECEIPT_PENDING', 'SCHEDULE_DESTINATION_NOT_FREE')
# The verdict of the whole evaluation (what the run says; the decision of a unit is one of ``DECISIONS``):
# ELIGIBLE (a cycle is needed for the units in ``eligible``, a pin is to be moved for the units in ``pin_updates``), NO_CHANGE (every unit proved unchanged), DEFERRED (nothing is
# ELIGIBLE and at least one unit waits for a run in flight: a green run that names them), STRUCTURAL_ONLY (no unit is ELIGIBLE
# or deferred and the only HOLDs are known structural blocks: a green run that names them) and HOLD (anything not proven:
# a red run).
VERDICTS = ('ELIGIBLE', 'NO_CHANGE', 'STRUCTURAL_ONLY', 'DEFERRED', 'HOLD')
# The closed list of the codes that CAN be a known structural block, not an undetermined failure: the unit cannot be decided
# until a person acts (a first cycle, an origin declaration). They inform and have no effect: no run is red because of them
# and none of them becomes ELIGIBLE. Since cut 3c-1c a code is structural only for the pairs (unit, code) of the table at
# ``STRUCTURAL_PATH``; a pair that is not in it is the red HOLD ``STRUCTURAL_PAIR_UNKNOWN``. Every other HOLD code, the codes of
# the checks of the evaluation included, is undetermined.
STRUCTURAL_CODES = ('NO_BASELINE', 'BASELINE_EXPIRED', 'ROUTE_GATE_REFUSED')
PROVES = ('the files of the build of the unit (recipes, included files, melange recipe, certificates, signing key, '
          'pinned build images) are the ones of its last COMPLETE cycle',
          'the declared components of its members are the same', 'no new request of reassessment was recorded',
          'the promotion policy is the same')
VERDICT_DOES_NOT_PROVE = (
    'STRUCTURAL_ONLY is not NO_CHANGE: a unit listed as structural has no decision, and a green run does not say it is unchanged',
    'a green run is not "nothing to do": only ELIGIBLE says that a cycle is needed (the units in eligible) or that a pin is to be moved '
    '(the units in pin_updates); with eligible empty the verdict is a pin request only and no cycle is needed',
    'a unit listed in eligible under a HOLD verdict is information, not an order: the mutable path of 3c-3 acts only on a verdict '
    'whose decision is ELIGIBLE (eligible_not_actionable lists the units that were ELIGIBLE and are not actionable)',
    'a unit whose row says action PIN_UPDATE_REQUEST (the vendor is ahead of the pin of its route) is not in eligible and needs no cycle: it '
    'is listed in pin_updates with a key that has no window, and the request to move the pin is not an authorization to move it (the '
    'mechanical update and its gates decide); a unit that needs a cycle and also a pin update is in both lists',
    'DEFERRED is not NO_CHANGE and not ELIGIBLE: a deferred unit was not decided and nothing was started for it; the next '
    'evaluation decides it, and a run in flight older than the declared limit is a red HOLD (CYCLE_STUCK, ACTIVE_RUN_STUCK)',
    'that the table of structural pairs is complete for the future: a pair (unit, code) that is not in it is the red HOLD '
    'STRUCTURAL_PAIR_UNKNOWN, and a code outside the closed list is an undetermined HOLD')
INDEX_WINDOW_DAYS = necessity.INDEX_MAX_AGE_DAYS
# What the second source (``cycle_necessity``) adds to a NO_CHANGE: the official sources were read and say nothing is newer.
PROVES_SECOND_SOURCE = (
    'every Wolfi package of the SBOMs of the last COMPLETE build has no newer version in the signed index of packages.wolfi.dev '
    '(x86_64 and aarch64), read now, from an index whose newest package is at most ' + str(INDEX_WINDOW_DAYS) + ' days old (the index '
    'may be that old: a package Wolfi published after it was last built is not seen)',
    'the Factory packages of a route have no newer version of their pinned line in the official release data of their vendor, read now')
DOES_NOT_PROVE = (
    'a Wolfi package that is not in the SBOMs of the last COMPLETE build (a new dependency of a package) and an upstream line other than '
    'the pinned one: only what the baseline resolved is compared with the officials',
    'the state of stable and of the destination: S3 and ECR are read by the observer, never by this evaluator',
    'that the scripts, the CLI or the build workflow did not change: no fact hashes them',
    'the support and lifecycle sources',
    'the requests of a new assessment at a baseline commit older than pipeline/reevaluation.json: the absent file counts as no request when the '
    'commit is proven to be an ancestor of the one that introduced it (the file of the head is read strictly)',
    'what a step of a recipe does beyond its fetches: a runs: step that downloads something is not seen, only the fetches with a hash are '
    'compared with the pins',
    'the signature of the .NET release data: the .p7s of Microsoft is verifiable (CMS, DigiCert root) and is not verified here; the two '
    'official channels agree on the version, not on signed bytes. Requirement before the mechanical update (#218) acts on .NET')
NOT_VERIFIED = DOES_NOT_PROVE + (
    'that the evidence of a route origin is true: the evaluator checks its form, its binding to the unit, the sha256 of the trust anchors '
    'and the consistency of what the checkout pins for the route (state FORM_AND_LOCAL_LINKS), not the signature of the vendor manifest, '
    'the vendor live, the text of the decisions at their comments or the release in the destination',
    'that the baseline evidence of a unit (the file of the baselines) is true of the destination, the release record or the SBOM now: '
    'the evaluator reads the entry from the checkout, checks its form and consistency and has no AWS; a readable cycle record wins',
    'that a route is free of regression against the Wolfi package it replaces (D46): the approval of the origin does not prove it, a '
    'declared origin is not an authorization to produce, and the gates of the build, the approval and the promotion (D41, D46) decide',
    'the catalog at the baseline commit: the members of a unit are the unit and its -dev by construction, so the '
    'catalog of the head is used',
    'a push between the reads and the decision: the cycle workflow refuses a sha that is not the head',
    'that the real reader and the artifact download work against the real service beyond what the real runs read')


class Refused(Exception):
    """The evaluation is refused (usage, mode, context): exit 2, no record."""


class Stop(Exception):
    """A check ends the decision of one unit or of the whole evaluation as a HOLD."""

    def __init__(self, code, **data):
        super().__init__(code)
        self.code, self.data = code, data


class BudgetExceeded(Exception):
    """The requests of the evaluation reached the declared limit."""


class DeadlineExceeded(Exception):
    """The clock deadline of the evaluation was reached: no read is made past it."""


class ReadTimeout(TimeoutError):
    """One read took longer, in all, than the time it was given (the client's own timeout is per socket operation)."""


# ---- the clock deadline ----------------------------------------------------------------------------

class Deadline:
    """The end of the evaluation by the clock (``clock`` is the one the evaluation is dated by, so a test moves it).

    ``reached()`` is asked before every read of the service, every download and every call of the catalog CLI. The first
    time it answers yes it remembers it (``hit``): the many layers that turn a refused read into a HOLD of one unit cannot
    hide it, because the evaluation looks at ``hit`` at the end and the record says ``EVALUATION_DEADLINE``. A read that was
    already in flight is not interrupted; each has its own timeout (``OVERSHOOT_SECONDS``).
    """

    def __init__(self, clock, seconds):
        self._clock, self.seconds = clock, seconds
        self.started = clock()
        self.end = self.started + seconds
        self.hit = False

    def reached(self):
        if self._clock() >= self.end:
            self.hit = True
        return self.hit

    def elapsed(self):
        return max(0, int(self._clock() - self.started))

    def allowance(self, cap):
        """The seconds a read may take: ``cap``, or what is left of the deadline when that is less. Past the deadline: refused."""
        left = self.end - self._clock()
        if left <= 0:
            self.hit = True
            raise DeadlineExceeded('the clock deadline of the evaluation was reached')
        return min(cap, left)

    def left(self):
        """The seconds that remain until the deadline (negative once it passed)."""
        return self.end - self._clock()


def bounded(call, seconds):
    """``call()`` with a TOTAL time limit: its result or its own exception, or ``ReadTimeout`` when it is still running after
    ``seconds``. The call runs in a daemon thread that is abandoned on a timeout (a GET has no side effect here)."""
    outcome = {}

    def work():
        try:
            outcome['value'] = call()
        except BaseException as error:  # handed to the caller, never lost
            outcome['error'] = error
    thread = threading.Thread(target=work, daemon=True)
    thread.start()
    thread.join(seconds)
    if thread.is_alive():
        raise ReadTimeout(f'the read took longer than {seconds:g} s in all')
    if 'error' in outcome:
        raise outcome['error']
    return outcome['value']


def bounded_by(deadline, cap, call):
    """``call()`` for at most ``cap`` seconds in all and never past the deadline (``None``: no deadline). When the deadline is
    what ran out, the deadline is marked ``hit`` and ``DeadlineExceeded`` is raised, so the record says it."""
    seconds = cap if deadline is None else deadline.allowance(cap)
    try:
        return bounded(call, seconds)
    except ReadTimeout:
        if deadline is not None and seconds < cap:
            deadline.hit = True
            raise DeadlineExceeded('the clock deadline of the evaluation was reached while a read was in flight') from None
        raise


# ---- the table of the known structural pairs ----------------------------------------------------------

def load_structural(read):
    """The table of the known structural pairs at the head: (the record of it, the set of (unit, code)); Stop when it is not
    readable or not exactly the closed shape. Read from the checkout of the head, never from a source that is not reviewed."""
    def unread(reason):
        return Stop('STRUCTURAL_TABLE_NOT_READ', path=STRUCTURAL_PATH, reason=reason)
    data = read(STRUCTURAL_PATH)
    if data is None:
        raise unread('the table is absent')
    if len(data) > STRUCTURAL_LIMIT:
        raise unread('the table is larger than the evaluator reads')
    try:
        document = route.strict_json(data)
    except route.Refused as refusal:
        raise unread(str(refusal)[:120]) from refusal
    if not isinstance(document, dict) or set(document) != {'schema_version', 'kind', 'pairs'} \
            or document['schema_version'] != SCHEMA or isinstance(document['schema_version'], bool) \
            or document['kind'] != STRUCTURAL_KIND or not isinstance(document['pairs'], list):
        raise unread('the table is not of the declared shape')
    found = []
    for entry in document['pairs']:
        if not isinstance(entry, dict) or set(entry) != {'unit', 'code', 'reason'} \
                or not all(isinstance(entry[name], str) for name in entry) \
                or UNIT.fullmatch(entry['unit']) is None or entry['code'] not in STRUCTURAL_CODES \
                or not 1 <= len(entry['reason']) <= 300:
            raise unread('a pair is not a unit, a structural code and a reason')
        found.append(entry)
    keys = [(entry['unit'], entry['code']) for entry in found]
    if keys != sorted(set(keys)):
        raise unread('the pairs are not unique and in order')
    record = {'state': 'OK', 'path': STRUCTURAL_PATH, 'sha256': hashlib.sha256(data).hexdigest(),
              'schema_version': SCHEMA, 'pairs': [dict(entry) for entry in found]}
    return record, frozenset(keys)


# ---- the evidence of the approved origins ------------------------------------------------------------

COMMENT_REF = re.compile(r'#[1-9][0-9]{0,8}/[1-9][0-9]{0,15}')
ITEM_REF = re.compile(r'#[1-9][0-9]{0,8}')
DECISION_ID = re.compile(r'D[0-9]{1,3}(?:-[a-z0-9]{1,24})*')
RELEASE_ID = re.compile(r'r[1-9][0-9]{0,15}-a[1-9][0-9]{0,3}')
DIGEST = re.compile(r'sha256:[0-9a-f]{64}')


ORIGINS_EVIDENCE_SCHEMA = 3
DELIVERY_KINDS = ('ROUTE_DELIVERY', 'GATE_DELIVERY')
ANCHOR_ROLES = ('keys', 'verifier')
ABSENT_RELEASE_CODES = ('NO_REAL_RELEASE',)
EVIDENCE_STATE = 'FORM_AND_LOCAL_LINKS'      # the state of a verified route unit: what the evaluator proved, and no more
PINNED_PATH = re.compile(r'pipeline/(?:[A-Za-z0-9][A-Za-z0-9._-]*/)+[A-Za-z0-9][A-Za-z0-9._-]*')
HOST = re.compile(r'[a-z0-9][a-z0-9.-]{0,60}')
# What the evaluator checks of the evidence of a route, and what it does not (told in the record and in the guide).
EVIDENCE_CHECKED = ('the closed shape of the evidence and its sha256 binding to the declaration',
                    'that each route unit has its own decisions (each names the unit, or is D42), deliveries, real release (its members are the '
                    'unit and its -dev, and the release is of its build run) or the closed code of its absence, and the identity of its origin',
                    'the sha256 of the trust anchors of the origin (the approved keys and the verifier scripts), which do not change with a version',
                    'the consistency, derived from the checkout with no literal hash, of what a version moves: the recipe, the vendor pins, the '
                    'signed manifest and its signature file (or upstream.json and the framework), with the approved signers and official hosts')
EVIDENCE_NOT_CHECKED = ('the OpenPGP signature of the vendor manifest', 'the vendor, live', 'the text of the decisions at their comments',
                        'that the release exists in the destination', 'the non-regression of the route against the package it replaces (D46)')


def _text(value, low, high):
    return isinstance(value, str) and low <= len(value) <= high


def _evidence_decision(entry):
    return isinstance(entry, dict) and set(entry) == {'id', 'ref', 'quote', 'text_sha256'} \
        and isinstance(entry['id'], str) and DECISION_ID.fullmatch(entry['id']) is not None \
        and isinstance(entry['ref'], str) and COMMENT_REF.fullmatch(entry['ref']) is not None \
        and _text(entry['quote'], 1, 300) \
        and (entry['text_sha256'] is None or (isinstance(entry['text_sha256'], str)
                                              and re.fullmatch(r'[0-9a-f]{64}', entry['text_sha256']) is not None))


def _evidence_delivery(entry):
    return isinstance(entry, dict) and set(entry) == {'kind', 'item', 'pr', 'integrated_sha', 'reviewed_object', 'review', 'acceptance'} \
        and entry['kind'] in DELIVERY_KINDS \
        and isinstance(entry['item'], str) and ITEM_REF.fullmatch(entry['item']) is not None \
        and (entry['pr'] is None or (isinstance(entry['pr'], str) and ITEM_REF.fullmatch(entry['pr']) is not None)) \
        and all(isinstance(entry[name], str) and SHA.fullmatch(entry[name]) for name in ('integrated_sha', 'reviewed_object')) \
        and isinstance(entry['review'], str) and COMMENT_REF.fullmatch(entry['review']) is not None \
        and (entry['acceptance'] is None or (isinstance(entry['acceptance'], str)
                                             and COMMENT_REF.fullmatch(entry['acceptance']) is not None))


def _evidence_release(entry, unit):
    """A real release of the unit: its members are exactly the unit and its -dev, each with a digest, and it is of its build run."""
    found = RELEASE_ID.fullmatch(entry['release']) if isinstance(entry, dict) and isinstance(entry.get('release'), str) else None
    return isinstance(entry, dict) and set(entry) == {'release', 'build_run', 'record', 'members'} and found is not None \
        and type(entry['build_run']) is int and 0 < entry['build_run'] < 10 ** 18 \
        and entry['release'].startswith(f"r{entry['build_run']}-a") \
        and isinstance(entry['record'], str) and COMMENT_REF.fullmatch(entry['record']) is not None \
        and isinstance(entry['members'], dict) and set(entry['members']) == {unit, unit + '-dev'} \
        and all(isinstance(value, str) and DIGEST.fullmatch(value) for value in entry['members'].values())


def _evidence_absent(entry):
    return isinstance(entry, dict) and set(entry) == {'code', 'reference', 'note'} and entry['code'] in ABSENT_RELEASE_CODES \
        and isinstance(entry['reference'], str) and COMMENT_REF.fullmatch(entry['reference']) is not None \
        and _text(entry['note'], 1, 300)


def _evidence_anchors(items):
    paths = [item.get('path') if isinstance(item, dict) else None for item in items] if isinstance(items, list) else []
    return bool(paths) and len(set(paths)) == len(paths) and all(
        isinstance(item, dict) and set(item) == {'path', 'role', 'sha256'} and isinstance(item['path'], str)
        and PINNED_PATH.fullmatch(item['path']) is not None and '..' not in item['path'] and item['role'] in ANCHOR_ROLES
        and isinstance(item['sha256'], str) and re.fullmatch(r'[0-9a-f]{64}', item['sha256']) is not None for item in items)


def _evidence_origin(origin, packages):
    """The identity of the origin, which a version does not move: its kind, the vendor, the official hosts, the approved signers,
    where its files are, and the trust anchors that never change with a version (they carry a hash)."""
    def path(value):
        return isinstance(value, str) and PINNED_PATH.fullmatch(value) is not None and '..' not in value
    if not isinstance(origin, dict) or origin.get('kind') not in links.KINDS or not _evidence_anchors(origin.get('anchors')):
        return False
    if origin['kind'] == 'node-signed-manifest':
        return set(origin) == {'kind', 'vendor', 'host', 'package', 'recipe', 'release_dir', 'keys_dir', 'signers', 'anchors'} \
            and _text(origin['vendor'], 1, 40) and isinstance(origin['host'], str) and HOST.fullmatch(origin['host']) is not None \
            and {origin['package']} == set(packages) and path(origin['recipe']) and path(origin['release_dir']) and path(origin['keys_dir']) \
            and isinstance(origin['signers'], list) and origin['signers'] and len(set(origin['signers'])) == len(origin['signers']) \
            and all(isinstance(item, str) and links.FINGERPRINT.fullmatch(item) for item in origin['signers']) \
            and {f"{origin['keys_dir']}/PINNED", *(f"{origin['keys_dir']}/{signer}.asc" for signer in origin['signers'])} \
            <= {item['path'] for item in origin['anchors']}
    return set(origin) == {'kind', 'vendor', 'hosts', 'upstream', 'recipes', 'frameworks', 'anchors'} \
        and _text(origin['vendor'], 1, 40) and isinstance(origin['hosts'], list) and origin['hosts'] \
        and all(isinstance(item, str) and HOST.fullmatch(item) for item in origin['hosts']) and path(origin['upstream']) \
        and isinstance(origin['recipes'], dict) and set(origin['recipes']) == set(packages) and all(path(v) for v in origin['recipes'].values()) \
        and isinstance(origin['frameworks'], dict) and set(origin['frameworks']) == set(packages) \
        and all(path(v) for v in origin['frameworks'].values())


def _verify_unit(unit, entry, packages, read):
    """One route unit of the evidence: its shape, its binding to the unit, the hash of its trust anchors and the consistency of its pins
    in the checkout. Returns what the checkout pins (``links.derive``); Stop otherwise."""
    def unread(reason):
        return Stop('ORIGINS_EVIDENCE_NOT_READ', path=ORIGINS_EVIDENCE_PATH, unit=unit, reason=reason)
    if not isinstance(entry, dict) or set(entry) != {'decisions', 'deliveries', 'origin', 'real_release', 'real_release_absent'} \
            or not isinstance(entry['decisions'], list) or not entry['decisions'] \
            or not all(_evidence_decision(item) for item in entry['decisions']) \
            or not isinstance(entry['deliveries'], list) or not entry['deliveries'] \
            or not all(_evidence_delivery(item) for item in entry['deliveries']):
        raise unread('decisions or deliveries are not of the declared shape')
    if not any(item['kind'] == 'ROUTE_DELIVERY' for item in entry['deliveries']):
        raise unread('no delivery of the route itself')
    if not all(item['id'] == 'D42' or unit in item['quote'] for item in entry['decisions']):
        raise unread('a decision that neither names the unit nor is D42')
    if (entry['real_release'] is None) == (entry['real_release_absent'] is None) \
            or (entry['real_release'] is not None and not _evidence_release(entry['real_release'], unit)) \
            or (entry['real_release_absent'] is not None and not _evidence_absent(entry['real_release_absent'])):
        raise unread('a real release of the unit (of its build run), or the closed code of its absence, one of the two')
    if not _evidence_origin(entry['origin'], packages):
        raise unread('the identity of the origin is not of the declared shape or of the packages of the unit')
    for item in entry['origin']['anchors']:
        found = read(item['path'])
        if found is None or hashlib.sha256(found).hexdigest() != item['sha256']:
            raise unread(f"the trust anchor {item['path']} is not the one the evidence approves")
    try:
        return links.derive(read, entry['origin'])
    except links.Unlinked as unlinked:
        raise unread(str(unlinked)[:240]) from unlinked


def load_origins_evidence(read, declaration_sha256, declared, packages=None):
    """The evidence that approves the routes of the declaration: ``(the record of it, {unit: entry})`` with the units that verified.

    A **file-level** problem (absent, too large, not JSON, not the closed shape, of another declaration, units that are not exactly the
    route units) is a Stop: no route is approved. A problem of **one unit** (its shape, its binding, an anchor that changed, pins that are
    not coherent) leaves that unit out of ``{unit: entry}`` and in the record with the reason, and the other units stay: one route does
    not recuse the other.

    The evidence holds only what a version does not move (decisions, deliveries, real release, the identity of the origin and the hash of
    its trust anchors), so its sha256 is pinned in a test. What a version moves is read from the checkout and checked for consistency
    (``cycle_origin_links``), so a coherent change of pin passes. State ``FORM_AND_LOCAL_LINKS`` (``EVIDENCE_CHECKED``,
    ``EVIDENCE_NOT_CHECKED``): not the vendor signature, the vendor live, the text of the decisions, nor the D46 non-regression; the
    approval of an origin is not an authorization to produce: the gates of the build, the approval and the promotion decide that.
    """
    def unread(reason):
        return Stop('ORIGINS_EVIDENCE_NOT_READ', path=ORIGINS_EVIDENCE_PATH, reason=reason)
    data = read(ORIGINS_EVIDENCE_PATH)
    if data is None:
        raise unread('the evidence is absent')
    if len(data) > ORIGINS_EVIDENCE_LIMIT:
        raise unread('the evidence is larger than the evaluator reads')
    try:
        document = route.strict_json(data)
    except (route.Refused, ValueError) as refusal:        # a number past the limit of the integers is a ValueError of the decoder
        raise unread(str(refusal)[:120]) from refusal
    if not isinstance(document, dict) or set(document) != {'schema_version', 'kind', 'declaration_sha256', 'units'} \
            or document['schema_version'] != ORIGINS_EVIDENCE_SCHEMA or isinstance(document['schema_version'], bool) \
            or document['kind'] != ORIGINS_EVIDENCE_KIND or not isinstance(document['units'], dict):
        raise unread('the evidence is not of the declared shape')
    if document['declaration_sha256'] != declaration_sha256:
        raise unread('the evidence is not of this declaration (sha256 differs)')
    if set(document['units']) != set(declared):
        raise unread('the evidence units are not exactly the route units of the declaration')
    packages = packages or {}
    entries, states = {}, {}
    for unit, entry in sorted(document['units'].items()):
        try:
            derived = _verify_unit(unit, entry, packages.get(unit, ()), read)
        except Exception as error:      # a Stop says why; a file the checkout cannot read is told by its type, never decided on
            stop = error if isinstance(error, Stop) else Stop('ORIGINS_EVIDENCE_NOT_READ', unit=unit, reason=type(error).__name__)
            states[unit] = {'state': 'HOLD', 'code': stop.code, 'reason': stop.data.get('reason')}
            continue
        entries[unit] = dict(entry, derived=derived)
        states[unit] = {'state': EVIDENCE_STATE, 'versions': derived['versions']}
    record = {'state': EVIDENCE_STATE if len(entries) == len(states) else 'PARTIAL', 'path': ORIGINS_EVIDENCE_PATH,
              'sha256': hashlib.sha256(data).hexdigest(), 'declaration_sha256': declaration_sha256, 'units': states,
              'proves': list(EVIDENCE_CHECKED), 'does_not_prove': list(EVIDENCE_NOT_CHECKED)}
    return record, entries


def evidence_summary(entry):
    """What the record says of the evidence of one route unit: the decisions, the deliveries, what the checkout pins and the release."""
    return {'decisions': [{'id': item['id'], 'ref': item['ref']} for item in entry['decisions']],
            'deliveries': [{'kind': item['kind'], 'item': item['item'], 'integrated_sha': item['integrated_sha'],
                            'acceptance': item['acceptance']} for item in entry['deliveries']],
            'pinned_versions': dict(entry['derived']['versions']), 'anchors': len(entry['origin']['anchors']),
            'real_release': None if entry['real_release'] is None else {
                'release': entry['real_release']['release'], 'record': entry['real_release']['record']},
            'real_release_absent': None if entry['real_release_absent'] is None else entry['real_release_absent']['code']}


# ---- the transports: GET only -------------------------------------------------------------------

class CountingReader:
    """The reader of the evaluation: one GET at a time, counted, refused past the limit and past the deadline. It has
    no other method."""

    def __init__(self, reader, limit, deadline=None, read_seconds=None):
        self._reader, self.limit, self.made, self.exceeded = reader, limit, 0, False
        self.deadline, self.read_seconds = deadline, read_seconds

    @property
    def last_rate(self):
        return getattr(self._reader, 'last_rate', None)

    def charge(self, count=1):
        """Count requests that are not ``get`` (the second source, an artifact download): refused past the limit and the deadline."""
        if self.deadline is not None and self.deadline.reached():
            raise DeadlineExceeded('the clock deadline of the evaluation was reached')
        if self.made + count > self.limit:
            self.exceeded = True
            raise BudgetExceeded('the requests of the evaluation reached the limit')
        self.made += count

    def get(self, path, query):
        if self.deadline is not None and self.deadline.reached():
            raise DeadlineExceeded('the clock deadline of the evaluation was reached')
        if self.made >= self.limit:
            self.exceeded = True
            raise BudgetExceeded('the requests of the evaluation reached the limit')
        self.made += 1
        return bounded_by(self.deadline, READ_SECONDS if self.read_seconds is None else self.read_seconds,
                          lambda: self._reader.get(path, query))


class DeadlineFetcher:
    """The artifact download of the runner (GET only), refused past the deadline."""

    def __init__(self, fetcher, deadline, download_seconds=None):
        self._fetcher, self._deadline, self._download_seconds = fetcher, deadline, download_seconds

    def artifact_zip(self, repository, artifact_id):
        if self._deadline.reached():
            raise DeadlineExceeded('the clock deadline of the evaluation was reached')
        return bounded_by(self._deadline, DOWNLOAD_SECONDS if self._download_seconds is None else self._download_seconds,
                          lambda: self._fetcher.artifact_zip(repository, artifact_id))


EXTERNAL_SECONDS = 120   # the total time of one read of an official source (the Wolfi index is 11 MB); never more than the deadline leaves


class ExternalReader:
    """The reads of the second source: ``get(url, limit)`` of an official site, each one counted in the same budget of requests
    as the reads of the service, bounded in time and never past the deadline. It has no other method."""

    def __init__(self, source, counting, deadline, seconds=None):
        self._source, self._counting, self._deadline = source, counting, deadline
        self._seconds = EXTERNAL_SECONDS if seconds is None else seconds

    def get(self, url, limit):
        self._counting.charge(1)
        return bounded_by(self._deadline, self._seconds, lambda: self._source.get(url, limit))


def deadline_ask(ask, deadline):
    """The catalog CLI, not called past the deadline (a refused call is what ``catalog_unit`` treats as an unread catalog)."""
    def asking(arguments):
        if deadline.reached():
            raise catalog_unit.Refused('the clock deadline of the evaluation was reached')
        return ask(arguments)
    return asking


def _read(reader, path, query=None):
    """('OK', body), ('NOT_FOUND', None) or ('UNREADABLE', reason): the adapter read, never a guess."""
    return adapter._get(reader, path, query)


def _stamp(epoch):
    return time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(epoch))


# ---- the parameters and the context ---------------------------------------------------------------

def _bounded(name, value):
    low, high = BOUNDS[name]
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise Refused(f'{name} must be an integer from {low} to {high}')
    return value


def parameters(arguments):
    """The declared parameters, each inside its bound; Refused otherwise."""
    if arguments.mode != MODE:
        raise Refused(f'the mode is {MODE}: the mutable path does not exist in this cut')
    if SHA.fullmatch(arguments.sha or '') is None:
        raise Refused('the sha is not a full commit SHA')
    try:
        limits = retry.RetryLimits(max_active_units=arguments.max_active_units)
    except ValueError as error:
        raise Refused(str(error)) from error
    interval = _bounded('expected_interval_minutes', arguments.expected_interval_minutes)
    window = _bounded('window_hours', arguments.window_hours)
    return {'expected_interval_seconds': interval * 60, 'window_seconds': window * 3600,
            'max_units': _bounded('max_units', arguments.max_units),
            'max_cycle_runs_per_day': _bounded('max_cycle_runs_per_day', arguments.max_cycle_runs_per_day),
            'max_requests': _bounded('max_requests', arguments.max_requests),
            'deadline_seconds': _bounded('deadline_seconds', arguments.deadline_seconds),
            'max_baseline_age_days': _bounded('max_baseline_age_days', arguments.max_baseline_age_days),
            'max_in_flight_minutes': _bounded('max_in_flight_minutes', arguments.max_in_flight_minutes),
            'max_active_units': limits.max_active_units}


def read_context(environ, sha):
    """The context of the run, refused unless it is the manual dispatch or the declared schedule of cycle-schedule.yml
    on develop of this repository, at ``sha``. Any other event is refused."""
    context = {'event': environ.get('GITHUB_EVENT_NAME'), 'repository': environ.get('GITHUB_REPOSITORY'),
               'ref': environ.get('GITHUB_REF'), 'workflow_ref': environ.get('GITHUB_WORKFLOW_REF'),
               'sha': environ.get('GITHUB_SHA'), 'run_id': environ.get('GITHUB_RUN_ID'),
               'attempt': environ.get('GITHUB_RUN_ATTEMPT'),
               'cron': environ.get('SCHEDULE_CRON') or None}
    if context['sha'] != sha:
        raise Refused('the sha of the evaluation is not the commit this run executes')
    if context['event'] not in ('workflow_dispatch', SCHEDULE_EVENT) or context['repository'] != REPOSITORY \
            or context['ref'] != 'refs/heads/develop' \
            or context['workflow_ref'] != f'{REPOSITORY}/.github/workflows/{WORKFLOW_FILE}@refs/heads/develop':
        raise Refused('the evaluation runs only as the manual dispatch or the schedule of cycle-schedule.yml on develop '
                      'of this repository')
    if context['event'] == SCHEDULE_EVENT and context['cron'] not in SCHEDULE_CRONS:
        raise Refused('the schedule that started this run is not one of the declared expressions')
    for name, value in (('run id', context['run_id']), ('run attempt', context['attempt'])):
        if not isinstance(value, str) or re.fullmatch(r'[1-9][0-9]{0,18}', value) is None:
            raise Refused(f'{name} is not a positive number')
    return context


def scheduled_arguments(context, arguments, params):
    """A scheduled evaluation takes no input: the whole catalog, the schedule interval and no more than what D58 authorizes.
    Refused otherwise (the workflow already gives exactly this; this is the second lock)."""
    if context['event'] != SCHEDULE_EVENT:
        return
    if arguments.units or params['expected_interval_seconds'] != SCHEDULE_INTERVAL_MINUTES * 60:
        raise Refused('a scheduled evaluation takes no units and the schedule interval')
    # The one origin declaration a scheduled evaluation reads is the file of the commit it runs, at its fixed path: another
    # file, another folder or a link is refused, and so is its absence (a scheduled run that read no declaration would see
    # every unit on a route as declared wolfi).
    declared = Path(arguments.root) / ORIGINS_PATH
    if arguments.origins is None or declared.is_symlink() or Path(arguments.origins).is_symlink() \
            or Path(arguments.origins).resolve() != declared.resolve():
        raise Refused(f'a scheduled evaluation reads the origin declaration {ORIGINS_PATH} of its own commit and no other')
    limits = {'max_units': params['max_units'], 'max_cycle_runs_per_day': params['max_cycle_runs_per_day'],
              'max_requests': params['max_requests'], 'window_hours': params['window_seconds'] // 3600}
    if limits != SCHEDULE_AUTHORIZED:
        raise Refused('a scheduled evaluation runs inside the limits D58 authorizes, no more and no less')
    # The other parameters (cut 3c-1c) keep their declared defaults, including the lifetime of a cycle in flight.
    defaults = {'max_baseline_age_days': DEFAULT_MAX_BASELINE_AGE_DAYS, 'max_in_flight_minutes': DEFAULT_MAX_IN_FLIGHT_MINUTES,
                'deadline_seconds': DEFAULT_DEADLINE_SECONDS, 'max_active_units': retry.DEFAULT_LIMITS.max_active_units}
    if {name: params[name] for name in defaults} != defaults:
        raise Refused('a scheduled evaluation takes the declared defaults of the deadline, the baseline age, the cycle in flight '
                      'and the active units')


def admission_arguments(context, arguments):
    """The admission a scheduled evaluation verifies before the catalog ({artifact_id, artifact_sha256, reads}), or None for
    a manual dispatch, which has no slot. A scheduled run without it, or a manual one with it, is refused."""
    given = (arguments.admission_artifact_id, arguments.admission_artifact_sha256, arguments.admission_reads)
    if context['event'] != SCHEDULE_EVENT:
        if given != (None, None, None):
            raise Refused('a manual evaluation has no slot and no admission')
        return None
    identifier, digest, reads = given
    if type(identifier) is not int or identifier < 1 or not isinstance(digest, str) \
            or re.fullmatch(r'[0-9a-f]{64}', digest) is None or type(reads) is not int or not 1 <= reads <= ADMISSION_MAX_READS:
        raise Refused('a scheduled evaluation verifies the admission of its slot: artifact id, sha256 and reads')
    return {'artifact_id': identifier, 'artifact_sha256': digest, 'reads': reads}


def _daily_slots(expression):
    """Seconds of the UTC day for a fixed hour or an every-other-hour step."""
    found = re.fullmatch(r'([0-5]?[0-9]) ([01]?[0-9]|2[0-3]|\*/2) \* \* \*', expression or '')
    if found is None:
        raise Refused('only a fixed hour or an every-other-hour cron is declared here')
    minute, hour = found.groups()
    hours = range(0, 24, 2) if hour == '*/2' else (int(hour),)
    return tuple(hour * 3600 + int(minute) * 60 for hour in hours)


def previous_slot(expression, at):
    """The latest instant (epoch) of ``expression`` at or before ``at``."""
    # The clock of a real run is a float (``time.time()``): the day is whole seconds by integer arithmetic, the comparison with
    # ``at`` stays exact, and the slot is always an int.
    midnight = int(at // DAY_SECONDS) * DAY_SECONDS
    offsets = _daily_slots(expression)
    return max((midnight + offset for offset in offsets if midnight + offset <= at),
               default=midnight - DAY_SECONDS + offsets[-1])


def slots_between(after, until, inclusive=False):
    """How many logical slots fall after ``after`` and before ``until`` (at ``until`` too if inclusive). The second
    opportunity of a slot is not another slot."""
    count = 0
    for expression in SLOT_CRONS:
        offsets = _daily_slots(expression)
        for day in range(int(after // DAY_SECONDS), int(until // DAY_SECONDS) + 1):   # ``range`` takes ints; a float clock is exact below
            for offset in offsets:
                slot = day * DAY_SECONDS + offset
                if after < slot and (slot < until or (inclusive and slot == until)):
                    count += 1
    return count


def logical_slot(expression, at):
    """The logical slot (epoch) of a run of ``expression`` seen at ``at``: the latest instant of that cron not after ``at``,
    less the offset of a second opportunity (``32 */2`` answers the ``HH:17`` slot of the same even hour)."""
    return previous_slot(expression, at) - SECOND_OPPORTUNITY.get(expression, 0)


def slot_of(context, now):
    """The logical slot (epoch) a scheduled run answers: the latest instant of the cron that fired it, not after ``now``,
    brought back to its slot when it is the second opportunity."""
    if context.get('event') != SCHEDULE_EVENT:
        return None
    return logical_slot(context['cron'], now)


def slot_key(slot):
    """The slot as it is written in the names of the admission and the duplicate: ``AAAAMMDDTHHMMZ``."""
    return time.strftime('%Y%m%dT%H%MZ', time.gmtime(slot))


def admission_name(slot):
    return ADMISSION_PREFIX + slot_key(slot)


def duplicate_name(slot, run, attempt):
    return f'{DUPLICATE_PREFIX}{slot_key(slot)}-r{run}-a{attempt}'


def trigger_of(context, now, *, crons=SCHEDULE_CRONS):
    """What started this evaluation. ``started_at`` is the clock of the evaluator (the GitHub context has no run start): a few
    minutes after the run was created, so ``start_delay_seconds`` can be a little over. GitHub supplies the expression
    and the run event, and the latest matching slot is inferred from the clock."""
    now = int(now)   # whole seconds: the delay is an int whatever the clock (a real clock is a float)
    slot = slot_of(context, now)
    delay = None if slot is None else now - slot
    return {'event': context.get('event'), 'cron': context.get('cron') if slot is not None else None,
            'started_at': _stamp(now), 'started_at_source': 'evaluator clock',
            'scheduled_slot': None if slot is None else _stamp(slot), 'start_delay_seconds': delay,
            'late_start': None if delay is None else delay > LATE_START_SECONDS, 'late_start_limit_seconds': LATE_START_SECONDS,
            'declared_crons': list(crons)}


def trigger_interval_minutes(trigger, at, *, event=None):
    """Verify a recorded trigger with the cadence that produced it."""
    if not isinstance(trigger, dict):
        raise ValueError('malformed decision trigger')
    profiles = ((SCHEDULE_CRONS, SCHEDULE_INTERVAL_MINUTES), (SINGLE_SCHEDULE_CRONS, SCHEDULE_INTERVAL_MINUTES),
                (LEGACY_SCHEDULE_CRONS, LEGACY_SCHEDULE_INTERVAL_MINUTES))
    for crons, minutes in profiles:
        if trigger.get('declared_crons') == list(crons):
            break
    else:
        raise ValueError('unknown decision cadence')
    observed_event, cron = trigger.get('event'), trigger.get('cron')
    if (event is not None and observed_event != event) or not (
            (observed_event == SCHEDULE_EVENT and cron in crons) or (observed_event == 'workflow_dispatch' and cron is None)):
        raise ValueError('unknown decision trigger')
    if trigger != trigger_of({'event': observed_event, 'cron': cron}, at, crons=crons):
        raise ValueError('decision trigger differs from its evaluation')
    return minutes


def window_of(now, seconds):
    """The slot (UTC, aligned to the epoch) the evaluation falls in: (id, start epoch)."""
    start = int(now // seconds) * seconds
    return _stamp(start), start


def pin_update_key(unit, pins):
    """The key of one request to move the pin of a route: the unit and what the vendor offers over each pin. No window: the same offer
    is the same request until the pin moves, however many evaluations see it."""
    return facts.fingerprint({'unit': unit, 'pin_update': sorted((item['package'], item['available']) for item in pins)})


def dedup_key(unit, basis, window):
    """The key of one cycle: one unit, one version (the hash of the basis it is built from) and one window."""
    return facts.fingerprint({'unit': unit, 'version': facts.fingerprint(basis), 'window': window})


def _second_source_basis(basis, second):
    return {**basis, 'second_source': facts.fingerprint({
        'wolfi': [(item['package'], item['arch'], item['available']) for item in second['wolfi']['changed']],
        'wolfi_count': second['wolfi']['changed_count'],
        'upstream': [(item['package'], item['available']) for item in second['upstream'] if item['newer']]})}


def _require_selection(condition, reason):
    if not condition:
        raise ValueError(reason)


# #217/7178322462 and #36/7280570290 record this unit as out of support pending the Owner's D32 decision.
SUPPORT_DEFERRED = {'go1-25': '#36/7280570290'}

# The scope of an evaluation (F1 of #31, admitted at #31/7683127876). ``DECLARED_STATES`` is the one table of the units with a declared state:
# unit, state, reason, reference. A unit whose state is in ``OUT_OF_SCOPE_STATES`` is out of the set the evaluation decides: it is not a row, it
# counts in no verdict, and its structural pair is not "not evaluated". The record still lists every declared unit, with its state, reason and
# reference, under ``scope``, so nothing leaves the trail. A unit with no declared state keeps every rule it has (HOLD, DEFERRED and STRUCTURAL_ONLY
# stop a global NO_CHANGE). A next declared state is one more row of the table, never a case in the rule.
# ``tools/cycle_classifier/classify.py`` carries the same version and the same table (unit, state, reference) and judges NO_CHANGE only against
# them: a record of another version, or of another table, is INCONCLUSIVE there, never NOTHING_TO_DO. Change the table or the rule, change the version.
# The owner ratified the withdrawal of go1-25 at #36/7594327722 (P2.1 of OD-R140); the plan is #31/7596051000.
SCOPE_VERSION = 1
OUT_OF_SCOPE_STATES = ('WITHDRAWN',)
DECLARED_STATES = {'go1-25': {'state': 'WITHDRAWN', 'reference': '#36/7594327722',
                              'reason': 'upstream support ended 2026-08-19 and the exit was ratified by the Owner (P2.1 of OD-R140)'}}


def _official_read(reading, url, limit, at, now):
    stamp = adapter._epoch(reading['read_at'])
    _require_selection(reading['source'] == url and stamp is not None and at <= stamp <= now
                       and type(reading['bytes']) is int and 0 < reading['bytes'] <= limit
                       and baseline_evidence.HEX64.fullmatch(reading['sha256']), 'incomplete official reading or wrong source')


def _vendor_evidence(item, approved, at, now):
    package = item['package']
    pin, available = necessity._stable(item['pinned']), necessity._stable(item['available'])
    _require_selection(pin is not None and available is not None and len(item['reads']) == 2, 'vendor versions or readings are missing')
    if package in necessity.DOTNET_PACKAGES:
        channel = f'{pin[0]}.{pin[1]}'
        sdk = necessity.DOTNET_PACKAGES[package] == 'sdk'
        line = channel + (f'.{pin[2] // 100}xx' if sdk else '')
        _require_selection(item['vendor'] == 'Microsoft' and item['line'] == line and pin[:2] == available[:2]
                           and (not sdk or pin[2] // 100 == available[2] // 100)
                           and item['verification'] == 'two official channels agree (Microsoft and dotnet/core)'
                           and item['signature_not_verified'] == 'the PKCS#7 signature named in the file of the Microsoft channel is not verified here',
                           'missing Microsoft channel agreement or wrong release line')
        sources = ((url.format(channel=channel), necessity.RELEASES_LIMIT) for url in (necessity.DOTNET_MICROSOFT, necessity.DOTNET_REPOSITORY))
    elif package in necessity.NODE_PACKAGES:
        major = necessity.NODE_PACKAGES[package][0]
        _require_selection(item['vendor'] == 'Node.js' and item['line'] == str(major) and pin[0] == available[0] == major
                           and item['verification'] == 'OpenPGP signature of SHASUMS256.txt against the pinned keys'
                           and item['verified_signer'] in approved['origin']['signers'], 'unapproved Node signer, verification or major')
        sources = ((necessity.NODE_MANIFEST.format(major=major), necessity.MANIFEST_LIMIT),
                   (necessity.NODE_SIGNATURE.format(major=major), necessity.SIGNATURE_LIMIT))
    else:
        raise ValueError('no official reader for the route package')
    for reading, (url, limit) in zip(item['reads'], sources):
        _official_read(reading, url, limit, at, now)


def _selection_origins(origins, read):
    raw = read(ORIGINS_PATH)
    declaration = route.parse_declaration(raw)
    digest = hashlib.sha256(raw).hexdigest()
    _require_selection(origins['declaration'] == {'path': ORIGINS_PATH, 'sha256': digest, 'units': {
        unit: {'origin': source, 'packages': sorted(pkgs)} for unit, (source, pkgs) in declaration.items()}},
        'route declaration differs from this checkout')
    routes = [unit for unit, (origin, _) in declaration.items() if origin == route.ROTA]
    evidence, approved = load_origins_evidence(read, digest, routes, {u: pkgs for u, (_, pkgs) in declaration.items()})
    _require_selection(evidence == origins['evidence'], 'route approval or pins differ from this checkout')
    return declaration, approved


def _bound_inventory(row, baselines, protected, now):
    baseline, unit = row['baseline'], row['unit']
    sbom = row['necessity'].get('baseline_sbom')
    if baseline.get('source') != 'EVIDENCE' and not baseline.get('sbom_evidence') and (sbom or {}).get('source') != 'EVIDENCE':
        return
    entry = protected['entries'][unit]
    limit = baselines['effective_max_age_days']
    _require_selection(type(limit) is int and 0 < limit <= min(protected['max_age_days'], DEFAULT_MAX_BASELINE_AGE_DAYS)
                       and baselines['state'] == 'OK' and baselines['units'][unit]['state'] == 'USED'
                       and baselines['units'][unit]['release'] == entry['release'] and 0 <= (now - entry['completed']) // DAY_SECONDS <= limit
                       and baseline['build_sha'] == entry['build_sha'], 'retained build SBOM has expired or differs from the protected release')
    _, expected = Evaluation.evidence_packages(entry)
    if baseline.get('source') == 'EVIDENCE':
        _require_selection((sbom == expected or sbom is None and row['necessity'].get('state') == 'NOT_CONSULTED')
                           and baseline['independent_read'] == entry['collector_run']
                           and baseline['release_record_sha256'] == entry['release_record']['object_sha256']
                           and baseline['build_run'] == entry['build_run'] and baseline['sbom_sha256'] == entry['sbom']['sha256']
                           and baseline['release'] == entry['release'] and row['waiting_since'] == entry['completed_at'],
                           'SBOM or independent read does not identify the protected baseline of this unit')
    else:
        attempt = baseline_evidence.RELEASE.fullmatch(entry['release'])[2]
        _require_selection(baseline['sbom_evidence'] == entry['release'] and sbom == {**expected, 'replaces': necessity.SBOM_ARTIFACT.format(attempt=attempt),
                                    'completed_at': entry['completed_at'], 'max_age_days': limit},
                           'SBOM does not identify the protected build of this COMPLETE')
    return entry


def _selected_row(row, window, baselines, at, now, declaration, approved, protected):
    """Reconstruct the eligible row's reasons, version, action and keys from its evidence."""
    unit, current, previous = row['unit'], row['basis'], row['baseline']['basis']
    _require_selection(unit not in SUPPORT_DEFERRED, 'an automatic action is deferred until the support decision')
    routed = route.classify([unit, unit + '-dev'], declaration)[0]
    expected = {k: routed[k] for k in ('origin', 'packages', 'gates')}
    if routed['origin'] == route.ROTA:
        expected['evidence'] = evidence_summary(approved[unit])
    _require_selection(row['route'] == expected, 'the row differs from the approved route of this unit')
    for basis in (current, previous):
        _require_selection(set(basis) == set(BASIS) and all(baseline_evidence.HEX64.fullmatch(v) for v in basis.values()),
                           'incomplete basis of an eligible unit')
    if row['baseline'].get('source') == 'EVIDENCE':
        entry = baselines['units'][unit]
        limit = baselines['effective_max_age_days']
        _require_selection(entry['state'] == 'USED' and row['baseline']['release'] == entry['release'] and baselines['state'] == 'OK'
                           and type(limit) is int and 0 < limit <= DEFAULT_MAX_BASELINE_AGE_DAYS
                           and 0 <= int((now - adapter._epoch(row['waiting_since'])) // DAY_SECONDS) <= limit,
                           'baseline evidence has expired or disagrees with the selected release')
    inventory = _bound_inventory(row, baselines, protected, now)
    reasons = [f'{name.upper()}_CHANGED' for name in BASIS if current[name] != previous[name]]
    key_basis, pins = current, []
    second = row['necessity']
    if reasons:
        _require_selection(second['state'] == 'NOT_CONSULTED', 'unexpected second source for a changed basis')
    else:
        wolfi, upstream = second['wolfi'], second['upstream']
        reads = wolfi['reads']
        _require_selection([r['arch'] for r in reads] == list(necessity.ARCHES), 'incomplete Wolfi source readings')
        for reading in reads:
            _official_read(reading, necessity.WOLFI_INDEX_URL.format(arch=reading['arch']), necessity.INDEX_LIMIT, at, now)
            read_at = adapter._epoch(reading['read_at'])
            newest = adapter._epoch(reading['newest_package_built_at'])
            _require_selection(reading['signature'] == 'VERIFIED' and reading['source'] == necessity.WOLFI_INDEX_URL.format(arch=reading['arch'])
                               and at <= read_at <= now and -DAY_SECONDS <= now - newest <= necessity.INDEX_MAX_AGE_DAYS * DAY_SECONDS,
                               'Wolfi reading is stale or unverified')
        count = wolfi['changed_count']
        _require_selection(wolfi['checked_packages'] == second['baseline_sbom']['packages'] and wolfi['changed_listed_up_to'] == necessity.CHANGES_LISTED
                           and type(count) is int and 0 <= count <= wolfi['checked_packages']
                           and len(wolfi['changed']) == min(count, necessity.CHANGES_LISTED), 'inconsistent Wolfi change count')
        for change in wolfi['changed']:
            _require_selection(change['arch'] in necessity.ARCHES
                               and (inventory is None or inventory['packages'].get((change['package'], change['arch'])) == change['baseline'])
                               and necessity.compare_versions(change['available'], change['baseline']) > 0,
                               'Wolfi change is not newer than the baseline')
        _require_selection(isinstance(upstream, list) and [i['package'] for i in upstream] == row['route']['packages'],
                           'upstream packages differ from the declared route')
        for item in upstream:
            _vendor_evidence(item, approved[unit], at, now)
            _require_selection(item['pinned'] == row['route']['evidence']['pinned_versions'][item['package']],
                               'upstream observation differs from the pinned route version')
            newer = necessity.compare_versions(item['available'], item['pinned']) > 0
            _require_selection(item['newer'] is newer, 'upstream versions disagree with their comparison')
            if newer:
                pins.append({field: item[field] for field in ('package', 'pinned', 'available')})
        reasons = (['WOLFI_CHANGED'] if count else []) + (['UPSTREAM_CHANGED'] if pins else [])
        _require_selection(second['reasons'] == reasons and wolfi['reasons'] == (['WOLFI_CHANGED'] if count else []),
                           'second source reasons disagree with the packages')
        key_basis = _second_source_basis(current, second)
    _require_selection(reasons and row['reasons'] == reasons and row['code'] == 'ELIGIBLE'
                       and row['version'] == facts.fingerprint(key_basis), 'eligible reasons or version disagree with the basis')
    pin = {'unit': unit, 'key': pin_update_key(unit, pins), 'pins': pins} if pins else None
    expected_pin = None if pin is None else {'dedup_key': pin['key'], 'packages': pins}
    _require_selection(row['pin_update'] == expected_pin, 'pin request disagrees with the vendor evidence')
    if reasons == ['UPSTREAM_CHANGED']:
        _require_selection(row['action'] == 'PIN_UPDATE_REQUEST' and row['dedup_key'] == pin['key'] and row['window'] is None,
                           'pin-only request has an inconsistent action or key')
        return None, pin
    key = dedup_key(unit, key_basis, window)
    _require_selection(row['action'] == 'CYCLE' and row['dedup_key'] == key and row['window'] == window,
                       'cycle action, key or window disagrees with the evidence')
    return {'action': 'CYCLE', 'unit': unit, 'key': key, 'window': window}, pin


def _scope_left_out(scope):
    """The units a recorded decision left out of its rows by a declared state out of scope; ValueError when its ``scope`` is not exactly the
    one of this code (the same ``SCOPE_VERSION`` and the same ``DECLARED_STATES``, with state, reference and reason). No ``scope`` is a decision
    of the whole catalog: nothing is left out. The scheduled selection, the pin requests and the HOM proof of a scheduled decision all read it here."""
    if scope is None:
        return frozenset()
    expected = [{'unit': unit, 'state': entry['state'], 'reference': entry['reference'], 'reason': entry['reason']}
                for unit, entry in sorted(DECLARED_STATES.items())]
    _require_selection(isinstance(scope, dict) and set(scope) == {'version', 'declared'} and type(scope['version']) is int
                       and scope['version'] == SCOPE_VERSION and scope['declared'] == expected, 'the scope of the decision is not the one of this evaluator')
    return frozenset(unit for unit, entry in DECLARED_STATES.items() if entry['state'] in OUT_OF_SCOPE_STATES)


def _selection_context(record, sha, run_id, attempt, now):
    from distroless_factory.catalog.units import canonical_units

    evaluation, params = record['evaluation'], record['parameters']
    _require_selection(record['record'] == RECORD and type(record['schema_version']) is int and record['schema_version'] == SCHEMA
                       and record['repository'] == REPOSITORY and record['mode'] == MODE, 'unexpected schedule decision')
    _require_selection(SHA.fullmatch(sha) and type(run_id) is int and run_id > 0 and type(attempt) is int and attempt > 0
                       and (evaluation['sha'], evaluation['run_id'], evaluation['attempt']) == (sha, str(run_id), str(attempt)),
                       'decision identity differs from the expected SHA, run or attempt')
    at = adapter._epoch(evaluation['evaluated_at'])
    _require_selection(at is not None and type(now) in (int, float), 'invalid evaluation time')
    trigger = record['trigger']
    interval = trigger_interval_minutes(trigger, at) * 60
    _require_selection(0 <= now - at < DECISION_MAX_AGE_MINUTES * 60,
                       'decision is stale or dated in the future')
    seconds = SCHEDULE_AUTHORIZED['window_hours'] * 3600
    window = window_of(at, seconds)[0]
    _require_selection(evaluation['window'] == {'id': window, 'seconds': seconds} and window_of(now, seconds)[0] == window
                       and params['window_seconds'] == seconds, 'evaluation is outside its declared window')
    event = trigger['event']
    admission = record.get('admission')
    if event == SCHEDULE_EVENT:
        _require_selection(params['expected_interval_seconds'] == record['schedule']['expected_interval_seconds'] == interval,
                           'decision interval differs from its declared cadence')
        if trigger['declared_crons'] == list(SCHEDULE_CRONS):
            # #179/7429412689: a scheduled decision of the two opportunities acts only as the one admitted evaluation of its slot.
            slot = adapter._epoch(trigger['scheduled_slot'])
            _require_selection(isinstance(admission, dict) and admission.get('state') == 'ADMITTED' and admission.get('code') is None
                               and slot is not None and admission.get('slot') == trigger['scheduled_slot']
                               and admission.get('name') == admission_name(slot) and admission.get('cron') == trigger['cron'],
                               'the scheduled decision is not the admitted evaluation of its slot')
        else:
            # A decision recorded before the second opportunity had no admission: it still proves what it selected then.
            _require_selection(admission is None, 'a decision of an earlier cadence carries an admission')
    else:
        _require_selection(admission is None, 'a manual decision has no admission')
    gates = record['gates']
    _require_selection(all(gates[g]['state'] == 'OK' and gates[g]['code'] is None for g in ('develop', 'ci')) and gates['develop']['head'] == sha
                       and type(gates['ci']['run']) is int and gates['ci']['run'] > 0 and record['schedule']['state'] == 'OK'
                       and set(gates) == {'develop', 'ci', 'active_runs'}, 'schedule gates did not pass')
    _require_selection(record['writes']['performed'] is False and type(record['writes']['dispatches']) is int
                       and record['writes']['dispatches'] == 0, 'evaluation declared writes')
    rows = record['units']
    names = [row['unit'] for row in rows]
    known = {unit.runtime for unit in canonical_units()}
    left_out = _scope_left_out(record.get('scope'))
    _require_selection(isinstance(rows, list) and names and len(set(names)) == len(names) and set(names) <= known and not set(names) & left_out and
                       (event != SCHEDULE_EVENT or set(names) | left_out == known), 'invalid catalog selection')
    return window, at


def _selection_budget(record):
    params = record['parameters']
    budget = record['budget']
    for section, field, param, limit in (
            ('units', 'requested', 'max_units', SCHEDULE_AUTHORIZED['max_units']),
            ('requests', 'made', 'max_requests', SCHEDULE_AUTHORIZED['max_requests']),
            ('cycle_runs_per_day', 'count', 'max_cycle_runs_per_day', SCHEDULE_AUTHORIZED['max_cycle_runs_per_day']),
            ('active_units', 'selected', 'max_active_units', retry.DEFAULT_LIMITS.max_active_units)):
        amount, bound = budget[section][field], budget[section]['limit']
        _require_selection(type(amount) is int and type(bound) is int and type(params[param]) is int
                           and 0 < bound == params[param] <= limit and 0 <= amount <= bound, 'decision exceeds its ' + section + ' budget')
    _require_selection(budget['units']['requested'] == len(record['units']) and budget['cycle_runs_per_day']['count'] < budget['cycle_runs_per_day']['limit'],
                       'unit count differs or daily cycle budget is exhausted')
    return budget['active_units']['selected']


def _scheduled_actions(record, sha, run_id, attempt, now):
    """Validate an exact-attempt decision. Its caller establishes workflow and artifact origin independently."""
    try:
        window, at = _selection_context(record, sha, run_id, attempt, now)
        selected = _selection_budget(record)
        rows, verdict = record['units'], record['verdict']
        _require_selection(record['structural_table']['state'] == 'OK' and all(row['decision'] in DECISIONS for row in rows),
                           'invalid structural table or decision row')
        pairs = {(item['unit'], item['code']) for item in record['structural_table']['pairs']}
        rebuilt = Evaluation._verdict(rows, [], pairs)
        fields = ('decision', 'counts', 'holds', 'structural', 'indeterminate', 'eligible', 'eligible_not_actionable',
                  'deferred', 'pin_updates', 'pin_updates_not_actionable')
        _require_selection(verdict['decision'] != 'HOLD' and all(verdict[k] == rebuilt[k] for k in fields),
                           'verdict is HOLD or differs from its unit decisions')
        read = facts._reader(Path(__file__).resolve().parents[2])
        declaration, approved = _selection_origins(record['origins'], read)
        protected = baseline_evidence.load(read(baseline_evidence.PATH), [row['unit'] for row in rows], route.factory_packages(), now)
        cycles, requests = [], []
        for row in rows:
            if row['decision'] == 'ELIGIBLE':
                cycle, pin = _selected_row(row, window, record['baselines'], at, now, declaration, approved, protected)
                if cycle is not None:
                    cycles.append(cycle)
                if pin is not None:
                    requests.append(pin)
        active = record['gates']['active_runs']
        _require_selection(len(cycles) == selected and
                           ((active['state'], active['code']) == ('OK', None) or (active['state'] == 'DEFERRED' and not cycles)), 'cycle selection disagrees with the destination or slot budget')
        return cycles, requests
    except (KeyError, TypeError, AttributeError, OverflowError, IndexError, OSError, Stop, route.Refused, baseline_evidence.Unread, necessity.Unread) as error:
        raise ValueError('malformed schedule decision') from error


def scheduled_selection(record, *, sha, run_id, attempt, now):
    """One cycle, else the first pin-only request, else None. All pin requests remain separately available."""
    cycles, pins = _scheduled_actions(record, sha, run_id, attempt, now)
    if cycles:
        return cycles[0]
    if pins:
        return {'action': 'PIN_UPDATE_REQUEST', **pins[0], 'window': None}
    return None


def scheduled_pin_requests(record, *, sha, run_id, attempt, now):
    """All vendor pin requests of the validated decision, including those accompanying a cycle."""
    return _scheduled_actions(record, sha, run_id, attempt, now)[1]


# ---- the contents of a commit, by GET -------------------------------------------------------------

class ContentsAt:
    """``read(path)`` and ``listing(folder)`` of one commit through the contents API (GET): what ``cycle_facts``
    takes. An absent file is ``None`` (a 404); any other answer that is not a whole file is NOT a read, and
    raises ``Stop`` (an unreadable file is never an absent one). The git blob hash of every file is checked."""

    def __init__(self, reader, repository, sha):
        self.reader, self.repository, self.sha = reader, repository, sha
        self._files, self._folders = {}, {}

    def _answer(self, path):
        try:
            status, body = self.reader.get(f'/repos/{self.repository}/contents/{path}', {'ref': self.sha})
        except Exception as error:  # a defect of the transport is an unread file
            raise Stop('FACTS_NOT_READ', commit=self.sha, path=path, reason=type(error).__name__) from error
        return status, body

    def read(self, path):
        if path not in self._files:
            status, body = self._answer(path)
            if status == 404:
                self._files[path] = None
            else:
                self._files[path] = self._file(path, status, body)
        return self._files[path]

    def _file(self, path, status, body):
        def unread(reason):
            raise Stop('FACTS_NOT_READ', commit=self.sha, path=path, reason=reason)
        if status != 200 or not isinstance(body, dict) or body.get('type') != 'file' or body.get('encoding') != 'base64' \
                or not isinstance(body.get('content'), str) or not isinstance(body.get('sha'), str) \
                or not isinstance(body.get('size'), int) or isinstance(body.get('size'), bool):
            unread(f'status {status}, not a whole file')
        try:
            data = base64.b64decode(body['content'], validate=False)
        except (binascii.Error, ValueError):
            unread('content is not base64')
        blob = hashlib.sha1(b'blob %d\0' % len(data) + data, usedforsecurity=False).hexdigest()  # git's own object id
        if len(data) != body['size'] or blob != body['sha']:
            unread('content does not match its size or blob id')
        return data

    def listing(self, folder):
        if folder not in self._folders:
            status, body = self._answer(folder)
            if status == 404:
                self._folders[folder] = None
            elif status != 200 or not isinstance(body, list) or not all(
                    isinstance(item, dict) and isinstance(item.get('name'), str) for item in body):
                raise Stop('FACTS_NOT_READ', commit=self.sha, path=folder, reason=f'status {status}, not a listing')
            else:
                self._folders[folder] = sorted(item['name'] for item in body)
        return self._folders[folder]


# ---- the admission of a slot (#179/7429412689) ---------------------------------------------------

class Admission:
    """The admission of one scheduled run to its logical slot, decided before anything of the catalog is read.

    It reads the run itself (its identity and ``created_at``), the artifacts of the repository with the exact name of the slot
    (``admission_name``) and the run that holds an admission found. The answer is one of three:

    * ``ADMITTED``: the slot has no admission. This run uploads it (the workflow, before the evaluation) and evaluates.
    * ``DUPLICATE``: the slot was admitted by another run, completed, or by an earlier attempt of this run. Only the receipt of
      the duplicate is written: no evaluation, no dispatch and no step of the self-healing chain.
    * ``HOLD``: ``SCHEDULE_ADMISSION_NOT_READ`` (a read that is not proven: a listing not read to its end, a run not read) or
      ``SCHEDULE_ADMISSION_AMBIGUOUS`` (more than one admission of the slot, an admission whose run is not a scheduled run of this
      workflow on develop or is still active, a run created in another slot than its clock says). Nothing of the slot is written,
      so the other opportunity of the same slot may still be admitted.

    The listing by name is not the only source (#179/7432045159): with no admission listed by name, every scheduled run created
    since the slot is read by its own artifacts (``_slot_history``). An admission of the slot listed by its run, or a decision of
    the cadence before the second opportunity (the transition, #179/7431504955), consumes the slot; a history that diverges, a run
    of the slot still active, or an evaluation whose decision is not listed is a HOLD.

    The limit (the proposal 7424022790): the creation of a run is the delivery of the event. A delivery more than two hours late
    reads as the next occurrence of the same expression: the slot it was for is lost and the next one still has one evaluation.
    """

    def __init__(self, context, sha, reader, now, fetcher=None):
        self.context, self.sha, self.reader, self.now, self.fetcher = context, sha, reader, int(now), fetcher
        self.run, self.attempt = int(context['run_id']), int(context['attempt'])
        self.slot = slot_of(context, self.now)
        self.name = admission_name(self.slot)

    def base(self):
        return {'slot': _stamp(self.slot), 'slot_key': slot_key(self.slot), 'cron': self.context['cron'],
                'opportunity': 2 if self.context['cron'] in SECOND_OPPORTUNITY else 1, 'name': self.name,
                'run_id': self.run, 'attempt': self.attempt, 'sha': self.sha, 'decided_at': _stamp(self.now)}

    def decide(self):
        try:
            return {**self.base(), **self._decide()}
        except Stop as stop:
            return {**self.base(), 'state': 'HOLD', 'code': stop.code, **stop.data}

    def _run(self, identifier):
        state, body = _read(self.reader, f'/repos/{REPOSITORY}/actions/runs/{identifier}')
        if state != 'OK':
            raise Stop('SCHEDULE_ADMISSION_NOT_READ', reason=f'the run {identifier} was not read: {body or state}')
        facts, reason = adapter._run_facts(body, REPOSITORY)
        if facts is None or facts['id'] != identifier:
            raise Stop('SCHEDULE_ADMISSION_NOT_READ', reason=f'the run {identifier} was not read: {reason or "another run answered"}')
        if facts['path'] != WORKFLOW_PATH or facts['event'] != SCHEDULE_EVENT or facts['head_branch'] != adapter.ADMITTED_REF:
            raise Stop('SCHEDULE_ADMISSION_AMBIGUOUS', reason=f'the run {identifier} is not a scheduled run of {WORKFLOW_FILE} on develop')
        return facts

    def _decide(self):
        own = self._run(self.run)
        created = adapter._epoch(own['created_at'])
        if own['head_sha'] != self.sha or own['run_attempt'] != self.attempt or created is None or created > self.now:
            raise Stop('SCHEDULE_ADMISSION_NOT_READ', reason='this run does not read as the attempt that executes')
        if logical_slot(self.context['cron'], created) != self.slot:
            raise Stop('SCHEDULE_ADMISSION_AMBIGUOUS', run_created_at=own['created_at'],
                       reason='the run was created in another slot than the one its clock answers')
        state, rows = adapter._listing(self.reader, f'/repos/{REPOSITORY}/actions/artifacts', {'name': self.name}, 'artifacts')
        if state != 'OK':
            raise Stop('SCHEDULE_ADMISSION_NOT_READ', reason=f'the admissions of the slot: {rows}')
        found = {'run_created_at': own['created_at']}
        if not rows:
            earlier = self._slot_history()
            if earlier is not None:
                return {'state': 'DUPLICATE', 'code': None, **found, 'admission': earlier}
            return {'state': 'ADMITTED', 'code': None, **found}
        if len(rows) > 1 or rows[0].get('name') != self.name:
            raise Stop('SCHEDULE_ADMISSION_AMBIGUOUS', admissions=[row['id'] for row in rows],
                       reason='the slot has more than one admission, or the listing answered another name')
        row = rows[0]
        origin = adapter._object(row.get('workflow_run'))
        holder = origin.get('id')
        if type(holder) is not int or holder <= 0 or origin.get('head_branch') != adapter.ADMITTED_REF \
                or not isinstance(row.get('digest'), str):
            raise Stop('SCHEDULE_ADMISSION_AMBIGUOUS', admissions=[row['id']], reason='the admission of the slot does not name its run')
        held = {'artifact_id': row['id'], 'artifact_digest': row['digest'], 'created_at': row.get('created_at'), 'run_id': holder}
        if holder == self.run:
            # Only the admission step of this run uploads this name, and this attempt has not: an earlier attempt admitted the slot.
            if origin.get('head_sha') != self.sha:
                raise Stop('SCHEDULE_ADMISSION_AMBIGUOUS', admissions=[row['id']], reason='the admission of this run names another commit')
            held['holder'] = 'an earlier attempt of this run'
        else:
            facts = self._run(holder)
            if facts['status'] != 'completed':
                raise Stop('SCHEDULE_ADMISSION_AMBIGUOUS', admissions=[row['id']],
                           reason=f'the run {holder} that holds the admission is still {facts["status"]}')
            held.update(holder='another run', conclusion=facts['conclusion'], run_created_at=facts['created_at'])
        return {'state': 'DUPLICATE', 'code': None, **found, 'admission': held}

    def _slot_history(self):
        """The reconciliation of the slot with the history of its runs, when the listing by name shows no admission (#179/7432045159:
        that listing can answer 0/0 while the run that holds the admission lists it). Every scheduled run created since the slot is
        read by its own artifacts, each one bound to its run:

        * the admission of this slot is listed by the run: the slot is consumed (``DUPLICATE``);
        * a decision of the cadence before the second opportunity names this slot (#179/7431504955): consumed;
        * a decision of the two opportunities names this slot: it frees the slot only as the HOLD of the step admit (no admitted
          artifact named), with jobs that confirm it; any other decision of the slot diverges (``SCHEDULE_ADMISSION_AMBIGUOUS``);
        * no decision and no admission: the run is free of the slot only when, in every attempt, the evaluation job is listed and
          neither its admission nor its evaluation step ran; anything else is a HOLD;
        * a duplicate of this slot with no admission read anywhere is a HOLD: the slot was consumed by a run that is not read.

        Returns the evidence of the consumption, or None when every run of the slot is proved not to have consumed it."""
        state, rows = adapter._listing(self.reader, f'/repos/{REPOSITORY}/actions/workflows/{WORKFLOW_FILE}/runs',
                                       {'branch': adapter.ADMITTED_REF, 'event': SCHEDULE_EVENT, 'created': '>=' + _stamp(self.slot)},
                                       'workflow_runs')
        if state != 'OK':
            raise Stop('SCHEDULE_ADMISSION_NOT_READ', reason=f'the scheduled runs of the slot: {rows}')
        duplicate = re.compile(rf'{re.escape(DUPLICATE_PREFIX)}{slot_key(self.slot)}-r[1-9][0-9]*-a[1-9][0-9]*')
        duplicates = []
        for row in rows:
            if row['id'] == self.run:
                continue
            if row.get('path') != WORKFLOW_PATH or row.get('event') != SCHEDULE_EVENT or row.get('head_branch') != adapter.ADMITTED_REF:
                raise Stop('SCHEDULE_ADMISSION_AMBIGUOUS', reason=f'the run {row["id"]} of the slot is not a scheduled run of {WORKFLOW_FILE} on develop')
            if row.get('status') != 'completed':
                raise Stop('SCHEDULE_ADMISSION_AMBIGUOUS', reason=f'the scheduled run {row["id"]} of the slot is still {row.get("status")}')
            state, artifacts = adapter._listing(self.reader, f'/repos/{REPOSITORY}/actions/runs/{row["id"]}/artifacts', {}, 'artifacts')
            if state != 'OK':
                raise Stop('SCHEDULE_ADMISSION_NOT_READ', reason=f'the artifacts of the run {row["id"]}: {artifacts}')
            if any(adapter._object(item.get('workflow_run')).get('id') != row['id'] for item in artifacts):
                raise Stop('SCHEDULE_ADMISSION_AMBIGUOUS', reason=f'an artifact listed by the run {row["id"]} names another run')
            held = [item for item in artifacts if item.get('name') == self.name]
            if held:
                item = held[0]
                if len(held) != 1 or item.get('expired') is not False or not isinstance(item.get('digest'), str):
                    raise Stop('SCHEDULE_ADMISSION_NOT_READ', reason=f'the admission listed by the run {row["id"]} is not readable')
                return {'artifact_id': item['id'], 'artifact_digest': item['digest'], 'created_at': item.get('created_at'),
                        'run_id': row['id'], 'holder': 'the admission of the slot, listed by its run', 'conclusion': row.get('conclusion')}
            names = [str(item.get('name')) for item in artifacts]
            if any(duplicate.fullmatch(name) for name in names):
                duplicates.append(row['id'])
                continue
            named = re.compile(rf'{re.escape(RECORD)}-r{row["id"]}-a[1-9][0-9]*')
            decisions = [item for item in artifacts if named.fullmatch(str(item.get('name')))]
            if not decisions:
                if not any(name.startswith(ADMISSION_PREFIX) for name in names):   # admitted to another slot: not of this one
                    self._stopped_before_evaluating(row)
                continue
            for item in decisions:
                if item.get('expired') is not False or not isinstance(item.get('digest'), str):
                    raise Stop('SCHEDULE_ADMISSION_NOT_READ', reason=f'the decision {item.get("name")} is not readable')
                record = self._decision(item)
                trigger, evaluation = record.get('trigger'), record.get('evaluation')
                if record.get('record') != RECORD or not isinstance(trigger, dict) or not isinstance(evaluation, dict) \
                        or evaluation.get('run_id') != str(row['id']):
                    raise Stop('SCHEDULE_ADMISSION_NOT_READ', reason=f'the decision {item["name"]} is not one of its run')
                if trigger.get('scheduled_slot') != _stamp(self.slot):
                    continue
                if trigger.get('declared_crons') == list(SINGLE_SCHEDULE_CRONS):
                    return {'artifact_id': item['id'], 'artifact_digest': item['digest'], 'created_at': item.get('created_at'),
                            'run_id': row['id'], 'holder': 'an evaluation of the cadence before the second opportunity',
                            'conclusion': row.get('conclusion')}
                admission = record.get('admission')
                if trigger.get('declared_crons') == list(SCHEDULE_CRONS) and isinstance(admission, dict) \
                        and admission.get('state') == 'HOLD' and admission.get('name') == self.name \
                        and admission.get('run_id') == row['id'] and 'artifact_id' not in admission:
                    # The HOLD of the step admit, before any admission (#179/7432045159, 7432593503): the record names no admitted
                    # artifact, and the jobs of every attempt confirm that neither the admission nor the evaluation ran.
                    self._stopped_before_evaluating(row)
                    continue
                # A decision of the slot that names an admitted artifact (the HOLD of the second read of the evaluation, an evaluation)
                # while its run lists no admission of the slot: the history diverges.
                raise Stop('SCHEDULE_ADMISSION_AMBIGUOUS', run=row['id'],
                           reason=f'the decision {item["name"]} names the slot and no admission of it is listed by its run')
        if duplicates:
            raise Stop('SCHEDULE_ADMISSION_AMBIGUOUS', runs=duplicates,
                       reason='a duplicate of the slot was recorded and no admission of it is read')
        return None

    def _stopped_before_evaluating(self, row):
        """A run of the slot frees it only with coherent evidence that it stopped before any admission (#179/7432593503,
        7432870979, 7432978303). The version of the workflow the run executed is the file at its own commit: with the admission
        step, the version with the admission; without it, the version before. In every attempt the evaluation job is listed once,
        completed, and its steps (without the runner's own) are exactly those of that version, in order and numbered from 2 with
        no gap; its evaluation step was skipped and, in the version with the admission, so was the step that records it. A job or a
        step that is not listed is never read as skipped."""
        attempts, head = row.get('run_attempt'), row.get('head_sha')
        if type(attempts) is not int or not 1 <= attempts <= 10 or not isinstance(head, str) or SHA.fullmatch(head) is None:
            raise Stop('SCHEDULE_ADMISSION_NOT_READ', reason=f'the attempts or the commit of the run {row["id"]} are not readable')
        try:
            workflow = ContentsAt(self.reader, REPOSITORY, head).read(WORKFLOW_PATH)
        except Stop as stop:
            raise Stop('SCHEDULE_ADMISSION_NOT_READ', run=row['id'],
                       reason=f'the workflow of the run at its commit was not read: {stop.data.get("reason")}') from stop
        if workflow is None:
            raise Stop('SCHEDULE_ADMISSION_NOT_READ', run=row['id'], reason='the workflow of the run is absent at its commit')
        expected = EVALUATION_STEPS if ADMISSION_MARKER in workflow else EVALUATION_STEPS_BEFORE
        known = set(EVALUATION_STEPS) | set(EVALUATION_STEPS_BEFORE)
        for attempt in range(1, attempts + 1):
            state, jobs = adapter._listing(self.reader, f'/repos/{REPOSITORY}/actions/runs/{row["id"]}/attempts/{attempt}/jobs', {},
                                           'jobs')
            if state != 'OK':
                raise Stop('SCHEDULE_ADMISSION_NOT_READ', reason=f'the jobs of the run {row["id"]} attempt {attempt}: {jobs}')
            evaluation = [job for job in jobs if job.get('name') == EVALUATE_JOB]
            if len(evaluation) != 1:
                raise Stop('SCHEDULE_ADMISSION_NOT_READ', run=row['id'],
                           reason=f'the evaluation job of the attempt {attempt} is not listed exactly once')
            job, = evaluation
            steps = job.get('steps')
            if job.get('status') != 'completed' or not isinstance(steps, list) or not all(isinstance(step, dict) for step in steps):
                raise Stop('SCHEDULE_ADMISSION_NOT_READ', reason=f'the evaluation job of the run {row["id"]} is not readable')
            own = [step for step in steps if step.get('name') in known]
            numbers = [step.get('number') for step in own]
            if tuple(step.get('name') for step in own) != expected or not all(type(number) is int for number in numbers) \
                    or numbers != list(range(2, 2 + len(expected))):
                raise Stop('SCHEDULE_ADMISSION_NOT_READ', run=row['id'],
                           reason=f'the steps of the evaluation job of the attempt {attempt} are not all those of the workflow of its commit')
            listed = {step['name']: step for step in own}
            if listed[EVALUATE_STEP].get('conclusion') != 'skipped' \
                    or (expected == EVALUATION_STEPS and listed[ADMISSION_STEP].get('conclusion') != 'skipped'):
                raise Stop('SCHEDULE_ADMISSION_NOT_READ', run=row['id'],
                           reason='a run of the slot may have recorded its admission or evaluated, and neither is listed')

    def _decision(self, item):
        try:
            self.reader.charge(2)       # the download is two calls (the address, then the storage)
            return runner._artifact_json(self.fetcher, item, 'cycle-schedule-decision.json', limit=ADMISSION_DECISION_BYTES)
        except Exception as error:
            raise Stop('SCHEDULE_ADMISSION_NOT_READ', reason=f'the decision {item["name"]} was not read: {type(error).__name__}') from error


def scheduled_parameters(sha):
    """The parameters of a scheduled evaluation: the declared defaults, through the same bounds."""
    return parameters(argparse.Namespace(
        mode=MODE, sha=sha, expected_interval_minutes=SCHEDULE_INTERVAL_MINUTES, window_hours=DEFAULT_WINDOW_HOURS,
        max_units=DEFAULT_MAX_UNITS, max_cycle_runs_per_day=DEFAULT_MAX_CYCLE_RUNS, max_requests=DEFAULT_MAX_REQUESTS,
        deadline_seconds=DEFAULT_DEADLINE_SECONDS, max_baseline_age_days=DEFAULT_MAX_BASELINE_AGE_DAYS,
        max_in_flight_minutes=DEFAULT_MAX_IN_FLIGHT_MINUTES, max_active_units=retry.DEFAULT_LIMITS.max_active_units))


def admission_hold_record(context, sha, now, params, decision, reads):
    """The decision record of a scheduled run whose admission is HOLD: no catalog was read, the run is red (exit 3), and the
    readers of the decisions (the daily summary) see an ordinary HOLD of the evaluation."""
    record = new_record(context, sha, now, params)
    record['admission'] = dict(decision)
    record['gates']['stop'] = {'state': 'HOLD', 'code': decision['code'], 'reason': decision.get('reason')}
    _hand_hold(record, params, decision['code'], reads)
    return record


def admit(arguments, environ, reader, clock, fetcher=None):
    """The step ``admit`` of a scheduled run: exit 0 for ADMITTED and DUPLICATE (the receipt is in ``--out-dir``), 3 for a
    HOLD (its decision record is in ``--record-dir``), 2 for a refused context."""
    try:
        context = read_context(environ, arguments.sha)
        if context['event'] != SCHEDULE_EVENT:
            raise Refused('only a scheduled run is admitted to a slot')
        out, records = Path(arguments.out_dir), Path(arguments.record_dir)
        out.mkdir(parents=True, exist_ok=True)
        records.mkdir(parents=True, exist_ok=True)
    except Refused as error:
        print(f'::error::the admission is refused: {error}', file=sys.stderr)
        return 2
    deadline = Deadline(clock, ADMISSION_DEADLINE_SECONDS)
    now = int(deadline.started)
    counted = CountingReader(reader if reader is not None else runner.RateReader(), ADMISSION_MAX_READS, deadline)
    admission = Admission(context, arguments.sha, counted, now,
                          DeadlineFetcher(fetcher if fetcher is not None else runner.HttpFetcher(), deadline))
    try:
        decision = admission.decide()
    except Exception as error:   # an unexpected error is a HOLD of the admission, never an admission
        traceback.print_exc()
        decision = {**admission.base(), 'state': 'HOLD', 'code': 'SCHEDULE_ADMISSION_NOT_READ',
                    'reason': f'unexpected error: {type(error).__name__}'}
    reads = counted.made
    state = decision['state']
    if state in ('ADMITTED', 'DUPLICATE'):
        document = {'record': ADMISSION_RECORD if state == 'ADMITTED' else DUPLICATE_RECORD, 'schema_version': SCHEMA,
                    'repository': REPOSITORY, **decision, 'reads': reads}
        path = out / ('admission.json' if state == 'ADMITTED' else 'duplicate.json')
        path.write_text(adapter.canonical(document) + '\n', encoding='utf-8')
    else:
        record = admission_hold_record(context, arguments.sha, now, scheduled_parameters(arguments.sha), decision, reads)
        write_record(record, records)
        _summary(record, environ)
    if environ.get('GITHUB_OUTPUT'):
        with open(environ['GITHUB_OUTPUT'], 'a', encoding='utf-8') as output:
            output.write(f"state={state}\nslot_key={decision['slot_key']}\nreads={reads}\n")
    detail = f"slot {decision['slot']} ({decision['cron']}), run r{decision['run_id']}-a{decision['attempt']}"
    if state == 'ADMITTED':
        print(f'cycle schedule admission: ADMITTED {detail}', flush=True)
        return 0
    if state == 'DUPLICATE':
        print(f"::notice::slot already admitted by run {decision['admission']['run_id']}: this run is a duplicate, "
              f'no evaluation ({detail})', flush=True)
        return 0
    print(f"::error::admission HOLD {decision['code']}: {decision.get('reason')} ({detail})", file=sys.stderr)
    return 3


# ---- the evaluation --------------------------------------------------------------------------------

def _hand_hold(record, params, code, made):
    """A HOLD of the whole evaluation, written by hand: nothing of an evaluation that did not run is used."""
    record['budget']['requests'] = {'made': made, 'limit': params['max_requests']}
    hold = {'unit': None, 'code': code}
    record['verdict'] = {'decision': 'HOLD', 'counts': {name: 0 for name in DECISIONS}, 'holds': [dict(hold)], 'eligible': [],
                         'eligible_not_actionable': [], 'pin_updates': [], 'pin_updates_not_actionable': [], 'baselines_expired': [], 'deferred': [], 'structural': [], 'indeterminate': [dict(hold)], 'structural_codes': list(STRUCTURAL_CODES),
                         'structural_cleared': [], 'structural_not_evaluated': [], 'baselines_aging': [],
                         'does_not_prove': list(VERDICT_DOES_NOT_PROVE)}


def new_record(context, sha, now, params):
    """The record of an evaluation before anything is decided: the same shape whatever happens to the evaluation."""
    window, _ = window_of(now, params['window_seconds'])
    return {
        'record': RECORD, 'schema_version': SCHEMA, 'repository': REPOSITORY, 'mode': MODE,
        'evaluation': {'run_id': context['run_id'], 'attempt': context['attempt'], 'sha': sha,
                       'evaluated_at': _stamp(now), 'window': {'id': window, 'seconds': params['window_seconds']}},
        'trigger': trigger_of(context, now), 'admission': None, 'parameters': dict(params), 'structural_table': None, 'origins': None, 'baselines': None, 'gates': {}, 'schedule': None, 'budget': {}, 'scope': None, 'units': [],
        'verdict': None, 'writes': {'performed': False, 'dispatches': 0}, 'not_verified': list(NOT_VERIFIED)}


def unexpected_record(context, sha, now, params, error, deadline=None):
    """The record of an evaluation that raised: HOLD ``UNEXPECTED_ERROR`` with the type of the error, exit 3."""
    record = new_record(context, sha, now, params)
    record['gates']['stop'] = {'state': 'HOLD', 'code': 'UNEXPECTED_ERROR', 'error': type(error).__name__}
    if deadline is not None and deadline.hit:
        record['gates']['deadline'] = {'state': 'HOLD', 'code': 'EVALUATION_DEADLINE', 'seconds': deadline.seconds,
                                       'elapsed_seconds': deadline.elapsed()}
    _hand_hold(record, params, 'UNEXPECTED_ERROR', None)
    return record


class _GapRereads:
    """The reader of the active listing for the waits of a count gap (#179), and the decision of each wait, taken when it comes.

    Before a wait the evaluation knows how long its scans took and how many requests they made, so it asks: do this wait AND the
    next complete scan fit in what is left of the clock deadline, and the scan in what is left of the request budget? If not, no wait
    is made and the next read is refused (``DeadlineExceeded`` or ``BudgetExceeded``, which the reader of the destination records
    as the page problem): the readings already made stay in the diagnostic, the gate is HOLD ``ACTIVE_RUNS_NOT_READ`` inside the
    deadline, and nothing partial frees the destination. Each request is timed by itself, and the cost kept is the slowest single
    request of any scan of the evaluation (never an average of a scan, never only the last scan). The scan after the wait is
    estimated as that cost times the requests of a complete scan: five (one page of each of the five statuses), or the most that
    any scan made when that is more. The wait starts only if ``wait + cost * requests`` fits in the time left.
    shortcut: the cost kept is the slowest request seen, taken as the cost of each one to come; a read slower than every one
    before it is still cut by the deadline of the read itself (``bounded_by``), never by this estimate."""

    SCAN_REQUESTS = len(adapter.ACTIVE_STATUSES)

    def __init__(self, reader, deadline, sleep, waits):
        self._reader, self._deadline, self._sleep, self._waits = reader, deadline, sleep, list(waits)
        self._made = self._reader.made
        self._seconds_per_request = 0.0   # the slowest single request seen, in seconds
        self._scan_requests = self.SCAN_REQUESTS
        self._refused = None     # the exception name of the refusal, once a wait did not fit

    @property
    def last_rate(self):
        return getattr(self._reader, 'last_rate', None)

    def get(self, path, query):
        if self._refused == 'DeadlineExceeded':
            raise DeadlineExceeded('the wait and the next reread do not fit in what is left of the deadline')
        if self._refused == 'BudgetExceeded':
            raise BudgetExceeded('the next reread does not fit in what is left of the requests')
        before = self._deadline.left() if self._deadline is not None else None
        try:
            return self._reader.get(path, query)
        finally:   # the time of this request alone, also when it failed: the slowest one of the evaluation is kept
            if before is not None:
                self._seconds_per_request = max(self._seconds_per_request, before - self._deadline.left())

    def scan_ended(self):
        """A complete scan ended: learn how many requests it made. It never refuses (the immediate reread is not a wait)."""
        made = self._reader.made
        if made > self._made:
            self._scan_requests = max(self._scan_requests, made - self._made)
        self._made = made

    def before_wait(self):
        self.scan_ended()
        wait = self._waits[0] if self._waits else 0   # the runner takes the waits in order
        if self._deadline is not None and self._deadline.left() < wait + self._seconds_per_request * self._scan_requests:
            self._refused = 'DeadlineExceeded'
        elif self._reader.made + self._scan_requests > self._reader.limit:
            self._refused = 'BudgetExceeded'

    def sleep(self, seconds):
        self._waits.pop(0)
        if self._refused is None:
            (time.sleep if self._sleep is None else self._sleep)(seconds)
        self._made = self._reader.made


class Evaluation:
    """One evaluation of the units at the head of develop. Every outside effect is an object given here."""

    def __init__(self, *, sha, context, params, units, reader, fetcher, ask, workflows, root, now, origins=None,
                 origins_sha256=None, input_error=None, local=None, deadline=None, external=None, clock=None, verifiers=None,
                 admission=None, sleep=None):
        self.sleep = sleep               # the wait of the rereads of a count gap (#179): ``time.sleep`` when None; a test puts its own
        self.sha, self.context, self.params, self.requested = sha, context, params, units
        # A scheduled run: the admission its step uploaded ({artifact_id, artifact_sha256, reads}), verified before the catalog.
        self.admission = admission
        self.deadline = deadline         # the clock deadline (Deadline), or None
        self.input_error = input_error   # why the units asked for are not well formed, or None
        self.reader, self.fetcher, self.ask = reader, fetcher, ask
        self.workflows, self.root, self.now = Path(workflows), root, now
        self.local = local or (facts._reader(root), facts._lister(root))   # (read, listing) of the checkout at the head
        self.origins = origins or {}
        self.origins_sha256 = origins_sha256   # the sha256 of the declaration file the origins were read from, or None
        self.evidence = None        # {route unit: evidence} of the units that verified, or None while the evidence is not read
        self.evidence_errors = {}   # {route unit: why its evidence did not verify}
        self._predates = {}         # commit -> whether it is an ancestor of the commit that introduced pipeline/reevaluation.json
        self._baseline_file = None  # (the baseline evidence of the checkout, the reason it is not readable), read once, or None
        self.baseline_used = set()  # the units whose baseline is the evidence of the file
        self.external = external    # the reads of the second source (``ExternalReader``), or None: then it is not configured
        self.verifiers = verifiers or {}   # the OpenPGP check of the Node manifest, replaceable by a test
        self.journal = necessity.Journal(external.get, clock or (lambda: self.now)) if external is not None else None
        self._indexes = {}          # arch -> (the versions of the verified Wolfi index, the facts of it) or the Stop
        self.window, self.window_start = window_of(now, params['window_seconds'])
        self.repository = REPOSITORY
        self._rows = None           # the cycle runs, newest first, or the Stop that stopped the reading
        self._records = {}          # run id -> the classified record of a cycle run
        self.hold_closures = {}     # unit -> evidence of the post-effect incident, open or terminal
        self._contents = {}         # sha -> ContentsAt
        self._basis = {}            # (sha, unit) -> the basis, or the Stop
        self.catalog = []
        self.gates = {}
        self.declared = {unit: dict(entry) for unit, entry in DECLARED_STATES.items()}   # the scope of this evaluation, fixed when it starts

    # -- reads of the evaluation
    def develop(self):
        state, body = _read(self.reader, f'/repos/{self.repository}/branches/{adapter.ADMITTED_REF}')
        commit = body.get('commit') if state == 'OK' else None
        head = commit.get('sha') if isinstance(commit, dict) else None
        if not isinstance(head, str) or SHA.fullmatch(head) is None:
            return {'state': 'HOLD', 'code': 'DEVELOP_NOT_READ', 'head': None}
        if head != self.sha:
            return {'state': 'HOLD', 'code': 'DEVELOP_MOVED', 'head': head, 'expected': self.sha}
        return {'state': 'OK', 'code': None, 'head': head}

    def ci(self):
        state, rows = adapter._listing(self.reader, f'/repos/{self.repository}/actions/workflows/ci.yml/runs',
                                       {'head_sha': self.sha, 'branch': adapter.ADMITTED_REF, 'event': 'push'},
                                       'workflow_runs')
        if state != 'OK':
            return {'state': 'HOLD', 'code': 'DEVELOP_CI_NOT_READ', 'reason': rows}
        found = []
        for row in rows:
            if not isinstance(row.get('path'), str) or row['path'].split('@', 1)[0] != CI_PATH \
                    or row.get('head_sha') != self.sha or row.get('event') != 'push' \
                    or row.get('head_branch') != adapter.ADMITTED_REF \
                    or not isinstance(row.get('status'), str) \
                    or not (row.get('conclusion') is None or isinstance(row.get('conclusion'), str)):
                return {'state': 'HOLD', 'code': 'DEVELOP_CI_NOT_READ', 'reason': 'a run does not read as a push CI of the head'}
            found.append(row)
        if not found:
            return {'state': 'HOLD', 'code': 'DEVELOP_CI_ABSENT', 'runs': []}
        runs = [row['id'] for row in found]
        if any(row['status'] in adapter.ACTIVE_STATUSES for row in found):
            return {'state': 'HOLD', 'code': 'DEVELOP_CI_RUNNING', 'runs': runs}
        latest = found[-1]
        if latest['status'] != 'completed' or latest.get('conclusion') != 'success':
            return {'state': 'HOLD', 'code': 'DEVELOP_CI_NOT_GREEN', 'runs': runs, 'conclusion': latest.get('conclusion')}
        return {'state': 'OK', 'code': None, 'run': latest['id']}

    def active_runs(self):
        try:
            sharing = adapter.Workflows(self.workflows)
            group = adapter.DESTINATION_GROUP.format(destination=adapter.ADMITTED_DESTINATION)
            paths = sorted(set(sharing.sharing(group)) | set(sharing.sharing(runner.OWN_GROUP)))
        except (adapter.ShapeError, FileNotFoundError, UnicodeDecodeError, OSError) as error:
            return {'state': 'HOLD', 'code': 'WORKFLOWS_NOT_READ', 'reason': type(error).__name__}
        if runner.CYCLE_WORKFLOW_PATH not in paths:
            return {'state': 'HOLD', 'code': 'WORKFLOWS_NOT_READ', 'reason': 'the cycle workflow is not among the workflows read'}
        rereads = _GapRereads(self.reader, self.deadline, self.sleep, runner.DESTINATION_GAP_WAITS)
        state = runner.read_active_destination(rereads, self.repository, paths, gap_waits=runner.DESTINATION_GAP_WAITS,
                                               sleep=rereads.sleep,
                                               before_reread=rereads.scan_ended, before_wait=rereads.before_wait)
        if state['state'] == 'UNKNOWN':
            return {'state': 'HOLD', 'code': 'ACTIVE_RUNS_NOT_READ', 'reason': state['reason'],
                    'readings': state['readings']}
        if state['state'] == 'BUSY':
            gate = self._busy(state['active'])
        else:
            gate = {'state': 'OK', 'code': None, 'workflows_watched': len(paths)}
        if len(state['readings']) > 1:
            gate['readings'] = state['readings']
        return gate

    def _busy(self, active):
        """A run is alive in the destination group: the units that would start are DEFERRED, unless a run is older than the
        limit (``ACTIVE_RUN_STUCK``, red) or its age cannot be read (``ACTIVE_RUNS_NOT_READ``, red). The listing of active runs
        has no creation time, so each run is read by its id (GET)."""
        limit = self.params['max_in_flight_minutes']
        runs = [row['id'] for row in active]
        if len(runs) > ACTIVE_RUNS_READ_LIMIT:
            return {'state': 'HOLD', 'code': 'ACTIVE_RUNS_NOT_READ', 'reason': f'more than {ACTIVE_RUNS_READ_LIMIT} active runs',
                    'runs': runs}
        ages = {}
        for identifier in runs:
            state, body = _read(self.reader, f'/repos/{self.repository}/actions/runs/{identifier}')
            created = adapter._epoch(body.get('created_at')) if state == 'OK' and body.get('id') == identifier else None
            if created is None:
                return {'state': 'HOLD', 'code': 'ACTIVE_RUNS_NOT_READ', 'runs': runs,
                        'reason': f'the creation time of the active run {identifier} was not read'}
            ages[identifier] = max(0, int((self.now - created) // 60))
        oldest = max(ages.values())
        if oldest > limit:
            return {'state': 'HOLD', 'code': 'ACTIVE_RUN_STUCK', 'runs': runs, 'ages_minutes': ages, 'limit_minutes': limit}
        return {'state': 'DEFERRED', 'code': 'ACTIVE_RUN', 'runs': runs, 'ages_minutes': ages, 'limit_minutes': limit}

    def schedule(self):
        """The last concluded evaluation and how late this one is (a record for 3c-2 to observe)."""
        interval = self.params['expected_interval_seconds']
        since_stamp = _stamp(self.now - SCHEDULE_HISTORY_DAYS * DAY_SECONDS)
        scope = {'expected_interval_seconds': interval, 'history_since': since_stamp}
        state, rows = adapter._listing(self.reader, f'/repos/{self.repository}/actions/workflows/{WORKFLOW_FILE}/runs',
                                       {'branch': adapter.ADMITTED_REF, 'created': '>=' + since_stamp}, 'workflow_runs')
        if state != 'OK':
            return {'state': 'HOLD', 'code': 'SCHEDULE_HISTORY_NOT_READ', 'reason': rows, **scope}
        done = []
        for row in rows:
            if row['id'] == int(self.context['run_id']) or row.get('status') != 'completed':
                continue
            ended = adapter._epoch(row.get('updated_at'))
            if ended is None or not isinstance(row.get('conclusion'), str):
                return {'state': 'HOLD', 'code': 'SCHEDULE_HISTORY_NOT_READ',
                        'reason': 'a concluded evaluation has no readable end', **scope}
            done.append((ended, row))
        if not done:
            return {'state': 'OK', 'code': None, 'last_evaluation': None, 'reason': 'NO_RECENT_EVALUATION',
                    'late': None, 'missed_slots': None, **scope}
        ended, last = max(done, key=lambda item: item[1]['id'])
        since = max(0, int(self.now - ended))
        late_by = max(0, since - interval)
        failed = 0
        for _, row in sorted(done, key=lambda item: item[1]['id'], reverse=True):
            if row['conclusion'] == 'success':
                break
            failed += 1
        return {'state': 'OK', 'code': None, **scope, 'since_last_seconds': since,
                'late_by_seconds': late_by, 'late': late_by > 0, 'failed_since_last_success': failed,
                'missed_slots': self.missed_slots(ended),
                'last_evaluation': {'run_id': last['id'], 'conclusion': last['conclusion'], 'ended_at': _stamp(ended)}}

    def missed_slots(self, ended):
        """The declared slots after the last concluded evaluation and before this run's own slot (a manual dispatch has none:
        every slot up to now counts). A gap is told, never a failure: the record says it and the run goes on."""
        slot = slot_of(self.context, self.now)
        return slots_between(int(ended), self.now, True) if slot is None else slots_between(int(ended), slot)

    # -- the history of the cycle
    def cycle_rows(self):
        if self._rows is None:
            try:
                self._rows = self._read_rows()
            except Stop as stop:
                self._rows = stop
        if isinstance(self._rows, Stop):
            raise self._rows
        return self._rows

    def _read_rows(self):
        state, rows = adapter._listing(
            self.reader, f'/repos/{self.repository}/actions/workflows/{runner.WORKFLOW_FILE}/runs',
            {'branch': adapter.ADMITTED_REF, 'event': 'workflow_dispatch'}, 'workflow_runs')
        if state != 'OK':
            raise Stop('CYCLE_HISTORY_NOT_READ', reason=rows)
        out = []
        for row in rows:
            read, reason = adapter._run_facts(row, self.repository)
            title = ' '.join(read['display_title'].split()) if read else ''
            match = runner.CYCLE_TITLE.fullmatch(title)
            if read is None or match is None or read['path'].split('@', 1)[0] != runner.CYCLE_WORKFLOW_PATH:
                raise Stop('CYCLE_HISTORY_AMBIGUOUS', run=row['id'], reason=reason or 'the run does not read as a cycle run')
            created = adapter._epoch(read['created_at'])
            if created is None:
                raise Stop('CYCLE_HISTORY_AMBIGUOUS', run=row['id'], reason='no creation time')
            out.append(dict(read, units=match[1].split(), resume=match[3], created=created))
        return sorted(out, key=lambda row: row['id'], reverse=True)

    def record_of(self, row, *, fetcher=None):
        """The cycle record of a concluded run, classified: ('REFUSAL'|'COMPLETE'|'HOLD', facts); Stop when unread."""
        # The D17 incident and its consumed key come from a1. The separate closure proof
        # gets the unmodified listing and authenticates the intervening attempts.
        if row['id'] == runner.D17_HOLD_RUN and row['run_attempt'] != 1:
            row = dict(row, run_attempt=1, conclusion='failure')
        if row['id'] in self._records:
            outcome = self._records[row['id']]
        else:
            try:
                outcome = self._classify(row, fetcher=fetcher)
            except Stop as stop:
                outcome = stop
            self._records[row['id']] = outcome
        if isinstance(outcome, Stop):
            raise outcome
        return outcome

    def _governed_preflight_refusal(self, document, row, read, *, fetcher=None):
        hold = read['hold'] or {}
        title = runner.CYCLE_TITLE.fullmatch(' '.join(row['display_title'].split()))
        cycle = read['cycle']
        continuity, finops = document.get('continuity'), document.get('finops')
        identified = (read['outcome'] == 'HOLD' and row['conclusion'] == 'failure' and row['head_branch'] == 'develop'
                and row['event'] == 'workflow_dispatch' and title is not None and title.lastindex == 4
                and title[4] == hold.get('decision') and title[2] == row['head_sha'] == cycle['source_sha']
                and len(cycle['units']) == 1 and cycle['op_id'] == runner.cycle_op_id(cycle['run_id'], cycle['attempt'])
                and cycle['window'] == runner.cycle_window(cycle['run_id']) and isinstance(continuity, dict) and continuity.get('initial_sha') == row['head_sha']
                and isinstance(finops, dict) and finops.get('preflights') == [] and finops.get('measurement') is None
                and read['build_sha'] is None and not read['advances'] and not read['entries'] and document.get('decisions') == []
                and 'schedule_decision' not in document and 'resumed_from' not in document
                and hold.get('stage') == 'schedule' and hold.get('code') == 'GOVERNED_ADMISSION_REFUSED'
                and type(hold.get('dispatches')) is int and hold['dispatches'] == 0
                and hold.get('detail') == 'governed admission refused before the first effect')

        if not identified:
            return False
        cause = hold.get('cause')
        if cause == 'SCHEDULE_DESTINATION_NOT_FREE':
            # The destination can also refuse a later stage. Only the first admission has an
            # untouched record and a failed a1 child authenticated by the parent receipt.
            if (row['status'] != 'completed' or row['run_attempt'] != 1 or 'build_sha' not in continuity
                    or (cycle.get('runner_sha') or cycle['source_sha']) != row['head_sha']
                    or 'governed_origin' in document or 'dev_result' in document
                    or document.get('destination_waits', []) != []
                    or 'measurement' not in finops or 'alert' not in finops or finops['alert'] is not None):
                return False
        if cause in RECEIPT_PROVEN_REFUSALS:
            return runner.confirm_late_schedule_receipt(
                self.reader, self.fetcher if fetcher is None else fetcher, token=title[4], sha=cycle['source_sha'],
                unit=cycle['units'][0], child=row['id'], attempt=row['run_attempt'])
        return cause in ('GOVERNED_PREFLIGHT_FOUNDATION', 'GOVERNED_PREFLIGHT_NOT_INTEGRATED', 'GOVERNED_FINOPS_PARAMS',
                         'SCHEDULE_DEVELOP_MOVED', 'DEVELOP_CI_RUNNING', 'DEVELOP_CI_NOT_GREEN', 'BUDGET_CYCLE_RUNS')

    def _unauthorized_before_dispatch(self, document, row, read, *, fetcher=None):
        """A terminal HOLD of ``NOT_AUTHORIZED``: the cycle read the destination again right before the dispatch of a stage and the
        authorization did not hold (#179, the child of 06/12 01:54Z). Nothing was sent when every stage entry has no run and a
        dispatch outcome of a refusal, and the child is the one the parent authenticated (the title token is the schedule decision and
        the receipt of the parent confirms it, as for the refusal of the governed admission). Any run, conclusion or outcome that may have
        reached the service leaves the HOLD open."""
        hold, cycle = read['hold'] or {}, read['cycle']
        title = runner.CYCLE_TITLE.fullmatch(' '.join(row['display_title'].split()))
        decision = document.get('schedule_decision')
        entries = read['entries']
        identified = (read['outcome'] == 'HOLD' and row['conclusion'] == 'failure' and row['status'] == 'completed'
                      and row['run_attempt'] == 1 and row['head_branch'] == 'develop' and row['event'] == 'workflow_dispatch'
                      and title is not None and title.lastindex == 4 and isinstance(decision, dict)
                      and title[4] == decision.get('decision') and title[2] == row['head_sha'] == cycle['source_sha']
                      and len(cycle['units']) == 1 and cycle['op_id'] == runner.cycle_op_id(cycle['run_id'], cycle['attempt'])
                      and cycle['window'] == runner.cycle_window(cycle['run_id'])
                      and not read['advances'] and read['build_sha'] is None
                      and 'resumed_from' not in document and 'governed_origin' not in document and 'dev_result' not in document
                      and document.get('decisions') == [] and document.get('destination_waits', []) == []
                      and hold.get('code') == REFUSED_BEFORE_DISPATCH 
                      # before the first effect the chain is the entry of the build and nothing else: a terminal that holds
                      # only a later stage, a repeated one or no continuity does not prove that no earlier stage ran
                      and isinstance(document.get('continuity'), dict)
                      and document['continuity'].get('initial_sha') == cycle['source_sha'] and 'build_sha' in document['continuity']
                      and [entry['stage'] for entry in entries] == [runner.planned(cycle['units'])[0][0]]
                      and hold.get('stage') == entries[0]['stage'])
        if not identified:
            return False
        if not all(entry['run_id'] is None and entry['attempt'] is None and entry['url'] is None and entry['conclusion'] is None
                   and entry['dispatch_outcome'] in NO_EFFECT_OUTCOMES
                   and not entry.get('retried_runs') and entry.get('origin') in (None, 'DISPATCHED') for entry in entries):
            return False
        if not all(entry['units'] == cycle['units'] and entry.get('sha') == cycle['source_sha'] for entry in entries) \
                or hold.get('units') != cycle['units']:
            return False
        # The parent's own intent, authenticated by its receipt, is the whole of what the child must have written as its decision: the
        # title token alone does not tie the unit, the commit, the window and the key of the terminal to it.
        try:
            _, intent = runner.historical_schedule_intent(
                self.reader, self.fetcher if fetcher is None else fetcher, title[4], cycle['source_sha'], cycle['units'], row['id'],
                row['run_attempt'], conclusion='failure')
        except (runner.Hold, runner.Refused, ValueError, OSError, HTTPException, KeyError, TypeError):
            return False
        return isinstance(intent, dict) and adapter.canonical(decision) == adapter.canonical(intent)

    def _classify(self, row, *, fetcher=None):
        run, attempt = row['id'], row['run_attempt']

        def unread(code, reason):
            return Stop(code, run=run, reason=reason)
        state, found = adapter._listing(self.reader, f'/repos/{self.repository}/actions/runs/{run}/artifacts', {},
                                        'artifacts')
        if state != 'OK':
            raise unread('CYCLE_RECORD_NOT_READ', found)
        name = runner.RECORD_ARTIFACT.format(run=run, attempt=attempt)
        listed = [item for item in found if item.get('name') == name]
        if len(listed) == 1 and listed[0].get('expired') is True:   # listed and expired: it existed, it cannot be read now
            raise Stop('RECORD_EXPIRED', run=run, evidence='ARTIFACT_EXPIRED_FLAG', reason=f'the artifact {name} is listed expired')
        if not listed and self._age_days(row['created']) >= RETENTION_DAYS:
            # Not listed, and the run is as old as the retention: the artifact was removed with its retention. This is the age of the
            # run speaking, not the listing: the documentation does not say that an expired artifact stays listed.
            raise Stop('RECORD_EXPIRED', run=run, evidence='RUN_OLDER_THAN_RETENTION',
                       reason=f'the artifact {name} is not listed and the run is {self._age_days(row["created"])} days old')
        if len(listed) != 1 or listed[0].get('expired'):
            raise unread('CYCLE_RECORD_NOT_READ', f'the run has not exactly one live artifact {name}')
        if fetcher is None and run == runner.D17_HOLD_RUN and isinstance(self.reader, CountingReader):
            self.reader.charge(2)
        try:
            source = self.fetcher if fetcher is None else fetcher
            document = runner.read_record(source.artifact_zip(self.repository, listed[0]['id']), listed[0].get('digest'))
        except runner.Hold as hold:
            raise unread('CYCLE_RECORD_NOT_READ', hold.code) from hold
        hold = document.get('hold')
        if isinstance(hold, dict) and hold.get('stage') == 'resume' and document.get('stages') == []:
            return ('REFUSAL', {'run_id': run, 'code': hold.get('code')})   # a refused resume: nothing ran, nothing opened
        try:
            read = runner.check_record(document)
        except runner.Hold as hold_error:
            raise unread('CYCLE_RECORD_INVALID', hold_error.code) from hold_error
        cycle = read['cycle']
        if cycle['run_id'] != str(run) or cycle['attempt'] != str(attempt) or sorted(cycle['units']) != sorted(row['units']):
            raise unread('CYCLE_RECORD_INVALID', 'the record is not of the run, attempt and units of its listing')
        read.update(run_id=run, window=cycle['window'])
        if self._governed_preflight_refusal(document, row, read, fetcher=fetcher):
            refusal = {'run_id': run, 'code': hold['code']}
            if hold.get('cause') in RECEIPT_PROVEN_REFUSALS:
                refusal['confirmed_decision'] = hold['decision']
            return ('REFUSAL', refusal)
        if self._unauthorized_before_dispatch(document, row, read, fetcher=fetcher):
            return ('REFUSAL', {'run_id': run, 'code': hold['code'], 'confirmed_decision': document['schedule_decision']['decision']})
        if read['outcome'] == 'COMPLETE':
            expected = [(stage, units) for stage, units in runner.planned(cycle['units'])]
            seen = [(entry['stage'], entry['units']) for entry in read['entries']]
            if seen != expected or any(entry.get('conclusion') != 'success' for entry in read['entries']):
                raise unread('CYCLE_RECORD_INVALID', 'a COMPLETE record without the seven stages of its units in success')
            # a record of cut 3a on has the build sha; one of cut 1 or 2 has no continuity, and its only commit is the start sha
            sha = read['build_sha'] if document.get('continuity') is not None else cycle['source_sha']
            if SHA.fullmatch(sha or '') is None:
                raise unread('CYCLE_RECORD_INVALID', 'no build sha')
            read['build_sha'] = sha
            return ('COMPLETE', read)
        return ('HOLD', read)

    def cycle_state(self, unit):
        """What the history says of the unit, newest run first: ('IN_FLIGHT', row), ('OPEN_HOLD', read, row),
        ('COMPLETE', read, row) or ('NONE',). A closed incident remains in the history and the budget.
        Its release does not become a baseline: continue to the preceding proven baseline."""
        for row in self.cycle_rows():
            if unit not in row['units']:
                continue
            d17_incident = unit == runner.D17_HOLD_UNIT and row['id'] == runner.D17_HOLD_RUN
            if row['status'] in adapter.ACTIVE_STATUSES:
                return ('IN_FLIGHT', row)
            if row['status'] != 'completed':
                raise Stop('CYCLE_HISTORY_AMBIGUOUS', run=row['id'], reason='a status that is neither active nor completed')
            if (unit, row['id']) == (runner.MOVED_HOLD_UNIT, runner.MOVED_HOLD_RUN):
                if unit not in self.hold_closures:
                    self.hold_closures[unit] = runner.moved_hold_status(
                        self.reader, self.fetcher, row, self.sha, self.now)
                closure = self.hold_closures[unit]
                if closure['state'] == runner.MOVED_CLOSED:
                    continue
                raise Stop('UNIT_OPEN_HOLD', run=row['id'], window=closure['window'], stage=closure['stage'],
                           hold_code='DEVELOP_MOVED_CONSUMED', outcome='HOLD', closure_code=closure['code'],
                           attempts_used=closure['attempts_used'], max_attempts=closure['max_attempts'])
            try:
                kind, read = self.record_of(row)
                if d17_incident and kind != 'HOLD':
                    raise Stop('HOLD_PROOF_CYCLE', run=row['id'], reason='the pinned D17 record did not describe the original HOLD')
            except Stop as stop:
                if d17_incident:
                    self.hold_closures[unit] = {'state': 'OPEN_HOLD', 'cycle_run': row['id'],
                                                'release': runner.D17_HOLD_RELEASE, 'code': stop.code}
                    raise Stop('UNIT_OPEN_HOLD', **dict(stop.data, window=runner.cycle_window(str(row['id'])),
                                                       stage='approve', hold_code=stop.code, outcome='HOLD')) from stop
                if stop.code != 'RECORD_EXPIRED':
                    raise
                raise self._expired_baseline(unit, row, stop) from stop
            if kind == 'REFUSAL':
                continue
            if kind == 'HOLD' and d17_incident:
                if unit not in self.hold_closures:
                    self.hold_closures[unit] = runner.d17_hold_status(
                        self.reader, self.fetcher, row, self.catalog, self.sha, self.now)
                if self.hold_closures[unit]['state'] == runner.D17_CLOSED:
                    continue
            return (('OPEN_HOLD' if kind == 'HOLD' else 'COMPLETE'), read, row)
        return ('NONE',)

    def baseline_file(self):
        """(the baseline evidence of the checkout as ``cycle_baseline.load`` gives it, the reason it is not readable): read once, from
        the checkout of the commit evaluated, with no request."""
        if self._baseline_file is None:
            try:
                self._baseline_file = (baseline_evidence.load(self.local[0](baseline_evidence.PATH), [name for name, _ in self.catalog],
                                                              route.factory_packages(), self.now), None)
            except baseline_evidence.Unread as unread:
                self._baseline_file = (None, str(unread)[:200])
            except (OSError, ValueError, route.Refused) as error:
                self._baseline_file = (None, f'the file could not be read ({type(error).__name__})')
        return self._baseline_file

    def baseline_state(self, unit):
        """``cycle_state``, and the evidence of the file when the unit has no readable cycle record: ``('EVIDENCE', entry)``.

        A readable COMPLETE record always wins, and an open or running cycle is the state of the unit: the evidence is only the baseline of
        a unit whose history is empty (``NO_BASELINE``) or whose record is gone (``BASELINE_EXPIRED``). A file or an entry that is not valid is
        the HOLD ``BASELINE_EVIDENCE_NOT_READ`` of the units that need it, never a baseline; a unit with no entry keeps its own Stop.
        """
        try:
            state = self.cycle_state(unit)
        except Stop as stop:
            if stop.code not in ('NO_BASELINE', 'BASELINE_EXPIRED'):
                raise
            return self.evidence_state(unit, stop)
        if state[0] == 'NONE':
            return self.evidence_state(unit, Stop('NO_BASELINE', reason='no cycle of the unit was ever listed: none COMPLETE, none expired'))
        return state

    def evidence_state(self, unit, original):
        loaded, error = self.baseline_file()
        if error is not None:
            raise Stop('BASELINE_EVIDENCE_NOT_READ', path=baseline_evidence.PATH, reason=error, instead_of=original.code)
        if unit in loaded['errors']:
            raise Stop('BASELINE_EVIDENCE_NOT_READ', path=baseline_evidence.PATH, reason=loaded['errors'][unit], instead_of=original.code)
        entry = loaded['entries'].get(unit)
        if entry is None:
            raise original
        age, limit = baseline_evidence.age_days(entry, self.now), self.evidence_age_limit(loaded)
        if age > limit:
            raise Stop('BASELINE_EXPIRED', source='EVIDENCE', release=entry['release'], baseline_age_days=age, max_age_days=limit,
                       file_max_age_days=loaded['max_age_days'], evaluator_limit_days=self.params['max_baseline_age_days'],
                       age_counted_from=baseline_evidence.AGE_FROM,
                       reason='the baseline evidence of the unit is older than the age allowed (the lesser of the age the file declares and the limit of the evaluator)')
        self.baseline_used.add(unit)
        return ('EVIDENCE', entry, original, limit)

    def evidence_age_limit(self, loaded):
        """The age, in days, after which an entry of the file is an expired baseline: the lesser of the ``max_age_days`` the file declares and
        the ``max_baseline_age_days`` of the evaluator (a record is kept 90 days, and so is what the entry was made from). The age is counted from
        the independent read of the entry (``independent_read.completed_at``), not from the build."""
        return min(loaded['max_age_days'], self.params['max_baseline_age_days'])

    def _baselines_record(self):
        """What the evaluation did with the baseline evidence: the file, and the state of each entry (USED, VALID, EXPIRED, INVALID)."""
        if not self.catalog:
            return {'path': baseline_evidence.PATH, 'state': 'NOT_EVALUATED'}
        loaded, error = self.baseline_file()
        if error is not None:
            return {'path': baseline_evidence.PATH, 'state': 'NOT_READ', 'reason': error}
        units = {}
        for unit, reason in loaded['errors'].items():
            units[unit] = {'state': 'INVALID', 'reason': reason}
        for unit, entry in loaded['entries'].items():
            age = baseline_evidence.age_days(entry, self.now)
            state = 'EXPIRED' if age > self.evidence_age_limit(loaded) else 'USED' if unit in self.baseline_used else 'VALID'
            units[unit] = {'state': state, 'release': entry['release'], 'age_days': age}
        return {'path': baseline_evidence.PATH, 'sha256': loaded['sha256'], 'state': 'OK', 'max_age_days': loaded['max_age_days'],
                'effective_max_age_days': self.evidence_age_limit(loaded), 'age_counted_from': baseline_evidence.AGE_FROM,
                'units': dict(sorted(units.items())), 'proves': list(baseline_evidence.PROVES),
                'does_not_prove': list(baseline_evidence.DOES_NOT_PROVE)}

    def _expired_baseline(self, unit, row, stop):
        """The Stop of a unit whose newest readable-or-not cycle record is gone (expired). Only what the listing proves:

        * ``BASELINE_EXPIRED``: the listing has a COMPLETE-candidate of the unit (a run that concluded ``success``: a cycle that
          did not complete never concludes so) that is the run whose artifact is listed ``expired: true``, or a run that is as
          old as the retention (``RETENTION_DAYS``, 90, the declared default of GitHub for artifacts and runs); it carries the age
          of that run and the evidence. The run is the proof, the artifact is not read.
        * ``NO_BASELINE`` otherwise: a record is gone, but nothing the listing shows proves a COMPLETE cycle ever existed for
          the unit (a failed run, a run younger than the retention). A run that is not listed any more (its retention passed too)
          is not seen at all, and the unit is NO_BASELINE.
        """
        rows = [item for item in self.cycle_rows() if unit in item['units']]
        for item in rows[rows.index(row):]:
            if item.get('status') != 'completed' or item.get('conclusion') != 'success':
                continue
            flagged = item is row and stop.data.get('evidence') == 'ARTIFACT_EXPIRED_FLAG'
            age = self._age_days(item['created'])
            if flagged or age >= RETENTION_DAYS:
                return Stop('BASELINE_EXPIRED', run=item['id'], baseline_age_days=age, retention_days=RETENTION_DAYS,
                            run_conclusion='success',
                            evidence='ARTIFACT_EXPIRED_FLAG' if flagged else 'RUN_OLDER_THAN_RETENTION',
                            record_lost_run=row['id'],
                            reason='a COMPLETE-candidate run of the unit has lost its record; no readable baseline is left')
        return Stop('NO_BASELINE', record_lost_run=row['id'], record_lost_conclusion=row.get('conclusion'),
                    record_lost_reason=stop.data.get('reason'),
                    reason='a cycle record of the unit expired, but no COMPLETE-candidate run (success) of the unit is proven '
                           f'older than the retention ({RETENTION_DAYS} days) or listed with its artifact expired')

    def _in_flight(self, row, run):
        """A cycle of the unit is alive: the unit is DEFERRED (nothing is decided, nothing starts, the run is green). A cycle
        older than ``max_in_flight_minutes`` is not working and is a red HOLD, ``CYCLE_STUCK``."""
        age = max(0, int((self.now - run['created']) // 60))
        limit = self.params['max_in_flight_minutes']
        data = {'run': run['id'], 'status': run['status'], 'created_at': _stamp(run['created']), 'age_minutes': age,
                'limit_minutes': limit}
        if age > limit:
            raise Stop('CYCLE_STUCK', **data, reason='the cycle in flight is older than a cycle can be')
        row.update(decision='DEFERRED', code='CYCLE_IN_FLIGHT', data=data, reasons=[], dedup_key=None)
        return row

    def _age_days(self, created):
        """Whole days between the creation of a cycle run and this evaluation."""
        return max(0, int((self.now - created) // DAY_SECONDS))

    def started_in_window(self, unit, current):
        """The cycle runs of the unit created in this window whose own commit has the basis ``current``: ``KEY``'s duplicates."""
        same = []
        for row in self.cycle_rows():
            if unit not in row['units'] or row['created'] < self.window_start:
                continue
            if row['status'] == 'completed' and self.record_of(row)[0] == 'REFUSAL':
                continue
            if self.basis(row['head_sha'], unit) == current:
                same.append(row['id'])
        return same

    # -- the basis of a unit at a commit
    def _read_at(self, sha):
        if sha == self.sha:
            return self.local
        if sha not in self._contents:
            self._contents[sha] = ContentsAt(self.reader, self.repository, sha)
        reads = self._contents[sha]

        def read(path):
            data = reads.read(path)
            if data is None and path == facts.POLICY and self.predates_reevaluation(sha):
                return NO_REEVALUATION_YET      # a commit older than the document of requests had no request (the head is read strictly)
            return data
        return read, reads.listing

    def predates_reevaluation(self, sha):
        """True when ``sha`` is an ancestor of the commit that introduced ``pipeline/reevaluation.json`` (one GET of the comparison, once per commit):
        a commit before the file had no request of a new assessment. False for any other commit (the absent file is then NOT a read); Stop when
        the comparison cannot be read."""
        if sha not in self._predates:
            try:
                status, body = self.reader.get(f'/repos/{self.repository}/compare/{sha}...{REEVALUATION_INTRODUCED}', {})
            except Exception as error:      # a defect of the transport is a comparison that was not read, never an evaluation error
                raise Stop('FACTS_NOT_READ', commit=sha, refusal='REEVALUATION_NOT_READ', where='COMPARISON_NOT_READ',
                           reason=type(error).__name__) from error
            if status != 200 or not isinstance(body, dict) or not isinstance(body.get('status'), str):
                raise Stop('FACTS_NOT_READ', commit=sha, refusal='REEVALUATION_NOT_READ', where='COMPARISON_NOT_READ')
            ahead, behind = body.get('ahead_by'), body.get('behind_by')
            counts = all(type(count) is int and count >= 0 for count in (ahead, behind))
            # the answer must be about the two commits that were asked for: the base and the merge base are the baseline commit, and the
            # comparison is the one of the request (the end of ``url`` and ``html_url``). ``ahead`` is the introducing commit ahead of the
            # baseline commit and not behind it; ``identical`` is only the introducing commit itself, which has the file. A body that
            # contradicts itself or the request is a comparison that was not read, never an ancestor.
            asked = f'/compare/{sha}...{REEVALUATION_INTRODUCED}'
            bound = all(isinstance(body.get(field), str) and body[field].endswith(asked) for field in ('url', 'html_url')) \
                and all(isinstance(body.get(field), dict) and body[field].get('sha') == sha for field in ('base_commit', 'merge_base_commit'))
            if body['status'] == 'ahead' and not (bound and counts and ahead > 0 and behind == 0 and sha != REEVALUATION_INTRODUCED) \
                    or body['status'] == 'identical' and not (bound and counts and ahead == 0 and behind == 0 and sha == REEVALUATION_INTRODUCED):
                raise Stop('FACTS_NOT_READ', commit=sha, refusal='REEVALUATION_NOT_READ', where='COMPARISON_NOT_READ', reason='INCOHERENT_BODY')
            self._predates[sha] = body['status'] == 'ahead'     # ``identical`` is the commit that holds the file: it never predates it
        return self._predates[sha]

    def basis(self, sha, unit):
        """The basis of ``unit`` at ``sha``: the hashes of source, components, reevaluation and the policy; Stop otherwise."""
        key = (sha, unit)
        if key not in self._basis:
            try:
                self._basis[key] = self._compute(sha, unit)
            except Stop as stop:
                self._basis[key] = stop
        if isinstance(self._basis[key], Stop):
            raise self._basis[key]
        return self._basis[key]

    def _compute(self, sha, unit):
        read, listing = self._read_at(sha)
        entries = [{'unit': name, 'members': list(members)} for name, members in self.catalog]
        try:
            document = facts.material_facts(sha, entries, read, listing, select=(unit,))
        except facts.Refused as refusal:
            raise Stop('FACTS_NOT_READ', commit=sha, refusal=refusal.code, where=refusal.where) from refusal
        entry = document['units'][0]
        if entry['reevaluation']['state'] != 'READ':
            raise Stop('FACTS_NOT_READ', commit=sha, refusal='REEVALUATION_NOT_READ', where=entry['reevaluation']['reason'])
        return {'source': entry['source']['sha256'], 'components': entry['components']['sha256'],
                'reevaluation': entry['reevaluation']['sha256'], 'policy': self.policy(sha, read, unit)[0]}

    def policy(self, sha, read, unit=None):
        """(the hash of the promotion policy at ``sha``, the policy, the units it allows); Stop when not readable.

        The whole file is validated whatever ``unit`` is (its form, the units of the catalog, their members): a policy that is not
        readable is a Stop, never a pass. With a ``unit`` the hash is the one of the **projection** of the policy on that unit (the global
        fields ``policy``, ``schema_version``, ``environment``, ``enabled`` and ``soak_hours`` and the entry of the unit itself), so
        another unit entering or leaving the policy (a new family of the catalog) is not a change of the basis of this one.
        """
        data = read(POLICY_PATH)
        if data is None:
            raise Stop('POLICY_NOT_READ', commit=sha, reason='the policy file is absent')
        try:
            policy, allowed = plan.promotion_policy(route.strict_json(data), self.catalog)
        except (route.Refused, plan.Refused) as error:
            raise Stop('POLICY_NOT_READ', commit=sha, reason=str(error)[:200]) from error
        if unit is None:
            return plan.fingerprint(policy), policy, allowed
        projection = {name: policy[name] for name in POLICY_GLOBAL_FIELDS}
        projection['projection'] = 'unit'
        projection['entry'] = next((entry for entry in policy['units'] if entry['unit'] == unit), None)
        return plan.fingerprint(projection), policy, allowed

    # -- the second source of the need (official Wolfi index and vendors), cut 3c second source
    def wolfi_index(self, arch):
        """The versions of the signed Wolfi index of ``arch`` and the facts of the read; Stop when it is not proven. Read once."""
        if arch not in self._indexes:
            try:
                key = self.local[0](necessity.WOLFI_KEY_PATH)
                if key is None:
                    raise necessity.Unread('WOLFI_INDEX_NOT_READ', arch=arch, reason='the pinned Wolfi key is absent from the checkout')
                raw, read = self.journal.get(necessity.WOLFI_INDEX_URL.format(arch=arch), necessity.INDEX_LIMIT, 'WOLFI_INDEX_NOT_READ')
                versions, facts_of = necessity.read_index(raw, key.decode('utf-8'), arch, self.now)
                self._indexes[arch] = (versions, {**facts_of, **read})
            except necessity.Unread as unread:
                self._indexes[arch] = Stop(unread.code, **{'arch': arch, **unread.data})
            except Exception as error:   # a defect is not a source
                self._indexes[arch] = Stop('WOLFI_INDEX_NOT_READ', arch=arch, reason=type(error).__name__)
        if isinstance(self._indexes[arch], Stop):
            raise self._indexes[arch]
        return self._indexes[arch]

    @staticmethod
    def evidence_packages(entry):
        return dict(entry['packages']), {'source': 'EVIDENCE', 'release': entry['release'], 'build_run': entry['build_run'],
                                         'sha256': entry['sbom']['sha256'], 'packages_sha256': entry['sbom']['packages_sha256'],
                                         'packages': entry['sbom']['count']}

    def baseline_sbom(self, unit, members, read):
        """Read the build SBOM. After retention, the proven package inventory of the same release can supply it."""
        if read.get('evidence') is not None:
            return self.evidence_packages(read['evidence'])
        def unread(reason, **data):
            return Stop('NECESSITY_BASELINE_NOT_READ', reason=reason, **data)
        built = [entry for entry in read['entries'] if entry['stage'] == 'build' and entry.get('run_id') is not None]
        if len(built) != 1:
            raise unread('the baseline record does not name exactly one build run')
        run, attempt = built[0]['run_id'], built[0]['attempt']
        state, found = adapter._listing(self.reader, f'/repos/{self.repository}/actions/runs/{run}/artifacts', {}, 'artifacts')
        if state != 'OK':
            raise unread('the artifacts of the build run were not listed', run=run, detail=str(found)[:120])
        name = necessity.SBOM_ARTIFACT.format(attempt=attempt)
        listed = [item for item in found if item.get('name') == name]
        build = built[0]
        proof = build.get('proof')
        created = adapter._epoch(proof.get('created_at')) if isinstance(proof, dict) else None
        if (len(listed) == 1 and listed[0].get('expired') is True and type(listed[0].get('id')) is int
                or not listed and created is not None and self._age_days(created) >= RETENTION_DAYS):
            missing = unread('the SBOM expired and the protected catalog has no matching proof for this build', run=run)
            loaded, error = self.baseline_file()
            entry = loaded['entries'].get(unit) if error is None else None
            if entry is None or read['outcome'] != 'COMPLETE' or read['build_sha'] != entry['build_sha'] \
                    or build.get('sha') != entry['build_sha'] or entry['release'] != f'r{run}-a{attempt}' \
                    or build.get('conclusion') != 'success' or unit not in build['units'] or unit not in read['cycle']['units'] \
                    or listed and listed[0].get('digest') not in (None, 'sha256:' + entry['sbom']['sha256']):
                raise missing
            _, entry, _, limit = self.evidence_state(unit, missing)
            packages, evidence = self.evidence_packages(entry)
            return packages, {**evidence, 'replaces': name, 'completed_at': entry['completed_at'], 'max_age_days': limit}
        if len(listed) != 1 or listed[0].get('expired') is not False or not isinstance(listed[0].get('id'), int) \
                or not isinstance(listed[0].get('digest'), str):
            raise unread(f'the build run has not exactly one live artifact {name} with a digest', run=run)
        try:
            self.reader.charge(2)       # the download is two calls (the address, then the storage)
            data = self.fetcher.artifact_zip(self.repository, listed[0]['id'])
        except Exception as error:
            raise unread('the SBOM artifact was not downloaded', run=run, detail=type(error).__name__) from error
        try:
            packages = necessity.baseline_packages(data, listed[0]['digest'], members, route.factory_packages())
        except necessity.Unread as unread_error:
            raise Stop(unread_error.code, run=run, **unread_error.data) from unread_error
        return packages, {'run': run, 'artifact': name, 'sha256': hashlib.sha256(data).hexdigest(), 'bytes': len(data),
                          'packages': len(packages)}

    def second_source(self, unit, row, read):
        """What the officials say is new for a unit whose basis did not change: the evidence and the reasons (``WOLFI_CHANGED``,
        ``UPSTREAM_CHANGED``). Stop when anything is not proven: never a presumed "nothing new"."""
        if self.external is None:
            raise Stop('SECOND_SOURCE_NOT_CONFIGURED', reason='the evaluation was given no official source to read')
        members = dict(self.catalog)[unit]
        indexes, index_reads = {}, []
        for arch in necessity.ARCHES:
            indexes[arch], facts_of = self.wolfi_index(arch)
            index_reads.append(facts_of)
        baseline, sbom = self.baseline_sbom(unit, members, read)
        try:
            wolfi = necessity.wolfi_check(baseline, indexes, index_reads)
            upstream = [necessity.upstream_check(self.journal, self.local[0], self.local[1], self.root, package,
                                                 verifiers=self.verifiers)
                        for package in row['route']['packages']]
        except necessity.Unread as unread:
            raise Stop(unread.code, **unread.data) from unread
        reasons = wolfi['reasons'] + (['UPSTREAM_CHANGED'] if any(item['newer'] for item in upstream) else [])
        return {'baseline_sbom': sbom, 'wolfi': wolfi, 'upstream': upstream, 'reasons': reasons,
                'index_window_days': necessity.INDEX_MAX_AGE_DAYS}

    # -- the decision of one unit
    def decide(self, unit):
        """The decision of one unit: a dict with ``decision`` (NO_CHANGE, ELIGIBLE or HOLD) and what backs it."""
        row = {'unit': unit, 'decision': 'HOLD', 'code': None, 'reasons': [], 'dedup_key': None, 'data': {}}
        try:
            return self._decide(unit, row)
        except Stop as stop:
            row.update(decision='HOLD', code=stop.code, data=stop.data, reasons=[], dedup_key=None)
            if 'baseline_age_days' in stop.data:
                row['baseline_age_days'] = stop.data['baseline_age_days']
            return row
        except Exception as error:  # a defect is never a decision: the unit is HOLD with the type of the defect
            row.update(decision='HOLD', code='EVALUATION_ERROR', data={'error': type(error).__name__}, reasons=[],
                       dedup_key=None)
            return row

    def _decide(self, unit, row):
        members = dict(self.catalog)[unit]
        # eligibility: the promotion policy of the head
        _, policy, allowed = self.policy(self.sha, self.local[0])
        if not policy['enabled']:
            raise Stop('POLICY_DISABLED')
        if unit not in allowed:
            raise Stop('UNIT_NOT_IN_POLICY')
        # the route gate of #216, as it is
        try:
            routed = route.classify(list(members), self.origins)
        except route.Refused as refusal:
            raise Stop('ROUTE_GATE_REFUSED', reason=str(refusal)[:300]) from refusal
        row['route'] = {'origin': routed[0]['origin'], 'packages': routed[0]['packages'], 'gates': routed[0]['gates']}
        if routed[0]['origin'] == route.ROTA:
            # a route that is not backed by the evidence of its approval is not decided: the origin was declared, not approved
            entry = (self.evidence or {}).get(unit)
            if entry is None:
                raise Stop('ROUTE_ORIGIN_NO_EVIDENCE', origin=route.ROTA, evidence_path=ORIGINS_EVIDENCE_PATH,
                           reason=self.evidence_errors.get(unit) or 'the route of the unit has no readable evidence of its approval')
            row['route']['evidence'] = evidence_summary(entry)
        # the cycle of the unit: in flight, open in HOLD, or the last COMPLETE one
        state = self.baseline_state(unit)
        if state[0] == 'IN_FLIGHT':
            return self._in_flight(row, state[1])
        if state[0] == 'OPEN_HOLD':
            read = state[1]
            hold = read['hold'] or {}
            raise Stop('UNIT_OPEN_HOLD', run=state[2]['id'], window=read['cycle']['window'], stage=hold.get('stage'),
                       hold_code=hold.get('code'), outcome=read['outcome'], attempts_used=len(read['links']) + 1,
                       max_attempts=retry.DEFAULT_LIMITS.max_attempts)
        if state[0] == 'NONE':
            raise Stop('NO_BASELINE', reason='no cycle of the unit was ever listed: none COMPLETE, none expired')
        if state[0] == 'EVIDENCE':
            entry = state[1]
            read, baseline = {'build_sha': entry['build_sha'], 'cycle': {'window': None}, 'evidence': entry}, {'id': None, 'created': entry['completed']}
        else:
            read, baseline = state[1], state[2]
        row['baseline_age_days'] = self._age_days(baseline['created'])
        row['waiting_since'] = _stamp(baseline['created'])
        row['baseline_aging'] = row['baseline_age_days'] > self.params['max_baseline_age_days']
        if state[0] == 'EVIDENCE':
            # an entry of the evidence file is about to expire EVIDENCE_WARNING_DAYS before its limit: a green warning, the day to renew it
            row['baseline_expires_in_days'] = state[3] - row['baseline_age_days']
            row['baseline_aging'] = row['baseline_expires_in_days'] <= EVIDENCE_WARNING_DAYS
        # the basis now and at the baseline
        current = self.basis(self.sha, unit)
        before = self.basis(read['build_sha'], unit)
        row['basis'] = current
        row['baseline'] = {'run_id': baseline['id'], 'window': read['cycle']['window'], 'build_sha': read['build_sha'],
                           'basis': before}
        if state[0] == 'EVIDENCE':
            row['baseline'] = {'source': 'EVIDENCE', 'release': entry['release'], 'build_run': entry['build_run'], 'build_sha': entry['build_sha'],
                               'independent_read': entry['collector_run'], 'release_record_sha256': entry['release_record']['object_sha256'],
                               'sbom_sha256': entry['sbom']['sha256'], 'basis': before,
                               'replaces': {'code': state[2].code, **{name: state[2].data[name] for name in (
                                   'run', 'record_lost_run', 'record_lost_conclusion', 'baseline_age_days', 'retention_days', 'evidence')
                                   if name in state[2].data}, 'reason': str(state[2].data.get('reason', ''))[:200]}}
        changed = [f'{name.upper()}_CHANGED' for name in BASIS if current[name] != before[name]]
        second, key_basis = None, current
        if not changed:
            # the basis is the same: the second source decides (what the officials say is new under an unchanged commit)
            second = self.second_source(unit, row, read)
            row['necessity'] = second
            if state[0] == 'COMPLETE' and second['baseline_sbom'].get('source') == 'EVIDENCE':
                row['baseline']['sbom_evidence'] = second['baseline_sbom']['release']
            if not second['reasons']:
                row.update(decision='NO_CHANGE', code='NO_CHANGE', proves=list(PROVES) + list(PROVES_SECOND_SOURCE),
                           does_not_prove=list(DOES_NOT_PROVE) + (list(baseline_evidence.DOES_NOT_PROVE) if state[0] == 'EVIDENCE' else []))
                return row
            changed = second['reasons']
            key_basis = _second_source_basis(current, second)
        else:
            row['necessity'] = {'state': 'NOT_CONSULTED', 'reason': 'the basis of the unit already changed'}
        version = facts.fingerprint(key_basis)
        # A cycle of the unit started in this window with the same basis is a duplicate of a change of the basis. A change the second
        # source found is under the baseline: any later cycle of the unit is its newest run (in flight, open or COMPLETE, and then it
        # is the new baseline), so a cycle of the window that is not the baseline is older than the evidence and no duplicate of it.
        duplicates = self.started_in_window(unit, current) if second is None else []
        key = dedup_key(unit, key_basis, self.window)
        closed = self.hold_closures.get(unit, {})
        if closed.get('state') in (runner.D17_CLOSED, runner.MOVED_CLOSED) and (closed['window'], closed['key']) == (self.window, key):
            # An abandoned release creates no baseline. Its natural key remains consumed,
            # including when that key came from the second source.
            duplicates = sorted(set(duplicates) | {closed['cycle_run']})
        if duplicates:
            raise Stop('KEY_ALREADY_STARTED', dedup_key=key, window=self.window, runs=duplicates)
        row.update(decision='ELIGIBLE', code='ELIGIBLE', reasons=changed, dedup_key=key,
                   version=version, window=self.window, action='CYCLE', pin_update=None)
        newer = [item for item in (second or {}).get('upstream', []) if item['newer']]
        if newer:
            # The vendor is ahead of the pin of the recipe. A cycle does not move a pin (the recipe is not edited by it), so a cycle alone
            # would rebuild the same pin every window: the request to move the pin has its own key, with no window and no basis, and it is
            # the same request until the pin moves.
            pins = [{'package': item['package'], 'pinned': item['pinned'], 'available': item['available']} for item in newer]
            row['pin_update'] = {'packages': pins, 'dedup_key': pin_update_key(unit, pins)}
            if changed == ['UPSTREAM_CHANGED']:
                row.update(action='PIN_UPDATE_REQUEST', dedup_key=row['pin_update']['dedup_key'], window=None)
        return row

    # -- the approved origins and their evidence
    def _origins(self, record, holds):
        """The declaration this evaluation read and the evidence that approves its routes. A problem of the evidence file is the red HOLD
        ``ORIGINS_EVIDENCE_NOT_READ`` of the evaluation and every route unit is refused; a problem of one unit refuses that unit only
        (``ROUTE_ORIGIN_NO_EVIDENCE``), whatever the other route units are."""
        routes = sorted(unit for unit, (origin, _) in self.origins.items() if origin == route.ROTA)
        record['origins'] = {'declaration': {'path': ORIGINS_PATH, 'sha256': self.origins_sha256,
                                             'units': {unit: {'origin': origin, 'packages': sorted(packages)}
                                                       for unit, (origin, packages) in sorted(self.origins.items())}},
                             'evidence': None}
        self.evidence_errors = {}
        if not routes:
            return
        try:
            if self.origins_sha256 is None:
                raise Stop('ORIGINS_EVIDENCE_NOT_READ', path=ORIGINS_EVIDENCE_PATH, reason='the declaration file was not hashed')
            record['origins']['evidence'], self.evidence = load_origins_evidence(
                self.local[0], self.origins_sha256, routes, {unit: packages for unit, (_, packages) in self.origins.items()})
            self.evidence_errors = {unit: state['reason'] for unit, state in record['origins']['evidence']['units'].items()
                                    if state['state'] == 'HOLD'}
        except Exception as error:   # a Stop says why; any other defect is told by its type, never decided on
            stop = error if isinstance(error, Stop) else Stop('ORIGINS_EVIDENCE_NOT_READ', path=ORIGINS_EVIDENCE_PATH,
                                                              reason=type(error).__name__)
            record['origins']['evidence'] = {'state': 'HOLD', 'code': stop.code, **stop.data}
            holds.append({'unit': None, 'code': stop.code})

    # -- the whole evaluation
    def admitted(self):
        """The admission of this scheduled run, read again before the catalog: the name of the slot of the trigger lists
        exactly the artifact this attempt uploaded. Another admission of the slot (two runs at once), a slot that moved since the
        admission (the clock crossed into the next slot) or a listing not read to its end is a HOLD, and nothing is evaluated."""
        slot = slot_of(self.context, self.now)
        name = admission_name(slot)
        expected = self.admission
        gate = {'slot': _stamp(slot), 'slot_key': slot_key(slot), 'cron': self.context['cron'], 'name': name,
                'artifact_id': expected['artifact_id'], 'artifact_sha256': expected['artifact_sha256'],
                'admission_reads': expected['reads']}
        state, rows = adapter._listing(self.reader, f'/repos/{self.repository}/actions/artifacts', {'name': name}, 'artifacts')
        if state != 'OK':
            return {'state': 'HOLD', 'code': 'SCHEDULE_ADMISSION_NOT_READ', 'reason': f'the admissions of the slot: {rows}', **gate}
        if len(rows) != 1:
            return {'state': 'HOLD', 'code': 'SCHEDULE_ADMISSION_AMBIGUOUS', 'admissions': [row['id'] for row in rows],
                    'reason': f'{len(rows)} admissions of the slot, exactly the one of this attempt expected', **gate}
        row, = rows
        origin = adapter._object(row.get('workflow_run'))
        if row['id'] != expected['artifact_id'] or row.get('name') != name \
                or row.get('digest') != 'sha256:' + expected['artifact_sha256'] or row.get('expired') is not False \
                or origin.get('id') != int(self.context['run_id']) or origin.get('head_sha') != self.sha \
                or origin.get('head_branch') != adapter.ADMITTED_REF:
            return {'state': 'HOLD', 'code': 'SCHEDULE_ADMISSION_AMBIGUOUS', 'admissions': [row['id']],
                    'reason': 'the admission of the slot is not the one this attempt uploaded', **gate}
        return {'state': 'ADMITTED', 'code': None, **gate}

    def run(self):
        record = new_record(self.context, self.sha, self.now, self.params)
        record['scope'] = self._scope()
        if self.admission is not None:
            record['admission'] = self.admitted()
            if record['admission']['state'] != 'ADMITTED':   # nothing of the catalog is read
                code = record['admission']['code']
                record['gates']['stop'] = {'state': 'HOLD', 'code': code, 'reason': record['admission']['reason']}
                _hand_hold(record, self.params, code, getattr(self.reader, 'made', None))
                return record
        holds = []                                   # the checks of the evaluation that hold every ELIGIBLE unit
        table = None                                 # the known structural pairs, or None when the table is not readable
        try:
            record['structural_table'], table = load_structural(self.local[0])
        except Stop as stop:
            record['structural_table'] = {'state': 'HOLD', 'code': stop.code, **stop.data}
            holds.append({'unit': None, 'code': stop.code})
        self._origins(record, holds)
        try:
            self._evaluate(record, holds)
        except (Stop, Exception) as error:           # the evaluation stops: every unit is HOLD with this code
            stop = error if isinstance(error, Stop) else Stop('EVALUATION_ERROR', error=type(error).__name__)
            holds.append({'unit': None, 'code': stop.code})
            record['gates']['stop'] = {'state': 'HOLD', 'code': stop.code, **stop.data}
            record['units'] = [dict(unit=name, decision='HOLD', code=stop.code, reasons=[], dedup_key=None,
                                    data=dict(stop.data)) for name in self._names()]
        if self.deadline is not None and self.deadline.hit:
            self._expired(record, holds)
        record['baselines'] = self._baselines_record()
        if self.hold_closures:
            record['hold_closures'] = dict(self.hold_closures)
        record['budget']['requests'] = {'made': getattr(self.reader, 'made', None), 'limit': self.params['max_requests']}
        decided = 'stop' not in record['gates'] and not (self.deadline is not None and self.deadline.hit) \
            and not getattr(self.reader, 'exceeded', False)
        record['verdict'] = self._verdict(record['units'], holds, table, decided, record['baselines'], left_out=self.left_out())
        return record

    def _expired(self, record, holds):
        """The deadline was reached while the evaluation read: what was not decided is HOLD, the record says why.

        A unit that is already HOLD keeps its own code and data. Every other unit (a NO_CHANGE or an ELIGIBLE one) was
        decided by an evaluation that did not finish, and is not trusted: the same rule as the limit of requests.
        """
        holds.append({'unit': None, 'code': 'EVALUATION_DEADLINE'})
        record['gates']['deadline'] = {'state': 'HOLD', 'code': 'EVALUATION_DEADLINE', 'seconds': self.deadline.seconds,
                                       'elapsed_seconds': self.deadline.elapsed()}
        for unit in record['units']:
            if unit['decision'] != 'HOLD':
                unit.update(decision='HOLD', code='EVALUATION_DEADLINE', reasons=[], dedup_key=None, data={})

    def _names(self):
        names = self.requested if self.requested else [name for name, _ in self.catalog]
        return [name for name in names if name not in self.left_out()]

    def left_out(self):
        return frozenset(unit for unit, entry in self.declared.items() if entry['state'] in OUT_OF_SCOPE_STATES)

    def _scope(self):
        """What the evaluation declares and why: every unit of the table with its state, reason and reference, whatever the catalog says."""
        return {'version': SCOPE_VERSION, 'declared': [{'unit': unit, 'state': entry['state'], 'reference': entry['reference'], 'reason': entry['reason']}
                                                       for unit, entry in sorted(self.declared.items())]}

    def _consumed_cycle(self, unit):
        """Prove the existing child before withholding a slot from its natural key."""
        key = unit['dedup_key']
        matches = []
        for row in self.cycle_rows():
            if row['created'] < self.window_start:
                continue
            title = runner.CYCLE_TITLE.fullmatch(' '.join(row['display_title'].split()))
            if title[4] and title[4].endswith('.' + key):
                matches.append((row, title[4]))
        if not matches:
            return None
        if len(matches) != 1:
            raise Stop('CYCLE_KEY_HISTORY_NOT_READ', unit=unit['unit'], reason='ambiguous children for the cycle key')
        row, token = matches[0]
        run = row['id']
        if (row['status'], row['run_attempt'], row['resume'], row['units']) != ('completed', 1, None, [unit['unit']]) \
                or row['conclusion'] not in ('success', 'failure') or row['created'] > self.now:
            raise Stop('CYCLE_KEY_HISTORY_NOT_READ', run=run, reason='the child is not a terminal first attempt')

        def artifact_zip(repository, artifact):
            if isinstance(self.reader, CountingReader):
                self.reader.charge(2)
            return self.fetcher.artifact_zip(repository, artifact)

        fetcher = SimpleNamespace(artifact_zip=artifact_zip)
        kind, facts = self.record_of(row, fetcher=fetcher)
        if kind not in ('COMPLETE', 'REFUSAL') or (kind == 'REFUSAL' and facts['code'] not in ('GOVERNED_ADMISSION_REFUSED', REFUSED_BEFORE_DISPATCH)):
            raise Stop('CYCLE_KEY_HISTORY_NOT_READ', run=run, reason='the child has no admitted terminal disposition')
        if facts.get('confirmed_decision') != token:
            try:
                runner.historical_schedule_intent(self.reader, fetcher, token, row['head_sha'], row['units'], run, 1,
                                                  conclusion=row['conclusion'])
            except (runner.Hold, runner.Refused, OSError, ValueError, HTTPException, KeyError, TypeError) as error:
                raise Stop('CYCLE_KEY_HISTORY_NOT_READ', run=run, reason='the child and parent receipt did not authenticate') from error
        return {'run': run, 'attempt': 1, 'key': key, 'window': unit['window']}

    def _evaluate(self, record, holds):
        if self.input_error:
            raise Stop('INPUT_INVALID', reason=self.input_error)
        try:
            self.catalog = catalog_unit.catalog(self.ask)
        except catalog_unit.Refused as refusal:
            raise Stop('CATALOG_NOT_READ', reason=str(refusal)[:200]) from refusal
        names = self._names()
        record['budget']['units'] = {'requested': len(names), 'limit': self.params['max_units']}
        if len(names) > self.params['max_units']:
            raise Stop('BUDGET_UNITS', requested=len(names), limit=self.params['max_units'])
        head = self.develop()
        record['gates']['develop'] = head
        if head['state'] != 'OK':
            raise Stop(head['code'], **{key: value for key, value in head.items() if key not in ('state', 'code')})
        known = dict(self.catalog)
        for name in names:
            if name in known:
                try:
                    if catalog_unit.members_of(self.ask, name) != known[name]:
                        raise Stop('CATALOG_NOT_READ', reason='list and validate disagree')
                except catalog_unit.Refused as refusal:
                    raise Stop('CATALOG_NOT_READ', reason=str(refusal)[:200]) from refusal
        deferrals = []                  # gates that only postpone a start (a run is alive): not a failure
        for name, gate in (('ci', self.ci), ('active_runs', self.active_runs), ('schedule', self.schedule)):
            record['gates'][name] = gate()
            if record['gates'][name]['state'] == 'DEFERRED':
                deferrals.append(record['gates'][name]['code'])
            elif record['gates'][name]['state'] != 'OK':
                holds.append({'unit': None, 'code': record['gates'][name]['code']})
        record['schedule'] = record['gates'].pop('schedule')
        # the budget of cycle runs in the last day: one listing, no download
        try:
            rows = self.cycle_rows()
            count = len([row for row in rows if row['created'] >= self.now - DAY_SECONDS])
            record['budget']['cycle_runs_per_day'] = {'count': count, 'limit': self.params['max_cycle_runs_per_day']}
            if count >= self.params['max_cycle_runs_per_day']:
                holds.append({'unit': None, 'code': 'BUDGET_CYCLE_RUNS'})
        except Stop:
            record['budget']['cycle_runs_per_day'] = {'count': None, 'limit': self.params['max_cycle_runs_per_day']}
        units = []
        for name in names:
            if name not in known:
                units.append({'unit': name, 'decision': 'HOLD', 'code': 'UNIT_NOT_IN_CATALOG', 'reasons': [],
                              'dedup_key': None, 'data': {}})
            else:
                units.append(self.decide(name))
        blockers = [hold['code'] for hold in holds if hold['unit'] is None]
        selected = 0
        # the slots go to the units that have waited longest (the oldest baseline first, the name breaks a tie), so no unit starves
        for unit in sorted((item for item in units if item['decision'] == 'ELIGIBLE'),
                           key=lambda item: (item.get('waiting_since') or '', item['unit'])):
            if blockers:
                unit.update(decision='HOLD', code=blockers[0], data={'blockers': list(blockers)}, reasons=[], dedup_key=None)
            elif unit['unit'] in SUPPORT_DEFERRED:
                unit.update(decision='DEFERRED', code='SUPPORT_DECISION_PENDING', action=None, pin_update=None, dedup_key=None,
                            data={'reference': SUPPORT_DEFERRED[unit['unit']], 'would_be_eligible_for': list(unit['reasons'])}, reasons=[])
            elif unit.get('action') == 'PIN_UPDATE_REQUEST':
                continue          # a request to move a pin starts no cycle: it takes no active-unit slot and waits for no run in flight
            elif deferrals:   # a run is alive in the destination: this unit would start, later; nothing is dispatched now
                unit.update(decision='DEFERRED', code=deferrals[0], reasons=[], dedup_key=None,
                            data={'deferrals': list(deferrals), 'would_be_eligible_for': list(unit['reasons'])})
            elif selected >= self.params['max_active_units']:
                # no slot left: the unit waits for the next evaluation (a green deferral, not a failure); nothing is dispatched for it now
                unit.update(decision='DEFERRED', code='BUDGET_ACTIVE_UNITS', reasons=[], dedup_key=None,
                            data={'limit': self.params['max_active_units'], 'would_be_eligible_for': list(unit['reasons']),
                                  'waiting_since': unit.get('waiting_since')})
            else:
                try:
                    consumption = self._consumed_cycle(unit)
                except (Stop, BudgetExceeded) as error:
                    if isinstance(error, BudgetExceeded) or getattr(self.reader, 'exceeded', False):
                        raise Stop('BUDGET_REQUESTS') from error
                    raise
                if consumption is None:
                    selected += 1
                else:
                    unit.update(decision='DEFERRED', code='KEY_CONSUMED_TODAY', reasons=[], dedup_key=None,
                                data={'consumed': consumption, 'would_be_eligible_for': list(unit['reasons'])})
        if getattr(self.reader, 'exceeded', False):
            holds.append({'unit': None, 'code': 'BUDGET_REQUESTS'})
            for unit in units:
                if unit['decision'] != 'HOLD':
                    unit.update(decision='HOLD', code='BUDGET_REQUESTS', reasons=[], dedup_key=None, data={})
        record['budget']['active_units'] = {'selected': selected, 'limit': self.params['max_active_units']}
        record['units'] = units

    @staticmethod
    def _verdict(units, holds, table=None, decided=True, baselines=None, left_out=frozenset()):
        """The verdict of the evaluation. Three kinds of outcome are kept apart and written down:

        * ``eligible``: the units a cycle is needed for. Under a HOLD verdict they are named but are not actionable
          (``eligible_not_actionable``): the mutable path of 3c-3 acts only when the verdict's decision is ELIGIBLE;
        * ``deferred``: the units with a known reason to wait, including a consumed cycle key;
        * ``structural``: the HOLDs whose code is in ``STRUCTURAL_CODES`` (known, closed, informative only);
        * ``indeterminate``: every other HOLD, of a unit or of the evaluation (an unread answer, an ambiguous history, a
          moved ``develop``, a CI that is not green, a budget that ran out, ...).

        Any indeterminate HOLD makes the verdict HOLD (exit 3, a red run), whatever else was decided: a failure that is
        not known is never hidden by a green run. Without one, an ELIGIBLE unit makes it ELIGIBLE; a deferred unit makes it
        DEFERRED (a run in flight is the normal state of a clock that starts cycles); structural blocks alone make it
        STRUCTURAL_ONLY; and NO_CHANGE is only ever the proven case of every unit unchanged.
        """
        counts = {name: len([unit for unit in units if unit['decision'] == name]) for name in DECISIONS}
        failed = [{'unit': unit['unit'], 'code': unit['code']} for unit in units if unit['decision'] == 'HOLD']
        failed += [{'unit': None, 'code': hold['code']} for hold in holds if hold['unit'] is None]
        ready = [unit for unit in units if unit['decision'] == 'ELIGIBLE']
        eligible = [unit['unit'] for unit in ready if unit.get('action', 'CYCLE') == 'CYCLE']
        pin_updates = [{'unit': unit['unit'], 'action': unit['action'], **unit['pin_update']} for unit in ready if unit.get('pin_update')]
        deferred = [{'unit': unit['unit'], 'code': unit['code'], **{name: unit['data'][name] for name in ('run', 'age_minutes')
                                                                  if name in unit.get('data', {})}}
                    for unit in units if unit['decision'] == 'DEFERRED']
        structural, indeterminate = [], []
        for hold in failed:
            if hold['unit'] is None or hold['code'] not in STRUCTURAL_CODES:
                indeterminate.append(hold)
            elif table is not None and (hold['unit'], hold['code']) in table:
                structural.append(hold)
            else:   # a structural code for a unit the table does not know: nobody has seen this pair yet
                indeterminate.append({'unit': hold['unit'], 'code': 'STRUCTURAL_PAIR_UNKNOWN', 'pair_code': hold['code']})
        names = {unit['unit']: unit for unit in units}
        evidence = (baselines or {}).get('units') or {}      # the entries of the evidence file the evaluation read, whatever the unit did with them
        cleared, not_evaluated = [], []
        for unit, code in sorted(table or ()):
            if unit in left_out:
                continue      # out of the scope (``scope`` of the record lists it): its pair is neither evaluated nor "not evaluated"
            if unit not in names:
                not_evaluated.append({'unit': unit, 'code': code})
            elif code == 'BASELINE_EXPIRED' and (unit in evidence or (names[unit].get('baseline') or {}).get('source') == 'EVIDENCE'):
                continue      # the standing pair of a unit that has an entry of the evidence file: armed for the day the entry expires, whatever
                              # state the unit is in today (in flight, decided by a record, expired): not stale, and never cleared
            elif decided and (names[unit]['decision'] != 'HOLD' or (names[unit]['code'] in STRUCTURAL_CODES and names[unit]['code'] != code)):
                # the unit went past the block, or is blocked by another structural block (its next, real one): informed, not an
                # error; the pair of the block it is in now has its own line in the table (or is the red STRUCTURAL_PAIR_UNKNOWN)
                cleared.append({'unit': unit, 'code': code, 'now': names[unit]['decision'], 'now_code': names[unit]['code']})
        if not units and not indeterminate:
            indeterminate.append({'unit': None, 'code': 'NO_UNITS'})
        if indeterminate:
            decision = 'HOLD'
        elif ready:
            decision = 'ELIGIBLE'
        elif deferred:
            decision = 'DEFERRED'
        elif structural:
            decision = 'STRUCTURAL_ONLY'
        else:
            decision = 'NO_CHANGE'
        # an entry of the baseline evidence that expired: the unit is undecided until it is renewed, and the log says it in every run. The age of the
        # entry is not the decision about the cycle: a unit with a cycle in flight, an open HOLD, or another HOLD of the evaluation has an entry that
        # is just as old, so the entry the evaluation read (``baselines``) is listed for every unit evaluated, except the one a readable record decided
        limit = (baselines or {}).get('effective_max_age_days')
        expired, aging = [], []
        for unit in units:
            entry = evidence.get(unit['unit'])
            decided_by_record = bool(unit.get('baseline')) and unit['baseline'].get('source') != 'EVIDENCE'
            if unit['decision'] == 'HOLD' and unit['code'] == 'BASELINE_EXPIRED' and unit.get('data', {}).get('source') == 'EVIDENCE':
                expired.append({'unit': unit['unit'], 'release': unit['data'].get('release'), 'baseline_age_days': unit['data'].get('baseline_age_days'),
                                'max_age_days': unit['data'].get('max_age_days')})
            elif unit.get('baseline_aging') and 'baseline_expires_in_days' in unit:
                aging.append({'unit': unit['unit'], 'baseline_age_days': unit['baseline_age_days'], 'source': 'EVIDENCE',
                              'expires_in_days': unit['baseline_expires_in_days']})
            elif unit.get('baseline_aging'):
                aging.append({'unit': unit['unit'], 'baseline_age_days': unit['baseline_age_days']})
            elif entry is not None and entry.get('state') in ('EXPIRED', 'USED', 'VALID') and not decided_by_record and isinstance(limit, int):
                if entry['state'] == 'EXPIRED':
                    expired.append({'unit': unit['unit'], 'release': entry.get('release'), 'baseline_age_days': entry.get('age_days'), 'max_age_days': limit})
                elif limit - entry['age_days'] <= EVIDENCE_WARNING_DAYS:
                    aging.append({'unit': unit['unit'], 'baseline_age_days': entry['age_days'], 'source': 'EVIDENCE', 'expires_in_days': limit - entry['age_days']})
        return {'decision': decision, 'counts': counts, 'holds': failed, 'eligible': eligible,
                'eligible_not_actionable': list(eligible) if decision == 'HOLD' else [], 'pin_updates': pin_updates,
                'pin_updates_not_actionable': list(pin_updates) if decision == 'HOLD' else [], 'deferred': deferred,
                'structural': structural,
                'indeterminate': indeterminate, 'structural_codes': list(STRUCTURAL_CODES), 'structural_cleared': cleared,
                'structural_not_evaluated': not_evaluated, 'baselines_aging': aging, 'baselines_expired': expired,
                'does_not_prove': list(VERDICT_DOES_NOT_PROVE)}


# ---- command line ------------------------------------------------------------------------------------

def _units(text):
    """The units asked for: empty is the whole catalog; a name out of form, a repeat or too many is Refused."""
    names = text.split(' ') if text else []
    if text != text.strip() or any(UNIT.fullmatch(name) is None for name in names) \
            or len(set(names)) != len(names):
        raise Refused('units must be unit ids separated by single spaces, each once')
    return names


def write_record(record, folder):
    path = Path(folder) / 'cycle-schedule-decision.json'
    temporary = path.with_name(path.name + '.tmp')
    temporary.write_text(adapter.canonical(record) + '\n', encoding='utf-8')
    os.replace(temporary, path)


def _summary(record, environ):
    path = environ.get('GITHUB_STEP_SUMMARY')
    if not path:
        return
    lines = [f"## Cycle schedule evaluation: {record['verdict']['decision']}", '',
             f"trigger: {record['trigger']['event']}" + (f" ({record['trigger']['cron']})" if record['trigger']['cron'] else ''), '']
    lines += [f"- {unit['unit']}: {unit['decision']} {unit['code']}" + (f" ({unit['action']})" if unit.get('action') else '')
              for unit in record['units']]
    for item in record['verdict'].get('pin_updates', []):
        lines.append(f"- {item['unit']}: {item['action']}, pin update, " + ', '.join(
            f"{pin['package']} {pin['pinned']} -> {pin['available']}" for pin in item['packages']))
    for unit, incident in record.get('hold_closures', {}).items():
        detail = incident.get('code') or incident['readback']['check'] + '=PASSED'
        lines.append(f"- {unit}: {incident['state']} ({detail}), cycle {incident['cycle_run']}, release {incident['release']}")
    lines += [f"- evaluation: HOLD {hold['code']}" for hold in record['verdict']['holds'] if hold['unit'] is None]
    if record['verdict']['decision'] == 'DEFERRED':
        lines += ['', 'The next evaluation will reconsider the deferred units listed above.']
    if record['verdict']['decision'] == 'STRUCTURAL_ONLY':
        lines += ['', 'Green on purpose: no unit is ELIGIBLE and the only HOLDs are the known structural blocks above '
                      f"({', '.join(STRUCTURAL_CODES)}). This is not NO_CHANGE for those units."]
    with open(path, 'a', encoding='utf-8') as stream:
        stream.write('\n'.join(lines) + '\n')


def _baseline_warnings(verdict, params):
    """The green annotations about the age of a baseline. They are said in every run, whatever else the verdict is: a HOLD of another cause (a unit
    stuck, a CI that is not green, a deadline) does not hide that an entry of the evidence is expired or about to expire."""
    records_aging = [item for item in verdict['baselines_aging'] if item.get('source') != 'EVIDENCE']
    evidence_aging = [item for item in verdict['baselines_aging'] if item.get('source') == 'EVIDENCE']
    if records_aging:
        print(f"::warning::baseline older than {params['max_baseline_age_days']} days (the record expires at "
              f"{RETENTION_DAYS}): " + ', '.join(f"{item['unit']} {item['baseline_age_days']}d" for item in records_aging),
              flush=True)
    if verdict['baselines_expired']:
        print('::warning::baseline evidence EXPIRED, the unit is undecided until it is renewed (an independent read of the unit and the offline producer): '
              + ', '.join(f"{item['unit']} {item['baseline_age_days']}d (limit {item['max_age_days']}d)" for item in verdict['baselines_expired']), flush=True)
    if evidence_aging:
        print('::warning::baseline evidence about to expire, renew it (an independent read of the unit and the offline producer): '
              + ', '.join(f"{item['unit']} {item['baseline_age_days']}d, {item['expires_in_days']}d left" for item in evidence_aging), flush=True)


def main(argv=None, environ=None, *, reader=None, fetcher=None, ask=None, clock=time.time, source=None, verifiers=None, sleep=None):
    environ = os.environ if environ is None else environ
    parser = argparse.ArgumentParser(prog='cycle_schedule.py', description=__doc__.split('\n')[0])
    commands = parser.add_subparsers(dest='command', required=True)
    evaluate = commands.add_parser('evaluate')
    evaluate.add_argument('--mode', required=True)
    evaluate.add_argument('--sha', required=True)
    evaluate.add_argument('--units', default='')
    evaluate.add_argument('--cli', required=True)
    evaluate.add_argument('--workflows', required=True)
    evaluate.add_argument('--root', required=True)
    evaluate.add_argument('--out-dir', required=True)
    evaluate.add_argument('--origins', default=None, help='the declaration of the origin of the runtime (route_select)')
    evaluate.add_argument('--expected-interval-minutes', type=int, default=DEFAULT_INTERVAL_MINUTES)
    evaluate.add_argument('--window-hours', type=int, default=DEFAULT_WINDOW_HOURS)
    evaluate.add_argument('--max-units', type=int, default=DEFAULT_MAX_UNITS)
    evaluate.add_argument('--max-cycle-runs-per-day', type=int, default=DEFAULT_MAX_CYCLE_RUNS)
    evaluate.add_argument('--max-requests', type=int, default=DEFAULT_MAX_REQUESTS)
    evaluate.add_argument('--deadline-seconds', type=int, default=DEFAULT_DEADLINE_SECONDS,
                          help='the clock deadline of the whole evaluation: the record is written (HOLD) before the step times out')
    evaluate.add_argument('--max-baseline-age-days', type=int, default=DEFAULT_MAX_BASELINE_AGE_DAYS,
                          help='a baseline older than this is flagged in the record (records are kept 90 days)')
    evaluate.add_argument('--max-in-flight-minutes', type=int, default=DEFAULT_MAX_IN_FLIGHT_MINUTES,
                          help='a run in flight older than this is a red HOLD (CYCLE_STUCK); younger, the unit is DEFERRED')
    evaluate.add_argument('--max-active-units', type=int, default=retry.DEFAULT_LIMITS.max_active_units)
    evaluate.add_argument('--admission-artifact-id', type=int, default=None,
                          help='a scheduled run: the admission of its slot that the step admit wrote and the workflow uploaded')
    evaluate.add_argument('--admission-artifact-sha256', default=None)
    evaluate.add_argument('--admission-reads', type=int, default=None, help='the reads of the admission, counted in the limit')
    admission = commands.add_parser('admit', help='admit a scheduled run to its logical slot, before the catalog is read')
    admission.add_argument('--sha', required=True)
    admission.add_argument('--out-dir', required=True, help='where the receipt of the admission or of the duplicate is written')
    admission.add_argument('--record-dir', required=True, help='where the decision record of a HOLD is written')
    arguments = parser.parse_args(argv)
    if arguments.command == 'admit':
        return admit(arguments, environ, reader, clock, fetcher)
    try:
        params = parameters(arguments)
        context = read_context(environ, arguments.sha)
        scheduled_arguments(context, arguments, params)
        admitted = admission_arguments(context, arguments)
        names, input_error = [], None
        try:
            names = _units(arguments.units)
        except Refused as error:   # the units are data of the evaluation: the record says it, as a HOLD
            input_error = str(error)
        origins, origins_sha256 = {}, None
        if arguments.origins is not None:
            try:   # the file is read once: the bytes that are parsed are the bytes that are hashed
                raw = route.read_declaration(Path(arguments.origins))
                origins, origins_sha256 = route.parse_declaration(raw), hashlib.sha256(raw).hexdigest()
            except route.Refused as refusal:
                raise Refused(f'the origin declaration is refused: {refusal}') from refusal
            except OSError as error:
                raise Refused(f'the origin declaration was not read: {type(error).__name__}') from error
        out_dir = Path(arguments.out_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
    except Refused as error:
        print(f'::error::the evaluation is refused: {error}', file=sys.stderr)
        return 2
    deadline = Deadline(clock, params['deadline_seconds'])
    now = int(deadline.started)
    try:   # whatever happens to the evaluation, a record is written: an error is not swallowed, it is the record
        counted = CountingReader(reader if reader is not None else runner.RateReader(), params['max_requests'], deadline)
        counted.made = admitted['reads'] if admitted is not None else 0   # the reads of the admission are in the limit
        evaluation = Evaluation(
            admission=admitted,
            sha=arguments.sha, context=context, params=params, units=names, reader=counted,
            external=ExternalReader(source if source is not None else necessity.HttpSource(), counted, deadline), clock=clock,
            verifiers=verifiers,
            fetcher=DeadlineFetcher(fetcher if fetcher is not None else runner.HttpFetcher(), deadline),
            ask=deadline_ask(ask if ask is not None else catalog_unit.ask_cli(arguments.cli), deadline),
            workflows=arguments.workflows, root=arguments.root, now=now, origins=origins,
            origins_sha256=origins_sha256, input_error=input_error, deadline=deadline, sleep=sleep)
        record = evaluation.run()
    except Exception as error:
        traceback.print_exc()
        print(f'::error::unexpected error in the evaluation: {type(error).__name__}', file=sys.stderr)
        record = unexpected_record(context, arguments.sha, now, params, error, deadline)
    write_record(record, out_dir)
    _summary(record, environ)
    verdict = record['verdict']
    print(f"cycle schedule evaluation: {verdict['decision']} {verdict['counts']}", flush=True)
    trigger, state = record['trigger'], record['schedule'] or {}
    if trigger['late_start']:
        print(f"::warning::the scheduled evaluation started {trigger['start_delay_seconds']} s after its slot "
              f"{trigger['scheduled_slot']} (limit {LATE_START_SECONDS} s)", flush=True)
    if state.get('missed_slots'):
        print(f"::warning::{state['missed_slots']} scheduled slot(s) passed since the last concluded evaluation", flush=True)
    if verdict['decision'] == 'HOLD':
        _baseline_warnings(verdict, params)       # the HOLD is another cause: the expiry of an entry is still said, before the error
        print('::error::evaluation HOLD: ' + ', '.join(sorted({
            hold['code'] if 'pair_code' not in hold else f"{hold['code']} ({hold['unit']} {hold['pair_code']})"
            for hold in verdict['indeterminate']})), file=sys.stderr)
        return 3
    waiting = [item for item in verdict['deferred'] if item['code'] == 'BUDGET_ACTIVE_UNITS']
    support = [item['unit'] for item in verdict['deferred'] if item['code'] == 'SUPPORT_DECISION_PENDING']
    consumed = [item['unit'] for item in verdict['deferred'] if item['code'] == 'KEY_CONSUMED_TODAY']
    running = [item for item in verdict['deferred'] if item['code'] not in (
        'BUDGET_ACTIVE_UNITS', 'SUPPORT_DECISION_PENDING', 'KEY_CONSUMED_TODAY')]
    if support:
        print('::notice::automatic action awaits the Owner support decision: ' + ', '.join(sorted(support)), flush=True)
    if consumed:
        print('::notice::deferred, the cycle key was already consumed today: ' + ', '.join(sorted(consumed)), flush=True)
    if running:
        print('::notice::deferred, a run is in flight: ' + ', '.join(
            sorted(f"{item['unit']} {item['code']}" for item in running)), flush=True)
    if waiting:
        print('::notice::deferred, no active-unit slot left (the oldest baseline goes first): ' + ', '.join(
            sorted(item['unit'] for item in waiting)), flush=True)
    if verdict['structural']:
        print('::notice::structural blocks, no effect: ' + ', '.join(
            sorted(f"{hold['unit']} {hold['code']}" for hold in verdict['structural'])), flush=True)
    if verdict['structural_cleared']:
        print('::notice::structural block cleared, remove the pair from ' + STRUCTURAL_PATH + ': ' + ', '.join(
            sorted(f"{item['unit']} {item['code']} -> {item['now']} {item['now_code']}" for item in verdict['structural_cleared'])),
              flush=True)
    _baseline_warnings(verdict, params)
    return 0


if __name__ == '__main__':
    sys.exit(main())
