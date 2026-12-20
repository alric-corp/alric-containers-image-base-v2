"""Offline tests of pipeline/scripts/cycle_schedule.py (#179 cut 3c-1, #239), outside the CI discovery.

What is proven here, and how:

* the decision per unit (NO_CHANGE, ELIGIBLE, HOLD) over a simulated GitHub that answers GET only. The cycle
  runs, the cycle records and the push CI of the head are REAL answers of the service (``REAL``: the seven cycle
  runs of ``cycle-dev.yml`` of 2026-11-23/24, among them 45293993948 (HOLD) and its resume 45295882505
  (COMPLETE), the refusals 45296153695 and 45296244455, and the records of their artifacts; the push CI run of the
  head ``d307ee53``). The contents of the repository at a commit are the real files of this checkout, with the
  changes a test makes at the baseline commit, so the facts are the real ``cycle_facts`` facts;
* every HOLD has its own code and a test; a gate of the evaluation holds an ELIGIBLE unit and leaves NO_CHANGE;
* the evaluator never writes: its reader and its fetcher have no write method, the module does not name a
  transport that writes, and the only file it makes is the record;
* the command line: exit codes, the refused mode, the record.

What is not proven: the real HTTP reader against the real service (its GET paths were exercised by hand against
the real service, read only), and what a later increment does with ELIGIBLE. No network, no AWS, no dispatch.

Run from the repository root:
    <python> -m unittest discover -s build_tests -t build_tests -p 'test_cycle_schedule.py' -v
CYCLE_SCHEDULE_SOURCE replaces the evaluator under test (the mutants script uses it).
"""
import ast
import base64
import calendar
import contextlib
import copy
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import shutil
import tempfile
import threading
import time
import types
import unittest
import unittest.mock
import zipfile

ROOT = Path(__file__).resolve().parents[1]
import support_signed_index as signed
SCRIPT = Path(os.environ.get('CYCLE_SCHEDULE_SOURCE', ROOT / 'pipeline/scripts/cycle_schedule.py'))
spec = importlib.util.spec_from_file_location('cycle_schedule', SCRIPT)
schedule = importlib.util.module_from_spec(spec)
spec.loader.exec_module(schedule)
runner, adapter, facts, route = schedule.runner, schedule.adapter, schedule.facts, schedule.route
# F1 of #31: the evaluator leaves the units with a declared state out of scope (``schedule.DECLARED_STATES``) out of its rows. This module has its own copy of the
# evaluator, so the table is emptied here: every test below is the evaluator of a unit with no declared withdrawal, whose rules did not change, and
# go1-25 is one more such unit in them. setUpModule empties the table and tearDownModule restores it, so the table is empty only while the tests of
# this module run; WithdrawnScopeTests puts the declared table back, for its own tests only.
DECLARED = {unit: dict(entry) for unit, entry in schedule.DECLARED_STATES.items()}
_classifier_spec = importlib.util.spec_from_file_location('cycle_classifier_of_the_scope', ROOT / 'tools/cycle_classifier/classify.py')
classifier = importlib.util.module_from_spec(_classifier_spec)
_classifier_spec.loader.exec_module(classifier)
# The tests sign their Wolfi index with a throwaway key (support_signed_index), so the evaluator reads the public half of it from
# here; the constant of the real key is pinned by test_cycle_necessity and the real index was verified by the local evaluation.
REAL_WOLFI_KEY_PATH = schedule.necessity.WOLFI_KEY_PATH
schedule.necessity.WOLFI_KEY_PATH = 'build_tests/test_keys/wolfi-signing.rsa.pub'

R = schedule.REPOSITORY
HEAD = 'd307ee53686dac7b52a50ea2ef980f77bc842f88'      # the real head of develop of the proofs
NEW = 'e' * 40                                          # a head that has the same files as the checkout
OLD = 'a' * 40                                          # a baseline commit the tests give contents to
RUN = '900000001'
NOW = calendar.timegm(time.strptime('2026-11-24T00:40:00', '%Y-%m-%dT%H:%M:%S'))
# The units are the ones of the catalog of the installed package (the same checkout in CI), never a list written here: a new family
# in the catalog does not edit this file (D60 section 4). What a new unit needs is told by CatalogGrowthTests.
from distroless_factory.catalog.units import canonical_units
UNITS = tuple(unit.runtime for unit in canonical_units())
CATALOG = tuple((unit, (unit, unit + '-dev')) for unit in UNITS)

ORIGINAL_READER = schedule.facts._reader


def whole_catalog_policy(path, data):
    """F1 of #31: go1-25 has a declared withdrawal and no entry in the real policy, and this evaluator still decides every unit of the
    catalog, so the entry is put back where it would be; the tree is read as it is only by the tests of the withdrawal."""
    if path != 'policies/promotion/DEV.json' or data is None:
        return data
    document = json.loads(data)
    if all(item['unit'] != 'go1-25' for item in document['units']):
        document['units'].insert(1, {'unit': 'go1-25', 'members': ['go1-25', 'go1-25-dev']})
    return json.dumps(document).encode()


def tree_reader():
    """The reader of this checkout, with the policy of ``whole_catalog_policy``."""
    base = ORIGINAL_READER(ROOT)
    return lambda path: whole_catalog_policy(path, base(path))


def setUpModule():
    schedule.DECLARED_STATES.clear()


def tearDownModule():
    schedule.DECLARED_STATES.clear()
    schedule.DECLARED_STATES.update(DECLARED)


def real_reader():
    """The reader of this checkout with the file of the baseline evidence **empty**: the tests of the evaluator do not depend on the real
    entries of ``pipeline/cycle-baselines.json`` (a unit baselined by evidence there is not a unit with no baseline here). What the repository
    carries is told by RepositoryBaselineTests, with its own evaluation of the real tree."""
    base = tree_reader()
    empty = json.dumps({'schema_version': 1, 'kind': 'cycle-baselines', 'max_age_days': 80, 'baselines': []}).encode()

    def read(path):
        if path == schedule.baseline_evidence.PATH:
            return empty
        data = base(path)
        if path != schedule.STRUCTURAL_PATH or data is None:
            return data
        document = json.loads(data)
        # with the evidence hidden the units have no baseline again: the table as it was before them (the standing expiry pair out, NO_BASELINE in)
        document['pairs'] = [pair for pair in document['pairs'] if not (pair['unit'] in EVIDENCE_UNITS and pair['code'] == 'BASELINE_EXPIRED')]
        known = {(pair['unit'], pair['code']) for pair in document['pairs']}
        for unit in EVIDENCE_UNITS:
            if unit != 'python3-13' and (unit, 'NO_BASELINE') not in known:
                document['pairs'].append({'unit': unit, 'code': 'NO_BASELINE', 'reason': 'a unit whose baseline evidence this reader hides'})
        document['pairs'].sort(key=lambda pair: (pair['unit'], pair['code']))
        return json.dumps(document, indent=2).encode('utf-8')
    return read

WORKFLOWS = ROOT / '.github/workflows'
CONTEXT = {'event': 'workflow_dispatch', 'repository': R, 'ref': 'refs/heads/develop', 'sha': HEAD,
           'workflow_ref': f'{R}/.github/workflows/cycle-schedule.yml@refs/heads/develop', 'run_id': RUN, 'attempt': '1'}
ORIGINS_FILE = ROOT / schedule.ORIGINS_PATH                  # the approved origins of the repository (#239, D59 section 7)
ORIGINS_ARG = ('--origins', str(ORIGINS_FILE))               # what cycle-schedule.yml passes
REAL_ORIGINS = route.load_declaration(ORIGINS_FILE)
REAL_ORIGINS_SHA = hashlib.sha256(ORIGINS_FILE.read_bytes()).hexdigest()
REAL_ORIGIN_PACKAGES = {unit: packages for unit, (_, packages) in REAL_ORIGINS.items()}
ENVIRON = {'GITHUB_EVENT_NAME': 'workflow_dispatch', 'GITHUB_REPOSITORY': R, 'GITHUB_REF': 'refs/heads/develop',
           'GITHUB_WORKFLOW_REF': CONTEXT['workflow_ref'], 'GITHUB_SHA': HEAD, 'GITHUB_RUN_ID': RUN,
           'GITHUB_RUN_ATTEMPT': '1'}
# The admission of the slot of a scheduled run (#179/7429412689): what the step admit leaves to the evaluation, and the artifact the
# simulation lists by the name of the slot unless a test gives its own rows (``Sim.admissions``).
ADMISSION = {'artifact_id': 7001, 'artifact_sha256': 'ad' * 32, 'reads': 3}
ADMISSION_ARGS = ('--admission-artifact-id', '7001', '--admission-artifact-sha256', 'ad' * 32, '--admission-reads', '3')


def admission_row(name, artifact_id=7001, run=None, sha=HEAD, digest='ad' * 32, expired=False, branch='develop'):
    return {'id': artifact_id, 'name': name, 'digest': 'sha256:' + digest, 'expired': expired, 'created_at': '2026-11-24T00:00:00Z',
            'size_in_bytes': 400, 'workflow_run': {'id': int(RUN) if run is None else run, 'head_sha': sha, 'head_branch': branch}}
# What the real service says of each unit (the cycles of cycle-dev.yml are all of python3-13, checked by GET on 2026-11-24): the unit
# with a baseline, and every other unit without a cycle (the two route units are declared, so the route gate no longer refuses them). A unit
# of the catalog that is not named here has no cycle: NO_BASELINE.
REAL_BASELINED = {'python3-13'}
REAL_ROUTE_REFUSED = set()       # the two route units are declared (pipeline/route-origins.json): they meet NO_BASELINE like the others
REAL_STATE = {unit: (('NO_CHANGE', 'NO_CHANGE') if unit in REAL_BASELINED else
                     ('HOLD', 'ROUTE_GATE_REFUSED') if unit in REAL_ROUTE_REFUSED else ('HOLD', 'NO_BASELINE')) for unit in UNITS}
# The real decision of the evaluator with the approved origins (read 2026-11-24 with the production clock and real GETs; the earlier
# runs 45306985734, 45316504262 and 45338603924 differed only in the two route units, ROUTE_GATE_REFUSED for want of a declaration).
REAL_DECISION = {
    'units': tuple((unit, *REAL_STATE[unit]) for unit in UNITS),
    'holds': tuple({'code': REAL_STATE[unit][1], 'unit': unit} for unit in UNITS if REAL_STATE[unit][0] == 'HOLD'),
    'counts': {'ELIGIBLE': 0, 'DEFERRED': 0, 'HOLD': len([u for u in UNITS if REAL_STATE[u][0] == 'HOLD']),
               'NO_CHANGE': len([u for u in UNITS if REAL_STATE[u][0] == 'NO_CHANGE'])}}
# The units the table of known pairs lists before they are in the catalog (the twelve-unit catalog of #211, D11): they have no cycle
# and are NO_BASELINE the day they enter. The table may name a unit the catalog does not have yet (it is then "not evaluated").
FUTURE_UNITS = ('go1-27', 'nodejs26', 'python3-15')
# The table of the known structural pairs as the repository has it (pipeline/cycle-schedule-structural.json): the HOLDs of that real
# decision, and the pairs of the units that are not in the catalog yet.
REAL_PAIRS = tuple(sorted({(unit, REAL_STATE[unit][1]) for unit in UNITS if REAL_STATE[unit][0] == 'HOLD'} |
                          {(unit, 'NO_BASELINE') for unit in FUTURE_UNITS}))
NOT_EVALUATED = [{'unit': unit, 'code': code} for unit, code in REAL_PAIRS if unit not in UNITS]   # in the table, not in the catalog
# The units the repository baselines by evidence (pipeline/cycle-baselines.json): their NO_BASELINE pair left the table in the same change. The tests
# above (REAL_STATE, REAL_PAIRS) are the evaluator with the evidence file empty (``real_reader``), the table as it was before: what the repository
# carries now is told by RepositoryBaselineTests.
EVIDENCE_UNITS = ('dotnet10', 'go1-25', 'go1-26', 'go1-27', 'java21', 'java25', 'nodejs24', 'nodejs26', 'python3-13', 'python3-14', 'python3-15')
# The table of the repository: the NO_BASELINE pairs of the units with no evidence, and for each unit with evidence the standing pair of the day its
# entry expires (BASELINE_EXPIRED), so that the expiry is a green structural block and never the red STRUCTURAL_PAIR_UNKNOWN.
REPOSITORY_PAIRS = tuple(sorted([pair for pair in REAL_PAIRS if pair[0] not in EVIDENCE_UNITS] +
                                [(unit, 'BASELINE_EXPIRED') for unit in EVIDENCE_UNITS]))
PARAMS = {'expected_interval_seconds': 7200, 'window_seconds': 86400, 'max_units': 12, 'max_cycle_runs_per_day': 12,
          'max_requests': 1000, 'max_active_units': 8, 'deadline_seconds': 600,
          'max_baseline_age_days': 80, 'max_in_flight_minutes': 680}
FRAMEWORK = 'pipeline/frameworks/python3-13.yaml'
POLICY = 'policies/promotion/DEV.json'
REEVALUATION = 'pipeline/reevaluation.json'
MIRROR = {'schema_version': 1, 'units': {
    'nodejs22': {'origin': 'rota-alternativa', 'packages': ['image-base-nodejs-22']},
    'dotnet10': {'origin': 'rota-alternativa', 'packages': ['factory-aspnet-10', 'factory-dotnet-10-sdk']}}}

# Real answers of the service (compact: only the fields the evaluator reads), kept as they were read on 2026-11-24.
REAL = json.loads(r'''{"ci":[{"conclusion":"success","created_at":"2026-11-23T23:38:34Z","display_title":"Merge pull request #264 from alric-corp/v2-394/claude-op1-179-corte3b\u2026","event":"push","head_branch":"develop","head_sha":"d307ee53686dac7b52a50ea2ef980f77bc842f88","id":45290582452,"path":".github/workflows/ci.yml","repository":{"full_name":"alric-corp/alric-containers-image-base-v2"},"run_attempt":1,"status":"completed","updated_at":"2026-11-23T23:48:02Z"}],"cycle":[{"conclusion":"failure","created_at":"2026-11-24T00:19:39Z","display_title":"cycle DEV python3-13 at d307ee53686dac7b52a50ea2ef980f77bc842f88 resume 45293993947","event":"workflow_dispatch","head_branch":"develop","head_sha":"d307ee53686dac7b52a50ea2ef980f77bc842f88","id":45296244455,"path":".github/workflows/cycle-dev.yml","repository":{"full_name":"alric-corp/alric-containers-image-base-v2"},"run_attempt":1,"status":"completed","updated_at":"2026-11-24T00:20:06Z"},{"conclusion":"failure","created_at":"2026-11-24T00:18:58Z","display_title":"cycle DEV python3-13 at d307ee53686dac7b52a50ea2ef980f77bc842f88 resume 45293993948","event":"workflow_dispatch","head_branch":"develop","head_sha":"d307ee53686dac7b52a50ea2ef980f77bc842f88","id":45296153695,"path":".github/workflows/cycle-dev.yml","repository":{"full_name":"alric-corp/alric-containers-image-base-v2"},"run_attempt":1,"status":"completed","updated_at":"2026-11-24T00:19:17Z"},{"conclusion":"success","created_at":"2026-11-24T00:16:58Z","display_title":"cycle DEV python3-13 at d307ee53686dac7b52a50ea2ef980f77bc842f88 resume 45293993948","event":"workflow_dispatch","head_branch":"develop","head_sha":"d307ee53686dac7b52a50ea2ef980f77bc842f88","id":45295882505,"path":".github/workflows/cycle-dev.yml","repository":{"full_name":"alric-corp/alric-containers-image-base-v2"},"run_attempt":1,"status":"completed","updated_at":"2026-11-24T00:18:22Z"},{"conclusion":"failure","created_at":"2026-11-24T00:03:32Z","display_title":"cycle DEV python3-13 at d307ee53686dac7b52a50ea2ef980f77bc842f88","event":"workflow_dispatch","head_branch":"develop","head_sha":"d307ee53686dac7b52a50ea2ef980f77bc842f88","id":45293993948,"path":".github/workflows/cycle-dev.yml","repository":{"full_name":"alric-corp/alric-containers-image-base-v2"},"run_attempt":1,"status":"completed","updated_at":"2026-11-24T00:16:03Z"},{"conclusion":"failure","created_at":"2026-11-24T00:02:20Z","display_title":"cycle DEV python3-13 at d307ee53686dac7b52a50ea2ef980f77bc842f88 resume 45218662124","event":"workflow_dispatch","head_branch":"develop","head_sha":"d307ee53686dac7b52a50ea2ef980f77bc842f88","id":45293834864,"path":".github/workflows/cycle-dev.yml","repository":{"full_name":"alric-corp/alric-containers-image-base-v2"},"run_attempt":1,"status":"completed","updated_at":"2026-11-24T00:02:44Z"},{"conclusion":"success","created_at":"2026-11-23T16:37:49Z","display_title":"cycle DEV python3-13 at 5a5a75e67564acc274eb12622452f82e916aad3d","event":"workflow_dispatch","head_branch":"develop","head_sha":"5a5a75e67564acc274eb12622452f82e916aad3d","id":45218662124,"path":".github/workflows/cycle-dev.yml","repository":{"full_name":"alric-corp/alric-containers-image-base-v2"},"run_attempt":1,"status":"completed","updated_at":"2026-11-23T16:50:31Z"},{"conclusion":"failure","created_at":"2026-11-23T15:35:01Z","display_title":"cycle DEV python3-13 at f2b1fba91526f17b2aede6863bb7a6c29f1d7d03","event":"workflow_dispatch","head_branch":"develop","head_sha":"f2b1fba91526f17b2aede6863bb7a6c29f1d7d03","id":45206840659,"path":".github/workflows/cycle-dev.yml","repository":{"full_name":"alric-corp/alric-containers-image-base-v2"},"run_attempt":1,"status":"completed","updated_at":"2026-11-23T15:35:28Z"}],"records":{"45206840659":{"cycle":{"attempt":"1","config_sha256":"1e647118d9e7779ce123390324ff37812f0c657b491280922430f35ab851e2b6","op_id":"op-cycle-r45206840659-a1","run_id":"45206840659","source_sha":"f2b1fba91526f17b2aede6863bb7a6c29f1d7d03","units":["python3-13"],"window":"dev-v2-cycle-r45206840659"},"hold":{"code":"AMBIGUOUS","detail":"the run of the response is not the one that was asked for: display_title is not the expected one","stage":"build","units":["python3-13"]},"not_verified":["what a failed run left in the destination: the independent read and the policy judge the destination","that a push did not reach develop between the read of its head and the dispatch: the workflows compare sha with their own","TRUST, SCAN, coverage and the smoke result: they are judged inside the workflows and by the policy","that the adapter real reader and transport work against the real service: only simulated answers were used"],"outcome":"HOLD","record":"cycle-record","repository":"alric-corp/alric-containers-image-base-v2","schema_version":1,"stages":[{"attempt":null,"conclusion":null,"dispatch_outcome":"AMBIGUOUS","run_id":null,"stage":"build","step_sha256":"82287c04e31010c2b30662b949ac0b59dad0e0681c7e406c29e0c4d11af5a43d","units":["python3-13"],"url":null,"workflow":"build-scan-publish-dev.yml"}]},"45218662124":{"cycle":{"attempt":"1","config_sha256":"21b78b23183cbf9dc4a934fd7865080bd2c9ec8650d6b18293c0b3c82e98983f","op_id":"op-cycle-r45218662124-a1","run_id":"45218662124","source_sha":"5a5a75e67564acc274eb12622452f82e916aad3d","units":["python3-13"],"window":"dev-v2-cycle-r45218662124"},"hold":null,"not_verified":["what a failed run left in the destination: the independent read and the policy judge the destination","that a push did not reach develop between the read of its head and the dispatch: the workflows compare sha with their own","TRUST, SCAN, coverage and the smoke result: they are judged inside the workflows and by the policy","that the adapter real reader and transport work against the real service: only simulated answers were used"],"outcome":"COMPLETE","record":"cycle-record","repository":"alric-corp/alric-containers-image-base-v2","schema_version":1,"stages":[{"attempt":1,"conclusion":"success","dispatch_outcome":"DISPATCHED","run_id":45218732526,"stage":"build","step_sha256":"4f439abbd0a1e6ad155b442ee765d2194ce7ef8b15a9435e909eb1f07672f438","units":["python3-13"],"url":"https://github.com/alric-corp/alric-containers-image-base-v2/actions/runs/45218732526","workflow":"build-scan-publish-dev.yml"},{"attempt":1,"conclusion":"success","dispatch_outcome":"DISPATCHED","run_id":45219187420,"stage":"sign","step_sha256":"653c49644baf8109f197c637de313257d61fb3ee1dc6b25449c03e96e9c0b6cd","units":["python3-13"],"url":"https://github.com/alric-corp/alric-containers-image-base-v2/actions/runs/45219187420","workflow":"sign-dev.yml"},{"attempt":1,"conclusion":"success","dispatch_outcome":"DISPATCHED","run_id":45219536906,"stage":"register","step_sha256":"51a1eb2d723c3286c89291fd5e61c60f12a1e16d21d15c560625c7740dc31813","units":["python3-13"],"url":"https://github.com/alric-corp/alric-containers-image-base-v2/actions/runs/45219536906","workflow":"release-register-dev.yml"},{"attempt":1,"conclusion":"success","dispatch_outcome":"DISPATCHED","run_id":45219696716,"stage":"consumer_smoke","step_sha256":"ac990e0101d2548d3e87a85cc544a8df2e4f83e8aa352583879a3fdda830c5ff","units":["python3-13"],"url":"https://github.com/alric-corp/alric-containers-image-base-v2/actions/runs/45219696716","workflow":"consumer-smoke-dev.yml"},{"attempt":1,"conclusion":"success","dispatch_outcome":"DISPATCHED","run_id":45219950520,"stage":"approve","step_sha256":"5533de6e5ba4aa45c8620bbba5c2effbcffd30cd22800ca70e49d149c6a752e9","units":["python3-13"],"url":"https://github.com/alric-corp/alric-containers-image-base-v2/actions/runs/45219950520","workflow":"approve-policy-dev.yml"},{"attempt":1,"conclusion":"success","dispatch_outcome":"DISPATCHED","run_id":45220417813,"stage":"promote","step_sha256":"b50d8c01471f8471a6bf0bad1c42f0c13cd22b92f7ffdc08cc22e1431b53065f","units":["python3-13"],"url":"https://github.com/alric-corp/alric-containers-image-base-v2/actions/runs/45220417813","workflow":"promote-dev.yml"},{"attempt":1,"conclusion":"success","dispatch_outcome":"DISPATCHED","run_id":45220862278,"stage":"independent_read","step_sha256":"4a3c06edd6aba7815eb4c2c0f5b9e2c0f26b861ad84689b67356e8aa5eea950a","units":["python3-13"],"url":"https://github.com/alric-corp/alric-containers-image-base-v2/actions/runs/45220862278","workflow":"independent-read-dev.yml"}]},"45293834864":{"continuity":{"advances":[],"build_sha":null,"initial_sha":"5a5a75e67564acc274eb12622452f82e916aad3d","rule":{"consumed_document":"docs/engineering/contrato-composicao-cli-cl-09.md","files_cut_at":300,"inert_directory":"docs/","inert_files":["AGENTS.md","CONTRIBUTING.md","CONTRIBUTORS.md"],"max_advances":6,"max_commits":50}},"cycle":{"attempt":"1","config_sha256":"21b78b23183cbf9dc4a934fd7865080bd2c9ec8650d6b18293c0b3c82e98983f","op_id":"op-cycle-r45293834864-a1","run_id":"45293834864","runner_sha":"d307ee53686dac7b52a50ea2ef980f77bc842f88","source_sha":"5a5a75e67564acc274eb12622452f82e916aad3d","units":["python3-13"],"window":"dev-v2-cycle-r45218662124"},"hold":{"code":"DEVELOP_MOVED_CONSUMED","detail":"24 changed path(s) are consumed by the chain, for example .github/workflows/cycle-dev.yml","evidence":{"ahead_by":26,"base":"5a5a75e67564acc274eb12622452f82e916aad3d","behind_by":0,"consumed_count":24,"consumed_paths":[".github/workflows/cycle-dev.yml","build_tests/test_cycle_runner.py","build_tests/test_promote_hom.py","build_tests/test_route_select.py","pipeline/hom/approval_runs.py","pipeline/hom/approve-policy-hom.yml","pipeline/hom/hom_approval.py","pipeline/hom/hosted.py","pipeline/hom/identity.py","pipeline/hom/oci.py"],"files":27,"head":"d307ee53686dac7b52a50ea2ef980f77bc842f88","status":"ahead","total_commits":26},"expected_title":null,"observed_title":null,"stage":"resume","units":null},"not_verified":["what a failed run left in the destination: the independent read and the policy judge the destination","that a push did not reach develop between the read of its head and the dispatch: the workflows compare sha with their own","that no stage consumes a path the continuity rule lists as inert but this reading of the repository did not find","TRUST, SCAN, coverage and the smoke result: they are judged inside the workflows and by the policy","that the adapter real reader and transport work against the real service: only simulated answers were used","what the destination holds: a resume reads runs and their evidence, the independent read is the stage that reads the destination"],"outcome":"HOLD","record":"cycle-record","repository":"alric-corp/alric-containers-image-base-v2","resumed_from":{"attempt":1,"chain":[{"attempt":1,"conclusion":"success","hold":null,"hold_stage":null,"op_id":"op-cycle-r45218662124-a1","outcome":"COMPLETE","run_id":45218662124}],"conclusion":"success","hold":null,"input":"45218662124","op_id":"op-cycle-r45218662124-a1","outcome":"COMPLETE","record_sha256":"sha256:c221791f0fb39de3f6f61eed6b19e22e3a10d442b1ed7f139e8ccd2a5af7151a","run_id":45218662124,"summary":{"dispatched":0,"inherited":0}},"schema_version":1,"stages":[]},"45293993948":{"continuity":{"advances":[],"build_sha":"d307ee53686dac7b52a50ea2ef980f77bc842f88","initial_sha":"d307ee53686dac7b52a50ea2ef980f77bc842f88","rule":{"consumed_document":"docs/engineering/contrato-composicao-cli-cl-09.md","files_cut_at":300,"inert_directory":"docs/","inert_files":["AGENTS.md","CONTRIBUTING.md","CONTRIBUTORS.md"],"max_advances":6,"max_commits":50}},"cycle":{"attempt":"1","config_sha256":"b7fb5ab57eac46be8904370f6111b1bab78a8da7f8562dc9ab39531b90c667d9","op_id":"op-cycle-r45293993948-a1","run_id":"45293993948","source_sha":"d307ee53686dac7b52a50ea2ef980f77bc842f88","units":["python3-13"],"window":"dev-v2-cycle-r45293993948"},"hold":{"code":"DESTINATION_UNKNOWN","detail":"the group of the destination is not free","evidence":null,"expected_title":"independent DEV release r45294038230-a1","observed_title":null,"stage":"independent_read","units":["python3-13"]},"not_verified":["what a failed run left in the destination: the independent read and the policy judge the destination","that a push did not reach develop between the read of its head and the dispatch: the workflows compare sha with their own","that no stage consumes a path the continuity rule lists as inert but this reading of the repository did not find","TRUST, SCAN, coverage and the smoke result: they are judged inside the workflows and by the policy","that the adapter real reader and transport work against the real service: only simulated answers were used","what the destination holds: a resume reads runs and their evidence, the independent read is the stage that reads the destination"],"outcome":"HOLD","record":"cycle-record","repository":"alric-corp/alric-containers-image-base-v2","schema_version":1,"stages":[{"attempt":1,"conclusion":"success","dispatch_outcome":"DISPATCHED","run_id":45294038230,"sha":"d307ee53686dac7b52a50ea2ef980f77bc842f88","stage":"build","step_sha256":"ecbf26289812adc80e1038dfad63948e428b330829a973b1fe186ece5f236dc6","units":["python3-13"],"url":"https://github.com/alric-corp/alric-containers-image-base-v2/actions/runs/45294038230","workflow":"build-scan-publish-dev.yml"},{"attempt":1,"conclusion":"success","dispatch_outcome":"DISPATCHED","run_id":45294380224,"sha":"d307ee53686dac7b52a50ea2ef980f77bc842f88","stage":"sign","step_sha256":"e772fc4e8a9576345b930dedc4efd1f2bda832169ce60dadd1a15d77d03f4a90","units":["python3-13"],"url":"https://github.com/alric-corp/alric-containers-image-base-v2/actions/runs/45294380224","workflow":"sign-dev.yml"},{"attempt":1,"conclusion":"success","dispatch_outcome":"DISPATCHED","run_id":45294566744,"sha":"d307ee53686dac7b52a50ea2ef980f77bc842f88","stage":"register","step_sha256":"e51204a2d18076c07909ef73575ff037cc1cb6fad2b771f49668bf2bca599234","units":["python3-13"],"url":"https://github.com/alric-corp/alric-containers-image-base-v2/actions/runs/45294566744","workflow":"release-register-dev.yml"},{"attempt":1,"conclusion":"success","dispatch_outcome":"DISPATCHED","run_id":45294685457,"sha":"d307ee53686dac7b52a50ea2ef980f77bc842f88","stage":"consumer_smoke","step_sha256":"1cac55b9dea801a3ece6c7e4b667f63094eabbc2cbd4a8d6b6791300180b95b4","units":["python3-13"],"url":"https://github.com/alric-corp/alric-containers-image-base-v2/actions/runs/45294685457","workflow":"consumer-smoke-dev.yml"},{"attempt":1,"conclusion":"success","dispatch_outcome":"DISPATCHED","run_id":45294869254,"sha":"d307ee53686dac7b52a50ea2ef980f77bc842f88","stage":"approve","step_sha256":"3b352bd727a5d33c4aaf42a61bedc1b9bab5773288e964f1ddca2727d28d45e4","units":["python3-13"],"url":"https://github.com/alric-corp/alric-containers-image-base-v2/actions/runs/45294869254","workflow":"approve-policy-dev.yml"},{"attempt":1,"conclusion":"success","dispatch_outcome":"DISPATCHED","run_id":45295348186,"sha":"d307ee53686dac7b52a50ea2ef980f77bc842f88","stage":"promote","step_sha256":"f5b4682511aa535474b0fcfda8a758c8503d42e4f22935ea1fc542516cdfe3e9","units":["python3-13"],"url":"https://github.com/alric-corp/alric-containers-image-base-v2/actions/runs/45295348186","workflow":"promote-dev.yml"},{"attempt":null,"conclusion":null,"dispatch_outcome":"DESTINATION_UNKNOWN","run_id":null,"sha":"d307ee53686dac7b52a50ea2ef980f77bc842f88","stage":"independent_read","step_sha256":"6603e2686ea96dfc03ac7f389cdcc4759dab5c1e0d4e0974e17622a26c6d4807","units":["python3-13"],"url":null,"workflow":"independent-read-dev.yml"}]},"45295882505":{"continuity":{"advances":[],"build_sha":"d307ee53686dac7b52a50ea2ef980f77bc842f88","initial_sha":"d307ee53686dac7b52a50ea2ef980f77bc842f88","rule":{"consumed_document":"docs/engineering/contrato-composicao-cli-cl-09.md","files_cut_at":300,"inert_directory":"docs/","inert_files":["AGENTS.md","CONTRIBUTING.md","CONTRIBUTORS.md"],"max_advances":6,"max_commits":50}},"cycle":{"attempt":"1","config_sha256":"b7fb5ab57eac46be8904370f6111b1bab78a8da7f8562dc9ab39531b90c667d9","op_id":"op-cycle-r45295882505-a1","run_id":"45295882505","runner_sha":"d307ee53686dac7b52a50ea2ef980f77bc842f88","source_sha":"d307ee53686dac7b52a50ea2ef980f77bc842f88","units":["python3-13"],"window":"dev-v2-cycle-r45293993948"},"hold":null,"not_verified":["what a failed run left in the destination: the independent read and the policy judge the destination","that a push did not reach develop between the read of its head and the dispatch: the workflows compare sha with their own","that no stage consumes a path the continuity rule lists as inert but this reading of the repository did not find","TRUST, SCAN, coverage and the smoke result: they are judged inside the workflows and by the policy","that the adapter real reader and transport work against the real service: only simulated answers were used","what the destination holds: a resume reads runs and their evidence, the independent read is the stage that reads the destination"],"outcome":"COMPLETE","record":"cycle-record","repository":"alric-corp/alric-containers-image-base-v2","resumed_from":{"attempt":1,"chain":[{"attempt":1,"conclusion":"failure","hold":"DESTINATION_UNKNOWN","hold_stage":"independent_read","op_id":"op-cycle-r45293993948-a1","outcome":"HOLD","run_id":45293993948}],"conclusion":"failure","hold":"DESTINATION_UNKNOWN","input":"45293993948","op_id":"op-cycle-r45293993948-a1","outcome":"HOLD","record_sha256":"sha256:ffd597eada2bf6dd1e36187180eeddca28dcdf11c47daa59c5580c16015e8b43","run_id":45293993948,"summary":{"dispatched":1,"inherited":6}},"schema_version":1,"stages":[{"attempt":1,"conclusion":"success","dispatch_outcome":"DISPATCHED","origin":"INHERITED","proof":{"by":"RECORD","created_at":"2026-11-24T00:03:51Z","read_back":["workflow","branch","sha","event","title","conclusion","window"],"recorded_in":45293993948,"step":"EQUAL"},"run_id":45294038230,"sha":"d307ee53686dac7b52a50ea2ef980f77bc842f88","stage":"build","step_sha256":"ecbf26289812adc80e1038dfad63948e428b330829a973b1fe186ece5f236dc6","units":["python3-13"],"url":"https://github.com/alric-corp/alric-containers-image-base-v2/actions/runs/45294038230","workflow":"build-scan-publish-dev.yml"},{"attempt":1,"conclusion":"success","dispatch_outcome":"DISPATCHED","origin":"INHERITED","proof":{"by":"RECORD","created_at":"2026-11-24T00:06:17Z","read_back":["workflow","branch","sha","event","title","conclusion","window"],"recorded_in":45293993948,"step":"EQUAL"},"run_id":45294380224,"sha":"d307ee53686dac7b52a50ea2ef980f77bc842f88","stage":"sign","step_sha256":"e772fc4e8a9576345b930dedc4efd1f2bda832169ce60dadd1a15d77d03f4a90","units":["python3-13"],"url":"https://github.com/alric-corp/alric-containers-image-base-v2/actions/runs/45294380224","workflow":"sign-dev.yml"},{"attempt":1,"conclusion":"success","dispatch_outcome":"DISPATCHED","origin":"INHERITED","proof":{"by":"RECORD","created_at":"2026-11-24T00:07:37Z","read_back":["workflow","branch","sha","event","title","conclusion","window"],"recorded_in":45293993948,"step":"EQUAL"},"run_id":45294566744,"sha":"d307ee53686dac7b52a50ea2ef980f77bc842f88","stage":"register","step_sha256":"e51204a2d18076c07909ef73575ff037cc1cb6fad2b771f49668bf2bca599234","units":["python3-13"],"url":"https://github.com/alric-corp/alric-containers-image-base-v2/actions/runs/45294566744","workflow":"release-register-dev.yml"},{"attempt":1,"conclusion":"success","dispatch_outcome":"DISPATCHED","origin":"INHERITED","proof":{"by":"RECORD","created_at":"2026-11-24T00:08:27Z","read_back":["workflow","branch","sha","event","title","conclusion","window"],"recorded_in":45293993948,"step":"EQUAL"},"run_id":45294685457,"sha":"d307ee53686dac7b52a50ea2ef980f77bc842f88","stage":"consumer_smoke","step_sha256":"1cac55b9dea801a3ece6c7e4b667f63094eabbc2cbd4a8d6b6791300180b95b4","units":["python3-13"],"url":"https://github.com/alric-corp/alric-containers-image-base-v2/actions/runs/45294685457","workflow":"consumer-smoke-dev.yml"},{"attempt":1,"conclusion":"success","dispatch_outcome":"DISPATCHED","origin":"INHERITED","proof":{"by":"RECORD","created_at":"2026-11-24T00:09:46Z","read_back":["workflow","branch","sha","event","title","conclusion","window"],"recorded_in":45293993948,"step":"EQUAL"},"run_id":45294869254,"sha":"d307ee53686dac7b52a50ea2ef980f77bc842f88","stage":"approve","step_sha256":"3b352bd727a5d33c4aaf42a61bedc1b9bab5773288e964f1ddca2727d28d45e4","units":["python3-13"],"url":"https://github.com/alric-corp/alric-containers-image-base-v2/actions/runs/45294869254","workflow":"approve-policy-dev.yml"},{"attempt":1,"conclusion":"success","dispatch_outcome":"DISPATCHED","origin":"INHERITED","proof":{"by":"RECORD","created_at":"2026-11-24T00:13:10Z","read_back":["workflow","branch","sha","event","title","conclusion","window"],"recorded_in":45293993948,"step":"EQUAL"},"run_id":45295348186,"sha":"d307ee53686dac7b52a50ea2ef980f77bc842f88","stage":"promote","step_sha256":"f5b4682511aa535474b0fcfda8a758c8503d42e4f22935ea1fc542516cdfe3e9","units":["python3-13"],"url":"https://github.com/alric-corp/alric-containers-image-base-v2/actions/runs/45295348186","workflow":"promote-dev.yml"},{"attempt":1,"conclusion":"success","dispatch_outcome":"DISPATCHED","origin":"DISPATCHED","run_id":45295962646,"sha":"d307ee53686dac7b52a50ea2ef980f77bc842f88","stage":"independent_read","step_sha256":"6603e2686ea96dfc03ac7f389cdcc4759dab5c1e0d4e0974e17622a26c6d4807","units":["python3-13"],"url":"https://github.com/alric-corp/alric-containers-image-base-v2/actions/runs/45295962646","workflow":"independent-read-dev.yml"}]},"45296153695":{"continuity":{"advances":[],"build_sha":null,"initial_sha":"d307ee53686dac7b52a50ea2ef980f77bc842f88","rule":{"consumed_document":"docs/engineering/contrato-composicao-cli-cl-09.md","files_cut_at":300,"inert_directory":"docs/","inert_files":["AGENTS.md","CONTRIBUTING.md","CONTRIBUTORS.md"],"max_advances":6,"max_commits":50}},"cycle":{"attempt":"1","config_sha256":null,"op_id":"op-cycle-r45296153695-a1","run_id":"45296153695","source_sha":"d307ee53686dac7b52a50ea2ef980f77bc842f88","units":["python3-13"],"window":null},"hold":{"code":"RESUME_EXISTS","detail":"run 45295882505 already resumes run 45293993948: resume the latest cycle run, not the first","evidence":{"resume_run":45295882505,"resumes":45293993948},"expected_title":null,"observed_title":null,"stage":"resume","units":null},"not_verified":["what a failed run left in the destination: the independent read and the policy judge the destination","that a push did not reach develop between the read of its head and the dispatch: the workflows compare sha with their own","that no stage consumes a path the continuity rule lists as inert but this reading of the repository did not find","TRUST, SCAN, coverage and the smoke result: they are judged inside the workflows and by the policy","that the adapter real reader and transport work against the real service: only simulated answers were used","what the destination holds: a resume reads runs and their evidence, the independent read is the stage that reads the destination"],"outcome":"HOLD","record":"cycle-record","repository":"alric-corp/alric-containers-image-base-v2","resumed_from":{"attempt":null,"chain":[],"input":"45293993948","run_id":45293993948,"summary":{"dispatched":0,"inherited":0}},"schema_version":1,"stages":[]},"45296244455":{"continuity":{"advances":[],"build_sha":null,"initial_sha":"d307ee53686dac7b52a50ea2ef980f77bc842f88","rule":{"consumed_document":"docs/engineering/contrato-composicao-cli-cl-09.md","files_cut_at":300,"inert_directory":"docs/","inert_files":["AGENTS.md","CONTRIBUTING.md","CONTRIBUTORS.md"],"max_advances":6,"max_commits":50}},"cycle":{"attempt":"1","config_sha256":null,"op_id":"op-cycle-r45296244455-a1","run_id":"45296244455","source_sha":"d307ee53686dac7b52a50ea2ef980f77bc842f88","units":["python3-13"],"window":null},"hold":{"code":"RESUME_PRIOR_NOT_READ","detail":"the run to resume was not read","evidence":null,"expected_title":null,"observed_title":null,"stage":"resume","units":null},"not_verified":["what a failed run left in the destination: the independent read and the policy judge the destination","that a push did not reach develop between the read of its head and the dispatch: the workflows compare sha with their own","that no stage consumes a path the continuity rule lists as inert but this reading of the repository did not find","TRUST, SCAN, coverage and the smoke result: they are judged inside the workflows and by the policy","that the adapter real reader and transport work against the real service: only simulated answers were used","what the destination holds: a resume reads runs and their evidence, the independent read is the stage that reads the destination"],"outcome":"HOLD","record":"cycle-record","repository":"alric-corp/alric-containers-image-base-v2","resumed_from":{"attempt":null,"chain":[],"input":"45293993947","run_id":45293993947,"summary":{"dispatched":0,"inherited":0}},"schema_version":1,"stages":[]}}}''')


def make_ask(catalog):
    """The catalog CLI as catalog_unit.ask_cli would answer it, for the catalog given: ((unit, (members...)), ...)."""
    def asking(arguments):
        if arguments[0] == 'list':
            return 0, {'schema_version': 1, 'units': [
                {'unit_id': unit, 'runtime': unit, 'dev': unit + '-dev', 'members': list(members)}
                for unit, members in catalog]}
        names = set(arguments[1:])
        chosen = [(unit, members) for unit, members in catalog if set(members) <= names]
        flat = [member for _, members in chosen for member in members]
        valid = sorted(flat) == sorted(names)
        return (0 if valid else 1), {'schema_version': 1, 'valid': valid, 'artifacts': flat, 'units': [
            {'unit_id': unit, 'runtime': unit, 'dev': unit + '-dev', 'members': list(members)} for unit, members in chosen]}
    return asking


ask = make_ask(CATALOG)


def adapter_epoch(text):
    return schedule.adapter._epoch(text)


def adapter_canonical(document):
    return schedule.adapter.canonical(document)


def stamp(epoch):
    return time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(epoch))


def zip_of(document):
    out = io.BytesIO()
    with zipfile.ZipFile(out, 'w') as archive:
        archive.writestr('cycle-record.json', adapter.canonical(document))
    return out.getvalue()


def blob(data):
    return hashlib.sha1(b'blob %d\0' % len(data) + data, usedforsecurity=False).hexdigest()


def file_body(data):
    return {'type': 'file', 'encoding': 'base64', 'size': len(data), 'sha': blob(data),
            'content': '\n'.join(textwrap_lines(base64.b64encode(data).decode()))}


def textwrap_lines(text, width=60):
    return [text[at:at + width] for at in range(0, len(text), width)] or ['']


def run_row(base, **changes):
    row = copy.deepcopy(base)
    row.update(changes)
    return row


def derived(record, run_id, unit=None, build_sha=None, window=None, outcome=None, source_sha=None):
    """A cycle record of another run, unit or commit, made from a real one (the shape stays the real one)."""
    document = copy.deepcopy(record)
    cycle = document['cycle']
    cycle['run_id'], cycle['op_id'] = str(run_id), f'op-cycle-r{run_id}-a1'
    if unit is not None:
        cycle['units'] = [unit]
        for entry in document['stages']:
            entry['units'] = [unit]
    if window is not None:
        cycle['window'] = window
    if source_sha is not None:
        cycle['source_sha'] = source_sha
        if 'continuity' in document:
            document['continuity']['initial_sha'] = source_sha
    if build_sha is not None:
        document['continuity']['build_sha'] = build_sha
    if outcome is not None:
        document['outcome'] = outcome
    return document


class Source:
    """The official sources the second source reads, simulated: the signed Wolfi index of the packages of the baseline SBOM (at the
    versions of the baseline, ``newer`` puts a newer one), the releases of the .NET channel and the manifest of Node at the pins.
    ``answers`` replaces the answer of an address (bytes or an exception). Every address asked is kept."""

    def __init__(self, newer=None, built=None, dotnet='10.0.16', sdk='10.0.405', node='22.23.5', drop=()):
        self.calls, self.answers, self.drop = [], {}, set(drop)
        self.newer, self.built = dict(newer or {}), NOW - 3600 if built is None else built
        self.dotnet, self.sdk, self.node = dotnet, sdk, node

    def index(self, arch):
        records = []
        for name, version in sorted(signed.REAL_RUNTIME.items()):
            if name in self.drop:
                continue
            for item in [version] + ([self.newer[name]] if name in self.newer else []):
                records.append(signed.record(name, item, arch, self.built))
        return signed.signed_index(records)

    def get(self, url, limit):
        self.calls.append(url)
        if url in self.answers:
            answer = self.answers[url]
            if isinstance(answer, Exception):
                raise answer
            return answer
        found = re.fullmatch(r'https://packages\.wolfi\.dev/os/(x86_64|aarch64)/APKINDEX\.tar\.gz', url)
        if found:
            return self.index(found[1])
        if url.startswith('https://nodejs.org/dist/latest-v22.x/SHASUMS256.txt'):
            if url.endswith('.sig'):
                return b'signature'
            return ''.join(f'{"a" * 64}  node-v{self.node}-{name}\n' for name in ('linux-arm64.tar.xz', 'linux-x64.tar.xz')).encode()
        if url.endswith('/10.0/releases.json'):
            runtime = self.dotnet
            return json.dumps({'channel-version': '10.0', 'releases': [{
                'runtime': {'version': runtime}, 'aspnetcore-runtime': {'version': runtime},
                'sdk': {'version': self.sdk}, 'sdks': [{'version': self.sdk}]}]}).encode()
        raise AssertionError(f'a source the simulation does not know: {url}')

    @staticmethod
    def verify(manifest, signature, release_root):
        return '5BE8A3F6C8A5C01D106C0AD820B1A390B168D356'


class Sim:
    """A simulated GitHub. It answers GET only; every request is kept. Contents are the files of this checkout."""

    def __init__(self, head=HEAD):
        self.head, self.calls = head, []
        self.cycle = copy.deepcopy(REAL['cycle'])
        self.records = {int(run): copy.deepcopy(document) for run, document in REAL['records'].items()}
        self.ci = copy.deepcopy(REAL['ci'])
        self.active = {}                 # status -> rows
        self.schedule = []               # rows of cycle-schedule.yml
        self.contents = {}               # (ref, path) -> bytes | None | ('raw', status, body)
        self.artifacts = {}              # run -> list of artifact dicts (replaces the default)
        self.answers = []                # (substring of the path, answer) the simulation gives first
        self.compare = {}                # baseline commit -> the status of its comparison with the commit that introduced the reevaluation document
        self.zips = {}                   # artifact id -> bytes
        self.lock_files = True           # the ZIP of the build SBOM carries, per member, the apko lock and its binding (the staging of #384)
        self.refuse_fetch = None
        self.admissions = None           # rows of the artifacts of the repository; None lists the admission of this run for the slot asked
        self.runs = {}                   # run id -> the body of GET /actions/runs/{id}, before the active and cycle runs

    # -- the reader
    def get(self, path, query):
        self.calls.append(('GET', path, dict(query)))
        for fragment, answer in self.answers:
            if fragment in path:
                if isinstance(answer, Exception):
                    raise answer
                return answer
        prefix = f'/repos/{R}'
        assert path.startswith(prefix), path
        rest = path[len(prefix):]
        if rest == '/branches/develop':
            return 200, {'commit': {'sha': self.head}}
        if rest == '/actions/workflows/ci.yml/runs':
            return self.listing([row for row in self.ci if row['head_sha'] == query.get('head_sha')], query, 'workflow_runs')
        if rest == '/actions/workflows/cycle-dev.yml/runs':
            return self.listing(self.cycle, query, 'workflow_runs')
        if rest == '/actions/workflows/cycle-schedule.yml/runs':
            return self.listing(self.schedule, query, 'workflow_runs')
        if rest == '/actions/runs':
            return self.listing(self.active.get(query.get('status'), []), query, 'workflow_runs')
        if rest == '/actions/artifacts':   # the artifacts of the repository by exact name: the admissions of a slot
            rows = self.admissions if self.admissions is not None else [admission_row(query.get('name'))]
            return self.listing([row for row in rows if row['name'] == query.get('name')], query, 'artifacts')
        found = re.fullmatch(r'/actions/runs/([0-9]+)', rest)
        if found and int(found[1]) in self.runs:
            answer = self.runs[int(found[1])]
            return answer if isinstance(answer, tuple) else (200, answer)
        if found:   # one run by id: an active run of a test has the creation time the test gives it, or ten minutes before NOW
            rows = [row for rows in self.active.values() for row in rows] + list(self.cycle)
            row = next((row for row in rows if row['id'] == int(found[1])), None)
            return (404, {'message': 'Not Found'}) if row is None else (200, dict({'created_at': stamp(NOW - 600)}, **row))
        found = re.fullmatch(r'/actions/runs/([0-9]+)/artifacts', rest)
        if found:
            return self.listing(self.artifact_rows(int(found[1])), query, 'artifacts')
        if rest.startswith('/contents/'):
            return self.content(rest[len('/contents/'):], query['ref'])
        found = re.fullmatch(r'/compare/([0-9a-f]{40})\.\.\.([0-9a-f]{40})', rest)
        if found:   # the comparison of a baseline commit with the commit that introduced the reevaluation document: by default it is a later commit
            status = self.compare.get(found[1], 'behind')
            counts = {'ahead': (3, 0), 'identical': (0, 0), 'behind': (0, 5), 'diverged': (2, 2)}.get(status, (0, 0))
            merge = {'behind': found[2], 'diverged': 'c' * 40}.get(status, found[1])
            return 200, compare_body(found[1], status, counts[0], counts[1], merge_base_commit={'sha': merge})
        raise AssertionError(f'a request the simulation does not know: {path}')

    @staticmethod
    def listing(rows, query, key):
        size, page = int(query.get('per_page', 30)), int(query.get('page', 1))
        return 200, {'total_count': len(rows), key: rows[(page - 1) * size:page * size]}

    def artifact_rows(self, run):
        if run in self.artifacts:
            return self.artifacts[run]
        for _, record in sorted(self.records.items(), reverse=True):   # the build run of a record has the SBOM its build preserved
            for entry in record.get('stages', []):
                if entry['stage'] == 'build' and entry.get('run_id') == run:
                    members = [member for unit in record['cycle']['units'] for member in (unit, unit + '-dev')]
                    locks = tuple((f'{member}.oci/{name}', '{"version": "0"}') for member in members
                                  for name in ('apko.lock.json', 'apko-lock-binding.json')) if self.lock_files else ()
                    data = signed.sbom_zip(members=members, extra=locks)
                    identifier = 15000000000 + run % 1000000
                    self.zips[identifier] = data
                    return [{'id': identifier, 'name': f'sbom-and-build-inputs-{entry["attempt"]}', 'expired': False,
                             'digest': signed.digest(data)}]
        if run not in self.records:
            return []
        data = zip_of(self.records[run])
        identifier = 14000000000 + run % 1000000
        self.zips[identifier] = data
        return [{'id': identifier, 'name': f'cycle-dev-record-r{run}-a1', 'expired': False,
                 'digest': 'sha256:' + hashlib.sha256(data).hexdigest()}]

    def content(self, path, ref):
        if (ref, path) in self.contents:
            value = self.contents[(ref, path)]
            if isinstance(value, tuple):
                return value[1], value[2]
            return (404, {'message': 'Not Found'}) if value is None else (200, file_body(value))
        real = ROOT / path
        if real.is_file():
            return 200, file_body(whole_catalog_policy(path, real.read_bytes()))
        if real.is_dir():
            return 200, [{'name': item.name, 'type': 'dir' if item.is_dir() else 'file'} for item in sorted(real.iterdir())]
        return 404, {'message': 'Not Found'}

    # -- the fetcher
    def artifact_zip(self, repository, identifier):
        self.calls.append(('GET', f'/artifacts/{identifier}/zip', {}))
        if self.refuse_fetch is not None:
            raise self.refuse_fetch
        return self.zips[identifier]

    # -- helpers for the scenarios
    def only(self, *runs):
        self.cycle = [row for row in self.cycle if row['id'] in runs]
        return self

    def add_run(self, run_id, unit, sha, record=None, status='completed', conclusion='failure', created=None, resume=None):
        title = f'cycle DEV {unit} at {sha}' + (f' resume {resume}' if resume else '')
        row = run_row(self.cycle[0], id=run_id, status=status, conclusion=conclusion, display_title=title, head_sha=sha,
                      created_at=stamp(created if created is not None else NOW - 600))
        self.cycle.append(row)
        self.cycle.sort(key=lambda item: item['id'])
        if record is not None:
            self.records[run_id] = record
        return row

    def method_names(self):
        return {call[0] for call in self.calls}


def links_major(package):
    return schedule.links.major_of(package)


class Naps(list):
    """The wait of the rereads of a count gap (#179), injected: it records each wait and, given a clock, moves it. No test sleeps."""

    def __init__(self, clock=None):
        super().__init__()
        self.clock = clock

    def __call__(self, seconds):
        self.append(seconds)
        if self.clock is not None:
            self.clock[0] += seconds


def evaluation(sim, units=('python3-13',), sha=HEAD, params=None, origins='real', now=NOW, local=None, workflows=WORKFLOWS,
               limit=100000, ask_=ask, input_error=None, origins_sha256=None, source='fake', sleep=None):
    """An evaluation as the workflow runs it: with the approved origins of the repository, unless ``origins`` says otherwise
    (``{}`` is no declaration at all)."""
    if isinstance(origins, str):
        origins, origins_sha256 = REAL_ORIGINS, REAL_ORIGINS_SHA
    merged = dict(PARAMS, **(params or {}))
    context = dict(CONTEXT, sha=sha)
    counting = schedule.CountingReader(sim, merged.get('max_requests', limit))
    source = Source() if source == 'fake' else source
    external = None if source is None else schedule.ExternalReader(source, counting, None)
    ev = schedule.Evaluation(sha=sha, context=context, params=merged, units=list(units), reader=counting, fetcher=sim,
                             ask=ask_, workflows=workflows, root=ROOT, now=now, origins=origins,
                             local=repository_local() if local is None else local,
                             origins_sha256=origins_sha256, input_error=input_error, external=external,
                             clock=lambda: now, verifiers={'verify': Source.verify}, sleep=Naps() if sleep is None else sleep)
    ev.source = source
    return ev


def main_with_source(*args, **kwargs):
    """``schedule.main`` with the simulated official sources (the second source reads them for every unit that has a baseline)."""
    kwargs.setdefault('source', Source())
    kwargs.setdefault('verifiers', {'verify': Source.verify})
    kwargs.setdefault('sleep', Naps())
    def isolated(root):
        return real_reader() if Path(root).resolve() == ROOT else ORIGINAL_READER(root)     # the baseline evidence file of the repository is empty here
    with unittest.mock.patch.object(schedule.facts, '_reader', isolated):
        return schedule.main(*args, **kwargs)


def compare_body(base, status, ahead_by, behind_by, **over):
    """The answer of the comparison of ``base`` with the commit that introduced the reevaluation document, as the service gives it: the status and the
    counts, the two commits it is about (the base and the merge base) and the comparison it is (``url``, ``html_url``). ``over`` replaces a field."""
    asked = f'/compare/{base}...{schedule.REEVALUATION_INTRODUCED}'
    body = {'status': status, 'ahead_by': ahead_by, 'behind_by': behind_by, 'url': f'https://api.github.com/repos/{R}{asked}',
            'html_url': f'https://github.com/{R}{asked}', 'base_commit': {'sha': base}, 'merge_base_commit': {'sha': base}}
    body.update(over)
    return body


def decide(sim, unit='python3-13', **kwargs):
    ev = evaluation(sim, (unit,), **kwargs)
    ev.catalog = list(CATALOG)
    ev._origins({}, [])     # the evidence of the routes, as run() reads it before it decides a unit
    return ev.decide(unit)


def evaluate(sim, units=('python3-13',), **kwargs):
    return evaluation(sim, units, **kwargs).run()


def unit_of(record, unit='python3-13'):
    return next(item for item in record['units'] if item['unit'] == unit)


def codes(record):
    return sorted({item['code'] for item in record['verdict']['holds']})


def table_bytes(pairs, **changes):
    """The bytes of a table of structural pairs in the declared shape; ``changes`` replace top-level fields."""
    document = {'schema_version': 1, 'kind': 'cycle-schedule-structural-pairs',
                'pairs': [{'unit': unit, 'code': code, 'reason': 'a reason'} for unit, code in sorted(pairs)]}
    document.update(changes)
    return json.dumps(document, indent=2).encode('utf-8')


def with_table(pairs=None, raw=None):
    """``local`` of an evaluation: this checkout with the structural table replaced by ``pairs`` (or by the bytes ``raw``;
    ``raw=False`` is an absent table)."""
    base = real_reader()

    def read(path):
        if path == schedule.STRUCTURAL_PATH and (pairs is not None or raw is not None):
            return None if raw is False else raw if raw is not None else table_bytes(pairs)
        return base(path)
    return read, schedule.facts._lister(ROOT)


def repository_local(units=None):
    """``local`` of an evaluation of a catalog: this checkout, with the structural table completed with a NO_BASELINE pair for every
    unit of ``units`` that has no cycle (not python3-13) and that the table does not list yet. A new family of the catalog therefore
    does not change the decision of every test; that the repository table lists it is told by CatalogGrowthTests, once."""
    base = real_reader()
    units = UNITS if units is None else units

    def read(path):
        data = base(path)
        if path != schedule.STRUCTURAL_PATH or data is None:
            return data
        document = json.loads(data)
        known = {pair['unit'] for pair in document['pairs']}
        missing = [unit for unit in units if unit not in known and unit not in REAL_BASELINED]
        if not missing:
            return data                      # the repository table already lists every unit: its own bytes, its own hash
        for unit in missing:
            document['pairs'].append({'unit': unit, 'code': 'NO_BASELINE', 'reason': 'a unit of the catalog the table does not list yet'})
        document['pairs'].sort(key=lambda pair: (pair['unit'], pair['code']))
        return json.dumps(document, indent=2).encode('utf-8')
    return read, schedule.facts._lister(ROOT)


def old_recipe_with(change):
    return change(( ROOT / FRAMEWORK).read_text(encoding='utf-8')).encode('utf-8')


def baseline_sim(build_sha=OLD, head=NEW, **overrides):
    """A simulation whose only cycle of python3-13 is the real COMPLETE 45295882505 re-made to build at ``build_sha``;
    the contents at ``build_sha`` are the files of this checkout, with ``overrides`` ((path) -> bytes | None)."""
    sim = Sim(head=head).only(45295882505)
    sim.records[45295882505] = derived(REAL['records']['45295882505'], 45295882505, build_sha=build_sha)
    for path, value in overrides.items():
        sim.contents[(build_sha, path)] = value
    sim.cycle[0].update(head_sha=build_sha, display_title=f'cycle DEV python3-13 at {build_sha} resume 45293993948')
    sim.ci = [run_row(sim.ci[0], head_sha=head)]
    return sim


class RealRunsTests(unittest.TestCase):
    """The real runs and records of 2026-11-23/24 give the decisions the cycle history gives."""

    def test_the_real_head_the_real_ci_and_the_real_cycle_make_python3_13_NO_CHANGE(self):
        record = evaluate(Sim(), ('python3-13',), sha=HEAD)
        unit = unit_of(record)
        self.assertEqual((unit['decision'], unit['code']), ('NO_CHANGE', 'NO_CHANGE'))
        self.assertEqual(unit['baseline']['run_id'], 45295882505)
        self.assertEqual(unit['baseline']['window'], 'dev-v2-cycle-r45293993948')
        self.assertEqual(unit['baseline']['build_sha'], HEAD)
        self.assertEqual(unit['baseline']['basis'], unit['basis'])
        self.assertEqual(record['gates']['ci'], {'state': 'OK', 'code': None, 'run': 45290582452})
        self.assertEqual(record['verdict'], {
            'decision': 'NO_CHANGE', 'counts': {'NO_CHANGE': 1, 'ELIGIBLE': 0, 'DEFERRED': 0, 'HOLD': 0}, 'holds': [],
            'eligible': [], 'eligible_not_actionable': [], 'pin_updates': [], 'pin_updates_not_actionable': [], 'baselines_expired': [], 'deferred': [], 'structural': [], 'indeterminate': [], 'structural_codes': ['NO_BASELINE', 'BASELINE_EXPIRED', 'ROUTE_GATE_REFUSED'],
            'structural_cleared': [], 'structural_not_evaluated': [{'unit': unit, 'code': code} for unit, code in REAL_PAIRS],
            'baselines_aging': [], 'does_not_prove': list(schedule.VERDICT_DOES_NOT_PROVE)})

    def test_governed_preflight_refusal_is_skipped_only_with_its_own_token_and_zero_effects(self):
        unit, run = 'python3-13', 49000000005
        token = 'r49000000001-a1.49000000002.' + 'a' * 64 + '.' + 'b' * 64
        record = derived(REAL['records']['45295882505'], run, unit, source_sha=HEAD, window=schedule.runner.cycle_window(str(run)), outcome='HOLD')
        record.pop('resumed_from', None)
        record['continuity'].update(build_sha=None, advances=[])
        record.update(stages=[], decisions=[], finops={'preflights': [], 'measurement': None},
                      hold={'code': 'GOVERNED_ADMISSION_REFUSED', 'stage': 'schedule', 'cause': 'GOVERNED_PREFLIGHT_FOUNDATION',
                            'detail': 'governed admission refused before the first effect', 'decision': token, 'dispatches': 0})
        def result(data, current, attempt=1):
            sim = Sim()
            row = sim.add_run(run, unit, HEAD, data, conclusion='failure', created=NOW - 30)
            row['display_title'] += ' decision ' + token
            if attempt != 1:
                row['run_attempt'] = attempt
                sim.artifacts[run] = sim.artifact_rows(run)
                sim.artifacts[run][0]['name'] = schedule.runner.RECORD_ARTIFACT.format(run=run, attempt=attempt)
            ev = evaluation(sim, (unit,), now=current)
            ev.catalog = list(CATALOG)
            observed = ev.cycle_rows()[0]
            return ev.record_of(observed)[0], ev.baseline_state(unit)[0], ev.started_in_window(unit, ev.basis(HEAD, unit))
        for current in (NOW, NOW + 86400):
            with self.subTest(current=current):
                kind, state, starts = result(record, current)
                self.assertEqual((kind, state), ('REFUSAL', 'COMPLETE'))
                self.assertNotIn(run, starts)
        waiting = copy.deepcopy(record)
        waiting['hold']['cause'] = 'SCHEDULE_DISPATCH_RECEIPT_PENDING'
        for acknowledged in (False, True):
            with unittest.mock.patch.object(schedule.runner, 'confirm_late_schedule_receipt', return_value=acknowledged, create=True) as confirm:
                expected = ('REFUSAL', 'COMPLETE') if acknowledged else ('HOLD', 'OPEN_HOLD')
                self.assertEqual(result(waiting, NOW)[:2], expected)
                self.assertEqual(confirm.call_args.kwargs, {'token': token, 'sha': HEAD, 'unit': unit, 'child': run, 'attempt': 1})
        # The failed child of 46541783924/a1 recorded no destination telemetry. Its
        # immutable parent evidence may authenticate a pre-effect refusal after the fact.
        destination = copy.deepcopy(record)
        destination['cycle'].pop('runner_sha', None)
        destination['finops']['alert'] = None
        destination['hold']['cause'] = 'SCHEDULE_DESTINATION_NOT_FREE'
        with unittest.mock.patch.object(runner, 'historical_schedule_intent') as proof:
            self.assertEqual(result(destination, NOW)[:2], ('REFUSAL', 'COMPLETE'))
            self.assertEqual(proof.call_args.args[2:], (token, HEAD, [unit], run, 1))
            self.assertEqual(proof.call_args.kwargs, {'conclusion': 'failure'})
            same_runner = copy.deepcopy(destination)
            same_runner['cycle']['runner_sha'] = HEAD
            same_runner['destination_waits'] = []
            self.assertEqual(result(same_runner, NOW)[:2], ('REFUSAL', 'COMPLETE'))
            proof.side_effect = runner.Hold('SCHEDULE_ARTIFACT_ABSENT', 'no parent receipt')
            self.assertEqual(result(destination, NOW)[:2], ('HOLD', 'OPEN_HOLD'))

            proof.reset_mock(side_effect=True)
            for name, change in (
                    ('admitted', lambda r: r.update(schedule_decision={'key': token.split('.')[-1]})),
                    ('different runner', lambda r: r['cycle'].update(runner_sha=NEW)),
                    ('governed resume', lambda r: r.update(governed_origin={'decision': token, 'child': run, 'attempt': 1})),
                    ('DEV result', lambda r: r.update(dev_result={'units': [unit]})),
                    ('destination wait', lambda r: r.update(destination_waits=[{'stage': 'build', 'units': [unit]}])),
                    ('dispatch', lambda r: r['hold'].update(dispatches=1)),
                    ('stage', lambda r: r['stages'].append(REAL['records']['45295882505']['stages'][0])),
                    ('alert', lambda r: r['finops'].update(alert={'emitted_levels': [50]})),
                    ('unknown measurement', lambda r: r['finops'].pop('measurement')),
                    ('unknown build', lambda r: r['continuity'].pop('build_sha'))):
                with self.subTest(destination=name):
                    changed = copy.deepcopy(destination)
                    change(changed)
                    self.assertEqual(result(changed, NOW)[:2], ('HOLD', 'OPEN_HOLD'))
            rerun = copy.deepcopy(destination)
            rerun['cycle'].update(attempt='2', op_id=runner.cycle_op_id(str(run), '2'))
            self.assertEqual(result(rerun, NOW, attempt=2)[:2], ('HOLD', 'OPEN_HOLD'))
            proof.assert_not_called()
        for change in (lambda r: r['hold'].update(decision=token[:-1] + 'c'), lambda r: r['hold'].update(dispatches=1),
                       lambda r: r['hold'].update(cause='SCHEDULE_PRIOR_INTENT_UNKNOWN'),
                       lambda r: r['hold'].update(cause='SCHEDULE_ARTIFACT_ABSENT'), lambda r: r.update(schedule_decision={}),
                       lambda r: r.update(stages=[REAL['records']['45295882505']['stages'][0]]),
                       lambda r: r['cycle'].update(window='another-window'), lambda r: r['finops'].update(preflights=[{}])):
            changed = copy.deepcopy(record)
            change(changed)
            self.assertEqual(result(changed, NOW)[:2], ('HOLD', 'OPEN_HOLD'))

    def test_the_two_refused_resumes_are_skipped_the_complete_resume_is_the_baseline(self):
        sim = Sim().only(45296244455, 45296153695, 45295882505)
        state = evaluation(sim).cycle_state('python3-13')
        self.assertEqual((state[0], state[2]['id']), ('COMPLETE', 45295882505))
        # ... and the refusals alone leave nothing: they ran nothing and opened nothing
        self.assertEqual(evaluation(Sim().only(45296244455, 45296153695)).cycle_state('python3-13'), ('NONE',))

    def test_the_hold_of_the_first_cycle_is_open_until_the_resume_completes_it(self):
        only_hold = decide(Sim().only(45293993948))
        self.assertEqual((only_hold['decision'], only_hold['code']), ('HOLD', 'UNIT_OPEN_HOLD'))
        self.assertEqual(only_hold['data'], {
            'run': 45293993948, 'window': 'dev-v2-cycle-r45293993948', 'stage': 'independent_read',
            'hold_code': 'DESTINATION_UNKNOWN', 'outcome': 'HOLD', 'attempts_used': 1, 'max_attempts': 3})
        resumed = decide(Sim().only(45293993948, 45295882505))
        self.assertEqual(resumed['decision'], 'NO_CHANGE')

    def test_a_hold_at_the_build_of_the_first_real_proof_is_open_and_names_the_stage(self):
        unit = decide(Sim().only(45206840659))
        self.assertEqual((unit['code'], unit['data']['stage'], unit['data']['hold_code']), ('UNIT_OPEN_HOLD', 'build', 'AMBIGUOUS'))

    def test_the_complete_cycle_of_cut_2_has_no_continuity_and_its_sha_is_the_start_sha(self):
        sim = Sim(head=NEW).only(45218662124)
        sim.ci = [run_row(sim.ci[0], head_sha=NEW)]
        record = evaluate(sim, sha=NEW)
        unit = unit_of(record)
        self.assertEqual(unit['baseline']['build_sha'], '5a5a75e67564acc274eb12622452f82e916aad3d')
        self.assertEqual(unit['decision'], 'NO_CHANGE')     # the real files did not change, read by GET at that commit
        self.assertIn(('GET', f'/repos/{R}/contents/{FRAMEWORK}', {'ref': '5a5a75e67564acc274eb12622452f82e916aad3d'}), sim.calls)

    def test_a_unit_with_no_cycle_in_the_records_is_NO_BASELINE_never_NO_CHANGE(self):
        for unit in ('go1-26', 'java21', 'nodejs24'):
            with self.subTest(unit=unit):
                decided = decide(Sim(), unit)
                self.assertEqual((decided['decision'], decided['code']), ('HOLD', 'NO_BASELINE'))

    def test_the_real_listing_is_read_whole_and_the_rows_are_cycle_runs(self):
        rows = evaluation(Sim()).cycle_rows()
        self.assertEqual([row['id'] for row in rows], sorted((row['id'] for row in REAL['cycle']), reverse=True))
        self.assertEqual({row['resume'] for row in rows}, {None, '45218662124', '45293993948', '45293993947'})


class DecisionTests(unittest.TestCase):
    """NO_CHANGE, ELIGIBLE and the reason of each change of the basis."""

    def test_no_change_carries_what_it_proves_and_what_it_does_not(self):
        unit = decide(baseline_sim())
        self.assertEqual(unit['decision'], 'NO_CHANGE')
        self.assertEqual(unit['proves'], list(schedule.PROVES) + list(schedule.PROVES_SECOND_SOURCE))
        self.assertEqual(unit['dedup_key'], None)
        self.assertTrue(any('upstream' in text for text in unit['does_not_prove']))
        self.assertTrue(any('stable' in text for text in unit['does_not_prove']))

    def test_a_changed_recipe_is_ELIGIBLE_with_the_source_reason_and_the_key(self):
        sim = baseline_sim(**{FRAMEWORK: old_recipe_with(lambda text: text + '# older\n')})
        unit = decide(sim, sha=NEW)
        self.assertEqual((unit['decision'], unit['code'], unit['reasons']), ('ELIGIBLE', 'ELIGIBLE', ['SOURCE_CHANGED']))
        self.assertRegex(unit['dedup_key'], r'^[0-9a-f]{64}$')
        self.assertEqual(unit['window'], '2026-11-24T00:00:00Z')
        self.assertEqual(unit['version'], facts.fingerprint(unit['basis']))

    def test_a_changed_package_list_changes_source_and_components(self):
        sim = baseline_sim(**{FRAMEWORK: old_recipe_with(lambda text: text.replace('python-3.13', 'python-3.12'))})
        self.assertEqual(decide(sim, sha=NEW)['reasons'], ['SOURCE_CHANGED', 'COMPONENTS_CHANGED'])

    def test_a_new_reevaluation_request_changes_only_the_reevaluation(self):
        entry = {'id': 'req-1', 'unit': 'python3-13', 'requested_on': '2026-11-20', 'requested_by': 'owner',
                 'reason': 'reassess', 'reference': 'ref-1'}
        policy = {'policy': 'reevaluation', 'schema_version': 1, 'entries': [entry]}
        sim = baseline_sim(**{REEVALUATION: json.dumps(policy).encode()})
        self.assertEqual(decide(sim, sha=NEW)['reasons'], ['REEVALUATION_CHANGED'])

    def test_a_changed_promotion_policy_changes_only_the_policy(self):
        real = json.loads((ROOT / POLICY).read_text(encoding='utf-8'))
        real['soak_hours'] = 5
        sim = baseline_sim(**{POLICY: json.dumps(real).encode()})
        self.assertEqual(decide(sim, sha=NEW)['reasons'], ['POLICY_CHANGED'])

    def policy_at_the_baseline(self, edit):
        document = json.loads((ROOT / POLICY).read_text(encoding='utf-8'))
        edit(document)
        return baseline_sim(**{POLICY: json.dumps(document).encode()})

    def test_a_unit_entering_or_leaving_the_policy_is_not_a_change_of_the_policy_of_another_unit(self):
        """Cron 45695432888: the new families of #276 were added to policies/promotion/DEV.json and python3-13 was ELIGIBLE for POLICY_CHANGED."""
        real = json.loads((ROOT / POLICY).read_text(encoding='utf-8'))
        newcomers = {'go1-27', 'nodejs26', 'python3-15'}
        self.assertTrue(newcomers <= {entry['unit'] for entry in real['units']})
        before = self.policy_at_the_baseline(lambda d: d.update(units=[e for e in d['units'] if e['unit'] not in newcomers]))
        unit = decide(before, sha=NEW)
        self.assertEqual((unit['decision'], unit['reasons']), ('NO_CHANGE', []))                  # nine units then, twelve now
        for dropped in (newcomers, {'go1-26'}, {'dotnet10', 'java21'}):
            with self.subTest(dropped=sorted(dropped)):
                sim = self.policy_at_the_baseline(lambda d: d.update(units=[e for e in d['units'] if e['unit'] not in dropped]))
                self.assertEqual(decide(sim, sha=NEW)['decision'], 'NO_CHANGE')
        # the policy of the unit itself, and the global fields, are still a change
        sim = self.policy_at_the_baseline(lambda d: d.update(units=[e for e in d['units'] if e['unit'] != 'python3-13']))
        self.assertEqual(decide(sim, sha=NEW)['reasons'], ['POLICY_CHANGED'])                      # the unit was not in the policy then
        for field, value in (('soak_hours', 7), ('enabled', False)):
            with self.subTest(field=field):
                sim = self.policy_at_the_baseline(lambda d: d.update({field: value}))
                self.assertEqual(decide(sim, sha=NEW)['reasons'], ['POLICY_CHANGED'])

    def test_the_projection_of_the_policy_does_not_loosen_the_reading_of_the_whole_file(self):
        """The file is still validated whole: another unit's entry that is malformed, or a policy that is not readable, is a hold."""
        def bad_members(document):
            for entry in document['units']:
                if entry['unit'] == 'go1-26':
                    entry['members'] = ['go1-26']
        unit = decide(self.policy_at_the_baseline(bad_members), sha=NEW)
        self.assertEqual((unit['decision'], unit['code']), ('HOLD', 'POLICY_NOT_READ'))
        unit = decide(self.policy_at_the_baseline(lambda d: d['units'].append({'unit': 'not-in-the-catalog', 'members': ['x']})), sha=NEW)
        self.assertEqual((unit['decision'], unit['code']), ('HOLD', 'POLICY_NOT_READ'))
        unit = decide(baseline_sim(**{POLICY: b'{"policy":"promotion"}'}), sha=NEW)
        self.assertEqual((unit['decision'], unit['code']), ('HOLD', 'POLICY_NOT_READ'))
        # the whole-policy hash is still what policy() gives with no unit; the projection is of the unit, equal for two policies that differ elsewhere
        ev = evaluation(Sim())
        ev.catalog = list(CATALOG)
        data = (ROOT / POLICY).read_bytes()
        other = json.loads(data)
        other['units'] = [entry for entry in other['units'] if entry['unit'] != 'go1-26']
        whole = [ev.policy(HEAD, lambda path, raw=raw: raw)[0] for raw in (data, json.dumps(other).encode())]
        part = [ev.policy(HEAD, lambda path, raw=raw: raw, 'python3-13')[0] for raw in (data, json.dumps(other).encode())]
        self.assertNotEqual(whole[0], whole[1])
        self.assertEqual(part[0], part[1])
        self.assertNotEqual(part[0], ev.policy(HEAD, lambda path: data, 'go1-26')[0])

    def test_a_change_of_a_file_no_fact_hashes_is_not_a_change(self):
        # the evaluator proves only what the facts say: an unrelated file at the baseline commit changes nothing
        sim = baseline_sim(**{'README.md': b'another text\n'})
        self.assertEqual(decide(sim, sha=NEW)['decision'], 'NO_CHANGE')

    def test_the_key_is_stable_and_depends_on_unit_version_and_window(self):
        sim = baseline_sim(**{FRAMEWORK: old_recipe_with(lambda text: text + '# older\n')})
        first, again = decide(sim, sha=NEW), decide(sim, sha=NEW)
        self.assertEqual(first['dedup_key'], again['dedup_key'])
        later = decide(sim, sha=NEW, now=NOW + 86400)
        self.assertNotEqual(first['dedup_key'], later['dedup_key'])
        self.assertEqual(later['window'], '2026-11-25T00:00:00Z')
        same_window = decide(sim, sha=NEW, now=NOW + 3600)
        self.assertEqual(first['dedup_key'], same_window['dedup_key'])
        other = baseline_sim(**{FRAMEWORK: old_recipe_with(lambda text: text + '# older\n')})
        other.records[45295882505] = derived(other.records[45295882505], 45295882505, unit='python3-14', build_sha=OLD)
        other.cycle[0]['display_title'] = f'cycle DEV python3-14 at {HEAD}'
        other.contents[(OLD, 'pipeline/frameworks/python3-14.yaml')] = old_recipe_with(lambda text: text + '# older\n')
        self.assertNotEqual(first['dedup_key'], decide(other, 'python3-14', sha=NEW)['dedup_key'])

    def test_the_key_is_the_hash_of_the_unit_the_version_and_the_window_each_on_its_own(self):
        basis = {'source': 'a' * 64, 'components': 'b' * 64, 'reevaluation': 'c' * 64, 'policy': 'd' * 64}
        key = schedule.dedup_key('python3-13', basis, '2026-11-24T00:00:00Z')
        self.assertRegex(key, r'^[0-9a-f]{64}$')
        self.assertEqual(key, schedule.dedup_key('python3-13', dict(basis), '2026-11-24T00:00:00Z'))
        self.assertNotEqual(key, schedule.dedup_key('python3-14', basis, '2026-11-24T00:00:00Z'))
        self.assertNotEqual(key, schedule.dedup_key('python3-13', basis, '2026-11-25T00:00:00Z'))
        for name in basis:
            self.assertNotEqual(key, schedule.dedup_key('python3-13', dict(basis, **{name: 'e' * 64}), '2026-11-24T00:00:00Z'), name)
        self.assertEqual(len({schedule.dedup_key('python3-13', basis, window) for window in
                              ('2026-11-24T00:00:00Z', '2026-11-24T06:00:00Z', '2026-11-25T00:00:00Z')}), 3)

    def test_a_key_of_the_same_unit_version_and_window_is_found_in_the_cycles_of_the_window(self):
        # a resume at the new head (created in the window) whose build was at the older commit: the unit would be
        # ELIGIBLE by the build, but a cycle of the same version already started in this window
        sim = baseline_sim(**{FRAMEWORK: old_recipe_with(lambda text: text + '# older\n')})
        sim.records[45295882505] = derived(sim.records[45295882505], 45295882505, build_sha=OLD, source_sha=NEW)
        sim.cycle[0].update(head_sha=NEW, display_title=f'cycle DEV python3-13 at {NEW}', created_at=stamp(NOW - 600))
        unit = decide(sim, sha=NEW)
        self.assertEqual(unit['code'], 'KEY_ALREADY_STARTED')
        self.assertEqual(unit['data']['runs'], [45295882505])
        self.assertEqual(unit['data']['window'], '2026-11-24T00:00:00Z')
        self.assertRegex(unit['data']['dedup_key'], r'^[0-9a-f]{64}$')

    def test_a_cycle_of_another_window_does_not_count_for_the_key(self):
        sim = baseline_sim(**{FRAMEWORK: old_recipe_with(lambda text: text + '# older\n')})
        sim.records[45295882505] = derived(sim.records[45295882505], 45295882505, build_sha=OLD, source_sha=NEW)
        sim.cycle[0].update(head_sha=NEW, display_title=f'cycle DEV python3-13 at {NEW}', created_at=stamp(NOW - 3 * 86400))
        self.assertEqual(decide(sim, sha=NEW)['decision'], 'ELIGIBLE')

    def test_a_cycle_of_the_same_window_at_another_version_does_not_count_for_the_key(self):
        sim = baseline_sim(**{FRAMEWORK: old_recipe_with(lambda text: text + '# older\n')})
        # the run at OLD (another basis) created in this window: not the same version
        sim.cycle[0].update(head_sha=OLD, display_title=f'cycle DEV python3-13 at {OLD}', created_at=stamp(NOW - 600))
        self.assertEqual(decide(sim, sha=NEW)['decision'], 'ELIGIBLE')

    def test_a_refused_resume_of_the_window_does_not_count_for_the_key(self):
        sim = baseline_sim(**{FRAMEWORK: old_recipe_with(lambda text: text + '# older\n')})
        refusal = derived(REAL['records']['45296153695'], 45296153695)
        sim.add_run(45296153695, 'python3-13', NEW, record=refusal, created=NOW - 300, resume=45295882505)
        self.assertEqual(decide(sim, sha=NEW)['decision'], 'ELIGIBLE')


class UnitHoldTests(unittest.TestCase):
    """The per-unit checks, each with its own code."""

    def test_a_unit_outside_the_catalog_is_a_hold(self):
        record = evaluate(Sim(), ('python3-13', 'ruby3-3'))
        self.assertEqual((unit_of(record, 'ruby3-3')['decision'], unit_of(record, 'ruby3-3')['code']),
                         ('HOLD', 'UNIT_NOT_IN_CATALOG'))
        self.assertEqual(unit_of(record)['decision'], 'NO_CHANGE')
        self.assertEqual(record['verdict']['decision'], 'HOLD')

    def test_a_member_is_not_a_unit(self):
        record = evaluate(Sim(), ('python3-13-dev',))
        self.assertEqual(unit_of(record, 'python3-13-dev')['code'], 'UNIT_NOT_IN_CATALOG')

    def test_inputs_out_of_form_are_a_hold_of_the_evaluation_with_the_reason(self):
        for text in ('Python3', 'a  b', ' a', 'a ', 'a;b', 'a b a', 'a' + '0' * 63, '-a'):
            with self.subTest(text=text):
                with self.assertRaises(schedule.Refused):
                    schedule._units(text)
        sim = Sim()
        record = evaluate(sim, (), input_error='units must be unit ids separated by single spaces, each once')
        self.assertEqual(codes(record), ['INPUT_INVALID'])
        self.assertEqual(record['units'], [])
        self.assertEqual(record['gates']['stop']['code'], 'INPUT_INVALID')
        self.assertEqual(sim.calls, [])    # nothing is read for an input that is not well formed
        self.assertEqual(schedule._units(''), [])
        self.assertEqual(schedule._units('go1-26 python3-13'), ['go1-26', 'python3-13'])

    def test_more_units_than_the_budget_stop_the_evaluation_before_any_read(self):
        sim = Sim()
        record = evaluate(sim, UNITS, params={'max_units': 3})
        self.assertEqual(codes(record), ['BUDGET_UNITS'])
        self.assertEqual({item['code'] for item in record['units']}, {'BUDGET_UNITS'})
        self.assertEqual(record['gates']['stop']['limit'], 3)
        self.assertEqual([call for call in sim.calls if 'contents' in call[1] or 'artifacts' in call[1]], [])

    def test_the_whole_catalog_is_evaluated_when_no_unit_is_asked_for(self):
        record = evaluate(Sim(), ())
        self.assertEqual([item['unit'] for item in record['units']], list(UNITS))
        self.assertEqual(unit_of(record)['decision'], 'NO_CHANGE')

    def test_the_catalog_that_cannot_be_read_stops_the_evaluation(self):
        def broken(arguments):
            raise schedule.catalog_unit.Refused('the CLI could not be run')
        record = evaluate(Sim(), ('python3-13',), ask_=broken)
        self.assertEqual(codes(record), ['CATALOG_NOT_READ'])
        self.assertEqual(unit_of(record)['decision'], 'HOLD')

    def test_a_catalog_that_fails_at_the_first_or_after_the_first_answer_stops_the_evaluation(self):
        for label, fails in (('first answer', lambda number: number == 1), ('after the first', lambda number: number > 1)):
            with self.subTest(label=label):
                calls = []

                def once(arguments, fails=fails, calls=calls):
                    calls.append(arguments[0])
                    if fails(len(calls)):
                        raise schedule.catalog_unit.Refused('the CLI could not be run')
                    return ask(arguments)
                sim = Sim()
                record = evaluate(sim, ('python3-13',), ask_=once)
                self.assertEqual(codes(record), ['CATALOG_NOT_READ'])
                self.assertEqual(unit_of(record)['decision'], 'HOLD')
                self.assertEqual([call for call in sim.calls if 'contents' in call[1] or 'artifacts' in call[1]], [])

    def test_a_catalog_whose_list_and_validate_disagree_stops_the_evaluation(self):
        def disagree(arguments):
            code, document = ask(arguments)
            if arguments[0] == 'validate':
                document['units'] = [dict(item, members=item['members'][:1]) for item in document['units']]
                document['artifacts'] = document['artifacts'][:1]
            return code, document
        self.assertEqual(codes(evaluate(Sim(), ('python3-13',), ask_=disagree)), ['CATALOG_NOT_READ'])

    def test_a_unit_the_promotion_policy_does_not_list_is_not_eligible(self):
        policy = json.loads((ROOT / POLICY).read_text(encoding='utf-8'))
        policy['units'] = [entry for entry in policy['units'] if entry['unit'] != 'python3-13']
        data = json.dumps(policy).encode()
        read = real_reader()
        local = (lambda path: data if path == POLICY else read(path), facts._lister(ROOT))
        unit = decide(Sim(), local=local)
        self.assertEqual((unit['decision'], unit['code']), ('HOLD', 'UNIT_NOT_IN_POLICY'))

    def test_a_disabled_promotion_policy_is_a_hold(self):
        policy = json.loads((ROOT / POLICY).read_text(encoding='utf-8'))
        policy['enabled'] = False
        data = json.dumps(policy).encode()
        read = real_reader()
        unit = decide(Sim(), local=(lambda path: data if path == POLICY else read(path), facts._lister(ROOT)))
        self.assertEqual(unit['code'], 'POLICY_DISABLED')

    def test_a_policy_that_cannot_be_read_is_a_hold_with_the_reason(self):
        read = real_reader()
        for label, data in (('absent', None), ('not json', b'{'), ('repeated key', b'{"a":1,"a":2}'),
                            ('not the contract', b'{"policy":"promotion"}')):
            with self.subTest(label=label):
                unit = decide(Sim(), local=(lambda path, data=data: data if path == POLICY else read(path), facts._lister(ROOT)))
                self.assertEqual(unit['code'], 'POLICY_NOT_READ')
                if data is None:
                    self.assertEqual(unit['data']['reason'], 'the policy file is absent')
                else:
                    self.assertNotEqual(unit['data']['reason'], 'the policy file is absent')

    def test_the_route_gate_of_216_refuses_a_route_unit_without_its_declaration(self):
        unit = decide(Sim(), 'nodejs22', origins={})
        self.assertEqual((unit['decision'], unit['code']), ('HOLD', 'ROUTE_GATE_REFUSED'))
        self.assertIn('nodejs22', unit['data']['reason'])
        self.assertEqual(decide(Sim(), 'dotnet10', origins={})['code'], 'ROUTE_GATE_REFUSED')

    def test_the_route_gate_takes_the_declaration_and_records_the_route(self):
        unit = decide(Sim(), 'nodejs22')
        self.assertEqual(unit['code'], 'NO_BASELINE')                 # past the gate: no cycle of the unit
        self.assertEqual({name: unit['route'][name] for name in ('origin', 'packages', 'gates')},
                         {'origin': 'rota-alternativa', 'packages': ['image-base-nodejs-22'], 'gates': ['node']})
        self.assertEqual(sorted(unit['route']['evidence']), ['anchors', 'decisions', 'deliveries', 'pinned_versions', 'real_release', 'real_release_absent'])
        wolfi = decide(Sim(), 'python3-13')
        self.assertEqual(wolfi['route'], {'origin': 'wolfi', 'packages': [], 'gates': []})

    def test_a_declaration_that_contradicts_the_recipes_is_refused_by_the_gate(self):
        wrong = {'schema_version': 1, 'units': {'python3-13': {'origin': 'rota-alternativa', 'packages': ['image-base-nodejs-22']}}}
        unit = decide(Sim(), 'python3-13', origins=route.load_declaration(self._declaration(wrong)), origins_sha256='0' * 64)
        self.assertEqual(unit['code'], 'ROUTE_GATE_REFUSED')

    def _declaration(self, document):
        folder = tempfile.mkdtemp()
        self.addCleanup(lambda: __import__('shutil').rmtree(folder, ignore_errors=True))
        path = Path(folder) / 'origins.json'
        path.write_text(json.dumps(document), encoding='utf-8')
        return path

    def test_a_cycle_in_flight_of_the_unit_is_a_hold(self):
        # Cut 3c-1c: a cycle in flight is the normal state of a clock that starts cycles, so the unit is DEFERRED (it keeps the
        # code CYCLE_IN_FLIGHT and the run), never HOLD and never ELIGIBLE. The red case is the stuck cycle, tested below.
        for status in ('in_progress', 'queued', 'waiting', 'pending', 'requested'):
            with self.subTest(status=status):
                sim = Sim()
                sim.add_run(45299999999, 'python3-13', HEAD, status=status, conclusion=None)
                unit = decide(sim)
                self.assertEqual((unit['decision'], unit['code']), ('DEFERRED', 'CYCLE_IN_FLIGHT'))
                self.assertEqual(unit['data'], {'run': 45299999999, 'status': status, 'created_at': stamp(NOW - 600),
                                                'age_minutes': 10, 'limit_minutes': 680})
                self.assertEqual((unit['reasons'], unit['dedup_key']), ([], None))   # nothing is decided, nothing can start

    def test_a_cycle_in_flight_of_another_unit_does_not_hold_this_one(self):
        sim = Sim()
        sim.add_run(45299999999, 'go1-26', HEAD, status='in_progress', conclusion=None)
        self.assertEqual(decide(sim)['decision'], 'NO_CHANGE')
        self.assertEqual(decide(sim, 'go1-26')['decision'], 'DEFERRED')
        self.assertEqual(decide(sim, 'go1-26')['code'], 'CYCLE_IN_FLIGHT')

    def test_a_batch_cycle_in_flight_holds_each_unit_of_the_batch(self):
        sim = Sim()
        sim.add_run(45299999999, 'go1-26 python3-13', HEAD, status='in_progress', conclusion=None)
        self.assertEqual(decide(sim)['code'], 'CYCLE_IN_FLIGHT')
        self.assertEqual(decide(sim, 'go1-26')['code'], 'CYCLE_IN_FLIGHT')
        self.assertEqual({decide(sim)['decision'], decide(sim, 'go1-26')['decision']}, {'DEFERRED'})

    def test_a_cycle_in_flight_older_than_the_limit_is_stuck_and_a_red_hold(self):
        limit = 680
        for age, expected in ((limit - 1, 'DEFERRED'), (limit, 'DEFERRED'), (limit + 1, 'HOLD'), (3 * limit, 'HOLD')):
            with self.subTest(age_minutes=age):
                sim = Sim()
                sim.add_run(45299999999, 'python3-13', HEAD, status='in_progress', conclusion=None, created=NOW - age * 60)
                unit = decide(sim)
                self.assertEqual(unit['decision'], expected)
                self.assertEqual(unit['code'], 'CYCLE_IN_FLIGHT' if expected == 'DEFERRED' else 'CYCLE_STUCK')
                self.assertEqual((unit['data']['run'], unit['data']['age_minutes'], unit['data']['limit_minutes']),
                                 (45299999999, age, limit))
        sim = Sim()
        sim.add_run(45299999999, 'python3-13', HEAD, status='queued', conclusion=None, created=NOW - 700 * 60)
        record = evaluate(sim)
        self.assertEqual(record['verdict']['decision'], 'HOLD')
        self.assertEqual(record['verdict']['indeterminate'], [{'unit': 'python3-13', 'code': 'CYCLE_STUCK'}])
        self.assertEqual(evaluate(sim, params={'max_in_flight_minutes': 720})['verdict']['decision'], 'DEFERRED')   # the parameter rules

    def test_a_cycle_in_flight_is_never_eligible_even_when_the_basis_changed(self):
        sim = baseline_sim(**{FRAMEWORK: old_recipe_with(lambda text: text + '# older\n')})
        sim.add_run(45299999999, 'python3-13', NEW, status='in_progress', conclusion=None)
        sim.ci = [run_row(sim.ci[0], head_sha=NEW)]
        record = evaluate(sim, sha=NEW)
        self.assertEqual((unit_of(record)['decision'], unit_of(record)['reasons'], unit_of(record)['dedup_key']),
                         ('DEFERRED', [], None))
        self.assertEqual((record['verdict']['decision'], record['verdict']['eligible']), ('DEFERRED', []))

    def test_a_newer_hold_after_the_complete_cycle_is_open_and_names_the_attempts(self):
        sim = Sim()
        newer = derived(REAL['records']['45293993948'], 45299999999)
        sim.add_run(45299999999, 'python3-13', HEAD, record=newer)
        unit = decide(sim)
        self.assertEqual(unit['code'], 'UNIT_OPEN_HOLD')
        self.assertEqual(unit['data']['run'], 45299999999)

    def test_a_resumed_hold_counts_its_chain_of_attempts(self):
        sim = Sim().only()
        record = derived(REAL['records']['45295882505'], 45299999999, outcome='HOLD')
        record['hold'] = {'code': 'RETRY_NOT_AUTHORIZED', 'detail': 'x', 'stage': 'sign', 'units': ['python3-13'],
                          'expected_title': None, 'observed_title': None, 'evidence': None}
        sim.cycle = copy.deepcopy(REAL['cycle'])
        sim.only(45293993948)
        sim.add_run(45299999999, 'python3-13', HEAD, record=record, resume=45293993948)
        sim.records[45299999999]['resumed_from']['chain'] = [{'run_id': 45293993948, 'attempt': 1}, {'run_id': 45299999990, 'attempt': 1}]
        unit = decide(sim)
        self.assertEqual((unit['code'], unit['data']['hold_code'], unit['data']['attempts_used']), ('UNIT_OPEN_HOLD', 'RETRY_NOT_AUTHORIZED', 3))

    def test_a_listing_that_cannot_be_read_is_a_hold(self):
        for answer in ((500, None), (404, None), (200, {'total_count': 1, 'workflow_runs': 'x'}),
                       (200, {'total_count': 'x'}), OSError('lost')):
            with self.subTest(answer=repr(answer)):
                sim = Sim()
                sim.answers = [('/workflows/cycle-dev.yml/runs', answer)]
                self.assertEqual(decide(sim)['code'], 'CYCLE_HISTORY_NOT_READ')

    def test_a_listing_cut_before_its_end_is_not_read(self):
        sim = Sim()
        sim.answers = [('/workflows/cycle-dev.yml/runs', (200, {'total_count': 50, 'workflow_runs': []}))]
        self.assertEqual(decide(sim)['code'], 'CYCLE_HISTORY_NOT_READ')

    def test_a_run_that_does_not_read_as_a_cycle_run_is_ambiguous(self):
        for change in ({'display_title': 'something else'}, {'display_title': 'cycle DEV A at ' + 'b' * 40},
                       {'path': '.github/workflows/promote-dev.yml'}, {'head_sha': 'short'}, {'created_at': 'yesterday'},
                       {'repository': {'full_name': 'other/repo'}}, {'run_attempt': 'one'}):
            with self.subTest(change=change):
                sim = Sim()
                sim.cycle[0].update(change)
                self.assertEqual(decide(sim)['code'], 'CYCLE_HISTORY_AMBIGUOUS')

    def test_a_status_that_is_neither_active_nor_completed_is_ambiguous(self):
        sim = Sim()
        sim.add_run(45299999999, 'python3-13', HEAD, status='weird', conclusion=None)
        self.assertEqual(decide(sim)['code'], 'CYCLE_HISTORY_AMBIGUOUS')

    def test_a_record_that_cannot_be_read_is_a_hold(self):
        cases = {
            'no artifact': lambda sim: sim.artifacts.update({45295882505: []}),
            'two artifacts': lambda sim: sim.artifacts.update({45295882505: sim.artifact_rows(45295882505) * 2}),
            'expired': lambda sim: sim.artifacts.update({45295882505: [dict(sim.artifact_rows(45295882505)[0], expired=True)]}),
            'another name': lambda sim: sim.artifacts.update({45295882505: [dict(sim.artifact_rows(45295882505)[0], name='x')]}),
            'no digest': lambda sim: sim.artifacts.update({45295882505: [{k: v for k, v in sim.artifact_rows(45295882505)[0].items() if k != 'digest'}]}),
            'another digest': lambda sim: sim.artifacts.update({45295882505: [dict(sim.artifact_rows(45295882505)[0], digest='sha256:' + '0' * 64)]}),
            'transport': lambda sim: setattr(sim, 'refuse_fetch', runner.Hold('ARTIFACT_TRANSPORT', 'lost')),
            'listing refused': lambda sim: sim.answers.append(('/runs/45295882505/artifacts', (500, None))),
        }
        for label, change in cases.items():
            with self.subTest(label=label):
                sim = Sim().only(45295882505)
                change(sim)
                sim.artifact_rows(45295882505)
                unit = decide(sim)
                # a listed record that expired is the one case that is not unread: it is BASELINE_EXPIRED (3c-1b)
                expected = 'BASELINE_EXPIRED' if label == 'expired' else 'CYCLE_RECORD_NOT_READ'
                self.assertEqual((unit['decision'], unit['code']), ('HOLD', expected))
                self.assertEqual(unit['data']['run'], 45295882505)

    def test_a_record_that_is_not_a_cycle_record_of_that_run_is_invalid(self):
        def bad(label, change):
            sim = Sim().only(45295882505)
            record = copy.deepcopy(sim.records[45295882505])
            change(record)
            sim.records[45295882505] = record
            return label, sim
        for label, sim in (
                bad('another run id', lambda r: r['cycle'].update(run_id='45295882999')),
                bad('another attempt', lambda r: r['cycle'].update(attempt='2')),
                bad('another unit', lambda r: r['cycle'].update(units=['go1-26'])),
                ('a whole record of another unit than the title', (lambda sim: (sim.records.update({45295882505: derived(
                    sim.records[45295882505], 45295882505, unit='go1-26')}), sim)[1])(Sim().only(45295882505))),
                bad('not a record', lambda r: r.update(record='x')),
                bad('a stage with a wrong workflow', lambda r: r['stages'][0].update(workflow='sign-dev.yml')),
                bad('complete without the last stage', lambda r: r['stages'].pop()),
                bad('complete with a failed stage', lambda r: r['stages'][2].update(conclusion='failure')),
                bad('complete with another order', lambda r: r['stages'].reverse()),
                bad('complete without a build sha', lambda r: r['continuity'].update(build_sha=None))):
            with self.subTest(label=label):
                unit = decide(sim)
                self.assertEqual((unit['decision'], unit['code']), ('HOLD', 'CYCLE_RECORD_INVALID'), unit)

    def test_a_record_with_a_refusal_hold_at_another_stage_is_an_open_hold_not_a_refusal(self):
        sim = Sim().only()
        record = derived(REAL['records']['45296153695'], 45299999999)
        record['hold']['stage'] = 'build'
        sim.cycle = copy.deepcopy(REAL['cycle'])
        sim.only(45296153695)
        sim.records[45296153695] = derived(REAL['records']['45296153695'], 45296153695)
        sim.records[45296153695]['hold']['stage'] = 'build'
        sim.records[45296153695]['cycle']['window'] = 'dev-v2-cycle-r45296153695'
        sim.records[45296153695]['cycle']['config_sha256'] = 'c' * 64
        unit = decide(sim)
        self.assertEqual(unit['code'], 'UNIT_OPEN_HOLD')
        # a hold that names the resume but comes with stages that ran is not a refusal either
        sim.records[45296153695]['stages'] = copy.deepcopy(REAL['records']['45293993948']['stages'])
        sim.records[45296153695]['hold']['stage'] = 'resume'
        sim.records[45296153695]['continuity'] = copy.deepcopy(REAL['records']['45293993948']['continuity'])
        sim.records[45296153695]['cycle'].update(source_sha=sim.records[45296153695]['continuity']['initial_sha'])
        self.assertEqual(decide(sim)['code'], 'UNIT_OPEN_HOLD')

    def test_a_record_of_a_run_that_ended_running_is_an_open_hold(self):
        sim = Sim().only(45295882505)
        sim.records[45295882505]['outcome'] = 'RUNNING'
        sim.records[45295882505]['hold'] = None
        unit = decide(sim)
        self.assertEqual((unit['code'], unit['data']['outcome']), ('UNIT_OPEN_HOLD', 'RUNNING'))

    def test_the_facts_that_cannot_be_read_are_a_hold_and_never_an_absence(self):
        whole = file_body(b'abcdef')
        broken = {           # label -> (what the service answers, the reason the evaluator gives; None: the file is absent)
            'a file that is absent': (None, None),
            'a server error': (('raw', 500, {'message': 'boom'}), 'status 500, not a whole file'),
            'rate limited': (('raw', 403, {'message': 'rate limit'}), 'status 403, not a whole file'),
            'a whole file under a failed status': (('raw', 500, whole), 'status 500, not a whole file'),
            'not a file': (('raw', 200, {'type': 'dir'}), 'status 200, not a whole file'),
            'content cut': (('raw', 200, dict(whole, content=base64.b64encode(b'abc').decode())), 'content does not match its size or blob id'),
            'size that does not match': (('raw', 200, dict(whole, size=99)), 'content does not match its size or blob id'),
            'blob that does not match': (('raw', 200, dict(whole, sha='0' * 40)), 'content does not match its size or blob id'),
            'large file without content': (('raw', 200, {'type': 'file', 'encoding': 'none', 'content': '', 'size': 0,
                                                         'sha': blob(b'')}), 'status 200, not a whole file'),
            'not an object': (('raw', 200, ['x']), 'status 200, not a whole file'),
            'content that is not text': (('raw', 200, dict(whole, content=7)), 'status 200, not a whole file'),
        }
        for label, (value, reason) in broken.items():
            with self.subTest(label=label):
                sim = baseline_sim(**{FRAMEWORK: value})
                unit = decide(sim, sha=NEW)
                self.assertEqual((unit['decision'], unit['code']), ('HOLD', 'FACTS_NOT_READ'), unit)
                if reason is None:      # absent: the facts refuse the material that is not there
                    self.assertEqual(unit['data']['refusal'], 'MATERIAL_ABSENT')
                else:                   # anything else is not a read: the answer says why
                    self.assertEqual((unit['data']['reason'], unit['data']['path']), (reason, FRAMEWORK))

    def test_a_transport_defect_while_reading_a_commit_is_a_hold(self):
        sim = baseline_sim()
        sim.answers = [(f'/contents/{FRAMEWORK}', OSError('lost'))]
        unit = decide(sim, sha=NEW)
        self.assertEqual((unit['code'], unit['data']['reason']), ('FACTS_NOT_READ', 'OSError'))

    def test_a_folder_that_cannot_be_listed_is_a_hold(self):
        sim = baseline_sim()
        for answer in ((200, {}), (200, [{'type': 'file'}]), (500, [{'name': 'x'}]), (403, {'message': 'rate limit'})):
            with self.subTest(answer=repr(answer)):
                sim.answers = [('/contents/pipeline/melange/certificates/anchors', answer)]
                unit = decide(sim, sha=NEW)
                self.assertEqual((unit['code'], unit['data']['path']), ('FACTS_NOT_READ', 'pipeline/melange/certificates/anchors'))
                self.assertIn('not a listing', unit['data']['reason'])

    def test_a_missing_reevaluation_policy_at_the_baseline_is_a_hold_and_not_a_change(self):
        sim = baseline_sim(**{REEVALUATION: None})
        unit = decide(sim, sha=NEW)
        self.assertEqual((unit['code'], unit['data']['refusal']), ('FACTS_NOT_READ', 'REEVALUATION_NOT_READ'))

    def test_a_baseline_commit_proven_older_than_the_reevaluation_document_has_no_request_and_is_not_a_hold(self):
        """The chain of 11/11 was built before pipeline/reevaluation.json existed: their basis cannot be a red FACTS_NOT_READ for want of a file that
        did not exist. Only a commit proven to be an ancestor of the one that introduced the file counts as having no request."""
        # ``identical`` is the introducing commit itself, which holds the file: for any other commit it is a comparison that contradicts its request
        for status, expected, where in (('ahead', 'NO_CHANGE', None), ('identical', 'FACTS_NOT_READ', 'COMPARISON_NOT_READ'),
                                        ('behind', 'FACTS_NOT_READ', 'POLICY_ABSENT'), ('diverged', 'FACTS_NOT_READ', 'POLICY_ABSENT')):
            with self.subTest(status=status):
                sim = baseline_sim(**{REEVALUATION: None})
                sim.compare[OLD] = status
                unit = decide(sim, sha=NEW)
                self.assertEqual(unit['code'] if unit['decision'] == 'HOLD' else unit['decision'], expected)
                if expected == 'FACTS_NOT_READ':
                    self.assertEqual((unit['data']['refusal'], unit['data']['where']), ('REEVALUATION_NOT_READ', where))
        # the introducing commit is a literal of the code: nobody who writes to a branch chooses it by editing a file the evaluator reads, and the
        # comparison is made against it, never against a commit the baseline names
        self.assertEqual(schedule.REEVALUATION_INTRODUCED, 'bdf6b18008b333ce30216579f1f6953e3458b08c')
        self.assertRegex(schedule.REEVALUATION_INTRODUCED, r'[0-9a-f]{40}')
        sim = baseline_sim(**{REEVALUATION: None})
        sim.compare[OLD] = 'ahead'
        decide(sim, sha=NEW)
        asked = [call[1] for call in sim.calls if '/compare/' in call[1]]
        self.assertEqual(asked, [f'/repos/{R}/compare/{OLD}...{schedule.REEVALUATION_INTRODUCED}'])
        self.assertTrue(all(call[2] == {} for call in sim.calls if '/compare/' in call[1]))
        # the comparison is read once per commit, and a comparison that cannot be read is a hold, never an absent file read as no request
        sim = baseline_sim(**{REEVALUATION: None})
        sim.compare[OLD] = 'ahead'
        ev = evaluation(sim, ('python3-13',), sha=NEW)
        ev.catalog = list(CATALOG)
        ev.decide('python3-13')
        self.assertEqual([ev.predates_reevaluation(OLD) for _ in range(3)], [True, True, True])      # another unit built at that commit asks again
        self.assertEqual(len([call for call in sim.calls if '/compare/' in call[1]]), 1)
        for answer in ((403, {'message': 'Forbidden'}), (404, {'message': 'Not Found'}), (422, {'message': 'No common ancestor'}), (500, None),
                       (502, {'message': 'Bad Gateway'}), (503, None), (200, None), (200, []), (200, {}), (200, {'status': 5}), (200, {'status': None})):
            with self.subTest(answer=answer):                  # a comparison that does not answer with a status is never an ancestor
                broken = baseline_sim(**{REEVALUATION: None})
                broken.answers.append(('/compare/', answer))
                unit = decide(broken, sha=NEW)
                self.assertEqual((unit['decision'], unit['code'], unit['data']['where']), ('HOLD', 'FACTS_NOT_READ', 'COMPARISON_NOT_READ'))
        # a body that contradicts its own status is a comparison that was not read (P3 of the review of #300): each field of each case
        incoherent = (('ahead', 0, 0), ('ahead', None, 0), ('ahead', 3, 1), ('ahead', 3, None), ('ahead', -1, 0), ('ahead', '3', 0), ('ahead', True, 0),
                      ('ahead', 3.0, 0), ('identical', 0, 0), ('identical', 1, 0), ('identical', 0, 1), ('identical', None, None), ('identical', 0, None),
                      ('identical', False, False))
        for status, ahead_by, behind_by in incoherent:
            with self.subTest(status=status, ahead_by=ahead_by, behind_by=behind_by):
                broken = baseline_sim(**{REEVALUATION: None})
                body = compare_body(OLD, status, ahead_by, behind_by)
                for name, value in (('ahead_by', ahead_by), ('behind_by', behind_by)):
                    if value is None:
                        del body[name]
                broken.answers.append(('/compare/', (200, body)))
                unit = decide(broken, sha=NEW)
                self.assertEqual((unit['decision'], unit['code'], unit['data']['where']), ('HOLD', 'FACTS_NOT_READ', 'COMPARISON_NOT_READ'))
        for ahead_by in (1, 3, 170):      # the coherent body is the ancestor: ahead, not behind, about the commits that were asked for
            with self.subTest(coherent=ahead_by):
                good = baseline_sim(**{REEVALUATION: None})
                good.answers.append(('/compare/', (200, compare_body(OLD, 'ahead', ahead_by, 0))))
                self.assertEqual(decide(good, sha=NEW)['decision'], 'NO_CHANGE')
        # the answer is about the two commits that were asked for (P2 of the two reviews of the corrective): an answer about other commits is not read
        other = 'b' * 40
        asked = f'/compare/{OLD}...{schedule.REEVALUATION_INTRODUCED}'
        swapped = f'/compare/{other}...{schedule.REEVALUATION_INTRODUCED}'
        wrong_head = f'/compare/{OLD}...{other}'
        unbound = (('base_commit', {'sha': other}), ('merge_base_commit', {'sha': other}), ('base_commit', {}), ('merge_base_commit', {}),
                   ('base_commit', None), ('merge_base_commit', 'a' * 40), ('base_commit', {'sha': OLD.upper()}), ('merge_base_commit', {'sha': OLD[:7]}),
                   ('url', f'https://api.github.com/repos/{R}{swapped}'), ('html_url', f'https://github.com/{R}{swapped}'),
                   ('url', f'https://api.github.com/repos/{R}{wrong_head}'), ('html_url', f'https://github.com/{R}{wrong_head}'),
                   ('url', f'https://api.github.com/repos/{R}{asked}x'), ('html_url', None), ('url', None), ('html_url', 7))
        for field, value in unbound:
            with self.subTest(unbound=field, value=value):
                broken = baseline_sim(**{REEVALUATION: None})
                broken.answers.append(('/compare/', (200, compare_body(OLD, 'ahead', 3, 0, **{field: value}))))
                unit = decide(broken, sha=NEW)
                self.assertEqual((unit['decision'], unit['code'], unit['data']['where'], unit['data']['reason']),
                                 ('HOLD', 'FACTS_NOT_READ', 'COMPARISON_NOT_READ', 'INCOHERENT_BODY'))
        for field in ('url', 'html_url', 'base_commit', 'merge_base_commit'):      # a body that does not carry the field at all is the same
            with self.subTest(absent=field):
                broken = baseline_sim(**{REEVALUATION: None})
                body = compare_body(OLD, 'ahead', 3, 0)
                del body[field]
                broken.answers.append(('/compare/', (200, body)))
                self.assertEqual(decide(broken, sha=NEW)['data']['where'], 'COMPARISON_NOT_READ')
        # the comparison of another commit that answers ``ahead`` for the commit that was asked (the three real chains: ahead 170, behind 0)
        real = baseline_sim(**{REEVALUATION: None})
        real.answers.append(('/compare/', (200, compare_body(OLD, 'ahead', 170, 0, permalink_url='x', total_commits=170))))
        self.assertEqual(decide(real, sha=NEW)['decision'], 'NO_CHANGE')
        # the commit that introduced the document holds it: an absent document there is a refusal whatever the comparison with itself says
        for answer in (compare_body(schedule.REEVALUATION_INTRODUCED, 'identical', 0, 0),
                       compare_body(schedule.REEVALUATION_INTRODUCED, 'ahead', 3, 0)):
            with self.subTest(introducer=answer['status']):
                own = baseline_sim(build_sha=schedule.REEVALUATION_INTRODUCED, **{REEVALUATION: None})
                own.answers.append(('/compare/', (200, answer)))
                unit = decide(own, sha=NEW)
                self.assertEqual((unit['decision'], unit['code'], unit['data']['refusal']), ('HOLD', 'FACTS_NOT_READ', 'REEVALUATION_NOT_READ'))
                self.assertIn(unit['data']['where'], ('POLICY_ABSENT', 'COMPARISON_NOT_READ'))
        own = baseline_sim(build_sha=schedule.REEVALUATION_INTRODUCED, **{REEVALUATION: None})
        own.answers.append(('/compare/', (200, compare_body(schedule.REEVALUATION_INTRODUCED, 'identical', 0, 0))))
        self.assertEqual(decide(own, sha=NEW)['data']['where'], 'POLICY_ABSENT')          # the coherent ``identical``: it is read, and it is not an ancestor
        # the HTTP 200 is checked: an answer that is not a 200 is never read, whatever its body says (mutant y04 of the review)
        for http in (201, 204, 301, 304, 400, 401, 403, 404, 410, 422, 429, 500, 502, 503):
            with self.subTest(http=http):
                refused = baseline_sim(**{REEVALUATION: None})
                refused.answers.append(('/compare/', (http, compare_body(OLD, 'ahead', 5, 0))))
                unit = decide(refused, sha=NEW)
                self.assertEqual((unit['decision'], unit['code'], unit['data']['where']), ('HOLD', 'FACTS_NOT_READ', 'COMPARISON_NOT_READ'))
        for failure in (OSError('lost'), TimeoutError('slow'), ConnectionResetError('reset'), ValueError('bad')):
            with self.subTest(failure=type(failure).__name__):      # the transport failing is the comparison not read, not an evaluation error
                lost = baseline_sim(**{REEVALUATION: None})
                lost.answers.append(('/compare/', failure))
                unit = decide(lost, sha=NEW)
                self.assertEqual((unit['decision'], unit['code'], unit['data']['where'], unit['data']['reason']),
                                 ('HOLD', 'FACTS_NOT_READ', 'COMPARISON_NOT_READ', type(failure).__name__))
        # only that document: any other file absent at such a commit is still not a read
        sim = baseline_sim(**{REEVALUATION: None, FRAMEWORK: None})
        sim.compare[OLD] = 'ahead'
        unit = decide(sim, sha=NEW)
        self.assertEqual((unit['decision'], unit['code']), ('HOLD', 'FACTS_NOT_READ'))
        self.assertEqual((unit['data']['refusal'], unit['data']['where']), ('MATERIAL_ABSENT', FRAMEWORK))      # the absent recipe, not the document
        # the file of the head and a file that is there but unreadable at the baseline stay strict whatever the comparison says
        sim = baseline_sim(**{REEVALUATION: b'not json'})
        sim.compare[OLD] = 'ahead'
        unit = decide(sim, sha=NEW)
        self.assertEqual((unit['code'], unit['data']['refusal']), ('FACTS_NOT_READ', 'REEVALUATION_NOT_READ'))
        base = real_reader()
        quiet = Sim()
        head_absent = decide(quiet, local=(lambda path: None if path == REEVALUATION else base(path), facts._lister(ROOT)))
        self.assertEqual((head_absent['decision'], head_absent['code']), ('HOLD', 'FACTS_NOT_READ'))
        self.assertEqual([call for call in quiet.calls if '/compare/' in call[1]], [])          # the head is never compared: its absence is a refusal

    def test_a_missing_policy_at_the_baseline_is_a_hold_and_not_a_change(self):
        unit = decide(baseline_sim(**{POLICY: None}), sha=NEW)
        self.assertEqual(unit['code'], 'POLICY_NOT_READ')
        self.assertEqual(unit['data']['commit'], OLD)

    def test_the_commits_are_read_once_and_the_reads_are_shared_between_units(self):
        sim = baseline_sim()
        ev = evaluation(sim, ('python3-13',), sha=NEW)
        ev.catalog = list(CATALOG)
        ev.decide('python3-13')
        first = len([call for call in sim.calls if call[1].endswith(POLICY)])
        ev.decide('python3-13')
        self.assertEqual(len([call for call in sim.calls if call[1].endswith(POLICY)]), first)


class GateTests(unittest.TestCase):
    """The checks of the evaluation: they hold every ELIGIBLE unit, and leave NO_CHANGE as it is."""

    def eligible(self, **kwargs):
        sim = baseline_sim(**{FRAMEWORK: old_recipe_with(lambda text: text + '# older\n')})
        return sim

    def test_the_eligible_unit_with_every_check_passed_is_the_verdict_ELIGIBLE(self):
        record = evaluate(self.eligible(), sha=NEW)
        self.assertEqual(unit_of(record)['decision'], 'ELIGIBLE')
        self.assertEqual(record['verdict']['decision'], 'ELIGIBLE')
        self.assertEqual(record['verdict']['holds'], [])
        self.assertEqual(record['budget']['active_units'], {'selected': 1, 'limit': 8})

    def test_a_develop_that_moved_stops_the_evaluation_and_every_unit_is_a_hold(self):
        sim = Sim(head='f' * 40)
        record = evaluate(sim, ('python3-13', 'go1-26'))
        self.assertEqual(codes(record), ['DEVELOP_MOVED'])
        self.assertEqual({item['code'] for item in record['units']}, {'DEVELOP_MOVED'})
        self.assertEqual(record['gates']['develop'], {'state': 'HOLD', 'code': 'DEVELOP_MOVED', 'head': 'f' * 40, 'expected': HEAD})
        self.assertEqual([call for call in sim.calls if 'contents' in call[1] or 'artifacts' in call[1]], [])

    def test_a_head_that_cannot_be_read_stops_the_evaluation(self):
        for answer in ((500, None), (200, {}), (200, {'commit': {'sha': 'short'}}), (404, None), OSError('lost')):
            with self.subTest(answer=repr(answer)):
                sim = Sim()
                sim.answers = [('/branches/develop', answer)]
                record = evaluate(sim)
                self.assertEqual(codes(record), ['DEVELOP_NOT_READ'])
                self.assertEqual(unit_of(record)['decision'], 'HOLD')

    def test_the_push_ci_of_the_head_must_be_green(self):
        cases = {'DEVELOP_CI_ABSENT': lambda sim: setattr(sim, 'ci', []),
                 'DEVELOP_CI_RUNNING': lambda sim: sim.ci[0].update(status='in_progress', conclusion=None),
                 'DEVELOP_CI_NOT_GREEN': lambda sim: sim.ci[0].update(conclusion='failure')}
        for code, change in cases.items():
            with self.subTest(code=code):
                sim = self.eligible()
                sim.ci = [run_row(sim.ci[0], head_sha=NEW)]
                change(sim)
                record = evaluate(sim, sha=NEW)
                self.assertEqual(unit_of(record)['code'], code)
                self.assertEqual(unit_of(record)['data'], {'blockers': [code]})
                self.assertEqual(codes(record), sorted([code]) if code != 'DEVELOP_CI_ABSENT' else [code])

    def test_the_ci_of_the_head_that_is_not_a_push_ci_of_the_head_is_not_read(self):
        for change in ({'event': 'pull_request'}, {'head_branch': 'other'}, {'path': '.github/workflows/other.yml'},
                       {'head_sha': 'a' * 40}, {'status': 7}):
            with self.subTest(change=change):
                sim = Sim()
                sim.ci = [run_row(sim.ci[0], **change)]
                sim.answers = [('/workflows/ci.yml/runs', (200, {'total_count': 1, 'workflow_runs': sim.ci}))]
                self.assertEqual(evaluate(sim)['gates']['ci']['code'], 'DEVELOP_CI_NOT_READ')
        sim = Sim()
        sim.answers = [('/workflows/ci.yml/runs', (500, None))]
        self.assertEqual(evaluate(sim)['gates']['ci']['code'], 'DEVELOP_CI_NOT_READ')

    def test_a_red_rerun_after_a_green_run_is_not_green_and_a_live_rerun_holds(self):
        sim = Sim()
        sim.ci = [run_row(sim.ci[0], id=1, conclusion='success'), run_row(sim.ci[0], id=2, conclusion='failure')]
        self.assertEqual(evaluate(sim)['gates']['ci']['code'], 'DEVELOP_CI_NOT_GREEN')
        sim.ci = [run_row(sim.ci[0], id=1, conclusion='failure'), run_row(sim.ci[0], id=2, conclusion='success')]
        self.assertEqual(evaluate(sim)['gates']['ci']['state'], 'OK')

    def test_a_gate_that_fails_leaves_NO_CHANGE_as_it_is(self):
        sim = Sim()
        sim.ci = []
        record = evaluate(sim)
        self.assertEqual(unit_of(record)['decision'], 'NO_CHANGE')
        self.assertEqual(record['verdict']['decision'], 'HOLD')
        self.assertEqual(codes(record), ['DEVELOP_CI_ABSENT'])

    def test_an_active_run_of_a_writer_or_of_the_cycle_holds_the_eligible_unit(self):
        # Cut 3c-1c: the eligible unit is DEFERRED (a run is alive: it starts at a later evaluation), a green run.
        for path, label in (('.github/workflows/promote-dev.yml', 'writer'), ('.github/workflows/cycle-dev.yml', 'cycle'),
                            ('.github/workflows/build-scan-publish-dev.yml', 'build'),
                            ('.github/workflows/sign-dev.yml', 'sign'), ('.github/workflows/release-register-dev.yml', 'register'),
                            ('.github/workflows/approve-policy-dev.yml', 'approve')):
            for status in ('in_progress', 'queued'):
                with self.subTest(path=path, status=status):
                    sim = self.eligible()
                    sim.ci = [run_row(sim.ci[0], head_sha=NEW)]
                    sim.active = {status: [{'id': 777, 'path': path, 'status': status}]}
                    record = evaluate(sim, sha=NEW)
                    self.assertEqual((unit_of(record)['decision'], unit_of(record)['code']), ('DEFERRED', 'ACTIVE_RUN'))
                    self.assertEqual(unit_of(record)['data']['would_be_eligible_for'], ['SOURCE_CHANGED'])
                    self.assertEqual(record['gates']['active_runs'], {'state': 'DEFERRED', 'code': 'ACTIVE_RUN', 'runs': [777],
                                                                      'ages_minutes': {777: 10}, 'limit_minutes': 680})
                    self.assertEqual((record['verdict']['decision'], record['verdict']['eligible'], record['verdict']['indeterminate']),
                                     ('DEFERRED', [], []))

    def test_an_active_run_of_a_workflow_outside_the_destination_does_not_hold(self):
        sim = self.eligible()
        sim.ci = [run_row(sim.ci[0], head_sha=NEW)]
        sim.active = {'in_progress': [{'id': 778, 'path': '.github/workflows/ci.yml', 'status': 'in_progress'},
                                      {'id': 779, 'path': '.github/workflows/cycle-schedule.yml', 'status': 'in_progress'},
                                      {'id': 780, 'path': '.github/workflows/consumer-smoke-dev.yml', 'status': 'in_progress'}]}
        record = evaluate(sim, sha=NEW)
        self.assertEqual(record['gates']['active_runs']['state'], 'OK')
        self.assertEqual(unit_of(record)['decision'], 'ELIGIBLE')

    def test_an_active_run_older_than_the_limit_or_without_a_readable_age_is_a_red_hold(self):
        for created, expected in ((NOW - 680 * 60, 'ACTIVE_RUN'), (NOW - 681 * 60, 'ACTIVE_RUN_STUCK')):
            with self.subTest(created=created):
                sim = self.eligible()
                sim.ci = [run_row(sim.ci[0], head_sha=NEW)]
                sim.active = {'in_progress': [{'id': 777, 'path': '.github/workflows/promote-dev.yml', 'status': 'in_progress',
                                               'created_at': stamp(created)}]}
                record = evaluate(sim, sha=NEW)
                self.assertEqual(record['gates']['active_runs']['code'], expected)
                if expected == 'ACTIVE_RUN_STUCK':
                    self.assertEqual((record['verdict']['decision'], unit_of(record)['code']), ('HOLD', 'ACTIVE_RUN_STUCK'))
        for answer in ((404, {'message': 'Not Found'}), (200, {'id': 777}), (200, {'id': 777, 'created_at': 'yesterday'}),
                       (200, {'id': 1, 'created_at': stamp(NOW)}), OSError('lost')):
            with self.subTest(answer=repr(answer)):
                sim = self.eligible()
                sim.ci = [run_row(sim.ci[0], head_sha=NEW)]
                sim.active = {'in_progress': [{'id': 777, 'path': '.github/workflows/promote-dev.yml', 'status': 'in_progress'}]}
                original = sim.get

                def get(path, query, original=original, answer=answer):
                    if path == f'/repos/{R}/actions/runs/777':
                        if isinstance(answer, Exception):
                            raise answer
                        return answer
                    return original(path, query)
                sim.get = get
                record = evaluate(sim, sha=NEW)
                self.assertEqual(record['gates']['active_runs']['code'], 'ACTIVE_RUNS_NOT_READ')
                self.assertEqual(record['verdict']['decision'], 'HOLD')
        sim = self.eligible()
        sim.ci = [run_row(sim.ci[0], head_sha=NEW)]
        sim.active = {'in_progress': [{'id': 1000 + number, 'path': '.github/workflows/promote-dev.yml', 'status': 'in_progress'}
                                      for number in range(schedule.ACTIVE_RUNS_READ_LIMIT + 1)]}
        self.assertEqual(evaluate(sim, sha=NEW)['gates']['active_runs']['code'], 'ACTIVE_RUNS_NOT_READ')

    def test_active_runs_that_cannot_be_read_hold_the_eligible_unit(self):
        for answer in ((500, None), (200, {'total_count': 1, 'workflow_runs': [{'id': 1}]}), OSError('lost')):
            with self.subTest(answer=repr(answer)):
                sim = self.eligible()
                sim.ci = [run_row(sim.ci[0], head_sha=NEW)]
                original = sim.get

                def get(path, query, original=original, answer=answer):
                    if path == f'/repos/{R}/actions/runs' and 'status' in query:
                        if isinstance(answer, Exception):
                            raise answer
                        return answer
                    return original(path, query)
                sim.get = get
                record = evaluate(sim, sha=NEW)
                self.assertEqual(record['gates']['active_runs']['code'], 'ACTIVE_RUNS_NOT_READ')
                self.assertEqual(unit_of(record)['code'], 'ACTIVE_RUNS_NOT_READ')

    def test_the_decision_records_an_incomplete_page_and_the_result_of_the_full_reread(self):
        for recover in (True, False):
            with self.subTest(recover=recover):
                sim = self.eligible()
                sim.ci = [run_row(sim.ci[0], head_sha=NEW)]
                original = sim.get
                pages = []

                def get(path, query):
                    if path == f'/repos/{R}/actions/runs' and query.get('status') == 'in_progress':
                        pages.append(query['page'])
                        if len(pages) == 1 or not recover:
                            return 200, {'total_count': 1, 'workflow_runs': []}
                    return original(path, query)

                sim.get = get
                record = evaluate(sim, sha=NEW)
                gate = record['gates']['active_runs']
                # the immediate reread, then one scan after each wait of the runner (#179): five scans of a gap that stays
                self.assertEqual(pages, [1, 1] if recover else [1] * 5)
                self.assertEqual([r['state'] for r in gate['readings']],
                                 ['UNKNOWN', 'FREE'] if recover else ['UNKNOWN'] * 5)
                for reading in gate['readings'][:1 if recover else 5]:   # every reading is in the artifact, with its listing
                    first = reading['listings'][0]
                    self.assertEqual((first['status'], first['page'], first['http'], first['total_count'], first['rows']),
                                     ('in_progress', 1, 200, 1, 0))
                self.assertEqual(gate['code'], None if recover else 'ACTIVE_RUNS_NOT_READ')
                self.assertEqual(unit_of(record)['decision'], 'ELIGIBLE' if recover else 'HOLD')
                self.assertEqual(record['writes'], {'performed': False, 'dispatches': 0})

    def gap(self, closes_at=None):
        """A simulation whose listing of ``in_progress`` counts a run no page returns (total 1, no row, as the slot of 04:17Z of
        11/12 did) until the scan number ``closes_at`` (1 is the first scan); ``None``: it never closes. Returns it and the scans."""
        sim = self.eligible()
        sim.ci = [run_row(sim.ci[0], head_sha=NEW)]
        original, scans = sim.get, []

        def get(path, query):
            if path == f'/repos/{R}/actions/runs' and query.get('status') == 'in_progress' and query['page'] == 1:
                scans.append(1)
                if closes_at is None or len(scans) < closes_at:
                    return 200, {'total_count': 1, 'workflow_runs': []}
            return original(path, query)
        sim.get = get
        return sim, scans

    def test_a_gap_that_stays_waits_the_runners_waits_and_holds_with_every_reading(self):
        sim, scans = self.gap()
        naps = Naps()
        record = evaluate(sim, sha=NEW, sleep=naps)
        gate = record['gates']['active_runs']
        self.assertEqual(list(naps), list(runner.DESTINATION_GAP_WAITS))
        self.assertEqual(len(scans), 5)
        self.assertEqual((gate['state'], gate['code']), ('HOLD', 'ACTIVE_RUNS_NOT_READ'))
        self.assertEqual(len(gate['readings']), 5)
        self.assertEqual(unit_of(record)['decision'], 'HOLD')
        self.assertEqual(record['verdict']['decision'], 'HOLD')

    def test_a_gap_that_closes_on_a_later_scan_is_ok_whichever_scan_it_is(self):
        for closes_at in (2, 3, 4, 5):
            with self.subTest(closes_at=closes_at):
                sim, scans = self.gap(closes_at)
                naps = Naps()
                record = evaluate(sim, sha=NEW, sleep=naps)
                gate = record['gates']['active_runs']
                self.assertEqual(list(naps), list(runner.DESTINATION_GAP_WAITS[:closes_at - 2]))
                self.assertEqual(len(scans), closes_at)
                self.assertEqual((gate['state'], gate['code']), ('OK', None))
                self.assertEqual([r['state'] for r in gate['readings']], ['UNKNOWN'] * (closes_at - 1) + ['FREE'])
                self.assertEqual(unit_of(record)['decision'], 'ELIGIBLE')

    def test_no_incoherent_reading_releases_the_destination(self):
        for body in ({'total_count': 1, 'workflow_runs': []}, {'total_count': 2, 'workflow_runs': [{'id': 5}]},
                     {'total_count': 3, 'workflow_runs': []}):
            with self.subTest(body=body):
                sim = self.eligible()
                sim.ci = [run_row(sim.ci[0], head_sha=NEW)]
                original = sim.get

                def get(path, query, original=original, body=body):
                    if path == f'/repos/{R}/actions/runs' and query.get('status') == 'in_progress':
                        return 200, body
                    return original(path, query)
                sim.get = get
                record = evaluate(sim, sha=NEW, sleep=Naps())
                self.assertEqual(record['gates']['active_runs']['code'], 'ACTIVE_RUNS_NOT_READ')
                self.assertNotEqual(unit_of(record)['decision'], 'ELIGIBLE')
                self.assertTrue(all(r['state'] == 'UNKNOWN' for r in record['gates']['active_runs']['readings']))

    def test_the_waits_stay_inside_the_clock_deadline_and_never_release_the_destination(self):
        clock = [float(NOW)]
        sim, scans = self.gap()
        naps = Naps(clock)
        ev = evaluation(sim, sha=NEW, sleep=naps)
        ev.deadline = schedule.Deadline(lambda: clock[0], 60)
        record = ev.run()
        gate = record['gates']['active_runs']
        self.assertLessEqual(clock[0] - NOW, 60)
        self.assertFalse(ev.deadline.hit)
        self.assertNotIn('deadline', record['gates'])
        self.assertEqual((gate['state'], gate['code']), ('HOLD', 'ACTIVE_RUNS_NOT_READ'))
        self.assertEqual(unit_of(record)['decision'], 'HOLD')

    def test_a_wait_that_ran_far_past_the_deadline_is_the_deadline_hold_and_no_more_rereads_follow(self):
        clock = [float(NOW)]
        sim, scans = self.gap()
        naps = Naps(clock)

        def long_nap(seconds):   # the wait took far longer than asked
            naps(seconds)
            clock[0] += 1000
        ev = evaluation(sim, sha=NEW, sleep=long_nap)
        ev.deadline = schedule.Deadline(lambda: clock[0], 600)
        ev.reader.deadline = ev.deadline
        record = ev.run()
        self.assertEqual(list(naps), [5])
        self.assertTrue(ev.deadline.hit)
        self.assertEqual(record['gates']['deadline']['code'], 'EVALUATION_DEADLINE')
        self.assertNotEqual(unit_of(record)['decision'], 'ELIGIBLE')

    def ticking(self, sim, clock, costs, default=0.5):
        """``sim`` whose listing of ``in_progress`` moves the fake ``clock`` as it is read: ``costs`` is {number of the read: seconds
        to ADD, or ('to', seconds) to set the clock}; any other read costs ``default``."""
        original, reads = sim.get, []

        def get(path, query):
            if path == f'/repos/{R}/actions/runs' and query.get('status') == 'in_progress':
                reads.append(1)
                cost = costs.get(len(reads), default)
                if isinstance(cost, tuple):
                    clock[0] = cost[1]
                else:
                    clock[0] += cost
            return original(path, query)
        sim.get = get
        return reads

    def test_a_wait_does_not_start_when_it_and_the_next_reread_leave_the_deadline(self):
        # the shape of the slot of 11/12 as the review of #462 measured it: the first two scans end at 593.0 s of 600 s
        clock = [0.0]
        sim, _ = self.gap()
        self.ticking(sim, clock, {1: 1.0, 2: ('to', 593.0)})
        naps = Naps(clock)
        ev = evaluation(sim, sha=NEW, sleep=naps)
        ev.deadline = schedule.Deadline(lambda: clock[0], 600)
        gate = ev.active_runs()
        self.assertLessEqual(clock[0], 600)                      # no wait ran past the limit
        self.assertFalse(ev.deadline.hit)
        self.assertEqual((gate['state'], gate['code']), ('HOLD', 'ACTIVE_RUNS_NOT_READ'))
        self.assertGreaterEqual(len(gate['readings']), 2)        # what was read is still in the diagnostic
        self.assertTrue(all(r['state'] == 'UNKNOWN' for r in gate['readings']))

    def test_each_wait_starts_only_when_it_and_the_next_scan_fit_in_the_time_that_is_left(self):
        # every request takes 1 s, so the next complete scan is estimated at 5 s (five statuses). The wait k starts at
        # t_k with (wait + 5) s needed: t = 2, 8 and 24 s for the waits of 5, 15 and 30 s.
        waits = runner.DESTINATION_GAP_WAITS
        for k, (start, deadline) in enumerate(((2, 12), (8, 28), (24, 59))):
            for slack, fits in ((0, True), (-0.001, False), (5, True)):
                with self.subTest(wait=waits[k], slack=slack):
                    clock = [0.0]
                    sim, _ = self.gap()
                    self.ticking(sim, clock, {}, default=1.0)
                    naps = Naps(clock)
                    ev = evaluation(sim, sha=NEW, sleep=naps)
                    ev.deadline = schedule.Deadline(lambda: clock[0], deadline + slack)
                    gate = ev.active_runs()
                    self.assertEqual(list(naps)[:k + 1], list(waits[:k + 1]) if fits else list(waits[:k]))
                    self.assertLessEqual(clock[0], deadline + slack)
                    self.assertFalse(ev.deadline.hit)
                    self.assertEqual((gate['state'], gate['code']), ('HOLD', 'ACTIVE_RUNS_NOT_READ'))
                    self.assertTrue(all(r['state'] == 'UNKNOWN' for r in gate['readings']))
                    if not fits:   # the refusal is a reading of its own; the ones before it are kept
                        self.assertEqual(gate['readings'][-1]['listings'][0]['error'], 'DeadlineExceeded')
                        self.assertEqual(len(gate['readings']), k + 3)

    def uneven_gap(self, clock, costs):
        """A simulation whose listing of ``in_progress`` counts two runs and returns one (the slot of 04:17Z of 11/12: total 2, one row,
        then an empty page 2), so each scan reads page 1 and page 2. ``costs`` is {(scan, page): seconds} on the fake ``clock``; the
        scan number counts the page-1 reads. Returns the simulation."""
        sim = self.eligible()
        sim.ci = [run_row(sim.ci[0], head_sha=NEW)]
        original, scan = sim.get, [0]

        def get(path, query):
            if path == f'/repos/{R}/actions/runs' and query.get('status') == 'in_progress':
                scan[0] += query['page'] == 1
                clock[0] += costs.get((scan[0], query['page']), 0.25)
                rows = [{'id': 99, 'path': '.github/workflows/not-watched.yml', 'status': 'in_progress'}] if query['page'] == 1 else []
                return 200, {'total_count': 2, 'workflow_runs': rows}
            return original(path, query)
        sim.get = get
        return sim

    def test_the_wait_uses_the_slowest_request_of_the_scan_not_its_average(self):
        # page 1 takes 0.25 s and page 2 takes 8 s in each of the first two scans: they end at 573.5 s of 600 s. The average of a
        # scan is 4.125 s (5 + 5 * 4.125 = 25.6 s, under the 26.5 s left); the slowest request is 8 s (5 + 5 * 8 = 45 s, over it).
        clock = [0.0]
        sim = self.uneven_gap(clock, {(1, 2): 8.0, (2, 2): 8.0, (3, 2): 8.0})
        naps = Naps(clock)
        ev = evaluation(sim, sha=NEW, sleep=naps)
        ev.deadline = schedule.Deadline(lambda: clock[0], 600)
        clock[0] = 600 - 26.5 - 16.5      # the scans below take 2 * 8.25 s
        gate = ev.active_runs()
        self.assertEqual(list(naps), [])
        self.assertLessEqual(clock[0], 600)
        self.assertEqual((gate['state'], gate['code']), ('HOLD', 'ACTIVE_RUNS_NOT_READ'))
        self.assertEqual([r['state'] for r in gate['readings']], ['UNKNOWN'] * 3)   # the two scans and the refusal
        self.assertEqual(gate['readings'][-1]['listings'][0]['error'], 'DeadlineExceeded')

    def test_the_slowest_request_of_any_scan_is_kept_when_a_fast_scan_follows_a_slow_one(self):
        # the first scan has one request of 8 s; the second and the later ones take 0.25 s. The cost kept is 8 s, not 0.25 s
        # (the last scan): the first wait needs 5 + 5 * 8 = 45 s of the time left, which is 8.25 s less than the deadline at the start.
        waits = runner.DESTINATION_GAP_WAITS
        for slack, fits in ((0, True), (-0.001, False), (30, True)):
            with self.subTest(slack=slack):
                clock = [0.0]
                sim, _ = self.gap()
                self.ticking(sim, clock, {1: 8.0}, default=0.25)
                naps = Naps(clock)
                ev = evaluation(sim, sha=NEW, sleep=naps)
                deadline = 8.25 + waits[0] + 5 * 8.0 + slack
                ev.deadline = schedule.Deadline(lambda: clock[0], deadline)
                gate = ev.active_runs()
                self.assertEqual(list(naps)[:1], [waits[0]] if fits else [])
                self.assertLessEqual(clock[0], deadline)
                self.assertFalse(ev.deadline.hit)
                self.assertEqual((gate['state'], gate['code']), ('HOLD', 'ACTIVE_RUNS_NOT_READ'))
                if not fits:
                    self.assertEqual(gate['readings'][-1]['listings'][0]['error'], 'DeadlineExceeded')
                    self.assertEqual(len(gate['readings']), 3)

    def test_each_wait_starts_only_when_the_next_scan_fits_in_the_requests_that_are_left(self):
        # two reads are made before the first wait; a complete scan is estimated at five
        for limit, expected in ((6, []), (7, [5]), (8, [5, 15])):
            with self.subTest(limit=limit):
                sim, scans = self.gap()
                naps = Naps()
                ev = evaluation(sim, sha=NEW, params={'max_requests': limit}, sleep=naps)
                gate = ev.active_runs()
                self.assertEqual(list(naps), expected)
                self.assertLessEqual(ev.reader.made, limit)
                self.assertEqual((gate['state'], gate['code'], gate['reason']), ('HOLD', 'ACTIVE_RUNS_NOT_READ', 'BudgetExceeded'))
                self.assertGreaterEqual(len(gate['readings']), 2)

    def test_a_listing_that_stays_incomplete_over_pages_is_still_a_hold_without_waits(self):
        sim = self.eligible()
        sim.ci = [run_row(sim.ci[0], head_sha=NEW)]
        original = sim.get

        def get(path, query):
            if path == f'/repos/{R}/actions/runs' and query.get('status') == 'in_progress':
                return 500, None
            return original(path, query)
        sim.get = get
        naps = Naps()
        record = evaluate(sim, sha=NEW, sleep=naps)
        self.assertEqual(list(naps), [])
        self.assertEqual(record['gates']['active_runs']['code'], 'ACTIVE_RUNS_NOT_READ')

    def test_the_full_reread_shares_the_evaluators_remaining_request_budget(self):
        sim = self.eligible()
        ev = evaluation(sim, params={'max_requests': 1})
        partial = {'total_count': 1, 'workflow_runs': []}
        with unittest.mock.patch.object(sim, 'get', return_value=(200, partial)) as get:
            gate = ev.active_runs()
        self.assertEqual(get.call_count, 1)
        self.assertTrue(ev.reader.exceeded)
        self.assertEqual((gate['code'], gate['reason']), ('ACTIVE_RUNS_NOT_READ', 'BudgetExceeded'))

    def test_workflows_that_cannot_be_read_hold_the_eligible_unit(self):
        with tempfile.TemporaryDirectory() as folder:
            for name in os.listdir(WORKFLOWS):
                (Path(folder) / name).write_text((WORKFLOWS / name).read_text(encoding='utf-8'), encoding='utf-8')
            (Path(folder) / 'sign-dev.yml').write_text('on: [\n', encoding='utf-8')
            sim = self.eligible()
            sim.ci = [run_row(sim.ci[0], head_sha=NEW)]
            record = evaluate(sim, sha=NEW, workflows=folder)
            self.assertEqual(record['gates']['active_runs']['code'], 'WORKFLOWS_NOT_READ')
            self.assertEqual(unit_of(record)['code'], 'WORKFLOWS_NOT_READ')
        with tempfile.TemporaryDirectory() as folder:
            record = evaluate(self.eligible(), sha=NEW, workflows=folder)
            self.assertEqual(record['gates']['active_runs']['code'], 'WORKFLOWS_NOT_READ')

    def test_the_budget_of_cycle_runs_of_the_last_day_holds_the_eligible_unit(self):
        sim = self.eligible()
        sim.ci = [run_row(sim.ci[0], head_sha=NEW)]
        for number in range(6):             # six more runs of the last day, of another unit: one listing, no download
            sim.add_run(45299999900 + number, 'go1-26', OLD, created=NOW - 3600 * (number + 1))
        record = evaluate(sim, sha=NEW, params={'max_cycle_runs_per_day': 7})
        self.assertEqual(record['budget']['cycle_runs_per_day'], {'count': 7, 'limit': 7})
        self.assertEqual(unit_of(record)['code'], 'BUDGET_CYCLE_RUNS')
        ok = evaluate(sim, sha=NEW, params={'max_cycle_runs_per_day': 8})
        self.assertEqual(unit_of(ok)['decision'], 'ELIGIBLE')
        later = evaluate(sim, sha=NEW, now=NOW + 3 * 86400, params={'max_cycle_runs_per_day': 1})
        self.assertEqual(later['budget']['cycle_runs_per_day'], {'count': 0, 'limit': 1})   # only the last 24 hours count

    def test_the_budget_of_requests_holds_everything_that_was_not_a_hold(self):
        sim = self.eligible()
        sim.ci = [run_row(sim.ci[0], head_sha=NEW)]
        record = evaluate(sim, sha=NEW, params={'max_requests': 15})
        self.assertEqual(unit_of(record)['decision'], 'HOLD')
        self.assertIn('BUDGET_REQUESTS', codes(record))
        self.assertEqual(record['budget']['requests'], {'made': 15, 'limit': 15})
        ok = evaluate(sim, sha=NEW)
        self.assertEqual(unit_of(ok)['decision'], 'ELIGIBLE')
        self.assertLess(ok['budget']['requests']['made'], 120)
        self.assertNotIn('BUDGET_REQUESTS', codes(ok))
        # an evaluation the limit cut is not trusted for the units it did decide: the second unit is not read, and the
        # first, which was ELIGIBLE, is a HOLD of the budget
        sim.records[45299999998] = derived(REAL['records']['45295882505'], 45299999998, unit='python3-14', build_sha=OLD)
        sim.add_run(45299999998, 'python3-14', OLD, record=sim.records[45299999998], conclusion='success')
        sim.contents[(OLD, 'pipeline/frameworks/python3-14.yaml')] = (ROOT / 'pipeline/frameworks/python3-14.yaml').read_bytes() + b'# older\n'
        cut = evaluate(sim, ('python3-13', 'python3-14'), sha=NEW, params={'max_requests': 24, 'max_active_units': 2})
        self.assertEqual(unit_of(cut)['decision'], 'HOLD')
        self.assertEqual((unit_of(cut)['code'], unit_of(cut)['data']), ('BUDGET_REQUESTS', {}))
        self.assertEqual((unit_of(cut, 'python3-14')['code'], unit_of(cut, 'python3-14')['data']['reason']), ('FACTS_NOT_READ', 'BudgetExceeded'))
        quiet = evaluate(Sim(), ('python3-13',), params={'max_requests': 20})
        self.assertEqual(unit_of(quiet)['decision'], 'NO_CHANGE')

    def test_only_the_units_a_later_start_may_process_at_once_stay_eligible(self):
        sim = self.eligible()
        sim.records[45299999998] = derived(REAL['records']['45295882505'], 45299999998, unit='python3-14', build_sha=OLD)
        sim.add_run(45299999998, 'python3-14', OLD, record=sim.records[45299999998], conclusion='success')
        sim.contents[(OLD, 'pipeline/frameworks/python3-14.yaml')] = (ROOT / 'pipeline/frameworks/python3-14.yaml').read_bytes() + b'# older\n'
        sim.ci = [run_row(sim.ci[0], head_sha=NEW)]
        record = evaluate(sim, ('python3-13', 'python3-14'), sha=NEW, params={'max_active_units': 1})
        self.assertEqual([unit_of(record, name)['decision'] for name in ('python3-13', 'python3-14')], ['ELIGIBLE', 'DEFERRED'])
        self.assertEqual(unit_of(record, 'python3-14')['code'], 'BUDGET_ACTIVE_UNITS')           # no slot left: a green deferral, not a failure
        self.assertEqual(unit_of(record, 'python3-14')['data']['limit'], 1)
        self.assertEqual((record['verdict']['decision'], record['verdict']['eligible'], record['verdict']['indeterminate']),
                         ('ELIGIBLE', ['python3-13'], []))
        self.assertEqual(record['verdict']['deferred'], [{'unit': 'python3-14', 'code': 'BUDGET_ACTIVE_UNITS'}])
        self.assertEqual(record['budget']['active_units'], {'selected': 1, 'limit': 1})
        both = evaluate(sim, ('python3-13', 'python3-14'), sha=NEW, params={'max_active_units': 2})
        self.assertEqual([unit_of(both, name)['decision'] for name in ('python3-13', 'python3-14')], ['ELIGIBLE', 'ELIGIBLE'])

    def test_several_gates_are_all_named_and_the_first_is_the_code(self):
        sim = self.eligible()
        sim.ci = []
        sim.active = {'in_progress': [{'id': 5, 'path': '.github/workflows/promote-dev.yml', 'status': 'in_progress'}]}
        record = evaluate(sim, sha=NEW)
        self.assertEqual(unit_of(record)['code'], 'DEVELOP_CI_ABSENT')
        self.assertEqual(unit_of(record)['data'], {'blockers': ['DEVELOP_CI_ABSENT']})   # a deferral is not a blocker
        self.assertEqual(codes(record), ['DEVELOP_CI_ABSENT'])
        self.assertEqual(record['gates']['active_runs']['state'], 'DEFERRED')


class ScheduleTests(unittest.TestCase):
    """Lateness and absence of scheduled evaluations are recorded."""

    def row(self, run_id, ended, conclusion='success', status='completed'):
        return {'id': run_id, 'status': status, 'conclusion': conclusion, 'updated_at': stamp(ended)}

    def test_the_first_evaluation_has_no_earlier_one(self):
        record = evaluate(Sim())
        self.assertEqual(record['schedule'], {'state': 'OK', 'code': None, 'last_evaluation': None, 'reason': 'NO_RECENT_EVALUATION',
                                              'expected_interval_seconds': 7200, 'history_since': stamp(NOW - 30 * 86400), 'late': None,
                                              'missed_slots': None})

    def test_the_run_itself_and_runs_that_are_not_concluded_are_not_the_last_evaluation(self):
        sim = Sim()
        sim.schedule = [self.row(int(RUN), NOW - 10, status='in_progress', conclusion=None),
                        self.row(int(RUN) - 1, NOW - 10, status='in_progress', conclusion=None)]
        self.assertEqual(evaluate(sim)['schedule']['reason'], 'NO_RECENT_EVALUATION')
        sim.schedule = [self.row(int(RUN), NOW - 10)]
        self.assertEqual(evaluate(sim)['schedule']['reason'], 'NO_RECENT_EVALUATION')

    def test_the_cadence_diagnostic_search_does_not_request_all_historical_runs(self):
        sim = Sim()
        sim.schedule = [self.row(5, NOW - 3600)]
        original_read = sim.get

        def capped_history(path, query):
            if path.endswith('/cycle-schedule.yml/runs') and query.get('created') != '>=' + stamp(NOW - 30 * 86400):
                return 200, {'workflow_runs': [], 'total_count': 1100}
            return original_read(path, query)

        with unittest.mock.patch.object(sim, 'get', capped_history):
            state = evaluate(sim)['schedule']
        self.assertEqual((state['state'], state['last_evaluation']['run_id']), ('OK', 5))

    def test_an_evaluation_inside_the_interval_is_not_late(self):
        sim = Sim()
        sim.schedule = [self.row(5, NOW - 3600)]
        schedule_state = evaluate(sim)['schedule']
        self.assertEqual((schedule_state['since_last_seconds'], schedule_state['late_by_seconds'], schedule_state['late']), (3600, 0, False))
        self.assertEqual(schedule_state['last_evaluation'], {'run_id': 5, 'conclusion': 'success', 'ended_at': stamp(NOW - 3600)})
        self.assertEqual(schedule_state['failed_since_last_success'], 0)

    def test_an_evaluation_past_the_interval_is_late_by_the_difference(self):
        sim = Sim()
        sim.schedule = [self.row(5, NOW - 7200 - 900)]
        state = evaluate(sim)['schedule']
        self.assertEqual((state['since_last_seconds'], state['late_by_seconds'], state['late']), (8100, 900, True))
        self.assertEqual(evaluate(sim, params={'expected_interval_seconds': 200000})['schedule']['late'], False)

    def test_the_last_evaluation_is_the_newest_and_the_failures_since_the_last_success_are_counted(self):
        sim = Sim()
        sim.schedule = [self.row(3, NOW - 9000), self.row(4, NOW - 8000, 'failure'), self.row(5, NOW - 7000, 'failure'),
                        self.row(2, NOW - 90000)]
        state = evaluate(sim)['schedule']
        self.assertEqual((state['last_evaluation']['run_id'], state['failed_since_last_success']), (5, 2))

    def test_a_capped_recent_history_cannot_clear_the_schedule_gate(self):
        sim = Sim()
        sim.answers = [('/workflows/cycle-schedule.yml/runs',
                        (200, {'total_count': 1200, 'workflow_runs': [self.row(5, NOW - 3600)]}))]
        record = evaluate(sim)
        self.assertEqual((record['schedule']['state'], record['schedule']['code']), ('HOLD', 'SCHEDULE_HISTORY_NOT_READ'))
        self.assertEqual(record['schedule']['history_since'], stamp(NOW - 30 * 86400))
        self.assertEqual(record['writes'], {'performed': False, 'dispatches': 0})

    def test_a_history_that_cannot_be_read_holds_the_eligible_unit_and_not_the_no_change(self):
        for answer in ((404, None), (500, None), (200, {'total_count': 1, 'workflow_runs': [{'id': 9, 'status': 'completed', 'conclusion': 'success', 'updated_at': 'x'}]}),
                       (200, {'total_count': 1, 'workflow_runs': [{'id': 9, 'status': 'completed', 'conclusion': None, 'updated_at': stamp(NOW)}]})):
            with self.subTest(answer=repr(answer)):
                sim = Sim()
                sim.answers = [('/workflows/cycle-schedule.yml/runs', answer)]
                record = evaluate(sim)
                self.assertEqual(record['schedule']['code'], 'SCHEDULE_HISTORY_NOT_READ')
                self.assertEqual(unit_of(record)['decision'], 'NO_CHANGE')
                self.assertEqual(codes(record), ['SCHEDULE_HISTORY_NOT_READ'])
                eligible = baseline_sim(**{FRAMEWORK: old_recipe_with(lambda text: text + '# older\n')})
                eligible.answers = sim.answers
                eligible.ci = [run_row(eligible.ci[0], head_sha=NEW)]
                self.assertEqual(unit_of(evaluate(eligible, sha=NEW))['code'], 'SCHEDULE_HISTORY_NOT_READ')


class ScheduleTriggerTests(unittest.TestCase):
    """The twelve even-hour UTC slots and their evaluation receipts."""

    CRON = '17 */2 * * *'
    SECOND = '32 */2 * * *'

    @staticmethod
    def at(hour, minute=0, second=0, day=0):
        return NOW - 40 * 60 + day * 86400 + hour * 3600 + minute * 60 + second

    def scheduled(self, cron=CRON, **changes):
        return dict(CONTEXT, event='schedule', cron=cron, **changes)

    def run_schedule(self, sim, now, cron=CRON):
        ev = evaluation(sim, UNITS, now=now, params={'expected_interval_seconds': 7200, 'max_requests': 400, 'max_active_units': 1})
        ev.context = self.scheduled(cron)
        ev.admission = dict(ADMISSION)
        return ev.run()

    def row(self, run_id, ended, conclusion='success'):
        return {'id': run_id, 'status': 'completed', 'conclusion': conclusion, 'updated_at': stamp(ended)}

    # -- the declaration
    def test_the_slots_are_at_even_hours_in_utc_and_odd_hours_in_sao_paulo(self):
        self.assertEqual(schedule.SCHEDULE_CRONS, (self.CRON, self.SECOND))
        self.assertEqual(schedule.SLOT_CRONS, (self.CRON,))
        self.assertEqual(schedule.SECOND_OPPORTUNITY, {self.SECOND: 15 * 60})
        self.assertEqual(schedule.SCHEDULE_INTERVAL_MINUTES, 120)
        slots = schedule._daily_slots(self.CRON)
        self.assertEqual(tuple((seconds // 3600 + 21) % 24 for seconds in slots), (21, 23, *range(1, 21, 2)))
        self.assertEqual(tuple(seconds % 3600 for seconds in slots), (17 * 60,) * 12)
        self.assertEqual(schedule.LATE_START_SECONDS, 1800)

    def test_the_limits_of_a_scheduled_evaluation_are_the_ones_the_owner_authorized(self):
        # D58 (units raised from 9 to 12 by D60 section 4): 12 evaluations a day, 12 units, 400 requests, a 24 hour window
        self.assertEqual(schedule.slots_between(self.at(0), self.at(0, day=1)), 12)
        self.assertEqual((schedule.DEFAULT_MAX_UNITS, schedule.DEFAULT_MAX_REQUESTS, schedule.DEFAULT_WINDOW_HOURS,
                          schedule.DEFAULT_MAX_CYCLE_RUNS), (12, 400, 24, 12))
        self.assertEqual(schedule.SCHEDULE_AUTHORIZED,
                         {'max_units': 12, 'max_cycle_runs_per_day': 12, 'max_requests': 400, 'window_hours': 24})

    # -- the slots
    def test_the_previous_slot_is_the_latest_instant_of_the_cron_not_after_the_time(self):
        for hour in range(0, 24, 2):
            slot = self.at(hour, 17)
            self.assertEqual(schedule.previous_slot(self.CRON, slot), slot)
            self.assertEqual(schedule.previous_slot(self.CRON, slot + 1), slot)
            self.assertEqual(schedule.previous_slot(self.CRON, slot + 7199), slot)
            self.assertEqual(schedule.previous_slot(self.CRON, slot - 1), slot - 7200)
        self.assertEqual(stamp(schedule.previous_slot(self.CRON, self.at(0, 5))), '2026-11-23T22:17:00Z')
        self.assertEqual(stamp(schedule.previous_slot('17 23 * * *', self.at(0, 5))), '2026-11-23T23:17:00Z')

    def test_only_the_fixed_hour_and_every_other_hour_forms_are_read(self):
        for bad in ('', None, '*/5 * * * *', '17 * * * *', '17 11 * * 1', '17 24 * * *', '17 */1 * * *', '17 */3 * * *', '17 1-23/2 * * *', '60 11 * * *', '17 11 1 * *', '17 11 * * * *', ' 17 11 * * *'):
            with self.subTest(cron=bad), self.assertRaises(schedule.Refused):
                schedule.previous_slot(bad, NOW)

    def test_slots_between_counts_the_declared_slots_strictly_inside_and_the_end_only_if_asked(self):
        ten, twelve = self.at(10, 17), self.at(12, 17)
        self.assertEqual(schedule.slots_between(ten - 1, twelve + 1), 2)
        self.assertEqual(schedule.slots_between(ten, twelve + 1), 1)
        self.assertEqual(schedule.slots_between(ten - 1, twelve), 1)
        self.assertEqual(schedule.slots_between(ten - 1, twelve, True), 2)
        self.assertEqual(schedule.slots_between(ten, ten + 3600), 0)
        self.assertEqual(schedule.slots_between(ten - 1, ten + 7 * 86400), 84)
        self.assertEqual(schedule.slots_between(twelve, ten), 0)
        self.assertEqual(schedule.slots_between(ten, ten, True), 0)

    # -- the guard by event
    def test_the_context_takes_the_dispatch_and_the_declared_schedule_on_develop_and_nothing_else(self):
        accepted = []
        for event in ('workflow_dispatch', 'schedule', 'push', 'pull_request', 'pull_request_target', 'workflow_run', 'repository_dispatch',
                      'workflow_call', 'issue_comment', None):
            for ref in ('refs/heads/develop', 'refs/heads/main', 'refs/tags/v1', 'refs/pull/1/merge', None):
                for cron in (None, '', self.CRON, self.SECOND, '32 */3 * * *', '17 11 * * *', '17 23 * * *', '17 12 * * *', '17 */3 * * *', '* * * * *'):
                    environ = dict(ENVIRON, GITHUB_EVENT_NAME=event, GITHUB_REF=ref)
                    environ.pop('GITHUB_EVENT_NAME') if event is None else None
                    environ.pop('GITHUB_REF') if ref is None else None
                    if cron is not None:
                        environ['SCHEDULE_CRON'] = cron
                    environ['GITHUB_WORKFLOW_REF'] = f"{R}/.github/workflows/cycle-schedule.yml@{ref}"
                    expected = ref == 'refs/heads/develop' and (event == 'workflow_dispatch' or (event == 'schedule' and cron in (self.CRON, self.SECOND)))
                    with self.subTest(event=event, ref=ref, cron=cron):
                        try:
                            context = schedule.read_context(environ, HEAD)
                        except schedule.Refused:
                            self.assertFalse(expected)
                        else:
                            self.assertTrue(expected)
                            accepted.append((context['event'], context['cron']))
        self.assertEqual(sorted(accepted, key=repr), sorted([('schedule', self.CRON), ('schedule', self.SECOND)]
                                                           + [('workflow_dispatch', cron or None)
                                                              for cron in (None, '', self.CRON, self.SECOND, '32 */3 * * *', '17 11 * * *', '17 23 * * *', '17 12 * * *', '17 */3 * * *', '* * * * *')], key=repr))

    def test_a_schedule_with_the_sha_workflow_or_run_of_another_is_refused(self):
        base = dict(ENVIRON, GITHUB_EVENT_NAME='schedule', SCHEDULE_CRON=self.CRON)
        self.assertEqual(schedule.read_context(base, HEAD)['event'], 'schedule')
        for change in (dict(GITHUB_SHA='b' * 40), dict(GITHUB_REPOSITORY='other/repo'), dict(GITHUB_RUN_ID='0'), dict(GITHUB_RUN_ATTEMPT='x'),
                       dict(GITHUB_WORKFLOW_REF=f'{R}/.github/workflows/cycle-dev.yml@refs/heads/develop'),
                       dict(GITHUB_WORKFLOW_REF=f'{R}/.github/workflows/cycle-schedule.yml@refs/heads/main')):
            with self.subTest(change=change), self.assertRaises(schedule.Refused):
                schedule.read_context(dict(base, **change), HEAD)

    def test_the_schedule_takes_no_input_and_no_more_than_what_was_authorized(self):
        environ = dict(ENVIRON, GITHUB_EVENT_NAME='schedule', SCHEDULE_CRON=self.CRON)
        arguments = lambda folder, *extra, units='': ['evaluate', '--mode', 'evaluate', '--sha', HEAD, '--units', units, '--cli', 'unused',
                                                      '--workflows', str(WORKFLOWS), '--root', str(ROOT), '--out-dir', str(folder),
                                                      '--expected-interval-minutes', '120', *ORIGINS_ARG, *ADMISSION_ARGS, *extra]
        runs = CommandLineTests.run_main
        with tempfile.TemporaryDirectory() as folder:
            code, out, err, sim = runs(self, arguments(folder), environ=environ, now=self.at(10, 19))
            self.assertEqual((code, err.count('refused')), (0, 0), err)
            record = json.loads((Path(folder) / 'cycle-schedule-decision.json').read_text(encoding='utf-8'))
            self.assertEqual((record['trigger']['event'], record['mode']), ('schedule', 'evaluate'))
            self.assertEqual(len(record['units']), len(UNITS))        # the whole catalog
        refused = [dict(units='python3-13'), ('--expected-interval-minutes', '720'), ('--expected-interval-minutes', '1440'), ('--expected-interval-minutes', '5'),
                   ('--max-units', '13'), ('--max-units', '11'), ('--max-units', '9'), ('--max-requests', '401'), ('--max-requests', '399'),
                   ('--max-cycle-runs-per-day', '13'), ('--max-cycle-runs-per-day', '11'), ('--window-hours', '25'), ('--window-hours', '12'),
                   ('--origins', '/nonexistent/origins.json')]
        for item in refused:
            with self.subTest(item=item), tempfile.TemporaryDirectory() as folder:
                if isinstance(item, dict):
                    argv = arguments(folder, **item)
                else:
                    argv = [argument for argument in arguments(folder) if argument not in ('--expected-interval-minutes', '120')] \
                        if item[0] == '--expected-interval-minutes' else arguments(folder)
                    argv += list(item)
                code, _, err, sim = runs(self, argv, environ=environ, now=self.at(10, 19))
                self.assertEqual((code, sim.calls, os.listdir(folder)), (2, [], []), err)
        # The declaration is the file of the commit at its fixed path: the same bytes in another place, another declaration, a
        # link to the real file and the absence of the option are all refused by the lock (the loader would take them).
        with tempfile.TemporaryDirectory() as folder:
            other = Path(folder) / 'origins.json'
            other.write_bytes(ORIGINS_FILE.read_bytes())
            mirror = Path(folder) / 'mirror.json'
            mirror.write_text(json.dumps(MIRROR), encoding='utf-8')
            link = Path(folder) / 'link.json'
            link.symlink_to(ORIGINS_FILE)
            self.assertIn('nodejs22', schedule.route.load_declaration(other))
            self.assertIn('nodejs22', schedule.route.load_declaration(mirror))
            without = [argument for argument in arguments(folder) if argument not in ORIGINS_ARG]
            for name, argv in (('a copy of the same bytes', arguments(folder, '--origins', str(other))),
                               ('another valid declaration', arguments(folder, '--origins', str(mirror))),
                               ('a link to the real file', arguments(folder, '--origins', str(link))),
                               ('no declaration', without)):
                with self.subTest(name), tempfile.TemporaryDirectory() as out:
                    argv = [out if argument == folder else argument for argument in argv]
                    code, _, err, sim = runs(self, argv, environ=environ, now=self.at(10, 19))
                    self.assertEqual((code, sim.calls, os.listdir(out)), (2, [], []))
                    self.assertIn(f'reads the origin declaration {schedule.ORIGINS_PATH} of its own commit and no other', err)
            with tempfile.TemporaryDirectory() as out:
                code, _, err, _ = CommandLineTests.run_main(self, NoWriteTests.arguments(self, out, '--origins', str(mirror)))
                self.assertIn(code, (0, 3), err)                   # a manual dispatch may still declare other origins
        for mode in ('', 'run', 'dispatch', 'EVALUATE', 'mutable'):   # the mode is still the one value, on the schedule too
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as folder:
                argv = arguments(folder)
                argv[argv.index('--mode') + 1] = mode
                self.assertEqual(runs(self, argv, environ=environ, now=self.at(10, 19))[0], 2)

    # -- the two cuts together (3c-1c parameters on a scheduled run)
    def scheduled_environ(self):
        return dict(ENVIRON, GITHUB_EVENT_NAME='schedule', SCHEDULE_CRON=self.CRON)

    def scheduled_argv(self, folder, *extra):
        return ['evaluate', '--mode', 'evaluate', '--sha', HEAD, '--units', '', '--cli', 'unused', '--workflows', str(WORKFLOWS),
                '--root', str(ROOT), '--out-dir', str(folder), '--expected-interval-minutes', '120', '--deadline-seconds', '600',
                *ORIGINS_ARG, *ADMISSION_ARGS, *extra]

    def test_a_scheduled_run_gets_the_declared_defaults_of_the_3c_1c_parameters_and_refuses_any_other_value(self):
        default_age, default_flight = schedule.DEFAULT_MAX_BASELINE_AGE_DAYS, schedule.DEFAULT_MAX_IN_FLIGHT_MINUTES
        active = schedule.retry.DEFAULT_LIMITS.max_active_units
        with tempfile.TemporaryDirectory() as folder:
            code, _, err, _ = CommandLineTests.run_main(self, self.scheduled_argv(folder), environ=self.scheduled_environ(), now=self.at(10, 19))
            self.assertIn(code, (0, 3), err)
            record = json.loads((Path(folder) / 'cycle-schedule-decision.json').read_text(encoding='utf-8'))
        self.assertEqual({name: record['parameters'][name] for name in ('max_baseline_age_days', 'max_in_flight_minutes', 'deadline_seconds',
                                                                         'max_active_units', 'expected_interval_seconds')},
                         {'max_baseline_age_days': 80, 'max_in_flight_minutes': 680, 'deadline_seconds': 600,
                          'max_active_units': active, 'expected_interval_seconds': 7200})
        self.assertEqual((default_age, default_flight), (80, 680))
        self.assertEqual(record['structural_table']['state'], 'OK')            # the table of 3c-1c is read on a scheduled run too
        self.assertEqual(record['trigger']['event'], 'schedule')
        for item in (('--max-in-flight-minutes', '681'), ('--max-in-flight-minutes', '679'), ('--max-in-flight-minutes', '1380'),
                     ('--max-baseline-age-days', '79'), ('--max-baseline-age-days', '89'), ('--max-baseline-age-days', '1'),
                     ('--deadline-seconds', '599'), ('--deadline-seconds', '60'), ('--max-active-units', str(active - 1))):
            with self.subTest(item=item), tempfile.TemporaryDirectory() as folder:
                code, _, err, sim = CommandLineTests.run_main(self, self.scheduled_argv(folder, *item), environ=self.scheduled_environ(), now=self.at(10, 19))
                self.assertEqual((code, sim.calls, os.listdir(folder)), (2, [], []), err)
        for item in (('--max-in-flight-minutes', '681'), ('--max-baseline-age-days', '79'), ('--deadline-seconds', '599')):   # a dispatch may
            with self.subTest(dispatch=item), tempfile.TemporaryDirectory() as folder:
                code, _, err, _ = CommandLineTests.run_main(self, NoWriteTests.arguments(self, folder, *item))
                self.assertIn(code, (0, 3), err)

    def test_the_cycle_in_flight_limit_preserves_the_run_budget_across_multiple_evaluations(self):
        self.assertEqual(schedule.runner.DEADLINE_MINUTES * 2, schedule.DEFAULT_MAX_IN_FLIGHT_MINUTES)
        sim = Sim()
        started = self.at(0, 10)
        sim.add_run(45299999999, 'python3-13', HEAD, status='in_progress', conclusion=None, created=started)
        for hour in (0, 2, 4, 8, 10):
            with self.subTest(hour=hour):
                unit = unit_of(self.run_schedule(sim, self.at(hour, 18)))
                self.assertEqual((unit['decision'], unit['code']), ('DEFERRED', 'CYCLE_IN_FLIGHT'))
        unit = unit_of(self.run_schedule(sim, self.at(12, 18)))
        self.assertEqual((unit['decision'], unit['code']), ('HOLD', 'CYCLE_STUCK'))

    def test_a_scheduled_evaluation_defers_a_cycle_in_flight_and_flags_a_stuck_one(self):
        now = self.at(10, 19)
        sim = Sim()
        sim.add_run(45299999999, 'python3-13', HEAD, status='in_progress', conclusion=None, created=now - 600)
        record = self.run_schedule(sim, now)
        unit = unit_of(record)
        self.assertEqual((unit['decision'], unit['code']), ('DEFERRED', 'CYCLE_IN_FLIGHT'))
        self.assertEqual((record['trigger']['event'], record['trigger']['late_start'], record['verdict']['decision'] != 'ELIGIBLE'),
                         ('schedule', False, True))
        sim = Sim()
        sim.add_run(45299999999, 'python3-13', HEAD, status='in_progress', conclusion=None, created=now - 681 * 60)
        stuck = unit_of(self.run_schedule(sim, now))
        self.assertEqual((stuck['decision'], stuck['code']), ('HOLD', 'CYCLE_STUCK'))

    def test_a_cycle_in_flight_does_not_change_the_slot_count_or_the_trigger(self):
        now = self.at(12, 18)
        plain, busy = Sim(), Sim()
        plain.schedule = busy.schedule = [self.row(5, self.at(10, 21))]
        busy.add_run(45299999999, 'python3-13', HEAD, status='in_progress', conclusion=None, created=now - 600)
        first, second = self.run_schedule(plain, now), self.run_schedule(busy, now)
        self.assertEqual((first['trigger'], first['schedule']), (second['trigger'], second['schedule']))
        self.assertEqual(second['schedule']['missed_slots'], 0)

    def test_a_dispatch_keeps_its_inputs_and_the_schedule_values_do_not_leak_into_it(self):
        with tempfile.TemporaryDirectory() as folder:
            code, _, err, _ = CommandLineTests.run_main(self, NoWriteTests.arguments(self, folder, '--max-units', '16', '--expected-interval-minutes', '1440'))
            self.assertIn(code, (0, 3), err)
            record = json.loads((Path(folder) / 'cycle-schedule-decision.json').read_text(encoding='utf-8'))
            self.assertEqual(record['parameters']['max_units'], 16)
            self.assertEqual(record['trigger']['event'], 'workflow_dispatch')

    # -- the record of the trigger
    def test_a_dispatch_has_a_trigger_with_no_slot(self):
        record = evaluate(Sim())
        self.assertEqual(record['trigger'], {
            'event': 'workflow_dispatch', 'cron': None, 'started_at': '2026-11-24T00:40:00Z', 'started_at_source': 'evaluator clock',
            'scheduled_slot': None, 'start_delay_seconds': None, 'late_start': None, 'late_start_limit_seconds': 1800,
            'declared_crons': [self.CRON, self.SECOND]})

    def test_a_scheduled_run_records_its_cron_slot_delay_and_whether_it_started_late(self):
        for now, hour, delay, late in (
                (self.at(10, 17), 10, 0, False), (self.at(10, 22, 20), 10, 320, False),
                (self.at(10, 47), 10, 1800, False), (self.at(10, 47, 1), 10, 1801, True),
                (self.at(22, 18), 22, 60, False), (self.at(23, 55), 22, 5880, True)):
            with self.subTest(now=stamp(now)):
                trigger = trigger_of_run(self, self.CRON, now)
                self.assertEqual((trigger['event'], trigger['cron'], trigger['start_delay_seconds'], trigger['late_start']),
                                 ('schedule', self.CRON, delay, late))
                self.assertEqual(trigger['scheduled_slot'], stamp(self.at(hour, 17)))
                self.assertEqual(trigger['started_at'], stamp(now))
                self.assertEqual(schedule.trigger_interval_minutes(trigger, now), 120)

    def test_a_delayed_legacy_event_keeps_its_original_slot_after_the_change_of_cadence(self):
        # The old 23:17 event arrived after the new 00:17 UTC slot would already be due.
        now = self.at(1, 20, day=1)
        crons = ('17 11 * * *', '17 23 * * *')
        trigger = schedule.trigger_of(self.scheduled(crons[1]), now, crons=crons)
        self.assertEqual((trigger['scheduled_slot'], trigger['start_delay_seconds'], trigger['late_start']),
                         ('2026-11-24T23:17:00Z', 7380, True))
        self.assertEqual(schedule.trigger_interval_minutes(trigger, now, event='schedule'), 720)
        for changed in (dict(declared_crons=[self.CRON]), dict(cron=self.CRON), dict(start_delay_seconds=3780),
                        dict(scheduled_slot='2026-11-25T00:17:00Z')):
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                schedule.trigger_interval_minutes(dict(trigger, **changed), now, event='schedule')

    def test_a_new_slot_does_not_shorten_the_decision_guard_or_admit_an_incoherent_interval(self):
        at = self.at(10, 19)
        record = self.run_schedule(Sim(), at)
        identity = {'sha': HEAD, 'run_id': int(RUN), 'attempt': 1}
        self.assertEqual(schedule._selection_context(record, now=at + 7201, **identity), ('2026-11-24T00:00:00Z', at))
        self.assertIsNone(schedule.scheduled_selection(record, now=at + 10, **identity))
        with self.assertRaisesRegex(ValueError, 'stale'):
            schedule._selection_context(record, now=at + 43200, **identity)
        for field in ('parameters', 'schedule'):
            revised = dict(record, **{field: {**record[field], 'expected_interval_seconds': 43200}})
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, 'interval differs'):
                schedule._selection_context(revised, now=at + 10, **identity)

    def test_current_schedule_holds_when_the_destination_cannot_be_read(self):
        sim = Sim()
        sim.answers = [('/actions/runs', (500, None))]
        now = self.at(10, 18)
        record = self.run_schedule(sim, now)
        self.assertEqual((record['verdict']['decision'], record['gates']['active_runs']['code']),
                         ('HOLD', 'ACTIVE_RUNS_NOT_READ'))
        self.assertEqual(record['writes'], {'performed': False, 'dispatches': 0})
        with self.assertRaisesRegex(ValueError, 'verdict is HOLD'):
            schedule.scheduled_selection(record, sha=HEAD, run_id=int(RUN), attempt=1, now=now)

    def test_a_run_started_before_the_first_slot_has_the_previous_days_last_slot(self):
        trigger = trigger_of_run(self, self.CRON, self.at(0, 16))
        self.assertEqual((trigger['scheduled_slot'], trigger['late_start']), ('2026-11-23T22:17:00Z', True))

    # -- the slots that passed
    def test_missed_slots_is_zero_when_the_last_evaluation_was_the_slot_before(self):
        sim = Sim()
        sim.schedule = [self.row(5, self.at(10, 21))]
        state = self.run_schedule(sim, self.at(12, 18))['schedule']
        self.assertEqual((state['missed_slots'], state['late'], state['late_by_seconds']), (0, False, 0))
        sim.schedule = [self.row(5, self.at(22, 21))]
        self.assertEqual(self.run_schedule(sim, self.at(0, 19, day=1))['schedule']['missed_slots'], 0)

    def test_a_hole_is_told_by_the_slots_that_have_no_evaluation_after_them(self):
        for last, now, missed in ((self.at(10, 21), self.at(14, 18), 1),
                                  (self.at(10, 21), self.at(16, 18), 2),
                                  (self.at(10, 21), self.at(10, 18, day=3), 35),
                                  (self.at(22, 21), self.at(2, 18, day=1), 1),
                                  (self.at(10, 21, day=-10), self.at(10, 18), 119)):
            with self.subTest(last=stamp(last), now=stamp(now)):
                sim = Sim()
                sim.schedule = [self.row(5, last)]
                record = self.run_schedule(sim, now)
                self.assertEqual(record['schedule']['missed_slots'], missed)
                self.assertEqual(record['schedule']['state'], 'OK')

    def test_the_slot_of_this_run_is_not_a_missed_slot_and_a_manual_dispatch_counts_every_slot_up_to_now(self):
        sim = Sim()
        sim.schedule = [self.row(5, self.at(20, 21, day=-1))]
        self.assertEqual(self.run_schedule(sim, self.at(0, 18))['schedule']['missed_slots'], 1)
        self.assertEqual(evaluate(sim, now=self.at(0, 18))['schedule']['missed_slots'], 2)
        sim.schedule = [self.row(5, self.at(20, 21))]
        self.assertEqual(evaluate(sim, now=self.at(0, 18, day=1))['schedule']['missed_slots'], 2)

    def test_a_dispatch_at_the_instant_of_a_slot_counts_that_slot_and_a_dispatch_never_records_a_cron(self):
        sim = Sim()
        sim.schedule = [self.row(5, self.at(20, 21, day=-1))]
        self.assertEqual(evaluate(sim, now=self.at(0, 17))['schedule']['missed_slots'], 2)
        self.assertEqual(evaluate(sim, now=self.at(0, 16, 59))['schedule']['missed_slots'], 1)
        ev = evaluation(sim, now=self.at(0, 17))
        ev.context = dict(CONTEXT, event='workflow_dispatch', cron=self.CRON)
        record = ev.run()
        self.assertEqual((record['trigger']['event'], record['trigger']['cron'], record['trigger']['scheduled_slot']),
                         ('workflow_dispatch', None, None))

    def test_a_manual_evaluation_covers_the_slots_before_it(self):
        sim = Sim()
        sim.schedule = [self.row(5, self.at(10, 21)), self.row(6, self.at(14, 20))]
        self.assertEqual(self.run_schedule(sim, self.at(16, 18))['schedule']['missed_slots'], 0)

    def test_the_last_evaluation_counts_even_when_it_failed_and_the_first_one_has_no_count(self):
        sim = Sim()
        sim.schedule = [self.row(5, self.at(10, 21), 'failure')]
        state = self.run_schedule(sim, self.at(12, 18))['schedule']
        self.assertEqual((state['missed_slots'], state['failed_since_last_success']), (0, 1))
        self.assertIsNone(self.run_schedule(Sim(), self.at(10, 18))['schedule']['missed_slots'])

    def test_with_the_schedule_interval_a_normal_run_is_not_late_and_a_lost_slot_is(self):
        sim = Sim()
        sim.schedule = [self.row(5, self.at(10, 21))]
        normal = self.run_schedule(sim, self.at(12, 18))['schedule']
        self.assertEqual((normal['expected_interval_seconds'], normal['late']), (7200, False))
        lost = self.run_schedule(sim, self.at(14, 18))['schedule']
        self.assertEqual((lost['late'], lost['late_by_seconds']), (True, 7020))

    def test_a_gap_and_a_late_start_are_told_and_do_not_fail_the_run(self):
        sim = Sim()
        sim.schedule = [self.row(5, self.at(4, 21))]
        environ = dict(ENVIRON, GITHUB_EVENT_NAME='schedule', SCHEDULE_CRON=self.CRON)
        argv = lambda folder: ['evaluate', '--mode', 'evaluate', '--sha', HEAD, '--units', '', '--cli', 'unused', '--workflows', str(WORKFLOWS),
                               '--root', str(ROOT), '--out-dir', str(folder), '--expected-interval-minutes', '120', *ORIGINS_ARG,
                               *ADMISSION_ARGS]
        with tempfile.TemporaryDirectory() as folder:
            code, out, err, _ = CommandLineTests.run_main(self, argv(folder), environ=environ, sim=sim, now=self.at(12, 48))
            record = json.loads((Path(folder) / 'cycle-schedule-decision.json').read_text(encoding='utf-8'))
        self.assertEqual(record['trigger']['late_start'], True)
        self.assertEqual(record['schedule']['missed_slots'], 3)
        self.assertIn('::warning::the scheduled evaluation started 1860 s after its slot', out)
        self.assertIn('::warning::3 scheduled slot(s) passed since the last concluded evaluation', out)
        self.assertEqual(code, record['verdict']['decision'] == 'HOLD' and 3 or 0)
        self.assertNotIn('LATE', ' '.join(hold['code'] for hold in record['verdict']['holds']))
        self.assertNotIn('MISSED', ' '.join(hold['code'] for hold in record['verdict']['holds']))

    def test_the_verdict_is_the_same_with_or_without_a_gap(self):
        sim = Sim()
        on_time = self.run_schedule(sim, self.at(10, 18))['verdict']
        sim = Sim()
        sim.schedule = [self.row(5, self.at(10, 21, day=-5))]
        gap = self.run_schedule(sim, self.at(10, 18))['verdict']
        self.assertEqual(on_time, gap)


def trigger_of_run(test, cron, now):
    return test.run_schedule(Sim(), now, cron)['trigger']


class FloatClockTests(unittest.TestCase):
    """The clock of a real run is a float (``time.time()``); every instant here has a fraction. The fixed ``NOW`` of the other tests
    is an int, which is how a TypeError (``range`` of a float) went unseen: toward the slots, the delay and the ages."""

    BASE = NOW - 40 * 60          # 2026-11-24T00:00:00Z
    FRACTIONS = (0.0, 0.25, 0.5, 0.999999, 1e-06)

    def at(self, hour, minute=0, second=0, fraction=0.0, day=0):
        return float(self.BASE + day * 86400 + hour * 3600 + minute * 60 + second) + fraction

    def test_previous_slot_takes_a_float_clock_and_answers_an_int_slot(self):
        for fraction in self.FRACTIONS:
            for hour in (0, 10, 22):
                slot = int(self.at(hour, 17))
                with self.subTest(hour=hour, fraction=fraction):
                    found = schedule.previous_slot(ScheduleTriggerTests.CRON, self.at(hour, 17, fraction=fraction))
                    self.assertEqual((found, type(found)), (slot, int))
                    found = schedule.previous_slot(ScheduleTriggerTests.CRON, self.at(hour, 18, 20, fraction))
                    self.assertEqual((found, type(found)), (slot, int))
                    found = schedule.previous_slot(ScheduleTriggerTests.CRON, self.at(hour, 16, 59, fraction))
                    self.assertEqual((found, type(found)), (slot - 7200, int))

    def test_slots_between_takes_floats_at_both_ends_and_counts_as_it_does_for_ints(self):
        ten, twelve = self.at(10, 17), self.at(12, 17)
        for fraction in self.FRACTIONS:
            with self.subTest(fraction=fraction):
                self.assertEqual(schedule.slots_between(ten - 1 + fraction, twelve + fraction), 2 if fraction else 1)
                self.assertEqual(schedule.slots_between(ten - 1 + fraction, twelve + 1 + fraction, True), 2)
                self.assertEqual(schedule.slots_between(ten + fraction, ten + 3600 + fraction), 0)
                self.assertEqual(schedule.slots_between(ten - 3600 + fraction, ten + fraction), 0 if fraction == 0 else 1)
        self.assertEqual(schedule.slots_between(ten - 5.5, ten), 0)
        self.assertEqual(schedule.slots_between(ten - 5.5, ten, True), 1)
        self.assertEqual(schedule.slots_between(ten - 5.5, ten + 0.5), 1)
        self.assertEqual(schedule.slots_between(ten - 5.5, ten - 0.5, True), 0)
        self.assertEqual(schedule.slots_between(self.at(0, day=-3) + 0.5, self.at(0) + 0.5), 36)

    def test_the_trigger_of_a_float_clock_has_int_seconds_and_the_right_slot(self):
        for fraction in self.FRACTIONS:
            for now, slot, delay, late in ((self.at(10, 17), self.at(10, 17), 0, False), (self.at(10, 22, 20), self.at(10, 17), 320, False),
                                           (self.at(10, 47), self.at(10, 17), 1800, False), (self.at(10, 47, 1), self.at(10, 17), 1801, True)):
                with self.subTest(now=now, fraction=fraction):
                    trigger = schedule.trigger_of(dict(CONTEXT, event='schedule', cron=ScheduleTriggerTests.CRON), now + fraction)
                    self.assertEqual((trigger['start_delay_seconds'], type(trigger['start_delay_seconds']), trigger['late_start']),
                                     (delay, int, late))
                    self.assertEqual((trigger['scheduled_slot'], trigger['started_at']), (stamp(slot), stamp(now)))
        dispatch = schedule.trigger_of(CONTEXT, self.at(10, 17, fraction=0.5))
        self.assertEqual((dispatch['start_delay_seconds'], dispatch['scheduled_slot'], dispatch['late_start']), (None, None, None))

    def test_missed_slots_with_a_float_clock_for_a_schedule_and_for_a_dispatch(self):
        last = self.at(10, 21)
        for fraction in self.FRACTIONS:
            for now, missed in ((self.at(12, 18, fraction=fraction), 0),
                                (self.at(14, 18, fraction=fraction), 1),
                                (self.at(12, 17, fraction=fraction), 0),
                                (self.at(12, 16, 59, fraction), 0)):
                with self.subTest(last=last, now=now):
                    sim = Sim()
                    sim.schedule = [{'id': 5, 'status': 'completed', 'conclusion': 'success', 'updated_at': stamp(last)}]
                    ev = evaluation(sim, now=now, params={'expected_interval_seconds': 7200})
                    ev.context = dict(CONTEXT, event='schedule', cron=ScheduleTriggerTests.CRON)
                    state = ev.run()['schedule']
                    self.assertEqual((state['state'], state['missed_slots'], type(state['missed_slots'])), ('OK', missed, int))
        sim = Sim()
        sim.schedule = [{'id': 5, 'status': 'completed', 'conclusion': 'success', 'updated_at': stamp(last)}]
        for now, missed in ((self.at(14, 17, fraction=0.5), 2), (self.at(14, 17), 2), (self.at(14, 16, 59, 0.5), 1)):
            self.assertEqual(evaluate(sim, now=now)['schedule']['missed_slots'], missed, now)

    def floats_in(self, value, path='record'):
        if isinstance(value, float):
            yield path
        elif isinstance(value, dict):
            for key, item in value.items():
                yield from self.floats_in(item, f'{path}.{key}')
        elif isinstance(value, (list, tuple)):
            for number, item in enumerate(value):
                yield from self.floats_in(item, f'{path}[{number}]')

    def test_the_whole_record_has_no_float_with_a_float_clock_ages_and_deferrals_included(self):
        now = self.at(10, 19, 3, 0.7)
        sim = Sim()
        sim.schedule = [{'id': 5, 'status': 'completed', 'conclusion': 'success', 'updated_at': stamp(self.at(0, 5, day=-1))}]
        sim.add_run(45299999999, 'python3-13', HEAD, status='in_progress', conclusion=None, created=int(now) - 601)   # deferred
        sim.add_run(45299999998, 'go1-26', HEAD, status='in_progress', conclusion=None, created=int(now) - 700 * 60)   # stuck
        sim.active = {'in_progress': [{'id': 777, 'path': '.github/workflows/promote-dev.yml', 'status': 'in_progress'}]}
        ev = evaluation(sim, UNITS, now=now, params={'expected_interval_seconds': 120 * 60})
        ev.context = dict(CONTEXT, event='schedule', cron=ScheduleTriggerTests.CRON)
        record = ev.run()
        self.assertEqual(list(self.floats_in(record)), [])
        self.assertNotIn('stop', record['gates'])
        self.assertEqual((unit_of(record, 'python3-13')['code'], unit_of(record, 'go1-26')['code']), ('CYCLE_IN_FLIGHT', 'CYCLE_STUCK'))
        self.assertIsInstance(record['trigger']['start_delay_seconds'], int)

    def run_main(self, env, now, last):
        sim = Sim()
        sim.schedule = [{'id': 5, 'status': 'completed', 'conclusion': 'success', 'updated_at': stamp(last)}]
        argv = ['evaluate', '--mode', 'evaluate', '--sha', HEAD, '--units', '', '--cli', 'unused', '--workflows', str(WORKFLOWS),
                '--root', str(ROOT), *ORIGINS_ARG]
        if env['GITHUB_EVENT_NAME'] == 'schedule':
            argv += ['--expected-interval-minutes', '120', *ADMISSION_ARGS]
        seen, original = [], schedule.Evaluation

        class Spy(original):
            def __init__(self, **kwargs):
                seen.append(kwargs['now'])
                super().__init__(**kwargs)

        with tempfile.TemporaryDirectory() as folder, contextlib.redirect_stdout(io.StringIO()) as out, \
                contextlib.redirect_stderr(io.StringIO()), unittest.mock.patch.object(schedule, 'Evaluation', Spy):
            code = main_with_source(argv + ['--out-dir', folder], environ=env, reader=sim, fetcher=sim, ask=ask, clock=lambda: now)
            record = json.loads((Path(folder) / 'cycle-schedule-decision.json').read_text(encoding='utf-8'))
        self.assertEqual([type(value) for value in seen], [int])        # the evaluation is dated by whole seconds
        self.assertEqual(seen[0], int(now))
        return code, record, out.getvalue()

    def test_main_end_to_end_with_a_float_clock_and_a_concluded_evaluation_before(self):
        for fraction in (0.0, 0.5, 0.999):
            now = self.at(10, 18, 30, fraction)
            last = int(self.at(8, 21))
            for env, missed in ((ENVIRON, 1), (dict(ENVIRON, GITHUB_EVENT_NAME='schedule', SCHEDULE_CRON=ScheduleTriggerTests.CRON), 0)):
                with self.subTest(event=env['GITHUB_EVENT_NAME'], fraction=fraction):
                    code, record, out = self.run_main(env, now, last)
                    self.assertNotIn('EVALUATION_ERROR', json.dumps(record))
                    self.assertNotIn('stop', record['gates'])
                    self.assertEqual((code, record['verdict']['decision']), (0, 'STRUCTURAL_ONLY'))
                    self.assertEqual(record['schedule']['missed_slots'], missed)
                    self.assertEqual(list(self.floats_in(record)), [])
                    self.assertEqual(record['evaluation']['evaluated_at'], stamp(int(now)))


class NoWriteTests(unittest.TestCase):
    """The evaluator reads and records. It has no way to dispatch."""

    def test_the_reader_of_the_evaluation_and_the_real_reader_have_no_method_but_get(self):
        def public(cls):
            return sorted(name for name in dir(cls) if not name.startswith('_') and callable(getattr(cls, name)))
        self.assertEqual(public(schedule.CountingReader), ['charge', 'get'])      # charge only counts a request
        self.assertEqual(public(schedule.ExternalReader), ['get'])
        self.assertEqual(public(schedule.necessity.HttpSource), ['get'])
        self.assertEqual(public(adapter.HttpReader), ['get'])
        self.assertEqual(public(runner.HttpFetcher), ['artifact_zip'])

    def test_the_module_names_no_transport_that_writes_and_no_write_verb(self):
        source = SCRIPT.read_text(encoding='utf-8')
        tree = ast.parse(source)
        docs = {id(node.body[0]) for node in ast.walk(tree)
                if isinstance(node, (ast.Module, ast.FunctionDef, ast.ClassDef)) and node.body
                and isinstance(node.body[0], ast.Expr) and isinstance(node.body[0].value, ast.Constant)}
        names, strings = set(), set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Name):
                names.add(node.id)
            elif isinstance(node, ast.Attribute):
                names.add(node.attr)
            elif isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in docs \
                    and not any(node is doc.value for doc in ast.walk(tree) if isinstance(doc, ast.Expr)):
                strings.add(node.value)
        for forbidden in ('HttpTransport', 'DryRunTransport', 'Transport', 'execute', 'prepare_document', 'dispatch',
                          'urlopen', 'build_opener', 'Request', 'subprocess', 'system', 'popen', 'post', 'put', 'delete',
                          'patch', 'cancel', 'rerun'):
            self.assertNotIn(forbidden, names, forbidden)
        for verb in ('POST', 'PUT', 'PATCH', 'DELETE'):
            self.assertNotIn(verb, strings)
        self.assertNotIn('/dispatches', ' '.join(strings))
        self.assertFalse([text for text in strings if 'actions: write' in text or 'id-token' in text])

    def test_a_whole_evaluation_issues_get_requests_only_and_writes_nothing_else(self):
        sim = Sim()
        evaluate(sim, UNITS)
        self.assertEqual(sim.method_names(), {'GET'})
        self.assertGreaterEqual(len(sim.calls), 10)

    def test_the_command_line_writes_one_file_and_it_is_the_record(self):
        sim = Sim()
        with tempfile.TemporaryDirectory() as folder, contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            code = main_with_source(self.arguments(folder), environ=ENVIRON, reader=sim, fetcher=sim, ask=ask, clock=lambda: NOW)
            self.assertEqual((code, sorted(os.listdir(folder))), (0, ['cycle-schedule-decision.json']))
            record = json.loads((Path(folder) / 'cycle-schedule-decision.json').read_text(encoding='utf-8'))
        self.assertEqual(record['writes'], {'performed': False, 'dispatches': 0})
        self.assertEqual(record['mode'], 'evaluate')
        self.assertEqual(sim.method_names(), {'GET'})

    def arguments(self, folder, *extra, mode='evaluate', sha=HEAD, units='python3-13'):
        return ['evaluate', '--mode', mode, '--sha', sha, '--units', units, '--cli', 'unused',
                '--workflows', str(WORKFLOWS), '--root', str(ROOT), '--out-dir', str(folder), *ORIGINS_ARG, *extra]


class CommandLineTests(unittest.TestCase):
    def test_the_default_reader_preserves_an_exhausted_rate_limit_at_an_incomplete_page(self):
        sim = Sim()
        original = sim.get
        active_queries = []

        def get(path, query):
            if path == f'/repos/{R}/actions/runs' and 'status' in query:
                active_queries.append(query['status'])
                sim.last_rate = {'remaining': 0, 'reset': NOW + 60}
                return 200, {'total_count': 1, 'workflow_runs': []}
            return original(path, query)

        sim.get = get
        with tempfile.TemporaryDirectory() as folder, unittest.mock.patch.object(schedule.runner, 'RateReader', return_value=sim) as reader:
            code = main_with_source(self.arguments(folder), environ=ENVIRON, fetcher=sim, ask=ask, clock=lambda: NOW)
            record = json.loads((Path(folder) / 'cycle-schedule-decision.json').read_bytes())
        reader.assert_called_once_with()
        self.assertEqual(code, 3)
        self.assertEqual(active_queries, ['in_progress'])
        gate = record['gates']['active_runs']
        self.assertEqual((gate['state'], gate['code']), ('HOLD', 'ACTIVE_RUNS_NOT_READ'))
        self.assertEqual(gate['readings'][0]['listings'][0]['rate'], {'remaining': 0, 'reset': NOW + 60})

    def run_main(self, arguments, environ=ENVIRON, sim=None, now=NOW):
        sim = sim or Sim()
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main_with_source(arguments, environ=environ, reader=sim, fetcher=sim, ask=ask, clock=lambda: now)
        return code, out.getvalue(), err.getvalue(), sim

    def arguments(self, folder, *extra, mode='evaluate', sha=HEAD, units='python3-13'):
        return NoWriteTests.arguments(self, folder, *extra, mode=mode, sha=sha, units=units)

    def test_any_mode_but_evaluate_is_refused_with_no_read_and_no_record(self):
        for mode in ('', 'run', 'dispatch', 'execute', 'EVALUATE', 'evaluate ', 'resume', 'mutable'):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as folder:
                code, _, err, sim = self.run_main(self.arguments(folder, mode=mode))
                self.assertEqual(code, 2)
                self.assertIn('the mutable path does not exist', err)
                self.assertEqual((sim.calls, os.listdir(folder)), ([], []))

    def test_the_parameters_have_bounds(self):
        bad = (('--expected-interval-minutes', '4'), ('--expected-interval-minutes', '10081'), ('--window-hours', '0'),
               ('--window-hours', '169'), ('--max-units', '0'), ('--max-units', '17'), ('--max-cycle-runs-per-day', '0'),
               ('--max-cycle-runs-per-day', '49'), ('--max-requests', '19'), ('--max-requests', '1001'),
               ('--max-active-units', '0'), ('--max-active-units', '9'), ('--deadline-seconds', '59'),
               ('--deadline-seconds', '601'), ('--max-baseline-age-days', '0'), ('--max-baseline-age-days', '90'))
        for option, value in bad:
            with self.subTest(option=option, value=value), tempfile.TemporaryDirectory() as folder:
                code, _, _, sim = self.run_main(self.arguments(folder, option, value))
                self.assertEqual((code, sim.calls, os.listdir(folder)), (2, [], []))
        for option, value in (('--expected-interval-minutes', '5'), ('--window-hours', '168'), ('--max-units', '16'),
                              ('--max-cycle-runs-per-day', '48'), ('--max-requests', '1000'), ('--max-active-units', '8'),
                              ('--deadline-seconds', '60'), ('--deadline-seconds', '600'), ('--max-baseline-age-days', '1'),
                              ('--max-baseline-age-days', '89')):
            with self.subTest(option=option, value=value), tempfile.TemporaryDirectory() as folder:
                self.assertIn(self.run_main(self.arguments(folder, option, value))[0], (0, 3))

    def test_the_context_must_be_the_manual_dispatch_of_the_evaluator_on_develop_at_the_sha(self):
        for name, value in (('GITHUB_EVENT_NAME', 'schedule'), ('GITHUB_EVENT_NAME', 'push'), ('GITHUB_REF', 'refs/heads/main'),
                            ('GITHUB_REPOSITORY', 'other/repo'), ('GITHUB_SHA', 'b' * 40), ('GITHUB_RUN_ID', '0'),
                            ('GITHUB_RUN_ID', 'x'), ('GITHUB_RUN_ATTEMPT', '0'),
                            ('GITHUB_WORKFLOW_REF', f'{R}/.github/workflows/cycle-dev.yml@refs/heads/develop'),
                            ('GITHUB_WORKFLOW_REF', f'{R}/.github/workflows/cycle-schedule.yml@refs/heads/main')):
            with self.subTest(name=name, value=value), tempfile.TemporaryDirectory() as folder:
                code, _, _, sim = self.run_main(self.arguments(folder), environ=dict(ENVIRON, **{name: value}))
                self.assertEqual((code, sim.calls, os.listdir(folder)), (2, [], []))
        with tempfile.TemporaryDirectory() as folder:
            code, _, _, sim = self.run_main(self.arguments(folder, sha='short'), environ=dict(ENVIRON, GITHUB_SHA='short'))
            self.assertEqual((code, sim.calls), (2, []))

    def test_exit_0_for_no_change_and_for_eligible_and_3_for_hold(self):
        with tempfile.TemporaryDirectory() as folder:
            code, out, err, _ = self.run_main(self.arguments(folder))
            self.assertEqual((code, err), (0, ''))
            self.assertIn('NO_CHANGE', out)
        with tempfile.TemporaryDirectory() as folder:
            sim = Sim()
            sim.ci = []
            code, _, err, _ = self.run_main(self.arguments(folder), sim=sim)
            self.assertEqual(code, 3)
            self.assertIn('DEVELOP_CI_ABSENT', err)
            self.assertEqual(json.loads((Path(folder) / 'cycle-schedule-decision.json').read_text())['verdict']['decision'], 'HOLD')
        with tempfile.TemporaryDirectory() as folder:
            sim = baseline_sim(**{FRAMEWORK: old_recipe_with(lambda text: text + '# older\n')})
            environ = dict(ENVIRON, GITHUB_SHA=NEW)
            code, _, _, _ = self.run_main(self.arguments(folder, sha=NEW), environ=environ, sim=sim)
            self.assertEqual(code, 0)
            self.assertEqual(json.loads((Path(folder) / 'cycle-schedule-decision.json').read_text())['verdict']['decision'], 'ELIGIBLE')

    def test_invalid_units_are_a_record_with_a_hold_and_exit_3(self):
        with tempfile.TemporaryDirectory() as folder:
            code, _, err, sim = self.run_main(self.arguments(folder, units='Python3  x'))
            self.assertEqual((code, sim.calls), (3, []))
            record = json.loads((Path(folder) / 'cycle-schedule-decision.json').read_text())
            self.assertEqual(record['verdict']['holds'], [{'unit': None, 'code': 'INPUT_INVALID'}])

    def test_a_defect_is_a_hold_and_never_a_decision(self):
        sim = Sim()

        def broken(path, query):
            raise KeyError('defect')
        sim.get = broken
        with tempfile.TemporaryDirectory() as folder:
            code, _, _, _ = self.run_main(self.arguments(folder), sim=sim)
            self.assertEqual(code, 3)
            record = json.loads((Path(folder) / 'cycle-schedule-decision.json').read_text())
            self.assertEqual(record['units'][0]['decision'], 'HOLD')
        ev = evaluation(Sim())
        ev.catalog = list(CATALOG)
        ev.basis = lambda *args: (_ for _ in ()).throw(ZeroDivisionError())
        self.assertEqual(ev.decide('python3-13')['code'], 'EVALUATION_ERROR')

    def test_the_origin_declaration_is_read_and_a_bad_one_is_refused(self):
        with tempfile.TemporaryDirectory() as folder:
            code, _, _, _ = self.run_main(self.arguments(folder, '--origins', str(ORIGINS_FILE), units='nodejs22'))
            # With the origin declared (and approved by its evidence) the unit passes the route gate and meets NO_BASELINE, the
            # next block, which the table of known pairs has: green, structural.
            self.assertEqual(code, 0)
            record = json.loads((Path(folder) / 'cycle-schedule-decision.json').read_text())
            self.assertEqual(unit_of(record, 'nodejs22')['code'], 'NO_BASELINE')
            self.assertEqual(record['verdict']['decision'], 'STRUCTURAL_ONLY')
            self.assertEqual(record['verdict']['indeterminate'], [])
            path = Path(folder) / 'origins.json'
            path.write_text(json.dumps(MIRROR), encoding='utf-8')
            # The same units in another file: a valid declaration, but not the one the evidence is bound to. The evidence is
            # not read, the evaluation holds, and the route unit is not decided (red), never taken as approved.
            code, _, err, _ = self.run_main(self.arguments(folder, '--origins', str(path), units='nodejs22'))
            self.assertEqual(code, 3)
            record = json.loads((Path(folder) / 'cycle-schedule-decision.json').read_text())
            self.assertEqual(unit_of(record, 'nodejs22')['code'], 'ROUTE_ORIGIN_NO_EVIDENCE')
            self.assertEqual(record['origins']['evidence']['code'], 'ORIGINS_EVIDENCE_NOT_READ')
            self.assertEqual({item['code'] for item in record['verdict']['indeterminate']},
                             {'ROUTE_ORIGIN_NO_EVIDENCE', 'ORIGINS_EVIDENCE_NOT_READ'})
            path.write_text('{"schema_version": 2, "units": {}}', encoding='utf-8')
            self.assertEqual(self.run_main(self.arguments(folder, '--origins', str(path)))[0], 2)
            self.assertEqual(self.run_main(self.arguments(folder, '--origins', str(Path(folder) / 'absent.json')))[0], 2)


TABLE_AB = frozenset({('a', 'NO_BASELINE'), ('a', 'ROUTE_GATE_REFUSED'), ('b', 'NO_BASELINE')})   # for the static verdict tests


class VerdictTests(unittest.TestCase):
    """The verdict of the evaluation (#239 cut 3c-1b, item 1): ELIGIBLE, STRUCTURAL_ONLY, NO_CHANGE or HOLD."""

    @staticmethod
    def unit(name, decision, code=None):
        return {'unit': name, 'decision': decision, 'code': code or decision}

    def run_main(self, folder, sim, units, sha=HEAD, source=None):
        out, err = io.StringIO(), io.StringIO()
        arguments = NoWriteTests.arguments(self, folder, mode='evaluate', sha=sha, units=units)
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main_with_source(arguments, environ=dict(ENVIRON, GITHUB_SHA=sha), reader=sim, fetcher=sim, ask=ask,
                                    clock=lambda: NOW, **({} if source is None else {'source': source}))
        return code, out.getvalue(), err.getvalue(), json.loads((Path(folder) / 'cycle-schedule-decision.json').read_text())

    def test_the_real_decision_of_run_45306985734_is_structural_only_and_a_green_run(self):
        record = evaluate(Sim(), UNITS)
        self.assertEqual(tuple((item['unit'], item['decision'], item['code']) for item in record['units']),
                         REAL_DECISION['units'])
        self.assertEqual(record['verdict']['counts'], REAL_DECISION['counts'])
        self.assertEqual(tuple(record['verdict']['holds']), REAL_DECISION['holds'])     # the real record's list, unchanged
        self.assertEqual(record['verdict']['decision'], 'STRUCTURAL_ONLY')
        self.assertEqual(record['verdict']['indeterminate'], [])
        self.assertEqual(record['verdict']['eligible'], [])
        self.assertEqual(record['verdict']['structural'], list(REAL_DECISION['holds']))
        with tempfile.TemporaryDirectory() as folder:
            code, out, err, written = self.run_main(folder, Sim(), '')
            self.assertEqual((code, err, written['verdict']['decision']), (0, '', 'STRUCTURAL_ONLY'))
            self.assertIn('::notice::structural blocks, no effect: ', out)
            self.assertIn('go1-25 NO_BASELINE', out)
            self.assertIn('dotnet10 NO_BASELINE', out)

    def test_structural_only_is_not_no_change_and_the_record_says_so(self):
        verdict = evaluate(Sim(), UNITS)['verdict']
        joined = ' '.join(verdict['does_not_prove'])
        self.assertIn('STRUCTURAL_ONLY is not NO_CHANGE', joined)
        self.assertIn('a green run is not "nothing to do"', joined)
        self.assertEqual(verdict['structural_codes'], list(schedule.STRUCTURAL_CODES))
        one = schedule.Evaluation._verdict([self.unit('a', 'HOLD', 'NO_BASELINE')], [], TABLE_AB)
        self.assertEqual(one['decision'], 'STRUCTURAL_ONLY')       # not one unit was decided: never NO_CHANGE
        self.assertNotEqual(one['decision'], 'NO_CHANGE')

    def test_the_structural_codes_are_a_closed_declared_list(self):
        self.assertEqual(schedule.STRUCTURAL_CODES, ('NO_BASELINE', 'BASELINE_EXPIRED', 'ROUTE_GATE_REFUSED'))
        self.assertEqual(schedule.VERDICTS, ('ELIGIBLE', 'NO_CHANGE', 'STRUCTURAL_ONLY', 'DEFERRED', 'HOLD'))

    def test_every_other_code_of_the_evaluator_is_an_undetermined_failure_and_a_red_run(self):
        source = SCRIPT.read_text(encoding='utf-8')
        emitted = set(re.findall(r"(?:Stop|unread)\('([A-Z_]+)'", source)) | set(re.findall(r"'code': '([A-Z_]+)'", source)) \
            | {'EVALUATION_ERROR', 'BUDGET_REQUESTS', 'BUDGET_CYCLE_RUNS', 'NO_UNITS'}
        self.assertGreater(len(emitted), 25)
        for code in sorted(emitted - set(schedule.STRUCTURAL_CODES)):
            with self.subTest(code=code):
                verdict = schedule.Evaluation._verdict([self.unit('a', 'HOLD', code), self.unit('b', 'NO_CHANGE')], [])
                self.assertEqual(verdict['decision'], 'HOLD')
                self.assertEqual(verdict['indeterminate'], [{'unit': 'a', 'code': code}])
        for code in ('DEVELOP_MOVED', 'DEVELOP_CI_NOT_GREEN', 'BUDGET_REQUESTS', 'CYCLE_HISTORY_AMBIGUOUS', 'FACTS_NOT_READ',
                     'CYCLE_RECORD_NOT_READ', 'CYCLE_STUCK', 'ACTIVE_RUN_STUCK', 'UNIT_OPEN_HOLD', 'EVALUATION_ERROR', 'ACTIVE_RUN'):
            self.assertIn(code, emitted)

    def test_a_structural_code_in_a_check_of_the_evaluation_is_not_structural(self):
        verdict = schedule.Evaluation._verdict([self.unit('a', 'NO_CHANGE')], [{'unit': None, 'code': 'NO_BASELINE'}])
        self.assertEqual((verdict['decision'], verdict['structural']), ('HOLD', []))

    def test_an_undetermined_failure_beside_structural_blocks_keeps_the_run_red(self):
        for sim in (self.no_ci(), self.moved_head()):
            with self.subTest(), tempfile.TemporaryDirectory() as folder:
                code, _, err, written = self.run_main(folder, sim, '')
                self.assertEqual((code, written['verdict']['decision']), (3, 'HOLD'))
                self.assertTrue(written['verdict']['indeterminate'])
                self.assertIn('::error::evaluation HOLD: ', err)
                self.assertNotIn('NO_BASELINE', err)         # the red run names what makes it red, not the known blocks
                self.assertTrue({item['code'] for item in written['verdict']['structural']} <= {'NO_BASELINE', 'ROUTE_GATE_REFUSED'})

    @staticmethod
    def no_ci():
        sim = Sim()
        sim.ci = []
        return sim

    @staticmethod
    def moved_head():
        sim = Sim()
        sim.head = NEW
        return sim

    def test_an_eligible_unit_beside_structural_blocks_is_eligible_and_green(self):
        sim = baseline_sim(**{FRAMEWORK: old_recipe_with(lambda text: text + '# older\n')})
        sim.ci = [run_row(sim.ci[0], head_sha=NEW)]
        with tempfile.TemporaryDirectory() as folder:
            code, out, err, written = self.run_main(folder, sim, 'python3-13 go1-26 nodejs24', sha=NEW)
            self.assertEqual((code, err), (0, ''))
            self.assertEqual(written['verdict']['decision'], 'ELIGIBLE')
            self.assertEqual(written['verdict']['eligible'], ['python3-13'])
            self.assertEqual({item['unit'] for item in written['verdict']['structural']}, {'go1-26', 'nodejs24'})
            self.assertEqual(written['verdict']['indeterminate'], [])

    def test_an_eligible_unit_is_not_hidden_by_an_undetermined_failure_of_another_unit(self):
        sim = baseline_sim(**{FRAMEWORK: old_recipe_with(lambda text: text + '# older\n')})
        sim.ci = [run_row(sim.ci[0], head_sha=NEW)]
        record = evaluate(sim, ('python3-13', 'no-such-unit'), sha=NEW)
        self.assertEqual(record['verdict']['decision'], 'HOLD')          # red ...
        self.assertEqual(record['verdict']['eligible'], ['python3-13'])  # ... and the eligible unit is still named
        self.assertEqual(record['verdict']['indeterminate'], [{'unit': 'no-such-unit', 'code': 'UNIT_NOT_IN_CATALOG'}])

    def test_a_cycle_in_flight_and_an_open_hold_stay_red(self):
        # Cut 3c-1c: only the open hold and a cycle in flight that is stuck stay red; a cycle in flight is DEFERRED and green.
        sim = Sim()
        sim.add_run(45299999999, 'python3-13', HEAD, status='in_progress', conclusion=None, created=NOW - 700 * 60)
        verdict = evaluate(sim)['verdict']
        self.assertEqual((verdict['decision'], verdict['indeterminate']), ('HOLD', [{'unit': 'python3-13', 'code': 'CYCLE_STUCK'}]))
        self.assertEqual(evaluate(Sim().only(45293993948))['verdict']['decision'], 'HOLD')
        self.assertEqual(evaluate(Sim().only(45293993948))['verdict']['indeterminate'],
                         [{'unit': 'python3-13', 'code': 'UNIT_OPEN_HOLD'}])

    def test_a_cycle_in_flight_is_deferred_and_a_green_run_that_says_so(self):
        sim = Sim()
        sim.add_run(45299999999, 'go1-26', HEAD, status='in_progress', conclusion=None)
        with tempfile.TemporaryDirectory() as folder:
            code, out, err, written = self.run_main(folder, sim, 'python3-13 go1-26')
            self.assertEqual((code, err), (0, ''))
            verdict = written['verdict']
            self.assertEqual(verdict['decision'], 'DEFERRED')
            self.assertEqual(verdict['deferred'], [{'unit': 'go1-26', 'code': 'CYCLE_IN_FLIGHT', 'run': 45299999999, 'age_minutes': 10}])
            self.assertEqual((verdict['indeterminate'], verdict['eligible'], verdict['counts']['DEFERRED']), ([], [], 1))
            self.assertIn('::notice::deferred, a run is in flight: go1-26 CYCLE_IN_FLIGHT', out)
            self.assertIn('DEFERRED is not NO_CHANGE and not ELIGIBLE', ' '.join(verdict['does_not_prove']))
            summary = Path(folder) / 'summary.md'
            schedule._summary(written, {'GITHUB_STEP_SUMMARY': str(summary)})
            self.assertIn('Cycle schedule evaluation: DEFERRED', summary.read_text(encoding='utf-8'))

    def test_the_deferred_limit_is_twice_the_cycle_budget_and_above_the_job_timeout(self):
        from tests.contracts.test_promote_dev_workflow import load
        workflow = (ROOT / '.github/workflows/cycle-dev.yml').read_text(encoding='utf-8')
        jobs = load(workflow)['jobs']
        self.assertEqual(jobs['cycle']['timeout-minutes'], schedule.CYCLE_JOB_TIMEOUT_MINUTES)
        self.assertEqual(schedule.DEFAULT_MAX_IN_FLIGHT_MINUTES, 2 * schedule.runner.DEADLINE_MINUTES)
        self.assertGreater(schedule.DEFAULT_MAX_IN_FLIGHT_MINUTES,
                           jobs['cycle']['timeout-minutes'] + jobs['hom']['timeout-minutes'])
        low, high = schedule.BOUNDS['max_in_flight_minutes']
        self.assertGreater(low, schedule.CYCLE_JOB_TIMEOUT_MINUTES)           # a healthy cycle is never flagged
        self.assertLess(high, 1440)                                           # flagged before the next daily evaluation

    def test_the_summary_of_a_structural_only_run_says_it_is_green_on_purpose(self):
        record = evaluate(Sim(), UNITS)
        with tempfile.TemporaryDirectory() as folder:
            summary = Path(folder) / 'summary.md'
            schedule._summary(record, {'GITHUB_STEP_SUMMARY': str(summary)})
            text = summary.read_text(encoding='utf-8')
        self.assertIn('Cycle schedule evaluation: STRUCTURAL_ONLY', text)
        self.assertIn('Green on purpose', text)
        self.assertIn('not NO_CHANGE', text)

    def test_the_verdict_has_a_value_of_the_declared_four(self):
        for units, holds, expected in (
                ([self.unit('a', 'ELIGIBLE')], [], 'ELIGIBLE'),
                ([self.unit('a', 'NO_CHANGE')], [], 'NO_CHANGE'),
                ([self.unit('a', 'HOLD', 'NO_BASELINE')], [], 'STRUCTURAL_ONLY'),
                ([self.unit('a', 'HOLD', 'ROUTE_GATE_REFUSED'), self.unit('b', 'NO_CHANGE')], [], 'STRUCTURAL_ONLY'),
                ([self.unit('a', 'ELIGIBLE'), self.unit('b', 'HOLD', 'NO_BASELINE')], [], 'ELIGIBLE'),
                ([self.unit('a', 'DEFERRED', 'CYCLE_IN_FLIGHT'), self.unit('b', 'NO_CHANGE')], [], 'DEFERRED'),
                ([self.unit('a', 'DEFERRED', 'CYCLE_IN_FLIGHT'), self.unit('b', 'HOLD', 'NO_BASELINE')], [], 'DEFERRED'),
                ([self.unit('a', 'DEFERRED', 'CYCLE_IN_FLIGHT'), self.unit('b', 'ELIGIBLE')], [], 'ELIGIBLE'),
                ([self.unit('a', 'DEFERRED', 'CYCLE_IN_FLIGHT'), self.unit('b', 'HOLD', 'CYCLE_STUCK')], [], 'HOLD'),
                ([self.unit('a', 'DEFERRED', 'CYCLE_IN_FLIGHT')], [{'unit': None, 'code': 'DEVELOP_MOVED'}], 'HOLD'),
                ([self.unit('a', 'ELIGIBLE')], [{'unit': None, 'code': 'DEVELOP_CI_NOT_GREEN'}], 'HOLD'),
                ([], [], 'HOLD')):
            with self.subTest(expected=expected, units=[item['code'] for item in units], holds=holds):
                verdict = schedule.Evaluation._verdict(units, holds, TABLE_AB)
                self.assertEqual(verdict['decision'], expected)
                self.assertIn(verdict['decision'], schedule.VERDICTS)


class Clock:
    """A clock the tests move: it never waits."""

    def __init__(self, start=NOW):
        self.now = start

    def __call__(self):
        return self.now


class SlowSim:
    """The simulation with a cost in seconds on a simulated clock: every read, download and CLI call takes ``cost`` seconds;
    the ``jump_at``-th read takes ``jump`` seconds (a service that stalls)."""

    def __init__(self, sim, clock, cost=1, jump_at=None, jump=0):
        self.sim, self.clock, self.cost, self.jump_at, self.jump, self.reads = sim, clock, cost, jump_at, jump, 0

    def _spend(self):
        self.reads += 1
        self.clock.now += self.jump if self.jump_at is not None and self.reads == self.jump_at else self.cost

    def get(self, path, query):
        self._spend()
        return self.sim.get(path, query)

    def artifact_zip(self, repository, identifier):
        self._spend()
        return self.sim.artifact_zip(repository, identifier)

    @property
    def calls(self):
        return self.sim.calls


class DeadlineTests(unittest.TestCase):
    """The clock deadline of the evaluation (#239 cut 3c-1b, item 2), with a simulated clock."""

    def run_main(self, folder, sim, clock, units='', extra=()):
        out, err = io.StringIO(), io.StringIO()
        arguments = NoWriteTests.arguments(self, folder, *extra, mode='evaluate', sha=HEAD, units=units)
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main_with_source(arguments, environ=ENVIRON, reader=sim, fetcher=sim, ask=ask, clock=clock)
        return code, out.getvalue(), err.getvalue(), json.loads((Path(folder) / 'cycle-schedule-decision.json').read_text())

    def test_a_slow_api_ends_before_the_deadline_plus_one_read_and_leaves_the_record_with_exit_3(self):
        clock = Clock()
        sim = SlowSim(Sim(), clock, cost=100)       # every read takes 100 s: the 600 s of the deadline pass in six reads
        with tempfile.TemporaryDirectory() as folder:
            code, _, err, record = self.run_main(folder, sim, clock, extra=('--deadline-seconds', '600'))
        self.assertEqual(code, 3)
        self.assertIn('EVALUATION_DEADLINE', err)
        self.assertEqual(record['verdict']['decision'], 'HOLD')
        self.assertIn({'unit': None, 'code': 'EVALUATION_DEADLINE'}, record['verdict']['indeterminate'])
        gate = record['gates']['deadline']
        self.assertEqual((gate['state'], gate['code'], gate['seconds']), ('HOLD', 'EVALUATION_DEADLINE', 600))
        self.assertGreaterEqual(gate['elapsed_seconds'], 600)
        self.assertLessEqual(clock.now - NOW, 600 + 100)      # the deadline plus the one read that was in flight
        self.assertEqual(sim.reads, 6)                        # no read after the deadline
        self.assertEqual({item['decision'] for item in record['units']}, {'HOLD'})
        self.assertEqual(record['parameters']['deadline_seconds'], 600)

    def test_what_was_decided_before_the_deadline_is_not_trusted_a_NO_CHANGE_is_never_kept(self):
        fast, clock = Sim(), Clock()
        evaluate(fast, ('python3-13',))
        enough = len(fast.calls)                               # the reads the whole evaluation of python3-13 takes
        slow = SlowSim(Sim(), clock, cost=1, jump_at=enough - 1, jump=10_000)   # a read stalls: the last one is refused
        with tempfile.TemporaryDirectory() as folder:
            code, _, _, record = self.run_main(folder, slow, clock, units='python3-13')
        self.assertEqual(code, 3)
        self.assertEqual(record['verdict']['decision'], 'HOLD')
        self.assertNotEqual(unit_of(record)['decision'], 'NO_CHANGE')
        self.assertEqual(slow.reads, enough - 1)

    def test_a_deadline_only_refuses_reads_a_decision_whose_reads_all_completed_stands(self):
        fast, clock = Sim(), Clock()
        evaluate(fast, ('python3-13',))
        enough = len(fast.calls)
        slow = SlowSim(Sim(), clock, cost=1, jump_at=enough, jump=10_000)   # the last read is slow, and it was made
        with tempfile.TemporaryDirectory() as folder:
            code, _, _, record = self.run_main(folder, slow, clock, units='python3-13')
        self.assertEqual((code, unit_of(record)['decision'], 'deadline' in record['gates']), (0, 'NO_CHANGE', False))

    def test_no_read_is_made_past_the_deadline_by_the_reader_the_download_and_the_catalog_cli(self):
        clock = Clock()
        deadline = schedule.Deadline(clock, 60)
        sim = Sim()
        reader = schedule.CountingReader(sim, 100, deadline)
        reader.get(f'/repos/{R}/branches/develop', {})
        self.assertFalse(deadline.hit)
        clock.now += 60
        with self.assertRaises(schedule.DeadlineExceeded):
            reader.get(f'/repos/{R}/branches/develop', {})
        self.assertEqual(len(sim.calls), 1)
        self.assertTrue(deadline.hit)
        with self.assertRaises(schedule.DeadlineExceeded):
            schedule.DeadlineFetcher(sim, deadline).artifact_zip(R, 1)
        asked = []
        with self.assertRaises(schedule.catalog_unit.Refused):
            schedule.deadline_ask(lambda arguments: asked.append(arguments), deadline)(['list'])
        self.assertEqual((len(sim.calls), asked), (1, []))

    def test_an_evaluation_that_starts_past_its_deadline_makes_no_call_at_all(self):
        moments = iter([NOW])
        late = lambda: next(moments, NOW + 10_000)       # the first reading of the clock starts the deadline, the rest is late
        sim, asked = Sim(), []
        out, err = io.StringIO(), io.StringIO()
        with tempfile.TemporaryDirectory() as folder, contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main_with_source(NoWriteTests.arguments(self, folder, mode='evaluate', sha=HEAD, units='python3-13'),
                                 environ=ENVIRON, reader=sim, fetcher=sim, ask=lambda arguments: asked.append(arguments), clock=late)
            record = json.loads((Path(folder) / 'cycle-schedule-decision.json').read_text())
        self.assertEqual((code, sim.calls, asked), (3, [], []))      # no read, no download and no CLI call
        self.assertEqual(record['verdict']['decision'], 'HOLD')
        self.assertIn({'unit': None, 'code': 'EVALUATION_DEADLINE'}, record['verdict']['indeterminate'])

    def test_a_layer_that_turns_a_refused_read_into_a_hold_cannot_hide_the_deadline(self):
        clock = Clock()
        deadline = schedule.Deadline(clock, 60)
        reader = schedule.CountingReader(Sim(), 100, deadline)
        clock.now += 61
        self.assertEqual(schedule.adapter._get(reader, f'/repos/{R}/branches/develop'), ('UNREADABLE', 'DeadlineExceeded'))
        self.assertTrue(deadline.hit)

    def test_an_evaluation_inside_the_deadline_has_no_deadline_gate(self):
        clock = Clock()
        with tempfile.TemporaryDirectory() as folder:
            code, _, _, record = self.run_main(folder, SlowSim(Sim(), clock, cost=1), clock, units='python3-13')
        self.assertEqual(code, 0)
        self.assertNotIn('deadline', record['gates'])
        self.assertEqual(record['verdict']['decision'], 'NO_CHANGE')

    def test_the_deadline_holds_a_unit_that_was_not_decided_and_keeps_the_hold_of_one_that_was(self):
        record = schedule.new_record(CONTEXT, HEAD, NOW, PARAMS)
        record['units'] = [{'unit': 'a', 'decision': 'NO_CHANGE', 'code': 'NO_CHANGE', 'reasons': [], 'dedup_key': None, 'data': {}},
                           {'unit': 'b', 'decision': 'ELIGIBLE', 'code': 'ELIGIBLE', 'reasons': ['SOURCE_CHANGED'],
                            'dedup_key': 'k', 'data': {}},
                           {'unit': 'c', 'decision': 'HOLD', 'code': 'NO_BASELINE', 'reasons': [], 'dedup_key': None,
                            'data': {'reason': 'x'}}]
        clock = Clock()
        deadline = schedule.Deadline(clock, 60)
        clock.now += 90
        deadline.reached()
        holds = []
        schedule.Evaluation._expired(types.SimpleNamespace(deadline=deadline), record, holds)
        self.assertEqual([(unit['unit'], unit['decision'], unit['code']) for unit in record['units']],
                         [('a', 'HOLD', 'EVALUATION_DEADLINE'), ('b', 'HOLD', 'EVALUATION_DEADLINE'), ('c', 'HOLD', 'NO_BASELINE')])
        self.assertEqual(record['units'][2]['data'], {'reason': 'x'})
        self.assertEqual((record['units'][1]['reasons'], record['units'][1]['dedup_key']), ([], None))
        self.assertEqual(holds, [{'unit': None, 'code': 'EVALUATION_DEADLINE'}])

    def test_the_deadline_and_the_longest_read_in_flight_end_inside_the_step_of_the_workflow(self):
        text = (ROOT / '.github/workflows/cycle-schedule.yml').read_text(encoding='utf-8')
        minutes = int(re.search(r'name: Evaluate the schedule\n\s+timeout-minutes: ([0-9]+)', text)[1])
        passed = int(re.search(r'--deadline-seconds ([0-9]+)', text)[1])
        low, high = schedule.BOUNDS['deadline_seconds']
        self.assertTrue(low <= passed <= high)
        self.assertLessEqual(passed, schedule.DEFAULT_DEADLINE_SECONDS)
        self.assertEqual(schedule.OVERSHOOT_SECONDS, max(schedule.catalog_unit.CLI_TIMEOUT, schedule.adapter.CLIENT_TIMEOUT * 2))
        self.assertLess(high + schedule.OVERSHOOT_SECONDS + 60, minutes * 60)     # a minute to write the record, at least
        self.assertLess(passed + schedule.OVERSHOOT_SECONDS + 60, minutes * 60)

    def test_an_error_nothing_caught_is_the_record_UNEXPECTED_ERROR_printed_and_exit_3(self):
        def boom(self_):
            raise ZeroDivisionError('a defect in the evaluation')
        for name, replacement in (('run', boom), ('_verdict', staticmethod(lambda *args, **kwargs: 1 / 0))):
            with self.subTest(patched=name), tempfile.TemporaryDirectory() as folder, \
                    unittest.mock.patch.object(schedule.Evaluation, name, replacement):
                code, out, err, record = self.run_main(folder, Sim(), Clock())
                self.assertEqual(code, 3)
                self.assertIn('Traceback', err)                          # the error is not swallowed: it is in the log ...
                self.assertIn('::error::unexpected error in the evaluation: ZeroDivisionError', err)
                self.assertEqual(record['gates']['stop'], {'state': 'HOLD', 'code': 'UNEXPECTED_ERROR', 'error': 'ZeroDivisionError'})
                self.assertEqual(record['verdict']['decision'], 'HOLD')   # ... and the record says so
                self.assertEqual(record['verdict']['indeterminate'], [{'unit': None, 'code': 'UNEXPECTED_ERROR'}])
                self.assertEqual(record['units'], [])
                self.assertEqual({name: record['verdict'][name] for name in ('eligible', 'eligible_not_actionable', 'pin_updates', 'pin_updates_not_actionable')},
                                 {'eligible': [], 'eligible_not_actionable': [], 'pin_updates': [], 'pin_updates_not_actionable': []})
                self.assertEqual(record['writes'], {'performed': False, 'dispatches': 0})
                self.assertNotIn('a defect in the evaluation', adapter.canonical(record))   # only the type, never the text

    def test_an_error_that_builds_the_evaluation_is_a_record_too(self):
        with tempfile.TemporaryDirectory() as folder, \
                unittest.mock.patch.object(schedule.Evaluation, '__init__', side_effect=RuntimeError('no init')):
            code, _, err, record = self.run_main(folder, Sim(), Clock())
        self.assertEqual((code, record['gates']['stop']['error']), (3, 'RuntimeError'))
        self.assertIn('Traceback', err)


class BaselineTests(unittest.TestCase):
    """BASELINE_EXPIRED is not NO_BASELINE, and the age of the baseline is in the record (#239 cut 3c-1b, item 3)."""

    DAY = 86400

    @staticmethod
    def expired_sim(age_days, unit_run=45295882505, **flags):
        """The real COMPLETE resume 45295882505 of python3-13 as the listing shows it ``age_days`` after its creation, its
        record artifact expired (the real artifacts of this repository expire 90 days after creation)."""
        sim = Sim().only(unit_run)
        sim.cycle[0]['created_at'] = stamp(NOW - age_days * BaselineTests.DAY)
        name = f'cycle-dev-record-r{unit_run}-a1'
        sim.artifacts[unit_run] = [{'id': 14876691056, 'name': name, 'expired': True, 'created_at': sim.cycle[0]['created_at'],
                                    'expires_at': stamp(NOW - (age_days - 90) * BaselineTests.DAY), **flags}]
        return sim

    def test_an_expired_record_of_the_newest_cycle_is_BASELINE_EXPIRED_with_its_age_and_not_NO_BASELINE(self):
        decided = decide(self.expired_sim(91))
        self.assertEqual((decided['decision'], decided['code']), ('HOLD', 'BASELINE_EXPIRED'))
        self.assertEqual(decided['data'], {
            'run': 45295882505, 'baseline_age_days': 91, 'retention_days': 90, 'run_conclusion': 'success',
            'evidence': 'ARTIFACT_EXPIRED_FLAG', 'record_lost_run': 45295882505,
            'reason': 'a COMPLETE-candidate run of the unit has lost its record; no readable baseline is left'})
        self.assertEqual(decided['baseline_age_days'], 91)
        self.assertIsNone(decided['dedup_key'])
        self.assertEqual(decided['reasons'], [])

    def test_a_unit_that_never_had_a_cycle_listed_is_NO_BASELINE_and_has_no_age(self):
        decided = decide(Sim(), 'go1-26')
        self.assertEqual((decided['decision'], decided['code']), ('HOLD', 'NO_BASELINE'))
        self.assertNotIn('baseline_age_days', decided)
        self.assertIn('no cycle of the unit was ever listed', decided['data']['reason'])
        self.assertNotEqual(decided['code'], decide(self.expired_sim(91))['code'])

    def test_both_are_structural_never_eligible_never_no_change_and_the_run_is_green(self):
        local = with_table(REAL_PAIRS + (('python3-13', 'BASELINE_EXPIRED'),))   # the pair is known: see the tests of the table
        for unit, sim in (('python3-13', self.expired_sim(100)), ('go1-26', Sim())):
            with self.subTest(unit=unit):
                record = evaluate(sim, (unit,), local=local)
                self.assertEqual(unit_of(record, unit)['decision'], 'HOLD')
                self.assertEqual(record['verdict']['decision'], 'STRUCTURAL_ONLY')
                self.assertEqual(record['verdict']['eligible'], [])
                self.assertEqual(record['verdict']['indeterminate'], [])
        self.assertEqual(evaluate(self.expired_sim(100), local=local)['verdict']['structural'],
                         [{'unit': 'python3-13', 'code': 'BASELINE_EXPIRED'}])

    # -- cut 3c-1c, item 3: the age of the run decides, what the data prove is all it says
    def old_sim(self, age_days, listed=(), conclusion='success'):
        """The real cycle run 45295882505 of python3-13 as the listing shows it ``age_days`` after its creation, with the artifact
        rows of its listing replaced by ``listed`` (an empty listing: the artifact is not listed any more)."""
        sim = Sim().only(45295882505)
        sim.cycle[0]['created_at'] = stamp(NOW - age_days * self.DAY - 3600)
        sim.cycle[0]['conclusion'] = conclusion
        sim.artifacts[45295882505] = list(listed)
        return sim

    def test_the_real_artifacts_are_kept_ninety_days_and_the_real_runs_are_a_day_old_so_nothing_real_is_expired(self):
        # Read by GET on 2026-11-24 (run 45316504262 and the 206 artifacts of the repository): created_at + 90 days = expires_at,
        # and no artifact is listed expired. The real cycle runs (cycle-dev.yml, 7 of python3-13) were created 2026-11-23/24.
        created, expires = calendar.timegm(time.strptime('2026-11-24T03:01:26', '%Y-%m-%dT%H:%M:%S')), \
            calendar.timegm(time.strptime('2027-02-22T03:01:05', '%Y-%m-%dT%H:%M:%S'))
        self.assertAlmostEqual((expires - created) / self.DAY, schedule.RETENTION_DAYS, delta=0.01)
        sim = Sim()
        for row in sim.cycle:
            self.assertLess((NOW - schedule.adapter._epoch(row['created_at'])) / self.DAY, 2)      # real runs: about a day old
        decided = decide(sim)
        self.assertEqual((decided['decision'], decided['baseline_age_days'], decided['baseline_aging']), ('NO_CHANGE', 0, False))
        self.assertEqual(sim.artifact_rows(45295882505)[0]['expired'], False)

    def test_a_run_as_old_as_the_retention_with_its_artifact_no_longer_listed_is_BASELINE_EXPIRED_by_the_age_of_the_run(self):
        for age in (90, 91, 95, 200):
            with self.subTest(age_days=age):
                sim = self.old_sim(age)
                decided = decide(sim)
                self.assertEqual((decided['decision'], decided['code']), ('HOLD', 'BASELINE_EXPIRED'))
                self.assertEqual((decided['data']['baseline_age_days'], decided['data']['evidence'], decided['data']['run']),
                                 (age, 'RUN_OLDER_THAN_RETENTION', 45295882505))
                self.assertEqual(decided['data']['retention_days'], 90)
                self.assertFalse([call for call in sim.calls if call[1].endswith('/zip')])     # nothing is downloaded

    def test_a_run_younger_than_the_retention_with_its_artifact_missing_is_not_explained_and_stays_red(self):
        for age in (0, 17, 89):
            with self.subTest(age_days=age):
                decided = decide(self.old_sim(age))
                self.assertEqual((decided['decision'], decided['code']), ('HOLD', 'CYCLE_RECORD_NOT_READ'))

    def test_a_unit_whose_runs_are_not_listed_any_more_is_NO_BASELINE_the_honest_state(self):
        sim = Sim().only()           # the retention of the run passed too: the listing of cycle-dev.yml does not show it
        decided = decide(sim)
        self.assertEqual((decided['decision'], decided['code']), ('HOLD', 'NO_BASELINE'))
        self.assertNotIn('baseline_age_days', decided)

    def test_an_old_run_that_did_not_conclude_success_is_not_a_COMPLETE_candidate_and_the_unit_is_NO_BASELINE(self):
        for conclusion in ('failure', 'cancelled', 'timed_out'):
            with self.subTest(conclusion=conclusion):
                decided = decide(self.old_sim(120, conclusion=conclusion))
                self.assertEqual((decided['decision'], decided['code']), ('HOLD', 'NO_BASELINE'))
                self.assertEqual(decided['data']['record_lost_run'], 45295882505)
                self.assertIn('no COMPLETE-candidate run', decided['data']['reason'])
                self.assertNotIn('baseline_age_days', decided)

    def test_a_failed_newest_run_with_an_old_success_behind_it_is_BASELINE_EXPIRED_by_the_age_of_the_success(self):
        sim = Sim().only(45218662124, 45295882505)
        self.assertEqual([row['id'] for row in sim.cycle], [45295882505, 45218662124])         # newest first
        sim.cycle[1]['created_at'] = stamp(NOW - 100 * self.DAY)      # 45218662124, success
        sim.cycle[0]['created_at'] = stamp(NOW - 95 * self.DAY)       # 45295882505, made a failure below
        sim.cycle[0]['conclusion'] = 'failure'
        sim.artifacts[45218662124] = []
        sim.artifacts[45295882505] = []
        decided = decide(sim)
        self.assertEqual((decided['code'], decided['data']['run'], decided['data']['baseline_age_days']),
                         ('BASELINE_EXPIRED', 45218662124, 100))
        self.assertEqual(decided['data']['record_lost_run'], 45295882505)

    def test_the_flag_expired_true_is_the_exact_boolean_and_a_young_success_run_with_it_is_BASELINE_EXPIRED(self):
        decided = decide(self.expired_sim(5))
        self.assertEqual((decided['code'], decided['data']['evidence'], decided['data']['baseline_age_days']),
                         ('BASELINE_EXPIRED', 'ARTIFACT_EXPIRED_FLAG', 5))
        name = 'cycle-dev-record-r45295882505-a1'
        for value in ('true', 'yes', 1, 'expired'):             # anything but the boolean true is not the API saying so
            with self.subTest(expired=value):
                sim = self.old_sim(5, listed=[{'id': 2, 'name': name, 'expired': value}])
                self.assertEqual(decide(sim)['code'], 'CYCLE_RECORD_NOT_READ')
        # a young failed run whose record expired by the flag is no proof that a COMPLETE cycle existed
        young = self.expired_sim(5)
        young.cycle[0]['conclusion'] = 'failure'
        self.assertEqual(decide(young)['code'], 'NO_BASELINE')

    def test_a_lost_record_with_only_a_young_success_run_behind_it_is_not_proof_of_an_expired_baseline(self):
        sim = Sim().only(45218662124, 45295882505)
        self.assertEqual([row['id'] for row in sim.cycle], [45295882505, 45218662124])
        sim.cycle[0].update(conclusion='failure', created_at=stamp(NOW - 5 * self.DAY))       # newest: failed, record flagged expired
        sim.cycle[1]['created_at'] = stamp(NOW - 20 * self.DAY)                                # behind it: a success, but young
        sim.artifacts[45295882505] = [{'id': 5, 'name': 'cycle-dev-record-r45295882505-a1', 'expired': True}]
        decided = decide(sim)
        self.assertEqual((decided['decision'], decided['code']), ('HOLD', 'NO_BASELINE'))      # nothing proves a COMPLETE one was lost
        self.assertEqual(decided['data']['record_lost_run'], 45295882505)

    def test_a_listed_live_artifact_of_an_old_run_is_read_as_usual_and_flagged_aging(self):
        sim = Sim().only(45295882505)
        sim.cycle[0]['created_at'] = stamp(NOW - 91 * self.DAY)
        decided = decide(sim)         # the artifact is listed and not expired: the age of the run alone decides nothing
        self.assertEqual((decided['decision'], decided['baseline_age_days'], decided['baseline_aging']), ('NO_CHANGE', 91, True))

    def test_the_listing_of_the_artifacts_of_an_old_run_that_cannot_be_read_stays_red(self):
        for answer in ((404, {'message': 'Not Found'}), (500, None), OSError('lost')):
            with self.subTest(answer=repr(answer)):
                sim = self.old_sim(120)
                sim.answers.append(('/actions/runs/45295882505/artifacts', answer))
                decided = decide(sim)
                self.assertEqual((decided['decision'], decided['code']), ('HOLD', 'CYCLE_RECORD_NOT_READ'))

    def test_a_baseline_expired_unit_that_is_not_in_the_table_is_a_pair_the_table_does_not_know_and_red(self):
        record = evaluate(self.old_sim(120))        # the table of the repository has no (python3-13, BASELINE_EXPIRED)
        self.assertEqual((unit_of(record)['code'], record['verdict']['decision']), ('BASELINE_EXPIRED', 'HOLD'))
        self.assertEqual(record['verdict']['indeterminate'],
                         [{'unit': 'python3-13', 'code': 'STRUCTURAL_PAIR_UNKNOWN', 'pair_code': 'BASELINE_EXPIRED'}])
        known = evaluate(self.old_sim(120), local=with_table(REAL_PAIRS + (('python3-13', 'BASELINE_EXPIRED'),)))
        self.assertEqual((known['verdict']['decision'], known['verdict']['indeterminate']), ('STRUCTURAL_ONLY', []))

    def test_the_documented_facts_about_retention_are_the_constants_the_evaluator_uses(self):
        # GitHub docs (Actions, retention): "By default, GitHub stores build logs and artifacts for 90 days"; the REST schema has
        # `expired` (boolean) and `expires_at`; the docs do not say whether an expired artifact stays in the listing.
        self.assertEqual(schedule.RETENTION_DAYS, 90)
        workflow = (ROOT / '.github/workflows/cycle-dev.yml').read_text(encoding='utf-8')
        self.assertRegex(workflow, r'retention-days: 90')              # the record artifact asks for the same 90 days

    def test_an_expired_record_is_never_read_and_never_decides_a_change(self):
        sim = self.expired_sim(95)
        evaluate(sim)
        self.assertFalse([call for call in sim.calls if call[1].endswith('/zip')])     # the expired artifact is not downloaded
        sim = baseline_sim(**{FRAMEWORK: old_recipe_with(lambda text: text + '# older\n')})
        sim.artifacts[45295882505] = [{'id': 1, 'name': 'cycle-dev-record-r45295882505-a1', 'expired': True}]
        self.assertEqual(unit_of(evaluate(sim, sha=NEW))['code'], 'BASELINE_EXPIRED')   # a changed recipe is not ELIGIBLE either

    def test_only_a_listed_and_expired_artifact_is_an_expired_baseline_anything_else_is_undetermined(self):
        name = 'cycle-dev-record-r45295882505-a1'
        live = {'id': 1, 'name': name, 'expired': False}
        dead = {'id': 2, 'name': name, 'expired': True}
        for label, rows in (('no artifact at all', []), ('two with the name, one expired', [live, dead]),
                            ('two expired', [dead, dict(dead, id=3)]), ('another name only', [dict(dead, name='other')]),
                            ('expired is not a boolean', [dict(dead, expired='yes')])):
            with self.subTest(label=label):
                sim = Sim().only(45295882505)
                sim.artifacts[45295882505] = rows
                decided = decide(sim)
                self.assertEqual((decided['decision'], decided['code']), ('HOLD', 'CYCLE_RECORD_NOT_READ'), label)
                verdict = evaluate(sim, local=with_table(REAL_PAIRS + (('python3-13', 'BASELINE_EXPIRED'),)))['verdict']
                self.assertEqual((verdict['decision'], verdict['structural']), ('HOLD', []))

    def test_an_older_expired_record_behind_a_live_complete_one_is_not_the_baseline(self):
        sim = Sim().only(45218662124, 45295882505)         # the real COMPLETE of cut 2 (older) and of cut 3b (newest)
        sim.artifacts[45218662124] = [{'id': 7, 'name': 'cycle-dev-record-r45218662124-a1', 'expired': True}]
        decided = decide(sim)
        self.assertEqual((decided['decision'], decided['baseline']['run_id']), ('NO_CHANGE', 45295882505))

    def test_the_age_of_a_baseline_that_can_still_be_read_is_in_the_record_and_flagged_past_the_declared_maximum(self):
        for age, aging in ((1, False), (79, False), (80, False), (81, True), (89, True)):
            with self.subTest(age=age):
                sim = Sim().only(45295882505)
                sim.cycle[0]['created_at'] = stamp(NOW - age * self.DAY - 3600)
                decided = decide(sim)
                self.assertEqual((decided['decision'], decided['baseline_age_days'], decided['baseline_aging']),
                                 ('NO_CHANGE', age, aging))
        self.assertEqual(schedule.DEFAULT_MAX_BASELINE_AGE_DAYS, 80)
        self.assertLess(schedule.DEFAULT_MAX_BASELINE_AGE_DAYS, schedule.RETENTION_DAYS)
        self.assertEqual(schedule.BOUNDS['max_baseline_age_days'], (1, 89))

    def test_the_declared_maximum_is_a_parameter(self):
        sim = Sim().only(45295882505)
        sim.cycle[0]['created_at'] = stamp(NOW - 12 * self.DAY)
        self.assertFalse(decide(sim)['baseline_aging'])
        ev = evaluation(sim, params={'max_baseline_age_days': 10})
        ev.catalog = list(CATALOG)
        self.assertTrue(ev.decide('python3-13')['baseline_aging'])

    def test_an_aging_baseline_is_named_in_the_verdict_and_in_a_warning_and_changes_nothing_else(self):
        sim = Sim().only(45295882505)
        sim.cycle[0]['created_at'] = stamp(NOW - 85 * self.DAY)
        record = evaluate(sim)
        self.assertEqual(record['verdict']['baselines_aging'], [{'unit': 'python3-13', 'baseline_age_days': 85}])
        self.assertEqual((record['verdict']['decision'], unit_of(record)['decision']), ('NO_CHANGE', 'NO_CHANGE'))
        self.assertEqual(evaluate(Sim())['verdict']['baselines_aging'], [])
        out, err = io.StringIO(), io.StringIO()
        with tempfile.TemporaryDirectory() as folder, contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main_with_source(NoWriteTests.arguments(self, folder, mode='evaluate', sha=HEAD, units='python3-13'),
                                 environ=ENVIRON, reader=sim, fetcher=sim, ask=ask, clock=lambda: NOW)
        self.assertEqual((code, err.getvalue()), (0, ''))
        self.assertIn('::warning::baseline older than 80 days (the record expires at 90): python3-13 85d', out.getvalue())

    def test_the_maximum_has_bounds_and_is_in_the_parameters_of_the_record(self):
        for value in ('0', '90', '-1'):
            with self.subTest(value=value), tempfile.TemporaryDirectory() as folder:
                self.assertEqual(main_with_source(NoWriteTests.arguments(self, folder, '--max-baseline-age-days', value, mode='evaluate',
                                                                      sha=HEAD, units=''),
                                               environ=ENVIRON, reader=Sim(), fetcher=Sim(), ask=ask, clock=lambda: NOW), 2)
                self.assertEqual(os.listdir(folder), [])
        self.assertEqual(evaluate(Sim())['parameters']['max_baseline_age_days'], 80)

    def test_the_real_artifact_rows_expire_ninety_days_after_creation(self):
        created = calendar.timegm(time.strptime('2026-11-24T00:03:33', '%Y-%m-%dT%H:%M:%S'))
        expires = calendar.timegm(time.strptime('2027-02-22T00:03:33', '%Y-%m-%dT%H:%M:%S'))   # artifact 14876691056 of run 45293993948
        self.assertEqual((expires - created) // self.DAY, schedule.RETENTION_DAYS)


class RecordTests(unittest.TestCase):
    def test_the_record_has_identifiers_only(self):
        sim = baseline_sim(**{FRAMEWORK: old_recipe_with(lambda text: text + '# older\n')})
        sim.ci = [run_row(sim.ci[0], head_sha=NEW)]
        record = evaluate(sim, UNITS, sha=NEW)
        text = adapter.canonical(record)
        for forbidden in ('arn:', 'role', 'bucket', 'account', 'TomasAlric', 'token', 'secret', '/Users', 'https://', 'http://',
                          'FACTORY_V2_DEV'):
            self.assertNotIn(forbidden, text.replace('"repository": "' + R + '"', ''), forbidden)
        self.assertEqual(re.findall(r'\b[0-9]{12}\b', text), [])
        self.assertEqual(record['record'], 'cycle-schedule-decision')
        self.assertEqual(record['schema_version'], 1)
        self.assertEqual(set(record), {'record', 'schema_version', 'repository', 'mode', 'evaluation', 'parameters',
                                       'structural_table', 'origins', 'baselines', 'gates', 'schedule', 'budget', 'units', 'verdict', 'writes', 'not_verified', 'trigger',
                                   'admission', 'scope'})
        self.assertEqual(record['evaluation'], {'run_id': RUN, 'attempt': '1', 'sha': NEW, 'evaluated_at': '2026-11-24T00:40:00Z',
                                                'window': {'id': '2026-11-24T00:00:00Z', 'seconds': 86400}})

    def test_the_same_reads_make_the_same_bytes(self):
        first = adapter.canonical(evaluate(Sim(), UNITS))
        second = adapter.canonical(evaluate(Sim(), UNITS))
        self.assertEqual(first, second)

    def test_the_record_says_what_it_does_not_cover(self):
        record = evaluate(Sim())
        joined = ' '.join(record['not_verified'])
        for word in ('upstream', 'stable', 'catalog', 'push'):
            self.assertIn(word, joined)

    def test_the_verdict_is_the_worst_of_the_units(self):
        sim = baseline_sim(**{FRAMEWORK: old_recipe_with(lambda text: text + '# older\n')})
        sim.ci = [run_row(sim.ci[0], head_sha=NEW)]
        mixed = evaluate(sim, ('python3-13', 'go1-26'), sha=NEW)
        self.assertEqual({item['unit']: item['decision'] for item in mixed['units']}, {'python3-13': 'ELIGIBLE', 'go1-26': 'HOLD'})
        self.assertEqual(mixed['verdict']['decision'], 'ELIGIBLE')   # go1-26 is a known structural block (3c-1b)
        self.assertEqual(mixed['verdict']['counts'], {'NO_CHANGE': 0, 'ELIGIBLE': 1, 'DEFERRED': 0, 'HOLD': 1})
        unknown = evaluate(sim, ('python3-13', 'no-such-unit'), sha=NEW)   # a HOLD that is not structural is the worst
        self.assertEqual(unknown['verdict']['decision'], 'HOLD')
        self.assertEqual(evaluate(sim, ('python3-13',), sha=NEW)['verdict']['decision'], 'ELIGIBLE')
        self.assertEqual(evaluate(Sim(), ('python3-13',))['verdict']['decision'], 'NO_CHANGE')

    def test_a_verdict_with_no_unit_is_a_hold_and_never_no_change(self):
        self.assertEqual(schedule.Evaluation._verdict([], [])['decision'], 'HOLD')
        self.assertEqual(schedule.Evaluation._verdict([{'unit': 'a', 'decision': 'NO_CHANGE', 'code': 'NO_CHANGE'}], [])['decision'], 'NO_CHANGE')
        self.assertEqual(schedule.Evaluation._verdict([{'unit': 'a', 'decision': 'NO_CHANGE', 'code': 'NO_CHANGE'}],
                                                      [{'unit': None, 'code': 'X'}])['decision'], 'HOLD')

    def test_the_window_is_the_slot_of_the_declared_hours(self):
        self.assertEqual(schedule.window_of(NOW, 86400), ('2026-11-24T00:00:00Z', int(NOW // 86400) * 86400))
        self.assertEqual(schedule.window_of(NOW + 4 * 3600, 6 * 3600)[0], '2026-11-24T00:00:00Z')
        self.assertEqual(schedule.window_of(NOW + 6 * 3600, 6 * 3600)[0], '2026-11-24T06:00:00Z')


class StructuralTableTests(unittest.TestCase):
    """The structural list is a table of pairs (unit, code): closed, versioned, reviewable (#239 cut 3c-1c, item 2)."""

    FILE = ROOT / 'pipeline/cycle-schedule-structural.json'
    HASH = 'b25e4827be183e5c4f4d59d887733c82ea767ab67bdeda4867a1096d9b162a85'

    def run_main(self, folder, sim, units, local_table=None):
        return VerdictTests.run_main(self, folder, sim, units)

    def test_the_table_of_the_repository_is_the_one_read_from_the_real_decision_and_is_pinned(self):
        data = self.FILE.read_bytes()
        record, pairs = schedule.load_structural(schedule.facts._reader(ROOT))
        self.assertEqual(pairs, frozenset(REPOSITORY_PAIRS))    # the pairs of run 45316504262 less the units the repository baselines by evidence
        self.assertEqual(record['sha256'], hashlib.sha256(data).hexdigest())
        self.assertEqual(record['sha256'], self.HASH)           # any edit of the file (reason included) is a reviewed edit of this line
        self.assertEqual((record['path'], record['schema_version'], record['state']),
                         ('pipeline/cycle-schedule-structural.json', 1, 'OK'))
        self.assertFalse(schedule.STRUCTURAL_PATH.startswith('policies/'))        # policies/ is a closed snapshot
        real = {(unit, code) for unit, state, code in REAL_DECISION['units'] if state == 'HOLD'}
        self.assertEqual(real | {(unit, 'NO_BASELINE') for unit in FUTURE_UNITS}, set(REAL_PAIRS))   # these HOLDs and the units of the future, no others
        self.assertEqual(set(REAL_PAIRS) - pairs, {(unit, 'NO_BASELINE') for unit in EVIDENCE_UNITS if unit != 'python3-13'})    # the units baselined by evidence are not NO_BASELINE
        self.assertEqual(pairs - set(REAL_PAIRS), {(unit, 'BASELINE_EXPIRED') for unit in EVIDENCE_UNITS})  # they carry the standing pair of their expiry
        self.assertTrue(set(pair[1] for pair in pairs) <= set(schedule.STRUCTURAL_CODES))

    def test_the_real_decision_is_structural_only_with_every_pair_known_and_the_table_hash_in_the_record(self):
        record = evaluate(Sim(), UNITS)
        self.assertEqual(record['verdict']['decision'], 'STRUCTURAL_ONLY')
        self.assertEqual((record['verdict']['indeterminate'], record['verdict']['structural_cleared'],
                          record['verdict']['structural_not_evaluated']), ([], [], NOT_EVALUATED))   # a unit the catalog has not yet is not evaluated
        self.assertEqual(record['structural_table']['sha256'], hashlib.sha256(real_reader()(schedule.STRUCTURAL_PATH)).hexdigest())   # the bytes it read
        self.assertEqual([(pair['unit'], pair['code']) for pair in record['structural_table']['pairs']], sorted(REAL_PAIRS))

    def test_a_structural_code_for_a_unit_that_is_not_in_the_table_is_a_red_hold_with_the_pair(self):
        sim = Sim().only()             # python3-13 with no cycle at all: NO_BASELINE, a pair the table does not have
        record = evaluate(sim, ('python3-13',))
        self.assertEqual((unit_of(record)['decision'], unit_of(record)['code']), ('HOLD', 'NO_BASELINE'))   # the unit keeps its fact
        self.assertEqual(record['verdict']['decision'], 'HOLD')
        self.assertEqual(record['verdict']['indeterminate'],
                         [{'unit': 'python3-13', 'code': 'STRUCTURAL_PAIR_UNKNOWN', 'pair_code': 'NO_BASELINE'}])
        self.assertEqual(record['verdict']['structural'], [])
        with tempfile.TemporaryDirectory() as folder:
            code, _, err, written = self.run_main(folder, Sim().only(), 'python3-13')
            self.assertEqual((code, written['verdict']['decision']), (3, 'HOLD'))
            self.assertIn('::error::evaluation HOLD: STRUCTURAL_PAIR_UNKNOWN (python3-13 NO_BASELINE)', err)

    def test_the_code_is_known_for_another_unit_or_the_unit_for_another_code_and_it_is_still_unknown(self):
        table = frozenset({('a', 'NO_BASELINE'), ('b', 'ROUTE_GATE_REFUSED')})
        for unit, code in (('a', 'BASELINE_EXPIRED'), ('a', 'ROUTE_GATE_REFUSED'), ('b', 'NO_BASELINE'), ('c', 'NO_BASELINE')):
            with self.subTest(unit=unit, code=code):
                verdict = schedule.Evaluation._verdict([{'unit': unit, 'decision': 'HOLD', 'code': code}], [], table)
                self.assertEqual(verdict['decision'], 'HOLD')
                self.assertEqual(verdict['indeterminate'], [{'unit': unit, 'code': 'STRUCTURAL_PAIR_UNKNOWN', 'pair_code': code}])
        for unit, code in table:
            verdict = schedule.Evaluation._verdict([{'unit': unit, 'decision': 'HOLD', 'code': code}], [], table)
            self.assertEqual((verdict['decision'], verdict['indeterminate']), ('STRUCTURAL_ONLY', []))
        # a code outside the closed list is never rescued by a table: the table itself refuses it
        self.assertEqual(schedule.Evaluation._verdict([{'unit': 'a', 'decision': 'HOLD', 'code': 'FACTS_NOT_READ'}], [],
                                                      frozenset({('a', 'FACTS_NOT_READ')}))['decision'], 'HOLD')

    def test_a_pair_that_cleared_is_informed_in_the_record_and_is_not_an_error(self):
        pairs = REAL_PAIRS + (('python3-13', 'NO_BASELINE'),)       # python3-13 has a baseline now: its pair is stale
        local = with_table(pairs)
        record = evaluate(Sim(), ('python3-13', 'go1-26'), local=local)
        self.assertEqual(record['verdict']['structural_cleared'],
                         [{'unit': 'python3-13', 'code': 'NO_BASELINE', 'now': 'NO_CHANGE', 'now_code': 'NO_CHANGE'}])
        self.assertEqual(record['verdict']['decision'], 'STRUCTURAL_ONLY')      # go1-26 is still a known block
        self.assertEqual(record['verdict']['indeterminate'], [])
        self.assertEqual(len(record['verdict']['structural_not_evaluated']), len(REAL_PAIRS) - 1)   # the pairs of units not asked for
        with tempfile.TemporaryDirectory() as folder:
            out, err = io.StringIO(), io.StringIO()
            arguments = NoWriteTests.arguments(self, folder, mode='evaluate', sha=HEAD, units='python3-13')
            original = schedule.load_structural
            with unittest.mock.patch.object(schedule, 'load_structural', lambda read: original(local[0])), \
                    contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                sim = Sim()
                code = main_with_source(arguments, environ=ENVIRON, reader=sim, fetcher=sim, ask=ask, clock=lambda: NOW)
            self.assertEqual((code, err.getvalue()), (0, ''))
            self.assertIn('::notice::structural block cleared, remove the pair from pipeline/cycle-schedule-structural.json: '
                          'python3-13 NO_BASELINE -> NO_CHANGE NO_CHANGE', out.getvalue())

    def test_the_cleared_pairs_are_not_claimed_when_the_evaluation_did_not_decide_the_units(self):
        units = [{'unit': 'a', 'decision': 'NO_CHANGE', 'code': 'NO_CHANGE'}]
        self.assertEqual(schedule.Evaluation._verdict(units, [], frozenset({('a', 'NO_BASELINE')}), True)['structural_cleared'],
                         [{'unit': 'a', 'code': 'NO_BASELINE', 'now': 'NO_CHANGE', 'now_code': 'NO_CHANGE'}])
        self.assertEqual(schedule.Evaluation._verdict(units, [], frozenset({('a', 'NO_BASELINE')}), False)['structural_cleared'], [])
        moved = evaluate(Sim(head=NEW), ('python3-13',), local=with_table(REAL_PAIRS + (('python3-13', 'NO_BASELINE'),)))
        self.assertEqual(moved['verdict']['structural_cleared'], [])
        ev = evaluation(Sim(), ('python3-13',), local=with_table(REAL_PAIRS + (('python3-13', 'NO_BASELINE'),)))
        ev.reader.exceeded = True          # the limit of requests was reached: the units are not trusted, so nothing is "cleared"
        cut = ev.run()
        self.assertEqual(unit_of(cut)['code'], 'BUDGET_REQUESTS')
        self.assertEqual(cut['verdict']['structural_cleared'], [])

    def test_a_table_that_is_absent_unreadable_or_not_the_closed_shape_is_a_red_hold_and_nothing_is_structural(self):
        good = json.loads(table_bytes(REAL_PAIRS))
        pair = good['pairs'][0]

        def raw(document):
            return json.dumps(document).encode('utf-8')
        cases = {
            'absent': False, 'not json': b'{', 'not an object': b'[]', 'duplicate key': b'{"schema_version": 1, "schema_version": 1}',
            'nan constant': raw(good).replace(b'"pairs"', b'"pairs": NaN, "x"'),
            'oversize': raw(good) + b' ' * schedule.STRUCTURAL_LIMIT,     # valid JSON, only too large
            'extra top key': raw(dict(good, extra=1)), 'missing top key': raw({k: v for k, v in good.items() if k != 'kind'}),
            'schema 2': raw(dict(good, schema_version=2)), 'schema true': raw(dict(good, schema_version=True)),
            'other kind': raw(dict(good, kind='other')), 'pairs not a list': raw(dict(good, pairs={})),
            'pair extra key': raw(dict(good, pairs=[dict(pair, more=1)] + good['pairs'][1:])),
            'pair missing reason': raw(dict(good, pairs=[{'unit': pair['unit'], 'code': pair['code']}] + good['pairs'][1:])),
            'code outside the closed list': raw(dict(good, pairs=[dict(pair, code='FACTS_NOT_READ')] + good['pairs'][1:])),
            'code lower case': raw(dict(good, pairs=[dict(pair, code='no_baseline')] + good['pairs'][1:])),
            'unit not well formed': raw(dict(good, pairs=[dict(pair, unit='Bad Unit')] + good['pairs'][1:])),
            'empty reason': raw(dict(good, pairs=[dict(pair, reason='')] + good['pairs'][1:])),
            'long reason': raw(dict(good, pairs=[dict(pair, reason='x' * 301)] + good['pairs'][1:])),
            'reason not a string': raw(dict(good, pairs=[dict(pair, reason=1)] + good['pairs'][1:])),
            'duplicate pair': raw(dict(good, pairs=good['pairs'][:1] * 2 + good['pairs'][1:])),
            'not in order': raw(dict(good, pairs=list(reversed(good['pairs'])))), 'pair not an object': raw(dict(good, pairs=['x']))}
        for label, data in cases.items():
            with self.subTest(label=label):
                with self.assertRaises(schedule.Stop) as caught:
                    schedule.load_structural(lambda path, data=data: None if data is False else data)
                self.assertEqual(caught.exception.code, 'STRUCTURAL_TABLE_NOT_READ')
                record = evaluate(Sim(), UNITS, local=with_table(raw=data))
                self.assertEqual(record['structural_table']['state'], 'HOLD')
                self.assertEqual(record['structural_table']['code'], 'STRUCTURAL_TABLE_NOT_READ')
                self.assertEqual(record['verdict']['decision'], 'HOLD')
                self.assertEqual(record['verdict']['structural'], [])      # nothing is structural without a reviewed table
                self.assertIn({'unit': None, 'code': 'STRUCTURAL_TABLE_NOT_READ'}, record['verdict']['indeterminate'])
                self.assertIn('STRUCTURAL_PAIR_UNKNOWN', {item['code'] for item in record['verdict']['indeterminate']})
        self.assertEqual(schedule.load_structural(lambda path: raw(good))[1], frozenset(REAL_PAIRS))      # the control: it reads

    def test_a_table_with_no_pairs_is_readable_and_every_structural_code_is_then_unknown(self):
        record = evaluate(Sim(), UNITS, local=with_table(()))
        self.assertEqual(record['structural_table']['state'], 'OK')
        self.assertEqual(record['verdict']['decision'], 'HOLD')
        self.assertEqual({item['code'] for item in record['verdict']['indeterminate']}, {'STRUCTURAL_PAIR_UNKNOWN'})
        self.assertEqual(len(record['verdict']['indeterminate']), REAL_DECISION['counts']['HOLD'])   # every unit without a baseline

    def test_a_table_that_cannot_be_read_does_not_stop_the_decisions_of_the_units(self):
        record = evaluate(Sim(), ('python3-13',), local=with_table(raw=False))
        self.assertEqual(unit_of(record)['decision'], 'NO_CHANGE')           # the unit is decided as ever; only the verdict is red

    def test_the_table_is_read_from_the_checkout_of_the_head_and_nowhere_else(self):
        sim = Sim()
        evaluate(sim, UNITS)
        self.assertFalse([call for call in sim.calls if 'cycle-schedule-structural' in call[1]])    # no GET of it: the checkout only



class EvidenceTests(unittest.TestCase):
    """What the record says it does not prove, and the total time of a read (#239 cut 3c-1c, item 4a and 4b)."""

    @staticmethod
    def unit(name, decision, code=None):
        return {'unit': name, 'decision': decision, 'code': code or decision}

    def test_an_eligible_unit_under_a_hold_verdict_is_named_and_the_record_says_it_is_not_actionable(self):
        verdict = schedule.Evaluation._verdict([self.unit('a', 'ELIGIBLE'), self.unit('b', 'HOLD', 'FACTS_NOT_READ')], [], TABLE_AB)
        self.assertEqual((verdict['decision'], verdict['eligible'], verdict['eligible_not_actionable']), ('HOLD', ['a'], ['a']))
        text = ' '.join(verdict['does_not_prove'])
        self.assertIn('acts only on a verdict whose decision is ELIGIBLE', text)
        ready = schedule.Evaluation._verdict([self.unit('a', 'ELIGIBLE'), self.unit('b', 'HOLD', 'NO_BASELINE')], [], TABLE_AB)
        self.assertEqual((ready['decision'], ready['eligible'], ready['eligible_not_actionable']), ('ELIGIBLE', ['a'], []))
        for units, holds in (([self.unit('a', 'NO_CHANGE')], []), ([self.unit('a', 'DEFERRED', 'CYCLE_IN_FLIGHT')], []),
                             ([self.unit('a', 'HOLD', 'NO_BASELINE')], [])):
            self.assertEqual(schedule.Evaluation._verdict(units, holds, TABLE_AB)['eligible_not_actionable'], [])
        gate = schedule.Evaluation._verdict([self.unit('a', 'ELIGIBLE')], [{'unit': None, 'code': 'DEVELOP_CI_NOT_GREEN'}], TABLE_AB)
        self.assertEqual((gate['decision'], gate['eligible_not_actionable']), ('HOLD', ['a']))
        # the same, end to end: the real eligible unit beside one that is not in the catalog
        sim = baseline_sim(**{FRAMEWORK: old_recipe_with(lambda text: text + '# older\n')})
        sim.ci = [run_row(sim.ci[0], head_sha=NEW)]
        record = evaluate(sim, ('python3-13', 'no-such-unit'), sha=NEW)
        self.assertEqual((record['verdict']['decision'], record['verdict']['eligible_not_actionable']), ('HOLD', ['python3-13']))
        self.assertEqual(record['verdict']['eligible'], ['python3-13'])

    # -- the total time of a read
    def test_a_read_that_never_answers_is_abandoned_after_its_total_time_with_a_read_timeout(self):
        release = threading.Event()
        self.addCleanup(release.set)

        class Hangs:
            def get(self, path, query):
                release.wait(30)
                return 200, {}
        reader = schedule.CountingReader(Hangs(), 10, None, read_seconds=0.05)
        started = time.monotonic()
        with self.assertRaises(schedule.ReadTimeout):
            reader.get('/x', {})
        self.assertLess(time.monotonic() - started, 5)
        self.assertTrue(issubclass(schedule.ReadTimeout, TimeoutError))
        self.assertEqual(reader.made, 1)

    def test_a_server_that_drips_bytes_is_cut_by_the_total_time_not_by_the_time_of_each_operation(self):
        class Drips:
            def get(self, path, query):
                for _ in range(10):          # every operation is quick (0.01 s), the whole read is not (0.1 s)
                    time.sleep(0.01)
                return 200, {'late': True}
        with self.assertRaises(schedule.ReadTimeout):
            schedule.CountingReader(Drips(), 10, None, read_seconds=0.05).get('/x', {})
        self.assertEqual(schedule.CountingReader(Drips(), 10, None, read_seconds=5).get('/x', {}), (200, {'late': True}))

    def test_a_read_that_answers_or_fails_by_itself_passes_through_unchanged(self):
        class Answers:
            def get(self, path, query):
                return 404, {'message': 'Not Found'}

        class Fails:
            def get(self, path, query):
                raise OSError('lost')
        self.assertEqual(schedule.CountingReader(Answers(), 10, None, read_seconds=5).get('/x', {}), (404, {'message': 'Not Found'}))
        with self.assertRaises(OSError):
            schedule.CountingReader(Fails(), 10, None, read_seconds=5).get('/x', {})
        self.assertEqual(schedule.bounded(lambda: 7, 1), 7)

    def test_a_read_is_never_given_more_than_what_is_left_of_the_deadline_and_the_deadline_is_marked_hit(self):
        release = threading.Event()
        self.addCleanup(release.set)

        class Hangs:
            def get(self, path, query):
                release.wait(30)
        deadline = schedule.Deadline(time.time, 0.1)       # a real clock: the read is cut when the DEADLINE ends, long before 30 s
        reader = schedule.CountingReader(Hangs(), 10, deadline, read_seconds=30)
        started = time.monotonic()
        with self.assertRaises(schedule.DeadlineExceeded):
            reader.get('/x', {})
        self.assertLess(time.monotonic() - started, 5)
        self.assertTrue(deadline.hit)
        clock = Clock()
        simulated = schedule.Deadline(clock, 100)
        self.assertEqual(simulated.allowance(60), 60)       # the cap when the deadline leaves more ...
        clock.now += 70
        self.assertEqual(simulated.allowance(60), 30)       # ... what is left when it leaves less
        clock.now += 30
        with self.assertRaises(schedule.DeadlineExceeded):
            simulated.allowance(60)
        self.assertTrue(simulated.hit)

    def test_a_download_has_its_own_total_time_inside_the_deadline(self):
        release = threading.Event()
        self.addCleanup(release.set)

        class Hangs:
            def artifact_zip(self, repository, identifier):
                release.wait(30)
                return b'zip'
        with self.assertRaises(schedule.ReadTimeout):
            schedule.DeadlineFetcher(Hangs(), schedule.Deadline(time.time, 600), download_seconds=0.05).artifact_zip(R, 1)
        deadline = schedule.Deadline(time.time, 0.1)
        with self.assertRaises(schedule.DeadlineExceeded):
            schedule.DeadlineFetcher(Hangs(), deadline, download_seconds=30).artifact_zip(R, 1)
        self.assertTrue(deadline.hit)
        sim = Sim()
        sim.zips[7] = b'zip'
        self.assertEqual(schedule.DeadlineFetcher(sim, schedule.Deadline(time.time, 600), download_seconds=5).artifact_zip(R, 7), b'zip')

    def test_the_declared_times_are_the_client_timeout_for_a_read_and_twice_it_for_a_download(self):
        self.assertEqual((schedule.READ_SECONDS, schedule.DOWNLOAD_SECONDS), (schedule.adapter.CLIENT_TIMEOUT,
                                                                             schedule.adapter.CLIENT_TIMEOUT * 2))

    def test_a_hanging_service_ends_the_whole_evaluation_with_a_record_inside_the_deadline(self):
        release = threading.Event()
        self.addCleanup(release.set)
        sim = Sim()
        original = sim.get

        def get(path, query):
            if path == f'/repos/{R}/branches/develop':
                release.wait(30)
            return original(path, query)
        sim.get = get
        with tempfile.TemporaryDirectory() as folder, unittest.mock.patch.object(schedule, 'READ_SECONDS', 0.05):
            out, err = io.StringIO(), io.StringIO()
            arguments = NoWriteTests.arguments(self, folder, mode='evaluate', sha=HEAD, units='python3-13')
            started = time.monotonic()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = main_with_source(arguments, environ=ENVIRON, reader=sim, fetcher=sim, ask=ask)
            record = json.loads((Path(folder) / 'cycle-schedule-decision.json').read_text())
        self.assertLess(time.monotonic() - started, 10)
        self.assertEqual(code, 3)
        self.assertEqual((record['gates']['stop']['code'], record['verdict']['decision']), ('DEVELOP_NOT_READ', 'HOLD'))


def with_evidence(document=None, raw=None):
    """``local`` of an evaluation: this checkout with the evidence of the origins replaced by ``document`` (or by the bytes ``raw``;
    ``raw=False`` is an absent file)."""
    base = real_reader()

    def read(path):
        if path == schedule.ORIGINS_EVIDENCE_PATH and (document is not None or raw is not None):
            return None if raw is False else raw if raw is not None else json.dumps(document).encode('utf-8')
        return base(path)
    return read, schedule.facts._lister(ROOT)


def real_evidence():
    return json.loads((ROOT / schedule.ORIGINS_EVIDENCE_PATH).read_text(encoding='utf-8'))


class ApprovedOriginsTests(unittest.TestCase):
    """The approved origins of the route gate (#239, D59 section 7): a declaration of the origin of each unit (the format of
    route_select), the evidence that approves each route, the lock of the scheduled run, and what the record says."""

    def read_evidence(self, document=None, raw=None, sha=REAL_ORIGINS_SHA, declared=('dotnet10', 'nodejs22'), files=None,
                      packages=REAL_ORIGIN_PACKAGES):
        """The evidence read as the evaluator reads it; ``files`` ({path: bytes | None}) replace files of the checkout."""
        return schedule.load_origins_evidence(self.reader(document, raw, files), sha, declared, packages)

    @staticmethod
    def reader(document=None, raw=None, files=None):
        read = with_evidence(document, raw)[0]
        if files:
            inner = read
            read = lambda path: files[path] if path in files else inner(path)
        return read

    def held(self, document=None, files=None, **kwargs):
        """The route units whose evidence did not verify. A problem of the file is a Stop: no unit is approved."""
        try:
            record, _ = self.read_evidence(document, files=files, **kwargs)
        except schedule.Stop as stop:
            self.assertEqual(stop.code, 'ORIGINS_EVIDENCE_NOT_READ')
            return {'dotnet10', 'nodejs22'}
        return {unit for unit, state in record['units'].items() if state['state'] == 'HOLD'}

    def test_the_declaration_is_the_mirror_of_d42_and_the_recipes_agree_with_it_for_the_whole_catalog(self):
        self.assertEqual(REAL_ORIGINS, {'dotnet10': ('rota-alternativa', frozenset({'factory-aspnet-10', 'factory-dotnet-10-sdk'})),
                                        'nodejs22': ('rota-alternativa', frozenset({'image-base-nodejs-22'}))})
        members = [member for _, unit_members in CATALOG for member in unit_members]
        plan = route.classify(members, REAL_ORIGINS)          # the gate of #216 as it is: it would refuse a declaration the recipes contradict
        self.assertEqual({row['unit']: row['origin'] for row in plan if row['origin'] == 'rota-alternativa'},
                         {'dotnet10': 'rota-alternativa', 'nodejs22': 'rota-alternativa'})
        self.assertEqual(len(plan), len(UNITS))
        self.assertNotIn('policies', schedule.ORIGINS_PATH.split('/')[:1])                  # policies/ is a closed snapshot
        self.assertNotIn('policies', schedule.ORIGINS_EVIDENCE_PATH.split('/')[:1])

    def test_without_the_declaration_the_two_route_units_are_refused_again_and_that_is_red_now(self):
        record = evaluate(Sim(), UNITS, origins={})
        self.assertEqual({item['unit'] for item in record['units'] if item['code'] == 'ROUTE_GATE_REFUSED'}, {'dotnet10', 'nodejs22'})
        self.assertEqual(record['verdict']['decision'], 'HOLD')        # the table no longer has ROUTE_GATE_REFUSED pairs: the cause was solved
        self.assertEqual({(item['unit'], item['pair_code']) for item in record['verdict']['indeterminate']},
                         {('dotnet10', 'ROUTE_GATE_REFUSED'), ('nodejs22', 'ROUTE_GATE_REFUSED')})
        self.assertEqual(record['origins']['declaration']['units'], {})
        self.assertIsNone(record['origins']['evidence'])               # no route declared: no evidence is asked

    def test_the_evidence_of_the_repository_is_read_bound_to_the_declaration_and_shaped(self):
        record, units = self.read_evidence()
        self.assertEqual((record['state'], record['path'], record['declaration_sha256']),
                         ('FORM_AND_LOCAL_LINKS', schedule.ORIGINS_EVIDENCE_PATH, REAL_ORIGINS_SHA))
        self.assertEqual(record['sha256'], hashlib.sha256((ROOT / schedule.ORIGINS_EVIDENCE_PATH).read_bytes()).hexdigest())
        self.assertEqual(sorted(units), ['dotnet10', 'nodejs22'])
        self.assertEqual({unit: state['state'] for unit, state in record['units'].items()},
                         {'dotnet10': 'FORM_AND_LOCAL_LINKS', 'nodejs22': 'FORM_AND_LOCAL_LINKS'})
        dotnet, node = units['dotnet10'], units['nodejs22']
        self.assertEqual(dotnet['real_release']['release'], 'r45119998752-a1')        # the real release of the chain of #219
        self.assertEqual(dotnet['deliveries'][0]['integrated_sha'], 'd46c174f369e94559b3a8ba802bab65367d48b64')
        self.assertIsNone(node['real_release'])                                        # told, never invented
        self.assertEqual(node['real_release_absent']['code'], 'NO_REAL_RELEASE')       # a closed code, not a word
        self.assertEqual([(item['kind'], item['pr'], item['integrated_sha'][:8], item['reviewed_object'][:8]) for item in node['deliveries']],
                         [('ROUTE_DELIVERY', '#201', '7f077ce5', '02e71325'), ('GATE_DELIVERY', '#201', '7f077ce5', 'd0f0a9ad')])   # the retention delta is the gate
        self.assertEqual({(item['pr'], item['integrated_sha']) for item in node['deliveries']},
                         {('#201', '7f077ce5b7d582b1ffbc398bef5786eca0096eb9')})        # the PR that brought the route and its retention
        for name, unit in units.items():
            self.assertIn('D42', {item['id'] for item in unit['decisions']})
            self.assertTrue(all(item['id'] == 'D42' or name in item['quote'] for item in unit['decisions']))
        # what a version moves is derived from the checkout: the version is the one the recipes pin, with no literal in this test
        recipe = lambda path: re.search(r'(?m)^  version: "([^"]+)"$', (ROOT / path).read_text(encoding='utf-8'))[1]
        self.assertEqual(dotnet['derived']['versions'], {'factory-aspnet-10': recipe('pipeline/melange/dotnet10.melange.yaml'),
                                                         'factory-dotnet-10-sdk': recipe('pipeline/melange/dotnet10-dev.melange.yaml')})
        self.assertEqual(node['derived']['versions'], {'image-base-nodejs-22': recipe('pipeline/melange/image-base-nodejs-22.yaml')})
        self.assertEqual(record['does_not_prove'], list(schedule.EVIDENCE_NOT_CHECKED))
        self.assertEqual(record['proves'], list(schedule.EVIDENCE_CHECKED))
    def test_the_summary_in_the_record_names_the_decisions_the_deliveries_and_the_release(self):
        _, units = self.read_evidence()
        summary = schedule.evidence_summary(units['dotnet10'])
        self.assertEqual(summary['real_release'], {'release': 'r45119998752-a1', 'record': '#219/7093075432'})
        self.assertIn({'id': 'D42', 'ref': '#216/7021486658'}, summary['decisions'])
        self.assertEqual((summary['deliveries'][0]['kind'], summary['deliveries'][0]['acceptance']), ('ROUTE_DELIVERY', '#221/7131681313'))
        self.assertEqual((summary['real_release_absent'], summary['pinned_versions'], summary['anchors']),
                         (None, units['dotnet10']['derived']['versions'], 1))
        none = schedule.evidence_summary(units['nodejs22'])
        self.assertEqual((none['real_release'], none['real_release_absent'], none['anchors']), (None, 'NO_REAL_RELEASE', 6))
    def test_the_evidence_is_refused_unless_it_is_exactly_the_closed_shape(self):
        def changed(edit):
            document = real_evidence()
            edit(document)
            return document

        def pop(*path):
            def edit(document):
                target = document
                for key in path[:-1]:
                    target = target[key]
                if isinstance(target, list):
                    del target[path[-1]]
                else:
                    target.pop(path[-1])
            return edit

        def put(*path, value):
            def edit(document):
                target = document
                for key in path[:-1]:
                    target = target[key]
                target[path[-1]] = value
            return edit
        node = real_evidence()['units']['nodejs22']
        digest = 'sha256:' + 'a' * 64
        cases = {
            'a top field more': put('extra', value=1), 'kind': put('kind', value='other'), 'schema': put('schema_version', value=2),
            'schema as a bool': put('schema_version', value=True), 'no declaration hash': pop('declaration_sha256'),
            'a unit more': put('units', 'go1-25', value=node),
            'a route unit less': pop('units', 'nodejs22'), 'a unit as a list': put('units', 'dotnet10', value=[]),
            'no decisions': put('units', 'dotnet10', 'decisions', value=[]), 'decisions not a list': put('units', 'dotnet10', 'decisions', value={}),
            'a decision field more': put('units', 'dotnet10', 'decisions', 0, 'extra', value=1),
            'a decision id out of form': put('units', 'dotnet10', 'decisions', 0, 'id', value='d14'),
            'a decision ref out of form': put('units', 'dotnet10', 'decisions', 0, 'ref', value='205/7007493332'),
            'an empty quote': put('units', 'dotnet10', 'decisions', 0, 'quote', value=''),
            'a quote that is too long': put('units', 'dotnet10', 'decisions', 0, 'quote', value='x' * 301),
            'a text hash out of form': put('units', 'dotnet10', 'decisions', 0, 'text_sha256', value='abc'),
            'a text hash of upper case': put('units', 'dotnet10', 'decisions', 0, 'text_sha256', value='A' * 64),
            'no deliveries': put('units', 'nodejs22', 'deliveries', value=[]),
            'a delivery sha of 7 digits': put('units', 'nodejs22', 'deliveries', 0, 'integrated_sha', value='7f077ce'),
            'a delivery item out of form': put('units', 'nodejs22', 'deliveries', 0, 'item', value='124'),
            'a delivery kind that is not closed': put('units', 'nodejs22', 'deliveries', 0, 'kind', value='DELIVERY'),
            'the kind of the second delivery is not closed': put('units', 'nodejs22', 'deliveries', 1, 'kind', value='DELIVERY'),
            'a delivery pr out of form': put('units', 'nodejs22', 'deliveries', 1, 'pr', value='201'),
            'no delivery of the route itself': lambda d: [item.update(kind='GATE_DELIVERY') for item in d['units']['nodejs22']['deliveries']],
            'a delivery without review': put('units', 'nodejs22', 'deliveries', 0, 'review', value=None),
            'a delivery acceptance out of form': put('units', 'nodejs22', 'deliveries', 0, 'acceptance', value='x'),
            'a release and a code': put('units', 'dotnet10', 'real_release_absent', value={'code': 'NO_REAL_RELEASE', 'reference': '#124/6966304627', 'note': 'both'}),
            'neither a release nor a code': put('units', 'nodejs22', 'real_release_absent', value=None),
            'a free text as the absence': put('units', 'nodejs22', 'real_release_absent', value='x'),
            'a code that is not closed': put('units', 'nodejs22', 'real_release_absent', 'code', value='NOT_YET'),
            'an empty note': put('units', 'nodejs22', 'real_release_absent', 'note', value=''),
            'a reference out of form': put('units', 'nodejs22', 'real_release_absent', 'reference', value='6966304627'),
            'an absence field more': put('units', 'nodejs22', 'real_release_absent', 'extra', value=1),
            'a release id out of form': put('units', 'dotnet10', 'real_release', 'release', value='r1'),
            'a release that is not of its build run': put('units', 'dotnet10', 'real_release', 'release', value='r45119998753-a1'),
            'a build run that is not of its release': put('units', 'dotnet10', 'real_release', 'build_run', value=45119998753),
            'a build run as a string': put('units', 'dotnet10', 'real_release', 'build_run', value='45119998752'),
            'a build run as a bool': put('units', 'dotnet10', 'real_release', 'build_run', value=True),
            'a build run past any run': put('units', 'dotnet10', 'real_release', 'build_run', value=10 ** 30),
            'a member digest out of form': put('units', 'dotnet10', 'real_release', 'members', 'dotnet10', value='sha256:abc'),
            'no member': put('units', 'dotnet10', 'real_release', 'members', value={}),
            'a release field more': put('units', 'dotnet10', 'real_release', 'extra', value=digest),
            'a unit field less': pop('units', 'dotnet10', 'deliveries'),
            'the old reason field': put('units', 'nodejs22', 'real_release_reason', value='x'),
            'the old pinned block': put('units', 'nodejs22', 'pinned', value={'versions': {}, 'files': []}),
            'an origin of a kind that is not closed': put('units', 'nodejs22', 'origin', 'kind', value='other'),
            'an origin field more': put('units', 'nodejs22', 'origin', 'extra', value=1),
            'an origin of another package': put('units', 'nodejs22', 'origin', 'package', value='image-base-nodejs-24'),
            'an origin host out of form': put('units', 'nodejs22', 'origin', 'host', value='Nodejs.org/x'),
            'no signer': put('units', 'nodejs22', 'origin', 'signers', value=[]),
            'a signer that is not a fingerprint': put('units', 'nodejs22', 'origin', 'signers', 0, value='5be8'),
            'a signer repeated': put('units', 'nodejs22', 'origin', 'signers', 1, value=node['origin']['signers'][0]),
            'a signer that is not pinned in the keys': put('units', 'nodejs22', 'origin', 'signers', 1, value='A' * 40),
            'an origin recipe path with a parent step': put('units', 'nodejs22', 'origin', 'recipe', value='pipeline/../x.yaml'),
            'recipes of another package of dotnet10': put('units', 'dotnet10', 'origin', 'recipes', value={'factory-other': 'pipeline/melange/x.yaml'}),
            'a host of dotnet10 that is not official': put('units', 'dotnet10', 'origin', 'hosts', value=['example.com']),
            'no host of dotnet10': put('units', 'dotnet10', 'origin', 'hosts', value=[]),
            'no anchor': put('units', 'nodejs22', 'origin', 'anchors', value=[]),
            'an anchor hash out of form': put('units', 'nodejs22', 'origin', 'anchors', 0, 'sha256', value='abc'),
            'an anchor role that is not closed': put('units', 'nodejs22', 'origin', 'anchors', 0, 'role', value='other'),
            'an anchor path outside the folder of the pipeline, with its real hash': lambda d: d['units']['nodejs22']['origin']['anchors'][0].update(
                path='README.md', sha256=hashlib.sha256((ROOT / 'README.md').read_bytes()).hexdigest()),
            'an anchor path under another folder than the pipeline, with its real hash': lambda d: d['units']['nodejs22']['origin']['anchors'][0].update(
                path='docs/technical/03-workflows.md', sha256=hashlib.sha256((ROOT / 'docs/technical/03-workflows.md').read_bytes()).hexdigest()),
            'an anchor path with two dots in a name': put('units', 'nodejs22', 'origin', 'anchors', 0, 'path', value='pipeline/release/a..b/x.yaml'),
            'an anchor repeated whole': put('units', 'nodejs22', 'origin', 'anchors', 1, value=dict(node['origin']['anchors'][0])),
            'an anchor field more': put('units', 'nodejs22', 'origin', 'anchors', 0, 'extra', value=1)}
        for name, edit in cases.items():
            with self.subTest(name):
                self.assertTrue(self.held(changed(edit)), 'the evidence of no unit was refused')
        for name, raw in (('absent', False), ('not JSON', b'{'), ('a list', b'[]'), ('a duplicate key', b'{"kind": 1, "kind": 2}'),
                          ('NaN', b'{"schema_version": NaN}'), ('an integer past the limit of the decoder', b'{"schema_version": ' + b'9' * 5000 + b'}'),
                          ('too large', json.dumps(real_evidence()).encode('utf-8') + b' ' * schedule.ORIGINS_EVIDENCE_LIMIT),
                          ('not UTF-8', b'\xff')):
            with self.subTest(name), self.assertRaises(schedule.Stop) as caught:
                self.read_evidence(raw=raw)
            self.assertEqual(caught.exception.code, 'ORIGINS_EVIDENCE_NOT_READ')
        self.assertEqual(self.held(real_evidence()), set())                              # the control: the real document reads
    # -- the evidence binds: the file is pinned, the texts are the published ones, the unit is its own, the pinned files are the files
    EVIDENCE_HASH = 'bea134670ee3fa5f37303e15ad1ad2236edc12a7460eabf62dd1e91950e08f66'
    DECLARATION_HASH = 'b8105c962a4b837f9c217be890d6ce494e57f5eddac9477de515f26360473fe3'
    # The sha256 of the literal text of each decision, as its registrar published it in the comment (and as the text hashes to).
    PUBLISHED_TEXT_HASHES = {
        'D14': '07cb0ba5f43c650cdca316aca79de4c17a1d111f5c689ced507f886cc0246d9b',
        'D14-revisada': 'afb3a1b2947c8be4d69f36c470b6f08fabdcc177353dc917f6baeb015c96bbca',
        'D40': '4b60a44481ba40e7a5eccf39216dc06621cfe291c3be94f6e245596176dbab03',
        'D41': '844a49af88ede273b534fc1776a145b4865a0629755e9cada4eb943674c0f6e1',
        'D42': 'db3fdcd5848a10f63251153864709fe73bd970e85f8935158711d38bbb91c9ef'}

    def test_the_evidence_file_and_the_declaration_are_pinned_so_any_edit_is_a_reviewed_edit_of_these_lines(self):
        self.assertEqual(hashlib.sha256((ROOT / schedule.ORIGINS_EVIDENCE_PATH).read_bytes()).hexdigest(), self.EVIDENCE_HASH)
        self.assertEqual(REAL_ORIGINS_SHA, self.DECLARATION_HASH)
        self.assertEqual(real_evidence()['declaration_sha256'], self.DECLARATION_HASH)

    def test_the_published_hash_of_every_decision_text_is_the_one_in_the_evidence(self):
        seen = set()
        for unit, entry in real_evidence()['units'].items():
            for decision in entry['decisions']:
                if decision['text_sha256'] is not None:
                    self.assertEqual(decision['text_sha256'], self.PUBLISHED_TEXT_HASHES[decision['id']], (unit, decision['id']))
                    seen.add(decision['id'])
        self.assertEqual(seen, set(self.PUBLISHED_TEXT_HASHES))            # all five, none dropped

    def test_the_evidence_of_one_unit_is_not_the_evidence_of_the_other_and_a_release_of_another_unit_is_refused(self):
        def swapped(document):
            document['units']['dotnet10'], document['units']['nodejs22'] = document['units']['nodejs22'], document['units']['dotnet10']
        for name, edit, expected in (
                ('the two entries swapped', swapped, {'dotnet10', 'nodejs22'}),
                ('the real release of dotnet10 given to nodejs22',
                 lambda d: d['units']['nodejs22'].update(real_release=d['units']['dotnet10']['real_release'], real_release_absent=None), {'nodejs22'}),
                ('the members of the release are another unit', lambda d: d['units']['dotnet10']['real_release'].update(
                    members={'python3-13': 'sha256:' + '1' * 64, 'python3-13-dev': 'sha256:' + '2' * 64}), {'dotnet10'}),
                ('the members are the unit alone', lambda d: d['units']['dotnet10']['real_release'].update(
                    members={'dotnet10': d['units']['dotnet10']['real_release']['members']['dotnet10']}), {'dotnet10'}),
                ('a member more', lambda d: d['units']['dotnet10']['real_release']['members'].update({'dotnet10-extra': 'sha256:' + '3' * 64}),
                 {'dotnet10'}),
                ('a decision that names the other unit and is not D42', lambda d: d['units']['nodejs22']['decisions'].insert(
                    0, d['units']['dotnet10']['decisions'][0]), {'nodejs22'}),
                ('a decision of nodejs22 given to dotnet10', lambda d: d['units']['dotnet10']['decisions'].insert(
                    0, d['units']['nodejs22']['decisions'][0]), {'dotnet10'})):
            document = real_evidence()
            edit(document)
            with self.subTest(name):
                self.assertEqual(self.held(document), expected)      # only the unit whose evidence is wrong: one route does not recuse the other
        self.assertEqual(self.held(real_evidence()), set())
    def test_every_decision_of_the_evidence_names_its_unit_or_is_d42(self):
        for unit, entry in real_evidence()['units'].items():
            for decision in entry['decisions']:
                self.assertTrue(decision['id'] == 'D42' or unit in decision['quote'], (unit, decision['id']))

    def test_a_trust_anchor_that_changed_is_a_hold_of_its_unit_only(self):
        real = real_evidence()
        for unit, entry in real['units'].items():
            self.assertTrue(entry['origin']['anchors'])
            for anchor in entry['origin']['anchors']:
                data = (ROOT / anchor['path']).read_bytes()
                self.assertEqual(hashlib.sha256(data).hexdigest(), anchor['sha256'], anchor['path'])      # the real files are the approved ones
                for name, files in (('a byte appended', {anchor['path']: data + b'\n'}), ('absent', {anchor['path']: None}),
                                    ('empty', {anchor['path']: b''})):
                    with self.subTest(unit=unit, path=anchor['path'], change=name):
                        self.assertEqual(self.held(files=files), {unit})
        self.assertEqual({unit: sorted(a['role'] for a in entry['origin']['anchors']) for unit, entry in real['units'].items()},
                         {'dotnet10': ['verifier'], 'nodejs22': ['keys', 'keys', 'keys', 'verifier', 'verifier', 'verifier']})
    # -- a coherent change of pin passes (the mechanical update of the #218), an incoherent or adulterated one is a hold
    def node_pin(self, version='22.99.0', **break_it):
        """The files a coherent change of pin of nodejs22 writes (the recipe, and the PINS, the signed manifest and the signature file of
        the new version), as {path: bytes}; ``break_it`` makes one of them incoherent."""
        recipe_path, folder = 'pipeline/melange/image-base-nodejs-22.yaml', 'pipeline/release/nodejs22'
        old = (ROOT / recipe_path).read_text(encoding='utf-8')
        new_version = break_it.pop('recipe_version', version)
        x64, arm = break_it.pop('x64', 'a' * 64), break_it.pop('arm', 'b' * 64)
        bin_x, bin_a = break_it.pop('bin_x', 'c' * 64), break_it.pop('bin_a', 'd' * 64)
        recipe = re.sub(r'(?m)^  version: "[^"]+"$', f'  version: "{new_version}"', old)
        sums = iter((x64, arm))
        recipe = re.sub(r'(?m)^(      expected-sha256: )[0-9a-f]{64}$', lambda m: m[1] + next(sums), recipe)
        recipe = re.sub(r'(x86_64\) expected=)[0-9a-f]{64}', lambda m: m[1] + bin_x, recipe)
        recipe = re.sub(r'(aarch64\) expected=)[0-9a-f]{64}', lambda m: m[1] + bin_a, recipe)
        signer = break_it.pop('signer', '5BE8A3F6C8A5C01D106C0AD820B1A390B168D356')
        pins = (f"version {break_it.pop('pins_version', version)}\nsigner {signer}\n"
                f"tarball node-v{version}-linux-x64.tar.xz {break_it.pop('pins_x64', x64)}\n"
                f"tarball node-v{version}-linux-arm64.tar.xz {arm}\nbinary x86_64 {bin_x}\nbinary aarch64 {break_it.pop('pins_bin_a', bin_a)}\n")
        manifest = (f"{'e' * 64}  node-v{version}-aix-ppc64.tar.gz\n{break_it.pop('manifest_x64', x64)}  node-v{version}-linux-x64.tar.xz\n"
                    f"{arm}  node-v{version}-linux-arm64.tar.xz\n")
        files = {recipe_path: recipe.encode(), f'{folder}/v{version}/PINS': pins.encode(),
                 f'{folder}/v{version}/SHASUMS256.txt': manifest.encode(), f'{folder}/v{version}/SHASUMS256.txt.sig': b'signature'}
        for path in break_it.pop('drop', ()):
            files[f'{folder}/v{version}/{path}'] = None
        self.assertEqual(break_it, {})
        return files

    def test_a_coherent_change_of_pin_of_nodejs22_passes_the_evidence_and_the_evaluator(self):
        files = self.node_pin()
        record, units = self.read_evidence(files=files)
        self.assertEqual(record['units']['nodejs22']['versions'], {'image-base-nodejs-22': '22.99.0'})       # the new version, with no edit of the evidence
        self.assertEqual(self.held(files=files), set())
        base = real_reader()
        local = ((lambda path: files[path] if path in files else base(path)), schedule.facts._lister(ROOT))
        evaluated = evaluate(Sim(), UNITS, local=local)
        self.assertEqual(evaluated['verdict']['decision'], 'STRUCTURAL_ONLY')
        self.assertEqual(unit_of(evaluated, 'nodejs22')['code'], 'NO_BASELINE')
        self.assertEqual(unit_of(evaluated, 'nodejs22')['route']['evidence']['pinned_versions'], {'image-base-nodejs-22': '22.99.0'})

    def test_an_incoherent_change_of_pin_of_nodejs22_is_a_hold_of_that_unit_only(self):
        for name, broken in (
                ('the recipe moved and no pins of its version exist', dict(drop=('PINS', 'SHASUMS256.txt', 'SHASUMS256.txt.sig'))),
                ('the PINS name another version', dict(pins_version='22.99.1')),
                ('the recipe version is not the folder of the pins', dict(recipe_version='22.99.1')),
                ('the signer is not an approved one', dict(signer='A' * 40)),
                ('a tarball hash of the PINS is not the recipe one', dict(pins_x64='f' * 64)),
                ('a tarball hash of the signed manifest is not the recipe one', dict(manifest_x64='f' * 64)),
                ('a binary hash of the PINS is not the recipe one', dict(pins_bin_a='f' * 64)),
                ('the signature file of the manifest is absent', dict(drop=('SHASUMS256.txt.sig',))),
                ('the signed manifest is absent', dict(drop=('SHASUMS256.txt',))),
                ('the pins are absent', dict(drop=('PINS',)))):
            with self.subTest(name):
                self.assertEqual(self.held(files=self.node_pin(**broken)), {'nodejs22'})
        files = self.node_pin()
        files['pipeline/release/nodejs22/v22.99.0/SHASUMS256.txt.sig'] = b''
        self.assertEqual(self.held(files=files), {'nodejs22'})                                   # an empty signature file
        files['pipeline/release/nodejs22/v22.99.0/SHASUMS256.txt.sig'] = b'x' * (schedule.links.SIGNATURE_LIMIT + 1)
        self.assertEqual(self.held(files=files), {'nodejs22'})
        files = self.node_pin()
        files['pipeline/release/nodejs22/v22.99.0/PINS'] += b'signer ' + b'5BE8A3F6C8A5C01D106C0AD820B1A390B168D356\n'
        self.assertEqual(self.held(files=files), {'nodejs22'})                                   # a repeated line
        record = evaluate(Sim(), UNITS, local=self.local_with(self.node_pin(signer='A' * 40)))
        self.assertEqual({item['unit']: item['code'] for item in record['units'] if item['unit'] in ('dotnet10', 'nodejs22')},
                         {'dotnet10': 'NO_BASELINE', 'nodejs22': 'ROUTE_ORIGIN_NO_EVIDENCE'})     # the other route stays approved
        self.assertEqual(record['origins']['evidence']['state'], 'PARTIAL')
        self.assertEqual(record['verdict']['decision'], 'HOLD')

    def reason_of(self, files, unit):
        return self.read_evidence(files=files)[0]['units'][unit].get('reason') or ''

    def test_each_link_of_the_pins_is_told_by_its_own_reason(self):
        folder, recipe_path = 'pipeline/release/nodejs22/v22.99.0', 'pipeline/melange/image-base-nodejs-22.yaml'

        def edited(path, change):
            files = self.node_pin()
            files[path] = change(files[path].decode()).encode()
            return files
        cases = (
            ('PINS is not of the version', self.node_pin(pins_version='22.99.1')),
            ('PINS is absent', self.node_pin(recipe_version='22.99.1')),
            ('approved one', self.node_pin(signer='A' * 40)),
            ('tarball hash', self.node_pin(pins_x64='f' * 64)),
            ('tarball hash', self.node_pin(manifest_x64='f' * 64)),
            ('binary hash', self.node_pin(pins_bin_a='f' * 64)),
            ('signature file', self.node_pin(drop=('SHASUMS256.txt.sig',))),
            ('does not pin exactly', edited(recipe_path, lambda t: t.replace('  name: image-base-nodejs-22', '  name: image-base-nodejs-23', 1))),
            ('official tarball', edited(recipe_path, lambda t: t.replace('expected-sha256:', 'expected-sha512:', 1))),
            ('official tarball', edited(recipe_path, lambda t: t.replace('      uri: https://nodejs.org/dist', '      uri: https://example.com/dist', 1))),
            ('both architectures', edited(recipe_path, lambda t: re.sub(r"(?s)  - if: \$\{\{build.arch\}\} == 'aarch64'\n    uses: fetch\n.*?\n\n", '', t, count=1))))
        for expected, files in cases:
            with self.subTest(expected=expected):
                self.assertIn(expected, self.reason_of(files, 'nodejs22'))
        record = evaluate(Sim(), UNITS, local=self.local_with(self.node_pin(signer='A' * 40)))
        self.assertIn('approved one', unit_of(record, 'nodejs22')['data']['reason'])        # the unit says why it is refused
        self.assertIn('approved one', record['origins']['evidence']['units']['nodejs22']['reason'])

    def test_a_line_that_is_repeated_where_a_value_is_read_is_a_hold_even_if_the_first_is_the_wrong_one(self):
        """P3-1 of the review of #281: the last (or the first) of two lines must not decide silently."""
        folder, recipe_path = 'pipeline/release/nodejs22/v22.99.0', 'pipeline/melange/image-base-nodejs-22.yaml'
        good_x64 = 'a' * 64

        def with_line(path, line, first=False):
            files = self.node_pin()
            text = files[path].decode()
            files[path] = (line + text if first else text + line).encode()
            return files
        cases = (
            ('the signed manifest, the wrong one first', with_line(f'{folder}/SHASUMS256.txt', f"{'f' * 64}  node-v22.99.0-linux-x64.tar.xz\n", True),
             'more than once'),
            ('the signed manifest, the wrong one last', with_line(f'{folder}/SHASUMS256.txt', f"{'f' * 64}  node-v22.99.0-linux-x64.tar.xz\n"),
             'more than once'),
            ('a tarball line of the pins', with_line(f'{folder}/PINS', f'tarball node-v22.99.0-linux-x64.tar.xz {good_x64}\n'), 'repeated'),
            ('a binary line of the pins', with_line(f'{folder}/PINS', f"binary x86_64 {'c' * 64}\n"), 'repeated'))
        for name, files, expected in cases:
            with self.subTest(name):
                self.assertIn(expected, self.reason_of(files, 'nodejs22'))
        files = self.node_pin()
        files[recipe_path] = re.sub(r'(?m)^(        x86_64\) expected=[0-9a-f]{64} ;;\n)', lambda m: m[1] + m[1], files[recipe_path].decode(), count=1).encode()
        self.assertIn('more than once', self.reason_of(files, 'nodejs22'))
        upstream = 'pipeline/release/dotnet10/upstream.json'
        files = self.dotnet_pin()
        document = json.loads(files[upstream])
        document['packages'].append(dict(document['packages'][0]))
        files[upstream] = json.dumps(document).encode()
        self.assertIn('more than once', self.reason_of(files, 'dotnet10'))
        files = self.dotnet_pin()
        document = json.loads(files[upstream])
        document['packages'][0]['files'].append(dict(document['packages'][0]['files'][0], sha512='9' * 128))
        files[upstream] = json.dumps(document).encode()
        self.assertIn('more than once', self.reason_of(files, 'dotnet10'))

    def test_the_recipe_the_vendor_and_the_origin_hosts_are_each_held_by_their_own_rule(self):
        recipe_path = 'pipeline/melange/image-base-nodejs-22.yaml'

        def node(change):
            files = self.node_pin()
            files[recipe_path] = change(files[recipe_path].decode()).encode()
            return files
        extra_name = node(lambda t: t.replace('  name: image-base-nodejs-22', '  name: image-base-nodejs-22\n  name: image-base-nodejs-22', 1))
        self.assertIn('does not pin exactly', self.reason_of(extra_name, 'nodejs22'))
        for version in ('22.99', 'v22.99.0', '22.99.0-rc1', '22.099.0'):
            with self.subTest(version=version):
                files = node(lambda t: re.sub(r'(?m)^  version: "[^"]+"$', f'  version: "{version}"', t, count=1))
                self.assertIn('does not pin exactly', self.reason_of(files, 'nodejs22'))
        upstream = 'pipeline/release/dotnet10/upstream.json'
        files = self.dotnet_pin()
        document = json.loads(files[upstream])
        document['vendor'] = 'Somebody else'
        files[upstream] = json.dumps(document).encode()
        self.assertIn('not the pins of the approved vendor', self.reason_of(files, 'dotnet10'))
        files = self.dotnet_pin()
        files[upstream] = b'not json'
        self.assertIn('not JSON', self.reason_of(files, 'dotnet10'))
        real = real_evidence()
        for unit, edits in (('nodejs22', (('host', 'Nodejs.org'), ('host', 'nodejs.org/'), ('host', 'a' * 70), ('host', 5), ('host', ''))),
                            ('dotnet10', (('hosts', 'builds.dotnet.microsoft.com'), ('hosts', ['Builds.dotnet.microsoft.com']),
                                          ('hosts', ['builds.dotnet.microsoft.com', 5]), ('hosts', ['x' * 70]), ('hosts', {}),
                                          ('hosts', {'builds.dotnet.microsoft.com': 1, 'raw.githubusercontent.com': 1})))):
            for key, value in edits:
                with self.subTest(unit=unit, key=key, value=value):
                    document = copy.deepcopy(real)
                    document['units'][unit]['origin'][key] = value
                    self.assertEqual(self.held(document), {unit})
                    self.assertIn('identity of the origin', self.read_evidence(document)[0]['units'][unit]['reason'])   # by its shape, not by a later link

    def test_the_major_of_the_package_binds_the_pin_a_framework_and_a_json_key_that_repeat_are_a_hold_and_one_anchor_per_signer(self):
        # the major comes from the name of the package: a coherent change of pin to another major is a hold of the unit
        for version in ('24.1.0', '99.0.0', '2.0.0'):
            with self.subTest(node=version):
                self.assertIn('major 22', self.reason_of(self.node_pin(version=version), 'nodejs22'))
        self.assertEqual(self.held(files=self.node_pin(version='22.1.0')), set())     # the direction is not checked here (D19 and the generator do)
        for runtime, sdk in (('11.0.1', '10.0.499'), ('10.0.99', '11.0.100')):
            with self.subTest(dotnet=(runtime, sdk)):
                self.assertIn('major 10', self.reason_of(self.dotnet_pin(runtime=runtime, sdk=sdk), 'dotnet10'))
        self.assertEqual((links_major('image-base-nodejs-22'), links_major('factory-dotnet-10-sdk'), links_major('factory-aspnet-10'),
                          links_major('nomajor'), links_major('x-1-y-2')), ('22', '10', '10', None, None))
        # a key that repeats in upstream.json: the last one must not win silently
        upstream = 'pipeline/release/dotnet10/upstream.json'
        files = self.dotnet_pin()
        text = files[upstream].decode()
        files[upstream] = text.replace('{"vendor"', '{"vendor": "Somebody else", "vendor"', 1).encode() if text.startswith('{"vendor"') else \
            text.replace('{', '{"vendor": "Somebody else", ', 1).encode()
        self.assertIn('repeats a key', self.reason_of(files, 'dotnet10'))
        files[upstream] = self.dotnet_pin()[upstream].replace(b'"version"', b'"version": "1.0.0", "version"', 1)
        self.assertIn('repeats a key', self.reason_of(files, 'dotnet10'))
        files[upstream] = self.dotnet_pin()[upstream].replace(b'"version"', b'"nan": NaN, "version"', 1)
        self.assertIn('not JSON', self.reason_of(files, 'dotnet10'))
        # a framework that pins the package twice, with another version, is not a pin
        framework = 'pipeline/frameworks/dotnet10.yaml'
        files = self.dotnet_pin()
        files[framework] = files[framework].replace(b'    - factory-aspnet-10=10.0.99-r0\n', b'    - factory-aspnet-10=10.0.99-r0\n    - factory-aspnet-10=10.0.14-r0\n')
        self.assertIn('exactly once', self.reason_of(files, 'dotnet10'))
        files = self.dotnet_pin()
        files[framework] = files[framework].replace(b'    - factory-aspnet-10=10.0.99-r0\n', b'    - factory-aspnet-10=10.0.99-r0\n    - factory-aspnet-10=10.0.99-r0\n')
        self.assertIn('exactly once', self.reason_of(files, 'dotnet10'))
        # one anchor per signer, and the pinned list: an evidence that loses one is refused by the shape of the identity
        real = real_evidence()
        anchors = real['units']['nodejs22']['origin']['anchors']
        for index, item in enumerate(anchors):
            if item['path'].endswith('.asc') or item['path'].endswith('/PINNED'):
                with self.subTest(without=item['path'].rsplit('/', 1)[1]):
                    document = copy.deepcopy(real)
                    del document['units']['nodejs22']['origin']['anchors'][index]
                    self.assertEqual(self.held(document), {'nodejs22'})
                    self.assertIn('identity of the origin', self.read_evidence(document)[0]['units']['nodejs22']['reason'])
        self.assertTrue(any('runs:' in line and 'downloads' in line for line in schedule.DOES_NOT_PROVE))

    def test_each_link_of_upstream_json_is_told_by_its_own_reason(self):
        def edited(files, path, change):
            files[path] = change(files[path].decode()).encode()
            return files
        upstream = 'pipeline/release/dotnet10/upstream.json'
        recipe = 'pipeline/melange/dotnet10.melange.yaml'
        extra = self.dotnet_pin()
        document = json.loads(extra[upstream])
        document['packages'].append(dict(document['packages'][0], package='factory-other'))
        extra[upstream] = json.dumps(document).encode()
        other_url = self.dotnet_pin()
        document = json.loads(other_url[upstream])
        document['packages'][0]['files'][0]['url'] = document['packages'][0]['files'][0]['url'].replace('/dotnet/aspnetcore/', '/dotnet/other/')
        other_url[upstream] = json.dumps(document).encode()
        host = self.dotnet_pin()                       # the recipe and upstream.json agree, on a host that is not official
        host = edited(host, recipe, lambda t: t.replace('https://builds.dotnet.microsoft.com', 'https://example.com'))
        document = json.loads(host[upstream])
        for item in document['packages'][0]['files']:
            item['url'] = item['url'].replace('https://builds.dotnet.microsoft.com', 'https://example.com')
        host[upstream] = json.dumps(document).encode()
        cases = (('URL and the SHA-512', self.dotnet_pin(recipe_sha={'factory-aspnet-10': '9' * 128})), ('URL and the SHA-512', other_url),
                 ('URL and the SHA-512', host), ('does not pin', self.dotnet_pin(upstream_version={'factory-dotnet-10-sdk': '10.0.498'})),
                 ('apko framework', self.dotnet_pin(framework={'factory-aspnet-10': '10.0.15'})), ('official host', self.dotnet_pin(host=True)),
                 ('pins a package the unit does not have', extra))
        for expected, files in cases:
            with self.subTest(expected=expected):
                self.assertIn(expected, self.reason_of(files, 'dotnet10'))

    def test_an_anchor_path_with_two_dots_is_refused_by_its_shape_before_a_file_is_read(self):
        document = real_evidence()
        document['units']['nodejs22']['origin']['anchors'][0]['path'] = 'pipeline/release/a..b/x.yaml'
        record, _ = self.read_evidence(document)
        self.assertIn('identity of the origin', record['units']['nodejs22']['reason'])         # the shape, not a file that is absent

    def local_with(self, files):
        base = real_reader()
        return (lambda path: files[path] if path in files else base(path)), schedule.facts._lister(ROOT)

    def dotnet_pin(self, runtime='10.0.99', sdk='10.0.499', **break_it):
        """The files a coherent change of pin of dotnet10 writes: both recipes, upstream.json and both apko frameworks."""
        files, upstream = {}, json.loads((ROOT / 'pipeline/release/dotnet10/upstream.json').read_text(encoding='utf-8'))
        for package, version, recipe_path, framework_path in (
                ('factory-aspnet-10', runtime, 'pipeline/melange/dotnet10.melange.yaml', 'pipeline/frameworks/dotnet10.yaml'),
                ('factory-dotnet-10-sdk', sdk, 'pipeline/melange/dotnet10-dev.melange.yaml', 'pipeline/frameworks/dotnet10-dev.yaml')):
            old = (ROOT / recipe_path).read_text(encoding='utf-8')
            shown = break_it.get('recipe_version', {}).get(package, version)
            hashes = {'x86_64': ('1' if package.endswith('10') else '2') * 128, 'aarch64': ('3' if package.endswith('10') else '4') * 128}
            sums = iter((break_it.get('recipe_sha', {}).get(package, hashes['x86_64']), hashes['aarch64']))   # upstream.json keeps the true one
            recipe = re.sub(r'(?m)^  version: "[^"]+"$', f'  version: "{shown}"', old)
            recipe = re.sub(r'(?m)^(      expected-sha512: )[0-9a-f]{128}$', lambda m: m[1] + next(sums), recipe)
            files[recipe_path] = recipe.encode()
            framework = (ROOT / framework_path).read_text(encoding='utf-8')
            files[framework_path] = re.sub(rf'(    - {package}=)[0-9.]+-r0', lambda m: f"{m[1]}{break_it.get('framework', {}).get(package, version)}-r0", framework).encode()
            entry = next(item for item in upstream['packages'] if item['package'] == package)
            was = entry['version']
            entry['version'] = break_it.get('upstream_version', {}).get(package, version)
            for item in entry['files']:
                item['sha512'] = hashes[item['arch']]
                item['url'] = item['url'].replace(was, version)
        if 'host' in break_it:
            upstream['anchors'][0]['url'] = 'https://example.com/x'
        files['pipeline/release/dotnet10/upstream.json'] = json.dumps(upstream).encode()
        return files

    def test_a_coherent_change_of_pin_of_dotnet10_passes_and_an_incoherent_one_is_a_hold_of_that_unit_only(self):
        files = self.dotnet_pin()
        record, _ = self.read_evidence(files=files)
        self.assertEqual(record['units']['dotnet10']['versions'], {'factory-aspnet-10': '10.0.99', 'factory-dotnet-10-sdk': '10.0.499'})
        self.assertEqual(self.held(files=files), set())
        for name, broken in (('the SHA-512 of the recipe is not the one of upstream.json', dict(recipe_sha={'factory-aspnet-10': '9' * 128})),
                             ('upstream.json pins another version than the recipe', dict(upstream_version={'factory-dotnet-10-sdk': '10.0.498'})),
                             ('the recipe pins another version than upstream.json', dict(recipe_version={'factory-aspnet-10': '10.0.98'})),
                             ('the apko framework pins the old version', dict(framework={'factory-aspnet-10': '10.0.15'})),
                             ('an anchor of upstream.json is not on an official host', dict(host=True))):
            with self.subTest(name):
                self.assertEqual(self.held(files=self.dotnet_pin(**broken)), {'dotnet10'})
        record = evaluate(Sim(), UNITS, local=self.local_with(files))
        self.assertEqual(record['verdict']['decision'], 'STRUCTURAL_ONLY')
    def test_a_declaration_that_gives_a_unit_other_packages_than_the_origin_names_is_a_hold_of_that_unit(self):
        packages = dict(REAL_ORIGIN_PACKAGES, nodejs22=frozenset({'image-base-nodejs-22', 'image-base-nodejs-24'}))
        self.assertEqual(self.held(packages=packages), {'nodejs22'})
        self.assertEqual(self.held(packages=dict(REAL_ORIGIN_PACKAGES, dotnet10=frozenset({'factory-aspnet-10'}))), {'dotnet10'})
    def test_the_record_says_what_the_evaluator_checks_and_what_it_does_not_and_the_d46_limit(self):
        record = evaluate(Sim(), UNITS)
        evidence = record['origins']['evidence']
        self.assertEqual(evidence['state'], 'FORM_AND_LOCAL_LINKS')
        self.assertTrue(any('consistency, derived from the checkout with no literal hash' in line for line in evidence['proves']))
        for named in ('OpenPGP signature of the vendor manifest', 'the vendor, live', 'text of the decisions', 'D46'):
            self.assertTrue(any(named in line for line in evidence['does_not_prove']), named)
        joined = ' '.join(record['not_verified'])
        self.assertIn('FORM_AND_LOCAL_LINKS', joined)
        self.assertIn('the approval of the origin does not prove it', joined)       # the D46 limit, in its own words
        self.assertIn('not an authorization to produce', joined)

    def test_an_evidence_with_an_integer_past_the_decoder_limit_is_decided_per_unit_not_an_unexpected_error(self):
        raw = b'{"schema_version": ' + b'9' * 5000 + b'}'
        record = evaluate(Sim(), UNITS, local=with_evidence(raw=raw))
        self.assertNotIn('stop', record['gates'])
        self.assertEqual(record['origins']['evidence']['code'], 'ORIGINS_EVIDENCE_NOT_READ')
        self.assertEqual({item['unit']: item['code'] for item in record['units'] if item['unit'] in ('dotnet10', 'nodejs22')},
                         {'dotnet10': 'ROUTE_ORIGIN_NO_EVIDENCE', 'nodejs22': 'ROUTE_ORIGIN_NO_EVIDENCE'})
        self.assertEqual(unit_of(record, 'python3-13')['decision'], 'NO_CHANGE')

    def test_a_file_the_checkout_cannot_read_is_told_by_its_type_and_the_evaluation_goes_on(self):
        base = real_reader()
        pins = 'pipeline/release/nodejs22/v' + re.search(r'(?m)^  version: "([^"]+)"$', (ROOT / 'pipeline/melange/image-base-nodejs-22.yaml').read_text(
            encoding='utf-8'))[1] + '/PINS'

        def read(path):
            if path == pins:
                raise OSError('cannot read')
            return base(path)
        record = evaluate(Sim(), UNITS, local=(read, schedule.facts._lister(ROOT)))
        self.assertEqual({unit: (state['state'], state.get('reason')) for unit, state in record['origins']['evidence']['units'].items()},
                         {'dotnet10': ('FORM_AND_LOCAL_LINKS', None), 'nodejs22': ('HOLD', 'OSError')})
        self.assertNotIn('stop', record['gates'])
        self.assertEqual((unit_of(record, 'nodejs22')['code'], unit_of(record, 'dotnet10')['code']), ('ROUTE_ORIGIN_NO_EVIDENCE', 'NO_BASELINE'))
    def test_a_route_unit_missing_from_the_evidence_is_refused_by_the_gate_of_the_unit(self):
        ev = evaluation(Sim(), ('nodejs22',))
        ev.catalog = list(CATALOG)
        ev._origins({}, [])
        self.assertIn('nodejs22', ev.evidence)
        ev.evidence = {'dotnet10': ev.evidence['dotnet10']}              # the loader never gives this; the gate does not trust it
        unit = ev.decide('nodejs22')
        self.assertEqual((unit['decision'], unit['code']), ('HOLD', 'ROUTE_ORIGIN_NO_EVIDENCE'))
        ev.evidence = None
        self.assertEqual(ev.decide('nodejs22')['code'], 'ROUTE_ORIGIN_NO_EVIDENCE')

    def test_the_declaration_is_read_once_and_the_hash_is_of_the_bytes_that_were_parsed(self):
        opened, reads = [], []
        original_open, original_read = Path.open, Path.read_bytes

        def open_spy(self, *args, **kwargs):
            if self == ORIGINS_FILE:
                opened.append(args)
            return original_open(self, *args, **kwargs)

        def read_spy(self):
            if self == ORIGINS_FILE:
                reads.append(1)
            return original_read(self)
        with tempfile.TemporaryDirectory() as folder, unittest.mock.patch.object(Path, 'open', open_spy), \
                unittest.mock.patch.object(Path, 'read_bytes', read_spy):
            code = CommandLineTests.run_main(self, NoWriteTests.arguments(self, folder, units='nodejs22'))[0]
        self.assertEqual(code, 0)
        self.assertEqual((len(opened), len(reads)), (1, 0))      # one read of the file, the hash is taken from those bytes

    def test_a_wolfi_entry_of_the_declaration_asks_for_no_evidence(self):
        origins = dict(REAL_ORIGINS, **{'python3-13': ('wolfi', frozenset())})
        record = evaluate(Sim(), UNITS, origins=origins, origins_sha256=REAL_ORIGINS_SHA)
        self.assertEqual(record['origins']['evidence']['state'], 'FORM_AND_LOCAL_LINKS')
        self.assertEqual(sorted(record['origins']['declaration']['units']), ['dotnet10', 'nodejs22', 'python3-13'])
        self.assertEqual(unit_of(record, 'python3-13')['decision'], 'NO_CHANGE')
        self.assertEqual(record['verdict']['decision'], 'STRUCTURAL_ONLY')

    def test_a_changed_declaration_needs_a_new_evidence_in_the_same_commit(self):
        for sha in ('0' * 64, hashlib.sha256(ORIGINS_FILE.read_bytes() + b' ').hexdigest(), REAL_ORIGINS_SHA.upper(), None, ''):
            with self.subTest(sha=sha), self.assertRaises(schedule.Stop) as caught:
                self.read_evidence(sha=sha)
            self.assertEqual(caught.exception.code, 'ORIGINS_EVIDENCE_NOT_READ')
        with self.assertRaises(schedule.Stop):                       # a route that the evidence does not cover
            self.read_evidence(declared=('dotnet10', 'nodejs22', 'java21'))
        with self.assertRaises(schedule.Stop):                       # evidence for a unit the declaration does not route
            self.read_evidence(declared=('dotnet10',))

    def test_the_record_carries_the_declaration_its_hash_and_the_evidence_of_each_route(self):
        record = evaluate(Sim(), UNITS)
        self.assertEqual(record['origins']['declaration']['sha256'], REAL_ORIGINS_SHA)
        self.assertEqual(record['origins']['declaration']['path'], 'pipeline/route-origins.json')
        self.assertEqual(record['origins']['declaration']['units']['nodejs22'],
                         {'origin': 'rota-alternativa', 'packages': ['image-base-nodejs-22']})
        self.assertEqual((record['origins']['evidence']['state'], record['origins']['evidence']['declaration_sha256']),
                         ('FORM_AND_LOCAL_LINKS', REAL_ORIGINS_SHA))
        route_rows = {item['unit']: item['route'] for item in record['units'] if item['route']['origin'] != 'wolfi'}
        self.assertEqual(sorted(route_rows), ['dotnet10', 'nodejs22'])
        self.assertEqual(route_rows['dotnet10']['evidence']['real_release']['release'], 'r45119998752-a1')
        self.assertIsNone(route_rows['nodejs22']['evidence']['real_release'])
        self.assertNotIn('evidence', unit_of(record, 'python3-13')['route'])                # a wolfi unit asks for no evidence
        self.assertEqual(record['verdict']['decision'], 'STRUCTURAL_ONLY')
        text = json.dumps([record['origins'], [item['route'] for item in record['units']]])
        self.assertNotRegex(text, r'/Users/|/private/|https?:|github\.com|alric-corp|arn:|[0-9]{12}')   # identifiers: no path, link, repository or account

    def test_a_route_whose_evidence_is_not_readable_is_never_decided_and_the_evaluation_holds(self):
        for name, local in (('absent', with_evidence(raw=False)), ('not JSON', with_evidence(raw=b'{')),
                            ('of another declaration', with_evidence({**real_evidence(), 'declaration_sha256': '0' * 64}))):
            with self.subTest(name):
                record = evaluate(Sim(), UNITS, local=local)
                self.assertEqual(record['origins']['evidence']['code'], 'ORIGINS_EVIDENCE_NOT_READ')
                self.assertEqual({item['unit']: item['code'] for item in record['units'] if item['unit'] in ('dotnet10', 'nodejs22')},
                                 {'dotnet10': 'ROUTE_ORIGIN_NO_EVIDENCE', 'nodejs22': 'ROUTE_ORIGIN_NO_EVIDENCE'})
                self.assertEqual(record['verdict']['decision'], 'HOLD')
                self.assertIn({'unit': None, 'code': 'ORIGINS_EVIDENCE_NOT_READ'}, record['verdict']['holds'])
                self.assertEqual(unit_of(record, 'python3-13')['decision'], 'NO_CHANGE')        # a wolfi unit does not depend on it
                self.assertEqual(record['verdict']['structural_cleared'], [])
        refused = decide(Sim(), 'nodejs22', local=with_evidence(raw=False))
        self.assertEqual((refused['decision'], refused['code']), ('HOLD', 'ROUTE_ORIGIN_NO_EVIDENCE'))
        self.assertNotIn('ROUTE_ORIGIN_NO_EVIDENCE', schedule.STRUCTURAL_CODES)              # red: a person looks, no table of pairs hides it
        self.assertNotIn('ORIGINS_EVIDENCE_NOT_READ', schedule.STRUCTURAL_CODES)

    def test_a_declaration_that_the_recipes_contradict_is_still_refused_before_the_evidence_is_asked(self):
        declared = {'schema_version': 1, 'units': {'dotnet10': {'origin': 'wolfi'}}}
        folder = tempfile.mkdtemp()
        self.addCleanup(lambda: __import__('shutil').rmtree(folder, ignore_errors=True))
        path = Path(folder) / 'origins.json'
        path.write_text(json.dumps(declared), encoding='utf-8')
        unit = decide(Sim(), 'dotnet10', origins=route.load_declaration(path), origins_sha256='0' * 64)
        self.assertEqual((unit['code'], 'pacotes da Factory' in unit['data']['reason']), ('ROUTE_GATE_REFUSED', True))

    def test_a_route_pair_of_the_table_that_went_to_the_next_structural_block_is_cleared_and_told(self):
        old = (('dotnet10', 'ROUTE_GATE_REFUSED'), ('nodejs22', 'ROUTE_GATE_REFUSED')) + tuple(
            pair for pair in REAL_PAIRS if pair[0] not in ('dotnet10', 'nodejs22'))      # the table as it was before the declaration
        record = evaluate(Sim(), UNITS, local=with_table(old))
        cleared = record['verdict']['structural_cleared']
        self.assertEqual(cleared, [{'unit': 'dotnet10', 'code': 'ROUTE_GATE_REFUSED', 'now': 'HOLD', 'now_code': 'NO_BASELINE'},
                                   {'unit': 'nodejs22', 'code': 'ROUTE_GATE_REFUSED', 'now': 'HOLD', 'now_code': 'NO_BASELINE'}])
        self.assertEqual({(item['unit'], item['pair_code']) for item in record['verdict']['indeterminate']},
                         {('dotnet10', 'NO_BASELINE'), ('nodejs22', 'NO_BASELINE')})        # their next block has no pair yet: red
        out = io.StringIO()
        with tempfile.TemporaryDirectory() as folder, contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            argv = NoWriteTests.arguments(self, folder, units='')
            main_with_source(argv, environ=ENVIRON, reader=Sim(), fetcher=Sim(), ask=ask, clock=lambda: NOW)
        self.assertNotIn('structural block cleared', out.getvalue())          # with the table of the repository there is nothing to clear

    def test_a_pair_is_not_cleared_by_a_failure_that_is_not_a_structural_block(self):
        sim = Sim()
        sim.answers = [('/workflows/cycle-dev.yml/runs', (500, None))]
        record = evaluate(sim, ('go1-25',))
        self.assertEqual(unit_of(record, 'go1-25')['code'], 'CYCLE_HISTORY_NOT_READ')
        self.assertEqual(record['verdict']['structural_cleared'], [])                  # the read failed: the block is not known to be gone
        self.assertEqual(record['verdict']['decision'], 'HOLD')

    def test_a_scheduled_run_reads_the_declaration_of_its_own_commit_and_records_it(self):
        sim = Sim()
        sim.schedule = [{'id': 5, 'status': 'completed', 'conclusion': 'success', 'updated_at': stamp(int(NOW) - 3600)}]
        environ = dict(ENVIRON, GITHUB_EVENT_NAME='schedule', SCHEDULE_CRON=ScheduleTriggerTests.CRON)
        with tempfile.TemporaryDirectory() as folder, contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            argv = ['evaluate', '--mode', 'evaluate', '--sha', HEAD, '--units', '', '--cli', 'unused', '--workflows', str(WORKFLOWS),
                    '--root', str(ROOT), '--out-dir', folder, '--expected-interval-minutes', '120', *ORIGINS_ARG, *ADMISSION_ARGS]
            code = main_with_source(argv, environ=environ, reader=sim, fetcher=sim, ask=ask, clock=lambda: float(NOW) + 0.5)
            record = json.loads((Path(folder) / 'cycle-schedule-decision.json').read_text(encoding='utf-8'))
        self.assertEqual((code, record['trigger']['event'], record['verdict']['decision']), (0, 'schedule', 'STRUCTURAL_ONLY'))
        self.assertEqual(record['origins']['declaration']['sha256'], REAL_ORIGINS_SHA)
        self.assertEqual(record['origins']['evidence']['state'], 'FORM_AND_LOCAL_LINKS')

    def test_the_lock_of_the_schedule_names_the_one_path_and_the_workflow_passes_it(self):
        workflow = (ROOT / '.github/workflows/cycle-schedule.yml').read_text(encoding='utf-8')
        self.assertEqual(workflow.count('--origins "$GITHUB_WORKSPACE/' + schedule.ORIGINS_PATH + '"'), 1)
        self.assertEqual(schedule.ORIGINS_PATH, 'pipeline/route-origins.json')
        self.assertEqual(schedule.ORIGINS_EVIDENCE_PATH, 'pipeline/route-origins-evidence.json')
        self.assertTrue(ORIGINS_FILE.is_file() and (ROOT / schedule.ORIGINS_EVIDENCE_PATH).is_file())
        arguments = types.SimpleNamespace(units='', origins=None, root=str(ROOT))
        params = {'expected_interval_seconds': 7200, 'max_units': schedule.SCHEDULE_AUTHORIZED['max_units'], 'max_cycle_runs_per_day': 12, 'max_requests': 400, 'window_seconds': 86400,
                  'max_baseline_age_days': 80, 'max_in_flight_minutes': 680, 'deadline_seconds': 600,
                  'max_active_units': schedule.retry.DEFAULT_LIMITS.max_active_units}
        context = {'event': 'schedule'}
        with self.assertRaises(schedule.Refused):
            schedule.scheduled_arguments(context, arguments, params)               # no declaration
        arguments.origins = str(ORIGINS_FILE)
        self.assertIsNone(schedule.scheduled_arguments(context, arguments, params))   # the declaration of the commit
        arguments.origins = str(ROOT / 'pipeline' / '..' / schedule.ORIGINS_PATH)
        self.assertIsNone(schedule.scheduled_arguments(context, arguments, params))   # the same file by another spelling is the same file
        arguments.origins = str(ROOT / 'pipeline/cycle-schedule-structural.json')
        with self.assertRaises(schedule.Refused):
            schedule.scheduled_arguments(context, arguments, params)               # another file
        self.assertIsNone(schedule.scheduled_arguments({'event': 'workflow_dispatch'}, arguments, params))   # a manual dispatch is not locked


class SecondSourceTests(unittest.TestCase):
    """The second source of the need (#239, D59 section 7): what the officials say is new under an unchanged basis."""

    def unit(self, sim=None, unit='python3-13', **kwargs):
        ev = evaluation(sim or Sim(), (unit,), **kwargs)
        ev.catalog = list(CATALOG)
        ev._origins({}, [])
        return ev, ev.decide(unit)

    def route_sim(self, unit):
        sim = Sim()
        sim.add_run(45299000001, unit, HEAD, record=derived(REAL['records']['45295882505'], 45299000001, unit=unit, build_sha=HEAD),
                    conclusion='success')
        sim.cycle = [row for row in sim.cycle if row['id'] == 45299000001]
        return sim

    def test_with_nothing_newer_the_officials_prove_NO_CHANGE_and_the_record_names_each_read(self):
        ev, unit = self.unit()
        self.assertEqual((unit['decision'], unit['code']), ('NO_CHANGE', 'NO_CHANGE'))
        second = unit['necessity']
        self.assertEqual((second['reasons'], second['wolfi']['changed_count'], second['wolfi']['checked_packages']),
                         ([], 0, len(signed.REAL_RUNTIME) * 2))
        self.assertEqual(second['upstream'], [])
        self.assertEqual(second['baseline_sbom']['run'], 45294038230)
        self.assertEqual(second['baseline_sbom']['artifact'], 'sbom-and-build-inputs-1')
        self.assertEqual(len(second['baseline_sbom']['sha256']), 64)
        reads = second['wolfi']['reads']
        self.assertEqual([item['arch'] for item in reads], ['x86_64', 'aarch64'])
        for item in reads:
            self.assertEqual((item['signature'], item['key_name'], len(item['sha256']), item['read_at']),
                             ('VERIFIED', 'wolfi-signing.rsa.pub', 64, stamp(NOW)))
            self.assertTrue(item['source'].startswith('https://packages.wolfi.dev/os/'))
        self.assertEqual(unit['proves'][-2:], list(schedule.PROVES_SECOND_SOURCE))
        self.assertEqual(ev.source.calls, [item['source'] for item in reads])

    def test_the_reads_of_the_second_source_and_the_download_are_counted_in_the_budget_of_requests(self):
        ev, _ = self.unit()
        gets = [call for call in ev.reader._reader.calls if not call[1].endswith('/zip')]      # the reads of the service
        zips = [call for call in ev.reader._reader.calls if call[1].endswith('/zip')]
        self.assertEqual(len(zips), 4)                                            # three cycle records, the last of them the baseline, and one SBOM
        # the reads of the service, the two indexes, and the two calls of the SBOM download (the records are not counted, as before)
        self.assertEqual(ev.reader.made, len(gets) + len(ev.source.calls) + 2)

    def test_a_newer_wolfi_package_is_ELIGIBLE_with_the_reason_the_packages_and_a_key_of_its_own(self):
        ev, unit = self.unit(source=Source(newer={'python-3.13': '3.13.18_git20261129-r0', 'zlib': '1.4-r1'}))
        self.assertEqual((unit['decision'], unit['code'], unit['reasons']), ('ELIGIBLE', 'ELIGIBLE', ['WOLFI_CHANGED']))
        changed = unit['necessity']['wolfi']['changed']
        self.assertEqual({(item['package'], item['arch'], item['baseline'], item['available']) for item in changed},
                         {('python-3.13', arch, '3.13.18_git20261122-r0', '3.13.18_git20261129-r0') for arch in signed.ARCHES} |
                         {('zlib', arch, '1.4-r0', '1.4-r1') for arch in signed.ARCHES})
        self.assertEqual(unit['necessity']['wolfi']['changed_count'], 4)
        again = self.unit(source=Source(newer={'python-3.13': '3.13.18_git20261130-r0'}))[1]
        self.assertNotEqual(unit['dedup_key'], again['dedup_key'])               # another set of versions is another key
        self.assertNotEqual(unit['version'], facts.fingerprint(ev.basis(HEAD, 'python3-13')))      # the version is of the basis and the evidence
        same = self.unit(source=Source(newer={'python-3.13': '3.13.18_git20261129-r0', 'zlib': '1.4-r1'}))[1]
        self.assertEqual(unit['dedup_key'], same['dedup_key'])                   # the same evidence, the same key

    def test_the_verdict_of_a_run_with_a_wolfi_change_is_ELIGIBLE_and_exit_0(self):
        with tempfile.TemporaryDirectory() as folder:
            code, out, err, record = VerdictTests.run_main(self, folder, Sim(), 'python3-13', source=Source(newer={'xz': '5.8.5-r0'}))
        self.assertEqual((code, record['verdict']['decision'], record['verdict']['eligible']), (0, 'ELIGIBLE', ['python3-13']))
        self.assertEqual(record['verdict']['indeterminate'], [])

    def hold(self, code, **kwargs):
        sim = kwargs.pop('sim', None)
        ev, unit = self.unit(sim, **kwargs)
        self.assertEqual((unit['decision'], unit['code']), ('HOLD', code), unit['data'])
        self.assertNotIn(unit['decision'], ('NO_CHANGE', 'ELIGIBLE'))
        return unit

    def test_an_index_that_cannot_be_read_or_verified_is_a_hold_never_a_nothing_new(self):
        url = 'https://packages.wolfi.dev/os/x86_64/APKINDEX.tar.gz'
        for name, answer in (('lost', OSError('lost')), ('late', TimeoutError('late')), ('empty', b''), ('garbage', b'not an index'),
                             ('tampered', signed.signed_index([signed.record('xz', '5.8.2-r0', 'x86_64', NOW - 3600)], tamper=True)),
                             ('another key name', signed.signed_index([signed.record('xz', '5.8.2-r0', 'x86_64', NOW - 3600)], key_name='x.pub')),
                             ('another arch', signed.signed_index([signed.record('xz', '5.8.2-r0', 'aarch64', NOW - 3600)]))):
            source = Source()
            source.answers[url] = answer
            with self.subTest(name):
                unit = self.hold('WOLFI_INDEX_NOT_READ', source=source)
                self.assertEqual(unit['data']['arch'], 'x86_64')

    def test_a_stale_index_is_not_a_source(self):
        unit = self.hold('WOLFI_INDEX_NOT_READ', source=Source(built=NOW - 8 * 86400))
        self.assertIn('too old', unit['data']['reason'])
        self.assertEqual(unit['data']['max_age_days'], 7)

    def test_a_package_the_index_does_not_know_is_a_hold(self):
        unit = self.hold('WOLFI_SOURCE_AMBIGUOUS', source=Source(drop=('xz',)))
        self.assertEqual(unit['data']['package'], 'xz')

    def test_an_index_whose_newest_package_is_older_than_the_baseline_is_a_hold(self):
        source = Source()
        source.index = lambda arch: signed.signed_index([signed.record(n, v if n != 'zlib' else '1.3-r1', arch, NOW - 3600)
                                                         for n, v in signed.REAL_RUNTIME.items()])
        self.hold('WOLFI_SOURCE_AMBIGUOUS', source=source)

    def test_a_baseline_that_cannot_be_read_is_a_hold(self):
        run = 45294038230
        def with_artifacts(rows):
            sim = Sim()
            sim.artifacts[run] = rows
            return sim
        data = signed.sbom_zip()
        row = {'id': 15000000001, 'name': 'sbom-and-build-inputs-1', 'expired': False, 'digest': signed.digest(data)}
        for name, rows in (('none', []), ('expired', [dict(row, expired=True)]), ('two', [row, dict(row, id=15000000002)]),
                           ('another name', [dict(row, name='sbom-and-build-inputs-2')]), ('no digest', [{k: v for k, v in row.items() if k != 'digest'}]),
                           ('a wrong digest', [dict(row, digest='sha256:' + '0' * 64)]), ('expired as text', [dict(row, expired='false')])):
            sim = with_artifacts(rows)
            sim.zips[15000000001] = data
            sim.zips[15000000002] = data
            with self.subTest(name):
                self.hold('NECESSITY_BASELINE_NOT_READ', sim=sim)
        sim = with_artifacts([row])      # listed, and the download finds nothing at that address
        self.hold('NECESSITY_BASELINE_NOT_READ', sim=sim)
        sim = with_artifacts([row])
        sim.zips[15000000001] = signed.sbom_zip(members=('python3-13',))
        sim.artifacts[run] = [dict(row, digest=signed.digest(sim.zips[15000000001]))]
        self.hold('NECESSITY_BASELINE_NOT_READ', sim=sim)       # the SBOM of the -dev member is missing
        sim = Sim()
        for answer in ((500, None), (403, {'message': 'API rate limit exceeded for user ID 1.'})):    # a quota of the API is a failure
            sim = Sim()
            sim.answers = [('/actions/runs/45294038230/artifacts', answer)]
            self.hold('NECESSITY_BASELINE_NOT_READ', sim=sim)   # the listing of the artifacts of the build run was not read

    def test_the_apko_lock_and_its_binding_in_the_zip_of_the_baseline_keep_NO_CHANGE_and_any_other_file_is_a_hold(self):
        """#384 / #215 P1 of 04/12: the staging puts the lock and its binding in the SBOM ZIP; the closed reader must still read it."""
        run = 45294038230
        members = ('python3-13', 'python3-13-dev')
        locks = tuple((f'{member}.oci/{name}', '{"version": "0"}') for member in members for name in ('apko.lock.json', 'apko-lock-binding.json'))

        def with_zip(data):
            sim = Sim()
            sim.artifacts[run] = [{'id': 15000000001, 'name': 'sbom-and-build-inputs-1', 'expired': False, 'digest': signed.digest(data)}]
            sim.zips[15000000001] = data
            return sim
        unit = unit_of(evaluate(with_zip(signed.sbom_zip(extra=locks)), ('python3-13',), sha=HEAD))
        self.assertEqual((unit['decision'], unit['code']), ('NO_CHANGE', 'NO_CHANGE'))
        unit = unit_of(evaluate(Sim(), ('python3-13',), sha=HEAD))                                  # the default simulation carries the lock too
        self.assertEqual((unit['decision'], unit['code']), ('NO_CHANGE', 'NO_CHANGE'))
        for name in ('python3-13.oci/stranger.txt', 'python3-13.oci/apko.lock.json.bak', 'go1-26.oci/apko.lock.json', 'apko.lock.json'):
            with self.subTest(name):
                self.hold('NECESSITY_BASELINE_NOT_READ', sim=with_zip(signed.sbom_zip(extra=locks + ((name, '{}'),))))

    def test_a_service_that_answers_403_to_everything_gives_a_red_run_and_decides_no_unit(self):
        sim = Sim()
        sim.answers = [('/repos/', (403, {'message': 'API rate limit exceeded for user ID 1.'}))]
        source = Source()
        with tempfile.TemporaryDirectory() as folder:
            code, out, err, record = VerdictTests.run_main(self, folder, sim, '', source=source)
        self.assertEqual((code, record['verdict']['decision']), (3, 'HOLD'))
        self.assertEqual({item['decision'] for item in record['units']}, {'HOLD'})
        self.assertEqual(source.calls, [])                                 # nothing was read from the officials either
        self.assertEqual(record['writes'], {'performed': False, 'dispatches': 0})

    def test_an_evaluation_with_no_official_source_decides_nothing_for_a_unit_with_a_baseline(self):
        unit = self.hold('SECOND_SOURCE_NOT_CONFIGURED', source=None)
        self.assertEqual(unit['route']['origin'], 'wolfi')

    def test_a_unit_whose_basis_changed_does_not_read_the_officials(self):
        sim = baseline_sim(**{FRAMEWORK: old_recipe_with(lambda text: text + '# older\n')})
        ev, unit = self.unit(sim, sha=NEW)
        self.assertEqual((unit['decision'], unit['reasons']), ('ELIGIBLE', ['SOURCE_CHANGED']))
        self.assertEqual(unit['necessity']['state'], 'NOT_CONSULTED')
        self.assertEqual(ev.source.calls, [])

    def test_the_budget_of_requests_covers_the_second_source_and_a_run_that_ran_out_decides_nothing(self):
        full = evaluation(Sim(), ('python3-13',))
        full.run()
        made = full.reader.made
        short = evaluation(Sim(), ('python3-13',), params={'max_requests': made - 1})
        record = short.run()
        self.assertTrue(short.reader.exceeded)
        self.assertEqual((record['verdict']['decision'], unit_of(record)['decision']), ('HOLD', 'HOLD'))
        self.assertIn({'unit': None, 'code': 'BUDGET_REQUESTS'}, record['verdict']['holds'])
        self.assertEqual(evaluation(Sim(), ('python3-13',), params={'max_requests': made}).run()['verdict']['decision'], 'NO_CHANGE')

    def test_a_deadline_that_arrives_during_the_second_source_is_a_hold_with_the_deadline_code(self):
        clock = Clock()
        deadline = schedule.Deadline(clock, 600)
        sim = Sim()
        counting = schedule.CountingReader(sim, 1000, deadline)
        class Slow(Source):
            def get(self, url, limit):
                clock.now += 700
                return super().get(url, limit)
        external = schedule.ExternalReader(Slow(), counting, deadline)
        ev = schedule.Evaluation(sha=HEAD, context=CONTEXT, params=PARAMS, units=['python3-13'], reader=counting, fetcher=sim, ask=ask,
                                 workflows=WORKFLOWS, root=ROOT, now=NOW, origins=REAL_ORIGINS, origins_sha256=REAL_ORIGINS_SHA,
                                 deadline=deadline, external=external, clock=clock)
        record = ev.run()
        self.assertEqual(record['verdict']['decision'], 'HOLD')
        self.assertIn('deadline', record['gates'])
        self.assertNotEqual(unit_of(record)['decision'], 'NO_CHANGE')

    def test_a_dotnet_route_with_a_baseline_compares_each_package_with_its_own_pin(self):
        ev, unit = self.unit(self.route_sim('dotnet10'), 'dotnet10')
        self.assertEqual((unit['decision'], unit['necessity']['reasons']), ('NO_CHANGE', []))
        self.assertEqual([(item['package'], item['pinned'], item['available'], item['newer']) for item in unit['necessity']['upstream']],
                         [('factory-aspnet-10', '10.0.16', '10.0.16', False), ('factory-dotnet-10-sdk', '10.0.405', '10.0.405', False)])
        runtime = self.unit(self.route_sim('dotnet10'), 'dotnet10', source=Source(dotnet='10.0.17'))[1]
        self.assertEqual((runtime['decision'], runtime['reasons']), ('ELIGIBLE', ['UPSTREAM_CHANGED']))
        self.assertEqual([item['newer'] for item in runtime['necessity']['upstream']], [True, False])
        sdk = self.unit(self.route_sim('dotnet10'), 'dotnet10', source=Source(sdk='10.0.406'))[1]
        self.assertEqual([item['newer'] for item in sdk['necessity']['upstream']], [False, True])
        both = self.unit(self.route_sim('dotnet10'), 'dotnet10', source=Source(newer={'xz': '5.8.5-r0'}, dotnet='10.0.17'))[1]
        self.assertEqual(both['reasons'], ['WOLFI_CHANGED', 'UPSTREAM_CHANGED'])

    def test_a_vendor_ahead_of_the_pin_is_a_pin_update_request_and_not_a_cycle_to_start(self):
        """3c-3 condition 1 (review of #283): a cycle does not move a pin, so UPSTREAM_CHANGED alone must not be an order to start a cycle."""
        def decided(source, window_seconds=None, unit_name='dotnet10', origin=None):
            ev, row = self.unit(self.route_sim(unit_name), unit_name, source=source)
            return ev, row, schedule.Evaluation._verdict([row], [])
        runtime = Source(dotnet='10.0.17')
        ev, row, verdict = decided(runtime)
        self.assertEqual((row['decision'], row['action'], row['reasons']), ('ELIGIBLE', 'PIN_UPDATE_REQUEST', ['UPSTREAM_CHANGED']))
        self.assertEqual(row['pin_update']['packages'], [{'package': 'factory-aspnet-10', 'pinned': '10.0.16', 'available': '10.0.17'}])
        self.assertEqual((row['dedup_key'], row['window']), (row['pin_update']['dedup_key'], None))       # the key of the request has no window
        self.assertEqual((verdict['decision'], verdict['eligible'], [item['unit'] for item in verdict['pin_updates']]),
                         ('ELIGIBLE', [], ['dotnet10']))
        self.assertEqual(verdict['pin_updates'][0]['dedup_key'], row['pin_update']['dedup_key'])
        self.assertEqual(verdict['pin_updates'][0]['action'], 'PIN_UPDATE_REQUEST')
        # the same offer is the same request in any window, and another offer is another request
        later = schedule.Evaluation(sha=ev.sha, context=ev.context, params=ev.params, units=['dotnet10'], reader=ev.reader, fetcher=ev.fetcher,
                                    ask=ev.ask, workflows=ev.workflows, root=ROOT, now=ev.now + 25 * 3600, origins=REAL_ORIGINS,
                                    origins_sha256=REAL_ORIGINS_SHA, external=ev.external)
        self.assertNotEqual(later.window, ev.window)
        self.assertEqual(schedule.pin_update_key('dotnet10', row['pin_update']['packages']), row['pin_update']['dedup_key'])
        other = schedule.pin_update_key('dotnet10', [dict(row['pin_update']['packages'][0], available='10.0.18')])
        self.assertNotEqual(other, row['pin_update']['dedup_key'])
        self.assertNotEqual(schedule.pin_update_key('nodejs22', row['pin_update']['packages']), row['pin_update']['dedup_key'])
        # a unit that needs a cycle for Wolfi and has a vendor ahead: a cycle AND a request, in both lists, the cycle key keeps its window
        both = decided(Source(newer={'xz': '5.8.5-r0'}, dotnet='10.0.17'))
        self.assertEqual((both[1]['action'], both[1]['reasons']), ('CYCLE', ['WOLFI_CHANGED', 'UPSTREAM_CHANGED']))
        self.assertEqual((both[2]['eligible'], [item['unit'] for item in both[2]['pin_updates']]), (['dotnet10'], ['dotnet10']))
        self.assertNotEqual(both[1]['dedup_key'], both[1]['pin_update']['dedup_key'])
        self.assertEqual(both[1]['window'], ev.window)
        # nothing newer, nothing to request; a Wolfi change alone is a cycle with no request
        quiet = decided(Source())[1]
        self.assertEqual(quiet['decision'], 'NO_CHANGE')
        wolfi = decided(Source(newer={'xz': '5.8.5-r0'}))
        self.assertEqual((wolfi[1]['action'], wolfi[1]['pin_update'], wolfi[2]['pin_updates']), ('CYCLE', None, []))

    def pin_and_cycle_sim(self):
        """python3-13 with its baseline (an official Wolfi package newer than its SBOM: it needs a cycle) and nodejs22 with its own baseline
        and build run (its SBOM already has that package: the Wolfi side is unchanged, only the vendor is ahead of its pin)."""
        sim = Sim()
        record = derived(REAL['records']['45295882505'], 45299000001, unit='nodejs22', build_sha=HEAD)
        for entry in record['stages']:
            if entry['stage'] == 'build':
                entry['run_id'] = 45299000099
                entry['url'] = entry['url'].replace('45294038230', '45299000099')
        sim.add_run(45299000001, 'nodejs22', HEAD, record=record, conclusion='success')
        data = signed.sbom_zip(members=['nodejs22', 'nodejs22-dev'], packages=dict(signed.REAL_RUNTIME, xz='5.8.5-r0'))
        sim.zips[15099000099] = data
        sim.artifacts[45299000099] = [{'id': 15099000099, 'name': 'sbom-and-build-inputs-1', 'expired': False, 'digest': signed.digest(data)}]
        return sim

    def test_a_pin_update_request_takes_no_active_unit_slot_and_does_not_starve_the_cycle_of_another_unit(self):
        """P2-1 of the review of #283: with max_active_units 1, a request to move a pin must not spend the one slot of a cycle, in either order."""
        for order in (('nodejs22', 'python3-13'), ('python3-13', 'nodejs22')):
            with self.subTest(order=order):
                ev = evaluation(self.pin_and_cycle_sim(), order, params={'max_active_units': 1},
                                source=Source(newer={'xz': '5.8.5-r0'}, node='22.24.0'))
                record = ev.run()
                rows = {row['unit']: row for row in record['units']}
                self.assertEqual((rows['python3-13']['decision'], rows['python3-13']['action']), ('ELIGIBLE', 'CYCLE'), rows['python3-13'])
                self.assertEqual((rows['nodejs22']['decision'], rows['nodejs22']['action']), ('ELIGIBLE', 'PIN_UPDATE_REQUEST'), rows['nodejs22'])
                self.assertEqual((record['verdict']['decision'], record['verdict']['eligible']), ('ELIGIBLE', ['python3-13']))
                self.assertEqual([item['unit'] for item in record['verdict']['pin_updates']], ['nodejs22'])
                self.assertEqual(record['budget']['active_units'], {'selected': 1, 'limit': 1})
        # a pin request alone: the verdict is ELIGIBLE with eligible empty, and no active-unit slot is taken
        ev = evaluation(self.pin_and_cycle_sim(), ('nodejs22',), params={'max_active_units': 1}, source=Source(newer={'xz': '5.8.5-r0'}, node='22.24.0'))
        record = ev.run()
        self.assertEqual((record['verdict']['decision'], record['verdict']['eligible'], record['budget']['active_units']['selected']),
                         ('ELIGIBLE', [], 0))
        self.assertEqual(len(record['verdict']['pin_updates']), 1)

    def test_a_pin_update_request_is_not_deferred_by_a_run_in_flight_and_a_blocker_of_the_evaluation_still_holds_it(self):
        for gate, expected in (({'state': 'DEFERRED', 'code': 'ACTIVE_RUN_IN_FLIGHT'}, {'nodejs22': ('ELIGIBLE', 'PIN_UPDATE_REQUEST'),
                                                                                         'python3-13': ('DEFERRED', 'ACTIVE_RUN_IN_FLIGHT')}),
                               ({'state': 'HOLD', 'code': 'DEVELOP_CI_RUNNING'}, {'nodejs22': ('HOLD', 'DEVELOP_CI_RUNNING'),
                                                                                   'python3-13': ('HOLD', 'DEVELOP_CI_RUNNING')})):
            with self.subTest(gate=gate['code']):
                ev = evaluation(self.pin_and_cycle_sim(), ('nodejs22', 'python3-13'), source=Source(newer={'xz': '5.8.5-r0'}, node='22.24.0'))
                ev.active_runs = lambda gate=gate: dict(gate)
                record = ev.run()
                self.assertEqual({row['unit']: (row['decision'], row.get('action') if row['decision'] == 'ELIGIBLE' else row['code'])
                                  for row in record['units']}, {unit: (decision, second if decision == 'ELIGIBLE' else second)
                                                                for unit, (decision, second) in expected.items()}, record['units'])

    def test_the_summary_of_the_run_shows_the_action_and_the_pin_updates_and_the_verdict_says_no_cycle_for_a_pin_request_only(self):
        ev = evaluation(self.pin_and_cycle_sim(), ('nodejs22', 'python3-13'), source=Source(newer={'xz': '5.8.5-r0'}, node='22.24.0'))
        record = ev.run()
        with tempfile.TemporaryDirectory() as folder:
            summary = Path(folder) / 'summary.md'
            schedule._summary(record, {'GITHUB_STEP_SUMMARY': str(summary)})
            text = summary.read_text(encoding='utf-8')
        self.assertIn('- nodejs22: ELIGIBLE ELIGIBLE (PIN_UPDATE_REQUEST)', text)
        self.assertIn('- python3-13: ELIGIBLE ELIGIBLE (CYCLE)', text)
        self.assertIn('- nodejs22: PIN_UPDATE_REQUEST, pin update, image-base-nodejs-22 22.23.5 -> 22.24.0', text)
        # a pin request only: the verdict says no cycle is needed, in the guide of the run and in what it does not prove
        only = evaluation(self.pin_and_cycle_sim(), ('nodejs22',), source=Source(newer={'xz': '5.8.5-r0'}, node='22.24.0')).run()
        self.assertEqual((only['verdict']['decision'], only['verdict']['eligible']), ('ELIGIBLE', []))
        joined = ' '.join(only['verdict']['does_not_prove'])
        self.assertIn('with eligible empty the verdict is a pin request only and no cycle is needed', joined)
        self.assertNotIn('only ELIGIBLE says a cycle is needed, and only for the units it lists', joined)
        self.assertIn('no cycle is needed for it and it takes no active-unit slot', schedule.__doc__)

    def two_cycles_sim(self, nodejs_created=None):
        """python3-13 and nodejs22, each with its own baseline and build run, both with the Wolfi package older than the index. The baseline of
        python3-13 is the real run 45295882505 (created 2026-11-24T00:16:58Z); ``nodejs_created`` is when the baseline of nodejs22 was made."""
        sim = Sim()
        record = derived(REAL['records']['45295882505'], 45299000001, unit='nodejs22', build_sha=HEAD)
        for entry in record['stages']:
            if entry['stage'] == 'build':
                entry['run_id'] = 45299000099
                entry['url'] = entry['url'].replace('45294038230', '45299000099')
        sim.add_run(45299000001, 'nodejs22', HEAD, record=record, conclusion='success', created=nodejs_created)
        return sim

    def test_the_slot_goes_to_the_unit_that_waited_longest_and_the_other_is_a_green_deferral(self):
        """Q04 of the review of #283 and the decision of the coordination: a cycle that also has a pin to move is a cycle and takes a slot;
        the unit that finds none is DEFERRED (green), the slots go to the oldest baseline first, whatever the order they were asked in."""
        source = Source(newer={'xz': '5.8.5-r0'}, node='22.24.0')
        for created, winner, loser in ((NOW - 600, 'python3-13', 'nodejs22'), (NOW - 5 * 86400, 'nodejs22', 'python3-13')):
            for order in (('nodejs22', 'python3-13'), ('python3-13', 'nodejs22')):
                with self.subTest(nodejs_created=created, order=order):
                    record = evaluation(self.two_cycles_sim(created), order, params={'max_active_units': 1}, source=source).run()
                    rows = {row['unit']: row for row in record['units']}
                    self.assertEqual((rows[winner]['decision'], rows[winner]['action']), ('ELIGIBLE', 'CYCLE'))
                    self.assertEqual((rows[loser]['decision'], rows[loser]['code']), ('DEFERRED', 'BUDGET_ACTIVE_UNITS'))
                    self.assertEqual(rows[loser]['data']['would_be_eligible_for'],
                                     ['WOLFI_CHANGED', 'UPSTREAM_CHANGED'] if loser == 'nodejs22' else ['WOLFI_CHANGED'])
                    self.assertEqual(rows[loser]['data']['waiting_since'], rows[loser]['waiting_since'])
                    self.assertEqual(record['budget']['active_units'], {'selected': 1, 'limit': 1})
                    verdict = record['verdict']
                    self.assertEqual((verdict['decision'], verdict['eligible'], verdict['indeterminate']), ('ELIGIBLE', [winner], []))   # green
                    self.assertEqual([item['unit'] for item in verdict['deferred']], [loser])
        # a cycle with a pin that has the slot is still a cycle and a request, in both lists
        record = evaluation(self.two_cycles_sim(NOW - 5 * 86400), ('nodejs22', 'python3-13'), params={'max_active_units': 1}, source=source).run()
        self.assertIsNotNone(unit_of(record, 'nodejs22')['pin_update'])
        self.assertEqual([item['unit'] for item in record['verdict']['pin_updates']], ['nodejs22'])
        # the unit that lost the slot loses its pin request for that run (record only: the next evaluation asks again)
        record = evaluation(self.two_cycles_sim(NOW - 600), ('nodejs22', 'python3-13'), params={'max_active_units': 1}, source=source).run()
        self.assertEqual(record['verdict']['pin_updates'], [])
        two = evaluation(self.two_cycles_sim(), ('nodejs22', 'python3-13'), params={'max_active_units': 2}, source=source).run()
        self.assertEqual((two['verdict']['decision'], two['verdict']['eligible'], [item['unit'] for item in two['verdict']['pin_updates']]),
                         ('ELIGIBLE', ['nodejs22', 'python3-13'], ['nodejs22']))
        self.assertEqual(two['verdict']['deferred'], [])

    def test_the_log_says_a_unit_without_a_slot_is_waiting_and_not_that_a_run_is_in_flight(self):
        with tempfile.TemporaryDirectory() as folder:
            code, out, err, record = VerdictTests.run_main(self, folder, self.two_cycles_sim(NOW - 600), 'nodejs22 python3-13',
                                                           source=Source(newer={'xz': '5.8.5-r0'}))         # the production limit: one slot
            self.assertEqual((code, record['verdict']['decision']), (0, 'ELIGIBLE'))
            self.assertIn('::notice::deferred, no active-unit slot left (the oldest baseline goes first): nodejs22', out)
            self.assertNotIn('a run is in flight: nodejs22', out)
            summary = Path(folder) / 'summary.md'
            schedule._summary(record, {'GITHUB_STEP_SUMMARY': str(summary)})
            self.assertIn('- nodejs22: DEFERRED BUDGET_ACTIVE_UNITS', summary.read_text(encoding='utf-8'))

    def test_a_tie_in_the_waiting_is_broken_by_the_name_and_a_blocker_still_holds_a_unit_that_would_be_deferred(self):
        tie = calendar.timegm(time.strptime('2026-11-24T00:16:58', '%Y-%m-%dT%H:%M:%S'))      # the real baseline of python3-13 was made then
        sim = self.two_cycles_sim(tie)
        ev = evaluation(sim, ('python3-13', 'nodejs22'), params={'max_active_units': 1}, source=Source(newer={'xz': '5.8.5-r0'}))
        ev.active_runs = lambda: {'state': 'OK'}
        record = ev.run()
        names = {row['unit']: row['decision'] for row in record['units']}
        self.assertEqual(names, {'python3-13': 'DEFERRED', 'nodejs22': 'ELIGIBLE'})
        blocked = evaluation(self.two_cycles_sim(0), ('python3-13', 'nodejs22'), params={'max_active_units': 1}, source=Source(newer={'xz': '5.8.5-r0'}))
        blocked.active_runs = lambda: {'state': 'HOLD', 'code': 'ACTIVE_RUNS_NOT_READ'}
        record = blocked.run()
        self.assertEqual({row['decision'] for row in record['units']}, {'HOLD'})
        self.assertEqual(record['verdict']['decision'], 'HOLD')

    def test_a_budget_of_requests_that_ran_out_holds_a_pin_update_request_too_q15(self):
        """Q15 of the review of #283: an evaluation the limit cut decides nothing, a pin request included."""
        source = Source(newer={'xz': '5.8.5-r0'}, node='22.24.0')
        alone = evaluation(self.pin_and_cycle_sim(), ('nodejs22',), source=source)
        record = alone.run()
        self.assertEqual([item['unit'] for item in record['verdict']['pin_updates']], ['nodejs22'])
        # a budget that is enough for the pin request and runs out in the next unit: the evaluation was cut, nothing it decided is trusted
        short = evaluation(self.pin_and_cycle_sim(), ('nodejs22', 'python3-13'), params={'max_requests': alone.reader.made}, source=source)
        cut = short.run()
        self.assertTrue(short.reader.exceeded)
        self.assertEqual((unit_of(cut, 'nodejs22')['decision'], unit_of(cut, 'nodejs22')['code']), ('HOLD', 'BUDGET_REQUESTS'))
        self.assertEqual((cut['verdict']['decision'], cut['verdict']['pin_updates'], cut['verdict']['pin_updates_not_actionable']), ('HOLD', [], []))
        self.assertIn({'unit': None, 'code': 'BUDGET_REQUESTS'}, cut['verdict']['holds'])

    def test_under_a_hold_verdict_a_pin_update_is_information_like_an_eligible_unit(self):
        _, row = self.unit(self.route_sim('nodejs22'), 'nodejs22', source=Source(node='22.24.0'))
        self.assertEqual(row['action'], 'PIN_UPDATE_REQUEST')
        hold = dict(unit='python3-13', decision='HOLD', code='NO_CHANGE_X', reasons=[], dedup_key=None, data={})
        verdict = schedule.Evaluation._verdict([row, hold], [])
        self.assertEqual((verdict['decision'], verdict['eligible'], verdict['eligible_not_actionable']), ('HOLD', [], []))
        self.assertEqual(len(verdict['pin_updates']), 1)
        self.assertEqual(verdict['pin_updates_not_actionable'], verdict['pin_updates'])
        self.assertTrue(any('PIN_UPDATE_REQUEST' in line for line in verdict['does_not_prove']))

    def test_the_window_of_the_wolfi_index_is_declared_in_the_record_and_in_what_a_no_change_proves(self):
        ev, row = self.unit()
        self.assertEqual(row['decision'], 'NO_CHANGE')
        self.assertEqual(row['necessity']['index_window_days'], schedule.necessity.INDEX_MAX_AGE_DAYS)
        self.assertEqual({item['max_age_days'] for item in row['necessity']['wolfi']['reads']}, {schedule.necessity.INDEX_MAX_AGE_DAYS})
        days = str(schedule.necessity.INDEX_MAX_AGE_DAYS)
        self.assertTrue(any(f'at most {days} days old' in line and 'is not seen' in line for line in row['proves']))
        self.assertEqual(schedule.INDEX_WINDOW_DAYS, schedule.necessity.INDEX_MAX_AGE_DAYS)

    def test_the_record_registers_that_the_dotnet_signature_is_not_verified_before_the_218_acts_on_it(self):
        self.assertTrue(any('.p7s' in line and 'DigiCert' in line and '#218' in line for line in schedule.DOES_NOT_PROVE))
        self.assertTrue(any('.p7s' in line for line in schedule.NOT_VERIFIED))
        _, row = self.unit()
        self.assertTrue(any('.p7s' in line for line in row['does_not_prove']))

    def test_two_dotnet_channels_that_disagree_or_a_channel_that_is_lost_are_a_hold(self):
        source = Source()
        source.answers[necessity_url('github')] = json.dumps({'channel-version': '10.0', 'releases': [{
            'runtime': {'version': '10.0.17'}, 'aspnetcore-runtime': {'version': '10.0.17'}, 'sdk': {'version': '10.0.405'}, 'sdks': []}]}).encode()
        unit = self.hold('UPSTREAM_SOURCES_DISAGREE', sim=self.route_sim('dotnet10'), unit='dotnet10', source=source)
        self.assertEqual(unit['data']['versions'], ['10.0.16', '10.0.17'])
        lost = Source()
        lost.answers[necessity_url('microsoft')] = OSError('lost')
        self.hold('UPSTREAM_NOT_READ', sim=self.route_sim('dotnet10'), unit='dotnet10', source=lost)

    def test_a_node_route_reads_the_signed_manifest_and_is_a_hold_when_it_is_not_verified(self):
        ev, unit = self.unit(self.route_sim('nodejs22'), 'nodejs22')
        self.assertEqual((unit['decision'], [(i['pinned'], i['available'], i['newer'], i['verified_signer']) for i in unit['necessity']['upstream']]),
                         ('NO_CHANGE', [('22.23.5', '22.23.5', False, '5BE8A3F6C8A5C01D106C0AD820B1A390B168D356')]))
        newer = self.unit(self.route_sim('nodejs22'), 'nodejs22', source=Source(node='22.24.0'))[1]
        self.assertEqual((newer['decision'], newer['reasons']), ('ELIGIBLE', ['UPSTREAM_CHANGED']))
        ev = evaluation(self.route_sim('nodejs22'), ('nodejs22',))
        ev.catalog = list(CATALOG)
        ev._origins({}, [])
        ev.verifiers = {'verify': lambda manifest, signature, root: (_ for _ in ()).throw(schedule.necessity.Unread('UPSTREAM_NOT_READ', reason='no'))}
        unit = ev.decide('nodejs22')
        self.assertEqual((unit['decision'], unit['code']), ('HOLD', 'UPSTREAM_NOT_READ'))

    def test_the_record_of_the_second_source_has_identifiers_and_hashes_only(self):
        _, unit = self.unit(self.route_sim('dotnet10'), 'dotnet10', source=Source(dotnet='10.0.17'))
        text = re.sub(r'[0-9a-f]{64}', 'HASH', json.dumps(unit['necessity']))      # a hash may hold twelve digits in a row: not an account
        self.assertNotRegex(text, r'/Users/|/private/|Bearer|token|alric-corp|[0-9]{12}[^0-9]')
        self.assertTrue(all(item['source'].startswith('https://') for read in schedule_reads(unit) for item in [read]))

    def test_the_evaluator_names_no_third_party_and_reads_only_the_official_hosts(self):
        text = (ROOT / 'pipeline/scripts/cycle_necessity.py').read_text(encoding='utf-8') + \
            (ROOT / 'pipeline/scripts/cycle_schedule.py').read_text(encoding='utf-8')
        for third_party in ('endoflife.date', 'deps.dev', 'osv.dev', 'snyk', 'libraries.io', 'repology'):
            self.assertNotIn(third_party, text)
        self.assertEqual(sorted(schedule.necessity.HOSTS), ['builds.dotnet.microsoft.com', 'nodejs.org', 'packages.wolfi.dev', 'raw.githubusercontent.com'])
        self.assertEqual(REAL_WOLFI_KEY_PATH, 'pipeline/melange/keys/wolfi-signing.rsa.pub')
        self.assertTrue((ROOT / REAL_WOLFI_KEY_PATH).is_file())


def baseline_entry(unit='go1-26', packages=None, run=45000000001, **changes):
    """A valid entry of the baseline evidence of ``unit``: the Wolfi packages of the fixture index (what the simulated officials know)."""
    packages = signed.REAL_RUNTIME if packages is None else packages
    listed = sorted(({'package': name, 'arch': arch, 'version': version} for name, version in packages.items() for arch in signed.ARCHES),
                    key=lambda item: (item['package'], item['arch']))
    members = {unit: 'sha256:' + '1' * 64, unit + '-dev': 'sha256:' + '2' * 64}
    entry = {'unit': unit, 'release': f'r{run}-a1', 'build_run': run, 'build_sha': OLD,
             'release_record': {'object_sha256': 'b' * 64},
             'independent_read': {'record': 'independent-promotion-observation-dev', 'collector_run': 'r45000000002-a1',
                                  'completed_at': stamp(NOW - 3 * 86400), 'members': dict(members), 'stable': dict(members)},
             'sbom': {'sha256': 'c' * 64, 'packages_sha256': schedule.baseline_evidence.packages_hash(listed), 'packages': listed}}
    entry.update(changes)
    return entry


def with_baselines(entries=None, raw=None, max_age_days=80):
    """``local`` of an evaluation: this checkout with the baseline evidence file replaced by ``entries`` (or by the bytes ``raw``;
    ``raw=False`` is an absent file). The structural table is the one of ``repository_local``."""
    base = repository_local()[0]

    def read(path):
        if path == schedule.baseline_evidence.PATH:
            if raw is False:
                return None
            if raw is not None:
                return raw
            return json.dumps({'schema_version': 1, 'kind': 'cycle-baselines', 'max_age_days': max_age_days,
                               'baselines': sorted(entries or [], key=lambda item: item['unit'])}).encode()
        return base(path)
    return read, schedule.facts._lister(ROOT)


class BaselineEvidenceTests(unittest.TestCase):
    """The baseline of a unit that has no readable cycle record, from the evidence file (#239, D59 section 7, D60 section 10)."""

    def evaluated(self, entries=None, unit='go1-26', sim=None, source=None, **kwargs):
        ev = evaluation(sim or Sim(), (unit,), local=with_baselines(entries, **{k: kwargs.pop(k) for k in ('raw', 'max_age_days') if k in kwargs}),
                        **({'source': source} if source is not None else {}), **kwargs)
        ev.catalog = list(CATALOG)
        ev._origins({}, [])
        return ev, ev.decide(unit)

    def test_a_unit_with_no_cycle_takes_its_baseline_from_the_evidence_and_the_officials_decide(self):
        ev, row = self.evaluated([baseline_entry()])
        self.assertEqual((row['decision'], row['code']), ('NO_CHANGE', 'NO_CHANGE'))
        self.assertEqual(row['baseline'], {'source': 'EVIDENCE', 'release': 'r45000000001-a1', 'build_run': 45000000001, 'build_sha': OLD,
                                           'independent_read': 'r45000000002-a1', 'release_record_sha256': 'b' * 64, 'sbom_sha256': 'c' * 64,
                                           'basis': row['basis'],
                                           'replaces': {'code': 'NO_BASELINE', 'reason': 'no cycle of the unit was ever listed: none COMPLETE, none expired'}})
        self.assertEqual(row['baseline_age_days'], 3)
        sbom = row['necessity']['baseline_sbom']
        self.assertEqual((sbom['source'], sbom['release'], sbom['packages']), ('EVIDENCE', 'r45000000001-a1', len(signed.REAL_RUNTIME) * 2))
        self.assertEqual(row['necessity']['wolfi']['checked_packages'], len(signed.REAL_RUNTIME) * 2)
        zips = [call for call in ev.reader._reader.calls if call[1].endswith('/zip')]
        self.assertEqual(zips, [])                                    # no artifact of a run was downloaded: nothing that expires is read
        self.assertTrue(set(schedule.baseline_evidence.DOES_NOT_PROVE) <= set(row['does_not_prove']))
        self.assertEqual(ev.baseline_used, {'go1-26'})

    def test_a_wolfi_package_newer_than_the_evidence_is_eligible_and_a_changed_basis_does_not_read_the_officials(self):
        _, row = self.evaluated([baseline_entry()], source=Source(newer={'xz': '5.8.5-r0'}))
        self.assertEqual((row['decision'], row['reasons'], row['action']), ('ELIGIBLE', ['WOLFI_CHANGED'], 'CYCLE'))
        self.assertEqual({item['package'] for item in row['necessity']['wolfi']['changed']}, {'xz'})
        sim = Sim()
        framework = 'pipeline/frameworks/go1-26.yaml'
        sim.contents[(OLD, framework)] = (ROOT / framework).read_bytes() + b'# older\n'
        _, row = self.evaluated([baseline_entry()], sim=sim)
        self.assertEqual((row['decision'], row['action'], 'SOURCE_CHANGED' in row['reasons']), ('ELIGIBLE', 'CYCLE', True))
        self.assertEqual(row['necessity']['state'], 'NOT_CONSULTED')

    def test_a_unit_without_an_entry_keeps_NO_BASELINE_and_the_other_units_are_not_touched(self):
        _, row = self.evaluated([baseline_entry('go1-25')])
        self.assertEqual((row['decision'], row['code']), ('HOLD', 'NO_BASELINE'))
        self.assertIn('no cycle of the unit was ever listed', row['data']['reason'])
        _, none = self.evaluated(None)
        self.assertEqual((none['decision'], none['code']), ('HOLD', 'NO_BASELINE'))

    def test_an_entry_that_is_not_a_baseline_is_a_hold_of_its_unit_and_never_a_no_change_or_an_eligible(self):
        cases = (('no release record', lambda e: e.pop('release_record')), ('no independent read', lambda e: e.pop('independent_read')),
                 ('no sbom', lambda e: e.pop('sbom')), ('a tag alone: the stable is another digest',
                                                         lambda e: e['independent_read']['stable'].update({'go1-26': 'sha256:' + '9' * 64})),
                 ('the members are not the unit and its dev', lambda e: e['independent_read']['members'].pop('go1-26-dev')),
                 ('a release of another run', lambda e: e.update(release='r45000000009-a1')),
                 ('a list of packages that does not hash', lambda e: e['sbom']['packages'][0].update(version='9.9-r0')))
        for name, change in cases:
            with self.subTest(name):
                entry = baseline_entry()
                change(entry)
                _, row = self.evaluated([entry], source=Source(newer={'xz': '5.8.5-r0'}))
                self.assertEqual((row['decision'], row['code']), ('HOLD', 'BASELINE_EVIDENCE_NOT_READ'))
                self.assertEqual((row['data']['path'], row['data']['instead_of']), ('pipeline/cycle-baselines.json', 'NO_BASELINE'))
                self.assertNotIn(row['decision'], ('NO_CHANGE', 'ELIGIBLE'))
        record = evaluate(Sim(), ('go1-25', 'go1-26'), local=with_baselines([dict(baseline_entry('go1-25'), release='x'), baseline_entry()]))
        self.assertEqual((unit_of(record, 'go1-25')['code'], unit_of(record, 'go1-26')['decision']), ('BASELINE_EVIDENCE_NOT_READ', 'NO_CHANGE'))
        self.assertEqual({unit: item['state'] for unit, item in record['baselines']['units'].items()}, {'go1-25': 'INVALID', 'go1-26': 'USED'})
        self.assertEqual(record['verdict']['decision'], 'HOLD')            # the invalid entry is a red, indeterminate HOLD, not a structural block

    def test_a_file_that_is_absent_or_not_of_the_form_holds_the_units_that_need_it_and_not_the_others(self):
        for name, kwargs in (('absent', {'raw': False}), ('not JSON', {'raw': b'{'}), ('a repeated key', {'raw': b'{"a": 1, "a": 2}'}),
                             ('not the schema', {'raw': b'{"schema_version": 2}'}), ('an age out of bounds', {'max_age_days': 500})):
            with self.subTest(name):
                _, row = self.evaluated([baseline_entry()], **kwargs)
                self.assertEqual((row['decision'], row['code']), ('HOLD', 'BASELINE_EVIDENCE_NOT_READ'))
                self.assertEqual(row['data']['instead_of'], 'NO_BASELINE')
                record = evaluate(Sim(), ('python3-13', 'go1-26'), local=with_baselines([baseline_entry()], **kwargs))
                self.assertEqual((unit_of(record, 'python3-13')['decision'], unit_of(record, 'go1-26')['code']), ('NO_CHANGE', 'BASELINE_EVIDENCE_NOT_READ'))
                self.assertEqual(record['baselines']['state'], 'NOT_READ')

    def test_an_entry_older_than_the_declared_age_is_BASELINE_EXPIRED_with_the_age_and_the_declared_limit(self):
        _, row = self.evaluated([baseline_entry()], max_age_days=2)
        self.assertEqual((row['decision'], row['code']), ('HOLD', 'BASELINE_EXPIRED'))
        self.assertEqual({key: row['data'][key] for key in ('source', 'release', 'baseline_age_days', 'max_age_days')},
                         {'source': 'EVIDENCE', 'release': 'r45000000001-a1', 'baseline_age_days': 3, 'max_age_days': 2})
        _, fresh = self.evaluated([baseline_entry()], max_age_days=3)
        self.assertEqual(fresh['decision'], 'NO_CHANGE')                       # the age is exclusive of the limit itself
        record = evaluate(Sim(), ('go1-26',), local=with_baselines([baseline_entry()], max_age_days=2))
        self.assertEqual(record['baselines']['units']['go1-26'], {'state': 'EXPIRED', 'release': 'r45000000001-a1', 'age_days': 3})
        self.assertEqual(record['baselines']['max_age_days'], 2)

    def test_an_independent_read_dated_in_the_future_never_gives_a_baseline_and_is_a_hold_of_the_unit(self):
        """P2-2 of the review of #294: an instant in the future would never expire (the age was limited to zero)."""
        for name, at, ok in (('2099', stamp(calendar.timegm((2099, 1, 1, 0, 0, 0, 0, 0, 0))), False), ('two days ahead', stamp(NOW + 2 * 86400), False),
                             ('a second over the day', stamp(NOW + 86401), False), ('a day ahead, a clock skew', stamp(NOW + 86400), True)):
            with self.subTest(name):
                entry = baseline_entry()
                entry['independent_read']['completed_at'] = at
                _, row = self.evaluated([entry], max_age_days=1, source=Source(newer={'xz': '5.8.5-r0'}))
                if ok:
                    self.assertEqual((row['decision'], row['baseline']['source'], row['baseline_age_days']), ('ELIGIBLE', 'EVIDENCE', 0))
                else:
                    self.assertEqual((row['decision'], row['code']), ('HOLD', 'BASELINE_EVIDENCE_NOT_READ'))
                    self.assertIn('dated in the future', row['data']['reason'])
                    self.assertNotIn(row['decision'], ('NO_CHANGE', 'ELIGIBLE'))
        entry = baseline_entry()
        entry['independent_read']['completed_at'] = '2099-01-01T00:00:00Z'
        record = evaluate(Sim(), ('go1-26',), local=with_baselines([entry], max_age_days=1))
        self.assertEqual(record['baselines']['units']['go1-26']['state'], 'INVALID')
        self.assertEqual(record['verdict']['decision'], 'HOLD')

    def test_the_age_allowed_is_the_lesser_of_the_age_of_the_file_and_the_limit_of_the_evaluator_counted_from_the_independent_read(self):
        def entry_aged(days):
            entry = baseline_entry()
            entry['independent_read']['completed_at'] = stamp(NOW - days * 86400)
            return entry
        # the file allows 180 days, the evaluator 80 (a record, and what the entry was made from, are kept 90): the evaluator's limit stands
        _, row = self.evaluated([entry_aged(100)], max_age_days=180)
        self.assertEqual((row['decision'], row['code']), ('HOLD', 'BASELINE_EXPIRED'))
        self.assertEqual({key: row['data'][key] for key in ('source', 'baseline_age_days', 'max_age_days', 'file_max_age_days', 'evaluator_limit_days',
                                                              'age_counted_from')},
                         {'source': 'EVIDENCE', 'baseline_age_days': 100, 'max_age_days': 80, 'file_max_age_days': 180, 'evaluator_limit_days': 80,
                          'age_counted_from': 'independent_read.completed_at'})
        _, row = self.evaluated([entry_aged(80)], max_age_days=180)
        self.assertEqual(row['decision'], 'NO_CHANGE')                                                # the limit itself is inside
        # the file allows less than the evaluator: the file's stands
        _, row = self.evaluated([entry_aged(70)], max_age_days=60)
        self.assertEqual((row['code'], row['data']['max_age_days']), ('BASELINE_EXPIRED', 60))
        # a lower limit of the evaluator is the one that counts
        _, row = self.evaluated([entry_aged(30)], max_age_days=180, params={'max_baseline_age_days': 20})
        self.assertEqual((row['code'], row['data']['max_age_days'], row['data']['evaluator_limit_days']), ('BASELINE_EXPIRED', 20, 20))
        # the age is of the independent read, not of the build: an old build read yesterday is young
        old_build = baseline_entry()
        old_build['build_sha'] = OLD
        old_build['independent_read']['completed_at'] = stamp(NOW - 86400)
        _, row = self.evaluated([old_build], max_age_days=2)
        self.assertEqual((row['decision'], row['baseline_age_days']), ('NO_CHANGE', 1))
        record = evaluate(Sim(), ('go1-26',), local=with_baselines([entry_aged(100)], max_age_days=180))
        block = record['baselines']
        self.assertEqual((block['max_age_days'], block['effective_max_age_days'], block['age_counted_from'], block['units']['go1-26']['state']),
                         (180, 80, 'independent_read.completed_at', 'EXPIRED'))

    def test_a_readable_cycle_record_always_wins_over_the_evidence(self):
        wrong = baseline_entry('python3-13', packages={'xz': '1.0-r0'}, release='r45000000001-a1')
        record = evaluate(Sim(), ('python3-13',), local=with_baselines([wrong]))
        row = unit_of(record)
        self.assertEqual((row['decision'], row['baseline']['run_id']), ('NO_CHANGE', 45295882505))      # the record, and its SBOM, decided
        self.assertEqual(record['baselines']['units']['python3-13'], {'state': 'VALID', 'release': 'r45000000001-a1', 'age_days': 3})

    def test_a_cycle_in_flight_is_the_state_of_the_unit_and_a_lost_record_gives_way_to_the_evidence(self):
        sim = Sim()
        sim.add_run(45299999999, 'go1-26', HEAD, status='in_progress', conclusion=None, created=NOW - 600)
        _, row = self.evaluated([baseline_entry()], sim=sim)
        self.assertEqual((row['decision'], row['code']), ('DEFERRED', 'CYCLE_IN_FLIGHT'))
        ev, row = self.evaluated([baseline_entry('python3-13')], unit='python3-13', sim=BaselineTests.expired_sim(91))
        self.assertEqual((row['decision'], row['baseline']['source'], ev.baseline_used), ('NO_CHANGE', 'EVIDENCE', {'python3-13'}))
        self.assertEqual(row['baseline']['replaces'], {          # the record that gave way is told, with why: the evaluation says it existed
            'code': 'BASELINE_EXPIRED', 'run': 45295882505, 'record_lost_run': 45295882505, 'baseline_age_days': 91, 'retention_days': 90,
            'evidence': 'ARTIFACT_EXPIRED_FLAG', 'reason': 'a COMPLETE-candidate run of the unit has lost its record; no readable baseline is left'})
        none = decide(BaselineTests.expired_sim(91), local=with_baselines([]))
        self.assertEqual((none['decision'], none['code']), ('HOLD', 'BASELINE_EXPIRED'))     # no entry: the record expiry stands

    def test_the_evidence_never_replaces_a_record_that_is_unreadable_ambiguous_or_an_open_hold(self):
        """Only an empty history or a record that is gone gives way to the evidence: any other state of the unit is its own HOLD."""
        entry = baseline_entry('python3-13')
        for label, change in (('digest that is not the listing', lambda sim: sim.artifacts.update(
                                  {45295882505: [dict(sim.artifact_rows(45295882505)[0], digest='sha256:' + '0' * 64)]})),
                              ('listing refused', lambda sim: sim.answers.append(('/runs/45295882505/artifacts', (500, None)))),
                              ('no digest', lambda sim: sim.artifacts.update(
                                  {45295882505: [{k: v for k, v in sim.artifact_rows(45295882505)[0].items() if k != 'digest'}]}))):
            with self.subTest(label):
                sim = Sim().only(45295882505)
                change(sim)
                sim.artifact_rows(45295882505)
                _, row = self.evaluated([entry], unit='python3-13', sim=sim)
                self.assertEqual((row['decision'], row['code']), ('HOLD', 'CYCLE_RECORD_NOT_READ'))
        hold = Sim().only(45295882505)
        hold.records[45295882505] = derived(REAL['records'][ '45295882505'], 45295882505, build_sha=HEAD, outcome='HOLD')
        hold.records[45295882505]['hold'] = {'code': 'DESTINATION_UNKNOWN', 'detail': 'x', 'stage': 'independent_read', 'units': ['python3-13'],
                                             'evidence': None, 'expected_title': None, 'observed_title': None}
        _, row = self.evaluated([entry], unit='python3-13', sim=hold)
        self.assertEqual((row['decision'], row['code']), ('HOLD', 'UNIT_OPEN_HOLD'))

    def test_the_record_says_what_was_read_and_a_structural_pair_is_cleared_when_the_unit_has_a_baseline(self):
        entries = [baseline_entry(), baseline_entry('go1-25', run=45000000003)]
        data = with_baselines(entries)[0](schedule.baseline_evidence.PATH)
        record = evaluate(Sim(), ('go1-25', 'go1-26'), local=with_baselines(entries))
        block = record['baselines']
        self.assertEqual((block['path'], block['sha256'], block['state'], block['max_age_days']),
                         ('pipeline/cycle-baselines.json', hashlib.sha256(data).hexdigest(), 'OK', 80))
        self.assertEqual({unit: item['state'] for unit, item in block['units'].items()}, {'go1-25': 'USED', 'go1-26': 'USED'})
        self.assertEqual(block['proves'], list(schedule.baseline_evidence.PROVES))
        self.assertEqual(block['does_not_prove'], list(schedule.baseline_evidence.DOES_NOT_PROVE))
        self.assertTrue(any('baseline evidence of a unit' in line for line in record['not_verified']))
        self.assertEqual(record['verdict']['decision'], 'NO_CHANGE')
        self.assertEqual({(item['unit'], item['code']) for item in record['verdict']['structural_cleared']},
                         {('go1-25', 'NO_BASELINE'), ('go1-26', 'NO_BASELINE')})
        self.assertEqual(record['writes'], {'performed': False, 'dispatches': 0})
        self.assertNotRegex(json.dumps(record['baselines']), r'/Users/|arn:aws|Bearer|token')
        empty = evaluate(Sim(), ('go1-26',), local=with_baselines([]))
        self.assertEqual((empty['baselines']['units'], unit_of(empty, 'go1-26')['code']), ({}, 'NO_BASELINE'))
        before = evaluate(Sim(), ('go1-26',), local=repository_local())
        self.assertEqual(before['baselines']['state'], 'OK')              # the file of the repository
        self.assertEqual(before['baselines']['units'], {})

    def test_an_evaluation_that_did_not_reach_the_catalog_says_so(self):
        record = evaluate(Sim(), ('go1-26',), local=with_baselines([baseline_entry()]), ask_=lambda *a, **k: (_ for _ in ()).throw(schedule.catalog_unit.Refused('x')))
        self.assertEqual(record['baselines'], {'path': 'pipeline/cycle-baselines.json', 'state': 'NOT_EVALUATED'})


REAL_DIR = Path(__file__).resolve().parent / 'baseline_real'


class RepositoryBaselineTests(unittest.TestCase):
    """What the repository carries in pipeline/cycle-baselines.json: eleven real entries (including the COMPLETE Python 3.13 release and the Java 25, Go 1.27, Node.js 26 and Python 3.15 of the chains of 04/12), proven from their artifacts, used by the evaluator over the real tree, and each with the standing pair of its expiry in the structural
    table (the other tests read the file empty, ``real_reader``)."""

    RELEASES = {'dotnet10': ('r45119998752-a1', 45119998752), 'go1-25': ('r43077803316-a1', 43077803316), 'go1-26': ('r44981190456-a1', 44981190456), 'go1-27': ('r47405288572-a1', 47405288572),
                'java21': ('r43074218085-a1', 43074218085), 'java25': ('r47377672413-a1', 47377672413), 'nodejs24': ('r44453233335-a1', 44453233335), 'nodejs26': ('r47422968380-a1', 47422968380), 'python3-13': ('r45294038230-a1', 45294038230), 'python3-14': ('r43079769916-a1', 43079769916),
                'python3-15': ('r47443127784-a1', 47443127784)}
    SBOMS = {'dotnet10': 'c14cdbe3177104ca4e84484af3fbb41a5abaadb3c46ece1fe44d7deec54c85f7',
             'go1-25': '41878c2442574d9bdadbe8884a0be4ed3211d44f27461d9048b61d7547bc19bd',
             'go1-26': '1541cd8933ba4520719ed73842726fa1d93447bccbb4e89f53fd658c7f87a198',
             'go1-27': 'eaa19362e32ac9e4f0bfcb794a921458a1eeef7ac1ee6053cc14490c9de63633',
             'java21': 'f1d4e65a311a4e91fbc5f8f5af09859ba2cef1a5e9094003bff3d8cef92256a8',
             'java25': '3f9a7af4e3fb6eb53dd6731068632e7bfda8f9ee0b8283632dc070edfb967a17',
             'nodejs24': 'd35dfc786a4c84cca74d76c5e1920f4642f387681a9b4e09dd0c5142972f4b58',
             'nodejs26': '3348c2a139c8bc09f3a34eafb4277868b2f6af6ee68719bf98bda51ea337575a',
             'python3-13': '8bfa42c8307d892d4dd7a693e80e86cdb86709ffd28eb4c405b2a7324e5e75b7',
             'python3-14': '33bc33ba9f1c6304242e793d137350e3b8419565d9c635e693a2e70648e2496b',
             'python3-15': '806ba7b1ecb664508302889e68fea448a3a40a91bd05368add35eb424d162e4a'}          # the digests the listings gave

    def entries(self):
        loaded = schedule.baseline_evidence.load(tree_reader()(schedule.baseline_evidence.PATH), UNITS, schedule.route.factory_packages())
        self.assertEqual(loaded['errors'], {})
        return loaded

    @staticmethod
    def table():
        return json.loads(tree_reader()(schedule.STRUCTURAL_PATH))

    @staticmethod
    def index_source(entry, now=None):
        """The officials with an index that is exactly the packages of the entry, built an hour before ``now`` (a stale index is refused)."""
        class Index(Source):
            def index(self, arch, packages=entry['packages']):
                return signed.signed_index([signed.record(name, version, arch, self.built) for (name, a), version in sorted(packages.items()) if a == arch])
        return Index(built=None if now is None else now - 3600)

    def test_the_file_has_exactly_the_eleven_real_entries_in_order_and_each_unit_has_the_standing_pair_of_its_expiry(self):
        loaded = self.entries()
        self.assertEqual((list(loaded['entries']), loaded['max_age_days']), (list(EVIDENCE_UNITS), 80))
        self.assertEqual({unit: (entry['release'], entry['build_run']) for unit, entry in loaded['entries'].items()}, self.RELEASES)
        self.assertEqual({unit: entry['sbom']['sha256'] for unit, entry in loaded['entries'].items()}, self.SBOMS)
        pairs = {(pair['unit'], pair['code']) for pair in self.table()['pairs']}
        self.assertEqual({pair for pair in pairs if pair[0] in EVIDENCE_UNITS}, {(unit, 'BASELINE_EXPIRED') for unit in EVIDENCE_UNITS})
        for pair in self.table()['pairs']:
            if pair['code'] == 'BASELINE_EXPIRED':
                self.assertIn('expires by age', pair['reason'])

    def test_every_unit_with_evidence_in_the_file_has_its_standing_expiry_pair_in_the_table(self):
        """The rule that makes the expiry green: a unit baselined by evidence whose pair is missing would be the red STRUCTURAL_PAIR_UNKNOWN the day
        its entry expires. Any entry added to the file needs the pair in the same change."""
        pairs = {(pair['unit'], pair['code']) for pair in self.table()['pairs']}
        missing = [unit for unit in self.entries()['entries'] if (unit, 'BASELINE_EXPIRED') not in pairs]
        self.assertEqual(missing, [], f'add a BASELINE_EXPIRED pair for {missing} to {schedule.STRUCTURAL_PATH}')

    @staticmethod
    def fixture(unit):
        """The real artifacts that prove the entry of ``unit``: its report and its SBOM, kept in build_tests/baseline_real."""
        if unit == 'go1-26':
            return REAL_DIR / 'independent-read-reports.zip', REAL_DIR / 'sbom-and-build-inputs-1.zip'
        return REAL_DIR / unit / 'report.zip', REAL_DIR / unit / 'sbom.zip'

    def test_every_entry_of_the_real_file_has_its_fixtures_and_is_proven_from_them_by_the_verify_of_the_producer(self):
        """An entry with no proof does not pass CI: for **every** entry of the file (not for a list written here) the report and the SBOM of the
        release are in build_tests/baseline_real/<unit>/ and the verify of the producer recomputes the entry from them."""
        produce = schedule.baseline_evidence._sibling('cycle_baseline_produce')
        loaded = self.entries()
        self.assertTrue(loaded['entries'])
        with tempfile.TemporaryDirectory() as folder:
            folder = Path(folder)
            for unit in loaded['entries']:
                report, sbom = self.fixture(unit)
                self.assertTrue(report.is_file() and sbom.is_file(), f'the entry of {unit} has no fixtures in build_tests/baseline_real: no proof, no entry')
                (folder / unit).mkdir()
                (folder / unit / 'report.zip').write_bytes(report.read_bytes())
                (folder / unit / 'sbom.zip').write_bytes(sbom.read_bytes())
            clock = max(entry['completed'] for entry in loaded['entries'].values()) + 86400
            self.assertEqual(produce.verified(tree_reader()(schedule.baseline_evidence.PATH), folder, clock),
                             f"{len(loaded['entries'])} entries proven from their artifacts")
        # nothing else in the folder: no fixture of a unit that has no entry, no loose file at the top (but the two of go1-26), no extra file in a unit
        found = sorted(str(path.relative_to(REAL_DIR)) for path in REAL_DIR.rglob('*'))
        expected = sorted(['independent-read-reports.zip', 'sbom-and-build-inputs-1.zip'] +
                          [name for unit in loaded['entries'] if unit != 'go1-26' for name in (unit, f'{unit}/report.zip', f'{unit}/sbom.zip')])
        self.assertEqual(found, expected, 'a file or a folder in build_tests/baseline_real that is not the proof of an entry of the file')

    def test_the_evaluator_over_the_real_tree_takes_each_unit_out_of_NO_BASELINE_and_the_armed_pair_is_not_stale(self):
        """Each real entry is the baseline of its unit: the officials are simulated with an index that is exactly the packages of the entry, so the
        decision is NO_CHANGE; the unit that needed a NO_BASELINE pair needs none now, and its standing expiry pair is not reported as cleared."""
        loaded = self.entries()
        local = (tree_reader(), schedule.facts._lister(ROOT))
        for unit in EVIDENCE_UNITS:
            entry = loaded['entries'][unit]
            with self.subTest(unit):
                now = entry['completed'] + 3600
                ev = evaluation(Sim().only(), (unit,), local=local, source=self.index_source(entry, now), now=now)
                ev.catalog = list(CATALOG)
                ev._origins({}, [])
                row = ev.decide(unit)
                self.assertEqual((row['decision'], row['code']), ('NO_CHANGE', 'NO_CHANGE'), row)
                self.assertEqual((row['baseline']['source'], row['baseline']['release'], row['baseline']['sbom_sha256']),
                                 ('EVIDENCE', entry['release'], entry['sbom']['sha256']))
                self.assertEqual(row['baseline']['replaces']['code'], 'NO_BASELINE')
                self.assertEqual((row['baseline_age_days'], row['baseline_expires_in_days'], row['baseline_aging']), (0, 80, False))
                self.assertEqual(row['necessity']['baseline_sbom']['packages'], len(entry['packages']))
                self.assertEqual([item for item in ev.reader._reader.calls if item[1].endswith('/zip')], [])      # no artifact of a run is read
        # the units with no entry and no cycle keep their structural pair: the table of the repository is complete for them
        late = max(entry['completed'] for entry in loaded['entries'].values()) + 3600      # the day after the last read: no entry is dated in the future
        record = evaluate(Sim(), [unit for unit in UNITS if unit not in EVIDENCE_UNITS and unit != 'python3-13'], local=local, now=late)
        self.assertEqual(record['verdict']['indeterminate'], [])
        self.assertEqual({item['code'] for item in record['units']}, {'NO_BASELINE'})
        self.assertEqual(record['verdict']['decision'], 'STRUCTURAL_ONLY')
        self.assertEqual(record['verdict']['structural_cleared'], [])
        self.assertEqual({unit: item['state'] for unit, item in record['baselines']['units'].items()}, {unit: 'VALID' for unit in EVIDENCE_UNITS})

    def test_the_three_entries_of_the_chain_of_11_11_are_decided_though_their_build_commit_has_no_reevaluation_document(self):
        """The finding of the real evaluation: the build commit of go1-25, java21 and python3-14 (6796b6ee) predates pipeline/reevaluation.json, so the
        basis at the baseline was a red FACTS_NOT_READ (POLICY_ABSENT) for each of them."""
        loaded = self.entries()
        local = (tree_reader(), schedule.facts._lister(ROOT))
        for unit in ('go1-25', 'java21', 'python3-14'):
            entry = loaded['entries'][unit]
            self.assertEqual(entry['build_sha'], '6796b6ee7f373d0e6849f70e2e84d09f8bc2ae15')
            now = entry['completed'] + 3600
            with self.subTest(unit):
                sim = Sim()
                sim.contents[(entry['build_sha'], REEVALUATION)] = None
                strict = evaluation(sim, (unit,), local=local, source=self.index_source(entry, now), now=now)
                strict.catalog = list(CATALOG)
                strict._origins({}, [])
                row = strict.decide(unit)
                self.assertEqual((row['decision'], row['code'], row['data']['where']), ('HOLD', 'FACTS_NOT_READ', 'POLICY_ABSENT'))   # not proven older
                sim.compare[entry['build_sha']] = 'ahead'
                ev = evaluation(sim, (unit,), local=local, source=self.index_source(entry, now), now=now)
                ev.catalog = list(CATALOG)
                ev._origins({}, [])
                row = ev.decide(unit)
                self.assertEqual((row['decision'], row['code']), ('NO_CHANGE', 'NO_CHANGE'), row)
                self.assertEqual(row['baseline']['source'], 'EVIDENCE')

    def test_real_python_complete_accepts_only_its_own_preserved_release_and_an_expired_entry_is_held(self):
        unit = 'python3-13'
        entry = self.entries()['entries'][unit]
        now = entry['completed'] + 3600
        local = tree_reader(), schedule.facts._lister(ROOT)
        for attempt, expected in ((1, 'NO_CHANGE'), (2, 'NECESSITY_BASELINE_NOT_READ')):
            sim = Sim()
            build = sim.records[45295882505]['stages'][0]
            build['attempt'] = attempt
            sim.artifacts[entry['build_run']] = [{'id': 14874888842, 'name': f'sbom-and-build-inputs-{attempt}',
                                                  'expired': True, 'digest': 'sha256:' + entry['sbom']['sha256']}]
            row = evaluate(sim, (unit,), local=local, source=self.index_source(entry, now), now=now)['units'][0]
            self.assertEqual(row['code'], expected, row)
            if attempt == 1:
                self.assertEqual((row['baseline']['run_id'], row['necessity']['baseline_sbom']['release']),
                                 (45295882505, 'r45294038230-a1'))
        expired = self.run_at(unit, 81)['units']
        self.assertEqual(next(row for row in expired if row['unit'] == unit)['code'], 'BASELINE_EXPIRED')

    def retained_build(self, unit, *, missing=False, digest=None, created='2026-11-11T12:00:00Z', change=None, now=None):
        entry = self.entries()['entries'][unit]
        now = now or schedule.baseline_evidence.epoch_of('2027-02-10T12:00:00Z')
        sim, run = Sim(), 49000000000
        record = derived(REAL['records']['45295882505'], run, unit=unit, source_sha=entry['build_sha'], build_sha=entry['build_sha'])
        build = record['stages'][0]
        build.update(run_id=entry['build_run'], url=schedule.runner.run_url(R, entry['build_run']), sha=entry['build_sha'])
        build['proof']['created_at'] = created
        if change:
            change(build)
        sim.add_run(run, unit, entry['build_sha'], record, conclusion='success', created=now - 2 * 86400)
        sim.artifacts[build['run_id']] = [] if missing else [{'name': f"sbom-and-build-inputs-{build['attempt']}", 'id': 123,
                                                            'expired': True, 'digest': digest or 'sha256:' + entry['sbom']['sha256']}]
        local = tree_reader(), schedule.facts._lister(ROOT)
        ev = evaluation(sim, (unit,), local=local, source=self.index_source(entry, now), now=now)
        ev.catalog = list(CATALOG)
        ev._origins({}, [])
        return ev.decide(unit), sim

    def test_the_real_package_inventories_survive_their_build_archives_with_a_readable_COMPLETE(self):
        for unit in ('go1-25', 'java21', 'python3-14'):
            entry = self.entries()['entries'][unit]
            for missing in (False, True):
                with self.subTest(unit=unit, missing=missing):
                    row, sim = self.retained_build(unit, missing=missing)
                    self.assertEqual(row['decision'], 'NO_CHANGE', row)
                    self.assertEqual(row['baseline']['run_id'], 49000000000)
                    evidence = row['necessity']['baseline_sbom']
                    self.assertEqual((evidence['source'], evidence['release'], evidence['sha256'], evidence['packages']),
                                     ('EVIDENCE', entry['release'], entry['sbom']['sha256'], len(entry['packages'])))
                    self.assertNotIn('/artifacts/123/zip', [call[1] for call in sim.calls])

    def test_missing_proofs_do_not_substitute_a_different_build_or_revive_an_expired_entry(self):
        cases = [dict(digest='sha256:' + '9' * 64), dict(change=lambda b: b.update(attempt=2)),
                 dict(change=lambda b: b.update(sha='a' * 40)), dict(missing=True, created='2027-02-09T10:00:00Z')]
        for case in cases:
            row, _ = self.retained_build('java21', **case)
            self.assertEqual((row['decision'], row['code']), ('HOLD', 'NECESSITY_BASELINE_NOT_READ'), row)
        row, _ = self.retained_build('java21', now=schedule.baseline_evidence.epoch_of('2027-02-16T12:00:00Z'))
        self.assertEqual((row['decision'], row['code']), ('HOLD', 'BASELINE_EXPIRED'), row)

    def run_at(self, unit, days, table_pairs=None, others=('nodejs22',)):     # the one unit of the catalog with no entry (go1-27, nodejs26 and python3-15 have one since B14)
        """The real tree, the real table (or the real table without some pairs) and the real entry of ``unit`` on the day ``days`` after its read."""
        loaded = self.entries()
        entry = loaded['entries'][unit]
        base = tree_reader()

        def read(path):
            data = base(path)
            if table_pairs is not None and path == schedule.STRUCTURAL_PATH:
                document = json.loads(data)
                document['pairs'] = [pair for pair in document['pairs'] if (pair['unit'], pair['code']) in table_pairs]
                return json.dumps(document, indent=2).encode()
            return data
        now = entry['completed'] + days * 86400 + 3600
        return evaluation(Sim().only(), (unit,) + tuple(others), local=(read, schedule.facts._lister(ROOT)), source=self.index_source(entry, now), now=now).run()

    def test_the_day_81_the_entry_is_a_green_structural_block_and_the_other_units_are_not_touched(self):
        """The review of #299 (P3-2): on the day 81 the BASELINE_EXPIRED of an entry was the red STRUCTURAL_PAIR_UNKNOWN (no pair in the table) and the
        cron went red for every unit. With the standing pair it is a green structural block, and a warning says it ten days before."""
        for unit in EVIDENCE_UNITS:
            for days in (69, 70, 79, 80):
                with self.subTest(unit=unit, days=days):
                    record = self.run_at(unit, days)
                    row = unit_of(record, unit)
                    self.assertEqual((row['decision'], row['code']), ('NO_CHANGE', 'NO_CHANGE'), row)
                    self.assertEqual((row['baseline_age_days'], row['baseline_expires_in_days']), (days, 80 - days))
                    aging = record['verdict']['baselines_aging']
                    if days >= 70:       # ten days before: the green warning with the days left
                        self.assertEqual(aging, [{'unit': unit, 'baseline_age_days': days, 'source': 'EVIDENCE', 'expires_in_days': 80 - days}])
                    else:
                        self.assertEqual(aging, [])
                    self.assertEqual(record['verdict']['structural_cleared'], [])                     # the standing pair is armed, not stale
                    self.assertEqual(record['verdict']['baselines_expired'], [])                      # nothing expired up to the day 80
                    self.assertEqual(record['verdict']['indeterminate'], [])
            for days in (81, 82, 120):
                with self.subTest(unit=unit, days=days):
                    record = self.run_at(unit, days)
                    row = unit_of(record, unit)
                    self.assertEqual((row['decision'], row['code']), ('HOLD', 'BASELINE_EXPIRED'))
                    self.assertEqual((row['data']['source'], row['data']['baseline_age_days'], row['data']['max_age_days']), ('EVIDENCE', days, 80))
                    verdict = record['verdict']
                    self.assertEqual((verdict['decision'], verdict['indeterminate']), ('STRUCTURAL_ONLY', []))      # green: nothing red for anyone
                    self.assertEqual(verdict['baselines_expired'], [{'unit': unit, 'release': self.RELEASES[unit][0], 'baseline_age_days': days, 'max_age_days': 80}])
                    self.assertIn({'unit': unit, 'code': 'BASELINE_EXPIRED'}, verdict['structural'])
                    self.assertEqual(unit_of(record, 'nodejs22')['code'], 'NO_BASELINE')                                 # the other unit is not touched
                    self.assertEqual(record['writes'], {'performed': False, 'dispatches': 0})
            with self.subTest(unit=unit, without_the_pair=True):
                pairs = {(pair['unit'], pair['code']) for pair in self.table()['pairs']} - {(unit, 'BASELINE_EXPIRED')}
                record = self.run_at(unit, 81, pairs)
                self.assertEqual(record['verdict']['decision'], 'HOLD')                                 # what the review measured: the red cron
                self.assertIn({'unit': unit, 'code': 'STRUCTURAL_PAIR_UNKNOWN', 'pair_code': 'BASELINE_EXPIRED'}, record['verdict']['indeterminate'])

    def test_an_expired_unit_does_not_turn_the_cron_red_for_a_unit_that_needs_a_cycle(self):
        entry = self.entries()['entries']['nodejs24']
        now = entry['completed'] + 81 * 86400 + 3600
        record = evaluation(Sim(), ('nodejs24', 'python3-13'), local=(tree_reader(), schedule.facts._lister(ROOT)),
                            source=Source(newer={'xz': '5.8.5-r0'}, built=now - 3600), now=now).run()
        rows = {row['unit']: row for row in record['units']}
        self.assertEqual((rows['nodejs24']['decision'], rows['nodejs24']['code']), ('HOLD', 'BASELINE_EXPIRED'))
        self.assertEqual((rows['python3-13']['decision'], rows['python3-13']['reasons']), ('ELIGIBLE', ['WOLFI_CHANGED']))
        self.assertEqual((record['verdict']['decision'], record['verdict']['eligible'], record['verdict']['indeterminate']), ('ELIGIBLE', ['python3-13'], []))
        self.assertIn({'unit': 'nodejs24', 'code': 'BASELINE_EXPIRED'}, record['verdict']['structural'])

    def log_at(self, unit, days):
        entry = self.entries()['entries'][unit]
        now = entry['completed'] + days * 86400 + 3600
        out, err = io.StringIO(), io.StringIO()
        local = (tree_reader(), schedule.facts._lister(ROOT))
        sim = Sim().only()
        with tempfile.TemporaryDirectory() as folder, contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), \
                unittest.mock.patch.object(schedule.facts, '_reader', lambda root: local[0]):
            arguments = NoWriteTests.arguments(self, folder, mode='evaluate', sha=HEAD, units=unit)
            code = schedule.main(arguments, environ=dict(ENVIRON, GITHUB_SHA=HEAD), reader=sim, fetcher=sim, ask=ask, clock=lambda: now,
                                 source=self.index_source(entry, now), verifiers={'verify': Source.verify})
        self.assertEqual(code, 0, err.getvalue())
        return out.getvalue()

    def test_the_log_warns_before_the_expiry_and_in_every_run_from_the_day_81_while_the_unit_stays_expired(self):
        """The review of #300 (P2-1): the warning must not end on the day 81, when the unit is undecided and nobody is looking."""
        for unit in EVIDENCE_UNITS:
            for days in (60, 69, 70, 72, 80, 81, 82, 100, 120):
                with self.subTest(unit=unit, days=days):
                    log = self.log_at(unit, days)
                    soon, expired = '::warning::baseline evidence about to expire, renew it', '::warning::baseline evidence EXPIRED'
                    self.assertNotIn('cleared', log)                                   # the standing pair is never reported as stale
                    self.assertNotIn('baseline older than', log)                       # and the warning of a record is not this one
                    if days < 70:
                        self.assertNotIn(soon, log)
                        self.assertNotIn(expired, log)
                    elif days <= 80:
                        self.assertIn(f'{soon}', log)
                        self.assertIn(f'{unit} {days}d, {80 - days}d left', log)
                        self.assertNotIn(expired, log)
                    else:
                        self.assertIn(expired, log)                                    # a warning in every run, with the age and the limit
                        self.assertIn(f'{unit} {days}d (limit 80d)', log)
                        self.assertNotIn(soon, log)
                        self.assertIn(f'{unit} BASELINE_EXPIRED', log)                # and the structural notice, as before

    def cli_at(self, units, days, prepare=None):
        """``main`` over the real tree and the real file, on the day ``days`` of the entry of the first unit: (exit code, stdout, stderr, record)."""
        unit = units.split(' ')[0]
        entry = self.entries()['entries'][unit]
        now = entry['completed'] + days * 86400 + 3600
        out, err = io.StringIO(), io.StringIO()
        local = (tree_reader(), schedule.facts._lister(ROOT))
        sim = Sim()
        previous = {row['id'] for row in sim.cycle}
        if prepare is not None:
            prepare(sim, now)
        sim.cycle = [row for row in sim.cycle if row['id'] not in previous]
        with tempfile.TemporaryDirectory() as folder, contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), \
                unittest.mock.patch.object(schedule.facts, '_reader', lambda root: local[0]):
            arguments = NoWriteTests.arguments(self, folder, mode='evaluate', sha=HEAD, units=units)
            code = schedule.main(arguments, environ=dict(ENVIRON, GITHUB_SHA=HEAD), reader=sim, fetcher=sim, ask=ask, clock=lambda: now,
                                 source=self.index_source(entry, now), verifiers={'verify': Source.verify})
            record = json.loads(next(Path(folder).glob('*.json')).read_text()) if list(Path(folder).glob('*.json')) else None
        return code, out.getvalue(), err.getvalue(), record

    def test_a_hold_of_another_cause_does_not_hide_the_expiry_of_an_entry_in_the_log(self):
        """Both reviews of the corrective of #300 (P2): the CLI returned at the HOLD, before the warnings, so a unit whose entry is expired (or about to
        be) vanished from the log of the red run, though ``baselines_expired`` of the verdict listed it. The red run keeps the exit code 3 and the
        error of the other cause, and says the expiry before it."""
        def stuck(sim, now):
            sim.add_run(45299999999, 'nodejs22', HEAD, status='in_progress', conclusion=None, created=now - 800 * 60)       # older than a cycle can be

        def no_ci(sim, now):
            sim.ci = []
        for unit in EVIDENCE_UNITS:
            for cause, prepare, units, code_expected in (('CYCLE_STUCK', stuck, f'{unit} nodejs22', 'CYCLE_STUCK'),
                                                         ('DEVELOP_CI_ABSENT', no_ci, unit, 'DEVELOP_CI_ABSENT')):
                for days in (60, 69, 70, 75, 80, 81, 100):
                    with self.subTest(unit=unit, cause=cause, days=days):
                        code, out, err, record = self.cli_at(units, days, prepare)
                        self.assertEqual(code, 3)                                  # the red run stays red, for the other cause
                        self.assertIn(code_expected, err)
                        soon, expired = '::warning::baseline evidence about to expire, renew it', '::warning::baseline evidence EXPIRED'
                        if days < 70:
                            self.assertNotIn(soon, out)
                            self.assertNotIn(expired, out)
                        elif days <= 80:
                            self.assertIn(f'{unit} {days}d, {80 - days}d left', out)
                            self.assertNotIn(expired, out)
                        else:
                            self.assertIn(f'{unit} {days}d (limit 80d)', out)
                            self.assertNotIn(soon, out)
                        if days > 80:
                            self.assertEqual(record['verdict']['baselines_expired'],
                                             [{'unit': unit, 'release': self.RELEASES[unit][0], 'baseline_age_days': days, 'max_age_days': 80}])
                        if days >= 70:       # the warning is in the output of the run, the error of the other cause is in its error output
                            self.assertIn('::warning::baseline evidence', out)
                        self.assertEqual(record['verdict']['decision'], 'HOLD')

    def test_a_unit_whose_cycle_is_in_flight_keeps_the_expiry_of_its_entry_and_its_standing_pair(self):
        """The first review of the corrective of #300 (P2): the evidence of a unit with a cycle in flight was never read, so its expiry left the
        verdict and the log said the standing pair was stale and could be removed: the next evaluation that needed the entry would be the red
        STRUCTURAL_PAIR_UNKNOWN. The age of the entry is not the decision about the cycle."""
        def running(sim, now, unit=None):
            sim.add_run(45299999999, unit, HEAD, status='in_progress', conclusion=None, created=now - 300)
        for unit in EVIDENCE_UNITS:
            for days in (60, 70, 75, 80, 81, 82, 120):
                with self.subTest(unit=unit, days=days):
                    code, out, err, record = self.cli_at(unit, days, lambda sim, now, unit=unit: running(sim, now, unit))
                    row = unit_of(record, unit)
                    self.assertEqual((code, row['decision'], row['code']), (0, 'DEFERRED', 'CYCLE_IN_FLIGHT'))      # the decision about the cycle is kept
                    self.assertEqual(record['baselines']['units'][unit]['state'], 'EXPIRED' if days > 80 else 'VALID')
                    verdict = record['verdict']
                    self.assertEqual(verdict['structural_cleared'], [])                                              # the pair is armed, never stale
                    self.assertNotIn('cleared', out)
                    self.assertNotIn('remove the pair', out)
                    if days > 80:
                        self.assertEqual(verdict['baselines_expired'],
                                         [{'unit': unit, 'release': self.RELEASES[unit][0], 'baseline_age_days': days, 'max_age_days': 80}])
                        self.assertIn(f'::warning::baseline evidence EXPIRED', out)
                        self.assertIn(f'{unit} {days}d (limit 80d)', out)
                    else:
                        self.assertEqual(verdict['baselines_expired'], [])
                    if 70 <= days <= 80:
                        self.assertEqual(verdict['baselines_aging'], [{'unit': unit, 'baseline_age_days': days, 'source': 'EVIDENCE', 'expires_in_days': 80 - days}])
                        self.assertIn(f'{unit} {days}d, {80 - days}d left', out)
                    else:
                        self.assertEqual(verdict['baselines_aging'], [])

    def test_the_entry_of_a_unit_decided_by_a_readable_record_is_not_listed_and_its_pair_is_still_armed(self):
        """A readable COMPLETE record wins over the evidence: the entry is not what decided the unit, so its age is not said. The standing pair is still
        needed (the record expires too), so it is never reported as stale."""
        baselines = {'state': 'OK', 'effective_max_age_days': 80, 'units': {'a': {'state': 'EXPIRED', 'release': 'r1-a1', 'age_days': 90},
                                                                            'b': {'state': 'EXPIRED', 'release': 'r2-a1', 'age_days': 90}}}
        record_baseline = {'run_id': 7, 'window': 'w', 'build_sha': OLD, 'basis': {}}
        units = [{'unit': 'a', 'decision': 'NO_CHANGE', 'code': 'NO_CHANGE', 'baseline': record_baseline},
                 {'unit': 'b', 'decision': 'DEFERRED', 'code': 'CYCLE_IN_FLIGHT', 'data': {'run': 1}}]
        table = frozenset({('a', 'BASELINE_EXPIRED'), ('b', 'BASELINE_EXPIRED')})
        verdict = schedule.Evaluation._verdict(units, [], table, True, baselines)
        self.assertEqual(verdict['baselines_expired'], [{'unit': 'b', 'release': 'r2-a1', 'baseline_age_days': 90, 'max_age_days': 80}])
        self.assertEqual(verdict['structural_cleared'], [])
        without = schedule.Evaluation._verdict(units, [], table, True, {'state': 'NOT_READ'})       # no entry read: nothing to arm, as before
        self.assertEqual((without['baselines_expired'], [item['unit'] for item in without['structural_cleared']]), ([], ['a', 'b']))


def necessity_url(which):
    return {'microsoft': 'https://builds.dotnet.microsoft.com/dotnet/release-metadata/10.0/releases.json',
            'github': 'https://raw.githubusercontent.com/dotnet/core/main/release-notes/10.0/releases.json'}[which]


def schedule_reads(unit):
    second = unit['necessity']
    return list(second['wolfi']['reads']) + [read for item in second['upstream'] for read in item['reads']]


@contextlib.contextmanager
def grown_catalog(count, table=True, policy=True):
    """A catalog of ``count`` units: the first of the real catalog, then synthetic families (``famN``, with the recipes of python3-13),
    and the ``local`` of an evaluation of it: the policy and the structural table of this checkout, completed for the synthetic units
    (``policy`` and ``table`` say whether). Yields ``(units, ask, local)``; the recipes the route gate reads are a temporary copy."""
    real = list(UNITS)[:count]
    synthetic = [f'fam{number}' for number in range(count - len(real))]
    units = real + synthetic
    with tempfile.TemporaryDirectory() as folder:
        pipeline = Path(folder) / 'pipeline'
        shutil.copytree(ROOT / 'pipeline/frameworks', pipeline / 'frameworks')
        shutil.copytree(ROOT / 'pipeline/melange', pipeline / 'melange')
        for unit in synthetic:
            for suffix in ('', '-dev'):
                shutil.copy(ROOT / f'pipeline/frameworks/python3-13{suffix}.yaml', pipeline / f'frameworks/{unit}{suffix}.yaml')
        base = real_reader()

        def read(path):
            data = base(path)
            if path == POLICY and policy:
                document = json.loads(data)
                document['units'] = [item for item in document['units'] if item['unit'] in units] + [
                    {'unit': unit, 'members': [unit, unit + '-dev']} for unit in synthetic]
                return json.dumps(document).encode('utf-8')
            if path == schedule.STRUCTURAL_PATH:
                document = json.loads(data)
                if table:
                    document['pairs'] += [{'unit': unit, 'code': 'NO_BASELINE', 'reason': 'a synthetic family'} for unit in synthetic]
                    document['pairs'].sort(key=lambda pair: (pair['unit'], pair['code']))
                return json.dumps(document).encode('utf-8')
            return data
        with unittest.mock.patch.object(schedule.route, 'PIPELINE', pipeline):
            yield units, make_ask(tuple((unit, (unit, unit + '-dev')) for unit in units)), (read, schedule.facts._lister(ROOT))


class ScheduledSelectionTests(unittest.TestCase):
    expected = {'sha': HEAD, 'run_id': int(RUN), 'attempt': 1, 'now': NOW + 10}
    limits = {'max_active_units': 1, 'max_requests': 400}

    def route_record(self, *, wolfi=False):
        sim = SecondSourceTests().route_sim('dotnet10')
        source = Source(newer={'xz': '5.8.5-r0'} if wolfi else {}, dotnet='10.0.17')
        return evaluate(sim, ('dotnet10',), params=self.limits, source=source)

    def test_cycle_and_pin_use_separate_reconstructed_keys(self):
        for wolfi in (False, True):
            with self.subTest(wolfi=wolfi):
                record = self.route_record(wolfi=wolfi)
                row = record['units'][0]
                pin = {'unit': row['unit'], 'key': row['pin_update']['dedup_key'], 'pins': row['pin_update']['packages']}
                selected = schedule.scheduled_selection(record, **self.expected)
                self.assertEqual(schedule.scheduled_pin_requests(record, **self.expected), [pin])
                if wolfi:
                    self.assertEqual(selected, {'action': 'CYCLE', 'unit': row['unit'], 'key': row['dedup_key'], 'window': row['window']})
                    self.assertNotEqual(selected['key'], pin['key'])
                else:
                    self.assertEqual(selected, {'action': 'PIN_UPDATE_REQUEST', 'window': None, **pin})

    def test_expiry_of_a_protected_sbom_is_checked_again_before_effects(self):
        entry = RepositoryBaselineTests().entries()['entries']['java21']
        edge = entry['completed'] + 81 * 86400
        row, _ = RepositoryBaselineTests().retained_build('java21', now=edge - 30)
        detail = {'state': 'OK', 'effective_max_age_days': 80, 'units': {'java21': {'state': 'USED', 'release': entry['release']}}}
        protected = {'entries': {'java21': entry}, 'max_age_days': 80}
        schedule._bound_inventory(row, detail, protected, edge - 1)
        with self.assertRaisesRegex(ValueError, 'retained build SBOM'):
            schedule._bound_inventory(row, detail, protected, edge)

    def test_official_reads_signer_and_declared_route_must_agree_for_pin_requests(self):
        microsoft = self.route_record()
        node = evaluate(SecondSourceTests().pin_and_cycle_sim(), ('nodejs22', 'python3-13'), params=self.limits,
                        source=Source(newer={'xz': '5.8.5-r0'}, node='22.24.0'))
        cases = ((microsoft, ['units', 0, 'necessity', 'upstream', 0, 'reads'], []),
                 (microsoft, ['units', 0, 'necessity', 'upstream', 0, 'verification'], 'UNVERIFIED'),
                 (microsoft, ['units', 0, 'necessity', 'upstream', 1, 'reads', 0, 'source'], 'https://example.org/releases'),
                 (microsoft, ['units', 0, 'necessity', 'upstream', 0, 'reads', 1, 'sha256'], 'bad digest'),
                 (microsoft, ['units', 0, 'necessity', 'upstream', 0, 'reads', 0, 'read_at'], stamp(NOW - 1)),
                 (microsoft, ['origins', 'evidence', 'units', 'dotnet10', 'versions', 'factory-aspnet-10'], '10.0.1'),
                 (node, ['units', 0, 'necessity', 'upstream', 0, 'verified_signer'], 'C' * 40),
                 (node, ['units', 0, 'necessity', 'upstream', 0, 'reads', 1, 'bytes'], 0),
                 (node, ['units', 0, 'route', 'origin'], 'wolfi'),
                 (node, ['origins', 'declaration', 'units', 'nodejs22', 'packages'], []))
        for original, path, value in cases:
            record = copy.deepcopy(original)
            item = record
            for part in path[:-1]:
                item = item[part]
            item[path[-1]] = value
            for consumer in (schedule.scheduled_selection, schedule.scheduled_pin_requests):
                with self.subTest(path=path, consumer=consumer.__name__), self.assertRaises(ValueError):
                    consumer(record, **self.expected)

    def test_evidence_sbom_cannot_be_swapped_between_two_catalog_releases(self):
        case = RepositoryBaselineTests()
        protected = case.entries()
        entry = protected['entries']['nodejs24']
        now = entry['completed'] + 3600
        record = evaluate(Sim().only(), ('nodejs24',), local=(tree_reader(), schedule.facts._lister(ROOT)),
                          source=case.index_source(entry, now), now=now)
        row = record['units'][0]
        schedule._bound_inventory(row, record['baselines'], protected, now)
        _, row['necessity']['baseline_sbom'] = schedule.Evaluation.evidence_packages(protected['entries']['go1-26'])
        with self.assertRaisesRegex(ValueError, 'SBOM or independent read'):
            schedule._bound_inventory(row, record['baselines'], protected, now)

    def test_out_of_support_action_yields_the_only_slot_to_a_healthy_unit(self):
        sim = GateTests().eligible()
        run = 45299999998
        record = derived(REAL['records']['45295882505'], run, unit='go1-25', build_sha=OLD)
        sim.add_run(run, 'go1-25', OLD, record, conclusion='success', created=NOW - 10 * 86400)
        framework = 'pipeline/frameworks/go1-25.yaml'
        sim.contents[OLD, framework] = (ROOT / framework).read_bytes() + b'# older'
        record = evaluate(sim, ('go1-25', 'python3-13'), sha=NEW, params=self.limits)
        self.assertEqual(unit_of(record, 'go1-25')['code'], 'SUPPORT_DECISION_PENDING')
        self.assertEqual(record['verdict']['eligible'], ['python3-13'])
        self.assertEqual(record['budget']['active_units']['selected'], 1)

    def test_a_pin_for_another_unit_is_kept_and_a_quiet_verdict_has_no_action(self):
        record = evaluate(SecondSourceTests().pin_and_cycle_sim(), ('nodejs22', 'python3-13'), params=self.limits,
                          source=Source(newer={'xz': '5.8.5-r0'}, node='22.24.0'))
        self.assertEqual(schedule.scheduled_selection(record, **self.expected)['unit'], 'python3-13')
        self.assertEqual([p['unit'] for p in schedule.scheduled_pin_requests(record, **self.expected)], ['nodejs22'])
        record = evaluate(Sim(), ('python3-13',), params=self.limits)
        self.assertIsNone(schedule.scheduled_selection(record, **self.expected))
        self.assertEqual(schedule.scheduled_pin_requests(record, **self.expected), [])

    def test_both_consumers_refuse_another_attempt_stale_identity_or_inconsistent_evidence(self):
        original = self.route_record(wolfi=True)
        changes = [
            (('evaluation', 'sha'), OLD), (('evaluation', 'run_id'), str(int(RUN) + 1)), (('evaluation', 'attempt'), '2'),
            (('evaluation', 'window', 'id'), stamp(NOW)), (('trigger', 'cron'), schedule.SCHEDULE_CRONS[0]),
            (('repository',), 'elsewhere'), (('verdict', 'decision'), 'HOLD'), (('verdict', 'eligible'), []),
            (('verdict', 'pin_updates'), []), (('gates', 'ci', 'state'), 'HOLD'), (('gates', 'develop', 'head'), NEW),
            (('budget', 'requests', 'made'), 401), (('budget', 'active_units', 'selected'), 2), (('writes', 'performed'), True),
            (('units', 0, 'unit'), 'uncatalogued'), (('units', 0, 'code'), 'NO_CHANGE'),
            (('units', 0, 'basis', 'components'), 'x'), (('units', 0, 'dedup_key'), 'a' * 64),
            (('units', 0, 'version'), 'b' * 64), (('units', 0, 'window'), stamp(NOW)),
            (('units', 0, 'pin_update', 'packages', 0, 'available'), '10.0.999'),
            (('units', 0, 'necessity', 'upstream', 0, 'newer'), False),
            (('units', 0, 'necessity', 'wolfi', 'reads', 0, 'signature'), 'UNVERIFIED'),
            (('units', 0, 'necessity', 'wolfi', 'reads', 1, 'newest_package_built_at'), stamp(NOW - 8 * 86400)),
        ]
        for consumer in (schedule.scheduled_selection, schedule.scheduled_pin_requests):
            for path, value in changes:
                with self.subTest(consumer=consumer.__name__, path=path), self.assertRaises(ValueError):
                    item = record = copy.deepcopy(original)
                    for part in path[:-1]:
                        item = item[part]
                    item[path[-1]] = value
                    consumer(record, **self.expected)
            for now in (NOW - 1, NOW + schedule.DECISION_MAX_AGE_MINUTES * 60, NOW + 86400):
                with self.subTest(now=now), self.assertRaises(ValueError):
                    consumer(original, **dict(self.expected, now=now))


class CatalogGrowthTests(unittest.TestCase):
    """The catalog grows (D60 section 4: twelve units per evaluation, and a new family later): a new unit must not break the suite,
    and what it needs (a pair of the structural table, a row of the policy, a recipe) is told here once, by name."""

    def evaluate_grown(self, count, **kwargs):
        with grown_catalog(count, **{name: kwargs.pop(name) for name in ('table', 'policy') if name in kwargs}) as (units, asking, local):
            record = evaluation(Sim(), (), ask_=asking, local=local, **kwargs).run()
        return units, record

    def test_a_catalog_of_ten_eleven_and_twelve_units_is_evaluated_as_usual(self):
        for count in (10, 11, 12):
            with self.subTest(units=count):
                units, record = self.evaluate_grown(count)
                self.assertEqual([item['unit'] for item in record['units']], units)
                self.assertEqual(record['budget']['units'], {'requested': count, 'limit': 12})
                self.assertNotIn('BUDGET_UNITS', {item['code'] for item in record['units']})
                self.assertEqual(record['verdict']['indeterminate'], [])                  # nothing undetermined
                self.assertIn(record['verdict']['decision'], ('STRUCTURAL_ONLY', 'NO_CHANGE'))
                for unit in units[len(UNITS):]:                                         # a synthetic family: no cycle, no baseline
                    self.assertEqual((unit_of(record, unit)['decision'], unit_of(record, unit)['code']), ('HOLD', 'NO_BASELINE'))

    def test_thirteen_units_are_over_the_limit_and_nothing_is_decided(self):
        units, record = self.evaluate_grown(13)
        self.assertEqual(len(units), 13)
        self.assertEqual(record['verdict']['decision'], 'HOLD')
        self.assertEqual({item['code'] for item in record['units']}, {'BUDGET_UNITS'})
        self.assertEqual(record['gates']['stop']['code'], 'BUDGET_UNITS')
        self.assertEqual((record['gates']['stop']['requested'], record['gates']['stop']['limit']), (13, 12))
        self.assertEqual(record['budget']['requests']['made'], 0)                         # it stops before the first read of the service
        _, wider = self.evaluate_grown(13, params={'max_units': 13})                     # the limit is a parameter, not a fixture
        self.assertNotIn('BUDGET_UNITS', {item['code'] for item in wider['units']})

    def test_a_new_unit_the_table_does_not_list_is_the_declared_undetermined_code(self):
        count = len(UNITS) + 1                       # one family more than the catalog has, whatever the catalog is today
        units, record = self.evaluate_grown(count, table=False, params={'max_units': 16})
        new = units[-1]
        self.assertEqual(record['verdict']['decision'], 'HOLD')
        self.assertEqual([(item['unit'], item['code'], item['pair_code']) for item in record['verdict']['indeterminate']],
                         [(new, 'STRUCTURAL_PAIR_UNKNOWN', 'NO_BASELINE')])
        self.assertEqual(unit_of(record, new)['code'], 'NO_BASELINE')                    # the unit keeps its fact; the pair is what is missing

    def test_a_new_unit_the_policy_does_not_list_is_held_with_its_own_code(self):
        units, record = self.evaluate_grown(len(UNITS) + 1, policy=False, params={'max_units': 16})
        self.assertEqual(unit_of(record, units[-1])['code'], 'UNIT_NOT_IN_POLICY')
        self.assertEqual(record['verdict']['decision'], 'HOLD')

    def test_a_new_family_does_not_change_the_default_helper_of_the_other_tests(self):
        # The default ``local`` of the tests completes the table for a catalog unit it does not list, so a new family does not turn
        # every whole-catalog test red; that the repository table must list it is said by the next test, once.
        with grown_catalog(len(UNITS) + 1, table=False) as (units, asking, local):
            read = repository_local(units)[0]
            record = evaluation(Sim(), (), ask_=asking, local=(lambda path: read(path) if path == schedule.STRUCTURAL_PATH
                                                                else local[0](path), local[1]), params={'max_units': 16}).run()
        self.assertEqual(record['verdict']['indeterminate'], [])
        self.assertEqual(unit_of(record, units[-1])['code'], 'NO_BASELINE')

    def test_the_repository_lists_every_unit_of_the_catalog_where_the_evaluator_needs_it(self):
        base = real_reader()
        table = {pair['unit'] for pair in json.loads(base(schedule.STRUCTURAL_PATH))['pairs']}
        policy = {item['unit'] for item in json.loads(base(POLICY))['units']}
        missing_pairs = [unit for unit in UNITS if unit not in table and unit not in REAL_BASELINED]
        self.assertEqual(missing_pairs, [], f'add a NO_BASELINE pair for {missing_pairs} to {schedule.STRUCTURAL_PATH} (the unit has no cycle yet)')
        self.assertEqual([unit for unit in UNITS if unit not in policy], [],
                         f'the unit is not in {POLICY}: the evaluator holds it (UNIT_NOT_IN_POLICY)')
        self.assertLessEqual(len(UNITS), schedule.SCHEDULE_AUTHORIZED['max_units'],
                             'the catalog has more units than an evaluation may take: the Owner authorizes the limit (D58, D60 section 4)')
        for unit in UNITS:
            for member in (unit, unit + '-dev'):
                self.assertTrue((ROOT / f'pipeline/frameworks/{member}.yaml').is_file(), f'no recipe for {member}: the route gate refuses it')

    def test_the_tests_name_no_unit_of_the_catalog_where_a_unit_is_chosen_from_it(self):
        self.assertEqual(UNITS, tuple(unit.runtime for unit in canonical_units()))
        self.assertEqual(tuple(unit for unit, _ in CATALOG), UNITS)
        self.assertEqual(len(UNITS), len(set(UNITS)))
        for unit, members in CATALOG:
            self.assertEqual(members, (unit, unit + '-dev'))


class ConsumedCycleAllocationTests(unittest.TestCase):
    units = ('dotnet10', 'python3-13')
    child = 47467674131

    def scenario(self):
        sim = GateTests().eligible()
        baseline = derived(REAL['records']['45295882505'], 45299999997, unit='dotnet10', build_sha=NEW, source_sha=NEW)
        sim.add_run(45299999997, 'dotnet10', NEW, baseline, conclusion='success', created=NOW - 86400)
        return sim

    def decide_all(self, sim, **limits):
        return evaluate(sim, self.units, sha=NEW, params={'max_active_units': 1, 'max_requests': 400, **limits},
                        source=Source(newer={'xz': '5.8.5-r0'}))

    def refusal(self, sim, key, *, child=None, unit='dotnet10'):
        child = self.child if child is None else child
        token = f'r47467519754-a1.15909458076.{"a" * 64}.{key}'
        document = derived(REAL['records']['45295882505'], child, unit=unit, source_sha=NEW,
                           window=runner.cycle_window(str(child)), outcome='HOLD')
        document['cycle'].pop('runner_sha', None)
        document.pop('resumed_from', None)
        document['continuity'].update(build_sha=None, advances=[])
        document.update(stages=[], decisions=[], finops={'preflights': [], 'measurement': None, 'alert': None},
                        hold={'stage': 'schedule', 'code': 'GOVERNED_ADMISSION_REFUSED',
                              'cause': 'SCHEDULE_DESTINATION_NOT_FREE', 'decision': token, 'dispatches': 0,
                              'detail': 'governed admission refused before the first effect'})
        row = sim.add_run(child, unit, NEW, document, created=NOW - 30)
        row['display_title'] += ' decision ' + token
        return token

    def test_the_confirmed_dotnet_refusal_leaves_the_slot_to_the_next_natural_candidate(self):
        sim = self.scenario()
        initial = self.decide_all(sim)
        self.assertEqual(initial['verdict']['eligible'], ['dotnet10'])
        unit = unit_of(initial, 'dotnet10')
        self.assertEqual(unit['reasons'], ['WOLFI_CHANGED'])
        key, window = unit['dedup_key'], unit['window']
        token = self.refusal(sim, key)
        with unittest.mock.patch.object(runner, 'historical_schedule_intent') as proof:
            record = self.decide_all(sim)
        proof.assert_called_once()
        self.assertEqual(proof.call_args.args[2:], (token, NEW, ['dotnet10'], self.child, 1))
        self.assertEqual(proof.call_args.kwargs, {'conclusion': 'failure'})
        deferred = unit_of(record, 'dotnet10')
        self.assertEqual((deferred['decision'], deferred['code'], deferred['dedup_key']), ('DEFERRED', 'KEY_CONSUMED_TODAY', None))
        self.assertEqual(deferred['data']['consumed'], {'run': self.child, 'attempt': 1, 'key': key, 'window': window})
        self.assertEqual((record['verdict']['eligible'], record['verdict']['indeterminate']), (['python3-13'], []))
        self.assertEqual(record['budget']['active_units'], {'selected': 1, 'limit': 1})
        self.assertEqual(record['budget']['cycle_runs_per_day']['count'], initial['budget']['cycle_runs_per_day']['count'] + 1)
        self.assertEqual(record['writes'], {'performed': False, 'dispatches': 0})
        self.assertEqual(sim.method_names(), {'GET'})
        self.assertEqual(schedule.scheduled_selection(record, sha=NEW, run_id=int(RUN), attempt=1, now=NOW)['unit'],
                         'python3-13')
        cli = CommandLineTests()
        with tempfile.TemporaryDirectory() as folder, unittest.mock.patch.object(schedule.Evaluation, 'run', return_value=record):
            code, output, _, _ = cli.run_main(cli.arguments(folder, sha=NEW, units=' '.join(self.units)),
                                             environ=dict(ENVIRON, GITHUB_SHA=NEW))
        self.assertEqual(code, 0)
        self.assertIn('the cycle key was already consumed today: dotnet10', output)
        self.assertNotIn('a run is in flight', output)

    REAL_UNAUTHORIZED = Path(__file__).parent / 'fixtures' / 'cycle_record_not_authorized_dotnet10_47595426890.json'

    def unauthorized(self, sim, key, *, change=None, child=None):
        """The terminal of the child 47595426890 of 06/12 01:54Z (#179), as the real record was read (``fixtures/``), moved to the run, the
        commit and the key of this scenario: the destination was not free right before the dispatch of the build, nothing was sent."""
        child = self.child if child is None else child
        token = f'r47467519754-a1.15909458076.{"a" * 64}.{key}'
        document = json.loads(self.REAL_UNAUTHORIZED.read_text())
        document['cycle'].update(run_id=str(child), op_id=f'op-cycle-r{child}-a1', source_sha=NEW,
                                 window=runner.cycle_window(str(child)))
        document['continuity']['initial_sha'] = NEW
        document['schedule_decision'].update(decision=token, key=key, sha=NEW)
        for entry in document['stages']:
            entry['sha'] = NEW
        self.intent = copy.deepcopy(document['schedule_decision'])          # what the parent's receipt authenticates
        if change is not None:
            change(document)
        row = sim.add_run(child, 'dotnet10', NEW, document, created=NOW - 30)
        row['display_title'] += ' decision ' + token
        return token

    def test_the_real_terminal_that_was_not_authorized_before_the_dispatch_is_a_refusal_and_the_evaluation_goes_on(self):
        """#179, the evaluation of 06/12 03:13Z: the child of the slot read the destination again right before the dispatch and stopped with
        ``NOT_AUTHORIZED`` and nothing sent; as an open hold it stopped every evaluation after it (``UNIT_OPEN_HOLD``)."""
        real = json.loads(self.REAL_UNAUTHORIZED.read_text())
        self.assertEqual((real['hold']['code'], real['hold']['stage'], real['hold']['cause']),
                         ('NOT_AUTHORIZED', 'build', 'SCHEDULE_DESTINATION_NOT_FREE'))
        self.assertEqual([(e['run_id'], e['dispatch_outcome']) for e in real['stages']], [(None, 'NOT_AUTHORIZED')])
        sim = self.scenario()
        key = unit_of(self.decide_all(sim), 'dotnet10')['dedup_key']
        token = self.unauthorized(sim, key)
        with unittest.mock.patch.object(runner, 'historical_schedule_intent', return_value=(None, self.intent)) as proof:
            record = self.decide_all(sim)
        proof.assert_called()
        self.assertEqual(proof.call_args.args[2:], (token, NEW, ['dotnet10'], self.child, 1))
        self.assertEqual(proof.call_args.kwargs, {'conclusion': 'failure'})
        deferred = unit_of(record, 'dotnet10')
        self.assertEqual((deferred['decision'], deferred['code']), ('DEFERRED', 'KEY_CONSUMED_TODAY'))
        self.assertEqual((record['verdict']['eligible'], record['verdict']['holds'], record['verdict']['indeterminate']),
                         (['python3-13'], [], []))
        self.assertEqual(record['writes'], {'performed': False, 'dispatches': 0})

    def test_a_terminal_with_a_run_an_outcome_that_may_have_been_sent_or_no_receipt_stays_an_open_hold(self):
        sent = {'attempt': 1, 'conclusion': 'success', 'run_id': 45299999001, 'dispatch_outcome': 'DISPATCHED',
                'url': runner.run_url(runner.REPOSITORY, 45299999001)}
        cases = (('a stage with a run', lambda d: d['stages'].insert(0, dict(d['stages'][0], **sent, stage='build'))),
                 ('the outcome may have reached the service', lambda d: d['stages'][0].update(dispatch_outcome='UNKNOWN')),
                 ('rejected', lambda d: d['stages'][0].update(dispatch_outcome='REJECTED')),
                 ('a conclusion without a run', lambda d: d['stages'][0].update(conclusion='failure')),
                 ('a run with no conclusion', lambda d: d['stages'][0].update(run_id=45299999001, attempt=1,
                                                                             url=runner.run_url(runner.REPOSITORY, 45299999001))),
                 ('a build sha', lambda d: d['continuity'].update(build_sha=NEW)),
                 ('another code', lambda d: d['hold'].update(code='AMBIGUOUS')),
                 ('the hold is at another stage', lambda d: d['hold'].update(stage='sign')),
                 ('no stage entry', lambda d: d.update(stages=[])),
                 ('the title token is not the decision', lambda d: d['schedule_decision'].update(decision='x' * 40)),
                 ('a resume', lambda d: d.update(resumed_from={'input': '45299999001', 'run_id': None, 'attempt': None,
                                                              'chain': [], 'summary': None})),
                 ('earlier attempts of the stage that ran', lambda d: d['stages'][0].update(
                     retried_runs=[{'run_id': 45299999002, 'attempt': 1, 'conclusion': 'failure'}])),
                 ('an inherited stage', lambda d: d['stages'][0].update(origin='INHERITED')),
                 ('a decision without its key, commit, unit, window and workflow',
                  lambda d: d.update(schedule_decision={'decision': d['schedule_decision']['decision']})),
                 ('a decision of another unit', lambda d: d['schedule_decision'].update(unit='python3-13')),
                 ('a decision of another commit', lambda d: d['schedule_decision'].update(sha=HEAD)),
                 ('a decision of another window', lambda d: d['schedule_decision'].update(window='2026-12-05T00:00:00Z')),
                 ('a decision of another key', lambda d: d['schedule_decision'].update(key='e' * 64)),
                 ('no continuity', lambda d: d.pop('continuity')),
                 ('a continuity of another start', lambda d: d['continuity'].update(initial_sha=HEAD)),
                 ('only a later stage', lambda d: d['stages'][0].update(stage='register', workflow='release-register-dev.yml')
                  or d['hold'].update(stage='register')),
                 ('the build entry twice', lambda d: d['stages'].append(dict(d['stages'][0]))),
                 ('a stage of another commit', lambda d: d['stages'][0].update(sha=HEAD)),
                 ('a stage of another unit', lambda d: d['stages'][0].update(units=['python3-13'])),
                 ('a stage with no commit', lambda d: d['stages'][0].pop('sha')),
                 ('the hold names other units', lambda d: d['hold'].update(units=['python3-13'])),
                 ('a DEV result', lambda d: d.update(dev_result={'units': ['dotnet10']})),
                 ('an advance of the head', lambda d: d['continuity'].update(advances=[{'sha': NEW}])),
                 ('the commit of the record is another', lambda d: d['cycle'].update(source_sha=HEAD)))
        for name, change in cases:
            with self.subTest(name):
                sim = self.scenario()
                key = unit_of(self.decide_all(sim), 'dotnet10')['dedup_key']
                self.unauthorized(sim, key, change=change)
                with unittest.mock.patch.object(runner, 'historical_schedule_intent', return_value=(None, self.intent)):
                    record = self.decide_all(sim)
                held = unit_of(record, 'dotnet10')
                self.assertEqual(held['decision'], 'HOLD')
                self.assertIn(held['code'], ('UNIT_OPEN_HOLD', 'CYCLE_RECORD_INVALID'))
                self.assertNotEqual(unit_of(record, 'dotnet10')['code'], 'KEY_CONSUMED_TODAY')
                self.assertTrue(record['verdict']['holds'] or record['verdict']['indeterminate'] or
                                unit_of(record, 'dotnet10')['decision'] != 'DEFERRED')
        sim = self.scenario()                                                        # the parent receipt does not confirm the child
        self.unauthorized(sim, unit_of(self.decide_all(sim), 'dotnet10')['dedup_key'])
        with unittest.mock.patch.object(runner, 'historical_schedule_intent', side_effect=runner.Hold('SCHEDULE_ARTIFACT_ABSENT', 'none')):
            record = self.decide_all(sim)
        self.assertNotEqual(unit_of(record, 'dotnet10')['code'], 'KEY_CONSUMED_TODAY')

    def test_the_key_history_accepts_only_the_two_codes_of_a_refusal_before_the_dispatch(self):
        """A refused resume is a REFUSAL of its own code; the child that consumed the key of the day is one of the two admitted codes."""
        sim = self.scenario()
        key = unit_of(self.decide_all(sim), 'dotnet10')['dedup_key']
        self.refusal(sim, key)
        sim.records[self.child]['hold'] = {'stage': 'resume', 'code': 'RESUME_EXISTS', 'units': None, 'expected_title': None,
                                           'observed_title': None, 'detail': 'x', 'evidence': None}
        sim.records[self.child]['stages'] = []
        with unittest.mock.patch.object(runner, 'historical_schedule_intent'):
            record = self.decide_all(sim)
        self.assertEqual(record['verdict']['decision'], 'HOLD')
        self.assertEqual(record['gates']['stop']['code'], 'CYCLE_KEY_HISTORY_NOT_READ')

    def test_a_refusal_for_a_different_key_leaves_the_slot_free_for_dotnet(self):
        sim = self.scenario()
        self.refusal(sim, 'f' * 64)
        with unittest.mock.patch.object(runner, 'historical_schedule_intent'):
            record = self.decide_all(sim)
        self.assertEqual(record['verdict']['eligible'], ['dotnet10'])
        self.assertEqual(unit_of(record, 'python3-13')['code'], 'BUDGET_ACTIVE_UNITS')

    def test_a_terminal_or_its_parent_receipt_cannot_be_assumed_read(self):
        for missing in ('terminal', 'parent receipt'):
            with self.subTest(missing=missing):
                sim = self.scenario()
                self.refusal(sim, unit_of(self.decide_all(sim), 'dotnet10')['dedup_key'])
                if missing == 'terminal':
                    sim.answers.append((f'/runs/{self.child}/artifacts', (500, None)))
                with unittest.mock.patch.object(runner, 'historical_schedule_intent',
                                                side_effect=runner.Hold('SCHEDULE_ARTIFACT_ABSENT', missing)):
                    record = self.decide_all(sim)
                self.assertEqual(record['verdict']['decision'], 'HOLD')
                self.assertEqual(record['verdict']['eligible_not_actionable'], ['python3-13'])
                with self.assertRaises(ValueError):
                    schedule.scheduled_selection(record, sha=NEW, run_id=int(RUN), attempt=1, now=NOW)
                self.assertEqual(unit_of(record, 'dotnet10')['code'],
                                 'CYCLE_RECORD_NOT_READ' if missing == 'terminal' else 'UNIT_OPEN_HOLD')

    def test_more_than_one_child_for_the_same_key_holds_the_evaluation(self):
        for unit in self.units:
            with self.subTest(second_child_unit=unit):
                sim = self.scenario()
                key = unit_of(self.decide_all(sim), 'dotnet10')['dedup_key']
                self.refusal(sim, key)
                self.refusal(sim, key, child=self.child + 1, unit=unit)
                with unittest.mock.patch.object(runner, 'historical_schedule_intent'):
                    record = self.decide_all(sim)
                self.assertEqual(record['verdict']['decision'], 'HOLD')
                self.assertEqual(record['verdict']['eligible'], [])
                self.assertEqual(record['gates']['stop']['code'], 'CYCLE_KEY_HISTORY_NOT_READ')

    def test_a_fresh_proof_charges_the_artifact_download_to_the_same_budget(self):
        sim = self.scenario()
        key = unit_of(self.decide_all(sim), 'dotnet10')['dedup_key']
        self.refusal(sim, key)
        sim.records[self.child]['hold']['cause'] = 'GOVERNED_PREFLIGHT_FOUNDATION'
        artifact = 15909458076
        sim.zips[artifact] = b'parent archive'

        def reconcile(reader, fetcher, *identity, **expected):
            self.assertEqual(fetcher.artifact_zip(R, artifact), b'parent archive')

        with unittest.mock.patch.object(runner, 'historical_schedule_intent', side_effect=reconcile):
            full = self.decide_all(sim)
            limit = full['budget']['requests']['made'] - 1
            reads = sim.calls.count(('GET', f'/artifacts/{artifact}/zip', {}))
            cut = self.decide_all(sim, max_requests=limit)
        self.assertEqual(full['verdict']['eligible'], ['python3-13'])
        self.assertEqual((cut['verdict']['decision'], cut['gates']['stop']['code']), ('HOLD', 'BUDGET_REQUESTS'))
        self.assertLessEqual(cut['budget']['requests']['made'], limit)
        self.assertEqual(sim.calls.count(('GET', f'/artifacts/{artifact}/zip', {})), reads)


# The workflow at the commit of a run of the version before the second opportunity: its evaluation job has no admission step.
BEFORE_WORKFLOW = b"jobs:\n  evaluate:\n    name: Evaluate the cycle schedule\n    steps:\n      - name: Evaluate the schedule\n"


def schedule_run(run_id, created, attempt=1, status='in_progress', event='schedule', path='.github/workflows/cycle-schedule.yml',
                 sha=HEAD, conclusion=None, branch='develop'):
    """The body of GET /actions/runs/{id} of a run of the scheduler."""
    return {'id': run_id, 'run_attempt': attempt, 'path': path, 'event': event, 'status': status, 'conclusion': conclusion,
            'head_branch': branch, 'head_sha': sha, 'display_title': f'cycle schedule {event} evaluate at {sha}',
            'created_at': stamp(created), 'run_started_at': stamp(created), 'repository': {'full_name': R}}


class SlotAdmissionTests(unittest.TestCase):
    """Two opportunities of the GitHub schedule for each of the twelve logical slots, and at most one admitted evaluation per
    slot (Owner decision #179/7429412689, INICIO 7431418468): the slot identity, the admission before the catalog, the
    duplicate, the HOLDs, the second read of the admission by the evaluation, the decision the dispatch accepts and the
    receipts recorded before the second opportunity."""

    CRON, SECOND = ScheduleTriggerTests.CRON, ScheduleTriggerTests.SECOND
    at = staticmethod(ScheduleTriggerTests.at)
    SLOT = 'cycle-schedule-admission-20261124T1017Z'

    def environ(self, cron=None, attempt='1', **changes):
        return dict(ENVIRON, GITHUB_EVENT_NAME='schedule', SCHEDULE_CRON=cron or self.CRON, GITHUB_RUN_ATTEMPT=attempt, **changes)

    def admit(self, sim, now, cron=None, attempt='1', environ=None):
        """``schedule.main admit``: (exit, the receipt or None, the decision record or None, the outputs, stderr)."""
        with tempfile.TemporaryDirectory() as folder:
            out, records, outputs = Path(folder) / 'out', Path(folder) / 'records', Path(folder) / 'outputs'
            env = environ or self.environ(cron, attempt, GITHUB_OUTPUT=str(outputs))
            err = io.StringIO()
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
                code = main_with_source(['admit', '--sha', HEAD, '--out-dir', str(out), '--record-dir', str(records)],
                                        environ=env, reader=sim, fetcher=sim, ask=ask, clock=lambda: now)
            receipt = next((json.loads(path.read_text(encoding='utf-8')) for path in sorted(out.glob('*.json'))), None) \
                if out.exists() else None
            if out.exists():
                self.assertLessEqual(len(list(out.iterdir())), 1)
            decision = records / 'cycle-schedule-decision.json'
            record = json.loads(decision.read_text(encoding='utf-8')) if decision.exists() else None
            told = dict(line.split('=', 1) for line in outputs.read_text(encoding='utf-8').splitlines()) if outputs.exists() else {}
        return code, receipt, record, told, err.getvalue()

    def own(self, sim, created, attempt=1, **changes):
        sim.runs[int(RUN)] = schedule_run(int(RUN), created, attempt=attempt, **changes)

    # -- the slot
    def test_both_opportunities_answer_the_logical_slot_of_their_even_hour(self):
        self.assertEqual(schedule.SCHEDULE_CRONS, (self.CRON, self.SECOND))
        for hour in range(0, 24, 2):
            slot = self.at(hour, 17)
            for cron, first in ((self.CRON, slot), (self.SECOND, slot + 900)):
                with self.subTest(hour=hour, cron=cron):
                    self.assertEqual(schedule.logical_slot(cron, first), slot)
                    self.assertEqual(schedule.logical_slot(cron, first + 7199), slot)
                    self.assertEqual(schedule.logical_slot(cron, first - 1), slot - 7200)
                    self.assertEqual(schedule.slot_of({'event': 'schedule', 'cron': cron}, first + 60), slot)
        self.assertIsNone(schedule.slot_of({'event': 'workflow_dispatch', 'cron': None}, NOW))
        self.assertEqual(schedule.slots_between(self.at(0), self.at(0, day=1)), 12)       # 24 opportunities, 12 slots
        self.assertEqual((schedule.slot_key(self.at(10, 17)), schedule.admission_name(self.at(10, 17))),
                         ('20261124T1017Z', self.SLOT))
        self.assertEqual(schedule.duplicate_name(self.at(10, 17), 77, 2), 'cycle-schedule-duplicate-20261124T1017Z-r77-a2')

    def test_the_trigger_of_the_second_opportunity_names_its_cron_and_the_logical_slot(self):
        for now, delay, late in ((self.at(10, 33), 960, False), (self.at(10, 47), 1800, False), (self.at(10, 47, 1), 1801, True)):
            with self.subTest(now=stamp(now)):
                trigger = schedule.trigger_of(dict(CONTEXT, event='schedule', cron=self.SECOND), now)
                self.assertEqual(trigger, {
                    'event': 'schedule', 'cron': self.SECOND, 'started_at': stamp(now), 'started_at_source': 'evaluator clock',
                    'scheduled_slot': '2026-11-24T10:17:00Z', 'start_delay_seconds': delay, 'late_start': late,
                    'late_start_limit_seconds': 1800, 'declared_crons': [self.CRON, self.SECOND]})
                self.assertEqual(schedule.trigger_interval_minutes(trigger, now, event='schedule'), 120)
                for changed in (dict(scheduled_slot='2026-11-24T10:32:00Z'), dict(start_delay_seconds=delay - 900),
                                dict(cron='47 */2 * * *'), dict(declared_crons=[self.SECOND])):
                    with self.subTest(changed=changed), self.assertRaises(ValueError):
                        schedule.trigger_interval_minutes(dict(trigger, **changed), now, event='schedule')

    def test_the_receipts_recorded_before_the_second_opportunity_still_verify(self):
        now = self.at(10, 19)
        single = schedule.trigger_of(dict(CONTEXT, event='schedule', cron=self.CRON), now, crons=schedule.SINGLE_SCHEDULE_CRONS)
        self.assertEqual(single['declared_crons'], [self.CRON])
        self.assertEqual(schedule.trigger_interval_minutes(single, now, event='schedule'), 120)
        with self.assertRaises(ValueError):    # the second opportunity did not exist in that cadence
            schedule.trigger_interval_minutes(dict(single, cron=self.SECOND), now, event='schedule')
        legacy = schedule.trigger_of(dict(CONTEXT, event='schedule', cron='17 23 * * *'), now, crons=schedule.LEGACY_SCHEDULE_CRONS)
        self.assertEqual(schedule.trigger_interval_minutes(legacy, now, event='schedule'), 720)
        # A decision of that cadence has no admission and still proves what it selected (the PIN chain reads it, cycle_runner).
        record = ScheduleTriggerTests.run_schedule(ScheduleTriggerTests(), Sim(), now)
        identity = {'sha': HEAD, 'run_id': int(RUN), 'attempt': 1}
        before = dict(record, trigger=single)
        before.pop('admission')
        self.assertEqual(schedule._selection_context(before, now=now + 10, **identity), ('2026-11-24T00:00:00Z', now))
        self.assertIsNone(schedule.scheduled_selection(before, now=now + 10, **identity))
        with self.assertRaisesRegex(ValueError, 'earlier cadence carries an admission'):
            schedule._selection_context(dict(record, trigger=single), now=now + 10, **identity)

    # -- the admission
    def test_a_free_slot_is_admitted_before_anything_of_the_catalog_is_read(self):
        for cron, now in ((self.CRON, self.at(10, 19)), (self.SECOND, self.at(10, 35)), (self.SECOND, self.at(12, 16))):
            with self.subTest(cron=cron, now=stamp(now)):
                sim = Sim()
                sim.admissions = []
                self.own(sim, now - 120)
                code, receipt, record, told, err = self.admit(sim, now, cron)
                self.assertEqual((code, record), (0, None), err)
                self.assertEqual({key: receipt[key] for key in ('record', 'state', 'code', 'slot', 'cron', 'opportunity', 'name', 'run_id',
                                                                  'attempt', 'sha', 'reads')},
                                 {'record': 'cycle-schedule-admission', 'state': 'ADMITTED', 'code': None, 'slot': '2026-11-24T10:17:00Z',
                                  'cron': cron, 'opportunity': 2 if cron == self.SECOND else 1, 'name': self.SLOT,
                                  'run_id': int(RUN), 'attempt': 1, 'sha': HEAD, 'reads': 3})
                self.assertEqual(told, {'state': 'ADMITTED', 'slot_key': '20261124T1017Z', 'reads': '3'})
                self.assertEqual([(call[1], call[2].get('name'), call[2].get('created')) for call in sim.calls],
                                 [(f'/repos/{R}/actions/runs/{RUN}', None, None), (f'/repos/{R}/actions/artifacts', self.SLOT, None),
                                  (f'/repos/{R}/actions/workflows/cycle-schedule.yml/runs', None, '>=2026-11-24T10:17:00Z')])

    def test_the_other_opportunity_of_a_consumed_slot_leaves_only_the_duplicate(self):
        now = self.at(10, 36)
        for case, admission, holder in (
                ('the first opportunity admitted it', admission_row(self.SLOT, artifact_id=6001, run=777),
                 schedule_run(777, self.at(10, 18), status='completed', conclusion='failure')),
                ('an earlier attempt of this run admitted it', admission_row(self.SLOT, artifact_id=6002), None)):
            with self.subTest(case):
                sim = Sim()
                sim.admissions = [admission]
                attempt = 1 if holder else 2
                self.own(sim, self.at(10, 33), attempt=attempt)
                if holder:
                    sim.runs[777] = holder
                code, receipt, record, told, err = self.admit(sim, now, self.SECOND, attempt=str(attempt))
                self.assertEqual((code, record), (0, None), err)
                self.assertEqual((receipt['record'], receipt['state'], receipt['slot'], receipt['admission']['artifact_id'],
                                  receipt['admission']['run_id']),
                                 ('cycle-schedule-duplicate', 'DUPLICATE', '2026-11-24T10:17:00Z', admission['id'],
                                  admission['workflow_run']['id']))
                self.assertEqual(told['state'], 'DUPLICATE')
                self.assertEqual(receipt['reads'], 3 if holder else 2)
                self.assertNotIn('/branches/develop', json.dumps(sim.calls))      # nothing of the evaluation is read

    def test_an_admission_that_is_not_proven_is_a_hold_that_writes_nothing_of_the_slot(self):
        now = self.at(10, 36)
        def setup(sim):
            sim.admissions = []
            self.own(sim, self.at(10, 33))
        cases = {
            'the listing was not read': ('NOT_READ', lambda sim: sim.answers.append(('/actions/artifacts', (502, {})))),
            'the count is above the rows (the 02:17Z answer)': ('NOT_READ', lambda sim: sim.answers.append(
                ('/actions/artifacts', (200, {'total_count': 1, 'artifacts': []})))),
            'the run itself was not read': ('NOT_READ', lambda sim: sim.runs.update({int(RUN): (404, {})})),
            'the run itself on another commit': ('NOT_READ', lambda sim: self.own(sim, self.at(10, 33), sha='e' * 40)),
            'the run itself is another attempt': ('NOT_READ', lambda sim: self.own(sim, self.at(10, 33), attempt=2)),
            'the run itself is a manual dispatch': ('AMBIGUOUS', lambda sim: self.own(sim, self.at(10, 33), event='workflow_dispatch')),
            'the run itself was created in the slot before (a delivery that waited)': ('AMBIGUOUS', lambda sim: self.own(sim, self.at(10, 31))),
            'two admissions of the slot': ('AMBIGUOUS', lambda sim: setattr(sim, 'admissions', [
                admission_row(self.SLOT, artifact_id=6001, run=777), admission_row(self.SLOT, artifact_id=6002, run=778)])),
            'the holder is still running': ('AMBIGUOUS', lambda sim: (setattr(sim, 'admissions', [admission_row(self.SLOT, run=777)]),
                                                                       sim.runs.update({777: schedule_run(777, self.at(10, 18))}))),
            'the holder is not a scheduled run of the scheduler': ('AMBIGUOUS', lambda sim: (
                setattr(sim, 'admissions', [admission_row(self.SLOT, run=777)]),
                sim.runs.update({777: schedule_run(777, self.at(10, 18), status='completed', path='.github/workflows/cycle-dev.yml')}))),
            'the holder was not read': ('NOT_READ', lambda sim: setattr(sim, 'admissions', [admission_row(self.SLOT, run=777)])),
            'the admission names no run': ('AMBIGUOUS', lambda sim: setattr(sim, 'admissions', [
                dict(admission_row(self.SLOT), workflow_run={})])),
            'the admission of this run on another commit': ('AMBIGUOUS', lambda sim: setattr(sim, 'admissions', [
                admission_row(self.SLOT, sha='e' * 40)])),
            'the admission is of another branch': ('AMBIGUOUS', lambda sim: setattr(sim, 'admissions', [
                admission_row(self.SLOT, run=777, branch='main')])),
        }
        for case, (kind, change) in cases.items():
            with self.subTest(case):
                sim = Sim()
                setup(sim)
                change(sim)
                code, receipt, record, told, err = self.admit(sim, now, self.SECOND)
                self.assertEqual((code, receipt), (3, None), err)
                self.assertEqual(told['state'], 'HOLD')
                self.assertEqual(record['admission']['code'], f'SCHEDULE_ADMISSION_{kind}')
                self.assertEqual((record['verdict']['decision'], record['verdict']['indeterminate'], record['units']),
                                 ('HOLD', [{'unit': None, 'code': f'SCHEDULE_ADMISSION_{kind}'}], []))
                self.assertEqual(record['gates']['stop']['code'], f'SCHEDULE_ADMISSION_{kind}')
                self.assertEqual(schedule.trigger_interval_minutes(record['trigger'], adapter_epoch(record['evaluation']['evaluated_at']),
                                                                   event='schedule'), 120)
                self.assertEqual(record['budget']['requests']['made'], int(told['reads']))
                self.assertNotIn('/branches/develop', json.dumps(sim.calls))

    def test_only_a_scheduled_run_of_a_declared_expression_is_admitted(self):
        for environ in (dict(ENVIRON), self.environ('47 */2 * * *'), self.environ(GITHUB_SHA='e' * 40),
                        self.environ(GITHUB_REF='refs/heads/main')):
            with self.subTest(environ=environ):
                sim = Sim()
                code, receipt, record, told, err = self.admit(sim, self.at(10, 36), environ=environ)
                self.assertEqual((code, receipt, record, told, sim.calls), (2, None, None, {}, []), err)
                self.assertIn('refused', err)

    # -- the evaluation reads the admission again
    def scheduled(self, folder, *extra, admission=ADMISSION_ARGS):
        return ['evaluate', '--mode', 'evaluate', '--sha', HEAD, '--units', '', '--cli', 'unused', '--workflows', str(WORKFLOWS),
                '--root', str(ROOT), '--out-dir', str(folder), '--expected-interval-minutes', '120', *ORIGINS_ARG, *admission, *extra]

    def evaluate(self, sim, now, cron=None, admission=ADMISSION_ARGS):
        with tempfile.TemporaryDirectory() as folder:
            code, _, err, _ = CommandLineTests.run_main(self, self.scheduled(folder, admission=admission),
                                                        environ=self.environ(cron), sim=sim, now=now)
            path = Path(folder) / 'cycle-schedule-decision.json'
            return code, json.loads(path.read_text(encoding='utf-8')) if path.exists() else None, err

    def test_the_evaluation_reads_its_own_admission_first_and_counts_its_reads(self):
        sim = Sim()
        code, record, err = self.evaluate(sim, self.at(10, 36), self.SECOND)
        self.assertIn(code, (0, 3), err)
        self.assertEqual(record['admission'], {
            'state': 'ADMITTED', 'code': None, 'slot': '2026-11-24T10:17:00Z', 'slot_key': '20261124T1017Z', 'cron': self.SECOND,
            'name': self.SLOT, 'artifact_id': 7001, 'artifact_sha256': 'ad' * 32, 'admission_reads': 3})
        self.assertEqual((sim.calls[0][1], sim.calls[0][2]['name']), (f'/repos/{R}/actions/artifacts', self.SLOT))
        self.assertNotIn('stop', record['gates'])
        made = record['budget']['requests']['made']
        more = Sim()
        _, again, _ = self.evaluate(more, self.at(10, 36), self.SECOND,
                                    admission=ADMISSION_ARGS[:-1] + ('7',))
        self.assertEqual(again['budget']['requests']['made'] - made, 4)     # the reads of the admission are in the limit of 400

    def test_an_admission_that_is_not_exactly_its_own_holds_before_the_catalog(self):
        def rows(**changes):
            return [dict(admission_row(self.SLOT), **changes)]
        cases = {
            'another admission of the slot (two runs at once)': ('AMBIGUOUS', rows() + [admission_row(self.SLOT, artifact_id=6001, run=777)]),
            'none (the clock crossed into the next slot)': ('AMBIGUOUS', [admission_row('cycle-schedule-admission-20261124T0817Z')]),
            'another artifact id': ('AMBIGUOUS', rows(id=7002)),
            'another digest': ('AMBIGUOUS', rows(digest='sha256:' + 'ae' * 32)),
            'another run': ('AMBIGUOUS', [admission_row(self.SLOT, run=777)]),
            'another commit': ('AMBIGUOUS', [admission_row(self.SLOT, sha='e' * 40)]),
            'expired': ('AMBIGUOUS', rows(expired=True)),
            'the listing was not read': ('NOT_READ', None),
        }
        for case, (kind, listed) in cases.items():
            with self.subTest(case):
                sim = Sim()
                if listed is None:
                    sim.answers.append(('/actions/artifacts', (200, {'total_count': 1, 'artifacts': []})))
                else:
                    sim.admissions = listed
                code, record, err = self.evaluate(sim, self.at(10, 36), self.SECOND)
                self.assertEqual(code, 3, err)
                code_name = f'SCHEDULE_ADMISSION_{kind}'
                self.assertEqual((record['admission']['state'], record['admission']['code']), ('HOLD', code_name))
                self.assertEqual((record['verdict']['decision'], record['verdict']['indeterminate'], record['units']),
                                 ('HOLD', [{'unit': None, 'code': code_name}], []))
                self.assertEqual({call[1] for call in sim.calls}, {f'/repos/{R}/actions/artifacts'})   # nothing else was read
                self.assertIsNone(record['structural_table'])

    def test_a_scheduled_evaluation_needs_its_admission_and_a_manual_one_has_none(self):
        for case, argv, environ in (
                ('a scheduled run without it', lambda folder: self.scheduled(folder, admission=()), self.environ()),
                ('without its reads', lambda folder: self.scheduled(folder, admission=ADMISSION_ARGS[:4]), self.environ()),
                ('no reads', lambda folder: self.scheduled(folder, admission=ADMISSION_ARGS[:-1] + ('0',)), self.environ()),
                ('more reads than an admission makes', lambda folder: self.scheduled(folder, admission=ADMISSION_ARGS[:-1] + ('21',)),
                 self.environ()),
                ('a digest that is not one', lambda folder: self.scheduled(folder, admission=ADMISSION_ARGS[:3] + ('AD' * 32,) + ADMISSION_ARGS[4:]),
                 self.environ()),
                ('a manual run with one', lambda folder: NoWriteTests.arguments(self, folder) + list(ADMISSION_ARGS), dict(ENVIRON))):
            with self.subTest(case), tempfile.TemporaryDirectory() as folder:
                code, _, err, sim = CommandLineTests.run_main(self, argv(folder), environ=environ, now=self.at(10, 36))
                self.assertEqual((code, sim.calls, os.listdir(folder)), (2, [], []), err)

    # -- the dispatch accepts only the admitted evaluation of the slot
    def test_the_dispatch_selects_only_from_the_admitted_evaluation_of_the_slot(self):
        now = self.at(10, 36)
        ev = evaluation(Sim(), UNITS, now=now, params={'expected_interval_seconds': 7200, 'max_requests': 400, 'max_active_units': 1})
        ev.context, ev.admission = dict(CONTEXT, event='schedule', cron=self.SECOND), dict(ADMISSION)
        record = ev.run()
        identity = {'sha': HEAD, 'run_id': int(RUN), 'attempt': 1}
        self.assertEqual(schedule._selection_context(record, now=now + 10, **identity)[1], now)
        for change in ({'admission': None}, {'admission': dict(record['admission'], state='HOLD')},
                       {'admission': dict(record['admission'], code='SCHEDULE_ADMISSION_AMBIGUOUS')},
                       {'admission': dict(record['admission'], slot='2026-11-24T08:17:00Z')},
                       {'admission': dict(record['admission'], name='cycle-schedule-admission-20261124T0817Z')},
                       {'admission': dict(record['admission'], cron=self.CRON)}):
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, 'not the admitted evaluation of its slot'):
                schedule._selection_context(dict(record, **change), now=now + 10, **identity)
        manual = evaluation(Sim(), UNITS, now=now, params={'max_requests': 400, 'max_active_units': 1}).run()
        self.assertIsNone(manual['admission'])
        schedule._selection_context(manual, now=now + 10, **identity)
        with self.assertRaisesRegex(ValueError, 'manual decision has no admission'):
            schedule._selection_context(dict(manual, admission=record['admission']), now=now + 10, **identity)

    # -- one evaluation per slot, end to end
    def test_one_slot_two_deliveries_one_evaluation(self):
        sim = Sim()
        sim.admissions = []
        first, second = int(RUN), 777
        # 10:17 slot: the first opportunity is delivered and admitted; its admission is uploaded with the name of the slot.
        self.own(sim, self.at(10, 18))
        code, receipt, _, told, err = self.admit(sim, self.at(10, 19), self.CRON)
        self.assertEqual((code, told['state']), (0, 'ADMITTED'), err)
        sim.admissions.append(admission_row(self.SLOT, artifact_id=7001, run=first))
        code, record, err = self.evaluate(sim, self.at(10, 20), self.CRON)
        self.assertEqual(record['admission']['state'], 'ADMITTED', err)
        # The second opportunity of the same slot arrives once the first run ended: it is the duplicate and evaluates nothing.
        sim.runs[first] = schedule_run(first, self.at(10, 18), status='completed', conclusion='success')
        environ = dict(self.environ(self.SECOND), GITHUB_RUN_ID=str(second))
        sim.runs[second] = schedule_run(second, self.at(10, 33))
        with tempfile.TemporaryDirectory() as folder:
            environ['GITHUB_OUTPUT'] = str(Path(folder) / 'outputs')
            code, receipt, record, told, err = self.admit(sim, self.at(10, 34), environ=environ)
        self.assertEqual((code, receipt['state'], receipt['admission']['run_id'], record), (0, 'DUPLICATE', first, None), err)
        # Two deliveries that read the slot as free at once both upload: each evaluation sees two admissions and holds.
        sim.admissions.append(admission_row(self.SLOT, artifact_id=7002, run=second))
        code, record, err = self.evaluate(sim, self.at(10, 21), self.CRON)
        self.assertEqual((code, record['admission']['code']), (3, 'SCHEDULE_ADMISSION_AMBIGUOUS'), err)

    # -- the transition (#179/7431504955): a slot evaluated by the cadence before the second opportunity
    def earlier(self, sim, run=777, slot='2026-11-24T10:17:00Z', crons=None, evaluated=None, status='completed', admission=None,
                extra=(), **changes):
        """A scheduled run of the slot with its decision (by default of the workflow of before: no admission) and the ``extra``
        artifacts its run lists."""
        created = self.at(10, 18)
        sim.schedule = [dict(schedule_run(run, created, status=status, conclusion='success' if status == 'completed' else None),
                             **changes)]
        trigger = schedule.trigger_of(dict(CONTEXT, event='schedule', cron=self.CRON), adapter_epoch(slot) + 60,
                                      crons=crons or schedule.SINGLE_SCHEDULE_CRONS)
        record = {'record': schedule.RECORD, 'schema_version': schedule.SCHEMA, 'trigger': trigger,
                  'evaluation': {'run_id': str(evaluated or run), 'attempt': '1', 'sha': HEAD}}
        if admission is not None:
            record['admission'] = admission
        out = io.BytesIO()
        with zipfile.ZipFile(out, 'w') as archive:
            archive.writestr('cycle-schedule-decision.json', adapter_canonical(record))
        data = out.getvalue()
        sim.zips[8801] = data
        sim.artifacts[run] = [{'id': 8801, 'name': f'cycle-schedule-decision-r{run}-a1', 'expired': False,
                               'digest': 'sha256:' + hashlib.sha256(data).hexdigest(), 'created_at': stamp(created + 300),
                               'workflow_run': {'id': run, 'head_sha': HEAD, 'head_branch': 'develop'}}] + list(extra)
        return record

    def second(self, sim):
        sim.admissions = []
        self.own(sim, self.at(10, 33))
        return self.admit(sim, self.at(10, 36), self.SECOND)

    def test_a_slot_the_earlier_cadence_evaluated_is_consumed(self):
        sim = Sim()
        self.earlier(sim)
        code, receipt, record, told, err = self.second(sim)
        self.assertEqual((code, record, receipt['state'], told['state']), (0, None, 'DUPLICATE', 'DUPLICATE'), err)
        self.assertEqual(receipt['admission'], {'artifact_id': 8801, 'artifact_digest': sim.artifacts[777][0]['digest'],
                                                'created_at': '2026-11-24T10:23:00Z', 'run_id': 777, 'conclusion': 'success',
                                                'holder': 'an evaluation of the cadence before the second opportunity'})
        self.assertEqual(receipt['reads'], 6)     # the run, the admissions, the runs of the slot, its artifacts, a download of two calls

    def test_what_the_earlier_cadence_did_not_evaluate_in_the_slot_leaves_it_free(self):
        for case, change in (
                ('a decision of the two opportunities (its admission was a HOLD)',
                 lambda sim: (self.earlier(sim, crons=schedule.SCHEDULE_CRONS, admission={
                     'state': 'HOLD', 'code': 'SCHEDULE_ADMISSION_NOT_READ', 'name': self.SLOT, 'run_id': 777}),
                     self.jobs(sim, 'skipped'))),
                ('a decision of the slot before', lambda sim: self.earlier(sim, slot='2026-11-24T08:17:00Z')),
                ('a run of the slot with no decision that never ran its evaluation',
                 lambda sim: (self.earlier(sim), sim.artifacts.update({777: []}), self.jobs(sim, 'skipped'))),
                ('no other run of the slot', lambda sim: None)):
            with self.subTest(case):
                sim = Sim()
                change(sim)
                code, receipt, record, told, err = self.second(sim)
                self.assertEqual((code, record, receipt['state']), (0, None, 'ADMITTED'), err)

    # -- the reconciliation with the history of the slot (#179/7432045159)

    def jobs(self, sim, conclusion, run=777, attempt=1, step='Evaluate the schedule', recorded='skipped', drop=()):
        """The jobs of one attempt of a run of the slot: the evaluation job as the service lists it (the runner's own steps around
        the steps of the workflow), its evaluation step ended with ``conclusion`` and its step that records the admission with
        ``recorded`` (None: the run is of the version of the workflow before the admission). ``drop`` leaves steps out."""
        names = schedule.EVALUATION_STEPS if recorded is not None else schedule.EVALUATION_STEPS_BEFORE
        if recorded is None:      # the run is of the version before: its commit has the workflow without the admission
            sim.contents[(HEAD, '.github/workflows/cycle-schedule.yml')] = BEFORE_WORKFLOW
        ends = {'Evaluate the schedule': conclusion, 'Record the slot admission': recorded, 'Record the duplicate of the slot': 'skipped'}
        steps = [{'name': 'Set up job', 'number': 1, 'status': 'completed', 'conclusion': 'success'}]
        steps += [{'name': step if name == 'Evaluate the schedule' else name, 'number': number, 'status': 'completed',
                   'conclusion': ends.get(name, 'success')} for number, name in enumerate(names, 2) if name not in drop]
        steps += [{'name': 'Post Set up Python', 'number': 15, 'status': 'completed', 'conclusion': 'success'},
                  {'name': 'Complete job', 'number': 17, 'status': 'completed', 'conclusion': 'success'}]
        job = {'id': 990000 + attempt, 'name': 'Evaluate the cycle schedule', 'status': 'completed', 'conclusion': 'failure',
               'steps': steps}
        sim.answers.append((f'/actions/runs/{run}/attempts/{attempt}/jobs', (200, {'total_count': 1, 'jobs': [job]})))

    def held(self, run=777, artifact_id=6001, name=None):
        """The admission of the slot as the run that uploaded it lists it."""
        return dict(admission_row(name or self.SLOT, artifact_id=artifact_id, run=run), created_at='2026-11-24T10:19:00Z')

    def test_the_admission_listed_by_its_run_consumes_the_slot_when_the_listing_by_name_answers_nothing(self):
        # The counterproof of #179/7432045159: the :17 (run 777) was admitted and evaluated the slot, the listing by name answers
        # 0/0, and the run lists its admission and its decision of the two opportunities. The :32 records only the duplicate.
        admitted = {'state': 'ADMITTED', 'code': None, 'slot': '2026-11-24T10:17:00Z', 'name': self.SLOT, 'cron': self.CRON}
        for case, extra in (('the admission and the decision', [self.held()]), ('the admission alone (the evaluation failed)', None)):
            with self.subTest(case):
                sim = Sim()
                self.earlier(sim, crons=schedule.SCHEDULE_CRONS, admission=admitted, extra=extra or [])
                if extra is None:
                    sim.artifacts[777] = [self.held()]
                code, receipt, record, told, err = self.second(sim)
                self.assertEqual((code, record, receipt['state']), (0, None, 'DUPLICATE'), err)
                self.assertEqual((receipt['admission']['run_id'], receipt['admission']['artifact_id'], receipt['admission']['holder']),
                                 (777, 6001, 'the admission of the slot, listed by its run'))
                self.assertNotIn('/artifacts/8801/zip', json.dumps(sim.calls))   # the admission decides: the decision is not downloaded

    def test_a_decision_after_the_admission_and_a_hold_before_it_give_two_results(self):
        held = {'state': 'HOLD', 'code': 'SCHEDULE_ADMISSION_NOT_READ', 'slot': '2026-11-24T10:17:00Z', 'name': self.SLOT, 'run_id': 777}
        admitted = dict(held, state='ADMITTED', code=None)
        sim = Sim()
        self.earlier(sim, crons=schedule.SCHEDULE_CRONS, admission=admitted, extra=[self.held()])
        self.assertEqual(self.second(sim)[1]['state'], 'DUPLICATE')       # evaluated after its admission: consumed
        sim = Sim()
        self.earlier(sim, crons=schedule.SCHEDULE_CRONS, admission=held)
        self.jobs(sim, 'skipped')
        self.assertEqual(self.second(sim)[1]['state'], 'ADMITTED')        # stopped before its admission: nothing was written
        sim = Sim()
        self.earlier(sim, crons=schedule.SCHEDULE_CRONS, admission=admitted)
        code, receipt, record, _, err = self.second(sim)                   # evaluated, and its admission is not listed: divergent
        self.assertEqual((code, receipt, record['admission']['code']), (3, None, 'SCHEDULE_ADMISSION_AMBIGUOUS'), err)

    def test_a_run_with_no_decision_frees_the_slot_only_if_it_never_evaluated(self):
        cases = {
            'the evaluation step was skipped in its only attempt': ('ADMITTED', lambda sim: self.jobs(sim, 'skipped')),
            'the evaluation ran and its decision is not listed': ('SCHEDULE_ADMISSION_NOT_READ', lambda sim: self.jobs(sim, 'success')),
            'the evaluation failed and its decision is not listed': ('SCHEDULE_ADMISSION_NOT_READ', lambda sim: self.jobs(sim, 'failure')),
            'the second attempt evaluated': ('SCHEDULE_ADMISSION_NOT_READ', lambda sim: (
                sim.schedule[0].update(run_attempt=2), self.jobs(sim, 'skipped'), self.jobs(sim, 'success', attempt=2))),
            'the jobs were not read': ('SCHEDULE_ADMISSION_NOT_READ', lambda sim: sim.answers.append(
                ('/actions/runs/777/attempts/1/jobs', (200, {'total_count': 2, 'jobs': []})))),
            'the evaluation job is not listed (7432593503)': ('SCHEDULE_ADMISSION_NOT_READ', lambda sim: sim.answers.append(
                ('/actions/runs/777/attempts/1/jobs', (200, {'total_count': 0, 'jobs': []})))),
            'the evaluation step is not listed': ('SCHEDULE_ADMISSION_NOT_READ', lambda sim: self.jobs(sim, 'skipped', step='Other')),
            'the admission may have been recorded': ('SCHEDULE_ADMISSION_NOT_READ', lambda sim: self.jobs(sim, 'skipped', recorded='failure')),
            'the workflow of before had no step for the admission': ('ADMITTED', lambda sim: self.jobs(sim, 'skipped', recorded=None)),
            'the workflow with the admission lists no step for it (7432870979)': ('SCHEDULE_ADMISSION_NOT_READ', lambda sim: self.jobs(
                sim, 'skipped', drop=('Record the slot admission',))),
            'a step of the workflow is not listed': ('SCHEDULE_ADMISSION_NOT_READ', lambda sim: self.jobs(
                sim, 'skipped', drop=('Upload the decision record',))),
            'the steps of the two versions are mixed': ('SCHEDULE_ADMISSION_NOT_READ', lambda sim: self.jobs(
                sim, 'skipped', recorded=None, drop=()) or sim.answers[-1][1][1]['jobs'][0]['steps'].insert(
                6, {'name': 'Admit the run to its slot', 'number': 7, 'status': 'completed', 'conclusion': 'success'})),
            'the version with the admission listed as the one before (7432978303)': ('SCHEDULE_ADMISSION_NOT_READ', lambda sim: self.jobs(
                sim, 'skipped', drop=('Admit the run to its slot', 'Record the slot admission', 'Record the duplicate of the slot'))),
            'two steps listed out of order with their numbers': ('SCHEDULE_ADMISSION_NOT_READ', lambda sim: self.jobs(
                sim, 'skipped') or self.swap(sim.answers[-1][1][1]['jobs'][0]['steps'], 1, 2)),
            'the version before with a gap in its numbers': ('SCHEDULE_ADMISSION_NOT_READ', lambda sim: self.jobs(
                sim, 'skipped', recorded=None) or sim.answers[-1][1][1]['jobs'][0]['steps'][3].update(number=9)),
            'the version before at a commit with the admission': ('SCHEDULE_ADMISSION_NOT_READ', lambda sim: (self.jobs(
                sim, 'skipped', recorded=None), sim.contents.pop((HEAD, '.github/workflows/cycle-schedule.yml')))),
            'the workflow of the run is not read at its commit': ('SCHEDULE_ADMISSION_NOT_READ', lambda sim: (self.jobs(
                sim, 'skipped'), sim.contents.update({(HEAD, '.github/workflows/cycle-schedule.yml'): ('raw', 502, {})}))),
            'the run was admitted to another slot': ('ADMITTED', lambda sim: sim.artifacts.update(
                {777: [self.held(name='cycle-schedule-admission-20261124T0817Z')]})),
            'the run recorded a duplicate of this slot and no admission is read': ('SCHEDULE_ADMISSION_AMBIGUOUS', lambda sim: sim.artifacts.update(
                {777: [dict(self.held(), name='cycle-schedule-duplicate-20261124T1017Z-r777-a1')]})),
            'an artifact listed by the run names another run': ('SCHEDULE_ADMISSION_AMBIGUOUS', lambda sim: sim.artifacts.update(
                {777: [self.held(run=778)]})),
        }
        for case, (expected, change) in cases.items():
            with self.subTest(case):
                sim = Sim()
                self.earlier(sim)
                sim.artifacts[777] = []
                change(sim)
                code, receipt, record, told, err = self.second(sim)
                if expected == 'ADMITTED':
                    self.assertEqual((code, receipt['state']), (0, 'ADMITTED'), err)
                else:
                    self.assertEqual((code, receipt, record['admission']['code']), (3, None, expected), err)

    def test_a_hold_after_the_admission_never_frees_the_slot(self):
        """#179/7432593503, path 1: the :17 was admitted and uploaded its admission; its evaluation read the listing by name as 0/0
        and wrote HOLD, naming that artifact. Its run then lists only that decision: the :32 holds, never a second evaluation."""
        sim = Sim()
        sim.admissions = []
        code, record, err = self.evaluate(sim, self.at(10, 20), self.CRON)
        self.assertEqual((code, record['admission']['state'], record['admission']['artifact_id']), (3, 'HOLD', 7001), err)
        out = io.BytesIO()
        with zipfile.ZipFile(out, 'w') as archive:
            archive.writestr('cycle-schedule-decision.json', adapter_canonical(dict(record, evaluation=dict(record['evaluation'], run_id='777'))))
        data = out.getvalue()
        sim = Sim()
        sim.schedule = [schedule_run(777, self.at(10, 18), status='completed', conclusion='failure')]
        sim.zips[8801] = data
        sim.artifacts[777] = [{'id': 8801, 'name': 'cycle-schedule-decision-r777-a1', 'expired': False,
                               'digest': 'sha256:' + hashlib.sha256(data).hexdigest(), 'created_at': '2026-11-24T10:21:00Z',
                               'workflow_run': {'id': 777, 'head_sha': HEAD, 'head_branch': 'develop'}}]
        self.jobs(sim, 'failure', recorded='success')
        code, receipt, record, _, err = self.second(sim)
        self.assertEqual((code, receipt, record['admission']['code']), (3, None, 'SCHEDULE_ADMISSION_AMBIGUOUS'), err)

    def test_a_hold_before_the_admission_frees_the_slot_only_with_coherent_jobs(self):
        held = {'state': 'HOLD', 'code': 'SCHEDULE_ADMISSION_NOT_READ', 'name': self.SLOT, 'run_id': 777}
        cases = {
            'the jobs confirm it': ('ADMITTED', held, lambda sim: self.jobs(sim, 'skipped')),
            'the admission step ran': ('SCHEDULE_ADMISSION_NOT_READ', held, lambda sim: self.jobs(sim, 'skipped', recorded='success')),
            'the evaluation step ran': ('SCHEDULE_ADMISSION_NOT_READ', held, lambda sim: self.jobs(sim, 'success')),
            'the jobs are not listed': ('SCHEDULE_ADMISSION_NOT_READ', held, lambda sim: sim.answers.append(
                ('/actions/runs/777/attempts/1/jobs', (200, {'total_count': 0, 'jobs': []})))),
            'the record names an admitted artifact': ('SCHEDULE_ADMISSION_AMBIGUOUS', dict(held, artifact_id=7001),
                                                      lambda sim: self.jobs(sim, 'skipped')),
            'the record is of another run': ('SCHEDULE_ADMISSION_AMBIGUOUS', dict(held, run_id=778), lambda sim: self.jobs(sim, 'skipped')),
            'the record is of another slot': ('SCHEDULE_ADMISSION_AMBIGUOUS', dict(held, name='cycle-schedule-admission-20261124T0817Z'),
                                              lambda sim: self.jobs(sim, 'skipped')),
        }
        for case, (expected, admission, change) in cases.items():
            with self.subTest(case):
                sim = Sim()
                self.earlier(sim, crons=schedule.SCHEDULE_CRONS, admission=admission)
                change(sim)
                code, receipt, record, _, err = self.second(sim)
                if expected == 'ADMITTED':
                    self.assertEqual((code, receipt['state']), (0, 'ADMITTED'), err)
                else:
                    self.assertEqual((code, receipt, record['admission']['code']), (3, None, expected), err)

    @staticmethod
    def swap(steps, first, second):
        steps[first]['name'], steps[second]['name'] = steps[second]['name'], steps[first]['name']

    def test_the_version_of_a_run_is_read_at_its_commit_and_never_presumed(self):
        for case, content, reason in (
                ('absent', None, 'the workflow of the run is absent at its commit'),
                ('not read', ('raw', 502, {}), 'the workflow of the run at its commit was not read: status 502, not a whole file')):
            with self.subTest(case):
                sim = Sim()
                self.earlier(sim)
                sim.artifacts[777] = []
                self.jobs(sim, 'skipped', recorded=None)
                sim.contents[(HEAD, '.github/workflows/cycle-schedule.yml')] = content
                code, receipt, record, _, err = self.second(sim)
                self.assertEqual((code, receipt, record['admission']['code'], record['admission']['reason']),
                                 (3, None, 'SCHEDULE_ADMISSION_NOT_READ', reason), err)

    def test_a_finished_run_whose_history_is_not_listed_holds(self):
        """#179/7432593503, path 2: the run of the :17 ended in success and, for the :32, the listing by name, its artifacts and its
        jobs all answer nothing. That is no proof that the evaluation was skipped."""
        sim = Sim()
        self.earlier(sim)
        sim.artifacts[777] = []
        sim.answers.append(('/actions/runs/777/attempts/1/jobs', (200, {'total_count': 0, 'jobs': []})))
        code, receipt, record, _, err = self.second(sim)
        self.assertEqual((code, receipt, record['admission']['code']), (3, None, 'SCHEDULE_ADMISSION_NOT_READ'), err)
        self.assertEqual(record['admission']['reason'], 'the evaluation job of the attempt 1 is not listed exactly once')

    def test_two_deliveries_of_one_slot_evaluate_once_while_the_listing_by_name_lags(self):
        sim = Sim()
        sim.admissions = []                                    # the listing by name answers 0/0 all along
        first, second = int(RUN), 777
        self.own(sim, self.at(10, 18))
        code, receipt, _, told, err = self.admit(sim, self.at(10, 19), self.CRON)
        self.assertEqual((code, told['state']), (0, 'ADMITTED'), err)
        sim.artifacts[first] = [self.held(run=first, artifact_id=7001)]   # its run lists the admission it uploaded
        sim.schedule = [schedule_run(first, self.at(10, 18), status='completed', conclusion='success')]
        environ = dict(self.environ(self.SECOND), GITHUB_RUN_ID=str(second))
        sim.runs[second] = schedule_run(second, self.at(10, 33))
        code, receipt, record, told, err = self.admit(sim, self.at(10, 34), environ=environ)
        self.assertEqual((code, receipt['state'], receipt['admission']['run_id'], record), (0, 'DUPLICATE', first, None), err)
        # While the first delivery is still running, the second holds: it is never a second evaluation.
        sim.schedule = [schedule_run(first, self.at(10, 18))]
        code, receipt, record, told, err = self.admit(sim, self.at(10, 34), environ=environ)
        self.assertEqual((code, receipt, record['admission']['code']), (3, None, 'SCHEDULE_ADMISSION_AMBIGUOUS'), err)

    def test_an_earlier_cadence_that_is_not_proven_holds(self):
        cases = {
            'the runs of the slot were not read': ('NOT_READ', lambda sim: sim.answers.append(
                ('/actions/workflows/cycle-schedule.yml/runs', (200, {'total_count': 2, 'workflow_runs': []})))),
            'a run of the slot is still running': ('AMBIGUOUS', lambda sim: self.earlier(sim, status='in_progress')),
            'a run of the slot is a manual dispatch': ('AMBIGUOUS', lambda sim: self.earlier(sim, event='workflow_dispatch')),
            'its artifacts were not read': ('NOT_READ', lambda sim: (self.earlier(sim),
                                                                     sim.answers.append(('/actions/runs/777/artifacts', (502, {}))))),
            'its decision was not downloaded': ('NOT_READ', lambda sim: (self.earlier(sim),
                                                                         setattr(sim, 'refuse_fetch', OSError('reset')))),
            'its decision has another digest': ('NOT_READ', lambda sim: (self.earlier(sim), sim.artifacts[777][0].update(
                digest='sha256:' + '0' * 64))),
            'its decision is expired': ('NOT_READ', lambda sim: (self.earlier(sim), sim.artifacts[777][0].update(expired=True))),
            'its decision is of another run': ('NOT_READ', lambda sim: self.earlier(sim, evaluated=778)),
        }
        for case, (kind, change) in cases.items():
            with self.subTest(case):
                sim = Sim()
                change(sim)
                code, receipt, record, told, err = self.second(sim)
                self.assertEqual((code, receipt), (3, None), err)
                self.assertEqual(record['admission']['code'], f'SCHEDULE_ADMISSION_{kind}')


class WithdrawnScopeTests(unittest.TestCase):
    """F1 of #31 (admitted at #31/7683127876): a unit with a declared withdrawal is out of the set the evaluation decides, the record lists it
    with the reason, and the classifier takes NO_CHANGE for the catalog only with the same version and table. A unit with no declared
    withdrawal keeps its rules."""

    GATE = {'state': 'OK', 'code': None}

    def setUp(self):
        schedule.DECLARED_STATES.update(DECLARED)
        self.addCleanup(schedule.DECLARED_STATES.clear)

    def declared_units(self):
        return sorted(DECLARED)

    def kept(self):
        return [unit for unit in UNITS if unit not in DECLARED]

    @staticmethod
    def no_change(names):
        return [{'unit': name, 'decision': 'NO_CHANGE', 'code': 'NO_CHANGE', 'reasons': [], 'dedup_key': None, 'data': {}} for name in names]

    def document(self, rows, table, left_out, scope):
        """What the clock records for ``rows``: the verdict is the evaluator's own (``Evaluation._verdict``), the rest is the shape the classifier reads."""
        verdict = schedule.Evaluation._verdict(rows, [], frozenset(table), True, None, left_out=frozenset(left_out))
        return {'record': classifier.DECISION, 'schema_version': 1, 'mode': 'evaluate', 'admission': {'state': 'ADMITTED'},
                'gates': {name: dict(self.GATE) for name in ('develop', 'ci', 'active_runs')}, 'schedule': dict(self.GATE),
                'trigger': {'event': 'schedule', 'late_start': False}, 'units': rows, 'writes': {'performed': False, 'dispatches': 0},
                'verdict': verdict, 'scope': scope}

    def scope(self):
        return evaluation(Sim(), ())._scope()

    def test_the_table_the_version_the_policy_and_the_classifier_say_the_same_thing(self):
        self.assertEqual(sorted(DECLARED), ['go1-25'])
        self.assertEqual((schedule.SCOPE_VERSION, {unit: entry['reference'] for unit, entry in DECLARED.items()}),
                         (classifier.SCOPE_VERSION, {unit: row[1] for unit, row in classifier.DECLARED_STATES.items()}))
        self.assertEqual({unit: row['state'] for unit, row in DECLARED.items()}, {unit: row[0] for unit, row in classifier.DECLARED_STATES.items()})
        self.assertEqual(schedule.OUT_OF_SCOPE_STATES, classifier.OUT_OF_SCOPE_STATES)
        for unit, entry in DECLARED.items():
            with self.subTest(unit):
                self.assertRegex(entry['reference'], r'#[1-9][0-9]*/[1-9][0-9]*')
                self.assertTrue(entry['reason'])
        policy = json.loads((ROOT / POLICY).read_text(encoding='utf-8'))
        self.assertEqual([unit for unit in UNITS if unit not in {entry['unit'] for entry in policy['units']}], sorted(DECLARED))
        # the unit stays in the catalog and in the IaC catalog: taking it out of the latter destroys its ECR repositories (F3, the Owner's)
        artifacts = json.loads((ROOT / 'infra/catalog/artifacts.json').read_text(encoding='utf-8'))
        self.assertTrue(all(unit in json.dumps(artifacts) for unit in DECLARED))

    def test_a_declared_unit_is_not_a_row_and_the_record_lists_it_with_the_reason(self):
        record = evaluate(Sim(), ())
        self.assertEqual([item['unit'] for item in record['units']], self.kept())
        self.assertEqual(record['scope'], {'version': schedule.SCOPE_VERSION, 'declared': [
            {'unit': unit, 'state': DECLARED[unit]['state'], 'reference': DECLARED[unit]['reference'], 'reason': DECLARED[unit]['reason']}
            for unit in self.declared_units()]})
        self.assertEqual(sum(record['verdict']['counts'].values()), len(self.kept()))
        self.assertEqual(record['budget']['units']['requested'], len(self.kept()))
        self.assertNotIn('go1-25', json.dumps(record['verdict']))

    def test_the_trail_keeps_the_pair_of_the_declared_unit_but_does_not_call_it_not_evaluated(self):
        record = evaluate(Sim(), ())
        self.assertIn('go1-25', {pair['unit'] for pair in record['structural_table']['pairs']})
        self.assertEqual(record['verdict']['structural_not_evaluated'], [])

    def test_the_rule_reads_the_table_a_next_unit_is_one_more_row_and_a_state_out_of_scope_decides_it(self):
        extra = {'reference': '#36/1', 'reason': 'a next declared unit'}
        schedule.DECLARED_STATES['nodejs22'] = dict(extra, state='WITHDRAWN')
        record = evaluate(Sim(), ())
        self.assertEqual([item['unit'] for item in record['units']], [unit for unit in self.kept() if unit != 'nodejs22'])
        self.assertEqual([item['unit'] for item in record['scope']['declared']], ['go1-25', 'nodejs22'])
        schedule.DECLARED_STATES['nodejs22'] = dict(extra, state='OBSERVED')      # declared, and not a state out of scope: still a row
        record = evaluate(Sim(), ())
        self.assertEqual([item['unit'] for item in record['units']], self.kept())
        self.assertEqual([(item['unit'], item['state']) for item in record['scope']['declared']], [('go1-25', 'WITHDRAWN'), ('nodejs22', 'OBSERVED')])

    # -- the three consumers of a scheduled decision, with the table as delivered (never emptied): the selection, the pin requests and the
    #    ScheduledDispatch the dispatch job and the HOM proof of a scheduled decision read it through
    IDENTITY = {'sha': HEAD, 'run_id': int(RUN), 'attempt': 1}

    def scheduled_record(self):
        at = ScheduleTriggerTests.at(10, 19)
        return ScheduleTriggerTests().run_schedule(Sim(), at), at

    @staticmethod
    def dispatch_of(record, now):
        """The real ``ScheduledDispatch`` of cycle_runner, with the two reads of the immutable artifact answered by this record."""
        class Service(runner.ScheduledDispatch):
            def producer(self, event=None):
                return {'event': 'schedule'}

            def document(self, name, member, artifact_id=None, digest=None):
                return record
        service = Service(HEAD, int(RUN), 1, 7001, 'ad' * 32, None, None, lambda: now)
        # the evaluator under test, not the sibling module cycle_runner loads: other test modules replace functions on that shared module
        service.schedule = schedule
        return service

    def consumers(self, record, now):
        """The three consumers, each as a function of the record: what it returns, or the exception that refuses the decision."""
        def selection():
            return schedule.scheduled_selection(record, now=now, **self.IDENTITY)

        def pins():
            return schedule.scheduled_pin_requests(record, now=now, **self.IDENTITY)

        def service():
            return self.dispatch_of(record, now).selection('schedule')
        return {'selection': selection, 'pin requests': pins, 'dispatch and HOM proof': service}

    def test_the_three_consumers_accept_the_scheduled_decision_of_the_catalog_less_the_declared_unit(self):
        record, at = self.scheduled_record()
        self.assertEqual([item['unit'] for item in record['units']], self.kept())
        self.assertEqual(schedule._selection_context(record, now=at + 10, **self.IDENTITY), ('2026-11-24T00:00:00Z', at))
        consumers = self.consumers(record, at + 10)
        self.assertIsNone(consumers['selection']())
        self.assertEqual(consumers['pin requests'](), [])
        self.assertEqual(consumers['dispatch and HOM proof'](), (None, []))

    def test_a_decision_with_no_scope_must_still_be_the_whole_catalog(self):
        record, at = self.scheduled_record()
        bare = {key: value for key, value in record.items() if key != 'scope'}
        for name, consumer in self.consumers(bare, at + 10).items():
            with self.subTest(name), self.assertRaisesRegex((ValueError, runner.Hold), 'catalog selection|NOT_ACTIONABLE'):
                consumer()
        # a decision of the whole catalog recorded before the scope existed is still read as it was
        whole = copy.deepcopy(bare)
        extra = copy.deepcopy(record['units'][0])
        extra['unit'] = 'go1-25'
        whole['units'] = sorted(whole['units'] + [extra], key=lambda item: item['unit'])
        whole['budget']['units']['requested'] = len(whole['units'])
        self.assertEqual(schedule._selection_context(whole, now=at + 10, **self.IDENTITY), ('2026-11-24T00:00:00Z', at))

    def test_a_decision_that_does_not_say_exactly_what_the_code_says_is_refused_by_the_three_consumers(self):
        record, at = self.scheduled_record()
        row = lambda **changes: dict(record['scope']['declared'][0], **changes)
        scope = lambda **changes: dict(record['scope'], **changes)
        cases = {
            'version 2': dict(record, scope=scope(version=schedule.SCOPE_VERSION + 1)),
            'version as a boolean': dict(record, scope=scope(version=True)),
            'version as text': dict(record, scope=scope(version='1')),
            'another reference': dict(record, scope=scope(declared=[row(reference='#36/1')])),
            'another state': dict(record, scope=scope(declared=[row(state='OBSERVED')])),
            'another reason': dict(record, scope=scope(declared=[row(reason='another')])),
            'another unit': dict(record, scope=scope(declared=[row(unit='nodejs22')])),
            'one row more': dict(record, scope=scope(declared=record['scope']['declared'] + [row(unit='nodejs22')])),
            'no declared unit': dict(record, scope=scope(declared=[])),
            'an extra key': dict(record, scope=dict(record['scope'], note='x')),
            'not a mapping': dict(record, scope=['go1-25']),
        }
        overlapping = copy.deepcopy(record)
        overlapping['units'] = sorted(overlapping['units'] + [dict(overlapping['units'][0], unit='go1-25')], key=lambda item: item['unit'])
        overlapping['budget']['units']['requested'] = len(overlapping['units'])
        cases['the declared unit is also a row'] = overlapping
        missing = copy.deepcopy(record)
        missing['units'] = missing['units'][1:]
        missing['budget']['units']['requested'] = len(missing['units'])
        cases['a unit with no declared state is missing'] = missing
        foreign = copy.deepcopy(record)
        foreign['units'] = foreign['units'] + [dict(foreign['units'][0], unit='alpha')]
        foreign['budget']['units']['requested'] = len(foreign['units'])
        cases['a unit outside the catalog'] = foreign
        for label, changed in cases.items():
            for name, consumer in self.consumers(changed, at + 10).items():
                with self.subTest(label, consumer=name), self.assertRaisesRegex((ValueError, runner.Hold), 'scope of the decision|catalog selection|NOT_ACTIONABLE'):
                    consumer()

    def test_the_units_left_out_are_read_from_the_table_by_state_and_a_scope_of_another_table_is_refused(self):
        record, _ = self.scheduled_record()
        self.assertEqual(schedule._scope_left_out(None), frozenset())
        self.assertEqual(schedule._scope_left_out(record['scope']), frozenset(DECLARED))
        schedule.DECLARED_STATES['nodejs22'] = {'state': 'OBSERVED', 'reference': '#36/1', 'reason': 'a declared state that is not out of scope'}
        scope = evaluation(Sim(), ())._scope()
        self.assertEqual(schedule._scope_left_out(scope), frozenset(DECLARED))      # declared, but only the states out of scope leave the rows
        self.assertEqual(sorted(item['unit'] for item in scope['declared']), ['go1-25', 'nodejs22'])
        with self.assertRaisesRegex(ValueError, 'scope of the decision'):
            schedule._scope_left_out(record['scope'])                                  # the table of the code has one row more now

    def test_with_the_table_as_delivered_a_deferred_or_structural_unit_of_another_unit_still_stops_no_change(self):
        rows = self.no_change(self.kept())
        table = {('go1-25', 'BASELINE_EXPIRED'), ('nodejs22', 'NO_BASELINE')}
        deferred = [dict(row, decision='DEFERRED', code='BUDGET_ACTIVE_UNITS', data={}) if row['unit'] == 'java21' else row for row in rows]
        held = [dict(row, decision='HOLD', code='NO_BASELINE') if row['unit'] == 'nodejs22' else row for row in rows]
        for label, units, pairs, decision in (('deferred', deferred, table, 'DEFERRED'), ('structural only', held, table, 'STRUCTURAL_ONLY'),
                                              ('hold', held, set(), 'HOLD'), ('nothing', rows, table, 'NO_CHANGE')):
            with self.subTest(label):
                verdict = schedule.Evaluation._verdict(units, [], frozenset(pairs), left_out=frozenset(DECLARED))
                self.assertEqual(verdict['decision'], decision)
                document = self.document(units, pairs, DECLARED, self.scope())
                self.assertEqual(classifier.classify(document)['class'] == classifier.NOTHING_TO_DO, decision == 'NO_CHANGE')

    def test_a_declared_unit_asked_for_by_name_is_still_left_out_and_listed(self):
        record = evaluate(Sim(), ('go1-25', 'python3-13'))
        self.assertEqual([item['unit'] for item in record['units']], ['python3-13'])
        self.assertEqual([item['unit'] for item in record['scope']['declared']], ['go1-25'])

    def test_with_no_declared_withdrawal_the_unit_is_a_row_again_and_the_scope_lists_nothing(self):
        schedule.DECLARED_STATES.clear()
        record = evaluate(Sim(), ())
        self.assertEqual([item['unit'] for item in record['units']], list(UNITS))
        self.assertEqual(record['scope'], {'version': schedule.SCOPE_VERSION, 'declared': []})

    def test_without_a_declared_withdrawal_a_deferred_a_hold_and_a_structural_block_still_stop_no_change(self):
        schedule.DECLARED_STATES.clear()
        rows = self.no_change(UNITS)
        pair = frozenset({('go1-25', 'BASELINE_EXPIRED')})
        deferred = [dict(row, decision='DEFERRED', code='SUPPORT_DECISION_PENDING') if row['unit'] == 'go1-25' else row for row in rows]
        held = [dict(row, decision='HOLD', code='BASELINE_EXPIRED') if row['unit'] == 'go1-25' else row for row in rows]
        for label, units, table, decision in (('deferred', deferred, pair, 'DEFERRED'), ('structural', held, pair, 'STRUCTURAL_ONLY'),
                                              ('hold', held, frozenset(), 'HOLD'), ('nothing', rows, pair, 'NO_CHANGE')):
            with self.subTest(label):
                self.assertEqual(schedule.Evaluation._verdict(units, [], table)['decision'], decision)

    def test_the_pair_of_a_unit_that_is_neither_declared_nor_evaluated_is_still_not_evaluated(self):
        rows = self.no_change(self.kept())
        pair = frozenset({('go1-25', 'BASELINE_EXPIRED')})
        self.assertEqual(schedule.Evaluation._verdict(rows, [], pair)['structural_not_evaluated'], [{'unit': 'go1-25', 'code': 'BASELINE_EXPIRED'}])
        self.assertEqual(schedule.Evaluation._verdict(rows, [], pair, left_out=frozenset(DECLARED))['structural_not_evaluated'], [])

    def real_tree(self):
        """``local`` of the real checkout, byte for byte: the policy without go1-25 and the structural table and baseline evidence as they are, with no
        reinsertion (the whole_catalog_policy of the rules above is switched off in the test that uses it)."""
        return ORIGINAL_READER(ROOT), schedule.facts._lister(ROOT)

    def test_the_real_tree_whole_is_evaluated_without_the_declared_unit_up_to_the_verdict_and_the_scope(self):
        policy = json.loads((ROOT / POLICY).read_text(encoding='utf-8'))
        self.assertNotIn('go1-25', {entry['unit'] for entry in policy['units']})
        with unittest.mock.patch.dict(globals(), {'whole_catalog_policy': lambda path, data: data}):
            record = evaluate(Sim(), (), local=self.real_tree())
            self.assertEqual([item['unit'] for item in record['units']], self.kept())
            self.assertEqual([item['unit'] for item in record['scope']['declared']], ['go1-25'])
            self.assertNotIn('UNIT_NOT_IN_POLICY', json.dumps(record['verdict']))
            self.assertEqual(record['verdict']['structural_not_evaluated'], [])
            self.assertIn('go1-25', {pair['unit'] for pair in record['structural_table']['pairs']})
            # the same tree with no declared withdrawal: the unit is a row and the policy does not list it
            schedule.DECLARED_STATES.clear()
            legacy = evaluate(Sim(), (), local=self.real_tree())
            self.assertEqual(unit_of(legacy, 'go1-25')['code'], 'UNIT_NOT_IN_POLICY')
            self.assertEqual(legacy['verdict']['decision'], 'HOLD')

    def test_the_classifier_reads_the_real_tree_record_and_its_scope(self):
        with unittest.mock.patch.dict(globals(), {'whole_catalog_policy': lambda path, data: data}):
            record = evaluate(Sim(), (), local=self.real_tree())
        result = classifier.classify(record)
        self.assertNotIn('UNIT_NOT_IN_POLICY', json.dumps(result['reasons']))
        # the same real record, every row proved unchanged and the gates read: the verdict of the evaluator over the real table
        rows = self.no_change(self.kept())
        pairs = {(pair['unit'], pair['code']) for pair in record['structural_table']['pairs']}
        self.assertIn(('go1-25', 'BASELINE_EXPIRED'), pairs)
        pairs = {pair for pair in pairs if pair[0] in UNITS}
        done = dict(self.document(rows, pairs, DECLARED, record['scope']), structural_table=record['structural_table'])
        self.assertEqual(done['verdict']['structural_not_evaluated'], [])
        self.assertEqual(classifier.classify(done)['class'], classifier.NOTHING_TO_DO)
        self.assertEqual(classifier.classify(dict(done, scope=None))['reasons'], [[None, 'NO_CHANGE_FOR_PART_OF_THE_CATALOG']])

    def test_the_producer_and_the_classifier_of_the_same_version_say_nothing_to_do_and_the_trail_keeps_the_unit(self):
        rows = self.no_change(self.kept())
        result = classifier.classify(self.document(rows, {('go1-25', 'BASELINE_EXPIRED')}, DECLARED, self.scope()))
        self.assertEqual(result['class'], classifier.NOTHING_TO_DO)
        self.assertEqual(result['documents'][0]['left_out'], sorted(DECLARED))

    def test_a_record_of_another_version_is_never_nothing_to_do_whichever_side_moved(self):
        rows = self.no_change(self.kept())
        for side, patched in (('producer', schedule), ('classifier', classifier)):
            with self.subTest(side), unittest.mock.patch.object(patched, 'SCOPE_VERSION', schedule.SCOPE_VERSION + 1):
                scope = self.scope()
                result = classifier.classify(self.document(rows, {('go1-25', 'BASELINE_EXPIRED')}, DECLARED, scope))
                self.assertEqual((result['class'], result['reasons']), (classifier.INCONCLUSIVE, [[None, 'NO_CHANGE_SCOPE_VERSION_DIFFERS']]))

    def test_a_record_of_another_table_is_never_nothing_to_do(self):
        rows = self.no_change(self.kept())
        scope = self.scope()
        for label, change in (('reference', lambda s: s['declared'][0].update(reference='#36/1')), ('unit', lambda s: s['declared'][0].update(unit='nodejs22')),
                              ('state', lambda s: s['declared'][0].update(state='OBSERVED')),
                              ('empty', lambda s: s.update(declared=[])), ('reason', lambda s: s['declared'][0].update(reason=''))):
            with self.subTest(label):
                other = copy.deepcopy(scope)
                change(other)
                result = classifier.classify(self.document(rows, {('go1-25', 'BASELINE_EXPIRED')}, DECLARED, other))
                self.assertEqual((result['class'], result['reasons']), (classifier.INCONCLUSIVE, [[None, 'NO_CHANGE_SCOPE_DISAGREES']]))

    def test_a_record_that_leaves_a_unit_out_with_no_scope_is_a_part_of_the_catalog(self):
        rows = self.no_change(self.kept())
        result = classifier.classify(self.document(rows, set(), set(), None))
        self.assertEqual((result['class'], result['reasons']), (classifier.INCONCLUSIVE, [[None, 'NO_CHANGE_FOR_PART_OF_THE_CATALOG']]))

    def test_a_legacy_record_of_the_whole_catalog_and_no_scope_stays_nothing_to_do(self):
        result = classifier.classify(self.document(self.no_change(UNITS), set(), set(), None))
        self.assertEqual(result['class'], classifier.NOTHING_TO_DO)


if __name__ == '__main__':
    unittest.main()
