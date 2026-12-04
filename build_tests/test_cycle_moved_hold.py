"""Offline reconstruction of the first scheduled Go HOLD and its governed closure."""
from copy import deepcopy
from hashlib import sha256
from io import BytesIO
import json
import unittest
from unittest.mock import patch
from zipfile import ZipFile

from test_cycle_schedule import CATALOG, ROOT, adapter, runner, schedule


CHILD = runner.MOVED_HOLD_RUN
PARENT = runner.MOVED_HOLD_PARENT
BUILD = runner.MOVED_HOLD_BUILD
SIGN = runner.MOVED_HOLD_SIGN
UNIT = runner.MOVED_HOLD_UNIT
SOURCE = runner.MOVED_HOLD_SHA
HEAD = runner.MOVED_HOLD_HEAD
WINDOW = runner.MOVED_HOLD_WINDOW
NOW = adapter._epoch('2026-12-03T16:40:00Z')
READBACK = 47120000001
ACTIONS = f'/repos/{runner.REPOSITORY}/actions'


def stamp(clock):
    return f'2026-12-03T{clock}Z'


def job(run, name, steps):
    return {'id': run['id'] + 1, 'run_id': run['id'], 'run_attempt': 1, 'head_sha': run['head_sha'],
            'name': name, 'conclusion': run['conclusion'], 'steps': steps}


class Evidence:
    """The public run identities, two effects and comparison, with offline ZIP and GET responses."""

    def __init__(self):
        self.pins = {}
        self.artifacts, self.zips, self.reads, self.downloads = {}, {}, [], []
        self.jobs, self.listings = {}, {}
        self.selection = {'action': 'CYCLE', 'unit': UNIT, 'key': runner.MOVED_HOLD_KEY, 'window': WINDOW}
        self.runs = {
            PARENT: self.run(PARENT, 'cycle-schedule.yml', f'cycle schedule schedule evaluate at {SOURCE}',
                             '13:31:34', '13:33:26', event='schedule'),
            CHILD: self.run(CHILD, runner.WORKFLOW_FILE, '', '13:33:03', '13:38:43', conclusion='failure'),
            BUILD: self.run(BUILD, runner.STAGE_WORKFLOW['build'],
                            f'build-scan-publish DEV {UNIT} window {runner.cycle_window(str(CHILD))}', '13:34:01', '13:36:05'),
            SIGN: self.run(SIGN, runner.STAGE_WORKFLOW['sign'], f'sign DEV {UNIT} build {BUILD}', '13:36:40', '13:38:20'),
        }
        self.jobs[PARENT] = [
            job(self.runs[PARENT], 'Dispatch the eligible DEV cycle', [
                {'name': 'Record the dispatch intent', 'conclusion': 'success'},
                {'name': runner.SCHEDULE_POST_STEP, 'conclusion': 'success', 'started_at': stamp('13:32:48'),
                 'completed_at': stamp('13:33:15')},
                {'name': 'Record the dispatched cycle', 'conclusion': 'success'},
            ]),
        ]
        self.jobs[CHILD] = [job(self.runs[CHILD], 'Run the DEV cycle', [
            {'name': 'Run the cycle', 'conclusion': 'failure'}, {'name': 'Upload the cycle record', 'conclusion': 'success'},
        ])]
        self.jobs[SIGN] = [job(self.runs[SIGN], 'Sign and attest the unit by digest', [
            {'name': 'Read back the signature and attestations by digest', 'conclusion': 'success'},
        ])]
        target = f'/compare/{SOURCE}...{HEAD}'
        affected = ['.github/artifact-retention.json', '.github/workflows/cycle-schedule.yml',
                    'build_tests/test_cycle_runner.py', 'pipeline/identity/matriz-identidades-autonomia.json',
                    'pipeline/scripts/cycle_runner.py', 'tests/contracts/test_cycle_schedule_workflow.py',
                    'docs/engineering/matriz-identidades-autonomia.md']
        self.comparison = {
            'status': 'ahead', 'ahead_by': 20, 'behind_by': 0, 'total_commits': 20,
            'base_commit': {'sha': SOURCE}, 'merge_base_commit': {'sha': SOURCE},
            'commits': [{'sha': format(n, '040x')} for n in range(19)] + [{'sha': HEAD}],
            'files': [{'filename': path, 'status': 'modified'} for path in affected],
            'url': f'https://api.github.com/repos/{runner.REPOSITORY}{target}',
            'html_url': f'https://github.com/{runner.REPOSITORY}{target}',
        }
        try:
            runner.judge_compare(self.comparison, SOURCE, HEAD)
        except runner.Hold as hold:
            self.hold = {'code': hold.code, 'detail': hold.detail, 'evidence': deepcopy(hold.evidence),
                         'stage': 'register', 'units': [UNIT], 'expected_title': None, 'observed_title': None}
        self.decision = {
            'record': 'cycle-schedule-decision', 'schema_version': 1, 'repository': runner.REPOSITORY,
            'evaluation': {'sha': SOURCE, 'run_id': str(PARENT), 'attempt': '1', 'evaluated_at': stamp('13:31:48'),
                           'window': {'id': WINDOW, 'seconds': 86400}},
            'trigger': {'event': 'schedule'}, 'verdict': {'decision': 'ELIGIBLE', 'eligible': [UNIT]},
            'units': [{'unit': UNIT, 'decision': 'ELIGIBLE', 'action': 'CYCLE', 'pin_update': None,
                       'dedup_key': runner.MOVED_HOLD_KEY, 'window': WINDOW}],
        }
        self.document = {
            'record': runner.RECORD, 'schema_version': runner.SCHEMA, 'repository': runner.REPOSITORY,
            'outcome': 'HOLD', 'hold': self.hold, 'decisions': [],
            'cycle': {'window': runner.cycle_window(str(CHILD)), 'units': [UNIT], 'source_sha': SOURCE,
                      'run_id': str(CHILD), 'attempt': '1', 'op_id': runner.cycle_op_id(str(CHILD), '1'), 'config_sha256': 'a' * 64},
            'continuity': {'initial_sha': SOURCE, 'build_sha': SOURCE, 'advances': []},
            'stages': [{'stage': stage, 'workflow': runner.STAGE_WORKFLOW[stage], 'units': [UNIT], 'sha': SOURCE,
                        'run_id': run, 'attempt': 1, 'step_sha256': 'a' * 64, 'url': runner.run_url(runner.REPOSITORY, run),
                        'conclusion': 'success', 'dispatch_outcome': 'DISPATCHED'}
                       for stage, run in (('build', BUILD), ('sign', SIGN))],
        }
        self.seal_source()
        self.publish = {f'{member}.json': {'repository': runner.REGISTRY_PREFIX + member, 'published_digest': digest,
                                          'expected_index_digest': digest, 'read_back_digest': digest, 'read_back_matches': True}
                        for member, digest in runner.MOVED_HOLD_DIGESTS.items()}
        self.signatures = {f'{member}/read-back-signature.json': [{'critical': {'image': {'docker-manifest-digest': digest}}}]
                           for member, digest in runner.MOVED_HOLD_DIGESTS.items()}
        self.seal('publish', BUILD, 'publish-evidence-1', self.publish)
        self.seal('sign', SIGN, 'signing-evidence-1', self.signatures)
        self.stable = {
            'record': 'health-collection-reading', 'schema_version': 1, 'reading': 'catalog', 'environment': 'DEV',
            'op_id': f'op-promote-r{READBACK}-a1', 'window': runner.MOVED_HOLD_READBACK_WINDOW, 'failure': None,
            'complete': True,
            'guard': {'allowed': {service: sorted(operations) for service, operations in
                                  runner._sibling('health_collect_guard').READ_OPERATIONS.items()},
                      'seen': ['ecr DescribeImages', 's3 GetObject', 's3 ListObjectVersions', 'sts AssumeRoleWithWebIdentity'],
                      'refused': []},
            'catalog': {'writes': {}, 'plan_report_sha256': 'a' * 64, 'approval': None,
                        'stable': {member: {'read': 'CONCLUDED', 'digest': runner.MOVED_HOLD_STABLE.get(member)}
                                   for _, members in CATALOG for member in members}},
        }
        self.plan_record = {key: deepcopy(value) for key, value in self.stable.items() if key != 'catalog'}
        self.plan_record['reading'] = 'plan'
        self.plan_record['plan'] = {'read': 'CONCLUDED', 'report_sha256': 'a' * 64}
        producer = {'repository': runner.REPOSITORY, 'repository_id': 1234, 'owner_id': 3456}
        previous = {'release_id': runner.MOVED_HOLD_STABLE_RELEASE, 'producer': producer}
        self.plan = {'record': 'operation-report', 'schema_version': 2, 'command': 'plan', 'environment': 'DEV',
                     'op_id': self.stable['op_id'], 'window': self.stable['window'], 'error': None,
                     'preflight': {'result': 'MATCH'}, 'provenance': {'executor': {'revision': HEAD}, 'config_sha256': 'b' * 64},
                     'plan': {'status': 'BLOCKED', 'environment': 'DEV', 'op_id': self.stable['op_id'],
                              'resume': False, 'requested': None, 'decisions': [{'release': deepcopy(previous)}]}}
        self.destination = {
            'record': 'dev-continuity-hold-destination-read', 'schema_version': 1,
            'approval': {'read': 'CONCLUDED', 'state': 'ABSENT',
                         'release': {'producer': dict(producer), 'release_id': runner.MOVED_HOLD_RELEASE}},
            'release_inventory': {'prefix': 'v2/DEV/releases/', 'complete': True, 'records': [
                {'release': deepcopy(previous), 'members': dict(runner.MOVED_HOLD_STABLE)},
            ]},
        }
        self.stable['catalog']['continuity_hold'] = self.destination
        self.runs[READBACK] = self.run(READBACK, 'health-collect-dev.yml',
                                      f'health collection DEV window {runner.MOVED_HOLD_READBACK_WINDOW}',
                                      '16:00:00', '16:06:00', sha=HEAD)
        self.jobs[READBACK] = [job(self.runs[READBACK], 'Health collection DEV', [
            {'name': 'Read 1 of 3 - plan (the CLI in-process, under the guard)', 'conclusion': 'success'},
            {'name': 'Read 3 of 3 - the catalog through the ports (under the guard)', 'conclusion': 'success'},
        ])]
        self.seal_stable()

    @staticmethod
    def run(run_id, workflow, title, began, ended, *, sha=SOURCE, conclusion='success', event='workflow_dispatch'):
        return {'id': run_id, 'run_attempt': 1, 'path': f'.github/workflows/{workflow}', 'event': event, 'head_sha': sha,
                'display_title': title, 'head_branch': 'develop', 'status': 'completed', 'conclusion': conclusion,
                'repository': {'full_name': runner.REPOSITORY, 'id': 1234, 'owner': {'id': 3456}},
                'head_repository': {'id': 1234},
                'created_at': stamp(began), 'run_started_at': stamp(began), 'updated_at': stamp(ended),
                'triggering_actor': {'login': 'github-actions[bot]'}}

    def seal(self, kind, run, name, members):
        identifier = runner.MOVED_HOLD_ARTIFACTS[kind][0] if kind in runner.MOVED_HOLD_ARTIFACTS else READBACK + 1
        data = BytesIO()
        with ZipFile(data, 'w') as archive:
            for member, content in members.items():
                archive.writestr(member, json.dumps(content, sort_keys=True))
        payload = data.getvalue()
        digest = 'sha256:' + sha256(payload).hexdigest()
        self.zips[identifier] = payload
        self.artifacts[identifier] = {'id': identifier, 'name': name, 'expired': False, 'digest': digest,
                                      'workflow_run': {'id': run, 'head_sha': self.runs[run]['head_sha'],
                                                       'repository_id': 1234, 'head_repository_id': 1234, 'head_branch': 'develop'}}
        if kind in runner.MOVED_HOLD_ARTIFACTS:
            self.pins[kind] = (identifier, digest)

    def seal_source(self):
        self.seal('decision', PARENT, f'cycle-schedule-decision-r{PARENT}-a1', {'cycle-schedule-decision.json': self.decision})
        artifact, digest = self.pins['decision']
        service = runner.ScheduledDispatch(SOURCE, PARENT, 1, artifact, digest.removeprefix('sha256:'), self, self, lambda: NOW)
        self.runs[CHILD]['display_title'] = service.request(self.selection)['correlation']['expected_display_title']
        self.document['schedule_decision'] = service.intent(self.selection)
        self.seal('intent', PARENT, service.intent_name(runner.MOVED_HOLD_KEY), {'intent.json': service.intent(self.selection)})
        self.seal('receipt', PARENT, service.receipt_name(runner.MOVED_HOLD_KEY),
                  {'dispatch-receipt.json': service.receipt(self.selection, CHILD)})
        self.seal_cycle()

    def seal_cycle(self):
        self.seal('cycle', CHILD, f'cycle-dev-record-r{CHILD}-a1', {runner.RECORD_FILE: self.document})

    def seal_stable(self, *, bind_plan=True):
        if bind_plan:
            digest = sha256(json.dumps(self.plan, sort_keys=True).encode()).hexdigest()
            self.plan_record['plan']['report_sha256'] = digest
            self.stable['catalog']['plan_report_sha256'] = digest
        self.seal('readback', READBACK, f'factory-v2-dev-health-collect-reports-r{READBACK}-a1',
                  {'catalog.record.json': self.stable, 'collection.json': {'complete': True},
                   'plan.record.json': self.plan_record, 'plan.json': self.plan})

    def get(self, path, query):
        self.reads.append((path, query))
        if path.endswith(f'/compare/{SOURCE}...{HEAD}'):
            return 200, deepcopy(self.comparison)
        if path.startswith(f'{ACTIONS}/runs/'):
            raw, *parts = path.removeprefix(f'{ACTIONS}/runs/').split('/')
            run = int(raw)
            if not parts or parts == ['attempts', '1']:
                return 200, deepcopy(self.runs[run])
            if parts == ['artifacts']:
                rows = [artifact for artifact in self.artifacts.values() if artifact['workflow_run']['id'] == run]
                return 200, {'total_count': len(rows), 'artifacts': deepcopy(rows)}
            if parts == ['attempts', '1', 'jobs']:
                rows = self.jobs.get(run, [])
                return 200, {'total_count': len(rows), 'jobs': deepcopy(rows)}
        if path.startswith(f'{ACTIONS}/workflows/') and path.endswith('/runs'):
            workflow = path.split('/')[-2]
            if workflow in self.listings:
                return 200, deepcopy(self.listings[workflow])
            rows = [run for run in self.runs.values() if run['path'] == f'.github/workflows/{workflow}']
            return 200, {'total_count': len(rows), 'workflow_runs': deepcopy(rows)}
        return 404, {}

    def artifact_zip(self, repository, identifier):
        assert repository == runner.REPOSITORY
        self.downloads.append(identifier)
        return self.zips[identifier]

    def row(self):
        return dict(self.runs[CHILD], units=[UNIT], created=adapter._epoch(self.runs[CHILD]['created_at']))

    def classify(self, row=None, *, reader=None, head=HEAD):
        with patch.object(runner, 'MOVED_HOLD_ARTIFACTS', self.pins):
            return runner.moved_hold_status(reader or self, self, self.row() if row is None else row, head, NOW)


class MovedHoldTests(unittest.TestCase):
    def setUp(self):
        self.evidence = Evidence()

    def assert_open(self, code, **kwargs):
        result = self.evidence.classify(**kwargs)
        self.assertEqual((result['state'], result.get('code')), ('OPEN_HOLD', code))
        return result

    def test_closure_is_reproducible_and_preserves_the_original_and_effects(self):
        zips = deepcopy(self.evidence.zips)
        records = deepcopy(self.evidence.runs)
        counted = schedule.CountingReader(self.evidence, 400)
        closed = self.evidence.classify(reader=counted)
        self.assertEqual(closed, self.evidence.classify(reader=counted))
        self.assertEqual(closed['state'], runner.MOVED_CLOSED)
        self.assertEqual((closed['key'], closed['window'], closed['attempts_used'], closed['max_attempts']),
                         (runner.MOVED_HOLD_KEY, WINDOW, 1, 3))
        self.assertEqual(closed['effects']['unregistered_digests'], runner.MOVED_HOLD_DIGESTS)
        self.assertEqual(closed['readback']['digests'], runner.MOVED_HOLD_STABLE)
        self.assertEqual(closed['readback']['release_inventory'], {
            'release_records_read': 1, 'held_release_registered': False, 'held_approval': 'ABSENT'})
        self.assertTrue(all(item['matching_dispatches'] == 0 for item in closed['downstream']['workflows'].values()))
        self.assertEqual(counted.made, len(self.evidence.reads) + 2 * len(self.evidence.downloads))
        self.assertEqual((records, zips), (self.evidence.runs, self.evidence.zips))
        self.assertNotIn('dev_result', closed)
        self.assertFalse(hasattr(self.evidence, 'dispatch'))
        self.assertFalse(hasattr(self.evidence, 'write'))

    def test_wrong_run_attempt_or_scope(self):
        for change in ({'id': CHILD + 1}, {'run_attempt': 2}, {'head_sha': HEAD}, {'units': ['go1-25']}):
            with self.subTest(change=change):
                self.assert_open('HOLD_PROOF_SCOPE', row=dict(self.evidence.row(), **change))
        self.assert_open('HOLD_PROOF_CONTINUITY', head='0' * 40)
        self.evidence.comparison['files'][-1]['filename'] = 'pipeline/unadmitted.py'
        self.assert_open('HOLD_PROOF_CONTINUITY')

    def test_terminal_code_outside_the_admitted_continuity_stop(self):
        self.evidence.document['hold']['code'] = 'RETRY_NOT_AUTHORIZED'
        self.evidence.seal_cycle()
        self.assert_open('HOLD_PROOF_CYCLE')

    def test_wrong_release_or_attempt_in_submitted_evidence(self):
        build = self.evidence.document['stages'][0]
        build['attempt'] = 2
        self.evidence.seal_cycle()
        self.assert_open('HOLD_PROOF_CYCLE')
        build.update(attempt=1, run_id=BUILD + 50, url=runner.run_url(runner.REPOSITORY, BUILD + 50))
        self.evidence.seal_cycle()
        self.assert_open('HOLD_PROOF_CYCLE')

    def test_unknown_effect_in_original_prefix_and_missing_terminal_proof(self):
        self.evidence.document['stages'][1]['dispatch_outcome'] = 'DISPATCHED_UNREAD'
        self.evidence.seal_cycle()
        self.assert_open('HOLD_PROOF_CYCLE')
        self.evidence.artifacts.pop(self.evidence.pins['cycle'][0])
        self.assert_open('HOLD_PROOF_ARTIFACT')

    def test_subsequent_register_or_unreadable_history_prevents_closing(self):
        workflow = runner.STAGE_WORKFLOW['register']
        title = f'register DEV Release {runner.MOVED_HOLD_RELEASE}'
        late = self.evidence.run(READBACK + 50, workflow, title, '14:00:00', '14:01:00', conclusion='failure')
        self.evidence.runs[late['id']] = late
        self.assert_open('HOLD_PROOF_DOWNSTREAM_DISPATCH')
        late['display_title'] = 'a registration whose release cannot be proven'
        self.assert_open('HOLD_PROOF_DESTINATION_UNKNOWN')
        self.evidence.listings[workflow] = {'total_count': 1, 'workflow_runs': []}
        self.assert_open('HOLD_PROOF_DESTINATION_UNKNOWN')

    def test_each_downstream_workflow_recognizes_the_release_in_its_protected_title(self):
        templates = {
            'register': 'register DEV Release {}',
            'consumer_smoke': 'consumer smoke DEV go1-26 {}',
            'approve': 'approve DEV Release {} by policy',
            'promote': 'promote DEV {} window dev-v2-cycle-r123',
            'independent_read': 'independent DEV release {}',
        }
        for stage, title in templates.items():
            with self.subTest(stage=stage):
                run_id = READBACK + 50
                later = self.evidence.run(run_id, runner.STAGE_WORKFLOW[stage], title.format('r1-a1'),
                                          '14:00:00', '14:01:00')
                self.evidence.runs[run_id] = later
                self.assertEqual(self.evidence.classify()['state'], runner.MOVED_CLOSED)
                later['display_title'] = title.format(runner.MOVED_HOLD_RELEASE)
                self.assert_open('HOLD_PROOF_DOWNSTREAM_DISPATCH')
                del self.evidence.runs[run_id]

    def test_missing_and_wrong_signature_or_stable_evidence(self):
        first = self.evidence.signatures['go1-26/read-back-signature.json'][0]
        first['critical']['image']['docker-manifest-digest'] = 'sha256:' + '0' * 64
        self.evidence.seal('sign', SIGN, 'signing-evidence-1', self.evidence.signatures)
        self.assert_open('HOLD_PROOF_EFFECT')
        first['critical']['image']['docker-manifest-digest'] = runner.MOVED_HOLD_DIGESTS[UNIT]
        self.evidence.seal('sign', SIGN, 'signing-evidence-1', self.evidence.signatures)
        stable = self.evidence.stable['catalog']['stable']
        stable[UNIT]['digest'] = runner.MOVED_HOLD_DIGESTS[UNIT]
        self.evidence.seal_stable()
        self.assert_open('HOLD_PROOF_STABLE_DIVERGENT')
        self.evidence.runs.pop(READBACK)
        self.assert_open('HOLD_PROOF_STABLE_NOT_READ')

    def test_matching_publish_and_signature_zips_cannot_change_the_admitted_digest(self):
        digest = 'sha256:' + '0' * 64
        entry = self.evidence.publish[f'{UNIT}.json']
        entry.update(published_digest=digest, expected_index_digest=digest, read_back_digest=digest)
        signature = self.evidence.signatures[f'{UNIT}/read-back-signature.json'][0]
        signature['critical']['image']['docker-manifest-digest'] = digest
        self.evidence.seal('publish', BUILD, 'publish-evidence-1', self.evidence.publish)
        self.evidence.seal('sign', SIGN, 'signing-evidence-1', self.evidence.signatures)
        self.assert_open('HOLD_PROOF_EFFECT')

    def test_incomplete_or_mutating_health_report_cannot_close(self):
        self.evidence.stable['catalog']['writes'] = {'ecr PutImage': 1}
        self.evidence.seal_stable()
        self.assert_open('HOLD_PROOF_STABLE_DIVERGENT')
        self.evidence.stable['catalog']['writes'] = {}
        self.evidence.stable['catalog']['stable'].pop(UNIT + '-dev')
        self.evidence.seal_stable()
        self.assert_open('HOLD_PROOF_STABLE_DIVERGENT')

    def test_refused_operations_or_an_incongruent_allowlist_keep_hold(self):
        for reading in (self.evidence.plan_record, self.evidence.stable):
            guard = deepcopy(reading['guard'])
            altered = [
                dict(guard, refused=['s3 PutObject']),
                dict(guard, allowed={**guard['allowed'], 's3': [*guard['allowed']['s3'], 'PutObject']}),
            ]
            for replacement in altered:
                with self.subTest(reading=reading['reading'], refused=replacement['refused']):
                    reading['guard'] = replacement
                    self.evidence.seal_stable()
                    self.assert_open('HOLD_PROOF_RELEASE_INVENTORY')
            reading['guard'] = guard

    def test_readback_never_closes_a_release_the_plan_or_catalog_references(self):
        decisions = self.evidence.plan['plan']['decisions']
        entry = deepcopy(decisions[0])
        entry['release']['release_id'] = runner.MOVED_HOLD_RELEASE
        decisions.append(entry)
        self.evidence.seal_stable()
        self.assert_open('HOLD_PROOF_RELEASE_PRESENT')
        decisions.pop()
        self.evidence.stable['catalog']['approval'] = {'read': 'CONCLUDED', 'release': runner.MOVED_HOLD_RELEASE}
        self.evidence.seal_stable()
        self.assert_open('HOLD_PROOF_RELEASE_PRESENT')

    def test_unlinked_plan_or_wrong_producer_keeps_the_hold(self):
        read = self.evidence.plan_record['plan']
        read['report_sha256'] = 'b' * 64
        self.evidence.seal_stable(bind_plan=False)
        self.assert_open('HOLD_PROOF_RELEASE_INVENTORY')
        release = self.evidence.plan['plan']['decisions'][0]['release']
        release['producer']['repository_id'] += 1
        self.evidence.seal_stable()
        self.assert_open('HOLD_PROOF_RELEASE_INVENTORY')

    def test_the_plan_member_must_hash_to_both_receipts_even_when_they_agree(self):
        self.evidence.plan['plan']['status'] = 'NOTHING_TO_DO'
        self.evidence.seal_stable(bind_plan=False)
        self.assert_open('HOLD_PROOF_RELEASE_INVENTORY')

    def test_waived_or_unread_targeted_approval_and_incomplete_inventory_keep_hold(self):
        catalog = self.evidence.stable['catalog']
        catalog.pop('continuity_hold')
        self.evidence.seal_stable()
        self.assert_open('HOLD_PROOF_RELEASE_INVENTORY')
        catalog['continuity_hold'] = self.evidence.destination
        approval = self.evidence.destination['approval']
        approval['read'] = 'INDETERMINATE'
        self.evidence.seal_stable()
        self.assert_open('HOLD_PROOF_RELEASE_INVENTORY')
        approval.update(read='CONCLUDED', state='PRESENT')
        self.evidence.seal_stable()
        self.assert_open('HOLD_PROOF_RELEASE_PRESENT')
        approval['state'] = 'ABSENT'
        self.evidence.destination['release_inventory']['complete'] = False
        self.evidence.seal_stable()
        self.assert_open('HOLD_PROOF_RELEASE_INVENTORY')

    def test_a_retained_digest_referenced_under_another_producer_or_stable_is_refused(self):
        records = self.evidence.destination['release_inventory']['records']
        records.append({
            'release': {'producer': {'repository': 'example/other', 'repository_id': 4321, 'owner_id': 6543},
                        'release_id': 'r123-a1'},
            'members': {'go1-25': runner.MOVED_HOLD_DIGESTS[UNIT]},
        })
        self.evidence.seal_stable()
        self.assert_open('HOLD_PROOF_RELEASE_PRESENT')
        records.pop()
        self.evidence.stable['catalog']['stable']['go1-25']['digest'] = runner.MOVED_HOLD_DIGESTS[UNIT]
        self.evidence.seal_stable()
        self.assert_open('HOLD_PROOF_STABLE_DIVERGENT')

    def test_wrong_dispatch_receipt_origin_and_zip_hash(self):
        identifier = self.evidence.pins['receipt'][0]
        artifact = self.evidence.artifacts[identifier]
        artifact['workflow_run']['head_sha'] = HEAD
        self.assert_open('HOLD_PROOF_ARTIFACT')
        artifact['workflow_run']['head_sha'] = SOURCE
        self.evidence.zips[identifier] += b'tampered'
        self.assert_open('HOLD_PROOF_DIGEST')

    def test_a_different_triggering_actor_cannot_claim_the_scheduled_child(self):
        self.evidence.runs[CHILD]['triggering_actor']['login'] = 'another-actor'
        self.assert_open('HOLD_PROOF_PARENT')

    def test_another_open_cycle_or_reexecution_preserves_hold(self):
        old = self.evidence.runs[CHILD]
        resume = self.evidence.run(READBACK + 50, runner.WORKFLOW_FILE, f'cycle DEV {UNIT} at {SOURCE} resume {CHILD}-a1',
                                   '14:00:00', '14:01:00')
        self.evidence.runs[resume['id']] = resume
        self.assert_open('HOLD_PROOF_OTHER_CYCLE')
        del self.evidence.runs[resume['id']]
        self.evidence.listings[runner.WORKFLOW_FILE] = {'total_count': 1, 'workflow_runs': [dict(old, run_attempt=2)]}
        self.assert_open('HOLD_PROOF_OTHER_CYCLE')

    def test_an_older_open_cycle_with_an_independent_key_preserves_hold(self):
        identifier = CHILD - 1
        earlier = self.evidence.run(identifier, runner.WORKFLOW_FILE, f'cycle DEV {UNIT} at {SOURCE}',
                                    '12:00:00', '12:05:00', conclusion=None)
        earlier['status'] = 'in_progress'
        self.evidence.runs[identifier] = earlier
        self.assert_open('HOLD_PROOF_OTHER_CYCLE')
        for field in ('created_at', 'run_started_at', 'updated_at'):
            earlier[field] = earlier[field].replace('2026-12-03', '2026-12-02')
        self.assert_open('HOLD_PROOF_OTHER_CYCLE')

    def test_ignoring_a_completed_earlier_cycle_requires_terminal_proof(self):
        identifier = CHILD - 1
        self.evidence.runs[identifier] = self.evidence.run(
            identifier, runner.WORKFLOW_FILE, f'cycle DEV {UNIT} at {SOURCE}', '12:00:00', '12:05:00')
        with patch.object(runner.ScheduledDispatch, 'cycle_history') as history:
            history.return_value.record_of.return_value = ('HOLD', {})
            self.assert_open('HOLD_PROOF_OTHER_CYCLE')
            history.return_value.record_of.return_value = ('COMPLETE', {})
            self.assertEqual(self.evidence.classify()['state'], runner.MOVED_CLOSED)

    def test_incomplete_check_at_read_limit_cannot_close(self):
        counted = schedule.CountingReader(self.evidence, 400)
        counted.made = 392
        try:
            outcome = self.evidence.classify(reader=counted)
        except schedule.BudgetExceeded:
            pass
        else:
            self.assertEqual(outcome['state'], 'OPEN_HOLD')
        self.assertTrue(counted.exceeded)
        self.assertLessEqual(counted.made, 400)

    def test_evaluator_keeps_the_global_hold_when_the_readback_is_absent(self):
        evaluation = self.evaluation()
        self.evidence.runs.pop(READBACK)
        with patch.object(runner, 'MOVED_HOLD_ARTIFACTS', self.evidence.pins):
            decision = evaluation.decide(UNIT)
        self.assertEqual((decision['code'], decision['data']['closure_code']), ('UNIT_OPEN_HOLD', 'HOLD_PROOF_STABLE_NOT_READ'))
        self.assertEqual(decision['data']['run'], CHILD)

    def evaluation(self, now=NOW):
        result = schedule.Evaluation(sha=HEAD, context={}, params={'window_seconds': 86400, 'max_baseline_age_days': 90},
                                     units=[UNIT], reader=self.evidence, fetcher=self.evidence, ask=None,
                                     workflows=ROOT / '.github/workflows', root=ROOT, now=now)
        result.catalog, result._rows = CATALOG, [self.evidence.row()]
        return result

    def test_evaluation_uses_the_prior_baseline_and_retains_the_consumed_key(self):
        basis = {part: '1' * 64 for part in schedule.BASIS}
        second = {'reasons': ['WOLFI_CHANGED'], 'upstream': [], 'wolfi': {'changed_count': 1, 'changed': [
            {'package': 'busybox', 'arch': 'x86_64', 'available': '1.38.0-r4'},
        ]}}
        key_basis = schedule._second_source_basis(basis, second)
        old_key = schedule.dedup_key(UNIT, key_basis, WINDOW)
        closure = {**self.evidence.classify(), 'key': old_key}
        self.assertEqual(closure['state'], runner.MOVED_CLOSED)
        for now in (NOW, NOW + 86400):
            evaluation = self.evaluation(now)
            with (patch.object(runner, 'moved_hold_status', return_value=closure),
                  patch.object(evaluation, 'basis', return_value=basis),
                  patch.object(evaluation, 'second_source', return_value=second)):
                state = evaluation.baseline_state(UNIT)
                decision = evaluation.decide(UNIT)
            self.assertEqual((state[0], state[1]['release']), ('EVIDENCE', runner.MOVED_HOLD_STABLE_RELEASE))
            if now == NOW:
                self.assertEqual((decision['code'], decision['data']['runs']), ('KEY_ALREADY_STARTED', [CHILD]))
            else:
                self.assertEqual((decision['decision'], decision['action']), ('ELIGIBLE', 'CYCLE'))
                self.assertEqual(decision['dedup_key'], schedule.dedup_key(UNIT, key_basis, evaluation.window))
                self.assertNotEqual(decision['dedup_key'], old_key)
