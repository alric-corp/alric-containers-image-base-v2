"""Offline continuity of the protected mechanical PIN checkpoint across fresh cron processes."""
import copy
import hashlib
import importlib.util
import io
import re
import unittest
import zipfile
from pathlib import Path


SCRIPTS = Path(__file__).resolve().parents[1] / 'pipeline/scripts'


def load(name):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / (name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


history = load('cycle_pin_history')
runner = load('cycle_runner')
SHA = 'a' * 40
OLD_KEY, NEW_KEY = '1' * 64, '2' * 64
REPO = runner.REPOSITORY


class GitHub:
    """Unfiltered pages of sequence numbers, attempt-one jobs, and immutable ZIPs in distinct runs."""
    def __init__(self):
        self.runs = {k: {} for k in history.BASE}
        self.steps = {}
        self.artifacts = {}
        self.data = {}
        self.reads = []
        self.posts = []
        self.denied = set()
        self.hidden_artifacts = set()

    def run(self, workflow, number, *, event=None, title=None, status='completed', attempt=1):
        prefix = 100000 if workflow == history.SCHEDULE else 200000
        identifier = prefix + number
        row = {'id': identifier, 'run_number': number, 'run_attempt': attempt, 'path': '.github/workflows/' + workflow,
               'event': event or ('schedule' if workflow == history.SCHEDULE else 'workflow_dispatch'),
               'head_branch': 'develop', 'head_sha': SHA, 'repository': {'full_name': REPO}, 'display_title': title or 'schedule',
               'created_at': '2026-12-01T00:00:00Z', 'status': status, 'conclusion': 'success' if status == 'completed' else None}
        self.runs[workflow][number] = row
        return identifier

    def sender(self, identifier, keys, *, unsent=()):
        self.steps[identifier] = [dict(name=history.UPLOAD, status='completed', conclusion='skipped', number=1),
                                  dict(name=runner.PIN_POST_STEP + ' '.join(sorted(keys)), status='completed', conclusion='success', number=2)]
        if unsent:
            self.steps[identifier].append(dict(name=runner.PIN_UNSENT_STEP + ' '.join(sorted(unsent)), status='completed', conclusion='success', number=3))

    def current(self, number, keys=(NEW_KEY,), *, charged=0, limit=400):
        identifier = self.run(history.SCHEDULE, number, status='in_progress')
        self.sender(identifier, keys)
        service = runner.ScheduledPins(SHA, identifier, 1, 1, 'd' * 64, self, self, lambda: 0)
        service.repository_id = '123'
        service.pre_pin_workflows = {SHA: False}
        service.reader = service.schedule.CountingReader(self, limit)
        service.reader.charge(charged)
        return service

    def save(self, service, document):
        identifier = len(self.artifacts) + 1
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, 'w') as archive:
            archive.writestr(history.MEMBER, runner.adapter.canonical(document))
        data = stream.getvalue()
        digest = hashlib.sha256(data).hexdigest()
        self.data[identifier] = data
        self.artifacts[identifier] = dict(id=identifier, name=history.ARTIFACT, expired=False, digest='sha256:' + digest,
                                         workflow_run=dict(id=service.run, head_sha=SHA, head_branch='develop', repository_id=123,
                                                           head_repository_id=123))
        self.steps[service.run] = [s for s in self.steps[service.run] if s['name'] != history.UPLOAD]
        self.steps[service.run].append(dict(name=history.UPLOAD, status='completed', conclusion='success', number=1))
        return identifier, digest, document['reads']

    def artifact_zip(self, repository, identifier):
        if repository != REPO or identifier not in self.data:
            raise RuntimeError('unknown ZIP')
        return self.data[identifier]

    def dispatch(self, request):
        self.posts.append(request)
        raise AssertionError('history may only read')

    def get(self, path, query):
        self.reads.append((path, query))
        endpoint = path.removeprefix('/repos/' + REPO + '/actions/')
        if endpoint in self.denied:
            return 404, {}
        def page(field, rows):
            size, start = query['per_page'], (query['page'] - 1) * query['per_page']
            return 200, {'total_count': len(rows), field: copy.deepcopy(rows[start:start + size])}
        if endpoint == 'artifacts':
            return page('artifacts', sorted((a for i, a in self.artifacts.items() if i not in self.hidden_artifacts), key=lambda r: -r['id']))
        if workflow := re.fullmatch(r'workflows/([^/]+)/runs', endpoint):
            if set(query) != {'page', 'per_page'}:
                raise AssertionError('a history page must represent every workflow event and branch')
            return page('workflow_runs', sorted(self.runs[workflow[1]].values(), key=lambda r: -r['run_number']))
        if artifact := re.fullmatch(r'artifacts/(\d+)', endpoint):
            return 200, copy.deepcopy(self.artifacts[int(artifact[1])])
        match = re.fullmatch(r'runs/(\d+)/(attempts/1(?:/jobs)?|artifacts)', endpoint)
        if not match:
            return 404, {}
        identifier = int(match[1])
        if match[2] == 'artifacts':
            return page('artifacts', [a for a in self.artifacts.values() if a['workflow_run']['id'] == identifier])
        row = next((r for r in self.runs[history.SCHEDULE].values() if r['id'] == identifier), None)
        if not row:
            return 404, {}
        if match[2] == 'attempts/1':
            return 200, dict(row, run_attempt=1)
        return page('jobs', [dict(id=identifier * 10, run_id=identifier, name=history.JOB, run_attempt=1, head_sha=SHA,
                                  status=row['status'], conclusion=row['conclusion'], steps=self.steps.get(identifier, [
                                      dict(name=history.UPLOAD, status='completed', conclusion='skipped', number=1),
                                      dict(name=runner.PIN_POST_STEP.rstrip(), status='completed', conclusion='skipped', number=2)]))])


class PinHistoryTests(unittest.TestCase):
    def setUp(self):
        self.github = GitHub()

    def test_397_parents_make_partial_progress_then_renew_in_constant_tail_cost(self):
        gh = self.github
        for n in range(19, 416):
            gh.run(history.SCHEDULE, n)
        gh.sender(100021, [OLD_KEY])
        service = gh.current(416)
        partial = history.advance(service)
        self.assertFalse(partial.complete)
        stopped = partial.document['streams'][history.SCHEDULE]['cursor']
        self.assertGreater(stopped, 360)
        self.assertLess(stopped, 415)
        self.assertTrue(partial.prior(OLD_KEY))
        self.assertLessEqual(partial.document['reads'], 400)
        gh.save(service, partial.document)
        gh.run(history.SCHEDULE, 416)
        service = gh.current(417)
        gh.reads.clear()
        resumed = history.advance(service)
        self.assertTrue(resumed.complete, resumed.reason)
        self.assertTrue(resumed.prior(OLD_KEY))
        self.assertTrue(resumed.prior(NEW_KEY))
        self.assertEqual(resumed.document['streams'][history.SCHEDULE]['cursor'], 416)
        self.assertLess(service.reader.made, 70)
        self.assertFalse(any(f'/runs/{100021}/' in path for path, _ in gh.reads))
        self.assertEqual(gh.posts, [])

    def test_1400_runs_advance_in_chunks_below_the_400_get_cap(self):
        gh = self.github
        for n in range(19, 1420):
            gh.run(history.SCHEDULE, n)
        cursors = []
        for n in range(1420, 1425):
            service = gh.current(n)
            view = history.advance(service)
            cursors.append(view.document['streams'][history.SCHEDULE]['cursor'])
            self.assertLessEqual(service.reader.made, 400)
            gh.save(service, view.document)
            gh.run(history.SCHEDULE, n)
            if view.complete:
                break
        self.assertTrue(view.complete, view.reason)
        self.assertGreater(len(cursors), 3)
        self.assertEqual(cursors, sorted(set(cursors)))
        self.assertEqual(gh.posts, [])

    def test_later_run_out_of_order_current_unsealed_and_recovery_bound_to_a1(self):
        gh = self.github
        service = gh.current(19)
        later = gh.run(history.SCHEDULE, 20, attempt=3)
        gh.sender(later, [OLD_KEY, NEW_KEY], unsent=[NEW_KEY])
        self.assertTrue((view := history.advance(service)).complete, view.reason)
        self.assertTrue(view.prior(OLD_KEY))
        self.assertFalse(view.prior(NEW_KEY))
        self.assertEqual(view.document['streams'][history.SCHEDULE], {'cursor': 18, 'tip': 20})
        self.assertEqual(view.document['senders'], {str(later): [OLD_KEY]})
        receipt = gh.save(service, view.document)
        service.reader = service.schedule.CountingReader(gh, 400)
        service.reader.charge(receipt[2])
        sending = history.advance(service, keys=[NEW_KEY], current_artifact=receipt)
        self.assertTrue(sending.complete, sending.reason)
        self.assertFalse(sending.prior(NEW_KEY))
        self.assertTrue(sending.prior(OLD_KEY))

    def test_older_checkpoint_can_expire_without_any_read_of_its_zip_or_jobs_in_sealed_prefix(self):
        gh = self.github
        service = gh.current(19)
        gh.sender(service.run, [OLD_KEY])
        first = gh.save(service, history.advance(service).document)
        gh.run(history.SCHEDULE, 19)
        service = gh.current(20)
        second = gh.save(service, history.advance(service).document)
        gh.artifacts[first[0]]['expired'] = True
        del gh.data[first[0]]
        gh.denied.update(('runs/100019/attempts/1/jobs', 'runs/100019/artifacts'))
        gh.run(history.SCHEDULE, 20)
        service = gh.current(21)
        renewed = history.advance(service)
        self.assertTrue(renewed.complete, renewed.reason)
        self.assertTrue(renewed.prior(OLD_KEY))
        self.assertFalse(gh.artifacts[second[0]]['expired'])

    def test_missing_parent_or_child_never_closes_a_gap(self):
        for workflow in (history.SCHEDULE, history.CONSUMER):
            with self.subTest(workflow=workflow):
                gh = GitHub()
                gh.run(workflow, history.BASE[workflow] + 2, title='mechanical update open nodejs22 ' + OLD_KEY)
                service = gh.current(21 if workflow == history.SCHEDULE else 19)
                view = history.advance(service)
                self.assertFalse(view.complete)
                self.assertEqual(view.document['streams'][workflow]['cursor'], history.BASE[workflow])
                self.assertEqual(gh.posts, [])

    def test_missing_consumer_keeps_partial_schedule_progress(self):
        gh = self.github
        gh.denied.add(f'workflows/{history.CONSUMER}/runs')
        gh.run(history.SCHEDULE, 19)
        view = history.advance(gh.current(20))
        self.assertFalse(view.complete)
        self.assertEqual(view.document['streams'][history.SCHEDULE]['cursor'], 19)

    def test_active_child_with_rendered_key_is_seen_unrendered_title_stays_open(self):
        gh = self.github
        gh.run(history.CONSUMER, 1, title='mechanical update open bad-unit malformed-key')
        identifier = gh.run(history.CONSUMER, 2, title='mechanical update open node js99 ' + OLD_KEY, status='in_progress')
        service = gh.current(19)
        view = history.advance(service)
        self.assertTrue(view.complete, view.reason)
        self.assertEqual(view.children('nodejs22', OLD_KEY), [identifier])
        self.assertEqual(view.children('nodejs22', NEW_KEY), [])
        self.assertEqual(view.document['streams'][history.CONSUMER]['cursor'], 1)
        gh.run(history.CONSUMER, 3, title='mechanical-update-open.yml', status='queued')
        view = history.advance(service)
        self.assertFalse(view.complete)
        self.assertEqual(view.document['streams'][history.CONSUMER]['cursor'], 1)

    def test_new_child_after_maintenance_is_seen_before_send_and_own_active_marker_is_required(self):
        gh = self.github
        service = gh.current(19)
        receipt = gh.save(service, history.advance(service).document)
        identifier = gh.run(history.CONSUMER, 1, title='mechanical update open nodejs22 ' + NEW_KEY)
        service.reader = service.schedule.CountingReader(gh, 400)
        service.reader.charge(receipt[2])
        view = history.advance(service, keys=[NEW_KEY], current_artifact=receipt)
        self.assertTrue(view.complete, view.reason)
        self.assertEqual(view.children('nodejs22', NEW_KEY), [identifier])
        gh.steps[service.run][0]['name'] = runner.PIN_POST_STEP + OLD_KEY
        view = history.advance(service, keys=[NEW_KEY], current_artifact=receipt)
        self.assertFalse(view.complete)

    def test_unrelated_artifact_name_cannot_override_the_authenticated_generation(self):
        gh = self.github
        first = gh.current(19)
        gh.sender(first.run, [OLD_KEY])
        old = gh.save(first, history.advance(first).document)
        gh.run(history.SCHEDULE, 19)
        second = gh.current(20)
        protected = gh.save(second, history.advance(second).document)
        # A different workflow can upload exactly the same artifact name on develop.
        # Its own API attempt identifies it and is never taken as a checkpoint.
        foreign = copy.deepcopy(gh.artifacts[protected[0]])
        foreign.update(id=900)
        foreign['workflow_run']['id'] = 800
        gh.artifacts[900] = foreign
        read = gh.get
        def with_foreign(path, query):
            if path.endswith('/runs/800/attempts/1'):
                return 200, dict(gh.runs[history.SCHEDULE][19], id=800, path='.github/workflows/unrelated.yml', event='workflow_dispatch')
            return read(path, query)
        gh.get = with_foreign
        gh.run(history.SCHEDULE, 20)
        gh.artifacts[old[0]]['expired'] = True
        view = history.advance(gh.current(21))
        self.assertTrue(view.complete, view.reason)
        self.assertTrue(view.prior(OLD_KEY))

    def test_disappearing_observed_tip_does_not_prove_absence_even_if_consumer_now_empty(self):
        gh = self.github
        gh.run(history.CONSUMER, 1, title='mechanical update open nodejs22 ' + OLD_KEY)
        one = gh.current(19)
        gh.save(one, history.advance(one).document)
        del gh.runs[history.CONSUMER][1]
        gh.run(history.SCHEDULE, 19)
        view = history.advance(gh.current(20))
        self.assertFalse(view.complete)
        self.assertEqual(view.children('nodejs22', OLD_KEY), [200001])

    def test_reversed_head_cannot_hide_a_higher_prior_sender(self):
        gh = self.github
        service = gh.current(19)
        gh.sender(gh.run(history.SCHEDULE, 20), [OLD_KEY])
        read = gh.get
        def reversed_page(path, query):
            status, body = read(path, query)
            if path.endswith(f'workflows/{history.SCHEDULE}/runs'):
                body['workflow_runs'].reverse()
            return status, body
        gh.get = reversed_page
        view = history.advance(service)
        self.assertFalse(view.complete)
        self.assertEqual(view.document['streams'][history.SCHEDULE]['cursor'], 18)
        self.assertEqual(gh.posts, [])

    def test_all_rows_including_the_archived_part_and_adjacent_pages_have_distinct_ordered_identities(self):
        for defect in ('older page overlaps', 'same identity on distinct pages', 'order below cursor'):
            with self.subTest(defect=defect):
                gh = GitHub()
                for number in range(1, 120):
                    gh.run(history.SCHEDULE, number, event='workflow_dispatch')
                service = gh.current(120)
                read = gh.get
                def overlapping_page(path, query):
                    status, body = read(path, query)
                    if path.endswith(f'workflows/{history.SCHEDULE}/runs') and query['page'] == 2:
                        rows = body['workflow_runs']
                        if defect == 'older page overlaps':
                            rows[0]['run_number'] = 21  # page 1 ends with 21
                        elif defect == 'same identity on distinct pages':
                            rows[-1]['id'] = 100120
                        else:
                            rows[-1], rows[-2] = rows[-2], rows[-1]
                    return status, body
                gh.get = overlapping_page
                view = history.advance(service)
                self.assertFalse(view.complete)
                self.assertEqual(gh.posts, [])

    def test_invalid_latest_generation_preserves_authenticated_predecessor_and_replays_every_new_sender(self):
        gh = self.github
        gh.run(history.SCHEDULE, 19)
        first = gh.current(20)
        gh.save(first, history.advance(first).document)
        gh.run(history.SCHEDULE, 20)
        gh.denied.add('runs/100019/attempts/1/jobs')  # genesis cannot substitute for the valid predecessor
        second = gh.current(21)
        gh.sender(second.run, [OLD_KEY])
        rejected = gh.save(second, history.advance(second).document)
        gh.steps[second.run][-1]['conclusion'] = 'cancelled'
        second.reader = second.schedule.CountingReader(gh, 400)
        second.reader.charge(rejected[2])
        with self.assertRaises(history.HistoryError):
            history.advance(second, keys=[OLD_KEY], current_artifact=rejected)
        gh.run(history.SCHEDULE, 21)
        for number in (22, 23):
            service = gh.current(number)
            view = history.advance(service)
            self.assertTrue(view.complete, view.reason)
            self.assertTrue(view.prior(OLD_KEY))
            self.assertEqual(view.document['streams'][history.SCHEDULE]['cursor'], number - 1)
            gh.save(service, view.document)
            gh.run(history.SCHEDULE, number)

    def test_uncertain_checkpoint_never_discards_a_consumer_tip_for_genesis_or_an_older_generation(self):
        for predecessor in (False, True):
            for failure in ('unreadable', 'expired'):
                with self.subTest(predecessor=predecessor, failure=failure):
                    gh = GitHub()
                    number = 19
                    if predecessor:
                        earlier = gh.current(number)
                        gh.save(earlier, history.advance(earlier).document)
                        gh.run(history.SCHEDULE, number)
                        number += 1
                    lost = gh.run(history.CONSUMER, 1, title='mechanical update open nodejs22 ' + OLD_KEY)
                    latest = gh.current(number)
                    original = history.advance(latest)
                    self.assertEqual(original.children('nodejs22', OLD_KEY), [lost])
                    identifier, _, _ = gh.save(latest, original.document)
                    gh.run(history.SCHEDULE, number)
                    del gh.runs[history.CONSUMER][1]
                    if failure == 'unreadable':
                        gh.denied.add(f'runs/{latest.run}/artifacts')
                    else:
                        gh.artifacts[identifier]['expired'] = True
                    following = gh.current(number + 1)
                    with self.assertRaises((history.HistoryError, runner.Hold)):
                        history.advance(following)
                    gh.denied.clear()
                    gh.artifacts[identifier]['expired'] = False
                    restored = history.advance(following)
                    self.assertFalse(restored.complete)
                    self.assertEqual(restored.children('nodejs22', OLD_KEY), [lost])
                    self.assertEqual(gh.posts, [])

    def test_discovery_cannot_accept_an_older_checkpoint_returned_before_an_unreadable_newer_one(self):
        gh = self.github
        first = gh.current(19)
        gh.save(first, history.advance(first).document)
        gh.run(history.SCHEDULE, 19)
        gh.run(history.CONSUMER, 1, title='mechanical update open nodejs22 ' + OLD_KEY)
        latest = gh.current(20)
        gh.save(latest, history.advance(latest).document)
        gh.run(history.SCHEDULE, 20)
        del gh.runs[history.CONSUMER][1]
        gh.denied.add(f'runs/{latest.run}/artifacts')
        read = gh.get
        def reordered(path, query):
            status, body = read(path, query)
            if path.endswith('/actions/artifacts'):
                body['artifacts'].reverse()
            return status, body
        gh.get = reordered
        with self.assertRaises(history.HistoryError):
            history.advance(gh.current(21))

    def test_successful_generation_omitted_from_discovery_must_be_recovered_with_its_consumer_floor(self):
        for predecessor in (False, True):
            for accessible in (False, True):
                with self.subTest(predecessor=predecessor, accessible=accessible):
                    gh = GitHub()
                    number = 19
                    if predecessor:
                        old = gh.current(number)
                        gh.save(old, history.advance(old).document)
                        gh.run(history.SCHEDULE, number)
                        number += 1
                    child = gh.run(history.CONSUMER, 1, title='mechanical update open nodejs22 ' + OLD_KEY)
                    source = gh.current(number)
                    receipt = gh.save(source, history.advance(source).document)
                    gh.run(history.SCHEDULE, number)
                    gh.hidden_artifacts.add(receipt[0])
                    if not accessible:
                        del gh.artifacts[receipt[0]]
                    del gh.runs[history.CONSUMER][1]
                    following = gh.current(number + 1)
                    if accessible:
                        view = history.advance(following)
                        self.assertFalse(view.complete)
                        self.assertEqual(view.children('nodejs22', OLD_KEY), [child])
                        self.assertEqual(view.document['streams'][history.CONSUMER]['tip'], 1)
                    else:
                        with self.assertRaises(history.HistoryError):
                            history.advance(following)
                    self.assertEqual(gh.posts, [])

    def test_hidden_older_number_can_cover_later_number_whose_zip_already_expired(self):
        gh = self.github
        gh.current(19)
        high = gh.current(20)
        old_id, _, _ = gh.save(high, history.advance(high).document)
        gh.run(history.SCHEDULE, 20)
        low = gh.current(19)
        trusted = history.advance(low)
        self.assertTrue(trusted.complete, trusted.reason)
        self.assertEqual(trusted.document['covered_uploads'], {'20': high.run})
        recent, _, _ = gh.save(low, trusted.document)
        gh.run(history.SCHEDULE, 19)
        del gh.artifacts[old_id]
        del gh.data[old_id]
        gh.hidden_artifacts.add(recent)
        recovered = history.advance(gh.current(21))
        self.assertTrue(recovered.complete, recovered.reason)
        self.assertEqual(recovered.document['streams'][history.SCHEDULE]['cursor'], 20)
        self.assertEqual(gh.posts, [])

    def test_recovered_schedule_tip_also_vetoes_a_disappearing_higher_manual_run(self):
        gh = self.github
        gh.current(20)
        gh.run(history.SCHEDULE, 21, event='workflow_dispatch')
        first = gh.current(19)
        artifact, _, _ = gh.save(first, history.advance(first).document)
        gh.run(history.SCHEDULE, 19)
        del gh.runs[history.SCHEDULE][21]
        gh.hidden_artifacts.add(artifact)
        recovered = history.advance(gh.current(20))
        self.assertFalse(recovered.complete)
        self.assertEqual(recovered.document['streams'][history.SCHEDULE]['tip'], 21)
        self.assertEqual(gh.posts, [])

    def test_partial_newer_producer_cannot_seal_an_older_unseen_successful_upload(self):
        gh = self.github
        for n in range(19, 60):
            gh.run(history.SCHEDULE, n)
        hidden = gh.current(60)
        gh.run(history.CONSUMER, 1, title='mechanical update open nodejs22 ' + OLD_KEY)
        identifier, _, _ = gh.save(hidden, history.advance(hidden).document)
        gh.run(history.SCHEDULE, 60)
        del gh.artifacts[identifier]
        del gh.runs[history.CONSUMER][1]
        partial = gh.current(61, limit=32)
        view = history.advance(partial)
        self.assertFalse(view.complete)
        self.assertLess(view.document['streams'][history.SCHEDULE]['cursor'], 60)
        gh.save(partial, view.document)
        gh.run(history.SCHEDULE, 61)
        with self.assertRaises(history.HistoryError):
            history.advance(gh.current(62))
        self.assertEqual(gh.posts, [])

    def test_incorporated_out_of_order_generation_needs_no_old_zip_behind_an_active_parent(self):
        gh = self.github
        gh.current(19)  # an earlier first attempt is still active
        first = gh.current(20)
        initial = gh.save(first, history.advance(first).document)
        gh.run(history.SCHEDULE, 20)
        next_run = gh.current(21)
        view = history.advance(next_run)
        self.assertTrue(view.complete, view.reason)
        self.assertEqual(view.document['streams'][history.SCHEDULE]['cursor'], 18)
        self.assertEqual(view.document['covered_uploads'], {'20': first.run})
        gh.save(next_run, view.document)
        del gh.artifacts[initial[0]]
        del gh.data[initial[0]]
        gh.run(history.SCHEDULE, 19)
        gh.run(history.SCHEDULE, 21)
        final = history.advance(gh.current(22))
        self.assertTrue(final.complete, final.reason)
        self.assertEqual(final.document['covered_uploads'], {})
        self.assertEqual(final.document['streams'][history.SCHEDULE]['cursor'], 21)

    def test_rejected_only_generation_rebuilds_from_the_floor_in_two_fresh_crons(self):
        gh = self.github
        first = gh.current(19, keys=[OLD_KEY])
        rejected = history.advance(first).document
        rejected['senders'] = {'100018': [NEW_KEY]}  # data from the cancelled upload has no authority
        artifact_id, _, _ = gh.save(first, rejected)
        gh.steps[first.run][-1]['conclusion'] = 'cancelled'
        gh.run(history.SCHEDULE, 19)
        for number in (20, 21):
            if number == 21:
                gh.artifacts[artifact_id]['expired'] = True
                del gh.data[artifact_id]
            view = history.advance(gh.current(number, keys=[OLD_KEY]))
            self.assertTrue(view.complete, view.reason)
            self.assertTrue(view.prior(OLD_KEY))
            self.assertFalse(view.prior(NEW_KEY))
            gh.run(history.SCHEDULE, number)
        self.assertEqual(gh.posts, [])

    def test_rebuild_after_first_cancelled_upload_keeps_a_partial_prefix_and_refuses_a_missing_run(self):
        gh = self.github
        first = gh.current(19, keys=[OLD_KEY])
        gh.save(first, history.advance(first).document)
        gh.steps[first.run][-1]['conclusion'] = 'cancelled'
        gh.run(history.SCHEDULE, 19)
        for number in range(20, 70):
            gh.run(history.SCHEDULE, number)
        fresh = gh.current(70, limit=32)
        partial = history.advance(fresh)
        self.assertFalse(partial.complete)
        self.assertTrue(partial.prior(OLD_KEY))
        cursor = partial.document['streams'][history.SCHEDULE]['cursor']
        self.assertGreater(cursor, 18)
        self.assertLess(cursor, 69)
        gh.save(fresh, partial.document)
        gh.run(history.SCHEDULE, 70)
        healed = history.advance(gh.current(71))
        self.assertTrue(healed.complete, healed.reason)
        del gh.runs[history.SCHEDULE][cursor + 1]
        gap = history.advance(gh.current(72))
        self.assertFalse(gap.complete)
        self.assertEqual(gh.posts, [])

    def test_terminal_failed_rendered_title_with_no_canonical_key_is_unrelated_but_ambiguity_holds(self):
        for title, status, conclusion, expected in (
                ('mechanical update open node js99 wrong-key', 'completed', 'failure', True),
                ('mechanical update open Node.js 22 wrong-key', 'completed', 'failure', True),
                ('mechanical update open Nødé@22 (x) wrong:key!', 'completed', 'failure', True),
                ('mechanical update open Node.js 22 wrong…', 'completed', 'failure', False),
                ('mechanical update open nodejs22 ' + '3' * 63, 'completed', 'failure', False),
                ('mechanical update open node js99 wrong-key', 'in_progress', None, False),
                ('mechanical update open node js99 ' + OLD_KEY + ' wrong-key', 'completed', 'failure', False),
                ('mechanical-update-open.yml', 'completed', 'failure', False)):
            with self.subTest(title=title, status=status):
                gh = GitHub()
                gh.run(history.CONSUMER, 1, title=title, status=status)
                gh.runs[history.CONSUMER][1]['conclusion'] = conclusion
                view = history.advance(gh.current(19))
                self.assertEqual(view.complete, expected)
                self.assertEqual(view.children('nodejs22', NEW_KEY), [])
                self.assertEqual(view.document['streams'][history.CONSUMER]['cursor'], int(expected))

    def test_unclear_title_requires_exact_terminal_attempt_with_input_gate_failure_and_explicit_opener_skip(self):
        # c42ef051 uploaded within Open; f32a5208 split its receipt upload into Record.
        for defect in ('none', 'legacy', 'wrong SHA', 'wrong run', 'rerun', 'wrong attempt', 'gate succeeded',
                       'open ran', 'open step ran', 'missing job', 'canonical key visible', 'record ran',
                       'record step ran', 'record origin', 'duplicate record', 'unexpected job'):
            with self.subTest(defect=defect):
                gh = GitHub()
                title = ('mechanical update open node js99 ' + OLD_KEY + ' …' if defect == 'canonical key visible'
                         else 'mechanical update open Node.js 22 deadbeef')
                child = gh.run(history.CONSUMER, 1, title=title, attempt=2 if defect == 'rerun' else 1)
                gh.runs[history.CONSUMER][1]['conclusion'] = 'failure'
                job = dict(run_id=child, run_attempt=1, head_sha=SHA, status='completed')
                gate = dict(name='Check dispatch origin and the identities', status='completed', conclusion='failure')
                produce = dict(job, id=71, name='Produce', conclusion='failure', steps=[gate])
                opener = dict(job, id=72, name='Open', conclusion='skipped')
                record = dict(job, id=73, name='Record', conclusion='skipped')
                jobs = [produce, opener] if defect == 'legacy' else [produce, opener, record]
                if defect == 'wrong SHA':
                    produce['head_sha'] = '0' * 40
                elif defect == 'wrong run':
                    opener['run_id'] = child + 1
                elif defect == 'wrong attempt':
                    opener['run_attempt'] = 2
                elif defect == 'gate succeeded':
                    gate['conclusion'] = 'success'
                elif defect == 'open ran':
                    opener['conclusion'] = 'failure'
                elif defect == 'open step ran':
                    opener['steps'] = [dict(name='Open the pull request of the package', status='completed', conclusion='success')]
                elif defect == 'missing job':
                    jobs.remove(opener)
                elif defect == 'record ran':
                    record['conclusion'] = 'success'
                elif defect == 'record step ran':
                    record['steps'] = [dict(name='Upload the receipt', status='completed', conclusion='success')]
                elif defect == 'record origin':
                    record['run_id'] = child + 1
                elif defect == 'duplicate record':
                    jobs.append(dict(record, id=74))
                elif defect == 'unexpected job':
                    jobs.append(dict(record, id=74, name='Other'))
                read = gh.get
                def observed(path, query):
                    if path.endswith(f'/runs/{child}/attempts/1/jobs'):
                        return 200, {'total_count': len(jobs), 'jobs': jobs}
                    return read(path, query)
                gh.get = observed
                service = gh.current(19)
                result = history.advance(service)
                self.assertEqual(result.complete, defect in ('none', 'legacy'))
                self.assertEqual(result.document['streams'][history.CONSUMER]['cursor'], 0)
                if defect == 'none':
                    # The failed first attempt is no permanent exemption for a later rerun.
                    gh.save(service, result.document)
                    gh.run(history.SCHEDULE, 19)
                    gh.runs[history.CONSUMER][1].update(run_attempt=2, status='in_progress', conclusion=None)
                    self.assertFalse(history.advance(gh.current(20)).complete)
                self.assertEqual(gh.posts, [])

    def test_byte_mismatch_jobs_repository_and_charged_count_cannot_authorize(self):
        for corruption in ('bytes', 'jobs', 'repository', 'reads', 'sha'):
            with self.subTest(corruption=corruption):
                gh = GitHub()
                service = gh.current(19)
                receipt = gh.save(service, history.advance(service).document)
                a = gh.artifacts[receipt[0]]
                if corruption == 'bytes':
                    gh.data[receipt[0]] += b'different'
                elif corruption == 'jobs':
                    gh.steps[service.run][-1]['conclusion'] = 'skipped'
                elif corruption == 'repository':
                    a['workflow_run']['repository_id'] = 999
                elif corruption == 'reads':
                    receipt = (*receipt[:2], receipt[2] - 1)
                else:
                    a['workflow_run']['head_sha'] = 'b' * 40
                service.reader = service.schedule.CountingReader(gh, 400)
                service.reader.charge(receipt[2])
                with self.assertRaises((history.HistoryError, runner.Hold)):
                    history.advance(service, keys=[NEW_KEY], current_artifact=receipt)
                self.assertEqual(gh.posts, [])
