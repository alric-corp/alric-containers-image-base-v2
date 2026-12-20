"""Offline tests of ``tools.cycle_classifier.classify`` (#52, #179, #240).

Three fixtures are reduced copies of reports of hosted runs, read by GET on 2026-12-06 (the fields the classifier reads,
nothing else; no account, role, bucket or registry identifier is in them):
the evaluation of the schedule run 47602183878, the DEV cycle record of the run 47595426890 (the dotnet10 open HOLD) and
the DEV cycle record of the run 47573910356 (java21, COMPLETE). Every other document is synthetic, built here.
"""
import contextlib
import copy
import io
import json
import os
import re
import tempfile
import unittest
import unittest.mock

from tools.cycle_classifier import classify as c

FIXTURES = os.path.join(os.path.dirname(__file__), 'fixtures')


def load(name):
    with open(os.path.join(FIXTURES, name), encoding='utf-8') as stream:
        return json.load(stream)


def decision(verdict='NO_CHANGE', units=None, **changes):
    """A synthetic evaluation: every unit of the catalog NO_CHANGE unless the test says otherwise."""
    units = units if units is not None else [{'unit': name, 'decision': 'NO_CHANGE', 'code': 'NO_CHANGE', 'data': {}}
                                             for name in sorted(c.CATALOG_RUNTIMES)]
    counts = {name: len([u for u in units if u['decision'] == name]) for name in ('NO_CHANGE', 'ELIGIBLE', 'DEFERRED', 'HOLD')}
    document = {'record': c.DECISION, 'schema_version': 1, 'mode': 'evaluate', 'admission': {'state': 'ADMITTED'},
                'gates': {'develop': {'state': 'OK', 'code': None}, 'ci': {'state': 'OK', 'code': None},
                          'active_runs': {'state': 'OK', 'code': None}},
                'schedule': {'state': 'OK', 'code': None}, 'trigger': {'event': 'schedule', 'late_start': False},
                'units': units, 'writes': {'performed': False, 'dispatches': 0},
                'verdict': {'decision': verdict, 'counts': counts, 'eligible': [], 'structural': [], 'indeterminate': [],
                            'eligible_not_actionable': [], 'structural_not_evaluated': []}}
    document.update(changes)
    return document


SHA_A = 'a' * 40
DIGESTS = {'java21': 'sha256:' + 'b' * 64, 'java21-dev': 'sha256:' + 'c' * 64}
RELEASE = 'r100-a1'
LATE = ('approve', 'promote', 'independent_read')
READ_NAME = 'factory-v2-dev-independent-read-reports-r106-a1'


def observed(name):
    return {'workflow': c.STAGE_WORKFLOW[name], 'run_id': 100 + c.STAGES.index(name), 'attempt': 1, 'head_sha': SHA_A}


def chain(unit='java21', operation='op-promote-r777-a1'):
    """The promotion chain of a DEV record and of a HOM result, in the shape cycle_hom.py saves."""
    dev = {'dev_operation': 'op-promote-r105-a1', 'dev_read_run': 'r106-a1',
           'independent': {'run': 106, 'attempt': 1, 'workflow': '.github/workflows/independent-read-dev.yml',
                           'sha': SHA_A, 'id': 9001, 'digest': 'sha256:' + 'e' * 64, 'member': 'independent-read.json',
                           'members': {'independent-read.json': '4' * 64},
                           'name': 'factory-v2-dev-independent-read-reports-r106-a1'}}
    found = re.search(r'r([0-9]+)-a([0-9]+)$', operation)
    number, attempt = found.groups() if found else (777, 1)
    promoted = {'operation': operation, 'plan_sha256': 'f' * 64, 'receipts': {unit: '1' * 64}, 'copy_job': 11,
                'independent_job': 12,
                'independent': {'run': int(number), 'attempt': int(attempt), 'workflow': '.github/workflows/promote-hom.yml',
                                'sha': SHA_A, 'id': 9002, 'digest': 'sha256:' + '2' * 64, 'member': 'promotion.json',
                                'member_sha256': '3' * 64,
                                'name': 'factory-v2-hom-promotion-reports-' + operation[len('op-promote-'):]}}
    return dev, promoted


def hom(**changes):
    dev_chain, hom_chain = chain()
    document = {'record': c.HOM, 'schema_version': 1, 'sha': SHA_A, 'unit': 'java21', 'cycle': 'r9-a1',
                'outcome': 'PROMOTED', 'code': None, 'dispatches': [], 'effect': 'CONFIRMED',
                'child': {'id': 47573910356, 'run_attempt': 1, 'head_sha': SHA_A},
                'dev': {'unit': 'java21', 'release': RELEASE, 'source_sha': SHA_A, 'digests': dict(DIGESTS),
                        'stages': {name: observed(name) for name in c.STAGES}, **dev_chain},
                'hom': {'release': RELEASE, 'digests': dict(DIGESTS), **hom_chain}}
    document.update(changes)
    return document


class Evaluation(unittest.TestCase):
    def test_every_unit_unchanged_is_nothing_to_do(self):
        result = c.classify(decision())
        self.assertEqual((result['class'], result['healthy']), (c.NOTHING_TO_DO, False))

    def test_no_change_with_another_unit_decision_is_not_nothing_to_do(self):
        units = [{'unit': 'a', 'decision': 'NO_CHANGE', 'code': 'NO_CHANGE', 'data': {}},
                 {'unit': 'b', 'decision': 'DEFERRED', 'code': 'X', 'data': {}}]
        self.assertEqual(c.classify(decision('NO_CHANGE', units))['class'], c.OPERATIONAL_FAILURE)

    def test_no_change_verdict_that_still_lists_an_eligible_unit_is_not_nothing_to_do(self):
        document = decision()
        document['verdict']['eligible'] = ['alpha']
        self.assertEqual(c.classify(document)['class'], c.OPERATIONAL_FAILURE)

    def test_no_units_at_all_is_not_nothing_to_do(self):
        self.assertNotEqual(c.classify(decision('NO_CHANGE', []))['class'], c.NOTHING_TO_DO)

    def test_eligible_deferred_and_structural_only_are_inconclusive(self):
        for verdict in ('ELIGIBLE', 'DEFERRED', 'STRUCTURAL_ONLY'):
            with self.subTest(verdict):
                self.assertEqual(c.classify(decision(verdict))['class'], c.INCONCLUSIVE)

    def test_known_structural_hold_is_legitimate(self):
        document = decision('HOLD')
        document['verdict']['indeterminate'] = [{'unit': 'beta', 'code': 'UNIT_OPEN_HOLD'}]
        result = c.classify(document)
        self.assertEqual(result['class'], c.LEGITIMATE_HOLD)
        self.assertEqual(result['reasons'], [['beta', 'UNIT_OPEN_HOLD']])

    def test_unknown_code_is_operational(self):
        document = decision('HOLD')
        document['verdict']['indeterminate'] = [{'unit': 'beta', 'code': 'A_CODE_NOBODY_KNOWS'}]
        self.assertEqual(c.classify(document)['class'], c.OPERATIONAL_FAILURE)

    def test_unread_gate_is_operational(self):
        document = decision('HOLD')
        document['gates']['ci'] = {'state': 'HOLD', 'code': 'DEVELOP_CI_NOT_READ'}
        document['verdict']['indeterminate'] = [{'unit': None, 'code': 'DEVELOP_CI_NOT_READ'}]
        self.assertEqual(c.classify(document)['class'], c.OPERATIONAL_FAILURE)

    def test_gate_hold_alone_is_classified_even_if_the_verdict_lists_nothing(self):
        document = decision('HOLD')
        document['gates']['active_runs'] = {'state': 'HOLD', 'code': 'ACTIVE_RUN_STUCK'}
        self.assertEqual(c.classify(document)['class'], c.OPERATIONAL_FAILURE)

    def test_admission_hold_is_operational(self):
        document = decision('HOLD', admission={'state': 'HOLD', 'code': 'SCHEDULE_ADMISSION_NOT_READ'})
        self.assertEqual(c.classify(document)['class'], c.OPERATIONAL_FAILURE)

    def test_admission_hold_is_operational_even_under_a_green_verdict(self):
        document = decision('NO_CHANGE', admission={'state': 'HOLD', 'code': 'SCHEDULE_ADMISSION_NOT_READ'})
        self.assertEqual(c.classify(document)['class'], c.OPERATIONAL_FAILURE)

    def test_develop_moved_is_a_legitimate_stop(self):
        document = decision('HOLD')
        document['gates']['develop'] = {'state': 'HOLD', 'code': 'DEVELOP_MOVED'}
        document['verdict']['indeterminate'] = [{'unit': None, 'code': 'DEVELOP_MOVED'}]
        self.assertEqual(c.classify(document)['class'], c.LEGITIMATE_HOLD)

    def test_gate_with_an_unknown_state_is_operational(self):
        document = decision()
        document['gates']['ci'] = {'state': 'MAYBE', 'code': None}
        result = c.classify(document)
        self.assertEqual((result['class'], result['reasons']), (c.OPERATIONAL_FAILURE, [[None, 'GATE_ci_STATE_UNKNOWN']]))

    def test_schedule_gate_not_ok_is_operational(self):
        document = decision(schedule={'state': 'HOLD', 'code': 'SCHEDULE_HISTORY_NOT_READ'})
        self.assertEqual(c.classify(document)['class'], c.OPERATIONAL_FAILURE)

    def test_hold_verdict_without_any_code_is_operational(self):
        self.assertEqual(c.classify(decision('HOLD'))['class'], c.OPERATIONAL_FAILURE)

    def test_non_hold_verdict_with_indeterminate_holds_is_operational(self):
        document = decision('ELIGIBLE')
        document['verdict']['indeterminate'] = [{'unit': 'beta', 'code': 'UNIT_OPEN_HOLD'}]
        self.assertEqual(c.classify(document)['class'], c.OPERATIONAL_FAILURE)

    def test_a_write_in_an_evaluation_is_operational(self):
        for writes in ({'performed': True, 'dispatches': 0}, {'performed': False, 'dispatches': 1}):
            with self.subTest(writes):
                self.assertEqual(c.classify(decision(writes=writes))['class'], c.OPERATIONAL_FAILURE)

    def test_run_in_flight_is_concurrency_with_origin_not_read(self):
        document = decision('DEFERRED')
        document['gates']['active_runs'] = {'state': 'DEFERRED', 'code': 'ACTIVE_RUN', 'runs': [7]}
        result = c.classify(document)
        self.assertEqual(result['class'], c.MANUAL_CONCURRENCY)
        self.assertTrue(result['documents'][0]['origin_of_the_other_run_not_read'])

    def test_operational_wins_over_concurrency_and_legitimate(self):
        document = decision('HOLD')
        document['gates']['active_runs'] = {'state': 'DEFERRED', 'code': 'ACTIVE_RUN'}
        document['verdict']['indeterminate'] = [{'unit': 'a', 'code': 'UNIT_OPEN_HOLD'}, {'unit': None, 'code': 'UNEXPECTED_ERROR'}]
        self.assertEqual(c.classify(document)['class'], c.OPERATIONAL_FAILURE)

    def test_concurrency_wins_over_legitimate(self):
        document = decision('HOLD')
        document['gates']['active_runs'] = {'state': 'DEFERRED', 'code': 'ACTIVE_RUN'}
        document['verdict']['indeterminate'] = [{'unit': 'a', 'code': 'UNIT_OPEN_HOLD'}]
        self.assertEqual(c.classify(document)['class'], c.MANUAL_CONCURRENCY)

    def test_malformed_evaluation_is_operational(self):
        for broken in ({'record': c.DECISION}, decision(verdict='MAYBE'), dict(decision(), units='x')):
            with self.subTest(str(broken)[:40]):
                self.assertEqual(c.classify(broken)['class'], c.OPERATIONAL_FAILURE)


def stage(name, conclusion='success', run=None):
    run = 100 + c.STAGES.index(name) if run is None else run
    return {'stage': name, 'workflow': c.STAGE_WORKFLOW[name], 'conclusion': conclusion, 'run_id': run, 'attempt': 1,
            'sha': SHA_A, 'units': ['java21'], 'dispatch_outcome': 'DISPATCHED'}


def cycle(outcome='COMPLETE', hold=None, stages=None, run_id='47573910356', **changes):
    document = {'record': c.CYCLE, 'schema_version': 1, 'outcome': outcome, 'hold': hold,
                'cycle': {'run_id': run_id, 'attempt': '1', 'units': ['java21'], 'source_sha': SHA_A},
                'stages': [stage(s) for s in c.STAGES] if stages is None else stages,
                'schedule_decision': {'unit': 'java21'},
                'dev_result': {'release': RELEASE, 'source_sha': SHA_A, 'units': ['java21'], 'digests': dict(DIGESTS),
                               'stages': {name: observed(name) for name in LATE},
                               'independent_evidence': {'artifact_id': 9001, 'name': READ_NAME, 'digest': 'sha256:' + 'e' * 64,
                                                        'member': 'independent-read.json', 'run_id': 106, 'attempt': 1,
                                                        'operation': 'op-promote-r105-a1', 'stable': dict(DIGESTS)}}}
    document.update(changes)
    return document


class CycleRecord(unittest.TestCase):
    def test_complete_alone_is_inconclusive_not_healthy(self):
        result = c.classify(cycle())
        self.assertEqual((result['class'], result['healthy']), (c.INCONCLUSIVE, False))

    def test_running_is_inconclusive(self):
        self.assertEqual(c.classify(cycle('RUNNING'))['class'], c.INCONCLUSIVE)

    def test_complete_with_a_missing_or_failed_stage_is_operational(self):
        short = [stage(s) for s in c.STAGES[:-1]]
        failed = [stage(s) for s in c.STAGES[:-1]] + [stage('independent_read', 'failure')]
        for stages in (short, failed):
            with self.subTest(len(stages)):
                self.assertEqual(c.classify(cycle(stages=stages))['class'], c.OPERATIONAL_FAILURE)

    def test_complete_with_a_skipped_stage_is_operational(self):
        stages = [stage(s) for s in c.STAGES[:-1]] + [stage('independent_read', 'skipped')]
        result = c.classify(cycle(stages=stages))
        self.assertEqual((result['class'], result['documents'][0]['missing']), (c.OPERATIONAL_FAILURE, ['independent_read']))

    def test_prior_cycle_in_flight_is_concurrency(self):
        result = c.classify(cycle('HOLD', {'stage': 'resume', 'code': 'RESUME_PRIOR_IN_FLIGHT'}, []))
        self.assertEqual(result['class'], c.MANUAL_CONCURRENCY)

    def test_complete_with_a_hold_is_operational(self):
        self.assertEqual(c.classify(cycle(hold={'code': 'NOT_AUTHORIZED'}))['class'], c.OPERATIONAL_FAILURE)

    def test_hold_before_any_effect_is_legitimate(self):
        hold = {'stage': 'schedule', 'code': 'GOVERNED_ADMISSION_REFUSED', 'cause': 'GOVERNED_DECISION_EXPIRED'}
        self.assertEqual(c.classify(cycle('HOLD', hold, []))['class'], c.LEGITIMATE_HOLD)

    def test_hold_with_a_failed_stage_run_is_operational(self):
        stages = [stage('build'), stage('sign', 'failure')]
        hold = {'stage': 'sign', 'code': 'RETRY_NOT_AUTHORIZED'}
        result = c.classify(cycle('HOLD', hold, stages))
        self.assertEqual(result['class'], c.OPERATIONAL_FAILURE)
        self.assertEqual(result['reasons'], [['sign', 'STAGE_RUN_failure']])

    def test_unknown_hold_code_is_operational(self):
        self.assertEqual(c.classify(cycle('HOLD', {'stage': 'build', 'code': 'NEW_CODE'}, []))['class'], c.OPERATIONAL_FAILURE)

    def test_legitimate_code_with_unknown_cause_is_operational(self):
        hold = {'stage': 'build', 'code': 'NOT_AUTHORIZED', 'cause': 'NEW_CAUSE'}
        self.assertEqual(c.classify(cycle('HOLD', hold, []))['class'], c.OPERATIONAL_FAILURE)

    def test_destination_busy_with_a_foreign_run_is_concurrency(self):
        evidence = {'readings': [{'active_ids': [47573910356, 555], 'state': 'BUSY'}], 'reason': 'busy'}
        hold = {'stage': 'build', 'code': 'NOT_AUTHORIZED', 'cause': 'SCHEDULE_DESTINATION_NOT_FREE', 'evidence': evidence}
        result = c.classify(cycle('HOLD', hold, []))
        self.assertEqual(result['class'], c.MANUAL_CONCURRENCY)
        self.assertEqual(result['documents'][0]['foreign_runs'], [555])

    def test_destination_busy_with_only_its_own_run_is_operational(self):
        evidence = {'readings': [{'active_ids': [47573910356], 'state': 'UNKNOWN'}], 'reason': 'total changed'}
        hold = {'stage': 'build', 'code': 'NOT_AUTHORIZED', 'cause': 'SCHEDULE_DESTINATION_NOT_FREE', 'evidence': evidence}
        result = c.classify(cycle('HOLD', hold, []))
        self.assertEqual(result['class'], c.OPERATIONAL_FAILURE)
        self.assertEqual(result['reasons'], [['build', 'DESTINATION_READ_INCONSISTENT']])

    def test_concurrency_code_without_evidence_is_concurrency_by_code(self):
        result = c.classify(cycle('HOLD', {'stage': 'promote', 'code': 'PROMOTE_BY_OTHER_PATH'}, []))
        self.assertEqual((result['class'], result['documents'][0]['basis']), (c.MANUAL_CONCURRENCY, 'CODE'))

    def test_malformed_cycle_is_operational(self):
        for broken in ({'record': c.CYCLE}, cycle('DONE'), cycle(run_id='abc'), cycle(stages='x')):
            with self.subTest(str(broken)[:40]):
                self.assertEqual(c.classify(broken)['class'], c.OPERATIONAL_FAILURE)


def coherent(sha, unit):
    """A DEV record and a HOM result that agree on one checkout and one unit, whatever their values are."""
    document, other = cycle(), hom()
    document['cycle'].update(source_sha=sha, units=[unit])
    for row in document['stages']:
        row.update(sha=sha, units=[unit])
    document['dev_result'].update(source_sha=sha, units=[unit])
    other.update(sha=sha, unit=unit)
    other['child']['head_sha'] = sha
    other['dev'].update(unit=unit, source_sha=sha)
    other['dev']['independent']['sha'] = sha
    other['hom']['independent']['sha'] = sha
    other['hom']['receipts'] = {unit: '1' * 64}
    if isinstance(unit, str):
        digests = {unit: DIGESTS['java21'], unit + '-dev': DIGESTS['java21-dev']}
        document['dev_result']['digests'] = digests
        document['dev_result']['independent_evidence']['stable'] = dict(digests)
        other['dev']['digests'] = dict(digests)
        other['hom']['digests'] = dict(digests)
    for row in (*document['dev_result']['stages'].values(), *other['dev']['stages'].values()):
        row['head_sha'] = sha
    return document, other


class Continuation(unittest.TestCase):
    def test_dev_complete_and_hom_promoted_and_bound_is_healthy(self):
        result = c.classify(cycle(), hom())
        self.assertEqual((result['class'], result['healthy']), (c.HEALTHY_DEV_HOM, True))

    def test_order_of_the_documents_does_not_matter(self):
        self.assertEqual(c.classify(hom(), cycle())['class'], c.HEALTHY_DEV_HOM)

    def test_hom_bound_to_another_cycle_is_operational(self):
        for change in ({'sha': 'b' * 40}, {'unit': 'go1-26'}, {'child': {'id': 1}}):
            with self.subTest(change):
                result = c.classify(cycle(), hom(**change))
                self.assertEqual((result['class'], result['healthy']), (c.OPERATIONAL_FAILURE, False))

    def test_missing_sha_on_both_sides_does_not_bind(self):
        document = cycle()
        del document['cycle']['source_sha']
        result = c.classify(document, hom(sha=None))
        self.assertEqual((result['class'], result['healthy']), (c.OPERATIONAL_FAILURE, False))
        self.assertEqual(result['reasons'], ['HOM_NOT_BOUND_TO_THE_DEV_CYCLE'])

    def test_equal_sha_that_is_not_40_lowercase_hex_does_not_bind(self):
        self.assertTrue(c.classify(*coherent('b' * 40, 'java21'))['healthy'])      # the control: the same shape binds
        for bad in ('zz', 'A' * 40, 'a' * 39, 'a' * 41, '', 7, None):
            with self.subTest(bad):
                self.assertFalse(c.classify(*coherent(bad, 'java21'))['healthy'])

    def test_missing_or_empty_unit_does_not_bind(self):
        self.assertTrue(c.classify(*coherent(SHA_A, 'go1-26'))['healthy'])
        for bad in (None, '', 5):
            with self.subTest(bad):
                self.assertFalse(c.classify(*coherent(SHA_A, bad))['healthy'])

    def test_cycle_source_sha_must_be_the_one_of_the_whole_chain(self):
        document, other = coherent('b' * 40, 'java21')
        document['cycle']['source_sha'] = SHA_A
        self.assertFalse(c.classify(document, other)['healthy'])

    def test_boolean_child_id_does_not_bind(self):
        document = cycle(run_id='1')
        self.assertFalse(c.classify(document, hom(child={'id': True}))['healthy'])
        self.assertEqual(c.classify(hom(child={'id': True}))['class'], c.OPERATIONAL_FAILURE)

    def test_promoted_with_a_code_is_operational(self):
        self.assertEqual(c.classify(cycle(), hom(code='HOM_APPROVAL_PENDING'))['class'], c.OPERATIONAL_FAILURE)

    def test_neutral_refusals_are_not_failures(self):
        for code in ('HOM_NOT_SCHEDULE_ORIGIN', 'HOM_UNIT_OUTSIDE_POLICY'):
            with self.subTest(code):
                result = c.classify(cycle(), hom(outcome='REFUSED', code=code, effect='NONE'))
                self.assertEqual((result['class'], result['healthy']), (c.LEGITIMATE_HOLD, False))
                self.assertFalse(c.classify(cycle(), hom(outcome='REFUSED', code=code, effect='UNKNOWN'))['healthy'])
                self.assertEqual(c.classify(hom(outcome='REFUSED', code=code, effect='UNKNOWN'))['class'],
                                 c.OPERATIONAL_FAILURE)

    def test_refused_with_another_code_is_operational(self):
        self.assertEqual(c.classify(hom(outcome='REFUSED', code='HOM_SOMETHING', effect='NONE'))['class'],
                         c.OPERATIONAL_FAILURE)

    def test_timed_out_stage_run_is_operational(self):
        stages = [stage('build'), stage('sign', 'timed_out')]
        result = c.classify(cycle('HOLD', {'stage': 'sign', 'code': 'RETRY_NOT_AUTHORIZED'}, stages))
        self.assertEqual(result['reasons'], [['sign', 'STAGE_RUN_timed_out']])

    def test_healthy_pair_with_a_legitimate_hold_evaluation_is_a_legitimate_hold(self):
        document = decision('HOLD')
        document['verdict']['indeterminate'] = [{'unit': 'beta', 'code': 'UNIT_OPEN_HOLD'}]
        result = c.classify(document, cycle(), hom())
        self.assertEqual((result['class'], result['healthy']), (c.LEGITIMATE_HOLD, False))

    def test_hom_approval_already_exists_is_concurrency(self):
        result = c.classify(cycle(), hom(outcome='HOLD', code='HOM_APPROVAL_ALREADY_EXISTS', effect='NONE'))
        self.assertEqual(result['class'], c.MANUAL_CONCURRENCY)

    def test_hom_alone_is_inconclusive(self):
        self.assertEqual(c.classify(hom())['class'], c.INCONCLUSIVE)

    def test_promoted_without_a_confirmed_effect_is_operational(self):
        self.assertEqual(c.classify(cycle(), hom(effect='UNKNOWN'))['class'], c.OPERATIONAL_FAILURE)

    def test_promoted_without_the_dev_child_is_operational(self):
        self.assertEqual(c.classify(hom(child={}))['class'], c.OPERATIONAL_FAILURE)

    def test_hom_pending_is_legitimate_only_without_an_unknown_effect(self):
        pending = hom(outcome='HOLD', code='HOM_APPROVAL_PENDING', effect='NONE')
        self.assertEqual(c.classify(cycle(), pending)['class'], c.LEGITIMATE_HOLD)
        unknown = hom(outcome='HOLD', code='HOM_APPROVAL_PENDING', effect='UNKNOWN')
        self.assertEqual(c.classify(cycle(), unknown)['class'], c.OPERATIONAL_FAILURE)

    def test_hom_lock_is_concurrency_and_unconfirmed_post_is_operational(self):
        lock = hom(outcome='HOLD', code='HOM_DESTINATION_LOCK_ACTIVE', effect='NONE')
        self.assertEqual(c.classify(cycle(), lock)['class'], c.MANUAL_CONCURRENCY)
        post = hom(outcome='HOLD', code='HOM_POST_UNCONFIRMED', effect='UNKNOWN')
        self.assertEqual(c.classify(cycle(), post)['class'], c.OPERATIONAL_FAILURE)

    def test_hom_holds_are_not_healthy_even_with_a_complete_dev(self):
        for code in ('HOM_APPROVAL_PENDING', 'HOM_DESTINATION_PENDING', 'HOM_STAGE_RESULT_UNKNOWN'):
            with self.subTest(code):
                result = c.classify(cycle(), hom(outcome='HOLD', code=code, effect='NONE'))
                self.assertFalse(result['healthy'])

    def test_duplicate_or_unknown_document_is_operational(self):
        self.assertEqual(c.classify(cycle(), cycle())['class'], c.OPERATIONAL_FAILURE)
        self.assertEqual(c.classify({'record': 'something-else'})['class'], c.OPERATIONAL_FAILURE)
        self.assertEqual(c.classify()['class'], c.OPERATIONAL_FAILURE)
        self.assertEqual(c.classify([])['class'], c.OPERATIONAL_FAILURE)


class Binding(unittest.TestCase):
    """P2-1 of the review of f9461be6: every link of the DEV to HOM chain is compared, none is assumed."""

    def healthy(self, dev=None, other=None):
        return c.classify(dev or cycle(), other or hom())['healthy']

    def test_the_base_pair_is_healthy(self):
        self.assertTrue(self.healthy())

    def test_child_attempt_checkout_and_identity_must_match(self):
        for field, value in (('run_attempt', 2), ('head_sha', 'c' * 40), ('head_sha', None), ('run_attempt', None),
                             ('id', 1)):
            with self.subTest(field=field, value=value):
                child = dict(hom()['child'], **{field: value})
                self.assertFalse(self.healthy(other=hom(child=child)))

    def test_cycle_attempt_must_be_the_childs(self):
        document = cycle()
        document['cycle']['attempt'] = '2'
        self.assertFalse(self.healthy(document))
        del document['cycle']['attempt']
        self.assertFalse(self.healthy(document))

    def test_release_and_digests_must_match_the_dev_result_in_both_hom_members(self):
        other = {'java21': 'sha256:' + 'd' * 64, 'java21-dev': 'sha256:' + 'c' * 64}
        for key in ('dev', 'hom'):
            for field, value in (('release', 'r999-a1'), ('digests', other)):
                with self.subTest(key=key, field=field):
                    document = hom()
                    document[key][field] = value
                    self.assertFalse(self.healthy(other=document))

    def test_release_must_be_the_build_stage_run(self):
        document = cycle()
        document['dev_result']['release'] = 'r7-a1'
        self.assertFalse(self.healthy(document, hom(dev=dict(hom()['dev'], release='r7-a1'),
                                                    hom={'release': 'r7-a1', 'digests': dict(DIGESTS)})))

    def test_dev_result_is_required_and_must_carry_real_digests(self):
        document = cycle()
        del document['dev_result']
        self.assertFalse(self.healthy(document))
        for bad in ({}, {'java21': 'sha256:zz'}, {'java21': None}):
            with self.subTest(bad=bad):
                document = cycle()
                document['dev_result']['digests'] = bad
                self.assertFalse(self.healthy(document, hom(dev=dict(hom()['dev'], digests=bad),
                                                            hom={'release': RELEASE, 'digests': bad})))

    def test_dev_result_and_hom_must_not_be_missing(self):
        for key in ('dev', 'hom', 'child'):
            with self.subTest(key=key):
                document = hom()
                del document[key]
                self.assertFalse(self.healthy(other=document))

    def test_stage_runs_of_the_dev_result_and_of_hom_must_match_the_chain(self):
        document = cycle()
        document['dev_result']['stages']['promote']['run_id'] = 5
        self.assertFalse(self.healthy(document))
        for name in c.STAGES:
            with self.subTest(name):
                other = hom()
                other['dev']['stages'][name]['head_sha'] = 'c' * 40
                self.assertFalse(self.healthy(other=other))

    def test_seven_successes_with_null_run_ids_are_not_healthy_nor_complete(self):
        stages = [dict(stage(name), run_id=None) for name in c.STAGES]
        self.assertFalse(c.classify(cycle(stages=stages), hom())['healthy'])
        self.assertEqual(c.classify(cycle(stages=stages))['class'], c.OPERATIONAL_FAILURE)

    def test_stage_run_ids_must_be_real_and_distinct(self):
        for bad in (0, -1, True, '5', 1.5):
            with self.subTest(bad=bad):
                stages = [stage(name) for name in c.STAGES]
                stages[2]['run_id'] = bad
                self.assertFalse(self.healthy(cycle(stages=stages)))
                self.assertEqual(c.classify(cycle(stages=stages))['class'], c.OPERATIONAL_FAILURE)
        stages = [stage(name, run=100) for name in c.STAGES]
        self.assertEqual(c.classify(cycle(stages=stages))['class'], c.OPERATIONAL_FAILURE)

    def test_stages_out_of_order_or_repeated_are_not_the_legitimate_sequence(self):
        ordered = [stage(name) for name in c.STAGES]
        swapped = [ordered[1], ordered[0]] + ordered[2:]
        repeated = ordered + [stage('build', run=999)]
        for stages in (swapped, repeated):
            with self.subTest(len(stages)):
                self.assertEqual(c.classify(cycle(stages=stages))['class'], c.OPERATIONAL_FAILURE)

    def test_a_stage_of_another_checkout_or_unit_does_not_bind(self):
        for change in ({'sha': 'c' * 40}, {'units': ['go1-26']}, {'attempt': None}):
            with self.subTest(change=change):
                stages = [stage(name) for name in c.STAGES]
                stages[3].update(change)
                self.assertFalse(self.healthy(cycle(stages=stages)))


class Producer(unittest.TestCase):
    """P2-1 of the review of ad073aa4: the exact members of the unit, and the whole metadata of the two independent reads."""

    def healthy(self, dev, other):
        return c.classify(dev, other)['healthy']

    def pair(self, unit='java21'):
        return coherent(SHA_A, unit)

    def with_digests(self, digests, unit='java21', maps=('result', 'dev', 'hom', 'stable')):
        document, other = self.pair(unit)
        if 'result' in maps:
            document['dev_result']['digests'] = dict(digests)
        if 'stable' in maps:
            document['dev_result']['independent_evidence']['stable'] = dict(digests)
        if 'dev' in maps:
            other['dev']['digests'] = dict(digests)
        if 'hom' in maps:
            other['hom']['digests'] = dict(digests)
        return document, other

    def test_the_control_with_the_exact_members_of_each_unit_is_healthy(self):
        for unit in ('java21', 'nodejs24', 'go1-26'):
            with self.subTest(unit):
                self.assertTrue(self.healthy(*self.pair(unit)))

    def test_a_map_reduced_to_one_member_or_with_a_stray_key_in_all_three_maps_is_not_healthy(self):
        full = {'nodejs24': 'sha256:' + 'b' * 64, 'nodejs24-dev': 'sha256:' + 'c' * 64}
        cases = (('only the runtime', {'nodejs24': full['nodejs24']}),
                 ('only the dev member', {'nodejs24-dev': full['nodejs24-dev']}),
                 ('only the key other', {'other': full['nodejs24']}),
                 ('the key other in place of a member', {'nodejs24': full['nodejs24'], 'other': full['nodejs24-dev']}),
                 ('a stray third key', dict(full, other='sha256:' + 'd' * 64)),
                 ('the members of another unit', {'java21': full['nodejs24'], 'java21-dev': full['nodejs24-dev']}),
                 ('empty', {}))
        for name, digests in cases:
            with self.subTest(name):
                self.assertFalse(self.healthy(*self.with_digests(digests, 'nodejs24')))

    def test_a_reduced_map_in_any_single_place_is_not_healthy(self):
        for place in ('result', 'dev', 'hom', 'stable'):
            with self.subTest(place):
                self.assertFalse(self.healthy(*self.with_digests({'java21': DIGESTS['java21']}, maps=(place,))))
                self.assertFalse(self.healthy(*self.with_digests({'other': DIGESTS['java21']}, maps=(place,))))

    def test_a_unit_outside_the_catalog_is_not_healthy_even_with_its_two_members(self):
        self.assertFalse(self.healthy(*self.pair('java99')))

    def test_every_field_of_the_hom_independent_read_is_bound(self):
        cases = (('run', 778), ('run', True), ('run', None), ('attempt', 2), ('attempt', True), ('sha', 'c' * 40),
                 ('sha', None), ('workflow', '.github/workflows/other.yml'), ('workflow', 'promote-hom.yml'),
                 ('workflow', None), ('member', 'independent-read.json'), ('member', None), ('member_sha256', None),
                 ('member_sha256', 'AB' * 32), ('id', None), ('digest', None), ('name', None))
        for field, value in cases:
            with self.subTest(field=field, value=value):
                document, other = self.pair()
                other['hom']['independent'][field] = value
                self.assertFalse(self.healthy(document, other))
        for field in ('run', 'attempt', 'sha', 'workflow', 'member', 'member_sha256'):
            with self.subTest(missing=field):
                document, other = self.pair()
                del other['hom']['independent'][field]
                self.assertFalse(self.healthy(document, other))

    def test_a_boolean_does_not_stand_for_the_run_one_of_the_hom_operation(self):
        _, promoted = chain(operation='op-promote-r1-a1')
        document, other = self.pair()
        other['hom'].update(promoted)
        self.assertTrue(self.healthy(document, other))      # the control: the real integer 1 binds
        other['hom']['independent']['run'] = True
        self.assertFalse(self.healthy(document, other))

    def test_every_field_of_the_dev_independent_read_is_bound(self):
        cases = (('workflow', '.github/workflows/promote-hom.yml'), ('workflow', 'independent-read-dev.yml'),
                 ('workflow', None), ('member', 'promotion.json'), ('member', None), ('members', {}), ('members', None),
                 ('members', {'promotion.json': '4' * 64}), ('members', {'independent-read.json': 'zz'}),
                 ('members', {'independent-read.json': '4' * 64, 'extra.json': '5' * 64}), ('run', True),
                 ('attempt', True))
        for field, value in cases:
            with self.subTest(field=field, value=value):
                document, other = self.pair()
                other['dev']['independent'][field] = value
                self.assertFalse(self.healthy(document, other))
        for field in ('workflow', 'member', 'members'):
            with self.subTest(missing=field):
                document, other = self.pair()
                del other['dev']['independent'][field]
                self.assertFalse(self.healthy(document, other))

    def test_the_read_the_hom_used_must_be_the_one_of_the_dev_independent_evidence(self):
        other_digest = 'sha256:' + '9' * 64
        cases = (('digest', other_digest), ('member', 'other.json'), ('member', None), ('artifact_id', 9999),
                 ('name', 'factory-v2-dev-independent-read-reports-r999-a1'), ('run_id', 999), ('attempt', 2), ('attempt', True),
                 ('operation', 'op-promote-r999-a1'), ('stable', {'java21': DIGESTS['java21']}), ('stable', None),
                 ('run_id', True))
        for field, value in cases:
            with self.subTest(evidence=field, value=value):
                document, other = self.pair()
                document['dev_result']['independent_evidence'][field] = value
                self.assertFalse(self.healthy(document, other))
        for field, value in (('digest', other_digest), ('member', 'other.json'), ('id', 9999)):
            with self.subTest(dev_independent=field, value=value):
                document, other = self.pair()
                other['dev']['independent'][field] = value
                self.assertFalse(self.healthy(document, other))

    def test_the_dev_independent_evidence_is_required_and_has_exactly_the_producers_fields(self):
        document, other = self.pair()
        del document['dev_result']['independent_evidence']
        self.assertFalse(self.healthy(document, other))
        for bad in (None, [], {}):
            document, other = self.pair()
            document['dev_result']['independent_evidence'] = bad
            self.assertFalse(self.healthy(document, other))
        for field in ('artifact_id', 'name', 'digest', 'member', 'run_id', 'attempt', 'operation', 'stable'):
            with self.subTest(missing=field):
                document, other = self.pair()
                del document['dev_result']['independent_evidence'][field]
                self.assertFalse(self.healthy(document, other))
        document, other = self.pair()
        document['dev_result']['independent_evidence']['extra'] = 1
        self.assertFalse(self.healthy(document, other))

    def test_the_independent_reads_have_exactly_the_keys_the_producer_saves(self):
        hom_keys = {'run', 'attempt', 'workflow', 'sha', 'id', 'name', 'digest', 'member', 'member_sha256'}
        dev_keys = {'run', 'attempt', 'workflow', 'sha', 'id', 'name', 'digest', 'member', 'members'}
        document, other = self.pair()
        self.assertEqual((set(other['hom']['independent']), set(other['dev']['independent'])), (hom_keys, dev_keys))
        for side, keys in (('hom', hom_keys), ('dev', dev_keys)):
            with self.subTest(side=side, extra=True):
                document, other = self.pair()
                other[side]['independent']['extra'] = 1
                self.assertFalse(self.healthy(document, other))
            for key in sorted(keys):
                with self.subTest(side=side, missing=key):
                    document, other = self.pair()
                    del other[side]['independent'][key]
                    self.assertFalse(self.healthy(document, other))
        # the key of the other kind is a stray key here
        document, other = self.pair()
        other['hom']['independent']['members'] = {'promotion.json': '3' * 64}
        self.assertFalse(self.healthy(document, other))
        document, other = self.pair()
        other['dev']['independent']['member_sha256'] = '4' * 64
        self.assertFalse(self.healthy(document, other))

    def test_the_hom_promotion_is_attempt_one_as_the_producer_names_it(self):
        # cycle_hom.hom_promotion names the operation and the report with run_name(run['id']), which is always -a1
        for attempt in (2, 3):
            with self.subTest(attempt=attempt):
                _, promoted = chain(operation=f'op-promote-r778-a{attempt}')
                document, other = self.pair()
                other['hom'].update(promoted)
                self.assertFalse(self.healthy(document, other))
                other['hom']['independent']['attempt'] = 1      # the name says a2 and the saved attempt says 1
                self.assertFalse(self.healthy(document, other))
        _, promoted = chain(operation='op-promote-r778-a1')
        document, other = self.pair()
        other['hom'].update(promoted)
        self.assertTrue(self.healthy(document, other))      # the control: the same shape with -a1 binds

    def test_a_malformed_digest_value_is_not_healthy_even_when_every_copy_agrees(self):
        bad = ('sha256:zz', 'sha256:' + 'B' * 64, 'sha256:' + 'b' * 63, 'sha256:' + 'b' * 65, 'sha1:' + 'b' * 40, '', None, 5)
        for value in bad:
            with self.subTest(value=value):
                digests = {'java21': value, 'java21-dev': DIGESTS['java21-dev']}
                self.assertFalse(self.healthy(*self.with_digests(digests)))
                digests = {'java21': DIGESTS['java21'], 'java21-dev': value}
                self.assertFalse(self.healthy(*self.with_digests(digests)))

    def test_the_runtimes_of_the_classifier_are_the_ones_of_the_canonical_catalog(self):
        from distroless_factory.catalog.units import canonical_units
        self.assertEqual(c.CATALOG_RUNTIMES, frozenset(unit.runtime for unit in canonical_units()))
        for unit in canonical_units():
            with self.subTest(unit.runtime):
                self.assertTrue(self.healthy(*self.pair(unit.runtime)))

    def test_an_artifact_id_that_is_not_a_real_positive_integer_is_not_healthy(self):
        for value in (0, -1, True, False, None, 1.0, '9001'):
            with self.subTest(hom_id=value):
                document, other = self.pair()
                other['hom']['independent']['id'] = value
                self.assertFalse(self.healthy(document, other))
            with self.subTest(dev_id=value):      # the evidence names the same value, so only the id itself can refuse it
                document, other = self.pair()
                other['dev']['independent']['id'] = value
                document['dev_result']['independent_evidence']['artifact_id'] = value
                self.assertFalse(self.healthy(document, other))


class PendingLists(unittest.TestCase):
    """P2-2 of the review of ad073aa4: NO_CHANGE with a deferred, a not actionable or a hold listed is not NOTHING_TO_DO."""

    ENTRY = {'unit': 'alpha', 'code': 'X'}

    def verdict(self, **lists):
        document = decision()
        document['verdict'].update(lists)
        return c.classify(document)

    def test_the_control_with_every_list_empty_or_absent_is_nothing_to_do(self):
        self.assertEqual(self.verdict()['class'], c.NOTHING_TO_DO)
        self.assertEqual(self.verdict(deferred=[], eligible_not_actionable=[], holds=[])['class'], c.NOTHING_TO_DO)

    def test_each_list_alone_refuses_nothing_to_do_with_a_structured_diagnostic(self):
        for key in ('deferred', 'eligible_not_actionable', 'holds'):
            with self.subTest(key):
                result = self.verdict(**{key: [dict(self.ENTRY)]})
                self.assertEqual((result['class'], result['healthy']), (c.OPERATIONAL_FAILURE, False))
                self.assertEqual(result['reasons'], [[None, 'NO_CHANGE_WITH_PENDING_LISTS']])
                self.assertEqual(result['documents'][0]['pending_lists'], [key])

    def test_each_combination_of_lists_is_refused_and_names_them_all(self):
        names = ('deferred', 'eligible_not_actionable', 'holds')
        for first, second in ((names[0], names[1]), (names[1], names[2]), (names[0], names[2])):
            with self.subTest((first, second)):
                result = self.verdict(**{first: [dict(self.ENTRY)], second: [dict(self.ENTRY)]})
                self.assertEqual(result['class'], c.OPERATIONAL_FAILURE)
                self.assertEqual(result['documents'][0]['pending_lists'], [n for n in names if n in (first, second)])
        result = self.verdict(**{name: ['alpha'] for name in names})
        self.assertEqual((result['class'], result['documents'][0]['pending_lists']), (c.OPERATIONAL_FAILURE, list(names)))

    def test_a_list_that_is_not_a_list_is_refused(self):
        for key in ('deferred', 'eligible_not_actionable', 'holds'):
            for bad in (None, {}, 'alpha', 0):
                with self.subTest(key=key, bad=bad):
                    self.assertEqual(self.verdict(**{key: bad})['class'], c.OPERATIONAL_FAILURE)


class WholeCatalog(unittest.TestCase):
    """P2-2 residual of the review of f2cd8165 (#52/7493051628): NO_CHANGE is NOTHING_TO_DO only for the whole catalog."""

    CATALOG = sorted(c.CATALOG_RUNTIMES)

    @staticmethod
    def rows(names, state='NO_CHANGE'):
        return [{'unit': name, 'decision': state, 'code': state, 'data': {}} for name in names]

    def classify(self, names=None, counts=None, **verdict):
        document = decision(units=self.rows(self.CATALOG if names is None else names))
        if counts is not None:
            document['verdict']['counts'] = counts
        document['verdict'].update(verdict)
        return c.classify(document)

    def refused(self, result, reason, klass):
        self.assertEqual((result['class'], result['healthy'], result['reasons']), (klass, False, [[None, reason]]))

    def test_the_control_with_the_whole_catalog_is_nothing_to_do(self):
        self.assertEqual(self.classify()['class'], c.NOTHING_TO_DO)

    def test_review_case_1_a_subset_with_the_omitted_unit_declared_not_evaluated(self):
        omitted = self.CATALOG[-1]
        result = self.classify(self.CATALOG[:-1], counts={'NO_CHANGE': len(self.CATALOG) - 1, 'ELIGIBLE': 0,
                                                          'DEFERRED': 0, 'HOLD': 0},
                               structural_not_evaluated=[{'unit': omitted, 'code': 'NO_BASELINE'}])
        self.refused(result, 'NO_CHANGE_WITH_UNITS_NOT_EVALUATED', c.INCONCLUSIVE)

    def test_review_case_2_counts_that_say_hold_over_rows_that_say_no_change(self):
        size = len(self.CATALOG)
        result = self.classify(counts={'NO_CHANGE': size - 1, 'ELIGIBLE': 0, 'DEFERRED': 0, 'HOLD': 1})
        self.refused(result, 'NO_CHANGE_COUNTS_DISAGREE_WITH_ROWS', c.OPERATIONAL_FAILURE)

    def test_review_case_3_a_duplicate_unit_in_place_of_another(self):
        names = self.CATALOG[:-1] + [self.CATALOG[0]]
        self.assertEqual(len(names), len(self.CATALOG))
        self.refused(self.classify(names), 'NO_CHANGE_UNITS_NOT_IN_THE_CATALOG', c.OPERATIONAL_FAILURE)

    def test_a_subset_with_matching_counts_is_inconclusive_and_names_what_is_missing(self):
        result = self.classify(self.CATALOG[:-1], counts={'NO_CHANGE': len(self.CATALOG) - 1, 'ELIGIBLE': 0,
                                                          'DEFERRED': 0, 'HOLD': 0})
        self.refused(result, 'NO_CHANGE_FOR_PART_OF_THE_CATALOG', c.INCONCLUSIVE)
        self.assertEqual(result['documents'][0]['missing'], [self.CATALOG[-1]])

    def test_one_unit_alone_is_inconclusive_and_the_empty_catalog_is_not_nothing_to_do(self):
        one = self.classify(self.CATALOG[:1], counts={'NO_CHANGE': 1, 'ELIGIBLE': 0, 'DEFERRED': 0, 'HOLD': 0})
        self.assertEqual(one['class'], c.INCONCLUSIVE)
        empty = self.classify([], counts={'NO_CHANGE': 0, 'ELIGIBLE': 0, 'DEFERRED': 0, 'HOLD': 0})
        self.assertEqual((empty['class'], empty['healthy']), (c.OPERATIONAL_FAILURE, False))

    def test_a_unit_outside_the_catalog_or_not_text_is_refused(self):
        for bad in ('alpha', 'JAVA21', '', None, 7, ['java21'], {}):
            with self.subTest(bad=bad):
                names = self.CATALOG[:-1] + [bad]
                try:
                    result = self.classify(names)
                except TypeError:
                    self.fail('an unhashable unit name must be a diagnostic, not a crash')
                self.refused(result, 'NO_CHANGE_UNITS_NOT_IN_THE_CATALOG', c.OPERATIONAL_FAILURE)

    def test_a_catalog_with_an_extra_foreign_unit_is_refused(self):
        names = self.CATALOG + ['alpha']
        counts = {'NO_CHANGE': len(names), 'ELIGIBLE': 0, 'DEFERRED': 0, 'HOLD': 0}
        self.refused(self.classify(names, counts=counts), 'NO_CHANGE_UNITS_NOT_IN_THE_CATALOG', c.OPERATIONAL_FAILURE)

    def test_counts_that_are_absent_negative_not_whole_or_incomplete_are_refused(self):
        size = len(self.CATALOG)
        good = {'NO_CHANGE': size, 'ELIGIBLE': 0, 'DEFERRED': 0, 'HOLD': 0}
        cases = {'absent': None, 'list': [size], 'text': 'x', 'null': 'NULL',
                 'negative': {**good, 'NO_CHANGE': size + 1, 'HOLD': -1},
                 'float': {**good, 'NO_CHANGE': float(size)}, 'text number': {**good, 'NO_CHANGE': str(size)},
                 'bool zero': {**good, 'HOLD': False}, 'bool one': {**good, 'NO_CHANGE': size, 'ELIGIBLE': True},
                 'missing key': {k: v for k, v in good.items() if k != 'HOLD'}, 'extra key': {**good, 'OTHER': 0},
                 'too high': {**good, 'NO_CHANGE': size + 1}, 'too low': {**good, 'NO_CHANGE': size - 1},
                 'moved to eligible': {**good, 'NO_CHANGE': size - 1, 'ELIGIBLE': 1},
                 'one more hold': {**good, 'HOLD': 1}, 'one more eligible': {**good, 'ELIGIBLE': 1},
                 'one more deferred': {**good, 'DEFERRED': 1}}
        for label, counts in cases.items():
            with self.subTest(label):
                document = decision()
                if label == 'absent':
                    del document['verdict']['counts']
                elif label == 'null':
                    document['verdict']['counts'] = None
                else:
                    document['verdict']['counts'] = counts
                self.refused(c.classify(document), 'NO_CHANGE_COUNTS_DISAGREE_WITH_ROWS', c.OPERATIONAL_FAILURE)

    def test_work_outside_the_evaluation_is_never_nothing_to_do(self):
        for label, value in (('one entry', [{'unit': 'java21', 'code': 'NO_BASELINE'}]), ('text', 'x'), ('null', None),
                             ('object', {}), ('absent', 'ABSENT')):
            with self.subTest(label):
                document = decision()
                if value == 'ABSENT':
                    del document['verdict']['structural_not_evaluated']
                else:
                    document['verdict']['structural_not_evaluated'] = value
                self.refused(c.classify(document), 'NO_CHANGE_WITH_UNITS_NOT_EVALUATED', c.INCONCLUSIVE)

    def test_no_change_with_a_hold_in_the_verdict_or_in_a_row_is_still_refused(self):
        document = decision()
        document['verdict']['indeterminate'] = [{'unit': 'java21', 'code': 'X'}]
        self.assertNotEqual(c.classify(document)['class'], c.NOTHING_TO_DO)
        rows = self.rows(self.CATALOG[:-1]) + self.rows(self.CATALOG[-1:], 'HOLD')
        self.assertEqual(c.classify(decision('NO_CHANGE', rows))['class'], c.OPERATIONAL_FAILURE)

    def test_the_lists_that_were_refused_before_are_still_refused_on_the_whole_catalog(self):
        for key in ('deferred', 'eligible_not_actionable', 'holds', 'pin_updates', 'pin_updates_not_actionable'):
            with self.subTest(key):
                self.assertEqual(self.classify(**{key: [{'unit': 'java21', 'code': 'X'}]})['class'],
                                 c.OPERATIONAL_FAILURE)

    def test_the_real_producer_verdict_on_the_whole_catalog_is_nothing_to_do_and_on_a_subset_is_not(self):
        from pipeline.scripts import cycle_schedule as producer
        verdict_of = producer.Evaluation._verdict

        def produce(names):
            units = [{'unit': n, 'decision': 'NO_CHANGE', 'code': 'NO_CHANGE', 'data': {}} for n in names]
            document = decision(units=units)
            document['verdict'] = verdict_of(units, [], table={(self.CATALOG[-1], 'NO_BASELINE')})
            return document

        whole = produce(self.CATALOG)
        self.assertEqual(whole['verdict']['decision'], 'NO_CHANGE')
        self.assertEqual(whole['verdict']['structural_not_evaluated'], [])
        self.assertEqual(c.classify(whole)['class'], c.NOTHING_TO_DO)
        part = produce(self.CATALOG[:-1])
        self.assertEqual(part['verdict']['decision'], 'NO_CHANGE')
        self.assertEqual(part['verdict']['structural_not_evaluated'], [{'unit': self.CATALOG[-1], 'code': 'NO_BASELINE'}])
        self.assertEqual(c.classify(part)['class'], c.INCONCLUSIVE)


class IdleRows(unittest.TestCase):
    """P2 of the reviews of 21a00e58 (#52/7590342089, #52/7590474113): an idle row says code NO_CHANGE and carries no work."""

    CATALOG = sorted(c.CATALOG_RUNTIMES)
    REASON = 'NO_CHANGE_ROW_CONTRADICTS_ITSELF'

    def classify(self, change=None, index=0, names=None, **keys):
        names = self.CATALOG if names is None else names
        rows = [{'unit': n, 'decision': 'NO_CHANGE', 'code': 'NO_CHANGE', 'data': {}} for n in names]
        if change is not None:
            change(rows[index])
        document = decision(units=rows)
        document['verdict']['counts'] = {'NO_CHANGE': len(rows), 'ELIGIBLE': 0, 'DEFERRED': 0, 'HOLD': 0}
        document['verdict'].update(keys)
        return c.classify(document)

    def refused(self, result):
        self.assertEqual((result['class'], result['healthy'], result['reasons']),
                         (c.OPERATIONAL_FAILURE, False, [[None, self.REASON]]))

    def test_the_controls_are_unchanged(self):
        self.assertEqual(self.classify()['class'], c.NOTHING_TO_DO)
        subset = self.classify(names=self.CATALOG[:-1], structural_not_evaluated=[])
        self.assertEqual((subset['class'], subset['reasons']), (c.INCONCLUSIVE, [[None, 'NO_CHANGE_FOR_PART_OF_THE_CATALOG']]))

    def test_review_case_1_a_row_with_the_code_of_an_open_hold(self):
        self.refused(self.classify(lambda row: row.update(code='UNIT_OPEN_HOLD')))

    def test_review_case_2_a_row_with_a_pin_update_request_and_its_pin_and_key(self):
        self.refused(self.classify(lambda row: row.update(action='PIN_UPDATE_REQUEST', pin_update={'key': 'k', 'pins': []},
                                                          dedup_key='k')))
        self.refused(self.classify(lambda row: row.update(action='PIN_UPDATE_REQUEST')))

    def test_review_case_3_a_row_with_a_cycle_action_and_key(self):
        self.refused(self.classify(lambda row: row.update(action='CYCLE', dedup_key='k')))
        self.refused(self.classify(lambda row: row.update(action='CYCLE')))

    def test_the_code_must_be_exactly_no_change(self):
        for label, change in (('absent', lambda row: row.pop('code')), ('null', lambda row: row.update(code=None)),
                              ('other', lambda row: row.update(code='ELIGIBLE')), ('lower', lambda row: row.update(code='no_change')),
                              ('list', lambda row: row.update(code=['NO_CHANGE'])), ('empty', lambda row: row.update(code='')),
                              ('prefix', lambda row: row.update(code='NO')), ('suffix', lambda row: row.update(code='NO_CHANGE_X')),
                              ('space', lambda row: row.update(code='NO_CHANGE '))):
            with self.subTest(label):
                self.refused(self.classify(change))

    def test_each_work_key_must_be_absent_or_null(self):
        for key in ('action', 'pin_update', 'dedup_key'):
            for value in ('x', '', 0, False, {}, [], {'a': 1}):
                with self.subTest(key=key, value=value):
                    self.refused(self.classify(lambda row: row.update({key: value})))
            for label, change in (('null', lambda row: row.update({key: None})), ('absent', lambda row: row.pop(key, None))):
                with self.subTest(key=key, how=label):
                    self.assertEqual(self.classify(change)['class'], c.NOTHING_TO_DO)

    def test_a_null_action_with_the_other_keys_null_is_idle(self):
        result = self.classify(lambda row: row.update(action=None, pin_update=None, dedup_key=None))
        self.assertEqual(result['class'], c.NOTHING_TO_DO)

    def test_one_contradictory_row_among_all_of_them_is_enough_in_any_position(self):
        for index in (0, 5, len(self.CATALOG) - 1):
            with self.subTest(index=index):
                self.refused(self.classify(lambda row: row.update(code='UNIT_OPEN_HOLD'), index=index))

    def test_a_subset_with_a_contradictory_row_is_refused_and_not_inconclusive(self):
        self.refused(self.classify(lambda row: row.update(action='CYCLE', dedup_key='k'), names=self.CATALOG[:-1]))

    def test_a_contradictory_row_wins_over_the_declared_units_not_evaluated(self):
        result = self.classify(lambda row: row.update(code='UNIT_OPEN_HOLD'), names=self.CATALOG[:-1],
                               structural_not_evaluated=[{'unit': self.CATALOG[-1], 'code': 'NO_BASELINE'}])
        self.refused(result)

    def test_a_row_that_is_not_an_object_is_refused_without_a_crash(self):
        for bad in ('x', None, 7, []):
            with self.subTest(bad=bad):
                document = decision()
                document['units'][0] = bad
                self.assertNotEqual(c.classify(document)['class'], c.NOTHING_TO_DO)

    def test_the_row_the_real_producer_writes_for_an_idle_unit_is_idle(self):
        from pipeline.scripts import cycle_schedule as producer
        units = [{'unit': n, 'decision': 'NO_CHANGE', 'code': 'NO_CHANGE', 'data': {}} for n in self.CATALOG]
        document = decision(units=units)
        document['verdict'] = producer.Evaluation._verdict(units, [], table=set())
        self.assertEqual(c.classify(document)['class'], c.NOTHING_TO_DO)


class Chain(unittest.TestCase):
    """P2 1 of the review of a08e808a: the HOM chain and every crossed reference are complete, typed and the unit's own."""

    def healthy(self, dev=None, other=None):
        return c.classify(dev or cycle(), other or hom())['healthy']

    def broken(self, mutate):
        document = hom()
        mutate(document)
        return document

    def test_hom_without_the_operation_the_copy_or_the_independent_read_is_not_healthy(self):
        for key in ('operation', 'copy_job', 'independent_job', 'independent', 'plan_sha256', 'receipts'):
            with self.subTest(key=key):
                self.assertFalse(self.healthy(other=self.broken(lambda d: d['hom'].pop(key))))
        for key in ('dev_operation', 'dev_read_run', 'independent'):
            with self.subTest(dev=key):
                self.assertFalse(self.healthy(other=self.broken(lambda d: d['dev'].pop(key))))

    def test_references_from_the_runtime_index_only_do_not_bind(self):
        for value in ({'run': 106, 'attempt': 1}, {'id': 9002}, {}, None, 'r106-a1', []):
            with self.subTest(hom_independent=value):
                self.assertFalse(self.healthy(other=self.broken(lambda d: d['hom'].update(independent=value))))
            with self.subTest(dev_independent=value):
                self.assertFalse(self.healthy(other=self.broken(lambda d: d['dev'].update(independent=value))))
        for field, value in (('dev_operation', 'r105-a1'), ('dev_read_run', 'op-promote-r106-a1'),
                             ('dev_operation', None), ('dev_read_run', 106)):
            with self.subTest(field=field, value=value):
                self.assertFalse(self.healthy(other=self.broken(lambda d: d['dev'].update({field: value}))))

    def test_a_reference_to_another_run_does_not_bind(self):
        for field, value in (('dev_operation', 'op-promote-r999-a1'), ('dev_operation', 'op-promote-r105-a2'),
                             ('dev_read_run', 'r999-a1')):
            with self.subTest(field=field):
                self.assertFalse(self.healthy(other=self.broken(lambda d: d['dev'].update({field: value}))))
        for field, value in (('run', 999), ('attempt', 2), ('sha', 'c' * 40), ('name', 'x'), ('id', True), ('id', 0),
                             ('digest', 'sha256:zz')):
            with self.subTest(dev_independent=field):
                self.assertFalse(self.healthy(other=self.broken(lambda d: d['dev']['independent'].update({field: value}))))

    def test_hom_operation_and_its_report_must_be_one_chain(self):
        for operation in ('op-promote-r105-a1', 'op-promote-rx-a1', 'promote-r5-a1', None, 5, 'op-promote-r5-a0'):
            with self.subTest(operation=operation):
                self.assertFalse(self.healthy(other=self.broken(lambda d: d['hom'].update(operation=operation))))
        for field, value in (('name', 'factory-v2-hom-promotion-reports-r5-a1'), ('id', 0), ('digest', 'sha256:q'),
                             ('member_sha256', 'zz'), ('member_sha256', None)):
            with self.subTest(report=field):
                self.assertFalse(self.healthy(other=self.broken(lambda d: d['hom']['independent'].update({field: value}))))

    def test_copy_and_read_back_must_be_two_real_jobs(self):
        for copy_job, read_job in ((11, 11), (True, 12), (11, 0), (11.0, 12), ('11', 12), (None, 12)):
            with self.subTest(copy_job=copy_job, read_job=read_job):
                self.assertFalse(self.healthy(other=self.broken(
                    lambda d: d['hom'].update(copy_job=copy_job, independent_job=read_job))))

    def test_receipt_and_digest_of_another_unit_do_not_bind(self):
        for receipts in ({'go1-26': '1' * 64}, {'java21': '1' * 64, 'go1-26': '1' * 64}, {}, {'java21': 'sha256:zz'},
                         {'java21': None}, [], None):
            with self.subTest(receipts=receipts):
                self.assertFalse(self.healthy(other=self.broken(lambda d: d['hom'].update(receipts=receipts))))
        self.assertFalse(self.healthy(other=self.broken(lambda d: d['hom'].update(plan_sha256='x'))))

    def test_a_workflow_swapped_in_any_stage_result_does_not_bind(self):
        for name in c.STAGES:
            with self.subTest(dev_stage=name):
                self.assertFalse(self.healthy(other=self.broken(
                    lambda d: d['dev']['stages'][name].update(workflow='other.yml'))))
                self.assertFalse(self.healthy(other=self.broken(lambda d: d['dev']['stages'][name].pop('workflow'))))
        for name in LATE:
            with self.subTest(result_stage=name):
                document = cycle()
                document['dev_result']['stages'][name]['workflow'] = c.STAGE_WORKFLOW['build']
                self.assertFalse(self.healthy(document))
        for name in c.STAGES:
            with self.subTest(cycle_row=name):
                stages = [stage(n) for n in c.STAGES]
                stages[c.STAGES.index(name)]['workflow'] = 'other.yml'
                self.assertFalse(self.healthy(cycle(stages=stages)))

    def test_a_head_sha_added_to_a_cycle_row_cannot_replace_its_sha(self):
        stages = [stage(n) for n in c.STAGES]
        stages[0]['head_sha'] = 'c' * 40
        other = hom()
        other['dev']['stages']['build']['head_sha'] = 'c' * 40
        self.assertFalse(self.healthy(cycle(stages=stages), other))

    def test_a_workflow_that_is_not_the_stage_s_own_does_not_bind_even_if_every_side_agrees(self):
        for name in c.STAGES:
            with self.subTest(name):
                stages = [stage(n) for n in c.STAGES]
                stages[c.STAGES.index(name)]['workflow'] = 'other.yml'
                document, other = cycle(stages=stages), hom()
                other['dev']['stages'][name]['workflow'] = 'other.yml'
                if name in LATE:
                    document['dev_result']['stages'][name]['workflow'] = 'other.yml'
                self.assertFalse(self.healthy(document, other))

    def test_a_head_sha_on_a_cycle_row_must_be_the_rows_sha(self):
        stages = [stage(n) for n in c.STAGES]
        stages[2]['head_sha'] = 'c' * 40
        self.assertFalse(self.healthy(cycle(stages=stages)))
        stages[2]['head_sha'] = SHA_A
        self.assertTrue(self.healthy(cycle(stages=stages)))

    def test_the_hom_operation_must_be_the_shape_of_a_promotion_and_not_the_dev_one(self):
        for operation in ('op-promote-rx-a1', 'op-promote-r5', 'x-op-promote-r5-a1', 'op-promote-r105-a1'):
            with self.subTest(operation=operation):
                _, promoted = chain(operation=operation)
                other = hom()
                other['hom'].update(promoted)
                self.assertFalse(self.healthy(other=other))
        _, promoted = chain(operation='op-promote-r778-a1')
        other = hom()
        other['hom'].update(promoted)
        self.assertTrue(self.healthy(other=other))

    def test_a_stage_set_that_is_not_the_exact_one_does_not_bind(self):
        other = hom()
        other['dev']['stages']['extra'] = observed('build')
        self.assertFalse(self.healthy(other=other))
        other = hom()
        del other['dev']['stages']['sign']
        self.assertFalse(self.healthy(other=other))
        document = cycle()
        document['dev_result']['stages']['sign'] = observed('sign')
        self.assertFalse(self.healthy(document))

    def test_booleans_and_floats_are_not_run_ids_or_attempts_in_crossed_links(self):
        for key, value in (('attempt', True), ('run_id', 101.0), ('run_id', True), ('attempt', 1.0), ('run_id', '101')):
            with self.subTest(dev=key, value=value):
                self.assertFalse(self.healthy(other=self.broken(lambda d: d['dev']['stages']['sign'].update({key: value}))))
            with self.subTest(result=key, value=value):
                document = cycle()
                document['dev_result']['stages']['promote'].update({key: value})
                self.assertFalse(self.healthy(document))
        for field, value in (('run_attempt', True), ('run_attempt', 1.0), ('id', 47573910356.0)):
            with self.subTest(child=field):
                child = dict(hom()['child'], **{field: value})
                self.assertFalse(self.healthy(other=hom(child=child)))
        self.assertTrue(self.healthy())


class InvalidAndUnknown(unittest.TestCase):
    """P2-2 of the review of f9461be6."""

    def test_unknown_effect_on_a_concurrency_code_is_inconclusive_not_manual_concurrency(self):
        for code in ('HOM_OPERATION_ALREADY_SUBMITTED', 'HOM_DESTINATION_LOCK_ACTIVE'):
            with self.subTest(code):
                result = c.classify(cycle(), hom(outcome='HOLD', code=code, effect='UNKNOWN'))
                self.assertEqual((result['class'], result['healthy']), (c.INCONCLUSIVE, False))
                self.assertTrue(result['documents'][1]['effect_unknown'])

    def test_a_known_effect_keeps_the_concurrency_class(self):
        for effect in ('NONE', 'LOCK_ONLY'):
            with self.subTest(effect):
                result = c.classify(hom(outcome='HOLD', code='HOM_OPERATION_ALREADY_SUBMITTED', effect=effect))
                self.assertEqual(result['class'], c.MANUAL_CONCURRENCY)

    def test_no_change_with_a_pending_pin_is_not_nothing_to_do(self):
        for key in ('pin_updates', 'pin_updates_not_actionable'):
            with self.subTest(key):
                document = decision()
                document['verdict'][key] = [{'unit': 'alpha', 'action': 'PIN'}]
                result = c.classify(document)
                self.assertEqual((result['class'], result['reasons']),
                                 (c.OPERATIONAL_FAILURE, [[None, 'NO_CHANGE_WITH_PIN_UPDATES']]))

    def test_no_change_with_a_malformed_pin_list_is_not_nothing_to_do(self):
        for bad in ('x', None, {}, 0, False):
            with self.subTest(bad=bad):
                document = decision()
                document['verdict']['pin_updates'] = bad
                self.assertEqual(c.classify(document)['class'], c.OPERATIONAL_FAILURE)

    def test_no_change_with_empty_pin_lists_is_still_nothing_to_do(self):
        document = decision()
        document['verdict'].update(pin_updates=[], pin_updates_not_actionable=[])
        self.assertEqual(c.classify(document)['class'], c.NOTHING_TO_DO)

    def test_a_concurrency_code_needs_a_known_effect(self):
        for code in sorted(c.HOM_CONCURRENCY):
            for effect in ('MISSING', None, '', 'CONFIRMED', 'other', 'none', ['NONE'], {}, 3):
                with self.subTest(code=code, effect=effect):
                    document = hom(outcome='HOLD', code=code)
                    if effect == 'MISSING':
                        del document['effect']
                    else:
                        document['effect'] = effect
                    for result in (c.classify(document), c.classify(cycle(), document)):
                        self.assertNotEqual(result['class'], c.MANUAL_CONCURRENCY)
                        self.assertFalse(result['healthy'])
            for effect in ('NONE', 'LOCK_ONLY', 'APPROVAL_ONLY'):
                with self.subTest(code=code, known=effect):
                    self.assertEqual(c.classify(hom(outcome='HOLD', code=code, effect=effect))['class'],
                                     c.MANUAL_CONCURRENCY)

    def test_the_fields_of_a_hom_result_must_be_text_before_they_are_compared(self):
        for field, value in (('code', ['HOM_OPERATION_ALREADY_SUBMITTED']), ('effect', ['NONE']), ('outcome', ['HOLD']),
                             ('code', {}), ('effect', 1)):
            with self.subTest(field=field):
                document = hom(outcome='HOLD', code='HOM_OPERATION_ALREADY_SUBMITTED', effect='NONE')
                document[field] = value
                result = c.classify(document)
                self.assertEqual((result['class'], result['reasons']), (c.OPERATIONAL_FAILURE, ['REPORT_INVALID']))

    def test_no_change_needs_the_readings_that_prove_it(self):
        def without(mutate):
            document = decision()
            mutate(document)
            return c.classify(document)

        for label, mutate in (('gates list', lambda d: d.update(gates=[])), ('gates text', lambda d: d.update(gates='x')),
                              ('gates null', lambda d: d.update(gates=None))):
            with self.subTest(label):
                result = without(mutate)
                self.assertEqual((result['class'], result['reasons']), (c.OPERATIONAL_FAILURE, ['REPORT_INVALID']))
        for label, mutate in (('gates empty', lambda d: d.update(gates={})),
                              ('no ci', lambda d: d['gates'].pop('ci')),
                              ('no develop', lambda d: d['gates'].pop('develop')),
                              ('no active_runs', lambda d: d['gates'].pop('active_runs')),
                              ('gate not an object', lambda d: d['gates'].update(ci='OK')),
                              ('gate without state', lambda d: d['gates'].update(ci={'code': None})),
                              ('gate with a code', lambda d: d['gates'].update(ci={'state': 'OK', 'code': 'X'})),
                              ('no admission', lambda d: d.pop('admission')),
                              ('not admitted', lambda d: d.update(admission={'state': 'ADMITTED?'}))):
            with self.subTest(label):
                result = without(mutate)
                self.assertNotEqual(result['class'], c.NOTHING_TO_DO)
                # a gate with no readable state is already a failure of the reading; a missing one proves nothing
                self.assertIn(result['class'], (c.INCONCLUSIVE, c.OPERATIONAL_FAILURE))
                if not label.startswith('gate '):
                    self.assertEqual(result['class'], c.INCONCLUSIVE)

    def test_no_change_with_dispatches_that_are_not_the_count_zero_is_not_nothing_to_do(self):
        for value in (False, 0.0, None, '0', [], 1, True):
            with self.subTest(value=value):
                document = decision()
                document['writes']['dispatches'] = value
                self.assertEqual(c.classify(document)['class'], c.OPERATIONAL_FAILURE)
        document = decision()
        document['writes']['performed'] = 0
        self.assertEqual(c.classify(document)['class'], c.OPERATIONAL_FAILURE)
        self.assertEqual(c.classify(decision())['class'], c.NOTHING_TO_DO)

    def test_a_verdict_decision_that_is_not_text_is_a_diagnostic(self):
        document = decision()
        document['verdict']['decision'] = ['NO_CHANGE']
        result = c.classify(document)
        self.assertEqual((result['class'], result['reasons']), (c.OPERATIONAL_FAILURE, ['REPORT_INVALID']))

    def test_unhashable_record_reaches_a_structured_diagnostic(self):
        for record in ([], ['cycle-record'], {'a': 1}):
            with self.subTest(record=record):
                result = c.classify({'record': record})
                self.assertEqual((result['class'], result['reasons']),
                                 (c.OPERATIONAL_FAILURE, ['REPORT_UNKNOWN_OR_DUPLICATED']))

    def test_unforeseen_shape_inside_a_known_record_is_a_diagnostic_not_a_crash(self):
        document = cycle(stages=[stage(name) for name in c.STAGES[:-1]] + [{'stage': [], 'conclusion': 'success'}])
        result = c.classify(document)
        self.assertEqual((result['class'], result['reasons']), (c.OPERATIONAL_FAILURE, ['REPORT_INVALID']))

    def test_the_command_reports_a_list_record_instead_of_failing(self):
        path = os.path.join(tempfile.mkdtemp(), 'bad.json')
        with open(path, 'w', encoding='utf-8') as stream:
            json.dump({'record': ['x']}, stream)
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(c.main([path]), 0)
        self.assertEqual(json.loads(out.getvalue())['class'], c.OPERATIONAL_FAILURE)


class HostedFixtures(unittest.TestCase):
    def test_schedule_run_47602183878_is_a_legitimate_hold_with_an_eligible_unit_not_actionable(self):
        result = c.classify(load('decision_r47602183878.json'))
        self.assertEqual(result['class'], c.LEGITIMATE_HOLD)
        self.assertEqual(sorted(result['reasons']), [['dotnet10', 'UNIT_OPEN_HOLD']])
        self.assertEqual(result['documents'][0]['eligible_not_actionable'], ['python3-13'])

    def test_the_structural_nodejs22_block_is_not_a_hold_of_its_own(self):
        # NO_BASELINE is structural: informative, never part of the indeterminate list that turned the run red
        document = load('decision_r47602183878.json')
        self.assertEqual([h['code'] for h in document['verdict']['structural']], ['NO_BASELINE'])
        self.assertEqual([h['code'] for h in document['verdict']['indeterminate']], ['UNIT_OPEN_HOLD'])

    def test_dotnet10_cycle_run_47595426890_is_a_reader_failure_not_a_concurrent_flow(self):
        result = c.classify(load('cycle_hold_r47595426890.json'))
        self.assertEqual(result['class'], c.OPERATIONAL_FAILURE)
        self.assertEqual(result['reasons'], [['build', 'DESTINATION_READ_INCONSISTENT']])

    def test_java21_cycle_run_47573910356_is_complete_but_not_healthy_without_hom(self):
        result = c.classify(load('cycle_complete_r47573910356.json'))
        self.assertEqual((result['class'], result['healthy']), (c.INCONCLUSIVE, False))
        self.assertTrue(result['documents'][0]['dev_complete'])

    def test_java21_cycle_with_a_synthetic_hom_result_is_healthy(self):
        # the reduced fixture keeps no dev_result: it is built from the fixture's own stages, the HOM result is synthetic
        document = load('cycle_complete_r47573910356.json')
        sha, run = document['cycle']['source_sha'], int(document['cycle']['run_id'])
        by_stage = {s['stage']: s for s in document['stages']}
        look = {name: {'workflow': row['workflow'], 'run_id': row['run_id'], 'attempt': row['attempt'], 'head_sha': sha}
                for name, row in by_stage.items()}
        dev_chain, hom_chain = chain()
        read_run = f"r{by_stage['independent_read']['run_id']}-a1"
        dev_chain.update(dev_operation=f"op-promote-r{by_stage['promote']['run_id']}-a1", dev_read_run=read_run)
        dev_chain['independent'].update(run=by_stage['independent_read']['run_id'], sha=sha,
                                        name=f'factory-v2-dev-independent-read-reports-{read_run}')
        hom_chain['independent']['sha'] = sha
        release = f"r{by_stage['build']['run_id']}-a1"
        document['dev_result'] = {'release': release, 'source_sha': sha, 'units': ['java21'], 'digests': dict(DIGESTS),
                                  'stages': {name: look[name] for name in LATE},
                                  'independent_evidence': {
                                      'artifact_id': 9001, 'name': f'factory-v2-dev-independent-read-reports-{read_run}',
                                      'digest': dev_chain['independent']['digest'], 'member': 'independent-read.json',
                                      'run_id': by_stage['independent_read']['run_id'], 'attempt': 1,
                                      'operation': dev_chain['dev_operation'], 'stable': dict(DIGESTS)}}
        other = hom(sha=sha, child={'id': run, 'run_attempt': 1, 'head_sha': sha},
                    dev={'unit': 'java21', 'release': release, 'source_sha': sha, 'digests': dict(DIGESTS), 'stages': look,
                         **dev_chain},
                    hom={'release': release, 'digests': dict(DIGESTS), **hom_chain})
        self.assertEqual(c.classify(document, other)['class'], c.HEALTHY_DEV_HOM)
        other['child']['run_attempt'] = 2
        self.assertEqual(c.classify(document, other)['class'], c.OPERATIONAL_FAILURE)

    def test_fixture_is_not_mutated_by_the_classifier(self):
        document = load('decision_r47602183878.json')
        before = copy.deepcopy(document)
        c.classify(document)
        self.assertEqual(document, before)

    def test_fixtures_carry_no_account_arn_or_registry_identifier(self):
        for name in os.listdir(FIXTURES):
            with open(os.path.join(FIXTURES, name), encoding='utf-8') as stream:
                text = stream.read()
            with self.subTest(name):
                self.assertIsNone(re.search(r'(?<![0-9a-f])[0-9]{12}(?![0-9a-f])', text))
                self.assertNotIn('arn:aws', text)
                self.assertNotIn('amazonaws', text)


class WithdrawnScope(unittest.TestCase):
    """F1 of #31 (admitted at #31/7683127876): the units with a declared state out of scope are out of the rows of an evaluation, the record names them
    under ``scope``, and NO_CHANGE is NOTHING_TO_DO only when that scope is of this module's version and table."""

    CATALOG = sorted(c.CATALOG_RUNTIMES)
    LEFT_OUT = sorted(unit for unit, (state, _) in c.DECLARED_STATES.items() if state in c.OUT_OF_SCOPE_STATES)
    KEPT = sorted(c.CATALOG_RUNTIMES - set(LEFT_OUT))

    @staticmethod
    def scope(**changes):
        scope = {'version': c.SCOPE_VERSION,
                 'declared': [{'unit': unit, 'state': state, 'reference': reference, 'reason': 'declared'}
                              for unit, (state, reference) in sorted(c.DECLARED_STATES.items())]}
        scope.update(changes)
        return scope

    def classify(self, names=None, verdict='NO_CHANGE', state='NO_CHANGE', **document):
        rows = [{'unit': name, 'decision': state, 'code': state, 'data': {}} for name in (self.KEPT if names is None else names)]
        return c.classify(decision(verdict, units=rows, **document))

    def refused(self, result, reason):
        self.assertEqual((result['class'], result['healthy'], result['reasons']), (c.INCONCLUSIVE, False, [[None, reason]]))

    def test_the_table_is_the_one_of_the_withdrawal_of_go1_25_and_the_version_is_one(self):
        self.assertEqual((c.SCOPE_VERSION, c.OUT_OF_SCOPE_STATES, c.DECLARED_STATES),
                         (1, ('WITHDRAWN',), {'go1-25': ('WITHDRAWN', '#36/7594327722')}))
        self.assertLessEqual(set(c.DECLARED_STATES), c.CATALOG_RUNTIMES)

    def test_the_rule_reads_the_table_and_a_next_unit_is_one_more_row_not_a_new_case(self):
        # a unit with a declared state out of scope is left out whatever its name, and one with another state stays a row of the evaluation
        table = dict(c.DECLARED_STATES, nodejs22=('WITHDRAWN', '#36/1'))
        with unittest.mock.patch.object(c, 'DECLARED_STATES', table):
            scope = self.scope()
            self.assertEqual(c.classify(decision(units=[{'unit': n, 'decision': 'NO_CHANGE', 'code': 'NO_CHANGE', 'data': {}}
                                                       for n in self.KEPT if n != 'nodejs22'], scope=scope))['class'], c.NOTHING_TO_DO)
        other = dict(c.DECLARED_STATES, nodejs22=('OBSERVED', '#36/1'))
        with unittest.mock.patch.object(c, 'DECLARED_STATES', other):
            scope = self.scope()
            part = c.classify(decision(units=[{'unit': n, 'decision': 'NO_CHANGE', 'code': 'NO_CHANGE', 'data': {}}
                                              for n in self.KEPT if n != 'nodejs22'], scope=scope))
            self.assertEqual((part['class'], part['reasons']), (c.INCONCLUSIVE, [[None, 'NO_CHANGE_FOR_PART_OF_THE_CATALOG']]))

    def test_a_declared_unit_out_of_scope_is_out_of_the_rows_and_the_trail_keeps_it(self):
        result = self.classify(scope=self.scope())
        self.assertEqual((result['class'], result['healthy']), (c.NOTHING_TO_DO, False))
        self.assertEqual(result['documents'][0]['left_out'], self.LEFT_OUT)

    def test_the_whole_catalog_with_no_scope_stays_nothing_to_do_with_nothing_left_out(self):
        result = self.classify(self.CATALOG)
        self.assertEqual(result['class'], c.NOTHING_TO_DO)
        self.assertEqual(result['documents'][0]['left_out'], [])

    def test_without_a_scope_a_unit_left_out_is_still_a_part_of_the_catalog(self):
        self.refused(self.classify(), 'NO_CHANGE_FOR_PART_OF_THE_CATALOG')

    def test_a_unit_left_out_that_the_scope_does_not_declare_is_a_part_of_the_catalog(self):
        self.refused(self.classify(self.KEPT[:-1], scope=self.scope()), 'NO_CHANGE_FOR_PART_OF_THE_CATALOG')

    def test_a_scope_of_another_version_is_never_nothing_to_do(self):
        for version in (0, 2, c.SCOPE_VERSION + 1, '1', True, 1.0, None):
            with self.subTest(version=version):
                self.refused(self.classify(scope=self.scope(version=version)), 'NO_CHANGE_SCOPE_VERSION_DIFFERS')
        for scope in ({}, [], 'scope', 1):
            with self.subTest(scope=scope):
                self.refused(self.classify(scope=scope), 'NO_CHANGE_SCOPE_VERSION_DIFFERS')

    def test_a_scope_with_another_table_is_never_nothing_to_do(self):
        row = {'unit': 'go1-25', 'state': 'WITHDRAWN', 'reference': '#36/7594327722', 'reason': 'declared'}
        for label, declared in (('empty', []), ('other unit', [{**row, 'unit': 'nodejs22'}]), ('other reference', [{**row, 'reference': '#36/1'}]),
                                 ('other state', [{**row, 'state': 'OBSERVED'}]),
                                 ('one more', [row, {**row, 'unit': 'nodejs22'}]), ('twice', [row, row]), ('no reason', [{**row, 'reason': ''}]),
                                 ('reason not text', [{**row, 'reason': None}]), ('extra key', [{**row, 'note': 'x'}]),
                                 ('no reason key', [{'unit': 'go1-25', 'state': 'WITHDRAWN', 'reference': '#36/7594327722'}]), ('no state key', [{'unit': 'go1-25', 'reference': '#36/7594327722', 'reason': 'declared'}]), ('not a list', 'go1-25'),
                                 ('not rows', ['go1-25']), ('missing', None)):
            with self.subTest(label):
                self.refused(self.classify(scope=self.scope(declared=declared)), 'NO_CHANGE_SCOPE_DISAGREES')

    def test_a_scope_that_declares_a_unit_the_rows_also_decide_is_never_nothing_to_do(self):
        self.refused(self.classify(self.CATALOG, scope=self.scope()), 'NO_CHANGE_SCOPE_DISAGREES_WITH_ROWS')

    def test_a_unit_without_a_declared_state_keeps_every_block(self):
        # the scope does not turn a HOLD, a DEFERRED or a structural block of a unit that stays in the rows into NO_CHANGE
        for state, verdict in (('DEFERRED', 'DEFERRED'), ('HOLD', 'HOLD'), ('NO_CHANGE', 'STRUCTURAL_ONLY')):
            with self.subTest(state=state, verdict=verdict):
                rows = [{'unit': name, 'decision': state if name == 'nodejs22' else 'NO_CHANGE', 'code': 'NO_BASELINE' if state == 'HOLD' else state,
                         'data': {}} for name in self.KEPT]
                result = c.classify(decision(verdict, units=rows, scope=self.scope()))
                self.assertNotEqual(result['class'], c.NOTHING_TO_DO)
                self.assertFalse(result['healthy'])

    def test_a_scope_does_not_hide_a_write_or_a_dispatch(self):
        result = self.classify(scope=self.scope(), writes={'performed': False, 'dispatches': 1})
        self.assertEqual(result['class'], c.OPERATIONAL_FAILURE)


class Command(unittest.TestCase):
    def test_unreadable_input_exits_with_2(self):
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(c.main([os.path.join(FIXTURES, 'absent.json')]), 2)

    def test_readable_input_exits_with_0(self):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(c.main([os.path.join(FIXTURES, 'cycle_complete_r47573910356.json')]), 0)
        self.assertEqual(json.loads(out.getvalue())['class'], c.INCONCLUSIVE)


if __name__ == '__main__':
    unittest.main()
