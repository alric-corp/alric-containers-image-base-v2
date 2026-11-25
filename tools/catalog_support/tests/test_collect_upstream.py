"""Captured public bodies and explicitly synthetic counterexamples; no live transport."""
import base64
import copy
import datetime
import hashlib
import io
import itertools
import json
from pathlib import Path
import tempfile
import unittest

from tools.catalog_support import collect_upstream as c
from tools.catalog_support import schema as s
from tools.catalog_support import validate as v
from tools.catalog_support.__main__ import main as validate_main
from tools.catalog_support.tests import fixture_path, load

REFERENCE = datetime.date(2026, 11, 6)
FIXTURES = json.loads(Path(fixture_path('lifecycle_responses.json')).read_text())
D11 = ('go1-27', 'nodejs26', 'python3-15')


def public(label='python-3.13'):
    return copy.deepcopy(FIXTURES['public'][label]['capture'])


def context(*names, due='2026-12-01'):
    document = load()
    template = document['units'][0]
    document['units'] = []
    for name in names or ('python3-13',):
        unit = copy.deepcopy(template)
        unit['unit'] = name
        unit['review_by']['due'] = due
        unit['channels'][s.UPSTREAM_SUPPORT] = {'state': s.NO_EVIDENCE, 'declared_end': None, 'evidence': []}
        document['units'].append(unit)
    return document


def raw(capture, body, **metadata):
    capture = copy.deepcopy(capture)
    capture.update(body_base64=base64.b64encode(body).decode(), body_sha256=hashlib.sha256(body).hexdigest())
    capture.update(metadata)
    return capture


def synthetic(capture=None, **cycle_changes):
    capture = capture or public()
    payload = json.loads(base64.b64decode(capture['body_base64']))
    payload['result'].update(cycle_changes)
    return raw(capture, json.dumps(payload).encode())


def no_response(kind, error_type='SyntheticTransportError'):
    capture = public()
    capture.update(final_url=None, http_status=None, body_base64=None, body_sha256=None,
                   transport_error={'kind': kind, 'type': error_type})
    return capture


def official(*, end='2029-10', ended=False, semantics='unspecified_transition'):
    capture = public()
    basis = f'Python 3.13: isEol={ended}; end={end}; semantics={semantics}.'
    capture.update(format='official_policy', requested_url=c.OFFICIAL_URLS['python'],
                   final_url=c.OFFICIAL_URLS['python'], official_assertion={
                       'product': 'python', 'cycle': '3.13', 'isEol': ended, 'eolFrom': end,
                       'end_semantics': semantics, 'basis': basis})
    return raw(capture, ('Synthetic policy example. ' + basis).encode())


def channel(result, index=0):
    return result['document']['units'][index]['channels'][s.UPSTREAM_SUPPORT]


class PublicCaptureTests(unittest.TestCase):
    def test_all_eight_public_bodies_match_their_pins(self):
        self.assertEqual(len(FIXTURES['public']), 8)
        for example in FIXTURES['public'].values():
            capture = example['capture']
            self.assertEqual(hashlib.sha256(base64.b64decode(capture['body_base64'])).hexdigest(),
                             capture['body_sha256'])

    def test_all_verified_units_work_independently_and_java_remains_absent(self):
        captures = [public(k) for k in FIXTURES['public'] if k != 'ausente']
        # The units with a pinned public example; the three of D11 (#211) are checked in the test below.
        pinned = [name for name in c.MAPPING if name not in D11]
        self.assertEqual(sorted(capture['unit'] for capture in captures), sorted(pinned))
        names = pinned + ['java21', 'java25']
        result = c.collect(context(*names), captures, REFERENCE)
        self.assertTrue(result['valid_document'], result['auxiliary'])
        actual = {u['unit']: u['channels'][s.UPSTREAM_SUPPORT]['state'] for u in result['document']['units']}
        expected = {name: s.UPSTREAM_MAINTAINED for name in pinned}
        expected.update({'go1-25': s.UPSTREAM_ENDED, 'java21': s.NO_EVIDENCE, 'java25': s.NO_EVIDENCE})
        self.assertEqual(actual, expected)

    def test_the_d11_units_are_mapped_and_a_capture_of_theirs_is_read_not_refused(self):
        # D11 (#211): go1-27, nodejs26 and python3-15 map to the cycle of their product, at the endpoint that
        # answered 200 on 2026-11-19. Without a mapping, a capture of theirs was an unmapped, blocking unit.
        self.assertEqual({name: c.MAPPING[name] for name in D11},
                         {'go1-27': ('go', '1.27'), 'nodejs26': ('nodejs', '26'), 'python3-15': ('python', '3.15')})
        self.assertEqual([c.release_url(name) for name in D11], [
            'https://endoflife.date/api/v1/products/go/releases/1.27/',
            'https://endoflife.date/api/v1/products/nodejs/releases/26/',
            'https://endoflife.date/api/v1/products/python/releases/3.15/'])
        # A synthetic body of the cycle (not a pinned example): the unit is read and concludes like go1-26 does.
        model = public('go-1.26')
        capture = synthetic(model, name='1.27')
        capture.update(unit='go1-27', requested_url=c.release_url('go1-27'), final_url=c.release_url('go1-27'))
        result = c.collect(context('go1-27'), [capture], REFERENCE)
        self.assertTrue(result['valid_document'], result['auxiliary'])
        self.assertEqual(channel(result)['state'], s.UPSTREAM_MAINTAINED)
        self.assertNotEqual(result['auxiliary']['captures'][0]['classification'], 'unmapped_unit')
        # No capture, no conclusion: the unit stays without evidence and nothing is fabricated.
        bare = c.collect(context(*D11), [], REFERENCE)
        self.assertEqual({u['unit']: u['channels'][s.UPSTREAM_SUPPORT]['state'] for u in bare['document']['units']},
                         dict.fromkeys(D11, s.NO_EVIDENCE))

    def test_secondary_exact_transition_is_not_an_inclusive_declared_end(self):
        result = c.collect(context(), [public()], REFERENCE)
        self.assertIsNone(channel(result)['declared_end'])
        row = result['auxiliary']['captures'][0]
        self.assertEqual(row['facts']['end']['raw'], '2029-10-31')
        self.assertEqual(row['facts']['end']['precision'], 'day')
        self.assertIn('secondary', row['source_class'])

    def test_latest_lts_and_custom_stay_in_auxiliary_and_do_not_change_other_channels(self):
        document = context()
        before = copy.deepcopy(document)
        result = c.collect(document, [public()], REFERENCE)
        self.assertEqual(document, before)
        for key in ('repositories', 'schema', 'schema_version'):
            self.assertEqual(result['document'][key], before[key])
        for key in ('unit', 'packages', 'authorized_repositories', 'review_by', 'review_decision'):
            self.assertEqual(result['document']['units'][0][key], before['units'][0][key])
        for name in s.CHANNELS[1:]:
            self.assertEqual(result['document']['units'][0]['channels'][name], before['units'][0]['channels'][name])
        facts = result['auxiliary']['captures'][0]['facts']['source_fields']
        self.assertIn('latest', facts)
        self.assertIn('isLts', facts)
        self.assertIn('custom', facts)
        self.assertEqual(set(channel(result)), s.CHANNEL_FIELDS[s.UPSTREAM_SUPPORT])
        self.assertEqual(set(channel(result)['evidence'][0]), s.EVIDENCE_BASE)

    def test_an_injected_reader_is_called_once_and_its_timestamp_is_preserved(self):
        calls = []
        def reader(url):
            calls.append(url)
            return public()
        capture = c.acquire('python3-13', reader)
        result = c.collect(context(), [capture], REFERENCE)
        self.assertEqual(calls, [c.release_url('python3-13')])
        self.assertEqual(channel(result)['evidence'][0]['read_at'], public()['read_at'])

    def test_no_default_transport_or_java_vendor_is_selected(self):
        with self.assertRaises(TypeError):
            c.acquire('python3-13')
        with self.assertRaises(c.CaptureError):
            c.acquire('java21', lambda _: self.fail('reader must not run'))
        with self.assertRaises(c.CaptureError):
            c.acquire('python3-13', lambda _: public('go-1.26'))

    def test_java_vendor_capture_does_not_block_the_identified_products(self):
        java = public()
        java.update(unit='java21', requested_url=f'{c.API}/products/oracle-jdk/releases/21/')
        result = c.collect(context('java21', 'python3-13'), [java, public()], REFERENCE)
        self.assertTrue(result['valid_document'])
        self.assertEqual(channel(result)['state'], s.NO_EVIDENCE)
        self.assertEqual(channel(result, 1)['state'], s.UPSTREAM_MAINTAINED)
        self.assertEqual(result['auxiliary']['captures'][0]['classification'], 'unmapped_unit')
        self.assertEqual(result['auxiliary']['captures'][0]['capture'], java)

    def test_replay_preserves_the_old_read_time_and_identifies_historical_reuse(self):
        reference = datetime.date(2026, 11, 7)
        result = c.collect(context(), [public()], reference)
        row = result['auxiliary']['captures'][0]
        self.assertEqual(row['reuse'], 'captured_history')
        self.assertEqual(channel(result)['evidence'][0]['read_at'], '2026-11-06T05:35:24Z')
        self.assertNotEqual(row['facts']['generated_at'], row['capture']['read_at'])

    def test_generated_modified_and_captured_instants_are_kept_separate(self):
        capture = public()
        payload = json.loads(base64.b64decode(capture['body_base64']))
        payload['last_modified'] = '2026-11-05T12:00:00Z'
        capture = raw(capture, json.dumps(payload).encode())
        result = c.collect(context(), [capture], REFERENCE)
        row = result['auxiliary']['captures'][0]
        self.assertEqual(row['facts']['last_modified'], '2026-11-05T12:00:00Z')
        self.assertEqual(row['facts']['generated_at'], payload['generated_at'])
        self.assertEqual(row['evidence']['read_at'], capture['read_at'])

    def test_unrepresented_product_keeps_another_products_informative_channel(self):
        missing = raw(public(), b'<html>synthetic absence</html>', http_status=404)
        result = c.collect(context('python3-13', 'go1-26'), [missing, public('go-1.26')], REFERENCE)
        self.assertIsNone(result['document'])
        channels = {u['unit']: u['channel'] for u in result['auxiliary']['units']}
        self.assertEqual(channels['go1-26']['state'], s.UPSTREAM_MAINTAINED)
        self.assertEqual(channels['python3-13']['state'], s.NO_EVIDENCE)

    def test_go_without_date_uses_explicit_state_and_never_fabricates_a_date(self):
        result = c.collect(context('go1-26'), [public('go-1.26')], REFERENCE)
        self.assertEqual(channel(result)['state'], s.UPSTREAM_MAINTAINED)
        self.assertIsNone(channel(result)['declared_end'])
        self.assertEqual(result['auxiliary']['captures'][0]['facts']['end']['precision'], 'unknown')


class FailureTests(unittest.TestCase):
    def test_404_and_410_html_never_mean_eol_or_an_unreadable_2xx_response(self):
        html = base64.b64decode(public('ausente')['body_base64'])
        for status in [404, 410]:
            with self.subTest(status=status):
                capture = raw(public(), html, http_status=status)
                result = c.collect(context(), [capture], REFERENCE)
                self.assertFalse(result['valid_document'])
                self.assertIsNone(result['document'])
                row = result['auxiliary']['captures'][0]
                self.assertEqual(row['classification'], 'unrepresented_http')
                self.assertIsNone(row['evidence'])
                self.assertEqual(row['capture'], capture)

    def test_response_failures_keep_the_actual_status_and_raw_hash(self):
        for status, failure in [(401, 'access_denied'), (403, 'access_denied'), (429, 'http_429'),
                                (500, 'http_5xx'), (503, 'http_5xx'), (599, 'http_5xx')]:
            with self.subTest(status=status):
                capture = raw(public(), b'<html>synthetic failure</html>', http_status=status)
                result = c.collect(context(), [capture], REFERENCE)
                self.assertTrue(result['valid_document'])
                evidence = channel(result)['evidence'][0]
                self.assertEqual(channel(result)['state'], s.INCONCLUSIVE)
                self.assertEqual(evidence['failure'], failure)
                self.assertEqual(evidence['http_status'], status)
                self.assertEqual(evidence['sha256'], capture['body_sha256'])
                self.assertIsNone(evidence['result'])

    def test_dns_tls_and_timeout_have_no_response_hash_or_http_status(self):
        for failure in ['dns', 'tls', 'timeout']:
            with self.subTest(failure=failure):
                result = c.collect(context(), [no_response(failure)], REFERENCE)
                evidence = channel(result)['evidence'][0]
                self.assertEqual(channel(result)['state'], s.INCONCLUSIVE)
                self.assertEqual(evidence['failure'], failure)
                self.assertIsNone(evidence['http_status'])
                self.assertIsNone(evidence['sha256'])

    def test_unclassified_connection_failure_is_not_renamed_to_dns_or_unreadable(self):
        capture = no_response('connection', 'SyntheticConnectionReset')
        result = c.collect(context(), [capture], REFERENCE)
        self.assertFalse(result['valid_document'])
        row = result['auxiliary']['captures'][0]
        self.assertIsNone(row['evidence'])
        self.assertEqual(row['classification'], 'unrepresented_transport')
        self.assertEqual(row['capture'], capture)

    def test_other_statuses_without_a_v1_failure_class_stay_in_auxiliary(self):
        for status in [100, 301, 304, 400, 418]:
            with self.subTest(status=status):
                result = c.collect(context(), [raw(public(), b'', http_status=status)], REFERENCE)
                self.assertIsNone(result['document'])
                self.assertEqual(result['auxiliary']['captures'][0]['classification'], 'unrepresented_http')

    def test_invalid_json_utf8_duplicate_keys_nan_and_surrogates_are_unreadable(self):
        bodies = [b'{', b'\xff', b'{"result":1,"result":2}', b'{"x":NaN}', b'[]',
                  b'{"x":"\\ud800"}', b'null']
        for body in bodies:
            with self.subTest(body=body):
                result = c.collect(context(), [raw(public(), body)], REFERENCE)
                self.assertTrue(result['valid_document'])
                self.assertEqual(channel(result)['state'], s.INCONCLUSIVE)
                self.assertEqual(channel(result)['evidence'][0]['failure'], 'unreadable')

    def test_wrong_cycle_missing_null_wrong_type_and_unknown_fields_never_conclude(self):
        baseline = json.loads(base64.b64decode(public()['body_base64']))
        variants = []
        for key, value in [('name', '3.14'), ('isEol', None), ('isEol', 'false'), ('isLts', 0),
                           ('eolFrom', '2029-02-30'), ('latest', []), ('isEoas', None),
                           ('isMaintained', False), ('futureField', 'unknown')]:
            payload = copy.deepcopy(baseline)
            payload['result'][key] = value
            variants.append(payload)
        for key in ['isEol', 'eolFrom', 'latest']:
            payload = copy.deepcopy(baseline)
            del payload['result'][key]
            variants.append(payload)
        for payload in variants:
            with self.subTest(payload=payload):
                result = c.collect(context(), [raw(public(), json.dumps(payload).encode())], REFERENCE)
                self.assertEqual(channel(result)['state'], s.INCONCLUSIVE)
                self.assertEqual(channel(result)['evidence'][0]['failure'], 'unreadable')

    def test_invalid_envelope_and_source_time_contradictions_are_unreadable(self):
        for changes in [{'schema_version': '2.0.0'}, {'generated_at': None},
                        {'generated_at': '2026-11-07T01:00:00Z'},
                        {'last_modified': '2026-11-07T01:00:00Z'}, {'future': True}]:
            payload = json.loads(base64.b64decode(public()['body_base64']))
            payload.update(changes)
            result = c.collect(context(), [raw(public(), json.dumps(payload).encode())], REFERENCE)
            self.assertEqual(channel(result)['evidence'][0]['failure'], 'unreadable')

    def test_metadata_identity_hash_and_transport_inconsistency_are_not_hidden(self):
        variants = []
        for changes in [{'body_sha256': '0' * 64}, {'body_base64': '???'}, {'http_status': True},
                        {'final_url': 'https://example.invalid/policy'},
                        {'requested_url': 'https://endoflife.date/api/v1/products/python/releases/latest/'},
                        {'read_at': '2026-11-06'}, {'extra': 1}]:
            capture = public()
            capture.update(changes)
            variants.append(capture)
        capture = no_response('tls')
        capture['http_status'] = 200
        variants.append(capture)
        for capture in variants:
            with self.subTest(capture=capture):
                result = c.collect(context(), [capture], REFERENCE)
                self.assertIsNone(result['document'])
                row = result['auxiliary']['captures'][0]
                self.assertEqual(row['capture'], capture)
                self.assertEqual(row['classification'], 'invalid_capture_metadata')
                self.assertIsNone(row['evidence'])

    def test_malformed_unit_and_capture_without_an_input_unit_are_controlled(self):
        for unit in [[], None, 'unknown-unit']:
            capture = public()
            capture['unit'] = unit
            result = c.collect(context(), [capture], REFERENCE)
            self.assertIsNone(result['document'])
            self.assertTrue(result['auxiliary']['diagnostics'])

    def test_later_failure_does_not_erase_a_completed_reading_or_its_original_time(self):
        failure = no_response('timeout')
        failure['read_at'] = '2026-11-06T06:00:00Z'
        result = c.collect(context(), [public(), failure], REFERENCE)
        self.assertEqual(channel(result)['state'], s.UPSTREAM_MAINTAINED)
        self.assertEqual(len(channel(result)['evidence']), 2)


class PrecisionAuthorityTimeTests(unittest.TestCase):
    def test_month_precision_never_becomes_an_upstream_day(self):
        result = c.collect(context(), [synthetic(eolFrom='2029-10')], REFERENCE)
        row = result['auxiliary']['captures'][0]
        self.assertEqual(row['facts']['end']['raw'], '2029-10')
        self.assertEqual(row['facts']['end']['precision'], 'month')
        self.assertIsNone(channel(result)['declared_end'])

    def test_day_before_on_and_after_transition_do_not_choose_first_or_last_day(self):
        for day, ended, expected in [(5, False, s.UPSTREAM_MAINTAINED), (6, False, None),
                                     (6, True, None), (7, True, s.UPSTREAM_ENDED)]:
            with self.subTest(day=day, ended=ended):
                capture = synthetic(isEol=ended, isMaintained=not ended, eolFrom='2026-11-06')
                payload = json.loads(base64.b64decode(capture['body_base64']))
                payload['generated_at'] = f'2026-11-{day:02d}T01:00:00Z'
                capture = raw(capture, json.dumps(payload).encode(), read_at=f'2026-11-{day:02d}T06:00:00Z')
                result = c.collect(context(), [capture], datetime.date(2026, 11, day))
                if expected is None:
                    self.assertIsNone(result['document'])
                    self.assertEqual(result['auxiliary']['captures'][0]['classification'], 'unrepresented_temporal')
                else:
                    self.assertEqual(channel(result)['state'], expected)
                    self.assertIsNone(channel(result)['declared_end'])

    def test_month_transition_interval_cannot_support_a_day_specific_conclusion(self):
        result = c.collect(context(due='2031-01-01'), [synthetic(eolFrom='2029-10')],
                           datetime.date(2029, 10, 15))
        self.assertIsNone(result['document'])
        self.assertEqual(result['auxiliary']['captures'][0]['facts']['end']['precision'], 'month')

    def test_explicit_is_eol_contradicting_its_source_date_is_unreadable(self):
        for changes in [{'isEol': True}, {'eolFrom': '2025-01-01'}]:
            result = c.collect(context(), [synthetic(**changes)], REFERENCE)
            self.assertEqual(channel(result)['state'], s.INCONCLUSIVE)
            self.assertEqual(channel(result)['evidence'][0]['failure'], 'unreadable')

    def test_identified_official_month_prevails_without_erasing_either_raw_response(self):
        primary, secondary = official(), public()
        result = c.collect(context(), [secondary, primary], REFERENCE)
        self.assertTrue(result['valid_document'])
        self.assertIsNone(channel(result)['declared_end'])
        self.assertEqual(len(channel(result)['evidence']), 1)
        self.assertEqual(channel(result)['evidence'][0]['source'], c.OFFICIAL_URLS['python'])
        aux = result['auxiliary']
        self.assertEqual([r['capture'] for r in aux['captures']], [secondary, primary])
        self.assertFalse(aux['captures'][0]['selected'])
        self.assertTrue(aux['units'][0]['divergences'][0]['contradictory'])
        self.assertEqual(aux['captures'][1]['facts']['end']['precision'], 'month')
        self.assertIn('not independently authenticated', aux['captures'][1]['facts']['authenticity'])

    def test_official_opposite_conclusion_wins_over_newer_secondary_in_auxiliary(self):
        primary = official(end='2026-10-01', ended=True)
        secondary = public()
        secondary['read_at'] = '2026-11-06T07:00:00Z'
        result = c.collect(context(), [secondary, primary], REFERENCE)
        self.assertEqual(channel(result)['state'], s.UPSTREAM_ENDED)
        self.assertEqual(len(channel(result)['evidence']), 1)
        self.assertTrue(result['auxiliary']['units'][0]['divergences'][0]['contradictory'])

    def test_contradictory_prior_secondary_is_preserved_in_auxiliary_not_fabricated_as_opposite_evidence(self):
        document = c.collect(context(), [public()], REFERENCE)['document']
        old = copy.deepcopy(document['units'][0]['channels'][s.UPSTREAM_SUPPORT]['evidence'])
        result = c.collect(document, [official(end='2026-10-01', ended=True)], REFERENCE)
        self.assertEqual(channel(result)['state'], s.UPSTREAM_ENDED)
        self.assertEqual(result['auxiliary']['units'][0]['excluded_previous_evidence'], old)

    def test_authority_label_wrong_product_and_missing_literal_basis_are_insufficient(self):
        variants = []
        for change in ['host', 'product', 'basis']:
            capture = official()
            if change == 'host':
                capture.update(requested_url='https://example.invalid/policy', final_url='https://example.invalid/policy')
            else:
                capture['official_assertion'][change] = 'not-the-captured-value'
            variants.append(capture)
        for capture in variants:
            result = c.collect(context(), [capture], REFERENCE)
            self.assertFalse(any(r.get('evidence', {}).get('result') for r in result['auxiliary']['captures']
                                 if r.get('evidence') is not None))

    def test_only_an_explicit_inclusive_exact_day_can_be_a_declared_end(self):
        result = c.collect(context(), [official(end='2029-10-31', semantics='last_supported_day')], REFERENCE)
        self.assertEqual(channel(result)['declared_end'], '2029-10-31')
        result = c.collect(context(), [official(end='2029-10', semantics='last_supported_day')], REFERENCE)
        self.assertEqual(channel(result)['state'], s.INCONCLUSIVE)
        self.assertIsNone(channel(result)['declared_end'])

    def test_newer_completed_reading_and_tied_opposite_readings_keep_base_validator_rules(self):
        ended = synthetic(isEol=True, isMaintained=False, eolFrom=None)
        ended['read_at'] = '2026-11-06T06:00:00Z'
        result = c.collect(context(), [public(), ended], REFERENCE)
        self.assertEqual(channel(result)['state'], s.UPSTREAM_ENDED)
        ended['read_at'] = public()['read_at']
        result = c.collect(context(), [public(), ended], REFERENCE)
        self.assertIsNone(result['document'])
        self.assertFalse(result['auxiliary']['output_validation']['valid'])

    def test_future_capture_expired_review_and_missing_context_are_not_repaired(self):
        future = public()
        future['read_at'] = '2026-11-07T06:00:00Z'
        for document, captures in [(context(), [future]), (context(due='2026-11-01'), [public()]),
                                   ({'schema': 'catalog_support'}, [public()])]:
            result = c.collect(document, captures, REFERENCE)
            self.assertIsNone(result['document'])
            self.assertFalse(result['valid_document'])

    def test_existing_expiry_decision_is_preserved_without_becoming_new_permission(self):
        document = context(due='2026-11-01')
        decision = {'by': 'Dono Exemplo', 'recorded_on': '2026-11-02',
                    'reference': 'synthetic-existing-decision', 'summary': 'Existing fixture decision'}
        document['units'][0]['review_decision'] = decision
        result = c.collect(document, [public()], REFERENCE)
        self.assertEqual(result['document']['units'][0]['review_decision'], decision)
        self.assertIn('no policy', result['auxiliary']['purpose'])


class CliAndValidationTests(unittest.TestCase):
    def invoke(self, document=None, captures=None, extra=()):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        (root / 'input.json').write_text(json.dumps(document if document is not None else context()))
        (root / 'captures.json').write_text(json.dumps({'captures': captures if captures is not None else [public()]}))
        out, err = io.StringIO(), io.StringIO()
        code = c.main([str(root / 'input.json'), '--captures', str(root / 'captures.json'),
                       '--data-referencia', '2026-11-06', *extra], stdout=out, stderr=err)
        return code, out.getvalue(), err.getvalue(), root

    def test_positive_cli_and_the_actual_base_validator_accept_the_generated_document(self):
        code, stdout, stderr, root = self.invoke()
        self.assertEqual((code, stderr), (0, ''))
        output = json.loads(stdout)
        self.assertTrue(v.validate_document(output['document'], REFERENCE).valid)
        path = root / 'generated.json'
        path.write_text(json.dumps(output['document']))
        check_out = io.StringIO()
        self.assertEqual(validate_main(['validar', str(path), '--data-referencia', '2026-11-06', '--json'],
                                       stdout=check_out), 0)
        self.assertTrue(json.loads(check_out.getvalue())['valid'])

    def test_negative_cli_preserves_the_attempt_without_traceback_or_valid_document(self):
        code, stdout, stderr, _ = self.invoke(captures=[no_response('connection')])
        self.assertEqual((code, stderr), (1, ''))
        output = json.loads(stdout)
        self.assertIsNone(output['document'])
        self.assertEqual(output['auxiliary']['captures'][0]['classification'], 'unrepresented_transport')
        self.assertNotIn('Traceback', stdout)

    def test_auxiliary_is_separate_from_the_closed_document_and_extra_keys_are_refused(self):
        result = c.collect(context(), [public()], REFERENCE)
        document = result['document']
        document['auxiliary'] = result['auxiliary']
        self.assertFalse(v.validate_document(document, REFERENCE).valid)

    def test_cli_writes_new_artifacts_and_refuses_overwrite(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        aux, document = root / 'aux.json', root / 'document.json'
        code, stdout, stderr, _ = self.invoke(extra=['--auxiliar', str(aux), '--documento', str(document)])
        self.assertEqual((code, stderr), (0, ''))
        self.assertEqual(json.loads(aux.read_text()), json.loads(stdout)['auxiliary'])
        self.assertTrue(v.validate_document(json.loads(document.read_text()), REFERENCE).valid)
        before = document.read_bytes()
        code, _, stderr, _ = self.invoke(extra=['--documento', str(document)])
        self.assertEqual(code, 2)
        self.assertEqual(document.read_bytes(), before)
        self.assertNotIn('Traceback', stderr)

    def test_partial_output_writes_auxiliary_and_does_not_announce_a_document_file(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        code, _, stderr, _ = self.invoke(captures=[no_response('connection')],
                                        extra=['--auxiliar', str(root / 'aux.json'),
                                               '--documento', str(root / 'absent.json')])
        self.assertEqual((code, stderr), (1, ''))
        self.assertTrue((root / 'aux.json').exists())
        self.assertFalse((root / 'absent.json').exists())

    def test_invalid_date_path_and_duplicate_capture_file_are_controlled_usage_errors(self):
        out, err = io.StringIO(), io.StringIO()
        self.assertEqual(c.main(['absent', '--captures', 'absent', '--data-referencia', 'not-a-date'],
                               stdout=out, stderr=err), 2)
        self.assertNotIn('Traceback', err.getvalue())
        code, _, stderr, _ = self.invoke(extra=['--captures', 'absent-captured-file'])
        self.assertEqual(code, 2)
        self.assertNotIn('Traceback', stderr)
        with self.assertRaises(c.CaptureError):
            c.strict_json('{"captures":[],"captures":[]}')


class CorrectivePrecedenceAndInstantTests(unittest.TestCase):
    """F1/F2 regressions: current capture provenance, decisive reading and UTC limits."""

    def _secondary(self, ended, at='2026-11-06T07:00:00Z'):
        capture = synthetic(isEol=ended, isMaintained=not ended, eolFrom=None)
        capture['read_at'] = at
        return capture

    def _official(self, ended, at):
        capture = official(end=None, ended=ended)
        capture['read_at'] = at
        return capture

    def _temporal(self, field, value, at='2026-11-06T08:00:00Z'):
        capture = self._secondary(False, at)
        payload = json.loads(base64.b64decode(capture['body_base64']))
        payload[field] = value
        return raw(capture, json.dumps(payload).encode())

    def _controlled_collect(self, document, captures):
        try:
            return c.collect(document, captures, REFERENCE)
        except OverflowError:
            self.fail('source UTC conversion escaped instead of producing a controlled reading diagnostic')

    def test_latest_official_beats_later_secondary_history_in_both_directions(self):
        for ended in [False, True]:
            prior = c.collect(context(), [self._secondary(not ended)], REFERENCE)['document']
            earlier = self._official(not ended, '2026-11-06T05:35:24Z')
            decisive = self._official(ended, '2026-11-06T06:35:24Z')
            for captures in itertools.permutations([earlier, decisive]):
                with self.subTest(ended=ended, captures=captures):
                    result = c.collect(prior, list(captures), REFERENCE)
                    self.assertTrue(result['valid_document'])
                    self.assertEqual(channel(result)['state'], s.UPSTREAM_ENDED if ended else s.UPSTREAM_MAINTAINED)
                    report = result['auxiliary']['units'][0]
                    self.assertEqual(report['excluded_previous_evidence'],
                                     prior['units'][0]['channels'][s.UPSTREAM_SUPPORT]['evidence'])
                    self.assertTrue(any(d.get('historical_evidence') for d in report['divergences']))
                    self.assertEqual(report['official_decisive']['read_at'], decisive['read_at'])

    def test_all_permutations_preserve_raws_and_only_the_decisive_official_comparison(self):
        for ended in [False, True]:
            prior = c.collect(context(), [self._secondary(not ended)], REFERENCE)['document']
            before = copy.deepcopy(prior)
            captures = [self._official(not ended, '2026-11-06T05:35:24Z'),
                        self._official(ended, '2026-11-06T06:35:24Z'),
                        self._secondary(not ended, '2026-11-06T08:00:00Z')]
            for ordering in itertools.permutations(captures):
                with self.subTest(ended=ended, ordering=ordering):
                    result = c.collect(prior, list(ordering), REFERENCE)
                    self.assertTrue(result['valid_document'])
                    self.assertEqual(channel(result)['state'], s.UPSTREAM_ENDED if ended else s.UPSTREAM_MAINTAINED)
                    self.assertEqual([r['capture'] for r in result['auxiliary']['captures']], list(ordering))
                    for name in s.CHANNELS[1:]:
                        self.assertEqual(result['document']['units'][0]['channels'][name],
                                         before['units'][0]['channels'][name])
                    self.assertEqual(result['auxiliary']['units'][0]['previous_upstream'],
                                     before['units'][0]['channels'][s.UPSTREAM_SUPPORT])
            self.assertEqual(prior, before)

    def test_one_or_multiple_concordant_officials_exclude_opposite_history(self):
        prior = c.collect(context(), [self._secondary(False)], REFERENCE)['document']
        first = self._official(True, '2026-11-06T05:35:24Z')
        second = self._official(True, '2026-11-06T06:35:24Z')
        for captures in [[first], [first, second]]:
            result = c.collect(prior, captures, REFERENCE)
            self.assertEqual(channel(result)['state'], s.UPSTREAM_ENDED)
            self.assertEqual(len(result['auxiliary']['units'][0]['excluded_previous_evidence']), 1)

    def test_agreeing_secondary_does_not_fabricate_a_new_official_reading(self):
        prior = c.collect(context(), [self._secondary(True)], REFERENCE)['document']
        captures = [self._official(False, '2026-11-06T05:35:24Z'),
                    self._official(True, '2026-11-06T06:35:24Z'),
                    self._secondary(True, '2026-11-06T08:00:00Z')]
        result = c.collect(prior, captures, REFERENCE)
        self.assertEqual(channel(result)['state'], s.UPSTREAM_ENDED)
        report = result['auxiliary']['units'][0]
        self.assertEqual(report['excluded_previous_evidence'], [])
        self.assertEqual(report['official_decisive']['read_at'], '2026-11-06T06:35:24Z')
        self.assertFalse(report['divergences'][0]['contradictory'])
        official_evidence = [e for e in channel(result)['evidence'] if e['source'] == c.OFFICIAL_URLS['python']]
        self.assertEqual([e['read_at'] for e in official_evidence], [x['read_at'] for x in captures[:2]])

    def test_without_current_official_the_existing_latest_reading_rule_is_preserved(self):
        prior = c.collect(context(), [self._secondary(False)], REFERENCE)['document']
        result = c.collect(prior, [self._secondary(True, '2026-11-06T08:00:00Z')], REFERENCE)
        self.assertEqual(channel(result)['state'], s.UPSTREAM_ENDED)
        self.assertNotIn('official_decisive', result['auxiliary']['units'][0])

    def test_tied_opposite_latest_officials_are_refused_despite_later_secondary_history(self):
        prior = c.collect(context(), [self._secondary(False)], REFERENCE)['document']
        captures = [self._official(False, '2026-11-06T06:35:24Z'),
                    self._official(True, '2026-11-06T06:35:24Z')]
        for ordering in itertools.permutations(captures):
            result = c.collect(prior, list(ordering), REFERENCE)
            self.assertFalse(result['valid_document'])
            self.assertIsNone(result['document'])
            report = result['auxiliary']['units'][0]
            self.assertTrue(report['official_decisive']['conflict'])
            self.assertIsNone(report['official_decisive']['result'])
            self.assertFalse(result['auxiliary']['output_validation']['valid'])

    def test_a_later_official_failure_does_not_erase_the_last_completed_official(self):
        prior = c.collect(context(), [self._secondary(False)], REFERENCE)['document']
        failed = self._official(False, '2026-11-06T09:00:00Z')
        failed['http_status'] = 503
        captures = [self._official(False, '2026-11-06T05:35:24Z'),
                    self._official(True, '2026-11-06T06:35:24Z'), failed]
        result = c.collect(prior, captures, REFERENCE)
        self.assertEqual(channel(result)['state'], s.UPSTREAM_ENDED)
        self.assertEqual(channel(result)['evidence'][-1]['failure'], 'http_5xx')
        self.assertEqual(result['auxiliary']['units'][0]['official_decisive']['read_at'],
                         '2026-11-06T06:35:24Z')

    def test_history_url_alone_is_not_authority_and_original_capture_replay_supplies_provenance(self):
        original = self._official(True, '2026-11-06T05:35:24Z')
        prior = c.collect(context(), [original], REFERENCE)['document']
        later = self._secondary(False)
        limited = c.collect(prior, [later], REFERENCE)
        self.assertEqual(channel(limited)['state'], s.UPSTREAM_MAINTAINED)
        self.assertIn('URL/hash alone do not establish',
                      limited['auxiliary']['units'][0]['history_provenance_limit'])
        self.assertNotIn('official_decisive', limited['auxiliary']['units'][0])
        replay = c.collect(prior, [original, later], REFERENCE)
        self.assertEqual(channel(replay)['state'], s.UPSTREAM_ENDED)
        self.assertEqual(replay['auxiliary']['captures'][0]['capture'], original)
        self.assertEqual(replay['auxiliary']['units'][0]['official_decisive']['read_at'], original['read_at'])

    def test_utc_underflow_and_overflow_are_controlled_for_both_source_instants(self):
        for field in ['generated_at', 'last_modified']:
            for value in ['0001-01-01T00:00:00+01:00', '9999-12-31T23:59:59-01:00']:
                with self.subTest(field=field, value=value):
                    capture = self._temporal(field, value)
                    result = self._controlled_collect(context(), [capture])
                    self.assertTrue(result['valid_document'])
                    self.assertEqual(channel(result)['state'], s.INCONCLUSIVE)
                    evidence = channel(result)['evidence'][0]
                    self.assertEqual(evidence['failure'], 'unreadable')
                    self.assertIsNone(evidence['result'])
                    self.assertEqual(evidence['http_status'], 200)
                    self.assertEqual(evidence['sha256'], capture['body_sha256'])
                    row = result['auxiliary']['captures'][0]
                    self.assertEqual(row['capture'], capture)
                    self.assertTrue(any(field in d and 'OverflowError' in d for d in row['diagnostics']))

    def test_representable_nonzero_offsets_preserve_both_original_source_values(self):
        capture = self._temporal('generated_at', '2026-11-06T01:00:00+01:00')
        payload = json.loads(base64.b64decode(capture['body_base64']))
        payload['last_modified'] = '2026-11-05T23:00:00-01:00'
        capture = raw(capture, json.dumps(payload).encode())
        result = self._controlled_collect(context(), [capture])
        self.assertEqual(channel(result)['state'], s.UPSTREAM_MAINTAINED)
        facts = result['auxiliary']['captures'][0]['facts']
        self.assertEqual(facts['generated_at'], payload['generated_at'])
        self.assertEqual(facts['last_modified'], payload['last_modified'])
        self.assertEqual(channel(result)['evidence'][0]['read_at'], capture['read_at'])

    def test_invalid_calendar_and_future_capture_controls_remain_distinct(self):
        invalid = self._temporal('generated_at', '2026-02-30T00:00:00Z')
        result = self._controlled_collect(context(), [invalid])
        self.assertEqual(channel(result)['evidence'][0]['failure'], 'unreadable')
        future = self._secondary(False, '2026-11-07T08:00:00Z')
        result = self._controlled_collect(context(), [future])
        self.assertIsNone(result['document'])
        self.assertFalse(result['valid_document'])

    def test_unreadable_source_time_keeps_a_valid_completed_historical_reading(self):
        prior = c.collect(context(), [self._secondary(False)], REFERENCE)['document']
        invalid = self._temporal('generated_at', '0001-01-01T00:00:00+01:00')
        result = self._controlled_collect(prior, [invalid])
        self.assertEqual(channel(result)['state'], s.UPSTREAM_MAINTAINED)
        self.assertEqual(channel(result)['evidence'][-1]['failure'], 'unreadable')
        self.assertIsNone(channel(result)['evidence'][-1]['result'])

    def test_cli_writes_auxiliary_and_diagnostics_for_both_utc_bounds_and_fields(self):
        for field in ['generated_at', 'last_modified']:
            for value in ['0001-01-01T00:00:00+01:00', '9999-12-31T23:59:59-01:00']:
                with self.subTest(field=field, value=value), tempfile.TemporaryDirectory() as temporary:
                    directory = Path(temporary)
                    capture = self._temporal(field, value)
                    (directory / 'input.json').write_text(json.dumps(context()))
                    (directory / 'captures.json').write_text(json.dumps({'captures': [capture]}))
                    stdout, stderr = io.StringIO(), io.StringIO()
                    try:
                        code = c.main([str(directory / 'input.json'), '--captures', str(directory / 'captures.json'),
                                       '--data-referencia', '2026-11-06', '--auxiliar', str(directory / 'auxiliary.json'),
                                       '--documento', str(directory / 'document.json')], stdout=stdout, stderr=stderr)
                    except OverflowError:
                        self.fail('CLI lost the captured source instead of writing controlled auxiliary output')
                    self.assertEqual((code, stderr.getvalue()), (0, ''))
                    output = json.loads(stdout.getvalue())
                    self.assertEqual(json.loads((directory / 'auxiliary.json').read_text()), output['auxiliary'])
                    self.assertEqual(json.loads((directory / 'document.json').read_text()), output['document'])
                    self.assertEqual(output['document']['units'][0]['channels'][s.UPSTREAM_SUPPORT]['state'],
                                     s.INCONCLUSIVE)
                    self.assertEqual(output['auxiliary']['captures'][0]['capture'], capture)


if __name__ == '__main__':
    unittest.main()
