"""Offline tests for pipeline/scripts/s3_records_preflight.py (#237), outside the CI discovery.

The preflight is a pure function over an injectable read port, so every case here uses a stub port:
no AWS, no network, no clock. The script lives in pipeline/scripts, outside the installed package,
so it is imported by path, like the other build-only tests.

Run, without network, from the repository root:

    <python> -I -B -m unittest discover -s build_tests -t build_tests -v
"""
import importlib.util
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
import unittest

_SCRIPT = Path(__file__).resolve().parents[1] / 'pipeline' / 'scripts' / 's3_records_preflight.py'
_spec = importlib.util.spec_from_file_location('s3_records_preflight', _SCRIPT)
pf = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(pf)

BUCKET = 'example-records-bucket'
REGION = 'us-east-1'
NOW = datetime(2026, 11, 20, 12, 0, tzinfo=timezone.utc)
ENABLED_AT = NOW - timedelta(minutes=15)
ARN = f'arn:aws:s3:::{BUCKET}'
RECORDS = [f'{ARN}/v2/*/{p}/*' for p in ('receipts', 'evidence', 'releases', 'approvals')]


def good_policy():
    return {'Version': '2012-10-17', 'Statement': [
        {'Sid': 'a', 'Effect': 'Deny', 'Principal': '*', 'Action': ['s3:*'], 'Resource': [ARN, f'{ARN}/*'],
         'Condition': {'Bool': {'aws:SecureTransport': 'false'}}},
        {'Sid': 'b', 'Effect': 'Deny', 'Principal': '*', 'Action': ['s3:PutObject'], 'Resource': RECORDS,
         'Condition': {'Null': {'s3:if-none-match': 'true'}}},
        {'Sid': 'c', 'Effect': 'Deny', 'Principal': '*', 'Action': ['s3:PutObject'], 'Resource': RECORDS,
         'Condition': {'Null': {'s3:if-none-match': 'false'}, 'StringNotEquals': {'s3:if-none-match': '*'}}},
        {'Sid': 'd', 'Effect': 'Deny', 'Principal': '*', 'Action': ['s3:DeleteObject', 's3:DeleteObjectVersion'],
         'Resource': [f'{ARN}/v2/*']},
        {'Sid': 'e', 'Effect': 'Deny', 'Principal': '*', 'Action': ['s3:PutBucketVersioning'], 'Resource': [ARN]},
        {'Sid': 'f', 'Effect': 'Deny', 'Principal': '*', 'Action': ['s3:PutLifecycleConfiguration'],
         'Resource': [ARN]},
    ]}


class StubPort:
    """Each field is a value to return, or an exception instance/class to raise."""

    def __init__(self, **over):
        self.values = {'head_bucket': {'BucketRegion': REGION},
                       'get_bucket_versioning': {'Status': 'Enabled'},
                       'get_bucket_lifecycle': None,
                       'get_bucket_policy': json.dumps(good_policy())}
        self.values.update(over)
        self.calls = []

    def _answer(self, name):
        self.calls.append(name)
        value = self.values[name]
        if isinstance(value, BaseException) or (isinstance(value, type) and issubclass(value, BaseException)):
            raise value
        return value

    def head_bucket(self):
        return self._answer('head_bucket')

    def get_bucket_versioning(self):
        return self._answer('get_bucket_versioning')

    def get_bucket_lifecycle(self):
        return self._answer('get_bucket_lifecycle')

    def get_bucket_policy(self):
        return self._answer('get_bucket_policy')


def run(port=None, environment='DEV', now=NOW, enabled_at=ENABLED_AT):
    port = port or StubPort()
    return pf.run_preflight(port, pf.Target(BUCKET, REGION, environment), now=now, versioning_enabled_at=enabled_at)


def reasons(report):
    return {c['check']: c['reason'] for c in report.checks}


class PassTests(unittest.TestCase):
    def test_complete_enabled_bucket_passes(self):
        report = run()
        self.assertEqual(report.decision, pf.PASS)
        self.assertEqual(report.holds, ())
        self.assertEqual(len(report.checks), 5)

    def test_only_declared_read_methods_are_called(self):
        port = StubPort()
        run(port)
        self.assertEqual(sorted(port.calls), sorted(pf.READ_ACTIONS))

    def test_lifecycle_with_only_disabled_expiration_passes(self):
        life = {'Rules': [{'ID': 'x', 'Status': 'Disabled', 'Expiration': {'Days': 1}}]}
        self.assertEqual(run(StubPort(get_bucket_lifecycle=life)).decision, pf.PASS)

    def test_extra_allow_statement_does_not_hide_or_break_guards(self):
        policy = good_policy()
        policy['Statement'].append({'Effect': 'Allow', 'Principal': '*', 'Action': 's3:GetObject', 'Resource': ARN})
        self.assertEqual(run(StubPort(get_bucket_policy=json.dumps(policy))).decision, pf.PASS)

    def test_guards_are_matched_against_the_target_bucket_not_a_fixed_name(self):
        text = json.dumps(good_policy()).replace(BUCKET, 'other-bucket')
        target = pf.Target('other-bucket', REGION, 'DEV')
        report = pf.run_preflight(StubPort(get_bucket_policy=text), target, now=NOW, versioning_enabled_at=ENABLED_AT)
        self.assertEqual(report.decision, pf.PASS)

    def test_string_form_action_and_resource_are_accepted(self):
        policy = good_policy()
        policy['Statement'][4]['Action'] = 's3:PutBucketVersioning'
        policy['Statement'][4]['Resource'] = ARN
        self.assertEqual(run(StubPort(get_bucket_policy=json.dumps(policy))).decision, pf.PASS)


class VersioningTests(unittest.TestCase):
    def test_suspended_holds(self):
        report = run(StubPort(get_bucket_versioning={'Status': 'Suspended'}))
        self.assertEqual(report.decision, pf.HOLD)
        self.assertEqual(reasons(report)['versioning-enabled'], 'SUSPENDED')

    def test_never_enabled_holds(self):
        report = run(StubPort(get_bucket_versioning={}))
        self.assertEqual(reasons(report)['versioning-enabled'], 'NEVER_ENABLED')
        self.assertEqual(report.decision, pf.HOLD)

    def test_unknown_status_holds_as_inconclusive(self):
        report = run(StubPort(get_bucket_versioning={'Status': 'enabled'}))
        self.assertEqual(reasons(report)['versioning-enabled'], 'INCONCLUSIVE')

    def test_non_dict_response_holds_as_inconclusive(self):
        for bad in (None, 'Enabled', ['Enabled']):
            with self.subTest(bad=bad):
                report = run(StubPort(get_bucket_versioning=bad))
                self.assertEqual(reasons(report)['versioning-enabled'], 'INCONCLUSIVE')
                self.assertEqual(report.decision, pf.HOLD)


class BucketIdentityTests(unittest.TestCase):
    def test_absent_bucket_holds_and_stops_reading(self):
        port = StubPort(head_bucket=pf.BucketAbsent)
        report = run(port)
        self.assertEqual(report.decision, pf.HOLD)
        self.assertEqual(reasons(report), {'bucket-identity': 'ABSENT'})
        self.assertEqual(port.calls, ['head_bucket'])

    def test_region_mismatch_holds_and_stops_reading(self):
        port = StubPort(head_bucket={'BucketRegion': 'sa-east-1'})
        report = run(port)
        self.assertEqual(reasons(report), {'bucket-identity': 'MISMATCH'})
        self.assertEqual(port.calls, ['head_bucket'])

    def test_inconclusive_head_response_holds(self):
        for bad in (None, {}, {'BucketRegion': 5}, 'us-east-1'):
            with self.subTest(bad=bad):
                report = run(StubPort(head_bucket=bad))
                self.assertEqual(reasons(report), {'bucket-identity': 'INCONCLUSIVE'})

    def test_unsupported_environment_holds_without_any_read(self):
        for env in ('HOM', 'RECOVERY', 'dev', None):
            with self.subTest(env=env):
                port = StubPort()
                report = run(port, environment=env)
                self.assertEqual(report.decision, pf.HOLD)
                self.assertEqual(reasons(report), {'environment': 'UNSUPPORTED_ENVIRONMENT'})
                self.assertEqual(port.calls, [])


class FailureModeTests(unittest.TestCase):
    """Every read method, for AccessDenied, timeout and an unknown exception: HOLD, never raised."""

    CHECK_OF = {'head_bucket': 'bucket-identity', 'get_bucket_versioning': 'versioning-enabled',
                'get_bucket_lifecycle': 'retention-no-expiration', 'get_bucket_policy': 'integrity-guards'}

    def test_each_failure_mode_on_each_read_holds_with_its_reason(self):
        cases = {pf.ReadAccessDenied: 'ACCESS_DENIED', pf.ReadTimeout: 'TIMEOUT',
                 TimeoutError: 'TIMEOUT', RuntimeError: 'INCONCLUSIVE', pf.BucketAbsent: 'ABSENT'}
        for method, check in self.CHECK_OF.items():
            for exc, reason in cases.items():
                with self.subTest(method=method, exc=exc.__name__):
                    report = run(StubPort(**{method: exc('boom')}))
                    self.assertEqual(report.decision, pf.HOLD)
                    self.assertEqual(reasons(report)[check], reason)
                    self.assertIn(check, report.holds)

    def test_keyboard_interrupt_is_not_swallowed(self):
        with self.assertRaises(KeyboardInterrupt):
            run(StubPort(get_bucket_policy=KeyboardInterrupt()))


class RetentionTests(unittest.TestCase):
    def test_enabled_expiration_rules_hold(self):
        for key in ('Expiration', 'NoncurrentVersionExpiration'):
            with self.subTest(key=key):
                life = {'Rules': [{'ID': 'x', 'Status': 'Enabled', key: {'Days': 1}}]}
                report = run(StubPort(get_bucket_lifecycle=life))
                self.assertEqual(reasons(report)['retention-no-expiration'], 'EXPIRATION_RULE')
                self.assertEqual(report.decision, pf.HOLD)

    def test_rule_without_status_is_not_trusted(self):
        life = {'Rules': [{'Expiration': {'Days': 1}}]}
        self.assertEqual(run(StubPort(get_bucket_lifecycle=life)).decision, pf.HOLD)

    def test_malformed_lifecycle_holds_as_inconclusive(self):
        for bad in ('text', {}, {'Rules': 'x'}, {'Rules': ['x']}):
            with self.subTest(bad=bad):
                report = run(StubPort(get_bucket_lifecycle=bad))
                self.assertEqual(reasons(report)['retention-no-expiration'], 'INCONCLUSIVE')


class IntegrityGuardTests(unittest.TestCase):
    def policy_without(self, index):
        policy = good_policy()
        del policy['Statement'][index]
        return json.dumps(policy)

    def test_each_missing_guard_holds(self):
        for index in range(6):
            with self.subTest(guard=index):
                report = run(StubPort(get_bucket_policy=self.policy_without(index)))
                self.assertEqual(reasons(report)['integrity-guards'], 'GUARD_MISSING')
                self.assertEqual(report.decision, pf.HOLD)

    def test_no_policy_holds(self):
        report = run(StubPort(get_bucket_policy=None))
        self.assertEqual(reasons(report)['integrity-guards'], 'GUARD_MISSING')

    def test_guard_must_be_deny_for_every_principal(self):
        for field, value in (('Effect', 'Allow'), ('Principal', {'AWS': 'x'})):
            with self.subTest(field=field):
                policy = good_policy()
                policy['Statement'][4][field] = value
                self.assertEqual(run(StubPort(get_bucket_policy=json.dumps(policy))).decision, pf.HOLD)

    def test_guard_with_a_narrower_or_other_resource_does_not_count(self):
        policy = good_policy()
        policy['Statement'][3]['Resource'] = [f'{ARN}/v2/DEV/*']
        policy['Statement'][4]['Resource'] = [f'{ARN}/*']
        self.assertEqual(run(StubPort(get_bucket_policy=json.dumps(policy))).decision, pf.HOLD)

    def test_guard_for_another_bucket_does_not_count(self):
        text = json.dumps(good_policy()).replace(BUCKET, 'another-bucket')
        self.assertEqual(run(StubPort(get_bucket_policy=text)).decision, pf.HOLD)

    def test_guard_with_extra_condition_or_missing_action_does_not_count(self):
        policy = good_policy()
        policy['Statement'][4]['Condition'] = {'Bool': {'aws:SecureTransport': 'true'}}
        self.assertEqual(run(StubPort(get_bucket_policy=json.dumps(policy))).decision, pf.HOLD)
        policy = good_policy()
        policy['Statement'][3]['Action'] = ['s3:DeleteObject']
        self.assertEqual(run(StubPort(get_bucket_policy=json.dumps(policy))).decision, pf.HOLD)

    def test_write_guard_with_wrong_condition_does_not_count(self):
        policy = good_policy()
        policy['Statement'][1]['Condition'] = {'Null': {'s3:if-none-match': 'false'}}
        self.assertEqual(run(StubPort(get_bucket_policy=json.dumps(policy))).decision, pf.HOLD)

    def test_not_action_and_not_resource_statements_do_not_count(self):
        for key in ('NotAction', 'NotResource'):
            with self.subTest(key=key):
                policy = good_policy()
                policy['Statement'][4][key] = ['s3:GetObject']
                self.assertEqual(run(StubPort(get_bucket_policy=json.dumps(policy))).decision, pf.HOLD)

    def test_unparseable_policy_holds_as_inconclusive(self):
        for bad in ('not json', '{}', '{"Statement": "x"}', '[]', 5):
            with self.subTest(bad=bad):
                report = run(StubPort(get_bucket_policy=bad))
                self.assertEqual(reasons(report)['integrity-guards'], 'INCONCLUSIVE')

    def test_non_dict_statements_are_ignored_not_crashed_on(self):
        policy = good_policy()
        policy['Statement'].insert(0, 'junk')
        self.assertEqual(run(StubPort(get_bucket_policy=json.dumps(policy))).decision, pf.PASS)


class PropagationTests(unittest.TestCase):
    def test_boundary_of_fifteen_minutes(self):
        just_under = NOW - timedelta(minutes=14, seconds=59)
        self.assertEqual(reasons(run(enabled_at=just_under))['versioning-age-15min'], 'TOO_RECENT')
        self.assertEqual(run(enabled_at=NOW - timedelta(minutes=15)).decision, pf.PASS)

    def test_future_enabled_instant_holds(self):
        self.assertEqual(reasons(run(enabled_at=NOW + timedelta(minutes=1)))['versioning-age-15min'], 'TOO_RECENT')

    def test_missing_or_naive_instants_hold_as_inconclusive(self):
        naive = datetime(2026, 11, 20, 11, 0)
        for now, at in ((NOW, None), (NOW, naive), (naive, ENABLED_AT), (None, ENABLED_AT), (NOW, '2026-11-20')):
            with self.subTest(now=now, at=at):
                report = run(now=now, enabled_at=at)
                self.assertEqual(reasons(report)['versioning-age-15min'], 'INCONCLUSIVE')
                self.assertEqual(report.decision, pf.HOLD)

    def test_other_time_zone_is_normalized(self):
        zone = timezone(timedelta(hours=-3))
        self.assertEqual(run(now=NOW.astimezone(zone), enabled_at=ENABLED_AT.astimezone(zone)).decision, pf.PASS)
        self.assertEqual(run(now=NOW, enabled_at=(NOW - timedelta(minutes=14)).astimezone(zone)).decision, pf.HOLD)


class EvidenceAndInterfaceTests(unittest.TestCase):
    def test_hold_report_lists_every_failing_check_not_only_the_first(self):
        report = run(StubPort(get_bucket_versioning={'Status': 'Suspended'}, get_bucket_policy=None),
                     enabled_at=NOW)
        self.assertEqual(set(report.holds), {'versioning-enabled', 'integrity-guards', 'versioning-age-15min'})

    def test_evidence_never_carries_bucket_name_or_arn(self):
        for report in (run(), run(StubPort(head_bucket=pf.BucketAbsent))):
            text = json.dumps(report.evidence)
            self.assertNotIn(BUCKET, text)
            self.assertNotIn('arn:', text)

    def test_evidence_hash_is_deterministic_and_changes_with_decision(self):
        self.assertEqual(run().evidence_sha256, run().evidence_sha256)
        self.assertNotEqual(run().evidence_sha256, run(StubPort(get_bucket_policy=None)).evidence_sha256)

    def test_read_actions_are_s3_read_only(self):
        # The IAM action of the GetBucketLifecycleConfiguration API is s3:GetLifecycleConfiguration (CL-10 §4.7, F46);
        # the API name is not an IAM action, so a policy that granted it would grant nothing.
        self.assertEqual(sorted(pf.READ_ACTIONS.values()), [
            's3:GetBucketPolicy', 's3:GetBucketVersioning', 's3:GetLifecycleConfiguration', 's3:ListBucket'])
        self.assertNotIn('s3:GetBucketLifecycleConfiguration', pf.READ_ACTIONS.values())

    def test_require_pass_returns_report_on_pass_and_raises_on_hold(self):
        target = pf.Target(BUCKET, REGION, 'DEV')
        self.assertEqual(pf.require_pass(StubPort(), target, now=NOW, versioning_enabled_at=ENABLED_AT).decision,
                         pf.PASS)
        with self.assertRaises(pf.PreflightHold) as raised:
            pf.require_pass(StubPort(get_bucket_versioning={'Status': 'Suspended'}), target,
                            now=NOW, versioning_enabled_at=ENABLED_AT)
        self.assertEqual(raised.exception.report.decision, pf.HOLD)

    def test_a_port_that_writes_is_never_asked_to(self):
        class Spy(StubPort):
            def __getattr__(self, name):
                raise AssertionError(f'unexpected port call: {name}')

        self.assertEqual(run(Spy()).decision, pf.PASS)


if __name__ == '__main__':
    unittest.main()
