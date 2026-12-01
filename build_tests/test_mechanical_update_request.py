"""Contraprovas do leitor do pedido de pino (#218, #239 3c-3): ZIP e JSON como dado, ligados ao despacho e à política."""
from contextlib import redirect_stdout
import hashlib
import io
import json
from pathlib import Path
import sys
import unittest
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'pipeline' / 'scripts'))
sys.path.insert(0, str(ROOT / 'build_tests'))
import mechanical_update_eligibility as elig  # noqa: E402
import mechanical_update_request as req  # noqa: E402
from test_mechanical_update_eligibility import POLICY  # noqa: E402

REPO, SHA, DEC_SHA = 'owner/repo', 'a' * 40, 'd' * 64
KEY = 'k' * 0 + 'b' * 64


def make_doc(unit='nodejs22', pinned='22.23.4', available='22.23.5', **over):
    doc = {'schema_version': 1, 'record': 'cycle-schedule-pin-requests', 'repository': REPO, 'sha': SHA, 'decision_run': 77,
           'decision_attempt': 1, 'artifact_id': 555, 'artifact_sha256': DEC_SHA,
           'requests': [{'unit': unit, 'key': KEY, 'pins': [{'package': f'image-base-nodejs-{unit[-2:]}', 'pinned': pinned, 'available': available}]}]}
    doc.update(over)
    return doc


def make_zip(doc, name='pin-update-request.json', extra=()):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w') as archive:
        archive.writestr(name, json.dumps(doc))
        for n in extra:
            archive.writestr(n, 'x')
    return buf.getvalue()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def select(doc, current='22.23.4', unit='nodejs22', **over):
    kwargs = dict(run_head_sha=SHA, repository=REPO, decision_run='77', decision_attempt='1', decision_artifact_id='555', decision_artifact_sha256=DEC_SHA,
                  unit=unit, key=KEY, policy_raw=POLICY, current_version=current)
    kwargs.update(over)
    return req.select_request(doc, **kwargs)


class ZipTests(unittest.TestCase):
    def test_a_zip_with_the_one_member_and_the_named_digest_is_read(self):
        data = make_zip(make_doc())
        self.assertEqual(req.read_zip(data, sha(data))['record'], 'cycle-schedule-pin-requests')

    def test_the_zip_must_be_the_one_the_dispatch_named(self):
        data = make_zip(make_doc())
        for digest, code in ((None, 'REQUEST_ZIP_DIGEST_MISSING'), ('x', 'REQUEST_ZIP_DIGEST_MISSING'), ('0' * 64, 'REQUEST_ZIP_TAMPERED'), (sha(data).upper(), 'REQUEST_ZIP_DIGEST_MISSING')):
            with self.subTest(digest=digest), self.assertRaises(elig.Hold) as caught:
                req.read_zip(data, digest)
            self.assertEqual(caught.exception.code, code)

    def test_the_zip_must_hold_exactly_the_fixed_member(self):
        for label, data in (('another name', make_zip(make_doc(), name='other.json')), ('a path', make_zip(make_doc(), name='../pin-update-request.json')),
                            ('two members', make_zip(make_doc(), extra=('x.txt',))), ('not a zip', b'not a zip'), ('empty', b'')):
            with self.subTest(case=label), self.assertRaises(elig.Hold) as caught:
                req.read_zip(data, sha(data))
            self.assertTrue(caught.exception.code.startswith('REQUEST_ZIP'), caught.exception.code)

    def test_a_link_member_is_refused(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, 'w') as archive:
            info = zipfile.ZipInfo('pin-update-request.json')
            info.external_attr = 0o120777 << 16
            archive.writestr(info, 'target')
        data = buf.getvalue()
        with self.assertRaises(elig.Hold) as caught:
            req.read_zip(data, sha(data))
        self.assertEqual(caught.exception.code, 'REQUEST_ZIP_INVALID')

    def test_an_oversized_or_non_strict_document_is_refused(self):
        big = make_zip({'x': 'y' * (req.MAX_JSON_BYTES + 1)})
        with self.assertRaises(elig.Hold):
            req.read_zip(big, sha(big))
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, 'w') as archive:
            archive.writestr('pin-update-request.json', '{"a": 1, "a": 2}')
        data = buf.getvalue()
        with self.assertRaises(elig.Hold):
            req.read_zip(data, sha(data))


class SelectTests(unittest.TestCase):
    def held(self, code, doc=None, **kwargs):
        with self.assertRaises(elig.Hold) as caught:
            select(make_doc() if doc is None else doc, **kwargs)
        self.assertEqual(caught.exception.code, code)

    def test_the_request_of_the_dispatch_becomes_the_plan(self):
        self.assertEqual(select(make_doc()), {'unit': 'nodejs22', 'key': KEY, 'version': '22.23.5', 'pinned': '22.23.4', 'request_sha': SHA})

    def test_a_base_that_already_pins_the_requested_version_is_still_a_plan(self):
        self.assertEqual(select(make_doc(), current='22.23.5')['version'], '22.23.5')  # the opener answers NOOP

    def test_a_base_on_another_version_is_stale(self):
        self.held('REQUEST_STALE', current='22.23.3')
        self.held('REQUEST_STALE', current='22.24.0')

    def test_the_request_must_name_the_decision_of_the_dispatch(self):
        for over in ({'decision_run': '78'}, {'decision_attempt': '2'}, {'decision_artifact_id': '556'}, {'decision_artifact_sha256': 'e' * 64}):
            with self.subTest(over=over):
                self.held('REQUEST_NOT_OF_THE_DECISION', **over)
        self.held('REQUEST_NOT_OF_THE_DECISION', doc=make_doc(decision_run=True))  # a bool is not an id

    def test_the_document_must_be_the_exact_schema_of_this_repository(self):
        doc = make_doc()
        for label, mutated in (('other repository', make_doc(repository='other/repo')), ('schema 2', make_doc(schema_version=2)),
                               ('another record', make_doc(record='x')), ('extra key', make_doc(extra=1)), ('short sha', make_doc(sha='abc')),
                               ('no requests', make_doc(requests=[])), ('a list', [doc])):
            with self.subTest(case=label):
                self.held('REQUEST_INVALID', doc=mutated)

    def test_the_request_is_found_by_key_and_unit(self):
        self.held('REQUEST_NOT_FOUND', key='c' * 64)
        self.held('REQUEST_OUTSIDE_POLICY', key='short')
        self.held('REQUEST_OUTSIDE_POLICY', unit='go1-26')
        self.held('REQUEST_INVALID', unit='nodejs24')  # the key exists, for another unit
        doc = make_doc()
        doc['requests'].append(dict(doc['requests'][0]))
        self.held('REQUEST_NOT_FOUND', doc=doc)  # two with the same key are ambiguous

    def test_only_the_node_package_of_the_own_route_on_its_own_line_is_served(self):
        one = lambda **kw: make_doc(**kw)
        doc = make_doc()
        doc['requests'][0]['pins'].append({'package': 'image-base-other', 'pinned': '1.0.0', 'available': '1.0.1'})
        self.held('REQUEST_OUTSIDE_POLICY', doc=doc)
        doc = make_doc()
        doc['requests'][0]['pins'][0]['package'] = 'image-base-nodejs-24'
        self.held('REQUEST_OUTSIDE_POLICY', doc=doc)
        self.held('REQUEST_OUTSIDE_POLICY', doc=one(available='24.22.3'))
        self.held('REQUEST_OUTSIDE_POLICY', doc=one(available='22.23.04'))
        self.held('REQUEST_OUTSIDE_POLICY', doc=one(pinned='22.23.5', available='22.23.5'))  # not newer
        self.held('REQUEST_OUTSIDE_POLICY', doc=one(pinned='22.23.6', available='22.23.5'), current='22.23.6')  # a regression
        doc = make_doc()
        doc['requests'][0]['pins'][0]['extra'] = 1
        self.held('REQUEST_INVALID', doc=doc)

    def test_main_writes_the_plan_and_holds_with_exit_2(self):
        import tempfile
        with tempfile.TemporaryDirectory() as root:
            root = Path(root)
            data = make_zip(make_doc())
            (root / 'r.zip').write_bytes(data)
            (root / 'policy.json').write_bytes(POLICY)
            from test_mechanical_update_eligibility import recipe
            (root / 'recipe.yaml').write_text(recipe('22.23.4', '22'))
            meta = lambda name, digest: {'name': name, 'expired': False, 'digest': 'sha256:' + digest, 'workflow_run': {'id': 77, 'head_branch': 'develop', 'head_sha': SHA}}
            (root / 'run.json').write_text(json.dumps(run_meta()))
            (root / 'rq.json').write_text(json.dumps(meta('cycle-schedule-pin-requests-r77-a1', sha(data))))
            (root / 'dc.json').write_text(json.dumps(meta('cycle-schedule-decision-r77-a1', DEC_SHA)))
            argv = ['--run-meta', str(root / 'run.json'), '--request-artifact-meta', str(root / 'rq.json'), '--decision-artifact-meta', str(root / 'dc.json'), '--zip', str(root / 'r.zip'), '--zip-sha256', sha(data), '--policy', str(root / 'policy.json'), '--recipe', str(root / 'recipe.yaml'),
                    '--repository', REPO, '--decision-run', '77', '--decision-attempt', '1', '--decision-artifact-id', '555',
                    '--decision-artifact-sha256', DEC_SHA, '--unit', 'nodejs22', '--key', KEY, '--out', str(root / 'plan.json')]
            sink = io.StringIO()
            with redirect_stdout(sink):
                self.assertEqual(req.main(argv), 0)
            self.assertEqual(json.loads((root / 'plan.json').read_text())['version'], '22.23.5')
            (root / 'plan.json').unlink()
            with redirect_stdout(sink):
                self.assertEqual(req.main(argv[:7] + ['0' * 64] + argv[8:]), 2)
            self.assertFalse((root / 'plan.json').exists())


def run_meta(**over):
    m = {'id': 77, 'run_attempt': 1, 'path': '.github/workflows/cycle-schedule.yml', 'event': 'schedule', 'head_branch': 'develop', 'head_sha': SHA,
         'repository': {'full_name': REPO}}
    m.update(over)
    return m


class RunProvenanceTests(unittest.TestCase):
    def check(self, meta):
        return req.check_run_meta(meta, repository=REPO, run_id='77', attempt='1')

    def test_the_attempt_of_the_schedule_on_the_develop_gives_the_sha(self):
        self.assertEqual(self.check(run_meta()), SHA)

    def test_any_other_run_is_refused(self):
        for label, meta in (('run', run_meta(id=78)), ('attempt', run_meta(run_attempt=2)), ('workflow', run_meta(path='.github/workflows/ci.yml')),
                            ('event', run_meta(event='workflow_dispatch')), ('branch', run_meta(head_branch='feature')), ('sha', run_meta(head_sha='x')),
                            ('no sha', {k: v for k, v in run_meta().items() if k != 'head_sha'}), ('repository', run_meta(repository={'full_name': 'o/other'})),
                            ('no repository', run_meta(repository=None)), ('list', [])):
            with self.subTest(case=label), self.assertRaises(elig.Hold) as caught:
                self.check(meta)
            self.assertEqual(caught.exception.code, 'RUN_NOT_THE_SCHEDULE_ATTEMPT')

    def test_the_envelope_must_carry_the_sha_of_the_attempt(self):
        with self.assertRaises(elig.Hold) as caught:
            select(make_doc(), run_head_sha='b' * 40)
        self.assertEqual(caught.exception.code, 'REQUEST_NOT_OF_THE_ATTEMPT')
        # the same ZIP with only the SHA of the artifact metadata changed is refused by the artifact check, not served
        with self.assertRaises(elig.Hold) as caught:
            req.check_artifact_meta({'name': 'cycle-schedule-pin-requests-r77-a1', 'expired': False, 'digest': 'sha256:' + 'c' * 64,
                                     'workflow_run': {'id': 77, 'head_branch': 'develop', 'head_sha': 'b' * 40}},
                                    name='cycle-schedule-pin-requests-r77-a1', run_id='77', sha256_hex='c' * 64, head_sha=SHA)
        self.assertEqual(caught.exception.code, 'ARTIFACT_NOT_THE_ONE_NAMED')


class ArtifactMetaTests(unittest.TestCase):
    def meta(self, **over):
        m = {'name': 'cycle-schedule-pin-requests-r77-a1', 'expired': False, 'digest': 'sha256:' + 'c' * 64, 'workflow_run': {'id': 77, 'head_branch': 'develop', 'head_sha': SHA}}
        m.update(over)
        return m

    def check(self, meta):
        req.check_artifact_meta(meta, name='cycle-schedule-pin-requests-r77-a1', run_id='77', sha256_hex='c' * 64, head_sha=SHA)

    def test_the_artifact_listed_is_the_one_the_dispatch_named(self):
        self.check(self.meta())
        for label, meta in (('name', self.meta(name='other')), ('expired', self.meta(expired=True)), ('digest', self.meta(digest='sha256:' + 'd' * 64)),
                            ('no digest', {k: v for k, v in self.meta().items() if k != 'digest'}), ('run', self.meta(workflow_run={'id': 78, 'head_branch': 'develop', 'head_sha': SHA})),
                            ('branch', self.meta(workflow_run={'id': 77, 'head_branch': 'feature', 'head_sha': SHA})),
                            ('sha of another attempt', self.meta(workflow_run={'id': 77, 'head_branch': 'develop', 'head_sha': 'b' * 40})),
                            ('no sha', self.meta(workflow_run={'id': 77, 'head_branch': 'develop'})), ('no run', self.meta(workflow_run=None)), ('list', [])):
            with self.subTest(case=label), self.assertRaises(elig.Hold) as caught:
                self.check(meta)
            self.assertEqual(caught.exception.code, 'ARTIFACT_NOT_THE_ONE_NAMED')


if __name__ == '__main__':
    unittest.main()
