"""The hold binding of a resume has no consumer in production (KI-21 #145, slice 2 of #135).

The binding (``superseding`` and ``receipt_digest`` of ``plan_promotion``, ``superseded`` of the rules) is
an offline preparation: no command line argument, no composition and no workflow passes it, and a report
of the CLI gains no field with it. This module reads the entry points and alters none of them: it fails
on the day one of them starts using the binding, which asks for its own request and its own tests.
"""
from pathlib import Path
import re
import unittest
from unittest import mock

from distroless_factory import cli
from distroless_factory.lifecycle.usecases import Plan, PlanStatus, plan_promotion
from tests.unit.composition_fakes import stand_in
from tests.unit.lifecycle.test_resume_hold_binding import NEW_OP, declared, failed, record_sha256, resume
from tests.unit.lifecycle.usecase_fakes import DEV, OP, release
from tests.unit.test_cli_operations import document, plan_args, promote_args, published, run

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / 'src' / 'distroless_factory'
WORKFLOWS = ROOT / '.github' / 'workflows'
# The only modules that may name the binding: the rules and the use cases that implement it.
OWNERS = {SOURCE / 'lifecycle' / 'rules.py', SOURCE / 'lifecycle' / 'usecases.py'}
# The two names of the use case, and the one of the rules as a keyword or an attribute: the plain word
# "superseded" already exists elsewhere with another meaning (the health reader says it of a report).
NAMES = re.compile(r'\b(?:superseding|receipt_digest)\b|\bsuperseded\s*=|\.superseded\b')
# The argument a later request could give the CLI for it, in any spelling a workflow could write.
ARGUMENT = re.compile(r'--resume-[a-z-]+|--supersed[a-z-]*|--hold-[a-z-]+')
# CL-09 §9.5: the keys of the plan block of a report.
PLAN_KEYS = {'decisions', 'environment', 'history', 'now', 'observations', 'op_id', 'operation', 'release',
             'requested', 'resume', 'status', 'units'}


class NoConsumerTests(unittest.TestCase):
    def test_no_module_but_the_rules_and_the_use_cases_names_the_binding(self):
        modules = sorted(SOURCE.rglob('*.py'))
        self.assertIn(SOURCE / 'cli.py', modules)
        self.assertIn(SOURCE / 'composition.py', modules)
        for path in modules:
            with self.subTest(module=str(path.relative_to(SOURCE))):
                found = NAMES.findall(path.read_text(encoding='utf-8'))
                self.assertEqual(bool(found), path in OWNERS, found[:3])

    def test_no_workflow_and_no_pipeline_script_names_the_binding_or_an_argument_for_it(self):
        files = sorted(WORKFLOWS.glob('*.yml')) + sorted((ROOT / 'pipeline' / 'scripts').glob('*.py'))
        self.assertIn(WORKFLOWS / 'promote-dev.yml', files)
        for path in files:
            with self.subTest(file=path.name):
                text = path.read_text(encoding='utf-8')
                self.assertEqual((NAMES.findall(text), ARGUMENT.findall(text)), ([], []))

    def test_the_text_checks_find_what_they_look_for(self):
        self.assertEqual(NAMES.findall('plan_promotion(ports, superseding=(), receipt_digest=digest)'),
                         ['superseding', 'receipt_digest'])
        self.assertEqual(NAMES.findall('rules.evaluate(release, superseded=holds); plan.superseded'),
                         ['superseded=', '.superseded'])
        self.assertEqual(NAMES.findall("a superseded report, ('gates', 'superseded')"), [])
        self.assertEqual(ARGUMENT.findall('promote --resume --resume-over go1-26=op --superseding x --hold-of y'),
                         ['--resume-over', '--superseding', '--hold-of'])
        self.assertEqual(ARGUMENT.findall('promote --release r1-a1 --resume \\'), [])

    def test_the_command_line_has_no_argument_for_the_binding(self):
        for command in ('plan', 'promote'):
            with self.subTest(command=command):
                options = {option for action in cli.parser().operational[command]._actions
                           for option in action.option_strings}
                self.assertEqual(options, {'-h', '--help', '--config', '--env', '--op-id', '--window', '--release',
                                           '--resume'})

    def test_plan_and_promote_call_the_use_case_without_the_binding(self):
        # Also with --resume: the entry points of today never pass it.
        for argv in (plan_args(), plan_args('--release', 'r100-a1', '--resume'),
                     promote_args(), promote_args('--release', 'r100-a1', '--resume')):
            with self.subTest(argv=argv[0], resume='--resume' in argv), \
                    mock.patch.object(cli, 'plan_promotion', wraps=plan_promotion) as planned:
                code, stdout, _ = run(argv, stand_in(published().ports))
                self.assertEqual(code, 0, stdout[-300:])
                (arguments, options), = [(call.args, call.kwargs) for call in planned.call_args_list]
                self.assertEqual((len(arguments), set(options)), (3, {'requested', 'resume'}))
                self.assertEqual(options['resume'], '--resume' in argv)
                self.assertEqual(set(document(stdout)['plan']), PLAN_KEYS)


class ReportTests(unittest.TestCase):
    """The plan block of a report gained no field, with or without a binding in the plan."""

    def test_the_serialized_plan_has_the_keys_of_the_contract_and_no_trace_of_the_binding(self):
        world, candidate = failed()
        plain = plan_promotion(world.ports, DEV, NEW_OP, requested=candidate.ref, resume=True)
        bound = resume(world, candidate, (declared(world),))
        self.assertEqual((plain.status, bound.status, bound.receipt_digest),
                         (PlanStatus.EXECUTABLE, PlanStatus.EXECUTABLE, record_sha256))
        self.assertEqual(set(cli._plan(plain)), PLAN_KEYS)
        self.assertEqual(cli._plan(bound), cli._plan(plain))

    def test_the_new_fields_of_the_plan_are_the_last_ones_and_default_to_no_binding(self):
        names = [name for name in Plan.__dataclass_fields__]
        self.assertEqual(names[-3:], ['superseding', 'receipt_digest', 'superseded'])
        self.assertEqual(names[:12], ['status', 'environment', 'op_id', 'now', 'requested', 'resume', 'decisions',
                                      'release', 'operation', 'units', 'observations', 'history'])
        world = published()
        plan = plan_promotion(world.ports, DEV, OP)
        self.assertEqual((plan.status, plan.superseding, plan.receipt_digest, plan.superseded),
                         (PlanStatus.EXECUTABLE, None, None, ()))
        self.assertEqual(plan.release.ref, release().ref)

    def test_the_digest_of_the_tests_is_the_record_sha256_of_the_command_line(self):
        world, _ = failed()
        for receipt in world.receipts.values():
            self.assertEqual(record_sha256(receipt), cli._receipt(receipt)['record_sha256'])


if __name__ == '__main__':
    unittest.main()
