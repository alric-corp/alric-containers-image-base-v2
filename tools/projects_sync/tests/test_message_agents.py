import unittest

from projects_sync import AGENTS, FIELD_VALUES, FIELDS, MESSAGE_AGENTS
from projects_sync.sources import InputError, check_ledger_entry
from projects_sync.markers import AGENT_FIELDS, parse_message, validate_message
from projects_sync.tests.fixtures import FakeGit, message, sha

GEMINI = 'Gemini 4 Argon'
REVIEWED = '15d67d02c8fed7adaffb90ce887bbd1201020687'
BASE, FINAL = sha(1), sha(2)
GIT = FakeGit(commits=(BASE, FINAL, REVIEWED), ancestry={(BASE, FINAL)})

# Body of a real REVIEW_RESULT (KI-27) whose reviewer session used `revisor: Claude Code`.
REAL_REVIEW_RESULT = (
    '<!-- factory-distroless:v1 msg=REVIEW_RESULT task=KI-27 sha=15d67d02c8fed7adaffb90ce887bbd1201020687 -->\n'
    '## HANDOFF — REVIEW_RESULT\n\n'
    '- revisor: Claude Code\n'
    '- reviewed_sha: 15d67d02c8fed7adaffb90ce887bbd1201020687\n'
    '- resultado: PASS\n'
    '- parecer_sha256: a663c6f85dea88f807dedce4e8d2812ae4d9900eb3c8468460644de598619f70\n\n'
    '### Identificação da Revisão Independente\n\n- **Sessão revisora:** `Gemini 4 Argon`\n')


def problems(body, task='KI-27'):
    return validate_message(parse_message(body), task, GIT)


def result(reviewer):
    return message('REVIEW_RESULT', 'KI-27', REVIEWED, revisor=reviewer, reviewed_sha=REVIEWED, resultado='PASS')


class MessageAgentsTests(unittest.TestCase):

    def test_the_exact_identity_is_accepted_as_reviewer_of_a_review_result(self):
        self.assertEqual(problems(result(GEMINI)), [])

    def test_variants_of_the_identity_are_rejected(self):
        for name in ('Gemini', 'gemini 4 argon', '`Gemini 4 Argon `', 'Gemini 4  Argon', 'Gemini 4', 'Argon',
                     'GEMINI 4 ARGON', 'Gemini 4 Argon2', 'Gemini 4 Argon, Codex', 'Gemini 5 Argon'):
            with self.subTest(name=name):
                self.assertTrue(any('revisor' in item for item in problems(result(name))))

    def test_a_trailing_space_outside_backticks_is_trimmed_by_the_parser_like_for_every_agent(self):
        self.assertEqual(problems(result(GEMINI + ' ')), [])
        self.assertEqual(problems(result('Codex ')), [])

    def test_the_real_review_result_validates_with_the_true_identity_and_with_the_old_field(self):
        self.assertEqual(problems(REAL_REVIEW_RESULT), [])
        swapped = REAL_REVIEW_RESULT.replace('- revisor: Claude Code', '- revisor: ' + GEMINI)
        self.assertNotEqual(swapped, REAL_REVIEW_RESULT)
        self.assertEqual(problems(swapped), [])
        self.assertTrue(any('revisor' in item for item in problems(
            REAL_REVIEW_RESULT.replace('- revisor: Claude Code', '- revisor: `Gemini 4 Argon `'))))

    def test_the_identity_is_accepted_in_every_agent_field_of_the_messages_that_carry_it(self):
        for kind, fields in (
                ('IMPLEMENTATION_REPORT', dict(agente=GEMINI, base_sha=BASE, final_sha=FINAL, testes='ok')),
                ('REVIEW_REQUEST', dict(solicitante=GEMINI, revisor=GEMINI, reviewed_sha=FINAL, base_sha=BASE))):
            with self.subTest(kind=kind):
                marker = fields.get('final_sha') or fields['reviewed_sha']
                self.assertEqual(problems(message(kind, 'KI-27', marker, **fields)), [])

    def test_the_agent_fields_stay_the_same_five(self):
        self.assertEqual(AGENT_FIELDS, ('agente', 'solicitante', 'revisor', 'registrado_por', 'integrador'))

    def test_a_field_that_is_not_an_agent_field_does_not_start_to_accept_the_identity(self):
        body = message('REVIEW_RESULT', 'KI-27', REVIEWED, revisor='Codex', reviewed_sha=REVIEWED, resultado=GEMINI)
        self.assertTrue(any('resultado' in item for item in problems(body)))
        body = message('REVIEW_RESULT', 'KI-27', REVIEWED, revisor='Codex', reviewed_sha=REVIEWED,
                       resultado='PASS', parecer_sha256=GEMINI)
        self.assertTrue(any('parecer_sha256' in item for item in problems(body)))

    def test_other_names_are_still_rejected(self):
        for name in ('Kiro Crew', 'Claude', 'Gemini 3 Argon', ''):
            with self.subTest(name=name):
                self.assertTrue(problems(result(name)))

    def test_the_historical_canonical_agents_stay_valid(self):
        for name in AGENTS:
            with self.subTest(name=name):
                self.assertEqual(problems(result(name)), [])


class ProjectOptionsUnchangedTests(unittest.TestCase):

    def test_the_project_agent_field_keeps_exactly_the_six_options(self):
        expected = ('Kiro Conductor', 'Kiro Worker', 'Codex', 'Claude Code', 'GitHub Copilot', 'Owner')
        self.assertEqual(AGENTS, expected)
        self.assertEqual(FIELD_VALUES['Agente responsável'], expected)
        self.assertNotIn(GEMINI, FIELD_VALUES['Agente responsável'])
        self.assertIn(('Agente responsável', 'agente'), FIELDS)

    def test_no_project_field_lists_the_identity(self):
        for name, values in FIELD_VALUES.items():
            with self.subTest(field=name):
                self.assertNotIn(GEMINI, values)

    def test_the_message_list_is_the_project_list_plus_only_the_new_identity(self):
        self.assertEqual(MESSAGE_AGENTS, AGENTS + (GEMINI,))

    def test_the_work_ledger_still_accepts_only_the_project_agents(self):
        for field in ('implementador', 'revisor'):
            with self.subTest(field=field):
                with self.assertRaises(InputError):
                    check_ledger_entry({'id': 'KI-27', field: GEMINI}, 'ledger')
                check_ledger_entry({'id': 'KI-27', field: 'Claude Code'}, 'ledger')


if __name__ == '__main__':
    unittest.main()
