"""#121: relatório e saída da CLI no caso misto e na operação seguinte.

Usa main real, a composição injetada existente e uma World própria desta sequência.
A política de NOTHING_TO_DO continua com o Owner; não é ensaio AWS.
"""
from contextlib import redirect_stderr, redirect_stdout
import io
import json
import unittest

from distroless_factory.cli import main
from tests.unit.composition_fakes import DEV_TOML, stand_in, wall_clock
from tests.unit.lifecycle.test_caracterizacao_unidade_corrente import (
    OP2, arranged, expected_writes, world_hashes, write_trace,
)
from tests.unit.lifecycle.usecase_fakes import DEV, GO, OP, PY


def invoke(world, command, op_id):
    argv = [command, '--config', str(DEV_TOML), '--env', 'DEV', '--op-id', str(op_id)]
    if command == 'promote':
        argv.extend(['--window', 'dev-2026102401'])
    stdout, stderr = io.StringIO(), io.StringIO()
    with redirect_stdout(stdout), redirect_stderr(stderr):
        code = main(argv, compose=stand_in(world.ports), wall_clock=wall_clock())
    document, end = json.JSONDecoder().raw_decode(stdout.getvalue())
    if stdout.getvalue()[end:] != '\n':
        raise AssertionError('A CLI deve devolver um único documento JSON.')
    return code, document


class CurrentUnitCliCharacterizationTests(unittest.TestCase):
    def assert_exit(self, code, report, expected):
        self.assertEqual((code, report['exit_code'], report['error']), (expected, expected, None))

    def test_mixed_then_new_operation_keeps_state_and_reports_nothing_to_do(self):
        # caracteriza o comportamento atual; a política é do Owner (#121)
        world, _ = arranged()
        initial = world_hashes(world)
        code, planned = invoke(world, 'plan', OP)
        self.assert_exit(code, planned, 0)
        self.assertEqual((planned['plan']['status'], planned['gates']['passed']), ('EXECUTABLE', True))
        self.assertEqual({u['unit']: u['decision']['status'] for u in planned['plan']['units']},
                         {str(GO): 'CURRENT', str(PY): 'ELIGIBLE'})
        self.assertIsNone(planned['execution'])
        self.assertEqual((world.writes(), world_hashes(world)), ([], initial))

        code, promoted = invoke(world, 'promote', OP)
        self.assert_exit(code, promoted, 1)
        execution = promoted['execution']
        self.assertEqual((execution['attempt'], execution['cause'], execution['promoted']),
                         ('CONCLUDED', None, [str(PY)]))
        units = {u['unit']: u for u in execution['units']}
        refused = units[str(GO)]
        self.assertEqual((refused['outcome'], refused['phase'], refused['reasons'], refused['effects'],
                          refused['receipt'], refused['confirmed'], refused['unknown'], refused['holds']),
                         ('REFUSED', 'GATES', ['CURRENT'], 'NONE', None, [], [], []))
        self.assertEqual((units[str(PY)]['outcome'], units[str(PY)]['reasons']), ('PROMOTED', []))
        self.assertEqual(set(world.receipts), {(DEV, PY, OP)})
        self.assertEqual(write_trace(world), expected_writes(PY))

        # 6b usa o mesmo mundo, sem nova preparação nem escrita externa.
        after_first = world_hashes(world)
        mark = len(world.writes())
        for command in ('plan', 'promote'):
            with self.subTest(command=command):
                code, second = invoke(world, command, OP2)
                self.assert_exit(code, second, 0)
                self.assertEqual((second['op_id'], second['plan']['status'], second['plan']['units']),
                                 (str(OP2), 'NOTHING_TO_DO', []))
                self.assertEqual([item['status'] for item in second['plan']['decisions']], ['CURRENT'])
                self.assertIsNone(second['execution'])
                self.assertEqual((write_trace(world, mark), world_hashes(world)), ([], after_first))
        self.assertEqual(set(world.receipts), {(DEV, PY, OP)})

    def test_all_current_without_requested_promote_returns_zero_without_execution(self):
        # caracteriza o comportamento atual; a política é do Owner (#121)
        world, _ = arranged(current=(GO, PY))
        initial = world_hashes(world)
        code, report = invoke(world, 'promote', OP)
        self.assert_exit(code, report, 0)
        self.assertEqual((report['plan']['status'], report['plan']['requested'], report['plan']['units']),
                         ('NOTHING_TO_DO', None, []))
        self.assertEqual([item['status'] for item in report['plan']['decisions']], ['CURRENT'])
        self.assertIsNone(report['execution'])
        self.assertEqual((world.writes(), world_hashes(world)), ([], initial))
