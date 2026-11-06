"""The command line: exit codes, one line per refused field with its path, --json."""
import contextlib
import io
import json
import os
import tempfile
import unittest

from tools.catalog_support.__main__ import main
from tools.catalog_support.tests import fixture_path, load, unit


def run(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stderr(err):
        code = main(list(argv), stdout=out, stderr=err)
    return code, out.getvalue(), err.getvalue()


class CommandLineTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def write(self, content, name='suporte.json', mode='w'):
        path = os.path.join(self.tmp.name, name)
        with open(path, mode, **({} if 'b' in mode else {'encoding': 'utf-8'})) as handle:
            handle.write(content)
        return path

    def test_a_valid_file_exits_0(self):
        code, out, _ = run('validar', fixture_path('valido.json'), '--data-referencia', '2026-11-10')
        self.assertEqual(code, 0)
        self.assertEqual(out, 'válido: 3 unidades na data de referência 2026-11-10\n')
        code, out, _ = run('validar', fixture_path('minimo.json'), '--data-referencia', '2026-11-10')
        self.assertEqual(out, 'válido: 1 unidade na data de referência 2026-11-10\n')

    def test_a_refused_file_exits_1_with_the_path_of_each_field(self):
        document = load()
        unit(document)['review_by']['due'] = '2026-11-01'
        unit(document)['observacao'] = 'x'
        code, out, _ = run('validar', self.write(json.dumps(document)), '--data-referencia', '2026-11-10')
        self.assertEqual(code, 1)
        lines = out.splitlines()
        self.assertEqual(lines[0], '$.units[0].observacao: campo não previsto no schema')
        self.assertEqual(lines[-1], 'recusado: 1 problema na data de referência 2026-11-10')

    def test_the_same_file_is_judged_by_the_reference_date(self):
        document = load()
        unit(document)['review_by']['due'] = '2026-11-10'
        path = self.write(json.dumps(document))
        self.assertEqual(run('validar', path, '--data-referencia', '2026-11-10')[0], 0)
        code, out, _ = run('validar', path, '--data-referencia', '2026-11-11')
        self.assertEqual(code, 1)
        self.assertIn('$.units[0].review_by.due: review_by vencido em 2026-11-10 sem decisão registrada', out)

    def test_json_output(self):
        document = load()
        unit(document)['packages'] = []
        code, out, _ = run('validar', self.write(json.dumps(document)), '--data-referencia', '2026-11-10', '--json')
        self.assertEqual(code, 1)
        payload = json.loads(out)
        self.assertFalse(payload['valid'])
        self.assertEqual(payload['reference_date'], '2026-11-10')
        self.assertIn({'path': '$.units[0].packages', 'message': 'deve ser uma lista não vazia de pacote'},
                      payload['problems'])
        code, out, _ = run('validar', fixture_path('minimo.json'), '--data-referencia', '2026-11-10', '--json')
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)['units'][0]['states']['fix_installable'], 'INSTALAVEL')

    def test_the_reference_date_is_required(self):
        code, _, err = run('validar', fixture_path('minimo.json'))
        self.assertEqual(code, 2)
        self.assertIn('--data-referencia', err)

    def test_an_invalid_reference_date_exits_2(self):
        for value in ('2026-11-3', '2026-02-30', 'hoje', ''):
            with self.subTest(value=value):
                code, _, err = run('validar', fixture_path('minimo.json'), '--data-referencia', value)
                self.assertEqual(code, 2)
                self.assertIn('--data-referencia inválida', err)

    def test_an_unreadable_file_exits_2(self):
        code, _, err = run('validar', os.path.join(self.tmp.name, 'nao-existe.json'), '--data-referencia', '2026-11-10')
        self.assertEqual(code, 2)
        self.assertIn('não foi possível ler o arquivo', err)

    def test_invalid_json_and_encoding_exit_1(self):
        code, out, _ = run('validar', self.write('{"schema": '), '--data-referencia', '2026-11-10')
        self.assertEqual(code, 1)
        self.assertTrue(out.startswith('$: não é JSON válido'))
        code, out, _ = run('validar', self.write(b'\xff\xfe{}', mode='wb'), '--data-referencia', '2026-11-10')
        self.assertEqual(code, 1)
        self.assertEqual(out, '$: o arquivo não está em UTF-8\n')

    def test_a_command_is_required(self):
        self.assertEqual(run()[0], 2)
        self.assertEqual(run('outro')[0], 2)


if __name__ == '__main__':
    unittest.main()
