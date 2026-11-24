"""CL-14 §9 (increment 3, #111) and the code say the same thing.

The contract text is parsed, never trusted: the closed classes, the gaps in their order, the three
alternatives, the effect in force, the two time parameters and the K rows of §6 must equal the code;
the DEV composition must build the judge with no argument.
"""
import ast
from datetime import timedelta
from pathlib import Path
import re
import unittest

from distroless_factory.adapters import scan_policy
from distroless_factory.adapters.scan_policy import ExceptionGap, FindingClass, InstallabilityGap, NotInstallableEffect

ROOT = Path(__file__).resolve().parents[2]
CONTRACT = ROOT / 'docs' / 'engineering' / 'contrato-verificador-artefatos-cl-14.md'
DEV_VERIFIER = ROOT / 'src' / 'distroless_factory' / 'adapters' / 'dev_verifier.py'
TESTS = ROOT / 'tests'


def section(text, start, end):
    return text[text.index(start):text.index(end, text.index(start))]


class ContractMatchesCodeTests(unittest.TestCase):
    def setUp(self):
        self.text = CONTRACT.read_text(encoding='utf-8')
        self.nine = section(self.text, '## 9. Incremento 3', '## 9bis.')

    def test_the_classes_of_9_2_are_the_closed_enum(self):
        table = section(self.nine, '### 9.2', '### 9.3')
        names = re.findall(r'^\| `([A-Z_]+)` \|', table, flags=re.M)
        self.assertEqual(names, [item.value for item in (FindingClass.SEM_CORRECAO, FindingClass.ANUNCIADA_INSTALAVEL,
                                                         FindingClass.ANUNCIADA_NAO_INSTALAVEL,
                                                         FindingClass.ANUNCIADA_SEM_PROVA, FindingClass.EXCECAO_VIGENTE)])
        self.assertEqual(set(names), {item.value for item in FindingClass})

    def test_the_gaps_of_9_3_are_listed_in_the_order_of_the_code(self):
        part = section(self.nine, '### 9.3', '### 9.4')
        listed = re.findall(r'^\d\. `([A-Z_]+)`:', part, flags=re.M)
        self.assertEqual(listed, [item.value for item in InstallabilityGap])
        exception_gaps = re.findall(r'^- `([A-Z_]+)`:', part, flags=re.M)
        self.assertEqual(exception_gaps, [item.value for item in ExceptionGap])

    def test_the_alternatives_and_the_effect_in_force(self):
        part = section(self.nine, '### 9.4', '### 9.5')
        self.assertIn('(a) `REPROVA`; (b) `REGISTRA`; (c) `REPROVA_SALVO_EXCECAO`', part)
        self.assertEqual([item.value for item in NotInstallableEffect], ['REPROVA', 'REGISTRA', 'REPROVA_SALVO_EXCECAO'])
        self.assertIn('**Em vigor em DEV: (c) `REPROVA_SALVO_EXCECAO`** (`NOT_INSTALLABLE_EFFECT_IN_FORCE`), pela D23', part)
        self.assertIs(scan_policy.NOT_INSTALLABLE_EFFECT_IN_FORCE, NotInstallableEffect.REPROVA_SALVO_EXCECAO)

    def test_the_exceptions_file_of_the_text_is_the_code(self):
        part = section(self.nine, '### 9.3', '### 9.4')
        self.assertIn('`policies/scan-exceptions/<ambiente>.json`', part)
        keys = re.search(r'cada exceção tem exatamente (.+?)\. Os instantes', part).group(1)
        self.assertEqual(re.findall(r'`([a-z_]+)`', keys), list(scan_policy._EXCEPTION_KEYS))
        self.assertIn('{"schema": 1,', part)
        self.assertEqual(scan_policy.EXCEPTIONS_SCHEMA, 1)

    def test_the_two_time_parameters(self):
        self.assertIn('0 ≤ agora − observado ≤ 6 horas', self.nine)
        self.assertEqual(scan_policy.MAX_OBSERVATION_AGE, timedelta(hours=6))
        self.assertIn('no máximo 30 dias entre os dois', self.nine)
        self.assertEqual(scan_policy.MAX_EXCEPTION_VALIDITY, timedelta(days=30))

    def test_the_platform_architectures_of_the_text_are_the_code(self):
        from distroless_factory.adapters.apk_index import PLATFORM_ARCHITECTURE
        self.assertIn('`linux/amd64` dá `x86_64`, e `linux/arm64` ou `linux/arm64/v8` dá `aarch64`', self.nine)
        self.assertEqual(PLATFORM_ARCHITECTURE, {'linux/amd64': 'x86_64', 'linux/arm64': 'aarch64',
                                                 'linux/arm64/v8': 'aarch64'})

    def test_every_k_row_of_section_6_has_its_test(self):
        six = section(self.text, '## 6. Verificações', '## 7. Mapa')
        rows = re.findall(r'^\| (K-\d+) \|', six, flags=re.M)
        self.assertEqual(rows, [f'K-{number}' for number in range(1, 17)])
        sources = '\n'.join(path.read_text(encoding='utf-8') for path in
                            (TESTS / 'unit' / 'adapters' / 'test_scan_policy_classes.py',
                             TESTS / 'unit' / 'adapters' / 'test_apk_index.py'))
        for row in rows:
            number = row.split('-')[1]
            with self.subTest(row=row):
                self.assertRegex(sources, rf'(def test_k{number}_|\bK-{number}\b)')

    def test_criterion_3_and_the_pending_items_are_marked(self):
        self.assertIn('**Proposto no incremento 3**', self.text)
        for item in ('| P-7 | MAP-01 | **DECIDIDA: (a)** pela D23', '| P-8 | Efeito de `ANUNCIADA_NAO_INSTALAVEL` CRITICAL ou HIGH (§9.4) | **DECIDIDO: (c)**',
                     '| P-9 | Exceções: fonte, formato, cobertura e quem registra (§9.3) | **DECIDIDO** (D23)',
                     '| P-10 | Idade máxima da observação (6 horas) e vigência máxima de uma exceção (30 dias) | **DECIDIDO** (D23)',
                     '| X-16 | Destino do registro das classes e do detalhe do juízo num relatório (§9.5) | **DECIDIDO: (a)** (D23)'):
            with self.subTest(item=item):
                self.assertIn(item, self.text)
        self.assertNotIn('Incremento 3 — DECIDIDO (DEC-23, J2)', self.text)


class DevCompositionTests(unittest.TestCase):
    def test_the_dev_verifier_builds_the_judge_with_no_argument(self):
        tree = ast.parse(DEV_VERIFIER.read_text(encoding='utf-8'))
        calls = [node for node in ast.walk(tree) if isinstance(node, ast.Call)
                 and isinstance(node.func, ast.Name) and node.func.id == 'DecScanJudge']
        self.assertEqual(len(calls), 1)
        self.assertEqual((calls[0].args, calls[0].keywords), ([], []))

    def test_no_other_module_builds_the_judge(self):
        builders = []
        for path in (ROOT / 'src').rglob('*.py'):
            tree = ast.parse(path.read_text(encoding='utf-8'))
            if any(isinstance(node, ast.Call) and getattr(node.func, 'id', getattr(node.func, 'attr', None)) == 'DecScanJudge'
                   for node in ast.walk(tree)):
                builders.append(path.relative_to(ROOT).as_posix())
        self.assertEqual(builders, ['src/distroless_factory/adapters/dev_verifier.py'])


if __name__ == '__main__':
    unittest.main()
