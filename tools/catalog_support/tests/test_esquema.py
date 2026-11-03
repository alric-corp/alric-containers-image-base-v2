"""Structure: exact fields at every level, types, formats, duplicates."""
import json
import unittest

from tools.catalog_support import schema as s
from tools.catalog_support.tests import REFERENCE, arch, channel, load, unit
from tools.catalog_support.validate import parse_date, parse_instant, validate_document, validate_text


def check(document):
    return validate_document(document, REFERENCE)


class Assertions(unittest.TestCase):
    def assertRefused(self, result, path, fragment):
        self.assertTrue(any(p.path == path and fragment in p.message for p in result.problems),
                        f'esperado {path!r} com {fragment!r}; obtido {result.problems}')


class FieldsTest(Assertions):
    """Rule: every object has exactly its fields; a missing or an extra field is refused with its path."""

    LEVELS = {
        '$': lambda d: d,
        '$.repositories.publico': lambda d: d['repositories']['publico'],
        '$.units[0]': lambda d: unit(d),
        '$.units[0].review_by': lambda d: unit(d)['review_by'],
        '$.units[0].channels': lambda d: unit(d)['channels'],
        '$.units[0].channels.upstream_support': lambda d: channel(d, s.UPSTREAM_SUPPORT),
        '$.units[0].channels.wolfi_public_channel': lambda d: channel(d, s.PUBLIC_CHANNEL),
        '$.units[0].channels.fix_available': lambda d: channel(d, s.FIX_AVAILABLE),
        '$.units[0].channels.fix_installable': lambda d: channel(d, s.FIX_INSTALLABLE),
        '$.units[0].channels.fix_installable.architectures': lambda d: channel(d, s.FIX_INSTALLABLE)['architectures'],
        '$.units[0].channels.fix_installable.architectures.x86_64': lambda d: arch(d, 'x86_64'),
        '$.units[0].channels.upstream_support.evidence[0]': lambda d: channel(d, s.UPSTREAM_SUPPORT)['evidence'][0],
        '$.units[0].channels.fix_available.evidence[0]': lambda d: channel(d, s.FIX_AVAILABLE)['evidence'][0],
        '$.units[0].channels.fix_installable.architectures.x86_64.evidence[2]':
            lambda d: arch(d, 'x86_64')['evidence'][2],
    }

    def test_an_extra_field_is_refused_at_every_level(self):
        for path, target in self.LEVELS.items():
            with self.subTest(path=path):
                document = load()
                target(document)['observacao'] = 'a mais'
                self.assertRefused(check(document), f'{path}.observacao', 'campo não previsto')

    def test_a_missing_field_is_refused_at_every_level(self):
        for path, target in self.LEVELS.items():
            obj = target(load())
            for name in sorted(obj):
                if name == 'kind':  # the kind selects the field set; it is tested apart
                    continue
                with self.subTest(path=path, field=name):
                    document = load()
                    del target(document)[name]
                    self.assertRefused(check(document), f'{path}.{name}', 'campo ausente')

    def test_the_decision_has_exact_fields(self):
        document = load()
        unit(document)['review_decision'] = {'by': 'x', 'recorded_on': '2026-11-02', 'reference': 'r'}
        self.assertRefused(check(document), '$.units[0].review_decision.summary', 'campo ausente')
        unit(document)['review_decision'].update(summary='s', extra=1)
        self.assertRefused(check(document), '$.units[0].review_decision.extra', 'campo não previsto')

    def test_a_missing_kind_is_refused(self):
        document = load()
        del channel(document, s.UPSTREAM_SUPPORT)['evidence'][0]['kind']
        self.assertRefused(check(document), '$.units[0].channels.upstream_support.evidence[0].kind', 'não é aceito')

    def test_each_kind_carries_its_own_fields(self):
        document = load()
        channel(document, s.UPSTREAM_SUPPORT)['evidence'][0]['repository'] = 'publico'
        self.assertRefused(check(document), '$.units[0].channels.upstream_support.evidence[0].repository',
                           'campo não previsto')

    def test_objects_and_lists_have_their_types(self):
        cases = [
            (lambda d: d.__setitem__('units', {}), '$.units', 'lista não vazia'),
            (lambda d: d.__setitem__('units', []), '$.units', 'lista não vazia'),
            (lambda d: d.__setitem__('repositories', {}), '$.repositories', 'ao menos um repositório'),
            (lambda d: unit(d).__setitem__('packages', []), '$.units[0].packages', 'lista não vazia'),
            (lambda d: unit(d).__setitem__('packages', 'pacote-a'), '$.units[0].packages', 'lista'),
            (lambda d: unit(d).__setitem__('authorized_repositories', []), '$.units[0].authorized_repositories',
             'lista não vazia'),
            (lambda d: unit(d).__setitem__('review_by', 'x'), '$.units[0].review_by', 'deve ser um objeto'),
            (lambda d: channel(d, s.UPSTREAM_SUPPORT).__setitem__('evidence', {}),
             '$.units[0].channels.upstream_support.evidence', 'lista de evidências'),
            (lambda d: channel(d, s.FIX_AVAILABLE).__setitem__('references', 'x'),
             '$.units[0].channels.fix_available.references', 'deve ser uma lista'),
        ]
        for change, path, fragment in cases:
            with self.subTest(path=path, fragment=fragment):
                document = load()
                change(document)
                self.assertRefused(check(document), path, fragment)

    def test_a_document_that_is_not_an_object(self):
        for value in ([], 'x', None, 1):
            with self.subTest(value=value):
                self.assertRefused(check(value), '$', 'deve ser um objeto')

    def test_schema_name_and_version(self):
        document = load()
        document['schema'] = 'outro'
        self.assertRefused(check(document), '$.schema', "deve ser 'catalog_support'")
        for version in (2, 0, '1', True, 1.0):
            with self.subTest(version=version):
                document = load()
                document['schema_version'] = version
                self.assertRefused(check(document), '$.schema_version', 'versão não suportada')

    def test_states_are_closed_per_channel(self):
        document = load()
        channel(document, s.UPSTREAM_SUPPORT)['state'] = s.INSTALLABLE
        self.assertRefused(check(document), '$.units[0].channels.upstream_support.state', 'não existe')
        document = load()
        arch(document, 'x86_64')['state'] = 'SUPPORTED'
        self.assertRefused(check(document), '$.units[0].channels.fix_installable.architectures.x86_64.state',
                           'não existe')

    def test_results_and_failures_are_closed(self):
        document = load()
        arch(document, 'x86_64')['evidence'][0]['result'] = 'downloaded'
        self.assertRefused(check(document), '$.units[0].channels.fix_installable.architectures.x86_64.evidence[0]'
                                            '.result', 'não existe para index')
        document = load()
        arch(document, 'x86_64')['evidence'][0].update(result=None, failure='not_found')
        self.assertRefused(check(document), '$.units[0].channels.fix_installable.architectures.x86_64.evidence[0]'
                                            '.failure', 'desconhecida')


class DuplicatesTest(Assertions):
    def test_a_repeated_unit_is_refused(self):
        document = load()
        document['units'].append(load()['units'][0])
        self.assertRefused(check(document), '$.units[1].unit', "unidade repetida: 'unidade-a' já aparece em $.units[0]")

    def test_a_duplicate_json_key_is_refused(self):
        text = json.dumps(load())
        text = text.replace('"schema": "catalog_support"', '"schema": "catalog_support", "schema": "catalog_support"')
        result = validate_text(text, REFERENCE)
        self.assertRefused(result, '$', "chave duplicada no JSON: 'schema'")

    def test_a_duplicate_key_deep_inside_is_refused(self):
        text = json.dumps(load()).replace('"state": "INSTALAVEL"', '"state": "INSTALAVEL", "state": "SEM_EVIDENCIA"', 1)
        self.assertRefused(validate_text(text, REFERENCE), '$', "chave duplicada no JSON: 'state'")

    def test_nan_and_infinity_are_refused(self):
        for constant in ('NaN', 'Infinity', '-Infinity'):
            with self.subTest(constant=constant):
                text = json.dumps(load()).replace('"schema_version": 1', f'"schema_version": {constant}')
                self.assertRefused(validate_text(text, REFERENCE), '$', 'não é JSON válido')

    def test_invalid_json_is_refused(self):
        self.assertRefused(validate_text('{"schema": ', REFERENCE), '$', 'não é JSON válido')

    def test_deep_nesting_is_refused_without_a_crash(self):
        self.assertRefused(validate_text('[' * 200000 + ']' * 200000, REFERENCE), '$', 'aninhado demais')

    def test_repeated_names_in_lists(self):
        for field in ('packages', 'authorized_repositories'):
            with self.subTest(field=field):
                document = load()
                unit(document)[field] = unit(document)[field] * 2
                self.assertRefused(check(document), f'$.units[0].{field}[1]', 'repetido')
        document = load()
        channel(document, s.FIX_AVAILABLE)['references'] = ['EXEMPLO-0001', 'EXEMPLO-0001']
        self.assertRefused(check(document), '$.units[0].channels.fix_available.references[1]', 'repetida')


class FormatsTest(Assertions):
    """Rule: dates are AAAA-MM-DD calendar dates; instants are AAAA-MM-DDTHH:MM:SSZ in UTC."""

    BAD_DATES = ('2026-11-3', '2026-02-29', '2026-13-01', '2026-11-00', '2026/11/10', '20261110', '',
                 '2026-11-10T00:00:00Z', '２０２６-11-10', ' 2026-11-10', None, 20261110)
    BAD_INSTANTS = ('2026-10-28T17:00:00+00:00', '2026-10-28 17:00:00Z', '2026-10-28T17:00:00.5Z',
                    '2026-10-28T24:00:00Z', '2026-10-28T17:00:60Z', '2026-10-28T17:00Z', '2026-10-28',
                    '2026-10-28t17:00:00z', '2026-10-28T17:00:00', None)

    def test_parsers(self):
        self.assertEqual(parse_date('2028-02-29').isoformat(), '2028-02-29')
        self.assertEqual(parse_instant('2026-10-28T17:00:00Z').isoformat(), '2026-10-28T17:00:00+00:00')
        for value in self.BAD_DATES:
            with self.subTest(date=value):
                self.assertIsNone(parse_date(value))
        for value in self.BAD_INSTANTS:
            with self.subTest(instant=value):
                self.assertIsNone(parse_instant(value))

    def test_every_date_field_refuses_an_invalid_date(self):
        targets = {
            '$.units[0].review_by.due': lambda d, v: unit(d)['review_by'].__setitem__('due', v),
            '$.units[0].channels.upstream_support.declared_end':
                lambda d, v: channel(d, s.UPSTREAM_SUPPORT).__setitem__('declared_end', v),
            '$.units[0].review_decision.recorded_on': lambda d, v: unit(d).__setitem__(
                'review_decision', {'by': 'x', 'recorded_on': v, 'reference': 'r', 'summary': 's'}),
        }
        for path, change in targets.items():
            for value in ('2026-11-3', '2026-02-29', '2026/11/10'):
                with self.subTest(path=path, value=value):
                    document = load()
                    change(document, value)
                    self.assertRefused(check(document), path, 'data inválida')

    def test_every_instant_refuses_an_invalid_format(self):
        for value in self.BAD_INSTANTS:
            with self.subTest(instant=value):
                document = load()
                arch(document, 'x86_64')['evidence'][0]['read_at'] = value
                self.assertRefused(check(document), '$.units[0].channels.fix_installable.architectures.x86_64'
                                                    '.evidence[0].read_at', 'instante inválido')

    def test_a_leap_day_is_a_valid_due_date(self):
        document = load()
        unit(document)['review_by']['due'] = '2028-02-29'
        self.assertEqual(check(document).problems, ())

    def test_names(self):
        for name in ('Unidade-A', 'unidade_a', '-a', 'a-', 'a--b', '', 'á'):
            with self.subTest(unit=name):
                document = load()
                unit(document)['unit'] = name
                self.assertRefused(check(document), '$.units[0].unit', 'nome de unidade inválido')
        for name in ('Pacote', ' pacote', 'pacote a', ''):
            with self.subTest(package=name):
                document = load()
                unit(document)['packages'] = [name]
                self.assertRefused(check(document), '$.units[0].packages[0]', 'pacote inválido')
        for version in ('', '1.2 4', ' 1.2.4', 7):
            with self.subTest(version=version):
                document = load()
                channel(document, s.FIX_AVAILABLE)['version'] = version
                self.assertRefused(check(document), '$.units[0].channels.fix_available.version', 'versão inválida')

    def test_http_status_type(self):
        for status in ('200', 200.0, True, 99, 600):
            with self.subTest(status=status):
                document = load()
                arch(document, 'x86_64')['evidence'][0]['http_status'] = status
                self.assertRefused(check(document), '$.units[0].channels.fix_installable.architectures.x86_64'
                                                    '.evidence[0].http_status', 'status HTTP inválido')


class SourcesTest(Assertions):
    """Rule: a URL source is https, without credential, query or fragment; a command source is free text."""

    PATH = '$.units[0].channels.upstream_support.evidence[0].source'

    def test_url_rules(self):
        cases = [('http://exemplo.invalid/upstream', 'URL https'),
                 ('https://usuario:senha@exemplo.invalid/upstream', 'credencial'),
                 ('https://token@exemplo.invalid/upstream', 'credencial'),
                 ('https://exemplo.invalid/upstream?token=x', 'query'),
                 ('https://exemplo.invalid/upstream#frag', 'fragmento'),
                 ('https://exemplo.invalid/up stream', 'sem espaços'),
                 ('https:///sem-host', 'URL https')]
        for source, fragment in cases:
            with self.subTest(source=source):
                document = load()
                channel(document, s.UPSTREAM_SUPPORT)['evidence'][0]['source'] = source
                self.assertRefused(check(document), self.PATH, fragment)

    def test_empty_source_is_refused(self):
        for source in ('', ' ', None):
            with self.subTest(source=source):
                document = load()
                channel(document, s.UPSTREAM_SUPPORT)['evidence'][0]['source'] = source
                self.assertRefused(check(document), self.PATH, 'fonte obrigatória')

    def test_repository_url_rules(self):
        document = load()
        document['repositories']['publico']['url'] = 'https://u:p@exemplo.invalid/os'
        self.assertRefused(check(document), '$.repositories.publico.url', 'credencial')
        document = load()
        document['repositories']['Publico'] = {'url': 'https://exemplo.invalid/os'}
        self.assertRefused(check(document), '$.repositories.Publico', 'id de repositório inválido')

    def test_a_command_source_is_accepted(self):
        document = load()
        self.assertTrue(arch(document, 'x86_64')['evidence'][2]['source'].startswith('apk add'))
        self.assertEqual(check(document).problems, ())

    def test_a_url_inside_a_command_follows_the_same_rule(self):
        path = '$.units[0].channels.fix_installable.architectures.x86_64.evidence[2].source'
        command = 'apk add --repository {} pacote-a=1.2.4-r0'
        document = load()
        arch(document, 'x86_64')['evidence'][2]['source'] = command.format('https://exemplo.invalid/os')
        self.assertEqual(check(document).problems, ())
        for url, fragment in (('https://u:p@exemplo.invalid/os', 'credencial'),
                              ('https://exemplo.invalid/os?token=x', 'query'),
                              ('http://exemplo.invalid/os', 'URL https')):
            with self.subTest(url=url):
                document = load()
                arch(document, 'x86_64')['evidence'][2]['source'] = command.format(url)
                self.assertRefused(check(document), path, fragment)


if __name__ == '__main__':
    unittest.main()
