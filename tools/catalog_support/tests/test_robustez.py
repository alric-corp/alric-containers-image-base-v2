"""F2 and F3 of the review of bf2f629, and the same contract at the edges the review did not list:
any JSON value in any field is refused with its path, never with an exception, and the
command line prints a result, never a traceback.

- F2: a list or an object in ``references`` or in ``repository``;
- F3: a URL that ``urllib.parse.urlsplit`` cannot parse (unmatched bracket, invalid IPv6
  host, netloc that changes under NFKC), in the repository URL, in an evidence URL and
  inside a command;
- a lone surrogate (``\\ud800`` without its pair) in a key or in a string, which is not
  Unicode text and could not be printed in UTF-8;
- every value of the minimal fixture replaced by each JSON type, the sweep of the review."""
import contextlib
import copy
import io
import json
import os
import tempfile
import unittest

from tools.catalog_support import schema as s
from tools.catalog_support.__main__ import main
from tools.catalog_support.tests import REFERENCE, arch, channel, load, pkg, unit
from tools.catalog_support.validate import Result, validate_document, validate_text

FIX = '$.units[0].channels.fix_available'
X86 = '$.units[0].channels.fix_installable.architectures.x86_64'
BAD_VALUES = ([], {}, ['x'], {'x': 1}, [[]], [{}])
BAD_URLS = ('https://[', 'https://]', 'https://[::1', 'https://a]b', 'https://[zz]/x', 'https://＃x',
            'https://a℀b/')


def has(result, path, fragment):
    return any(p.path == path and fragment in p.message for p in result.problems)


class CommandLine(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def run_json(self, document=None, text=None):
        """The command line with --json on ``document``: exit code, parsed payload, stderr."""
        path = os.path.join(self.tmp.name, 'suporte.json')
        with open(path, 'w', encoding='utf-8') as handle:
            handle.write(text if text is not None else json.dumps(document))
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stderr(err):
            code = main(['validar', path, '--data-referencia', REFERENCE.isoformat(), '--json'], stdout=out,
                        stderr=err)
        out.getvalue().encode('utf-8')  # what a UTF-8 terminal would have to write
        return code, json.loads(out.getvalue()), err.getvalue()

    def assertJsonRefusal(self, code, payload, err, path, fragment):
        self.assertEqual(code, 1)
        self.assertEqual(err, '')
        self.assertFalse(payload['valid'])
        self.assertTrue(all(set(p) == {'path', 'message'} for p in payload['problems']), payload['problems'])
        self.assertTrue(any(p['path'] == path and fragment in p['message'] for p in payload['problems']),
                        payload['problems'])


class TypesTest(CommandLine):
    """F2: the type is checked before any set operation."""

    def test_a_list_or_object_in_references_is_a_field_problem(self):
        for value in BAD_VALUES + (1, None, '', ' x'):
            with self.subTest(value=value):
                document = load()
                channel(document, s.FIX_AVAILABLE)['references'] = [value]
                result = validate_document(document, REFERENCE)
                self.assertTrue(has(result, f'{FIX}.references[0]', 'referência inválida'), result.problems)

    def test_only_valid_references_enter_the_repetition_check(self):
        document = load()
        channel(document, s.FIX_AVAILABLE)['references'] = ['EXEMPLO-0001', [], 'EXEMPLO-0001', {}]
        result = validate_document(document, REFERENCE)
        self.assertTrue(has(result, f'{FIX}.references[1]', 'referência inválida'))
        self.assertTrue(has(result, f'{FIX}.references[2]', "referência repetida: 'EXEMPLO-0001'"))
        self.assertTrue(has(result, f'{FIX}.references[3]', 'referência inválida'))
        self.assertFalse(has(result, f'{FIX}.references[0]', ''))

    def test_a_list_or_object_as_repository_is_a_field_problem(self):
        targets = {f'{X86}.evidence[{i}]': (lambda d, i=i: arch(d, 'x86_64')['evidence'][i]) for i in range(3)}
        targets[f'{FIX}.evidence[0]'] = lambda d: channel(d, s.FIX_AVAILABLE)['evidence'][0]
        for path, target in targets.items():
            for value in BAD_VALUES + (1, True):
                with self.subTest(path=path, value=value):
                    document = load()
                    target(document)['repository'] = value
                    result = validate_document(document, REFERENCE)
                    self.assertTrue(has(result, f'{path}.repository', 'deve ser texto'), result.problems)

    def test_the_command_line_refuses_with_the_field_path(self):
        document = load()
        channel(document, s.FIX_AVAILABLE)['references'] = [[]]
        self.assertJsonRefusal(*self.run_json(document), f'{FIX}.references[0]', 'referência inválida')
        document = load()
        arch(document, 'aarch64')['evidence'][0]['repository'] = []
        self.assertJsonRefusal(*self.run_json(document),
                               '$.units[0].channels.fix_installable.architectures.aarch64.evidence[0].repository',
                               'deve ser texto')
        document = load()
        channel(document, s.FIX_AVAILABLE)['evidence'][0]['repository'] = {'id': 'publico'}
        self.assertJsonRefusal(*self.run_json(document), f'{FIX}.evidence[0].repository', 'deve ser texto')

    def test_the_valid_fixture_is_still_accepted(self):
        code, payload, err = self.run_json(load())
        self.assertEqual((code, payload['valid'], payload['problems'], err), (0, True, [], ''))


class UrlTest(CommandLine):
    """F3: a URL that does not parse is a problem of its field."""

    def test_a_malformed_repository_url(self):
        for url in BAD_URLS:
            with self.subTest(url=url):
                document = load()
                document['repositories']['publico']['url'] = url
                result = validate_document(document, REFERENCE)
                self.assertTrue(has(result, '$.repositories.publico.url', 'URL malformada'), result.problems)

    def test_a_malformed_evidence_url_and_a_url_inside_a_command(self):
        for url in BAD_URLS:
            with self.subTest(url=url):
                document = load()
                channel(document, s.UPSTREAM_SUPPORT)['evidence'][0]['source'] = url
                arch(document, 'x86_64')['evidence'][2]['source'] = f'apk add --repository {url} pacote-a'
                result = validate_document(document, REFERENCE)
                self.assertTrue(has(result, '$.units[0].channels.upstream_support.evidence[0].source',
                                    'URL malformada'), result.problems)
                self.assertTrue(has(result, f'{X86}.evidence[2].source', 'URL malformada'), result.problems)

    def test_the_command_line_refuses_the_url_of_the_review(self):
        document = load()
        document['repositories']['publico']['url'] = 'https://['
        self.assertJsonRefusal(*self.run_json(document), '$.repositories.publico.url', 'URL malformada')

    def test_valid_https_urls_are_accepted(self):
        document = load()
        channel(document, s.UPSTREAM_SUPPORT)['evidence'][0]['source'] = 'https://[2001:db8::1]/upstream/politica'
        self.assertEqual(validate_document(document, REFERENCE).problems, ())
        code, payload, err = self.run_json(load())
        self.assertEqual((code, err), (0, ''))


class SurrogateTest(CommandLine):
    """A lone surrogate is refused when the JSON is read, so it never reaches the output."""

    def text_with(self, old, new):
        text = json.dumps(load())
        self.assertEqual(text.count(old), 1)
        return text.replace(old, new)

    def test_a_lone_surrogate_in_a_key_or_a_string_is_refused(self):
        cases = [('"schema": "catalog_support"', '"schema": "catalog_support", "\\ud800": 1'),
                 ('"publico": {"url"', '"\\udc00": {"url": "https://exemplo.invalid/z"}, "publico": {"url"'),
                 ('"owner": "Dono Exemplo"', '"owner": "Dono\\ud800"'),
                 ('"EXEMPLO-0001"', '"EXEMPLO-\\udfff"')]
        for old, new in cases:
            with self.subTest(new=new):
                text = self.text_with(old, new)
                self.assertTrue(has(validate_text(text, REFERENCE), '$', 'surrogate isolado'))
                self.assertJsonRefusal(*self.run_json(text=text), '$', 'surrogate isolado')

    def test_a_surrogate_pair_is_ordinary_text(self):
        text = self.text_with('"owner": "Dono Exemplo"', '"owner": "Dono \\ud83d\\ude00"')
        self.assertEqual(validate_text(text, REFERENCE).problems, ())
        code, payload, err = self.run_json(text=text)
        self.assertEqual((code, err, payload['units'][0]['review_by']['owner']), (0, '', 'Dono \U0001F600'))


class SweepTest(unittest.TestCase):
    """Every value of minimo.json replaced by each JSON type: a result, never an exception."""

    VALUES = (None, False, True, 0, 1, 0.5, '', 'x', [], {}, ['x'], {'x': 1})

    def paths(self, value, path=()):
        if isinstance(value, dict):
            items = value.items()
        elif isinstance(value, list):
            items = enumerate(value)
        else:
            return
        for key, item in items:
            yield path + (key,)
            yield from self.paths(item, path + (key,))

    def test_no_replacement_raises(self):
        base = load()
        count = 0
        for path in self.paths(base):
            for value in self.VALUES:
                document = copy.deepcopy(base)
                node = document
                for key in path[:-1]:
                    node = node[key]
                node[path[-1]] = value
                with self.subTest(path=path, value=value):
                    result = validate_text(json.dumps(document), REFERENCE)
                    self.assertIsInstance(result, Result)
                    for problem in result.problems:
                        self.assertIsInstance(problem.path, str)
                        problem.message.encode('utf-8')
                count += 1
        self.assertEqual(count, 141 * len(self.VALUES))


if __name__ == '__main__':
    unittest.main()
