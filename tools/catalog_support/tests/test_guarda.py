"""Slice 1b: a fix_installable with more than one authorized repository is accepted only empty
(README §5.2). The rule between authorized repositories is not defined, so the validator does not
compose them: any evidence from an authorized repository, or any declared state other than
SEM_EVIDENCIA, refuses the record once, on the channel, with a fixed reason.

Regressions: the two cases of L1 in the review of c17cf43 (a chain made of steps of different
authorized repositories; a complete chain in one with a later negative in the other), each also
with the roles, the instants and the list reversed; evidence of one authorized repository only;
evidence of another version; a failed reading; three authorized repositories; other declared
states. Controls: one authorized repository with and without an installable fix; two authorized
with the channel empty; evidence only from a repository that is not authorized; fix_available
and the other refusals unchanged; the command line with --json."""
import copy
import unittest

from tools.catalog_support import schema as s
from tools.catalog_support.tests import add_other_repository, arch, channel, load, pkg, steps, unit
from tools.catalog_support.tests.test_regras import Assertions, check
from tools.catalog_support.tests.test_robustez import CommandLine
from tools.catalog_support.validate import MULTIPLE_AUTHORIZED, MULTIPLE_AUTHORIZED_NOT_COUNTED, Problem

CHANNEL = '$.units[0].channels.fix_installable'
OTHER = 'https://exemplo.invalid/outra-distribuicao/main'
THIRD = 'https://exemplo.invalid/terceiro'
GUARDED = (Problem(CHANNEL, MULTIPLE_AUTHORIZED),)
LATER = '2026-10-29T10:00:00Z'  # after every reading of minimo.json
EARLIER = '2026-10-27T10:00:00Z'  # before every reading of minimo.json


def two(document=None):
    """minimo.json (complete chain in 'publico', INSTALAVEL) with 'outro' declared and authorized."""
    document = document if document is not None else load()
    add_other_repository(document)
    unit(document)['authorized_repositories'].append('outro')
    return document


def add_third(document, authorized):
    document['repositories']['terceiro'] = {'url': THIRD}
    if authorized:
        unit(document)['authorized_repositories'].append('terceiro')
    return document


def declare(document, state, where=('unit',) + s.ARCHITECTURES):
    for place in where:
        (channel(document, s.FIX_INSTALLABLE) if place == 'unit' else arch(document, place))['state'] = state
    return document


def empty(document):
    """fix_installable with no evidence and SEM_EVIDENCIA everywhere."""
    for name in s.ARCHITECTURES:
        arch(document, name)['evidence'] = []
    return declare(document, s.NO_EVIDENCE)


def from_other(evidence, repository='outro', base=OTHER):
    """The same reading, made in another repository: same step, package, version and instant."""
    item = dict(evidence, repository=repository)
    item['source'] = item['source'].replace('https://exemplo.invalid/os', base)
    return item


def chains(document):
    return [arch(document, name)['evidence'] for name in s.ARCHITECTURES]


class GuardAssertions(Assertions):
    def assertGuarded(self, result, alone=True):
        """Refused by the guard: one problem on the channel, the fixed reason, no state derived."""
        mine = tuple(p for p in result.problems if p.path.startswith(CHANNEL))
        self.assertEqual(mine, GUARDED)
        if alone:
            self.assertEqual(result.problems, GUARDED)
        self.assertEqual(len(result.units), 1)
        self.assertIsNone(result.units[0]['states'][s.FIX_INSTALLABLE])
        self.assertEqual(result.units[0]['fix_installable_by_architecture'], {'aarch64': None, 'x86_64': None})

    def assertDerived(self, result, state):
        self.assertValid(result)
        self.assertEqual(result.units[0]['states'][s.FIX_INSTALLABLE], state)
        self.assertEqual(result.units[0]['fix_installable_by_architecture'], {'aarch64': state, 'x86_64': state})

    def both_orders(self, document):
        reverse = copy.deepcopy(document)
        for chain in chains(reverse):
            chain.reverse()
        return [document, reverse]


class MixedChainTest(GuardAssertions):
    """L1, first case: steps of different authorized repositories added up to INSTALAVEL."""

    def mixed(self, step):
        document = two()
        for chain in chains(document):
            chain[:] = [from_other(e) if e['kind'] == step else e for e in chain]
        return document

    def test_each_step_from_the_other_authorized_repository_is_refused(self):
        for step in ('index', 'download', 'install'):
            for document in self.both_orders(self.mixed(step)):
                with self.subTest(step=step):
                    self.assertGuarded(check(document))

    def test_the_same_chain_with_one_authorized_repository_counts_only_its_steps(self):
        document = self.mixed('download')
        unit(document)['authorized_repositories'] = ['publico']
        result = check(document)
        self.assertRefused(result, 'architectures.x86_64.state', 'sem evidência')
        self.assertNotIn(Problem(CHANNEL, MULTIPLE_AUTHORIZED), result.problems)


class HiddenChainTest(GuardAssertions):
    """L1, second case: a complete chain in one authorized repository, a negative in the other."""

    def negative(self, document, repository, base, at):
        for chain in chains(document):
            chain.append(dict(from_other(chain[0], repository, base), result='not_listed', read_at=at))
        return document

    def test_complete_chain_and_a_later_negative_in_the_other_is_refused(self):
        for state in (s.NOT_INSTALLABLE, s.INSTALLABLE):
            document = declare(self.negative(two(), 'outro', OTHER, LATER), state)
            for item in self.both_orders(document):
                with self.subTest(state=state):
                    self.assertGuarded(check(item))

    def test_roles_reversed_chain_in_the_other_and_a_later_negative_in_the_first(self):
        document = two()
        for chain in chains(document):
            chain[:] = [from_other(e) for e in chain]
        for chain in chains(document):  # the negative of 'publico', on its own index URL
            chain.append(dict(chain[0], repository='publico', result='not_listed', read_at=LATER,
                              source=chain[0]['source'].replace(OTHER, 'https://exemplo.invalid/os')))
        for state in (s.NOT_INSTALLABLE, s.INSTALLABLE):
            for item in self.both_orders(declare(copy.deepcopy(document), state)):
                with self.subTest(state=state):
                    self.assertGuarded(check(item))

    def test_instants_reversed_negative_before_the_chain(self):
        for state in (s.INSTALLABLE, s.NOT_INSTALLABLE):
            document = declare(self.negative(two(), 'outro', OTHER, EARLIER), state)
            for item in self.both_orders(document):
                with self.subTest(state=state):
                    self.assertGuarded(check(item))


class OneAuthorizedRepositoryEvidenceTest(GuardAssertions):
    """Evidence from a single one of the authorized repositories also refuses the record."""

    def test_complete_chain_only_in_the_first(self):
        self.assertGuarded(check(two()))

    def test_complete_chain_only_in_the_second(self):
        document = two()
        for chain in chains(document):
            chain[:] = [from_other(e) for e in chain]
        self.assertGuarded(check(document))

    def test_negative_only(self):
        document = empty(two())
        arch(document, 'x86_64')['evidence'] = [pkg('install', 'not_installed', 'x86_64')]
        for state in (s.NOT_INSTALLABLE, s.NO_EVIDENCE):
            with self.subTest(state=state):
                self.assertGuarded(check(declare(copy.deepcopy(document), state)))

    def test_another_version_refuses_although_it_would_not_count(self):
        document = empty(two())
        arch(document, 'x86_64')['evidence'] = steps('x86_64', version='1.2.3-r0')
        self.assertGuarded(check(document))
        unit(document)['authorized_repositories'] = ['publico']  # control: one authorized, not counted
        result = check(document)
        self.assertDerived(result, s.NO_EVIDENCE)
        self.assertEqual({i['reason'] for i in result.units[0]['not_counted']}, {'versão diferente da versão-alvo'})

    def test_a_failed_reading_refuses(self):
        document = empty(two())
        arch(document, 'aarch64')['evidence'] = [pkg('index', None, 'aarch64', status=503, failure='http_5xx')]
        for state in (s.INCONCLUSIVE, s.NO_EVIDENCE):
            with self.subTest(state=state):
                self.assertGuarded(check(declare(copy.deepcopy(document), state)))

    def test_three_authorized_repositories(self):
        document = add_third(empty(two()), authorized=True)
        self.assertDerived(check(document), s.NO_EVIDENCE)
        for name in s.ARCHITECTURES:
            arch(document, name)['evidence'] = [from_other(e, 'terceiro', THIRD) for e in steps(name)]
        self.assertGuarded(check(declare(copy.deepcopy(document), s.INSTALLABLE)))
        self.assertGuarded(check(document))

    def test_the_summary_lists_every_reading_with_its_reason(self):
        document = add_third(self.chains_everywhere(), authorized=False)
        for chain in chains(document):
            chain.append(from_other(chain[0], 'terceiro', THIRD))
        result = check(document)
        self.assertGuarded(result)
        reasons = [i['reason'] for i in result.units[0]['not_counted']]
        self.assertEqual(reasons.count(MULTIPLE_AUTHORIZED_NOT_COUNTED), 12)
        self.assertEqual(reasons.count('repositório não autorizado'), 2)

    def chains_everywhere(self):
        document = two()
        for chain in chains(document):
            chain.extend([from_other(e) for e in chain])
        return document


class DeclaredStateTest(GuardAssertions):
    """With the channel empty, any declared state other than SEM_EVIDENCIA refuses the record."""

    def test_each_other_state_in_each_place(self):
        for state in s.STATES[s.FIX_INSTALLABLE]:
            if state == s.NO_EVIDENCE:
                continue
            for where in (('unit',), ('aarch64',), ('x86_64',), ('unit',) + s.ARCHITECTURES):
                with self.subTest(state=state, where=where):
                    self.assertGuarded(check(declare(empty(two()), state, where)))


class AcceptedTest(GuardAssertions):
    """Controls: the channel empty is accepted, and the guard touches nothing else."""

    def test_two_authorized_with_the_channel_empty(self):
        result = check(empty(two()))
        self.assertDerived(result, s.NO_EVIDENCE)
        self.assertFalse([i for i in result.units[0]['not_counted'] if '.fix_installable.' in i['path']])

    def test_evidence_only_from_a_repository_that_is_not_authorized(self):
        document = add_third(empty(two()), authorized=False)
        for name in s.ARCHITECTURES:
            arch(document, name)['evidence'] = [from_other(e, 'terceiro', THIRD) for e in steps(name)]
        result = check(document)
        self.assertDerived(result, s.NO_EVIDENCE)
        self.assertEqual([i['reason'] for i in result.units[0]['not_counted']], ['repositório não autorizado'] * 6)
        self.assertGuarded(check(declare(document, s.INSTALLABLE)))  # it does not count for a state either

    def test_fix_available_is_derived_as_before(self):
        result = check(two())
        self.assertGuarded(result)
        self.assertEqual(result.units[0]['states'][s.FIX_AVAILABLE], s.FIX_ANNOUNCED)
        document = empty(two())
        channel(document, s.FIX_AVAILABLE)['evidence'].append(
            pkg('advisory', 'announces', repository='outro', at=LATER, version='1.2.5-r0'))
        self.assertRefused(check(document), 'fix_available.version', 'as fontes que anunciam divergem')

    def test_other_refusals_are_still_reported(self):
        document = two()
        unit(document)['review_by']['due'] = '2026-11-09'
        result = check(document)
        self.assertGuarded(result, alone=False)
        self.assertRefused(result, '.review_by.due', 'review_by vencido em 2026-11-09 sem decisão')


class SingleRepositoryTest(GuardAssertions):
    """Controls: with one authorized repository the channel is decided as in c17cf43."""

    def test_installable(self):
        self.assertDerived(check(load()), s.INSTALLABLE)

    def test_not_installable(self):
        document = load()
        arch(document, 'x86_64')['evidence'].append(pkg('install', 'not_installed', 'x86_64', at=LATER))
        declare(document, s.NOT_INSTALLABLE, ('unit', 'x86_64'))
        result = check(document)
        self.assertValid(result)
        self.assertEqual(result.units[0]['fix_installable_by_architecture'],
                         {'aarch64': s.INSTALLABLE, 'x86_64': s.NOT_INSTALLABLE})

    def test_without_evidence(self):
        self.assertDerived(check(empty(load())), s.NO_EVIDENCE)

    def test_a_declared_repository_that_is_not_authorized_does_not_trigger_the_guard(self):
        document = load()
        add_other_repository(document)
        for chain in chains(document):
            chain.append(dict(from_other(chain[0]), result='not_listed', read_at=LATER))
        result = check(document)
        self.assertDerived(result, s.INSTALLABLE)
        self.assertEqual([i['reason'] for i in result.units[0]['not_counted']], ['repositório não autorizado'] * 2)


class FixedReasonTest(unittest.TestCase):
    def test_the_reason_names_the_rule_and_no_repository(self):
        for fragment in (s.FIX_INSTALLABLE, 'mais de um repositório autorizado', s.NO_EVIDENCE,
                         'a regra entre repositórios autorizados não está definida'):
            self.assertIn(fragment, MULTIPLE_AUTHORIZED)
        for name in ('publico', 'outro', 'terceiro'):
            self.assertNotIn(name, MULTIPLE_AUTHORIZED + MULTIPLE_AUTHORIZED_NOT_COUNTED)


class GuardCommandLineTest(CommandLine):
    def test_refused_with_the_path_and_no_traceback(self):
        code, payload, err = self.run_json(two())
        self.assertJsonRefusal(code, payload, err, CHANNEL, 'a regra entre repositórios autorizados')
        self.assertEqual(payload['problems'], [{'path': CHANNEL, 'message': MULTIPLE_AUTHORIZED}])
        self.assertIsNone(payload['units'][0]['states'][s.FIX_INSTALLABLE])

    def test_the_empty_channel_is_accepted(self):
        code, payload, err = self.run_json(empty(two()))
        self.assertEqual((code, payload['valid'], err), (0, True, ''))
        self.assertEqual(payload['units'][0]['states'][s.FIX_INSTALLABLE], s.NO_EVIDENCE)


if __name__ == '__main__':
    unittest.main()
