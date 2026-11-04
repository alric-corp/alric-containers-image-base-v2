"""F1 of the review of bf2f629: in fix_available the latest reading decides within each source,
and only then the sources combine in "or" (README §5.1, "Fonte").

The two counterexamples of the review (one source announces and another denies; one source
denies and another did not conclude), each also with the list reversed, and the controls:
a legitimate update of the same source, a later failure of the same source, a contradiction
within one source, the authorized repository, and what makes two readings the same source."""
import unittest

from tools.catalog_support import schema as s
from tools.catalog_support.tests import add_other_repository, channel, ev, load, no_fix, pkg, unit
from tools.catalog_support.tests.test_regras import Assertions, check

T1, T2 = '2026-11-01T10:00:00Z', '2026-11-02T10:00:00Z'
FEED = 'https://exemplo.invalid/avisos/security.json'  # a feed outside both repositories (README §5.5)


def fix_document(state, evidence, version=None, authorize_other=True):
    """minimo.json with a second declared repository, empty installation and the given fix channel."""
    document = load()
    add_other_repository(document)
    if authorize_other:
        unit(document)['authorized_repositories'].append('outro')
    no_fix(document)
    channel(document, s.FIX_AVAILABLE).update(state=state, version=version, evidence=evidence)
    return document


def announces(repository='publico', at=T1, **kwargs):
    return pkg('advisory', 'announces', repository=repository, at=at, **kwargs)


def denies(repository='publico', at=T2, **kwargs):
    return pkg('advisory', 'does_not_announce', repository=repository, at=at, **kwargs)


def fails(repository='publico', at=T2, **kwargs):
    return pkg('advisory', None, repository=repository, at=at, status=503, failure='http_5xx', **kwargs)


class DistinctSourcesTest(Assertions):
    """The two counterexamples of the review, in both list orders."""

    def both_orders(self, evidence):
        return [list(evidence), list(reversed(evidence))]

    def test_another_source_denying_does_not_erase_an_announcement(self):
        for evidence in self.both_orders([announces('publico'), denies('outro')]):
            with self.subTest(order=[e['repository'] for e in evidence]):
                result = check(fix_document(s.FIX_NOT_ANNOUNCED, evidence))
                self.assertRefused(result, 'fix_available.state', 'a evidência sustenta CORRECAO_ANUNCIADA')
                self.assertRefused(result, 'fix_available.version', 'difere da última correção anunciada')
                self.assertValid(check(fix_document(s.FIX_ANNOUNCED, evidence, version='1.2.4-r0')))

    def test_a_source_that_did_not_conclude_blocks_the_negative(self):
        for evidence in self.both_orders([denies('publico', at=T1), fails('outro')]):
            with self.subTest(order=[e['repository'] for e in evidence]):
                self.assertRefused(check(fix_document(s.FIX_NOT_ANNOUNCED, evidence)), 'fix_available.state',
                                   'só por leituras inconclusivas')
                self.assertValid(check(fix_document(s.INCONCLUSIVE, evidence)))

    def test_every_source_concluding_and_denying_is_the_negative(self):
        for evidence in self.both_orders([denies('publico', at=T1), denies('outro')]):
            with self.subTest(order=[e['repository'] for e in evidence]):
                self.assertValid(check(fix_document(s.FIX_NOT_ANNOUNCED, evidence)))

    def test_a_release_and_an_advisory_are_distinct_sources(self):
        evidence = [ev('upstream_release', 'released', at=T1, version='1.2.4'), denies('outro')]
        self.assertValid(check(fix_document(s.FIX_ANNOUNCED, evidence, version='1.2.4-r0')))
        evidence = [denies('publico', at=T1), ev('upstream_release', None, at=T2, status=503, failure='http_5xx',
                                                 version='1.2.4')]
        self.assertValid(check(fix_document(s.INCONCLUSIVE, evidence)))

    def test_two_release_pages_are_distinct_sources(self):
        evidence = [ev('upstream_release', 'released', at=T1, version='1.2.4',
                       source='https://exemplo.invalid/upstream/releases/1.2.4'),
                    ev('upstream_release', 'not_released', at=T2, version='1.2.5',
                       source='https://exemplo.invalid/upstream/releases/1.2.5')]
        self.assertValid(check(fix_document(s.FIX_ANNOUNCED, evidence)))
        self.assertRefused(check(fix_document(s.FIX_NOT_ANNOUNCED, evidence)), 'fix_available.state',
                           'a evidência sustenta CORRECAO_ANUNCIADA')


class SameSourceTest(Assertions):
    """Controls: within one source the latest concluded reading still decides."""

    def test_a_legitimate_update_of_the_same_source_decides(self):
        evidence = [announces('publico'), denies('publico')]
        for order in (evidence, list(reversed(evidence))):
            with self.subTest(first=order[0]['result']):
                self.assertValid(check(fix_document(s.FIX_NOT_ANNOUNCED, order)))
                self.assertRefused(check(fix_document(s.FIX_ANNOUNCED, order, version='1.2.4-r0')),
                                   'fix_available.state', 'a evidência sustenta CORRECAO_NAO_ANUNCIADA')

    def test_a_newer_version_from_the_same_source_is_an_update(self):
        evidence = [announces('publico'), announces('publico', at=T2, version='1.2.5-r0')]
        self.assertValid(check(fix_document(s.FIX_ANNOUNCED, evidence, version='1.2.5-r0')))
        self.assertRefused(check(fix_document(s.FIX_ANNOUNCED, evidence, version='1.2.4-r0')),
                           'fix_available.version', 'difere da última correção anunciada')

    def test_a_later_failure_of_the_same_source_keeps_its_concluded_reading(self):
        self.assertValid(check(fix_document(s.FIX_ANNOUNCED, [announces('publico'), fails('publico')],
                                            version='1.2.4-r0')))
        self.assertValid(check(fix_document(s.FIX_NOT_ANNOUNCED, [denies('publico', at=T1), fails('publico')])))

    def test_opposite_readings_of_one_source_at_the_same_instant_are_refused(self):
        evidence = [announces('publico', at=T2), denies('publico', at=T2)]
        self.assertRefused(check(fix_document(s.FIX_ANNOUNCED, evidence, version='1.2.4-r0')),
                           'fix_available.evidence', 'contraditórias no mesmo instante')

    def test_opposite_readings_of_two_sources_at_the_same_instant_are_an_announcement(self):
        evidence = [announces('publico', at=T2), denies('outro', at=T2)]
        self.assertValid(check(fix_document(s.FIX_ANNOUNCED, evidence, version='1.2.4-r0')))


class SourceIdentityTest(Assertions):
    """What makes two readings the same source: kind, source, repository and package; not the version."""

    def test_the_same_url_in_two_repositories_is_two_sources(self):
        evidence = [announces('publico', source=FEED), denies('outro', source=FEED)]
        self.assertValid(check(fix_document(s.FIX_ANNOUNCED, evidence, version='1.2.4-r0')))

    def test_two_urls_in_the_same_repository_are_two_sources(self):
        evidence = [announces('publico', source=FEED), denies('publico')]
        self.assertValid(check(fix_document(s.FIX_ANNOUNCED, evidence, version='1.2.4-r0')))

    def test_two_packages_in_the_same_feed_are_two_sources(self):
        evidence = [announces('publico'), denies('publico', package='pacote-b')]
        document = fix_document(s.FIX_ANNOUNCED, evidence, version='1.2.4-r0')
        unit(document)['packages'].append('pacote-b')
        self.assertValid(check(document))

    def test_sources_that_announce_different_versions_are_refused(self):
        evidence = [announces('publico'), announces('outro', at=T2, version='1.2.5-r0')]
        for version in ('1.2.4-r0', '1.2.5-r0'):
            with self.subTest(version=version):
                self.assertRefused(check(fix_document(s.FIX_ANNOUNCED, evidence, version=version)),
                                   'fix_available.version', 'as fontes que anunciam divergem')
        evidence = [announces('publico'), announces('outro', at=T2)]
        self.assertValid(check(fix_document(s.FIX_ANNOUNCED, evidence, version='1.2.4-r0')))


class AuthorizedRepositoryTest(Assertions):
    """Control: an unauthorized repository is recorded, never a source."""

    def test_an_unauthorized_announcement_does_not_count_against_an_authorized_negative(self):
        evidence = [announces('outro', at=T2), denies('publico', at=T1)]
        for order in (evidence, list(reversed(evidence))):
            with self.subTest(first=order[0]['repository']):
                result = check(fix_document(s.FIX_NOT_ANNOUNCED, order, authorize_other=False))
                self.assertValid(result)
                self.assertEqual([i['reason'] for i in result.units[0]['not_counted']],
                                 ['repositório não autorizado'])

    def test_an_unauthorized_failure_does_not_block_the_negative(self):
        result = check(fix_document(s.FIX_NOT_ANNOUNCED, [denies('publico', at=T1), fails('outro')],
                                    authorize_other=False))
        self.assertValid(result)


if __name__ == '__main__':
    unittest.main()
