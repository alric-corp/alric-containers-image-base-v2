"""The edges the request lists: review_by, architectures, authorized channel, inconclusive
readings, time, announced versus installable, and the rule chosen in each case."""
import datetime
import unittest

from tools.catalog_support import schema as s
from tools.catalog_support.tests import (REFERENCE, add_other_repository, arch, channel, ev, load, no_fix, pkg,
                                         steps, unit)
from tools.catalog_support.validate import validate_document


def check(document, reference=REFERENCE):
    return validate_document(document, reference)


class Assertions(unittest.TestCase):
    def assertValid(self, result):
        self.assertEqual(result.problems, (), result.problems)

    def assertRefused(self, result, path_end, fragment):
        self.assertTrue(any(p.path.endswith(path_end) and fragment in p.message for p in result.problems),
                        f'esperado {path_end!r} com {fragment!r}; obtido {result.problems}')


class ReviewByTest(Assertions):
    """Rule: expired means ``due`` before the reference date; the due day itself is still on time."""

    def set_review(self, due, decision=None):
        document = load()
        unit(document)['review_by']['due'] = due
        unit(document)['review_decision'] = decision
        return document

    def decision(self, recorded_on):
        return {'by': 'Dono Exemplo', 'recorded_on': recorded_on, 'reference': 'registro sintético',
                'summary': 'decisão sintética'}

    def test_expired_without_decision_is_refused(self):
        result = check(self.set_review('2026-11-09'))
        self.assertRefused(result, '.review_by.due', 'review_by vencido em 2026-11-09 sem decisão')

    def test_due_on_the_reference_day_is_not_expired(self):
        result = check(self.set_review(REFERENCE.isoformat()))
        self.assertValid(result)
        self.assertFalse(result.units[0]['review_by']['expired'])

    def test_one_day_later_the_same_record_is_refused(self):
        result = check(self.set_review(REFERENCE.isoformat()), REFERENCE + datetime.timedelta(days=1))
        self.assertRefused(result, '.review_by.due', 'sem decisão')

    def test_expired_with_decision_recorded_on_the_due_day_or_later_is_valid(self):
        for recorded in ('2026-11-01', '2026-11-05', REFERENCE.isoformat()):
            with self.subTest(recorded=recorded):
                result = check(self.set_review('2026-11-01', self.decision(recorded)))
                self.assertValid(result)
                self.assertEqual(result.units[0]['review_by'], {
                    'owner': 'Dono Exemplo', 'due': '2026-11-01', 'expired': True, 'decision_recorded': True})

    def test_decision_before_the_due_date_does_not_cover_the_expiry(self):
        result = check(self.set_review('2026-11-01', self.decision('2026-10-31')))
        self.assertRefused(result, '.review_decision.recorded_on', 'não cobre o vencimento')

    def test_decision_after_the_reference_date_is_refused(self):
        result = check(self.set_review('2026-11-01', self.decision('2026-11-11')))
        self.assertRefused(result, '.review_decision.recorded_on', 'depois da data de referência')

    def test_decision_fields_are_required(self):
        for field in ('by', 'reference', 'summary'):
            with self.subTest(field=field):
                decision = self.decision('2026-11-02')
                decision[field] = ' '
                self.assertRefused(check(self.set_review('2026-11-01', decision)), f'.review_decision.{field}',
                                   'texto não vazio')

    def test_owner_is_required_and_nominal(self):
        for owner in ('', '  ', ' Dono', None, 7):
            with self.subTest(owner=owner):
                document = load()
                unit(document)['review_by']['owner'] = owner
                self.assertRefused(check(document), '.review_by.owner', 'dono nominal')


class ArchitectureTest(Assertions):
    """Rule: the unit is installable only when every required architecture is."""

    def test_evidence_on_one_architecture_only_is_not_installable_for_the_unit(self):
        document = load()
        arch(document, 'aarch64').update(state=s.NO_EVIDENCE, evidence=[])
        result = check(document)
        self.assertRefused(result, 'fix_installable.state', 'a composição das arquiteturas dá SEM_EVIDENCIA')

    def test_the_same_record_is_valid_when_it_declares_the_absence(self):
        document = load()
        arch(document, 'aarch64').update(state=s.NO_EVIDENCE, evidence=[])
        channel(document, s.FIX_INSTALLABLE)['state'] = s.NO_EVIDENCE
        result = check(document)
        self.assertValid(result)
        self.assertEqual(result.units[0]['fix_installable_by_architecture'],
                         {'aarch64': s.NO_EVIDENCE, 'x86_64': s.INSTALLABLE})

    def test_installable_on_one_architecture_and_not_on_the_other_is_not_installable(self):
        document = load()
        arch(document, 'aarch64').update(state=s.NOT_INSTALLABLE, evidence=[
            pkg('download', 'not_found', 'aarch64', status=404)])
        self.assertRefused(check(document), 'fix_installable.state', 'dá NAO_INSTALAVEL')
        channel(document, s.FIX_INSTALLABLE)['state'] = s.NOT_INSTALLABLE
        self.assertValid(check(document))

    def test_installable_on_one_architecture_and_inconclusive_on_the_other(self):
        document = load()
        arch(document, 'aarch64').update(state=s.INCONCLUSIVE, evidence=[
            pkg('download', None, 'aarch64', status=503, failure='http_5xx')])
        channel(document, s.FIX_INSTALLABLE)['state'] = s.INCONCLUSIVE
        self.assertValid(check(document))

    def test_a_missing_architecture_is_a_missing_field(self):
        document = load()
        del channel(document, s.FIX_INSTALLABLE)['architectures']['aarch64']
        self.assertRefused(check(document), 'architectures.aarch64', 'campo ausente')

    def test_an_extra_architecture_is_refused(self):
        document = load()
        channel(document, s.FIX_INSTALLABLE)['architectures']['riscv64'] = {'state': s.NO_EVIDENCE, 'evidence': []}
        self.assertRefused(check(document), 'architectures.riscv64', 'campo não previsto')

    def test_every_package_is_needed_on_each_architecture(self):
        document = load()
        unit(document)['packages'] = ['pacote-a', 'pacote-a-dev']
        result = check(document)
        self.assertRefused(result, 'architectures.aarch64.state', 'sem evidência')
        for name in s.ARCHITECTURES:
            arch(document, name)['evidence'] += steps(name, package='pacote-a-dev', at='2026-10-28T17:40')
        self.assertValid(check(document))
        arch(document, 'x86_64')['evidence'].append(
            pkg('install', 'not_installed', 'x86_64', 'pacote-a-dev', at='2026-10-28T17:50:00Z'))
        self.assertRefused(check(document), 'architectures.x86_64.state', 'sustenta NAO_INSTALAVEL')


class AuthorizedChannelTest(Assertions):
    """Rule: evidence from a declared but not authorized repository is recorded and never counts."""

    def other_only(self, document):
        add_other_repository(document)
        for name in s.ARCHITECTURES:
            arch(document, name)['evidence'] = steps(name, repository='outro')
        return document

    def test_installable_only_in_an_unauthorized_repository_does_not_count(self):
        result = check(self.other_only(load()))
        self.assertRefused(result, 'architectures.aarch64.state', 'sem evidência')
        self.assertRefused(result, 'architectures.x86_64.state', 'sem evidência')

    def test_the_same_evidence_with_the_absence_declared_is_valid_and_reported(self):
        document = self.other_only(load())
        channel(document, s.FIX_INSTALLABLE)['state'] = s.NO_EVIDENCE
        for name in s.ARCHITECTURES:
            arch(document, name)['state'] = s.NO_EVIDENCE
        result = check(document)
        self.assertValid(result)
        self.assertEqual({i['reason'] for i in result.units[0]['not_counted']}, {'repositório não autorizado'})
        self.assertEqual(len(result.units[0]['not_counted']), 6)

    def test_authorizing_the_repository_makes_it_count(self):
        # One authorized repository: with both authorized, fix_installable is accepted only empty
        # (README §5.2), and test_guarda refuses this same document with 'publico' kept.
        document = self.other_only(load())
        unit(document)['authorized_repositories'] = ['outro']
        self.assertValid(check(document))

    def test_an_announcement_from_an_unauthorized_repository_does_not_count(self):
        document = load()
        add_other_repository(document)
        channel(document, s.FIX_AVAILABLE)['evidence'] = [pkg('advisory', 'announces', repository='outro')]
        self.assertRefused(check(document), 'fix_available.state', 'sem evidência')

    def test_an_undeclared_repository_is_refused(self):
        document = load()
        arch(document, 'x86_64')['evidence'][0]['repository'] = 'desconhecido'
        self.assertRefused(check(document), '.repository', 'não declarado')
        document = load()
        unit(document)['authorized_repositories'] = ['desconhecido']
        self.assertRefused(check(document), '.authorized_repositories[0]', 'não declarado')

    def test_repository_dns_host_ignores_case_for_index_and_download(self):
        document = load()
        document['repositories']['publico']['url'] = 'https://Exemplo.Invalid/os'
        for entry in arch(document, 'aarch64')['evidence']:
            if entry['kind'] in ('index', 'download'):
                entry['source'] = entry['source'].replace('exemplo.invalid', 'EXEMPLO.INVALID')
        self.assertValid(check(document))

    def test_dns_case_folding_preserves_other_repository_url_boundaries(self):
        for source in ('https://outro.invalid/os/index', 'https://EXEMPLO.INVALID:443/os/index',
                       'https://EXEMPLO.INVALID/OS/index', 'https://EXEMPLO.INVALID/osx/index',
                       'HTTPS://EXEMPLO.INVALID/os/index'):
            with self.subTest(source=source):
                document = load()
                arch(document, 'aarch64')['evidence'][0]['source'] = source
                self.assertRefused(check(document), '.source', 'não está sob o repositório')

    def test_a_url_outside_the_declared_repository_is_refused(self):
        document = load()
        arch(document, 'x86_64')['evidence'][1]['source'] = 'https://exemplo.invalid/outra-distribuicao/main/x'
        self.assertRefused(check(document), '.source', 'não está sob o repositório')
        document = load()
        arch(document, 'x86_64')['evidence'][1]['source'] = 'https://exemplo.invalid/osx/x86_64/pacote-a.apk'
        self.assertRefused(check(document), '.source', 'não está sob o repositório')


class InconclusiveReadingTest(Assertions):
    """Rule: a failed reading never sustains a conclusive state, positive or negative."""

    def failed(self, failure, status):
        document = load()
        for name in s.ARCHITECTURES:
            arch(document, name).update(state=s.NOT_INSTALLABLE, evidence=[
                pkg('download', None, name, status=status, failure=failure)])
        channel(document, s.FIX_INSTALLABLE)['state'] = s.NOT_INSTALLABLE
        return document

    STATUSES = {'dns': None, 'tls': None, 'timeout': None, 'http_429': 429, 'http_5xx': 503,
                'access_denied': 403, 'unreadable': 200}

    def test_every_failure_is_inconclusive_never_not_installable(self):
        self.assertEqual(set(self.STATUSES), set(s.FAILURES))
        for failure, status in self.STATUSES.items():
            with self.subTest(failure=failure):
                document = self.failed(failure, status)
                self.assertRefused(check(document), 'architectures.aarch64.state', 'só por leituras inconclusivas')
                channel(document, s.FIX_INSTALLABLE)['state'] = s.INCONCLUSIVE
                for name in s.ARCHITECTURES:
                    arch(document, name)['state'] = s.INCONCLUSIVE
                self.assertValid(check(document))

    def test_a_later_failure_does_not_undo_an_earlier_conclusive_reading(self):
        document = load()
        arch(document, 'x86_64')['evidence'].append(
            pkg('download', None, 'x86_64', status=None, failure='timeout', at='2026-10-29T10:00:00Z'))
        self.assertValid(check(document))

    def test_a_5xx_recorded_as_not_found_is_refused(self):
        document = load()
        arch(document, 'x86_64')['evidence'][1].update(result='not_found', http_status=503)
        self.assertRefused(check(document), '.http_status', 'status 503 não conclui uma leitura')

    def test_status_and_failure_must_agree(self):
        cases = [('http_429', 503, 'exige status 429'), ('http_5xx', 429, 'exige status de 500 a 599'),
                 ('access_denied', 404, 'exige status 401, 403'), ('unreadable', 404, 'exige status 2xx'),
                 ('dns', 200, 'o status é null')]
        for failure, status, fragment in cases:
            with self.subTest(failure=failure):
                document = load()
                arch(document, 'x86_64')['evidence'][1].update(result=None, failure=failure, http_status=status)
                if failure == 'dns':
                    arch(document, 'x86_64')['evidence'][1]['sha256'] = None
                self.assertRefused(check(document), '.http_status', fragment)

    def test_401_403_and_redirects_do_not_conclude(self):
        for status in (301, 401, 403, 429, 500):
            with self.subTest(status=status):
                document = load()
                arch(document, 'x86_64')['evidence'][1]['http_status'] = status
                self.assertRefused(check(document), '.http_status', 'não conclui')

    def test_404_and_410_only_sustain_the_negative_result(self):
        for status in (404, 410):
            with self.subTest(status=status):
                document = load()
                arch(document, 'x86_64')['evidence'][1]['http_status'] = status
                self.assertRefused(check(document), '.http_status', 'só sustenta o resultado not_found')

    def test_sha256_follows_the_response(self):
        document = load()
        arch(document, 'x86_64')['evidence'][1]['sha256'] = None
        self.assertRefused(check(document), '.sha256', 'exige o SHA-256')
        document = load()
        arch(document, 'x86_64')['evidence'][1].update(result=None, failure='timeout', http_status=None)
        self.assertRefused(check(document), '.sha256', 'não teve resposta')
        document = load()
        arch(document, 'x86_64')['evidence'][1].update(result=None, failure='http_5xx', http_status=502,
                                                       sha256=None)
        self.assertRefused(check(document), '.sha256', 'exige o SHA-256')
        for bad in ('ABC', 'a' * 63, 'A' * 64, 'g' * 64, 7):
            with self.subTest(sha=bad):
                document = load()
                arch(document, 'x86_64')['evidence'][1]['sha256'] = bad
                self.assertRefused(check(document), '.sha256', 'SHA-256 inválido')

    def test_result_and_failure_are_exclusive(self):
        document = load()
        arch(document, 'x86_64')['evidence'][1].update(result=None)
        self.assertRefused(check(document), '.result', 'precisa de resultado')
        document = load()
        arch(document, 'x86_64')['evidence'][1].update(failure='http_5xx', http_status=503)
        self.assertRefused(check(document), '.result', 'leitura com falha não tem resultado')


class TimeTest(Assertions):
    """Rule: the reference date is a UTC day; a reading on that day is not posterior to it."""

    def test_reading_after_the_reference_date_is_refused(self):
        document = load()
        arch(document, 'x86_64')['evidence'][0]['read_at'] = '2026-11-11T00:00:00Z'
        self.assertRefused(check(document), '.read_at', 'posterior à data de referência 2026-11-10')

    def test_reading_at_the_last_second_of_the_reference_day_is_accepted(self):
        document = load()
        arch(document, 'x86_64')['evidence'][0]['read_at'] = '2026-11-10T23:59:59Z'
        self.assertValid(check(document))

    def test_the_latest_conclusive_reading_decides(self):
        document = load()
        arch(document, 'x86_64')['evidence'].append(
            pkg('download', 'not_found', 'x86_64', status=404, at='2026-10-30T09:00:00Z'))
        self.assertRefused(check(document), 'architectures.x86_64.state', 'sustenta NAO_INSTALAVEL')
        arch(document, 'x86_64')['evidence'].append(
            pkg('download', 'downloaded', 'x86_64', at='2026-10-31T09:00:00Z'))
        self.assertValid(check(document))

    def test_index_withdrawn_after_the_download_wins(self):
        document = load()
        arch(document, 'x86_64')['evidence'].append(
            pkg('index', 'not_listed', 'x86_64', at='2026-10-28T18:00:00Z'))
        self.assertRefused(check(document), 'architectures.x86_64.state', 'sustenta NAO_INSTALAVEL')

    def test_contradictory_readings_at_the_same_instant_are_refused(self):
        document = load()
        first = arch(document, 'x86_64')['evidence'][1]
        arch(document, 'x86_64')['evidence'].append(
            pkg('download', 'not_found', 'x86_64', status=404, at=first['read_at']))
        self.assertRefused(check(document), 'architectures.x86_64.evidence', 'contraditórias no mesmo instante')

    def test_the_result_does_not_depend_on_the_order_of_the_list(self):
        document = load('valido.json')
        reversed_document = load('valido.json')
        for record in reversed_document['units']:
            for name, value in record['channels'].items():
                if 'evidence' in value:
                    value['evidence'].reverse()
            for entry in record['channels']['fix_installable']['architectures'].values():
                entry['evidence'].reverse()
        self.assertEqual([u['states'] for u in check(document).units],
                         [u['states'] for u in check(reversed_document).units])


class AnnouncedIsNotInstallableTest(Assertions):
    """Rule: an announcement never makes a fix installable; installation needs the three steps."""

    def test_announced_with_only_the_index_is_not_installable(self):
        document = load()
        for name in s.ARCHITECTURES:
            arch(document, name)['evidence'] = [pkg('index', 'listed', name)]
        self.assertRefused(check(document), 'architectures.aarch64.state', 'sem evidência')

    def test_each_step_is_needed(self):
        for missing in ('index', 'download', 'install'):
            with self.subTest(missing=missing):
                document = load()
                for name in s.ARCHITECTURES:
                    arch(document, name)['evidence'] = [e for e in steps(name) if e['kind'] != missing]
                self.assertRefused(check(document), 'architectures.x86_64.state', 'sem evidência')

    def test_an_advisory_is_not_accepted_as_installation_evidence(self):
        document = load()
        arch(document, 'x86_64')['evidence'].append(pkg('advisory', 'announces'))
        self.assertRefused(check(document), '.kind', "'advisory' não é aceito em fix_installable")

    def test_another_version_installable_does_not_count(self):
        document = load()
        for name in s.ARCHITECTURES:
            arch(document, name)['evidence'] = steps(name, version='1.2.2-r1')
        result = check(document)
        self.assertRefused(result, 'architectures.x86_64.state', 'sem evidência')

    def test_without_a_target_version_nothing_counts_for_installation(self):
        document = load()
        channel(document, s.FIX_AVAILABLE).update(version=None, evidence=[
            ev('upstream_release', 'released', version='1.2.4')])
        self.assertRefused(check(document), 'architectures.x86_64.state', 'sem evidência')
        installable = channel(document, s.FIX_INSTALLABLE)
        installable['state'] = s.NO_EVIDENCE
        for name in s.ARCHITECTURES:
            arch(document, name)['state'] = s.NO_EVIDENCE
        result = check(document)
        self.assertValid(result)
        self.assertEqual(result.units[0]['states'][s.FIX_AVAILABLE], s.FIX_ANNOUNCED)

    def test_target_version_only_with_an_announced_fix(self):
        document = load()
        no_fix(document)
        channel(document, s.FIX_AVAILABLE)['version'] = '1.2.4-r0'
        self.assertRefused(check(document), 'fix_available.version', 'só existe com CORRECAO_ANUNCIADA')

    def test_target_version_must_match_the_latest_announcement(self):
        document = load()
        channel(document, s.FIX_AVAILABLE)['evidence'].append(
            pkg('advisory', 'announces', version='1.2.5-r0', at='2026-10-29T08:00:00Z'))
        self.assertRefused(check(document), 'fix_available.version', "difere da última correção anunciada")

    def test_an_authorized_announcement_fixes_the_target_version(self):
        document = load()
        no_fix(document)
        channel(document, s.FIX_AVAILABLE).update(state=s.FIX_ANNOUNCED, evidence=[pkg('advisory', 'announces')])
        self.assertRefused(check(document), 'fix_available.version', 'difere da última correção anunciada')
        channel(document, s.FIX_AVAILABLE)['version'] = '1.2.4-r0'
        self.assertValid(check(document))

    def test_one_source_announcing_is_enough_and_a_negative_needs_every_source(self):
        document = load()
        channel(document, s.FIX_AVAILABLE)['evidence'] = [
            ev('upstream_release', 'released', version='1.2.4'),
            pkg('advisory', None, status=None, failure='timeout')]
        self.assertValid(check(document))
        no_fix(document)
        channel(document, s.FIX_AVAILABLE).update(state=s.FIX_NOT_ANNOUNCED, evidence=[
            pkg('advisory', 'does_not_announce'),
            ev('upstream_release', None, status=None, failure='dns', version='1.2.4')])
        self.assertRefused(check(document), 'fix_available.state', 'só por leituras inconclusivas')
        channel(document, s.FIX_AVAILABLE)['evidence'][1] = ev('upstream_release', 'not_released', version='1.2.4')
        self.assertValid(check(document))


class PublicChannelTest(Assertions):
    """Rule: only the recipe decides the public channel; index and notice are complementary."""

    def withdrawn(self, evidence):
        document = load()
        channel(document, s.PUBLIC_CHANNEL).update(state=s.CHANNEL_WITHDRAWN, evidence=evidence)
        return document

    def test_an_isolated_404_on_the_index_is_not_a_withdrawal(self):
        result = check(self.withdrawn([pkg('index', 'not_listed', status=200)]))
        self.assertRefused(result, 'wolfi_public_channel.state', 'sem evidência')

    def test_a_notice_alone_is_not_a_withdrawal(self):
        self.assertRefused(check(self.withdrawn([ev('notice', 'published')])), 'wolfi_public_channel.state',
                           'sem evidência')

    def test_the_absent_recipe_is_a_withdrawal(self):
        result = check(self.withdrawn([ev('recipe', 'absent', status=404), ev('notice', 'published')]))
        self.assertValid(result)
        self.assertEqual([i['reason'] for i in result.units[0]['not_counted']],
                         ['tipo complementar: não decide o canal'])


class UpstreamEndTest(Assertions):
    """Rule: ``declared_end`` is the last supported day, inclusive."""

    def set_upstream(self, state, end):
        document = load()
        result = 'maintained' if state == s.UPSTREAM_MAINTAINED else 'ended'
        channel(document, s.UPSTREAM_SUPPORT).update(state=state, declared_end=end,
                                                     evidence=[ev('upstream_policy', result)])
        return document

    def test_maintained_until_the_end_day_inclusive(self):
        self.assertValid(check(self.set_upstream(s.UPSTREAM_MAINTAINED, REFERENCE.isoformat())))
        self.assertRefused(check(self.set_upstream(s.UPSTREAM_MAINTAINED, '2026-11-09')), '.declared_end',
                           'já passou')

    def test_ended_only_after_the_end_day(self):
        self.assertValid(check(self.set_upstream(s.UPSTREAM_ENDED, '2026-11-09')))
        self.assertRefused(check(self.set_upstream(s.UPSTREAM_ENDED, REFERENCE.isoformat())), '.declared_end',
                           'ainda não passou')

    def test_no_declared_end_is_accepted_for_both(self):
        for state in (s.UPSTREAM_MAINTAINED, s.UPSTREAM_ENDED):
            with self.subTest(state=state):
                self.assertValid(check(self.set_upstream(state, None)))


if __name__ == '__main__':
    unittest.main()
