"""#215: the data of the selector (#216) for the 72 hours of D21, counted from an informed instant."""
import datetime
import inspect
import unittest

from tools.wolfi_monitor import dado_seletor as ds

UTC = datetime.timezone.utc


def at(text):
    return ds.instante(text)


class VendorStartTest(unittest.TestCase):
    def test_a_date_without_time_is_the_whole_utc_day(self):
        inicio = ds.inicio_do_fornecedor('2026-11-10', 'release 10.0.15')
        self.assertEqual((inicio.mais_cedo, inicio.mais_tarde),
                         (at('2026-11-10T00:00:00Z'), at('2026-11-11T00:00:00Z')))

    def test_an_instant_is_exact(self):
        inicio = ds.inicio_do_fornecedor('2026-11-18T07:30:00Z', 'Adoptium')
        self.assertEqual(inicio.mais_cedo, inicio.mais_tarde)

    def test_real_dotnet_fix_of_2026_11_10_is_past_72_hours(self):
        c = ds.contagem(ds.CORRECAO_SO_NO_FORNECEDOR, ds.inicio_do_fornecedor('2026-11-10', 'x'),
                        at('2026-11-19T16:00:00Z'))
        self.assertEqual((c['prazo_72h'], c['horas_min'], c['horas_max'], c['regra']),
                         (ds.VENCIDO, 208.0, 232.0, '72h'))


class BoundaryTest(unittest.TestCase):
    def test_exactly_72_hours_is_past(self):
        inicio = ds.inicio_do_fornecedor('2026-11-16T16:00:00Z', 'x')
        self.assertEqual(ds.contagem(ds.CORRECAO_SO_NO_FORNECEDOR, inicio, at('2026-11-19T16:00:00Z'))['prazo_72h'],
                         ds.VENCIDO)
        self.assertEqual(ds.contagem(ds.CORRECAO_SO_NO_FORNECEDOR, inicio, at('2026-11-19T15:59:59Z'))['prazo_72h'],
                         ds.NAO_VENCIDO)

    def test_a_day_that_straddles_72_hours_is_undetermined(self):
        inicio = ds.inicio_do_fornecedor('2026-11-16', 'x')
        # the start may be 16/11 00:00Z itself, so at 19/11 00:00Z the longest reading is exactly 72 hours
        for agora, estado in (('2026-11-18T23:59:59Z', ds.NAO_VENCIDO), ('2026-11-19T00:00:00Z', ds.INDETERMINADO),
                              ('2026-11-19T12:00:00Z', ds.INDETERMINADO), ('2026-11-20T00:00:00Z', ds.VENCIDO)):
            with self.subTest(agora):
                self.assertEqual(ds.contagem(ds.CORRECAO_SO_NO_FORNECEDOR, inicio, at(agora))['prazo_72h'], estado)

    def test_end_of_the_day_after_agora_counts_zero_at_least(self):
        c = ds.contagem(ds.CORRECAO_SO_NO_FORNECEDOR, ds.inicio_do_fornecedor('2026-11-19', 'x'),
                        at('2026-11-19T06:00:00Z'))
        self.assertEqual((c['horas_min'], c['horas_max'], c['prazo_72h']), (0.0, 6.0, ds.NAO_VENCIDO))


class RemovalTest(unittest.TestCase):
    def test_removal_commit_is_exact_and_the_rule_is_immediate(self):
        c = ds.contagem(ds.RECEITA_REMOVIDA, ds.inicio_da_remocao('2026-11-12T17:49:30Z'), at('2026-11-19T16:00:00Z'))
        self.assertEqual((c['regra'], c['prazo_72h'], c['horas_min']), ('imediata', ds.VENCIDO, 166.175))

    def test_first_seen_bounds_the_start_only_from_above(self):
        inicio = ds.inicio_da_remocao(primeira_observacao='2026-11-19T10:39:10Z')
        c = ds.contagem(ds.RECEITA_REMOVIDA, inicio, at('2026-11-19T16:00:00Z'))
        self.assertIsNone(c['horas_max'])
        self.assertEqual(c['prazo_72h'], ds.INDETERMINADO)       # never NAO_VENCIDO: the removal may be older
        c = ds.contagem(ds.RECEITA_REMOVIDA, inicio, at('2026-11-22T10:39:10Z'))
        self.assertEqual(c['prazo_72h'], ds.VENCIDO)

    def test_removal_without_any_bound_is_refused(self):
        with self.assertRaises(ValueError):
            ds.inicio_da_remocao()


class InformedInstantTest(unittest.TestCase):
    def test_agora_must_be_an_aware_utc_instant(self):
        inicio = ds.inicio_do_fornecedor('2026-11-10', 'x')
        for agora in (datetime.datetime(2026, 11, 19, 16), datetime.datetime(2026, 11, 19, 16, tzinfo=
                      datetime.timezone(datetime.timedelta(hours=-3))), '2026-11-19T16:00:00Z'):
            with self.subTest(agora):
                with self.assertRaises(ValueError):
                    ds.contagem(ds.CORRECAO_SO_NO_FORNECEDOR, inicio, agora)

    def test_a_start_after_agora_is_refused(self):
        with self.assertRaises(ValueError):
            ds.contagem(ds.CORRECAO_SO_NO_FORNECEDOR, ds.inicio_do_fornecedor('2026-11-20T00:00:00Z', 'x'),
                        at('2026-11-19T00:00:00Z'))

    def test_unknown_trigger_and_invalid_start(self):
        with self.assertRaises(ValueError):
            ds.contagem('OUTRO', ds.inicio_do_fornecedor('2026-11-10', 'x'), at('2026-11-19T00:00:00Z'))
        for kwargs in ({'mais_cedo': None, 'mais_tarde': None},
                       {'mais_cedo': at('2026-11-02T00:00:00Z'), 'mais_tarde': at('2026-11-01T00:00:00Z')},
                       {'mais_cedo': datetime.datetime(2026, 11, 1), 'mais_tarde': None}):
            with self.subTest(kwargs):
                with self.assertRaises(ValueError):
                    ds.Inicio(base='x', **kwargs)
        for text in ('2026-11-19T00:00:00', '2026-11-19T00:00:00-03:00', None):
            with self.subTest(text):
                with self.assertRaises(ValueError):
                    ds.instante(text)

    def test_the_count_depends_only_on_the_informed_instant(self):
        inicio = ds.inicio_do_fornecedor('2026-11-10', 'x')
        primeiro = ds.contagem(ds.CORRECAO_SO_NO_FORNECEDOR, inicio, at('2026-11-12T00:00:00Z'))
        segundo = ds.contagem(ds.CORRECAO_SO_NO_FORNECEDOR, inicio, at('2026-11-12T00:00:00Z'))
        self.assertEqual(primeiro, segundo)
        self.assertEqual(primeiro['prazo_72h'], ds.NAO_VENCIDO)   # far from the real clock of the test run
        fonte = inspect.getsource(ds)
        for leitura in ('.now(', '.utcnow(', 'time.time(', 'date.today('):
            self.assertNotIn(leitura, fonte)



class RuleAndWindowTest(unittest.TestCase):
    """D21-R1: the rule comes from the severity (the caller gives it) and the window says what is proven."""

    AGORA = '2026-11-19T16:00:00Z'

    def test_the_default_rules_are_those_of_d21(self):
        dia = ds.inicio_do_fornecedor('2026-11-10', 'x')
        self.assertEqual(ds.contagem(ds.CORRECAO_SO_NO_FORNECEDOR, dia, at(self.AGORA))['regra'], '72h')
        self.assertEqual(ds.contagem(ds.RECEITA_REMOVIDA, ds.inicio_da_remocao('2026-11-12T17:49:30Z'),
                                     at(self.AGORA))['regra'], 'imediata')

    def test_the_given_rule_is_kept_and_does_not_change_the_hours(self):
        dia = ds.inicio_do_fornecedor('2026-11-10', 'x')
        imediata = ds.contagem(ds.CORRECAO_SO_NO_FORNECEDOR, dia, at(self.AGORA), 'imediata')
        lenta = ds.contagem(ds.CORRECAO_SO_NO_FORNECEDOR, dia, at(self.AGORA), '72h')
        self.assertEqual((imediata['regra'], imediata['janela']), ('imediata', ds.NAO_SE_APLICA))
        self.assertEqual((lenta['regra'], lenta['janela']), ('72h', ds.INICIADA))
        for chave in ('horas_min', 'horas_max', 'prazo_72h', 'inicio_mais_cedo', 'inicio_mais_tarde'):
            self.assertEqual(imediata[chave], lenta[chave])
        with self.assertRaises(ValueError):
            ds.contagem(ds.CORRECAO_SO_NO_FORNECEDOR, dia, at(self.AGORA), 'urgente')

    def test_window_states_by_what_the_start_proves(self):
        exato = ds.inicio_do_fornecedor('2026-11-18T07:30:00Z', 'x')
        so_limite = ds.inicio_da_remocao(primeira_observacao='2026-11-19T10:39:10Z')
        self.assertEqual(ds.contagem(ds.CORRECAO_SO_NO_FORNECEDOR, exato, at(self.AGORA))['janela'], ds.INICIADA)
        self.assertEqual(ds.contagem(ds.RECEITA_REMOVIDA, so_limite, at(self.AGORA), '72h')['janela'],
                         ds.LIMITE_SUPERIOR)
        self.assertEqual(ds.contagem(ds.RECEITA_REMOVIDA, so_limite, at(self.AGORA))['janela'], ds.NAO_SE_APLICA)

    def test_a_bound_with_microseconds_is_printed_in_whole_seconds_outside_the_interval(self):
        inicio = ds.Inicio(at('2026-11-19T10:39:10.618398Z'), at('2026-11-19T11:00:00.000001Z'), 'x')
        c = ds.contagem(ds.RECEITA_REMOVIDA, inicio, at(self.AGORA))
        self.assertEqual((c['inicio_mais_cedo'], c['inicio_mais_tarde']), ('2026-11-19T10:39:10Z',
                                                                          '2026-11-19T11:00:01Z'))
        cima = ds.contagem(ds.RECEITA_REMOVIDA, ds.inicio_da_remocao(primeira_observacao='2026-11-19T10:39:10.618398Z'),
                           at(self.AGORA))
        self.assertEqual((cima['inicio_mais_cedo'], cima['inicio_mais_tarde']), (None, '2026-11-19T10:39:11Z'))
        exato = ds.contagem(ds.RECEITA_REMOVIDA, ds.inicio_da_remocao('2026-11-12T17:49:30Z'), at(self.AGORA))
        self.assertEqual((exato['inicio_mais_cedo'], exato['inicio_mais_tarde']),
                         ('2026-11-12T17:49:30Z', '2026-11-12T17:49:30Z'))

    def test_without_a_start_nothing_is_invented(self):
        g = ds.sem_inicio(ds.CORRECAO_SO_NO_FORNECEDOR, 'release sem data', at(self.AGORA), '72h')
        self.assertEqual(g, {'tipo': ds.CORRECAO_SO_NO_FORNECEDOR, 'regra': '72h', 'inicio_mais_cedo': None,
                             'inicio_mais_tarde': None, 'base': 'release sem data', 'agora': self.AGORA,
                             'horas_min': None, 'horas_max': None, 'prazo_72h': ds.INDETERMINADO,
                             'janela': ds.NAO_INICIADA})
        imediata = ds.sem_inicio(ds.CORRECAO_SO_NO_FORNECEDOR, 'x', at(self.AGORA), 'imediata')
        self.assertEqual((imediata['janela'], imediata['prazo_72h']), (ds.NAO_SE_APLICA, ds.INDETERMINADO))
        self.assertEqual(ds.sem_inicio(ds.RECEITA_REMOVIDA, 'x', at(self.AGORA))['regra'], 'imediata')
        with self.assertRaises(ValueError):
            ds.sem_inicio('OUTRO', 'x', at(self.AGORA))
        with self.assertRaises(ValueError):
            ds.sem_inicio(ds.RECEITA_REMOVIDA, 'x', datetime.datetime(2026, 11, 19, 16))
        with self.assertRaises(ValueError):
            ds.sem_inicio(ds.RECEITA_REMOVIDA, 'x', at(self.AGORA), 'urgente')


if __name__ == '__main__':
    unittest.main()
