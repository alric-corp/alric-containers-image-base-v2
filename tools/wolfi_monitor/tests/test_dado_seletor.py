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


if __name__ == '__main__':
    unittest.main()
