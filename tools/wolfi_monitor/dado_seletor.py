"""The data the source selector (#216) uses to count the 72 hours of D21 (#215).

D21 (Owner, 2026-11-19), for DEV: the unit moves to its alternative route when a CRITICAL or HIGH
CVE has a fix at the vendor and none in Wolfi for more than 72 hours, or when Wolfi removes the
recipe. This module does not decide the move; it gives, per trigger, when the condition began and
how long it has held at an instant the caller informs. The instant never comes from a clock read at
import or inside this module.

Two triggers, never mixed:

- ``CORRECAO_SO_NO_FORNECEDOR``: the condition begins when the vendor published the fixed release
  (Wolfi cannot carry a fix before the vendor ships it). A vendor date without a time is the whole
  UTC day: the start lies in ``[date 00:00Z, date+1 00:00Z)``.
- ``RECEITA_REMOVIDA``: the condition begins at the commit that removed the recipe from
  ``wolfi-dev/os`` when it is known; otherwise the monitor's ``first_seen`` only bounds it from
  above (the removal happened at or before the first observation).

Each count is an interval of hours, ``[horas_min, horas_max]`` (``horas_max`` None when the start has
no lower bound), and ``prazo_72h`` is ``VENCIDO`` when even the shortest reading reaches 72 hours,
``NAO_VENCIDO`` when even the longest stays below, and ``INDETERMINADO`` otherwise. ``regra`` says
which D21 rule the trigger feeds: ``72h`` for the CVE, ``imediata`` for the recipe removal (the D21
text puts the 72 hours on the CVE case only; the hours are given for both, so a reading that also
waits 72 hours on a removal can use them). Pure: no I/O.
"""
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone

CORRECAO_SO_NO_FORNECEDOR, RECEITA_REMOVIDA = 'CORRECAO_SO_NO_FORNECEDOR', 'RECEITA_REMOVIDA'
VENCIDO, NAO_VENCIDO, INDETERMINADO = 'VENCIDO', 'NAO_VENCIDO', 'INDETERMINADO'
PRAZO = timedelta(hours=72)


@dataclass(frozen=True)
class Inicio:
    """When a condition began: no earlier than ``mais_cedo`` and no later than ``mais_tarde`` (None = open)."""

    mais_cedo: datetime | None
    mais_tarde: datetime | None
    base: str

    def __post_init__(self):
        for nome in ('mais_cedo', 'mais_tarde'):
            valor = getattr(self, nome)
            if valor is not None and (not isinstance(valor, datetime) or valor.utcoffset() != timedelta(0)):
                raise ValueError(f'{nome} deve ser um instante UTC')
        if self.mais_cedo is None and self.mais_tarde is None:
            raise ValueError('um início sem nenhum limite não é um início')
        if self.mais_cedo is not None and self.mais_tarde is not None and self.mais_cedo > self.mais_tarde:
            raise ValueError('mais_cedo depois de mais_tarde')


def instante(texto):
    """A UTC instant from ISO 8601 text with Z or +00:00; ValueError otherwise."""
    if not isinstance(texto, str):
        raise ValueError(f'instante não é texto: {texto!r}')
    valor = datetime.fromisoformat(texto[:-1] + '+00:00' if texto.endswith('Z') else texto)
    if valor.utcoffset() != timedelta(0):
        raise ValueError(f'instante sem UTC explícito: {texto}')
    return valor


def inicio_do_fornecedor(publicado, base):
    """The start of ``CORRECAO_SO_NO_FORNECEDOR`` from the vendor's date or instant of the fixed release."""
    if isinstance(publicado, str) and len(publicado) == 10:
        dia = date.fromisoformat(publicado)
        cedo = datetime(dia.year, dia.month, dia.day, tzinfo=timezone.utc)
        return Inicio(cedo, cedo + timedelta(days=1), f'{base} (dia {publicado}, sem hora)')
    momento = instante(publicado)
    return Inicio(momento, momento, base)


def inicio_da_remocao(commit_em=None, primeira_observacao=None):
    """The start of ``RECEITA_REMOVIDA``: the removal commit, or only an upper bound from the monitor."""
    if commit_em is not None:
        momento = instante(commit_em)
        return Inicio(momento, momento, 'commit de remoção da receita')
    if primeira_observacao is not None:
        return Inicio(None, instante(primeira_observacao), 'first_seen do monitor (limite superior)')
    raise ValueError('remoção de receita sem commit nem primeira observação')


def contagem(tipo, inicio, agora):
    """The hours the condition has held at ``agora`` (informed, aware UTC) and the 72-hour state."""
    if tipo not in (CORRECAO_SO_NO_FORNECEDOR, RECEITA_REMOVIDA):
        raise ValueError(f'gatilho desconhecido: {tipo}')
    if not isinstance(agora, datetime) or agora.utcoffset() != timedelta(0):
        raise ValueError('agora deve ser um instante UTC informado')
    if inicio.mais_cedo is not None and inicio.mais_cedo > agora:
        raise ValueError('início depois do instante informado')
    ultimo = min(inicio.mais_tarde, agora) if inicio.mais_tarde is not None else None
    horas_min = None if ultimo is None else (agora - ultimo) / timedelta(hours=1)
    horas_max = None if inicio.mais_cedo is None else (agora - inicio.mais_cedo) / timedelta(hours=1)
    limite = PRAZO / timedelta(hours=1)
    if horas_min is not None and horas_min >= limite:
        estado = VENCIDO
    elif horas_max is not None and horas_max < limite:
        estado = NAO_VENCIDO
    else:
        estado = INDETERMINADO
    return {'tipo': tipo, 'regra': '72h' if tipo == CORRECAO_SO_NO_FORNECEDOR else 'imediata',
            'inicio_mais_cedo': _iso(inicio.mais_cedo), 'inicio_mais_tarde': _iso(inicio.mais_tarde),
            'base': inicio.base, 'agora': _iso(agora),
            'horas_min': None if horas_min is None else round(horas_min, 3),
            'horas_max': None if horas_max is None else round(horas_max, 3),
            'prazo_72h': estado}


def _iso(valor):
    return None if valor is None else valor.isoformat().replace('+00:00', 'Z')
