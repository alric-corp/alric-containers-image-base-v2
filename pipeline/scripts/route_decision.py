#!/usr/bin/env python3
"""The decision of the source selector (#216, D21 and D21-R1): move a unit to its alternative route, keep it or warn.

This module **decides and does not apply**. It writes nothing, reads no clock and starts no process: ``decide`` is a pure
function of what the caller gives it, and the instant of the window is already inside the count that
``tools/wolfi_monitor/dado_seletor.py`` (#215) made. It is not a second selector: the declaration that the build uses stays
``pipeline/route-origins.json``, read by ``route_select.py``, and a move is still the change of that declaration in a reviewed PR
(D42); the application, the gates by family and the proof of a real move are other cuts, each with its own reservation.

``decide(unidade, origem, achado, rota)`` answers ``TROCAR``, ``MANTER`` or ``AVISAR``, with a ``motivo`` (a stable code), the
``regra`` that led to it (``imediata`` or ``72h``, or None), and ``registrar`` (the condition must be recorded).

The rules, in this order:

1. A unit already on the alternative route is kept there: it never goes back to Wolfi by itself (D21).
2. No finding: keep. A version the vendor no longer supports: keep, the exit is by date and is not decided here.
3. Wolfi has an installable fix: keep, the image uses Wolfi.
4. No fix anywhere: keep the ``stable``, record the condition, and warn once it has lasted more than 30 days (``segundos_sem_correcao`` > 30 days in seconds, as the summary compares it) (the warning itself is
   emitted by another item).
5. A fix at the vendor and none in Wolfi, or the removal of the recipe by Wolfi, is a reason to move, by the severity of D21-R1:
   - a CRITICAL or HIGH CVE, and a removed recipe, at once (``imediata``);
   - a MEDIUM or LOW CVE only after the window of 72 hours is over (``VENCIDO``) and only when the window is ``INICIADA`` (the start
     has a proven lower bound). A window with no proof of its start, with only an upper bound (``LIMITE_SUPERIOR``) or still
     undetermined, keeps the unit: no start is invented. Only when that upper bound alone already proves the 72 h past
     (``VENCIDO``) is the answer ``AVISAR`` (never ``TROCAR``), so a proved deadline is not silent (#216/7460951538).
6. A reason to move moves the unit only to a route that is **ready and validated**. No route, or a route that is not validated,
   never replaces anything: the answer is ``AVISAR``. "Validated" is not inferred from the contract tests: it needs the explicit
   evidence of the CI job of D36 that the caller passes (``evidencia_validacao``), and no pending ``API_DIFF`` in the release
   folder of the route (``estado_da_rota`` reads it). An ``IMAGE_ENV`` declared there is a validated configuration when that
   evidence is present (#216/7453397427) and is pending without it; ``API_DIFF`` always blocks. Today no route has that
   evidence, so an existing route is still ``AVISAR``, never ``TROCAR``.

Anything the function does not recognise is a ``ValueError`` (the caller fails closed, as ``route_select.py`` does): an unknown
key, a severity that is not CRITICAL, HIGH, MEDIUM or LOW, a count of another trigger, an origin that is not ``wolfi`` or
``rota-alternativa``. The answer is the same for the same input (idempotent), and applying ``TROCAR`` makes the origin
``rota-alternativa``, for which the next answer is ``MANTER``.
"""
import importlib.util
import json
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import route_select  # noqa: E402  the reader of the declaration that the build uses: one reading, one validity


def _carregar(nome, caminho):
    """A module of the repository by file (read only), as ``cycle_necessity.py`` loads the reader of the monitor."""
    spec = importlib.util.spec_from_file_location(nome, caminho)
    modulo = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(modulo)
    return modulo


ds = _carregar('dado_seletor_lido', Path(__file__).resolve().parents[2] / 'tools' / 'wolfi_monitor' / 'dado_seletor.py')

TROCAR, MANTER, AVISAR = 'TROCAR', 'MANTER', 'AVISAR'
WOLFI, ROTA = 'wolfi', 'rota-alternativa'
ORIGENS = (WOLFI, ROTA)
CORRECAO_SO_NO_FORNECEDOR, RECEITA_REMOVIDA = 'CORRECAO_SO_NO_FORNECEDOR', 'RECEITA_REMOVIDA'
WOLFI_CORRIGIU, SEM_CORRECAO = 'WOLFI_CORRIGIU', 'SEM_CORRECAO'
GATILHOS = (CORRECAO_SO_NO_FORNECEDOR, RECEITA_REMOVIDA, WOLFI_CORRIGIU, SEM_CORRECAO)
IMEDIATA, JANELA = 'imediata', '72h'
IMEDIATAS = ('CRITICAL', 'HIGH')
EM_JANELA = ('MEDIUM', 'LOW')
SEVERIDADES = IMEDIATAS + EM_JANELA
VENCIDO = 'VENCIDO'
NAO_INICIADA = 'NAO_INICIADA'
AVISO_SEM_CORRECAO = 30 * 86400      # seconds: the producer of the summary compares the elapsed time, not whole days (D49)
PENDENCIAS = ('API_DIFF', 'IMAGE_ENV')
ACHADO_CHAVES = frozenset({'gatilho', 'severidade', 'contagem', 'segundos_sem_correcao', 'versao_sem_suporte'})
ROTA_CHAVES = frozenset({'existe', 'pendencias', 'evidencia_validacao'})
UNIDADE = re.compile(r'[a-z][a-z0-9]*(-[a-z0-9]+)?')
DECLARACAO_LIMITE = 64 * 1024


def _exigir(condicao, motivo):
    if not condicao:
        raise ValueError(motivo)


def _resposta(decisao, motivo, unidade, origem, regra=None, registrar=False, destino=None, detalhe=None):
    resposta = {'decisao': decisao, 'motivo': motivo, 'unidade': unidade, 'origem_atual': origem, 'origem_destino': destino,
                'regra': regra, 'registrar': registrar}
    if detalhe is not None:
        resposta['detalhe'] = detalhe
    return resposta


def _conferir_rota(rota):
    _exigir(isinstance(rota, dict) and set(rota) == ROTA_CHAVES, 'a rota tem de trazer existe, pendencias e evidencia_validacao')
    _exigir(type(rota['existe']) is bool and type(rota['evidencia_validacao']) is bool, 'existe e evidencia_validacao são booleanos')
    pendencias = rota['pendencias']
    _exigir(isinstance(pendencias, (list, tuple)) and all(item in PENDENCIAS for item in pendencias)
            and len(set(pendencias)) == len(pendencias), f'pendencias só pode ter {PENDENCIAS}, sem repetir')
    return rota


def _conferir_achado(achado):
    _exigir(isinstance(achado, dict) and set(achado) <= ACHADO_CHAVES and 'gatilho' in achado, 'achado fora do contrato')
    _exigir(achado['gatilho'] in GATILHOS, f'gatilho desconhecido: {achado["gatilho"]!r}')
    if 'versao_sem_suporte' in achado:
        _exigir(type(achado['versao_sem_suporte']) is bool, 'versao_sem_suporte é booleano')
    gatilho = achado['gatilho']
    if gatilho == CORRECAO_SO_NO_FORNECEDOR:
        _exigir(achado.get('severidade') in SEVERIDADES, f'severidade desconhecida: {achado.get("severidade")!r}')
    else:
        _exigir('severidade' not in achado or achado['severidade'] in SEVERIDADES, 'severidade desconhecida')
    if gatilho == SEM_CORRECAO:
        dias = achado.get('segundos_sem_correcao')
        _exigir(type(dias) is int and dias >= 0, 'sem correção exige segundos_sem_correcao inteiro, zero ou mais (o tempo decorrido, em segundos)')
    else:
        _exigir('segundos_sem_correcao' not in achado, 'segundos_sem_correcao é só do gatilho SEM_CORRECAO')
    contagem = achado.get('contagem')
    if contagem is not None:
        _exigir(isinstance(contagem, dict) and contagem.get('tipo') == gatilho and gatilho in (CORRECAO_SO_NO_FORNECEDOR, RECEITA_REMOVIDA),
                'a contagem é do mesmo gatilho (a de dado_seletor.py)')
        _conferir_contagem(contagem)
    return achado


CONTAGEM_CHAVES = frozenset({'tipo', 'regra', 'inicio_mais_cedo', 'inicio_mais_tarde', 'base', 'agora', 'horas_min', 'horas_max',
                             'prazo_72h', 'janela'})


def _conferir_contagem(contagem):
    """The count is the one ``dado_seletor.py`` makes from its own instants: it is made again from them and every field must agree
    (the hours up to the rounding of the count). The state of the window is never taken from the label alone, nor from rounded hours."""
    _exigir(set(contagem) == CONTAGEM_CHAVES, 'a contagem não tem os campos de dado_seletor.py')
    _exigir(isinstance(contagem['base'], str) and contagem['base'], 'a contagem não diz a base do início')
    try:
        agora = ds.instante(contagem['agora'])
        cedo = None if contagem['inicio_mais_cedo'] is None else ds.instante(contagem['inicio_mais_cedo'])
        tarde = None if contagem['inicio_mais_tarde'] is None else ds.instante(contagem['inicio_mais_tarde'])
        if cedo is None and tarde is None:
            esperada = ds.sem_inicio(contagem['tipo'], contagem['base'], agora, contagem['regra'])
        else:
            esperada = ds.contagem(contagem['tipo'], ds.Inicio(cedo, tarde, contagem['base']), agora, contagem['regra'])
    except (ValueError, TypeError) as erro:
        raise ValueError(f'a contagem não se refaz a partir dos seus instantes: {erro}') from None
    for campo in CONTAGEM_CHAVES - {'horas_min', 'horas_max'}:
        _exigir(contagem[campo] == esperada[campo], f'a contagem contradiz os seus instantes em {campo}')
    for campo in ('horas_min', 'horas_max'):
        dado, refeito = contagem[campo], esperada[campo]
        _exigir((dado is None) == (refeito is None) and (dado is None or (type(dado) in (int, float) and abs(dado - refeito) <= 0.002)),
                f'a contagem contradiz os seus instantes em {campo}')


def _trocar_ou_avisar(unidade, origem, regra, rota, motivo):
    if not rota['existe']:
        return _resposta(AVISAR, 'SEM_ROTA', unidade, origem, regra, True,
                         detalhe=f'a condição ({motivo}) pede a troca e a unidade não tem rota alternativa')
    # an IMAGE_ENV declared and proved by the D36 is a validated configuration (#216/7453397427); API_DIFF always blocks
    faltas = [nome for nome in rota['pendencias'] if not (nome == 'IMAGE_ENV' and rota['evidencia_validacao'])] \
        + ([] if rota['evidencia_validacao'] else ['EVIDENCIA_DA_D36'])
    if faltas:
        return _resposta(AVISAR, 'ROTA_NAO_VALIDADA', unidade, origem, regra, True,
                         detalhe=f'a condição ({motivo}) pede a troca; a rota não está validada: falta {", ".join(faltas)}')
    return _resposta(TROCAR, motivo, unidade, origem, regra, True, destino=ROTA)


def decide(unidade, origem, achado, rota):
    """TROCAR, MANTER or AVISAR for one unit (see the module docstring); ValueError for anything outside the contract."""
    _exigir(isinstance(unidade, str) and UNIDADE.fullmatch(unidade) is not None, 'unidade fora da forma')
    _exigir(origem in ORIGENS, f'origem desconhecida: {origem!r}')
    rota = _conferir_rota(rota)
    if achado is not None:
        achado = _conferir_achado(achado)
    if origem == ROTA:
        return _resposta(MANTER, 'JA_NA_ROTA', unidade, origem, detalhe='a unidade que trocou de origem não volta sozinha ao Wolfi')
    if achado is None:
        return _resposta(MANTER, 'SEM_ACHADO', unidade, origem)
    if achado.get('versao_sem_suporte'):
        return _resposta(MANTER, 'VERSAO_SEM_SUPORTE', unidade, origem, registrar=True,
                         detalhe='a versão sem suporte do fornecedor segue a saída por data, e não esta decisão')
    gatilho = achado['gatilho']
    if gatilho == WOLFI_CORRIGIU:
        return _resposta(MANTER, 'WOLFI_CORRIGIU', unidade, origem)
    if gatilho == SEM_CORRECAO:
        if achado['segundos_sem_correcao'] > AVISO_SEM_CORRECAO:   # the warning is after the 30 days, never at the 30th (D49)
            return _resposta(AVISAR, 'SEM_CORRECAO_ALEM_DE_30_DIAS', unidade, origem, registrar=True,
                             detalhe=f'sem correção em nenhuma origem há {achado["segundos_sem_correcao"] // 86400} dias; o stable fica')
        return _resposta(MANTER, 'SEM_CORRECAO', unidade, origem, registrar=True)
    if gatilho == RECEITA_REMOVIDA:
        return _trocar_ou_avisar(unidade, origem, IMEDIATA, rota, 'RECEITA_REMOVIDA')
    severidade = achado['severidade']
    if severidade in IMEDIATAS:
        return _trocar_ou_avisar(unidade, origem, IMEDIATA, rota, f'CORRECAO_SO_NO_FORNECEDOR_{severidade}')
    contagem = achado.get('contagem')
    if contagem is None:
        return _resposta(MANTER, 'JANELA_SEM_DADO', unidade, origem, JANELA, True,
                         detalhe='MEDIUM ou LOW sem a contagem da janela: nenhum início é inventado')
    _exigir(contagem['regra'] == JANELA, 'a contagem de um CVE MEDIUM ou LOW é da regra 72h')
    if contagem['janela'] == NAO_INICIADA:
        return _resposta(MANTER, 'JANELA_NAO_INICIADA', unidade, origem, JANELA, True,
                         detalhe='sem prova do instante em que a correção oficial ficou disponível')
    if contagem['janela'] != 'INICIADA' and contagem['prazo_72h'] == VENCIDO:
        # the latest possible start is 72 h or more in the past: the deadline is proved past, but the start is not proved, and
        # the INICIO of #216 asks for INICIADA to switch: so a warning, never a switch (OP 3 P3 1, #216/7460951538)
        return _resposta(AVISAR, 'PRAZO_VENCIDO_SEM_INICIO_COMPROVADO', unidade, origem, JANELA, True,
                         detalhe='o limite superior do início está a 72 h ou mais: o prazo venceu, mas só troca com a janela INICIADA')
    if contagem['janela'] != 'INICIADA':
        # only an upper bound of the start (LIMITE_SUPERIOR) is not the proof of the start that the INICIO of #216 asks for
        return _resposta(MANTER, 'JANELA_SEM_INICIO_COMPROVADO', unidade, origem, JANELA, True,
                         detalhe='MEDIUM ou LOW só troca com a janela INICIADA (início com limite inferior comprovado)')
    if contagem['prazo_72h'] == VENCIDO:
        return _trocar_ou_avisar(unidade, origem, JANELA, rota, f'CORRECAO_SO_NO_FORNECEDOR_{severidade}_72H')
    if contagem['prazo_72h'] == 'NAO_VENCIDO':
        return _resposta(MANTER, 'AGUARDANDO_72H', unidade, origem, JANELA, True)
    return _resposta(MANTER, 'JANELA_INDETERMINADA', unidade, origem, JANELA, True,
                     detalhe='o prazo de 72 h não está provado nem vencido nem em curso')


def origem_de(unidades, unidade):
    """The origin of ``unidade`` in the declaration read by ``ler_declaracao`` (``route_select.parse_declaration``): a unit that the
    declaration does not name is ``wolfi`` (the rule of ``route_select.py``). An entry that is not valid never gets here: it is refused
    by the reader, which is the one of the build."""
    _exigir(isinstance(unidades, dict), 'declaração de origens fora do contrato')
    _exigir(isinstance(unidade, str) and UNIDADE.fullmatch(unidade) is not None, 'unidade fora da forma')
    entrada = unidades.get(unidade)
    if entrada is None:
        return WOLFI
    _exigir(isinstance(entrada, tuple) and len(entrada) == 2 and entrada[0] in ORIGENS, 'origem da unidade fora do contrato')
    return entrada[0]


def ler_declaracao(caminho):
    """The declaration file read (read only) by the reader that the build uses, ``route_select.load_declaration``: the same size limit,
    strict JSON (no duplicate key), the same entries. ``{unit: (origin, packages)}``; ValueError when it is not valid."""
    return route_select.load_declaration(Path(caminho))


def _receita(raiz, unidade):
    """The recipe of the route of ``unidade`` (``image-base-<family>-<version>.yaml``): a route without its recipe is not a route."""
    partes = re.fullmatch(r'([a-z]+)(\d+(?:-\d+)*)', unidade)
    if partes is None:
        return False
    receita = Path(raiz) / 'pipeline' / 'melange' / f'image-base-{partes[1]}-{partes[2]}.yaml'
    return receita.is_file() and not receita.is_symlink()


def _arquivo_com_dados(caminho):
    return caminho.is_file() and not caminho.is_symlink() and caminho.stat().st_size > 0


def _tem_pins(pasta):
    """The two layouts of D36: ``PINS`` in the root of the release folder (Go, Java) or in a ``v*`` folder (Node, Python)."""
    if _arquivo_com_dados(pasta / 'PINS'):
        return True
    return any(item.is_dir() and not item.is_symlink() and item.name.startswith('v') and _arquivo_com_dados(item / 'PINS')
               for item in pasta.iterdir())


def estado_da_rota(raiz, unidade, evidencia_validacao=False):
    """The ``rota`` input read from the release folder of ``unidade`` (read only).

    ``existe``: the folder holds a release with its ``PINS``. ``pendencias``: ``API_DIFF`` and ``IMAGE_ENV`` of the folder that
    carry at least one line of data (a comment-only file declares nothing). ``evidencia_validacao`` is not read from any file:
    it is what the caller got from the CI job of D36, and it is False unless the caller says otherwise."""
    _exigir(isinstance(unidade, str) and UNIDADE.fullmatch(unidade) is not None, 'unidade fora da forma')
    _exigir(type(evidencia_validacao) is bool, 'evidencia_validacao é booleano')
    pasta = Path(raiz) / 'pipeline' / 'release' / unidade
    existe = pasta.is_dir() and not pasta.is_symlink() and _receita(raiz, unidade) and _tem_pins(pasta)
    pendencias = []
    if existe:
        for nome in PENDENCIAS:
            arquivo = pasta / nome
            if arquivo.is_file() and not arquivo.is_symlink():
                texto = arquivo.read_text(encoding='utf-8')
                if any(linha.strip() and not linha.lstrip().startswith('#') for linha in texto.splitlines()):
                    pendencias.append(nome)
    return {'existe': existe, 'pendencias': tuple(pendencias), 'evidencia_validacao': evidencia_validacao}
