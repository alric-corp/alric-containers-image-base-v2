#!/usr/bin/env python3
"""Ponto de entrada único dos gates de rota: a origem do runtime por unidade (#216, D42).

Cada unidade declara a origem do runtime, ``wolfi`` ou ``rota-alternativa``, e, na rota, os nomes dos
pacotes da Factory que a servem. Unidade ausente da declaração é ``wolfi``. Antes de chamar qualquer gate,
a declaração é conferida contra as receitas do repositório: os pacotes das receitas apko de cada membro
que o melange da Factory constrói (``pipeline/melange/*.yaml``). Assim um gate nunca é pulado por uma
declaração que esqueceu a rota, e a troca de rota é a mudança de uma declaração num PR, conferida.

Os gates de hoje são chamados com os mesmos argumentos que o workflow usa, na mesma ordem, e o primeiro
exit diferente de zero encerra (como o ``set -e`` do passo):

- ``build``: ``node_gate.py build`` (relatórios em ``node-source``) e ``dotnet_gate.py build``
  (``dotnet-source``, com a revisão autorizada);
- ``scan``: ``node_gate.py scan`` (``node-complement``, com a revisão autorizada).

O gate é escolhido pelo pacote da rota, não por uma lista de unidades; a generalização dos gates é de outro
item. Falha fechada, com exit 2 e sem chamar gate: declaração ilegível ou fora do contrato, origem
desconhecida, membro sem receita, unidade incompleta, declaração que diverge das receitas, pacote de rota
sem gate. ``plan`` só classifica e imprime. A decisão fica em ``<reports-root>/route-select/decision.json``.
"""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys

# The path as invoked, without resolving symlinks: the gates get the same script path the workflow writes.
HERE = Path(os.path.abspath(__file__)).parent
PIPELINE = HERE.parent
WOLFI, ROTA = 'wolfi', 'rota-alternativa'
ORIGINS = (WOLFI, ROTA)
DEV_SUFFIX = '-dev'
DECLARATION_LIMIT = 64 * 1024
# The gates of today, keyed by the route packages they check, in the order the workflow runs them.
GATES = (
    ('node', 'node_gate.py', frozenset({'image-base-nodejs-22', 'image-base-nodejs-24'})),
    ('dotnet', 'dotnet_gate.py', frozenset({'factory-aspnet-10', 'factory-dotnet-10-sdk'})),
)
# Per operation: the reports folder of each gate and whether it gets the authorized revision.
CALLS = {
    'build': {'node': ('node-source', False), 'dotnet': ('dotnet-source', True)},
    'scan': {'node': ('node-complement', True)},
}
EXIT_REFUSED = 2


class Refused(ValueError):
    """The selection cannot be trusted; no gate runs."""


def strict_json(raw):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise Refused(f'declaração com chave duplicada: {key}')
            result[key] = value
        return result
    def constant(value):
        raise Refused(f'declaração com constante não finita: {value}')
    try:
        return json.loads(raw.decode('utf-8'), object_pairs_hook=unique, parse_constant=constant)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise Refused(f'declaração ilegível: {exc}') from exc


def read_declaration(path):
    """The bytes of the declaration file: a regular file, not a link, within the limit; Refused otherwise."""
    if path.is_symlink() or not path.is_file():
        raise Refused('declaração de origem ausente ou não regular')
    with path.open('rb') as stream:
        raw = stream.read(DECLARATION_LIMIT + 1)
    if len(raw) > DECLARATION_LIMIT:
        raise Refused('declaração de origem excede o limite')
    return raw


def load_declaration(path):
    return parse_declaration(read_declaration(path))


def parse_declaration(raw):
    """The declaration of the bytes read (``read_declaration``): ``{unit: (origin, packages)}``; Refused when it is out of the contract."""
    doc = strict_json(raw)
    if not isinstance(doc, dict) or set(doc) != {'schema_version', 'units'}:
        raise Refused('declaração fora do contrato: campos de topo')
    if type(doc['schema_version']) is not int or doc['schema_version'] != 1:
        raise Refused('declaração com schema_version não suportado')
    if not isinstance(doc['units'], dict):
        raise Refused('declaração fora do contrato: units')
    units = {}
    for unit, entry in doc['units'].items():
        if not re.fullmatch(r'[a-z][a-z0-9.-]*[a-z0-9]', unit) or unit.endswith(DEV_SUFFIX):
            raise Refused(f'nome de unidade inválido: {unit!r}')
        if not isinstance(entry, dict) or 'origin' not in entry:
            raise Refused(f'{unit}: entrada sem origem')
        origin = entry['origin']
        if origin not in ORIGINS:
            raise Refused(f'{unit}: origem desconhecida {origin!r}')
        if origin == WOLFI:
            if set(entry) != {'origin'}:
                raise Refused(f'{unit}: unidade wolfi não declara pacotes')
            units[unit] = (WOLFI, frozenset())
            continue
        packages = entry.get('packages')
        if (set(entry) != {'origin', 'packages'} or not isinstance(packages, list) or not packages
                or len(set(packages)) != len(packages)
                or not all(isinstance(p, str) and re.fullmatch(r'[a-z0-9][a-z0-9.+_-]*', p) for p in packages)):
            raise Refused(f'{unit}: rota sem lista válida de pacotes')
        units[unit] = (ROTA, frozenset(packages))
    return units


ITEM = re.compile(r'    - ([A-Za-z0-9][A-Za-z0-9.+_-]*)(?:[=<>~][^\s#"\'&*]+)?')
NAME = re.compile(r'  name: ([A-Za-z0-9][A-Za-z0-9.+_-]*)')
SIMPLE_KEY = re.compile(r'[A-Za-z_][A-Za-z0-9_-]*:(?: .*)?')
# YAML syntax that can spell a key or a value in a form this reader does not follow: explicit keys,
# flow collections, tags, anchors, aliases, quoted (escaped) keys and merge keys.
INDICATORS = ('?', ':', '{', '[', '!', '&', '*', '"', "'", '<<')


def read_lines(path, what):
    """The lines of a file read as strict UTF-8 without a byte-order mark; Refused otherwise."""
    try:
        text = path.read_bytes().decode('utf-8')
    except UnicodeDecodeError as exc:
        raise Refused(f'{what}: UTF-8 inválido ({exc.reason})') from exc
    if text.startswith('\ufeff'):
        raise Refused(f'{what}: marca de ordem de bytes (BOM) no início')
    return text.splitlines()


def recipe_packages(member):
    """The package names of contents.packages, read in the one form the recipes use; anything else is refused.

    An accept list, not a list of refusals: a line the reader does not recognise is never skipped. Accepted:
    top-level lines ``<key>:``, one ``contents:`` line, under it ``  <key>:`` lines, among them one
    ``  packages:`` line, and the items ``    - <name>`` or ``    - <name><op><version>`` with an unquoted
    name, plus blank lines and full-line comments. Refused, so that a route package can never hide from the
    check: a byte-order mark, invalid UTF-8, tabs, an indented line before the first top-level key, a
    ``contents`` key outside column 0, any line that begins (after the indentation) with a YAML
    indicator (explicit key, flow, tag, anchor, alias, quote, merge key), quoted or repeated ``contents`` and
    ``packages`` keys, a ``packages`` key anywhere else, inline lists and trailing comments.
    """
    path = PIPELINE / 'frameworks' / (member + '.yaml')
    if path.is_symlink() or not path.is_file():
        raise Refused(f'membro {member} sem receita em pipeline/frameworks')

    def bad(number, why):
        raise Refused(f'receita {member}.yaml, linha {number}: {why}; só se aceita "  packages:" sob "contents:" '
                      'com itens "    - nome[=versão]"')
    found, state, seen_top, seen_contents, seen_packages = [], None, False, False, False
    for number, line in enumerate(read_lines(path, f'receita {member}.yaml'), 1):
        if '\t' in line:
            bad(number, 'tabulação')
        stripped = line.strip()
        if not stripped or stripped.startswith('#'):
            continue
        body = line.lstrip(' ')
        indent = len(line) - len(body)
        if body.startswith(INDICATORS):
            bad(number, 'indicador YAML no início da linha')
        if indent and not seen_top:
            bad(number, 'linha indentada antes da primeira chave de topo')
        if indent and re.match(r'contents\s*:', body):
            bad(number, 'chave contents fora da coluna 0')
        if indent == 0:
            seen_top = True
            if not SIMPLE_KEY.fullmatch(line):
                bad(number, 'linha de topo fora do formato')
            if line.startswith('contents:'):
                if line != 'contents:' or seen_contents:
                    bad(number, 'chave contents fora do formato')
                seen_contents, state = True, 'contents'
            elif line.startswith('packages:'):
                bad(number, 'chave packages fora do formato')
            else:
                state = None
        elif state is None:
            if re.match(r'\s*packages\s*:', line):
                bad(number, 'chave packages fora do formato')
        elif indent == 2:
            if not SIMPLE_KEY.fullmatch(body):
                bad(number, 'item de packages fora do formato' if state == 'packages' and body.startswith('-')
                    else 'chave de contents fora do formato')
            if body.startswith('packages:'):
                if line != '  packages:' or seen_packages:
                    bad(number, 'chave packages fora do formato')
                seen_packages, state = True, 'packages'
            else:
                state = 'contents'
        elif indent == 4 and body.startswith('- '):
            if state == 'packages':
                if not (match := ITEM.fullmatch(line)):
                    bad(number, 'item de packages fora do formato')
                found.append(match.group(1))
        else:
            bad(number, 'item de packages fora do formato' if state == 'packages' else 'linha de contents fora do formato')
    return found


def factory_packages():
    """Names of the packages the Factory's melange recipes build; a recipe it cannot read exactly is refused.

    Each recipe needs exactly one top-level ``package:`` line and, in its block, exactly one
    ``  name: <unquoted token>`` line without a comment. A recipe that spells either differently would
    otherwise be skipped and its package would stop counting as a Factory package.
    """
    names = set()
    for recipe in sorted((PIPELINE / 'melange').glob('*.yaml')):
        what = f'receita melange {recipe.name}'

        def bad(why):
            raise Refused(f'{what}: {why}; só se aceita uma linha "package:" com "  name: nome" sem aspas nem comentário')
        lines = read_lines(recipe, what)
        top = []
        for number, line in enumerate(lines):
            body = line.lstrip(' ')
            if not body.strip() or body.startswith('#'):
                continue
            if line == body:
                if body.startswith(INDICATORS):
                    bad(f'linha {number + 1}, de topo, começa com indicador YAML')
                if not SIMPLE_KEY.fullmatch(line):
                    bad(f'linha {number + 1}, de topo, fora do formato')
                top.append(number)
        heads = [n for n in top if lines[n].startswith('package:')]
        if len(heads) != 1 or lines[heads[0]] != 'package:':
            bad('não tem exatamente uma linha "package:"')
        later = [n for n in top if n > heads[0]]
        block = lines[heads[0] + 1:(later[0] if later else len(lines))]
        keys = []
        for number, line in enumerate(block, heads[0] + 2):
            body = line.lstrip(' ')
            if not body.strip() or body.startswith('#') or len(line) - len(body) != 2:
                continue
            if body.startswith(INDICATORS):
                bad(f'linha {number} do bloco package começa com indicador YAML')
            if '\t' in line or not SIMPLE_KEY.fullmatch(body):
                bad(f'linha {number} do bloco package fora do formato')
            if body.startswith('name:'):
                keys.append(line)
        if len(keys) != 1 or not NAME.fullmatch(keys[0]):
            bad('o bloco package não tem exatamente um "  name:" válido')
        names.add(NAME.fullmatch(keys[0]).group(1))
    return names


def classify(members, declaration):
    """Group members by unit and check the declared origin against the recipes; Refused on any doubt."""
    if not members or len(set(members)) != len(members):
        raise Refused('lista de membros vazia ou com repetição')
    units = {}
    for member in members:
        unit = member[:-len(DEV_SUFFIX)] if member.endswith(DEV_SUFFIX) else member
        units.setdefault(unit, []).append(member)
    built = factory_packages()
    plan = []
    for unit, unit_members in units.items():
        if sorted(unit_members) != sorted({unit, unit + DEV_SUFFIX}):
            raise Refused(f'unidade {unit} incompleta nos membros: {unit_members}')
        origin, declared = declaration.get(unit, (WOLFI, frozenset()))
        used = sorted({p for m in sorted(unit_members) for p in recipe_packages(m) if p in built})
        if origin == WOLFI and used:
            raise Refused(f'{unit} declarada wolfi, mas as receitas usam pacotes da Factory {used}')
        if origin == ROTA and set(used) != set(declared):
            raise Refused(f'{unit} declara a rota com {sorted(declared)}, mas as receitas usam {used}')
        gates = [name for name, _, packages in GATES if packages & declared]
        orphan = sorted(declared - set().union(*(packages for _, _, packages in GATES)))
        if orphan:
            raise Refused(f'{unit}: pacote de rota sem gate {orphan}')
        plan.append({'unit': unit, 'members': sorted(unit_members), 'origin': origin,
                     'packages': sorted(declared), 'gates': gates})
    return plan


def gate_commands(operation, plan, members_file, reports_root, revision):
    """The argv of each gate to call, in the workflow's order, as the workflow writes them today."""
    wanted = {gate for row in plan for gate in row['gates']}
    commands = []
    for name, script, _ in GATES:
        if name not in wanted or name not in CALLS[operation]:
            continue
        reports, with_revision = CALLS[operation][name]
        argv = [sys.executable, '-B', str(HERE / script), operation, '--members', str(members_file),
                '--reports', str(Path(reports_root) / reports)]
        if with_revision:
            argv += ['--source-revision', revision]
        commands.append((name, argv))
    return commands


def write(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + '\n')


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('operation', choices=['plan', 'build', 'scan'])
    p.add_argument('--members', type=Path, required=True)
    p.add_argument('--origins', type=Path, required=True,
                   help='declaração da origem por unidade (JSON, schema_version 1)')
    p.add_argument('--reports-root', type=Path)
    p.add_argument('--source-revision')
    args = p.parse_args(argv)
    decision = {'operation': args.operation, 'result': 'REFUSED'}
    try:
        if args.operation != 'plan':
            if args.reports_root is None:
                raise Refused('--reports-root é obrigatório para build e scan')
            if not isinstance(args.source_revision, str) or not re.fullmatch(r'[0-9a-f]{40}', args.source_revision):
                raise Refused('--source-revision ausente ou inválida')
        members = read_lines(args.members, 'lista de membros')
        plan = classify(members, load_declaration(args.origins))
        decision['plan'] = plan
        if args.operation == 'plan':
            decision['result'] = 'PLANNED'
            print(json.dumps(decision, indent=2, sort_keys=True))
            return 0
        decision['calls'] = []
        code = 0
        for name, command in gate_commands(args.operation, plan, args.members, args.reports_root,
                                           args.source_revision):
            done = subprocess.run(command, check=False)
            decision['calls'].append({'gate': name, 'argv': command, 'exit': done.returncode})
            if done.returncode:
                code = done.returncode
                break
        decision['result'] = 'GATES_PASSED' if code == 0 else 'GATE_FAILED'
    except (Refused, OSError) as exc:
        decision['reason'] = str(exc)
        code = EXIT_REFUSED
    if args.operation != 'plan' and args.reports_root is not None:
        write(args.reports_root / 'route-select' / 'decision.json', decision)
    print(json.dumps(decision, sort_keys=True))
    return code


if __name__ == '__main__':
    sys.exit(main())
