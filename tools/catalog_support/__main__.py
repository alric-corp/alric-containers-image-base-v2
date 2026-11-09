"""Command line: ``python -m tools.catalog_support validar <arquivo> --data-referencia AAAA-MM-DD``.

Exit codes: 0 the file is valid; 1 the file is refused (one line per refused field,
``<caminho JSON>: <mensagem>``); 2 usage error (missing or invalid argument, unreadable
file). ``--json`` prints the result as JSON instead, with the same exit code.

The reference date has no default: the tool never reads the clock.
"""
import argparse
import json
import sys

from .validate import parse_date, validate_text


def _count(number, noun):
    return f'{number} {noun}' + ('' if number == 1 else 's')


def _parser():
    parser = argparse.ArgumentParser(prog='python -m tools.catalog_support',
                                     description='Valida um arquivo de suporte do catálogo (KI-18, fatia 1).')
    commands = parser.add_subparsers(dest='command', required=True)
    check = commands.add_parser('validar', help='valida um arquivo contra o schema')
    check.add_argument('arquivo', help='arquivo JSON de suporte')
    check.add_argument('--data-referencia', required=True, metavar='AAAA-MM-DD',
                       help='data em que o arquivo é avaliado; nunca é lida do relógio')
    check.add_argument('--json', action='store_true', help='imprime o resultado em JSON')
    return parser


def main(argv=None, stdout=None, stderr=None):
    stdout = stdout or sys.stdout
    stderr = stderr or sys.stderr
    parser = _parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exit_:
        return exit_.code if isinstance(exit_.code, int) else 2
    reference = parse_date(args.data_referencia)
    if reference is None:
        print(f'erro: --data-referencia inválida: {args.data_referencia!r} (formato AAAA-MM-DD)', file=stderr)
        return 2
    try:
        with open(args.arquivo, 'rb') as handle:
            raw = handle.read()
    except OSError as error:
        print(f'erro: não foi possível ler o arquivo: {error.strerror or error}', file=stderr)
        return 2
    try:
        text = raw.decode('utf-8')
    except UnicodeDecodeError:
        print('$: o arquivo não está em UTF-8', file=stdout)
        return 1
    result = validate_text(text, reference)
    if args.json:
        payload = {'valid': result.valid, 'reference_date': reference.isoformat(),
                   'problems': [{'path': p.path, 'message': p.message} for p in result.problems],
                   'units': list(result.units)}
        print(json.dumps(payload, ensure_ascii=False, indent=1), file=stdout)
    else:
        for problem in result.problems:
            print(f'{problem.path}: {problem.message}', file=stdout)
        if result.valid:
            print(f'válido: {_count(len(result.units), "unidade")} na data de referência {reference.isoformat()}',
                  file=stdout)
        else:
            print(f'recusado: {_count(len(result.problems), "problema")} na data de referência '
                  f'{reference.isoformat()}', file=stdout)
    return 0 if result.valid else 1


if __name__ == '__main__':
    sys.exit(main())
