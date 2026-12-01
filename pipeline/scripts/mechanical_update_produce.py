#!/usr/bin/env python3
"""O job ``produce`` do #218, D19-R1: do pedido de pino ao pacote fechado do abridor, sem nenhuma credencial de escrita.

Compõe, nesta ordem e só com o código do checkout protegido (``trusted/``), o que o produtor (#255/#308), o gerador v3 e o
construtor do pacote já fazem:

1. ``release_evidence.py adquirir``: baixa o manifesto, a assinatura e os quatro artefatos da versão pedida e registra o
   caminho percorrido (``RECORDED_BY_COLLECTOR``); falha fechada em qualquer recusa;
2. ``release_evidence.py montar``: monta ``v<versão>/{PINS,SHASUMS256.txt,.sig}``, ``acquisitions.json``, ``subjects.json`` e
   ``PRODUCAO.json``;
3. a árvore candidata é uma CÓPIA do checkout protegido com a pasta montada no lugar do release: o conteúdo candidato é dado,
   nunca código; ``release_evidence.py verificar ... --escopo release --json`` exige ``PASS`` e ``reproduced`` (``reproduced``
   não é aprovação D46: quem decide D46 é o gerador, no passo seguinte);
4. o gerador v3 roda sobre a candidata com ``--acquisitions`` (e ``--route-active`` só para as unidades de rota ativa da
   política) e o contrato tem de ser ``ELIGIBLE``: ``CVE_REGRESSION_D46_HOLD`` e qualquer outra recusa terminam aqui, sem
   pacote; ``mechanical_update_contract.check`` exige ``ACQUISITION_PATH`` = ``RECORDED_BY_COLLECTOR`` (um registro parcial é
   ``NOT_OBSERVED`` e é recusado), sempre não verificado;
5. o construtor do pacote (``mechanical_update_package``) confere o contrato contra a pasta montada e escreve o pacote.

Os subprocessos rodam sem ``GH_TOKEN``, ``GITHUB_TOKEN`` nem a PAT: o ambiente é montado aqui, não herdado. Saída: o JSON do
recibo (uma linha) e, só quando o pacote existe, ``package.json`` e ``package.sha256``. Resultados: ``PRODUCED`` (saída 0) e
``HOLD`` (saída 2, nenhum pacote).
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import mechanical_update_package as package_mod
from mechanical_update_eligibility import Hold, load_policy, route_active, sha256

STEP_TIMEOUT = 20 * 60
VERDICT_CEILING = 256 * 1024  # the closed line of ``verificar --json`` is ~310 characters; the ceiling is only a bound
EVIDENCE = 'pipeline/recipe_generator/release_evidence.py'
PASSTHROUGH = ('SSL_CERT_FILE', 'SSL_CERT_DIR', 'REQUESTS_CA_BUNDLE', 'HTTPS_PROXY', 'https_proxy', 'NO_PROXY', 'no_proxy')


def clean_env(trusted_dir, home):
    """No credential of the run and nothing that makes a Python process import a path of the candidate."""
    env = {'PATH': os.environ.get('PATH', '/usr/bin:/bin'), 'PYTHONPATH': str(trusted_dir), 'PYTHONDONTWRITEBYTECODE': '1',
           'HOME': str(home), 'LC_ALL': 'C.UTF-8'}
    env.update({k: os.environ[k] for k in PASSTHROUGH if k in os.environ})
    return env


def run_step(argv, *, cwd, env, runner=subprocess.run):
    try:
        proc = runner(argv, cwd=str(cwd), capture_output=True, timeout=STEP_TIMEOUT, check=False, env=env)
    except subprocess.TimeoutExpired as exc:
        raise Hold('STEP_TIMEOUT', Path(argv[2] if len(argv) > 2 else argv[0]).name) from exc
    except OSError as exc:
        raise Hold('STEP_NOT_RUNNABLE', type(exc).__name__) from exc
    return proc


def last_line(data):
    lines = [line for line in (data or b'').decode('utf-8', 'replace').splitlines() if line.strip()]
    return lines[-1][:300] if lines else ''


def whole_line(data, ceiling=VERDICT_CEILING):
    """The last non-empty line, whole: a JSON line is parsed from all of it, never from a cut of it (only ``detail`` texts are cut)."""
    lines = [line for line in (data or b'').decode('utf-8', 'replace').splitlines() if line.strip()]
    if not lines or len(lines[-1]) > ceiling:
        raise Hold('EVIDENCE_NOT_READABLE', 'a saída de verificar está vazia ou passa do teto')
    return lines[-1]


def same_tree(left, right):
    """True when two folders hold the same regular files with the same bytes (a link anywhere is not equal)."""
    def files(root):
        found = {}
        for path in sorted(Path(root).rglob('*')):
            if path.is_symlink():
                return None
            if path.is_file():
                found[path.relative_to(root).as_posix()] = path.read_bytes()
            elif not path.is_dir():
                return None
        return found
    a, b = files(left), files(right)
    return a is not None and a == b


def evidence_step(name, argv, *, trusted, env, runner):
    """One step of the producer: exit 0 or a HOLD that carries the closed RESULT line (the producer writes no URL in it)."""
    proc = run_step(argv, cwd=trusted, env=env, runner=runner)
    if proc.returncode != 0:
        raise Hold(f'{name.upper()}_FAILED', last_line(proc.stdout) or last_line(proc.stderr) or f'exit {proc.returncode}')
    return proc


def produce(*, trusted_dir, work_dir, plan, policy_raw, base_sha, git_dir=None, runner=subprocess.run):
    """The package for one plan (``mechanical_update_request.select_request``); a ``Hold`` for anything that does not agree."""
    policy = load_policy(policy_raw)
    spec = policy['contract']
    unit, version = plan['unit'], plan['version']
    trusted, work = Path(trusted_dir), Path(work_dir)
    capture, out, candidate = work / 'capture', work / 'out', work / 'candidate'
    for folder in (capture, out, candidate):
        if folder.exists():
            raise Hold('WORKDIR_NOT_EMPTY', folder.name)
    work.mkdir(parents=True, exist_ok=True)
    env = clean_env(trusted, work)
    common = ['--unit', unit, '--trust-commit', base_sha, '--trust-git-dir', str(git_dir or trusted / '.git')]
    py = [sys.executable, '-B', EVIDENCE]
    steps = []

    evidence_step('acquisition', py + ['adquirir', str(capture), '--version', version] + common, trusted=trusted, env=env, runner=runner)
    steps.append('adquirir')
    evidence_step('assembly', py + ['montar', str(capture), str(out)] + common, trusted=trusted, env=env, runner=runner)
    steps.append('montar')

    release_dir = spec['release_dir'].replace('{major}', spec['units'][unit]).replace('{version}', version)
    produced_version = out / f'v{version}'
    if not produced_version.is_dir() or produced_version.is_symlink():
        raise Hold('PRODUCED_FOLDER_NOT_THE_RELEASE', f'v{version}')
    shutil.copytree(trusted, candidate, ignore=shutil.ignore_patterns('.git'), symlinks=True)
    target = candidate / release_dir
    if target.exists() or target.is_symlink():
        # The release is already in the protected base. With the very bytes the signed upstream just produced it is the authenticated
        # equality (the opener ends in NOOP, with a receipt); with other bytes it is a conflicting release and it stays refused.
        if target.is_symlink() or not same_tree(produced_version, target):
            raise Hold('RELEASE_PRESENT_AND_DIFFERENT', release_dir)
    else:
        shutil.copytree(produced_version, target, symlinks=True)

    proc = run_step(py + ['verificar', str(capture), str(candidate), '--escopo', 'release', '--json'] + common, cwd=trusted, env=env, runner=runner)
    steps.append('verificar')
    try:
        verdict = json.loads(whole_line(proc.stdout))
    except ValueError as exc:
        raise Hold('EVIDENCE_NOT_READABLE', 'a saída de verificar não é uma linha JSON') from exc
    if proc.returncode != 0 or not isinstance(verdict, dict) or verdict.get('result') != 'PASS' or verdict.get('code') != 'reproduced':
        code = verdict.get('code') if isinstance(verdict, dict) and isinstance(verdict.get('code'), str) else 'unreadable'
        raise Hold('EVIDENCE_NOT_REPRODUCED', f'verificar: {code}, saída {proc.returncode}')

    argv = [sys.executable, '-B', '-m', 'pipeline.recipe_generator.cli', '--repo-root', str(candidate), '--trust-git-dir', str(git_dir or trusted / '.git'),
            '--trust-commit', base_sha, '--unit', unit, '--version', version, '--acquisitions', str(out / 'acquisitions.json'),
            '--format', 'contract-json'] + (['--route-active'] if route_active(policy, unit) else [])
    proc = run_step(argv, cwd=trusted, env=env, runner=runner)
    steps.append('gerador')
    if not proc.stdout:
        raise Hold('GENERATOR_NO_OUTPUT', f'exit {proc.returncode}')
    try:
        raw_contract = proc.stdout
        reason = json.loads(raw_contract).get('eligibility', {}).get('reason_code')
    except (ValueError, AttributeError) as exc:
        raise Hold('GENERATOR_OUTPUT_UNREADABLE', f'exit {proc.returncode}') from exc
    if proc.returncode != 0 or reason != 'ELIGIBLE':
        # CVE_REGRESSION_D46_HOLD and every other refusal of the generator stop here: no package, so no ref and no pull request
        raise Hold('GENERATOR_NOT_ELIGIBLE', str(reason))

    package = package_mod.build_package(raw_contract, out, policy_raw, base_sha, observed_path='RECORDED_BY_COLLECTOR')
    steps.append('pacote')
    if (package['unit'], package['version']) != (unit, version):
        raise Hold('PACKAGE_NOT_THE_REQUEST', f"{package['unit']} {package['version']}")
    digest = package_mod.package_sha256(package)
    evidence = {name: sha256((out / name).read_bytes()) for name in ('acquisitions.json', 'subjects.json', 'PRODUCAO.json')
                if (out / name).is_file() and not (out / name).is_symlink()}
    return package, digest, {'steps': steps, 'evidence_sha256': evidence}


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument('--plan', type=Path, required=True)
    parser.add_argument('--trusted-dir', type=Path, required=True)
    parser.add_argument('--work-dir', type=Path, required=True)
    parser.add_argument('--policy', type=Path, required=True)
    parser.add_argument('--base-sha', required=True)
    parser.add_argument('--git-dir', type=Path, default=None, help='the object store of the trusted checkout (default: <trusted-dir>/.git)')
    parser.add_argument('--out-dir', type=Path, required=True)
    args = parser.parse_args(argv)
    out = {'result': 'HOLD', 'reasons': []}
    try:
        plan = json.loads(args.plan.read_text(encoding='utf-8'))
        package, digest, extra = produce(trusted_dir=args.trusted_dir, work_dir=args.work_dir, plan=plan, policy_raw=args.policy.read_bytes(),
                                         base_sha=args.base_sha, git_dir=args.git_dir)
        args.out_dir.mkdir(parents=True, exist_ok=True)
        (args.out_dir / 'package.json').write_text(json.dumps(package, sort_keys=True) + '\n', encoding='utf-8')
        (args.out_dir / 'package.sha256').write_text(digest + '\n', encoding='utf-8')
        out = {'result': 'PRODUCED', 'reasons': [], 'unit': package['unit'], 'version': package['version'], 'key': plan['key'],
               'package_sha256': digest, 'files': [f['path'] for f in package['files']], **extra}
    except Hold as hold:
        out['reasons'].append({'code': hold.code, 'detail': hold.detail})
    except (OSError, ValueError, KeyError) as exc:
        out['reasons'].append({'code': 'INPUT_UNREADABLE', 'detail': type(exc).__name__})
    except Exception as exc:  # fail closed
        out['reasons'].append({'code': 'UNEXPECTED_STATE', 'detail': type(exc).__name__})
    print(json.dumps(out, sort_keys=True))
    return 0 if out['result'] == 'PRODUCED' else 2


if __name__ == '__main__':
    sys.exit(main())
