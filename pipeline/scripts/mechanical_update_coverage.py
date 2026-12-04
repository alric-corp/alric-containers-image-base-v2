#!/usr/bin/env python3
"""The class ``coverage_evidence`` of the mechanical update (#218, act 7/8): the consumer that recomputes, never reads.

A pull request of this class carries the coverage evidence of a new Node release of the OFFICIAL binary route. It is
eligible only when every file it holds is, byte for byte, what the protected code recomputes from the signed upstream and the
public sources; no value of it is taken on trust. Nothing here approves anything: ``approval`` stays ``none`` in the producer's
proposal, and acceptance is the Owner's rule (act 7/8). This module only decides ELIGIBLE or HOLD on recomputed bytes.

Four parts, each a plain function (the steps run by an injected ``runner``, like the producer's):

- ``official_route``: the first check, before any calculation. At the protected SHA the unit's framework installs the official
  package (``image-base-nodejs-<major>``); a unit that installs the Wolfi ``nodejs-<major>`` has no subject (refused), and
  evidence of the official route is never applied to Wolfi members;
- ``allowed_path``: the closed set of paths a PR of the class may hold, under ``pipeline/release/<unit>/``; any other path refuses;
- ``recalculate``: the nine steps of the chain, in order, every one with its own condition to pass. Code and keys are those of
  the protected checkout (``trusted_dir``); the candidate is data. The first step that does not pass ends the chain (HOLD);
- ``compare``: the bytes of the PR against the recomputed ones: the assessment, each closure file (named by the SHA-256 of its
  bytes; the new one recomputed, the carried ones the very approved bytes of the protected checkout), at most 8, and the
  ``source_proof.sha256`` inside the composed closure against the recomputed proof.

``inventario`` (the inheritance of the producer) is informational and never a step that passes or refuses: ``INHERITABLE`` is
not acceptance, and the closure of a new version is its own.
"""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

from mechanical_update_eligibility import Hold, sha256

CLASS = 'coverage_evidence'
MAX_CLOSURES = 8
STEP_TIMEOUT = 45 * 60
VERDICT_CEILING = 256 * 1024
UNIT = re.compile(r'nodejs[0-9]{2}')
HEX64 = re.compile(r'[0-9a-f]{64}')
VERSION = re.compile(r'(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)')
ARCHES = ('amd64', 'arm64')
RELEASE_FILES = ('PINS', 'SHASUMS256.txt', 'SHASUMS256.txt.sig')
STEPS = ('verificar_release', 'medir', 'd46', 'fechamento_c1', 'prova_c3', 'decidir', 'avaliar')
# The tools that can evaluate a CANDIDATE release (code and keys from the protected checkout, the candidate as data through --repo, --version and --medicao,
# the inventory from the authenticated measurement of step 2). D46 and, since #348 (c4: each architecture bound to its official tarball in the PINS,
# the c3 cut bound to the same PINS and measurement as the c1), the closure (c1) and the source proof (c3). A tool missing here makes the chain refuse
# (TOOL_NOT_FOR_CANDIDATE) before any step, instead of building on a circular reading.
CANDIDATE_READY = frozenset({'d46_non_regression.py', 'd41_closure.py', 'd41_source_proof.py'})
NEEDS_CANDIDATE = ('d46_non_regression.py', 'd41_closure.py', 'd41_source_proof.py')  # all three: a tool that cannot judge a candidate is a HOLD


def official_route(unit, frameworks_dir):
    """Refuse a unit whose framework, at the protected SHA, does not install the official binary package."""
    if not isinstance(unit, str) or not UNIT.fullmatch(unit):
        raise Hold('UNIT_NOT_NODE', 'a unidade não é uma unidade Node')
    major = unit[len('nodejs'):]
    official, wolfi = f'image-base-nodejs-{major}', f'nodejs-{major}'
    seen = {}
    for name in (unit, f'{unit}-dev'):
        path = Path(frameworks_dir) / f'{name}.yaml'
        if path.is_symlink() or not path.is_file():
            raise Hold('FRAMEWORK_NOT_READABLE', f'{name}.yaml')
        packages = [line.strip()[2:].strip() for line in path.read_text(encoding='utf-8').splitlines() if line.strip().startswith('- ')]
        seen[name] = packages
        if wolfi in packages or official not in packages:
            raise Hold('ROUTE_NOT_OFFICIAL', f'{name}.yaml instala {sorted(set(packages) & {official, wolfi}) or "outro pacote"}: a classe é só da rota do binário oficial')


def allowed_path(unit, version, path):
    """True for the closed set of paths a coverage_evidence PR may hold (nothing else enters): the release files only of ``v<version>``, the one the
    chain reproduced; the files of any other version of the unit are not of the class."""
    if not isinstance(unit, str) or not UNIT.fullmatch(unit) or not isinstance(version, str) or not VERSION.fullmatch(version) or not isinstance(path, str):
        return False
    base = f'pipeline/release/{unit}/'
    if not path.startswith(base) or '..' in path.split('/') or path != path.strip():
        return False
    rest = path[len(base):]
    patterns = (r'coverage/assessment\.json', r'coverage/non-regression\.json', r'coverage/d41-closure/[0-9a-f]{64}\.json',
                r'coverage/d46-sources/[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*', re.escape(f'v{version}') + r'/(PINS|SHASUMS256\.txt|SHASUMS256\.txt\.sig)')
    return any(re.fullmatch(pattern, rest) for pattern in patterns)


IDENTITY_KEYS = {'run_id', 'attempt', 'digest', 'trusted_sha'}
BINDING = re.compile(r'Capture: run `([1-9][0-9]{0,18})`, attempt `([1-9][0-9]{0,18})`, protected commit `([0-9a-f]{40})`, ZIP `(sha256:[0-9a-f]{64})`\.')


def capture_identity(run_id, attempt, digest, trusted_sha):
    """The identity of the capture the protected producer published, in its closed form: the run, the attempt, the ZIP digest and the protected commit. It is built
    from the values ``mechanical_update_capture.authenticate`` checked against the API, never from the PR."""
    ok = (type(run_id) is int and run_id > 0 and type(attempt) is int and attempt > 0 and isinstance(digest, str) and re.fullmatch('sha256:[0-9a-f]{64}', digest)
          and isinstance(trusted_sha, str) and re.fullmatch('[0-9a-f]{40}', trusted_sha))
    if not ok:
        raise Hold('CAPTURE_IDENTITY_INVALID', 'run, tentativa, digest ou commit protegido fora do contrato')
    return {'run_id': run_id, 'attempt': attempt, 'digest': digest, 'trusted_sha': trusted_sha}


def check_identity(identity):
    if not isinstance(identity, dict) or set(identity) != IDENTITY_KEYS:
        raise Hold('CAPTURE_IDENTITY_INVALID', 'a identidade da captura não tem o formato exato')
    return capture_identity(identity['run_id'], identity['attempt'], identity['digest'], identity['trusted_sha'])


def binding_line(identity):
    """The ONE line the opener writes in the PR body to name the capture the PR was opened from (the verify job compares it with the capture it authenticates)."""
    i = check_identity(identity)
    return f"Capture: run `{i['run_id']}`, attempt `{i['attempt']}`, protected commit `{i['trusted_sha']}`, ZIP `{i['digest']}`."


def parse_binding(body):
    """The identity the PR body names: exactly one ``Capture:`` line of the closed form, or a Hold (a PR that does not name its capture is not recalculated)."""
    lines = [line.rstrip('\r') for line in (body if isinstance(body, str) else '').split('\n') if line.startswith('Capture:')]
    match = BINDING.fullmatch(lines[0]) if len(lines) == 1 else None
    if match is None:
        raise Hold('CAPTURE_BINDING_MISSING', 'o corpo do PR não nomeia a captura em exatamente uma linha no formato fechado')
    return capture_identity(int(match.group(1)), int(match.group(2)), match.group(4), match.group(3))


def whole_line(data):
    lines = [line for line in (data or b'').decode('utf-8', 'replace').splitlines() if line.strip()]
    if not lines or len(lines[-1]) > VERDICT_CEILING:
        raise Hold('STEP_OUTPUT_UNREADABLE', 'a saída do passo está vazia ou passa do teto')
    return lines[-1]


def d46_refusal(d46):
    """The detail of a D46 refusal: the code, how many differences and regressions, and the first regressions BY NAME (bounded), so a refusal is a reasoned one."""
    if not isinstance(d46, dict):
        return 'unreadable, regressões e diferenças têm de ser vazias'
    named = []
    for key in ('differences', 'regressions'):
        rows = d46.get(key)
        rows = rows if isinstance(rows, list) else ['?']
        listed = ', '.join(json.dumps(row, sort_keys=True, ensure_ascii=True)[:80] for row in rows[:10])
        named.append(f"{key}={len(rows)}" + (f" [{listed}{', ...' if len(rows) > 10 else ''}]" if rows else ''))
    return f"{d46.get('code')}, regressões e diferenças têm de ser vazias: " + '; '.join(named)


def run(step, argv, *, cwd, env, runner):
    try:
        proc = runner([str(part) for part in argv], cwd=str(cwd), capture_output=True, timeout=STEP_TIMEOUT, check=False, env=env)
    except subprocess.TimeoutExpired as exc:
        raise Hold(f'{step.upper()}_TIMEOUT', step) from exc
    except OSError as exc:
        raise Hold(f'{step.upper()}_NOT_RUNNABLE', type(exc).__name__) from exc
    return proc


def result_line(step, proc, *, want):
    """The closed RESULT line of a tool: it must start with ``want`` and the step must exit 0."""
    line = whole_line(proc.stdout)
    if proc.returncode != 0 or not line.startswith(want):
        raise Hold(f'{step.upper()}_NOT_PASSED', f'{line[:200]!r}, saída {proc.returncode}')
    return line


def read_plain(path):
    path = Path(path)
    if path.is_symlink() or not path.is_file():
        raise Hold('FILE_NOT_PLAIN', path.name)
    return path.read_bytes()


def evidence_run(step, mode, args, *, trusted, work_env, runner, trust):
    """One ``release_evidence.py`` mode with the trust arguments of the protected checkout."""
    argv = [sys.executable, '-B', trusted / 'pipeline/recipe_generator/release_evidence.py', mode] + list(args) + trust
    return run(step, argv, cwd=trusted, env=work_env, runner=runner)


def minimal_env(env=None):
    """The environment of a subprocess that reads no secret: the PATH to find the program and a HOME; nothing else, whatever the process holds (never GH_TOKEN)."""
    env = env or {}
    return {'PATH': env.get('PATH') or os.environ.get('PATH') or '/usr/bin:/bin', 'HOME': env.get('HOME') or '/nonexistent'}


def absolute(path):
    """An absolute path that is NOT resolved through links (a link is checked by its own rules): a relative one is taken from the directory of the caller, once."""
    return None if path is None else Path(os.path.abspath(os.fspath(path)))


def candidate_tree(trusted, git_dir, base_sha, produced, unit, version, target, env=None):
    """The tree the tools read as DATA: the protected checkout at ``base_sha`` (``git archive``: committed files only) with the assembled ``v<version>/`` of the
    unit. It is the very tree the producer's job used (its own HEAD, the same commit), never the pull request's, so the derivation is the producer's byte for byte."""
    import tarfile
    import tempfile
    target = Path(target)
    target.mkdir(parents=True)
    with tempfile.TemporaryDirectory() as scratch:
        archive = Path(scratch) / 'tree.tar'
        env = minimal_env(env)  # no credential reaches git: the read token stays with the authentication and the download of the artifact
        try:
            done = subprocess.run(['git', '--git-dir', str(absolute(git_dir) if git_dir else absolute(trusted) / '.git'), 'archive', '--format=tar', '-o', str(archive), base_sha],
                                  capture_output=True, timeout=600, check=False, env=env)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise Hold('CANDIDATE_TREE_NOT_BUILT', type(exc).__name__) from exc
        if done.returncode != 0:
            raise Hold('CANDIDATE_TREE_NOT_BUILT', 'git archive do checkout protegido falhou')
        with tarfile.open(archive) as tar:
            tar.extractall(target, filter='data')
    release = target / 'pipeline' / 'release' / unit / f'v{version}'
    release.mkdir(parents=True, exist_ok=True)
    for name in RELEASE_FILES:
        (release / name).write_bytes(read_plain(Path(produced) / f'v{version}' / name))
    return target


def tree_files(root):
    """Every regular file under ``root`` as ``{relative posix path: bytes}``; a link or anything else is a Hold."""
    root, found = Path(root), {}
    for path in sorted(root.rglob('*')):
        if path.is_symlink() or (not path.is_file() and not path.is_dir()):
            raise Hold('FILE_NOT_PLAIN', path.relative_to(root).as_posix())
        if path.is_file():
            found[path.relative_to(root).as_posix()] = path.read_bytes()
    return found


def recalculate(*, unit, version, trusted_dir, repo_dir, work_dir, base_sha, capture_dir, git_dir=None, runner=subprocess.run, env=None, ready=CANDIDATE_READY,
                frameworks_dir=None, make_candidate=candidate_tree, require_gate_pass=True):
    """Run the chain OFFLINE on the authenticated capture; return the recomputed files (``{path: bytes}``) and the facts of every step, or raise a ``Hold``.

    ``trusted_dir`` holds the code and the keys (protected checkout at ``base_sha``); ``repo_dir`` is the pull request tree pinned to its head, which is DATA:
    nothing in it runs. ``capture_dir`` is the single capture the protected producer published (``coverage_capture.py``), already authenticated, unpacked and
    linked (``mechanical_update_capture.load``): the sources are NEVER captured again, so no step reads the network, and every cut is derived from the very bytes
    the producer cut. The release of the signed upstream is assembled from ``release/`` (``montar``) and the PR's ``v<version>`` must be reproduced from it
    (``verificar``); the tarballs the measurement reads are the ones of that capture. The candidate the tools read is the protected tree with the assembled
    release (``make_candidate``), the producer's own. At the end the recomputed files must be, byte for byte, the producer's ``proposta/``.
    ``ready`` names the tools that can evaluate a candidate (default: D46, the closure c1 and the source proof c3; all three are required). Every step runs in
    ``trusted_dir`` with the given clean environment."""
    if not isinstance(version, str) or not VERSION.fullmatch(version) or not isinstance(base_sha, str) or not re.fullmatch('[0-9a-f]{40}', base_sha):
        raise Hold('RECALC_INPUT_INVALID', 'versão ou commit de confiança fora do contrato')
    missing = [tool for tool in NEEDS_CANDIDATE if tool not in ready]
    if missing:  # before any step: the chain cannot end in PASS
        raise Hold('TOOL_NOT_FOR_CANDIDATE', f"{', '.join(missing)} avalia só a release da árvore em que roda, não uma candidata")
    # every path is made absolute BEFORE the tools run with ``cwd=trusted``: a relative ``trusted`` would be resolved a second time from inside itself
    trusted, work, taken = absolute(trusted_dir), absolute(work_dir), absolute(capture_dir)
    repo_dir, git_dir = absolute(repo_dir), absolute(git_dir)
    frameworks_dir = absolute(frameworks_dir)
    official_route(unit, frameworks_dir if frameworks_dir is not None else trusted / 'pipeline' / 'frameworks')  # the first check, before any step
    for part in ('release', 'd46', 'c1', 'c3', 'proposta'):
        if taken.is_symlink() or (taken / part).is_symlink() or not (taken / part).is_dir():
            raise Hold('CAPTURE_NOT_UNPACKED', part)
    env = {} if env is None else env
    scripts = trusted / 'pipeline' / 'scripts'
    py = [sys.executable, '-B']
    trust = ['--unit', unit, '--trust-commit', base_sha, '--trust-git-dir', str(git_dir or trusted / '.git')]
    facts = {'route': 'official'}
    for name in ('produced', 'measure', 'candidate', 'closure', 'proof', 'sources_c1', 'sources_c3', 'gate', 'd46'):
        if (work / name).exists():
            raise Hold('WORKDIR_NOT_EMPTY', name)
    work.mkdir(parents=True, exist_ok=True)

    # 0. the signed upstream of the capture, assembled offline by this job: the bytes below are recomputed from it, not read from the PR
    capture, produced = taken / 'release', work / 'produced'
    proc = evidence_run('montar', 'montar', [capture, produced], trusted=trusted, work_env=env, runner=runner, trust=trust)
    result_line('montar', proc, want='RESULT PASS')
    tarballs = {arch: capture / 'files' / f'tarball-{arch}' for arch in ARCHES}
    for path in tarballs.values():
        read_plain(path)  # a regular file of the capture, or a Hold

    # 1. the producer's evidence of the release (PINS, manifest, signature) in the PR tree, reproduced from the capture; never an approval
    proc = evidence_run('verificar_release', 'verificar', [capture, repo_dir, '--escopo', 'release', '--json'], trusted=trusted, work_env=env,
                        runner=runner, trust=trust)
    try:
        verdict = json.loads(whole_line(proc.stdout))
    except ValueError as exc:
        raise Hold('VERIFICAR_RELEASE_NOT_PASSED', 'a saída não é uma linha JSON') from exc
    if proc.returncode != 0 or not isinstance(verdict, dict) or verdict.get('result') != 'PASS' or verdict.get('code') != 'reproduced':
        raise Hold('VERIFICAR_RELEASE_NOT_PASSED', f"{verdict.get('code') if isinstance(verdict, dict) else 'unreadable'}, saída {proc.returncode}")
    facts['verificar_release'] = 'reproduced'

    # 2. the measurement of the official bin/node, offline (the tool runs its own container without network)
    measurement = work / 'measure'
    pins = produced / f'v{version}' / 'PINS'
    proc = run('medir', py + [scripts / 'node_gate.py', 'medir', '--unit', unit, '--pins', pins, '--out', measurement]
               + [part for arch in ARCHES for part in ('--tarball', f'{arch}={tarballs[arch]}')], cwd=trusted, env=env, runner=runner)
    result_line('medir', proc, want='RESULT PASS measured')
    facts['medir'] = 'measured'

    # 3. the candidate the tools read, as data (inventario is informational: INHERITABLE is never acceptance, so it is not a step)
    candidate_dir = make_candidate(trusted, git_dir, base_sha, produced, unit, version, work / 'candidate', env=env)
    candidate = ['--repo', candidate_dir, '--version', version, '--medicao', measurement / 'medicao.json']

    # 4. D46 of the same version, cut and verified from the originals of the capture; a regression is a HOLD
    originals = taken / 'd46'
    coverage = f'pipeline/release/{unit}/coverage/'
    cut, evidence = work / 'd46', work / 'd46' / 'non-regression.json'
    (work / 'd46').mkdir()
    cut_dir = work / 'd46' / 'sources'
    proc = run('d46', py + [scripts / 'd46_non_regression.py', 'recortar', originals, candidate_dir, cut_dir, '--unit', unit], cwd=trusted, env=env, runner=runner)
    result_line('d46', proc, want='RESULT PASS')
    proc = run('d46', py + [scripts / 'd46_non_regression.py', 'recalcular', cut_dir, candidate_dir, '--unit', unit], cwd=trusted, env=env, runner=runner)
    if proc.returncode != 0 or not proc.stdout:
        raise Hold('D46_NOT_PASSED', f'recalcular: saída {proc.returncode}')
    evidence.write_bytes(proc.stdout)
    proc = run('d46', py + [scripts / 'd46_non_regression.py', 'verificar', cut_dir, candidate_dir, evidence, '--unit', unit, '--originais', originals, '--json'],
               cwd=trusted, env=env, runner=runner)
    try:
        d46 = json.loads(whole_line(proc.stdout))
    except ValueError as exc:
        raise Hold('D46_NOT_PASSED', 'a saída não é uma linha JSON') from exc
    if (proc.returncode != 0 or not isinstance(d46, dict) or d46.get('result') != 'PASS' or d46.get('code') != 'reproduced'
            or d46.get('differences') != [] or d46.get('regressions') != []):
        raise Hold('D46_NOT_PASSED', d46_refusal(d46))
    facts['d46'] = 'reproduced'

    # 5. the closure (c1) and 6. the source proof (c3): each cut offline from the capture and verified against it (never captured here)
    outputs = {}
    for step, tool, folder in (('fechamento_c1', 'd41_closure.py', 'closure'), ('prova_c3', 'd41_source_proof.py', 'proof')):
        source_capture, sources = taken / ('c1' if folder == 'closure' else 'c3'), work / folder / 'sources'
        (work / folder).mkdir()
        for mode, args, want in (('recortar', [source_capture, sources, *candidate], 'RESULT PASS'),
                                 ('verificar', [sources, source_capture, *candidate], 'RESULT PASS reproduced')):
            proc = run(step, py + [scripts / tool, mode] + args, cwd=trusted, env=env, runner=runner)
            result_line(step, proc, want=want)
        outputs[step] = sources
        facts[step] = 'reproduced'

    # 7. the closure composed with the source proof, twice: the same bytes
    decided = []
    for _ in range(2):
        proc = run('decidir', py + [scripts / 'd41_closure.py', 'decidir', outputs['fechamento_c1'], '--prova-fonte', outputs['prova_c3'], '--json', *candidate],
                   cwd=trusted, env=env, runner=runner)
        if proc.returncode != 0 or (proc.stdout or b'').startswith(b'RESULT FAIL') or not proc.stdout:
            raise Hold('DECIDIR_NOT_PASSED', (whole_line(proc.stdout)[:200] if proc.stdout else f'saída {proc.returncode}'))
        decided.append(proc.stdout)
    if decided[0] != decided[1]:
        raise Hold('DECIDIR_NOT_DETERMINISTIC', 'duas execuções deram bytes diferentes')
    composed = decided[0]
    closure_file = work / 'closure' / 'composed.json'
    closure_file.write_bytes(composed)
    try:
        proposal = json.loads(composed)
        proof_sha = proposal['source_proof']['sha256']
    except (ValueError, KeyError, TypeError) as exc:
        raise Hold('DECIDIR_NOT_PASSED', 'a proposta composta não é legível') from exc
    facts['decidir'] = 'deterministic'
    facts['source_proof_sha256'] = proof_sha

    # 8. the assessment proposal: the gate preview must pass on both architectures
    gate = work / 'gate'
    proc = run('avaliar', py + [scripts / 'node_gate.py', 'avaliar', '--unit', unit, '--medicao', measurement / 'medicao.json',
                               '--fechamento', closure_file, '--produzido', produced,
                               ] + [part for arch in ARCHES for part in ('--tarball', f'{arch}={tarballs[arch]}')] + ['--out', gate],
               cwd=trusted, env=env, runner=runner)
    line = result_line('avaliar', proc, want='RESULT PROPOSED')
    preview_passes = all(f'{arch}=PASS' in line for arch in ARCHES)
    proposal_doc = json.loads(read_plain(gate / 'proposta-avaliacao.json'))
    if proposal_doc.get('approval') != 'none':
        raise Hold('PROPOSAL_NOT_NONE_APPROVAL', 'a proposta não traz approval none')
    facts['avaliar'] = 'PASS' if preview_passes else line[:200]
    facts['gate_preview'] = line[:300]

    files = {f'{coverage}assessment.json': read_plain(gate / 'assessment.proposto.json'), f'{coverage}non-regression.json': evidence.read_bytes()}
    cut_files = tree_files(cut_dir)
    if not cut_files:
        raise Hold('D46_NOT_PASSED', 'o recorte da D46 está vazio')
    files.update({f'{coverage}d46-sources/{rel}': raw for rel, raw in cut_files.items()})
    files.update({f'pipeline/release/{unit}/v{version}/{name}': read_plain(produced / f'v{version}' / name) for name in RELEASE_FILES})
    closures = sorted((gate / 'd41-closure').glob('*.json'))
    if not closures or len(closures) > MAX_CLOSURES:
        raise Hold('CLOSURES_OUT_OF_BOUNDS', f'{len(closures)} fechamentos (1 a {MAX_CLOSURES})')
    for path in closures:
        files[f'{coverage}d41-closure/{path.name}'] = read_plain(path)
    if len(files) > MAX_FILES:
        raise Hold('FILES_INVALID', f'{len(files)} arquivos recalculados (máximo {MAX_FILES})')
    # the producer's own proposal, published with the capture, is the same bytes (the same code on the same bytes): anything else is a HOLD, never a
    # "semantic equivalence"; a difference of one byte means the capture is not the one these files were derived from
    published = tree_files(taken / 'proposta')
    if set(published) != set(files):
        raise Hold('PROPOSAL_NOT_THE_PRODUCERS', f'arquivos diferentes: {sorted(set(published) ^ set(files))[:3]}')
    for path in sorted(files):
        if published[path] != files[path]:
            raise Hold('PROPOSAL_NOT_THE_PRODUCERS', path)
    if require_gate_pass and not preview_passes:  # read last: a REJECT preview still shows whether the capture reproduces the producer's bytes (a proof run, ``prove``)
        raise Hold('GATE_PREVIEW_NOT_PASS', line[:200])
    return files, {**facts, 'composed_closure_sha256': sha256(composed), 'approved_assessment_sha256': proposal_doc.get('approved_assessment_sha256'),
                   'carried_closures': proposal_doc.get('carried_closures'), 'closure_sha256': (proposal_doc.get('closure') or {}).get('sha256')}


def prove(*, unit, version, trusted_dir, capture_dir, work_dir, base_sha, git_dir=None, runner=subprocess.run, env=None, ready=CANDIDATE_READY,
          frameworks_dir=None, make_candidate=candidate_tree):
    """The functioning proof of the consumer, without a pull request and without a decision: the chain runs on an authenticated capture with the producer's own
    ``proposta/`` laid over the protected tree as the PR tree. It answers whether the capture reproduces the producer's bytes (and, per step, what passed); a
    preview that does not pass is reported, not hidden, and nothing here is ever an eligibility, an approval or a positive proof of an update."""
    work, trusted_dir, capture_dir, git_dir = absolute(work_dir), absolute(trusted_dir), absolute(capture_dir), absolute(git_dir)
    frameworks_dir = absolute(frameworks_dir)
    work.mkdir(parents=True, exist_ok=True)
    tree = work / 'prtree'
    published = tree_files(capture_dir / 'proposta')
    release = {name: published[f'pipeline/release/{unit}/v{version}/{name}'] for name in RELEASE_FILES if f'pipeline/release/{unit}/v{version}/{name}' in published}
    if set(release) != set(RELEASE_FILES):
        raise Hold('PROPOSAL_NOT_THE_PRODUCERS', 'a proposta não traz os arquivos da release')
    produced = work / 'proposta-release'
    (produced / f'v{version}').mkdir(parents=True)
    for name, raw in release.items():
        (produced / f'v{version}' / name).write_bytes(raw)
    make_candidate(trusted_dir, git_dir, base_sha, produced, unit, version, tree, env=env)
    for path, raw in published.items():
        (tree / path).parent.mkdir(parents=True, exist_ok=True)
        (tree / path).write_bytes(raw)
    files, facts = recalculate(unit=unit, version=version, trusted_dir=trusted_dir, repo_dir=tree, work_dir=work / 'chain', base_sha=base_sha, capture_dir=capture_dir,
                               git_dir=git_dir, runner=runner, env=env, ready=ready, frameworks_dir=frameworks_dir, make_candidate=make_candidate, require_gate_pass=False)
    return {'result': 'REPRODUCED', 'unit': unit, 'version': version, 'files': len(files),
            'proposal_sha256': sha256(json.dumps({p: sha256(r) for p, r in sorted(files.items())}, sort_keys=True).encode()),
            'chain': {key: facts.get(key) for key in STEPS_FACTS}, 'gate_preview': facts.get('gate_preview'),
            'gate_preview_passes': facts.get('avaliar') == 'PASS', 'approval': 'none'}


def coverage_facts(*, unit, version, old_version, changed, pr_files, recomputed, facts, approved_closures_dir, capture):
    """The facts of the class as the decision reads them: JSON only (hashes and sizes, never bytes), built from the bytes the collector read.

    ``changed`` lists ``{'path', 'status'}`` of every file the PR touches (the API's list); ``pr_files`` maps the added or modified ones to the bytes
    read from the candidate tree pinned to the head; ``recomputed`` maps the files the chain produced to their bytes; ``facts`` is the chain's own."""
    closure_prefix = f'pipeline/release/{unit}/coverage/d41-closure/'
    new = facts.get('closure_sha256')
    named = None
    try:
        named = json.loads(recomputed[closure_prefix + f'{new}.json'])['source_proof']['sha256']
    except (KeyError, ValueError, TypeError):
        pass
    carried = facts.get('carried_closures')
    approved = {}
    for digest in carried if isinstance(carried, list) and all(isinstance(d, str) and HEX64.fullmatch(d) for d in carried) else []:
        path = Path(approved_closures_dir) / f'{digest}.json'
        approved[digest] = sha256(path.read_bytes()) if path.is_file() and not path.is_symlink() else None
    return {'unit': unit, 'version': version, 'old_version': old_version, 'changed': sorted(({'path': c['path'], 'status': c['status']} for c in changed),
                                                                                           key=lambda row: row['path']),
            'pr_sha256': {path: sha256(raw) for path, raw in sorted(pr_files.items())}, 'sizes': {path: len(raw) for path, raw in sorted(pr_files.items())},
            'recomputed_sha256': {path: sha256(raw) for path, raw in sorted(recomputed.items())},
            'closure_sha256': new, 'carried_closures': carried, 'approved_closure_sha256': approved,
            'source_proof_sha256': facts.get('source_proof_sha256'), 'closure_source_proof_sha256': named,
            'chain': {key: facts.get(key) for key in STEPS_FACTS}, 'capture': check_identity(capture)}


# the literal every step of the chain leaves in the facts when it passed (the collector writes nothing else): any other value is no pass
STEP_PASS = {'route': 'official', 'verificar_release': 'reproduced', 'medir': 'measured', 'd46': 'reproduced', 'fechamento_c1': 'reproduced',
             'prova_c3': 'reproduced', 'decidir': 'deterministic', 'avaliar': 'PASS'}
STEPS_FACTS = tuple(STEP_PASS)
REMOVABLE = 'coverage/d46-sources/'  # a new release replaces the cut of the D46 sources: the files of the old cut may go
STATUSES = ('added', 'modified', 'removed')
MAX_FILES, MAX_FILE_BYTES, MAX_TOTAL_BYTES = 400, 8 * 1024 * 1024, 32 * 1024 * 1024  # of the class; the D19 limits are of the recipe update


def head_ref(unit, version):
    """The branch the mechanical opener gives a PR of this class (the one decided for it, #218): never another."""
    return f'mechanical/{unit}-coverage-{version}'


def check(unit, cf):
    """The decision of the class on its facts: the sorted paths (the ``files`` of the decision) or a ``Hold``. Pure: nothing is read.

    The PR may hold only paths of the closed set (added or modified; removed only for the cut of the D46 sources) within the limits of the class;
    every recomputed file is in the PR with the very hash; each closure is named by the SHA-256 of its bytes, and the carried ones are the approved
    ones of the protected checkout; the composed closure names the recomputed source proof; every step of the chain passed."""
    if not isinstance(cf, dict) or set(cf) != {'unit', 'version', 'old_version', 'changed', 'pr_sha256', 'sizes', 'recomputed_sha256', 'closure_sha256',
                                               'carried_closures', 'approved_closure_sha256', 'source_proof_sha256', 'closure_source_proof_sha256', 'chain', 'capture'}:
        raise Hold('FACTS_INVALID', 'fatos da classe fora do contrato')
    check_identity(cf['capture'])  # the decision carries the capture the files were recomputed from
    if cf['unit'] != unit or not isinstance(cf['version'], str) or not VERSION.fullmatch(cf['version']) or not isinstance(cf['old_version'], str) \
            or not VERSION.fullmatch(cf['old_version']):
        raise Hold('FACTS_INVALID', 'unidade ou versões')
    changed = cf['changed']
    if not isinstance(changed, list) or not changed or len(changed) > MAX_FILES or not all(
            isinstance(c, dict) and set(c) == {'path', 'status'} and isinstance(c['path'], str) for c in changed):
        raise Hold('FILES_INVALID', 'lista de arquivos vazia, grande ou fora do contrato')
    paths = [c['path'] for c in changed]
    if len(set(paths)) != len(paths):
        raise Hold('FILES_INVALID', 'caminho repetido')
    prefix = f'pipeline/release/{unit}/'
    for row in changed:
        if not allowed_path(unit, cf['version'], row['path']):
            raise Hold('PATH_NOT_OF_THE_CLASS', row['path'])
        if row['status'] not in STATUSES or (row['status'] == 'removed' and not row['path'].startswith(prefix + REMOVABLE)):
            raise Hold('STATUS_NOT_ALLOWED', f"{row['path']}: {row['status']}")
    held = {row['path'] for row in changed if row['status'] != 'removed'}
    pr, sizes, rec = cf['pr_sha256'], cf['sizes'], cf['recomputed_sha256']
    if not all(isinstance(m, dict) for m in (pr, sizes, rec)) or set(pr) != held or set(sizes) != held:
        raise Hold('FACTS_INVALID', 'os bytes lidos não são os dos arquivos que o PR traz')
    if any(type(n) is not int or n < 0 or n > MAX_FILE_BYTES for n in sizes.values()) or sum(sizes.values()) > MAX_TOTAL_BYTES:
        raise Hold('FILES_TOO_LARGE', 'um arquivo ou o total passa do limite da classe')
    for step, literal in STEP_PASS.items():
        if not isinstance(cf['chain'], dict) or cf['chain'].get(step) != literal:
            raise Hold('CHAIN_NOT_PASSED', step)
    closure_prefix = prefix + 'coverage/d41-closure/'
    new, carried = cf['closure_sha256'], cf['carried_closures']
    if not isinstance(new, str) or not HEX64.fullmatch(new) or not isinstance(carried, list) or any(not isinstance(d, str) or not HEX64.fullmatch(d) for d in carried):
        raise Hold('FACTS_INVALID', 'a proposta não nomeia os fechamentos')
    approved = cf['approved_closure_sha256']
    for path, digest in rec.items():
        if not allowed_path(unit, cf['version'], path):
            raise Hold('PATH_NOT_OF_THE_CLASS', path)
        if path.startswith(closure_prefix) and Path(path).stem != digest:
            raise Hold('CLOSURE_NAME_NOT_ITS_DIGEST', path)
        if path not in pr:
            # a carried closure is, by definition, already approved in the protected checkout (so in the base): the PR does not touch it
            if path.startswith(closure_prefix) and digest in carried and isinstance(approved, dict) and approved.get(digest) == digest:
                continue
            raise Hold('RECOMPUTED_FILE_ABSENT_FROM_THE_PR', path)
        if pr[path] != digest:
            raise Hold('BYTES_NOT_THE_RECOMPUTED', path)
    if prefix + 'coverage/assessment.json' not in rec:
        raise Hold('RECOMPUTED_FILE_ABSENT_FROM_THE_PR', prefix + 'coverage/assessment.json')
    closures = [p for p in held if p.startswith(closure_prefix)]
    if len(closures) > MAX_CLOSURES:
        raise Hold('CLOSURES_OUT_OF_BOUNDS', f'{len(closures)} fechamentos')
    stems = {Path(p).stem for p in closures}
    if new not in stems or not stems <= {new, *carried}:  # the new closure and only the carried ones the PR really brings
        raise Hold('CLOSURES_NOT_THE_PROPOSAL', 'os fechamentos do PR não são o novo e os levados que a proposta nomeia')
    for digest in carried:  # a carried closure is the approved one of the protected checkout, byte for byte
        if approved.get(digest) != digest:
            raise Hold('CARRIED_CLOSURE_NOT_APPROVED', digest[:12])
    if cf['closure_source_proof_sha256'] is None or cf['closure_source_proof_sha256'] != cf['source_proof_sha256']:
        raise Hold('SOURCE_PROOF_NOT_THE_RECOMPUTED', 'o fechamento nomeia outra prova de fonte')
    for path in sorted(held):  # the PR holds nothing the chain did not recompute: every one of its files is the producer's derivation
        if path not in rec:
            raise Hold('PR_FILE_NOT_RECOMPUTED', path)
    return sorted(paths)


def compare(*, unit, pr_files, recomputed, facts, approved_closures_dir, capture, version='99.0.1', old_version='99.0.0'):
    """The bytes of the PR against the recomputed ones (the facts of the collector, then the decision's check)."""
    changed = [{'path': path, 'status': 'added'} for path in pr_files]
    return check(unit, coverage_facts(unit=unit, version=version, old_version=old_version, changed=changed, pr_files=pr_files, recomputed=recomputed,
                                      facts=facts, approved_closures_dir=approved_closures_dir, capture=capture))


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument('--unit', required=True)
    parser.add_argument('--frameworks-dir', type=Path, required=True)
    args = parser.parse_args(argv)
    out = {'result': 'ELIGIBLE_SCOPE', 'reasons': []}
    try:
        official_route(args.unit, args.frameworks_dir)
    except Hold as hold:
        out = {'result': 'HOLD', 'reasons': [{'code': hold.code, 'detail': hold.detail}]}
    print(json.dumps(out, sort_keys=True))
    return 0 if out['result'] != 'HOLD' else 2


if __name__ == '__main__':
    sys.exit(main())
