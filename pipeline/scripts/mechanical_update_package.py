#!/usr/bin/env python3
"""O construtor do pacote do abridor (#218): do contrato do gerador e da pasta produzida, o pacote fechado do job ``open``.

Roda no job ``produce`` (só leitura, sem credencial de escrita), depois dos passos do código protegido que adquirem e
montam o material do release (``release_evidence.py``) e rodam o gerador v3 sobre ele. Este módulo não os executa: lê
o JSON do contrato e a pasta que o produtor montou, confere os dois entre si e escreve o pacote que o abridor
(``mechanical_update_open``) valida de novo contra a política.

O que confere, e o que é HOLD:

- o contrato passa em ``mechanical_update_contract.check`` para o SHA base observado (a base protegida);
- os arquivos do pacote são exatamente os do contrato: a receita, os três da pasta de release e o par apko de uma unidade
  de rota ativa; os bytes de cada artefato do contrato (``artifacts[].content``) e do manifesto são os que o contrato fixa;
- o ``PINS`` que o produtor montou é, byte a byte, o artefato ``release_pins`` do contrato; o manifesto da pasta produzida
  tem o SHA-256 que o ``release_lock`` fixa; a assinatura é a da pasta produzida, que nenhum hash do contrato prende;
- a pasta produzida não tem outro arquivo de release além dos três.

Os arquivos da candidata nunca entram: a pasta produzida vem do produtor protegido. Saída: o pacote em JSON e o seu SHA-256.
"""
import argparse
import base64
import json
import os
import sys
from pathlib import Path

import mechanical_update_contract as contract_mod
from mechanical_update_eligibility import Hold, load_policy, sha256
import mechanical_update_coverage as cov
from mechanical_update_open import MAX_BYTES, PACKAGE_KEYS, validate_coverage_package

RELEASE_NAMES = ('PINS', 'SHASUMS256.txt', 'SHASUMS256.txt.sig')


def package_sha256(package):
    return sha256(json.dumps(package, sort_keys=True, separators=(',', ':')).encode('utf-8'))


def read_regular(path):
    """The bytes of a regular file, never through a link; None when it is not one."""
    target = Path(path)
    if target.is_symlink() or not target.is_file():
        return None
    return target.read_bytes()


def build_package(contract_raw, produced_dir, policy_raw, base_sha, *, reader=read_regular, observed_path='NOT_OBSERVED'):
    """The closed package for one contract and one produced folder; a ``Hold`` for anything that does not agree."""
    policy = load_policy(policy_raw)
    spec = policy['contract']
    contract = contract_mod.parse(contract_raw)
    checked = contract_mod.check(contract, spec=spec, trust_commit=base_sha, observed_path=observed_path)
    unit, version, release_dir = checked['unit'], checked['version'], checked['release_dir']
    produced = Path(produced_dir) / f'v{version}'
    names = {p.name for p in produced.iterdir()} if produced.is_dir() and not produced.is_symlink() else set()
    if names != set(RELEASE_NAMES):
        raise Hold('PRODUCED_FOLDER_NOT_THE_RELEASE', f'{produced.name}: {sorted(names)}')
    files = {}
    for art in contract['artifacts']:
        files[art['path']] = art['content'].encode('utf-8')
    for name in RELEASE_NAMES:
        data = reader(produced / name)
        if data is None:
            raise Hold('PRODUCED_FILE_UNREADABLE', name)
        path = release_dir + name
        if name == 'PINS':
            if files.get(path) != data:
                raise Hold('PINS_NOT_THE_CONTRACT', 'o PINS do produtor não é o artefato release_pins do contrato')
        else:
            if path in files:
                raise Hold('PRODUCED_FILE_NOT_THE_CONTRACT', name)
            files[path] = data
    if set(files) != set(checked['files']):
        raise Hold('PACKAGE_FILES_NOT_THE_CONTRACT', 'os arquivos reunidos não são os do contrato')
    for path, wanted in checked['files'].items():
        if wanted is not None and sha256(files[path]) != wanted:
            raise Hold('PACKAGE_FILE_NOT_THE_CONTRACT', path)
    package = {'unit': unit, 'version': version, 'base_sha': base_sha,
               'files': [{'path': p, 'sha256': sha256(d), 'content_b64': base64.b64encode(d).decode('ascii')}
                         for p, d in sorted(files.items())]}
    if set(package) != PACKAGE_KEYS or any(len(d) == 0 or len(d) > min(MAX_BYTES, policy['max_file_bytes']) for d in files.values()):
        raise Hold('PACKAGE_TOO_LARGE', 'um arquivo vazio ou maior que o limite')
    return package


def build_coverage_package(capture_dir, unit, version, base_sha, policy_raw, capture):
    """The closed package of the class coverage_evidence: the ``proposta/`` of the AUTHENTICATED capture (``mechanical_update_capture.load``), copied as published.

    Nothing is recomputed here: the verify job recomputes every file offline from that same capture and refuses any difference, so this copy adds no trust. The
    package is validated again by the opener against the policy and the closed paths of the class."""
    policy = load_policy(policy_raw)
    if not isinstance(base_sha, str) or len(base_sha) != 40:
        raise Hold('PACKAGE_INVALID', 'commit base fora do formato')
    root = Path(capture_dir) / 'proposta'
    if root.is_symlink() or not root.is_dir():
        raise Hold('CAPTURE_NOT_UNPACKED', 'proposta')
    files = {}
    for path in sorted(root.rglob('*')):
        if path.is_symlink() or (not path.is_file() and not path.is_dir()):
            raise Hold('FILE_NOT_PLAIN', path.relative_to(root).as_posix())
        if path.is_file():
            files[path.relative_to(root).as_posix()] = path.read_bytes()
    package = {'class': cov.CLASS, 'unit': unit, 'version': version, 'base_sha': base_sha, 'capture': cov.check_identity(capture),
               'files': [{'path': p, 'sha256': sha256(d), 'content_b64': base64.b64encode(d).decode('ascii')} for p, d in sorted(files.items())]}
    validate_coverage_package(package, policy)
    return package


def main(argv=None, *, environ=None):
    parser = argparse.ArgumentParser()
    parser.add_argument('--contract', type=Path, required=True)
    parser.add_argument('--produced', type=Path, required=True)
    parser.add_argument('--policy', type=Path, required=True)
    parser.add_argument('--base-sha', required=True)
    parser.add_argument('--out-dir', type=Path, required=True)
    args = parser.parse_args(argv)
    out = {'result': 'HOLD', 'reasons': []}
    try:
        package = build_package(args.contract.read_bytes(), args.produced, args.policy.read_bytes(), args.base_sha)
        digest = package_sha256(package)
        args.out_dir.mkdir(parents=True, exist_ok=True)
        (args.out_dir / 'package.json').write_text(json.dumps(package, sort_keys=True) + '\n', encoding='utf-8')
        (args.out_dir / 'package.sha256').write_text(digest + '\n', encoding='utf-8')
        out = {'result': 'PACKAGE', 'reasons': [], 'unit': package['unit'], 'version': package['version'], 'package_sha256': digest,
               'files': [f['path'] for f in package['files']]}
    except Hold as hold:
        out['reasons'].append({'code': hold.code, 'detail': hold.detail})
    except (OSError, ValueError) as exc:
        out['reasons'].append({'code': 'INPUT_UNREADABLE', 'detail': type(exc).__name__})
    except Exception as exc:  # fail closed
        out['reasons'].append({'code': 'UNEXPECTED_STATE', 'detail': type(exc).__name__})
    print(json.dumps(out, sort_keys=True))
    return 0 if out['result'] == 'PACKAGE' else 2


if __name__ == '__main__':
    sys.exit(main())
