#!/usr/bin/env python3
"""Gate complementar Node22: origem, identidade OCI/processo, Syft/Grype e atualidade.

Não substitui Trivy nem concede exceção de hardening. Nenhum resultado é reescrito.
"""
import argparse
from datetime import datetime, timezone
import gzip
import hashlib
import importlib.util
import json
import os
import posixpath
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile

HERE = Path(__file__).resolve().parent
RELEASE = HERE.parent / 'release/nodejs22'
SYFT = 'ghcr.io/anchore/syft@sha256:e97e20b6e6d1699c60296b66ab337941724f9bd06ac279d893eda89601fc4b2a'
GRYPE = 'ghcr.io/anchore/grype@sha256:013e16ae96bd64108973e3e9fecec63f7ff276358d34c46c25d33e2aac96539f'
ARCHES = {'amd64': 'x86_64', 'arm64': 'aarch64'}


def module(name):
    spec = importlib.util.spec_from_file_location(name, HERE / (name + '.py'))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def sha(data):
    return hashlib.sha256(data).hexdigest()


def write(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + '\n')


def run(args, out, name, env=None, timeout=600):
    """Preserva stdout, stderr e exit, inclusive erros de execução."""
    out.mkdir(parents=True, exist_ok=True)
    try:
        p = subprocess.run([str(x) for x in args], capture_output=True, timeout=timeout, env=env)
        code, stdout, stderr = p.returncode, p.stdout, p.stderr
    except (OSError, subprocess.TimeoutExpired) as exc:
        code, stdout, stderr = 125, b'', str(exc).encode()
    (out / (name + '.stdout')).write_bytes(stdout)
    (out / (name + '.stderr')).write_bytes(stderr)
    write(out / (name + '.command.json'), {'argv': [str(x) for x in args], 'exit': code})
    if code:
        raise ValueError(f'{name}: exit {code}; veja stdout/stderr')
    return stdout


def pins(root):
    rows = [line.split() for line in (root / 'PINS').read_text().splitlines()
            if line.strip() and not line.lstrip().startswith('#')]
    versions = [r[1] for r in rows if len(r) == 2 and r[0] == 'version']
    if len(versions) != 1 or not re.fullmatch(r'22\.\d+\.\d+', versions[0]):
        raise ValueError('versão Node22 pinada ausente/duplicada/inválida')
    binaries = [r for r in rows if r[0] == 'binary']
    if (len(binaries) != 2 or {r[1] for r in binaries} != set(ARCHES.values())
            or any(len(r) != 3 or not re.fullmatch('[0-9a-f]{64}', r[2]) for r in binaries)):
        raise ValueError('pins de executável ausentes/duplicados/inválidos')
    return versions[0], {r[1]: r[2] for r in binaries}


def origin(root, out):
    run(['bash', RELEASE / 'verify-release.sh', root, RELEASE / 'keys'], out, 'upstream-origin')


def root_files(layout, manifest, config, oci):
    """Lê sem extrair no host. Layouts apko; overlays ambíguos falham fechados."""
    root = {}
    layers = manifest['layers']
    if len(layers) != len(config['rootfs']['diff_ids']):
        raise ValueError('camadas/config inconsistentes')
    for idx, layer in enumerate(layers):
        path = oci.blob(layout, layer)
        with gzip.open(path, 'rb') as stream:
            digest = hashlib.file_digest(stream, 'sha256').hexdigest()
        if config['rootfs']['diff_ids'][idx] != 'sha256:' + digest:
            raise ValueError('diff_id da camada difere do config')
        with tarfile.open(path, 'r:gz') as archive:
            for entry in archive:
                name = entry.name.removeprefix('./').rstrip('/')
                if not name or name == '.':
                    continue
                pathparts = PurePosixPath(name).parts
                if name.startswith('/') or '..' in pathparts or any(p.startswith('.wh.') for p in pathparts):
                    raise ValueError('caminho OCI inseguro ou whiteout: identidade inconclusiva')
                for parent in PurePosixPath(name).parents:
                    if str(parent) in root and root[str(parent)]['kind'] != 'dir':
                        raise ValueError('entrada sob link/arquivo: identidade inconclusiva')
                if name in root:
                    previous = root[name]
                    if name.rsplit('/', 1)[-1] in ('node', 'nodejs') and not (entry.isdir() and previous['kind'] == 'dir'):
                        raise ValueError('executável Node sobrescrito: identidade inconclusiva')
                    # apko atualiza a base APK por camada. Último arquivo regular vence;
                    # mudanças de tipo/links continuam inconclusivas, sem extrair no host.
                    if not ((entry.isdir() and previous['kind'] == 'dir') or
                            (entry.isfile() and previous['kind'] == 'file') or
                            (entry.issym() and previous['kind'] == 'link' and previous['target'] == entry.linkname)):
                        raise ValueError('tipo/link OCI sobrescrito: identidade inconclusiva: ' + name)
                data = archive.extractfile(entry).read() if entry.isfile() else None
                root[name] = {'kind': 'file' if entry.isfile() else 'dir' if entry.isdir() else 'link',
                              'data': data, 'mode': entry.mode, 'target': entry.linkname, 'hardlink': entry.islnk()}
    return root


def identity(root, version, expected, member):
    # Não aceitar aliases explícitos do executável, mesmo com outro basename.
    for name, row in root.items():
        if row['kind'] != 'link':
            continue
        current, visited = name, set()
        for _ in range(64):
            if current == 'usr/bin/node':
                raise ValueError('outro caminho aponta ao executável Node')
            if current in visited:
                raise ValueError('ciclo de links OCI: identidade inconclusiva')
            visited.add(current)
            parts = current.split('/')
            prefix = next(('/'.join(parts[:n]) for n in range(1, len(parts) + 1)
                           if root.get('/'.join(parts[:n]), {}).get('kind') == 'link'), None)
            if prefix is None:
                break
            link = root[prefix]
            target = link['target']
            base = '' if target.startswith('/') or link.get('hardlink') else posixpath.dirname(prefix)
            current = posixpath.normpath(posixpath.join(base, target.lstrip('/'),
                                                       current[len(prefix):].lstrip('/'))).lstrip('/')
        else:
            raise ValueError('cadeia de links OCI excessiva')
    nodes = [p for p, row in root.items() if p.rsplit('/', 1)[-1] in ('node', 'nodejs') and row['kind'] != 'dir']
    if nodes != ['usr/bin/node'] or root[nodes[0]]['kind'] != 'file':
        raise ValueError('a imagem não contém exatamente um Node regular em /usr/bin/node')
    binary = root['usr/bin/node']['data']
    if sha(binary) != expected:
        raise ValueError('hash Node difere do pin upstream')
    db = root.get('usr/lib/apk/db/installed', root.get('lib/apk/db/installed', {})).get('data')
    if not db:
        raise ValueError('APK database ausente')
    packages, owners = [], []
    for record in db.decode().split('\n\n'):
        fields, folder, owned = {}, '', []
        for line in record.splitlines():
            if len(line) < 2 or line[1] != ':':
                continue
            key, val = line[0], line[2:]
            fields[key] = val
            if key == 'F':
                folder = val
            if key == 'R':
                owned.append(folder + '/' + val)
        if not fields:
            continue
        packages.append(fields)
        if 'usr/bin/node' in owned:
            owners.append(fields)
    if (len(owners) != 1 or owners[0].get('P') != 'image-base-nodejs-22'
            or owners[0].get('V') != version + '-r0' or owners[0].get('o') != 'image-base-nodejs-22'):
        raise ValueError('origem/versão/ownership APK do Node diverge')
    if any(p.get('P') != 'image-base-nodejs-22' and
           (p.get('P', '').startswith('nodejs') or 'nodejs=' in p.get('p', '')) for p in packages):
        raise ValueError('outro pacote Node/provider instalado')
    if any(p.startswith('usr/include/node/') for p in root):
        raise ValueError('headers Node presentes')
    if member == 'nodejs22':
        forbidden = {'bin/sh', 'usr/bin/sh', 'bin/busybox', 'usr/bin/busybox', 'usr/bin/npm',
                     'usr/bin/npx', 'usr/bin/corepack', 'sbin/apk', 'usr/sbin/apk', 'usr/bin/apk'}
        if forbidden & set(root):
            raise ValueError('tooling presente no runtime')
    elif 'usr/bin/npm' not in root:
        raise ValueError('npm ausente no dev')
    return binary


def analysis(syft, grype, expected, version, now=None):
    artifacts = syft.get('artifacts')
    if not isinstance(artifacts, list):
        raise ValueError('SBOM Syft inválido')
    nodes = [a for a in artifacts if a.get('name') == 'node' and a.get('type') == 'binary']
    if len(nodes) != 1 or nodes[0].get('version') != version:
        raise ValueError('Syft não identificou univocamente o Node esperado')
    if not any(f.get('location', {}).get('path') == '/usr/bin/node'
               and any(d.get('algorithm') == 'sha256' and d.get('value') == expected for d in f.get('digests', []))
               for f in syft.get('files', [])):
        raise ValueError('hash no SBOM difere do executável')
    if (syft.get('source', {}).get('type') != 'directory'
            or grype.get('source', {}).get('type') != 'directory'
            or not syft.get('source', {}).get('metadata', {}).get('path')
            or grype['source'].get('target') != syft['source']['metadata']['path']):
        raise ValueError('origem Grype diverge do SBOM isolado')
    descriptor = grype.get('descriptor', {})
    status = descriptor.get('db', {}).get('status', {})
    if status.get('valid') is not True or not status.get('built') or not status.get('from', '').startswith('https://'):
        raise ValueError('banco Grype sem origem/validade/data')
    built = datetime.fromisoformat(status['built'].replace('Z', '+00:00'))
    age = ((now or datetime.now(timezone.utc)) - built).total_seconds()
    if not 0 <= age <= 72 * 3600:
        raise ValueError('banco Grype fora da janela de 72h')
    if syft.get('descriptor', {}).get('version') != '1.57.2' or descriptor.get('version') != '0.122.0':
        raise ValueError('versão scanner diverge do pin')
    if grype.get('ignoredMatches'):
        raise ValueError('Grype omitiu achados: resultado inconclusivo')
    matches = grype.get('matches')
    if not isinstance(matches, list):
        raise ValueError('resultado Grype incompleto')
    # Toda CVE encontrada bloqueia, sem ignore/allowlist e sem apagar severidades baixas.
    return {'database': descriptor['db'], 'cves': [m['vulnerability'] for m in matches],
            'result': 'REJECT' if matches else 'NO_MATCHES',
            'note': 'NO_MATCHES não prova ausência de vulnerabilidades; atualidade é obrigatória'}


def catalog_node_identity(root, dest, expected_version):
    """Classifica bytes ELF sob nome node, vinculando aliases aos caminhos originais.

    O catalogador do Syft usa basename como pré-filtro. A cópia recebe esse nome
    só para identificação; bytes e resultados brutos não mudam, e o mapa por hash
    conserva todos os caminhos originais, inclusive cópias idênticas renomeadas.
    """
    folder, mapping = dest / 'identity-elf', {}
    for name, row in root.items():
        if row['kind'] == 'file' and row['data'].startswith(b'\x7fELF'):
            digest = sha(row['data'])
            mapping.setdefault(digest, []).append(name)
            file = folder / digest / 'node'
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_bytes(row['data'])
    write(dest / 'identity-paths.json', mapping)
    run(['docker', 'run', '--rm', '--network', 'none', '-e', 'SYFT_CHECK_FOR_APP_UPDATE=false',
         '-v', str(dest.resolve()) + ':' + str(dest.resolve()), SYFT, 'scan', 'dir:' + str(folder.resolve()),
         '-o', 'syft-json=' + str((dest / 'identity-syft.json').resolve())], dest, 'identity-syft')
    document = json.loads((dest / 'identity-syft.json').read_bytes())
    nodes = [a for a in document['artifacts'] if a.get('name') == 'node' and a.get('type') == 'binary']
    paths = []
    for node in nodes:
        if node.get('version') != expected_version:
            raise ValueError('outro Node ELF presente na imagem')
        for loc in node.get('locations', []):
            match = re.fullmatch(r'/([0-9a-f]{64})/node', loc.get('path', ''))
            if not match or match[1] not in mapping:
                raise ValueError('localização Syft sem vínculo ao ELF original')
            paths.extend(mapping[match[1]])
    if paths != ['usr/bin/node']:
        raise ValueError('inventário ELF não demonstra exatamente um Node, inclusive arquivos renomeados')
    shutil.rmtree(folder)


def load_process(layout, entry, manifest, config, out, arch):
    """Importa o manifest verificado; executa digest imutável retornado pelo Docker (sem tag)."""
    oci = module('oci_artifact')
    view = out / 'load'
    view.mkdir()
    write(view / 'index.json', {'schemaVersion': 2, 'mediaType': oci.INDEX, 'manifests': [entry]})
    write(view / 'oci-layout', {'imageLayoutVersion': '1.0.0'})
    descriptors = [entry, manifest['config'], *manifest['layers']]
    archive_path = out / 'image.tar'
    with tarfile.open(archive_path, 'w') as archive:
        archive.add(view / 'index.json', arcname='index.json')
        archive.add(view / 'oci-layout', arcname='oci-layout')
        for desc in descriptors:
            archive.add(oci.blob(layout, desc), arcname='blobs/sha256/' + desc['digest'][7:])
    loaded = run(['docker', 'load', '--input', archive_path], out, 'docker-load').decode()
    image_ids = re.findall(r'^Loaded image ID: (sha256:[0-9a-f]{64})$', loaded, re.MULTILINE)
    if len(image_ids) != 1 or image_ids[0] not in (entry['digest'], manifest['config']['digest']):
        raise ValueError('Docker load não retornou o digest imutável esperado')
    image_id = image_ids[0]
    archive_path.unlink()  # Os layouts OCI são preservados pelo artifact existente.
    inspected = json.loads(run(['docker', 'image', 'inspect', image_id], out, 'docker-inspect'))[0]
    if (inspected['Id'] != image_id or inspected['RootFS']['Layers'] != config['rootfs']['diff_ids']
            or inspected['Architecture'] != arch or inspected['Os'] != 'linux'
            or any(inspected['Config'].get(k) != v for k, v in config['config'].items()
                   if k in ('Env', 'User', 'WorkingDir', 'Entrypoint', 'Cmd'))
            or (inspected.get('Descriptor') and inspected['Descriptor']['digest'] != entry['digest'])):
        raise ValueError('imagem importada diverge do config/camadas verificados')
    probe = "const f=require('fs'),c=require('crypto'); console.log(JSON.stringify({version:process.versions.node,arch:process.arch,path:process.execPath,sha256:c.createHash('sha256').update(f.readFileSync('/proc/self/exe')).digest('hex')}))"
    return json.loads(run(['docker', 'run', '--rm', '--pull=never', '--platform', 'linux/' + arch,
                          '--network', 'none', '--read-only', '--cap-drop', 'ALL', '--security-opt',
                          'no-new-privileges', '--entrypoint', '/usr/bin/node', image_id, '-e', probe], out, 'process'))


def scan_image(layout, member, release_root, out, database=None, require_ca=True):
    oci = module('oci_artifact')
    version, hashes = pins(release_root)
    binding = oci.verify(layout)
    _, index = oci.load_index(layout)
    results = []
    for entry in index['manifests']:
        arch = entry['platform']['architecture']
        dest = out / arch
        dest.mkdir(parents=True)
        row = {'index_digest': binding['digest'], 'manifest_digest': entry['digest'], 'platform': 'linux/' + arch}
        try:
            manifest = json.loads(oci.blob(layout, entry).read_bytes())
            config = json.loads(oci.blob(layout, manifest['config']).read_bytes())
            if require_ca and 'NODE_OPTIONS=--use-openssl-ca' not in config['config'].get('Env', []):
                raise ValueError('NODE_OPTIONS não prepara o store OpenSSL')
            root = root_files(layout, manifest, config, oci)
            binary = identity(root, version, hashes[ARCHES[arch]], member)
            catalog_node_identity(root, dest, version)
            isolated = dest / 'binary/usr/bin/node'
            isolated.parent.mkdir(parents=True)
            isolated.write_bytes(binary)
            row.update({'sha256': sha(binary), 'version': version, 'config_digest': manifest['config']['digest']})
            process = load_process(layout, entry, manifest, config, dest, arch)
            row['process'] = process
            if process != {'version': version, 'arch': {'amd64': 'x64', 'arm64': 'arm64'}[arch],
                           'path': '/usr/bin/node', 'sha256': sha(binary)}:
                raise ValueError('processo diverge do arquivo OCI/pin')
            mount = ['-v', str(out.resolve()) + ':' + str(out.resolve())]
            run(['docker', 'run', '--rm', '--network', 'none', '-e', 'SYFT_CHECK_FOR_APP_UPDATE=false',
                 *mount, SYFT, 'scan', 'dir:' + str((dest / 'binary').resolve()),
                 '-o', 'syft-json=' + str((dest / 'syft.json').resolve())], dest, 'syft')
            db = (database or out / 'database').resolve()
            db.mkdir(parents=True, exist_ok=True)
            grype_env = ['-e', 'GRYPE_DB_CACHE_DIR=' + str(db), '-e', 'GRYPE_CHECK_FOR_APP_UPDATE=false']
            if database is None:
                run(['docker', 'run', '--rm', '-v', str(db) + ':' + str(db), *grype_env, GRYPE,
                     'db', 'update'], out, 'grype-db-update-' + arch)
            run(['docker', 'run', '--rm', '--network', 'none', *mount, '-v', str(db) + ':' + str(db),
                 *grype_env, '-e', 'GRYPE_DB_AUTO_UPDATE=false', GRYPE, 'sbom:' + str((dest / 'syft.json').resolve()),
                 '-o', 'json', '--file', str((dest / 'grype.json').resolve())], dest, 'grype')
            db_records = []
            for db_file in sorted(db.rglob('*')):
                if db_file.is_file() and db_file.suffix in ('.db', '.json'):
                    with db_file.open('rb') as stream:
                        db_records.append({'file': str(db_file.relative_to(db)), 'bytes': db_file.stat().st_size,
                                           'sha256': hashlib.file_digest(stream, 'sha256').hexdigest()})
            if not any(r['file'].endswith('vulnerability.db') for r in db_records):
                raise ValueError('banco Grype não preservado')
            write(dest / 'database-files.json', db_records)
            row['database_files'] = db_records
            row['analysis'] = analysis(json.loads((dest / 'syft.json').read_bytes()),
                                       json.loads((dest / 'grype.json').read_bytes()), sha(binary), version)
            row['result'] = 'REJECT' if row['analysis']['cves'] else 'PASS_ANALYSIS'
            isolated.unlink()  # A identidade e o hash permanecem no SBOM e no OCI original.
        except Exception as exc:
            row.update(result='INDETERMINATE', reason=str(exc))
        write(dest / 'identity-analysis.json', row)
        results.append(row)
    return results


def verdict(images, freshness):
    """Uma decisão única, inclusive para controles; nenhuma versão recebe exceção."""
    rows = [row for group in images.values() for row in group]
    return 'PASS' if rows and freshness.get('result') == 'CURRENT' and all(
        row.get('result') == 'PASS_ANALYSIS' for row in rows) else 'REJECT'


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('operation', choices=['build', 'scan'])
    p.add_argument('--members', type=Path, required=True)
    p.add_argument('--reports', type=Path, required=True)
    args = p.parse_args()
    members = args.members.read_text().splitlines()
    if not {'nodejs22', 'nodejs22-dev'} & set(members):
        return 0
    out = args.reports.resolve()
    out.mkdir(parents=True, exist_ok=True)
    decision = {'result': 'INDETERMINATE', 'hardening': 'non-PIE; no fortify; corporate approval absent; R107 active'}
    try:
        selected = RELEASE / 'v22.23.5'
        origin(selected, out)
        if args.operation == 'build':
            recipe = HERE.parent / 'melange/image-base-nodejs-22.yaml'
            run(['bash', RELEASE / 'check-recipe-pins.sh', recipe, selected], out, 'recipe-pins')
            for arch in ARCHES.values():
                run(['docker', 'run', '--privileged', '--rm', '-v', str(recipe.parent) + ':/work', '-w', '/work',
                     os.environ['MELANGE_IMAGE'], 'build', recipe.name, '--arch', arch, '--signing-key', 'melange.rsa'],
                    out, 'melange-' + arch, timeout=900)
            decision['result'] = 'PASS_BUILD'
        else:
            freshness = module('node_freshness')
            capture = freshness.capture(out / 'upstream', RELEASE)
            results = {}
            # Um único snapshot de banco para os dois membros e arquiteturas.
            database = Path(tempfile.mkdtemp(prefix='factory-node-grype-'))
            run(['docker', 'run', '--rm', '-v', str(database) + ':' + str(database),
                 '-e', 'GRYPE_DB_CACHE_DIR=' + str(database), '-e', 'GRYPE_CHECK_FOR_APP_UPDATE=false',
                 GRYPE, 'db', 'update'], out, 'grype-db-update')
            for member in members:
                if member in {'nodejs22', 'nodejs22-dev'}:
                    rows = scan_image(HERE.parent / (member + '.oci'), member, selected, out / member, database)
                    results[member] = rows
            version, _ = pins(selected)
            current = freshness.evaluate_capture(capture, version)
            decision.update(images=results, freshness=current)
            decision['result'] = verdict(results, current)
        write(out / 'decision.json', decision)
    except Exception as exc:
        decision['reason'] = str(exc)
        write(out / 'decision.json', decision)
    print(json.dumps(decision))
    return 0 if decision['result'] in ('PASS_BUILD', 'PASS') else 1


if __name__ == '__main__':
    sys.exit(main())
