#!/usr/bin/env python3
"""Gate complementar dotnet10 (rota A): pins, construção dos APKs e retenção pela cobertura.

Roda no passo de build, antes de qualquer imagem. Retém a unidade (exit 1) quando:
- as receitas melange ou apko divergem de release/dotnet10/upstream.json;
- o assessment de cobertura está ausente, não é regular, excede o limite, não é o blob
  versionado na revisão autorizada, tem JSON ambíguo ou schema fora do contrato;
- o APK construído não traz, por arquitetura, exatamente os bytes do sujeito avaliado
  (biblioteca nativa de compressão e System.IO.Compression.dll), ou a biblioteca exporta
  outro conjunto de símbolos ou alguma das quatro funções.
Não substitui Trivy, não muda o gate da nodejs22 e não concede exceção. Nenhum resultado é
reescrito: a decisão fica em decision.json, junto do stdout/stderr de cada comando.
"""
import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tarfile

HERE = Path(__file__).resolve().parent
PIPELINE = HERE.parent
RELEASE = PIPELINE / 'release/dotnet10'
MELANGE_DIR = PIPELINE / 'melange'
FRAMEWORKS = PIPELINE / 'frameworks'
MEMBERS = {'dotnet10': 'factory-aspnet-10', 'dotnet10-dev': 'factory-dotnet-10-sdk'}
ARCHES = ('x86_64', 'aarch64')
ELF_MACHINES = {'x86_64': 62, 'aarch64': 183}
CONDITIONS = ('THM-ZLIB-001', 'TOB-ZLIB-004', 'TOB-ZLIB-014', 'TOB-ZLIB-013')
TARGETS = ('inflateGetDictionary', 'inflateSync', 'inflatePrime', 'deflatePrime')
CAVEATS = ('P3-1', 'P3-2')
ASSESSMENT_LIMIT = 256 * 1024
UPSTREAM_LIMIT = 64 * 1024
LIBRARY_LIMIT = 64 * 1024 * 1024
HEX = {64: re.compile('[0-9a-f]{64}'), 128: re.compile('[0-9a-f]{128}'), 40: re.compile('[0-9a-f]{40}')}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def write(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + '\n')


def closed(value, required, what):
    if not isinstance(value, dict) or set(value) != set(required):
        raise ValueError(f'{what}: campos fora do contrato')


def hexa(value, size, what):
    if not isinstance(value, str) or not HEX[size].fullmatch(value):
        raise ValueError(f'{what}: hash inválido')
    return value


def strict_json(raw, what):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f'{what}: chave JSON duplicada {key}')
            result[key] = value
        return result

    def constant(value):
        raise ValueError(f'{what}: constante JSON não finita {value}')
    try:
        return json.loads(raw.decode('utf-8'), object_pairs_hook=unique, parse_constant=constant)
    except UnicodeDecodeError as exc:
        raise ValueError(f'{what}: não é UTF-8') from exc


def read_limited(path, limit, what):
    if path.is_symlink() or not path.is_file():
        raise ValueError(f'{what}: ausente ou não regular')
    with path.open('rb') as stream:
        raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise ValueError(f'{what}: excede o limite')
    return raw


def verify_revision(path, revision, raw):
    """The assessment must be the tracked blob of the authorized revision, byte for byte."""
    root = PIPELINE.parent
    if not isinstance(revision, str) or not HEX[40].fullmatch(revision):
        raise ValueError('revisão autorizada do assessment ausente ou inválida')
    env = {k: v for k, v in os.environ.items() if not k.startswith('GIT_')}

    def git(*args):
        try:
            done = subprocess.run(['git', '-C', str(root), *args], env=env, capture_output=True, timeout=30)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise ValueError('leitura do blob da revisão autorizada indisponível') from exc
        if done.returncode:
            raise ValueError('não foi possível conferir o blob do assessment na revisão autorizada')
        return done.stdout
    if git('rev-parse', 'HEAD').decode().strip() != revision:
        raise ValueError('HEAD difere da revisão autorizada do assessment')
    relative = path.resolve().relative_to(root.resolve()).as_posix()
    record = git('ls-tree', '-z', revision, '--', relative).rstrip(b'\0')
    if not re.fullmatch(rb'100644 blob [0-9a-f]{40}\t' + re.escape(relative.encode()), record):
        raise ValueError('assessment não é um arquivo regular versionado na revisão autorizada')
    if git('show', revision + ':' + relative) != raw:
        raise ValueError('assessment difere do blob da revisão autorizada')


def load_assessment(path, revision):
    raw = read_limited(path, ASSESSMENT_LIMIT, 'assessment')
    verify_revision(path, revision, raw)
    doc = strict_json(raw, 'assessment')
    closed(doc, ('schema_version', 'scope', 'component', 'review_basis', 'conditions', 'caveats',
                 'validity', 'subjects'), 'assessment')
    if type(doc['schema_version']) is not int or doc['schema_version'] != 1:
        raise ValueError('assessment: versão de schema não suportada')
    if doc['scope'] != 'official-dotnet-native-compression':
        raise ValueError('assessment: escopo diferente')
    closed(doc['component'], ('name', 'version', 'upstream_commit', 'vendored_in'), 'assessment.component')
    if doc['component']['name'] != 'zlib-ng':
        raise ValueError('assessment: componente diferente')
    hexa(doc['component']['upstream_commit'], 40, 'assessment.component')
    if not isinstance(doc['review_basis'], list) or not doc['review_basis']:
        raise ValueError('assessment: base de revisão ausente')
    for ref in doc['review_basis']:
        closed(ref, ('id', 'url', 'sha256', 'bytes', 'scope_note'), 'assessment.review_basis')
        hexa(ref['sha256'], 64, 'assessment.review_basis')
        if (not isinstance(ref['url'], str) or not ref['url'].startswith('https://github.com/')
                or type(ref['bytes']) is not int or ref['bytes'] <= 0):
            raise ValueError('assessment: referência de revisão inválida')
    ids = [c.get('id') for c in doc['conditions']] if isinstance(doc['conditions'], list) else None
    if ids is None or sorted(ids) != sorted(CONDITIONS):
        raise ValueError('assessment: as quatro condições não estão todas, ou há outras')
    for condition in doc['conditions']:
        closed(condition, ('id', 'fix', 'zlib_ng_port', 'component_status', 'product_status', 'justification',
                           'precondition', 'mechanism'), 'assessment.conditions')
        if (condition['product_status'] != 'not_affected'
                or condition['justification'] != 'vulnerable_code_not_in_execute_path'):
            raise ValueError(f'assessment: {condition["id"]} não está not_affected com a justificativa registrada')
    caveats = [c.get('id') for c in doc['caveats']] if isinstance(doc['caveats'], list) else None
    if caveats is None or sorted(caveats) != sorted(CAVEATS):
        raise ValueError('assessment: as duas ressalvas P3 da revisão não estão todas')
    for caveat in doc['caveats']:
        closed(caveat, ('id', 'text'), 'assessment.caveats')
    if not isinstance(doc['subjects'], dict) or set(doc['subjects']) != set(ARCHES):
        raise ValueError('assessment: sujeitos por arquitetura ausentes ou excedentes')
    for arch, subject in doc['subjects'].items():
        closed(subject, ('runtime_version', 'native', 'managed'), f'assessment.subjects.{arch}')
        closed(subject['native'], ('path', 'sha256', 'gnu_build_id', 'exports'), f'assessment.subjects.{arch}.native')
        closed(subject['managed'], ('path', 'sha256'), f'assessment.subjects.{arch}.managed')
        hexa(subject['native']['sha256'], 64, arch)
        hexa(subject['managed']['sha256'], 64, arch)
        hexa(subject['native']['gnu_build_id'], 40, arch)
        exports = subject['native']['exports']
        if (not isinstance(exports, list) or not exports or len(set(exports)) != len(exports)
                or not all(isinstance(e, str) for e in exports) or set(exports) & set(TARGETS)):
            raise ValueError(f'assessment: exports de {arch} inválidos')
        version = subject['runtime_version']
        prefix = f'usr/share/dotnet/shared/Microsoft.NETCore.App/{version}/'
        if (subject['native']['path'] != prefix + 'libSystem.IO.Compression.Native.so'
                or subject['managed']['path'] != prefix + 'System.IO.Compression.dll'):
            raise ValueError(f'assessment: caminhos de {arch} não são os do runtime {version}')
    return {'document': doc, 'sha256': sha(raw), 'source_revision': revision}


def load_upstream(path):
    doc = strict_json(read_limited(path, UPSTREAM_LIMIT, 'upstream.json'), 'upstream.json')
    closed(doc, ('schema_version', 'vendor', 'release', 'anchors', 'packages'), 'upstream.json')
    if doc['schema_version'] != 1 or doc['vendor'] != 'Microsoft':
        raise ValueError('upstream.json: schema ou fornecedor diferente')
    packages = {}
    for entry in doc['packages']:
        closed(entry, ('package', 'recipe', 'framework', 'version', 'runtime_version', 'files'), 'upstream.json.packages')
        if MEMBERS.get(entry['framework']) != entry['package'] or entry['package'] in packages:
            raise ValueError('upstream.json: pacote e membro não correspondem')
        packages[entry['package']] = entry
    if set(packages) != set(MEMBERS.values()):
        raise ValueError('upstream.json: o par runtime e SDK não está completo')
    runtimes = {entry['runtime_version'] for entry in packages.values()}
    if len(runtimes) != 1 or packages['factory-aspnet-10']['version'] not in runtimes:
        raise ValueError('upstream.json: o runtime do SDK difere do runtime da variante run')
    return doc, packages


def framework_pin(member, entry):
    """The apko recipe selects the Factory package by its exact version, once, and nothing else of .NET."""
    lines = (FRAMEWORKS / (member + '.yaml')).read_text(encoding='utf-8').splitlines()
    items = [line.strip()[2:] for line in lines if re.fullmatch(r'    - \S+', line)]
    expected = f'{entry["package"]}={entry["version"]}-r0'
    dotnet = [item for item in items if re.search(r'dotnet|aspnet', item)]
    if dotnet != [expected]:
        raise ValueError(f'{member}.yaml seleciona {dotnet}, esperado [{expected}]')
    if any(line.startswith('environment:') for line in lines):
        raise ValueError(f'{member}.yaml mudou as variáveis da imagem')


def elf_facts(data, arch):
    """Exported dynamic symbols and GNU build-id of an ELF64 little-endian shared object."""
    if data[:4] != b'\x7fELF' or data[4] != 2 or data[5] != 1:
        raise ValueError('biblioteca nativa não é ELF64 little-endian')
    machine, = struct.unpack_from('<H', data, 18)
    if machine != ELF_MACHINES[arch]:
        raise ValueError(f'biblioteca nativa de outra arquitetura ({machine})')
    shoff, = struct.unpack_from('<Q', data, 0x28)
    shentsize, shnum, shstrndx = struct.unpack_from('<HHH', data, 0x3A)
    if shentsize != 64 or not shnum or shstrndx >= shnum or shoff + shnum * 64 > len(data):
        raise ValueError('tabela de seções da biblioteca nativa inválida')
    sections = []
    for i in range(shnum):
        name, kind, _, _, off, size, link, _, _, _ = struct.unpack_from('<IIQQQQIIQQ', data, shoff + i * 64)
        if off + size > len(data) and kind != 8:
            raise ValueError('seção fora do arquivo')
        sections.append((name, kind, off, size, link))
    names_off = sections[shstrndx][2]

    def cstr(base, offset):
        end = data.index(b'\0', base + offset)
        return data[base + offset:end].decode('ascii', 'replace')
    named = {cstr(names_off, s[0]): s for s in sections}
    dynsym = [s for s in sections if s[1] == 11]
    if len(dynsym) != 1:
        raise ValueError('biblioteca nativa sem uma única .dynsym')
    _, _, off, size, link = dynsym[0]
    strtab = sections[link][2]
    exports = []
    for i in range(size // 24):
        st_name, st_info, st_other, st_shndx, _, _ = struct.unpack_from('<IBBHQQ', data, off + i * 24)
        if st_name and st_shndx != 0 and st_info >> 4 in (1, 2) and st_other & 3 in (0, 3):
            exports.append(cstr(strtab, st_name))
    note = named.get('.note.gnu.build-id')
    build_id = None
    if note:
        namesz, descsz, _ = struct.unpack_from('<III', data, note[2])
        start = note[2] + 12 + ((namesz + 3) & ~3)
        build_id = data[start:start + descsz].hex()
    return sorted(exports), build_id


def apk_files(apk, wanted, package, version, arch):
    """Read the wanted regular files of an APK (concatenated gzip tar segments), refusing duplicates."""
    found, info = {}, None
    # gzip.open reads the concatenated gzip members of an APK as one stream (tarfile's own
    # 'r|gz' does not, and spins on them); ignore_zeros reads past the end-of-archive blocks
    # that may close the signature and control segments.
    with gzip.open(apk, 'rb') as stream, tarfile.open(fileobj=stream, mode='r|', ignore_zeros=True) as archive:
        for member in archive:
            name = member.name[2:] if member.name.startswith('./') else member.name
            if name == '.PKGINFO':
                info = archive.extractfile(member).read(UPSTREAM_LIMIT).decode('utf-8', 'replace')
            if name in wanted:
                if name in found or not member.isfile() or member.size > LIBRARY_LIMIT:
                    raise ValueError(f'{apk.name}: {name} duplicado, não regular ou excessivo')
                found[name] = archive.extractfile(member).read()
    fields = dict(line.split(' = ', 1) for line in (info or '').splitlines() if ' = ' in line)
    if (fields.get('pkgname'), fields.get('pkgver'), fields.get('arch')) != (package, version + '-r0', arch):
        raise ValueError(f'{apk.name}: .PKGINFO não é {package} {version}-r0 {arch}')
    missing = sorted(set(wanted) - set(found))
    if missing:
        raise ValueError(f'{apk.name}: faltam {missing}')
    return found


def check_subject(subject, files, arch, apk):
    native, managed = subject['native'], subject['managed']
    library = files[native['path']]
    if sha(library) != native['sha256']:
        raise ValueError(f'{apk}: biblioteca nativa {sha(library)} não é o sujeito avaliado {native["sha256"]}')
    exports, build_id = elf_facts(library, arch)
    if build_id != native['gnu_build_id']:
        raise ValueError(f'{apk}: build-id {build_id} não é o avaliado')
    exposed = sorted(set(exports) & set(TARGETS))
    if exposed:
        raise ValueError(f'{apk}: a biblioteca exporta {exposed}')
    if exports != sorted(native['exports']):
        raise ValueError(f'{apk}: exports {exports} diferem dos avaliados')
    if sha(files[managed['path']]) != managed['sha256']:
        raise ValueError(f'{apk}: System.IO.Compression.dll não é o sujeito avaliado')
    return {'native_sha256': native['sha256'], 'build_id': build_id, 'exports': len(exports),
            'managed_sha256': managed['sha256']}


def run(args, out, name, timeout=900):
    """Preserva stdout, stderr e exit, inclusive erros de execução."""
    out.mkdir(parents=True, exist_ok=True)
    try:
        done = subprocess.run([str(x) for x in args], capture_output=True, timeout=timeout)
        code, stdout, stderr = done.returncode, done.stdout, done.stderr
    except (OSError, subprocess.TimeoutExpired) as exc:
        code, stdout, stderr = 125, b'', str(exc).encode()
    (out / (name + '.stdout')).write_bytes(stdout)
    (out / (name + '.stderr')).write_bytes(stderr)
    write(out / (name + '.command.json'), {'argv': [str(x) for x in args], 'exit': code})
    if code:
        raise ValueError(f'{name}: exit {code}; veja stdout/stderr')
    return stdout


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('operation', choices=['build', 'verify'],
                   help='build: pins, melange e retenção; verify: só pins e retenção sobre APKs já construídos')
    p.add_argument('--members', type=Path, required=True)
    p.add_argument('--reports', type=Path, required=True)
    p.add_argument('--source-revision')
    p.add_argument('--assessment', type=Path, default=RELEASE / 'coverage/assessment.json')
    p.add_argument('--upstream', type=Path, default=RELEASE / 'upstream.json')
    p.add_argument('--packages', type=Path, default=MELANGE_DIR / 'packages')
    args = p.parse_args(argv)
    selected = [m for m in args.members.read_text(encoding='utf-8').splitlines() if m in MEMBERS]
    if not selected:
        return 0
    out = args.reports.resolve()
    out.mkdir(parents=True, exist_ok=True)
    decision = {'result': 'REJECT', 'members': selected}
    try:
        assessment = load_assessment(args.assessment, args.source_revision)
        decision['assessment'] = {'sha256': assessment['sha256'], 'source_revision': assessment['source_revision']}
        (out / 'coverage-assessment.json').write_text(json.dumps(assessment['document'], indent=2) + '\n')
        _, packages = load_upstream(args.upstream)
        for member in selected:
            entry = packages[MEMBERS[member]]
            run(['bash', RELEASE / 'check-recipe-pins.sh', MELANGE_DIR / entry['recipe'], args.upstream],
                out, 'recipe-pins-' + member)
            framework_pin(member, entry)
        if args.operation == 'build':
            for member in selected:
                recipe = packages[MEMBERS[member]]['recipe']
                for arch in ARCHES:
                    run(['docker', 'run', '--privileged', '--rm', '-v', str(MELANGE_DIR) + ':/work', '-w', '/work',
                         os.environ['MELANGE_IMAGE'], 'build', recipe, '--arch', arch, '--signing-key', 'melange.rsa'],
                        out, f'melange-{member}-{arch}', timeout=1800)
        subjects = assessment['document']['subjects']
        checked = {}
        for member in selected:
            entry = packages[MEMBERS[member]]
            for arch in ARCHES:
                subject = subjects[arch]
                if subject['runtime_version'] != entry['runtime_version']:
                    raise ValueError(f'{member}: runtime {entry["runtime_version"]} não é o avaliado {subject["runtime_version"]}')
                apk = args.packages / arch / f'{entry["package"]}-{entry["version"]}-r0.apk'
                files = apk_files(apk, (subject['native']['path'], subject['managed']['path']),
                                  entry['package'], entry['version'], arch)
                checked[f'{member}/{arch}'] = check_subject(subject, files, arch, apk.name)
        decision.update(result='PASS_BUILD', subjects=checked)
    except Exception as exc:
        decision['reason'] = str(exc)
    write(out / 'decision.json', decision)
    print(json.dumps(decision))
    return 0 if decision['result'] == 'PASS_BUILD' else 1


if __name__ == '__main__':
    sys.exit(main())
