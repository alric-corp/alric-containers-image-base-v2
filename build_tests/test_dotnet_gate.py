"""Contraprovas do gate dotnet10 (rota A), sem Docker, sem rede e sem binários reais.

Cada caso monta um repositório Git temporário com o gate, os pins e as receitas reais, um ELF
sintético (só .dynsym, .dynstr e build-id) e APKs sintéticos de três segmentos gzip, e confere
pela razão registrada em decision.json qual regra reteve a unidade.
DOTNET_GATE_SOURCE e DOTNET_PINS_CHECK trocam o gate e o verificador de pins (script de mutantes).
"""
import copy
import gzip
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tarfile
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
GATE = Path(os.environ.get('DOTNET_GATE_SOURCE', ROOT / 'pipeline/scripts/dotnet_gate.py'))
COPIED = ('pipeline/release/dotnet10/upstream.json', 'pipeline/release/dotnet10/check-recipe-pins.sh',
          'pipeline/melange/dotnet10.melange.yaml', 'pipeline/melange/dotnet10-dev.melange.yaml',
          'pipeline/frameworks/dotnet10.yaml', 'pipeline/frameworks/dotnet10-dev.yaml')
ASSESSMENT = 'pipeline/release/dotnet10/coverage/assessment.json'
EXPORTS = ['BrotliDecoderCreateInstance', 'CompressionNative_Crc32', 'CompressionNative_Inflate',
           'CompressionNative_InflateInit2_', 'CompressionNative_InflateReset2_']
MACHINES = {'x86_64': 62, 'aarch64': 183}
PACKAGES = {'dotnet10': ('factory-aspnet-10', '10.0.15'), 'dotnet10-dev': ('factory-dotnet-10-sdk', '10.0.404')}


def elf(machine, exports, build_id, local=('inflateSync', 'inflatePrime')):
    """A minimal ELF64 shared object: exported functions, local ones, and a GNU build-id."""
    names = list(exports) + list(local)
    dynstr = b'\0' + b''.join(n.encode() + b'\0' for n in names)
    symbols, offset = [b'\0' * 24], 1
    for name in names:
        binding = 1 if name in exports else 0
        symbols.append(struct.pack('<IBBHQQ', offset, (binding << 4) | 2, 0, 1, 0x1000, 16))
        offset += len(name) + 1
    dynsym = b''.join(symbols)
    note = struct.pack('<III', 4, len(build_id), 3) + b'GNU\0' + build_id
    shstr = b'\0.dynstr\0.dynsym\0.note.gnu.build-id\0.shstrtab\0'
    blobs = [dynstr, dynsym, note, shstr]
    body, offsets = b'', []
    for blob in blobs:
        offsets.append(64 + len(body))
        body += blob + b'\0' * (-len(blob) % 8)
    shoff = 64 + len(body)
    def header(name, kind, off, size, link=0, entsize=0):
        return struct.pack('<IIQQQQIIQQ', name, kind, 0, 0, off, size, link, 0, 8, entsize)
    sections = (b'\0' * 64 + header(1, 3, offsets[0], len(dynstr)) + header(9, 11, offsets[1], len(dynsym), 1, 24)
                + header(17, 7, offsets[2], len(note)) + header(36, 3, offsets[3], len(shstr)))
    ident = b'\x7fELF' + bytes([2, 1, 1, 0]) + b'\0' * 8
    head = ident + struct.pack('<HHIQQQIHHHHHH', 3, machine, 1, 0, 0, shoff, 0, 64, 0, 0, 64, 5, 4)
    return head + body + sections


def segment(files):
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode='w', format=tarfile.USTAR_FORMAT) as archive:
        for name, data in files:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    return gzip.compress(raw.getvalue())


def apk(package, version, arch, files):
    info = f'pkgname = {package}\npkgver = {version}-r0\narch = {arch}\n'.encode()
    return segment([('.SIGN.RSA256.fixture.rsa.pub', b'signature')]) + segment([('.PKGINFO', info)]) + segment(files)


def git(root, *args):
    done = subprocess.run(['git', '-C', str(root), '-c', 'user.name=dotnet-gate-fixture', '-c', 'user.email=fixture@invalid',
                           '-c', 'commit.gpgsign=false', '-c', 'core.hooksPath=/dev/null', *args],
                          capture_output=True, text=True, check=True)
    return done.stdout.strip()


class Fixture:
    """A temporary repository with the gate and a coherent unit; tests change one thing at a time."""

    def __init__(self, case):
        self.case = case
        self.dir = tempfile.TemporaryDirectory(prefix='dotnet-gate-')
        case.addCleanup(self.dir.cleanup)
        self.root = Path(self.dir.name)
        for relative in COPIED:
            target = self.root / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            source = ROOT / relative
            if relative.endswith('check-recipe-pins.sh') and os.environ.get('DOTNET_PINS_CHECK'):
                source = Path(os.environ['DOTNET_PINS_CHECK'])
            shutil.copy2(source, target)
        gate = self.root / 'pipeline/scripts/dotnet_gate.py'
        gate.parent.mkdir(parents=True)
        shutil.copy2(GATE, gate)
        self.assessment = json.loads((ROOT / ASSESSMENT).read_text(encoding='utf-8'))
        self.files = {}
        for arch, machine in MACHINES.items():
            subject = self.assessment['subjects'][arch]
            build_id = hashlib.sha1(arch.encode()).digest()
            native = elf(machine, EXPORTS, build_id)
            managed = b'MZ fixture System.IO.Compression.dll ' + arch.encode()
            subject['native'].update(sha256=hashlib.sha256(native).hexdigest(), gnu_build_id=build_id.hex(),
                                     exports=sorted(EXPORTS))
            subject['managed']['sha256'] = hashlib.sha256(managed).hexdigest()
            self.files[arch] = {subject['native']['path']: native, subject['managed']['path']: managed}
        self.packages = self.root / 'packages'
        self.members = self.root / 'members'
        self.members.write_text('dotnet10\ndotnet10-dev\n')
        self.reports = self.root / 'reports'

    def write_assessment(self, raw=None):
        path = self.root / ASSESSMENT
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw if raw is not None else (json.dumps(self.assessment, indent=2) + '\n').encode())

    def write_apks(self, change=None):
        for member, (package, version) in PACKAGES.items():
            for arch in MACHINES:
                files = list(self.files[arch].items())
                if change:
                    package_, version_, files = change(member, arch, package, version, files)
                else:
                    package_, version_ = package, version
                target = self.packages / arch / f'{package}-{version}-r0.apk'
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(apk(package_, version_, arch, files))

    def commit(self):
        git(self.root, 'init', '-q')
        git(self.root, 'add', '-A')
        git(self.root, 'commit', '-q', '-m', 'fixture')
        return git(self.root, 'rev-parse', 'HEAD')

    def run(self, revision='HEAD', *extra):
        spec = importlib.util.spec_from_file_location('dotnet_gate_fixture', self.root / 'pipeline/scripts/dotnet_gate.py')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        if revision == 'HEAD':
            revision = git(self.root, 'rev-parse', 'HEAD')
        argv = ['verify', '--members', str(self.members), '--reports', str(self.reports), '--packages', str(self.packages)]
        if revision is not None:
            argv += ['--source-revision', revision]
        code = module.main(argv + list(extra))
        decision = json.loads((self.reports / 'decision.json').read_text()) if (self.reports / 'decision.json').exists() else None
        return code, decision

    def ready(self, apks=None):
        self.write_assessment()
        self.write_apks(apks)
        return self.commit()


class GateTests(unittest.TestCase):
    def rejected(self, fixture, reason, revision='HEAD'):
        code, decision = fixture.run(revision)
        self.assertEqual(code, 1, decision)
        self.assertEqual(decision['result'], 'REJECT', decision)
        self.assertIn(reason, decision['reason'])
        return decision

    def test_coherent_unit_passes_and_records_the_four_subjects(self):
        fixture = Fixture(self)
        revision = fixture.ready()
        code, decision = fixture.run()
        self.assertEqual(code, 0, decision)
        self.assertEqual(decision['result'], 'PASS_BUILD')
        self.assertEqual(sorted(decision['subjects']), ['dotnet10-dev/aarch64', 'dotnet10-dev/x86_64',
                                                        'dotnet10/aarch64', 'dotnet10/x86_64'])
        self.assertEqual(decision['assessment']['source_revision'], revision)

    def test_other_units_skip_without_reports(self):
        fixture = Fixture(self)
        fixture.ready()
        fixture.members.write_text('nodejs22\nnodejs22-dev\n')
        code, decision = fixture.run()
        self.assertEqual((code, decision), (0, None))

    def test_absent_symlink_and_oversized_assessment_are_held(self):
        fixture = Fixture(self)
        fixture.write_apks()
        fixture.commit()
        self.rejected(fixture, 'assessment: ausente ou não regular')
        fixture = Fixture(self)
        fixture.ready()
        path = fixture.root / ASSESSMENT
        path.rename(path.with_suffix('.real'))
        path.symlink_to(path.with_suffix('.real').name)
        self.rejected(fixture, 'assessment: ausente ou não regular')
        fixture = Fixture(self)
        fixture.write_assessment(b' ' * (256 * 1024 + 1))
        fixture.write_apks()
        fixture.commit()
        self.rejected(fixture, 'assessment: excede o limite')

    def test_assessment_must_be_the_tracked_blob_of_the_authorized_revision(self):
        fixture = Fixture(self)
        revision = fixture.ready()
        self.rejected(fixture, 'revisão autorizada do assessment ausente', revision=None)
        self.rejected(fixture, 'HEAD difere da revisão autorizada', revision='0' * 40)
        path = fixture.root / ASSESSMENT
        path.write_bytes(path.read_bytes().replace(b'"P3-1"', b'"P3-1" '))
        self.rejected(fixture, 'difere do blob da revisão autorizada', revision=revision)
        fixture = Fixture(self)
        fixture.write_apks()
        fixture.commit()
        fixture.write_assessment()
        self.rejected(fixture, 'não é um arquivo regular versionado')

    def test_ambiguous_json_and_fields_outside_the_contract_are_held(self):
        fixture = Fixture(self)
        text = json.dumps(fixture.assessment, indent=2)
        fixture.write_assessment(('{"schema_version": 1, ' + text[1:]).encode())
        fixture.write_apks()
        fixture.commit()
        self.rejected(fixture, 'chave JSON duplicada')
        for change, reason in ((lambda d: d.update(approved=True), 'assessment: campos fora do contrato'),
                               (lambda d: d['subjects']['x86_64'].pop('managed'), 'campos fora do contrato'),
                               (lambda d: d.update(scope='official-node-embedded'), 'escopo diferente')):
            with self.subTest(reason=reason):
                fixture = Fixture(self)
                change(fixture.assessment)
                fixture.ready()
                self.rejected(fixture, reason)

    def test_each_condition_must_be_not_affected_and_all_four_and_both_caveats_present(self):
        cases = ((lambda d: d['conditions'][2].update(product_status='affected'), 'não está not_affected'),
                 (lambda d: d['conditions'][0].update(justification='inline_mitigations_already_exist'), 'não está not_affected'),
                 (lambda d: d['conditions'].pop(), 'as quatro condições'),
                 (lambda d: d['caveats'].pop(0), 'ressalvas P3'))
        for change, reason in cases:
            with self.subTest(reason=reason):
                fixture = Fixture(self)
                change(fixture.assessment)
                fixture.ready()
                self.rejected(fixture, reason)

    def test_another_subject_is_held_by_hash_build_id_exports_and_managed_assembly(self):
        fixture = Fixture(self)
        def other_library(member, arch, package, version, files):
            files = [(name, data + b'\0' if name.endswith('.so') else data) for name, data in files]
            return package, version, files
        fixture.ready(other_library)
        self.rejected(fixture, 'não é o sujeito avaliado')
        fixture = Fixture(self)
        fixture.assessment['subjects']['aarch64']['native']['gnu_build_id'] = 'f' * 40
        fixture.ready()
        self.rejected(fixture, 'build-id')
        fixture = Fixture(self)
        fixture.assessment['subjects']['x86_64']['native']['exports'] = sorted(EXPORTS)[1:]
        fixture.ready()
        self.rejected(fixture, 'diferem dos avaliados')
        fixture = Fixture(self)
        def other_dll(member, arch, package, version, files):
            return package, version, [(n, d + b'!' if n.endswith('.dll') else d) for n, d in files]
        fixture.ready(other_dll)
        self.rejected(fixture, 'System.IO.Compression.dll não é o sujeito avaliado')

    def test_a_library_that_exports_one_of_the_four_functions_is_held(self):
        fixture = Fixture(self)
        library = elf(62, EXPORTS + ['inflateSync'], hashlib.sha1(b'x86_64').digest(), local=())
        subject = fixture.assessment['subjects']['x86_64']
        subject['native']['sha256'] = hashlib.sha256(library).hexdigest()
        fixture.files['x86_64'][subject['native']['path']] = library
        fixture.ready()
        self.rejected(fixture, "a biblioteca exporta ['inflateSync']")
        fixture = Fixture(self)
        fixture.assessment['subjects']['aarch64']['native']['exports'] = sorted(EXPORTS + ['deflatePrime'])
        fixture.ready()
        self.rejected(fixture, 'exports de aarch64 inválidos')

    def test_a_library_of_the_other_architecture_is_held(self):
        fixture = Fixture(self)
        library = elf(183, EXPORTS, hashlib.sha1(b'x86_64').digest())
        subject = fixture.assessment['subjects']['x86_64']
        subject['native']['sha256'] = hashlib.sha256(library).hexdigest()
        fixture.files['x86_64'][subject['native']['path']] = library
        fixture.ready()
        self.rejected(fixture, 'de outra arquitetura (183)')

    def test_apk_identity_and_duplicate_or_missing_files_are_held(self):
        cases = ((lambda m, a, p, v, f: (p, '10.0.14', f), '.PKGINFO não é'),
                 (lambda m, a, p, v, f: (p, v, f + [f[0]]), 'duplicado, não regular ou excessivo'),
                 (lambda m, a, p, v, f: (p, v, f[1:]), 'faltam'))
        for change, reason in cases:
            with self.subTest(reason=reason):
                fixture = Fixture(self)
                fixture.ready(change)
                self.rejected(fixture, reason)

    def test_runtime_of_the_assessment_must_be_the_pinned_runtime(self):
        fixture = Fixture(self)
        for arch in MACHINES:
            subject = fixture.assessment['subjects'][arch]
            subject['runtime_version'] = '10.0.14'
            for part in ('native', 'managed'):
                subject[part]['path'] = subject[part]['path'].replace('10.0.15', '10.0.14')
        fixture.ready()
        self.rejected(fixture, 'não é o avaliado 10.0.14')

    def test_recipe_pins_framework_pins_and_the_runtime_pair_are_checked_first(self):
        fixture = Fixture(self)
        recipe = fixture.root / 'pipeline/melange/dotnet10.melange.yaml'
        recipe.write_text(recipe.read_text().replace('704751c6d671', '704751c6d670'))
        fixture.ready()
        self.rejected(fixture, 'recipe-pins-dotnet10: exit 1')
        fixture = Fixture(self)
        framework = fixture.root / 'pipeline/frameworks/dotnet10-dev.yaml'
        framework.write_text(framework.read_text().replace('10.0.404-r0', '10.0.403-r0'))
        fixture.ready()
        self.rejected(fixture, 'dotnet10-dev.yaml seleciona')
        fixture = Fixture(self)
        framework = fixture.root / 'pipeline/frameworks/dotnet10.yaml'
        framework.write_text(framework.read_text() + 'environment:\n  DOTNET_ROOT: /usr/share/dotnet\n')
        fixture.ready()
        self.rejected(fixture, 'mudou as variáveis da imagem')
        fixture = Fixture(self)
        upstream = fixture.root / 'pipeline/release/dotnet10/upstream.json'
        data = json.loads(upstream.read_text())
        data['packages'][1]['runtime_version'] = '10.0.14'
        upstream.write_text(json.dumps(data, indent=2))
        fixture.ready()
        self.rejected(fixture, 'o runtime do SDK difere')


class RealFilesTests(unittest.TestCase):
    """The committed assessment, read by the real gate functions without a revision binding."""

    def test_committed_assessment_names_the_pinned_runtime_and_both_architectures(self):
        spec = importlib.util.spec_from_file_location('dotnet_gate_real', GATE)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        document = module.strict_json((ROOT / ASSESSMENT).read_bytes(), 'assessment')
        _, packages = module.load_upstream(ROOT / 'pipeline/release/dotnet10/upstream.json')
        self.assertEqual({s['runtime_version'] for s in document['subjects'].values()},
                         {packages['factory-aspnet-10']['runtime_version']})
        self.assertEqual(sorted(c['id'] for c in document['conditions']), sorted(module.CONDITIONS))
        for subject in document['subjects'].values():
            self.assertFalse(set(subject['native']['exports']) & set(module.TARGETS))
            self.assertEqual(len(subject['native']['exports']), 20)


if __name__ == '__main__':
    unittest.main()
