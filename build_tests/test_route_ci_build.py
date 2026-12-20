"""pipeline/scripts/route_ci_build.py (D36, #217): the plan, the stages of a leg, their classes and the summary.

What is exercised for real: the discovery and the plan over a synthetic tree; the downloads, the probes and the
commands against a local HTTP server and real subprocesses; the parity over real docker-save archives written here;
the summary over real report files. What only the hosted job proves: melange, apko, docker and the vendor
provenance scripts on a runner (the leg reports of the CI run of the PR).

Standard library only; no network beyond 127.0.0.1, no docker, no AWS.
"""
import base64
import contextlib
from datetime import datetime, timedelta, timezone
import gzip
import hashlib
import http.server
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import tarfile
import tempfile
import threading
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'pipeline' / 'scripts' / 'route_ci_build.py'
_spec = importlib.util.spec_from_file_location('route_ci_build_under_test', SCRIPT)
rcb = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(rcb)

GO_AMD = 'a' * 64
GO_ARM = 'b' * 64
RECIPE_GO = f'''package:
  name: image-base-go-1-26
  version: "1.26.11"
  epoch: 0
  dependencies:
    provides:
      - go=${{{{package.full-version}}}}

environment:
  contents:
    packages:
      - busybox

pipeline:
  - if: ${{{{build.arch}}}} == 'x86_64'
    uses: fetch
    with:
      uri: https://example.test/go${{{{package.version}}}}.linux-amd64.tar.gz
      expected-sha256: {GO_AMD}

  - if: ${{{{build.arch}}}} == 'aarch64'
    uses: fetch
    with:
      uri: https://example.test/go${{{{package.version}}}}.linux-arm64.tar.gz
      expected-sha256: {GO_ARM}

  - name: Install
    runs: |
      true
'''
RECIPE_JAVA = f'''package:
  name: image-base-java-21
  version: "21.0.13"
  epoch: 0

pipeline:
  - if: ${{{{build.arch}}}} == 'x86_64'
    uses: fetch
    with:
      uri: https://example.test/jdk%2B9/OpenJDK21U-jdk_x64.tar.gz
      expected-sha256: {'c' * 64}

subpackages:
  - name: image-base-java-21-jre
    pipeline:
      - runs: true
'''


NODE22 = ('include: distroless/runtime.yaml\ncontents:\n  packages:\n    - image-base-nodejs-22\n\n'
          'environment:\n  NODE_OPTIONS: --use-openssl-ca\n')
NODE22_DEV = ('include: distroless/runtime.yaml\ncontents:\n  packages:\n    - image-base-nodejs-22\n    - npm\n    - busybox\n\n'
              'environment:\n  NODE_OPTIONS: --use-openssl-ca\n')


def write(root, files):
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding='utf-8')


def make_tree(root):
    write(root, {
        'pipeline/route-origins.json': json.dumps({'schema_version': 1, 'units': {'nodejs22': {'origin': 'rota-alternativa', 'packages': ['image-base-nodejs-22']}}}),
        'pipeline/melange/image-base-go-1-26.yaml': RECIPE_GO,
        'pipeline/melange/image-base-java-21.yaml': RECIPE_JAVA,
        'pipeline/melange/image-base-nodejs-22.yaml': RECIPE_GO.replace('image-base-go-1-26', 'image-base-nodejs-22'),
        'pipeline/melange/image-base-ca-certificates.yaml': 'package:\n  name: image-base-ca-certificates\n',
        'pipeline/release/go1-26/check-recipe-pins.sh': '#!/bin/sh\nexit 0\n',
        'pipeline/release/go1-26/PINS': f'version 1.26.11\ntarball go1.26.11.linux-amd64.tar.gz {GO_AMD}\n',
        'pipeline/release/java21/check-recipe-pins.sh': '#!/bin/sh\nexit 0\n',
        'pipeline/release/java21/PINS': f'version 21.0.13+9\ntarball OpenJDK21U-jdk_x64.tar.gz {"c" * 64}\n',
        'pipeline/release/nodejs22/check-recipe-pins.sh': '#!/bin/sh\nexit 0\n',
        'pipeline/distroless/image-base.yaml': 'contents:\n  packages:\n    - tzdata\n',
        'pipeline/distroless/runtime.yaml': 'include: distroless/image-base.yaml\n',
        'pipeline/distroless/java.yaml': 'include: distroless/image-base.yaml\n',
        'pipeline/frameworks/go1-26.yaml': 'include: distroless/runtime.yaml\n',
        'pipeline/frameworks/go1-26-dev.yaml': 'include: distroless/runtime.yaml\ncontents:\n  packages:\n    - go-1.26\n    - busybox\n',
        'pipeline/frameworks/java21.yaml': 'include: distroless/java.yaml\ncontents:\n  packages:\n    - openjdk-21-jre\n',
        'pipeline/frameworks/java21-dev.yaml': 'include: distroless/java.yaml\ncontents:\n  packages:\n    - openjdk-21\n    - openjdk-21-jre-base\n',
        # the unit in use, as the real one: the route package in its frameworks, and no smoke declares it
        'pipeline/frameworks/nodejs22.yaml': NODE22,
        'pipeline/frameworks/nodejs22-dev.yaml': NODE22_DEV,
        'tools/smoke/go1-26/units': '# the units\ngo1-25\ngo1-26\n',
        'tools/smoke/java/units': '# the units\njava21\njava25\n',
    })
    return root


class TreeCase(unittest.TestCase):
    def setUp(self):
        self._dir = tempfile.TemporaryDirectory()
        self.root = make_tree(Path(self._dir.name))

    def tearDown(self):
        self._dir.cleanup()

    def assertFailure(self, kind, fragment, function, *args):
        with self.assertRaises(rcb.Failure) as caught:
            function(*args)
        self.assertEqual(caught.exception.kind, kind, caught.exception.reason)
        self.assertIn(fragment, caught.exception.reason)


class DiscoveryTests(TreeCase):
    def test_the_unit_comes_from_the_family_and_the_numbers_and_the_units_on_a_route_are_left_out(self):
        routes = rcb.discover(self.root)
        self.assertEqual(list(routes), ['go1-26', 'java21'])
        self.assertEqual(routes['go1-26']['swaps'], {'go-1.26': 'image-base-go-1-26'})
        self.assertEqual(routes['java21']['smoke'], 'java')
        self.assertEqual(routes['java21']['frameworks'], ['pipeline/frameworks/java21.yaml', 'pipeline/distroless/java.yaml',
                                                         'pipeline/distroless/image-base.yaml', 'pipeline/frameworks/java21-dev.yaml'])

    def test_the_swap_rule_of_each_family(self):
        # Python is checked against the real recipes below (RealTreeTests): its route contract keeps the package name
        # out of every file but the recipe.
        self.assertEqual(rcb.swaps_of('go', ['1', '27']), {'go-1.27': 'image-base-go-1-27'})
        self.assertEqual(rcb.swaps_of('java', ['25']), {'openjdk-25': 'image-base-java-25', 'openjdk-25-jre': 'image-base-java-25-jre'})
        self.assertEqual(rcb.swaps_of('nodejs', ['26']), {'nodejs-26': 'image-base-nodejs-26'})
        self.assertEqual(list(rcb.swaps_of('python', ['3', '15'])), ['python-3.15'])

    def test_a_route_of_a_known_family_enters_without_a_change_of_the_script(self):
        write(self.root, {'pipeline/melange/image-base-nodejs-26.yaml': RECIPE_GO.replace('image-base-go-1-26', 'image-base-nodejs-26'),
                          'pipeline/release/nodejs26/check-recipe-pins.sh': '#!/bin/sh\n',
                          'pipeline/frameworks/nodejs26.yaml': 'contents:\n  packages:\n    - nodejs-26\n',
                          'pipeline/frameworks/nodejs26-dev.yaml': 'contents:\n  packages:\n    - nodejs-26\n',
                          'tools/smoke/nodejs26/units': 'nodejs26\n'})
        self.assertIn('nodejs26', rcb.discover(self.root))

    def test_a_recipe_without_its_anchors_frameworks_or_one_smoke_fails_closed(self):
        (self.root / 'pipeline/release/java21/check-recipe-pins.sh').unlink()
        self.assertFailure(rcb.CONTRACT, 'check-recipe-pins.sh', rcb.discover, self.root)
        write(self.root, {'pipeline/release/java21/check-recipe-pins.sh': '#!/bin/sh\n'})
        (self.root / 'pipeline/frameworks/java21-dev.yaml').unlink()
        self.assertFailure(rcb.CONTRACT, 'java21-dev.yaml', rcb.discover, self.root)
        write(self.root, {'pipeline/frameworks/java21-dev.yaml': 'contents:\n  packages:\n    - openjdk-21\n',
                          'tools/smoke/other/units': 'java21\n'})
        self.assertFailure(rcb.CONTRACT, '2 smoke directories', rcb.discover, self.root)

    def test_an_include_the_job_cannot_follow_fails_closed(self):
        write(self.root, {'pipeline/frameworks/go1-26.yaml': 'include: ../outside.yaml\n'})
        self.assertFailure(rcb.CONTRACT, 'an include the job cannot follow', rcb.discover, self.root)
        write(self.root, {'pipeline/frameworks/go1-26.yaml': 'include: distroless/missing.yaml\n'})
        self.assertFailure(rcb.CONTRACT, 'does not exist', rcb.discover, self.root)

    def test_route_origins_out_of_the_canonical_contract_fail_closed(self):
        """The declaration is read by the canonical parser of D42 (route_select): what it refuses, the job refuses."""
        for units, fragment in ((['nodejs22'], 'route-origins.json: declaração fora do contrato'),
                                ({'nodejs22': {}}, 'nodejs22: entrada sem origem'),
                                ({'nodejs22': {'origin': 'rota'}}, "origem desconhecida 'rota'"),
                                ({'go1-26': {'origin': 'wolfi', 'packages': ['x']}}, 'unidade wolfi não declara pacotes'),
                                ({'nodejs22': {'origin': 'rota-alternativa'}}, 'rota sem lista válida de pacotes')):
            with self.subTest(units=units):
                write(self.root, {'pipeline/route-origins.json': json.dumps({'schema_version': 1, 'units': units})})
                self.assertFailure(rcb.CONTRACT, fragment, rcb.discover, self.root)
                self.assertFailure(rcb.CONTRACT, fragment, rcb.discover_in_use, self.root)
        # the parser's own reader: a link is refused like a missing file
        write(self.root, {'elsewhere.json': json.dumps({'schema_version': 1, 'units': {}})})
        (self.root / 'pipeline/route-origins.json').unlink()
        (self.root / 'pipeline/route-origins.json').symlink_to(self.root / 'elsewhere.json')
        self.assertFailure(rcb.CONTRACT, 'declaração de origem ausente ou não regular', rcb.discover_in_use, self.root)
        (self.root / 'pipeline/route-origins.json').unlink()
        self.assertFailure(rcb.CONTRACT, 'declaração de origem ausente', rcb.discover_in_use, self.root)

    def test_a_unit_declared_wolfi_is_an_alternative_route_like_one_left_out_never_a_route_in_use(self):
        """Codex C, #217/7474689073: only the effective origin rota-alternativa makes a route in use. An explicit wolfi
        is the same as no entry: the unit stays in discover, with its legs the right way round, and no reverse leg."""
        before = rcb.discover(self.root)
        legs_before = rcb.plan(self.root, 'push', [])['include']
        write(self.root, {'pipeline/route-origins.json': json.dumps({'schema_version': 1, 'units': {
            'go1-26': {'origin': 'wolfi'}, 'nodejs22': {'origin': 'rota-alternativa', 'packages': ['image-base-nodejs-22']}}})})
        self.assertEqual(rcb.units_on_a_route(self.root), {'nodejs22'})
        self.assertEqual(list(rcb.discover_in_use(self.root)), ['nodejs22'])
        self.assertEqual(rcb.discover(self.root), before)
        self.assertIn('go1-26', before)
        self.assertEqual(rcb.plan(self.root, 'push', [])['include'], legs_before)
        leg = rcb.Leg(self.root, 'go1-26', 'x86_64', Path('/bin/false'), self.root / 'work', self.root / 'report', 'm', 'a',
                      env=dict(ENV))
        leg.stage_route()
        self.assertFalse(leg.in_use)
        self.assertFalse(leg.facts['in_use'])


class RealTreeTests(unittest.TestCase):
    """The rules against the routes of this commit: what the hosted job will plan, and the swap of each real recipe."""

    def test_every_route_of_the_repository_is_planned_and_the_units_in_use_only_as_such(self):
        routes, in_use = rcb.discover(ROOT), rcb.discover_in_use(ROOT)
        self.assertGreaterEqual(len(routes), 7)
        self.assertEqual({route['family'] for route in routes.values()}, set(rcb.FAMILIES))
        # discover, which the readers of the alternative routes use, never lists a unit in use (#217/7471787107)
        self.assertFalse({'nodejs22', 'dotnet10'} & set(routes))
        # dotnet10 is of no known family yet: its leg comes in the second cut
        self.assertEqual(list(in_use), ['nodejs22'])
        self.assertEqual(in_use['nodejs22']['swaps'], {'nodejs-22': 'image-base-nodejs-22'})
        # nodejs22 has no smoke (the D8 exclusion, B4 of the Owner), so it is not planned (#217/7472482699)
        self.assertIsNone(in_use['nodejs22']['smoke'])
        planned = [unit for unit, route in in_use.items() if route['smoke'] is not None]
        legs = rcb.plan(ROOT, 'push', [])['include']
        self.assertEqual(len(legs), 2 * (len(routes) + len(planned)))
        self.assertNotIn('nodejs22', {leg['unit'] for leg in legs})

    def test_the_swap_rule_meets_every_real_recipe_and_framework(self):
        for unit, route in rcb.discover(ROOT).items():
            with self.subTest(unit=unit):
                facts = rcb.recipe_facts(ROOT / 'pipeline/melange' / route['recipe'])
                self.assertLessEqual(set(route['swaps'].values()), {facts['name'], *facts['subpackages']})
                frameworks = ''.join((ROOT / path).read_text(encoding='utf-8') for path in route['frameworks']
                                     if path.startswith('pipeline/frameworks/'))
                self.assertTrue(any(f'    - {wolfi}\n' in frameworks for wolfi in route['swaps']), route['swaps'])


class RecipeTests(TreeCase):
    def facts(self, text):
        path = self.root / 'pipeline/melange/x.yaml'
        path.write_text(text, encoding='utf-8')
        return rcb.recipe_facts(path)

    def test_the_fetches_with_their_architecture_and_the_version_put_in(self):
        facts = self.facts(RECIPE_GO)
        self.assertEqual((facts['name'], facts['version'], facts['epoch']), ('image-base-go-1-26', '1.26.11', '0'))
        self.assertEqual(facts['fetches'], [
            {'uri': 'https://example.test/go1.26.11.linux-amd64.tar.gz', 'sha256': GO_AMD, 'arches': ('x86_64',)},
            {'uri': 'https://example.test/go1.26.11.linux-arm64.tar.gz', 'sha256': GO_ARM, 'arches': ('aarch64',)}])
        self.assertEqual(self.facts(RECIPE_JAVA)['subpackages'], ['image-base-java-21-jre'])

    def test_every_form_the_job_cannot_read_fails_closed(self):
        cases = {
            'a fetch condition the job cannot read': RECIPE_GO.replace("== 'x86_64'", "!= 'x86_64'"),
            'not a plain https address': RECIPE_GO.replace('https://example.test/go', 'http://example.test/go'),
            'one uri with one expected-sha256': RECIPE_GO.replace(f'expected-sha256: {GO_AMD}', f'expected-sha512: {GO_AMD}'),
            '64 hexadecimal digits': RECIPE_GO.replace(GO_AMD, 'A' * 64),
            'a fetch step outside the main pipeline': RECIPE_JAVA.replace('      - runs: true\n', '      - uses: fetch\n'),
            'fetches nothing': RECIPE_GO.split('pipeline:\n')[0] + 'pipeline:\n  - runs: true\n',
            'package.version is not one plain value': RECIPE_GO.replace('  version: "1.26.11"\n', ''),
        }
        for fragment, text in cases.items():
            with self.subTest(fragment):
                path = self.root / 'pipeline/melange/x.yaml'
                path.write_text(text, encoding='utf-8')
                self.assertFailure(rcb.CONTRACT, fragment, rcb.recipe_facts, path)
        path = self.root / 'pipeline/melange/x.yaml'
        path.write_text(RECIPE_GO.replace('go${{package.version}}', 'go${{vars.x}}'), encoding='utf-8')
        self.assertFailure(rcb.CONTRACT, 'not a plain https address', rcb.recipe_facts, path)


class PlanTests(TreeCase):
    def test_a_push_plans_every_route_on_both_native_runners(self):
        legs = rcb.plan(self.root, 'push', [])['include']
        self.assertEqual([(leg['unit'], leg['arch'], leg['runner']) for leg in legs], [
            ('go1-26', 'x86_64', 'ubuntu-24.04'), ('go1-26', 'aarch64', 'ubuntu-24.04-arm'),
            ('java21', 'x86_64', 'ubuntu-24.04'), ('java21', 'aarch64', 'ubuntu-24.04-arm')])
        self.assertEqual({leg['family'] for leg in legs}, {'go', 'java'})  # nodejs22, in use, has no smoke yet

    def test_a_pull_request_plans_the_routes_its_change_touches(self):
        cases = {
            (): [],
            ('docs/a.md', 'pipeline/frameworks/go1-25.yaml'): [],
            ('pipeline/melange/image-base-go-1-26.yaml',): ['go1-26'],
            ('pipeline/release/java21/PINS',): ['java21'],
            ('pipeline/frameworks/go1-26-dev.yaml',): ['go1-26'],
            ('pipeline/distroless/java.yaml',): ['java21'],
            ('pipeline/distroless/image-base.yaml',): ['go1-26', 'java21'],
            ('tools/smoke/java/Main.java',): ['java21'],
            # the unit in use that no smoke declares is not planned, whatever of it changes
            ('pipeline/frameworks/nodejs22-dev.yaml',): [],
            ('pipeline/release/nodejs22/v22.23.5/PINS',): [],
            ('pipeline/melange/image-base-ca-certificates.yaml',): ['go1-26', 'java21'],
            ('pipeline/melange/keys/wolfi-signing.rsa.pub',): ['go1-26', 'java21'],
            ('.github/workflows/ci.yml',): ['go1-26', 'java21'],
            ('pipeline/scripts/route_ci_build.py',): ['go1-26', 'java21'],
            ('pipeline/route-origins.json',): ['go1-26', 'java21'],
            # the canonical reader of the declaration decides which units are routes in use (#217/7474689073)
            ('pipeline/scripts/route_select.py',): ['go1-26', 'java21'],
        }
        for changed, units in cases.items():
            with self.subTest(changed=changed):
                legs = rcb.plan(self.root, 'pull_request', list(changed))['include']
                self.assertEqual(sorted({leg['unit'] for leg in legs}), units)
                self.assertEqual(len(legs), 2 * len(units))

    def test_another_event_fails(self):
        self.assertFailure(rcb.CONTRACT, 'workflow_dispatch', rcb.plan, self.root, 'workflow_dispatch', [])

    def test_the_command_writes_the_matrix_and_whether_it_has_legs(self):
        changed = self.root / 'changed'
        output = self.root / 'output'
        changed.write_text('pipeline/release/java21/PINS\n', encoding='utf-8')
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(rcb.main(['plan', '--root', str(self.root), '--event', 'pull_request', '--changed', str(changed),
                                       '--output', str(output)]), 0)
        lines = output.read_text(encoding='utf-8').splitlines()
        self.assertEqual(lines[1], 'any=true')
        self.assertEqual([leg['unit'] for leg in json.loads(lines[0].split('=', 1)[1])['include']], ['java21', 'java21'])
        changed.write_text('docs/a.md\n', encoding='utf-8')
        output.unlink()
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(rcb.main(['plan', '--root', str(self.root), '--event', 'pull_request', '--changed', str(changed),
                                       '--output', str(output)]), 0)
        self.assertEqual(output.read_text(encoding='utf-8'), 'matrix={"include":[]}\nany=false\n')


class _Handler(http.server.BaseHTTPRequestHandler):
    routes = {}

    def _answer(self, body):
        status, payload = self.routes.get(self.path, (404, b''))
        self.send_response(status)
        self.send_header('Content-Length', str(len(payload)))
        self.end_headers()
        if body:
            self.wfile.write(payload)

    def do_GET(self):
        self._answer(True)

    def do_HEAD(self):
        self._answer(False)

    def log_message(self, *args):
        pass


class NetworkTests(TreeCase):
    def setUp(self):
        super().setUp()
        self.server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), _Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.base = f'http://127.0.0.1:{self.server.server_address[1]}'
        self.leg = rcb.Leg(self.root, 'go1-26', 'x86_64', Path('/bin/false'), self.root / 'work', self.root / 'report',
                           'm', 'a', env={})
        patcher = mock.patch.object(rcb, 'DOWNLOAD_TRIES', (0, 0, 0))
        patcher.start()
        self.addCleanup(patcher.stop)

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        super().tearDown()

    def test_a_download_keeps_only_the_bytes_of_the_pinned_hash(self):
        data = b'payload'
        _Handler.routes = {'/ok': (200, data)}
        target = self.root / 'cache' / 'f'
        self.assertEqual(self.leg.download(self.base + '/ok', hashlib.sha256(data).hexdigest(), target), len(data))
        self.assertEqual(target.read_bytes(), data)
        other = self.root / 'cache' / 'g'
        self.assertFailure(rcb.CONTRACT, 'the recipe pins', self.leg.download, self.base + '/ok', 'e' * 64, other)
        self.assertFalse(other.exists())
        self.assertFalse(other.with_name('g.part').exists())

    def test_a_source_the_vendor_no_longer_serves_is_contract_and_a_server_error_is_infra(self):
        _Handler.routes = {'/gone': (404, b''), '/busy': (503, b'')}
        self.assertFailure(rcb.CONTRACT, 'HTTP 404', self.leg.download, self.base + '/gone', 'e' * 64, self.root / 'x')
        self.assertFailure(rcb.INFRA, 'not downloaded after 3 tries (HTTP 503)', self.leg.download, self.base + '/busy',
                           'e' * 64, self.root / 'x')

    def test_a_refused_connection_is_infra(self):
        with socket.socket() as probe:
            probe.bind(('127.0.0.1', 0))
            port = probe.getsockname()[1]
        self.assertFailure(rcb.INFRA, 'not downloaded after 3 tries (URLError', self.leg.download,
                           f'http://127.0.0.1:{port}/x', 'e' * 64, self.root / 'x')
        self.assertFailure(rcb.INFRA, 'does not answer (URLError', self.leg.probe, f'http://127.0.0.1:{port}/x')

    def test_a_probe_passes_only_when_the_service_answers(self):
        _Handler.routes = {'/up': (200, b''), '/down': (502, b'')}
        self.leg.probe(self.base + '/up')
        self.assertFailure(rcb.INFRA, 'HTTP 502', self.leg.probe, self.base + '/down')


class CommandTests(TreeCase):
    def setUp(self):
        super().setUp()
        self.leg = rcb.Leg(self.root, 'go1-26', 'x86_64', Path('/bin/false'), self.root / 'work', self.root / 'report',
                           'm', 'a', env={})

    def test_a_command_fails_with_the_class_of_its_stage_or_infra_on_a_sign_of_the_network(self):
        self.assertTrue(self.leg.run('ok', ['sh', '-c', 'echo fine'], rcb.RECIPE, 30).read_text().startswith('fine'))
        self.assertFailure(rcb.RECIPE, 'exit 3', self.leg.run, 'bad', ['sh', '-c', 'echo compile error; exit 3'], rcb.RECIPE, 30)
        self.assertFailure(rcb.INFRA, 'exit 1', self.leg.run, 'net', ['sh', '-c', 'echo "dial tcp: i/o timeout"; exit 1'],
                           rcb.RECIPE, 30, None, True)
        # The line of a real leg (05/12): the index of Wolfi arrived cut. Infrastructure, not the recipe.
        index = ('ERRO failed to build package: unable to build guest: unable to lock image configuration: resolving apk '
                 'packages: for arch "arm64": error getting repository indexes: reading index '
                 'https://packages.wolfi.dev/os/aarch64/APKINDEX.tar.gz: fetching '
                 'https://packages.wolfi.dev/os/aarch64/APKINDEX.tar.gz: unable to write to cache file: unexpected EOF')
        self.assertFailure(rcb.INFRA, 'exit 1', self.leg.run, 'index', ['sh', '-c', f"echo '{index}'; exit 1"],
                           rcb.RECIPE, 30, None, True)
        # Without network_signs the same log keeps the class of the stage.
        self.assertFailure(rcb.CONTRACT, 'exit 1', self.leg.run, 'net2', ['sh', '-c', 'echo "i/o timeout"; exit 1'],
                           rcb.CONTRACT, 30)
        self.assertFailure(rcb.RECIPE, 'exceeded 1 s', self.leg.run, 'slow', ['sleep', '5'], rcb.RECIPE, 1)
        self.assertFailure(rcb.INFRA, 'could not start', self.leg.run, 'none', ['/nonexistent/tool'], rcb.RECIPE, 30)
        self.assertTrue((self.root / 'report/logs/bad.log').read_text().startswith('compile error'))

    def test_a_missing_tool_is_infra(self):
        self.assertFailure(rcb.INFRA, 'the runner has no no-such-tool-here', self.leg.tools, 'sh', 'no-such-tool-here')


def docker_archive(path, tag, config, files, contents=None):
    """A docker-save archive of one image, as apko writes it: manifest.json, the config blob and gzipped layers."""
    layer = io.BytesIO()
    with tarfile.open(fileobj=layer, mode='w') as archive:
        for name in files:
            data = (contents or {}).get(name, b'')
            info = tarfile.TarInfo(name)
            if isinstance(data, tuple):  # ('symlink', target)
                info.type, info.linkname = tarfile.SYMTYPE, data[1]
                archive.addfile(info)
                continue
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    blob = gzip.compress(layer.getvalue())
    config_raw = json.dumps({'config': config}).encode()
    with tarfile.open(path, 'w') as archive:
        for name, data in (('layer.tar.gz', blob), ('config.json', config_raw),
                           ('manifest.json', json.dumps([{'Config': 'config.json', 'RepoTags': [tag],
                                                          'Layers': ['layer.tar.gz']}]).encode())):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    return path


CONFIG = {'Env': ['PATH=/usr/bin:/bin', 'JAVA_HOME=/usr/lib/jvm/java-21-openjdk'], 'Entrypoint': None, 'Cmd': None,
          'WorkingDir': '/app', 'User': '10000'}
FILES = ['usr/bin/java', 'usr/lib/jvm/java-21-openjdk/bin/java', 'usr/lib/jvm/java-21-openjdk/bin/jcmd', 'etc/x']


class ParityTests(TreeCase):
    def setUp(self):
        super().setUp()
        self.leg = rcb.Leg(self.root, 'java21', 'x86_64', Path('/bin/false'), self.root / 'work', self.root / 'report',
                           'm', 'a', env={})
        self.leg.stage_route()

    def images(self, route_config=CONFIG, route_files=FILES, route_packages=None, current_packages=None):
        current = docker_archive(self.root / 'c.tar', 'localhost/route-ci/java21:current-amd64', CONFIG, FILES)
        route = docker_archive(self.root / 'r.tar', 'localhost/route-ci/java21:route-amd64', route_config, route_files)
        packages = {'image-base-java-21-jre': '21.0.13-r0'} if route_packages is None else route_packages
        self.leg.images = {'java21': {'replaced': ['openjdk-21-jre'],
                                      'current': {'tar': current, 'packages': current_packages or {'openjdk-21-jre': '21.0.13.0.3-r0'}},
                                      'route': {'tar': route, 'packages': packages}}}

    def test_the_route_image_that_keeps_config_packages_and_executables_passes(self):
        self.images(route_files=FILES + ['usr/lib/jvm/java-21-openjdk/bin/extra'])
        self.assertIn('kept by the route image', self.leg.stage_parity())
        facts = self.leg.facts['parity']['java21']
        self.assertEqual(facts['missing'], [])
        self.assertEqual(facts['extra'], ['usr/lib/jvm/java-21-openjdk/bin/extra'])
        self.assertEqual(facts['executable_dirs'], ['bin', 'usr/bin', 'usr/lib/jvm/java-21-openjdk/bin'])

    def test_each_break_of_parity_is_contract(self):
        cases = {
            'Env differs': dict(route_config=dict(CONFIG, Env=['PATH=/usr/bin'])),
            'User differs': dict(route_config=dict(CONFIG, User='0')),
            'Entrypoint differs': dict(route_config=dict(CONFIG, Entrypoint=['/bin/sh'])),
            "lacks ['usr/lib/jvm/java-21-openjdk/bin/jcmd']": dict(route_files=[f for f in FILES if not f.endswith('jcmd')]),
            "lacks ['usr/bin/java']": dict(route_files=[f for f in FILES if f != 'usr/bin/java']),
            'still holds openjdk-21-jre': dict(route_packages={'image-base-java-21-jre': '21.0.13-r0', 'openjdk-21-jre': 'x'}),
            'not 21.0.13-r0': dict(route_packages={'image-base-java-21-jre': '21.0.12-r0'}),
            'the current image has no openjdk-21-jre': dict(current_packages={'other': '1'}),
        }
        for fragment, change in cases.items():
            with self.subTest(fragment):
                self.images(**change)
                self.assertFailure(rcb.CONTRACT, fragment, self.leg.stage_parity)

    def test_a_file_outside_the_executable_directories_is_not_compared(self):
        self.images(route_files=[f for f in FILES if f != 'etc/x'])
        self.leg.stage_parity()

    def test_the_route_config_replaces_only_whole_package_lines(self):
        text, replaced = self.leg.route_config('java21-dev')
        self.assertEqual(replaced, ['openjdk-21'])
        self.assertIn('    - image-base-java-21\n', text)
        self.assertIn('    - openjdk-21-jre-base\n', text)
        self.assertNotIn('image-base-java-21-jre', text)


GO_FILES = ['usr/bin/go', 'usr/lib/go/bin/go', 'usr/lib/go/go.env']
GO_ENV = b'# defaults\nGOPROXY=https://proxy.golang.org,direct\nGOSUMDB=sum.golang.org\nGOTOOLCHAIN=local\n'
GO_CONFIG = {'Env': ['PATH=/usr/bin:/bin'], 'Entrypoint': None, 'Cmd': None, 'WorkingDir': '/app', 'User': '10000'}


class SettingsParityTests(TreeCase):
    """The settings file a toolchain reads by itself (Go's go.env) must keep its lines on the route."""

    def setUp(self):
        super().setUp()
        self.leg = rcb.Leg(self.root, 'go1-26', 'x86_64', Path('/bin/false'), self.root / 'work', self.root / 'report',
                           'm', 'a', env={})
        self.leg.stage_route()

    def images(self, route_env=GO_ENV, route_files=GO_FILES, current_env=GO_ENV, current_files=GO_FILES, member='go1-26-dev'):
        current = docker_archive(self.root / 'c.tar', f'localhost/route-ci/{member}:current-amd64', GO_CONFIG, current_files,
                                 {'usr/lib/go/go.env': current_env})
        route = docker_archive(self.root / 'r.tar', f'localhost/route-ci/{member}:route-amd64', GO_CONFIG, route_files,
                               {'usr/lib/go/go.env': route_env})
        if member.endswith('-dev'):
            self.leg.images = {member: {'replaced': ['go-1.26'],
                                        'current': {'tar': current, 'packages': {'go-1.26': '1.26.11-r0'}},
                                        'route': {'tar': route, 'packages': {'image-base-go-1-26': '1.26.11-r0'}}}}
        else:  # the runtime image of Go: no package of the family, the route variant is the current image
            entry = {'tar': current, 'packages': {}}
            self.leg.images = {member: {'replaced': [], 'current': entry, 'route': entry}}

    def test_the_same_settings_pass_and_a_comment_does_not_count(self):
        self.images(route_env=b'GOPROXY=https://proxy.golang.org,direct\n\n# other comment\nGOSUMDB=sum.golang.org\nGOTOOLCHAIN=local\n')
        self.leg.stage_parity()
        self.assertEqual(self.leg.facts['parity']['go1-26-dev']['settings'], {'usr/lib/go/go.env': [
            'GOPROXY=https://proxy.golang.org,direct', 'GOSUMDB=sum.golang.org', 'GOTOOLCHAIN=local']})

    def test_another_toolchain_setting_or_a_missing_file_is_contract(self):
        self.images(route_env=GO_ENV.replace(b'GOTOOLCHAIN=local', b'GOTOOLCHAIN=auto'))
        self.assertFailure(rcb.CONTRACT, '/usr/lib/go/go.env differs', self.leg.stage_parity)
        self.images(route_env=GO_ENV + b'GOAMD64=v1\n')
        self.assertFailure(rcb.CONTRACT, '/usr/lib/go/go.env differs', self.leg.stage_parity)
        self.images(route_files=GO_FILES[:2])
        self.assertFailure(rcb.CONTRACT, '/usr/lib/go/go.env differs', self.leg.stage_parity)

    def test_an_unreadable_or_missing_file_on_the_wolfi_side_is_contract_not_skipped(self):
        # Codex B, #217/7443847769: absent, another type or over the limit on the current side must not read as parity.
        auto = GO_ENV.replace(b'GOTOOLCHAIN=local', b'GOTOOLCHAIN=auto')
        cases = {
            "differs: absent / ['GOPROXY": dict(current_files=GO_FILES[:2], route_env=auto),
            'differs: unreadable: not a regular file': dict(current_env=('symlink', '../../../etc/go.env'), route_env=auto),
            f'unreadable: {rcb.SETTINGS_LIMIT + 1} bytes, over {rcb.SETTINGS_LIMIT}': dict(
                current_env=b'#' * rcb.SETTINGS_LIMIT + b'\n', route_env=auto),
            '/ unreadable: not a regular file': dict(route_env=('symlink', 'elsewhere')),
        }
        for fragment, change in cases.items():
            with self.subTest(fragment):
                self.images(**change)
                self.assertFailure(rcb.CONTRACT, fragment, self.leg.stage_parity)

    def test_a_later_layer_that_replaces_the_file_by_a_link_is_unreadable(self):
        image = self.root / 'two-layers.tar'
        layers = []
        for entry in (('file', GO_ENV), ('symlink', 'elsewhere')):
            raw = io.BytesIO()
            with tarfile.open(fileobj=raw, mode='w') as archive:
                info = tarfile.TarInfo('usr/lib/go/go.env')
                if entry[0] == 'symlink':
                    info.type, info.linkname = tarfile.SYMTYPE, entry[1]
                    archive.addfile(info)
                else:
                    info.size = len(entry[1])
                    archive.addfile(info, io.BytesIO(entry[1]))
            layers.append(gzip.compress(raw.getvalue()))
        config = json.dumps({'config': GO_CONFIG}).encode()
        with tarfile.open(image, 'w') as archive:
            manifest = [{'Config': 'c.json', 'RepoTags': ['localhost/x:y'], 'Layers': ['l0.tar.gz', 'l1.tar.gz']}]
            for name, data in (('l0.tar.gz', layers[0]), ('l1.tar.gz', layers[1]), ('c.json', config),
                               ('manifest.json', json.dumps(manifest).encode())):
                info = tarfile.TarInfo(name)
                info.size = len(data)
                archive.addfile(info, io.BytesIO(data))
        read = rcb.read_image(image, ('usr/lib/go/go.env',))
        self.assertEqual(rcb.settings_state(read, 'usr/lib/go/go.env'), 'unreadable: not a regular file')

    def test_the_runtime_member_without_the_toolchain_passes_without_the_file(self):
        self.images(current_files=['usr/bin/true'], member='go1-26')
        self.leg.stage_parity()
        self.assertEqual(self.leg.facts['parity']['go1-26']['settings'], {'usr/lib/go/go.env': 'absent'})

    def test_a_member_that_swaps_go_without_the_file_on_both_sides_is_contract(self):
        # Codex B, #217/7444001714: absence on both sides proves nothing in the member that swaps the toolchain.
        self.images(current_files=GO_FILES[:2], route_files=GO_FILES[:2])
        self.assertFailure(rcb.CONTRACT, "swaps ['go-1.26'] and neither image holds /usr/lib/go/go.env", self.leg.stage_parity)


class StageTests(TreeCase):
    def leg(self, unit='go1-26'):
        return rcb.Leg(self.root, unit, 'x86_64', Path('/bin/false'), self.root / 'work', self.root / 'report',
                       'melange@sha256', 'apko@sha256', env={'GITHUB_SHA': 'f' * 40, 'GITHUB_RUN_ID': '7', 'GITHUB_RUN_ATTEMPT': '1'})

    def test_the_first_failure_stops_the_leg_and_names_its_class(self):
        leg = self.leg()
        with mock.patch.object(rcb.Leg, 'stage_sources', side_effect=rcb.Failure(rcb.INFRA, 'the network')), \
                mock.patch.object(rcb.Leg, 'stage_pins', return_value='ok'):
            facts = leg.execute()
        self.assertEqual([(s['name'], s['result'], s['class']) for s in facts['stages']], [
            ('route', 'PASS', None), ('pins', 'PASS', None), ('sources', 'FAIL', 'INFRA'), ('provenance', 'SKIPPED', None),
            ('packages', 'SKIPPED', None), ('images', 'SKIPPED', None), ('absence', 'SKIPPED', None),
            ('parity', 'SKIPPED', None), ('trust', 'SKIPPED', None), ('api', 'SKIPPED', None), ('smoke', 'SKIPPED', None)])
        self.assertEqual((facts['result'], facts['class'], facts['failed_stage']), ('FAIL', 'INFRA', 'sources'))
        report = json.loads((self.root / 'report/route-ci-go1-26-x86_64.json').read_text())
        self.assertEqual((report['revision'], report['run_id'], report['run_attempt']), ('f' * 40, '7', '1'))
        self.assertEqual(report['schema'], rcb.SCHEMA)

    def test_a_checker_that_breaks_is_reported_and_not_taken_for_a_verdict_on_the_route(self):
        with mock.patch.object(rcb.Leg, 'stage_pins', side_effect=KeyError('x')):
            facts = self.leg().execute()
        self.assertEqual((facts['result'], facts['class'], facts['failed_stage']), ('FAIL', 'INFRA', 'pins'))
        self.assertIn('the checker failed: KeyError', facts['stages'][1]['detail'])

    def test_every_stage_passing_is_the_only_pass(self):
        names = [f'stage_{name}' for name in rcb.STAGES]
        with contextlib.ExitStack() as stack:
            for name in names:
                stack.enter_context(mock.patch.object(rcb.Leg, name, return_value='ok'))
            facts = self.leg().execute()
        self.assertEqual((facts['result'], facts['class']), ('PASS', None))

    def test_a_smoke_that_fails_on_the_route_only_is_contract_and_on_both_is_infra(self):
        leg = self.leg()
        leg.stage_route()
        def only_route(variant):
            if variant == 'route':
                raise rcb.Failure(rcb.CONTRACT, 'exit 1')
            return {'variant': variant}
        with mock.patch.object(rcb.Leg, 'smoke', side_effect=only_route):
            self.assertFailure(rcb.CONTRACT, 'passes on the current images and fails on the route', leg.stage_smoke)
        self.assertEqual(leg.facts['smoke']['control'], {'variant': 'current'})
        with mock.patch.object(rcb.Leg, 'smoke', side_effect=rcb.Failure(rcb.CONTRACT, 'exit 2')):
            self.assertFailure(rcb.INFRA, 'fails on the current images too', leg.stage_smoke)

    def test_no_image_with_a_route_package_is_contract(self):
        leg = self.leg()
        leg.stage_route()
        write(self.root, {'pipeline/frameworks/go1-26-dev.yaml': 'contents:\n  packages:\n    - busybox\n'})
        fake = {'tar': self.root / 'x.tar', 'lock_sha256': 'l', 'packages': {}, 'tag': 't'}
        (self.root / 'x.tar').write_bytes(b'x')
        with mock.patch.object(rcb.Leg, 'probe'), mock.patch.object(rcb.Leg, 'image', return_value=fake):
            self.assertFailure(rcb.CONTRACT, 'no image of go1-26 holds a package the route replaces', leg.stage_images)

    def test_a_melange_that_leaves_no_route_apk_is_recipe(self):
        leg = self.leg()
        leg.stage_route()
        (self.root / 'pipeline/melange/melange.rsa').write_text('k')
        with mock.patch.object(rcb.Leg, 'probe'), mock.patch.object(rcb.Leg, 'run'), \
                mock.patch.object(rcb.Leg, 'tools'):
            self.assertFailure(rcb.RECIPE, 'melange left no image-base-go-1-26-1.26.11-r0.apk', leg.stage_packages)

    def test_a_pins_tarball_no_fetch_of_the_recipe_has_is_contract(self):
        leg = self.leg('java21')
        leg.stage_route()
        write(self.root, {'pipeline/release/java21/PINS': f'tarball OpenJDK21U-jdk_aarch64.tar.gz {"d" * 64}\n'})
        self.assertFailure(rcb.CONTRACT, 'which no fetch of the recipe has', leg.stage_sources)

    def test_the_leg_has_no_option_to_skip_a_stage(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            rcb.main(['leg', '--root', '.', '--unit', 'go1-26', '--arch', 'x86_64', '--apko', 'a', '--work', 'w',
                      '--report', 'r', '--skip', 'smoke'])

    def test_the_leg_refuses_tool_images_not_pinned_by_digest(self):
        out = io.StringIO()
        with mock.patch.dict(os.environ, {'MELANGE_IMAGE': 'cgr.dev/chainguard/melange:latest',
                                          'APKO_IMAGE': 'cgr.dev/chainguard/apko@sha256:' + 'a' * 64}), \
                contextlib.redirect_stdout(out):
            self.assertEqual(rcb.main(['leg', '--root', str(self.root), '--unit', 'go1-26', '--arch', 'x86_64', '--apko', 'a',
                                       '--work', str(self.root / 'w'), '--report', str(self.root / 'r')]), 1)
        self.assertIn('MELANGE_IMAGE is not an image pinned by digest', out.getvalue())
        self.assertFalse((self.root / 'r').exists())


class DeclarationTests(TreeCase):
    """Cut 2 of D36: IMAGE_ENV and API_DIFF, the declarations of the owner of the routes, read fail-closed."""

    def test_image_env_and_api_diff_are_read_and_an_absent_file_is_empty(self):
        release = self.root / 'pipeline/release/java21'
        self.assertEqual((rcb.read_image_env(release / 'IMAGE_ENV'), rcb.read_api_diff(release / 'API_DIFF')), ({}, {}))
        write(self.root, {'pipeline/release/java21/IMAGE_ENV': '# why\nNODE_OPTIONS --use-openssl-ca\n\nA_B two words\n',
                          'pipeline/release/java21/API_DIFF': '# why\nssl.HAS_TLSv1_2 False True\ncrypto.getHashes:md4 absent present\n'})
        self.assertEqual(rcb.read_image_env(release / 'IMAGE_ENV'), {'NODE_OPTIONS': '--use-openssl-ca', 'A_B': 'two words'})
        self.assertEqual(rcb.read_api_diff(release / 'API_DIFF'),
                         {'ssl.HAS_TLSv1_2': ('False', 'True'), 'crypto.getHashes:md4': ('absent', 'present')})

    def test_every_form_the_job_cannot_read_is_contract(self):
        release = self.root / 'pipeline/release/java21'
        for name, text, reader in (('IMAGE_ENV', 'lower --x\n', rcb.read_image_env), ('IMAGE_ENV', 'A "quoted"\n', rcb.read_image_env),
                                   ('IMAGE_ENV', 'A x\nA y\n', rcb.read_image_env), ('IMAGE_ENV', 'ALONE\n', rcb.read_image_env),
                                   ('API_DIFF', 'a.b absent\n', rcb.read_api_diff), ('API_DIFF', 'a.b x x\n', rcb.read_api_diff),
                                   ('API_DIFF', 'a.b x y\na.b x z\n', rcb.read_api_diff), ('API_DIFF', 'a.b x y z\n', rcb.read_api_diff),
                                   ('API_DIFF', 'a.b "x" y\n', rcb.read_api_diff)):
            with self.subTest(name=name, text=text):
                write(self.root, {f'pipeline/release/java21/{name}': text})
                self.assertFailure(rcb.CONTRACT, 'a line is not one', reader, release / name)
        (release / 'IMAGE_ENV').unlink()
        (release / 'IMAGE_ENV').symlink_to('PINS')
        self.assertFailure(rcb.CONTRACT, 'not a regular file', rcb.read_image_env, release / 'IMAGE_ENV')

    def test_a_difference_is_what_the_route_lacks_or_changes_and_additions_are_only_recorded(self):
        current = {'ssl.HAS_TLSv1_2': 'True', 'ssl.PROTOCOL_TLSv1': '3', 'ssl.X': 'present', 'hashlib.md5': 'present'}
        route = {'ssl.HAS_TLSv1_2': 'False', 'ssl.X': 'present', 'hashlib.md5': 'present', 'hashlib.sm3': 'present'}
        self.assertEqual(rcb.api_differences(current, route),
                         ({'ssl.HAS_TLSv1_2': ('False', 'True'), 'ssl.PROTOCOL_TLSv1': ('absent', 'present')}, ['hashlib.sm3']))
        self.assertEqual(rcb.api_differences(current, dict(current)), ({}, []))

    def test_the_route_config_carries_image_env_only_where_it_replaced_a_package(self):
        leg = rcb.Leg(self.root, 'java21', 'x86_64', Path('/bin/false'), self.root / 'w', self.root / 'r', 'm', 'a', env={})
        leg.stage_route()
        leg.image_env = {'NODE_OPTIONS': '--use-openssl-ca'}
        text, replaced = leg.route_config('java21')
        self.assertEqual(replaced, ['openjdk-21-jre'])
        self.assertTrue(text.endswith('\nenvironment:\n  NODE_OPTIONS: "--use-openssl-ca"\n'))
        write(self.root, {'pipeline/frameworks/java21.yaml': 'environment:\n  JAVA_HOME: /usr/lib/jvm\ncontents:\n  packages:\n    - openjdk-21-jre\n'})
        text, _ = leg.route_config('java21')
        self.assertTrue(text.startswith('environment:\n  NODE_OPTIONS: "--use-openssl-ca"\n  JAVA_HOME: /usr/lib/jvm\n'))
        write(self.root, {'pipeline/frameworks/java21.yaml': 'contents:\n  packages:\n    - tzdata\n'})
        self.assertEqual(leg.route_config('java21'), ('contents:\n  packages:\n    - tzdata\n', []))


class CutTwoStageTests(TreeCase):
    def leg(self, unit='java21'):
        leg = rcb.Leg(self.root, unit, 'x86_64', Path('/bin/false'), self.root / 'work', self.root / 'report', 'm', 'a', env={})
        leg.stage_route()
        return leg

    def env_images(self, current_env, route_env, image_env):
        leg = self.leg()
        leg.image_env = image_env
        files = ['usr/bin/java']
        cur = docker_archive(self.root / 'c.tar', 'localhost/route-ci/java21:current-amd64', dict(CONFIG, Env=current_env), files)
        rou = docker_archive(self.root / 'r.tar', 'localhost/route-ci/java21:route-amd64', dict(CONFIG, Env=route_env), files)
        leg.images = {'java21': {'replaced': ['openjdk-21-jre'], 'current': {'tar': cur, 'packages': {'openjdk-21-jre': 'x'}},
                                 'route': {'tar': rou, 'packages': {'image-base-java-21-jre': '21.0.13-r0'}}}}
        return leg

    def test_the_route_env_is_the_current_env_plus_image_env_and_nothing_else(self):
        base = ['PATH=/usr/bin', 'SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt']
        self.env_images(base, base + ['NODE_OPTIONS=--use-openssl-ca'], {'NODE_OPTIONS': '--use-openssl-ca'}).stage_parity()
        cases = {
            'Env differs beyond IMAGE_ENV': (base, base + ['NODE_OPTIONS=--use-openssl-ca', 'EXTRA=1'], {'NODE_OPTIONS': '--use-openssl-ca'}),
            'Env differs beyond IMAGE_ENV: ': (base, base, {'NODE_OPTIONS': '--use-openssl-ca'}),
            "IMAGE_ENV sets ['SSL_CERT_FILE']": (base, ['PATH=/usr/bin', 'SSL_CERT_FILE=/x'], {'SSL_CERT_FILE': '/x'}),
        }
        for fragment, (current_env, route_env, image_env) in cases.items():
            with self.subTest(fragment):
                self.assertFailure(rcb.CONTRACT, fragment, self.env_images(current_env, route_env, image_env).stage_parity)

    def api_leg(self, current, route, declared):
        leg = self.leg()
        leg.api_diff = declared
        leg.images = {'java21': {'replaced': ['openjdk-21-jre']}, 'java21-dev': {'replaced': []}}
        maps = {'current': current, 'route': route}
        return leg, mock.patch.object(rcb.Leg, 'api_map', side_effect=lambda member, variant: maps[variant])

    def test_api_without_difference_passes_and_a_declared_difference_is_known(self):
        leg, patch = self.api_leg({'a.x': 'present'}, {'a.x': 'present', 'a.y': 'present'}, {})
        with patch:
            self.assertEqual(leg.stage_api(), 'public API of the current image kept by the route')
        self.assertEqual((leg.known, leg.facts['api']['members']['java21']['added']), ({}, 1))
        leg, patch = self.api_leg({'a.x': 'present', 'a.flag': 'True'}, {'a.flag': 'False'},
                                  {'a.x': ('absent', 'present'), 'a.flag': ('False', 'True')})
        with patch:
            self.assertIn('2 declared difference(s)', leg.stage_api())
        self.assertEqual(leg.known, {'a.flag': ['False', 'True'], 'a.x': ['absent', 'present']})

    def test_an_undeclared_a_stale_or_a_wrongly_valued_difference_is_contract(self):
        cases = {
            'differences not declared in API_DIFF: java21: a.x absent present': ({'a.x': 'present'}, {}, {}),
            "API_DIFF declares what is not observed: ['a.z']": ({'a.x': 'present'}, {'a.x': 'present'}, {'a.z': ('absent', 'present')}),
            'not declared in API_DIFF: java21: a.flag False True': ({'a.flag': 'True'}, {'a.flag': 'False'}, {'a.flag': ('absent', 'present')}),
        }
        for fragment, (current, route, declared) in cases.items():
            leg, patch = self.api_leg(current, route, declared)
            with self.subTest(fragment), patch:
                self.assertFailure(rcb.CONTRACT, fragment, leg.stage_api)

    def test_a_difference_of_one_member_is_never_covered_by_another_member(self):
        # Codex B, #217/7452528021: the runtime lacks the name, the dev image changes its value; only the dev one is declared.
        leg = self.leg()
        leg.api_diff = {'ssl.HAS_TLSv1_2': ('False', 'True')}
        leg.images = {'java21': {'replaced': ['openjdk-21-jre']}, 'java21-dev': {'replaced': ['openjdk-21']}}
        maps = {('java21', 'current'): {'ssl.HAS_TLSv1_2': 'True'}, ('java21', 'route'): {},
                ('java21-dev', 'current'): {'ssl.HAS_TLSv1_2': 'True'}, ('java21-dev', 'route'): {'ssl.HAS_TLSv1_2': 'False'}}
        with mock.patch.object(rcb.Leg, 'api_map', side_effect=lambda member, variant: maps[(member, variant)]):
            self.assertFailure(rcb.CONTRACT, 'java21: ssl.HAS_TLSv1_2 absent present', leg.stage_api)
        self.assertEqual(leg.facts['api']['unexpected'],
                         [{'member': 'java21', 'attribute': 'ssl.HAS_TLSv1_2', 'route': 'absent', 'wolfi': 'present'}])
        self.assertEqual(leg.known, {})
        # The same difference in both members, declared once, is known.
        maps[('java21', 'route')] = {'ssl.HAS_TLSv1_2': 'False'}
        with mock.patch.object(rcb.Leg, 'api_map', side_effect=lambda member, variant: maps[(member, variant)]):
            leg.stage_api()
        self.assertEqual(leg.known, {'ssl.HAS_TLSv1_2': ['False', 'True']})

    def test_a_probe_without_a_verdict_is_infra_on_the_control_and_never_certifies_the_route(self):
        # Codex B, #217/7452528021: ECONNRESET on both sides was read as trust kept.
        leg = self.leg('python3-13') if False else self.leg()
        leg.route = dict(leg.route, family='nodejs')
        leg.images = {'java21': {'replaced': ['openjdk-21-jre']}}
        same = {'openssl-store': 'ERROR ECONNRESET'}
        with mock.patch.object(rcb.Leg, 'material', return_value=None), \
                mock.patch.object(rcb.Leg, 'trust_vector', return_value=same):
            self.assertFailure(rcb.INFRA, 'the control probe on the current image did not reach a verdict', leg.stage_trust)
        control = {'image-bundle': 'TRUSTED', 'no-ca': 'REFUSED UNABLE_TO_VERIFY_LEAF_SIGNATURE'}
        vectors = {'current': dict(control, **{'openssl-store': 'TRUSTED'}), 'route': dict(control, **{'openssl-store': 'ERROR ECONNRESET'})}
        with mock.patch.object(rcb.Leg, 'material', return_value=None), \
                mock.patch.object(rcb.Leg, 'trust_vector', side_effect=lambda member, variant, tls: vectors[variant]):
            self.assertFailure(rcb.CONTRACT, 'did not reach a verdict where the current image did', leg.stage_trust)
        self.assertEqual(rcb.indeterminate({'a': 'TRUSTED', 'b': 'REFUSED 20', 'c': 'ERROR EPIPE'}, 'python'), {'c': 'ERROR EPIPE'})
        self.assertEqual(rcb.indeterminate({'a': 'TRUSTED', 'b': 'REFUSED 20'}, 'nodejs'), {'b': 'REFUSED 20'})
        self.assertEqual(rcb.indeterminate({'cacerts_entries': 112}, 'java'), {})
        # The probes separate the verdict on the certificate from a probe that did not reach it.
        self.assertIn('rejectUnauthorized: false', rcb.NODE_TRUST_PROBE)
        self.assertIn("c.authorized === true ? 'PROBE TRUSTED'", rcb.NODE_TRUST_PROBE)
        self.assertIn("typeof e === 'string' && e ? 'PROBE REFUSED ' + e : 'PROBE ERROR NO_VERIFICATION_RESULT'", rcb.NODE_TRUST_PROBE)
        self.assertNotIn('UNVERIFIED', rcb.NODE_TRUST_PROBE)
        self.assertIn("'PROBE ERROR '", rcb.NODE_TRUST_PROBE)
        self.assertNotIn('https.get', rcb.NODE_TRUST_PROBE)
        self.assertIn("print('PROBE ERROR', type(error).__name__)", rcb.PYTHON_TRUST_PROBE)

    def trust_leg(self, family, member):
        leg = self.leg()
        leg.route = dict(leg.route, family=family)
        leg.images = {member: {'replaced': ['x'], 'current': {'tar': Path('c')}, 'route': {'tar': Path('r')}}}
        tls = self.root / 'tls'
        tls.mkdir(exist_ok=True)
        (tls / 'ca.crt').write_text('CA\n')
        return leg, tls

    def stage_trust_with(self, leg, tls, output, calls=None):
        """stage_trust with the real trust_vector; only what the container prints is replaced, by variant and scenario."""
        def container(label, member, variant, *args, **kwargs):
            if calls is not None:
                calls.append((label, variant, kwargs.get('env') or {}, [target for _, target in kwargs.get('mounts', ())]))
            return output(variant, label[len('trust-'):]) + '\n', rcb.INFRA if variant == 'current' else rcb.CONTRACT
        with mock.patch.object(rcb.Leg, 'material', return_value=tls), \
                mock.patch.object(rcb, 'read_image_file', return_value=b'BUNDLE\n'), \
                mock.patch.object(rcb.Leg, 'interpreter', return_value='/usr/bin/x'), \
                mock.patch.object(rcb.Leg, 'container', side_effect=container):
            return leg.stage_trust()

    def test_only_an_explicit_verdict_certifies_trust_even_when_both_sides_agree(self):
        # Codex B, #217/7453073409: the same output without a verdict on both sides passed as trust kept.
        for family, member, refused in (('nodejs', 'nodejs24', 'REFUSED UNABLE_TO_VERIFY_LEAF_SIGNATURE'), ('python', 'python3-13', 'REFUSED 20')):
            leg, tls = self.trust_leg(family, member)
            for line in ('PROBE REFUSED UNVERIFIED', 'PROBE ', 'PROBE INCOMPLETE', 'PROBE REFUSED', 'PROBE REFUSED CERT_HAS_EXPIRED',
                         'PROBE REFUSED 10', 'PROBE REFUSED 20 21', 'PROBE ERROR NO_VERIFICATION_RESULT', 'PROBE trusted',
                         'PROBE TRUSTED yes', 'PROBE REFUSED ' + ('20' if family == 'nodejs' else 'UNABLE_TO_VERIFY_LEAF_SIGNATURE')):
                with self.subTest(family=family, line=line):
                    self.assertFailure(rcb.INFRA, 'the control probe on the current image did not reach a verdict',
                                       self.stage_trust_with, leg, tls, lambda variant, scenario: f'noise\n{line}')
            good = {'image-bundle': 'TRUSTED', 'openssl-store': 'TRUSTED', 'no-ca': refused}
            calls = []
            self.assertIn('TLS trust of the current image kept by the route',
                          self.stage_trust_with(leg, tls, lambda variant, scenario: f'PROBE {good.get(scenario, "TRUSTED")}', calls))
            # The negative control gives the image no CA: no bundle mounted over the image's own, and every store empty.
            no_ca = [(env, mounts) for label, _, env, mounts in calls if label == 'trust-no-ca']
            self.assertEqual(len(no_ca), 2)
            for env, mounts in no_ca:
                self.assertNotIn('/' + rcb.BUNDLE, mounts)
                self.assertTrue(env and set(env.values()) == {'/t/empty.pem'}, env)
            # The control must tell trust from refusal.
            for broken in ({'image-bundle': refused}, {'no-ca': 'TRUSTED'}):
                with self.subTest(family=family, control=broken):
                    self.assertFailure(rcb.INFRA, 'the control does not tell trust from refusal', self.stage_trust_with, leg, tls,
                                       lambda variant, scenario: f'PROBE {dict(good, **broken).get(scenario, "TRUSTED")}')
            # The route: a fallback where the control gave a verdict is CONTRACT; trusting a CA it was never given is CONTRACT.
            self.assertFailure(rcb.CONTRACT, 'did not reach a verdict where the current image did', self.stage_trust_with, leg, tls,
                               lambda variant, scenario: 'PROBE REFUSED UNVERIFIED' if variant == 'route' and scenario == 'no-ca'
                               else f'PROBE {good.get(scenario, "TRUSTED")}')
            self.assertFailure(rcb.CONTRACT, 'TLS trust differs', self.stage_trust_with, leg, tls,
                               lambda variant, scenario: 'PROBE TRUSTED' if variant == 'route' and scenario == 'no-ca'
                               else f'PROBE {good.get(scenario, "TRUSTED")}')
            self.assertIn('no-ca', leg.facts['trust']['members'][member]['current'])

    def test_a_leg_that_fails_at_the_route_stage_still_names_its_family(self):
        facts = rcb.Leg(self.root, 'nodejs26', 'x86_64', Path('/bin/false'), self.root / 'w', self.root / 'r', 'm', 'a', env={}).facts
        self.assertEqual((facts['family'], facts['platform']), ('nodejs', 'linux/amd64'))
        self.assertIsNone(rcb.Leg(self.root, 'ruby3-4', 'x86_64', Path('/bin/false'), self.root / 'w', self.root / 'r', 'm', 'a',
                                  env={}).facts['family'])

    def test_trust_must_be_the_same_vector_and_go_has_none(self):
        leg = self.leg()
        leg.images = {'java21': {'replaced': ['openjdk-21-jre']}, 'java21-dev': {'replaced': ['openjdk-21']}}
        same = {'cacerts_entries': 112, 'cacerts_sha256': 'a' * 64}
        with mock.patch.object(rcb.Leg, 'trust_vector', return_value=same):
            self.assertIn('TLS trust of the current image kept by the route', leg.stage_trust())
        vectors = {'current': {'openssl-store': 'TRUSTED'}, 'route': {'openssl-store': 'REFUSED UNABLE_TO_VERIFY_LEAF_SIGNATURE'}}
        with mock.patch.object(rcb.Leg, 'trust_vector', side_effect=lambda member, variant, tls: vectors[variant]):
            self.assertFailure(rcb.CONTRACT, 'TLS trust differs', leg.stage_trust)
        go = self.leg('go1-26')
        self.assertIn('not applicable', go.stage_trust())
        self.assertEqual(go.facts['trust'], {'applicable': False})

    def test_a_probe_that_fails_on_the_current_image_is_infra_and_on_the_route_contract(self):
        leg = self.leg()
        leg.images = {'java21': {'current': {'tar': Path('c')}, 'route': {'tar': Path('r')}}}
        seen = []
        def run(name, args, kind, timeout, cwd=None, network_signs=False):
            seen.append((name, kind, args))
            path = self.root / 'log'
            path.write_text('noise\nPROBE TRUSTED\n')
            return path
        with mock.patch.object(rcb.Leg, 'run', side_effect=run), mock.patch.object(rcb.Leg, 'loaded', return_value='img:tag'):
            self.assertEqual(leg.container('trust-x', 'java21', 'current', '/e', ['a'], env={'K': 'v'})[1], rcb.INFRA)
            self.assertEqual(leg.container('trust-x', 'java21', 'route', '/e', ['a'], tmpfs=True)[1], rcb.CONTRACT)
        command = seen[0][2]
        for flag in ('--network', 'none', '--read-only', '10000:10000', '--cap-drop', 'ALL', 'no-new-privileges:true', '--pull=never'):
            self.assertIn(flag, command)
        self.assertIn('--tmpfs', seen[1][2])
        self.assertEqual(rcb.probe_line('noise\nPROBE {"a": 1}\n', 'w'), '{"a": 1}')
        with self.assertRaises(ValueError):
            rcb.probe_line('PROBE a\nPROBE b\n', 'w')

    def test_the_readiness_names_what_passed_and_the_verdict(self):
        stages = [{'name': name, 'result': 'PASS'} for name in rcb.STAGES]
        ready = rcb.readiness({'stages': stages, 'result': 'PASS', 'class': None}, {}, {'NODE_OPTIONS': '--use-openssl-ca'})
        self.assertEqual((ready['build'], ready['provenance'], ready['compatibility'], ready['verdict'], ready['image_env']),
                         ('PASS', 'PASS', 'PASS', 'VALIDATED', {'NODE_OPTIONS': '--use-openssl-ca'}))
        self.assertEqual(rcb.readiness({'stages': stages, 'result': 'PASS', 'class': None}, {'a.x': ['absent', 'present']}, {})['verdict'],
                         'DELIVERED_NOT_VALIDATED')
        failed = [dict(stage, result='FAIL' if stage['name'] == 'trust' else 'SKIPPED' if stage['name'] in ('api', 'smoke') else 'PASS')
                  for stage in stages]
        verdict = rcb.readiness({'stages': failed, 'result': 'FAIL', 'class': 'CONTRACT'}, {}, {})
        self.assertEqual((verdict['build'], verdict['provenance'], verdict['compatibility'], verdict['verdict'], verdict['class']),
                         ('PASS', 'PASS', 'FAIL', 'FAILED', 'CONTRACT'))

    def test_the_leg_writes_a_deterministic_readiness_and_its_hash(self):
        with contextlib.ExitStack() as stack:
            for name in rcb.STAGES:
                stack.enter_context(mock.patch.object(rcb.Leg, f'stage_{name}', return_value='ok'))
            leg = rcb.Leg(self.root, 'go1-26', 'x86_64', Path('/bin/false'), self.root / 'w', self.root / 'r', 'm', 'a',
                          env={'GITHUB_SHA': 'f' * 40})
            facts = leg.execute()
        raw = (self.root / 'r' / 'route-ci-readiness-go1-26-x86_64.json').read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(), facts['readiness_sha256'])
        document = json.loads(raw)
        self.assertEqual((document['schema'], document['readiness']['verdict']), ('route-ci-readiness-v1', 'VALIDATED'))
        self.assertNotIn('seconds', raw.decode())


ENV = {'GITHUB_SHA': 'f' * 40, 'GITHUB_RUN_ID': '7', 'GITHUB_RUN_ATTEMPT': '2'}
LEGS = [{'unit': 'go1-26', 'family': 'go', 'arch': 'x86_64', 'runner': 'ubuntu-24.04'},
        {'unit': 'go1-26', 'family': 'go', 'arch': 'aarch64', 'runner': 'ubuntu-24.04-arm'}]


class SummaryTests(unittest.TestCase):
    def setUp(self):
        self._dir = tempfile.TemporaryDirectory()
        self.reports = Path(self._dir.name)

    def tearDown(self):
        self._dir.cleanup()

    def report(self, arch, result='PASS', kind=None, failed=None, **change):
        stages = [{'name': name, 'result': 'PASS', 'class': None, 'detail': 'ok'} for name in rcb.STAGES]
        if failed:
            index = rcb.STAGES.index(failed)
            stages[index].update(result='FAIL', **{'class': kind, 'detail': 'why'})
            for stage in stages[index + 1:]:
                stage.update(result='SKIPPED', detail=None)
        data = {'schema': rcb.SCHEMA, 'unit': 'go1-26', 'arch': arch, 'family': 'go', 'platform': rcb.ARCHES[arch]['platform'],
                'revision': ENV['GITHUB_SHA'],
                'run_id': ENV['GITHUB_RUN_ID'], 'run_attempt': ENV['GITHUB_RUN_ATTEMPT'], 'result': result,
                'class': kind, 'failed_stage': failed, 'stages': stages, 'inputs_sha256': 'e' * 64,
                'readiness': rcb.readiness({'stages': stages, 'result': result, 'class': kind}, {}, {})}
        data.update(change)
        folder = self.reports / f'factory-v2-route-ci-leg-go1-26-{arch}-r7-a2'
        folder.mkdir(parents=True, exist_ok=True)
        ready = {'schema': rcb.READINESS_SCHEMA, 'unit': 'go1-26', 'arch': arch, 'revision': ENV['GITHUB_SHA'],
                 'inputs_sha256': data.get('inputs_sha256'), 'readiness': data.get('readiness')}
        raw = (json.dumps(ready, sort_keys=True) + '\n').encode()
        if 'readiness_sha256' not in change:
            data['readiness_sha256'] = hashlib.sha256(raw).hexdigest()
        (folder / f'route-ci-readiness-go1-26-{arch}.json').write_bytes(raw)
        (folder / f'route-ci-go1-26-{arch}.json').write_text(json.dumps(data))

    def judge(self, legs=LEGS, plan_error=None, build='success'):
        return rcb.summarize(legs, plan_error, {'route-build': {'result': build}}, self.reports, ENV)

    def test_every_planned_leg_passing_passes_with_a_table_per_family(self):
        self.report('x86_64')
        self.report('aarch64')
        summary, markdown = self.judge()
        self.assertEqual((summary['result'], summary['families'], summary['problems']), ('PASS', {'go': 'PASS'}, []))
        self.assertIn('| go | go1-26 | aarch64 | PASS |', markdown)

    def test_a_failed_or_missing_leg_fails_and_keeps_its_class(self):
        self.report('x86_64', result='FAIL', kind=rcb.RECIPE, failed='packages')
        summary, markdown = self.judge(build='failure')
        rows = {row['arch']: row for row in summary['legs']}
        self.assertEqual((rows['x86_64']['result'], rows['x86_64']['class'], rows['x86_64']['stage']), ('FAIL', 'RECIPE', 'packages'))
        self.assertEqual((rows['aarch64']['result'], rows['aarch64']['class']), ('FAIL', 'INFRA'))
        self.assertIn('left no report', rows['aarch64']['detail'])
        self.assertEqual((summary['result'], summary['families']), ('FAIL', {'go': 'FAIL'}))

    def test_a_report_of_another_run_or_a_pass_with_a_stage_not_passed_fails(self):
        self.report('x86_64', run_attempt='1')
        self.report('aarch64', stages=[{'name': name, 'result': 'SKIPPED' if name == 'smoke' else 'PASS', 'class': None,
                                         'detail': None} for name in rcb.STAGES])
        rows = {row['arch']: row for row in self.judge()[0]['legs']}
        self.assertIn('not of this commit, run and attempt', rows['x86_64']['detail'])
        self.assertIn('whose stages did not all pass', rows['aarch64']['detail'])

    def test_a_report_without_a_stage_by_name_fails_even_with_eight_passes(self):
        # Codex B, #217/7443847769: eight positions PASS are not the eight stages.
        stages = [{'name': name, 'result': 'PASS', 'class': None, 'detail': 'ok'} for name in rcb.STAGES]
        repeated = [dict(stage, name='parity') if stage['name'] == 'smoke' else stage for stage in stages]
        for label, value in (('smoke replaced by parity', repeated), ('smoke missing', stages[:-1]),
                             ('out of order', stages[1:] + stages[:1]), ('not a list', 'PASS')):
            with self.subTest(label):
                self.report('x86_64', stages=value)
                self.report('aarch64')
                summary = self.judge()[0]
                rows = {row['arch']: row for row in summary['legs']}
                self.assertEqual((summary['result'], rows['x86_64']['result'], rows['x86_64']['class']), ('FAIL', 'FAIL', 'INFRA'))
                self.assertIn('by name, in order', rows['x86_64']['detail'])

    def test_passing_reports_with_a_failed_build_job_fail(self):
        # Codex B, #217/7443847769: the matrix and the reports must agree; a step after the leg may have failed.
        self.report('x86_64')
        self.report('aarch64')
        summary = self.judge(build='failure')[0]
        self.assertEqual(summary['result'], 'FAIL')
        self.assertEqual(summary['problems'], ['the build job is failure, not success'])
        self.assertTrue(all(row['result'] == 'PASS' for row in summary['legs']))

    def test_the_build_job_must_have_run_its_legs(self):
        self.report('x86_64')
        self.report('aarch64')
        for result in ('cancelled', 'skipped', None):
            with self.subTest(result=result):
                summary = self.judge(build=result)[0]
                self.assertEqual(summary['result'], 'FAIL')
                self.assertIn(f'the build job is {result}', summary['problems'][0])

    def test_no_leg_passes_only_when_the_plan_holds_and_the_build_was_skipped(self):
        self.assertEqual(self.judge(legs=[], build='skipped')[0]['result'], 'PASS')
        self.assertIn('No route was affected', self.judge(legs=[], build='skipped')[1])
        self.assertEqual(self.judge(legs=[], build='success')[0]['result'], 'FAIL')
        summary = self.judge(legs=[], plan_error='CONTRACT: no units map', build='skipped')[0]
        self.assertEqual((summary['result'], summary['problems']), ('FAIL', ['the plan fails: CONTRACT: no units map']))

    def test_a_report_the_plan_did_not_ask_for_fails(self):
        self.report('x86_64')
        self.report('aarch64')
        summary = self.judge(legs=LEGS[:1])[0]
        self.assertEqual(summary['result'], 'FAIL')
        self.assertIn("('go1-26', 'aarch64'), which the plan did not ask for", summary['problems'][0])

    def test_the_readiness_of_a_family_is_its_least_ready_leg_and_must_follow_from_the_report(self):
        self.report('x86_64')
        known = rcb.readiness({'stages': [{'name': n, 'result': 'PASS'} for n in rcb.STAGES], 'result': 'PASS', 'class': None},
                              {'a.x': ['absent', 'present']}, {})
        self.report('aarch64', readiness=known)
        summary, markdown = self.judge()
        self.assertEqual(summary['result'], 'PASS')
        self.assertEqual(summary['readiness'], {'families': {'go': 'DELIVERED_NOT_VALIDATED'},
                                                'units': {'go1-26': 'DELIVERED_NOT_VALIDATED'}})
        self.assertIn('`go1-26` DELIVERED_NOT_VALIDATED', markdown)
        self.report('aarch64', readiness=dict(known, verdict='VALIDATED'))
        rows = {row['arch']: row for row in self.judge()[0]['legs']}
        self.assertEqual((rows['aarch64']['result'], rows['aarch64']['readiness']), ('FAIL', 'FAILED'))
        self.assertIn('the readiness does not follow from the stages', rows['aarch64']['detail'])
        self.report('aarch64', readiness=dict(known, compatibility='NOT_RUN'))
        self.assertEqual(self.judge()[0]['result'], 'FAIL')

    def test_the_output_of_a_real_leg_is_read_as_one_report_and_its_readiness(self):
        # #406, run 47566177794: the readiness file of every leg was read as a second report of it.
        with tempfile.TemporaryDirectory() as folder, contextlib.ExitStack() as stack:
            root = make_tree(Path(folder) / 'tree')
            for name in rcb.STAGES[1:]:
                stack.enter_context(mock.patch.object(rcb.Leg, f'stage_{name}', return_value='ok'))
            # the route stage sets the digest of the inputs, which a PASS readiness file must carry
            stack.enter_context(mock.patch.object(rcb.Leg, 'stage_route', autospec=True,
                                                  side_effect=lambda leg: leg.facts.update(inputs_sha256='e' * 64) or 'ok'))
            for arch in ('x86_64', 'aarch64'):
                rcb.Leg(root, 'go1-26', arch, Path('/bin/false'), Path(folder) / 'w',
                        self.reports / f'factory-v2-route-ci-leg-go1-26-{arch}-r7-a2', 'm', 'a', env=dict(ENV)).execute()
        summary = self.judge()[0]
        self.assertEqual((summary['result'], summary['problems']), ('PASS', []))
        self.assertEqual(summary['readiness']['units'], {'go1-26': 'VALIDATED'})

    def test_a_readiness_file_of_other_inputs_than_its_report_fails_the_leg(self):
        self.report('x86_64')
        self.report('aarch64')
        path = self.reports / 'factory-v2-route-ci-leg-go1-26-aarch64-r7-a2' / 'route-ci-go1-26-aarch64.json'
        path.write_text(json.dumps(dict(json.loads(path.read_text()), inputs_sha256='d' * 64)))
        rows = {row['arch']: row for row in self.judge()[0]['legs']}
        self.assertEqual((rows['aarch64']['result'], rows['aarch64']['detail']),
                         ('FAIL', 'the readiness file is missing or does not match the report'))
        self.assertEqual(rows['x86_64']['result'], 'PASS')

    def test_a_missing_or_altered_readiness_file_fails_the_leg(self):
        self.report('x86_64')
        self.report('aarch64')
        (self.reports / 'factory-v2-route-ci-leg-go1-26-aarch64-r7-a2' / 'route-ci-readiness-go1-26-aarch64.json').unlink()
        rows = {row['arch']: row for row in self.judge()[0]['legs']}
        self.assertEqual((rows['aarch64']['result'], rows['aarch64']['class']), ('FAIL', 'INFRA'))
        self.assertIn('the readiness file is missing or does not match', rows['aarch64']['detail'])
        self.assertEqual(rows['x86_64']['result'], 'PASS')
        self.report('aarch64', readiness_sha256='d' * 64)
        self.assertIn('does not match', {row['arch']: row for row in self.judge()[0]['legs']}['aarch64']['detail'])

    def test_a_file_that_is_not_a_report_of_a_leg_is_a_problem(self):
        self.report('x86_64')
        self.report('aarch64')
        (self.reports / 'route-ci-summary.json').write_text('{}')
        summary = self.judge()[0]
        self.assertEqual(summary['result'], 'FAIL')
        self.assertIn('route-ci-summary.json is not the report of a leg', summary['problems'])

    def test_each_file_is_bound_to_the_artifact_and_the_leg_it_claims(self):
        # Codex B, #217/7452528021: a report under another name, or with the platforms swapped, passed as VALIDATED.
        cases = {
            'the report names another unit, architecture, family or platform than its leg': [
                dict(platform='linux/arm64'), dict(unit='go1-25'), dict(family='java')],
        }
        for detail, changes in cases.items():
            for change in changes:
                with self.subTest(change=change):
                    self.report('x86_64', **change)
                    self.report('aarch64')
                    rows = {row['arch']: row for row in self.judge()[0]['legs']}
                    self.assertEqual((rows['x86_64']['result'], rows['x86_64']['class'], rows['x86_64']['detail']),
                                     ('FAIL', 'INFRA', detail))
                    self.assertEqual(rows['aarch64']['result'], 'PASS')
        self.report('x86_64')                                                            # the report says the other architecture
        path = self.reports / 'factory-v2-route-ci-leg-go1-26-x86_64-r7-a2' / 'route-ci-go1-26-x86_64.json'
        path.write_text(json.dumps(dict(json.loads(path.read_text()), arch='aarch64')))
        self.assertIn('names another unit', {row['arch']: row for row in self.judge()[0]['legs']}['x86_64']['detail'])
        self.report('x86_64')
        moved = self.reports / 'factory-v2-route-ci-leg-go1-26-x86_64-r7-a2'
        moved.rename(self.reports / 'factory-v2-route-ci-leg-go1-26-x86_64-r6-a2')       # the artifact of another run
        summary = self.judge()[0]
        self.assertIn('route-ci-go1-26-x86_64.json is not in the artifact of its leg (factory-v2-route-ci-leg-go1-26-x86_64-r7-a2)',
                      summary['problems'])
        self.assertEqual({row['arch']: row['result'] for row in summary['legs']}['x86_64'], 'FAIL')

    def test_a_report_that_is_not_an_object_fails_its_leg_and_never_the_summary(self):
        # Codex B, #217/7453073409: [] or a string at the exact place of a report broke the summary.
        path = self.reports / 'factory-v2-route-ci-leg-go1-26-x86_64-r7-a2' / 'route-ci-go1-26-x86_64.json'
        for raw in (b'[]', b'"not a report"', b'3', b'null', b'true', b'\xff\xfe'):
            with self.subTest(raw=raw):
                self.report('x86_64')
                self.report('aarch64')
                path.write_bytes(raw)
                summary, markdown = self.judge()
                rows = {row['arch']: row for row in summary['legs']}
                self.assertEqual((summary['result'], rows['x86_64']['result'], rows['x86_64']['class'], rows['x86_64']['detail']),
                                 ('FAIL', 'FAIL', 'INFRA', 'the report of the leg is not a readable JSON object'))
                self.assertEqual(rows['aarch64']['result'], 'PASS')
                self.assertIn('route-ci-go1-26-x86_64.json is not a readable JSON object', summary['problems'])

    def test_a_malformed_field_of_a_report_never_breaks_the_summary(self):
        """Every field of a passing report, and every field of each stage, replaced by a value of another shape."""
        judged = {'schema', 'unit', 'arch', 'family', 'platform', 'revision', 'run_id', 'run_attempt', 'result', 'class',
                  'failed_stage', 'stages', 'readiness', 'readiness_sha256', 'inputs_sha256'}
        path = self.reports / 'factory-v2-route-ci-leg-go1-26-x86_64-r7-a2' / 'route-ci-go1-26-x86_64.json'
        self.report('x86_64')
        self.report('aarch64')
        valid = json.loads(path.read_text())
        self.assertEqual(set(valid), judged)
        cases = [(field, dict(valid, **{field: bad}), field in judged) for field in sorted(valid) for bad in ([], 3, 'x', None, {}, True)
                 if bad != valid[field] or type(bad) is not type(valid[field])]
        for index in (0, len(rcb.STAGES) - 1):
            for key in ('name', 'result', 'detail', 'class'):
                for bad in ([], 3, None, {}):
                    stages = [dict(stage) for stage in valid['stages']]
                    stages[index][key] = bad
                    # a stage without a detail is admitted; its class is not read from the stage
                    cases.append((f'stages[{index}].{key}', dict(valid, stages=stages), key in ('name', 'result') or key == 'detail' and bad is not None))
        for key in ('verdict', 'known_differences', 'build'):
            for bad in ([], 3, 'x', None):
                cases.append((f'readiness.{key}', dict(valid, readiness=dict(valid['readiness'], **{key: bad})), True))
        for field, document, fails in cases:
            with self.subTest(field=field, value=document.get(field)):
                path.write_text(json.dumps(document))
                summary, markdown = self.judge()
                row = {row['arch']: row for row in summary['legs']}['x86_64']
                if fails:
                    self.assertEqual((summary['result'], row['result'], row['class']), ('FAIL', 'FAIL', 'INFRA'))
                self.assertIn('| go | go1-26 | x86_64 |', markdown)
                # the row the automation reads is well-formed whatever the report held
                self.assertIn(row['readiness'], rcb.VERDICT_ORDER)
                self.assertIs(type(row['known_differences']), int)
                self.assertTrue(row['readiness_sha256'] is None or re.fullmatch('[0-9a-f]{64}', row['readiness_sha256']))
                self.assertTrue(row['detail'] is None or isinstance(row['detail'], str))
        # In a failed report, a stage result out of its set makes the row INFRA instead of keeping the class the report claims.
        self.report('x86_64', result='FAIL', kind=rcb.RECIPE, failed='packages')
        document = json.loads(path.read_text())
        document['stages'][-1]['result'] = 'DONE'
        path.write_text(json.dumps(document))
        row = {row['arch']: row for row in self.judge(build='failure')[0]['legs']}['x86_64']
        self.assertEqual((row['result'], row['class'], row['detail']),
                         ('FAIL', 'INFRA', 'the result, class, failed stage or stage details of the report are malformed'))
        # A failed stage without a detail is read as no detail.
        self.report('x86_64', result='FAIL', kind=rcb.RECIPE, failed='packages')
        document = json.loads(path.read_text())
        del document['stages'][rcb.STAGES.index('packages')]['detail']
        path.write_text(json.dumps(document))
        row = {row['arch']: row for row in self.judge(build='failure')[0]['legs']}['x86_64']
        self.assertEqual((row['result'], row['class'], row['stage'], row['detail']), ('FAIL', 'RECIPE', 'packages', None))

    def test_the_command_recomputes_the_plan_and_writes_the_summary(self):
        with tempfile.TemporaryDirectory() as folder:
            root = make_tree(Path(folder) / 'tree')
            changed = Path(folder) / 'changed'
            changed.write_text('docs/a.md\n', encoding='utf-8')
            out = Path(folder) / 'summary' / 'summary.json'
            with mock.patch.dict(os.environ, dict(ENV, NEEDS=json.dumps({'route-build': {'result': 'skipped'}}))), \
                    contextlib.redirect_stdout(io.StringIO()):
                code = rcb.main(['summary', '--root', str(root), '--event', 'pull_request', '--changed', str(changed),
                                 '--needs-env', 'NEEDS', '--reports', str(self.reports), '--out', str(out)])
            self.assertEqual((code, json.loads(out.read_text())['result']), (0, 'PASS'))
            changed.write_text('pipeline/release/go1-26/PINS\n', encoding='utf-8')
            with mock.patch.dict(os.environ, dict(ENV, NEEDS=json.dumps({'route-build': {'result': 'skipped'}}))), \
                    contextlib.redirect_stdout(io.StringIO()):
                code = rcb.main(['summary', '--root', str(root), '--event', 'pull_request', '--changed', str(changed),
                                 '--needs-env', 'NEEDS', '--reports', str(self.reports), '--out', str(out)])
            self.assertEqual((code, json.loads(out.read_text())['result']), (1, 'FAIL'))


class RouteInputsTests(TreeCase):
    def test_the_inputs_are_exactly_what_re_plans_the_route_and_bind_its_bytes(self):
        routes = rcb.discover(self.root)
        route = routes['go1-26']
        inputs = rcb.route_inputs(self.root, route)
        self.assertIn('pipeline/melange/image-base-go-1-26.yaml', inputs)
        self.assertIn('pipeline/release/go1-26/check-recipe-pins.sh', inputs)
        self.assertNotIn('pipeline/melange/image-base-java-21.yaml', inputs)
        before = rcb.inputs_digest(self.root, route)
        for name in inputs:
            # one definition: every input re-plans the unit, and every byte of it moves the digest
            self.assertIn('go1-26', rcb.affected(routes, [name]), name)
            path = self.root / name
            if path.is_file():
                original = path.read_bytes()
                path.write_bytes(original + b'#')
                self.assertNotEqual(rcb.inputs_digest(self.root, route), before, name)
                path.write_bytes(original)
        self.assertEqual(rcb.inputs_digest(self.root, route), before)
        # a file of another route changes neither the plan of this one nor its digest
        other = self.root / 'pipeline/melange/image-base-java-21.yaml'
        other.write_text(other.read_text() + '# x\n')
        self.assertNotIn('go1-26', rcb.affected(routes, ['pipeline/melange/image-base-java-21.yaml']))
        self.assertEqual(rcb.inputs_digest(self.root, route), before)
        # a new file of the route (an API_DIFF) and a shared file that appears are both bound
        write(self.root, {'pipeline/release/go1-26/API_DIFF': 'a.x absent present\n'})
        self.assertNotEqual(rcb.inputs_digest(self.root, route), before)
        (self.root / 'pipeline/release/go1-26/API_DIFF').unlink()
        self.assertEqual(rcb.inputs_digest(self.root, route), before)
        write(self.root, {'.github/workflows/ci.yml': 'name: x\n'})
        self.assertNotEqual(rcb.inputs_digest(self.root, route), before)
        # a file in a shared folder (the signing keys) is an input of every route
        before = rcb.inputs_digest(self.root, route)
        write(self.root, {'pipeline/melange/keys/melange.rsa.pub': 'key\n'})
        self.assertIn('pipeline/melange/keys/melange.rsa.pub', rcb.route_inputs(self.root, route))
        self.assertEqual(rcb.affected(routes, ['pipeline/melange/keys/melange.rsa.pub']), set(routes))
        self.assertNotEqual(rcb.inputs_digest(self.root, route), before)
        # a link among the inputs binds nothing, whether to a file or to a folder: it fails
        (self.root / 'pipeline/release/go1-26/link').symlink_to('check-recipe-pins.sh')
        self.assertFailure(rcb.CONTRACT, 'not a regular file', rcb.inputs_digest, self.root, route)
        (self.root / 'pipeline/release/go1-26/link').unlink()
        (self.root / 'pipeline/release/go1-26/folder').symlink_to(self.root / 'pipeline/frameworks', target_is_directory=True)
        self.assertFailure(rcb.CONTRACT, 'not a regular file', rcb.inputs_digest, self.root, route)


RUN = {'path': '.github/workflows/ci.yml', 'event': 'push', 'head_branch': 'develop', 'head_sha': ENV['GITHUB_SHA'],
       'id': int(ENV['GITHUB_RUN_ID']), 'attempt': int(ENV['GITHUB_RUN_ATTEMPT']),
       'completed_at': datetime(2026, 12, 6, 6, 0, tzinfo=timezone.utc)}


class RouteReadinessTests(TreeCase):
    def setUp(self):
        super().setUp()
        self.evidence = Path(self._dir.name) / 'evidence'

    def build(self, **stages):
        """The artifacts of one run for go1-26: the two legs, with the real route stage and the others replaced
        (``stages``: name -> side effect taking the leg), and the summary the job writes from them."""
        with contextlib.ExitStack() as stack:
            for name in rcb.STAGES[1:]:
                effect = stages.get(name, lambda leg: 'ok')
                stack.enter_context(mock.patch.object(rcb.Leg, f'stage_{name}', autospec=True, side_effect=effect))
            for arch in rcb.ARCHES:
                rcb.Leg(self.root, 'go1-26', arch, Path('/bin/false'), Path(self._dir.name) / 'w',
                        self.evidence / f'factory-v2-route-ci-leg-go1-26-{arch}-r7-a2', 'm', 'a', env=dict(ENV)).execute()
        summary, _ = rcb.summarize(LEGS, None, {'route-build': {'result': 'success'}}, self.evidence, ENV)
        folder = self.evidence / 'factory-v2-route-ci-summary-r7-a2'
        folder.mkdir(parents=True, exist_ok=True)
        (folder / 'summary.json').write_text(json.dumps(summary))
        return summary

    def read(self, run=RUN, unit='go1-26', **kwargs):
        kwargs.setdefault('max_age', None)
        return rcb.route_readiness(self.evidence, self.root, unit, run, **kwargs)

    def test_two_validated_legs_of_a_push_run_on_develop_with_the_same_inputs_validate_the_route(self):
        self.build()
        found = self.read()
        self.assertEqual((found['verdict'], found['validated'], found['reasons']), ('VALIDATED', True, []))
        self.assertEqual(found['evidence']['revision'], ENV['GITHUB_SHA'])
        self.assertEqual(found['evidence']['completed_at'], '2026-12-06T06:00:00+00:00')
        self.assertEqual(set(found['evidence']['legs']), set(rcb.ARCHES))
        self.assertEqual(set(found['evidence']['wolfi']), set(rcb.ARCHES))
        # the age is the caller's: within it the proof holds, beyond it there is none
        now = RUN['completed_at'] + timedelta(days=2)
        self.assertTrue(self.read(max_age=timedelta(days=3), now=now)['validated'])
        for max_age, when in ((timedelta(days=1), now), (timedelta(days=3), None), (timedelta(days=3), now.replace(tzinfo=None)),
                              (timedelta(days=3), RUN['completed_at'] - timedelta(seconds=1))):
            with self.subTest(max_age=max_age, now=when):
                self.assertEqual(self.read(max_age=max_age, now=when)['verdict'], 'NO_EVIDENCE')
        with self.assertRaises(TypeError):
            rcb.route_readiness(self.evidence, self.root, 'go1-26', RUN)  # max_age has no default

    def test_a_run_that_is_not_a_push_of_ci_on_develop_of_this_run_is_no_evidence(self):
        self.build()
        for change in (dict(event='pull_request'), dict(head_branch='main'), dict(path='.github/workflows/other.yml'),
                       dict(id=8), dict(attempt=1), dict(head_sha='e' * 40), dict(id='7'), dict(attempt=True),
                       dict(attempt='2')):
            with self.subTest(change=change):
                found = self.read(dict(RUN, **change))
                self.assertEqual((found['verdict'], found['validated']), ('NO_EVIDENCE', False))
        self.assertEqual(self.read(unit='java21')['verdict'], 'NO_EVIDENCE')
        self.assertIn('not a route of the D36 job', self.read(unit='nodejs22')['reasons'][0])

    def test_a_change_of_an_input_after_the_run_leaves_no_evidence(self):
        self.build()
        recipe = self.root / 'pipeline/melange/image-base-go-1-26.yaml'
        recipe.write_text(recipe.read_text() + '# changed\n')
        found = self.read()
        self.assertEqual((found['verdict'], found['validated']), ('NO_EVIDENCE', False))
        self.assertIn('the inputs of the route changed since the run', found['reasons'][0])

    def test_a_missing_leg_or_a_summary_that_disagrees_leaves_no_evidence(self):
        self.build()
        summary_file = self.evidence / 'factory-v2-route-ci-summary-r7-a2' / 'summary.json'
        summary = json.loads(summary_file.read_text())
        changed = json.loads(json.dumps(summary))
        changed['legs'][0]['readiness'] = 'DELIVERED_NOT_VALIDATED'
        summary_file.write_text(json.dumps(changed))
        self.assertIn('the summary of the run does not say', self.read()['reasons'][0])
        summary_file.unlink()
        self.assertIn('the summary of the run is not there', self.read()['reasons'][0])
        summary_file.write_text(json.dumps(summary))
        self.assertTrue(self.read()['validated'])
        leg = self.evidence / 'factory-v2-route-ci-leg-go1-26-aarch64-r7-a2'
        (leg / 'route-ci-readiness-go1-26-aarch64.json').write_text('{}')
        self.assertEqual(self.read()['verdict'], 'NO_EVIDENCE')
        for path in leg.iterdir():
            path.unlink()
        leg.rmdir()
        self.assertEqual(self.read()['verdict'], 'NO_EVIDENCE')

    def rebuild_summary(self):
        summary, _ = rcb.summarize(LEGS, None, {'route-build': {'result': 'success'}}, self.evidence, ENV)
        (self.evidence / 'factory-v2-route-ci-summary-r7-a2' / 'summary.json').write_text(json.dumps(summary))

    def test_a_stray_copy_of_a_file_of_the_unit_leaves_no_evidence(self):
        self.build()
        leg = self.evidence / 'factory-v2-route-ci-leg-go1-26-x86_64-r7-a2'
        stray = self.evidence / 'factory-v2-route-ci-summary-r7-a2' / 'route-ci-go1-26-x86_64.json'
        stray.write_bytes((leg / 'route-ci-go1-26-x86_64.json').read_bytes())
        found = self.read()
        self.assertEqual(found['verdict'], 'NO_EVIDENCE')
        self.assertIn('not in the artifact of its leg', found['reasons'][0])

    def test_a_leg_whose_report_does_not_hold_is_no_evidence_not_a_failure(self):
        self.build()
        path = self.evidence / 'factory-v2-route-ci-leg-go1-26-aarch64-r7-a2' / 'route-ci-go1-26-aarch64.json'
        path.write_text(json.dumps(dict(json.loads(path.read_text()), run_id='6')))
        self.rebuild_summary()  # the summary of the run agrees: the leg is not of this run
        found = self.read()
        self.assertEqual(found['verdict'], 'NO_EVIDENCE')
        self.assertIn('aarch64: the report is not of this commit, run and attempt', found['reasons'])

    def test_the_least_ready_leg_decides(self):
        self.build(api=lambda leg: (setattr(leg, 'known', {'a.x': ['absent', 'present']}) if leg.arch == 'aarch64' else None) or 'ok')
        found = self.read()
        self.assertEqual((found['verdict'], found['validated']), ('DELIVERED_NOT_VALIDATED', False))

    def test_the_readiness_file_of_a_failed_leg_must_be_the_one_its_report_names(self):
        def parity(leg):
            if leg.arch == 'aarch64':
                raise rcb.Failure(rcb.RECIPE, 'the route differs')
            return 'ok'
        self.build(parity=parity)
        self.assertEqual(self.read()['verdict'], 'FAILED')
        path = self.evidence / 'factory-v2-route-ci-leg-go1-26-aarch64-r7-a2' / 'route-ci-readiness-go1-26-aarch64.json'
        path.write_text(json.dumps(dict(json.loads(path.read_text()), extra=True)))
        found = self.read()
        self.assertEqual(found['verdict'], 'NO_EVIDENCE')
        self.assertIn('aarch64: no readiness file bound to the report of the leg', found['reasons'])

    def test_a_declared_difference_is_delivered_not_validated_and_a_failed_leg_is_failed(self):
        self.build(api=lambda leg: setattr(leg, 'known', {'a.x': ['absent', 'present']}) or 'ok')
        found = self.read()
        self.assertEqual((found['verdict'], found['validated']), ('DELIVERED_NOT_VALIDATED', False))

        def parity(leg):
            if leg.arch == 'aarch64':
                raise rcb.Failure(rcb.CONTRACT, 'the route differs')
            return 'ok'
        for path in sorted(self.evidence.rglob('*'), reverse=True):
            path.unlink() if path.is_file() else path.rmdir()
        self.build(parity=parity)
        found = self.read()
        self.assertEqual((found['verdict'], found['validated']), ('FAILED', False))
        self.assertIn('aarch64: CONTRACT at parity: the route differs', found['reasons'])


class InUseTests(TreeCase):
    """The routes in use (#217/7471599173, cut 1 of #217/7471730903): planned and checked against the Wolfi packages they
    replaced, and never seen by the readers of the alternative routes (#217/7471787107)."""

    def setUp(self):
        super().setUp()
        write(self.root, {'pipeline/release/nodejs22/PINS': f'version 1.26.11\ntarball node.tar.xz {GO_AMD}\n'})

    def leg(self):
        leg = rcb.Leg(self.root, 'nodejs22', 'x86_64', Path('/bin/false'), self.root / 'work', self.root / 'report', 'm', 'a',
                      env=dict(ENV))
        leg.stage_route()
        return leg

    def test_a_unit_in_use_of_a_known_family_is_found_with_its_reverse_swap_and_discover_never_lists_it(self):
        routes = rcb.discover_in_use(self.root)
        self.assertEqual(list(routes), ['nodejs22'])
        self.assertEqual((routes['nodejs22']['swaps'], routes['nodejs22']['smoke'], routes['nodejs22']['in_use']),
                         ({'nodejs-22': 'image-base-nodejs-22'}, None, True))
        self.assertNotIn('nodejs22', rcb.discover(self.root))
        self.assertNotIn('in_use', rcb.discover(self.root)['go1-26'])
        # a unit in use of no known family is left for its own cut
        write(self.root, {'pipeline/route-origins.json': json.dumps({'schema_version': 1, 'units': {
            'nodejs22': {'origin': 'rota-alternativa', 'packages': ['image-base-nodejs-22']},
            'dotnet10': {'origin': 'rota-alternativa', 'packages': ['factory-aspnet-10', 'factory-dotnet-10-sdk']}}})})
        self.assertEqual(list(rcb.discover_in_use(self.root)), ['nodejs22'])
        # one smoke folder is the smoke of the unit; two still fail closed
        write(self.root, {'tools/smoke/nodejs22/units': 'nodejs22\n'})
        self.assertEqual(rcb.discover_in_use(self.root)['nodejs22']['smoke'], 'nodejs22')
        write(self.root, {'tools/smoke/other/units': 'nodejs22\n'})
        self.assertFailure(rcb.CONTRACT, '2 smoke directories', rcb.discover_in_use, self.root)

    def test_a_unit_in_use_without_its_recipe_anchors_or_frameworks_fails_closed(self):
        for path, fragment in (('pipeline/melange/image-base-nodejs-22.yaml', 'no pipeline/melange/image-base-nodejs-22.yaml'),
                               ('pipeline/release/nodejs22/check-recipe-pins.sh', 'check-recipe-pins.sh'),
                               ('pipeline/frameworks/nodejs22-dev.yaml', 'nodejs22-dev.yaml')):
            with self.subTest(path=path):
                saved = (self.root / path).read_text()
                (self.root / path).unlink()
                self.assertFailure(rcb.CONTRACT, fragment, rcb.discover_in_use, self.root)
                self.assertFailure(rcb.CONTRACT, fragment, rcb.plan, self.root, 'push', [])
                write(self.root, {path: saved})

    def test_the_reference_puts_the_wolfi_package_back_and_takes_out_only_the_declared_variables(self):
        leg = self.leg()
        text, replaced = leg.reference_config('nodejs22-dev')
        self.assertEqual(replaced, ['nodejs-22'])
        self.assertEqual(text, NODE22_DEV.replace('image-base-nodejs-22', 'nodejs-22'))  # no IMAGE_ENV: the variables stay
        # an exact version of the route package goes with it
        write(self.root, {'pipeline/frameworks/nodejs22.yaml': NODE22.replace('image-base-nodejs-22', 'image-base-nodejs-22=22.23.5-r0')})
        self.assertIn('    - nodejs-22\n', leg.reference_config('nodejs22')[0])
        # a declared variable leaves the reference, only inside environment; an environment left empty goes
        leg.image_env = {'NODE_OPTIONS': '--use-openssl-ca'}
        text, _ = leg.reference_config('nodejs22')
        self.assertNotIn('NODE_OPTIONS', text)
        self.assertNotIn('environment:', text)
        write(self.root, {'pipeline/frameworks/nodejs22.yaml': NODE22 + '  OTHER: 1\naccounts:\n  NODE_OPTIONS: kept\n'})
        text, _ = leg.reference_config('nodejs22')
        self.assertEqual(text.count('NODE_OPTIONS'), 1)
        self.assertIn('environment:\n  OTHER: 1\naccounts:\n  NODE_OPTIONS: kept\n', text)
        # a member without the route package is the reference as it is
        write(self.root, {'pipeline/frameworks/nodejs22.yaml': 'include: distroless/runtime.yaml\n\nenvironment:\n  NODE_OPTIONS: x\n'})
        self.assertEqual(leg.reference_config('nodejs22'), ('include: distroless/runtime.yaml\n\nenvironment:\n  NODE_OPTIONS: x\n', []))

    def test_the_unit_as_it_is_is_the_route_side_and_the_reference_the_current_side(self):
        leg = self.leg()
        self.assertTrue(leg.facts['in_use'])
        built = []

        def image(member, variant, config):
            built.append((member, variant, Path(config).read_text()))
            return {'tar': self.root / 'x.tar', 'lock_sha256': 'l', 'packages': {}, 'tag': variant}
        with mock.patch.object(leg, 'image', side_effect=image), mock.patch.object(leg, 'probe'), \
                mock.patch.object(rcb, 'sha256_file', return_value='s'):
            self.assertIn('as they are, against the Wolfi packages', leg.stage_images())
        self.assertEqual([(member, variant) for member, variant, _ in built],
                         [('nodejs22', 'route'), ('nodejs22', 'current'), ('nodejs22-dev', 'route'), ('nodejs22-dev', 'current')])
        self.assertEqual(built[0][2], NODE22)
        self.assertEqual(built[1][2], NODE22.replace('image-base-nodejs-22', 'nodejs-22'))
        self.assertEqual(leg.facts['images']['nodejs22']['replaced'], ['nodejs-22'])

    def test_a_unit_in_use_is_planned_only_once_a_smoke_declares_it(self):
        """#217/7472482699: without a smoke the unit stays out of the plan; the change that declares one brings it in."""
        self.assertNotIn('nodejs22', {leg['unit'] for leg in rcb.plan(self.root, 'push', [])['include']})
        self.assertEqual(rcb.plan(self.root, 'pull_request', ['pipeline/frameworks/nodejs22.yaml'])['include'], [])
        write(self.root, {'tools/smoke/nodejs22/units': 'nodejs22\n'})
        legs = rcb.plan(self.root, 'push', [])['include']
        self.assertEqual([(leg['unit'], leg['family']) for leg in legs if leg['unit'] == 'nodejs22'],
                         [('nodejs22', 'nodejs'), ('nodejs22', 'nodejs')])
        self.assertEqual({leg['unit'] for leg in rcb.plan(self.root, 'pull_request', ['tools/smoke/nodejs22/units'])['include']},
                         {'nodejs22'})
        self.assertEqual({leg['unit'] for leg in rcb.plan(self.root, 'pull_request', ['pipeline/frameworks/nodejs22-dev.yaml'])['include']},
                         {'nodejs22'})

    def test_a_unit_in_use_that_no_smoke_declares_fails_at_its_own_smoke(self):
        leg = self.leg()
        self.assertIsNone(leg.facts['smoke_dir'])
        self.assertFailure(rcb.CONTRACT, 'no tools/smoke/*/units declares nodejs22', leg.stage_smoke)
        self.assertEqual(rcb.route_paths(rcb.discover_in_use(self.root)['nodejs22'])[1], ('pipeline/release/nodejs22/', 'tools/smoke/'))

    def test_passing_legs_of_a_unit_in_use_never_reach_the_readers_of_the_alternative_routes(self):
        """Counter-proof of #217/7471787107: route_readiness, which the selector reads, answers NO_EVIDENCE for a unit
        in use even when both of its legs passed in a push run; the summary carries the legs like any other."""
        evidence = Path(self._dir.name) / 'evidence'
        legs = [{'unit': 'nodejs22', 'family': 'nodejs', 'arch': arch, 'runner': spec['runner']} for arch, spec in rcb.ARCHES.items()]
        with contextlib.ExitStack() as stack:
            for name in rcb.STAGES[1:]:
                stack.enter_context(mock.patch.object(rcb.Leg, f'stage_{name}', autospec=True, return_value='ok'))
            for arch in rcb.ARCHES:
                facts = rcb.Leg(self.root, 'nodejs22', arch, Path('/bin/false'), Path(self._dir.name) / 'w',
                                evidence / f'factory-v2-route-ci-leg-nodejs22-{arch}-r7-a2', 'm', 'a', env=dict(ENV)).execute()
                self.assertEqual((facts['result'], facts['in_use'], facts['readiness']['verdict']), ('PASS', True, 'VALIDATED'))
        summary, _ = rcb.summarize(legs, None, {'route-build': {'result': 'success'}}, evidence, ENV)
        self.assertEqual((summary['result'], [row['unit'] for row in summary['legs']]), ('PASS', ['nodejs22', 'nodejs22']))
        folder = evidence / 'factory-v2-route-ci-summary-r7-a2'
        folder.mkdir(parents=True)
        (folder / 'summary.json').write_text(json.dumps(summary))
        found = rcb.route_readiness(evidence, self.root, 'nodejs22', RUN, max_age=None)
        self.assertEqual((found['verdict'], found['validated']), ('NO_EVIDENCE', False))
        self.assertIn('not a route of the D36 job', found['reasons'][0])



class InUseReadinessTests(TreeCase):
    """Cut 2 of #217/7471787107: ``route_readiness(..., in_use=True)`` reads the legs of a route in use bound to the run as it
    binds an alternative route; only route_certification passes it, and with the default a unit in use stays no evidence."""

    def setUp(self):
        super().setUp()
        write(self.root, {'pipeline/release/nodejs22/PINS': f'version 1.26.11\ntarball node.tar.xz {GO_AMD}\n',
                          'tools/smoke/nodejs22/units': 'nodejs22\n'})
        self.evidence = Path(self._dir.name) / 'evidence'

    def build(self, unit, family):
        legs = [{'unit': unit, 'family': family, 'arch': arch, 'runner': spec['runner']} for arch, spec in rcb.ARCHES.items()]
        with contextlib.ExitStack() as stack:
            for name in rcb.STAGES[1:]:
                stack.enter_context(mock.patch.object(rcb.Leg, f'stage_{name}', autospec=True, return_value='ok'))
            for arch in rcb.ARCHES:
                rcb.Leg(self.root, unit, arch, Path('/bin/false'), Path(self._dir.name) / 'w',
                        self.evidence / f'factory-v2-route-ci-leg-{unit}-{arch}-r7-a2', 'm', 'a', env=dict(ENV)).execute()
        summary, _ = rcb.summarize(legs, None, {'route-build': {'result': 'success'}}, self.evidence, ENV)
        folder = self.evidence / 'factory-v2-route-ci-summary-r7-a2'
        folder.mkdir(parents=True, exist_ok=True)
        (folder / 'summary.json').write_text(json.dumps(summary))
        return summary

    def read(self, unit='nodejs22', **kwargs):
        kwargs.setdefault('max_age', None)
        return rcb.route_readiness(self.evidence, self.root, unit, RUN, **kwargs)

    def flip(self, unit, arch, value):
        report = self.evidence / f'factory-v2-route-ci-leg-{unit}-{arch}-r7-a2' / f'route-ci-{unit}-{arch}.json'
        data = json.loads(report.read_text())
        data['in_use'] = value
        report.write_text(json.dumps(data))

    def test_the_legs_of_a_route_in_use_are_read_with_in_use_and_never_by_the_default(self):
        self.assertEqual(self.build('nodejs22', 'nodejs')['result'], 'PASS')
        found = self.read(in_use=True)
        self.assertEqual((found['verdict'], found['validated'], found['reasons']), ('VALIDATED', True, []))
        self.assertEqual((found['evidence']['revision'], set(found['evidence']['legs'])), (ENV['GITHUB_SHA'], set(rcb.ARCHES)))
        self.assertEqual(set(found['evidence']['wolfi']), set(rcb.ARCHES))
        self.assertEqual(found['evidence']['inputs_sha256'], rcb.inputs_digest(self.root, rcb.discover_in_use(self.root)['nodejs22']))
        # the counter-proof of #217/7471787107, now with the legs planned: the default (the selector's) stays no evidence
        for kwargs in ({}, {'in_use': False}):
            with self.subTest(kwargs=kwargs):
                found = self.read(**kwargs)
                self.assertEqual((found['verdict'], found['validated']), ('NO_EVIDENCE', False))
                self.assertIn('nodejs22 is not a route of the D36 job', found['reasons'][0])
        # the same binding as an alternative route: a changed input after the run leaves no evidence
        recipe = self.root / 'pipeline/melange/image-base-nodejs-22.yaml'
        recipe.write_text(recipe.read_text() + '# changed\n')
        self.assertIn('the inputs of the route changed since the run', self.read(in_use=True)['reasons'][0])

    def test_in_use_reads_only_a_route_in_use_with_its_smoke(self):
        self.build('go1-26', 'go')
        self.assertTrue(self.read('go1-26')['validated'])
        found = self.read('go1-26', in_use=True)
        self.assertEqual((found['verdict'], found['validated']), ('NO_EVIDENCE', False))
        self.assertIn('go1-26 is not a route in use of the D36 job', found['reasons'][0])
        (self.root / 'tools/smoke/nodejs22/units').unlink()
        found = self.read(in_use=True)
        self.assertEqual(found['verdict'], 'NO_EVIDENCE')
        self.assertIn('no tools/smoke/*/units declares nodejs22', found['reasons'][0])
        for value in (1, 'true', None):
            with self.subTest(in_use=value):
                self.assertEqual(self.read(in_use=value)['reasons'], ['in_use is True or False'])

    def test_a_report_counts_only_for_the_direction_it_was_asked_for(self):
        self.build('nodejs22', 'nodejs')
        self.build('go1-26', 'go')
        self.flip('nodejs22', 'aarch64', False)
        found = self.read(in_use=True)
        self.assertEqual((found['verdict'], found['validated']), ('NO_EVIDENCE', False))
        self.assertIn('aarch64: the leg compared the other way round', found['reasons'][0])
        self.flip('go1-26', 'x86_64', True)
        found = self.read('go1-26')
        self.assertEqual((found['verdict'], found['validated']), ('NO_EVIDENCE', False))
        self.assertIn('x86_64: the leg compared the other way round', found['reasons'][0])
        # a report written before the routes in use has no in_use: it is an alternative route's, as it was
        self.flip('go1-26', 'x86_64', None)
        report = self.evidence / 'factory-v2-route-ci-leg-go1-26-x86_64-r7-a2' / 'route-ci-go1-26-x86_64.json'
        data = json.loads(report.read_text())
        del data['in_use']
        report.write_text(json.dumps(data))
        self.assertNotIn('other way round', ' '.join(self.read('go1-26')['reasons']))

    def test_a_direction_that_is_not_true_or_false_is_evidence_of_neither(self):
        """#217/7490539779: a leg states its direction as true or false, or not at all (a report from before the routes in use,
        an alternative route's). Any other value states none, so neither reader takes the leg, whichever way it was asked."""
        for unit, family, kwargs, good in (('go1-26', 'go', {}, False), ('nodejs22', 'nodejs', {'in_use': True}, True)):
            self.build(unit, family)  # the summary of the run is this unit's
            self.assertTrue(self.read(unit, **kwargs)['validated'])
            for value in ('true', 'false', 1, 0, 1.0, None, [], {}):
                with self.subTest(value=value, unit=unit):
                    self.flip(unit, 'x86_64', value)
                    found = self.read(unit, **kwargs)
                    self.assertEqual((found['verdict'], found['validated']), ('NO_EVIDENCE', False))
                    self.assertEqual(found['reasons'], [f'x86_64: the leg states no direction (in_use {value!r} is not true or false)'])
                    self.flip(unit, 'x86_64', good)
                    self.assertTrue(self.read(unit, **kwargs)['validated'])
            # the control: the absent field is an alternative route's leg, and only that
            report = self.evidence / f'factory-v2-route-ci-leg-{unit}-x86_64-r7-a2' / f'route-ci-{unit}-x86_64.json'
            data = json.loads(report.read_text())
            del data['in_use']
            report.write_text(json.dumps(data))
            found = self.read(unit, **kwargs)
            if good:
                self.assertEqual(found['reasons'], ['x86_64: the leg compared the other way round (in_use False)'])
            else:
                self.assertEqual((found['verdict'], found['validated'], found['reasons']), ('VALIDATED', True, []))

    def test_only_the_certification_view_passes_in_use(self):
        """#217/7471787107: only route_certification.py passes in_use; the selector, the decision and the self-healing
        planner read route_readiness with the default, so a unit in use never reaches decide as evidence of a switch."""
        callers = {}
        for folder in ('pipeline', 'tools', '.github'):
            for path in sorted((ROOT / folder).rglob('*')):
                if path.suffix not in ('.py', '.yml', '.yaml', '.sh') or not path.is_file() or 'tests' in path.parts:
                    continue
                text = path.read_text(encoding='utf-8', errors='replace')
                if 'route_readiness(' in text and path.name != 'route_ci_build.py':
                    callers[str(path.relative_to(ROOT))] = 'in_use=' in text
        self.assertIn('pipeline/scripts/route_certification.py', callers)
        self.assertIn('pipeline/scripts/self_healing_route_inputs.py', callers)
        self.assertEqual(sorted(name for name, passes in callers.items() if passes), ['pipeline/scripts/route_certification.py'])
        calls = re.findall(r'rcb\.route_readiness\(([^\n]*)\)', (ROOT / 'pipeline/scripts/route_certification.py').read_text())
        self.assertEqual(sorted('in_use=True' in call for call in calls), [False, True])


DB = 'usr/lib/apk/db/installed'
WOLFI_URL = 'https://packages.wolfi.dev/os/x86_64/'


def apk_db(*packages):
    """An installed APK database: one ``(name, version, provides)`` per package."""
    return '\n'.join('\n'.join([f'P:{name}', f'V:{version}'] + ([f'p:{" ".join(provides)}'] if provides else [])) + '\n'
                     for name, version, provides in packages).encode()


def tar_bytes(files, end=True):
    """A tar of ``files``; without ``end``, as the APK tools write the signature of an index: no end-of-archive blocks."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode='w') as archive:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    raw = buffer.getvalue()
    return raw if end else raw[:sum(512 + -(-len(data) // 512) * 512 for data in files.values())]


def openssl(*args, data=None):
    return subprocess.run(['openssl', *args], input=data, capture_output=True, check=True).stdout


def signed_index(versions, key, name='.SIGN.RSA256.wolfi-signing.rsa.pub', algorithm='sha256'):
    """An APKINDEX.tar.gz as Wolfi publishes it: a gzip member with the signature, then the signed one with the index."""
    text = ''.join(f'C:Q1x\nP:{package}\nV:{version}\n\n' for package, version in versions)
    signed = gzip.compress(tar_bytes({'APKINDEX': text.encode(), 'DESCRIPTION': b'wolfi'}), mtime=0)
    signature = openssl('dgst', '-' + algorithm, '-sign', str(key), data=signed)
    return gzip.compress(tar_bytes({name: signature}, end=False), mtime=0) + signed


def apk_body(name, version, url):
    """The lock entry of a package and its body: a control segment and a data segment with the ranges and checksums."""
    control, data = f'{name}-control'.encode(), f'{name}-data'.encode()
    package = {'name': name, 'url': url, 'version': version, 'architecture': 'x86_64',
               'control': {'range': f'bytes=0-{len(control) - 1}',
                           'checksum': 'sha1-' + base64.b64encode(hashlib.sha1(control).digest()).decode()},
               'data': {'range': f'bytes={len(control)}-{len(control) + len(data) - 1}',
                        'checksum': 'sha256-' + base64.b64encode(hashlib.sha256(data).digest()).decode()}}
    return package, control + data


class SupplierTests(TreeCase):
    """Rule 1 of N24-R1 (#217/7869180705): the route package is the one supplier of what the Wolfi package supplied."""
    REFERENCE = [('openjdk-21-jre', '21.0.13-r0', ['cmd:java=21', 'cmd:keytool=21', 'openjdk-21-jre-virt']),
                 ('zlib', '1.3-r0', ['so:libz.so.1=1'])]
    ROUTE = [('image-base-java-21-jre', '21.0.13-r0', ['cmd:java=21', 'cmd:keytool=21']), ('zlib', '1.3-r0', ['so:libz.so.1=1'])]

    def setUp(self):
        super().setUp()
        self.leg = rcb.Leg(self.root, 'java21', 'x86_64', Path('/bin/false'), self.root / 'work', self.root / 'report',
                           'm', 'a', env={})
        self.leg.stage_route()
        self.leg.facts['suppliers'] = {}

    def entry(self, reference=None, route=None, replaced=('openjdk-21-jre',)):
        current = docker_archive(self.root / 'c.tar', 'localhost/route-ci/java21:current', CONFIG, [DB],
                                 {DB: apk_db(*(self.REFERENCE if reference is None else reference))})
        image = docker_archive(self.root / 'r.tar', 'localhost/route-ci/java21:route', CONFIG, [DB],
                               {DB: apk_db(*(self.ROUTE if route is None else route))})
        return {'replaced': list(replaced), 'current': {'tar': current}, 'route': {'tar': image}}

    def test_the_route_package_alone_supplies_the_names_the_wolfi_package_supplied(self):
        self.assertEqual(self.leg.suppliers('java21', self.entry()), [])
        self.assertEqual(self.leg.facts['suppliers']['java21']['openjdk-21-jre'],
                         ['cmd:java', 'cmd:keytool', 'openjdk-21-jre', 'openjdk-21-jre-virt'])

    def test_a_second_supplier_of_a_name_is_a_problem_even_when_it_is_transitive(self):
        route = self.ROUTE + [('java-common', '1-r0', ['cmd:java=1'])]
        problems = self.leg.suppliers('java21', self.entry(route=route))
        self.assertEqual(len(problems), 1)
        self.assertIn('java-common also supplies', problems[0])
        self.assertIn('cmd:java', problems[0])
        # a package that supplies only another name is no supplier
        self.assertEqual(self.leg.suppliers('java21', self.entry(route=self.ROUTE + [('java-common', '1-r0', ['cmd:other=1'])])), [])

    def test_the_wolfi_package_itself_or_a_virtual_it_supplied_in_the_route_image_is_a_problem(self):
        self.assertIn('openjdk-21-jre also supplies',
                      self.leg.suppliers('java21', self.entry(route=self.ROUTE + [('openjdk-21-jre', '1-r0', [])]))[0])
        self.assertIn('other also supplies',
                      self.leg.suppliers('java21', self.entry(route=self.ROUTE + [('other', '1-r0', ['openjdk-21-jre-virt'])]))[0])

    def test_a_reference_without_the_wolfi_package_or_an_image_without_a_database_is_contract(self):
        self.assertIn('has no openjdk-21-jre', self.leg.suppliers('java21', self.entry(reference=[('zlib', '1-r0', [])]))[0])
        entry = self.entry()
        entry['route']['tar'] = docker_archive(self.root / 'n.tar', 'localhost/route-ci/java21:route', CONFIG, ['etc/x'])
        self.assertFailure(rcb.CONTRACT, 'no installed APK database', self.leg.suppliers, 'java21', entry)

    def test_the_stage_stops_on_a_second_supplier_before_any_download(self):
        self.leg.images = {'java21': self.entry(route=self.ROUTE + [('java-common', '1-r0', ['cmd:java=1'])])}
        self.leg.facts['absence'] = {}
        with mock.patch.object(rcb.Leg, 'download') as download:
            self.assertFailure(rcb.CONTRACT, 'java-common also supplies', self.leg.stage_absence)
        download.assert_not_called()


class AbsenceTests(TreeCase):
    """Rule 2 of N24-R1: the image of the route composes again from the authentic index and the bodies of its own lock
    alone, with the same packages and the same files but ``etc/apk/repositories``. apko, openssl and the network are the
    one thing replaced here: the index is really signed and verified, the mirror and the second configuration are real."""
    UNIT, ROUTE_PACKAGE, WOLFI_PACKAGE = 'java21', 'image-base-java-21-jre', 'openjdk-21-jre'
    TREE = {'usr/bin/java': b'java', 'etc/x': b'x'}

    def setUp(self):
        super().setUp()
        self.keys = self.root / 'keys'
        self.keys.mkdir()
        self.key, self.other = self.keys / 'wolfi.pem', self.keys / 'other.pem'
        for key in (self.key, self.other):
            openssl('genrsa', '-out', str(key), '2048')
        public = openssl('rsa', '-in', str(self.key), '-pubout')
        (self.root / 'pipeline/melange/keys').mkdir(parents=True)
        (self.root / 'pipeline/melange/keys/wolfi-signing.rsa.pub').write_bytes(public)
        write(self.root, {
            'pipeline/melange/keys/wolfi-signing-key.json': json.dumps({'expected_sha256': hashlib.sha256(public).hexdigest()}),
            'pipeline/distroless/image-base.yaml': 'contents:\n  repositories:\n    - https://packages.wolfi.dev/os\n'
                                                   '  keyring:\n    - melange/keys/wolfi-signing.rsa.pub\n  packages:\n    - tzdata\n',
            'work/configs/java21.yaml': 'include: distroless/java.yaml\ncontents:\n  packages:\n    - image-base-java-21-jre\n',
            'pipeline/release/nodejs22/PINS': f'version 1.26.11\ntarball node.tar.xz {GO_AMD}\n'})
        self.leg = rcb.Leg(self.root, self.UNIT, 'x86_64', Path('/bin/false'), self.root / 'work', self.root / 'report', 'm', 'a',
                           env=dict(ENV))
        self.leg.stage_route()
        self.served, self.calls, self.second_change, self.second_extra = {}, [], {}, []
        self.versions = [('zlib', '1.3-r0'), ('ca-certificates-bundle', '20240705-r0'), (self.WOLFI_PACKAGE, '21.0.13-r0')]
        self.packages, self.mirror_extra = [], {}
        for name, version in self.versions[:2]:
            package, raw = apk_body(name, version, f'{WOLFI_URL}{name}-{version}.apk')
            self.packages.append(package)
            self.served[package['url']] = raw
        package, _ = apk_body(self.ROUTE_PACKAGE, '21.0.13-r0', f'melange/packages/x86_64/{self.ROUTE_PACKAGE}-21.0.13-r0.apk')
        self.packages.append(package)
        self.tree = dict(self.TREE, **{DB: apk_db((self.ROUTE_PACKAGE, '21.0.13-r0', ['cmd:java=21']), ('zlib', '1.3-r0', [])),
                                       'etc/apk/repositories': b'https://packages.wolfi.dev/os\nmelange/packages\n'})

    def serve_index(self, key=None, versions=None, **kwargs):
        self.served[rcb.WOLFI_INDEX.format(arch='x86_64')] = signed_index(self.versions if versions is None else versions,
                                                                          key or self.key, **kwargs)

    def download(self, url, expected, target):
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(self.served[url])
        return len(self.served[url])

    def image(self, member, variant, config, cwd=None):
        """What apko would write for the second composition: the lock and the image, with the mirror the configuration names."""
        self.calls.append((member, variant, config, cwd))
        repository = re.search(r'^\s+- (/\S+)$', (cwd / 'distroless/image-base.yaml').read_text(), re.MULTILINE).group(1)
        base = self.root / 'work' / 'images' / f'{member}.{variant}'
        base.mkdir(parents=True, exist_ok=True)
        lock = base / 'apko.lock.json'
        packages = [dict(package, url=package['url'].replace(WOLFI_URL, repository + '/x86_64/')) for package in self.packages]
        lock.write_text(json.dumps({'contents': {'packages': packages + self.second_extra}}), encoding='utf-8')
        files = {**self.tree, 'etc/apk/repositories': f'{repository}\nmelange/packages\n'.encode(), **self.second_change}
        tar = docker_archive(base / 'image.tar', f'localhost/route-ci/{member}:{variant}', CONFIG, list(files), files)
        return {'tar': tar, 'lock': lock, 'lock_sha256': 'x', 'packages': {}, 'tag': 't'}

    def run_stage(self, image=None, replaced=None, reference=None):
        member = self.UNIT
        route = docker_archive(self.root / 'route.tar', f'localhost/route-ci/{member}:route', CONFIG, list(self.tree), self.tree)
        current = docker_archive(self.root / 'current.tar', f'localhost/route-ci/{member}:current', CONFIG, [DB], {
            DB: apk_db(*(reference or [(self.WOLFI_PACKAGE, '21.0.13-r0', ['cmd:java=21']), ('zlib', '1.3-r0', [])]))})
        lock = self.root / 'work/first.lock.json'
        lock.write_text(json.dumps({'contents': {'packages': self.packages}}), encoding='utf-8')
        self.leg.images = {member: {'replaced': [self.WOLFI_PACKAGE] if replaced is None else replaced,
                                    'current': {'tar': current}, 'route': {'tar': route, 'lock': lock}}}
        with mock.patch.object(rcb.Leg, 'download', side_effect=self.download), \
                mock.patch.object(rcb.Leg, 'image', side_effect=image or self.image):
            return self.leg.stage_absence()

    def mirror(self):
        return self.root / 'work/absence' / self.UNIT / 'repo/x86_64'

    def test_a_route_that_composes_again_from_the_index_and_its_locked_bodies_alone_passes(self):
        self.serve_index()
        self.assertIn('composes again', self.run_stage())
        self.assertEqual(sorted(path.name for path in self.mirror().iterdir()),
                         ['APKINDEX.tar.gz', 'ca-certificates-bundle-20240705-r0.apk', 'zlib-1.3-r0.apk'])
        facts = self.leg.facts['absence'][self.UNIT]
        self.assertEqual((facts['bodies'], facts['packages'], facts['difference']), (2, 3, ['etc/apk/repositories']))
        # the second configuration names the mirror and no public host; the melange folder of the job is reached through a link
        (member, variant, config, cwd), = self.calls
        self.assertEqual((member, variant), (self.UNIT, 'absence'))
        text = (cwd / 'distroless/image-base.yaml').read_text()
        self.assertNotIn('wolfi.dev', text)
        self.assertIn(str(self.mirror().parent.resolve()), text)
        self.assertEqual((cwd / 'melange').resolve(), (self.root / 'pipeline/melange').resolve())
        self.assertEqual(config, self.root / 'work/configs/java21.yaml')

    def test_the_index_is_verified_with_the_pinned_key_and_the_algorithm_of_its_signature(self):
        self.serve_index(algorithm='sha1', name='.SIGN.RSA.wolfi-signing.rsa.pub')
        self.assertIn('composes again', self.run_stage())

    def test_an_index_signed_by_another_key_or_name_or_an_unpinned_key_is_contract(self):
        self.serve_index(key=self.other)
        self.assertFailure(rcb.CONTRACT, 'absence-index-verify', self.run_stage)
        self.serve_index(name='.SIGN.RSA256.other.rsa.pub')
        self.assertFailure(rcb.CONTRACT, 'not by the pinned Wolfi key', self.run_stage)
        self.serve_index()
        write(self.root, {'pipeline/melange/keys/wolfi-signing-key.json': json.dumps({'expected_sha256': '0' * 64})})
        self.assertFailure(rcb.CONTRACT, 'is not the key', self.run_stage)
        self.assertEqual(self.calls, [])

    def test_an_index_that_is_not_an_index_is_contract(self):
        self.served[rcb.WOLFI_INDEX.format(arch='x86_64')] = b'<html>not found</html>'
        self.assertFailure(rcb.CONTRACT, 'the index cannot be read', self.run_stage)

    def test_the_lock_with_the_public_package_of_the_family_is_contract(self):
        self.serve_index()
        package, raw = apk_body(self.WOLFI_PACKAGE, '21.0.13-r0', f'{WOLFI_URL}{self.WOLFI_PACKAGE}-21.0.13-r0.apk')
        self.packages.append(package)
        self.served[package['url']] = raw
        self.assertFailure(rcb.CONTRACT, f"holds ['{self.WOLFI_PACKAGE}']", self.run_stage)
        self.assertEqual(self.calls, [])

    def test_a_body_that_is_not_the_one_the_lock_names_is_contract(self):
        self.serve_index()
        self.served[self.packages[0]['url']] = b'changed-control' + b'zlib-data'
        self.assertFailure(rcb.CONTRACT, 'segment of the body is not the one the lock names', self.run_stage)

    def test_a_mirror_with_a_file_beyond_the_locked_bodies_is_contract(self):
        self.serve_index()
        self.mirror().mkdir(parents=True)
        (self.mirror() / 'openjdk-21-jre-21.0.13-r0.apk').write_bytes(b'the public body')
        self.assertFailure(rcb.CONTRACT, 'beyond the locked bodies', self.run_stage)
        self.assertEqual(self.calls, [])

    def test_an_index_of_the_mirror_changed_during_the_composition_is_contract(self):
        self.serve_index()

        def altered(*args, **kwargs):
            result = self.image(*args, **kwargs)
            (self.mirror() / 'APKINDEX.tar.gz').write_bytes(b'rewritten')
            return result
        self.assertFailure(rcb.CONTRACT, 'not the authentic one', self.run_stage, altered)

    def test_a_body_apko_asks_for_that_the_mirror_lacks_is_contract_and_a_moved_index_is_infra(self):
        self.serve_index()
        missing = rcb.Failure(rcb.CONTRACT, 'apko-build: exit 1: open zlib-1.4-r0.apk: no such file or directory')
        self.assertFailure(rcb.CONTRACT, 'no such file', self.run_stage, mock.Mock(side_effect=missing))
        self.serve_index(versions=[('zlib', '1.4-r0')] + self.versions[1:])  # the index moved on since the first lock
        self.assertFailure(rcb.INFRA, 'moved on since the first lock', self.run_stage, mock.Mock(side_effect=missing))
        self.serve_index()
        network = rcb.Failure(rcb.INFRA, 'apko-lock: no such host')
        self.assertFailure(rcb.INFRA, 'no such host', self.run_stage, mock.Mock(side_effect=network))

    def test_a_second_lock_with_other_packages_is_contract(self):
        self.serve_index()
        extra, _ = apk_body('public-nodejs', '1-r0', f'{WOLFI_URL}public-nodejs-1-r0.apk')
        self.second_extra = [extra]
        self.assertFailure(rcb.CONTRACT, 'the second lock differs from the first', self.run_stage)
        self.second_extra = []
        self.packages[0] = dict(self.packages[0], data={'range': 'bytes=0-1', 'checksum': 'sha256-other'})
        self.serve_index()
        self.assertFailure(rcb.CONTRACT, 'body is not the one the lock names', self.run_stage)

    def test_the_url_of_the_lock_is_the_one_field_that_may_differ(self):
        self.serve_index()
        self.run_stage()
        first = json.loads((self.root / 'work/first.lock.json').read_text())['contents']['packages']
        second = json.loads((self.root / 'work/images' / f'{self.UNIT}.absence' / 'apko.lock.json').read_text())['contents']['packages']
        self.assertNotEqual([p['url'] for p in first], [p['url'] for p in second])

    def test_an_image_that_differs_in_any_file_but_the_repositories_is_contract(self):
        self.serve_index()
        for label, change in (('a file', {'usr/bin/java': b'other'}), ('a new file', {'usr/bin/other': b'x'}),
                              ('the installed database', {DB: apk_db(('zlib', '1.3-r1', []))})):
            self.second_change = change
            with self.subTest(label):
                self.assertFailure(rcb.CONTRACT, 'composed from the mirror differs in', self.run_stage)
        self.second_change = {}
        self.run_stage()

    def test_an_image_that_did_not_use_the_mirror_is_contract(self):
        self.serve_index()

        def public(*args, **kwargs):
            result = self.image(*args, **kwargs)
            files = dict(self.tree)
            docker_archive(result['tar'], 'localhost/route-ci/x:absence', CONFIG, list(files), files)
            return result
        self.assertFailure(rcb.CONTRACT, 'it did not use the mirror', self.run_stage, public)
        self.second_change = {'etc/apk/repositories': b'https://packages.wolfi.dev/os\nmelange/packages\nlocal\n'}
        self.assertFailure(rcb.CONTRACT, 'does not name the mirror alone', self.run_stage)

    def test_the_includes_must_name_the_wolfi_repository_and_nothing_else_may(self):
        self.serve_index()
        write(self.root, {'pipeline/distroless/image-base.yaml': 'contents:\n  packages:\n    - tzdata\n'})
        self.assertFailure(rcb.CONTRACT, 'do not name the Wolfi repository', self.run_stage)
        write(self.root, {'pipeline/distroless/image-base.yaml': 'contents:\n  repositories:\n    - https://packages.wolfi.dev/os\n'
                                                                 '    - https://packages.wolfi.dev/other\n'})
        self.assertFailure(rcb.CONTRACT, 'names a Wolfi host', self.run_stage)

    def test_a_member_that_replaced_no_package_has_nothing_to_prove(self):
        self.serve_index()
        self.assertIn('0 member(s)', self.run_stage(replaced=[]))
        self.assertEqual(self.calls, [])

    def test_the_mirror_and_the_stage_leave_the_stage_list_and_the_readiness_schema_as_they_are(self):
        self.assertEqual(rcb.STAGES[rcb.STAGES.index('images') + 1], 'absence')
        self.assertEqual([name for name, _ in rcb.GROUPS], ['build', 'provenance', 'compatibility'])
        stages = [{'name': name, 'result': 'PASS'} for name in rcb.STAGES]
        self.assertEqual(rcb.readiness({'stages': stages, 'result': 'PASS', 'class': None}, {}, {})['build'], 'PASS')
        failed = [dict(stage, result='FAIL') if stage['name'] == 'absence' else stage for stage in stages]
        self.assertEqual(rcb.readiness({'stages': failed, 'result': 'FAIL', 'class': 'CONTRACT'}, {}, {})['build'], 'FAIL')


class InUseAbsenceTests(AbsenceTests):
    """The same two rules for a unit in use (``nodejs22``): the route image is the framework as it is, and the reference is
    the image of the Wolfi packages."""
    UNIT, ROUTE_PACKAGE, WOLFI_PACKAGE = 'nodejs22', 'image-base-nodejs-22', 'nodejs-22'

    def setUp(self):
        super().setUp()
        self.leg.stage_route()
        self.assertTrue(self.leg.in_use)

    def test_a_route_that_composes_again_from_the_index_and_its_locked_bodies_alone_passes(self):
        self.serve_index()
        self.run_stage()
        (member, variant, config, cwd), = self.calls
        self.assertEqual(config, self.root / 'pipeline/frameworks/nodejs22.yaml')

    def test_the_second_supplier_of_a_name_in_the_image_in_use_is_contract(self):
        self.serve_index()
        self.tree[DB] = apk_db((self.ROUTE_PACKAGE, '1-r0', ['cmd:node=22']), ('zlib', '1.3-r0', []), ('node-shim', '1-r0', ['cmd:node=1']))
        self.assertFailure(rcb.CONTRACT, 'node-shim also supplies',
                           self.run_stage, None, None, [(self.WOLFI_PACKAGE, '1-r0', ['cmd:node=22']), ('zlib', '1.3-r0', [])])


if __name__ == '__main__':
    unittest.main()
