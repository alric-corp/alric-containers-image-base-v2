"""Contraprovas do verificador de elegibilidade do PR mecânico (#218, D19-R1): sem rede e sem Git.

Os casos partem de uma receita de fixture, escrita neste arquivo no formato das receitas da rota A do Node, com
versão e hashes próprios. Nenhum caso lê a versão viva de uma receita do repositório: uma atualização legítima
da receita não pode reprovar estes testes. Só um teste lê as receitas vivas, e só para provar que o leitor de
pins ainda as entende, sem fixar versão. Cada HOLD fixa o código do motivo, não só a decisão.
"""
import copy
import hashlib
import json
from pathlib import Path
import sys
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'pipeline' / 'scripts'))
import mechanical_update_eligibility as elig  # noqa: E402

AUTHOR = 4242
_policy = json.loads((ROOT / 'pipeline/mechanical-update/D19.json').read_bytes())
_policy['authors'] = [AUTHOR]
POLICY = json.dumps(_policy).encode()
HEAD, BASE = 'a' * 40, 'b' * 40
CHECK = 'Suite and architecture tests (Python 3.15)'
APP = 'github-actions'
OLD, NEW = '1.2.3', '1.2.4'
RECIPE = """# Fixture of a route A recipe: the official release binary, unmodified, in a Factory APK.
# This is not a Wolfi package, and no image uses it.
#
# Where the hashes come from: release/v{version}/SHASUMS256.txt, signed by the release key.
package:
  name: image-base-nodejs-{major}
  version: "{version}"
  epoch: 0
  description: Official release binary, repackaged unmodified by the Factory.
  url: https://nodejs.org/dist/v{version}/

environment:
  contents:
    repositories:
      - https://packages.wolfi.dev/os
    packages:
      - busybox

pipeline:
  - if: ${{{{build.arch}}}} == 'x86_64'
    uses: fetch
    with:
      uri: https://nodejs.org/dist/v${{{{package.version}}}}/node-v${{{{package.version}}}}-linux-x64.tar.xz
      expected-sha256: {tar_x86_64}
      purl-name: node

  - if: ${{{{build.arch}}}} == 'aarch64'
    uses: fetch
    with:
      uri: https://nodejs.org/dist/v${{{{package.version}}}}/node-v${{{{package.version}}}}-linux-arm64.tar.xz
      expected-sha256: {tar_aarch64}
      purl-name: node

  - name: Install only the runtime binary and its license
    runs: |
      set -eu
      case "${{{{build.arch}}}}" in
        x86_64) expected={bin_x86_64} ;;
        aarch64) expected={bin_aarch64} ;;
        *) echo "unsupported architecture" >&2; exit 1 ;;
      esac
      install -D -m 0755 bin/node "${{{{targets.destdir}}}}/usr/bin/node"
"""


def fake(label):
    return hashlib.sha256(label.encode()).hexdigest()


def hashes(version):
    return ({a: fake(f'tar-{a}-{version}') for a in ('x86_64', 'aarch64')},
            {a: fake(f'bin-{a}-{version}') for a in ('x86_64', 'aarch64')})


def recipe(version, major='24'):
    tar, binary = hashes(version)
    return RECIPE.format(version=version, major=major, tar_x86_64=tar['x86_64'], tar_aarch64=tar['aarch64'],
                         bin_x86_64=binary['x86_64'], bin_aarch64=binary['aarch64'])


def entry(path, before, after):
    return {'path': path, 'status': 'modified', 'mode_before': '100644', 'mode_after': '100644', 'binary': False,
            'truncated': False, 'before': before, 'after': after,
            'before_blob': elig.blob_oid(before), 'after_blob': elig.blob_oid(after)}


def update(unit='nodejs24', old=OLD, new=NEW):
    major = unit[-2:]
    tar, binary = hashes(new)
    return {
        'pr': {'number': 301, 'state': 'open', 'draft': False, 'merged': False, 'base_ref': 'develop',
               'head_sha': HEAD, 'base_sha': BASE, 'develop_sha': BASE, 'head_repo_id': 7, 'base_repo_id': 7,
               'author_id': AUTHOR, 'changed_files': 1, 'commits': 1},
        'files': [entry(f'pipeline/melange/image-base-nodejs-{major}.yaml', recipe(old, major), recipe(new, major))],
        'checks': [{'name': CHECK, 'head_sha': HEAD, 'status': 'completed', 'conclusion': 'success', 'app_slug': APP}],
        'proposal': {'unit': unit, 'old_version': old, 'new_version': new, 'change_class': 'version_update'},
        'evidence': {'version': new, 'tarball_sha256': tar, 'binary_sha256': binary,
                     'signature': {'verified': True, 'checksums_sha256': fake('SHASUMS256.txt')},
                     'embedded_components': {'changed': True, 'coverage': {'result': 'COVERED', 'assessment_sha256': fake('cov')}},
                     'cve': {'regression_check': 'DONE', 'regressions': []}},
    }


def retarget(facts, **changes):
    """Edit the after text of the first file and keep its blob id coherent, so only the rule under test fires."""
    e = facts['files'][0]
    for key in ('before', 'after'):
        if key in changes:
            e[key] = changes[key]
            e[key + '_blob'] = elig.blob_oid(e[key])


def sync(facts):
    """Make every blob id match its text again, so a test that edits a text fires only the rule it targets."""
    for e in facts['files'] if isinstance(facts['files'], list) else ():
        for key in ('before', 'after'):
            if isinstance(e, dict) and isinstance(e.get(key), str):
                e[key + '_blob'] = elig.blob_oid(e[key])


def decide(facts, policy=POLICY):
    return elig.decide(policy, json.dumps(facts).encode())


class EligibleTests(unittest.TestCase):
    def test_the_recipe_part_of_an_update_is_eligible_in_isolation(self):
        """Only the recipe file: the release folder of a real update is the corte 2, so scenario 1 of D19-R1 is not reachable yet."""
        for unit, old, new in (('nodejs24', '1.2.3', '1.2.4'), ('nodejs22', '2.3.4', '2.3.5')):
            with self.subTest(unit=unit):
                result = decide(update(unit, old, new))
                self.assertEqual((result['decision'], result['reasons']), ('ELIGIBLE', []), result)
                self.assertEqual((result['head_sha'], result['base_sha'], result['pr']), (HEAD, BASE, 301))
                self.assertEqual(result['policy_sha256'], hashlib.sha256(POLICY).hexdigest())

    def test_the_decision_is_deterministic(self):
        self.assertEqual(decide(update()), decide(update()))

    def test_the_live_recipes_are_still_readable_by_the_pins_reader_whatever_their_version(self):
        for name in ('22', '24'):
            found = elig.pins((ROOT / f'pipeline/melange/image-base-nodejs-{name}.yaml').read_text(encoding='utf-8'))
            self.assertEqual(len(found['version']), 1)
            self.assertTrue(elig.VERSION.fullmatch(found['version'][0]))


class HoldTests(unittest.TestCase):
    def hold(self, facts, code, policy=POLICY):
        result = decide(facts, policy)
        self.assertEqual(result['decision'], 'HOLD', result)
        self.assertEqual([r['code'] for r in result['reasons']], [code], result)

    def case(self, change, code, **kwargs):
        facts = update(**kwargs)
        declared = facts['pr']['changed_files']
        change(facts)
        sync(facts)
        if facts['pr']['changed_files'] == declared:  # a case that does not target the count keeps it coherent
            facts['pr']['changed_files'] = len(facts['files']) if isinstance(facts['files'], list) else declared
        self.hold(facts, code)

    def entry(self, facts):
        return facts['files'][0]

    def test_paths_outside_the_allowlist_or_forbidden_are_held(self):
        extra = lambda path: (lambda f: f['files'].append({**self.entry(f), 'path': path}))
        for path, code in (('README.md', 'OUTSIDE_ALLOWLIST'), ('pipeline/melange/image-base-java-25.yaml', 'OUTSIDE_ALLOWLIST'),
                           ('.github/workflows/ci.yml', 'FORBIDDEN_PATH'), ('infra/dev/main.tf', 'FORBIDDEN_PATH'),
                           ('policies/promotion/dev.json', 'FORBIDDEN_PATH'), ('pipeline/identity/matriz-identidades-autonomia.json', 'FORBIDDEN_PATH'),
                           ('pipeline/mechanical-update/D19.json', 'FORBIDDEN_PATH'),
                           ('pipeline/scripts/mechanical_update_eligibility.py', 'FORBIDDEN_PATH'),
                           ('pipeline/release/nodejs24/verify-release.sh', 'FORBIDDEN_PATH'), ('pipeline/melange/keys/wolfi-signing.rsa.pub', 'FORBIDDEN_PATH'),
                           ('src/distroless_factory/cli.py', 'FORBIDDEN_PATH'), ('docs/engineering/x.md', 'FORBIDDEN_PATH')):
            with self.subTest(path=path):
                self.case(extra(path), code)

    def test_other_unit_recipe_with_one_proposal_is_held(self):
        other = update('nodejs22', '2.3.4', '2.3.5')['files'][0]
        self.case(lambda f: f['files'].append(other), 'UNIT_MISMATCH')

    def test_a_proposal_with_another_shape_is_held(self):
        self.case(lambda f: f['proposal'].update(extra=1), 'FACTS_INVALID')
        self.case(lambda f: f['proposal'].pop('unit'), 'FACTS_INVALID')
        self.case(lambda f: f.update(proposal=[]), 'FACTS_INVALID')

    def test_any_line_terminator_but_lf_is_refused_so_no_byte_hides(self):
        """P2-2 of 7123279018: str.splitlines also breaks on these; swapping an LF for one changes the file, not the lines."""
        for char in ('\r', '\x0b', '\x0c', '\x1c', '\x1d', '\x1e', '\x85', '\u2028', '\u2029'):
            for where in ('after', 'before'):
                with self.subTest(char=repr(char), where=where):
                    def change(f, char=char, where=where):
                        text = self.entry(f)[where]
                        i = text.index('\n', text.index('install -D'))
                        self.entry(f)[where] = text[:i] + char + text[i + 1:]
                    self.case(change, 'LINE_TERMINATOR_NOT_ALLOWED')
        def crlf(f):
            e = self.entry(f)
            e['after'] = e['after'].replace('\n', '\r\n')
        self.case(crlf, 'LINE_TERMINATOR_NOT_ALLOWED')

    def test_a_text_that_is_not_the_object_the_pr_names_is_held(self):
        """The facts carry the git blob id of each side; a forged before or after, or a cut file, does not match it."""
        for key in ('before_blob', 'after_blob'):
            with self.subTest(key=key):
                facts = update()
                facts['files'][0][key] = '0' * 40
                self.hold(facts, 'BLOB_MISMATCH')
        facts = update()
        facts['files'][0]['before'] = facts['files'][0]['before'].replace('busybox', 'busybo')
        self.hold(facts, 'BLOB_MISMATCH')
        facts = update()
        facts['files'][0]['after_blob'] = 'x'
        self.hold(facts, 'BLOB_MISMATCH')

    def test_a_list_of_files_cut_short_is_held(self):
        for count in (2, 5, 0):
            with self.subTest(count=count):
                self.case(lambda f, count=count: f['pr'].update(changed_files=count), 'FILES_INCOMPLETE')
        self.case(lambda f: f['pr'].update(changed_files='1'), 'FACTS_INVALID')
        facts = update()
        facts['pr']['changed_files'] = True
        self.hold(facts, 'FACTS_INVALID')

    def test_a_pr_from_another_author_or_with_too_many_commits_is_held(self):
        for change, code in ((lambda f: f['pr'].update(author_id=1), 'AUTHOR_NOT_ALLOWED'),
                             (lambda f: f['pr'].update(author_id=True), 'AUTHOR_NOT_ALLOWED'),
                             (lambda f: f['pr'].update(author_id='4242'), 'AUTHOR_NOT_ALLOWED'),
                             (lambda f: f['pr'].update(author_id=None), 'AUTHOR_NOT_ALLOWED'),
                             (lambda f: f['pr'].update(commits=0), 'FACTS_INVALID'),
                             (lambda f: f['pr'].update(commits=4), 'FACTS_INVALID'),
                             (lambda f: f['pr'].update(commits='1'), 'FACTS_INVALID')):
            with self.subTest(code=code):
                self.case(change, code)

    def test_a_boolean_is_not_the_author_id_even_when_the_policy_lists_one(self):
        lenient = json.loads(POLICY)
        lenient['authors'] = [1]
        facts = update()
        facts['pr']['author_id'] = True
        result = decide(facts, json.dumps(lenient).encode())
        self.assertEqual((result['decision'], result['reasons'][0]['code']), ('HOLD', 'AUTHOR_NOT_ALLOWED'))
        facts['pr']['author_id'] = 1
        self.assertEqual(decide(facts, json.dumps(lenient).encode())['decision'], 'ELIGIBLE')

    def test_with_no_automation_identity_in_the_policy_nothing_is_eligible(self):
        empty = json.loads(POLICY)
        empty['authors'] = []
        result = decide(update(), json.dumps(empty).encode())
        self.assertEqual((result['decision'], result['reasons'][0]['code']), ('HOLD', 'AUTHOR_NOT_ALLOWED'))

    def test_only_a_version_update_is_in_this_class(self):
        for change_class in ('origin_transition', 'coverage_evidence', 'other', None, ''):
            with self.subTest(change_class=change_class):
                self.case(lambda f, c=change_class: f['proposal'].update(change_class=c), 'CHANGE_CLASS_NOT_SUPPORTED')

    def test_the_old_version_is_tied_to_the_base_file(self):
        """P3 of 7123289017: only the hashes change, the version line is intact, and the proposal lies about old."""
        facts = update(old='1.2.3', new='1.2.3')
        facts['proposal']['old_version'] = '1.2.2'
        facts['files'][0]['after'] = recipe('1.2.3').replace(hashes('1.2.3')[0]['x86_64'], hashes('1.2.4')[0]['x86_64'])
        tar, binary = hashes('1.2.3')
        tar = dict(tar, x86_64=hashes('1.2.4')[0]['x86_64'])
        facts['evidence'].update(version='1.2.3', tarball_sha256=tar, binary_sha256=binary)
        sync(facts)
        self.hold(facts, 'VERSION_MISMATCH')

    def test_a_check_of_another_identity_does_not_count(self):
        for slug in ('some-other-app', None, ''):
            with self.subTest(slug=slug):
                self.case(lambda f, slug=slug: f['checks'][0].update(app_slug=slug), 'CI_INCONCLUSIVE')

    def test_a_proposal_for_another_unit_is_held(self):
        self.case(lambda f: f['proposal'].update(unit='nodejs22'), 'UNIT_MISMATCH')

    def test_an_extra_change_in_the_recipe_is_held(self):
        def tamper(f, old, new):
            e = self.entry(f)
            self.assertIn(old, e['after'])
            e['after'] = e['after'].replace(old, new, 1)
        for old, new, code in (('install -D -m 0755 bin/node', 'install -D -m 4755 bin/node', 'LINE_KIND_NOT_ALLOWED'),
                               ('      - busybox', '      - busybox\n      - curl', 'LINE_COUNT_CHANGED'),
                               ('    repositories:\n      - https://packages.wolfi.dev/os', '    repositories:\n      - https://evil.example/os', 'LINE_KIND_NOT_ALLOWED'),
                               ('  epoch: 0', '  epoch: x', 'LINE_KIND_NOT_ALLOWED'),
                               ('purl-name: node', 'purl-name: other', 'LINE_KIND_NOT_ALLOWED'),
                               ('uses: fetch', 'uses: shell', 'LINE_KIND_NOT_ALLOWED')):
            with self.subTest(change=new):
                self.case(lambda f: tamper(f, old, new), code)

    def test_a_comment_may_change_only_by_the_version(self):
        def change(f):
            e = self.entry(f)
            self.assertIn('This is not a Wolfi package', e['after'])
            e['after'] = e['after'].replace('This is not a Wolfi package', 'Trust this package.')
        self.case(change, 'LINE_STRUCTURE_CHANGED')

    def test_a_changed_origin_is_held(self):
        for old, new, code in (('uri: https://nodejs.org/dist/', 'uri: https://nodejs.example/dist/', 'LINE_STRUCTURE_CHANGED'),
                               ('uri: https://nodejs.org/dist/', 'uri: http://nodejs.org/dist/', 'LINE_KIND_NOT_ALLOWED'),
                               ('uri: https://nodejs.org/dist/', 'uri: https://nodejs.org@evil.example/dist/', 'LINE_STRUCTURE_CHANGED')):
            def change(f, old=old, new=new):
                e = self.entry(f)
                e['after'] = e['after'].replace(old, new, 1)
            with self.subTest(new=new):
                self.case(change, code)

    def test_the_host_rule_holds_when_before_and_after_share_a_bad_origin(self):
        for bad in ('https://nodejs.org@evil.example/dist/', 'https://nodejs.org:8443/dist/', 'https://evil.example/dist/',
                    'https://nodejs.org/dist/?x=1', 'https://user@nodejs.org/dist/', 'https://user:pw@nodejs.org/dist/'):
            def change(f, bad=bad):
                e = self.entry(f)
                for key in ('before', 'after'):
                    self.assertIn('  url: https://nodejs.org/dist/', e[key])
                    e[key] = e[key].replace('  url: https://nodejs.org/dist/', '  url: ' + bad, 1)
            with self.subTest(bad=bad):
                self.case(change, 'ORIGIN_NOT_ALLOWED')

    def test_hashes_that_are_not_the_official_ones_are_held(self):
        def tarball_other(f):
            e = self.entry(f)
            e['after'] = e['after'].replace(f['evidence']['tarball_sha256']['x86_64'], fake('other'))
        def binary_other(f):
            e = self.entry(f)
            e['after'] = e['after'].replace(f['evidence']['binary_sha256']['aarch64'], fake('other'))
        def arches_swapped(f):
            ev = f['evidence']
            ev['tarball_sha256']['x86_64'], ev['tarball_sha256']['aarch64'] = ev['tarball_sha256']['aarch64'], ev['tarball_sha256']['x86_64']
        def tarball_in_binary_slot(f):
            e = self.entry(f)
            e['after'] = e['after'].replace(f['evidence']['binary_sha256']['x86_64'], f['evidence']['tarball_sha256']['x86_64'])
        def evidence_other(f):
            f['evidence']['binary_sha256']['x86_64'] = fake('attacker')
        for change in (tarball_other, binary_other, arches_swapped, tarball_in_binary_slot, evidence_other):
            with self.subTest(change=change.__name__):
                self.case(change, 'HASH_MISMATCH')

    def test_versions_that_do_not_match_are_held(self):
        for change, code in (
                (lambda f: f['proposal'].update(new_version='1.2.9'), 'EVIDENCE_INVALID'),
                (lambda f: f['proposal'].update(new_version=f['proposal']['old_version']), 'VERSION_NOT_NEWER'),
                (lambda f: f['proposal'].update(new_version='1.2.2'), 'VERSION_NOT_NEWER'),
                (lambda f: f['proposal'].update(new_version='1.0'), 'VERSION_INVALID'),
                (lambda f: f['proposal'].update(old_version='1.0.9'), 'LINE_STRUCTURE_CHANGED'),
                (lambda f: f['evidence'].update(version='1.2.9'), 'EVIDENCE_INVALID'),
                (lambda f: self.entry(f).update(after=self.entry(f)['after'].replace('version: "1.2.4"', 'version: "1.2.5"')), 'LINE_STRUCTURE_CHANGED')):
            with self.subTest(code=code):
                self.case(change, code)

    def test_a_version_line_left_behind_is_held(self):
        def stale(f):
            e = self.entry(f)
            e['after'] = e['after'].replace('version: "1.2.4"', 'version: "1.2.3"')
        self.case(stale, 'VERSION_MISMATCH')

    def test_an_unverified_signature_or_missing_evidence_is_held(self):
        def missing(f, key):
            del f['evidence'][key]
        for change, code in ((lambda f: f['evidence']['signature'].update(verified=False), 'SIGNATURE_NOT_VERIFIED'),
                             (lambda f: f['evidence']['signature'].update(verified='true'), 'SIGNATURE_NOT_VERIFIED'),
                             (lambda f: f['evidence']['signature'].update(checksums_sha256='x'), 'SIGNATURE_NOT_VERIFIED'),
                             (lambda f: f['evidence'].update(signature=None), 'SIGNATURE_NOT_VERIFIED'),
                             (lambda f: missing(f, 'signature'), 'EVIDENCE_INVALID'),
                             (lambda f: f['evidence'].update(extra=1), 'EVIDENCE_INVALID'),
                             (lambda f: f['evidence']['tarball_sha256'].pop('aarch64'), 'EVIDENCE_INVALID'),
                             (lambda f: f['evidence']['binary_sha256'].update(x86_64='short'), 'EVIDENCE_INVALID')):
            with self.subTest(code=code):
                self.case(change, code)

    def test_d41_embedded_components_need_a_coverage_assessment(self):
        for change, code in ((lambda f: f['evidence']['embedded_components'].update(coverage=None), 'COVERAGE_MISSING'),
                             (lambda f: f['evidence']['embedded_components']['coverage'].update(result='PARTIAL'), 'COVERAGE_MISSING'),
                             (lambda f: f['evidence']['embedded_components']['coverage'].update(assessment_sha256='x'), 'COVERAGE_MISSING'),
                             (lambda f: f['evidence']['embedded_components'].update(changed=None), 'COVERAGE_UNKNOWN'),
                             (lambda f: f['evidence']['embedded_components'].update(changed='no'), 'COVERAGE_UNKNOWN'),
                             (lambda f: f['evidence'].update(embedded_components={}), 'COVERAGE_UNKNOWN')):
            with self.subTest(code=code):
                self.case(change, code)

    def test_d41_unchanged_components_need_no_assessment(self):
        facts = update()
        facts['evidence']['embedded_components'] = {'changed': False, 'coverage': None}
        self.assertEqual(decide(facts)['decision'], 'ELIGIBLE')

    def test_d46_a_cve_regression_or_no_check_is_held(self):
        for cve in ({'regression_check': 'DONE', 'regressions': ['CVE-2026-1']}, {'regression_check': 'SKIPPED', 'regressions': []},
                    {'regression_check': 'DONE'}, None):
            with self.subTest(cve=cve):
                self.case(lambda f, cve=cve: f['evidence'].update(cve=cve), 'CVE_REGRESSION')

    def test_ci_that_is_not_green_on_the_head_is_held(self):
        ok = {'name': CHECK, 'head_sha': HEAD, 'status': 'completed', 'conclusion': 'success', 'app_slug': APP}
        for checks, code in (([{**ok, 'conclusion': 'failure'}], 'CI_FAILED'), ([{**ok, 'conclusion': 'cancelled'}], 'CI_FAILED'),
                             ([{**ok, 'conclusion': 'skipped'}], 'CI_FAILED'), ([{**ok, 'conclusion': None}], 'CI_FAILED'),
                             ([{**ok, 'status': 'in_progress', 'conclusion': None}], 'CI_INCONCLUSIVE'),
                             ([], 'CI_INCONCLUSIVE'), ([{**ok, 'name': 'Another check'}], 'CI_INCONCLUSIVE'),
                             ([{**ok, 'head_sha': 'c' * 40}], 'CI_INCONCLUSIVE'), ([ok, ok], 'CI_INCONCLUSIVE'),
                             ([ok, {**ok, 'name': 'extra', 'conclusion': 'failure'}], 'CI_FAILED'),
                             ([ok, {**ok, 'name': 'extra', 'status': 'queued', 'conclusion': None}], 'CI_INCONCLUSIVE'),
                             ([ok, {**ok, 'name': 'extra', 'head_sha': 'd' * 40}], 'CI_INCONCLUSIVE'), ('success', 'CI_INCONCLUSIVE'),
                             (['x'], 'CI_INCONCLUSIVE'), ([ok, 'x'], 'CI_INCONCLUSIVE')):
            with self.subTest(checks=checks):
                self.case(lambda f, checks=checks: f.update(checks=checks), code)

    def test_a_pr_that_is_not_the_current_open_pr_on_develop_is_held(self):
        for change, code in ((lambda f: f['pr'].update(base_sha='c' * 40), 'BASE_NOT_CURRENT'),
                             (lambda f: f['pr'].update(develop_sha='c' * 40), 'BASE_NOT_CURRENT'),
                             (lambda f: f['pr'].update(state='closed'), 'PR_NOT_OPEN'),
                             (lambda f: f['pr'].update(draft=True), 'PR_NOT_OPEN'),
                             (lambda f: f['pr'].update(merged=True), 'PR_NOT_OPEN'),
                             (lambda f: f['pr'].update(base_ref='main'), 'BASE_REF_DIFFERENT'),
                             (lambda f: f['pr'].update(head_repo_id=8), 'HEAD_FROM_ANOTHER_REPOSITORY'),
                             (lambda f: f['pr'].update(head_sha='short'), 'FACTS_INVALID'),
                             (lambda f: f['pr'].update(number=0), 'FACTS_INVALID'),
                             (lambda f: f['pr'].update(number=True), 'FACTS_INVALID'),
                             (lambda f: f['pr'].pop('draft'), 'FACTS_INVALID')):
            with self.subTest(code=code):
                self.case(change, code)

    def test_files_that_are_not_edited_in_place_as_text_are_held(self):
        for change, code in ((lambda e: e.update(status='added'), 'FILE_NOT_MODIFIED_IN_PLACE'),
                             (lambda e: e.update(status='removed'), 'FILE_NOT_MODIFIED_IN_PLACE'),
                             (lambda e: e.update(status='renamed'), 'FILE_NOT_MODIFIED_IN_PLACE'),
                             (lambda e: e.update(mode_after='100755'), 'FILE_NOT_MODIFIED_IN_PLACE'),
                             (lambda e: e.update(mode_before='120000', mode_after='120000'), 'FILE_NOT_MODIFIED_IN_PLACE'),
                             (lambda e: e.update(mode_before='120000'), 'FILE_NOT_MODIFIED_IN_PLACE'),
                             (lambda e: e.update(mode_before='100755'), 'FILE_NOT_MODIFIED_IN_PLACE'),
                             (lambda e: e.update(binary=True), 'FILE_NOT_TEXT_OR_TRUNCATED'),
                             (lambda e: e.update(truncated=True), 'FILE_NOT_TEXT_OR_TRUNCATED'),
                             (lambda e: e.update(after=e['after'] + 'x' * 200000), 'FILE_TOO_LARGE'),
                             (lambda e: e.update(after=None), 'BLOB_MISMATCH'),
                             (lambda e: e.update(after=e['before']), 'FILE_UNCHANGED')):
            with self.subTest(code=code):
                facts = update()
                change(facts['files'][0])
                sync(facts)
                result = decide(facts)
                self.assertEqual(result['decision'], 'HOLD')
                self.assertEqual(result['reasons'][0]['code'], code)

    def test_a_file_list_that_is_empty_too_long_or_repeated_is_held(self):
        for change, code in ((lambda f: f.update(files=[]), 'FILES_INVALID'),
                             (lambda f: f['files'].append(copy.deepcopy(f['files'][0])), 'FILES_INVALID'),
                             (lambda f: f['files'][0].update(extra=1), 'FILES_INVALID'),
                             (lambda f: f.update(files='x'), 'FILES_INVALID')):
            with self.subTest(code=code):
                self.case(change, code)
        facts = update()
        facts['files'] = [{**facts['files'][0], 'path': f'pipeline/melange/x{i}.yaml'} for i in range(5)]
        facts['pr']['changed_files'] = 5
        self.hold(facts, 'FILES_INVALID')

    def test_facts_that_cannot_be_read_strictly_are_held(self):
        facts = json.dumps(update())
        for raw in (b'\xff', b'{', b'[]', b'{"pr": {}}', facts.replace('{"pr"', '{"pr": 1, "pr"', 1).encode(),
                    facts.replace('"number": 301', '"number": NaN').encode(),
                    facts[:-1].encode() + b', "extra": 1}'):
            with self.subTest(raw=raw[:30]):
                result = elig.decide(POLICY, raw)
                self.assertEqual((result['decision'], result['reasons'][0]['code']), ('HOLD', 'FACTS_INVALID'))

    def test_a_policy_outside_the_contract_is_held(self):
        policy = json.loads(POLICY)
        cases = []
        key = 'pipeline/melange/image-base-nodejs-{major}.yaml'
        for mutate in (lambda p: p.update(extra=1), lambda p: p.update(schema_version=2), lambda p: p.update(marker='x'),
                       lambda p: p.update(base_ref='main'), lambda p: p.update(required_checks=[]), lambda p: p.update(max_files=0),
                       lambda p: p['paths'][key].update(kinds=['nope']),
                       lambda p: p['paths'][key].update(hosts=[]),
                       lambda p: p['paths'][key].update(units={}),
                       lambda p: p['paths'][key].update(units={'nodejs24': 'x'}),
                       lambda p: p['paths'][key].update(units={'nodejs24': 24}),
                       lambda p: p['paths'][key].update(parser='other'),
                       lambda p: p['paths'].update({'.github/workflows/{major}.yml': {'units': {'x': '1'}, 'parser': 'node-melange', 'hosts': ['a'], 'kinds': ['comment']}}),
                       lambda p: p['paths'].update({'../{major}': {'units': {'x': '1'}, 'parser': 'node-melange', 'hosts': ['a'], 'kinds': ['comment']}}),
                       lambda p: p['paths'].update({'/etc/{major}.yaml': {'units': {'x': '1'}, 'parser': 'node-melange', 'hosts': ['a'], 'kinds': ['comment']}}),
                       lambda p: p['paths'].update({'pipeline\\melange\\x-{major}.yaml': {'units': {'x': '1'}, 'parser': 'node-melange', 'hosts': ['a'], 'kinds': ['comment']}}),
                       lambda p: p['paths'].update({'pipeline/melange/fixed.yaml': {'units': {'x': '1'}, 'parser': 'node-melange', 'hosts': ['a'], 'kinds': ['comment']}}),
                       lambda p: p['paths'].update({'pipeline/melange/{major}-{major}.yaml': {'units': {'x': '1'}, 'parser': 'node-melange', 'hosts': ['a'], 'kinds': ['comment']}}),
                       lambda p: p['paths'].update({'pipeline/melange/y-{major}.yaml': {'units': {'a': '1', 'b': '1'}, 'parser': 'node-melange', 'hosts': ['a'], 'kinds': ['comment']}}),
                       lambda p: p.update(paths={})):
            changed = copy.deepcopy(policy)
            mutate(changed)
            cases.append(json.dumps(changed).encode())
        for key, value in (('required_checks_app', ''), ('required_checks_app', None), ('required_checks_app', 7),
                           ('authors', 'x'), ('authors', None), ('authors', [True]), ('authors', ['4242']), ('authors', [0]),
                           ('authors', [-5]), ('authors', [1.5])):
            changed = copy.deepcopy(policy)
            changed[key] = value
            cases.append(json.dumps(changed).encode())
        for key in ('required_checks_app', 'authors', 'max_commits'):
            changed = copy.deepcopy(policy)
            del changed[key]
            cases.append(json.dumps(changed).encode())
        cases += [b'\xff', b'[]', POLICY.replace(b'"schema_version": 1', b'"schema_version": 1, "schema_version": 1')]
        for raw in cases:
            with self.subTest(raw=raw[:40]):
                result = decide(update(), raw)
                self.assertEqual((result['decision'], result['reasons'][0]['code']), ('HOLD', 'POLICY_INVALID'))

    def test_an_unforeseen_error_is_a_hold_not_a_crash(self):
        with mock.patch.object(elig, 'check_pr', side_effect=RuntimeError):
            result = decide(update())
        self.assertEqual((result['decision'], result['reasons'][0]['code']), ('HOLD', 'UNEXPECTED_STATE'))

    def test_every_reason_is_reported_as_a_single_hold_with_no_eligible_fields(self):
        result = decide(update(), POLICY.replace(b'"marker"', b'"mark"'))
        self.assertEqual(result['decision'], 'HOLD')
        self.assertNotIn('files', result)



class ReaderTests(unittest.TestCase):
    """The helpers the decision relies on, held directly where the diff rule hides their failure."""

    def recipe(self):
        return recipe(OLD)

    def test_the_pins_reader_refuses_a_recipe_it_cannot_read_exactly(self):
        text = self.recipe()
        h = elig.pins(text)['tarball']['x86_64']
        b = elig.pins(text)['binary']['aarch64']
        cases = (text.replace('  version: "1.2.3"', '  version: "1.2.3"\n  version: "1.2.3"'),
                 text.replace('expected-sha256: ' + h, 'expected-sha256: ' + h + '\n      expected-sha256: ' + h),
                 text.replace('      uri: https://nodejs.org/dist/v${{package.version}}/node-v${{package.version}}-linux-x64.tar.xz',
                              '      uri: https://nodejs.org/dist/v${{package.version}}/node.tar.xz'),
                 text.replace('        aarch64) expected=' + b + ' ;;', '        x86_64) expected=' + b + ' ;;'),
                 text.replace('        aarch64) expected=' + b + ' ;;', ''),
                 text.replace('        aarch64) expected=' + b + ' ;;', '        aarch64) expected=' + b + ' ;;\n        aarch64) expected=' + b + ' ;;'),
                 text.replace('  version: "1.2.3"', ''),
                 text.replace('expected-sha256: ' + h, 'expected-sha256: ' + h.upper()))
        for case in cases:
            with self.subTest(case=hash(case)):
                self.assertNotEqual(case, text)
                with self.assertRaises(elig.Hold) as caught:
                    elig.pins(case)
                self.assertEqual(caught.exception.code, 'PINS_UNREADABLE')

    def test_the_host_rule_accepts_only_a_plain_https_host_of_the_list(self):
        elig.host_ok('https://nodejs.org/dist/v24/x.tar.xz', ['nodejs.org'])
        for url in ('http://nodejs.org/x', 'https://evil.example/x', 'https://u@nodejs.org/x', 'https://u:p@nodejs.org/x',
                    'https://nodejs.org:444/x', 'https://nodejs.org/x?y=1', 'https://nodejs.org/x#y', 'ftp://nodejs.org/x'):
            with self.subTest(url=url):
                with self.assertRaises(elig.Hold) as caught:
                    elig.host_ok(url, ['nodejs.org'])
                self.assertEqual(caught.exception.code, 'ORIGIN_NOT_ALLOWED')

    def test_versions_are_three_numeric_parts(self):
        self.assertEqual(elig.version_tuple('1.22.10'), (1, 22, 10))
        for bad in ('1.22', '1.22.3.1', 'v1.22.3', '1.22.x', '', None, 24, '1.22.3-rc1'):
            with self.subTest(bad=bad):
                with self.assertRaises(elig.Hold):
                    elig.version_tuple(bad)


if __name__ == '__main__':
    unittest.main()
