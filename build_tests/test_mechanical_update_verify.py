"""Contraprovas do job ``verify`` do PR mecânico (#218, corte 2): API e gerador simulados, sem rede e sem Git.

O repositório simulado tem uma base e um head. Uma atualização completa de Node (a receita e os três arquivos da
pasta de release da versão nova) dá ELIGIBLE de ponta a ponta, do JSON do contrato do gerador até a decisão. Cada
variante muda uma coisa e fixa o código do motivo.
"""
import base64
import copy
import hashlib
import io
import json
from contextlib import redirect_stdout
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'pipeline' / 'scripts'))
sys.path.insert(0, str(ROOT / 'build_tests'))
import mechanical_update_eligibility as elig  # noqa: E402
import mechanical_update_merge as merge  # noqa: E402
import mechanical_update_package as package_mod  # noqa: E402
import mechanical_update_verify as verify  # noqa: E402
from test_mechanical_update_contract import contract as contract_fixture  # noqa: E402
from test_mechanical_update_eligibility import APP, AUTHOR, BASE, CHECK, HEAD, NEW, OLD, POLICY, hashes, recipe, release_files  # noqa: E402
from test_mechanical_update_package import ORIGIN_NOW, OriginFixture  # noqa: E402

UNIT, PATH = 'nodejs24', 'pipeline/melange/image-base-nodejs-24.yaml'
WORKFLOW_REF = 'owner/repo/.github/workflows/mechanical-update.yml@refs/heads/develop'


def oid(data):
    return hashlib.sha1(b'blob %d\0' % len(data) + data).hexdigest()


def generator_contract(head_files, version=NEW, unit=UNIT, trust=BASE, apko=False):
    """A v2 contract that matches the files of the head, built from the same fixtures as the other tests."""
    c = contract_fixture(unit, version)
    tar, binary = hashes(version)
    for key, name in (('amd64', 'x86_64'), ('arm64', 'aarch64')):
        c['release_lock']['architectures'][key].update(tarball_sha256=tar[name], binary_sha256=binary[name])
    folder = f'pipeline/release/nodejs{unit[-2:]}/v{version}/'
    recipe_text = head_files[f'pipeline/melange/image-base-nodejs-{unit[-2:]}.yaml'].decode()
    pins_text = head_files[folder + 'PINS'].decode()
    for art in c['artifacts']:
        art['content'] = recipe_text if art['kind'] == 'melange_recipe' else pins_text
        art['sha256'] = hashlib.sha256(art['content'].encode()).hexdigest()
        art['bytes'] = len(art['content'].encode())
    c['artifacts'] = [a for a in c['artifacts'] if a['kind'] != 'apko_config']
    if apko or unit in elig.load_policy(POLICY)['contract']['route_active_units']:
        for suffix in ('.yaml', '-dev.yaml'):
            path = f'pipeline/frameworks/{unit}{suffix}'
            content = head_files[path].decode()
            c['artifacts'].append({'path': path, 'kind': 'apko_config', 'sha256': hashlib.sha256(content.encode()).hexdigest(),
                                   'bytes': len(content.encode()), 'content': content})
    lock = c['release_lock']
    lock.update(melange_yaml_sha256=c['artifacts'][0]['sha256'], pins_sha256=c['artifacts'][1]['sha256'], pins_text=pins_text,
                manifest_sha256=hashlib.sha256(head_files[folder + 'SHASUMS256.txt']).hexdigest(), trust_commit=trust)
    c['trust_commit'] = trust
    return c


class FakeRepo:
    def __init__(self, unit=UNIT):
        self.unit, major = unit, unit[-2:]
        path = f'pipeline/melange/image-base-nodejs-{major}.yaml'
        self.base = {path: recipe(OLD, major).encode(), 'README.md': b'readme\n', f'pipeline/frameworks/{unit}.yaml': b'apko run\n',
                     f'pipeline/frameworks/{unit}-dev.yaml': b'apko dev\n'}
        self.head = {**self.base, path: recipe(NEW, major).encode(), **release_files(unit, NEW)}
        self.modes = {}
        self.head_sha, self.base_sha = HEAD, BASE
        self.develop = BASE
        self.pr = {'number': 301, 'state': 'open', 'draft': False, 'merged': False, 'base_ref': 'develop', 'head_repo_id': 7,
                   'base_repo_id': 7, 'author_id': AUTHOR, 'commits': 1, 'head_ref': f'mechanical/{unit}-{NEW}'}
        self.checks = [{'name': CHECK, 'head_sha': HEAD, 'status': 'completed', 'conclusion': 'success', 'app_slug': APP}]
        self.pull_reads, self.moves = 0, {}
        self.calls = []
        self.types, self.statuses = {}, {}
        self.commit_details = None
        self.candidate_head, self.candidate_files = HEAD, None  # the candidate folder: the head, and the bytes of the head tree

    def files(self, sha):
        return self.head if sha == self.head_sha else self.base


class FakeReadApi:
    def __init__(self, repo):
        self.repo = repo

    def pull_details(self, number):
        r = self.repo
        r.pull_reads += 1
        head = r.moves.get('head') if r.pull_reads > 1 and 'head' in r.moves else r.head_sha
        changed = [p for p in r.head if r.base.get(p) != r.head[p]] + [p for p in r.base if p not in r.head]
        base = r.moves.get('base') if r.pull_reads > 1 and 'base' in r.moves else r.base_sha
        body = {'body': r.moves['body']} if r.pull_reads > 1 and 'body' in r.moves else {}
        return {**r.pr, 'head_sha': head, 'base_sha': base, 'changed_files': len(changed), **body}

    def develop_sha(self):
        return self.repo.moves.get('develop', self.repo.develop) if self.repo.pull_reads > 1 else self.repo.develop

    def pr_files(self, number):
        r = self.repo
        out = [{'path': p, 'status': r.statuses.get(p, 'added' if p not in r.base else 'modified'), 'previous': None} for p in sorted(r.head) if r.base.get(p) != r.head[p]]
        out += [{'path': p, 'status': 'removed', 'previous': None} for p in sorted(r.base) if p not in r.head]
        return out

    def entry(self, commit_sha, path):
        data = self.repo.files(commit_sha).get(path)
        if data is None:
            return None
        return {'mode': self.repo.modes.get((commit_sha, path), '100644'), 'type': self.repo.types.get(path, 'blob'), 'sha': oid(data)}

    def blob(self, sha):
        for files in (self.repo.head, self.repo.base):
            for data in files.values():
                if oid(data) == sha:
                    return data
        raise elig.Hold('API_REFUSED', 'blob')

    def check_runs(self, sha):
        return copy.deepcopy(self.repo.checks)

    def pr_commits(self, number, expected):
        r = self.repo
        paths = sorted(p for p in r.head if r.base.get(p) != r.head[p])
        return [{'sha': r.head_sha, 'author_id': r.pr['author_id'], 'committer_id': r.pr['author_id'], 'message': 'chore: update\n',
                 'parents': 1, 'files': paths}][:expected] if r.commit_details is None else copy.deepcopy(r.commit_details)


def stub_generator(repo, eager=False, **kwargs):
    """The generator output for the head files: computed when it runs, or now (the contract of files before a change)."""
    now = json.dumps(generator_contract(repo.head, **kwargs)).encode() if eager else None
    def run(trusted, candidate, trust_commit, unit, active=False):
        run.calls.append((trusted, candidate, trust_commit, unit, active))
        return now if eager else json.dumps(generator_contract(repo.head, trust=trust_commit, **kwargs)).encode()
    run.calls = []
    return run


def readers(repo):
    files = repo.candidate_files if repo.candidate_files is not None else repo.head
    return (lambda candidate_dir: repo.candidate_head, lambda candidate_dir, path: files.get(path))


def verify_it(repo, generator=None, expected=None):
    head_reader, file_reader = readers(repo)
    return verify.verify(FakeReadApi(repo), 301, POLICY, '/trusted', '/candidate', expected or HEAD, generator or stub_generator(repo), head_reader, file_reader)


class VerifyTests(unittest.TestCase):
    def hold(self, repo, code, generator=None):
        out = verify_it(repo, generator)
        self.assertEqual(out['decision'], 'HOLD', out)
        self.assertEqual(out['reasons'][0]['code'], code, out)

    def test_a_complete_update_is_eligible_from_the_contract_to_the_decision(self):
        repo = FakeRepo()
        gen = stub_generator(repo)
        out = verify_it(repo, gen)
        self.assertEqual((out['decision'], out['reasons']), ('ELIGIBLE', []), out)
        self.assertEqual((out['pr'], out['head_sha'], out['base_sha'], out['unit']), (301, HEAD, BASE, UNIT))
        self.assertEqual((out['old_version'], out['new_version']), (OLD, NEW))
        self.assertEqual(len(out['files']), 4)
        self.assertEqual(gen.calls, [('/trusted', '/candidate', BASE, UNIT, False)])  # the trust commit is the observed base; nodejs24 is not route-active

    def test_the_decision_before_the_run_block_carries_the_policy_hash(self):
        out = json.loads(json.dumps(verify_it(FakeRepo())))
        self.assertEqual(out['policy_sha256'], hashlib.sha256(POLICY).hexdigest())
        self.assertNotIn('run', out)  # the run block is added by the entry point, which knows the run

    def test_the_candidate_folder_must_be_the_head_the_api_showed(self):
        repo = FakeRepo()
        repo.candidate_head = 'c' * 40
        self.hold(repo, 'CANDIDATE_NOT_THE_HEAD')

    def test_the_signature_file_of_the_candidate_folder_must_be_the_one_of_the_head(self):
        """P3-a of 7163371203: the signature is pinned by no hash, so the folder the generator read must equal the head."""
        sig = 'pipeline/release/nodejs24/v1.2.4/SHASUMS256.txt.sig'
        for name, files in (('another bytes', {sig: b'a signature that is not the head one'}), ('missing', {sig: None})):
            with self.subTest(name=name):
                repo = FakeRepo()
                repo.candidate_files = {**repo.head, **files}
                if files[sig] is None:
                    del repo.candidate_files[sig]
                self.hold(repo, 'CANDIDATE_TREE_DIFFERS')

    def test_the_other_release_files_of_the_candidate_folder_must_be_those_of_the_head_too(self):
        for name in ('PINS', 'SHASUMS256.txt'):
            with self.subTest(name=name):
                repo = FakeRepo()
                key = f'pipeline/release/nodejs24/v1.2.4/{name}'
                repo.candidate_files = {**repo.head, key: repo.head[key] + b'x'}
                self.hold(repo, 'CANDIDATE_TREE_DIFFERS')

    def test_the_apko_pair_of_an_active_route_is_checked_against_the_head_and_may_stay_unchanged(self):
        repo = FakeRepo('nodejs22')
        facts = verify.collect(FakeReadApi(repo), 301, elig.load_policy(POLICY), '/t', '/c', stub_generator(repo, apko=True, unit='nodejs22'), *readers(repo))
        self.assertEqual(facts['contract_optional'], ['pipeline/frameworks/nodejs22-dev.yaml', 'pipeline/frameworks/nodejs22.yaml'])
        out = verify_it(repo, stub_generator(repo, apko=True, unit='nodejs22'))
        self.assertEqual((out['decision'], out['reasons']), ('ELIGIBLE', []), out)
        self.assertEqual(len(out['files']), 4)

    def test_an_apko_path_that_is_not_a_regular_file_in_the_head_is_held(self):
        for kind in ('tree', 'commit'):
            with self.subTest(kind=kind):
                repo = FakeRepo('nodejs22')
                gen = stub_generator(repo, eager=True, apko=True, unit='nodejs22')
                repo.types['pipeline/frameworks/nodejs22.yaml'] = kind
                self.hold(repo, 'APKO_NOT_THE_CONTRACT', gen)

    def test_an_apko_config_that_is_not_what_the_contract_generates_is_held(self):
        repo = FakeRepo('nodejs22')
        gen = stub_generator(repo, eager=True, apko=True, unit='nodejs22')
        repo.head['pipeline/frameworks/nodejs22.yaml'] = b'apko run, changed after the contract\n'
        repo.base['pipeline/frameworks/nodejs22.yaml'] = repo.head['pipeline/frameworks/nodejs22.yaml']
        self.hold(repo, 'APKO_NOT_THE_CONTRACT', gen)
        repo = FakeRepo('nodejs22')
        gen = stub_generator(repo, eager=True, apko=True, unit='nodejs22')
        del repo.head['pipeline/frameworks/nodejs22-dev.yaml']
        del repo.base['pipeline/frameworks/nodejs22-dev.yaml']
        self.hold(repo, 'APKO_NOT_THE_CONTRACT', gen)

    def test_an_apko_config_the_pr_changes_must_be_the_one_the_contract_generates(self):
        repo = FakeRepo('nodejs22')
        repo.head['pipeline/frameworks/nodejs22.yaml'] = b'apko run, new\n'
        gen = stub_generator(repo, eager=True, apko=True, unit='nodejs22')
        out = verify_it(repo, gen)
        self.assertEqual((out['decision'], len(out['files'])), ('ELIGIBLE', 5), out)
        repo = FakeRepo('nodejs22')
        gen = stub_generator(repo, eager=True, apko=True, unit='nodejs22')
        repo.head['pipeline/frameworks/nodejs22.yaml'] = b'apko run, changed by the PR only\n'
        self.hold(repo, 'RELEASE_FILE_NOT_THE_CONTRACT', gen)

    def test_the_generator_is_told_the_route_is_active_only_for_a_unit_the_policy_lists(self):
        repo = FakeRepo('nodejs22')
        gen = stub_generator(repo, unit='nodejs22')
        self.assertEqual(verify_it(repo, gen)['decision'], 'ELIGIBLE')
        self.assertEqual(gen.calls, [('/trusted', '/candidate', BASE, 'nodejs22', True)])
        repo = FakeRepo()
        gen = stub_generator(repo)
        verify_it(repo, gen)
        self.assertEqual(gen.calls[0][4], False)

    def test_every_commit_of_the_pr_is_read_and_judged_not_only_the_final_diff(self):
        """A commit added and reverted, a co-author or a merge commit does not show in the net diff."""
        repo = FakeRepo()
        repo.pr['commits'] = 2
        good = {'sha': HEAD, 'author_id': AUTHOR, 'committer_id': AUTHOR, 'message': 'chore: update\n', 'parents': 1,
                'files': [PATH, 'pipeline/release/nodejs24/v1.2.4/PINS']}
        repo.commit_details = [{**good, 'sha': 'd' * 40, 'files': ['.github/workflows/ci.yml']}, good]
        self.hold(repo, 'COMMIT_TOUCHES_OUTSIDE_THE_UPDATE')
        for change, code in (({'message': 'x\n\nCo-authored-by: Y <y@example.invalid>'}, 'COMMIT_HAS_CO_AUTHOR'),
                             ({'author_id': AUTHOR + 1}, 'COMMIT_AUTHOR_NOT_ALLOWED'), ({'parents': 2}, 'COMMIT_NOT_LINEAR')):
            with self.subTest(change=change):
                repo = FakeRepo()
                repo.commit_details = [{**good, **change}]
                self.hold(repo, code)

    def test_a_pr_from_another_branch_than_the_openers_is_a_hold(self):
        repo = FakeRepo()
        repo.pr['head_ref'] = 'feature/hand-made'
        self.hold(repo, 'HEAD_REF_NOT_THE_OPENER')

    def test_the_commits_are_read_before_the_closing_reread_of_the_pr(self):
        """P3: details read after the last re-read were not tied to the head the verification started from."""
        repo = FakeRepo()
        order = []
        read, commits = FakeReadApi.pull_details, FakeReadApi.pr_commits
        FakeReadApi.pull_details = lambda self, number: (order.append('pull'), read(self, number))[1]
        FakeReadApi.pr_commits = lambda self, number, expected: (order.append('commits'), commits(self, number, expected))[1]
        try:
            self.assertEqual(verify_it(repo)['decision'], 'ELIGIBLE')
        finally:
            FakeReadApi.pull_details, FakeReadApi.pr_commits = read, commits
        self.assertEqual(order, ['pull', 'commits', 'pull'])

    def test_commits_of_another_head_are_a_hold(self):
        repo = FakeRepo()
        repo.commit_details = [{'sha': 'd' * 40, 'author_id': AUTHOR, 'committer_id': AUTHOR, 'message': 'x\n', 'parents': 1, 'files': [PATH]}]
        self.hold(repo, 'COMMITS_NOT_THE_HEAD')

    def test_the_commits_come_from_the_api_with_the_count_of_the_pr(self):
        repo = FakeRepo()
        seen = []
        original = FakeReadApi.pr_commits
        FakeReadApi.pr_commits = lambda self, number, expected: (seen.append((number, expected)), original(self, number, expected))[1]
        try:
            self.assertEqual(verify_it(repo)['decision'], 'ELIGIBLE')
        finally:
            FakeReadApi.pr_commits = original
        self.assertEqual(seen, [(301, 1)])

    def test_an_extra_file_in_the_pr_is_held(self):
        repo = FakeRepo()
        repo.head['README.md'] = b'changed\n'
        self.hold(repo, 'OUTSIDE_ALLOWLIST')
        repo = FakeRepo()
        repo.head['pipeline/release/nodejs24/coverage/assessment.json'] = b'{}'
        self.hold(repo, 'FORBIDDEN_PATH')
        repo = FakeRepo()
        repo.head['pipeline/release/nodejs24/keys/PINNED'] = b'x'
        self.hold(repo, 'FORBIDDEN_PATH')

    def test_a_file_the_contract_does_not_name_or_a_missing_one_is_held(self):
        repo = FakeRepo()
        gen = stub_generator(repo, eager=True)
        del repo.head['pipeline/release/nodejs24/v1.2.4/SHASUMS256.txt']
        self.hold(repo, 'FILES_NOT_THE_CONTRACT', gen)

    def test_a_recipe_or_pins_that_differ_from_the_contract_are_held(self):
        repo = FakeRepo()
        gen = stub_generator(repo, eager=True)
        tarball = hashes(NEW)[0]['x86_64'].encode()
        repo.head[PATH] = repo.head[PATH].replace(tarball, hashlib.sha256(b'another tarball').hexdigest().encode())
        self.hold(repo, 'RECIPE_NOT_THE_CONTRACT', gen)  # the contract was produced for the original bytes
        repo = FakeRepo()
        gen = stub_generator(repo, eager=True)
        key = 'pipeline/release/nodejs24/v1.2.4/PINS'
        repo.head[key] = repo.head[key] + b'# added\n'
        self.hold(repo, 'RELEASE_FILE_NOT_THE_CONTRACT', gen)

    def test_a_file_that_is_not_a_regular_file_or_is_removed_is_held(self):
        repo = FakeRepo()
        repo.modes[(HEAD, PATH)] = '100755'
        self.hold(repo, 'FILE_NOT_MODIFIED_IN_PLACE')
        repo = FakeRepo()
        repo.modes[(HEAD, 'pipeline/release/nodejs24/v1.2.4/PINS')] = '120000'
        self.hold(repo, 'FILE_NOT_ADDED_AS_REGULAR')
        repo = FakeRepo()
        del repo.head['README.md']
        self.hold(repo, 'OUTSIDE_ALLOWLIST')  # a removal outside the allowlist is refused by its path first

    def test_a_head_base_or_develop_that_moves_while_verifying_is_held(self):
        for key, value in (('head', 'c' * 40), ('base', 'e' * 40), ('develop', 'd' * 40)):
            with self.subTest(key=key):
                repo = FakeRepo()
                repo.moves[key] = value
                self.hold(repo, 'MOVED_DURING_VERIFICATION')

    def test_a_contract_for_another_base_unit_or_that_is_not_eligible_is_held(self):
        repo = FakeRepo()
        def other_base(trusted, candidate, trust_commit, unit, active=False):
            return json.dumps(generator_contract(repo.head, trust='c' * 40)).encode()
        self.hold(repo, 'TRUST_COMMIT_MISMATCH', other_base)
        def not_eligible(trusted, candidate, trust_commit, unit, active=False):
            c = generator_contract(repo.head, trust=trust_commit)
            c['eligibility'].update(status='HOLD', eligible=False, reason_code='D46_EVIDENCE_ABSENT')
            return json.dumps(c).encode()
        self.hold(repo, 'GENERATOR_NOT_ELIGIBLE', not_eligible)
        def other_unit(trusted, candidate, trust_commit, unit, active=False):
            return json.dumps(generator_contract({**repo.head}, unit='nodejs22', trust=trust_commit)).encode() if False else b'{}'
        self.hold(repo, 'CONTRACT_INVALID', other_unit)

    def test_the_trust_commit_is_the_base_of_the_pr_not_the_develop_head(self):
        repo = FakeRepo()
        repo.develop = 'd' * 40
        gen = stub_generator(repo)
        out = verify_it(repo, gen)
        self.assertEqual((out['decision'], out['reasons'][0]['code']), ('HOLD', 'BASE_NOT_CURRENT'))
        self.assertEqual(gen.calls[0][2], BASE)

    def test_a_contract_of_another_unit_than_the_one_the_pr_changes_is_held(self):
        repo = FakeRepo()
        other = json.dumps(contract_fixture('nodejs22', NEW, )).encode()
        c = json.loads(other)
        c['trust_commit'] = c['release_lock']['trust_commit'] = BASE
        self.hold(repo, 'UNIT_MISMATCH', lambda *a: json.dumps(c).encode())

    def test_a_recipe_the_pr_removes_is_not_a_change_of_the_recipe(self):
        repo = FakeRepo()
        gen = stub_generator(repo, eager=True)
        del repo.head[PATH]
        self.hold(repo, 'RECIPE_NOT_CHANGED', gen)

    def test_a_submodule_or_directory_in_place_of_a_file_is_held(self):
        for kind in ('commit', 'tree'):
            with self.subTest(kind=kind):
                repo = FakeRepo()
                repo.types['pipeline/release/nodejs24/v1.2.4/PINS'] = kind
                self.hold(repo, 'FILE_NOT_ADDED_AS_REGULAR')

    def test_a_rename_copy_or_other_status_is_held_by_its_status(self):
        for status in ('renamed', 'copied', 'changed', 'unchanged'):
            with self.subTest(status=status):
                repo = FakeRepo()
                repo.head['README.md'] = b'changed\n'
                repo.statuses['README.md'] = status
                self.hold(repo, 'OUTSIDE_ALLOWLIST')
        repo = FakeRepo()
        repo.statuses[PATH] = 'renamed'
        self.hold(repo, 'RECIPE_NOT_CHANGED', stub_generator(repo, eager=True))

    def test_a_recipe_that_is_not_utf8_or_is_too_large_is_held_as_not_text(self):
        repo = FakeRepo()
        gen = stub_generator(repo, eager=True)
        repo.head[PATH] = repo.head[PATH] + b'\xff'
        self.hold(repo, 'FILE_NOT_TEXT_OR_TRUNCATED', gen)
        repo = FakeRepo()
        gen = stub_generator(repo, eager=True)
        repo.head[PATH] = repo.head[PATH] + b'# ' + b'x' * 200000 + b'\n'
        self.hold(repo, 'FILE_NOT_TEXT_OR_TRUNCATED', gen)

    def test_a_generator_with_no_output_or_that_times_out_is_held(self):
        repo = FakeRepo()
        self.hold(repo, 'GENERATOR_NO_OUTPUT', lambda *a: (_ for _ in ()).throw(elig.Hold('GENERATOR_NO_OUTPUT', 'exit 1')))
        self.hold(repo, 'GENERATOR_TIMEOUT', lambda *a: (_ for _ in ()).throw(elig.Hold('GENERATOR_TIMEOUT', 'nodejs24')))

    def test_a_pr_that_is_not_the_one_the_policy_accepts_is_held(self):
        for change, code in ((lambda r: r.pr.update(author_id=1), 'AUTHOR_NOT_ALLOWED'), (lambda r: r.pr.update(draft=True), 'PR_NOT_OPEN'),
                             (lambda r: r.pr.update(head_repo_id=8), 'HEAD_FROM_ANOTHER_REPOSITORY'),
                             (lambda r: r.pr.update(base_ref='main'), 'BASE_REF_DIFFERENT'), (lambda r: r.pr.update(commits=9), 'FACTS_INVALID')):
            with self.subTest(code=code):
                repo = FakeRepo()
                change(repo)
                self.hold(repo, code)

    def test_the_checks_are_read_for_the_head_and_must_be_green(self):
        repo = FakeRepo()
        repo.checks[0]['conclusion'] = 'failure'
        self.hold(repo, 'CI_FAILED')
        repo = FakeRepo()
        repo.checks[0]['app_slug'] = 'other-app'
        self.hold(repo, 'CI_INCONCLUSIVE')

    def test_no_recipe_or_two_units_in_the_pr_is_held(self):
        repo = FakeRepo()
        repo.head['pipeline/melange/image-base-nodejs-22.yaml'] = b'x'
        repo.base['pipeline/melange/image-base-nodejs-22.yaml'] = b'y'
        self.hold(repo, 'UNIT_NOT_ONE', lambda *a: b'')
        repo = FakeRepo()
        repo.head[PATH] = repo.base[PATH]
        for k in list(repo.head):
            if k.startswith('pipeline/release/'):
                del repo.head[k]
        self.hold(repo, 'UNIT_NOT_ONE', lambda *a: b'')

    def test_a_head_that_moved_before_the_first_read_is_a_hold_that_names_both_heads_and_never_writes(self):
        moved = 'c' * 40
        repo = FakeRepo()
        api = FakeReadApi(repo)
        writes = []
        api.merge = lambda number, sha: writes.append((number, sha))
        out = verify.verify(api, 301, POLICY, '/trusted', '/candidate', moved, stub_generator(repo), *readers(repo))
        self.assertEqual((out['decision'], out['reasons'][0]['code'], out['expected_head_sha'], out['observed_head_sha']),
                         ('HOLD', 'EXPECTED_HEAD_DIVERGED', moved, HEAD))
        self.assertEqual(writes, [])
        self.assertNotIn('head_sha', out)  # no head is decided

    def test_the_same_head_goes_on_and_the_decision_names_both(self):
        out = verify_it(FakeRepo())
        self.assertEqual((out['decision'], out['head_sha'], out['expected_head_sha'], out['observed_head_sha']), ('ELIGIBLE', HEAD, HEAD, HEAD))

    def test_an_expected_head_that_is_not_a_full_sha_is_refused_before_any_read(self):
        for bad in (None, '', 'abc', HEAD.upper(), HEAD[:-1], HEAD + '0', 'g' * 40):
            with self.subTest(expected=bad):
                repo = FakeRepo()
                api = FakeReadApi(repo)
                api.pull_details = lambda number: self.fail('a read happened')
                out = verify.verify(api, 301, POLICY, '/t', '/c', bad, stub_generator(repo), *readers(repo))
                self.assertEqual((out['decision'], out['reasons'][0]['code'], out['expected_head_sha']), ('HOLD', 'EXPECTED_HEAD_INVALID', None))

    def test_an_unexpected_error_is_a_hold(self):
        repo = FakeRepo()
        api = FakeReadApi(repo)
        api.pr_files = lambda number: (_ for _ in ()).throw(RuntimeError())
        out = verify.verify(api, 301, POLICY, '/t', '/c', HEAD, stub_generator(repo), *readers(repo))
        self.assertEqual((out['decision'], out['reasons'][0]['code']), ('HOLD', 'UNEXPECTED_STATE'))


class CandidateFolderTests(unittest.TestCase):
    """What the verify job reads from the candidate folder: its commit and the bytes of regular files, as data."""

    def runner(self, stdout=b'', returncode=0, error=None):
        def run(argv, **kwargs):
            run.argv = argv
            if error:
                raise error
            return type('P', (), {'stdout': stdout, 'returncode': returncode})()
        return run

    def test_the_head_is_the_full_commit_the_folder_holds(self):
        run = self.runner(HEAD.encode() + b'\n')
        self.assertEqual(verify.candidate_head('/c', runner=run), HEAD)
        self.assertEqual(run.argv, ['git', '-C', '/c', 'rev-parse', 'HEAD'])

    def test_a_folder_that_is_not_a_checkout_or_answers_badly_has_no_head(self):
        for run in (self.runner(b'', 128), self.runner(HEAD.encode(), 1), self.runner(b'not a sha\n'), self.runner(b'ABCDEF' * 7),
                    self.runner(HEAD.upper().encode() + b'\n'), self.runner(b'abc\n'), self.runner(error=OSError()),
                    self.runner(error=subprocess.TimeoutExpired(['git'], 30))):
            with self.subTest(argv=getattr(run, 'argv', None)):
                with self.assertRaises(elig.Hold) as caught:
                    verify.candidate_head('/c', runner=run)
                self.assertEqual(caught.exception.code, 'CANDIDATE_HEAD_UNREADABLE')

    def test_a_file_is_read_only_if_it_is_a_regular_file_never_through_a_symlink(self):
        import os
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / 'a').mkdir()
            (root / 'a' / 'real').write_bytes(b'bytes')
            os.symlink(root / 'a' / 'real', root / 'a' / 'link')
            self.assertEqual(verify.candidate_file(root, 'a/real'), b'bytes')
            self.assertIsNone(verify.candidate_file(root, 'a/link'))
            self.assertIsNone(verify.candidate_file(root, 'a/missing'))
            self.assertIsNone(verify.candidate_file(root, 'a'))


class GeneratorTests(unittest.TestCase):
    """How the generator is run: from the trusted checkout, with no token and no network, never from the candidate."""

    def test_the_generator_runs_from_the_trusted_dir_with_no_credential_in_its_environment(self):
        seen = []
        class Proc:
            stdout, returncode = b'{}', 0
        def runner(argv, **kwargs):
            seen.append((argv, kwargs))
            return Proc()
        import os
        saved = {k: os.environ.get(k) for k in ('GH_TOKEN', 'GITHUB_TOKEN', 'FACTORY_MECHANICAL_UPDATE_PAT')}
        os.environ.update(GH_TOKEN='read-token', GITHUB_TOKEN='job-token', FACTORY_MECHANICAL_UPDATE_PAT='pat')
        try:
            verify.run_generator('/trusted', '/candidate', BASE, UNIT, runner=runner)
        finally:
            for k, v in saved.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v
        argv, kwargs = seen[0]
        self.assertEqual(argv[1:], ['-B', '-m', 'pipeline.recipe_generator.cli', '--repo-root', '/candidate', '--trust-git-dir',
                                    '/trusted/.git', '--trust-commit', BASE, '--unit', UNIT, '--format', 'contract-json'])
        self.assertEqual(kwargs['cwd'], '/trusted')
        self.assertEqual(kwargs['env']['PYTHONPATH'], '/trusted')
        self.assertFalse(any(k in kwargs['env'] for k in ('GH_TOKEN', 'GITHUB_TOKEN', 'FACTORY_MECHANICAL_UPDATE_PAT')))
        self.assertEqual((kwargs['timeout'], kwargs['check']), (300, False))

    def test_the_route_flag_is_passed_to_the_generator_only_when_active(self):
        seen = []
        class Proc:
            stdout, returncode = b'{}', 0
        def runner(argv, **kwargs):
            seen.append(argv)
            return Proc()
        verify.run_generator('/t', '/c', BASE, 'nodejs22', True, runner=runner)
        verify.run_generator('/t', '/c', BASE, 'nodejs24', False, runner=runner)
        verify.run_generator('/t', '/c', BASE, 'nodejs24', runner=runner)
        self.assertEqual(['--route-active' in argv for argv in seen], [True, False, False])
        self.assertEqual(seen[0][-1], '--route-active')

    def test_a_generator_timeout_is_a_hold(self):
        def runner(*a, **k):
            raise subprocess.TimeoutExpired(['x'], 300)
        with self.assertRaises(elig.Hold) as caught:
            verify.run_generator('/t', '/c', BASE, UNIT, runner=runner)
        self.assertEqual(caught.exception.code, 'GENERATOR_TIMEOUT')

    def test_a_missing_output_is_a_hold(self):
        class Proc:
            stdout, returncode = b'', 3
        with self.assertRaises(elig.Hold) as caught:
            verify.run_generator('/t', '/c', BASE, UNIT, runner=lambda *a, **k: Proc())
        self.assertEqual(caught.exception.code, 'GENERATOR_NO_OUTPUT')


class Proc:
    def __init__(self, value):
        self.stdout, self.stderr, self.returncode = json.dumps(value).encode(), b'', 0


class Runner:
    def __init__(self, *values):
        self.values, self.calls = list(values), []

    def __call__(self, argv, **kwargs):
        self.calls.append((argv, kwargs))
        return Proc(self.values.pop(0))


class ReadApiTests(unittest.TestCase):
    def api(self, *values):
        runner = Runner(*values)
        return verify.ReadApi('owner/repo', 'read-token', runner=runner), runner

    def test_the_pull_request_is_mapped_from_the_api_fields_that_decide(self):
        data = {'number': 301, 'state': 'open', 'draft': False, 'merged': False, 'base': {'ref': 'develop', 'sha': BASE, 'repo': {'id': 7}},
                'head': {'sha': HEAD, 'ref': 'mechanical/u-1.0.0', 'repo': {'id': 9}}, 'user': {'id': 4242}, 'changed_files': 7, 'commits': 2,
                'body': 'the body'}
        api, runner = self.api(data)
        self.assertEqual(api.pull_details(301), {'number': 301, 'state': 'open', 'draft': False, 'merged': False, 'base_ref': 'develop',
                                                 'head_sha': HEAD, 'base_sha': BASE, 'head_repo_id': 9, 'base_repo_id': 7, 'head_ref': 'mechanical/u-1.0.0',
                                                 'author_id': 4242, 'changed_files': 7, 'commits': 2, 'body': 'the body'})
        self.assertEqual(runner.calls[0][0][5:7], ['GET', 'repos/owner/repo/pulls/301'])
        data['draft'], data['head'], data['user'] = True, {'sha': HEAD, 'ref': 'x', 'repo': None}, None
        api, _ = self.api(data)
        got = api.pull_details(301)
        self.assertEqual((got['draft'], got['head_repo_id'], got['author_id']), (True, None, None))

    def test_the_commits_of_a_pr_are_read_one_by_one_with_their_files(self):
        listed = [{'sha': 'c' * 40}, {'sha': 'd' * 40}]
        one = {'sha': 'c' * 40, 'author': {'id': 4242}, 'committer': {'id': 4242}, 'commit': {'message': 'chore\n'},
               'parents': [{'sha': BASE}], 'files': [{'filename': 'a'}, {'filename': 'b'}]}
        two = {'sha': 'd' * 40, 'author': None, 'committer': {'id': 19864447}, 'commit': {'message': 'x\n\nCo-authored-by: Y <y@x>'},
               'parents': [{'sha': BASE}, {'sha': 'e' * 40}], 'files': []}
        api, runner = self.api(listed, one, two)
        got = api.pr_commits(301, 2)
        self.assertEqual(got[0], {'sha': 'c' * 40, 'author_id': 4242, 'committer_id': 4242, 'message': 'chore\n', 'parents': 1, 'files': ['a', 'b']})
        self.assertEqual((got[1]['author_id'], got[1]['committer_id'], got[1]['parents']), (None, 19864447, 2))
        self.assertEqual([c[0][6] for c in runner.calls], ['repos/owner/repo/pulls/301/commits?per_page=100&page=1',
                                                            f'repos/owner/repo/commits/{"c" * 40}', f'repos/owner/repo/commits/{"d" * 40}'])
        api, _ = self.api(listed)
        with self.assertRaises(elig.Hold) as caught:
            api.pr_commits(301, 3)  # the PR says three commits, the API lists two
        self.assertEqual(caught.exception.code, 'COMMITS_INCOMPLETE')
        api, _ = self.api([{'sha': 'c' * 40}], {**one, 'files': [{'filename': f'f{i}'} for i in range(300)]})
        with self.assertRaises(elig.Hold) as caught:
            api.pr_commits(301, 1)  # a commit that may have more files than the API returns is not read whole
        self.assertEqual(caught.exception.code, 'COMMITS_INCOMPLETE')

    def test_the_files_of_a_pr_are_paged_and_bounded(self):
        page = [{'filename': f'f{i}', 'status': 'modified'} for i in range(100)]
        api, runner = self.api(page, [{'filename': 'last', 'status': 'added', 'previous_filename': 'old'}])
        files = api.pr_files(301)
        self.assertEqual((len(files), files[-1]), (101, {'path': 'last', 'status': 'added', 'previous': 'old'}))
        self.assertEqual([c[0][6] for c in runner.calls], ['repos/owner/repo/pulls/301/files?per_page=100&page=1',
                                                            'repos/owner/repo/pulls/301/files?per_page=100&page=2'])
        api, runner = self.api(*[page] * 9)
        with self.assertRaises(elig.Hold) as caught:
            api.pr_files(301)
        self.assertEqual((caught.exception.code, len(runner.calls)), ('FILES_INCOMPLETE', 5))

    def test_an_entry_is_found_by_walking_the_trees_of_the_commit(self):
        api, runner = self.api({'tree': {'sha': '1' * 40}},
                               {'tree': [{'path': 'pipeline', 'mode': '040000', 'type': 'tree', 'sha': '2' * 40}]},
                               {'tree': [{'path': 'x.yaml', 'mode': '100755', 'type': 'blob', 'sha': 'b' * 40}]})
        self.assertEqual(api.entry(HEAD, 'pipeline/x.yaml'), {'mode': '100755', 'type': 'blob', 'sha': 'b' * 40})
        self.assertEqual([c[0][6] for c in runner.calls], [f'repos/owner/repo/git/commits/{HEAD}', 'repos/owner/repo/git/trees/' + '1' * 40,
                                                            'repos/owner/repo/git/trees/' + '2' * 40])

    def test_an_absent_path_or_a_file_in_the_middle_is_none_and_a_truncated_tree_is_a_hold(self):
        api, _ = self.api({'tree': {'sha': '1' * 40}}, {'tree': []})
        self.assertIsNone(api.entry(HEAD, 'a/b'))
        api, _ = self.api({'tree': {'sha': '1' * 40}}, {'tree': [{'path': 'a', 'mode': '100644', 'type': 'blob', 'sha': 'b' * 40}]})
        self.assertIsNone(api.entry(HEAD, 'a/b'))
        api, _ = self.api({'tree': {'sha': '1' * 40}}, {'tree': [], 'truncated': True})
        with self.assertRaises(elig.Hold) as caught:
            api.entry(HEAD, 'a')
        self.assertEqual(caught.exception.code, 'API_INVALID_RESPONSE')

    def test_a_blob_must_come_as_base64(self):
        api, _ = self.api({'encoding': 'base64', 'content': base64.b64encode(b'bytes').decode()})
        self.assertEqual(api.blob('b' * 40), b'bytes')
        api, _ = self.api({'encoding': 'utf-8', 'content': 'bytes'})
        with self.assertRaises(elig.Hold) as caught:
            api.blob('b' * 40)
        self.assertEqual(caught.exception.code, 'API_INVALID_RESPONSE')

    def test_the_read_api_cannot_merge(self):
        api = verify.ReadApi('owner/repo', 'read-token', runner=lambda *a, **k: None)
        with self.assertRaises(elig.Hold) as caught:
            api.merge(301, HEAD)
        self.assertEqual(caught.exception.code, 'READ_ONLY_API')


class MainTests(unittest.TestCase):
    def run_main(self, repo, generator=None, environ=None, trusted=BASE):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        (root / 'policy.json').write_bytes(POLICY)
        seen = []
        def factory(repository, token):
            seen.append((repository, token))
            return FakeReadApi(repo)
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            code = verify.main(['--repository', 'owner/repo', '--pr', '301', '--trusted-dir', '/t', '--candidate-dir', '/c',
                                '--policy', str(root / 'policy.json'), '--out-dir', str(root / 'out'), '--run-id', '4242',
                                '--run-attempt', '1', '--workflow-ref', WORKFLOW_REF, '--trusted-sha', trusted, '--expected-head-sha', HEAD],
                               environ=environ or {'GH_TOKEN': 'read-token'}, api_factory=factory, generator=generator or stub_generator(repo),
                               head_reader=readers(repo)[0], file_reader=readers(repo)[1])
        return code, root, seen, json.loads(buffer.getvalue())

    def test_the_outputs_are_the_decision_and_the_sha_the_merge_job_checks(self):
        code, root, seen, printed = self.run_main(FakeRepo())
        self.assertEqual((code, printed['decision']), (0, 'ELIGIBLE'))
        decision = json.loads((root / 'out/decision.json').read_text())
        digest = (root / 'out/decision.sha256').read_text().strip()
        self.assertEqual(digest, merge.decision_sha256(decision))
        self.assertEqual(seen, [('owner/repo', 'read-token')])
        self.assertEqual(decision['run'], {'repository': 'owner/repo', 'run_id': '4242', 'run_attempt': '1', 'workflow_ref': WORKFLOW_REF,
                                           'trusted_sha': BASE})
        self.assertEqual(decision['trust_binding'], {'gate': 'TRUST_BINDING', 'satisfied_by': 'mechanical-update-verify',
                                                     'trust_commit': BASE, 'base_sha': BASE})
        merge.validate_decision(decision)  # the shape the merge job accepts

    def test_code_that_is_not_the_decided_base_never_yields_an_eligible_decision(self):
        code, root, _, printed = self.run_main(FakeRepo(), trusted='c' * 40)
        self.assertEqual((code, printed['decision'], printed['reasons'][0]['code']), (2, 'HOLD', 'TRUSTED_CODE_IS_NOT_THE_BASE'))
        self.assertNotIn('run', printed)

    def test_a_hold_decision_records_no_trust_binding_and_no_run(self):
        repo = FakeRepo()
        repo.head['README.md'] = b'changed\n'
        code, root, _, printed = self.run_main(repo)
        self.assertNotIn('trust_binding', printed)
        self.assertNotIn('run', printed)

    def test_a_hold_is_written_too_and_has_a_nonzero_exit(self):
        repo = FakeRepo()
        repo.head['README.md'] = b'changed\n'
        code, root, _, printed = self.run_main(repo)
        self.assertEqual((code, printed['decision']), (2, 'HOLD'))
        self.assertEqual(json.loads((root / 'out/decision.json').read_text())['decision'], 'HOLD')

    def test_a_missing_read_token_is_a_hold_not_a_crash(self):
        def factory(repository, token):
            raise elig.Hold('CREDENTIAL_ABSENT', 'x')
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / 'policy.json').write_bytes(POLICY)
            buffer = io.StringIO()
            with redirect_stdout(buffer):
                code = verify.main(['--repository', 'o/r', '--pr', '1', '--trusted-dir', '/t', '--candidate-dir', '/c',
                                    '--policy', str(Path(tmp) / 'policy.json'), '--out-dir', str(Path(tmp) / 'o'), '--run-id', '1',
                                    '--run-attempt', '1', '--workflow-ref', 'w', '--trusted-sha', BASE],
                                   environ={}, api_factory=factory)
            self.assertEqual(code, 2)
            self.assertEqual(json.loads(buffer.getvalue())['reasons'][0]['code'], 'CREDENTIAL_ABSENT')


class OriginVerifyTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.fixture = OriginFixture(directory.name)
        self.replay = self.enterContext(self.fixture.replay())
        self.package = self.fixture.build()
        self.repo = FakeRepo(self.fixture.unit)
        self.repo.base_sha = self.repo.develop = self.fixture.base
        self.repo.base = dict(self.fixture.before)
        self.repo.head = {item['path']: base64.b64decode(item['content_b64']) for item in self.package['files']}
        self.api = FakeReadApi(self.repo)
        self.replay.reset_mock()

    def check(self, package=None, digest=None):
        package = self.package if package is None else package
        return verify.verify_origin_transition(
            self.api, 301, self.fixture.policy, self.fixture.root, HEAD, package=package,
            expected_package_sha256=package_mod.package_sha256(package) if digest is None else digest,
            github=self.fixture.github, now=ORIGIN_NOW,
        )

    def assertHeld(self, decision, code, *, prepared=False):
        self.assertEqual((decision['decision'], decision['origin_prepared'], decision['reasons'][0]['code']),
                         ('HOLD', prepared, code), decision)

    def test_matching_git_objects_and_replayed_evidence_prepare_only(self):
        result = self.check()
        self.assertHeld(result, 'CHANGE_CLASS_NOT_SUPPORTED', prepared=True)
        self.assertEqual(result['package_sha256'], package_mod.package_sha256(self.package))
        self.assertEqual(result['files'], sorted(self.fixture.before))
        self.replay.assert_called_once()
        self.assertEqual(self.repo.pull_reads, 2)

    def test_an_attacker_rehashing_a_changed_d36_pin_cannot_get_a_prepared_result(self):
        tampered = copy.deepcopy(self.package)
        tampered['d36']['artifacts'][1]['digest'] = 'sha256:' + '0' * 64
        self.assertHeld(self.check(tampered), 'ORIGIN_PACKAGE_NOT_REPRODUCED')

    def test_rehashed_d36_attempt_with_a_different_json_type_is_held(self):
        for attempt in (True, 1.0):
            with self.subTest(attempt=attempt):
                tampered = copy.deepcopy(self.package)
                tampered['d36']['attempt'] = attempt
                result = self.check(tampered)
                self.assertHeld(result, 'ORIGIN_PACKAGE_NOT_REPRODUCED')
                self.assertNotIn('package_sha256', result)

    def test_a_package_hash_that_disagrees_with_the_consumer_pin_is_held_before_replay(self):
        self.assertHeld(self.check(digest='d' * 64), 'PACKAGE_TAMPERED')
        self.replay.assert_not_called()

    def test_extra_missing_and_forged_diff_paths_are_held(self):
        head = dict(self.repo.head)
        for changed, code in (
            (dict(head, **{'README.md': b'out of scope\n'}), 'ORIGIN_PR_DIFF_DIVERGED'),
            (dict(head, **{self.fixture.dev: self.repo.base[self.fixture.dev]}), 'ORIGIN_PR_DIFF_DIVERGED'),
            (dict(head, **{self.fixture.dev: b'# substituted bytes\n'}), 'ORIGIN_PAIR_BYTES_DIVERGED'),
        ):
            with self.subTest(code=code):
                self.repo.head = changed
                self.assertHeld(self.check(), code)

    def test_wrong_blob_id_and_non_regular_file_fail_closed(self):
        self.repo.modes[(HEAD, self.fixture.dev)] = '120000'
        self.assertHeld(self.check(), 'ORIGIN_FILE_NOT_REGULAR')
        self.repo.modes.clear()
        with mock.patch.object(self.api, 'blob', return_value=b'bytes from another Git object'):
            self.assertHeld(self.check(), 'ORIGIN_BLOB_DIVERGED')

    def test_pr_and_base_movements_are_held(self):
        self.repo.moves['head'] = 'd' * 40
        self.assertHeld(self.check(), 'MOVED_DURING_VERIFICATION')
        self.repo.moves.clear()
        self.repo.pull_reads = 0
        self.repo.develop = 'd' * 40
        self.assertHeld(self.check(), 'BASE_NOT_CURRENT')


if __name__ == '__main__':
    unittest.main()
