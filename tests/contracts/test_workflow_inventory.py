"""P2-N2 (owner decision D3 of KI-21): the workflows are enumerated against the inventory of CL-09 §10.6.

§10.6 names the workflows with ``id-token: write`` (inventory of 2026-11-08). Five are the managed
writers of the DEV destination, in the concurrency group ``factory-v2-destination-DEV``, and three
conformance workflows are outside it. §10.6 also says that if a managed writer could compete for the
same destination outside this control, the gate blocks until it is corrected. Before this test
nothing enumerated the workflows, so that promise had no check.

The test reads every ``.yml`` and ``.yaml`` file under ``.github/workflows``, also in
subdirectories, which GitHub may not run (counting them can only over-count), and the §10.6 text.
It fails when:

- a workflow of the inventory no longer obtains the token, or one that obtains it is not listed;
- a job that obtains the token in a workflow of the group is not in the group;
- a job that obtains the token in a workflow listed outside the group is in the group;
- a job that obtains the token in a workflow listed as a reader outside the group is in the group, or
  is in no group of its own (#210, D15: a reader outside the group has its own group, never cancelled
  in progress; that it never cancels is held by the contract test of each such workflow);
- a workflow has no top-level ``permissions``, or mentions the token in a form the YAML subset of
  these tests cannot read, or two files have the same name (fail-closed);
- the inventory is not stated exactly once, inside the one §10.6, as lists of names.

How a job obtains the token. GitHub's workflow syntax says the OIDC token "requires ``id-token:
write``", and "If you specify the access for any of these permissions, all of those that are not
specified are set to ``none``". The test counts a job as obtaining the token when its own
``permissions`` or the workflow's grant ``id-token: write`` or ``write-all``. That counts both
levels without relying on how GitHub combines them, so it can only over-count, never miss. Every
workflow must set top-level ``permissions``, because the documentation read does not give the
default access of ``id-token``. Whole-line comments are not read.

A job is in a group when its own ``concurrency`` or the workflow's names it.

The readers outside the group (amendment of 2026-11-19, #210, owner decision D15) read only the
create-once release record and immutable digests, so §10.6 does not serialize them with the writers.
This test checks only where their jobs are; that they read only is held by their own code and tests.

What it does not cover:
- the scopes where the workflows outside the group write (the conformance buckets and repository,
  CL-10 §4.4 and §10): IAM and CL-10, read here only by name;
- a writer that is not a workflow of this commit, such as a local credential or a workflow changed
  on another branch that assumes the same role (§10.6, "Limite");
- the files of any commit other than the one under test.

Standard library only; no network, no AWS, no git.
"""
import re
import shutil
import tempfile
import unittest
from pathlib import Path

from tests.contracts.test_promote_dev_workflow import load

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / '.github' / 'workflows'
CONTRACT = ROOT / 'docs' / 'engineering' / 'contrato-composicao-cli-cl-09.md'
SECTION = re.compile(r'(?ms)^### 10\.6 .*?(?=^### )')
INVENTORY = re.compile(
    r'Inventário dos workflows com `id-token: write` \([0-9]{4}-[0-9]{2}-[0-9]{2}\): '
    r'no grupo `(?P<group>[^`]+)` \(escritores gerenciados do destino\): (?P<inside>[^.]+)\. '
    r'Leitores no grupo \([^)]*\): (?P<readers>[^.]+)\. '
    r'Leitores fora do grupo \([^)]*\): (?P<outside_readers>[^.]+)\. '
    r'\*\*Fora\*\* do grupo: (?P<outside>[^—]+?) — ')
HOM_INVENTORY = re.compile(
    r'\*\*Inventário HOM com `id-token: write` \((planejado|instalado)\):\*\* '
    r'no grupo `([^`]+)`, os workflows ([^.]+)\.')
HOM_TOKEN_JOBS = {'approve-policy-hom': {'approve'}, 'promote-hom': {'copy', 'read-back'},
                  'recover-hom': {'recover', 'read-back'}}
NAMES = re.compile(r'`[a-z0-9][a-z0-9-]*`(?:(?:, | e )`[a-z0-9][a-z0-9-]*`)*')
# The inventory of 2026-11-08 as §10.6 states it; it only guards the reading of the text.
# The readers in the group (only reads, serialized with the writers) since the amendment of
# 2026-11-11 (#124): they are in the group like a writer, and listed apart because they write nothing.
# The amendment of 2026-11-13 (#158) adds health-collect-dev, whose identity can write: it reads
# only by its code and its tests (the guard of AWS operations), not by IAM.
# The amendment of 2026-11-19 (#210, D15) adds the readers outside the group: consumer-smoke-dev.
# The amendment of 2026-11-20 (#219, D20 and D51) adds a writer: approve-policy-dev.
# The retirement of 2026-11-23 (#219, slice 1b-2) takes a writer out: approve-dev, the approval given by a person.
# The decision A3 of 2026-12-06 (#218) adds two workflows outside the group: mechanical-update and
# mechanical-update-open read one secret through the shared role (class S-1) and touch no destination.
STATED = ('factory-v2-destination-DEV',
          ('promote-dev', 'release-register-dev', 'sign-dev', 'build-scan-publish-dev', 'approve-policy-dev'),
          ('ki08-s3-conformance', 'ki10-ecr-conformance', 'ki11-ecr-model-conformance', 'mechanical-update',
           'mechanical-update-open'),
          ('inspect-dev', 'health-collect-dev', 'independent-read-dev', 'cycle-observe-dev', 'verifier-conformance-dev'),
          ('aws-readonly-proof', 'consumer-smoke-dev'))


def contract_inventory(text):
    """(group, inside, outside, readers, outside_readers) as §10.6 states them, each list in the order of
    the text. The inventory must be stated exactly once, inside §10.6, and each list must hold names only.
    ``inside`` are the managed writers and ``readers`` the read-only workflows, both in the group;
    ``outside_readers`` read only and are outside it, each in a group of its own."""
    sections = SECTION.findall(text)
    if len(sections) != 1:
        raise AssertionError(f'CL-09 must have one §10.6, found {len(sections)}')
    found = list(INVENTORY.finditer(text))
    if len(found) != 1 or found[0].group(0) not in sections[0]:
        raise AssertionError(f'§10.6 must state the inventory once, found {len(found)} in the contract')
    lists = []
    for part in ('inside', 'outside', 'readers', 'outside_readers'):
        segment = found[0][part]
        if NAMES.fullmatch(segment) is None:
            raise AssertionError(f'the {part} list of §10.6 is not a list of names: {segment!r}')
        lists.append(re.findall(r'`([^`]+)`', segment))
    return found[0]['group'], lists[0], lists[1], lists[2], lists[3]


def hom_inventory(text):
    """Read the separate HOM destination and its installation status from CL-09 §10.6."""
    sections = SECTION.findall(text)
    found = HOM_INVENTORY.findall(text)
    if len(sections) != 1 or len(found) != 1 or HOM_INVENTORY.findall(sections[0]) != found:
        raise AssertionError('§10.6 must state the HOM inventory once')
    status, group, segment = found[0]
    if not NAMES.fullmatch(segment):
        raise AssertionError('the HOM inventory must list workflow names')
    return status, group, re.findall(r'`([^`]+)`', segment)


def _code(text):
    return '\n'.join(line for line in text.splitlines() if not line.lstrip().startswith('#'))


def _grants(permissions):
    return permissions == 'write-all' or (isinstance(permissions, dict) and permissions.get('id-token') == 'write')


def _group(concurrency):
    return concurrency.get('group') if isinstance(concurrency, dict) else concurrency


def token_jobs(document):
    """{job: the groups it is in} for the jobs that obtain the OIDC token."""
    jobs = {}
    for name, job in document['jobs'].items():
        if _grants(document.get('permissions')) or _grants(job.get('permissions')):
            jobs[name] = {group for group in (_group(document.get('concurrency')), _group(job.get('concurrency')))
                          if group is not None}
    return jobs


def workflow_writers(directory):
    """({workflow: token_jobs}, problems) over the workflow files of the directory."""
    writers, problems, seen = {}, [], {}
    for path in sorted(directory.rglob('*')):
        if path.suffix not in ('.yml', '.yaml') or not path.is_file():
            continue
        name = path.relative_to(directory).as_posix()
        if path.stem in seen:
            problems.append(f'{name}: same workflow name as {seen[path.stem]}')
            continue
        seen[path.stem] = name
        code = _code(path.read_text(encoding='utf-8'))
        if re.search(r'(?m)^permissions:', code) is None:
            problems.append(f'{name}: no top-level permissions, so the token access is not stated')
            continue
        if 'id-token' not in code and 'write-all' not in code:
            continue
        try:
            document = load(path.read_text(encoding='utf-8'))
        except ValueError as error:
            problems.append(f'{name}: names the token, but the YAML subset cannot read it ({error})')
            continue
        jobs = document.get('jobs')
        if not isinstance(jobs, dict) or not all(isinstance(job, dict) for job in jobs.values()):
            problems.append(f'{name}: names the token, but its jobs cannot be read')
            continue
        jobs = token_jobs(document)
        if jobs:
            writers[path.stem] = jobs
    return writers, problems


def inventory_problems(directory, contract_text):
    """Everything that keeps the workflows of the directory from matching the §10.6 inventory."""
    group, writers_listed, outside, readers, outside_readers = contract_inventory(contract_text)
    inside = writers_listed + readers   # both lists are in the group
    writers, problems = workflow_writers(directory)
    status, hom_group, hom_names = hom_inventory(contract_text)
    installed_hom = set(hom_names) if status == 'instalado' else set()
    listed = set(inside) | set(outside) | set(outside_readers) | installed_hom
    problems += [f'{name}: listed in §10.6, but no workflow of that name obtains the token'
                 for name in sorted(listed - set(writers))]
    problems += [f'{name}: obtains the token, but is not listed in §10.6' for name in sorted(set(writers) - listed)]
    for name in sorted(set(writers) & installed_hom):
        if set(writers[name]) != HOM_TOKEN_JOBS.get(name):
            problems.append(f'{name}: jobs that obtain the token differ from the HOM inventory')
        for job, groups in sorted(writers[name].items()):
            if groups != {hom_group}:
                problems.append(f'{name}: job {job} must obtain the token only in the group {hom_group}')
    for name in sorted(set(writers) & set(inside)):
        problems += [f'{name}: job {job} obtains the token outside the group {group}'
                     for job, groups in sorted(writers[name].items()) if group not in groups]
    for name in sorted(set(writers) & set(outside)):
        problems += [f'{name}: job {job} is in the group {group}, but §10.6 lists it outside'
                     for job, groups in sorted(writers[name].items()) if group in groups]
    for name in sorted(set(writers) & set(outside_readers)):
        for job, groups in sorted(writers[name].items()):
            if group in groups:
                problems.append(f'{name}: job {job} is in the group {group}, but §10.6 lists it as a reader outside it')
            elif not groups:
                problems.append(f'{name}: job {job} is a reader outside the group without a group of its own')
    return problems


class ContractInventoryTests(unittest.TestCase):
    def test_the_contract_states_the_inventory_once_in_10_6(self):
        group, *lists = contract_inventory(CONTRACT.read_text(encoding='utf-8'))
        self.assertEqual((group, *map(tuple, lists)), STATED)
        names = [name for names in lists for name in names]
        self.assertEqual(len(names), len(set(names)), 'a workflow is in two lists of §10.6')

    def test_the_contract_names_the_three_hom_workflows_and_their_destination(self):
        text = CONTRACT.read_text(encoding='utf-8')
        _, group, names = hom_inventory(text)
        self.assertEqual(group, 'factory-v2-destination-HOM')
        self.assertEqual(names, ['approve-policy-hom', 'promote-hom', 'recover-hom'])
        sentence = HOM_INVENTORY.search(text).group(0)
        absent = text.replace(sentence, '')
        for broken in (absent, text + sentence, absent + '\n' + sentence):
            with self.subTest(length=len(broken)), self.assertRaises(AssertionError):
                hom_inventory(broken)

    def test_an_inventory_not_stated_once_in_the_one_10_6_is_refused(self):
        text = CONTRACT.read_text(encoding='utf-8')
        sentence = INVENTORY.search(text).group(0)
        heading = re.search(r'(?m)^### 10\.6 .*$', text).group(0)
        variants = (text.replace(sentence, ''), text.replace(sentence, sentence + ' ' + sentence),
                    text.replace(heading, '### 10.6b'), text.replace('`sign-dev`, ', 'sign-dev, '),
                    text.replace(sentence, '').replace(heading, sentence + '\n\n' + heading),
                    text + '\n### 10.6 Outra seção\n\nTexto.\n\n### 10.99 Fim\n')
        for broken in variants:
            with self.subTest(length=len(broken)), self.assertRaises(AssertionError):
                contract_inventory(broken)


class WorkflowInventoryTests(unittest.TestCase):
    """Each case changes a copy of the workflows of this commit and expects only the problems its change
    adds, so a drift of the real files fails test_the_workflows_of_this_commit_match_the_inventory alone."""

    def setUp(self):
        self.contract = CONTRACT.read_text(encoding='utf-8')
        self.fresh()

    def fresh(self):
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        self.copy = Path(holder.name) / 'workflows'
        shutil.copytree(WORKFLOWS, self.copy)
        self.baseline = inventory_problems(self.copy, self.contract)

    def edit(self, name, old, new):
        path = self.copy / name
        text = path.read_text(encoding='utf-8')
        self.assertEqual(text.count(old), 1, (name, old))
        path.write_text(text.replace(old, new), encoding='utf-8')

    def problems(self):
        return [problem for problem in inventory_problems(self.copy, self.contract) if problem not in self.baseline]

    def test_the_workflows_of_this_commit_match_the_inventory(self):
        self.assertEqual(inventory_problems(WORKFLOWS, self.contract), [])
        writers, _ = workflow_writers(WORKFLOWS)
        _, inside, outside, readers, outside_readers = contract_inventory(self.contract)
        status, _, hom_names = hom_inventory(self.contract)
        installed = hom_names if status == 'instalado' else []
        self.assertEqual(sorted(writers), sorted(inside + outside + readers + outside_readers + installed))
        jobs = {job for jobs in writers.values() for job in jobs}
        expected = {'promote-dev', 'register-release', 'sign', 'publish', 'approve-policy-dev', 'conformance',
                    'inspect-dev', 'health-collect-dev', 'independent-read-dev', 'cycle-observe-dev', 'verifier-conformance-dev', 'smoke',
                    'verify', 'readonly-proof', 'merge', 'open'}
        if installed:
            expected.update({'approve', 'copy', 'recover', 'read-back'})
        self.assertEqual(jobs, expected)

    def test_all_hom_templates_serialize_every_oidc_job_on_their_destination(self):
        # Exercise both inventory states with the actual KI-27/28 templates without installing a workflow.
        status, group, names = hom_inventory(self.contract)
        installed = self.contract.replace(f'({status}):** no grupo `{group}`',
                                          f'(instalado):** no grupo `{group}`')
        planned = installed.replace(f'(instalado):** no grupo `{group}`', f'(planejado):** no grupo `{group}`')
        for name in names:
            shutil.copyfile(ROOT / 'pipeline' / 'hom' / (name + '.yml'), self.copy / (name + '.yml'))
        self.assertEqual(inventory_problems(self.copy, installed), [])
        self.assertEqual(inventory_problems(self.copy, planned), [
            f'{name}: obtains the token, but is not listed in §10.6' for name in sorted(names)])
        path = self.copy / 'recover-hom.yml'
        text = path.read_text(encoding='utf-8')
        path.write_text(text.replace('      id-token: write', '      id-token: none', 1), encoding='utf-8')
        self.assertEqual(inventory_problems(self.copy, installed), [
            'recover-hom: jobs that obtain the token differ from the HOM inventory'])
        path.write_text(text, encoding='utf-8')
        self.edit('recover-hom.yml', '  group: ' + group, '  group: factory-v2-destination-DEV')
        self.assertEqual(inventory_problems(self.copy, installed), [
            f'recover-hom: job {job} must obtain the token only in the group {group}' for job in ('read-back', 'recover')])

    def test_a_listed_writer_that_disappears_fails(self):
        (self.copy / 'sign-dev.yml').unlink()
        self.assertEqual(self.problems(),
                         ['sign-dev: listed in §10.6, but no workflow of that name obtains the token'])

    def test_a_listed_writer_that_loses_the_token_fails(self):
        self.edit('ki10-ecr-conformance.yml', '      id-token: write\n', '      id-token: none\n')
        self.assertEqual(self.problems(),
                         ['ki10-ecr-conformance: listed in §10.6, but no workflow of that name obtains the token'])

    def test_an_unlisted_writer_fails(self):
        shutil.copy(self.copy / 'promote-dev.yml', self.copy / 'promote-dev-copy.yml')
        shutil.copy(self.copy / 'ki08-s3-conformance.yml', self.copy / 'other.yaml')
        self.assertEqual(self.problems(), ['other: obtains the token, but is not listed in §10.6',
                                           'promote-dev-copy: obtains the token, but is not listed in §10.6'])

    def test_a_job_of_a_workflow_without_the_token_that_gains_it_fails(self):
        self.edit('build-scan-publish-dev.yml', '    name: Build and scan the unit\n    runs-on: ubuntu-24.04\n'
                  '    timeout-minutes: 30\n    permissions:\n      contents: read\n',
                  '    name: Build and scan the unit\n    runs-on: ubuntu-24.04\n'
                  '    timeout-minutes: 30\n    permissions: write-all\n')
        self.assertEqual(self.problems(),
                         ['build-scan-publish-dev: job build-scan obtains the token outside the group '
                          'factory-v2-destination-DEV'])

    def test_write_all_and_the_top_level_grant_count(self):
        for old, new in (('permissions:\n  contents: read\n', 'permissions: write-all\n'),
                         ('permissions:\n  contents: read\n', 'permissions:\n  contents: read\n  id-token: write\n')):
            with self.subTest(new=new):
                self.fresh()
                self.edit('release-register-dev.yml', old, new)
                self.assertEqual(self.problems(), [])
                self.edit('approve-policy-dev.yml', old, new)
                self.edit('approve-policy-dev.yml', '    concurrency:\n      group: factory-v2-destination-DEV\n', '')
                self.assertEqual(self.problems(),
                                 ['approve-policy-dev: job approve-policy-dev obtains the token outside the group '
                                  'factory-v2-destination-DEV'])

    def test_a_workflow_level_grant_reaches_a_job_that_does_not_ask_for_it(self):
        self.edit('build-scan-publish-dev.yml', 'permissions:\n  contents: read\n', 'permissions: write-all\n')
        self.assertEqual(self.problems(),
                         ['build-scan-publish-dev: job build-scan obtains the token outside the group '
                          'factory-v2-destination-DEV'])

    def test_a_writer_whose_jobs_cannot_be_read_fails_closed(self):
        (self.copy / 'odd.yml').write_text('permissions:\n  id-token: write\njobs:\n  odd: text\n', encoding='utf-8')
        (self.copy / 'bare.yml').write_text('permissions:\n  id-token: write\n', encoding='utf-8')
        self.assertEqual(self.problems(), ['bare.yml: names the token, but its jobs cannot be read',
                                           'odd.yml: names the token, but its jobs cannot be read'])

    def test_a_writer_in_a_subdirectory_counts(self):
        (self.copy / 'nested').mkdir()
        shutil.copy(self.copy / 'promote-dev.yml', self.copy / 'nested' / 'promote-dev-nested.yml')
        shutil.copy(self.copy / 'sign-dev.yml', self.copy / 'nested' / 'sign-dev.yml')
        self.assertEqual(self.problems(), ['sign-dev.yml: same workflow name as nested/sign-dev.yml',
                                           'promote-dev-nested: obtains the token, but is not listed in §10.6'])

    def test_a_writer_of_the_group_that_leaves_it_fails(self):
        self.edit('promote-dev.yml', '      group: factory-v2-destination-DEV\n', '      group: factory-v2-promote\n')
        self.assertEqual(self.problems(),
                         ['promote-dev: job promote-dev obtains the token outside the group '
                          'factory-v2-destination-DEV'])

    def test_a_reader_of_the_group_that_leaves_it_fails(self):
        # #124: the read-only inspect-dev is serialized with the writers; out of the group it fails.
        self.edit('inspect-dev.yml', '      group: factory-v2-destination-DEV\n', '      group: factory-v2-inspect\n')
        self.assertEqual(self.problems(),
                         ['inspect-dev: job inspect-dev obtains the token outside the group '
                          'factory-v2-destination-DEV'])

    def test_the_health_collection_that_leaves_the_group_fails(self):
        # #158: health-collect-dev reads by its code, with an identity that can write; out of the group it fails.
        self.edit('health-collect-dev.yml', '      group: factory-v2-destination-DEV\n', '      group: factory-v2-health\n')
        self.assertEqual(self.problems(),
                         ['health-collect-dev: job health-collect-dev obtains the token outside the group '
                          'factory-v2-destination-DEV'])

    def test_a_workflow_level_group_counts(self):
        self.edit('sign-dev.yml', '    concurrency:\n      group: factory-v2-destination-DEV\n'
                  '      cancel-in-progress: false\n', '')
        self.assertEqual(self.problems(),
                         ['sign-dev: job sign obtains the token outside the group factory-v2-destination-DEV'])
        self.edit('sign-dev.yml', '\njobs:\n', '\nconcurrency: factory-v2-destination-DEV\n\njobs:\n')
        self.assertEqual(self.problems(), [])

    def test_a_writer_listed_outside_that_joins_the_group_fails(self):
        self.edit('ki11-ecr-model-conformance.yml', '      group: factory-v2-ki11-ecr-model-conformance\n',
                  '      group: factory-v2-destination-DEV\n')
        self.assertEqual(self.problems(), ['ki11-ecr-model-conformance: job conformance is in the group '
                                           'factory-v2-destination-DEV, but §10.6 lists it outside'])

    def test_a_reader_outside_the_group_that_joins_it_fails(self):
        # #210, D15: consumer-smoke-dev has a group of its own, outside the destination group.
        self.edit('consumer-smoke-dev.yml', '  group: factory-v2-consumer-smoke-DEV\n', '  group: factory-v2-destination-DEV\n')
        self.assertEqual(self.problems(), ['consumer-smoke-dev: job smoke is in the group factory-v2-destination-DEV, '
                                           'but §10.6 lists it as a reader outside it',
                                           'consumer-smoke-dev: job verify is in the group factory-v2-destination-DEV, '
                                           'but §10.6 lists it as a reader outside it'])

    def test_a_reader_outside_the_group_without_a_group_of_its_own_fails(self):
        self.edit('consumer-smoke-dev.yml', 'concurrency:\n  group: factory-v2-consumer-smoke-DEV\n'
                  '  cancel-in-progress: false\n  queue: max\n', '')
        self.assertEqual(self.problems(), ['consumer-smoke-dev: job smoke is a reader outside the group without a '
                                           'group of its own', 'consumer-smoke-dev: job verify is a reader outside '
                                           'the group without a group of its own'])

    def test_a_job_level_group_of_its_own_also_counts_for_a_reader_outside(self):
        self.edit('consumer-smoke-dev.yml', 'concurrency:\n  group: factory-v2-consumer-smoke-DEV\n'
                  '  cancel-in-progress: false\n  queue: max\n', '')
        self.edit('consumer-smoke-dev.yml', '    runs-on: ${{ matrix.runner }}\n',
                  '    runs-on: ${{ matrix.runner }}\n    concurrency:\n      group: factory-v2-consumer-smoke-DEV\n')
        self.edit('consumer-smoke-dev.yml', '    runs-on: ubuntu-24.04\n    timeout-minutes: 160\n',
                  '    runs-on: ubuntu-24.04\n    timeout-minutes: 160\n    concurrency:\n'
                  '      group: factory-v2-consumer-smoke-DEV\n')
        self.assertEqual(self.problems(), [])

    def test_the_consumer_smoke_unlisted_or_listed_in_the_group_fails(self):
        # Counter-proof 9 of the request of #210: the workflow is in §10.6 as a reader outside the group.
        listed = 'Leitores fora do grupo ('
        sentence = INVENTORY.search(self.contract).group(0)
        self.assertEqual(sentence.count('`consumer-smoke-dev`. **Fora**'), 1)
        unlisted = self.contract.replace('`consumer-smoke-dev`. **Fora**', '`synthetic-reader`. **Fora**', 1)
        self.contract = unlisted
        self.assertEqual(self.problems(), ['synthetic-reader: listed in §10.6, but no workflow of that name obtains '
                                           'the token', 'consumer-smoke-dev: obtains the token, but is not listed in §10.6'])
        self.contract = CONTRACT.read_text(encoding='utf-8').replace(
            '`cycle-observe-dev` e `verifier-conformance-dev`.', '`cycle-observe-dev`, `verifier-conformance-dev` e '
            '`consumer-smoke-dev`.', 1).replace('`consumer-smoke-dev`. **Fora**', '`synthetic-reader`. **Fora**', 1)
        self.assertIn(listed, self.contract)
        self.assertEqual(self.problems(), ['synthetic-reader: listed in §10.6, but no workflow of that name obtains '
                                           'the token', 'consumer-smoke-dev: job smoke obtains the token outside the '
                                           'group factory-v2-destination-DEV', 'consumer-smoke-dev: job verify obtains '
                                           'the token outside the group factory-v2-destination-DEV'])

    def test_a_contract_that_moves_a_workflow_fails_until_the_workflows_follow(self):
        self.contract = self.contract.replace('`sign-dev`, ', '', 1).replace(
            '`ki08-s3-conformance`, ', '`ki08-s3-conformance`, `sign-dev`, ', 1)
        self.assertEqual(self.problems(), ['sign-dev: job sign is in the group factory-v2-destination-DEV, '
                                           'but §10.6 lists it outside'])

    def test_a_workflow_without_top_level_permissions_fails(self):
        self.edit('ci.yml', 'permissions:\n  contents: read\n', '')
        self.assertEqual(self.problems(), ['ci.yml: no top-level permissions, so the token access is not stated'])

    def test_a_token_the_subset_cannot_read_fails_closed(self):
        self.edit('ci.yml', 'permissions:\n  contents: read\n', 'permissions:\n  contents: read\n  id-token: write\n')
        problems = self.problems()
        self.assertEqual(len(problems), 1)
        self.assertTrue(problems[0].startswith('ci.yml: names the token, but the YAML subset cannot read it ('),
                        problems)

    def test_the_same_name_twice_fails(self):
        shutil.copy(self.copy / 'ci.yml', self.copy / 'approve-policy-dev.yaml')
        self.assertEqual(self.problems(), ['approve-policy-dev.yml: same workflow name as approve-policy-dev.yaml',
                                           'approve-policy-dev: listed in §10.6, but no workflow of that name '
                                           'obtains the token'])

    def test_comments_other_files_folders_and_workflows_without_the_token_are_not_writers(self):
        self.edit('ci.yml', 'permissions:\n  contents: read\n', 'permissions:\n  contents: read\n  # id-token: write\n')
        (self.copy / 'notes.txt').write_text('permissions: write-all\n', encoding='utf-8')
        (self.copy / 'folder.yml').mkdir()
        (self.copy / 'folder.yml' / 'notes.md').write_text('id-token: write\n', encoding='utf-8')
        shutil.copy(self.copy / 'ci.yml', self.copy / 'lint.yml')
        self.assertEqual(self.problems(), [])


if __name__ == '__main__':
    unittest.main()
