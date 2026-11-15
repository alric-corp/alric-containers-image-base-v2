#!/usr/bin/env python3
"""GitHub Actions adapter of the automatic cycle (#179, slice OP 3): it translates, it never decides.

The adapter takes steps a plan has already resolved and prepares the `workflow_dispatch` request
of each one for the workflows that exist in `.github/workflows/`. It does not choose units, does
not resolve inputs, does not read the catalog or a policy, and does not import the cycle core or
the plan resolver: the only format it consumes is declared below, in one place.

Dry-run is the default and the only mode of the command line. Nothing in this module opens a
network connection, starts a process or calls AWS: a prepared request goes through an object the
caller injects (`Transport`). The module ships no real implementation of it, and `--execute` is
refused with exit 3.

What each part guarantees, by which mechanism, and what it does not cover:

- Workflow conformance. Each step names a workflow file that is read from disk: it must exist,
  have the `workflow_dispatch` trigger, have no `schedule` trigger and declare every input sent.
  Mechanism: a minimal reader of the YAML shapes these files use; a shape it does not recognise
  is refused, never guessed. Not covered: it is not a YAML parser, and it reads the files of the
  local checkout, which is the dispatched commit only when the caller says so.
- Identity and permissions. The request body carries `ref` and `inputs` and nothing else. A step
  that brings `permissions`, `environment`, an OIDC role, `concurrency` or a secret is refused;
  what the workflow file declares is echoed read-only under `workflow_declares`.
- Input shapes. The shape guards of each workflow are mirrored here so a request the workflow
  would refuse is not prepared. The workflow stays the authority: the mirror only refuses earlier.
- Correlation. No workflow of the chain has a correlation input, and none is invented. A dispatch
  is correlated by the run id of the dispatch response, read back, and otherwise by the run title
  the workflow's `run-name` renders from the inputs. Inputs that are not in the title are named.
- Exclusion by destination. Every workflow that writes to a destination shares one concurrency
  group with `queue: single` semantics: at most one pending run, and a newer one cancels it. The
  report names the group and every workflow in it. Not covered: nothing here reads the state of
  the group; this commit only prepares.

The adapter never approves, never runs a repair or a resume, and never enables a schedule.
"""
import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Protocol

SCHEMA = 1
REPOSITORY = 'alric-corp/alric-containers-image-base-v2'
WORKFLOWS_DIRECTORY = '.github/workflows'
ADMITTED_REF = 'develop'
ADMITTED_DESTINATION = 'DEV'
REFUSED_DESTINATIONS = ('stable', 'hom', 'prod', 'production', 'recovery')
DESTINATION_GROUP = 'factory-v2-destination-{destination}'
BUILD_WORKFLOW = 'build-scan-publish-dev.yml'

# The format this adapter consumes, declared once. A document is one preparation:
#   {"schema": 1, "repository": "<owner>/<name>", "source_sha": "<40 hex>", "steps": [<step>...]}
# and a step is exactly:
#   {"units": ["<unit id>", ...], "workflow": "<file>.yml", "ref": "develop",
#    "source_sha": "<40 hex>", "destination": "DEV", "inputs": {"<name>": "<value>" | bool}}
# `source_sha` is the build origin of the plan. The commit a consumer workflow runs at is the
# `sha` input of that workflow, a different role: only the build workflow builds what it checks
# out, so only there the two must be equal.
DOCUMENT_KEYS = ('repository', 'schema', 'source_sha', 'steps')
STEP_KEYS = ('destination', 'inputs', 'ref', 'source_sha', 'units', 'workflow')
FORBIDDEN_PROPERTIES = ('concurrency', 'env', 'environment', 'id-token', 'oidc', 'permissions',
                        'role', 'role-arn', 'role-to-assume', 'secret', 'secrets', 'token')

# The workflows of the chain, in the order of the chain, with the stages one run of each covers.
# Build, scan and publication are jobs and steps of one run, never three dispatches.
CHAIN = (
    (BUILD_WORKFLOW, ('build', 'scan', 'publish')),
    ('sign-dev.yml', ('sign',)),
    ('release-register-dev.yml', ('register',)),
    ('promote-dev.yml', ('promote',)),
    ('independent-read-dev.yml', ('independent_read',)),
)
# The approval is an action of the Owner. It is never prepared and never dispatched here.
OWNER_ONLY = ('approve-dev.yml',)

NAME = r'[a-z0-9][a-z0-9-]{0,62}'
SHA = r'[0-9a-f]{40}'
SHA256 = r'[0-9a-f]{64}'
WINDOW = r'[a-z0-9][a-z0-9-]{2,62}'
SHORT = r'r[1-9][0-9]*-a[1-9][0-9]*'
NUMBER = r'[1-9][0-9]*'
PAIR = NAME + r'=sha256:[0-9a-f]{64}'
REFERENCE = r'[!-~]{1,512}'
RELEASE = SHORT + r'|[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9._-]+@' + SHORT

# Shape guards mirrored from the "Check the dispatch inputs" step of each workflow.
INPUT_SHAPES = {
    BUILD_WORKFLOW: {'sha': SHA, 'window': WINDOW, 'unit': NAME, 'units': NAME + r'( +' + NAME + r')+'},
    'sign-dev.yml': {'sha': SHA, 'unit': NAME, 'digests': PAIR + r'( +' + PAIR + r')*',
                     'build_run': NUMBER},
    'release-register-dev.yml': {
        'sha': SHA, 'release': SHORT, 'unit': NAME, 'units': NAME + r'( +' + NAME + r')+',
        'source_run': NUMBER, 'source_attempt': NUMBER, 'build_evidence': REFERENCE,
        'scan_evidence': REFERENCE, 'signature': REFERENCE,
        'signatures': NAME + r'=[!-~]+( +' + NAME + r'=[!-~]+)+'},
    'promote-dev.yml': {'sha': SHA, 'release': RELEASE, 'window': WINDOW, 'config_sha256': SHA256},
    'independent-read-dev.yml': {
        'sha': SHA, 'window': WINDOW, 'config_sha256': SHA256, 'release': SHORT, 'source_sha': SHA,
        'units': r'[a-z0-9][a-z0-9 -]*', 'operation': r'op-promote-' + SHORT, 'operation_sha': SHA},
}

MAX_INPUTS = 25            # documented limit of top-level inputs of a dispatch
MAX_INPUT_PAYLOAD = 65535  # documented limit of the inputs payload, in characters

NOT_VERIFIED = (
    'the authorization of any dispatch: this report authorizes nothing',
    'the catalog: unit ids and member names are checked by the installed CLI inside each workflow',
    'that ref still points at the sha input when a dispatch is sent',
    'that the workflow files read are the ones of the dispatched commit',
    'the state of the destination and of earlier runs: no network read is made in dry-run',
    'boolean inputs are sent as the strings true and false, the form of the manual dispatches',
)


class ShapeError(Exception):
    """A workflow file uses a shape the minimal reader does not recognise."""


class DispatchRefused(Exception):
    """The transport was asked to dispatch and does not dispatch."""


class Transport(Protocol):
    """How a prepared request leaves the adapter. `prepare` has no effect; `dispatch` has."""

    def prepare(self, request: dict) -> dict: ...

    def dispatch(self, request: dict) -> dict: ...


class DryRunTransport:
    """The default transport: it says what it would send and never sends it."""

    def prepare(self, request):
        return {'method': request['method'], 'path': request['path'],
                'body': json.loads(json.dumps(request['body']))}

    def dispatch(self, request):
        raise DispatchRefused('the dry-run transport never dispatches')


def canonical(value):
    """Canonical JSON: sorted keys, ASCII, one final newline. The same value gives the same bytes."""
    return json.dumps(value, sort_keys=True, ensure_ascii=True, indent=2) + '\n'


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=True,
                                     separators=(',', ':')).encode('ascii')).hexdigest()


def refusal(code, detail):
    return {'code': code, 'detail': detail}


def _sorted_refusals(items):
    unique = {(item['code'], item['detail']) for item in items}
    return [refusal(code, detail) for code, detail in sorted(unique)]


# ---------------------------------------------------------------------------------------------
# Minimal reader of the workflow files.
# ---------------------------------------------------------------------------------------------

_KEY = re.compile(r'''^(?P<key>[A-Za-z0-9_.-]+|"[^"]*"|'[^']*')\s*:(?:\s+(?P<value>.*))?$''')
_INPUT_ATTRIBUTES = ('default', 'description', 'options', 'required', 'type')
_INPUT_TYPES = ('boolean', 'choice', 'environment', 'number', 'string')
_EMPTY = ('', '{}', 'null', '~')


def _lines(text):
    if '\r' in text:
        raise ShapeError('carriage return in the file')
    out = []
    for number, raw in enumerate(text.split('\n'), 1):
        body = raw.lstrip(' ')
        if not body.strip() or body.startswith('#'):
            continue
        if body.startswith('\t'):
            raise ShapeError(f'tab indentation at line {number}')
        out.append((len(raw) - len(body), body.rstrip(), number))
    return out


def _children(lines, start, stop):
    """The direct children of a block: the entries at the indentation of its first line.

    Deeper lines belong to the child above them and are skipped, which is also what keeps the
    text of a block scalar (a `run: |`) from being read as keys.
    """
    out = []
    if start >= stop:
        return out
    indent = lines[start][0]
    index = start
    while index < stop:
        depth, body, number = lines[index]
        if depth != indent:
            raise ShapeError(f'unexpected indentation at line {number}')
        end = index + 1
        while end < stop and lines[end][0] > indent:
            end += 1
        if body == '-' or body.startswith('- '):
            out.append((None, body[1:].strip(), index + 1, end))
        else:
            match = _KEY.match(body)
            if not match:
                raise ShapeError(f'line {number} is not "key: value"')
            key = match['key']
            if key[0] in '"\'':
                key = key[1:-1]
            out.append((key, (match['value'] or '').strip(), index + 1, end))
        index = end
    return out


def _mapping(lines, start, stop):
    out = {}
    for key, value, begin, end in _children(lines, start, stop):
        if key is None or key in out:
            raise ShapeError('a block is not a mapping of distinct keys')
        out[key] = (value, begin, end)
    return out


def _scalar(value):
    value = value.strip()
    if value[:1] in ('"', "'"):
        close = value.find(value[0], 1)
        if close < 0:
            raise ShapeError('unterminated quoted scalar')
        rest = value[close + 1:].strip()
        if rest and not rest.startswith('#'):
            raise ShapeError('text after a quoted scalar')
        return value[1:close]
    comment = re.search(r'\s#', value)
    return (value[:comment.start()] if comment else value).strip()


def _flat(lines, entry):
    """A scalar, or a mapping of scalars, as the file writes it; None when the key is absent."""
    if entry is None:
        return None
    value, start, stop = entry
    if value:
        return _scalar(value)
    return {key: _scalar(item[0]) for key, item in _mapping(lines, start, stop).items()}


def _concurrency(lines, entry):
    declared = _flat(lines, entry)
    if declared is None:
        return None
    if isinstance(declared, str):
        declared = {'group': declared}
    if set(declared) - {'cancel-in-progress', 'group', 'queue'} or not declared.get('group'):
        raise ShapeError('concurrency is not group, cancel-in-progress and queue')
    return {'group': declared['group'],
            'cancel-in-progress': declared.get('cancel-in-progress', 'false'),
            'queue': declared.get('queue')}


def _triggers(lines, entry):
    value, start, stop = entry
    if value:
        plain = _scalar(value)
        if plain.startswith('{'):
            raise ShapeError('flow mapping under on')
        if plain.startswith('['):
            if not plain.endswith(']'):
                raise ShapeError('unterminated flow sequence under on')
            return {_scalar(item): None for item in plain[1:-1].split(',') if item.strip()}
        return {plain: None}
    children = _children(lines, start, stop)
    if children and all(key is None for key, _, _, _ in children):
        return {_scalar(item): None for _, item, _, _ in children}
    return dict(_mapping(lines, start, stop))


def _dispatch_inputs(lines, entry):
    if entry is None:
        return {}
    value, start, stop = entry
    if value and _scalar(value) not in _EMPTY:
        raise ShapeError('workflow_dispatch is not a mapping')
    inputs = {}
    for key, (item, begin, end) in _mapping(lines, start, stop).items():
        if key != 'inputs':
            raise ShapeError(f'unrecognised key under workflow_dispatch: {key}')
        if item and _scalar(item) not in _EMPTY:
            raise ShapeError('inputs is not a mapping')
        for name, (inline, first, last) in _mapping(lines, begin, end).items():
            if inline:
                raise ShapeError(f'input {name} is not a mapping')
            attributes = _mapping(lines, first, last)
            if set(attributes) - set(_INPUT_ATTRIBUTES):
                raise ShapeError(f'unrecognised attribute of input {name}')
            required = _scalar(attributes['required'][0]) if 'required' in attributes else 'false'
            kind = _scalar(attributes['type'][0]) if 'type' in attributes else 'string'
            if required not in ('true', 'false') or kind not in _INPUT_TYPES:
                raise ShapeError(f'unrecognised required or type of input {name}')
            inputs[name] = {
                'required': required == 'true', 'type': kind,
                'default': _scalar(attributes['default'][0]) if 'default' in attributes else None}
    return inputs


def read_workflow(text, name):
    """What a workflow file declares, as far as the adapter needs it. Raises ShapeError."""
    lines = _lines(text)
    top = _mapping(lines, 0, len(lines))
    on = top.get('on')
    if on is None:
        raise ShapeError('no on key')
    triggers = _triggers(lines, on)
    run_name = top['run-name'][0] if 'run-name' in top else ''
    run_name = None if not run_name or run_name[0] in '|>' else _scalar(run_name)
    jobs = {}
    if 'jobs' in top:
        for job, (_, start, stop) in _mapping(lines, top['jobs'][1], top['jobs'][2]).items():
            attributes = _mapping(lines, start, stop)
            jobs[job] = {
                'name': _scalar(attributes['name'][0]) if attributes.get('name', ('',))[0] else job,
                'uses': _scalar(attributes['uses'][0]) if 'uses' in attributes else None,
                'concurrency': _concurrency(lines, attributes.get('concurrency')),
                'environment': _flat(lines, attributes.get('environment')),
                'permissions': _flat(lines, attributes.get('permissions'))}
    return {
        'file': name,
        'path': f'{WORKFLOWS_DIRECTORY}/{name}',
        'sha256': hashlib.sha256(text.encode('utf-8')).hexdigest(),
        'triggers': sorted(triggers),
        'inputs': _dispatch_inputs(lines, triggers.get('workflow_dispatch')),
        'run_name': run_name,
        'concurrency': _concurrency(lines, top.get('concurrency')),
        'permissions': _flat(lines, top.get('permissions')),
        'jobs': jobs,
    }


def concurrency_groups(facts):
    """Every concurrency block of a workflow: the top-level one and the ones of its jobs."""
    blocks = [facts['concurrency']] + [facts['jobs'][job]['concurrency'] for job in sorted(facts['jobs'])]
    return [block for block in blocks if block is not None]


class Workflows:
    """The workflow files of one directory, read once each."""

    def __init__(self, directory):
        self.directory = Path(directory)
        self._facts = {}

    def facts(self, name):
        if name not in self._facts:
            path = self.directory / name
            if path.is_symlink() or not path.is_file():
                raise FileNotFoundError(name)
            self._facts[name] = read_workflow(path.read_text(encoding='utf-8'), name)
        return self._facts[name]

    def sharing(self, group):
        """The paths of every workflow of the directory with a job in the group. Raises ShapeError."""
        names = sorted(path.name for path in self.directory.iterdir()
                       if path.suffix in ('.yml', '.yaml') and path.is_file())
        return [self.facts(name)['path'] for name in names
                if any(block['group'] == group for block in concurrency_groups(self.facts(name)))]


# ---------------------------------------------------------------------------------------------
# Preparation: from a step to the request of a dispatch.
# ---------------------------------------------------------------------------------------------

def _normalise(name):
    return name.lower().replace('_', '-')


def _forbidden(names):
    return sorted(name for name in names
                  if isinstance(name, str) and _normalise(name) in FORBIDDEN_PROPERTIES)


def _full(pattern, value):
    return isinstance(value, str) and re.fullmatch(pattern, value) is not None


def render_title(run_name, inputs, declared):
    """The run title GitHub renders from `run-name`, or None when it cannot be predicted."""
    if run_name is None:
        return None

    def substitute(match):
        name = match.group(1)
        if name in inputs:
            return inputs[name]
        return (declared.get(name) or {}).get('default') or ''

    title = re.sub(r'\$\{\{\s*inputs\.([A-Za-z0-9_-]+)\s*\}\}', substitute, run_name)
    return None if '${{' in title else ' '.join(title.split())


def _inputs_in_title(run_name):
    return set(re.findall(r'\$\{\{\s*inputs\.([A-Za-z0-9_-]+)\s*\}\}', run_name or ''))


def _check_inputs(workflow, facts, inputs):
    """The inputs as they would be sent, or the reasons they are refused."""
    refusals = []
    if not isinstance(inputs, dict):
        return None, [refusal('inputs_not_an_object', 'inputs must be an object')]
    for name in _forbidden(inputs):
        refusals.append(refusal('forbidden_property', f'input {name}'))
    sent = {}
    for name in sorted(inputs, key=str):
        value = inputs[name]
        declared = facts['inputs'].get(name) if isinstance(name, str) else None
        if declared is None:
            refusals.append(refusal('input_not_declared', f'{workflow} declares no input {name}'))
            continue
        if declared['type'] == 'boolean':
            if value is True or value is False:
                value = 'true' if value else 'false'
            if value not in ('true', 'false'):
                refusals.append(refusal('input_not_resolved', f'{name} must be true or false'))
                continue
        elif not isinstance(value, str):
            refusals.append(refusal('input_not_resolved', f'{name} is not a resolved string'))
            continue
        if any(ord(char) < 32 or ord(char) == 127 for char in value):
            refusals.append(refusal('input_not_single_line', f'{name} has a control character'))
            continue
        if value == '' and not declared['required']:
            continue  # an optional input left empty is the same dispatch as one that is omitted
        sent[name] = value
    for name in sorted(facts['inputs']):
        if facts['inputs'][name]['required'] and inputs.get(name, '') == '':
            refusals.append(refusal('required_input_missing', f'{workflow} requires {name}'))
    for name, pattern in sorted(INPUT_SHAPES.get(workflow, {}).items()):
        if sent.get(name) and not _full(pattern, sent[name]):
            refusals.append(refusal('input_shape_refused', f'{name} does not match {pattern}'))
    if len(sent) > MAX_INPUTS or sum(len(k) + len(v) for k, v in sent.items()) > MAX_INPUT_PAYLOAD:
        refusals.append(refusal('inputs_over_the_limit', 'more inputs or text than a dispatch takes'))
    return sent, refusals


def _split(text):
    return sorted(text.split())


def _check_roles(workflow, units, source_sha, sent):
    """The rules across inputs each workflow has, and the roles of the two commits."""
    out = []

    def units_are(names, label):
        if names != units:
            out.append(refusal('units_diverge_from_inputs', f'{label} is not the units of the step'))

    if workflow == BUILD_WORKFLOW:
        if ('unit' in sent) == ('units' in sent):
            out.append(refusal('unit_form_refused', 'exactly one of unit and units is given'))
        elif 'unit' in sent:
            units_are([sent['unit']], 'unit')
        else:
            units_are(_split(sent['units']), 'units')
        if sent.get('sha') != source_sha:
            out.append(refusal('build_sha_is_not_the_source',
                               'the build builds its sha input, which must be the source_sha'))
    elif workflow == 'sign-dev.yml':
        units_are([sent.get('unit')], 'unit')
    elif workflow == 'release-register-dev.yml':
        if 'units' in sent or 'signatures' in sent:
            if 'unit' in sent or 'signature' in sent or 'units' not in sent or 'signatures' not in sent:
                out.append(refusal('unit_form_refused', 'units and signatures exclude unit and signature'))
            else:
                units_are(_split(sent['units']), 'units')
                pairs = [pair.split('=', 1) for pair in sent['signatures'].split()]
                if sorted(name for name, _ in pairs) != units:
                    out.append(refusal('units_diverge_from_inputs', 'signatures is not one pair per unit'))
                if all(reference == 'null' for _, reference in pairs):
                    out.append(refusal('unit_form_refused', 'signatures names no reference'))
        else:
            units_are([sent.get('unit')], 'unit')
            if 'signature' not in sent:
                out.append(refusal('required_input_missing', 'one unit is registered with signature'))
        if sent.get('release') != f"r{sent.get('source_run')}-a{sent.get('source_attempt')}":
            out.append(refusal('release_diverges_from_origin', 'release is r<source_run>-a<source_attempt>'))
    elif workflow == 'promote-dev.yml':
        if sent.get('resume', 'false') != 'false':
            out.append(refusal('resume_is_manual_only', 'a resume is never prepared by the adapter'))
    elif workflow == 'independent-read-dev.yml':
        units_are(_split(sent.get('units', '')), 'units')
        if sent.get('source_sha') != source_sha:
            out.append(refusal('source_sha_diverges_from_plan', 'the source_sha input is not the plan one'))
        if ('operation' in sent) != ('operation_sha' in sent):
            out.append(refusal('unit_form_refused', 'operation and operation_sha go together'))
    return out


def origin_run(workflow, sent):
    """The build run a consumer step names, as (run id, attempt or None); None for the build."""
    if workflow == 'sign-dev.yml' and _full(NUMBER, sent.get('build_run')):
        return {'run_id': int(sent['build_run']), 'attempt': None}
    if workflow == 'release-register-dev.yml' and _full(NUMBER, sent.get('source_run')) \
            and _full(NUMBER, sent.get('source_attempt')):
        return {'run_id': int(sent['source_run']), 'attempt': int(sent['source_attempt'])}
    if workflow in ('promote-dev.yml', 'independent-read-dev.yml'):
        match = re.search(r'(?:^|@)r([1-9][0-9]*)-a([1-9][0-9]*)$', sent.get('release') or '')
        if match:
            return {'run_id': int(match.group(1)), 'attempt': int(match.group(2))}
    return None


def _check_workflow(workflow, workflows, destination):
    """The facts of the workflow file of a step, or the reasons the step is refused."""
    if not _full(r'[a-z0-9][a-z0-9-]*\.yml', workflow):
        return None, [refusal('workflow_name_refused', 'a workflow is one file name of the directory')]
    refusals = []
    if workflow in OWNER_ONLY:
        refusals.append(refusal('owner_only_workflow', f'{workflow} is an action of the Owner'))
    elif workflow not in dict(CHAIN):
        refusals.append(refusal('workflow_not_in_chain', f'{workflow} is not a workflow of the chain'))
    try:
        facts = workflows.facts(workflow)
    except FileNotFoundError:
        return None, refusals + [refusal('workflow_not_found', f'{workflow} does not exist')]
    except (ShapeError, UnicodeDecodeError) as error:
        return None, refusals + [refusal('workflow_shape_not_recognised', f'{workflow}: {error}')]
    if 'workflow_dispatch' not in facts['triggers']:
        refusals.append(refusal('workflow_without_dispatch_trigger', f'{workflow} has no workflow_dispatch'))
    if 'schedule' in facts['triggers']:
        refusals.append(refusal('workflow_has_schedule', f'{workflow} has a schedule trigger'))
    blocks = concurrency_groups(facts)
    group = DESTINATION_GROUP.format(destination=destination)
    if any('${{' in block['group'] for block in blocks):
        refusals.append(refusal('workflow_concurrency_not_literal', f'{workflow} computes a group'))
    elif group not in [block['group'] for block in blocks]:
        refusals.append(refusal('workflow_without_destination_group', f'{workflow} has no job in {group}'))
    if any(block['cancel-in-progress'] != 'false' for block in blocks):
        refusals.append(refusal('workflow_cancels_in_progress', f'{workflow} may cancel a run in progress'))
    if any(block['queue'] not in (None, 'single') for block in blocks):
        refusals.append(refusal('workflow_pending_not_single', f'{workflow} does not use queue: single'))
    if any(job['uses'] for job in facts['jobs'].values()):
        refusals.append(refusal('workflow_calls_another', f'{workflow} has a job that calls a workflow'))
    return facts, refusals


def _check_step(step, document, workflows):
    """One step: the candidate dispatch when every rule holds, and the reasons when one does not."""
    if not isinstance(step, dict):
        return None, [refusal('step_not_an_object', 'a step is an object')]
    refusals = [refusal('forbidden_property', f'step {name}') for name in _forbidden(step)]
    known = set(STEP_KEYS)
    refusals += [refusal('step_key_unknown', str(name)) for name in sorted(map(str, set(step) - known))
                 if _normalise(name) not in FORBIDDEN_PROPERTIES]
    refusals += [refusal('step_key_missing', name) for name in sorted(known - set(step))]

    units = step.get('units')
    if not isinstance(units, list) or not units or not all(_full(NAME, unit) for unit in units) \
            or len(set(units)) != len(units):
        refusals.append(refusal('units_refused', 'units is a list of distinct unit ids, at least one'))
        units = None
    else:
        units = sorted(units)

    destination = step.get('destination')
    if destination != ADMITTED_DESTINATION:
        named = isinstance(destination, str) and destination.lower() in REFUSED_DESTINATIONS
        refusals.append(refusal('destination_not_admitted' if named else 'destination_unknown',
                                f'only {ADMITTED_DESTINATION} is prepared'))
    if step.get('ref') != ADMITTED_REF:
        refusals.append(refusal('ref_not_admitted', f'only the branch {ADMITTED_REF} is dispatched'))
    source_sha = step.get('source_sha')
    if source_sha != document['source_sha']:
        refusals.append(refusal('source_sha_diverges_from_plan', 'the step is not of the plan source_sha'))

    workflow = step.get('workflow')
    facts, found = _check_workflow(workflow, workflows, ADMITTED_DESTINATION)
    refusals += found
    sent = None
    if facts is not None:
        sent, found = _check_inputs(workflow, facts, step.get('inputs'))
        refusals += found
        if sent is not None and units is not None and workflow in dict(CHAIN):
            refusals += _check_roles(workflow, units, document['source_sha'], sent)
    if refusals:
        return None, refusals

    covers = [stage for stage in dict(CHAIN)[workflow]
              if stage != 'publish' or sent.get('publish') == 'true']
    identity = {'repository': document['repository'], 'workflow': workflow, 'ref': ADMITTED_REF,
                'source_sha': source_sha, 'units': units, 'destination': destination, 'inputs': sent}
    return {'identity': identity, 'facts': facts, 'covers': covers}, []


def _dispatch(candidate, exclusion, transport):
    identity, facts = candidate['identity'], candidate['facts']
    workflow, sent = identity['workflow'], identity['inputs']
    request = {'method': 'POST',
               'path': f"/repos/{identity['repository']}/actions/workflows/{workflow}/dispatches",
               'body': {'ref': identity['ref'], 'inputs': sent}}
    return {
        'key': digest(identity),
        'repository': identity['repository'],
        'units': identity['units'],
        'workflow': workflow,
        'workflow_path': facts['path'],
        'ref': identity['ref'],
        'destination': identity['destination'],
        'source_sha': identity['source_sha'],
        'workflow_sha': sent['sha'],
        'covers': candidate['covers'],
        'request': request,
        'would_send': transport.prepare(request),
        'origin_run': origin_run(workflow, sent),
        'correlation': {
            'first': 'the run id of the dispatch response, read back before it is trusted',
            'otherwise': 'the run title, among runs of the same workflow, branch and event',
            'expected_display_title': render_title(facts['run_name'], sent, facts['inputs']),
            'inputs_not_in_title': sorted(set(sent) - _inputs_in_title(facts['run_name'])),
        },
        'exclusion': exclusion,
        'workflow_declares': {
            'sha256': facts['sha256'],
            'triggers': facts['triggers'],
            'permissions': facts['permissions'],
            'concurrency': facts['concurrency'],
            'jobs': facts['jobs'],
        },
    }


def _conflicts(candidates):
    """Keys of distinct candidates that name the same unit for the same workflow and destination."""
    refused = set()
    seen = {}
    for key in sorted(candidates):
        identity = candidates[key]['identity']
        for unit in identity['units']:
            target = (identity['destination'], identity['workflow'], unit)
            if target in seen:
                refused.update((key, seen[target]))
            seen.setdefault(target, key)
    return refused


def prepare_document(document, workflows_directory, transport=None):
    """The dry-run report of one preparation. `transport.dispatch` is never called here."""
    transport = DryRunTransport() if transport is None else transport
    report = {'adapter': 'cycle_actions_adapter', 'schema': SCHEMA, 'mode': 'dry-run',
              'accepted': False, 'repository': None, 'source_sha': None, 'document_refusals': [],
              'steps': [], 'sequence': [], 'not_verified': list(NOT_VERIFIED)}

    def close(refusals=()):
        report['document_refusals'] = _sorted_refusals(refusals)
        outcomes = [step['outcome'] for step in report['steps']]
        report['accepted'] = not report['document_refusals'] and 'REFUSED' not in outcomes
        report['summary'] = {
            'prepared': outcomes.count('PREPARED'), 'refused': outcomes.count('REFUSED'),
            'withheld': outcomes.count('WITHHELD'),
            'repeated_steps_collapsed': sum(step['occurrences'] - 1 for step in report['steps']),
            'dispatches_sent': 0}
        return report

    if not isinstance(document, dict):
        return close([refusal('document_not_an_object', 'the document is an object')])
    found = [refusal('forbidden_property', f'document {name}') for name in _forbidden(document)]
    found += [refusal('document_key_unknown', str(name))
              for name in sorted(map(str, set(document) - set(DOCUMENT_KEYS)))
              if _normalise(name) not in FORBIDDEN_PROPERTIES]
    found += [refusal('document_key_missing', name) for name in sorted(set(DOCUMENT_KEYS) - set(document))]
    if document.get('schema') != SCHEMA or isinstance(document.get('schema'), bool):
        found.append(refusal('schema_not_recognised', f'schema is {SCHEMA}'))
    if document.get('repository') != REPOSITORY:
        found.append(refusal('repository_not_admitted', 'the repository is not the authorized emitter'))
    if not _full(SHA, document.get('source_sha')):
        found.append(refusal('source_sha_refused', 'source_sha is 40 lowercase hexadecimal digits'))
    if not isinstance(document.get('steps'), list):
        found.append(refusal('steps_not_a_list', 'steps is a list, which may be empty'))
    if found:
        return close(found)
    report['repository'], report['source_sha'] = document['repository'], document['source_sha']

    workflows = Workflows(workflows_directory)
    candidates, occurrences, refused = {}, {}, {}
    for step in document['steps']:
        candidate, refusals = _check_step(step, document, workflows)
        key = digest(candidate['identity']) if candidate else digest(step)
        occurrences[key] = occurrences.get(key, 0) + 1
        if candidate:
            candidates[key] = candidate
        else:
            refused[key] = refusals
    for key in _conflicts(candidates):
        refused[key] = [refusal('mutable_destination_conflict',
                                'another step names the same unit for this workflow and destination')]
        del candidates[key]

    exclusion, membership = None, []
    if candidates and not refused:
        group = DESTINATION_GROUP.format(destination=ADMITTED_DESTINATION)
        try:
            exclusion = {
                'group': group, 'workflows': workflows.sharing(group),
                'pending': 'queue: single, the documented default: at most one pending run in the '
                           'group, and a newer one cancels it; never a FIFO queue',
                'rule': 'one dispatch at a time, and only when no run of these workflows is active'}
        except (ShapeError, UnicodeDecodeError, OSError) as error:
            membership = [refusal('destination_group_membership_unknown', str(error))]

    order = {workflow: position for position, (workflow, _) in enumerate(CHAIN)}
    # step_sha256 is the key of the dispatch for a step that holds, and the digest of the step
    # as it was given for one that is refused. Neither depends on the position in the list.
    for key in sorted(candidates, key=lambda k: (order[candidates[k]['identity']['workflow']],
                                                 candidates[k]['identity']['units'], k)):
        entry = {'step_sha256': key, 'occurrences': occurrences[key], 'refusals': []}
        if refused or membership:
            entry['outcome'] = 'WITHHELD'  # a document with a refused step emits no request
        else:
            entry['outcome'] = 'PREPARED'
            entry['dispatch'] = _dispatch(candidates[key], exclusion, transport)
            report['sequence'].append(key)
        report['steps'].append(entry)
    for key in sorted(refused):
        report['steps'].append({'step_sha256': key, 'occurrences': occurrences[key],
                                'outcome': 'REFUSED', 'refusals': _sorted_refusals(refused[key])})
    return close(membership)


# ---------------------------------------------------------------------------------------------
# Command line: dry-run only.
# ---------------------------------------------------------------------------------------------

def _refused_report(code, detail):
    report = prepare_document(None, '.')
    report['document_refusals'] = [refusal(code, detail)]
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(
        description='Prepare, in dry-run, the workflow dispatches of resolved steps of the cycle.')
    parser.add_argument('--steps', required=True, help='JSON document of resolved steps')
    parser.add_argument('--out', help='file to write the report to; standard output when absent')
    parser.add_argument('--workflows', help='directory of the workflow files; this checkout by default')
    parser.add_argument('--execute', action='store_true',
                        help='refused: this slice has no real transport and no authorization')
    arguments = parser.parse_args(argv)

    if arguments.execute:
        report = _refused_report('execution_refused', 'real execution is not available in this slice')
    else:
        try:
            document = json.loads(Path(arguments.steps).read_text(encoding='utf-8'))
        except (OSError, ValueError) as error:
            report = _refused_report('steps_not_readable', type(error).__name__)
        else:
            directory = arguments.workflows or Path(__file__).resolve().parents[2] / WORKFLOWS_DIRECTORY
            report = prepare_document(document, directory)
    text = canonical(report)
    if arguments.out:
        Path(arguments.out).write_text(text, encoding='utf-8')
    else:
        sys.stdout.write(text)
    return 0 if report['accepted'] else 3


if __name__ == '__main__':
    sys.exit(main())
