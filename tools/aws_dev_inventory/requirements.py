"""The table of the role requirements and the engine that checks it (CL-10 amendment §4.10 map).

The table is data (``data/role_requirements.json``). It ships empty: its rows come after the CL-10
amendment is accepted, in a delta of their own. A line of the §9.2/§9.3 phases that depends on the
amendment (the operator in I-04 and I-06, I-07, R-03 of the conformance and of the operator) and the
``role`` phase take their verdict from the rows that apply to them. A line with no row is
``NOT_PROVEN``: a requirement that was not loaded never counts as approval.

A row never carries a trust or a policy document. It names a predicate (``kind``) and its
parameters; the account and the region appear only as the placeholders ``{account}`` and
``{region}``, and the role being read as ``{role_name}``. Result of a row (§4.10 of the amendment):
``PASS`` when the read returned, the document is readable and the predicate holds; ``FAIL`` when
the predicate is violated anywhere; ``NOT_PROVEN`` otherwise (a read that failed, access denied, an
unreadable document or one whose shape is not the IAM grammar, no single inline policy to read).
A line is ``PASS`` only when at least one blocking row applies to it and every blocking row holds.

The detail of a row reaches the evidence. It holds counts, the position of a statement in its
document and words of the row's own parameters, never a value read from a document: no ``Sid``,
``Effect``, action, resource, principal kind, condition operator or key (§4.10: the evidence does
not record the JSON, the action names nor the ARNs read).
"""

import json
import pathlib

from . import ACCOUNT, REGION
from .canonical import DocumentError, decode_document, shape_problem, wildcard_match

TABLE_SCHEMA = 'factory-distroless.ki09-role-requirements.v1'
TABLE_PATH = pathlib.Path(__file__).resolve().parent / 'data' / 'role_requirements.json'
LINES = frozenset({'I-04-operator', 'I-06-operator', 'I-07', 'R-03-conformance', 'R-03-operator', 'role'})

PASS, FAIL, NOT_PROVEN = 'PASS', 'FAIL', 'NOT_PROVEN'


class TableError(ValueError):
    """The requirements table does not follow its schema; the tool refuses to start."""


class _Unproven(Exception):
    pass


def _substitute(value, role_name):
    if isinstance(value, str):
        return value.replace('{account}', ACCOUNT).replace('{region}', REGION).replace('{role_name}', role_name)
    if isinstance(value, list):
        return [_substitute(item, role_name) for item in value]
    if isinstance(value, dict):
        return {key: _substitute(item, role_name) for key, item in value.items()}
    return value


def _as_list(value):
    if value is None:
        return []
    return [value] if not isinstance(value, list) else value


def _statements(document):
    statements = document.get('Statement')
    if isinstance(statements, dict):
        return [statements]
    if isinstance(statements, list) and all(isinstance(s, dict) for s in statements):
        return statements
    raise _Unproven('Statement is not readable')


def _allow(document):
    return [s for s in _statements(document) if s.get('Effect') == 'Allow']


def _allow_positions(document):
    """(position, statement) of each Allow statement; the position counts from 1 in the document."""
    return [(n, s) for n, s in enumerate(_statements(document), 1) if s.get('Effect') == 'Allow']


def _matches_any(patterns, values, *, ignore_case):
    return any(wildcard_match(p, v, ignore_case=ignore_case) for p in patterns for v in values)


def _actions_overlap(granted, listed):
    """A granted action pattern and a listed one overlap when either matches the other.

    ``s3:*`` granted overlaps ``s3:PutBucketPolicy`` listed; ``iam:*`` listed overlaps ``iam:GetRole``
    granted. Action names are case-insensitive for IAM.
    """
    return any(wildcard_match(g, l, ignore_case=True) or wildcard_match(l, g, ignore_case=True)
               for g in granted for l in listed)


# Facts ------------------------------------------------------------------------------------------

class RoleFacts:
    """What the four reads of one role gave, in memory only. ``None`` = the read did not conclude."""

    def __init__(self, name, exists, role=None, inline_names=None, inline_documents=None, attached=None):
        self.name = name
        self.exists = exists
        self.role = role
        self.inline_names = inline_names
        self.inline_documents = inline_documents
        self.attached = attached

    def document(self, which):
        if which == 'trust':
            if self.role is None:
                raise _Unproven('GetRole did not conclude')
            return _readable(self.role.get('AssumeRolePolicyDocument'), 'trust')
        if which == 'inline':
            if self.inline_names is None or self.inline_documents is None:
                raise _Unproven('the inline policy reads did not conclude')
            if len(self.inline_names) != 1:
                raise _Unproven('there is not exactly one inline policy to read')
            document = self.inline_documents.get(self.inline_names[0])
            if document is None:
                raise _Unproven('GetRolePolicy did not conclude')
            return _readable(document, 'inline policy')
        raise _Unproven(f'unknown document {which!r}')


def _readable(value, label):
    """The decoded document, or ``NOT_PROVEN`` when it is not JSON or not of the IAM grammar's shape."""
    try:
        document = decode_document(value)
    except DocumentError as error:
        raise _Unproven(f'{label} unreadable: {error}') from None
    problem = shape_problem(document)
    if problem is not None:
        raise _Unproven(f'{label} unreadable: {problem}')
    return document


class PrincipalFacts:
    def __init__(self, arn, kind, exists, attached=None, inline=None):
        self.arn = arn
        self.kind = kind
        self.exists = exists
        self.attached = attached
        self.inline = inline


# Predicates -------------------------------------------------------------------------------------

def _need(value, what):
    if value is None:
        raise _Unproven(f'{what} did not conclude')
    return value


def role_exists(facts, p):
    exists = _need(facts.exists, 'GetRole')
    return exists == p['equals'], f'exists={exists}'


def role_attribute(facts, p):
    _need(facts.exists, 'GetRole')
    if not facts.exists:
        return False, 'role absent'
    role = _need(facts.role, 'GetRole')
    field = p['field']
    if p.get('absent'):
        return field not in role, f'{field} {"absent" if field not in role else "present"}'
    value = role.get(field)
    ok = value == p['equals']
    if value is None or isinstance(value, (bool, int)):
        return ok, f'{field}={value!r}'
    return ok, f'{field} {"as required" if ok else "differs"}'  # text or a structure: not repeated here


def inline_policies(facts, p):
    names = _need(facts.inline_names, 'ListRolePolicies')
    ok = len(names) == p['count'] and (not p.get('named_as_role') or names == [facts.name] * len(names))
    return ok, f'{len(names)} inline'


def attached_policies(facts, p):
    attached = _need(facts.attached, 'ListAttachedRolePolicies')
    return len(attached) == p['count'], f'{len(attached)} managed'


def statement_count(facts, p):
    count = len(_statements(facts.document(p['doc'])))
    return count == p['equals'], f'{count} statements'


def sids_unique(facts, p):
    sids = [s.get('Sid') for s in _statements(facts.document(p['doc']))]
    ok = all(isinstance(s, str) and s for s in sids) and len(set(sids)) == len(sids)
    return ok, 'Sid unique' if ok else 'Sid missing or repeated'


def effects_only(facts, p):
    statements = _statements(facts.document(p['doc']))
    outside = sum(1 for s in statements if s.get('Effect') not in p['effects'])
    return outside == 0, f'{outside} statements with an effect other than {sorted(p["effects"])}'


def forbidden_elements(facts, p):
    found = sorted({key for s in _statements(facts.document(p['doc'])) for key in s if key in p['elements']})
    return not found, f'forbidden elements {found}'


def no_action_wildcard(facts, p):
    actions = [a for s in _statements(facts.document(p['doc'])) for a in _as_list(s.get('Action'))]
    bad = [a for a in actions if not isinstance(a, str) or '*' in a or '?' in a]
    return not bad, f'{len(bad)} actions with a wildcard'


def no_resource_star(facts, p):
    resources = [r for s in _statements(facts.document(p['doc'])) for r in _as_list(s.get('Resource'))]
    return '*' not in resources, 'Resource * present' if '*' in resources else 'no Resource *'


def _is_named_exception(statement, exception):
    """The statement is the row's named exception: ``Allow``, its ``Action`` exactly the row's actions
    (case-insensitive, as IAM reads them) and its ``Resource`` exactly the row's one resource."""
    actions = _as_list(statement.get('Action'))
    if statement.get('Effect') != 'Allow' or not all(isinstance(a, str) for a in actions):
        return False
    return (sorted(a.lower() for a in actions) == sorted(a.lower() for a in exception['actions'])
            and _as_list(statement.get('Resource')) == [exception['resource']])


def arns_in_scope(facts, p):
    """Every resource is an ARN of partition ``aws`` in the account and region (empty for the global services).

    The optional ``exception`` names the one resource that is not an ARN and is accepted anyway: the X-1
    of CL-10 §4.7, ``ecr:GetAuthorizationToken`` on ``*``. It is accepted in one statement only, the first
    that is exactly the exception (``Allow``, those actions, that resource alone). Any other occurrence,
    in another statement or next to another action or resource, counts as out of scope (owner decision of
    2026-11-09: the X-1 is the only ``*`` the role may have).
    """
    global_services = set(p.get('global_services', ['s3']))
    exception = p.get('exception')
    bad = accepted = 0
    for statement in _statements(facts.document(p['doc'])):
        if exception is not None and not accepted and _is_named_exception(statement, exception):
            accepted = 1
            continue
        for resource in _as_list(statement.get('Resource')):
            parts = resource.split(':', 5) if isinstance(resource, str) else []
            if len(parts) != 6 or parts[0] != 'arn' or parts[1] != 'aws':
                bad += 1
                continue
            service, region, account = parts[2], parts[3], parts[4]
            if service in global_services:
                bad += bool(region or account)
            else:
                bad += not (region == p['region'] and account == p['account'])
    detail = f'{bad} resources outside the account and region'
    if exception is not None:
        detail += f', {accepted} statement accepted as {exception["name"]}'
    return bad == 0, detail


def max_size(facts, p):
    size = len(json.dumps(facts.document(p['doc']), separators=(',', ':'), ensure_ascii=False))
    return size <= p['chars'], f'{size} characters'


def actions_exactly_on_resource(facts, p):
    actions = {a.lower() for s in _allow(facts.document(p['doc'])) if p['resource'] in _as_list(s.get('Resource'))
               for a in _as_list(s.get('Action'))}
    expected = {a.lower() for a in p['actions']}
    return actions == expected, f'{len(actions & expected)} of {len(expected)} expected, {len(actions - expected)} more'


def actions_exactly(facts, p):
    actions = {a.lower() for s in _statements(facts.document(p['doc'])) for a in _as_list(s.get('Action'))}
    return actions == {a.lower() for a in p['actions']}, f'{len(actions)} actions'


def principals_exactly(facts, p):
    found = {}
    for statement in _statements(facts.document(p['doc'])):
        principal = statement.get('Principal')
        if isinstance(principal, dict):
            for kind, ids in principal.items():
                found.setdefault(kind, set()).update(_as_list(ids))
        elif principal is not None:
            found.setdefault('*', set()).update(_as_list(principal))
    ok = set(found) == {p['type']} and found[p['type']] == set(p['values'])
    others = len(set(found) - {p['type']})
    return ok, (f'{len(found)} principal kinds ({others} other than {p["type"]}), '
                f'{sum(len(ids) for ids in found.values())} identifiers')


def conditions_exactly(facts, p):
    found = {}
    for statement in _statements(facts.document(p['doc'])):
        for operator, body in (statement.get('Condition') or {}).items():
            for key, values in (body or {}).items():
                found.setdefault(operator, {}).setdefault(key, set()).update(map(str, _as_list(values)))
    expected = {op: {k: set(map(str, v)) for k, v in body.items()} for op, body in p['conditions'].items()}
    others = len(set(found) - set(expected))
    return found == expected, (f'{len(found)} condition operators ({others} not in the row), '
                               f'{sum(len(body) for body in found.values())} condition keys')


def condition_values(facts, p):
    values = set()
    for statement in _statements(facts.document(p['doc'])):
        values.update(map(str, _as_list(((statement.get('Condition') or {}).get(p['operator']) or {}).get(p['key']))))
    return values == set(p['values']), f'{len(values)} values for {p["operator"]} {p["key"]}'


def resources_exactly(facts, p):
    resources = {r for s in _allow(facts.document(p['doc'])) for r in _as_list(s.get('Resource'))}
    expected = set(p['resources'])
    return resources == expected, f'{len(resources - expected)} resources outside the classes, {len(expected - resources)} missing'


def condition_wildcards(facts, p):
    values = []
    for statement in _statements(facts.document(p['doc'])):
        values += _as_list(((statement.get('Condition') or {}).get(p['operator']) or {}).get(p['key']))
    if not values:
        return False, 'condition absent'
    for value in values:
        if not isinstance(value, str) or '?' in value or value.count('*') != p['count']:
            return False, 'wildcard count differs'
        after = value.find(p['after'])
        if after < 0 or value.find('*') < after + len(p['after']):
            return False, 'wildcard outside its place'
    return True, f'{len(values)} values'


def forbidden_actions(facts, p):
    for position, statement in _allow_positions(facts.document(p['doc'])):
        if _actions_overlap(_as_list(statement.get('Action')), p['actions']):
            return False, f'statement {position} grants a forbidden action'
    return True, 'no forbidden action'


def forbidden_on_resources(facts, p):
    actions = p.get('actions')
    for position, statement in _allow_positions(facts.document(p['doc'])):
        if actions is not None and not _actions_overlap(_as_list(statement.get('Action')), actions):
            continue
        if _matches_any(_as_list(statement.get('Resource')), p['resources'], ignore_case=False):
            return False, f'statement {position} reaches a forbidden resource'
    return True, 'no forbidden resource reached'


def destructive_only_on(facts, p):
    allowed = set(p['allowed'])
    for position, statement in _allow_positions(facts.document(p['doc'])):
        granted = [a for a in p['actions'] if _actions_overlap(_as_list(statement.get('Action')), [a])]
        if not granted:
            continue
        for action in granted:  # an action of the row's parameters, not one read from the document
            permitted = set(p.get('per_action', {}).get(action, allowed))
            outside = [r for r in _as_list(statement.get('Resource')) if r not in permitted]
            if outside:
                return False, f'statement {position} grants {action} outside the test resources'
    return True, 'destructive actions only on the test resources'


def _test_patterns(document, p):
    patterns = set()
    for statement in _allow(document):
        if _matches_any(_as_list(statement.get('Action')), [p['marker_action']], ignore_case=True):
            for resource in _as_list(statement.get('Resource')):
                if resource.startswith(p['arn_prefix']):
                    patterns.add(resource[len(p['arn_prefix']):])
    return patterns


def test_prefix(facts, p):
    patterns = _test_patterns(facts.document(p['doc']), p)
    if not patterns:
        return False, 'no test prefix pattern'
    check = p['check']
    for pattern in sorted(patterns):
        prefix = pattern[:-1] if pattern.endswith('*') else pattern
        if check == 'shape':
            if not (pattern.endswith('*') and pattern.count('*') == 1 and '?' not in pattern and prefix):
                return False, 'pattern is not <p>* with a non-empty <p>'
        elif check == 'disjoint_prefix':
            protected = p['protected']
            if protected.startswith(prefix) or prefix.startswith(protected):
                return False, 'test prefix and protected prefix overlap'
        elif check == 'not_covering':
            if any(name.startswith(prefix) for name in p['names']):
                return False, 'test prefix covers a protected name'
        else:
            raise TableError(f'unknown test_prefix check {check!r}')
    return True, f'{len(patterns)} test prefix patterns'


def only_listed_actions_in_family(facts, p):
    for position, statement in _allow_positions(facts.document(p['doc'])):
        for action in _as_list(statement.get('Action')):
            if _actions_overlap([action], p['family']) and action not in p['allowed']:
                return False, f'statement {position} grants an action of the family that is not listed'
    return True, 'only the listed actions of the family'


def principal_exists(facts, p):
    exists = _need(facts.exists, 'the principal read')
    return exists == p['equals'], f'exists={exists}'


def principal_policy_counts(facts, p):
    attached = _need(facts.attached, 'the attached policies read')
    inline = _need(facts.inline, 'the inline policies read')
    return len(attached) == p['attached'] and len(inline) == p['inline'], f'{len(attached)} managed, {len(inline)} inline'


def principal_arn_excludes(facts, p):
    hit = [pattern for pattern in p['patterns'] if wildcard_match(pattern, facts.arn)]
    return not hit, f'{len(hit)} excluded patterns match'


KINDS = {
    'role_exists': (role_exists, {'equals'}),
    'role_attribute': (role_attribute, {'field'}),
    'inline_policies': (inline_policies, {'count'}),
    'attached_policies': (attached_policies, {'count'}),
    'statement_count': (statement_count, {'doc', 'equals'}),
    'sids_unique': (sids_unique, {'doc'}),
    'effects_only': (effects_only, {'doc', 'effects'}),
    'forbidden_elements': (forbidden_elements, {'doc', 'elements'}),
    'no_action_wildcard': (no_action_wildcard, {'doc'}),
    'no_resource_star': (no_resource_star, {'doc'}),
    'arns_in_scope': (arns_in_scope, {'doc', 'account', 'region'}),
    'max_size': (max_size, {'doc', 'chars'}),
    'actions_exactly_on_resource': (actions_exactly_on_resource, {'doc', 'resource', 'actions'}),
    'actions_exactly': (actions_exactly, {'doc', 'actions'}),
    'principals_exactly': (principals_exactly, {'doc', 'type', 'values'}),
    'conditions_exactly': (conditions_exactly, {'doc', 'conditions'}),
    'condition_values': (condition_values, {'doc', 'operator', 'key', 'values'}),
    'resources_exactly': (resources_exactly, {'doc', 'resources'}),
    'condition_wildcards': (condition_wildcards, {'doc', 'operator', 'key', 'count', 'after'}),
    'forbidden_actions': (forbidden_actions, {'doc', 'actions'}),
    'forbidden_on_resources': (forbidden_on_resources, {'doc', 'resources'}),
    'destructive_only_on': (destructive_only_on, {'doc', 'actions', 'allowed'}),
    'test_prefix': (test_prefix, {'doc', 'check', 'marker_action', 'arn_prefix'}),
    'only_listed_actions_in_family': (only_listed_actions_in_family, {'doc', 'family', 'allowed'}),
    'principal_exists': (principal_exists, {'equals'}),
    'principal_policy_counts': (principal_policy_counts, {'attached', 'inline'}),
    'principal_arn_excludes': (principal_arn_excludes, {'patterns'}),
}
PRINCIPAL_KINDS = frozenset({'principal_exists', 'principal_policy_counts', 'principal_arn_excludes'})


# Table ------------------------------------------------------------------------------------------

def _exception_valid(exception):
    def text(value):
        return isinstance(value, str) and bool(value)
    return (isinstance(exception, dict) and set(exception) == {'name', 'resource', 'actions'}
            and text(exception['name']) and text(exception['resource'])
            and isinstance(exception['actions'], list) and bool(exception['actions'])
            and all(text(a) for a in exception['actions']))


def validate(table):
    if not isinstance(table, dict) or table.get('schema') != TABLE_SCHEMA or not isinstance(table.get('rows'), list):
        raise TableError('the table has no schema or no rows list')
    seen = set()
    for row in table['rows']:
        if not isinstance(row, dict):
            raise TableError('a row is not an object')
        rid, kind = row.get('id'), row.get('kind')
        if not isinstance(rid, str) or not rid or rid in seen:
            raise TableError(f'row id {rid!r} missing or repeated')
        seen.add(rid)
        if kind not in KINDS:
            raise TableError(f'row {rid}: unknown kind {kind!r}')
        applies = row.get('applies_to')
        if not isinstance(applies, list) or not applies or not set(applies) <= LINES:
            raise TableError(f'row {rid}: applies_to must name lines of {sorted(LINES)}')
        if not isinstance(row.get('blocking'), bool):
            raise TableError(f'row {rid}: blocking must be true or false')
        params = row.get('params', {})
        if not isinstance(params, dict):
            raise TableError(f'row {rid}: params must be an object')
        missing = KINDS[kind][1] - set(params)
        if missing:
            raise TableError(f'row {rid}: missing parameters {sorted(missing)}')
        if 'doc' in KINDS[kind][1] and params['doc'] not in ('trust', 'inline'):
            raise TableError(f'row {rid}: doc must be trust or inline')
        if kind == 'test_prefix' and params['check'] not in ('shape', 'disjoint_prefix', 'not_covering'):
            raise TableError(f'row {rid}: unknown test_prefix check')
        if kind == 'arns_in_scope' and 'exception' in params and not _exception_valid(params['exception']):
            raise TableError(f'row {rid}: exception must name itself, one resource and its actions')
        if (kind in PRINCIPAL_KINDS) != (set(applies) == {'I-07'}):
            raise TableError(f'row {rid}: principal kinds apply only to I-07, and I-07 only to them')
    return table


def load(path=TABLE_PATH):
    raw = pathlib.Path(path).read_bytes()
    try:
        table = json.loads(raw)
    except ValueError:
        raise TableError('the table is not JSON') from None
    return validate(table), raw


def evaluate_row(row, facts, role_name):
    function = KINDS[row['kind']][0]
    try:
        ok, detail = function(facts, _substitute(row.get('params', {}), role_name))
    except _Unproven as reason:
        return NOT_PROVEN, str(reason)
    return (PASS if ok else FAIL), detail


def evaluate_line(table, line, facts_list, role_name):
    """The rows that apply to ``line`` against each facts object (one role, or each principal)."""
    rows = [row for row in table['rows'] if line in row['applies_to']]
    if not rows:
        return NOT_PROVEN, [], ('no requirement loaded for this line: the table ships empty until the '
                                'CL-10 amendment is accepted')
    if not facts_list:
        return NOT_PROVEN, [], 'nothing was read for this line'
    results = []
    for facts in facts_list:
        for row in rows:
            result, detail = evaluate_row(row, facts, role_name)
            results.append({'row': row['id'], 'blocking': row['blocking'], 'result': result, 'detail': detail})
    blocking = [r for r in results if r['blocking']]
    if any(r['result'] == FAIL for r in blocking):
        return FAIL, results, 'a blocking requirement is violated'
    if any(r['result'] == NOT_PROVEN for r in blocking):
        return NOT_PROVEN, results, 'a blocking requirement did not conclude'
    if not blocking:
        return NOT_PROVEN, results, 'no blocking requirement applies to this line: non-blocking rows never approve it'
    return PASS, results, f'{len(blocking)} blocking requirements hold'
