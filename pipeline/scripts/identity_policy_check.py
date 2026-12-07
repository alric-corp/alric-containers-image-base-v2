"""Offline check of the single-role permission matrix (#234; D53 of the Owner).

The Factory has ONE OIDC role. This check proves, from the matrix and the workflow files only
(no AWS, no network), what that role allows and what each function of the cycle requires:

  V-1  the role grants no wildcard action, no forbidden service or action, and a destructive action
       (``forbidden_in_production``) appears only in a class that ``rules.destructive_exempt_actions`` names, and
       only for the actions it names (the conformance test classes of CL-10 4.8); no name pattern exempts a class;
       the one exception is the read of the merge credential secret (A3): ``rules.secret_read_exempt_actions`` names
       the class and the exact action, from the base only, the class holds exactly those actions and no other (any other action of any service, or
       another spelling of the same one, is refused), and only ``auto_merge`` may use the class (V-4);
       the service prefix of every action is lowercase and the lists of forbidden services, actions and destructive actions,
       like the write prefixes of V-2, are compared without case, because IAM reads a service prefix and an action name without it;
  V-2  a function marked read-only requires no write action;
  V-3  every action a function requires is granted by the class the matrix names;
  V-4  no function aggregates the actions of another: a write action listed in
       ``exclusive_writes`` is required only by the functions named there, every other write needs a declared
       owner (only ``conformance_tests`` is excused, and only on a destructive-exempt test class), and only
       ``conformance_tests`` may use a destructive-exempt class;
  V-5  every workflow file maps to one function; the workflows on disk are the workflows of the
       matrix; id-token and role assumption match the declaration, and a function without AWS
       needs has no workflow that assumes the role;
  V-6  no workflow that runs on an untrusted trigger (pull request, push, ...) can obtain a
       token or assume the role: merge never runs untrusted code with a privileged credential; and
       ``pull_request_target`` is refused everywhere except in the files ``rules.pull_request_target_allowed``
       names (the protected identity gate of D60 5, read from the base only), and only with the exact content
       whose SHA-256 the base pins for that name (a name alone is no permission); on top of the pin, the file
       may use no secret, no cache, no head of the PR and no other trigger;
  V-7  the trust declaration meets CL-10 4.6 (T-R1 to T-R6) and, because it does not tell
       workflows apart, the risk R-ISOL is declared with compensating controls;
  V-8  the HOM functions carry no class and are marked pending (RG-4: no HOM ARN in the DEV role);
  V-9  the S3 records read line exists, is read-only and uses only read actions (consumed by #237);
       the actions it needs and the role does not grant (``not_granted``) are each named by a gap;
  V-10 the rules of the change are not weaker than the rules of the base (``--base-ref``);
  V-11 the binding of workflows to the matrix is closed both ways: every function that needs the role
       has a workflow that assumes it or a declared carrier (``carried_by``) that covers its needs, no
       function without needs has a workflow that assumes the role, and a local action (``./`` path,
       ``.github/actions``) cannot assume the role out of sight of the workflow scan;
  V-12 the HOM role block (D57: one role per account, external to the IaC): its classes belong to HOM, a
       DEV function never needs a HOM class, a HOM function only reads DEV, planned HOM needs are checked
       like needs, and the three privileged HOM entrypoints require the read-back even after the plan is materialized.

Isolation by code verification alone is NOT a guarantee while the same role allows the
operation: the report lists, per function, the actions the role grants beyond what it needs
(``excess``). That list is information, not a failure; it is the size of R-ISOL.

The rules (forbidden sets, write prefixes, exclusive writes, untrusted triggers) are judged against the
BASE ref (``--base-ref``), never trusted from the change under review: ``compare_rules`` (V-10) fails when a
candidate removes a forbidden item or widens an exclusive-write owner list outside the single exact,
previously staged HOM recovery transition. The rules applied are the base's
rules plus what the candidate ADDS to the restrictive lists; the owners of the writes (``exclusive_writes``)
are the base's only, so a write key declared only by the change is refused (V-4) until a change that adds the
key and no use of it has landed. The result is never looser than the verifier of the base.

Guarantee limits: the check reads text. It does not read the live IAM inline policy, does not
exercise an assumption and does not parse YAML (a line scan finds triggers, ``id-token`` and the
role variable; ``*.yml`` and ``*.yaml`` are read; quotes, a space before the colon and a value on
the next line are tolerated); a workflow that hides these in an anchor, an include or a reusable workflow is
not seen. any ``id-token`` value other than ``read`` or ``none`` (tag, anchor, alias) is privileged; ``permissions`` outside the block form (``write-all``, a flow map) counts as privileged;
``AWS_ROLE_ARN``, ``AWS_WEB_IDENTITY_TOKEN_FILE`` and ``configure-aws-credentials`` count as role
assumption; ``uses: ./.github/workflows/...`` in a workflow declared without the role is a violation,
but what a reused workflow does in a workflow declared WITH the role is not followed.
Run it from the BASE checkout against the candidate tree for the stronger reading.

Reconciliation with the effective permissions (``--observations FILE``): the role policy is external to the
IaC and the verifier never reads it. A read-only hosted workflow that calls each read action with the role
records ALLOWED, DENIED or ERROR per action and class; ``reconcile_effective`` compares that file with the
matrix (E-1 to E-4). Write actions are not probed: their proof is a real run of the owning workflow.

In CI the verifier that judges a PR is the one of the BASE commit, run on the PR tree with ``--base-ref``
(a step of ci.yml; tests in build_tests/test_identity_ci_trusted_step.py). What that step judges is the
MATRIX, its rules and the WORKFLOWS of the PR. It does NOT judge the CODE of this verifier: a change only in
this file passes the step with 0 violations, and nothing but the review and the suite of the PR itself reads it.
Three consequences, all by design of this cut: (1) a PR that only loosens this code is not refused, and the next
PR, judged by the loosened code on the new base, can then pass a weakening (a chain of two PRs); (2) the first
step of the two-PR path to a new write key (the key and its owners, with no use) is inert for the verifier and only
the review sees it; (3) the sole named change to existing owners is recover_hom on its three reviewed HOM
resources. It requires a decision staged in an earlier protected base, consumed once, before V-4 permits use. It also does not stop a PR from removing the step (GitHub runs the ci.yml of the PR). The
closure of both is the protected gate of D60 5 (a delivery of its own, not implemented here): code run only from the
protected base, and the identity tests of the base run against the verifier of the PR.

Use:
    python identity_policy_check.py --repo-root . [--base-ref develop | --base-matrix FILE] [--workflows-dir DIR]
                                    [--observations FILE]
Exit code: 0 with no violation, 1 with at least one, 2 when an input cannot be read.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

# Outside policies/ on purpose: that folder is the closed set of CL-08 policy files, and the promotion
# provenance compares the whole folder (tests/contracts/test_policies_directory_closed.py). A --base-ref
# older than this location has no matrix at this path: the check exits 2 and reads no other path.
MATRIX = 'pipeline/identity/matriz-identidades-autonomia.json'
WORKFLOWS = '.github/workflows'
HOM = 'HOM'
HOM_ENTRYPOINTS = {'approve-policy-hom.yml', 'promote-hom.yml', 'recover-hom.yml'}
RECOVERY_TRANSITION = 'hom_recovery_owner_transition'
# Decision of the coordinator on #234, limited to RECOVERY_WRITES. Staging requires this pin in the judging base.
HOM_RECOVERY_DECISION = 7286780924
RECOVERY_WRITES = {
    's3:PutObject@H-3': ['approve_hom', 'promote_hom'],
    's3:PutObject@H-4': ['promote_hom'],
    'ecr:PutImage@H-6': ['promote_hom'],
}
# The only classes that may carry a destructive action (forbidden_in_production) are the conformance test classes
# of CL-10 4.8 that ``rules.destructive_exempt_classes`` names, and only ``conformance_tests`` may use them. The name
# pattern below is NOT an exemption: it only derives the list from a base matrix that predates the key.
TEST_CLASS = re.compile(r'^T[SE]-')
EXEMPT_USER = 'conformance_tests'
# The only forbidden-service action the role may carry is the read of the one secret the merge credential lives in
# (A3): ``rules.secret_read_exempt_actions`` maps the class to the exact actions, from the base only, and only
# ``auto_merge`` may use the class.
SECRET_USER = 'auto_merge'
# Context a pull_request_target file may not touch: the head of the PR is data, never a ref to check out or a value to run.
GATE_FORBIDDEN = (('secrets.', 'a secret'), ('actions/cache', 'a cache'), ('github.head_ref', 'the head ref of the PR'),
                  ('pull_request.head', 'the head of the PR'), ('refs/pull/', 'a pull request ref'))


def exempt_map(rules):
    """Class id -> the destructive actions allowed in it (a frozenset), or None for a whole class (a base that
    predates ``destructive_exempt_actions`` and names only ``destructive_exempt_classes``)."""
    if isinstance(rules.get('destructive_exempt_actions'), dict):
        return {key: frozenset(value) for key, value in rules['destructive_exempt_actions'].items()}
    return {key: None for key in rules.get('destructive_exempt_classes') or []}


def secret_map(rules):
    """Class id -> the forbidden-service actions allowed in it (a frozenset), from ``secret_read_exempt_actions``."""
    value = rules.get('secret_read_exempt_actions')
    if not isinstance(value, dict):
        return {}
    return {key: frozenset(actions) for key, actions in value.items()}


def secret_workflow_map(rules):
    """Class id -> the workflow files allowed to use it (a frozenset), from ``secret_read_exempt_workflows``; {} when absent."""
    value = rules.get('secret_read_exempt_workflows')
    if not isinstance(value, dict):
        return {}
    return {key: frozenset(names) for key, names in value.items() if isinstance(names, list) and all(isinstance(n, str) for n in names)}


def _function_workflows(matrix, function):
    """The workflow files bound to a function from both sides of the matrix: the function's own list and the workflows that name it."""
    names = {name for name in function.get('workflows', []) if isinstance(name, str)}
    names |= {entry['file'] for entry in matrix.get('workflows', []) if entry.get('function') == function['id']}
    return names


def allowed_gate_map(rules):
    """``pull_request_target_allowed``: file name -> the SHA-256 of the exact content the base pins for it.

    A name alone is not a permission: the file is read as bytes and its digest has to be one of the pinned ones,
    so any other content of the same name is refused (V-6). A base that gives a bare list of names (no pin) pins
    nothing, and nothing matches (fail closed)."""
    value = rules.get('pull_request_target_allowed')
    if isinstance(value, dict):
        return {name: {item for item in (digests if isinstance(digests, list) else []) if isinstance(item, str)}
                for name, digests in value.items()}
    return {name: set() for name in (value or [])}


class InputError(Exception):
    """An input (matrix, base ref or workflow) cannot be read."""


def is_write(action, prefixes):
    name = action.split(':', 1)[1] if ':' in action else action
    name = name.lower()          # IAM reads the action name without case, so ``putrolepolicy`` is the write ``PutRolePolicy``
    return any(name.startswith(prefix.lower()) for prefix in prefixes)


_HEX64 = re.compile(r'[0-9a-f]{64}')


def hom_provisioned(matrix):
    """True only when the HOM role is READ_BACK **and** the block carries a verifiable reference to the record of
    that read-back (a comment id and the SHA-256 of the canonical trust and inline, CL-10 4.10). The status alone
    is a declaration of the change under review, not proof."""
    block = matrix.get('role_hom')
    if not isinstance(block, dict) or block.get('status') != 'READ_BACK':
        return False
    proof = block.get('read_back')
    return (isinstance(proof, dict) and type(proof.get('issue_comment')) is int and proof['issue_comment'] >= 1_000_000
            and all(isinstance(proof.get(key), str) and _HEX64.fullmatch(proof[key])
                    for key in ('policy_sha256', 'trust_sha256')))


def _roles(matrix):
    """The roles of the matrix: the DEV role and, since D57, the HOM block (one role per account)."""
    roles = [matrix['role']]
    if isinstance(matrix.get('role_hom'), dict):
        roles.append(matrix['role_hom'])
    return roles


def _classes(matrix):
    return {item['id']: item for role in _roles(matrix) for item in role['classes']}


def _class_env(matrix):
    """Class id -> the environment of the role that holds it (the class ``env`` is checked against it)."""
    return {item['id']: role.get('environment', 'DEV') for role in _roles(matrix) for item in role['classes']}


def check_role(matrix, rules):
    """V-1 for every role of the matrix; V-8 and V-12: a class belongs to the environment of its role."""
    findings = []
    production = set(rules['production_classes'])
    seen = set()
    for role in _roles(matrix):
        role_env = role.get('environment', 'DEV')
        for item in role['classes']:
            if item['id'] in seen:
                findings.append(f"V-12 {item['id']}: class id declared twice")
            seen.add(item['id'])
            for action in item['actions']:
                if '*' in action or '?' in action or ':' not in action:
                    findings.append(f"V-1 {item['id']}: action {action!r} is a wildcard or not service:Action")
                else:
                    service = action.split(':', 1)[0]
                    if service != service.lower():
                        # IAM reads the service prefix without case: ``IAM:PassRole`` is ``iam:PassRole`` and must not
                        # slip past a literal comparison with the lowercase list of forbidden services
                        findings.append(f"V-1 {item['id']}: action {action!r} has a service prefix that is not lowercase")
                    if service.lower() in {name.lower() for name in rules['forbidden_services']} and action not in secret_map(
                            rules).get(item['id'], frozenset()):
                        findings.append(f"V-1 {item['id']}: forbidden service in {action}")
                if action.lower() in {name.lower() for name in rules['forbidden_actions']}:
                    findings.append(f"V-1 {item['id']}: forbidden action {action}")
                closed = secret_map(rules).get(item['id'])
                if closed is not None and action not in closed:
                    # the class the base names is closed to the exact set the base gives it: any other action of any
                    # service, and any other spelling of the same action, is refused (IAM reads the service prefix
                    # without case, so a literal comparison against a permitted service is not enough)
                    findings.append(f"V-1 {item['id']}: action {action!r} is outside the exact set of "
                                    f"rules.secret_read_exempt_actions for this class")
                if action.lower() in {name.lower() for name in rules['forbidden_in_production']}:
                    allowed = exempt_map(rules).get(item['id'], frozenset())
                    if item['id'] in production or (item['id'] not in exempt_map(rules)) or (
                            allowed is not None and action not in allowed):
                        findings.append(f"V-1 {item['id']}: destructive action {action} in a class "
                                        f"that does not exempt it (rules.destructive_exempt_actions)")
            if item.get('env', role_env) != role_env:
                if role_env == 'DEV':
                    findings.append(f"V-8 {item['id']}: HOM class in the DEV role")
                else:
                    findings.append(f"V-12 {item['id']}: class of environment {item.get('env')} in the {role_env} role")
        if role.get('count') != 1:
            findings.append('V-1 the matrix must declare exactly one role'
                            + ('' if role_env == 'DEV' else f' per account ({role_env})'))
    return findings


def _needs_declared(function):
    """The needs of a function and, for a HOM function whose workflow is not installed, its planned needs."""
    yield function['needs']
    if function.get('planned_needs'):
        yield function['planned_needs']


def check_functions(matrix, rules):
    """V-2, V-3, V-4; V-12 for the isolation between environments."""
    findings = []
    classes = _classes(matrix)
    class_env = _class_env(matrix)
    prefixes = rules['write_action_prefixes']
    for function in matrix['functions']:
        for needs in _needs_declared(function):
            for class_id, actions in needs.items():
                granted = classes.get(class_id)
                if granted is None:
                    findings.append(f"V-3 {function['id']}: unknown class {class_id}")
                    continue
                for action in actions:
                    if action not in granted['actions']:
                        findings.append(f"V-3 {function['id']}: {action} is not granted by {class_id}")
                    if function['read_only'] and is_write(action, prefixes):
                        findings.append(f"V-2 {function['id']}: read-only function requires write {action}")
                    if function['env'] == 'DEV' and class_env[class_id] == HOM:
                        findings.append(f"V-12 {function['id']}: DEV function needs the HOM class {class_id}")
                    if function['env'] == HOM and class_env[class_id] != HOM and is_write(action, prefixes):
                        findings.append(f"V-12 {function['id']}: HOM function writes {action}@{class_id} in another environment")
                    if class_id in secret_map(rules) and function['id'] != SECRET_USER:
                        findings.append(f"V-4 {function['id']}: uses the secret read class {class_id}, "
                                        f"which only {SECRET_USER} may use")
                    if class_id in secret_map(rules):
                        allowed_files = secret_workflow_map(rules).get(class_id, frozenset())
                        for name in sorted(_function_workflows(matrix, function) - allowed_files):
                            message = (f"V-4 {function['id']}: workflow {name} is not one the base lets use the secret read "
                                       f"class {class_id} (rules.secret_read_exempt_workflows)")
                            if message not in findings:
                                findings.append(message)
                    if class_id in exempt_map(rules) and function['id'] != EXEMPT_USER:
                        findings.append(f"V-4 {function['id']}: uses the destructive test class {class_id}, "
                                        f"which only {EXEMPT_USER} may use")
                    key = f'{action}@{class_id}'
                    owners = rules['exclusive_writes'].get(key)
                    if owners is not None and function['id'] not in owners:
                        findings.append(f"V-4 {function['id']}: aggregates {key}, owned by {owners}")
                    if owners is None and is_write(action, prefixes) and not (
                            function['id'] == EXEMPT_USER and class_id in exempt_map(rules)):
                        findings.append(f"V-4 {function['id']}: write {key} has no declared owner")
    return findings


ROLE_ASSUMPTION = re.compile(r'role-to-assume|OPERATOR_ROLE_ARN|AWS_ROLE_ARN|AWS_WEB_IDENTITY_TOKEN_FILE'
                             r'|configure-aws-credentials|assume-role-with-web-identity', re.I)


def on_unreadable(text):
    """True when ``on`` is an alias, an anchor, a tag or a block scalar: a trigger list ``scan_workflow`` cannot see
    (it would take the alias name for a trigger)."""
    return any(re.match(r"""^['"]?on['"]?:\s*[*&!|>]""", line) for line in text.splitlines())


_ON_KEY = re.compile(r"""^['"]?on['"]?\s*:""")


def _on_block(text):
    """The lines of the top-level ``on`` key: its own line and what is indented below it, comments left out."""
    block, inside = [], False
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith('#'):
            continue
        if _ON_KEY.match(line):
            inside = True
            block.append(line)
        elif inside and re.match(r'^\S', line):
            inside = False
        elif inside:
            block.append(line)
    return block


def on_hidden_forms(text):
    """Forms of ``on`` that this line reader reads only in part, so a trigger can be there and not be seen (round 3 of the
    reviews of 289): a flow value that does not close on the line of ``on:``, a ``?`` (complex) key in the block, and an
    escape inside double quotes (``"pull_request_\\x74arget"``). Each is refused in a workflow the base does not name."""
    block = _on_block(text)
    found = []
    for line in block[:1]:
        value = _ON_KEY.sub('', line, count=1).strip()
        if value[:1] in ('[', '{') and sum(value.count(c) for c in '[{') != sum(value.count(c) for c in ']}'):
            found.append('a flow value of on that does not close on the same line')
    if any(re.match(r'^\s*(?:-\s+)?\?(?:\s|$)', line) for line in block):
        found.append('a ? (complex) key in on')
    if any(re.search(r'"[^"\n]*\\[xuU]', line) for line in block):
        found.append('an escape (\\x, \\u, \\U) inside double quotes in on (refused even in an input value, because the line reader '
                     'cannot tell a trigger from a value there: write the text with single quotes or move it out of the on block)')
    return found


def mentions_pull_request_target(text):
    """The word outside a comment, in any form (a key, a tag, an anchor, an escape-free string): a workflow the base does
    not name has no business with it."""
    return any('pull_request_target' in re.sub(r'(^|\s)#.*$', '', line) for line in text.splitlines())


def scan_workflow(text):
    """Line scan of one workflow: triggers, id-token write, role assumption, environment."""
    triggers, in_on, on_indent = [], False, None
    id_token = assumes = False
    environment = reuses = False
    pending = None  # (kind, indent) of a key whose value is on a following line
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith('#'):
            continue
        indent = len(line) - len(line.lstrip())
        if pending is not None:
            kind, key_indent = pending
            pending = None
            if kind == 'id-token' and re.match(r"""^\s*['"]?write['"]?\s*(#.*)?$""", line):
                id_token = True
            # permissions with no mapping block on the next line (flow map, alias, write-all) is privileged
            if kind == 'permissions' and not (
                    indent > key_indent and re.match(r"""^\s*['"]?[\w-]+['"]?\s*:""", line)):
                id_token = True
        if re.match(r"""^['"]?on['"]?:\s*(#.*)?$""", line):
            in_on, on_indent = True, None
            continue
        inline = re.match(r"""^['"]?on['"]?:\s*(.+)$""", line)
        if inline:
            triggers += re.findall(r'[a-z_]+', inline.group(1))
            in_on = False
            continue
        if in_on:
            if re.match(r'^-\s+', line):
                triggers += re.findall(r'[a-z_]+', line)
            elif re.match(r'^\S', line):
                in_on = False
            else:
                if on_indent is None:
                    on_indent = indent
                key = re.match(r"""^\s*(?:-\s+)?['"]?([a-z_]+)['"]?\s*(:|$)""", line)
                if key and indent == on_indent:
                    triggers.append(key.group(1))
        # id-token: any value other than read or none is privileged (write, tag, anchor, alias);
        # tolerant to quotes, a space before the colon and the flow form
        token = re.search(r"""['"]?id-token['"]?\s*:\s*([^,}#]*)""", line, re.I)
        if token:
            value = token.group(1).strip().strip('\'"').lower()
            if not value:
                pending = ('id-token', indent)
            elif value not in ('read', 'none'):
                id_token = True
        # permissions outside the block form understood (write-all, flow map) count as privileged
        inline_permissions = re.match(r"""^\s*['"]?permissions['"]?\s*:\s*(?!#)(\S.*?)\s*(#.*)?$""", line)
        if inline_permissions and inline_permissions.group(1) not in ('read-all', '{}'):
            id_token = True
        elif re.match(r"""^\s*['"]?permissions['"]?\s*:\s*(#.*)?$""", line):
            pending = ('permissions', indent)
        if ROLE_ASSUMPTION.search(line):
            assumes = True
        if re.search(r"""(?:^|[\s{,])['"]?uses['"]?\s*:\s*['"]?(\./|[\w.-]+/[\w.-]+/)\.github/(?:\.?/)*workflows/""", line):
            reuses = True
        if re.match(r'^\s+environment:', line):
            environment = True
    # a reusable workflow whose value is on the line after ``uses:``
    if re.search(r"""(?m)^[\s-]*['"]?uses['"]?\s*:\s*(#.*)?\r?\n\s*['"]?(\./|[\w.-]+/[\w.-]+/)\.github/(?:\.?/)*workflows/""", text):
        reuses = True
    return {'triggers': sorted(set(triggers)), 'id_token': id_token, 'assumes_role': assumes,
            'environment': environment, 'reuses_workflow': reuses}


PERMISSIONS_HEADER = re.compile(r"""^(\s*)['"]?permissions['"]?\s*:\s*(#.*)?$""")
PERMISSION_KEYS = ('actions', 'attestations', 'checks', 'contents', 'deployments', 'discussions', 'id-token', 'issues',
                   'models', 'packages', 'pages', 'pull-requests', 'repository-projects', 'security-events', 'statuses')
_PERMISSION_LINE = re.compile(r'^\s+([A-Za-z][A-Za-z-]*)\s*:\s*(read|write|none)\s*(#.*)?$')


class _PermissionLine:
    """A known permission key in plain form. ``write`` is allowed for every key but id-token: only id-token: write
    gives OIDC, and the other keys are not what the environment rule is about."""

    @staticmethod
    def match(line):
        found = _PERMISSION_LINE.match(line)
        if not found or found.group(1) not in PERMISSION_KEYS:
            return None
        return None if (found.group(1) == 'id-token' and found.group(2) != 'read' and found.group(2) != 'none') else found


PERMISSION_LINE = _PermissionLine()


def permissions_unread(text):
    """True when a ``permissions`` block, at the workflow or in a job, has any line that is not a known key in plain
    form with the value read or none. Such a workflow may hold id-token: write in a form the line scan cannot see
    (escaped or quoted key, complex key), so the caller treats it as able to use OIDC."""
    lines = [line for line in text.splitlines() if line.strip() and not line.lstrip().startswith('#')]
    for number, line in enumerate(lines):
        header = PERMISSIONS_HEADER.match(line)
        if not header:
            continue
        indent = len(header.group(1))
        rest = []
        for follower in lines[number + 1:]:
            if len(follower) - len(follower.lstrip()) <= indent:
                break
            rest.append(follower)
        if not rest or not all(PERMISSION_LINE.match(item) for item in rest):
            return True
    return False


def _split_line(line):
    """``(code, masked, unclosed)``: the line without its trailing YAML comment, and the same with the inside of every quoted
    scalar replaced by ``Q``. A quote opens only at the start of a token (not inside ``don't``); in double quotes a
    backslash takes the next character; a quote with no end on the line is an ordinary character. A ``#`` starts a
    comment only after white space and outside quotes. ``unclosed`` says a quote opened and did not close on the line."""
    code, masked, index, size, unclosed = [], [], 0, len(line), False
    while index < size:
        char = line[index]
        if char in '"\'' and (index == 0 or line[index - 1] in ' \t[{,:'):
            end, cursor = None, index + 1
            while cursor < size:
                if char == '"' and line[cursor] == '\\':
                    cursor += 2
                    continue
                if line[cursor] == char:
                    if char == "'" and line[cursor + 1:cursor + 2] == "'":
                        cursor += 2
                        continue
                    end = cursor
                    break
                cursor += 1
            if end is not None:
                code.append(line[index:end + 1])
                masked.append(char + 'Q' * (end - index - 1) + char)
                index = end + 1
                continue
            unclosed = True
        elif char == '#' and (index == 0 or line[index - 1] in ' \t'):
            break
        code.append(char)
        masked.append(char)
        index += 1
    return ''.join(code), ''.join(masked), unclosed


_LEAD = r"""(?:^\s*(?:-\s+)*|:\s*|[\[,?]\s*|(?<![{$])\{\s*)"""
UNSUPPORTED_FORMS = (  # (pattern, label, looked up in the masked line or in the code)
    (re.compile(_LEAD + r'!'), 'a YAML tag', True),
    (re.compile(_LEAD + r'&[^\s]'), 'a YAML anchor', True),
    (re.compile(_LEAD + r'\*[^\s]'), 'a YAML alias', True),
    (re.compile(r'^\s*(?:-\s+)*\?(?:\s|$)'), 'a complex key (?)', True),
    (re.compile(r'"[^"\n]*\\[xuU][^"\n]*"\s*:'), 'an escape (\\x, \\u, \\U) in a quoted key', False),
)


_RUN_KEY = re.compile(r"""^(\s*)(-\s+)?['"]?run['"]?\s*:(.*)$""")
_BLOCK_SCALAR = re.compile(r"""^\s*[|>][+-]?[0-9]?[+-]?\s*$""")


def unsupported_forms(text):
    """YAML forms the line reader cannot follow, outside comments: tag, anchor, alias, complex key, escaped quoted key.
    Anywhere in the file, so a hidden ``permissions`` header or key cannot go unseen (fail closed). Only the ``run:``
    of a step (an item of ``steps``) with a plain or block scalar value is exempt: it is shell, where * & ! and
    backslashes are legitimate. A ``run`` key anywhere else (a job named run, an env key) is read like any other."""
    found = []
    scalar_indent = None  # indent of the step key that opened a block scalar: its body is a string
    steps_indent = item_indent = None  # indent of ``steps:`` and of the dash of its items
    for line in text.splitlines():
        code, masked, unclosed = _split_line(line)
        if not code.strip():
            continue
        indent = len(line) - len(line.lstrip())
        if scalar_indent is not None:
            if indent > scalar_indent:
                continue
            scalar_indent = None
        if steps_indent is not None and indent <= steps_indent:
            steps_indent = item_indent = None
        if re.match(r"""^\s*['"]?steps['"]?\s*:\s*$""", code):
            steps_indent, item_indent = indent, None
            exempt = False
        else:
            exempt = False
            run = _RUN_KEY.match(code)
            if steps_indent is not None:
                dash = re.match(r'^(\s*)-(\s+)', code)
                if dash and item_indent is None:
                    item_indent = len(dash.group(1))
                if run and item_indent is not None:
                    at_item = bool(run.group(2)) and len(run.group(1)) == item_indent
                    in_item = not run.group(2) and len(run.group(1)) == item_indent + 2
                    value = run.group(3).strip()
                    if (at_item or in_item) and not re.match(r'[{\[!&*]', value):
                        exempt = True
                        if _BLOCK_SCALAR.match(' ' + value):
                            scalar_indent = indent
                            continue
        if unclosed and not exempt and 'a quote that does not close on its line' not in found:
            found.append('a quote that does not close on its line')
        if exempt:
            code = masked = re.sub(r"""^(\s*(?:-\s+)?['"]?run['"]?\s*:).*$""", r'\1', code)
        for pattern, label, use_masked in UNSUPPORTED_FORMS:
            if pattern.search(masked if use_masked else code) and label not in found:
                found.append(label)
    return found


def check_workflows(matrix, rules, workflow_texts):
    """V-5 and V-6. ``workflow_texts`` maps file name to text, or is None to skip the disk."""
    findings = []
    functions = {item['id']: item for item in matrix['functions']}
    for entry in matrix['workflows']:
        name = entry['file']
        function = functions.get(entry['function'])
        if function is None:
            findings.append(f'V-5 {name}: unknown function {entry["function"]}')
            continue
        if name not in function['workflows']:
            findings.append(f'V-5 {name}: not listed by function {entry["function"]}')
        if (entry['id_token'] or entry['assumes_role']) and not function['needs']:
            findings.append(f'V-5 {name}: assumes the role but function {function["id"]} needs nothing')
    for function in matrix['functions']:
        for name in function['workflows']:
            owners = [item['function'] for item in matrix['workflows'] if item['file'] == name]
            if owners != [function['id']]:
                findings.append(f'V-5 {name}: function {function["id"]} lists it, matrix maps {owners}')
    for entry in matrix['workflows']:
        if 'pull_request_target' in entry['triggers'] and entry['file'] not in allowed_gate_map(rules):
            findings.append(f'V-6 {entry["file"]}: the matrix declares pull_request_target outside the protected gate')
        if set(entry['triggers']) & set(rules['untrusted_triggers']) and (
                entry['id_token'] or entry['assumes_role']):
            findings.append(f'V-6 {entry["file"]}: declares an untrusted trigger with a privileged credential')
    if workflow_texts is None:
        return findings
    declared = {item['file']: item for item in matrix['workflows']}
    for name in sorted(set(workflow_texts) - set(declared)):
        findings.append(f'V-5 {name}: workflow on disk is not in the matrix')
    for name in sorted(set(declared) - set(workflow_texts)):
        findings.append(f'V-5 {name}: workflow in the matrix is not on disk')
    for name, text in sorted(workflow_texts.items()):
        scanned = scan_workflow(text)
        privileged = scanned['id_token'] or scanned['assumes_role']
        allowed_target = allowed_gate_map(rules)
        # An `on` the line reader cannot read (`on :`, a flow list or flow map on the next line, an alias) gives no
        # trigger at all: that is refused in EVERY workflow (fail closed), whatever the matrix declares.
        if not scanned['triggers'] or on_unreadable(text):
            findings.append(f'V-6 {name}: the triggers (on) cannot be read: write `on:` as a block mapping or a '
                            f'flow list on the same line, with no alias, anchor or tag')
        if name not in allowed_target:
            for label in unsupported_forms(text):
                findings.append(f'V-6 {name}: unsupported YAML form, {label}: the line reader cannot follow it '
                                f'(fail closed)')
        if 'pull_request_target' in scanned['triggers'] and name not in allowed_target:
            findings.append(f'V-6 {name}: uses pull_request_target')
        if name not in allowed_target:
            for form in on_hidden_forms(text):
                findings.append(f'V-6 {name}: {form}: the line reader would not see a trigger there')
            if mentions_pull_request_target(text):
                findings.append(f'V-6 {name}: the word pull_request_target appears outside a comment (in a trigger, a name or a '
                                f'run line): rewrite the mention, or put the workflow in the exception map of the base')
        # The pin is checked for EVERY workflow the base names, whatever triggers the line reader saw.
        if name in allowed_target:
            digest = hashlib.sha256(text.encode('utf-8')).hexdigest()
            if digest not in allowed_target[name]:
                findings.append(f'V-6 {name}: the content (sha256 {digest[:12]}) is not one the base pins for the protected gate')
            if scanned['triggers'] != ['pull_request_target']:
                findings.append(f'V-6 {name}: the protected gate runs only by pull_request_target, has {scanned["triggers"]}')
            if privileged:
                findings.append(f'V-6 {name}: the protected gate has no id-token and no role')
            code = '\n'.join(line for line in text.splitlines() if not line.lstrip().startswith('#'))
            for needle, what in GATE_FORBIDDEN:
                if needle in code:
                    findings.append(f'V-6 {name}: the protected gate may not use {what} ({needle})')
        if set(scanned['triggers']) & set(rules['untrusted_triggers']) and privileged:
            findings.append(f'V-6 {name}: untrusted trigger {scanned["triggers"]} with id-token or role assumption')
        if privileged and scanned['triggers'] != ['workflow_dispatch']:
            findings.append(f'V-6 {name}: privileged workflow must run only by workflow_dispatch, has {scanned["triggers"]}')
        entry = declared.get(name)
        if entry is None:
            continue
        if scanned['id_token'] != entry['id_token'] or scanned['assumes_role'] != entry['assumes_role']:
            findings.append(f'V-5 {name}: id-token/role on disk differ from the matrix')
        if sorted(entry['triggers']) != scanned['triggers']:
            findings.append(f'V-5 {name}: triggers on disk {scanned["triggers"]} differ from the matrix')
        if scanned['reuses_workflow'] and not entry['assumes_role']:
            findings.append(f'V-5 {name}: reuses a local workflow, which may assume the role, and the matrix says it does not')
        # An environment changes the OIDC subject (CL-10 4.6), so it is a violation only where the OIDC subject
        # matters: a workflow able to get a token or assume a role, on disk or in the matrix. Fail closed: a
        # workflow whose triggers or permissions cannot be read in plain form is treated as capable.
        capable = (privileged or scanned['reuses_workflow'] or entry['id_token'] or entry['assumes_role']
                   or not scanned['triggers'] or permissions_unread(text))
        if scanned['environment'] and capable:
            findings.append(f'V-5 {name}: declares an environment, which changes the OIDC subject (CL-10 4.6)')
    return findings


def check_trust(matrix):
    """V-7, for every role of the matrix."""
    findings = []
    risks = {item['id']: item for item in matrix.get('risks', [])}
    controls = {item['id'] for item in matrix.get('controls', [])}
    for role in _roles(matrix):
        role_env = role.get('environment', 'DEV')
        label = '' if role_env == 'DEV' else f' ({role_env})'
        trust = role['trust']
        if trust.get('actions') != ['sts:AssumeRoleWithWebIdentity']:
            findings.append(f'V-7 T-R1{label}: only sts:AssumeRoleWithWebIdentity is allowed')
        if trust.get('federated_providers') != 1:
            findings.append(f'V-7 T-R2{label}: exactly one federated provider')
        if trust.get('audience_exact') is not True:
            findings.append(f'V-7 T-R3{label}: audience must be exact')
        if trust.get('subject_immutable_ids') is not True:
            findings.append(f'V-7 T-R4{label}: subject must carry the immutable owner and repository IDs')
        count = trust.get('subject_wildcard_count')
        pinned = role_env != 'DEV' and type(count) is int and count == 0  # a fixed ref is stricter than the prefix
        if not pinned and (type(count) is not int or count != 1 or trust.get('subject_wildcards_after') != 'refs/heads/'):
            findings.append(f'V-7 T-R4{label}: one wildcard, only after refs/heads/')
        if trust.get('session_name_is_control') is not False:
            findings.append(f'V-7 T-R5{label}: the session name is not a control')
    tells_apart = all(role['trust'].get('distinguishes_workflow') or role['trust'].get('distinguishes_environment')
                      for role in _roles(matrix))
    if not tells_apart:
        risk = risks.get('R-ISOL')
        if risk is None:
            findings.append('V-7 R-ISOL: the trust does not tell workflows apart and the risk is not declared')
        elif not risk.get('controls') or not set(risk['controls']) <= controls:
            findings.append('V-7 R-ISOL: declared without compensating controls that exist in the matrix')
    return findings


def check_hom_and_s3(matrix, rules):
    """V-8 and V-9."""
    findings = []
    provisioned = hom_provisioned(matrix)
    for function in matrix['functions']:
        if function['env'] == HOM and not provisioned:
            if function['needs'] or function['workflows']:
                findings.append(f'V-8 {function["id"]}: HOM function with needs or workflow')
            if 'PENDENTE' not in function['status']:
                findings.append(f'V-8 {function["id"]}: HOM function must be marked PENDENTE')
    line = [item for item in matrix['functions'] if item['id'] == 's3_records_preflight_read']
    if len(line) != 1:
        findings.append('V-9 the S3 records read line must exist exactly once')
    else:
        item = line[0]
        if item['read_only'] is not True or item.get('consumed_by') != '#237':
            findings.append('V-9 the S3 records read line must be read-only and consumed by #237')
        classes = _classes(matrix)
        missing = {f'{action}' for gap in matrix.get('gaps', []) for action in gap.get('missing_actions', [])}
        for key in item.get('not_granted', []):
            action, _, class_id = key.partition('@')
            if is_write(action, rules['write_action_prefixes']):
                findings.append(f'V-9 the S3 records read line declares write {action} as not granted')
            if action in classes.get(class_id, {}).get('actions', []):
                findings.append(f'V-9 {key} is declared not granted but the class grants it')
            if key not in missing:
                findings.append(f'V-9 {key} is declared not granted and no gap names it')
        for key in missing:
            if key not in item.get('not_granted', []):
                findings.append(f'V-9 gap names {key} but the S3 records read line does not declare it as not granted')
        for class_id, actions in item['needs'].items():
            if class_id not in ('P-1', 'P-2'):
                findings.append(f'V-9 the S3 records read line uses class {class_id}')
            for action in actions:
                if is_write(action, rules['write_action_prefixes']):
                    findings.append(f'V-9 the S3 records read line requires write {action}')
    return findings


def check_hom_block(matrix, workflow_texts):
    """V-12: the HOM role block of D57 and the HOM functions that plan a workflow not yet installed."""
    block = matrix.get('role_hom')
    if not isinstance(block, dict):
        return ['V-12 the matrix must declare the HOM role block (D57: one role per account)']
    findings = []
    if block.get('environment') != HOM:
        findings.append('V-12 the HOM role block must declare environment HOM')
    if block.get('external_to_iac') is not True:
        findings.append('V-12 the HOM role is external to the IaC (D57) and the block must say so')
    status = block.get('status')
    if status not in ('NAO_PROVISIONADA', 'READ_BACK'):
        findings.append(f'V-12 the HOM role status {status!r} is neither NAO_PROVISIONADA nor READ_BACK')
    if status == 'READ_BACK' and not hom_provisioned(matrix):
        findings.append('V-12 the HOM role is declared READ_BACK without a verifiable reference to the record of the '
                        'read-back (read_back.issue_comment, policy_sha256, trust_sha256): declared, not proved')
    provisioned = hom_provisioned(matrix)
    installed = {item['file'] for item in matrix['workflows']}
    on_disk = set(workflow_texts or ())
    # These entrypoints still require the role when a candidate removes or materializes its plan.
    guarded_names = set(HOM_ENTRYPOINTS)
    seen = set()
    for function in matrix['functions']:
        planned = function.get('planned_workflows', [])
        if (planned or function.get('planned_needs')) and (function['env'] != HOM or provisioned):
            reason = 'only HOM functions plan' if function['env'] != HOM else 'a provisioned role moves the plan into needs and workflows'
            findings.append(f'V-12 {function["id"]}: planned needs or workflows not allowed ({reason})')
        for entry in planned:
            name = entry['file']
            if name in seen:
                findings.append(f'V-12 {name}: planned twice')
            seen.add(name)
            if name in installed:
                findings.append(f'V-12 {name}: planned and also installed in the matrix')
            guarded_names.add(name)
            if entry.get('installed') is not False:
                findings.append(f'V-12 {name}: a planned workflow must be marked installed false')
            if sorted(entry.get('triggers', [])) != ['workflow_dispatch']:
                findings.append(f'V-12 {name}: a planned privileged workflow runs only by workflow_dispatch')
    if not provisioned:
        findings += [f'V-12 {name}: installed in the workflows folder before the HOM role was read back'
                     for name in sorted(guarded_names & on_disk)]
    return findings


def scan_local_reuse(text):
    """True when a workflow uses a local action (a ``./`` path other than a reusable workflow)."""
    for line in text.splitlines():
        if line.lstrip().startswith('#'):
            continue
        if re.search(r"""(?:^|[\s{,])['"]?uses['"]?\s*:\s*['"]?\./(?!\.github/workflows/)""", line):
            return True
    return False


def check_binding(matrix, workflow_texts, local_actions):
    """V-11: the binding between functions, workflows and the role is closed in both directions."""
    findings = []
    declared = {item['file']: item for item in matrix['workflows']}
    functions = {item['id']: item for item in matrix['functions']}
    for function in matrix['functions']:
        needs = function['needs']
        carried = function.get('carried_by', [])
        own = [declared[name] for name in function['workflows'] if name in declared]
        if needs:
            if not function['workflows'] and not carried and not function.get('consumed_by'):
                findings.append(f'V-11 {function["id"]}: needs the role and has no workflow, carrier or consumer')
            if function['workflows'] and not any(item['assumes_role'] for item in own):
                findings.append(f'V-11 {function["id"]}: needs the role but none of its workflows assumes it')
            for name in carried:
                carrier = declared.get(name)
                if carrier is None or not carrier['assumes_role']:
                    findings.append(f'V-11 {function["id"]}: carrier {name} is not a workflow that assumes the role')
                    continue
                covered = functions[carrier['function']]['needs'] if carrier['function'] in functions else {}
                for class_id, actions in needs.items():
                    for action in sorted(set(actions) - set(covered.get(class_id, []))):
                        findings.append(f'V-11 {function["id"]}: carrier {name} does not cover {action}@{class_id}')
        elif carried:
            findings.append(f'V-11 {function["id"]}: carried_by on a function that needs nothing')
    for name, text in sorted((workflow_texts or {}).items()):
        entry = declared.get(name)
        if scan_local_reuse(text) and not (entry and entry['assumes_role']):
            findings.append(f'V-11 {name}: uses a local action, which may assume the role, and the matrix says it does not')
    for name, text in sorted((local_actions or {}).items()):
        if ROLE_ASSUMPTION.search(text):
            findings.append(f'V-11 {name}: a local action assumes the role out of sight of the workflow scan')
    return findings


def excess(matrix):
    """What the role grants beyond what each function needs: the size of R-ISOL (information)."""
    classes = _classes(matrix)
    class_env = _class_env(matrix)
    out = {}
    for function in matrix['functions']:
        if not function['needs']:
            continue
        used = {class_env[class_id] for class_id in function['needs'] if class_id in class_env}
        granted = {f'{action}@{item["id"]}' for item in classes.values() if class_env[item['id']] in used
                   for action in item['actions']}
        needed = {f'{action}@{class_id}' for class_id, actions in function['needs'].items() for action in actions}
        out[function['id']] = sorted(granted - needed)
    return out


def reconcile_effective(matrix, document):
    """E-1 to E-5: compare the matrix with what a read-only hosted probe observed with the role.

    ``document`` is ``{"schema": "identity-effective-observations/v1", "role_environment": "DEV",
    "scope": "full" | ["action@class", ...], "observations": [{"action": ..., "class": ..., "result":
    "ALLOWED" | "DENIED" | "ERROR"}]}``. An empty document, a document without scope, an unknown scope key or
    a result that is none of the three is an input error. ERROR is inconclusive and never counts as a pass;
    contradictory observations of one action are inconclusive; an action in scope that was not observed is E-5
    (scope "full" is every read action the role grants and every action a gap declares absent). Write actions are
    not probed. Exit 0 therefore means: the claimed scope was observed and agrees with the matrix."""
    if not isinstance(document, dict) or document.get('schema') != 'identity-effective-observations/v1':
        raise InputError('observations: schema must be identity-effective-observations/v1')
    environment = document.get('role_environment')
    roles = {role.get('environment', 'DEV'): role for role in _roles(matrix)}
    if environment not in roles:
        raise InputError(f'observations: no role for environment {environment!r}')
    rows = document.get('observations')
    if not isinstance(rows, list) or not rows or not all(isinstance(item, dict) for item in rows):
        raise InputError('observations: the list of observations is missing or empty')
    classes = {item['id']: item for item in roles[environment]['classes']}
    absent = {key for gap in matrix.get('gaps', []) if gap.get('env', 'DEV') == environment
              for key in gap.get('missing_actions', [])}
    prefixes = matrix['rules']['write_action_prefixes']
    known = {f'{action}@{item["id"]}' for item in classes.values() for action in item['actions']} | absent
    scope = document.get('scope')
    if scope == 'full':
        required = {key for key in known if not is_write(key.split('@', 1)[0], prefixes)}
    elif isinstance(scope, list) and scope and all(isinstance(key, str) for key in scope):
        required = set(scope)
        if required - known:
            raise InputError(f'observations: scope names keys the matrix does not know: {sorted(required - known)}')
    else:
        raise InputError('observations: scope must be "full" or a non-empty list of action@class keys')
    results = {}
    for item in rows:
        action, class_id, result = item.get('action'), item.get('class'), item.get('result')
        if result not in ('ALLOWED', 'DENIED', 'ERROR'):
            raise InputError(f'observations: result of {action}@{class_id} is {result!r}')
        results.setdefault(f'{action}@{class_id}', set()).add(result)
    findings = []
    for key in sorted(results):
        action, _, class_id = key.partition('@')
        seen = results[key]
        if len(seen) > 1:
            findings.append(f'E-4 {key}: contradictory observations {sorted(seen)}, inconclusive')
            continue
        result = next(iter(seen))
        if result == 'ERROR':
            findings.append(f'E-4 {key}: inconclusive observation (ERROR is never a pass)')
        elif key in absent and result == 'ALLOWED':
            findings.append(f'E-2 {key}: declared absent by a gap but observed ALLOWED; update the matrix')
        elif key in absent:
            continue  # absence confirmed
        elif action in classes.get(class_id, {}).get('actions', []):
            if result == 'DENIED':
                findings.append(f'E-1 {key}: the matrix grants it but the role was DENIED')
        elif result == 'ALLOWED':
            findings.append(f'E-3 {key}: observed ALLOWED but the matrix does not grant it')
    findings += [f'E-5 {key}: in the claimed scope and not observed' for key in sorted(required - set(results))]
    return findings, sorted(known - set(results))


def valid_recovery_transition(record, owners):
    """The sole staged transition, including its exact predecessor and a reference to the recorded decision.

    Reviewers authenticate the referenced decision on issue #234. A comment number is not authorization
    by itself: only a record already in the protected base can authorize the next change of owners.
    """
    return (isinstance(record, dict) and set(record) == {'issue_234_comment', 'function', 'writes'}
            and type(HOM_RECOVERY_DECISION) is int and HOM_RECOVERY_DECISION >= 1_000_000
            and type(record['issue_234_comment']) is int and record['issue_234_comment'] == HOM_RECOVERY_DECISION
            and record['function'] == 'recover_hom' and record['writes'] == sorted(RECOVERY_WRITES)
            and all(owners.get(key) == previous for key, previous in RECOVERY_WRITES.items()))


def consumes_recovery_transition(candidate, base):
    """Only the reviewed three-edge change can consume the record. V-4 still uses the base's owners."""
    old = base.get('exclusive_writes', {})
    if RECOVERY_TRANSITION in candidate or not valid_recovery_transition(base.get(RECOVERY_TRANSITION), old):
        return False
    expected = dict(old)
    for key, previous in RECOVERY_WRITES.items():
        expected[key] = sorted([*previous, 'recover_hom'])
    return candidate.get('exclusive_writes') == expected


def compare_rules(candidate, base):
    """The candidate may not weaken the rules of the base (V-10)."""
    findings = []
    for key in ('write_action_prefixes', 'forbidden_services', 'forbidden_actions',
                'forbidden_in_production', 'untrusted_triggers', 'production_classes'):
        removed = set(base.get(key, [])) - set(candidate.get(key, []))
        if removed:
            findings.append(f'V-10 rules.{key}: candidate removes {sorted(removed)}')
    old = base.get('exclusive_writes', {})
    if RECOVERY_TRANSITION in candidate:
        record = candidate[RECOVERY_TRANSITION]
        if not valid_recovery_transition(record, old) or candidate.get('exclusive_writes') != old:
            findings.append('V-10 HOM recovery: staging requires the exact owners, writes, function and decision reference')
        if RECOVERY_TRANSITION in base and record != base[RECOVERY_TRANSITION]:
            findings.append('V-10 HOM recovery: the staged decision cannot be replaced in place')
    consumes = consumes_recovery_transition(candidate, base)
    for key, owners in old.items():
        wider = set(candidate.get('exclusive_writes', {}).get(key, [])) - set(owners)
        if key not in candidate.get('exclusive_writes', {}):
            findings.append(f'V-10 rules.exclusive_writes: candidate drops {key}')
        elif wider and not consumes:
            findings.append(f'V-10 rules.exclusive_writes {key}: candidate adds owners {sorted(wider)}')
    return findings


def _derived_exempt(base_matrix):
    """The exempt classes of a base that predates ``destructive_exempt_classes``: its test classes that carry a
    destructive action, by the name pattern. Used only to read the base; a change never chooses its own."""
    if base_matrix is None:
        return []
    destructive = set(base_matrix['rules'].get('forbidden_in_production', []))
    return sorted(item['id'] for role in _roles(base_matrix) for item in role['classes']
                  if TEST_CLASS.match(item['id']) and destructive & set(item['actions']))


def _base_exempt_map(base, base_matrix):
    """The exemption of the base as class -> sorted destructive actions, derived from its classes when the base
    names only classes (or nothing)."""
    if isinstance(base.get('destructive_exempt_actions'), dict):
        return {key: sorted(value) for key, value in base['destructive_exempt_actions'].items()}
    classes = base['destructive_exempt_classes'] if 'destructive_exempt_classes' in base else _derived_exempt(base_matrix)
    destructive = set(base.get('forbidden_in_production', []))
    actions = {item['id']: set(item['actions']) for role in _roles(base_matrix) for item in role['classes']} if base_matrix else {}
    return {key: sorted(actions.get(key, set()) & destructive) for key in classes}


def effective_rules(candidate, base, base_matrix=None):
    """The rules the candidate is judged by: the base's, plus what the candidate adds to the restrictive lists.

    ``exclusive_writes``, ``destructive_exempt_actions`` (and its older form ``destructive_exempt_classes``) and
    ``pull_request_target_allowed`` are the base's only (each widens what is allowed): the owner of a write that the
    base does not know, an exemption the base does not give, or a pull_request_target file the base does not name is
    not taken from the change that introduces it, so the write is refused (V-4), the class (V-1) or the file (V-6)
    until the key has landed in a change that does not use it. The result is never looser than the base."""
    rules = {key: value for key, value in base.items()}
    for key in ('write_action_prefixes', 'forbidden_services', 'forbidden_actions', 'forbidden_in_production',
                'untrusted_triggers', 'production_classes'):
        rules[key] = sorted(set(base.get(key, [])) | set(candidate.get(key, [])))
    exempt = _base_exempt_map(base, base_matrix)
    rules['destructive_exempt_actions'] = exempt
    rules['destructive_exempt_classes'] = sorted(exempt)
    rules['pull_request_target_allowed'] = {name: sorted(digests) for name, digests in allowed_gate_map(base).items()}
    rules['secret_read_exempt_actions'] = {key: sorted(value) for key, value in secret_map(base).items()}
    rules['secret_read_exempt_workflows'] = {key: sorted(value) for key, value in secret_workflow_map(base).items()}
    return rules


def exemption_widening(candidate_rules, effective):
    """V-10 findings for a candidate whose exemption or pull_request_target allowance is wider than the base's."""
    findings = []
    base_map = exempt_map(effective)
    for class_id, actions in sorted(exempt_map(candidate_rules).items()):
        if class_id not in base_map:
            findings.append(f'V-10 rules.destructive_exempt_actions: candidate adds the class {class_id}')
        elif base_map[class_id] is not None and (actions is None or not actions <= base_map[class_id]):
            extra = sorted(actions - base_map[class_id]) if actions is not None else ['the whole class']
            findings.append(f'V-10 rules.destructive_exempt_actions {class_id}: candidate adds {extra}')
    base_secret = secret_map(effective)
    for class_id, actions in sorted(secret_map(candidate_rules).items()):
        if class_id not in base_secret:
            findings.append(f'V-10 rules.secret_read_exempt_actions: candidate adds the class {class_id}')
        elif not actions <= base_secret[class_id]:
            findings.append(f'V-10 rules.secret_read_exempt_actions {class_id}: candidate adds '
                            f'{sorted(actions - base_secret[class_id])}')
    return findings


def inert_additions(candidate_rules, effective):
    """What the candidate adds to ``pull_request_target_allowed`` (a name, or a pinned digest). It has no effect
    until the base has it, because the rules applied are the base's only, so it is not a violation: it is the
    inert first step of the two-PR path to change the protected gate, and only the review sees it. Printed as INFO."""
    base_map, notes = allowed_gate_map(effective), []
    for name, digests in sorted(allowed_gate_map(candidate_rules).items()):
        added = sorted(digests - base_map.get(name, set())) if name in base_map else ['the name']
        if added:
            notes.append(f'rules.pull_request_target_allowed {name}: candidate adds {added}, inert until the base has it')
    base_secret = secret_workflow_map(effective)
    for class_id, names in sorted(secret_workflow_map(candidate_rules).items()):
        added = sorted(names - base_secret.get(class_id, frozenset()))
        if added:
            notes.append(f'rules.secret_read_exempt_workflows {class_id}: candidate adds {added}, inert until the base has it')
    return notes


def verify(matrix, base_matrix=None, workflow_texts=None, local_actions=None):
    """Run every check.

    Without ``base_matrix`` the rules are the matrix's own (development only). With it, the candidate's rules are
    compared with the base (V-10) and the rules applied are ``effective_rules``: never looser than the base's."""
    findings = []
    rules = matrix['rules']
    if base_matrix is not None:
        findings += compare_rules(matrix['rules'], base_matrix['rules'])
        rules = effective_rules(matrix['rules'], base_matrix['rules'], base_matrix)
        findings += exemption_widening(matrix['rules'], rules)
    findings += check_role(matrix, rules)
    findings += check_functions(matrix, rules)
    findings += check_workflows(matrix, rules, workflow_texts)
    findings += check_trust(matrix)
    findings += check_hom_and_s3(matrix, rules)
    findings += check_binding(matrix, workflow_texts, local_actions)
    findings += check_hom_block(matrix, workflow_texts)
    return findings


def _git_show(root, ref, path):
    done = subprocess.run(['git', '-C', str(root), 'show', f'{ref}:{path}'], capture_output=True,
                          text=True, check=False)
    if done.returncode != 0:
        raise InputError(f'cannot read {path} at {ref}')
    return done.stdout


def _read_workflows(directory):
    path = Path(directory)
    if not path.is_dir():
        raise InputError(f'workflows directory not found: {directory}')
    # Bytes decoded as they are (no newline translation): the pin of the protected gate is a digest of exact content.
    return {item.name: item.read_bytes().decode('utf-8') for item in sorted(path.iterdir())
            if item.is_file() and item.suffix.lower() in ('.yml', '.yaml')}


def _read_local_actions(root):
    """Files of ``.github/actions`` (composite actions): they can assume the role out of sight of the scan."""
    base = Path(root) / '.github' / 'actions'
    if not base.is_dir():
        return {}
    return {str(item.relative_to(root)): item.read_text(encoding='utf-8') for item in sorted(base.rglob('*'))
            if item.is_file() and item.suffix.lower() in ('.yml', '.yaml')}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split('\n', 1)[0])
    parser.add_argument('--repo-root', default='.')
    parser.add_argument('--base-ref', default=None, help='read the rules from the matrix at this ref')
    parser.add_argument('--base-matrix', default=None,
                        help='read the rules of the BASE from this matrix file instead of a git ref (the protected '
                             'gate has the PR as plain data, not as a git repository)')
    parser.add_argument('--workflows-dir', default=None)
    parser.add_argument('--observations', default=None,
                        help='JSON of a read-only hosted probe, compared with the matrix (E-1 to E-4)')
    args = parser.parse_args(argv)
    root = Path(args.repo_root)
    try:
        matrix = json.loads((root / MATRIX).read_text(encoding='utf-8'))
        if args.base_ref and args.base_matrix:
            raise InputError('--base-ref and --base-matrix are exclusive')
        base = json.loads(_git_show(root, args.base_ref, MATRIX)) if args.base_ref else (
            json.loads(Path(args.base_matrix).read_text(encoding='utf-8')) if args.base_matrix else None)
        texts = _read_workflows(args.workflows_dir or root / WORKFLOWS)
        local_actions = _read_local_actions(root)
        observations = (json.loads(Path(args.observations).read_text(encoding='utf-8'))
                        if args.observations else None)
    except (OSError, ValueError, InputError) as error:
        print(f'input error: {error}', file=sys.stderr)
        return 2
    findings = verify(matrix, base, texts, local_actions)
    if base is not None:
        for note in inert_additions(matrix['rules'], effective_rules(matrix['rules'], base['rules'], base)):
            print(f'INFO inert first step: {note}')
    if observations is not None:
        try:
            effective, unobserved = reconcile_effective(matrix, observations)
        except InputError as error:
            print(f'input error: {error}', file=sys.stderr)
            return 2
        findings += effective
        print(f'INFO effective: scope {observations.get("scope")!r}; {len(unobserved)} known action(s) not observed '
              f'(writes are proven by runs)')
    for finding in findings:
        print(f'VIOLATION {finding}')
    for function, extra in excess(matrix).items():
        print(f'INFO R-ISOL {function}: role grants {len(extra)} action(s) it does not need')
    print(f'{len(findings)} violation(s)')
    return 1 if findings else 0


if __name__ == '__main__':
    sys.exit(main())
