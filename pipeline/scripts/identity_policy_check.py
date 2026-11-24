"""Offline check of the single-role permission matrix (#234; D53 of the Owner).

The Factory has ONE OIDC role. This check proves, from the matrix and the workflow files only
(no AWS, no network), what that role allows and what each function of the cycle requires:

  V-1  the role grants no wildcard action, no forbidden service or action, and the production
       classes carry none of the destructive actions;
  V-2  a function marked read-only requires no write action;
  V-3  every action a function requires is granted by the class the matrix names;
  V-4  no function aggregates the actions of another: a write action listed in
       ``exclusive_writes`` is required only by the functions named there;
  V-5  every workflow file maps to one function; the workflows on disk are the workflows of the
       matrix; id-token and role assumption match the declaration, and a function without AWS
       needs has no workflow that assumes the role;
  V-6  no workflow that runs on an untrusted trigger (pull request, push, ...) can obtain a
       token or assume the role: merge never runs untrusted code with a privileged credential;
  V-7  the trust declaration meets CL-10 4.6 (T-R1 to T-R6) and, because it does not tell
       workflows apart, the risk R-ISOL is declared with compensating controls;
  V-8  the HOM functions carry no class and are marked pending (RG-4: no HOM ARN in the DEV role);
  V-9  the S3 records read line exists, is read-only and uses only read actions (consumed by #237);
       the actions it needs and the role does not grant (``not_granted``) are each named by a gap.

Isolation by code verification alone is NOT a guarantee while the same role allows the
operation: the report lists, per function, the actions the role grants beyond what it needs
(``excess``). That list is information, not a failure; it is the size of R-ISOL.

The rules (forbidden sets, write prefixes, exclusive writes, untrusted triggers) are read from
the BASE ref (``--base-ref``), never from the change under review: ``compare_rules`` fails when a
candidate removes a forbidden item or widens an exclusive-write owner list.

Guarantee limits: the check reads text. It does not read the live IAM inline policy, does not
exercise an assumption and does not parse YAML (a line scan finds triggers, ``id-token`` and the
role variable; ``*.yml`` and ``*.yaml`` are read; quotes, a space before the colon and a value on
the next line are tolerated); a workflow that hides these in an anchor, an include or a reusable workflow is
not seen. any ``id-token`` value other than ``read`` or ``none`` (tag, anchor, alias) is privileged; ``permissions`` outside the block form (``write-all``, a flow map) counts as privileged;
``AWS_ROLE_ARN``, ``AWS_WEB_IDENTITY_TOKEN_FILE`` and ``configure-aws-credentials`` count as role
assumption; ``uses: ./.github/workflows/...`` in a workflow declared without the role is a violation,
but what a reused workflow does in a workflow declared WITH the role is not followed.
Run it from the BASE checkout against the candidate tree for the stronger reading.

Use:
    python identity_policy_check.py --repo-root . [--base-ref develop] [--workflows-dir DIR]
Exit code: 0 with no violation, 1 with at least one, 2 when an input cannot be read.
"""
import argparse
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


class InputError(Exception):
    """An input (matrix, base ref or workflow) cannot be read."""


def is_write(action, prefixes):
    name = action.split(':', 1)[1] if ':' in action else action
    return any(name.startswith(prefix) for prefix in prefixes)


def _classes(matrix):
    return {item['id']: item for item in matrix['role']['classes']}


def check_role(matrix, rules):
    """V-1."""
    findings = []
    production = set(rules['production_classes'])
    for item in matrix['role']['classes']:
        for action in item['actions']:
            if '*' in action or ':' not in action:
                findings.append(f"V-1 {item['id']}: action {action!r} is a wildcard or not service:Action")
            elif action.split(':', 1)[0] in rules['forbidden_services']:
                findings.append(f"V-1 {item['id']}: forbidden service in {action}")
            if action in rules['forbidden_actions']:
                findings.append(f"V-1 {item['id']}: forbidden action {action}")
            if item['id'] in production and action in rules['forbidden_in_production']:
                findings.append(f"V-1 {item['id']}: destructive action {action} in a production class")
    for item in matrix['role']['classes']:
        if item['id'] in production and item.get('env', 'DEV') == HOM:
            findings.append(f"V-8 {item['id']}: HOM class in the DEV role")
    if matrix['role'].get('count') != 1:
        findings.append('V-1 the matrix must declare exactly one role')
    return findings


def check_functions(matrix, rules):
    """V-2, V-3, V-4."""
    findings = []
    classes = _classes(matrix)
    prefixes = rules['write_action_prefixes']
    for function in matrix['functions']:
        for class_id, actions in function['needs'].items():
            granted = classes.get(class_id)
            if granted is None:
                findings.append(f"V-3 {function['id']}: unknown class {class_id}")
                continue
            for action in actions:
                if action not in granted['actions']:
                    findings.append(f"V-3 {function['id']}: {action} is not granted by {class_id}")
                if function['read_only'] and is_write(action, prefixes):
                    findings.append(f"V-2 {function['id']}: read-only function requires write {action}")
                key = f'{action}@{class_id}'
                owners = rules['exclusive_writes'].get(key)
                if owners is not None and function['id'] not in owners:
                    findings.append(f"V-4 {function['id']}: aggregates {key}, owned by {owners}")
                if owners is None and is_write(action, prefixes) and function['id'] not in (
                        'conformance_tests',):
                    findings.append(f"V-4 {function['id']}: write {key} has no declared owner")
    return findings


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
        if re.search(r'role-to-assume|OPERATOR_ROLE_ARN|AWS_ROLE_ARN|AWS_WEB_IDENTITY_TOKEN_FILE'
                     r'|configure-aws-credentials|assume-role-with-web-identity', line, re.I):
            assumes = True
        if re.search(r"""(?:^|[\s{,])['"]?uses['"]?\s*:\s*['"]?(\./|[\w.-]+/[\w.-]+/)\.github/workflows/""", line):
            reuses = True
        if re.match(r'^\s+environment:', line):
            environment = True
    return {'triggers': sorted(set(triggers)), 'id_token': id_token, 'assumes_role': assumes,
            'environment': environment, 'reuses_workflow': reuses}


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
        if 'pull_request_target' in scanned['triggers']:
            findings.append(f'V-6 {name}: uses pull_request_target')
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
        if scanned['environment']:
            findings.append(f'V-5 {name}: declares an environment, which changes the OIDC subject (CL-10 4.6)')
    return findings


def check_trust(matrix):
    """V-7."""
    findings = []
    trust = matrix['role']['trust']
    if trust.get('actions') != ['sts:AssumeRoleWithWebIdentity']:
        findings.append('V-7 T-R1: only sts:AssumeRoleWithWebIdentity is allowed')
    if trust.get('federated_providers') != 1:
        findings.append('V-7 T-R2: exactly one federated provider')
    if trust.get('audience_exact') is not True:
        findings.append('V-7 T-R3: audience must be exact')
    if trust.get('subject_immutable_ids') is not True:
        findings.append('V-7 T-R4: subject must carry the immutable owner and repository IDs')
    if trust.get('subject_wildcard_count') != 1 or trust.get('subject_wildcards_after') != 'refs/heads/':
        findings.append('V-7 T-R4: one wildcard, only after refs/heads/')
    if trust.get('session_name_is_control') is not False:
        findings.append('V-7 T-R5: the session name is not a control')
    tells_apart = trust.get('distinguishes_workflow') or trust.get('distinguishes_environment')
    risks = {item['id']: item for item in matrix.get('risks', [])}
    controls = {item['id'] for item in matrix.get('controls', [])}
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
    for function in matrix['functions']:
        if function['env'] == HOM:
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


def excess(matrix):
    """What the role grants beyond what each function needs: the size of R-ISOL (information)."""
    classes = _classes(matrix)
    granted = {f'{action}@{item["id"]}' for item in classes.values() for action in item['actions']}
    out = {}
    for function in matrix['functions']:
        if not function['needs']:
            continue
        needed = {f'{action}@{class_id}' for class_id, actions in function['needs'].items() for action in actions}
        out[function['id']] = sorted(granted - needed)
    return out


def compare_rules(candidate, base):
    """The candidate may not weaken the rules of the base (V-10)."""
    findings = []
    for key in ('write_action_prefixes', 'forbidden_services', 'forbidden_actions',
                'forbidden_in_production', 'untrusted_triggers', 'production_classes'):
        removed = set(base.get(key, [])) - set(candidate.get(key, []))
        if removed:
            findings.append(f'V-10 rules.{key}: candidate removes {sorted(removed)}')
    for key, owners in base.get('exclusive_writes', {}).items():
        wider = set(candidate.get('exclusive_writes', {}).get(key, [])) - set(owners)
        if key not in candidate.get('exclusive_writes', {}):
            findings.append(f'V-10 rules.exclusive_writes: candidate drops {key}')
        elif wider:
            findings.append(f'V-10 rules.exclusive_writes {key}: candidate adds owners {sorted(wider)}')
    return findings


def verify(matrix, base_matrix=None, workflow_texts=None):
    """Run every check. Rules come from ``base_matrix`` when given, else from the matrix itself."""
    rules = (base_matrix or matrix)['rules']
    findings = []
    if base_matrix is not None:
        findings += compare_rules(matrix['rules'], base_matrix['rules'])
    findings += check_role(matrix, rules)
    findings += check_functions(matrix, rules)
    findings += check_workflows(matrix, rules, workflow_texts)
    findings += check_trust(matrix)
    findings += check_hom_and_s3(matrix, rules)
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
    return {item.name: item.read_text(encoding='utf-8') for item in sorted(path.iterdir())
            if item.is_file() and item.suffix.lower() in ('.yml', '.yaml')}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split('\n', 1)[0])
    parser.add_argument('--repo-root', default='.')
    parser.add_argument('--base-ref', default=None, help='read the rules from the matrix at this ref')
    parser.add_argument('--workflows-dir', default=None)
    args = parser.parse_args(argv)
    root = Path(args.repo_root)
    try:
        matrix = json.loads((root / MATRIX).read_text(encoding='utf-8'))
        base = json.loads(_git_show(root, args.base_ref, MATRIX)) if args.base_ref else None
        texts = _read_workflows(args.workflows_dir or root / WORKFLOWS)
    except (OSError, ValueError, InputError) as error:
        print(f'input error: {error}', file=sys.stderr)
        return 2
    findings = verify(matrix, base, texts)
    for finding in findings:
        print(f'VIOLATION {finding}')
    for function, extra in excess(matrix).items():
        print(f'INFO R-ISOL {function}: role grants {len(extra)} action(s) it does not need')
    print(f'{len(findings)} violation(s)')
    return 1 if findings else 0


if __name__ == '__main__':
    sys.exit(main())
