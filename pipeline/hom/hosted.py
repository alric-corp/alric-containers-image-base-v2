"""Prepare a fresh runner from the protected checkout and run the pinned promotion entry point."""
import configparser
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
STEPS = (
    'Install the pinned CLI (KI-16, slice 2)',
    'Read back the CLI identity (CL-17 §3.2.8)',
    'Install the pinned AWS SDK into the CLI venv',
    'Option B - install the pinned cosign and Trivy, the Trivy DB and the trusted root',
    'Option B - prove the no-network namespace has only loopback and no route',
)


def require(ok, message):
    if not ok:
        raise SystemExit(message)


def step(text, name):
    label = '      - name: ' + name + '\n'
    require(text.count(label) == 1, 'shared workflow step not unique')
    lines = text.split(label)[1].split('\n      - name: ', 1)[0].split('        run: |\n', 1)[1].splitlines()
    body = []
    for line in lines:
        if line.strip() and not line.startswith(' ' * 10):
            break
        body.append(line[10:])
    require(body and any(body), 'empty shared setup step')
    return '\n'.join(body).rstrip() + '\n'


def main(mode):
    env = os.environ
    recovery = mode in ('plan-recovery', 'recover', 'read-recovery')
    workflow = 'recover-hom' if recovery else 'approve-policy-hom' if mode == 'approve' else 'promote-hom'
    require((recovery or mode in ('approve', 'copy', 'verify')) and env.get('GITHUB_EVENT_NAME') == 'workflow_dispatch'
            and env.get('GITHUB_REF') == 'refs/heads/develop' and env.get('GITHUB_REF_PROTECTED') == 'true'
            and env.get('GITHUB_WORKFLOW_REF') ==
                f'alric-corp/alric-containers-image-base-v2/.github/workflows/{workflow}.yml@refs/heads/develop',
            'protected promotion workflow required')
    actual = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    require(actual == env['DISPATCH_SHA'] == env['GITHUB_SHA']
            and not subprocess.check_output(['git', 'status', '--porcelain'], cwd=ROOT), 'dirty or wrong checkout')
    raw = env['FACTORY_V2_HOM_FOUNDATION'].encode()
    pin = ROOT / 'pipeline/hom/foundation.sha256'
    require(json.loads((ROOT / 'policies/promotion/HOM.json').read_bytes())['enabled'] is True,
            'HOLD: HOM policy disabled')
    require(pin.is_file() and hashlib.sha256(raw).hexdigest() == pin.read_text().strip(), 'HOLD: #41 inventory')
    foundation = json.loads(raw)
    expected_window = foundation['recovery_execution']['window'] if mode in ('recover', 'read-recovery') else foundation['window']
    window = expected_window if mode == 'approve' else env['DISPATCH_WINDOW']
    require(re.fullmatch('[a-z0-9][a-z0-9-]{2,62}', window) and window == expected_window, 'invalid window')
    # No token or installation until the protected gate and inputs have been checked.
    run_fields = [] if recovery else ['DEV_APPROVAL_RUN', 'DEV_READ_RUN' if mode == 'approve' else 'HOM_APPROVAL_RUN']
    for key in ['RELEASE', *run_fields]:
        require(re.fullmatch('r[1-9][0-9]*-a[1-9][0-9]*', env[key]), 'invalid run or release')
    ops = [env['SOURCE_OP']] if recovery else env['DEV_OPERATIONS'].split()
    require(len(ops) == 1 and re.fullmatch('op-promote-r[1-9][0-9]*-a[1-9][0-9]*', ops[0]),
            'invalid source operation')
    if mode == 'plan-recovery':
        require(not env.get('RECOVERY_OPERATION') and env['GITHUB_RUN_ATTEMPT'] == '1',
                'a recovery plan requires a fresh attempt and cannot resume an operation')
    text = (ROOT / '.github/workflows/promote-dev.yml').read_text()
    with tempfile.TemporaryDirectory(dir=env['RUNNER_TEMP']) as folder:
        area = Path(folder)
        foundation_file = area / 'foundation.json'
        foundation_file.write_bytes(raw)
        for i, name in enumerate(STEPS):
            script = area / f'shared-{i}.sh'
            script.write_text(step(text, name))
            subprocess.run(['bash', '--noprofile', '--norc', '-eo', 'pipefail', script], check=True)
        # The same fresh-token helper as DEV; extract its sole literal heredoc.
        prepare = step(text, 'Prepare the configuration and the profiles')
        start = 'cat > "$base/bin/oidc_token.py" <<\'PY\'\n'
        require(prepare.count(start) == 1, 'missing shared OIDC helper')
        token_helper = area / 'oidc.py'
        token_helper.write_text(prepare.split(start, 1)[1].split('\nPY\n', 1)[0] + '\n')
        python = Path(env['RUNNER_TEMP']) / 'factory-v2/venv/bin/python'
        # Retry attempts of the same hosted run keep one operation binding across fresh sessions.
        run = 'r' + env['GITHUB_RUN_ID'] + '-a' + env['GITHUB_RUN_ATTEMPT']
        if mode == 'plan-recovery':
            op = 'op-recover-' + run
        elif recovery:
            op = env.get('RECOVERY_OPERATION') or 'op-recover-r' + env['GITHUB_RUN_ID'] + '-a1'
        elif mode == 'copy':
            op = 'op-promote-r' + env['GITHUB_RUN_ID'] + '-a1'
        elif mode == 'approve':
            op = 'op-promote-' + run
        else:
            op = env['OPERATION']
        public = Path(env['RUNNER_TEMP']) / 'factory-v2/hom-reports'
        common = ['--release', env['RELEASE'], '--operation', op, '--window', window,
                  '--foundation', str(foundation_file)]
        if recovery:
            common += ['--source-op', ops[0], '--reason', env['RECOVERY_REASON']]
        else:
            common += ['--dev-operation', ops[0], '--dev-approval-run', env['DEV_APPROVAL_RUN']]
            if mode == 'approve':
                common += ['--dev-read-run', env['DEV_READ_RUN'], '--output-dir', str(public)]
            else:
                common += ['--hom-approval-run', env['HOM_APPROVAL_RUN']]

        def invoke(command, *extra):
            with tempfile.TemporaryDirectory(dir=area) as private:
                base = Path(private)
                aws = configparser.RawConfigParser()
                lines = ['schema_version = 1']
                environments = [('HOM', 'sa-east-1')] if recovery else [('DEV', 'us-east-1'), ('HOM', 'sa-east-1')]
                for label, region in environments:
                    profile = 'factory-v2-' + label.lower() + '-operator'
                    tok = base / (label + '.jwt')
                    prefix = 'FACTORY_V2_' + label + '_'
                    role, account, bucket = (env[prefix + s] for s in ('OPERATOR_ROLE_ARN', 'ACCOUNT', 'RECORDS_BUCKET'))
                    require(re.fullmatch(r'arn:aws:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_-]{1,64}', role)
                            and role.split(':')[4] == account and re.fullmatch('[a-z0-9.-]{3,63}', bucket),
                            'invalid AWS binding')
                    aws['profile ' + profile] = dict(role_arn=role, web_identity_token_file=str(tok), region=region,
                        role_session_name=f'github-r{env["GITHUB_RUN_ID"]}-a{env["GITHUB_RUN_ATTEMPT"]}-{command}-{label}')
                    subprocess.run([sys.executable, '-I', token_helper, tok], check=True)
                    section = 'environments.' + label
                    lines += ['[' + section + ']', 'account = ' + json.dumps(account), 'region = ' + json.dumps(region),
                              'profile = ' + json.dumps(profile), 'role_arn = ' + json.dumps(role),
                              'clock = "system"', 'policies_dir = ' + json.dumps(str(ROOT / 'policies')),
                              'authorized_window = ' + json.dumps(window),
                              '[' + section + '.records]', 'bucket = ' + json.dumps(bucket), 'base_prefix = ""',
                              'policy_deny_sids = ' + json.dumps(foundation['policy_deny_sids'][label]),
                              '[' + section + '.registry]', 'repository_prefix = ' +
                              json.dumps('image-base-' if label == 'DEV' else foundation['repository_prefix'])]
                config = base / 'factory.toml'
                config.write_text('\n'.join(lines) + '\n')
                with (base / 'profiles').open('w') as f:
                    aws.write(f)
                active = {k: v for k, v in env.items() if not k.startswith(('AWS_', 'ACTIONS_ID_TOKEN_'))}
                active.update(AWS_CONFIG_FILE=str(base / 'profiles'), AWS_SHARED_CREDENTIALS_FILE=str(base / 'empty'),
                              AWS_EC2_METADATA_DISABLED='true')
                entrypoint = 'pipeline/hom/recovery_dispatch.py' if recovery else 'pipeline/scripts/promote_hom.py'
                cmd = [python, '-I', ROOT / entrypoint, command, '--config', config, *common, *extra]
                result = subprocess.run(cmd, env=active, stdout=subprocess.PIPE, check=False, text=True)
                report = json.loads(result.stdout)
                print(json.dumps(report, sort_keys=True), flush=True)
            require(result.returncode == 0 or (command == 'plan-recovery' and result.returncode == 2
                                              and report.get('result') == 'REFUSED'),
                    'HOLD: see sanitized promotion outcome')
                return report

        if mode == 'plan-recovery':
            report = invoke(mode)
            require(report.get('result') in ('VALID', 'REFUSED'), 'invalid recovery plan outcome')
            report.update(record='hom-recovery-plan', schema_version=1, revision=actual, run=run,
                          operation=op, release=env['RELEASE'], source_op=ops[0], window=window,
                          foundation_sha256=hashlib.sha256(raw).hexdigest())
            public.mkdir()
            (public / 'recovery-plan.json').write_text(json.dumps(report, sort_keys=True) + '\n')
            require(report['result'] == 'VALID', 'HOM recovery plan refused; see receipt')
        elif mode == 'recover':
            invoke(mode)
            with open(env['GITHUB_OUTPUT'], 'a') as output:
                output.write(f'operation={op}\n')
        elif mode == 'read-recovery':
            report = invoke(mode)
            require(report['result'] == 'RECOVERED', 'independent recovery reading incomplete')
            report.update(record='hom-recovery-attestation', schema_version=1, revision=actual, run=run)
            public.mkdir()
            (public / 'recovery.json').write_text(json.dumps(report, sort_keys=True) + '\n')
        elif mode == 'copy':
            plan = invoke('plan')['plan_sha256']
            invoke('execute', '--plan-sha256', plan)
            with open(env['GITHUB_OUTPUT'], 'a') as output:
                output.write(f'plan={plan}\noperation={op}\n')
        elif mode == 'approve':
            report = invoke('approve')
            with open(env['GITHUB_OUTPUT'], 'a') as output:
                output.write('decision=' + report['result'] + '\n')
        else:
            report = invoke('verify', '--plan-sha256', env['PLAN_SHA256'])
            require(report['result'] == 'PROMOTED', 'HOLD: independent verification incomplete')
            report.update(record='hom-promotion-attestation', schema_version=1,
                          issuer={'actor_type': 'pipeline', 'automated': True, 'repository': env['GITHUB_REPOSITORY'],
                                  'workflow_ref': env['GITHUB_WORKFLOW_REF'], 'revision': actual, 'run': run})
            public.mkdir()
            (public / 'promotion.json').write_text(json.dumps(report, sort_keys=True) + '\n')


if __name__ == '__main__':
    main(sys.argv[1])
