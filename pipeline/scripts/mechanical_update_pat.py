"""Reads the PAT of the mechanical update from AWS Secrets Manager (#218, #241, OWNER_DECISION A3) and hands it to one child process.

Two subcommands, both fail closed (a refusal is a non-zero exit with a fixed code, never a value):

* ``check-config`` validates the two repository variables before any AWS call.
* ``run -- <command>`` reads ``AWSCURRENT`` of the secret (a JSON object with the single key ``github_pat``), masks the value, and runs the command with the PAT only in the
  environment of that one child. The child stdout goes to ``--child-stdout``; the stdout of this process carries only the
  ``::add-mask::`` line. The value is never written to a file, an output, an artifact or a cache, and never printed.

The AWS credentials come from the OIDC step of the job (the shared OIDC role of the pipeline, from the repository variable ``FACTORY_V2_DEV_OPERATOR_ROLE_ARN``); no access key is
read or accepted here. The child does not receive the AWS credentials or the secret id. The module holds no account number, no ARN and no
secret name: both come from the repository variables ``MECHANICAL_UPDATE_PAT_SECRET_ID`` and ``FACTORY_V2_DEV_OPERATOR_ROLE_ARN`` (the second already exists for the other workflows).
shortcut: the PAT format check accepts only the classic (ghp_) and fine-grained (github_pat_) forms; widen it when the Owner changes the kind.
"""
import argparse
import json
import os
import re
import subprocess
import sys

REGION = 'us-east-1'
SECRET_VAR = 'MECHANICAL_UPDATE_PAT_SECRET_ID'
ROLE_VAR = 'FACTORY_V2_DEV_OPERATOR_ROLE_ARN'
CREDENTIAL_ENV = 'FACTORY_MECHANICAL_UPDATE_PAT'
PAT_KEY = 'github_pat'
SECRET_ID = re.compile(r'[A-Za-z0-9/_+=.@-]{1,512}|arn:aws:secretsmanager:[a-z0-9-]+:[0-9]{12}:secret:[A-Za-z0-9/_+=.@-]{1,512}')
ROLE_ARN = re.compile(r'arn:aws:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_/-]{1,512}')
PAT_FORMAT = re.compile(r'ghp_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,255}')

SESSION_VARS = ('AWS_ACCESS_KEY_ID', 'AWS_SECRET_ACCESS_KEY', 'AWS_SESSION_TOKEN')
EXIT_CONFIG, EXIT_SECRET, EXIT_CHILD_START = 64, 65, 66
AWS_COMMAND = ['aws', 'secretsmanager', 'get-secret-value', '--version-stage', 'AWSCURRENT', '--region', REGION,
               '--query', 'SecretString', '--output', 'text']


class Refused(Exception):
    """A fail-closed refusal: ``code`` is the exit, ``reason`` a fixed word that never contains a value."""

    def __init__(self, code, reason):
        super().__init__(reason)
        self.code, self.reason = code, reason


def config(environ):
    """The validated (secret_id, role_arn); absent, blank, wildcard or malformed is a refusal."""
    secret_id, role = environ.get(SECRET_VAR, ''), environ.get(ROLE_VAR, '')
    if not secret_id.strip():
        raise Refused(EXIT_CONFIG, 'SECRET_ID_MISSING')
    if not role.strip():
        raise Refused(EXIT_CONFIG, 'ROLE_ARN_MISSING')
    if '*' in secret_id or not SECRET_ID.fullmatch(secret_id):
        raise Refused(EXIT_CONFIG, 'SECRET_ID_INVALID')
    if '*' in role or not ROLE_ARN.fullmatch(role):
        raise Refused(EXIT_CONFIG, 'ROLE_ARN_INVALID')
    return secret_id, role


def classify(stderr):
    """A fixed reason from the AWS error text; the text itself is never echoed."""
    text = (stderr or '').lower()
    for needle, reason in (('kms', 'KMS_ERROR'), ('decryptionfailure', 'KMS_ERROR'), ('accessdenied', 'ACCESS_DENIED'),
                           ('resourcenotfound', 'SECRET_NOT_FOUND'), ('invalididentitytoken', 'OIDC_FAILURE'), ('webidentity', 'OIDC_FAILURE'),
                           ('unable to locate credentials', 'NO_CREDENTIALS'), ('expiredtoken', 'NO_CREDENTIALS'),
                           ('could not connect', 'UNREACHABLE'), ('throttl', 'UNREACHABLE')):
        if needle in text:
            return reason
    return 'AWS_ERROR'


def aws_env(environ):
    """The environment of the aws call: only what it needs, from the OIDC step."""
    keep = ('PATH', 'HOME', 'AWS_ACCESS_KEY_ID', 'AWS_SECRET_ACCESS_KEY', 'AWS_SESSION_TOKEN', 'AWS_REGION', 'AWS_DEFAULT_REGION')
    out = {k: environ[k] for k in keep if k in environ}
    out['AWS_DEFAULT_REGION'] = REGION
    out['AWS_PAGER'] = ''
    return out


def read_secret(environ, runner=subprocess.run):
    """The PAT from ``AWSCURRENT``; every failure mode is a ``Refused`` with a fixed reason."""
    secret_id, _ = config(environ)
    if not all(environ.get(name, '').strip() for name in SESSION_VARS):
        raise Refused(EXIT_SECRET, 'NO_CREDENTIALS')       # an incomplete session never reaches the CLI (Codex A, #428 P3)
    try:
        done = runner(AWS_COMMAND + ['--secret-id', secret_id], env=aws_env(environ), capture_output=True, text=True, timeout=60, check=False)
    except (OSError, subprocess.SubprocessError):
        raise Refused(EXIT_SECRET, 'AWS_CLI_UNAVAILABLE') from None
    if done.returncode != 0:
        raise Refused(EXIT_SECRET, classify(done.stderr))
    return pat_from(done.stdout[:-1] if done.stdout.endswith('\n') else done.stdout)


def _no_duplicates(pairs):
    keys = [k for k, _ in pairs]
    if len(set(keys)) != len(keys):
        raise Refused(EXIT_SECRET, 'SECRET_KEY_DUPLICATE')
    return dict(pairs)


def pat_from(text):
    """The PAT of the ``SecretString``: a JSON object whose only key is exactly ``github_pat``; anything else is a refusal.

    Decision: an extra key (including a case or whitespace variant such as ``GITHUB_PAT``) is ambiguous about which value is the PAT, so it is refused
    like a duplicate key; the secret holds one key and nothing else. A value is never echoed, only a fixed reason.
    """
    if not text.strip() or text.strip() == 'None':
        raise Refused(EXIT_SECRET, 'SECRET_EMPTY')
    try:
        data = json.loads(text, object_pairs_hook=_no_duplicates)
    except Refused:
        raise
    except (ValueError, RecursionError):
        raise Refused(EXIT_SECRET, 'SECRET_JSON_INVALID') from None
    if not isinstance(data, dict):
        raise Refused(EXIT_SECRET, 'SECRET_NOT_OBJECT')
    if PAT_KEY not in data:
        raise Refused(EXIT_SECRET, 'SECRET_KEY_MISSING')
    if len(data) != 1:
        raise Refused(EXIT_SECRET, 'SECRET_KEY_UNEXPECTED')
    value = data[PAT_KEY]
    if not isinstance(value, str) or not value.strip():
        raise Refused(EXIT_SECRET, 'SECRET_VALUE_INVALID')
    if not PAT_FORMAT.fullmatch(value):
        raise Refused(EXIT_SECRET, 'SECRET_FORMAT_INVALID')
    return value


def child_env(environ, value):
    """The environment of the child: no AWS credentials, no secret id, no role; the PAT under its one name."""
    out = {k: v for k, v in environ.items() if not k.startswith(('AWS_', 'ACTIONS_ID_TOKEN')) and k not in (SECRET_VAR, ROLE_VAR)}
    out[CREDENTIAL_ENV] = value
    return out


def run(command, child_stdout, environ, runner=subprocess.run, stdout=None):
    """Read, mask, run the child with the PAT; the exit of the child is the exit here."""
    out = stdout if stdout is not None else sys.stdout
    value = read_secret(environ, runner)
    print(f'::add-mask::{value}', file=out, flush=True)  # the mask comes before any use of the value
    try:
        with open(child_stdout, 'xb') as sink:
            done = runner(command, env=child_env(environ, value), stdout=sink, check=False)
    except (OSError, subprocess.SubprocessError):
        raise Refused(EXIT_CHILD_START, 'CHILD_NOT_STARTED') from None
    return done.returncode


def main(argv=None, *, environ=None, runner=subprocess.run, stdout=None, stderr=None):
    environ = os.environ if environ is None else environ
    out = stdout if stdout is not None else sys.stdout
    err = stderr if stderr is not None else sys.stderr
    parser = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    sub = parser.add_subparsers(dest='cmd', required=True)
    sub.add_parser('check-config')
    one = sub.add_parser('run')
    one.add_argument('--child-stdout', required=True)
    one.add_argument('command', nargs=argparse.REMAINDER)
    args = parser.parse_args(argv)
    try:
        if args.cmd == 'check-config':
            config(environ)
            return 0
        command = args.command[1:] if args.command[:1] == ['--'] else args.command
        if not command:
            raise Refused(EXIT_CONFIG, 'COMMAND_MISSING')
        return run(command, args.child_stdout, environ, runner, out)
    except Refused as refusal:
        print(f'::error::PAT read refused: {refusal.reason}', file=err)
        return refusal.code


if __name__ == '__main__':
    sys.exit(main())
