#!/usr/bin/env python3
"""Build a minimal SLSA-style provenance predicate for one published index digest (DEC-35).

The predicate binds the candidate to the commit, the build run, the signing workflow and the
dispatch inputs. It carries nothing sensitive (DEC-35: the public Rekor entry already exposes the
repo and workflow in the certificate; a local path or a credential must never appear). Only the
values passed on the command line go in, and they are validated here.

Usage: build_provenance.py REPO COMMIT BUILD_RUN SIGN_RUN WORKFLOW DIGEST OUT

REPO is owner/name; COMMIT a 40-hex SHA; BUILD_RUN and SIGN_RUN are numeric run ids; WORKFLOW the
signing workflow path; DIGEST the sha256 index digest; OUT the predicate file to write. The
predicate is the SLSA provenance v1 ``predicate`` body (not a full in-toto statement: cosign
attest wraps it). Exit 0 on success, 2 on a bad argument.
"""
import argparse
import json
import re
import sys

_REPO = re.compile(r'[A-Za-z0-9._-]+/[A-Za-z0-9._-]+')
_SHA = re.compile(r'[0-9a-f]{40}')
_RUN = re.compile(r'[1-9][0-9]*')
_WORKFLOW = re.compile(r'\.github/workflows/[A-Za-z0-9._-]+\.ya?ml')
_DIGEST = re.compile(r'sha256:[0-9a-f]{64}')


def build(repo, commit, build_run, sign_run, workflow, digest):
    for value, pattern, what in ((repo, _REPO, 'REPO'), (commit, _SHA, 'COMMIT'),
                                 (build_run, _RUN, 'BUILD_RUN'), (sign_run, _RUN, 'SIGN_RUN'),
                                 (workflow, _WORKFLOW, 'WORKFLOW'), (digest, _DIGEST, 'DIGEST')):
        if pattern.fullmatch(value) is None:
            raise ValueError(f'{what} is not valid: {value!r}')
    server = 'https://github.com'
    return {
        'buildType': 'https://github.com/alric-corp/distroless-factory-v2/build-scan-publish@v1',
        'builder': {'id': f'{server}/{repo}/{workflow}@{sign_run}'},
        'invocation': {
            'configSource': {'uri': f'git+{server}/{repo}@refs/heads/develop',
                             'digest': {'sha1': commit}, 'entryPoint': workflow},
            'environment': {'buildRun': build_run, 'signRun': sign_run, 'repository': repo},
        },
        'subject_digest': digest,
        'metadata': {'completeness': {'parameters': True, 'environment': False, 'materials': False}},
    }


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('repo', 'commit', 'build_run', 'sign_run', 'workflow', 'digest', 'out'):
        parser.add_argument(name)
    args = parser.parse_args(argv)
    try:
        predicate = build(args.repo, args.commit, args.build_run, args.sign_run, args.workflow, args.digest)
    except ValueError as error:
        sys.stderr.write(f'{error}\n')
        return 2
    with open(args.out, 'w', encoding='utf-8') as handle:
        json.dump(predicate, handle, indent=2, sort_keys=True)
        handle.write('\n')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
