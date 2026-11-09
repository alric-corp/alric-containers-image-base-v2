#!/usr/bin/env python3
"""Build a SLSA provenance v0.2 predicate for the published index (DEC-35).

The predicate body is the SLSA provenance **v0.2** form (``buildType``, ``builder``,
``invocation``, ``metadata``), matching ``cosign attest --type slsaprovenance`` (which cosign
v3.1.3 maps to the predicate type ``https://slsa.dev/provenance/v0.2``) and the TrustCheck's
``verify-attestation --type slsaprovenance``. Cosign wraps it in the in-toto statement and sets
the subject to the signed digest, so the predicate carries **no subject_digest** of its own.

``builder.id`` identifies **who built the image**: the build-scan-publish workflow at the build
run, not the signing run. The signing run is recorded apart, under ``invocation.environment``.

It carries nothing sensitive (DEC-35: the public Rekor entry already exposes the repo and
workflow in the certificate; a local path or a credential must never appear). Only the validated
command-line values go in.

Usage: build_provenance.py REPO COMMIT BUILD_RUN SIGN_RUN BUILD_WORKFLOW OUT

REPO is owner/name; COMMIT the 40-hex head_sha **of the build run** (the commit the image was
built from, read from the build run by the signing workflow, not the signing run's GITHUB_SHA);
BUILD_RUN and SIGN_RUN numeric run ids; BUILD_WORKFLOW the build workflow path (who built); OUT
the predicate file. Exit 0 on success, 2 on a bad argument.
"""
import argparse
import json
import re
import sys

_REPO = re.compile(r'[A-Za-z0-9._-]+/[A-Za-z0-9._-]+')
_SHA = re.compile(r'[0-9a-f]{40}')
_RUN = re.compile(r'[1-9][0-9]*')
_WORKFLOW = re.compile(r'\.github/workflows/[A-Za-z0-9._-]+\.ya?ml')

# The buildType names the real build workflow in this repository, not a non-existent repo.
BUILD_TYPE = ('https://github.com/alric-corp/alric-containers-image-base-v2'
              '/.github/workflows/build-scan-publish-dev.yml@v1')


def build(repo, commit, build_run, sign_run, build_workflow):
    for value, pattern, what in ((repo, _REPO, 'REPO'), (commit, _SHA, 'COMMIT'),
                                 (build_run, _RUN, 'BUILD_RUN'), (sign_run, _RUN, 'SIGN_RUN'),
                                 (build_workflow, _WORKFLOW, 'BUILD_WORKFLOW')):
        if pattern.fullmatch(value) is None:
            raise ValueError(f'{what} is not valid: {value!r}')
    server = 'https://github.com'
    return {
        'buildType': BUILD_TYPE,
        # Who built the image: the build workflow at the build run (not the signing run).
        'builder': {'id': f'{server}/{repo}/{build_workflow}@{build_run}'},
        'invocation': {
            'configSource': {'uri': f'git+{server}/{repo}@refs/heads/develop',
                             'digest': {'sha1': commit}, 'entryPoint': build_workflow},
            # The signing run is recorded here, apart from the builder that built the image.
            'environment': {'buildRun': build_run, 'signRun': sign_run, 'repository': repo},
        },
        'metadata': {'completeness': {'parameters': True, 'environment': False, 'materials': False},
                     'reproducible': False},
    }


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('repo', 'commit', 'build_run', 'sign_run', 'build_workflow', 'out'):
        parser.add_argument(name)
    args = parser.parse_args(argv)
    try:
        predicate = build(args.repo, args.commit, args.build_run, args.sign_run, args.build_workflow)
    except ValueError as error:
        sys.stderr.write(f'{error}\n')
        return 2
    with open(args.out, 'w', encoding='utf-8') as handle:
        json.dump(predicate, handle, indent=2, sort_keys=True)
        handle.write('\n')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
