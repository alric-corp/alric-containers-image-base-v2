"""Owner-run, read-only inventory and read-back of the V2 DEV foundation (KI-09, CL-10 §9).

Three phases, run with the owner's own identity from the root of a clean worktree at the SHA of the run.
The supported invocation sets ``PYTHONPATH`` to the absolute root of that worktree: ``-P`` keeps the
current directory out of ``sys.path``, and the literal form without ``PYTHONPATH`` ends in "No module
named 'tools'" (not supported). The tool refuses (status 3, before any read) a ``PYTHONPATH`` that is
not one absolute entry equal to the Git root of the worktree the package was imported from.

    PYTHONPATH=<absolute root> python -P -m tools.aws_dev_inventory inventory --profile P --expected-arn ARN --out DIR
    PYTHONPATH=<absolute root> python -P -m tools.aws_dev_inventory readback  --profile P --expected-arn ARN --out DIR
    PYTHONPATH=<absolute root> python -P -m tools.aws_dev_inventory role      --profile P --expected-arn ARN --out DIR

``inventory`` is CL-10 §9.2 (before the first apply), ``readback`` is §9.3 (after it) and ``role`` is
the read-back of the single pipeline role with its four IAM reads. Nothing is ever written to AWS:
a closed list of read operations is enforced on the session before any request is built (see
``session.py``). The account and the region are the CL-10 §3.1 ones, fixed here; the evidence
replaces the account number with ``ACCOUNT_MARKER`` everywhere.
"""

import os

__version__ = '1'

# CL-10 §3.1: the DEV account and region. Any other account or region is refused.
ACCOUNT = '712107929769'
REGION = 'us-east-1'
PARTITION = 'aws'

ACCOUNT_MARKER = '<conta-dev>'
OTHER_ACCOUNT_MARKER = '<conta-outra>'

# CL-10 §3.2 and §3.3 (names), §9.1 (the lists the inventory reads).
STATE_BUCKET = f'{ACCOUNT}-distroless-v2-tfstate'
RECORDS_BUCKET = f'{ACCOUNT}-distroless-v2-records-dev'
CONFORMANCE_BUCKET = f'{ACCOUNT}-distroless-v2-conformance-dev'
CONFORMANCE_UNVERSIONED_BUCKET = f'{ACCOUNT}-distroless-v2-conformance-unversioned-dev'
V2_BUCKETS = (STATE_BUCKET, RECORDS_BUCKET, CONFORMANCE_BUCKET, CONFORMANCE_UNVERSIONED_BUCKET)

CONFORMANCE_REPOSITORY = 'distroless-v2-conformance'
ABSENT_REPOSITORY = 'distroless-v2-conformance-absent'
IMAGE_BASE_PREFIX = 'image-base-'

CONFORMANCE_ROLE = 'distroless-v2-dev-conformance'
# E-9, the single pipeline role. The real names are not kept in the tree: the owner exports them before a run.
# shortcut: without the variables the generic placeholders are read, and the role reads report it as absent.
OPERATOR_ROLE = os.environ.get('FACTORY_V2_DEV_OPERATOR_ROLE_NAME', 'factory-distroless-pipeline-role')
V2_ROLES = (CONFORMANCE_ROLE, OPERATOR_ROLE)

V1_ROLES = ('alric-image-base-factory-dev', os.environ.get('FACTORY_V1_OPERATOR_ROLE_NAME', 'factory-distroless-pipeline-role-v1'),
            'alric-github-repo-1360616627-infra-plan', 'alric-github-repo-1360616627-infra-apply',
            'alric-github-repo-1360616627', 'github-actions-pipeline')
V1_POLICY_ARN = f'arn:aws:iam::{ACCOUNT}:policy/alric-github-repo-1360616627-ecr'
V1_BUCKETS_USE1 = (f'{ACCOUNT}-image-base-releases-dev', 'distroless-sbom-analytics',
                   f'alric-distroless-sbom-{ACCOUNT}-us-east-1')
V1_TFSTATE_BUCKET = f'{ACCOUNT}-alric-containers-image-base-tfstate'  # us-east-2
V1_TFSTATE_REGION = 'us-east-2'

OIDC_PROVIDER_ARN = f'arn:aws:iam::{ACCOUNT}:oidc-provider/token.actions.githubusercontent.com'
OIDC_AUDIENCE = 'sts.amazonaws.com'
TRUST_SEARCH_STRINGS = ('token.actions.githubusercontent.com', 'AlricDev')  # CL-10 §9.2, I-06
GLUE_DATABASE = 'sbom_analytics'
ATHENA_WORKGROUP = 'sbom_analytics'

# CL-10 §3.1: base tags of every managed resource.
BASE_TAGS = {'ManagedBy': 'Terraform', 'Repository': 'alric-corp/alric-containers-image-base-v2',
             'Environment': 'DEV'}
