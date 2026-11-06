"""The identity of this build: the one source of the version and the revision (CL-17 §3.2, §4).

As committed, this is the identity of a development build: the public version and no
revision. A pinned build (setup.py) writes the validated commit SHA into the copy of this file
that goes into the wheel; the checkout is never changed. The module holds only literals:
reading the identity runs no git, reads no .git and never looks at the checkout (§4.2).
"""

PUBLIC_VERSION = '0.1.0.dev0'
REVISION = None
VERSION = PUBLIC_VERSION if REVISION is None else f'{PUBLIC_VERSION}+g{REVISION}'
