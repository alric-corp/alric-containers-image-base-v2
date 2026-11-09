"""Constants of the catalog support schema (KI-18, slice 1).

The four channels of KI-18 §2, their states, the evidence kinds each channel accepts
and the reading failures. README.md explains each name; this module only fixes them.

The state names are Portuguese on purpose. The V2 model already uses English enum
values (``PASSED``, ``FAILED``, ``BLOCKED``, ``QUARANTINED``, ...), the CL-16 review
verdicts are ``PASS`` and ``BLOCKED``, and the candidates of the KI-12 D-2 decision are
``FIX_*`` names and the dispositions ``LIBERADA``, ``LIBERADA_COM_EXCECAO``, ``RETIDA``
and ``RECUSADA``. None of the names below is any of those.
"""
from typing import NamedTuple

SCHEMA = 'catalog_support'
SCHEMA_VERSION = 1

# The two architectures of the Factory, in APK naming (OCI: arm64 and amd64).
ARCHITECTURES = ('aarch64', 'x86_64')

UPSTREAM_SUPPORT = 'upstream_support'
PUBLIC_CHANNEL = 'wolfi_public_channel'
FIX_AVAILABLE = 'fix_available'
FIX_INSTALLABLE = 'fix_installable'
CHANNELS = (UPSTREAM_SUPPORT, PUBLIC_CHANNEL, FIX_AVAILABLE, FIX_INSTALLABLE)

# States common to every channel.
NO_EVIDENCE = 'SEM_EVIDENCIA'
INCONCLUSIVE = 'LEITURA_INCONCLUSIVA'

# Conclusive states, per channel: (positive, negative).
UPSTREAM_MAINTAINED = 'MANTIDA_PELO_UPSTREAM'
UPSTREAM_ENDED = 'ENCERRADA_PELO_UPSTREAM'
CHANNEL_MAINTAINED = 'MANTIDA_NO_CANAL'
CHANNEL_WITHDRAWN = 'RETIRADA_DO_CANAL'
FIX_ANNOUNCED = 'CORRECAO_ANUNCIADA'
FIX_NOT_ANNOUNCED = 'CORRECAO_NAO_ANUNCIADA'
INSTALLABLE = 'INSTALAVEL'
NOT_INSTALLABLE = 'NAO_INSTALAVEL'

CONCLUSIVE = {
    UPSTREAM_SUPPORT: (UPSTREAM_MAINTAINED, UPSTREAM_ENDED),
    PUBLIC_CHANNEL: (CHANNEL_MAINTAINED, CHANNEL_WITHDRAWN),
    FIX_AVAILABLE: (FIX_ANNOUNCED, FIX_NOT_ANNOUNCED),
    FIX_INSTALLABLE: (INSTALLABLE, NOT_INSTALLABLE),
}
CONCLUSIVE_STATES = frozenset(state for pair in CONCLUSIVE.values() for state in pair)
STATES = {channel: (*CONCLUSIVE[channel], INCONCLUSIVE, NO_EVIDENCE) for channel in CHANNELS}
ALL_STATES = tuple(dict.fromkeys(state for channel in CHANNELS for state in STATES[channel]))


class Kind(NamedTuple):
    """One kind of evidence: its two conclusive results and the fields it carries."""
    positive: str
    negative: str
    repository: bool        # a reading of a package repository: carries ``repository``
    package: bool           # carries ``package``
    version: bool           # carries ``version``
    under_repository: bool  # an https ``source`` must lie under the repository URL


KINDS = {
    'upstream_policy': Kind('maintained', 'ended', False, False, False, False),
    'recipe': Kind('present', 'absent', False, False, False, False),
    'notice': Kind('published', 'not_published', False, False, False, False),
    'upstream_release': Kind('released', 'not_released', False, False, True, False),
    'advisory': Kind('announces', 'does_not_announce', True, True, True, False),
    'index': Kind('listed', 'not_listed', True, True, True, True),
    'download': Kind('downloaded', 'not_found', True, True, True, True),
    'install': Kind('installed', 'not_installed', True, True, True, False),
}

# Kinds each channel accepts, and the kinds that decide its state. The others are
# complementary: recorded and reported, never deciding (README, "Canal público").
CHANNEL_KINDS = {
    UPSTREAM_SUPPORT: ('upstream_policy',),
    PUBLIC_CHANNEL: ('recipe', 'index', 'notice'),
    FIX_AVAILABLE: ('upstream_release', 'advisory'),
    FIX_INSTALLABLE: ('index', 'download', 'install'),
}
DECIDING = {
    UPSTREAM_SUPPORT: ('upstream_policy',),
    PUBLIC_CHANNEL: ('recipe',),
    FIX_AVAILABLE: ('upstream_release', 'advisory'),     # any source announcing is enough
    FIX_INSTALLABLE: ('index', 'download', 'install'),    # every step is needed
}

# Reading failures. All of them make the reading inconclusive, never negative.
TRANSIENT_FAILURES = ('dns', 'tls', 'timeout', 'http_429', 'http_5xx')
FAILURES = TRANSIENT_FAILURES + ('access_denied', 'unreadable')
NO_RESPONSE = frozenset({'dns', 'tls', 'timeout'})

EVIDENCE_BASE = frozenset({'kind', 'source', 'read_at', 'http_status', 'failure', 'sha256', 'result'})


def evidence_fields(kind):
    """The exact set of fields of an evidence of ``kind``."""
    spec = KINDS[kind]
    extra = {name for name, wanted in (('repository', spec.repository), ('package', spec.package),
                                       ('version', spec.version)) if wanted}
    return EVIDENCE_BASE | extra


TOP_FIELDS = frozenset({'schema', 'schema_version', 'repositories', 'units'})
REPOSITORY_FIELDS = frozenset({'url'})
UNIT_FIELDS = frozenset({'unit', 'packages', 'authorized_repositories', 'review_by', 'review_decision',
                         'channels'})
REVIEW_FIELDS = frozenset({'owner', 'due'})
DECISION_FIELDS = frozenset({'by', 'recorded_on', 'reference', 'summary'})
CHANNEL_FIELDS = {
    UPSTREAM_SUPPORT: frozenset({'state', 'declared_end', 'evidence'}),
    PUBLIC_CHANNEL: frozenset({'state', 'evidence'}),
    FIX_AVAILABLE: frozenset({'state', 'version', 'references', 'evidence'}),
    FIX_INSTALLABLE: frozenset({'state', 'architectures'}),
}
ARCHITECTURE_FIELDS = frozenset({'state', 'evidence'})
