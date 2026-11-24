"""Dry-run reconciliation planner for the GitHub Project of the Factory Distroless V2.

The package reads GitHub only through GraphQL queries run by ``gh``, the
Conductor's read-only Work Ledger exports, local state files and the Git clone.
It prints the operations that an authorized writer would perform. It has no
code path that writes to GitHub, to the Work Ledger or to Git; the command
line writes the plan and the snapshot only inside an explicit output
directory outside any Git working tree.
"""

__version__ = '0.3.0'

ORG = 'alric-corp'
REPO = 'alric-containers-image-base-v2'
PROJECT_NUMBER = 2
AUTHOR_ALLOWLIST = ('TomasAlric',)
TARGET_BRANCH = 'develop'

PLAN_SCHEMA = 'factory-distroless.sync-plan.v1'
STATE_SCHEMA = 'factory-distroless.sync-state.v1'
LEDGER_SCHEMA = 'factory-distroless.ledger-snapshot.v1'
GITHUB_SNAPSHOT_SCHEMA = 'factory-distroless.github-snapshot.v1'
MANIFEST_SCHEMAS = ('factory-distroless.pilot-manifest.v1', 'factory-distroless.pilot-manifest.v2')

STATUS_OPTIONS = ('Backlog', 'Em andamento', 'Em revisão', 'Precisa de você', 'Bloqueado', 'Concluído')
FRENTE_OPTIONS = ('IN', 'CL', 'CO', 'KI')
PRIORIDADE_OPTIONS = ('P0 Crítica', 'P1 Alta', 'P2 Normal', 'P3 Baixa')
AGENTS = ('Kiro Conductor', 'Kiro Worker', 'Codex', 'Claude Code', 'GitHub Copilot', 'Owner')
# Agents accepted in the agent fields of the CL-16 messages only. The Project option list and the Work Ledger
# keep AGENTS: this identity has no option in the Project field and the synchronizer never writes it there.
MESSAGE_AGENTS = AGENTS + ('Gemini 4 Argon',)

# Project field name and the key that holds its value in a manifest entry.
FIELDS = (('Status', 'status'), ('Frente', 'frente'), ('Prioridade', 'prioridade'),
          ('Agente responsável', 'agente'))
FIELD_VALUES = {'Status': STATUS_OPTIONS, 'Frente': FRENTE_OPTIONS, 'Prioridade': PRIORIDADE_OPTIONS,
                'Agente responsável': AGENTS}
MANAGED_FIELDS = tuple(name for name, _ in FIELDS)

# Closed list of the structured "codigo_status" of a Work Ledger task and the Project Status it maps to.
LEDGER_STATUS_CODES = {'BACKLOG': 'Backlog', 'IN_PROGRESS': 'Em andamento', 'REVIEW_PENDING': 'Em revisão',
                       'NEEDS_OWNER': 'Precisa de você', 'BLOCKED': 'Bloqueado', 'DONE': 'Concluído'}
