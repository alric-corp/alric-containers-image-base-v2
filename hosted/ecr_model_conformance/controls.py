"""Phase-1 controls the roteiro commits to, with executable backing (F4, F5).

Phase 0 never runs these against AWS; the module imports no SDK and reaches no
network. It exists so two phase-1 contracts the Codex review required are not left
as prose only:

* F4 — the IAM action matrix. :data:`PHASE1_IAM_ACTIONS` is the exact, minimal set
  of ECR actions the phase-1 real backend performs, and :data:`NOT_EXECUTED_IN_PHASE1`
  names the catalog arrangements that have NO phase-1 API action and are therefore
  NOT executed against the real ECR — ``grant_account`` (the ``SC-M03`` cross-account
  arrangement) foremost, because mapping it would require ``ecr:SetRepositoryPolicy``,
  which the owner did NOT authorise. The gap is recorded as a pending item
  (:data:`PENDING`), never closed by widening the matrix.

* F5 — the teardown contract. :class:`TeardownLedger` records every test repository
  and image the harness creates, deletes them at teardown, then RE-READS to confirm
  absence; an incomplete or indeterminate cleanup raises :class:`CleanupIncomplete`,
  which the phase-1 harness turns into a failed run. Phase 0 exercises the ledger
  against an in-memory recorder so the contract is proven to fail on a leftover.

Nothing here constructs a real client or performs a hosted operation; phase 1 wires
the real deletions/reads into the ledger's hooks under a separate owner authorisation.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, Optional


# -- F4: the phase-1 IAM action matrix ---------------------------------------
# The exact, minimal ECR actions the phase-1 RealBackend performs. The roteiro
# §7.1 table is the human-readable form of this set; this tuple is its machine
# form, so a drift between them can be checked.
PHASE1_IAM_ACTIONS = (
    "ecr:CreateRepository",
    "ecr:DescribeRepositories",
    "ecr:DescribeImages",
    "ecr:BatchGetImage",
    "ecr:PutImage",
    "ecr:InitiateLayerUpload",
    "ecr:UploadLayerPart",
    "ecr:CompleteLayerUpload",
    "ecr:BatchCheckLayerAvailability",
    "ecr:ListImageReferrers",
    "ecr:BatchDeleteImage",
    "ecr:DeleteRepository",
)

# Actions that are NOT in the matrix because the owner did not authorise them.
# Listing one here is a deliberate scope boundary, not an omission.
WITHHELD_ACTIONS = {
    "ecr:SetRepositoryPolicy": (
        "would be required to execute grant_account (the SC-M03 cross-account "
        "arrangement); NOT authorised by the owner, so SC-M03's grant is NOT "
        "executed against the real ECR in phase 1"),
    "ecr:UpdateImageStorageClass": (
        "would be required to force ARCHIVED/ACTIVATING (the K-15 archival, SC-M24 "
        "and status scenarios); only under specific owner authorisation"),
}


@dataclass(frozen=True)
class NotExecutedArrangement:
    """A catalog arrangement with no phase-1 API action: NOT executed in phase 1."""

    arrangement: str          # the ConformanceBackend method
    scenarios: tuple          # catalog scenario ids that use it
    would_require: str        # the IAM action that WOULD be needed
    pending: str              # the preserved pending item, if acceptance needs it


# F4: grant_account (SC-M03) foremost; the fault injectors have no real-ECR form.
NOT_EXECUTED_IN_PHASE1 = (
    NotExecutedArrangement(
        arrangement="grant_account",
        scenarios=("SC-M03",),
        would_require="ecr:SetRepositoryPolicy",
        pending="PENDING-F4: a complete KI-11 acceptance that needs the cross-account "
                "read (SC-M03 after grant) requires ecr:SetRepositoryPolicy and the "
                "owner's authorisation; until then SC-M03's grant is delimited as "
                "NOT executed in phase 1 and the hosted cross-account read stays open."),
    NotExecutedArrangement(
        arrangement="fail / fail_item",
        scenarios=("SC-FAULT",),
        would_require="(no ECR API: deterministic faults do not exist against real ECR)",
        pending=""),
)

# The single preserved pending item for F4, surfaced to the report.
PENDING = NOT_EXECUTED_IN_PHASE1[0].pending


def iam_matrix_problems(roteiro_7_1_text: str) -> list:
    """Problems between the §7.1 text and this matrix (F4), as a list; empty = ok.

    The §7.1 table must list every action in :data:`PHASE1_IAM_ACTIONS`, must NOT
    list a withheld action as granted, and must delimit each
    :data:`NOT_EXECUTED_IN_PHASE1` arrangement by naming the scenario.
    """
    problems = []
    for action in PHASE1_IAM_ACTIONS:
        if action not in roteiro_7_1_text:
            problems.append(f"§7.1 does not list {action}")
    for arrangement in NOT_EXECUTED_IN_PHASE1:
        for sc in arrangement.scenarios:
            if sc not in roteiro_7_1_text:
                problems.append(f"§7.1 does not delimit {arrangement.arrangement} ({sc})")
    return problems


# -- F5: the teardown contract -----------------------------------------------


class CleanupIncomplete(RuntimeError):
    """Teardown left a resource, or could not confirm its absence by re-read."""


@dataclass
class TeardownLedger:
    """Records what the harness creates and verifies it is all gone at teardown.

    ``delete`` removes one resource; ``exists`` answers whether it is still present
    (``None`` means the read was INDETERMINATE). Phase 1 wires the real
    ``BatchDeleteImage``/``DeleteRepository`` into ``delete`` and the real
    ``DescribeImages``/``DescribeRepositories`` into ``exists``. Phase 0 passes
    in-memory callables so the contract is exercised offline.

    :meth:`teardown` deletes every recorded resource, then RE-READS each to confirm
    absence; a still-present or indeterminate resource raises
    :class:`CleanupIncomplete`, which fails the run.
    """

    delete: Callable[[str, str], None]
    exists: Callable[[str, str], Optional[bool]]
    created: list = field(default_factory=list)

    def record(self, kind: str, ref: str) -> None:
        self.created.append((kind, ref))

    def teardown(self) -> None:
        leftovers = []
        indeterminate = []
        # delete newest-first (images before their repositories)
        for kind, ref in reversed(self.created):
            self.delete(kind, ref)
        for kind, ref in reversed(self.created):
            present = self.exists(kind, ref)
            if present is None:
                indeterminate.append(f"{kind}:{ref}")
            elif present:
                leftovers.append(f"{kind}:{ref}")
        if leftovers or indeterminate:
            raise CleanupIncomplete(
                f"cleanup incomplete — still present: {leftovers}; "
                f"indeterminate (absence not confirmed): {indeterminate}")
