"""The backend interface the hosted ECR conformance harness drives.

A backend answers the six modelled ECR operations and performs the test-only
arrangement a scenario needs (create a repository, seed blobs, change an image
status, arm a fault). It is the ONE seam that decides WHAT the scenarios run
against:

* ``model_backend.ModelBackend`` wires the operations to the KI-07 reference
  model (``tests/reference_ecr/model.py``). This is the only backend phase 0
  executes, and the only module that imports the model.
* ``real_backend.RealBackend`` is the phase-1 boto3 backend (KI-11 phase 1),
  which replaced the sketch that phase 0 kept here. It runs only by the dispatch
  workflow, with the owner's authorisation; the harness selects it with
  ``--backend real``.

PORTABILITY. This module, ``images.py``, ``scenarios.py``, ``harness.py``,
``controls.py`` and ``real_backend.py`` depend on nothing under
``tests/reference_ecr/``. Only ``model_backend.py`` reads the model, and the
phase-1 path of the harness never imports it.

Nothing here reaches the network, loads boto3, or reads a credential.
"""
from __future__ import annotations

import abc
from dataclasses import dataclass
from typing import Any, Optional


# -- structured verdict (F1) -------------------------------------------------
# A scenario is decided by comparing its OBSERVED result against a DECLARED
# expectation, never by the free text of a note. The three verdicts below are the
# only way a scenario reports; the harness reads the verdict, not a note.

PASS = "PASS"
FAIL = "FAIL"
NOT_EXECUTED = "NOT_EXECUTED"  # the scenario performed no modelled operation


@dataclass(frozen=True)
class Verdict:
    """The structured result of checking one scenario against its expectation.

    ``status`` is :data:`PASS`, :data:`FAIL` or :data:`NOT_EXECUTED`. ``expected``
    and ``actual`` are short, machine-comparable descriptors of what the scenario
    required and what it observed, so a divergence is explained without reading
    prose. A :data:`NOT_EXECUTED` verdict is neither proven nor observed: it says
    the scenario ran no operation (e.g. a switchable hypothesis on a backend that
    cannot force a reading), and the harness must not count it as covered.
    """

    status: str
    expected: str
    actual: str

    @property
    def ok(self) -> bool:
        return self.status == PASS

    @property
    def executed(self) -> bool:
        return self.status != NOT_EXECUTED


def _outcome_kind(outcome: "ECROutcome") -> str:
    return type(outcome).__name__


class ECROutcome:
    """A base for the two ways a modelled call can end, so a scenario's predicted
    result is expressed without importing the model's own exception types.

    A backend translates its native result into one of these, so a scenario is
    compared against the backend-neutral shape, never against a model-private
    object.
    """


@dataclass(frozen=True)
class Returned(ECROutcome):
    """The call returned a response document (a ``dict`` with API-named keys)."""

    response: dict


@dataclass(frozen=True)
class Raised(ECROutcome):
    """The call raised a service-shaped error with a documented code and status."""

    code: str
    status: int


@dataclass(frozen=True)
class LostResponse(ECROutcome):
    """The request left the caller and no response came back.

    ``applied`` is a TEST affordance (it says whether the effect exists); a
    production caller never has it and learns the effect from a later read.
    """

    applied: bool


@dataclass(frozen=True)
class Unsupported(ECROutcome):
    """The input is outside the modelled subset (the model's ``NotModelled``).

    This is NOT a statement about how hosted ECR responds; a scenario that
    predicts it is exercising something the model does not represent.
    """


# -- oracle primitives (F1) --------------------------------------------------
# A scenario declares what it expects with one of these and gets a Verdict back,
# so the PASS/FAIL decision is a structured comparison, not a note. These never
# look at a note string.


def expect_raised(outcome: "ECROutcome", code: str, status: Optional[int] = None) -> Verdict:
    """The call must have Raised ``code`` (and ``status`` when given)."""
    want = f"Raised({code}" + (f", {status})" if status is not None else ")")
    if isinstance(outcome, Raised) and outcome.code == code and (status is None or outcome.status == status):
        return Verdict(PASS, want, want)
    return Verdict(FAIL, want, _describe(outcome))


def expect_returned(outcome: "ECROutcome", predicate: bool = True, detail: str = "") -> Verdict:
    """The call must have Returned a response; ``predicate`` adds a required fact.

    ``predicate`` is the scenario's own structured check of the response (digest
    equal, tag set equal, count equal). It is a bool computed from the response,
    not note text; ``detail`` labels it for the report.
    """
    want = "Returned" + (f" & {detail}" if detail else "")
    if isinstance(outcome, Returned) and predicate:
        return Verdict(PASS, want, want)
    if isinstance(outcome, Returned):
        return Verdict(FAIL, want, f"Returned but check failed ({detail})")
    return Verdict(FAIL, want, _describe(outcome))


def expect_unsupported(outcome: "ECROutcome") -> Verdict:
    """The input must be outside the modelled subset (``NotModelled``)."""
    if isinstance(outcome, Unsupported):
        return Verdict(PASS, "Unsupported", "Unsupported")
    return Verdict(FAIL, "Unsupported", _describe(outcome))


def expect_lost(outcome: "ECROutcome", applied: Optional[bool] = None) -> Verdict:
    """The request must have ended as a LostResponse (optionally with ``applied``)."""
    want = "LostResponse" + (f"(applied={applied})" if applied is not None else "")
    if isinstance(outcome, LostResponse) and (applied is None or outcome.applied == applied):
        return Verdict(PASS, want, want)
    return Verdict(FAIL, want, _describe(outcome))


def verdict_from(fact: bool, expected: str, actual: str) -> Verdict:
    """A PASS/FAIL verdict from a scenario's own structured boolean."""
    return Verdict(PASS if fact else FAIL, expected, actual if not fact else expected)


def not_executed(reason: str) -> Verdict:
    """The scenario performed no modelled operation (neither proven nor observed)."""
    return Verdict(NOT_EXECUTED, "a modelled operation", reason)


def _describe(outcome: "ECROutcome") -> str:
    if isinstance(outcome, Returned):
        return "Returned({" + ", ".join(sorted(outcome.response)[:4]) + "})"
    if isinstance(outcome, Raised):
        return f"Raised({outcome.code}, {outcome.status})"
    if isinstance(outcome, LostResponse):
        return f"LostResponse(applied={outcome.applied})"
    if isinstance(outcome, Unsupported):
        return "Unsupported"
    return repr(outcome)


class ConformanceBackend(abc.ABC):
    """What the harness needs from whatever answers the ECR operations.

    The six operations take and return the API's own camelCase parameter and
    response keys, so a scenario can be forwarded unchanged to either backend.
    The arrangement methods stand in for infrastructure as code, blob uploads,
    repository policies and archive/restore — none of which is an ECR operation.

    A method returns an :class:`ECROutcome`; it never raises the backend's native
    exception past this seam.
    """

    name: str = "abstract"

    # -- the six modelled operations -----------------------------------------

    @abc.abstractmethod
    def describe_repositories(self, account: str, region: str, **params: Any) -> ECROutcome: ...

    @abc.abstractmethod
    def describe_images(self, account: str, region: str, **params: Any) -> ECROutcome: ...

    @abc.abstractmethod
    def batch_get_image(self, account: str, region: str, **params: Any) -> ECROutcome: ...

    @abc.abstractmethod
    def put_image(self, account: str, region: str, **params: Any) -> ECROutcome: ...

    @abc.abstractmethod
    def list_image_referrers(self, account: str, region: str, **params: Any) -> ECROutcome: ...

    @abc.abstractmethod
    def batch_check_layer_availability(self, account: str, region: str, **params: Any) -> ECROutcome: ...

    # -- test-only arrangement -----------------------------------------------

    @abc.abstractmethod
    def create_repository(self, account: str, region: str, name: str, *,
                          mutability: str = "MUTABLE", exclusion_filters: tuple = ()) -> None: ...

    @abc.abstractmethod
    def grant_account(self, account: str, region: str, repository_name: str, grantee: str) -> None: ...

    @abc.abstractmethod
    def seed_blobs(self, account: str, region: str, repository_name: str, *digests: str) -> None: ...

    @abc.abstractmethod
    def set_blob_availability(self, account: str, region: str, repository_name: str,
                              digest: str, availability: str) -> None: ...

    @abc.abstractmethod
    def set_image_status(self, account: str, region: str, repository_name: str,
                         digest: str, status: str) -> None: ...

    @abc.abstractmethod
    def fail(self, account: str, region: str, operation: str, *,
             code: Optional[str] = None, lost: Optional[bool] = None,
             after: bool = False, times: int = 1, when: Optional[dict] = None) -> None: ...

    @abc.abstractmethod
    def fail_item(self, account: str, region: str, operation: str, failure_code: str, *,
                  reason: str = "injected", times: int = 1, when: Optional[dict] = None) -> None: ...

    # -- hypothesis selection ------------------------------------------------

    @abc.abstractmethod
    def supports_hypothesis_switch(self, field: str) -> bool:
        """Whether this backend can select the reading of a switchable hypothesis.

        The model backend can (it builds ``Hypotheses(**{field: value})``). The
        real backend cannot force hosted ECR into a reading — it OBSERVES which
        reading holds. The harness uses this to decide whether a switchable
        hypothesis is DECIDED (model) or OBSERVED (phase 1).
        """
