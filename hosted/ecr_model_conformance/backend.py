"""The backend interface the hosted ECR conformance harness drives.

A backend answers the six modelled ECR operations and performs the test-only
arrangement a scenario needs (create a repository, seed blobs, change an image
status, arm a fault). It is the ONE seam that decides WHAT the scenarios run
against:

* ``model_backend.ModelBackend`` wires the operations to the KI-07 reference
  model (``tests/reference_ecr/model.py``). This is the only backend phase 0
  executes, and the only module that imports the model.
* ``RealBackend`` (below) is a SKETCH of the phase-1 boto3 backend. It exists so
  the interface is proven to fit a real ECR client, and so the phase-1 action
  list has a concrete shape. It is NEVER executed in phase 0: every method
  raises, and importing this module imports no SDK.

PORTABILITY. This module, ``images.py``, ``scenarios.py`` and ``harness.py``
depend on nothing under ``tests/reference_ecr/`` and on no file absent from the
``7d1a379`` develop tree. Only ``model_backend.py`` reads the model. The test
branch of phase 1 therefore carries this core and chooses ``RealBackend``; it
never needs the model.

Nothing here reaches the network, loads boto3, or reads a credential.
"""
from __future__ import annotations

import abc
from dataclasses import dataclass
from typing import Any, Optional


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


class RealBackend(ConformanceBackend):
    """SKETCH of the phase-1 boto3 backend. Never executed in phase 0.

    It records, as the phase-1 action list, the exact ECR API this core needs
    against hosted ECR, and it proves the :class:`ConformanceBackend` interface
    fits a real client. Every method raises :class:`PhaseOneNotAuthorized`, and
    the module imports no SDK. The owner authorises phase 1 separately; only then
    is a real implementation wired in, on the test branch cut from develop.

    Mapping, for the phase-1 author. Every call is on dedicated test repositories
    in us-east-1 that the harness CREATES and TEARS DOWN itself; the repository
    prefix and the evidence location come from the owner's authorisation by
    configuration, never from a versioned file. Each :class:`ConformanceBackend`
    method maps to one IAM action:

    * ``create_repository`` -> ``ecr:CreateRepository`` (the harness creates each
      test repository with its mutability/exclusion-filter arrangement, standing in
      for the arrangement the model backend does in memory)
    * ``describe_repositories`` -> ``ecr:DescribeRepositories``
    * ``describe_images``       -> ``ecr:DescribeImages``
    * ``batch_get_image``       -> ``ecr:BatchGetImage``
    * ``put_image``             -> ``ecr:PutImage`` (+ ``ecr:InitiateLayerUpload``,
      ``ecr:UploadLayerPart``, ``ecr:CompleteLayerUpload`` to make the test image's
      blobs present; ``ecr:BatchCheckLayerAvailability`` to confirm them)
    * ``list_image_referrers``  -> ``ecr:ListImageReferrers``
    * ``batch_check_layer_availability`` -> ``ecr:BatchCheckLayerAvailability``
    * teardown -> ``ecr:BatchDeleteImage`` then ``ecr:DeleteRepository``

    The real backend cannot FORCE a hypothesis reading; it observes the one hosted
    ECR exhibits, so ``supports_hypothesis_switch`` is always ``False`` here.
    """

    name = "real-ecr-sketch"

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        raise PhaseOneNotAuthorized(
            "RealBackend is a phase-1 sketch and is never constructed in phase 0; "
            "phase 1 runs only under a separate owner authorisation."
        )

    def _never(self, *_args: Any, **_kwargs: Any) -> ECROutcome:
        raise PhaseOneNotAuthorized("the real ECR backend is not executed in phase 0")

    describe_repositories = _never  # type: ignore[assignment]
    describe_images = _never  # type: ignore[assignment]
    batch_get_image = _never  # type: ignore[assignment]
    put_image = _never  # type: ignore[assignment]
    list_image_referrers = _never  # type: ignore[assignment]
    batch_check_layer_availability = _never  # type: ignore[assignment]

    def create_repository(self, *a: Any, **k: Any) -> None:
        self._never()

    def grant_account(self, *a: Any, **k: Any) -> None:
        self._never()

    def seed_blobs(self, *a: Any, **k: Any) -> None:
        self._never()

    def set_blob_availability(self, *a: Any, **k: Any) -> None:
        self._never()

    def set_image_status(self, *a: Any, **k: Any) -> None:
        self._never()

    def fail(self, *a: Any, **k: Any) -> None:
        self._never()

    def fail_item(self, *a: Any, **k: Any) -> None:
        self._never()

    def supports_hypothesis_switch(self, field: str) -> bool:
        return False


class PhaseOneNotAuthorized(RuntimeError):
    """Raised if the never-executed real backend is reached in phase 0."""
