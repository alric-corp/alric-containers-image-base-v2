"""The model backend: the ONLY module that imports the KI-07 reference model.

It wires the backend-neutral interface of :mod:`backend` onto
``tests/reference_ecr/model.py`` at
``3eccc6268b086d919ba0f1acb20aa1fcde946c8b``. Everything else in this package is
portable and model-free; isolating the import here is what lets the phase-1 test
branch (cut from ``7d1a379``, which has no model) carry the catalog, the image
generator and the harness unchanged and select ``RealBackend`` instead.

The backend translates the model's native result into a backend-neutral
:class:`~backend.ECROutcome`, so a scenario never sees a model-private object. It
also exposes :meth:`with_hypotheses`, which the switchable-hypothesis scenarios
use to run both readings of a hypothesis; the real backend cannot do this (it
observes the reading hosted ECR exhibits), which is why those scenarios degrade
to OBSERVED-only on it.
"""
from __future__ import annotations

import dataclasses
from typing import Any, Optional

from tests.reference_ecr.model import (  # the one model import in this package
    ECRClient,
    ECRError,
    FakeWorld,
    Hypotheses,
    NotModelled,
    ResponseLost,
)

from .backend import (
    ConformanceBackend,
    ECROutcome,
    LostResponse,
    Raised,
    Returned,
    Unsupported,
)

_HYPOTHESIS_FIELDS = {f.name for f in dataclasses.fields(Hypotheses)}


def hypotheses_fields() -> set:
    """The field names of the model's Hypotheses dataclass, for the catalog check."""
    return set(_HYPOTHESIS_FIELDS)


class ModelBackend(ConformanceBackend):
    name = "model"

    def __init__(self, hypotheses: Optional[Hypotheses] = None) -> None:
        self._hypotheses = hypotheses if hypotheses is not None else Hypotheses()
        self._world = FakeWorld(self._hypotheses)

    def with_hypotheses(self, **fields: Any) -> "ModelBackend":
        """A FRESH backend (empty world) with the given hypothesis readings.

        Each switchable-hypothesis scenario needs an isolated world per reading, so
        this never mutates ``self``.
        """
        unknown = set(fields) - _HYPOTHESIS_FIELDS
        if unknown:
            raise ValueError(f"not Hypotheses fields: {sorted(unknown)}")
        return ModelBackend(dataclasses.replace(self._hypotheses, **fields))

    def supports_hypothesis_switch(self, field: str) -> bool:
        return field in _HYPOTHESIS_FIELDS

    # -- operations ----------------------------------------------------------

    def _call(self, operation: str, account: str, region: str, params: dict) -> ECROutcome:
        client: ECRClient = self._world.client(account, region)
        method = getattr(client, operation)
        try:
            return Returned(method(**params))
        except ECRError as exc:
            return Raised(exc.code, exc.status)
        except ResponseLost as exc:
            return LostResponse(exc.applied)
        except NotModelled:
            return Unsupported()

    def describe_repositories(self, account, region, **params):
        return self._call("describe_repositories", account, region, params)

    def describe_images(self, account, region, **params):
        return self._call("describe_images", account, region, params)

    def batch_get_image(self, account, region, **params):
        return self._call("batch_get_image", account, region, params)

    def put_image(self, account, region, **params):
        return self._call("put_image", account, region, params)

    def list_image_referrers(self, account, region, **params):
        return self._call("list_image_referrers", account, region, params)

    def batch_check_layer_availability(self, account, region, **params):
        return self._call("batch_check_layer_availability", account, region, params)

    # -- arrangement ---------------------------------------------------------

    def create_repository(self, account, region, name, *, mutability="MUTABLE", exclusion_filters=()):
        self._world.registry(account, region).create_repository(
            name, mutability=mutability, exclusion_filters=exclusion_filters)

    def grant_account(self, account, region, repository_name, grantee):
        self._world.registry(account, region).grant_account(repository_name, grantee)

    def seed_blobs(self, account, region, repository_name, *digests):
        self._world.registry(account, region).seed_blobs(repository_name, *digests)

    def set_blob_availability(self, account, region, repository_name, digest, availability):
        self._world.registry(account, region).set_blob_availability(repository_name, digest, availability)

    def set_image_status(self, account, region, repository_name, digest, status):
        self._world.registry(account, region).set_image_status(repository_name, digest, status)

    def fail(self, account, region, operation, *, code=None, lost=None, after=False, times=1, when=None):
        error = None
        if code is not None:
            error = ECRError(code)
        elif lost is not None:
            error = ResponseLost(applied=lost)
        matcher = None
        if when is not None:
            matcher = lambda request: all(request.get(k) == v for k, v in when.items())  # noqa: E731
        self._world.fail(operation, error, after=after, times=times, when=matcher)

    def fail_item(self, account, region, operation, failure_code, *, reason="injected", times=1, when=None):
        matcher = None
        if when is not None:
            matcher = lambda request, item: all(  # noqa: E731
                (request.get(k) == v if k != "item" else item == v) for k, v in when.items())
        self._world.fail_item(operation, failure_code, reason=reason, times=times, when=matcher)
