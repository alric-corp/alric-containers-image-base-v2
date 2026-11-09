"""Isolation and doubles for the offline tests of the phase-1 real backend.

* :class:`OfflineCase` hides the process environment (``os.environ`` is empty during a test), points
  the AWS config and credential files at a path that does not exist, forbids the credential chain,
  and bans the network at two levels: botocore's ``Endpoint._send`` and the socket connect calls.
  Every attempt is recorded and fails the test. Clients get synthetic credentials explicitly.
* :class:`ModelEcrClient` answers the 12 ECR operations the real backend calls from the KI-07 model
  (through ``model_backend``, the package's one model import), raising botocore ``ClientError`` the
  way botocore does, so the whole catalog can run through ``RealBackend`` offline. It touches the
  model's internal records only to delete (the model has no delete), and records every call.

The account, keys and role are the AWS documentation's examples, never a real account.
"""
from __future__ import annotations

import hashlib
import os
import socket
import tempfile
import unittest
import uuid
from unittest import mock

import boto3
import botocore.credentials
import botocore.endpoint
import botocore.session
from botocore.exceptions import ClientError

from hosted.ecr_model_conformance import real_backend as rb
from hosted.ecr_model_conformance import scenarios
from hosted.ecr_model_conformance.model_backend import ECRError, FakeWorld, ModelBackend

ACCOUNT = "777788889999"           # the configured account of the tests (an AWS documentation example)
ROLE_NAME = "example-pipeline-role"
ROLE_ARN = f"arn:aws:iam::{ACCOUNT}:role/{ROLE_NAME}"
SESSION = "github-r7-a1-ki11"
REGION = "us-east-1"
PREFIX = "ki11-model-test-"
RUN_TOKEN = "r7-a1"
ACCESS_KEY = "AKIAIOSFODNN7EXAMPLE"
SECRET_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
CALLER_ARN = f"arn:aws:sts::{ACCOUNT}:assumed-role/{ROLE_NAME}/{SESSION}"
OK = {"HTTPStatusCode": 200, "RetryAttempts": 0}


def config(**changes) -> rb.RealConfig:
    values = dict(account=ACCOUNT, role_arn=ROLE_ARN, session_name=SESSION, region=REGION, prefix=PREFIX,
                  run_token=RUN_TOKEN)
    values.update(changes)
    return rb.RealConfig(**values)


def real_args(**changes) -> list:
    values = {"--account": ACCOUNT, "--role-arn": ROLE_ARN, "--session-name": SESSION, "--region": REGION,
              "--prefix": PREFIX, "--run-token": RUN_TOKEN,
              "--window": "ki11-window-1", "--profile": "factory-v2-dev-operator"}
    values.update(changes)
    argv = ["--backend", "real"]
    for key, value in values.items():
        if value is not None:
            argv += [key, value]
    return argv


class NetworkAttempt(AssertionError):
    pass


class OfflineCase(unittest.TestCase):
    """No environment, no credential chain, no network; synthetic explicit credentials."""

    def setUp(self):
        self.network_attempts = []
        missing = os.path.join(tempfile.gettempdir(), f"ki11-missing-{uuid.uuid4().hex}")
        self.assertFalse(os.path.exists(missing))
        self.missing = missing
        attempts = self.network_attempts

        def banned(*args, **kwargs):
            attempts.append(args[:1])
            raise NetworkAttempt("a test tried to reach the network")

        def no_resolver(*args, **kwargs):
            raise AssertionError("the credential chain was consulted")

        for patcher in (mock.patch.dict(os.environ, {}, clear=True),
                        mock.patch.object(botocore.endpoint.Endpoint, "_send", banned),
                        mock.patch.object(socket.socket, "connect", banned),
                        mock.patch.object(socket.socket, "connect_ex", banned),
                        mock.patch.object(socket, "create_connection", banned),
                        mock.patch.object(botocore.credentials, "create_credential_resolver", no_resolver)):
            patcher.start()
            self.addCleanup(patcher.stop)
        self.addCleanup(self._assert_offline)

    def _assert_offline(self):
        self.assertEqual(self.network_attempts, [], "a test tried to reach the network")

    def session(self, region=REGION) -> boto3.session.Session:
        core = botocore.session.Session()
        core.set_config_variable("config_file", os.path.join(self.missing, "config"))
        core.set_config_variable("credentials_file", os.path.join(self.missing, "credentials"))
        return boto3.session.Session(botocore_session=core, aws_access_key_id=ACCESS_KEY,
                                     aws_secret_access_key=SECRET_KEY, region_name=region)

    def clients(self, cfg=None):
        return rb.new_clients(self.session(), cfg or config())

    def backend(self, ecr, *, cfg=None, ordinal=1, preimages=None, sleeps=None, reread_delays=(0,)):
        cfg = cfg or config()
        sleeps = sleeps if sleeps is not None else []
        return rb.RealBackend(ecr=ecr, config=cfg, ordinal=ordinal, catalog_account="111122223333",
                              catalog_region="us-east-1", preimages=preimages or rb.BlobPreimages(),
                              masker=rb.Masker(cfg), sleep=sleeps.append, clock=lambda: 1_800_000_000.0,
                              reread_delays=reread_delays)


class AddressRecorder(ModelBackend):
    """The model backend, noting every use of the catalog's other account or other region (lesson 3).

    Every operation and arrangement records its account and region arguments, the request values and the
    grantee; the switchable scenarios get a recorder too, so their forced readings are covered.
    """

    OTHER = (scenarios.OTHER_ACCOUNT, scenarios.OTHER_REGION)

    def __init__(self, hypotheses=None, log=None):
        super().__init__(hypotheses)
        self.log = log if log is not None else []

    def with_hypotheses(self, **fields):
        import dataclasses
        return AddressRecorder(dataclasses.replace(self._hypotheses, **fields), self.log)

    def _note(self, *values):
        self.log.extend(value for value in values if isinstance(value, str) and value in self.OTHER)

    def _call(self, operation, account, region, params):
        self._note(account, region, *params.values())
        return super()._call(operation, account, region, params)

    def create_repository(self, account, region, name, **options):
        self._note(account, region)
        return super().create_repository(account, region, name, **options)

    def grant_account(self, account, region, repository_name, grantee):
        self._note(account, region, grantee)
        return super().grant_account(account, region, repository_name, grantee)

    def seed_blobs(self, account, region, *rest):
        self._note(account, region)
        return super().seed_blobs(account, region, *rest)

    def set_image_status(self, account, region, *rest):
        self._note(account, region)
        return super().set_image_status(account, region, *rest)

    def set_blob_availability(self, account, region, *rest):
        self._note(account, region)
        return super().set_blob_availability(account, region, *rest)

    def fail(self, account, region, *rest, **options):
        self._note(account, region)
        return super().fail(account, region, *rest, **options)

    def fail_item(self, account, region, *rest, **options):
        self._note(account, region)
        return super().fail_item(account, region, *rest, **options)


def client_error(code: str, status: int, operation: str) -> ClientError:
    return ClientError({"Error": {"Code": code, "Message": f"{code} (model)"},
                        "ResponseMetadata": {"HTTPStatusCode": status, "RetryAttempts": 0}}, operation)


class ModelEcrClient:
    """The 12 ECR operations of the real backend answered by the KI-07 model (offline boto3 client double)."""

    OPERATIONS = tuple(rb.OPERATION_ACTIONS)

    def __init__(self, account=ACCOUNT, region=REGION):
        self.world = FakeWorld()
        self.account, self.region = account, region
        self.calls = []
        self._uploads = {}

    def __getattr__(self, name):
        raise AttributeError(f"the double has no ECR operation {name!r}")

    # -- plumbing ----------------------------------------------------------------------------------

    def _enter(self, operation, params):
        self.calls.append((operation, dict(params)))
        if params.get("registryId") != self.account:
            raise AssertionError("a request without the configured registryId")

    def _model(self, operation, params):
        client = self.world.client(self.account, self.region)
        try:
            answer = getattr(client, operation)(**params)
        except ECRError as error:
            raise client_error(error.code, error.status, operation) from None
        return dict(answer, ResponseMetadata=dict(OK))

    def _registry(self):
        return self.world.registry(self.account, self.region)

    # -- the modelled reads and the write ----------------------------------------------------------

    def describe_repositories(self, **params):
        self._enter("describe_repositories", params)
        return self._model("describe_repositories", params)

    def describe_images(self, **params):
        self._enter("describe_images", params)
        return self._model("describe_images", params)

    def batch_get_image(self, **params):
        self._enter("batch_get_image", params)
        return self._model("batch_get_image", params)

    def put_image(self, **params):
        self._enter("put_image", params)
        return self._model("put_image", params)

    def list_image_referrers(self, **params):
        self._enter("list_image_referrers", params)
        return self._model("list_image_referrers", params)

    def batch_check_layer_availability(self, **params):
        self._enter("batch_check_layer_availability", params)
        return self._model("batch_check_layer_availability", params)

    # -- arrangement and cleanup -------------------------------------------------------------------

    def create_repository(self, **params):
        self._enter("create_repository", params)
        name = params["repositoryName"]
        filters = tuple(item["filter"] for item in params.get("imageTagMutabilityExclusionFilters", ()))
        try:
            self._registry().create_repository(name, mutability=params.get("imageTagMutability", "MUTABLE"),
                                               exclusion_filters=filters)
        except ValueError as error:
            code = "RepositoryAlreadyExistsException" if "already exists" in str(error) else "InvalidParameterException"
            raise client_error(code, 400, "CreateRepository") from None
        return {"repository": {"registryId": self.account, "repositoryName": name}, "ResponseMetadata": dict(OK)}

    def initiate_layer_upload(self, **params):
        self._enter("initiate_layer_upload", params)
        self._present(params["repositoryName"], "InitiateLayerUpload")
        upload_id = str(uuid.UUID(int=len(self._uploads) + 1))
        self._uploads[upload_id] = b""
        return {"uploadId": upload_id, "partSize": 10485760, "ResponseMetadata": dict(OK)}

    def upload_layer_part(self, **params):
        self._enter("upload_layer_part", params)
        if params["uploadId"] not in self._uploads:
            raise client_error("UploadNotFoundException", 400, "UploadLayerPart")
        self._uploads[params["uploadId"]] += params["layerPartBlob"]
        return {"lastByteReceived": params["partLastByte"], "ResponseMetadata": dict(OK)}

    def complete_layer_upload(self, **params):
        self._enter("complete_layer_upload", params)
        data = self._uploads.pop(params["uploadId"])
        digest = params["layerDigests"][0]
        if "sha256:" + hashlib.sha256(data).hexdigest() != digest:
            raise client_error("InvalidLayerException", 400, "CompleteLayerUpload")
        repository = self._present(params["repositoryName"], "CompleteLayerUpload")
        if digest in repository.blobs:
            raise client_error("LayerAlreadyExistsException", 400, "CompleteLayerUpload")
        self._registry().seed_blobs(params["repositoryName"], digest)
        return {"layerDigest": digest, "ResponseMetadata": dict(OK)}

    def batch_delete_image(self, **params):
        self._enter("batch_delete_image", params)
        repository = self._present(params["repositoryName"], "BatchDeleteImage")
        deleted, failures = [], []
        for image_id in params["imageIds"]:
            digest = image_id.get("imageDigest")
            if digest in repository.images:
                del repository.images[digest]
                for tag in [tag for tag, target in repository.tags.items() if target == digest]:
                    del repository.tags[tag]
                deleted.append({"imageDigest": digest})
            else:
                failures.append({"imageId": image_id, "failureCode": "ImageNotFound", "failureReason": "absent"})
        return {"imageIds": deleted, "failures": failures, "ResponseMetadata": dict(OK)}

    def delete_repository(self, **params):
        self._enter("delete_repository", params)
        repository = self._present(params["repositoryName"], "DeleteRepository")
        if repository.images and not params.get("force"):
            raise client_error("RepositoryNotEmptyException", 400, "DeleteRepository")
        del self._registry()._repositories[params["repositoryName"]]
        return {"repository": {"registryId": self.account, "repositoryName": params["repositoryName"]},
                "ResponseMetadata": dict(OK)}

    def _present(self, name, operation):
        repository = self._registry()._repositories.get(name)
        if repository is None:
            raise client_error("RepositoryNotFoundException", 400, operation)
        return repository
