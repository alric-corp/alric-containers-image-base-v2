"""The harness path of phase 1: selection, self-checks, classification, rollup, exit status and report.

The whole catalog runs through ``RealBackend`` with the KI-07 model behind the client double: every
scenario the real backend executes must reproduce its phase-0 result, so the mapping onto test names,
the configured account and the region changes nothing a scenario observes.
"""
import contextlib
import io
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from botocore.stub import Stubber

from hosted.ecr_model_conformance import backend as neutral
from hosted.ecr_model_conformance import controls, harness, scenarios
from hosted.ecr_model_conformance import real_backend as rb
from hosted.ecr_model_conformance.tests import support

ROOT = pathlib.Path(__file__).resolve().parents[3]
SWITCHABLE = {sc.id for sc in scenarios.all_scenarios() if sc.hypothesis_field is not None}


class Sweep(support.OfflineCase):
    def sweep(self, ecr=None, **arg_changes):
        ecr = ecr or support.ModelEcrClient()
        _, sts = self.clients()
        stub = Stubber(sts)
        stub.add_response("get_caller_identity", {"Account": support.ACCOUNT, "Arn": support.CALLER_ARN,
                                                  "UserId": "AROAEXAMPLE:x", "ResponseMetadata": dict(support.OK)})
        stub.activate()
        self.addCleanup(stub.deactivate)
        out = pathlib.Path(tempfile.mkdtemp()) / "report"
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            code = harness.main(support.real_args(**dict({"--report-dir": str(out)}, **arg_changes)),
                                session_factory=lambda profile: self.session(),
                                clients_factory=lambda session, cfg: (ecr, sts), sleep=lambda s: None)
        return code, json.loads((out / "report.json").read_text(encoding="utf-8")), ecr


class CatalogOverTheModelTests(Sweep):
    def test_every_executed_scenario_reproduces_its_phase_0_result(self):
        code, report, ecr = self.sweep()
        self.assertEqual(code, harness.EXIT_OK)
        classes = {row["id"]: row["class"] for row in report["scenarios"]}
        self.assertEqual(len(classes), 74)
        expected_not_executed = set(rb.PHASE1_NOT_EXECUTED) | SWITCHABLE
        self.assertEqual({i for i, k in classes.items() if k == "NOT_EXECUTED"}, expected_not_executed)
        self.assertEqual(len(expected_not_executed), 24)
        self.assertEqual({k for i, k in classes.items() if i not in expected_not_executed}, {"CONFORMS"})
        self.assertEqual(report["counts"], {"CONFORMS": 50, "NOT_EXECUTED": 24})

    def test_every_request_is_in_the_matrix_under_the_prefix_with_the_configured_registry(self):
        _, report, ecr = self.sweep()
        self.assertTrue(ecr.calls)
        for operation, params in ecr.calls:
            self.assertIn(operation, rb.OPERATION_ACTIONS)
            self.assertEqual(params["registryId"], support.ACCOUNT)
            for name in [params.get("repositoryName")] + list(params.get("repositoryNames", [])):
                if name is not None:
                    self.assertTrue(name.startswith(support.PREFIX + support.RUN_TOKEN + "-s"), name)
                    self.assertEqual(rb.repository_name_problems(name, support.PREFIX), [])
        self.assertTrue(set(report["iam_actions_used"]) <= set(controls.PHASE1_IAM_ACTIONS) | {rb.IDENTITY_ACTION})
        self.assertEqual(report["iam_actions_used"][0], rb.IDENTITY_ACTION)

    def test_every_repository_created_is_deleted_and_confirmed_absent(self):
        _, report, ecr = self.sweep()
        self.assertEqual(ecr._registry()._repositories, {})
        created = [row for row in report["scenarios"] if row.get("cleanup", {}).get("recorded")]
        self.assertTrue(created)
        self.assertTrue(all(row["cleanup"]["complete"] for row in created))

    def test_the_not_executed_never_confirm_an_id(self):
        _, report, _ = self.sweep()
        for cid, klass in report["by_id"].items():
            covering = [row["class"] for row in report["scenarios"] if cid in row["covers"]]
            if "NOT_EXECUTED" in covering:
                with self.subTest(id=cid):
                    self.assertNotEqual(klass, "CONFORMS")
        self.assertEqual(report["by_id"]["H-11"], "NOT_EXECUTED")   # only its switchable scenario
        self.assertEqual(report["by_id"]["M-24"], "NOT_EXECUTED")   # set_image_status, in SC-M24 and SC-H-24
        self.assertEqual(report["by_id"]["H-05"], "INCONCLUSIVE")   # SC-M34 conforms, SC-H05 not executed

    def test_a_divergence_of_hosted_ecr_from_the_model_is_diverges_with_exit_1(self):
        ecr = support.ModelEcrClient()
        original = ecr.put_image

        def other_digest(**params):  # an ECR that stores another text than the one sent
            answer = original(**params)
            answer["image"] = dict(answer["image"], imageId=dict(answer["image"]["imageId"], imageDigest="sha256:" + "0" * 64))
            return answer
        ecr.put_image = other_digest
        code, report, _ = self.sweep(ecr)
        self.assertEqual(code, harness.EXIT_DIVERGENCE)
        classes = {row["id"]: row["class"] for row in report["scenarios"]}
        self.assertEqual(classes["SC-M08"], "DIVERGES")

    def test_an_inconclusive_answer_never_counts_as_a_conformance(self):
        ecr = support.ModelEcrClient()
        original = ecr.describe_images

        def throttled(**params):
            ecr.calls.append(("describe_images", params))
            if params.get("imageIds") and params["imageIds"][0].get("imageTag") == "stable":
                raise support.client_error("ThrottlingException", 400, "DescribeImages")
            return original(**params)
        ecr.describe_images = throttled
        code, report, _ = self.sweep(ecr)
        self.assertEqual(code, harness.EXIT_INCONCLUSIVE)
        classes = {row["id"]: row["class"] for row in report["scenarios"]}
        self.assertEqual(classes["SC-M18"], "INCONCLUSIVE")
        self.assertNotIn("DIVERGES", classes.values())

    def test_an_existing_test_repository_stops_the_run_untouched(self):
        ecr = support.ModelEcrClient()
        taken = f"{support.PREFIX}{support.RUN_TOKEN}-s04-r01"   # SC-M04 is scenario 4; its first name
        ecr._registry().create_repository(taken)
        code, report, _ = self.sweep(ecr)
        self.assertEqual(code, harness.EXIT_HARNESS)
        classes = [row["class"] for row in report["scenarios"]]
        self.assertEqual(classes[3], "HARNESS_ERROR")
        self.assertEqual(set(classes[4:]), {"NOT_STARTED"})
        self.assertIn(taken, ecr._registry()._repositories)
        self.assertFalse(any(op in ("delete_repository", "batch_delete_image") and params.get("repositoryName") == taken
                             for op, params in ecr.calls))


class VerdictTests(Sweep):
    """The verdict of a real run, by exit status: the addendum's runs one by one."""

    def test_a_program_error_during_creation_is_visible_and_cannot_claim_cleanup(self):
        ecr = support.ModelEcrClient()
        original = ecr.create_repository
        created = []

        def broken(**params):
            original(**params)
            created.append(params["repositoryName"])
            raise RuntimeError("synthetic program defect after the request")
        ecr.create_repository = broken
        code, report, _ = self.sweep(ecr)
        self.assertEqual(len(created), 1)
        self.assertIn(created[0], ecr._registry()._repositories)
        self.assertFalse(any(op in ("delete_repository", "batch_delete_image") for op, _ in ecr.calls))
        index = next(i for i, row in enumerate(report["scenarios"]) if "cleanup" in row)
        first = report["scenarios"][index]
        self.assertEqual(first["class"], harness.HARNESS_ERROR)
        self.assertIn("RuntimeError", first["reason"])
        self.assertEqual({row["class"] for row in report["scenarios"][index + 1:]}, {harness.NOT_STARTED})
        self.assertFalse(first["cleanup"]["complete"])
        self.assertEqual(first["cleanup"]["created"], [])
        self.assertEqual(len(report["possible_leftovers"]), 1)
        self.assertTrue(report["cleanup_failed"])
        self.assertEqual(code, harness.EXIT_CLEANUP)

    def failing_on(self, operation, error_factory):
        ecr = support.ModelEcrClient()
        original = getattr(ecr, operation)

        def flaky(**params):  # the first stable read of every scenario has no answer
            ecr.calls.append((operation, params))
            if params.get("imageIds") and params["imageIds"][0].get("imageTag") == "stable":
                raise error_factory()
            return original(**params)
        setattr(ecr, operation, flaky)
        return ecr

    def test_a_connection_error_or_a_timeout_is_inconclusive_with_exit_5_never_pass_or_fail(self):
        from botocore.exceptions import EndpointConnectionError, ReadTimeoutError
        endpoint = "https://api.ecr.us-east-1.amazonaws.com"
        for label, factory in (("connection", lambda: EndpointConnectionError(endpoint_url=endpoint)),
                               ("timeout", lambda: ReadTimeoutError(endpoint_url=endpoint))):
            with self.subTest(error=label):
                code, report, _ = self.sweep(self.failing_on("describe_images", factory))
                self.assertEqual(code, harness.EXIT_INCONCLUSIVE)
                classes = {row["id"]: row["class"] for row in report["scenarios"]}
                self.assertEqual(classes["SC-M18"], "INCONCLUSIVE")
                self.assertNotIn("DIVERGES", classes.values())
                self.assertNotIn("HARNESS_ERROR", classes.values())
                self.assertEqual(set(classes.values()), {"CONFORMS", "INCONCLUSIVE", "NOT_EXECUTED"})

    def run_subset(self, ids):
        catalog = [sc for sc in scenarios.all_scenarios() if sc.id in ids]
        preimages = rb.BlobPreimages()
        with preimages.recording():
            rows, failed = harness.run_real_catalog(catalog, ecr=support.ModelEcrClient(), config=support.config(),
                                                    preimages=preimages, masker=rb.Masker(support.config()),
                                                    sleep=lambda s: None, clock=lambda: 0.0, reread_delays=(0,))
        return rows, harness.real_exit(rows, failed)

    def test_a_run_with_only_passes_exits_0(self):
        rows, code = self.run_subset({"SC-M04", "SC-M08", "SC-M18", "SC-M45"})
        self.assertEqual([row["class"] for row in rows], ["CONFORMS"] * 4)
        self.assertEqual(code, harness.EXIT_OK)

    def test_a_run_without_fail_with_not_executed_exits_0_and_counts_them_apart(self):
        code, report, _ = self.sweep()
        self.assertEqual(code, harness.EXIT_OK)
        self.assertEqual(report["counts"], {"CONFORMS": 50, "NOT_EXECUTED": 24})

    def test_a_run_with_only_not_executed_exits_4_nothing_was_observed(self):
        rows, code = self.run_subset({"SC-M01", "SC-M03", "SC-H11", "SC-FAULT"})
        self.assertEqual({row["class"] for row in rows}, {"NOT_EXECUTED"})
        self.assertEqual(code, harness.EXIT_HARNESS)

    def test_a_fail_makes_the_exit_1(self):
        rows, code = self.run_subset({"SC-M04"})
        self.assertEqual(code, harness.EXIT_OK)
        self.assertEqual(harness.real_exit([{"class": "CONFORMS"}, {"class": "DIVERGES"}], False), harness.EXIT_DIVERGENCE)


class OtherAccountOrRegionTests(Sweep):
    def test_every_scenario_that_uses_another_account_or_region_is_not_executed_on_the_real_backend(self):
        users = {}
        for scenario in scenarios.all_scenarios():
            recorder = support.AddressRecorder()
            scenario.run(recorder)
            if recorder.log:
                users[scenario.id] = sorted(set(recorder.log))
        # derived from the catalog against the model, not listed by hand (lesson 3)
        self.assertEqual(users, {"SC-M01": [scenarios.OTHER_REGION], "SC-M03": [scenarios.OTHER_ACCOUNT],
                                 "SC-H11": [scenarios.OTHER_ACCOUNT]})
        _, report, _ = self.sweep()
        rows = {row["id"]: row for row in report["scenarios"]}
        for scenario_id in users:
            with self.subTest(scenario=scenario_id):
                self.assertEqual(rows[scenario_id]["class"], "NOT_EXECUTED")
                self.assertTrue(rows[scenario_id]["reason"])
                self.assertEqual(rows[scenario_id].get("calls", []), [])  # no request reached the client

    def test_against_the_model_they_still_run_and_pass(self):
        from hosted.ecr_model_conformance.model_backend import ModelBackend
        rows = harness.run_catalog([sc for sc in scenarios.all_scenarios() if sc.id in ("SC-M01", "SC-M03", "SC-H11")],
                                   ModelBackend)
        self.assertEqual([row["verdict"] for row in rows], ["PASS", "PASS", "PASS"])


class ClassificationTests(support.OfflineCase):
    def classify(self, scenario_id, observation=None, error=None, events=()):
        scenario = {sc.id: sc for sc in scenarios.all_scenarios()}[scenario_id]
        backend = self.backend(support.ModelEcrClient())
        backend.events.extend(rb.Event(kind, "reason") for kind in events)
        return harness.classify_real(scenario, observation, error, backend)[0]

    def test_the_precedence_of_the_classes(self):
        passed = scenarios.Observation(neutral.Returned({}), verdict=neutral.Verdict("PASS", "x", "x"))
        failed = scenarios.Observation(neutral.Returned({}), verdict=neutral.Verdict("FAIL", "x", "y"))
        skipped = scenarios.Observation(neutral.Returned({}), verdict=neutral.not_executed("x"))
        self.assertEqual(self.classify("SC-M08", passed), "CONFORMS")
        self.assertEqual(self.classify("SC-M08", failed), "DIVERGES")
        self.assertEqual(self.classify("SC-M08", passed, events=["inconclusive"]), "INCONCLUSIVE")
        self.assertEqual(self.classify("SC-M08", failed, events=["inconclusive"]), "INCONCLUSIVE")
        self.assertEqual(self.classify("SC-M08", passed, events=["not_executable"]), "HARNESS_ERROR")
        self.assertEqual(self.classify("SC-M08", passed, events=["harness_error"]), "HARNESS_ERROR")
        self.assertEqual(self.classify("SC-M08", passed, events=["stop"]), "HARNESS_ERROR")
        self.assertEqual(self.classify("SC-M08", error=rb.Inconclusive("x")), "INCONCLUSIVE")
        self.assertEqual(self.classify("SC-M08", error=rb.ArrangementRefused("CreateRepository", "X")), "INCONCLUSIVE")
        self.assertEqual(self.classify("SC-M08", error=KeyError("imageDetails")), "HARNESS_ERROR")
        self.assertEqual(self.classify("SC-M08", scenarios.Observation(neutral.Returned({}))), "HARNESS_ERROR")
        self.assertEqual(self.classify("SC-M08", skipped), "HARNESS_ERROR")      # not switchable
        self.assertEqual(self.classify("SC-H05", skipped), "NOT_EXECUTED")       # switchable

    def test_the_exit_status_takes_the_worst_condition(self):
        def rows(*classes):
            return [{"class": klass} for klass in classes]
        self.assertEqual(harness.real_exit(rows("CONFORMS", "NOT_EXECUTED"), False), 0)
        self.assertEqual(harness.real_exit(rows("CONFORMS", "INCONCLUSIVE"), False), 5)
        self.assertEqual(harness.real_exit(rows("DIVERGES", "INCONCLUSIVE"), False), 1)
        self.assertEqual(harness.real_exit(rows("DIVERGES", "HARNESS_ERROR"), False), 4)
        self.assertEqual(harness.real_exit(rows("CONFORMS", "NOT_STARTED"), False), 4)
        self.assertEqual(harness.real_exit(rows("DIVERGES"), True), 3)
        self.assertEqual(harness.real_exit(rows("NOT_EXECUTED"), False), 4)  # nothing executed is never OK
        self.assertEqual(harness.real_exit([], False), 4)

    def test_rollup_never_confirms_a_partly_covered_id(self):
        def row(cid, klass):
            return {"covers": [cid], "class": klass}
        result = harness.rollup([row("M-1", "CONFORMS"), row("M-1", "NOT_EXECUTED"), row("M-2", "NOT_EXECUTED"),
                                 row("M-3", "CONFORMS"), row("M-4", "DIVERGES"), row("M-4", "INCONCLUSIVE"),
                                 row("M-5", "HARNESS_ERROR"), row("M-6", "NOT_STARTED")])
        self.assertEqual(result, {"M-1": "INCONCLUSIVE", "M-2": "NOT_EXECUTED", "M-3": "CONFORMS",
                                  "M-4": "DIVERGES", "M-5": "INCONCLUSIVE", "M-6": "NOT_EXECUTED"})


class SelfCheckTests(unittest.TestCase):
    def test_the_phase_1_tables_are_consistent_with_the_catalog_and_the_matrix(self):
        self.assertEqual(harness.phase1_self_check(scenarios.all_scenarios()), [])

    def test_a_drift_of_the_phase_1_tables_is_caught(self):
        catalog = scenarios.all_scenarios()
        with mock.patch.dict(rb.OPERATION_ACTIONS, {"set_repository_policy": "ecr:SetRepositoryPolicy"}):
            self.assertTrue(harness.phase1_self_check(catalog))
        with mock.patch.dict(rb.PHASE1_NOT_EXECUTED, {"SC-NONE": "x"}):
            self.assertIn("PHASE1_NOT_EXECUTED names SC-NONE, absent from the catalog", harness.phase1_self_check(catalog))
        with mock.patch.dict(rb.PHASE1_NOT_EXECUTED, {"SC-H05": "x"}):
            self.assertIn("PHASE1_NOT_EXECUTED names the switchable SC-H05", harness.phase1_self_check(catalog))
        reduced = {k: v for k, v in rb.PHASE1_NOT_EXECUTED.items() if k != "SC-M03"}
        with mock.patch.object(rb, "PHASE1_NOT_EXECUTED", reduced):
            self.assertIn("SC-M03 (grant_account) is not declared not executed", harness.phase1_self_check(catalog))

    def test_the_matrix_is_the_11_valid_actions_and_list_image_referrers_is_authorized_by_one_of_them(self):
        self.assertEqual(controls.PHASE1_IAM_ACTIONS, (
            "ecr:CreateRepository", "ecr:DescribeRepositories", "ecr:DescribeImages", "ecr:BatchGetImage",
            "ecr:PutImage", "ecr:InitiateLayerUpload", "ecr:UploadLayerPart", "ecr:CompleteLayerUpload",
            "ecr:BatchCheckLayerAvailability", "ecr:BatchDeleteImage", "ecr:DeleteRepository"))
        self.assertEqual(rb.OPERATION_ACTIONS["list_image_referrers"], "ecr:BatchGetImage")
        self.assertIn(rb.OPERATION_ACTIONS["list_image_referrers"], controls.PHASE1_IAM_ACTIONS)
        self.assertEqual(len(rb.OPERATION_ACTIONS), 12)  # ListImageReferrers stays an operation of the backend
        self.assertEqual(set(rb.OPERATION_ACTIONS.values()), set(controls.PHASE1_IAM_ACTIONS))
        for action in ("ecr:ListImageReferrers", "ecr:BatchImportUpstreamImage", "ecr:TagResource"):
            self.assertNotIn(action, controls.PHASE1_IAM_ACTIONS)
            self.assertNotIn(action, rb.OPERATION_ACTIONS.values())

    def test_each_new_matrix_check_catches_its_drift(self):
        catalog = scenarios.all_scenarios()
        twelve = controls.PHASE1_IAM_ACTIONS + ("ecr:ListImageReferrers",)
        with mock.patch.object(controls, "PHASE1_IAM_ACTIONS", twelve):
            self.assertIn("no operation of the real backend uses the matrix action ecr:ListImageReferrers",
                          harness.phase1_self_check(catalog))
        with mock.patch.dict(rb.OPERATION_ACTIONS, {"list_image_referrers": "ecr:ListImageReferrers"}):
            self.assertIn("list_image_referrers is authorized by ecr:ListImageReferrers, outside PHASE1_IAM_ACTIONS",
                          harness.phase1_self_check(catalog))
        for extra in ("ecr:BatchImportUpstreamImage", "ecr:TagResource"):
            with self.subTest(extra=extra, where="matrix"):
                with mock.patch.object(controls, "PHASE1_IAM_ACTIONS", controls.PHASE1_IAM_ACTIONS + (extra,)):
                    self.assertIn(f"no operation of the real backend uses the matrix action {extra}",
                                  harness.phase1_self_check(catalog))
            with self.subTest(extra=extra, where="map"):
                with mock.patch.dict(rb.OPERATION_ACTIONS, {"create_repository": extra}):
                    problems = harness.phase1_self_check(catalog)
                    self.assertIn(f"create_repository is authorized by {extra}, outside PHASE1_IAM_ACTIONS", problems)
                    self.assertIn("no operation of the real backend uses the matrix action ecr:CreateRepository", problems)
        with mock.patch.object(controls, "PHASE1_IAM_ACTIONS", controls.PHASE1_IAM_ACTIONS + ("ecr:BatchGetImage",)):
            self.assertIn("PHASE1_IAM_ACTIONS repeats an action", harness.phase1_self_check(catalog))

    def test_the_roteiro_7_1_table_is_exactly_the_matrix(self):
        self.assertEqual(harness._iam_matrix_check(), "passed")
        text = harness.ROTEIRO.read_text(encoding="utf-8")
        missing = text.replace("| `ecr:DeleteRepository` |", "| — |")
        self.assertIn("does not grant ecr:DeleteRepository", harness._iam_matrix_check(missing))
        granted = text.replace("| `ecr:BatchDeleteImage` |", "| `ecr:BatchDeleteImage`, `ecr:SetRepositoryPolicy` |")
        self.assertIn("grants ecr:SetRepositoryPolicy", harness._iam_matrix_check(granted))
        back = text.replace("| `ecr:BatchDeleteImage` |", "| `ecr:BatchDeleteImage`, `ecr:ListImageReferrers` |")
        self.assertIn("grants ecr:ListImageReferrers", harness._iam_matrix_check(back))
        self.assertEqual(harness._iam_matrix_check("no section"), "ROTEIRO.md has no §7.1")

    def test_the_model_path_reports_the_matrix_check(self):
        from hosted.ecr_model_conformance.model_backend import hypotheses_fields
        summary = harness.self_check(scenarios.all_scenarios(), model_fields=hypotheses_fields())
        self.assertEqual(summary["iam_matrix"], "passed")
        self.assertEqual(summary["model_cross_check"], "passed")


class Te3PairTests(unittest.TestCase):
    """E-5, ecr:BatchCheckLayerAvailability@TE-3: the pair counts only when the scenario repository answered a
    200 that reports the seeded layer, by its exact digest, AVAILABLE and no failure. Anything else is a
    divergence or does not conclude, never a conformance."""

    def run_te3(self, ecr):
        catalog = [sc for sc in scenarios.all_scenarios() if sc.id == "SC-TE3"]
        preimages = rb.BlobPreimages()
        with preimages.recording():
            rows, failed = harness.run_real_catalog(catalog, ecr=ecr, config=support.config(),
                                                    preimages=preimages, masker=rb.Masker(support.config()),
                                                    sleep=lambda s: None, clock=lambda: 0.0, reread_delays=(0,))
        self.assertEqual(len(rows), 1)
        return rows[0], failed, harness.real_exit(rows, failed)

    def answering(self, change):
        ecr = support.ModelEcrClient()
        original = ecr.batch_check_layer_availability

        def changed(**params):
            return change(original(**params), params)
        ecr.batch_check_layer_availability = changed
        return ecr

    def test_the_seeded_layer_reported_available_counts_and_the_receipt_carries_the_answer(self):
        ecr = support.ModelEcrClient()
        row, failed, code = self.run_te3(ecr)
        self.assertEqual((row["class"], failed, code), ("CONFORMS", False, harness.EXIT_OK))
        self.assertEqual(row["verdict"]["status"], "PASS")
        self.assertIn("reported AVAILABLE, no failure: True", row["note"])
        self.assertIn("sha256:", row["note"])
        calls = [call for call in row["calls"] if call["operation"] == "BatchCheckLayerAvailability"]
        self.assertEqual(len(calls), 1)
        self.assertEqual((calls[0]["action"], calls[0]["outcome"], calls[0]["status"]),
                         ("ecr:BatchCheckLayerAvailability", "Returned", 200))
        self.assertEqual(row["requests"]["BatchCheckLayerAvailability"], 1)
        self.assertEqual(row["covers"], [])
        self.assertTrue(row["cleanup"]["complete"])

    def test_the_check_goes_to_the_scenario_repository_for_exactly_one_digest_before_the_teardown(self):
        ecr = support.ModelEcrClient()
        self.run_te3(ecr)
        names = [operation for operation, _ in ecr.calls]
        index = names.index("batch_check_layer_availability")
        _, params = ecr.calls[index]
        self.assertEqual(set(params), {"registryId", "repositoryName", "layerDigests"})
        self.assertEqual(params["registryId"], support.ACCOUNT)
        self.assertTrue(params["repositoryName"].startswith(support.PREFIX + support.RUN_TOKEN + "-s"))
        self.assertEqual(len(params["layerDigests"]), 1)
        self.assertLess(names.index("complete_layer_upload"), index)        # after the layer is seeded
        self.assertLess(index, names.index("delete_repository"))            # before the teardown
        self.assertEqual(names.count("batch_check_layer_availability"), 1)

    def test_a_layer_reported_any_other_way_diverges(self):
        digest_other = "sha256:" + "0" * 64
        for label, change in (
                ("unavailable", lambda answer, p: dict(answer, layers=[dict(l, layerAvailability="UNAVAILABLE")
                                                                        for l in answer["layers"]])),
                ("archived", lambda answer, p: dict(answer, layers=[dict(l, layerAvailability="ARCHIVED")
                                                                     for l in answer["layers"]])),
                ("another digest", lambda answer, p: dict(answer, layers=[dict(l, layerDigest=digest_other)
                                                                           for l in answer["layers"]])),
                ("no layer", lambda answer, p: dict(answer, layers=[])),
                ("a failure", lambda answer, p: dict(answer, failures=[
                    {"layerDigest": p["layerDigests"][0], "failureCode": "MissingLayerDigest"}]))):
            with self.subTest(answer=label):
                row, failed, code = self.run_te3(self.answering(change))
                self.assertEqual((row["class"], code), ("DIVERGES", harness.EXIT_DIVERGENCE))

    def test_an_answer_that_does_not_conclude_is_never_a_conformance(self):
        for status, name in ((403, "AccessDeniedException"), (400, "ThrottlingException")):
            with self.subTest(code=name):
                def refuse(answer, p, status=status, name=name):
                    raise support.client_error(name, status, "BatchCheckLayerAvailability")
                row, failed, code = self.run_te3(self.answering(refuse))
                self.assertEqual((row["class"], code), ("INCONCLUSIVE", harness.EXIT_INCONCLUSIVE))

    def test_the_scenario_is_part_of_the_real_catalog_and_declares_no_id_it_does_not_decide(self):
        scenario = {sc.id: sc for sc in scenarios.all_scenarios()}["SC-TE3"]
        self.assertEqual(scenario.covers, ())
        self.assertNotIn("SC-TE3", rb.PHASE1_NOT_EXECUTED)
        self.assertIsNone(scenario.hypothesis_field)


class SelectionTests(unittest.TestCase):
    def run_module(self, *argv):
        code = ("import sys, runpy; sys.argv = ['harness'] + sys.argv[1:]\n"
                "try:\n    runpy.run_module('hosted.ecr_model_conformance.harness', run_name='__main__')\n"
                "except SystemExit as exit:\n"
                "    loaded = sorted(m for m in sys.modules if m.startswith(('tests.reference_ecr', "
                "'hosted.ecr_model_conformance.model_backend', 'botocore', 'boto3')))\n"
                "    print('LOADED', loaded); raise\n")
        return subprocess.run([sys.executable, "-B", "-c", code, *argv], cwd=ROOT, capture_output=True, text=True,
                              env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"})

    def test_the_real_path_never_imports_the_model_and_the_check_loads_no_sdk(self):
        result = self.run_module(*support.real_args(), "--check-config")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("LOADED []", result.stdout)

    def test_the_model_path_is_unchanged_and_still_uses_the_model(self):
        result = self.run_module()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("scenarios          : 74 (switchable hypotheses: 11)", result.stdout)
        self.assertIn("not executed       : 0", result.stdout)
        self.assertIn("hosted.ecr_model_conformance.model_backend", result.stdout)

    def test_a_refused_configuration_creates_no_client_and_writes_nothing(self):
        out = pathlib.Path(tempfile.mkdtemp()) / "report"
        for change in ({"--prefix": "image-base-"}, {"--region": "us-gov-west-1"}, {"--session-name": "has space"},
                       {"--account": "12345"}, {"--window": "W"}, {"--run-token": None}):
            with self.subTest(change=change):
                result = self.run_module(*support.real_args(**dict({"--report-dir": str(out)}, **change)))
                self.assertEqual(result.returncode, harness.EXIT_REFUSED)
                self.assertTrue(result.stderr.startswith("REFUSED: "), result.stderr)
                self.assertFalse(out.exists())


if __name__ == "__main__":
    unittest.main()
