"""Offline continuation tests. The simulated service exposes the run, jobs and original ZIPs."""

import copy
from contextlib import nullcontext
import importlib.util
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
import zipfile

from test_cycle_runner import FakeGitHub, add_artifact, add_run, evidence_zip, record_zip
from test_promote_hom import ConditionalBucket
from tests.contracts.test_promote_dev_workflow import load


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "pipeline/scripts/cycle_hom.py"
spec = importlib.util.spec_from_file_location("cycle_hom", SCRIPT)
hom = importlib.util.module_from_spec(spec)
spec.loader.exec_module(hom)
runner, actions = hom.runner, hom.actions
SHA, KEY = "1" * 40, "c" * 64
R, PARENT, CHILD = hom.REPO, 100, 101
REPO_ID, OWNER_ID = 77, 88
WINDOW = "2026-12-04T00:00:00Z"
BASE = actions._epoch(WINDOW) + 12 * 3600
FOUNDATION_WINDOW = "hom-v2-test"
FOUNDATION_PIN = (ROOT / "pipeline/hom/foundation.sha256").read_text().strip()
RELEASE_HASH = "a" * 64
CONFIG = "b" * 64
STAGES = tuple(runner.STAGE_WORKFLOW)
RELEASE = "r201-a1"
DEV_OPERATION = "op-promote-r206-a1"
READER_RUN = "r207-a1"


def stamp(second):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(second))


def approval_at(second):
    return stamp(second)[:-1] + ".000000Z"


def package(files):
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w") as archive:
        for name, value in files.items():
            archive.writestr(name, actions.canonical(value))
    return output.getvalue()


def steps(*succeeded):
    return [{"name": name, "conclusion": conclusion} for name, conclusion in succeeded]


class GitHub(FakeGitHub):
    def __init__(self, unit):
        super().__init__(head=SHA)
        self.unit, self.now = unit, BASE + 90
        self.members = [unit, unit + "-dev"]
        self.digests = dict(zip(self.members, ("sha256:" + "a" * 64, "sha256:" + "b" * 64)))
        self.named_jobs, self.mode = {}, "ack"
        self.promote_effect, self.modified_hom_report, self.refuse = None, None, None

    def sleep(self, seconds):
        self.now += seconds

    def body(self, run):
        return dict(super().body(run), repository={"full_name": R, "id": REPO_ID, "owner": {"id": OWNER_ID}},
                    head_repository={"id": REPO_ID})

    def get(self, path, query):
        status, body = super().get(path, query)
        if path.endswith("/branches/develop"):
            body["protected"] = True
        return status, body

    def jobs(self, run):
        base = dict(self.job(run), run_id=run["id"], status="completed", conclusion="success")
        names = self.named_jobs.get(run["id"], {"job": []})
        return [dict(base, id=run["id"] * 10 + index, name=name, steps=items,
                     **({"status": run["status"], "conclusion": run["conclusion"]} if name == hom.JOB else {}))
                for index, (name, items) in enumerate(names.items())]

    def run(self, identifier, workflow, title=None, *, offset=0, span=1, **options):
        return add_run(self, identifier, workflow, title or workflow, SHA, stamp(BASE + offset),
                       updated=stamp(BASE + offset + span), **options)

    def upload(self, run_id, name, files=None, raw=None):
        raw = package(files) if raw is None else raw
        identifier = add_artifact(self, run_id, SHA, name, raw)
        self.artifacts[identifier]["workflow_run"].update(head_branch="develop", repository_id=REPO_ID,
                                                          head_repository_id=REPO_ID)
        return identifier

    def approval(self, run_id, environment):
        identity = hom.run_name(run_id)
        policy = f"approval-{environment}-1"
        environment_hom = environment == "HOM"
        time_received = self.runs[run_id]["run_started_at"]
        approval = {"approver": f"policy:{policy}@{SHA}", "approved_at": time_received[:-1] + ".000000Z"}
        evidence = {"schema_version": 2 if environment_hom else 1}
        report = {"record": "approval-policy-report", "schema_version": evidence["schema_version"],
                  "command": "approve-by-policy", "environment": environment, "op_id": f"op-promote-{identity}",
                  "exit_code": 0, "error": None, "refusals": [], "decision": "APPROVED", "policy": {"id": policy},
                  "provenance": {"executor": {"revision": SHA}},
                  "release": {"release_id": RELEASE, "source_run": "201", "source_attempt": "1",
                              "source_sha": SHA, "units": [self.unit], "digests": self.digests,
                              "release_sha256": RELEASE_HASH},
                  "write": {"read_back": approval, "outcome": "CREATED"},
                  "verifier": [{"gate": gate, "status": "PASSED", "artifact": member, "digest": value}
                               for member, value in self.digests.items() for gate in ("TRUST", "SCAN")]}
        if environment_hom:
            dev = {"environment": "DEV", "operation": DEV_OPERATION, "release": RELEASE, "source_sha": SHA,
                   "approval_binds_release": True, "reading": {"run": "207", "attempt": "1"},
                   "units": [{"unit": self.unit, "outcome": "PROMOTED", "effects": "CONFIRMED",
                              "members": {member: {"candidate": value, "stable": value, "hold": None}
                                          for member, value in self.digests.items()}}]}
            evidence.update(dev_promotion=dev, sources={"dev_approval_archive_digest": self.artifacts[self.dev_approval]["digest"],
                                                       "dev_independent_read": {"archive_digest": self.artifacts[self.dev_read]["digest"]}})
            report["origin"] = {"environment": "DEV", "approval": self.original_dev_approval}
            report["evidence"] = {"dev_promotion": dev}
        else:
            self.original_dev_approval = approval
            report["evidence"] = {}
        report["evidence"]["sha256"] = hom.digest(actions.canonical(evidence).encode())
        if environment_hom and self.modified_hom_report is not None:
            self.modified_hom_report(report)
        return self.upload(run_id, f"factory-v2-{environment.lower()}-approve-policy-reports-{identity}",
                           {"p2-approve.json": report, "evidence.json": evidence})

    def dispatch(self, request):
        self.dispatches.append(copy.deepcopy(request))
        stage = next(stage for stage, workflow in hom.WORKFLOWS.items() if request["path"].endswith(f"/{workflow}/dispatches"))
        inputs = request["body"]["inputs"]
        if self.mode == "unknown":
            raise TimeoutError()
        identifier = 300 + len(self.dispatches)
        workflow = hom.WORKFLOWS[stage]
        self.run(identifier, workflow, f"auto HOM {stage} {inputs['release']} {inputs['cycle_key']}", offset=self.now - BASE)
        if stage == "approve":
            self.named_jobs[identifier] = {hom.RECEIVER_JOB["approve"]: [], "approve": []}
            if self.refuse is None:
                self.approval(identifier, "HOM")
            else:
                code, lock, writes = self.refuse
                name = hom.run_name(identifier)
                receipt = {"record": "hom-automatic-approval-refusal", "schema_version": 1,
                           "result": "HOLD", "code": code, "operation": f"op-promote-{name}",
                           "issuer": {"run": name, "revision": SHA}, "key": inputs["cycle_key"], "release": RELEASE,
                           "release_sha256": RELEASE_HASH, "digests": self.digests, "lock": lock,
                           "approval_write": writes}
                self.upload(identifier, f"factory-v2-hom-approve-policy-reports-{name}",
                            {hom.DESTINATION_REPORT: receipt})
        else:
            self.named_jobs[identifier] = {hom.RECEIVER_JOB["promote"]: [], "copy": [], "read-back": []}
            name = hom.run_name(identifier)
            report = {"record": "hom-promotion-attestation", "schema_version": 1, "result": "PROMOTED",
                      "operation": f"op-promote-{name}", "release": RELEASE, "release_sha256": RELEASE_HASH,
                      "issuer": {"actor_type": "pipeline", "automated": True, "repository": R, "revision": SHA,
                                 "run": name, "workflow_ref": f"{R}/.github/workflows/promote-hom.yml@refs/heads/develop"},
                      "foundation_sha256": FOUNDATION_PIN, "plan_sha256": "e" * 64, "receipts": {self.unit: "d" * 64}}
            if self.promote_effect is not None:
                self.promote_effect(report)
            self.upload(identifier, f"factory-v2-hom-promotion-reports-{name}", {"promotion.json": report})
        if self.mode == "lost-response":
            raise TimeoutError()
        return {"status": 200, "body": {"workflow_run_id": identifier}, "api_version": actions.API_VERSION}


class ContinuationTests(unittest.TestCase):
    def world(self, *, unit="nodejs24", event="schedule"):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        github = GitHub(unit)
        selected = {"action": "CYCLE", "key": KEY, "unit": unit, "window": WINDOW}
        evaluator = runner._sibling("cycle_schedule")
        modules = patch.dict(sys.modules, {"cycle_schedule": evaluator})
        self.addCleanup(modules.stop)
        modules.start()
        selection = patch.object(evaluator, "scheduled_selection", return_value=selected)
        pins = patch.object(evaluator, "scheduled_pin_requests", return_value=[])
        self.addCleanup(selection.stop)
        self.addCleanup(pins.stop)
        selection.start()
        pins.start()
        github.run(PARENT, "cycle-schedule.yml", f"cycle schedule {event} evaluate at {SHA}", event=event, span=3)
        github.named_jobs[PARENT] = {"Evaluate the cycle schedule": [],
                                    "Dispatch the eligible DEV cycle": steps((runner.SCHEDULE_POST_STEP, "success"),
                                                                            ("Record the dispatched cycle", "success"))}
        artifact = github.upload(PARENT, f"cycle-schedule-decision-r{PARENT}-a1",
                                  {"cycle-schedule-decision.json": {"trigger": {"event": event},
                                   "evaluation": {"evaluated_at": stamp(BASE), "window": {"id": WINDOW}},
                                   "budget": {"cycle_runs_per_day": {"limit": 12}}}})
        schedule = runner.ScheduledDispatch(SHA, PARENT, 1, artifact, github.artifacts[artifact]["digest"][7:],
                                            github, github, lambda: github.now)
        token = schedule.token_prefix + KEY
        github.receipt = github.upload(PARENT, schedule.receipt_name(KEY),
                                       {"dispatch-receipt.json": schedule.receipt(selected, CHILD)})
        github.upload(PARENT, schedule.intent_name(KEY), {"intent.json": schedule.intent(selected)})
        github.run(CHILD, runner.WORKFLOW_FILE, f"cycle DEV {unit} at {SHA} decision {token}", offset=2, span=15,
                   status="in_progress")
        github.named_jobs[CHILD] = {"Run the DEV cycle": steps(("Upload the cycle record", "success")), hom.JOB: []}
        entries = []
        for step, stage in enumerate(STAGES, 1):
            identifier = 200 + step
            workflow = runner.STAGE_WORKFLOW[stage]
            github.run(identifier, workflow, offset=step * 3 + 3)
            entries.append({"stage": stage, "workflow": workflow, "run_id": identifier, "attempt": 1,
                            "sha": SHA, "step_sha256": "3" * 64, "units": [unit],
                            "conclusion": "success", "dispatch_outcome": "DISPATCHED",
                            "url": runner.run_url(R, identifier)})
        build_id = github.upload(201, "publish-evidence-1", raw=evidence_zip(github.digests))
        github.dev_approval = github.approval(205, "DEV")
        with zipfile.ZipFile(ROOT / "build_tests/baseline_real/independent-read-reports.zip") as archive:
            observation = json.loads(archive.read("independent-read.json"))
        translates = {observation["units"][0]: unit, observation["release_id"]: RELEASE,
                      observation["source_sha"]: SHA, observation["operation"]: DEV_OPERATION,
                      observation["operation_sha"]: SHA, observation["collector"]["run"]: READER_RUN,
                      observation["config_sha256"]: CONFIG}
        translates.update({item["digest"]: github.digests[item["member"].replace(observation["units"][0], unit)]
                           for item in observation["members"]})
        text = json.dumps(observation)
        for before, after in translates.items():
            text = text.replace(before, after)
        reading = json.loads(text)
        reading["reads"] = [row for row in reading["reads"]
                            if "/releases/" not in row.get("subject", "") and "/approvals/" not in row.get("subject", "")]
        ref = hom.ReleaseRef(hom.ProducerIdentity(R, REPO_ID, OWNER_ID), hom.ReleaseId.parse(RELEASE))
        original = hom.Approval(ref, hom.Environment.DEV, hom._parse_instant(approval_at(BASE + 18)))
        original_hash = hom.digest(hom.encode_approval(original, github.original_dev_approval["approver"]))
        for kind, digest in (("releases", RELEASE_HASH), ("approvals", original_hash)):
            reading["reads"].append({"service": "s3", "operation": "GetObject", "result": "FOUND", "sha256": digest,
                                     "subject": f"v2/DEV/{kind}/{REPO_ID}-{OWNER_ID}/{RELEASE}.json"})
        github.dev_read = github.upload(207, f"factory-v2-dev-independent-read-reports-{READER_RUN}",
                                        {"independent-read.json": reading})
        github.reading = reading
        result = {"release": RELEASE, "source_sha": SHA, "units": [unit], "digests": github.digests.copy(),
                  "stages": {e["stage"]: hom.stage_observation(e) for e in entries[-3:]},
                  "build_evidence": {"run_id": 201, "attempt": 1, "artifact_id": build_id, "name": "publish-evidence-1",
                                     "digest": github.artifacts[build_id]["digest"],
                                     "member_files": {member: f"{member}.json" for member in github.members}},
                  "independent_evidence": {"artifact_id": github.dev_read, "name": github.artifacts[github.dev_read]["name"],
                                           "digest": github.artifacts[github.dev_read]["digest"], "operation": DEV_OPERATION,
                                           "member": "independent-read.json", "run_id": 207, "attempt": 1, "stable": github.digests}}
        doc = {"record": runner.RECORD, "schema_version": runner.SCHEMA, "repository": R, "outcome": "COMPLETE",
               "cycle": {"units": [unit], "source_sha": SHA, "config_sha256": CONFIG, "run_id": str(CHILD),
                         "attempt": "1", "window": runner.cycle_window(str(CHILD)), "op_id": runner.cycle_op_id(str(CHILD), "1")},
               "continuity": {"initial_sha": SHA, "build_sha": SHA, "advances": []}, "hold": None, "stages": entries,
               "dev_result": result, "schedule_decision": schedule.intent(selected)}
        github.dev_document = doc
        github.dev_record = github.upload(CHILD, f"cycle-dev-record-r{CHILD}-a1", raw=record_zip(doc))
        env = {"GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_REPOSITORY": R, "GITHUB_JOB": "hom", "GITHUB_SHA": SHA,
               "GITHUB_REF": "refs/heads/develop", "GITHUB_REF_PROTECTED": "true", "CYCLE_HOM_ENABLED": "true",
               "GITHUB_WORKFLOW_REF": f"{R}/.github/workflows/cycle-dev.yml@refs/heads/develop",
               "DISPATCH_SHA": SHA, "DISPATCH_UNITS": unit, "DISPATCH_DECISION": token, "HOM_WINDOW": FOUNDATION_WINDOW,
               "GITHUB_RUN_ID": str(CHILD), "GITHUB_RUN_ATTEMPT": "1", "RUNNER_TEMP": temporary.name}
        caller = hom.Continuation(env, github, github, github, clock=lambda: github.now, sleep=github.sleep)
        caller.read_context()
        return github, caller

    def publish(self, github, caller, phase):
        filename = f"{phase}-intent.json"
        identifier = github.upload(CHILD, hom.stage_name(phase, caller.identity),
                                   {filename: json.loads((caller.folder / filename).read_bytes())})
        caller.env.update(INTENT_ID=str(identifier), INTENT_DIGEST=github.artifacts[identifier]["digest"][7:])

    def modify(self, github, identifier, files, *, digest=None):
        raw = package(files)
        github.zips[identifier] = raw
        github.artifacts[identifier].update(digest=digest or "sha256:" + hom.digest(raw), size_in_bytes=len(raw))

    def first_two(self, github, caller):
        self.assertTrue(caller.prepare())
        self.assertEqual(github.dispatches, [])
        self.publish(github, caller, "approval")
        self.assertTrue(caller.approve())
        self.publish(github, caller, "promotion")

    def test_actual_flow_requires_persisted_evidence_and_a_distinct_independent_hom_job(self):
        github, caller = self.world()
        self.first_two(github, caller)
        caller.promote()
        result = caller.record
        self.assertEqual(result["outcome"], "PROMOTED")
        self.assertEqual(result["hom"]["digests"], github.digests)
        self.assertNotEqual(result["hom"]["copy_job"], result["hom"]["independent_job"])
        approvals, promotion = [request["body"]["inputs"] for request in github.dispatches]
        self.assertEqual(approvals["expected_sha"], SHA)
        self.assertEqual(promotion["expected_sha"], SHA)
        self.assertEqual(promotion["hom_approval_run"], "r301-a1")
        self.assertEqual(approvals["dev_approval_run"], "r205-a1")
        self.assertEqual(promotion["dev_operations"], DEV_OPERATION)
        self.assertFalse(caller.prepare())
        self.assertFalse(caller.approve())
        self.assertFalse(caller.promote())
        self.assertEqual(len(github.dispatches), 2)
        self.assertEqual(json.loads((caller.folder / "result.json").read_bytes()), result)

    def test_parent_event_and_scope_are_refused_before_any_hom_dispatch(self):
        for options, reason in (({"event": "workflow_dispatch"}, "HOM_NOT_SCHEDULE_ORIGIN"),
                                ({"unit": "go1-26"}, "HOM_UNIT_OUTSIDE_POLICY")):
            github, caller = self.world(**options)
            with self.assertRaisesRegex(hom.Hold, reason):
                caller.prepare()
            self.assertEqual(github.dispatches, [])

    def test_variable_and_rerun_are_refused_in_the_runtime_context(self):
        for key, value in (("CYCLE_HOM_ENABLED", ""), ("GITHUB_RUN_ATTEMPT", "2"),
                           ("GITHUB_REF_PROTECTED", "false"), ("GITHUB_JOB", "cycle")):
            github, caller = self.world()
            caller.env[key] = value
            with self.assertRaisesRegex(hom.Hold, "HOM_ORIGIN_REFUSED"):
                caller.read_context()
            self.assertEqual(github.dispatches, [])

    def test_forged_receipt_or_second_child_cannot_admit_a_new_intent(self):
        for duplicate in (False, True):
            github, caller = self.world()
            if duplicate:
                github.run(111, runner.WORKFLOW_FILE, github.runs[CHILD]["display_title"], offset=2)
                expected = "HOM_SCHEDULE_CHILD_NOT_UNIQUE"
            else:
                self.modify(github, github.receipt, {"dispatch-receipt.json": {"child": {"id": CHILD + 1}}})
                expected = "HOM_SCHEDULE_RECEIPT"
            with self.assertRaisesRegex(hom.Hold, expected):
                caller.prepare()
            self.assertEqual(github.dispatches, [])

    def test_dev_result_hold_missing_artifact_and_digest_divergence_stop_before_writes(self):
        for mode, reason in (("hold", "HOM_DEV_OPEN_HOLD"), ("missing", "HOLD_PROOF_ARTIFACT"),
                             ("incomplete", "HOM_DEV_RESULT_INCOMPLETE"),
                             ("digest", "HOM_DEV_BUILD_EVIDENCE"), ("zip", "HOLD_PROOF_DIGEST")):
            github, caller = self.world()
            if mode == "hold":
                github.dev_document.update(outcome="HOLD", hold={"code": "OPEN"})
            if mode == "incomplete":
                del github.dev_document["dev_result"]
            if mode == "digest":
                github.dev_document["dev_result"]["digests"][github.unit] = "sha256:" + "3" * 64
            self.modify(github, github.dev_record, {"cycle-record.json": github.dev_document},
                        digest=github.artifacts[github.dev_record]["digest"] if mode == "zip" else None)
            if mode == "missing":
                github.artifacts.pop(github.dev_record)
            if mode == "zip":
                github.zips[github.dev_record] += b"corrupt"
            with self.assertRaisesRegex((hom.Hold, runner.Hold), reason):
                caller.prepare()
            self.assertEqual(github.dispatches, [])

    def test_first_effect_requires_immutable_intent_and_free_destination(self):
        for mode, reason in (("missing", "HOLD_PROOF_ARTIFACT"), ("changed", "HOM_INTENT_ORIGIN"),
                             ("incongruent", "HOM_INTENT_DIVERGENT"), ("unreadable", "HOM_DESTINATION_UNKNOWN"),
                             ("no caller", "HOM_CALLER_NOT_ACTIVE"),
                             ("busy", "HOM_DESTINATION_BUSY"), ("base", "HOM_DEVELOP_MOVED_OR_UNREADABLE"),
                             ("prior", "HOM_OPERATION_ALREADY_SUBMITTED")):
            github, caller = self.world()
            self.assertTrue(caller.prepare())
            if mode != "missing":
                self.publish(github, caller, "approval")
            if mode == "changed":
                caller.env["INTENT_DIGEST"] = "1" * 64
            elif mode == "incongruent":
                identifier = int(caller.env["INTENT_ID"])
                forged = caller.intent("approval")
                forged["inputs"]["expected_sha"] = "2" * 40
                self.modify(github, identifier, {"approval-intent.json": forged})
                caller.env["INTENT_DIGEST"] = github.artifacts[identifier]["digest"][7:]
            elif mode == "unreadable":
                real = github.get
                github.get = lambda path, query: (503, {}) if path.endswith("/actions/runs") else real(path, query)
            elif mode == "no caller":
                github.named_jobs[CHILD].pop(hom.JOB)
            elif mode == "busy":
                github.run(353, "recover-hom.yml", status="in_progress")
            elif mode == "base":
                github.head = "0" * 40
            elif mode == "prior":
                request = hom.hom_request("approve", caller.intent("approval")["inputs"], SHA)
                github.run(355, request["workflow"], request["correlation"]["expected_display_title"])
            with self.assertRaisesRegex((hom.Hold, runner.Hold), reason):
                caller.approve()
            self.assertEqual(github.dispatches, [])

    def test_lost_response_reconciles_by_get_only_or_holds_and_keeps_the_intent(self):
        for mode in ("lost-response", "unknown"):
            github, caller = self.world()
            github.mode = mode
            self.assertTrue(caller.prepare())
            self.publish(github, caller, "approval")
            if mode == "lost-response":
                self.assertTrue(caller.approve())
                self.assertEqual(caller.record["dispatches"][0]["observed"], "RECONCILED_BY_LISTING")
            else:
                with self.assertRaisesRegex(hom.Hold, "HOM_POST_UNCONFIRMED"):
                    caller.approve()
                self.assertEqual(caller.record["effect"], "UNKNOWN")
                self.assertFalse(caller.approve())
            self.assertEqual(len(github.dispatches), 1)
            self.assertTrue((caller.folder / "approval-intent.json").exists())

    def test_open_hom_effect_from_an_earlier_cycle_blocks_new_approval(self):
        github, caller = self.world()
        prior = github.run(99, runner.WORKFLOW_FILE, github.runs[CHILD]["display_title"].replace(KEY, "3" * 64),
                           offset=-120)
        github.named_jobs[prior["id"]] = {hom.JOB: steps(("Persist the HOM approval intent", "success"))}
        github.upload(99, hom.stage_name("approval", "r99-a1"),
                      {"approval-intent.json": {"record": "cycle-hom-intent", "sha": SHA, "cycle": "r99-a1",
                                               "stage": "approval", "unit": github.unit, "key": "4" * 64}})
        github.upload(99, "cycle-hom-result-r99-a1",
                      {"result.json": {"record": hom.DOC, "sha": SHA, "cycle": "r99-a1", "unit": github.unit,
                                       "key": "4" * 64, "outcome": "HOLD", "effect": "UNKNOWN"}})
        with self.assertRaisesRegex(hom.Hold, "HOM_PRIOR_RESULT_UNKNOWN"):
            caller.prepare()
        self.assertEqual(github.dispatches, [])

    def test_divergent_hom_approval_or_independent_release_never_reports_promoted(self):
        github, caller = self.world()
        github.modified_hom_report = lambda report: report["release"]["digests"].update({github.unit: "sha256:" + "9" * 64})
        self.assertTrue(caller.prepare())
        self.publish(github, caller, "approval")
        with self.assertRaisesRegex(hom.Hold, "HOM_APPROVAL_BINDING"):
            caller.approve()
        self.assertEqual(len(github.dispatches), 1)
        self.assertFalse((caller.folder / "promotion-intent.json").exists())

        github, caller = self.world()
        self.first_two(github, caller)
        github.promote_effect = lambda report: report.update(release_sha256="0" * 64)
        with self.assertRaisesRegex(hom.Hold, "HOM_INDEPENDENT_EVIDENCE"):
            caller.promote()
        self.assertEqual(caller.record["effect"], "UNKNOWN")
        self.assertNotEqual(caller.record["outcome"], "PROMOTED")

    def test_hom_destination_refusal_never_dispatches_promotion(self):
        for lock, writes, effect, reason in (
                ("NOT_ACQUIRED", False, "NONE", "HOM_PERSISTED_DESTINATION_HOLD"),
                ("RELEASED", False, "LOCK_ONLY", "HOM_PERSISTED_DESTINATION_HOLD"),
                ("RELEASED", True, "UNKNOWN", "HOM_DESTINATION_REFUSAL_EVIDENCE")):
            github, caller = self.world()
            github.refuse = ("HOM_PERSISTED_DESTINATION_HOLD", lock, writes)
            self.assertTrue(caller.prepare())
            self.publish(github, caller, "approval")
            with self.assertRaisesRegex(hom.Hold, reason):
                caller.approve()
            self.assertEqual(caller.record["effect"], effect)
            self.assertEqual(len(github.dispatches), 1)
            self.assertFalse((caller.folder / "promotion-intent.json").exists())

    def test_missing_promotion_intent_and_unbound_hom_issuer_do_not_advance(self):
        github, caller = self.world()
        self.first_two(github, caller)
        github.artifacts.pop(int(caller.env["INTENT_ID"]))
        with self.assertRaisesRegex(runner.Hold, "HOLD_PROOF_ARTIFACT"):
            caller.promote()
        self.assertEqual(len(github.dispatches), 1)

        github, caller = self.world()
        github.modified_hom_report = lambda report: report["write"]["read_back"].update(approved_at=approval_at(BASE))
        self.assertTrue(caller.prepare())
        self.publish(github, caller, "approval")
        with self.assertRaisesRegex(hom.Hold, "HOM_APPROVAL_ORIGINAL_MISSING"):
            caller.approve()
        self.assertEqual(len(github.dispatches), 1)

    def receiver(self, github, caller, stage):
        is_approval = stage == "approve"
        request = caller.intent("approval" if is_approval else "promotion")["inputs"]
        key = request["cycle_key"]
        workflow = hom.WORKFLOWS[stage]
        github.run(408, workflow, f"auto HOM {stage} {RELEASE} {key}", status="in_progress", offset=85)
        step = ("Persist the HOM approval intent" if is_approval else "Persist the HOM approval receipt and promotion intent")
        github.named_jobs[CHILD][hom.JOB] = steps((step, "success"))
        env = dict(caller.env, GITHUB_JOB="admit", GITHUB_RUN_ID="408", GITHUB_WORKFLOW_REF=
                   f"{R}/.github/workflows/{workflow}@refs/heads/develop",
                   AUTOMATIC_CYCLE_KEY=key, AUTOMATIC_EXPECTED_SHA=SHA,
                   AUTOMATIC_FOUNDATION_WINDOW=FOUNDATION_WINDOW,
                   AUTOMATIC_CYCLE_INTENT=f"r{CHILD}-a1.{caller.env['INTENT_ID']}.{caller.env['INTENT_DIGEST']}",
                   RELEASE=request["release"], DEV_OPERATIONS=request["dev_operations"],
                   DEV_APPROVAL_RUN=request["dev_approval_run"])
        if is_approval:
            env["DEV_READ_RUN"] = request["dev_read_run"]
        else:
            env.update(DISPATCH_WINDOW=request["window"], HOM_APPROVAL_RUN=request["hom_approval_run"])
        return env

    def test_receiver_checks_original_uploaded_intent_before_oidc_for_both_stages(self):
        for stage in ("approve", "promote"):
            github, caller = self.world()
            if stage == "approve":
                self.assertTrue(caller.prepare())
                self.publish(github, caller, "approval")
            else:
                self.first_two(github, caller)
            env = self.receiver(github, caller, stage)
            before = len(github.dispatches)
            read = hom.admit_receiver(stage, env, github, github, clock=lambda: github.now)
            self.assertEqual(read["id"], int(caller.env["INTENT_ID"]))
            for field, value, error in (("CYCLE_HOM_ENABLED", "TRUE", "HOM_RECEIVER_ORIGIN"),
                                         ("AUTOMATIC_CYCLE_INTENT", "", "HOM_RECEIVER_ORIGIN"),
                                         ("AUTOMATIC_CYCLE_INTENT", f"r{CHILD}-a1.1000." + "0" * 64, "HOLD_PROOF_ARTIFACT"),
                                         ("DEV_OPERATIONS", "op-promote-r1-a1", "HOM_RECEIVER_INPUTS")):
                with self.assertRaisesRegex((hom.Hold, runner.Hold), error):
                    hom.admit_receiver(stage, dict(env, **{field: value}), github, github, clock=lambda: github.now)
            github.run(409, hom.WORKFLOWS[stage], github.runs[408]["display_title"], status="in_progress")
            with self.assertRaisesRegex(hom.Hold, "HOM_RECEIVER_NOT_UNIQUE"):
                hom.admit_receiver(stage, env, github, github, clock=lambda: github.now)
            self.assertEqual(len(github.dispatches), before)

    def test_late_promotion_resolves_the_old_intent_with_no_additional_post(self):
        github, caller = self.world()
        self.first_two(github, caller)
        promotion, proof = caller.own_artifact("promotion")
        request = hom.hom_request("promote", promotion["inputs"], SHA)
        github.dispatch(request["request"])  # the simulated earlier POST took effect while its observer failed
        old = github.runs[CHILD]
        old.update(status="completed", conclusion="success", updated_at=stamp(github.now + 3))
        github.named_jobs[CHILD][hom.JOB] = steps(("Persist the HOM approval intent", "success"))
        caller.save("HOLD", "HOM_POST_UNCONFIRMED")
        github.upload(CHILD, f"cycle-hom-result-r{CHILD}-a1", {"result.json": caller.record})
        service, _ = runner.ScheduledDispatch.from_token(caller.token, SHA, github, github, lambda: github.now)
        caller.record["key"] = "4" * 64
        caller.history(service, {"id": 608})
        found, = caller.record["reconciled"]
        self.assertEqual((found["effect"], found["intent"]["id"], found["hom"]["digests"]),
                         ("CONFIRMED", proof["id"], github.digests))
        self.assertEqual(len(github.dispatches), 2)
        artifact = found["hom"]["independent"]["id"]
        github.artifacts.pop(artifact)
        with self.assertRaisesRegex(hom.Hold, "HOM_PRIOR_RESULT_UNKNOWN"):
            caller.history(service, {"id": 608})
        self.assertEqual(len(github.dispatches), 2)

class AutomaticApprovalTests(unittest.TestCase):
    def attempt(self, mode):
        import hom_approval as approval
        from distroless_factory.lifecycle.hom_retention import Retention
        from storage import LOCK

        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        args = SimpleNamespace(config=root / "factory.toml", output_dir=root / "reports",
                               release=RELEASE, dev_operation=[DEV_OPERATION])
        operation = approval.OperationId.parse("op-promote-r330-a1")
        unit, member = "nodejs24", "nodejs24"
        value = "sha256:" + "b" * 64
        ref = SimpleNamespace(producer=SimpleNamespace(repository=R), release_id=RELEASE)
        release = SimpleNamespace(ref=ref, units=(unit,), images=(SimpleNamespace(artifact=member, digest=value),))
        original = SimpleNamespace(sha256=RELEASE_HASH)
        cfg = SimpleNamespace(account="123456789012", records=SimpleNamespace(bucket="test"),
                              role_arn="arn:aws:iam::123456789012:role/example")
        bucket = ConditionalBucket()
        if mode == "busy":
            bucket.put_object(Key=LOCK, Body=approval.canonical({"state": "active", "nonce": "a" * 32}))

        def put_object(**request):
            if mode == "release-unknown" and json.loads(request["Body"])["state"] == "idle":
                raise TimeoutError()
            return bucket.put_object(**request)

        s3 = SimpleNamespace(get_object=bucket.get_object, put_object=Mock(side_effect=put_object))
        destination = SimpleNamespace(config=cfg, view=Mock(), records=Mock(), ecr=Mock(), s3=s3,
                                      transport=Mock(), artifacts=(member,))
        source = SimpleNamespace(config=cfg, check_repositories=Mock(), collect=Mock(), records=Mock(),
                                 layouts=Mock(return_value=nullcontext()))
        steady = SimpleNamespace(unit=unit, held=False, states=(SimpleNamespace(digest=None),),
                                 stable=(SimpleNamespace(digest=None),))
        held = SimpleNamespace(**(vars(steady) | {"held": True}))
        divergent = SimpleNamespace(**(vars(steady) | {"stable": (SimpleNamespace(digest=value),)}))
        destination.view.observe.return_value = [steady]
        snapshot = Retention()
        if mode == "held":
            destination.view.observe.return_value = [held]
        elif mode == "divergent":
            destination.view.observe.return_value = [divergent]
        elif mode == "pending":
            snapshot.recovering["op-recover-r400-a1"] = DEV_OPERATION
        elif mode in ("race", "release-unknown"):
            destination.view.observe.side_effect = [[steady], [held]]
        elif mode == "read-unknown":
            destination.view.observe.side_effect = TimeoutError()

        def policy(words, **_):
            self.assertIn("--before-verifier", words)
            print(json.dumps({"exit_code": 0, "error": None, "refusals": [], "decision": "READY_FOR_VERIFIER",
                              "release": {"release_sha256": original.sha256}}))
            return 0

        key = hom.operation_key(RELEASE) if mode != "wrong-key" else "0" * 64
        with (patch.dict(os.environ, {"AUTOMATIC_CYCLE_KEY": key, "GITHUB_RUN_ATTEMPT": "1", "GITHUB_SHA": SHA}),
              patch.object(approval, "current_start", return_value=stamp(BASE)),
              patch.object(approval, "approved", return_value=(True, SimpleNamespace(body=b"approval"))),
              patch.object(approval, "decode_approval"), patch.object(approval, "corroborate"),
              patch.object(approval, "foundation_preflight"), patch.object(approval, "release_identity"),
              patch.object(approval.RetentionLedger, "load", return_value=snapshot),
              patch.object(approval.cli, "main", side_effect=policy) as command,
              patch.object(approval.composition, "VERIFIER_LAYOUT_DIRECTORY", root)):
            def issue():
                return approval.issue(source, destination, args, operation, release, original, Mock(), b"{}", {})
            if mode in ("release-unknown", "wrong-key"):
                with self.assertRaises(TimeoutError if mode == "release-unknown" else approval.PromotionHold):
                    issue()
                self.assertFalse((args.output_dir / "destination.json").exists())
                self.assertFalse(destination.records.mock_calls)
                return None, s3.put_object.call_args_list, command.call_count, bucket
            result = issue()

        receipt = json.loads((args.output_dir / "destination.json").read_bytes())
        self.assertEqual(result["result"], "HOLD")
        self.assertFalse(receipt["approval_write"])
        self.assertEqual(receipt["operation"], str(operation))
        self.assertEqual(receipt["key"], key)
        self.assertEqual(receipt["issuer"], {"run": "r330-a1", "revision": SHA})
        self.assertEqual(receipt["digests"], {member: value})
        self.assertEqual(receipt["release_sha256"], original.sha256)
        self.assertFalse(destination.records.mock_calls)
        return receipt, s3.put_object.call_args_list, command.call_count, bucket

    def test_persisted_hold_and_unreadable_or_busy_destination_refuse_before_lock(self):
        for mode, code in (("held", "HOM_PERSISTED_DESTINATION_HOLD"),
                           ("pending", "HOM_DESTINATION_PENDING"), ("busy", "HOM_DESTINATION_LOCK_ACTIVE"),
                           ("divergent", "HOM_DESTINATION_STABLE_DIVERGENT"),
                           ("read-unknown", "HOM_DESTINATION_NOT_READ")):
            with self.subTest(mode=mode):
                result, writes, invocations, _ = self.attempt(mode)
                self.assertEqual((result["code"], result["lock"]), (code, "NOT_ACQUIRED"))
                self.assertEqual((writes, invocations), ([], 0))
        _, writes, invocations, _ = self.attempt("wrong-key")
        self.assertEqual((writes, invocations), ([], 0))

    def test_hold_arriving_under_lock_never_issues_an_approval(self):
        from storage import LOCK

        receipt, writes, invocations, bucket = self.attempt("race")
        self.assertEqual((receipt["code"], receipt["lock"]), ("HOM_PERSISTED_DESTINATION_HOLD", "RELEASED"))
        acquire, release = (call.kwargs for call in writes)
        self.assertEqual((acquire["Key"], release["Key"]), (LOCK, LOCK))
        self.assertEqual(acquire["IfNoneMatch"], "*")
        active, idle = (json.loads(request["Body"]) for request in (acquire, release))
        self.assertEqual((active["state"], idle), ("active", {"state": "idle", "nonce": active["nonce"]}))
        self.assertTrue(release["IfMatch"])
        self.assertEqual(json.loads(bucket.val), idle)
        self.assertEqual(invocations, 1)

        receipt, writes, invocations, bucket = self.attempt("release-unknown")
        self.assertIsNone(receipt)
        self.assertEqual((len(writes), invocations, json.loads(bucket.val)["state"]), (2, 1, "active"))


class WorkflowTests(unittest.TestCase):
    def test_permissions_default_and_intent_order_in_the_installed_workflows(self):
        path = ROOT / ".github/workflows"
        workflow = load((path / "cycle-dev.yml").read_text())
        job = workflow["jobs"]["hom"]
        self.assertEqual(job["needs"], "cycle")
        self.assertIn("vars.CYCLE_HOM_ENABLED == 'true'", job["if"])
        self.assertIn("github.run_attempt == 1", job["if"])
        self.assertEqual(job["permissions"], {"actions": "write", "contents": "read"})
        self.assertNotIn("environment", job)
        self.assertTrue(job["continue-on-error"])
        ordered = [step["name"] for step in job["steps"] if "name" in step]
        self.assertLess(ordered.index("Persist the HOM approval intent"), ordered.index("Dispatch and verify HOM policy approval"))
        self.assertLess(ordered.index("Persist the HOM approval receipt and promotion intent"),
                        ordered.index("Dispatch HOM promotion and authenticate its independent read"))
        for filename in hom.WORKFLOWS.values():
            text = (path / filename).read_text()
            self.assertEqual(text, (ROOT / "pipeline/hom" / filename).read_text())
            writer = load(text)["jobs"]
            self.assertEqual(writer["admit"]["permissions"], {"actions": "read", "contents": "read"})
            self.assertNotIn("environment", writer["admit"])
            effect = "approve" if filename.startswith("approve") else "copy"
            guard = writer[effect]["if"]
            self.assertIn("needs.admit.result == 'skipped'", guard)
            self.assertIn("vars.CYCLE_HOM_ENABLED == ''", guard)
            self.assertIn("needs.admit.outputs.admitted == 'true'", guard)
            if effect == "copy":
                self.assertEqual(writer["read-back"]["needs"], "copy")
                self.assertIn("vars.CYCLE_HOM_ENABLED == ''", writer["read-back"]["if"])
                self.assertIn("needs.copy.outputs.admitted == 'true'", writer["read-back"]["if"])
            for setting in ("inputs.expected_sha == github.sha", "CYCLE_HOM_ENABLED: ${{ vars.CYCLE_HOM_ENABLED }}",
                            "github.triggering_actor == 'github-actions[bot]'", "inputs.cycle_key == ''",
                            "inputs.caller_intent == ''"):
                self.assertIn(setting, text)
