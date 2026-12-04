"""Continue one authenticated scheduled DEV cycle using the protected HOM workflows."""

import argparse
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
import zipfile

from distroless_factory.adapters.receipt_codec import _parse_instant
from distroless_factory.adapters.release_codec import encode_approval
from distroless_factory.lifecycle.identity import ProducerIdentity, ReleaseId, ReleaseRef
from distroless_factory.lifecycle.model import Approval, Environment

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("cycle_runner", Path(__file__).with_name("cycle_runner.py"))
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)
actions = runner.adapter
reporting = runner._sibling("cycle_baseline_produce")
strict_json = runner._sibling("route_select").strict_json

REPO = runner.REPOSITORY
JOB = "Continue the cycle in HOM"
WORKFLOWS = {"approve": "approve-policy-hom.yml", "promote": "promote-hom.yml"}
WRITERS = {"approve": {"approve"}, "promote": {"copy"}}
BOT = "github-actions[bot]"
DOC = "cycle-hom-result"
DESTINATION = "factory-v2-destination-HOM"
APPROVAL_MEMBERS = ("p2-approve.json", "p1-ready.json", "evidence.json")
DESTINATION_REPORT = "destination.json"
DESTINATION_FIELDS = frozenset({"record", "schema_version", "result", "code", "issuer", "operation", "key", "release",
                               "release_sha256", "digests", "lock", "approval_write"})
BEFORE_LOCK = frozenset({"HOM_DESTINATION_LOCK_ACTIVE", "HOM_APPROVAL_ALREADY_EXISTS"})
REFUSALS = frozenset({"HOM_DESTINATION_PENDING", "HOM_PERSISTED_DESTINATION_HOLD",
                      "HOM_DESTINATION_STABLE_DIVERGENT", "HOM_DESTINATION_NOT_READ"}) | BEFORE_LOCK
WAIT_MINUTES = {"approve": 64, "promote": 120}
RECEIVER_JOB = {"approve": "Admit the automatic HOM approval", "promote": "Admit the automatic HOM promotion"}


class Hold(Exception):
    def __init__(self, code, detail=None):
        super().__init__(code)
        self.code, self.detail = code, detail


def require(condition, code, detail=None):
    if not condition:
        raise Hold(code, detail)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def run_name(run, attempt=1):
    return f"r{run}-a{attempt}"


def stage_name(stage, identity):
    return f"cycle-hom-{stage}-intent-{identity}"


def artifact_members(reader, fetcher, artifact, possible):
    """Use the Actions ZIP digest and read each bounded, unique JSON member."""
    raw = runner._hold_zip(reader, fetcher, artifact)
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        filenames = archive.namelist()
        require(len(filenames) == len(set(filenames)), "HOM_EVIDENCE_MEMBERS")
        files = {}
        for name in possible:
            if name in filenames:
                info = archive.getinfo(name)
                require(info.file_size <= runner.MAX_EVIDENCE_BYTES and info.external_attr >> 28 in (0, 8),
                        "HOM_EVIDENCE_MEMBERS")
                files[name] = archive.read(info)
    proof = dict(artifact, members={name: digest(content) for name, content in files.items()})
    return files, proof


def policy_admits(root, unit, members):
    policy = strict_json((root / "policies/promotion/HOM.json").read_bytes())
    require((policy.get("policy"), policy.get("environment"), policy.get("schema_version")) == ("promotion", "HOM", 1)
            and policy.get("enabled") is True, "HOM_POLICY_DISABLED")
    rows = [row for row in policy["units"] if row["unit"] == unit]
    require(len(rows) == 1 and sorted(rows[0]["members"]) == sorted(members), "HOM_UNIT_OUTSIDE_POLICY")


def expected(title, workflow, sha, event="workflow_dispatch"):
    return {"display_title": title, "path": f".github/workflows/{workflow}", "head_branch": "develop",
            "head_sha": sha, "event": event}


def expected_run(reader, run, attempt, workflow, sha, *, title=None, event="workflow_dispatch", child=False):
    state, body = actions._get(reader, f"/repos/{REPO}/actions/runs/{run}/attempts/{attempt}")
    facts, _ = actions._run_facts(body, REPO) if state == "OK" else (None, None)
    require(facts is not None and all(facts[k] == v for k, v in expected(title, workflow, sha, event).items()
                                      if v is not None)
            and (facts["id"], facts["run_attempt"]) == (run, attempt), "HOM_RUN_IDENTITY")
    required = ("in_progress", None) if child else ("completed", "success")
    require((facts["status"], facts["conclusion"]) == required, "HOM_RUN_NOT_SUCCESS")
    repository = body.get("repository") or {}
    repository_id, owner = repository.get("id"), (repository.get("owner") or {}).get("id")
    require(runner._whole(repository_id) and runner._whole(owner)
            and (body.get("head_repository") or {}).get("id") == repository_id, "HOM_RUN_REPOSITORY")
    times = [actions._epoch(body.get(field)) for field in ("created_at", "run_started_at", "updated_at")]
    require(None not in times and times == sorted(times), "HOM_RUN_IDENTITY")
    return dict(facts, repository_id=repository_id, owner_id=owner, created=times[0], started=times[1], ended=times[2])


def jobs_of(reader, run):
    state, jobs = actions._listing(reader, f"/repos/{REPO}/actions/runs/{run['id']}/attempts/{run['run_attempt']}/jobs",
                                   {}, "jobs")
    require(state == "OK" and jobs and all((job.get("run_id"), job.get("run_attempt"), job.get("head_sha")) ==
                                          (run["id"], run["run_attempt"], run["head_sha"]) for job in jobs),
            "HOM_JOBS_NOT_READ")
    return jobs


def successful_job(jobs, name):
    found = [job for job in jobs if job.get("name") == name]
    require(len(found) == 1 and (found[0].get("status"), found[0].get("conclusion")) == ("completed", "success"),
            "HOM_REQUIRED_JOB", name)
    return found[0]


def approval_result(reader, fetcher, run, environment, source, *, allow_existing=False):
    name = f"factory-v2-{environment.lower()}-approve-policy-reports-{run_name(run['id'], run['run_attempt'])}"
    artifact = runner._hold_artifact(reader, run, name, "p2-approve.json")
    members = (*APPROVAL_MEMBERS, DESTINATION_REPORT) if environment == "HOM" else APPROVAL_MEMBERS
    files, proof = artifact_members(reader, fetcher, artifact, members)
    if DESTINATION_REPORT in files:
        report = strict_json(files[DESTINATION_REPORT])
        require(set(files) == {DESTINATION_REPORT} and set(report) == DESTINATION_FIELDS
                and type(report["schema_version"]) is int and
                (report["record"], report["schema_version"], report["result"], report["operation"], report["key"],
                 report["release"], report["release_sha256"], report["digests"]) ==
                ("hom-automatic-approval-refusal", 1, "HOLD", f"op-promote-{run_name(run['id'])}",
                 operation_key(source["release"]), source["release"], source["release_sha256"], source["digests"])
                and report["issuer"] == {"run": run_name(run["id"]), "revision": run["head_sha"]}
                and report["approval_write"] is False and report["code"] in REFUSALS
                and report["lock"] in ("NOT_ACQUIRED", "RELEASED")
                and (report["lock"] == "NOT_ACQUIRED" or report["code"] not in BEFORE_LOCK),
                "HOM_DESTINATION_REFUSAL_EVIDENCE")
        return report, dict(proof, member=DESTINATION_REPORT)
    original = "p2-approve.json" in files
    member = "p2-approve.json" if original else "p1-ready.json"
    require(member in files and (original or allow_existing), "HOM_APPROVAL_ORIGINAL_MISSING")
    report = strict_json(files[member])
    release = report["release"]
    ref = ReleaseId.parse(source["release"])
    identity = run_name(run["id"], run["run_attempt"])
    policy = f"approval-{environment}-1"
    version = 1 if environment == "DEV" else 2
    require((report["record"], report["schema_version"], report["command"], report["environment"],
             report["op_id"], report["exit_code"], report["error"], report["refusals"], report["policy"]["id"]) ==
            ("approval-policy-report", version, "approve-by-policy", environment, f"op-promote-{identity}",
             0, None, [], policy)
            and report["provenance"]["executor"]["revision"] == run["head_sha"]
            and (release["release_id"], release["source_run"], release["source_attempt"], release["source_sha"],
                 release["units"], release["digests"], release["release_sha256"]) ==
            (source["release"], str(ref.build.run), str(ref.build.attempt), source["source_sha"], [source["unit"]],
             source["digests"], source["release_sha256"]), "HOM_APPROVAL_BINDING")
    bind = report["write"]["read_back"]
    if not original:
        require(report["decision"] == "ALREADY_APPROVED", "HOM_APPROVAL_ORIGINAL_MISSING")
        return report, dict(proof, member=member)
    require(report["decision"] == "APPROVED"
            and report["write"]["outcome"] in ("CREATED", "ALREADY_PRESENT")
            and bind["approver"] == f"policy:{policy}@{run['head_sha']}"
            and _parse_instant(bind["approved_at"]).timestamp() == run["started"]
            and "evidence.json" in files and report["evidence"]["sha256"] == proof["members"]["evidence.json"],
            "HOM_APPROVAL_ORIGINAL_MISSING")
    checks = sorted((item["artifact"], item["gate"], item["digest"], item["status"]) for item in report["verifier"])
    require(checks == sorted((name, gate, value, "PASSED") for name, value in source["digests"].items()
                             for gate in ("TRUST", "SCAN")), "HOM_APPROVAL_GATES")
    if environment == "DEV":
        producer = ProducerIdentity(REPO, run["repository_id"], run["owner_id"])
        release_ref = ReleaseRef(producer, ref)
        original_bytes = encode_approval(Approval(release_ref, Environment.DEV, _parse_instant(bind["approved_at"])),
                                         bind["approver"])
        require(digest(original_bytes) == source["approval_sha256"], "HOM_DEV_APPROVAL_BYTES")
    else:
        evidence = strict_json(files["evidence.json"])
        dev = evidence["dev_promotion"]
        require(report["origin"]["environment"] == "DEV"
                and report["origin"]["approval"] == source["dev_approval"]["approved"]
                and report["evidence"]["dev_promotion"] == dev
                and (dev["environment"], dev["operation"], dev["release"], dev["source_sha"],
                     dev["approval_binds_release"]) ==
                ("DEV", source["dev_operation"], source["release"], source["source_sha"], True)
                and run_name(dev["reading"]["run"], dev["reading"]["attempt"]) == source["dev_read_run"]
                and dev["units"] == [{"unit": source["unit"], "outcome": "PROMOTED", "effects": "CONFIRMED",
                                      "members": {name: {"candidate": value, "stable": value, "hold": None}
                                                  for name, value in source["digests"].items()}}]
                and evidence["sources"]["dev_approval_archive_digest"] == source["dev_approval"]["artifact"]["digest"]
                and evidence["sources"]["dev_independent_read"]["archive_digest"] ==
                source["independent"]["digest"], "HOM_APPROVAL_DEV_EVIDENCE")
    return report, dict(proof, member=member)


def dev_approval(reader, fetcher, observed, entry, source):
    report, proof = approval_result(reader, fetcher, observed, "DEV", source, allow_existing=True)
    if report["decision"] == "APPROVED":
        return {"run": run_name(observed["id"], observed["run_attempt"]), "artifact": proof,
                "approved": report["write"]["read_back"]}
    candidates = []
    for prior in entry.get("retried_runs", []):
        if prior["conclusion"] != "success":
            continue
        run = expected_run(reader, prior["run_id"], prior["attempt"], entry["workflow"], entry["sha"])
        original, item = approval_result(reader, fetcher, run, "DEV", source, allow_existing=True)
        if original["decision"] == "APPROVED" and original["write"]["read_back"] == report["write"]["read_back"]:
            candidates.append({"run": run_name(run["id"], run["run_attempt"]), "artifact": item,
                               "approved": original["write"]["read_back"], "observed": proof})
    require(len(candidates) == 1, "HOM_DEV_APPROVAL_ISSUER_UNPROVEN")
    return candidates[0]


def stage_observation(entry):
    return {"workflow": entry["workflow"], "run_id": entry["run_id"], "attempt": entry["attempt"],
            "head_sha": entry["sha"]}


def prove_dev(reader, fetcher, child, document, unit, sha, catalog):
    record = runner.check_record(document)
    cycle, entries = record["cycle"], record["entries"]
    result = document.get("dev_result")
    require(isinstance(result, dict) and record["outcome"] == "COMPLETE"
            and record["hold"] is None and record["input"] is None
            and cycle == {"run_id": str(child["id"]), "attempt": "1", "op_id": runner.cycle_op_id(str(child["id"]), "1"),
                          "source_sha": sha, "window": runner.cycle_window(str(child["id"])),
                          "units": [unit], "config_sha256": cycle["config_sha256"]}
            and record["build_sha"] == sha and not record["advances"], "HOM_DEV_RESULT_INCOMPLETE")
    require([entry["stage"] for entry in entries] == list(runner.STAGE_WORKFLOW)
            and all(entry["units"] == [unit] and entry["conclusion"] == "success"
                    and entry["sha"] == sha and runner._whole(entry["run_id"]) for entry in entries)
            and len({entry["run_id"] for entry in entries}) == len(entries), "HOM_DEV_STAGES")
    stages = {entry["stage"]: entry for entry in entries}
    members = catalog[unit]
    digests = result["digests"]
    require(result["units"] == [unit] and result["source_sha"] == sha and set(digests) == set(members)
            and all(runner._full(runner.DIGEST, value) for value in digests.values()), "HOM_DEV_DIGESTS")
    build = stages["build"]
    require(result["release"] == run_name(build["run_id"], build["attempt"]), "HOM_DEV_RELEASE")
    observations = {stage: expected_run(reader, stages[stage]["run_id"], stages[stage]["attempt"],
                                         stages[stage]["workflow"], sha)
                    for stage in ("build", "approve", "promote", "independent_read")}
    require(result["stages"] == {stage: stage_observation(stages[stage]) for stage in
                                 ("approve", "promote", "independent_read")}
            and all(child["started"] <= run["started"] <= run["ended"] for run in observations.values()),
            "HOM_DEV_STAGES")
    for first, second in zip(observations.values(), list(observations.values())[1:]):
        require(first["ended"] <= second["started"], "HOM_DEV_STAGE_ORDER")
    build_proof = runner._hold_artifact(reader, observations["build"], f"publish-evidence-{build['attempt']}", None)
    require(result["build_evidence"] == {"artifact_id": build_proof["id"], "name": build_proof["name"],
                                        "digest": build_proof["digest"], "run_id": build["run_id"],
                                        "attempt": build["attempt"],
                                        "member_files": {name: f"{name}.json" for name in members}}
            and runner.read_evidence(runner._hold_zip(reader, fetcher, build_proof), build_proof["digest"], members)
            == digests, "HOM_DEV_BUILD_EVIDENCE")
    promotion, independent = observations["promote"], observations["independent_read"]
    operation = f"op-promote-{run_name(promotion['id'], promotion['run_attempt'])}"
    read_run = run_name(independent["id"], independent["run_attempt"])
    observed = actions.observe_run(reader, REPO, independent["id"], independent["run_attempt"])
    require(observed["state"] == "COMPLETED" and observed["conclusion"] == "success", "HOM_DEV_READER")
    proof = runner.independent_evidence(fetcher, observed, [unit], digests, result["release"], sha, operation,
                                        sha, cycle["config_sha256"])
    require(proof == result["independent_evidence"], "HOM_DEV_READ_EVIDENCE")
    artifact = runner._hold_artifact(reader, independent, proof["name"], proof["member"])
    files, independent_proof = artifact_members(reader, fetcher, artifact, ["independent-read.json"])
    require((artifact["id"], artifact["digest"]) == (proof["artifact_id"], proof["digest"]), "HOM_DEV_READ_EVIDENCE")
    reading = reporting._report(files["independent-read.json"])
    release_key, = [row["subject"] for row in reading["reads"] if row["service"] == "s3"
                    and row["operation"] == "GetObject" and reporting.RELEASE_OBJECT.fullmatch(row["subject"])]
    namespace = f"{child['repository_id']}-{child['owner_id']}"
    require(release_key == f"v2/DEV/releases/{namespace}/{result['release']}.json", "HOM_DEV_RELEASE")
    source = {"unit": unit, "release": result["release"], "source_sha": sha, "digests": digests,
              "dev_operation": operation, "dev_read_run": read_run, "independent": independent_proof,
              "stages": {stage: stage_observation(entry) for stage, entry in stages.items()},
              "release_sha256": reporting._object_digest(reading, release_key),
              "approval_sha256": reporting._object_digest(reading, release_key.replace("/releases/", "/approvals/", 1))}
    source["dev_approval"] = dev_approval(reader, fetcher, observations["approve"], stages["approve"], source)
    return source



def operation_key(release):
    return actions.digest({"environment": "HOM", "repository": REPO, "release": release})


def refusal_effect(report):
    return "NONE" if report["lock"] == "NOT_ACQUIRED" else "LOCK_ONLY"


def scheduled_child(reader, fetcher, *, token, sha, unit, run_id, clock=time.time):
    source, key = runner.ScheduledDispatch.from_token(token, sha, reader, fetcher, clock)
    parent = source.producer()
    require(parent["event"] == "schedule" and source.attempt == 1, "HOM_NOT_SCHEDULE_ORIGIN")
    child_title = f"cycle DEV {unit} at {sha} decision {token}"
    child = expected_run(reader, run_id, 1, runner.WORKFLOW_FILE, sha, title=child_title, child=True)
    require(child["triggering_actor"] == BOT, "HOM_CHILD_ACTOR")
    parent = expected_run(reader, source.run, source.attempt, "cycle-schedule.yml", sha,
                          title=f"cycle schedule schedule evaluate at {sha}", event="schedule")
    require(parent["started"] <= child["created"] <= parent["ended"] <= int(clock())
            and (parent["repository_id"], parent["owner_id"]) == (child["repository_id"], child["owner_id"]),
            "HOM_SCHEDULE_CHRONOLOGY")
    # The DEV child consumed the decision at admission, potentially hours before this job.
    source.clock = lambda: child["started"]
    selected, _ = source.selection("schedule")
    require(selected is not None and (selected["action"], selected["unit"], selected["key"]) ==
            ("CYCLE", unit, key), "HOM_SCHEDULE_SELECTION")
    jobs = jobs_of(reader, parent)
    successful_job(jobs, "Evaluate the cycle schedule")
    dispatch = successful_job(jobs, "Dispatch the eligible DEV cycle")
    for step in (runner.SCHEDULE_POST_STEP, "Record the dispatched cycle"):
        require(runner._step_conclusions(dispatch["steps"], step) == ["success"], "HOM_SCHEDULE_RECEIPT")
    decision = runner._hold_artifact(reader, parent, f"cycle-schedule-decision-{source.prefix}",
                                     "cycle-schedule-decision.json", (source.artifact, "sha256:" + source.digest))
    intent = runner._hold_artifact(reader, parent, source.intent_name(key), "intent.json")
    receipt = runner._hold_artifact(reader, parent, source.receipt_name(key), "dispatch-receipt.json")
    for artifact, wanted in ((intent, source.intent(selected)), (receipt, source.receipt(selected, child["id"]))):
        document, member = runner._hold_member(reader, fetcher, artifact)
        require(document == wanted, "HOM_SCHEDULE_RECEIPT")
        artifact.update(member)
    children = source.matching_children(selected)
    require([(row["id"], row["run_attempt"], row["head_sha"], row["display_title"]) for row in children] ==
            [(child["id"], 1, sha, child_title)], "HOM_SCHEDULE_CHILD_NOT_UNIQUE")
    schedule = {"key": key, "window": selected["window"], "trigger": source.snapshot["trigger"],
                "decision": decision, "intent": intent, "receipt": receipt}
    return child, source, schedule


def dev_record(reader, fetcher, child):
    completed = successful_job(jobs_of(reader, child), "Run the DEV cycle")
    require(runner._step_conclusions(completed["steps"], "Upload the cycle record") == ["success"],
            "HOM_DEV_RECORD_NOT_UPLOADED")
    artifact = runner._hold_artifact(reader, child,
                                     f"cycle-dev-record-{run_name(child['id'])}", "cycle-record.json")
    return runner._hold_member(reader, fetcher, artifact)


def live_head(reader, sha):
    state, branch = actions._get(reader, f"/repos/{REPO}/branches/develop")
    require(state == "OK" and branch.get("protected") is True
            and (branch.get("commit") or {}).get("sha") == sha, "HOM_DEVELOP_MOVED_OR_UNREADABLE")


def hom_inputs(stage, source, key, sha, *, approval=None, window=None):
    inputs = {"release": source["release"], "dev_operations": source["dev_operation"],
              "dev_approval_run": source["dev_approval"]["run"], "cycle_key": key, "expected_sha": sha}
    if stage == "approval":
        inputs["dev_read_run"] = source["dev_read_run"]
    else:
        inputs.update(hom_approval_run=approval["run"], window=window)
    return inputs


def hom_request(stage, inputs, sha):
    workflow = WORKFLOWS[stage]
    return {"repository": REPO, "workflow": workflow, "workflow_path": f".github/workflows/{workflow}",
            "ref": "develop", "source_sha": sha, "workflow_sha": sha,
            "correlation": {"expected_display_title": f"auto HOM {stage} {inputs['release']} {inputs['cycle_key']}"},
            "request": {"method": "POST", "path": f"/repos/{REPO}/actions/workflows/{workflow}/dispatches",
                        "body": {"ref": "develop", "inputs": inputs}}}


def admission_intent(child, artifact):
    return f"{run_name(child['id'])}.{artifact['id']}.{artifact['digest'][7:]}"


def admit_receiver(stage, env, reader, fetcher, *, root=ROOT, clock=time.time):
    """Authorize the exact automatic writer with the read-only token of its preceding job."""
    workflow = WORKFLOWS[stage]
    sha, key, release = (env.get(name) for name in ("GITHUB_SHA", "AUTOMATIC_CYCLE_KEY", "RELEASE"))
    reference = env.get("AUTOMATIC_CYCLE_INTENT", "")
    matched = re.fullmatch(r"r([1-9][0-9]{0,18})-a1\.([1-9][0-9]{0,18})\.([0-9a-f]{64})", reference)
    require(env.get("GITHUB_EVENT_NAME") == "workflow_dispatch" and env.get("GITHUB_REPOSITORY") == REPO
            and env.get("GITHUB_REF") == "refs/heads/develop" and env.get("GITHUB_REF_PROTECTED") == "true"
            and env.get("GITHUB_WORKFLOW_REF") == f"{REPO}/.github/workflows/{workflow}@refs/heads/develop"
            and env.get("GITHUB_JOB") == "admit" and env.get("GITHUB_RUN_ATTEMPT") == "1"
            and env.get("CYCLE_HOM_ENABLED") == "true" and matched is not None
            and runner._full(actions.SHA, sha) and env.get("AUTOMATIC_EXPECTED_SHA") == sha
            and runner._full(r"r[1-9][0-9]*-a[1-9][0-9]*", release)
            and key == operation_key(release), "HOM_RECEIVER_ORIGIN")
    input_stage = "approval" if stage == "approve" else "promotion"
    child_id, artifact_id, zip_sha = matched.groups()
    child = expected_run(reader, int(child_id), 1, runner.WORKFLOW_FILE, sha, child=True)
    title = runner.CYCLE_TITLE.fullmatch(child["display_title"])
    require(title is not None and title[4], "HOM_RECEIVER_CHILD")
    unit, token = title[1], title[4]
    child, schedule, receipt = scheduled_child(reader, fetcher, token=token, sha=sha, unit=unit,
                                                run_id=int(child_id), clock=clock)
    jobs = [job for job in jobs_of(reader, child) if job.get("name") == JOB]
    uploaded = ("Persist the HOM approval intent" if stage == "approve" else
                "Persist the HOM approval receipt and promotion intent")
    require(len(jobs) == 1 and jobs[0]["status"] == "in_progress"
            and runner._step_conclusions(jobs[0]["steps"], uploaded) == ["success"], "HOM_RECEIVER_INTENT_JOB")
    artifact = runner._hold_artifact(reader, child, stage_name(input_stage, run_name(child_id)),
                                     f"{input_stage}-intent.json", (int(artifact_id), "sha256:" + zip_sha))
    intent, _ = runner._hold_member(reader, fetcher, artifact)
    require((intent["record"], intent["schema_version"], intent["repository"], intent["cycle"], intent["stage"],
             intent["unit"], intent["sha"], intent["key"], intent["decision"]) ==
            ("cycle-hom-intent", 1, REPO, run_name(child_id), input_stage, unit, sha, key, token),
            "HOM_RECEIVER_INTENT")
    document, proof = dev_record(reader, fetcher, child)
    require(intent["dev_artifact"] == proof
            and document["schedule_decision"] == schedule.intent({"unit": unit, "key": receipt["key"],
                                                                  "window": receipt["window"]}),
            "HOM_RECEIVER_DEV_ORIGIN")
    window = env.get("AUTOMATIC_FOUNDATION_WINDOW")
    pin = (root / "pipeline/hom/foundation.sha256").read_text(encoding="utf-8").strip()
    require(runner._full(runner.WINDOW, window) and runner._full(actions.SHA256, pin)
            and intent["foundation"] == {"window": window, "sha256": pin}, "HOM_RECEIVER_FOUNDATION")
    from distroless_factory.catalog.units import canonical_units
    catalog = {entry.runtime: tuple(entry.members) for entry in canonical_units()}
    require(unit in catalog, "HOM_UNKNOWN_UNIT")
    policy_admits(root, unit, catalog[unit])
    source = prove_dev(reader, fetcher, child, document, unit, sha, catalog)
    require((source["release"], source["release_sha256"], source["digests"]) ==
            (release, intent["release_sha256"], intent["digests"]), "HOM_RECEIVER_DEV_BINDING")
    approval = None
    if stage == "promote":
        approval = intent["approval"]
        approval_id = ReleaseId.parse(approval["run"]).build
        require(approval_id.attempt == 1 and env.get("DISPATCH_WINDOW") == window, "HOM_RECEIVER_APPROVAL")
        prior = expected_run(reader, approval_id.run, 1, WORKFLOWS["approve"], sha,
                             title=f"auto HOM approve {release} {key}")
        require(prior["triggering_actor"] == BOT, "HOM_RECEIVER_APPROVAL")
        successful_job(jobs_of(reader, prior), RECEIVER_JOB["approve"])
        report, proof = approval_result(reader, fetcher, prior, "HOM", source)
        require(report.get("decision") == "APPROVED"
                and approval == {"run": run_name(prior["id"]), "artifact": proof, "approved": report["write"]["read_back"]},
                "HOM_RECEIVER_APPROVAL")
    inputs = hom_inputs(input_stage, source, key, sha, approval=approval, window=window)
    fields = {"release": "RELEASE", "dev_operations": "DEV_OPERATIONS", "dev_approval_run": "DEV_APPROVAL_RUN",
              "expected_sha": "AUTOMATIC_EXPECTED_SHA", "cycle_key": "AUTOMATIC_CYCLE_KEY"}
    fields.update({"dev_read_run": "DEV_READ_RUN"} if stage == "approve" else
                  {"hom_approval_run": "HOM_APPROVAL_RUN", "window": "DISPATCH_WINDOW"})
    require(intent["inputs"] == inputs == {name: env.get(var) for name, var in fields.items()}, "HOM_RECEIVER_INPUTS")
    request = hom_request(stage, inputs, sha)
    own_id = int(runner._positive(env.get("GITHUB_RUN_ID"), "receiver run"))
    own = expected_run(reader, own_id, 1, workflow, sha, title=request["correlation"]["expected_display_title"],
                       child=True)
    require(own["triggering_actor"] == BOT and child["started"] <= own["created"], "HOM_RECEIVER_ORIGIN")
    state, prior = actions.runs_like(reader, request)
    require(state == "OK" and [(row["id"], row["run_attempt"]) for row in prior] == [(own_id, 1)],
            "HOM_RECEIVER_NOT_UNIQUE")
    live_head(reader, sha)
    return artifact



def hom_promotion(reader, fetcher, run, source, foundation):
    jobs = jobs_of(reader, run)
    successful_job(jobs, RECEIVER_JOB["promote"])
    copy = successful_job(jobs, "copy")
    read = successful_job(jobs, "read-back")
    require(runner._whole(copy.get("id")) and runner._whole(read.get("id")) and copy["id"] != read["id"],
            "HOM_INDEPENDENT_JOB")
    name = f"factory-v2-hom-promotion-reports-{run_name(run['id'])}"
    artifact = runner._hold_artifact(reader, run, name, "promotion.json")
    report, proof = runner._hold_member(reader, fetcher, artifact)
    operation = f"op-promote-{run_name(run['id'])}"
    require((report["record"], report["schema_version"], report["result"], report["operation"],
             report["release"], report["release_sha256"], report["foundation_sha256"]) ==
            ("hom-promotion-attestation", 1, "PROMOTED", operation, source["release"],
             source["release_sha256"], foundation)
            and report["issuer"] == {"actor_type": "pipeline", "automated": True, "repository": REPO,
                                     "revision": run["head_sha"], "run": run_name(run["id"]),
                                     "workflow_ref": f"{REPO}/.github/workflows/promote-hom.yml@refs/heads/develop"}
            and set(report["receipts"]) == {source["unit"]}
            and runner._full(actions.SHA256, report["receipts"][source["unit"]])
            and runner._full(actions.SHA256, report["plan_sha256"]), "HOM_INDEPENDENT_EVIDENCE")
    # PROMOTED binds the original release bytes, the stable digests from that release,
    # and the destination receipts checked independently of the writer.
    return {"operation": operation, "release": report["release"], "digests": source["digests"],
            "plan_sha256": report["plan_sha256"], "receipts": report["receipts"],
            "copy_job": copy["id"], "independent_job": read["id"], "independent": proof}


def historical_write(reader, child, stage, intent):
    inputs, sha = intent["inputs"], child["head_sha"]
    request = hom_request(stage, inputs, sha)
    state, runs = actions.runs_like(reader, request)
    require(state == "OK" and len(runs) == 1, "HOM_PRIOR_RESULT_UNKNOWN")
    run, = runs
    observed = expected_run(reader, run["id"], 1, request["workflow"], sha,
                            title=request["correlation"]["expected_display_title"])
    require(run["run_attempt"] == 1 and observed["triggering_actor"] == BOT
            and child["started"] <= observed["created"], "HOM_PRIOR_RESULT_UNKNOWN")
    successful_job(jobs_of(reader, observed), RECEIVER_JOB[stage])
    return observed


def reconcile_previous(reader, fetcher, child, job, approval_intent, approved_artifact):
    """Resolve a late, authenticated effect by GET. This never acquires a transport."""
    identity = run_name(child["id"])
    approval = approval_intent
    source = {"unit": approval["unit"], "release": approval["inputs"]["release"],
              "release_sha256": approval["release_sha256"], "digests": approval["digests"]}
    require(approval["key"] == operation_key(source["release"]), "HOM_PRIOR_RESULT_UNKNOWN")
    try:
        artifact = runner._hold_artifact(reader, child, stage_name("promotion", identity), "promotion-intent.json")
    except runner.Hold:
        # The installed sender cannot dispatch promotion without both steps.
        names = ("Persist the HOM approval receipt and promotion intent",
                 "Dispatch HOM promotion and authenticate its independent read")
        require(all(runner._step_conclusions(job["steps"], name) == ["skipped"] for name in names),
                "HOM_PRIOR_RESULT_UNKNOWN")
        draft, evidence = dev_record(reader, fetcher, child)
        require(evidence == approval["dev_artifact"], "HOM_PRIOR_RESULT_UNKNOWN")
        actual = prove_dev(reader, fetcher, child, draft, source["unit"], child["head_sha"],
                           {source["unit"]: tuple(source["digests"])})
        require(all(actual[key] == value for key, value in source.items()), "HOM_PRIOR_RESULT_UNKNOWN")
        run = historical_write(reader, child, "approve", approval)
        report, proof = approval_result(reader, fetcher, run, "HOM", actual)
        if report.get("result") == "HOLD":
            return {"cycle": identity, "key": approval["key"], "effect": refusal_effect(report),
                    "intent": approved_artifact, "approval_refusal": proof, "code": report["code"]}
        return {"cycle": identity, "key": approval["key"], "effect": "APPROVAL_ONLY", "intent": approved_artifact,
                "run": run_name(run["id"]), "approval": proof, "approved": report["write"]["read_back"]}
    intent, published = runner._hold_member(reader, fetcher, artifact)
    immutable = ("record", "schema_version", "repository", "cycle", "unit", "sha", "key", "decision",
                 "dev_artifact", "digests", "release_sha256", "foundation")
    require(intent["stage"] == "promotion" and all(intent[field] == approval[field] for field in immutable)
            and intent["inputs"]["release"] == source["release"]
            and intent["inputs"]["window"] == approval["foundation"]["window"]
            and intent["inputs"]["hom_approval_run"] == intent["approval"]["run"], "HOM_PRIOR_RESULT_UNKNOWN")
    run = historical_write(reader, child, "promote", intent)
    result = hom_promotion(reader, fetcher, run, source, approval["foundation"]["sha256"])
    return {"cycle": identity, "key": approval["key"], "effect": "CONFIRMED", "intent": published, "hom": result}


class Continuation:
    def __init__(self, env, reader, fetcher, transport, *, root=ROOT, clock=time.time, sleep=time.sleep):
        self.env, self.root = env, root
        self.reader, self.fetcher, self.transport = reader, fetcher, transport
        self.clock, self.sleep = clock, sleep
        self.sha, self.unit = env.get("DISPATCH_SHA"), env.get("DISPATCH_UNITS")
        self.run, self.token = env.get("GITHUB_RUN_ID"), env.get("DISPATCH_DECISION")
        self.window = env.get("HOM_WINDOW")
        self.folder = Path(env["RUNNER_TEMP"]) / "cycle-hom"
        self.folder.mkdir(exist_ok=True)
        self.identity = run_name(self.run, env.get("GITHUB_RUN_ATTEMPT"))
        self.record = {"record": DOC, "schema_version": 1, "repository": REPO, "sha": self.sha, "unit": self.unit,
                       "cycle": self.identity, "outcome": "HOLD", "code": "HOM_NOT_PREPARED",
                       "dispatches": [], "effect": "NONE"}

    def write(self, name, document):
        runner._handoff_file(self.folder / name, document)

    def save(self, outcome, code=None, detail=None):
        self.record.update(outcome=outcome, code=code, detail=detail)
        pending = self.folder / "result.tmp"
        pending.write_text(actions.canonical(self.record), encoding="utf-8")
        pending.replace(self.folder / "result.json")

    def read_context(self):
        runner.read_context(self.env, self.sha)
        require(self.env.get("GITHUB_JOB") == "hom" and self.env.get("GITHUB_REF_PROTECTED") == "true"
                and self.env.get("CYCLE_HOM_ENABLED") == "true"
                and self.env.get("GITHUB_RUN_ATTEMPT") == "1"
                and runner._full(runner.DECISION_TOKEN, self.token) and runner._full(actions.NAME, self.unit),
                "HOM_ORIGIN_REFUSED")

    def own_artifact(self, stage):
        artifact = runner._hold_artifact(self.reader, self.record["child"], stage_name(stage, self.identity),
                                         f"{stage}-intent.json")
        wanted_id, wanted_hash = self.env.get("INTENT_ID"), self.env.get("INTENT_DIGEST")
        require(runner._full(actions.NUMBER, wanted_id) and runner._full(actions.SHA256, wanted_hash)
                and (artifact["id"], artifact["digest"]) == (int(wanted_id), "sha256:" + wanted_hash),
                "HOM_INTENT_ORIGIN")
        saved, proof = runner._hold_member(self.reader, self.fetcher, artifact)
        local = strict_json((self.folder / f"{stage}-intent.json").read_bytes())
        require(saved == local and saved == self.intent(stage), "HOM_INTENT_DIVERGENT")
        return saved, proof

    def live(self):
        live_head(self.reader, self.sha)
        caller = [job for job in jobs_of(self.reader, self.record["child"]) if job.get("name") == JOB]
        require(len(caller) == 1 and (caller[0].get("status"), caller[0].get("conclusion")) == ("in_progress", None),
                "HOM_CALLER_NOT_ACTIVE")
        workflows = set(actions.Workflows(self.root / ".github/workflows").sharing(DESTINATION))
        require(set(f".github/workflows/{workflow}" for workflow in (*WORKFLOWS.values(), "recover-hom.yml")) <= workflows,
                "HOM_DESTINATION_NOT_READ")
        activity = runner.read_active_destination(self.reader, REPO, workflows, clock=self.clock)
        require(activity["state"] == "FREE", "HOM_DESTINATION_" + activity["state"], activity["reason"])

    def history(self, service, child):
        """An earlier persisted intent cannot be superseded by a new, unproved operation."""
        for previous, title, _ in sorted(service.cycles_since(None), key=lambda row: (row[2], row[0]["id"]),
                                         reverse=True):
            if previous["id"] == child["id"] or self.unit not in title[1].split() or title[4] is None:
                continue
            # The continued job is only planned for attempt one. Get the original even after a rerun.
            first = dict(previous, run_attempt=1)
            job = [j for j in jobs_of(self.reader, first) if j.get("name") == JOB]
            if not job or len(job) == 1 and job[0].get("conclusion") == "skipped":
                continue
            require(len(job) == 1 and all(isinstance(step, dict) for step in (job[0].get("steps") or [])),
                    "HOM_PRIOR_RESULT_UNKNOWN")
            steps = job[0].get("steps") or []
            if runner._step_conclusions(steps, "Persist the HOM approval intent") == ["skipped"]:
                continue
            existing = expected_run(self.reader, first["id"], 1, runner.WORKFLOW_FILE, first["head_sha"],
                                    title=first["display_title"])
            identity = run_name(existing["id"])
            try:
                approval = runner._hold_artifact(self.reader, existing, stage_name("approval", identity),
                                                 "approval-intent.json")
                prior, approval = runner._hold_member(self.reader, self.fetcher, approval)
            except runner.Hold as error:
                raise Hold("HOM_PRIOR_RESULT_UNKNOWN", identity) from error
            require((prior["record"], prior["sha"], prior["cycle"], prior["stage"], prior["unit"]) ==
                    ("cycle-hom-intent", existing["head_sha"], identity, "approval", self.unit),
                    "HOM_PRIOR_RESULT_UNKNOWN")
            require(prior["key"] != self.record["key"], "HOM_OPERATION_ALREADY_SUBMITTED")
            try:
                terminal = runner._hold_artifact(self.reader, existing, f"{DOC}-{identity}", "result.json")
                observed, _ = runner._hold_member(self.reader, self.fetcher, terminal)
            except runner.Hold:
                observed = {}
            if ((observed.get("record"), observed.get("key"), observed.get("sha"), observed.get("cycle"),
                 observed.get("unit")) == (DOC, prior["key"], existing["head_sha"], identity, self.unit)
                    and ((observed.get("outcome"), observed.get("effect")) == ("PROMOTED", "CONFIRMED")
                         or observed.get("effect") in ("NONE", "LOCK_ONLY") and observed.get("code") not in
                         (None, "HOM_APPROVAL_PENDING", "HOM_PROMOTION_PENDING", "HOM_NOT_PREPARED"))):
                return
            try:
                resolved = reconcile_previous(self.reader, self.fetcher, existing, job[0], prior, approval)
            except (Hold, runner.Hold, *READ_FAILURES) as error:
                raise Hold("HOM_PRIOR_RESULT_UNKNOWN", identity) from error
            self.record.setdefault("reconciled", []).append(resolved)
            return

    def intent(self, stage):
        proof = self.record["dev"]
        approval = self.record.get("approval")
        request = hom_inputs(stage, proof, self.record["key"], self.sha, approval=approval, window=self.window)
        saved = {"record": "cycle-hom-intent", "schema_version": 1, "stage": stage, "cycle": self.identity,
                 "repository": REPO, "unit": self.unit, "sha": self.sha, "key": self.record["key"],
                 "decision": self.token, "dev_artifact": self.record["dev_artifact"], "digests": proof["digests"],
                 "release_sha256": proof["release_sha256"], "foundation": self.record["foundation"], "inputs": request}
        if stage == "promotion":
            saved["approval"] = approval
        return saved

    def prepare(self):
        if (self.folder / "result.json").exists():
            self.restore()
            return False
        child, service, self.record["schedule"] = scheduled_child(
            self.reader, self.fetcher, token=self.token, sha=self.sha, unit=self.unit,
            run_id=int(self.run), clock=self.clock)
        self.record["child"] = {key: child[key] for key in
                                ("id", "run_attempt", "path", "head_sha", "repository_id", "owner_id")}
        document, proof = dev_record(self.reader, self.fetcher, child)
        record = runner.check_record(document)
        require(record["schedule_decision"] == service.intent({"unit": self.unit,
                "window": self.record["schedule"]["window"], "key": self.record["schedule"]["key"]})
                and record["outcome"] == "COMPLETE" and record["hold"] is None
                and record["cycle"]["units"] == [self.unit], "HOM_DEV_OPEN_HOLD")
        from distroless_factory.catalog.units import canonical_units
        catalog = {unit.runtime: tuple(unit.members) for unit in canonical_units()}
        require(self.unit in catalog, "HOM_UNKNOWN_UNIT")
        self.record["dev_artifact"] = proof
        policy_admits(self.root, self.unit, catalog[self.unit])
        self.record["dev"] = prove_dev(self.reader, self.fetcher, child, document, self.unit, self.sha, catalog)
        pin = (self.root / "pipeline/hom/foundation.sha256").read_text(encoding="utf-8").strip()
        require(runner._full(runner.WINDOW, self.window) and runner._full(actions.SHA256, pin), "HOM_FOUNDATION")
        self.record.update(foundation={"window": self.window, "sha256": pin},
                           key=operation_key(self.record["dev"]["release"]))
        self.history(service, child)
        self.live()
        self.write("approval-intent.json", self.intent("approval"))
        self.save("HOLD", "HOM_APPROVAL_PENDING")
        return True

    def restore(self):
        record = strict_json((self.folder / "result.json").read_bytes())
        require((record["record"], record["repository"], record["sha"], record["unit"], record["cycle"]) ==
                (DOC, REPO, self.sha, self.unit, self.identity), "HOM_JOURNAL_IDENTITY")
        self.record = record
        return record["code"]

    def submit(self, stage, intent, proof):
        inputs = dict(intent["inputs"], caller_intent=admission_intent(self.record["child"], proof))
        dispatch = hom_request(stage, inputs, self.sha)
        state, previous = actions.runs_like(self.reader, dispatch)
        require(state == "OK", "HOM_DISPATCH_HISTORY_UNKNOWN")
        require(not previous, "HOM_OPERATION_ALREADY_SUBMITTED")
        self.live()
        journal = actions.FileJournal(self.folder)
        key = actions.digest({"key": intent["key"], "stage": stage})
        require(journal.begin(key, {"request": dispatch["request"], "intent": proof}), "HOM_OPERATION_ALREADY_SUBMITTED")
        outcome = {"stage": stage, "workflow": dispatch["workflow"], "intent": proof}
        self.record["dispatches"].append(outcome)
        self.record["effect"] = "UNKNOWN"
        self.save("HOLD", "HOM_POST_UNCONFIRMED")
        began = int(self.clock())
        try:
            answer = self.transport.dispatch(dispatch["request"])
        except (OSError, actions.ClientError):
            answer = {}
        response = actions._response(answer, REPO)
        outcome["response"] = response
        context = {"known": [], "not_before": began, "not_after": int(self.clock()), "actor": BOT}
        status, _, method, current, candidates = actions._settle(
            dispatch, self.reader, context, response, runner.SETTLE_POLLS, lambda: self.sleep(runner.SETTLE_SECONDS),
            created_since=self.record["schedule"]["window"])
        outcome.update(correlation=method, observed=status, candidates=candidates)
        if status == "REJECTED" and response["api_version"] == actions.API_VERSION:
            # A rejected promotion can leave a proven approval, but no promotion request was accepted.
            self.record["effect"] = "NONE" if stage == "approve" else "APPROVAL_ONLY"
        self.save("HOLD", "HOM_POST_UNCONFIRMED")
        require(status in ("DISPATCHED", "RECONCILED_BY_LISTING") and current is not None
                and current["state"] in ("COMPLETED", "IN_FLIGHT")
                and not actions._not_this_dispatch(current["run"], dispatch, context), "HOM_POST_UNCONFIRMED")
        run = current["run"]
        outcome.update(run=run["id"], attempt=1, sha=run["head_sha"])
        journal.finish(key, outcome)
        self.save("HOLD", "HOM_STAGE_RESULT_UNKNOWN")
        deadline = self.clock() + WAIT_MINUTES[stage] * 60
        unread = 0
        while current["state"] in ("IN_FLIGHT", "NOT_FOUND", "UNKNOWN") and self.clock() < deadline:
            unread = 0 if current["state"] == "IN_FLIGHT" else unread + 1
            if unread == 3:
                break
            self.sleep(20)
            current = actions.observe_run(self.reader, REPO, run["id"], 1, actions._expect(dispatch))
        require(current["state"] == "COMPLETED", "HOM_STAGE_RESULT_UNKNOWN")
        if current["conclusion"] != "success":
            classification = actions.classify(current, WRITERS[stage])
            if classification["destination_effect"] == "NONE":
                self.record["effect"] = "NONE" if stage == "approve" else "APPROVAL_ONLY"
            outcome["conclusion"] = current["conclusion"]
            raise Hold("HOM_STAGE_REFUSED", stage)
        run = expected_run(self.reader, run["id"], 1, dispatch["workflow"], self.sha,
                           title=dispatch["correlation"]["expected_display_title"])
        state, names = actions.runs_like(self.reader, dispatch)
        require(state == "OK" and [(r["id"], r["run_attempt"]) for r in names] == [(run["id"], 1)],
                "HOM_DISPATCH_NOT_UNIQUE")
        outcome["conclusion"] = "success"
        return run

    def approve(self):
        if self.restore() != "HOM_APPROVAL_PENDING":
            return False
        require(self.record["foundation"]["window"] == self.window, "HOM_FOUNDATION")
        intent, proof = self.own_artifact("approval")
        run = self.submit("approve", intent, proof)
        jobs = jobs_of(self.reader, run)
        successful_job(jobs, RECEIVER_JOB["approve"])
        successful_job(jobs, "approve")
        report, artifact = approval_result(self.reader, self.fetcher, run, "HOM", self.record["dev"])
        if report.get("result") == "HOLD":
            self.record["approval_refusal"] = {"report": report, "artifact": artifact}
            self.record["effect"] = refusal_effect(report)
            raise Hold(report["code"], report["lock"])
        self.record["approval"] = {"run": run_name(run["id"]), "artifact": artifact,
                                   "approved": report["write"]["read_back"]}
        self.record["effect"] = "APPROVAL_ONLY"
        self.write("promotion-intent.json", self.intent("promotion"))
        self.save("HOLD", "HOM_PROMOTION_PENDING")
        return True

    def promote(self):
        if self.restore() != "HOM_PROMOTION_PENDING":
            return False
        require(self.record["foundation"]["window"] == self.window, "HOM_FOUNDATION")
        intent, proof = self.own_artifact("promotion")
        run = self.submit("promote", intent, proof)
        self.record["hom"] = hom_promotion(self.reader, self.fetcher, run, self.record["dev"],
                                             self.record["foundation"]["sha256"])
        self.record["effect"] = "CONFIRMED"
        self.save("PROMOTED")


def check_checkout(sha):
    from distroless_factory import _build_info
    require(_build_info.REVISION == sha
            and subprocess.check_output(["git", "-C", str(ROOT), "rev-parse", "HEAD"], text=True).strip() == sha
            and not subprocess.check_output(["git", "-C", str(ROOT), "status", "--porcelain"], text=True),
            "HOM_CHECKOUT_IDENTITY")


READ_FAILURES = (OSError, ValueError, TypeError, KeyError, AttributeError, RuntimeError, zipfile.BadZipFile,
                 subprocess.CalledProcessError, actions.ClientError)


def receiver(stage):
    try:
        check_checkout(os.environ["GITHUB_SHA"])
        proof = admit_receiver(stage, os.environ, runner.RateReader(), runner.HttpFetcher())
        runner._outputs(os.environ, admitted="true")
        print(f"Admitted automatic HOM {stage} from intent artifact {proof['id']}")
        return 0
    except (Hold, runner.Hold) as error:
        print(f"::error::HOM receiver HOLD {error.code}")
    except READ_FAILURES:
        print("::error::HOM receiver HOLD HOM_EVIDENCE_NOT_READ")
    return 3


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=("prepare", "approve", "promote", "admit-approve", "admit-promote"))
    phase = parser.parse_args(argv).phase
    if phase.startswith("admit-"):
        return receiver(phase.removeprefix("admit-"))
    caller = Continuation(os.environ, runner.RateReader(), runner.HttpFetcher(), actions.HttpTransport())
    try:
        caller.read_context()
        check_checkout(caller.sha)
        if getattr(caller, phase)():
            runner._outputs(os.environ, ready="true")
    except (Hold, runner.Hold) as error:
        neutral = error.code in ("HOM_NOT_SCHEDULE_ORIGIN", "HOM_UNIT_OUTSIDE_POLICY")
        caller.save("REFUSED" if neutral else "HOLD", error.code, error.detail if isinstance(error, Hold) else None)
    except READ_FAILURES as error:
        caller.save("HOLD", "HOM_EVIDENCE_NOT_READ", type(error).__name__)
    line = f"HOM continuation {caller.identity} {caller.record['outcome']}"
    if caller.record["code"]:
        line += " " + caller.record["code"]
    print(line)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as summary:
            summary.write(line + "\n")
    return 3 if caller.record["outcome"] == "HOLD" and not caller.record["code"].endswith("_PENDING") else 0


if __name__ == "__main__":
    sys.exit(main())
