#!/usr/bin/env python3
"""Offline selection and evidence binding for sign-dev; never signs or calls AWS.

select CLI UNIT UNITS DIGESTS OUT_DIR
build RUN_JSON REPOSITORY RUN_ID OUT_JSON
artifacts PAGES_JSON CONTEXT_JSON OUT_JSON
preflight SELECTION CONTEXT ARTIFACTS LAYOUTS SBOMS PUBLISHED OUT_JSON
prepare SELECTION CONTEXT ARTIFACTS LAYOUTS SBOMS PUBLISHED EVIDENCE PLAN SIGN_RUN SIGN_ATTEMPT
mark PLAN EVIDENCE MEMBER SIGNING|SIGNED|VERIFIED
state PLAN EVIDENCE MEMBER
finish PLAN EVIDENCE JOB_STATUS

Exit 0 on success, 1 on refusal, 2 on usage. Existing catalog, OCI verifier and
provenance builder are reused. Files in signing evidence describe observed stages;
a run reference is not TRUST or proof that an unselected unit is unsigned.
Preflight consumes select/build/artifacts outputs from fresh API observations;
it validates local build evidence, not remote freshness or signing permissions.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import sys

import build_provenance
import catalog_unit
import oci_artifact

NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,62}")
SHA = re.compile(r"[0-9a-f]{40}")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
NUMBER = re.compile(r"[1-9][0-9]*")
BUILD_WORKFLOW = ".github/workflows/build-scan-publish-dev.yml"
BUNDLES = ("signature.bundle.json", "attest-spdx-index.bundle.json",
           "attest-spdx-amd64.bundle.json", "attest-spdx-arm64.bundle.json",
           "attest-provenance.bundle.json")
READBACKS = ("read-back-signature.json", "read-back-spdx-index.json",
             "read-back-spdx-amd64.json", "read-back-spdx-arm64.json",
             "read-back-provenance.json")


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def _object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate JSON key")
        result[key] = value
    return result


def _constant(value):
    raise ValueError("non-finite JSON number")


def read(path):
    path = Path(path)
    require(path.is_file() and not path.is_symlink(), "expected a regular evidence file")
    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_object,
                      parse_constant=_constant)


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def read_back_output(path):
    """Cosign prints a JSON array (verify) or JSON envelopes (verify-attestation)."""
    path = Path(path)
    require(path.is_file() and not path.is_symlink(), "read-back output absent")
    raw = path.read_text(encoding="utf-8").strip()
    decoder = json.JSONDecoder(object_pairs_hook=_object, parse_constant=_constant)
    count = 0
    while raw:
        value, end = decoder.raw_decode(raw)
        require(type(value) in (dict, list) and bool(value), "invalid read-back output")
        count += 1
        raw = raw[end:].lstrip()
    require(count > 0, "read-back output absent")


def write(path, value):
    path = Path(path)
    require(not path.is_symlink(), "refuse evidence symlink")
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".new")
    require(not temporary.exists() and not temporary.is_symlink(), "evidence write already pending")
    temporary.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")
    os.replace(temporary, path)


def select(ask, unit, units, digests):
    require(not (unit and units), "unit and units are exclusive")
    if units:
        chosen = catalog_unit.named_units(ask, units)
        require(units.split() == [u for u, _ in chosen], "units must be in catalog order")
    else:
        chosen = [(unit, catalog_unit.members_of(ask, unit))]
    members = [m for _, names in chosen for m in names]
    pairs = dict(catalog_unit.digests_of(members, digests))
    return {"schema_version": 1,
            "catalog_members": [m for _, names in catalog_unit.catalog(ask) for m in names],
            "units": [{"unit": u, "members": {m: pairs[m] for m in names}} for u, names in chosen]}


def select_files(cli, unit, units, digests, out):
    selected = select(catalog_unit.ask_cli(cli), unit, units, digests)
    out = Path(out)
    write(out / "selection.json", selected)
    members = [m for u in selected["units"] for m in u["members"]]
    (out / "members").write_text("".join(m + "\n" for m in members))
    (out / "digests").write_text("".join(m + "=" + d + "\n" for u in selected["units"]
                                        for m, d in u["members"].items()))


def build_context(run, repository, run_id):
    require(bool(build_provenance._REPO.fullmatch(repository)), "invalid repository")
    require(bool(NUMBER.fullmatch(run_id)), "invalid build run")
    require(type(run) is dict and type(run.get("id")) is int and run["id"] == int(run_id),
            "foreign build run")
    require(run.get("path") == BUILD_WORKFLOW, "foreign build workflow")
    require(run.get("event") == "workflow_dispatch", "build was not a manual dispatch")
    require(run.get("head_branch") == "develop", "build origin is not develop")
    require(run.get("status") == "completed" and run.get("conclusion") == "success",
            "build did not complete successfully")
    require(type(run.get("head_sha")) is str and bool(SHA.fullmatch(run["head_sha"])),
            "invalid build head_sha")
    require(type(run.get("run_attempt")) is int and run["run_attempt"] > 0, "invalid build attempt")
    require(run.get("repository", {}).get("full_name") == repository
            and run.get("head_repository", {}).get("full_name") == repository,
            "foreign build repository")
    return {"repository": repository, "build_run": run_id, "build_attempt": str(run["run_attempt"]),
            "head_sha": run["head_sha"], "workflow": BUILD_WORKFLOW, "branch": "develop"}


def artifact_context(pages, context):
    require(type(pages) is list and bool(pages), "artifact pages absent")
    artifacts = []
    for page in pages:
        require(type(page) is dict and type(page.get("artifacts")) is list, "invalid artifact page")
        artifacts.extend(page["artifacts"])
    names = ["sbom-and-build-inputs-" + context["build_attempt"],
             "publish-evidence-" + context["build_attempt"], "oci-layouts-" + context["build_attempt"]]
    selected = []
    for name in names:
        matches = [a for a in artifacts if type(a) is dict and a.get("name") == name]
        require(len(matches) == 1, "expected exactly one artifact " + name)
        item = matches[0]
        require(item.get("expired") is False and type(item.get("id")) is int and item["id"] > 0
                and type(item.get("size_in_bytes")) is int and item["size_in_bytes"] > 0,
                "artifact expired or incomplete")
        run = item.get("workflow_run", {})
        require(type(run.get("id")) is int and run["id"] == int(context["build_run"])
                and run.get("head_sha") == context["head_sha"] and run.get("head_branch") == "develop",
                "artifact belongs to another build")
        selected.append({"id": item["id"], "name": name})
    require(len({a["id"] for a in selected}) == len(selected), "artifact ids reused")
    return {"build_run": context["build_run"], "build_attempt": context["build_attempt"],
            "head_sha": context["head_sha"], "artifacts": selected}


def member_binding(layout, published, member, digest, sbom=None):
    require(NAME.fullmatch(member) and DIGEST.fullmatch(digest), "invalid member/digest")
    layout, published = Path(layout), Path(published)
    require(not layout.is_symlink() and layout.is_dir(), "invalid layout directory")
    validated = oci_artifact.verify(layout, require_sbom=True)
    require(read(layout / "validated-index.json") == validated and validated["digest"] == digest,
            "layout differs from selected digest")
    sbom = Path(sbom) if sbom is not None else layout
    require(not sbom.is_symlink() and read(sbom / "validated-index.json") == validated,
            "SBOM artifact differs from the verified OCI layout")
    require(oci_artifact.sboms(sbom, digest, validated["platforms"]) == validated["sboms"],
            "SBOM artifact bytes differ from the verified OCI layout")
    receipt = read(published)
    require(type(receipt) is dict and receipt.get("repository") == "image-base-" + member,
            "publication evidence belongs to another member")
    require(all(receipt.get(k) == digest for k in
                ("expected_index_digest", "published_digest", "read_back_digest"))
            and receipt.get("read_back_matches") is True and receipt.get("image_tag_sent") is False,
            "publication digest/read-back mismatch")
    return {"digest": digest, "oci": validated, "publish_sha256": sha256(published),
            "sbom_validation_sha256": sha256(sbom / "validated-index.json")}


def unit_path(evidence, unit):
    require(type(unit) is str and bool(NAME.fullmatch(unit)), "invalid evidence unit")
    return Path(evidence) / "units" / (unit + ".json")


def validated_plan(selection, context, artifacts, layouts, sboms, published, evidence=None):
    """Validate build inputs without claiming that signing has started or is authorized."""
    selected, source, artifact = read(selection), read(context), read(artifacts)
    require(all(artifact.get(k) == source[k] for k in ("build_run", "build_attempt", "head_sha")),
            "artifact context mismatch")
    published, layouts, sboms = Path(published), Path(layouts), Path(sboms)
    require(published.is_dir() and not published.is_symlink(), "publication evidence absent")
    for path in published.iterdir():
        require(path.is_file() and not path.is_symlink() and path.suffix == ".json"
                and path.stem in selected["catalog_members"], "unexpected publication evidence")
    units, bindings = selected["units"], {}
    require(bool(units) and len({u["unit"] for u in units}) == len(units), "invalid selected units")
    # Validate ALL selected members before creating a plan or requesting any OIDC token.
    for unit in units:
        path = unit_path(evidence if evidence is not None else Path(), unit["unit"])
        if evidence is not None:
            require(not path.exists(), "old unit evidence must be preserved")
        for member, digest in unit["members"].items():
            require(member not in bindings, "member selected twice")
            bindings[member] = member_binding(layouts / (member + ".oci"),
                                               published / (member + ".json"), member, digest,
                                               sboms / (member + ".oci"))
    return {"schema_version": 1, "source": source, "artifact_context": artifact,
              "selection_sha256": sha256(selection), "units": units, "members": bindings,
              "layouts": str(layouts.resolve()), "sboms": str(sboms.resolve()),
              "published": str(published.resolve())}


def preflight(selection, context, artifacts, layouts, sboms, published, out):
    require(not Path(out).exists() and not Path(out).is_symlink(), "preflight report already exists")
    record = validated_plan(selection, context, artifacts, layouts, sboms, published)
    payload = json.dumps({**record, "validation": "BUILD_EVIDENCE_VALIDATED"}, indent=2) + "\n"
    out = Path(out)
    out.parent.mkdir(parents=True, exist_ok=True)
    # Another preflight may finish while validation is running. Never replace its report.
    with out.open("x", encoding="utf-8") as stream:
        stream.write(payload)


def prepare(selection, context, artifacts, layouts, sboms, published, evidence, plan, sign_run, sign_attempt):
    require(NUMBER.fullmatch(sign_run) and NUMBER.fullmatch(sign_attempt), "invalid signing run/attempt")
    record = validated_plan(selection, context, artifacts, layouts, sboms, published, evidence)
    record.update(sign_run=sign_run, sign_attempt=sign_attempt)
    source, artifact, units, bindings = (record[k] for k in ("source", "artifact_context", "units", "members"))
    write(plan, record)
    for unit in units:
        write(unit_path(evidence, unit["unit"]), {
            "schema_version": 1, "unit": unit["unit"], "state": "PENDING",
            "source": source, "artifacts": artifact["artifacts"],
            "sign_run": sign_run, "sign_attempt": sign_attempt,
            "members": {m: {**bindings[m], "state": "PENDING"} for m in unit["members"]}})


def locate(plan, evidence, member):
    record = read(plan)
    matches = [u for u in record["units"] if member in u["members"]]
    require(len(matches) == 1, "member outside selected units")
    unit = matches[0]["unit"]
    path = unit_path(evidence, unit)
    receipt = read(path)
    require(receipt["source"] == record["source"] and receipt["sign_run"] == record["sign_run"]
            and receipt["sign_attempt"] == record["sign_attempt"], "foreign signing evidence")
    return record, path, receipt


def member_state(plan, evidence, member):
    _, _, receipt = locate(plan, evidence, member)
    return receipt["members"][member]["state"]


def mark(plan, evidence, member, stage):
    require(stage in ("SIGNING", "SIGNED", "VERIFIED"), "invalid signing stage")
    record, path, receipt = locate(plan, evidence, member)
    value = receipt["members"][member]
    before = {"SIGNING": "PENDING", "SIGNED": "SIGNING", "VERIFIED": "SIGNED"}
    require(value["state"] == before[stage], "invalid signing transition")
    binding = member_binding(Path(record["layouts"]) / (member + ".oci"),
                             Path(record["published"]) / (member + ".json"),
                             member, record["members"][member]["digest"],
                             Path(record["sboms"]) / (member + ".oci"))
    require(binding == record["members"][member], "build evidence changed while signing")
    directory = Path(evidence) / member
    if stage in ("SIGNED", "VERIFIED"):
        expected = build_provenance.build(record["source"]["repository"], record["source"]["head_sha"],
                                         record["source"]["build_run"], record["sign_run"], BUILD_WORKFLOW)
        require(read(directory / "provenance.json") == expected, "provenance does not identify the build")
        for name in BUNDLES:
            bundle = read(directory / name)
            require(type(bundle) is dict and bool(bundle), "missing signing bundle")
        signed = {name: sha256(directory / name) for name in (*BUNDLES, "provenance.json")}
        if stage == "VERIFIED":
            require(value["files"] == signed, "signed evidence changed before read-back")
            for name in READBACKS:
                read_back_output(directory / name)
            value["read_back"] = {name: sha256(directory / name) for name in READBACKS}
        value["files"] = signed
        value["signature"] = {"path": member + "/signature.bundle.json",
                              "sha256": signed["signature.bundle.json"], "subject": value["digest"]}
        value["attestations"] = {name: {"path": member + "/" + name, "sha256": signed[name]}
                                 for name in BUNDLES[1:]}
        value["provenance"] = {"path": member + "/provenance.json", "sha256": signed["provenance.json"]}
    value["state"] = stage
    receipt["state"] = "COMPLETE" if all(m["state"] == "VERIFIED"
                                        for m in receipt["members"].values()) else "IN_PROGRESS"
    if receipt["state"] == "COMPLETE":
        receipt["signing_run_reference"] = ("https://github.com/" + record["source"]["repository"]
                                            + "/actions/runs/" + record["sign_run"])
    write(path, receipt)


def finish(plan, evidence, job_status):
    record = read(plan)
    require(job_status in ("success", "failure", "cancelled", "skipped"), "invalid job status")
    states = {}
    for unit in record["units"]:
        path = unit_path(evidence, unit["unit"])
        receipt = read(path)
        if receipt["state"] != "COMPLETE":
            for member in receipt["members"].values():
                if member["state"] not in ("PENDING", "VERIFIED"):
                    member["state"] = "INCOMPLETE"
            receipt["state"] = ("NOT_PROCESSED" if all(m["state"] == "PENDING"
                                  for m in receipt["members"].values()) else "INCOMPLETE")
            receipt.pop("signing_run_reference", None)
        states[unit["unit"]] = receipt["state"]
        write(path, receipt)
    complete = job_status == "success" and all(s == "COMPLETE" for s in states.values())
    write(Path(evidence) / "selection.json",
          {"schema_version": 1, "source": record["source"], "sign_run": record["sign_run"],
           "sign_attempt": record["sign_attempt"], "units": states, "job_status": job_status,
           "complete": complete})
    return complete


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("select", "build", "artifacts", "preflight", "prepare", "mark", "state", "finish"))
    parser.add_argument("arguments", nargs="*")
    args = parser.parse_args(argv)
    numbers = {"select": 5, "build": 4, "artifacts": 3, "preflight": 7, "prepare": 10, "mark": 4, "state": 3, "finish": 3}
    if len(args.arguments) != numbers[args.command]:
        parser.error("incorrect argument count")
    a = args.arguments
    try:
        if args.command == "select":
            select_files(*a)
        elif args.command == "build":
            context = build_context(read(a[0]), a[1], a[2])
            write(a[3], context)
            print("BUILD_COMMIT=" + context["head_sha"])
            print("BUILD_ATTEMPT=" + context["build_attempt"])
        elif args.command == "artifacts":
            context = artifact_context(read(a[0]), read(a[1]))
            write(a[2], context)
            print("SBOM_ARTIFACT_ID=" + str(context["artifacts"][0]["id"]))
            print("PUBLISH_ARTIFACT_ID=" + str(context["artifacts"][1]["id"]))
            print("LAYOUT_ARTIFACT_ID=" + str(context["artifacts"][2]["id"]))
        elif args.command == "preflight":
            preflight(*a)
        elif args.command == "prepare":
            prepare(*a)
        elif args.command == "mark":
            mark(*a)
        elif args.command == "state":
            print(member_state(*a))
        else:
            if not finish(*a):
                return 1
    except (OSError, ValueError, TypeError, KeyError, IndexError, catalog_unit.Refused) as error:
        print("sign selection refused: " + str(error), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
