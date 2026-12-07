"""Publish a sanitized view of DEV reports without changing operational evidence."""

import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import tomllib


# Load the existing first-party AWS redactor by path so `python -I` needs no import from the checkout.
_spec = importlib.util.spec_from_file_location(
    "aws_readonly_proof", Path(__file__).with_name("aws_readonly_proof.py")
)
_redaction = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_redaction)

CONFIG = {
    "DEV_CONFIG_ACCOUNT": "FACTORY_V2_DEV_ACCOUNT",
    "DEV_CONFIG_ROLE": "FACTORY_V2_DEV_OPERATOR_ROLE_ARN",
    "DEV_CONFIG_BUCKET": "FACTORY_V2_DEV_RECORDS_BUCKET",
}
PROMOTION_STEPS = ("1-inspect", "2-plan", "3-promote", "4-close")
PREFLIGHT_FILES = {"s3-records-preflight.json", "s3-records-preflight.exit", "s3-records-preflight.stdout.txt"}
FILES = {
    "register": PREFLIGHT_FILES | {"record.json", "register.json", "register.exit", "register.stderr.txt"},
    "promote": PREFLIGHT_FILES | {
        "attestation.json", "attestation.exit", "attestation.result", "context.json",
        "checks.jsonl", "started_at", "ended_at",
    } | {label + suffix for label in PROMOTION_STEPS for suffix in (".json", ".exit", ".check", ".stderr.txt")},
}
UNALTERED = {"record.json", "s3-records-preflight.json"}
DIGEST = re.compile(r"(?:sha256:[0-9a-f]{64}|[0-9a-f]{40}|[0-9a-f]{64})")


def redactor(account, role_arn, bucket):
    role = _redaction.ROLE_ARN.fullmatch(role_arn)
    if not role or role[1] != account or not re.fullmatch(r"[a-z0-9][a-z0-9-]{1,61}[a-z0-9]", bucket) or "--" in bucket:
        raise ValueError("invalid DEV configuration")
    return _redaction.Sanitizer(account, role_arn, bucket)


def write_cycle_config(output, environ):
    account, role_arn, bucket = (environ.get(name, "") for name in CONFIG)
    redactor(account, role_arn, bucket)
    with os.fdopen(os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as handle:
        json.dump(dict(zip(CONFIG.values(), (account, role_arn, bucket))), handle)


def sanitize_text(value, mask):
    public = mask.text(value).replace(mask.account, "<ACCOUNT>")
    if mask.forbidden(public):
        raise ValueError("an identifier remains")
    return public


def sanitize_value(value, mask):
    if isinstance(value, str):
        # Proof digests are opaque. A coincidental substring is not an AWS identifier.
        if DIGEST.fullmatch(value) and not any(value == identifier for identifier, _ in mask.literals):
            return value
        return sanitize_text(value, mask)
    if isinstance(value, list):
        return [sanitize_value(item, mask) for item in value]
    if isinstance(value, dict):
        public = {sanitize_text(key, mask): sanitize_value(item, mask) for key, item in value.items()}
        if len(public) != len(value):
            raise ValueError("redaction would merge JSON keys")
        return public
    if type(value) is int and str(value) == mask.account:
        return "<ACCOUNT>"
    return value


def digest(body):
    return hashlib.sha256(body).hexdigest() if body is not None else None


def unique_keys(pairs):
    document = dict(pairs)
    if len(document) != len(pairs):
        raise ValueError("duplicate JSON key")
    return document


def public_copy(name, body, mask):
    if name.endswith(".json") and body.strip():
        original = json.loads(body, object_pairs_hook=unique_keys)
        public = sanitize_value(original, mask)
        if public != original:
            if name in UNALTERED:
                raise ValueError("redaction would change an operational record")
            return (json.dumps(public, ensure_ascii=False) + "\n").encode()
        return body
    # The CLI may make an empty report file on a failure. Its exit code and stderr still travel.
    if name.endswith(".jsonl"):
        return b"".join(public_copy("line.json", line, mask) for line in body.splitlines(keepends=True))
    return sanitize_text(body.decode("utf-8"), mask).encode()


def public_attestation(original, public):
    content = public["attestation.json"]
    attestation = json.loads(content)
    steps = attestation["steps"]
    if [entry["step"] for entry in steps] != list(PROMOTION_STEPS):
        raise ValueError("invalid promotion steps")
    changed = False
    for step in steps:
        filename = step["step"] + ".json"
        if step["report_sha256"] != digest(original.get(filename)):
            raise ValueError("attestation does not bind the operational report")
        public_hash = digest(public.get(filename))
        if step["report_sha256"] != public_hash:
            step["report_sha256"] = public_hash
            changed = True
    return (json.dumps(attestation, ensure_ascii=False) + "\n").encode() if changed else content


def publish(source, destination, config, kind):
    if not source.exists() and not source.is_symlink():
        return
    if not source.is_dir() or source.is_symlink() or destination.exists() or destination.is_symlink():
        raise ValueError("invalid report directories")
    files = sorted(source.iterdir())
    if not files:
        return
    if any(path.name not in FILES[kind] or not path.is_file() or path.is_symlink() for path in files):
        raise ValueError("unexpected report file")
    with config.open("rb") as handle:
        dev = tomllib.load(handle)["environments"]["DEV"]
    mask = redactor(dev["account"], dev["role_arn"], dev["records"]["bucket"])
    original = {path.name: path.read_bytes() for path in files}
    public = {name: public_copy(name, body, mask) for name, body in original.items()}
    if "attestation.json" in public:
        # The builder has already hashed, verified and judged the raw reports. Authenticate those
        # links before binding the public attestation to exactly the bytes readers will download.
        public["attestation.json"] = public_attestation(original, public)
    with tempfile.TemporaryDirectory(dir=destination.parent, prefix=".public-reports-") as staging:
        staged = Path(staging) / "reports"
        staged.mkdir(mode=0o700)
        for name, body in public.items():
            (staged / name).write_bytes(body)
        staged.rename(destination)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    cycle = commands.add_parser("cycle-config")
    cycle.add_argument("output", type=Path)
    reports = commands.add_parser("publish")
    reports.add_argument("kind", choices=FILES)
    reports.add_argument("source", type=Path)
    reports.add_argument("destination", type=Path)
    reports.add_argument("config", type=Path)
    args = parser.parse_args()
    try:
        if args.command == "cycle-config":
            write_cycle_config(args.output, os.environ)
        else:
            publish(args.source, args.destination, args.config, args.kind)
    except (AttributeError, KeyError, OSError, TypeError, ValueError):
        # Parser errors and paths can contain private input, so never print the exception.
        print("DEV configuration or public evidence refused", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
