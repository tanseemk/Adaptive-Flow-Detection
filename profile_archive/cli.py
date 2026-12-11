import argparse
import json
import sys
from pathlib import Path

from jsonschema.exceptions import ValidationError

from .engine import LIMITS, SPEC, compare, csv_export, load_archive, manifest, report, strict_json, validate, verify


def main(argv=None):
    parser = argparse.ArgumentParser(description="Local Profile Archive Integrity Explorer (synthetic research tool)")
    parser.add_argument("command", choices=["validate", "manifest", "verify", "compare"])
    parser.add_argument("archive", type=Path)
    parser.add_argument("other", nargs="?", type=Path, help="Baseline manifest for verify; second archive for compare")
    parser.add_argument("--format", choices=["json", "csv"], default="json")
    parser.add_argument("--output", type=Path, help="Create a new output file; never overwrite")
    args = parser.parse_args(argv)
    try:
        archive, files = load_archive(args.archive)
        current = manifest(files)
        findings = validate(archive)
        result = report(archive, current, findings)
        rows = findings
        if args.command == "manifest":
            if args.format != "json":
                raise ValueError("Manifests require JSON")
            result = current
        if args.command == "verify":
            if not args.other or args.other.is_symlink() or args.other.stat().st_size > LIMITS["fileBytes"]:
                raise ValueError("Supply a bounded nonsymlink baseline manifest")
            with args.other.open("rb") as stream:
                baseline = strict_json(stream.read(LIMITS["fileBytes"] + 1))
            findings += verify(current, baseline)
            result = report(archive, current, findings)
            rows = findings
        if args.command == "compare":
            if not args.other:
                raise ValueError("Supply a second archive")
            other, other_files = load_archive(args.other)
            rows = compare(archive, other)
            result = {"validator_version": SPEC["validator"], "rule_version": SPEC["version"], "before": report(archive, current, findings), "after": report(other, manifest(other_files), validate(other)), "files": verify(manifest(other_files), current), "changes": rows}
        # Repeat report identity in every CSV row, including a clean summary row.
        if args.format == "csv":
            identity = {k: result[k] for k in ("archive_id", "validator_version", "rule_version", "input_fingerprint") if k in result}
            if args.command == "compare":
                identity.update(archive_id=result["after"]["archive_id"], input_fingerprint=result["after"]["input_fingerprint"], before_fingerprint=result["before"]["input_fingerprint"])
            output = csv_export([{**identity, **row} for row in rows] or [{**identity, "status": "no findings or changes"}])
        else:
            output = json.dumps(result, indent=2, ensure_ascii=False, allow_nan=False) + "\n"
        if args.output:
            unsafe_parent = any(p.is_symlink() or p.is_junction() for p in (args.output, *args.output.parents))
            inside_other = args.command == "compare" and args.other and args.output.resolve().is_relative_to(args.other.resolve())
            if unsafe_parent or inside_other or args.output.resolve().is_relative_to(args.archive.resolve()):
                raise ValueError("Output must be outside the input archive and not a symlink")
            with args.output.open("x", encoding="utf-8", newline="") as stream:
                stream.write(output)
        else:
            sys.stdout.write(output)
        return 1 if args.command in ("validate", "verify") and any(f["severity"] == "error" for f in findings) else 0
    except (OSError, ValueError, ValidationError, RecursionError) as exc:
        print(f"Input rejected: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
