from __future__ import annotations

import csv
import hashlib
import io
import json
import math
import re
from datetime import datetime
from pathlib import Path

from jsonschema import validate as validate_schema

CONTRACTS = Path(__file__).resolve().parent.parent / "src" / "contracts"
SPEC = json.loads((CONTRACTS / "rules.json").read_text(encoding="utf-8"))
SCHEMA = json.loads((CONTRACTS / "archive.schema.json").read_text(encoding="utf-8"))
LIMITS = SPEC["limits"]


def safe_path(path):
    return isinstance(path, str) and len(path) <= 240 and bool(re.fullmatch(r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*\.json", path)) and all(p not in (".", "..") for p in path.split("/"))


def timestamp(value):
    if not isinstance(value, str) or not re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", value):
        return False
    try:
        datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
        return True
    except ValueError:
        return False


def numeric(value):
    try:
        return type(value) in (int, float) and math.isfinite(value)
    except OverflowError:
        return False


def bound_value(value):
    pending = [(value, 0)]
    count = 0
    while pending:
        v, depth = pending.pop()
        count += 1
        if depth > 32 or count > 100000 or (isinstance(v, list) and len(v) > LIMITS["samples"]):
            raise ValueError("JSON nesting, array or node limit exceeded")
        if isinstance(v, (dict, list)):
            pending.extend((item, depth + 1) for item in (v.values() if isinstance(v, dict) else v))


def text(value):
    return isinstance(value, str) and bool(value.strip())


def strict_json(data):
    def reject(value):
        raise ValueError(f"Nonstandard JSON constant: {value}")
    try:
        return json.loads(data.decode("utf-8"), parse_constant=reject, parse_int=float)
    except (UnicodeError, json.JSONDecodeError, RecursionError) as exc:
        raise ValueError("Invalid UTF-8 JSON") from exc


def load_archive(root):
    root = Path(root)
    if root.is_symlink() or root.is_junction() or not root.is_dir():
        raise ValueError("Archive root must be a nonsymlink directory")
    root = root.resolve()
    files = {}
    total = 0

    def visit(directory):
        nonlocal total
        # Bound directory entries as well as file bytes; never follow links.
        for path in directory.iterdir():
            visit.count += 1
            if visit.count > 256:
                raise ValueError("Directory entry limit exceeded")
            if path.is_symlink() or path.is_junction():
                raise ValueError("Links and junctions are not allowed")
            if path.is_dir():
                visit(path)
                continue
            name = path.relative_to(root).as_posix()
            if not safe_path(name) or not path.is_file() or path.stat().st_size > LIMITS["fileBytes"]:
                raise ValueError(f"Rejected file: {name}")
            with path.open("rb") as stream:
                data = stream.read(LIMITS["fileBytes"] + 1)
            total += len(data)
            if len(data) > LIMITS["fileBytes"] or total > LIMITS["totalBytes"] or len(files) >= LIMITS["files"]:
                raise ValueError("Archive byte/count limit exceeded")
            files[name] = data
    visit.count = 0
    visit(root)
    if not files:
        raise ValueError("Empty archive")
    records = {}
    for path, data in sorted(files.items()):
        record = strict_json(data)
        bound_value(record)
        validate_schema(record, {"type": "object"})
        records[path] = record
    return records, files


def validate(archive):
    findings = []

    def add(rule, file, field, message):
        r = next(r for r in SPEC["rules"] if r["id"] == rule)
        findings.append(dict(rule=rule, severity=r["severity"], file=file, field=field, message=message, remediation=r["remediation"]))

    m = archive.get("metadata.json")
    if not m or not text(m.get("run_id")) or not text(m.get("title")) or not timestamp(m.get("created_at")) or not isinstance(m.get("profiles"), list) or not m["profiles"]:
        add("ARC-001", "metadata.json", "$", "Missing or invalid required metadata / UTC timestamp")
    if m is not None and (not isinstance(m.get("provenance"), list) or not m["provenance"] or any(not isinstance(e, dict) or not text(e.get("actor")) or not text(e.get("action")) or not timestamp(e.get("timestamp")) for e in m["provenance"])):
        add("PRV-001", "metadata.json", "provenance", "Incomplete recorded provenance")
    refs = m.get("profiles", []) if m and isinstance(m.get("profiles"), list) else []
    seen = set()
    for path in refs:
        if not safe_path(path) or path == "metadata.json" or path not in archive or path in seen:
            add("REF-001", "metadata.json", "profiles", f"Invalid, duplicate or missing reference: {path}")
        if isinstance(path, str):
            seen.add(path)
    for file, p in sorted(archive.items()):
        if file == "metadata.json":
            continue
        if m is not None and file not in seen:
            add("REF-001", file, "$", "Orphan record is not referenced by metadata")
        if m is not None and p.get("run_id") != m.get("run_id"):
            add("ARC-002", file, "run_id", "Run identifier differs from metadata")
        x, y = p.get("coordinates"), p.get("values")
        if not isinstance(x, list) or not isinstance(y, list) or not x or not y or len(x) != len(y) or len(x) > LIMITS["samples"] or len(y) > LIMITS["samples"]:
            add("PRF-001", file, "coordinates,values", "Invalid array lengths")
        if not isinstance(x, list) or any(not numeric(v) or (i > 0 and (not numeric(x[i - 1]) or v <= x[i - 1])) for i, v in enumerate(x)):
            add("PRF-002", file, "coordinates", "Coordinates must be finite and strictly increasing")
        if not isinstance(y, list) or any(not numeric(v) for v in y):
            add("PRF-003", file, "values", "Measurements must be finite numbers")
        quantity = p.get("quantity")
        if not isinstance(quantity, str) or quantity not in SPEC["units"] or SPEC["units"][quantity] != p.get("unit") or p.get("coordinate_unit") != "1":
            add("UNT-001", file, "quantity,unit,coordinate_unit", "Unsupported quantity or unit")
    return findings


def manifest(files):
    return {"version": SPEC["version"], "algorithm": "SHA-256", "files": {p: hashlib.sha256(files[p]).hexdigest() for p in sorted(files)}}


def fingerprint(m):
    return hashlib.sha256("".join(f"{p}\t{m['files'][p]}\n" for p in sorted(m["files"])).encode()).hexdigest()


def check_manifest(m):
    if not isinstance(m, dict) or m.get("version") != SPEC["version"] or m.get("algorithm") != "SHA-256" or not isinstance(m.get("files"), dict) or len(m["files"]) > LIMITS["files"] or any(not safe_path(p) or not isinstance(h, str) or not re.fullmatch("[a-f0-9]{64}", h) for p, h in m["files"].items()):
        raise ValueError("Invalid manifest contract")


def verify(current, baseline):
    check_manifest(baseline)
    findings = []
    r = next(r for r in SPEC["rules"] if r["id"] == "INT-001")
    for file in sorted(current["files"].keys() | baseline["files"].keys()):
        status = "missing" if file not in current["files"] else "new" if file not in baseline["files"] else "mismatch" if current["files"][file] != baseline["files"][file] else ""
        if status:
            findings.append(dict(rule=r["id"], severity=r["severity"], file=file, field="sha256", message=status, remediation=r["remediation"]))
    return findings


def compare(before, after):
    changes = []
    missing = object()

    def walk(file, field, a, b):
        if a is missing or b is missing:
            changes.append(dict(file=file, field=field, before=None if a is missing else a, after=None if b is missing else b))
            return
        if a == b and type(a) is type(b):
            return
        if isinstance(a, (dict, list)) and isinstance(b, (dict, list)):
            ad = {str(i): v for i, v in enumerate(a)} if isinstance(a, list) else a
            bd = {str(i): v for i, v in enumerate(b)} if isinstance(b, list) else b
            for key in sorted(ad.keys() | bd.keys()):
                walk(file, field + "/" + key.replace("~", "~0").replace("/", "~1"), ad.get(key, missing), bd.get(key, missing))
        else:
            changes.append(dict(file=file, field=field, before=a, after=b))
    for file in sorted(before.keys() | after.keys()):
        walk(file, "$", before.get(file, missing), after.get(file, missing))
    return changes


def report(archive, current, findings):
    return dict(archive_id=archive.get("metadata.json", {}).get("run_id", "unknown"), validator_version=SPEC["validator"], rule_version=SPEC["version"], input_fingerprint=fingerprint(current), integrity="Content comparison only; not authenticity", manifest=current, findings=findings)


def csv_export(rows):
    keys = list(rows[0]) if rows else ["rule", "severity", "file", "field", "message", "remediation"]
    stream = io.StringIO(newline="")
    writer = csv.writer(stream, quoting=csv.QUOTE_ALL)
    writer.writerow(keys)
    for row in rows:
        values = []
        for key in keys:
            value = row.get(key)
            s = json.dumps(value, ensure_ascii=False, separators=(",", ":")) if isinstance(value, (dict, list)) else "" if value is None else str(value)
            values.append("'" + s if re.match(r"^\s*[=+\-@\t\r]", s) else s)
        writer.writerow(values)
    return stream.getvalue()
