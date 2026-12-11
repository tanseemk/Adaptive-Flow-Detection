import copy
import json
import shutil
import uuid
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator, FormatChecker

from profile_archive.cli import main
from profile_archive.engine import CONTRACTS, SCHEMA, bound_value, check_manifest, compare, csv_export, fingerprint, load_archive, manifest, safe_path, timestamp, validate, verify

ROOT = Path(__file__).resolve().parents[1]
SAMPLE, BYTES = load_archive(ROOT / "fixtures" / "RUN-SYN-204")
CASES = json.loads((CONTRACTS / "conformance.json").read_text())["cases"]


@pytest.fixture
def tmp_path():
    path = ROOT / "tests" / (".scratch-" + uuid.uuid4().hex)
    path.mkdir()
    try:
        yield path
    finally:
        shutil.rmtree(path)


@pytest.mark.parametrize("case", CASES, ids=lambda c: c["name"])
def test_shared_conformance(case):
    archive = copy.deepcopy(SAMPLE)
    for path, patch in case["changes"].items():
        archive[path].update(patch)
    for path in case.get("remove", []):
        del archive[path]
    assert sorted({f["rule"] for f in validate(archive)}) == sorted(case["expected"])


def test_fixture_schema_and_fingerprint():
    validator = Draft202012Validator(SCHEMA, format_checker=FormatChecker())
    for value in SAMPLE.values():
        validator.validate(value)
    shared = json.loads((CONTRACTS / "hash-fixture.json").read_text())
    assert manifest(BYTES) == shared["manifest"]
    assert fingerprint(manifest(BYTES)) == shared["fingerprint"]


def test_hash_missing_new_and_mismatch():
    changed = dict(BYTES)
    del changed["profiles/ion-temperature.json"]
    changed["new.json"] = b"{}"
    changed["metadata.json"] = b"{}"
    assert sorted(f["message"] for f in verify(manifest(changed), manifest(BYTES))) == ["mismatch", "missing", "new"]


def test_numeric_and_comparison():
    changed = copy.deepcopy(SAMPLE)
    changed["profiles/electron-temperature.json"]["values"][0] = True
    assert any(f["rule"] == "PRF-003" for f in validate(changed))
    assert compare(SAMPLE, changed)[0]["field"] == "$/values/0"
    assert not timestamp("2026-02-30T00:00:00Z")
    assert "'  =cmd" in csv_export([{"value": "  =cmd"}])


@pytest.mark.parametrize("path", ["../x.json", "/x.json", "C:/x.json", "a\\x.json", "a/../x.json"])
def test_paths(path):
    assert not safe_path(path)


def test_bounded_input_and_encoding(tmp_path):
    root = tmp_path / "archive"
    root.mkdir()
    file = root / "metadata.json"
    file.write_bytes(b"\xff")
    with pytest.raises(ValueError):
        load_archive(root)
    file.write_bytes(b"x" * (1048576 + 1))
    with pytest.raises(ValueError):
        load_archive(root)
    file.write_bytes(b"[]")
    with pytest.raises(Exception):
        load_archive(root)
    with pytest.raises(ValueError):
        check_manifest({"version": "1.0.0", "algorithm": "SHA-256", "files": {"../x.json": "a" * 64}})
    value = {}
    for _ in range(34):
        value = {"v": value}
    with pytest.raises(ValueError):
        bound_value(value)


def test_symlink_rejected(tmp_path):
    root = tmp_path / "archive"
    root.mkdir()
    try:
        (root / "metadata.json").symlink_to(ROOT / "fixtures" / "RUN-SYN-204" / "metadata.json")
    except OSError:
        pytest.skip("Windows symlink privilege unavailable")
    with pytest.raises(ValueError, match="Links"):
        load_archive(root)


def test_cli_roundtrip_and_no_overwrite(tmp_path, capsys):
    root = ROOT / "fixtures" / "RUN-SYN-204"
    baseline = tmp_path / "baseline.json"
    assert main(["manifest", str(root), "--output", str(baseline)]) == 0
    assert main(["verify", str(root), str(baseline)]) == 0
    assert json.loads(capsys.readouterr().out)["findings"] == []
    assert main(["manifest", str(root), "--output", str(baseline)]) == 2
    assert main(["validate", str(root), "--format", "csv"]) == 0
    assert "input_fingerprint" in capsys.readouterr().out
    modified = tmp_path / "modified"
    shutil.copytree(root, modified)
    (modified / "profiles" / "ion-temperature.json").unlink()
    assert main(["verify", str(modified), str(baseline)]) == 1
    output = json.loads(capsys.readouterr().out)
    assert any(f["rule"] == "INT-001" and f["message"] == "missing" for f in output["findings"])
