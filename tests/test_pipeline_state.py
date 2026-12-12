"""Tests for the non-destructive pipeline run-state manifest (M5 Option A)."""

import hashlib
import inspect
import json

import pytest

from phishing_domain_detection import extract_domains, pipeline, similarity
from phishing_domain_detection.cli import PipelineError

RECORDS = [
    {"id": 1, "name_value": "absbook.com\nabsbook.net\ncasebook.com"},
    {"id": 2, "name_value": "bank.com.au\nshop.com.au"},
    {"id": 3, "name_value": "www.tiffany.com"},
]

EXPECTED_KEYS = {
    "schema_version",
    "input_sha256",
    "pair_threshold",
    "detect_threshold",
    "collected_at",
    "status",
    "steps",
}

#: Files written by steps 3-6. A failed step 3 must leave any previous copy of
#: these untouched: the manifest marks staleness, it never deletes evidence.
DOWNSTREAM = ("similar_pairs.csv", "clusters.txt", "base_domains.csv", "suspect_domains.csv")


def _data_dir(root):
    root.mkdir(parents=True, exist_ok=True)
    (root / extract_domains.DEFAULT_INPUT).write_text(json.dumps(RECORDS), encoding="utf-8")
    return root


def _load_state(data_dir):
    return json.loads((data_dir / pipeline.DEFAULT_STATE).read_text(encoding="utf-8"))


def test_successful_run_marks_every_step_and_hashes_outputs(tmp_path):
    data_dir = _data_dir(tmp_path)
    pipeline.run_pipeline(data_dir)

    state = _load_state(data_dir)
    assert set(state) == EXPECTED_KEYS
    assert state["schema_version"] == pipeline.STATE_SCHEMA_VERSION
    assert state["status"] == "complete"
    assert state["collected_at"] == ""
    assert (
        state["input_sha256"]
        == hashlib.sha256((data_dir / extract_domains.DEFAULT_INPUT).read_bytes()).hexdigest()
    )

    assert [record["step"] for record in state["steps"]] == [1, 2, 3, 4, 5, 6]
    assert [record["status"] for record in state["steps"]] == ["ok"] * 6
    for record in state["steps"]:
        assert record["outputs"], f"step {record['step']} has no hashed output"
        for entry in record["outputs"]:
            path = data_dir / entry["filename"]
            assert path.is_file()
            assert hashlib.sha256(path.read_bytes()).hexdigest() == entry["sha256"]


def test_pipeline_writes_a_running_manifest_before_the_first_step(tmp_path, monkeypatch):
    data_dir = _data_dir(tmp_path)
    seen = {}
    original = extract_domains.load_records_from_bytes

    def spy(raw, path):
        seen.update(_load_state(data_dir))
        return original(raw, path)

    monkeypatch.setattr(extract_domains, "load_records_from_bytes", spy)
    pipeline.run_pipeline(data_dir)

    assert seen["status"] == "running"
    assert [record["status"] for record in seen["steps"]] == ["pending"] * 6


def test_failure_marks_the_step_and_keeps_downstream_files(tmp_path, monkeypatch):
    data_dir = _data_dir(tmp_path)
    stale = {}
    for name in DOWNSTREAM:
        path = data_dir / name
        path.write_text("STALE\n", encoding="utf-8")
        stale[name] = path.read_bytes()

    def explode(names, threshold):
        raise PipelineError("injected similarity failure")

    monkeypatch.setattr(similarity, "find_similar_pairs", explode)
    with pytest.raises(PipelineError, match="injected similarity failure"):
        pipeline.run_pipeline(data_dir)

    state = _load_state(data_dir)
    assert state["status"] == "failed"
    statuses = {record["step"]: record["status"] for record in state["steps"]}
    assert statuses == {1: "ok", 2: "ok", 3: "failed", 4: "pending", 5: "pending", 6: "pending"}
    assert state["steps"][0]["outputs"], "completed steps keep their output hashes"
    assert state["steps"][1]["outputs"], "completed steps keep their output hashes"
    assert state["steps"][2]["outputs"] == []

    for name, content in stale.items():
        assert (data_dir / name).read_bytes() == content, f"{name} was deleted or rewritten"


def test_manifest_is_byte_identical_for_identical_runs(tmp_path):
    first = _data_dir(tmp_path / "first")
    second = _data_dir(tmp_path / "second")
    pipeline.run_pipeline(first)
    pipeline.run_pipeline(second)

    left = (first / pipeline.DEFAULT_STATE).read_bytes()
    right = (second / pipeline.DEFAULT_STATE).read_bytes()
    assert left == right
    assert str(tmp_path).encode() not in left, "manifest must not contain absolute paths"
    assert "generated_at" not in json.loads(left)


def test_manifest_does_not_read_the_wall_clock_or_file_mtime():
    source = inspect.getsource(pipeline)
    assert "datetime" not in source
    assert "st_mtime" not in source
    assert "getmtime" not in source
