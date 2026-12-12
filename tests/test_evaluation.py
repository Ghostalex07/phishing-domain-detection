"""Offline tests for the evaluation harness.

These tests use tiny synthetic fixtures. Nothing here measures detector
performance; every assertion is about schema validation, scoring semantics and
determinism.
"""

import csv
import json

import pytest

from phishing_domain_detection import evaluation
from phishing_domain_detection.cli import PipelineError

HEADER = evaluation.GROUND_TRUTH_FIELDS
PREDICTION_HEADER = ("new_domain", "matched_base", "similarity", "method", "threshold")


def _row(domain="evil.example", label="confirmed_malicious", **overrides):
    values = {
        "domain": domain,
        "label": label,
        "source": "synthetic-fixture",
        "observed_at": "2026-12-12",
        "confidence": "0.9",
        "category": "phishing",
        "related_domain": "",
        "evidence": "synthetic",
    }
    values.update(overrides)
    return [values[field] for field in HEADER]


def _write_truth(path, rows, header=HEADER):
    with path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(header)
        writer.writerows(rows)
    return path


def _write_predictions(path, domains, header=PREDICTION_HEADER):
    with path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(header)
        for domain in domains:
            writer.writerow([domain, "example", "0.9", "edit_similarity", "0.75"])
    return path


# ---------------------------------------------------------------------------
# Schema and ground-truth reader.
# ---------------------------------------------------------------------------


def test_schema_order_is_explicit():
    assert HEADER == (
        "domain",
        "label",
        "source",
        "observed_at",
        "confidence",
        "category",
        "related_domain",
        "evidence",
    )
    assert evaluation.GROUND_TRUTH_SCHEMA_VERSION == 1


def test_missing_column_is_rejected(tmp_path):
    path = _write_truth(
        tmp_path / "truth.csv",
        [["evil.example", "confirmed_malicious", "src", "", "0.9", "", "", ""]],
        header=HEADER[:-1],
    )
    with pytest.raises(PipelineError, match="missing CSV column"):
        evaluation.load_ground_truth(path)


def test_all_four_labels_load(tmp_path):
    rows = [
        _row(domain="bad.example", label=evaluation.CONFIRMED_MALICIOUS),
        _row(domain="good.example", label=evaluation.CONFIRMED_LEGITIMATE),
        _row(domain="maybe.example", label=evaluation.UNVERIFIED),
        _row(domain="todo.example", label=evaluation.UNKNOWN),
    ]
    path = _write_truth(tmp_path / "truth.csv", rows)
    loaded = evaluation.load_ground_truth(path)
    assert [row.label for row in loaded] == list(evaluation.LABELS)


def test_unknown_label_is_rejected(tmp_path):
    path = _write_truth(tmp_path / "truth.csv", [_row(label="malicious")])
    with pytest.raises(PipelineError, match="bad label"):
        evaluation.load_ground_truth(path)


def test_domain_is_normalized(tmp_path):
    rows = [
        _row(domain="EVIL.Example."),
        _row(domain="münchen.de", label=evaluation.CONFIRMED_LEGITIMATE),
    ]
    loaded = evaluation.load_ground_truth(_write_truth(tmp_path / "truth.csv", rows))
    assert [row.domain for row in loaded] == ["evil.example", "xn--mnchen-3ya.de"]


def test_invalid_domain_is_rejected(tmp_path):
    path = _write_truth(tmp_path / "truth.csv", [_row(domain="not a domain")])
    with pytest.raises(PipelineError, match="bad domain"):
        evaluation.load_ground_truth(path)


def test_duplicate_identical_rows_collapse(tmp_path):
    row = _row()
    path = _write_truth(tmp_path / "truth.csv", [row, row])
    assert len(evaluation.load_ground_truth(path)) == 1


def test_duplicate_conflicting_rows_are_rejected(tmp_path):
    rows = [
        _row(domain="evil.example", label=evaluation.CONFIRMED_MALICIOUS),
        _row(domain="evil.example", label=evaluation.CONFIRMED_LEGITIMATE),
    ]
    path = _write_truth(tmp_path / "truth.csv", rows)
    with pytest.raises(PipelineError, match="conflicting ground truth"):
        evaluation.load_ground_truth(path)


def test_empty_source_is_rejected(tmp_path):
    path = _write_truth(tmp_path / "truth.csv", [_row(source="")])
    with pytest.raises(PipelineError, match="source"):
        evaluation.load_ground_truth(path)


@pytest.mark.parametrize("confidence", ["-0.1", "1.1", "nan", "inf", "high", ""])
def test_invalid_confidence_is_rejected(tmp_path, confidence):
    path = _write_truth(tmp_path / "truth.csv", [_row(confidence=confidence)])
    with pytest.raises(PipelineError, match="confidence"):
        evaluation.load_ground_truth(path)


@pytest.mark.parametrize("confidence", ["0", "1", "0.5"])
def test_confidence_bounds_are_inclusive(tmp_path, confidence):
    path = _write_truth(tmp_path / "truth.csv", [_row(confidence=confidence)])
    assert evaluation.load_ground_truth(path)[0].confidence == float(confidence)


@pytest.mark.parametrize(
    "observed_at",
    ["2026-12-12", "2026-12-12T09:30:00", "2026-12-12T09:30:00+00:00", "2026-12-12T09:30:00Z", ""],
)
def test_valid_observation_times_load(tmp_path, observed_at):
    path = _write_truth(tmp_path / "truth.csv", [_row(observed_at=observed_at)])
    assert evaluation.load_ground_truth(path)[0].observed_at == observed_at


@pytest.mark.parametrize("observed_at", ["not-a-date", "12/12/2026", "2026-13-40"])
def test_invalid_observation_time_is_rejected(tmp_path, observed_at):
    path = _write_truth(tmp_path / "truth.csv", [_row(observed_at=observed_at)])
    with pytest.raises(PipelineError, match="observed_at"):
        evaluation.load_ground_truth(path)


def test_parse_observed_at_distinguishes_empty_from_a_date():
    assert evaluation.parse_observed_at("") is None
    parsed = evaluation.parse_observed_at("2026-12-12")
    assert parsed is not None and parsed.year == 2026


def test_related_domain_is_normalized_and_validated(tmp_path):
    loaded = evaluation.load_ground_truth(
        _write_truth(tmp_path / "truth.csv", [_row(related_domain="Brand.Example.")])
    )
    assert loaded[0].related_domain == "brand.example"

    bad = _write_truth(tmp_path / "bad.csv", [_row(related_domain="=cmd")])
    with pytest.raises(PipelineError, match="bad related_domain"):
        evaluation.load_ground_truth(bad)


@pytest.mark.parametrize("payload", ["=cmd", "+SUM(1)", "@handle", "-1+2", "bad\x00value"])
def test_unsafe_text_cells_are_rejected(tmp_path, payload):
    path = _write_truth(tmp_path / "truth.csv", [_row(evidence=payload)])
    with pytest.raises((PipelineError, csv.Error)):
        evaluation.load_ground_truth(path)


def test_formula_in_source_is_rejected(tmp_path):
    path = _write_truth(tmp_path / "truth.csv", [_row(source="=cmd|'/c calc'!A1")])
    with pytest.raises(PipelineError, match="unsafe source"):
        evaluation.load_ground_truth(path)


def test_control_character_in_evidence_is_rejected(tmp_path):
    path = _write_truth(tmp_path / "truth.csv", [_row(evidence="line\x0bbreak")])
    with pytest.raises((PipelineError, csv.Error)):
        evaluation.load_ground_truth(path)


# ---------------------------------------------------------------------------
# Predictions reader.
# ---------------------------------------------------------------------------


def test_predictions_preserve_order_and_dedupe(tmp_path):
    path = _write_predictions(
        tmp_path / "suspect_domains.csv",
        ["b.example", "A.example", "b.example", "c.example"],
    )
    assert evaluation.load_predictions(path) == ["b.example", "a.example", "c.example"]


def test_predictions_require_the_new_domain_column(tmp_path):
    path = _write_predictions(tmp_path / "suspect_domains.csv", [], header=("matched_base",))
    with pytest.raises(PipelineError, match="missing CSV column"):
        evaluation.load_predictions(path)


@pytest.mark.parametrize("payload", ["not a domain", "=cmd", "bad\x00value", "a b"])
def test_predictions_reject_an_invalid_domain(tmp_path, payload):
    path = _write_predictions(tmp_path / "suspect_domains.csv", [payload])
    with pytest.raises((PipelineError, csv.Error)):
        evaluation.load_predictions(path)


# ---------------------------------------------------------------------------
# evaluate().
# ---------------------------------------------------------------------------


def _truth(rows):
    return [
        evaluation.GroundTruth(
            domain=domain,
            label=label,
            source="synthetic",
            observed_at="2026-12-12",
            confidence=0.9,
            category="",
            related_domain="",
            evidence="",
        )
        for domain, label in rows
    ]


def test_perfect_predictions():
    truth = _truth(
        [
            ("evil.example", evaluation.CONFIRMED_MALICIOUS),
            ("good.example", evaluation.CONFIRMED_LEGITIMATE),
        ]
    )
    result = evaluation.evaluate(["evil.example"], truth)
    assert (result.true_positive, result.false_positive) == (1, 0)
    assert (result.false_negative, result.true_negative) == (0, 1)
    assert result.precision == 1.0
    assert result.recall == 1.0
    assert result.f1 == 1.0
    assert result.false_positive_rate == 0.0
    assert result.false_negative_rate == 0.0
    assert result.ignored == 0
    assert result.unlabeled_predictions == 0
    assert result.warnings == ()


def test_partial_predictions_and_rates():
    truth = _truth(
        [
            ("evil1.example", evaluation.CONFIRMED_MALICIOUS),
            ("evil2.example", evaluation.CONFIRMED_MALICIOUS),
            ("good1.example", evaluation.CONFIRMED_LEGITIMATE),
            ("good2.example", evaluation.CONFIRMED_LEGITIMATE),
        ]
    )
    # Predict one malicious (TP), one legitimate (FP), miss one malicious (FN),
    # leave one legitimate alone (TN), and add an unlabelled prediction.
    result = evaluation.evaluate(["evil1.example", "good1.example", "unlabeled.example"], truth)
    assert result.true_positive == 1
    assert result.false_positive == 1
    assert result.false_negative == 1
    assert result.true_negative == 1
    assert result.precision == pytest.approx(0.5)
    assert result.recall == pytest.approx(0.5)
    assert result.f1 == pytest.approx(0.5)
    assert result.false_positive_rate == pytest.approx(0.5)
    assert result.false_negative_rate == pytest.approx(0.5)
    assert result.confirmed_malicious == 2
    assert result.confirmed_legitimate == 2
    assert result.unlabeled_predictions == 1
    assert any("no confirmed label" in warning for warning in result.warnings)


def test_unverified_and_unknown_are_excluded(tmp_path):
    rows = [
        _row(domain="bad.example", label=evaluation.CONFIRMED_MALICIOUS),
        _row(domain="maybe.example", label=evaluation.UNVERIFIED),
        _row(domain="todo.example", label=evaluation.UNKNOWN),
    ]
    truth = evaluation.load_ground_truth(_write_truth(tmp_path / "truth.csv", rows))
    result = evaluation.evaluate(["bad.example", "maybe.example", "todo.example"], truth)
    assert result.true_positive == 1
    assert result.false_positive == 0
    assert result.ignored == 2
    assert result.confirmed_malicious == 1
    assert result.confirmed_legitimate == 0
    assert any("unverified/unknown" in warning for warning in result.warnings)


def test_no_positives_leaves_recall_and_f1_undefined():
    truth = _truth([("good.example", evaluation.CONFIRMED_LEGITIMATE)])
    result = evaluation.evaluate([], truth)
    assert result.precision is None
    assert result.recall is None
    assert result.f1 is None
    assert result.false_positive_rate == 0.0
    assert result.false_negative_rate is None
    assert any("no confirmed_malicious" in warning for warning in result.warnings)


def test_no_negatives_leaves_false_positive_rate_undefined():
    truth = _truth([("evil.example", evaluation.CONFIRMED_MALICIOUS)])
    result = evaluation.evaluate([], truth)
    assert result.precision is None
    assert result.recall == 0.0
    assert result.f1 is None
    assert result.false_positive_rate is None
    assert result.false_negative_rate == 1.0
    assert any("no confirmed_legitimate" in warning for warning in result.warnings)


def test_empty_ground_truth_scores_nothing():
    result = evaluation.evaluate(["a.example"], [])
    assert (result.true_positive, result.false_positive) == (0, 0)
    assert (result.false_negative, result.true_negative) == (0, 0)
    assert result.precision is None
    assert result.recall is None
    assert result.f1 is None
    assert result.unlabeled_predictions == 1


def test_limitations_are_always_present():
    result = evaluation.evaluate([], [])
    assert result.limitations == evaluation.LIMITATIONS
    assert any("offline harness" in limitation for limitation in result.limitations)


# ---------------------------------------------------------------------------
# precision_at_k().
# ---------------------------------------------------------------------------


def _ranked_truth():
    return _truth(
        [
            ("a.example", evaluation.CONFIRMED_MALICIOUS),
            ("b.example", evaluation.CONFIRMED_MALICIOUS),
            ("c.example", evaluation.CONFIRMED_LEGITIMATE),
            ("d.example", evaluation.UNVERIFIED),
        ]
    )


def test_precision_at_k_over_the_ranked_list():
    truth = _ranked_truth()
    predictions = ["a.example", "c.example", "b.example", "d.example"]
    assert evaluation.precision_at_k(predictions, truth, 1) == 1.0
    assert evaluation.precision_at_k(predictions, truth, 2) == pytest.approx(0.5)
    assert evaluation.precision_at_k(predictions, truth, 3) == pytest.approx(2 / 3)
    # d.example is unverified, so it is excluded from the denominator.
    assert evaluation.precision_at_k(predictions, truth, 4) == pytest.approx(2 / 3)


def test_precision_at_k_excludes_unlabelled_predictions():
    truth = _ranked_truth()
    predictions = ["unlabeled.example", "a.example"]
    assert evaluation.precision_at_k(predictions, truth, 1) is None
    assert evaluation.precision_at_k(predictions, truth, 2) == 1.0


@pytest.mark.parametrize("k", [0, -1])
def test_precision_at_k_requires_a_positive_k(k):
    with pytest.raises(PipelineError, match="positive integer"):
        evaluation.precision_at_k(["a.example"], _ranked_truth(), k)


# ---------------------------------------------------------------------------
# Determinism and CLI.
# ---------------------------------------------------------------------------


def test_evaluate_is_deterministic():
    truth = _ranked_truth()
    first = evaluation.evaluate(["a.example", "c.example"], truth)
    second = evaluation.evaluate(["a.example", "c.example"], truth)
    assert first == second


def _cli_fixtures(tmp_path):
    truth = [
        _row(domain="evil.example", label=evaluation.CONFIRMED_MALICIOUS),
        _row(domain="good.example", label=evaluation.CONFIRMED_LEGITIMATE),
    ]
    truth_path = _write_truth(tmp_path / "truth.csv", truth)
    predictions_path = _write_predictions(tmp_path / "suspect_domains.csv", ["evil.example"])
    return truth_path, predictions_path


def test_cli_human_summary(tmp_path, capsys):
    truth_path, predictions_path = _cli_fixtures(tmp_path)
    code = evaluation.main(
        ["--truth", str(truth_path), "--predictions", str(predictions_path), "--k", "1"]
    )
    assert code == 0
    out = capsys.readouterr().out
    assert "Precision: 1.0000" in out
    assert "Precision@1" in out
    assert "not a measure of real-world efficacy" in out


def test_cli_json_is_deterministic(tmp_path, capsys):
    truth_path, predictions_path = _cli_fixtures(tmp_path)
    args = ["--truth", str(truth_path), "--predictions", str(predictions_path), "--json"]
    assert evaluation.main(args) == 0
    first = capsys.readouterr().out
    assert evaluation.main(args) == 0
    second = capsys.readouterr().out
    assert first == second

    payload = json.loads(first)
    assert payload["schema_version"] == 1
    assert payload["counts"]["true_positive"] == 1
    assert payload["counts"]["true_negative"] == 1
    assert payload["metrics"]["precision"] == 1.0
    assert payload["precision_at_k"] is None


def test_cli_missing_file_is_one_error_line(tmp_path, capsys):
    truth_path, _predictions_path = _cli_fixtures(tmp_path)
    code = evaluation.main(
        ["--truth", str(truth_path), "--predictions", str(tmp_path / "missing.csv")]
    )
    assert code == 1
    err = capsys.readouterr().err
    assert "input file not found" in err
    assert "Traceback" not in err


def test_cli_rejects_a_non_positive_k(tmp_path, capsys):
    truth_path, predictions_path = _cli_fixtures(tmp_path)
    code = evaluation.main(
        ["--truth", str(truth_path), "--predictions", str(predictions_path), "--k", "0"]
    )
    assert code == 1
    assert "--k must be a positive integer" in capsys.readouterr().err
