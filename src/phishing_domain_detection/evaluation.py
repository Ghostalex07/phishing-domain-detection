"""Offline, reproducible evaluation of detector output against labelled domains.

This module is a *harness*, not a detector stage. It reads a versioned
ground-truth CSV and the existing ``suspect_domains.csv`` report and reports
confusion-matrix counts and rates.

Guardrails that the rest of the project depends on:

* Only the explicit labels :data:`CONFIRMED_MALICIOUS` and
  :data:`CONFIRMED_LEGITIMATE` are scored. :data:`UNVERIFIED` and
  :data:`UNKNOWN` rows are counted and excluded; they are never coerced into a
  binary class.
* A prediction that has no confirmed ground-truth label is *unlabelled*, not
  benign. It is excluded from the confusion matrix instead of being counted as a
  false positive.
* The numbers are counts over a labelled list. They are not calibrated
  probabilities and say nothing about real-world detection efficacy. The
  synthetic tests in ``tests/test_evaluation.py`` assert behaviour, not detector
  performance.

Ground-truth schema (version 1, field order is the contract):

``domain,label,source,observed_at,confidence,category,related_domain,evidence``

All cells are treated as untrusted input: domains pass through
:func:`hostname.normalize`, text fields must already be inert for a CSV reader
(no control characters, no spreadsheet formula prefix) and must not be rewritten
by :func:`hostname.safe_cell`.
"""

from __future__ import annotations

import argparse
import csv
import json
import logging
import math
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from .cli import (
    PipelineError,
    config_logging,
    raise_csv_field_limit,
    require_fields,
    run_step,
    short_repr,
)
from .hostname import normalize, safe_cell

logger = logging.getLogger(__name__)

#: Bump only when the ground-truth layout changes in a backward-incompatible way.
GROUND_TRUTH_SCHEMA_VERSION = 1

GROUND_TRUTH_FIELDS = (
    "domain",
    "label",
    "source",
    "observed_at",
    "confidence",
    "category",
    "related_domain",
    "evidence",
)

CONFIRMED_MALICIOUS = "confirmed_malicious"
CONFIRMED_LEGITIMATE = "confirmed_legitimate"
UNVERIFIED = "unverified"
UNKNOWN = "unknown"

LABELS = (CONFIRMED_MALICIOUS, CONFIRMED_LEGITIMATE, UNVERIFIED, UNKNOWN)
CONFIRMED_LABELS = frozenset({CONFIRMED_MALICIOUS, CONFIRMED_LEGITIMATE})

#: Static caveats attached to every result. They are deliberately not tuned by
#: the data, so a reviewer can rely on them being present.
LIMITATIONS = (
    "Scores use only confirmed_malicious and confirmed_legitimate rows; "
    "unverified and unknown labels are never coerced into a class.",
    "This is an offline harness over a labelled list. It does not measure "
    "real-world detection efficacy or precision.",
    "A prediction absent from the ground truth is unlabelled, not benign, and "
    "is excluded rather than counted as a false positive.",
    "Counts and rates are not calibrated probabilities.",
)


@dataclass(frozen=True, slots=True)
class GroundTruth:
    """One labelled domain row.

    ``observed_at`` is kept as the original ISO 8601 text so provenance is not
    lost; it is parsed only for validation. ``related_domain`` is empty when the
    source row omitted it.
    """

    domain: str
    label: str
    source: str
    observed_at: str
    confidence: float
    category: str
    related_domain: str
    evidence: str


@dataclass(frozen=True, slots=True)
class EvaluationResult:
    """Confusion-matrix counts and rates over the confirmed labels.

    ``precision``, ``recall``, ``f1``, ``false_positive_rate`` and
    ``false_negative_rate`` are ``None`` when their denominator is zero; they are
    never invented as ``0.0``. ``tp``/``fp``/``fn``/``tn`` are the standard
    true/false-positive and true/false-negative counts.
    """

    true_positive: int
    false_positive: int
    false_negative: int
    true_negative: int
    precision: float | None
    recall: float | None
    f1: float | None
    false_positive_rate: float | None
    false_negative_rate: float | None
    confirmed_malicious: int
    confirmed_legitimate: int
    ignored: int
    predictions: int
    unlabeled_predictions: int
    warnings: tuple[str, ...]
    limitations: tuple[str, ...] = LIMITATIONS


def _where(path: Path | None) -> str:
    return f"{path}: " if path is not None else ""


def _cell(row: Mapping[str, str | None], field: str, path: Path) -> str:
    value = row.get(field)
    if value is None:
        raise PipelineError(f"{path}: missing value for column {field}")
    return value


def _check_text(value: str, field: str, path: Path, *, allow_empty: bool = False) -> str:
    """Validate an untrusted text cell and confirm it needs no sanitising."""
    if not isinstance(value, str):
        raise PipelineError(f"{path}: bad {field}: expected a string")
    if not allow_empty and not value:
        raise PipelineError(f"{path}: bad {field}: value is empty")
    if safe_cell(value) != value:
        raise PipelineError(f"{path}: unsafe {field} {short_repr(value)}")
    return value


def _normalize_domain(value: str, field: str, path: Path) -> str:
    domain = normalize(value)
    if domain is None:
        raise PipelineError(f"{path}: bad {field} {short_repr(value)}")
    return domain


def parse_observed_at(
    value: str, *, field: str = "observed_at", path: Path | None = None
) -> datetime | None:
    """Parse a ground-truth observation time.

    Accepts an ISO 8601 date (``2026-12-12``) or date-time with an optional
    timezone (``2026-12-12T09:30:00+00:00``). A trailing ``Z`` is treated as
    UTC. A naive value is accepted and means the timezone was not recorded; this
    function never compares timestamps across different timezone bases. An empty
    value means "unknown" and returns ``None``.
    """
    where = _where(path)
    if value == "":
        return None
    text = value[:-1] + "+00:00" if value.endswith(("Z", "z")) else value
    try:
        return datetime.fromisoformat(text)
    except ValueError as exc:
        raise PipelineError(f"{where}bad {field} {short_repr(value)}") from exc


def _parse_confidence(value: str, path: Path) -> float:
    try:
        confidence = float(value)
    except (TypeError, ValueError) as exc:
        raise PipelineError(f"{path}: bad confidence {short_repr(value)}") from exc
    if not math.isfinite(confidence) or not 0.0 <= confidence <= 1.0:
        raise PipelineError(f"{path}: confidence must be between 0 and 1, got {short_repr(value)}")
    return confidence


def load_ground_truth(path: Path) -> list[GroundTruth]:
    """Read and strictly validate a ground-truth CSV.

    Rows are returned in first-seen order. An exact duplicate is collapsed; a
    duplicate domain whose fields differ is a conflict and raises
    :class:`PipelineError`, because silently keeping one of two contradictory
    labels would corrupt every metric downstream.

    Raises:
        PipelineError: on a missing column, an unknown label, an invalid domain
            or confidence, a malformed timestamp, or an unsafe text cell.
    """
    by_domain: dict[str, GroundTruth] = {}
    with path.open("r", newline="", encoding="utf-8", errors="replace") as fh:
        reader = csv.DictReader(fh)
        require_fields(reader.fieldnames, GROUND_TRUTH_FIELDS, path)
        for row in reader:
            domain = _normalize_domain(_cell(row, "domain", path), "domain", path)

            label = _cell(row, "label", path)
            if label not in LABELS:
                raise PipelineError(f"{path}: bad label {short_repr(label)}")

            source = _check_text(_cell(row, "source", path), "source", path)

            observed_at = _check_text(
                _cell(row, "observed_at", path), "observed_at", path, allow_empty=True
            )
            parse_observed_at(observed_at, path=path)

            confidence = _parse_confidence(_cell(row, "confidence", path), path)

            category = _check_text(_cell(row, "category", path), "category", path, allow_empty=True)

            raw_related = _cell(row, "related_domain", path)
            related_domain = (
                "" if raw_related == "" else _normalize_domain(raw_related, "related_domain", path)
            )

            evidence = _check_text(_cell(row, "evidence", path), "evidence", path, allow_empty=True)

            record = GroundTruth(
                domain=domain,
                label=label,
                source=source,
                observed_at=observed_at,
                confidence=confidence,
                category=category,
                related_domain=related_domain,
                evidence=evidence,
            )
            existing = by_domain.get(domain)
            if existing is not None:
                if existing != record:
                    raise PipelineError(
                        f"{path}: conflicting ground truth for {short_repr(domain)}"
                    )
                continue
            by_domain[domain] = record
    return list(by_domain.values())


def load_predictions(path: Path) -> list[str]:
    """Read the ``new_domain`` column of a ``suspect_domains.csv`` report.

    Predictions are returned in file order with duplicates removed
    deterministically (the first occurrence wins). The order is the ranked list
    used by :func:`precision_at_k`; it is *not* a confidence ranking produced by
    the detector.

    Raises:
        PipelineError: if the header is missing ``new_domain`` or a cell is not a
            valid hostname (an empty cell, a formula prefix or a control
            character is rejected rather than skipped).
    """
    predictions: list[str] = []
    seen: set[str] = set()
    with path.open("r", newline="", encoding="utf-8", errors="replace") as fh:
        reader = csv.DictReader(fh)
        require_fields(reader.fieldnames, ("new_domain",), path)
        for row in reader:
            raw = _cell(row, "new_domain", path)
            domain = _normalize_domain(raw, "new_domain", path)
            if domain in seen:
                continue
            seen.add(domain)
            predictions.append(domain)
    return predictions


def _rate(numerator: int, denominator: int) -> float | None:
    return None if denominator == 0 else numerator / denominator


def evaluate(predictions: Sequence[str], ground_truth: Sequence[GroundTruth]) -> EvaluationResult:
    """Score predictions against confirmed ground-truth labels only.

    ``predictions`` is the normalized prediction list (order is irrelevant here;
    order matters only for :func:`precision_at_k`). Only rows labelled
    :data:`CONFIRMED_MALICIOUS` or :data:`CONFIRMED_LEGITIMATE` enter the
    confusion matrix. Undefined rates are returned as ``None``.
    """
    predicted = set(predictions)
    confirmed_domains: set[str] = set()

    true_positive = false_positive = false_negative = true_negative = 0
    confirmed_malicious = confirmed_legitimate = ignored = 0

    for row in ground_truth:
        if row.label == CONFIRMED_MALICIOUS:
            confirmed_malicious += 1
            confirmed_domains.add(row.domain)
            if row.domain in predicted:
                true_positive += 1
            else:
                false_negative += 1
        elif row.label == CONFIRMED_LEGITIMATE:
            confirmed_legitimate += 1
            confirmed_domains.add(row.domain)
            if row.domain in predicted:
                false_positive += 1
            else:
                true_negative += 1
        else:
            ignored += 1

    unlabeled_predictions = sum(1 for domain in predicted if domain not in confirmed_domains)

    precision = _rate(true_positive, true_positive + false_positive)
    recall = _rate(true_positive, true_positive + false_negative)
    if precision is None or recall is None or precision + recall == 0:
        f1: float | None = None
    else:
        f1 = 2 * precision * recall / (precision + recall)
    false_positive_rate = _rate(false_positive, false_positive + true_negative)
    false_negative_rate = _rate(false_negative, false_negative + true_positive)

    warnings: list[str] = []
    if confirmed_malicious == 0:
        warnings.append(
            "no confirmed_malicious rows: recall, false-negative rate and F1 are undefined"
        )
    if confirmed_legitimate == 0:
        warnings.append("no confirmed_legitimate rows: false-positive rate is undefined")
    if ignored:
        warnings.append(
            f"{ignored} ground-truth row(s) are unverified/unknown and were excluded from scoring"
        )
    if unlabeled_predictions:
        warnings.append(
            f"{unlabeled_predictions} prediction(s) have no confirmed label and were "
            "excluded rather than treated as benign"
        )

    return EvaluationResult(
        true_positive=true_positive,
        false_positive=false_positive,
        false_negative=false_negative,
        true_negative=true_negative,
        precision=precision,
        recall=recall,
        f1=f1,
        false_positive_rate=false_positive_rate,
        false_negative_rate=false_negative_rate,
        confirmed_malicious=confirmed_malicious,
        confirmed_legitimate=confirmed_legitimate,
        ignored=ignored,
        predictions=len(predicted),
        unlabeled_predictions=unlabeled_predictions,
        warnings=tuple(warnings),
    )


def precision_at_k(
    predictions: Sequence[str], ground_truth: Sequence[GroundTruth], k: int
) -> float | None:
    """Precision of the first ``k`` predicted domains among confirmed labels.

    This measures the ranked prediction list (file order of
    ``suspect_domains.csv``), not a detector confidence score. Only predictions
    that resolve to a *confirmed* label are counted, so an unlabelled or
    ``unverified``/``unknown`` prediction is excluded rather than assumed benign.
    The result is ``None`` when the first ``k`` predictions contain no confirmed
    label.

    Raises:
        PipelineError: if ``k`` is not a positive integer.
    """
    if isinstance(k, bool) or not isinstance(k, int) or k <= 0:
        raise PipelineError(f"k must be a positive integer, got {short_repr(k)}")

    confirmed_label = {
        row.domain: row.label for row in ground_truth if row.label in CONFIRMED_LABELS
    }
    considered = 0
    hits = 0
    for domain in predictions[:k]:
        label = confirmed_label.get(domain)
        if label is None:
            continue
        considered += 1
        if label == CONFIRMED_MALICIOUS:
            hits += 1
    return None if considered == 0 else hits / considered


def _rounded(value: float | None) -> float | None:
    return None if value is None else round(value, 6)


def _payload(result: EvaluationResult, k: int | None, at_k: float | None) -> dict[str, object]:
    """Build the deterministic JSON document emitted by ``--json``."""
    return {
        "schema_version": GROUND_TRUTH_SCHEMA_VERSION,
        "counts": {
            "true_positive": result.true_positive,
            "false_positive": result.false_positive,
            "false_negative": result.false_negative,
            "true_negative": result.true_negative,
            "confirmed_malicious": result.confirmed_malicious,
            "confirmed_legitimate": result.confirmed_legitimate,
            "ignored": result.ignored,
            "predictions": result.predictions,
            "unlabeled_predictions": result.unlabeled_predictions,
        },
        "metrics": {
            "precision": _rounded(result.precision),
            "recall": _rounded(result.recall),
            "f1": _rounded(result.f1),
            "false_positive_rate": _rounded(result.false_positive_rate),
            "false_negative_rate": _rounded(result.false_negative_rate),
        },
        "precision_at_k": None if k is None else {"k": k, "value": _rounded(at_k)},
        "warnings": list(result.warnings),
        "limitations": list(result.limitations),
    }


def _fmt(value: float | None) -> str:
    return "undefined" if value is None else f"{value:.4f}"


def _print_summary(result: EvaluationResult, k: int | None, at_k: float | None) -> None:
    print("Offline evaluation over confirmed labels only; not a measure of real-world efficacy.")
    print()
    print(
        f"Predictions evaluated: {result.predictions} (unlabeled: {result.unlabeled_predictions})"
    )
    print(
        f"Confirmed malicious: {result.confirmed_malicious} "
        f"(TP={result.true_positive}, FN={result.false_negative})"
    )
    print(
        f"Confirmed legitimate: {result.confirmed_legitimate} "
        f"(FP={result.false_positive}, TN={result.true_negative})"
    )
    print(f"Ignored (unverified/unknown): {result.ignored}")
    print()
    print(f"Precision: {_fmt(result.precision)}")
    print(f"Recall: {_fmt(result.recall)}")
    print(f"F1: {_fmt(result.f1)}")
    print(f"False positive rate: {_fmt(result.false_positive_rate)}")
    print(f"False negative rate: {_fmt(result.false_negative_rate)}")
    if k is not None:
        print(f"Precision@{k} (ranked prediction list): {_fmt(at_k)}")
    if result.warnings:
        print()
        print("Warnings:")
        for warning in result.warnings:
            print(f"  - {warning}")
    print()
    print("Limitations:")
    for limitation in result.limitations:
        print(f"  - {limitation}")


def _require_file(path: Path, flag: str) -> None:
    if not path.is_file():
        raise PipelineError(f"input file not found: {path} (pass {flag})")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--truth",
        type=Path,
        required=True,
        help="Ground-truth CSV with the versioned label schema",
    )
    parser.add_argument(
        "--predictions",
        type=Path,
        required=True,
        help="suspect_domains.csv produced by phishing-detect",
    )
    parser.add_argument(
        "--k",
        type=int,
        default=None,
        help="Also report precision@k over the ranked prediction list",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit a deterministic JSON summary instead of a human report",
    )
    args = parser.parse_args(argv)
    config_logging()
    raise_csv_field_limit()

    def step() -> None:
        _require_file(args.truth, "--truth")
        _require_file(args.predictions, "--predictions")
        if args.k is not None and args.k <= 0:
            raise PipelineError(f"--k must be a positive integer, got {args.k}")
        ground_truth = load_ground_truth(args.truth)
        predictions = load_predictions(args.predictions)
        result = evaluate(predictions, ground_truth)
        at_k = precision_at_k(predictions, ground_truth, args.k) if args.k is not None else None
        if args.json:
            print(json.dumps(_payload(result, args.k, at_k), indent=2, sort_keys=True))
        else:
            _print_summary(result, args.k, at_k)

    return run_step(step)


if __name__ == "__main__":
    raise SystemExit(main())
