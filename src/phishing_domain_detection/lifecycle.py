"""Derive a read-only hostname lifecycle report from the observation tables.

This is not a source-of-truth table. Every value is derived from
``certificates.csv`` and ``observations.csv`` and can be regenerated. Unknown
collection times stay empty; CT entry times are never presented as domain
registration, first appearance or system observation.
"""

from __future__ import annotations

import argparse
import csv
import logging
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from .cli import (
    PipelineError,
    add_common_args,
    atomic_text_writer,
    config_logging,
    raise_csv_field_limit,
    require_fields,
    resolve_input,
    resolve_path,
    run_step,
    short_repr,
)
from .hostname import normalize, registrable_domain, safe_cell
from .observations import (
    DEFAULT_CERTIFICATES,
    DEFAULT_OBSERVATIONS,
    Certificate,
    Observation,
    load_observation_tables,
    validate_collected_at,
    validate_references,
    validate_source_timestamp,
)

logger = logging.getLogger(__name__)

DEFAULT_OUTPUT = "hostname_lifecycle.csv"

LIFECYCLE_FIELDS = (
    "hostname_normalized",
    "registrable_domain",
    "ct_first_entry",
    "ct_last_entry",
    "certificate_count",
    "issuer_count",
    "system_first_observed",
    "system_last_observed",
    "observation_count",
    "collection_count",
)


@dataclass(frozen=True, slots=True)
class Lifecycle:
    """One hostname with derived CT and system observation bounds."""

    hostname_normalized: str
    registrable_domain: str
    ct_first_entry: str
    ct_last_entry: str
    certificate_count: int
    issuer_count: int
    system_first_observed: str
    system_last_observed: str
    observation_count: int
    collection_count: int


def _aware(value: datetime) -> bool:
    return value.tzinfo is not None and value.utcoffset() is not None


def _timestamp_bounds(values: list[str], field: str) -> tuple[str, str]:
    """Return source-text bounds, or two empty values when they are incomparable.

    Naive and timezone-aware source timestamps are never compared with each
    other. A mixed set stays unknown rather than implying an ordering the data
    does not establish.
    """
    parsed: list[tuple[str, datetime]] = []
    for value in values:
        if not value:
            continue
        moment = validate_source_timestamp(value, field)
        if moment is not None:
            parsed.append((value, moment))
    if not parsed:
        return "", ""
    if len({_aware(moment) for _, moment in parsed}) > 1:
        logger.warning(
            "Cannot compare mixed naive/aware %s values; leaving bounds empty",
            field,
        )
        return "", ""
    ordered = sorted(parsed, key=lambda item: item[1])
    return ordered[0][0], ordered[-1][0]


def _collected_bounds(values: list[str]) -> tuple[str, str]:
    parsed: list[tuple[str, datetime]] = []
    for value in values:
        if not value:
            continue
        moment = validate_collected_at(value)
        if moment is not None:
            parsed.append((value, moment))
    if not parsed:
        return "", ""
    ordered = sorted(parsed, key=lambda item: item[1])
    return ordered[0][0], ordered[-1][0]


def _issuer_key(certificate: Certificate) -> tuple[str, str] | None:
    if certificate.issuer_ca_id is not None:
        return "id", str(certificate.issuer_ca_id)
    if certificate.issuer_name:
        return "name", certificate.issuer_name
    return None


def build_lifecycle(
    certificates: list[Certificate], observations: list[Observation]
) -> list[Lifecycle]:
    """Aggregate observations per hostname without inventing missing times."""
    validate_references(certificates, observations)
    certificates_by_key = {
        (certificate.collection_id, certificate.certificate_id): certificate
        for certificate in certificates
    }
    grouped: dict[str, list[Observation]] = {}
    for observation in observations:
        grouped.setdefault(observation.hostname_normalized, []).append(observation)

    rows: list[Lifecycle] = []
    for hostname in sorted(grouped):
        host_rows = grouped[hostname]
        domains = {row.registrable_domain for row in host_rows}
        if len(domains) != 1:
            raise PipelineError(
                f"inconsistent registrable_domain for hostname {short_repr(hostname)}"
            )
        related = {
            (certificate.source, certificate.certificate_id): certificate
            for certificate in (
                certificates_by_key[(row.collection_id, row.certificate_id)] for row in host_rows
            )
        }
        related_certificates = list(related.values())
        ct_first, ct_last = _timestamp_bounds(
            [certificate.entry_timestamp for certificate in related_certificates],
            "entry_timestamp",
        )
        system_first, system_last = _collected_bounds(
            [certificate.collected_at for certificate in related_certificates]
        )
        issuers = {
            key
            for certificate in related_certificates
            if (key := _issuer_key(certificate)) is not None
        }
        rows.append(
            Lifecycle(
                hostname_normalized=hostname,
                registrable_domain=domains.pop(),
                ct_first_entry=ct_first,
                ct_last_entry=ct_last,
                certificate_count=len(related),
                issuer_count=len(issuers),
                system_first_observed=system_first,
                system_last_observed=system_last,
                observation_count=len(host_rows),
                collection_count=len({row.collection_id for row in host_rows}),
            )
        )
    return rows


def _parse_count(value: str, field: str, path: Path) -> int:
    try:
        count = int(value)
    except (TypeError, ValueError) as exc:
        raise PipelineError(f"{path}: bad {field} {short_repr(value)}") from exc
    if count < 0:
        raise PipelineError(f"{path}: bad {field} {short_repr(value)}")
    return count


def _validated_bounds(
    first: str, last: str, field: str, path: Path, *, collected: bool = False
) -> None:
    if collected:
        first_value = validate_collected_at(first) if first else None
        last_value = validate_collected_at(last) if last else None
    else:
        first_value = validate_source_timestamp(first, field) if first else None
        last_value = validate_source_timestamp(last, field) if last else None
    if first_value is None or last_value is None:
        if bool(first) != bool(last):
            raise PipelineError(f"{path}: incomplete {field} bounds")
        return
    if _aware(first_value) != _aware(last_value):
        raise PipelineError(f"{path}: mixed timezone basis in {field} bounds")
    if last_value < first_value:
        raise PipelineError(f"{path}: {field} end precedes start")


def validate_lifecycle(rows: list[Lifecycle], path: Path | None = None) -> None:
    seen: set[str] = set()
    where = f"{path}: " if path is not None else ""
    for row in rows:
        if normalize(row.hostname_normalized) != row.hostname_normalized:
            raise PipelineError(
                f"{where}bad hostname_normalized {short_repr(row.hostname_normalized)}"
            )
        if registrable_domain(row.hostname_normalized) != row.registrable_domain:
            raise PipelineError(
                f"{where}bad registrable_domain {short_repr(row.registrable_domain)}"
            )
        if row.hostname_normalized in seen:
            raise PipelineError(f"{where}duplicate hostname {short_repr(row.hostname_normalized)}")
        seen.add(row.hostname_normalized)
        if row.observation_count < row.certificate_count:
            raise PipelineError(
                f"{where}observation_count is smaller than certificate_count for "
                f"{short_repr(row.hostname_normalized)}"
            )
        if row.collection_count < 1:
            raise PipelineError(
                f"{where}collection_count must be at least one for "
                f"{short_repr(row.hostname_normalized)}"
            )
        if row.collection_count > row.observation_count:
            raise PipelineError(
                f"{where}collection_count is larger than observation_count for "
                f"{short_repr(row.hostname_normalized)}"
            )
        if path is not None:
            for field, value in (
                ("hostname_normalized", row.hostname_normalized),
                ("registrable_domain", row.registrable_domain),
                ("ct_first_entry", row.ct_first_entry),
                ("ct_last_entry", row.ct_last_entry),
                ("system_first_observed", row.system_first_observed),
                ("system_last_observed", row.system_last_observed),
            ):
                if safe_cell(value) != value:
                    raise PipelineError(f"{path}: unsafe {field} {short_repr(value)}")
        _validated_bounds(
            row.ct_first_entry, row.ct_last_entry, "ct_entry", path or Path("<memory>")
        )
        _validated_bounds(
            row.system_first_observed,
            row.system_last_observed,
            "collected_at",
            path or Path("<memory>"),
            collected=True,
        )


def save_lifecycle(path: Path, rows: list[Lifecycle]) -> None:
    """Write the derived report sorted by hostname."""
    validate_lifecycle(rows, path)
    with atomic_text_writer(path) as fh:
        writer = csv.writer(fh)
        writer.writerow(LIFECYCLE_FIELDS)
        for row in sorted(rows, key=lambda item: item.hostname_normalized):
            writer.writerow(
                [
                    safe_cell(row.hostname_normalized),
                    safe_cell(row.registrable_domain),
                    safe_cell(row.ct_first_entry),
                    safe_cell(row.ct_last_entry),
                    row.certificate_count,
                    row.issuer_count,
                    safe_cell(row.system_first_observed),
                    safe_cell(row.system_last_observed),
                    row.observation_count,
                    row.collection_count,
                ]
            )


def load_lifecycle(path: Path) -> list[Lifecycle]:
    """Read and validate a lifecycle report."""
    rows: list[Lifecycle] = []
    with path.open("r", newline="", encoding="utf-8", errors="replace") as fh:
        reader = csv.DictReader(fh)
        require_fields(reader.fieldnames, LIFECYCLE_FIELDS, path)
        for row in reader:
            rows.append(
                Lifecycle(
                    hostname_normalized=row["hostname_normalized"] or "",
                    registrable_domain=row["registrable_domain"] or "",
                    ct_first_entry=row["ct_first_entry"] or "",
                    ct_last_entry=row["ct_last_entry"] or "",
                    certificate_count=_parse_count(
                        row["certificate_count"] or "", "certificate_count", path
                    ),
                    issuer_count=_parse_count(row["issuer_count"] or "", "issuer_count", path),
                    system_first_observed=row["system_first_observed"] or "",
                    system_last_observed=row["system_last_observed"] or "",
                    observation_count=_parse_count(
                        row["observation_count"] or "", "observation_count", path
                    ),
                    collection_count=_parse_count(
                        row["collection_count"] or "", "collection_count", path
                    ),
                )
            )
    validate_lifecycle(rows, path)
    return rows


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    add_common_args(parser)
    parser.add_argument(
        "--certificates",
        type=Path,
        default=None,
        help=f"Certificate table (default: <data-dir>/{DEFAULT_CERTIFICATES})",
    )
    parser.add_argument(
        "--observations",
        type=Path,
        default=None,
        help=f"Observation table (default: <data-dir>/{DEFAULT_OBSERVATIONS})",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help=f"Lifecycle report (default: <data-dir>/{DEFAULT_OUTPUT})",
    )
    args = parser.parse_args(argv)
    config_logging(args.verbose)
    raise_csv_field_limit()

    def step() -> None:
        certificates_path = resolve_input(args.data_dir, DEFAULT_CERTIFICATES, args.certificates)
        observations_path = resolve_input(args.data_dir, DEFAULT_OBSERVATIONS, args.observations)
        output_path = resolve_path(args.data_dir, DEFAULT_OUTPUT, args.output)
        certificates, observation_rows = load_observation_tables(
            certificates_path, observations_path
        )
        rows = build_lifecycle(certificates, observation_rows)
        save_lifecycle(output_path, rows)
        logger.info("Wrote %d hostname lifecycle rows -> %s", len(rows), output_path)

    return run_step(step)


if __name__ == "__main__":
    raise SystemExit(main())
