"""Pick a representative base domain for every cluster of similar names."""

from __future__ import annotations

import argparse
import csv
import logging
from dataclasses import dataclass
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
from .clustering import parse_clusters
from .hostname import normalize_label, safe_cell
from .preprocess import load_counts

logger = logging.getLogger(__name__)

DEFAULT_CLUSTERS = "clusters.txt"
DEFAULT_DOMAINS = "domains_clean.csv"
DEFAULT_OUTPUT = "base_domains.csv"
CSV_FIELDS = (
    "cluster_id",
    "base_domain",
    "members",
    "cluster_size",
    "selection_reason",
    "reference_status",
)

# Every automatically selected representative is a candidate reference, never a
# verified brand domain. The cluster's shortest member is a heuristic, not
# evidence of legitimacy, and a CT dump can contain only lookalikes.
CANDIDATE_REFERENCE = "candidate"


@dataclass(frozen=True, slots=True)
class BaseDomain:
    """A cluster representative plus the provenance an analyst needs.

    ``reference_status`` is deliberately fixed to ``candidate`` by the automatic
    selector. Promoting a domain to ``verified`` requires an explicit, reviewed
    reference list, which this stage does not yet accept.
    """

    base_domain: str
    members: tuple[str, ...]
    selection_reason: str
    reference_status: str = CANDIDATE_REFERENCE


def load_base_domains(path: Path) -> list[str]:
    """Read the ``base_domain`` column of the base domains CSV.

    Validated like every other reader: this file is the input step 6 compares new
    registrations against, so an unvalidated ``base_domain`` cell is a direct
    path into the analyst-facing report.

    Raises:
        PipelineError: if the header is missing a column or a cell is not a valid
            DNS label.
    """
    bases: list[str] = []
    with path.open("r", newline="", encoding="utf-8", errors="replace") as fh:
        reader = csv.DictReader(fh)
        require_fields(reader.fieldnames, ("base_domain",), path)
        for row in reader:
            base = normalize_label(row["base_domain"] or "")
            if base is None:
                raise PipelineError(
                    f"{path}: bad base_domain {short_repr(row['base_domain'] or '')}"
                )
            bases.append(base)
    return bases


def _choose_base(members: list[str], frequency: dict[str, int]) -> tuple[str, str]:
    """Return ``(base_domain, selection_reason)`` for one cluster."""
    usable = [member for member in members if member and member.strip()]
    if not usable:
        raise PipelineError("cannot select a base domain from an empty cluster")
    shortest = min(len(member) for member in usable)
    short = [member for member in usable if len(member) == shortest]
    if len(short) == 1:
        return short[0], "shortest_name"
    best_frequency = max(frequency.get(member, 0) for member in short)
    most_frequent = [member for member in short if frequency.get(member, 0) == best_frequency]
    if len(most_frequent) == 1:
        return most_frequent[0], "shortest_name+frequency"
    return min(most_frequent), "shortest_name+frequency+alphabetical"


def select_base_domain(members: list[str], frequency: dict[str, int]) -> str:
    """Choose the representative name for a cluster.

    The policy is *shortest name wins, most frequent breaks ties*. The base
    domain is the label step 6 compares candidate domains against, so the
    shortest member is the one most likely to be the canonical spelling rather
    than a decoration bolted onto it (``ad-digital`` over ``pazdigital``).
    Certificate Transparency frequency is only a tie-breaker: it reflects how
    many certificates a name appears in, which is a noisy proxy for legitimacy.

    This remains a heuristic. The chosen name is written to ``base_domains.csv``
    with ``reference_status=candidate``; nothing downstream may treat it as a
    verified brand domain.

    Args:
        members: Names in the cluster.
        frequency: ``name -> count`` from the clean domains CSV.

    Returns:
        The chosen base domain. Ties are broken deterministically by the sort
        order of ``members``.

    Raises:
        PipelineError: if the cluster has no usable member, which would otherwise
            write an empty ``base_domain`` cell into the report.
    """
    return _choose_base(members, frequency)[0]


def select_base_domains(clusters: list[list[str]], frequency: dict[str, int]) -> list[BaseDomain]:
    """Return one :class:`BaseDomain` per cluster, with sorted members."""
    rows: list[BaseDomain] = []
    for cluster in clusters:
        base, reason = _choose_base(cluster, frequency)
        rows.append(BaseDomain(base, tuple(sorted(cluster)), reason))
    return rows


def save_base_domains(path: Path, rows: list[BaseDomain]) -> None:
    """Persist one :class:`BaseDomain` per row, tagged with a cluster id.

    Members are joined with ``"|"`` into a single cell. The extra columns make
    the selection reproducible and stop the representative from being mistaken
    for a verified brand: ``selection_reason`` records which tie-break fired,
    ``reference_status`` is always ``candidate`` for automatically selected
    bases, and ``cluster_size`` makes unusually large (chained) clusters
    visible to an analyst.
    """
    with atomic_text_writer(path) as fh:
        writer = csv.writer(fh)
        writer.writerow(CSV_FIELDS)
        for index, row in enumerate(rows, start=1):
            writer.writerow(
                [
                    index,
                    safe_cell(row.base_domain),
                    "|".join(safe_cell(member) for member in row.members),
                    len(row.members),
                    safe_cell(row.selection_reason),
                    safe_cell(row.reference_status),
                ]
            )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    add_common_args(parser)
    parser.add_argument(
        "--clusters",
        type=Path,
        default=None,
        help=f"Cluster list (default: <data-dir>/{DEFAULT_CLUSTERS})",
    )
    parser.add_argument(
        "--domains",
        type=Path,
        default=None,
        help=f"Clean domains CSV (default: <data-dir>/{DEFAULT_DOMAINS})",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help=f"Output CSV (default: <data-dir>/{DEFAULT_OUTPUT})",
    )
    args = parser.parse_args(argv)
    config_logging(args.verbose)
    raise_csv_field_limit()

    def step() -> None:
        clusters_path = resolve_input(args.data_dir, DEFAULT_CLUSTERS, args.clusters)
        domains_path = resolve_input(args.data_dir, DEFAULT_DOMAINS, args.domains)
        output_path = resolve_path(args.data_dir, DEFAULT_OUTPUT, args.output)
        clusters = parse_clusters(clusters_path)
        counts = load_counts(domains_path)
        rows = select_base_domains(clusters, {name: entry.count for name, entry in counts.items()})
        save_base_domains(output_path, rows)
        logger.info("Selected %d base domains -> %s", len(rows), output_path)

    return run_step(step)


if __name__ == "__main__":
    raise SystemExit(main())
