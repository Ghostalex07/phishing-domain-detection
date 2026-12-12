"""Flag candidate domains that closely match an identified base domain."""

from __future__ import annotations

import argparse
import csv
import logging
from dataclasses import dataclass
from pathlib import Path

from rapidfuzz.distance import Indel

from .base_domain import load_base_domains
from .cli import (
    add_common_args,
    atomic_text_writer,
    config_logging,
    raise_csv_field_limit,
    read_text_limited,
    resolve_input,
    resolve_path,
    resolve_threshold,
    run_step,
    short_repr,
)
from .hostname import normalize, registrable_domain, safe_cell

logger = logging.getLogger(__name__)

DEFAULT_BASES = "base_domains.csv"
DEFAULT_NEW = "new_domains.txt"
DEFAULT_OUTPUT = "suspect_domains.csv"
DEFAULT_THRESHOLD = 0.75
CSV_FIELDS = ("new_domain", "matched_base", "similarity", "method", "threshold")

# How a candidate was flagged. These are rule names, not confidence levels:
# a score of 0.80 does not mean "80% likely phishing".
METHOD_EDIT = "edit_similarity"
METHOD_SUBSTRING = "substring_match"

# A base of fewer characters than this can be a substring of almost any name,
# so the substring shortcut below would flag most of the list instead of the
# typosquats it is meant to catch.
MIN_SUBSTRING_BASE = 4


def load_new_domains(path: Path) -> list[tuple[str, str]]:
    """Read candidate domains as ``(full_domain, name)`` pairs.

    ``name`` is the host with its TLD removed (``login.example.org`` ->
    ``login.example``), which is the token compared against base domains.
    Keeping the subdomains is deliberate: the rest of the pipeline works on
    registrable domains, but here the extra labels are signal, not noise.

    Lines that are not plausible hostnames are rejected and counted. Besides
    discarding junk, this is what keeps spreadsheet formula prefixes
    (``=``, ``+``, ``-``, ``@``) out of the CSV written by :func:`save_suspects`,
    where a spreadsheet application would evaluate them as formulas.

    Returns:
        Accepted ``(full_domain, name)`` pairs, in file order.
    """
    domains: list[tuple[str, str]] = []
    rejected: list[str] = []
    for line in read_text_limited(path, field="candidate domain list").splitlines(keepends=True):
        if not line.strip():
            continue
        candidate = normalize(line)
        if candidate is None:
            rejected.append(line.strip())
            continue
        labels = candidate.split(".")
        if len(labels) < 2:
            rejected.append(line.strip())
            continue
        domains.append((candidate, ".".join(labels[:-1])))
    if rejected:
        # Rendered with !r and truncated: these lines were rejected precisely
        # because they are not hostnames, so they may contain newlines, ANSI
        # escapes or megabytes of text, and logging them raw would let an input
        # file forge or wipe out log lines on the operator's terminal.
        shown = ", ".join(short_repr(line) for line in rejected[:5])
        logger.warning(
            "Ignored %d line(s) in %s that are not valid domains: %s%s",
            len(rejected),
            path,
            shown,
            "..." if len(rejected) > 5 else "",
        )
    return domains


@dataclass(frozen=True, slots=True)
class Suspect:
    """One flagged registration, with the rule that flagged it.

    ``similarity`` is an Indel ratio in ``[0, 1]``, not a probability. For a
    substring match it can be below ``threshold``: the rule fired because the
    base name occurs inside the candidate, and ``method`` says so. A consumer
    that filters on ``similarity >= threshold`` alone will drop those rows.
    """

    new_domain: str
    matched_base: str
    similarity: float
    method: str
    threshold: float


def find_suspects(
    new_domains: list[tuple[str, str]],
    base_domains: list[str],
    threshold: float = DEFAULT_THRESHOLD,
) -> list[Suspect]:
    """Return new domains whose name resembles a base domain.

    A domain is flagged when its similarity ratio reaches ``threshold``
    (``method=edit_similarity``), or when the base name appears inside it
    (``method=substring_match``) - the ``<brand>-login`` / ``<brand>-secure``
    shape that scores poorly against the brand on its own. The substring route
    is limited to bases of at least :data:`MIN_SUBSTRING_BASE` characters so a
    short base cannot match every name that happens to contain it. When both
    rules match, ``edit_similarity`` is reported: it is the stronger evidence.

    A base domain present in the seed list is not reported against itself, and
    each domain is reported once, against its highest-scoring base, so consumers
    of the CSV never see duplicate rows for one registration.

    Args:
        new_domains: ``(full_domain, name)`` pairs from :func:`load_new_domains`.
        base_domains: Base domain labels to compare against.
        threshold: Minimum similarity ratio, in ``(0.0, 1.0]``.

    Returns:
        One :class:`Suspect` per flagged domain, in the order the domains were
        read.
    """
    best: dict[str, tuple[str, float, str]] = {}
    for full_domain, name in new_domains:
        registrable = registrable_domain(full_domain)
        for base in base_domains:
            if base == name:
                continue
            # The same label under a different public suffix is not a
            # typosquat: paypal.co.uk is PayPal, while the deceptive
            # paypal.com.example.org has registrable domain example.org and is
            # still compared normally.
            if registrable is not None and registrable.split(".")[0] == base:
                continue
            score = Indel.normalized_similarity(name, base)
            matches_edit = score >= threshold
            matches_substring = len(base) >= MIN_SUBSTRING_BASE and base in name
            if not matches_edit and not matches_substring:
                continue
            method = METHOD_EDIT if matches_edit else METHOD_SUBSTRING
            current = best.get(full_domain)
            if current is None or score > current[1]:
                best[full_domain] = (base, round(score, 2), method)
            else:
                logger.debug(
                    "%s matches %s (%.2f) but %s is better (%.2f)",
                    full_domain,
                    base,
                    score,
                    current[0],
                    current[1],
                )
    return [
        Suspect(domain, base, score, method, threshold)
        for domain, (base, score, method) in best.items()
    ]


def save_suspects(path: Path, suspects: list[Suspect]) -> None:
    """Persist the flagged domains as CSV.

    This is the file an analyst opens, so it is the last place a spreadsheet
    formula could take effect. Both string columns are re-checked here as well as
    at their readers: ``new_domain`` comes from :func:`load_new_domains` and
    ``matched_base`` from :func:`~phishing_domain_detection.base_domain.load_base_domains`,
    and neither should have to be trusted twice.

    The trailing ``method`` and ``threshold`` columns explain each row without
    changing the first three columns, so existing consumers keep working.
    """
    with atomic_text_writer(path) as fh:
        writer = csv.writer(fh)
        writer.writerow(CSV_FIELDS)
        for suspect in suspects:
            writer.writerow(
                [
                    safe_cell(suspect.new_domain),
                    safe_cell(suspect.matched_base),
                    suspect.similarity,
                    safe_cell(suspect.method),
                    suspect.threshold,
                ]
            )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    add_common_args(parser)
    parser.add_argument(
        "--bases",
        type=Path,
        default=None,
        help=f"Base domains CSV (default: <data-dir>/{DEFAULT_BASES})",
    )
    parser.add_argument(
        "--new",
        type=Path,
        default=None,
        help=f"New domain list (default: <data-dir>/{DEFAULT_NEW})",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help=f"Output CSV (default: <data-dir>/{DEFAULT_OUTPUT})",
    )
    parser.add_argument(
        "--threshold",
        type=float,
        default=DEFAULT_THRESHOLD,
        help=f"Minimum similarity score (default: {DEFAULT_THRESHOLD})",
    )
    args = parser.parse_args(argv)
    config_logging(args.verbose)
    raise_csv_field_limit()

    def step() -> None:
        resolve_threshold(args.threshold, "--threshold")
        bases_path = resolve_input(args.data_dir, DEFAULT_BASES, args.bases)
        new_path = resolve_input(args.data_dir, DEFAULT_NEW, args.new)
        output_path = resolve_path(args.data_dir, DEFAULT_OUTPUT, args.output)
        base_domains = load_base_domains(bases_path)
        new_domains = load_new_domains(new_path)
        logger.info(
            "Loaded %d base domains and %d new domains",
            len(base_domains),
            len(new_domains),
        )
        suspects = find_suspects(new_domains, base_domains, args.threshold)
        save_suspects(output_path, suspects)
        logger.info("Flagged %d suspect domains -> %s", len(suspects), output_path)

    return run_step(step)


if __name__ == "__main__":
    raise SystemExit(main())
