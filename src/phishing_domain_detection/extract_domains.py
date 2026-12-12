"""Extract registrable domains from crt.sh Certificate Transparency records."""

import argparse
import json
import logging
from pathlib import Path
from typing import Any

from .cli import (
    PipelineError,
    add_common_args,
    atomic_text_writer,
    config_logging,
    raise_csv_field_limit,
    read_bytes_limited,
    read_text_limited,
    resolve_input,
    resolve_path,
    run_step,
    short_repr,
)
from .hostname import normalize, registrable_domain, safe_cell
from .observations import (
    DEFAULT_CERTIFICATES,
    DEFAULT_MAX_COLLECTIONS,
    DEFAULT_OBSERVATIONS,
    OBSERVATION_MODES,
    Certificate,
    Observation,
    collection_id,
    persist_observation_tables,
    validate_certificate,
    validate_collected_at,
    validate_references,
)

logger = logging.getLogger(__name__)

DEFAULT_INPUT = "crtsh_raw.json"
DEFAULT_OUTPUT = "domains_raw.txt"


def _accepted_names(name_value: object) -> tuple[list[tuple[str, str]], int]:
    """Return accepted ``(raw, normalized)`` SAN lines and the dropped count."""
    if not isinstance(name_value, str) or not name_value:
        return [], 0
    accepted: list[tuple[str, str]] = []
    dropped = 0
    for value in name_value.splitlines():
        candidate = normalize(value)
        if candidate is None:
            dropped += 1
            continue
        accepted.append((value, candidate))
    return accepted, dropped


def extract_domains(records: list[dict[str, Any]]) -> set[str]:
    """Reduce every name found in the records to its registrable domain.

    Each ``name_value`` field packs several newline-separated names into one
    string, and crt.sh mixes real hostnames with URLs, disclaimers and mail
    addresses. Anything that is not a plausible hostname is dropped, and
    wildcard entries are reduced to the apex domain they cover.

    Args:
        records: Certificate Transparency entries as parsed from the crt.sh dump.

    Returns:
        A set of unique, lowercased registrable domains, so ``www.tiffany.com``
        becomes ``tiffany.com`` and ``*.bank.com.au`` becomes ``bank.com.au``.
    """
    domains: set[str] = set()
    dropped = 0
    for entry in records:
        if not isinstance(entry, dict):
            logger.warning("Skipping CT record of unexpected type %s", type(entry).__name__)
            continue
        accepted, rejected = _accepted_names(entry.get("name_value"))
        dropped += rejected
        for _, candidate in accepted:
            domain = registrable_domain(candidate)
            if domain is not None:
                domains.add(domain)
    logger.debug("Discarded %d name(s) that are not valid hostnames", dropped)
    return domains


def _parse_records(text: str, path: Path) -> list[dict[str, Any]]:
    try:
        payload = json.loads(text)
    except (json.JSONDecodeError, RecursionError) as exc:
        raise PipelineError(f"{path}: invalid JSON ({exc})") from exc
    if not isinstance(payload, list):
        raise PipelineError(
            f"{path}: expected a JSON array of CT records, got {type(payload).__name__}"
        )
    return payload


def load_records(path: Path) -> list[dict[str, Any]]:
    """Read the crt.sh JSON dump from ``path``.

    Raises:
        PipelineError: if the file is not valid JSON, or its top level is not the
            array of records crt.sh returns. An error object instead of an array
            is how crt.sh reports rate limiting, and iterating a dict would
            otherwise yield its keys and fail with a confusing ``AttributeError``.
    """
    return _parse_records(read_text_limited(path, field="CT dump"), path)


def load_records_from_bytes(raw_bytes: bytes, path: Path) -> list[dict[str, Any]]:
    """Parse a dump already read as bytes, without changing those bytes.

    The observation layer needs the exact bytes for its collection identity, so
    it must not read and re-serialize the file just to obtain the records.
    """
    return _parse_records(raw_bytes.decode("utf-8", errors="replace"), path)


def _record_text(entry: dict[str, Any], field: str, index: int) -> str:
    value = entry.get(field)
    if value is None:
        return ""
    if not isinstance(value, str):
        raise PipelineError(f"record {index}: bad {field} {short_repr(value)}")
    return value


def _record_optional_int(entry: dict[str, Any], field: str, index: int) -> int | None:
    value = entry.get(field)
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise PipelineError(f"record {index}: bad {field} {short_repr(value)}")
    return value


def _certificate_from_record(
    entry: dict[str, Any], index: int, collection_key: str, collected_at: str
) -> Certificate:
    certificate_id = entry.get("id")
    if isinstance(certificate_id, bool) or not isinstance(certificate_id, int):
        raise PipelineError(
            f"record {index}: missing or bad certificate id {short_repr(certificate_id)}"
        )
    certificate = Certificate(
        collection_id=collection_key,
        certificate_id=certificate_id,
        common_name=_record_text(entry, "common_name", index),
        issuer_ca_id=_record_optional_int(entry, "issuer_ca_id", index),
        issuer_name=_record_text(entry, "issuer_name", index),
        not_before=_record_text(entry, "not_before", index),
        not_after=_record_text(entry, "not_after", index),
        entry_timestamp=_record_text(entry, "entry_timestamp", index),
        collected_at=collected_at,
    )
    validate_certificate(certificate)
    return certificate


def build_observation_tables(
    records: list[dict[str, Any]], collection_key: str, collected_at: str = ""
) -> tuple[list[Certificate], list[Observation]]:
    """Build certificate and hostname rows from parsed crt.sh records.

    Certificates are never dropped for a missing SAN or for optional metadata:
    their source fields are preserved (empty when absent) and the certificate
    table keeps them. Only malformed record structure or invalid timestamp
    syntax is fatal, because silently dropping such a record would lose the very
    evidence this layer exists to preserve.

    ``common_name`` is stored as certificate metadata and is deliberately not
    converted into a hostname observation. Adding it as a domain source would
    change the existing detection outputs and needs a separate policy decision.
    """
    validate_collected_at(collected_at)
    certificates: list[Certificate] = []
    rows: list[Observation] = []
    dropped = 0
    no_domain = 0

    for index, entry in enumerate(records, start=1):
        if not isinstance(entry, dict):
            raise PipelineError(f"record {index}: expected an object, got {type(entry).__name__}")
        certificate = _certificate_from_record(entry, index, collection_key, collected_at)
        certificates.append(certificate)

        name_value = entry.get("name_value")
        if name_value is not None and not isinstance(name_value, str):
            raise PipelineError(f"record {index}: bad name_value {short_repr(name_value)}")
        accepted, rejected = _accepted_names(name_value)
        dropped += rejected
        seen: set[str] = set()
        for raw, candidate in accepted:
            domain = registrable_domain(candidate)
            if domain is None:
                no_domain += 1
                continue
            if candidate in seen:
                continue
            seen.add(candidate)
            rows.append(
                Observation(
                    collection_id=collection_key,
                    certificate_id=certificate.certificate_id,
                    hostname_raw=raw,
                    hostname_normalized=candidate,
                    registrable_domain=domain,
                )
            )

    validate_references(certificates, rows)
    logger.debug(
        "Observation extraction discarded %d invalid name(s) and %d name(s) "
        "without a registrable domain",
        dropped,
        no_domain,
    )
    return certificates, rows


def read_observation_tables(
    path: Path, collected_at: str = ""
) -> tuple[list[Certificate], list[Observation]]:
    """Read a crt.sh dump and build both additive tables.

    The collection ID is hashed from the exact bytes on disk. ``collected_at``
    is optional and stays empty for historical data; no file mtime, Git date or
    CT entry timestamp is used as a substitute.
    """
    raw_bytes = read_bytes_limited(path, field="CT dump")
    records = load_records_from_bytes(raw_bytes, path)
    return build_observation_tables(records, collection_id(raw_bytes, collected_at), collected_at)


def save_domains(path: Path, domains: set[str]) -> None:
    """Write one domain per line, alphabetically sorted.

    Run through :func:`safe_cell` like every other writer, so this file stays
    inert if it is opened in a spreadsheet or fed to a later stage that trusts it
    on the strength of having been written here.
    """
    with atomic_text_writer(path) as fh:
        fh.writelines(f"{safe_cell(domain)}\n" for domain in sorted(domains))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    add_common_args(parser)
    parser.add_argument(
        "--input",
        type=Path,
        default=None,
        help=f"Raw crt.sh JSON dump (default: <data-dir>/{DEFAULT_INPUT})",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help=f"Output domain list (default: <data-dir>/{DEFAULT_OUTPUT})",
    )
    parser.add_argument(
        "--certificates-output",
        type=Path,
        default=None,
        help=f"Certificate table (default: <data-dir>/{DEFAULT_CERTIFICATES})",
    )
    parser.add_argument(
        "--observations-output",
        type=Path,
        default=None,
        help=f"Hostname observation table (default: <data-dir>/{DEFAULT_OBSERVATIONS})",
    )
    parser.add_argument(
        "--collected-at",
        default="",
        help="Explicit ISO 8601 collection time with timezone; empty means unknown",
    )
    parser.add_argument(
        "--observations-mode",
        choices=OBSERVATION_MODES,
        default="append",
        help="Append a new collection, or replace the existing observation tables",
    )
    parser.add_argument(
        "--retain-collections",
        type=int,
        default=DEFAULT_MAX_COLLECTIONS,
        help="Keep only the newest N dated collections; 0 keeps all",
    )
    args = parser.parse_args(argv)
    config_logging(args.verbose)
    raise_csv_field_limit()

    def step() -> None:
        input_path = resolve_input(args.data_dir, DEFAULT_INPUT, args.input)
        output_path = resolve_path(args.data_dir, DEFAULT_OUTPUT, args.output)
        certificates_path = resolve_path(
            args.data_dir, DEFAULT_CERTIFICATES, args.certificates_output
        )
        observations_path = resolve_path(
            args.data_dir, DEFAULT_OBSERVATIONS, args.observations_output
        )
        logger.info("Loading CT records from %s", input_path)
        raw_bytes = read_bytes_limited(input_path, field="CT dump")
        records = load_records_from_bytes(raw_bytes, input_path)
        collection_key = collection_id(raw_bytes, args.collected_at)
        domains = extract_domains(records)
        certificates, rows = build_observation_tables(records, collection_key, args.collected_at)
        save_domains(output_path, domains)
        persist_observation_tables(
            certificates_path,
            observations_path,
            certificates,
            rows,
            mode=args.observations_mode,
            max_collections=args.retain_collections,
        )
        logger.info(
            "Extracted %d unique domains and %d certificate/%d hostname observations "
            "for collection %s",
            len(domains),
            len(certificates),
            len(rows),
            collection_key[:12],
        )

    return run_step(step)


if __name__ == "__main__":
    raise SystemExit(main())
