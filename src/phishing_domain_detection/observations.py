"""Schema and deterministic I/O for additive CT observation tables.

The two files owned here are projections of the raw crt.sh export, not new
detection stages:

* ``certificates.csv`` keeps one row per certificate, including certificates
  with no valid SAN;
* ``observations.csv`` keeps one row per accepted certificate-hostname pair.

They are deliberately separate because a certificate can cover many hostnames
and because some certificates have no usable SAN at all. Neither file changes
the six existing pipeline outputs.
"""

from __future__ import annotations

import csv
import errno
import hashlib
import logging
import os
import re
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import TextIO

try:  # POSIX-only advisory locking. Windows has no fcntl; there the lock is a no-op.
    import fcntl
except ImportError:  # pragma: no cover - only reachable off POSIX
    fcntl = None  # type: ignore[assignment]

from .cli import (
    PipelineError,
    atomic_text_writer,
    atomic_text_writers,
    read_bytes_limited,
    require_fields,
    short_repr,
)
from .hostname import normalize, registrable_domain, safe_cell

logger = logging.getLogger(__name__)

CERTIFICATE_FIELDS = (
    "collection_id",
    "certificate_id",
    "common_name",
    "issuer_ca_id",
    "issuer_name",
    "not_before",
    "not_after",
    "entry_timestamp",
    "source",
    "collected_at",
)

OBSERVATION_FIELDS = (
    "collection_id",
    "certificate_id",
    "hostname_raw",
    "hostname_normalized",
    "registrable_domain",
)

SOURCE_CRTSH = "crt.sh"

DEFAULT_CERTIFICATES = "certificates.csv"
DEFAULT_OBSERVATIONS = "observations.csv"

# Retention is opt-in: 0 keeps every collection. Deleting evidence automatically
# would be a product decision, so the safe default is explicitly unlimited.
DEFAULT_MAX_COLLECTIONS = 0
OBSERVATION_MODES = ("append", "replace")

# The domain separator and length prefixes make the collection identity
# unambiguous even when one raw input is a prefix of another. The version is
# part of the hash so a future framing change cannot silently reuse IDs.
_COLLECTION_ID_DOMAIN = b"phishing-domain-detection/collection/v1\0"
_COLLECTION_ID_RE = re.compile(r"^[0-9a-f]{64}$")


@dataclass(frozen=True, slots=True)
class Certificate:
    """One certificate record, with its source timestamps kept verbatim.

    The timestamps are strings because they are evidence. ``not_before`` is a
    validity bound, not an issuance time; ``not_after`` is not a revocation
    time; and ``entry_timestamp`` is when a CT log accepted the entry, not when
    this project collected it. ``collected_at`` is the only system clock and is
    empty when the source dump has no explicit collection timestamp.
    """

    collection_id: str
    certificate_id: int
    common_name: str
    issuer_ca_id: int | None
    issuer_name: str
    not_before: str
    not_after: str
    entry_timestamp: str
    source: str = SOURCE_CRTSH
    collected_at: str = ""


@dataclass(frozen=True, slots=True)
class Observation:
    """One accepted certificate-hostname association."""

    collection_id: str
    certificate_id: int
    hostname_raw: str
    hostname_normalized: str
    registrable_domain: str


def _where(path: Path | None) -> str:
    return f"{path}: " if path is not None else ""


def _check_text(
    value: str,
    field: str,
    *,
    path: Path | None = None,
    allow_empty: bool = False,
) -> None:
    if not isinstance(value, str):
        raise PipelineError(
            f"{_where(path)}bad {field}: expected a string, got {type(value).__name__}"
        )
    if not allow_empty and not value:
        raise PipelineError(f"{_where(path)}bad {field}: value is empty")


def _require_safe(value: str, field: str, path: Path) -> None:
    """Reject a reader cell that would need escaping on write.

    Writers always call :func:`hostname.safe_cell`; a cell that is not already
    safe in a hand-edited CSV means the file bypassed that writer, so it is
    rejected rather than silently rewritten.
    """
    if safe_cell(value) != value:
        raise PipelineError(f"{path}: unsafe {field} {short_repr(value)}")


def _parse_timestamp(value: str, field: str) -> datetime:
    # ``Z`` is valid ISO 8601 but Python 3.10's fromisoformat does not accept it.
    text = value[:-1] + "+00:00" if value.endswith(("Z", "z")) else value
    try:
        return datetime.fromisoformat(text)
    except ValueError as exc:
        raise PipelineError(f"bad {field} {short_repr(value)}") from exc


def validate_source_timestamp(value: str, field: str) -> datetime | None:
    """Validate a source timestamp without giving it a timezone.

    Empty values are allowed because a source record may omit an optional
    field. A present value must parse as ISO 8601. The returned datetime is for
    validation/comparison only; serialization always writes the original text.
    """
    _check_text(value, field, allow_empty=True)
    if not value:
        return None
    return _parse_timestamp(value, field)


def validate_collected_at(value: str) -> datetime | None:
    """Validate the explicit system collection timestamp.

    Empty means unknown, which is the correct state for the bundled dump. A
    present value must be timezone-aware; accepting a naive string would make it
    look comparable with crt.sh's timezone-less source timestamps.
    """
    _check_text(value, "collected_at", allow_empty=True)
    if not value:
        return None
    parsed = _parse_timestamp(value, "collected_at")
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise PipelineError(f"bad collected_at {short_repr(value)}: must include a timezone offset")
    return parsed


def _validate_collection_id(value: str, path: Path | None) -> None:
    if not _COLLECTION_ID_RE.match(value):
        raise PipelineError(f"{_where(path)}bad collection_id {short_repr(value)}")


def _validate_certificate_id(value: int, path: Path | None) -> None:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise PipelineError(f"{_where(path)}bad certificate_id {short_repr(value)}")


def _validate_issuer_id(value: int | None, path: Path | None) -> None:
    if value is None:
        return
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise PipelineError(f"{_where(path)}bad issuer_ca_id {short_repr(value)}")


def validate_certificate(certificate: Certificate, path: Path | None = None) -> None:
    """Validate one certificate record and its timestamp semantics."""
    _validate_collection_id(certificate.collection_id, path)
    _validate_certificate_id(certificate.certificate_id, path)
    _validate_issuer_id(certificate.issuer_ca_id, path)
    _check_text(certificate.common_name, "common_name", path=path, allow_empty=True)
    _check_text(certificate.issuer_name, "issuer_name", path=path, allow_empty=True)
    _check_text(certificate.source, "source", path=path)
    validate_collected_at(certificate.collected_at)

    not_before = validate_source_timestamp(certificate.not_before, "not_before")
    not_after = validate_source_timestamp(certificate.not_after, "not_after")
    validate_source_timestamp(certificate.entry_timestamp, "entry_timestamp")

    # Only compare timestamps that share a timezone basis. The source values
    # here are normally naive; collected_at is required to be aware and is never
    # mixed into these comparisons.
    if not_before is not None and not_after is not None:
        both_naive = not_before.tzinfo is None and not_after.tzinfo is None
        both_aware = not_before.tzinfo is not None and not_after.tzinfo is not None
        if (both_naive or both_aware) and not_after < not_before:
            raise PipelineError(
                f"{_where(path)}validity end precedes validity start for "
                f"certificate {certificate.certificate_id}"
            )


def validate_observation(observation: Observation, path: Path | None = None) -> None:
    """Validate one observation and its normalized/registrable values."""
    _validate_collection_id(observation.collection_id, path)
    _validate_certificate_id(observation.certificate_id, path)
    _check_text(observation.hostname_raw, "hostname_raw", path=path)
    _check_text(observation.hostname_normalized, "hostname_normalized", path=path)
    _check_text(observation.registrable_domain, "registrable_domain", path=path)

    normalized = normalize(observation.hostname_raw)
    if normalized is None:
        raise PipelineError(
            f"{_where(path)}bad hostname_raw {short_repr(observation.hostname_raw)}"
        )
    if normalized != observation.hostname_normalized:
        raise PipelineError(
            f"{_where(path)}hostname_normalized does not match hostname_raw: "
            f"{short_repr(observation.hostname_normalized)} != {short_repr(normalized)}"
        )
    if normalize(observation.hostname_normalized) != observation.hostname_normalized:
        raise PipelineError(
            f"{_where(path)}bad hostname_normalized {short_repr(observation.hostname_normalized)}"
        )
    domain = registrable_domain(observation.hostname_normalized)
    if domain != observation.registrable_domain:
        raise PipelineError(
            f"{_where(path)}bad registrable_domain "
            f"{short_repr(observation.registrable_domain)} for "
            f"{short_repr(observation.hostname_normalized)}"
        )


def validate_certificates(certificates: list[Certificate], path: Path | None = None) -> None:
    seen: set[tuple[str, int]] = set()
    for certificate in certificates:
        validate_certificate(certificate, path)
        key = (certificate.collection_id, certificate.certificate_id)
        if key in seen:
            raise PipelineError(
                f"{_where(path)}duplicate certificate "
                f"({certificate.collection_id}, {certificate.certificate_id})"
            )
        seen.add(key)


def validate_observations(observations: list[Observation], path: Path | None = None) -> None:
    seen: set[tuple[str, int, str]] = set()
    for observation in observations:
        validate_observation(observation, path)
        key = (
            observation.collection_id,
            observation.certificate_id,
            observation.hostname_normalized,
        )
        if key in seen:
            raise PipelineError(
                f"{_where(path)}duplicate observation "
                f"({observation.collection_id}, {observation.certificate_id}, "
                f"{observation.hostname_normalized})"
            )
        seen.add(key)


def validate_references(
    certificates: list[Certificate],
    observations: list[Observation],
    path: Path | None = None,
) -> None:
    """Validate both tables and every observation-to-certificate reference."""
    validate_certificates(certificates, path)
    validate_observations(observations, path)
    certificate_keys = {
        (certificate.collection_id, certificate.certificate_id) for certificate in certificates
    }
    for observation in observations:
        key = (observation.collection_id, observation.certificate_id)
        if key not in certificate_keys:
            raise PipelineError(
                f"{_where(path)}unknown certificate "
                f"({observation.collection_id}, {observation.certificate_id})"
            )


def collection_id(raw_bytes: bytes, collected_at: str = "") -> str:
    """Return a deterministic identity for one collection event.

    The digest is computed over the exact input bytes, without reserializing or
    normalizing the JSON. ``collected_at`` is length-prefixed and included only
    as supplied; an empty value makes the ID content-based only and never
    invents a collection time.
    """
    validate_collected_at(collected_at)
    collected_bytes = collected_at.encode("utf-8")
    digest = hashlib.sha256()
    digest.update(_COLLECTION_ID_DOMAIN)
    digest.update(len(raw_bytes).to_bytes(8, "big"))
    digest.update(raw_bytes)
    digest.update(len(collected_bytes).to_bytes(8, "big"))
    digest.update(collected_bytes)
    return digest.hexdigest()


def collection_id_from_path(path: Path, collected_at: str = "") -> str:
    """Hash an input file exactly as stored on disk."""
    return collection_id(read_bytes_limited(path, field="CT dump"), collected_at)


def _write_certificates(fh: TextIO, certificates: list[Certificate]) -> None:
    writer = csv.writer(fh)
    writer.writerow(CERTIFICATE_FIELDS)
    for certificate in sorted(
        certificates, key=lambda row: (row.collection_id, row.certificate_id)
    ):
        writer.writerow(
            [
                certificate.collection_id,
                certificate.certificate_id,
                safe_cell(certificate.common_name),
                "" if certificate.issuer_ca_id is None else certificate.issuer_ca_id,
                safe_cell(certificate.issuer_name),
                safe_cell(certificate.not_before),
                safe_cell(certificate.not_after),
                safe_cell(certificate.entry_timestamp),
                safe_cell(certificate.source),
                safe_cell(certificate.collected_at),
            ]
        )


def _write_observations(fh: TextIO, observations: list[Observation]) -> None:
    writer = csv.writer(fh)
    writer.writerow(OBSERVATION_FIELDS)
    for observation in sorted(
        observations,
        key=lambda row: (
            row.collection_id,
            row.certificate_id,
            row.hostname_normalized,
        ),
    ):
        writer.writerow(
            [
                observation.collection_id,
                observation.certificate_id,
                safe_cell(observation.hostname_raw),
                safe_cell(observation.hostname_normalized),
                safe_cell(observation.registrable_domain),
            ]
        )


def save_certificates(path: Path, certificates: list[Certificate]) -> None:
    """Write certificates sorted by ``(collection_id, certificate_id)``."""
    validate_certificates(certificates, path)
    with atomic_text_writer(path) as fh:
        _write_certificates(fh, certificates)


def save_observations(path: Path, observations: list[Observation]) -> None:
    """Write observations sorted by their composite key."""
    validate_observations(observations, path)
    with atomic_text_writer(path) as fh:
        _write_observations(fh, observations)


def save_observation_tables(
    certificates_path: Path,
    observations_path: Path,
    certificates: list[Certificate],
    observations: list[Observation],
) -> None:
    """Validate cross-table references and write both tables atomically.

    Both files are written to sibling temporary files before either is replaced,
    so an interruption cannot leave a new certificate table beside an old
    observation table (or a half-written CSV).
    """
    validate_references(certificates, observations)
    with atomic_text_writers([certificates_path, observations_path]) as handles:
        _write_certificates(handles[0], certificates)
        _write_observations(handles[1], observations)


def _group_certificates(rows: list[Certificate]) -> dict[str, list[Certificate]]:
    grouped: dict[str, list[Certificate]] = {}
    for row in rows:
        grouped.setdefault(row.collection_id, []).append(row)
    return grouped


def _group_observations(rows: list[Observation]) -> dict[str, list[Observation]]:
    grouped: dict[str, list[Observation]] = {}
    for row in rows:
        grouped.setdefault(row.collection_id, []).append(row)
    return grouped


def _check_collection_conflicts(
    existing_certificates: list[Certificate],
    existing_observations: list[Observation],
    new_certificates: list[Certificate],
    new_observations: list[Observation],
) -> None:
    """Reject a reused collection ID whose stored content differs."""
    existing_cert_groups = _group_certificates(existing_certificates)
    existing_obs_groups = _group_observations(existing_observations)
    new_cert_groups = _group_certificates(new_certificates)
    new_obs_groups = _group_observations(new_observations)

    for collection_key, incoming in new_cert_groups.items():
        previous = existing_cert_groups.get(collection_key)
        if previous is None:
            continue
        previous_by_key = {(row.collection_id, row.certificate_id): row for row in previous}
        incoming_by_key = {(row.collection_id, row.certificate_id): row for row in incoming}
        for key in previous_by_key.keys() & incoming_by_key.keys():
            if previous_by_key[key] != incoming_by_key[key]:
                raise PipelineError(f"conflicting certificate {key}")
        if previous_by_key != incoming_by_key:
            raise PipelineError(f"conflicting certificate collection {collection_key}")

    for collection_key, incoming_obs in new_obs_groups.items():
        previous_obs = existing_obs_groups.get(collection_key)
        if previous_obs is None:
            continue
        previous_obs_by_key = {
            (row.collection_id, row.certificate_id, row.hostname_normalized): row
            for row in previous_obs
        }
        incoming_obs_by_key = {
            (row.collection_id, row.certificate_id, row.hostname_normalized): row
            for row in incoming_obs
        }
        for obs_key in previous_obs_by_key.keys() & incoming_obs_by_key.keys():
            if previous_obs_by_key[obs_key] != incoming_obs_by_key[obs_key]:
                raise PipelineError(f"conflicting observation {obs_key}")
        if previous_obs_by_key != incoming_obs_by_key:
            raise PipelineError(f"conflicting observation collection {collection_key}")


def _collection_times(certificates: list[Certificate]) -> dict[str, str]:
    times: dict[str, str] = {}
    for certificate in certificates:
        current = times.setdefault(certificate.collection_id, certificate.collected_at)
        if current != certificate.collected_at:
            raise PipelineError(
                f"inconsistent collected_at for collection {certificate.collection_id}"
            )
    return times


def _apply_retention(
    certificates: list[Certificate],
    observations: list[Observation],
    max_collections: int,
) -> tuple[list[Certificate], list[Observation]]:
    if max_collections < 0:
        raise PipelineError("max_collections must be zero or greater")
    collection_keys = {certificate.collection_id for certificate in certificates}
    if max_collections == 0 or len(collection_keys) <= max_collections:
        return certificates, observations

    times = _collection_times(certificates)
    parsed: dict[str, datetime] = {}
    for collection_key in collection_keys:
        value = times.get(collection_key, "")
        if not value:
            raise PipelineError(
                "cannot apply max_collections without collected_at for every collection"
            )
        moment = validate_collected_at(value)
        if moment is None:
            raise PipelineError(
                "cannot apply max_collections without collected_at for every collection"
            )
        parsed[collection_key] = moment

    # Newest first; the collection_id is a deterministic tie-break when two
    # collections share a timestamp.
    keep = set(
        sorted(collection_keys, key=lambda key: (parsed[key], key), reverse=True)[:max_collections]
    )
    kept_certificates = [
        certificate for certificate in certificates if certificate.collection_id in keep
    ]
    kept_observations = [
        observation for observation in observations if observation.collection_id in keep
    ]
    logger.info("Retention kept %d of %d collections", len(keep), len(collection_keys))
    return kept_certificates, kept_observations


def _observation_lock(certificates_path: Path) -> Path:
    """Return the sibling lock file guarding a certificate/observation pair."""
    return certificates_path.with_name(certificates_path.name + ".lock")


@contextmanager
def _exclusive_observation_lock(certificates_path: Path) -> Iterator[None]:
    """Hold an exclusive advisory lock around the table read-merge-write.

    Two concurrent runs that both append collections would otherwise read the
    same "existing" tables, each merge only its own rows, and the last writer
    would silently drop the other's evidence. The lock is taken on a sibling
    ``<certificates>.lock`` file with ``flock`` (an advisory lock released when
    the descriptor closes), and it is non-blocking: a second run fails fast with
    an actionable :class:`PipelineError` rather than hanging or losing data.

    The lock file is left in place, empty, after release. Removing it would race
    with another process that already opened it, and an empty lock file carries
    no stale state because the lock lives on the open descriptor, not its
    contents. ``fcntl`` is POSIX-only; elsewhere this degrades to no lock rather
    than crashing.
    """
    if fcntl is None:  # pragma: no cover - non-POSIX fallback
        yield
        return
    lock_path = _observation_lock(certificates_path)
    descriptor = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o644)
    try:
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            if exc.errno not in (errno.EACCES, errno.EAGAIN):
                raise
            raise PipelineError(
                f"{certificates_path}: another pipeline or enrichment run holds the "
                f"observation lock {lock_path}"
            ) from exc
        try:
            yield
        finally:
            fcntl.flock(descriptor, fcntl.LOCK_UN)
    finally:
        os.close(descriptor)


def persist_observation_tables(
    certificates_path: Path,
    observations_path: Path,
    certificates: list[Certificate],
    observations: list[Observation],
    *,
    mode: str = "append",
    max_collections: int = DEFAULT_MAX_COLLECTIONS,
) -> None:
    """Persist a collection under an explicit, non-destructive default policy.

    ``append`` is idempotent for an existing collection ID and rejects a reused
    ID whose stored rows differ. ``replace`` discards existing tables. Retention
    is opt-in: ``max_collections=0`` keeps everything; a positive value prunes the
    oldest timestamped collections and refuses to guess when any collection has no
    ``collected_at``.
    """
    if mode not in OBSERVATION_MODES:
        raise PipelineError(
            f"observations mode must be one of {', '.join(OBSERVATION_MODES)}, got {mode!r}"
        )
    if isinstance(max_collections, bool) or not isinstance(max_collections, int):
        raise PipelineError("max_collections must be an integer")
    if max_collections < 0:
        raise PipelineError("max_collections must be zero or greater")

    validate_references(certificates, observations)
    # Both modes read and/or replace the same pair of tables, so both hold the
    # lock: a replace must not race an append that is mid-merge.
    with _exclusive_observation_lock(certificates_path):
        if mode == "replace":
            merged_certificates = list(certificates)
            merged_observations = list(observations)
        else:
            has_certificates = certificates_path.is_file()
            has_observations = observations_path.is_file()
            if has_certificates != has_observations:
                raise PipelineError(
                    "observation tables must both exist or both be absent for append"
                )
            if not has_certificates:
                merged_certificates = list(certificates)
                merged_observations = list(observations)
            else:
                existing_certificates, existing_observations = load_observation_tables(
                    certificates_path, observations_path
                )
                _check_collection_conflicts(
                    existing_certificates,
                    existing_observations,
                    certificates,
                    observations,
                )
                certificate_map = {
                    (row.collection_id, row.certificate_id): row
                    for row in existing_certificates + certificates
                }
                observation_map = {
                    (
                        row.collection_id,
                        row.certificate_id,
                        row.hostname_normalized,
                    ): row
                    for row in existing_observations + observations
                }
                merged_certificates = list(certificate_map.values())
                merged_observations = list(observation_map.values())

        merged_certificates, merged_observations = _apply_retention(
            merged_certificates, merged_observations, max_collections
        )
        save_observation_tables(
            certificates_path,
            observations_path,
            merged_certificates,
            merged_observations,
        )


def _cell(row: dict[str, str | None], field: str, path: Path) -> str:
    value = row.get(field)
    if value is None:
        raise PipelineError(f"{path}: missing value for column {field}")
    return value


def _required_int(value: str, field: str, path: Path) -> int:
    try:
        parsed = int(value)
    except (TypeError, ValueError) as exc:
        raise PipelineError(f"{path}: bad {field} {short_repr(value)}") from exc
    return parsed


def _optional_int(value: str, field: str, path: Path) -> int | None:
    if value == "":
        return None
    return _required_int(value, field, path)


def _require_safe_certificate(certificate: Certificate, path: Path) -> None:
    for field, value in (
        ("common_name", certificate.common_name),
        ("issuer_name", certificate.issuer_name),
        ("not_before", certificate.not_before),
        ("not_after", certificate.not_after),
        ("entry_timestamp", certificate.entry_timestamp),
        ("source", certificate.source),
        ("collected_at", certificate.collected_at),
    ):
        _require_safe(value, field, path)


def _require_safe_observation(observation: Observation, path: Path) -> None:
    for field, value in (
        ("hostname_raw", observation.hostname_raw),
        ("hostname_normalized", observation.hostname_normalized),
        ("registrable_domain", observation.registrable_domain),
    ):
        _require_safe(value, field, path)


def load_certificates(path: Path) -> list[Certificate]:
    """Read and strictly validate ``certificates.csv``."""
    rows: list[Certificate] = []
    with path.open("r", newline="", encoding="utf-8", errors="replace") as fh:
        reader = csv.DictReader(fh)
        require_fields(reader.fieldnames, CERTIFICATE_FIELDS, path)
        for row in reader:
            certificate = Certificate(
                collection_id=_cell(row, "collection_id", path),
                certificate_id=_required_int(
                    _cell(row, "certificate_id", path), "certificate_id", path
                ),
                common_name=_cell(row, "common_name", path),
                issuer_ca_id=_optional_int(_cell(row, "issuer_ca_id", path), "issuer_ca_id", path),
                issuer_name=_cell(row, "issuer_name", path),
                not_before=_cell(row, "not_before", path),
                not_after=_cell(row, "not_after", path),
                entry_timestamp=_cell(row, "entry_timestamp", path),
                source=_cell(row, "source", path),
                collected_at=_cell(row, "collected_at", path),
            )
            validate_certificate(certificate, path)
            _require_safe_certificate(certificate, path)
            rows.append(certificate)
    validate_certificates(rows, path)
    return rows


def load_observations(path: Path) -> list[Observation]:
    """Read and strictly validate ``observations.csv``."""
    rows: list[Observation] = []
    with path.open("r", newline="", encoding="utf-8", errors="replace") as fh:
        reader = csv.DictReader(fh)
        require_fields(reader.fieldnames, OBSERVATION_FIELDS, path)
        for row in reader:
            observation = Observation(
                collection_id=_cell(row, "collection_id", path),
                certificate_id=_required_int(
                    _cell(row, "certificate_id", path), "certificate_id", path
                ),
                hostname_raw=_cell(row, "hostname_raw", path),
                hostname_normalized=_cell(row, "hostname_normalized", path),
                registrable_domain=_cell(row, "registrable_domain", path),
            )
            validate_observation(observation, path)
            _require_safe_observation(observation, path)
            rows.append(observation)
    validate_observations(rows, path)
    return rows


def load_observation_tables(
    certificates_path: Path, observations_path: Path
) -> tuple[list[Certificate], list[Observation]]:
    """Read both tables and validate references between them."""
    certificates = load_certificates(certificates_path)
    rows = load_observations(observations_path)
    validate_references(certificates, rows, observations_path)
    return certificates, rows
