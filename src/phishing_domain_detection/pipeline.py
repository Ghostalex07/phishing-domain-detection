"""Run the whole detection pipeline end to end with a single command."""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import time
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from pathlib import Path
from typing import TypedDict

from . import (
    base_domain,
    clustering,
    detect_new,
    extract_domains,
    observations,
    preprocess,
    similarity,
)
from .cli import (
    add_common_args,
    atomic_text_writer,
    config_logging,
    raise_csv_field_limit,
    read_bytes_limited,
    resolve_input,
    resolve_path,
    resolve_threshold,
    run_step,
)

logger = logging.getLogger(__name__)

TOTAL_STEPS = 6

#: Runtime manifest that records how far a pipeline run got. It is generated
#: state, not a dataset: it is ignored by Git and never deleted automatically,
#: so a reader can always tell whether a downstream file came from the run it
#: claims to belong to.
DEFAULT_STATE = "pipeline_state.json"

#: Version of the manifest layout. Bump it when a consumer-visible field changes.
STATE_SCHEMA_VERSION = 1

#: Chunk size for output hashing. Hashing is streamed so a large output never has
#: to be loaded into memory just to record it.
_HASH_CHUNK_BYTES = 1024 * 1024


class _OutputEntry(TypedDict):
    filename: str
    sha256: str


class _StepRecord(TypedDict):
    step: int
    status: str
    outputs: list[_OutputEntry]


class _Manifest(TypedDict):
    schema_version: int
    input_sha256: str
    pair_threshold: float
    detect_threshold: float
    collected_at: str
    status: str
    steps: list[_StepRecord]


@contextmanager
def step(number: int) -> Iterator[None]:
    """Log how long a pipeline step took, including when it fails."""
    started = time.perf_counter()
    try:
        yield
    finally:
        logger.info("[%d/%d] finished in %.2fs", number, TOTAL_STEPS, time.perf_counter() - started)


def _file_sha256(path: Path) -> str:
    """Return the SHA-256 of a file, read in bounded chunks.

    ``hashlib.file_digest`` would be shorter, but it is Python 3.11+ and this
    project still supports 3.10. Streaming keeps a multi-gigabyte output from
    being loaded into memory only to be hashed.
    """
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(_HASH_CHUNK_BYTES), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _hash_outputs(paths: Sequence[Path]) -> list[_OutputEntry]:
    """Record the basename and hash of every output that actually exists.

    Only the basename is stored: the manifest must not leak absolute paths or
    machine-specific directories.
    """
    entries: list[_OutputEntry] = []
    for path in paths:
        if path.is_file():
            entries.append({"filename": path.name, "sha256": _file_sha256(path)})
    return entries


def _new_manifest(
    input_sha256: str,
    pair_threshold: float,
    detect_threshold: float,
    collected_at: str,
) -> _Manifest:
    """Build the initial manifest: running, every step pending."""
    return {
        "schema_version": STATE_SCHEMA_VERSION,
        "input_sha256": input_sha256,
        "pair_threshold": pair_threshold,
        "detect_threshold": detect_threshold,
        "collected_at": collected_at,
        "status": "running",
        "steps": [
            {"step": number, "status": "pending", "outputs": []}
            for number in range(1, TOTAL_STEPS + 1)
        ],
    }


def _step_record(manifest: _Manifest, number: int) -> _StepRecord:
    for record in manifest["steps"]:
        if record["step"] == number:
            return record
    raise KeyError(f"manifest has no step {number}")


def _write_state(path: Path, manifest: _Manifest) -> None:
    """Atomically write the manifest with a stable, deterministic layout."""
    with atomic_text_writer(path) as handle:
        handle.write(json.dumps(manifest, indent=2, sort_keys=True))
        handle.write("\n")


@contextmanager
def _record_step(
    manifest: _Manifest,
    state_path: Path,
    number: int,
    outputs: Sequence[Path],
) -> Iterator[None]:
    """Mark one step ok and hash its outputs, or mark the whole run failed.

    The failed status is written by the caller's outer handler, which also
    covers failures outside a recorded step and re-raises the original error.
    """
    record = _step_record(manifest, number)
    try:
        yield
    except BaseException:
        record["status"] = "failed"
        manifest["status"] = "failed"
        raise
    record["outputs"] = _hash_outputs(outputs)
    record["status"] = "ok"
    _write_state(state_path, manifest)


def run_pipeline(
    data_dir: Path,
    pair_threshold: float = similarity.DEFAULT_THRESHOLD,
    detect_threshold: float = detect_new.DEFAULT_THRESHOLD,
    collected_at: str = "",
    certificates_output: Path | None = None,
    observations_output: Path | None = None,
    observations_mode: str = "append",
    retain_collections: int = observations.DEFAULT_MAX_COLLECTIONS,
) -> None:
    """Execute steps 1-6 in order, chaining data structures in memory.

    Args:
        data_dir: Directory holding all input/output dataset files.
        pair_threshold: Minimum ratio for two names to become similar.
        detect_threshold: Minimum ratio for a new domain to be flagged.
        collected_at: Explicit collection timestamp for the observation tables.
            Empty means unknown, which is correct for historical dumps.
        certificates_output: Optional override for ``certificates.csv``.
        observations_output: Optional override for ``observations.csv``.

    Raises:
        PipelineError: if a threshold or collection timestamp is invalid, or a
            required input is missing.
    """
    resolve_threshold(pair_threshold, "--pair-threshold")
    resolve_threshold(detect_threshold, "--detect-threshold")
    observations.validate_collected_at(collected_at)

    domains_output = data_dir / extract_domains.DEFAULT_OUTPUT
    certificates_path = resolve_path(
        data_dir, observations.DEFAULT_CERTIFICATES, certificates_output
    )
    observations_path = resolve_path(
        data_dir, observations.DEFAULT_OBSERVATIONS, observations_output
    )

    # Resolve and read the input before the manifest exists: without the exact
    # bytes there is no run identity to record, and a missing dump keeps its
    # existing "input file not found" error.
    input_path = resolve_input(data_dir, extract_domains.DEFAULT_INPUT, None)
    raw_bytes = read_bytes_limited(input_path, field="CT dump")

    state_path = data_dir / DEFAULT_STATE
    manifest = _new_manifest(
        hashlib.sha256(raw_bytes).hexdigest(),
        pair_threshold,
        detect_threshold,
        collected_at,
    )
    _write_state(state_path, manifest)

    try:
        # 1 - Extract registrable domains and additive observation tables.
        with (
            step(1),
            _record_step(
                manifest,
                state_path,
                1,
                (domains_output, certificates_path, observations_path),
            ),
        ):
            records = extract_domains.load_records_from_bytes(raw_bytes, input_path)
            collection_key = observations.collection_id(raw_bytes, collected_at)
            domains = extract_domains.extract_domains(records)
            certificates, observation_rows = extract_domains.build_observation_tables(
                records, collection_key, collected_at
            )
            extract_domains.save_domains(domains_output, domains)
            observations.persist_observation_tables(
                certificates_path,
                observations_path,
                certificates,
                observation_rows,
                mode=observations_mode,
                max_collections=retain_collections,
            )
            logger.info(
                "Extracted %d domains, %d certificates and %d observations -> %s",
                len(domains),
                len(certificates),
                len(observation_rows),
                data_dir,
            )

        # 2 - Normalize and count primary labels.
        with (
            step(2),
            _record_step(
                manifest,
                state_path,
                2,
                (data_dir / preprocess.DEFAULT_OUTPUT,),
            ),
        ):
            counts = preprocess.count_labels(sorted(domains))
            preprocess.save_counts(data_dir / preprocess.DEFAULT_OUTPUT, counts)
            logger.info("Preprocessed %d names -> %s", len(counts), preprocess.DEFAULT_OUTPUT)

        # 3 - Detect lexically similar pairs.
        with (
            step(3),
            _record_step(
                manifest,
                state_path,
                3,
                (data_dir / similarity.DEFAULT_OUTPUT,),
            ),
        ):
            pairs = similarity.find_similar_pairs(sorted(counts), pair_threshold)
            similarity.save_pairs(data_dir / similarity.DEFAULT_OUTPUT, pairs)
            logger.info("Found %d similar pairs -> %s", len(pairs), similarity.DEFAULT_OUTPUT)

        # 4 - Group pairs into clusters (connected components).
        with (
            step(4),
            _record_step(
                manifest,
                state_path,
                4,
                (data_dir / clustering.DEFAULT_OUTPUT,),
            ),
        ):
            clusters = clustering.connected_components(clustering.build_graph(pairs))
            clustering.write_clusters(data_dir / clustering.DEFAULT_OUTPUT, clusters)
            logger.info("Built %d clusters -> %s", len(clusters), clustering.DEFAULT_OUTPUT)

        # 5 - Select a representative base domain per cluster.
        with (
            step(5),
            _record_step(
                manifest,
                state_path,
                5,
                (data_dir / base_domain.DEFAULT_OUTPUT,),
            ),
        ):
            frequency = {name: entry.count for name, entry in counts.items()}
            selected = base_domain.select_base_domains([sorted(c) for c in clusters], frequency)
            base_domain.save_base_domains(data_dir / base_domain.DEFAULT_OUTPUT, selected)
            logger.info("Selected %d base domains -> %s", len(selected), base_domain.DEFAULT_OUTPUT)

        # 6 - Flag candidate domains that resemble a base domain.
        with (
            step(6),
            _record_step(
                manifest,
                state_path,
                6,
                (data_dir / detect_new.DEFAULT_OUTPUT,),
            ),
        ):
            new_path = data_dir / detect_new.DEFAULT_NEW
            if not new_path.is_file():
                logger.warning(
                    "No %s in %s - writing an empty suspect report instead of failing",
                    detect_new.DEFAULT_NEW,
                    data_dir,
                )
                detect_new.save_suspects(data_dir / detect_new.DEFAULT_OUTPUT, [])
            else:
                new_domains = detect_new.load_new_domains(new_path)
                suspects = detect_new.find_suspects(
                    new_domains, [row.base_domain for row in selected], detect_threshold
                )
                detect_new.save_suspects(data_dir / detect_new.DEFAULT_OUTPUT, suspects)
                logger.info(
                    "Flagged %d suspect domains -> %s",
                    len(suspects),
                    detect_new.DEFAULT_OUTPUT,
                )
    except BaseException:
        manifest["status"] = "failed"
        _write_state(state_path, manifest)
        raise

    manifest["status"] = "complete"
    _write_state(state_path, manifest)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    add_common_args(parser)
    pair_default = similarity.DEFAULT_THRESHOLD
    detect_default = detect_new.DEFAULT_THRESHOLD
    parser.add_argument(
        "--pair-threshold",
        type=float,
        default=pair_default,
        help=f"Similarity threshold for step 3 (default: {pair_default})",
    )
    parser.add_argument(
        "--detect-threshold",
        type=float,
        default=detect_default,
        help=f"Detection threshold for step 6 (default: {detect_default})",
    )
    parser.add_argument(
        "--collected-at",
        default="",
        help="Explicit ISO 8601 collection time with timezone; empty means unknown",
    )
    parser.add_argument(
        "--certificates-output",
        type=Path,
        default=None,
        help=f"Certificate table (default: <data-dir>/{observations.DEFAULT_CERTIFICATES})",
    )
    parser.add_argument(
        "--observations-output",
        type=Path,
        default=None,
        help=f"Observation table (default: <data-dir>/{observations.DEFAULT_OBSERVATIONS})",
    )
    parser.add_argument(
        "--observations-mode",
        choices=observations.OBSERVATION_MODES,
        default="append",
        help="Append a new collection or replace all existing tables (default: append)",
    )
    parser.add_argument(
        "--retain-collections",
        type=int,
        default=observations.DEFAULT_MAX_COLLECTIONS,
        help="Keep the newest N timestamped collections; 0 means no limit",
    )
    args = parser.parse_args(argv)
    config_logging(args.verbose)
    raise_csv_field_limit()

    def run() -> None:
        started = time.perf_counter()
        run_pipeline(
            args.data_dir,
            args.pair_threshold,
            args.detect_threshold,
            args.collected_at,
            args.certificates_output,
            args.observations_output,
            args.observations_mode,
            args.retain_collections,
        )
        logger.info("Pipeline complete in %.2fs", time.perf_counter() - started)

    return run_step(run)


if __name__ == "__main__":
    raise SystemExit(main())
