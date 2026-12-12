#!/usr/bin/env python3
"""Reproducible scaling benchmark for the domain-detection pipeline.

The script generates deterministic synthetic data, then runs each pipeline
stage in a fresh subprocess. Dataset *generation* is timed separately and is
never included in a stage measurement. Production modules are imported, not
copied, so the numbers describe the code in ``src/``.

Run from the repository root with the project virtualenv::

    .venv/bin/python benchmarks/benchmark_scaling.py --repeat 3

The default sizes straddle the bundled dataset (about 3,009 names), so the
result shows both the current operating point and the growth beyond it. The
``process.cdist`` call is wrapped by the worker only to count comparisons and
the score-matrix size; the production module is not modified.
"""

from __future__ import annotations

import argparse
import importlib.metadata
import json
import os
import platform
import random
import resource
import statistics
import string
import subprocess
import sys
import tempfile
import time
import tracemalloc
from collections.abc import Callable
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

STAGES = (
    "extract",
    "preprocess",
    "similarity",
    "clustering",
    "base_domain",
    "detect_new",
)

DEFAULT_SIZES = (500, 1_000, 2_000, 3_000, 5_000, 8_000, 12_000)
DEFAULT_SEED = 20261210
_NEW_DOMAIN_COUNT = 200
_LABEL_ALPHABET = string.ascii_lowercase + string.digits


def _random_label(rng: random.Random, minimum: int = 4, maximum: int = 24) -> str:
    length = rng.randint(minimum, maximum)
    first = rng.choice(string.ascii_lowercase)
    rest = "".join(rng.choice(_LABEL_ALPHABET) for _ in range(length - 1))
    return first + rest


def _mutated_label(label: str, rng: random.Random) -> str:
    position = rng.randrange(len(label))
    replacement = rng.choice(_LABEL_ALPHABET.replace(label[position], ""))
    return label[:position] + replacement + label[position + 1 :]


def generate_names(count: int, seed: int = DEFAULT_SEED) -> list[str]:
    """Return ``count`` deterministic, unique, valid DNS labels.

    One in a hundred names is replaced by a one-character variant of a random
    name, so every size has a small number of genuine matches instead of relying
    on chance collisions. Everything else is random enough to stay below the
    similarity threshold.
    """
    rng = random.Random(seed + count)
    seen: set[str] = set()
    names: list[str] = []
    while len(names) < count:
        label = _random_label(rng)
        if label in seen:
            continue
        seen.add(label)
        names.append(label)

    for index in range(0, count - 1, 100):
        base = names[index]
        while True:
            variant = _mutated_label(base, rng)
            if variant not in seen:
                break
        seen.remove(names[index + 1])
        names[index + 1] = variant
        seen.add(variant)
    return names


def prepare_dataset(data_dir: Path, count: int, seed: int = DEFAULT_SEED) -> dict[str, Any]:
    """Write the synthetic inputs and return generation metadata.

    Generation time is measured here and reported separately; no worker stage
    timing includes it.
    """
    data_dir.mkdir(parents=True, exist_ok=True)
    started = time.perf_counter()
    names = generate_names(count, seed)
    domains = [f"{name}.com" for name in names]
    # A single certificate record is enough: extract_domains splits name_value
    # on newlines, exactly as it does for a real crt.sh response.
    raw = [{"name_value": "\n".join(domains)}]
    raw_path = data_dir / "crtsh_raw.json"
    raw_path.write_text(json.dumps(raw), encoding="utf-8")

    new_names = []
    new_seen: set[str] = set()
    for index in range(min(_NEW_DOMAIN_COUNT, count)):
        source = names[(index * 17) % count]
        rng = random.Random(seed + index)
        while True:
            candidate = _mutated_label(source, rng)
            if candidate not in new_seen:
                break
        new_seen.add(candidate)
        new_names.append(candidate)
    new_path = data_dir / "new_domains.txt"
    new_path.write_text("\n".join(f"{name}.com" for name in new_names) + "\n", encoding="utf-8")
    elapsed = time.perf_counter() - started
    return {
        "generation_seconds": elapsed,
        "raw_bytes": raw_path.stat().st_size,
        "new_domains": len(new_names),
        "names": count,
    }


class CdistCounter:
    """Wrap ``process.cdist`` to count comparisons without changing results."""

    def __init__(self) -> None:
        self.calls = 0
        self.comparisons = 0
        self.max_matrix_bytes = 0

    def install(self) -> Callable[[], None]:
        from rapidfuzz import process

        original = process.cdist

        def counted(queries: list[str], choices: list[str], **kwargs: Any):
            self.calls += 1
            self.comparisons += len(queries) * len(choices)
            self.max_matrix_bytes = max(self.max_matrix_bytes, len(queries) * len(choices) * 8)
            return original(queries, choices, **kwargs)

        process.cdist = counted

        def restore() -> None:
            process.cdist = original

        return restore


def _run_stage(
    timings: dict[str, float],
    peaks: dict[str, int],
    enabled_peaks: bool,
    name: str,
    action: Callable[[], Any],
) -> Any:
    if enabled_peaks:
        tracemalloc.reset_peak()
        before = tracemalloc.get_traced_memory()[0]
    started = time.perf_counter()
    result = action()
    timings[name] = time.perf_counter() - started
    if enabled_peaks:
        _, peak = tracemalloc.get_traced_memory()
        peaks[name] = max(0, peak - before)
    return result


def run_pipeline_once(data_dir: Path, threshold: float, measure_peaks: bool) -> dict[str, Any]:
    """Mirror ``pipeline.run_pipeline`` while recording each stage separately."""
    from phishing_domain_detection import (
        base_domain,
        clustering,
        detect_new,
        extract_domains,
        preprocess,
        similarity,
    )

    counter = CdistCounter()
    restore = counter.install()
    timings: dict[str, float] = {}
    peaks: dict[str, int] = {}
    if measure_peaks:
        tracemalloc.start()
    try:

        def extract_stage() -> set[str]:
            records = extract_domains.load_records(data_dir / extract_domains.DEFAULT_INPUT)
            domains = extract_domains.extract_domains(records)
            extract_domains.save_domains(data_dir / extract_domains.DEFAULT_OUTPUT, domains)
            return domains

        domains = _run_stage(timings, peaks, measure_peaks, "extract", extract_stage)

        def preprocess_stage() -> dict[str, Any]:
            counts = preprocess.count_labels(sorted(domains))
            preprocess.save_counts(data_dir / preprocess.DEFAULT_OUTPUT, counts)
            return counts

        counts = _run_stage(timings, peaks, measure_peaks, "preprocess", preprocess_stage)

        def similarity_stage() -> list[tuple[str, str, float]]:
            pairs = similarity.find_similar_pairs(sorted(counts), threshold)
            similarity.save_pairs(data_dir / similarity.DEFAULT_OUTPUT, pairs)
            return pairs

        pairs = _run_stage(timings, peaks, measure_peaks, "similarity", similarity_stage)

        def clustering_stage() -> list[set[str]]:
            clusters = clustering.connected_components(clustering.build_graph(pairs))
            clustering.write_clusters(data_dir / clustering.DEFAULT_OUTPUT, clusters)
            return clusters

        clusters = _run_stage(timings, peaks, measure_peaks, "clustering", clustering_stage)

        def base_domain_stage() -> list[Any]:
            frequency = {name: entry.count for name, entry in counts.items()}
            selected = base_domain.select_base_domains(
                [sorted(cluster) for cluster in clusters], frequency
            )
            base_domain.save_base_domains(data_dir / base_domain.DEFAULT_OUTPUT, selected)
            return selected

        selected = _run_stage(timings, peaks, measure_peaks, "base_domain", base_domain_stage)

        def detect_stage() -> list[Any]:
            new_domains = detect_new.load_new_domains(data_dir / detect_new.DEFAULT_NEW)
            suspects = detect_new.find_suspects(
                new_domains, [row.base_domain for row in selected], 0.75
            )
            detect_new.save_suspects(data_dir / detect_new.DEFAULT_OUTPUT, suspects)
            return suspects

        suspects = _run_stage(timings, peaks, measure_peaks, "detect_new", detect_stage)
    finally:
        restore()
        if measure_peaks:
            tracemalloc.stop()

    names = sorted(counts)
    return {
        "timings": timings,
        "peaks": peaks,
        "comparisons": counter.comparisons,
        "cdist_calls": counter.calls,
        "max_matrix_bytes": counter.max_matrix_bytes,
        "candidate_pairs": len(names) * (len(names) - 1) // 2,
        "matches": len(pairs),
        "clusters": len(clusters),
        "bases": len(selected),
        "suspects": len(suspects),
        "peak_rss_kb": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
    }


def worker(data_dir: Path, threshold: float) -> dict[str, Any]:
    # The memory run comes first so its tracemalloc overhead cannot inflate a
    # wall-clock measurement. Both runs process the same inputs.
    memory = run_pipeline_once(data_dir, threshold, measure_peaks=True)
    timing = run_pipeline_once(data_dir, threshold, measure_peaks=False)
    timing["peaks"] = memory["peaks"]
    timing["peak_rss_kb"] = max(timing["peak_rss_kb"], memory["peak_rss_kb"])
    return timing


def _median(values: list[float]) -> float:
    return statistics.median(values)


def aggregate(repetitions: list[dict[str, Any]]) -> dict[str, Any]:
    first = repetitions[0]
    result: dict[str, Any] = {
        key: first[key]
        for key in (
            "candidate_pairs",
            "comparisons",
            "cdist_calls",
            "max_matrix_bytes",
            "matches",
            "clusters",
            "bases",
            "suspects",
        )
    }
    result["timings"] = {
        stage: _median([run["timings"][stage] for run in repetitions]) for stage in STAGES
    }
    result["total_seconds"] = sum(result["timings"].values())
    result["peaks"] = {
        stage: max(run["peaks"].get(stage, 0) for run in repetitions) for stage in STAGES
    }
    result["peak_rss_kb"] = max(run["peak_rss_kb"] for run in repetitions)
    return result


def _run_worker(size: int, threshold: float, data_dir: Path) -> dict[str, Any]:
    completed = subprocess.run(
        [
            sys.executable,
            str(Path(__file__).resolve()),
            "--worker",
            "--size",
            str(size),
            "--threshold",
            str(threshold),
            "--data-dir",
            str(data_dir),
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    return json.loads(completed.stdout.strip().splitlines()[-1])


def probe_max_pairs(count: int, max_pairs: int) -> dict[str, Any]:
    """Trigger the fail-loudly ceiling with a dense block of similar names."""
    from phishing_domain_detection import similarity
    from phishing_domain_detection.cli import PipelineError

    # Every pair shares 40 characters and differs only in the final four
    # digits, so Indel similarity is 1 - 4/44 = 0.909 for every pair. A short
    # prefix such as "bank00000" is not dense enough: distant suffixes fall
    # below the threshold and never approach the ceiling.
    names = [f"{'a' * 40}{index:04d}" for index in range(count)]
    counter = CdistCounter()
    restore = counter.install()
    started = time.perf_counter()
    try:
        similarity.find_similar_pairs(names, 0.8, max_pairs)
    except PipelineError as exc:
        outcome = str(exc)
    else:
        outcome = "no error"
    finally:
        restore()
    return {
        "names": count,
        "candidate_pairs": count * (count - 1) // 2,
        "max_pairs": max_pairs,
        "outcome": outcome,
        "seconds": time.perf_counter() - started,
        "comparisons": counter.comparisons,
        "peak_rss_kb": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
    }


def _format_table(rows: list[dict[str, Any]]) -> str:
    header = (
        "| names | candidate pairs | comparisons | matches | time total (s) "
        "| similarity (s) | peak RSS (MiB) |"
    )
    lines = [header, "| ---: | ---: | ---: | ---: | ---: | ---: | ---: |"]
    for row in rows:
        lines.append(
            "| {names:,} | {candidate_pairs:,} | {comparisons:,} | {matches:,} | "
            "{total_seconds:.3f} | {similarity:.3f} | {rss:.1f} |".format(
                **row,
                similarity=row["timings"]["similarity"],
                rss=row["peak_rss_kb"] / 1024,
            )
        )
    return "\n".join(lines)


def _cpu_model() -> str | None:
    """Best-effort CPU model, used only to make result files self-describing."""
    try:
        for line in (
            Path("/proc/cpuinfo").read_text(encoding="utf-8", errors="replace").splitlines()
        ):
            if line.startswith("model name"):
                return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return None


def _dependency_versions() -> dict[str, str | None]:
    """Record the exact installed versions that produced the measurements."""
    versions: dict[str, str | None] = {}
    for package in (
        "phishing-domain-detection",
        "numpy",
        "rapidfuzz",
        "idna",
        "publicsuffixlist",
    ):
        try:
            versions[package] = importlib.metadata.version(package)
        except importlib.metadata.PackageNotFoundError:
            versions[package] = None
    return versions


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sizes", nargs="+", type=int, default=list(DEFAULT_SIZES))
    parser.add_argument("--repeat", type=int, default=3)
    parser.add_argument("--threshold", type=float, default=0.8)
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED)
    parser.add_argument("--output", type=Path, default=None, help="JSON result path")
    parser.add_argument("--data-root", type=Path, default=None)
    parser.add_argument("--max-pairs-probe", action="store_true")
    parser.add_argument("--worker", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--size", type=int, default=0, help=argparse.SUPPRESS)
    parser.add_argument("--data-dir", type=Path, default=None, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)

    if args.worker:
        if args.data_dir is None:
            parser.error("--worker requires --data-dir")
        print(json.dumps(worker(args.data_dir, args.threshold)))
        return 0

    root = args.data_root or Path(tempfile.mkdtemp(prefix="phishing-bench-"))
    rows: list[dict[str, Any]] = []
    datasets: dict[str, Any] = {}
    for size in args.sizes:
        data_dir = root / f"n{size}"
        metadata = prepare_dataset(data_dir, size, args.seed)
        repetitions = [
            _run_worker(size, args.threshold, data_dir) for _ in range(max(1, args.repeat))
        ]
        result = aggregate(repetitions)
        result.update(metadata)
        rows.append(result)
        datasets[str(size)] = metadata
        print(
            f"n={size}: {result['total_seconds']:.3f}s, "
            f"{result['comparisons']:,} comparisons, {result['matches']} matches",
            file=sys.stderr,
        )

    payload: dict[str, Any] = {
        "environment": {
            "python": sys.version,
            "platform": sys.platform,
            "platform_release": platform.platform(),
            "machine": platform.machine(),
            "processor": platform.processor(),
            "cpu_model": _cpu_model(),
            "cpu_count": os.cpu_count(),
            "dependencies": _dependency_versions(),
        },
        "settings": {
            "threshold": args.threshold,
            "repeat": args.repeat,
            "seed": args.seed,
        },
        "datasets": datasets,
        "results": rows,
    }
    if args.max_pairs_probe:
        payload["max_pairs_probe"] = probe_max_pairs(4_000, 1_000_000)
    if args.output:
        args.output.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(_format_table(rows))
    if "max_pairs_probe" in payload:
        print("\nMAX_PAIRS probe:\n" + json.dumps(payload["max_pairs_probe"], indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
