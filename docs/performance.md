# Performance and scale

This document records the Phase 4 measurements and the decisions that followed.
Every number here was measured on the machine and inputs described below; no
number is an estimate unless it is explicitly labelled as one.

## Environment

- AMD Ryzen 5 PRO 5675U, 6 cores / 12 threads, 30 GiB RAM
- Linux 6.8.0-155-generic
- Python 3.12.3 in the project `.venv`
- NumPy 2.5.5, RapidFuzz 3.14.7, idna 3.21,
  publicsuffixlist 1.1.2.20261209
- Project installed editable from `src/`

## Dataset and method

`benchmarks/benchmark_scaling.py` generates deterministic synthetic data. It
writes the same shapes the real pipeline consumes: one `crt.sh` JSON record in
which `name_value` contains all domains, plus 200 mutated `new_domains.txt`
entries. One in every 100 names is replaced by a one-character variant of
another name so that every size has a small, known set of matches.

Dataset generation is timed separately in `generation_seconds` and is never
included in a stage timing. Each measured pipeline run imports the production
modules and executes the six stages in order, timing each stage including its
writer. The timing run runs without `tracemalloc`; a separate memory run uses
`tracemalloc` and peak RSS (`ru_maxrss`), and the report keeps those values
apart from wall-clock time. Each repeat runs in a fresh subprocess, and reported
times are medians over three repeats unless stated otherwise.

`process.cdist` is wrapped **in the benchmark worker only** to count query ×
choice cells and cdist calls. Production code is not modified for measurement.
The default threshold is 0.8. The benchmark now records the Python version,
platform, CPU model/count and exact dependency versions in each result JSON.

Reproduce the main table:

```bash
.venv/bin/python benchmarks/benchmark_scaling.py \
  --repeat 3 --max-pairs-probe \
  --output benchmarks/results/upper-triangle-2026-12-10.json
```

Reproduce the larger inputs:

```bash
.venv/bin/python benchmarks/benchmark_scaling.py \
  --sizes 16000 24000 --repeat 2 \
  --output benchmarks/results/limits-2026-12-10.json
```

## Baseline and result

Before Phase 4, `find_similar_pairs` compared every band with **all** names.
RapidFuzz `cdist` therefore scored the full `n × n` matrix, including the
lower-left half and the diagonal, only to mask those cells afterwards. The
production change scores each band against `names[start:]` instead: the upper
triangle is exact, while the masked duplicate half is never computed.

Raw results are in `benchmarks/results/`:

- `baseline-2026-12-10.json` — before the change
- `upper-triangle-2026-12-10.json` — after the change
- `limits-2026-12-10.json` — larger inputs after the change

| Names | Candidate pairs | Scored cells before | Scored cells after | Total before (s) | Total after (s) | Similarity before (s) | Similarity after (s) | Peak RSS after (MiB) |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 500 | 124,750 | 250,000 | 187,536 | 0.018 | 0.015 | 0.006 | 0.004 | 38.7 |
| 1,000 | 499,500 | 1,000,000 | 625,216 | 0.039 | 0.030 | 0.018 | 0.011 | 41.5 |
| 2,000 | 1,999,000 | 4,000,000 | 2,251,008 | 0.105 | 0.070 | 0.065 | 0.034 | 46.8 |
| 3,000 | 4,498,500 | 9,000,000 | 4,877,376 | 0.188 | 0.119 | 0.134 | 0.067 | 51.2 |
| 5,000 | 12,497,500 | 25,000,000 | 13,131,840 | 0.436 | 0.268 | 0.349 | 0.185 | 61.1 |
| 8,000 | 31,996,000 | 64,000,000 | 33,017,856 | 1.009 | 0.621 | 0.867 | 0.482 | 76.1 |
| 12,000 | 71,994,000 | 144,000,000 | 73,532,416 | 2.317 | 1.235 | 2.100 | 1.028 | 95.9 |

At 12,000 names the total time is **1.9× lower**, similarity scoring is
**2.0× faster**, and the pair list is unchanged: 114 matches before and after.
All correctness tests compare against a brute-force `itertools.combinations`
reference, and the goldens in `tests/test_pipeline.py` did not change.

### Larger inputs

| Names | Candidate pairs | Comparisons | Matches | Total (s) | Similarity (s) | Peak RSS (MiB) |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 16,000 | 127,992,000 | 130,039,808 | 171 | 2.094 | 1.806 | 116.2 |
| 24,000 | 287,988,000 | 291,065,856 | 260 | 5.137 | 4.734 | 163.7 |

The 24,000-name run still completes in under six seconds with a 164 MiB peak,
but the quadratic growth is clear. These are synthetic random labels; a real
corpus has different length and similarity distributions, so do not treat them
as a capacity guarantee.

## Where the time goes

At 12,000 names, medians from the after-run:

| Stage | Time (s) | Share |
| :--- | ---: | ---: |
| Extract | 0.117 | 9.4% |
| Preprocess | 0.076 | 6.2% |
| Similarity | 1.028 | 83.2% |
| Clustering | 0.0005 | <0.1% |
| Base selection | 0.0021 | 0.2% |
| New-domain detection | 0.0117 | 0.9% |

Similarity dominates, and within it `process.cdist` dominates. Graph building,
connected components, sorting and CSV writing are negligible at the measured
sizes, so optimising them would not be justified by the profile.

These measurements cover the original six-stage scoring path. The Phase 5
observation builder is linear in certificate/SAN count and writes two additional
CSV tables. On the bundled dump the whole `phishing-pipeline` run takes about
0.5 s on a fresh data directory; a rerun that validates and merges the existing
observation tables takes about 1.3 s. It does not change the quadratic similarity
asymptotics.

## Complexity

- Candidate pairs are `n(n-1)/2`; this is inherent to the current exact
  definition of the detector.
- Before the change, each band of `BLOCK_SIZE` rows (256) was scored against all
  `n` names, so the number of scored cells was `n²`.
- After the change, band `k` is scored against `n - start_k` names. For
  `n` a multiple of `B`, the total is `n²/2 + nB/2`: the upper triangle plus a
  band-sized overhead. At 12,000 names that is 73.5M cells instead of 144M.
- A hard `MAX_NAMES` ceiling (100,000) rejects inputs whose live band matrix would exceed roughly 205 MiB before allocation; it complements `MAX_PAIRS`, which bounds retained pairs.
- The live score matrix is bounded by `B × n` cells, or `8 × B × n` bytes for
  `float64`: 24.6 MiB at 12,000 names and 49.2 MiB at 24,000. The full matrix is
  never allocated.
- The retained result list is `O(matches)`. `MAX_PAIRS` bounds it and the check
  now happens **before** a band's tuples are materialised, so an over-limit run
  does not first allocate the overflowing band.
- Clustering is `O(V + E)` in the graph representation; base selection and
  detection are linear in the number of cluster members and candidate bases.
  Those stages are not the bottleneck at these sizes.

## MAX_PAIRS behaviour

`MAX_PAIRS` remains 1,000,000 and still fails loudly; it never truncates. The
probe uses 4,000 names that all share a 40-character prefix and differ only in
four digits, so every pair scores about 0.91 and the ceiling is unavoidable.
The probe raises with the documented `--max-pairs` message after 1,982,464
scored cells (about two bands), in 1.00 s, with a 161.5 MiB peak RSS. The peak
is dominated by the roughly 991k pairs the first band legitimately holds before
the second band is rejected; the pre-check prevents a second full band from
being appended.

## Options evaluated but not adopted

| Option | Why not |
| :--- | :--- |
| `score_cutoff` on `process.cdist` | Measured no reliable speed-up. RapidFuzz 3.14.7 retains a score exactly equal to the cutoff, but depending on that boundary would make the documented `>=` contract library-version-sensitive. The explicit comparison is exact and cheap. |
| Exact length blocking | The Indel upper bound `2·min(len1,len2)/(len1+len2)` is exact, and on the bundled names it would leave about 55% of candidate pairs (46% on the 12k synthetic set). A prototype that bucketed by exact length paid more in many small `cdist` calls and output reordering than it saved. A production version would need bounded cross-bucket bands, a sort to restore input order, and careful `MAX_PAIRS` checks. The measured benefit did not justify that complexity in this phase. |
| Prefix / character n-gram / LSH blocking | Approximate. It can drop true matches, and the project has no labelled recall dataset yet. The roadmap forbids enabling it without measured recall loss; it remains future work. |
| More bands / different `BLOCK_SIZE` | 256 was previously measured as the best cache/overhead point. The upper-triangle change keeps that bound and does not change the constant. |
| Parallel `process.cdist(workers=…)` | An exploratory 4-thread run took 0.56 s at 12,000 names versus 0.97 s single-threaded, but it is not enabled: changing default CPU consumption is a product decision, and the project currently favours predictable single-process resource use. It is a candidate for an explicit opt-in later. |
| Graph or export optimisation | Profiling shows those stages are already below 0.1% of the run at the measured sizes. |

## Reproducibility notes

- Synthetic generation is seeded (`--seed`, default `20261210`) and uses no
  network access.
- The benchmark never reads `data/` unless asked; its temporary inputs live
  under the system temporary directory.
- Stage outputs are deterministic for the same input and threshold. The
  similarity change preserves the exact ordered output contract.
- Results depend on CPU, Python, RapidFuzz and NumPy versions; include the JSON
  alongside any reported number.
