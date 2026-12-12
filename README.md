<div align="center">

# 🛡️ Similarity-Based Phishing Domain Detection

**A modular Python pipeline that flags typosquatting domains from Certificate Transparency logs.**

[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg?style=flat-square)](https://opensource.org/licenses/MIT)
[![CI](https://img.shields.io/github/actions/workflow/status/Ghostalex07/phishing-domain-detection/ci.yml?style=flat-square)](https://github.com/Ghostalex07/phishing-domain-detection/actions)

</div>

---

## 📌 Overview

Phishing campaigns frequently rely on **typosquatting** — registering lookalike domains such as `googIe.com` instead of `google.com`. This project shows how a small set of lightweight signals can surface these threats from **public Certificate Transparency (CT) logs**:

1. **Extract** registrable domains from raw `crt.sh` JSON dumps.
2. **Preprocess** the domains into normalized, countable "names".
3. **Score** every pair of names with a **normalized edit-distance** ratio.
4. **Cluster** similar names with graph **connected components**.
5. **Select** a representative *candidate* domain per cluster.
6. **Monitor** candidate domain lists and flag high-similarity or substring matches, recording the rule and threshold that flagged each one.

It is designed to be *explainable*: every suspicion carries a concrete matched base, a similarity score, the rule that fired and the threshold in force. None of those is a probability or a verdict.

---

## 🚀 Quickstart

```bash
# 1. Clone the repository
git clone https://github.com/Ghostalex07/phishing-domain-detection
cd phishing-domain-detection

# 2. Create a virtual environment (recommended)
python -m venv .venv
source .venv/bin/activate

# 3. Install the package with dev dependencies
make install-dev          # or: pip install -e ".[dev]"

# 4. Run the complete pipeline (extraction -> suspects report)
make pipeline             # or: phishing-pipeline
```

The pipeline reads from and writes to `data/`, producing the six detection
outputs plus the additive `certificates.csv` and `observations.csv` tables. The
separate `make lifecycle` command derives `hostname_lifecycle.csv` from those
tables.

---

## 🧭 Usage

Every step ships as its own CLI tool (and as a console script once installed).
Run any of them with `--help` for the full list of options.

| Command | What it does | Default input | Default output |
| :--- | :--- | :--- | :--- |
| `phishing-extract` | Parse a crt.sh dump; write domains and observation tables | `crtsh_raw.json` | `domains_raw.txt`, `certificates.csv`, `observations.csv` |
| `phishing-preprocess` | Normalize domains and count primary labels | `domains_raw.txt` | `domains_clean.csv` |
| `phishing-similarity` | Find pairs above a name-similarity threshold | `domains_clean.csv` | `similar_pairs.csv` |
| `phishing-cluster` | Group pairs into clusters (connected components) | `similar_pairs.csv` | `clusters.txt` |
| `phishing-base` | Pick a representative base domain per cluster | `clusters.txt` + `domains_clean.csv` | `base_domains.csv` |
| `phishing-detect` | Flag candidate domains that resemble a base | `base_domains.csv` + `new_domains.txt` | `suspect_domains.csv` |
| `phishing-lifecycle` | Derive CT/system hostname bounds from the observation tables | `certificates.csv` + `observations.csv` | `hostname_lifecycle.csv` |
| `phishing-evaluate` | Score suspect predictions against a strict labelled ground-truth CSV | `ground_truth.csv` + `suspect_domains.csv` | stdout / `--json` |
| `phishing-pipeline` | Execute steps 1-6 in one shot | — | — |

Example — a single step with a custom threshold and output path:

```bash
phishing-similarity --threshold 0.85 --output /tmp/pairs.csv
```

`phishing-extract` and `phishing-pipeline` accept an explicit
`--collected-at 2026-12-12T10:00:00Z`; omit it when the dump has no trustworthy
collection time. The bundled dump intentionally leaves it empty.

Observation persistence is append-only by default and idempotent for the same
collection. `--observations-mode replace` discards older collections;
`--retain-collections N` keeps the newest N timestamped collections (`0`, the
default, keeps all). Retention refuses to order or prune collections whose
`collected_at` is unknown.

All tools accept `--data-dir <path>` to point at a different dataset directory and
`-v` for debug logging.

### Tuning the thresholds

- `--pair-threshold` (default `0.8`) controls how strictly names are paired during clustering.
- `--detect-threshold` (default `0.75`) controls how strictly a candidate domain must resemble a base to be flagged.

Lower thresholds capture more candidates (with more false positives); higher thresholds are stricter.

---

## 📊 Example Results

The system cleanly surfaces common typosquatting patterns from a small list of
candidate domains:

| New Domain | Matched Base | Similarity | Method | Threshold |
| :--- | :--- | :--- | :--- | :--- |
| `absbok.com` | `absbook` | **0.92** | `edit_similarity` | 0.75 |
| `addax-tactical.net` | `addaxtactical` | **0.96** | `edit_similarity` | 0.75 |
| `ramarketing-secure.org` | `ramarketing` | **0.76** | `edit_similarity` | 0.75 |
| `ad-digital-login.com` | `ad-digital` | **0.77** | `edit_similarity` | 0.75 |

A row flagged only by the substring rule has `method=substring_match` and a
similarity that may be below the threshold; that is intentional, and the method
column is what makes it auditable. A high score is a lexical observation, not
evidence that the domain is malicious.

### Output schemas

`base_domains.csv` records why each representative was chosen:

| Column | Meaning |
| :--- | :--- |
| `cluster_id` | 1-based cluster number from `clusters.txt` |
| `base_domain` | Selected representative label |
| `members` | Cluster members, joined with `\|` |
| `cluster_size` | Number of members (large values hint at chaining) |
| `selection_reason` | `shortest_name`, `shortest_name+frequency` or `shortest_name+frequency+alphabetical` |
| `reference_status` | Always `candidate` for automatic selection; not a verified brand |

`suspect_domains.csv` records the rule behind every row:

| Column | Meaning |
| :--- | :--- |
| `new_domain` | Normalized full hostname |
| `matched_base` | Candidate base it was compared against |
| `similarity` | Indel normalized similarity, `0.0`–`1.0` |
| `method` | `edit_similarity` or `substring_match` |
| `threshold` | Detection threshold in force for that run |

Both schemas are additive: the first three columns of `suspect_domains.csv` and
the first three of `base_domains.csv` are unchanged from earlier releases.

`certificates.csv` and `observations.csv` preserve CT evidence without changing
the six detection outputs:

| `certificates.csv` column | Meaning |
| :--- | :--- |
| `collection_id` | SHA-256 of the exact input bytes plus optional `collected_at` |
| `certificate_id` | crt.sh `id`; joins to `observations.csv` |
| `common_name` | Source CN metadata; never used as a hostname |
| `issuer_ca_id`, `issuer_name` | Source issuer fields, empty if absent |
| `not_before`, `not_after` | Validity bounds, preserved as source text |
| `entry_timestamp` | CT log acceptance time, not issuance or collection |
| `source` | `crt.sh` |
| `collected_at` | Explicit system collection time, empty when unknown |

| `observations.csv` column | Meaning |
| :--- | :--- |
| `collection_id`, `certificate_id` | Composite key joining to the certificate |
| `hostname_raw` | Original accepted SAN line, preserving case/wildcard |
| `hostname_normalized` | Canonical ASCII/punycode hostname |
| `registrable_domain` | eTLD+1 from the bundled PSL |

`hostname_lifecycle.csv` is derived by `phishing-lifecycle`:
`hostname_normalized, registrable_domain, ct_first_entry, ct_last_entry,
certificate_count, issuer_count, system_first_observed, system_last_observed,
observation_count, collection_count`. CT bounds come only from `entry_timestamp`;
`system_*` bounds come only from `collected_at` and stay empty when it is unknown.
`certificate_count` counts distinct `(source, certificate_id)` identities, so the
same certificate seen in two collections is one certificate, not two.

`pipeline_state.json` is generated runtime state (Git-ignored), not a dataset. It
records the run identity and how far the last run got:

| Field | Meaning |
| :--- | :--- |
| `schema_version` | Manifest layout version |
| `input_sha256` | SHA-256 of the exact crt.sh input bytes |
| `pair_threshold`, `detect_threshold`, `collected_at` | Configuration used for the run |
| `status` | `running`, `complete` or `failed` |
| `steps` | Ordered steps 1-6, each `pending`, `ok` or `failed` |
| `steps[].outputs` | `filename` and `sha256` of every output that existed when the step finished |

The manifest is written atomically and updated after every step, so a crash or
`Ctrl-C` leaves `status=failed` with the completed prefix marked `ok`. A failed
run **never deletes or truncates** earlier outputs; consumers must read the
manifest and reject downstream files that are missing from the completed prefix
or whose hash does not match. The manifest contains no wall-clock timestamp and
no absolute paths, so two identical runs produce byte-identical manifests.

---

## 📂 Repository Structure

```text
phishing-domain-detection/
├── .github/workflows/       # CI: lint, typecheck, unit tests, full pipeline
├── data/                    # Input CT logs and every intermediate/result file
├── benchmarks/              # Reproducible scaling benchmark and raw results
├── docs/                    # Project documentation (performance, temporal model)
├── src/phishing_domain_detection/
│   ├── cli.py               # Shared CLI helpers (logging, data dir, paths)
│   ├── hostname.py          # Host normalization and registrable-domain logic
│   ├── extract_domains.py   # Step 1: crt.sh JSON -> domains + observation tables
│   ├── observations.py      # Additive certificate/hostname observation tables
│   ├── preprocess.py        # Step 2: domains -> normalized names
│   ├── similarity.py        # Step 3: exact upper-triangle name scoring
│   ├── clustering.py        # Step 4: connected-component clustering
│   ├── base_domain.py       # Step 5: representative domain per cluster
│   ├── detect_new.py        # Step 6: flag lookalike candidate domains
│   ├── lifecycle.py         # Derived CT/system hostname lifecycle report
│   ├── pipeline.py          # Orchestrator for steps 1-6 and their run-state manifest
│   └── __main__.py          # `python -m phishing_domain_detection`
├── tests/                   # Unit tests (pytest)
├── Makefile                 # Convenience targets (install, test, pipeline, lifecycle)
├── pyproject.toml           # Packaging, dependencies & console scripts
└── requirements.txt         # Runtime dependencies (mirrors pyproject)
```

---

## 🧪 Testing

```bash
make test          # or: python -m pytest
```

The suite (846 tests) covers every stage — extraction, counting, similarity,
clustering, base selection, detection, the additive observation schema, retention,
the lifecycle report, the run-state manifest and the end-to-end pipeline — with
small synthetic inputs, so no network access or large dataset is required. The similarity tests check the
batched scorer against a brute-force reference implementation, which is what keeps
the upper-triangle optimisation honest. The observation tests verify deterministic
collection IDs, timestamp semantics, strict readers, idempotent append/retention and
byte-identical preservation of the six detection outputs.

---

## 🛠️ Tech Stack

* **Python 3.10+**
* **rapidfuzz** — `Indel` similarity plus `process.cdist` for vectorised scoring
* **numpy** — score matrices, processed in fixed-size bands
* **idna** — IDNA2008/UTS #46 conversion of internationalized names to punycode
* **publicsuffixlist** — an offline Public Suffix List snapshot bundled with the package
* **Graph theory (BFS / connected components)** — cluster formation
* **Plain JSON/CSV** — no database or server required

---

## ⚡ Performance

Step 3 is the only quadratic stage, so it gets the attention. It scores the
upper triangle of the name matrix in batches of 256 rows with `process.cdist`,
so the duplicate lower-left half is never computed and the diagonal is discarded
by the mask:

| Implementation | Scored cells on 3,000 names | Similarity time |
| :--- | ---: | ---: |
| Full `n × n` matrix | 9,000,000 | ~0.13 s |
| Upper triangle (current) | 4,877,376 | ~0.07 s |

The whole pipeline runs end to end in **~0.5 s** on a fresh data directory with
the bundled 3,009 names, including observation extraction and loading the bundled
Public Suffix List. A rerun that validates and merges the existing observation
tables takes about **1.3 s**; the extra time buys idempotence and strict reader
checks. The upper-triangle change is exact: matches, scores and output order are
identical to the brute-force reference. Larger inputs, stage breakdowns, the
`MAX_PAIRS` probe, and the optimisations that were rejected (including approximate
blocking) are documented in [`docs/performance.md`](docs/performance.md).

---

## 🔐 Input Handling

Every input this tool touches is untrusted: the CT dump is scraped from a third
party, and the intermediate CSVs are ordinary inputs to the next stage, so a
hand-edited or synced file is untrusted too. These rules hold throughout:

- **Readers validate.** Full hostnames go through `hostname.normalize`, single
  labels through `hostname.normalize_label`, and a bad cell is a hard error
  rather than a skipped row. Validation includes DNS label/total length limits,
  IDNA validity, punycode round-tripping and a plausible TLD. That is what stops
  a formula-shaped domain in `base_domains.csv` from being carried into the
  report.
- **Writers escape.** Every generated output runs `hostname.safe_cell`, so no
  cell can start with `=`, `+`, `-` or `@` — the prefixes a spreadsheet would
  evaluate as a formula — and no cell can inject a new record into
  `clusters.txt` with an embedded newline. Certificate metadata is escaped too;
  observation readers reject a cell that is not already inert.
- **Errors stay bounded.** Reader errors quote the offending value with
  `cli.short_repr`, capped at 80 characters, so one huge or control-character
  packed cell cannot flood the terminal or forge log lines.
- **Inputs are bounded.** Whole-file readers (the CT dump, the observation
  tables and the candidate list) check `cli.MAX_INPUT_BYTES` (512 MiB) from
  `stat` before allocating and from the actual bytes read afterwards, and raise
  a `PipelineError` instead of exhausting memory. The oversized file is never
  silently truncated, so a partial dump cannot be mistaken for complete
  evidence. The raw domain list is streamed line by line rather than slurped.
- **Concurrent appends are serialized.** Merging a collection into the
  observation tables takes an exclusive, non-blocking advisory lock on
  `<certificates>.lock`. A second pipeline or enrichment run that holds the lock
  fails with an actionable `PipelineError` instead of interleaving a
  read-merge-write and silently dropping one run's evidence. The empty lock file
  is left in place; the lock lives on the descriptor, not the file contents.
- **Run state is explicit and non-destructive.** `pipeline_state.json` marks
  each stage `ok`/`failed` and hashes its outputs. A failed run is reported, not
  papered over: no output is deleted or truncated, so a consumer must check the
  manifest status instead of assuming the files in `data/` are current.

Step 3 also refuses to hold more than `MAX_PAIRS` (1M) pairs and fails loudly if
it would, before appending an overflowing band. The work is quadratic by nature,
and an attacker registering typo variants against one brand controls exactly
that.

---

## ⚠️ Limitations & Next Steps

* Step 3 is still **O(n²)** in the number of names. A separate `MAX_NAMES` ceiling (100,000) refuses an input whose live band matrix would exceed roughly 205 MiB, before `cdist` allocates it. The upper-triangle change
  roughly halves the scored cells, but the asymptotics are unchanged; corpora
  in the millions would need exact blocking or an approximate candidate
  generator with measured recall, not just a faster score matrix. See
  [`docs/performance.md`](docs/performance.md).
* Registrable domains are resolved with the bundled **Public Suffix List**, so
  multi-label, wildcard and private suffixes (`com.ar`, `ide.kyoto.jp`,
  `github.io`) are handled offline. Two caveats remain: the list is a snapshot
  rather than a live update, and a small curated table intentionally overrides
  it for suffixes such as `sch.uk`, where the PSL wildcard would otherwise make
  each school its own public suffix. Update the dependency to refresh the list.
* Internationalized names are converted with **IDNA2008 + UTS #46** and analysed
  in punycode form. Two names that are visually confusable in Unicode are not
  compared as Unicode: the pipeline compares their ASCII forms. Confusable
  analysis is future work, not a current guarantee.
* Base selection takes the **shortest** cluster member, which assumes the
  legitimate domain is the shortest one. The chosen name is written with
  `reference_status=candidate` and a `selection_reason`; it is never treated as
  a verified brand.
* Clusters are **connected components**: a chain of pairwise links can join two
  names that do not resemble each other directly. `cluster_size` exposes
  suspiciously large clusters, but there is no weak-bridge or cohesion metric
  yet.
* Substring matches bypass the similarity threshold by design, so
  `suspect_domains.csv` can contain rows whose score is below `--detect-threshold`.
  Filter on `method`, not just on the score or on the presence of a row.
* Thresholds are best tuned against a labeled dataset of real phishing and
  benign domains. The project does not yet ship or measure such a dataset, so
  no precision/recall figures are claimed.
* The bundled CT dump is a **one-day 2013 snapshot** with no collection
  timestamp. The pipeline now preserves per-certificate and per-hostname
  observations and can derive `hostname_lifecycle.csv`, but all bundled
  `collected_at`/`system_*` values are empty. The project therefore does not claim
  domain first-seen, registration time or certificate issuance time. The audit,
  timestamp semantics and additive observation model are in
  [`docs/temporal-intelligence.md`](docs/temporal-intelligence.md).
* Repeated collections are **append-only by default** and can be bounded with
  `--retain-collections N`; `replace` and `0` are explicit choices. Raw JSON dumps
  are not retained by this tool, and retention refuses to prune collections whose
  `collected_at` is unknown rather than guessing their order.

---

## 📄 License

Distributed under the **MIT License**. See [LICENSE](LICENSE) for details.