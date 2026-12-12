# Passive enrichment: design and approval gates

Status: **design only**. No provider adapter, network call or dependency is
implemented. The core detector remains offline and deterministic.

## 1. Purpose and invariants

Enrichment is a sidecar, not a detection stage.

- Detection modules must never import enrichment code.
- Enrichment is disabled by default and runs only through a separate
  `phishing-enrich` command, never inside `phishing-pipeline`.
- Provided facts and derived signals never change candidates, scores, clusters,
  base selections, suspect output or `reference_status`.
- Enrichment never promotes a candidate to malicious. A single source hit is one
  signal, not a verdict.
- Missing data is `unknown`, not benign. A provider error is an explicit status,
  not an empty value.
- No active interaction with suspected infrastructure happens without explicit
  approval. Live DNS is separately gated from passive/RDAP retrieval.
- Live retrieval is not byte-identical; deterministic operation is cache replay.

## 2. Facts, signals and hypotheses

- **Fact**: a provider value with provider, version, query, retrieval time and
  source field. It is evidence, not an interpretation.
- **Signal**: a deterministic derivation with method, threshold and input
  references. A signal is not a probability and is not automatically a verdict.
- **Hypothesis**: analyst-facing interpretation. Out of scope for this layer.

## 3. Source semantics

### RDAP

Registration, expiry, registrar, status, nameserver, DNSSEC and availability.
Registration time is not first-seen, certificate issuance or CT entry time.
An RDAP `404` is `not_found`, not "available" and not "benign". Do not retain
registrant personal data.

### DNS

Prefer passive/offline snapshots. Live DNS requires `--allow-active-dns` and
`--online`. Facts may include A, AAAA, MX, NS, CNAME, TXT and RCODE. `NXDOMAIN`
is not benign; `SERVFAIL`/timeout is `unavailable`. TXT is arbitrary bytes and
must be length-capped and control-character checked.

### ASN / infrastructure

Prefer a versioned offline IP-to-ASN dataset. Store ASN, prefix, country and
dataset version. Shared hosting or infrastructure is weak context, never proof
of common ownership.

### Threat-intelligence feeds

Evaluate but do not auto-enable: URLhaus, OpenPhish, PhishTank, OTX and similar.
Record terms, licence, attribution, cadence, rate limits, expiry and confidence
semantics. Absence from a feed is not benign. Prefer bulk downloads over sending
the project corpus to a third party.

## 4. Architecture

```text
phishing-enrich CLI
        |
        v
enrichment core (normalization, status mapping, cache, signals, CSV)
        |
        v
EnrichmentProvider protocol
        |
        +-- NoopProvider (default; approval_missing)
        +-- RDAP adapter
        +-- DNS adapter
        +-- ASN adapter
        +-- TI adapter
                    |
                    v
               Transport (injected; fake in tests)
```

The core owns normalization, status mapping, serialization and signals. Adapters
never write CSV and never touch detection outputs. `NoopProvider` is the default
and returns `skipped` / `approval_missing`.

## 5. Enrichment output

`enrichment.csv` is owned by the enrichment layer, one row per
`(enrichment_id, record_kind, field)`:

```text
enrichment_id, subject, subject_type, record_kind, provider, provider_version,
query, retrieved_at, status, field, value, value_type, observed_at, time_basis,
valid_from, valid_to, confidence, confidence_semantics, method, threshold,
input_refs, source_field, source_status, cache_key, response_sha256,
missing_reason
```

`record_kind` is `fact` or `signal`. Status values are `ok`, `not_found`,
`unavailable`, `timeout`, `rate_limited`, `error`, `skipped`, `stale`.

Recommended signals: `domain_age_days` (`rdap_registration_delta_v1`),
`newly_registered` (proposed 30-day threshold) and `ti_source_hit`
(`exact_match_v1`). Corroborated infrastructure signals are deferred.

Writers apply `safe_cell` and length caps. Readers are strict, use
`PipelineError`/`short_repr`, and reject unsafe cells. No raw provider bodies or
registrant PII are stored in the CSV.

## 6. Cache and retention

- Explicit `--cache-dir` (proposed `.cache/phishing-enrichment/`, gitignored).
- Atomic JSON cache keyed by provider, version, query and requested fields.
- Cache entries are untrusted: validate schema and digest on read.
- `--cache-only` must never open a socket.
- Expired replay is marked `stale`, not silently treated as fresh.
- Proposed TTLs: RDAP registration 30 days, RDAP status/NS 1 day, live DNS 1
  hour, passive DNS 24 hours, ASN dataset versioned, TI feed cadence.
- Cache bodies 30 days; enrichment rows append-idempotent by `enrichment_id`;
  `--retention-days N` with `0` meaning all. Pruning is refused when
  `retrieved_at` is unknown. Never order by file mtime.
- Cache and enrichment output are never committed.

## 7. Failure isolation

- One failure affects one subject/provider and becomes a status row.
- Proposed per-request timeout 10 s, at most 2 retries, token bucket and a global
  deadline.
- `--max-subjects` (proposed 1000) fails loudly; response and value sizes are
  capped.
- Sequential by default. Exit 0 if at least one provider completed; exit 1 if all
  failed or `--strict` sees failures. `not_found` and `skipped` are not failures.

## 8. CLI sketch

```text
phishing-enrich
  --input suspect_domains.csv --subject-column new_domain
  --subjects-file FILE --subject-type domain
  --provider noop|rdap|dns|asn|ti:<name>   (repeatable; noop default)
  --output enrichment.csv
  --cache-dir DIR --cache-only --cache-ttl SECONDS
  --online --allow-active-dns
  --timeout SECONDS --max-retries N --rate-limit N
  --max-subjects N --strict --retention-days N
  --data-dir DIR -v
```

Secrets come only from environment variables or a `0600` file, never CLI flags,
CSV cells or logs. `--online` and `--allow-active-dns` are explicit.

## 9. Offline test plan

- Provider contract with a fake transport: 200, 404, 429, 500, timeout, malformed
  and oversized responses.
- Fake clock for TTL, retry/backoff and deadline behaviour.
- Cache replay is byte-identical; tampered cache is rejected.
- Per-subject/provider failure isolation.
- Security sweep: formula/control injection, length caps, hash and schema
  validation.
- Determinism with cache; no network access by default.
- CLI exit codes.
- Live provider tests are manual and opt-in only.

## 10. Approval gates

| Gate | Decision needed |
| :--- | :--- |
| G1 | Which provider, fields and subject types |
| G2 | Terms, licence, attribution and redistribution |
| G3 | Credentials, account, paid tier and cost |
| G4 | Whether hostnames may be sent externally |
| G5 | Whether active DNS/interaction is permitted |
| G6 | Retention/privacy limits for cache and output |
| G7 | Permission to run live provider tests |
| G8 | Feed semantics: hit meaning, expiry and confidence |

Phase 6A (offline adapter contract, NoopProvider, cache, schema and fake
transport) needs no external approval. Phase 6B (a live RDAP/DNS/ASN/TI adapter)
starts only after the relevant gates are approved.
