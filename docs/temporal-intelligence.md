# Temporal intelligence: crt.sh audit and observation model

Status: **Units 1-5 implemented** (schema, offline extraction, CLI/pipeline
integration, read-only lifecycle report and an explicit retention policy). The
six original detection outputs are byte-identical; the observation tables and
lifecycle report are additive.

## 1. Executive summary

The bundled `data/crtsh_raw.json` is a **2,864-record crt.sh export** whose
records contain ten fields, including `entry_timestamp`, `not_before`,
`not_after`, `issuer_name`, `common_name`, `name_value` and `id`. The fields
exist, but they do **not** provide a usable observation history:

- 2,863 of the 2,864 records have an `entry_timestamp` on **2013-03-26**; one
  record is dated **2015-09-29**.
- There is no collection/retrieval timestamp anywhere in the file, and the
  file's mtime or the Git commit date is not evidence of when crt.sh was
  queried.
- The six-output detection path does not consume temporal or certificate fields;
  it reduces the dump to a set of 3,022 registrable domains, then to 3,009
  primary labels with counts. The additive observation layer now preserves those
  fields alongside the unchanged detection outputs.

Consequently, from the bundled data we can reconstruct **CT log entry times per
certificate**, certificate validity windows and some repeated certificates. We
cannot reconstruct domain registration, certificate issuance time, first
appearance of a domain, current liveness, or a genuine "first/last observed by
this system" timeline. Those claims require additional collections with an
explicit collection timestamp.

The additive observation layer is now implemented for Units 1-5: one
`certificates.csv` row per CT certificate and one `observations.csv` row per
accepted certificate-hostname pair. Existing pipeline outputs stay unchanged.
Collection time is supplied explicitly and remains empty for the bundled dump;
it is never invented from `entry_timestamp`, file mtime or Git metadata.

## 2. What the repository actually contains

### 2.1 File-level evidence

| Fact | Value |
| :--- | :--- |
| File | `data/crtsh_raw.json` |
| Size | 1,207,604 bytes |
| SHA-256 | `493d2836f4d51d4aad18bb0bc48236ac5791079dea46be31cf10079c97407675` |
| Top-level type | JSON array |
| Records | 2,864 |
| Documented query (PDF) | `https://crt.sh/?q=%.com&output=json` |
| Query/collection metadata in file | none |

The PDF in `docs/` states a `%.com` query, but the dump contains 21 registrable
domains outside `.com`, including `ecomlogistics.net`, `fisc.com.tw`,
`seat.com.cn` and `mascus.com.br`. The stated query therefore cannot be treated
as a verified description of this exact dump, and the dump is not a reproducible
export without its query and retrieval time.

The raw file mtime is `2026-09-16 10:09:08 +0200`; the repository's initial
commit is dated `2026-02-12`. Neither is a collection timestamp: mtime changes
on checkout/copy, and a commit date records a Git operation, not a crt.sh query.

### 2.2 Record schema

Every one of the 2,864 records has all ten fields below. All values are present
and non-empty; there are no nulls.

| Field | Observed type | Temporal? | Notes |
| :--- | :--- | :--- | :--- |
| `issuer_ca_id` | integer | no | 93 distinct values |
| `issuer_name` | string | no | 93 distinct values |
| `common_name` | string | no | 2,863 distinct; 3 are not valid hostnames |
| `name_value` | string | no | newline-separated SANs and, sometimes, prose/URLs/emails |
| `id` | integer | no | 2,864 distinct; crt.sh certificate identifier in this dump |
| `entry_timestamp` | string | yes | naive ISO 8601, millisecond precision |
| `not_before` | string | yes | naive ISO 8601, second precision |
| `not_after` | string | yes | naive ISO 8601, second precision |
| `serial_number` | string | no | 2,864 distinct |
| `result_count` | integer | no | not used by this project; meaning is not documented here |

`id` and `serial_number` are both unique in this dump. `entry_timestamp` is not
unique: only 2,161 distinct values remain after 703 duplicate timestamps, which
is consistent with bulk log ingestion. A timestamp is therefore not a
certificate key.

### 2.3 Temporal ranges

| Field | Minimum | Maximum | Interpretation |
| :--- | :--- | :--- | :--- |
| `entry_timestamp` | `2013-03-26T00:37:32.899` | `2015-09-29T22:21:21.988` | CT log entry/acceptance time |
| `not_before` | `2006-12-01T12:00:00` | `2013-02-20T13:34:51` | certificate validity start |
| `not_after` | `2013-03-21T23:59:59` | `2013-12-31T23:59:59` | certificate validity end |

All 2,864 records have `not_after >= not_before`. Validity length ranges from
79.8 to 2,556.5 days (median 368.9 days), so the dump mixes ordinary
one-year certificates with a few long-lived certificates.

There are **34 records whose `entry_timestamp` is later than `not_after`**, and
**no record whose `entry_timestamp` is earlier than `not_before`**. A CT log can
accept a certificate after it has expired; `entry_timestamp` must not be read as
"certificate was valid at this time" or as issuance time.

The timestamps are naive strings: no `Z` and no UTC offset. crt.sh conventionally
reports UTC, but that convention is not encoded in the data and is not proven by
this dump. Any parser must preserve that ambiguity rather than silently adding a
timezone.

### 2.4 Name extraction and current losses

Using the project's current normalization and registrable-domain functions:

| Fact | Value |
| :--- | ---: |
| Accepted certificate-hostname rows in `name_value` | 5,419 |
| Unique normalized hostnames | 5,209 |
| Unique registrable domains | 3,022 |
| Unique primary labels (`domains_clean.csv`) | 3,009 |
| Invalid `name_value` lines dropped | 1,130 |
| Distinct invalid line values | 185 |
| Records with no valid `name_value` line | 14 |
| Records covering more than one registrable domain | 52 |
| Maximum registrable domains in one record | 36 |
| Domains appearing in more than one record | 10 |
| Maximum records for one domain | 4 |

The 1,130 dropped lines are mostly CA disclaimers, URLs and email addresses
(`See www.rapidssl.com/resources/cps (c)12`, `Go to https://...`,
`prdatur@gmail.com`). Dropping them is correct for domain extraction, but they
are still part of the raw evidence and are not retained anywhere.

The 14 records with no valid `name_value` line include a root-CA record whose
`common_name` is `DPWN Root CA R2 PS`, plus real hostnames whose SAN field
contains only an email address, for example `www.rapidpush.net` with
`prdatur@gmail.com`. The current extractor ignores `common_name`, so 28
registrable domains that appear only in `common_name` are absent from
`domains_raw.txt` (for example `rapidpush.net`, `gecko.fr`,
`bmw-online.co.uk` and `guideline.co.kr`). Adding `common_name` as a
hostname source would change domain discovery and therefore the detection
outputs; it must be a separate, explicit policy decision, not a side effect of
adding timestamps.

The 13-domain difference between 3,022 registrable domains and 3,009 labels is
caused by four colliding primary labels:

| Label | Registrable domains collapsed into one count |
| :--- | :--- |
| `mascus` | `mascus.com`, `.com.au`, `.com.br`, `.com.co`, `.com.mx`, `.com.pe`, `.com.tr` |
| `seat` | `seat.com`, `.com.cn`, `.com.gt`, `.com.mt`, `.com.pe`, `.com.qa` |
| `australiangear` | `australiangear.com`, `.com.au` |
| `weichai` | `weichai.com`, `.com.cn` |

`domains_clean.csv` keeps only the first domain for each label plus a count. It
therefore cannot answer "which suffix variant did we see, and when?" even before
looking at timestamps.

### 2.5 What the current pipeline retains

| Stage | Retained | Lost |
| :--- | :--- | :--- |
| `extract_domains` | normalized registrable domains, sorted set | certificate ID, issuer, CN, SAN grouping, validity, CT entry time, raw hostname, collection time |
| `preprocess` | primary label, one example domain, count | suffix variants, certificate linkage, time |
| `similarity` | label pairs and scores | all provenance |
| `clustering` | label clusters | all provenance |
| `base_domain` | candidate representative and reason | all provenance |
| `detect_new` | candidate domain, matched candidate base, score, method, threshold | when either was observed |

The loss happens at step 1: `extract_domains()` returns `set[str]`. The source
record is not carried alongside the domain, so no later stage can recover a
timestamp or certificate identity.

## 3. Timestamp semantics: facts versus interpretations

These are distinct clocks and must never be collapsed into one `date` column.

| Name | Exists in this repo? | What it means | Can we use it for first-seen? |
| :--- | :--- | :--- | :--- |
| Certificate issuance time | no explicit field | when the CA signed/issued the certificate | no; not exposed |
| Certificate validity start (`not_before`) | yes | start of the certificate's validity window | no; it is not issuance and can be backdated/rounded |
| Certificate expiration (`not_after`) | yes | end of the validity window | no; expiration is not observation |
| CT log entry time (`entry_timestamp`) | yes | when the CT log accepted the entry | only as "CT first entry", not domain first appearance |
| Collection/retrieval time | no | when our system imported the dump | no; unknown for this dump |
| First observed by this system | no | earliest known collection time for the hostname | no; no collection metadata |
| Last observed by this system | no | latest known collection time | no; no collection metadata |
| Domain registration time | no | registry creation date | no; requires RDAP/WHOIS or another source |

Facts:

- `entry_timestamp` is a CT log timestamp, not a certificate issuance timestamp.
- `not_before` and `not_after` are validity bounds, not issuance/revocation
  events.
- A record can enter a CT log after `not_after`; 34 records here do.
- The dump has no collection timestamp.
- `entry_timestamp` values are naive; their timezone is not encoded.
- The dump is not a complete CT history: it is a finite export.

Interpretations that the data does **not** support:

- "This domain first appeared on 2013-03-26." The date is when these CT entries
  were logged/accepted, not when the domain was registered or first used.
- "The certificate was issued at `not_before`." `not_before` is a validity
  bound and may be backdated or rounded.
- "The domain was live on that date." CT inclusion does not prove DNS, HTTP or
  current ownership.
- "This is the first time our system saw it." There is no system collection
  record, and one export cannot establish a first observation.
- "This domain is new because its CT entry is recent." CT logging can lag or
  postdate registration, and an old certificate can be logged later.

## 4. What can and cannot be reconstructed

### 4.1 From the bundled dump alone

Can be reconstructed, with clear labels:

- per-certificate `entry_timestamp`, `not_before`, `not_after`, issuer and
  certificate ID;
- per-hostname certificate associations and SAN co-occurrence;
- per-domain number of distinct certificates and issuers;
- the earliest/latest **CT entry** for a hostname in this dump;
- repeated certificates for the ten domains that have more than one record,
  although all but one record are on the same day.

Cannot be reconstructed:

- domain registration time or domain age;
- exact certificate issuance/signing time;
- first appearance of a domain in the real world;
- first or last observation by this project;
- current DNS/HTTP/TLS state or liveness;
- a meaningful time series, because 2,863 records share one day;
- whether a domain appeared after a reference date, except in the weak sense of
  comparing CT entry timestamps inside this single export.

### 4.2 With repeated, timestamped collections

If future runs preserve the same certificate and hostname identity plus an
explicit collection time, the project can later reconstruct:

- system first/last observation per hostname and registrable domain;
- reappearances of a hostname across collections;
- new certificates, issuers and SAN sets over time;
- hostnames that appear after a chosen reference collection;
- certificate lifetime changes and reissuance patterns.

That is a **future capability**, not a property of the bundled data. It also
requires a retention/collection policy, which is a separate product decision.

## 5. Recommended minimum observation model

### 5.1 Why a new format instead of extending the existing CSVs

The existing files are intentionally projections: `domains_clean.csv` is a
label-count table and `base_domains.csv`/`suspect_domains.csv` are findings.
Adding certificate timestamps to them would duplicate certificate metadata on
every row, make the row key ambiguous and break the "one owner per format"
contract.

A new additive layer is cleaner:

- `certificates.csv` — one row per CT certificate record, including records
  that have no usable SAN;
- `observations.csv` — one row per accepted certificate-hostname pair.

This separation matters because 14 records have no valid `name_value` line. If
only a hostname table existed, those certificates would disappear. It also
avoids repeating issuer/validity fields for a certificate that covers 36
registrable domains.

### 5.2 `certificates.csv`

| Column | Required | Why |
| :--- | :--- | :--- |
| `collection_id` | yes | deterministic identity of the collection event; see 5.4 |
| `certificate_id` | yes | crt.sh `id`; links observations to the certificate |
| `common_name` | yes | source CN; may be prose, not necessarily a hostname |
| `issuer_ca_id` | yes | source CA identifier; cheap provenance |
| `issuer_name` | yes | human-readable issuer |
| `not_before` | yes | certificate validity start, preserved as source text |
| `not_after` | yes | certificate validity end, preserved as source text |
| `entry_timestamp` | yes | CT log acceptance time, preserved as source text |
| `source` | yes | `crt.sh` now; allows another source later |
| `collected_at` | yes (may be empty) | when **our system** imported it; empty means unknown |

One row per `(collection_id, certificate_id)`. `serial_number` is omitted from
the minimum because `certificate_id` already identifies the record within a
collection; it can be added later if cross-source certificate matching is
needed. `result_count` is omitted because it is not temporal and its semantics
are not documented in this repository.

In this table "required" means the column is always present. As clarified in
5.6, optional source values such as `common_name`, `issuer_ca_id`,
`issuer_name` and the source timestamps may be empty when the source omitted
them; only identity and timestamp syntax are mandatory.

### 5.3 `observations.csv`

| Column | Required | Why |
| :--- | :--- | :--- |
| `collection_id` | yes | joins to `certificates.csv` |
| `certificate_id` | yes | joins to `certificates.csv` |
| `hostname_raw` | yes | original accepted SAN line; preserves case and wildcard |
| `hostname_normalized` | yes | canonical punycode hostname |
| `registrable_domain` | yes | eTLD+1 used by the detection stages |

One row per `(collection_id, certificate_id, hostname_normalized)`. Duplicate
lines inside one certificate are deduplicated. A wildcard line such as
`*.example.com` is preserved in `hostname_raw`; `hostname_normalized` is
`example.com` under the current `normalize()` semantics.

The `observations.csv` row deliberately does **not** duplicate `source`,
`collected_at`, issuer or validity fields. They are certificate/collection
attributes and belong in `certificates.csv`. This keeps the observation table
small and avoids contradictory copies.

### 5.4 Collection identity and time

The project's determinism rule forbids `datetime.now()` inside a pipeline that
claims byte-identical outputs. Therefore:

- `collected_at` is an explicit input, not an implicit clock read. A CLI caller
  may pass an ISO 8601 timestamp with `Z`/offset; otherwise it is empty.
- `collection_id` is a SHA-256 over the raw input bytes plus the supplied
  `collected_at` value. With the same bytes and same timestamp it is stable;
  with a different timestamp it identifies a different collection event. If
  `collected_at` is empty, the ID is content-based only.
- For `data/crtsh_raw.json`, `collected_at` stays empty. No timestamp is
  invented from `entry_timestamp`, mtime or Git history.
- `entry_timestamp`, `not_before` and `not_after` are stored as source strings,
  not rewritten into a different timezone. This preserves evidence and avoids
  claiming an unproven UTC basis.
- `collected_at`, when present, must be timezone-aware; a naive value is
  rejected. This keeps "system time" separate from the naive source timestamps.

### 5.5 Derived, not stored

Do not store these in the source-of-truth tables:

- `first_observed` / `last_observed`: derive from `collected_at`; both are
  unknown for the bundled dump.
- `ct_first_entry` / `ct_last_entry`: derive from `entry_timestamp`; these are
  CT log times, not domain appearance.
- `certificate_count`: distinct `(source, certificate_id)` identities for the
  hostname, so the same certificate seen in two collections is one certificate.
- `collection_count`: distinct collection IDs in which the hostname was seen.
- `issuer_count`: distinct CA IDs, or issuer names when no CA ID exists.
- `observation_count`: number of observation rows for the hostname.
- `domain_age`, `registration_time`: unavailable without another source.
- `is_wildcard`: derive from `hostname_raw`.
- `hostname_normalized` and `registrable_domain`: technically derivable from
  `hostname_raw`, but storing them makes validation explicit and keeps later
  joins cheap. They are validated against the source value on read.

A later `hostname_lifecycle.csv` can be a derived report:

`hostname_normalized, registrable_domain, ct_first_entry, ct_last_entry,
certificate_count, issuer_count, system_first_observed, system_last_observed,
observation_count`

It must be regenerable from the source tables and must leave unknown fields
empty, never filled with an invented date.

### 5.6 Implemented schema decisions (Units 1-5)

The additive layer is implemented in `src/phishing_domain_detection/observations.py`
with extraction in `src/phishing_domain_detection/extract_domains.py`. These are
the concrete policies the code and tests enforce:

- **Columns are fixed.** `certificates.csv` is
  `collection_id, certificate_id, common_name, issuer_ca_id, issuer_name,
  not_before, not_after, entry_timestamp, source, collected_at`.
  `observations.csv` is
  `collection_id, certificate_id, hostname_raw, hostname_normalized,
  registrable_domain`. The user-facing requirement for an issuer is represented
  by the two documented source columns `issuer_ca_id` and `issuer_name`; no
  single denormalised `issuer` column was invented.
- **Certificate identity is required; optional source values may be empty.**
  Every column is always written. `certificate_id` must be a positive integer
  and `collection_id` must be a 64-character lowercase SHA-256. `common_name`,
  `issuer_ca_id`, `issuer_name` and the three source timestamps may be empty
  when the source omitted them. A present timestamp must parse as ISO 8601, and
  `not_after` must not precede `not_before` when both use the same timezone
  basis. `entry_timestamp` is never compared with validity or collection time.
- **No silent certificate loss.** A record with no valid SAN still produces one
  certificate row. A missing or malformed `id`, a non-object record, or invalid
  timestamp syntax is a `PipelineError`; the extractor does not skip it.
- **`common_name` is metadata only.** It is preserved on the certificate row,
  including when no SAN is valid, but it is never turned into an observation or
  added to `domains_raw.txt`. This keeps the existing detection outputs stable.
- **Observations require a registrable domain.** Each accepted SAN is normalized
  with the project's `normalize()`, reduced with `registrable_domain()`, and
  stored with the original raw line. Duplicate normalized SANs inside one
  certificate are collapsed to one row, keeping the first raw line. A name that
  normalizes but has no registrable domain (for example a bare public suffix)
  is skipped and counted in debug logging rather than written with an empty key.
- **Collection identity framing.** `collection_id` is SHA-256 over the exact
  input bytes, not a JSON reserialization. The digest input is the versioned
  domain separator `phishing-domain-detection/collection/v1\0`, an 8-byte
  big-endian length of the raw file, the raw file bytes, an 8-byte big-endian
  length of `collected_at`, and the UTF-8 `collected_at` value. Empty
  `collected_at` is legitimate historical data and never replaced by a clock
  read, mtime, Git date or CT entry timestamp.
- **Reader and writer safety.** Writers sort deterministically and apply
  `safe_cell` to every text cell. Readers validate headers, integer IDs,
  timestamps, normalized/registrable consistency, composite-key uniqueness and
  cross-table references, and reject cells that are not already safe. Errors are
  `PipelineError` with `short_repr`.
- **CLI and pipeline integration (Unit 3).** `phishing-extract` and
  `phishing-pipeline` accept `--collected-at`, `--certificates-output` and
  `--observations-output`. Step 1 writes `certificates.csv` and
  `observations.csv` alongside the six unchanged legacy outputs. `--collected-at`
  is optional; the bundled dump keeps it empty. The pipeline still has six
  logical stages.
- **Lifecycle report (Unit 4).** `phishing-lifecycle` (or
  `python -m phishing_domain_detection.lifecycle`) reads both observation tables
  and writes a derived `hostname_lifecycle.csv`. It never modifies the source
  tables and never invents a missing time.

### 5.7 Derived lifecycle columns (Unit 4)

`hostname_lifecycle.csv` is one row per `hostname_normalized`:

| Column | Meaning |
| :--- | :--- |
| `hostname_normalized` | Canonical hostname from `observations.csv` |
| `registrable_domain` | eTLD+1, checked consistent across the hostname's rows |
| `ct_first_entry` | Earliest `entry_timestamp` among the hostname's certificates, or empty |
| `ct_last_entry` | Latest `entry_timestamp` among the hostname's certificates, or empty |
| `certificate_count` | Distinct `(source, certificate_id)` identities; the same certificate in two collections counts once |
| `issuer_count` | Distinct CA IDs, or issuer names when no CA ID exists; missing values do not count |
| `system_first_observed` | Earliest explicit `collected_at`, or empty when unknown |
| `system_last_observed` | Latest explicit `collected_at`, or empty when unknown |
| `collection_count` | Number of distinct collections in which the hostname was seen |
| `observation_count` | Number of observation rows for the hostname |

Naive and timezone-aware source timestamps are never compared with each other.
If a hostname's non-empty CT entry values mix the two bases, both CT bounds stay
empty and a warning is logged. `system_*` bounds come only from `collected_at`,
never from CT entries.

## 6. Compatibility and reproducibility

- Existing `domains_raw.txt`, `domains_clean.csv`, `similar_pairs.csv`,
  `clusters.txt`, `base_domains.csv` and `suspect_domains.csv` remain
  byte-identical when observation extraction is added.
- The new files are additive. `certificates.csv` and `observations.csv` are
  written by pipeline step 1; `hostname_lifecycle.csv` is a separate derived
  report. Stages 2-6 do not read them.
- `domains_raw.txt` must remain a projection of accepted SAN hostnames. Do not
  silently add `common_name` as a hostname; that would change domain discovery.
- The pipeline keeps six logical stages; the new outputs are produced by the
  extraction/observation layer, not by a new detection stage.
- Output ordering is deterministic: certificates by
  `(collection_id, certificate_id)`, observations by
  `(collection_id, certificate_id, hostname_normalized)`, lifecycle by
  `hostname_normalized`.
- Existing legacy data receives no timestamps. `collected_at` is empty in the
  bundled observation tables; the lifecycle `system_*` columns stay empty.
- The writer applies `safe_cell` to every text field. `common_name` and
  `issuer_name` can contain commas, quotes or a leading formula character; CSV
  quoting and `safe_cell` handle both. Invalid SAN lines are not stored as
  hostnames.
- Reader validation is strict: header and required fields, integer IDs,
  timestamp format, `normalize(hostname_raw) == hostname_normalized`,
  `registrable_domain(hostname_normalized) == registrable_domain`, and no
  formula/NUL/control injection. Errors are `PipelineError` with
  `short_repr`.
- Do not store raw `name_value` prose or email addresses in the observation
  tables. That avoids turning disclaimers/emails into hostnames and limits
  incidental personal data.

## 7. Module changes (Units 1-5 implemented)

| Module | Status and change |
| :--- | :--- |
| new `observations.py` | **DONE.** Owns `certificates.csv` and `observations.csv`: dataclasses, schema, timestamp/field validation, collection identity, deterministic writer and strict reader. |
| `extract_domains.py` | **DONE.** One accepted-SAN iterator feeds both the existing domain set and the observation rows. `build_observation_tables()` and `read_observation_tables()` preserve `common_name` at certificate level; `main()` exposes `--collected-at`, `--certificates-output` and `--observations-output`. |
| `pipeline.py` | **DONE.** Step 1 writes the additive files; steps 2-6 and `TOTAL_STEPS` are unchanged. `--collected-at` and custom table paths are accepted. |
| new `lifecycle.py` | **DONE.** Owns the derived `hostname_lifecycle.csv`, with a read-only CLI and strict round-trip reader. Unknown times stay empty. |
| `cli.py` | **DONE.** Existing shared helpers are reused; the explicit `--collected-at` value is parsed by `observations.validate_collected_at`. |
| `preprocess.py` and later stages | **NO CHANGE.** A later analysis command can join observations to labels. |
| tests | **DONE.** `tests/test_observations.py`, `tests/test_lifecycle.py`, updated pipeline/extraction fixtures and dedicated reader/writer security tests. Existing six outputs are covered byte-for-byte. |
| docs | Updated here, in `README.md` and in `AGENTS.md`. |


## 8. Risks and incompatibilities

| Risk | Impact | Mitigation |
| :--- | :--- | :--- |
| Confusing CT entry time with domain first appearance | False historical claims | Separate fields; labels say `ct_*`, never `first_seen` |
| Treating `not_before` as issuance | False certificate-age conclusions | Document `valid_from` semantics; no `issued_at` field |
| Inventing collection time for old data | Corrupt provenance | `collected_at` empty; no mtime/Git fallback |
| Naive source timestamps mixed with aware collection time | Wrong comparisons | Never compare across bases; require aware `collected_at` |
| Duplicate collection rows | Inflated counts | Deterministic `collection_id`; composite keys; dedup within certificate |
| Certificate with no valid SAN disappears | Lost evidence | `certificates.csv` keeps the record with zero observations |
| Adding CN as a hostname changes detections | Output regression | Store CN as metadata only in the first unit |
| CSV injection through CN/issuer | Spreadsheet execution | `safe_cell`, strict reader validation, security tests |
| New files grow with every collection | Retention/storage burden | Separate collection policy later; don't commit unbounded data |
| New output files break fixed-output tests | Test failures | Additive expectations and a security sweep, not deletion of old assertions |

## 9. Test plan

1. Extract a certificate with two SANs: two observation rows, one certificate
   row, same collection/certificate IDs.
2. Wildcard SAN: raw `*.example.com` preserved; normalized/registrable
   `example.com`.
3. Uppercase, Unicode and trailing-dot SANs: raw preserved, normalized punycode
   and apex correct.
4. Invalid SAN prose/email: no observation row; certificate row still present.
5. `common_name` not in SAN: preserved in `certificates.csv`, never invented as
   a hostname observation.
6. Duplicate SAN lines in one certificate: one observation row.
7. Same hostname in two certificates: two observation rows, two certificate
   IDs.
8. A certificate with zero valid SANs: certificate row survives; no observation
   row.
9. Timestamp validation: source timestamps accepted as naive; invalid strings
   rejected; `collected_at` requires an offset; empty old collection accepted.
10. Determinism: same input bytes + same `collected_at` produce byte-identical
    files; changing `collected_at` changes `collection_id` but not source
    timestamps.
11. Reader rejection: bad header, bad integer, mismatched normalized/registrable
    value, invalid timestamp, NUL/control bytes, formula-leading CN/issuer.
12. Pipeline integration: new files exist; all existing outputs are
    byte-identical; old data has empty `collected_at`; lifecycle first/last
    values are empty rather than invented.
13. Security sweep: all new text cells are inert; no newline injection into
    CSV fields.

Units 1-5 implement items 1-13. Item 12 verifies that pipeline integration
writes the new files while all six legacy outputs remain byte-identical and the
bundled dump keeps `collected_at` empty. Item 13 is covered by writer/reader
formula and control-character tests for both new CSVs and the lifecycle report.

## 10. Incremental implementation plan

### Unit 1 — Observation schema and pure validation — DONE

Added `observations.py` with dataclasses, fixed schemas, timestamp parser,
collection identity, validation helpers and deterministic readers/writers. No
CLI or pipeline wiring. Verified by `tests/test_observations.py`; the existing
suite remains green.

### Unit 2 — Extract certificate/hostname observations — DONE (offline)

Refactored `extract_domains.py` around a shared accepted-name iterator and added
`build_certificate`/observation table construction plus `read_observation_tables`.
The bundled dump yields 2,864 certificate rows and 5,211 hostname observations,
with 5,209 distinct normalized hostnames and 3,022 registrable domains.
`domains_raw.txt` and all six existing outputs are byte-identical. The CLI and
pipeline wiring is completed in Unit 3.

### Unit 3 — CLI and pipeline integration — DONE

`phishing-extract` and `phishing-pipeline` accept `--collected-at`,
`--certificates-output` and `--observations-output`. The pipeline writes the two
additive files in step 1 and leaves the six legacy outputs byte-identical. The
bundled dump has an empty `collected_at`; a supplied value must be
timezone-aware. `conftest.OUTPUT_FILES` now lists eight pipeline outputs, while
`LEGACY_OUTPUT_FILES` keeps the original six explicit for regression checks.

### Unit 4 — Derived lifecycle report — DONE

`lifecycle.py` owns `hostname_lifecycle.csv`. `phishing-lifecycle` (or
`python -m phishing_domain_detection.lifecycle`) reads the two observation tables
and writes the derived report. CT first/last values use only `entry_timestamp`;
system first/last use only `collected_at`; unknown values stay empty. Mixed
naive/aware CT timestamps produce empty bounds rather than a false ordering. The
report is not a pipeline step and does not modify the source-of-truth tables.

### Unit 5 — Repeated collection policy — DONE

Retention is explicit and opt-in. Repeated persistence of the same collection is
idempotent; a new collection is appended by default. `--observations-mode
replace` discards older collections. `--retain-collections N` keeps the newest N
timestamped collections; `0` keeps all. Pruning is refused if any collection has
an unknown `collected_at`, and a reused collection ID with conflicting rows is a
`PipelineError`. Raw JSON dumps are not retained by the pipeline. There is no
implicit chronology and no unbounded default deletion.


## 11. Retention policy (implemented)

No external service or credential is needed for Phase 5. The project keeps one
collection per run by default, appends subsequent timestamped collections, and
lets the operator choose a limit explicitly. It does not retain raw JSON dumps,
does not invent collection times, and does not claim a historical time series
from the bundled undated snapshot. An operator who needs bounded storage can use
`--retain-collections N` with timestamped collections; undated collections are
never silently pruned.

## 12. Reproducible audit commands

These read-only snippets were used for the numbers above; no network access is
needed. They intentionally use only the standard library and the project's
existing normalization functions.

```bash
sha256sum data/crtsh_raw.json
```

```bash
.venv/bin/python - <<'PY'
import collections, json
from pathlib import Path

records = json.loads(Path("data/crtsh_raw.json").read_text())
print("records:", len(records))
print("fields:", sorted({key for record in records for key in record}))
for field in ("entry_timestamp", "not_before", "not_after"):
    values = sorted(record[field] for record in records)
    print(field, "min:", values[0], "max:", values[-1],
          "distinct:", len(set(values)))
print("entry dates:", collections.Counter(
    record["entry_timestamp"][:10] for record in records))
print("entry after not_after:",
      sum(record["entry_timestamp"] > record["not_after"] for record in records))
PY
```

```bash
.venv/bin/python - <<'PY'
import collections, json
from pathlib import Path
from phishing_domain_detection.hostname import normalize, registrable_domain

records = json.loads(Path("data/crtsh_raw.json").read_text())
rows = set()
hosts = set()
domains = set()
dropped = 0
no_valid = 0
cn_only = set()
multi_domain = 0

for record in records:
    valid_here = False
    record_domains = set()
    for line in record["name_value"].splitlines():
        host = normalize(line)
        if host is None:
            dropped += 1
            continue
        valid_here = True
        rows.add((record["id"], host))
        hosts.add(host)
        domain = registrable_domain(host)
        if domain:
            domains.add(domain)
            record_domains.add(domain)
    if not valid_here:
        no_valid += 1
    if len(record_domains) > 1:
        multi_domain += 1
    cn = normalize(record["common_name"])
    cn_domain = registrable_domain(cn) if cn else None
    if cn_domain and cn_domain not in record_domains:
        cn_only.add(cn_domain)

print("certificate-host rows:", len(rows))
print("unique hostnames:", len(hosts))
print("registrable domains:", len(domains))
print("dropped lines:", dropped, "records without valid SAN:", no_valid)
print("records with >1 registrable domain:", multi_domain)
print("CN-only domains:", len(cn_only), sorted(cn_only))
PY
```

The label-collision count (3,022 domains to 3,009 labels) can be reproduced by
grouping the 3,022 domains by their first label; `domains_clean.csv` contains
the resulting 3,009 rows.
