# Detection quality: current behaviour and known limits

Status: audit notes for the similarity/rule-based engine. This is not a trained
classifier and does not claim calibrated probabilities.

## Pipeline behaviour

- Step 1 keeps registrable domains and the additive certificate/hostname
  observations.
- Step 2 reduces each domain to its first label (`paypal` from `paypal.com`).
- Step 3 scores every upper-triangle name pair with RapidFuzz
  `Indel.normalized_similarity` and keeps pairs at or above `--pair-threshold`.
- Step 4 joins pairs as connected components.
- Step 5 chooses the shortest member as a **candidate** representative, breaking
  ties by frequency and then alphabetically.
- Step 6 compares candidate domains from `new_domains.txt` against those labels:
  edit similarity at or above `--detect-threshold`, or a substring match when the
  base has at least four characters.

Every output row is lexical evidence, not proof that a domain is malicious.

## Measured examples

These are local synthetic observations, not an evaluation dataset.

| Candidate | Matched base | Score | Route | Reading |
| :--- | :--- | ---: | :--- | :--- |
| `paypa1.com` | `paypal` | 0.83 | edit | digit-for-letter substitution |
| `micros0ft.com` | `microsoft` | 0.89 | edit | digit-for-letter substitution |
| `rnicrosoft.com` | `microsoft` | 0.84 | edit | `rn` vs `m` |
| `app1e.com` | `apple` | 0.80 | edit | digit substitution |
| `microsoft-login.com` | `microsoft` | 0.75 | edit | added word |
| `paypal-security.example` | `paypal` | 0.57 | substring | brand prefix |
| `apple-support.com` | `apple` | 0.56 | substring | brand prefix |
| `paypal.com.example.org` | `paypal` | 0.50 | substring | brand in a deceptive subdomain |
| `paypal.co.uk` | `paypal` | 0.80 | skipped | same label under another suffix; not a typosquat |

The last row is a deliberate guard added after the audit: a candidate is not
flagged when its own registrable-domain label equals the base. The guard is
narrow: `paypal.com.example.org` has registrable domain `example.org`, so its
brand-bearing subdomain is still compared.

## False-positive patterns

- **Same brand, different suffix**: `paypal.co.uk` is not a typo of `paypal.com`.
  Now skipped, but there is no separate "brand under another TLD" report.
- **Brand as a legitimate token**: `paypallegit.com` and `microsoftsupport.com`
  can match by substring. A human must review context.
- **Short bases**: substring matching requires four characters, but a four-letter
  brand can still occur inside unrelated words.
- **Transpositions**: Indel is not Damerau-Levenshtein. A true transposition costs
  two edits, so `payapl.com` may score lower than expected.
- **Homoglyphs**: names are compared in ASCII/punycode. `rn` vs `m`, `1` vs `l`
  and `0` vs `o` are ordinary character substitutions; Unicode confusable
  skeleton analysis is not implemented.
- **Chaining**: connected components can join A and C through B even when A and C
  are not similar. `cluster_size` exposes large components but there is no weak
  bridge or diameter metric.
- **Base selection**: shortest/most-frequent is a heuristic. Every automatic base
  is written as `reference_status=candidate`.

## Explainability gaps

`detect_new.Suspect` currently explains `new_domain`, `matched_base`,
`similarity`, `method` and `threshold`. It does not carry the matched cluster id,
the base's `selection_reason` or its `reference_status`. Those live in
`base_domains.csv` and can be joined by `matched_base`, but a single report row
does not yet tell the whole story. Adding them would be additive, but the base
loader currently returns labels only and would need a richer row type.

## Next evidence needed

No precision, recall or false-positive rate is claimed. A real evaluation needs
a lawful, documented labelled set with provenance and a time-based split. The
offline `phishing-evaluate` harness can score predictions once such a set exists;
synthetic fixtures only test the harness.
