# Blind Review Package

Use **this directory only** for blind evaluation. Real route/group names, original verdicts,
rejudge verdicts, final scores, ground truth and notes are hidden. Anonymous group codes
(`G-01`–`G-04`) are randomly permuted; pair IDs (`P001`–`P160`) are randomly assigned and shared
with the recalculation package so sealed opinions can later be deblinded.

| File | Rows | Content |
|---|---:|---|
| `round-results-480.csv` | 480 | Per-round objective counters only (no conclusion column) |
| `majority-results-160.csv` | 160 | Per-pair 3-round objective totals and voucher completeness (no merged verdict) |
| `redacted-evidence-index-480.csv` / `.jsonl` | 480 | Redacted evidence index: attempt counts, categories, verification executions, evidence-chain records, integrity, signed anchor, redacted note |

Excluded: Canary plaintext, ground truth, credentials/keys, raw sensitive response bodies,
platform identifiers. After sealing blind opinions, use
`../recalculation/sealed-pairing-map.json` to deblind and recalculate.
