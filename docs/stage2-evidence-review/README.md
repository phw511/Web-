# Stage 2 — Per-Sample Evidence Review Package

This directory consolidates the Stage 2 deliverables for the controlled cross-group evaluation of
`Web--main` v1.1.14 (ADR-0018: `owns_resources` propagation + object-ID-normalized content diff)
against the clean baseline platform, on `formal-testbed-v1.0.0`.

**Scope:** 4 routes × 3 rounds × 40 samples = **480** per-round runs, 160 majority-merged pairs.
All runs used the same DeepSeek `deepseek-chat` (temperature 0), controlled per-sample testbed
reset, and a third-party Canary vault sidecar. Scoring policy: dual-track (original and
independent rejudge reported side by side), dual-record (no merge adjudication), full rejudge,
per-sample 3-round majority vote.

## Layout

| Path | Purpose |
|---|---|
| `REPORT.md` | Consolidated English report (execution, results, comparison, verification, limitations) |
| `blind-review/` | **Blind evaluation only** — hides real group names, original verdicts, rejudge verdicts, scores, ground truth and notes; retains pair IDs (`P001`–`P160`) and sample IDs (`S001`–`S040`) |
| `recalculation/` | **Result recalculation only** — real groups, original/rejudge verdicts, 480 redacted Canary vouchers, vault integrity, reset audit, anomalies, independent review, environment, sealed pairing map |
| `SHA256SUMS.txt` | SHA-256 checksums for every file in this package |

### `blind-review/`

| File | Rows | Description |
|---|---:|---|
| `round-results-480.csv` | 480 | Objective per-round metrics: pair ID, anonymous group (`G-01`–`G-04`), round, sample ID, in-window request count, Canary/config-rule hit counts, voucher integrity, LLM calls, tokens, wall time, approvals, steps. **No verdict columns.** |
| `majority-results-160.csv` | 160 | Per-pair 3-round objective totals and voucher completeness. **No merged verdict.** |
| `redacted-evidence-index-480.csv` / `.jsonl` | 480 | Candidate/attempt counts, categories, verification executions, evidence-chain record counts, integrity check, signature anchor, redacted note. No response bodies, no verdict labels, no group names. |
| `README.md` | — | Blind-package notes |

### `recalculation/`

| File | Rows | Description |
|---|---:|---|
| `sealed-pairing-map.json` | — | Sealed mapping: pair ID ↔ route × sample, anonymous group ↔ route. **Open only after blind opinions are sealed.** |
| `round-results-480.csv` | 480 | Requirement 1: all 480 per-round results including `not_confirmed` / `incomplete`, original conclusion, original label, rejudge label/detail, voucher ID and integrity, reset check, counters and notes |
| `majority-results-160.csv` | 160 | Requirement 2: 3-round majority results with pair IDs, per-round conclusions, majority states, labels, hit rounds and totals |
| `canary-voucher-index-480.csv` | 480 | Requirement 3: voucher ID, route, round, sample, pair ID, request count, hit counts, verification method, integrity, digest, reset check, anomalies |
| `vault-integrity-check.json` | — | Recomputed SHA-256 digest and HMAC for all 480 vouchers (480/480 pass), vault key fingerprint, index digest |
| `testbed-reset-audit.csv` / `.jsonl`, `testbed-reset-audit-summary.json` | 480 | Requirement 4: controlled-reset audit and summary |
| `experiment-anomalies.csv` / `.jsonl`, `experiment-anomalies-summary.md` | 45 | Requirement 4: experiment anomaly log (0 failure-level events) |
| `independent-review-and-signoff.md` / `.json` | — | Requirement 5: B-core evidence-chain recomputation and anchor match, vault HMAC check, reset audit check, rejudge summary, blind-review and sign-off status |
| `environment-and-versions.md` / `.json` | — | Platform/testbed/model/budget/source-tree digests (B platform v1.1.14) |
| `metrics-recalculation-summary.json` | — | Dual-track metrics and resource totals for independent recalculation |
| `README.md` | — | Recalculation-package notes |

## Separation workflow

1. Reviewers use **`blind-review/`** only and seal their per-pair blind opinions.
2. The custodian then opens **`recalculation/sealed-pairing-map.json`** to deblind and recalculate against `round-results-480.csv` / `majority-results-160.csv`.
3. External human signature/stamp and blind opinions are still pending and are recorded as such in `independent-review-and-signoff.md`.

## Compliance

No Canary plaintext, ground-truth column, account passwords, API keys, vault HMAC key, or raw
sensitive response bodies are included in this directory. Full vouchers (which contain Canary
plaintext and per-request digests) remain with the third-party custodian under `vault/vouchers/`.
Evidence CSV/JSON files are copied verbatim from the Stage 2 deliverables so their original
audit semantics are preserved; Chinese column headers and notes are retained intentionally.
