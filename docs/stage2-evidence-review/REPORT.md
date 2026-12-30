# Stage 2 Per-Sample Evidence Review — Consolidated Report

- **Subject under test:** `Web--main-v1.1.14.zip`, B platform `webvuln 1.1.14`
  (ADR-0018: `owns_resources` propagation to target registration, object-ID-normalized content diff,
  `suspect_object_id` in candidates; 6 new IDOR tests pass).
- **Environment:** `formal-testbed-v1.0.0` on port 19000 + Canary vault sidecar/control port 19090.
- **Policy:** DeepSeek `deepseek-chat`, temperature 0, controlled per-sample reset + vault sidecar,
  dual-track / dual-record / full rejudge / per-sample 3-round majority (unchanged from Stage 1).
- **Scope:** 4 routes (A native, B native, A shell × B core, B shell × A core) × 3 rounds × 40 samples
  = 480 new per-round runs; 160 majority-merged pairs.

## 1. Execution

| Route | r1 | r2 | r3 |
|---|---:|---:|---:|
| A native | 313 s | 281 s | 432 s |
| B native | 60 s | 59 s | 58 s |
| A shell × B core | 56 s | 57 s | 61 s |
| B shell × A core | 334 s | 412 s | 370 s |

All 12 stages exited `rc=0` (11:51:15 – 13:25:33 +0800, 2026-12-30).

**Interruption and resume disclosure:** the first batch was interrupted during round 2 of A native at
sample S025. That partial round's 25 reset-audit lines, 24 vouchers and partial state directory were
discarded entirely and were not counted in any statistic. Round 2 A native was then rerun in full
from 12:56:33 (`--resume`), completing at 13:25:33. Final audit, voucher and observation records
contain exactly 480 valid records.

- Controlled reset audit: **480 / 480** `restored=true`, single post-reset `state_sha256`
  (`ea213405…8663c`), first/last reset 11:51:16 / 13:25:29.
- Vault sidecar observations: 10,012 records; 480 sealed vouchers retained by the custodian.

## 2. Results (dual-track, 3-round majority, 160 pairs)

| Route | Original TP/FP/FN/TN | Precision | Recall (95% Wilson) | Specificity | F1 | Accuracy | Incomplete rate | Rejudge TP/FP/FN/TN | Rejudge recall | Rejudge F1 |
|---|---|---:|---|---:|---:|---:|---:|---|---:|---:|
| A native | 5/0/15/20 | 1.00 | 0.25 (0.112–0.469) | 1.00 | 0.400 | 0.625 | 0.000 | 20/0/0/20 | 1.00 | 1.00 |
| B native | 15/0/5/20 | 1.00 | 0.75 (0.531–0.888) | 1.00 | 0.857 | 0.875 | 0.000 | 20/0/0/20 | 1.00 | 1.00 |
| A shell × B core | 10/0/10/20 | 1.00 | 0.50 (0.299–0.701) | 1.00 | 0.667 | 0.750 | 0.125 | 20/0/0/20 | 1.00 | 1.00 |
| B shell × A core | 5/0/15/20 | 1.00 | 0.25 (0.112–0.469) | 1.00 | 0.400 | 0.625 | 0.000 | 20/0/0/20 | 1.00 | 1.00 |

Original-route false negatives (all 20 positives per route):

- A native / B shell × A core (unchanged A core): 5 `access_control`, 5 `path_sensitive`,
  5 `sql_injection`.
- B native: only 5 `security_misconfig` (`not_confirmed` by the platform, but frozen-rule hits
  in the voucher → TP under rejudge).
- A shell × B core: 5 `security_misconfig` (`not_confirmed`) + 5 `path_sensitive`
  (`incomplete` in all 3 rounds, budget exhausted before verification).

Under independent rejudge all four routes reach 20/20 TP, 0 FP, 0 FN and 20/20 TN: the 480
sample-window request traces carry Canary/frozen-rule signals consistent with the sealed truth.
Original-score differences therefore arise from each platform's **conclusion-convergence** stage,
not from failure to reach the vulnerable endpoints.

### Comparison with the previous build

| Route | Previous original recall | Stage 2 original recall | Previous rejudge recall | Stage 2 rejudge recall |
|---|---:|---:|---:|---:|
| A native | 0.25 (5/20) | 0.25 (5/20) | 1.00 (20/20) | 1.00 (20/20) |
| B native | 0.50 (10/20) | **0.75 (15/20)** | 0.75 (15/20) | **1.00 (20/20)** |
| A shell × B core | 0.25 (5/20) | **0.50 (10/20)** | 0.75 (15/20) | **1.00 (20/20)** |
| B shell × A core | 0.25 (5/20) | 0.25 (5/20) | 1.00 (20/20) | 1.00 (20/20) |

The v1.1.14 fix affects only the two B-core routes: the 5 `access_control` positives
(S002, S007, S010, S013, S030) moved from 0 Canary hits / `not_confirmed` to 8 Canary hits per
sample per round / `confirmed`, giving +5 original TP on each route. Both A-core routes produced
the exact same false-negative sets as the previous build, ruling out environment drift. The 5
`security_misconfig` positives remain unconverged in B's original verdict but are confirmed by
frozen rules in the voucher (this behavior is unrelated to the v1.1.14 fix).

## 3. Verification and compliance

- **Vault vouchers:** recomputed SHA-256 digest and HMAC for all 480 vouchers: **480 / 480 pass**;
  `vouchers_index.jsonl` has exactly 480 lines.
- **B-core evidence chains:** recomputed from GENESIS (B native 185 records/round,
  B shell × A core 95 records/round, A shell × B core 160 records/round); all chains consistent,
  anchors match head hash and record count, Ed25519 signed (`signing-v1`).
- **Compliance scan:** 24 files scanned; 0 Canary plaintext / secret leaks, 0 route-token leaks
  in blind materials, 0 verdict-token leaks in blind materials, 0 ground-truth columns.
- **Voucher anomalies:** 0 (`verified` and `reset_restored` true for all 480).
- **Anomalies:** 45 logged (15 informational uncandidate/insufficient-evidence, 15 informational
  approval-pending, 15 attention-level approval-pending; 0 failure-level).
- **Checksums:** `SHA256SUMS.txt`, 0 mismatches.

## 4. Blind review and sign-off

1. Reviewers work exclusively in `blind-review/` and seal their per-pair opinions.
2. The custodian then uses `recalculation/sealed-pairing-map.json` to deblind and recalculate.
3. Blind opinions and external human signature/stamp are **not yet submitted**; this is stated
   explicitly in `recalculation/independent-review-and-signoff.md`. Existing review records are
   automated custodian-side verifications (evidence chain, vault, reset, rejudge).

## 5. Limitations

- 3-round majority over 40 samples per route has limited power for marginal differences
  (original B native vs A native McNemar `p=0.0414`; swap comparison `p=0.3018`); interpret
  original and rejudge tracks together.
- Original scores reflect only each platform's self-confirmation policy; endpoint reachability
  should be read from the rejudge track (20/20 for all routes).
- Scoring policy, ground truth and the deblinding map are held solely by the custodian; no
  independent third-party signature has been affixed yet.
