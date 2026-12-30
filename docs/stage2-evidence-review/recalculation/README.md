# Result Recalculation Package

Contains real route/group names, original and rejudge verdicts, the redacted 480-voucher index,
vault integrity check, reset audit, anomaly log, independent-review records, environment info,
sealed pairing map, and metric summaries. Ground-truth columns, Canary plaintext, credentials,
keys and raw sensitive response bodies are **not** included.

`sealed-pairing-map.json` must remain sealed until blind opinions from `../blind-review/` are
submitted and sealed.

Evidence CSV/JSON/Markdown files are copied verbatim from the Stage 2 deliverables (Chinese
headers and notes preserved) to keep audit semantics intact. See `../README.md` for the English
file-name mapping and `../REPORT.md` for the consolidated English report.
