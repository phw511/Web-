# B_结果复算材料

本目录为**结果复算**用全套材料：保留真实组别/路线、原始结论与判定、复判判定、匿名配对号与解盲映射；不含 Canary 明文、真值列、账号密钥与原始敏感响应正文。

| 文件 | 行数 | 对应要求 |
|---|---:|---|
| `sealed-pairing-map.json` | — | 配对号 ↔ 路线×样本、匿名组别码 ↔ 路线（**封存**，盲评意见封存后才用于解盲复算） |
| `round-results-480.csv` | 480 | 要求1：四路三轮逐轮明细（含未确认/未完成；原始结论、原始判定、复判判定、窗口请求、凭证号/完整性、LLM 与 Token、耗时、审批、步数、备注） |
| `majority-results-160.csv` | 160 | 要求2：三轮多数归并明细（含配对号、三轮结论、原始众数、原始判定、三轮复判与众数、命中轮数、三轮合计） |
| `canary-voucher-index-480.csv` | 480 | 要求3：凭证编号、命中次数、验证方式、凭证完整性、摘要、恢复校验、异常情况（不含 Canary 明文） |
| `vault-integrity-check.json` | — | 480 份凭证 digest 与 HMAC 重算结果、密钥指纹、索引 sha256 |
| `testbed-reset-audit.csv` / `.jsonl`、`testbed-reset-audit-summary.json` | 480 | 要求4：恢复审计原始记录与汇总（时间、路线、轮次、样本、restored、http_status、耗时、state_sha256、异常/错误） |
| `experiment-anomalies.csv` / `.jsonl` / `-summary.md` | — | 要求4：实验异常记录（提示级/关注级/失败级及来源） |
| `independent-review-and-signoff.md` / `.json` | — | 要求5：B 证据链重算与锚点匹配、金库 HMAC 复核、恢复审计核对、复判与签署状态（外部签字待签） |
| `environment-and-versions.md` / `.json` | — | 平台/靶场/模型/预算/脚本摘要 |
| `metrics-recalculation-summary.json` | — | 双轨（原始/复判）四路三轮众数指标与资源合计，供与保管方复算结果对照 |

**不含**：Canary 明文、真值列（真值由保管方持有）、账号/密钥/令牌、原始敏感响应正文。英文文件名与中文原始文件名的对应关系见 `../README.md`，中文汇总报告见 `../REPORT.md`。
