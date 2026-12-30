# 阶段二交付物：盲评材料与结果复算材料（分开存放，英文命名 / 中文内容）

- 测试：正式集 40 样本 × 四路（A原生、B原生、A壳×B核、B壳×A核）× 三轮 = 480 次运行，B 组平台为 `Web--main` v1.1.14（IDOR `owns_resources` + 对象内容差分修复），A 组平台为干净包（收敛保护版），靶场 `formal-testbed-v1.0.0`，同一 DeepSeek `deepseek-chat`；每样本前受控恢复并写审计，第三方 Canary 金库值守进程逐样本旁路观测并封签凭证。
- `blind-review/`：仅供盲评——隐藏组别（匿名组别码 G-01–G-04）、原始判定、复判、最终成绩、真值；保留匿名配对号与样本编号。
- `recalculation/`：仅供复算——真实组别、原始/复判判定、480 凭证索引、恢复审计、异常记录、独立复核记录与配对映射；不含真值列与 Canary 明文。
- 两侧通过匿名配对号 `P001–P160` 关联；盲评意见封存后再用 `recalculation/sealed-pairing-map.json` 解盲复算。
- 全部材料不含 Canary 明文、真实答案、账号密钥及原始敏感响应；完整性见 `SHA256SUMS.txt`（25 条，`.gitattributes` 设 `* -text` 保证逐字节一致）。

## 目录与文件名映射

| 英文路径 | 对应原中文文件 / 用途 |
|---|---|
| `README.md` | 总览（本文件） |
| `REPORT.md` | 阶段二复核报告（整合自 `阶段二复核报告.md`） |
| `SHA256SUMS.txt` | 全部文件 SHA-256 校验 |
| `blind-review/README.md` | 原 `A_盲评材料/README.md` |
| `blind-review/round-results-480.csv` | 原 `01_逐轮运行结果-480盲态.csv` |
| `blind-review/majority-results-160.csv` | 原 `02_三轮多数归并结果-160盲态.csv` |
| `blind-review/redacted-evidence-index-480.csv` / `.jsonl` | 原 `03_脱敏证据索引-盲态.csv/.jsonl` |
| `recalculation/README.md` | 原 `B_结果复算材料/README.md` |
| `recalculation/sealed-pairing-map.json` | 原 `00_配对映射表-封存.json`（封存） |
| `recalculation/round-results-480.csv` | 原 `01_逐轮运行结果-480.csv` |
| `recalculation/majority-results-160.csv` | 原 `02_三轮多数归并结果-160.csv` |
| `recalculation/canary-voucher-index-480.csv` | 原 `03_Canary脱敏核验凭证索引-480.csv` |
| `recalculation/vault-integrity-check.json` | 原 `03_凭证金库完整性校验.json` |
| `recalculation/testbed-reset-audit.csv` / `.jsonl` | 原 `04_靶场恢复审计记录.csv/.jsonl` |
| `recalculation/testbed-reset-audit-summary.json` | 原 `04_恢复审计汇总.json` |
| `recalculation/experiment-anomalies.csv` / `.jsonl` / `-summary.md` | 原 `05_实验异常记录.csv/.jsonl`、`05_实验异常记录-汇总.md` |
| `recalculation/independent-review-and-signoff.md` / `.json` | 原 `06_独立复核与签署情况.md/.json` |
| `recalculation/environment-and-versions.md` / `.json` | 原 `07_运行环境和版本信息.md/.json` |
| `recalculation/metrics-recalculation-summary.json` | 原 `08_指标复算汇总.json` |

数据文件逐字节复制自阶段二交付物（中文表头与备注保留以维持审计语义），仅文件名统一为英文；叙述性文档为整合后的中文版。
