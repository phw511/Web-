# 阶段二逐样本证据复核 · 运行与交付报告

- 复核对象：`Web--main-v1.1.14.zip`（B 组平台 `webvuln 1.1.14`，含 ADR-0018 `owns_resources` 透传与对象编号归一化内容差分）
- 靶场：`formal-testbed-v1.0.0`（19000）+ Canary 金库旁路观测/控制口（19090），金库目录 `run-20261230-stage2/vault/`
- 口径（全部沿用上轮）：DeepSeek `deepseek-chat`、温度 0、受控恢复 + 金库旁路、双轨并列、双记并列、全量复判、逐样本三轮众数
- 范围：四路（A原生、B原生、A壳×B核、B壳×A核）× 3 轮 × 40 样本 = 480 条全新逐轮记录
- 交付物：`docs/stage2-evidence-review/`（盲评包与复算包分开存放，文件名英文、内容中文，含 `SHA256SUMS.txt`）

## 一、执行情况

| 阶段 | 路线 | r1 | r2 | r3 |
|---|---|---:|---:|---:|
| 12/12 阶段 rc=0（11:51:15–13:25:33） | A_native | 313s | 281s | 432s |
|  | B_native | 60s | 59s | 58s |
|  | A_shell_x_B_core | 56s | 57s | 61s |
|  | B_shell_x_A_core | 334s | 412s | 370s |

- 各阶段 rc=0 共 12 条，状态文件 `logs/run_formal_all.status.json`。
- **中断与续跑说明**：首次跑批在 r2 A_native 进行至 S025 时因会话中断中止；该半途轮次的 25 条恢复记录、24 份凭证及对应状态目录被整轮剔除、不计入任何统计，随后从 r2 A_native 起完整重跑（12:56:33 续跑，13:25:33 结束）。最终审计、凭证、观测记录均只包含 480 条有效记录。
- 恢复审计：480 / 480 条，`restored` 全部为 true，恢复后 `state_sha256` 唯一值 `ea213405…8663c`（与靶场初始快照一致），首次/末次恢复 11:51:16 / 13:25:29。
- 金库旁路观测：`vault/observations.jsonl` 10012 条；金库凭证 480 份（`vault/vouchers/` 由保管方留存，不下发）。

## 二、结果：双轨并列（三轮众数，160 条）

| 路线 | 原始 TP/FP/FN/TN | 精确率 | 召回率（95% Wilson） | 特异度 | F1 | 准确率 | 未完成率 | 复判 TP/FP/FN/TN | 复判召回率 | 复判 F1 |
|---|---|---:|---|---:|---:|---:|---:|---|---:|---:|
| A原生 | 5/0/15/20 | 1.00 | 0.25（0.112–0.469） | 1.00 | 0.400 | 0.625 | 0.000 | 20/0/0/20 | 1.00 | 1.00 |
| B原生 | 15/0/5/20 | 1.00 | 0.75（0.531–0.888） | 1.00 | 0.857 | 0.875 | 0.000 | 20/0/0/20 | 1.00 | 1.00 |
| A壳×B核 | 10/0/10/20 | 1.00 | 0.50（0.299–0.701） | 1.00 | 0.667 | 0.750 | 0.125 | 20/0/0/20 | 1.00 | 1.00 |
| B壳×A核 | 5/0/15/20 | 1.00 | 0.25（0.112–0.469） | 1.00 | 0.400 | 0.625 | 0.000 | 20/0/0/20 | 1.00 | 1.00 |

- 原始判定漏报（FN）构成：
  - A_native / B_shell_x_A_core（A 核未变）：access_control 5、path_sensitive 5、sql_injection 5。
  - B_native：仅 security_misconfig 5（原始结论均为 `not_confirmed`，但凭证冻结规则命中，复判计为 TP）。
  - A_shell_x_B_core：security_misconfig 5（`not_confirmed`）+ path_sensitive 5（三轮均 `incomplete`，预算内未完成验证）。
- 按类别原始 TP（每类 10 样本、阳性 5 个）：B_native 在 sql_injection 5、path_sensitive 5、access_control 5、security_misconfig 0；A_shell_x_B_core 在 sql_injection 5、access_control 5、path_sensitive 0、security_misconfig 0；A 核两路仅在 security_misconfig 5。
- 复判：四路全量复判均 20/20 TP、0 FP、0 FN、0 TN（特异度 1.00），说明 480 条探测流量的凭证信号与真值完全一致——原始差异全部来自平台自身「结论收敛」环节，而非探测未触达。

### 与上一轮（v1.1.14 之前，Canary 独立复判版）对照

| 路线 | 上轮原始 Recall | 本轮原始 Recall | 上轮复判 Recall | 本轮复判 Recall |
|---|---:|---:|---:|---:|
| A原生 | 0.25（5/20） | 0.25（5/20） | 1.00（20/20） | 1.00（20/20） |
| B原生 | 0.50（10/20） | **0.75（15/20）** | 0.75（15/20） | **1.00（20/20）** |
| A壳×B核 | 0.25（5/20） | **0.50（10/20）** | 0.75（15/20） | **1.00（20/20）** |
| B壳×A核 | 0.25（5/20） | 0.25（5/20） | 1.00（20/20） | 1.00（20/20） |

- 变化只在 B 核两路：5 个 access_control（越权）阳性 S002/S007/S010/S013/S030 由「0 凭证命中、原始 not_confirmed」变为「每样本每轮 8 次 Canary 命中、原始 confirmed」，原始 TP 各 +5；
- A 核两路三轮结果与上轮完全一致（漏报集合不变），说明本轮对照未受环境漂移影响；
- B 侧 security_misconfig 5 个阳性仍为原始未确认（冻结规则命中→复判 TP），与本轮修复无关，属既有收敛策略。

## 三、交付物清单（`docs/stage2-evidence-review/`，文件名英文、内容中文）

### blind-review/ 盲评材料（隐藏真实组别、原始判定、复判、成绩、真值、备注）
| 文件 | 行数 | 说明 |
|---|---:|---|
| `round-results-480.csv` | 480 | 匿名配对号、匿名组别（G-01–G-04，打乱映射）、轮次、样本号、窗口请求、Canary/规则命中数、凭证完整性、LLM 调用、Tokens、耗时、审批、步数（无结论列） |
| `majority-results-160.csv` | 160 | 三轮客观量合计、凭证完整性、归并一致性（无归并结论） |
| `redacted-evidence-index-480.csv/.jsonl` | 480 | 候选/尝试条目数、涉及类别、验证执行次数、证据链记录数、完整性校验、锚点签名、脱敏说明 |
| `README.md` | — | 盲评包说明 |

### recalculation/ 结果复算材料（真实组别 + 配对号 + 解盲映射）
| 文件 | 行数 | 对应要求 |
|---|---:|---|
| `sealed-pairing-map.json` | — | 配对号 ↔ 路线×样本、匿名组别码 ↔ 路线（仅复算包持有，封存） |
| `round-results-480.csv` | 480 | ① 逐轮明细（含未确认/未完成；原始结论、原始判定、复判判定、凭证号/完整性、恢复校验、请求与 Tokens、耗时、审批、步数、备注） |
| `majority-results-160.csv` | 160 | ② 三轮多数归并（保留配对号；三轮结论/复判、众数、命中轮数、三轮合计、并列回退标记） |
| `canary-voucher-index-480.csv` | 480 | ③ 凭证编号、路线、轮次、样本、配对号、请求数、命中次数、验证方式、完整性、摘要、恢复校验、异常情况 |
| `vault-integrity-check.json` | — | digest 与 HMAC 重算 480/480 通过、密钥指纹、索引摘要 |
| `testbed-reset-audit.csv/.jsonl`、`testbed-reset-audit-summary.json` | 480 | ④ 恢复原始记录与汇总 |
| `experiment-anomalies.csv/.md/.jsonl` | 45 条 | ④ 异常汇总（提示级：候选未确认 15、审批挂起 15；关注级：审批挂起 15；失败级 0） |
| `independent-review-and-signoff.md/.json` | — | ⑤ B 核证据链重算与锚点匹配、金库复核、恢复审计核对、复判表、盲评与签署状态 |
| `environment-and-versions.md/.json` | — | 平台/靶场/模型/预算/脚本摘要（B 组 v1.1.14 源码树摘要 `a30b9c91…32dd3`） |
| `metrics-recalculation-summary.json` | — | 双轨四路指标与资源合计 |
| `README.md` | — | 复算包说明 |

根目录另含 `README.md`（总览与文件映射）、`REPORT.md`（本报告）、`SHA256SUMS.txt`（25 条校验）与 `.gitattributes`。

## 四、完整性与合规核验

- 金库凭证：480 份逐份重算 SHA-256 digest 与 HMAC，480/480 通过；`vault/vouchers_index.jsonl` 恰好 480 行。
- B 核证据链：B_native 3 轮各 185 条、B_shell_x_A_core 3 轮各 95 条、A_shell_x_B_core 3 轮各 160 条，逐条从 GENESIS 重算哈希链一致，锚点 head_hash 与记录数匹配、均已签名（`signing-v1`）。
- 合规扫描（本目录 25 个文件，另见 `out/stage2_leak_scan.json`）：Canary 明文/密钥/密钥值泄漏 0、盲评包路线词泄漏 0、盲评包判定词泄漏 0、真值列 0。
- 凭证异常：480 份凭证中「凭证完整性未通过 / 恢复未通过 / 阴性样本命中信号」异常 0 条。
- 材料不含：Canary 明文与真值（仅保管方 `vault/truth_sealed.json` 留存）、账号密码、API Key、原始敏感响应正文。

## 五、盲评与复算衔接

1. 盲评方仅使用 `blind-review/`：按匿名配对号（P001–P160）与匿名组别码（G-01–G-04）独立出具逐配对意见并封存。
2. 封存后由保管方用 `recalculation/sealed-pairing-map.json` 解盲，与复算包 `round-results-480.csv` / `majority-results-160.csv` 的真实组别与判定逐条对齐复算。
3. 当前状态：盲评意见未提交、外部签字/盖章待签（`06_独立复核与签署情况.md` 第五节已如实登记）；现有复核记录为值守方自动核验（证据链、金库、恢复、复判）。

## 六、局限

- 4 路 × 40 样本的三轮众数对边际差异的统计功效有限（原始 B原生 vs A原生 McNemar p=0.0414，交换对照 p=0.3018），结论应结合凭证侧复判一并解读。
- 原始成绩只反映各平台自身「确认」策略；探测触达能力应看复判轨（四路均 20/20）。
- 判分口径、真值、解盲映射均由保管方单侧持有，外部第三方尚未签字确认。
