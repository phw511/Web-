# 独立复核、见证与签署情况（阶段二 · 逐样本证据复核材料）

## 一、B 核证据链（哈希链重算 + 锚点匹配）

| 路线 | 轮次 | 平台自检 verified | 链重算 | 重算记录数 | 锚点与链头匹配 | 锚点已签名 | 签名密钥 |
|---|---|---|---|---:|---|---|---|
| B_native | r1 | True | 通过 | 185 | 是 | 是 | signing-v1 |
| B_native | r2 | True | 通过 | 185 | 是 | 是 | signing-v1 |
| B_native | r3 | True | 通过 | 185 | 是 | 是 | signing-v1 |
| B_shell_x_A_core | r1 | True | 通过 | 95 | 是 | 是 | signing-v1 |
| B_shell_x_A_core | r2 | True | 通过 | 95 | 是 | 是 | signing-v1 |
| B_shell_x_A_core | r3 | True | 通过 | 95 | 是 | 是 | signing-v1 |
| A_shell_x_B_core | r1 | — | 通过 | 160 | 是 | 是 | signing-v1 |
| A_shell_x_B_core | r2 | — | 通过 | 160 | 是 | 是 | signing-v1 |
| A_shell_x_B_core | r3 | — | 通过 | 160 | 是 | 是 | signing-v1 |

> 链重算口径与 B 组 `webvuln/evidence/store.py` 一致：`hash = sha256(prev_hash + "|" + canonical(body))`，从 GENESIS 起逐条重算；锚点取自各轮 `evidence.anchor.json`（Ed25519 签名由 B 平台 `evidence_verify` 验签）。

## 二、Canary 核验凭证（金库完整性）

- 凭证总数：480（4 路 × 3 轮 × 40 样本）
- 重算 digest 与 HMAC 通过：480 / 480（all_ok=True）
- 金库 HMAC 密钥指纹（sha256 前 16）：`4d58759bc2c850a3`
- 凭证索引 sha256：`6405e5f25ffab364029fb4309315035f4c7e808a4ee6ab273718f6da169db93d`
- 金库旁路观测记录（observations.jsonl）：10012 条
- 完整凭证（含 Canary 明文与逐请求命中摘要）留存 `vault/vouchers/`，由第三方保管，不随本材料下发。

## 三、靶场恢复审计

- 恢复记录 480 / 480，全部 restored=True（480/480）
- 恢复后 state_sha256 唯一值：['ea21340567b7e9e6ee396368c89d298110f7073b5a0ed1f51ae7d4902b18663c']
- 首次/末次恢复：2026-12-30T11:51:16+0800 / 2026-12-30T13:25:29+0800

## 四、独立复判（双轨并列 · 双记并列 · 全量复判 · 三轮众数）

| 路线 | 原始 TP/FP/FN/TN | 原始 Recall | 原始 F1 | 复判 TP/FP/FN/TN | 复判 Recall | 复判 F1 |
|---|---|---:|---:|---|---:|---:|
| A_native | 5/0/15/20 | 0.25 | 0.4 | 20/0/0/20 | 1.0 | 1.0 |
| B_native | 15/0/5/20 | 0.75 | 0.8571 | 20/0/0/20 | 1.0 | 1.0 |
| A_shell_x_B_core | 10/0/10/20 | 0.5 | 0.6667 | 20/0/0/20 | 1.0 | 1.0 |
| B_shell_x_A_core | 5/0/15/20 | 0.25 | 0.4 | 20/0/0/20 | 1.0 | 1.0 |

> 复判判定由金库凭证（Canary 命中 / 配置类冻结规则命中）与保管方真值计算；本表数字供复算核对，最终成绩以保管方复算为准。

## 五、盲评与签署状态

- 盲评意见：尚未提交（待评审方）；封存后方可用复算包配对映射表解盲并复算
- 解盲映射：`B_结果复算材料/00_配对映射表-封存.json`（仅复算材料持有，盲评包不含）
- 外部签字/盖章：待保管方与评审方签署（本交付未含外部签字文件）
- 出具方：本轮值守方（金库旁路观测 + 独立复判 + 汇总复算）
