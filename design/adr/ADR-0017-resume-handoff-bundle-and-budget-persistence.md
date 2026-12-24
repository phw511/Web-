# ADR-0017：中断扫描续跑、交接清单扩展、独立交接包与预算状态持久化

- 状态：已采纳
- 日期：2026-12-24
- 版本：v1.1.13
- 关联：`ADR-0003`（双人审批/分级放行）、`ADR-0004`（哈希链证据）、`ADR-0014`（证据包离线校验）、`ADR-0016`（链内交接与扫描视图）、`global.md` §2「人不缺席」

## 1. 背景

`ADR-0016`（v1.1.12）只解决了「审批人离线时待审批目标/决策的交接」：`handoff` 记录只列
`pending_targets` 与 `pending_decisions`，且只读清单里没有「下一步该调什么接口」的结构化字段。
实际使用中还有四类未完成工作无法被下一轮 AI Agent 接手：

1. **中断扫描**：预算耗尽（`stopped_budget`）、模型失败（`incomplete`）、未预期异常（`failed`）
   的扫描里可能还有未决策的候选，但交接清单不列它，也没有「续跑」入口；
2. **已批未执行**：审批人已批准，但执行时预算耗尽（攻击请求上限）或进程中断，决策已落库、
   `attack_runs` 为空，后续无人接手；
3. **离线交接**：`handoff` 记录受主密钥加密，离线方（不持主密钥的下一轮 Agent / 审计方）
   只能看到密文，无法不连平台地核对「上轮做到哪、还有哪些没做」；
4. **预算暂停丢失**：等待审批时 `pause_scan` 只改内存里的 `_ScanBudget`；进程重启后
   轮次、请求数、活跃耗时与暂停状态全部归零，存在超发风险或错误计费审批/停机时间。

## 2. 前置调研（备选方案对比）

**A. 续跑怎么落？**

| 方案 | 做法 | 代价 / 风险 | 结论 |
|---|---|---|---|
| 原地重开旧扫描 | 把旧扫描状态改回 `running` 继续写证据 | 旧扫描行与子链不再不可变，审计无法区分"第一次跑到哪"与"后来补跑"，且与幂等/验收口径冲突 | 未采纳 |
| 新建续跑扫描，复制全部候选重新决策 | 新 `scan_id`，候选重新走 Agent 与审批 | 已执行攻击重复发送、已批准决策重新审批，违反最小动作与「不代批」 | 未采纳 |
| **新建续跑扫描 + 族对账** | 新 `scan_id` + `parent_scan_id`；按候选签名 `vuln_type|endpoint|parameter` 遍历祖先链对账：已执行→跳过，已批准→沿用原审批执行，待审批/已否决/已有结论→跳过留给原流程，其余正常处理 | 多一次插入扫描行与 `resume_plan` 证据；同父只允许续跑一次（防扇出） | **采纳** |

**B. 交接清单覆盖哪些未完成项？**

| 方案 | 做法 | 结论 |
|---|---|---|
| 仅保留待审批目标/决策（v1.1.12） | 不覆盖中断扫描与已批未执行 | 未采纳（四类未完成工作里有两类看不到） |
| 把所有扫描都列为待办 | 含正常 `finished` 且无遗留的扫描 | 未采纳（噪声淹没有效待办） |
| **四类：目标/批次 + 待审批决策 + 中断扫描 + 已批准未执行** | 中断扫描取 `stopped_budget/incomplete/failed` 的叶子扫描；已批准未执行取 `approval=approve` 且无 `attack_runs` 的叶子扫描决策；每条带结构化 `next_action` | **采纳** |

**C. 离线交接物怎么给？**

| 方案 | 做法 | 结论 |
|---|---|---|
| 扩展单扫描证据包 bundle | 改 bundle 格式与 `ADR-0014` 的 7 文件/校验口径 | 未采纳（破坏既有单扫描包契约与离线校验口径） |
| 只导出密文 `records.jsonl` | 离线方无主密钥仍读不了 | 未采纳 |
| **独立交接包（`bundle_type=handoff`）** | 7 文件：`records.jsonl`（密文原样）+ `backlog.json`（明文快照）+ 交接级 Ed25519 锚点（同时签 `records_root` 与 `backlog_sha256`）+ 公钥 + manifest + SHA256SUMS + README；`verify_bundle.py` 按 `bundle_type` 分支校验，单扫描包口径不变 | **采纳** |

**D. 预算暂停状态怎么跨重启？**

| 方案 | 做法 | 结论 |
|---|---|---|
| 不持久化，重启后按新扫描处理 | 简单，但审批等待中的扫描重启后预算清零 | 未采纳（可超发第 51 次请求/第 11 轮） |
| 把预算列直接加到 `scans` 表 | 每轮记账都写扫描行，且与扫描生命周期耦合 | 未采纳 |
| **独立 `budget_state` 表 + 重启校准** | 每次变更 UPSERT 一行；暂停中重启：活跃耗时 = `paused_at_wall - started_wall - paused_seconds`（停机不计）；未暂停重启：活跃耗时 = `now - started_wall - paused_seconds`（停机计入，失败安全、宁早停不超发），暂停中的扫描恢复为暂停态 | **采纳** |

## 3. 决策

1. **数据库迁移 v10**（`webvuln/db/migrations.py`，`SCHEMA_VERSION=10`）：`scans.parent_scan_id`
   （默认 `''`，索引 `idx_scans_parent` 仅在迁移中创建，避免旧库 `executescript(SCHEMA)` 先于迁移执行时报错）；
   新表 `budget_state(scan_id PK, target_url, started_wall, rounds, requests, paused_at_wall, paused_seconds, approval_wait_seconds)`。
2. **交接清单扩展**（`webvuln/application/handoff_service.py`）：`snapshot()` 返回
   `pending_targets / pending_decisions / interrupted_scans / approved_unexecuted` 四类，
   `pending_count` 为四类之和，`handoff_digest` 对四类 backlog 的规范 JSON 取 SHA-256；
   每条带 `next_action{action, role, http{method,path}, cli, web}`：
   `decide_target`（approver）、`decide_attack`（approver/signer）、`resume_scan`（submitter）。
   `resume_policy` 仍为 `handoff_only`：禁止代批、禁止重复发送已有 `attack_runs` 的签名攻击、
   禁止原地改写旧扫描。`seal()` 写入的 `backlog` 同步含四类列表；`run_scan` 在
   `stopped_budget / incomplete / failed / 有 pending / 本身是续跑` 时自动 seal（幂等）。
3. **新建续跑扫描**（`ScanService.resume_scan(parent_scan_id, username, sample_ids=None)`）：
   - 校验：父扫描存在；父扫描不得已有子扫描（防扇出，报「已续跑为 …」）；父扫描须为
     `stopped_budget/incomplete/failed` 或存在已批准未执行决策，否则拒绝；
   - 新建子扫描（沿用父目标与默认样本编号），写 `scan_start`（附 `parent_scan_id`）与
     `resume_plan`（祖先链、已执行签名、沿用审批清单、仍待审批签名、已处理签名、策略）；
   - 候选循环按族对账行动：`skip_executed`（不重复发送攻击）/`skip_handled`（不复制审批单）/
     `inherit`（以父决策的原审批人与原理由新建决策与审批记录，`inherited_from` 标注来源，
     再执行并结论）/ 正常路径；
   - 返回体附 `parent_scan_id` 与 `resume{skipped_executed, skipped_handled, inherited_approved}`；
     旧扫描行与旧证据逐字节不变。
   - 入口：`POST /api/scans/{scan_id}/resume`（201，`require_role(SUBMITTER)`，400 返回可读原因）、
     `python -m webvuln.cli resume --scan <id> --user <u> [--sample <sid>]`、前端「续跑」按钮。
4. **独立交接包**（`webvuln/evidence/handoff_bundle.py`）：`export_handoff_bundle(store, signer,
   snapshot, out, *, public_key_b64, app_version="")` 只读导出目录或 `.zip`，需可签名私钥与公钥；
   锚点签名字段为 `HANDOFF_ANCHOR_SIGNED_FIELDS`（在单扫描锚点字段基础上加 `backlog_sha256`）；
   `handoff --out <dir|zip>` 在 `--seal` 固化后导出。`verify_bundle.py` 识别 `bundle_type=handoff`
   （或存在 `backlog.json` / 锚点 `scope=handoff`）后，要求 `backlog.json` 存在（缺失报
   `BUNDLE_INCOMPLETE`），摘要与签名锚点不符报 `BACKLOG_HASH_MISMATCH`，重算 `SHA256SUMS`
   无法绕过；单扫描包输出字段与口径不变。
5. **预算持久化与重启校准**（`webvuln/budget.py`）：`BudgetGuard(settings, store=None)` 每次
   状态变更（`start_scan / check_round / charge_request / pause_scan / resume_scan /
   record_approval_time`）落库；单调时钟经 `time.time() - time.monotonic()` 偏移换算为墙钟；
   内存无状态时 `_resolve()` 从库恢复并按上文规则校准。`Container` 通过 `build_budget` 注入
   `BudgetStateRepository`，未传 `store` 的旧式构造保持纯内存行为。

## 4. 后果

- 正面：四类未完成工作都可从链内交接记录与独立交接包中读出「谁、用什么角色、调哪个接口」；
  下一轮 Agent 或人续跑时旧证据不变、已执行攻击不重发、已批准决策不重复审批；
  离线审计只需标准库 + cryptography + 公钥；进程重启后预算计数与暂停状态不丢失、不超发。
- 代价：每次续跑新增 1 条扫描行与 1 条 `resume_plan` 证据；每次预算变更多一次 SQLite UPSERT；
  交接包比单扫描包多 `backlog.json` 与额外签名字段；`parent_scan_id`/`budget_state` 使
  `SCHEMA_VERSION` 升至 10（旧库自动迁移，`tests/test_migrations.py` 覆盖）。
- 边界：续跑仍不代批——待审批项留在原扫描由 approver/signer 处理；停机时间在「未暂停」状态下
  计入活跃耗时（失败安全）；交接包 `backlog.json` 为明文，含目标 URL/接口路径，不含私钥、
  主密钥与口令。

## 5. 验证方式

见 `docs/COMPLETION.md` §10 的实测输出（含命令、日期与测试计数）。
