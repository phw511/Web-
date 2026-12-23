# ADR-0016：审批人离线堆积的链内交接与扫描视图持久化

- 状态：已采纳
- 日期：2026-12-23
- 版本：v1.1.12
- 关联：`ADR-0003`（双人审批/SSRF）、`ADR-0004`（哈希链）、`ADR-0014`（证据包离线校验）、`global.md` §2「人不缺席」、`design/spec/behavior.md`

## 1. 背景

两处实际缺口：

1. **跨轮续跑缺口**：提交人可以先上传目标/批次并发起扫描，但目标注册与中高危攻击必须由
   在线的 `approver`/`signer` 批准。审批人离线时，堆积项只留在 SQLite 表与上一轮会话里；
   下一轮 AI Agent 无法从系统证据链判断"上轮做到哪、哪些没批、按什么角色续跑、对应哪一段证据"。
2. **前端静态快照缺口**：`Scans.vue` 的 `scanId` 只存在组件内存的 `ref` 中，
   `onMounted` 只加载目标列表；执行完成后即使数据库与 `/api/scans`、`/api/conclusions`、
   `/api/reports` 都已生效，页面不刷新看不到结果，刷新后 `scanId` 归零、且没有入口
   恢复这次扫描的视图（`/api/scans` 明明有列表，前端却没有呈现）。

## 2. 前置调研（备选方案对比）

**A. 审批人离线时堆积怎么处理？**

| 方案 | 做法 | 代价 / 风险 | 结论 |
|---|---|---|---|
| AI Agent 代行中危审批 | 证据充分时以 approver 身份自动放行 | 直接违背 `global.md` §2「人不缺席」与 `ADR-0003` 双人审批；篡改授权语义 | 未采纳 |
| 超时自动否决/关闭 | 堆积超阈值自动 reject | 丢失已提交工作，且"没审"被写成"否决" | 未采纳 |
| **只交接不代批** | 把堆积固化为链内结构化 `handoff` 记录 + 机器可读续跑清单 | 需要新增服务/接口与前端入口；审批仍须等人 | **采纳** |

**B. 交接证据放在哪里？**

| 方案 | 做法 | 结论 |
|---|---|---|
| 仅扩展 `pending_approval` 载荷字段 | 不新增记录；目标注册堆积覆盖不到 | 未采纳（目标/批次堆积无法入链） |
| 离线证据包 + 单独 resume-manifest | 与链头无密码学绑定，需额外交接物 | 未采纳 |
| **链内 `kind=handoff` 记录（保留 `scan_id=handoff-backlog`）** | 受全链哈希与外置签名锚点保护；不混入单次扫描子链；附 `chain_head_hash` / `handoff_digest` / `evidence_anchor` | **采纳** |

**C. 扫描视图怎么恢复？**

| 方案 | 做法 | 结论 |
|---|---|---|
| 仅 localStorage 记住上次 scanId | 只能恢复最后一次，无法回看历史扫描，链接不可分享 | 未采纳 |
| **URL `/scans/:scanId` + 最近扫描列表 + 筛选 query + 轮询/聚焦刷新 + 堆积入口** | 刷新、分享、切回标签页、审批人另一会话完成后都能看到最新态 | **采纳** |

## 3. 决策

1. 新增 `webvuln/application/handoff_service.py`：`HandoffService.snapshot()` 只读汇总
   待审批目标/批次（`authorizer.list_targets(PENDING)`）与中高危决策
   （`scans.pending_decisions()`），每条带 `required_role`（target/medium→approver，high→signer）
   与该扫描的最新证据哈希 `evidence_anchor`；附 `chain_head_hash`、`evidence_verified`、
   `handoff_digest` 与 `resume_policy`（明确禁止代行审批）。
2. `HandoffService.seal()` 以 `handoff_digest` 幂等写入 `chain.jsonl` 的
   `kind=handoff` 记录（保留 `scan_id=handoff-backlog`）；`ScanService.run_scan` 在
   `pending > 0` 且扫描状态落定后自动 seal，`ScanService.execute_approved` 在审批后
   seal 变化后的堆积集合。写入只追加证据，不调用 approve/reject，不发攻击请求。
3. 新增 `GET /api/approvals/backlog`（只读续跑清单）、`POST /api/approvals/handoff`
   （幂等固化证据），以及 `python -m webvuln.cli handoff [--seal]`。三者与 Web 共用
   `Container.handoff`，口径一致。
4. 修复 `FileEvidenceStore.verify_scan()`：全局链是唯一真身，允许不同 `scan_id`
   （含 `handoff-backlog`）交错追加；改为逐条核对记录哈希在全局链中的位置、单调递增
   与 `prev_hash` 一致性，而非要求过滤后相邻两行 `prev_hash` 直接相等。全链 `verify()`
   与外置签名锚点仍覆盖所有记录。
5. 前端：`main.js` 增加 `/scans/:scanId`；`Scans.vue` 将 `scanId` 与筛选/排序落到 URL，
   增加「最近扫描」列表、库内状态与证据链校验提示、5 秒轮询与窗口聚焦刷新、
   「本轮待审批堆积与交接清单」卡片与写入交接证据按钮；`Approvals.vue` 与
   `Evidence.vue` 同步展示交接信息。

## 4. 后果

- 正面：上一轮审批人离线留下的堆积变成可校验、可机器读取的链内证据；下一轮 Agent
  能依据 `handoff_digest` / `chain_head_hash` / `evidence_anchor` 判断续跑边界而不越权；
  提交人刷新或分享链接后可恢复扫描视图，审批完成后无需手工刷新即可看到最新结论。
- 代价：出现待审批堆积时会多写 1 条 `handoff` 记录（堆积不变时幂等不重复写）；
  全链 `verify()` 与锚点的 `record_count` 相应增加；`verify_scan()` 改为读取全链哈希序列，
  复杂度仍为 O(n)。
- 兼容：既有 `chain.jsonl` 不变仍可校验；`handoff` 记录使用保留 `scan_id`，不改变
  既有扫描的 `replay`/报告口径；未配置 `HandoffService` 的旧式 `ScanService` 构造保持兼容。

## 5. 验证方式

见 `docs/COMPLETION.md` §9 的实测输出（含命令、日期与测试计数）。
