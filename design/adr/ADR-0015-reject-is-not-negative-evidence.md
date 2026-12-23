# ADR-0015：Agent 的 reject（不验证）不作否定证据——结论落 INCONCLUSIVE、签署须有攻击证据

- 状态：已采纳
- 日期：2026-12-23
- 版本：v1.1.11（CR-2026-002 CR-01）
- 关联：`ADR-0007`（预算）、`design/spec/behavior.md` §1/§2/§7/§7.1、回执 v3.1 §2.5

## 1. 背景

v1.1.5 引入决策项 `reject`（Agent 明确"不验证"）：不执行攻击、不耗攻击请求。当时把它的
结论落成 `REJECTED`，对外映射 `NOT_CONFIRMED`，且 signer 可对任意 CONFIRMED/REJECTED
结论签署（只校验状态、不校验是否执行过验证攻击）。这带来两个口径问题：

1. **「看了一眼决定不测」被记成「已排除」**：REJECTED 在对外四态里对应"检查充分、
   未达标准"，而 reject 根本没走验证步骤；回执 v3.1 §2.5 已约定"未走完关键验证步骤、
   仅凭告警无法判断的记证据不足"。两者冲突，也让「已排除」清单混入从未验证的候选。
2. **签署背书失真**：Ed25519 签名表示"复核后确认此结论"，给一个从未跑过验证攻击的
   结论签名，等于给「没查清」盖章。CR-2026-002 实测：无 attack 证据的 REJECTED 可成功签名。

同期还发现 `tests/test_conclusion_semantics.py::test_human_reject_still_yields_rejected`
的断言整体写在 `if pending:` 之内，静态样本下 pending 为空、断言从未执行（空转用例）；
人工否决早已落 INCONCLUSIVE，与文件头"只有人工明确否决才落 REJECTED"互相矛盾。

## 2. 前置调研（备选方案对比）

**A. reject 怎么归类？**

| 方案 | 归类 | 代价 | 结论 |
|---|---|---|---|
| 保持 REJECTED（对外 NOT_CONFIRMED）+ 仅禁止无证据签署 | 已排除 | 语义仍失真；REJECTED 与 INCONCLUSIVE 的边界混乱 | 未采纳 |
| **INCONCLUSIVE（对外 INCONCLUSIVE）+ 报告单列 agent_reject** | 证据不足 | 报告/指标分布口径要同步（REJECTED 归零、INCONCLUSIVE 上升，TP/FP/FN/TN 不变） | **采纳** |
| 不回结论、挂起 PENDING | 待定 | "待定"要求有人再动作；reject 是 Agent 的有意决定，不是缺资源 | 未采纳 |

**B. 签署门槛怎么实现？**

| 方案 | 做法 | 结论 |
|---|---|---|
| 只查结论状态（现状） | CONFIRMED/REJECTED 即签 | 未采纳（CR 指出的缺陷） |
| **查 attack 执行证据**：`attack_runs` 经 `decisions.candidate_id` 关联到该候选才算 | 真正执行过白名单攻击函数才有行；reject/挂起/模型失败/人工否决都不产生 | **采纳** |
| 新增显式人工排除动作落 REJECTED | 语义最完整但需新 UI/状态机/权限设计 | 未在本期采纳（REJECTED 自 v1.1.11 起无自动生产者，仅历史状态） |

**C. 报告口径**：把 `agent_reject` 单列进 `metrics.agent_reject` 并在指标行打印
`不验证(agent_reject)=N`，与 INCONCLUSIVE 分开呈现，便于区分"Agent 判定不该打"与
"打了但没打着"。

## 3. 决策

1. `ScanService.run_scan` 的 reject 分支：不执行攻击、不写 attack 证据，结论
   `_conclude(cand, CandidateState.INCONCLUSIVE, EvidenceLevel.OBSERVED,
   decided_by="agent:<source>-reject", note=reason)`；计数 `agent_reject`，返回值同时
   给 `agent_reject` 与兼容别名 `rejected`。**REJECTED 不再由自动链路产生**。
2. `ScanService.sign_conclusion` 增加门槛：状态 ∈ {CONFIRMED, REJECTED} 之后，还要求
   `ScanRepository.has_attack_evidence(candidate_id)`（`attack_runs` 存在记录），否则
   `AuthorizationError`（路由映射 **400**）。历史遗留的无证据 REJECTED 一律拒签。
3. 结论列表 `GET /api/conclusions` 每行返回 `has_attack_evidence`（`EXISTS` 子查询）；
   `Scans.vue` 签署按钮条件增加 `c.has_attack_evidence`，并更新提示文案。前端只是体验，
   后端才是门槛。
4. `ReporterService.summary / metrics_global` 增加 `agent_reject`（`decided_by LIKE '%-reject'`
   的结论计数），报告指标行打印 `不验证(agent_reject)=N`。
5. 对外四态映射不改 `external_status_of`：INCONCLUSIVE 结论映射 INCONCLUSIVE。
   **语义修正不改变冻结数值**：TP/FP/FN/TN 不变（REJECTED 与 INCONCLUSIVE 对外都不是
   CONFIRMED），完成率只把 INCOMPLETE 视为未完成；会变的是四态分布（REJECTED 归零、
   INCONCLUSIVE 上升），属口径修正而非检出能力回退。

## 4. 后果

- 正面：结论语义与回执 §2.5 一致；「已排除」不再被未验证候选稀释；签名只给经过验证
  攻击的结论；`agent_reject` 可单独统计；空转用例按新口径改写为真实断言
  （`test_contract_v115.py::test_llm_reject_decision_skips_attack_and_maps_to_inconclusive`）。
- 代价：REJECTED 成为历史状态（运行期不可达），保留其签署资格只为历史数据；报告里
  REJECTED 计数会变为 0、INCONCLUSIVE 增加，对照时需注明。
- 既有测试同步：`test_contract_v115.py` reject 用例按书面口径改写（非放松断言：
  仍断言不耗攻击请求、留痕、对外状态，并新增 `agent_reject` 与"无 REJECTED 行"断言）。

## 5. 验证方式

- `python -m pytest tests/test_reject_and_signing.py -q`（4 条：reject→INCONCLUSIVE 且不耗
  攻击请求；无攻击证据的历史 REJECTED 签署返回 400；有攻击证据的 REJECTED 可签且
  证据 manifest 验签通过；服务层无证据 REJECTED 抛 `AuthorizationError` 且无签名）；
- `python -m pytest tests/test_contract_v115.py -q`；全量 `python -m pytest -q` → 493 passed, 1 skipped；
- 文档：`brief/requirements.md` §4/§5、`design/spec/behavior.md` §1/§2/§7/§7.1/§9、
  `review/对照承诺落实清单-v1.1.5-2026-12-19.md` §4。