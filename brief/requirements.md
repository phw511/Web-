# 需求契约（brief）

> 本文是需求的唯一定义处。计划书（`docs/Web漏洞检测工具项目计划书.md`）提供背景与课程口径，
> 本文提供**可判定的验收口径**与**到测试用例的映射**。冲突时以本文 + 计划书 2.1/2.2/2.3 为准。

## 1. 项目目标

在**已授权**目标上自动完成"检测 → Agent 决策 → 分级授权 → 验证型模拟攻击 → 证据留痕 → 复核签署"闭环，
产出可追溯、可追责、可机器校验的漏洞结论。

成功判据（任一不成立即未达标）：

1. 干净环境按 README 可启动，无手工修补；
2. 同一输入的结论可由 CLI / Web / API 三条路径互证；
3. 每条结论可回溯到请求/响应/决策/审批证据，且证据链可独立校验；
4. 未授权目标零发包，可被测试证明；
5. 全部指标口径可机器断言，含"未运行"的如实标注。

## 2. 功能需求（F1–F10）

| 编号 | 需求 | 验收口径（可判定） | 落点 |
|---|---|---|---|
| F1 | 目标输入 | 界面/CLI 接受 URL 或请求模板；**未注册目标无法发包** | `targets.py`、`egress.py`、`test_egress.py` |
| F2 | 漏洞检测 | 注入/目录敏感文件类漏洞产出候选，且**已知安全响应不误报、已知漏洞响应必命中** | `detector/{sqli,xss,lfi}.py`、`test_detector_judgment.py` |
| F3 | Agent 决策 | 只能从白名单挑选函数，理由须引用候选证据；无匹配函数时挂起不崩 | `agent/rule_agent.py`、`agent/llm_agent.py`、`test_rule_agent.py`、`test_llm_agent.py` |
| F4 | 授权控制 | 低危自动放行、中危 approver、高危 signer；每次放行留审批证据 | `pipeline.py`、`authz/service.py`、`test_budget.py` |
| F5 | 模拟攻击 | 只调白名单函数，出站走唯一出口，采集响应证据 | `attacker/`、`egress.py` |
| F6 | 复核闭环 | 结论须有状态机判定 + 人工签署；INCONCLUSIVE 不可签署 | `pipeline.py`、`conclusions.py`、`test_state_machine.py` |
| F7 | 界面操作 | 配置目标、查看候选、审批攻击、查看结果、导出报告 | `frontend/`、`web/routers/` |
| F8 | 结果可视化 | 表格 + 状态徽标 + 分布图（**图表为后续项，当前仅表格**） | `frontend/src/views/`、`sim/viz.py` |
| F9 | 证据与报告 | 记录请求/响应/调用/审批；导出 JSON/MD/HTML | `evidence/store.py`、`report/reporter.py` |
| F10 | 指标统计 | TP/FP/INCONCLUSIVE 可算；FN 无真值集时**如实为 null** | `reporter.py`、`eval/truth-set.md` |
| F11 | 证据包离线校验（v1.1.11 / CR-02） | `evidence export --scan <id> --out <dir\|zip>` 产出自包含包（7 条目，records 保持密文）；`python -m webvuln.verify_bundle <path>` 仅依赖标准库 + cryptography、不读库不持私钥，输出固定 JSON 且退出码 0/1；五类篡改各自返回可区分错误码 | `evidence/bundle.py`、`verify_bundle.py`、`cli.py`、`test_evidence_bundle.py` |

## 3. 范围与反例

| 边界 | 属于范围 | 不属于范围（反例） |
|---|---|---|
| 目标 | 已注册且双人审批通过的 URL | 未授权目标、他人系统 |
| 攻击强度 | 验证型、副作用最小化且可预期 | 数据篡改、写操作、getShell、不可逆变更 |
| 授权 | 白名单注册 + 可逆性分级放行 | 无授权控制的全自动执行 |
| 形态 | Web 界面 + CLI/API 双入口 | 复杂后台、SaaS 多租户 |
| 检测方式 | 单请求/响应为主 + 固定词表受限探测 | 主动爬虫、大规模目标发现 |

**明确不做**：真实漏洞利用、批量扫描互联网、绕过 WAF、留存敏感原文的明文导出。

## 4. 授权分级

| 级别 | 判定依据 | 放行方式 | 本仓库实例 |
|---|---|---|---|
| 低危 | 只读、无副作用、可逆 | Agent 自动放行，证据记 `system(auto)` | `sqli_boolean_probe`、`xss_reflected_probe` |
| 中危 | 只读但影响面较大 | approver 人工确认 + 必填理由 | `lfi_traversal_probe` |
| 高危 | 不可逆/破坏性 | signer 逐条确认 + 记录理由 | 当前无（元数据防线禁止自标低危） |

**结论签署门槛（v1.1.11 / CR-2026-002 CR-01，书面确认口径）**：

- 仅 `CONFIRMED` / `REJECTED` 可签署；`SUSPECTED` / `INCONCLUSIVE` / `INCOMPLETE` 不可签；
- 且**该候选须存在至少一条攻击执行证据**（`attack_runs` 有记录，即真正执行过白名单验证攻击）。
  无攻击证据的结论调用 `POST /api/conclusions/{id}/sign` 返回 400，前端不显示「签署」按钮；
- Agent 的 `reject`（不验证）决策不执行攻击、不耗攻击请求，结论落 **INCONCLUSIVE（证据不足）**，
  `decided_by=agent:<source>-reject`，对外映射 INCONCLUSIVE，报告中单列 `agent_reject` 计数；
  **不再落 REJECTED（已排除）**——"没验过"不等于"验过不存在"（见 ADR-0015）；
- REJECTED 自 v1.1.11 起无自动链路生产者，仅作为历史遗留状态存在（有攻击证据的可签，无证据不可签）。

## 5. 验收项 ↔ 测试用例对照矩阵

| 验收项 | 判据 | 用例 |
|---|---|---|
| 可运行 | 干净环境按 README 启动 | 手工 + `sim-demo` |
| 可复现 | 证据快照重放一致；重扫差异由证据解释 | `test_hash_chain.py`、`test_state_machine.py` |
| 可判定 | 结论落 CONFIRMED/REJECTED/INCONCLUSIVE | `test_state_machine.py` |
| 授权合规 | 双人审批、提交≠审批、分级放行 | `test_egress.py::test_same_person_cannot_approve`、`test_api_roles.py` |
| 出口管控 | 未注册目标零发包、越范围拦截、SSRF 拦截 | `test_egress.py`（4 条） |
| 预算约束 | 四项上限超限即停并留痕 | `test_budget.py`（4 条） |
| 判定自测 | 已知安全不误报 / 已知漏洞必命中 | `test_detector_judgment.py`（7 条） |
| 运行身份与 manifest | 每条证据带 app_version，manifest 逐条可查 | `test_evidence_manifest.py`（4 条） |
| 可追溯 | 结论回溯到候选→决策→审批→攻击证据 | `test_state_machine.py::test_full_pipeline_low_risk` |
| 复核闭环 | CONFIRMED/REJECTED 可签署，INCONCLUSIVE 不可 | `test_state_machine.py::test_sign_*` |
| reject 语义（CR-01） | reject → INCONCLUSIVE 且不耗攻击请求；对外 INCONCLUSIVE；报告单列 `agent_reject` | `test_reject_and_signing.py::test_reject_yields_inconclusive_and_spends_no_attack_request`、`test_contract_v115.py::test_llm_reject_decision_skips_attack_and_maps_to_inconclusive` |
| 签署门槛（CR-01） | 无 attack 证据的 REJECTED 签署返回 400；有 attack 证据的 REJECTED 可签；历史无证据 REJECTED 不可签；前端按 `has_attack_evidence` 隐藏按钮 | `test_reject_and_signing.py`（4 条） |
| 证据包离线校验（CR-02） | 导出 7 条目、records 保持密文、SHA256SUMS 可核对；干净目录独立进程 `valid=true` 退出码 0；五类篡改退出码 1 且错误码可区分 | `test_evidence_bundle.py`（8 条）、`test_architecture.py::test_verify_bundle_is_standalone_stdlib_plus_cryptography` |
| 可回滚 | 旧 tag 干净启动 + 证据恢复后 verify 通过 | 流程见 `release/rollback.md`（需 git 操作，未自动化） |

## 6. 非功能约束

| 约束 | 数值/口径 | 实现位置 |
|---|---|---|
| 单目标决策轮次 | ≤ 10 | `BudgetGuard.check_round` |
| 单目标检测总时长 | ≤ 300s | `BudgetGuard.check_time` |
| 单目标攻击请求 | ≤ 50 条 | `EgressGateway.send_attack` |
| 全局攻击并发 | ≤ 2 | `BudgetGuard.acquire_slot` |
| 依赖 | 仅 fastapi/uvicorn/pydantic/requests/httpx/cryptography + pytest | `requirements.txt` |
| 依赖方向 | interfaces → application → contracts/models；infrastructure 只被组合根引用 | `tests/test_architecture.py`（AST 守卫） |
| 真值集 | TP/FP/FN/TN 四项必须为实测数字，不得以 `null` 交付 | `eval/truth-set-lab.json`（13 条：5 正 + 8 负） |
| 并发安全 | 多线程并发写不得丢数据，证据链并发后仍须 `verify()` 通过 | `tests/test_concurrency.py` |
| 证据完整性 | 篡改、尾部截断、同长度替换都必须被 `verify()` 发现 | `tests/test_evidence_anchor.py` |
| 安全默认值 | 出厂默认密钥必须让 Web 服务拒绝启动 | `tests/test_security_defaults.py` |
| 授权范围 | 路径含 `..`（含多重百分号编码）一律判越权 | `tests/test_egress_hardening.py` |
| 出口 IP | 校验过的 IP 必须是实际建连的 IP；不得读环境代理 | `tests/test_egress_hardening.py` |
| 证据完整性 | 哈希链不可篡改，篡改必被 `verify()` 发现 | `evidence/store.py` |

## 7. 变更记录

| 版本 | 变更 |
|---|---|
| 0.1.0 | 四段闭环 MVP：SQLi 单类全链路、双人审批、哈希链、Web/CLI 双入口 |
| 0.2.0 | 补预算四项强制、app_version、manifest 逐条索引；审批角色下沉；LLM Agent 可插拔骨架；修复 `test_budget` 密码 bug |
| 1.0.0 | **完成态交付**。① 分层重构：新增 `application`（`ScanService`/`EvaluationService`）与 `infrastructure`（`repositories`/`transport`），`container.py` 退化为门面，装配集中到 `bootstrap.py`；SQL 与装配各只一处，`test_architecture.py` 以 AST 守卫依赖方向。② 真值集闭环：内置离线靶场（标准库 HTTP 服务，源码级真值）+ `EvaluationService` 计算 TP/FP/FN/TN，实测 TP=5/FP=0/FN=0/TN=5（P=R=100%），FN/TN 不再是 `null`。③ 证据加密（AES-256-GCM 信封，DEK+KEK）与结论签名（Ed25519）端到端跑通。④ 前端统计页（零依赖内联 SVG）。⑤ `scripts/rollback.py` 一键回滚演练。⑥ 测试 35 → 73 条（16 文件），全绿。⑦ 修复 `truth_entries.exists` 列名冲突、`execute_approved` 传 dict 崩溃、IDOR/配置攻击函数漏注册 |
| 1.0.2 | **结论正确性与真值可信度**（不加功能）。第二轮复核查出 4 类缺陷：① `config_probe` 判据含 `"="`，任何返回 200 的 HTML 页面都判 `matched=True`，进而被标成 `CONFIRMED`/`REPRODUCED`——改为按路径选文件特有特征短语；② 判定口径三处不一致（检测器 20%+复验、SQLi 攻击 20% 无复验、IDOR 15%）——载荷与判定统一到 `contracts/verdict.py`；③ 靶场按检测器载荷字面量分支，`TP=5/FP=0` 是同源自证——靶场改为真 SQLite 查询 / 真模板渲染 / 真 `normpath` 路径拼接，等价载荷同样命中；④ 锚点与链同库且删除即退回"首次运行"——锚点外置到证据目录之外并 Ed25519 签名。真值集 13 → 15 条（5 正 + 10 负），测试 106 → 164 条（27 文件）。详见 `docs/AUDIT-round2-2026-12-08.md`、`ADR-0012` |
| 1.0.1 | **缺陷修复**（不加功能）。复核 v1.0.0 查出 6 个代码级缺陷并全部修复：① 并发写丢数据（8 线程 480 条只落 84）与证据链分叉（120 条只写 29 且 `verify()`=False）——`Database` 加 `RLock` + WAL，`append()` 整体持锁；② 默认 JWT 密钥可伪造 `role=admin` 令牌——Web 入口拒绝启动；③ 授权路径 `/api/../admin` 等 5 条可绕——解码到不动点并按段拒绝 `..`；④ SSRF 的 TOCTOU 与环境代理绕过——`send_pinned()` 钉住已校验 IP，默认 `trust_env=False`；⑤ SQLi 检测器把 `"mysql"` 当报错特征、布尔判定无对照——删裸产品名，布尔候选要求重放响应逐字节相同；⑥ 哈希链不防尾部截断——新增 `evidence_anchor` 表。真值集扩容到 13 条（5 正 + 8 负，新增"非定制负样本"与 `doc` 惰性参数），测试 73 → 106 条（23 文件）。详见 `docs/AUDIT-2026-12-08.md`、`ADR-0011` |
| 1.1.11 | **CR-2026-002 书面确认口径落地**（v1.1.10 基线）。① CR-01：Agent reject（不验证）结论由 REJECTED 改为 INCONCLUSIVE（`decided_by=agent:<source>-reject`，对外 INCONCLUSIVE，报告单列 `agent_reject`）；签署门槛增加"该候选存在 attack_runs 执行证据"，无证据 400，前端按 `has_attack_evidence` 隐藏签署按钮。② CR-02：新增 `evidence export --scan <id> --out <dir\|zip>`（7 条目、records 保持密文、扫描级 Ed25519 锚点 + records_root）与独立校验器 `python -m webvuln.verify_bundle`（仅标准库 + cryptography，固定 JSON、退出码 0/1，五类篡改可区分错误码）。③ 文档：ADR-0014/0015、behavior.md §1/§2/§7/§7.1/§8/§9/§10、回执对照清单 §4。测试 479 → 493 passed（新增 `test_reject_and_signing.py` 4 条、`test_evidence_bundle.py` 8 条、`test_architecture.py` 2 条；`test_contract_v115.py` reject 用例随口径改写） |
