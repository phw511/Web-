"""扫描编排用例：检测 → 决策 → 分级放行 → 验证攻击 → 结论 → 证据。

这是应用层唯一知道"一次扫描怎么走完"的地方，它只依赖契约与仓储，
不 import 任何检测器、Agent、执行器的具体实现（见 code-style 第 1 节）。
具体用哪些实现，全部由组合根 `bootstrap.py` 决定。

四条不可违反的约束：
1. 低危函数由 Agent 自动放行（证据记 `system(auto)` 审批）；中高危只产出审批单；
2. 时长、轮次与请求预算在本层/出口强制：超限即停，状态 `stopped_budget` 并留痕；
   v1.1.5 起任意一项超限都停止本次扫描（该样本未走完 → 对外 INCOMPLETE）；
3. Agent 找不到白名单函数时挂起该候选（v1.1.5：挂起 → 结论 INCOMPLETE）；
4. 任何未预期异常都把扫描标记 `failed` 并留痕，避免"永远 running"的僵尸扫描。

v1.1.5（跨组对照冻结项）：
- 模型失败（服务不可用/额度不足/输出不合规/剩余时间不足）→ 中止当前轮并落
  `INCOMPLETE` 结论，**不降级为规则 Agent 计入主对照**；
- 每次模型调用/缓存命中写 `llm_call` 证据（含 Token、耗时）；
- Agent 的"不验证（reject）"决策不执行攻击、结论落 INCONCLUSIVE（v1.1.11
  起，见 CR-2026-002 CR-01），decided_by 记 `agent:<source>-reject`，对外映射
  INCONCLUSIVE（证据不足）；不再写 REJECTED（已排除）——"没验过"不是"验过没有"；
- 人工审批期间暂停墙钟计时并单列人工耗时（决策 → 审批时间戳）。

v1.1.11（CR-2026-002）：
- 签署门槛：仅 CONFIRMED/REJECTED 且该候选存在至少一条 attack 执行证据
  （attack_runs 行，由 AttackExecutor 执行后写入）才允许签署；无攻击证据的
  结论（含历史遗留的无证据 REJECTED、reject 决策产生的 INCONCLUSIVE）一律拒签。
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional

from webvuln.contracts.agent import (
    AgentDecisionError, DecisionAgent, DecisionContext, DecisionIncompleteError,
)
from webvuln.contracts.attack import (
    REJECT_FUNCTION, AttackExecutorContract, AttackRegistry,
)
from webvuln.contracts.authz import AuthorizationError, Authorizer
from webvuln.contracts.budget import (
    BudgetExceeded, BudgetGuardContract, current_scan_id,
)
from webvuln.contracts.detector import DetectorEngineContract
from webvuln.contracts.discovery import CatalogEndpointSource, DiscoveryContract
from webvuln.contracts.evidence import EvidenceStore
from webvuln.contracts.signing import ConclusionSigner, build_conclusion_payload
from webvuln.application.handoff_service import HandoffService, INTERRUPTED_STATUSES
from webvuln.infrastructure.repositories import ConclusionRepository, ScanRepository
from webvuln.models.schemas import (
    AttackDecision, CandidateState, Conclusion, EvidenceLevel, FindingCandidate,
    HttpSpec, RiskLevel, TargetRegistration, now_iso, uid,
)

STATUS_RUNNING = "running"
STATUS_FINISHED = "finished"
STATUS_STOPPED_BUDGET = "stopped_budget"
STATUS_INCOMPLETE = "incomplete"   # v1.1.5：模型侧失败中止当前样本（该样本未走完）
STATUS_FAILED = "failed"


class ScanService:
    def __init__(
        self,
        scans: ScanRepository,
        conclusions: ConclusionRepository,
        authorizer: Authorizer,
        engine: DetectorEngineContract,
        agent: DecisionAgent,
        executor: AttackExecutorContract,
        evidence: EvidenceStore,
        registry: AttackRegistry,
        budget: Optional[BudgetGuardContract] = None,
        signer: Optional[ConclusionSigner] = None,
        discovery: Optional[DiscoveryContract] = None,
        vuln_scope: Optional[list[str]] = None,
        catalog: Optional[CatalogEndpointSource] = None,
        handoff: Optional[HandoffService] = None,
    ):
        self.scans = scans
        self.conclusions = conclusions
        self.authorizer = authorizer
        self.engine = engine
        self.agent = agent
        self.executor = executor
        self.evidence = evidence
        self.registry = registry
        self.budget = budget
        self.discovery = discovery
        # v1.1.8：导入过公开清单的目标，扫描面改由清单样本决定（见
        # `CatalogEndpointSource` 的说明）。未注入或目标无批次时行为不变。
        self.catalog = catalog
        # 生效的检测范围（空列表 = 全量）；由组合根从 WEBVULN_VULN_SCOPE 解析
        self.vuln_scope = list(vuln_scope or [])
        # 签署器独立注入：签名能力不该藏在证据存储里（存储只负责存）
        self.signer = signer or getattr(evidence, "signer", None)
        # 跨轮交接：审批人离线而残留未决工作时，把堆积固化为链内 handoff 证据
        self.handoff = handoff

    # ------------------------------------------------------------------ 扫描主流程
    def run_scan(self, target_id: str, username: str,
                 sample_ids: Optional[list[str]] = None) -> dict:
        return self._run_scan(target_id, username, sample_ids=sample_ids)

    # ------------------------------------------------------ 续跑（v1.1.13，新建子扫描）
    def resume_scan(self, parent_scan_id: str, username: str,
                    sample_ids: Optional[list[str]] = None) -> dict:
        """新建续跑扫描承接中断/未执行完的工作（旧扫描与证据保持不可变）。

        语义（v1.1.13，ADR-0017）：
        - 新 scan_id + `parent_scan_id` 关联父扫描，旧扫描不追加任何记录；
        - 重新检测得到候选后按"候选签名"(vuln_type|endpoint|parameter) 与扫描族
          （父→祖父…）的决策比对：
          * 已有攻击执行记录（attack_runs）→ 跳过，不重复发送验证攻击；
          * 已批准但未执行（approvals approve 且无 attack_runs）→ 沿用原审批人与
            理由直接执行，不要求重新审批；
          * 仍待审批 / 已否决 / 已结论 → 跳过（待审批项继续走原扫描的审批流程，
            避免同一候选出现两张审批单）；
          * 其余为剩余候选，按正常流程检测→决策→分级放行。
        - 仅中断扫描（stopped_budget/incomplete/failed）或存在已批准未执行决策的
          叶子扫描可续跑；每个父扫描只允许续跑一次（防止扇出重复工作）。
        """
        parent = self.scans.get_scan(parent_scan_id)
        if parent is None:
            raise ValueError(f"扫描不存在: {parent_scan_id}")
        child = self.scans.child_scan(parent_scan_id)
        if child is not None:
            raise AuthorizationError(
                f"该扫描已续跑为 {child['id']}，请续跑最新的子扫描"
            )
        resume_plan = self._build_resume_plan(parent_scan_id)
        has_approved_unexecuted = any(
            d["scan_id"] == parent_scan_id and d.get("approval_action") == "approve"
            and not d.get("executed")
            for d in self.scans.decisions_with_status(self._ancestor_ids(parent_scan_id))
        )
        if parent["status"] not in INTERRUPTED_STATUSES and not has_approved_unexecuted:
            raise AuthorizationError(
                "该扫描不是中断状态，也没有已批准未执行完的决策，无需续跑"
            )
        target = self.authorizer.get_target(parent["target_id"])
        if target is None or target.status.value != "approved":
            raise AuthorizationError("目标不存在或未获批")
        if sample_ids is None:
            sample_ids = self._sample_ids_of(parent_scan_id)
        return self._run_scan(
            target.id, username, sample_ids=sample_ids,
            parent_scan_id=parent_scan_id, resume_plan=resume_plan,
        )

    def _ancestor_ids(self, scan_id: str) -> list[str]:
        """扫描族祖先链（含自身），按从旧到新排序。"""
        ids: list[str] = []
        seen: set[str] = set()
        cur = scan_id or ""
        while cur and cur not in seen:
            seen.add(cur)
            ids.append(cur)
            row = self.scans.get_scan(cur) or {}
            cur = row.get("parent_scan_id") or ""
        return list(reversed(ids))

    def _sample_ids_of(self, scan_id: str) -> Optional[list[str]]:
        """从 scan_start 证据取回该扫描的清单样本编号（续跑沿用同一扫描面）。"""
        try:
            for record in self.evidence.for_scan(scan_id):
                if record.kind == "scan_start":
                    values = (record.payload or {}).get("sample_ids") or []
                    return [str(v) for v in values] or None
        except Exception:  # noqa: BLE001 - 证据不可解密时退化为整批扫描面
            return None
        return None

    def _build_resume_plan(self, parent_scan_id: str) -> dict:
        """按扫描族决策状态生成续跑计划（只读，不写库不改链）。"""
        ancestors = self._ancestor_ids(parent_scan_id)
        executed: dict[str, dict] = {}
        approved: dict[str, dict] = {}
        deferred: dict[str, dict] = {}
        blocked: dict[str, dict] = {}
        for row in self.scans.decisions_with_status(ancestors):
            sig = _decision_signature(row)
            if row.get("executed"):
                executed.setdefault(sig, row)
            elif row.get("approval_action") == "approve":
                approved[sig] = row         # 自旧向新遍历：更近的批准覆盖旧的
            elif row.get("approval_action") == "reject":
                blocked[sig] = row
            elif row.get("function_name") == REJECT_FUNCTION or row.get("conclusion_state"):
                blocked[sig] = row
            elif (row.get("risk_level") or "") == RiskLevel.LOW.value:
                approved[sig] = row         # 低危自动放行，同样可直接沿用
            else:
                deferred[sig] = row         # 仍待人工审批：不重复制单
        return {
            "ancestors": ancestors,
            "executed": executed,
            "approved": approved,
            "deferred": deferred,
            "blocked": blocked,
        }

    def _inherit_approved(self, scan_id: str, target: TargetRegistration,
                          cand: FindingCandidate, row: dict) -> Conclusion:
        """沿用父扫描已批准（或低危自动放行）的决策：不重新审批、不再问 Agent。"""
        parent_decision_id = row["decision_id"]
        decision = AttackDecision(
            id=uid("dec"), candidate_id=cand.id,
            function_name=row["function_name"],
            reason=row.get("reason") or "",
            expected_result=row.get("expected_result") or "",
            decision_source=row.get("decision_source") or "rule",
            cache_hit=bool(row.get("cache_hit")),
        )
        self.scans.add_decision(decision, row.get("risk_level") or RiskLevel.MEDIUM.value)
        self.evidence.append(scan_id, "decision", {
            **decision.model_dump(), "inherited_from": parent_decision_id,
        })
        approver = row.get("approved_by") or ""
        if approver:
            reason = (f"沿用父扫描已批准决策 {parent_decision_id}"
                      f"（原审批人 {approver}：{row.get('approval_reason') or ''}）")
        else:
            approver = "system(auto)"
            reason = f"低危函数按可逆性分级自动放行（沿用父扫描决策 {parent_decision_id}）"
        # 在新决策上落一条真实审批记录，使子扫描/孙扫描与交接清单口径一致
        self.authorizer.record_attack_approval(approver, decision.id, "approve", reason)
        self.evidence.append(scan_id, "approval", {
            "decision_id": decision.id, "action": "approve", "actor": approver,
            "reason": reason, "inherited_from": parent_decision_id,
            "parent_scan_id": row.get("scan_id") or "",
        })
        return self._execute_and_conclude(scan_id, target, cand, decision)

    def _run_scan(self, target_id: str, username: str,
                  sample_ids: Optional[list[str]] = None,
                  parent_scan_id: str = "",
                  resume_plan: Optional[dict] = None) -> dict:
        target = self.authorizer.get_target(target_id)
        if target is None or target.status.value != "approved":
            raise AuthorizationError("目标不存在或未获批")

        scan_id = uid("scan")
        if self.budget is not None:
            self.budget.start_scan(scan_id, target.url)
        self.scans.create_scan(scan_id, target_id, username,
                               parent_scan_id=parent_scan_id)
        start_payload = {
            "target_id": target_id, "url": target.url, "by": username,
            "vuln_scope": list(self.vuln_scope),
            "catalog_batch_id": target.catalog_batch_id,
            "sample_ids": list(sample_ids or []),
        }
        if parent_scan_id:
            start_payload["parent_scan_id"] = parent_scan_id
        self.evidence.append(scan_id, "scan_start", start_payload)

        candidates_count = 0
        detector_faults: list = []      # 检测器自身异常（健康项 4.3），随结果返回
        executed = pending = suspended = incomplete = agent_reject = 0
        inherited = skipped_executed = skipped_handled = 0
        incomplete_error: DecisionIncompleteError | None = None
        discovered: list = []
        token = current_scan_id.set(scan_id)
        try:
            self._check_time("发现启动", scan_id)
            # v1.1.8：清单导入的目标优先用清单样本当扫描面。爬虫在这类目标上
            # 必须让路——第三方书面授权只覆盖已登记路径与参数，顺手扩展的
            # 路径哪怕不喘气也属越界；而且"一运行=一样本"要靠样本编号定位。
            catalog_scoped: list = []
            if self.catalog is not None and target.catalog_batch_id:
                catalog_scoped = list(
                    self.catalog.endpoints_for(target, sample_ids or None) or [])
                if not catalog_scoped:
                    raise AuthorizationError(
                        f"目标 {target_id} 属于批次 {target.catalog_batch_id}，但清单里"
                        f"找不到样本 {list(sample_ids or [])}"
                        "（编号写错或批次样本缺失，拒绝退化成爬虫扫描）"
                    )
                self.evidence.append(scan_id, "catalog_scope", {
                    "batch_id": target.catalog_batch_id,
                    "count": len(catalog_scoped),
                    "samples": [{
                        "sample_id": e.source.split(":")[-1],
                        "url": e.url,
                        "params": sorted(e.params),
                    } for e in catalog_scoped],
                })
                discovered = catalog_scoped
            elif self.discovery is not None:
                discovered = self.discovery.discover(target)
                self.evidence.append(scan_id, "discovery", {
                    "endpoints": [e.to_dict() for e in discovered],
                    "count": len(discovered),
                })

            self._check_time("检测启动", scan_id)
            candidates = self.engine.run(target, scan_id, discovered)
            if self.vuln_scope:
                # 检测引擎已按范围跳过无关检测器；这里再兜一层，防止实现层漏筛
                candidates = [c for c in candidates
                              if c.vuln_type.value in self.vuln_scope]
            candidates_count = len(candidates)

            # 健康项 4.3：检测器自身异常 → 写完证据链再继续。
            # "没能测"必须和"测过没发现"区分开，否则一次属性名拼错就会永久
            # 表现为"该目标安全"，而这在扫描器产品里是最难被发现的错误。
            detector_faults = list(getattr(self.engine, "faults", []) or [])
            for fault in detector_faults:
                self.evidence.append(scan_id, "detector_fault", fault)

            if resume_plan is not None:
                # 续跑计划先入链再执行：即使中途再次中断，下一轮也能看到
                # "哪些签名已执行/已批准沿用/仍待审批"，避免重复发包或重复制单。
                self.evidence.append(scan_id, "resume_plan", {
                    "parent_scan_id": parent_scan_id,
                    "ancestors": resume_plan["ancestors"],
                    "executed_signatures": sorted(resume_plan["executed"].keys()),
                    "inherited_approvals": [
                        {"signature": sig, "parent_scan_id": row.get("scan_id") or "",
                         "parent_decision_id": row["decision_id"],
                         "function_name": row["function_name"],
                         "risk_level": row.get("risk_level") or ""}
                        for sig, row in sorted(resume_plan["approved"].items())
                    ],
                    "deferred_pending": sorted(resume_plan["deferred"].keys()),
                    "handled_signatures": sorted(resume_plan["blocked"].keys()),
                    "policy": (
                        "已执行过的攻击不重复发送；已批准决策沿用原审批；"
                        "待审批项仍走原扫描审批流程；旧扫描与证据不变"
                    ),
                })

            for index, cand in enumerate(candidates, start=1):
                self._check_time("逐个候选决策前", scan_id)
                if resume_plan is not None:
                    action = _plan_action(cand, resume_plan)
                    if action == "skip_executed":
                        # 已执行过的攻击不重复发送（同一候选签名已有 attack_runs）
                        skipped_executed += 1
                        continue
                    if action == "skip_handled":
                        # 仍待审批 / 已否决 / 已结论：留给原流程，不重复制单
                        skipped_handled += 1
                        continue
                    if action == "inherit":
                        # 已批准（或低危自动放行）但未执行：沿用原审批直接执行
                        self.scans.add_candidate(cand)
                        self._inherit_approved(
                            scan_id, target, cand,
                            resume_plan["approved"][_candidate_signature(cand)],
                        )
                        executed += 1
                        inherited += 1
                        continue
                self.scans.add_candidate(cand)
                context = DecisionContext(
                    request_url=cand.endpoint,
                    # 决策上下文要看到"候选实际带的整组参数"，否则 Agent 只能
                    # 看到目标根地址的一个空参数，判断依据与真实请求不一致。
                    request_params=dict(cand.endpoint_params)
                    or {cand.parameter: ""},
                    response_excerpt=cand.response_excerpt or "",
                    response_status=cand.response_status,
                    claim=cand.claim,
                    scan_id=scan_id,
                    deadline_monotonic=(
                        self.budget.deadline_monotonic(scan_id)
                        if self.budget is not None else None
                    ),
                )
                try:
                    rounds_before = self._rounds_used(scan_id)
                    # v1.1.6：先预检再下发——上限已满时连一次模型调用都不该发出
                    # （记账在决策之后，光靠事后补记会多花一次调用）。
                    self._assert_round_available(scan_id)
                    decision = self.agent.decide(cand, self.registry, context)
                except BudgetExceeded:
                    self._drain_llm_traces(scan_id)
                    raise
                except DecisionIncompleteError as exc:
                    # v1.1.5：模型失败/输出不合规/剩余时间不足 → 中止当前样本
                    # （规则 4.2：达到上限或出错即停止该样本，只记该样本未完成），
                    # 当前候选落 INCOMPLETE，未处理候选不再下发；不降级规则 Agent。
                    self._drain_llm_traces(scan_id)
                    self.evidence.append(scan_id, "candidate_incomplete", {
                        "candidate_id": cand.id,
                        "vuln_type": cand.vuln_type.value,
                        "kind": exc.kind,
                        "reason": exc.reason,
                    })
                    self._conclude(
                        cand, CandidateState.INCOMPLETE, EvidenceLevel.OBSERVED,
                        decided_by="agent:llm-incomplete", note=exc.reason,
                    )
                    incomplete += 1
                    incomplete_error = exc
                    break
                except AgentDecisionError as exc:
                    # 无匹配白名单函数等：候选挂起。v3.1 2.5：挂起/中断 → 未完成
                    self._drain_llm_traces(scan_id)
                    suspended += 1
                    self.evidence.append(scan_id, "candidate_suspended", {
                        "candidate_id": cand.id,
                        "vuln_type": cand.vuln_type.value,
                        "reason": str(exc),
                    })
                    self._conclude(
                        cand, CandidateState.INCOMPLETE, EvidenceLevel.OBSERVED,
                        decided_by="agent:suspended", note=str(exc),
                    )
                    continue

                self._drain_llm_traces(scan_id)
                # v1.1.6：轮次上限是平台保证，不能只靠 Agent 自觉。Agent 已按
                # 真实模型调用记账时这里什么都不做；没记账（未注入预算/第三方
                # 实现）则由编排层补记一次，超限照样停在这里。
                self._ensure_round_accounted(scan_id, rounds_before)

                if decision.function_name == REJECT_FUNCTION:
                    # "不验证"决策：不执行攻击、不占攻击请求。CR-01（v1.1.11）：
                    # 结论落 INCONCLUSIVE（证据不足）而不是 REJECTED——"Agent 看了一眼
                    # 决定不测"不等于"经过验证攻击确认不存在"，后者才配叫已排除。
                    self.scans.add_decision(decision, "none")
                    self.evidence.append(scan_id, "decision", decision.model_dump())
                    self._conclude(
                        cand, CandidateState.INCONCLUSIVE, EvidenceLevel.OBSERVED,
                        decided_by="agent:" + decision.decision_source + "-reject",
                        note=decision.reason,
                    )
                    agent_reject += 1
                    continue

                meta = self.registry.get(decision.function_name).meta
                self.scans.add_decision(decision, meta.risk_level.value)
                self.evidence.append(scan_id, "decision", decision.model_dump())

                if meta.risk_level == RiskLevel.LOW:
                    self.evidence.append(scan_id, "approval", {
                        "decision_id": decision.id, "action": "approve",
                        "actor": "system(auto)",
                        "reason": "低危函数按可逆性分级自动放行（计划书 4.1）",
                    })
                    self._execute_and_conclude(scan_id, target, cand, decision)
                    executed += 1
                else:
                    self.evidence.append(scan_id, "pending_approval", {
                        "decision_id": decision.id,
                        "risk_level": meta.risk_level.value,
                    })
                    pending += 1

            if incomplete_error is not None:
                self.evidence.append(scan_id, "scan_incomplete", {
                    "kind": incomplete_error.kind,
                    "reason": incomplete_error.reason,
                    "processed_candidates": index,
                    "remaining_candidates": max(0, candidates_count - index),
                })
            if pending > 0 and self.budget is not None:
                # 等待人工审批：暂停墙钟计时（v3.0 §4）
                self.budget.pause_scan(scan_id)

        except BudgetExceeded as exc:
            self._drain_llm_traces(scan_id)
            self._record_budget_exceeded(scan_id, exc)
            # v3.0 §4.2：达到任一上限立即停止该样本（不把异常抛成整次实验失败）
            self.scans.set_status(scan_id, STATUS_STOPPED_BUDGET)
            if pending > 0 and self.budget is not None:
                self.budget.pause_scan(scan_id)
            self._seal_handoff()
            return self._resume_result(self._result(
                scan_id, candidates_count, executed, pending, suspended,
                str(exc), STATUS_STOPPED_BUDGET,
                detector_faults=len(detector_faults),
                incomplete=incomplete, agent_reject=agent_reject,
            ), parent_scan_id, resume_plan, skipped_executed, skipped_handled, inherited)
        except Exception as exc:
            self._drain_llm_traces(scan_id)
            self.scans.set_status(scan_id, STATUS_FAILED)
            self.evidence.append(scan_id, "scan_failed", {
                "error": f"{type(exc).__name__}: {exc}",
            })
            try:
                self._seal_handoff()
            except Exception:  # noqa: BLE001 - 交接留痕失败不得掩盖原始异常
                pass
            raise
        finally:
            current_scan_id.reset(token)

        if incomplete_error is not None:
            # 该样本因模型侧失败未走完：对外记 INCOMPLETE（评测层按未完成计）
            self.scans.set_status(scan_id, STATUS_INCOMPLETE)
            # v1.1.13：中断扫描本身也是交接清单的待办项（interrupted_scans），
            # 无论是否伴随 pending 都要固化；seal 幂等，内容不变不重复追加。
            self._seal_handoff()
            return self._resume_result(self._result(
                scan_id, candidates_count, executed, pending,
                suspended, "", STATUS_INCOMPLETE,
                detector_faults=len(detector_faults),
                incomplete=incomplete, agent_reject=agent_reject),
                parent_scan_id, resume_plan, skipped_executed, skipped_handled, inherited)

        self.scans.set_status(scan_id, STATUS_FINISHED)
        if pending > 0 or resume_plan is not None:
            # 续跑结束即使无新 pending 也要 seal：旧扫描已被子扫描取代，交接清单里
            # 的 interrupted_scans / approved_unexecuted 需要更新为"已处理"状态
            self._seal_handoff()
        return self._resume_result(self._result(
            scan_id, candidates_count, executed, pending,
            suspended, "", STATUS_FINISHED,
            detector_faults=len(detector_faults),
            incomplete=incomplete, agent_reject=agent_reject),
            parent_scan_id, resume_plan, skipped_executed, skipped_handled, inherited)

    # -------------------------------------------------------- 人工审批后续跑（中高危）
    def execute_approved(self, actor: str, decision_id: str, action: str,
                         reason: str, actor_role: Optional[str] = None) -> Conclusion:
        decision = self._get_pending_decision(decision_id)
        cand = self.scans.get_candidate(decision["candidate_id"])
        scan_id = cand["scan_id"]
        target = self.authorizer.get_target(self.scans.get_scan(scan_id)["target_id"])
        # 分级放行的判定只在授权层一份；此处只透传角色（不传则视为内部调用）
        if actor_role is not None:
            self.authorizer.assert_approval_allowed(actor_role, decision["risk_level"])

        wait_seconds = _elapsed_since(decision.get("created_at"))
        if self.budget is not None:
            # 审批等待暂停计时 → 恢复时把暂停时长补回截止时刻；人工耗时单独记录
            self.budget.resume_scan(scan_id)
            self.budget.record_approval_time(scan_id, wait_seconds)

        approval = self.authorizer.record_attack_approval(actor, decision_id, action, reason)
        self.evidence.append(scan_id, "approval", {
            **approval.model_dump(),
            "manual_wait_seconds": round(wait_seconds, 3),
        })
        token = current_scan_id.set(scan_id)
        try:
            if action == "reject":
                conclusion = self._conclude(
                    cand, CandidateState.INCONCLUSIVE, EvidenceLevel.OBSERVED,
                    decided_by=f"human-reject:{actor}",
                    note="人工否决攻击验证，结论如实标注证据不足",
                )
            else:
                try:
                    self._check_time("审批后执行", scan_id)
                    conclusion = self._execute_and_conclude(
                        scan_id, target, cand, AttackDecision(**{
                            k: decision[k] for k in
                            ("id", "candidate_id", "function_name", "reason",
                             "expected_result", "decision_source", "cache_hit")
                        }),
                    )
                except BudgetExceeded as exc:
                    # v1.1.6：审批时预算已用尽（时间到期、请求已达上限、并发槽
                    # 占满）——先留痕并把候选落 INCOMPLETE，避免它永远停在 pending
                    # 而决策表里还挂着"待审批"；再上抛给路由映射成 409，不让
                    # 审批人收到一个 500 + 一条没人收尾的候选。
                    self._record_budget_exceeded(scan_id, exc)
                    self._conclude(
                        cand, CandidateState.INCOMPLETE, EvidenceLevel.OBSERVED,
                        decided_by="system:budget", note=str(exc),
                    )
                    # v1.1.13：已批准但未执行（无 attack_runs）的决策进入交接清单
                    # approved_unexecuted，下一轮可 resume 沿用原审批执行
                    self._seal_handoff()
                    raise
        finally:
            current_scan_id.reset(token)

        # 同一扫描还有待审批决策 → 继续暂停计时
        if self.budget is not None:
            more = [d for d in self.scans.pending_decisions()
                    if d["scan_id"] == scan_id]
            if more:
                self.budget.pause_scan(scan_id)
        if self.handoff is not None:
            # 审批后堆积集合变化（含清空）同样留痕，下一轮可据此判断续跑边界
            self.handoff.seal()
        return conclusion

    # -------------------------------------------------------------------- 结论签署
    def sign_conclusion(self, actor: str, conclusion_id: str, note: str) -> None:
        row = self.conclusions.get(conclusion_id)
        if row is None:
            raise ValueError("结论不存在")
        if row["state"] not in (CandidateState.CONFIRMED.value,
                                CandidateState.REJECTED.value):
            # SUSPECTED（疑似）同样不可签署：签署意味着"复核后确认真实存在"，
            # 而疑似的定义就是"证据不足以下这个判断"（D3）。
            raise AuthorizationError(
                "仅 CONFIRMED/REJECTED 结论可签署"
                "（SUSPECTED/INCONCLUSIVE/INCOMPLETE 不签署，计划书 5.3）"
            )
        # CR-01（v1.1.11）：签署还要求该候选真的执行过验证攻击（attack_runs 有记录）。
        # 没有攻击执行证据的结论——reject 决策落下的 INCONCLUSIVE、或历史遗留的
        # 无证据 REJECTED——都不该由 signer 背书；签名意味着"复核后确认这个结论"，
        # 签一个从未跑过验证的结论等于给"没查清"盖章。
        if not self.scans.has_attack_evidence(row["candidate_id"]):
            raise AuthorizationError(
                "该结论没有攻击执行证据，不允许签署"
                "（未经验证攻击的结论只能记证据不足，CR-01 签署门槛）"
            )
        signed_at = now_iso()
        signature = key_id = payload_hash = ""
        if self.signer is not None and self.signer.can_sign:
            signed = self.signer.sign_payload(
                build_conclusion_payload(row, actor, note, signed_at)
            )
            signature = signed["signature"]
            key_id = signed["key_id"]
            payload_hash = signed["payload_hash"]
        self.conclusions.sign(
            conclusion_id, actor=actor, signed_at=signed_at, note=note,
            signature=signature, key_id=key_id, payload_hash=payload_hash,
        )
        self.evidence.append(self.scans.scan_id_of_candidate(row["candidate_id"]), "sign", {
            "conclusion_id": conclusion_id, "signer": actor, "note": note,
            "signature": signature, "signature_key_id": key_id,
            "signed_payload_hash": payload_hash,
            "signing_enabled": bool(signature),
        })

    # ------------------------------------------------- 证据回放（可复现口径，计划书 2.3）
    def replay(self, scan_id: str) -> dict:
        records = self.evidence.for_scan(scan_id)
        return {
            "scan_id": scan_id,
            "verified": self.evidence.verify_scan(scan_id),
            "record_count": len(records),
            "timeline": [
                {"kind": r.kind, "id": r.id, "hash": r.hash,
                 "created_at": r.created_at, "app_version": r.app_version}
                for r in records
            ],
        }

    # ------------------------------------------------------------------ 内部：预算
    def _seal_handoff(self) -> None:
        """把当前未竟工作快照固化进证据链（幂等；未装配交接服务时为空操作）。"""
        if self.handoff is not None:
            self.handoff.seal()

    @staticmethod
    def _resume_result(result: dict, parent_scan_id: str,
                       resume_plan: Optional[dict], skipped_executed: int,
                       skipped_handled: int, inherited: int) -> dict:
        """续跑扫描在返回结果里附上 parent_scan_id 与跳过/沿用计数。"""
        if parent_scan_id:
            result["parent_scan_id"] = parent_scan_id
            result["resume"] = {
                "skipped_executed": skipped_executed,
                "skipped_handled": skipped_handled,
                "inherited_approved": inherited,
            }
        return result

    def _check_time(self, phase: str, scan_id: str | None = None) -> None:
        if self.budget is not None:
            self.budget.check_time(phase, scan_id)

    def _record_budget_exceeded(self, scan_id: str, exc: BudgetExceeded) -> None:
        self.evidence.append(scan_id, "budget_exceeded", {
            "kind": exc.kind, "limit": exc.limit, "reason": str(exc),
            "budget": self.budget.snapshot(scan_id) if self.budget else {},
        })

    def _rounds_used(self, scan_id: str) -> int:
        """当前扫描已登记的决策轮次（v1.1.6，用于判断 Agent 是否记过账）。"""
        if self.budget is None:
            return 0
        getter = getattr(self.budget, "rounds_used", None)
        return getter(scan_id) if callable(getter) else 0

    def _assert_round_available(self, scan_id: str) -> None:
        """下发决策前的轮次预检（v1.1.6，不记账）。

        上限已满时在调用 Agent 之前就抛 `BudgetExceeded`，避免"多花一次模型
        调用才发现超限"。记账仍由 `_ensure_round_accounted` 在决策之后完成。
        """
        if self.budget is None:
            return
        checker = getattr(self.budget, "assert_round_available", None)
        if callable(checker):
            checker(scan_id)

    def _ensure_round_accounted(self, scan_id: str, before: int) -> None:
        """兜底强制轮次上限（v1.1.6）。

        `LLMAgent`/`RuleAgent` 拿到 budget 时会自己按真实模型调用（或一轮规则
        决策）记账，此时 `rounds_used` 已增长，这里直接返回。自定义或未注入
        预算的 Agent 不会记账——由编排层补记一次，超限抛 `BudgetExceeded`，
        与 v1.1.4 的"每候选前 check_round"等价，只是不再重复计数。
        """
        if self.budget is None:
            return
        if self._rounds_used(scan_id) > before:
            return
        self.budget.check_round(scan_id)

    def _drain_llm_traces(self, scan_id: str) -> None:
        """把 Agent 累计的模型调用/缓存命中留痕写成 `llm_call` 证据。"""
        drain = getattr(self.agent, "drain_traces", None)
        if not callable(drain):
            return
        for trace in drain() or []:
            self.evidence.append(scan_id, "llm_call", trace)

    @staticmethod
    def _result(scan_id: str, candidates: int, executed: int, pending: int,
                suspended: int, stopped: str, status: str,
                detector_faults: int = 0, incomplete: int = 0,
                agent_reject: int = 0) -> dict:
        return {
            "scan_id": scan_id,
            "candidates": candidates,
            "detector_faults": detector_faults,
            "auto_executed": executed,
            "pending_approval": pending,
            "suspended": suspended,
            "incomplete": incomplete,
            # CR-01（v1.1.11）：reject 决策（不验证）的计数单列。这类结论落
            # INCONCLUSIVE，不进入 REJECTED；`rejected` 为兼容旧调用方保留的别名。
            "agent_reject": agent_reject,
            "rejected": agent_reject,
            "budget_stopped": stopped,      # 未触发时为空串，调用方无需做 key 判断
            "status": status,
        }

    # ------------------------------------------------------------------ 内部：取数
    def _get_pending_decision(self, decision_id: str) -> dict:
        decision = self.scans.get_decision(decision_id)
        if decision is None:
            raise ValueError(f"决策不存在: {decision_id}")
        if self.scans.decision_executed(decision_id):
            raise AuthorizationError("该决策已执行，不可重复审批执行")
        return decision

    # -------------------------------------------------------------- 内部：执行与结论
    def _execute_and_conclude(self, scan_id: str, target: TargetRegistration,
                              cand, decision: AttackDecision) -> Conclusion:
        candidate = _as_candidate(cand)
        base = _attack_base(target, candidate)
        result = self.executor.execute(decision, candidate, base, scan_id)
        self.scans.add_attack_run(decision.id, result)
        matched = result.matched
        # v1.1.0 结论语义修正（P0）：验证攻击"未复现"不等于"漏洞不存在"。
        # 载荷不适配、页面动态、WAF 干预都会让 matched=False，这些都不是否证
        # 证据，只能标 INCONCLUSIVE（证据不足，按计划书 5.3 不签署）。
        #
        # v1.1.1（D3）：证据指向漏洞但缺关键一步（如单身份下的对象引用差异）
        # 时落 SUSPECTED。它与 INCONCLUSIVE 的区别是"差什么"：前者差的是
        # 一个身份，后者差的是可复现的观测。
        if matched:
            state, level = CandidateState.CONFIRMED, EvidenceLevel.REPRODUCED
        elif result.suspected:
            state, level = CandidateState.SUSPECTED, EvidenceLevel.OBSERVED
        else:
            state, level = CandidateState.INCONCLUSIVE, EvidenceLevel.OBSERVED
        return self._conclude(
            candidate, state, level,
            decided_by="agent:" + decision.decision_source,
        )

    def _conclude(self, cand_row_or_obj, state: CandidateState,
                  level: EvidenceLevel, decided_by: str,
                  note: str = "") -> Conclusion:
        candidate_id = (cand_row_or_obj.id if isinstance(cand_row_or_obj, FindingCandidate)
                        else cand_row_or_obj["id"])
        scan_id = (cand_row_or_obj.scan_id if isinstance(cand_row_or_obj, FindingCandidate)
                   else cand_row_or_obj["scan_id"])
        if self.conclusions.exists_for_candidate(candidate_id):
            raise AuthorizationError("该候选已有结论")
        conclusion = Conclusion(
            id=uid("con"), candidate_id=candidate_id, state=state,
            evidence_level=level, decided_by=decided_by, signature_note=note,
            created_at=now_iso(),
        )
        self.conclusions.add(conclusion, note)
        self.evidence.append(scan_id, "state_change", {
            "candidate_id": candidate_id, "state": state.value,
            "evidence_level": level.value, "decided_by": decided_by,
        })
        return conclusion


CANDIDATE_FIELDS = ("id", "scan_id", "target_id", "vuln_type", "endpoint",
                    "parameter", "claim", "detector", "created_at",
                    "endpoint_params", "evidence_strength",
                    "matched_payload", "object_ids")


def _candidate_signature(cand) -> str:
    """候选签名：类型 + 端点 + 参数。续跑按它对账，不依赖随机候选 id。"""
    vuln_type = getattr(cand.vuln_type, "value", cand.vuln_type)
    return f"{vuln_type}|{cand.endpoint}|{cand.parameter}"


def _decision_signature(row: dict) -> str:
    return f"{row.get('vuln_type', '')}|{row.get('endpoint', '')}|{row.get('parameter', '')}"


def _plan_action(cand, plan: dict) -> str:
    """续跑计划对当前候选的动作：skip_executed / inherit / skip_handled / normal。"""
    sig = _candidate_signature(cand)
    if sig in plan["executed"]:
        return "skip_executed"
    if sig in plan["approved"]:
        return "inherit"
    if sig in plan["deferred"] or sig in plan["blocked"]:
        return "skip_handled"
    return "normal"


def _elapsed_since(created_at: str | None) -> float:
    """从 ISO 时间戳算到现在的秒数；解析失败按 0 计（不因旧数据阻断审批）。"""
    if not created_at:
        return 0.0
    try:
        started = datetime.fromisoformat(str(created_at))
        if started.tzinfo is None:
            started = started.replace(tzinfo=timezone.utc)
        return max(0.0, (datetime.now(timezone.utc) - started).total_seconds())
    except (TypeError, ValueError):
        return 0.0


def _attack_base(target: TargetRegistration, candidate: FindingCandidate) -> HttpSpec:
    """攻击请求的地址与参数：**用候选自己的端点和参数**（D1）。

    v1.1.0 之前这里固定写 `HttpSpec(url=target.url, params=target.base_params)`，
    于是爬虫在 `/search?x=` 上发现的真实 XSS 会被打到站点首页验证，结论必然
    是"证据不足"。内置靶场的 5 个洞都在根路径上，所以测试与靶场评测都发现
    不了这个问题——这正是"子页面漏洞必然漏报"的根因。

    兼容：旧候选没有记录端点参数（空 dict）时，退回目标注册时的参数，与
    v1.1.0 行为一致；候选端点为空时退回目标根地址。
    """
    params = dict(candidate.endpoint_params) if candidate.endpoint_params \
        else dict(target.base_params)
    url = candidate.endpoint or target.url
    # v1.1.9：清单声明的 LFI 标记随攻击请求元数据带入探针（不发送给目标），
    # 中危审批路径从库里取回候选后仍能与检测器用同一份声明标记。
    markers = tuple(str(m) for m in (getattr(target, "lfi_markers", None) or ())
                    if str(m).strip())
    return HttpSpec(url=url, params=params, lfi_markers=markers)


def _as_candidate(cand) -> FindingCandidate:
    """统一成域对象。

    人工审批路径拿到的是 `candidates` 表的一行（dict），而攻击函数签名要求
    `FindingCandidate`。v0.2.0 直接把 dict 透传下去，导致"批准中危 → 执行"必然
    抛 AttributeError（旧测试只覆盖了"否决"分支，所以一直没暴露）。
    """
    if isinstance(cand, FindingCandidate):
        return cand
    return FindingCandidate(**{key: cand[key] for key in CANDIDATE_FIELDS})
