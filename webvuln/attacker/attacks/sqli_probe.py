"""sqli_boolean_probe：SQL 注入布尔验证型攻击函数（低危，Agent 可自动放行）。

判定与检测器共用 `contracts/verdict.py`：同一组载荷、同一份差异判定、同样的
重放复验。v1.0.1 之前这里是独立的 20% 阈值且不复验，于是会出现"检测器说不
是注入、攻击函数说已复现"的矛盾结论——而结论最终由攻击函数决定，等于漏洞
判定取决于最宽松的那一处实现。

v1.1.10：引号形态改为 OR 语境并补"前导单引号+数值"形态；三种布尔形态都无
差异时，补发检测阶段命中的 UNION 载荷（候选未记录时兜底用标准 UNION 载荷）
做回显复核——与等长对照比较，载荷只是被原样回显不会产生差分。

代价：布尔对照最多 12 个请求（三种形态 × 恒真/恒假各两次，按取值类型匹配
的形态排在前，命中即停；普通非数字取值只走两种引号形态，最多 8 个请求）；全部不中时回显复核再发 4 个请求（UNION 载荷与
等长对照各两次）。在 `max_attack_requests_per_target=50` 的预算下，单个目标
最多完整验证 3 个候选；引号形态命中时仍是 4 个请求。
"""
from __future__ import annotations

from webvuln.contracts.attack import AttackFunction, register_attack
from webvuln.contracts.verdict import (
    SQLI_ERROR_PAYLOAD,
    SQLI_UNION_PAYLOAD,
    differential_verdict,
    error_keyword_verdict,
    sql_control_payload,
    sqli_boolean_pairs,
)
from webvuln.models.schemas import (
    AttackFunctionMeta, AttackResult, FindingCandidate, HttpSpec, RiskLevel,
    VulnType, now_iso,
)


@register_attack
class SQLiBooleanProbe(AttackFunction):
    meta = AttackFunctionMeta(
        name="sqli_boolean_probe",
        vuln_type=VulnType.SQLI,
        risk_level=RiskLevel.LOW,
        reversible=True,
        side_effects=(
            "最多 16 次只读 GET 请求（至多三种布尔载荷形态各恒真/恒假两次，"
            "命中即停；全部不中时 UNION 载荷与等长对照各两次做回显复核），无写操作"
        ),
        expected_signal=(
            "任一形态下恒真/恒假响应长度差超过阈值且同一请求重放逐字节一致；"
            "或布尔无差异时 UNION 载荷与等长对照存在可复现的长度差"
        ),
    )

    @staticmethod
    def _echo_payload(candidate: FindingCandidate) -> str:
        """优先重放检测阶段命中的 UNION 载荷；旧候选/未记录时兜底标准 UNION。"""
        recorded = str(getattr(candidate, "matched_payload", "") or "")
        # 不能 strip：载荷尾部的空格属于注释符 `-- `，去掉会改变语义。
        if "union" in recorded.lower():
            return recorded
        return SQLI_UNION_PAYLOAD

    def _echo_recheck(self, gateway, candidate: FindingCandidate, base: HttpSpec,
                      spec_for, payload: str):
        """回显复核：UNION 载荷 vs 等长对照，各自两次确认稳定。"""
        control = sql_control_payload(payload)
        spec_payload = spec_for(payload)
        spec_control = spec_for(control)
        probe = gateway.send_attack(spec_payload)
        replay = gateway.send_attack(spec_payload)
        ctrl = gateway.send_attack(spec_control)
        ctrl_replay = gateway.send_attack(spec_control)
        verdict = differential_verdict(
            probe.body, ctrl.body, replay.body, ctrl_replay.body,
            label_a="联合查询载荷", label_b="等长对照",
        )
        if verdict.matched:
            return verdict, spec_payload, probe
        return verdict, spec_control, ctrl

    def execute(self, gateway, candidate: FindingCandidate, base: HttpSpec,
                decision_id: str) -> AttackResult:
        param = candidate.parameter

        def _spec(suffix: str) -> HttpSpec:
            return base.model_copy(update={
                "params": {**base.params, param: base.params.get(param, "") + suffix}
            })

        last_verdict = None
        last_spec = base
        last_resp = None
        for true_payload, false_payload in sqli_boolean_pairs(
                base.params.get(param, "")):
            spec_true = _spec(true_payload)
            spec_false = _spec(false_payload)

            resp_true = gateway.send_attack(spec_true)
            resp_false = gateway.send_attack(spec_false)
            # 复验：确认这两个响应不是页面随机内容造成的偶然长度差
            replay_true = gateway.send_attack(spec_true)
            replay_false = gateway.send_attack(spec_false)

            verdict = differential_verdict(
                resp_true.body, resp_false.body,
                replay_true.body, replay_false.body,
                label_a="恒真条件", label_b="恒假条件",
            )
            last_verdict, last_spec, last_resp = verdict, spec_false, resp_false
            if verdict.matched:
                break

        verdict = last_verdict
        resp_false = last_resp
        final_reason = verdict.reason
        matched = verdict.matched
        if not matched:
            # 布尔对照无差异：重放检测阶段命中的 UNION 载荷做回显复核。
            echo_payload = self._echo_payload(candidate)
            echo_verdict, echo_spec, echo_resp = self._echo_recheck(
                gateway, candidate, base, _spec, echo_payload)
            final_reason = (f"布尔对照：{verdict.reason}；"
                            f"回显复核（UNION 载荷）：{echo_verdict.reason}")
            if echo_verdict.matched:
                matched = True
                last_spec, resp_false = echo_spec, echo_resp
        return AttackResult(
            decision_id=decision_id,
            request=last_spec,
            response_status=resp_false.status_code,
            response_excerpt=(f"[判定] {final_reason}\n" + resp_false.body[:360]),
            matched=matched,
            executed_at=now_iso(),
        )


@register_attack
class SQLiErrorProbe(AttackFunction):
    """报错特征型验证（v1.1.5，回执 §1 的四类两函数之一）。

    只注入一个未闭合单引号，响应出现真实数据库语法错误短语即命中。
    判定与检测器共用 `error_keyword_verdict`，不另写一份关键字表。
    """

    meta = AttackFunctionMeta(
        name="sqli_error_probe",
        vuln_type=VulnType.SQLI,
        risk_level=RiskLevel.LOW,
        reversible=True,
        side_effects="1 次只读 GET 请求，注入单引号触发数据库报错特征",
        expected_signal="响应出现数据库语法错误特征（syntax error / SQLite OperationalError 等）",
        signal_tags=("报错特征", "error_based", "sql_error"),
    )

    def execute(self, gateway, candidate: FindingCandidate, base: HttpSpec,
                decision_id: str) -> AttackResult:
        param = candidate.parameter
        spec = base.model_copy(update={
            "params": {**base.params,
                       param: base.params.get(param, "") + SQLI_ERROR_PAYLOAD}
        })
        resp = gateway.send_attack(spec)
        verdict = error_keyword_verdict(resp.body)
        return AttackResult(
            decision_id=decision_id,
            request=spec,
            response_status=resp.status_code,
            response_excerpt=(f"[判定] {verdict.reason}\n" + resp.body[:360]),
            matched=verdict.matched,
            executed_at=now_iso(),
        )
