"""sqli_boolean_probe：SQL 注入布尔验证型攻击函数（低危，Agent 可自动放行）。

判定与检测器共用 `contracts/verdict.py`：同一对载荷、同一份差异判定、同样的
重放复验。v1.0.1 之前这里是独立的 20% 阈值且不复验，于是会出现"检测器说不
是注入、攻击函数说已复现"的矛盾结论——而结论最终由攻击函数决定，等于漏洞
判定取决于最宽松的那一处实现。

代价：一次验证最多 8 个请求（两种载荷形态 × 恒真/恒假各两次，用于确认响应
稳定；按取值类型匹配的形态排在前，命中即停）。引号形态命中时仍是 4 个请求；
在 `max_attack_requests_per_target=50` 的预算下，单个目标最多验证 6 个候选。
"""
from __future__ import annotations

from webvuln.contracts.attack import AttackFunction, register_attack
from webvuln.contracts.verdict import (
    SQLI_ERROR_PAYLOAD,
    differential_verdict,
    error_keyword_verdict,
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
            "最多 8 次只读 GET 请求（两种载荷形态，各恒真/恒假两次用于复验；"
            "命中即停），无写操作"
        ),
        expected_signal=(
            "任一形态下恒真/恒假响应长度差超过阈值，且同一请求重放逐字节一致"
        ),
    )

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
        return AttackResult(
            decision_id=decision_id,
            request=last_spec,
            response_status=resp_false.status_code,
            response_excerpt=(f"[判定] {verdict.reason}\n" + resp_false.body[:360]),
            matched=verdict.matched,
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
