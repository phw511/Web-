"""模板注入 / 反序列化验证攻击（v1.1.0）：SSTI / DESER。

仍是非执行型标记，不运行任意代码；判定与检测器共用
`contracts/verdict.py::evaluated_verdict`（剔除回显 → 特征命中 → 上下文仍在）。
风险 MEDIUM：这类探测可能触发服务端解析异常，需人工审批。

v1.1.1 修了两处（D2）：
1. 原来只判断 `"wvxss7k" in body`——回显里当然有，于是"转义回显"被判成求值；
2. 循环结束后用**最后一个**载荷做 `is_merely_reflected` 判断，而命中的可能
   是第一个，判据与证据错位。
"""
from __future__ import annotations

from webvuln.contracts.attack import AttackFunction, register_attack
from webvuln.contracts.verdict import (
    DESER_MARKERS, SSTI_MARKERS, evaluated_verdict,
)
from webvuln.detector.template_deser import (
    DESER_PAYLOADS, MARKER_CONTEXT, SSTI_PAYLOADS,
)
from webvuln.models.schemas import (
    AttackFunctionMeta, AttackResult, FindingCandidate, HttpSpec, RiskLevel,
    VulnType, now_iso,
)


class _MarkerProbe(AttackFunction):
    payloads: tuple[str, ...] = ()
    markers: tuple[str, ...] = ()

    def execute(self, gateway, candidate: FindingCandidate,
                base: HttpSpec, decision_id: str) -> AttackResult:
        last = None
        verdict = None
        used = ""
        used_spec = base
        for payload in self.payloads:
            spec = base.model_copy(update={
                "params": {**base.params, candidate.parameter: payload}
            })
            last = gateway.send_attack(spec)
            used_spec = spec
            verdict = evaluated_verdict(
                last.body, payload, self.markers,
                require_context=MARKER_CONTEXT, label="复验响应",
            )
            used = payload
            if verdict.matched:
                break
        body = getattr(last, "body", "") if last else ""
        return AttackResult(
            decision_id=decision_id, request=used_spec,
            response_status=getattr(last, "status_code", 0),
            response_excerpt=(f"[判定] {verdict.reason}（载荷 {used}）\n"
                              if verdict else "") + body[:360],
            matched=bool(verdict and verdict.matched),
            executed_at=now_iso(),
        )


@register_attack
class SSTIProbe(_MarkerProbe):
    meta = AttackFunctionMeta(
        name="ssti_expression_probe", vuln_type=VulnType.SSTI,
        risk_level=RiskLevel.MEDIUM, reversible=True,
        side_effects="1 次只读 GET，注入无害表达式标记，不执行任意代码",
        expected_signal="响应中出现标记与求值结果相连的形态（wvxss7k49）",
        signal_tags=("ssti", "模板", "表达式"),
    )
    payloads = SSTI_PAYLOADS
    markers = SSTI_MARKERS


@register_attack
class DeserProbe(_MarkerProbe):
    meta = AttackFunctionMeta(
        name="deser_marker_probe", vuln_type=VulnType.DESER,
        risk_level=RiskLevel.MEDIUM, reversible=True,
        side_effects="1 次只读 GET，注入反序列化 gadget 标记，不执行任意代码",
        expected_signal="响应出现管理员内容或 gadget 求值痕迹",
        signal_tags=("deser", "反序列化", "gadget"),
    )
    payloads = DESER_PAYLOADS
    markers = DESER_MARKERS
