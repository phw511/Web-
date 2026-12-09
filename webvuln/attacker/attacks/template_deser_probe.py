"""模板注入 / 反序列化验证攻击（v1.1.0）：SSTI / DESER。

仍是非执行型标记，不运行任意代码；判定与检测器共用 verdict.py。
风险 MEDIUM：这类探测可能触发服务端解析异常，需人工审批。
"""
from __future__ import annotations

from webvuln.contracts.attack import AttackFunction, register_attack
from webvuln.contracts.verdict import (
    DESER_MARKERS, SSTI_MARKERS, content_verdict, is_merely_reflected, is_merely_reflected,
)
from webvuln.detector.template_deser import DESER_PAYLOADS, SSTI_PAYLOADS
from webvuln.models.schemas import (
    AttackFunctionMeta, AttackResult, FindingCandidate, HttpSpec, RiskLevel,
    VulnType, now_iso,
)


class _MarkerProbe(AttackFunction):
    payloads: tuple[str, ...] = ()
    markers: tuple[str, ...] = ()

    def execute(self, gateway, candidate, base, decision_id):
        resp = None
        verdict = None
        for payload in self.payloads:
            spec = base.model_copy(update={
                "params": {**base.params, candidate.parameter: payload}
            })
            resp = gateway.send_attack(spec)
            verdict = content_verdict(resp.body, self.markers, label="复验响应")
            if verdict.matched and "wvxss7k" in resp.body:
                break
        body = getattr(resp, "body", "") if resp else ""
        return AttackResult(
            decision_id=decision_id, request=base,
            response_status=getattr(resp, "status_code", 0),
            response_excerpt=(f"[判定] {verdict.reason}\n" if verdict else "") + body[:360],
            matched=bool(verdict and verdict.matched and "wvxss7k" in body
                         and not is_merely_reflected(body, payload)),
            executed_at=now_iso(),
        )


@register_attack
class SSTIProbe(_MarkerProbe):
    meta = AttackFunctionMeta(
        name="ssti_expression_probe", vuln_type=VulnType.SSTI,
        risk_level=RiskLevel.MEDIUM, reversible=True,
        side_effects="1 次只读 GET，注入无害表达式标记，不执行任意代码",
        expected_signal="响应中标记被模板求值（出现 49）",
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
