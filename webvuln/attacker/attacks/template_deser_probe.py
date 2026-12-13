"""模板注入 / 反序列化验证攻击（v1.1.3）：SSTI / DESER。

SSTI 仍是非执行型标记，判定与检测器共用
`contracts/verdict.py::evaluated_verdict`（剔除回显 → 特征命中 → 上下文仍在）。

DESER 与检测器共用 `contracts/deser.py::probe_streams`：同一对合法/损坏流、
同一套差分判定。检测器说"命中"而攻击函数说"没复现"这类分叉在 v1.0.1 出现过，
根因就是两边各写一份判据；这里两边都只是调用同一个函数，出口不同（`send`
与 `send_attack`）而已。

风险 MEDIUM：这类探测会向目标提交序列化流，仍可能触发服务端异常，需人工审批。
"""
from __future__ import annotations

from webvuln.contracts.attack import AttackFunction, register_attack
from webvuln.contracts.deser import DESER_PROBES, probe_streams
from webvuln.contracts.verdict import SSTI_MARKERS, evaluated_verdict
from webvuln.detector.failures import PROBE_FAILURES
from webvuln.detector.template_deser import MARKER_CONTEXT, SSTI_PAYLOADS
from webvuln.models.schemas import (
    AttackFunctionMeta, AttackResult, FindingCandidate, HttpSpec, RiskLevel,
    VulnType, now_iso,
)


@register_attack
class SSTIProbe(AttackFunction):
    meta = AttackFunctionMeta(
        name="ssti_expression_probe", vuln_type=VulnType.SSTI,
        risk_level=RiskLevel.MEDIUM, reversible=True,
        side_effects="1 次只读 GET，注入无害表达式标记，不执行任意代码",
        expected_signal="响应中出现标记与求值结果相连的形态（wvxss7k49）",
        signal_tags=("ssti", "模板", "表达式"),
    )
    payloads = SSTI_PAYLOADS
    markers = SSTI_MARKERS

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
class DeserProbe(AttackFunction):
    """反序列化复验：重跑检测阶段那一对合法/损坏流，结论与检测器同源。

    复验时只认检测阶段实际命中的语言，避免把"另一种语言的合法流被拒"误读成
    复现失败：参数里已有的值会被复用为语言提示（`candidate.claim` 里带语言名），
    语言无法判定时按全部语言依次尝试。
    """

    meta = AttackFunctionMeta(
        name="deser_stream_probe", vuln_type=VulnType.DESER,
        risk_level=RiskLevel.MEDIUM, reversible=True,
        side_effects=(
            "2~4 次只读请求，提交只含纯数据类型的合法序列化流与其同构损坏变体，"
            "不构造 gadget、不执行任何代码"
        ),
        expected_signal=(
            "合法流被解析（无解析异常）而同构损坏流被拒（解析异常或 4xx/5xx）"
        ),
        signal_tags=("deser", "反序列化", "序列化流"),
    )

    def execute(self, gateway, candidate: FindingCandidate,
                base: HttpSpec, decision_id: str) -> AttackResult:
        chosen = [probe for probe in DESER_PROBES
                  if probe.language in candidate.claim] or list(DESER_PROBES)
        used_spec = base
        last = None
        matched = False
        reasons: list[str] = []
        for probe in chosen:
            def send(wire: str):
                nonlocal used_spec, last
                spec = base.model_copy(update={
                    "params": {**base.params, candidate.parameter: wire}
                })
                used_spec = spec
                try:
                    last = gateway.send_attack(spec)
                except PROBE_FAILURES:   # 出口拒绝/网络异常：本次探测无结论
                    return None
                return last.status_code, last.body

            verdict = probe_streams(send, probe)
            reasons.append(f"[{probe.language}] {verdict.reason}")
            if verdict.matched:
                matched = True
                break

        body = getattr(last, "body", "") or ""
        return AttackResult(
            decision_id=decision_id, request=used_spec,
            response_status=getattr(last, "status_code", 0),
            response_excerpt="\n".join(reasons) + "\n" + body[:300],
            matched=matched,
            executed_at=now_iso(),
        )
