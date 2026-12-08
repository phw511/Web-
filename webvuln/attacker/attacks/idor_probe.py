"""idor_read_probe：对象引用越权验证型攻击函数（低危，Agent 可自动放行）。

判定与检测器共用 `contracts/verdict.py`：原对象与相邻对象各请求两次，
差异必须超过阈值**且**两次重放逐字节一致。v1.0.1 之前这里是独立的 15%
阈值、不复验、也不排除"被 WAF 拦下但返回 200 拦截页"的情形。

v1.0.2 同时修了代码格式：原实现整段压在一行里，无法评审也无法定位问题。
"""
from __future__ import annotations

from webvuln.contracts.attack import AttackFunction, register_attack
from webvuln.contracts.verdict import differential_verdict
from webvuln.models.schemas import (
    AttackFunctionMeta, AttackResult, FindingCandidate, HttpSpec, RiskLevel,
    VulnType, now_iso,
)

# 拦截页常见措辞：命中说明"访问被拒绝"，而不是"对象可越权读取"
DENIED_MARKERS = ("access denied", "forbidden", "unauthorized", "not allowed", "权限不足")


@register_attack
class IDORReadProbe(AttackFunction):
    meta = AttackFunctionMeta(
        name="idor_read_probe",
        vuln_type=VulnType.IDOR,
        risk_level=RiskLevel.LOW,
        reversible=True,
        side_effects="4 次只读 GET 请求（原对象/相邻对象各两次，用于复验）",
        expected_signal="相邻对象响应可访问，差异超过阈值且重放一致，且响应不含拒绝措辞",
    )

    def execute(self, gateway, candidate: FindingCandidate, base: HttpSpec,
                decision_id: str) -> AttackResult:
        current = base.params.get(candidate.parameter, "")
        neighbour = str(int(current) + 1) if current.isdigit() else (
            "1" if current != "1" else "2"
        )
        spec = base.model_copy(update={
            "params": {**base.params, candidate.parameter: neighbour}
        })

        original = gateway.send_attack(base)
        other = gateway.send_attack(spec)
        replay_original = gateway.send_attack(base)
        replay_other = gateway.send_attack(spec)

        verdict = differential_verdict(
            original.body, other.body,
            replay_original.body, replay_other.body,
            label_a="原对象", label_b="相邻对象",
        )

        denied = any(
            marker in (original.body + other.body).lower() for marker in DENIED_MARKERS
        )
        matched = (
            verdict.matched
            and original.status_code == 200
            and other.status_code == 200
            and not denied
        )

        note = verdict.reason
        if denied:
            note += "；但响应含访问拒绝措辞，判为不可越权"
        if not matched and verdict.matched:
            note += "；状态码非 200，判为未命中"

        return AttackResult(
            decision_id=decision_id,
            request=spec,
            response_status=other.status_code,
            response_excerpt=(f"[判定] {note}\n" + other.body[:340]),
            matched=matched,
            executed_at=now_iso(),
        )
