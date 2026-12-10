"""认证配置类验证攻击：CORS / 开放重定向 / JWT（v1.1.0）。

与检测器共用 verdict.py 特征与同一载荷常量，判定口径单点。
全部是只读 GET，风险低或中，副作用声明如实填写。
"""
from __future__ import annotations

from webvuln.contracts.attack import AttackFunction, register_attack
from webvuln.contracts.verdict import (
    CORS_MARKERS, JWT_MARKERS, content_verdict, is_merely_reflected,
)
from webvuln.detector.auth_config import (
    CORS_ORIGIN, JWT_NONE_TOKEN, REDIRECT_TARGET, _header_text,
)
from webvuln.models.schemas import (
    AttackFunctionMeta, AttackResult, FindingCandidate, HttpSpec, RiskLevel,
    VulnType, now_iso,
)


@register_attack
class CORSProbe(AttackFunction):
    meta = AttackFunctionMeta(
        name="cors_reflect_probe", vuln_type=VulnType.CORS,
        risk_level=RiskLevel.LOW, reversible=True,
        side_effects="1 次只读 GET，携带测试 Origin，无写操作",
        expected_signal="响应回显攻击者 Origin 且允许跨域读取",
        signal_tags=("cors", "跨域", "origin"),
    )

    def execute(self, gateway, candidate, base, decision_id):
        spec = base.model_copy(update={
            "headers": {**base.headers, "Origin": CORS_ORIGIN}
        })
        resp = gateway.send_attack(spec)
        text = _header_text(resp)
        verdict = content_verdict(text, CORS_MARKERS, label="复验 CORS")
        matched = verdict.matched and CORS_ORIGIN.lower() in text.lower()
        return AttackResult(
            decision_id=decision_id, request=spec,
            response_status=resp.status_code,
            response_excerpt=f"[判定] {verdict.reason}\n" + text[:360],
            matched=matched, executed_at=now_iso(),
        )


@register_attack
class RedirectProbe(AttackFunction):
    meta = AttackFunctionMeta(
        name="redirect_external_probe", vuln_type=VulnType.REDIRECT,
        risk_level=RiskLevel.LOW, reversible=True,
        side_effects="1 次只读 GET，注入外部重定向地址，不跟随跳转",
        expected_signal="Location 指向攻击者控制的外部域名",
        signal_tags=("redirect", "重定向", "location"),
    )

    def execute(self, gateway, candidate, base, decision_id):
        spec = base.model_copy(update={
            "params": {**base.params, candidate.parameter: REDIRECT_TARGET}
        })
        resp = gateway.send_attack(spec)
        text = _header_text(resp)
        headers = getattr(resp, "headers", {}) or {}
        location = next((v for k, v in headers.items()
                         if k.lower() == "location"), "")
        from webvuln.contracts.verdict import DiffVerdict
        matched = (location.lower().startswith(("http://", "https://"))
                   and "evil.example" in location.lower())
        verdict = DiffVerdict(
            matched, f"Location 指向外部域名 {location[:80]}" if matched
            else "Location 未指向攻击域名")
        return AttackResult(
            decision_id=decision_id, request=spec,
            response_status=resp.status_code,
            response_excerpt=f"[判定] {verdict.reason}\n" + text[:360],
            matched=matched, executed_at=now_iso(),
        )


@register_attack
class JWTAlgNoneProbe(AttackFunction):
    meta = AttackFunctionMeta(
        name="jwt_alg_none_probe", vuln_type=VulnType.JWT,
        risk_level=RiskLevel.MEDIUM, reversible=True,
        side_effects="1 次只读 GET，提交 alg=none 令牌，无写操作",
        expected_signal="无签名令牌被接受并返回管理员内容",
        signal_tags=("jwt", "令牌", "alg-none"),
    )

    def execute(self, gateway, candidate, base, decision_id):
        spec = base.model_copy(update={
            "params": {**base.params, candidate.parameter: JWT_NONE_TOKEN}
        })
        resp = gateway.send_attack(spec)
        text = _header_text(resp)
        verdict = content_verdict(text, JWT_MARKERS, label="复验 JWT",
                                  echoed=(JWT_NONE_TOKEN,))
        # 令牌只是被回显（含 HTML 转义形态）不等于被接受：`"role":"admin"`
        # 本来就写在载荷里，不排除回显就等于拿载荷证明载荷（D2）。
        reflected = is_merely_reflected(text, JWT_NONE_TOKEN)
        note = verdict.reason + ("；但令牌被原样回显，判为未被接受" if reflected else "")
        return AttackResult(
            decision_id=decision_id, request=spec,
            response_status=resp.status_code,
            response_excerpt=f"[判定] {note}\n" + text[:360],
            matched=verdict.matched and not reflected, executed_at=now_iso(),
        )
