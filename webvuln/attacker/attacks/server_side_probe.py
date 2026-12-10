"""服务端类验证攻击：SSRF / 命令注入 / XXE（v1.1.0）。

与检测器共用 verdict.py 的特征短语，判定口径单点。攻击函数全部走
gateway.send_attack()，因此授权/预算/出口记账与既有攻击一致。

载荷是只读的（读内网元数据/执行 id/读本地文件样本），但这类动作影响面
大于反射型探测，风险定为 MEDIUM，需人工审批后才执行——不在默认自动放行
路径里，符合计划书 4.1 的分级放行。
"""
from __future__ import annotations

from webvuln.contracts.attack import AttackFunction, register_attack
from webvuln.contracts.verdict import (
    CMDI_MARKERS, SSRF_MARKERS, XXE_MARKERS, content_verdict,
)
from webvuln.models.schemas import (
    AttackFunctionMeta, AttackResult, FindingCandidate, HttpSpec, RiskLevel,
    VulnType, now_iso,
)
from webvuln.detector.server_side import CMDI_PAYLOADS, SSRF_PAYLOADS, XXE_PAYLOAD


class _Probe(AttackFunction):
    payloads: tuple[str, ...] = ()
    markers: tuple[str, ...] = ()

    def execute(self, gateway, candidate: FindingCandidate,
                base: HttpSpec, decision_id: str) -> AttackResult:
        param = candidate.parameter
        last = None
        verdict = None
        used_payload = ""
        for payload in self.payloads:
            spec = base.model_copy(update={
                "params": {**base.params, param: base.params.get(param, "") + payload}
            })
            last = gateway.send_attack(spec)
            # 回显剔除由 content_verdict 统一处理：载荷原文/转义形态先移出
            # 比较域，避免"载荷自带的 file:///etc/passwd"被算成服务端证据。
            verdict = content_verdict(last.body, self.markers, label="复验响应",
                                      echoed=(payload,))
            used_payload = payload
            if verdict.matched:
                break
        body = getattr(last, "body", "") if last else ""
        return AttackResult(
            decision_id=decision_id,
            request=base,
            response_status=getattr(last, "status_code", 0),
            response_excerpt=(f"[判定] {verdict.reason}（载荷 {used_payload[:40]}）\n"
                              if verdict else "") + body[:360],
            matched=bool(verdict and verdict.matched),
            executed_at=now_iso(),
        )


@register_attack
class SSRFProbe(_Probe):
    meta = AttackFunctionMeta(
        name="ssrf_internal_probe", vuln_type=VulnType.SSRF,
        risk_level=RiskLevel.MEDIUM, reversible=True,
        side_effects="1 次只读 GET 请求，探测内网/元数据地址，无写操作",
        expected_signal="响应出现内网资源或云元数据特征",
        signal_tags=("ssrf", "内网", "元数据"),
    )
    payloads = SSRF_PAYLOADS
    markers = SSRF_MARKERS


@register_attack
class CmdIProbe(_Probe):
    meta = AttackFunctionMeta(
        name="cmdi_readonly_probe", vuln_type=VulnType.CMDI,
        risk_level=RiskLevel.MEDIUM, reversible=True,
        side_effects="1 次只读 GET，仅执行 id 类只读命令，无写/删除",
        expected_signal="响应出现命令输出特征（uid=/gid=）",
        signal_tags=("cmdi", "命令", "exec"),
    )
    payloads = CMDI_PAYLOADS
    markers = CMDI_MARKERS


@register_attack
class XXEProbe(_Probe):
    meta = AttackFunctionMeta(
        name="xxe_entity_probe", vuln_type=VulnType.XXE,
        risk_level=RiskLevel.MEDIUM, reversible=True,
        side_effects="1 次只读请求，声明外部实体读取文件样本，不写盘",
        expected_signal="响应出现外部实体展开后的文件特征",
        signal_tags=("xxe", "xml", "实体"),
    )
    payloads = (XXE_PAYLOAD,)
    markers = XXE_MARKERS
