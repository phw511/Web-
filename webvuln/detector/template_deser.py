"""模板注入 / 反序列化检测器（v1.1.0）：SSTI / DESER。

探测载荷是**非执行型**标记（wvxss7k + 无害表达式），目的是确认服务端
是否把用户输入当模板/序列化对象解释，而不是真的执行任意代码。真正确认
由攻击函数承担，且风险定为 MEDIUM 需人工审批。

- SSTI：{{7*7}} 类表达式，响应出现求值结果 49 且标记仍在才算；
- 反序列化：注入带 gadget 特征的标记，响应出现管理员会话内容才算。

判定共用 verdict.py 的 content_verdict；载荷自身的表达式（`7*7`）与标记
（`wvxss7k`）会先被剔除，避免"转义回显"被当成服务端解析（D2）。
"""
from __future__ import annotations

from webvuln.contracts.detector import BaseDetector
from webvuln.contracts.verdict import (
    DESER_MARKERS, SSTI_MARKERS, evaluated_verdict,
)
from webvuln.detector.failures import PROBE_FAILURES
from webvuln.models.schemas import (
    FindingCandidate, HttpSpec, TargetRegistration, VulnType, now_iso, uid,
)

SSTI_PAYLOADS = ("wvxss7k{{7*7}}", "wvxss7k${7*7}", "wvxss7k<%= 7*7 %>")
DESER_PAYLOADS = (
    "wvxss7k__reduce__",
    "wvxss7k{rce:#o}",
    "wvxss7kjava.lang.Runtime",
)

# 标记前缀：真被求值时服务端输出里保留这个上下文词，回显被剔除后它也会消失。
MARKER_CONTEXT = "wvxss7k"


class _MarkerDetector(BaseDetector):
    vuln_type = None
    detector_name = ""
    payloads: tuple[str, ...] = ()
    markers: tuple[str, ...] = ()
    default_param = "q"

    def detect(self, gateway, target: TargetRegistration,
               base: HttpSpec, scan_id: str) -> list[FindingCandidate]:
        out: list[FindingCandidate] = []
        params = list(base.params.keys()) or [self.default_param]
        for pname in params:
            for payload in self.payloads:
                spec = base.model_copy(update={
                    "params": {**base.params, pname: payload}
                })
                try:
                    resp = gateway.send(spec)
                except PROBE_FAILURES:
                    continue
                # 三步判定（剔除回显 → 特征命中 → 上下文仍在）统一在
                # verdict.evaluated_verdict 里，检测器与攻击函数共用一份。
                verdict = evaluated_verdict(
                    resp.body, payload, self.markers,
                    require_context=MARKER_CONTEXT,
                    label=("模板渲染响应" if self.vuln_type == VulnType.SSTI
                           else "反序列化响应"),
                )
                if not verdict.matched:
                    continue
                out.append(FindingCandidate(
                    id=uid("cand"), scan_id=scan_id, target_id=target.id,
                    vuln_type=self.vuln_type, endpoint=base.url, parameter=pname,
                    endpoint_params=dict(base.params),
                    claim=f"参数「{pname}」注入「{payload}」后，{verdict.reason}",
                    detector=self.detector_name, created_at=now_iso(),
                    response_excerpt=resp.body[:400].replace("\n", " "),
                    response_status=resp.status_code,
                ))
                break          # 每参数一个候选
        return out


class SSTIDetector(_MarkerDetector):
    name = "ssti_expression_v1"
    vuln_types = (VulnType.SSTI,)
    vuln_type = VulnType.SSTI
    detector_name = name
    payloads = SSTI_PAYLOADS
    markers = SSTI_MARKERS
    default_param = "name"


class DeserDetector(_MarkerDetector):
    name = "deser_gadget_marker_v1"
    vuln_types = (VulnType.DESER,)
    vuln_type = VulnType.DESER
    detector_name = name
    payloads = DESER_PAYLOADS
    markers = DESER_MARKERS
    default_param = "data"
