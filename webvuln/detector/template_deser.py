"""模板注入 / 反序列化检测器（v1.1.0）：SSTI / DESER。

探测载荷是**非执行型**标记（wvxss7k + 无害表达式），目的是确认服务端
是否把用户输入当模板/序列化对象解释，而不是真的执行任意代码。真正确认
由攻击函数承担，且风险定为 MEDIUM 需人工审批。

- SSTI：{{7*7}} 类表达式，响应出现 49 或标记即报；
- 反序列化：注入带 __reduce__/gadget 特征的序列化标记，响应出现管理员
  内容或标记即报。

判定共用 verdict.py 的 content_verdict。
"""
from __future__ import annotations

from webvuln.contracts.detector import BaseDetector
from webvuln.contracts.verdict import (
    DESER_MARKERS, SSTI_MARKERS, content_verdict, is_merely_reflected, is_merely_reflected,
)
from webvuln.models.schemas import (
    FindingCandidate, HttpSpec, TargetRegistration, VulnType, now_iso, uid,
)

SSTI_PAYLOADS = ("wvxss7k{{7*7}}", "wvxss7k${7*7}", "wvxss7k<%= 7*7 %>")
DESER_PAYLOADS = (
    "wvxss7k__reduce__",
    "wvxss7k{rce:#o}",
    "wvxss7kjava.lang.Runtime",
)


class SSTIDetector(BaseDetector):
    name = "ssti_expression_v1"
    vuln_types = (VulnType.SSTI,)

    def detect(self, gateway, target, base, scan_id) -> list[FindingCandidate]:
        out = []
        params = list(base.params.keys()) or ["name"]
        for pname in params:
            for payload in SSTI_PAYLOADS:
                spec = base.model_copy(update={
                    "params": {**base.params, pname: payload}
                })
                try:
                    resp = gateway.send(spec)
                except Exception:
                    continue
                verdict = content_verdict(resp.body, SSTI_MARKERS,
                                          label="模板渲染响应")
                # 必须出现标记上下文之一才算模板解释，避免页面恰好有 "49"
                if (not verdict.matched or "wvxss7k" not in resp.body
                        or is_merely_reflected(resp.body, payload)):
                    continue
                out.append(FindingCandidate(
                    id=uid("cand"), scan_id=scan_id, target_id=target.id,
                    vuln_type=VulnType.SSTI, endpoint=base.url, parameter=pname,
                    claim=f"参数「{pname}」注入模板表达式「{payload}」后，{verdict.reason}",
                    detector=self.name, created_at=now_iso(),
                    response_excerpt=resp.body[:400].replace("\n", " "),
                    response_status=resp.status_code,
                ))
                break
        return out


class DeserDetector(BaseDetector):
    name = "deser_gadget_marker_v1"
    vuln_types = (VulnType.DESER,)

    def detect(self, gateway, target, base, scan_id) -> list[FindingCandidate]:
        out = []
        params = list(base.params.keys()) or ["data"]
        for pname in params:
            for payload in DESER_PAYLOADS:
                spec = base.model_copy(update={
                    "params": {**base.params, pname: payload}
                })
                try:
                    resp = gateway.send(spec)
                except Exception:
                    continue
                verdict = content_verdict(resp.body, DESER_MARKERS,
                                          label="反序列化响应")
                if (not verdict.matched or "wvxss7k" not in resp.body
                        or is_merely_reflected(resp.body, payload)):
                    continue
                out.append(FindingCandidate(
                    id=uid("cand"), scan_id=scan_id, target_id=target.id,
                    vuln_type=VulnType.DESER, endpoint=base.url, parameter=pname,
                    claim=f"参数「{pname}」注入序列化 gadget 标记「{payload}」后，"
                          f"{verdict.reason}",
                    detector=self.name, created_at=now_iso(),
                    response_excerpt=resp.body[:400].replace("\n", " "),
                    response_status=resp.status_code,
                ))
                break
        return out
