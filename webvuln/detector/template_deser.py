"""模板注入 / 反序列化检测器（v1.1.3）：SSTI / DESER。

## SSTI

探测载荷是**非执行型**标记（`wvxss7k{{7*7}}` 等三种模板语法），判定用
`verdict.evaluated_verdict`：先剔除回显，再看"只有真求值才会产生"的 `wvxss7k49`
且上下文仍在。真正确认由攻击函数承担，风险 MEDIUM 需人工审批。

## DESER（v1.1.3 重做）

v1.1.2 之前这里和 SSTI 共用同一套"标记 + 特征"判定，载荷是
`wvxss7k__reduce__` 这类**标记串**。那不是任何语言的合法序列化格式，真实端点
只会回「格式错误」；历史上能"命中"完全是因为测试桩按标记串返回了管理员会话。

现在改为**差分**判定：每种语言发一对只差一处结构损坏的合法/损坏流
（见 `contracts/deser.py`），合法流被解析、损坏流被拒，才说明端点真的把攻击者
可控的字节交给了反序列化器。载荷对象图被限制在纯数据类型，构造期即校验，
所以这套探测不执行任何代码、也不构造 gadget。

因此这类结论的证据强度是 `conditional`：确认了"端点反序列化不可信输入"，
没有确认"存在可利用的 gadget 链"。严重度按 `high` 计（`schemas.severity_of`）。
"""
from __future__ import annotations

from webvuln.contracts.detector import BaseDetector
from webvuln.contracts.deser import DESER_PROBES, probe_streams
from webvuln.contracts.verdict import (
    SSTI_MARKERS, evaluated_verdict,
)
from webvuln.detector.failures import PROBE_FAILURES
from webvuln.models.schemas import (
    EvidenceStrength, FindingCandidate, HttpSpec, TargetRegistration, VulnType,
    now_iso, uid,
)

SSTI_PAYLOADS = ("wvxss7k{{7*7}}", "wvxss7k${7*7}", "wvxss7k<%= 7*7 %>")

# 标记前缀：真被求值时服务端输出里保留这个上下文词，回显被剔除后它也会消失。
MARKER_CONTEXT = "wvxss7k"


class SSTIDetector(BaseDetector):
    name = "ssti_expression_v1"
    vuln_types = (VulnType.SSTI,)
    default_param = "name"

    def detect(self, gateway, target: TargetRegistration,
               base: HttpSpec, scan_id: str) -> list[FindingCandidate]:
        out: list[FindingCandidate] = []
        params = list(base.params.keys()) or [self.default_param]
        for pname in params:
            for payload in SSTI_PAYLOADS:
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
                    resp.body, payload, SSTI_MARKERS,
                    require_context=MARKER_CONTEXT, label="模板渲染响应",
                )
                if not verdict.matched:
                    continue
                out.append(FindingCandidate(
                    id=uid("cand"), scan_id=scan_id, target_id=target.id,
                    vuln_type=VulnType.SSTI, endpoint=base.url, parameter=pname,
                    endpoint_params=dict(base.params),
                    claim=f"参数「{pname}」注入「{payload}」后，{verdict.reason}",
                    detector=self.name, created_at=now_iso(),
                    response_excerpt=resp.body[:400].replace("\n", " "),
                    response_status=resp.status_code,
                ))
                break          # 每参数一个候选
        return out


class DeserDetector(BaseDetector):
    name = "deser_stream_differential_v2"
    vuln_types = (VulnType.DESER,)
    default_param = "data"

    def detect(self, gateway, target: TargetRegistration,
               base: HttpSpec, scan_id: str) -> list[FindingCandidate]:
        out: list[FindingCandidate] = []
        params = list(base.params.keys()) or [self.default_param]
        for pname in params:
            for probe in DESER_PROBES:
                candidate = self._confirm(gateway, target, base, scan_id, pname, probe)
                if candidate is not None:
                    out.append(candidate)
                    break          # 每参数一个候选：一种语言确认即可
        return out

    def _confirm(self, gateway, target: TargetRegistration, base: HttpSpec,
                 scan_id: str, pname: str, probe) -> FindingCandidate | None:
        seen: dict[str, object] = {}

        def send(wire: str):
            spec = base.model_copy(update={
                "params": {**base.params, pname: wire}
            })
            try:
                resp = gateway.send(spec)
            except PROBE_FAILURES:
                # 探测类失败（网络/出口拒绝）不构成"未发现漏洞"，由调用方
                # 继续试下一种语言；真正无法探测会体现在"没有任何候选"上。
                return None
            if wire == probe.valid:
                seen["valid"] = resp          # 复用这份响应作证据摘录，不再多打一次
            return resp.status_code, resp.body

        verdict = probe_streams(send, probe)
        if not verdict.matched:
            return None

        valid_resp = seen.get("valid")
        excerpt = ""
        if valid_resp is not None:
            excerpt = valid_resp.body[:260].replace("\n", " ")
        return FindingCandidate(
            id=uid("cand"), scan_id=scan_id, target_id=target.id,
            vuln_type=VulnType.DESER, endpoint=base.url, parameter=pname,
            endpoint_params=dict(base.params),
            claim=(
                f"参数「{pname}」以 {probe.language} 提交一对仅差一处结构损坏的载荷："
                f"{verdict.reason}。证据止步于「端点会反序列化攻击者可控的字节」，"
                "未验证可用的 gadget 链，因此严重度按 high 计"
            ),
            detector=self.name, created_at=now_iso(),
            response_excerpt=excerpt,
            response_status=valid_resp.status_code if valid_resp is not None else None,
            evidence_strength=EvidenceStrength.CONDITIONAL,
        )
