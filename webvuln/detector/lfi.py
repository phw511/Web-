"""本地文件包含（LFI）检测器：路径穿越读取服务器文件系统或受限内容。

信号口径（保守，与两个 LFI 探针共用 `contracts/verdict.py` 的 `lfi_content_verdict`）：
- 清单声明标记（`target.lfi_markers`，来自旁路标注或样本自带的 `lfi_markers`）；
- 系统/配置文件特征行（root:x:0:0:、[extensions]、boot loader 等）；
- 通用标记类返回（flag{...} / ctf{...} 等）与受限正文形态（key=[value] 等）：
  命中后追加一次未注入基线请求，同一串在基线响应里已经存在就不算证据，避免
  正常页面文案或脚本内容造成误报。

声明标记与通用特征是叠加关系：声明过的标记与通用表一起参与匹配，不会因为
声明存在就把通用特征关掉。主动读取服务器文件，影响面大于布尔/反射探测，归中危。
"""
from __future__ import annotations

from webvuln.contracts.detector import BaseDetector
from webvuln.contracts.verdict import (
    LFI_PAYLOAD_VARIANTS, LfiVerdict, lfi_content_verdict,
)
from webvuln.detector.failures import PROBE_FAILURES
from webvuln.models.schemas import (
    FindingCandidate, HttpSpec, TargetRegistration, VulnType, now_iso, uid,
)

TRAVERSAL_PAYLOAD = LFI_PAYLOAD_VARIANTS[0][1]
OS_INDICATORS = ("root:x:0:0:", "[extensions]", "boot loader")


def declared_lfi_markers(target, base=None) -> tuple[str, ...]:
    """取清单声明的成功标记（去空、去重、保序）。

    优先读目标上的 `lfi_markers`（由清单旁路标注汇总落库），没有时回落到
    请求元数据 `base.lfi_markers`（检测引擎透传，供探针在攻击阶段复用）。
    """
    raw = getattr(target, "lfi_markers", None)
    if not raw and base is not None:
        raw = getattr(base, "lfi_markers", ()) or ()
    out: list[str] = []
    for item in raw or ():
        marker = str(item or "").strip()
        if marker and marker not in out:
            out.append(marker)
    return tuple(out)


class LFIDetector(BaseDetector):
    name = "lfi_traversal_v2"
    vuln_types = (VulnType.LFI,)

    def detect(
        self,
        gateway,
        target: TargetRegistration,
        base: HttpSpec,
        scan_id: str,
    ) -> list[FindingCandidate]:
        candidates: list[FindingCandidate] = []
        declared = declared_lfi_markers(target, base)
        params = list(base.params.keys()) or ["page"]
        baseline_body: str | None = None
        baseline_attempted = False
        for pname in params:
            hit_payload = None
            verdict = LfiVerdict(False, "未命中系统文件或受限内容标记")
            body = ""
            # v1.1.0：遍历穿越载荷编码变体，命中任一即停（每参数一个候选）。
            for tag, payload, _desc in LFI_PAYLOAD_VARIANTS:
                spec = base.model_copy(update={
                    "params": {**base.params, pname: payload}
                })
                try:
                    body = gateway.send(spec).body
                except PROBE_FAILURES:  # 网络错误等：换下一个变体
                    continue
                current = lfi_content_verdict(body, payload, declared)
                if current.needs_baseline:
                    # 只有命中通用标记类返回时才补基线：整个端点只取一次。
                    if not baseline_attempted:
                        baseline_attempted = True
                        try:
                            baseline_body = gateway.send(base).body
                        except PROBE_FAILURES:
                            baseline_body = None
                    if baseline_body is None:
                        current = LfiVerdict(
                            False,
                            f"响应含标记类返回「{current.marker}」，"
                            "但未注入基线不可得，无法排除页面原有内容",
                        )
                    else:
                        current = lfi_content_verdict(
                            body, payload, declared,
                            baseline_body=baseline_body)
                if current.matched:
                    hit_payload = (tag, payload)
                    verdict = current
                    break
            if hit_payload is None:
                continue
            excerpt = body[:200].replace("\n", " ")
            candidates.append(FindingCandidate(
                id=uid("cand"), scan_id=scan_id, target_id=target.id,
                vuln_type=VulnType.LFI, endpoint=base.url, parameter=pname,
                endpoint_params=dict(base.params),
                claim=f"参数「{pname}」路径穿越探测命中（{hit_payload[0]}型）："
                      f"注入「{hit_payload[1]}」后{verdict.reason}，"
                      f"摘录「{excerpt}」",
                detector=self.name, created_at=now_iso(),
            ))
        return candidates
