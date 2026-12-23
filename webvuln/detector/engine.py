"""检测引擎：按类型调度检测器，产出候选。不感知 Agent 与攻击。"""
from __future__ import annotations

from webvuln.authz.egress import EgressGateway
from webvuln.contracts.budget import BudgetExceeded
from webvuln.contracts.detector import BaseDetector, DetectorEngineContract
from webvuln.models.schemas import FindingCandidate, HttpSpec, TargetRegistration


class DetectorEngine(DetectorEngineContract):
    def __init__(self, gateway: EgressGateway, detectors: list[BaseDetector],
                 allowed_types: set[str] | frozenset[str] | None = None):
        self.gateway = gateway
        self.detectors = detectors
        # v1.1.5：范围开关。None/空=全量；否则只跑 vuln_types 有交集的检测器，
        # 避免实验范围外的检测器白耗每样本 50 次 HTTP 预算。
        self.allowed_types = set(allowed_types) if allowed_types else None
        # 本次扫描里"检测器自身异常"的记录（健康项 4.3）。
        # 检测器内部只兜出口/传输失败，其余异常冒到这里统一留痕，
        # 再做"跳过该检测器、继续其余检测器"的处置。
        self.faults: list[dict] = []

    def run(self, target: TargetRegistration, scan_id: str,
            endpoints: list | None = None) -> list[FindingCandidate]:
        """对每个发现端点跑全部检测器。

        v1.1.0：扫描面不再只有注册时手填的 base_params。发现层给出的端点
        （链接查询串 / 表单字段）逐个成为 detector 的 base。老调用方不传
        endpoints 时退化为单端点，行为与 v1.0.2 完全一致。

        v1.1.1：若目标注册了身份 A 的凭证，探测请求统一带上。很多越权/认证
        类问题只有登录后才看得见，匿名探测连入口都进不去。

        v1.1.2（健康项 4.3）：单个检测器抛异常不再等于"这个端点没洞"。
        异常记进 `self.faults`，由调用方写进证据链——扫描结果因此能区分
        "测过、没发现"与"没能测"。
        """
        # v1.1.9：目标上由清单声明的 LFI 标记随探测请求元数据透传，
        # 检测器与（审批后）攻击探针读同一份标记。
        markers = tuple(str(m) for m in
                        (getattr(target, "lfi_markers", None) or ())
                        if str(m).strip())
        if endpoints:
            specs = [
                ep.to_spec().model_copy(update={
                    "lfi_markers": markers,
                    "id_hints": tuple(getattr(ep, "id_hints", ()) or ()),
                })
                for ep in endpoints
            ]
        else:
            specs = [HttpSpec(url=target.url, params=dict(target.base_params),
                              lfi_markers=markers)]
        if target.auth_headers_a:
            specs = [spec.model_copy(update={
                "headers": {**spec.headers, **target.auth_headers_a}
            }) for spec in specs]

        self.faults = []
        out: list[FindingCandidate] = []
        for base in specs:
            for detector in self.detectors:
                if self.allowed_types:
                    types = {vt.value for vt in getattr(detector, "vuln_types", ())}
                    if types and not (types & self.allowed_types):
                        continue
                try:
                    out.extend(detector.detect(self.gateway, target, base, scan_id))
                except BudgetExceeded:
                    # 每样本预算超限必须立刻向上冒，不能被当成"检测器故障"吞掉
                    raise
                except Exception as exc:  # noqa: BLE001 — 全仓唯一一处，且必须留痕
                    # 这里是"宁可记下来也不要静默吞掉"的最后一道：
                    # 不记的话，检测器写错一个属性名就会永久变成"该参数安全"。
                    self.faults.append({
                        "detector": getattr(detector, "name", type(detector).__name__),
                        "endpoint": base.url,
                        "parameters": sorted(base.params),
                        "error": f"{type(exc).__name__}: {exc}",
                    })
        return out
