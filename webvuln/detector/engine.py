"""检测引擎：按类型调度检测器，产出候选。不感知 Agent 与攻击。"""
from __future__ import annotations

from webvuln.contracts.detector import BaseDetector, DetectorEngineContract
from webvuln.authz.egress import EgressGateway
from webvuln.models.schemas import FindingCandidate, HttpSpec, TargetRegistration


class DetectorEngine(DetectorEngineContract):
    def __init__(self, gateway: EgressGateway, detectors: list[BaseDetector]):
        self.gateway = gateway
        self.detectors = detectors

    def run(self, target: TargetRegistration, scan_id: str,
            endpoints: list | None = None) -> list[FindingCandidate]:
        """对每个发现端点跑全部检测器。

        v1.1.0：扫描面不再只有注册时手填的 base_params。发现层给出的端点
        （链接查询串 / 表单字段）逐个成为 detector 的 base。老调用方不传
        endpoints 时退化为单端点，行为与 v1.0.2 完全一致。
        """
        if endpoints:
            specs = [ep.to_spec() for ep in endpoints]
        else:
            specs = [HttpSpec(url=target.url, params=dict(target.base_params))]
        out: list[FindingCandidate] = []
        for base in specs:
            for detector in self.detectors:
                out.extend(detector.detect(self.gateway, target, base, scan_id))
        return out
