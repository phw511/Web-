"""检测器契约：检测职责单一，不感知 Agent 与攻击，只输出候选。"""
from __future__ import annotations

from abc import ABC, abstractmethod
from typing import TYPE_CHECKING

from webvuln.models.schemas import FindingCandidate, HttpSpec, TargetRegistration

if TYPE_CHECKING:  # 仅类型引用，避免循环依赖
    from webvuln.authz.egress import EgressGateway


class BaseDetector(ABC):
    name: str = "base"
    vuln_types: tuple = ()

    @abstractmethod
    def detect(
        self,
        gateway: "EgressGateway",
        target: TargetRegistration,
        base: HttpSpec,
        scan_id: str,
    ) -> list[FindingCandidate]:
        """对授权目标执行检测。所有出站请求必须经 gateway.send()。"""


class DetectorEngineContract(ABC):
    """检测编排契约：应用层只依赖"能产出候选"，不依赖具体检测器集合。

    这样 `application/` 不再 import `detector/` 的实现，
    新增检测器只改组合根，编排层零改动。
    """

    @abstractmethod
    def run(
        self,
        target: TargetRegistration,
        scan_id: str,
        endpoints: list | None = None,
    ) -> list[FindingCandidate]:
        """对单个已授权目标跑全部检测器，返回候选列表。

        `endpoints` 是发现层产出的 DiscoveredEndpoint 列表（v1.1.0）。
        未提供时检测器应退化为"只用 target 的 base_params"，保持旧调用兼容。
        """
