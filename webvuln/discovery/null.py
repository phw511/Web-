"""空发现器：只返回注册时提供的种子端点。

用途：离线单测、需要固定扫描面的场景、以及爬虫实现出问题时由组合根注入的
降级路径。它不发出任何请求——比真爬虫更适合断言"检测器行为"。
"""
from __future__ import annotations

from typing import TYPE_CHECKING

from webvuln.contracts.discovery import DiscoveredEndpoint, DiscoveryContract

if TYPE_CHECKING:
    from webvuln.models.schemas import TargetRegistration


class NullDiscoverer(DiscoveryContract):
    def discover(self, target: "TargetRegistration") -> list[DiscoveredEndpoint]:
        return [DiscoveredEndpoint(
            url=target.url, params=dict(target.base_params),
            source="seed", depth=0,
        )]
