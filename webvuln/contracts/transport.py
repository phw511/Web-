"""传输层契约：EgressGateway 依赖此抽象，测试可注入 FakeTransport。

这是平台"授权层为唯一网络出口"设计的落点：requests 只允许出现在
本契约的实现类中，检测器/攻击函数/Agent 均无网络原语访问权。

v1.0.1 增加 `send_pinned()`：出口层解析并校验完 IP 后，必须让"实际建连的地址"
就是"校验过的地址"，否则 DNS 可以在两次解析之间换答案（TOCTOU / DNS rebinding）。

`send_pinned` 故意**不是**抽象方法，而是带默认实现的钩子：
- 老实现（含测试里的 FakeTransport）只需实现 `send()` 即可继续工作；
- 真正碰网络的 `RequestsTransport` 覆写它，把连接钉死在校验过的 IP 上。
这样既补上了 TOCTOU，又不要求所有测试替身跟着改。
"""
from __future__ import annotations

from abc import ABC, abstractmethod

from webvuln.models.schemas import HttpSpec, ResponseSnapshot


class TransportError(Exception):
    pass


class Transport(ABC):
    @abstractmethod
    def send(self, spec: HttpSpec) -> ResponseSnapshot:
        """发送请求并返回快照。实现不得自行做授权判断。"""

    def send_pinned(self, spec: HttpSpec, resolved_ip: str) -> ResponseSnapshot:
        """把连接钉在 `resolved_ip` 上发送。

        默认实现退化为 `send()`——对不碰网络的测试替身无副作用；
        真实实现必须覆写，否则 TOCTOU 仍然存在。
        """
        return self.send(spec)
