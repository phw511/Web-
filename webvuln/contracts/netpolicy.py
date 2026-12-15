"""出站目标的地址分类：只有"纯函数"的 IP 判定，不做 DNS、不发包。

把 `is_restricted_ip` 放在契约层，是为了让出口网关（`authz/egress.py`）与
LLM 适配器（`agent/openai_llm.py`）共用同一份"哪些地址不许连"的口径：
两边各写一份迟早会漂移，而 SSRF 防护最怕的就是有一条通道漏掉了新网段。

v1.1.4：除 private / loopback / link-local / reserved / multicast 外，
增加 `is_global` 兜底与显式 CGNAT（RFC 6598，100.64.0.0/10）判定。
原实现只列了前五类，运营商级 NAT 段（云内网常见）被判为公网而放行。
"""
from __future__ import annotations

import ipaddress

# RFC 6598 共享地址空间（运营商级 NAT）：Python 的 is_private 不覆盖它
_CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")


def is_restricted_ip(ip: str) -> bool:
    """该 IP 是否属于不允许主动访问的内网/保留地址。

    IPv4 映射的 IPv6（`::ffff:127.0.0.1`）先还原为 IPv4 再判断，
    否则会按 IPv6 分类漏掉回环与私网。
    """
    addr = ipaddress.ip_address(ip)
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    if isinstance(addr, ipaddress.IPv4Address) and addr in _CGNAT_NETWORK:
        return True
    return not addr.is_global
