"""站点发现层（v1.1.0）：从种子页爬链接与表单，产出可注入端点。

与检测层的边界：本层只回答"有哪些端点/参数"，不判断漏洞、
不构造攻击载荷、不 import 检测器。与出口的边界：所有请求走
EgressGateway.send()，scope/SSRF/授权检查不在本层重复实现。
"""
from webvuln.contracts.discovery import DiscoveredEndpoint, DiscoveryContract
from webvuln.discovery.crawler import ScopeCrawler
from webvuln.discovery.null import NullDiscoverer

__all__ = ["DiscoveredEndpoint", "DiscoveryContract", "ScopeCrawler", "NullDiscoverer"]
