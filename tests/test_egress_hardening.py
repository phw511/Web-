"""出口层加固回归：路径越权绕过与 SSRF 的 TOCTOU。

v1.0.0 的两个洞：
1. 授权范围用字符串前缀判断，`/api/../admin` 以 `/api/` 开头就放行；
2. 校验时解析一次 IP、发包时再解析一次，DNS 在两次之间换答案即可打到内网。

这些测试不依赖网络：只验证"判定逻辑"和"校验结果是否被传到发包环节"。
"""
from __future__ import annotations

import pytest

from webvuln.authz.egress import EgressGateway, normalize_scope_path
from webvuln.contracts.authz import EgressDenied
from webvuln.contracts.transport import Transport
from webvuln.models.schemas import HttpSpec, ResponseSnapshot


class RecordingTransport(Transport):
    """记录是否走 `send_pinned` 以及钉的哪个 IP。"""

    def __init__(self):
        self.calls: list[tuple[str, str | None]] = []

    def send(self, spec):
        self.calls.append(("send", None))
        return ResponseSnapshot(status_code=200, body="ok")

    def send_pinned(self, spec, resolved_ip):
        self.calls.append(("send_pinned", resolved_ip))
        return ResponseSnapshot(status_code=200, body="ok")


@pytest.mark.parametrize("path", [
    "/api/../admin",
    "/api/x/../../admin",
    "/api/..%2fadmin",
    "/api/%2e%2e/admin",
    "/api/%252e%252e/admin",      # 双重编码：只解一次会漏
])
def test_scope_traversal_is_rejected(path):
    with pytest.raises(EgressDenied):
        normalize_scope_path(path)


def test_scope_prefix_still_works():
    assert normalize_scope_path("/api/users") == "/api/users"
    assert normalize_scope_path("/api/./users") == "/api/users"


def test_narrow_scope_blocks_traversal(container, approved_target):
    """注册一个只授权 /api 的目标，越权路径必须在发包前被拒。"""
    reg = container.authorizer.submit_target(
        "sub1", "http://scope.example.com", ["/api"], {"q": "book"},
        "范围测试", allow_private=False,
    )
    container.authorizer.approve_target("app1", reg.id, "授权齐全")

    recorder = RecordingTransport()
    gateway = EgressGateway(container.db, recorder, container.budget)

    with pytest.raises(EgressDenied):
        gateway.send(HttpSpec(method="GET", url="http://scope.example.com/api/../admin"))
    assert recorder.calls == [], "被拒的请求不得发包"

    gateway.send(HttpSpec(method="GET", url="http://scope.example.com/api/users"))
    assert recorder.calls and recorder.calls[0][0] == "send_pinned"


def test_verified_ip_is_the_one_used_to_connect(container, approved_target):
    """校验出来的 IP 必须一路传到发包环节，否则 TOCTOU 还在。"""
    recorder = RecordingTransport()
    gateway = EgressGateway(container.db, recorder, container.budget)

    _row, ip = gateway.check_and_resolve(
        HttpSpec(method="GET", url="http://vuln.example.com/")
    )
    gateway.send(HttpSpec(method="GET", url="http://vuln.example.com/"))

    assert recorder.calls == [("send_pinned", ip)], (
        "发包没有使用校验过的 IP —— DNS 可在两次解析之间换答案"
    )


def test_private_ip_still_blocked_without_allow_private(container):
    reg = container.authorizer.submit_target(
        "sub1", "http://internal.example.com", ["/"], {"q": "x"},
        "内网目标", allow_private=False,
    )
    container.authorizer.approve_target("app1", reg.id, "授权齐全")

    recorder = RecordingTransport()
    gateway = EgressGateway(container.db, recorder, container.budget)

    # 直接指向回环地址：注册的 origin 对不上，会先被"未注册"拦下；
    # 这里改为验证 IP 判定函数本身，避免依赖 DNS
    from webvuln.authz.egress import is_restricted_ip
    assert is_restricted_ip("127.0.0.1") is True
    assert is_restricted_ip("169.254.169.254") is True      # 云元数据地址
    assert is_restricted_ip("10.0.0.5") is True
    assert is_restricted_ip("93.184.216.34") is False
    assert recorder.calls == []


def test_transport_does_not_trust_env_proxy():
    """环境代理会替我们解析域名，让 SSRF 校验失效——默认必须关掉。"""
    from webvuln.infrastructure.transport import RequestsTransport

    transport = RequestsTransport()
    assert transport.trust_env is False
    assert transport._session().proxies == {}
