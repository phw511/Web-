"""测试设施：临时目录容器 + 模拟易受攻击端点的 FakeTransport。"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from webvuln.config import Settings
from webvuln.container import Container
from webvuln.contracts.transport import Transport
from webvuln.models.schemas import ResponseSnapshot, Role


# 离线/无 DNS 环境的测试域名解析兜底：
# 测试用 *.example.com 等假域名注册目标，approve_target 与 EgressGateway.check()
# 会先 getaddrinfo 解析以判断公网/私网。真实环境有 DNS，离线沙箱没有。
# 该 autouse 夹具把解析失败的域名统一映射到公网地址（非私网、非回环），
# 使测试不依赖真实 DNS 也可稳定运行（扫描本身用 FakeVulnTransport，不触网）。
_OFFLINE_PUBLIC_IP = "93.184.216.34"  # example.com 的真实公网地址


@pytest.fixture(autouse=True)
def _offline_dns(monkeypatch):
    import socket

    _orig_getaddrinfo = socket.getaddrinfo

    def _patched_getaddrinfo(host, *args, **kwargs):
        try:
            return _orig_getaddrinfo(host, *args, **kwargs)
        except socket.gaierror:
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "",
                     (_OFFLINE_PUBLIC_IP, 0))]

    monkeypatch.setattr(socket, "getaddrinfo", _patched_getaddrinfo)


class FakeVulnTransport(Transport):
    """模拟带 SQLi 布尔差异的易受攻击端点。

    - 恒假条件 → 短响应；恒真 → 长响应；裸引号 → 数据库报错
    - 记录所有请求以便断言"未授权零发包"
    """

    def __init__(self, vulnerable: bool = True):
        self.vulnerable = vulnerable
        self.requests = []

    def send(self, spec) -> ResponseSnapshot:
        self.requests.append(spec)
        q = spec.params.get("q", "")
        if self.vulnerable:
            if "'1'='2" in q:
                return ResponseSnapshot(status_code=200, body="Empty.")
            if q.endswith("'"):
                return ResponseSnapshot(
                    status_code=500,
                    body="You have an error in your SQL syntax; check the manual")
            return ResponseSnapshot(status_code=200,
                                    body="Welcome. Items: book, pen, cup, desk.")
        return ResponseSnapshot(status_code=200,
                                body="Welcome. Items: book, pen, cup, desk.")


@pytest.fixture()
def container(tmp_path):
    settings = Settings(
        db_path=str(tmp_path / "app.db"),
        evidence_dir=str(tmp_path / "evidence"),
        # 必须通过 Settings.validate_security()：默认密钥/短密钥会被 Web 入口拒绝
        jwt_secret="test-only-secret-0123456789abcdef",
    )
    c = Container(settings)
    c.transport = FakeVulnTransport(vulnerable=True)
    c.gateway.transport = c.transport
    c.users.create("admin", "admin123", Role.ADMIN)
    c.users.create("sub1", "subpass1", Role.SUBMITTER)
    c.users.create("app1", "apppass1", Role.APPROVER)
    c.users.create("sig1", "sigpass1", Role.SIGNER)
    return c


@pytest.fixture()
def approved_target(container):
    reg = container.authorizer.submit_target(
        "sub1", "http://vuln.example.com", ["/"], {"q": "book"},
        "课程授权靶场", allow_private=False,
    )
    container.authorizer.approve_target("app1", reg.id, "授权材料齐全")
    return container.authorizer.get_target(reg.id)


def auth_headers(container, username, password):
    user = container.users.verify(username, password)
    token = container.tokens.issue(user["username"], user["role"])
    return {"Authorization": f"Bearer {token}"}
