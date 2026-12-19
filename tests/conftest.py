"""测试设施：临时目录容器 + 语义站点传输层。

## v1.1.2（健康项 1.1 / 2.4）

原来的 `FakeVulnTransport` 按检测器发出的载荷子串返回预置响应：

    if "'1'='2" in q: 返回短页
    if q.endswith("'"): 返回数据库报错
    ...

它是整份测试套件里被复用最多的桩，于是"SQLi 能确认""指标 TP=1"这类结论
全都建立在"桩为检测器定制了返回值"之上——检测器发什么，桩就回什么，
天然全中。这正是项目自己在 `lab/target.py` 里写明的循环论证。

现在改用 `webvuln/lab/semantic_site.py`：`q` 真的拼进 SQLite，裸引号产生真实
的语法错误，恒真/恒假得到真实的结果集。测试仍然完全离线（进程内 Transport，
不开 socket），出口层的授权校验也仍然生效——被授权拦下的请求一条都不发。

健康项 2.4：离线 DNS 兜底地址不再"埋一个魔数"，而是命名常量 + 可用环境变量
覆盖，并写清为什么必须是一个**真实公网**地址。
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from webvuln.config import Settings
from webvuln.container import Container
from webvuln.evidence.keygen import (
    generate_evidence_master_key,
    generate_signing_keypair,
)
from webvuln.lab.semantic_site import SemanticSite
from webvuln.models.schemas import Role


# 离线/无 DNS 环境的测试域名解析兜底：
# 测试用 *.example.com 等假域名注册目标，approve_target 与 EgressGateway.check()
# 会先 getaddrinfo 解析以判断公网/私网。真实环境有 DNS，离线沙箱没有。
# 该 autouse 夹具把解析失败的域名统一映射到该地址，使测试不依赖真实 DNS。
#
# 为什么不能用 192.0.2.x / 10.x 这类"文档地址"：
# `EgressGateway` 用 `ipaddress.is_private/is_reserved` 判 SSRF，文档保留段
# 会被判成内网，测试里的"公网目标"随即全部变成"被拦截"。因此必须是一个真的
# 可路由公网地址（默认取 example.com 的地址），并允许用环境变量覆盖，
# 以免某一网络环境下该地址发生变化后又变成一处无法解释的硬编码。
OFFLINE_PUBLIC_IP = os.environ.get("WEBVULN_TEST_PUBLIC_IP", "93.184.216.34")


@pytest.fixture(autouse=True)
def _offline_dns(monkeypatch):
    import socket

    _orig_getaddrinfo = socket.getaddrinfo

    def _patched_getaddrinfo(host, *args, **kwargs):
        try:
            return _orig_getaddrinfo(host, *args, **kwargs)
        except socket.gaierror:
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "",
                     (OFFLINE_PUBLIC_IP, 0))]

    monkeypatch.setattr(socket, "getaddrinfo", _patched_getaddrinfo)


def vulnerable_site() -> SemanticSite:
    """默认测试靶标：`q` 真的拼进 SQLite（SQLi 可确认），其余参数惰性。

    进程内求值、不开 socket；`requests` 记录所有已发出的请求，供
    "未授权时零发包"一类断言使用。
    """
    return SemanticSite({"q": "sql"}, base_url="http://vuln.example.com")


def inert_site() -> SemanticSite:
    """对照站点：所有参数惰性，响应稳定——用于"应当零候选"的负样本。"""
    return SemanticSite(base_url="http://safe.example.com")


@pytest.fixture()
def container(tmp_path):
    # v1.1.4：Web 入口 fail-closed，测试容器同样配齐证据主密钥与签名密钥
    signing_private, signing_public = generate_signing_keypair()
    settings = Settings(
        db_path=str(tmp_path / "app.db"),
        evidence_dir=str(tmp_path / "evidence"),
        # 必须通过 Settings.validate_security()：默认密钥/短密钥会被 Web 入口拒绝
        jwt_secret="test-only-secret-0123456789abcdef",
        evidence_master_keys_json=generate_evidence_master_key("test-v1"),
        evidence_active_key_id="test-v1",
        signing_private_key=signing_private,
        signing_public_key=signing_public,
        # v1.1.5：检测阶段请求同样计入每样本预算（规则 v3.0 §4.2）；通用夹具
        # 跑的是全量检测器（单参数检测即约 46 次请求）+ 验证攻击，必然超过
        # 正式实验的 50 次上限。这里放宽只为让"流水线/评测"类测试继续测它们
        # 原本要测的东西；50 次上限与全阶段计入由 test_budget.py 专项覆盖。
        max_attack_requests_per_target=200,
    )
    c = Container(settings)
    c.transport = vulnerable_site()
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
    token = container.tokens.issue(
        user["username"], user["role"], user.get("token_version", 0),
    )
    return {"Authorization": f"Bearer {token}"}
