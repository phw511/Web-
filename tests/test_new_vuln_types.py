"""v1.1.0 新增 8 类漏洞的检测与验证测试。

每类只验证两件事：
1. 服务端真的解析载荷时 → 检测器报候选、攻击函数 matched；
2. 载荷仅被原样回显时 → 不报（这是 v1.1.0 踩过的误报根因）。
"""
from __future__ import annotations

import pytest

from webvuln.config import Settings
from webvuln.container import Container
from webvuln.detector.auth_config import (
    CORS_ORIGIN, JWT_NONE_TOKEN, REDIRECT_TARGET,
)
from webvuln.detector.server_side import SSRF_PAYLOADS, XXE_PAYLOAD
from webvuln.detector.template_deser import SSTI_PAYLOADS
from webvuln.models.schemas import ResponseSnapshot, Role, VulnType


class _VulnTransport:
    """按参数内容返回"服务端真的解析了"的响应。"""

    def __init__(self):
        self.requests = []

    def send(self, spec):
        self.requests.append(spec)
        q = spec.params.get("q", "")
        origin = spec.headers.get("Origin", "")
        if "169.254.169.254" in q:
            return ResponseSnapshot(status_code=200, body="instance-id: i-12345\nami-abc")
        if q == XXE_PAYLOAD:
            return ResponseSnapshot(status_code=200, body="root:x:0:0:root:/root:/bin/bash")
        if JWT_NONE_TOKEN and JWT_NONE_TOKEN[:20] in q:
            return ResponseSnapshot(status_code=200, body='{"role":"admin","user":"attacker"}')
        if "| id" in q or "; id" in q or "&& id" in q:
            return ResponseSnapshot(status_code=200, body="uid=33(www-data) gid=33 groups=33")
        if "7*7" in q:
            return ResponseSnapshot(status_code=200, body="Hello wvxss7k 49 rendered")
        if "__reduce__" in q or "java.lang.Runtime" in q:
            return ResponseSnapshot(status_code=200, body="wvxss7k admin session granted")
        if origin == CORS_ORIGIN:
            return ResponseSnapshot(status_code=200, headers={
                "Access-Control-Allow-Origin": CORS_ORIGIN,
                "Access-Control-Allow-Credentials": "true",
            }, body="ok")
        if REDIRECT_TARGET in q:
            return ResponseSnapshot(status_code=302, headers={"Location": REDIRECT_TARGET}, body="")
        return ResponseSnapshot(status_code=200, body="Welcome to shop")


class _ReflectOnlyTransport:
    def __init__(self):
        self.requests = []

    def send(self, spec):
        self.requests.append(spec)
        q = spec.params.get("q", "")
        return ResponseSnapshot(status_code=200, body=f"<p>keyword: {q}</p><footer>shop</footer>")


def _container(tmp_path, transport):
    settings = Settings(db_path=str(tmp_path / "app.db"),
                        evidence_dir=str(tmp_path / "evidence"),
                        jwt_secret="t")
    c = Container(settings)
    c.gateway.transport = transport
    c.users.create("admin", "admin123", Role.ADMIN)
    c.users.create("sub", "subpass1", Role.SUBMITTER)
    reg = c.authorizer.submit_target(
        "sub", "http://newvuln.example.com", ["/"], {"q": "book"}, "新类型测试")
    c.authorizer.approve_target("admin", reg.id, "ok")
    return c, reg


def test_new_detectors_report_real_vulns(tmp_path):
    transport = _VulnTransport()
    c, reg = _container(tmp_path, transport)
    result = c.pipeline.run_scan(reg.id, "sub")
    types = {f["vuln_type"] for f in c.db.query(
        "SELECT vuln_type FROM candidates WHERE scan_id=?", (result["scan_id"],))}
    for expected in (VulnType.SSRF, VulnType.XXE, VulnType.JWT,
                     VulnType.SSTI, VulnType.CORS, VulnType.REDIRECT,
                     VulnType.CMDI, VulnType.DESER):
        sample = [x.params for x in transport.requests[:6]]
        assert expected.value in types, (
            f"{expected.value} 未报，实到 {types}；请求数={len(transport.requests)}，"
            f"params={sample}")


def test_reflect_only_does_not_report(tmp_path):
    c, reg = _container(tmp_path, _ReflectOnlyTransport())
    result = c.pipeline.run_scan(reg.id, "sub")
    types = {f["vuln_type"] for f in c.db.query(
        "SELECT vuln_type FROM candidates WHERE scan_id=?", (result["scan_id"],))}
    for false_positive in (VulnType.SSRF, VulnType.XXE, VulnType.JWT,
                           VulnType.SSTI, VulnType.DESER, VulnType.CORS):
        assert false_positive.value not in types


def test_is_merely_reflected_boundary():
    from webvuln.contracts.verdict import is_merely_reflected
    payload = "wvxss7k{{7*7}}"
    assert is_merely_reflected(f"<p>{payload}</p>", payload)
    assert not is_merely_reflected("<p>49</p>", payload)   # 求值后不回显原文
    assert not is_merely_reflected("hello", payload)
