"""D1 / D3 的端到端回归。

D1：爬虫在**子页面**发现的漏洞，验证攻击必须打到那个子页面。
    v1.1.0 的 `scan_service` 固定用 `target.url + target.base_params` 发攻击，
    于是"检测器说子页面有 XSS、攻击打首页、结论变成证据不足"。内置靶场 5 个
    洞都在根路径上，这个 bug 在靶场评测里看不出来——所以这里单独起一个
    "洞在子页面"的站点。

D3：越权必须有第二个身份才能确认。
    - 双身份（alice / bob）→ 身份 B 读到同一对象 → CONFIRMED；
    - 单身份 → 只能 SUSPECTED，且不可签署；
    - 做了归属校验的端点 → 连候选都不该有。
"""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, urlparse

import pytest

from webvuln.config import Settings
from webvuln.container import Container
from webvuln.detector.idor import IDORDetector
from webvuln.lab.target import LabServer
from webvuln.models.schemas import (
    CandidateState, HttpSpec, Role, VulnType,
)

HOME_HTML = ("<html><body><h1>首页</h1>"
             "<a href='/search?x=hello'>站内搜索</a></body></html>")


class _SubpageSite(BaseHTTPRequestHandler):
    """最小站点：洞在子页面 `/search`（`x` 原样回显），首页干净。

    每个请求都记进 `server.received`。这份日志是**服务端视角**的：平台自己
    的 `attack_runs.request` 是编排层构造出来的 spec，代码写对了它才对；
    只有站点真收到了，才能证明"攻击请求落到了子页面"（D1）。

    记录里带请求头：检测阶段的探测包和攻击包参数长得一模一样（同一个金丝雀），
    只能靠测试注入的标记头把两者分开（见 `test_subpage_attack_observed_by_server`）。
    """

    def log_message(self, fmt, *args):  # noqa: A003
        return

    def do_GET(self):  # noqa: N802
        parsed = urlparse(self.path)
        params = dict(parse_qsl(parsed.query, keep_blank_values=True))
        log = getattr(self.server, "received", None)
        if log is not None:
            log.append({"path": parsed.path, "params": params,
                        "headers": {k.lower(): v for k, v in self.headers.items()}})
        if parsed.path == "/":
            status, body = 200, HOME_HTML
        elif parsed.path == "/search":
            status, body = 200, f"<html><body><p>query: {params.get('x', '')}</p></body></html>"
        else:
            status, body = 404, "not found"
        raw = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class _Site:
    def __init__(self):
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), _SubpageSite)
        self.httpd.daemon_threads = True
        self.httpd.received = []          # 服务端侧请求日志：(路径, 参数字典)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    @property
    def url(self):
        host, port = self.httpd.server_address[:2]
        return f"http://{host}:{port}"

    @property
    def received(self):
        return list(self.httpd.received)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=5)


def _container(tmp_path):
    settings = Settings(db_path=str(tmp_path / "app.db"),
                        evidence_dir=str(tmp_path / "evidence"),
                        jwt_secret="test-only-secret-0123456789abcdef",
                        # v1.1.5：发现层多端点 + 全量检测器的探测请求已计入预算，
                        # 放宽上限避免在验证前触发正式实验的 50 次上限
                        max_attack_requests_per_target=400)
    c = Container(settings)
    c.users.create("admin", "admin123", Role.ADMIN)
    c.users.create("sub1", "subpass1", Role.SUBMITTER)
    return c


def _register(c, url, params, headers_a=None, headers_b=None):
    reg = c.authorizer.submit_target(
        "sub1", url, ["/"], dict(params), "本地回环靶场，已书面授权",
        allow_private=True, auth_headers_a=headers_a, auth_headers_b=headers_b,
    )
    c.authorizer.approve_target("admin", reg.id, "离线靶场，回环地址已声明",
                                allow_private=True)
    return reg


def _conclusion_state(c, scan_id, vuln_type):
    rows = c.db.query(
        "SELECT con.state FROM conclusions con JOIN candidates c ON c.id=con.candidate_id"
        " WHERE c.scan_id=? AND c.vuln_type=?", (scan_id, vuln_type.value))
    return {row["state"] for row in rows}


# ---------------------------------------------------------------- D1

def test_subpage_vulnerability_attack_goes_to_subpage(tmp_path):
    with _Site() as site:
        c = _container(tmp_path)
        reg = _register(c, site.url, {"q": "book"})
        scan = c.pipeline.run_scan(reg.id, "sub1")
        scan_id = scan["scan_id"]

        candidates = c.db.query(
            "SELECT * FROM candidates WHERE scan_id=? AND vuln_type='xss'", (scan_id,))
        assert candidates, "子页面 /search 的反射型 XSS 没有被发现"
        # 候选记录的是子页面地址，而不是站点根地址
        assert any(cand["endpoint"].endswith("/search") for cand in candidates)

        runs = [json.loads(row["result_json"]) for row in
                c.db.query("SELECT result_json FROM attack_runs")]
        assert runs, "没有产生任何攻击记录"
        subpage_runs = [r for r in runs if r["request"]["url"].endswith("/search")]
        assert subpage_runs, (
            "验证攻击没有打到子页面，实际地址："
            f"{[r['request']['url'] for r in runs]}")
        # 攻击必须带着候选自己的参数，否则等于换了个对象验证
        assert any("x" in r["request"]["params"] for r in subpage_runs)

    # 子页面漏洞必须被真正复现（CONFIRMED），而不是"证据不足"
    assert CandidateState.CONFIRMED.value in _conclusion_state(
        c, scan_id, VulnType.XSS)


# 检测阶段的探测包与攻击包用的是同一个金丝雀（`wvxss7k`）、同样的参数形态，
# 站点侧光看请求内容分不出哪条是"攻击"。所以测试侧给 `send_attack` 注入一个
# 标记头，让站点能按流量性质分账。
#
# 为什么不把这个头做进产品：真实扫描如果自带"我是攻击流量"的抬头，等于给
# WAF/日志一眼前缀，检测能力反而下降。标记只属于测试。
_ATTACK_HEADER = "x-test-attack"


def _mark_attacks(monkeypatch, gateway):
    """只标记走 `send_attack` 的请求；检测用的 `send` 保持原样。"""
    send_attack = gateway.send_attack

    def wrapped(spec):
        return send_attack(spec.model_copy(
            update={"headers": {**spec.headers, _ATTACK_HEADER: "1"}}))

    monkeypatch.setattr(gateway, "send_attack", wrapped)


def test_subpage_attack_observed_by_server(tmp_path, monkeypatch):
    """服务端视角：攻击流量只落在候选子页面 `/search`，且带的是候选参数。

    与上一条的分工——上一条读平台自己的 `attack_runs.request`，那是编排层
    构造出来的 spec，代码改对了它才对；这一条读站点的请求日志，平台怎么
    记录都绕不过去。D1 的原始症状正是"平台以为打对了、站点根本没收到"，
    两边的证据都要有。
    """
    with _Site() as site:
        c = _container(tmp_path)
        _mark_attacks(monkeypatch, c.gateway)
        reg = _register(c, site.url, {"q": "book"})
        c.pipeline.run_scan(reg.id, "sub1")

        received = site.received
        assert received, "扫描全程站点没有收到任何请求"
        attacks = [r for r in received if _ATTACK_HEADER in r["headers"]]
        assert attacks, (
            f"站点没收到任何攻击流量（检测包不算），共收到 {len(received)} 条请求")

        # 地址唯一：每条攻击请求都必须落在候选的子页面上
        paths = {r["path"] for r in attacks}
        assert paths == {"/search"}, (
            f"攻击请求打到了非候选路径 {sorted(paths)}，明细："
            f"{[(r['path'], sorted(r['params'])) for r in attacks]}")

        # 对象唯一：带候选的 `x`，而不是注册时的 `q`——地址对了参数没对，
        # 等于换了个对象验证
        assert all("x" in r["params"] for r in attacks), (
            f"攻击请求没带候选参数 x：{[sorted(r['params']) for r in attacks]}")
        assert all("q" not in r["params"] for r in attacks), (
            f"攻击请求混进了注册参数 q：{[r['params'] for r in attacks]}")

        # 真带了载荷，而不是空跑一遍
        assert any("wvxss7k" in r["params"]["x"] for r in attacks), (
            f"攻击请求没有携带载荷：{[r['params'] for r in attacks]}")


# ---------------------------------------------------------------- D3

@pytest.mark.parametrize("with_identity_b,expected", [
    (True, CandidateState.CONFIRMED.value),
    (False, CandidateState.SUSPECTED.value),
])
def test_idor_needs_second_identity_to_confirm(tmp_path, with_identity_b, expected):
    with LabServer() as lab:
        c = _container(tmp_path)
        reg = _register(
            c, lab.url, {"id": "1"},
            headers_a={"X-Lab-User": "alice"},
            headers_b={"X-Lab-User": "bob"} if with_identity_b else None,
        )
        scan = c.pipeline.run_scan(reg.id, "sub1")
        states = _conclusion_state(c, scan["scan_id"], VulnType.IDOR)

    assert states == {expected}, f"越权结论应为 {expected}，实际 {states}"
    if expected == CandidateState.SUSPECTED.value:
        # 疑似不可签署：签署意味着"复核后确认真实存在"
        from webvuln.contracts.authz import AuthorizationError
        conclusion = c.conclusions.list(scan["scan_id"])[0]
        with pytest.raises(AuthorizationError):
            c.pipeline.sign_conclusion("admin", conclusion["id"], "复核确认")


def test_idor_with_ownership_check_reports_nothing(tmp_path):
    """`/account` 做了归属校验（alice 读 bob 的对象 → 403），不得报越权。"""
    with LabServer() as lab:
        c = _container(tmp_path)
        reg = _register(
            c, lab.url, {"id": "1"},
            headers_a={"X-Lab-User": "alice"},
            headers_b={"X-Lab-User": "bob"},
        )
        target = c.authorizer.get_target(reg.id)
        base = HttpSpec(url=lab.url + "/account", params={"id": "1"})
        found = IDORDetector().detect(c.gateway, target, base, "scan-x")

    assert found == [], f"有归属校验的端点被报越权：{[c.claim for c in found]}"
