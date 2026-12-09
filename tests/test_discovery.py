"""站点发现层测试：只验证"找到哪些端点/参数"，不牵扯检测器。

重点：
- 同域、scope、深度/页数上限；
- 表单字段与链接查询串都要提取；
- 所有请求走 gateway.send()（这里用 transport 记账断言）；
- 单页异常不中断整体发现。
"""
from __future__ import annotations

from urllib.parse import urlparse

from webvuln.config import Settings
from webvuln.container import Container
from webvuln.discovery.crawler import ScopeCrawler
from webvuln.models.schemas import ResponseSnapshot, Role


class _CrawlTransport:
    def __init__(self):
        self.requests = []

    def send(self, spec) -> ResponseSnapshot:
        self.requests.append(spec)
        path = urlparse(spec.url).path.rstrip("/") or "/home"
        if path in ("/", "/home"):
            body = (
                "<html><body>"
                '<a href="/search?keyword=book&lang=zh">search</a>'
                '<a href="/detail?id=7">detail</a>'
                '<a href="https://evil.example/phish">external</a>'
                '<a href="/admin/../../etc/passwd">traversal</a>'
                '<form action="/login" method="POST">'
                '<input name="user"><input name="passwd"><input name="csrf">'
                '</form></body></html>'
            )
            return ResponseSnapshot(status_code=200, body=body)
        return ResponseSnapshot(status_code=200, body="<html><p>leaf</p></html>")


def _target(tmp_path, **over):
    settings = Settings(db_path=str(tmp_path / "app.db"),
                        evidence_dir=str(tmp_path / "evidence"),
                        jwt_secret="t", **over)
    c = Container(settings)
    t = _CrawlTransport()
    c.gateway.transport = t
    c.users.create("admin", "admin123", Role.ADMIN)
    c.users.create("sub", "subpass1", Role.SUBMITTER)
    reg = c.authorizer.submit_target(
        "sub", "http://crawl.example.com", ["/"], {"q": "seed"}, "爬取测试")
    c.authorizer.approve_target("admin", reg.id, "ok")
    return c, c.authorizer.get_target(reg.id), t


def test_crawler_extracts_links_and_form_fields(tmp_path):
    c, target, t = _target(tmp_path)
    crawler = ScopeCrawler(c.settings, c.gateway)
    endpoints = crawler.discover(target)

    by_url = {e.url: e for e in endpoints}
    assert by_url["http://crawl.example.com"].params == {"q": "seed"}
    assert by_url["http://crawl.example.com/search"].params == {
        "keyword": "book", "lang": "zh"}
    assert by_url["http://crawl.example.com/detail"].params == {"id": "7"}
    assert by_url["http://crawl.example.com/login"].params == {
        "user": "", "passwd": "", "csrf": ""}
    assert by_url["http://crawl.example.com/login"].source == "form"
    assert all(req.context == "probe" for req in t.requests)


def test_crawler_stays_in_same_origin_and_skips_traversal(tmp_path):
    c, target, _ = _target(tmp_path)
    crawler = ScopeCrawler(c.settings, c.gateway)
    endpoints = crawler.discover(target)
    urls = [e.url for e in endpoints]
    assert not any("evil.example" in u for u in urls)
    assert not any("etc" in u for u in urls)


def test_crawler_respects_page_and_depth_limits(tmp_path):
    c, target, t = _target(tmp_path, discovery_max_pages=2, discovery_max_depth=1)
    crawler = ScopeCrawler(c.settings, c.gateway)
    endpoints = crawler.discover(target)
    assert len(t.requests) <= 2
    assert all(e.depth <= 1 for e in endpoints)


def test_null_discoverer_returns_seed_only(tmp_path):
    from webvuln.discovery.null import NullDiscoverer
    c, target, t = _target(tmp_path)
    endpoints = NullDiscoverer().discover(target)
    assert len(endpoints) == 1
    assert endpoints[0].params == {"q": "seed"}
    assert t.requests == []      # 空发现器不发任何请求
