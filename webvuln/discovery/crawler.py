"""scope 内真爬虫（v1.1.0）：从种子页爬链接与表单，提取可注入参数。

## 设计边界

- **只发现，不判定**：本模块不 import 任何检测器/攻击函数，产出的是
  `DiscoveredEndpoint` 列表，交给 DetectorEngine 消费。
- **不另开网络出口**：所有请求走 `gateway.send()`（probe 通道）。scope、
  SSRF、授权过期、请求预算由唯一出口统一强制，爬虫不复制这些规则。
  超范围或未授权的链接会被出口拒绝，本模块直接跳过该端点而不是中断整次发现。
- **有界**：页数与深度双上限来自 Settings，防止爬虫把扫描拖死。
- **单页失败不影响全局**：任何一页解析/请求异常都记录后跳过。
  **例外**：`BudgetExceeded` 必须上抛（v1.1.6）——它表示"该样本的请求预算已用完"，
  不是"这一页打不开"；继续爬只会让扫描带着超限状态往下跑。

## 提取什么

- `<a href="...">` 的查询串参数（`source=link`）；
- `<form action method>` 的 `<input name>` / `<textarea name>` / `<select name>`
  字段（`source=form`）；
- 同源 + scope 内的路径才跟；`javascript:` / `mailto:` / `#anchor` 跳过。

表单字段按 GET 语义放进 `params`（攻击函数只构造 HttpSpec，不支持真实
表单提交时，参数仍能被注入探测覆盖；method 原样记录供审计）。
"""
from __future__ import annotations

from html.parser import HTMLParser
from typing import TYPE_CHECKING
from urllib.parse import parse_qsl, urljoin, urlparse

from webvuln.config import Settings
from webvuln.contracts.budget import BudgetExceeded
from webvuln.contracts.discovery import DiscoveredEndpoint, DiscoveryContract

if TYPE_CHECKING:
    from webvuln.authz.egress import EgressGateway
    from webvuln.models.schemas import TargetRegistration


class _LinkFormParser(HTMLParser):
    """只抽链接与表单字段，不构建 DOM、不执行任何脚本。"""

    def __init__(self, page_url: str):
        super().__init__(convert_charrefs=True)
        self.page_url = page_url
        self.links: list[str] = []
        self.forms: list[tuple[str, str, list[str]]] = []
        self._form_action: str | None = None
        self._form_method = "GET"
        self._form_fields: list[str] = []

    def handle_starttag(self, tag: str, attrs) -> None:
        attrs = dict(attrs)
        tag = tag.lower()
        if tag == "a" and attrs.get("href"):
            self.links.append(attrs["href"])
        elif tag == "form":
            self._form_action = attrs.get("action") or self.page_url
            self._form_method = (attrs.get("method") or "GET").upper()
            self._form_fields = []
        elif tag in ("input", "textarea", "select") and self._form_action is not None:
            name = attrs.get("name")
            if name and name not in self._form_fields:
                self._form_fields.append(name)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "form" and self._form_action is not None:
            self.forms.append((self._form_action, self._form_method,
                               list(self._form_fields)))
            self._form_action = None
            self._form_fields = []


class ScopeCrawler(DiscoveryContract):
    """有界、同域、scope 内的宽度优先爬虫。"""

    def __init__(self, settings: Settings, gateway: "EgressGateway"):
        self.settings = settings
        self.gateway = gateway

    def discover(self, target: "TargetRegistration") -> list[DiscoveredEndpoint]:
        gateway = self.gateway
        seed_url = target.url
        seed_params = dict(target.base_params)

        endpoints: list[DiscoveredEndpoint] = [
            DiscoveredEndpoint(url=seed_url, params=seed_params,
                               source="seed", depth=0)
        ]
        seen_pages: set[str] = {self._page_key(seed_url)}
        seen_endpoints: set[tuple] = {
            self._endpoint_key(seed_url, seed_params)
        }
        queue: list[tuple[str, int]] = [(seed_url, 0)]
        max_pages = max(1, int(self.settings.discovery_max_pages))
        max_depth = max(0, int(self.settings.discovery_max_depth))
        visited_pages = 0

        while queue and visited_pages < max_pages:
            page_url, depth = queue.pop(0)
            try:
                resp = gateway.send(self._spec(page_url))
            except BudgetExceeded:
                # v1.1.6：发现阶段同样计入每样本请求上限。超限不是"某页打不开"，
                # 而是"这个样本不能继续跑了"——必须向上冒，由编排层停样本并留痕；
                # 若在这里 continue，扫描会带着已超限的预算继续往下跑。
                raise
            except Exception:
                continue        # 出口拒绝/网络错误：跳过，不影响其余页面
            visited_pages += 1
            if depth >= max_depth:
                continue        # 已达深度上限：本页仍算已访问，但不再展开

            body = getattr(resp, "body", "") or ""
            if not body:
                continue
            parser = _LinkFormParser(page_url)
            try:
                parser.feed(body)
            except Exception:
                continue

            for href in parser.links:
                full = self._resolve(page_url, href, seed_url)
                if full is None:
                    continue
                page_key = self._page_key(full)
                if page_key in seen_pages:
                    continue
                seen_pages.add(page_key)
                queue.append((full, depth + 1))
                url, params = self._split(full)
                key = self._endpoint_key(url, params)
                if key not in seen_endpoints:
                    seen_endpoints.add(key)
                    endpoints.append(DiscoveredEndpoint(
                        url=url, params=params, source="link", depth=depth + 1))

            for action, method, fields in parser.forms:
                full = self._resolve(page_url, action, seed_url)
                if full is None:
                    continue
                url, base_params = self._split(full)
                params = {**base_params, **{f: "" for f in fields}}
                key = self._endpoint_key(url, params)
                if key in seen_endpoints:
                    continue
                seen_endpoints.add(key)
                endpoints.append(DiscoveredEndpoint(
                    url=url, params=params, source="form", depth=depth + 1,
                    form_method=method))

        return endpoints

    # ------------------------------------------------------------------ 内部
    def _spec(self, url: str):
        from webvuln.models.schemas import HttpSpec
        return HttpSpec(url=url)

    @staticmethod
    def _page_key(url: str) -> str:
        p = urlparse(url)
        return f"{p.scheme}://{p.netloc}{p.path}"

    @staticmethod
    def _endpoint_key(url: str, params: dict) -> tuple:
        return (ScopeCrawler._page_key(url), tuple(sorted(params.keys())))

    @staticmethod
    def _split(url: str) -> tuple[str, dict[str, str]]:
        p = urlparse(url)
        params = {k: v for k, v in parse_qsl(p.query, keep_blank_values=True)}
        base = f"{p.scheme}://{p.netloc}{p.path}" if p.path else f"{p.scheme}://{p.netloc}/"
        return base, params

    def _resolve(self, page_url: str, href: str, seed_url: str) -> str | None:
        href = (href or "").strip()
        if not href or href.startswith(("#", "javascript:", "mailto:", "data:")):
            return None
        try:
            full = urljoin(page_url, href)
        except Exception:
            return None
        p = urlparse(full)
        if p.scheme not in ("http", "https") or not p.netloc:
            return None
        if self.settings.discovery_same_origin_only:
            seed = urlparse(seed_url)
            if (p.scheme, p.netloc) != (seed.scheme, seed.netloc):
                return None
        # 必须在原始 href 上查 ".."：urljoin 会先把 "/admin/../../etc/passwd"
        # 归一化成 "/etc/passwd"，此时归一化后的 path 已经看不出穿越意图，
        # 而 scope="/" 的出口也不会拒绝它。这类链接是遍历探测而非站点内容。
        if ".." in href.split("/") or "%2e%2e" in href.lower():
            return None
        return full
