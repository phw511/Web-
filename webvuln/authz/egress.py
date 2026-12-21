"""EgressGateway：平台唯一网络出口（计划书修订要点 1）。

所有出站 HTTP 必须经此类：未注册目标、授权过期、超范围路径、
内网/保留地址（SSRF 防护）在未发包前即抛 EgressDenied。
检测器与攻击函数只构造 HttpSpec，无 requests/socket 访问权。

v0.2.0：攻击流量走 `send_attack()` —— 打 context=attack 标记，并在**发包前**
按目标向预算记账（计划书第 9 章"攻击请求 ≤50 条"强制点在唯一出口）。

v1.0.1 修两个绕过：
1. **路径范围用字符串前缀判断**，`/api/../admin` 以 `/api/` 开头就放行了。
   现在先反复百分号解码、再按段拒绝 `..`，然后才比对。
2. **TOCTOU**：校验时解析一次 IP，发包时再解析一次。现在解析结果一路带到
   `Transport.send_pinned()`，让"校验的 IP"就是"建连的 IP"。
"""
from __future__ import annotations

import ipaddress
import json as _json
import socket
from urllib.parse import unquote, urlparse

from webvuln.contracts.authz import EgressDenied
from webvuln.contracts.budget import BudgetGuardContract
from webvuln.contracts.netpolicy import is_restricted_ip
from webvuln.contracts.transport import Transport
from webvuln.db.database import Database
from webvuln.models.schemas import HttpSpec, ResponseSnapshot


def _resolve_ip(host: str) -> str:
    """主机名 → IP。已是 IP 字面量则原样返回，否则走真实 DNS 解析。

    这里的 `except ValueError` **不是吞错**，而是"是不是 IP 字面量"的类型判断：
    `ipaddress.ip_address()` 只在这一种情况下抛 ValueError。真正的解析失败
    由下面的 `getaddrinfo` 转成 `EgressDenied`——出口拒绝发包的原因必须可读，
    不能让"域名解析不了"表现成"目标不可达"。
    """
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        # 非 IP 字面量：继续下面的 DNS 解析分支
        pass
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror as e:
        raise EgressDenied(f"无法解析目标主机: {host}") from e
    return infos[0][4][0]


def _decode_path(raw: str, rounds: int = 3) -> str:
    """反复百分号解码直到稳定。

    只解一次会漏掉双重编码：`%252e%252e` 解一次得到 `%2e%2e`，看着无害，
    但服务端还会再解一次变成 `..`。解到不动点再判断才安全。
    """
    for _ in range(rounds):
        nxt = unquote(raw)
        if nxt == raw:
            break
        raw = nxt
    return raw


def normalize_scope_path(path: str) -> str:
    """把请求路径规整成可比对形式；含 `..` 段直接判越权。

    正常客户端不会在 URL 里写 `..`，出现即视为越权尝试，不去猜它的本意。
    """
    decoded = _decode_path(path or "/")
    segments = [s for s in decoded.split("/") if s not in ("", ".")]
    if ".." in segments:
        raise EgressDenied(f"请求路径含越权段 '..'：{path}")
    return "/" + "/".join(segments)


def _in_scope(path: str, scope: list[str]) -> bool:
    for entry in scope:
        if entry == "/":
            return True
        base = entry.rstrip("/")
        if path == base or path.startswith(base + "/"):
            return True
    return False


class EgressGateway:
    def __init__(self, db: Database, transport: Transport,
                 budget: BudgetGuardContract | None = None):
        self.db = db
        self.transport = transport
        self.budget = budget

    @staticmethod
    def _identity_headers(row: dict, identity: str) -> dict[str, str]:
        """从目标行取某身份的请求头（v1.1.1 / D3）。

        凭证由**出口**注入而不是让各处往 HttpSpec 里塞，理由有两个：
        1. 检测器/攻击函数不必知道"这个站怎么登录"；
        2. HttpSpec 会被写进证据链与攻击记录，凭证不该出现在那里。
        `spec.headers` 里显式给出的同名键优先（调用方要覆盖时不静默改写）。
        """
        raw = row.get(f"auth_headers_{identity}") or "{}"
        try:
            stored = _json.loads(raw) if isinstance(raw, str) else dict(raw)
        except (TypeError, ValueError):
            return {}
        if not isinstance(stored, dict):
            return {}
        return {str(k): str(v) for k, v in stored.items()}

    def _with_identity(self, spec: HttpSpec, row: dict,
                       identity: str) -> HttpSpec:
        headers = self._identity_headers(row, identity)
        if not headers:
            return spec
        return spec.model_copy(update={"headers": {**headers, **spec.headers}})

    @staticmethod
    def origin_of(url: str) -> str:
        p = urlparse(url)
        if not p.scheme or not p.hostname:
            raise EgressDenied(f"非法 URL: {url}")
        port = f":{p.port}" if p.port else ""
        return f"{p.scheme}://{p.hostname}{port}"

    def check(self, spec: HttpSpec) -> dict:
        """放行前置校验：通过则返回 targets 行；否则抛 EgressDenied（未发包）。"""
        row, _ip = self.check_and_resolve(spec)
        return row

    def check_and_resolve(self, spec: HttpSpec) -> tuple[dict, str]:
        """校验并返回 `(targets 行, 已校验 IP)`。

        调用方必须用返回的 IP 发包（`transport.send_pinned`），否则校验白做。
        """
        origin = self.origin_of(spec.url)
        row = self.db.one("SELECT * FROM targets WHERE url = ?", (origin,))
        if row is None:
            raise EgressDenied(f"目标未注册: {origin}")
        if row["status"] != "approved":
            raise EgressDenied(f"目标未获批: {origin} (status={row['status']})")
        from webvuln.models.schemas import now_iso  # 局部导入避免循环

        if row["expires_at"] and row["expires_at"] < now_iso():
            raise EgressDenied(f"目标授权已过期: {origin}")

        parsed = urlparse(spec.url)
        path = normalize_scope_path(parsed.path or "/")
        scope = [normalize_scope_path(s) for s in _json.loads(row["scope"])]
        if not _in_scope(path, scope):
            raise EgressDenied(f"请求路径超出授权范围: {path} not in {scope}")

        # v1.1.8：清单导入的目标按"白名单等值"放行，而不是目录前缀。
        # 对方书面授权只覆盖已登记接口与已登记探测路径（如 /.env），
        # 而 `_in_scope` 是前缀语义——`/ping` 会把 `/ping/.env` 一并放进来，
        # 那属于越界。这里对这类目标收紧成"只允许清单里出现过的路径"。
        catalog = self.db.one(
            "SELECT samples, registered_probes FROM catalog_imports WHERE target_id = ?",
            (row["id"],))
        if catalog:
            try:
                listed = {normalize_scope_path(s.get("path", "/"))
                          for s in _json.loads(catalog["samples"] or "[]")}
                probes = {normalize_scope_path(p)
                          for p in _json.loads(catalog["registered_probes"] or "[]")}
            except (TypeError, ValueError):
                listed, probes = set(), set()
            if listed and path not in listed | probes:
                raise EgressDenied(
                    f"路径不在公开清单的登记范围内: {path}"
                    f"（登记接口 {len(listed)} 条 + 登记探测 {len(probes)} 条）"
                )

        ip = _resolve_ip(parsed.hostname or "")
        if is_restricted_ip(ip) and not row["allow_private"]:
            raise EgressDenied(
                f"SSRF 防护：内网/保留地址被拦截: {ip}"
                "（本地靶场请在注册时声明 allow_private 并经双人审批）"
            )
        return row, ip

    def _deliver(self, spec: HttpSpec, ip: str) -> ResponseSnapshot:
        """用已校验的 IP 发包。

        真实传输（`RequestsTransport`）必须覆写 `send_pinned`；不碰网络的测试替身
        只实现 `send`，这里退化为直接调用——它们没有连接、也就没有 TOCTOU。
        """
        pinned = getattr(self.transport, "send_pinned", None)
        if callable(pinned):
            return pinned(spec, ip)
        return self.transport.send(spec)

    def send(self, spec: HttpSpec, identity: str = "a") -> ResponseSnapshot:
        """检测类出站请求（context=probe）。未授权目标零发包。

        v1.1.5（v3.0 §4.1）：发现/检测阶段的探测请求同样计入每样本 50 次上限，
        先授权校验、再预算记账、最后发包——被授权拦下的请求不消耗预算，
        被预算拦下的请求一条都不发出。扫描归属由上下文 `current_scan_id` 决定。
        `identity` 选择注入哪套凭证：默认 A，IDOR 的双身份对照用 B。
        """
        row, ip = self.check_and_resolve(spec)
        if self.budget is not None:
            self.budget.charge_request(self.origin_of(spec.url))
        return self._deliver(self._with_identity(spec, row, identity), ip)

    def send_as_b(self, spec: HttpSpec) -> ResponseSnapshot:
        """以身份 B 发包（IDOR 对照）。目标未配置 B 时与 send 相同。"""
        return self.send(spec, identity="b")

    def identity_configured(self, url: str, identity: str = "b") -> bool:
        """目标是否注册了该身份的凭证。

        IDOR 的确认必须依赖"身份 B 真的存在"：如果 B 没配置，`send_as_b`
        发出去的就是匿名请求，拿它和匿名请求比"内容一致"会得出必然为真的
        结论——那是个假阳性制造机。宁可让调用方退回"疑似"。
        """
        try:
            origin = self.origin_of(url)
        except EgressDenied:
            return False
        row = self.db.one("SELECT * FROM targets WHERE url = ?", (origin,))
        return bool(row) and bool(self._identity_headers(row, identity))

    def send_attack(self, spec: HttpSpec,
                    identity: str = "a") -> ResponseSnapshot:
        """模拟攻击出站请求（context=attack）。

        顺序刻意如此：先做授权校验，再做预算记账，最后发包——
        被授权拦下的请求不应消耗攻击预算，被预算拦下的请求一条都不许发出。
        返回的是带标记的副本，调用方原始 spec 不被修改。
        """
        marked = spec.model_copy(update={"context": "attack"})
        row, ip = self.check_and_resolve(marked)
        if self.budget is not None:
            self.budget.charge_request(self.origin_of(marked.url))
        return self._deliver(self._with_identity(marked, row, identity), ip)

    def send_attack_as_b(self, spec: HttpSpec) -> ResponseSnapshot:
        """以身份 B 发起对照攻击请求（IDOR 确认用）。预算同样记账。"""
        return self.send_attack(spec, identity="b")
