"""真实 HTTP 传输：唯一真正"碰网络"的实现，仅由出口层调用。

放在 infrastructure 层而不是 container 里，是为了让"装配"与"适配器实现"分开：
`bootstrap` 决定用哪个传输，适配器自己只管发请求。

v1.0.1：新增 `send_pinned()` 关闭 SSRF 的 TOCTOU 窗口。

原问题：出口层先 `getaddrinfo` 判一次 IP（公网？私网？），随后 requests 自己
再解析一次。两次之间 DNS 可以换答案——校验时返回公网 IP 放行，真正建连时
返回 127.0.0.1，内网就被打通了。这类攻击叫 DNS rebinding。

修法：把 `socket.getaddrinfo` 在本次发送期间临时钉死到已校验的 IP 上。
之所以不用"把 URL 换成 IP + 补 Host 头"的写法，是因为那样会破坏 HTTPS 的
SNI 与证书校验（证书是签给域名的，不是签给 IP 的），只能靠关掉 verify 来绕过，
等于用一个更大的洞换一个更小的洞。

代价：钉住期间要独占 `_PIN_LOCK`，即网络发送被串行化。在 `max_concurrency=2`
的预算下可以接受——正确性优先于吞吐。

**同时关闭环境代理**（`trust_env=False`）。这一条是同一个洞的另一半：如果
`HTTP_PROXY` 生效，客户端连的是代理，由代理去解析目标域名，出口层在本机做的
IP 校验就完全失效了（实测：`pinned_dns` 钉到 127.0.0.1，请求仍然被代理转发到
远端并返回 502）。扫描器要"自己决定连哪个 IP"，就不能把解析权交给代理。

**不跟随重定向**（`allow_redirects=False`，v1.1.4）。requests 默认会自动跟随
3xx：出口层只校验并钉住了首个 URL 的 host 与 IP，302 的 `Location` 指向
`http://127.0.0.1:<内网端口>` 时传输层会直接跟过去，`allow_private`、路径范围、
DNS 钉 IP 三套防护同时失效。现在 3xx 原样作为 `ResponseSnapshot` 返回给调用方
（开放重定向检测本来就需要读 `Location` 头），由调用方决定是否把新地址重新
送进出口层校验——绝不在传输层替调用方"再发一次"。
"""
from __future__ import annotations

import contextlib
import socket
import threading

import requests

from webvuln.contracts.transport import Transport, TransportError
from webvuln.models.schemas import HttpSpec, ResponseSnapshot

MAX_BODY_CHARS = 20000   # 证据体量上限：只留可判定的片段，不存整页

_PIN_LOCK = threading.Lock()


@contextlib.contextmanager
def pinned_dns(host: str, ip: str):
    """在上下文内把 `host` 的解析结果强制为 `ip`，其余域名解析不受影响。"""
    original = socket.getaddrinfo

    def _pinned(h, port, family=0, type=0, proto=0, flags=0):
        name = h.decode() if isinstance(h, bytes) else h
        if name and name.lower() == host.lower():
            return original(ip, port, family, type, proto, flags)
        return original(h, port, family, type, proto, flags)

    with _PIN_LOCK:
        socket.getaddrinfo = _pinned
        try:
            yield
        finally:
            socket.getaddrinfo = original


class RequestsTransport(Transport):
    def __init__(self, timeout: int = 10, trust_env: bool = False):
        self.timeout = timeout
        # 默认不读 HTTP_PROXY/HTTPS_PROXY：代理会替我们解析域名，绕过 SSRF 校验
        self.trust_env = trust_env

    def _session(self) -> requests.Session:
        session = requests.Session()
        session.trust_env = self.trust_env
        if not self.trust_env:
            session.proxies = {}
        return session

    def send(self, spec: HttpSpec) -> ResponseSnapshot:
        # 每次新建 Session：连接池复用会跳过 DNS，让"钉 IP"失去意义
        with self._session() as session:
            try:
                response = session.request(
                    spec.method, spec.url, headers=spec.headers, params=spec.params,
                    data=spec.data, timeout=self.timeout,
                    allow_redirects=False,   # 3xx 不许自动跟：跳转目标未经过出口层校验
                )
            except requests.RequestException as exc:
                # 把 requests 的异常翻译成契约层的 `TransportError`：
                # 检测器不许 import requests（ADR-0002 单出口），它只能认契约层的
                # 失败类型；不翻译的话 `except PROBE_FAILURES` 一个都接不住，
                # 检测器要么漏兜、要么又退回 `except Exception`。
                raise TransportError(
                    f"{spec.method} {spec.url} 发送失败：{type(exc).__name__}"
                ) from exc
            return self._snapshot(response)

    def send_pinned(self, spec: HttpSpec, resolved_ip: str) -> ResponseSnapshot:
        from urllib.parse import urlparse

        host = urlparse(spec.url).hostname or ""
        if not host or resolved_ip in (host, ""):
            return self.send(spec)
        with pinned_dns(host, resolved_ip):
            return self.send(spec)

    @staticmethod
    def _snapshot(response) -> ResponseSnapshot:
        return ResponseSnapshot(
            status_code=response.status_code,
            headers=dict(response.headers),
            body=response.text[:MAX_BODY_CHARS],
            elapsed_ms=int(response.elapsed.total_seconds() * 1000),
        )
