"""OpenAI 兼容协议的模型适配器——平台里唯一对外发起 LLM 调用的实现。

## 为什么要重写（v1.1.2）

v1.1.1 的这个文件只有 16 行：逗号连写 import、分号串行语句、零注释零类型注解，
和同目录其它模块（`runtime_agent.py`、`llm_config.py`）的风格完全断裂。
更实质的问题是它**只有一层笼统的重试**：

- 429（限流）与 401/403（Key 错/无权限）被同等对待——Key 错了也会重试，
  等于把一次配置错误放大成一次可观测的"服务抖动"；
- 重试之间不等待，连环重试会把限流窗口撞得更死；
- `KeyError`/`IndexError`/`JSONDecodeError` 混在网络异常里一起吞掉，
  最终只说"请求失败（KeyError）"，无法判断是模型回了个空结构还是线路断了。

现在的分工：
- **可重试**：408/409/425/429/5xx 与连接层错误（URLError/超时/OSError），指数退避；
- **不可重试**：其余 4xx（鉴权、额度、模型不存在、请求体非法）直接抛出并带上响应片段；
- **结构异常**：200 但响应体不合协议，直接报"响应不合协议"，不再伪装成网络故障。

## 出站目标安全（v1.1.4，安全审计第 3 条）

此前直接用 `urllib.request.urlopen` 请求管理员在页面上填的地址，不经
`EgressGateway`、也不做任何内网判定——填 `http://127.0.0.1:<port>/v1` 就能让
后端替调用方访问内网，与"所有出站 HTTP 必须经出口网关"的架构承诺矛盾。
本模块现在自己做与出口网关同口径的目标校验（`contracts.netpolicy.is_restricted_ip`）：

- 只允许 `https://`，拒绝 URL 内嵌凭证，解析端口合法；
- 每次请求前解析主机名，**任一**解析结果属于内网/回环/链路本地/保留/CGNAT 即拒绝；
- 自建 opener 且**禁止跟随 3xx**（跳转目标同样没经过校验），并关闭环境代理
  （代理会替我们解析域名，让 IP 判定失效）。

## v1.1.5：回执第二轮回执 §4 的四项取值

1. 单次调用超时 30 s（沿用）；
2. 可重试错误按指数退避重试，**最多 3 次尝试（2 次自动重试），等待 2s→4s**；
3. 单次输出上限 **1024 Token**：请求体带 `max_tokens=1024`；响应
   `finish_reason=length` 按"截断 → 不合规输出"直接失败，不重试；
4. 剩余墙钟时间不足 30 秒时**不发起重试**，当场抛 `LLMTimeBudgetError`，
   由编排层中止当前轮并记 INCOMPLETE（保留已执行步骤与中止原因）；
5. 每次模型调用（含失败尝试）记录 `model / attempt / prompt_tokens /
   completion_tokens / latency_ms / cache_hit`，供证据链 `llm_call` 事件使用。
"""
from __future__ import annotations

import json
import socket
import time
import urllib.error
import urllib.request
from typing import Any, Callable
from urllib.parse import urlparse

# 错误类型定义在契约层（缓存与编排层都要据此降级），这里重新导出，
# 让既有的 `from webvuln.agent.openai_llm import LLMProviderError` 继续可用。
from webvuln.contracts.agent import LLMProviderError, LLMTimeBudgetError  # noqa: F401
from webvuln.contracts.netpolicy import is_restricted_ip


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """把 3xx 当作不可重试的失败：跳转目标未经过 Base URL 校验，禁止自动跟随。"""

    def http_error_301(self, req, fp, code, msg, headers):
        raise urllib.error.HTTPError(
            req.full_url, code, "LLM 接口禁止重定向", headers, fp,
        )

    http_error_302 = http_error_303 = http_error_307 = http_error_308 = http_error_301


# 自带 opener：禁止重定向 + 不读 HTTP(S)_PROXY 环境变量（与 RequestsTransport 口径一致）
_OPENER = urllib.request.build_opener(
    urllib.request.ProxyHandler({}), _NoRedirectHandler(),
)


def _open_no_redirect(request: urllib.request.Request, timeout: float):
    """模块级发送入口（测试可替换）；3xx 由 `_NoRedirectHandler` 抛 HTTPError。"""
    return _OPENER.open(request, timeout=timeout)


def _resolve_host(host: str, port: int) -> list[str]:
    """解析主机全部 A/AAAA 记录；解析失败按 OSError 上抛给校验调用方。"""
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return [str(info[4][0]) for info in infos]


def validate_llm_base_url(
    base_url: str,
    resolver: Callable[[str, int], list[str]] | None = None,
) -> None:
    """校验 LLM Base URL 是否允许访问；不合法直接抛 `LLMProviderError`。

    纯校验、不发请求。`resolver` 可注入便于离线单测，默认走真实 DNS。
    """
    parsed = urlparse((base_url or "").strip())
    if parsed.scheme != "https":
        raise LLMProviderError("LLM Base URL 必须使用 https://（拒绝明文 http 直连）")
    if not parsed.hostname:
        raise LLMProviderError("LLM Base URL 缺少主机名")
    if parsed.username or parsed.password:
        raise LLMProviderError("LLM Base URL 不允许内嵌用户名/密码")
    try:
        port = parsed.port or 443
    except ValueError as exc:
        raise LLMProviderError("LLM Base URL 端口非法") from exc
    resolve = resolver or _resolve_host
    try:
        addresses = resolve(parsed.hostname, port)
    except OSError as exc:
        raise LLMProviderError(f"无法解析 LLM Base URL 主机：{parsed.hostname}") from exc
    if not addresses:
        raise LLMProviderError(f"无法解析 LLM Base URL 主机：{parsed.hostname}")
    for ip in addresses:
        if is_restricted_ip(ip):
            # 不回显被解析到的具体内网 IP 给调用方？管理员页面可读，便于排查配置
            raise LLMProviderError(
                f"LLM Base URL 指向内网/保留地址（已拦截）：{parsed.hostname} -> {ip}"
            )


# 值得重试的 HTTP 状态：限流与瞬时限流/网关类，其余 4xx 重试只会浪费时间
_RETRYABLE_STATUS = frozenset({408, 409, 425, 429, 500, 502, 503, 504})

# 响应片段上限：错误信息要能定位问题，但不能把整个响应体灌进日志或前端
_ERROR_BODY_LIMIT = 200


def _error_body(exc: urllib.error.HTTPError) -> str:
    """从 HTTPError 里取出响应片段（失败则退回状态描述）。"""
    try:
        raw = exc.read().decode("utf-8", errors="replace")
    except (OSError, ValueError):
        return exc.reason if isinstance(exc.reason, str) else ""
    return raw[:_ERROR_BODY_LIMIT]


def _extract_completion(raw: str) -> tuple[str, dict[str, int | None], str]:
    """解析 `/chat/completions` 响应，返回 (正文, usage, finish_reason)。

    结构不合协议时抛 `LLMProviderError`；`finish_reason == "length"` 是
    输出达到 `max_tokens` 上限被截断，按回执 §4 判为不合规输出（直接失败）。
    """
    try:
        payload: Any = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise LLMProviderError(
            f"LLM 响应不是合法 JSON：{raw[:_ERROR_BODY_LIMIT]}"
        ) from exc
    try:
        choice = payload["choices"][0]
        content = choice["message"]["content"]
    except (KeyError, IndexError, TypeError) as exc:
        # 常见于把错误响应当成成功响应（如代理返回 200 + {"error": ...}）
        raise LLMProviderError(
            f"LLM 响应缺少 choices[0].message.content：{raw[:_ERROR_BODY_LIMIT]}"
        ) from exc
    if not isinstance(content, str):
        raise LLMProviderError(
            f"LLM 正文不是字符串：{type(content).__name__}"
        )
    finish_reason = choice.get("finish_reason") if isinstance(choice, dict) else None
    if finish_reason == "length":
        raise LLMProviderError(
            "LLM 输出达到 max_tokens 上限被截断（finish_reason=length），"
            "按约定判为不合规输出"
        )
    usage_raw = payload.get("usage") if isinstance(payload, dict) else None
    usage: dict[str, int | None] = {
        "prompt_tokens": None,
        "completion_tokens": None,
    }
    if isinstance(usage_raw, dict):
        for key in ("prompt_tokens", "completion_tokens"):
            value = usage_raw.get(key)
            if isinstance(value, int) and not isinstance(value, bool):
                usage[key] = value
    return content, usage, str(finish_reason or "")


def _extract_content(raw: str) -> str:
    """兼容旧调用方：只取正文（结构不对时给出可定位的错误）。"""
    content, _usage, _finish = _extract_completion(raw)
    return content


class OpenAICompatibleLLM:
    """按 OpenAI 兼容协议调用 `/chat/completions`。

    参数顺序与 v1.1.1 保持一致（既有装配点按位置传参），新增的重试控制参数
    均为仅关键字参数，避免影响既有调用方。
    """

    def __init__(
        self,
        base_url: str,
        api_key: str,
        model: str,
        timeout_seconds: int = 30,
        max_retries: int = 2,
        *,
        backoff_seconds: float = 2.0,
        max_tokens: int = 1024,
        min_retry_remaining_seconds: float = 30.0,
        sleeper: Callable[[float], None] = time.sleep,
        resolver: Callable[[str, int], list[str]] | None = None,
    ) -> None:
        if not api_key:
            raise LLMProviderError("未配置 LLM API Key")
        self.base_url = (base_url or "").rstrip("/")
        if not self.base_url:
            raise LLMProviderError("未配置 LLM Base URL")
        self.api_key = api_key
        self.model = model
        self.timeout = timeout_seconds
        self.max_retries = max(0, int(max_retries))
        self.backoff_seconds = max(0.0, float(backoff_seconds))
        self.max_tokens = max(1, int(max_tokens))
        self.min_retry_remaining_seconds = max(0.0, float(min_retry_remaining_seconds))
        # 注入 sleep 是为了让"重试几次、退避多久"可被测试断言，而不是真的等
        self._sleep = sleeper
        # 注入 DNS 解析器是为了离线测试内网判定，默认使用真实 getaddrinfo
        self._resolver = resolver
        # 调用留痕：每次尝试一条（成功/失败都记），由上层 drain 后写 llm_call 证据
        self.call_log: list[dict] = []

    def _build_request(self, prompt: str) -> urllib.request.Request:
        body = json.dumps(
            {
                "model": self.model,
                "messages": [{"role": "user", "content": prompt}],
                "temperature": 0,
                "max_tokens": self.max_tokens,
            }
        ).encode("utf-8")
        return urllib.request.Request(
            self.base_url + "/chat/completions",
            data=body,
            headers={
                "Content-Type": "application/json",
                "Authorization": "Bearer " + self.api_key,
            },
            method="POST",
        )

    def _finish_record(self, record: dict, started: float, status: str,
                       usage: dict[str, int | None] | None) -> None:
        record["latency_ms"] = round((time.perf_counter() - started) * 1000, 1)
        record["status"] = status
        if usage:
            record["prompt_tokens"] = usage.get("prompt_tokens")
            record["completion_tokens"] = usage.get("completion_tokens")
        self.call_log.append(record)

    def drain_calls(self) -> list[dict]:
        """取出并清空本次适配器累计的调用留痕（供证据链写 `llm_call`）。"""
        records, self.call_log = self.call_log, []
        return records

    def complete(self, prompt: str) -> str:
        """把 prompt 发给模型并返回正文（无墙钟截止约束）。"""
        return self.complete_with_deadline(prompt, None)

    def complete_with_deadline(
        self, prompt: str, deadline: float | None = None,
    ) -> str:
        """带剩余墙钟约束的调用：`deadline` 为 `time.monotonic()` 截止时刻。

        剩余不足 `min_retry_remaining_seconds`（默认 30s）时不再发起重试，
        当场抛 `LLMTimeBudgetError`；单次请求的 socket 超时也不超过剩余时间。
        """
        if deadline is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise LLMTimeBudgetError(
                    "剩余墙钟时间已耗尽，中止当前轮并记未完成", remaining,
                )
        # 每次请求前重新解析并校验：Base URL 可被管理员随时修改，且 DNS 可变
        validate_llm_base_url(self.base_url, self._resolver)
        request = self._build_request(prompt)
        last_error: BaseException | None = None

        for attempt in range(self.max_retries + 1):
            remaining: float | None = None
            if deadline is not None:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise LLMTimeBudgetError(
                        "剩余墙钟时间已耗尽，中止当前轮并记未完成", remaining,
                    )
                if attempt > 0 and remaining < self.min_retry_remaining_seconds:
                    raise LLMTimeBudgetError(
                        f"剩余时间仅 {remaining:.1f}s（不足 "
                        f"{self.min_retry_remaining_seconds:.0f}s），不发起重试，"
                        "中止当前轮并记未完成",
                        remaining,
                    )
            timeout = (float(self.timeout) if remaining is None
                       else max(0.05, min(float(self.timeout), remaining)))
            record: dict = {
                "model": self.model,
                "attempt": attempt + 1,
                "prompt_tokens": None,
                "completion_tokens": None,
                "latency_ms": 0.0,
                "cache_hit": False,
            }
            started = time.perf_counter()
            try:
                with _open_no_redirect(request, timeout) as response:
                    raw = response.read().decode("utf-8", errors="replace")
                content, usage, _finish = _extract_completion(raw)
                self._finish_record(record, started, "ok", usage)
                return content
            except urllib.error.HTTPError as exc:
                detail = _error_body(exc)
                self._finish_record(record, started, f"http_{exc.code}", None)
                if exc.code not in _RETRYABLE_STATUS:
                    # 鉴权 / 额度 / 模型名错误：重试十次也是同样的答案
                    raise LLMProviderError(
                        f"LLM 拒绝请求（HTTP {exc.code}）：{detail}"
                    ) from exc
                last_error = exc
            except (urllib.error.URLError, TimeoutError, OSError) as exc:
                self._finish_record(record, started, "network_error", None)
                last_error = exc
            except LLMProviderError:
                # 响应不合协议 / 被截断：重试无意义，失败调用已留痕
                self._finish_record(record, started, "invalid_output", None)
                raise

            if attempt < self.max_retries:
                if deadline is not None:
                    remaining = deadline - time.monotonic()
                    if remaining < self.min_retry_remaining_seconds:
                        raise LLMTimeBudgetError(
                            f"剩余时间仅 {remaining:.1f}s（不足 "
                            f"{self.min_retry_remaining_seconds:.0f}s），"
                            "不发起重试，中止当前轮并记未完成",
                            remaining,
                        )
                self._sleep(self.backoff_seconds * (2 ** attempt))

        raise LLMProviderError(
            f"LLM 请求失败（重试 {self.max_retries} 次后仍不可用）："
            f"{type(last_error).__name__}"
        ) from last_error
