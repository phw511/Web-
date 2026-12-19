"""LLM 适配器的失败分流与退避（健康项 3.1 的回归钉）。

v1.1.1 那版只有一层 `except (...)` 笼统重试：Key 错了照样重试、重试之间不等待、
结构异常被说成网络故障。这里把三条口径钉住：

1. 4xx（除 408/409/425/429）不可重试——配置错误重试只是浪费时间和额度；
2. 429/5xx 可重试，且退避是指数增长的；
3. 200 但响应不合协议，报"响应不合协议"，不再伪装成网络错误。

`max_retries` 的语义沿用 v1.1.1：它是**额外**重试次数，总请求数 = max_retries + 1。
"""
from __future__ import annotations

import io
import json
import urllib.error

import pytest

from webvuln.agent.openai_llm import (
    LLMProviderError,
    OpenAICompatibleLLM,
    _extract_content,
)


def _llm(**kwargs) -> OpenAICompatibleLLM:
    slept: list[float] = []
    kwargs.setdefault("max_retries", 1)
    return OpenAICompatibleLLM(
        "https://api.deepseek.com/v1", "sk-test", "deepseek-chat",
        sleeper=slept.append, **kwargs,
    )


class _Response:
    """`urlopen` 返回值的上下文管理器替身。"""

    def __init__(self, body: str):
        self._body = body.encode("utf-8")

    def read(self) -> bytes:
        return self._body

    def __enter__(self) -> "_Response":
        return self

    def __exit__(self, *exc_info) -> None:
        return None


def _ok(content: str = "ok") -> _Response:
    return _Response(json.dumps(
        {"choices": [{"message": {"content": content}}]}))


def _status(code: int, detail: str = "nope") -> urllib.error.HTTPError:
    return urllib.error.HTTPError(
        "https://api.deepseek.com/v1/chat/completions", code, "err", {},
        io.BytesIO(json.dumps({"error": detail}).encode()),
    )


def test_successful_response_returns_content(monkeypatch):
    monkeypatch.setattr("webvuln.agent.openai_llm._open_no_redirect", lambda *a, **k: _ok("诊断结论"))
    assert _llm().complete("prompt") == "诊断结论"


def test_missing_api_key_is_rejected_at_construction():
    with pytest.raises(LLMProviderError):
        OpenAICompatibleLLM("https://api.deepseek.com/v1", "", "deepseek-chat")


@pytest.mark.parametrize("code", [400, 401, 403, 404, 422])
def test_client_errors_are_not_retried(monkeypatch, code):
    attempts: list[int] = []

    def _fake(*args, **kwargs):
        attempts.append(1)
        raise _status(code, "invalid api key")

    slept: list[float] = []
    monkeypatch.setattr("webvuln.agent.openai_llm._open_no_redirect", _fake)
    llm = OpenAICompatibleLLM("https://api.deepseek.com/v1", "sk-test",
                              "deepseek-chat", max_retries=3, sleeper=slept.append)

    with pytest.raises(LLMProviderError) as excinfo:
        llm.complete("prompt")

    assert len(attempts) == 1, "4xx 不该重试"
    assert slept == [], "不可重试的失败不该消耗退避等待"
    assert str(code) in str(excinfo.value)
    assert "invalid api key" in str(excinfo.value)


def test_server_error_is_retried_then_succeeds(monkeypatch):
    calls: list[int] = []

    def _fake(*args, **kwargs):
        calls.append(1)
        if len(calls) == 1:
            raise _status(503, "upstream busy")
        return _ok("重试后成功")

    slept: list[float] = []
    monkeypatch.setattr("webvuln.agent.openai_llm._open_no_redirect", _fake)
    llm = OpenAICompatibleLLM("https://api.deepseek.com/v1", "sk-test",
                              "deepseek-chat", max_retries=2, sleeper=slept.append)

    assert llm.complete("prompt") == "重试后成功"
    assert len(calls) == 2
    assert slept == [2.0]        # v1.1.5（回执 §4）：默认首次退避 2s


def test_rate_limit_is_retryable(monkeypatch):
    calls: list[int] = []

    def _fake(*args, **kwargs):
        calls.append(1)
        raise _status(429, "rate limited")

    monkeypatch.setattr("webvuln.agent.openai_llm._open_no_redirect", _fake)
    llm = OpenAICompatibleLLM("https://api.deepseek.com/v1", "sk-test",
                              "deepseek-chat", max_retries=1,
                              sleeper=lambda seconds: None)
    with pytest.raises(LLMProviderError) as excinfo:
        llm.complete("prompt")

    assert len(calls) == 2, "max_retries=1 表示总请求 2 次"
    assert "仍不可用" in str(excinfo.value)


def test_backoff_grows_exponentially(monkeypatch):
    slept: list[float] = []

    def _fake(*args, **kwargs):
        raise _status(500, "boom")

    monkeypatch.setattr("webvuln.agent.openai_llm._open_no_redirect", _fake)
    llm = OpenAICompatibleLLM("https://api.deepseek.com/v1", "sk-test",
                              "deepseek-chat", max_retries=3, sleeper=slept.append)
    with pytest.raises(LLMProviderError):
        llm.complete("prompt")

    assert slept == [2.0, 4.0, 8.0]   # v1.1.5：默认退避 2s 起，每次翻倍


def test_connection_error_is_retried(monkeypatch):
    calls: list[int] = []

    def _fake(*args, **kwargs):
        calls.append(1)
        raise urllib.error.URLError("connection refused")

    monkeypatch.setattr("webvuln.agent.openai_llm._open_no_redirect", _fake)
    llm = OpenAICompatibleLLM("https://api.deepseek.com/v1", "sk-test",
                              "deepseek-chat", max_retries=1,
                              sleeper=lambda seconds: None)
    with pytest.raises(LLMProviderError) as excinfo:
        llm.complete("prompt")
    assert len(calls) == 2
    assert "URLError" in str(excinfo.value)


@pytest.mark.parametrize("body", [
    "<html>502 Bad Gateway</html>",
    '{"choices": []}',
    '{"choices": [{"message": {}}]}',
    '{"message": "ok"}',
])
def test_malformed_success_body_is_reported_as_protocol_error(monkeypatch, body):
    """200 但不合协议：直接报协议错误，不重试也不说成网络故障。"""
    calls: list[int] = []

    def _fake(*args, **kwargs):
        calls.append(1)
        return _Response(body)

    monkeypatch.setattr("webvuln.agent.openai_llm._open_no_redirect", _fake)
    llm = OpenAICompatibleLLM("https://api.deepseek.com/v1", "sk-test",
                              "deepseek-chat", max_retries=2,
                              sleeper=lambda seconds: None)
    with pytest.raises(LLMProviderError) as excinfo:
        llm.complete("prompt")

    assert len(calls) == 1, "协议错误重试无意义"
    assert "LLM" in str(excinfo.value)


def test_extract_content_rejects_non_string_content():
    with pytest.raises(LLMProviderError):
        _extract_content(json.dumps({"choices": [{"message": {"content": None}}]}))
