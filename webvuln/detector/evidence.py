"""检测器侧证据摘录的共用工具（v1.1.0）。

为什么独立：所有检测器都要把"我看过的响应"截一段给 Agent 当决策上下文，
如果各自写切片逻辑，长度、去换行、脱敏口径迟早分叉。这里给唯一实现。
"""
from __future__ import annotations


def excerpt(body: str, limit: int = 400) -> str:
    """把响应体压成可入证据库、可进 prompt 的短摘录。"""
    return (body or "")[:limit].replace("\n", " ").replace("\r", " ")


def build_context(candidate, base, resp, claim: str | None = None):
    """构造 DecisionContext。延迟 import 避免 contracts 与 detector 的环。"""
    from webvuln.contracts.agent import DecisionContext

    return DecisionContext(
        request_url=base.url,
        request_params=dict(base.params),
        response_excerpt=excerpt(getattr(resp, "body", "")),
        response_status=getattr(resp, "status_code", None),
        claim=claim if claim is not None else candidate.claim,
    )
