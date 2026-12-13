"""Agent 编排契约：只决策、不执行（计划书 3.1：不直接执行攻击，只下发指令）。"""
from __future__ import annotations

from abc import ABC, abstractmethod

from webvuln.contracts.attack import AttackRegistry
from webvuln.models.schemas import AttackDecision, FindingCandidate


class AgentDecisionError(Exception):
    """Agent 拒绝决策：LLM 输出不合规、选了白名单外的函数、或输出无法解析。"""


class LLMProviderError(RuntimeError):
    """LLM 服务侧的任何失败：未配置、鉴权失败、限流耗尽、网络中断、响应不合协议。

    放在契约层而不是某个适配器里，是因为"模型服务挂了"这件事与厂商无关：
    缓存层要在它发生时降级为规则决策，却不该为此依赖某个具体适配器模块。
    """


class DecisionContext:
    """决策时可引用的原始证据（v1.1.0）。

    只包含检测器实际看过的请求/响应摘录，不含任何内部状态。Agent 据此
    判断"该用哪个载荷变体"，而不是只看候选类型的字符串。字段全部可选，
    老实现/老测试继续只传 candidate 也能工作。
    """

    def __init__(
        self,
        request_url: str = "",
        request_params: dict | None = None,
        response_excerpt: str = "",
        response_status: int | None = None,
        claim: str = "",
    ):
        self.request_url = request_url
        self.request_params = dict(request_params or {})
        self.response_excerpt = response_excerpt
        self.response_status = response_status
        self.claim = claim

    def to_dict(self) -> dict:
        return {
            "request_url": self.request_url,
            "request_params": self.request_params,
            "response_excerpt": self.response_excerpt,
            "response_status": self.response_status,
            "claim": self.claim,
        }


class DecisionAgent(ABC):
    @abstractmethod
    def decide(
        self,
        candidate: FindingCandidate,
        registry: AttackRegistry,
        context: DecisionContext | None = None,
    ) -> AttackDecision:
        """分析候选，从白名单攻击函数库挑选匹配函数并给出理由。

        `context` 携带检测阶段的请求/响应摘录（v1.1.0 起），让决策有据可依；
        可选参数保证旧实现与旧测试无需改动即可继续工作。
        """
