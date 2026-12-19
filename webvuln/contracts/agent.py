"""Agent 编排契约：只决策、不执行（计划书 3.1：不直接执行攻击，只下发指令）。"""
from __future__ import annotations

from abc import ABC, abstractmethod

from webvuln.contracts.attack import AttackRegistry
from webvuln.models.schemas import AttackDecision, FindingCandidate


class AgentDecisionError(Exception):
    """Agent 拒绝决策：LLM 输出不合规、选了白名单外的函数、或输出无法解析。"""


class NoMatchingFunctionError(AgentDecisionError):
    """白名单里没有该候选类型的攻击函数：候选挂起（对外记 INCOMPLETE）。

    单独成类是为了在留痕里把"模型没输出好"与"函数库缺这个类型"分开：
    两者都不执行攻击，但前者是模型侧失败，后者是能力缺口。
    """


class LLMProviderError(RuntimeError):
    """LLM 服务侧的任何失败：未配置、鉴权失败、限流耗尽、网络中断、响应不合协议。

    放在契约层而不是某个适配器里，是因为"模型服务挂了"这件事与厂商无关。
    v1.1.5 起模型失败不再降级为规则决策，而是由编排层中止当前轮并记
    INCOMPLETE（跨组对照规则 v3.0 §6/§4.2）。
    """


class LLMTimeBudgetError(LLMProviderError):
    """剩余墙钟时间不足 30 秒：不再发起重试，当场中止当前轮并记未完成。"""

    def __init__(self, message: str, remaining_seconds: float | None = None):
        super().__init__(message)
        self.remaining_seconds = remaining_seconds


class DecisionIncompleteError(Exception):
    """Agent 侧失败导致当前轮中止，对外记 INCOMPLETE（不降级规则 Agent）。

    `kind` 用于区分：model_failure（服务/网络/鉴权/额度）、invalid_output
    （输出不合规或被 1024 Token 截断）、no_function（白名单缺少该类攻击函数，
    候选挂起）、time_budget（剩余时间不足）、
    unexpected（未预期异常，仍须留痕而不是静默）。`reason` 随证据链与结论
    备注落库，保留已执行步骤与中止原因。
    """

    def __init__(self, reason: str, kind: str = "model_failure"):
        self.reason = reason
        self.kind = kind
        super().__init__(reason)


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
        *,
        scan_id: str = "",
        deadline_monotonic: float | None = None,
    ):
        self.request_url = request_url
        self.request_params = dict(request_params or {})
        self.response_excerpt = response_excerpt
        self.response_status = response_status
        self.claim = claim
        # v1.1.5：预算归属与剩余时间，只用于运行期记账，不进入 to_dict()
        # （否则缓存键会随 scan_id/时钟漂移，永远无法命中）。
        self.scan_id = scan_id
        self.deadline_monotonic = deadline_monotonic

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
