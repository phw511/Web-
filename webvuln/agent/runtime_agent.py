"""运行时可切换的决策 Agent（v1.0.2 适配，v1.1.5 预算与留痕透传）。

组合根在装配期只能拿到一个 `DecisionAgent`；本包装器在每次决策前读库内
`llm_config`：
- 未启用 / 配置不全 → 交给装配期默认 Agent（离线规则兜底，或环境变量指定的 LLM）；
- 已启用且三项齐备 → 按库内 Base URL / 模型 / Key 现场装配 OpenAI 兼容适配器，
  再交给 `ResilientLLMAgent`（自带缓存与调用留痕；模型失败中止当前轮、不降级）。

这样默认零网络、规则可用；外部模型作为页面上可单独接入的可选项。

v1.1.5：模型适配器按回执 §4 传齐超时/重试/退避/1024 Token/剩余 30 秒规则，
并将预算交给 Agent 计决策次数；`drain_traces()` 供编排层写 `llm_call` 证据。
"""
from __future__ import annotations

from typing import Optional

from webvuln.agent.cache import ResilientLLMAgent
from webvuln.agent.llm_config import get_config
from webvuln.agent.openai_llm import OpenAICompatibleLLM
from webvuln.config import Settings
from webvuln.contracts.agent import DecisionAgent
from webvuln.contracts.attack import AttackRegistry
from webvuln.contracts.protection import EvidenceProtector
from webvuln.db.database import Database
from webvuln.models.schemas import AttackDecision, FindingCandidate


class RuntimeConfigAgent(DecisionAgent):
    decision_source = "runtime"

    def __init__(self, db: Database, settings: Settings,
                 default_agent: DecisionAgent,
                 protector: EvidenceProtector | None = None,
                 budget=None):
        self.db = db
        self.settings = settings
        self.default = default_agent
        # v1.1.4：API Key 以密文落库，读配置时必须带解密器
        self.protector = protector
        self.budget = budget
        # 最近一次实际使用的 LLM 包装器：只为 drain_traces() 保留，不参与缓存键
        self._active_agent: DecisionAgent | None = None

    def _build_llm_agent(self, cfg: dict) -> ResilientLLMAgent:
        llm = OpenAICompatibleLLM(
            cfg["base_url"], cfg["api_key"], cfg["model"],
            self.settings.llm_timeout_seconds, self.settings.llm_max_retries,
            backoff_seconds=float(self.settings.llm_retry_backoff_seconds),
            max_tokens=self.settings.llm_max_tokens,
            min_retry_remaining_seconds=float(
                self.settings.llm_min_retry_remaining_seconds),
        )
        return ResilientLLMAgent(
            llm, self.db, cfg["model"],
            self.settings.llm_cache_ttl_seconds, budget=self.budget,
        )

    def decide(self, candidate: FindingCandidate,
               registry: AttackRegistry, context=None) -> AttackDecision:
        """v1.1.0：透传决策上下文，否则切到任一 Agent 都会丢失原始证据。"""
        cfg = get_config(self.db, self.protector)
        if (cfg["enabled"] and cfg["base_url"] and cfg["model"]
                and cfg["api_key"]):
            agent = self._build_llm_agent(cfg)
            self._active_agent = agent
            return agent.decide(candidate, registry, context)
        self._active_agent = None
        return self.default.decide(candidate, registry, context)

    def drain_traces(self) -> list[dict]:
        """透传当前 LLM 包装器的调用留痕（规则/默认 Agent 不产生模型调用）。"""
        active = self._active_agent if self._active_agent is not None else self.default
        drain = getattr(active, "drain_traces", None)
        return drain() if callable(drain) else []
