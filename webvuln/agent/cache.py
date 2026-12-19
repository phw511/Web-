"""决策缓存 + 模型失败中止当前轮（不降级规则 Agent，v1.1.5）。

## 职责边界

- **缓存**：同一 (候选, 白名单, 模型, 证据) 只问一次模型。键是四元组的内容哈希，
  不是候选 id——同一份候选被重扫时应当命中，换了模型或换了证据就不该命中。
- **失败语义（v1.1.5，回执第二轮回执）**：模型不可用、额度不足、响应不合规或
  剩余时间不足时，**不再自动回退规则 Agent**。此前 `_fallback` 会把失败悄悄
  变成 `decision_source=rule` 继续执行并计入主对照，违反"模型失败/额度不足时
  中止当前轮并记未完成、不降级规则 Agent 计入主对照"。现在模型侧任何失败都抛
  `DecisionIncompleteError`，由编排层给当前候选落 `INCOMPLETE` 并保留已执行步骤
  与中止原因；固定流程/规则 Agent 只作为独立对照运行。
- **留痕**：每次实际模型调用（含失败尝试）与缓存命中的事件由 `drain_traces()`
  交给编排层写成 `llm_call` 证据，字段为 model / attempt / prompt_tokens /
  completion_tokens / latency_ms / cache_hit。
- **不缓存失败**：失败不写缓存，故障恢复后同一候选会重新询问模型。
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timedelta, timezone
from typing import Optional

from webvuln.agent.llm_agent import LLMAgent
from webvuln.contracts.agent import (
    AgentDecisionError, DecisionAgent, DecisionIncompleteError, LLMProviderError,
    LLMTimeBudgetError, NoMatchingFunctionError,
)
from webvuln.contracts.attack import AttackRegistry
from webvuln.contracts.budget import BudgetExceeded
from webvuln.db.database import Database
from webvuln.models.schemas import AttackDecision, FindingCandidate, uid


def canon(payload: object) -> str:
    """稳定序列化：键排序 + 紧凑分隔符，保证同一内容永远同一字符串。"""
    return json.dumps(payload, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":"))


def _whitelist_fingerprint(registry: AttackRegistry) -> list[dict]:
    """白名单的指纹：函数名、风险、可逆性、副作用、预期信号。

    这些字段都参与"模型该选谁"这个判断，所以任何一个变了都必须换缓存键；
    反过来说，函数实现的内部细节不该进键——否则改一行注释也会让缓存全失效。
    """
    return [
        {
            "name": fn.meta.name,
            "vuln_type": fn.meta.vuln_type.value,
            "risk_level": fn.meta.risk_level.value,
            "reversible": fn.meta.reversible,
            "side_effects": fn.meta.side_effects,
            "expected_signal": fn.meta.expected_signal,
        }
        for fn in sorted(registry.all(), key=lambda item: item.meta.name)
    ]


def cache_key(candidate: FindingCandidate, registry: AttackRegistry, model: str,
              context=None) -> str:
    """缓存键：(候选, 白名单, 模型, 证据) 的内容哈希。"""
    payload = {
        "candidate": candidate.model_dump(mode="json"),
        "whitelist": _whitelist_fingerprint(registry),
        "model": model,
        "evidence": context.to_dict() if context is not None else {},
    }
    return hashlib.sha256(canon(payload).encode("utf-8")).hexdigest()


class SQLiteDecisionCache:
    """决策结果的 TTL 缓存（`decision_cache` 表）。

    `hits` 计数用于回答"这个模型到底被问了几次"——只统计命中，不统计写入，
    这样"命中率"可以按 hits / (hits + 行数) 估出来。
    """

    def __init__(self, db: Database, ttl: int = 3600) -> None:
        self.db = db
        self.ttl = ttl

    def get(self, key: str) -> Optional[dict]:
        # ttl<=0 表示"禁用缓存"（WEBVULN_LLM_CACHE_TTL=0）：
        # 直接返回未命中，不依赖时间差比较——同一时钟刻度内 put 后立刻 get
        # 会让 now-created 恰为 0，`0 > 0` 为 False，把禁用配置变成"永远命中"。
        if self.ttl <= 0:
            return None
        row = self.db.one(
            "SELECT response_json,created_at FROM decision_cache WHERE cache_key=?",
            (key,),
        )
        if row is None:
            return None
        created = datetime.fromisoformat(row["created_at"])
        if datetime.now(timezone.utc) - created > timedelta(seconds=self.ttl):
            # 过期即删：留着只会在下次查询时再判一次，且让表无限增长
            self.db.execute("DELETE FROM decision_cache WHERE cache_key=?", (key,))
            return None
        self.db.execute("UPDATE decision_cache SET hits=hits+1 WHERE cache_key=?", (key,))
        return json.loads(row["response_json"])

    def put(self, key: str, decision: AttackDecision) -> None:
        if self.ttl <= 0:
            # 禁用缓存时不写行：否则过期判断永远追不上同一刻度写入的记录
            return
        self.db.execute(
            "INSERT OR REPLACE INTO decision_cache"
            "(cache_key,response_json,created_at,hits) VALUES(?,?,?,0)",
            (key, json.dumps(decision.model_dump(mode="json"), ensure_ascii=False),
             datetime.now(timezone.utc).isoformat()),
        )


class ResilientLLMAgent(DecisionAgent):
    """带缓存、调用留痕；模型失败中止当前轮（不降级规则 Agent）。"""

    decision_source = "llm"

    def __init__(self, llm, db: Database, model: str, ttl: int = 3600,
                 budget=None) -> None:
        self.agent = LLMAgent(llm, budget=budget)
        self.llm = llm
        self.cache = SQLiteDecisionCache(db, ttl)
        self.model = model
        self._pending_traces: list[dict] = []

    def _cache_hit_trace(self) -> dict:
        return {
            "model": self.model,
            "attempt": 0,
            "prompt_tokens": None,
            "completion_tokens": None,
            "latency_ms": 0.0,
            "cache_hit": True,
            "status": "cache_hit",
        }

    def drain_traces(self) -> list[dict]:
        """取出并清空调用留痕：缓存命中记录 + 适配器的每次尝试记录。"""
        out = list(self._pending_traces)
        self._pending_traces.clear()
        drain = getattr(self.llm, "drain_calls", None)
        if callable(drain):
            out.extend(drain())
        return out

    def decide(self, candidate: FindingCandidate, registry: AttackRegistry,
               context=None) -> AttackDecision:
        key = cache_key(candidate, registry, self.model, context)
        hit = self.cache.get(key)
        if hit is not None:
            # 缓存里存的是一次完整的决策；id 与 cache_hit 属于"本次"而非"当时"，
            # 必须换掉，否则两条不同候选会共用同一个决策 id。
            self._pending_traces.append(self._cache_hit_trace())
            return AttackDecision(**{**hit, "id": uid("dec"), "cache_hit": True})

        try:
            decision = self.agent.decide(candidate, registry, context)
        except BudgetExceeded:
            # 决策次数超限属于预算停止，不是模型故障：交给编排层停扫描留痕
            raise
        except LLMTimeBudgetError as exc:
            raise DecisionIncompleteError(
                f"模型调用中止（剩余时间不足）：{exc}", kind="time_budget",
            ) from exc
        except LLMProviderError as exc:
            raise DecisionIncompleteError(
                f"模型决策失败（{type(exc).__name__}：{exc}）", kind="model_failure",
            ) from exc
        except NoMatchingFunctionError as exc:
            # 白名单缺该类函数：候选挂起 → INCOMPLETE，与"模型输出不好"分开留痕
            raise DecisionIncompleteError(str(exc), kind="no_function") from exc
        except AgentDecisionError as exc:
            raise DecisionIncompleteError(
                f"模型输出不合规（{type(exc).__name__}：{exc}）", kind="invalid_output",
            ) from exc
        except DecisionIncompleteError:
            raise
        except Exception as exc:  # noqa: BLE001 —— 未预期异常同样中止并留痕
            raise DecisionIncompleteError(
                f"模型决策抛出未预期异常（{type(exc).__name__}：{exc}）",
                kind="unexpected",
            ) from exc

        self.cache.put(key, decision)
        return decision
