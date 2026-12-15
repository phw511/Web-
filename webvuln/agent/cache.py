"""决策缓存 + LLM 失败时退回规则 Agent（"LLM 永不阻断扫描"）。

## 职责边界

- **缓存**：同一 (候选, 白名单, 模型, 证据) 只问一次模型。键是四元组的内容哈希，
  不是候选 id——同一份候选被重扫时应当命中，换了模型或换了证据就不该命中。
- **兜底**：模型侧任何失败都退回离线规则 Agent。这条是刻意的产品取舍：扫描
  不该因为模型限流、鉴权失效或网络抖动整轮失败（对比 4.3 那次"检测器异常不
  得被当成未发现漏洞"，两者方向相反且都成立：检测失败会让结论失真，决策失败
  只是少了一点判断力，规则 Agent 仍给出可执行的决策）。
- **留痕**：兜底不是无声的。降级原因写进 `AttackDecision.reason`，随决策一起
  落库、进证据链、进报告——"这条结论是规则给的，因为模型 429 了"必须可查。

## 为什么不缓存兜底结果

兜底结果不写缓存。缓存它等于把一次模型故障固定成 TTL 内的默认答案：故障恢复
之后，同一批候选仍然会拿到规则决策，而看板上只会显示"命中缓存"。
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timedelta, timezone
from typing import Optional

from webvuln.agent.llm_agent import LLMAgent
from webvuln.agent.rule_agent import RuleAgent
from webvuln.contracts.agent import (
    AgentDecisionError, DecisionAgent, LLMProviderError,
)
from webvuln.contracts.attack import AttackRegistry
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
    """带缓存与规则兜底的 LLM 决策 Agent。"""

    decision_source = "llm"

    def __init__(self, llm, db: Database, model: str, ttl: int = 3600) -> None:
        self.agent = LLMAgent(llm)
        self.cache = SQLiteDecisionCache(db, ttl)
        self.model = model
        self.rule = RuleAgent()

    def decide(self, candidate: FindingCandidate, registry: AttackRegistry,
               context=None) -> AttackDecision:
        key = cache_key(candidate, registry, self.model, context)
        hit = self.cache.get(key)
        if hit is not None:
            # 缓存里存的是一次完整的决策；id 与 cache_hit 属于"本次"而非"当时"，
            # 必须换掉，否则两条不同候选会共用同一个决策 id。
            return AttackDecision(**{**hit, "id": uid("dec"), "cache_hit": True})

        try:
            decision = self.agent.decide(candidate, registry, context)
        except (AgentDecisionError, LLMProviderError) as exc:
            # 已知的模型侧失败：输出不合规 / 服务不可用。降级是预期行为，不缓存。
            return self._fallback(candidate, registry, context,
                                  f"LLM 决策失败（{type(exc).__name__}：{exc}）")
        except Exception as exc:            # noqa: BLE001 —— 唯一兜底点，见模块说明
            # 未预期异常也兜底，但必须标出来：这类异常意味着代码缺陷，
            # 无声吞掉会让"模型从不失败"成为假象。
            return self._fallback(candidate, registry, context,
                                  f"LLM 决策抛出未预期异常（{type(exc).__name__}：{exc}）")

        self.cache.put(key, decision)
        return decision

    def _fallback(self, candidate: FindingCandidate, registry: AttackRegistry,
                  context, note: str) -> AttackDecision:
        """退回规则决策，并把降级原因写进 reason（随决策落库留痕）。"""
        decision = self.rule.decide(candidate, registry, context)
        decision.reason = f"{note}，已降级为规则决策。规则给出的理由：{decision.reason}"
        return decision
