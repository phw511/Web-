"""决策缓存与模型失败语义：键的稳定性、TTL、命中标记、调用留痕。

这组测试的重点不是"缓存能存能取"，而是三处容易悄悄出错的语义：

1. **键的粒度**：换模型、换证据、换白名单都要换键；只改函数实现的内部细节
   不该换键。键太粗会把 A 候选的决策答给 B 候选，键太细会让缓存永远不命中。
2. **命中的边界**：命中回来的决策必须换掉 `id`（否则两条候选共用一个决策
   id），并标 `cache_hit=True`。
3. **模型失败不降级**（v1.1.5，回执第二轮回执）：模型不可用/额度不足/输出
   不合规/未预期异常一律抛 `DecisionIncompleteError`，由编排层把该候选记
   INCOMPLETE，不再悄悄退回规则 Agent 计入主对照；失败结果不写缓存。
"""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest

from webvuln.agent.cache import (
    ResilientLLMAgent, SQLiteDecisionCache, cache_key,
)
from webvuln.agent.llm_agent import ScriptedLLM
from webvuln.contracts.agent import DecisionContext, LLMProviderError
from webvuln.contracts.attack import default_registry
from webvuln.db.database import Database
from webvuln.models.schemas import FindingCandidate, VulnType, now_iso, uid

LLM_ANSWER = json.dumps({
    "function_name": "sqli_boolean_probe",
    "reason": "检测器的布尔差异明显，用布尔复验最稳",
    "expected_result": "恒真/恒假响应长度差异",
})


class BrokenLLM:
    """厂商侧故障：限流/鉴权/线路，统一表达为 LLMProviderError。"""

    def __init__(self, calls: list[str] | None = None):
        self.prompts: list[str] = calls if calls is not None else []

    def complete(self, prompt: str) -> str:
        self.prompts.append(prompt)
        raise LLMProviderError("429 Too Many Requests")


class BuggyLLM:
    """未预期异常：模拟代码缺陷，而不是服务故障。"""

    def __init__(self):
        self.prompts: list[str] = []

    def complete(self, prompt: str) -> str:
        self.prompts.append(prompt)
        raise KeyError("function_name")


def _candidate(claim: str = "布尔信号明显") -> FindingCandidate:
    return FindingCandidate(
        id=uid("cand"), scan_id="s1", target_id="t1", vuln_type=VulnType.SQLI,
        endpoint="http://x", parameter="q", claim=claim, detector="test",
        created_at=now_iso())


def _agent(tmp_path, llm, ttl: int = 3600) -> ResilientLLMAgent:
    db = Database(str(tmp_path / "cache.db"))
    return ResilientLLMAgent(llm, db, model="deepseek-chat", ttl=ttl)


# ------------------------------------------------------------------ 键的粒度
def test_key_is_stable_for_identical_input():
    registry = default_registry()
    candidate = _candidate()
    assert cache_key(candidate, registry, "m") == cache_key(candidate, registry, "m")


def test_key_changes_with_model_and_evidence():
    registry = default_registry()
    candidate = _candidate()
    base = cache_key(candidate, registry, "m")
    assert cache_key(candidate, registry, "other-model") != base

    ctx = DecisionContext(request_url="http://x", response_excerpt="foo")
    assert cache_key(candidate, registry, "m", ctx) != base
    # 同样的证据必须得到同样的键（决策上下文不是随机数）
    assert cache_key(candidate, registry, "m", ctx) == cache_key(
        candidate, registry, "m", DecisionContext(request_url="http://x",
                                                  response_excerpt="foo"))


def test_key_changes_with_whitelist_and_candidate():
    registry = default_registry()
    candidate = _candidate()
    key = cache_key(candidate, registry, "m")
    assert cache_key(_candidate(claim="另一条证据"), registry, "m") != key

    from webvuln.contracts.attack import AttackRegistry
    assert cache_key(candidate, AttackRegistry(), "m") != key


# ------------------------------------------------------------------ 命中语义
def test_hit_marks_flag_and_renews_id(tmp_path):
    llm = ScriptedLLM([LLM_ANSWER])
    agent = _agent(tmp_path, llm)
    registry = default_registry()
    # 同一个候选对象：键里含候选的 id 与 created_at，所以"同一条候选被再次决策"
    # 才应该命中。跨扫描复用不是缓存的目标（证据上下文已经变了）。
    candidate = _candidate()

    first = agent.decide(candidate, registry)
    second = agent.decide(candidate, registry)

    assert first.cache_hit is False
    assert second.cache_hit is True
    assert second.id != first.id, "命中回来的决策必须换掉 id"
    assert second.function_name == first.function_name
    assert len(llm.prompts) == 1, "第二次不该再问模型"


def test_zero_ttl_never_hits(tmp_path):
    agent = _agent(tmp_path, ScriptedLLM([LLM_ANSWER, LLM_ANSWER]), ttl=0)
    registry = default_registry()
    candidate = _candidate()
    agent.decide(candidate, registry)
    assert agent.decide(candidate, registry).cache_hit is False


def test_expired_entry_is_deleted(tmp_path):
    db = Database(str(tmp_path / "ttl.db"))
    cache = SQLiteDecisionCache(db, ttl=60)
    cache.put("k", type("D", (), {"model_dump": lambda self, mode: {"x": 1}})())
    # 手工把 created_at 拨回两小时前
    old = (datetime.now(timezone.utc) - timedelta(hours=2)).isoformat()
    db.execute("UPDATE decision_cache SET created_at=? WHERE cache_key=?", (old, "k"))
    assert cache.get("k") is None
    assert db.one("SELECT 1 AS x FROM decision_cache WHERE cache_key=?", ("k",)) is None


def test_hits_counter_increments(tmp_path):
    db = Database(str(tmp_path / "hits.db"))
    cache = SQLiteDecisionCache(db, ttl=60)

    class Fake:
        def model_dump(self, mode="json"):
            return {"a": 1}

    cache.put("k", Fake())
    cache.get("k")
    cache.get("k")
    assert db.one("SELECT hits FROM decision_cache WHERE cache_key=?", ("k",))["hits"] == 2


# --------------------------------------------------------------- 模型失败语义（v1.1.5）
def test_provider_failure_raises_incomplete_not_rule_fallback(tmp_path):
    """模型不可用/额度不足 → 中止当前轮记 INCOMPLETE，不降级规则 Agent。"""
    from webvuln.contracts.agent import DecisionIncompleteError

    llm = BrokenLLM()
    agent = _agent(tmp_path, llm)
    with pytest.raises(DecisionIncompleteError) as excinfo:
        agent.decide(_candidate(), default_registry())

    assert excinfo.value.kind == "model_failure"
    assert "429" in excinfo.value.reason, "中止原因要能定位到具体故障"
    assert len(llm.prompts) == 1


def test_unexpected_exception_is_labelled_not_hidden(tmp_path):
    from webvuln.contracts.agent import DecisionIncompleteError

    agent = _agent(tmp_path, BuggyLLM())
    with pytest.raises(DecisionIncompleteError) as excinfo:
        agent.decide(_candidate(), default_registry())
    assert excinfo.value.kind == "unexpected"
    assert "KeyError" in excinfo.value.reason


def test_failure_is_not_cached(tmp_path):
    """失败结果不写缓存：否则一次故障会被固定成 TTL 内的"默认答案"。"""
    from webvuln.contracts.agent import DecisionIncompleteError

    llm = BrokenLLM()
    agent = _agent(tmp_path, llm)
    candidate = _candidate()
    for _ in range(2):
        with pytest.raises(DecisionIncompleteError):
            agent.decide(candidate, default_registry())
    assert len(llm.prompts) == 2, "第二次仍然应该问模型（说明没命中/没写入失败缓存）"
    assert agent.cache.get(cache_key(candidate, default_registry(),
                                     "deepseek-chat")) is None


def test_missing_whitelist_function_is_incomplete_not_fabricated(tmp_path):
    """白名单缺该类攻击函数：候选挂起 → INCOMPLETE（kind=no_function），不凭空造决策。"""
    from webvuln.contracts.agent import DecisionIncompleteError
    from webvuln.contracts.attack import AttackRegistry

    agent = _agent(tmp_path, BrokenLLM())
    with pytest.raises(DecisionIncompleteError) as excinfo:
        agent.decide(_candidate(), AttackRegistry())
    assert excinfo.value.kind == "no_function"


def test_invalid_model_output_is_incomplete(tmp_path):
    """模型输出不是合法 JSON：记 INCOMPLETE（kind=invalid_output），不降级规则。"""
    from webvuln.contracts.agent import DecisionIncompleteError

    agent = _agent(tmp_path, ScriptedLLM(["not-json"]))
    with pytest.raises(DecisionIncompleteError) as excinfo:
        agent.decide(_candidate(), default_registry())
    assert excinfo.value.kind == "invalid_output"
