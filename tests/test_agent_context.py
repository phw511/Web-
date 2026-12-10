"""v1.1.0 Agent 强化回归：函数选择 + LLM 上下文。

- 规则 Agent 的选择必须是确定的：同类型多个函数时取注册顺序第一个
  （v1.1.1 删掉了"按 claim 信号词选变体"的死分支，见 D7）；
- 白名单边界仍硬：任何情况下都不能选到类型不匹配的函数；
- LLM prompt 必须包含检测阶段的原始请求/响应摘录，不再只是复述 claim。
"""
from __future__ import annotations

from webvuln.agent.llm_agent import LLMAgent, ScriptedLLM
from webvuln.agent.rule_agent import RuleAgent
from webvuln.agent.select import select_attack
from webvuln.contracts.agent import DecisionContext
from webvuln.contracts.attack import AttackFunction, AttackRegistry
from webvuln.models.schemas import (
    AttackFunctionMeta, AttackResult, FindingCandidate,
    HttpSpec, RiskLevel, VulnType, now_iso, uid,
)


class _StubFn(AttackFunction):
    def __init__(self, name, tags):
        self.meta = AttackFunctionMeta(
            name=name, vuln_type=VulnType.SQLI, risk_level=RiskLevel.LOW,
            reversible=True, side_effects="1 次只读 GET",
            expected_signal="stub", signal_tags=tags,
        )

    def execute(self, gateway, candidate, base, decision_id):
        return AttackResult(decision_id=decision_id, request=base,
                            response_status=200, response_excerpt="",
                            matched=False, executed_at=now_iso())


def _candidate(claim):
    return FindingCandidate(
        id=uid("cand"), scan_id="s1", target_id="t1",
        vuln_type=VulnType.SQLI, endpoint="http://x/", parameter="q",
        claim=claim, detector="stub", created_at=now_iso(),
    )


def _registry():
    r = AttackRegistry()
    r.register(_StubFn("sqli_error_probe", ("错误",)))
    r.register(_StubFn("sqli_time_probe", ("时间",)))
    return r


def test_rule_agent_selection_is_deterministic():
    """选择只看类型，不看 claim 里的信号词——同类型多函数时取第一个。

    v1.1.0 曾按"时间/布尔/错误"信号选不同函数，但真实注册表里每类只有 1 个
    函数，那段逻辑从未执行。保留一个"永远走不到的智能选择"比没有它更糟：
    读代码的人会以为载荷变体已经生效。
    """
    reg = _registry()
    for claim in ("错误型信号：数据库报错语法",
                  "布尔型信号：恒真恒假响应长度差异",
                  "时间型信号：sleep 延迟"):
        assert select_attack(_candidate(claim), reg).meta.name == "sqli_error_probe"


def test_rule_agent_decision_records_reason():
    reg = _registry()
    decision = RuleAgent().decide(_candidate("时间型 sleep"), reg)
    assert decision.function_name == "sqli_error_probe"
    assert decision.decision_source == "rule"
    assert "证据" in decision.reason or "expected" in decision.reason.lower()


def test_llm_prompt_carries_raw_evidence():
    llm = ScriptedLLM(['{"function_name":"sqli_error_probe","reason":"依据响应摘录"}'])
    agent = LLMAgent(llm)
    ctx = DecisionContext(
        request_url="http://x/search",
        request_params={"q": "'"},
        response_excerpt="You have an error in your SQL syntax near quote",
        response_status=500,
        claim="错误型信号",
    )
    agent.decide(_candidate("错误型信号"), _registry(), ctx)
    prompt = llm.prompts[0]
    assert "SQL syntax near quote" in prompt
    assert "http://x/search" in prompt
    assert "500" in prompt
    assert "响应摘录" in prompt


def test_llm_whitelist_boundary_still_hard():
    llm = ScriptedLLM(['{"function_name":"delete_all","reason":"越权"}'])
    agent = LLMAgent(llm)
    from webvuln.contracts.agent import AgentDecisionError
    import pytest
    with pytest.raises(AgentDecisionError):
        agent.decide(_candidate("错误型"), _registry())
