"""判定口径一致性：检测器与攻击函数必须给出相同结论。

v1.0.1 的问题是同一个页面可以同时得到"不是注入"（检测器 20% 阈值 + 复验）
和"已复现"（攻击函数 20% 阈值 + 不复验，IDOR 更是 15%）。结论最终由攻击函数
决定，等于漏洞判定取决于最宽松的那一处实现。

这组测试钉住三件事：
1. `differential_verdict` 的三种结局（命中 / 差异不足 / 响应不稳定）语义正确；
2. 检测器与攻击函数对同一份响应给出一致的 matched；
3. 动态页面（重放不一致）一律不判命中，无论差异多大。
"""
from __future__ import annotations

import random

import pytest

from webvuln.attacker.attacks.sqli_probe import SQLiBooleanProbe
from webvuln.contracts.verdict import (
    SQLI_FALSE_PAYLOAD,
    SQLI_TRUE_PAYLOAD,
    differential_verdict,
    length_ratio,
)
from webvuln.detector.sqli import SQLiDetector
from webvuln.models.schemas import (
    FindingCandidate, HttpSpec, ResponseSnapshot, TargetRegistration,
)


# --------------------------------------------------------------- 纯函数语义
def test_hit_when_diff_exceeds_threshold_and_replay_is_stable():
    verdict = differential_verdict("A" * 600, "", "A" * 600, "")
    assert verdict.matched is True
    assert verdict.ratio == 1.0


def test_miss_when_diff_below_threshold():
    verdict = differential_verdict("A" * 100, "A" * 95, "A" * 100, "A" * 95)
    assert verdict.matched is False


def test_miss_when_replay_is_unstable():
    """差异再大也不认——页面自己在变，长度差不是证据。"""
    verdict = differential_verdict("A" * 600, "", "A" * 599, "")
    assert verdict.matched is False
    assert "不稳定" in verdict.reason


def test_miss_when_both_sides_empty():
    assert differential_verdict("", "", "", "").matched is False


def test_length_ratio_is_symmetric():
    assert length_ratio("A" * 100, "A" * 50) == pytest.approx(0.5)
    assert length_ratio("A" * 50, "A" * 100) == pytest.approx(0.5)


# --------------------------------------------------------------- 口径一致性
class ScriptedGateway:
    """按请求参数返回固定响应；可选注入随机噪声模拟动态页面。"""

    def __init__(self, jitter: bool = False):
        self.jitter = jitter

    def _respond(self, spec: HttpSpec) -> str:
        q = spec.params.get("q", "")
        if self.jitter:
            return "y" * random.randint(800, 1200)
        if SQLI_TRUE_PAYLOAD in q:
            return "A" * 600
        if SQLI_FALSE_PAYLOAD in q:
            return ""
        if "'" in q:
            return "You have an error in your SQL syntax"
        return "Welcome. Items: book, pen, cup."

    def send(self, spec):
        return ResponseSnapshot(status_code=200, body=self._respond(spec))

    def send_attack(self, spec):
        return ResponseSnapshot(status_code=200, body=self._respond(spec))


def _target():
    return TargetRegistration(
        id="t1", url="http://x", status="approved", scope_paths=["/"],
        allow_private=True, submitted_by="a", submitted_at="2026-01-01",
        approved_by="b",
    )


def _base():
    return HttpSpec(method="GET", url="http://x/", params={"q": "book"})


def test_detector_and_attack_function_agree_on_vulnerable_target():
    gateway = ScriptedGateway()
    candidates = SQLiDetector().detect(gateway, _target(), _base(), "s1")
    assert len(candidates) == 1

    probe = SQLiBooleanProbe()
    result = probe.execute(gateway, candidates[0], _base(), "d1")
    assert result.matched is True, "检测器报注入，攻击函数却说没复现——口径又分叉了"


def test_detector_and_attack_function_agree_on_dynamic_page():
    """动态页面：检测器不产候选，攻击函数即使被强行调用也必须说"没复现"。"""
    gateway = ScriptedGateway(jitter=True)
    assert SQLiDetector().detect(gateway, _target(), _base(), "s1") == []

    forced = FindingCandidate(
        id="c", scan_id="s", target_id="t1", vuln_type="sqli", endpoint="http://x/",
        parameter="q", claim="forced", detector="manual", created_at="2026-01-01",
    )
    result = SQLiBooleanProbe().execute(gateway, forced, _base(), "d1")
    assert result.matched is False
    assert "不稳定" in result.response_excerpt


def test_payloads_are_comment_terminated():
    """载荷必须自带注释符，否则模板残留的尾部引号会把条件变成恒假。"""
    assert SQLI_TRUE_PAYLOAD.rstrip().endswith("--")
    assert SQLI_FALSE_PAYLOAD.rstrip().endswith("--")
