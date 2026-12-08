"""非定制负样本回归：页面里出现 "MySQL" 不等于 SQL 注入。

v1.0.0 的 SQLi 检测器把 `"mysql"`、`"sqlite"` 当错误特征，于是任何页脚写着
"Powered by MySQL" 的正常站点都会被报成注入。靶场 v1.0.1 把这种页脚和一段
数据库说明文字放进了默认页，用真实场景把这个误报钉住。

第二组测试针对布尔判定：页面自身长度会波动时，恒真/恒假两个响应天然就不等长，
只看这一对差值必然误报。现在要求差值同时超过 20% 且大于 3 倍自然抖动。
"""
from __future__ import annotations

import pytest

from webvuln.detector.sqli import SQLiDetector
from webvuln.lab.target import _search_response
from webvuln.lab.truth import BASE_PARAMS, TRUTH_ENTRIES
from webvuln.models.schemas import HttpSpec, ResponseSnapshot, TargetRegistration


class LabGateway:
    """直接调用靶场的响应函数，不启 HTTP 服务。"""

    def send(self, spec):
        status, body = _search_response(dict(spec.params))
        return ResponseSnapshot(status_code=status, headers={}, body=body.decode("utf-8"))


def _target():
    return TargetRegistration(
        id="t-lab", url="http://lab", status="approved", scope_paths=["/"],
        allow_private=True, submitted_by="sub1", submitted_at="2026-01-01",
        approved_by="app1",
    )


def _base():
    return HttpSpec(method="GET", url="http://lab/", params=dict(BASE_PARAMS))


def test_database_keywords_in_page_are_not_sqli():
    """lang / doc 都是惰性参数，页面里有 MySQL 字样也不能报。"""
    found = SQLiDetector().detect(LabGateway(), _target(), _base(), "scan")
    assert {c.parameter for c in found} == {"q"}, (
        f"惰性参数被误报为 SQL 注入：{sorted(c.parameter for c in found)}"
    )


def test_page_footer_mentioning_mysql_does_not_trigger():
    """独立复现：一页只有页脚写着 Powered by MySQL，不应产出任何候选。"""

    class StaticGateway:
        def send(self, spec):
            body = ("<html><body>" + "x" * 500
                    + "<footer>Powered by MySQL 8.0 &middot; SQLite 3.42</footer>"
                    + "</body></html>")
            return ResponseSnapshot(status_code=200, body=body)

    found = SQLiDetector().detect(StaticGateway(), _target(), _base(), "scan")
    assert found == []


def test_boolean_signal_ignores_page_jitter():
    """页面长度随机波动时，不能因为"恒真/恒假"两个响应不等长就报注入。"""
    import random

    class JitterGateway:
        def send(self, spec):
            # 模拟时间戳 / CSRF token 造成的自然长度波动
            return ResponseSnapshot(status_code=200, body="y" * random.randint(800, 1200))

    false_positives = sum(
        1 for _ in range(20)
        if SQLiDetector().detect(JitterGateway(), _target(), _base(), "scan")
    )
    assert false_positives == 0, f"动态页面仍有 {false_positives}/20 次误报"


def test_truth_set_has_non_customized_negatives():
    """负样本必须包含"关键字陷阱"，否则 FP 度量仍然没有意义。"""
    negatives = [e for e in TRUTH_ENTRIES if not e["is_vulnerable"]]
    assert len(negatives) >= 8
    assert any(e["parameter"] == "doc" for e in negatives), "缺少非定制负样本 doc"


@pytest.mark.parametrize("param", ["lang", "doc"])
def test_inert_params_never_produce_candidates(param):
    found = SQLiDetector().detect(LabGateway(), _target(), _base(), "scan")
    assert all(c.parameter != param for c in found)
