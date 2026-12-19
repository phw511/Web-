"""真值集评测口径测试：TP / FP / FN / TN 与"未度量"的边界。

最容易出错的三处，逐一钉死：
1. FN 必须来自真值表，不能拿"平台没报"当 0；
2. 分母为 0 时精确率/召回率是 `None`（未度量），不是 0；
3. 同一漏洞类型的多个参数要分别匹配，不能整类一刀切。
"""
from __future__ import annotations

import pytest

from webvuln.application.evaluation_service import EvaluationError

BENCHMARK = "unit"


def _scan(container, approved_target):
    return container.pipeline.run_scan(approved_target.id, "sub1")


def test_truth_set_matching_yields_true_positives(container, approved_target):
    result = _scan(container, approved_target)
    container.evaluations.load_truth_entries([
        {"vuln_type": "sqli", "endpoint": "/", "parameter": "q", "is_vulnerable": True},
        {"vuln_type": "sqli", "endpoint": "/", "parameter": "lang", "is_vulnerable": False},
    ], BENCHMARK)

    evaluation = container.evaluations.evaluate(result["scan_id"], BENCHMARK)
    metrics = evaluation["metrics"]
    assert (metrics["TP"], metrics["FP"], metrics["FN"], metrics["TN"]) == (1, 0, 0, 1)
    assert metrics["PRECISION"] == 1.0
    assert metrics["RECALL"] == 1.0
    assert evaluation["missed"] == []
    assert evaluation["unmatched_confirmed"] == []


def test_confirmed_without_truth_is_false_positive(container, approved_target):
    result = _scan(container, approved_target)
    # 真值表说 q 参数其实没有漏洞 → 平台的 CONFIRMED 就是误报
    container.evaluations.load_truth_entries([
        {"vuln_type": "sqli", "endpoint": "/", "parameter": "q", "is_vulnerable": False},
    ], BENCHMARK)

    metrics = container.evaluations.evaluate(result["scan_id"], BENCHMARK)["metrics"]
    # 同一条"安全"真值被误报命中后，它就不再是 TN（TN 的定义是"未被误报"）
    assert (metrics["TP"], metrics["FP"], metrics["FN"], metrics["TN"]) == (0, 1, 0, 0)
    assert metrics["PRECISION"] == 0.0
    assert metrics["RECALL"] is None      # 真值表里没有"存在"的条目 → 未度量


def test_missed_vulnerability_counts_as_false_negative(container, approved_target):
    result = _scan(container, approved_target)
    # 真值表说 id 参数有注入，但平台没覆盖到 → 漏报
    container.evaluations.load_truth_entries([
        {"vuln_type": "sqli", "endpoint": "/", "parameter": "id", "is_vulnerable": True},
    ], BENCHMARK)

    evaluation = container.evaluations.evaluate(result["scan_id"], BENCHMARK)
    metrics = evaluation["metrics"]
    assert (metrics["TP"], metrics["FN"]) == (0, 1)
    assert metrics["RECALL"] == 0.0
    assert evaluation["missed"][0]["parameter"] == "id"


def test_vuln_type_must_match(container, approved_target):
    result = _scan(container, approved_target)
    # 同参数但类型不同：不能算命中（真值 xss/q 仍是漏报），平台确认的 sqli/q
    # 属于"真值集之外的已确认"，v3.0 §7.1 的样本级混淆矩阵不把它计入 FP
    # （FP 定义为阴性样本被确认），但仍须出现在 unmatched_confirmed 里。
    container.evaluations.load_truth_entries([
        {"vuln_type": "xss", "endpoint": "/", "parameter": "q", "is_vulnerable": True},
    ], BENCHMARK)
    evaluation = container.evaluations.evaluate(result["scan_id"], BENCHMARK)
    metrics = evaluation["metrics"]
    assert metrics["TP"] == 0 and metrics["FN"] == 1 and metrics["FP"] == 0
    assert [c["vuln_type"] for c in evaluation["unmatched_confirmed"]] == ["sqli"]


def test_empty_truth_set_is_an_error(container, approved_target):
    result = _scan(container, approved_target)
    with pytest.raises(EvaluationError):
        container.evaluations.evaluate(result["scan_id"], "no-such-benchmark")


def test_report_reads_back_evaluation_metrics(container, approved_target):
    result = _scan(container, approved_target)
    container.evaluations.load_truth_entries([
        {"vuln_type": "sqli", "endpoint": "/", "parameter": "q", "is_vulnerable": True},
    ], BENCHMARK)
    container.evaluations.evaluate(result["scan_id"], BENCHMARK)

    metrics = container.reporter.summary(result["scan_id"])["metrics"]
    assert metrics["FN"] == 0              # 有评测 → 真实数字
    assert metrics["TN"] == 0
    assert metrics["benchmark"] == BENCHMARK
    assert metrics["PRECISION"] == 1.0


def test_report_keeps_fn_null_without_evaluation(container, approved_target):
    result = _scan(container, approved_target)
    metrics = container.reporter.summary(result["scan_id"])["metrics"]
    assert metrics["FN"] is None           # 没真值集 → 未度量，不是 0
    assert metrics["PRECISION"] is None
