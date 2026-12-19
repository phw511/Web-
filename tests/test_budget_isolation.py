"""P0 回归：并发扫描时预算状态必须按 scan_id 隔离。

v1.1.0 之前 BudgetGuard 把 `_scan_id/_deadline/_rounds` 存成实例单值，
B 扫描 start_scan 会重置 A 的计时与轮次——两个并发 HTTP 请求就能绕过
全部单次扫描上限。这组测试把该绕过路径永久钉死。
"""
from __future__ import annotations

import time

import pytest

from webvuln.budget import BudgetGuard
from webvuln.config import Settings
from webvuln.contracts.budget import BudgetExceeded


def test_rounds_are_isolated_between_scans():
    guard = BudgetGuard(Settings(llm_rounds_per_target=3))
    guard.start_scan("scan-A", "http://a/")
    for _ in range(3):
        guard.check_round("scan-A")
    with pytest.raises(BudgetExceeded):
        guard.check_round("scan-A")

    # B 开局不得重置 A 的轮次
    guard.start_scan("scan-B", "http://b/")
    with pytest.raises(BudgetExceeded):
        guard.check_round("scan-A")
    # B 自己从 0 开始
    guard.check_round("scan-B")
    guard.check_round("scan-B")


def test_deadline_is_isolated_between_scans():
    guard = BudgetGuard(Settings(scan_timeout_seconds=1))
    guard.start_scan("scan-A", "http://a/")
    time.sleep(1.05)

    guard.start_scan("scan-B", "http://b/")   # B 开局给的是自己的 deadline
    with pytest.raises(BudgetExceeded):
        guard.check_time("A 的决策阶段", "scan-A")
    # B 尚未超时
    guard.check_time("B 的决策阶段", "scan-B")


def test_snapshot_reports_each_scan_separately():
    guard = BudgetGuard(Settings())
    guard.start_scan("scan-A", "http://a/")
    guard.check_round("scan-A")
    guard.start_scan("scan-B", "http://b/")

    a = guard.snapshot("scan-A")
    b = guard.snapshot("scan-B")
    assert a["scan_id"] == "scan-A" and a["rounds_used"] == 1
    assert b["scan_id"] == "scan-B" and b["rounds_used"] == 0


def test_attack_requests_are_per_scan_not_shared_across_samples():
    """v3.0 §4.2：预算按"每个样本"计，不按靶场跨样本共享。

    同目标的新扫描（另一样本 / 另一次重复）从 0 起计；已超限的扫描保留自己的
    计数，不会被新扫描重置。
    """
    guard = BudgetGuard(Settings(max_attack_requests_per_target=2))
    guard.start_scan("scan-A", "http://a/")
    guard.charge_attack_request("http://a/")
    guard.charge_attack_request("http://a/")
    with pytest.raises(BudgetExceeded):
        guard.charge_attack_request("http://a/")   # 第 3 条被拦

    guard.start_scan("scan-B", "http://a/")   # 同一目标
    guard.charge_attack_request("http://a/")   # 新样本自己的第 1 条
    assert guard.snapshot("scan-B")["requests_used"] == 1
    assert guard.snapshot("scan-A")["requests_used"] == 2   # 被拦的未发包不计，计数不归零
