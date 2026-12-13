"""检测器异常不得变成"未发现漏洞"（健康项 4.3 的回归钉）。

v1.1.1 的检测器用 `except Exception: continue` 兜住探测调用，于是检测器自身的
编程错误与网络抖动走同一条路：扫描"正常结束"、该参数"没有洞"。这是漏报型
缺陷，比误报难发现得多。

现在分三层钉住：
1. 检测器内部只认出口/传输失败（`PROBE_FAILURES`），其它异常不吞；
2. 引擎是唯一兜底处，且必须把异常记成 `faults`；
3. 扫描服务把 faults 写进证据链，并在结果里给出计数——"测过没发现"与
   "没能测"因此可区分。
"""
from __future__ import annotations

import requests
import pytest

from webvuln.contracts.authz import EgressDenied
from webvuln.contracts.detector import BaseDetector
from webvuln.contracts.transport import Transport, TransportError
from webvuln.detector.engine import DetectorEngine
from webvuln.detector.sqli import SQLiDetector
from webvuln.infrastructure.transport import RequestsTransport
from webvuln.models.schemas import (
    HttpSpec, ResponseSnapshot, TargetRegistration, now_iso,
)


class _RaisingDetector(BaseDetector):
    """模拟"检测器自己写错了"：不是网络问题，是代码问题。"""

    name = "broken_detector_v1"
    vuln_types = SQLiDetector.vuln_types

    def detect(self, gateway, target, base, scan_id):
        raise TypeError("参数名拼错了：specy.params")


class _HealthyDetector(BaseDetector):
    name = "healthy_detector_v1"
    vuln_types = SQLiDetector.vuln_types

    def detect(self, gateway, target, base, scan_id):
        return []


class _GatewayStub:
    """只回一个固定响应，让探测不触碰真实网络。"""

    def send(self, spec):
        return ResponseSnapshot(status_code=200, body="ok")

    def send_attack(self, spec):
        return self.send(spec)


def _target() -> TargetRegistration:
    return TargetRegistration(id="t1", url="http://t.example.com",
                              base_params={"q": "book"},
                              submitted_by="sub1", submitted_at=now_iso())


# ---------------------------------------------------------------- 引擎层
def test_broken_detector_is_recorded_not_swallowed():
    engine = DetectorEngine(_GatewayStub(), [_RaisingDetector()])
    engine.run(_target(), "s1")

    assert len(engine.faults) == 1
    fault = engine.faults[0]
    assert fault["detector"] == "broken_detector_v1"
    assert "TypeError" in fault["error"]
    assert fault["parameters"] == ["q"]


def test_broken_detector_does_not_block_others():
    engine = DetectorEngine(_GatewayStub(), [_RaisingDetector(), _HealthyDetector()])
    engine.run(_target(), "s1")
    assert len(engine.faults) == 1
    assert engine.faults[0]["detector"] == "broken_detector_v1"


def test_faults_are_reset_between_runs():
    engine = DetectorEngine(_GatewayStub(), [_RaisingDetector()])
    engine.run(_target(), "s1")
    engine.run(_target(), "s2")
    assert len(engine.faults) == 1, "上一次扫描的异常不能带进下一次"


# ------------------------------------------------------------ 检测器自身口径
class _FailingGateway:
    def __init__(self, exc: Exception):
        self.exc = exc

    def send(self, spec):
        raise self.exc


@pytest.mark.parametrize("exc", [EgressDenied("超出授权范围"), TransportError("连接中断")])
def test_probe_failures_are_skipped_inside_detector(exc):
    """出口拒绝与传输失败：这个参数这次测不了，跳过是正确行为。"""
    base = HttpSpec(url="http://t.example.com", params={"q": "book"})
    assert SQLiDetector().detect(_FailingGateway(exc), _target(), base, "s1") == []


def test_programming_error_is_not_swallowed_inside_detector():
    """检测器内部不再兜泛异常：写错了就往上传，交给引擎留痕。"""
    base = HttpSpec(url="http://t.example.com", params={"q": "book"})
    with pytest.raises(TypeError):
        SQLiDetector().detect(_FailingGateway(TypeError("boom")), _target(), base, "s1")


# -------------------------------------------------------------- 传输层翻译
def test_requests_transport_translates_failure_to_transport_error(monkeypatch):
    """requests 的异常必须翻译成契约层的 TransportError。

    否则检测器 import 不到 requests（ADR-0002 单出口），`except PROBE_FAILURES`
    一个都接不住，只能又退回 `except Exception`。
    """
    def _boom(*args, **kwargs):
        raise requests.ConnectionError("connection reset")

    monkeypatch.setattr(requests.Session, "request", _boom)
    with pytest.raises(TransportError) as excinfo:
        RequestsTransport().send(HttpSpec(url="http://t.example.com", params={"q": "book"}))
    assert "ConnectionError" in str(excinfo.value)


# ------------------------------------------------------------- 证据链留痕
def test_scan_records_detector_fault_in_evidence(container, approved_target):
    """扫描结果要把"没能测"写进证据与结果，而不是表现为"安全"。"""
    from webvuln.detector.engine import DetectorEngine as _Engine

    container.pipeline.engine = _Engine(container.gateway, [_RaisingDetector()])
    result = container.pipeline.run_scan(approved_target.id, "sub1")

    assert result["detector_faults"] == 1
    kinds = [record.kind for record in container.evidence.for_scan(result["scan_id"])]
    assert "detector_fault" in kinds


def test_healthy_scan_reports_zero_faults(container, approved_target):
    result = container.pipeline.run_scan(approved_target.id, "sub1")
    assert result["detector_faults"] == 0
