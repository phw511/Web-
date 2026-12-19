"""P0 回归：验证攻击"未复现"不得写成 REJECTED。

检测器报了候选、攻击函数没打中，原因可能是载荷不适配、动态页面、WAF 干预——
这些都不是"漏洞不存在"的否证证据。v1.1.0 起自动路径未复现落 INCONCLUSIVE，
按计划书 5.3 不签署；只有人工明确否决才落 REJECTED。
"""
from __future__ import annotations

from webvuln.config import Settings
from webvuln.container import Container
from webvuln.models.schemas import CandidateState, ResponseSnapshot, Role


class _NeverMatchesTransport:
    """检测阶段报出 SQLi 候选，攻击复验阶段却打不中——模拟载荷不适配。

    检测器走 gateway.send()（context=probe），攻击函数走 send_attack()
    （context=attack）。利用这个标记让两条链路给出不同响应，才能构造
    "有候选但复验未复现"这个语义测试场景。
    """

    def __init__(self):
        self.requests = []

    def send(self, spec) -> ResponseSnapshot:
        self.requests.append(spec)
        q = spec.params.get("q", "")
        if spec.context != "attack" and q.endswith("'"):
            return ResponseSnapshot(
                status_code=500,
                body="You have an error in your SQL syntax near quote")
        return ResponseSnapshot(status_code=200, body="<html><p>Welcome to shop</p></html>")


def _container(tmp_path, **over):
    settings = Settings(db_path=str(tmp_path / "app.db"),
                        evidence_dir=str(tmp_path / "evidence"),
                        jwt_secret="t",
                        # v1.1.5：全量检测器探测请求计入预算，本组用例不测预算
                        max_attack_requests_per_target=200, **over)
    c = Container(settings)
    c.transport = _NeverMatchesTransport()
    c.gateway.transport = c.transport
    c.users.create("admin", "admin123", Role.ADMIN)
    c.users.create("sub", "subpass1", Role.SUBMITTER)
    reg = c.authorizer.submit_target(
        "sub", "http://safe.example.com", ["/"], {"q": "book"}, "静态页对照")
    c.authorizer.approve_target("admin", reg.id, "ok")
    return c, reg


def test_unreproduced_auto_conclusion_is_inconclusive(tmp_path):
    c, reg = _container(tmp_path)
    result = c.pipeline.run_scan(reg.id, "sub")
    rows = c.conclusions.list(result["scan_id"])
    assert rows, "静态页不应产生 CONFIRMED，但候选应已走到结论阶段"
    for row in rows:
        if row["decided_by"].startswith("agent:"):
            assert row["state"] == CandidateState.INCONCLUSIVE.value, row
            assert row["evidence_level"] == "Observed"


def test_inconclusive_cannot_be_signed(tmp_path):
    c, reg = _container(tmp_path)
    result = c.pipeline.run_scan(reg.id, "sub")
    for row in c.conclusions.list(result["scan_id"]):
        if row["state"] == CandidateState.INCONCLUSIVE.value:
            import pytest
            with pytest.raises(Exception):
                c.pipeline.sign_conclusion("admin", row["id"], "不该签")


def test_human_reject_still_yields_rejected(tmp_path):
    """人工明确否决仍落 REJECTED——语义区分必须保留。"""
    settings = Settings(db_path=str(tmp_path / "app.db"),
                        evidence_dir=str(tmp_path / "evidence"),
                        jwt_secret="t")
    c = Container(settings)
    c.transport = _NeverMatchesTransport()
    c.gateway.transport = c.transport
    c.users.create("admin", "admin123", Role.ADMIN)
    c.users.create("sub", "subpass1", Role.SUBMITTER)
    reg = c.authorizer.submit_target(
        "sub", "http://safe.example.com", ["/"], {"q": "book"}, "静态页对照")
    c.authorizer.approve_target("admin", reg.id, "ok")
    c.pipeline.run_scan(reg.id, "sub")

    pending = c.scans.pending_decisions()
    if pending:
        con = c.pipeline.execute_approved(
            "admin", pending[0]["decision_id"], "reject",
            "人工判断该验证动作不适合执行", actor_role="admin")
        assert con.state.value == CandidateState.REJECTED.value
