"""v1.1.6：对照实验 A 组代码审核意见（第 2/3/4/5/6/7 条）的回归测试。

逐条对应：

2. 发现阶段 `BudgetExceeded` 不得被 `except Exception: continue` 吞掉；
3. 轮次上限由编排层兜底——未注入预算的 Agent 也绕不过 10 轮；
4. 审批时预算已用尽：候选落 INCOMPLETE 并留痕，路由返回 409 而非 500；
5. 回执 §4 的重试口径与实现一致（2 次重试 / 3 次尝试 / 2s→4s）——
   见 test_contract_v115.py 的既有用例，本次在回执文本侧对齐；
6. 评测报告单列覆盖度：范围外样本仍按 §7.1 计入 FN/TN，但能在
   `COVERAGE` / `IN_SCOPE_METRICS` 里看到，不再静默稀释召回率；
7. 至少一条端到端用例跑在正式 50 次上限下（不再是 200 的放宽夹具）。
"""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from webvuln.agent.rule_agent import RuleAgent
from webvuln.budget import BudgetExceeded
from webvuln.config import Settings
from webvuln.container import Container
from webvuln.contracts.attack import REJECT_FUNCTION
from webvuln.discovery.crawler import ScopeCrawler
from webvuln.models.schemas import AttackDecision, ResponseSnapshot
from webvuln.web.app import create_app

from tests.conftest import auth_headers


class ComboTransport:
    """同时带 SQLi 布尔差异与 XSS 未转义反射的构造靶场（两个候选）。"""

    def __init__(self):
        self.requests = []

    def send(self, spec) -> ResponseSnapshot:
        self.requests.append(spec)
        q = spec.params.get("q", "")
        if "'1'='2" in q:
            return ResponseSnapshot(status_code=200, body="Empty.")
        if "wvxss7k<svg>" in q:
            return ResponseSnapshot(status_code=200, body=f"Echo: {q} rendered.")
        return ResponseSnapshot(status_code=200,
                                body="Welcome. Items: book, pen, cup, desk.")


class LfiVulnerableTransport:
    """只暴露 LFI（中危），用于审批路径。"""

    def __init__(self):
        self.requests = []

    def send(self, spec):
        self.requests.append(spec)
        if "../../../../etc/passwd" in spec.params.get("q", ""):
            return ResponseSnapshot(
                status_code=200,
                body="root:x:0:0:root:/root:/bin/bash\nwww-data:x:33:33::/var/www",
            )
        return ResponseSnapshot(status_code=200, body="Welcome. page rendered.")


class NoBudgetAgent:
    """故意不调用 `check_round` 的第三方 Agent：用来验证编排层兜底。"""

    def __init__(self):
        self.calls = 0

    def decide(self, candidate, registry, context=None) -> AttackDecision:
        self.calls += 1
        return AttackDecision(
            id=f"dec-noBudget-{self.calls}",
            candidate_id=candidate.id,
            function_name=REJECT_FUNCTION,
            reason="测试用：不下发攻击，只验证轮次兜底",
            expected_result="",
            decision_source="test",
        )


def _make_container(tmp_path, transport, **over):
    settings = Settings(db_path=str(tmp_path / "app.db"),
                        evidence_dir=str(tmp_path / "evidence"),
                        jwt_secret="test-only-secret-0123456789abcdef", **over)
    c = Container(settings)
    c.transport = transport
    c.gateway.transport = transport
    from webvuln.models.schemas import Role
    for u, p, r in [("admin", "admin123", Role.ADMIN),
                    ("sub1", "subpass1", Role.SUBMITTER),
                    ("app1", "apppass1", Role.APPROVER),
                    ("sig1", "sigpass1", Role.SIGNER)]:
        c.users.create(u, p, r)
    reg = c.authorizer.submit_target(
        "sub1", "http://vuln.example.com", ["/"], {"q": "book"}, "构造靶场")
    c.authorizer.approve_target("app1", reg.id, "ok")
    return c, c.authorizer.get_target(reg.id)


# --------------------------------------------------------------- 第 2 条：发现阶段
class _BudgetBoomGateway:
    """第 2 页起预算超限的出口桩。"""

    def __init__(self, pages_ok: int = 0):
        self.pages_ok = pages_ok
        self.calls = 0

    def send(self, spec):
        self.calls += 1
        if self.calls > self.pages_ok:
            raise BudgetExceeded("requests", 50, "请求已达上限 50")
        return ResponseSnapshot(status_code=200,
                                body='<a href="/a?q=1">a</a><a href="/b?q=2">b</a>')


class _FakeTarget:
    url = "http://vuln.example.com"
    base_params = {"q": "book"}


def test_crawler_propagates_budget_exceeded():
    """发现阶段超限必须上抛：此前 `except Exception: continue` 会把停样本吞成跳过。"""
    crawler = ScopeCrawler(Settings(), _BudgetBoomGateway(pages_ok=1))
    with pytest.raises(BudgetExceeded):
        crawler.discover(_FakeTarget())


def test_crawler_still_skips_ordinary_failures():
    """普通异常（出口拒绝/网络错误）仍按"跳过该页"处理，不能被本次修改打回全局。"""

    class _BrokenGateway:
        def send(self, spec):
            raise OSError("connection refused")

    crawler = ScopeCrawler(Settings(), _BrokenGateway())
    assert crawler.discover(_FakeTarget()) != []      # 种子端点仍在


# --------------------------------------------------------------- 第 3 条：轮次兜底
def test_round_limit_enforced_for_agent_without_budget(tmp_path):
    c, target = _make_container(tmp_path, ComboTransport(),
                                llm_rounds_per_target=1,
                                max_attack_requests_per_target=200)
    agent = NoBudgetAgent()
    c.pipeline.agent = agent
    result = c.pipeline.run_scan(target.id, "sub1")

    assert result["candidates"] == 2
    assert agent.calls == 1, "第 2 个候选不得再下发决策（轮次已满）"
    assert "轮次" in result["budget_stopped"]
    assert c.db.one("SELECT status FROM scans WHERE id=?", (result["scan_id"],))["status"] \
        == "stopped_budget"


def test_round_limit_not_double_counted_when_agent_accounts(tmp_path):
    """Agent 自己记账时，兜底不得再记一次（否则正式 10 轮会被砍半）。"""
    c, target = _make_container(tmp_path, ComboTransport(),
                                llm_rounds_per_target=2,
                                max_attack_requests_per_target=200)
    c.pipeline.agent = RuleAgent(budget=c.budget)     # 每轮自己 check_round
    result = c.pipeline.run_scan(target.id, "sub1")

    assert result["candidates"] == 2
    assert c.budget.snapshot(result["scan_id"])["rounds_used"] == 2


# --------------------------------------------------------------- 第 4 条：审批预算
def _prepare_pending_lfi(c):
    reg = c.authorizer.submit_target(
        "sub1", "http://lfi.example.com", ["/"], {"q": "home"}, "LFI 靶场")
    c.authorizer.approve_target("app1", reg.id, "授权材料齐全")
    result = c.pipeline.run_scan(reg.id, "sub1")
    decision = c.db.one("SELECT * FROM decisions WHERE risk_level='medium'")
    return result, decision


def test_approval_after_budget_exhausted_concludes_incomplete(tmp_path):
    # 先放宽（全量检测器本身就超过 50 条，见第 7 条用例），把预算问题精确定位到
    # 审批阶段：检测成功后把上限压到"已用量"，再点批准。
    c, _ = _make_container(tmp_path, LfiVulnerableTransport(),
                           max_attack_requests_per_target=200)
    result, decision = _prepare_pending_lfi(c)
    assert decision is not None

    used = c.budget.snapshot(result["scan_id"])["requests_used"]
    # 把上限压到"已用量"：下一次攻击请求必然超限
    c.settings.max_attack_requests_per_target = used

    with pytest.raises(BudgetExceeded):
        c.pipeline.execute_approved(
            "app1", decision["id"], "approve", "靶场放行",
            actor_role="approver")

    row = c.db.one("SELECT * FROM conclusions WHERE candidate_id=? ORDER BY rowid DESC",
                   (decision["candidate_id"],))
    assert row["state"] == "INCOMPLETE"
    assert row["decided_by"] == "system:budget"
    kinds = [r.kind for r in c.evidence.for_scan(result["scan_id"])]
    assert "budget_exceeded" in kinds
    # 候选不能继续挂在待审批里（那正是"卡在 pending"的病根）
    assert c.scans.pending_decisions() == []
    assert c.evidence.verify_scan(result["scan_id"]) is True


def test_approval_api_maps_budget_exceeded_to_409(container):
    container.transport = LfiVulnerableTransport()
    container.gateway.transport = container.transport
    result, decision = _prepare_pending_lfi(container)
    assert decision is not None
    used = container.budget.snapshot(result["scan_id"])["requests_used"]
    container.settings.max_attack_requests_per_target = used

    client = TestClient(create_app(container.settings, container=container))
    headers = auth_headers(container, "app1", "apppass1")
    resp = client.post("/api/approvals", json={
        "decision_id": decision["id"], "action": "approve", "reason": "靶场放行",
    }, headers=headers)
    assert resp.status_code == 409
    assert "预算" in resp.json()["detail"]


# --------------------------------------------------------------- 第 6 条：覆盖度
def test_out_of_scope_samples_are_reported_not_silently_diluted(container,
                                                                approved_target):
    result = container.pipeline.run_scan(approved_target.id, "sub1")
    container.evaluations.load_truth_entries([
        {"vuln_type": "sqli", "endpoint": "/", "parameter": "q", "is_vulnerable": True},
        {"vuln_type": "lfi", "endpoint": "/", "parameter": "file",
         "is_vulnerable": True},
    ], "unit")
    container.evaluations.vuln_scope = ["sqli"]

    evaluation = container.evaluations.evaluate(result["scan_id"], "unit")
    metrics = evaluation["metrics"]

    # 混淆矩阵口径不变：范围外的那条照样算 FN（§7.1 逐样本四态）
    assert metrics["TP"] == 1 and metrics["FN"] == 1
    coverage = metrics["COVERAGE"]
    assert coverage["vuln_scope"] == ["sqli"]
    assert coverage["in_scope"] == 1 and coverage["out_of_scope"] == 1
    assert len(coverage["out_of_scope_samples"]) == 1
    # 只看范围内的同套指标：FN=0，说明"漏报"完全来自未覆盖类型
    assert metrics["IN_SCOPE_METRICS"]["FN"] == 0
    assert metrics["IN_SCOPE_METRICS"]["RECALL"] == 1.0
    flags = {s["sample_id"]: s["in_scope"] for s in evaluation["per_sample"]}
    assert sorted(flags.values()) == [False, True]


def test_coverage_absent_scope_marks_everything_in_scope(container, approved_target):
    result = container.pipeline.run_scan(approved_target.id, "sub1")
    container.evaluations.load_truth_entries([
        {"vuln_type": "sqli", "endpoint": "/", "parameter": "q", "is_vulnerable": True},
    ], "unit")
    coverage = container.evaluations.evaluate(
        result["scan_id"], "unit")["metrics"]["COVERAGE"]
    assert coverage["vuln_scope"] == "全量"
    assert coverage["out_of_scope"] == 0


# --------------------------------------------------------------- 第 7 条：默认 50 上限
def test_end_to_end_scan_never_exceeds_formal_50_request_cap(tmp_path):
    """正式上限（50）下跑完整流水线：可以停，但不能崩、更不能超发。"""
    transport = ComboTransport()
    c, target = _make_container(tmp_path, transport)      # 不覆盖上限，用默认 50
    assert c.settings.max_attack_requests_per_target == 50

    result = c.pipeline.run_scan(target.id, "sub1")

    assert result["status"] in ("finished", "completed", "stopped_budget")
    assert len(transport.requests) <= 50
    if result["status"] == "stopped_budget":
        assert "请求" in result["budget_stopped"]
        kinds = [r.kind for r in c.evidence.for_scan(result["scan_id"])]
        assert "budget_exceeded" in kinds
    assert c.evidence.verify_scan(result["scan_id"]) is True

