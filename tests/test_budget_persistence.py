"""v1.1.13：预算暂停状态落库与重启校准。"""
from __future__ import annotations

from webvuln.budget import BudgetGuard
from webvuln.config import Settings
from webvuln.container import Container
from webvuln.db.database import Database
from webvuln.infrastructure.repositories import BudgetStateRepository
from webvuln.lab.semantic_site import SemanticSite


def _setup(tmp_path):
    settings = Settings(
        db_path=str(tmp_path / "app.db"),
        evidence_dir=str(tmp_path / "evidence"),
        jwt_secret="test-only-secret-0123456789abcdef",
        max_attack_requests_per_target=200,
    )
    db = Database(settings.db_path)
    repo = BudgetStateRepository(db)
    return settings, db, repo


def test_paused_state_survives_restart_and_offline_wait_is_not_charged(tmp_path):
    settings, db, repo = _setup(tmp_path)
    guard = BudgetGuard(settings, store=repo)
    guard.start_scan("s1", "http://a/")
    guard.check_round("s1")
    guard.charge_request("http://a/", "s1")
    guard.pause_scan("s1")
    before = guard.snapshot("s1")
    remaining_before = guard.remaining_seconds("s1")
    row = db.one("SELECT * FROM budget_state WHERE scan_id='s1'")
    assert row is not None and row["paused_at_wall"] is not None
    assert row["rounds"] == 1 and row["requests"] == 1

    # 模拟"暂停后进程退出、过了 120 秒才重启"：墙钟 paused_at 在 120s 前
    db.execute("UPDATE budget_state SET paused_at_wall = paused_at_wall - 120 WHERE scan_id='s1'")

    # 新实例（重启）：暂停状态与已用轮次/请求从库里恢复，活跃耗时不含停机时间
    restarted = BudgetGuard(settings, store=repo)
    after = restarted.snapshot("s1")
    assert after is not None
    assert after["rounds_used"] == before["rounds_used"] == 1
    assert after["requests_used"] == before["requests_used"] == 1
    assert after["paused_seconds"] == 0.0
    assert after["elapsed_seconds"] == pytest_approx(before["elapsed_seconds"])
    remaining_after = restarted.remaining_seconds("s1")
    assert remaining_after == pytest_approx(remaining_before, abs_tol=1.5)

    # 重启后审批到达：恢复计时，暂停时长补回截止时刻，剩余时间不因审批/停机缩水
    delta = restarted.resume_scan("s1")
    assert delta < 1.0                      # 停机时间未被补进活跃耗时
    assert restarted.remaining_seconds("s1") == pytest_approx(remaining_after, abs_tol=0.5)
    saved = db.one("SELECT * FROM budget_state WHERE scan_id='s1'")
    assert saved["paused_at_wall"] is None

    # 再次重启：恢复后（未暂停）的计数仍然保留
    again = BudgetGuard(settings, store=repo)
    snap = again.snapshot("s1")
    assert snap["rounds_used"] == 1 and snap["requests_used"] == 1
    assert snap["elapsed_seconds"] == pytest_approx(after["elapsed_seconds"], abs_tol=1.5)


def test_rounds_and_requests_persist_across_guard_instances(tmp_path):
    settings, db, repo = _setup(tmp_path)
    guard = BudgetGuard(settings, store=repo)
    guard.start_scan("s2", "http://b/")
    guard.check_round("s2")
    guard.check_round("s2")
    guard.charge_request("http://b/", "s2")
    fresh = BudgetGuard(settings, store=repo)
    snap = fresh.snapshot("s2")
    assert snap["rounds_used"] == 2 and snap["requests_used"] == 1

    # 持久化的同时，审批暂停也通过 Container 的真实装配生效
    from webvuln.models.schemas import Role

    c = Container(settings)
    site = SemanticSite({"page": "path"}, base_url="http://lfi.example.com")
    c.gateway.transport = site
    c.transport = site
    c.users.create("sub1", "subpass1", Role.SUBMITTER)
    c.users.create("app1", "apppass1", Role.APPROVER)
    reg = c.authorizer.submit_target(
        "sub1", "http://lfi.example.com", ["/"], {"page": "home", "q": "book"}, "LFI")
    c.authorizer.approve_target("app1", reg.id, "ok")
    result = c.pipeline.run_scan(reg.id, "sub1")
    assert result["pending_approval"] == 1
    sid = result["scan_id"]
    row = c.db.one("SELECT * FROM budget_state WHERE scan_id=?", (sid,))
    assert row is not None and row["paused_at_wall"] is not None

    # 模拟重启（新建 Container，同一库）：预算状态恢复，审批仍可正常执行
    c2 = Container(settings)
    snap = c2.budget.snapshot(sid)
    assert snap["rounds_used"] >= 1 and snap["requests_used"] >= 1
    assert snap["elapsed_seconds"] is not None
    decision = c.db.one("SELECT * FROM decisions WHERE risk_level='medium'")
    conclusion = c2.pipeline.execute_approved(
        "app1", decision["id"], "reject", "暂不验证", actor_role="approver")
    assert conclusion.state.value == "INCONCLUSIVE"


# 轻量近似断言：避免浮点比较受执行环境抖动影响
def pytest_approx(value, abs_tol=1.0):
    class _Approx:
        def __eq__(self, other):
            return abs(float(other) - float(value)) <= abs_tol
    return _Approx()
