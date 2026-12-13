import pytest

from webvuln.lab.semantic_site import SemanticSite
from webvuln.models.schemas import CandidateState


def test_full_pipeline_low_risk(container, approved_target):
    result = container.pipeline.run_scan(approved_target.id, "sub1")
    assert result["candidates"] == 1
    assert result["auto_executed"] == 1
    con = container.db.one("SELECT * FROM conclusions")
    assert con["state"] == CandidateState.CONFIRMED.value
    assert con["evidence_level"] == "Reproduced"
    replay = container.pipeline.replay(result["scan_id"])
    assert replay["verified"] is True
    kinds = [t["kind"] for t in replay["timeline"]]
    # v1.1.0 起扫描以发现阶段开场（discovery 记录爬到的端点/参数），
    # 其余事件顺序不变。用过滤后的序列断言核心状态机，另单独断言 discovery。
    assert kinds[0] == "scan_start"
    assert kinds[1] == "discovery"
    assert kinds[2:] == ["decision", "approval",
                         "attack_request", "attack_response", "state_change"]


def test_negative_target_rejected(container):
    from tests.conftest import inert_site

    # 语义站点 + 惰性参数：站点真的没有洞，扫描必须零候选（不是桩说"我没洞"）
    container.gateway.transport = inert_site()
    reg = container.authorizer.submit_target(
        "sub1", "http://safe.example.com", ["/"], {"q": "1"}, "对照站点")
    container.authorizer.approve_target("app1", reg.id, "ok")
    result = container.pipeline.run_scan(reg.id, "sub1")
    assert result["candidates"] == 0


def test_sign_confirmed_conclusion(container, approved_target):
    container.pipeline.run_scan(approved_target.id, "sub1")
    con = container.db.one("SELECT * FROM conclusions")
    container.pipeline.sign_conclusion("sig1", con["id"], "证据链完整，签署")
    signed = container.db.one("SELECT * FROM conclusions WHERE id=?", (con["id"],))
    assert signed["signed_by"] == "sig1"


def test_sign_inconclusive_forbidden(container):
    # 只暴露 LFI（中危）、不触发 SQLi/XSS 的语义站点：`page` 真的当路径拼接，
    # 其余参数惰性、输出一律转义。run_scan 产出 1 个中危候选，按分级策略
    # 不自动执行、转人工审批。
    container.gateway.transport = SemanticSite({"page": "path"},
                                               base_url="http://lfi.example.com")
    reg = container.authorizer.submit_target(
        "sub1", "http://lfi.example.com", ["/"], {"page": "home", "q": "book"},
        "LFI 靶场")
    container.authorizer.approve_target("app1", reg.id, "ok")
    result = container.pipeline.run_scan(reg.id, "sub1")
    assert result["candidates"] == 1
    assert result["pending_approval"] == 1  # 中危不自动执行

    dec = container.db.one(
        "SELECT * FROM decisions WHERE risk_level='medium'")
    container.pipeline.execute_approved(
        "app1", dec["id"], "reject", "暂不验证")
    con = container.db.one("SELECT * FROM conclusions")
    assert con["state"] == "INCONCLUSIVE"
    with pytest.raises(Exception):
        container.pipeline.sign_conclusion("sig1", con["id"], "x")
