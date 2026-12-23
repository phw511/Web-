"""CR-2026-002 CR-01 回归钉（v1.1.11）：LLM reject 结论语义与签署门槛。

书面确认口径（CR-01 R1/R2）：
- Agent 的 reject（不验证）决策不执行攻击、不耗攻击请求，结论落 INCONCLUSIVE
  （证据不足），decided_by 记 `agent:<source>-reject`，对外映射 INCONCLUSIVE；
  不再落 REJECTED（已排除）；报告中单列 agent_reject 计数；
- 签署门槛：仅 CONFIRMED/REJECTED 且该候选存在至少一条 attack 执行证据
  （attack_runs 有记录）才允许签署；无攻击证据的结论调用签署接口返回 400，
  结论列表的 `has_attack_evidence` 为 False（前端据此不显示「签署」按钮）。
"""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from tests.conftest import auth_headers, vulnerable_site
from webvuln.config import Settings
from webvuln.container import Container
from webvuln.contracts.attack import REJECT_FUNCTION
from webvuln.contracts.authz import AuthorizationError
from webvuln.evidence.keygen import (
    generate_evidence_master_key, generate_signing_keypair,
)
from webvuln.models.schemas import AttackDecision, CandidateState, Role
from webvuln.web.app import create_app


class _RejectAgent:
    """永远返回 reject（不验证）决策的 Agent 桩；decision_source=rule。"""

    def __init__(self):
        self.calls = 0

    def decide(self, candidate, registry, context=None) -> AttackDecision:
        self.calls += 1
        return AttackDecision(
            id=f"dec-reject-{self.calls}", candidate_id=candidate.id,
            function_name=REJECT_FUNCTION, reason="证据不足，不验证",
            expected_result="", decision_source="rule",
        )


def _container(tmp_path, agent=None):
    private_key, public_key = generate_signing_keypair()
    settings = Settings(
        db_path=str(tmp_path / "app.db"),
        evidence_dir=str(tmp_path / "evidence"),
        jwt_secret="test-only-secret-0123456789abcdef",
        evidence_master_keys_json=generate_evidence_master_key("test-v1"),
        evidence_active_key_id="test-v1",
        signing_private_key=private_key,
        signing_public_key=public_key,
        max_attack_requests_per_target=200,
    )
    c = Container(settings)
    c.transport = vulnerable_site()
    c.gateway.transport = c.transport
    if agent is not None:
        c.pipeline.agent = agent
    for username, password, role in [
        ("admin", "admin123", Role.ADMIN),
        ("sub1", "subpass1", Role.SUBMITTER),
        ("app1", "apppass1", Role.APPROVER),
        ("sig1", "sigpass1", Role.SIGNER),
    ]:
        c.users.create(username, password, role)
    reg = c.authorizer.submit_target(
        "sub1", "http://vuln.example.com", ["/"], {"q": "book"}, "CR-01 测试靶场")
    c.authorizer.approve_target("app1", reg.id, "授权材料齐全")
    return c, reg.id


def _client(container):
    return TestClient(create_app(container.settings, container=container))


def _conclusion_kinds(c, scan_id):
    return [r.kind for r in c.evidence.for_scan(scan_id)]


# ------------------------------------------------------------ 1. reject → INCONCLUSIVE
def test_reject_yields_inconclusive_and_spends_no_attack_request(tmp_path):
    c, target_id = _container(tmp_path, agent=_RejectAgent())
    result = c.pipeline.run_scan(target_id, "sub1")

    assert result["candidates"] == 1
    assert result["agent_reject"] == 1 and result["rejected"] == 1
    assert result["auto_executed"] == 0 and result["pending_approval"] == 0

    # 不耗攻击请求：站点的请求记录里没有任何 context=attack 的请求
    assert all(r.context != "attack" for r in c.transport.requests)
    kinds = _conclusion_kinds(c, result["scan_id"])
    assert "decision" in kinds and "state_change" in kinds
    assert "attack_request" not in kinds and "attack_response" not in kinds

    con = c.db.one("SELECT * FROM conclusions")
    assert con["state"] == CandidateState.INCONCLUSIVE.value
    assert con["decided_by"] == "agent:rule-reject"
    assert c.db.one("SELECT COUNT(*) AS n FROM conclusions WHERE state='REJECTED'")["n"] == 0
    assert c.db.one("SELECT COUNT(*) AS n FROM attack_runs")["n"] == 0

    # 报告：对外 INCONCLUSIVE，agent_reject 单列
    summary = c.reporter.summary(result["scan_id"])
    assert summary["findings"][0]["external_status"] == "INCONCLUSIVE"
    assert summary["metrics"]["agent_reject"] == 1
    assert summary["metrics"]["REJECTED"] == 0
    assert "不验证(agent_reject)=1" in c.reporter.render(result["scan_id"], "md")

    # 结论列表：无攻击证据 → has_attack_evidence=False（前端不显示签署按钮）
    rows = c.conclusions.list(result["scan_id"])
    assert rows[0]["has_attack_evidence"] is False


# -------------------------------------------- 2. 无 attack 证据的 REJECTED 签署 → 400
def test_signing_legacy_rejected_without_attack_evidence_returns_400(tmp_path):
    c, target_id = _container(tmp_path, agent=_RejectAgent())
    c.pipeline.run_scan(target_id, "sub1")
    con = c.db.one("SELECT * FROM conclusions")
    # 模拟历史遗留：v1.1.11 之前 reject 决策落下的 REJECTED（没有 attack_runs 行）
    c.db.execute("UPDATE conclusions SET state='REJECTED' WHERE id=?", (con["id"],))
    assert c.scans.has_attack_evidence(con["candidate_id"]) is False

    client = _client(c)
    sig = auth_headers(c, "sig1", "sigpass1")
    resp = client.post(f"/api/conclusions/{con['id']}/sign",
                       json={"note": "历史结论补签"}, headers=sig)
    assert resp.status_code == 400
    assert "攻击执行证据" in resp.text
    row = c.conclusions.get(con["id"])
    assert row["signed_by"] is None and not row["signature"]


# ----------------------------------- 3. 有 attack 证据的 REJECTED 可正常签署（Ed25519）
def test_rejected_with_attack_evidence_can_be_signed(tmp_path):
    c, target_id = _container(tmp_path)      # 默认规则 Agent：SQLi 候选走攻击验证
    result = c.pipeline.run_scan(target_id, "sub1")
    assert c.db.one("SELECT COUNT(*) AS n FROM attack_runs")["n"] >= 1
    con = c.db.one("SELECT * FROM conclusions")
    # 人为改成 REJECTED：该候选确实执行过验证攻击（有 attack 证据），签署应放行
    c.db.execute("UPDATE conclusions SET state='REJECTED' WHERE id=?", (con["id"],))
    assert c.scans.has_attack_evidence(con["candidate_id"]) is True

    client = _client(c)
    sig = auth_headers(c, "sig1", "sigpass1")
    resp = client.post(f"/api/conclusions/{con['id']}/sign",
                       json={"note": "攻击已执行未命中，复核后排除"}, headers=sig)
    assert resp.status_code == 200
    row = c.conclusions.get(con["id"])
    assert row["signed_by"] == "sig1" and row["signature"]

    listed = client.get("/api/conclusions", params={"scan_id": result["scan_id"]},
                        headers=sig).json()
    assert listed[0]["has_attack_evidence"] is True
    manifest = c.evidence.manifest()
    assert manifest["signatures_valid"] is True
    assert manifest["signatures"][0]["valid"] is True


# ------------------------------------------------ 4. 历史无证据 REJECTED 不可签署（服务层）
def test_legacy_rejected_without_evidence_cannot_be_signed_at_service_layer(tmp_path):
    c, target_id = _container(tmp_path, agent=_RejectAgent())
    c.pipeline.run_scan(target_id, "sub1")
    con = c.db.one("SELECT * FROM conclusions")
    c.db.execute("UPDATE conclusions SET state='REJECTED' WHERE id=?", (con["id"],))

    with pytest.raises(AuthorizationError) as excinfo:
        c.pipeline.sign_conclusion("sig1", con["id"], "强行签署")
    assert "攻击执行证据" in str(excinfo.value)
    row = c.conclusions.get(con["id"])
    assert row["signed_by"] is None and not row["signature"]
    assert c.evidence.manifest()["signatures"] == []