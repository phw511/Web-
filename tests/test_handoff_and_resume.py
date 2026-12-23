"""跨轮交接与续跑：审批人离线堆积时，证据链如何支撑下一轮 AI Agent。

覆盖：
- 正例：待审批目标/批次 + 中高危决策进入结构化快照，带证据锚点与所需角色；
- 正例：run_scan 在出现 pending 时自动固化 handoff 记录；幂等写入与堆积变化追踪；
- 负例：交接动作绝不代批（pending 不减、approvals/attack_runs 不增）；
- 负例：篡改链内 handoff 记录必须被 verify() 发现。
"""
from __future__ import annotations

import json

from fastapi.testclient import TestClient

from webvuln.application.handoff_service import HANDOFF_SCAN_ID
from webvuln.cli import _cmd_handoff
from webvuln.lab.semantic_site import SemanticSite
from webvuln.web.app import create_app
from tests.conftest import auth_headers


def _prepare_pending_decision(container):
    """只暴露中危 LFI 的语义站点：run_scan 后留下 1 条待审批决策。"""
    container.gateway.transport = SemanticSite({"page": "path"},
                                               base_url="http://lfi.example.com")
    reg = container.authorizer.submit_target(
        "sub1", "http://lfi.example.com", ["/"], {"page": "home", "q": "book"},
        "LFI 靶场",
    )
    container.authorizer.approve_target("app1", reg.id, "授权材料齐全")
    result = container.pipeline.run_scan(reg.id, "sub1")
    assert result["pending_approval"] == 1
    return result


def test_snapshot_lists_pending_targets_and_decisions_with_anchors(container):
    _prepare_pending_decision(container)
    container.authorizer.submit_target(
        "sub1", "http://pending.example.com", ["/"], {"q": "book"},
        "等待审批人上线", catalog_batch_id="BATCH-1",
    )
    snap = container.handoff.snapshot()
    assert snap["evidence_verified"] is True
    assert snap["chain_head_hash"]
    assert snap["handoff_digest"]
    assert snap["pending_count"] == 2
    assert len(snap["pending_targets"]) == 1
    assert snap["pending_targets"][0]["required_role"] == "approver"
    assert snap["pending_targets"][0]["catalog_batch_id"] == "BATCH-1"
    assert len(snap["pending_decisions"]) == 1
    dec = snap["pending_decisions"][0]
    assert dec["required_role"] == "approver"
    assert dec["evidence_anchor"]
    assert dec["scan_status"] == "finished"
    assert snap["resume_policy"]["mode"] == "handoff_only"
    assert any("不得代替" in x for x in snap["resume_policy"]["forbidden_actions"])


def test_run_scan_auto_seals_handoff_without_approving(container):
    result = _prepare_pending_decision(container)
    records = container.evidence.for_scan(HANDOFF_SCAN_ID)
    assert len(records) == 1 and records[0].kind == "handoff"
    assert records[0].payload["handoff_digest"] == container.handoff.snapshot()["handoff_digest"]
    assert records[0].payload["backlog"]["pending_decisions"][0]["scan_id"] == result["scan_id"]
    assert container.evidence.verify() is True
    assert container.evidence.verify_scan(result["scan_id"]) is True
    # 交接不是审批：未产生 approvals / attack_runs，待审批决策仍在
    assert container.db.one("SELECT COUNT(*) AS n FROM approvals WHERE kind='attack'")["n"] == 0
    assert container.db.one("SELECT COUNT(*) AS n FROM attack_runs")["n"] == 0
    assert len(container.scans.pending_decisions()) == 1


def test_seal_is_idempotent_and_tracks_backlog_change(container):
    _prepare_pending_decision(container)
    # run_scan 已自动固化一次，手动 seal 不应重复追加
    first = container.handoff.seal()
    assert first["sealed"] is False
    assert first["reason"] == "backlog_unchanged"
    assert len(container.evidence.for_scan(HANDOFF_SCAN_ID)) == 1
    old_digest = first["handoff"]["handoff_digest"]

    decision = container.db.one("SELECT id FROM decisions WHERE risk_level='medium'")
    container.pipeline.execute_approved(
        "app1", decision["id"], "reject", "暂不验证", actor_role="approver")
    # execute_approved 在审批后自动 seal 了新堆积集合
    latest = container.handoff.latest()
    assert latest["payload"]["handoff_digest"] != old_digest
    assert len(container.evidence.for_scan(HANDOFF_SCAN_ID)) == 2
    assert container.handoff.seal()["sealed"] is False
    assert container.evidence.verify() is True


def test_backlog_api_is_readable_by_submitter_and_never_approves(container):
    _prepare_pending_decision(container)
    client = TestClient(create_app(container.settings, container=container))
    headers = auth_headers(container, "sub1", "subpass1")

    resp = client.get("/api/approvals/backlog", headers=headers)
    assert resp.status_code == 200
    body = resp.json()
    assert body["pending_count"] == 1
    assert body["evidence_verified"] is True

    sealed = client.post("/api/approvals/handoff", json={}, headers=headers)
    assert sealed.status_code == 200
    assert sealed.json()["sealed"] is False     # run_scan 已自动固化，幂等不重复写
    assert sealed.json()["evidence_id"]
    assert client.post("/api/approvals/handoff", json={}, headers=headers).json()["sealed"] is False

    # 提交人只读+写交接证据，不能借此推动态势
    assert client.get("/api/approvals/pending", headers=headers).json()
    assert container.db.one("SELECT COUNT(*) AS n FROM approvals WHERE kind='attack'")["n"] == 0
    assert container.db.one("SELECT COUNT(*) AS n FROM attack_runs")["n"] == 0


def test_high_risk_decision_requires_signer_in_backlog(container):
    _prepare_pending_decision(container)
    decision = container.db.one("SELECT id FROM decisions WHERE risk_level='medium'")
    container.db.execute("UPDATE decisions SET risk_level='high' WHERE id=?", (decision["id"],))
    snap = container.handoff.snapshot()
    assert snap["pending_decisions"][0]["required_role"] == "signer"


def test_interleaved_handoff_does_not_break_scan_subchain(container):
    result = _prepare_pending_decision(container)
    decision = container.db.one("SELECT id FROM decisions WHERE risk_level='medium'")
    container.pipeline.execute_approved(
        "app1", decision["id"], "reject", "暂不验证", actor_role="approver")
    # handoff 记录夹在本扫描的 pending_approval 与 approval 之间，
    # 子链校验仍须通过（全局链顺序为唯一真身）
    assert container.evidence.verify_scan(result["scan_id"]) is True
    assert container.evidence.verify() is True


def test_tampering_handoff_record_breaks_chain(container):
    _prepare_pending_decision(container)
    chain_path = container.evidence.chain_path
    lines = [json.loads(line) for line in chain_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    target = next(i for i, r in enumerate(lines) if r["kind"] == "handoff")
    # 加密链上 payload 为空，密文才是正文；改密文必须被哈希链发现
    lines[target]["payload_ciphertext"] = "X" + lines[target]["payload_ciphertext"][1:]
    chain_path.write_text(
        "\n".join(json.dumps(r, ensure_ascii=False, sort_keys=True, separators=(",", ":")) for r in lines) + "\n",
        encoding="utf-8",
    )
    assert container.evidence.verify() is False


def test_cli_handoff_prints_json(container, capsys):
    _prepare_pending_decision(container)
    import argparse
    _cmd_handoff(argparse.Namespace(seal=False), container)
    out = json.loads(capsys.readouterr().out)
    assert out["pending_count"] == 1
    assert out["resume_policy"]["mode"] == "handoff_only"
