"""v1.1.13：续跑（新建子扫描）与独立交接包。

覆盖 ADR-0017 的核心承诺：
- 中断扫描（stopped_budget / incomplete / failed）与已批准未执行决策进入交接清单，
  每条带结构化 next_action；
- resume 新建子扫描（parent_scan_id），旧扫描行与旧证据逐字节不变；
- 已执行过的攻击不重复发送；已批准决策沿用原审批（不重新审批）；剩余候选继续；
- 独立交接包可离线校验，篡改 backlog.json 被 BACKLOG_HASH_MISMATCH 拦截。
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

import pytest

from fastapi.testclient import TestClient

from webvuln.application.handoff_service import HANDOFF_SCAN_ID
from webvuln.contracts.agent import DecisionIncompleteError
from webvuln.contracts.authz import AuthorizationError
from webvuln.contracts.budget import BudgetExceeded
from webvuln.evidence.handoff_bundle import (
    BACKLOG_FILE, HANDOFF_FILES, export_handoff_bundle,
)
from webvuln.cli import _cmd_handoff, _cmd_resume
from webvuln.lab.semantic_site import SemanticSite
from webvuln.verify_bundle import verify_bundle_path
from webvuln.web.app import create_app
from tests.conftest import auth_headers


def _two_candidate_scan(container):
    """SQLi + XSS 两个低危候选的扫描（同名站点），返回 (target, site)。"""
    site = SemanticSite({"q": "sql", "name": "echo"}, base_url="http://two.example.com")
    container.gateway.transport = site
    container.transport = site
    reg = container.authorizer.submit_target(
        "sub1", "http://two.example.com", ["/"], {"q": "book", "name": "x"}, "两候选靶场")
    container.authorizer.approve_target("app1", reg.id, "授权材料齐全")
    return container.authorizer.get_target(reg.id), site


def _prepare_pending_lfi(container):
    """只暴露中危 LFI 的语义站点：run_scan 后留下 1 条待审批决策。"""
    site = SemanticSite({"page": "path"}, base_url="http://lfi.example.com")
    container.gateway.transport = site
    container.transport = site
    reg = container.authorizer.submit_target(
        "sub1", "http://lfi.example.com", ["/"], {"page": "home", "q": "book"}, "LFI 靶场")
    container.authorizer.approve_target("app1", reg.id, "授权材料齐全")
    result = container.pipeline.run_scan(reg.id, "sub1")
    assert result["pending_approval"] == 1
    decision = container.db.one("SELECT * FROM decisions WHERE risk_level='medium'")
    return result, decision


def _chain_hashes(container, scan_id):
    return [r.hash for r in container.evidence.for_scan(scan_id)]


def _attack_run_count(container):
    return container.db.one("SELECT COUNT(*) AS n FROM attack_runs")["n"]


# ----------------------------------------------------------------- 交接清单扩展
def test_interrupted_scan_enters_backlog_with_structured_next_action(container):
    target, _ = _two_candidate_scan(container)
    container.settings.llm_rounds_per_target = 1
    result = container.pipeline.run_scan(target.id, "sub1")
    assert result["status"] == "stopped_budget"
    assert result["candidates"] == 2

    snap = container.handoff.snapshot()
    assert len(snap["interrupted_scans"]) == 1
    item = snap["interrupted_scans"][0]
    assert item["scan_id"] == result["scan_id"]
    assert item["status"] == "stopped_budget"
    assert item["required_role"] == "submitter"
    # 候选入库发生在轮次预检之前：第 2 个候选已入库但未决策、未结论，
    # 正是续跑需要接手处理的"未完成"
    assert item["candidate_count"] == 2
    assert item["concluded_count"] == 1
    assert item["evidence_anchor"] == container.scans.latest_evidence_hash(result["scan_id"])
    action = item["next_action"]
    assert action["action"] == "resume_scan" and action["role"] == "submitter"
    assert action["http"]["method"] == "POST"
    assert action["http"]["path"] == f"/api/scans/{result['scan_id']}/resume"
    assert "resume --scan" in action["cli"]
    # 四类待办合计口径
    assert snap["pending_count"] == (
        len(snap["pending_targets"]) + len(snap["pending_decisions"])
        + len(snap["interrupted_scans"]) + len(snap["approved_unexecuted"])
    )
    # 中断扫描已完成/待审批口径
    latest = container.handoff.latest()
    assert latest is not None
    assert latest["payload"]["backlog"]["interrupted_scans"][0]["scan_id"] == result["scan_id"]
    assert container.evidence.verify() is True


def test_pending_items_carry_structured_next_actions(container):
    _prepare_pending_lfi(container)
    container.authorizer.submit_target(
        "sub1", "http://pending.example.com", ["/"], {"q": "book"}, "等待审批")
    snap = container.handoff.snapshot()
    target_action = snap["pending_targets"][0]["next_action"]
    assert target_action["action"] == "decide_target"
    assert target_action["role"] == "approver"
    assert target_action["http"]["path"].endswith("/approve")
    decision_action = snap["pending_decisions"][0]["next_action"]
    assert decision_action["action"] == "decide_attack"
    assert decision_action["role"] == "approver"
    assert decision_action["http"]["path"] == "/api/approvals"
    assert decision_action["web"] == "/approvals"
    # 仍然只是清单，不代批
    assert container.db.one("SELECT COUNT(*) AS n FROM approvals WHERE kind='attack'")["n"] == 0


def test_incomplete_scan_enters_backlog_without_pending_decisions(container):
    """模型侧失败（incomplete）即使无待审批决策，也要作为中断扫描进入交接清单。"""
    target, _ = _two_candidate_scan(container)

    class _FailSecondAgent:
        def __init__(self):
            from webvuln.agent.rule_agent import RuleAgent
            self.inner = RuleAgent(budget=container.budget)
            self.calls = 0

        def decide(self, cand, registry, context=None):
            self.calls += 1
            if self.calls >= 2:
                raise DecisionIncompleteError("模拟模型不可用", kind="model_failure")
            return self.inner.decide(cand, registry, context)

    container.pipeline.agent = _FailSecondAgent()
    result = container.pipeline.run_scan(target.id, "sub1")
    assert result["status"] == "incomplete"
    snap = container.handoff.snapshot()
    assert any(s["scan_id"] == result["scan_id"] and s["status"] == "incomplete"
               for s in snap["interrupted_scans"])


# ------------------------------------------------------------------- 续跑语义
def test_resume_creates_child_skips_executed_and_keeps_old_scan_immutable(container):
    target, _ = _two_candidate_scan(container)
    container.settings.llm_rounds_per_target = 1
    parent = container.pipeline.run_scan(target.id, "sub1")
    parent_id = parent["scan_id"]
    parent_row_before = dict(container.db.one("SELECT * FROM scans WHERE id=?", (parent_id,)))
    parent_evidence_before = _chain_hashes(container, parent_id)
    runs_before = _attack_run_count(container)
    assert parent["status"] == "stopped_budget"

    container.settings.llm_rounds_per_target = 5
    child = container.pipeline.resume_scan(parent_id, "sub1")
    child_id = child["scan_id"]
    assert child_id != parent_id
    assert child["parent_scan_id"] == parent_id
    assert child["status"] == "finished"
    assert child["candidates"] == 2          # 检测面相同
    assert child["resume"]["skipped_executed"] == 1
    assert child["resume"]["inherited_approved"] == 0
    assert child["auto_executed"] == 1       # 只有剩余候选真正执行

    # 旧扫描行与旧证据完全未变（续跑只新建子扫描）
    assert dict(container.db.one("SELECT * FROM scans WHERE id=?", (parent_id,))) \
        == parent_row_before
    assert _chain_hashes(container, parent_id) == parent_evidence_before
    # 新扫描只有剩余候选入库，已执行的签名不重复发送
    assert container.db.one("SELECT COUNT(*) AS n FROM candidates WHERE scan_id=?", (child_id,))["n"] == 1
    assert _attack_run_count(container) == runs_before + 1
    # 子扫描证据：scan_start 带 parent_scan_id，resume_plan 记录跳过/沿用清单
    records = container.evidence.for_scan(child_id)
    start = next(r for r in records if r.kind == "scan_start")
    assert start.payload["parent_scan_id"] == parent_id
    plan = next(r for r in records if r.kind == "resume_plan")
    assert len(plan.payload["executed_signatures"]) == 1
    assert plan.payload["parent_scan_id"] == parent_id
    assert container.evidence.verify() is True
    assert container.evidence.verify_scan(child_id) is True
    assert container.evidence.verify_scan(parent_id) is True

    # 同一父扫描不得再次续跑（防止扇出重复工作）
    with pytest.raises(AuthorizationError):
        container.pipeline.resume_scan(parent_id, "sub1")

    # 续跑后父扫描退出中断清单，子扫描完成也不再是待办
    snap = container.handoff.snapshot()
    assert not any(s["scan_id"] == parent_id for s in snap["interrupted_scans"])
    assert not any(s["scan_id"] == child_id for s in snap["interrupted_scans"])


def test_resume_rejects_finished_scan_without_pending_work(container):
    target, _ = _two_candidate_scan(container)
    done = container.pipeline.run_scan(target.id, "sub1")
    assert done["status"] == "finished"
    with pytest.raises(AuthorizationError):
        container.pipeline.resume_scan(done["scan_id"], "sub1")


def test_approved_unexecuted_is_listed_and_inherited_on_resume(container):
    result, decision = _prepare_pending_lfi(container)
    parent_id = result["scan_id"]
    used = container.budget.snapshot(parent_id)["requests_used"]
    container.settings.max_attack_requests_per_target = used
    with pytest.raises(BudgetExceeded):
        container.pipeline.execute_approved(
            "app1", decision["id"], "approve", "靶场放行", actor_role="approver")

    # 已批准但无 attack_runs：进入 approved_unexecuted，且不算 interrupted_scan
    snap = container.handoff.snapshot()
    assert len(snap["approved_unexecuted"]) == 1
    item = snap["approved_unexecuted"][0]
    assert item["decision_id"] == decision["id"]
    assert item["approved_by"] == "app1"
    assert item["next_action"]["action"] == "resume_scan"
    assert all(s["scan_id"] != parent_id for s in snap["interrupted_scans"])
    assert container.db.one("SELECT COUNT(*) AS n FROM attack_runs")["n"] == 0
    parent_evidence_before = _chain_hashes(container, parent_id)

    # 恢复预算后 resume：沿用原审批人执行，不重新审批、不改旧扫描证据
    container.settings.max_attack_requests_per_target = 200
    child = container.pipeline.resume_scan(parent_id, "sub1")
    assert child["status"] == "finished"
    assert child["resume"]["inherited_approved"] == 1
    assert container.db.one("SELECT COUNT(*) AS n FROM attack_runs")["n"] == 1
    state = container.db.one(
        "SELECT con.state FROM conclusions con JOIN candidates c ON c.id=con.candidate_id"
        " WHERE c.scan_id=?", (child["scan_id"],))["state"]
    assert state == "CONFIRMED"
    # 继承的审批记录如实标注原审批人与来源决策
    approval = container.db.one(
        "SELECT a.* FROM approvals a JOIN decisions d ON d.id=a.ref_id"
        " JOIN candidates c ON c.id=d.candidate_id WHERE c.scan_id=? AND a.kind='attack'",
        (child["scan_id"],))
    assert approval["action"] == "approve"
    assert approval["actor"] == "app1"
    assert "沿用父扫描已批准决策" in approval["reason"]
    assert decision["id"] in approval["reason"]
    assert _chain_hashes(container, parent_id) == parent_evidence_before
    assert container.evidence.verify() is True

    # 续跑完成后交接清单更新（父扫描被取代，approved_unexecuted 清空）
    snap_after = container.handoff.snapshot()
    assert snap_after["approved_unexecuted"] == []
    assert snap_after["interrupted_scans"] == []
    latest = container.handoff.latest()
    assert latest["payload"]["backlog"]["approved_unexecuted"] == []


def test_resume_keeps_pending_decisions_for_original_approval_flow(container):
    """扫描因预算中断且留有 1 条待审批决策：续跑跳过它、不重复制单，审批仍在原扫描上进行。"""
    # 检测顺序：低危 SQLi、低危 XSS（各自动执行，占 2 轮）→ 中危 LFI（待审批，占 1 轮）
    # → IDOR（轮到它时预算已满，未处理即中断）
    site = SemanticSite({"q": "sql", "page": "path", "name": "echo", "id": "object_ref"},
                        base_url="http://mix.example.com")
    container.gateway.transport = site
    container.transport = site
    reg = container.authorizer.submit_target(
        "sub1", "http://mix.example.com", ["/"],
        {"q": "book", "page": "home", "name": "x", "id": "1"}, "混合靶场")
    container.authorizer.approve_target("app1", reg.id, "授权材料齐全")
    container.settings.llm_rounds_per_target = 3
    parent = container.pipeline.run_scan(reg.id, "sub1")
    assert parent["status"] == "stopped_budget"
    assert parent["pending_approval"] == 1
    pending_before = container.scans.pending_decisions()
    assert len(pending_before) == 1
    runs_before = _attack_run_count(container)

    container.settings.llm_rounds_per_target = 5
    child = container.pipeline.resume_scan(parent["scan_id"], "sub1")
    assert child["status"] == "finished"
    assert child["resume"]["skipped_executed"] == 2
    assert child["resume"]["skipped_handled"] == 1
    # 只有剩余的 IDOR 候选真正执行；已批准/已执行的不重复发送
    assert child["resume"]["inherited_approved"] == 0
    assert _attack_run_count(container) == runs_before + 1
    # 待审批项只有原来那 1 张单，没有被续跑复制成 2 张
    assert len(container.scans.pending_decisions()) == 1
    assert container.scans.pending_decisions()[0]["decision_id"] == pending_before[0]["decision_id"]
    # 原待审批决策仍可正常审批
    container.pipeline.execute_approved("app1", pending_before[0]["decision_id"],
                                        "reject", "暂不验证", actor_role="approver")
    assert container.scans.pending_decisions() == []
    assert container.evidence.verify() is True


# ------------------------------------------------------------------- 接口与 CLI
def test_resume_http_api_and_roles(container):
    target, _ = _two_candidate_scan(container)
    container.settings.llm_rounds_per_target = 1
    parent = container.pipeline.run_scan(target.id, "sub1")
    container.settings.llm_rounds_per_target = 5
    client = TestClient(create_app(container.settings, container=container))

    sub = auth_headers(container, "sub1", "subpass1")
    appr = auth_headers(container, "app1", "apppass1")
    # 审批人（非 submitter/admin）不能发起续跑
    r = client.post(f"/api/scans/{parent['scan_id']}/resume", json={}, headers=appr)
    assert r.status_code == 403
    r = client.post(f"/api/scans/{parent['scan_id']}/resume", json={}, headers=sub)
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["parent_scan_id"] == parent["scan_id"]
    assert body["status"] == "finished"
    # 重复续跑 → 400 可读错误
    r = client.post(f"/api/scans/{parent['scan_id']}/resume", json={}, headers=sub)
    assert r.status_code == 400
    assert "已续跑" in r.json()["detail"]


def test_cli_resume_and_handoff_export(container, capsys, tmp_path):
    target, _ = _two_candidate_scan(container)
    container.settings.llm_rounds_per_target = 1
    parent = container.pipeline.run_scan(target.id, "sub1")
    container.settings.llm_rounds_per_target = 5

    _cmd_resume(argparse.Namespace(scan=parent["scan_id"], user="sub1", sample=None), container)
    resumed = json.loads(capsys.readouterr().out)
    assert resumed["parent_scan_id"] == parent["scan_id"]

    out = tmp_path / "handoff-bundle"
    _cmd_handoff(argparse.Namespace(seal=True, out=str(out)), container)
    payload = json.loads(capsys.readouterr().out)
    assert payload["bundle"]["bundle_type"] == "handoff"
    assert set(p.name for p in out.iterdir()) == set(HANDOFF_FILES)


# ----------------------------------------------------------------- 独立交接包
def test_handoff_bundle_offline_verify_and_backlog_tamper_detected(container, tmp_path):
    _prepare_pending_lfi(container)
    container.authorizer.submit_target(
        "sub1", "http://pending.example.com", ["/"], {"q": "book"}, "等待审批")
    snapshot = container.handoff.snapshot()
    bundle = tmp_path / "handoff-bundle"
    info = export_handoff_bundle(
        container.evidence, container.signer, snapshot, bundle,
        public_key_b64=container.settings.signing_public_key,
        app_version="test",
    )
    assert info["bundle_type"] == "handoff"
    assert info["pending_count"] == snapshot["pending_count"] == 2
    assert set(p.name for p in bundle.iterdir()) == set(HANDOFF_FILES)
    # records.jsonl 保持密文；backlog.json 是明文可读快照
    for line in (bundle / "records.jsonl").read_text(encoding="utf-8").splitlines():
        record = json.loads(line)
        assert record["kind"] == "handoff"
        assert record["payload"] == {} and record.get("payload_ciphertext")
    backlog = json.loads((bundle / "backlog.json").read_text(encoding="utf-8"))
    assert backlog["resume_policy"]["mode"] == "handoff_only"
    assert len(backlog["pending_targets"]) == 1 and len(backlog["pending_decisions"]) == 1
    # 私钥与主密钥不入包
    for name in HANDOFF_FILES:
        text = (bundle / name).read_text(encoding="utf-8")
        assert container.settings.signing_private_key not in text
        assert container.settings.evidence_master_keys_json not in text

    result = verify_bundle_path(bundle)
    assert set(result) == {"valid", "head_hash", "record_count", "anchor_ok",
                           "anchor_signature_ok", "errors"}
    assert result["valid"] is True and result["errors"] == []
    assert result["anchor_signature_ok"] is True and result["anchor_ok"] is True

    # 与单扫描包同样支持 zip
    zip_path = tmp_path / "handoff.zip"
    export_handoff_bundle(
        container.evidence, container.signer, snapshot, zip_path,
        public_key_b64=container.settings.signing_public_key)
    assert verify_bundle_path(zip_path)["valid"] is True

    # 篡改明文 backlog（偷偷把待办改成"已处理"或改角色）→ 摘要不符
    backlog["pending_count"] = 0
    backlog["pending_decisions"] = []
    (bundle / BACKLOG_FILE).write_text(
        json.dumps(backlog, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8", newline="\n")
    # 即使重算 SHA256SUMS，签名锚点里的 backlog_sha256 仍然拦得住
    sums = []
    for name in ("records.jsonl", "backlog.json", "evidence.anchor.json",
                 "public_key.b64", "manifest.json", "README.txt"):
        sums.append(f"{hashlib.sha256((bundle / name).read_bytes()).hexdigest()}  {name}\n")
    (bundle / "SHA256SUMS").write_text("".join(sums), encoding="utf-8", newline="\n")
    tampered = verify_bundle_path(bundle)
    codes = {e["code"] for e in tampered["errors"]}
    assert tampered["valid"] is False
    assert "BACKLOG_HASH_MISMATCH" in codes
    assert "FILE_HASH_MISMATCH" not in codes, "已重算文件摘要，拦截应来自签名锚点"
    assert tampered["anchor_signature_ok"] is True


def test_handoff_bundle_export_requires_existing_handoff_record(container, tmp_path):
    snap = container.handoff.snapshot()
    assert container.handoff.latest() is None
    with pytest.raises(ValueError) as exc:
        export_handoff_bundle(
            container.evidence, container.signer, snap, tmp_path / "b",
            public_key_b64=container.settings.signing_public_key)
    assert "handoff --seal" in str(exc.value)
