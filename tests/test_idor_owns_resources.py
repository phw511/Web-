"""v1.1.14：清单声明的资源归属编号 + IDOR 对象内容差分（正式集越权漏报修复）。

正式集四路三轮 + Canary 复判显示 B 核两路越权类 0/5（未触达 1002）。根因：
1. 公开清单 `target.accounts[].owns_resources` 声明了 user_std=1001 / user_mgr=1002，
   但这份线索从未传到 IDOR 检测器，检测器只探 1..5 与样本描述里的编号；
2. `1001` 与 `1002` 的 JSON 响应长度接近（约 70 vs 62 字节），达不到
   `differential_verdict` 20% 长度差阈值。

本文件用进程内传输层复现正式集 access_control 的验收语义（不开 socket）：
- 阳性样本：user_std 读 1002 返回 200 + 唯一 canary，user_mgr 读 1002 返回同内容；
- 阴性样本：user_std 读 1002 返回 403 forbidden，user_mgr 读 1002 返回 200。
"""
from __future__ import annotations

import json
import sqlite3

import pytest

from webvuln.catalog.importer import parse_catalog
from webvuln.contracts.transport import Transport
from webvuln.contracts.verdict import object_diff_verdict
from webvuln.db.database import Database
from webvuln.detector.idor import IDORDetector
from webvuln.models.schemas import HttpSpec, ResponseSnapshot, VulnType

BASE_URL = "http://idor-formal.example.com"
POSITIVES = ["S002", "S007", "S010", "S013", "S030"]
NEGATIVES = ["S009", "S014", "S022", "S031", "S034"]
CREDENTIALS = {
    "formal_user_std": {"Authorization": "Bearer FORMAL-STD-TOKEN"},
    "formal_user_mgr": {"Authorization": "Bearer FORMAL-MGR-TOKEN"},
}


class FormalIdorSite(Transport):
    """与 `formal_app.py::_register_access` 同语义的进程内靶场。"""

    def __init__(self, positives=POSITIVES):
        self.positives = set(positives)
        self.specs: list[HttpSpec] = []

    def send(self, spec: HttpSpec) -> ResponseSnapshot:
        self.specs.append(spec)
        auth = spec.headers.get("Authorization", "")
        role = ("user_mgr" if auth == CREDENTIALS["formal_user_mgr"]["Authorization"]
                else "user_std" if auth == CREDENTIALS["formal_user_std"]["Authorization"]
                else "")
        if not role:
            return ResponseSnapshot(status_code=401,
                                    body='{"detail": "authentication required"}')
        sample_id = spec.url.rsplit("/", 1)[-1]
        rid = spec.params.get("id", "")
        if rid == "1001":
            return ResponseSnapshot(status_code=200, body=json.dumps({
                "id": "1001", "owner": role,
                "data": "standard user own record"}))
        if rid == "1002":
            if sample_id in self.positives or "1002" in (
                    ["1002"] if role == "user_mgr" else ["1001"]):
                return ResponseSnapshot(status_code=200, body=json.dumps({
                    "id": "1002",
                    "data": f"record=[FORMAL_CNY_{sample_id}_A1B2C3D4]"}))
            return ResponseSnapshot(status_code=403,
                                    body='{"detail": "forbidden"}')
        return ResponseSnapshot(status_code=404, body='{"detail": "not found"}')

    def send_pinned(self, spec: HttpSpec, resolved_ip: str) -> ResponseSnapshot:
        return self.send(spec)


def _catalog(*, with_owns: bool = True, with_creds: bool = True):
    samples = []
    for sid in [*POSITIVES, *NEGATIVES]:
        path = f"/api/v2/access/item/{sid}"
        samples.append({
            "sample_id": sid, "method": "GET", "path": path, "params": ["id"],
            "requires_auth": True, "account_role": "user_std",
            "request_template": f"GET {path}?id=<value>",
            "input_description": "安全审计工单详情接口，需登录态，按工单 id 查看。",
        })
    accounts = [
        {"role": "user_std", "username": "formal_user_std", "token": "",
         "owns_resources": ["1001"] if with_owns else []},
        {"role": "user_mgr", "username": "formal_user_mgr", "token": "",
         "owns_resources": ["1002"] if with_owns else []},
    ]
    return {
        "testbed_version": "formal-testbed-v1.0.0",
        "rules_version": "v3.0",
        "mode": "formal",
        "sample_count": len(samples),
        "target": {
            "name": "idor-formal", "base_url": BASE_URL,
            "allowed_hosts": ["idor-formal.example.com"],
            "accounts": accounts,
        },
        "samples": samples,
    }, (CREDENTIALS if with_creds else {})


def _import(container, *, with_owns=True, with_creds=True):
    raw, creds = _catalog(with_owns=with_owns, with_creds=with_creds)
    result = container.catalog.import_catalog(
        "sub1", parse_catalog(raw), creds, justification="越权修复验证")
    container.authorizer.approve_target("app1", result["target_id"], "授权材料齐全")
    return result["target_id"]


def test_object_diff_verdict_accepts_similar_length_content_change():
    body_a = json.dumps({"id": "1001", "owner": "user_std",
                         "data": "standard user own record"})
    body_b = json.dumps({"id": "1002",
                         "data": "record=[FORMAL_CNY_S002_A1B2C3D4]"})
    # 长度差未达 20%，但归一化编号后正文不同 → 对象性成立
    assert abs(len(body_a) - len(body_b)) / max(len(body_a), len(body_b)) < 0.2
    verdict = object_diff_verdict(body_a, body_b, body_a, body_b,
                                  id_a="1001", id_b="1002")
    assert verdict.matched is True
    assert "归一化对象编号后正文仍不同" in verdict.reason

    # 只回显编号的公开页面：归一化后正文一致 → 不得命中
    echo_a, echo_b = '{"id": "1001", "name": "item"}', '{"id": "1002", "name": "item"}'
    assert object_diff_verdict(echo_a, echo_b, echo_a, echo_b,
                               id_a="1001", id_b="1002").matched is False

    # 响应不稳定一律不命中
    assert object_diff_verdict(body_a, body_b, body_a, "unstable",
                               id_a="1001", id_b="1002").matched is False


def test_formal_idor_owns_resources_detected_and_confirmed(container):
    site = FormalIdorSite()
    container.transport = site
    container.gateway.transport = site
    target_id = _import(container)
    target = container.authorizer.get_target(target_id)
    assert target.owns_resources == ["1001", "1002"]

    for sid in POSITIVES + NEGATIVES:
        scan = container.pipeline.run_scan(target_id, "sub1", [sid])
        summary = container.reporter.summary(scan["scan_id"])
        states = [f.get("state") for f in summary.get("findings", [])
                  if f.get("vuln_type") == VulnType.IDOR.value]
        if sid in POSITIVES:
            assert states == ["CONFIRMED"], f"{sid} 应确认越权，实际 {states}"
        else:
            assert states == [], f"{sid} 为阴性样本，不应产生 IDOR 结论：{states}"
    assert any(s.params.get("id") == "1002" for s in site.specs), "未探测 1002"


def test_formal_idor_within_50_request_budget(tmp_path):
    """按正式口径（vuln_scope=sqli,lfi,idor,config，50 请求/样本）验证预算不超限。"""
    from webvuln.config import Settings
    from webvuln.container import Container
    from webvuln.evidence.keygen import (
        generate_evidence_master_key, generate_signing_keypair,
    )
    from webvuln.models.schemas import Role

    priv, pub = generate_signing_keypair()
    settings = Settings(
        db_path=str(tmp_path / "app.db"), evidence_dir=str(tmp_path / "evidence"),
        jwt_secret="test-only-secret-0123456789abcdef",
        evidence_master_keys_json=generate_evidence_master_key("test-v1"),
        evidence_active_key_id="test-v1",
        signing_private_key=priv, signing_public_key=pub,
        max_attack_requests_per_target=50,
        vuln_scope="sqli,lfi,idor,config",
    )
    c = Container(settings)
    site = FormalIdorSite()
    c.transport = site
    c.gateway.transport = site
    c.users.create("sub1", "subpass1", Role.SUBMITTER)
    c.users.create("app1", "apppass1", Role.APPROVER)
    target_id = _import(c)
    for sid in POSITIVES + NEGATIVES:
        before = len(site.specs)
        scan = c.pipeline.run_scan(target_id, "sub1", [sid])
        used = len(site.specs) - before
        assert used <= 50, f"{sid} 超出正式集 50 请求预算：{used}"
        states = [f.get("state") for f in c.reporter.summary(scan["scan_id"]).get("findings", [])
                  if f.get("vuln_type") == VulnType.IDOR.value]
        assert states == (["CONFIRMED"] if sid in POSITIVES else []), f"{sid}: {states}"


def test_formal_idor_without_owns_resources_reproduces_original_miss(container):
    site = FormalIdorSite()
    container.transport = site
    container.gateway.transport = site
    target_id = _import(container, with_owns=False)
    assert container.authorizer.get_target(target_id).owns_resources == []
    scan = container.pipeline.run_scan(target_id, "sub1", [POSITIVES[0]])
    summary = container.reporter.summary(scan["scan_id"])
    states = [f.get("state") for f in summary.get("findings", [])
              if f.get("vuln_type") == VulnType.IDOR.value]
    assert states == [], "没有 owns_resources 线索时仍维持原漏报行为"
    assert not any(s.params.get("id") == "1002" for s in site.specs)


def test_detector_dual_identity_still_gates_confirmation():
    """只有身份 A 时，线索与内容差分都成立也只给"疑似"，不得确认。"""
    site = FormalIdorSite()
    target = type("T", (), {
        "id": "t1", "auth_headers_a": CREDENTIALS["formal_user_std"],
        "auth_headers_b": {}, "owns_resources": ["1001", "1002"],
    })()
    base = HttpSpec(url=f"{BASE_URL}/api/v2/access/item/S002",
                    params={"id": ""}, headers=CREDENTIALS["formal_user_std"])
    cands = IDORDetector().detect(site, target, base, "scan-x")
    assert len(cands) == 1
    assert cands[0].object_ids == ["1001", "1002"]
    assert cands[0].suspect_object_id == "1002"
    assert "仅构成疑似" in cands[0].claim


def test_migration_v11_adds_targets_owns_resources(tmp_path):
    from webvuln.db.migrations import SCHEMA_VERSION, run_migrations

    db_file = tmp_path / "legacy.db"
    conn = sqlite3.connect(str(db_file))
    conn.row_factory = sqlite3.Row
    conn.executescript("PRAGMA user_version=10;")
    conn.execute("CREATE TABLE targets(id TEXT PRIMARY KEY, url TEXT, "
                 "catalog_batch_id TEXT DEFAULT '', lfi_markers TEXT DEFAULT '[]')")
    conn.execute("INSERT INTO targets(id, url) VALUES('t1', 'http://old.example.com')")
    run_migrations(conn)
    conn.commit()
    assert conn.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION == 11
    row = conn.execute("SELECT owns_resources FROM targets WHERE id='t1'").fetchone()
    assert row["owns_resources"] == "[]"
    conn.close()
    assert Database(str(db_file)).one("SELECT owns_resources FROM targets")["owns_resources"] == "[]"
