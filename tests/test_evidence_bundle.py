"""CR-2026-002 CR-02 回归钉（v1.1.11）：证据包导出 + 离线独立校验。

验收口径（CR-02 A1）：新增 ≥ 6 条——正常包通过（目录与 zip）+ 五类篡改失败且
错误码可区分：
1. 改 payload            → RECORD_HASH_MISMATCH
2. 尾部截断              → ANCHOR_COUNT_MISMATCH
3. 同长度替换（换序）    → ANCHOR_RECORDS_ROOT_MISMATCH
4. 替换锚点（换成别的包的合法锚点）→ ANCHOR_SCAN_MISMATCH
5. 换私钥重签锚点        → ANCHOR_SIGNATURE_INVALID
篡改用例在改完记录/锚点后会**重算 SHA256SUMS**，证明拦截来自哈希链与锚点签名，
而不是只靠文件摘要。
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from webvuln.config import Settings
from webvuln.container import Container
from webvuln.evidence.bundle import (
    ANCHOR_FILE, ANCHOR_SIGNED_FIELDS, BUNDLE_FILES, MANIFEST_FILE, PUBLIC_KEY_FILE,
    README_FILE, RECORDS_FILE, SUMS_FILE, canonical, export_scan_bundle,
)
from webvuln.evidence.keygen import (
    generate_evidence_master_key, generate_signing_keypair,
)
from webvuln.lab.semantic_site import SemanticSite
from webvuln.models.schemas import Role
from webvuln.verify_bundle import verify_bundle_path

REPO_ROOT = Path(__file__).resolve().parents[1]
SUMMED = (RECORDS_FILE, ANCHOR_FILE, PUBLIC_KEY_FILE, MANIFEST_FILE,
          "evaluation-ref.json", README_FILE)
FIXED_KEYS = {"valid", "head_hash", "record_count", "anchor_ok",
              "anchor_signature_ok", "errors"}


def _setup(tmp_path):
    """建容器、跑一次两候选扫描（SQLi + XSS 反射），返回 (container, settings, scan_id)。"""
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
    # 两候选站点（SQLi + XSS 反射）：同一扫描里会出现等长的 approval / state_change 记录
    site = SemanticSite({"q": "sql", "name": "echo"}, base_url="http://vuln.example.com")
    c.transport = site
    c.gateway.transport = site
    c.users.create("sub1", "subpass1", Role.SUBMITTER)
    c.users.create("app1", "apppass1", Role.APPROVER)
    reg = c.authorizer.submit_target(
        "sub1", "http://vuln.example.com", ["/"], {"q": "book", "name": "x"},
        "CR-02 证据包靶场")
    c.authorizer.approve_target("app1", reg.id, "授权材料齐全")
    result = c.pipeline.run_scan(reg.id, "sub1")
    assert result["candidates"] == 2
    return c, settings, result["scan_id"]


def _export(c, settings, scan_id, out):
    return export_scan_bundle(
        c.evidence, c.signer, scan_id, out,
        public_key_b64=settings.signing_public_key,
        app_version=settings.app_version,
    )


def _refresh_sums(bundle_dir: Path) -> None:
    """篡改后重算 SHA256SUMS：证明拦截不依赖文件摘要。"""
    lines = []
    for name in SUMMED:
        data = (bundle_dir / name).read_bytes()
        lines.append(f"{hashlib.sha256(data).hexdigest()}  {name}\n")
    (bundle_dir / SUMS_FILE).write_text("".join(lines), encoding="utf-8", newline="\n")


def _clean_env():
    env = {k: v for k, v in os.environ.items() if not k.startswith("WEBVULN_")}
    env["PYTHONPATH"] = str(REPO_ROOT)
    return env


def _run_verify_cli(path: Path, cwd: Path):
    proc = subprocess.run(
        [sys.executable, "-m", "webvuln.verify_bundle", str(path)],
        cwd=str(cwd), env=_clean_env(), capture_output=True, text=True, encoding="utf-8",
    )
    payload = json.loads(proc.stdout)
    return proc.returncode, payload


def _codes(result: dict) -> set:
    return {e["code"] for e in result["errors"]}


# --------------------------------------------------------------- 1. 正常包（目录）离线通过
def test_export_bundle_dir_has_all_entries_and_verifies_offline(tmp_path):
    c, settings, scan_id = _setup(tmp_path)
    bundle = tmp_path / "bundle"
    info = _export(c, settings, scan_id, bundle)

    assert info["kind"] == "dir"
    assert set(p.name for p in bundle.iterdir()) == set(BUNDLE_FILES)
    assert len(BUNDLE_FILES) == 7

    # records.jsonl 保持密文：每条记录 payload 为空且带 payload_ciphertext
    lines = (bundle / RECORDS_FILE).read_text(encoding="utf-8").splitlines()
    assert len(lines) == info["record_count"] and lines
    for line in lines:
        record = json.loads(line)
        assert record["payload"] == {}
        assert record.get("payload_ciphertext"), "导出不得把载荷解密成明文"

    # 私钥与主密钥绝不入包
    private_blob = settings.signing_private_key
    for name in BUNDLE_FILES:
        text = (bundle / name).read_text(encoding="utf-8")
        assert private_blob not in text
        assert settings.evidence_master_keys_json not in text
        assert "PRIVATE KEY" not in text

    # README 三步复现说明与 SHA256SUMS 在位
    readme = (bundle / README_FILE).read_text(encoding="utf-8")
    assert "verify_bundle" in readme and "退出码" in readme
    sums = (bundle / SUMS_FILE).read_text(encoding="utf-8")
    for name in SUMMED:
        digest = hashlib.sha256((bundle / name).read_bytes()).hexdigest()
        assert f"{digest}  {name}" in sums

    # 干净目录 + 去掉全部 WEBVULN_* 环境变量后，以独立进程离线校验
    clean = tmp_path / "clean"
    clean.mkdir()
    rc, result = _run_verify_cli(bundle, clean)
    assert set(result) == FIXED_KEYS
    assert rc == 0 and result["valid"] is True
    assert result["anchor_ok"] is True and result["anchor_signature_ok"] is True
    assert result["errors"] == []
    assert result["record_count"] == info["record_count"]
    assert result["head_hash"] == info["head_hash"] == json.loads(lines[-1])["hash"]


# ---------------------------------------------------------------------- 2. 正常包（zip）
def test_export_bundle_zip_verifies(tmp_path):
    c, settings, scan_id = _setup(tmp_path)
    zip_path = tmp_path / "evidence-bundle.zip"
    info = _export(c, settings, scan_id, zip_path)
    assert info["kind"] == "zip" and zip_path.is_file()

    import zipfile
    with zipfile.ZipFile(zip_path) as zf:
        assert set(zf.namelist()) == set(BUNDLE_FILES)

    result = verify_bundle_path(zip_path)
    assert result["valid"] is True
    assert result["anchor_signature_ok"] is True and result["anchor_ok"] is True


# ------------------------------------------------------------------- 3. 改 payload
def test_tampered_payload_detected_as_record_hash_mismatch(tmp_path):
    c, settings, scan_id = _setup(tmp_path)
    bundle = tmp_path / "bundle"
    _export(c, settings, scan_id, bundle)

    lines = (bundle / RECORDS_FILE).read_text(encoding="utf-8").splitlines()
    target_index = next(i for i, line in enumerate(lines)
                        if json.loads(line).get("payload_ciphertext"))
    record = json.loads(lines[target_index])
    cipher = record["payload_ciphertext"]
    record["payload_ciphertext"] = ("A" if cipher[0] != "A" else "B") + cipher[1:]
    lines[target_index] = canonical(record)
    (bundle / RECORDS_FILE).write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    _refresh_sums(bundle)

    result = verify_bundle_path(bundle)
    codes = _codes(result)
    assert result["valid"] is False
    assert "RECORD_HASH_MISMATCH" in codes
    assert "FILE_HASH_MISMATCH" not in codes, "已重算 SHA256SUMS，拦截应来自哈希链"
    assert "ANCHOR_COUNT_MISMATCH" not in codes


# ------------------------------------------------------------------- 4. 尾部截断
def test_tail_truncation_detected_as_anchor_count_mismatch(tmp_path):
    c, settings, scan_id = _setup(tmp_path)
    bundle = tmp_path / "bundle"
    info = _export(c, settings, scan_id, bundle)

    lines = (bundle / RECORDS_FILE).read_text(encoding="utf-8").splitlines()
    (bundle / RECORDS_FILE).write_text("\n".join(lines[:-1]) + "\n", encoding="utf-8",
                                       newline="\n")
    _refresh_sums(bundle)

    result = verify_bundle_path(bundle)
    codes = _codes(result)
    assert result["valid"] is False
    assert result["record_count"] == info["record_count"] - 1
    assert "ANCHOR_COUNT_MISMATCH" in codes
    assert "RECORD_HASH_MISMATCH" not in codes, "剩余记录自身仍自洽，只有锚点能发现截断"


# --------------------------------------------------- 5. 同长度替换（等长记录换序）
def test_same_length_replacement_detected_as_records_root_mismatch(tmp_path):
    c, settings, scan_id = _setup(tmp_path)
    bundle = tmp_path / "bundle"
    _export(c, settings, scan_id, bundle)

    lines = (bundle / RECORDS_FILE).read_text(encoding="utf-8").splitlines()
    by_len: dict[int, list[int]] = {}
    for i, line in enumerate(lines):
        by_len.setdefault(len(line.encode("utf-8")), []).append(i)
    pair = next((idx for idx in by_len.values() if len(idx) >= 2), None)
    assert pair is not None, "同一扫描里应存在两条等长记录（如 state_change）用于换序"
    a, b = pair[0], pair[1]
    assert len(lines[a]) == len(lines[b])
    size_before = (bundle / RECORDS_FILE).stat().st_size
    lines[a], lines[b] = lines[b], lines[a]
    (bundle / RECORDS_FILE).write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    assert (bundle / RECORDS_FILE).stat().st_size == size_before, "替换前后字节数相同"
    _refresh_sums(bundle)

    result = verify_bundle_path(bundle)
    codes = _codes(result)
    assert result["valid"] is False
    assert "ANCHOR_RECORDS_ROOT_MISMATCH" in codes
    assert "RECORD_HASH_MISMATCH" not in codes, "每条记录自洽，只有 records_root 能发现替换"
    assert result["anchor_signature_ok"] is True


# ------------------------------------------------- 6. 替换锚点（换成别的包的合法锚点）
def test_replaced_anchor_from_other_bundle_detected_as_anchor_scan_mismatch(tmp_path):
    c, settings, scan_id = _setup(tmp_path)
    bundle_a = tmp_path / "bundle-a"
    _export(c, settings, scan_id, bundle_a)

    # 同一实例再跑一次扫描 → 另一份合法签名的锚点（scan_id 不同）
    reg = c.authorizer.submit_target(
        "sub1", "http://vuln2.example.com", ["/"], {"q": "book", "name": "x"}, "第二目标")
    c.authorizer.approve_target("app1", reg.id, "授权材料齐全")
    scan_b = c.pipeline.run_scan(reg.id, "sub1")["scan_id"]
    bundle_b = tmp_path / "bundle-b"
    _export(c, settings, scan_b, bundle_b)

    shutil.copyfile(bundle_b / ANCHOR_FILE, bundle_a / ANCHOR_FILE)
    _refresh_sums(bundle_a)

    result = verify_bundle_path(bundle_a)
    codes = _codes(result)
    assert result["valid"] is False
    assert result["anchor_signature_ok"] is True, "换来的锚点本身签名合法（同一平台私钥）"
    assert result["anchor_ok"] is False
    assert "ANCHOR_SCAN_MISMATCH" in codes


# -------------------------------------------------------- 7. 换私钥重签锚点
def test_anchor_resigned_with_foreign_private_key_detected_as_signature_invalid(tmp_path):
    c, settings, scan_id = _setup(tmp_path)
    bundle = tmp_path / "bundle"
    _export(c, settings, scan_id, bundle)

    anchor = json.loads((bundle / ANCHOR_FILE).read_text(encoding="utf-8"))
    payload = {f: anchor.get(f) for f in ANCHOR_SIGNED_FIELDS}
    digest = hashlib.sha256(canonical(payload).encode()).hexdigest()
    foreign = Ed25519PrivateKey.generate()          # 攻击者自己的私钥
    sig = foreign.sign(digest.encode())
    anchor["signature"] = base64.urlsafe_b64encode(sig).decode()
    anchor["signed_payload_hash"] = digest
    (bundle / ANCHOR_FILE).write_text(json.dumps(anchor, ensure_ascii=False, indent=2) + "\n",
                                      encoding="utf-8", newline="\n")
    _refresh_sums(bundle)

    result = verify_bundle_path(bundle)
    codes = _codes(result)
    assert result["valid"] is False
    assert result["anchor_signature_ok"] is False
    assert "ANCHOR_SIGNATURE_INVALID" in codes
    assert "ANCHOR_COUNT_MISMATCH" not in codes


# ------------------------------------------- 8. CLI 导出 → 干净目录离线校验（V3 全链）
def test_cli_evidence_export_then_verify_in_clean_dir(tmp_path):
    c, settings, scan_id = _setup(tmp_path)
    out_dir = tmp_path / "cli-bundle"
    env = _clean_env()
    env.update({
        "WEBVULN_DB_PATH": settings.db_path,
        "WEBVULN_EVIDENCE_DIR": settings.evidence_dir,
        "WEBVULN_SIGNING_PRIVATE_KEY": settings.signing_private_key,
        "WEBVULN_SIGNING_PUBLIC_KEY": settings.signing_public_key,
        "WEBVULN_EVIDENCE_MASTER_KEYS": settings.evidence_master_keys_json,
        "WEBVULN_EVIDENCE_ACTIVE_KEY_ID": settings.evidence_active_key_id,
        "WEBVULN_JWT_SECRET": settings.jwt_secret,
    })
    export = subprocess.run(
        [sys.executable, "-m", "webvuln.cli", "evidence", "export",
         "--scan", scan_id, "--out", str(out_dir)],
        cwd=str(tmp_path), env=env, capture_output=True, text=True, encoding="utf-8",
    )
    assert export.returncode == 0, export.stderr
    summary = json.loads(export.stdout)
    assert summary["scan_id"] == scan_id
    assert set(p.name for p in out_dir.iterdir()) == set(BUNDLE_FILES)

    clean = tmp_path / "clean-room"
    clean.mkdir()
    rc, result = _run_verify_cli(out_dir, clean)
    assert rc == 0 and result["valid"] is True, result
    assert set(result) == FIXED_KEYS
    assert result["head_hash"] == summary["head_hash"]
    assert result["record_count"] == summary["record_count"]