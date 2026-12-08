"""外置锚点回归：锚点必须放在证据目录之外，并且签名。

v1.0.1 的锚点存在同一个 SQLite 库里。能改链文件的人通常也能改那张表——
两边改成一致，`verify()` 就通过。这组测试钉住：

1. 锚点文件不在证据目录内；
2. 篡改锚点 → 失败；
3. 同时改链与锚点但保留旧签名 → 失败（签名覆盖 record_count/head_hash）；
4. 用另一套密钥重签 → 失败；
5. 删掉锚点文件 → 失败（不是"退回首次运行"）；
6. 空链没有锚点 → 通过（真的首次运行）。
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from webvuln.db.database import Database
from webvuln.evidence.keygen import generate_signing_keypair
from webvuln.evidence.signer import Ed25519ConclusionSigner
from webvuln.evidence.store import FileEvidenceStore


def _signer(seed: str = "k1") -> Ed25519ConclusionSigner:
    private, public = generate_signing_keypair()
    return Ed25519ConclusionSigner(private, public, seed)


def _store(tmp_path, signer=None, name="evidence") -> FileEvidenceStore:
    db = Database(str(tmp_path / "app.db"))
    return FileEvidenceStore(str(tmp_path / name), db, app_version="1.0.2", signer=signer)


def test_anchor_lives_outside_evidence_dir(tmp_path):
    store = _store(tmp_path)
    store.append("scan", "probe", {"i": 1})

    evidence_dir = (tmp_path / "evidence").resolve()
    assert store.anchors.path.exists()
    assert not store.anchors.path.is_relative_to(evidence_dir), (
        f"锚点仍在证据目录内：{store.anchors.path}"
    )
    assert store.anchors.path.parent == evidence_dir.parent


def test_anchor_is_signed_when_signer_can_sign(tmp_path):
    store = _store(tmp_path, signer=_signer())
    store.append("scan", "probe", {"i": 1})

    data = json.loads(store.anchors.path.read_text(encoding="utf-8"))
    assert data.get("signature"), "配了私钥却没签锚点"
    assert data.get("signed_payload_hash")
    assert store.verify_report()["anchor_signed"] is True
    assert store.verify() is True


def test_tampering_with_anchor_record_count_is_detected(tmp_path):
    signer = _signer()
    store = _store(tmp_path, signer=signer)
    for i in range(6):
        store.append("scan", "probe", {"i": i})

    data = json.loads(store.anchors.path.read_text(encoding="utf-8"))
    data["record_count"] = 4
    store.anchors.path.write_text(json.dumps(data), encoding="utf-8")

    report = _store(tmp_path, signer=signer).verify_report()
    assert report["verified"] is False
    assert "签名" in report["reason"]


def test_truncating_chain_and_anchor_together_with_stale_signature_is_detected(tmp_path):
    signer = _signer()
    store = _store(tmp_path, signer=signer)
    for i in range(6):
        store.append("scan", "probe", {"i": i})

    lines = store.chain_path.read_text(encoding="utf-8").splitlines()
    store.chain_path.write_text("\n".join(lines[:4]) + "\n", encoding="utf-8")

    # 攻击者知道要同步改锚点，但没有私钥，只能沿用旧签名
    data = json.loads(store.anchors.path.read_text(encoding="utf-8"))
    data["record_count"] = 4
    data["head_hash"] = json.loads(lines[3])["hash"]
    store.anchors.path.write_text(json.dumps(data), encoding="utf-8")

    report = _store(tmp_path, signer=signer).verify_report()
    assert report["verified"] is False, "同时改链与锚点却没被发现"


def test_resigning_with_another_key_is_detected(tmp_path):
    signer = _signer()
    store = _store(tmp_path, signer=signer)
    for i in range(6):
        store.append("scan", "probe", {"i": i})

    lines = store.chain_path.read_text(encoding="utf-8").splitlines()
    store.chain_path.write_text("\n".join(lines[:4]) + "\n", encoding="utf-8")

    forger = _signer("k1")   # key_id 相同，但私钥不同
    data = json.loads(store.anchors.path.read_text(encoding="utf-8"))
    data["record_count"] = 4
    data["head_hash"] = json.loads(lines[3])["hash"]
    signed = forger.sign_payload({
        key: data[key] for key in ("chain_path", "head_hash", "record_count", "updated_at")
    })
    data.update(
        signature=signed["signature"],
        signature_key_id=signed["key_id"],
        signed_payload_hash=signed["payload_hash"],
    )
    store.anchors.path.write_text(json.dumps(data), encoding="utf-8")

    report = _store(tmp_path, signer=signer).verify_report()
    assert report["verified"] is False, "伪造签名通过了验签"


def test_deleting_anchor_file_is_detected(tmp_path):
    """删锚点不能退回"首次运行"——否则截断检测一句话就绕过了。"""
    store = _store(tmp_path)
    for i in range(5):
        store.append("scan", "probe", {"i": i})
    assert store.verify() is True

    Path(store.anchors.path).unlink()

    report = _store(tmp_path).verify_report()
    assert report["verified"] is False
    assert "锚点缺失" in report["reason"]


def test_empty_chain_without_anchor_passes(tmp_path):
    """真正的首次运行：链是空的，没有锚点也正常。"""
    store = _store(tmp_path)
    assert store.verify() is True
    assert store.verify_report()["reason"] == "空链，尚无锚点"


def test_explicit_rebuild_restores_baseline(tmp_path):
    store = _store(tmp_path)
    for i in range(5):
        store.append("scan", "probe", {"i": i})
    Path(store.anchors.path).unlink()
    assert store.verify() is False

    store.anchors.rebuild(store._anchor_key, store._last_hash, store._count)
    assert store.verify() is True


def test_independent_chains_do_not_share_anchor_file(tmp_path):
    db = Database(str(tmp_path / "app.db"))
    a = FileEvidenceStore(str(tmp_path / "ev-a"), db, app_version="1.0.2")
    b = FileEvidenceStore(str(tmp_path / "ev-b"), db, app_version="1.0.2")

    a.append("s", "probe", {"n": 1})
    b.append("s", "probe", {"n": 1})
    b.append("s", "probe", {"n": 2})

    assert a.anchors.path != b.anchors.path
    assert a.anchor()["record_count"] == 1
    assert b.anchor()["record_count"] == 2
    assert a.verify() is True and b.verify() is True
