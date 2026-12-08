"""证据载荷加密（AES-256-GCM 信封）的边界测试。

这些断言存在的意义：加密是"增强项"，最容易出现的情况是
"代码写了、开关没接、看起来加密了其实还是明文"。所以必须断言：
1. 链文件里搜不到明文；
2. 换错密钥/改一个字节都必须解密失败，而不是悄悄返回空；
3. 加密不影响哈希链校验（否则一开加密就"证据被篡改"）。
"""
from __future__ import annotations

import json

import pytest

from webvuln.contracts.protection import EvidenceProtectionError
from webvuln.db.database import Database
from webvuln.evidence.keygen import generate_evidence_master_key
from webvuln.evidence.protection import EnvelopeEvidenceProtector
from webvuln.evidence.store import FileEvidenceStore

SECRET = "手机号 13800000000 与内部地址 10.0.0.7"


def _protector(key_id: str = "v1", raw_key: bytes | None = None):
    import base64
    import os

    key = raw_key if raw_key is not None else os.urandom(32)
    return EnvelopeEvidenceProtector(
        {key_id: key}, key_id
    ), base64.urlsafe_b64encode(key).decode()


def test_encrypt_decrypt_roundtrip():
    protector, _ = _protector()
    envelope = protector.encrypt_payload({"note": SECRET})
    assert envelope["payload_ciphertext"]
    assert SECRET not in json.dumps(envelope, ensure_ascii=False)
    assert protector.decrypt_payload(**envelope) == {"note": SECRET}


def test_chain_file_keeps_no_plaintext(tmp_path):
    key_id = "v1"
    keys_json = generate_evidence_master_key(key_id)
    protector = EnvelopeEvidenceProtector.from_settings(
        type("S", (), {"evidence_master_keys_json": keys_json,
                       "evidence_active_key_id": key_id})()
    )
    db = Database(str(tmp_path / "app.db"))
    store = FileEvidenceStore(str(tmp_path / "evidence"), db, "1.0.0", protector)

    store.append("scan-1", "attack_response", {"excerpt": SECRET})

    raw = (tmp_path / "evidence" / "chain.jsonl").read_text(encoding="utf-8")
    assert SECRET not in raw                      # 明文不落盘
    assert "payload_ciphertext" in raw            # 落的是信封
    assert store.for_scan("scan-1")[0].payload["excerpt"] == SECRET
    assert store.verify() is True                 # 加密不影响哈希链


def test_wrong_key_cannot_decrypt(tmp_path):
    keys_json = generate_evidence_master_key("v1")
    good = EnvelopeEvidenceProtector.from_settings(
        type("S", (), {"evidence_master_keys_json": keys_json,
                       "evidence_active_key_id": "v1"})()
    )
    envelope = good.encrypt_payload({"note": SECRET})

    other_key = generate_evidence_master_key("v1")
    bad = EnvelopeEvidenceProtector.from_settings(
        type("S", (), {"evidence_master_keys_json": other_key,
                       "evidence_active_key_id": "v1"})()
    )
    with pytest.raises(EvidenceProtectionError):
        bad.decrypt_payload(**envelope)


def test_tampered_ciphertext_is_rejected():
    protector, _ = _protector()
    envelope = protector.encrypt_payload({"note": SECRET})
    # 翻转密文最后一个字符，GCM 的完整性校验必须失败
    tampered = dict(envelope)
    cipher = envelope["payload_ciphertext"]
    tampered["payload_ciphertext"] = cipher[:-2] + ("AA" if cipher[-2:] != "AA" else "BB")
    with pytest.raises(EvidenceProtectionError):
        protector.decrypt_payload(**tampered)


def test_master_key_must_be_32_bytes():
    with pytest.raises(EvidenceProtectionError):
        EnvelopeEvidenceProtector({"v1": b"short-key"}, "v1")


def test_missing_active_key_is_config_error():
    with pytest.raises(EvidenceProtectionError):
        EnvelopeEvidenceProtector({"v1": b"x" * 32}, "v2")


def test_protector_disabled_keeps_plaintext(tmp_path):
    db = Database(str(tmp_path / "app.db"))
    store = FileEvidenceStore(str(tmp_path / "evidence"), db, "1.0.0", None)
    store.append("scan-1", "scan_start", {"url": "http://127.0.0.1"})
    raw = (tmp_path / "evidence" / "chain.jsonl").read_text(encoding="utf-8")
    assert "127.0.0.1" in raw                     # 未配置密钥时如实存明文
    assert store.verify() is True
