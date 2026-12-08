"""密钥生成工具：只用于本地演示与测试，生产环境必须由外部密钥管理提供。

为什么单独一个模块：证据加密与结论签名都需要"怎么生成密钥"的知识，
把它散落在 CLI、测试、演示脚本里会导致三份不一致的实现。
本模块只生成、不保存；是否落盘由调用方决定（演示脚本会显式标注 demo-only）。
"""
from __future__ import annotations

import base64
import json
import os

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode()


def generate_evidence_master_key(key_id: str = "demo-v1") -> str:
    """返回可直接放进 `WEBVULN_EVIDENCE_MASTER_KEYS` 的 JSON。"""
    return json.dumps({key_id: _b64(os.urandom(32))})


def generate_signing_keypair() -> tuple[str, str]:
    """返回 (私钥 base64-DER, 公钥 base64-DER)，对应 WEBVULN_SIGNING_*。"""
    private_key = Ed25519PrivateKey.generate()
    private_der = private_key.private_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_der = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return _b64(private_der), _b64(public_der)
