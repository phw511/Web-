"""Ed25519 结论签名实现：只负责"怎么签"，不决定"签什么"。

待签载荷由 `contracts/signing.build_conclusion_payload` 统一给出，
因此换算法（RSA/国密）只需新增一个实现，验签口径不变。

签名对象是**载荷的 SHA-256 摘要**而不是原文：摘要短、长度恒定，
且 `declared_hash` 让"载荷被换掉但签名没换"这种攻击立刻失败。
"""
from __future__ import annotations

import base64
import hashlib
import json

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey,
)

from webvuln.config import Settings
from webvuln.contracts.signing import (  # noqa: F401  （build_conclusion_payload 兼容再导出）
    ConclusionSigner, SigningError, build_conclusion_payload,
)


def canonical_json(payload: dict) -> str:
    return json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def payload_sha256(payload: dict) -> str:
    return hashlib.sha256(canonical_json(payload).encode()).hexdigest()


class Ed25519ConclusionSigner(ConclusionSigner):
    def __init__(self, private_key_b64: str = "", public_key_b64: str = "",
                 key_id: str = "signing-v1"):
        self._key_id = key_id or "signing-v1"
        self._private: Ed25519PrivateKey | None = None
        self._public: Ed25519PublicKey | None = None
        if private_key_b64:
            self._private = self._load_private(private_key_b64)
        if public_key_b64:
            self._public = self._load_public(public_key_b64)
        if self._public is None and self._private is not None:
            self._public = self._private.public_key()

    @classmethod
    def from_settings(cls, settings: Settings) -> "Ed25519ConclusionSigner":
        return cls(settings.signing_private_key, settings.signing_public_key,
                   settings.signing_key_id)

    # ---- 密钥装载：错误必须显式报出，不能静默变成"没有签名能力" ----
    @staticmethod
    def _load_private(encoded: str) -> Ed25519PrivateKey:
        try:
            key = serialization.load_der_private_key(
                base64.urlsafe_b64decode(encoded.encode()), None
            )
        except Exception as exc:  # noqa: BLE001 - 任何解析失败都归为配置错误
            raise SigningError(f"签署私钥不是合法 DER Ed25519: {exc}") from exc
        if not isinstance(key, Ed25519PrivateKey):
            raise SigningError("签署私钥不是 Ed25519 类型")
        return key

    @staticmethod
    def _load_public(encoded: str) -> Ed25519PublicKey:
        try:
            key = serialization.load_der_public_key(
                base64.urlsafe_b64decode(encoded.encode())
            )
        except Exception as exc:  # noqa: BLE001
            raise SigningError(f"验签公钥不是合法 DER Ed25519: {exc}") from exc
        if not isinstance(key, Ed25519PublicKey):
            raise SigningError("验签公钥不是 Ed25519 类型")
        return key

    # ---- 能力查询 ----
    @property
    def can_sign(self) -> bool:
        return self._private is not None

    @property
    def can_verify(self) -> bool:
        return self._public is not None

    @property
    def key_id(self) -> str:
        return self._key_id

    # ---- 签名 / 验签 ----
    def sign_payload(self, payload: dict) -> dict:
        if not self.can_sign:
            raise SigningError("未配置 Ed25519 私钥")
        digest = payload_sha256(payload)
        signature = self._private.sign(digest.encode())
        return {
            "signature": base64.urlsafe_b64encode(signature).decode(),
            "key_id": self._key_id,
            "payload_hash": digest,
        }

    def verify_payload(self, payload: dict, signature: str,
                       declared_hash: str = "") -> bool:
        if not self.can_verify:
            return False
        digest = payload_sha256(payload)
        if declared_hash and declared_hash != digest:
            return False
        try:
            self._public.verify(
                base64.urlsafe_b64decode(signature.encode()), digest.encode()
            )
            return True
        except (InvalidSignature, ValueError, TypeError):
            return False
