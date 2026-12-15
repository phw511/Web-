"""证据载荷的信封加密（AES-256-GCM）：`contracts.protection.EvidenceProtector` 的实现。

## 职责边界

- 只负责"怎么加解密"，不决定"加密哪些字段、何时加密"——那是 `evidence/store.py` 的事；
- 每个载荷用一次性数据密钥（DEK）加密，DEK 再由主密钥（KEK）包装：
  轮换主密钥只需用新 KEK 重包 DEK，不必重写全部历史密文；
- `from_settings()` 在配置缺失时返回 `enabled=False` 的实例，由 Web 入口的
  `Settings.validate_protection()` 负责 fail-closed（v1.1.4），本模块不替入口做决定。

## 不可违反的约束

- nonce 必须每次随机生成（12 字节），绝不复用；
- 解密失败（篡改/错密钥/非 dict）一律抛 `EvidenceProtectionError`，不得返回空载荷；
- 非法 base64 与"解密失败"区分报错，便于区分配置问题与证据被改。
"""
from __future__ import annotations

import base64
import json
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from webvuln.config import Settings
from webvuln.contracts.protection import EvidenceProtectionError, EvidenceProtector

_NONCE_BYTES = 12
_MASTER_KEY_BYTES = 32


def _encode_b64(raw: bytes) -> str:
    """URL-safe base64 编码为 ASCII 字符串（写进 JSON 证据链）。"""
    return base64.urlsafe_b64encode(raw).decode("ascii")


def _decode_b64(encoded: str) -> bytes:
    """URL-safe base64 解码：失败统一报配置/证据字段损坏，不把底层异常漏出去。"""
    try:
        return base64.urlsafe_b64decode(encoded.encode("ascii"))
    except Exception as exc:  # noqa: BLE001 - binascii.Error/UnicodeError 都归为非法字段
        raise EvidenceProtectionError("证据加密字段不是合法 base64") from exc


class EnvelopeEvidenceProtector(EvidenceProtector):
    """AES-256-GCM 信封加密实现：`{key_id: 32 字节主密钥}` + 当前活动密钥 id。"""

    def __init__(self, keys: dict[str, bytes] | None, active: str = "") -> None:
        self._keys: dict[str, bytes] = dict(keys or {})
        self._active: str = active or ""
        self._enabled: bool = bool(self._keys and self._active)
        if not self._enabled:
            return
        if self._active not in self._keys:
            raise EvidenceProtectionError("活动证据密钥不存在")
        for key_id, raw_key in self._keys.items():
            if len(raw_key) != _MASTER_KEY_BYTES:
                raise EvidenceProtectionError(f"证据主密钥 {key_id} 必须是 32 字节")

    @classmethod
    def from_settings(cls, settings: Settings) -> "EnvelopeEvidenceProtector":
        """从 `WEBVULN_EVIDENCE_MASTER_KEYS`（{key_id: base64} JSON）装配。"""
        if not settings.evidence_master_keys_json:
            return cls({}, "")
        try:
            raw = json.loads(settings.evidence_master_keys_json)
            keys = {str(key_id): _decode_b64(str(value)) for key_id, value in raw.items()}
            return cls(keys, settings.evidence_active_key_id)
        except EvidenceProtectionError:
            raise
        except Exception as exc:  # noqa: BLE001 - 非 JSON / 非对象都归为配置格式错误
            raise EvidenceProtectionError(
                "WEBVULN_EVIDENCE_MASTER_KEYS 必须是 {key_id: base64} JSON"
            ) from exc

    @property
    def enabled(self) -> bool:
        return self._enabled

    @property
    def active_key_id(self) -> str:
        return self._active

    def encrypt_payload(self, payload: dict) -> dict:
        """返回可直接写进证据链的信封字段；未启用时返回空字典（调用方存明文）。"""
        if not self._enabled:
            return {}
        data_key = AESGCM.generate_key(bit_length=256)
        payload_nonce = os.urandom(_NONCE_BYTES)
        wrap_nonce = os.urandom(_NONCE_BYTES)
        plaintext = json.dumps(payload, ensure_ascii=False, sort_keys=True).encode("utf-8")
        ciphertext = AESGCM(data_key).encrypt(payload_nonce, plaintext, None)
        wrapped_key = AESGCM(self._keys[self._active]).encrypt(wrap_nonce, data_key, None)
        return {
            "payload_ciphertext": _encode_b64(ciphertext),
            "payload_nonce": _encode_b64(payload_nonce),
            "wrapped_key": _encode_b64(wrapped_key),
            "wrapped_key_nonce": _encode_b64(wrap_nonce),
            "encryption_key_id": self._active,
        }

    def decrypt_payload(
        self,
        *,
        payload_ciphertext: str,
        payload_nonce: str,
        wrapped_key: str,
        wrapped_key_nonce: str,
        encryption_key_id: str,
    ) -> dict:
        """解开信封并要求明文是 JSON 对象；任何篡改/错密钥都抛错而不是返回空。"""
        if not self._enabled:
            raise EvidenceProtectionError("证据已加密但未配置主密钥")
        if encryption_key_id not in self._keys:
            raise EvidenceProtectionError(f"缺少证据主密钥 {encryption_key_id}")
        try:
            data_key = AESGCM(self._keys[encryption_key_id]).decrypt(
                _decode_b64(wrapped_key_nonce), _decode_b64(wrapped_key), None
            )
            plaintext = AESGCM(data_key).decrypt(
                _decode_b64(payload_nonce), _decode_b64(payload_ciphertext), None
            )
            out = json.loads(plaintext.decode("utf-8"))
            if not isinstance(out, dict):
                raise ValueError("证据载荷解密后不是 JSON 对象")
            return out
        except (InvalidTag, ValueError, KeyError, UnicodeDecodeError) as exc:
            raise EvidenceProtectionError("证据载荷解密失败") from exc
