"""LLM 接入配置的持久化（v1.1.4：API Key 加密入库 + 迁移 + 掩码回显）。

## 变更要点（安全审计第 6 条）

- **Key 不再明文落库**：用证据主密钥的 AES-GCM 信封加密后写入
  `llm_config.api_key_ciphertext`，旧明文列 `api_key` 只写空串；
- **无主密钥拒绝保存 Key**：`protector` 缺失/未启用时保存非空 Key 直接抛
  `ValueError`，不静默退回明文；
- **历史明文迁移**：`migrate_legacy_api_key()` 在装配期把旧行加密后清空明文列；
  未配置主密钥时（只有 CLI/测试路径可能）不迁移也不删除，Web 入口 fail-closed；
- 回显一律掩码；读取权限由路由层收紧为仅管理员（最小权限）。
"""
from __future__ import annotations

import json
from typing import Optional

from webvuln.contracts.protection import EvidenceProtectionError, EvidenceProtector
from webvuln.db.database import Database
from webvuln.models.schemas import now_iso

_DEFAULTS = {
    "enabled": 0,
    "provider": "openai",
    "base_url": "",
    "model": "",
    "api_key": "",
    "api_key_ciphertext": "",
    "updated_at": None,
    "updated_by": None,
}


def _encrypt_key(protector: Optional[EvidenceProtector], key: str) -> str:
    """把 Key 封进信封并序列化为 JSON 字符串；没有可用主密钥时拒绝保存。"""
    if protector is None or not getattr(protector, "enabled", False):
        raise ValueError(
            "未配置证据主密钥（WEBVULN_EVIDENCE_MASTER_KEYS），拒绝保存 LLM API Key"
        )
    envelope = protector.encrypt_payload({"api_key": key})
    return json.dumps(envelope, ensure_ascii=False, sort_keys=True)


def _decrypt_key(protector: Optional[EvidenceProtector], cipher_json: str) -> str:
    """解密失败/未配置主密钥返回空串：调用方只当"没有 Key"，不把密文或异常外泄。"""
    if not cipher_json or protector is None or not getattr(protector, "enabled", False):
        return ""
    try:
        payload = protector.decrypt_payload(**json.loads(cipher_json))
    except (EvidenceProtectionError, ValueError, TypeError):
        return ""
    value = payload.get("api_key", "") if isinstance(payload, dict) else ""
    return value if isinstance(value, str) else ""


def get_config(db: Database, protector: Optional[EvidenceProtector] = None) -> dict:
    """读取配置并解密 Key（仅内部使用；路由层回显前必须 `mask_key`）。"""
    row = db.one("SELECT * FROM llm_config WHERE id=1") or {}
    cfg = {**_DEFAULTS, **row}
    cfg["enabled"] = bool(cfg["enabled"])
    cipher = cfg.get("api_key_ciphertext") or ""
    key = _decrypt_key(protector, cipher)
    if not cipher and cfg.get("api_key"):
        # 兼容尚未迁移的旧明文行（Web 装配期会迁移；此分支只服务 CLI/单测）
        key = cfg["api_key"]
    cfg["api_key"] = key
    cfg["has_key"] = bool(key)
    cfg["key_encrypted"] = bool(cipher)
    return cfg


def mask_key(api_key: str) -> str:
    if not api_key:
        return ""
    if len(api_key) <= 4:
        return "****"
    return "****" + api_key[-4:]


def save_config(db: Database, *, enabled: bool, provider: str, base_url: str,
                model: str, api_key: Optional[str], actor: str,
                protector: Optional[EvidenceProtector] = None) -> dict:
    """保存配置。`api_key`：None=不改动已存 Key；空串=显式清除；非空=覆盖（加密）。"""
    existing = get_config(db, protector)
    if api_key is None:
        cipher = existing.get("api_key_ciphertext") or ""
        if not cipher and existing.get("api_key"):
            # 旧明文行被"只改其它字段"：必须顺手迁成密文，不能继续留明文
            cipher = _encrypt_key(protector, existing["api_key"])
    elif api_key == "":
        cipher = ""
    else:
        cipher = _encrypt_key(protector, api_key.strip())
    now = now_iso()
    db.execute(
        "INSERT INTO llm_config(id,enabled,provider,base_url,model,api_key,"
        "api_key_ciphertext,updated_at,updated_by) VALUES(1,?,?,?,?,'',?,?,?) "
        "ON CONFLICT(id) DO UPDATE SET enabled=excluded.enabled,"
        "provider=excluded.provider,base_url=excluded.base_url,model=excluded.model,"
        "api_key='',api_key_ciphertext=excluded.api_key_ciphertext,"
        "updated_at=excluded.updated_at,updated_by=excluded.updated_by",
        (1 if enabled else 0, provider.strip(), base_url.strip(), model.strip(),
         cipher, now, actor),
    )
    return get_config(db, protector)


def migrate_legacy_api_key(db: Database,
                           protector: Optional[EvidenceProtector]) -> int:
    """把历史明文 API Key 行加密迁移并清空明文列；返回迁移行数。

    已有密文的行只清掉明文残留；未配置主密钥时不迁移（Web 入口 fail-closed
    保证对外服务时 protector 必已启用）。
    """
    rows = db.query(
        "SELECT id, api_key, api_key_ciphertext FROM llm_config "
        "WHERE api_key IS NOT NULL AND api_key != ''"
    )
    migrated = 0
    for row in rows:
        if row.get("api_key_ciphertext"):
            db.execute("UPDATE llm_config SET api_key='' WHERE id=?", (row["id"],))
            continue
        if protector is None or not getattr(protector, "enabled", False):
            continue
        cipher = _encrypt_key(protector, row["api_key"].strip())
        db.execute(
            "UPDATE llm_config SET api_key='', api_key_ciphertext=? WHERE id=?",
            (cipher, row["id"]),
        )
        migrated += 1
    return migrated
