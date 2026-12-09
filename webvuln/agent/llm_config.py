"""LLM 接入配置的持久化（单例一行，v1.0.2 适配）。

默认 enabled=0：离线规则 Agent 兜底；勾选启用且填好 Base URL / 模型 / Key 后，
运行时才装配外部模型适配器。Key 存库仅用于本机演示，回显一律掩码。
"""
from __future__ import annotations

from typing import Optional

from webvuln.db.database import Database
from webvuln.models.schemas import now_iso

_DEFAULTS = {
    "enabled": 0,
    "provider": "openai",
    "base_url": "",
    "model": "",
    "api_key": "",
    "updated_at": None,
    "updated_by": None,
}


def get_config(db: Database) -> dict:
    row = db.one("SELECT * FROM llm_config WHERE id=1") or {}
    cfg = {**_DEFAULTS, **row}
    cfg["enabled"] = bool(cfg["enabled"])
    return cfg


def mask_key(api_key: str) -> str:
    if not api_key:
        return ""
    if len(api_key) <= 4:
        return "****"
    return "****" + api_key[-4:]


def save_config(db: Database, *, enabled: bool, provider: str, base_url: str,
                model: str, api_key: Optional[str], actor: str) -> dict:
    existing = get_config(db)
    # None = 不改动已存 Key；空串 = 显式清除；非空 = 覆盖
    if api_key is None:
        key = existing["api_key"]
    elif api_key == "":
        key = ""
    else:
        key = api_key.strip()
    now = now_iso()
    db.execute(
        "INSERT INTO llm_config(id,enabled,provider,base_url,model,api_key,"
        "updated_at,updated_by) VALUES(1,?,?,?,?,?,?,?) "
        "ON CONFLICT(id) DO UPDATE SET enabled=excluded.enabled,"
        "provider=excluded.provider,base_url=excluded.base_url,model=excluded.model,"
        "api_key=excluded.api_key,updated_at=excluded.updated_at,"
        "updated_by=excluded.updated_by",
        (1 if enabled else 0, provider.strip(), base_url.strip(), model.strip(),
         key, now, actor),
    )
    return get_config(db)
