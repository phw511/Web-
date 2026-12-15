"""LLM 接入配置接口：读取（掩码）、保存、连通测试，全部仅管理员可用。

v1.1.4：读取从"任意已登录用户"收紧为仅 admin——配置里即便 Key 已掩码，
Base URL / 模型 / 最后修改人仍属于运维敏感信息，按最小权限不应对
submitter / signer 暴露；保存与测试仍要求 admin。
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from typing import Optional

from webvuln.agent.llm_config import get_config, mask_key
from webvuln.agent.llm_config import save_config as save_llm_config
from webvuln.agent.openai_llm import LLMProviderError, OpenAICompatibleLLM
from webvuln.container import Container
from webvuln.models.schemas import Role
from webvuln.web.deps import get_container, require_role

router = APIRouter(prefix="/api/llm-config", tags=["llm-config"])


class LlmConfigIn(BaseModel):
    enabled: bool = False
    provider: str = "openai"
    base_url: str = ""
    model: str = ""
    api_key: Optional[str] = None  # None=不改已存 Key；空串=清除；非空=覆盖


class LlmTestIn(LlmConfigIn):
    pass


def _masked(cfg: dict) -> dict:
    return {
        "enabled": cfg["enabled"],
        "provider": cfg["provider"],
        "base_url": cfg["base_url"],
        "model": cfg["model"],
        "api_key": mask_key(cfg["api_key"]),
        "has_key": bool(cfg["api_key"]),
        "updated_at": cfg["updated_at"],
        "updated_by": cfg["updated_by"],
    }


@router.get("")
def read_config(user: dict = Depends(require_role(Role.ADMIN)),
                c: Container = Depends(get_container)):
    return _masked(get_config(c.db, c.protector))


@router.post("")
def save_config(body: LlmConfigIn,
                user: dict = Depends(require_role(Role.ADMIN)),
                c: Container = Depends(get_container)):
    try:
        cfg = save_llm_config(
            c.db, enabled=body.enabled, provider=body.provider,
            base_url=body.base_url, model=body.model, api_key=body.api_key,
            actor=user["username"], protector=c.protector,
        )
    except ValueError as e:
        raise HTTPException(400, str(e))
    return _masked(cfg)


@router.post("/test")
def test_connection(body: LlmTestIn,
                    user: dict = Depends(require_role(Role.ADMIN)),
                    c: Container = Depends(get_container)):
    stored = get_config(c.db, c.protector)
    base_url = (body.base_url or stored["base_url"]).strip()
    model = (body.model or stored["model"]).strip()
    api_key = stored["api_key"] if body.api_key is None else body.api_key
    api_key = (api_key or "").strip()
    if not (base_url and model and api_key):
        raise HTTPException(400, "Base URL、模型与 Key 均需填写后才能测试")
    try:
        llm = OpenAICompatibleLLM(
            base_url, api_key, model,
            c.settings.llm_timeout_seconds, c.settings.llm_max_retries,
        )
        reply = llm.complete("请只回复两个字：ok")
        return {"ok": True, "reply": (reply or "")[:200]}
    except LLMProviderError as e:
        return {"ok": False, "message": str(e)}
