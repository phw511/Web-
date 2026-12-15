"""FastAPI 依赖：容器获取、当前用户解析（查库校验）、角色门禁。"""
from __future__ import annotations

from fastapi import Depends, HTTPException, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from webvuln.container import Container
from webvuln.models.schemas import Role

_bearer = HTTPBearer(auto_error=False)


def get_container(request: Request) -> Container:
    return request.app.state.container


def get_current_user(
    request: Request,
    creds: HTTPAuthorizationCredentials | None = Depends(_bearer),
) -> dict:
    if creds is None:
        raise HTTPException(401, "未认证")
    container: Container = request.app.state.container
    try:
        payload = container.tokens.parse(creds.credentials)
    except ValueError as e:
        raise HTTPException(401, str(e))
    username = str(payload.get("sub") or "")
    # v1.1.4：角色与有效性以数据库为准，不再相信令牌里的 role。
    # - 用户被删 → 401；被降权/提权 → 立即按新角色生效；
    # - 版本不匹配（改密/改角色/管理员强制吊销）→ 401。
    # 旧令牌没有 ver 字段时按 0 处理，升级后仍可用（直到被吊销或过期）。
    row = container.users.get(username)
    if row is None:
        raise HTTPException(401, "用户不存在或已被禁用")
    if int(payload.get("ver", 0)) != int(row.get("token_version") or 0):
        raise HTTPException(401, "令牌已失效，请重新登录")
    return {"username": row["username"], "role": row["role"]}


def require_role(*roles: Role):
    def dep(user: dict = Depends(get_current_user)) -> dict:
        if user["role"] != Role.ADMIN.value and user["role"] not in [r.value for r in roles]:
            raise HTTPException(403, f"需要角色: {', '.join(r.value for r in roles)}")
        return user
    return dep
