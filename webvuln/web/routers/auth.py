from fastapi import APIRouter, Depends, HTTPException, Request

from webvuln.container import Container
from webvuln.models.schemas import Role
from webvuln.web.deps import get_container, require_role
from pydantic import BaseModel

router = APIRouter(prefix="/api/auth", tags=["auth"])


class LoginIn(BaseModel):
    username: str
    password: str


class UserIn(BaseModel):
    username: str
    password: str
    role: Role


@router.post("/login")
def login(body: LoginIn, request: Request, c: Container = Depends(get_container)):
    """登录：失败次数超限即锁定；每次尝试（成功/失败）都写入 login_attempts 审计。"""
    username = body.username.strip()
    # 直连对端地址（不信任 X-Forwarded-For，避免伪造头绕过按 IP 的计数）
    ip = request.client.host if request.client else "unknown"
    retry = c.login_guard.retry_after(username, ip)
    if retry > 0:
        raise HTTPException(
            429, f"登录失败次数过多，请 {retry} 秒后再试",
            headers={"Retry-After": str(retry)},
        )
    user = c.users.verify(username, body.password)
    if user is None:
        c.login_guard.record(username, ip, success=False)
        retry = c.login_guard.retry_after(username, ip)
        if retry > 0:
            raise HTTPException(
                429, f"登录失败次数过多，请 {retry} 秒后再试",
                headers={"Retry-After": str(retry)},
            )
        raise HTTPException(401, "用户名或密码错误")
    c.login_guard.record(username, ip, success=True)
    token = c.tokens.issue(
        user["username"], user["role"], user.get("token_version", 0),
    )
    return {"token": token, "username": user["username"], "role": user["role"]}


@router.post("/users", status_code=201)
def create_user(body: UserIn,
                admin: dict = Depends(require_role(Role.ADMIN)),
                c: Container = Depends(get_container)):
    try:
        c.users.create(body.username, body.password, body.role)
    except ValueError as e:
        raise HTTPException(400, str(e))
    return {"created": body.username}
