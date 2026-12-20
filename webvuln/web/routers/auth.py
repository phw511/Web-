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


class RegisterIn(BaseModel):
    username: str
    password: str


class RoleIn(BaseModel):
    role: Role


class ResetPasswordIn(BaseModel):
    new_password: str


def _validate_username(raw: str) -> str:
    """自助注册的用户名校验：非空、≤32 字符、不含空白/控制字符/路径分隔符。

    管理员通过 CLI/管理页建号不受这里限制（兼容历史账号），但注册是公开入口，
    必须挡住会破坏 URL 路径或日志格式的名称。
    """
    name = (raw or "").strip()
    if not name:
        raise HTTPException(400, "用户名不能为空")
    if len(name) > 32:
        raise HTTPException(400, "用户名不能超过 32 个字符")
    if any(ch.isspace() or ord(ch) < 32 for ch in name) or "/" in name or "\\" in name:
        raise HTTPException(400, "用户名不能包含空白、控制字符或斜杠")
    return name


def _client_ip(request: Request) -> str:
    # 直连对端地址（不信任 X-Forwarded-For，避免伪造头绕过按 IP 的计数）
    return request.client.host if request.client else "unknown"


@router.post("/register", status_code=201)
def register(body: RegisterIn, request: Request, c: Container = Depends(get_container)):
    """公开自助注册：固定创建 submitter 角色，需管理员提权后再做审批/签署。

    限流复用登录守卫：每个 IP 在窗口内最多 5 次注册尝试（成功与否都计入），
    超过即 429；尝试同样落 login_attempts 审计（用户名为 `__register__:<ip>` 哨兵）。
    """
    if not c.settings.allow_registration:
        raise HTTPException(403, "当前未开放自助注册，请联系管理员创建账号")
    username = _validate_username(body.username)
    if len(body.password or "") < 6:
        raise HTTPException(400, "密码至少 6 位")
    ip = _client_ip(request)
    sentinel = f"__register__:{ip}"
    retry = c.login_guard.retry_after(sentinel, ip)
    if retry > 0:
        raise HTTPException(
            429, f"注册过于频繁，请 {retry} 秒后再试",
            headers={"Retry-After": str(retry)},
        )
    # 先记账再创建：每次有效注册尝试（含重名失败）都占用 IP 配额，防止批量刷号/枚举
    c.login_guard.record(sentinel, ip, success=False)
    try:
        c.users.create(username, body.password, Role.SUBMITTER)
    except ValueError:
        raise HTTPException(409, "用户名已被占用")
    return {"created": username, "role": Role.SUBMITTER.value}


@router.get("/users")
def list_users(admin: dict = Depends(require_role(Role.ADMIN)),
               c: Container = Depends(get_container)):
    """用户列表（仅管理员）：绝不返回 password_hash / token_version。"""
    return c.users.list_users()


@router.patch("/users/{username}")
def update_user_role(username: str, body: RoleIn,
                     admin: dict = Depends(require_role(Role.ADMIN)),
                     c: Container = Depends(get_container)):
    """改角色（仅管理员）：改自己角色、降级最后一名管理员一律拒绝。"""
    target = c.users.get(username)
    if target is None:
        raise HTTPException(404, "用户不存在")
    if username == admin["username"]:
        raise HTTPException(400, "不能修改自己的角色")
    if (target["role"] == Role.ADMIN.value and body.role != Role.ADMIN
            and c.users.count_admins() <= 1):
        raise HTTPException(400, "不能降级最后一名管理员")
    c.users.set_role(username, body.role)
    return {"username": username, "role": body.role.value}


@router.post("/users/{username}/reset-password")
def reset_password(username: str, body: ResetPasswordIn,
                   admin: dict = Depends(require_role(Role.ADMIN)),
                   c: Container = Depends(get_container)):
    """重置密码（仅管理员）：项目无邮件服务，忘记密码只能由管理员重置。

    重置后该用户全部旧令牌立即失效（token_version 自增）；重置自己也同样失效，
    需重新登录。
    """
    if c.users.get(username) is None:
        raise HTTPException(404, "用户不存在")
    tries = body.new_password or ""
    if len(tries) < 6:
        raise HTTPException(400, "密码至少 6 位")
    c.users.change_password(username, tries)
    return {"reset": username}


@router.delete("/users/{username}")
def delete_user(username: str,
                admin: dict = Depends(require_role(Role.ADMIN)),
                c: Container = Depends(get_container)):
    """删除账号（仅管理员）：不能删自己、不能删最后一名管理员。"""
    target = c.users.get(username)
    if target is None:
        raise HTTPException(404, "用户不存在")
    if username == admin["username"]:
        raise HTTPException(400, "不能删除自己的账号")
    if target["role"] == Role.ADMIN.value and c.users.count_admins() <= 1:
        raise HTTPException(400, "不能删除最后一名管理员")
    c.users.delete(username)
    return {"deleted": username}


@router.post("/login")
def login(body: LoginIn, request: Request, c: Container = Depends(get_container)):
    """登录：失败次数超限即锁定；每次尝试（成功/失败）都写入 login_attempts 审计。"""
    username = body.username.strip()
    ip = _client_ip(request)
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
