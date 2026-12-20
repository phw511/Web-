"""账号与登录界面的后端接口回归（v1.1.6：注册 / 用户管理）。

对应前端"登录 / 注册 / 用户管理"三页所依赖的服务端契约：
1. 公开自助注册：固定 submitter、用户名校验、重名 409、密码长度、按 IP 限流、可开关关闭；
2. 用户列表仅 admin 可读且绝不泄露 password_hash / token_version；
3. 管理员新建/改角色/重置密码/删除，操作后旧令牌立即失效（token_version 自增）；
4. 服务端保护：不能改/删自己、不能降级/删除最后一名管理员、非管理员一律 403。
"""
from __future__ import annotations

from fastapi.testclient import TestClient

from webvuln.config import Settings, load_settings
from webvuln.models.schemas import Role
from webvuln.web.app import create_app

from tests.conftest import auth_headers

SUB = {"username": "sub1", "password": "subpass1"}
ADMIN = {"username": "admin", "password": "admin123"}


def _client(container) -> TestClient:
    return TestClient(create_app(container.settings, container=container))


def _login(client, username: str, password: str) -> dict:
    r = client.post("/api/auth/login", json={"username": username, "password": password})
    assert r.status_code == 200, r.text
    return r.json()


def _bearer(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


# ------------------------------------------------------------------ 公开注册
def test_register_creates_submitter_and_can_login(container):
    client = _client(container)
    r = client.post("/api/auth/register",
                    json={"username": "newbie", "password": "secret123"})
    assert r.status_code == 201, r.text
    assert r.json() == {"created": "newbie", "role": "submitter"}

    row = container.users.get("newbie")
    assert row["role"] == Role.SUBMITTER.value
    body = _login(client, "newbie", "secret123")
    assert body["role"] == "submitter"
    assert body["token"]
    # 注册的 submitter 不能访问管理员接口
    r = client.get("/api/auth/users", headers=_bearer(body["token"]))
    assert r.status_code == 403


def test_register_strips_username_and_rejects_duplicate(container):
    client = _client(container)
    ok = client.post("/api/auth/register",
                     json={"username": "  bob  ", "password": "secret123"})
    assert ok.status_code == 201 and ok.json()["created"] == "bob"

    dup = client.post("/api/auth/register",
                      json={"username": "sub1", "password": "secret123"})
    assert dup.status_code == 409
    assert "占用" in dup.json()["detail"]

    dup2 = client.post("/api/auth/register",
                       json={"username": "bob", "password": "another123"})
    assert dup2.status_code == 409


def test_register_validates_username_and_password(container):
    client = _client(container)
    bad_payloads = [
        {"username": "", "password": "secret123"},
        {"username": "   ", "password": "secret123"},
        {"username": "a b", "password": "secret123"},
        {"username": "a/b", "password": "secret123"},
        {"username": "a\\b", "password": "secret123"},
        {"username": "x" * 33, "password": "secret123"},
        {"username": "shortpw", "password": "12345"},
    ]
    for payload in bad_payloads:
        r = client.post("/api/auth/register", json=payload)
        assert r.status_code == 400, payload
    # 输入校验失败不占 IP 注册配额：随后仍可正常注册
    r = client.post("/api/auth/register",
                    json={"username": "okname", "password": "secret123"})
    assert r.status_code == 201


def test_register_is_rate_limited_per_ip(container):
    client = _client(container)
    for i in range(5):
        r = client.post("/api/auth/register",
                        json={"username": f"user{i}", "password": "secret123"})
        assert r.status_code == 201, r.text
    blocked = client.post("/api/auth/register",
                          json={"username": "user5", "password": "secret123"})
    assert blocked.status_code == 429
    assert "秒后再试" in blocked.json()["detail"]
    assert int(blocked.headers["Retry-After"]) > 0
    # 注册限流使用哨兵用户名，不影响正常账号的登录
    assert _login(client, "user0", "secret123")["role"] == "submitter"


def test_register_can_be_disabled_by_setting(container, monkeypatch):
    client = _client(container)
    monkeypatch.setattr(container.settings, "allow_registration", False)
    r = client.post("/api/auth/register",
                    json={"username": "newbie", "password": "secret123"})
    assert r.status_code == 403
    assert "未开放" in r.json()["detail"]


def test_allow_registration_env_flag(monkeypatch):
    monkeypatch.delenv("WEBVULN_ALLOW_REGISTRATION", raising=False)
    assert load_settings().allow_registration is True
    assert Settings().allow_registration is True
    for raw in ("0", "false", "FALSE", "no", "off"):
        monkeypatch.setenv("WEBVULN_ALLOW_REGISTRATION", raw)
        assert load_settings().allow_registration is False
    for raw in ("1", "true", "yes", ""):
        monkeypatch.setenv("WEBVULN_ALLOW_REGISTRATION", raw)
        assert load_settings().allow_registration is True


# ------------------------------------------------------------------ 用户列表
def test_user_list_is_admin_only_and_hides_secrets(container):
    client = _client(container)
    assert client.get("/api/auth/users").status_code == 401
    assert client.get("/api/auth/users",
                      headers=auth_headers(container, "sub1", "subpass1")).status_code == 403
    assert client.get("/api/auth/users",
                      headers=auth_headers(container, "app1", "apppass1")).status_code == 403

    r = client.get("/api/auth/users",
                   headers=auth_headers(container, "admin", "admin123"))
    assert r.status_code == 200
    users = r.json()
    names = {u["username"] for u in users}
    assert {"admin", "sub1", "app1", "sig1"} <= names
    for u in users:
        assert set(u) == {"username", "role", "created_at"}
        assert "password" not in str(u).lower()
        assert "token_version" not in u


# ------------------------------------------------------------------ 改角色
def test_admin_changes_role_and_old_token_is_revoked(container):
    client = _client(container)
    sub_token = _bearer(_login(client, "sub1", "subpass1")["token"])
    assert client.get("/api/targets", headers=sub_token).status_code == 200

    r = client.patch("/api/auth/users/sub1", json={"role": "approver"},
                     headers=auth_headers(container, "admin", "admin123"))
    assert r.status_code == 200, r.text
    assert r.json() == {"username": "sub1", "role": "approver"}

    # 旧令牌立即失效；重新登录后角色以库为准
    assert client.get("/api/targets", headers=sub_token).status_code == 401
    relogin = _login(client, "sub1", "subpass1")
    assert relogin["role"] == "approver"


def test_admin_cannot_change_own_role(container):
    client = _client(container)
    r = client.patch("/api/auth/users/admin", json={"role": "submitter"},
                     headers=auth_headers(container, "admin", "admin123"))
    assert r.status_code == 400
    assert "自己" in r.json()["detail"]


def test_role_change_validates_target_and_permission(container):
    client = _client(container)
    admin_headers = auth_headers(container, "admin", "admin123")
    assert client.patch("/api/auth/users/ghost", json={"role": "approver"},
                        headers=admin_headers).status_code == 404
    assert client.patch("/api/auth/users/sub1", json={"role": "approver"},
                        headers=auth_headers(container, "sub1", "subpass1")).status_code == 403
    assert client.patch("/api/auth/users/sub1", json={"role": "root"},
                        headers=admin_headers).status_code == 422


# ------------------------------------------------------------------ 重置密码
def test_admin_resets_password_and_revokes_tokens(container):
    client = _client(container)
    sub_token = _bearer(_login(client, "sub1", "subpass1")["token"])
    admin_headers = auth_headers(container, "admin", "admin123")

    r = client.post("/api/auth/users/sub1/reset-password",
                    json={"new_password": "brandnew99"}, headers=admin_headers)
    assert r.status_code == 200, r.text
    assert r.json() == {"reset": "sub1"}

    assert client.get("/api/targets", headers=sub_token).status_code == 401
    old = client.post("/api/auth/login", json=SUB)
    assert old.status_code == 401
    new = client.post("/api/auth/login",
                      json={"username": "sub1", "password": "brandnew99"})
    assert new.status_code == 200


def test_reset_password_validations_and_self_reset(container):
    client = _client(container)
    admin_headers = auth_headers(container, "admin", "admin123")
    assert client.post("/api/auth/users/sub1/reset-password",
                       json={"new_password": "123"},
                       headers=admin_headers).status_code == 400
    assert client.post("/api/auth/users/ghost/reset-password",
                       json={"new_password": "brandnew99"},
                       headers=admin_headers).status_code == 404
    assert client.post("/api/auth/users/sub1/reset-password",
                       json={"new_password": "brandnew99"},
                       headers=auth_headers(container, "sub1", "subpass1")).status_code == 403

    # 管理员重置自己的密码：旧令牌同样失效，新密码可登录
    admin_token = _bearer(_login(client, "admin", "admin123")["token"])
    assert client.post("/api/auth/users/admin/reset-password",
                       json={"new_password": "adminnew99"},
                       headers=admin_headers).status_code == 200
    assert client.get("/api/auth/users", headers=admin_token).status_code == 401
    assert _login(client, "admin", "adminnew99")["role"] == "admin"


# ------------------------------------------------------------------ 删除账号
def test_admin_deletes_user_and_revokes_access(container):
    client = _client(container)
    sub_token = _bearer(_login(client, "sub1", "subpass1")["token"])
    admin_headers = auth_headers(container, "admin", "admin123")

    r = client.delete("/api/auth/users/sub1", headers=admin_headers)
    assert r.status_code == 200, r.text
    assert r.json() == {"deleted": "sub1"}

    assert client.get("/api/targets", headers=sub_token).status_code == 401
    assert client.post("/api/auth/login", json=SUB).status_code == 401
    names = {u["username"] for u in
             client.get("/api/auth/users", headers=admin_headers).json()}
    assert "sub1" not in names
    # 删除后可重新注册同名账号
    assert client.post("/api/auth/register",
                       json={"username": "sub1", "password": "secret123"}).status_code == 201


def test_delete_user_protections(container):
    client = _client(container)
    admin_headers = auth_headers(container, "admin", "admin123")
    # 不能删自己
    r = client.delete("/api/auth/users/admin", headers=admin_headers)
    assert r.status_code == 400 and "自己" in r.json()["detail"]
    # 不存在 404；非管理员 403；未认证 401
    assert client.delete("/api/auth/users/ghost", headers=admin_headers).status_code == 404
    assert client.delete("/api/auth/users/sub1",
                         headers=auth_headers(container, "sub1", "subpass1")).status_code == 403
    assert client.delete("/api/auth/users/sub1").status_code == 401


# ------------------------------------------------------------------ 管理员创建账号（既有能力保留）
def test_admin_can_still_create_account(container):
    client = _client(container)
    admin_headers = auth_headers(container, "admin", "admin123")
    r = client.post("/api/auth/users",
                    json={"username": "newapp", "password": "secret123", "role": "approver"},
                    headers=admin_headers)
    assert r.status_code == 201, r.text
    assert _login(client, "newapp", "secret123")["role"] == "approver"
    # 重名 400
    r2 = client.post("/api/auth/users",
                     json={"username": "newapp", "password": "secret123", "role": "approver"},
                     headers=admin_headers)
    assert r2.status_code == 400
    # 非管理员不能创建
    assert client.post("/api/auth/users",
                       json={"username": "x1", "password": "secret123", "role": "admin"},
                       headers=auth_headers(container, "sub1", "subpass1")).status_code == 403


def test_count_admins_tracks_role_changes(container):
    assert container.users.count_admins() == 1
    container.users.create("admin2", "adminpass2", Role.ADMIN)
    assert container.users.count_admins() == 2
    container.users.set_role("admin2", Role.APPROVER)
    assert container.users.count_admins() == 1
    container.users.delete("admin2")
    assert container.users.count_admins() == 1
