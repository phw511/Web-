"""v1.1.4 安全整改回归钉：每条修复对应至少一个可执行断言。

覆盖 10 条安全审计问题 + 2 条代码质量遗留中的可测部分：
1. JWT 默认密钥（compose 写死值进黑名单、compose 改为必填占位）
2. 302 重定向绕过 SSRF（RequestsTransport 不跟随跳转）
3. LLM 通道直连内网（Base URL 校验 + 禁止重定向 + 关闭环境代理）
4. 默认不加密不签名（Web 入口 fail-closed）
5. ttl=0 关不掉缓存
6. API Key 加密入库 + 仅 admin 可读
7. 登录防爆破（失败计数/锁定/审计持久化）
8. JWT 可吊销、角色以库为准（兼容无 ver 的旧令牌）
9. /api/health 不泄露元信息、CORS 白名单、/docs 默认关闭
10. CGNAT 100.64.0.0/10 纳入内网判定
"""
from __future__ import annotations

import base64
import contextlib
import hashlib
import hmac
import json
import sqlite3
import threading
import time
import urllib.error
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from webvuln.agent.cache import SQLiteDecisionCache
from webvuln.agent.llm_config import get_config
from webvuln.agent.openai_llm import (
    LLMProviderError,
    OpenAICompatibleLLM,
    _OPENER,
    validate_llm_base_url,
)
from webvuln.config import Settings
from webvuln.contracts.netpolicy import is_restricted_ip
from webvuln.db.database import Database
from webvuln.db.migrations import SCHEMA_VERSION
from webvuln.evidence.keygen import (
    generate_evidence_master_key,
    generate_signing_keypair,
)
from webvuln.infrastructure.transport import RequestsTransport
from webvuln.models.schemas import HttpSpec, Role
from webvuln.web.app import create_app
from webvuln.web.security import LoginAttemptService
from tests.conftest import auth_headers

ROOT = Path(__file__).resolve().parents[1]


def _client(container) -> TestClient:
    return TestClient(create_app(container.settings, container=container))


def _token_without_ver(secret: str, username: str, role: str) -> str:
    """模拟 v1.1.3 及更早签发的旧令牌：没有 `ver` 字段。"""
    def b64(raw: bytes) -> str:
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

    header = b64(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    payload = b64(json.dumps({
        "sub": username, "role": role,
        "iat": int(time.time()), "exp": int(time.time()) + 3600,
    }).encode())
    sig = b64(hmac.new(secret.encode(), f"{header}.{payload}".encode(),
                       hashlib.sha256).digest())
    return f"{header}.{payload}.{sig}"


class _FakeDecision:
    def model_dump(self, mode: str = "json") -> dict:
        return {"x": 1}


# ------------------------------------------------------------------ 1. JWT 默认密钥
def test_compose_secret_value_is_rejected():
    with pytest.raises(ValueError, match="WEBVULN_JWT_SECRET"):
        Settings(jwt_secret="please-change-me").validate_security()


def test_compose_no_longer_hardcodes_any_secret():
    compose = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    assert "please-change-me" not in compose
    for var in ("WEBVULN_JWT_SECRET", "WEBVULN_EVIDENCE_MASTER_KEYS",
                "WEBVULN_SIGNING_PRIVATE_KEY", "WEBVULN_SIGNING_PUBLIC_KEY"):
        assert f"{var}=${{{var}:?" in compose, f"{var} 必须是必填占位"


# ------------------------------------------------------------------ 4. fail-closed 证据保护
def test_web_refuses_to_start_without_evidence_master_key():
    s = Settings(jwt_secret="f3" * 32)
    with pytest.raises(ValueError, match="WEBVULN_EVIDENCE_MASTER_KEYS"):
        create_app(s)


def test_web_refuses_to_start_without_signing_key():
    s = Settings(
        jwt_secret="f3" * 32,
        evidence_master_keys_json=generate_evidence_master_key("v1"),
        evidence_active_key_id="v1",
    )
    with pytest.raises(ValueError, match="WEBVULN_SIGNING_PRIVATE_KEY"):
        create_app(s)


def test_web_starts_when_all_keys_configured(container):
    app = create_app(container.settings, container=container)
    assert app.title == "WebVuln 平台"


# ------------------------------------------------------------------ 2. 302 重定向不跟随
@contextlib.contextmanager
def _redirect_server():
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/start":
                self.send_response(302)
                self.send_header("Location", "/secret")
                self.end_headers()
                self.wfile.write(b"redirecting")
            else:
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.end_headers()
                self.wfile.write(b"INTERNAL-SECRET-SHOULD-NOT-LEAK")

        def log_message(self, *args):
            return None

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(2)


def test_transport_does_not_follow_redirect():
    with _redirect_server() as base:
        resp = RequestsTransport(timeout=5).send(
            HttpSpec(method="GET", url=base + "/start")
        )
    assert resp.status_code == 302
    assert "INTERNAL-SECRET-SHOULD-NOT-LEAK" not in resp.body
    headers = {k.lower(): v for k, v in resp.headers.items()}
    assert headers.get("location") == "/secret"


def test_llm_opener_refuses_redirects_too():
    with _redirect_server() as base:
        with pytest.raises(urllib.error.HTTPError) as excinfo:
            _OPENER.open(base + "/start", timeout=5)
    assert excinfo.value.code == 302


# ------------------------------------------------------------------ 3. LLM 出站目标校验
def test_llm_base_url_requires_https():
    with pytest.raises(LLMProviderError, match="https"):
        validate_llm_base_url("http://127.0.0.1:9093/v1", resolver=lambda h, p: ["93.184.216.34"])


@pytest.mark.parametrize("url", [
    "https://127.0.0.1:9093/v1",
    "https://169.254.169.254/v1",     # 云元数据地址
    "https://100.64.0.1/v1",          # CGNAT
    "https://10.0.0.5/v1",
    "https://[::1]/v1",
])
def test_llm_base_url_blocks_private_literal(url):
    with pytest.raises(LLMProviderError, match="内网|保留"):
        validate_llm_base_url(url, resolver=None)


def test_llm_base_url_blocks_any_private_dns_answer():
    with pytest.raises(LLMProviderError, match="内网|保留"):
        validate_llm_base_url(
            "https://llm.internal.example/v1",
            resolver=lambda host, port: ["93.184.216.34", "10.1.2.3"],
        )


def test_llm_base_url_rejects_credentials_and_accepts_public():
    with pytest.raises(LLMProviderError, match="内嵌"):
        validate_llm_base_url("https://user:pass@api.deepseek.com/v1",
                              resolver=lambda h, p: ["93.184.216.34"])
    validate_llm_base_url("https://api.deepseek.com/v1",
                          resolver=lambda h, p: ["93.184.216.34"])


def test_llm_refuses_private_base_url_before_any_request(monkeypatch):
    calls: list[int] = []
    monkeypatch.setattr("webvuln.agent.openai_llm._open_no_redirect",
                        lambda *a, **k: calls.append(1))
    llm = OpenAICompatibleLLM("https://127.0.0.1:9093/v1", "sk-test", "m")
    with pytest.raises(LLMProviderError, match="内网|保留"):
        llm.complete("hi")
    assert calls == [], "被拦截的 Base URL 不得发出任何请求"


# ------------------------------------------------------------------ 5. ttl=0 禁用缓存
def test_zero_ttl_disables_cache_both_directions(tmp_path):
    db = Database(str(tmp_path / "ttl0.db"))
    cache = SQLiteDecisionCache(db, ttl=0)
    cache.put("k", _FakeDecision())
    assert db.one("SELECT 1 AS x FROM decision_cache WHERE cache_key=?", ("k",)) is None

    # 即使表里已有一行（例如 TTL 从正数改成 0），ttl=0 也必须判未命中
    db.execute(
        "INSERT INTO decision_cache(cache_key,response_json,created_at,hits) VALUES(?,?,?,0)",
        ("legacy", json.dumps({"x": 1}), "2999-01-01T00:00:00+00:00"),
    )
    assert cache.get("legacy") is None


# ------------------------------------------------------------------ 7. 登录防爆破 + 审计
def test_login_locks_after_max_failures_and_audits(container):
    client = _client(container)
    now = [1_800_000_000.0]
    container.login_guard._clock = lambda: now[0]

    for _ in range(4):
        r = client.post("/api/auth/login", json={"username": "sub1", "password": "wrong"})
        assert r.status_code == 401
        now[0] += 1

    fifth = client.post("/api/auth/login", json={"username": "sub1", "password": "wrong"})
    assert fifth.status_code == 429
    # 锁定期间即使密码正确也拒绝
    blocked = client.post("/api/auth/login", json={"username": "sub1", "password": "subpass1"})
    assert blocked.status_code == 429
    assert int(blocked.headers["retry-after"]) > 0

    audits = container.db.query(
        "SELECT success FROM login_attempts WHERE username='sub1' ORDER BY id"
    )
    assert [row["success"] for row in audits] == [0, 0, 0, 0, 0]

    # 锁定到期后可以正常登录，并留下成功审计
    now[0] += 901
    ok = client.post("/api/auth/login", json={"username": "sub1", "password": "subpass1"})
    assert ok.status_code == 200
    audits = container.db.query(
        "SELECT success FROM login_attempts WHERE username='sub1' ORDER BY id"
    )
    assert [row["success"] for row in audits] == [0, 0, 0, 0, 0, 1]

    # 成功登录后失败计数归零：再错 4 次仍是 401，不继承锁定前的旧失败
    for _ in range(4):
        now[0] += 1
        r = client.post("/api/auth/login", json={"username": "sub1", "password": "wrong"})
        assert r.status_code == 401


def test_login_throttle_counts_username_across_ips(container):
    svc = LoginAttemptService(container.db, max_failures=5,
                              lockout_seconds=900, window_seconds=900,
                              clock=lambda: 1000.0)
    for i in range(5):
        svc.record("bob", f"10.0.0.{i}", success=False)
    # 换一个 IP 也处于锁定（用户名维度），重启不丢（状态在库内）
    assert svc.retry_after("bob", "10.0.0.99") == 900
    assert svc.retry_after("alice", "10.0.0.1") == 0


# ------------------------------------------------------------------ 8. JWT 吊销与角色以库为准
def test_role_is_read_from_db_not_token(container):
    client = _client(container)
    sub = auth_headers(container, "sub1", "subpass1")
    assert client.get("/api/llm-config", headers=sub).status_code == 403

    # 直接改库里的角色（不经过 set_role）：旧令牌立即按新角色生效
    container.db.execute("UPDATE users SET role='admin' WHERE username='sub1'")
    assert client.get("/api/llm-config", headers=sub).status_code == 200

    # 管理员改角色（版本自增）→ 旧令牌立即作废
    container.users.set_role("sub1", Role.APPROVER)
    assert client.get("/api/llm-config", headers=sub).status_code == 401


def test_legacy_token_without_version_still_accepted(container):
    """兼容旧令牌：升级前签发的令牌（无 ver）仍可用，直到被吊销或过期。"""
    client = _client(container)
    legacy = _token_without_ver(container.settings.jwt_secret, "admin", "admin")
    headers = {"Authorization": f"Bearer {legacy}"}
    assert client.get("/api/llm-config", headers=headers).status_code == 200
    container.users.bump_token_version("admin")
    assert client.get("/api/llm-config", headers=headers).status_code == 401


def test_password_change_and_delete_revoke_old_tokens(container):
    client = _client(container)
    old = auth_headers(container, "sub1", "subpass1")
    container.users.change_password("sub1", "newpass1")
    assert client.get("/api/llm-config", headers=old).status_code == 401
    fresh = client.post("/api/auth/login",
                        json={"username": "sub1", "password": "newpass1"})
    assert fresh.status_code == 200

    container.users.delete("sub1")
    headers = {"Authorization": f"Bearer {fresh.json()['token']}"}
    assert client.get("/api/llm-config", headers=headers).status_code == 401


# ------------------------------------------------------------------ 9. health / CORS / docs
def test_public_health_leaks_no_metadata(container):
    client = _client(container)
    r = client.get("/api/health")
    assert r.status_code == 200 and r.json() == {"status": "ok"}

    assert client.get("/api/health/details").status_code == 401
    sub = auth_headers(container, "sub1", "subpass1")
    assert client.get("/api/health/details", headers=sub).status_code == 403
    admin = auth_headers(container, "admin", "admin123")
    detail = client.get("/api/health/details", headers=admin)
    assert detail.status_code == 200
    assert {"evidence", "budget_limits", "app_version"} <= set(detail.json())


def test_cors_is_default_deny_and_allowlist_only(container):
    plain = _client(container)
    r = plain.get("/api/health", headers={"Origin": "https://evil.example"})
    assert "access-control-allow-origin" not in r.headers

    s = replace(container.settings, cors_origins="https://app.example.com")
    client = TestClient(create_app(s, container=container))
    good = client.get("/api/health", headers={"Origin": "https://app.example.com"})
    assert good.headers.get("access-control-allow-origin") == "https://app.example.com"
    evil = client.get("/api/health", headers={"Origin": "https://evil.example"})
    assert "access-control-allow-origin" not in evil.headers


def test_docs_are_disabled_by_default(container):
    client = _client(container)
    assert client.get("/docs").status_code == 404
    assert client.get("/openapi.json").status_code == 404

    s = replace(container.settings, web_docs_enabled=True)
    enabled_client = TestClient(create_app(s, container=container))
    assert enabled_client.get("/docs").status_code == 200
    assert enabled_client.get("/openapi.json").status_code == 200


# ------------------------------------------------------------------ 10. CGNAT / 映射地址
@pytest.mark.parametrize("ip", [
    "100.64.0.1", "100.127.255.254",              # RFC 6598 CGNAT
    "::ffff:100.64.0.1", "::ffff:127.0.0.1",      # IPv4-mapped IPv6
    "127.0.0.1", "10.0.0.5", "169.254.169.254", "fc00::1",
])
def test_restricted_ips_include_cgnat_and_mapped(ip):
    assert is_restricted_ip(ip) is True


@pytest.mark.parametrize("ip", ["93.184.216.34", "8.8.8.8", "100.128.0.1"])
def test_public_ips_are_allowed(ip):
    assert is_restricted_ip(ip) is False


# ------------------------------------------------------------------ 6. 迁移版本 / 旧库升级
def test_schema_current_version_columns_and_tables(tmp_path):
    db = Database(str(tmp_path / "fresh.db"))
    assert db.one("PRAGMA user_version")["user_version"] == SCHEMA_VERSION
    assert "token_version" in {r["name"] for r in db.query("PRAGMA table_info(users)")}
    assert "api_key_ciphertext" in {r["name"] for r in db.query("PRAGMA table_info(llm_config)")}
    assert db.one(
        "SELECT 1 AS x FROM sqlite_master WHERE type='table' AND name='login_attempts'"
    )
    # v1.1.8（v7）：清单导入批次与批量授权留痕（新建库必须自带）
    assert "catalog_batch_id" in {
        r["name"] for r in db.query("PRAGMA table_info(targets)")}
    assert "batch_id" in {
        r["name"] for r in db.query("PRAGMA table_info(approvals)")}
    assert db.one(
        "SELECT 1 AS x FROM sqlite_master WHERE type='table' AND name='catalog_imports'"
    )


def test_v5_database_upgrades_to_current_version(tmp_path):
    path = str(tmp_path / "v5.db")
    conn = sqlite3.connect(path)
    conn.executescript("""
        CREATE TABLE users(username TEXT PRIMARY KEY, password_hash TEXT NOT NULL,
            role TEXT NOT NULL, created_at TEXT NOT NULL);
        CREATE TABLE llm_config(id INTEGER PRIMARY KEY CHECK (id=1),
            enabled INTEGER NOT NULL DEFAULT 0, provider TEXT NOT NULL DEFAULT 'openai',
            base_url TEXT NOT NULL DEFAULT '', model TEXT NOT NULL DEFAULT '',
            api_key TEXT NOT NULL DEFAULT '', updated_at TEXT, updated_by TEXT);
        INSERT INTO users VALUES('admin', 'hash', 'admin', '2026-01-01');
        INSERT INTO llm_config(id, enabled, base_url, model, api_key)
            VALUES(1, 1, 'https://api.deepseek.com/v1', 'deepseek-chat', 'sk-plain');
    """)
    conn.commit()
    conn.close()

    db = Database(path)
    assert db.one("PRAGMA user_version")["user_version"] == SCHEMA_VERSION
    # v7 的新列在同一轮迁移里补齐，旧库升级后照旧能用
    assert "catalog_batch_id" in {
        r["name"] for r in db.query("PRAGMA table_info(targets)")}
    user_cols = {r["name"] for r in db.query("PRAGMA table_info(users)")}
    assert "token_version" in user_cols and db.one(
        "SELECT token_version FROM users WHERE username='admin'")["token_version"] == 0
    llm_cols = {r["name"] for r in db.query("PRAGMA table_info(llm_config)")}
    assert "api_key_ciphertext" in llm_cols
    assert db.one("SELECT api_key FROM llm_config WHERE id=1")["api_key"] == "sk-plain"


# ------------------------------------------------------------------ 6. 无主密钥拒绝保存 Key
def test_save_without_protector_refused():
    from webvuln.agent.llm_config import save_config

    with pytest.raises(ValueError, match="WEBVULN_EVIDENCE_MASTER_KEYS"):
        save_config(Database(":memory:"), enabled=True, provider="openai",
                    base_url="", model="", api_key="sk-x", actor="admin",
                    protector=None)


def test_llm_router_rejects_non_admin_read(container):
    client = _client(container)
    admin = auth_headers(container, "admin", "admin123")
    sub = auth_headers(container, "sub1", "subpass1")
    signer = auth_headers(container, "sig1", "sigpass1")
    assert client.get("/api/llm-config", headers=admin).status_code == 200
    assert client.get("/api/llm-config", headers=sub).status_code == 403
    assert client.get("/api/llm-config", headers=signer).status_code == 403


def test_get_config_without_protector_hides_key(container):
    from webvuln.agent.llm_config import save_config

    save_config(container.db, enabled=True, provider="openai",
                base_url="https://api.deepseek.com/v1", model="deepseek-chat",
                api_key="sk-hidden-key", actor="admin",
                protector=container.protector)
    assert get_config(container.db)["api_key"] == ""
