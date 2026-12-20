"""账号、令牌与登录防爆破：PBKDF2 密码散列 + HS256 JWT（纯标准库，零额外依赖）。

v1.1.4 安全整改：
- **令牌可吊销**：签发时写入 `ver`（用户当前 `token_version`）；`get_current_user`
  每次请求查库比对版本并以库内角色为准。改密/改角色/删号后旧令牌立即失效。
  旧令牌没有 `ver` 字段按 0 处理，升级后仍可用（兼容），直到被吊销或过期。
- **登录防爆破**：`LoginAttemptService` 把每次尝试（成功/失败）落 `login_attempts`，
  窗口内失败达到上限即锁定一段时间（同时按用户名与 用户名+IP 累计）；
  锁定状态在数据库里，重启/多进程一致。
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import time
from datetime import datetime, timezone
from typing import Callable

from webvuln.db.database import Database
from webvuln.models.schemas import Role, now_iso


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    pad = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + pad)


def hash_password(password: str, salt: bytes | None = None,
                  iterations: int = 200_000) -> str:
    salt = salt or os.urandom(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations)
    return f"pbkdf2${iterations}${salt.hex()}${dk.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        _, iters, salt_hex, hash_hex = stored.split("$")
        dk = hashlib.pbkdf2_hmac(
            "sha256", password.encode(), bytes.fromhex(salt_hex), int(iters)
        )
        return hmac.compare_digest(dk.hex(), hash_hex)
    except (ValueError, AttributeError):
        return False


class TokenService:
    def __init__(self, secret: str, ttl_seconds: int = 8 * 3600):
        self.secret = secret.encode()
        self.ttl = ttl_seconds

    def issue(self, username: str, role: str, token_version: int = 0) -> str:
        header = _b64url(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
        payload = _b64url(json.dumps({
            "sub": username, "role": role,
            "ver": int(token_version),
            "iat": int(time.time()), "exp": int(time.time()) + self.ttl,
        }).encode())
        sig = _b64url(hmac.new(self.secret, f"{header}.{payload}".encode(),
                               hashlib.sha256).digest())
        return f"{header}.{payload}.{sig}"

    def parse(self, token: str) -> dict:
        """校验签名与过期时间；**不**判断用户是否仍存在/角色是否变化（那是查库层的事）。"""
        try:
            header, payload, sig = token.split(".")
        except ValueError as e:
            raise ValueError("令牌格式非法") from e
        expected = _b64url(hmac.new(self.secret, f"{header}.{payload}".encode(),
                                    hashlib.sha256).digest())
        if not hmac.compare_digest(sig, expected):
            raise ValueError("令牌签名无效")
        data = json.loads(_b64url_decode(payload))
        if data.get("exp", 0) < time.time():
            raise ValueError("令牌已过期")
        return data


class UserService:
    def __init__(self, db: Database):
        self.db = db

    def create(self, username: str, password: str, role: Role) -> None:
        if not username or len(password) < 6:
            raise ValueError("用户名非空且密码至少 6 位")
        if self.db.one("SELECT 1 FROM users WHERE username=?", (username,)):
            raise ValueError(f"用户已存在: {username}")
        self.db.execute(
            "INSERT INTO users(username,password_hash,role,created_at) VALUES(?,?,?,?)",
            (username, hash_password(password), role.value, now_iso()),
        )

    def get(self, username: str) -> dict | None:
        return self.db.one("SELECT * FROM users WHERE username=?", (username,))

    def list_users(self) -> list[dict]:
        """用户列表（管理页用）：只回非敏感字段，绝不带 password_hash。"""
        rows = self.db.query(
            "SELECT username, role, created_at FROM users ORDER BY created_at, username"
        )
        return [
            {"username": r["username"], "role": r["role"],
             "created_at": r["created_at"]}
            for r in rows
        ]

    def count_admins(self) -> int:
        """当前管理员数量：改角色/删除前用来守住"至少保留一名管理员"。"""
        row = self.db.one(
            "SELECT COUNT(*) AS n FROM users WHERE role=?", (Role.ADMIN.value,)
        )
        return int(row["n"]) if row else 0

    def verify(self, username: str, password: str) -> dict | None:
        row = self.db.one("SELECT * FROM users WHERE username=?", (username,))
        if row and verify_password(password, row["password_hash"]):
            return {
                "username": row["username"],
                "role": row["role"],
                "token_version": int(row.get("token_version") or 0),
            }
        return None

    def bump_token_version(self, username: str) -> None:
        """自增版本号：该用户已签发的全部令牌立即失效。"""
        self.db.execute(
            "UPDATE users SET token_version=token_version+1 WHERE username=?",
            (username,),
        )

    def set_role(self, username: str, role: Role) -> None:
        """改角色并吊销旧令牌（旧令牌里的 role 不再被信任）。"""
        self.db.execute(
            "UPDATE users SET role=?, token_version=token_version+1 WHERE username=?",
            (role.value, username),
        )

    def change_password(self, username: str, new_password: str) -> None:
        if len(new_password) < 6:
            raise ValueError("密码至少 6 位")
        self.db.execute(
            "UPDATE users SET password_hash=?, token_version=token_version+1 "
            "WHERE username=?",
            (hash_password(new_password), username),
        )

    def delete(self, username: str) -> None:
        """删除账号：之后该用户名的令牌查库不到 → 401，不再需要单独的吊销表。"""
        self.db.execute("DELETE FROM users WHERE username=?", (username,))


class LoginAttemptService:
    """登录失败审计与锁定（DB 持久化）。

    锁定判定取两个维度里更晚的解封时间：
    1. 同一用户名在窗口内失败次数达到上限（防换 IP 分布式爆破）；
    2. 同一 用户名+IP 失败次数达到上限（防单点高频猜测）。
    成功登录会重置其所在一侧的失败计数（以"最后一次成功"之后开始计数实现，
    审计行本身不删除，保留完整失败记录）。
    """

    _FAILURES_SQL = (
        "SELECT COUNT(*) AS n, MAX(created_at) AS last FROM login_attempts "
        "WHERE username=? AND success=0 AND created_at>=? "
        "AND created_at > COALESCE("
        "(SELECT MAX(created_at) FROM login_attempts "
        "WHERE username=? AND success=1{ip_clause}), '')"
    )

    def __init__(self, db: Database, max_failures: int = 5,
                 lockout_seconds: int = 900, window_seconds: int = 900,
                 clock: Callable[[], float] = time.time):
        self.db = db
        self.max_failures = max(1, int(max_failures))
        self.lockout_seconds = max(0, int(lockout_seconds))
        self.window_seconds = max(1, int(window_seconds))
        self._clock = clock

    @staticmethod
    def _iso(ts: float) -> str:
        return datetime.fromtimestamp(ts, timezone.utc).isoformat()

    def record(self, username: str, ip: str, success: bool) -> None:
        now = self._clock()
        self.db.execute(
            "INSERT INTO login_attempts(username,ip,success,created_at) VALUES(?,?,?,?)",
            (username, ip, 1 if success else 0, self._iso(now)),
        )
        # 只保留窗口/锁定期的两倍，避免审计表无限增长（历史安全事件另由归档承担）
        keep_from = self._iso(now - max(self.window_seconds, self.lockout_seconds) * 2)
        self.db.execute("DELETE FROM login_attempts WHERE created_at < ?", (keep_from,))

    def retry_after(self, username: str, ip: str) -> int:
        """返回还需等待的秒数（向上取整）；0 表示未锁定。"""
        if self.lockout_seconds <= 0:
            return 0
        now = self._clock()
        window_start = self._iso(now - self.window_seconds)
        locked_until = 0.0
        for ip_clause, params in (
            ("", (username, window_start, username)),
            (" AND ip=?", (username, window_start, username, ip)),
        ):
            row = self.db.one(self._FAILURES_SQL.format(ip_clause=ip_clause), params)
            if row and row["n"] >= self.max_failures and row["last"]:
                last_ts = datetime.fromisoformat(row["last"]).timestamp()
                locked_until = max(locked_until, last_ts + self.lockout_seconds)
        if locked_until <= now:
            return 0
        return int(locked_until - now + 0.999)
