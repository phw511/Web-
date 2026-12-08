"""安全默认值回归：默认 JWT 密钥必须让服务拒绝启动。

v1.0.0 的 `Settings.jwt_secret` 默认是 `"change-me-in-production"`，而代码里
没有任何地方拒绝它。任何读过源码的人都能用这份公开字符串签出 `role=admin`
的令牌，双人审批、角色校验、审计留痕全部形同虚设——而且系统看起来一切正常。

"看起来正常"正是这类缺陷最难被发现的原因，所以用测试把"拒绝启动"钉死。
"""
from __future__ import annotations

import pytest

from webvuln.config import INSECURE_JWT_SECRETS, Settings


@pytest.mark.parametrize("secret", sorted(INSECURE_JWT_SECRETS))
def test_insecure_secret_is_rejected(secret):
    with pytest.raises(ValueError, match="WEBVULN_JWT_SECRET"):
        Settings(jwt_secret=secret).validate_security()


def test_short_secret_is_rejected():
    with pytest.raises(ValueError):
        Settings(jwt_secret="abc123").validate_security()


def test_strong_secret_passes():
    Settings(jwt_secret="f3" * 32).validate_security()   # 不抛异常即通过


def test_web_app_refuses_to_start_with_default_secret():
    from webvuln.web.app import create_app

    with pytest.raises(ValueError, match="WEBVULN_JWT_SECRET"):
        create_app(Settings())


def test_default_secret_token_would_have_been_forgeable():
    """证明这个默认值确实是可利用的：用它签出的 admin 令牌能被正常验签。"""
    from webvuln.web.security import TokenService

    forged = TokenService("change-me-in-production").issue("attacker", "admin")
    payload = TokenService("change-me-in-production").parse(forged)
    assert payload["role"] == "admin"


def test_importing_web_app_has_no_side_effects(tmp_path, monkeypatch):
    """导入模块不应该顺手建库建目录（v1.0.0 的模块级 create_app 会这么干）。"""
    import importlib

    monkeypatch.chdir(tmp_path)
    module = importlib.import_module("webvuln.web.app")
    importlib.reload(module)

    assert not (tmp_path / "data").exists()
    assert not (tmp_path / "evidence").exists()
