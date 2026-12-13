"""`load_settings()` 的环境变量装配口径（健康项 3.2 的回归钉）。

v1.1.1 的 `load_settings` 是 25 行、每行 200 字符的压缩串（`_s(n,d)`/`_i(n,d)`
单字母函数 + 分号连写），读不出"哪个环境变量对应哪个字段"，改动时极易错位。
重写成语义化的表驱动之后，这份测试把每条口径固定下来，避免"改得更好读、
顺手改坏了语义"这种最常见的重构事故。

其中 `test_single_master_key_uses_effective_active_key_id` 钉的是一个真缺陷：
v1.1.0 先包装单密钥、后读 `ACTIVE_KEY_ID`，两者同时设置时密钥会被塞进默认键名下。
"""
from __future__ import annotations

import json

import pytest

from webvuln.config import (
    DEFAULT_LLM_BASE_URL,
    DEFAULT_LLM_MODEL,
    Settings,
    load_settings,
)


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    """清空所有会影响装配的环境变量，保证每条用例从"全默认"起步。"""
    from webvuln.config import _CROSS_ORIGIN_ENV, _INT_ENV_FIELDS, _STR_ENV_FIELDS

    names = [name for name, _ in _STR_ENV_FIELDS]
    names += [name for name, _ in _INT_ENV_FIELDS]
    names += [_CROSS_ORIGIN_ENV, "WEBVULN_EVIDENCE_MASTER_KEY"]
    for name in names:
        monkeypatch.delenv(name, raising=False)


def test_no_env_equals_defaults():
    assert load_settings() == Settings()


def test_defaults_point_at_deepseek():
    """默认值与前端 placeholder 同源；这里钉住后端这一侧。"""
    settings = load_settings()
    assert settings.llm_base_url == DEFAULT_LLM_BASE_URL
    assert settings.llm_model == DEFAULT_LLM_MODEL


def test_string_fields_are_read_by_the_table(monkeypatch):
    monkeypatch.setenv("WEBVULN_DB_PATH", "/tmp/custom.db")
    monkeypatch.setenv("WEBVULN_LLM_MODEL", "custom-model")
    settings = load_settings()
    assert settings.db_path == "/tmp/custom.db"
    assert settings.llm_model == "custom-model"


def test_integer_fields_are_read_by_the_table(monkeypatch):
    monkeypatch.setenv("WEBVULN_MAX_ATTACK_REQUESTS", "7")
    monkeypatch.setenv("WEBVULN_DISCOVERY_MAX_DEPTH", "5")
    settings = load_settings()
    assert settings.max_attack_requests_per_target == 7
    assert settings.discovery_max_depth == 5


@pytest.mark.parametrize("raw", ["", "abc", "3.5"])
def test_unparsable_integer_falls_back_to_default(monkeypatch, raw):
    """非法整数不让进程起不来，但也不能静默变成 0 或截断值。"""
    monkeypatch.setenv("WEBVULN_LLM_TIMEOUT_SECONDS", raw)
    assert load_settings().llm_timeout_seconds == Settings().llm_timeout_seconds


def test_integer_surrounding_whitespace_is_tolerated(monkeypatch):
    """`int()` 本来就吃首尾空格，与 v1.1.1 的 `_i()` 口径一致（不算新行为）。"""
    monkeypatch.setenv("WEBVULN_LLM_TIMEOUT_SECONDS", " 12 ")
    assert load_settings().llm_timeout_seconds == 12


def test_empty_string_falls_back_to_default(monkeypatch):
    """空串按"未设置"处理：编排模板里的 `VAR=` 不该把默认值清成空。"""
    monkeypatch.setenv("WEBVULN_SIGNING_KEY_ID", "")
    assert load_settings().signing_key_id == Settings().signing_key_id


def test_agent_mode_is_lowercased(monkeypatch):
    monkeypatch.setenv("WEBVULN_AGENT_MODE", "LLM")
    assert load_settings().agent_mode == "llm"


def test_base_url_trailing_slash_is_stripped(monkeypatch):
    monkeypatch.setenv("WEBVULN_LLM_BASE_URL", "https://api.deepseek.com/v1/")
    assert load_settings().llm_base_url == "https://api.deepseek.com/v1"


def test_cross_origin_flag_only_opens_on_explicit_truthy(monkeypatch):
    assert load_settings().discovery_same_origin_only is True
    for raw in ("0", "false", "no", ""):
        monkeypatch.setenv("WEBVULN_DISCOVERY_CROSS_ORIGIN", raw)
        assert load_settings().discovery_same_origin_only is True
    for raw in ("1", "true", "TRUE", "yes"):
        monkeypatch.setenv("WEBVULN_DISCOVERY_CROSS_ORIGIN", raw)
        assert load_settings().discovery_same_origin_only is False


def test_single_master_key_is_wrapped_under_active_key_id(monkeypatch):
    monkeypatch.setenv("WEBVULN_EVIDENCE_MASTER_KEY", "a2V5LWJ5dGVz")
    wrapped = json.loads(load_settings().evidence_master_keys_json)
    assert wrapped == {"v1": "a2V5LWJ5dGVz"}


def test_single_master_key_uses_effective_active_key_id(monkeypatch):
    """同时设置单密钥与自定义 active id 时，键名必须是那个自定义 id。

    v1.1.0 的顺序是先包装、后读 id，于是密钥被存到 "v1" 名下，
    而运行时按 "v2" 找钥匙 → 证据解密/校验失败，报的却是"证据不完整"。
    """
    monkeypatch.setenv("WEBVULN_EVIDENCE_ACTIVE_KEY_ID", "v2")
    monkeypatch.setenv("WEBVULN_EVIDENCE_MASTER_KEY", "a2V5LWJ5dGVz")
    settings = load_settings()
    assert settings.evidence_active_key_id == "v2"
    assert json.loads(settings.evidence_master_keys_json) == {"v2": "a2V5LWJ5dGVz"}


def test_explicit_master_keys_json_wins_over_single_key(monkeypatch):
    explicit = json.dumps({"v9": "ZXhwbGljaXQ="})
    monkeypatch.setenv("WEBVULN_EVIDENCE_MASTER_KEYS", explicit)
    monkeypatch.setenv("WEBVULN_EVIDENCE_MASTER_KEY", "aWdub3JlZA==")
    assert load_settings().evidence_master_keys_json == explicit


def test_validate_security_still_rejects_factory_secret():
    """重写 config 时不得动到装配期安全自检。"""
    with pytest.raises(ValueError):
        Settings().validate_security()
