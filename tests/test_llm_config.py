"""LLM 配置持久化、运行时降级与路由门禁回归。"""
from fastapi.testclient import TestClient

from webvuln.agent.llm_config import get_config, mask_key, save_config
from webvuln.contracts.attack import default_registry
from webvuln.models.schemas import FindingCandidate, VulnType, now_iso, uid
from webvuln.web.app import create_app
from tests.conftest import auth_headers


def _cand():
    return FindingCandidate(
        id=uid("cand"), scan_id="s1", target_id="t1", vuln_type=VulnType.SQLI,
        endpoint="http://x", parameter="q", claim="布尔信号明显",
        detector="test", created_at=now_iso())


def test_mask_key():
    assert mask_key("") == ""
    assert mask_key("ab") == "****"
    assert mask_key("sk-test1234567890abcd").endswith("abcd")


def test_save_preserves_and_clears_key(container):
    save_config(container.db, enabled=True, provider="openai",
                base_url="https://api.deepseek.com/v1", model="deepseek-chat",
                api_key="sk-secret1234", actor="admin")
    # 不传 Key（None）→ 保留已存 Key
    save_config(container.db, enabled=True, provider="openai",
                base_url="https://api.deepseek.com/v1", model="deepseek-chat",
                api_key=None, actor="admin")
    assert get_config(container.db)["api_key"] == "sk-secret1234"
    # 空串 → 显式清除
    save_config(container.db, enabled=False, provider="openai",
                base_url="", model="", api_key="", actor="admin")
    assert get_config(container.db)["api_key"] == ""


def test_runtime_agent_falls_back_to_rule_when_disabled(container):
    # 库内未启用 → 装配期默认规则 Agent 兜底，零网络
    dec = container.agent.decide(_cand(), default_registry())
    assert dec.decision_source == "rule"


def test_config_endpoint_read_masked_and_admin_gate(container):
    client = TestClient(create_app(container.settings, container=container))
    admin = auth_headers(container, "admin", "admin123")
    sub = auth_headers(container, "sub1", "subpass1")

    # 未登录读不到
    assert client.get("/api/llm-config").status_code == 401

    # 提交人写配置被拒
    r = client.post("/api/llm-config", json={"enabled": False}, headers=sub)
    assert r.status_code == 403

    # 管理员保存
    r = client.post("/api/llm-config", json={
        "enabled": True, "provider": "openai",
        "base_url": "https://api.deepseek.com/v1", "model": "deepseek-chat",
        "api_key": "sk-secret1234",
    }, headers=admin)
    assert r.status_code == 200
    body = r.json()
    assert body["enabled"] is True and body["has_key"] is True
    assert body["api_key"] != "sk-secret1234"  # 回显必须掩码

    # 读取同样掩码
    got = client.get("/api/llm-config", headers=admin).json()
    assert got["model"] == "deepseek-chat"
    assert got["api_key"].startswith("****")
