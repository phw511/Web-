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
                api_key="sk-secret1234", actor="admin",
                protector=container.protector)
    # 不传 Key（None）→ 保留已存 Key
    save_config(container.db, enabled=True, provider="openai",
                base_url="https://api.deepseek.com/v1", model="deepseek-chat",
                api_key=None, actor="admin", protector=container.protector)
    assert get_config(container.db, container.protector)["api_key"] == "sk-secret1234"
    # 空串 → 显式清除
    save_config(container.db, enabled=False, provider="openai",
                base_url="", model="", api_key="", actor="admin",
                protector=container.protector)
    assert get_config(container.db, container.protector)["api_key"] == ""


def test_key_is_encrypted_at_rest_and_plaintext_column_is_empty(container):
    save_config(container.db, enabled=True, provider="openai",
                base_url="https://api.deepseek.com/v1", model="deepseek-chat",
                api_key="sk-plaintext-should-not-appear", actor="admin",
                protector=container.protector)
    row = container.db.one("SELECT api_key, api_key_ciphertext FROM llm_config WHERE id=1")
    assert row["api_key"] == "", "旧明文列必须只写空串"
    assert row["api_key_ciphertext"]
    assert "sk-plaintext-should-not-appear" not in row["api_key_ciphertext"]
    assert get_config(container.db, container.protector)["api_key"] == "sk-plaintext-should-not-appear"
    # 没有解密器的调用方拿不到 Key
    assert get_config(container.db)["api_key"] == ""


def test_saving_key_without_protector_is_refused(container):
    import pytest

    with pytest.raises(ValueError, match="WEBVULN_EVIDENCE_MASTER_KEYS"):
        save_config(container.db, enabled=True, provider="openai",
                    base_url="https://api.deepseek.com/v1", model="deepseek-chat",
                    api_key="sk-secret1234", actor="admin", protector=None)


def test_legacy_plaintext_key_is_migrated_on_container_build(tmp_path):
    from webvuln.config import Settings
    from webvuln.container import Container
    from webvuln.evidence.keygen import generate_evidence_master_key

    db_path = str(tmp_path / "legacy-llm.db")
    # 先在不配主密钥的情况下造出"旧版本明文行"
    from webvuln.db.database import Database
    db = Database(db_path)
    db.execute(
        "INSERT INTO llm_config(id,enabled,provider,base_url,model,api_key) "
        "VALUES(1,1,'openai','https://api.deepseek.com/v1','deepseek-chat','sk-legacy-plain')"
    )
    db.close()

    settings = Settings(
        db_path=db_path, evidence_dir=str(tmp_path / "evidence"),
        jwt_secret="test-only-secret-0123456789abcdef",
        evidence_master_keys_json=generate_evidence_master_key("v1"),
        evidence_active_key_id="v1",
    )
    c = Container(settings)
    row = c.db.one("SELECT api_key, api_key_ciphertext FROM llm_config WHERE id=1")
    assert row["api_key"] == "" and row["api_key_ciphertext"]
    assert "sk-legacy-plain" not in row["api_key_ciphertext"]
    assert get_config(c.db, c.protector)["api_key"] == "sk-legacy-plain"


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

    # 提交人写配置被拒、读配置也被拒（最小权限：仅 admin）
    r = client.post("/api/llm-config", json={"enabled": False}, headers=sub)
    assert r.status_code == 403
    assert client.get("/api/llm-config", headers=sub).status_code == 403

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
