import json, os
from dataclasses import dataclass

# 出厂默认密钥：仅用于"能跑起来看界面"，绝不能进生产。
# v1.0.0 的问题是这个值被静默接受——任何人拿这份公开字符串就能伪造 role=admin
# 的令牌，双人审批形同虚设。v1.0.1 起由 `Settings.validate_security()` 在装配期硬拦。
INSECURE_JWT_SECRETS = frozenset({
    "change-me-in-production",
    "change-me",
    "secret",
    "dev",
    "",
})

@dataclass
class Settings:
    db_path: str = "data/app.db"
    evidence_dir: str = "evidence"
    jwt_secret: str = "change-me-in-production"
    jwt_ttl_seconds: int = 8 * 3600
    http_timeout: int = 10
    app_version: str = "1.1.0"
    agent_mode: str = "rule"
    llm_rounds_per_target: int = 10
    scan_timeout_seconds: int = 300
    max_attack_requests_per_target: int = 50
    max_concurrency: int = 2
    # 站点发现上限（v1.1.0）：独立于攻击预算，防止爬虫把扫描拖死或越界
    discovery_max_pages: int = 12
    discovery_max_depth: int = 2
    discovery_same_origin_only: bool = True
    evidence_master_keys_json: str = ""
    evidence_active_key_id: str = "v1"
    signing_private_key: str = ""
    signing_public_key: str = ""
    signing_key_id: str = "signing-v1"
    llm_base_url: str = "https://api.openai.com/v1"
    llm_api_key: str = ""
    llm_model: str = "gpt-4o-mini"
    llm_timeout_seconds: int = 30
    llm_max_retries: int = 1
    llm_cache_ttl_seconds: int = 3600
    truth_benchmark: str = "dvwa"

    def validate_security(self) -> None:
        """装配期安全自检：宁可启动失败，也不要带着可伪造的令牌跑起来。

        这类"默认值型"漏洞最危险的地方在于系统看起来一切正常——登录能过、
        审批能点、审计日志也齐全，只是任何读过源码的人都能自己签发管理员令牌。
        """
        secret = (self.jwt_secret or "").strip()
        if secret in INSECURE_JWT_SECRETS or len(secret) < 16:
            raise ValueError(
                "WEBVULN_JWT_SECRET 不安全：当前值来自出厂默认或长度不足 16 字符。"
                "该密钥用于签发登录令牌，使用默认值等于允许任何人伪造管理员身份、"
                "绕过双人审批。请设置一个随机长字符串后再启动，例如：\n"
                "  set WEBVULN_JWT_SECRET=<openssl rand -hex 32 的输出>"
            )

def _s(n,d):
    v=os.environ.get(n); return v if v not in (None,"") else d
def _i(n,d):
    try: return int(os.environ.get(n,d))
    except (TypeError,ValueError): return d

def load_settings():
    s=Settings(); s.db_path=_s("WEBVULN_DB_PATH",s.db_path); s.evidence_dir=_s("WEBVULN_EVIDENCE_DIR",s.evidence_dir)
    s.jwt_secret=_s("WEBVULN_JWT_SECRET",s.jwt_secret); s.jwt_ttl_seconds=_i("WEBVULN_JWT_TTL",s.jwt_ttl_seconds)
    s.http_timeout=_i("WEBVULN_HTTP_TIMEOUT",s.http_timeout); s.app_version=_s("WEBVULN_APP_VERSION",s.app_version)
    s.agent_mode=_s("WEBVULN_AGENT_MODE",s.agent_mode).lower(); s.llm_rounds_per_target=_i("WEBVULN_LLM_ROUNDS",s.llm_rounds_per_target)
    s.scan_timeout_seconds=_i("WEBVULN_SCAN_TIMEOUT",s.scan_timeout_seconds); s.max_attack_requests_per_target=_i("WEBVULN_MAX_ATTACK_REQUESTS",s.max_attack_requests_per_target)
    s.max_concurrency=_i("WEBVULN_MAX_CONCURRENCY",s.max_concurrency)
    s.discovery_max_pages=_i("WEBVULN_DISCOVERY_MAX_PAGES",s.discovery_max_pages)
    s.discovery_max_depth=_i("WEBVULN_DISCOVERY_MAX_DEPTH",s.discovery_max_depth)
    s.discovery_same_origin_only=os.environ.get("WEBVULN_DISCOVERY_CROSS_ORIGIN","").lower() not in ("1","true","yes")
    s.evidence_master_keys_json=_s("WEBVULN_EVIDENCE_MASTER_KEYS",s.evidence_master_keys_json)
    single=_s("WEBVULN_EVIDENCE_MASTER_KEY","")
    if not s.evidence_master_keys_json and single: s.evidence_master_keys_json=json.dumps({s.evidence_active_key_id:single})
    s.evidence_active_key_id=_s("WEBVULN_EVIDENCE_ACTIVE_KEY_ID",s.evidence_active_key_id)
    s.signing_private_key=_s("WEBVULN_SIGNING_PRIVATE_KEY",s.signing_private_key); s.signing_public_key=_s("WEBVULN_SIGNING_PUBLIC_KEY",s.signing_public_key)
    s.signing_key_id=_s("WEBVULN_SIGNING_KEY_ID",s.signing_key_id); s.llm_base_url=_s("WEBVULN_LLM_BASE_URL",s.llm_base_url).rstrip("/")
    s.llm_api_key=_s("WEBVULN_LLM_API_KEY",s.llm_api_key); s.llm_model=_s("WEBVULN_LLM_MODEL",s.llm_model)
    s.llm_timeout_seconds=_i("WEBVULN_LLM_TIMEOUT_SECONDS",s.llm_timeout_seconds); s.llm_max_retries=_i("WEBVULN_LLM_MAX_RETRIES",s.llm_max_retries)
    s.llm_cache_ttl_seconds=_i("WEBVULN_LLM_CACHE_TTL",s.llm_cache_ttl_seconds); s.truth_benchmark=_s("WEBVULN_TRUTH_BENCHMARK",s.truth_benchmark)
    return s
