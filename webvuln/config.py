"""运行期配置：数据中心侧的 Settings 与环境变量装配。

这里只放"读环境变量、填默认值"两件事，不含任何业务判断；默认值的选择会影响
用户看到的第一个界面，所以每个默认值都要和前端提示保持一致（见
`frontend/src/views/ApiKey.vue`，两边不一致由
`tests/test_llm_defaults_align.py` 拦截）。
"""
from __future__ import annotations

import json
import os
from dataclasses import dataclass

# 出厂默认密钥：仅用于"能跑起来看界面"，绝不能进生产。
# v1.0.0 的问题是这个值被静默接受——任何人拿这份公开字符串就能伪造 role=admin
# 的令牌，双人审批形同虚设。v1.0.1 起由 `Settings.validate_security()` 在装配期硬拦。
INSECURE_JWT_SECRETS = frozenset({
    "change-me-in-production",
    "change-me",
    "please-change-me",
    "please-change-me-in-production",
    "changeme",
    "secret",
    "dev",
    "",
})

# LLM 默认接入点。必须与前端 ApiKey 页的 placeholder 一致：
# 用户按界面提示填了 Key 却没有填 Base URL 时，请求会落到这个地址上，
# 两边不一致等于让用户的 Key 与费用流向一个他没看到过的厂商。
DEFAULT_LLM_BASE_URL = "https://api.deepseek.com/v1"
DEFAULT_LLM_MODEL = "deepseek-chat"


@dataclass
class Settings:
    db_path: str = "data/app.db"
    evidence_dir: str = "evidence"
    jwt_secret: str = "change-me-in-production"
    jwt_ttl_seconds: int = 8 * 3600
    http_timeout: int = 10
    app_version: str = "1.1.13"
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
    llm_base_url: str = DEFAULT_LLM_BASE_URL
    llm_api_key: str = ""
    llm_model: str = DEFAULT_LLM_MODEL
    llm_timeout_seconds: int = 30
    # v1.1.5（回执 §4）：3 次尝试·首次重试等 2s→第二次等 4s；单次输出上限 1024 Token；
    # 剩余墙钟不足 30s 不再重试，当场中止并记未完成（out of round → INCOMPLETE）。
    llm_max_retries: int = 2
    llm_retry_backoff_seconds: int = 2
    llm_max_tokens: int = 1024
    llm_min_retry_remaining_seconds: int = 30
    llm_cache_ttl_seconds: int = 3600
    truth_benchmark: str = "dvwa"
    # v1.1.5（回执 §4）：检测范围白名单（逗号分隔，空=全量；正式实验设
    # sqli,lfi,idor,config）。只影响检测/决策/验证，不影响已存证据读取。
    vuln_scope: str = ""
    # 登录防爆破（v1.1.4）：窗口内失败达到上限即锁定，审计记录落 login_attempts 表
    login_max_failures: int = 5
    login_lockout_seconds: int = 900
    login_failure_window_seconds: int = 900
    # CORS 白名单：逗号分隔的 origin；空串表示不启用跨域（前端经同源代理访问）
    cors_origins: str = ""
    # Web 接口文档默认关闭：/docs 与 /openapi.json 会把全部接口与结构暴露给未鉴权访问
    web_docs_enabled: bool = False
    # 自助注册（v1.1.5）：注册即 submitter；设 WEBVULN_ALLOW_REGISTRATION=0 可关闭，
    # 关闭后仅管理员可在用户管理页/接口创建账号。注册尝试复用登录守卫按 IP 限流。
    allow_registration: bool = True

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

    def vuln_scope_types(self) -> list[str]:
        """解析 `WEBVULN_VULN_SCOPE`：逗号分隔、小写去空白、保持给定顺序去重。

        空串表示"全量"；只做语法归一化，合法性由组合根对照 `VulnType` 校验。
        """
        out: list[str] = []
        for item in (self.vuln_scope or "").split(","):
            name = item.strip().lower()
            if name and name not in out:
                out.append(name)
        return out

    def validate_protection(self) -> None:
        """Web 入口的 fail-closed 自检（v1.1.4）：证据加密与结论签名必须显式配置。

        此前默认部署下两项增强能力静默关闭、界面照常提供"签署"，README 却按
        `--with-crypto` 的数字宣传"已加密+已签名"。按项目自己的约定
        （code-style §8：安全相关的默认值必须让服务起不来），Web 入口在缺少
        证据主密钥或签名私钥时直接拒绝启动，而不是退回明文落盘与空签名。
        """
        if not (self.evidence_master_keys_json or "").strip():
            raise ValueError(
                "WEBVULN_EVIDENCE_MASTER_KEYS 未配置：证据加密不会静默关闭，"
                "Web 入口拒绝启动。请设置证据主密钥（如 python scripts/gen_keys.py 生成）"
            )
        if not (self.signing_private_key or "").strip():
            raise ValueError(
                "WEBVULN_SIGNING_PRIVATE_KEY 未配置：结论签名无法启用，"
                "Web 入口拒绝启动。请设置 Ed25519 签名私钥（如 python scripts/gen_keys.py 生成）"
            )


# 以下两张表是"环境变量名 → Settings 字段"的唯一事实来源。
# 增删配置项只改表，不再往 load_settings 里追加一行 200 字符的赋值语句。
_STR_ENV_FIELDS: tuple[tuple[str, str], ...] = (
    ("WEBVULN_DB_PATH", "db_path"),
    ("WEBVULN_EVIDENCE_DIR", "evidence_dir"),
    ("WEBVULN_JWT_SECRET", "jwt_secret"),
    ("WEBVULN_APP_VERSION", "app_version"),
    ("WEBVULN_AGENT_MODE", "agent_mode"),
    ("WEBVULN_EVIDENCE_MASTER_KEYS", "evidence_master_keys_json"),
    ("WEBVULN_EVIDENCE_ACTIVE_KEY_ID", "evidence_active_key_id"),
    ("WEBVULN_SIGNING_PRIVATE_KEY", "signing_private_key"),
    ("WEBVULN_SIGNING_PUBLIC_KEY", "signing_public_key"),
    ("WEBVULN_SIGNING_KEY_ID", "signing_key_id"),
    ("WEBVULN_LLM_BASE_URL", "llm_base_url"),
    ("WEBVULN_LLM_API_KEY", "llm_api_key"),
    ("WEBVULN_LLM_MODEL", "llm_model"),
    ("WEBVULN_TRUTH_BENCHMARK", "truth_benchmark"),
    ("WEBVULN_CORS_ORIGINS", "cors_origins"),
    ("WEBVULN_VULN_SCOPE", "vuln_scope"),
)

_INT_ENV_FIELDS: tuple[tuple[str, str], ...] = (
    ("WEBVULN_JWT_TTL", "jwt_ttl_seconds"),
    ("WEBVULN_HTTP_TIMEOUT", "http_timeout"),
    ("WEBVULN_LLM_ROUNDS", "llm_rounds_per_target"),
    ("WEBVULN_SCAN_TIMEOUT", "scan_timeout_seconds"),
    ("WEBVULN_MAX_ATTACK_REQUESTS", "max_attack_requests_per_target"),
    ("WEBVULN_MAX_CONCURRENCY", "max_concurrency"),
    ("WEBVULN_DISCOVERY_MAX_PAGES", "discovery_max_pages"),
    ("WEBVULN_DISCOVERY_MAX_DEPTH", "discovery_max_depth"),
    ("WEBVULN_LLM_TIMEOUT_SECONDS", "llm_timeout_seconds"),
    ("WEBVULN_LLM_MAX_RETRIES", "llm_max_retries"),
    ("WEBVULN_LLM_RETRY_BACKOFF", "llm_retry_backoff_seconds"),
    ("WEBVULN_LLM_MAX_TOKENS", "llm_max_tokens"),
    ("WEBVULN_LLM_MIN_RETRY_REMAINING", "llm_min_retry_remaining_seconds"),
    ("WEBVULN_LLM_CACHE_TTL", "llm_cache_ttl_seconds"),
    ("WEBVULN_LOGIN_MAX_FAILURES", "login_max_failures"),
    ("WEBVULN_LOGIN_LOCKOUT_SECONDS", "login_lockout_seconds"),
    ("WEBVULN_LOGIN_WINDOW_SECONDS", "login_failure_window_seconds"),
)

# 允许跨域发现的开关是反语义的（设 true 反而关掉同源限制），单独处理
_CROSS_ORIGIN_ENV = "WEBVULN_DISCOVERY_CROSS_ORIGIN"
_WEB_DOCS_ENV = "WEBVULN_WEB_DOCS"
_REGISTRATION_ENV = "WEBVULN_ALLOW_REGISTRATION"
_CROSS_ORIGIN_TRUTHY = frozenset({"1", "true", "yes"})
_FALSY = frozenset({"0", "false", "no", "off"})


def _env_str(name: str, default: str) -> str:
    """读字符串型环境变量；未设置或空串都退回默认值。

    空串视为"未设置"是有意的：容器编排里 `WEBVULN_LLM_MODEL=` 这种写法很常见，
    让它把默认模型清成空字符串，会把"没配"和"配错了"混成同一种表现。
    """
    value = os.environ.get(name)
    if value is None or value == "":
        return default
    return value


def _env_int(name: str, default: int) -> int:
    """读整数型环境变量；无法解析时退回默认值而不是让进程起不来。

    进程起不来对运维是可见的，但"某个 int 拼错了导致整个 Web 入口拒绝启动"
    在生产里通常表现为滚动重启后全线不可用，代价远大于退回默认值。
    值本身是否合理由调用方（或 `validate_security`）另行判断。
    """
    raw = os.environ.get(name)
    if raw is None or raw == "":
        return default
    try:
        return int(raw)
    except (TypeError, ValueError):
        return default


def load_settings() -> Settings:
    """从环境变量装配 Settings：未设置的项保持 dataclass 默认值。"""
    settings = Settings()

    for env_name, field_name in _STR_ENV_FIELDS:
        setattr(settings, field_name, _env_str(env_name, getattr(settings, field_name)))
    for env_name, field_name in _INT_ENV_FIELDS:
        setattr(settings, field_name, _env_int(env_name, getattr(settings, field_name)))

    # 归一化：Agent 模式比较用得上小写；Base URL 拼 `/chat/completions` 前不能带尾斜杠
    settings.agent_mode = settings.agent_mode.lower()
    settings.llm_base_url = settings.llm_base_url.rstrip("/")

    # 同源限制是默认行为，只有显式声明跨域才放开
    cross_origin = os.environ.get(_CROSS_ORIGIN_ENV, "").lower()
    settings.discovery_same_origin_only = cross_origin not in _CROSS_ORIGIN_TRUTHY
    # 接口文档默认关闭，只在显式声明时开放（属于暴露面，不是默认便利）
    settings.web_docs_enabled = (
        os.environ.get(_WEB_DOCS_ENV, "").lower() in _CROSS_ORIGIN_TRUTHY
    )
    # 自助注册默认开放；只有显式写 0/false/no/off 才关闭（空串视为未设置）
    settings.allow_registration = (
        os.environ.get(_REGISTRATION_ENV, "").strip().lower() not in _FALSY
    )

    # 单密钥是"只配一把钥匙"的简写：包成 JSON 存进多密钥字段，供统一的旋转逻辑读取。
    # 注意先用**最终生效**的 active_key_id 做键——v1.1.0 此前先包装、后读 id，
    # 于是 `MASTER_KEY` 与 `ACTIVE_KEY_ID` 同时设置时，密钥会被塞进默认键名下，
    # 解密时按新 id 找不到钥匙，表现为"证据无法校验"而不是参数错误，极难排查。
    single_master_key = _env_str("WEBVULN_EVIDENCE_MASTER_KEY", "")
    if not settings.evidence_master_keys_json and single_master_key:
        settings.evidence_master_keys_json = json.dumps(
            {settings.evidence_active_key_id: single_master_key}
        )

    return settings

