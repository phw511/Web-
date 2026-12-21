"""FastAPI 应用入口：uvicorn webvuln.web.app:app 即可启动。

v1.1.4 安全整改：
- 入口 fail-closed：除 JWT 密钥外，证据主密钥与签名私钥未配置也拒绝启动；
- CORS 不再通配 `*`：默认不启用跨域（前端经 nginx/vite 同源代理访问），
  需要跨域时用 `WEBVULN_CORS_ORIGINS` 显式列白名单；
- `/docs`、`/openapi.json` 默认关闭，`WEBVULN_WEB_DOCS=1` 才开放；
- `/api/health` 公开探针只回 `{"status": "ok"}`，完整元信息移到仅 admin
  可读的 `/api/health/details`。
"""
from __future__ import annotations

from fastapi import Depends, FastAPI
from fastapi.middleware.cors import CORSMiddleware

from webvuln import __version__
from webvuln.config import Settings, load_settings
from webvuln.container import Container
from webvuln.models.schemas import Role
from webvuln.web.deps import require_role
from webvuln.web.routers import (
    approvals, auth, catalog, conclusions, evidence, llmconfig, reports, scans, targets,
)


def _cors_origins(settings: Settings) -> list[str]:
    """解析 CORS 白名单：逗号分隔、去空；空列表表示不装跨域中间件。"""
    return [o.strip() for o in (settings.cors_origins or "").split(",") if o.strip()]


def create_app(settings: Settings | None = None,
               container: Container | None = None) -> FastAPI:
    s = settings or load_settings()
    # 令牌密钥自检放在 Web 入口而不是 Container：CLI 的离线命令（sim-demo / scan）
    # 没有不可信调用方，不该因为没设密钥就跑不起来；而一旦对外提供 HTTP 接口，
    # 默认密钥就意味着任何人都能签出 role=admin 的令牌，必须在启动时硬拦。
    s.validate_security()
    # 同理：证据加密与结论签名默认不静默关闭，对外服务必须显式配置密钥
    s.validate_protection()
    c = container or Container(s)
    docs_enabled = bool(s.web_docs_enabled)
    app = FastAPI(
        title="WebVuln 平台", version=s.app_version or __version__,
        docs_url="/docs" if docs_enabled else None,
        redoc_url=None,
        openapi_url="/openapi.json" if docs_enabled else None,
    )
    origins = _cors_origins(s)
    if origins:
        # 不再 allow_origins=["*"]：只放行显式白名单来源
        app.add_middleware(
            CORSMiddleware, allow_origins=origins,
            allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
            allow_headers=["Authorization", "Content-Type"],
        )
    app.state.container = c
    for r in (auth.router, targets.router, catalog.router, scans.router,
              approvals.router, conclusions.router, evidence.router,
              reports.router, llmconfig.router):
        app.include_router(r)

    @app.get("/api/health")
    def health():
        """未鉴权探针：只回答存活，不泄露版本/证据链头/预算等元信息。"""
        return {"status": "ok"}

    @app.get("/api/health/details")
    def health_details(admin: dict = Depends(require_role(Role.ADMIN))):
        """完整运行状态：仅管理员可读。"""
        return {
            "status": "ok",
            "app_version": s.app_version,
            "agent_mode": s.agent_mode,
            "evidence": c.evidence.manifest(),
            "budget_limits": {
                "llm_rounds_per_target": s.llm_rounds_per_target,
                "scan_timeout_seconds": s.scan_timeout_seconds,
                "max_attack_requests_per_target": s.max_attack_requests_per_target,
                "max_concurrency": s.max_concurrency,
            },
        }
    return app


def __getattr__(name: str):
    """懒加载模块级 `app`：`uvicorn webvuln.web.app:app` 仍可用，
    但 `import webvuln.web.app` 不会顺手建库建目录。

    v1.0.0 在模块顶层直接 `app = create_app()`，导致任何 `import`（包括测试
    只想要 `create_app` 函数时）都会在 CWD 下生成 `data/app.db` 与 `evidence/`。
    那是导入副作用，不是使用行为。
    """
    if name == "app":
        return create_app()
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
