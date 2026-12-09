"""FastAPI 应用入口：uvicorn webvuln.web.app:app 即可启动。"""
from __future__ import annotations

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from webvuln import __version__
from webvuln.config import Settings, load_settings
from webvuln.container import Container
from webvuln.web.routers import approvals, auth, conclusions, evidence, llmconfig, reports, scans, targets


def create_app(settings: Settings | None = None,
               container: Container | None = None) -> FastAPI:
    s = settings or load_settings()
    # 令牌密钥自检放在 Web 入口而不是 Container：CLI 的离线命令（sim-demo / scan）
    # 没有不可信调用方，不该因为没设密钥就跑不起来；而一旦对外提供 HTTP 接口，
    # 默认密钥就意味着任何人都能签出 role=admin 的令牌，必须在启动时硬拦。
    s.validate_security()
    c = container or Container(s)
    app = FastAPI(title="WebVuln 平台", version=s.app_version or __version__)
    app.add_middleware(
        CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"],
    )
    app.state.container = c
    for r in (auth.router, targets.router, scans.router, approvals.router,
              conclusions.router, evidence.router, reports.router, llmconfig.router):
        app.include_router(r)

    @app.get("/api/health")
    def health():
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
