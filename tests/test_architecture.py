"""分层与依赖方向的自动化守卫。

`docs/conventions/code-style.md` 第 1 节写了"谁可以 import 谁"，
但写在文档里的规则迟早会被违反。本文件把它变成可执行断言：
违反依赖方向 → 测试失败 → 提交被拦。

只检查模块顶层 import（`col_offset == 0`），
`if TYPE_CHECKING:` 里的类型引用不算运行时依赖，允许存在。
"""
from __future__ import annotations

import ast
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1] / "webvuln"

# v1.1.11（CR-2026-002 CR-02）：离线独立校验器白名单。
# `webvuln/verify_bundle.py` 是交给第三方脱离平台运行的只读工具：
# 只允许 标准库 + cryptography，**不得** import webvuln 的任何其它模块
# （不读 SQLite、不读配置/环境变量、不读签名私钥、不启动 FastAPI）。
VERIFY_BUNDLE_ALLOWED_THIRD_PARTY = {"cryptography"}

# 层 → 禁止 import 的模块前缀（顶层 import 生效）
FORBIDDEN = {
    "application": (
        "webvuln.detector", "webvuln.attacker", "webvuln.agent",
        "webvuln.evidence", "webvuln.web", "webvuln.report", "webvuln.bootstrap",
        "webvuln.container", "requests",
    ),
    "contracts": (
        "webvuln.detector", "webvuln.attacker", "webvuln.agent", "webvuln.authz",
        "webvuln.db", "webvuln.evidence", "webvuln.report", "webvuln.web",
        "webvuln.application", "webvuln.bootstrap", "requests", "fastapi",
    ),
    "detector": ("requests", "socket", "webvuln.pipeline", "webvuln.web"),
    "report": ("webvuln.detector", "webvuln.attacker", "webvuln.web"),
    # v1.1.4：agent 层补进守卫。此前它不在 FORBIDDEN 表里，LLM 适配器绕过出口
    # 网关直连内网（安全审计第 3 条）在架构测试上一直"合规"。
    "agent": (
        "requests", "webvuln.web", "webvuln.infrastructure",
        "webvuln.bootstrap", "webvuln.container",
    ),
}


def _top_level_imports(path: Path) -> list[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    modules: list[str] = []
    for node in tree.body:                      # 只看顶层语句
        if isinstance(node, ast.Import):
            modules += [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom) and node.module:
            modules.append(node.module)
    return modules


def _layer_files(layer: str) -> list[Path]:
    directory = ROOT / layer
    return sorted(directory.rglob("*.py")) if directory.is_dir() else []


@pytest.mark.parametrize("layer", sorted(FORBIDDEN))
def test_layers_do_not_import_outward(layer):
    violations = []
    for path in _layer_files(layer):
        for module in _top_level_imports(path):
            for banned in FORBIDDEN[layer]:
                if module == banned or module.startswith(banned + "."):
                    violations.append(f"{path.relative_to(ROOT)} -> {module}")
    assert not violations, f"{layer} 层出现越界依赖:\n" + "\n".join(violations)


def test_reporter_holds_no_sql():
    """报告层只消费仓储，不自己拼 SQL（否则口径迟早和仓储漂移）。"""
    source = (ROOT / "report" / "reporter.py").read_text(encoding="utf-8")
    assert "SELECT " not in source.upper()
    assert "INSERT " not in source.upper()


def test_web_routers_hold_no_sql():
    routers = ROOT / "web" / "routers"
    offenders = [
        path.name for path in routers.glob("*.py")
        if "SELECT " in path.read_text(encoding="utf-8").upper()
    ]
    assert not offenders, f"路由层不应写 SQL: {offenders}"


def test_application_depends_on_contracts_only():
    """应用层只认契约：不得 import 具体实现类。"""
    offenders = []
    for path in _layer_files("application"):
        for module in _top_level_imports(path):
            if module.startswith("webvuln.") and not (
                module.startswith("webvuln.contracts")
                or module.startswith("webvuln.models")
                or module.startswith("webvuln.infrastructure")
                or module.startswith("webvuln.application")
                or module.startswith("webvuln.config")
            ):
                offenders.append(f"{path.name} -> {module}")
    assert not offenders, "应用层越界依赖:\n" + "\n".join(offenders)


def test_llm_adapter_always_validates_base_url_and_disables_raw_urlopen():
    """LLM 通道不许退回 `urllib.request.urlopen` 裸直连（安全审计第 3 条）。"""
    source = (ROOT / "agent" / "openai_llm.py").read_text(encoding="utf-8")
    assert "validate_llm_base_url(self.base_url" in source
    assert "urllib.request.urlopen(" not in source, "LLM 通道不得裸 urlopen 直连"


def test_composition_root_is_the_only_place_that_knows_implementations():
    """组合根必须显式装配：Container 自身不再逐个 new 组件。"""
    container = (ROOT / "container.py").read_text(encoding="utf-8")
    assert "build_components" in container
    assert "RequestsTransport(" not in container
    assert "SQLiDetector(" not in container


# --------------------------------------------------------------- v1.1.11（CR-02）白名单
def test_verify_bundle_is_standalone_stdlib_plus_cryptography():
    """离线校验器白名单：标准库 + cryptography，且不依赖平台任何其它模块。

    违反这条，第三方在"只有导出包与依赖"的干净环境里就跑不起来（或者等于把
    数据库/私钥又带回了校验路径）。
    """
    modules = _top_level_imports(ROOT / "verify_bundle.py")
    assert modules, "verify_bundle.py 应至少 import 标准库"
    outsiders = [
        m for m in modules
        if m.split(".")[0] not in sys.stdlib_module_names
        and m.split(".")[0] not in VERIFY_BUNDLE_ALLOWED_THIRD_PARTY
    ]
    assert not outsiders, f"verify_bundle 只允许标准库 + cryptography，发现: {outsiders}"
    internal = [m for m in modules if m.startswith("webvuln")]
    assert not internal, f"verify_bundle 不得依赖平台其它模块: {internal}"


def test_evidence_bundle_module_does_not_touch_network_or_web():
    """证据包导出模块只做文件/签名打包，不得引入网络或 Web 层。"""
    modules = _top_level_imports(ROOT / "evidence" / "bundle.py")
    banned = ("requests", "urllib", "socket", "fastapi", "webvuln.web",
              "webvuln.container", "webvuln.bootstrap")
    offenders = [m for m in modules
                 if any(m == b or m.startswith(b + ".") for b in banned)]
    assert not offenders, f"evidence/bundle.py 越界依赖: {offenders}"
