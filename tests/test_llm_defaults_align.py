"""前后端 LLM 默认值必须一致（健康项 2.1 的回归钉）。

v1.1.1 的问题：后端 `Settings.llm_base_url` 默认 `api.openai.com`、模型
`gpt-4o-mini`，而前端 ApiKey 页的 placeholder 写的是 DeepSeek。用户照着界面
填了 DeepSeek 的 Key、却没填 Base URL 时，请求会静默打到 OpenAI——用哪家的
Key、钱记在谁账上，和用户看到的完全不是一回事。

这类"两处常量各写一遍"的配置最容易随时间漂移，所以不靠注释约定，靠测试钉住：
placeholder 就是后端默认值本身，改一边不改另一边，这里会红。
"""
from __future__ import annotations

import re
from pathlib import Path

import pytest

from webvuln.config import DEFAULT_LLM_BASE_URL, DEFAULT_LLM_MODEL, Settings

_API_KEY_VIEW = Path(__file__).resolve().parents[1] / "frontend/src/views/ApiKey.vue"


def _placeholder(field: str) -> str:
    """取出 ApiKey.vue 里某个输入框的 placeholder 文本。"""
    source = _API_KEY_VIEW.read_text(encoding="utf-8")
    pattern = rf'v-model="form\.{field}"[^>]*placeholder="([^"]+)"'
    match = re.search(pattern, source)
    assert match, f"ApiKey.vue 里找不到 form.{field} 的 placeholder，界面可能被改过"
    return match.group(1)


def test_backend_default_base_url_matches_frontend_placeholder():
    assert Settings().llm_base_url == _placeholder("base_url")


def test_backend_default_model_matches_frontend_placeholder():
    assert Settings().llm_model == _placeholder("model")


@pytest.mark.parametrize("field, expected", [
    ("base_url", DEFAULT_LLM_BASE_URL),
    ("model", DEFAULT_LLM_MODEL),
])
def test_named_default_constants_are_the_single_source(field, expected):
    """默认值只在一个地方定义，Settings 与前端都引用它。"""
    assert getattr(Settings(), f"llm_{field}") == expected
