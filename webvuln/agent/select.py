"""规则 Agent 的精细选择：按候选证据挑选最贴合的攻击函数变体。

v1.0.2 只有 `for_vuln()`——每类一个函数，"有候选就调它"。v1.1.0 起同一
类型可能有多个载荷变体（如 SQLi 的错误型/布尔型/时间型），必须按检测器
实际看到的信号选，否则会出现"明明是错误型证据却去打布尔载荷"的错配。

本模块只依赖契约与模型，不 import 任何具体实现，符合分层守卫。
"""
from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from webvuln.contracts.agent import DecisionContext
    from webvuln.contracts.attack import AttackFunction, AttackRegistry
    from webvuln.models.schemas import FindingCandidate

# claim 中的关键词 → 信号标签。按优先级排列，先命中的标签优先。
_SIGNAL_HINTS = (
    ("时间", ("time", "sleep", "延迟", "时间型")),
    ("布尔", ("boolean", "bool", "恒真", "恒假", "布尔", "差异")),
    ("错误", ("error", "syntax", "报错", "错误型", "数据库报错")),
    ("反射", ("reflect", "反射", "未转义", "金丝雀")),
    ("编码", ("encode", "编码", "unicode", "html实体")),
    ("路径", ("traversal", "路径", "穿越", "lfi")),
)


def _signal_tags(candidate: "FindingCandidate", context) -> list[str]:
    text = f"{candidate.claim} {getattr(context, 'claim', '') or ''}".lower()
    tags = [tag for tag, hints in _SIGNAL_HINTS if any(h in text for h in hints)]
    return tags or ["default"]


def select_attack(
    candidate: "FindingCandidate",
    registry: "AttackRegistry",
    context: "DecisionContext | None" = None,
) -> AttackFunction | None:
    """按候选类型 + 证据信号选函数；无精细命中时退回该类型第一个。

    白名单边界仍由注册表保证：返回的函数一定属于候选的 vuln_type，
    Agent 无法"自由发挥"调用别的函数。
    """
    pool = registry.for_vuln_all(candidate.vuln_type)
    if not pool:
        return None
    if len(pool) == 1:
        return pool[0]

    tags = _signal_tags(candidate, context)
    for tag in tags:
        for fn in pool:
            if tag in fn.meta.signal_tags:
                return fn
    # 无标签匹配：优先"无标签"的通用实现，再退第一个（行为确定，不随机）
    for fn in pool:
        if not fn.meta.signal_tags:
            return fn
    return pool[0]
