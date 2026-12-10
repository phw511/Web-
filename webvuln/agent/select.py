"""规则 Agent 的精细选择：按候选类型挑攻击函数。

v1.1.0 曾经有"按 claim 里的信号词选载荷变体"的分支（时间型/布尔型/错误型
各一个函数）。但当前注册表里**每类漏洞只有 1 个函数**，`len(pool) == 1` 会
提前返回，那段标签匹配代码永远不会执行——它是死代码，还给人以"已经支持
多变体"的错觉（D7）。

现在把它简化成实际行为：同类型有多个函数时按注册顺序取第一个。等真的需要
多变体时，再连同 `signal_tags` 一起把选择逻辑加回来，并补上覆盖它的测试。

本模块只依赖契约与模型，不 import 任何具体实现，符合分层守卫。
"""
from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from webvuln.contracts.agent import DecisionContext
    from webvuln.contracts.attack import AttackFunction, AttackRegistry
    from webvuln.models.schemas import FindingCandidate


def select_attack(
    candidate: "FindingCandidate",
    registry: "AttackRegistry",
    context: "DecisionContext | None" = None,
) -> AttackFunction | None:
    """按候选类型选函数；该类型没有注册函数时返回 None。

    白名单边界由注册表保证：返回的函数一定属于候选的 vuln_type，
    Agent 无法"自由发挥"调用别的函数。`context` 保留在签名里，
    供将来按证据选载荷变体时使用，当前实现不使用它。
    """
    pool = registry.for_vuln_all(candidate.vuln_type)
    if not pool:
        return None
    return pool[0]
