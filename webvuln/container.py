"""Container：对外稳定的门面（CLI / Web / 测试都只认它）。

装配逻辑已下沉到 `bootstrap.build_components`，本类只做两件事：
1. 把组件挂成属性，保持 v0.2.0 以来的属性名不变（`c.pipeline`、`c.evidence`…）；
2. 允许注入 `transport` / `budget` / `llm_provider`，便于离线演示与测试替换。

这样"新增一个组件"只需改 bootstrap，"换一种传输"只需给 Container 传参，
两者都不需要动调用方。
"""
from __future__ import annotations

from typing import Optional

from webvuln.agent.llm_agent import DecisionLLM
from webvuln.bootstrap import build_components
from webvuln.config import Settings
from webvuln.contracts.budget import BudgetGuardContract
from webvuln.contracts.transport import Transport


class Container:
    def __init__(
        self,
        settings: Settings,
        llm_provider: Optional[DecisionLLM] = None,
        transport: Optional[Transport] = None,
        budget: Optional[BudgetGuardContract] = None,
    ):
        components = build_components(
            settings, llm_provider=llm_provider, transport=transport, budget=budget
        )
        for name, value in vars(components).items():
            setattr(self, name, value)
