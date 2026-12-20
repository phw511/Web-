"""预算契约：计划书第 9 章四项数值化上限的唯一口径。

设计要点（高内聚低耦合）：
- 四项上限的"判定"属于预算模块，三项"强制点"分居三层各自最自然的位置：
  时长/轮次 → 编排层（pipeline）；请求数 → 唯一网络出口（egress）；并发 → 攻击执行器；
- 三层只依赖本契约，不认识 `BudgetGuard` 具体实现，因此可注入 NullBudget（离线模拟）
  或测试替身，不必改这三层任何一行代码。
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from contextvars import ContextVar

# 当前扫描上下文（v1.1.5）：出口是全局单例，但 HTTP 预算要按"样本×重复"
# （在本平台即一次 scan）独立记账。编排层在扫描/审批执行期间设置本上下文，
# 出口在记账时读取；跨线程/并发扫描互不串台。
current_scan_id: ContextVar[str | None] = ContextVar(
    "webvuln_current_scan_id", default=None,
)

# 超限种类：证据层 kind=budget_exceeded 的 payload 与测试断言共用这几个字面量
KIND_TIME = "时长"
KIND_ROUNDS = "轮次"
KIND_REQUESTS = "请求数"
KIND_CONCURRENCY = "并发"


class BudgetExceeded(Exception):
    """预算超限。编排层据 `kind` 决定"停扫描"还是"上抛给调用方"。"""

    def __init__(self, kind: str, limit, message: str = ""):
        self.kind = kind
        self.limit = limit
        detail = f"（{kind}上限 {limit}）"
        super().__init__(f"预算超限{detail}" + (f"：{message}" if message else ""))


class BudgetGuardContract(ABC):
    """四项上限的强制接口。实现方必须是线程安全的（FastAPI 多线程调用）。"""

    @abstractmethod
    def start_scan(self, scan_id: str, target_url: str) -> None:
        """开始一次扫描：重置计时与轮次，登记目标的攻击请求计数。"""

    @abstractmethod
    def check_time(self, phase: str = "", scan_id: str | None = None) -> None:
        """检测/决策阶段超时即抛 BudgetExceeded(KIND_TIME)。

        `scan_id` 必须传入才不会并发串台：两个扫描同时跑时，后开的那次
        `start_scan` 不能重置前一次的截止时间。旧调用方不传时退化为
        "最近一次扫描"，仅为兼容保留，新代码必须显式传。
        """

    @abstractmethod
    def check_round(self, scan_id: str | None = None) -> None:
        """下发一次 Agent 决策前调用；超出轮次上限抛 BudgetExceeded(KIND_ROUNDS)。

        `scan_id` 语义同 check_time：轮次计数按扫描隔离。
        """

    def rounds_used(self, scan_id: str | None = None) -> int:
        """已登记的决策轮次数（v1.1.6）。

        编排层用它判断"这一轮是否已被 Agent 记账"：Agent 自己按真实模型调用
        计轮次，没注入预算或第三方实现的 Agent 不会记账，编排层据此补记并
        强制上限——轮次上限是平台保证，不能只依赖 Agent 自觉。
        """
        return 0

    def assert_round_available(self, scan_id: str | None = None) -> None:
        """轮次是否还有余额（v1.1.6）：已用满则抛 BudgetExceeded(KIND_ROUNDS)。

        与 `check_round` 的分工：`check_round` 是"记账 + 判定"，只有真正发起
        一轮决策的一方（Agent / 编排层兜底）调用；本方法**不记账**，供编排层
        在下发决策前预检，避免"上限已满还多调一次模型"。
        """
        return None

    @abstractmethod
    def charge_attack_request(self, target_url: str) -> None:
        """请求在唯一出口发包前记账；超限抛 BudgetExceeded(KIND_REQUESTS)。

        历史名字保留兼容；v1.1.5 起检测/发现阶段请求同样经此计数。
        """

    def charge_request(self, target_url: str = "",
                       scan_id: str | None = None) -> None:
        """全阶段 HTTP 请求计数（v1.1.5）：默认委托旧方法，新实现应覆盖为按扫描记账。"""
        self.charge_attack_request(target_url)

    def remaining_seconds(self, scan_id: str | None = None) -> float | None:
        """当前扫描剩余墙钟秒数；未登记/不设限时返回 None。"""
        return None

    def deadline_monotonic(self, scan_id: str | None = None) -> float | None:
        """当前扫描的 monotonic 截止时刻；未登记/不设限时返回 None。"""
        return None

    def pause_scan(self, scan_id: str) -> None:
        """进入等待人工审批：暂停计时（不设限实现为空操作）。"""
        return None

    def resume_scan(self, scan_id: str) -> float:
        """恢复计时：把暂停时长补回截止时刻，返回补回的秒数。"""
        return 0.0

    def record_approval_time(self, scan_id: str, seconds: float) -> None:
        """单列记录人工审批耗时（决策 → 审批时间戳）。"""
        return None

    @abstractmethod
    def acquire_slot(self) -> None:
        """获取一个攻击并发槽位；无可用槽位抛 BudgetExceeded(KIND_CONCURRENCY)。"""

    @abstractmethod
    def release_slot(self) -> None:
        """释放并发槽位（与 acquire_slot 成对，必须在 finally 中调用）。"""

    @abstractmethod
    def snapshot(self, scan_id: str | None = None) -> dict:
        """预算快照，用于写入证据层（budget_exceeded 的 payload）。

        传 scan_id 时返回该扫描自己的状态；不传返回全部扫描的聚合视图。
        """
