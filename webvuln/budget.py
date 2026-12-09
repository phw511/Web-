"""预算强制实现（计划书第 9 章四项数值化上限）。

为什么单独成模块：四项上限的数值口径、判定与记账集中于此，编排层/出口/执行器
只调用契约方法。这样"调数值"只需改 config，"换算法"只需换本文件实现。

线程安全：Web 层为同步路由（FastAPI 线程池），必须加锁；计数器用锁而非信号量，
是为了在超限时能给出"第几条被拦"的可核查信息。

v1.1.0 修复"并发扫描预算串台"（P0）：
旧实现把 `_scan_id/_deadline/_rounds` 存成实例单值，B 扫描 start_scan 会把
A 扫描的截止时间与轮次一起重置——两个并发请求即可绕过全部单次扫描上限。
现在时长与轮次按 scan_id 分桶；攻击请求数仍按 target_url 计（该上限本就是
"每目标"，跨扫描共享），并发槽仍是全局。三者的作用域各自对应计划书原文，
不再混用同一份状态。
"""
from __future__ import annotations

import threading
import time
from dataclasses import dataclass

from webvuln.config import Settings
from webvuln.contracts.budget import (
    KIND_CONCURRENCY, KIND_REQUESTS, KIND_ROUNDS, KIND_TIME,
    BudgetExceeded, BudgetGuardContract,
)

__all__ = [
    "BudgetGuard", "NullBudget", "BudgetExceeded",
    "KIND_TIME", "KIND_ROUNDS", "KIND_REQUESTS", "KIND_CONCURRENCY",
]


@dataclass
class _ScanBudget:
    """单次扫描自己的计时与轮次状态。绝不被其他扫描的 start_scan 触碰。"""

    target_url: str
    started_at: float
    deadline: float
    rounds: int = 0


class BudgetGuard(BudgetGuardContract):
    def __init__(self, settings: Settings):
        self.settings = settings
        self._lock = threading.RLock()
        self._scans: dict[str, _ScanBudget] = {}
        self._last_scan_id: str | None = None   # 仅供旧调用方（不传 scan_id）兼容
        self._attack_requests: dict[str, int] = {}   # 每目标，跨扫描共享
        self._in_use = 0                             # 全局并发槽

    # ---- 生命周期 ----
    def start_scan(self, scan_id: str, target_url: str) -> None:
        """登记一次新扫描。只写自己的桶，不动任何其他扫描的状态。"""
        with self._lock:
            started = time.monotonic()
            self._scans[scan_id] = _ScanBudget(
                target_url=target_url,
                started_at=started,
                deadline=started + float(self.settings.scan_timeout_seconds),
            )
            self._last_scan_id = scan_id
            self._attack_requests.setdefault(target_url, 0)

    def _resolve(self, scan_id: str | None) -> _ScanBudget | None:
        """取扫描状态。调用方持有 self._lock 时调用。"""
        key = scan_id or self._last_scan_id
        return self._scans.get(key) if key else None

    # ---- 时长 ----
    def check_time(self, phase: str = "", scan_id: str | None = None) -> None:
        with self._lock:
            state = self._resolve(scan_id)
            if state is None:
                return   # 未登记（如 NullBudget 场景）：不擅自判定超时
            deadline = state.deadline
            who = scan_id or self._last_scan_id
        if time.monotonic() >= deadline:
            raise BudgetExceeded(
                KIND_TIME, self.settings.scan_timeout_seconds,
                f"扫描 {who} 已超过 {self.settings.scan_timeout_seconds}s 上限"
                f"（阶段：{phase or '未标注'}），停止并留痕",
            )

    # ---- 轮次 ----
    def check_round(self, scan_id: str | None = None) -> None:
        with self._lock:
            state = self._resolve(scan_id)
            if state is None:
                return
            state.rounds += 1
            nth = state.rounds
        limit = self.settings.llm_rounds_per_target
        if nth > limit:
            raise BudgetExceeded(
                KIND_ROUNDS, limit,
                f"决策轮次已达上限 {limit}，第 {nth} 轮不再下发（已处理部分保留）",
            )

    # ---- 攻击请求数（唯一出口记账，作用域=目标，跨扫描共享）----
    def charge_attack_request(self, target_url: str) -> None:
        with self._lock:
            nth = self._attack_requests.get(target_url, 0) + 1
            self._attack_requests[target_url] = nth
        limit = self.settings.max_attack_requests_per_target
        if nth > limit:
            raise BudgetExceeded(
                KIND_REQUESTS, limit,
                f"目标 {target_url} 的攻击请求将达第 {nth} 条，超过上限 {limit}，"
                "已在唯一出口拦截（未发包）",
            )

    # ---- 并发（作用域=全局，与单次扫描无关）----
    def acquire_slot(self) -> None:
        with self._lock:
            if self._in_use >= self.settings.max_concurrency:
                raise BudgetExceeded(
                    KIND_CONCURRENCY, self.settings.max_concurrency,
                    f"攻击并发已达上限 {self.settings.max_concurrency}",
                )
            self._in_use += 1

    def release_slot(self) -> None:
        with self._lock:
            if self._in_use > 0:
                self._in_use -= 1

    # ---- 观测 ----
    def snapshot(self, scan_id: str | None = None) -> dict:
        with self._lock:
            limits = {
                "llm_rounds_per_target": self.settings.llm_rounds_per_target,
                "scan_timeout_seconds": self.settings.scan_timeout_seconds,
                "max_attack_requests_per_target":
                    self.settings.max_attack_requests_per_target,
                "max_concurrency": self.settings.max_concurrency,
            }
            common = {
                "attack_requests": dict(self._attack_requests),
                "in_use": self._in_use,
                "limits": limits,
            }
            if scan_id is None:
                return {
                    **common,
                    "scans": {
                        sid: {
                            "target_url": s.target_url,
                            "elapsed_seconds": round(time.monotonic() - s.started_at, 3),
                            "rounds_used": s.rounds,
                        }
                        for sid, s in self._scans.items()
                    },
                }
            state = self._scans.get(scan_id)
            if state is None:
                return {**common, "scan_id": scan_id, "rounds_used": 0,
                        "elapsed_seconds": None}
            return {
                **common,
                "scan_id": scan_id,
                "target_url": state.target_url,
                "elapsed_seconds": round(time.monotonic() - state.started_at, 3),
                "rounds_used": state.rounds,
            }


class NullBudget(BudgetGuardContract):
    """不设限实现：离线模拟（sim）与单元测试的默认注入，行为等价于旧版本。"""

    def start_scan(self, scan_id: str, target_url: str) -> None: ...

    def check_time(self, phase: str = "", scan_id: str | None = None) -> None: ...

    def check_round(self, scan_id: str | None = None) -> None: ...

    def charge_attack_request(self, target_url: str) -> None: ...

    def acquire_slot(self) -> None: ...

    def release_slot(self) -> None: ...

    def snapshot(self, scan_id: str | None = None) -> dict:
        return {"limits": None, "note": "NullBudget：未启用预算强制"}
