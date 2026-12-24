"""预算强制实现（计划书第 9 章四项数值化上限 + 跨组对照规则 v3.0 §4）。

为什么单独成模块：四项上限的数值口径、判定与记账集中于此，编排层/出口/执行器
只调用契约方法。这样"调数值"只需改 config，"换算法"只需换本文件实现。

线程安全：Web 层为同步路由（FastAPI 线程池），必须加锁；计数器用锁而非信号量，
是为了在超限时能给出"第几条被拦"的可核查信息。

v1.0.1/v1.0.2 隔离：时长与轮次按 scan_id 分桶，B 扫描 start_scan 不会重置 A 的
截止时间与轮次。v1.1.5 进一步按"样本 × 重复"（本平台即一次 scan）重置**全部**
计数：
- HTTP 请求：发现 / 检测 / 验证全阶段出站请求都计入 50，不再按目标跨扫描共享；
- 决策次数：由 Agent 在真实模型调用（或规则一轮决策）时调用 `check_round`，
  缓存命中不计；
- 墙钟时间：等待人工审批时 `pause_scan` 暂停，`resume_scan` 把暂停时长补回
  截止时刻；人工审批耗时通过 `record_approval_time` 单独统计；
- 并发槽保持全局 2。
"""
from __future__ import annotations

import threading
import time
from dataclasses import dataclass

from webvuln.config import Settings
from webvuln.contracts.budget import (
    KIND_CONCURRENCY, KIND_REQUESTS, KIND_ROUNDS, KIND_TIME,
    BudgetExceeded, BudgetGuardContract, current_scan_id,
)

__all__ = [
    "BudgetGuard", "NullBudget", "BudgetExceeded",
    "KIND_TIME", "KIND_ROUNDS", "KIND_REQUESTS", "KIND_CONCURRENCY",
]


@dataclass
class _ScanBudget:
    """单次扫描（= 一个样本的一次运行）自己的全部预算状态。"""

    target_url: str
    started_at: float
    deadline: float
    rounds: int = 0
    requests: int = 0
    paused_at: float | None = None
    paused_seconds: float = 0.0
    approval_wait_seconds: float = 0.0
    scan_id: str = ""

    def active_elapsed(self, now: float) -> float:
        """不含审批暂停的墙钟耗时。"""
        clock = self.paused_at if self.paused_at is not None else now
        return max(0.0, clock - self.started_at - self.paused_seconds)


class BudgetGuard(BudgetGuardContract):
    def __init__(self, settings: Settings, store=None):
        self.settings = settings
        self.store = store                # 可选：BudgetStateRepository（v1.1.13）
        self._lock = threading.RLock()
        self._scans: dict[str, _ScanBudget] = {}
        self._last_scan_id: str | None = None   # 仅供旧调用方（不传 scan_id）兼容
        self._unscoped_requests: dict[str, int] = {}   # 未登记扫描时的旧口径兜底
        self._in_use = 0                               # 全局并发槽

    # ---- 生命周期 ----
    def start_scan(self, scan_id: str, target_url: str) -> None:
        """登记一次新扫描（= 样本 × 重复）。只写自己的桶，所有计数从 0 起。"""
        with self._lock:
            started = time.monotonic()
            state = _ScanBudget(
                target_url=target_url,
                started_at=started,
                deadline=started + float(self.settings.scan_timeout_seconds),
                scan_id=scan_id,
            )
            self._scans[scan_id] = state
            self._last_scan_id = scan_id
            self._persist(state)

    # ---- 持久化（v1.1.13）：墙钟时间落库，重启后恢复并校准 ----
    def _persist(self, state: _ScanBudget) -> None:
        """把内存里的单调时钟状态映射成墙钟字段落库。

        换算用同一时刻的 `time.time() - time.monotonic()` 偏移：暂停中的扫描
        `paused_at` 不随重启推进，恢复加载时暂停期间（含停机）不计入活跃耗时；
        未暂停的扫描则把停机时间也算进活跃耗时（失败安全：宁早停不超发）。
        """
        if self.store is None or not state.scan_id:
            return
        offset = time.time() - time.monotonic()
        self.store.save(state.scan_id, {
            "target_url": state.target_url,
            "started_wall": state.started_at + offset,
            "rounds": state.rounds,
            "requests": state.requests,
            "paused_at_wall": (state.paused_at + offset
                               if state.paused_at is not None else None),
            "paused_seconds": state.paused_seconds,
            "approval_wait_seconds": state.approval_wait_seconds,
        })

    def _state_from_store(self, row: dict) -> _ScanBudget:
        """把库里的墙钟状态校准回单调时钟（v1.1.13 重启恢复）。"""
        now_mono = time.monotonic()
        now_wall = time.time()
        paused_wall = row.get("paused_at_wall")
        paused = paused_wall is not None
        paused_seconds = float(row.get("paused_seconds") or 0.0)
        clock_wall = float(paused_wall) if paused else now_wall
        # 暂停中：活跃耗时冻结在暂停时刻（停机时间不计入）；未暂停：包含停机时间
        elapsed = max(0.0, clock_wall - float(row["started_wall"]) - paused_seconds)
        started_at = now_mono - elapsed - paused_seconds
        return _ScanBudget(
            target_url=row.get("target_url") or "",
            started_at=started_at,
            deadline=started_at + float(self.settings.scan_timeout_seconds) + paused_seconds,
            rounds=int(row.get("rounds") or 0),
            requests=int(row.get("requests") or 0),
            paused_at=now_mono if paused else None,
            paused_seconds=paused_seconds,
            approval_wait_seconds=float(row.get("approval_wait_seconds") or 0.0),
            scan_id=row["scan_id"],
        )

    def _resolve(self, scan_id: str | None) -> _ScanBudget | None:
        """取扫描状态。调用方持有 self._lock 时调用。

        内存里没有时尝试从持久化状态恢复（进程重启/多进程场景）。
        """
        key = scan_id or self._last_scan_id
        if not key:
            return None
        state = self._scans.get(key)
        if state is None and self.store is not None:
            row = self.store.load(key)
            if row is not None:
                state = self._state_from_store(row)
                self._scans[key] = state
                if self._last_scan_id is None:
                    self._last_scan_id = key
        return state

    # ---- 时长 ----
    def check_time(self, phase: str = "", scan_id: str | None = None) -> None:
        with self._lock:
            state = self._resolve(scan_id)
            if state is None:
                return   # 未登记（如 NullBudget 场景）：不擅自判定超时
            elapsed = state.active_elapsed(time.monotonic())
            who = scan_id or self._last_scan_id
        if elapsed >= self.settings.scan_timeout_seconds:
            raise BudgetExceeded(
                KIND_TIME, self.settings.scan_timeout_seconds,
                f"扫描 {who} 已超过 {self.settings.scan_timeout_seconds}s 上限"
                f"（阶段：{phase or '未标注'}），停止并留痕",
            )

    # ---- 轮次（决策次数）----
    def rounds_used(self, scan_id: str | None = None) -> int:
        """已登记的决策轮次数（v1.1.6，供编排层判断 Agent 是否记过账）。"""
        with self._lock:
            state = self._resolve(scan_id)
            return state.rounds if state is not None else 0

    def assert_round_available(self, scan_id: str | None = None) -> None:
        """轮次预检（v1.1.6，不记账）：已用满则拒绝再下发一轮。"""
        used = self.rounds_used(scan_id)
        limit = self.settings.llm_rounds_per_target
        if used >= limit:
            raise BudgetExceeded(
                KIND_ROUNDS, limit,
                f"决策轮次已达上限 {limit}（已用 {used}），第 {used + 1} 轮不再下发"
                "（已处理部分保留）",
            )

    def check_round(self, scan_id: str | None = None) -> None:
        with self._lock:
            state = self._resolve(scan_id)
            if state is None:
                return
            state.rounds += 1
            nth = state.rounds
            self._persist(state)
        limit = self.settings.llm_rounds_per_target
        if nth > limit:
            raise BudgetExceeded(
                KIND_ROUNDS, limit,
                f"决策轮次已达上限 {limit}，第 {nth} 轮不再下发（已处理部分保留）",
            )

    # ---- HTTP 请求数（唯一出口记账；作用域=本次扫描，全阶段计入）----
    def charge_request(self, target_url: str = "",
                       scan_id: str | None = None) -> None:
        with self._lock:
            sid = scan_id or current_scan_id.get() or self._last_scan_id
            state = self._resolve(sid) if sid else None
            limit = self.settings.max_attack_requests_per_target
            if state is not None:
                nth = state.requests + 1
                scope = f"扫描 {sid}"
                if nth <= limit:
                    # 只有真正放行的请求才计数：被拦在出口的请求没有发出，
                    # 记进去会让 requests_used 比实际发包数多 1。
                    state.requests = nth
                    self._persist(state)
            else:
                # 旧调用方/独立出口单测：没有登记扫描时退回按目标计
                key = target_url
                nth = self._unscoped_requests.get(key, 0) + 1
                scope = f"目标 {target_url}"
                if nth <= limit:
                    self._unscoped_requests[key] = nth
        if nth > limit:
            raise BudgetExceeded(
                KIND_REQUESTS, limit,
                f"{scope} 的请求将达第 {nth} 条，超过上限 {limit}，"
                "已在唯一出口拦截（未发包）",
            )

    def charge_attack_request(self, target_url: str) -> None:
        """兼容旧接口：与 `charge_request` 同口径（全阶段计数）。"""
        self.charge_request(target_url)

    # ---- 剩余墙钟 / 截止时刻 ----
    def remaining_seconds(self, scan_id: str | None = None) -> float | None:
        with self._lock:
            state = self._resolve(scan_id)
            if state is None:
                return None
            now = state.paused_at if state.paused_at is not None else time.monotonic()
            return max(0.0, state.deadline - now)

    def deadline_monotonic(self, scan_id: str | None = None) -> float | None:
        with self._lock:
            state = self._resolve(scan_id)
            return state.deadline if state is not None else None

    # ---- 审批暂停 / 人工耗时 ----
    def pause_scan(self, scan_id: str) -> None:
        with self._lock:
            state = self._resolve(scan_id)
            if state is not None and state.paused_at is None:
                state.paused_at = time.monotonic()
                self._persist(state)

    def resume_scan(self, scan_id: str) -> float:
        with self._lock:
            state = self._resolve(scan_id)
            if state is None or state.paused_at is None:
                return 0.0
            now = time.monotonic()
            delta = max(0.0, now - state.paused_at)
            # 暂停期间不应消耗 300s：把暂停时长补回截止时刻
            state.deadline += delta
            state.paused_seconds += delta
            state.paused_at = None
            self._persist(state)
            return delta

    def record_approval_time(self, scan_id: str, seconds: float) -> None:
        with self._lock:
            state = self._resolve(scan_id)
            if state is not None:
                state.approval_wait_seconds += max(0.0, float(seconds))
                self._persist(state)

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
            now = time.monotonic()
            common = {
                "attack_requests": dict(self._unscoped_requests),
                "requests_by_scan": {sid: s.requests for sid, s in self._scans.items()},
                "in_use": self._in_use,
                "limits": limits,
            }
            if scan_id is None:
                return {
                    **common,
                    "scans": {
                        sid: {
                            "target_url": s.target_url,
                            "elapsed_seconds": round(s.active_elapsed(now), 3),
                            "rounds_used": s.rounds,
                            "requests_used": s.requests,
                            "paused_seconds": round(s.paused_seconds, 3),
                            "approval_wait_seconds": round(
                                s.approval_wait_seconds, 3),
                        }
                        for sid, s in self._scans.items()
                    },
                }
            state = self._resolve(scan_id)
            if state is None:
                return {**common, "scan_id": scan_id, "rounds_used": 0,
                        "requests_used": 0, "elapsed_seconds": None}
            return {
                **common,
                "scan_id": scan_id,
                "target_url": state.target_url,
                "elapsed_seconds": round(state.active_elapsed(now), 3),
                "rounds_used": state.rounds,
                "requests_used": state.requests,
                "paused_seconds": round(state.paused_seconds, 3),
                "approval_wait_seconds": round(state.approval_wait_seconds, 3),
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
