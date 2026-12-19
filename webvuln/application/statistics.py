"""对照实验统计工具（跨组对照规则 v3.0 §8.1）：纯 Python 实现，无新增依赖。

- **Wilson 95% 置信区间**：小样本比例指标（Precision / Recall / Specificity /
  完成率）的区间估计，比正态近似更适合本实验的 40 样本量级；
- **McNemar 精确检验**：两组在同一批样本上的配对比较，按不一致对 (b, c)
  做双侧精确二项检验（p = 2 * Σ_{k=0}^{min(b,c)} C(n,k) / 2^n，封顶 1）；
- **三次重复聚合**：每个样本取 3 次外部状态的众数；平票取更保守的状态
  （INCOMPLETE > INCONCLUSIVE > NOT_CONFIRMED > CONFIRMED）。

测试里在装有 scipy 时对前两项做交叉校验（未安装则跳过）。
"""
from __future__ import annotations

import math
from collections import Counter
from typing import Iterable, Optional

from webvuln.models.schemas import ExternalStatus

# 标准正态 97.5% 分位（95% 双侧置信区间）
WILSON_Z_95 = 1.959963984540054

# 平票时的保守优先序：信息量最弱者优先（v3.0 §8 / 我方回复 §6）
_CONSERVATIVE_ORDER = (
    ExternalStatus.INCOMPLETE.value,
    ExternalStatus.INCONCLUSIVE.value,
    ExternalStatus.NOT_CONFIRMED.value,
    ExternalStatus.CONFIRMED.value,
)


def wilson_interval(successes: int, total: int,
                    z: float = WILSON_Z_95) -> Optional[dict]:
    """比例的 Wilson 置信区间；分母为 0（未度量）返回 None。"""
    if total <= 0:
        return None
    p = successes / total
    z2 = z * z
    denom = 1.0 + z2 / total
    centre = (p + z2 / (2.0 * total)) / denom
    margin = (z * math.sqrt((p * (1.0 - p) + z2 / (4.0 * total)) / total)) / denom
    return {
        "lower": round(max(0.0, centre - margin), 6),
        "upper": round(min(1.0, centre + margin), 6),
        "z": z,
        "method": "wilson",
    }


def mcnemar_exact(b: int, c: int) -> dict:
    """McNemar 精确检验（双侧二项）：b/c 是两组各自独有的不一致样本数。"""
    if b < 0 or c < 0:
        raise ValueError("b/c 必须为非负整数")
    n = b + c
    if n == 0:
        return {
            "b": b, "c": c, "n": 0, "p_value": 1.0,
            "method": "exact_binomial_two_sided",
            "note": "无不一致对，无法拒绝原假设",
        }
    tail = sum(math.comb(n, k) for k in range(0, min(b, c) + 1)) / (2 ** n)
    p_value = min(1.0, 2.0 * tail)
    return {
        "b": b, "c": c, "n": n, "p_value": p_value,
        "method": "exact_binomial_two_sided",
    }


def mcnemar_from_pairs(a: Iterable[bool], b: Iterable[bool]) -> dict:
    """按配对布尔序列（如"两组各自是否判定为 CONFIRMED"）计算 McNemar。"""
    pairs = list(zip(a, b))
    b_only = sum(1 for x, y in pairs if (not x) and y)
    c_only = sum(1 for x, y in pairs if x and (not y))
    result = mcnemar_exact(b_only, c_only)
    result["pairs"] = len(pairs)
    return result


def aggregate_external_status(statuses: Iterable[str]) -> str:
    """三次重复的样本级聚合：取众数；平票取更保守的状态。"""
    values = [str(s) for s in statuses]
    if not values:
        return ExternalStatus.INCOMPLETE.value
    counts = Counter(values)
    top = max(counts.values())
    for candidate in _CONSERVATIVE_ORDER:
        if counts.get(candidate, 0) == top:
            return candidate
    # 理论上不会到这里；防御未知状态时取众数里字典序最小者
    return sorted(k for k, v in counts.items() if v == top)[0]
