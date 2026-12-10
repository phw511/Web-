"""真值集评测用例：把"平台自己算出来的数"和"外部事实"对齐。

为什么必须独立成一个模块：TP/FP/FN/TN **全都**要外部真值才能成立。
"平台确认了几条"不等于 TP——那只是平台自己的结论数量，误报也会被算进去。
没有外部真值就一个数字都不该给：未度量用 `None`（code-style 第 5 节）。

匹配规则（保守、可解释）：
- 漏洞类型必须一致；
- 真值条目的 `endpoint` 非空时，按"候选 endpoint 包含该片段"匹配
  （检测器给出的是完整 URL，真值表写路径片段更稳定）；
- 真值条目的 `parameter` 非空时必须与候选参数完全一致。

指标口径：
- TP：真值表标记"存在"且平台给出 CONFIRMED 的条目数；
- FP：平台 CONFIRMED 但匹配不到任何"存在"条目的结论数；
- FN：真值表标记"存在"但平台未给出 CONFIRMED 的条目数（含 SUSPECTED/REJECTED/INCONCLUSIVE/未覆盖）；
- TN：真值表标记"不存在"且平台未报 CONFIRMED 的条目数。
"""
from __future__ import annotations

import json
from typing import Optional

from webvuln.infrastructure.repositories import (
    ConclusionRepository, EvaluationRunRepository, ScanRepository, TruthRepository,
)
from webvuln.models.schemas import CandidateState, now_iso, uid


class EvaluationError(ValueError):
    pass


class EvaluationService:
    def __init__(
        self,
        scans: ScanRepository,
        conclusions: ConclusionRepository,
        truth: TruthRepository,
        runs: EvaluationRunRepository,
    ):
        self.scans = scans
        self.conclusions = conclusions
        self.truth = truth
        self.runs = runs

    # ------------------------------------------------------------------ 真值集加载
    def load_truth_file(self, path: str, benchmark: str) -> int:
        """从 JSON 文件整批导入真值表；格式见 eval/truth-set-lab.json。"""
        with open(path, encoding="utf-8") as handle:
            data = json.load(handle)
        entries = data.get("entries") if isinstance(data, dict) else data
        if not isinstance(entries, list):
            raise EvaluationError("真值集文件必须是 {entries:[...]} 或数组")
        if isinstance(data, dict) and data.get("benchmark"):
            benchmark = data["benchmark"]
        return self.load_truth_entries(entries, benchmark)

    def load_truth_entries(self, entries: list[dict], benchmark: str) -> int:
        for index, entry in enumerate(entries):
            if not entry.get("vuln_type"):
                raise EvaluationError(f"第 {index + 1} 条真值缺少 vuln_type")
        return self.truth.replace_all(benchmark, entries)

    # ---------------------------------------------------------------------- 评测
    def evaluate(self, scan_id: str, benchmark: Optional[str] = None) -> dict:
        if self.scans.get_scan(scan_id) is None:
            raise EvaluationError(f"扫描不存在: {scan_id}")
        benchmark = benchmark or self._default_benchmark()
        truth_rows = self.truth.list(benchmark)
        if not truth_rows:
            raise EvaluationError(
                f"真值集为空（benchmark={benchmark}）：请先 truth-load 导入真值表"
            )

        rows = self.conclusions.list(scan_id)
        confirmed = [r for r in rows if r["state"] == CandidateState.CONFIRMED.value]

        truth_vulnerable = [t for t in truth_rows if t["is_vulnerable"]]
        truth_safe = [t for t in truth_rows if not t["is_vulnerable"]]

        matched_truth_ids: set[str] = set()
        matched_confirmed_ids: set[str] = set()
        missed: list[dict] = []

        for entry in truth_vulnerable:
            hits = [c for c in confirmed if _matches(entry, c)]
            if hits:
                matched_truth_ids.add(entry["id"])
                matched_confirmed_ids.update(c["id"] for c in hits)
            else:
                missed.append(_brief(entry))

        unmatched_confirmed = [c for c in confirmed if c["id"] not in matched_confirmed_ids]
        true_negatives = [
            _brief(entry) for entry in truth_safe
            if not any(_matches(entry, c) for c in confirmed)
        ]

        tp = len(matched_truth_ids)
        fp = len(unmatched_confirmed)
        fn = len(missed)
        tn = len(true_negatives)
        metrics = {
            "TP": tp,
            "FP": fp,
            "FN": fn,
            "TN": tn,
            # 结论分布一并给出：FP 是"确认了但真值里没有"，而"疑似/证据不足"
            # 单列出来才能解释"为什么某条真值没算 TP"（D3/D4）。
            "CONFIRMED": len(confirmed),
            "SUSPECTED": sum(
                1 for r in rows if r["state"] == CandidateState.SUSPECTED.value
            ),
            "INCONCLUSIVE": sum(
                1 for r in rows if r["state"] == CandidateState.INCONCLUSIVE.value
            ),
            "PRECISION": _ratio(tp, tp + fp),
            "RECALL": _ratio(tp, tp + fn),
            "truth_total": len(truth_rows),
            "truth_vulnerable": len(truth_vulnerable),
        }

        run_id = uid("eval")
        result = {
            "run_id": run_id,
            "scan_id": scan_id,
            "benchmark": benchmark,
            "metrics": metrics,
            "unmatched_confirmed": [_brief(c) for c in unmatched_confirmed],
            "missed": missed,
            "created_at": now_iso(),
        }
        self.runs.add(run_id, scan_id, benchmark, result)
        return result

    def latest(self, scan_id: str) -> Optional[dict]:
        row = self.runs.latest_for_scan(scan_id)
        return row["metrics"] if row else None

    def latest_run(self, scan_id: str) -> Optional[dict]:
        return self.runs.latest_for_scan(scan_id)

    def latest_run_global(self) -> Optional[dict]:
        """最近一次任意扫描的评测：全局指标用它填 FN/TN（没有就返回 None）。"""
        return self.runs.latest_global()

    def _default_benchmark(self) -> str:
        names = self.truth.benchmarks()
        if not names:
            raise EvaluationError("真值集为空：请先 truth-load 导入真值表")
        return names[0]


def _matches(truth_entry: dict, conclusion_row: dict) -> bool:
    if truth_entry["vuln_type"] != conclusion_row["vuln_type"]:
        return False
    endpoint = (truth_entry.get("endpoint") or "").strip()
    if endpoint and endpoint not in (conclusion_row.get("endpoint") or ""):
        return False
    parameter = (truth_entry.get("parameter") or "").strip()
    if parameter and parameter != (conclusion_row.get("parameter") or ""):
        return False
    return True


def _ratio(numerator: int, denominator: int) -> Optional[float]:
    """分母为 0 表示"未度量"，返回 None 而不是 0（避免把未度量说成完美）。"""
    if denominator <= 0:
        return None
    return round(numerator / denominator, 4)


def _brief(row: dict) -> dict:
    return {
        "vuln_type": row.get("vuln_type"),
        "endpoint": row.get("endpoint"),
        "parameter": row.get("parameter"),
        "state": row.get("state"),
    }
